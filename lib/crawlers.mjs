// wren_check_ai_crawlers: can AI crawlers (ChatGPT's first) read this URL?
// robots.txt rules per crawler, live fetches with OpenAI's user agents, WAF/403 detection, llms.txt, sitemap.xml.

import { safeFetch, validateUrl } from './net.mjs';
import { parseRobots, rulesFor, isAllowed } from './robots.mjs';
import { countWords } from './html.mjs';
import { VERSION, BROWSER_UA, TOOL_UA, NEXT_STEP, FREE_TOOL_PRICING_URL } from './version.mjs';

// OpenAI's published user agents get a live fetch (ChatGPT is what Wren GEO tracks).
export const OPENAI_BOTS = [
  {
    name: 'OAI-SearchBot',
    owner: 'OpenAI',
    role: 'Builds the index ChatGPT search uses. Blocking it keeps a site out of ChatGPT search answers.',
    ua: 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot',
    critical: true,
  },
  {
    name: 'ChatGPT-User',
    owner: 'OpenAI',
    role: 'Fetches a page live when a ChatGPT user or a custom GPT asks for it.',
    ua: 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot',
    critical: true,
  },
  {
    name: 'GPTBot',
    owner: 'OpenAI',
    role: 'Collects pages for training OpenAI models. Blocking it does not remove a site from ChatGPT search.',
    ua: 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1; +https://openai.com/gptbot',
    critical: false,
  },
];

// Other AI crawlers: robots.txt rules only (no live fetch; their access is your choice, not a ChatGPT factor).
export const OTHER_BOTS = [
  { name: 'PerplexityBot', owner: 'Perplexity', role: "Perplexity's search crawler." },
  { name: 'ClaudeBot', owner: 'Anthropic', role: "Anthropic's crawler for model training." },
  { name: 'Google-Extended', owner: 'Google', role: 'robots.txt token for Gemini training and grounding. Does not affect Google Search.' },
  { name: 'Applebot-Extended', owner: 'Apple', role: 'robots.txt token for Apple AI model training. Does not affect Applebot search.' },
  { name: 'CCBot', owner: 'Common Crawl', role: 'Builds the public Common Crawl dataset that many models are trained on.' },
];

/** Best-effort WAF / bot-wall fingerprint from a response. Returns a short label or null. */
export function detectWaf(res) {
  if (!res || !res.ok) return null;
  const h = res.headers || {};
  const body = String(res.body || '').slice(0, 20000);
  const blocked = res.status === 401 || res.status === 403 || res.status === 429 || res.status === 503;
  if (h['cf-mitigated'] === 'challenge') return 'Cloudflare challenge';
  if (blocked && /cloudflare/i.test(h.server || '') ) return /just a moment|cf-chl|challenge-platform/i.test(body) ? 'Cloudflare challenge' : 'Cloudflare block';
  if (h['x-sucuri-id'] || h['x-sucuri-block']) return 'Sucuri WAF';
  if (h['x-datadome'] || /datadome/i.test(h['set-cookie'] || '')) return 'DataDome';
  if (blocked && /akamaighost/i.test(h.server || '')) return 'Akamai';
  if (blocked && (h['x-amzn-waf-action'] || /awselb|cloudfront/i.test(h.server || '') && /request blocked/i.test(body))) return 'AWS WAF / CloudFront';
  if (blocked && /incapsula|_incap_|imperva/i.test(body + (h['x-cdn'] || ''))) return 'Imperva';
  if (blocked && /vercel/i.test(h.server || '') && /security checkpoint/i.test(body)) return 'Vercel firewall';
  if (blocked && /captcha|are you a robot|access denied|attention required/i.test(body)) return 'bot wall (captcha / access denied page)';
  return null;
}

const robotsPath = (u) => u.pathname + u.search;

/**
 * Run every check for one URL. `fetcher` is injectable for tests; the default is the SSRF-safe safeFetch.
 * Returns { summary text pieces, structured result }.
 */
export async function checkAiCrawlers(input, { fetcher = safeFetch, timeoutMs } = {}) {
  const f = (url, o = {}) => fetcher(url, { timeoutMs, ...o });
  let pageUrl;
  try {
    pageUrl = validateUrl(input);
  } catch (e) {
    return { ok: false, error: e.message, blocked: true };
  }
  const browser = await f(pageUrl.href, { ua: BROWSER_UA });
  if (browser.blocked) return { ok: false, error: browser.error, blocked: true };
  const target = new URL(browser.url || pageUrl.href);
  const origin = pageUrl.origin;
  const path = robotsPath(pageUrl);
  const checks = [];
  const add = (id, status, message) => checks.push({ id, status, message });

  // 1. robots.txt
  const robots = await f(origin + '/robots.txt', { ua: TOOL_UA, headers: { accept: 'text/plain,*/*;q=0.5' } });
  let parsed = { groups: [], sitemaps: [] };
  let mode = 'parsed';
  if (!robots.ok) mode = 'unreachable';
  else if (robots.status >= 500) mode = 'server-error';
  else if (robots.status >= 400) mode = 'missing';
  else if (/text\/html/i.test(robots.headers['content-type'] || '') && /<html/i.test(robots.body)) mode = 'html';
  else parsed = parseRobots(robots.body);
  const robotsInfo = { url: origin + '/robots.txt', status: robots.status, mode, groups: parsed.groups.length, sitemaps: parsed.sitemaps, error: robots.error };
  if (mode === 'missing') add('robots', 'info', `robots.txt returned ${robots.status}: every crawler may fetch everything.`);
  else if (mode === 'html') add('robots', 'warn', 'robots.txt returns an HTML page, so crawlers find no rules.');
  else if (mode === 'parsed') add('robots', 'pass', `robots.txt read (${parsed.groups.length} user-agent group${parsed.groups.length === 1 ? '' : 's'}).`);
  else add('robots', 'fail', `robots.txt could not be read (${robots.status || robots.error}). Under RFC 9309 crawlers may treat this as "disallow all".`);

  const verdictFor = (name) => {
    const { matchedAgent, rules } = rulesFor(parsed.groups, name);
    const v = mode === 'server-error' || mode === 'unreachable' ? { allowed: false, rule: 'robots.txt unreadable' } : isAllowed(rules, path);
    return { robotsAllowed: v.allowed, robotsRule: v.rule, robotsGroup: matchedAgent };
  };

  // 2. OpenAI bots: robots + live fetch, in parallel
  const browserOk = browser.ok && browser.status < 400;
  const lives = await Promise.all(OPENAI_BOTS.map((b) => f(pageUrl.href, { ua: b.ua })));
  const bots = [];
  OPENAI_BOTS.forEach((bot, i) => {
    const live = lives[i];
    const blockedLive = !live.ok || [401, 403, 429].includes(live.status) || live.status >= 500;
    const waf = detectWaf(live);
    const entry = {
      bot: bot.name,
      owner: bot.owner,
      role: bot.role,
      ...verdictFor(bot.name),
      liveTested: true,
      liveStatus: live.status,
      liveError: live.error,
      blockedByServer: blockedLive,
      waf,
      wordsSeen: live.ok && live.status < 400 ? countWords(live.body) : null,
    };
    bots.push(entry);
    const problems = [];
    if (!entry.robotsAllowed) problems.push(`robots.txt blocks it (${entry.robotsRule})`);
    if (blockedLive) {
      problems.push(
        `the server answered ${live.status || live.error} to its user agent` +
          (browserOk && live.ok ? ` while a browser got ${browser.status}` : '') +
          (waf ? ` (looks like ${waf})` : ''),
      );
    }
    if (!problems.length) add(`bot:${bot.name}`, 'pass', `${bot.name} is allowed and got HTTP ${live.status}.`);
    else add(`bot:${bot.name}`, bot.critical ? 'fail' : 'warn', `${bot.name}: ${problems.join('; ')}.`);
  });
  for (const bot of OTHER_BOTS) {
    const entry = { bot: bot.name, owner: bot.owner, role: bot.role, ...verdictFor(bot.name), liveTested: false };
    bots.push(entry);
    add(`bot:${bot.name}`, 'info', entry.robotsAllowed ? `${bot.name} is allowed by robots.txt.` : `${bot.name} is blocked by robots.txt (${entry.robotsRule}).`);
  }

  // 3. page as a browser sees it
  const pageInfo = { url: pageUrl.href, finalUrl: target.href, status: browser.status, error: browser.error, redirects: browser.redirects?.length || 0 };
  if (!browserOk) add('page', 'warn', `A normal browser request got ${browser.status || browser.error}.`);
  else {
    pageInfo.wordsNoJs = countWords(browser.body);
    add('page', 'pass', `A normal browser request got HTTP ${browser.status} (${pageInfo.wordsNoJs} words in the HTML with JavaScript off).`);
  }

  // 4. llms.txt and sitemap
  const sitemapUrl = parsed.sitemaps[0] || origin + '/sitemap.xml';
  const [llms, sitemap] = await Promise.all([
    f(origin + '/llms.txt', { ua: TOOL_UA, headers: { accept: 'text/plain,text/markdown,*/*;q=0.5' } }),
    f(sitemapUrl, { ua: TOOL_UA, headers: { accept: 'application/xml,text/xml,*/*;q=0.5' } }),
  ]);
  const llmsHtml = /text\/html/i.test(llms.headers?.['content-type'] || '') || /^\s*<(!doctype|html)/i.test(llms.body || '');
  const llmsInfo = { url: origin + '/llms.txt', status: llms.status, found: Boolean(llms.ok && llms.status === 200 && !llmsHtml && llms.body.trim()), bytes: llms.bytes || 0, error: llms.error };
  if (llmsInfo.found) add('llms-txt', 'pass', `/llms.txt found (${llmsInfo.bytes} bytes).`);
  else if (llms.ok && llms.status === 200) add('llms-txt', 'info', '/llms.txt returns an HTML page (soft 404), not a text file. Optional.');
  else add('llms-txt', 'info', `/llms.txt not found (${llms.status || llms.error}). Optional: a plain-text map of your key pages.`);

  const smBody = sitemap.body || '';
  const isXml = /<(urlset|sitemapindex)\b/i.test(smBody);
  const sitemapInfo = {
    url: sitemapUrl,
    fromRobots: Boolean(parsed.sitemaps[0]),
    status: sitemap.status,
    found: Boolean(sitemap.ok && sitemap.status === 200 && isXml),
    kind: /<sitemapindex\b/i.test(smBody) ? 'index' : isXml ? 'urlset' : null,
    locCount: isXml ? (smBody.match(/<loc>/gi) || []).length : 0,
    truncated: Boolean(sitemap.truncated),
    error: sitemap.error,
  };
  if (sitemapInfo.found) add('sitemap', 'pass', `Sitemap found (${sitemapInfo.kind}, ${sitemapInfo.locCount}${sitemapInfo.truncated ? '+' : ''} <loc> entries${sitemapInfo.fromRobots ? ', listed in robots.txt' : ''}).`);
  else add('sitemap', 'warn', `No readable XML sitemap at ${sitemapUrl} (${sitemap.status || sitemap.error}).`);

  const summary = { pass: 0, warn: 0, fail: 0, info: 0 };
  for (const c of checks) summary[c.status]++;
  return {
    ok: true,
    result: {
      tool: 'wren_check_ai_crawlers',
      version: VERSION,
      url: pageUrl.href,
      checkedAt: new Date().toISOString(),
      chatgptReady: !checks.some((c) => c.status === 'fail'),
      summary,
      robots: robotsInfo,
      bots,
      page: pageInfo,
      llmsTxt: llmsInfo,
      sitemap: sitemapInfo,
      checks,
      notes: [
        'Live fetches use the published OpenAI user-agent strings from this machine; a firewall that verifies OpenAI IP ranges can answer real crawlers differently.',
        'Other AI crawlers are checked against robots.txt only.',
      ],
      nextStep: { text: NEXT_STEP, url: FREE_TOOL_PRICING_URL },
    },
  };
}

const ICON = { pass: '[ok]', warn: '[warn]', fail: '[FAIL]', info: '[info]' };
export function crawlerSummary(r) {
  const lines = [
    `AI crawler check for ${r.url}`,
    `ChatGPT crawlers: ${r.chatgptReady ? 'no blocking problem found' : 'at least one problem found'} (${r.summary.pass} ok, ${r.summary.warn} warn, ${r.summary.fail} fail).`,
    '',
    ...r.checks.map((c) => `${ICON[c.status]} ${c.message}`),
    '',
    `Next step: ${r.nextStep.text}`,
  ];
  return lines.join('\n');
}
