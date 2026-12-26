// wren_compare_competitors: your page next to 1-3 competitor pages on the same measured GEO basics.
// Every value comes from wren_check_ai_crawlers and wren_audit_geo_page; nothing is estimated.

import { validateUrl, safeFetch } from './net.mjs';
import { checkAiCrawlers } from './crawlers.mjs';
import { auditGeoPage } from './audit.mjs';
import { VERSION, PLANS, wrenLink, domainOf } from './version.mjs';

export const MAX_COMPETITORS = 3;
const SITE_CONCURRENCY = 2; // sites checked at once; each site runs its own small, bounded set of requests

/** Run `fn` over `items` with at most `limit` in flight. Keeps order. */
export async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

/** Validate the input. Returns { ok, error } or { ok, urls: [{ role, input, url }] } with every URL SSRF-checked. */
export function validateCompareInput(url, competitors) {
  if (typeof url !== 'string' || !url.trim()) return { ok: false, error: 'Missing "url": give your page as a public https:// URL.' };
  if (!Array.isArray(competitors) || competitors.length === 0)
    return { ok: false, error: `"competitors" must be an array of 1 to ${MAX_COMPETITORS} https:// URLs.` };
  if (competitors.length > MAX_COMPETITORS)
    return { ok: false, error: `Too many competitors: ${competitors.length} given, at most ${MAX_COMPETITORS} per call.` };
  const urls = [];
  const all = [['you', url], ...competitors.map((c, i) => [`competitor ${i + 1}`, c])];
  for (const [role, value] of all) {
    if (typeof value !== 'string' || !value.trim()) return { ok: false, error: `${role}: every entry must be a URL string.` };
    try {
      const u = validateUrl(value);
      if (urls.some((x) => x.url === u.href)) return { ok: false, error: `${role}: ${u.href} is listed twice.` };
      urls.push({ role, input: value, url: u.href });
    } catch (e) {
      return { ok: false, blocked: true, error: `${role} (${String(value).slice(0, 200)}) refused: ${e.message}` };
    }
  }
  return { ok: true, urls };
}

const yesNo = (v) => (v === null || v === undefined ? 'n/a' : v ? 'yes' : 'no');

function botAccess(crawl, name) {
  const b = crawl?.bots?.find((x) => x.bot === name);
  if (!b) return { ok: null, label: 'n/a' };
  if (!b.robotsAllowed) return { ok: false, label: `blocked (robots.txt)` };
  if (b.liveTested && b.blockedByServer) return { ok: false, label: `blocked (HTTP ${b.liveStatus || b.liveError}${b.waf ? `, ${b.waf}` : ''})` };
  return { ok: true, label: b.liveTested ? `allowed (HTTP ${b.liveStatus})` : 'allowed (robots.txt)' };
}

function rowFor(entry, crawlR, auditR) {
  const crawl = crawlR?.ok ? crawlR.result : null;
  const audit = auditR?.ok ? auditR.result : null;
  const errors = [crawlR && !crawlR.ok ? crawlR.error : null, auditR && !auditR.ok ? auditR.error : null].filter(Boolean);
  const m = audit?.measured;
  return {
    role: entry.role,
    url: entry.url,
    domain: domainOf(entry.url),
    score: audit ? audit.score : null,
    oaiSearchBot: botAccess(crawl, 'OAI-SearchBot'),
    perplexityBot: botAccess(crawl, 'PerplexityBot'),
    llmsTxt: crawl ? crawl.llmsTxt.found : m ? m.llmsTxt.found : null,
    markdownTwin: m ? Boolean(m.markdownNegotiation.served) : null,
    ssrWords: m ? m.wordsNoJs : null,
    jsonLdTypes: m ? m.jsonLd.types : null,
    httpStatus: m ? m.status : null,
    pageLoaded: Boolean(m && m.status === 200),
    pageError: m && m.status !== 200 ? (m.status ? `HTTP ${m.status}` : m.error || 'no answer') : null,
    errors,
  };
}

/** Where at least one competitor measures better than you. Each gap names the leaders and a concrete fix. */
export function findGaps(you, competitors) {
  const gaps = [];
  const leaders = (pred, val) => competitors.filter(pred).map((c) => ({ url: c.url, value: val(c) }));
  const add = (metric, yours, lead, fix) => lead.length && gaps.push({ metric, you: yours, leaders: lead, fix });

  if (you.score !== null)
    add('Score', you.score, leaders((c) => c.score !== null && c.score > you.score, (c) => c.score), 'Work through the fixes from wren_audit_geo_page for your URL; each item shows its weight.');
  add(
    'OAI-SearchBot',
    you.oaiSearchBot.label,
    you.oaiSearchBot.ok === false ? leaders((c) => c.oaiSearchBot.ok === true, (c) => c.oaiSearchBot.label) : [],
    'Allow OAI-SearchBot in robots.txt and in your firewall/CDN bot rules; without it the page cannot appear in ChatGPT search.',
  );
  add(
    'PerplexityBot',
    you.perplexityBot.label,
    you.perplexityBot.ok === false ? leaders((c) => c.perplexityBot.ok === true, (c) => c.perplexityBot.label) : [],
    'Allow PerplexityBot in robots.txt if you want Perplexity to read the site (Wren GEO itself tracks ChatGPT only).',
  );
  add('llms.txt', yesNo(you.llmsTxt), you.llmsTxt === false ? leaders((c) => c.llmsTxt === true, () => 'yes') : [], 'Publish /llms.txt; wren_generate_llms_txt drafts one from your sitemap.');
  add(
    'Markdown Twin',
    yesNo(you.markdownTwin),
    you.markdownTwin === false ? leaders((c) => c.markdownTwin === true, () => 'yes') : [],
    'Serve a Markdown version of the page for Accept: text/markdown (for example Cloudflare "Markdown for Agents" or a .md route).',
  );
  if (you.ssrWords !== null)
    add(
      'SSR Words',
      you.ssrWords,
      leaders((c) => c.ssrWords !== null && c.ssrWords > you.ssrWords && c.ssrWords >= 300, (c) => c.ssrWords),
      you.ssrWords < 300
        ? 'Render the main answer in the HTML on the server; crawlers that do not run JavaScript see only what is in the HTML.'
        : 'Their page carries more server-rendered text. Add facts a buyer needs (price, who it is for, limits), not filler.',
    );
  if (you.jsonLdTypes) {
    const missing = new Map();
    for (const c of competitors) for (const t of c.jsonLdTypes || []) if (!you.jsonLdTypes.includes(t)) missing.set(t, [...(missing.get(t) || []), c.url]);
    if (missing.size)
      gaps.push({
        metric: 'JSON-LD Types',
        you: you.jsonLdTypes.length ? you.jsonLdTypes.join(', ') : 'none',
        leaders: [...missing].map(([type, urls]) => ({ type, urls })),
        fix: 'Add the JSON-LD types that match your page (only if they are true for it); wren_generate_schema builds Organization, SoftwareApplication, FAQPage, Article or LocalBusiness.',
      });
  }
  return gaps;
}

const cell = (s) => String(s).replace(/\|/g, '\\|').replace(/\s+/g, ' ');
export function compareTable(rows) {
  const head = ['Site', 'Score', 'OAI-SearchBot', 'PerplexityBot', 'llms.txt', 'Markdown Twin', 'SSR Words', 'JSON-LD Types'];
  const lines = [`| ${head.join(' | ')} |`, `|${head.map(() => '---').join('|')}|`];
  for (const r of rows) {
    const name = `${r.role === 'you' ? '**You**' : r.role}: ${r.domain || r.url}`;
    const types = r.jsonLdTypes === null ? 'n/a' : r.jsonLdTypes.length ? r.jsonLdTypes.join(', ') : 'none';
    const score = r.score === null ? 'n/a' : `${r.score}/100${r.pageError ? ` (page not loaded: ${r.pageError})` : ''}`;
    const vals = [name, score, r.oaiSearchBot.label, r.perplexityBot.label, yesNo(r.llmsTxt), yesNo(r.markdownTwin), r.ssrWords ?? 'n/a', types];
    lines.push(`| ${vals.map(cell).join(' | ')} |`);
  }
  return lines.join('\n');
}

export async function compareCompetitors(url, competitors, { fetcher = safeFetch, timeoutMs } = {}) {
  const v = validateCompareInput(url, competitors);
  if (!v.ok) return v;
  const deps = { fetcher, timeoutMs };
  const rows = await mapLimit(v.urls, SITE_CONCURRENCY, async (entry) => {
    const [c, a] = await Promise.all([checkAiCrawlers(entry.url, deps), auditGeoPage(entry.url, deps)]);
    return rowFor(entry, c, a);
  });
  const [you, ...others] = rows;
  const gaps = findGaps(you, others);
  const domain = you.domain;
  const ctaUrl = wrenLink('/start', 'compare_tool', { url: domain });
  return {
    ok: true,
    result: {
      tool: 'wren_compare_competitors',
      version: VERSION,
      checkedAt: new Date().toISOString(),
      you,
      competitors: others,
      table: compareTable(rows),
      gaps_where_competitors_lead: gaps,
      notes: [
        'Score is the wren_audit_geo_page checklist sum (page hygiene), not a measure of whether ChatGPT names a site.',
        'OAI-SearchBot is checked against robots.txt and with a live fetch using its user agent; PerplexityBot against robots.txt only.',
        'One fetch per URL from this machine, JavaScript off. Firewalls that verify crawler IP ranges can answer real crawlers differently.',
      ],
      nextStep: {
        text:
          'This compares crawler access and page basics only. Which of you ChatGPT actually names for real buyer questions is a ' +
          `live check: Wren GEO runs it (ChatGPT only) and writes the page for the top question. ${PLANS}.`,
        url: ctaUrl,
      },
    },
  };
}

export function compareSummary(r) {
  const errs = [r.you, ...r.competitors]
    .filter((x) => x.errors.length || x.pageError)
    .map((x) => `- ${x.url}: ${[...x.errors, x.pageError && `the page answered ${x.pageError} to a browser request from this machine (bot protection or downtime), so its page values are not comparable`].filter(Boolean).join('; ')}`);
  const gapLines = r.gaps_where_competitors_lead.map((g) => {
    const who =
      g.metric === 'JSON-LD Types'
        ? g.leaders.map((l) => `${l.type} (${l.urls.map((u) => domainOf(u) || u).join(', ')})`).join(', ')
        : g.leaders.map((l) => `${domainOf(l.url) || l.url}: ${l.value}`).join(', ');
    return `- **${g.metric}**: you ${g.you}; ahead: ${who}. Fix: ${g.fix}`;
  });
  return [
    `GEO readiness comparison for ${r.you.url} against ${r.competitors.length} competitor${r.competitors.length === 1 ? '' : 's'}`,
    '',
    r.table,
    '',
    gapLines.length ? `Where competitors lead (${gapLines.length}):\n${gapLines.join('\n')}` : 'No competitor leads you on these measured items.',
    ...(errs.length ? ['', 'Could not measure:', ...errs] : []),
    '',
    ...r.notes.map((n) => `Note: ${n}`),
    '',
    `Next step: ${r.nextStep.text} ${r.nextStep.url}`,
  ].join('\n');
}
