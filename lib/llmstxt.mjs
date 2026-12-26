// wren_generate_llms_txt: draft a spec-shaped /llms.txt (https://llmstxt.org) from the site's own pages.
// Reads robots.txt -> sitemap (first child only for an index) or, with no sitemap, the homepage links. Every URL,
// including sitemap URLs from robots.txt, child sitemaps and every <loc>, is checked by the SSRF policy before any
// request, and only pages on the site's own host are fetched. Titles and descriptions come from the pages as written.

import { safeFetch, validateUrl } from './net.mjs';
import { parseRobots } from './robots.mjs';
import { attr, decodeEntities, pageMeta } from './html.mjs';
import { mapLimit } from './compare.mjs';
import { VERSION, BROWSER_UA, TOOL_UA, NEXT_STEP, FREE_TOOL_PRICING_URL } from './version.mjs';

export const DEFAULT_MAX_PAGES = 12;
export const MAX_PAGES = 20;
const PAGE_CONCURRENCY = 4;
const PAGE_TIMEOUT_MS = 8_000;
const MAX_LOCS = 2_000; // <loc> entries read from one sitemap
const SPARE = 5; // extra candidates fetched to cover 404s and noindex pages

// First path segment (after an optional locale like /en or /en-gb) that marks a non-content page.
const EXCLUDED = new Set([
  'admin', 'login', 'log-in', 'signin', 'sign-in', 'signup', 'sign-up', 'register', 'logout', 'app', 'api', 'dashboard',
  'account', 'cart', 'checkout', 'privacy', 'privacy-policy', 'terms', 'terms-of-service', 'tos', 'cookies',
  'cookie-policy', 'legal', 'wp-admin', 'wp-login.php', 'wp-json', 'cdn-cgi', 'search', 'tag', 'tags', 'author', 'feed',
]);
const FILE_EXT = /\.(xml|txt|json|pdf|zip|gz|jpe?g|png|gif|webp|avif|svg|ico|css|js|mjs|mp4|mp3|webm|woff2?)$/i;
const LOCALE = /^[a-z]{2}(-[a-z]{2})?$/i;

const sameSite = (a, b) => a.replace(/^www\./, '') === b.replace(/^www\./, '');
const norm = (u) => (u.pathname === '/' ? u.origin + '/' : u.origin + u.pathname.replace(/\/+$/, ''));
const key = (u) => norm(u).replace('://www.', '://');
const seg = (s) => {
  try {
    return decodeURIComponent(s).toLowerCase();
  } catch {
    return s.toLowerCase();
  }
};

/** Why a same-host URL is not a content page, or null when it is. */
export function exclusionReason(u) {
  if (u.search) return 'query string';
  if (FILE_EXT.test(u.pathname)) return 'file, not a page';
  const segs = u.pathname.split('/').filter(Boolean).map(seg);
  const first = segs[0] && LOCALE.test(segs[0]) && segs.length > 1 ? segs[1] : segs[0];
  if (first && EXCLUDED.has(first)) return `non-content path (/${first})`;
  return null;
}

/** Every <loc> in a sitemap body (decoded, CDATA-aware), up to MAX_LOCS. */
export function sitemapLocs(xml) {
  const out = [];
  const re = /<loc>\s*(?:<!\[CDATA\[)?\s*([\s\S]*?)\s*(?:\]\]>)?\s*<\/loc>/gi;
  let m;
  while ((m = re.exec(String(xml || ''))) && out.length < MAX_LOCS) out.push(decodeEntities(m[1].trim()));
  return out;
}

function siteNameFrom(html, title, host) {
  for (const tag of String(html || '').match(/<meta\b[^>]*>/gi) || []) {
    const key = (attr(tag, 'property') || attr(tag, 'name') || '').toLowerCase();
    if (key === 'og:site_name' || key === 'application-name') {
      const v = (attr(tag, 'content') || '').trim();
      if (v) return v;
    }
  }
  if (title) {
    const parts = title.split(/\s+[|·•–—-]\s+/).map((s) => s.trim()).filter(Boolean);
    if (parts.length > 1) return parts.reduce((a, b) => (b.length < a.length ? b : a));
    return title;
  }
  return host.replace(/^www\./, '');
}

const oneLine = (s, max) => {
  const t = String(s || '').replace(/\s+/g, ' ').trim();
  return [...t].length > max ? [...t].slice(0, max - 1).join('').trimEnd() + '…' : t;
};
const mdText = (s) => s.replace(/([[\]])/g, '\\$1');

function cleanTitle(title, siteName) {
  let t = oneLine(title || '', 120);
  if (siteName && t !== siteName) {
    const name = siteName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const cut = t.replace(new RegExp(`\\s+[|·•–—-]\\s+${name}$`, 'i'), '').replace(new RegExp(`^${name}\\s+[|·•–—-]\\s+`, 'i'), '').trim();
    if (cut) t = cut;
  }
  return t;
}

function sectionFor(u) {
  const segs = u.pathname.split('/').filter(Boolean).map((s) => s.toLowerCase());
  const first = segs[0] && LOCALE.test(segs[0]) && segs.length > 1 ? segs[1] : segs[0];
  if (['blog', 'posts', 'post', 'articles', 'article', 'news', 'insights', 'stories'].includes(first)) return 'Blog';
  if (['docs', 'doc', 'documentation', 'guides', 'guide', 'help', 'learn', 'kb', 'support', 'faq', 'resources'].includes(first)) return 'Docs';
  return 'Pages';
}

/** Build the llms.txt text from the homepage data and the included pages. */
export function renderLlmsTxt({ siteName, summary, pages }) {
  const out = [`# ${oneLine(siteName, 100)}`, ''];
  if (summary) out.push(`> ${oneLine(summary, 300)}`, '');
  const groups = new Map();
  for (const p of pages) groups.set(p.section, [...(groups.get(p.section) || []), p]);
  for (const section of ['Pages', 'Docs', 'Blog']) {
    const list = groups.get(section);
    if (!list?.length) continue;
    out.push(`## ${section}`, '');
    for (const p of list) out.push(`- [${mdText(p.title || p.url)}](${p.url})${p.description ? `: ${oneLine(p.description, 200)}` : ''}`);
    out.push('');
  }
  return out.join('\n').trimEnd() + '\n';
}

export async function generateLlmsTxt(input, { fetcher = safeFetch, maxPages, timeoutMs = PAGE_TIMEOUT_MS } = {}) {
  let limit = DEFAULT_MAX_PAGES;
  if (maxPages !== undefined && maxPages !== null) {
    if (!Number.isInteger(maxPages) || maxPages < 1 || maxPages > MAX_PAGES) return { ok: false, error: `"maxPages" must be a whole number from 1 to ${MAX_PAGES}.` };
    limit = maxPages;
  }
  let start;
  try {
    start = validateUrl(input);
  } catch (e) {
    return { ok: false, error: e.message, blocked: true };
  }
  const f = (url, o = {}) => fetcher(url, { timeoutMs, ...o });
  const skipped = [];
  const skip = (url, reason) => skipped.push({ url: String(url).slice(0, 300), reason });

  // 1. homepage
  const homeUrl = start.origin + '/';
  const home = await f(homeUrl, { ua: BROWSER_UA });
  if (home.blocked) return { ok: false, error: home.error, blocked: true };
  if (!home.ok || home.status >= 400) return { ok: false, error: `The homepage ${homeUrl} answered ${home.status || home.error}.` };
  const finalHome = new URL(home.url || homeUrl);
  const host = finalHome.hostname;
  const origin = finalHome.origin;
  const homeMeta = pageMeta(home.body);

  /** SSRF check + same-host + content filter for one candidate URL; returns a URL or null (and records why). */
  const candidate = (raw, base) => {
    let u;
    try {
      u = validateUrl(new URL(raw, base).href);
    } catch (e) {
      skip(raw, `refused: ${e.message}`);
      return null;
    }
    if (!sameSite(u.hostname, host)) return skip(u.href, 'another host'), null;
    const why = exclusionReason(u);
    if (why) return skip(u.href, why), null;
    return u;
  };

  // 2. robots.txt -> sitemap (or /sitemap.xml)
  const robots = await f(origin + '/robots.txt', { ua: TOOL_UA, headers: { accept: 'text/plain,*/*;q=0.5' } });
  const robotsSitemaps = robots.ok && robots.status === 200 ? parseRobots(robots.body).sitemaps : [];
  const sitemapInfo = { url: null, fromRobots: false, kind: null, child: null, locs: 0, refused: [] };
  const fetchSitemap = async (raw) => {
    let u;
    try {
      u = validateUrl(String(raw));
    } catch (e) {
      sitemapInfo.refused.push({ url: String(raw).slice(0, 300), reason: e.message });
      return null;
    }
    const r = await f(u.href, { ua: TOOL_UA, headers: { accept: 'application/xml,text/xml,*/*;q=0.5' } });
    if (r.blocked) {
      sitemapInfo.refused.push({ url: u.href, reason: r.error });
      return null;
    }
    return r.ok && r.status === 200 && /<(urlset|sitemapindex)\b/i.test(r.body) ? r.body : null;
  };
  let locs = [];
  for (const sm of [...robotsSitemaps.slice(0, 2), origin + '/sitemap.xml']) {
    const body = await fetchSitemap(sm);
    if (!body) continue;
    sitemapInfo.url = String(sm);
    sitemapInfo.fromRobots = robotsSitemaps.includes(sm);
    if (/<sitemapindex\b/i.test(body)) {
      sitemapInfo.kind = 'index';
      const child = sitemapLocs(body)[0];
      if (child) {
        sitemapInfo.child = child;
        const childBody = await fetchSitemap(child);
        if (childBody && /<urlset\b/i.test(childBody)) locs = sitemapLocs(childBody);
      }
    } else {
      sitemapInfo.kind = 'urlset';
      locs = sitemapLocs(body);
    }
    sitemapInfo.locs = locs.length;
    break;
  }

  // 3. no sitemap URLs -> links on the homepage
  let source = 'sitemap';
  if (!locs.length) {
    source = 'homepage links';
    for (const tag of String(home.body).match(/<a\b[^>]*>/gi) || []) {
      const href = attr(tag, 'href');
      if (href && !/^(#|mailto:|tel:|javascript:)/i.test(href.trim())) locs.push(href.trim());
      if (locs.length >= MAX_LOCS) break;
    }
  }

  const seen = new Set([key(finalHome)]);
  const cands = [];
  for (const raw of locs) {
    const u = candidate(raw, finalHome);
    if (!u) continue;
    const k = key(u);
    if (seen.has(k)) continue;
    seen.add(k);
    cands.push(u);
  }
  // Shallow pages first (pricing, features, about ...), then the sitemap order.
  const ranked = cands.map((u, i) => ({ u, i, depth: u.pathname.split('/').filter(Boolean).length })).sort((a, b) => a.depth - b.depth || a.i - b.i);
  const want = limit - 1;
  const toFetch = ranked.slice(0, want + SPARE).map((x) => x.u);
  const notFetched = Math.max(0, ranked.length - toFetch.length);

  // 4. fetch titles and descriptions (bounded)
  const fetched = await mapLimit(toFetch, PAGE_CONCURRENCY, async (u) => {
    const r = await f(u.href, { ua: BROWSER_UA });
    if (r.blocked) return { u, skip: `refused: ${r.error}` };
    if (!r.ok || r.status !== 200) return { u, skip: `HTTP ${r.status || r.error}` };
    const ctype = r.headers?.['content-type'] || '';
    if (ctype && !/html/i.test(ctype)) return { u, skip: `not HTML (${ctype.split(';')[0]})` };
    const finalU = new URL(r.url || u.href);
    if (!sameSite(finalU.hostname, host)) return { u, skip: 'redirects to another host' };
    const meta = pageMeta(r.body);
    if (/noindex/i.test(`${meta.robotsMeta || ''} ${r.headers?.['x-robots-tag'] || ''}`)) return { u, skip: 'noindex' };
    return { u: finalU, meta };
  });

  const siteName = siteNameFrom(home.body, homeMeta.title, host);
  const pages = [{ url: norm(finalHome), title: cleanTitle(homeMeta.title, siteName) || siteName, description: homeMeta.description || null, section: 'Pages' }];
  const included = new Set([key(finalHome)]);
  for (const x of fetched) {
    if (x.skip) {
      skip(x.u.href, x.skip);
      continue;
    }
    if (pages.length >= limit) {
      skip(x.u.href, 'over maxPages');
      continue;
    }
    if (included.has(key(x.u))) continue;
    included.add(key(x.u));
    pages.push({ url: norm(x.u), title: cleanTitle(x.meta.title, siteName) || x.u.pathname, description: x.meta.description || null, section: sectionFor(x.u) });
  }

  const llmsTxt = renderLlmsTxt({ siteName, summary: homeMeta.description, pages });
  const missingDescriptions = pages.filter((p) => !p.description).map((p) => p.url);
  const notes = [
    'Titles and descriptions are copied from each page as written; edit the summary line and the order before you publish.',
    'Commit it as public/llms.txt (or wherever your framework serves static files) so it answers at /llms.txt as text/plain or text/markdown.',
  ];
  if (!homeMeta.description) notes.push('The homepage has no meta description, so the "> summary" line is missing; add one sentence about what the site offers.');
  if (missingDescriptions.length) notes.push(`${missingDescriptions.length} page(s) have no meta description; their lines have no ": description" part.`);
  if (source !== 'sitemap') notes.push('No readable sitemap was found, so pages were taken from the links on the homepage.');
  if (notFetched) notes.push(`${notFetched} more candidate page(s) were not read (limit maxPages=${limit}).`);
  if (sitemapInfo.refused.length) notes.push(`${sitemapInfo.refused.length} sitemap URL(s) were refused by the safety policy (private, local or non-https address).`);

  return {
    ok: true,
    result: {
      tool: 'wren_generate_llms_txt',
      version: VERSION,
      url: start.href,
      origin,
      generatedAt: new Date().toISOString(),
      source,
      sitemap: sitemapInfo,
      siteName,
      maxPages: limit,
      llmsTxt,
      suggestedPath: 'public/llms.txt',
      pagesIncluded: pages,
      skippedCount: skipped.length + notFetched,
      skipped: skipped.slice(0, 50),
      missingDescriptions,
      notes,
      nextStep: { text: NEXT_STEP, url: FREE_TOOL_PRICING_URL },
    },
  };
}

export function llmsTxtSummary(r) {
  return [
    `Draft /llms.txt for ${r.origin}: ${r.pagesIncluded.length} page(s) from the ${r.source}, ${r.skippedCount} skipped, ${r.missingDescriptions.length} without a meta description.`,
    '',
    `Save as ${r.suggestedPath}:`,
    '',
    '```markdown',
    r.llmsTxt.trimEnd(),
    '```',
    '',
    ...r.notes.map((n) => `Note: ${n}`),
    ...(r.missingDescriptions.length ? ['', 'Pages without a meta description:', ...r.missingDescriptions.map((u) => `- ${u}`)] : []),
    '',
    `Next step: ${r.nextStep.text}`,
  ].join('\n');
}
