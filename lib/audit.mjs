// wren_audit_geo_page: an honest, transparent on-page checklist for one URL.
// Every point comes from something measured in the fetched HTML or headers; the weights are shown in the output.

import { safeFetch, validateUrl } from './net.mjs';
import { countWords, extractJsonLd, pageMeta } from './html.mjs';
import { VERSION, BROWSER_UA, TOOL_UA, NEXT_STEP, FREE_TOOL_PRICING_URL } from './version.mjs';

export const HTML_CUTOFF_BYTES = 2 * 1024 * 1024;

/**
 * The checklist. Weights add up to 100. Thresholds are Wren GEO's working rules of thumb for pages meant to be
 * quoted by ChatGPT, not rules published by OpenAI; the output says so.
 */
export const CHECKLIST = [
  { id: 'http-200', weight: 15, label: 'Page answers HTTP 200' },
  { id: 'indexable', weight: 15, label: 'No noindex in meta robots or X-Robots-Tag' },
  { id: 'words', weight: 15, label: 'At least 300 words in the HTML with JavaScript off' },
  { id: 'html-size', weight: 5, label: 'HTML under the 2 MB crawler cutoff' },
  { id: 'title', weight: 10, label: 'Title present, 10-65 characters' },
  { id: 'description', weight: 10, label: 'Meta description present, 50-160 characters' },
  { id: 'canonical', weight: 5, label: 'Canonical URL present and on the same site' },
  { id: 'h1', weight: 10, label: 'Exactly one H1' },
  { id: 'h2', weight: 5, label: 'At least two H2 sections' },
  { id: 'json-ld', weight: 5, label: 'Valid JSON-LD with at least one @type' },
  { id: 'llms-txt', weight: 5, label: '/llms.txt reachable on the origin' },
];

export async function auditGeoPage(input, { fetcher = safeFetch, timeoutMs, checkMarkdown = true } = {}) {
  let start;
  try {
    start = validateUrl(input);
  } catch (e) {
    return { ok: false, error: e.message, blocked: true };
  }
  const f = (url, o = {}) => fetcher(url, { timeoutMs, ...o });
  const page = await f(start.href, { ua: BROWSER_UA });
  if (page.blocked) return { ok: false, error: page.error, blocked: true };

  const origin = new URL(page.url || start.href).origin;
  const [llms, md] = await Promise.all([
    f(origin + '/llms.txt', { ua: TOOL_UA, headers: { accept: 'text/plain,text/markdown,*/*;q=0.5' } }),
    checkMarkdown && page.ok && page.status < 400 ? f(page.url, { ua: TOOL_UA, headers: { accept: 'text/markdown' } }) : Promise.resolve(null),
  ]);

  const items = [];
  const score = (id, earned, status, detail, fix = null) => {
    const c = CHECKLIST.find((x) => x.id === id);
    items.push({ id, label: c.label, weight: c.weight, earned: Math.round(earned), status, detail, fix });
  };

  const fetched = page.ok && page.status === 200;
  const ctype = page.headers?.['content-type'] || '';
  const isHtml = !ctype || /html|xml/i.test(ctype);
  const html = fetched && isHtml ? page.body : '';
  const meta = pageMeta(html);
  const ld = extractJsonLd(html);
  const words = countWords(html);
  const xRobots = page.headers?.['x-robots-tag'] || null;
  const noindex = /noindex|(^|[\s,:])none\b/i.test(`${meta.robotsMeta || ''} ${xRobots || ''}`);
  const h1s = meta.headings.filter((h) => h.level === 1);
  const h2s = meta.headings.filter((h) => h.level === 2);

  // 1. HTTP
  if (fetched) score('http-200', 15, 'pass', `HTTP 200${page.redirects?.length ? ` after ${page.redirects.length} redirect(s)` : ''}.`);
  else
    score('http-200', 0, 'fail', `Got ${page.status || page.error}.`, page.status >= 400 || !page.ok ? 'Make the URL answer 200 to a plain GET with no login, cookie wall or bot challenge.' : 'Serve the page itself with 200.');

  // 2. indexable
  if (!fetched) score('indexable', 0, 'fail', 'Not measured: the page did not load.');
  else if (noindex) score('indexable', 0, 'fail', `noindex found (${[meta.robotsMeta, xRobots].filter(Boolean).join(' / ')}).`, 'Remove noindex from <meta name="robots"> and the X-Robots-Tag header if this page should appear in AI answers.');
  else score('indexable', 15, 'pass', 'No noindex directive.');

  // 3. words
  if (!fetched) score('words', 0, 'fail', 'Not measured.');
  else if (words >= 300) score('words', 15, 'pass', `${words} words with JavaScript off.`);
  else if (words >= 50) score('words', 7, 'warn', `${words} words with JavaScript off (thin).`, 'Add a direct answer in the first paragraph plus the facts a buyer needs (price, who it is for, limits), rendered in the HTML.');
  else score('words', 0, 'fail', `${words} words with JavaScript off: crawlers that do not run JavaScript see an almost empty page.`, 'Render the main content on the server (SSR or static HTML) instead of only in client-side JavaScript.');

  // 4. size
  const bytes = page.bytes || 0;
  if (!fetched) score('html-size', 0, 'fail', 'Not measured.');
  else if (page.truncated || bytes > HTML_CUTOFF_BYTES)
    score('html-size', 0, 'fail', `${page.truncated ? 'More than 2.5 MB' : `${(bytes / 1048576).toFixed(2)} MB`} of HTML: crawlers may cut the page at 2 MB.`, 'Move inline scripts, base64 images and large JSON out of the HTML.');
  else score('html-size', 5, 'pass', `${(bytes / 1024).toFixed(0)} KB of HTML.`);

  // 5. title
  const tl = meta.title ? [...meta.title].length : 0;
  if (!meta.title) score('title', 0, 'fail', 'No <title>.', 'Add a title that names the topic and the product, 10-65 characters.');
  else if (tl < 10 || tl > 65) score('title', 5, 'warn', `Title is ${tl} characters: "${meta.title.slice(0, 90)}".`, tl < 10 ? 'Make the title more descriptive (10-65 characters).' : 'Shorten the title to 65 characters or fewer so it is not cut.');
  else score('title', 10, 'pass', `Title (${tl} chars): "${meta.title}".`);

  // 6. description
  const dl = meta.description ? [...meta.description].length : 0;
  if (!meta.description) score('description', 0, 'fail', 'No meta description.', 'Add a meta description of 50-160 characters that answers the page question in one sentence.');
  else if (dl < 50 || dl > 160) score('description', 5, 'warn', `Meta description is ${dl} characters.`, dl < 50 ? 'Expand the description to 50-160 characters.' : 'Trim the description to 160 characters or fewer.');
  else score('description', 10, 'pass', `Meta description (${dl} chars).`);

  // 7. canonical
  let canonicalAbs = null;
  try {
    canonicalAbs = meta.canonical ? new URL(meta.canonical, page.url || start.href).href : null;
  } catch {}
  if (!canonicalAbs) score('canonical', 0, 'warn', meta.canonical ? `Canonical is not a valid URL: ${meta.canonical}` : 'No canonical link.', 'Add <link rel="canonical" href="..."> with the preferred absolute URL of this page.');
  else if (new URL(canonicalAbs).hostname.replace(/^www\./, '') !== new URL(page.url || start.href).hostname.replace(/^www\./, ''))
    score('canonical', 2, 'warn', `Canonical points to another site: ${canonicalAbs}`, 'Point the canonical at this page unless the content really lives elsewhere.');
  else score('canonical', 5, 'pass', `Canonical: ${canonicalAbs}${canonicalAbs.replace(/\/$/, '') === (page.url || '').replace(/\/$/, '') ? ' (self)' : ''}.`);

  // 8. H1
  if (h1s.length === 1) score('h1', 10, 'pass', `One H1: "${h1s[0].text}".`);
  else if (h1s.length > 1) score('h1', 5, 'warn', `${h1s.length} H1 headings.`, 'Keep one H1 that states the page question or topic; turn the others into H2.');
  else score('h1', 0, 'fail', 'No H1 in the HTML.', 'Add one H1 that states the question or topic of the page.');

  // 9. H2
  if (h2s.length >= 2) score('h2', 5, 'pass', `${h2s.length} H2 sections.`);
  else score('h2', h2s.length ? 2 : 0, 'warn', `${h2s.length} H2 section(s).`, 'Split the content into H2 sections that each answer one sub-question.');

  // 10. JSON-LD
  if (ld.blocks && !ld.invalid && ld.types.length) score('json-ld', 5, 'pass', `${ld.blocks} block(s): ${ld.types.join(', ')}.`);
  else if (ld.blocks && (ld.invalid || !ld.types.length))
    score('json-ld', 2, 'warn', `${ld.blocks} block(s), ${ld.invalid} not valid JSON${ld.types.length ? `; types: ${ld.types.join(', ')}` : '; no @type'}.`, 'Fix the JSON-LD so every block parses and declares an @type (wren_generate_schema can produce one).');
  else score('json-ld', 0, 'warn', 'No JSON-LD.', 'Add JSON-LD that matches the page (Organization, SoftwareApplication, FAQPage, Article or LocalBusiness); wren_generate_schema can produce it.');

  // 11. llms.txt
  const llmsHtml = /text\/html/i.test(llms?.headers?.['content-type'] || '') || /^\s*<(!doctype|html)/i.test(llms?.body || '');
  const llmsFound = Boolean(llms?.ok && llms.status === 200 && !llmsHtml && llms.body.trim());
  if (llmsFound) score('llms-txt', 5, 'pass', `${origin}/llms.txt found (${llms.bytes} bytes).`);
  else score('llms-txt', 0, 'info', `${origin}/llms.txt not found (${llms?.status || llms?.error}${llmsHtml && llms?.status === 200 ? ', HTML soft 404' : ''}).`, 'Optional: publish /llms.txt, a short plain-text map of your most important pages.');

  const total = items.reduce((a, i) => a + i.earned, 0);
  const markdown = md
    ? { requested: true, status: md.status, contentType: md.headers?.['content-type'] || null, served: Boolean(md.ok && md.status === 200 && /text\/markdown/i.test(md.headers?.['content-type'] || '')) }
    : { requested: false };

  return {
    ok: true,
    result: {
      tool: 'wren_audit_geo_page',
      version: VERSION,
      url: start.href,
      finalUrl: page.url,
      checkedAt: new Date().toISOString(),
      score: total,
      scoreOutOf: 100,
      measured: {
        status: page.status,
        error: page.error,
        contentType: ctype || null,
        htmlBytes: bytes,
        htmlTruncatedAt2_5MB: Boolean(page.truncated),
        over2MBCutoff: Boolean(page.truncated || bytes > HTML_CUTOFF_BYTES),
        wordsNoJs: words,
        title: meta.title,
        titleLength: tl,
        metaDescription: meta.description,
        metaDescriptionLength: dl,
        canonical: canonicalAbs,
        robotsMeta: meta.robotsMeta,
        xRobotsTag: xRobots,
        noindex,
        lang: meta.lang,
        headings: meta.headings,
        jsonLd: ld,
        llmsTxt: { url: origin + '/llms.txt', status: llms?.status ?? null, found: llmsFound },
        markdownNegotiation: markdown,
      },
      checklist: items,
      fixes: items.filter((i) => i.fix).map((i) => i.fix),
      notes: [
        'The score is a plain sum of the checklist weights shown above. It measures page hygiene, not whether ChatGPT names you.',
        'Thresholds are Wren GEO rules of thumb for quotable pages, not rules published by OpenAI.',
        'Fetched once with a browser user agent from this machine; JavaScript was not run.',
        'Markdown negotiation (Accept: text/markdown) is reported for information only and does not change the score.',
      ],
      nextStep: { text: NEXT_STEP, url: FREE_TOOL_PRICING_URL },
    },
  };
}

const ICON = { pass: '[ok]', warn: '[warn]', fail: '[FAIL]', info: '[info]' };
export function auditSummary(r) {
  const m = r.measured;
  const outline = m.headings.slice(0, 15).map((h) => `${'  '.repeat(h.level - 1)}H${h.level} ${h.text}`);
  return [
    `GEO page audit for ${r.finalUrl || r.url}: ${r.score}/100 (checklist sum, weights shown)`,
    '',
    ...r.checklist.map((i) => `${ICON[i.status]} ${i.earned}/${i.weight}  ${i.label}: ${i.detail}`),
    '',
    `Markdown for agents: ${m.markdownNegotiation.requested ? (m.markdownNegotiation.served ? 'served for Accept: text/markdown' : `not served (got ${m.markdownNegotiation.contentType || m.markdownNegotiation.status || 'nothing'})`) : 'not checked'}.`,
    outline.length ? `Heading outline:\n${outline.join('\n')}${m.headings.length > 15 ? `\n  ... ${m.headings.length - 15} more` : ''}` : 'Heading outline: no H1-H3 found.',
    '',
    r.fixes.length ? `Fixes, in checklist order:\n${r.fixes.map((x, i) => `${i + 1}. ${x}`).join('\n')}` : 'No fixes on this checklist.',
    '',
    `Next step: ${r.nextStep.text}`,
  ].join('\n');
}
