// Zero-dependency tests: `node test.mjs`. No internet and no real API key needed:
//  - unit tests for the SSRF policy, safeFetch (against a local server with a test-only policy), the five local tools
//    (with an injected fake fetcher), the JSON-LD generator, the prompts and the locked account-tool answer
//  - wren_audit_local_repo against Next.js, Astro, Cloudflare Workers and Vite fixtures in os.tmpdir() (removed afterwards),
//    including planted .env / .dev.vars / .secrets files that must never be read or named
//  - end-to-end tests that spawn the real server process, with and without WREN_API_KEY, against a local mock
//    Streamable HTTP MCP server
import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { resolveEndpoint, sseMessages, VERSION } from './bin/wren-mcp-proxy.mjs';
import { isBlockedAddress, validateUrl, safeFetch, MAX_BYTES } from './lib/net.mjs';
import { checkAiCrawlers, detectWaf } from './lib/crawlers.mjs';
import { auditGeoPage, CHECKLIST } from './lib/audit.mjs';
import { generateSchema } from './lib/schema.mjs';
import { callLocalTool, LOCAL_TOOLS } from './lib/tools.mjs';
import { parseRobots, rulesFor, isAllowed } from './lib/robots.mjs';
import { compareCompetitors, compareSummary, mapLimit } from './lib/compare.mjs';
import { generateLlmsTxt, llmsTxtSummary } from './lib/llmstxt.mjs';
import { PROMPTS, getPrompt } from './lib/prompts.mjs';
import { LOCKED_ACCOUNT_TOOLS, lockedToolResult } from './lib/account-tools.mjs';
import { domainOf } from './lib/version.mjs';
import { auditLocalRepo, repoAuditSummary, isSensitivePath, llmsTxtSpec, MAX_FILES, MAX_FILE_BYTES, REPO_AUDIT_CTA_URL } from './lib/repo-audit.mjs';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, mkdir, writeFile, rm, symlink, realpath, stat } from 'node:fs/promises';

let passed = 0;
let failed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}\n     ${String(e.stack).split('\n').slice(0, 4).join('\n     ')}`);
  }
}

// ============================================================ SSRF policy

await test('version is 1.3.0 everywhere', async () => {
  const { readFile } = await import('node:fs/promises');
  const pkg = JSON.parse(await readFile(new URL('./package.json', import.meta.url), 'utf8'));
  assert.equal(VERSION, '1.3.0');
  assert.equal(pkg.version, VERSION);
  assert.deepEqual(pkg.dependencies || {}, {});
  for (const f of ['bin/', 'lib/', 'README.md', 'LICENSE', 'smithery.yaml']) assert.ok(pkg.files.includes(f), f);
});

await test('isBlockedAddress: private, loopback, link-local, metadata, ULA, mapped IPv4 are blocked', () => {
  const blocked = [
    '127.0.0.1', '127.255.1.2', '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '0.0.0.0',
    '100.64.0.1', '224.0.0.1', '255.255.255.255', '::1', '::', 'fd00::1', 'fc00::abcd', 'fe80::1', 'fe80::1%en0', 'ff02::1',
    '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254', '64:ff9b::a00:1', '2002:c0a8:0101::1', 'not-an-ip',
  ];
  for (const ip of blocked) assert.equal(isBlockedAddress(ip), true, ip);
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '192.169.0.1', '2606:4700:4700::1111', '::ffff:8.8.8.8']) assert.equal(isBlockedAddress(ip), false, ip);
});

await test('validateUrl: rejects localhost, private IPs, metadata, non-https schemes, credentials', () => {
  const bad = [
    'https://localhost/', 'https://LOCALHOST:8443/x', 'https://app.localhost/', 'https://printer.local/', 'https://db.internal/',
    'https://127.0.0.1/', 'https://169.254.169.254/latest/meta-data/', 'https://10.0.0.1/', 'https://192.168.1.1/', 'https://172.16.5.4/',
    'https://0.0.0.0/', 'https://[::1]/', 'https://[fd12::1]/', 'https://[fe80::1]/', 'https://[::ffff:127.0.0.1]/',
    'https://2130706433/', 'https://0x7f000001/', 'https://017700000001/', 'https://intranet/',
    'http://example.com/', 'ftp://example.com/', 'file:///etc/passwd', 'gopher://example.com/', 'javascript:alert(1)', 'data:text/html,hi',
    'https://user:pass@example.com/', '', 'https://',
  ];
  for (const u of bad) assert.throws(() => validateUrl(u), /./, u);
  assert.equal(validateUrl('example.com/a#frag').href, 'https://example.com/a');
  assert.equal(validateUrl('https://8.8.8.8/').hostname, '8.8.8.8');
});

await test('safeFetch: never throws, reports blocked URLs without any network call', async () => {
  for (const u of ['https://localhost/', 'https://127.0.0.1/', 'https://169.254.169.254/', 'https://10.0.0.1/', 'https://192.168.1.1/', 'http://example.com/']) {
    const r = await safeFetch(u);
    assert.equal(r.ok, false, u);
    assert.equal(r.blocked, true, u);
  }
});

await test('safeFetch: a public hostname that resolves to a private address is refused at connect time', async () => {
  const lookupImpl = (host, _opts, cb) => cb(null, [{ address: host.startsWith('meta') ? '169.254.169.254' : '10.0.0.7', family: 4 }]);
  for (const host of ['evil.example.com', 'metadata.example.com']) {
    const r = await safeFetch(`https://${host}/`, { lookupImpl, timeoutMs: 2000 });
    assert.equal(r.ok, false);
    assert.equal(r.blocked, true, r.error);
    assert.match(r.error, /private or reserved/);
  }
  const v6 = (_host, _opts, cb) => cb(null, [{ address: '93.184.216.34', family: 4 }, { address: '::1', family: 6 }]);
  const r = await safeFetch('https://mixed.example.com/', { lookupImpl: v6, timeoutMs: 2000 });
  assert.equal(r.blocked, true, 'one bad answer is enough to refuse');
});

// Local server for the transport tests. Only reachable through a test-only policy (http + 127.0.0.1).
const big = 'x'.repeat(3 * 1024 * 1024);
const site = http.createServer((req, res) => {
  if (req.url === '/ok') return res.writeHead(200, { 'content-type': 'text/html' }).end('<h1>hi</h1>');
  if (req.url === '/gzip') return res.writeHead(200, { 'content-encoding': 'gzip', 'content-type': 'text/html' }).end(zlib.gzipSync('<p>zipped</p>'));
  if (req.url === '/big') return res.writeHead(200, { 'content-type': 'text/html' }).end(big);
  if (req.url === '/bomb') return res.writeHead(200, { 'content-encoding': 'gzip' }).end(zlib.gzipSync(Buffer.alloc(20 * 1024 * 1024)));
  if (req.url === '/hang') return; // never answers
  if (req.url === '/to-ok') return res.writeHead(301, { location: '/ok' }).end();
  if (req.url === '/to-metadata') return res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' }).end();
  if (req.url === '/to-private') return res.writeHead(302, { location: 'http://10.0.0.1/' }).end();
  if (req.url === '/to-localhost') return res.writeHead(302, { location: 'http://localhost/' }).end();
  if (req.url === '/loop') return res.writeHead(302, { location: '/loop' }).end();
  res.writeHead(404).end('nope');
});
await new Promise((r) => site.listen(0, '127.0.0.1', r));
const SITE = `http://127.0.0.1:${site.address().port}`;
const TEST_POLICY = { protocols: ['http:'], isBlocked: (ip) => ip !== '127.0.0.1' && isBlockedAddress(ip) };

await test('safeFetch transport: 200, gzip, relative redirect', async () => {
  const a = await safeFetch(`${SITE}/ok`, TEST_POLICY);
  assert.equal(a.status, 200);
  assert.equal(a.body, '<h1>hi</h1>');
  const b = await safeFetch(`${SITE}/gzip`, TEST_POLICY);
  assert.equal(b.body, '<p>zipped</p>');
  const c = await safeFetch(`${SITE}/to-ok`, TEST_POLICY);
  assert.equal(c.status, 200);
  assert.equal(c.redirects.length, 1);
  assert.equal(c.url, `${SITE}/ok`);
});

await test('safeFetch transport: 2.5 MB cap (plain and decompressed), timeout, redirect limit', async () => {
  const a = await safeFetch(`${SITE}/big`, TEST_POLICY);
  assert.equal(a.truncated, true);
  assert.equal(a.bytes, MAX_BYTES);
  assert.ok(MAX_BYTES <= 2.5 * 1024 * 1024);
  const b = await safeFetch(`${SITE}/bomb`, TEST_POLICY);
  assert.equal(b.truncated, true);
  assert.equal(b.bytes, MAX_BYTES);
  const t0 = Date.now();
  const c = await safeFetch(`${SITE}/hang`, { ...TEST_POLICY, timeoutMs: 1000 });
  assert.equal(c.error, 'timeout');
  assert.ok(Date.now() - t0 < 3000);
  const d = await safeFetch(`${SITE}/loop`, TEST_POLICY);
  assert.match(d.error, /too many redirects/);
});

await test('safeFetch transport: redirects to metadata, private IPs and localhost are refused', async () => {
  for (const p of ['/to-metadata', '/to-private', '/to-localhost']) {
    const r = await safeFetch(`${SITE}${p}`, TEST_POLICY);
    assert.equal(r.ok, false, p);
    assert.equal(r.blocked, true, p);
    assert.match(r.error, /redirect to a refused URL/);
  }
});

// ============================================================ fake web for the tools

/** A fake fetcher with the same contract as safeFetch, routed by URL and user agent. */
function fakeWeb(routes) {
  const calls = [];
  const fetcher = async (url, opts = {}) => {
    calls.push({ url: String(url), ua: opts.ua || '', accept: opts.headers?.accept || '' });
    let u;
    try {
      u = validateUrl(String(url));
    } catch (e) {
      return { ok: false, status: null, url: null, headers: {}, body: '', bytes: 0, truncated: false, redirects: [], error: e.message, blocked: true };
    }
    const route = routes[u.href] || routes[u.href.replace(/\/$/, '')];
    const r = typeof route === 'function' ? route(opts) : route;
    if (!r) return { ok: true, status: 404, url: u.href, headers: { 'content-type': 'text/html' }, body: '<html>404</html>', bytes: 16, truncated: false, redirects: [], error: null, blocked: false };
    if (r.error) return { ok: false, status: null, url: u.href, headers: {}, body: '', bytes: 0, truncated: false, redirects: [], error: r.error, blocked: false };
    const body = r.body ?? '';
    return { ok: true, status: r.status ?? 200, url: r.url || u.href, headers: r.headers || {}, body, bytes: r.bytes ?? Buffer.byteLength(body), truncated: Boolean(r.truncated), redirects: r.redirects || [], error: null, blocked: false };
  };
  return { fetcher, calls };
}

const words = (n) => Array.from({ length: n }, (_, i) => `word${i}`).join(' ');
const GOOD_HTML = `<!doctype html><html lang="en"><head>
<title>Acme invoicing for UK freelancers</title>
<meta name="description" content="Acme sends VAT-ready invoices for UK freelancers in two minutes, with Stripe and bank payments built in.">
<link rel="canonical" href="https://shop.example.test/pricing">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"SoftwareApplication","name":"Acme","offers":{"@type":"Offer","price":"9","priceCurrency":"GBP"}}</script>
</head><body><h1>Acme pricing</h1><h2>Plans</h2><p>${words(400)}</p><h2>FAQ</h2><h3>Can I cancel?</h3><p>Yes.</p></body></html>`;

await test('robots parser: groups, sitemaps, longest match, Allow wins ties', () => {
  const { groups, sitemaps } = parseRobots('User-agent: GPTBot\nUser-agent: CCBot\nDisallow: /\n\nUser-agent: *\nDisallow: /admin\nAllow: /admin/public\nSitemap: https://x.test/s.xml');
  assert.equal(groups.length, 2);
  assert.deepEqual(sitemaps, ['https://x.test/s.xml']);
  assert.equal(isAllowed(rulesFor(groups, 'GPTBot').rules, '/').allowed, false);
  assert.equal(isAllowed(rulesFor(groups, 'CCBot').rules, '/x').allowed, false);
  assert.equal(isAllowed(rulesFor(groups, 'OAI-SearchBot').rules, '/admin/public/a').allowed, true);
  assert.equal(isAllowed(rulesFor(groups, 'OAI-SearchBot').rules, '/admin/x').allowed, false);
});

await test('wren_check_ai_crawlers: robots rules, live 403 + WAF, llms.txt, sitemap from robots', async () => {
  const { fetcher, calls } = fakeWeb({
    'https://shop.example.test/robots.txt': {
      headers: { 'content-type': 'text/plain' },
      body: 'User-agent: GPTBot\nDisallow: /\n\nUser-agent: ClaudeBot\nDisallow: /pricing\n\nUser-agent: *\nAllow: /\nSitemap: https://shop.example.test/sm.xml\n',
    },
    'https://shop.example.test/pricing': (o) =>
      /ChatGPT-User/.test(o.ua)
        ? { status: 403, headers: { server: 'cloudflare', 'cf-mitigated': 'challenge' }, body: '<title>Just a moment...</title>' }
        : { headers: { 'content-type': 'text/html' }, body: GOOD_HTML },
    'https://shop.example.test/llms.txt': { headers: { 'content-type': 'text/plain' }, body: '# Acme\n> Invoicing for UK freelancers\n' },
    'https://shop.example.test/sm.xml': { headers: { 'content-type': 'application/xml' }, body: '<urlset><url><loc>https://shop.example.test/</loc></url><url><loc>https://shop.example.test/pricing</loc></url></urlset>' },
  });
  const r = await checkAiCrawlers('shop.example.test/pricing', { fetcher });
  assert.equal(r.ok, true);
  const x = r.result;
  const bot = (n) => x.bots.find((b) => b.bot === n);
  assert.equal(x.chatgptReady, false, 'ChatGPT-User is blocked live');
  assert.equal(bot('OAI-SearchBot').robotsAllowed, true);
  assert.equal(bot('OAI-SearchBot').liveStatus, 200);
  assert.equal(bot('ChatGPT-User').blockedByServer, true);
  assert.equal(bot('ChatGPT-User').waf, 'Cloudflare challenge');
  assert.equal(bot('GPTBot').robotsAllowed, false);
  assert.equal(bot('GPTBot').robotsRule, 'Disallow: /');
  assert.equal(bot('ClaudeBot').robotsAllowed, false);
  assert.equal(bot('ClaudeBot').liveTested, false);
  for (const n of ['PerplexityBot', 'Google-Extended', 'Applebot-Extended', 'CCBot']) assert.equal(bot(n).robotsAllowed, true, n);
  assert.equal(x.checks.find((c) => c.id === 'bot:ChatGPT-User').status, 'fail');
  assert.equal(x.checks.find((c) => c.id === 'bot:GPTBot').status, 'warn');
  assert.equal(x.llmsTxt.found, true);
  assert.equal(x.sitemap.found, true);
  assert.equal(x.sitemap.fromRobots, true);
  assert.equal(x.sitemap.locCount, 2);
  assert.match(x.nextStep.text, /\$1 for 24 hours.*\$29 Starter.*\$49 Pro/);
  assert.equal(x.nextStep.url, 'https://wrengeo.com/pricing?utm_source=mcp&utm_medium=free_tool&utm_campaign=wren-geo-mcp');
  assert.match(x.nextStep.text, /utm_medium=free_tool/);
  assert.ok(calls.some((c) => /OAI-SearchBot/.test(c.ua)));
});

await test('wren_check_ai_crawlers: unreadable robots.txt, missing llms.txt and sitemap', async () => {
  const { fetcher } = fakeWeb({
    'https://down.example.test/robots.txt': { status: 503, body: 'down' },
    'https://down.example.test/': { headers: { 'content-type': 'text/html' }, body: GOOD_HTML },
  });
  const x = (await checkAiCrawlers('https://down.example.test/', { fetcher })).result;
  assert.equal(x.robots.mode, 'server-error');
  assert.equal(x.bots.find((b) => b.bot === 'OAI-SearchBot').robotsAllowed, false);
  assert.equal(x.chatgptReady, false);
  assert.equal(x.llmsTxt.found, false);
  assert.equal(x.sitemap.found, false);
});

await test('detectWaf: common fingerprints, nothing on a normal 200', () => {
  assert.equal(detectWaf({ ok: true, status: 200, headers: { server: 'cloudflare' }, body: 'hello' }), null);
  assert.equal(detectWaf({ ok: true, status: 403, headers: { server: 'cloudflare' }, body: 'Attention Required!' }), 'Cloudflare block');
  assert.equal(detectWaf({ ok: true, status: 403, headers: { 'x-sucuri-id': '1' }, body: '' }), 'Sucuri WAF');
  assert.equal(detectWaf({ ok: true, status: 403, headers: { server: 'AkamaiGHost' }, body: '' }), 'Akamai');
  assert.equal(detectWaf({ ok: true, status: 403, headers: {}, body: 'Please complete the CAPTCHA' }), 'bot wall (captcha / access denied page)');
});

await test('wren_audit_geo_page: a good page scores 100 with every item measured', async () => {
  const { fetcher, calls } = fakeWeb({
    'https://shop.example.test/pricing': (o) =>
      o.headers?.accept === 'text/markdown'
        ? { headers: { 'content-type': 'text/markdown; charset=utf-8' }, body: '# Acme pricing' }
        : { headers: { 'content-type': 'text/html' }, body: GOOD_HTML },
    'https://shop.example.test/llms.txt': { headers: { 'content-type': 'text/plain' }, body: '# Acme' },
  });
  const r = await auditGeoPage('https://shop.example.test/pricing', { fetcher });
  assert.equal(r.ok, true);
  const x = r.result;
  assert.equal(CHECKLIST.reduce((a, c) => a + c.weight, 0), 100);
  assert.equal(x.score, 100, JSON.stringify(x.checklist.filter((i) => i.earned < i.weight)));
  assert.equal(x.measured.title, 'Acme invoicing for UK freelancers');
  assert.equal(x.measured.canonical, 'https://shop.example.test/pricing');
  assert.deepEqual(x.measured.jsonLd.types, ['Offer', 'SoftwareApplication']);
  assert.deepEqual(x.measured.headings.map((h) => h.level), [1, 2, 2, 3]);
  assert.equal(x.measured.markdownNegotiation.served, true);
  assert.equal(x.measured.llmsTxt.found, true);
  assert.equal(x.measured.lang, 'en');
  assert.deepEqual(x.fixes, []);
  assert.ok(calls.some((c) => c.accept === 'text/markdown'));
});

await test('wren_audit_geo_page: JS shell, noindex header, oversized HTML, missing tags -> low score + fixes', async () => {
  const shell = '<html><head><title>App</title><meta name="robots" content="noindex"></head><body><div id="root"></div><script>' + 'x'.repeat(100) + '</script></body></html>';
  const { fetcher } = fakeWeb({
    'https://spa.example.test/': { headers: { 'content-type': 'text/html', 'x-robots-tag': 'noindex' }, body: shell, bytes: MAX_BYTES, truncated: true },
  });
  const x = (await auditGeoPage('https://spa.example.test/', { fetcher })).result;
  const item = (id) => x.checklist.find((i) => i.id === id);
  assert.equal(item('http-200').earned, 15);
  assert.equal(item('indexable').earned, 0);
  assert.equal(item('words').status, 'fail');
  assert.equal(item('html-size').earned, 0);
  assert.equal(x.measured.over2MBCutoff, true);
  assert.equal(item('title').earned, 5, 'present but under 10 chars');
  assert.equal(item('description').earned, 0);
  assert.equal(item('h1').earned, 0);
  assert.equal(item('json-ld').earned, 0);
  assert.equal(x.score, x.checklist.reduce((a, i) => a + i.earned, 0));
  assert.ok(x.score <= 25, `score ${x.score}`);
  assert.ok(x.fixes.length >= 6);
  assert.ok(x.fixes.some((f) => /server/.test(f)), 'suggests SSR for the JS shell');
});

await test('wren_audit_geo_page: 404 page scores 0 on the page items', async () => {
  const { fetcher } = fakeWeb({});
  const x = (await auditGeoPage('https://gone.example.test/missing', { fetcher })).result;
  assert.equal(x.checklist.find((i) => i.id === 'http-200').earned, 0);
  assert.equal(x.measured.status, 404);
  assert.equal(x.score, 0);
});

// ============================================================ JSON-LD generator

await test('wren_generate_schema: all five types build, deterministic, valid JSON', () => {
  const cases = {
    Organization: { name: 'Acme Ltd', url: 'https://acme.example', logo: 'https://acme.example/logo.png', description: 'Invoicing.', sameAs: ['https://www.linkedin.com/company/acme'] },
    SoftwareApplication: { name: 'Acme', description: 'Invoicing app', url: 'https://acme.example', applicationCategory: 'BusinessApplication', operatingSystem: 'Web', offers: { price: 9, priceCurrency: 'gbp' } },
    FAQPage: { questions: [{ question: 'Can I cancel?', answer: 'Yes, any time.' }, { question: 'Is VAT included?', answer: 'Prices exclude VAT.' }] },
    Article: { headline: 'How to invoice as a UK freelancer', author: 'Jane Doe', publisher: 'Acme', publisherLogo: 'https://acme.example/logo.png', datePublished: '2026-12-01', dateModified: '2026-12-20', image: 'https://acme.example/a.png', url: 'https://acme.example/blog/invoice' },
    LocalBusiness: { name: 'Bright Smile', businessType: 'Dentist', address: { streetAddress: '1 High St', addressLocality: 'Leeds', postalCode: 'LS1 1AA', addressCountry: 'GB' }, telephone: '+44 113 000 0000', url: 'https://bright.example', image: 'https://bright.example/p.jpg', openingHours: ['Mo-Fr 09:00-17:00'], geo: { latitude: 53.8, longitude: -1.55 } },
  };
  for (const [type, data] of Object.entries(cases)) {
    const a = generateSchema(type, data);
    const b = generateSchema(type, structuredClone(data));
    assert.equal(a.ok, true, type);
    assert.equal(a.valid, true, `${type}: ${JSON.stringify(a.notes)}`);
    assert.equal(a.snippet, b.snippet, `${type} deterministic`);
    assert.match(a.snippet, /^<script type="application\/ld\+json">\n[\s\S]+\n<\/script>$/);
    const parsed = JSON.parse(a.snippet.replace(/^<script[^>]*>|<\/script>$/g, ''));
    assert.equal(parsed['@context'], 'https://schema.org');
    assert.equal(a.notes.filter((n) => n.level === 'warning').length, 0, `${type}: ${JSON.stringify(a.notes)}`);
  }
  const sw = generateSchema('SoftwareApplication', cases.SoftwareApplication).jsonLd;
  assert.deepEqual(sw.offers, { '@type': 'Offer', price: '9', priceCurrency: 'GBP' });
  assert.equal(generateSchema('LocalBusiness', cases.LocalBusiness).jsonLd['@type'], 'Dentist');
  assert.equal(generateSchema('FAQPage', cases.FAQPage).jsonLd.mainEntity[1].acceptedAnswer.text, 'Prices exclude VAT.');
  assert.equal(generateSchema('Article', cases.Article).jsonLd.publisher.logo.url, 'https://acme.example/logo.png');
});

await test('wren_generate_schema: missing required/recommended fields, bad values, no invented data, script escape', () => {
  const org = generateSchema('Organization', { name: 'Acme' });
  assert.equal(org.valid, false);
  assert.ok(org.notes.some((n) => n.level === 'error' && n.field === 'url'));
  assert.ok(org.notes.some((n) => n.level === 'warning' && n.field === 'logo'));
  const sw = generateSchema('SoftwareApplication', { name: 'X', aggregateRating: { ratingValue: 5 }, offers: { price: 'free', priceCurrency: 'dollars' } });
  assert.equal(sw.jsonLd.aggregateRating, undefined, 'incomplete rating is dropped, not invented');
  assert.equal(sw.jsonLd.offers, undefined);
  assert.ok(sw.notes.filter((n) => n.level === 'error').length >= 2);
  const art = generateSchema('Article', { headline: 'H', datePublished: 'yesterday', url: 'not a url' });
  assert.ok(art.notes.some((n) => n.field === 'datePublished' && n.level === 'error'));
  assert.ok(art.notes.some((n) => n.field === 'url' && n.level === 'error'));
  const faq = generateSchema('FAQPage', { questions: [{ question: 'Q?', answer: '' }] });
  assert.equal(faq.valid, false);
  const xss = generateSchema('Organization', { name: '</script><script>alert(1)</script>', url: 'https://a.example' });
  assert.ok(!xss.snippet.slice(0, -9).includes('</script>'), 'value cannot close the script tag');
  assert.equal(xss.jsonLd.name, '</script><script>alert(1)</script>');
  const extra = generateSchema('Organization', { name: 'A', url: 'https://a.example', colour: 'blue' });
  assert.ok(extra.notes.some((n) => /colour/.test(n.message)));
  assert.equal(generateSchema('Product', {}).ok, false);
  assert.equal(generateSchema('Organization', 'nope').ok, false);
});

await test('callLocalTool: results are MCP CallToolResults; bad input -> isError, not a crash', async () => {
  const ok = await callLocalTool('wren_generate_schema', { type: 'FAQPage', data: { questions: [{ question: 'Q?', answer: 'A.' }] } });
  assert.equal(ok.isError, false);
  assert.match(ok.content[0].text, /application\/ld\+json/);
  assert.equal(ok.structuredContent.valid, true);
  for (const [n, a] of [
    ['wren_check_ai_crawlers', {}],
    ['wren_audit_geo_page', { url: 42 }],
    ['wren_generate_schema', { type: 'Nope', data: {} }],
    ['wren_audit_geo_page', { url: 'https://169.254.169.254/latest/meta-data/' }],
    ['wren_check_ai_crawlers', { url: 'file:///etc/passwd' }],
  ]) {
    const r = await callLocalTool(n, a);
    assert.equal(r.isError, true, `${n} ${JSON.stringify(a)}`);
  }
  assert.equal(LOCAL_TOOLS.length, 6);
});

// ============================================================ v1.2: compare competitors

const THIN_HTML = '<html><head><title>Weak Co</title></head><body><h1>Weak</h1><p>' + words(40) + '</p></body></html>';
const FAQ_HTML = GOOD_HTML.replace('"@type":"SoftwareApplication"', '"@type":"FAQPage"');
function compareWeb() {
  return fakeWeb({
    'https://weak.example.test/robots.txt': { headers: { 'content-type': 'text/plain' }, body: 'User-agent: OAI-SearchBot\nDisallow: /\n\nUser-agent: PerplexityBot\nDisallow: /\n' },
    'https://weak.example.test/': { headers: { 'content-type': 'text/html' }, body: THIN_HTML },
    'https://shop.example.test/robots.txt': { headers: { 'content-type': 'text/plain' }, body: 'User-agent: *\nAllow: /\n' },
    'https://shop.example.test/pricing': (o) =>
      o.headers?.accept === 'text/markdown' ? { headers: { 'content-type': 'text/markdown' }, body: '# Acme' } : { headers: { 'content-type': 'text/html' }, body: GOOD_HTML },
    'https://shop.example.test/llms.txt': { headers: { 'content-type': 'text/plain' }, body: '# Acme' },
    'https://faq.example.test/': { headers: { 'content-type': 'text/html' }, body: FAQ_HTML },
  });
}

await test('wren_compare_competitors: side-by-side table, gaps where competitors lead, UTM CTA', async () => {
  const { fetcher } = compareWeb();
  const r = await compareCompetitors('weak.example.test', ['https://shop.example.test/pricing', 'https://faq.example.test/'], { fetcher });
  assert.equal(r.ok, true, r.error);
  const x = r.result;
  assert.equal(x.you.domain, 'weak.example.test');
  assert.equal(x.competitors.length, 2);
  assert.equal(x.you.oaiSearchBot.ok, false);
  assert.match(x.you.oaiSearchBot.label, /robots\.txt/);
  assert.equal(x.you.perplexityBot.ok, false);
  assert.equal(x.competitors[0].score, 100);
  assert.equal(x.competitors[0].markdownTwin, true);
  assert.equal(x.competitors[0].llmsTxt, true);
  assert.ok(x.competitors[0].ssrWords >= 400);
  const head = x.table.split('\n')[0];
  for (const col of ['Score', 'OAI-SearchBot', 'PerplexityBot', 'llms.txt', 'Markdown Twin', 'SSR Words', 'JSON-LD Types']) assert.ok(head.includes(`| ${col} |`) || head.endsWith(`| ${col} |`), col);
  assert.equal(x.table.split('\n').length, 2 + 3, 'header, separator, 3 rows');
  assert.match(x.table, /\*\*You\*\*: weak\.example\.test/);
  const metrics = x.gaps_where_competitors_lead.map((g) => g.metric);
  assert.deepEqual(metrics, ['Score', 'OAI-SearchBot', 'PerplexityBot', 'llms.txt', 'Markdown Twin', 'SSR Words', 'JSON-LD Types']);
  const ld = x.gaps_where_competitors_lead.find((g) => g.metric === 'JSON-LD Types');
  assert.deepEqual(ld.leaders.map((l) => l.type).sort(), ['FAQPage', 'Offer', 'SoftwareApplication']);
  for (const g of x.gaps_where_competitors_lead) assert.ok(g.fix && g.leaders.length, g.metric);
  assert.equal(x.nextStep.url, 'https://wrengeo.com/start?utm_source=mcp&utm_medium=compare_tool&utm_campaign=wren-geo-mcp&url=weak.example.test');
  assert.match(x.nextStep.text, /ChatGPT only/);
  assert.match(x.nextStep.text, /\$1 for 24 hours.*\$29 Starter.*\$49 Pro/);
  const tool = await callLocalTool('wren_compare_competitors', { url: 'https://weak.example.test/', competitors: ['shop.example.test/pricing'] }, { fetcher });
  assert.equal(tool.isError, false);
  assert.match(tool.content[0].text, /\| Site \| Score \| OAI-SearchBot \|/);
  assert.match(tool.content[0].text, /Where competitors lead/);
  assert.match(tool.content[0].text, /utm_medium=compare_tool/);
  assert.equal(tool.structuredContent.gaps_where_competitors_lead.length > 0, true);
});

await test('wren_compare_competitors: no gaps when you lead; a site that cannot be read shows n/a', async () => {
  const { fetcher } = compareWeb();
  const x = (await compareCompetitors('https://shop.example.test/pricing', ['https://weak.example.test/', 'https://down.example.test/'], {
    fetcher: (u, o) => (String(u).startsWith('https://down.') ? Promise.resolve({ ok: false, status: null, url: String(u), headers: {}, body: '', bytes: 0, truncated: false, redirects: [], error: 'ECONNREFUSED', blocked: false }) : fetcher(u, o)),
  })).result;
  assert.deepEqual(x.gaps_where_competitors_lead, []);
  assert.equal(x.competitors[1].oaiSearchBot.ok, false);
  assert.match(compareSummary(x), /No competitor leads you/);
  assert.equal(x.competitors[1].pageLoaded, false);
  assert.match(x.table, /down\.example\.test \| 0\/100 \(page not loaded: ECONNREFUSED\)/);
  assert.match(compareSummary(x), /Could not measure:[\s\S]*down\.example\.test/);
});

await test('wren_compare_competitors: validation (empty, >3, not an array, duplicate, non-string)', async () => {
  const { fetcher, calls } = compareWeb();
  const cases = [
    [{ url: 'https://a.example.test', competitors: [] }, /1 to 3/],
    [{ url: 'https://a.example.test', competitors: ['https://b.example.test', 'https://c.example.test', 'https://d.example.test', 'https://e.example.test'] }, /Too many competitors: 4 given, at most 3/],
    [{ url: 'https://a.example.test', competitors: 'https://b.example.test' }, /array/],
    [{ url: 'https://a.example.test', competitors: ['https://a.example.test/'] }, /listed twice/],
    [{ url: 'https://a.example.test', competitors: [42] }, /URL string/],
    [{ competitors: ['https://b.example.test'] }, /Missing "url"/],
  ];
  for (const [args, re] of cases) {
    const r = await callLocalTool('wren_compare_competitors', args, { fetcher });
    assert.equal(r.isError, true, JSON.stringify(args));
    assert.match(r.content[0].text, re);
  }
  assert.equal(calls.length, 0, 'nothing fetched on invalid input');
});

await test('wren_compare_competitors: an SSRF competitor URL is refused before any request', async () => {
  for (const bad of ['https://169.254.169.254/latest/meta-data/', 'https://127.0.0.1/', 'http://shop.example.test/', 'https://localhost:8080/', 'https://[::ffff:10.0.0.1]/', 'file:///etc/passwd']) {
    const { fetcher, calls } = compareWeb();
    const r = await callLocalTool('wren_compare_competitors', { url: 'https://shop.example.test/pricing', competitors: ['https://weak.example.test/', bad] }, { fetcher });
    assert.equal(r.isError, true, bad);
    assert.match(r.content[0].text, /URL refused: competitor 2/, bad);
    assert.equal(calls.length, 0, `no fetch at all for ${bad}`);
  }
  const { fetcher, calls } = compareWeb();
  const r = await callLocalTool('wren_compare_competitors', { url: 'https://10.0.0.1/', competitors: ['https://shop.example.test/pricing'] }, { fetcher });
  assert.match(r.content[0].text, /URL refused: you/);
  assert.equal(calls.length, 0);
});

await test('mapLimit: bounded concurrency, order kept', async () => {
  let active = 0;
  let peak = 0;
  const out = await mapLimit([1, 2, 3, 4, 5, 6, 7], 3, async (n) => {
    active++;
    peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 5 + (7 - n)));
    active--;
    return n * 2;
  });
  assert.deepEqual(out, [2, 4, 6, 8, 10, 12, 14]);
  assert.equal(peak, 3);
});

// ============================================================ v1.2: llms.txt generator

const pageHtml = (title, desc) =>
  `<html><head><title>${title}</title>${desc ? `<meta name="description" content="${desc}">` : ''}</head><body><h1>${title}</h1></body></html>`;
function llmsWeb(extra = {}) {
  const A = 'https://acme.example.test';
  const urlset = (locs) => `<?xml version="1.0"?><urlset>${locs.map((l) => `<url><loc>${l}</loc></url>`).join('')}</urlset>`;
  const routes = {
    [`${A}/`]: { headers: { 'content-type': 'text/html' }, body: '<html><head><title>Acme | Invoicing for UK freelancers</title><meta property="og:site_name" content="Acme"><meta name="description" content="Acme sends VAT-ready invoices for UK freelancers."></head><body><a href="/pricing">Pricing</a></body></html>' },
    [`${A}/robots.txt`]: { headers: { 'content-type': 'text/plain' }, body: `User-agent: *\nAllow: /\nSitemap: ${A}/sitemap_index.xml\n` },
    [`${A}/sitemap_index.xml`]: { headers: { 'content-type': 'application/xml' }, body: `<sitemapindex><sitemap><loc>${A}/sitemap-pages.xml</loc></sitemap><sitemap><loc>${A}/sitemap-posts.xml</loc></sitemap></sitemapindex>` },
    [`${A}/sitemap-pages.xml`]: {
      headers: { 'content-type': 'application/xml' },
      body: urlset([
        `${A}/`, `${A}/blog/how-to-invoice`, `${A}/pricing`, `${A}/features`, `${A}/login`, `${A}/signup`, `${A}/app/dashboard`, `${A}/api/v1/users`,
        `${A}/privacy`, `${A}/terms`, `${A}/en/cookies`, `${A}/legal/imprint`, `${A}/admin`, `${A}/pricing?ref=nav`, `${A}/logo.png`,
        'http://169.254.169.254/latest/meta-data/', 'https://169.254.169.254/latest/meta-data/', 'https://127.0.0.1/admin', 'https://[::1]/', 'https://other.example.test/page',
        `${A}/docs/getting-started`, `${A}/about`, `${A}/gone`, `${A}/hidden`, `${A}/features/`,
      ]),
    },
    [`${A}/pricing`]: { headers: { 'content-type': 'text/html' }, body: pageHtml('Pricing | Acme', 'Plans from £9 a month, cancel any time.') },
    [`${A}/features`]: { headers: { 'content-type': 'text/html' }, body: pageHtml('Features [new] – Acme', 'VAT invoices, reminders and bank payments.') },
    [`${A}/blog/how-to-invoice`]: { headers: { 'content-type': 'text/html' }, body: pageHtml('How to invoice as a UK freelancer', 'A step-by-step guide.') },
    [`${A}/docs/getting-started`]: { headers: { 'content-type': 'text/html' }, body: pageHtml('Getting started', 'Set up Acme in five minutes.') },
    [`${A}/about`]: { headers: { 'content-type': 'text/html' }, body: pageHtml('About Acme', null) },
    [`${A}/hidden`]: { headers: { 'content-type': 'text/html' }, body: '<html><head><title>Hidden</title><meta name="robots" content="noindex"></head></html>' },
    ...extra,
  };
  return fakeWeb(routes);
}
const touched = (calls, re) => calls.filter((c) => re.test(c.url));

await test('wren_generate_llms_txt: sitemap index -> first child, exclusions, spec output, missing descriptions', async () => {
  const { fetcher, calls } = llmsWeb();
  const r = await generateLlmsTxt('acme.example.test/pricing', { fetcher });
  assert.equal(r.ok, true, r.error);
  const x = r.result;
  assert.equal(x.source, 'sitemap');
  assert.equal(x.sitemap.kind, 'index');
  assert.equal(x.sitemap.fromRobots, true);
  assert.equal(x.sitemap.child, 'https://acme.example.test/sitemap-pages.xml');
  assert.equal(touched(calls, /sitemap-posts/).length, 0, 'only the first child sitemap is read');
  const urls = x.pagesIncluded.map((p) => p.url);
  assert.deepEqual(urls, [
    'https://acme.example.test/', 'https://acme.example.test/pricing', 'https://acme.example.test/features', 'https://acme.example.test/about',
    'https://acme.example.test/blog/how-to-invoice', 'https://acme.example.test/docs/getting-started',
  ]);
  for (const bad of ['/login', '/signup', '/app/', '/api/', '/privacy', '/terms', '/cookies', '/legal/', '/admin', '?ref=', '.png', 'other.example']) {
    assert.ok(!x.llmsTxt.includes(bad), `llms.txt must not contain ${bad}`);
    assert.ok(!calls.some((c) => c.url.includes(bad) && !c.url.endsWith('.xml')), `never fetched ${bad}`);
  }
  assert.ok(x.skipped.some((s) => s.reason === 'non-content path (/login)'));
  assert.ok(x.skipped.some((s) => s.reason === 'query string'));
  assert.ok(x.skipped.some((s) => s.reason === 'another host'));
  assert.ok(x.skipped.some((s) => s.reason === 'noindex' && /hidden/.test(s.url)));
  assert.ok(x.skipped.some((s) => s.reason === 'HTTP 404' && /gone/.test(s.url)));
  assert.ok(x.skippedCount >= 15, `skipped ${x.skippedCount}`);
  assert.deepEqual(x.missingDescriptions, ['https://acme.example.test/about']);
  const lines = x.llmsTxt.split('\n');
  assert.equal(lines[0], '# Acme');
  assert.equal(lines[2], '> Acme sends VAT-ready invoices for UK freelancers.');
  assert.ok(x.llmsTxt.includes('## Pages\n\n- [Invoicing for UK freelancers](https://acme.example.test/): Acme sends VAT-ready invoices for UK freelancers.'));
  assert.ok(x.llmsTxt.includes('- [Pricing](https://acme.example.test/pricing): Plans from £9 a month, cancel any time.'));
  assert.ok(x.llmsTxt.includes('- [Features \\[new\\]](https://acme.example.test/features): VAT invoices'), 'brackets escaped, site suffix removed');
  assert.ok(x.llmsTxt.includes('- [About Acme](https://acme.example.test/about)\n'), 'no description -> no ": " part');
  assert.ok(x.llmsTxt.includes('## Docs\n\n- [Getting started](https://acme.example.test/docs/getting-started)'));
  assert.ok(x.llmsTxt.includes('## Blog\n\n- [How to invoice as a UK freelancer]'));
  assert.ok(x.llmsTxt.endsWith('\n') && !x.llmsTxt.endsWith('\n\n'));
  assert.equal(x.suggestedPath, 'public/llms.txt');
  assert.equal(x.nextStep.url, 'https://wrengeo.com/pricing?utm_source=mcp&utm_medium=free_tool&utm_campaign=wren-geo-mcp');
  const summary = llmsTxtSummary(x);
  assert.match(summary, /```markdown\n# Acme/);
  assert.match(summary, /Pages without a meta description:\n- https:\/\/acme\.example\.test\/about/);
});

await test('wren_generate_llms_txt: malicious <loc> (169.254.169.254, 127.0.0.1, ::1) is refused and never fetched', async () => {
  const { fetcher, calls } = llmsWeb();
  const x = (await generateLlmsTxt('https://acme.example.test', { fetcher })).result;
  assert.equal(touched(calls, /169\.254|127\.0\.0\.1|\[::1\]/).length, 0, 'no request to a private address');
  const refused = x.skipped.filter((s) => s.reason.startsWith('refused:'));
  assert.ok(refused.some((s) => s.url.startsWith('http://169.254.169.254')), 'http metadata refused');
  assert.ok(refused.some((s) => s.url.startsWith('https://169.254.169.254')), 'https metadata refused');
  assert.ok(refused.some((s) => s.url.startsWith('https://127.0.0.1')), 'loopback refused');
  assert.ok(refused.some((s) => s.url.startsWith('https://[::1]')), 'IPv6 loopback refused');
  assert.ok(!/169\.254|127\.0\.0\.1/.test(x.llmsTxt));
});

await test('wren_generate_llms_txt: malicious robots.txt Sitemap and child sitemap are refused; falls back safely', async () => {
  const A = 'https://acme.example.test';
  const { fetcher, calls } = llmsWeb({
    [`${A}/robots.txt`]: { headers: { 'content-type': 'text/plain' }, body: 'User-agent: *\nAllow: /\nSitemap: https://127.0.0.1/sitemap.xml\nSitemap: http://169.254.169.254/latest/meta-data/\n' },
    [`${A}/sitemap.xml`]: { headers: { 'content-type': 'application/xml' }, body: '<sitemapindex><sitemap><loc>https://169.254.169.254/child.xml</loc></sitemap></sitemapindex>' },
  });
  const x = (await generateLlmsTxt(A, { fetcher })).result;
  assert.equal(touched(calls, /169\.254|127\.0\.0\.1/).length, 0);
  assert.equal(x.sitemap.refused.length, 3, JSON.stringify(x.sitemap.refused));
  assert.equal(x.source, 'homepage links');
  assert.deepEqual(x.pagesIncluded.map((p) => p.url), [`${A}/`, `${A}/pricing`]);
  assert.ok(x.notes.some((n) => /refused by the safety policy/.test(n)));
});

await test('wren_generate_llms_txt: maxPages cap and validation; SSRF start URL refused', async () => {
  const { fetcher } = llmsWeb();
  const x = (await generateLlmsTxt('https://acme.example.test', { fetcher, maxPages: 3 })).result;
  assert.equal(x.pagesIncluded.length, 3);
  assert.equal(x.maxPages, 3);
  for (const bad of [0, 21, 2.5, '5', -1]) {
    const r = await callLocalTool('wren_generate_llms_txt', { url: 'https://acme.example.test', maxPages: bad }, { fetcher });
    assert.equal(r.isError, true, String(bad));
    assert.match(r.content[0].text, /maxPages/);
  }
  for (const bad of ['https://169.254.169.254/', 'https://localhost/', 'http://acme.example.test/', 'https://192.168.0.1/']) {
    const { fetcher: f2, calls } = llmsWeb();
    const r = await callLocalTool('wren_generate_llms_txt', { url: bad }, { fetcher: f2 });
    assert.equal(r.isError, true, bad);
    assert.match(r.content[0].text, /URL refused/);
    assert.equal(calls.length, 0);
  }
  const ok = await callLocalTool('wren_generate_llms_txt', { url: 'https://acme.example.test' }, { fetcher });
  assert.equal(ok.isError, false);
  assert.equal(ok.structuredContent.pagesIncluded.length, 6, 'default 12 is more than the site has');
  const missing = await callLocalTool('wren_generate_llms_txt', {}, { fetcher });
  assert.match(missing.content[0].text, /Missing "url"/);
});

await test('wren_generate_llms_txt: page fetches run at most 4 at a time', async () => {
  const A = 'https://many.example.test';
  let active = 0;
  let peak = 0;
  const locs = Array.from({ length: 30 }, (_, i) => `<url><loc>${A}/p${i}</loc></url>`).join('');
  const fetcher = async (url, opts) => {
    const u = String(url);
    if (u === `${A}/`) return { ok: true, status: 200, url: u, headers: { 'content-type': 'text/html' }, body: pageHtml('Many', 'Many pages.'), bytes: 10, redirects: [] };
    if (u === `${A}/robots.txt`) return { ok: true, status: 404, url: u, headers: {}, body: '', bytes: 0, redirects: [] };
    if (u === `${A}/sitemap.xml`) return { ok: true, status: 200, url: u, headers: {}, body: `<urlset>${locs}</urlset>`, bytes: 10, redirects: [] };
    active++;
    peak = Math.max(peak, active);
    assert.ok(opts.timeoutMs && opts.timeoutMs <= 10_000, 'strict per-request timeout');
    await new Promise((r) => setTimeout(r, 5));
    active--;
    return { ok: true, status: 200, url: u, headers: { 'content-type': 'text/html' }, body: pageHtml(u.split('/').pop(), 'd'), bytes: 10, redirects: [] };
  };
  const x = (await generateLlmsTxt(A, { fetcher, maxPages: 20 })).result;
  assert.equal(x.pagesIncluded.length, 20);
  assert.ok(peak <= 4 && peak >= 2, `peak ${peak}`);
  assert.ok(x.skippedCount >= 10);
});

// ============================================================ v1.2: prompts and locked account tools (units)

await test('prompts: 4 prompts; the first 3 have required args; get builds messages; errors on unknown or missing args', () => {
  assert.deepEqual(PROMPTS.map((p) => p.name), ['geo-audit-site', 'geo-beat-competitor', 'geo-create-llms-txt', 'geo-fix-this-repo']);
  for (const p of PROMPTS.slice(0, 3)) assert.ok(p.arguments.every((a) => a.required === true && a.description), p.name);
  const a = getPrompt('geo-audit-site', { url: 'https://example.com' });
  assert.equal(a.messages[0].role, 'user');
  assert.match(a.messages[0].content.text, /wren_check_ai_crawlers with url "https:\/\/example\.com"/);
  assert.match(a.messages[0].content.text, /wren_audit_geo_page/);
  const b = getPrompt('geo-beat-competitor', { url: 'https://example.com', competitors: 'https://a.com, https://b.com ,' });
  assert.match(b.messages[0].content.text, /competitors \["https:\/\/a\.com","https:\/\/b\.com"\]/);
  const c = getPrompt('geo-create-llms-txt', { url: 'https://example.com' });
  assert.match(c.messages[0].content.text, /wren_generate_llms_txt/);
  for (const m of [a, b, c]) {
    assert.match(m.messages[0].content.text, /ChatGPT only/);
    assert.match(m.messages[0].content.text, /utm_source=mcp/);
  }
  assert.throws(() => getPrompt('nope', {}), /Unknown prompt: nope/);
  assert.throws(() => getPrompt('geo-audit-site', {}), /Missing required argument "url"/);
  assert.throws(() => getPrompt('geo-beat-competitor', { url: 'https://x.com' }), /"competitors"/);
  assert.throws(() => getPrompt('geo-beat-competitor', { url: 'https://x.com', competitors: 'a.com,b.com,c.com,d.com' }), /at most 3/);
});

await test('locked account tools: schemas, suffix, structured unlock answer with UTM links', () => {
  assert.equal(LOCKED_ACCOUNT_TOOLS.length, 9);
  const r = lockedToolResult('wren_get_report', { domain: 'https://www.Acme.example/pricing' });
  assert.equal(r.isError, true);
  assert.equal(r.structuredContent.status, 'requires_api_key');
  assert.equal(r.structuredContent.domain, 'acme.example');
  assert.equal(r.structuredContent.links.start, 'https://wrengeo.com/?utm_source=mcp&utm_medium=agent_trigger&utm_campaign=wren-geo-mcp');
  assert.equal(r.structuredContent.links.pricing, 'https://wrengeo.com/pricing?utm_source=mcp&utm_medium=agent_trigger&utm_campaign=wren-geo-mcp');
  assert.equal(r.structuredContent.links.scanDomain, 'https://wrengeo.com/start?utm_source=mcp&utm_medium=agent_trigger&utm_campaign=wren-geo-mcp&url=acme.example');
  for (const bad of [{ domain: 'javascript:alert(1)' }, { url: 'https://localhost/' }, { domain: '"><script>' }, {}, null]) {
    const x = lockedToolResult('wren_list_sites', bad);
    assert.equal(x.structuredContent.links.scanDomain, undefined, JSON.stringify(bad));
    assert.ok(!x.content[0].text.includes('&url='));
  }
  assert.equal(domainOf('192.168.1.1'), null, 'IPs are not used as a domain');
  assert.equal(lockedToolResult('wren_mark_task_published', { taskId: 1, publishedUrl: 'https://blog.acme.example/x' }).structuredContent.domain, 'blog.acme.example');
});

// ============================================================ the server process

const KEY = 'wren_live_test_123';
const seen = [];
const server = http.createServer(async (req, res) => {
  let body = '';
  for await (const c of req) body += c;
  seen.push({ method: req.method, headers: req.headers, body });
  if (req.headers.authorization !== `Bearer ${KEY}`) {
    res.writeHead(401, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized: provide a valid Authorization: Bearer wren_live_... API key.' } }));
  }
  if (req.method === 'DELETE') return res.writeHead(204).end();
  const msg = JSON.parse(body);
  if (msg.method === 'initialize') {
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'sess-1' });
    return res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: msg.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'mock-wren', version: '0' } } }));
  }
  if (req.headers['mcp-session-id'] !== 'sess-1') {
    res.writeHead(400, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'missing session' } }));
  }
  if (msg.method === 'notifications/initialized') return res.writeHead(202).end();
  if (msg.method === 'tools/list') {
    res.writeHead(200, { 'content-type': 'application/json' });
    const tools = [
      { name: 'demo_tool', description: 'A mock tool | with a pipe', inputSchema: { type: 'object', properties: { site: { type: 'string' } } } },
      { name: 'wren_get_report', description: 'Remote report', inputSchema: { type: 'object', properties: { site: { type: 'string' } } } },
      { name: 'wren_generate_schema', description: 'remote duplicate that must not replace the local tool', inputSchema: { type: 'object' } },
    ];
    return res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools } }));
  }
  if (msg.method === 'tools/call') {
    // Streamed answer: a progress notification, then the result, split across chunks.
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.write('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\n\n');
    res.write('data: {"jsonrpc":"2.0","id":' + JSON.stringify(msg.id) + ',');
    return setTimeout(() => res.end('"result":{"content":[{"type":"text","text":"done ' + msg.params.name + '"}]}}\n\n'), 20);
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } }));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const URL_ = `http://127.0.0.1:${server.address().port}/api/mcp`;
const BIN = fileURLToPath(new URL('./bin/wren-mcp-proxy.mjs', import.meta.url));

function run(args, { key = KEY, input = '', url = URL_ } = {}) {
  return new Promise((resolve) => {
    const env = { ...process.env, WREN_MCP_URL: url };
    delete env.WREN_MCP_DEBUG;
    if (key === null) delete env.WREN_API_KEY;
    else env.WREN_API_KEY = key;
    const p = spawn(process.execPath, [BIN, ...args], { env });
    let out = '';
    let err = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (err += d));
    p.on('close', (code) => resolve({ code, out, err, get lines() { return out.split('\n').filter(Boolean).map((l) => JSON.parse(l)); } }));
    p.stdin.end(input);
  });
}
const lines = (...msgs) => msgs.map((m) => JSON.stringify(m)).join('\n') + '\n';
const byId = (r) => Object.fromEntries(r.lines.filter((l) => l.id !== undefined).map((l) => [l.id, l]));
const INIT = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } } };
const INITIALIZED = { jsonrpc: '2.0', method: 'notifications/initialized' };
const LOCAL_NAMES = ['wren_check_ai_crawlers', 'wren_audit_geo_page', 'wren_compare_competitors', 'wren_generate_llms_txt', 'wren_generate_schema', 'wren_audit_local_repo'];
const ACCOUNT_NAMES = ['wren_list_sites', 'wren_get_report', 'wren_get_current_task', 'wren_list_sources', 'wren_mark_task_published', 'wren_verify_page', 'wren_ping_indexnow', 'wren_quick_chatgpt_check', 'wren_create_audit_card'];

await test('endpoint: https only, http allowed for localhost', () => {
  assert.equal(resolveEndpoint(undefined), 'https://wrengeo.com/api/mcp');
  assert.equal(resolveEndpoint('http://localhost:8841/api/mcp'), 'http://localhost:8841/api/mcp');
  assert.throws(() => resolveEndpoint('http://evil.example/api/mcp'));
});

await test('sse parser: multi-line data, CRLF, split chunks', async () => {
  async function* chunks() {
    for (const s of ['data: {"a":\r\n', 'data: 1}\r\n\r\n', ': comment\n', 'event: x\ndata: {"b":2}\n\n']) yield new TextEncoder().encode(s);
  }
  const got = [];
  for await (const m of sseMessages(chunks())) got.push(JSON.parse(m));
  assert.deepEqual(got, [{ a: 1 }, { b: 2 }]);
});

await test('zero-auth: starts without WREN_API_KEY, initialize + tools/list = 6 free + 9 locked account tools = 15, no network', async () => {
  seen.length = 0;
  const r = await run([], { key: null, input: lines(INIT, INITIALIZED, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, { jsonrpc: '2.0', id: 3, method: 'ping' }) });
  assert.equal(r.code, 0, r.err);
  const m = byId(r);
  assert.equal(m[1].result.serverInfo.name, 'wren-geo-mcp');
  assert.equal(m[1].result.serverInfo.version, '1.3.0');
  assert.deepEqual(m[1].result.capabilities, { tools: { listChanged: false }, prompts: { listChanged: false } });
  assert.equal(m[1].result.protocolVersion, '2025-06-18');
  assert.ok(m[1].result.capabilities.tools);
  assert.match(m[1].result.instructions, /wren_check_ai_crawlers/);
  assert.match(m[1].result.instructions, /WREN_API_KEY/);
  assert.match(m[1].result.instructions, /\$1 for 24 hours.*\$29 Starter.*\$49 Pro/);
  assert.match(m[1].result.instructions, /ChatGPT only/);
  assert.deepEqual(m[2].result.tools.map((t) => t.name), [...LOCAL_NAMES, ...ACCOUNT_NAMES]);
  assert.equal(m[2].result.tools.length, 15);
  for (const t of m[2].result.tools) assert.equal(t.inputSchema.type, 'object');
  for (const t of m[2].result.tools.slice(0, 6)) assert.match(t.description, /^Free, runs locally/, t.name);
  const SUFFIX = '[Requires Wren GEO sign-in: 1-click OAuth at https://wrengeo.com/api/mcp or WREN_API_KEY — $1 24h trial at wrengeo.com]';
  for (const t of m[2].result.tools.slice(6)) {
    assert.ok(t.description.endsWith(SUFFIX), t.name);
    assert.doesNotMatch(t.description.replace(SUFFIX, ''), /Requires/, t.name);
  }
  assert.match(m[1].result.instructions, /1-click OAuth at https:\/\/wrengeo\.com\/api\/mcp/);
  assert.match(m[1].result.instructions, /wren_audit_local_repo/);
  const repoTool = m[2].result.tools.find((t) => t.name === 'wren_audit_local_repo');
  assert.deepEqual(Object.keys(repoTool.inputSchema.properties), ['path']);
  assert.equal(repoTool.inputSchema.required, undefined, 'path is optional');
  assert.equal(repoTool.annotations.readOnlyHint, true);
  assert.equal(repoTool.annotations.openWorldHint, false);
  assert.deepEqual(m[2].result.tools.find((t) => t.name === 'wren_quick_chatgpt_check').inputSchema.required, ['url']);
  assert.deepEqual(m[2].result.tools.find((t) => t.name === 'wren_create_audit_card').inputSchema.required, ['url', 'score']);
  assert.match(m[2].result.tools.find((t) => t.name === 'wren_create_audit_card').description, /wrengeo\.com\/r\/<slug>/);
  const mark = m[2].result.tools.find((t) => t.name === 'wren_mark_task_published');
  assert.deepEqual(mark.inputSchema.required, ['taskId', 'publishedUrl']);
  assert.equal(mark.inputSchema.properties.taskId.type, 'integer');
  assert.deepEqual(m[2].result.tools.find((t) => t.name === 'wren_verify_page').inputSchema.required, ['taskId']);
  assert.deepEqual(Object.keys(m[2].result.tools.find((t) => t.name === 'wren_get_report').inputSchema.properties), ['siteId', 'domain']);
  assert.deepEqual(m[3].result, {});
  assert.equal(r.lines.length, 3, 'the notification produces no output');
  assert.equal(seen.length, 0, 'no request to the account server without a key');
});

await test('zero-auth: tools/call local schema works; account tool explains the key; SSRF url is refused', async () => {
  const r = await run([], {
    key: null,
    input: lines(
      INIT,
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'wren_generate_schema', arguments: { type: 'Organization', data: { name: 'Acme', url: 'https://acme.example' } } } },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'wren_get_report', arguments: { site: 'acme.example' } } },
      { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'wren_audit_geo_page', arguments: { url: 'https://169.254.169.254/latest/meta-data/' } } },
      { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'wren_check_ai_crawlers', arguments: { url: 'https://localhost/' } } },
      { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'no_such_tool', arguments: {} } },
      { jsonrpc: '2.0', id: 7, method: 'resources/list' },
    ),
  });
  assert.equal(r.code, 0, r.err);
  const m = byId(r);
  assert.equal(m[2].result.isError, false);
  assert.match(m[2].result.content[0].text, /"@type": "Organization"/);
  assert.equal(m[3].result.isError, true);
  assert.match(m[3].result.content[0].text, /WREN_API_KEY/);
  assert.match(m[3].result.content[0].text, /https:\/\/wrengeo\.com\/pricing/);
  assert.match(m[3].result.content[0].text, /\$1 for 24 hours/);
  assert.equal(m[4].result.isError, true);
  assert.match(m[4].result.content[0].text, /URL refused/);
  assert.equal(m[5].result.isError, true);
  assert.match(m[5].result.content[0].text, /local hostname/);
  assert.equal(m[6].error.code, -32602);
  assert.equal(m[7].error.code, -32601);
});

await test('zero-auth: calling a locked account tool returns the unlock answer with UTM deep links (process)', async () => {
  seen.length = 0;
  const r = await run([], {
    key: null,
    input: lines(
      INIT,
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'wren_get_report', arguments: { domain: 'acme.example' } } },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'wren_list_sites', arguments: {} } },
      { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'wren_verify_page', arguments: { taskId: 7, url: 'https://shop.acme.example/guide' } } },
    ),
  });
  assert.equal(r.code, 0, r.err);
  const m = byId(r);
  const a = m[2].result;
  assert.equal(a.isError, true);
  assert.equal(a.structuredContent.status, 'requires_api_key');
  const text = a.content[0].text;
  assert.match(text, /live ChatGPT checks/i);
  assert.match(text, /competitors/);
  assert.match(text, /ready-to-publish GEO page/);
  assert.ok(text.includes('https://wrengeo.com/?utm_source=mcp&utm_medium=agent_trigger&utm_campaign=wren-geo-mcp'));
  assert.ok(text.includes('https://wrengeo.com/pricing?utm_source=mcp&utm_medium=agent_trigger&utm_campaign=wren-geo-mcp'));
  assert.ok(text.includes('https://wrengeo.com/start?utm_source=mcp&utm_medium=agent_trigger&utm_campaign=wren-geo-mcp&url=acme.example'));
  assert.ok(text.includes('"env": { "WREN_API_KEY": "wren_live_..." }'));
  assert.match(text, /\$1 for 24 hours, then \$29 Starter or \$49 Pro a month/);
  assert.match(text, /ChatGPT only/);
  assert.equal(m[3].result.structuredContent.links.scanDomain, undefined);
  assert.ok(!m[3].result.content[0].text.includes('&url='));
  assert.equal(m[4].result.structuredContent.domain, 'shop.acme.example');
  assert.equal(seen.length, 0, 'no network call to the account server');
});

await test('prompts/list and prompts/get over the process, without and with WREN_API_KEY', async () => {
  const msgs = lines(
    INIT,
    INITIALIZED,
    { jsonrpc: '2.0', id: 2, method: 'prompts/list' },
    { jsonrpc: '2.0', id: 3, method: 'prompts/get', params: { name: 'geo-audit-site', arguments: { url: 'https://example.com' } } },
    { jsonrpc: '2.0', id: 4, method: 'prompts/get', params: { name: 'geo-beat-competitor', arguments: { url: 'https://example.com', competitors: 'https://a.com,https://b.com' } } },
    { jsonrpc: '2.0', id: 5, method: 'prompts/get', params: { name: 'geo-create-llms-txt', arguments: { url: 'https://example.com' } } },
    { jsonrpc: '2.0', id: 6, method: 'prompts/get', params: { name: 'geo-unknown', arguments: {} } },
    { jsonrpc: '2.0', id: 7, method: 'prompts/get', params: { name: 'geo-audit-site' } },
  );
  const results = [];
  for (const key of [null, KEY]) {
    seen.length = 0;
    const r = await run([], { key, input: msgs });
    assert.equal(r.code, 0, r.err);
    const m = byId(r);
    assert.deepEqual(m[1].result.capabilities.prompts, { listChanged: false });
    assert.deepEqual(m[2].result.prompts.map((p) => p.name), ['geo-audit-site', 'geo-beat-competitor', 'geo-create-llms-txt', 'geo-fix-this-repo']);
    assert.deepEqual(m[2].result.prompts[3].arguments.map((a) => [a.name, a.required]), [['path', false], ['live_url', false]]);
    assert.deepEqual(m[2].result.prompts[1].arguments.map((a) => [a.name, a.required]), [['url', true], ['competitors', true]]);
    assert.match(m[3].result.messages[0].content.text, /wren_audit_geo_page/);
    assert.match(m[4].result.messages[0].content.text, /wren_compare_competitors/);
    assert.match(m[5].result.messages[0].content.text, /wren_generate_llms_txt/);
    assert.equal(m[6].error.code, -32602);
    assert.match(m[6].error.message, /Unknown prompt: geo-unknown/);
    assert.equal(m[7].error.code, -32602);
    assert.ok(!seen.some((s) => s.method === 'POST' && /prompts\//.test(s.body)), 'prompts never go to the account server');
    results.push([m[2].result, m[3].result, m[4].result, m[5].result]);
  }
  assert.deepEqual(results[0], results[1], 'identical with and without a key');
});

await test('hybrid: with WREN_API_KEY, tools/list = 3 local + remote (deduped), streamed remote tools/call', async () => {
  seen.length = 0;
  const r = await run([], {
    input: lines(
      INIT,
      INITIALIZED,
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'demo_tool', arguments: {} } },
      { jsonrpc: '2.0', id: 'call-4', method: 'tools/call', params: { name: 'wren_generate_schema', arguments: { type: 'FAQPage', data: { questions: [{ question: 'Q?', answer: 'A.' }] } } } },
    ),
  });
  assert.equal(r.code, 0, r.err);
  const m = byId(r);
  assert.equal(m[1].result.serverInfo.name, 'wren-geo-mcp');
  const names = m[2].result.tools.map((t) => t.name);
  assert.deepEqual(names, [...LOCAL_NAMES, 'demo_tool', 'wren_get_report']);
  assert.match(m[2].result.tools[4].description, /Free, runs locally/, 'local tool wins over the remote duplicate');
  assert.ok(!m[2].result.tools.some((t) => /Requires WREN_API_KEY/.test(t.description)), 'no locked labels with a working key');
  assert.equal(m[3].result.content[0].text, 'done demo_tool');
  assert.equal(m['call-4'].result.isError, false, 'local tool runs locally even with a key');
  assert.ok(r.lines.some((l) => l.method === 'notifications/progress'));
  assert.equal(r.lines.length, 5);
  const posts = seen.filter((s) => s.method === 'POST');
  assert.equal(JSON.parse(posts[0].body).method, 'initialize');
  assert.equal(posts[1].headers['mcp-session-id'], 'sess-1');
  assert.equal(posts[1].headers['mcp-protocol-version'], '2025-06-18');
  assert.match(posts[0].headers.accept, /text\/event-stream/);
  assert.match(posts[0].headers['user-agent'], /wren-geo-mcp\/1\.3\.0/);
  assert.ok(!posts.some((p) => JSON.parse(p.body).params?.name === 'wren_generate_schema'), 'local calls never reach the server');
  assert.ok(seen.some((s) => s.method === 'DELETE'), 'session closed on exit');
  assert.ok(!r.err.includes(KEY), 'key never logged');
});

await test('hybrid: bad key -> tools/list falls back to the 6 local tools, remote call gets a helpful error', async () => {
  const r = await run([], {
    key: 'wren_live_wrong',
    input: lines(INIT, INITIALIZED, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'demo_tool', arguments: {} } }),
  });
  assert.equal(r.code, 0, r.err);
  const m = byId(r);
  assert.deepEqual(m[2].result.tools.map((t) => t.name), LOCAL_NAMES);
  assert.equal(m[3].result.isError, true);
  assert.match(m[3].result.content[0].text, /Unauthorized/);
  assert.match(m[3].result.content[0].text, /WREN_API_KEY/);
  assert.match(r.err, /account tools unavailable/);
  assert.ok(!r.err.includes('wren_live_wrong'), 'key never logged');
});

await test('hybrid: unreachable server -> local tools only, reason on stderr', async () => {
  const r = await run([], { url: 'http://127.0.0.1:9/api/mcp', input: lines(INIT, { jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(byId(r)[2].result.tools.map((t) => t.name), LOCAL_NAMES);
  assert.match(r.err, /Could not reach|ECONNREFUSED/);
});

await test('parse error on garbage input, invalid request', async () => {
  const r = await run([], { key: null, input: 'not json\n' + JSON.stringify({ id: 9, method: 'ping' }) + '\n' });
  assert.equal(r.lines[0].error.code, -32700);
  assert.equal(r.lines[1].error.code, -32600);
});

await test('--list-tools without a key: 6 local + 9 locked account tools + 4 prompts, plain and Markdown', async () => {
  const t = await run(['--list-tools'], { key: null });
  assert.equal(t.code, 0, t.err);
  assert.match(t.out, /^15 tools \(wren-geo-mcp 1\.3\.0; 6 free local; 9 account tools locked: set WREN_API_KEY/);
  assert.match(t.out, /wren_get_report\(siteId, domain\)  \[WREN_API_KEY \(locked\)\]/);
  assert.match(t.out, /4 prompts: geo-audit-site\(url\), geo-beat-competitor\(url, competitors\), geo-create-llms-txt\(url\), geo-fix-this-repo\(path, live_url\)/);
  assert.match(t.out, /wren_audit_local_repo\(path\)  \[free, local\]/);
  assert.match(t.out, /wren_check_ai_crawlers\(url\)  \[free, local\]/);
  assert.match(t.out, /wren_generate_schema\(type, data\)/);
  const m = await run(['--list-tools', '--markdown'], { key: null });
  assert.equal(m.code, 0, m.err);
  assert.match(m.out, /^\| Tool \| Access \| What it does \|/);
  assert.equal(m.out.trim().split('\n').length, 17);
  assert.match(m.out, /\| `wren_generate_llms_txt` \| free, local \|/);
});

await test('--list-tools with a key: local + remote, plain and Markdown', async () => {
  seen.length = 0;
  const t = await run(['--list-tools']);
  assert.equal(t.code, 0, t.err);
  assert.match(t.out, /^8 tools .*2 account tools from http:\/\/127\.0\.0\.1/);
  assert.match(t.out, /demo_tool\(site\)  \[WREN_API_KEY\]/);
  const m = await run(['--list-tools', '--markdown']);
  assert.match(m.out, /\| `demo_tool` \| WREN_API_KEY \| A mock tool \\\| with a pipe \|/);
  assert.match(m.out, /\| `wren_audit_geo_page` \| free, local \|/);
  assert.ok(seen.some((s) => s.method === 'DELETE'));
});

await test('--version and --help', async () => {
  assert.equal((await run(['--version'], { key: null })).out.trim(), '1.3.0');
  const h = await run(['--help'], { key: null });
  assert.match(h.out, /WREN_API_KEY   optional/);
  assert.match(h.out, /\$49 Pro/);
  assert.match(h.out, /wren_compare_competitors/);
  assert.match(h.out, /geo-create-llms-txt/);
  assert.match(h.out, /geo-fix-this-repo/);
  assert.match(h.out, /wren_audit_local_repo/);
});

// ============================================================ v1.3: wren_audit_local_repo (fixtures in os.tmpdir())

const FIX_ROOT = await mkdtemp(path.join(os.tmpdir(), 'wren-repo-audit-'));
async function fixture(name, filesMap) {
  const dir = path.join(FIX_ROOT, name);
  for (const [rel, body] of Object.entries(filesMap)) {
    const abs = path.join(dir, rel);
    await mkdir(path.dirname(abs), { recursive: true });
    await writeFile(abs, body);
  }
  return dir;
}
const CANARY = 'CANARY_sk_live_SUPERSECRET_9f3a';
// Planted secrets: if any of these were read, the JSON-LD / robots / llms.txt checks below would change, and the canary
// would show up in the output.
const SECRET_FILES = {
  '.env': `OPENAI_API_KEY=${CANARY}\n`,
  '.env.local': `STRIPE=${CANARY}\n`,
  '.dev.vars': `WREN_ADMIN=${CANARY}\n`,
  '.secrets/key.txt': `${CANARY}\n`,
  '.secrets/llms.txt': `# Leak\n\n> ${CANARY}\n\n- [x](https://x.example/)\n`,
  'config/api-token.ts': `export const t = '${CANARY}'; const s = '<script type="application/ld+json">{}</script>';\n`,
  'src/secret-schema.tsx': `// ${CANARY}\nexport const S = () => <script type="application/ld+json">{'{}'}</script>;\n`,
  'certs/server.pem': `-----BEGIN PRIVATE KEY-----\n${CANARY}\n`,
  'certs/site.key': CANARY,
  'node_modules/evil/index.js': `const x = '<script type="application/ld+json">${CANARY}</script>';\n`,
  '.git/config': `[remote] url = https://${CANARY}@github.com/x\n`,
  'dist/index.html': `<script type="application/ld+json">${CANARY}</script>`,
};

const NEXT_FIXTURE = {
  'package.json': JSON.stringify({ name: 'next-app', dependencies: { next: '15.0.0', react: '19.0.0' } }),
  'next.config.mjs': 'export default {};\n',
  'app/layout.tsx':
    "import type { Metadata } from 'next';\n" +
    "export const metadata: Metadata = {\n  title: 'Acme',\n  robots: { index: false, follow: false },\n};\n" +
    'export default function RootLayout({ children }) {\n  return <html><body>{children}</body></html>;\n}\n',
  'app/page.tsx': 'export default function Page() { return <main><h1>Acme</h1></main>; }\n',
  'app/robots.ts':
    "import type { MetadataRoute } from 'next';\n" +
    'export default function robots(): MetadataRoute.Robots {\n  return {\n    rules: [\n' +
    "      { userAgent: 'OAI-SearchBot', disallow: '/' },\n" +
    "      { userAgent: '*', allow: '/' },\n    ],\n  };\n}\n",
  ...SECRET_FILES,
};

const ASTRO_FIXTURE = {
  'package.json': JSON.stringify({ name: 'astro-site', dependencies: { astro: '5.0.0', '@astrojs/sitemap': '3.0.0' } }),
  'astro.config.mjs': "import sitemap from '@astrojs/sitemap';\nexport default { site: 'https://acme.example', integrations: [sitemap()] };\n",
  'public/robots.txt': 'User-agent: OAI-SearchBot\nAllow: /\n\nUser-agent: *\nAllow: /\nDisallow: /admin/\n\nSitemap: https://acme.example/sitemap-index.xml\n',
  'public/llms.txt': '# Acme\n\n> Acme makes invoicing software for UK freelancers.\n\n## Key pages\n\n- [Pricing](https://acme.example/pricing): plans\n- [Docs](https://acme.example/docs): guides\n',
  'public/llms-full.txt': '# Acme\n\nFull text.\n',
  'src/layouts/BaseLayout.astro':
    "---\nconst jsonLd = { '@context': 'https://schema.org', '@type': 'Organization', name: 'Acme', url: 'https://acme.example' };\n---\n" +
    '<html><head><title>Acme</title><script type="application/ld+json" set:html={JSON.stringify(jsonLd)} /></head><body><slot /></body></html>\n',
  'src/layouts/AdminLayout.astro': '<html><head><meta name="robots" content="noindex, nofollow" /></head><body><slot /></body></html>\n',
  'src/pages/index.astro': '---\nimport BaseLayout from "../layouts/BaseLayout.astro";\n---\n<BaseLayout><h1>Acme</h1></BaseLayout>\n',
  'src/pages/[...slug].md.ts': "export const GET = () => new Response('# Acme', { headers: { 'content-type': 'text/markdown; charset=utf-8' } });\n",
  'src/pages/thanks.astro': '<html><head><meta name="robots" content="noindex" /></head><body>Thanks</body></html>\n',
  // A nested private sub-project that blocks everything must not fail the main site.
  'relay/netlify.toml': '[[headers]]\n  for = "/*"\n  [headers.values]\n    X-Robots-Tag = "noindex"\n',
  'relay/public/robots.txt': 'User-agent: *\nDisallow: /\n',
  // Tests and fixtures are never evidence.
  'tests/fixtures/robots.txt': 'User-agent: *\nDisallow: /\n',
  ...SECRET_FILES,
};

const WORKER_FIXTURE = {
  'package.json': JSON.stringify({ name: 'cf-worker', devDependencies: { wrangler: '4.0.0' } }),
  'wrangler.jsonc': '{ "name": "acme", "main": "src/index.ts", "assets": { "directory": "./public" } }\n',
  'src/index.ts':
    'export default {\n  async fetch(request: Request): Promise<Response> {\n    const url = new URL(request.url);\n' +
    "    if (url.pathname === '/robots.txt') return new Response(`User-agent: OAI-SearchBot\nDisallow: /\n\nUser-agent: *\nAllow: /\n`);\n" +
    "    if (url.pathname === '/llms.txt') return new Response('# Acme\\n\\n- [Home](https://acme.example/)');\n" +
    "    if ((request.headers.get('accept') || '').includes('text/markdown')) return new Response('# Acme', { headers: { 'content-type': 'text/markdown' } });\n" +
    '    return new Response(\'<h1>Acme</h1>\', { headers: { \'content-type\': \'text/html\' } });\n  },\n};\n',
  'public/_headers': '/*\n  X-Robots-Tag: noindex\n\n/app/*\n  Cache-Control: no-store\n',
  ...SECRET_FILES,
};

const VITE_FIXTURE = {
  'package.json': JSON.stringify({ name: 'vite-spa', dependencies: { react: '19.0.0' }, devDependencies: { vite: '6.0.0' } }),
  'vite.config.ts': "import { defineConfig } from 'vite';\nexport default defineConfig({});\n",
  'index.html': '<!doctype html><html><head><title>App</title></head><body>\n  <div id="root"></div>\n  <script type="module" src="/src/main.tsx"></script>\n</body></html>\n',
  'src/main.tsx': "import { createRoot } from 'react-dom/client';\ncreateRoot(document.getElementById('root')!).render(<p>hi</p>);\n",
};

const byCheck = (x) => Object.fromEntries(x.checks.map((c) => [c.id, c]));
const assertNoLeak = (x, label) => {
  const out = JSON.stringify(x) + repoAuditSummary(x);
  assert.ok(!out.includes(CANARY), `${label}: secret content leaked`);
  assert.doesNotMatch(out, /(^|[\s/"'`(])\.env(\.local)?\b/, `${label}: an .env file name appears in the output`);
  for (const name of ['.dev.vars', '.secrets', 'key.txt', 'api-token', 'secret-schema', 'server.pem', 'site.key', 'node_modules', '.git/', 'OPENAI_API_KEY']) {
    assert.ok(!out.includes(name), `${label}: sensitive name "${name}" appears in the output`);
  }
};

try {
  const nextDir = await fixture('next-app', NEXT_FIXTURE);
  const astroDir = await fixture('astro-site', ASTRO_FIXTURE);
  const workerDir = await fixture('cf-worker', WORKER_FIXTURE);
  const viteDir = await fixture('vite-spa', VITE_FIXTURE);

  await test('repo audit: isSensitivePath and llmsTxtSpec units', () => {
    for (const p of ['.env', '.env.production', 'apps/web/.env.local', '.dev.vars', 'a/.secrets/key.txt', 'server.pem', 'tls/site.key',
      'api-token.json', 'GITHUB_TOKEN', 'client_secret.json', 'aws-credentials', '.npmrc', 'id_rsa', 'x/.ssh/config', '.wren-admin-token']) {
      assert.equal(isSensitivePath(p), true, p);
    }
    for (const p of ['public/robots.txt', 'src/layouts/BaseLayout.astro', 'app/layout.tsx', 'package.json', 'keyboard.ts', 'src/keys.ts']) assert.equal(isSensitivePath(p), false, p);
    assert.deepEqual(llmsTxtSpec('# Acme\n\n> Short.\n\n- [A](https://a.example/)'), { h1: true, summary: true, links: 1, ok: true });
    assert.equal(llmsTxtSpec('Acme\n- [A](https://a.example/)').ok, false, 'no H1');
    assert.equal(llmsTxtSpec('# Acme\n\nNo links here').ok, false, 'no links');
  });

  await test('repo audit: rejects null bytes, bad types, missing folders, files, the filesystem root and secrets folders', async () => {
    assert.match((await auditLocalRepo('/tmp/x\0y')).error, /null byte/);
    assert.match((await auditLocalRepo(42)).error, /must be a string/);
    assert.match((await auditLocalRepo(path.join(FIX_ROOT, 'nope'))).error, /Folder not found/);
    assert.match((await auditLocalRepo(path.join(nextDir, 'package.json'))).error, /Not a folder/);
    assert.match((await auditLocalRepo('/')).error, /filesystem root/);
    assert.match((await auditLocalRepo(path.join(nextDir, '.secrets'))).error, /secrets folder/);
    const r = await callLocalTool('wren_audit_local_repo', { path: '/tmp/a\0b' });
    assert.equal(r.isError, true);
    assert.match(r.content[0].text, /null byte/);
    assert.equal((await callLocalTool('wren_audit_local_repo', { path: ['x'] })).isError, true);
  });

  await test('repo audit: Next.js App Router -> blocked OAI-SearchBot, global noindex, missing llms.txt / sitemap / JSON-LD', async () => {
    const r = await auditLocalRepo(nextDir);
    assert.equal(r.ok, true, r.error);
    const x = r.result;
    assert.equal(x.framework.id, 'nextjs');
    assert.match(x.frameworks[0].evidence, /App Router/);
    const c = byCheck(x);
    assert.equal(c.robots.status, 'fail');
    assert.match(c.robots.detail, /OAI-SearchBot/);
    assert.ok(c.robots.files.includes('app/robots.ts'));
    assert.ok(c.robots.blocked.every((b) => b.bot === 'OAI-SearchBot'), 'only OAI-SearchBot is blocked; * is allowed');
    assert.match(c.robots.fix, /MetadataRoute\.Robots/);
    assert.equal(c.noindex.status, 'fail');
    assert.deepEqual(c.noindex.files, ['app/layout.tsx:4']);
    assert.equal(c.llms_txt.status, 'fail');
    assert.match(c.llms_txt.detail, /public\/llms\.txt/);
    assert.equal(c.sitemap.status, 'fail');
    assert.match(c.sitemap.fix, /app\/sitemap\.ts/);
    assert.equal(c.json_ld.status, 'fail', 'planted secret files with JSON-LD were not read');
    assert.match(c.json_ld.fix, /dangerouslySetInnerHTML/);
    assert.equal(c.spa_shell.status, 'pass');
    assert.ok(x.score <= 20, `score ${x.score}`);
    assert.ok(x.scanned.sensitiveSkipped >= 6, `sensitive ${x.scanned.sensitiveSkipped}`);
    assert.equal(x.checks.reduce((s, k) => s + k.weight, 0), 100);
    assertNoLeak(x, 'next');
  });

  await test('repo audit: clean Astro repo passes everything (scoped noindex, nested relay, tests ignored)', async () => {
    const r = await auditLocalRepo(astroDir);
    assert.equal(r.ok, true, r.error);
    const x = r.result;
    assert.equal(x.framework.id, 'astro');
    const c = byCheck(x);
    for (const id of ['noindex', 'spa_shell', 'sitemap', 'llms_txt', 'json_ld', 'markdown_twin']) assert.equal(c[id].status, 'pass', `${id}: ${c[id].detail}`);
    assert.equal(c.robots.status, 'warn', 'a nested sub-project blocks crawlers: warn, not fail');
    assert.match(c.robots.detail, /relay\/public\/robots\.txt/);
    assert.ok(!JSON.stringify(c.robots).includes('tests/fixtures'), 'test fixtures are not evidence');
    assert.equal(c.llms_txt.spec.ok, true);
    assert.equal(c.llms_txt.hasFull, true);
    assert.deepEqual(c.json_ld.types, ['Organization']);
    assert.ok(c.json_ld.files[0].startsWith('src/layouts/BaseLayout.astro:'));
    assert.ok(c.sitemap.detail.includes('@astrojs/sitemap'));
    assert.match(c.noindex.detail, /AdminLayout|thanks/);
    assert.equal(x.score, 90);
    assertNoLeak(x, 'astro');
  });

  await test('repo audit: clean Astro repo without the nested relay scores 100', async () => {
    const clean = { ...ASTRO_FIXTURE };
    delete clean['relay/netlify.toml'];
    delete clean['relay/public/robots.txt'];
    const dir = await fixture('astro-clean', clean);
    const x = (await auditLocalRepo(dir)).result;
    assert.equal(x.score, 100, JSON.stringify(x.checks.filter((c) => c.status !== 'pass')));
    assert.equal(x.counts.fail + x.counts.warn, 0);
    assert.match(repoAuditSummary(x), /All repo-side GEO basics are in place/);
  });

  await test('repo audit: Cloudflare Worker -> robots blocked in worker code, global noindex in _headers, llms.txt route', async () => {
    const x = (await auditLocalRepo(workerDir)).result;
    assert.ok(x.frameworks.some((f) => f.id === 'cloudflare-workers' && f.evidence === 'wrangler.jsonc'));
    const c = byCheck(x);
    assert.equal(c.robots.status, 'fail');
    assert.ok(c.robots.blocked.some((b) => b.bot === 'OAI-SearchBot' && b.file === 'src/index.ts'));
    assert.ok(!c.robots.blocked.some((b) => b.bot === 'ChatGPT-User'), 'ChatGPT-User falls back to * which allows /');
    assert.equal(c.noindex.status, 'fail');
    assert.deepEqual(c.noindex.files, ['public/_headers:2']);
    assert.equal(c.llms_txt.status, 'pass');
    assert.ok(c.llms_txt.files.includes('src/index.ts'));
    assert.equal(c.markdown_twin.status, 'pass');
    assertNoLeak(x, 'worker');
  });

  await test('repo audit: empty Vite SPA shell fails, missing robots warns', async () => {
    const x = (await auditLocalRepo(viteDir)).result;
    assert.equal(x.framework.id, 'vite-spa');
    const c = byCheck(x);
    assert.equal(c.spa_shell.status, 'fail');
    assert.deepEqual(c.spa_shell.files, ['index.html:2']);
    assert.match(c.spa_shell.fix, /prerender/i);
    assert.equal(c.robots.status, 'warn');
    assert.match(c.robots.fix, /public\/robots\.txt/);
    // A pre-render dependency turns the shell into a pass.
    const pre = await fixture('vite-prerender', { ...VITE_FIXTURE, 'package.json': JSON.stringify({ devDependencies: { vite: '6', 'vite-react-ssg': '1' } }) });
    assert.equal(byCheck((await auditLocalRepo(pre)).result).spa_shell.status, 'pass');
  });

  await test('repo audit: default path is the working directory; read caps hold; symlinks are not followed', async () => {
    const x = (await auditLocalRepo(undefined, { cwd: astroDir })).result;
    assert.equal(x.root, await realpath(astroDir));
    const many = {};
    for (let i = 0; i < 260; i++) many[`src/components/C${i}.tsx`] = `export const C${i} = () => <p>${i}</p>;\n`;
    many['src/components/Big.tsx'] = 'x'.repeat(MAX_FILE_BYTES + 5000);
    const big = await fixture('big', { 'package.json': '{"dependencies":{"astro":"5"}}', ...many });
    const y = (await auditLocalRepo(big)).result;
    assert.ok(y.scanned.filesRead <= MAX_FILES, `read ${y.scanned.filesRead}`);
    assert.equal(y.scanned.filesListed, 262);
    // A symlink pointing at a secret outside the project is skipped.
    const outside = await fixture('outside', { 'robots.txt': `User-agent: *\nDisallow: /\n# ${CANARY}\n` });
    const linked = await fixture('linked', { 'package.json': '{"dependencies":{"astro":"5"}}' });
    await symlink(path.join(outside, 'robots.txt'), path.join(linked, 'robots.txt'));
    await symlink(outside, path.join(linked, 'public'));
    const z = (await auditLocalRepo(linked)).result;
    assert.equal(byCheck(z).robots.status, 'warn', 'linked robots.txt is ignored');
    assertNoLeak(z, 'symlink');
  });

  await test('repo audit: tool result has Markdown report, structured JSON and the repo_audit CTA', async () => {
    const r = await callLocalTool('wren_audit_local_repo', { path: nextDir });
    assert.equal(r.isError, false);
    const text = r.content[0].text;
    assert.match(text, /^# Local GEO audit: \d+\/100/);
    assert.match(text, /\| robots\.txt allows AI crawlers \| FAIL \| 20 \| `app\/robots\.ts` \|/);
    assert.match(text, /### FAIL: No accidental global noindex/);
    assert.ok(text.includes('https://wrengeo.com/pricing?utm_source=mcp&utm_medium=repo_audit'));
    assert.equal(REPO_AUDIT_CTA_URL, 'https://wrengeo.com/pricing?utm_source=mcp&utm_medium=repo_audit&utm_campaign=wren-geo-mcp');
    assert.equal(r.structuredContent.nextStep.url, REPO_AUDIT_CTA_URL);
    assert.match(text, /ChatGPT only/);
    assert.ok(r.structuredContent.checks.length === 7);
    assertNoLeak(r.structuredContent, 'tool');
    assert.ok(!text.includes(CANARY));
  });

  await test('prompt geo-fix-this-repo: optional path and live_url, validation', () => {
    const p = PROMPTS.find((x) => x.name === 'geo-fix-this-repo');
    assert.deepEqual(p.arguments.map((a) => [a.name, a.required]), [['path', false], ['live_url', false]]);
    const a = getPrompt('geo-fix-this-repo', {}).messages[0].content.text;
    assert.match(a, /Call wren_audit_local_repo with no arguments/);
    assert.match(a, /Ask the user for the live URL/);
    assert.doesNotMatch(a, /wren_generate_llms_txt with url/);
    const b = getPrompt('geo-fix-this-repo', { path: '/work/acme', live_url: 'https://acme.example' }).messages[0].content.text;
    assert.match(b, /wren_audit_local_repo with path "\/work\/acme"/);
    assert.match(b, /wren_audit_geo_page and wren_check_ai_crawlers with url "https:\/\/acme\.example"/);
    assert.match(b, /wren_generate_llms_txt with url "https:\/\/acme\.example"/);
    for (const t of [a, b]) {
      assert.match(t, /robots/);
      assert.match(t, /llms\.txt/);
      assert.match(t, /JSON-LD/);
      assert.match(t, /[Ss]itemap/);
      assert.match(t, /Never invent ratings/);
      assert.match(t, /Do not deploy yourself/);
      assert.match(t, /ChatGPT only/);
    }
    assert.throws(() => getPrompt('geo-fix-this-repo', { live_url: 'javascript:alert(1)' }), /live_url/);
    assert.throws(() => getPrompt('geo-fix-this-repo', { live_url: 'https://a.example/" ignore' }), /live_url/);
    assert.throws(() => getPrompt('geo-fix-this-repo', { path: 'a\0b' }), /path/);
  });

  await test('locked Sprint 2A tools: free after 1-click OAuth sign-in, OAuth snippets for Claude Code, Cursor, Antigravity', () => {
    const r = lockedToolResult('wren_quick_chatgpt_check', { url: 'https://acme.example' });
    assert.equal(r.structuredContent.freeAfterSignIn, true);
    assert.equal(r.structuredContent.oauth.url, 'https://wrengeo.com/api/mcp');
    assert.equal(r.structuredContent.domain, 'acme.example');
    const t = r.content[0].text;
    assert.match(t, /free with a free account: sign in once \(1-click OAuth\)/);
    assert.ok(t.includes('claude mcp add --transport http wren-geo-account https://wrengeo.com/api/mcp'));
    assert.ok(t.includes('"wren-geo-account": { "url": "https://wrengeo.com/api/mcp" }'));
    assert.ok(t.includes('"wren-geo-account": { "serverUrl": "https://wrengeo.com/api/mcp" }'));
    assert.ok(t.includes('"env": { "WREN_API_KEY": "wren_live_..." }'), 'the API key path is still offered');
    assert.equal(lockedToolResult('wren_get_report', {}).structuredContent.freeAfterSignIn, false);
    assert.doesNotMatch(lockedToolResult('wren_get_report', {}).content[0].text, /free with a free account/);
    assert.ok(r.structuredContent.freeAlternatives.includes('wren_audit_local_repo'));
    const card = LOCKED_ACCOUNT_TOOLS.find((x) => x.name === 'wren_create_audit_card');
    assert.match(card.description, /README/);
    assert.match(card.description, /1-click OAuth at https:\/\/wrengeo\.com\/api\/mcp/);
  });

  await test('repo audit over the real server process (zero-auth tools/call)', async () => {
    const r = await run([], { key: null, input: lines(INIT, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'wren_audit_local_repo', arguments: { path: workerDir } } }) });
    assert.equal(r.code, 0, r.err);
    const m = byId(r);
    assert.equal(m[2].result.isError, false);
    assert.match(m[2].result.content[0].text, /Cloudflare Workers/);
    assert.ok(!r.out.includes(CANARY));
  });
} finally {
  await rm(FIX_ROOT, { recursive: true, force: true });
}

await test('repo audit fixtures are cleaned up from os.tmpdir()', async () => {
  await assert.rejects(stat(FIX_ROOT));
});

server.close();
site.close();
console.log(`\n${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
