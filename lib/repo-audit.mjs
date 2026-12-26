// wren_audit_local_repo: a strictly read-only GEO inspection of a local project folder (no network).
//
// Detects the web framework(s), then checks the GEO surfaces the repo controls: robots rules for AI crawlers, sitemap,
// /llms.txt, JSON-LD, accidental global noindex, SPA-only shells and Markdown twins. Returns pass/warn/fail checks with
// exact file paths (and line numbers), a 0-100 score and framework-specific fix snippets.
//
// Safety: nothing is written, nothing is sent anywhere. Symlinks are never followed. Hidden files and folders,
// env files, keys, certificates and anything named like a token or secret are never opened, and their names never
// appear in the output (only a count). At most MAX_FILES files are read, each capped at MAX_FILE_BYTES.

import { open, readdir, realpath, stat } from 'node:fs/promises';
import path from 'node:path';
import { parseRobots, rulesFor, isAllowed } from './robots.mjs';
import { PLANS, wrenLink } from './version.mjs';

export const MAX_FILES = 200;
export const MAX_FILE_BYTES = 256 * 1024;
const MAX_DIRS = 3000;
const MAX_ENTRIES = 30000;
const MAX_DEPTH = 10;

// https://wrengeo.com/pricing?utm_source=mcp&utm_medium=repo_audit&utm_campaign=wren-geo-mcp
export const REPO_AUDIT_CTA_URL = wrenLink('/pricing', 'repo_audit');
const CTA_URL = REPO_AUDIT_CTA_URL;

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', '.next', '.open-next', 'build', 'out', 'coverage', 'vendor', '.secrets',
  '.svelte-kit', '.nuxt', '.output', '.astro', '.wrangler', '.vercel', '.netlify', '.turbo', '.cache',
  'backup', 'backups', '__pycache__', 'tmp', 'temp',
]);
const TEST_PATH = /(^|\/)(__tests__|__mocks__|tests?|fixtures?|e2e|cypress|playwright|scripts)(\/|$)|\.(test|spec|stories)\.[a-z]+$/i;
const SOURCE_EXT = /\.(m?[jt]sx?|cjs|astro|html?|vue|svelte)$/i;

/** True for paths that must never be opened (env, keys, certificates, tokens, secrets). Exported for tests. */
export function isSensitivePath(rel) {
  const parts = String(rel).split(/[\\/]+/);
  const base = parts[parts.length - 1] || '';
  if (parts.some((p) => /^\.(secrets|ssh|aws|gnupg|docker)$/i.test(p))) return true;
  if (/^\.env/i.test(base) || /^\.dev\.vars/i.test(base) || /^\.npmrc$|^\.netrc$|^\.pypirc$/i.test(base)) return true;
  if (/\.(pem|key|p12|pfx|crt|cer|der|jks|keystore|kdbx)$/i.test(base)) return true;
  if (/token|secret|credential|password|passwd|id_rsa|id_ed25519|private[-_.]?key/i.test(base)) return true;
  if (/^\.wren-/i.test(base)) return true;
  return false;
}

// ---------------------------------------------------------------- walking and reading

async function walk(root) {
  const files = []; // { rel, size }
  const dirs = new Set(); // relative dir paths
  let sensitive = 0;
  let entries = 0;
  let truncated = false;
  const queue = [{ abs: root, rel: '', depth: 0 }];
  let dirCount = 0;
  while (queue.length) {
    const d = queue.shift();
    if (++dirCount > MAX_DIRS) { truncated = true; break; }
    let list;
    try {
      list = await readdir(d.abs, { withFileTypes: true });
    } catch {
      continue;
    }
    list.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of list) {
      if (++entries > MAX_ENTRIES) { truncated = true; break; }
      const rel = d.rel ? `${d.rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) continue; // never follow links out of the project
      if (isSensitivePath(rel)) { sensitive++; continue; }
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name) || (e.name.startsWith('.') && e.name !== '.well-known')) continue;
        if (d.depth + 1 > MAX_DEPTH) { truncated = true; continue; }
        dirs.add(rel);
        queue.push({ abs: path.join(d.abs, e.name), rel, depth: d.depth + 1 });
      } else if (e.isFile()) {
        if (e.name.startsWith('.')) continue; // hidden files are never read
        files.push({ rel });
      }
    }
    if (truncated && entries > MAX_ENTRIES) break;
  }
  return { files, dirs, sensitive, truncated };
}

const SPECIAL = /(^|\/)(package\.json|index\.html?|_headers|vercel\.json|netlify\.toml|llms(-full)?\.txt|robots(\.txt)?(\.[mc]?[jt]s)?|middleware\.[mc]?[jt]s|(next|astro|vite|svelte|nuxt|remix|react-router)\.config\.[mc]?[jt]s|app\.html|root\.[jt]sx?|hooks\.server\.[jt]s)$/i;
const LAYOUTISH = /(^|\/)(layouts?|_app|_document|head|basehead|seo|meta)[^/]*$|(^|\/)layouts?\//i;
const SERVERISH = /(^|\/)(worker|server|index|entry\.server|_worker)\.[mc]?[jt]sx?$|(^|\/)(worker|functions|middleware)\//i;
const APPISH = /(^|\/)(src|app|pages|routes|components|public|static|layouts)\//i;

function priority(rel) {
  if (SPECIAL.test(rel)) return 0;
  if (LAYOUTISH.test(rel)) return 1;
  if (SERVERISH.test(rel)) return 2;
  if (APPISH.test(rel)) return 3;
  return 4;
}

function wantsRead(rel) {
  if (TEST_PATH.test(rel)) return false;
  if (/\.d\.ts$|\.min\.js$/i.test(rel)) return false;
  return SPECIAL.test(rel) || SOURCE_EXT.test(rel);
}

async function readCapped(abs) {
  let fh;
  try {
    fh = await open(abs, 'r');
    const buf = Buffer.alloc(MAX_FILE_BYTES);
    const { bytesRead } = await fh.read(buf, 0, MAX_FILE_BYTES, 0);
    const s = (await fh.stat()).size;
    return { text: buf.subarray(0, bytesRead).toString('utf8'), truncated: s > MAX_FILE_BYTES };
  } catch {
    return null;
  } finally {
    await fh?.close().catch(() => {});
  }
}

const lineOf = (text, index) => text.slice(0, index).split('\n').length;
const COMMENT_LINE = /^\s*(\/\/|\/\*|\*|#|<!--)/;

// Sub-projects: a folder with its own package.json, netlify.toml, wrangler config or vercel.json. Findings in a nested
// sub-project (a relay, docs site, example) do not decide the main site's result.
const PROJECT_MARKER = /(^|\/)(package\.json|netlify\.toml|vercel\.json|wrangler\.(jsonc?|toml))$/;
function projectMap(files) {
  const dirs = [...new Set(files.filter((f) => PROJECT_MARKER.test(f.rel)).map((f) => (f.rel.includes('/') ? f.rel.slice(0, f.rel.lastIndexOf('/')) : '')))];
  const depth = (d) => (d ? d.split('/').length : 0);
  const main = dirs.length ? dirs.reduce((a, b) => (depth(b) < depth(a) ? b : a)) : '';
  const ownerOf = (rel) => dirs.filter((d) => d === '' || rel.startsWith(d + '/')).reduce((a, b) => (depth(b) > depth(a) ? b : a), '');
  return { main, isNested: (rel) => dirs.length > 0 && ownerOf(rel) !== main && !(main === '' && ownerOf(rel) === '') };
}
const has = (files, re) => files.filter((f) => re.test(f.rel)).map((f) => f.rel);

// ---------------------------------------------------------------- framework detection

const FRAMEWORKS = {
  nextjs: 'Next.js',
  astro: 'Astro',
  'react-router': 'React Router (framework mode)',
  remix: 'Remix',
  sveltekit: 'SvelteKit',
  nuxt: 'Nuxt',
  'vite-spa': 'Vite SPA',
  'cloudflare-workers': 'Cloudflare Workers',
  'static-html': 'Static HTML',
};
const SSR_FRAMEWORKS = new Set(['nextjs', 'astro', 'react-router', 'remix', 'sveltekit', 'nuxt']);
const PRERENDER_DEPS = ['vite-plugin-prerender', 'vite-ssg', 'react-snap', '@prerenderer/rollup-plugin', 'vike', 'vite-plugin-ssr', 'vite-react-ssg', '@vitejs/plugin-react-ssr', 'react-helmet-async-prerender'];

function detectFrameworks(files, dirs, texts) {
  const deps = new Set();
  for (const f of files) {
    if (!/(^|\/)package\.json$/.test(f.rel) || !texts.has(f.rel)) continue;
    try {
      const j = JSON.parse(texts.get(f.rel));
      for (const k of ['dependencies', 'devDependencies', 'peerDependencies']) for (const n of Object.keys(j?.[k] || {})) deps.add(n);
    } catch {}
  }
  const cfg = (name) => has(files, new RegExp(`(^|/)${name}\\.config\\.[mc]?[jt]s$`)).length > 0;
  const found = new Map(); // id -> evidence
  const add = (id, why) => !found.has(id) && found.set(id, why);
  if (deps.has('next') || cfg('next')) {
    const appRouter = [...dirs].some((d) => /(^|\/)(src\/)?app$/.test(d)) && has(files, /(^|\/)(src\/)?app\/layout\.[jt]sx?$/).length > 0;
    const pagesRouter = [...dirs].some((d) => /(^|\/)(src\/)?pages$/.test(d));
    add('nextjs', `next${appRouter ? ' (App Router)' : ''}${pagesRouter && !appRouter ? ' (Pages Router)' : ''}${appRouter && pagesRouter ? ' + Pages Router' : ''}`);
  }
  if (deps.has('astro') || cfg('astro')) add('astro', 'astro');
  if (deps.has('@react-router/dev') || cfg('react-router')) add('react-router', '@react-router/dev');
  if ([...deps].some((d) => d.startsWith('@remix-run/')) || cfg('remix')) add('remix', '@remix-run');
  if (deps.has('@sveltejs/kit') || cfg('svelte') && has(files, /(^|\/)src\/routes\//).length) add('sveltekit', '@sveltejs/kit');
  if (deps.has('nuxt') || cfg('nuxt')) add('nuxt', 'nuxt');
  const wrangler = has(files, /(^|\/)wrangler\.(jsonc?|toml)$/);
  if (wrangler.length) add('cloudflare-workers', wrangler[0]);
  if ((deps.has('vite') || cfg('vite')) && ![...found.keys()].some((k) => SSR_FRAMEWORKS.has(k))) add('vite-spa', 'vite');
  if (!found.size || (found.size === 1 && found.has('cloudflare-workers'))) {
    const html = has(files, /(^|\/)index\.html?$/);
    if (html.length) add('static-html', html[0]);
  }
  const prerender = PRERENDER_DEPS.filter((d) => deps.has(d));
  return { ids: [...found.keys()], evidence: Object.fromEntries(found), deps, prerender };
}

function primaryFramework(ids) {
  for (const id of ['nextjs', 'astro', 'react-router', 'remix', 'sveltekit', 'nuxt', 'vite-spa', 'static-html', 'cloudflare-workers']) if (ids.includes(id)) return id;
  return 'unknown';
}

const STATIC_DIR = { nextjs: 'public', astro: 'public', 'react-router': 'public', remix: 'public', sveltekit: 'static', nuxt: 'public', 'vite-spa': 'public', 'static-html': '.', 'cloudflare-workers': 'public', unknown: 'public' };

// ---------------------------------------------------------------- checks

const AI_BOTS = ['OAI-SearchBot', 'ChatGPT-User', 'PerplexityBot', 'ClaudeBot'];

/** Groups from a robots.ts / robots.js (Next.js MetadataRoute.Robots), read heuristically. */
function groupsFromRobotsCode(text) {
  const groups = [];
  for (const m of text.matchAll(/\{[^{}]*userAgent[^{}]*\}/g)) {
    const block = m[0];
    const ua = block.match(/userAgent\s*:\s*(\[[^\]]*\]|['"`][^'"`]+['"`])/);
    if (!ua) continue;
    const agents = [...ua[1].matchAll(/['"`]([^'"`]+)['"`]/g)].map((x) => x[1].toLowerCase());
    const rules = [];
    for (const kind of ['allow', 'disallow']) {
      const v = block.match(new RegExp(`\\b${kind}\\s*:\\s*(\\[[^\\]]*\\]|['"\`][^'"\`]*['"\`])`));
      if (v) for (const p of v[1].matchAll(/['"`]([^'"`]*)['"`]/g)) rules.push({ allow: kind === 'allow', path: p[1] });
    }
    groups.push({ agents, rules, index: m.index });
  }
  return groups;
}

/** robots.txt text, or the robots lines inside a code file (template literal, string array, inline Response). */
function robotsBody(text, isCode) {
  if (!isCode) return text;
  return text
    .split('\n')
    .map((l) => l.replace(/^.*?(?=\b(User-agent|Allow|Disallow|Sitemap)\s*:)/i, '').replace(/(\\n)?['"`]\s*[,+)\];]*\s*$/, ''))
    .flatMap((l) => l.split('\\n'))
    .join('\n');
}

function checkRobots(files, texts, fw, proj) {
  const named = has(files, /(^|\/)robots(\.txt)?(\.[mc]?[jt]s)?$/i);
  const inline = [...texts.keys()].filter((rel) => !named.includes(rel) && SOURCE_EXT.test(rel) && /(^\s*|['"`])User-agent\s*:\s*\S/im.test(texts.get(rel)));
  const sources = [...named, ...inline];
  const bots = [];
  const problems = [];
  for (const rel of sources) {
    const text = texts.get(rel);
    if (text == null) continue;
    let groups;
    if (/^\s*['"`]?User-agent\s*:/im.test(text) || /['"`]User-agent\s*:/i.test(text)) groups = parseRobots(robotsBody(text, SOURCE_EXT.test(rel))).groups;
    else if (/userAgent/.test(text)) groups = groupsFromRobotsCode(text);
    else continue;
    for (const bot of [...AI_BOTS, '*']) {
      const { matchedAgent, rules } = bot === '*' ? rulesFor(groups.filter((g) => g.agents.includes('*')), '*') : rulesFor(groups, bot);
      const verdict = isAllowed(rules, '/');
      bots.push({ file: rel, bot, matchedAgent, allowedRoot: verdict.allowed, rule: verdict.rule });
      if (!verdict.allowed) {
        let line = null;
        const idx = text.search(new RegExp(bot === '*' ? 'User-agent\\s*:\\s*\\*|userAgent\\s*:\\s*[\'"`]\\*' : bot.replace(/[-]/g, '\\-'), 'i'));
        if (idx >= 0) line = lineOf(text, idx);
        problems.push({ file: rel, line, bot, rule: verdict.rule, via: matchedAgent });
      }
    }
  }
  const dir = STATIC_DIR[fw];
  const fix = fw === 'nextjs'
    ? `// app/robots.ts\nimport type { MetadataRoute } from 'next';\nexport default function robots(): MetadataRoute.Robots {\n  return {\n    rules: [\n      { userAgent: ['OAI-SearchBot', 'ChatGPT-User', 'PerplexityBot', 'ClaudeBot'], allow: '/' },\n      { userAgent: '*', allow: '/', disallow: ['/api/', '/admin/'] },\n    ],\n    sitemap: 'https://example.com/sitemap.xml',\n  };\n}`
    : `# ${dir === '.' ? '' : dir + '/'}robots.txt\nUser-agent: OAI-SearchBot\nAllow: /\n\nUser-agent: ChatGPT-User\nAllow: /\n\nUser-agent: *\nAllow: /\nDisallow: /admin/\n\nSitemap: https://example.com/sitemap.xml`;
  if (!sources.length) {
    return { id: 'robots', label: 'robots.txt allows AI crawlers', status: 'warn', files: [], detail: 'No robots.txt or robots route found. Crawlers may read everything, but there is no Sitemap: line and no explicit OAI-SearchBot / ChatGPT-User allow.', fix, botRules: [] };
  }
  const nestedOnly = problems.length && problems.every((p) => proj.isNested(p.file));
  if (problems.length && nestedOnly) {
    return {
      id: 'robots', label: 'robots.txt allows AI crawlers', status: 'warn', files: sources,
      detail: `The main site's robots rules allow AI crawlers, but a nested sub-project blocks them: ${[...new Set(problems.map((p) => p.file))].join(', ')}. Fine if that sub-project is private (a relay, staging or admin app); otherwise remove its "Disallow: /".`,
      botRules: bots, blocked: problems,
    };
  }
  if (problems.length) {
    problems.splice(0, problems.length, ...problems.filter((p) => !proj.isNested(p.file)));
    const blockedAi = [...new Set(problems.map((p) => p.bot))];
    return {
      id: 'robots', label: 'robots.txt allows AI crawlers', status: 'fail', files: sources,
      detail: `Disallow: / blocks ${blockedAi.join(', ')}: ` + problems.map((p) => `${p.file}${p.line ? ':' + p.line : ''} (${p.bot}${p.via && p.via !== p.bot ? ' via ' + p.via : ''}, ${p.rule})`).join('; ') + '.',
      fix: `Remove the "Disallow: /" for these agents (keep blocks only for private paths like /admin/ or /api/). Example:\n\n${fix}`,
      botRules: bots, blocked: problems,
    };
  }
  return { id: 'robots', label: 'robots.txt allows AI crawlers', status: 'pass', files: sources, detail: `OAI-SearchBot, ChatGPT-User, PerplexityBot, ClaudeBot and * can read / (${sources.join(', ')}).`, botRules: bots };
}

/** A request router matching a path: pathname === '/x', path === "/x", .get('/x', ...), case '/x':. */
const ROUTE_RE = (p) => new RegExp(`(path(name)?\\s*===?\\s*|\\.(get|all|route)\\(\\s*|case\\s+)['"\`]\\/${p}['"\`]`);

function checkSitemap(files, texts, det, fw) {
  const fileHits = has(files, /(^|\/)sitemap[^/]*\.(xml|[mc]?[jt]s)$|(^|\/)sitemap(\.xml)?\/\+server\.[jt]s$|(^|\/)(next-)?sitemap\.config\.[mc]?js$/i);
  const deps = ['@astrojs/sitemap', 'next-sitemap', '@nuxtjs/sitemap', 'vite-plugin-sitemap', 'svelte-sitemap', 'sitemap'].filter((d) => det.deps.has(d));
  const routeHits = [...texts.keys()].filter((rel) => !fileHits.includes(rel) && SOURCE_EXT.test(rel) && ROUTE_RE('sitemap(-index)?\\.xml').test(texts.get(rel)));
  const robotsSitemap = [...texts.entries()].some(([rel, t]) => /robots/i.test(rel) && /^\s*['"`]?Sitemap\s*:|sitemap\s*:\s*['"`]https?:/im.test(t));
  const files_ = [...fileHits, ...routeHits];
  const fix = fw === 'nextjs'
    ? `// app/sitemap.ts\nimport type { MetadataRoute } from 'next';\nexport default function sitemap(): MetadataRoute.Sitemap {\n  return [\n    { url: 'https://example.com/', lastModified: new Date() },\n    { url: 'https://example.com/pricing', lastModified: new Date() },\n  ];\n}`
    : fw === 'astro'
      ? `npx astro add sitemap\n// astro.config.mjs must set: site: 'https://example.com'`
      : fw === 'nuxt'
        ? 'npx nuxi module add @nuxtjs/sitemap'
        : `Add ${STATIC_DIR[fw] === '.' ? '' : STATIC_DIR[fw] + '/'}sitemap.xml listing every public page (or generate it at build time), and point robots.txt at it with "Sitemap: https://example.com/sitemap.xml".`;
  if (files_.length || deps.length) {
    const note = robotsSitemap ? '' : ' robots.txt has no Sitemap: line; add one.';
    return { id: 'sitemap', label: 'Sitemap', status: robotsSitemap || !has(files, /robots/i).length ? 'pass' : 'warn', files: files_, detail: `Sitemap found: ${[...files_, ...deps.map((d) => `dependency ${d}`)].join(', ')}.${note}`, ...(robotsSitemap ? {} : { fix: 'Sitemap: https://example.com/sitemap.xml   # add to robots.txt' }) };
  }
  return { id: 'sitemap', label: 'Sitemap', status: 'fail', files: [], detail: 'No sitemap.xml, sitemap route or sitemap integration found.', fix };
}

/** Basic llmstxt.org shape: H1 first, optional "> " summary, at least one Markdown link. Exported for tests. */
export function llmsTxtSpec(text) {
  const lines = String(text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const h1 = /^# \S/.test(lines[0] || '');
  const summary = lines.some((l) => /^> \S/.test(l));
  const links = (String(text || '').match(/\[[^\]]+\]\((https?:\/\/|\/)[^)\s]+\)/g) || []).length;
  return { h1, summary, links, ok: h1 && links > 0 };
}

function checkLlmsTxt(files, texts, fw) {
  const statics = has(files, /(^|\/)llms\.txt$/i);
  const routes = has(files, /(^|\/)llms\.txt(\.[mc]?[jt]s|\/(route|\+server)\.[mc]?[jt]s)$/i);
  const codeRoutes = [...texts.keys()].filter((rel) => !routes.includes(rel) && SOURCE_EXT.test(rel) && ROUTE_RE('llms\\.txt').test(texts.get(rel)) && !/robots/i.test(rel));
  const full = has(files, /(^|\/)llms-full\.txt(\.[mc]?[jt]s)?$/i);
  const dir = STATIC_DIR[fw];
  const target = dir === '.' ? 'llms.txt' : `${dir}/llms.txt`;
  const fix = `# ${target}\n# Example Co\n\n> One plain sentence about what the site offers and for whom.\n\n## Key pages\n\n- [Pricing](https://example.com/pricing): plans and what each includes\n- [Features](https://example.com/features): what the product does\n- [Docs](https://example.com/docs): setup and how-to guides\n\nTip: run wren_generate_llms_txt with your live URL to draft this from your sitemap.`;
  if (statics.length) {
    const spec = llmsTxtSpec(texts.get(statics[0]));
    const missing = [!spec.h1 && 'an H1 ("# Site name") as the first line', !spec.links && 'at least one Markdown link', !spec.summary && 'a "> " one-line summary'].filter(Boolean);
    const status = spec.ok ? (spec.summary ? 'pass' : 'warn') : 'warn';
    return { id: 'llms_txt', label: '/llms.txt', status, files: [...statics, ...full], spec, hasFull: full.length > 0, detail: `${statics[0]} found (${spec.links} links${full.length ? ', llms-full.txt too' : ''}).${missing.length ? ' Missing: ' + missing.join(', ') + '.' : ''}`, ...(missing.length ? { fix } : {}) };
  }
  if (routes.length || codeRoutes.length) {
    return { id: 'llms_txt', label: '/llms.txt', status: 'pass', files: [...routes, ...codeRoutes, ...full], hasFull: full.length > 0, detail: `/llms.txt is served by code: ${[...routes, ...codeRoutes].join(', ')}. Check the live output with wren_check_ai_crawlers.` };
  }
  return { id: 'llms_txt', label: '/llms.txt', status: 'fail', files: [], hasFull: full.length > 0, detail: `No llms.txt found. Add ${target}.`, fix };
}

function checkJsonLd(texts, fw) {
  const hits = [];
  const types = new Set();
  for (const [rel, t] of texts) {
    if (!SOURCE_EXT.test(rel)) continue;
    const i = t.search(/type\s*[=:]\s*\{?\s*['"`]application\/ld\+json/);
    if (i < 0) continue;
    hits.push(`${rel}:${lineOf(t, i)}`);
    for (const m of t.matchAll(/['"]?@type['"]?\s*:\s*['"`]([A-Za-z]+)['"`]/g)) types.add(m[1]);
  }
  const fix = fw === 'nextjs'
    ? `// app/layout.tsx (inside <body>)\nconst jsonLd = { '@context': 'https://schema.org', '@type': 'Organization', name: 'Example Co', url: 'https://example.com' };\n<script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd).replace(/</g, '\\\\u003c') }} />`
    : fw === 'astro'
      ? `---\n// src/layouts/BaseLayout.astro\nconst jsonLd = { '@context': 'https://schema.org', '@type': 'Organization', name: 'Example Co', url: 'https://example.com' };\n---\n<script type="application/ld+json" set:html={JSON.stringify(jsonLd)} />`
      : fw === 'nuxt'
        ? `useHead({ script: [{ type: 'application/ld+json', innerHTML: JSON.stringify({ '@context': 'https://schema.org', '@type': 'Organization', name: 'Example Co', url: 'https://example.com' }) }] })`
        : `<!-- in the <head> of your layout / index.html -->\n<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Example Co","url":"https://example.com"}</script>`;
  if (hits.length) return { id: 'json_ld', label: 'JSON-LD structured data', status: 'pass', files: hits.slice(0, 8), types: [...types].sort(), detail: `JSON-LD in ${hits.length} file(s)${types.size ? `, types: ${[...types].sort().join(', ')}` : ''}.` };
  return { id: 'json_ld', label: 'JSON-LD structured data', status: 'fail', files: [], types: [], detail: 'No application/ld+json found in templates, layouts or components.', fix: `${fix}\n\nRun wren_generate_schema (Organization, SoftwareApplication, FAQPage, Article, LocalBusiness) with real facts from the site; never add fake ratings or prices.` };
}

const GLOBAL_FILE = /(^|\/)(layout|_app|_document|root|app\.html|index\.html?|middleware|_headers|vercel\.json|netlify\.toml|hooks\.server|worker|_worker|server|entry\.server)(\.[a-z]+)*$|(^|\/)(next|nuxt|astro|vite)\.config\.[mc]?[jt]s$|(^|\/)layouts?\/|(^|\/)(base)?(head|seo|layout)[^/]*\.(astro|[jt]sx|vue|svelte)$/i;
const NOINDEX_PATTERNS = [
  /<meta[^>]*name\s*=\s*["'{`]*robots["'}`]*[^>]*content\s*=\s*["'{`]*[^"'>]*noindex/gi,
  /<meta[^>]*content\s*=\s*["'{`]*[^"'>]*noindex[^>]*name\s*=\s*["'{`]*robots/gi,
  /x-robots-tag["'`]?\s*[:,=]\s*["'`]?[^\n]{0,30}noindex/gi,
  /robots\s*:\s*\{[^}]*\bindex\s*:\s*false/g,
  /robots\s*:\s*["'`][^"'`]*noindex/g,
];
const CONDITIONAL = /\?|&&|\|\||\bif\s*\(|\bcase\b|isPreview|preview|draft|staging|process\.env|import\.meta\.env|NODE_ENV|startsWith|pathname|\bpath\b|\.test\(|includes\(|404|not.?found|error/i;
// Layouts that only wrap private or error pages (app shell, admin, dashboard, account, auth, 404).
const PRIVATE_LAYOUT = /(^|\/)(app|admin|dashboard|account|auth|private|internal|error|404|preview)[-_]?(layout|shell|head)[^/]*$|(^|\/)layouts?\/(app|admin|dashboard|account|auth|private|internal)[^/]*$|(^|\/)(admin|dashboard|account|auth)\/(.*\/)?layout\.[jt]sx?$/i;

function checkNoindex(texts, proj) {
  const global = [];
  const local = [];
  for (const [rel, t] of texts) {
    if (!(SOURCE_EXT.test(rel) || /(^|\/)(_headers|vercel\.json|netlify\.toml)$/.test(rel))) continue;
    for (const re of NOINDEX_PATTERNS) {
      for (const m of t.matchAll(re)) {
        const line = lineOf(t, m.index);
        const lines = t.split('\n');
        if (COMMENT_LINE.test(lines[line - 1] || '')) continue;
        const ctx = lines.slice(Math.max(0, line - 5), line).join('\n');
        let conditional = CONDITIONAL.test(ctx.replace(/<meta|content=|name=/g, ''));
        if (/(^|\/)_headers$/.test(rel)) {
          // _headers: the rule applies to the path on the nearest unindented line above; only /* is site-wide.
          const owner = lines.slice(0, line - 1).reverse().find((l) => /^\S/.test(l) && !l.startsWith('#'));
          conditional = !owner || owner.trim() !== '/*';
        }
        const hit = { file: rel, line, conditional };
        if (GLOBAL_FILE.test(rel) && !PRIVATE_LAYOUT.test(rel) && !proj.isNested(rel)) global.push(hit);
        else local.push(hit);
      }
    }
  }
  const dedupe = (a) => [...new Map(a.map((h) => [`${h.file}:${h.line}`, h])).values()];
  const g = dedupe(global);
  const l = dedupe(local);
  const hard = g.filter((h) => !h.conditional);
  const where = (a) => a.map((h) => `${h.file}:${h.line}`).join(', ');
  if (hard.length) {
    return { id: 'noindex', label: 'No accidental global noindex', status: 'fail', files: hard.map((h) => `${h.file}:${h.line}`), detail: `noindex in a site-wide file: ${where(hard)}. Every page using it is hidden from search and from ChatGPT search.`, fix: 'Delete the noindex (meta robots, metadata robots.index=false or X-Robots-Tag) from the shared layout/header file. If only staging should be hidden, gate it on an env flag, e.g.\n  {import.meta.env.PROD ? null : <meta name="robots" content="noindex" />}' };
  }
  if (g.length) {
    return { id: 'noindex', label: 'No accidental global noindex', status: 'pass', files: g.map((h) => `${h.file}:${h.line}`).slice(0, 8), review: true, detail: `No unconditional global noindex. Conditional noindex in site-wide code (review that it only matches private, preview, error or app pages): ${where(g.slice(0, 5))}.${l.length ? ` Scoped/page-level: ${where(l.slice(0, 5))}.` : ''}` };
  }
  return { id: 'noindex', label: 'No accidental global noindex', status: 'pass', files: l.map((h) => `${h.file}:${h.line}`).slice(0, 8), detail: l.length ? `No global noindex. Scoped or page-level noindex only (private layouts, sub-projects or single pages): ${where(l.slice(0, 5))} (fine for private or thin pages).` : 'No noindex in layouts, middleware or headers.' };
}

function checkSpa(files, texts, det) {
  const ssr = det.ids.filter((id) => SSR_FRAMEWORKS.has(id));
  if (ssr.length) return { id: 'spa_shell', label: 'Server-rendered HTML (not an empty SPA shell)', status: 'pass', files: [], detail: `${ssr.map((id) => FRAMEWORKS[id]).join(', ')} renders HTML on the server or at build time. Keep key pages static or SSR.` };
  const shells = [];
  for (const rel of has(files, /(^|\/)index\.html?$/)) {
    const t = texts.get(rel);
    if (!t) continue;
    const m = t.match(/<div\s+id\s*=\s*["'](root|app|__next|svelte)["'][^>]*>\s*<\/div>/i);
    const body = (t.match(/<body[^>]*>([\s\S]*)<\/body>/i)?.[1] || '').replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    if (m && body.split(' ').filter(Boolean).length < 30) shells.push(`${rel}:${lineOf(t, m.index)}`);
  }
  if (shells.length && !det.prerender.length) {
    return { id: 'spa_shell', label: 'Server-rendered HTML (not an empty SPA shell)', status: 'fail', files: shells, detail: `Empty client-side shell: ${shells.join(', ')}. ChatGPT's crawlers do not run JavaScript, so they see a blank page.`, fix: 'Pre-render the public pages at build time. Options: React Router v7 framework mode with prerender: ["/", "/pricing"] in react-router.config.ts, vite-react-ssg / vite-ssg, or move the marketing pages to Astro and keep the app as a SPA under /app. At minimum, put real <title>, meta description and a text summary inside index.html.' };
  }
  if (shells.length) return { id: 'spa_shell', label: 'Server-rendered HTML (not an empty SPA shell)', status: 'pass', files: shells, detail: `SPA shell with a pre-render step (${det.prerender.join(', ')}). Confirm the built HTML of key pages has text.` };
  return { id: 'spa_shell', label: 'Server-rendered HTML (not an empty SPA shell)', status: 'pass', files: [], detail: det.ids.includes('static-html') ? 'Static HTML with real body text.' : 'No empty SPA shell found.' };
}

function checkMarkdown(files, texts, fw) {
  const twins = has(files, /\.md\.[mc]?[jt]s$|(^|\/)\[[^/]*\]\.md(\.[mc]?[jt]s)?$/i);
  const accept = [...texts.keys()].filter((rel) => SOURCE_EXT.test(rel) && /(content-type['"`]?\s*[:,]\s*['"`]text\/markdown|accept[^\n]{0,80}text\/markdown|text\/markdown[^\n]{0,40}accept|type\s*=\s*["']text\/markdown)/i.test(texts.get(rel)) && !/robots/i.test(rel));
  const hits = [...twins, ...accept];
  if (hits.length) return { id: 'markdown_twin', label: 'Markdown twin (Accept: text/markdown)', status: 'pass', files: hits.slice(0, 8), detail: `Markdown answers found in ${hits.slice(0, 5).join(', ')}.` };
  const fix = fw === 'cloudflare-workers' || fw === 'astro' || fw === 'static-html'
    ? `// Cloudflare: turn on "Markdown for Agents" in the dashboard, or in the worker:\nif ((request.headers.get('accept') || '').includes('text/markdown')) {\n  return new Response(markdownFor(url.pathname), { headers: { 'content-type': 'text/markdown; charset=utf-8', vary: 'accept' } });\n}`
    : fw === 'nextjs'
      ? `// middleware.ts: send agents to a Markdown route\nimport { NextResponse, type NextRequest } from 'next/server';\nexport function middleware(req: NextRequest) {\n  if (req.headers.get('accept')?.includes('text/markdown')) return NextResponse.rewrite(new URL('/md' + req.nextUrl.pathname, req.url));\n}`
      : "Serve a Markdown version of key pages when the request has Accept: text/markdown (content-type text/markdown, Vary: Accept).";
  return { id: 'markdown_twin', label: 'Markdown twin (Accept: text/markdown)', status: 'warn', files: [], detail: 'No Accept: text/markdown handling or .md twins found. Optional, but agents read Markdown faster and more reliably.', fix };
}

const WEIGHTS = { robots: 20, noindex: 20, sitemap: 15, llms_txt: 15, json_ld: 15, spa_shell: 10, markdown_twin: 5 };
const ORDER = ['robots', 'noindex', 'spa_shell', 'sitemap', 'llms_txt', 'json_ld', 'markdown_twin'];

// ---------------------------------------------------------------- main

/** Resolve and validate the folder to audit. Returns { ok, root } or { ok: false, error }. Exported for tests. */
export async function resolveRepoRoot(input, cwd = process.cwd()) {
  if (input !== undefined && input !== null && typeof input !== 'string') return { ok: false, error: '"path" must be a string.' };
  const raw = typeof input === 'string' && input.trim() ? input.trim() : cwd;
  if (raw.includes('\0')) return { ok: false, error: 'Path contains a null byte.' };
  if (raw.length > 4096) return { ok: false, error: 'Path is too long.' };
  const expanded = raw === '~' || raw.startsWith('~/') ? path.join(process.env.HOME || '', raw.slice(1)) : raw;
  let root;
  try {
    root = await realpath(path.resolve(cwd, expanded));
  } catch {
    return { ok: false, error: `Folder not found: ${raw}` };
  }
  const s = await stat(root).catch(() => null);
  if (!s?.isDirectory()) return { ok: false, error: `Not a folder: ${raw}` };
  if (root.split(path.sep).some((p) => /^\.(secrets|ssh|aws|gnupg)$/i.test(p))) return { ok: false, error: 'Refusing to inspect a secrets folder.' };
  if (root === path.parse(root).root) return { ok: false, error: 'Refusing to inspect the filesystem root; give the project folder.' };
  return { ok: true, root };
}

/** Audit a local project folder. Resolves to { ok: true, result } or { ok: false, error }. Never throws. */
export async function auditLocalRepo(input, deps = {}) {
  try {
    const r = await resolveRepoRoot(input, deps.cwd || process.cwd());
    if (!r.ok) return r;
    const root = r.root;
    const walked = await walk(root);
    const { dirs, sensitive, truncated } = walked;
    const files = walked.files.filter((f) => !TEST_PATH.test(f.rel)); // tests, fixtures and scripts are never evidence

    const candidates = files.filter((f) => wantsRead(f.rel)).sort((a, b) => priority(a.rel) - priority(b.rel) || a.rel.length - b.rel.length || a.rel.localeCompare(b.rel));
    const toRead = candidates.slice(0, MAX_FILES);
    const texts = new Map();
    let capped = 0;
    for (const f of toRead) {
      if (isSensitivePath(f.rel)) continue; // second guard
      const got = await readCapped(path.join(root, f.rel));
      if (!got) continue;
      if (got.truncated) capped++;
      texts.set(f.rel, got.text);
    }

    const det = detectFrameworks(files, dirs, texts);
    const fw = primaryFramework(det.ids);
    const proj = projectMap(files);
    const byId = {
      robots: checkRobots(files, texts, fw, proj),
      noindex: checkNoindex(texts, proj),
      spa_shell: checkSpa(files, texts, det),
      sitemap: checkSitemap(files, texts, det, fw),
      llms_txt: checkLlmsTxt(files, texts, fw),
      json_ld: checkJsonLd(texts, fw),
      markdown_twin: checkMarkdown(files, texts, fw),
    };
    const checks = ORDER.map((id) => ({ ...byId[id], weight: WEIGHTS[id] }));
    const score = Math.round(checks.reduce((s, c) => s + (c.status === 'pass' ? c.weight : c.status === 'warn' ? c.weight / 2 : 0), 0));
    const nextStep = {
      text: 'These checks cover what the repo controls. Whether ChatGPT actually names this site for real buyer questions is a separate, live check; ' +
        `Wren GEO runs it (ChatGPT only; ${PLANS}).`,
      url: CTA_URL,
    };
    return {
      ok: true,
      result: {
        root,
        framework: fw === 'unknown' ? null : { id: fw, name: FRAMEWORKS[fw] },
        frameworks: det.ids.map((id) => ({ id, name: FRAMEWORKS[id], evidence: det.evidence[id] })),
        score,
        counts: { pass: checks.filter((c) => c.status === 'pass').length, warn: checks.filter((c) => c.status === 'warn').length, fail: checks.filter((c) => c.status === 'fail').length },
        checks,
        scanned: { filesListed: walked.files.length, filesRead: texts.size, readLimit: MAX_FILES, bytesPerFileLimit: MAX_FILE_BYTES, filesCapped: capped, sensitiveSkipped: sensitive, walkTruncated: truncated },
        nextStep,
      },
    };
  } catch (e) {
    return { ok: false, error: `Could not inspect the folder: ${e?.message || e}` };
  }
}

const ICON = { pass: 'PASS', warn: 'WARN', fail: 'FAIL' };

/** Markdown report for coding agents. */
export function repoAuditSummary(x) {
  const out = [];
  out.push(`# Local GEO audit: ${x.score}/100`);
  out.push('');
  out.push(`Folder: \`${x.root}\``);
  out.push(`Framework: ${x.frameworks.length ? x.frameworks.map((f) => `${f.name} (${f.evidence})`).join(', ') : 'not detected'}`);
  out.push(`Checks: ${x.counts.pass} pass, ${x.counts.warn} warn, ${x.counts.fail} fail. Read ${x.scanned.filesRead} of ${x.scanned.filesListed} files (read-only; ${x.scanned.sensitiveSkipped} env/secret files skipped unopened).`);
  out.push('');
  out.push('| Check | Result | Weight | Where |');
  out.push('|---|---|---|---|');
  for (const c of x.checks) out.push(`| ${c.label} | ${ICON[c.status]} | ${c.weight} | ${c.files?.length ? c.files.slice(0, 3).map((f) => `\`${f}\``).join(', ') : '-'} |`);
  out.push('');
  const todo = x.checks.filter((c) => c.status !== 'pass');
  if (todo.length) {
    out.push('## Fixes (most important first)');
    for (const c of todo) {
      out.push('');
      out.push(`### ${ICON[c.status]}: ${c.label}`);
      out.push(c.detail);
      if (c.fix) out.push('', '```', c.fix, '```');
    }
  } else {
    out.push('All repo-side GEO basics are in place.');
  }
  out.push('');
  out.push('## Passing');
  for (const c of x.checks.filter((c) => c.status === 'pass')) out.push(`- ${c.label}: ${c.detail}`);
  out.push('');
  out.push('After deploy, confirm on the live site with wren_audit_geo_page and wren_check_ai_crawlers (WAF/CDN rules can still block crawlers the repo allows).');
  out.push('');
  out.push(`Next step: ${x.nextStep.text} ${x.nextStep.url}`);
  return out.join('\n');
}
