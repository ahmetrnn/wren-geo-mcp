// HTML helpers (regex-based, no DOM, no dependencies). Adapted from wren-ai-crawler-check.

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
export function decodeEntities(s) {
  return String(s).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === '#') {
      const code = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : ' ';
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

const clean = (s) => decodeEntities(String(s).replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();

/** Text a crawler sees with JavaScript off: raw HTML minus script/style/template/svg/head. */
export function visibleText(html) {
  return decodeEntities(
    String(html || '')
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<head[\s>][\s\S]*?<\/head>/gi, ' ')
      .replace(/<(script|style|noscript|template|svg|iframe)[\s>][\s\S]*?<\/\1>/gi, ' ')
      .replace(/<[^>]+>/g, ' '),
  )
    .replace(/\s+/g, ' ')
    .trim();
}

export function countWords(html) {
  const text = visibleText(html);
  if (!text) return 0;
  return text.split(' ').filter((w) => /[\p{L}\p{N}]/u.test(w)).length;
}

export function attr(tag, name) {
  const m = tag.match(new RegExp(`\\s${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
  return m ? decodeEntities(m[2] ?? m[3] ?? m[4] ?? '') : null;
}

/** Every JSON-LD block: parsed @type values, plus a count of blocks that are not valid JSON. */
export function extractJsonLd(html) {
  const blocks = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(String(html || '')))) {
    const type = attr('<script ' + m[1] + '>', 'type');
    if (!type || type.trim().toLowerCase() !== 'application/ld+json') continue;
    blocks.push(m[2].trim());
  }
  const types = new Set();
  let invalid = 0;
  const walk = (node) => {
    if (Array.isArray(node)) return node.forEach(walk);
    if (!node || typeof node !== 'object') return;
    const t = node['@type'];
    if (typeof t === 'string') types.add(t);
    else if (Array.isArray(t)) t.filter((x) => typeof x === 'string').forEach((x) => types.add(x));
    for (const v of Object.values(node)) if (v && typeof v === 'object') walk(v);
  };
  for (const b of blocks) {
    try {
      walk(JSON.parse(b));
    } catch {
      invalid++;
    }
  }
  return { blocks: blocks.length, invalid, types: [...types].sort() };
}

/** Title, meta description, robots meta, canonical, lang and the H1-H3 outline. */
export function pageMeta(html) {
  const s = String(html || '');
  const title = (s.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1];
  let robots = null;
  let description = null;
  let canonical = null;
  for (const tag of s.match(/<meta\b[^>]*>/gi) || []) {
    const n = (attr(tag, 'name') || '').toLowerCase();
    if (n === 'robots' || n === 'oai-searchbot') robots = [robots, attr(tag, 'content')].filter(Boolean).join(', ');
    if (n === 'description' && description === null) description = (attr(tag, 'content') || '').replace(/\s+/g, ' ').trim();
  }
  for (const tag of s.match(/<link\b[^>]*>/gi) || []) {
    if ((attr(tag, 'rel') || '').toLowerCase().split(/\s+/).includes('canonical') && canonical === null) canonical = attr(tag, 'href');
  }
  const htmlTag = (s.match(/<html\b[^>]*>/i) || [])[0];
  const headings = [];
  const re = /<h([1-3])\b[^>]*>([\s\S]*?)<\/h\1>/gi;
  let m;
  while ((m = re.exec(s)) && headings.length < 200) headings.push({ level: Number(m[1]), text: clean(m[2]).slice(0, 160) });
  return {
    title: title ? clean(title) : null,
    description,
    robotsMeta: robots,
    canonical,
    lang: htmlTag ? attr(htmlTag, 'lang') : null,
    headings,
  };
}
