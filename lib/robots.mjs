// robots.txt parsing and matching (RFC 9309). Adapted from wren-ai-crawler-check.

/** Parse robots.txt into { groups: [{ agents, rules: [{allow, path}] }], sitemaps: [url] }. */
export function parseRobots(text) {
  const groups = [];
  const sitemaps = [];
  let current = null;
  let lastWasAgent = false;
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const m = line.match(/^([A-Za-z-]+)\s*:\s*(.*)$/);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const value = m[2].trim();
    if (key === 'user-agent') {
      if (!current || !lastWasAgent) {
        current = { agents: [], rules: [] };
        groups.push(current);
      }
      current.agents.push(value.toLowerCase());
      lastWasAgent = true;
    } else if (key === 'allow' || key === 'disallow') {
      lastWasAgent = false;
      if (current) current.rules.push({ allow: key === 'allow', path: value });
    } else {
      if (key === 'sitemap' && value) sitemaps.push(value);
      lastWasAgent = false;
    }
  }
  return { groups, sitemaps };
}

/** Rules for one crawler: its own groups merged, else the * groups. */
export function rulesFor(groups, botName) {
  const token = botName.toLowerCase();
  const own = groups.filter((g) => g.agents.includes(token));
  if (own.length) return { matchedAgent: botName, rules: own.flatMap((g) => g.rules) };
  const star = groups.filter((g) => g.agents.includes('*'));
  if (star.length) return { matchedAgent: '*', rules: star.flatMap((g) => g.rules) };
  return { matchedAgent: null, rules: [] };
}

function patternToRegex(pattern) {
  let p = pattern;
  const anchored = p.endsWith('$');
  if (anchored) p = p.slice(0, -1);
  const body = p
    .split('*')
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp('^' + body + (anchored ? '$' : ''));
}

/** Longest match wins; on a tie Allow wins; an empty Disallow allows everything. */
export function isAllowed(rules, path) {
  let best = null;
  for (const r of rules) {
    if (r.path === '') continue;
    if (!patternToRegex(r.path).test(path)) continue;
    const len = r.path.length;
    if (!best || len > best.len || (len === best.len && r.allow && !best.allow)) best = { len, allow: r.allow, rule: r };
  }
  return best ? { allowed: best.allow, rule: `${best.allow ? 'Allow' : 'Disallow'}: ${best.rule.path}` } : { allowed: true, rule: null };
}
