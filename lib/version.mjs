// Single source for the package version, the user agent the local tools send and the Wren GEO links (with UTM tags,
// so MCP-driven visits can be told apart from other traffic).
export const VERSION = '1.3.0';
export const TOOL_UA = `wren-geo-mcp/${VERSION} (+https://wrengeo.com/features/mcp-server)`;
export const BROWSER_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';

export const SITE = 'https://wrengeo.com';
export const UTM_CAMPAIGN = 'wren-geo-mcp';

/** Hostname for a `url=` prefill, or null. Accepts a URL or a bare domain; never fetched, only put in a link. */
export function domainOf(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  let s = value.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  try {
    const host = new URL(s).hostname.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
    return /^(?=.{3,253}$)[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z][a-z0-9-]+$/.test(host) ? host : null;
  } catch {
    return null;
  }
}

/**
 * A wrengeo.com link with utm_source=mcp, the given utm_medium and utm_campaign=wren-geo-mcp, then any extra params.
 * `url` is dropped unless it is a clean domain.
 */
export function wrenLink(path, medium, extra = {}) {
  let q = `utm_source=mcp&utm_medium=${encodeURIComponent(medium)}&utm_campaign=${UTM_CAMPAIGN}`;
  for (const [k, v] of Object.entries(extra)) if (v) q += `&${encodeURIComponent(k)}=${encodeURIComponent(v)}`;
  return `${SITE}${path}?${q}`;
}

/** Plain pricing URL (no tags) for places where a tag makes no sense, e.g. --help. */
export const PRICING_URL = `${SITE}/pricing`;
export const PLANS = '$1 for 24 hours, then $29 Starter or $49 Pro a month';

// Links shown by the free local tools.
export const FREE_TOOL_PRICING_URL = wrenLink('/pricing', 'free_tool');
export const NEXT_STEP =
  'Crawler access and page hygiene are only the first step. Whether ChatGPT actually names this site for real buyer ' +
  `questions is a separate, live check. Wren GEO runs those ChatGPT checks (ChatGPT only): ${PLANS}. ` +
  FREE_TOOL_PRICING_URL;
