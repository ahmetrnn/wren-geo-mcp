// The 9 Wren GEO account tools served by https://wrengeo.com/api/mcp.
//
// Two ways in: 1-click OAuth (add https://wrengeo.com/api/mcp as a remote HTTP server; the client opens the Wren GEO
// sign-in) or WREN_API_KEY for this stdio package. A free account gets one live 3-question ChatGPT check
// (wren_quick_chatgpt_check) and shareable audit cards; the full reports need a plan.
//
// Without WREN_API_KEY they are still listed (schemas mirror the server's), each description ending in a clear
// "requires sign-in" note, so an agent can find them when the user asks "does ChatGPT recommend us?". Calling one
// without a key returns a structured next step with tagged links instead of an error code.
// With a key, the live list from the server is used instead and calls are relayed.

import { PLANS, wrenLink, domainOf } from './version.mjs';

export const OAUTH_URL = 'https://wrengeo.com/api/mcp';
export const LOCKED_SUFFIX = `[Requires Wren GEO sign-in: 1-click OAuth at ${OAUTH_URL} or WREN_API_KEY — $1 24h trial at wrengeo.com]`;

const siteArgs = {
  siteId: { type: 'integer', description: 'Site ID from wren_list_sites (optional if domain is given)' },
  domain: { type: 'string', description: 'Domain name, e.g. example.com (optional if siteId is given)' },
};

// Mirrors MCP_TOOLS in the Wren GEO worker (site/src/worker/mcp/index.ts). Keep in sync when a tool changes there.
const BASE = [
  {
    name: 'wren_list_sites',
    title: 'List tracked sites (Wren GEO account)',
    description: 'List all websites tracked in your Wren GEO account with visibility counts, cadence, and open task count.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'wren_get_report',
    title: 'Latest ChatGPT visibility report (Wren GEO account)',
    description: 'Get the latest ChatGPT visibility report for a site: tracked buyer questions, mention/citation status, sentiment, and fact mismatches.',
    inputSchema: { type: 'object', properties: { ...siteArgs }, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'wren_get_current_task',
    title: 'Current page task with draft (Wren GEO account)',
    description: 'Fetch the current open page task for a site, including the full Markdown draft, [ADD] placeholder list, target question, and suggested slug.',
    inputSchema: {
      type: 'object',
      properties: {
        siteId: { type: 'integer', description: 'Site ID (optional if domain or taskId is given)' },
        domain: { type: 'string', description: 'Domain name (optional)' },
        taskId: { type: 'integer', description: 'Specific task ID (optional)' },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'wren_list_sources',
    title: 'Sources ChatGPT cites (Wren GEO account)',
    description: "List the top external domains ChatGPT cites for your site's tracked questions, including citation gaps where competitors appear without you.",
    inputSchema: { type: 'object', properties: { ...siteArgs }, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'wren_mark_task_published',
    title: 'Mark a page task published (Wren GEO account)',
    description: 'Mark a Wren GEO task as published with its live URL on your domain.',
    inputSchema: {
      type: 'object',
      properties: {
        taskId: { type: 'integer', description: 'Task ID to mark done' },
        publishedUrl: { type: 'string', description: 'Live https:// URL on your own domain' },
      },
      required: ['taskId', 'publishedUrl'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  },
  {
    name: 'wren_verify_page',
    title: 'Verify a published page (Wren GEO account)',
    description: 'Verify a published task page (checks HTTP 200, indexable robots, canonical, remaining [ADD] markers, JSON-LD schema, and title match).',
    inputSchema: {
      type: 'object',
      properties: { taskId: { type: 'integer' }, url: { type: 'string', description: 'Optional override URL on the site domain' } },
      required: ['taskId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'wren_ping_indexnow',
    title: 'Ping IndexNow (Wren GEO account)',
    description: "Send an IndexNow ping (Bing / ChatGPT search pipeline) for a published task URL and return the site's IndexNow verification key.",
    inputSchema: {
      type: 'object',
      properties: { taskId: { type: 'integer' }, url: { type: 'string', description: 'Optional override URL on the site domain' } },
      required: ['taskId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  },
  {
    name: 'wren_quick_chatgpt_check',
    title: 'Free live 3-question ChatGPT check (Wren GEO sign-in)',
    description:
      'One free live ChatGPT visibility check for a site, right after the 1-click OAuth sign-in (free account, no card): ' +
      'reads the site, asks ChatGPT 3 real buyer questions and shows whether it names your brand and which competitors it ' +
      'names instead. One check per free account (the same domain again returns the stored result); paid plans use ' +
      'wren_get_report. Asked through the OpenAI API with web search, so it is a first look, not a full report.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Public https:// URL or domain of the site, e.g. https://example.com' },
        country: { type: 'string', description: 'Optional two-letter ISO country for the questions, e.g. US or GB' },
      },
      required: ['url'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  },
  {
    name: 'wren_create_audit_card',
    title: 'Shareable GEO audit card + README badge (Wren GEO sign-in)',
    description:
      'Turn a GEO audit you just ran (e.g. wren_audit_geo_page, wren_check_ai_crawlers or wren_audit_local_repo) into an ' +
      'opt-in public scorecard at https://wrengeo.com/r/<slug> plus an SVG badge and a ready README Markdown snippet. The ' +
      'card is marked as a self-reported snapshot, is noindex and stores no private data. Only call it when the user asks to share.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Public https:// URL that was audited' },
        score: { type: 'number', minimum: 0, maximum: 100, description: 'The audit score, 0-100' },
        crawlerSummary: { description: 'Optional: crawler results (array of {bot, allowed|status}) or a short text note' },
        checks: { type: 'array', description: 'Optional: checklist items ({label, status: pass|warn|fail|info, detail}), max 40', items: { type: 'object' } },
      },
      required: ['url', 'score'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  },
];

/** The account tools as listed when no key is set. */
export const LOCKED_ACCOUNT_TOOLS = BASE.map((t) => ({ ...t, description: `${t.description} ${LOCKED_SUFFIX}` }));
export const ACCOUNT_TOOL_NAMES = new Set(BASE.map((t) => t.name));

const UNLOCKS = [
  'Free after the 1-click OAuth sign-in: one live 3-question ChatGPT check of your site and shareable audit cards with a README badge.',
  'Live ChatGPT checks of the narrow buyer questions your site can win, re-run every 7 or 14 days (ChatGPT only).',
  'Which brands and sources ChatGPT names and cites for those questions, including competitors that appear without you.',
  'One ready-to-publish GEO page for the top question, plus verify and IndexNow steps for after you publish it.',
];

export const ENV_SNIPPET = '"env": { "WREN_API_KEY": "wren_live_..." }';
export const SHELL_SNIPPET = 'export WREN_API_KEY=wren_live_...';
export const OAUTH_SNIPPETS = {
  claudeCode: `claude mcp add --transport http wren-geo-account ${OAUTH_URL}`,
  cursor: `"wren-geo-account": { "url": "${OAUTH_URL}" }`,
  antigravity: `"wren-geo-account": { "serverUrl": "${OAUTH_URL}" }`,
};

/** The structured answer for an account tool called without a key. */
export function lockedToolResult(name, args = {}) {
  const a = args && typeof args === 'object' ? args : {};
  const domain = domainOf(a.domain) || domainOf(a.url) || domainOf(a.publishedUrl) || domainOf(a.site);
  const freeAfterSignIn = name === 'wren_quick_chatgpt_check' || name === 'wren_create_audit_card';
  const startUrl = wrenLink('/', 'agent_trigger');
  // wrengeo.com/start reads ?url= and starts the free scan for that domain; the home page ignores it.
  const scanUrl = domain ? wrenLink('/start', 'agent_trigger', { url: domain }) : null;
  const pricingUrl = wrenLink('/pricing', 'agent_trigger');
  const structured = {
    status: 'requires_api_key',
    freeAfterSignIn,
    oauth: { url: OAUTH_URL, how: 'Add it as a remote (HTTP) MCP server; your client opens the Wren GEO sign-in in one click, no key to copy.', snippets: OAUTH_SNIPPETS },
    tool: name,
    unlocks: UNLOCKS,
    plans: PLANS,
    tracking: 'ChatGPT only',
    links: { start: startUrl, ...(scanUrl ? { scanDomain: scanUrl } : {}), pricing: pricingUrl },
    domain: domain || null,
    setKey: { mcpConfig: ENV_SNIPPET, shell: SHELL_SNIPPET, where: 'wrengeo.com -> Settings -> API (the key starts with wren_live_)' },
    freeAlternatives: ['wren_check_ai_crawlers', 'wren_audit_geo_page', 'wren_compare_competitors', 'wren_generate_llms_txt', 'wren_generate_schema', 'wren_audit_local_repo'],
  };
  const text = [
    `${name} is a Wren GEO account tool and needs a Wren GEO sign-in. Nothing went wrong; it is not unlocked on this machine yet.`,
    ...(freeAfterSignIn ? ['', 'It is free with a free account: sign in once (1-click OAuth) and run it, no card needed.'] : []),
    '',
    'What it unlocks:',
    ...UNLOCKS.map((u) => `- ${u}`),
    '',
    `Plans: ${PLANS}.`,
    `Start: ${startUrl}`,
    ...(scanUrl ? [`Scan ${domain} first (free): ${scanUrl}`] : []),
    `Pricing: ${pricingUrl}`,
    '',
    `Fastest: 1-click OAuth. Add ${OAUTH_URL} as a remote MCP server and approve the sign-in in the browser:`,
    `  Claude Code: ${OAUTH_SNIPPETS.claudeCode}`,
    `  Cursor (mcp.json): ${OAUTH_SNIPPETS.cursor}`,
    `  Antigravity (mcp_config.json): ${OAUTH_SNIPPETS.antigravity}`,
    '',
    'Or, for this local package, create a key under Settings -> API and add this line to the MCP server config:',
    `  ${ENV_SNIPPET}`,
    `(or in a shell: ${SHELL_SNIPPET}), then restart the MCP server.`,
    '',
    `Free tools that work now without a key: ${structured.freeAlternatives.join(', ')}.`,
  ].join('\n');
  return { content: [{ type: 'text', text }], structuredContent: structured, isError: true };
}
