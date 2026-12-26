// The 6 free local tools (no account, no API key) and the routing helpers the server uses.

import { checkAiCrawlers, crawlerSummary } from './crawlers.mjs';
import { auditGeoPage, auditSummary } from './audit.mjs';
import { generateSchema, schemaSummary, SCHEMA_TYPES } from './schema.mjs';
import { compareCompetitors, compareSummary, MAX_COMPETITORS } from './compare.mjs';
import { generateLlmsTxt, llmsTxtSummary, DEFAULT_MAX_PAGES, MAX_PAGES } from './llmstxt.mjs';
import { auditLocalRepo, repoAuditSummary, MAX_FILES, MAX_FILE_BYTES } from './repo-audit.mjs';
import { FREE_TOOL_PRICING_URL, PLANS } from './version.mjs';
import { LOCKED_ACCOUNT_TOOLS, ACCOUNT_TOOL_NAMES, lockedToolResult } from './account-tools.mjs';

export { LOCKED_ACCOUNT_TOOLS, lockedToolResult };

const urlProp = { type: 'string', description: 'Public https:// URL of the page, e.g. https://example.com/pricing' };
const urlInput = { type: 'object', properties: { url: urlProp }, required: ['url'], additionalProperties: false };

export const LOCAL_TOOLS = [
  {
    name: 'wren_check_ai_crawlers',
    title: 'Check AI crawler access (free, local)',
    description:
      'Free, runs locally, no API key. Checks whether ChatGPT\'s crawlers can read a URL: robots.txt rules for OAI-SearchBot, ' +
      'ChatGPT-User and GPTBot (plus PerplexityBot, ClaudeBot, Google-Extended, Applebot-Extended, CCBot), live fetches with ' +
      'OpenAI user agents to spot 403/WAF blocks, and /llms.txt and sitemap.xml. Public https URLs only.',
    inputSchema: urlInput,
    annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: true },
  },
  {
    name: 'wren_audit_geo_page',
    title: 'Audit one page for GEO basics (free, local)',
    description:
      'Free, runs locally, no API key. Fetches one page and reports what a crawler without JavaScript sees: HTTP status, HTML ' +
      'size against the 2 MB cutoff, word count, title, meta description, canonical, noindex, H1/H2 outline, JSON-LD types, ' +
      '/llms.txt and Markdown negotiation. Returns a transparent 0-100 checklist score with concrete fixes. Public https URLs only.',
    inputSchema: urlInput,
    annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: true },
  },
  {
    name: 'wren_compare_competitors',
    title: 'Compare GEO readiness with competitors (free, local)',
    description:
      `Free, runs locally, no API key. Runs the crawler check and the page audit on your URL and 1-${MAX_COMPETITORS} competitor ` +
      'URLs and returns a side-by-side Markdown table (Score, OAI-SearchBot, PerplexityBot, llms.txt, Markdown Twin, SSR Words, ' +
      'JSON-LD Types) plus the items where a competitor leads you, each with a fix. Measures page basics, not which site ChatGPT ' +
      'recommends. Public https URLs only.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { ...urlProp, description: 'Your page, a public https:// URL, e.g. https://example.com/pricing' },
        competitors: {
          type: 'array',
          items: { type: 'string' },
          minItems: 1,
          maxItems: MAX_COMPETITORS,
          description: `1 to ${MAX_COMPETITORS} competitor pages, public https:// URLs (ideally the same kind of page as yours).`,
        },
      },
      required: ['url', 'competitors'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: true },
  },
  {
    name: 'wren_generate_llms_txt',
    title: 'Generate /llms.txt (free, local)',
    description:
      "Free, runs locally, no API key. Reads the site's robots.txt, sitemap.xml (first child of a sitemap index) or homepage " +
      `links, skips non-content pages (login, signup, app, api, admin, legal, query strings) and reads the title and meta description of up to maxPages pages (default ${DEFAULT_MAX_PAGES}, max ${MAX_PAGES}). ` +
      'Returns a ready-to-commit /llms.txt in the llmstxt.org format plus notes on skipped pages and missing descriptions. Public https URLs only.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { ...urlProp, description: 'Public https:// URL of the site, e.g. https://example.com' },
        maxPages: { type: 'integer', minimum: 1, maximum: MAX_PAGES, description: `Pages to include, homepage counted (default ${DEFAULT_MAX_PAGES}, max ${MAX_PAGES}).` },
      },
      required: ['url'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: true },
  },
  {
    name: 'wren_generate_schema',
    title: 'Generate JSON-LD (free, local)',
    description:
      'Free, runs locally, no network. Builds a deterministic schema.org JSON-LD snippet (Organization, SoftwareApplication, ' +
      'FAQPage, Article or LocalBusiness) from the fields you give, and lists missing required and recommended fields. ' +
      'It never invents values such as ratings, prices or dates.',
    inputSchema: {
      type: 'object',
      properties: {
        type: { type: 'string', enum: SCHEMA_TYPES, description: 'schema.org type to generate.' },
        data: {
          type: 'object',
          description:
            'Fields for the type. Organization: name, url, logo, description, sameAs[], legalName, foundingDate, email, telephone, address{}. ' +
            'SoftwareApplication: name, description, url, applicationCategory, operatingSystem, offers{price, priceCurrency}, publisher, aggregateRating (real reviews only). ' +
            'FAQPage: questions[{question, answer}]. Article: headline, description, author, publisher, publisherLogo, datePublished, dateModified, image, url. ' +
            'LocalBusiness: name, businessType (e.g. Dentist), address{streetAddress, addressLocality, postalCode, addressCountry}, telephone, url, image, openingHours[], geo{latitude, longitude}, priceRange.',
        },
      },
      required: ['type', 'data'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
  },
  {
    name: 'wren_audit_local_repo',
    title: 'Audit this local repo for GEO (free, local)',
    description:
      'Free, runs locally, no API key, no network. Strictly read-only inspection of a project folder (default: the current ' +
      'working directory). Detects the framework (Next.js App/Pages Router, Astro, React Router / Remix, Cloudflare Workers, ' +
      'SvelteKit, Nuxt, Vite SPA, static HTML) and checks robots rules for OAI-SearchBot, ChatGPT-User, PerplexityBot, ClaudeBot ' +
      'and *, sitemap, /llms.txt (H1 + links), JSON-LD, accidental global noindex, empty SPA shells and Accept: text/markdown ' +
      'twins. Returns pass/warn/fail checks with exact file paths and lines, a 0-100 score and framework-specific fix snippets. ' +
      `Never opens .env*, .dev.vars, keys, certificates, .secrets/ or token/secret files; skips node_modules, .git and build output; reads at most ${MAX_FILES} files of ${MAX_FILE_BYTES / 1024} KB.`,
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Project folder to inspect (absolute, relative or ~/...). Defaults to the current working directory.' },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
  },
];
export const LOCAL_TOOL_NAMES = new Set(LOCAL_TOOLS.map((t) => t.name));

// The account tools served by https://wrengeo.com/api/mcp. Without a key they are listed locked and answered with
// lockedToolResult; with a key the live list from the server is what clients see.
export const REMOTE_TOOL_NAMES = ACCOUNT_TOOL_NAMES;

const textResult = (text, structured, isError = false) => {
  const r = { content: [{ type: 'text', text }], isError };
  if (structured) r.structuredContent = structured;
  return r;
};
export const errorResult = (text) => textResult(text, null, true);

const SCHEMA_NEXT_STEP =
  'Structured data helps crawlers read your facts; whether ChatGPT names you for buyer questions is a separate live check ' +
  `(Wren GEO, ChatGPT only; ${PLANS}): ${FREE_TOOL_PRICING_URL}`;

/** Run a local tool. Always resolves to an MCP CallToolResult (errors become isError results). */
export async function callLocalTool(name, args = {}, deps = {}) {
  const a = args && typeof args === 'object' ? args : {};
  const missingUrl = () => errorResult('Missing "url": give a public https:// URL, e.g. https://example.com');
  try {
    if (name === 'wren_check_ai_crawlers' || name === 'wren_audit_geo_page') {
      if (typeof a.url !== 'string' || !a.url.trim()) return missingUrl();
      const run = name === 'wren_check_ai_crawlers' ? checkAiCrawlers : auditGeoPage;
      const r = await run(a.url, deps);
      if (!r.ok) return errorResult(`${r.blocked ? 'URL refused' : 'Check failed'}: ${r.error}`);
      const summary = name === 'wren_check_ai_crawlers' ? crawlerSummary(r.result) : auditSummary(r.result);
      return textResult(summary, r.result);
    }
    if (name === 'wren_compare_competitors') {
      const r = await compareCompetitors(a.url, a.competitors, deps);
      if (!r.ok) return errorResult(`${r.blocked ? 'URL refused' : 'Invalid input'}: ${r.error}`);
      return textResult(compareSummary(r.result), r.result);
    }
    if (name === 'wren_generate_llms_txt') {
      if (typeof a.url !== 'string' || !a.url.trim()) return missingUrl();
      const r = await generateLlmsTxt(a.url, { ...deps, maxPages: a.maxPages });
      if (!r.ok) return errorResult(`${r.blocked ? 'URL refused' : 'Could not build llms.txt'}: ${r.error}`);
      return textResult(llmsTxtSummary(r.result), r.result);
    }
    if (name === 'wren_generate_schema') {
      const r = generateSchema(a.type, a.data);
      if (!r.ok) return errorResult(r.error);
      return textResult(`${schemaSummary(r)}\n\nNext step: ${SCHEMA_NEXT_STEP}`, {
        type: r.type, valid: r.valid, jsonLd: r.jsonLd, snippet: r.snippet, notes: r.notes, nextStep: { text: SCHEMA_NEXT_STEP, url: FREE_TOOL_PRICING_URL },
      });
    }
    if (name === 'wren_audit_local_repo') {
      if (a.path !== undefined && a.path !== null && typeof a.path !== 'string') return errorResult('"path" must be a string (a folder path).');
      const r = await auditLocalRepo(a.path, deps);
      if (!r.ok) return errorResult(`Could not audit the folder: ${r.error}`);
      return textResult(repoAuditSummary(r.result), r.result);
    }
    return errorResult(`Unknown local tool: ${name}`);
  } catch (e) {
    return errorResult(`${name} failed: ${e?.message || e}`);
  }
}
