// Built-in MCP prompts: four ready workflows that chain the free local tools. They work with or without a key.

import { PLANS, wrenLink } from './version.mjs';

export const PROMPTS = [
  {
    name: 'geo-audit-site',
    title: 'GEO audit of a site (free tools)',
    description: "Check whether ChatGPT's crawlers can read a site, audit the page for GEO basics and fix what the repo controls.",
    arguments: [{ name: 'url', description: 'Public https:// URL of the page to audit, e.g. https://example.com/pricing', required: true }],
  },
  {
    name: 'geo-beat-competitor',
    title: 'Close GEO gaps against competitors (free tools)',
    description: 'Compare your page with 1-3 competitor pages on crawler access, llms.txt, Markdown, server-rendered text and JSON-LD, then fix the gaps.',
    arguments: [
      { name: 'url', description: 'Your page, a public https:// URL', required: true },
      { name: 'competitors', description: 'Comma-separated competitor URLs (1 to 3), e.g. https://a.com, https://b.com', required: true },
    ],
  },
  {
    name: 'geo-create-llms-txt',
    title: 'Create /llms.txt (free tools)',
    description: "Draft a spec-shaped /llms.txt from the site's sitemap and page titles, then add it to the repo.",
    arguments: [{ name: 'url', description: 'Public https:// URL of the site, e.g. https://example.com', required: true }],
  },
  {
    name: 'geo-fix-this-repo',
    title: 'Fix GEO basics in this repo (free tools)',
    description: 'Audit the open project with wren_audit_local_repo, fix robots, /llms.txt, JSON-LD and sitemap in the workspace, then optionally verify the live site.',
    arguments: [
      { name: 'path', description: 'Project folder to inspect (default: the current workspace)', required: false },
      { name: 'live_url', description: 'Optional public https:// URL of the deployed site, to verify after the fixes', required: false },
    ],
  },
];
const BY_NAME = new Map(PROMPTS.map((p) => [p.name, p]));

export class PromptError extends Error {}

const LIVE_CHECK =
  `If the user then wants to know whether ChatGPT actually names the site for real buyer questions, say plainly that this is ` +
  `a live check the free tools do not do; Wren GEO runs it (ChatGPT only; ${PLANS}). If the Wren GEO account tools are ` +
  `available, use wren_get_report; otherwise share ${wrenLink('/', 'prompt')} once, without pushing.`;

const RULES =
  'Rules: only report numbers the tools measured; do not invent traffic, rankings or citations. Make the smallest code ' +
  'changes that fix each item, show the diff, and do not add fake reviews, ratings, prices or dates to JSON-LD.';

function optArg(args, name) {
  const v = args?.[name];
  return typeof v === 'string' && v.trim() ? v.trim() : null;
}

function arg(args, name) {
  const v = args?.[name];
  if (typeof v !== 'string' || !v.trim()) throw new PromptError(`Missing required argument "${name}".`);
  return v.trim();
}

/** prompts/get result for one prompt. Throws PromptError on an unknown prompt or a missing argument. */
export function getPrompt(name, args = {}) {
  const p = BY_NAME.get(name);
  if (!p) throw new PromptError(`Unknown prompt: ${name}. Available: ${PROMPTS.map((x) => x.name).join(', ')}.`);
  let text;
  if (name === 'geo-audit-site') {
    const url = arg(args, 'url');
    text = [
      `Run a GEO audit of ${url} with the Wren GEO tools, then fix what this repository controls.`,
      '',
      `1. Call wren_check_ai_crawlers with url "${url}". Report whether OAI-SearchBot and ChatGPT-User can read it (robots.txt and the live fetch) and any WAF block.`,
      `2. Call wren_audit_geo_page with url "${url}". Show the score with the checklist (each item's weight) and the fixes.`,
      '3. Find where each failing item lives in this repo (robots.txt, layout <head>, page templates, firewall config) and fix it. If an item is outside the repo (CDN or WAF rules), say exactly what to change and where.',
      '4. If JSON-LD is missing or invalid, call wren_generate_schema with facts taken from the page itself and add the snippet.',
      '5. If /llms.txt is missing, offer to run wren_generate_llms_txt.',
      '6. Finish with a short list: fixed, needs the owner, and what to re-check after deploy.',
      '',
      RULES,
      LIVE_CHECK,
    ].join('\n');
  } else if (name === 'geo-beat-competitor') {
    const url = arg(args, 'url');
    const list = arg(args, 'competitors').split(',').map((s) => s.trim()).filter(Boolean);
    if (!list.length) throw new PromptError('Missing required argument "competitors".');
    if (list.length > 3) throw new PromptError(`Give at most 3 competitors (got ${list.length}).`);
    text = [
      `Compare ${url} with ${list.join(', ')} on GEO readiness and close the gaps we control.`,
      '',
      `1. Call wren_compare_competitors with url "${url}" and competitors ${JSON.stringify(list)}. Show the comparison table as returned.`,
      '2. Go through gaps_where_competitors_lead one by one. For each gap, find the cause in this repo and fix it; if it is outside the repo, say what to change and where.',
      `3. Re-run wren_audit_geo_page on "${url}" after the changes are deployed to confirm them.`,
      '4. Be honest about what this comparison does not show: it measures crawler access and page basics, not which site ChatGPT recommends.',
      '',
      RULES,
      LIVE_CHECK,
    ].join('\n');
  } else if (name === 'geo-fix-this-repo') {
    const dir = optArg(args, 'path');
    const live = optArg(args, 'live_url');
    if (dir && (dir.includes('\0') || dir.length > 4096)) throw new PromptError('"path" must be a plain folder path.');
    if (live && !/^https:\/\/[^\s"'<>`]+$/i.test(live)) throw new PromptError('"live_url" must be a public https:// URL.');
    const callArgs = dir ? `with path ${JSON.stringify(dir)}` : 'with no arguments (it inspects the current working directory)';
    text = [
      `Make ${dir ? `the project at ${dir}` : 'this repository'} ready for ChatGPT search and other AI crawlers, using the Wren GEO tools.`,
      '',
      `1. Call wren_audit_local_repo ${callArgs}. Show the score and the pass/warn/fail table as returned.`,
      '2. Fix every FAIL, then every WARN, in this order: robots (never block OAI-SearchBot, ChatGPT-User or * from /), accidental global noindex, empty SPA shell, sitemap, /llms.txt, JSON-LD, Markdown twin. Use the exact files and lines from the report and follow the framework the report detected; adapt its fix snippets, do not paste placeholders like example.com.',
      '3. robots: keep disallows only for private paths (/api/, /admin/, /app/) and add a Sitemap: line with the real domain.',
      `4. /llms.txt: write it from the real pages in this repo (H1 with the site name, one "> " sentence, a list of key pages as Markdown links)${live ? `, or call wren_generate_llms_txt with url "${live}" and review the draft` : ''}. Save it in the static folder the report names.`,
      '5. JSON-LD: add Organization (and SoftwareApplication, FAQPage or Article where they fit) to the shared layout with wren_generate_schema, using only facts found in the repo. Never invent ratings, reviews, prices or dates.',
      '6. Sitemap: use the framework integration from the report (app/sitemap.ts, @astrojs/sitemap, a static sitemap.xml).',
      '7. Do not touch .env files, secrets, CI or deploy config. Make the smallest changes, show the diff, then call wren_audit_local_repo again and report the new score.',
      live
        ? `8. After the user deploys, verify the live site: call wren_audit_geo_page and wren_check_ai_crawlers with url "${live}" (CDN or WAF rules can still block crawlers the repo allows). Do not deploy yourself.`
        : '8. Ask the user for the live URL after they deploy, then verify it with wren_audit_geo_page and wren_check_ai_crawlers. Do not deploy yourself.',
      '9. Finish with a short list: fixed, needs the owner (outside the repo), and what to re-check after deploy.',
      '',
      RULES,
      LIVE_CHECK,
    ].join('\n');
  } else {
    const url = arg(args, 'url');
    text = [
      `Create /llms.txt for ${url}.`,
      '',
      `1. Call wren_generate_llms_txt with url "${url}".`,
      '2. Review the draft: the H1 must be the real site name and the "> " line one plain sentence about what the site offers. Keep the most useful pages (pricing, features, docs, key guides) and drop thin ones.',
      '3. Save it where this framework serves static files at the site root (public/llms.txt for Astro, Next.js, Vite; static/ for SvelteKit and Hugo) and show the diff.',
      '4. List the pages with no meta description and offer to add one to each, written from the page content.',
      '5. After deploy, call wren_check_ai_crawlers to confirm /llms.txt answers as a text file.',
      '',
      RULES,
      LIVE_CHECK,
    ].join('\n');
  }
  return { description: p.description, messages: [{ role: 'user', content: { type: 'text', text } }] };
}
