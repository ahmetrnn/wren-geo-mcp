# wren-geo-mcp

[![Verify](https://github.com/ahmetrnn/wren-geo-mcp/actions/workflows/verify.yml/badge.svg)](https://github.com/ahmetrnn/wren-geo-mcp/actions/workflows/verify.yml)

**GEO checks for ChatGPT inside your editor.** An MCP server for Cursor, Claude Code, Antigravity, Codex or any MCP
client. It works the moment you add it: **6 free tools and 4 ready-made prompts run locally with no signup and no API
key**, including a read-only GEO audit of the repo you have open. Sign in to Wren GEO (1-click OAuth, or an API key) and
you also get the **9 Wren GEO account tools**: a free live 3-question ChatGPT check, shareable audit cards with a README
badge, live ChatGPT reports for your buyers' questions, page tasks, cited sources, page verification and IndexNow.

| | Count | Needs |
|---|---|---|
| Free local tools | 6 | nothing |
| Built-in prompts | 4 | nothing |
| Wren GEO account tools | 9 | a Wren GEO sign-in: 1-click OAuth at `https://wrengeo.com/api/mcp`, or `WREN_API_KEY` |

Zero dependencies, Node 20+, MIT licence.

> Built by **Rnify Limited / Wren GEO** (UK). Wren GEO tracks **ChatGPT only** (no Gemini, Perplexity or Claude
> tracking). The account tools need a paid plan: $1 for the first 24 hours, then $29 Starter or $49 Pro a month
> ([pricing](https://wrengeo.com/pricing)). The free local tools need nothing.

## 1. Free tools (no key, no signup)

They run on your machine. The URL tools fetch public `https://` URLs only; the repo audit makes no network calls.

| Tool | What it does |
|---|---|
| `wren_check_ai_crawlers` | Can ChatGPT's crawlers read a URL? robots.txt rules for OAI-SearchBot, ChatGPT-User and GPTBot (plus PerplexityBot, ClaudeBot, Google-Extended, Applebot-Extended, CCBot), live fetches with OpenAI's user agents to spot 403 / WAF blocks (Cloudflare, Akamai, Sucuri, DataDome ...), and `/llms.txt` and `sitemap.xml`. |
| `wren_audit_geo_page` | What a crawler without JavaScript sees on one page: HTTP status, HTML size against the 2 MB cutoff, word count, title and meta description length, canonical, noindex (meta and `X-Robots-Tag`), H1/H2 outline, JSON-LD `@type`s, `/llms.txt`, and whether the server answers `Accept: text/markdown`. Gives a 0-100 checklist score with the weight of every item shown, plus concrete fixes. |
| `wren_compare_competitors` | Your page next to 1-3 competitor pages (`{ url, competitors: [...] }`): a Markdown table of Score, OAI-SearchBot, PerplexityBot, `llms.txt`, Markdown Twin, SSR Words and JSON-LD Types, plus `gaps_where_competitors_lead` with a fix for each. It measures page basics, not which site ChatGPT recommends. |
| `wren_generate_llms_txt` | Drafts a ready-to-commit `/llms.txt` (llmstxt.org format) from `robots.txt` → `sitemap.xml` (first child of a sitemap index) or the homepage links. Skips login, signup, app, api, admin, privacy, terms, cookies, legal and URLs with query strings; reads the title and meta description of up to `maxPages` pages (default 12, max 20, 4 at a time). Lists skipped pages and pages with no meta description. |
| `wren_audit_local_repo` | Read-only GEO audit of a local project (`{ path? }`, default: the current working directory). Detects the framework (Next.js App/Pages Router, Astro, React Router / Remix, Cloudflare Workers, SvelteKit, Nuxt, Vite SPA, static HTML) and checks: robots rules for OAI-SearchBot, ChatGPT-User, PerplexityBot, ClaudeBot and `*` (`robots.txt`, `robots.ts`, robots routes), sitemap (`sitemap.xml`, `app/sitemap.ts`, `@astrojs/sitemap` ...), `llms.txt` / `llms-full.txt` (H1 + links), JSON-LD, accidental global `noindex` (meta, metadata, `X-Robots-Tag` in layouts, middleware, `_headers`, workers), empty SPA shells and `Accept: text/markdown` twins. Returns a 0-100 score, pass/warn/fail checks with exact file paths and lines, and framework-specific fix snippets. |
| `wren_generate_schema` | Deterministic JSON-LD for `Organization`, `SoftwareApplication`, `FAQPage`, `Article` or `LocalBusiness`, built only from the fields you give (it never invents ratings, prices or dates), with notes on missing required and recommended fields. Returns a ready `<script type="application/ld+json">` snippet. |

About the audit score: it is a plain sum of the checklist weights (HTTP 200: 15, indexable: 15, 300+ words: 15,
HTML under 2 MB: 5, title: 10, meta description: 10, canonical: 5, one H1: 10, two H2s: 5, JSON-LD: 5,
`/llms.txt`: 5). The thresholds are Wren GEO rules of thumb for quotable pages, not rules published by OpenAI, and the
score measures page hygiene, not whether ChatGPT names you.

Example requests:

- "Check whether ChatGPT's crawlers can read https://example.com/pricing."
- "Audit https://example.com/pricing for GEO and fix what you can in this repo."
- "Compare https://example.com/pricing with https://rival.com/pricing and fix the gaps."
- "Create /llms.txt for https://example.com and add it to public/."
- "Generate SoftwareApplication JSON-LD for our app from the pricing page and add it to the layout."
- "Audit this repo for GEO and fix what is missing."

About the repo audit score: robots 20, no global noindex 20, sitemap 15, `/llms.txt` 15, JSON-LD 15, server-rendered
HTML 10, Markdown twin 5 (a warning counts half). Findings in a nested sub-project (a folder with its own
`package.json`, `netlify.toml`, `wrangler.*` or `vercel.json`) do not fail the main site. The audit is strictly
read-only: it never follows symlinks, never opens hidden files, `.env*`, `.dev.vars`, `*.pem`, `*.key`, `.secrets/` or
any file named like a token, secret or credential (their names are not shown either, only a count), skips
`node_modules`, `.git`, `dist`, `build`, `.next`, `.open-next` and other build output, and reads at most 200 files of
256 KB each.

## 2. Built-in prompts (no key)

Clients that show MCP prompts (for example as slash commands) get four ready workflows that chain the free tools,
fix what the repo controls and report only measured numbers.

| Prompt | Arguments | What it does |
|---|---|---|
| `geo-audit-site` | `url` | Crawler check + page audit, then fixes in the repo (robots.txt, `<head>`, JSON-LD, `/llms.txt`). |
| `geo-beat-competitor` | `url`, `competitors` (comma-separated, 1-3) | Runs `wren_compare_competitors`, then works through each gap where a competitor leads. |
| `geo-create-llms-txt` | `url` | Runs `wren_generate_llms_txt`, reviews the draft and saves it as `public/llms.txt` (or your framework's static folder). |
| `geo-fix-this-repo` | `path` (optional), `live_url` (optional) | Runs `wren_audit_local_repo`, fixes robots, noindex, `/llms.txt`, JSON-LD and sitemap in your workspace, re-runs the audit, then (with `live_url`) verifies the deployed site with `wren_audit_geo_page` and `wren_check_ai_crawlers`. |

## 3. Account tools (1-click OAuth or `WREN_API_KEY`)

These 9 tools are always listed, so your agent knows they exist. Without a key their description ends with
`[Requires Wren GEO sign-in: 1-click OAuth at https://wrengeo.com/api/mcp or WREN_API_KEY — $1 24h trial at wrengeo.com]`,
and calling one returns a short note instead of an error code: what the tool unlocks, the 1-click OAuth setup for your
client, the links to start, and the one line to add to your MCP config. With a key, the server lists
the tools live from `https://wrengeo.com/api/mcp` and relays calls to it (Streamable HTTP), so new tools reach you
without an update.

| Tool | What it does |
|---|---|
| `wren_quick_chatgpt_check` | **Free with a free account.** One live ChatGPT check right after the 1-click sign-in: reads the site, asks 3 real buyer questions and shows whether ChatGPT names you and which competitors it names instead (`{ url, country? }`). One check per free account. |
| `wren_create_audit_card` | **Free with a free account.** Turns an audit you just ran into an opt-in public scorecard at `https://wrengeo.com/r/<slug>` plus an SVG badge and a README Markdown snippet (`{ url, score, crawlerSummary?, checks? }`). Self-reported snapshot, noindex. |
| `wren_list_sites` | List all websites tracked in your Wren GEO account with visibility counts, cadence, and open task count. |
| `wren_get_report` | Get the latest ChatGPT visibility report for a site: tracked questions, mention/citation status, sentiment, and fact mismatches. |
| `wren_get_current_task` | Fetch the current open page task for a site, including the full Markdown draft, `[ADD]` placeholder list, target question, and suggested slug. |
| `wren_list_sources` | List the top external domains ChatGPT cites for your site's tracked questions, including citation gaps where competitors appear without you. |
| `wren_mark_task_published` | Mark a Wren GEO task as published with its live URL on your domain. |
| `wren_verify_page` | Verify a published task page (HTTP 200, indexable robots, canonical, remaining `[ADD]` markers, JSON-LD schema, and title match). |
| `wren_ping_indexnow` | Send an IndexNow ping (Bing / ChatGPT search pipeline) for a published task URL and return the site's IndexNow verification key. |

The other 7 tools need a plan. To get a key: start a plan at [wrengeo.com/pricing](https://wrengeo.com/pricing), then open **Settings → API** and
create a key. It starts with `wren_live_`. Treat it like a password: keep it in the `env` block of your MCP config,
never in a committed file:

```json
"env": { "WREN_API_KEY": "wren_live_..." }
```

Each report comes from a real ChatGPT check on the date shown. Answers change between runs, so treat one check as a
snapshot, not a ranking.

## 4. Setup

### 1-click OAuth (account tools, no key to copy)

Add the Wren GEO server as a remote (Streamable HTTP) MCP server. Your client finds the OAuth endpoints itself
(`/.well-known/oauth-protected-resource`), opens the Wren GEO sign-in in your browser and stores the token. Approve once,
then run `wren_quick_chatgpt_check` for your free live check. Revoke a client any time under **Settings** on wrengeo.com.

Claude Code:

```bash
claude mcp add --transport http wren-geo-account https://wrengeo.com/api/mcp
# then run /mcp, pick wren-geo-account and choose Authenticate
```

Cursor (`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "wren-geo-account": { "url": "https://wrengeo.com/api/mcp" }
  }
}
```

Antigravity (`mcp_config.json`, via **Manage MCP Servers** → **View raw config**):

```json
{
  "mcpServers": {
    "wren-geo-account": { "serverUrl": "https://wrengeo.com/api/mcp" }
  }
}
```

The remote server carries the account tools. Keep the local package below as well for the 6 free tools and 4 prompts
(they read your repo and run on your machine).

### Local package (free tools, optional key)

Every snippet works as is with no key. To add the account tools, add `"env": { "WREN_API_KEY": "wren_live_..." }`
(shown in the second snippet of each client).

### Cursor

`~/.cursor/mcp.json` (all projects) or `.cursor/mcp.json` (one project):

```json
{
  "mcpServers": {
    "wren-geo": { "command": "npx", "args": ["-y", "wren-geo-mcp"] }
  }
}
```

With the account tools:

```json
{
  "mcpServers": {
    "wren-geo": {
      "command": "npx",
      "args": ["-y", "wren-geo-mcp"],
      "env": { "WREN_API_KEY": "wren_live_..." }
    }
  }
}
```

### Claude Code

```bash
claude mcp add wren-geo -- npx -y wren-geo-mcp
claude mcp add wren-geo --env WREN_API_KEY=wren_live_... -- npx -y wren-geo-mcp   # with the account tools
```

Or commit a shared `.mcp.json`; each developer's own key (if any) is read from their environment:

```json
{
  "mcpServers": {
    "wren-geo": {
      "command": "npx",
      "args": ["-y", "wren-geo-mcp"],
      "env": { "WREN_API_KEY": "${WREN_API_KEY:-}" }
    }
  }
}
```

### Antigravity

Agent panel → **…** → **MCP Servers** → **Manage MCP Servers** → **View raw config**, then add to `mcp_config.json`:

```json
{
  "mcpServers": {
    "wren-geo": { "command": "npx", "args": ["-y", "wren-geo-mcp"] }
  }
}
```

With the account tools, add `"env": { "WREN_API_KEY": "wren_live_..." }` next to `args`.

### Codex (CLI and IDE extension)

`~/.codex/config.toml`:

```toml
[mcp_servers.wren-geo]
command = "npx"
args = ["-y", "wren-geo-mcp"]
# env = { WREN_API_KEY = "wren_live_..." }   # uncomment for the account tools
```

Or from the shell: `codex mcp add wren-geo -- npx -y wren-geo-mcp`
(with a key: `codex mcp add wren-geo --env WREN_API_KEY=wren_live_... -- npx -y wren-geo-mcp`).

### Any other stdio client

```json
{ "command": "npx", "args": ["-y", "wren-geo-mcp"] }
```

### Direct HTTP with an API key (account tools only)

If your client has no OAuth support, send the key as a header instead. The free local tools are not available this way.

```bash
claude mcp add --transport http wren-geo https://wrengeo.com/api/mcp --header "Authorization: Bearer wren_live_..."
```

## Print the tool list

```bash
npx -y wren-geo-mcp --list-tools                      # 6 free tools, 9 locked account tools, 4 prompts
WREN_API_KEY=wren_live_... npx -y wren-geo-mcp --list-tools              # free + account tools
WREN_API_KEY=wren_live_... npx -y wren-geo-mcp --list-tools --markdown   # as a Markdown table
```

## Environment variables

| Variable | Required | Default |
|---|---|---|
| `WREN_API_KEY` | no | unset: 6 free local tools and 4 prompts work; the 9 account tools are listed as locked |
| `WREN_MCP_URL` | no | `https://wrengeo.com/api/mcp` (https only; `http://localhost` allowed for testing) |
| `WREN_MCP_DEBUG` | no | `1` logs traffic to stderr. The key is never logged. |

## How it works

- Answers `initialize`, `tools/list`, `tools/call`, `prompts/list` and `prompts/get` itself over stdio
  (newline-delimited JSON-RPC). Logs go to stderr only; stdout carries protocol messages.
- With a key it opens a session with the Wren GEO server (`Authorization: Bearer`, `Mcp-Session-Id`,
  `MCP-Protocol-Version`), merges the server's tools after the 6 local ones, relays account tool calls (JSON and
  `text/event-stream` replies, progress notifications included) and ends the session with `DELETE` on exit.
- If the server is unreachable or refuses the key, the 6 local tools keep working and the reason goes to stderr.
- Links to wrengeo.com in tool output carry `utm_source=mcp` and `utm_campaign=wren-geo-mcp` (`utm_medium` is
  `free_tool`, `compare_tool`, `repo_audit`, `agent_trigger` or `prompt`), so visits from this server can be counted. Nothing else is
  sent anywhere: the free tools make no calls to wrengeo.com.

### Safety of the local fetches

The four URL tools refuse anything that is not a public `https://` address: `localhost`, `*.local` and other local
names, loopback, private (10/8, 172.16/12, 192.168/16), link-local and cloud metadata (169.254/16), CGNAT, multicast
and reserved ranges, IPv6 loopback, ULA and link-local, and IPv4 hidden inside IPv6. The check runs on every DNS
answer at connect time and again on every redirect (max 5), so DNS tricks and redirects cannot reach your network.
Each request has a 10 s time limit (8 s for llms.txt page reads) and reads at most 2.5 MB (after decompression). The
tools only send `GET` requests. The same policy applies to every URL the tools discover themselves: sitemap URLs from
`robots.txt`, child sitemaps, every `<loc>` and every competitor URL are checked before any request, and the llms.txt
generator only reads pages on the site's own host.

Tested with `node test.mjs`: SSRF policy and transport limits, the repo audit on Next.js, Astro, Cloudflare Workers
and Vite fixtures (including a check that `.env`, `.dev.vars` and `.secrets/` are never read or named), the URL tools against a fake web (including
malicious sitemap `<loc>` entries and competitor URLs pointing at `169.254.169.254` and `127.0.0.1`), the JSON-LD
generator, the prompts, and the real server process with and without a key against a mock Streamable HTTP server.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Account tools say "Requires Wren GEO sign-in" | No key is set. Connect `https://wrengeo.com/api/mcp` with 1-click OAuth, or add `"env": { "WREN_API_KEY": "wren_live_..." }` and restart the server. |
| Only 6 tools show up | A key is set but was refused or the server was unreachable. Run `--list-tools` in a terminal; the reason is printed on stderr. |
| `Unauthorized: provide a valid Authorization: Bearer wren_live_... API key.` | The key is mistyped or revoked. Create a new one under Settings → API. |
| `URL refused` from a free tool | It only fetches public `https://` URLs; staging on `localhost` or a private IP is refused on purpose. |
| `npx` not found (Windows) | Use `"command": "cmd", "args": ["/c", "npx", "-y", "wren-geo-mcp"]`. |

## Licence

MIT © 2026 Rnify Limited (Wren GEO). Rnify Limited is a UK company (Companies House no. 16749515).
Free companion CLI: [`wren-ai-crawler-check`](https://www.npmjs.com/package/wren-ai-crawler-check).
