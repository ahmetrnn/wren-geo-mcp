#!/usr/bin/env node
// wren-geo-mcp: a hybrid MCP server for Wren GEO over stdio. Zero dependencies, Node 20+.
//
//  - 6 free local tools, always on, no account and no API key:
//      wren_check_ai_crawlers, wren_audit_geo_page, wren_compare_competitors, wren_generate_llms_txt, wren_generate_schema,
//      wren_audit_local_repo (read-only inspection of the local project folder)
//  - 4 built-in prompts (prompts/list, prompts/get): geo-audit-site, geo-beat-competitor, geo-create-llms-txt, geo-fix-this-repo
//  - the 9 Wren GEO account tools from https://wrengeo.com/api/mcp. With WREN_API_KEY: tools/list merges the live list,
//    tools/call relays them over Streamable HTTP with the key as a Bearer token. Without a key: they are listed with a
//    "requires WREN_API_KEY" note and a call returns how to unlock them (tagged links, the one-line env setting).
//
// Your MCP client (Cursor, Claude Code, Antigravity, Codex ...) starts this process and speaks newline-delimited
// JSON-RPC on stdin/stdout. Logs go to stderr only.
// Built by Rnify Limited / Wren GEO (https://wrengeo.com). MIT licence.

import { createInterface } from 'node:readline';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { VERSION, PRICING_URL, PLANS } from '../lib/version.mjs';
import { LOCAL_TOOLS, LOCAL_TOOL_NAMES, REMOTE_TOOL_NAMES, LOCKED_ACCOUNT_TOOLS, lockedToolResult, callLocalTool, errorResult } from '../lib/tools.mjs';
import { PROMPTS, getPrompt, PromptError } from '../lib/prompts.mjs';

export { VERSION };
const DEFAULT_URL = 'https://wrengeo.com/api/mcp';
const FALLBACK_PROTOCOL = '2025-06-18';
const SUPPORTED_PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const REMOTE_TIMEOUT_MS = 15_000;

const HELP = `wren-geo-mcp ${VERSION}
Hybrid MCP server for Wren GEO (ChatGPT visibility). Works with no API key.

Free local tools (always available, no signup):
  wren_check_ai_crawlers     can ChatGPT's crawlers read a URL (robots.txt, live 403/WAF, llms.txt, sitemap)
  wren_audit_geo_page        on-page GEO checklist with a transparent 0-100 score and fixes
  wren_compare_competitors   your page next to 1-3 competitors, Markdown table + where they lead
  wren_generate_llms_txt     ready-to-commit /llms.txt from your sitemap and page titles
  wren_generate_schema       deterministic JSON-LD (Organization, SoftwareApplication, FAQPage, Article, LocalBusiness)
  wren_audit_local_repo      read-only GEO audit of the local project (robots, sitemap, llms.txt, JSON-LD, noindex, SPA)

Built-in prompts: geo-audit-site, geo-beat-competitor, geo-create-llms-txt, geo-fix-this-repo

Account tools (9, need a Wren GEO sign-in): free 3-question ChatGPT check and audit cards, live ChatGPT reports,
  page tasks, cited sources, verify, IndexNow. 1-click OAuth: add https://wrengeo.com/api/mcp as a remote MCP server,
  or set WREN_API_KEY for this package. ChatGPT only. Plans: $1 for 24 hours, then $29 Starter / $49 Pro a month: ${PRICING_URL}

Environment
  WREN_API_KEY   optional. Key from wrengeo.com (Settings -> API), starts with wren_live_
  WREN_MCP_URL   optional. Override the account endpoint (https only, or http://localhost for testing)
  WREN_MCP_DEBUG optional. Set to 1 to log traffic to stderr (the key is never logged)

Usage
  npx -y wren-geo-mcp                 run as an MCP server over stdio (what your client does)
  npx -y wren-geo-mcp --list-tools    print the tool list and exit
  npx -y wren-geo-mcp --list-tools --markdown   same, as a Markdown table
  npx -y wren-geo-mcp --version | --help`;

const log = (...a) => process.stderr.write(`[wren-geo-mcp] ${a.join(' ')}\n`);
const debug = (...a) => process.env.WREN_MCP_DEBUG === '1' && log(...a);

export function resolveEndpoint(raw) {
  const u = new URL(raw || DEFAULT_URL);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) {
    throw new Error('WREN_MCP_URL must be https (http is allowed only for localhost), so your API key is never sent in clear text');
  }
  return u.href;
}

/** Parse a text/event-stream body into the JSON payloads of its `data:` events. */
export async function* sseMessages(stream) {
  const decoder = new TextDecoder();
  let buf = '';
  let data = [];
  const flush = function* () {
    if (data.length) {
      const payload = data.join('\n');
      data = [];
      if (payload.trim()) yield payload;
    }
  };
  for await (const chunk of stream) {
    buf += decoder.decode(chunk, { stream: true });
    let i;
    while ((i = buf.search(/\r?\n/)) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(buf[i] === '\r' ? i + 2 : i + 1);
      if (line === '') yield* flush();
      else if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
      // event:, id:, retry: and comments are not needed for JSON-RPC relaying
    }
  }
  if (buf.startsWith('data:')) data.push(buf.slice(5).replace(/^ /, ''));
  yield* flush();
}

export class Bridge {
  constructor({ url, apiKey, write, fetchImpl = fetch }) {
    this.url = url;
    this.apiKey = apiKey;
    this.write = write; // (jsonString) => void
    this.fetch = fetchImpl;
    this.sessionId = null;
    this.protocolVersion = null;
    this.initializing = null;
  }

  headers() {
    const h = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: `Bearer ${this.apiKey}`,
      'user-agent': `wren-geo-mcp/${VERSION} (node ${process.versions.node})`,
    };
    if (this.sessionId) h['mcp-session-id'] = this.sessionId;
    if (this.protocolVersion) h['mcp-protocol-version'] = this.protocolVersion;
    return h;
  }

  errorFor(msg, code, message) {
    const ids = (Array.isArray(msg) ? msg : [msg]).filter((m) => m && m.id !== undefined && m.method);
    for (const m of ids) this.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, error: { code, message } }));
  }

  /** Relay one JSON-RPC message (or batch) from the client to the server. */
  async send(msg) {
    const isInit = !Array.isArray(msg) && msg?.method === 'initialize';
    if (!isInit && this.initializing) await this.initializing.catch(() => {});
    const work = this.#post(msg, isInit);
    if (isInit) this.initializing = work;
    return work;
  }

  async #post(msg, isInit) {
    debug('->', JSON.stringify(msg).slice(0, 500));
    let res;
    try {
      res = await this.fetch(this.url, { method: 'POST', headers: this.headers(), body: JSON.stringify(msg) });
    } catch (e) {
      log('network error:', e?.cause?.code || e.message);
      return this.errorFor(msg, -32000, `Could not reach ${this.url}: ${e?.cause?.code || e.message}`);
    }

    const sid = res.headers.get('mcp-session-id');
    if (sid) this.sessionId = sid;

    if (res.status === 202 || res.status === 204) return;
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      let serverError = null;
      try {
        const j = JSON.parse(text);
        serverError = j?.error?.message || null;
        // Pass a well-formed JSON-RPC error through when it carries the request id.
        if (j?.jsonrpc === '2.0' && j.error && j.id !== null && j.id !== undefined) return this.write(JSON.stringify(j));
      } catch {}
      if (res.status === 404 && this.sessionId && !isInit) {
        this.sessionId = null;
        this.protocolVersion = null;
        log('session expired on the server; the client must reconnect');
      }
      const hint = res.status === 401 ? ' Check WREN_API_KEY (it starts with wren_live_).' : '';
      log(`HTTP ${res.status}${serverError ? ': ' + serverError : ''}`);
      const base = serverError || `Wren GEO MCP server answered HTTP ${res.status}`;
      return this.errorFor(msg, res.status === 401 ? -32001 : -32000, `${base}${/[.!?]$/.test(base) ? '' : '.'}${hint}`);
    }

    const type = res.headers.get('content-type') || '';
    if (type.includes('text/event-stream')) {
      for await (const payload of sseMessages(res.body)) this.#deliver(payload, isInit);
    } else {
      const text = await res.text();
      if (text.trim()) this.#deliver(text, isInit);
    }
  }

  #deliver(text, isInit) {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      return log('dropped a non-JSON message from the server');
    }
    if (isInit && parsed?.result?.protocolVersion) this.protocolVersion = parsed.result.protocolVersion;
    debug('<-', text.slice(0, 500));
    this.write(JSON.stringify(parsed));
  }

  async close() {
    if (!this.sessionId) return;
    try {
      await this.fetch(this.url, { method: 'DELETE', headers: this.headers(), signal: AbortSignal.timeout(3000) });
    } catch {}
  }
}

export const INSTRUCTIONS_LOCAL =
  'Wren GEO tools for ChatGPT visibility. Six free local tools work with no account: wren_audit_local_repo (read-only GEO ' +
  'audit of the local project: robots, sitemap, llms.txt, JSON-LD, noindex, SPA shell), wren_check_ai_crawlers (can ' +
  "ChatGPT's crawlers read a URL), wren_audit_geo_page (on-page checklist with a transparent 0-100 score and fixes), " +
  'wren_compare_competitors (side-by-side with 1-3 competitors), wren_generate_llms_txt (draft /llms.txt) and ' +
  'wren_generate_schema (JSON-LD). The URL tools fetch public https URLs only. Prompts: geo-audit-site, geo-beat-competitor, ' +
  'geo-create-llms-txt, geo-fix-this-repo. ';
const INSTRUCTIONS_KEY =
  'WREN_API_KEY is set, so the Wren GEO account tools (live ChatGPT reports, page tasks, cited sources, verify, IndexNow) ' +
  'are listed too when the server is reachable. Tracking is ChatGPT only.';
const INSTRUCTIONS_NOKEY =
  'The 9 Wren GEO account tools (a free live 3-question ChatGPT check and audit cards after a free sign-in; reports and ' +
  'page tasks on a plan) are listed but need a sign-in: 1-click OAuth at https://wrengeo.com/api/mcp, or WREN_API_KEY here. ' +
  `Plans: ${PLANS} (${PRICING_URL}). Calling one without a key returns how to unlock it. Tracking is ChatGPT only.`;

/** Local MCP server that answers initialize / tools/list / tools/call itself and relays account tools to Wren GEO. */
export class HybridServer {
  constructor({ apiKey = '', url = DEFAULT_URL, write, fetchImpl, localDeps = {} }) {
    this.write = write; // (jsonString) => void
    this.url = url;
    this.localDeps = localDeps;
    this.bridge = apiKey ? new Bridge({ url, apiKey, write: (s) => this.#fromRemote(s), fetchImpl }) : null;
    this.pending = new Map();
    this.remote = null; // Promise<{ ok, tools, reason }>
    this.remoteReady = false;
    this.protocolVersion = FALLBACK_PROTOCOL;
    this.clientInfo = { name: 'wren-geo-mcp', version: VERSION };
    this.seq = 0;
  }

  get hasKey() {
    return Boolean(this.bridge);
  }

  #reply(id, result) {
    this.write(JSON.stringify({ jsonrpc: '2.0', id, result }));
  }
  #error(id, code, message) {
    this.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }));
  }

  #fromRemote(s) {
    let m;
    try {
      m = JSON.parse(s);
    } catch {
      return;
    }
    if (m && m.id !== undefined && this.pending.has(m.id)) {
      const resolve = this.pending.get(m.id);
      this.pending.delete(m.id);
      return resolve(m);
    }
    this.write(s);
  }

  /** A request of our own to the remote server (internal id, reply not shown to the client). */
  async #remoteRequest(method, params) {
    const id = `wren-geo-mcp-internal-${++this.seq}`;
    const reply = new Promise((resolve) => this.pending.set(id, resolve));
    let timer;
    const timeout = new Promise((resolve) => {
      timer = setTimeout(() => resolve({ error: { message: `no answer from ${this.url} within ${REMOTE_TIMEOUT_MS / 1000} s` } }), REMOTE_TIMEOUT_MS);
      timer.unref?.();
    });
    const sent = this.bridge.send({ jsonrpc: '2.0', id, method, params }).then(() => (this.pending.has(id) ? { error: { message: `empty answer to ${method}` } } : reply));
    try {
      return await Promise.race([reply, sent, timeout]);
    } finally {
      clearTimeout(timer);
      this.pending.delete(id);
    }
  }

  /** Connect to the account server once (memoised on success, retried on the next call after a failure). */
  ensureRemote() {
    if (!this.bridge) return Promise.resolve({ ok: false, reason: 'WREN_API_KEY is not set', tools: [] });
    if (this.remote) return this.remote;
    this.remote = (async () => {
      const init = await this.#remoteRequest('initialize', { protocolVersion: this.protocolVersion, capabilities: {}, clientInfo: this.clientInfo });
      if (init.error) throw new Error(init.error.message);
      await this.bridge.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
      const tools = [];
      let cursor;
      for (let page = 0; page < 10; page++) {
        const list = await this.#remoteRequest('tools/list', cursor ? { cursor } : {});
        if (list.error) throw new Error(list.error.message);
        tools.push(...(list.result?.tools || []));
        cursor = list.result?.nextCursor;
        if (!cursor) break;
      }
      this.remoteReady = true;
      return { ok: true, tools, serverInfo: init.result?.serverInfo || null };
    })().catch((e) => {
      log(`Wren GEO account tools unavailable (${e.message}); serving the ${LOCAL_TOOLS.length} local tools only`);
      this.remote = null;
      return { ok: false, reason: e.message, tools: [] };
    });
    return this.remote;
  }

  async listTools() {
    const tools = LOCAL_TOOLS.map((t) => ({ ...t }));
    if (!this.hasKey) {
      // No key: list the account tools too (locked), so an agent can find them when the user asks for live ChatGPT data.
      tools.push(...LOCKED_ACCOUNT_TOOLS.map((t) => ({ ...t })));
      return { tools, remote: { ok: false, reason: 'WREN_API_KEY is not set', tools: [] } };
    }
    const r = await this.ensureRemote();
    for (const t of r.tools) if (t && t.name && !tools.some((x) => x.name === t.name)) tools.push(t);
    return { tools, remote: r };
  }

  /** Handle one client message (object, not batch). */
  async handle(msg) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
      if (msg && msg.id !== undefined) this.#error(msg.id, -32600, 'Invalid Request');
      return;
    }
    const { id, method, params } = msg;
    const isRequest = id !== undefined && id !== null && typeof method === 'string';

    if (!isRequest) {
      // A notification (or a stray response). Ours to swallow, or the remote session's.
      if (method === 'notifications/initialized' || !method) return;
      if (this.remoteReady) await this.bridge.send(msg).catch(() => {});
      return;
    }

    switch (method) {
      case 'initialize': {
        const asked = params?.protocolVersion;
        this.protocolVersion = SUPPORTED_PROTOCOLS.includes(asked) ? asked : FALLBACK_PROTOCOL;
        if (params?.clientInfo?.name) this.clientInfo = { name: String(params.clientInfo.name), version: String(params.clientInfo.version || '0') };
        this.#reply(id, {
          protocolVersion: this.protocolVersion,
          capabilities: { tools: { listChanged: false }, prompts: { listChanged: false } },
          serverInfo: { name: 'wren-geo-mcp', title: 'Wren GEO', version: VERSION },
          instructions: INSTRUCTIONS_LOCAL + (this.hasKey ? INSTRUCTIONS_KEY : INSTRUCTIONS_NOKEY),
        });
        if (this.hasKey) this.ensureRemote(); // warm up; tools/list waits for it
        return;
      }
      case 'ping':
        return this.#reply(id, {});
      case 'tools/list': {
        const { tools } = await this.listTools();
        return this.#reply(id, { tools });
      }
      case 'prompts/list':
        return this.#reply(id, { prompts: PROMPTS.map((p) => ({ ...p, arguments: p.arguments.map((a) => ({ ...a })) })) });
      case 'prompts/get': {
        try {
          return this.#reply(id, getPrompt(params?.name, params?.arguments || {}));
        } catch (e) {
          if (e instanceof PromptError) return this.#error(id, -32602, e.message);
          throw e;
        }
      }
      case 'tools/call': {
        const name = params?.name;
        if (typeof name !== 'string') return this.#error(id, -32602, 'tools/call needs params.name');
        if (LOCAL_TOOL_NAMES.has(name)) return this.#reply(id, await callLocalTool(name, params.arguments, this.localDeps));
        if (!this.hasKey) {
          if (REMOTE_TOOL_NAMES.has(name)) return this.#reply(id, lockedToolResult(name, params.arguments));
          return this.#error(id, -32602, `Unknown tool: ${name}`);
        }
        const r = await this.ensureRemote();
        if (!r.ok) {
          const auth = /unauthori[sz]ed|401|WREN_API_KEY/i.test(r.reason);
          return this.#reply(
            id,
            errorResult(
              `The Wren GEO account tools are unavailable: ${r.reason}${/[.!?]$/.test(r.reason) ? '' : '.'} ` +
                (auth ? 'Check WREN_API_KEY (Settings -> API on wrengeo.com, starts with wren_live_). ' : 'Try again in a minute. ') +
                'The free local tools still work.',
            ),
          );
        }
        return this.bridge.send(msg); // reply carries the client's id and goes straight to stdout
      }
      default:
        if (this.hasKey) {
          const r = await this.ensureRemote();
          if (r.ok) return this.bridge.send(msg);
        }
        return this.#error(id, -32601, `Method not found: ${method}`);
    }
  }

  async close() {
    if (this.bridge) await this.bridge.close();
  }
}

async function listToolsCli(server, markdown) {
  const replies = new Map();
  server.write = (s) => {
    const m = JSON.parse(s);
    if (m.id !== undefined) replies.set(m.id, m);
  };
  await server.handle({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: FALLBACK_PROTOCOL, capabilities: {}, clientInfo: { name: 'wren-geo-mcp-cli', version: VERSION } },
  });
  const { tools, remote } = await server.listTools();
  await server.close();
  const access = (t) => (LOCAL_TOOL_NAMES.has(t.name) ? 'free, local' : server.hasKey ? 'WREN_API_KEY' : 'WREN_API_KEY (locked)');
  const oneLine = (s) => String(s || '').replace(/\s+/g, ' ').trim();
  if (markdown) {
    console.log(`| Tool | Access | What it does |\n|---|---|---|`);
    for (const t of tools) console.log(`| \`${t.name}\` | ${access(t)} | ${oneLine(t.description).replace(/\|/g, '\\|')} |`);
  } else {
    const remoteNote = !server.hasKey
      ? `${tools.length - LOCAL_TOOLS.length} account tools locked: set WREN_API_KEY to use them (${PRICING_URL})`
      : remote.ok
        ? `${tools.length - LOCAL_TOOLS.length} account tools from ${server.url}`
        : `account tools unavailable: ${remote.reason}`;
    console.log(`${tools.length} tools (wren-geo-mcp ${VERSION}; ${LOCAL_TOOLS.length} free local; ${remoteNote})\n`);
    for (const t of tools) {
      const args = Object.keys(t.inputSchema?.properties || {});
      console.log(`- ${t.name}(${args.join(', ')})  [${access(t)}]\n    ${oneLine(t.description)}`);
    }
    console.log(`\n${PROMPTS.length} prompts: ${PROMPTS.map((p) => `${p.name}(${p.arguments.map((x) => x.name).join(', ')})`).join(', ')}`);
  }
}

async function main(argv) {
  if (argv.includes('-h') || argv.includes('--help')) return console.log(HELP), 0;
  if (argv.includes('-v') || argv.includes('--version')) return console.log(VERSION), 0;

  let apiKey = (process.env.WREN_API_KEY || '').trim();
  let url = DEFAULT_URL;
  if (apiKey) {
    if (!apiKey.startsWith('wren_live_')) log('warning: WREN_API_KEY does not start with wren_live_; the server will probably refuse it');
    try {
      url = resolveEndpoint(process.env.WREN_MCP_URL);
    } catch (e) {
      log(`${e.message}. Account tools are off; the free local tools still work.`);
      apiKey = '';
    }
  } else {
    debug('WREN_API_KEY not set: free local tools, account tools listed as locked');
  }

  const out = (s) => process.stdout.write(s + '\n');
  const server = new HybridServer({ apiKey, url, write: out });

  if (argv.includes('--list-tools')) {
    try {
      await listToolsCli(server, argv.includes('--markdown'));
      return 0;
    } catch (e) {
      log(e.message);
      return 1;
    }
  }

  const pending = new Set();
  const track = (p) => {
    pending.add(p);
    p.catch((e) => log('error:', e.message)).finally(() => pending.delete(p));
  };
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line.trim()) continue;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      out(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
      continue;
    }
    debug('client ->', line.slice(0, 500));
    for (const m of Array.isArray(msg) ? msg : [msg]) track(server.handle(m));
  }
  await Promise.allSettled([...pending]);
  await server.close();
  return 0;
}

function isMain() {
  try {
    return realpathSync(process.argv[1] || '') === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}
if (isMain()) process.exitCode = await main(process.argv.slice(2));
