// SSRF-safe HTTP fetching for the local tools. Zero dependencies, Node 20+.
//
// Rules (default policy):
//   - https:// only, no user:password@ in the URL
//   - hostname must not be localhost / *.localhost / *.local / *.internal / *.home.arpa
//   - IP literals and every DNS answer must be public: loopback, private, link-local, CGNAT, metadata,
//     multicast, reserved, IPv6 ULA / link-local and IPv4 embedded in IPv6 are refused
//   - the DNS check runs inside the socket's own lookup, so the address that is checked is the address
//     that is connected to (no DNS-rebinding gap); every redirect hop is checked again
//   - total time limit per request (default 10 s) and a body cap (default and maximum 2.5 MB, decompressed)

import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import net from 'node:net';
import zlib from 'node:zlib';
import { TOOL_UA } from './version.mjs';

export const MAX_BYTES = Math.floor(2.5 * 1024 * 1024);
export const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_REDIRECTS = 5;

export class BlockedUrlError extends Error {
  constructor(message) {
    super(message);
    this.name = 'BlockedUrlError';
    this.code = 'EBLOCKED';
  }
}

// ---------------------------------------------------------------- address policy

const BLOCKED_V4 = [
  ['0.0.0.0', 8], // "this network", includes 0.0.0.0
  ['10.0.0.0', 8],
  ['100.64.0.0', 10], // carrier-grade NAT
  ['127.0.0.0', 8],
  ['169.254.0.0', 16], // link-local, includes 169.254.169.254 cloud metadata
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved + broadcast
];
const BLOCKED_V6 = [
  ['::', 128], // unspecified
  ['::1', 128], // loopback
  ['100::', 64], // discard
  ['2001:db8::', 32], // documentation
  ['fc00::', 7], // unique local (ULA)
  ['fe80::', 10], // link-local
  ['fec0::', 10], // old site-local
  ['ff00::', 8], // multicast
];
const blockList = new net.BlockList();
for (const [a, p] of BLOCKED_V4) blockList.addSubnet(a, p, 'ipv4');
for (const [a, p] of BLOCKED_V6) blockList.addSubnet(a, p, 'ipv6');

function v6ToBytes(ip) {
  let s = ip.toLowerCase().replace(/%.*$/, '');
  const v4tail = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4tail) {
    const o = v4tail[1].split('.').map(Number);
    s = s.slice(0, -v4tail[1].length) + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const groups = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  const bytes = [];
  for (const g of groups) {
    const n = parseInt(g || '0', 16);
    bytes.push(n >> 8, n & 255);
  }
  return bytes;
}

/** IPv4 hidden inside an IPv6 address (mapped, compatible, NAT64, 6to4), or null. */
function embeddedV4(ip) {
  const b = v6ToBytes(ip);
  if (b.length !== 16) return null;
  const zero = (from, to) => b.slice(from, to).every((x) => x === 0);
  const v4 = (o) => b.slice(o, o + 4).join('.');
  if (zero(0, 10) && b[10] === 0xff && b[11] === 0xff) return v4(12); // ::ffff:a.b.c.d
  if (zero(0, 12)) return v4(12); // ::a.b.c.d (deprecated compatible)
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && zero(4, 12)) return v4(12); // 64:ff9b::/96
  if (b[0] === 0x20 && b[1] === 0x02) return v4(2); // 2002::/16 (6to4)
  return null;
}

/** True when an IP address must never be fetched. Non-IP input counts as blocked. */
export function isBlockedAddress(ip) {
  const s = String(ip || '').replace(/^\[|\]$/g, '');
  const family = net.isIP(s);
  if (family === 4) return blockList.check(s, 'ipv4');
  if (family === 6) {
    const inner = embeddedV4(s);
    if (inner && (net.isIP(inner) !== 4 || blockList.check(inner, 'ipv4'))) return true;
    return blockList.check(s.replace(/%.*$/, ''), 'ipv6');
  }
  return true;
}

const BLOCKED_HOST = /(^|\.)(localhost|local|internal|intranet|home\.arpa|localdomain)\.?$/i;

/**
 * Normalise and validate a user URL. Bare hosts get https://. Throws BlockedUrlError on anything unsafe.
 * `protocols` exists only so tests can talk to a local http server; tools always use the default.
 */
export function validateUrl(input, { protocols = ['https:'], isBlocked = isBlockedAddress } = {}) {
  if (!input || typeof input !== 'string') throw new BlockedUrlError('Give a URL, for example https://example.com');
  let s = input.trim();
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) s = 'https://' + s;
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new BlockedUrlError(`Not a valid URL: ${input.slice(0, 200)}`);
  }
  if (!protocols.includes(u.protocol)) throw new BlockedUrlError(`Only https:// URLs are allowed (got ${u.protocol}//).`);
  if (u.username || u.password) throw new BlockedUrlError('URLs with a username or password are not allowed.');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (!host) throw new BlockedUrlError('The URL has no host.');
  if (net.isIP(host)) {
    if (isBlocked(host)) throw new BlockedUrlError(`Refusing to fetch a private, loopback, link-local or reserved address (${host}).`);
  } else {
    if (BLOCKED_HOST.test(host)) throw new BlockedUrlError(`Refusing to fetch a local hostname (${host}).`);
    if (!host.includes('.')) throw new BlockedUrlError(`Refusing to fetch a single-label hostname (${host}); use a public domain.`);
    // Hosts like 2130706433 or 0x7f.1 are parsed by WHATWG URL into IPv4 already, so they reach the branch above.
  }
  u.hash = '';
  return u;
}

/** dns.lookup wrapper used as the socket's lookup: every answer is checked before the connect. */
function guardedLookup(isBlocked, lookupImpl = dns.lookup) {
  return (hostname, options, cb) => {
    if (typeof options === 'function') (cb = options), (options = {});
    lookupImpl(hostname, { ...options, all: true }, (err, addrs) => {
      if (err) return cb(err);
      const list = Array.isArray(addrs) ? addrs : [{ address: addrs, family: net.isIP(addrs) }];
      const bad = list.find((a) => isBlocked(a.address));
      if (bad) return cb(new BlockedUrlError(`${hostname} resolves to a private or reserved address (${bad.address}); refusing to fetch it.`));
      if (!list.length) return cb(Object.assign(new Error(`no address for ${hostname}`), { code: 'ENOTFOUND' }));
      if (options.all) cb(null, list);
      else cb(null, list[0].address, list[0].family);
    });
  };
}

// ---------------------------------------------------------------- request

function once(url, { method, headers, deadline, maxBytes, isBlocked, lookupImpl }) {
  return new Promise((resolve, reject) => {
    const mod = url.protocol === 'http:' ? http : https;
    const remaining = deadline - Date.now();
    if (remaining <= 0) return reject(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }));
    const req = mod.request(url, {
      method,
      headers,
      agent: false,
      lookup: guardedLookup(isBlocked, lookupImpl),
    });
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })), remaining);
    const done = (fn, v) => {
      clearTimeout(timer);
      fn(v);
    };
    req.on('error', (e) => done(reject, e));
    req.on('response', (res) => {
      const status = res.statusCode;
      const hdrs = {};
      for (const [k, v] of Object.entries(res.headers)) hdrs[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
      if (method === 'HEAD' || (status >= 300 && status < 400 && hdrs.location)) {
        res.resume();
        return done(resolve, { status, headers: hdrs, body: Buffer.alloc(0), truncated: false });
      }
      const enc = (hdrs['content-encoding'] || '').trim().toLowerCase();
      let stream = res;
      if (enc === 'gzip' || enc === 'x-gzip') stream = res.pipe(zlib.createGunzip());
      else if (enc === 'deflate') stream = res.pipe(zlib.createInflate());
      else if (enc === 'br') stream = res.pipe(zlib.createBrotliDecompress());
      const chunks = [];
      let size = 0;
      let truncated = false;
      stream.on('data', (c) => {
        if (truncated) return;
        size += c.length;
        if (size > maxBytes) {
          truncated = true;
          chunks.push(c.subarray(0, c.length - (size - maxBytes)));
          req.destroy();
          return done(resolve, { status, headers: hdrs, body: Buffer.concat(chunks), truncated: true });
        }
        chunks.push(c);
      });
      stream.on('end', () => !truncated && done(resolve, { status, headers: hdrs, body: Buffer.concat(chunks), truncated: false }));
      stream.on('error', (e) => !truncated && done(reject, e));
    });
    req.end();
  });
}

/**
 * Fetch a URL under the SSRF policy. Never throws: returns
 * { ok, status, url, headers, body, bytes, truncated, ms, redirects, error, blocked }.
 * Options: method, headers, ua, timeoutMs (<= 30 s), maxBytes (<= 2.5 MB).
 * Test-only options: protocols, isBlocked, lookupImpl (tools never pass these).
 */
export async function safeFetch(input, opts = {}) {
  const started = Date.now();
  const timeoutMs = Math.min(Math.max(Number(opts.timeoutMs) || DEFAULT_TIMEOUT_MS, 1000), 30_000);
  const maxBytes = Math.min(Math.max(Number(opts.maxBytes) || MAX_BYTES, 1024), MAX_BYTES);
  const policy = { protocols: opts.protocols || ['https:'], isBlocked: opts.isBlocked || isBlockedAddress };
  const deadline = started + timeoutMs;
  let method = (opts.method || 'GET').toUpperCase();
  const headers = {
    'user-agent': opts.ua || TOOL_UA,
    accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8',
    'accept-encoding': 'gzip, deflate, br',
    ...(opts.headers || {}),
  };
  const redirects = [];
  const fail = (error, blocked = false, url = null) => ({
    ok: false, status: null, url, headers: {}, body: '', bytes: 0, truncated: false, ms: Date.now() - started, redirects, error, blocked,
  });

  let url;
  try {
    url = validateUrl(input, policy);
  } catch (e) {
    return fail(e.message, true);
  }
  for (let hop = 0; ; hop++) {
    let r;
    try {
      r = await once(url, { method, headers, deadline, maxBytes, isBlocked: policy.isBlocked, lookupImpl: opts.lookupImpl });
    } catch (e) {
      if (e instanceof BlockedUrlError || e?.code === 'EBLOCKED') return fail(e.message, true, url.href);
      const code = e?.code === 'ETIMEDOUT' || e?.message === 'timeout' ? 'timeout' : e?.code || e?.message || 'network error';
      return fail(code, false, url.href);
    }
    if (r.status >= 300 && r.status < 400 && r.headers.location) {
      if (hop >= MAX_REDIRECTS) return fail(`too many redirects (more than ${MAX_REDIRECTS})`, false, url.href);
      let next;
      try {
        next = validateUrl(new URL(r.headers.location, url).href, policy);
      } catch (e) {
        return fail(`redirect to a refused URL: ${e.message}`, true, url.href);
      }
      redirects.push({ status: r.status, from: url.href, to: next.href });
      if (r.status === 303 && method !== 'HEAD') method = 'GET';
      url = next;
      continue;
    }
    return {
      ok: true,
      status: r.status,
      url: url.href,
      headers: r.headers,
      body: r.body.toString('utf8'),
      bytes: r.body.length,
      truncated: r.truncated,
      ms: Date.now() - started,
      redirects,
      error: null,
      blocked: false,
    };
  }
}
