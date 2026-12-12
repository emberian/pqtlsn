// A small caching read proxy for the site's pages on a cluster whose public endpoint does not serve
// web pages (Solana mainnet's refuses any page's Origin). PROTOTYPE, off unless its operator runs
// it: the pages use it only where explorer/clusters.js names it for a cluster, and none does yet.
// docs/EXPLORER.md ("What the pages ask the endpoint") has the design, its costs and its bounds.
//
//   node seat/rpc-proxy.mjs --listen 127.0.0.1:8898 --upstream-file <file holding the provider URL> \
//     --cluster mainnet [--origin https://emberian.github.io]... [--sends] [--behind-proxy]
//
// It holds the provider's URL (its key) server-side, read from a file that is never in the tree
// and never logged (the log names its host only). It answers only the JSON-RPC reads the pages make
// (READS), getProgramAccounts only of the cluster's own programs, each argument within the bounds a
// page asks for; with --sends also sendTransaction and simulateTransaction, for a transaction that
// invokes one of those programs and nothing else but the system, token and compute-budget programs.
// Each answer is cached by the slot it was read at (`maxAgeSlots`) or for good when it cannot change
// (a transaction found, the genesis hash), and identical calls in flight are asked upstream once.
// Each client address (an IPv4 address or an IPv6 /64) has a token bucket; the whole proxy has an
// upstream rate (the provider plan's) and a daily egress budget. It speaks plain HTTP on loopback:
// the relay host's web server terminates TLS in front of it (--behind-proxy: the client address is
// the last X-Forwarded-For entry that server wrote).
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** The reads the pages make (docs/EXPLORER.md's inventory), and each one's cache life: `immutable`
 *  (kept until evicted once non-null), else `maxAgeSlots` slots past the slot it was read at. */
export const READS = {
  getAccountInfo: { maxAgeSlots: 5 }, getMultipleAccounts: { maxAgeSlots: 5 }, getProgramAccounts: { maxAgeSlots: 10 },
  getSignaturesForAddress: { maxAgeSlots: 5 }, getTransaction: { immutable: true }, getSlot: { maxAgeSlots: 1 },
  getGenesisHash: { immutable: true }, getBlockTime: { immutable: true }, getEpochInfo: { maxAgeSlots: 5 }, getVersion: { maxAgeSlots: 1000 },
  getRecentPerformanceSamples: { maxAgeSlots: 150 }, getBalance: { maxAgeSlots: 2 }, getMinimumBalanceForRentExemption: { maxAgeSlots: 100000 },
  getLatestBlockhash: { maxAgeSlots: 2 }, getBlockHeight: { maxAgeSlots: 1 }, getSignatureStatuses: { maxAgeSlots: 1 },
};
export const SENDS = ["sendTransaction", "simulateTransaction"];
/** What a client is charged per call, in tokens of its bucket (a listing or a page of signatures
 *  costs the provider more; Helius bills getProgramAccounts at 10 credits, most calls at 1). */
const COST = { getProgramAccounts: 5, getSignaturesForAddress: 2, sendTransaction: 2, simulateTransaction: 2 };
const SLOT_MS = 400;
const SYSTEM = "11111111111111111111111111111111", COMPUTE_BUDGET = "ComputeBudget111111111111111111111111111111";
const ATA = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b) break; s = "1" + s; }
  return s;
}
const isAddr = (x) => typeof x === "string" && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(x);
const isSig = (x) => typeof x === "string" && /^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(x);
const cfgOk = (c) => c === undefined || (c && typeof c === "object" && !Array.isArray(c));

/** Whether `params` are a call of `method` a page makes, within its bounds; `programs` the
 *  cluster's own program ids (the only ones listed). */
export function allowed(method, params, programs) {
  if (!Array.isArray(params)) return false;
  const [a, b] = params;
  switch (method) {
    case "getAccountInfo": case "getBalance": return isAddr(a) && cfgOk(b) && params.length <= 2;
    case "getMultipleAccounts": return Array.isArray(a) && a.length >= 1 && a.length <= 100 && a.every(isAddr) && cfgOk(b) && params.length <= 2;
    case "getProgramAccounts": return programs.has(a) && cfgOk(b) && params.length <= 2 && (b?.filters ?? []).length <= 4;
    case "getSignaturesForAddress": return isAddr(a) && cfgOk(b) && (b?.limit ?? 1000) <= 1000 && params.length <= 2;
    case "getTransaction": return isSig(a) && cfgOk(b) && params.length <= 2;
    case "getSignatureStatuses": return Array.isArray(a) && a.length >= 1 && a.length <= 256 && a.every(isSig) && cfgOk(b) && params.length <= 2;
    case "getRecentPerformanceSamples": return Number.isInteger(a) && a >= 1 && a <= 60 && params.length === 1;
    case "getBlockTime": return Number.isInteger(a) && a >= 0 && params.length === 1;
    case "getMinimumBalanceForRentExemption": return Number.isInteger(a) && a >= 0 && a <= 10485760 && cfgOk(b) && params.length <= 2;
    case "getSlot": case "getEpochInfo": case "getLatestBlockhash": case "getBlockHeight": return cfgOk(a) && params.length <= 1;
    case "getGenesisHash": case "getVersion": return params.length === 0;
    default: return false;
  }
}

/** The programs a serialized transaction (base64; legacy or v0) invokes, base58; null if it does
 *  not parse. A program id is always one of the message's static keys (never a lookup table's). */
export function invokedPrograms(b64) {
  try {
    const t = Buffer.from(b64, "base64");
    let i = 0;
    const cu = () => { let n = 0, s = 0; for (;;) { const x = t[i++]; if (x === undefined) throw new Error("short"); n |= (x & 0x7f) << s; if (!(x & 0x80)) return n; s += 7; } };
    // (`i += cu()` would read i before cu() moves it: each count is taken first.)
    const sigs = cu();
    i += 64 * sigs;
    if (t[i] & 0x80) i++; // a versioned message's prefix
    i += 3;
    const n = cu();
    const keys = Array.from({ length: n }, () => { const k = t.subarray(i, i + 32); i += 32; if (k.length !== 32) throw new Error("short"); return b58(k); });
    i += 32;
    const out = new Set();
    for (let k = cu(); k > 0; k--) {
      const p = t[i++];
      if (p === undefined || p >= keys.length) throw new Error("bad program index");
      out.add(keys[p]);
      const accounts = cu();
      i += accounts;
      const data = cu();
      i += data;
      if (i > t.length) throw new Error("short");
    }
    return [...out];
  } catch { return null; }
}

/** Whether a transaction may be sent through the proxy: it invokes one of `programs`, and nothing
 *  but those and the system, associated token, Token-2022 and compute-budget programs. */
export function sendable(params, programs) {
  if (!Array.isArray(params) || typeof params[0] !== "string" || params[0].length > 2000 || !cfgOk(params[1])) return false;
  if ((params[1]?.encoding ?? "base58") !== "base64") return false;
  const p = invokedPrograms(params[0]);
  const helpers = new Set([SYSTEM, COMPUTE_BUDGET, ATA, TOKEN_2022]);
  return !!p && p.some((x) => programs.has(x)) && p.every((x) => programs.has(x) || helpers.has(x));
}

/** The client address a request is counted under: an IPv4 address, or an IPv6 address's /64. */
export function clientOf(req, behindProxy) {
  let ip = req.socket.remoteAddress || "";
  if (behindProxy && (ip === "127.0.0.1" || ip === "::1" || ip === "::ffff:127.0.0.1")) {
    const xff = String(req.headers["x-forwarded-for"] || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (xff.length) ip = xff[xff.length - 1];
  }
  ip = ip.replace(/^::ffff:/, "");
  return ip.includes(":") ? ip.split(":").slice(0, 4).join(":") + "::/64" : ip;
}

export class Proxy {
  constructor({ upstream, programs, origins = [], sends = false, behindProxy = false, clientRate = 10, clientBurst = 60, upstreamRate = 10, cacheBytes = 32 << 20,
    egressPerDay = 1 << 30, maxAnswer = 4 << 20, fetchImpl = globalThis.fetch, now = () => Date.now(), log = () => {} }) {
    Object.assign(this, { upstream, programs: new Set(programs), origins: new Set(origins), sends, behindProxy, clientRate, clientBurst, upstreamRate, cacheBytes, egressPerDay, maxAnswer, fetch: fetchImpl, now, log });
    this.cache = new Map(); // key -> { body, slot|null, at, bytes }; Map order is the LRU order
    this.cached = 0;
    this.inflight = new Map();
    this.buckets = new Map();
    this.upstreamTimes = [];
    this.egress = { day: this.day(), bytes: 0 };
    this.known = null; // { slot, at }: the latest slot an answer carried
    this.stats = { calls: 0, hits: 0, upstream: 0, refused: 0, limited: 0 };
  }
  day() { return Math.floor(this.now() / 86400000); }
  slotNow() { return this.known ? this.known.slot + Math.floor((this.now() - this.known.at) / SLOT_MS) : null; }
  learn(slot) { if (Number.isFinite(slot) && slot > 0 && (!this.known || slot > this.slotNow())) this.known = { slot, at: this.now() }; }

  /** Take `cost` tokens from `client`'s bucket; false when it has too few (the wait is `retryMs`). */
  take(client, cost) {
    const t = this.now();
    const b = this.buckets.get(client) || { tokens: this.clientBurst, at: t };
    b.tokens = Math.min(this.clientBurst, b.tokens + ((t - b.at) / 1000) * this.clientRate);
    b.at = t;
    this.buckets.set(client, b);
    if (this.buckets.size > 100000) this.buckets.delete(this.buckets.keys().next().value);
    if (b.tokens < cost) return { ok: false, retryMs: Math.ceil(((cost - b.tokens) / this.clientRate) * 1000) };
    b.tokens -= cost;
    return { ok: true };
  }

  fresh(e, rule) {
    if (rule.immutable) return true;
    const now = this.slotNow();
    if (e.slot != null && now != null) return now - e.slot <= rule.maxAgeSlots;
    return this.now() - e.at <= rule.maxAgeSlots * SLOT_MS;
  }
  keep(key, body, slot) {
    const bytes = body.length + key.length;
    if (bytes > this.cacheBytes / 8) return;
    this.cache.set(key, { body, slot, at: this.now(), bytes });
    this.cached += bytes;
    for (const [k, v] of this.cache) { if (this.cached <= this.cacheBytes) break; this.cache.delete(k); this.cached -= v.bytes; }
  }

  /** One upstream call: `{ status, body }` (the body a JSON-RPC answer's bytes). */
  async ask(method, params) {
    const t = this.now();
    this.upstreamTimes = this.upstreamTimes.filter((x) => x > t - 1000);
    if (this.upstreamTimes.length >= this.upstreamRate) return { status: 429, body: null, retryMs: 1000 };
    this.upstreamTimes.push(t);
    this.stats.upstream++;
    const res = await this.fetch(this.upstream, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const body = Buffer.from(await res.arrayBuffer());
    if (body.length > this.maxAnswer) return { status: 502, body: null, error: `an answer of ${body.length} bytes (at most ${this.maxAnswer})` };
    return { status: res.status, body };
  }

  /** Answers one JSON-RPC request object for `client`: `{ status, json, headers }`. */
  async handle(rpcReq, client) {
    this.stats.calls++;
    const { id = null, method, params = [] } = rpcReq || {};
    const err = (status, code, message, headers = {}) => ({ status, json: { jsonrpc: "2.0", id, error: { code, message } }, headers });
    const isSend = SENDS.includes(method);
    if (!(method in READS) && !isSend) { this.stats.refused++; return err(403, -32601, `${method}: not a call this proxy serves (the site's pages' reads only)`); }
    if (isSend ? !this.sends || !sendable(params, this.programs) : !allowed(method, params, this.programs)) {
      this.stats.refused++;
      return err(403, -32601, isSend ? `${method}: this proxy sends only transactions to the site's programs${this.sends ? "" : " (and sends nothing now)"}` : `${method}: these arguments are not a call the site's pages make`);
    }
    const take = this.take(client, COST[method] ?? 1);
    if (!take.ok) { this.stats.limited++; return err(429, 429, "too many requests from this address: wait and ask again", { "retry-after": String(Math.ceil(take.retryMs / 1000)) }); }
    if (this.egress.day !== this.day()) this.egress = { day: this.day(), bytes: 0 };
    if (this.egress.bytes >= this.egressPerDay) return err(503, 503, "this proxy's traffic budget for today is spent: use your own endpoint", { "retry-after": "3600" });
    const key = method + JSON.stringify(params);
    const rule = READS[method];
    if (rule) {
      const hit = this.cache.get(key);
      if (hit && this.fresh(hit, rule)) {
        this.cache.delete(key); this.cache.set(key, hit);
        this.stats.hits++;
        return this.answer(id, hit.body);
      }
      if (this.inflight.has(key)) return this.answer(id, (await this.inflight.get(key)).body ?? null, await this.inflight.get(key));
    }
    const p = this.ask(method, params);
    if (rule) this.inflight.set(key, p);
    let got;
    try { got = await p; } catch (e) { got = { status: 502, body: null, error: e.message }; } finally { if (rule) this.inflight.delete(key); }
    if (!got.body) return got.status === 429 ? err(429, 429, "the proxy is at its upstream rate: wait and ask again", { "retry-after": "1" }) : err(502, -32603, `upstream: ${got.error || `HTTP ${got.status}`}`);
    if (got.status !== 200) return err(502, -32603, `upstream: HTTP ${got.status}`);
    if (rule) {
      let j = null;
      try { j = JSON.parse(got.body); } catch { /* not cached */ }
      const r = j?.result;
      const slot = Number(r?.context?.slot ?? (method === "getSlot" ? r : NaN));
      if (Number.isFinite(slot)) this.learn(slot);
      if (j && !j.error && (!rule.immutable || r != null)) this.keep(key, got.body, rule.immutable ? null : Number.isFinite(slot) ? slot : this.slotNow());
    }
    return this.answer(id, got.body, got);
  }
  answer(id, body, got = null) {
    if (!body) return { status: got?.status === 429 ? 429 : 502, json: { jsonrpc: "2.0", id, error: { code: -32603, message: "upstream: no answer" } }, headers: {} };
    this.egress.bytes += body.length;
    // The cached bytes carry the upstream's id: the client's goes back instead.
    const j = JSON.parse(body);
    j.id = id;
    return { status: 200, json: j, headers: {} };
  }

  /** The HTTP server: POST one JSON-RPC object (no batches), CORS for the listed origins. */
  server() {
    return createServer((req, res) => {
      const origin = req.headers.origin;
      const cors = origin && this.origins.has(origin) ? { "access-control-allow-origin": origin, vary: "Origin", "access-control-allow-methods": "POST, OPTIONS", "access-control-allow-headers": "content-type", "access-control-max-age": "86400" } : {};
      const send = (status, json, headers = {}) => { res.writeHead(status, { "content-type": "application/json", ...cors, ...headers }); res.end(JSON.stringify(json)); };
      if (origin && !cors["access-control-allow-origin"]) { req.resume(); return send(403, { jsonrpc: "2.0", id: null, error: { code: 403, message: "this proxy serves the site's own pages" } }); }
      if (req.method === "OPTIONS") { req.resume(); res.writeHead(204, cors); return res.end(); }
      if (req.method !== "POST") { req.resume(); return send(405, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "POST a JSON-RPC request" } }); }
      const chunks = [];
      let size = 0;
      req.on("data", (c) => { size += c.length; if (size > 16384) req.destroy(); else chunks.push(c); });
      req.on("end", async () => {
        let body;
        try { body = JSON.parse(Buffer.concat(chunks)); } catch { return send(400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "not JSON" } }); }
        if (Array.isArray(body)) return send(400, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "one request at a time (no batches)" } });
        const client = clientOf(req, this.behindProxy);
        const r = await this.handle(body, client).catch((e) => ({ status: 500, json: { jsonrpc: "2.0", id: body?.id ?? null, error: { code: -32603, message: e.message } }, headers: {} }));
        this.log({ client, method: body?.method, status: r.status });
        send(r.status, r.json, r.headers);
      });
    });
  }
}

async function main() {
  const argv = process.argv.slice(2);
  const opt = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
  const all = (n) => argv.flatMap((a, i) => (a === n ? [argv[i + 1]] : []));
  const file = opt("--upstream-file");
  if (!file) throw new Error("--upstream-file <a file holding the provider's URL, key included>: required (the URL is never taken from the command line, which other users see)");
  const upstream = readFileSync(file, "utf8").trim();
  const { CLUSTERS } = await import(new URL("../explorer/clusters.js", import.meta.url));
  const cluster = CLUSTERS[opt("--cluster") || "mainnet"];
  const programs = Object.values(cluster.programs).filter(Boolean);
  if (!programs.length) throw new Error(`no program of the site's is on ${opt("--cluster") || "mainnet"} (explorer/clusters.js): nothing to serve`);
  const [host, port] = (opt("--listen") || "127.0.0.1:8898").split(/:(?=\d+$)/);
  const p = new Proxy({ upstream, programs, origins: all("--origin").length ? all("--origin") : ["https://emberian.github.io"], sends: argv.includes("--sends"), behindProxy: argv.includes("--behind-proxy"),
    upstreamRate: Number(opt("--upstream-rps") || 10), egressPerDay: Number(opt("--egress-gib-per-day") || 1) * (1 << 30), cacheBytes: Number(opt("--cache-mib") || 32) << 20,
    log: (x) => console.log(JSON.stringify({ t: new Date().toISOString(), ...x })) });
  p.server().listen(Number(port), host, () => console.log(JSON.stringify({ listening: `${host}:${port}`, upstream: new URL(upstream).host, programs, sends: p.sends })));
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) main().catch((e) => { console.error(e.message); process.exit(1); });
