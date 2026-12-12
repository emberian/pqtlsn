// A read-only Solana JSON-RPC client that is gentle with public endpoints:
// - one queue for the whole page, one call in flight, a pause between calls that widens after every
//   HTTP 429 (and narrows again slowly), the server's Retry-After honoured, every wait jittered and
//   shown;
// - on a public endpoint (api.<cluster>.solana.com), each method kept under the limit that endpoint
//   sets per address (`PUBLIC_LIMITS`), so a page waits its turn instead of being refused;
// - a cache in memory and in sessionStorage, so a reload or a second visit to a view costs almost
//   nothing. Each answer is kept with the slot it was read at: an immutable answer (a transaction,
//   the genesis hash) for the session, any other until the chain has moved `maxAgeSlots` past it;
// - batch reads: getMultipleAccounts (100 a call), getProgramAccounts with dataSlice for a list.
// It sends nothing but reads: no method that takes a transaction or a key exists here. An endpoint
// that refuses a method (HTTP 403, a disabled or unknown method) throws an error with `refused`
// set, and one still limiting after every try an error with `limited` set, so a page can say what
// it cannot read and draw what it can.

import { b64decode, b58encode } from "./codec.js";

const READS = new Set([
  "getAccountInfo", "getMultipleAccounts", "getProgramAccounts", "getSignaturesForAddress", "getTransaction",
  "getSlot", "getGenesisHash", "getBlockTime", "getEpochInfo", "getVersion", "getRecentPerformanceSamples",
]);
const BATCH = 100;
// The performance samples read for the slot time: the last ten (a validator samples once a minute),
// kept until the chain has moved 3,000 slots past them (minutes at any slot time measured).
const SAMPLES = 10;
const SAMPLES_AGE_SLOTS = 3000;

// What the public endpoints allow one address, per method, as their `x-ratelimit-method-limit`
// headers said on 2026-12-12 (devnet and mainnet alike; a page cannot read those headers itself,
// they are not exposed to scripts): 10 getProgramAccounts, getSignaturesForAddress or
// getTransaction calls, 50 getMultipleAccounts, 150 of any other, each a window of about 10 s.
// Mainnet's public endpoint also refuses every request that carries a web page's Origin (HTTP
// 403), so on mainnet a page reads through an endpoint the visitor gives it.
export const PUBLIC_LIMITS = Object.freeze({ getProgramAccounts: 10, getSignaturesForAddress: 10, getTransaction: 10, getMultipleAccounts: 50, "*": 150 });
export const PUBLIC_WINDOW_MS = 10000;
/** Whether `url` is one of Solana's public endpoints (whose `PUBLIC_LIMITS` apply). */
export const isPublicEndpoint = (url) => /^https:\/\/api\.(?:mainnet-beta|devnet|testnet)\.solana\.com\/?$/.test(String(url || ""));

/** A wait of about `ms`: between half of it and all of it, so pages that were limited together do
 *  not all ask again at the same instant. `random` is Math.random's shape. */
export function jittered(ms, random = Math.random) {
  return Math.round(ms / 2 + (random() * ms) / 2);
}

/** Calls per method within a sliding window (`limits[method]`, else `limits["*"]`; none: no limit). */
export class Budget {
  constructor(limits, windowMs, now = () => Date.now()) {
    this.limits = limits;
    this.windowMs = windowMs;
    this.now = now;
    this.sent = new Map();
  }
  limit(method) { return this.limits?.[method] ?? this.limits?.["*"] ?? 0; }
  recent(method) {
    const t = this.now();
    const s = (this.sent.get(method) || []).filter((x) => x > t - this.windowMs);
    this.sent.set(method, s);
    return s;
  }
  /** Milliseconds until one more call of `method` fits in its window (0: now). */
  waitFor(method) {
    const lim = this.limit(method);
    if (!lim) return 0;
    const s = this.recent(method);
    return s.length < lim ? 0 : Math.max(0, s[s.length - lim] + this.windowMs - this.now());
  }
  spend(method) { if (this.limit(method)) this.recent(method).push(this.now()); }
  /** The endpoint said too many: count the method's window as spent from now. */
  full(method) {
    const lim = this.limit(method);
    if (lim) this.sent.set(method, Array(lim).fill(this.now()));
  }
}

/** Whether an endpoint's answer refuses the method outright (asking again will not help): HTTP 401,
 *  403, 405 or 410, or a JSON-RPC error saying the method is unknown, disabled, forbidden or not
 *  indexed (`-32601`, `-32010` "excluded from account secondary indexes", a provider's 403). */
export function isRefusal({ status = 200, code = null, message = "" } = {}) {
  if ([401, 403, 405, 410].includes(status)) return true;
  if ([-32601, -32010, 401, 403, 410].includes(Number(code))) return true;
  return /forbidden|disabled|not (?:allowed|supported|available)|excluded from account secondary indexes|method not found/i.test(String(message));
}

/** An error from the endpoint, with `method`, `status`, `code`, and `refused` (`isRefusal`) or
 *  `limited` (still HTTP 429 after every try). */
export class RpcFailure extends Error {
  constructor(message, { method, status = null, code = null, refused = false, limited = false } = {}) {
    super(message);
    Object.assign(this, { method, status, code, refused, limited });
  }
}

/** The milliseconds a slot takes, from a `getRecentPerformanceSamples` answer: the samples'
 *  periods over the slots they counted. Null when they count none (no answer, an endpoint that
 *  keeps no samples, a validator just started), and a sample with no slots or no period is left
 *  out rather than read as an instant or an endless slot. */
export function slotMsOfSamples(samples) {
  let slots = 0, secs = 0;
  for (const x of Array.isArray(samples) ? samples : []) {
    const n = Number(x?.numSlots), p = Number(x?.samplePeriodSecs);
    if (Number.isFinite(n) && Number.isFinite(p) && n > 0 && p > 0) { slots += n; secs += p; }
  }
  return slots ? (secs * 1000) / slots : null;
}

/** A slot in words beside the chain's slot `now`, read at `at` (ms since the epoch), at `slotMs` a
 *  slot: "slot 9 (≈ in 3 min)", "slot 9 (≈ 2.0 h ago)". Without `now` or a slot time, the slot
 *  alone; "—" for none. */
export function slotWords(slot, { now, at = null, slotMs, clock = Date.now() } = {}) {
  const s = Number(slot);
  if (!s) return "—";
  if (!now || !(slotMs > 0)) return `slot ${s}`;
  const dt = Math.trunc(((s - Number(now)) * slotMs - (at == null ? 0 : clock - at)) / 1000), a = Math.abs(dt);
  const span = a < 120 ? `${a} s` : a < 7200 ? `${(a / 60) | 0} min` : a < 172800 ? `${(a / 3600).toFixed(1)} h` : `${(a / 86400).toFixed(1)} days`;
  return `slot ${s} (≈ ${dt >= 0 ? "in " + span : span + " ago"})`;
}

/** sessionStorage, or nothing (Node, a sandboxed frame, a full quota). */
function store() {
  try { return globalThis.sessionStorage || null; } catch { return null; }
}

export class Rpc {
  constructor(url, { gapMs = 300, maxGapMs = 4000, tries = 8, maxAgeSlots = 150, onWait = () => {}, fetchImpl = globalThis.fetch.bind(globalThis), storage = store(), limits = isPublicEndpoint(url) ? PUBLIC_LIMITS : null, windowMs = PUBLIC_WINDOW_MS, random = Math.random } = {}) {
    this.url = url;
    // Per-method pacing: the public endpoints' limits on those endpoints, none on any other (the
    // visitor's own endpoint sets its own; a 429 from it still widens the gap below).
    this.budget = new Budget(limits, windowMs);
    this.random = random;
    this.gapMs = gapMs;
    this.minGapMs = gapMs;
    this.maxGapMs = maxGapMs;
    this.tries = tries;
    this.maxAgeSlots = maxAgeSlots;
    this.onWait = onWait;
    this.fetch = fetchImpl;
    this.storage = storage;
    this.queue = Promise.resolve();
    this.mem = new Map();
    this.inflight = new Map();
    this.calls = 0;
    this.byMethod = {};
    this.id = 0;
    this.lastSent = 0;
    // The last slot learned (from getSlot or an answer's context) and when: the chain's slot now is
    // estimated from it, so freshness costs no call.
    this.known = this.load("known") || null;
    // The cluster's slot time (ms): none until the page gives the generated one (`useTiming`), then
    // the cluster's own once its performance samples are read (`slotTime`). No slot is estimated
    // before there is one.
    this.slotMs = null;
    this.slotMeasured = false;
  }

  /** The slot time to estimate with until the cluster's own is read: layouts.json's `timing`
   *  (`pqtlsn_sol_wire::timing::TYPICAL_SLOT_MS`). */
  useTiming(timing) {
    const ms = Number(timing?.TYPICAL_SLOT_MS);
    if (!(ms > 0)) throw new Error("layouts.json gives no timing.TYPICAL_SLOT_MS");
    if (!this.slotMeasured) this.slotMs = ms;
  }

  /** The cluster's slot time (ms): from its recent performance samples (one read, cached like any
   *  other), else the one `useTiming` gave (an endpoint that refuses the read or keeps no samples). */
  async slotTime() {
    try {
      const ms = slotMsOfSamples(await this.call("getRecentPerformanceSamples", [SAMPLES], { maxAgeSlots: SAMPLES_AGE_SLOTS }));
      if (ms) { this.slotMs = ms; this.slotMeasured = true; }
    } catch { /* the generated slot time stands */ }
    return this.slotMs;
  }

  // -- the cache -------------------------------------------------------------------------------

  skey(k) { return `pqtlsn-rpc1 ${this.url} ${k}`; }
  load(k) {
    if (this.mem.has(k)) return this.mem.get(k);
    try { const s = this.storage?.getItem(this.skey(k)); if (s) { const v = JSON.parse(s); this.mem.set(k, v); return v; } } catch { /* unreadable: ask again */ }
    return null;
  }
  save(k, v) {
    this.mem.set(k, v);
    try { this.storage?.setItem(this.skey(k), JSON.stringify(v)); } catch { /* quota: memory only */ }
  }
  learn(slot) {
    if (!Number.isFinite(slot) || slot <= 0) return;
    if (this.known && this.slotNow() >= slot) return;
    this.known = { slot, at: Date.now() };
    this.save("known", this.known);
  }
  /** The chain's slot now, estimated from the last slot learned at the slot time; null before
   *  either is known. */
  slotNow() {
    if (!this.known || !this.slotMs) return null;
    return this.known.slot + Math.floor((Date.now() - this.known.at) / this.slotMs);
  }
  fresh(e, maxAgeSlots) {
    if (!e) return false;
    if (e.slot == null) return true; // immutable
    const now = this.slotNow();
    return now != null && now - e.slot <= maxAgeSlots;
  }

  /** One JSON-RPC call through the queue, or its cached answer. `immutable`: kept for the session
   *  (an empty answer is not: a transaction not found yet may be found later). Otherwise kept
   *  until the chain is `maxAgeSlots` past the slot it was read at; `slotOf(result)` names that
   *  slot (an answer's context), else the estimated slot when it was read. */
  call(method, params = [], { immutable = false, maxAgeSlots = this.maxAgeSlots, slotOf = null } = {}) {
    if (!READS.has(method)) throw new Error(`${method} is not a read this explorer makes`);
    const k = method + JSON.stringify(params);
    const hit = this.load(k);
    if (this.fresh(hit, maxAgeSlots)) return Promise.resolve(hit.v);
    if (this.inflight.has(k)) return this.inflight.get(k);
    const run = () => this.send(method, params);
    const p = (this.queue = this.queue.then(run, run)).then((v) => {
      const s = slotOf ? slotOf(v) : null;
      if (s) this.learn(s);
      this.save(k, { v, slot: immutable && v != null ? null : s || this.slotNow() || 0 });
      return v;
    }).finally(() => this.inflight.delete(k));
    this.inflight.set(k, p);
    return p;
  }

  async send(method, params) {
    let wait = 1000;
    for (let t = 0; ; t++) {
      const turn = this.budget.waitFor(method);
      if (turn > 0) await this.pause(turn + jittered(250, this.random), `keeping under the endpoint's limit of ${this.budget.limit(method)} ${method} calls in ${Math.round(this.budget.windowMs / 1000)} s: the next in ${((turn + 250) / 1000).toFixed(1)} s`);
      const idle = this.lastSent + this.gapMs - Date.now();
      if (idle > 0) await new Promise((r) => setTimeout(r, idle));
      this.lastSent = Date.now();
      this.budget.spend(method);
      this.calls++;
      this.byMethod[method] = (this.byMethod[method] || 0) + 1;
      let res;
      try {
        res = await this.fetch(this.url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: ++this.id, method, params }),
        });
      } catch (e) {
        // A browser reports a refused cross-origin answer (no CORS headers) as a network error too.
        if (t + 1 >= this.tries) throw new RpcFailure(`${method}: ${e.message} (the endpoint could not be reached, or refused this page)`, { method });
        const ms = jittered(wait, this.random);
        await this.pause(ms, `${method}: network error, asking again in ${(ms / 1000).toFixed(1)} s`);
        wait = Math.min(wait * 2, 30000);
        continue;
      }
      if (res.status === 429 || res.status === 503) {
        // The endpoint says too fast: space every later call further apart, count this method's
        // window as spent, and wait as told (or a doubling wait), jittered.
        this.gapMs = Math.min(this.gapMs * 2, this.maxGapMs);
        this.budget.full(method);
        if (t + 1 >= this.tries) throw new RpcFailure(`${method}: HTTP ${res.status} after ${this.tries} tries (the endpoint is limiting this address: try again later, or enter your own endpoint above)`, { method, status: res.status, limited: true });
        const ra = Number(res.headers.get("retry-after"));
        const ms = Number.isFinite(ra) && ra > 0 ? Math.min(ra, 60) * 1000 + jittered(500, this.random) : jittered(wait, this.random);
        await this.pause(ms, `the RPC endpoint is rate-limiting this page (HTTP ${res.status}): retrying in ${(ms / 1000).toFixed(1)} s`);
        wait = Math.min(wait * 2, 30000);
        continue;
      }
      this.gapMs = Math.max(this.minGapMs, Math.floor(this.gapMs * 0.9));
      let j = null;
      try { j = await res.json(); } catch { /* not JSON: the status speaks */ }
      if (j?.error) {
        const { code, message } = j.error;
        throw new RpcFailure(`${method}: ${message} (${code})`, { method, status: res.status, code, refused: isRefusal({ status: res.status, code, message }) });
      }
      if (!res.ok || !j) throw new RpcFailure(`${method}: HTTP ${res.status}`, { method, status: res.status, refused: isRefusal({ status: res.status }) });
      return j.result;
    }
  }

  async pause(ms, why) {
    this.onWait(why);
    await new Promise((r) => setTimeout(r, ms));
    this.onWait(null);
  }

  // -- the reads the explorer makes ------------------------------------------------------------

  genesis() { return this.call("getGenesisHash", [], { immutable: true }); }

  /** The chain's slot: estimated from one learned within the last minute, else asked. */
  async slot() {
    if (this.known && this.slotMs && Date.now() - this.known.at < 60000) return this.slotNow();
    const s = await this.call("getSlot", [{ commitment: "confirmed" }], { maxAgeSlots: 0, slotOf: (v) => v });
    return s;
  }

  /** Accounts by address, in order (null where there is none), `BATCH` to a getMultipleAccounts. */
  async accounts(addrs, { slice } = {}) {
    const out = [];
    for (let i = 0; i < addrs.length; i += BATCH) {
      const cfg = { encoding: "base64", commitment: "confirmed" };
      if (slice) cfg.dataSlice = slice;
      const r = await this.call("getMultipleAccounts", [addrs.slice(i, i + BATCH), cfg], { slotOf: (v) => v?.context?.slot });
      for (const a of r.value) out.push(a ? { owner: a.owner, lamports: a.lamports, data: b64decode(a.data[0]) } : null);
    }
    return out;
  }

  /** One account's data and owner, or null when there is none. */
  async account(addr) { return (await this.accounts([addr]))[0]; }

  /** A program's accounts, filtered by a prefix (bytes at offset 0) and size; with `slice`, only
   *  that range of each account's data (a list without the bodies). One call. */
  async programAccounts(program, prefix, { dataSize, slice } = {}) {
    const filters = [];
    if (prefix) filters.push({ memcmp: { offset: 0, bytes: b58encode(prefix) } });
    if (dataSize) filters.push({ dataSize });
    const cfg = { encoding: "base64", commitment: "confirmed", filters, withContext: true };
    if (slice) cfg.dataSlice = slice;
    const r = await this.call("getProgramAccounts", [program, cfg], { slotOf: (v) => v?.context?.slot });
    const list = Array.isArray(r) ? r : r.value;
    return list.map((a) => ({ address: a.pubkey, lamports: a.account.lamports, data: b64decode(a.account.data[0]) }));
  }

  /** One page of the signatures that touched `addr`, newest first: `limit` of them, before
   *  signature `before` when given. */
  async signaturePage(addr, { limit = 20, before = null } = {}) {
    const cfg = { limit, commitment: "confirmed" };
    if (before) cfg.before = before;
    const r = await this.call("getSignaturesForAddress", [addr, cfg], { slotOf: (v) => v[0]?.slot });
    return r;
  }

  /** A transaction as JSON (account keys and base58 instruction data), v1 included. */
  tx(sig) {
    return this.call("getTransaction", [sig, { encoding: "json", maxSupportedTransactionVersion: 1, commitment: "confirmed" }], { immutable: true });
  }
}

/** Every instruction of a transaction to `program`, top level and inner (a consumer program's CPI),
 *  in execution order: `{ data (bytes), accounts (addresses), inner, index }`. */
export function programInstructions(tx, program, b58decode) {
  const m = tx.transaction.message;
  const keys = [...m.accountKeys, ...(tx.meta?.loadedAddresses?.writable || []), ...(tx.meta?.loadedAddresses?.readonly || [])];
  const inner = new Map((tx.meta?.innerInstructions || []).map((x) => [x.index, x.instructions]));
  const out = [];
  m.instructions.forEach((ix, i) => {
    const one = (x, isInner) => {
      if (keys[x.programIdIndex] === program) out.push({ data: b58decode(x.data), accounts: x.accounts.map((a) => keys[a]), inner: isInner, index: i });
    };
    one(ix, false);
    for (const x of inner.get(i) || []) one(x, true);
  });
  return out;
}
