// A read-only Solana JSON-RPC client that is gentle with public endpoints:
// - one queue for the whole page, one call in flight, a pause between calls that widens after every
//   HTTP 429 (and narrows again slowly), the server's Retry-After honoured, the wait shown;
// - a cache in memory and in sessionStorage, so a reload or a second visit to a view costs almost
//   nothing. Each answer is kept with the slot it was read at: an immutable answer (a transaction,
//   the genesis hash) for the session, any other until the chain has moved `maxAgeSlots` past it;
// - batch reads: getMultipleAccounts (100 a call), getProgramAccounts with dataSlice for a list.
// It sends nothing but reads: no method that takes a transaction or a key exists here.

import { b64decode, b58encode } from "./codec.js";

const READS = new Set([
  "getAccountInfo", "getMultipleAccounts", "getProgramAccounts", "getSignaturesForAddress", "getTransaction",
  "getSlot", "getGenesisHash", "getBlockTime", "getEpochInfo", "getVersion",
]);
const SLOT_MS = 400;
const BATCH = 100;

/** sessionStorage, or nothing (Node, a sandboxed frame, a full quota). */
function store() {
  try { return globalThis.sessionStorage || null; } catch { return null; }
}

export class Rpc {
  constructor(url, { gapMs = 300, maxGapMs = 4000, tries = 8, maxAgeSlots = 150, onWait = () => {}, fetchImpl = globalThis.fetch.bind(globalThis), storage = store() } = {}) {
    this.url = url;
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
  /** The chain's slot now, estimated from the last slot learned; null before any. */
  slotNow() {
    if (!this.known) return null;
    return this.known.slot + Math.floor((Date.now() - this.known.at) / SLOT_MS);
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
      const idle = this.lastSent + this.gapMs - Date.now();
      if (idle > 0) await new Promise((r) => setTimeout(r, idle));
      this.lastSent = Date.now();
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
        if (t + 1 >= this.tries) throw new Error(`${method}: ${e.message}`);
        await this.pause(wait, `${method}: network error, asking again`);
        wait = Math.min(wait * 2, 30000);
        continue;
      }
      if (res.status === 429 || res.status === 503) {
        // The endpoint says too fast: space every later call further apart, and wait as told.
        this.gapMs = Math.min(this.gapMs * 2, this.maxGapMs);
        if (t + 1 >= this.tries) throw new Error(`${method}: HTTP ${res.status} after ${this.tries} tries (the endpoint is limiting this address: try again later, or enter your own endpoint above)`);
        const ra = Number(res.headers.get("retry-after"));
        const ms = Number.isFinite(ra) && ra > 0 ? Math.min(ra, 60) * 1000 : wait;
        await this.pause(ms, `the endpoint answered HTTP ${res.status} (too many requests): waiting ${(ms / 1000).toFixed(1)} s before asking again`);
        wait = Math.min(wait * 2, 30000);
        continue;
      }
      this.gapMs = Math.max(this.minGapMs, Math.floor(this.gapMs * 0.9));
      if (!res.ok) throw new Error(`${method}: HTTP ${res.status}`);
      const j = await res.json();
      if (j.error) throw new Error(`${method}: ${j.error.message} (${j.error.code})`);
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
    if (this.known && Date.now() - this.known.at < 60000) return this.slotNow();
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
