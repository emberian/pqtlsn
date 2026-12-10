// A read-only Solana JSON-RPC client that is gentle with public endpoints: one call in flight at a
// time, a pause between calls, HTTP 429 (and 503) asked again after the server's Retry-After or a
// growing wait, and an in-memory cache. It sends nothing but reads: no method that takes a
// transaction or a key exists here.

import { b64decode, b58encode } from "./codec.js";

const READS = new Set([
  "getAccountInfo", "getMultipleAccounts", "getProgramAccounts", "getSignaturesForAddress", "getTransaction",
  "getSlot", "getGenesisHash", "getBlockTime", "getEpochInfo", "getVersion",
]);

export class Rpc {
  constructor(url, { gapMs = 220, tries = 7, onWait = () => {}, fetchImpl = globalThis.fetch.bind(globalThis) } = {}) {
    this.url = url;
    this.gapMs = gapMs;
    this.tries = tries;
    this.onWait = onWait;
    this.fetch = fetchImpl;
    this.queue = Promise.resolve();
    this.cache = new Map();
    this.calls = 0;
    this.id = 0;
  }

  /** One JSON-RPC call, queued behind the others. Immutable answers (a transaction, the genesis
   *  hash) are kept for the session; others for `ttlMs`. */
  call(method, params = [], { ttlMs = 0, immutable = false } = {}) {
    if (!READS.has(method)) throw new Error(`${method} is not a read this explorer makes`);
    const key = method + JSON.stringify(params);
    const hit = this.cache.get(key);
    if (hit && (immutable || Date.now() - hit.at < ttlMs)) return hit.p;
    const p = (this.queue = this.queue.then(() => this.send(method, params), () => this.send(method, params)));
    this.cache.set(key, { p, at: Date.now() });
    p.catch(() => this.cache.delete(key));
    return p;
  }

  async send(method, params) {
    let wait = 500;
    for (let t = 0; ; t++) {
      await new Promise((r) => setTimeout(r, this.gapMs));
      this.calls++;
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
        wait *= 2;
        continue;
      }
      if (res.status === 429 || res.status === 503) {
        if (t + 1 >= this.tries) throw new Error(`${method}: HTTP ${res.status} after ${this.tries} tries`);
        const ra = Number(res.headers.get("retry-after"));
        const ms = Number.isFinite(ra) && ra > 0 ? ra * 1000 : wait;
        await this.pause(ms, `${method}: HTTP ${res.status}, asking again in ${(ms / 1000).toFixed(1)} s`);
        wait = Math.min(wait * 2, 16000);
        continue;
      }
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
  slot() { return this.call("getSlot", [{ commitment: "confirmed" }], { ttlMs: 10000 }); }

  /** The account's data and owner, or null when there is none. */
  async account(addr) {
    const r = await this.call("getAccountInfo", [addr, { encoding: "base64", commitment: "confirmed" }], { ttlMs: 15000 });
    if (!r || !r.value) return null;
    return { owner: r.value.owner, lamports: r.value.lamports, data: b64decode(r.value.data[0]) };
  }

  /** A program's accounts whose data begin with `prefix` (bytes), full data. */
  async programAccounts(program, prefix, { dataSize, slice } = {}) {
    const filters = [];
    if (prefix) filters.push({ memcmp: { offset: 0, bytes: b58encode(prefix) } });
    if (dataSize) filters.push({ dataSize });
    const cfg = { encoding: "base64", commitment: "confirmed", filters };
    if (slice) cfg.dataSlice = slice;
    const r = await this.call("getProgramAccounts", [program, cfg], { ttlMs: 30000 });
    return r.map((a) => ({ address: a.pubkey, lamports: a.account.lamports, data: b64decode(a.account.data[0]) }));
  }

  /** Signatures that touched `addr`, newest first; at most `pages` pages of `limit`. */
  async signatures(addr, { limit = 100, pages = 3 } = {}) {
    let before;
    const out = [];
    for (let p = 0; p < pages; p++) {
      const cfg = { limit, commitment: "confirmed" };
      if (before) cfg.before = before;
      const r = await this.call("getSignaturesForAddress", [addr, cfg], { ttlMs: 15000 });
      out.push(...r);
      if (r.length < limit) break;
      before = r[r.length - 1].signature;
    }
    return out;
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
