// node --test explorer/test/rpc.test.mjs
//
// The read client every page shares (rpc.js) against a fake endpoint, no network: it paces each
// method under a public endpoint's limit, backs off (jittered) on HTTP 429 and says so, gives up on
// a method an endpoint refuses at once and says it was refused; the endpoint the visitor chose
// (clusters.js); and the addresses the pages derive instead of listing (codec.js `programAddress`),
// checked against the Rust client's.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Rpc, Budget, PUBLIC_LIMITS, isPublicEndpoint, isRefusal, jittered } from "../rpc.js";
import { CLUSTERS, chosenRpc, saveRpc, savedRpc, firstEndpoint, endpointLabel, endpointWords, rpcKey } from "../clusters.js";
import { programAddress, requestAddress, b58encode, b58decode, utf8, le, unhex } from "../codec.js";

const json = (status, body, headers = {}) => ({ status, ok: status >= 200 && status < 300, headers: { get: (k) => headers[k.toLowerCase()] ?? null }, json: async () => body });
const result = (r) => json(200, { jsonrpc: "2.0", id: 1, result: r });
const memory = () => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), m }; };
/** An Rpc whose endpoint answers `answer(method, n)` (n: the call's number), and what it was asked. */
function fake(url, answer, opts = {}) {
  const asked = [], waits = [];
  const rpc = new Rpc(url, { storage: null, gapMs: 0, onWait: (w) => w && waits.push(w), ...opts, fetchImpl: async (_, init) => {
    const { method } = JSON.parse(init.body);
    asked.push([method, Date.now()]);
    return answer(method, asked.length);
  } });
  return { rpc, asked, waits };
}

test("a budget holds each method to its limit in a sliding window, and a 429 spends the window", () => {
  let t = 0;
  const b = new Budget({ getTransaction: 2, "*": 5 }, 1000, () => t);
  assert.equal(b.waitFor("getTransaction"), 0);
  b.spend("getTransaction"); t = 100; b.spend("getTransaction");
  assert.equal(b.waitFor("getTransaction"), 900, "the third waits until the first leaves the window");
  assert.equal(b.waitFor("getSlot"), 0, "another method has its own count");
  t = 1001;
  assert.equal(b.waitFor("getTransaction"), 0);
  b.full("getSlot");
  assert.equal(b.waitFor("getSlot"), 1000, "after a 429 the method waits a whole window");
  assert.equal(new Budget(null, 1000).waitFor("getTransaction"), 0, "no limits: never waits");
});

test("the public endpoints' limits apply to them alone; the visitor's own endpoint is not paced", () => {
  assert.ok(isPublicEndpoint("https://api.devnet.solana.com") && isPublicEndpoint("https://api.mainnet-beta.solana.com/"));
  assert.ok(!isPublicEndpoint("https://mainnet.helius-rpc.com/?api-key=x") && !isPublicEndpoint("http://127.0.0.1:8899"));
  assert.equal(new Rpc("https://api.devnet.solana.com", { storage: null }).budget.limits, PUBLIC_LIMITS);
  assert.equal(new Rpc("https://rpc.example.org/k", { storage: null }).budget.limits, null);
  assert.equal(PUBLIC_LIMITS.getTransaction, 10);
  assert.equal(PUBLIC_LIMITS.getProgramAccounts, 10);
});

test("on a public endpoint the eleventh getTransaction in a window waits for its turn, and the page is told why", async () => {
  const { rpc, asked, waits } = fake("https://api.devnet.solana.com", () => result({ slot: 1 }), { windowMs: 400 });
  const t0 = Date.now();
  for (let i = 0; i < 11; i++) await rpc.tx(`sig${i}`);
  const at = asked.map(([, t]) => t - t0);
  assert.equal(asked.length, 11);
  assert.ok(at[9] < 300, `ten go at once (the tenth at ${at[9]} ms)`);
  assert.ok(at[10] >= 400, `the eleventh waits out the window (${at[10]} ms)`);
  assert.ok(waits.some((w) => /limit of 10 getTransaction calls/.test(w)), waits.join(" | "));
});

test("HTTP 429: the endpoint's Retry-After, else a doubling wait jittered between half and all of it; the page says it is rate-limited and retrying", async () => {
  const { rpc, asked, waits } = fake("https://rpc.example.org/", (m, n) => (n === 1 ? json(429, {}, { "retry-after": "1" }) : n === 2 ? json(429, {}) : result(42)), { random: () => 0, gapMs: 10 });
  const t0 = Date.now();
  assert.equal(await rpc.call("getSlot", [], { maxAgeSlots: 0 }), 42);
  const at = asked.map(([, t]) => t - t0);
  assert.ok(at[1] >= 1000, `Retry-After: 1 s honoured (${at[1]} ms)`);
  assert.ok(at[2] - at[1] >= 1000 && at[2] - at[1] < 1400, `then the doubled 2 s wait, halved at random 0 (${at[2] - at[1]} ms)`);
  assert.equal(waits.filter((w) => /rate-limiting this page \(HTTP 429\): retrying in/.test(w)).length, 2, waits.join(" | "));
  assert.ok(rpc.gapMs > 10, `and every later call is spaced further apart (${rpc.gapMs} ms)`);
  for (const r of [0, 0.5, 0.999]) { const j = jittered(1000, () => r); assert.ok(j >= 500 && j <= 1000, `${j}`); }
});

test("a method the endpoint refuses fails at once, marked refused; one still limited after every try is marked limited", async () => {
  // Mainnet's public endpoint to a web page: {"code":403,"message":"Access forbidden"} (measured 2026-12-12).
  const forbidden = fake("https://rpc.example.org/", () => json(403, { jsonrpc: "2.0", id: 1, error: { code: 403, message: "Access forbidden" } }));
  await assert.rejects(forbidden.rpc.programAccounts("Prog1111111111111111111111111111111111111111", null), (e) => e.refused && !e.limited && e.method === "getProgramAccounts");
  assert.equal(forbidden.asked.length, 1, "asked once: asking again will not help");
  const excluded = fake("https://rpc.example.org/", () => result(null) && json(200, { jsonrpc: "2.0", id: 1, error: { code: -32010, message: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA excluded from account secondary indexes; this RPC method unavailable for key" } }));
  await assert.rejects(excluded.rpc.programAccounts("Prog1111111111111111111111111111111111111111", null), (e) => e.refused);
  const behind = fake("https://rpc.example.org/", () => json(200, { jsonrpc: "2.0", id: 1, error: { code: -32005, message: "Node is behind by 42 slots" } }));
  await assert.rejects(behind.rpc.call("getSlot", [], { maxAgeSlots: 0 }), (e) => !e.refused && !e.limited);
  const busy = fake("https://rpc.example.org/", () => json(429, {}), { tries: 2, random: () => 0 });
  await assert.rejects(busy.rpc.call("getSlot", [], { maxAgeSlots: 0 }), (e) => e.limited && !e.refused && /enter your own endpoint/.test(e.message));
  assert.ok(isRefusal({ status: 410 }) && isRefusal({ code: -32601, message: "Method not found" }) && !isRefusal({ status: 500 }) && !isRefusal({ code: -32005 }));
});

test("the endpoint: a link's for that visit, else the one this browser saved, else the default; mainnet has none; a provider's key is never shown", () => {
  const s = memory();
  const none = new URLSearchParams("");
  assert.deepEqual(chosenRpc("devnet", none, s), { url: CLUSTERS.devnet.rpc, from: "default" });
  assert.deepEqual(chosenRpc("mainnet", none, s), { url: "", from: "none" }, "no default on mainnet: its public endpoint refuses web pages");
  assert.match(endpointWords(chosenRpc("mainnet", none, s), "mainnet"), /refuses requests from web pages: enter your own endpoint/);
  saveRpc("mainnet", "https://mainnet.example-rpc.com/v1/?api-key=SECRET", s);
  const saved = chosenRpc("mainnet", none, s);
  assert.equal(saved.from, "saved");
  assert.equal(s.m.get(rpcKey("mainnet")), "https://mainnet.example-rpc.com/v1/?api-key=SECRET");
  assert.ok(!endpointWords(saved, "mainnet").includes("SECRET") && !endpointLabel(saved.url).includes("SECRET"), endpointWords(saved, "mainnet"));
  assert.equal(chosenRpc("devnet", none, s).from, "default", "saved per cluster");
  const linked = chosenRpc("mainnet", new URLSearchParams("rpc=https://other.example"), s);
  assert.deepEqual(linked, { url: "https://other.example", from: "link" }, "a link's endpoint wins for the visit");
  assert.equal(savedRpc("mainnet", s), "https://mainnet.example-rpc.com/v1/?api-key=SECRET", "and is not saved by being followed");
  assert.throws(() => saveRpc("devnet", "javascript:alert(1)", s), /http\(s\) URL/);
  s.setItem(rpcKey("devnet"), "data:text/html,x");
  assert.equal(chosenRpc("devnet", none, s).from, "default", "a stored value that is not an http(s) URL is ignored");
  saveRpc("mainnet", "", s);
  assert.equal(savedRpc("mainnet", s), null, "an empty field forgets it");
  saveRpc("devnet", CLUSTERS.devnet.rpc, s);
  assert.equal(s.m.has(rpcKey("devnet")), false, "the default is not saved as a choice");
  saveRpc("devnet", "https://a.example, https://b.example", s);
  assert.equal(chosenRpc("devnet", none, s).url, "https://a.example, https://b.example", "the seat page's several endpoints");
  assert.equal(firstEndpoint(chosenRpc("devnet", none, s).url), "https://a.example", "single-endpoint pages take the first URL cleanly");
  assert.equal(firstEndpoint("  "), "");
});

test("derived addresses are the Rust client's: a lockfile flag's (sol/apps/test/fixtures.json), a request's", () => {
  const X = JSON.parse(readFileSync(new URL("../../sol/apps/test/fixtures.json", import.meta.url), "utf8")).lockfile;
  // apps_fixtures.rs: the lockfile program addr(1) (byte 0 = 1, byte 31 = 0x5a), flag_of(att, account, 1, ADVISORY).
  const addr = (n) => { const b = new Uint8Array(32); b[0] = n; b[31] = 0x5a; return b; };
  const made = new DataView(unhex(X.account).buffer).getBigUint64(328, true);
  const [flag] = programAddress([utf8("flag"), b58decode(X.attestation), le(made, 8), le(1, 2), Uint8Array.of(2)], addr(1));
  assert.equal(b58encode(flag), X.flag_address);
  const [other] = programAddress([utf8("flag"), b58decode(X.attestation), le(made + 1n, 8), le(1, 2), Uint8Array.of(2)], addr(1));
  assert.notEqual(b58encode(other), X.flag_address, "an attestation made at another slot has other flags");
  // The pool request of the fixtures: ["request", requester, nonce] under the sol-pqtlsn program.
  const F = JSON.parse(readFileSync(new URL("../../sol/apps/test/fixtures.json", import.meta.url), "utf8"));
  assert.equal(requestAddress(F.pool.program, F.pool.requester, F.pool.nonce), F.pool.request);
  assert.notEqual(requestAddress(F.pool.program, F.pool.requester, BigInt(F.pool.nonce) + 1n), F.pool.request);
});
