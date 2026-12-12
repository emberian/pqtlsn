// node --test seat/rpc-proxy.test.mjs
//
// The caching read proxy (rpc-proxy.mjs) against a fake upstream, no network: it serves the pages'
// reads and nothing else, lists only the site's programs, sends only transactions to them (and only
// when told to), caches by slot and coalesces, holds each client address and itself to their rates
// and the day's egress, and never lets the provider's URL out.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Proxy, allowed, sendable, invokedPrograms, clientOf } from "./rpc-proxy.mjs";
import { b58decode } from "../explorer/codec.js";

const PROG = "4K4rD8YTtMUHm4SSk9YgRTGjw1TsYoNsAtrbHFATKjbo", OTHER = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const UPSTREAM = "https://mainnet.example-provider.com/?api-key=SECRET-KEY-123";
const ADDR = "9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn";
const SIG = "5".repeat(88);

/** A proxy over a fake upstream answering `result(method, params)`; `t.ms` is its clock. */
function rig(opts = {}, result = (m) => (m === "getAccountInfo" ? { context: { slot: 1000 }, value: null } : m === "getTransaction" ? { slot: 5 } : 7)) {
  const t = { ms: 1_000_000 }, asked = [];
  const fetchImpl = async (url, init) => {
    assert.equal(url, UPSTREAM);
    const { method, params } = JSON.parse(init.body);
    asked.push(method);
    const body = Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, result: result(method, params) }));
    return { status: 200, arrayBuffer: async () => body };
  };
  const p = new Proxy({ upstream: UPSTREAM, programs: [PROG], origins: ["https://emberian.github.io"], fetchImpl, now: () => t.ms, ...opts });
  return { p, t, asked };
}
const call = (p, method, params, client = "198.51.100.7", id = 9) => p.handle({ jsonrpc: "2.0", id, method, params }, client);

/** A legacy transaction (one zero signature) whose instructions invoke `programs` in order. */
function tx(programs) {
  const keys = [new Uint8Array(32).fill(1), ...programs.map((p) => b58decode(p))];
  const ixs = programs.map((_, i) => [i + 1, 1, 0, 1, 0]); // program index, one account (0), one data byte
  const bytes = [1, ...new Uint8Array(64), 1, 0, programs.length, keys.length, ...keys.flatMap((k) => [...k]), ...new Uint8Array(32), ixs.length, ...ixs.flat()];
  return Buffer.from(Uint8Array.from(bytes)).toString("base64");
}

test("the pages' reads pass, with the client's id; any other method, a listing of another program, or arguments past a page's bounds are refused", async () => {
  const { p, asked } = rig();
  const r = await call(p, "getAccountInfo", [ADDR, { encoding: "base64" }], undefined, 42);
  assert.equal(r.status, 200);
  assert.equal(r.json.id, 42);
  assert.deepEqual(r.json.result, { context: { slot: 1000 }, value: null });
  for (const [m, params] of [["requestAirdrop", [ADDR, 1]], ["getTokenLargestAccounts", [ADDR]], ["getProgramAccounts", [OTHER, { encoding: "base64" }]],
    ["getMultipleAccounts", [Array(101).fill(ADDR)]], ["getSignaturesForAddress", [ADDR, { limit: 5000 }]], ["getAccountInfo", ["not an address"]], ["sendTransaction", [tx([PROG]), { encoding: "base64" }]]]) {
    const x = await call(p, m, params);
    assert.equal(x.status, 403, m);
    assert.equal(x.json.error.code, -32601, m);
  }
  assert.equal((await call(p, "getProgramAccounts", [PROG, { encoding: "base64", filters: [{ memcmp: { offset: 0, bytes: "abc" } }] }])).status, 200, "the site's own program is listed");
  assert.deepEqual(asked, ["getAccountInfo", "getProgramAccounts"], "nothing refused reached the provider");
});

test("an answer is kept until the chain is past the slot it was read at; a transaction found is kept, one not found is not; identical calls in flight go upstream once", async () => {
  const { p, t, asked } = rig({}, (m, params) => (m === "getTransaction" ? (params[0] === SIG ? { slot: 5 } : null) : m === "getSlot" ? 1000 : { context: { slot: 1000 }, value: null }));
  await call(p, "getSlot", []);
  await call(p, "getAccountInfo", [ADDR]);
  await call(p, "getAccountInfo", [ADDR], "203.0.113.9");
  assert.equal(asked.filter((m) => m === "getAccountInfo").length, 1, "a second visitor's same read is served from the cache");
  t.ms += 6 * 400; // six slots on: past getAccountInfo's five
  await call(p, "getAccountInfo", [ADDR]);
  assert.equal(asked.filter((m) => m === "getAccountInfo").length, 2);
  await call(p, "getTransaction", [SIG]); t.ms += 3_600_000; await call(p, "getTransaction", [SIG]);
  assert.equal(asked.filter((m) => m === "getTransaction").length, 1, "found: kept");
  const NONE = "6".repeat(88);
  await call(p, "getTransaction", [NONE]); await call(p, "getTransaction", [NONE]);
  assert.equal(asked.filter((m) => m === "getTransaction").length, 3, "not found yet: asked again");
  const before = asked.length;
  await Promise.all([call(p, "getBalance", [ADDR]), call(p, "getBalance", [ADDR], "203.0.113.9")]);
  assert.equal(asked.length - before, 1, "coalesced");
});

test("each client address has its bucket (a listing costs more), the proxy its upstream rate, the day its egress", async () => {
  const { p, t } = rig({ clientBurst: 10, clientRate: 1, upstreamRate: 1000 });
  for (let i = 0; i < 2; i++) assert.equal((await call(p, "getProgramAccounts", [PROG, {}])).status, 200);
  const r = await call(p, "getProgramAccounts", [PROG, { encoding: "base64" }]);
  assert.equal(r.status, 429, "two listings at five tokens empty a bucket of ten");
  assert.ok(Number(r.headers["retry-after"]) >= 1);
  assert.equal((await call(p, "getSlot", [], "203.0.113.9")).status, 200, "another address is not held");
  t.ms += 5000;
  assert.equal((await call(p, "getProgramAccounts", [PROG, { encoding: "base64" }])).status, 200, "refilled at its rate");
  const up = rig({ upstreamRate: 2 });
  assert.equal((await call(up.p, "getBalance", [ADDR], "198.51.100.1")).status, 200);
  assert.equal((await call(up.p, "getEpochInfo", [], "198.51.100.2")).status, 200);
  assert.equal((await call(up.p, "getBalance", [ADDR], "198.51.100.3")).status, 200, "the same read again is a cache hit, not an upstream call");
  assert.equal((await call(up.p, "getVersion", [], "198.51.100.4")).status, 429, "a third upstream call in the second is refused");
  up.t.ms += 1001;
  assert.equal((await call(up.p, "getVersion", [], "198.51.100.4")).status, 200);
  const eg = rig({ egressPerDay: 100 });
  assert.equal((await call(eg.p, "getAccountInfo", [ADDR])).status, 200);
  assert.equal((await call(eg.p, "getAccountInfo", [ADDR])).status, 200);
  assert.equal((await call(eg.p, "getAccountInfo", [ADDR])).status, 503, "the day's egress spent");
  eg.t.ms += 86_400_000;
  assert.equal((await call(eg.p, "getAccountInfo", [ADDR])).status, 200, "a new day");
});

test("sends: none unless told; told, only a transaction invoking the site's program, with nothing but the system, token and compute-budget programs beside it", async () => {
  const CB = "ComputeBudget111111111111111111111111111111", SYS = "11111111111111111111111111111111";
  assert.deepEqual(invokedPrograms(tx([CB, PROG])), [CB, PROG]);
  assert.equal(invokedPrograms("AAAA"), null);
  const programs = new Set([PROG]);
  assert.ok(sendable([tx([CB, PROG]), { encoding: "base64" }], programs));
  assert.ok(!sendable([tx([SYS]), { encoding: "base64" }], programs), "a plain transfer: not the site's");
  assert.ok(!sendable([tx([PROG, OTHER]), { encoding: "base64" }], programs), "the site's program beside another");
  assert.ok(!sendable([tx([PROG])], programs), "base58: not what the pages send");
  // A transaction as the pages build it (web/solana.js): a compute-budget limit, then the site's program.
  const { legacyMessage, transaction, unitLimitIx, meta } = await import("./web/solana.js");
  const payer = new Uint8Array(32).fill(4);
  const { message } = legacyMessage(payer, [unitLimitIx(200000), { program: b58decode(PROG), keys: [meta(payer, true, true), meta(ADDR, false, true)], data: Uint8Array.of(3, 1, 2) }], new Uint8Array(32).fill(5));
  const real = transaction(message, [new Uint8Array(64)]);
  assert.deepEqual(invokedPrograms(Buffer.from(real).toString("base64")), [CB, PROG]);
  const { p, asked } = rig({ sends: true });
  assert.equal((await call(p, "sendTransaction", [tx([CB, PROG]), { encoding: "base64" }])).status, 200);
  assert.equal((await call(p, "sendTransaction", [tx([SYS]), { encoding: "base64" }])).status, 403);
  assert.deepEqual(asked, ["sendTransaction"]);
});

test("over HTTP: CORS for the site's origin only, one request at a time, and the provider's URL never in an answer or a log line", async () => {
  const lines = [];
  const { p } = rig({ log: (x) => lines.push(JSON.stringify(x)) });
  const srv = p.server();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${srv.address().port}/`;
  const post = (body, origin) => fetch(url, { method: "POST", headers: { "content-type": "application/json", ...(origin ? { origin } : {}) }, body: JSON.stringify(body) });
  try {
    const ok = await post({ jsonrpc: "2.0", id: 1, method: "getAccountInfo", params: [ADDR] }, "https://emberian.github.io");
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("access-control-allow-origin"), "https://emberian.github.io");
    const pre = await fetch(url, { method: "OPTIONS", headers: { origin: "https://emberian.github.io", "access-control-request-method": "POST" } });
    assert.equal(pre.status, 204);
    const evil = await post({ jsonrpc: "2.0", id: 1, method: "getAccountInfo", params: [ADDR] }, "https://elsewhere.example");
    assert.equal(evil.status, 403);
    assert.equal(evil.headers.get("access-control-allow-origin"), null);
    assert.equal((await post([{ jsonrpc: "2.0", id: 1, method: "getSlot" }])).status, 400, "no batches");
    const bodies = [await ok.text(), await evil.text(), await (await post({ jsonrpc: "2.0", id: 2, method: "nope", params: [] })).text()];
    for (const b of [...bodies, ...lines]) assert.ok(!b.includes("SECRET-KEY-123") && !b.includes("example-provider"), b);
  } finally { srv.close(); }
});

test("a client is an IPv4 address or an IPv6 /64; X-Forwarded-For counts only behind the host's own web server", () => {
  const req = (ip, xff) => ({ socket: { remoteAddress: ip }, headers: xff ? { "x-forwarded-for": xff } : {} });
  assert.equal(clientOf(req("2001:db8:1:2:aaaa::1"), false), "2001:db8:1:2::/64");
  assert.equal(clientOf(req("::ffff:198.51.100.7"), false), "198.51.100.7");
  assert.equal(clientOf(req("127.0.0.1", "10.0.0.1, 198.51.100.7"), true), "198.51.100.7", "the last entry, the one the host's server wrote");
  assert.equal(clientOf(req("203.0.113.5", "198.51.100.7"), true), "203.0.113.5", "a forwarded header from anywhere but loopback is ignored");
  assert.equal(clientOf(req("127.0.0.1", "198.51.100.7"), false), "127.0.0.1");
  assert.ok(allowed("getRecentPerformanceSamples", [10], new Set()) && !allowed("getRecentPerformanceSamples", [1000], new Set()));
});
