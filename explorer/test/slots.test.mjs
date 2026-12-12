// node --test explorer/test/slots.test.mjs
// Slots in time: the cluster's own slot time from its performance samples, the generated typical
// one otherwise, and no slot time written into page code.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { Rpc, slotMsOfSamples, slotWords } from "../rpc.js";

const root = new URL("../../", import.meta.url);
const src = (p) => readFileSync(new URL(p, root), "utf8");
const L = JSON.parse(src("explorer/layouts.json"));
const sample = (numSlots, samplePeriodSecs) => ({ slot: 1000, numTransactions: 5, numNonVoteTransactions: 1, numSlots, samplePeriodSecs });

test("the slot time is the samples' periods over their slots; a sample with no slots or no period counts nothing", () => {
  // A minute at devnet's measured 240 ms (250 slots) and a minute at 200 ms (300): 120 s over 550 slots.
  assert.equal(slotMsOfSamples([sample(250, 60), sample(300, 60)]), (120 * 1000) / 550);
  assert.equal(slotMsOfSamples([sample(250, 60), sample(0, 60), sample(100, 0), sample(-3, 60), { numSlots: "x", samplePeriodSecs: 60 }]), 240);
  for (const none of [[], null, undefined, {}, [sample(0, 60)], [sample(250, 0)]]) assert.equal(slotMsOfSamples(none), null, JSON.stringify(none));
});

test("a slot in words is counted at the slot time given, and less the time since the slot was read", () => {
  const at = 1_000_000;
  assert.equal(slotWords(1250, { now: 1000, slotMs: 240 }), "slot 1250 (≈ in 60 s)");
  assert.equal(slotWords(1000 + 10_000, { now: 1000, slotMs: 240 }), "slot 11000 (≈ in 40 min)");
  assert.equal(slotWords(1000 + 10_000, { now: 1000, slotMs: 400 }), "slot 11000 (≈ in 66 min)");
  assert.equal(slotWords(70_000, { now: 100_000, slotMs: 240 }), "slot 70000 (≈ 2.0 h ago)");
  // Read 20 s ago: a slot 250 slots ahead at 240 ms is 40 s away now.
  assert.equal(slotWords(1250, { now: 1000, at, slotMs: 240, clock: at + 20_000 }), "slot 1250 (≈ in 40 s)");
  assert.equal(slotWords(1250, { now: null, slotMs: 240 }), "slot 1250");
  assert.equal(slotWords(1250, { now: 1000, slotMs: null }), "slot 1250");
  assert.equal(slotWords(0, { now: 1000, slotMs: 240 }), "—");
});

/** An Rpc whose endpoint answers `answers[method]` (a function of params, or a value); a method it
 *  has no answer for gets an HTTP 500. Calls are counted by method. */
function fakeRpc(answers) {
  const calls = {};
  const fetchImpl = async (_url, { body }) => {
    const { id, method, params } = JSON.parse(body);
    calls[method] = (calls[method] || 0) + 1;
    if (!(method in answers)) return { ok: false, status: 500, headers: { get: () => null }, json: async () => ({}) };
    const a = answers[method];
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ jsonrpc: "2.0", id, result: typeof a === "function" ? a(params) : a }) };
  };
  return { rpc: new Rpc("http://fake", { gapMs: 0, fetchImpl, storage: null }), calls };
}

test("the Rpc estimates no slot before it has a slot time, takes the generated one, then the cluster's own", async () => {
  const { rpc, calls } = fakeRpc({ getSlot: 5000, getRecentPerformanceSamples: (p) => { assert.deepEqual(p, [10]); return [sample(250, 60), sample(250, 60)]; } });
  assert.equal(await rpc.slot(), 5000);
  assert.equal(rpc.slotNow(), null, "no slot time yet: no estimate");
  assert.throws(() => rpc.useTiming({}), /TYPICAL_SLOT_MS/);
  rpc.useTiming(L.timing);
  assert.equal(rpc.slotMs, L.timing.TYPICAL_SLOT_MS);
  assert.equal(rpc.slotMeasured, false);
  assert.equal(await rpc.slotTime(), 240);
  assert.equal(rpc.slotMeasured, true);
  rpc.useTiming(L.timing);
  assert.equal(rpc.slotMs, 240, "the generated slot time does not replace a measured one");
  // The slot advances at the measured slot time: 2.4 s later, ten slots on.
  rpc.known = { slot: 5000, at: Date.now() - 2400 };
  assert.equal(rpc.slotNow(), 5010);
  // The samples are read once and kept.
  await rpc.slotTime();
  assert.equal(calls.getRecentPerformanceSamples, 1);
});

test("an endpoint that refuses the samples or keeps none leaves the generated slot time", async () => {
  for (const answers of [{}, { getRecentPerformanceSamples: [] }, { getRecentPerformanceSamples: [sample(0, 60)] }]) {
    const { rpc } = fakeRpc(answers);
    rpc.useTiming(L.timing);
    assert.equal(await rpc.slotTime(), L.timing.TYPICAL_SLOT_MS, JSON.stringify(answers));
    assert.equal(rpc.slotMeasured, false);
  }
});

test("the generated typical slot time is the wire crate's, inside the bounds the program counts at", () => {
  const rs = src("sol/wire/src/timing.rs");
  const c = (n) => Number(new RegExp(`pub const ${n}: u64 = (\\d+);`).exec(rs)[1]);
  assert.equal(L.timing.TYPICAL_SLOT_MS, c("TYPICAL_SLOT_MS"));
  assert.ok(L.timing.FASTEST_SLOT_MS < L.timing.TYPICAL_SLOT_MS && L.timing.TYPICAL_SLOT_MS < L.timing.SLOWEST_SLOT_MS);
});

test("no page writes a slot time: every slot-to-time conversion goes through rpc.js's slot time", () => {
  const files = [];
  const walk = (dir) => {
    for (const e of readdirSync(new URL(dir, root), { withFileTypes: true })) {
      if (e.isDirectory()) { if (!["test", "node_modules", "wasm", "pkg"].includes(e.name)) walk(`${dir}${e.name}/`); }
      else if (/\.m?js$/.test(e.name)) files.push(`${dir}${e.name}`);
    }
  };
  for (const d of ["explorer/", "sol/apps/", "seat/web/"]) walk(d);
  assert.ok(files.includes("explorer/rpc.js") && files.includes("sol/apps/lib/ui.js"));
  const bad = [];
  for (const f of files) {
    src(f).split("\n").forEach((line, i) => {
      const code = line.replace(/\/\/.*$/, "").replace(/\/\*.*?\*\//g, "");
      if (/^\s*\*/.test(line)) return; // a doc comment's line
      // A slot count turned into time by a constant (`(s - now) * 0.4`, `/ 400`), or a constant slot time.
      const literal = /slot|\bnow\b|\bdt\b/i.test(code) && /[*/]\s*(?:0?\.\d+|[1-9]\d{2})(?![\d.n_])/.test(code);
      const constant = /\b[A-Z_]*SLOT_(?:MS|S|SECS?)\s*=\s*[\d.]/.test(code) || /\bslot(?:Ms|Secs?|Time)\s*[:=]\s*[\d.]/.test(code);
      if (literal || constant) bad.push(`${f}:${i + 1}: ${line.trim()}`);
    });
  }
  assert.deepEqual(bad, []);
});
