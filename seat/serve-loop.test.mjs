// The tab seat's Serve (web/chain.js `serveLoop`, `openRequestFor`): given a prover's own
// registration it serves whenever an OPEN request lists the seat, dialing again while the prover is
// not waiting yet or busy with another seat, until a session released; a relay pairing is one
// session at once. Offline: fakes for the chain and the sessions, no browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { serveLoop, openRequestFor, REQUEST, MAX_DIALS } from "./web/chain.js";
import { b58encode } from "./web/explorer/codec.js";

const silent = () => {};

test("a relay pairing is one session, at once, whatever the chain holds", async () => {
  let sessions = 0, looked = 0;
  const r = await serveLoop({ once: true, work: async () => { looked++; return null; }, session: async () => { sessions++; return { ok: false, error: "refused" }; }, wait: async () => {}, say: silent });
  assert.deepEqual(r, { ok: false, error: "refused" });
  assert.equal(sessions, 1);
  assert.equal(looked, 0, "a prover waiting at a relay for this tab now: nothing to look for");
});

test("a registration alone: no dial before a request lists the seat, then dials until a session released", async () => {
  const work = ["fail", null, null, "R1", "R1", "R1", "R1"];
  // The prover's endpoint does not answer yet, then it serves another seat's request (this tab is
  // refused at the hello), then a session that endorsed but released nothing, then the release.
  const outcomes = [new Error("WebTransport: connection refused"), { ok: false, error: "the request does not list this seat" }, { ok: true, signed: true }, { ok: true, signed: true, request: "R1" }];
  const waits = [], said = [];
  let sessions = 0;
  const r = await serveLoop({
    once: false,
    work: async () => { const w = work.shift(); if (w === "fail") throw new Error("HTTP 429"); return w; },
    session: async () => { sessions++; const o = outcomes.shift(); if (o instanceof Error) throw o; return o; },
    wait: async (ms) => waits.push(ms),
    say: (s, kept = true) => said.push([s, kept]),
    every: 16000,
  });
  assert.deepEqual(r, { ok: true, signed: true, request: "R1" });
  assert.equal(sessions, 4, "one dial per try once a request lists the seat, none before");
  assert.deepEqual(waits, [16000, 16000, 16000, 16000, 16000, 16000], "three looks with no work, then three failed tries, each followed by the wait");
  assert.ok(said.some(([s, kept]) => /no open request lists this seat/.test(s) && !kept), "waiting lines are status only");
  assert.ok(said.some(([s]) => /HTTP 429/.test(s)), "a failed read of the chain is said, and looked at again");
  assert.ok(said.some(([s, kept]) => /did not take the link/.test(s) && kept));
  assert.ok(said.some(([s]) => /does not list this seat/.test(s)));
});

test("dials are bounded, and Stop ends the loop between steps", async () => {
  let sessions = 0;
  const r = await serveLoop({ once: false, work: async () => "R", session: async () => { sessions++; throw new Error("no answer"); }, wait: async () => {}, say: silent, dials: 5 });
  assert.equal(sessions, 5);
  assert.match(r.error, /5 dials and no session released/);
  assert.equal(MAX_DIALS, 40);
  let stop = false, n = 0;
  const s = await serveLoop({ once: false, work: async () => null, session: async () => assert.fail("no dial without work"), wait: async () => { if (++n === 3) stop = true; }, say: silent, stopped: () => stop });
  assert.equal(s.error, "stopped");
});

test("openRequestFor: an OPEN request listing the seat in any place, its deadline after the finalized slot, the seat not struck, an engine the tab serves", async () => {
  const seat = new Uint8Array(32).fill(7), program = new Uint8Array(32).fill(9);
  const span = REQUEST.struck + 1 - REQUEST.deadline;
  // The slice from DEADLINE_SLOT to STRUCK: the deadline, the engines byte and the struck bits.
  const slice = (deadline, { engines = 0, struck = 0 } = {}) => {
    const b = new Uint8Array(span);
    new DataView(b.buffer).setBigUint64(0, BigInt(deadline), true);
    b[REQUEST.engines - REQUEST.deadline] = engines;
    b[REQUEST.struck - REQUEST.deadline] = struck;
    return [Buffer.from(b).toString("base64"), "base64"];
  };
  const asked = [];
  let accounts;
  const rpc = async (endpoint, method, params) => {
    asked.push([endpoint, method, params]);
    if (method === "getSlot") { assert.deepEqual(params, [{ commitment: "finalized" }]); return 1000; }
    assert.equal(method, "getProgramAccounts");
    const [p, cfg] = params;
    assert.equal(p, b58encode(program));
    assert.equal(cfg.commitment, "finalized");
    assert.deepEqual(cfg.dataSlice, { offset: REQUEST.deadline, length: span });
    const [magic, state, listed] = cfg.filters.map((f) => f.memcmp);
    assert.deepEqual([magic.offset, magic.bytes], [0, b58encode(new TextEncoder().encode("PQSLREQF"))]);
    assert.deepEqual([state.offset, state.bytes], [REQUEST.state, b58encode(Uint8Array.of(0))]);
    assert.equal(listed.bytes, b58encode(seat));
    const place = (listed.offset - REQUEST.seats) / 32;
    assert.ok(Number.isInteger(place) && place >= 0 && place < REQUEST.maxSeats);
    return accounts[place].map(([pubkey, data]) => ({ pubkey, account: { data } }));
  };
  accounts = { 0: [], 1: [["Expired", slice(999)]], 2: [["Live", slice(1001)]], 3: [] };
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat), "Live", "the one listing it third, not the expired one listing it second");
  assert.equal(asked.filter(([, m]) => m === "getProgramAccounts").length, 3, "stops at the first live one");
  accounts[2] = [];
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat), null);
  // Struck: bit i is the seat listed i-th. Struck in another place, it is still work here.
  accounts = { 0: [], 1: [["StruckHere", slice(2000, { struck: 0b10 })], ["StruckElsewhere", slice(2000, { struck: 0b01 })]], 2: [], 3: [] };
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat), "StruckElsewhere");
  // Authenticated only: not work for a tab that serves the asymmetric engine alone.
  accounts = { 0: [["AuthOnly", slice(2000, { engines: REQUEST.authenticatedOnly })]], 1: [], 2: [], 3: [] };
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, ["asymmetric"]), null);
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, ["asymmetric", "authenticated"]), "AuthOnly");
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat), "AuthOnly", "no engine= given: the tab serves both");
});
