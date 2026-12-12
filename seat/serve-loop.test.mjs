// The tab seat's Serve (web/chain.js `serveLoop`, `openRequestFor`): given a prover's own
// registration it serves whenever an OPEN request lists the seat, dialing again while the prover is
// not waiting yet or busy with another seat, until a session released; a relay pairing is one
// session at once. Offline: fakes for the chain and the sessions, no browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { serveLoop, openRequestFor, newWatch, REQUEST, MAX_DIALS } from "./web/chain.js";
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

test("openRequestFor: an OPEN request listing the seat in any place, its deadline after the finalized slot, the seat not struck, an engine the tab serves; found from the seat's history, never by a listing", async () => {
  const seat = new Uint8Array(32).fill(7), program = new Uint8Array(32).fill(9);
  const P = b58encode(program), SEAT = b58encode(seat);
  const other = b58encode(new Uint8Array(32).fill(8));
  // A request account's head, as far as the tab reads it (to STRUCK): the magic, the state, the
  // deadline, the listed seats, the engines byte and the struck bits.
  const head = ({ place, deadline, state = REQUEST.open, engines = 0, struck = 0, magic = REQUEST.magic }) => {
    const b = new Uint8Array(REQUEST.struck + 1);
    b.set(new TextEncoder().encode(magic), 0);
    b[REQUEST.state] = state;
    new DataView(b.buffer).setBigUint64(REQUEST.deadline, BigInt(deadline), true);
    for (let i = 0; i < REQUEST.maxSeats; i++) b.set(i === place ? seat : new Uint8Array(32).fill(20 + i), REQUEST.seats + 32 * i);
    b[REQUEST.engines] = engines;
    b[REQUEST.struck] = struck;
    return b;
  };
  // The chain: the seat's transactions (newest first, as getSignaturesForAddress returns them), the
  // keys each names, and the accounts.
  let sigs = [], txs = {}, accounts = {};
  const asked = [];
  const rpc = async (endpoint, method, params) => {
    asked.push(method);
    assert.equal(endpoint, "http://rpc");
    if (method === "getSignaturesForAddress") {
      const [addr, cfg] = params;
      assert.equal(addr, SEAT);
      assert.equal(cfg.commitment, "finalized");
      const until = cfg.until ? sigs.findIndex((x) => x.signature === cfg.until) : sigs.length;
      return sigs.slice(0, until === -1 ? sigs.length : until);
    }
    if (method === "getTransaction") {
      assert.equal(params[1].commitment, "finalized");
      const keys = txs[params[0]];
      return keys ? { transaction: { message: { accountKeys: keys } }, meta: {} } : null;
    }
    if (method === "getMultipleAccounts") {
      const [addrs, cfg] = params;
      assert.deepEqual([cfg.commitment, cfg.dataSlice], ["finalized", { offset: 0, length: REQUEST.struck + 1 }]);
      return { context: { slot: 1000 }, value: addrs.map((a) => (accounts[a] ? { owner: accounts[a].owner ?? P, data: [Buffer.from(accounts[a].data).toString("base64"), "base64"] } : null)) };
    }
    assert.fail(`the tab asked ${method}: it finds its work from its seat's history, never by listing`);
  };
  const tx = (sig, ...keys) => { sigs.unshift({ signature: sig, err: null }); txs[sig] = ["Payer", ...keys]; };

  // The seat's creation, then two CreateRequests listing it: one expired (listing it second), one live (third).
  tx("s0", SEAT, P);
  tx("s1", "Expired", SEAT, P, "TokenAcct");
  tx("s2", "Live", SEAT, P, "TokenAcct");
  accounts = { Expired: { data: head({ place: 1, deadline: 999 }) }, Live: { data: head({ place: 2, deadline: 1001 }) }, TokenAcct: { owner: other, data: new Uint8Array(1080) } };
  const w = newWatch();
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), "Live", "the one listing it third, not the expired one listing it second");
  assert.deepEqual(asked.splice(0), ["getSignaturesForAddress", "getTransaction", "getTransaction", "getTransaction", "getMultipleAccounts"]);
  assert.deepEqual([...w.candidates].sort(), ["Expired", "Live"], "accounts that are not requests listing the seat are dropped (the payer, a token account)");

  // A look with nothing new: one getSignaturesForAddress, one getMultipleAccounts of what it holds.
  accounts.Live.data = head({ place: 2, deadline: 1001, state: 1 });
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), null, "committed: no longer OPEN");
  assert.deepEqual(asked.splice(0), ["getSignaturesForAddress", "getMultipleAccounts"]);
  // A Reopen names the request, not the seat: the request is OPEN again, and still a candidate.
  accounts.Live.data = head({ place: 2, deadline: 1001 });
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), "Live", "reopened: found again without a transaction naming the seat");
  asked.splice(0);
  delete accounts.Live;
  delete accounts.Expired;
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), null);
  assert.equal(w.candidates.size, 0, "closed requests are dropped");

  // Struck: bit i is the seat listed i-th. Struck in another place, it is still work here.
  tx("s3", "StruckHere", "StruckElsewhere", SEAT, P);
  accounts = { StruckHere: { data: head({ place: 1, deadline: 2000, struck: 0b10 }) }, StruckElsewhere: { data: head({ place: 1, deadline: 2000, struck: 0b01 }) } };
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), "StruckElsewhere");
  // Not the program's, another layout, or not listing the seat: never work.
  tx("s4", "Foreign", "OtherMagic", "NotListed", SEAT, P);
  accounts = { Foreign: { owner: other, data: head({ place: 0, deadline: 2000 }) }, OtherMagic: { data: head({ place: 0, deadline: 2000, magic: "PQSLREQE" }) }, NotListed: { data: head({ place: 9, deadline: 2000 }) } };
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), null);
  assert.equal(w.candidates.size, 0);
  // A transaction that does not invoke the program names no candidate (a transfer to the seat's address).
  tx("s5", "Stranger", SEAT);
  accounts = { Stranger: { data: head({ place: 0, deadline: 2000 }) } };
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), null);
  // Authenticated only: not work for a tab that serves the asymmetric engine alone.
  tx("s6", "AuthOnly", SEAT, P);
  accounts = { AuthOnly: { data: head({ place: 0, deadline: 2000, engines: REQUEST.authenticatedOnly }) } };
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, ["asymmetric"], w), null);
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, ["asymmetric", "authenticated"], w), "AuthOnly");
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), "AuthOnly", "no engine= given: the tab serves both");
  // A transaction the endpoint does not return yet is read again at the next look.
  tx("s7", "Late", SEAT, P);
  const late = txs.s7;
  delete txs.s7;
  accounts = { Late: { data: head({ place: 3, deadline: 2000 }) } };
  w.candidates.clear();
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), null);
  txs.s7 = late;
  assert.equal(await openRequestFor(rpc, "http://rpc", program, seat, [], w), "Late");
});
