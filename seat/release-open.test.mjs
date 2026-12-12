// The tab seat's release transaction carries the first Open (web/release.js): its offsets and tags
// are the wire crate's as explorer/layouts.json prints them, its budgets the values the wire
// crate's own test pins (`ix::tests::the_open_budget_beside_a_release`), and the three
// instructions fit one legacy transaction. Node, no dependencies (web/explorer is the tree's explorer/,
// as sol/explorer/ is on the site):
// `node --test seat/release-open.test.mjs`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const L = JSON.parse(readFileSync(new URL("../explorer/layouts.json", import.meta.url)));
const R = await import(new URL("./web/release.js", import.meta.url));
const sol = await import(new URL("./web/solana.js", import.meta.url));
const { b58encode } = await import(new URL("../explorer/codec.js", import.meta.url));

test("offsets, tags and lengths are the wire crate's", () => {
  const at = (n) => L.request_head.fields.find((f) => f.name === n).at;
  assert.equal(R.REQUEST.BUFFER, at("BUFFER"));
  assert.equal(R.REQUEST.N_QUERIES, at("N_QUERIES"));
  assert.equal(R.REQUEST.SUITE, at("SUITE"));
  assert.equal(R.REQUEST.MAX_QUERIES, L.request_consts.MAX_QUERIES);
  assert.equal(R.REQUEST.BUFFER_RECORDS, L.request_consts.BUFFER_RECORDS);
  assert.equal(R.RECORD_COST, L.request_consts.RECORD_COST);
  assert.equal(R.RELEASE, L.tags.RELEASE);
  assert.equal(R.OPEN, L.tags.OPEN);
  assert.equal(R.RELEASE_LEN, L.limits["ix::RELEASE_LEN"]);
});

test("the open budget beside a release is the wire crate's", () => {
  const { AES_128_GCM: AES, CHACHA20_POLY1305: CHACHA } = R.SUITE;
  assert.equal(R.openAfterRelease(1, CHACHA), 14144);
  assert.equal(R.openAfterRelease(8, CHACHA), 6016);
  assert.equal(R.openAfterRelease(1, AES), 11136);
  assert.equal(R.openAfterRelease(8, AES), 5376);
  for (const s of [CHACHA, AES]) {
    assert.equal(R.openAfterRelease(0, s), R.openAfterRelease(1, s));
    assert.equal(R.openAfterRelease(99, s), R.openAfterRelease(8, s));
  }
});

/** A simulator of `Open`s costing `rate` units a byte and `fixed` a transaction (opening.rs's
 *  test `sim`), recording the budgets asked. */
const simOf = (rate, fixed, asked) => async (b) => {
  asked.push(b);
  const u = fixed + rate * b;
  return u > 1400000 ? { outOfUnits: true } : { units: u };
};

test("pick is opening::pick: the same budgets on the Rust unit tests' simulators", async () => {
  assert.deepEqual([R.TARGET_CU, R.MAX_SIMULATIONS, R.FLOOR], [1330000, 3, 64]);
  // an_optimistic_constant_shrinks_then_grows_and_is_remembered
  let asked = [];
  const p = await R.pick(14336, 0xffffffff, null, simOf(99, 20000, asked));
  assert.deepEqual(asked, [14336, 7168, 13056]);
  assert.equal(p.budget, 13056);
  assert.ok(p.units <= R.TARGET_CU);
  const again = [];
  const q = await R.pick(14336, 0xffffffff, p.memory, simOf(99, 20000, again));
  assert.equal(again.length, 1, "remembered: one simulation");
  assert.ok(q.units <= R.TARGET_CU && q.budget >= 12000);
  // a_cheap_response_grows_past_the_constant_and_stops_at_its_end
  asked = [];
  const c = await R.pick(14336, 0xffffffff, null, simOf(20, 20000, asked));
  assert.ok(c.budget > 3 * 14336 && c.units <= R.TARGET_CU, JSON.stringify([c, asked]));
  asked = [];
  const e = await R.pick(14336, 30001, null, simOf(20, 20000, asked));
  assert.deepEqual([e.budget, asked.length], [30001, 2]);
  // nothing_fitting_sends_the_floor_and_a_refusal_is_the_reason
  asked = [];
  const f = await R.pick(14336, 0xffffffff, null, simOf(1000000, 0, asked));
  assert.deepEqual([f.budget, f.units, asked.length], [R.FLOOR, null, R.MAX_SIMULATIONS]);
  await assert.rejects(R.pick(14336, 0xffffffff, null, async () => ({ refused: "WRONG_STATE" })), /WRONG_STATE/);
  // The rest of a fresh response: each record's ciphertext and RECORD_COST (finish::work_left).
  const rec = (n) => Uint8Array.from([0x17, 3, 3, n >> 8, n & 255, ...new Uint8Array(n)]);
  assert.equal(R.restOfResponse(Uint8Array.from([...rec(100), ...rec(16400)])), 2 * 256 + 84 + 16384);
  assert.equal(R.restOfResponse(rec(100).subarray(0, 50)), null);
});

test("release and open fit one legacy transaction; no buffer gets none", () => {
  const key = (b) => new Uint8Array(32).fill(b);
  const [payer, request, seat, program] = [key(1), key(2), key(3), key(9)];
  const release = {
    program,
    keys: [{ key: payer, signer: true, writable: true }, { key: request, signer: false, writable: true }, { key: seat, signer: false, writable: false }],
    data: Uint8Array.from([R.RELEASE, ...new Uint8Array(R.RELEASE_LEN - 1)]),
  };
  const account = new Uint8Array(L.request_head.len);
  account[R.REQUEST.N_QUERIES] = 1;
  assert.equal(R.releaseAndOpen(release, payer, request, account), null, "no buffer");
  account.set(key(4), R.REQUEST.BUFFER);
  const ixs = R.releaseAndOpen(release, payer, request, account);
  assert.equal(ixs.length, 3);
  assert.deepEqual([...ixs[2].data], [R.OPEN, ...[14144 & 255, 14144 >> 8, 0, 0]]);
  // With the compute-unit limit `sendAll` gives it, whatever its value: the size the Rust test pins.
  const { message, signers } = sol.legacyMessage(payer, sol.withUnitLimit(ixs, sol.CU_MAX), new Uint8Array(32));
  assert.equal(signers.length, 1);
  assert.equal(sol.transaction(message, [new Uint8Array(64)]).length, 396);
});

test("every release transaction offers the seats' release priority fee, which a wallet's summary counts on the units asked", () => {
  const key = (b) => new Uint8Array(32).fill(b);
  const release = { program: key(9), keys: [{ key: key(1), signer: true, writable: true }], data: Uint8Array.from([R.RELEASE, ...new Uint8Array(R.RELEASE_LEN - 1)]) };
  const account = new Uint8Array(L.request_head.len);
  account.set(key(4), R.REQUEST.BUFFER);
  const withOpen = R.releaseAndOpen(release, key(1), key(2), account), alone = R.releaseAlone(release);
  for (const ixs of [withOpen, alone]) {
    const cb = ixs.filter((x) => b58encode(x.program) === sol.COMPUTE_BUDGET);
    assert.deepEqual(cb.map((x) => x.data[0]), [3], "SetComputeUnitPrice; the limit is sendAll's, from a simulation");
    assert.equal(new DataView(cb[0].data.buffer, cb[0].data.byteOffset + 1, 8).getBigUint64(0, true), BigInt(R.RELEASE_PRIORITY_FEE));
    const sized = sol.withUnitLimit(ixs, 68357);
    assert.equal(sol.priorityFee(sized), BigInt(Math.ceil((R.RELEASE_PRIORITY_FEE * 68357) / 1e6)));
  }
  assert.equal(alone.at(-1), release);
  assert.equal(R.RELEASE_ROOM, 12000, "ix::RELEASE_ROOM: more than the release's measured 8.6k CU");
  assert.equal(sol.priorityFee([release]), 0n, "no price, no priority fee");
});

/** `fetch` for a cluster whose simulations use `units` (or refuse with `err`), whose sends land at
 *  once; the transactions sent go to `sent`. */
function cluster(units, sent, err = null) {
  globalThis.fetch = async (_url, { body }) => {
    const { id, method, params } = JSON.parse(body);
    let result;
    if (method === "simulateTransaction") result = { context: { slot: 1 }, value: { err, logs: err ? ["Program log: the request is not committed"] : [], unitsConsumed: units } };
    else if (method === "getMinimumBalanceForRentExemption") result = 890880;
    else if (method === "getLatestBlockhash") result = { context: { slot: 1 }, value: { blockhash: "11111111111111111111111111111111", lastValidBlockHeight: 1000 } };
    else if (method === "sendTransaction") { sent.push(Uint8Array.from(atob(params[0]), (c) => c.charCodeAt(0))); result = "sig"; }
    else if (method === "getSignatureStatuses") result = { value: [{ slot: 2, err: null, confirmationStatus: "confirmed" }] };
    else throw new Error(`unexpected ${method}`);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), { headers: { "content-type": "application/json" } });
  };
}
/** The compute-unit limit a sent legacy transaction asks, or null for none. */
function limitOf(tx) {
  const { message, keys } = sol.parseTx(tx);
  const n = 3 + 1 + 32 * keys.length + 32;
  let i = n + 1, found = null;
  for (let k = 0; k < message[n]; k++) {
    const program = keys[message[i]], nAcc = message[i + 1], len = message[i + 2 + nAcc];
    const data = message.subarray(i + 3 + nAcc, i + 3 + nAcc + len);
    if (program === sol.COMPUTE_BUDGET && data[0] === 2) found = new DataView(data.buffer, data.byteOffset + 1, 4).getUint32(0, true);
    i += 3 + nAcc + len;
  }
  return found;
}

test("sendAll asks a priced transaction's simulated units and a margin, leaves an unpriced one's limit alone, and sends nothing a simulation refuses", async () => {
  const k = await sol.localKey();
  const signer = sol.keySigner(k);
  const program = new Uint8Array(32).fill(9);
  const release = { program, keys: [{ key: k.publicKey, signer: true, writable: true }], data: Uint8Array.from([R.RELEASE, ...new Uint8Array(R.RELEASE_LEN - 1)]) };
  const scope = { known: { [b58encode(program)]: "the program", [sol.COMPUTE_BUDGET]: "the compute budget program" } };
  const sent = [];
  cluster(61234, sent);
  await sol.sendAll("http://cluster.invalid/", signer, [R.releaseAlone(release), [release]], { scope, spend: { words: "test" }, pollMs: 1 });
  assert.equal(limitOf(sent[0]), sol.cuLimit(61234));
  assert.equal(sol.cuLimit(61234), 61234 + 6123 + 1000, "a tenth more and 1,000, as soltx::cu_limit");
  assert.equal(limitOf(sent[1]), null, "no priority fee: the runtime's default limit, which costs nothing");
  assert.equal(sol.cuLimit(1_300_000), sol.CU_MAX);
  const none = [];
  cluster(0, none, { InstructionError: [1, { Custom: 4 }] });
  await assert.rejects(sol.sendAll("http://cluster.invalid/", signer, [R.releaseAlone(release)], { scope, spend: { words: "test" }, pollMs: 1 }),
    (e) => e instanceof sol.SendError && e.outcome === "failed" && /simulation/.test(e.message) && /not committed/.test(e.message));
  assert.equal(none.length, 0, "nothing sent");
});
