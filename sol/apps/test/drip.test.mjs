// sol/apps/drip.mjs against a cluster played here (`fetch` answers its JSON-RPC; no network): a
// signer is paid once, and only once the payment is confirmed; a payment that took no effect is owed
// again; one whose outcome is unknown is never sent again until the chain settles it, at a restart too.
//
//   node --test sol/apps/test/drip.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { freshKeypair } from "../../../seat/node-key.mjs";
import { drip } from "../drip.mjs";
import { b58encode, b64decode } from "../../../explorer/codec.js";
import { ata, parseTx, signatureOf } from "../../../seat/web/solana.js";

const dir = mkdtempSync(join(tmpdir(), "pqtlsn-drip-"));
process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const MINT = b58encode(Uint8Array.from({ length: 32 }, (_, i) => i + 7));
const VISITOR = freshKeypair().address;
const MIN = 1_000_000;
const LAST_VALID = 100;

/** A cluster where VISITOR sent the drip MIN lamports in transaction "deposit". `c.height` is the
 *  confirmed block height, `c.status(sig)` a sent transaction's status, `c.down` the methods that
 *  fail; `c.sent` the signatures sent and `c.raw` their decoded transaction bytes. */
function cluster(drip) {
  const c = { height: 50, status: () => null, down: new Set(), sent: [], raw: [] };
  globalThis.fetch = async (_url, { body }) => {
    const { id, method, params } = JSON.parse(body);
    if (c.down.has(method)) return new Response("", { status: 500 });
    const answer = {
      getSignaturesForAddress: () => [{ signature: "deposit", slot: 1, err: null }],
      getTransaction: () => ({ meta: { err: null, innerInstructions: [] }, transaction: { message: { instructions: [
        { program: "system", parsed: { type: "transfer", info: { source: VISITOR, destination: drip, lamports: MIN } } }] } } }),
      getLatestBlockhash: () => ({ context: { slot: 1 }, value: { blockhash: b58encode(new Uint8Array(32).fill(9)), lastValidBlockHeight: LAST_VALID } }),
      sendTransaction: () => { const tx = b64decode(params[0]); const s = signatureOf(tx); c.raw.push(tx); c.sent.push(s); return s; },
      getSignatureStatuses: () => ({ context: { slot: 1 }, value: params[0].map((s) => c.status(s)) }),
      getBlockHeight: () => c.height,
      getMinimumBalanceForRentExemption: () => 2_074_080,
    }[method];
    if (!answer) throw new Error(`unexpected ${method}`);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id, result: answer() }), { headers: { "content-type": "application/json" } });
  };
  return c;
}
const confirmed = { slot: 2, confirmations: 1, err: null, confirmationStatus: "confirmed" };

function setup(lines = [], opts = {}) {
  const key = freshKeypair();
  const journal = join(dir, `journal-${n++}`);
  writeFileSync(journal, lines.map((l) => JSON.stringify(l) + "\n").join(""));
  const c = cluster(key.address);
  const make = () => drip({ url: "http://cluster.invalid/", key, mint: MINT, amount: 5n, min: MIN, journal, pollMs: 1, ...opts });
  const states = () => readFileSync(journal, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).state);
  return { c, key, make, states };
}

test("a send that fails before anything is signed leaves the signer owed, and the next pass pays it", async () => {
  const { c, make, states } = setup();
  const d = make();
  c.down.add("getLatestBlockhash");
  await d.pass();
  assert.equal(d.state.get(VISITOR).state, "owed");
  assert.equal(c.sent.length, 0);
  c.down.clear();
  c.status = () => confirmed;
  await d.pass();
  assert.equal(d.state.get(VISITOR).state, "paid");
  assert.deepEqual(states(), ["owed", "signed", "paid"]);
  await d.pass();
  assert.equal(c.sent.length, 1, "paid once");
});

test("a payment that expires unconfirmed is never journaled paid; the signer is paid on the next pass", async () => {
  const { c, make, states } = setup();
  const d = make();
  c.status = () => ({ slot: 2, confirmations: 0, err: null, confirmationStatus: "processed" });
  c.height = LAST_VALID + 1;
  await d.pass();
  assert.equal(d.state.get(VISITOR).state, "expired");
  assert.deepEqual(states(), ["owed", "signed", "expired"]);
  c.status = () => confirmed;
  c.height = 50;
  await d.pass();
  assert.equal(d.state.get(VISITOR).state, "paid");
  assert.equal(c.sent.length, 2);
  assert.equal(d.state.get(VISITOR).signature, c.sent[1], "the signature journaled is the one confirmed");
});

test("a signed payment whose outcome is unknown is not sent again; at restart the chain settles it", async () => {
  const sig = b58encode(new Uint8Array(64).fill(3));
  const signed = { to: VISITOR, request: "deposit", amount: "5", state: "signed", signature: sig, lastValid: LAST_VALID };
  // Still valid, no status: unknown. Nothing is sent, however many passes.
  {
    const { c, make } = setup([{ ...signed, state: "owed" }, signed]);
    const d = make();
    await d.pass();
    await d.pass();
    assert.equal(c.sent.length, 0);
    assert.equal(d.state.get(VISITOR).state, "signed");
    c.status = (s) => (s === sig ? confirmed : null);
    await d.pass();
    assert.equal(d.state.get(VISITOR).state, "paid");
    assert.equal(c.sent.length, 0, "the confirmed payment is the journaled one: nothing sent");
  }
  // Expired with no status: it never landed, so it is paid anew.
  {
    const { c, make } = setup([signed]);
    c.height = LAST_VALID + 1;
    const d = make();
    c.status = (s) => (s === sig ? null : confirmed);
    await d.pass();
    assert.equal(c.sent.length, 1);
    assert.equal(d.state.get(VISITOR).state, "paid");
  }
  // Failed on chain: owed again.
  {
    const { c, make } = setup([signed]);
    const d = make();
    c.status = (s) => (s === sig ? { ...confirmed, err: { InstructionError: [1, { Custom: 1 }] } } : confirmed);
    await d.pass();
    assert.equal(c.sent.length, 1);
    assert.equal(d.state.get(VISITOR).state, "paid");
  }
});

test("a journal line in a state the drip does not know stops it, rather than being guessed at", () => {
  const { make } = setup([{ to: VISITOR, request: "deposit", state: "sending" }]);
  assert.throws(make, /state "sending" is none of/);
});

test("mints on demand as mint authority by default (MintToChecked = 14) and transfers from float when asked (TransferChecked = 12)", async () => {
  {
    const { c, key, make } = setup();
    c.status = () => confirmed;
    await make().pass();
    const { message, keys } = parseTx(c.raw[0]);
    const ownAta = b58encode(await ata(key.address, MINT));
    assert.ok(!keys.includes(ownAta), "mint-authority mode needs no float account");
    assert.equal(message.slice(-10)[0], 14, "Token-2022 MintToChecked discriminator");
    assert.equal(message.slice(-1)[0], 6, "6 decimals");
  }
  {
    const { c, key, make } = setup([], { float: true });
    c.status = () => confirmed;
    await make().pass();
    const { message, keys } = parseTx(c.raw[0]);
    const ownAta = b58encode(await ata(key.address, MINT));
    assert.ok(keys.includes(ownAta), "float mode transfers from the drip's ATA");
    assert.equal(message.slice(-10)[0], 12, "Token-2022 TransferChecked discriminator");
    assert.equal(message.slice(-1)[0], 6, "6 decimals");
  }
});
