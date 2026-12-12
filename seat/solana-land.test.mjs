// node --test seat/solana-land.test.mjs
//
// web/solana.js's `land` and `signatureFate` read a transaction's status by one rule: an error is a
// failure, only confirmed or finalized counts as landed, and once the blockhash has aged out anything
// short of that never landed. Node, no network: `fetch` answers from a script of statuses.
import { test } from "node:test";
import assert from "node:assert/strict";

const { land, signatureFate, SendError, RpcError, refusals } = await import(new URL("./web/solana.js", import.meta.url));

const LAST_VALID = 1000;
/** `fetch` for a cluster where the transaction has no status while its blockhash is valid, then the
 *  confirmed height passes LAST_VALID and the next status asked is `late` (a function: it may throw). */
function cluster(late) {
  let expired = false;
  globalThis.fetch = async (_url, { body }) => {
    const { id, method } = JSON.parse(body);
    let result;
    if (method === "sendTransaction") result = "sig";
    else if (method === "getBlockHeight") { result = LAST_VALID + 1; expired = true; }
    else if (method === "getSignatureStatuses") {
      if (!expired) result = { value: [null] };
      else { const st = late(); if (st instanceof Error) return new Response("", { status: 503 }); result = { value: [st] }; }
    } else throw new Error(`unexpected ${method}`);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), { headers: { "content-type": "application/json" } });
  };
}
const go = () => land("http://cluster.invalid/", new Uint8Array(100), "sig", 0, LAST_VALID, 1);
const outcome = (p) => p.then(() => "returned", (e) => (e instanceof SendError ? e.outcome : `threw ${e.message}`));

test("after the blockhash expires, a status only processed is not a confirmation: expired", async () => {
  cluster(() => ({ slot: 5, confirmations: 0, err: null, confirmationStatus: "processed" }));
  assert.equal(await outcome(go()), "expired");
});

test("after the blockhash expires, a status with an error is a failure, not an expiry", async () => {
  cluster(() => ({ slot: 5, confirmations: 1, err: { InstructionError: [0, { Custom: 6 }] }, confirmationStatus: "confirmed" }));
  assert.equal(await outcome(go()), "failed");
});

test("after the blockhash expires, a confirmed status that trailed the height is a confirmation", async () => {
  cluster(() => ({ slot: 5, confirmations: 1, err: null, confirmationStatus: "confirmed" }));
  assert.equal((await go()).confirmationStatus, "confirmed");
});

test("after the blockhash expires, a last look the endpoint does not answer is unknown, never 'it never landed'", async () => {
  cluster(() => new Error("down"));
  assert.equal(await outcome(go()), "unknown");
});

test("signatureFate: a status only processed has not landed; past the blockhash it never will", async () => {
  for (const [st, want] of [
    [{ err: null, confirmationStatus: "processed" }, "expired"],
    [{ err: null, confirmationStatus: "finalized" }, "landed"],
    [{ err: { InstructionError: [0, "InvalidAccountData"] }, confirmationStatus: "processed" }, "failed"],
    [null, "expired"],
  ]) {
    cluster(() => st);
    assert.equal(await signatureFate("http://cluster.invalid/", "sig", LAST_VALID), want, JSON.stringify(st));
  }
});

test("a send the RPC refuses is explained by its own words: code, message, the program's error and its log line", async () => {
  refusals.words[27] = "the seat's commit-by slot has passed";
  const error = {
    code: -32002,
    message: "Transaction simulation failed: Error processing Instruction 1: custom program error: 0x1b",
    data: { err: { InstructionError: [1, { Custom: 27 }] }, logs: ["Program 9dYc invoke [1]", "Program log: commit: too late", "Program 9dYc failed: custom program error: 0x1b"] },
  };
  globalThis.fetch = async (_url, { body }) => {
    const { id, method } = JSON.parse(body);
    if (method !== "sendTransaction") throw new Error(`unexpected ${method}`);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id, error }), { headers: { "content-type": "application/json" } });
  };
  const e = await go().then(() => null, (x) => x);
  assert.ok(e instanceof SendError && e.outcome === "failed", String(e));
  for (const part of ["JSON-RPC -32002 Transaction simulation failed", '{"InstructionError":[1,{"Custom":27}]}', "(code 27: the seat's commit-by slot has passed)", "(its log: commit: too late)"]) {
    assert.ok(e.message.includes(part), `${part} in ${e.message}`);
  }
  const r = new RpcError("u", "sendTransaction", error);
  assert.deepEqual([r.code, r.err, r.logs.length], [-32002, { InstructionError: [1, { Custom: 27 }] }, 3]);
  delete refusals.words[27];
});
