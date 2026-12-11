// The tab seat's release transaction carries the first Open (web/release.js): its offsets and tags
// are the wire crate's as explorer/layouts.json prints them, its budgets the values the wire
// crate's own test pins (`ix::tests::the_open_budget_beside_a_release`), and the three
// instructions fit one legacy transaction. Node, no dependencies:
// `node --test seat/release-open.test.mjs`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const L = JSON.parse(readFileSync(new URL("../explorer/layouts.json", import.meta.url)));
const R = await import(new URL("./web/release.js", import.meta.url));
const sol = await import(new URL("./web/solana.js", import.meta.url));

test("offsets, tags and lengths are the wire crate's", () => {
  const at = (n) => L.request_head.fields.find((f) => f.name === n).at;
  assert.equal(R.REQUEST.BUFFER, at("BUFFER"));
  assert.equal(R.REQUEST.N_QUERIES, at("N_QUERIES"));
  assert.equal(R.REQUEST.MAX_QUERIES, L.request_consts.MAX_QUERIES);
  assert.equal(R.RELEASE, L.tags.RELEASE);
  assert.equal(R.OPEN, L.tags.OPEN);
  assert.equal(R.RELEASE_LEN, L.limits["ix::RELEASE_LEN"]);
  assert.deepEqual(R.COMPUTE_BUDGET, sol.b58decode("ComputeBudget111111111111111111111111111111"));
});

test("the open budget beside a release is the wire crate's", () => {
  assert.equal(R.openAfterRelease(1), 13184);
  assert.equal(R.openAfterRelease(8), 5632);
  assert.equal(R.openAfterRelease(0), R.openAfterRelease(1));
  assert.equal(R.openAfterRelease(99), R.openAfterRelease(8));
});

test("release and open fit one legacy transaction; a fact release or no buffer gets none", () => {
  const key = (b) => new Uint8Array(32).fill(b);
  const [payer, request, seat, program] = [key(1), key(2), key(3), key(9)];
  const release = {
    program,
    keys: [{ key: payer, signer: true, writable: true }, { key: request, signer: false, writable: true }, { key: seat, signer: false, writable: true }],
    data: Uint8Array.from([R.RELEASE, ...new Uint8Array(900)]),
  };
  const account = new Uint8Array(L.request_head.len);
  account[R.REQUEST.N_QUERIES] = 1;
  assert.equal(R.releaseAndOpen(release, payer, request, account), null, "no buffer");
  account.set(key(4), R.REQUEST.BUFFER);
  const ixs = R.releaseAndOpen(release, payer, request, account);
  assert.equal(ixs.length, 3);
  assert.deepEqual([...ixs[2].data], [R.OPEN, ...[13184 & 255, 13184 >> 8, 0, 0]]);
  const { message, signers } = sol.legacyMessage(payer, ixs, new Uint8Array(32));
  assert.equal(signers.length, 1);
  // The same 1,221 bytes `pqtlsn-cli`'s attested seat builds for these instructions.
  assert.equal(sol.transaction(message, [new Uint8Array(64)]).length, 1221);
  const fact = { ...release, data: Uint8Array.from([L.tags.FACT_RELEASE, ...new Uint8Array(868)]) };
  assert.equal(R.releaseAndOpen(fact, payer, request, account), null, "a fact release concludes the request itself");
});
