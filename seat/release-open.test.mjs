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
  assert.equal(R.REQUEST.MAX_QUERIES, L.request_consts.MAX_QUERIES);
  assert.equal(R.RELEASE, L.tags.RELEASE);
  assert.equal(R.OPEN, L.tags.OPEN);
  assert.equal(R.RELEASE_LEN, L.limits["ix::RELEASE_LEN"]);
});

test("the open budget beside a release is the wire crate's", () => {
  assert.equal(R.openAfterRelease(1), 14144);
  assert.equal(R.openAfterRelease(8), 6016);
  assert.equal(R.openAfterRelease(0), R.openAfterRelease(1));
  assert.equal(R.openAfterRelease(99), R.openAfterRelease(8));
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
  assert.equal(ixs.length, 4);
  assert.deepEqual([...ixs[3].data], [R.OPEN, ...[14144 & 255, 14144 >> 8, 0, 0]]);
  const { message, signers } = sol.legacyMessage(payer, ixs, new Uint8Array(32));
  assert.equal(signers.length, 1);
  assert.equal(sol.transaction(message, [new Uint8Array(64)]).length, 396);
});

test("every release transaction asks a compute-unit limit and offers the seats' release priority fee, which a wallet's summary counts", () => {
  const key = (b) => new Uint8Array(32).fill(b);
  const release = { program: key(9), keys: [{ key: key(1), signer: true, writable: true }], data: Uint8Array.from([R.RELEASE, ...new Uint8Array(R.RELEASE_LEN - 1)]) };
  const account = new Uint8Array(L.request_head.len);
  account.set(key(4), R.REQUEST.BUFFER);
  const withOpen = R.releaseAndOpen(release, key(1), key(2), account), alone = R.releaseAlone(release);
  for (const [ixs, limit] of [[withOpen, R.CU_LIMIT], [alone, R.RELEASE_ROOM]]) {
    const cb = ixs.filter((x) => b58encode(x.program) === sol.COMPUTE_BUDGET);
    assert.deepEqual(cb.map((x) => x.data[0]), [2, 3], "SetComputeUnitLimit, then SetComputeUnitPrice");
    assert.equal(new DataView(cb[0].data.buffer, cb[0].data.byteOffset + 1, 4).getUint32(0, true), limit);
    assert.equal(new DataView(cb[1].data.buffer, cb[1].data.byteOffset + 1, 8).getBigUint64(0, true), BigInt(R.RELEASE_PRIORITY_FEE));
    assert.equal(sol.priorityFee(ixs), BigInt(Math.ceil((R.RELEASE_PRIORITY_FEE * limit) / 1e6)));
  }
  assert.equal(alone.at(-1), release);
  assert.equal(R.RELEASE_ROOM, 12000, "ix::RELEASE_ROOM: more than the release's measured 8.6k CU");
  assert.equal(sol.priorityFee([release]), 0n, "no price, no priority fee");
});
