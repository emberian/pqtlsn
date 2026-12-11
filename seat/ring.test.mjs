// node --test seat/ring.test.mjs
//
// web/ring.js, the page's side of the sab-mode ring: bytes that do not fit wait for the worker to
// read, and none is lost or stuck whichever way `Atomics.waitAsync` answers. The worker's side is
// played here by `take`, which reads as worker.js's sabLink does.
import { test } from "node:test";
import assert from "node:assert/strict";

const { ring } = await import(new URL("./web/ring.js", import.meta.url));

/** The worker's read: everything in the ring, the read offset moved past it and notified. */
function take(sab) {
  const hdr = new Int32Array(sab, 0, 4), data = new Uint8Array(sab, 16), cap = data.length;
  const w = Atomics.load(hdr, 0), r = Atomics.load(hdr, 1);
  const n = (w - r + cap) % cap;
  const out = new Uint8Array(n);
  const first = Math.min(n, cap - r);
  out.set(data.subarray(r, r + first), 0);
  if (n > first) out.set(data.subarray(0, n - first), first);
  Atomics.store(hdr, 1, (r + n) % cap);
  Atomics.notify(hdr, 1);
  return [...out];
}
const bytes = (n, from = 0) => Uint8Array.from({ length: n }, (_, i) => (from + i) & 0xff);
const tick = () => new Promise((r) => setTimeout(r, 0));

test("the worker reads between the page's look at the read offset and its wait: the wait answers at once and the rest is written", () => {
  const R = ring(16);
  const real = Atomics.waitAsync;
  let raced = null;
  // The worker runs between push's load of the read offset and its waitAsync: the read offset has
  // moved, so waitAsync answers synchronously { async: false, value: "not-equal" }.
  Atomics.waitAsync = (...a) => {
    Atomics.waitAsync = real;
    raced = take(R.sab);
    const res = real.apply(Atomics, a);
    assert.deepEqual(res, { async: false, value: "not-equal" }, "the synchronous form");
    return res;
  };
  try {
    R.feed(bytes(30));
  } finally {
    Atomics.waitAsync = real;
  }
  assert.deepEqual(raced, [...bytes(15)], "the ring was full: 15 of 16 bytes");
  assert.deepEqual(take(R.sab), [...bytes(15, 15)], "the rest was written without another read to wake it");
});

test("bytes larger than the ring arrive whole and in order as the worker reads", async () => {
  const R = ring(16);
  R.feed(bytes(40));
  R.feed(bytes(9, 40));
  const got = [];
  for (let i = 0; i < 20 && got.length < 49; i++) {
    got.push(...take(R.sab));
    await tick();
  }
  assert.deepEqual(got, [...bytes(49)]);
  // Nothing is left draining: a later feed is written at once.
  R.feed(bytes(3, 49));
  assert.deepEqual(take(R.sab), [...bytes(3, 49)]);
});
