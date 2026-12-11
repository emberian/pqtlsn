// The SharedArrayBuffer ring the worker blocks on in sab mode (worker.js `sabLink` reads it).
// Header (Int32): [0] write offset, [1] read offset, [2] closed. Data: `cap` bytes.

/** The page's side of the ring: `feed(bytes)` queues bytes and writes what fits; the rest waits for
 *  the worker to read (the read offset to move), however `Atomics.waitAsync` reports it. */
export function ring(cap = 64 << 20) {
  const sab = new SharedArrayBuffer(16 + cap);
  const hdr = new Int32Array(sab, 0, 4), data = new Uint8Array(sab, 16);
  const pending = [];
  let draining = false;
  const push = () => {
    for (;;) {
      let r = 0;
      while (pending.length) {
        const b = pending[0];
        const w = Atomics.load(hdr, 0);
        r = Atomics.load(hdr, 1);
        const free = (r - w - 1 + cap) % cap;
        if (free === 0) break;
        const n = Math.min(free, b.length);
        const first = Math.min(n, cap - w);
        data.set(b.subarray(0, first), w);
        if (n > first) data.set(b.subarray(first, n), 0);
        Atomics.store(hdr, 0, (w + n) % cap);
        Atomics.notify(hdr, 0);
        if (n === b.length) pending.shift(); else pending[0] = b.subarray(n);
      }
      if (!pending.length || draining) return;
      // Wait for the read offset to leave `r`, the one that left no room. If the worker read
      // after that load, the wait answers at once (`async: false`, "not-equal"): there is room now.
      const waited = Atomics.waitAsync(hdr, 1, r);
      if (!waited.async) continue;
      draining = true;
      const again = () => { draining = false; push(); };
      waited.value.then(again, again);
      return;
    }
  };
  return {
    sab,
    feed(b) { pending.push(b); push(); },
    end() { Atomics.store(hdr, 2, 1); Atomics.notify(hdr, 0); },
  };
}
