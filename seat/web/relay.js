// Tier 3: reach a prover with no public address through a relay prover the request's claim
// names. Dial the relay as any prover (rtc-direct.js or wss.js), then join the request's session;
// the relay splices the stream to the prover unread (crates/pqtlsn-transport/src/relay.rs).

/** Send the relay hello for `request` (32 bytes) on `stream` and wait for the relay's verdict;
 *  resolves to the same stream, now carrying the session. */
export function joinRelay(stream, request, { timeoutMs = 30000 } = {}) {
  if (request.length !== 32) throw new Error("a request id is 32 bytes");
  return new Promise((resolve, reject) => {
    const prev = stream.onbytes;
    const timer = setTimeout(() => { stream.onbytes = prev; reject(new Error("relay did not answer")); }, timeoutMs);
    stream.onbytes = (b) => {
      clearTimeout(timer);
      stream.onbytes = prev;
      if (b[0] !== 0) { stream.close(); reject(new Error(`relay refused with code ${b[0]}`)); return; }
      const rest = b.subarray(1);
      if (rest.length) { if (stream.onbytes) stream.onbytes(rest); else stream.queue.push(rest); }
      resolve(stream);
    };
    const hello = new Uint8Array(38);
    hello.set([0x50, 0x51, 0x52, 0x4c, 1, 1]); // "PQRL", version 1, role browser
    hello.set(request, 6);
    stream.send(hello);
  });
}
