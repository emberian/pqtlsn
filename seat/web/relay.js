// Reach a prover with no public address through a relay (`pqtlsn relay`, run by someone with
// one). Dial the relay as any prover (wt.js, or wss.js where UDP is blocked, from its
// registration), then join the session; the relay splices the stream to the prover unread
// (crates/pqtlsn-transport/src/relay.rs). page.js does this for a fragment's relay=.

/** Send the relay hello for session `request` (32 bytes) on `stream` and wait for the relay's verdict;
 *  resolves to the same stream, now carrying the session. `ticket` (32 bytes) is the rendezvous
 *  secret the prover handed this seat with the relay's address: the relay pairs this seat only
 *  with the prover that holds it, so a stranger who knows the (public) request cannot take its
 *  place. */
export function joinRelay(stream, request, ticket, { timeoutMs = 30000 } = {}) {
  if (request.length !== 32) throw new Error("a request id is 32 bytes");
  if (!ticket || ticket.length !== 32) throw new Error("a relay ticket is 32 bytes");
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
    const hello = new Uint8Array(70);
    hello.set([0x50, 0x51, 0x52, 0x4c, 2, 1]); // "PQRL", version 2, role browser
    hello.set(request, 6);
    hello.set(ticket, 38);
    stream.send(hello);
  });
}
