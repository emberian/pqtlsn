// Reach a prover with no public address through a relay (`pqtlsn relay`, run by someone with
// one). Dial the relay as any prover (wt.js, or wss.js where UDP is blocked, from its
// registration), then join the session; the relay splices the stream to the prover unread
// (crates/pqtlsn-transport/src/relay.rs). page.js does this for a fragment's relay=.

/** The relay's refusal codes (crates/pqtlsn-transport/src/relay.rs `Refusal`). */
const REFUSALS = {
  1: "a malformed hello", 2: "nothing vouches for this session now", 4: "this session already has a browser there",
  5: "the prover did not come in time", 6: "the relay does not admit this prover", 7: "too many connections from this address",
  8: "the relay is full", 9: "the relay's egress budget for today is spent", 10: "the relay could not check the prover now",
  11: "the relay's operator also serves this request",
};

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
      if (b[0] !== 0) { stream.close(); reject(new Error(`relay refused with code ${b[0]} (${REFUSALS[b[0]] || "unknown"})`)); return; }
      const rest = b.subarray(1);
      if (rest.length) { if (stream.onbytes) stream.onbytes(rest); else stream.queue.push(rest); }
      resolve(stream);
    };
    const hello = new Uint8Array(70);
    hello.set([0x50, 0x51, 0x52, 0x4c, 3, 1]); // "PQRL", version 3, role browser
    hello.set(request, 6);
    hello.set(ticket, 38);
    stream.send(hello);
  });
}
