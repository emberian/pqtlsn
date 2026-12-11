// WebTransport to a pqtlsn prover from its registration. Dependency-free; the prover's end is
// crates/pqtlsn-transport/src/wt.rs, the registration's format
// crates/pqtlsn-transport/src/registration.rs. A byte stream:
//   send(Uint8Array) -> bool, onbytes = (Uint8Array) => {}, queue, onclose, close(), queued()
//
// The prover's certificate is self-signed, at most 13 days long, and named by its SHA-256 in the
// registration (the current and the next one: serverCertificateHashes), so there is no domain and
// no certificate authority. The session asks for the path /pqtlsn/<ticket, hex>: the prover
// refuses any other (the registration is a secret). Once the session is up the prover opens one
// bidirectional stream, which carries the link's bytes with no framing of their own. QUIC's TLS is
// trusted for nothing: pqtlsn's link layer authenticates the prover by its ML-DSA key and seals
// every byte.

const TICKET_LEN = 16;
const TAIL = 2 + TICKET_LEN + 32 + 32;
export const LEN_V4 = 4 + TAIL; // 86
export const LEN_V6 = 16 + TAIL; // 98

/** `ip (4|16) || port u16 BE || ticket (16) || sha256(certificate now) || sha256(certificate
 * next)`, decoded to {ip, port, family, ticket, certhashes}. Throws on any other length or port 0. */
export function decodeRegistration(b) {
  b = b instanceof Uint8Array ? b : new Uint8Array(b);
  const ipLen = b.length === LEN_V4 ? 4 : b.length === LEN_V6 ? 16 : 0;
  if (!ipLen) throw new Error(`a registration is ${LEN_V4} or ${LEN_V6} bytes, got ${b.length}`);
  let ip;
  if (ipLen === 4) {
    ip = Array.from(b.subarray(0, 4)).join(".");
  } else {
    const g = [];
    for (let i = 0; i < 16; i += 2) g.push(((b[i] << 8) | b[i + 1]).toString(16));
    ip = g.join(":");
  }
  const t = b.subarray(ipLen);
  const port = (t[0] << 8) | t[1];
  if (port === 0) throw new Error("registration port is 0");
  return { ip, port, family: ipLen === 4 ? 4 : 6, ticket: t.slice(2, 18), certhashes: [t.slice(18, 50), t.slice(50, 82)] };
}

const CLOSE_LINGER_MS = 30000; // a closing stream hangs up after this whatever is still queued

/** Whether this browser has WebTransport at all (serverCertificateHashes support shows only when
 * a dial is tried: Chromium 100+, Firefox 125+, Safari 26.4+). */
export function available() {
  return typeof WebTransport === "function";
}

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** https://<ip>:<port>/pqtlsn/<ticket> for a decoded registration. */
export function sessionUrl(reg) {
  const host = reg.family === 6 ? `[${reg.ip}]` : reg.ip;
  return `https://${host}:${reg.port}/pqtlsn/${hex(reg.ticket)}`;
}

function within(p, ms, what) {
  let timer;
  return Promise.race([p, new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`${what} in ${ms} ms`)), ms); })]).finally(() => clearTimeout(timer));
}

/** Dial the prover's WebTransport endpoint; resolves to a byte stream once the prover's stream
 * has arrived. */
export async function dialWebTransport(reg, { timeoutMs = 10000 } = {}) {
  const url = sessionUrl(reg);
  const wt = new WebTransport(url, {
    serverCertificateHashes: reg.certhashes.map((value) => ({ algorithm: "sha-256", value })),
    allowPooling: false,
    congestionControl: "throughput",
  });
  // An unawaited rejection of `closed` would be reported as unhandled.
  wt.closed.catch(() => {});
  let stream;
  try {
    await within(wt.ready, timeoutMs, `WebTransport to ${reg.ip}:${reg.port} did not open`);
    const incoming = wt.incomingBidirectionalStreams.getReader();
    const r = await within(incoming.read(), timeoutMs, "the prover opened no stream");
    incoming.releaseLock();
    if (r.done) throw new Error("the session ended before the prover's stream");
    stream = r.value;
  } catch (e) {
    try { wt.close(); } catch (_) {}
    throw e;
  }
  return byteStream(wt, stream);
}

function byteStream(wt, stream) {
  const writer = stream.writable.getWriter();
  const reader = stream.readable.getReader();
  let queuedBytes = 0; // handed to the writer, not yet taken by it
  let closing = false; // close() was called: FIN after what is queued
  let writeDone = false; // our FIN is out
  let readDone = false; // the prover's FIN (or the end of the session) is in
  let finished = false; // the session is closed
  let ended = false; // the protocol has been told the stream ended
  let onclose = null;
  const end = () => { if (!ended && onclose) { ended = true; onclose(); } };
  const t = {
    wt,
    queue: [],
    onbytes: null,
    // Set after the dial resolves: if the stream already ended, the setter says so at once.
    get onclose() { return onclose; },
    set onclose(f) { onclose = f; if (readDone || finished) end(); },
    queued: () => queuedBytes,
    send(bytes) {
      if (finished || closing) return false;
      queuedBytes += bytes.length;
      writer.write(bytes).then(() => { queuedBytes -= bytes.length; }, finish);
      return true;
    },
    close() {
      if (finished || closing) return;
      closing = true;
      writer.close().then(() => { writeDone = true; if (readDone) finish(); }, finish);
      setTimeout(finish, CLOSE_LINGER_MS);
    },
  };
  // Both sides have sent their FIN (or something failed, or the linger ran out): close the session.
  function finish() {
    if (finished) return;
    finished = true;
    try { wt.close(); } catch (_) {}
    end();
  }
  (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (t.onbytes) t.onbytes(value);
        else t.queue.push(value);
      }
    } catch (_) {
      // A reset or a closed session: the end of the stream either way.
    }
    readDone = true;
    // As on TCP, the prover's FIN ends what we read, not what we may still send.
    end();
    if (writeDone) finish();
  })();
  wt.closed.then(finish, finish);
  return t;
}
