// WebTransport to a pqtlsn prover from its registration (the 120- or 132-byte form, decoded by
// rtc-direct.js's decodeRegistration). Dependency-free; the prover's end is
// crates/pqtlsn-transport/src/wt.rs. Same byte-stream shape as rtc-direct.js's byteStream:
//   send(Uint8Array) -> bool, onbytes = (Uint8Array) => {}, queue, onclose, close(), queued()
//
// The prover's certificate is self-signed, at most 13 days long, and named by its SHA-256 in the
// registration (the current and the next one: serverCertificateHashes), so there is no domain and
// no certificate authority, the trust model of WebRTC Direct. The session asks for the path
// /pqtlsn/<ticket, hex>: the prover refuses any other (the registration is a secret). Once the
// session is up the prover opens one bidirectional stream, which carries the link's bytes with no
// framing of their own. QUIC's TLS is trusted for nothing: pqtlsn's link layer authenticates the
// prover by its ML-DSA key and seals every byte.
//
// Why this transport: the browser's upload runs on the browser's own QUIC stack. Over WebRTC
// Direct it runs on the browser's SCTP stack, which uploaded a 40 MB seat flight at 0.3 MB/s on a
// real path where TCP did 5 MB/s.

const CLOSE_LINGER_MS = 30000; // a closing stream hangs up after this whatever is still queued

/** Whether this browser has WebTransport at all (serverCertificateHashes support shows only when
 * a dial is tried: Chromium 100+, Firefox 125+, Safari 26.4+). */
export function available() {
  return typeof WebTransport === "function";
}

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** https://<ip>:<port>/pqtlsn/<ticket> for a decoded registration with a WebTransport part. */
export function sessionUrl(reg) {
  if (!reg.webtransport) throw new Error("the registration offers no WebTransport endpoint");
  const host = reg.family === 6 ? `[${reg.ip}]` : reg.ip;
  return `https://${host}:${reg.webtransport.port}/pqtlsn/${hex(reg.ticket)}`;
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
    serverCertificateHashes: reg.webtransport.certhashes.map((value) => ({ algorithm: "sha-256", value })),
    allowPooling: false,
    congestionControl: "throughput",
  });
  // An unawaited rejection of `closed` would be reported as unhandled.
  wt.closed.catch(() => {});
  let stream;
  try {
    await within(wt.ready, timeoutMs, `WebTransport to ${reg.ip}:${reg.webtransport.port} did not open`);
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
