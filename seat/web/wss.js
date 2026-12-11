// The fallback when UDP is blocked: a pqtlsn prover's wss://<ip>:<port>/pqtlsn/<ticket> listener
// (its certificate is a short-lived WebPKI IP-address certificate; it opens a link only for the
// path of its registration's ticket). Dependency-free; the prover's end
// is crates/pqtlsn-transport/src/wss.rs. Same byte-stream shape as rtc-direct.js's byteStream:
//   send(Uint8Array) -> bool, onbytes = (Uint8Array) => {}, queue, onclose, close(), queued()
// The TLS here is trusted for nothing: pqtlsn's link layer authenticates the prover by its ML-DSA
// key and seals every byte.

export const MESSAGE = 64 * 1024; // the listener refuses larger messages
const HIGH_WATER = 4 << 20;
const CLOSE_LINGER_MS = 30000; // a closing stream hangs up after this whatever is still queued

/** "wss://203.0.113.7:443/" (IPv6: "wss://[2001:db8::1]:443/") for a registration's address. */
export function wssUrl(ip, port) {
  return `wss://${ip.includes(":") ? `[${ip}]` : ip}:${port}/`;
}

/** The URL of the listener at the registration's address on `port`, for its ticket. */
export function wssTicketUrl(reg, port) {
  return `${wssUrl(reg.ip, port)}pqtlsn/${Array.from(reg.ticket, (x) => x.toString(16).padStart(2, "0")).join("")}`;
}

export function dialWss(url, { timeoutMs = 10000 } = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    const pending = [];
    // `closing`: close() was called and the pending bytes are still going out (review W1); the
    // socket is closed once they are all handed to it, and what it buffers is sent before its
    // close frame.
    let pendingBytes = 0, closed = false, closing = false, timer = null;
    const t = {
      ws,
      queue: [],
      onbytes: null,
      onclose: null,
      queued: () => pendingBytes + ws.bufferedAmount,
      send(bytes) {
        if (closed || closing || ws.readyState !== WebSocket.OPEN) return false;
        for (let i = 0; i < bytes.length; i += MESSAGE) {
          const c = bytes.slice(i, Math.min(i + MESSAGE, bytes.length));
          pending.push(c);
          pendingBytes += c.length;
        }
        pump();
        return true;
      },
      close() {
        if (closed || closing) return;
        closing = true;
        setTimeout(hangUp, CLOSE_LINGER_MS);
        pump();
      },
    };
    function hangUp() {
      if (closed) return;
      closed = true;
      try { ws.close(); } catch (_) {}
    }
    // WebSocket has no buffered-amount-low event: poll while above the high water mark.
    function pump() {
      while (pending.length && ws.readyState === WebSocket.OPEN && ws.bufferedAmount < HIGH_WATER) {
        const c = pending.shift();
        pendingBytes -= c.length;
        ws.send(c);
      }
      if (pending.length && !timer && !closed) timer = setTimeout(() => { timer = null; pump(); }, 5);
      if (closing && !pending.length) hangUp();
    }
    const deadline = setTimeout(() => { ws.close(); reject(new Error(`${url} did not open in ${timeoutMs} ms`)); }, timeoutMs);
    ws.onopen = () => { clearTimeout(deadline); resolve(t); };
    ws.onerror = () => { clearTimeout(deadline); reject(new Error(`${url} failed`)); };
    ws.onmessage = (e) => {
      const b = new Uint8Array(e.data);
      if (t.onbytes) t.onbytes(b);
      else t.queue.push(b);
    };
    ws.onclose = () => { closed = true; if (t.onclose) t.onclose(); };
  });
}
