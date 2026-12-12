// The fallback when UDP is blocked, and the way to a prover behind its own proxy or tunnel: a
// pqtlsn prover's wss listener, dialed at the URL the fragment names (wss=), which ends with
// /pqtlsn/<ticket>: wss://<its IP>:<port>/... (a short-lived WebPKI IP-address certificate) or
// wss://<a name>[:port][/prefix]/... (the prover's own web server or tunnel terminates TLS). The
// listener opens a link only for the path of its ticket. Dependency-free but for wt.js; the
// prover's end is crates/pqtlsn-transport/src/wss.rs, the link's rules
// crates/pqtlsn-transport/src/registration.rs (`Link`). Same byte-stream shape as wt.js's:
//   send(Uint8Array) -> bool, onbytes = (Uint8Array) => {}, queue, onclose, close(), queued()
// The TLS here is trusted for nothing: pqtlsn's link layer authenticates the prover by its ML-DSA
// key and seals every byte.

import { decodeRegistration } from "./wt.js";

export const MESSAGE = 64 * 1024; // the listener refuses larger messages
const HIGH_WATER = 4 << 20;
const CLOSE_LINGER_MS = 30000; // a closing stream hangs up after this whatever is still queued
const TICKET_LEN = 16;

const LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const SEGMENT = /^[A-Za-z0-9._~-]+$/;

/** The ticket (16 bytes) a wss URL asks for, checked as the prover writes it: `wss://`, a host that
 *  is a name, an IPv4 address or an IPv6 address in brackets, an optional port, path segments of
 *  unreserved characters ending /pqtlsn/<32 lower-case hex digits>, no credentials, query or
 *  fragment. Throws on anything else. */
export function wssTicket(url) {
  const bad = (why) => { throw new Error(`the wss URL ${JSON.stringify(url)}: ${why}`); };
  if (typeof url !== "string" || !url.startsWith("wss://")) bad("it starts with wss://");
  const rest = url.slice(6);
  const slash = rest.indexOf("/");
  const authority = slash < 0 ? rest : rest.slice(0, slash), path = slash < 0 ? "" : rest.slice(slash);
  const colon = authority.lastIndexOf(":");
  const portAt = colon >= 0 && !authority.slice(colon).includes("]") ? colon : -1;
  const host = portAt < 0 ? authority : authority.slice(0, portAt), port = portAt < 0 ? null : authority.slice(portAt + 1);
  const v6 = /^\[([0-9A-Fa-f:.]+)\]$/.exec(host);
  const named = host.length > 0 && host.length <= 253 && host.split(".").every((l) => LABEL.test(l));
  if (!(v6 ? v6[1].includes(":") : named)) bad("the host is a name, an IPv4 address or an IPv6 address in brackets");
  if (port !== null && !(/^[0-9]{1,5}$/.test(port) && +port >= 1 && +port <= 65535)) bad("the port is a number from 1 to 65535");
  const segs = path.split("/").slice(1);
  if (path && !segs.every((x) => SEGMENT.test(x))) bad("the path is segments of letters, digits and -._~ (no query, no fragment)");
  const t = segs.length >= 2 && segs[segs.length - 2] === "pqtlsn" ? segs[segs.length - 1] : "";
  if (!new RegExp(`^[0-9a-f]{${2 * TICKET_LEN}}$`).test(t)) bad(`the path ends with /pqtlsn/<the ticket: ${2 * TICKET_LEN} lower-case hex digits>`);
  return Uint8Array.from(t.match(/../g), (x) => parseInt(x, 16));
}

const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const hexBytes = (h) => {
  if (!/^([0-9a-f]{2})+$/i.test(h)) throw new Error("direct= is the registration in hex");
  return Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
};

const LINK_KEYS = ["direct", "wss", "relay", "prover_direct", "prover_wss"];

/** One endpoint of a fragment, named by `<prefix>direct=` and `<prefix>wss=`: {direct?, wss?,
 *  wssFirst?}, or null when neither is there. */
function endpoint(f, keys, prefix) {
  const direct = f.get(`${prefix}direct`), wss = f.get(`${prefix}wss`);
  if (!direct && !wss) return null;
  const out = {};
  if (direct) {
    const reg = decodeRegistration(hexBytes(direct));
    out.direct = direct;
    if (wss && !sameBytes(wssTicket(wss), reg.ticket)) throw new Error(`the ${prefix}wss URL asks for another ticket than the ${prefix}direct registration's: they are not one endpoint's`);
  }
  if (wss) {
    wssTicket(wss);
    out.wss = wss;
    if (direct && keys.indexOf(`${prefix}wss`) < keys.indexOf(`${prefix}direct`)) out.wssFirst = true;
  }
  return out;
}

/**
 * How the fragment's parameters (a URLSearchParams) reach the prover: {direct?, wss?, wssFirst?,
 * relay?, prover?}. `direct` is a registration (hex; WebTransport), `wss` a wss URL; they are tried
 * in the order the parameters come (`wssFirst` when wss= comes before direct=), and beside a
 * registration the URL must ask for its ticket (they are one endpoint's). `relay` (the session id
 * and ticket at a relay, hex) says the endpoint is a relay's; beside it, `prover_direct=` and
 * `prover_wss=` name the prover's own endpoint (`prover`, of the same shape), which the tab tries
 * before the relay (crates/pqtlsn-transport/src/registration.rs `prover_then_relay`). Each at most
 * once; no other parameter. Throws.
 */
export function fragmentLink(f) {
  const keys = [...f.keys()];
  for (const k of keys) if (!LINK_KEYS.includes(k)) throw new Error(`the fragment names ${k}=, which is not a link's (${LINK_KEYS.map((x) => `${x}=`).join(", ")})`);
  for (const k of LINK_KEYS) if (f.getAll(k).length > 1) throw new Error(`the fragment names ${k}= twice`);
  const out = endpoint(f, keys, "");
  if (!out) throw new Error("the fragment names neither direct= (a registration) nor wss= (a wss URL)");
  const relay = f.get("relay");
  if (relay) {
    if (!/^[0-9a-f]{128}$/i.test(relay)) throw new Error("relay= is the session id and the ticket: 64 bytes in hex");
    out.relay = relay;
  }
  const prover = endpoint(f, keys, "prover_");
  if (prover) {
    if (!relay) throw new Error("prover_direct= and prover_wss= name the prover's own endpoint beside a relay: without relay=, name it by direct= and wss=");
    out.prover = prover;
  }
  return out;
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
