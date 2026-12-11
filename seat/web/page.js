// The page of the seat. Everything it runs besides this file is checked against the manifest in
// index.html (which loads this file with subresource integrity): the worker, the transport
// modules and the wasm are fetched from this origin, their SHA-256 compared with the manifest's,
// and only then run (the worker and modules from blob: URLs of exactly the checked bytes).
//
// In the fragment (never sent to any server; the registration is a secret: its ticket admits the
// seat, crates/pqtlsn-transport/src/registration.rs):
//   #direct=<hex>              the prover's registration: WebRTC Direct (54 or 66 bytes), and
//                              WebTransport beside it (120 or 132 bytes). With the WebTransport
//                              part the page dials that first where the browser has WebTransport
//                              (wt.js; its upload runs at QUIC rates, WebRTC's SCTP far slower) and
//                              falls back to WebRTC Direct if it does not open.
//   &relay=<hex>               with direct= naming a relay (`pqtlsn relay`): the session id (32
//                              bytes) and ticket (32 bytes) of the prover behind it, which the
//                              page sends the relay first (relay.js); the relay then splices this
//                              stream to that prover. A secret for this seat as the registration is.
// A direct= in the query is refused: the query goes to whoever serves the page.
// Parameters in the query:
//   chain=1                    a chain-ordered session (chain.js); this is also what the page
//                              offers when neither #direct= nor link= names a relayed session
//   link=ws://host:port/link   a relayed session through a WebSocket bridge to the prover
//   mode=jspi|sab              how the worker blocks (default: jspi where available)
//   transport=webtransport|webrtc-direct|wss  only this transport for #direct= (no fallback)
//   wss=<port>                 the prover's wss listener (`prove --seat-wss`) on the registration's
//                              address, for a network that blocks UDP: dialed with the registration's
//                              ticket (wss.js) after WebRTC Direct fails, or alone under transport=wss
//   server=<name>              a server name this seat attests (repeatable; default any)
//   engine=asymmetric|authenticated (repeatable; default both)
//   report=1                   POST what was measured to this origin's /result (the local runner)
"use strict";

const q = new URLSearchParams(location.search);
const fragment = new URLSearchParams(location.hash.slice(1));
if (q.has("direct")) throw new Error("the registration goes in the fragment (#direct=...), never the query: the query reaches the page's server");
const directParam = fragment.get("direct");
const relayParam = fragment.get("relay");
const $ = (id) => document.getElementById(id);
window.seatEvents = [];
window.seatDone = false;
window.seatResult = null;

function hex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

function status(s) { $("status").textContent = s; }

function post(body) {
  if (q.get("report") === "1") fetch("/result", { method: "POST", body: JSON.stringify(body) }).catch(() => {});
}

function finish(result) {
  window.seatResult = result;
  window.seatDone = true;
  post({ result, events: window.seatEvents, user_agent: navigator.userAgent });
}

function row(e) {
  const tr = document.createElement("tr");
  for (const v of [e.name, e.wall_ms, e.sent_bytes, e.link_recv_bytes, e.rounds, (e.wasm_memory_bytes / 1048576).toFixed(1)]) {
    const td = document.createElement("td");
    td.textContent = v;
    tr.appendChild(td);
  }
  $("phases").tBodies[0].appendChild(tr);
}

// --- the manifest: what this page may run ---------------------------------------------------------
const manifest = JSON.parse($("seat-manifest").textContent);

/** The bytes of `name` from this origin, if their SHA-256 is the manifest's; throws otherwise. */
async function fetchChecked(name) {
  const want = manifest.files[name];
  if (!want) throw new Error(`${name} is not in the manifest`);
  const res = await fetch(name, { cache: "no-store" });
  if (!res.ok) throw new Error(`${name}: HTTP ${res.status}`);
  const bytes = await res.arrayBuffer();
  const got = hex(await crypto.subtle.digest("SHA-256", bytes));
  if (got !== want) throw new Error(`${name} has SHA-256 ${got}, the manifest says ${want}: refusing to run it`);
  return bytes;
}

const blobUrl = (bytes) => URL.createObjectURL(new Blob([bytes], { type: "text/javascript" }));
const linked = {};
/** The blob: URL of module `name` (a path under this page), its bytes checked against the
 *  manifest, each relative `from "./x.js"` in it pointed at the blob: URL of that module, checked
 *  the same way (a blob: module has no base to resolve a relative import against). One URL per
 *  module, so each runs once. */
function link(name) {
  linked[name] ||= fetchChecked(name).then(async (b) => {
    let src = new TextDecoder().decode(b);
    const deps = [...new Set([...src.matchAll(/(?:^|\n)\s*(?:import|export)\s[^;]*?from "(\.{1,2}\/[^"]+)"/g)].map((m) => m[1]))];
    for (const d of deps) src = src.replaceAll(`from "${d}"`, `from "${await link(new URL(d, `https://x/${name}`).pathname.slice(1))}"`);
    return blobUrl(src);
  });
  return linked[name];
}
const modules = {};
/** A module of this page, checked against the manifest with every module it imports. */
async function load(name) {
  modules[name] ||= link(name).then((u) => import(u));
  return modules[name];
}
window.seatLoad = load;

// --- transports: a byte stream {send(Uint8Array)->bool, onbytes, onclose, close(), queue} ----------
function wsStream(url) {
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  const t = {
    queue: [],
    onbytes: null,
    onclose: null,
    send(b) { if (ws.readyState !== 1) return false; ws.send(b); return true; },
    close() { try { ws.close(); } catch (_) {} },
  };
  ws.onmessage = (e) => { const b = new Uint8Array(e.data); if (t.onbytes) t.onbytes(b); else t.queue.push(b); };
  ws.onclose = () => t.onclose && t.onclose();
  return new Promise((res, rej) => { ws.onopen = () => res(t); ws.onerror = () => rej(new Error("websocket failed: " + url)); });
}

function registrationBytes(h) {
  if (!/^([0-9a-f]{2})+$/i.test(h)) throw new Error("direct= must be the registration in hex");
  return Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
}

/** Open the stream to the prover: from its registration (hex) if given, else the bridge.
 * Resolves to the stream with `.transport` naming what carries it. */
async function openStream(direct) {
  if (direct) {
    const rtc = await load("rtc-direct.js");
    const bytes = registrationBytes(direct.trim());
    const reg = rtc.decodeRegistration(bytes);
    const only = q.get("transport");
    if (reg.webtransport && only !== "webrtc-direct" && only !== "wss") {
      const wt = await load("wt.js");
      if (wt.available() || only === "webtransport") {
        try {
          return Object.assign(await wt.dialWebTransport(reg), { transport: "webtransport" });
        } catch (e) {
          if (only === "webtransport") throw e;
          window.seatEvents.push({ event: "webtransport-failed", error: String(e) });
        }
      }
    }
    if (only === "webtransport") throw new Error("transport=webtransport: the registration offers no WebTransport endpoint");
    const wssPort = Number(q.get("wss")) || 0;
    if (only === "wss" && !wssPort) throw new Error("transport=wss: the page needs wss=<port> (prove --seat-wss)");
    const overWss = async () => {
      const wss = await load("wss.js");
      return Object.assign(await wss.dialWss(wss.wssTicketUrl(reg, wssPort)), { transport: "wss" });
    };
    if (only === "wss") return overWss();
    try {
      return Object.assign(await rtc.dialDirect(bytes), { transport: "webrtc-direct" });
    } catch (e) {
      if (!wssPort || only === "webrtc-direct") throw e;
      window.seatEvents.push({ event: "webrtc-direct-failed", error: String(e) });
      return overWss();
    }
  }
  return Object.assign(await wsStream(defaultLink()), { transport: "websocket" });
}

function defaultLink() {
  return q.get("link") || `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/link`;
}

// The SharedArrayBuffer ring the worker blocks on in sab mode. Header (Int32): [0] write offset,
// [1] read offset, [2] closed. Data: CAP bytes.
function ring() {
  const CAP = 64 << 20;
  const sab = new SharedArrayBuffer(16 + CAP);
  const hdr = new Int32Array(sab, 0, 4), data = new Uint8Array(sab, 16);
  const pending = [];
  let draining = false;
  const push = () => {
    while (pending.length) {
      const b = pending[0];
      const w = Atomics.load(hdr, 0), r = Atomics.load(hdr, 1);
      const free = (r - w - 1 + CAP) % CAP;
      if (free === 0) break;
      const n = Math.min(free, b.length);
      const first = Math.min(n, CAP - w);
      data.set(b.subarray(0, first), w);
      if (n > first) data.set(b.subarray(first, n), 0);
      Atomics.store(hdr, 0, (w + n) % CAP);
      Atomics.notify(hdr, 0);
      if (n === b.length) pending.shift(); else pending[0] = b.subarray(n);
    }
    if (pending.length && !draining) {
      draining = true;
      Atomics.waitAsync(hdr, 1, Atomics.load(hdr, 1)).value.then(() => { draining = false; push(); });
    }
  };
  return {
    sab,
    feed(b) { pending.push(b); push(); },
    end() { Atomics.store(hdr, 2, 1); Atomics.notify(hdr, 0); },
  };
}

/** What the browser says about the WebRTC connection under `stream`, if there is one. */
async function rtcStats(stream) {
  if (!stream || !stream.pc) return null;
  try {
    const out = {};
    (await stream.pc.getStats()).forEach((r) => {
      if (r.type === "candidate-pair" && r.nominated) {
        Object.assign(out, { rtt_ms: r.currentRoundTripTime * 1000, pair_bytes_sent: r.bytesSent, pair_bytes_received: r.bytesReceived, pair_packets_sent: r.packetsSent, pair_packets_received: r.packetsReceived, requests_sent: r.requestsSent, responses_received: r.responsesReceived });
      }
      if (r.type === "transport") Object.assign(out, { transport_packets_sent: r.packetsSent, transport_packets_received: r.packetsReceived });
      if (r.type === "data-channel") Object.assign(out, { channel_messages_sent: r.messagesSent, channel_messages_received: r.messagesReceived, channel_bytes_sent: r.bytesSent, channel_bytes_received: r.bytesReceived });
    });
    return out;
  } catch (_) {
    return null;
  }
}

/**
 * Start the seat: the worker with the checked wasm, which makes its keys at once. Resolves to
 * {mode, keys, serve({args, onEvent, onRelease}) -> report}. `keys` holds the public halves (the
 * ML-DSA-87 key's SHA3-256, the Jorts public key). `serve` runs one session on the transport the
 * query names; `onRelease(request, data)` gets a chain-ordered seat's signed Release instruction.
 */
async function makeSeat({ onEvent }) {
  const jspi = typeof WebAssembly.Suspending === "function" && typeof WebAssembly.promising === "function";
  const mode = q.get("mode") || (jspi ? "jspi" : "sab");
  if (mode === "jspi" && !jspi) throw new Error("this browser has no JSPI; use mode=sab");
  if (mode === "sab" && !self.crossOriginIsolated) throw new Error("mode=sab needs a cross-origin-isolated page (COOP/COEP)");
  const wasm = await fetchChecked("pqtlsn_seat.wasm");
  window.seatEvents.push({ event: "wasm", sha256: manifest.files["pqtlsn_seat.wasm"], bytes: wasm.byteLength, mode, user_agent: navigator.userAgent });
  const worker = new Worker(blobUrl(await fetchChecked("worker.js")));
  let handlers = { onEvent, onRelease: null, report: null, fail: null, stream: null };
  let keysReady, keysFailed;
  const keys = new Promise((res, rej) => { keysReady = res; keysFailed = rej; });
  worker.onmessage = (e) => {
    const m = e.data;
    const h = handlers;
    if (m.type === "keys") keysReady(m.keys);
    else if (m.type === "create-seat") h.created && h.created(m.result);
    else if (m.type === "send") h.stream && h.stream.send(new Uint8Array(m.bytes));
    else if (m.type === "close") {
      // What the connection carried, read before it hangs up.
      if (h.stream) rtcStats(h.stream).then((st) => { if (st) window.seatEvents.push({ event: "rtc-stats", ...st }); h.stream.close(); });
    } else if (m.type === "event") h.onEvent(m.event);
    else if (m.type === "release") h.onRelease ? h.onRelease(m.request, m.data) : h.onEvent({ event: "log", line: "a release with nowhere to post it" });
    else if (m.type === "report") { worker.terminate(); h.report && h.report(m.report); }
    else if (m.type === "error") { worker.terminate(); keysFailed(new Error(m.error)); h.fail && h.fail(new Error(m.error)); }
  };
  worker.postMessage({ type: "init", mode, wasm }, [wasm]);

  // `direct`: the prover's registration (hex); default the fragment's direct=, else the bridge.
  // `relay`: the session id and ticket (hex) when `direct` names a relay; default the fragment's.
  async function serve({ args, onEvent: ev, onRelease, direct = directParam, relay = relayParam }) {
    handlers.onEvent = ev || onEvent;
    handlers.onRelease = onRelease || null;
    $("config").textContent = `mode ${mode}, ${direct ? "the prover's registration" : "link " + defaultLink()}${args ? ", " + args.replace(/\n/g, ", ") : ""}`;
    // The worker owns a WebSocket itself under JSPI; every other transport is the page's.
    const pageOwns = mode === "sab" || direct;
    const r = mode === "sab" ? ring() : null;
    if (pageOwns) {
      const t = performance.now();
      handlers.stream = await openStream(direct);
      window.seatEvents.push({ event: "transport-open", transport: handlers.stream.transport, ms: +(performance.now() - t).toFixed(1) });
      if (relay) {
        if (!direct) throw new Error("relay= needs direct= (the relay's registration)");
        const b = registrationBytes(relay.trim());
        if (b.length !== 64) throw new Error("relay= is the session id and the ticket: 64 bytes in hex");
        const t2 = performance.now();
        await (await load("relay.js")).joinRelay(handlers.stream, b.subarray(0, 32), b.subarray(32));
        window.seatEvents.push({ event: "relay-joined", ms: +(performance.now() - t2).toFixed(1) });
      }
    }
    const done = new Promise((resolve, reject) => { handlers.report = resolve; handlers.fail = reject; });
    worker.postMessage({ type: "serve", link: pageOwns ? null : defaultLink(), args, sab: r && r.sab });
    const stream = handlers.stream;
    if (stream) {
      const feed = r ? r.feed : (b) => worker.postMessage({ type: "bytes", bytes: b }, [b.buffer]);
      const end = r ? r.end : () => worker.postMessage({ type: "closed" });
      for (const b of stream.queue.splice(0)) feed(b);
      stream.onbytes = feed;
      stream.onclose = end;
    }
    return done;
  }
  /** CreateSeat data and address digest for this seat's key: {data: hex, digest: hex}. */
  function createSeatData(owner, genesis, expiry) {
    return new Promise((res) => { handlers.created = res; worker.postMessage({ type: "create-seat", owner, genesis, expiry }); });
  }
  return { mode, keys: await keys, serve, createSeatData };
}
window.seatMake = makeSeat;


function showEvent(ev) {
  window.seatEvents.push(ev);
  if (ev.event === "phase") { row(ev); status(`phase ${ev.name} done`); }
  if (ev.event === "keys") {
    post({ keys: ev });
    status(`keys made (Jorts ${ev.jorts_keygen_ms} ms); waiting for the prover`);
  }
}

async function main() {
  $("wasm-hash").textContent = manifest.files["pqtlsn_seat.wasm"];
  $("commit").textContent = manifest.commit;
  // A chain-ordered session is started from its form (chain.js); a relayed one, named by its
  // prover's registration (#direct=) or a bridge (link=), at once.
  if (q.get("chain") === "1" || (!directParam && !q.has("link"))) {
    const chain = await load("chain.js");
    return chain.start({ makeSeat, showEvent, status, finish, load, q, direct: directParam, $ });
  }
  const args = [...q.getAll("server").map((s) => `server=${s}`), ...q.getAll("engine").map((e) => `engine=${e}`)].join("\n");
  status("starting");
  const seat = await makeSeat({ onEvent: showEvent });
  const report = await seat.serve({ args });
  $("report").textContent = JSON.stringify(report, null, 2);
  status(report.ok ? (report.signed ? "signed" : "session ended, nothing signed") : "failed: " + report.error);
  finish(report);
}

main().catch((err) => {
  status("error: " + err);
  finish({ ok: false, error: String(err) });
});
