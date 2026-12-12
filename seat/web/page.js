// The page of the seat. Everything it runs besides this file is checked against the manifest in
// index.html (which loads this file with subresource integrity): the worker, the transport
// modules and the wasm are fetched from this origin, their SHA-256 compared with the manifest's,
// and only then run (the worker and modules from blob: URLs of exactly the checked bytes).
//
// In the fragment (never sent to any server; the link is a secret: its ticket admits the seat,
// crates/pqtlsn-transport/src/registration.rs `Link`), each at most once, the transports tried in
// the order they come (wss.js `fragmentLink`):
//   direct=<hex>               the prover's registration (86 or 98 bytes): its WebTransport
//                              endpoint's address, the ticket and the certificate hashes (wt.js).
//   wss=<url>                  its wss listener, wss://<host>[:port][/prefix]/pqtlsn/<ticket>: at the
//                              prover's IP address, or a name behind its own web server or tunnel
//                              (wss.js); beside direct=, for the same ticket.
//   relay=<hex>                with direct= or wss= naming a relay (`pqtlsn relay`): the session id
//                              (32 bytes) and ticket (32 bytes) of the prover behind it, which the
//                              page sends the relay first (relay.js); the relay then splices this
//                              stream to that prover. A secret for this seat as the registration is.
//   prover_direct=, prover_wss= beside relay=: the prover's own endpoint (its router mapped a port
//                              for it), tried before the relay.
// direct= or wss= in the query is refused: the query goes to whoever serves the page.
// Parameters in the query:
//   chain=1                    a deferred-release session for a request account (chain.js); this is also what the page
//                              offers when neither #direct= nor link= names a session
//   link=ws://host:port/link   a session through a WebSocket bridge to the prover
//   mode=jspi|sab              how the worker blocks (default: jspi where available)
//   transport=webtransport|wss only this one of the fragment's transports (no fallback)
//   server=<name>              a server name this seat attests (repeatable; default any)
//   engine=asymmetric|authenticated (repeatable; default both)
//   report=1                   POST what was measured to this origin's /result (the local runner)
"use strict";

const q = new URLSearchParams(location.search);
const fragment = new URLSearchParams(location.hash.slice(1));
for (const k of ["direct", "wss"]) if (q.has(k)) throw new Error(`${k}= goes in the fragment (#${k}=...), never the query: the query reaches the page's server`);
/** Whether the fragment names a way to the prover (a link: wss.js `fragmentLink`). */
const fragmentNamesLink = ["direct", "wss", "relay"].some((k) => fragment.has(k));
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
  if (!/^([0-9a-f]{2})+$/i.test(h)) throw new Error("relay= must be hex");
  return Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
}

/** The fragment's link ({direct?, wss?, wssFirst?, relay?}, wss.js `fragmentLink`), or null. */
async function pageLink() {
  return fragmentNamesLink ? (await load("wss.js")).fragmentLink(fragment) : null;
}

/** Open the stream to the prover: over the transports `link` names ({direct, wss, wssFirst}), in its
 * order and within transport=, the next tried when one fails; without a link, the bridge.
 * Resolves to the stream with `.transport` naming what carries it. */
async function openStream(link) {
  if (!link) return Object.assign(await wsStream(defaultLink()), { transport: "websocket" });
  const only = q.get("transport");
  if (only && only !== "webtransport" && only !== "wss") throw new Error("transport= is webtransport or wss");
  const named = { webtransport: !!link.direct, wss: !!link.wss };
  if (only && !named[only]) throw new Error(`transport=${only}: the link names no ${only === "wss" ? "wss= URL" : "registration (direct=)"}`);
  const wt = await load("wt.js");
  let tries = (link.wssFirst ? ["wss", "webtransport"] : ["webtransport", "wss"]).filter((t) => named[t] && (!only || only === t));
  // A browser without WebTransport takes the other transport when there is one.
  if (!wt.available() && tries.length > 1) tries = tries.filter((t) => t !== "webtransport");
  let failed;
  for (const t of tries) {
    try {
      if (t === "webtransport") return Object.assign(await wt.dialWebTransport(wt.decodeRegistration(registrationBytes(link.direct))), { transport: t });
      return Object.assign(await (await load("wss.js")).dialWss(link.wss), { transport: t });
    } catch (e) {
      window.seatEvents.push({ event: `${t}-failed`, error: String(e) });
      failed = e;
    }
  }
  throw failed;
}

function defaultLink() {
  return q.get("link") || `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/link`;
}

/** What the browser says about the WebTransport session under `stream`, if there is one. */
async function transportStats(stream) {
  if (!stream || !stream.wt || typeof stream.wt.getStats !== "function") return null;
  try {
    const st = await stream.wt.getStats();
    const out = {};
    for (const k of ["bytesSent", "bytesReceived", "packetsSent", "packetsReceived", "packetsLost", "smoothedRtt", "minRtt"]) if (st[k] !== undefined) out[k] = st[k];
    return out;
  } catch (_) {
    return null;
  }
}

/** How the worker blocks: JSPI where the browser has it, else a SharedArrayBuffer (sab). */
function blockingMode() {
  const jspi = typeof WebAssembly.Suspending === "function" && typeof WebAssembly.promising === "function";
  const mode = q.get("mode") || (jspi ? "jspi" : "sab");
  if (mode === "jspi" && !jspi) throw new Error("this browser has no JSPI; use mode=sab");
  if (mode === "sab" && !self.crossOriginIsolated) throw new Error("mode=sab needs a cross-origin-isolated page (COOP/COEP)");
  return mode;
}

/**
 * Release what the seats of earlier tabs endorsed: every `releases-*.journal` in this page's
 * origin-private file system that no open tab holds (worker.js writes them, one per seat, before
 * each endorsement is signed), each handed to a worker of its own (wasm `seat_recover`), which
 * waits for the commitments still due and hands `onRelease(request, data)` the releases they owe.
 * A journal with nothing left to owe is deleted (its masked secrets open committed responses).
 * `args` are the chain arguments (rpc=, program=, genesis=). Resolves to one report per journal.
 */
async function recoverJournals({ args, onEvent, onRelease, except }) {
  if (!navigator.storage || !navigator.storage.getDirectory) return [];
  const dir = await navigator.storage.getDirectory();
  const reports = [];
  const pending = [];
  for await (const [name, handle] of dir.entries()) {
    if (handle.kind !== "file" || !/^releases-[0-9a-f]{32}\.journal$/.test(name) || name === except) continue;
    let text;
    // A journal an open tab's worker holds is that tab's to release.
    try { text = await (await handle.getFile()).text(); } catch (e) { reports.push({ journal: name, ok: false, error: `held: ${e.message || e}` }); continue; }
    pending.push((async () => {
      const mode = blockingMode();
      const wasm = await fetchChecked("pqtlsn_seat.wasm");
      const worker = new Worker(blobUrl(await fetchChecked("worker.js")));
      const report = await new Promise((res, rej) => {
        worker.onmessage = (e) => {
          const m = e.data;
          if (m.type === "event") onEvent(m.event);
          else if (m.type === "release") onRelease(m.request, m.data);
          else if (m.type === "recovered") res(m.report);
          else if (m.type === "error") rej(new Error(m.error));
        };
        worker.postMessage({ type: "init", mode, wasm }, [wasm]);
        worker.postMessage({ type: "recover", args, journal: text });
      }).finally(() => worker.terminate());
      if (report.ok && report.done) await dir.removeEntry(name);
      reports.push({ journal: name, ...report });
    })().catch((e) => reports.push({ journal: name, ok: false, error: String(e.message || e) })));
  }
  await Promise.all(pending);
  return reports;
}

/**
 * Start the seat: the worker with the checked wasm, which makes its keys at once. Resolves to
 * {mode, keys, serve({args, onEvent, onRelease, journal}) -> report, stop()}. `keys` holds the public
 * halves (the ML-DSA-87 key's SHA3-256, the Jorts public key). `serve` runs one session on the
 * transport the query names, and may be called again once it resolved (the keys stay in the
 * worker, each session endorsing with the next leaf of the Jorts key); `stop` ends the worker
 * and the keys with it. `onRelease(request, data)` gets a deferred-release seat's signed
 * Release instruction; `journal` (the seat account's address, hex) names the seat whose release
 * journal the worker keeps, which a chain-ordered session needs.
 */
async function makeSeat({ onEvent }) {
  const mode = blockingMode();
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
      if (h.stream) transportStats(h.stream).then((st) => { if (st) window.seatEvents.push({ event: "transport-stats", ...st }); h.stream.close(); });
    } else if (m.type === "event") h.onEvent(m.event);
    else if (m.type === "release") h.onRelease ? h.onRelease(m.request, m.data) : h.onEvent({ event: "log", line: "a release with nowhere to post it" });
    // The worker outlives a session: its seat's keys are in it, and the seat serves again on a new link.
    else if (m.type === "report") h.report && h.report(m.report);
    else if (m.type === "error") { worker.terminate(); keysFailed(new Error(m.error)); h.fail && h.fail(new Error(m.error)); }
  };
  worker.postMessage({ type: "init", mode, wasm }, [wasm]);

  // `link`: how to reach the prover ({direct?, wss?, wssFirst?, relay?, prover?}, wss.js
  // `fragmentLink`; `relay` when the endpoint is a relay's, `prover` the prover's own endpoint tried
  // first); default the fragment's, else the bridge.
  async function serve({ args, onEvent: ev, onRelease, journal, link }) {
    if (link === undefined) link = await pageLink();
    let relay = link && link.relay;
    handlers.onEvent = ev || onEvent;
    handlers.onRelease = onRelease || null;
    $("config").textContent = `mode ${mode}, ${link ? "the prover's link" : "link " + defaultLink()}${args ? ", " + args.replace(/\n/g, ", ") : ""}`;
    // The worker owns a WebSocket itself under JSPI; every other transport is the page's.
    const pageOwns = mode === "sab" || !!link;
    const r = mode === "sab" ? (await load("ring.js")).ring() : null;
    if (pageOwns) {
      const t = performance.now();
      handlers.stream = null;
      if (link.prover) {
        try {
          handlers.stream = await openStream(link.prover);
          relay = null;
        } catch (e) {
          window.seatEvents.push({ event: "prover-endpoint-failed", error: String(e) });
        }
      }
      handlers.stream ||= await openStream(link);
      window.seatEvents.push({ event: "transport-open", transport: handlers.stream.transport, ms: +(performance.now() - t).toFixed(1) });
      if (relay) {
        const b = registrationBytes(relay);
        const t2 = performance.now();
        await (await load("relay.js")).joinRelay(handlers.stream, b.subarray(0, 32), b.subarray(32));
        window.seatEvents.push({ event: "relay-joined", ms: +(performance.now() - t2).toFixed(1) });
      }
    }
    const done = new Promise((resolve, reject) => { handlers.report = resolve; handlers.fail = reject; });
    // The carried link the seat is reached over, for the notary's table (`pqtlsn_wire::table::Transport`):
    // a relay, WebTransport, or a WebSocket (wss, or the worker's own socket to the link).
    const carried = relay ? "relay" : pageOwns && handlers.stream.transport === "webtransport" ? "webtransport" : "wss";
    args = [args, `transport=${carried}`].filter(Boolean).join("\n");
    worker.postMessage({ type: "serve", link: pageOwns ? null : defaultLink(), args, sab: r && r.sab, journal });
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
  /** CreateSeat data but its last byte (the seat address's bump, which chain.js appends) and the
   *  address digest for this seat's key: {data: hex, digest: hex}. */
  function createSeatData(owner, genesis, expiry) {
    return new Promise((res) => { handlers.created = res; worker.postMessage({ type: "create-seat", owner, genesis, expiry }); });
  }
  return { mode, keys: await keys, serve, createSeatData, stop: () => worker.terminate() };
}
window.seatMake = makeSeat;
window.seatRecover = recoverJournals;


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
  // A deferred-release session is started from its form (chain.js), the fragment's link filled in;
  // one named by its prover's link (#direct=, #wss=) or a bridge (link=), at once.
  if (q.get("chain") === "1" || (!fragmentNamesLink && !q.has("link"))) {
    const chain = await load("chain.js");
    return chain.start({ makeSeat, recoverJournals, showEvent, status, finish, load, q, direct: fragmentNamesLink ? location.hash.slice(1) : null, $ });
  }
  const args = [...q.getAll("server").map((s) => `server=${s}`), ...q.getAll("engine").map((e) => `engine=${e}`)].join("\n");
  status("starting");
  const seat = await makeSeat({ onEvent: showEvent });
  const report = await seat.serve({ args });
  seat.stop();
  $("report").textContent = JSON.stringify(report, null, 2);
  status(report.ok ? (report.signed ? "signed" : "session ended, nothing signed") : "failed: " + report.error);
  finish(report);
}

main().catch((err) => {
  status("error: " + err);
  finish({ ok: false, error: String(err) });
});
