// The page of the seat: checks and shows the hash of the code it runs, starts the protocol worker
// with exactly those bytes, and (sab mode) carries the WebSocket for it. Parameters in the query:
//   link=ws://host:port/link   the prover's bridge (default: this host's /link)
//   mode=jspi|sab              how the worker blocks (default: jspi where available)
//   server=<name>              a server name this seat attests (repeatable; default any)
//   engine=asymmetric|authenticated (repeatable; default both)
"use strict";

const q = new URLSearchParams(location.search);
const $ = (id) => document.getElementById(id);
window.seatEvents = [];
window.seatDone = false;
window.seatResult = null;

function hex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

function status(s) { $("status").textContent = s; }

// The bridge keeps what the seat measured when no driver reads the page (a browser run by hand).
function finish(result) {
  window.seatResult = result;
  window.seatDone = true;
  fetch("/result", { method: "POST", body: JSON.stringify({ result, events: window.seatEvents, user_agent: navigator.userAgent }) }).catch(() => {});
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

async function main() {
  const jspi = typeof WebAssembly.Suspending === "function" && typeof WebAssembly.promising === "function";
  const mode = q.get("mode") || (jspi ? "jspi" : "sab");
  if (mode === "jspi" && !jspi) throw new Error("this browser has no JSPI; use mode=sab");
  if (mode === "sab" && !self.crossOriginIsolated) throw new Error("mode=sab needs a cross-origin-isolated page (COOP/COEP)");
  const link = q.get("link") || `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/link`;
  const args = [...q.getAll("server").map((s) => `server=${s}`), ...q.getAll("engine").map((e) => `engine=${e}`)].join("\n");
  $("config").textContent = `mode ${mode}, link ${link}${args ? ", " + args.replace(/\n/g, ", ") : ""}`;

  const wasm = await (await fetch("pqtlsn_seat.wasm", { cache: "no-store" })).arrayBuffer();
  const sha = hex(await crypto.subtle.digest("SHA-256", wasm));
  $("wasm-hash").textContent = sha;
  window.seatEvents.push({ event: "wasm", sha256: sha, bytes: wasm.byteLength, mode, user_agent: navigator.userAgent });

  const worker = new Worker("worker.js");
  let sab = null, ws = null;
  if (mode === "sab") {
    const CAP = 64 << 20;
    sab = new SharedArrayBuffer(16 + CAP);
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
    ws = new WebSocket(link);
    ws.binaryType = "arraybuffer";
    ws.onmessage = (e) => { pending.push(new Uint8Array(e.data)); push(); };
    ws.onclose = () => { Atomics.store(hdr, 2, 1); Atomics.notify(hdr, 0); };
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error("websocket failed: " + link)); });
  }
  worker.onmessage = (e) => {
    const m = e.data;
    if (m.type === "send") ws && ws.readyState === 1 && ws.send(m.bytes);
    else if (m.type === "close") ws && ws.close();
    else if (m.type === "event") {
      window.seatEvents.push(m.event);
      if (m.event.event === "phase") { row(m.event); status(`phase ${m.event.name} done`); }
      if (m.event.event === "keys") fetch("/result", { method: "POST", body: JSON.stringify({ keys: m.event }) }).catch(() => {});
      if (m.event.event === "keys") status(`keys made (Jorts ${m.event.jorts_keygen_ms} ms); waiting for the prover`);
    } else if (m.type === "report") {
      $("report").textContent = JSON.stringify(m.report, null, 2);
      status(m.report.ok ? (m.report.signed ? "signed" : "session ended, nothing signed") : "failed: " + m.report.error);
      finish(m.report);
    } else if (m.type === "error") {
      status("error: " + m.error);
      finish({ ok: false, error: m.error });
    }
  };
  worker.postMessage({ type: "start", mode, link, args, sab, wasm }, [wasm]);
  status("worker started");
}

main().catch((err) => {
  status("error: " + err);
  finish({ ok: false, error: String(err) });
});
