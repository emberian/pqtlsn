// The seat's protocol worker: runs pqtlsn_seat.wasm and supplies its `pqtlsn_host` imports
// (crates/pqtlsn-host). The engine blocks in `link_recv`; two ways to block in a browser:
//
// * "jspi" (JavaScript Promise Integration: Chrome 137+, Firefox 153+): `link_recv` is a
//   suspending import, the worker owns the WebSocket, and no isolation headers are needed.
// * "sab": the page owns the WebSocket and fills a SharedArrayBuffer ring; `link_recv` blocks in
//   `Atomics.wait`. Needs a cross-origin-isolated page (COOP/COEP).
//
// Messages to the page: {type:"event", event} for every line the seat logs, annotated with the
// link's byte counters, the WASM memory size and the time; {type:"report", report} at the end;
// {type:"send", bytes} (sab mode) for bytes to put on the WebSocket; {type:"error", error}.
"use strict";

const dec = new TextDecoder();
const enc = new TextEncoder();
let memory = null;
const counters = { sent: 0, recv: 0 };
const t0 = performance.now();

function view(ptr, len) {
  return new Uint8Array(memory.buffer, ptr, len);
}

function annotate(event) {
  return Object.assign(event, {
    t_ms: +(performance.now() - t0).toFixed(1),
    link_sent_bytes: counters.sent,
    link_recv_bytes: counters.recv,
    wasm_memory_bytes: memory ? memory.buffer.byteLength : 0,
  });
}

// --- jspi: the worker's own WebSocket ---------------------------------------------------------
function jspiLink(url) {
  const queue = [];
  let head = 0; // offset into queue[0]
  let closed = false;
  let waiter = null;
  const wake = () => { if (waiter) { const w = waiter; waiter = null; w(); } };
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  const opened = new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error("websocket failed: " + url)); });
  ws.onmessage = (e) => { queue.push(new Uint8Array(e.data)); wake(); };
  ws.onclose = () => { closed = true; wake(); };
  function take(ptr, cap) {
    let n = 0;
    const dst = view(ptr, cap);
    while (n < cap && queue.length) {
      const q = queue[0];
      const k = Math.min(cap - n, q.length - head);
      dst.set(q.subarray(head, head + k), n);
      n += k; head += k;
      if (head === q.length) { queue.shift(); head = 0; }
    }
    counters.recv += n;
    return n;
  }
  const recv = (id, ptr, cap, timeout) => {
    if (queue.length) return take(ptr, cap);
    if (closed) return 0;
    // Nothing yet: suspend the engine until bytes, a close or the timeout.
    return new Promise((res) => {
      const timer = setTimeout(() => { if (waiter === done) waiter = null; res(-1); }, timeout);
      const done = () => { clearTimeout(timer); res(queue.length ? take(ptr, cap) : (closed ? 0 : -1)); };
      waiter = done;
    });
  };
  return {
    opened,
    recv: new WebAssembly.Suspending(recv),
    send(bytes) { if (closed || ws.readyState !== 1) return false; ws.send(bytes); return true; },
    close() { closed = true; try { ws.close(); } catch (_) {} },
  };
}

// --- sab: a ring the page fills ----------------------------------------------------------------
// Header (Int32): [0] write offset, [1] read offset, [2] closed by the page. Data: CAP bytes.
function sabLink(sab) {
  const hdr = new Int32Array(sab, 0, 4);
  const data = new Uint8Array(sab, 16);
  const CAP = data.length;
  let closed = false;
  function take(ptr, cap) {
    const w = Atomics.load(hdr, 0), r = Atomics.load(hdr, 1);
    const avail = (w - r + CAP) % CAP;
    const n = Math.min(cap, avail);
    const first = Math.min(n, CAP - r);
    const dst = view(ptr, n);
    dst.set(data.subarray(r, r + first), 0);
    if (n > first) dst.set(data.subarray(0, n - first), first);
    Atomics.store(hdr, 1, (r + n) % CAP);
    Atomics.notify(hdr, 1);
    counters.recv += n;
    return n;
  }
  const recv = (id, ptr, cap, timeout) => {
    const w = Atomics.load(hdr, 0);
    if (w !== Atomics.load(hdr, 1)) return take(ptr, cap);
    if (Atomics.load(hdr, 2)) return 0;
    Atomics.wait(hdr, 0, w, timeout);
    if (Atomics.load(hdr, 0) !== Atomics.load(hdr, 1)) return take(ptr, cap);
    return Atomics.load(hdr, 2) ? 0 : -1;
  };
  return {
    opened: Promise.resolve(),
    recv,
    send(bytes) { if (closed || Atomics.load(hdr, 2)) return false; postMessage({ type: "send", bytes }, [bytes.buffer]); return true; },
    close() { if (!closed) { closed = true; postMessage({ type: "close" }); } },
  };
}

async function run(msg) {
  const link = msg.mode === "sab" ? sabLink(msg.sab) : jspiLink(msg.link);
  const imports = {
    pqtlsn_host: {
      now_ms: () => performance.now(),
      unix_ms: () => Date.now(),
      random: (ptr, len) => {
        for (let o = 0; o < len; o += 65536) crypto.getRandomValues(view(ptr + o, Math.min(65536, len - o)));
      },
      link_send: (id, ptr, len) => {
        const ok = link.send(view(ptr, len).slice());
        if (ok) counters.sent += len;
        return ok ? 0 : -1;
      },
      link_recv: link.recv,
      link_close: () => link.close(),
      log: (ptr, len) => {
        const line = dec.decode(view(ptr, len));
        let event;
        try { event = JSON.parse(line); } catch (_) { event = { event: "log", line }; }
        postMessage({ type: "event", event: annotate(event) });
      },
    },
  };
  const module = await WebAssembly.compile(msg.wasm);
  const instance = await WebAssembly.instantiate(module, imports);
  memory = instance.exports.memory;
  await link.opened;
  postMessage({ type: "event", event: annotate({ event: "link-open", mode: msg.mode }) });
  const args = enc.encode(msg.args || "");
  const ptr = instance.exports.seat_alloc(args.length);
  view(ptr, args.length).set(args);
  const serve = msg.mode === "sab" ? instance.exports.seat_serve : WebAssembly.promising(instance.exports.seat_serve);
  const t = performance.now();
  const len = await serve(0, ptr, args.length);
  const wall = performance.now() - t;
  const report = JSON.parse(dec.decode(view(instance.exports.seat_report(), len)));
  instance.exports.seat_free(ptr, args.length);
  link.close();
  postMessage({ type: "report", report: annotate(Object.assign(report, { serve_wall_ms: +wall.toFixed(1) })) });
}

onmessage = (e) => {
  if (e.data && e.data.type === "start") {
    run(e.data).catch((err) => postMessage({ type: "error", error: `${err}\n${(err && err.stack) || ""}` }));
  }
};
