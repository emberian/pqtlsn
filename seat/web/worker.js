// The seat's protocol worker: runs pqtlsn_seat.wasm and supplies its `pqtlsn_host` imports
// (crates/pqtlsn-host). The engine blocks in `link_recv`; two ways to block in a browser:
//
// * "jspi" (JavaScript Promise Integration: Chrome 137+, Firefox 153+): `link_recv` is a
//   suspending import and no isolation headers are needed. The worker owns the WebSocket, or, for
//   a link the page opened (a WebTransport session to the prover, or a relay's stream),
//   the page posts the bytes here ({type:"bytes"}, {type:"closed"}) and takes ours ({type:"send"}).
// * "sab": the page owns the WebSocket and fills a SharedArrayBuffer ring; `link_recv` blocks in
//   `Atomics.wait`. Needs a cross-origin-isolated page (COOP/COEP).
//
// Messages from the page: {type:"init", mode, wasm}; {type:"serve", link, args, sab, journal};
// {type:"create-seat", owner, genesis, expiry}; {type:"bytes"} / {type:"closed"} (a page-owned link);
// {type:"recover", args, journal} (release what an earlier tab's seat endorsed, from its journal's text).
// Messages to the page: {type:"keys", keys} after init; {type:"event", event} for every line the
// seat logs, annotated with the link's byte counters, the WASM memory size and the time;
// {type:"report", report} at the end; {type:"send", bytes} / {type:"close"} for a page-owned link;
// {type:"release", request, data} (a deferred-release seat's Release instruction to sign and send);
// {type:"create-seat", result}; {type:"recovered", report}; {type:"error", error}.
//
// The release journal: before the seat signs an endorsement it hands this worker the session's
// line (its release token and masked secret among it: pqtlsn_sol_seat::release_key::Journaled), and
// the worker appends it to `releases-<seat hex, 32 digits>.journal` in the page's origin-private file
// system and flushes it (a FileSystemSyncAccessHandle, which a dedicated worker writes
// synchronously, so the line is on disk before the import returns and the signature exists). A
// page opened again reads the journals of seats of closed tabs and releases what they owe
// (page.js recoverJournals). Without the journal the seat serves no chain-ordered session.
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

// --- jspi: received bytes queue here; `link_recv` suspends until some arrive ----------------------
function jspiQueue() {
  const queue = [];
  let head = 0; // offset into queue[0]
  let closed = false;
  let waiter = null;
  const wake = () => { if (waiter) { const w = waiter; waiter = null; w(); } };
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
    recv,
    feed(bytes) { if (bytes.length) { queue.push(bytes); wake(); } },
    end() { closed = true; wake(); },
    get closed() { return closed; },
  };
}

// The worker's own WebSocket.
function wsLink(url) {
  const q = jspiQueue();
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  const opened = new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error("websocket failed: " + url)); });
  ws.onmessage = (e) => q.feed(new Uint8Array(e.data));
  ws.onclose = () => q.end();
  return {
    opened,
    recv: q.recv,
    send(bytes) { if (q.closed || ws.readyState !== 1) return false; ws.send(bytes); return true; },
    close() { q.end(); try { ws.close(); } catch (_) {} },
  };
}

// A transport the page owns: bytes arrive as messages from the page, into `q`, the queue made when
// the page asked for the session ("serve"): the prover may speak first, before the worker has
// opened the journal and the link, and its bytes wait there.
let pageQueue = null;
function pageLink(q) {
  return {
    opened: Promise.resolve(),
    recv: q.recv,
    send(bytes) { if (q.closed) return false; postMessage({ type: "send", bytes }, [bytes.buffer]); return true; },
    close() { if (!q.closed) { q.end(); postMessage({ type: "close" }); } },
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

// --- the instance -------------------------------------------------------------------------------
// "init" {mode, wasm}: instantiate and make the keys (posts {type:"keys"}); "serve" {link, args, sab}:
// serve one session on the transport the message names (posts {type:"report"}).
let link = null;
let instance = null;
let journal = null; // {seat, handle}: this seat's release journal, open while the worker lives
let initMode = null;
let lastBody = null; // the body of the last http_post, until http_take
const hostErrors = [];

// A public RPC endpoint answers 429 to a polling seat (api.devnet.solana.com does: found on devnet,
// 2026-12-10). Such an answer is asked again after its Retry-After, else after 0.5 s doubling to
// 8 s, for up to about 40 s; every call the seat makes is a read.
//
// An endpoint is the visitor's choice, not the project's, and may be hostile: each attempt has a
// deadline (RPC_DEADLINE_MS, the native seat's read timeout) and its body a cap (RPC_MAX_BYTES:
// the largest account the seat reads is a request account, at most 10 KiB of data since a program
// creates no larger one in a call, about 14 KiB in base64), counted as the bytes arrive, so an
// endpoint that never finishes or streams without end fails the call instead of holding the seat
// past its session timeout or filling the tab's memory.
const RPC_DEADLINE_MS = 20000;
const RPC_MAX_BYTES = 64 * 1024;
const tooManyWait = (retryAfter, backoff) => {
  const s = Number.parseInt(retryAfter || "", 10);
  return Number.isFinite(s) ? Math.min(s, 10) * 1000 : backoff;
};
/** One POST of `body` to `url`: {status, text}, or a rejection when an attempt passes `deadlineMs`
 *  or its body passes `maxBytes`. A 429 is asked again as above. */
async function boundedPost(url, body, deadlineMs, maxBytes, fetchImpl = fetch) {
  for (let backoff = 500, waited = 0; ; backoff = Math.min(backoff * 2, 8000)) {
    const abort = new AbortController();
    let late = null;
    const timer = setTimeout(() => { late = new Error(`no answer within ${deadlineMs / 1000} s`); abort.abort(late); }, deadlineMs);
    try {
      const r = await fetchImpl(url, { method: "POST", headers: { "Content-Type": "application/json" }, body, signal: abort.signal });
      if (r.status === 429 && waited < 40000) {
        abort.abort();
        const w = tooManyWait(r.headers.get("retry-after"), backoff);
        clearTimeout(timer);
        await new Promise((res) => setTimeout(res, w));
        waited += w;
        continue;
      }
      const declared = Number(r.headers.get("content-length"));
      if (declared > maxBytes) { abort.abort(); throw new Error(`a body of ${declared} bytes, over ${maxBytes}`); }
      const parts = [];
      let n = 0;
      const reader = r.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        n += value.length;
        if (n > maxBytes) { abort.abort(); throw new Error(`a body over ${maxBytes} bytes`); }
        parts.push(value);
      }
      const all = new Uint8Array(n);
      let o = 0;
      for (const x of parts) { all.set(x, o); o += x.length; }
      return { status: r.status, text: new TextDecoder().decode(all) };
    } catch (e) {
      throw late || e;
    } finally {
      clearTimeout(timer);
    }
  }
}
const rpcPostAsync = (url, body) => boundedPost(url, body, RPC_DEADLINE_MS, RPC_MAX_BYTES);

// Under sab the instance cannot wait for a promise: the call runs in a helper worker (the same
// boundedPost) and this worker blocks on a SharedArrayBuffer for its answer, no longer than every
// attempt's deadline and the 429 waits together. Header (Int32): [0] state (0 waiting, 1 answered,
// 2 failed), [1] HTTP status, [2] body length; then the body, or the error's words.
const RPC_HELPER = `"use strict";
const tooManyWait = ${tooManyWait};
${boundedPost}
let buf = null;
onmessage = async (e) => {
  if (e.data.buf) { buf = e.data.buf; postMessage("ready"); return; }
  const hdr = new Int32Array(buf, 0, 4), out = new Uint8Array(buf, 16);
  try {
    const r = await boundedPost(e.data.url, e.data.body, ${RPC_DEADLINE_MS}, ${RPC_MAX_BYTES});
    const b = new TextEncoder().encode(r.text);
    out.set(b);
    Atomics.store(hdr, 1, r.status); Atomics.store(hdr, 2, b.length); Atomics.store(hdr, 0, 1);
  } catch (err) {
    const b = new TextEncoder().encode(String(err && err.message || err)).subarray(0, 256);
    out.set(b);
    Atomics.store(hdr, 2, b.length); Atomics.store(hdr, 0, 2);
  }
  Atomics.notify(hdr, 0);
};`;
let rpcHelper = null;
async function startRpcHelper() {
  const buf = new SharedArrayBuffer(16 + RPC_MAX_BYTES);
  const w = new Worker(URL.createObjectURL(new Blob([RPC_HELPER], { type: "text/javascript" })));
  await new Promise((res, rej) => { w.onmessage = res; w.onerror = rej; w.postMessage({ buf }); });
  rpcHelper = { w, buf, hdr: new Int32Array(buf, 0, 4) };
}
function rpcPostSync(url, body) {
  // Replaced after a stuck call, its successor cannot start while the session blocks this worker.
  if (!rpcHelper) throw new Error("an earlier RPC call never ended: no more calls this session");
  const { w, buf, hdr } = rpcHelper;
  Atomics.store(hdr, 0, 0);
  w.postMessage({ url, body });
  // Every attempt's deadline and the 429 waits, and a little more for the helper itself.
  const limit = 6 * RPC_DEADLINE_MS + 45000;
  if (Atomics.wait(hdr, 0, 0, limit) === "timed-out") {
    // The helper is stuck in a call it cannot end: replace it, so a late answer lands nowhere.
    w.terminate();
    rpcHelper = null;
    throw new Error(`no answer within ${limit / 1000} s`);
  }
  const words = dec.decode(new Uint8Array(buf, 16, Atomics.load(hdr, 2)).slice());
  if (Atomics.load(hdr, 0) === 2) throw new Error(words);
  return { status: Atomics.load(hdr, 1), text: words };
}
function tookRpc(url, r) {
  if (r.status !== 200) { hostErrors.push(`${url}: HTTP ${r.status}`); return -1; }
  lastBody = enc.encode(r.text);
  return lastBody.length;
}

async function init(msg) {
  // Under JSPI an import that waits returns a promise and the engine suspends; under sab it blocks.
  initMode = msg.mode;
  const wait = (f) => (msg.mode === "sab" ? f : new WebAssembly.Suspending(f));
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
      link_recv: wait((id, ptr, cap, timeout) => link.recv(id, ptr, cap, timeout)),
      link_close: () => link.close(),
      log: (ptr, len) => {
        const line = dec.decode(view(ptr, len));
        let event;
        try { event = JSON.parse(line); } catch (_) { event = { event: "log", line }; }
        postMessage({ type: "event", event: annotate(event) });
      },
      sleep_ms: msg.mode === "sab"
        ? (ms) => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
        : new WebAssembly.Suspending((ms) => new Promise((res) => setTimeout(res, ms))),
      // A JSON-RPC call to an endpoint the user chose, with the browser's own HTTP and TLS (see
      // rpcPostSync / rpcPostAsync: a 429 is asked again). Under sab a synchronous XHR; under JSPI
      // a fetch, the instance suspended while it waits.
      http_post: msg.mode === "sab"
        ? (urlPtr, urlLen, bodyPtr, bodyLen) => {
          const url = dec.decode(view(urlPtr, urlLen).slice());
          const body = dec.decode(view(bodyPtr, bodyLen).slice());
          lastBody = null;
          try { return tookRpc(url, rpcPostSync(url, body)); } catch (e) { hostErrors.push(`${url}: ${e}`); return -1; }
        }
        : new WebAssembly.Suspending(async (urlPtr, urlLen, bodyPtr, bodyLen) => {
          const url = dec.decode(view(urlPtr, urlLen).slice());
          const body = dec.decode(view(bodyPtr, bodyLen).slice());
          lastBody = null;
          try { return tookRpc(url, await rpcPostAsync(url, body)); } catch (e) { hostErrors.push(`${url}: ${e}`); return -1; }
        }),
      http_take: (ptr, len) => { view(ptr, len).set(lastBody.subarray(0, len)); lastBody = null; },
      // The seat's signed release: the page builds, signs and sends the transaction.
      chain_release: (reqPtr, dataPtr, dataLen) => {
        postMessage({ type: "release", request: view(reqPtr, 32).slice(), data: view(dataPtr, dataLen).slice() });
      },
      // A line of this seat's release journal, on disk before it returns (0), or -1.
      journal_append: (ptr, len) => appendJournal(view(ptr, len)),
    },
  };
  if (msg.mode === "sab") await startRpcHelper();
  const module = await WebAssembly.compile(msg.wasm);
  instance = await WebAssembly.instantiate(module, imports);
  memory = instance.exports.memory;
  const len = instance.exports.seat_keygen();
  postMessage({ type: "keys", keys: JSON.parse(dec.decode(view(instance.exports.seat_report(), len))) });
}

/** This seat's release journal in the origin-private file system, `releases-<hex>.journal` (the
 *  seat address's first 16 bytes, as `pqtlsn-sol seat run` names its own), its first line
 *  `key <seat hex>`; held open (a sync access handle is exclusive) while this worker lives. */
async function openJournal(seatHex) {
  if (journal && journal.seat === seatHex) return;
  if (!/^[0-9a-f]{64}$/.test(seatHex)) throw new Error("the seat's address, 64 hex digits");
  const dir = await navigator.storage.getDirectory();
  const file = await dir.getFileHandle(`releases-${seatHex.slice(0, 32)}.journal`, { create: true });
  const handle = await file.createSyncAccessHandle();
  const head = enc.encode(`key ${seatHex}\n`);
  if (handle.getSize() === 0) {
    handle.write(head, { at: 0 });
    handle.flush();
  } else {
    const got = new Uint8Array(head.length);
    handle.read(got, { at: 0 });
    if (dec.decode(got) !== dec.decode(head)) { handle.close(); throw new Error("the journal file names another seat"); }
  }
  journal = { seat: seatHex, handle };
}

/** Append `bytes` and a newline to this seat's journal and flush it: 0 once it is on disk, -1 if
 *  no journal is open or the write failed. */
function appendJournal(bytes) {
  if (!journal) return -1;
  try {
    const line = new Uint8Array(bytes.length + 1);
    line.set(bytes);
    line[bytes.length] = 10;
    if (journal.handle.write(line, { at: journal.handle.getSize() }) !== line.length) return -1;
    journal.handle.flush();
    return 0;
  } catch (e) {
    hostErrors.push(`release journal: ${e}`);
    return -1;
  }
}

async function serve(msg, q) {
  let journalArg = "";
  if (msg.journal) {
    try {
      await openJournal(msg.journal);
      journalArg = "\njournal=1";
      postMessage({ type: "event", event: annotate({ event: "journal", ok: true }) });
    } catch (e) {
      // The seat then refuses every chain-ordered session, saying why.
      postMessage({ type: "event", event: annotate({ event: "journal", ok: false, error: String(e && e.message || e) }) });
    }
  }
  link = msg.sab ? sabLink(msg.sab) : msg.link ? wsLink(msg.link) : pageLink(q);
  await link.opened;
  postMessage({ type: "event", event: annotate({ event: "link-open", mode: msg.sab ? "sab" : "jspi" }) });
  const args = enc.encode((msg.args || "") + journalArg);
  const ptr = instance.exports.seat_alloc(args.length);
  view(ptr, args.length).set(args);
  const run = msg.sab ? instance.exports.seat_serve : WebAssembly.promising(instance.exports.seat_serve);
  const t = performance.now();
  const len = await run(0, ptr, args.length);
  const wall = performance.now() - t;
  const report = JSON.parse(dec.decode(view(instance.exports.seat_report(), len)));
  instance.exports.seat_free(ptr, args.length);
  link.close();
  if (hostErrors.length) report.host_errors = hostErrors.slice(-8);
  postMessage({ type: "report", report: annotate(Object.assign(report, { serve_wall_ms: +wall.toFixed(1) })) });
}

// The program's CreateSeat data for this instance's Jorts key, but the bump of the seat's address
// that ends it (the page derives the address and appends it), and its address digest.
function createSeat(m) {
  const ptr = instance.exports.seat_alloc(64);
  view(ptr, 32).set(m.owner);
  view(ptr + 32, 32).set(m.genesis);
  const len = instance.exports.seat_create_seat(ptr, ptr + 32, BigInt(m.expiry));
  const out = JSON.parse(dec.decode(view(instance.exports.seat_report(), len)));
  instance.exports.seat_free(ptr, 64);
  return out;
}

// Release what an earlier tab's seat endorsed, from its journal's text (wasm `seat_recover`).
async function recover(msg) {
  const put = (s) => { const b = enc.encode(s); const p = instance.exports.seat_alloc(b.length); view(p, b.length).set(b); return [p, b.length]; };
  const [ap, al] = put(msg.args || "");
  const [jp, jl] = put(msg.journal || "");
  const run = initMode === "sab" ? instance.exports.seat_recover : WebAssembly.promising(instance.exports.seat_recover);
  const len = await run(ap, al, jp, jl);
  const report = JSON.parse(dec.decode(view(instance.exports.seat_report(), len)));
  instance.exports.seat_free(ap, al);
  instance.exports.seat_free(jp, jl);
  if (hostErrors.length) report.host_errors = hostErrors.slice(-8);
  postMessage({ type: "recovered", report });
}

const fail = (err) => postMessage({ type: "error", error: `${err}\n${(err && err.stack) || ""}` });
let ready = null;
onmessage = (e) => {
  const m = e.data || {};
  if (m.type === "bytes") pageQueue && pageQueue.feed(new Uint8Array(m.bytes));
  else if (m.type === "closed") pageQueue && pageQueue.end();
  else if (m.type === "init") ready = init(m).catch(fail);
  else if (m.type === "serve") {
    // A page-owned link's queue exists from this message on: what the page posts while the worker
    // is still getting ready (opening the journal) is kept, not dropped.
    const q = m.sab || m.link ? null : (pageQueue = jspiQueue());
    ready.then(() => instance && serve(m, q)).catch(fail);
  }
  else if (m.type === "create-seat") ready.then(() => postMessage({ type: "create-seat", result: createSeat(m) })).catch(fail);
  else if (m.type === "recover") ready.then(() => instance && recover(m)).catch(fail);
};
