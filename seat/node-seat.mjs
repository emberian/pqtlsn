// The seat outside a browser, for profiling and quick checks: node runs pqtlsn_seat.wasm with the
// host imports of web/worker.js under JSPI (crates/pqtlsn-host lists them), listening on TCP for
// the prover's connection.
//   node [--cpu-prof] seat/node-seat.mjs [--wasm path] [--port 47970] [--engine asymmetric] [--args k=v,...]
//        [--expiry <slot>] [--journal <file> --seat <base58>]
//   node seat/node-seat.mjs --check [--wasm path]   instantiate, make the seat's keys, print them, exit
// A chain-ordered seat (--args rpc=...,program=...,owner=...,genesis=..., and --expiry, the last
// slot of its key) reads the chain with node's fetch. This runner has no wallet: before it listens
// it prints the `CreateSeat` of its keys as one JSON line ({"event":"create_seat","data":hex,
// "digest":hex}, the account at ["seat", digest] of the program) for the operator to send, and each
// release the seat makes as one JSON line ({"event":"release","request":hex,"data":hex}: the
// `Release` data, tag, masked secret and token), neither sent. It serves a chain-ordered session
// only with a release journal (--journal, for the seat account --seat once the operator created
// it): each session's line is appended and fsynced before the seat signs its endorsement, as the
// page's worker does (web/worker.js); `pqtlsn-sol seat run` reads the same format.
import { createServer } from "node:net";
import { readFile } from "node:fs/promises";
import { closeSync, fstatSync, fsyncSync, openSync, readSync, writeSync } from "node:fs";
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const wasmPath = opt("--wasm", new URL("web/pqtlsn_seat.wasm", import.meta.url).pathname);
const port = +opt("--port", "47970");
const engine = opt("--engine", "asymmetric");
const extra = opt("--args", "").split(",").filter(Boolean);
const arg = (k) => (extra.find((a) => a.startsWith(`${k}=`)) || "").slice(k.length + 1);
const check = argv.includes("--check");
let memory;
const view = (p, n) => new Uint8Array(memory.buffer, p, n);
const dec = new TextDecoder();
const queue = []; let head = 0, closed = false, waiter = null, sock = null;
const wake = () => { if (waiter) { const w = waiter; waiter = null; w(); } };
function take(ptr, cap) {
  let n = 0; const dst = view(ptr, cap);
  while (n < cap && queue.length) { const q = queue[0]; const k = Math.min(cap - n, q.length - head); dst.set(q.subarray(head, head + k), n); n += k; head += k; if (head === q.length) { queue.shift(); head = 0; } }
  return n;
}
const recv = (id, ptr, cap, timeout) => {
  if (queue.length) return take(ptr, cap);
  if (closed) return 0;
  return new Promise((res) => { const t = setTimeout(() => { if (waiter === d) waiter = null; res(-1); }, timeout); const d = () => { clearTimeout(t); res(queue.length ? take(ptr, cap) : closed ? 0 : -1); }; waiter = d; });
};
// As web/worker.js: each RPC call has a deadline and its body a cap, so an endpoint that never
// finishes or streams without end fails the call.
const RPC_DEADLINE_MS = 20000;
const RPC_MAX_BYTES = 64 * 1024;
let lastBody = null;
async function httpPost(urlPtr, urlLen, bodyPtr, bodyLen) {
  const url = dec.decode(view(urlPtr, urlLen).slice());
  const body = dec.decode(view(bodyPtr, bodyLen).slice());
  lastBody = null;
  try {
    const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body, signal: AbortSignal.timeout(RPC_DEADLINE_MS) });
    if (r.status !== 200) { console.error(`${url}: HTTP ${r.status}`); return -1; }
    const chunks = []; let n = 0;
    for await (const c of r.body) { n += c.length; if (n > RPC_MAX_BYTES) throw new Error(`body over ${RPC_MAX_BYTES} bytes`); chunks.push(c); }
    lastBody = Buffer.concat(chunks);
    return lastBody.length;
  } catch (e) { console.error(`${url}: ${e}`); return -1; }
}
const hex = (b) => Buffer.from(b).toString("hex");
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const b58_32 = (k) => b58_32_of(`${k}=`, arg(k));
function b58_32_of(k, text) {
  let n = 0n;
  for (const c of text) { const d = B58.indexOf(c); if (d < 0) throw new Error(`${k} is not base58`); n = n * 58n + BigInt(d); }
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) { out[i] = Number(n & 255n); n >>= 8n; }
  if (n !== 0n) throw new Error(`${k} is longer than 32 bytes`);
  return out;
}
// The imports that wait suspend the instance (JSPI, WebAssembly.Suspending, which not every Node
// has). --check makes keys only,
// which waits on nothing, so there they are plain functions and any Node instantiates the module:
// what is checked is that every import the module declares is supplied.
const jspi = typeof WebAssembly.Suspending === "function";
if (!jspi && !check) throw new Error("serving needs a Node with JSPI (WebAssembly.Suspending)");
const suspending = (f) => (jspi ? new WebAssembly.Suspending(f) : f);
// The release journal: `key <seat hex>`, then one line a session, each fsynced before the import
// returns.
let journalFd = null;
if (opt("--journal")) {
  const seatHex = hex(b58_32_of("--seat", opt("--seat") || ""));
  const head = `key ${seatHex}\n`;
  journalFd = openSync(opt("--journal"), "a+", 0o600);
  if (fstatSync(journalFd).size === 0) { writeSync(journalFd, head); fsyncSync(journalFd); }
  else {
    const got = Buffer.alloc(head.length);
    readSync(journalFd, got, 0, head.length, 0);
    if (got.toString() !== head) { closeSync(journalFd); throw new Error("--journal names another seat's journal"); }
  }
}
const imports = { pqtlsn_host: {
  now_ms: () => performance.now(), unix_ms: () => Date.now(),
  random: (p, n) => { for (let o = 0; o < n; o += 65536) crypto.getRandomValues(view(p + o, Math.min(65536, n - o))); },
  link_send: (id, p, n) => { if (closed || !sock) return -1; sock.write(Buffer.from(view(p, n))); return 0; },
  link_recv: suspending(recv),
  link_close: () => { closed = true; sock && sock.end(); },
  log: (p, n) => console.log(dec.decode(view(p, n))),
  sleep_ms: suspending((ms) => new Promise((res) => setTimeout(res, ms))),
  http_post: suspending(httpPost),
  http_take: (p, n) => { view(p, n).set(lastBody.subarray(0, n)); lastBody = null; },
  chain_release: (reqPtr, dataPtr, dataLen) =>
    console.log(JSON.stringify({ event: "release", request: hex(view(reqPtr, 32)), data: hex(view(dataPtr, dataLen)), sent: false })),
  journal_append: (p, n) => {
    if (journalFd === null) return -1;
    try { writeSync(journalFd, Buffer.concat([Buffer.from(view(p, n)), Buffer.from("\n")])); fsyncSync(journalFd); return 0; } catch (e) { console.error(`journal: ${e}`); return -1; }
  },
} };
const { instance } = await WebAssembly.instantiate(await readFile(wasmPath), imports);
memory = instance.exports.memory;
if (check) {
  const len = instance.exports.seat_keygen();
  console.log(dec.decode(view(instance.exports.seat_report(), len)));
  process.exit(0);
}
if (arg("rpc")) {
  // The seat account this instance serves: its keys, made now, in a `CreateSeat` for the operator.
  if (!arg("owner") || !arg("genesis") || !opt("--expiry")) throw new Error("a chain-ordered seat needs owner= and genesis= in --args, and --expiry");
  const p = instance.exports.seat_alloc(64);
  view(p, 32).set(b58_32("owner"));
  view(p + 32, 32).set(b58_32("genesis"));
  const n = instance.exports.seat_create_seat(p, p + 32, BigInt(opt("--expiry")));
  instance.exports.seat_free(p, 64);
  console.log(JSON.stringify({ event: "create_seat", ...JSON.parse(dec.decode(view(instance.exports.seat_report(), n))), sent: false }));
}
await new Promise((res) => {
  const srv = createServer((s) => { s.setNoDelay(true); sock = s; s.on("data", (b) => { queue.push(b); wake(); }); s.on("close", () => { closed = true; wake(); }); srv.close(); res(); });
  srv.listen(port, "127.0.0.1", () => console.error(`listening 127.0.0.1:${port}`));
});
const args = new TextEncoder().encode([`engine=${engine}`, ...extra, ...(journalFd === null ? [] : ["journal=1"])].join("\n"));
const ptr = instance.exports.seat_alloc(args.length); view(ptr, args.length).set(args);
const len = await WebAssembly.promising(instance.exports.seat_serve)(0, ptr, args.length);
console.log(dec.decode(view(instance.exports.seat_report(), len)));
console.error(`peak wasm memory ${memory.buffer.byteLength}`);
