// The seat outside a browser, for profiling and quick checks: node runs pqtlsn_seat.wasm with the
// same host imports as web/worker.js (JSPI), listening on TCP for the prover's connection.
//   node [--cpu-prof] seat/node-seat.mjs [--wasm path] [--port 47970] [--engine asymmetric]
import { createServer } from "node:net";
import { readFile } from "node:fs/promises";
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const wasmPath = opt("--wasm", new URL("web/pqtlsn_seat.wasm", import.meta.url).pathname);
const port = +opt("--port", "47970");
const engine = opt("--engine", "asymmetric");
let memory;
const view = (p, n) => new Uint8Array(memory.buffer, p, n);
const queue = []; let head = 0, closed = false, waiter = null, sock = null;
const wake = () => { if (waiter) { const w = waiter; waiter = null; w(); } };
const conn = new Promise((res) => {
  const srv = createServer((s) => { s.setNoDelay(true); sock = s; s.on("data", (b) => { queue.push(b); wake(); }); s.on("close", () => { closed = true; wake(); }); srv.close(); res(); });
  srv.listen(port, "127.0.0.1", () => console.error(`listening 127.0.0.1:${port}`));
});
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
const imports = { pqtlsn_host: {
  now_ms: () => performance.now(), unix_ms: () => Date.now(),
  random: (p, n) => { for (let o = 0; o < n; o += 65536) crypto.getRandomValues(view(p + o, Math.min(65536, n - o))); },
  link_send: (id, p, n) => { if (closed || !sock) return -1; sock.write(Buffer.from(view(p, n))); return 0; },
  link_recv: new WebAssembly.Suspending(recv),
  link_close: () => { closed = true; sock && sock.end(); },
  log: (p, n) => console.log(new TextDecoder().decode(view(p, n))),
} };
const { instance } = await WebAssembly.instantiate(await readFile(wasmPath), imports);
memory = instance.exports.memory;
await conn;
const args = new TextEncoder().encode(`engine=${engine}`);
const ptr = instance.exports.seat_alloc(args.length); view(ptr, args.length).set(args);
const len = await WebAssembly.promising(instance.exports.seat_serve)(0, ptr, args.length);
console.log(new TextDecoder().decode(view(instance.exports.seat_report(), len)));
console.error(`peak wasm memory ${memory.buffer.byteLength}`);
