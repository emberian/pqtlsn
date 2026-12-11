// The tab seat's RPC calls (web/worker.js boundedPost, and the helper the sab mode blocks on) against
// a hostile endpoint (browser-path review F3): one that never finishes its body, one that streams
// without end, one that declares a huge body, and an honest one after a 429. Node, no dependencies:
// worker.js runs in a vm context and the helper's source in another.
//
//   node --test seat/worker-rpc.test.mjs
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("./web/worker.js", import.meta.url), "utf8");
const globals = () => ({ fetch, AbortController, TextDecoder, TextEncoder, setTimeout, clearTimeout, performance, SharedArrayBuffer, Atomics, URL, Blob, WebAssembly, postMessage: () => {}, onmessage: null, console });
const ctx = vm.createContext(globals());
vm.runInContext(src, ctx);
const boundedPost = ctx.boundedPost;
const [DEADLINE, MAX, HELPER] = vm.runInContext("[RPC_DEADLINE_MS, RPC_MAX_BYTES, RPC_HELPER]", ctx);

let asked = 0;
const server = createServer((req, res) => {
  req.resume();
  const path = req.url;
  if (path === "/hang") { res.writeHead(200, { "content-type": "application/json" }); res.write("{"); return; } // and nothing more
  if (path === "/flood") {
    res.writeHead(200, { "content-type": "application/json" });
    const chunk = Buffer.alloc(16384, 0x20);
    const more = () => { while (res.write(chunk)); };
    res.on("drain", more); more();
    req.on("close", () => res.destroy());
    return;
  }
  if (path === "/huge") { res.writeHead(200, { "content-length": String(1 << 30) }); res.write(" "); return; }
  if (path === "/429") { if (asked++ === 0) { res.writeHead(429, { "retry-after": "0" }); res.end(); return; } }
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 7 }));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const url = (p) => `http://127.0.0.1:${server.address().port}${p}`;
after(() => { server.closeAllConnections(); server.close(); });

test("an endpoint that never finishes its body fails the call at the deadline", async () => {
  const t = Date.now();
  await assert.rejects(boundedPost(url("/hang"), "{}", 300, MAX), /no answer within 0.3 s/);
  assert.ok(Date.now() - t < 2000);
});

test("an endpoint that streams without end fails the call at the cap, not at the deadline", async () => {
  const t = Date.now();
  await assert.rejects(boundedPost(url("/flood"), "{}", 10000, MAX), /a body over 65536 bytes/);
  assert.ok(Date.now() - t < 5000);
});

test("a declared body over the cap is refused before it is read", async () => {
  await assert.rejects(boundedPost(url("/huge"), "{}", 10000, MAX), /a body of 1073741824 bytes, over 65536/);
});

test("an honest endpoint answers, after a 429", async () => {
  asked = 0;
  const r = await boundedPost(url("/429"), "{}", 10000, MAX);
  assert.equal(r.status, 200);
  assert.equal(JSON.parse(r.text).result, 7);
});

test("the sab helper writes an answer, or a failure's words, into the shared buffer", async () => {
  const h = vm.createContext(globals());
  vm.runInContext(HELPER.replace(`${DEADLINE}, ${MAX})`, `300, ${MAX})`), h); // a short deadline, as above
  const buf = new SharedArrayBuffer(16 + MAX);
  const hdr = new Int32Array(buf, 0, 4);
  await h.onmessage({ data: { buf } });
  const ask = async (path) => {
    Atomics.store(hdr, 0, 0);
    await h.onmessage({ data: { url: url(path), body: "{}" } });
    return { state: hdr[0], status: hdr[1], text: new TextDecoder().decode(new Uint8Array(buf, 16, hdr[2]).slice()) };
  };
  const ok = await ask("/");
  assert.deepEqual([ok.state, ok.status, JSON.parse(ok.text).result], [1, 200, 7]);
  const flood = await ask("/flood");
  assert.deepEqual([flood.state, flood.text], [2, "a body over 65536 bytes"]);
  const hang = await ask("/hang");
  assert.deepEqual([hang.state, hang.text], [2, "no answer within 0.3 s"]);
});
