// The tab seat's link when the page owns its transport (web/worker.js `pageLink`): the prover may
// speak first, the moment a relay splices the tab to it, while the worker is still getting ready
// for the session (opening the release journal takes seconds). Its bytes are kept for the session,
// not dropped. Node, no dependencies: worker.js runs in a vm context, its instance never made.
//
//   node --test seat/worker-link.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("./web/worker.js", import.meta.url), "utf8");

function worker() {
  const ctx = vm.createContext({ TextDecoder, TextEncoder, setTimeout, clearTimeout, performance, WebAssembly, postMessage: () => {}, onmessage: null, console });
  vm.runInContext(src, ctx);
  // A worker still getting ready (its init or journal never done here), and memory to receive into.
  vm.runInContext("ready = new Promise(() => {}); memory = { buffer: new ArrayBuffer(64) }", ctx);
  return ctx;
}

test("what the page posts before the worker is ready for the session is the session's first bytes", () => {
  const ctx = worker();
  ctx.onmessage({ data: { type: "serve", args: "", journal: "ab".repeat(32) } });
  // The prover's hello, through the relay, at once.
  ctx.onmessage({ data: { type: "bytes", bytes: new Uint8Array([7, 8, 9]) } });
  ctx.onmessage({ data: { type: "bytes", bytes: new Uint8Array([10]) } });
  assert.equal(vm.runInContext("pageQueue.recv(0, 0, 16, 1)", ctx), 4);
  assert.deepEqual([...new Uint8Array(vm.runInContext("memory.buffer", ctx), 0, 4)], [7, 8, 9, 10]);
});

test("a session the worker reaches itself (its own WebSocket, the sab ring) has no page queue", () => {
  const ctx = worker();
  ctx.onmessage({ data: { type: "serve", args: "", link: "ws://127.0.0.1:1/link" } });
  assert.equal(vm.runInContext("pageQueue", ctx), null);
});
