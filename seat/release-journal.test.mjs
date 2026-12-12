// The tab seat's release journal (round 2, fix 4 on the browser path): web/worker.js writes each
// endorsed session's line to `releases-<seat>.journal` in the page's origin-private file system and
// flushes it before the import returns, refuses a file of another seat; and the page opened again
// hands that journal's text to the seat's wasm (`seat_recover`), which releases, through the page,
// the authenticated-engine session whose request holds its commitment, and not an asymmetric one
// or one whose request another session committed, then says the journal is done.
//
// worker.js runs in a vm context with node's file system behind a stand-in of the origin-private
// file system and a loopback JSON-RPC server standing in for the cluster; the wasm is the seat's
// own build (SEAT_WASM, default web/pqtlsn_seat.wasm as seat/build.sh writes it). Node with JSPI:
//
//   node --test seat/release-journal.test.mjs
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { closeSync, fstatSync, fsyncSync, mkdtempSync, openSync, readFileSync, readSync, rmSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";

// Without JSPI the seat's waiting imports never resume: the tests are skipped, and under
// PQTLSN_NO_SKIP (CI) that fails at once rather than waiting forever.
const NO_JSPI = typeof WebAssembly.Suspending !== "function" && `this Node (${process.version}) has no JSPI (WebAssembly.Suspending)`;
if (NO_JSPI && process.env.PQTLSN_NO_SKIP) throw new Error(`PQTLSN_NO_SKIP: ${NO_JSPI}`);

const wasmPath = process.env.SEAT_WASM || new URL("./web/pqtlsn_seat.wasm", import.meta.url).pathname;
const src = readFileSync(new URL("./web/worker.js", import.meta.url), "utf8");
const dir = mkdtempSync(join(tmpdir(), "pqtlsn-opfs-"));
after(() => rmSync(dir, { recursive: true, force: true }));

// The origin-private file system, as worker.js uses it: files with synchronous access handles whose
// flush is an fsync. Counts the flushes, and refuses a second handle on one file (as browsers do).
const flushes = [];
const held = new Set();
const opfs = {
  async getFileHandle(name, { create } = {}) {
    const path = join(dir, name);
    return {
      async createSyncAccessHandle() {
        if (held.has(path)) throw new Error("NoModificationAllowedError: the file is held");
        held.add(path);
        const fd = openSync(path, create ? "a+" : "r+");
        return {
          getSize: () => fstatSync(fd).size,
          read: (buf, { at }) => readSync(fd, buf, 0, buf.length, at),
          write: (buf, { at }) => writeSync(fd, buf, 0, buf.length, at),
          flush: () => { fsyncSync(fd); flushes.push(fstatSync(fd).size); },
          close: () => { closeSync(fd); held.delete(path); },
        };
      },
    };
  },
};

const posted = [];
const ctx = vm.createContext({
  fetch, AbortController, TextDecoder, TextEncoder, setTimeout, clearTimeout, performance, SharedArrayBuffer, Atomics, URL, Blob, WebAssembly, crypto, console,
  navigator: { storage: { getDirectory: async () => opfs } },
  postMessage: (m) => posted.push(m),
  onmessage: null,
});
vm.runInContext(src, ctx);

const hex = (b) => Buffer.from(b).toString("hex");
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58(bytes) {
  let n = 0n;
  for (const x of bytes) n = n * 256n + BigInt(x);
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const x of bytes) { if (x !== 0) break; s = "1" + s; }
  return s;
}
const fill = (x) => new Uint8Array(32).fill(x);

test("the worker writes each line to the seat's journal and flushes it before it returns", { skip: NO_JSPI, timeout: 120000 }, async () => {
  const seat = hex(fill(0x5e));
  await ctx.openJournal(seat);
  const name = join(dir, `releases-${seat.slice(0, 32)}.journal`);
  assert.equal(readFileSync(name, "utf8"), `key ${seat}\n`, "a new journal names its seat");
  const n = flushes.length;
  assert.equal(ctx.appendJournal(new TextEncoder().encode("endorsed a")), 0);
  assert.equal(flushes.length, n + 1, "flushed");
  assert.equal(flushes.at(-1), readFileSync(name).length, "flushed after the whole line was written");
  assert.equal(readFileSync(name, "utf8"), `key ${seat}\nendorsed a\n`);
  // A journal file of another seat at that name is refused, and nothing is written to it.
  const other = hex(fill(0x5f));
  const otherName = join(dir, `releases-${other.slice(0, 32)}.journal`);
  writeSync(openSync(otherName, "w"), `key ${hex(fill(0x60))}\n`);
  await assert.rejects(vm.runInContext(`journal = null; openJournal(${JSON.stringify(other)})`, ctx), /another seat/);
  assert.equal(ctx.appendJournal(new TextEncoder().encode("endorsed b")), -1, "no journal open: nothing kept");
});

test("a page opened again releases what a closed tab's seat owes from its journal", { skip: NO_JSPI, timeout: 120000 }, async () => {
  // The cluster: four requests of the program, committed with endorsements of the seat that
  // journaled them; A authenticated, B asymmetric, C committed by another session (another lock),
  // D the same commitment as its journal line but of a later attempt (a Reopen came between).
  const program = fill(0x9d), genesis = fill(0x47), seat = fill(0x5e);
  const SLOT = 1000, INSTANCE = 900, COMMIT_BY = 1100;
  const entry = (tag, engine, attempt = 0) => ({
    request: fill(tag), digest: fill(tag + 1), resp: fill(tag + 2), lock: fill(tag + 3), token: fill(tag + 4), masked: fill(tag + 5), engine, attempt,
  });
  const [a, b, c, dd] = [entry(0x10, 1, 2), entry(0x20, 2), entry(0x30, 1), entry(0x40, 1, 0)];
  // The request head as the wire crate lays it out (explorer/layouts.json).
  const L = JSON.parse(readFileSync(new URL("../explorer/layouts.json", import.meta.url)));
  const at = (n) => L.request_head.fields.find((f) => f.name === n).at;
  const accounts = new Map();
  for (const [e, lock, attempt] of [[a, a.lock, a.attempt], [b, b.lock, 0], [c, fill(0x99), 0], [dd, dd.lock, 1]]) {
    const d = new Uint8Array(L.request_head.len);
    d.set(new TextEncoder().encode(L.magic.request), 0);
    d[at("STATE")] = L.states.COMMITTED;
    d[at("N_SEATS")] = 1;
    d.set(seat, at("SEAT"));
    d.set(seat, at("SEATS"));
    d.set(e.digest, at("STATEMENT_DIGEST"));
    d.set(e.resp, at("RESP_COMMIT"));
    const dv = new DataView(d.buffer);
    dv.setBigUint64(at("CREATED_SLOT"), BigInt(INSTANCE), true);
    dv.setBigUint64(at("COMMIT_SLOT"), BigInt(COMMIT_BY - 10), true);
    d.set(lock, at("RELEASE_LOCK"));
    dv.setBigUint64(at("COMMIT_BY"), BigInt(COMMIT_BY), true);
    dv.setUint32(at("ATTEMPT"), attempt, true);
    accounts.set(b58(e.request), d);
  }
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (x) => (body += x));
    req.on("end", () => {
      const m = JSON.parse(body);
      let result;
      if (m.method === "getGenesisHash") result = b58(genesis);
      else if (m.method === "getSlot") result = SLOT;
      else {
        const d = accounts.get(m.params[0]);
        result = { context: { slot: SLOT }, value: d ? { data: [Buffer.from(d).toString("base64"), "base64"], owner: b58(program), lamports: 1, executable: false } : null };
      }
      const text = JSON.stringify({ jsonrpc: "2.0", id: 1, result });
      res.writeHead(200, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
      res.end(text);
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  after(() => server.close());
  // sol/seat-lib release_key.rs `Journaled::line`.
  const line = (e) => ["endorsed", hex(e.request), INSTANCE, e.attempt, hex(e.digest), hex(e.resp), hex(e.lock), COMMIT_BY, e.engine, hex(e.token), hex(e.masked)].join(" ");
  const journal = [`key ${hex(seat)}`, line(a), line(b), line(c), line(dd)].join("\n") + "\n";

  ctx.onmessage({ data: { type: "init", mode: "jspi", wasm: readFileSync(wasmPath) } });
  await vm.runInContext("ready", ctx);
  // The page posts what the seat hands it; the cluster then shows the release.
  posted.length = 0;
  const releasedOnChain = setInterval(() => {
    for (const m of posted.filter((m) => m.type === "release")) accounts.get(b58(m.request))[at("STATE")] = L.states.RELEASED;
  }, 5);
  const args = [`rpc=127.0.0.1:${server.address().port}`, `program=${b58(program)}`, `genesis=${b58(genesis)}`, "poll_ms=20"].join("\n");
  ctx.onmessage({ data: { type: "recover", args, journal } });
  const report = await new Promise((res, rej) => {
    const t = setInterval(() => {
      const r = posted.find((m) => m.type === "recovered" || m.type === "error");
      // Out of the vm's realm (its arrays are another realm's).
      if (r) { clearInterval(t); r.type === "error" ? rej(new Error(r.error)) : res(JSON.parse(JSON.stringify(r.report))); }
    }, 10);
  });
  clearInterval(releasedOnChain);
  assert.equal(report.ok, true, JSON.stringify(report));
  assert.equal(report.seat, b58(seat));
  assert.deepEqual([report.owed, report.released, report.failed, report.done], [1, [b58(a.request)], [], true], JSON.stringify(report));
  const releases = posted.filter((m) => m.type === "release");
  assert.equal(releases.length, 1, "one release: the asymmetric session, the other commitment and the reopened attempt owe none");
  assert.deepEqual(Buffer.from(releases[0].request), Buffer.from(a.request));
  // `Release` data: the tag, the masked secret, the token, as the journal kept them.
  assert.deepEqual(Buffer.from(releases[0].data), Buffer.concat([Buffer.of(49), Buffer.from(a.masked), Buffer.from(a.token)]));
});
