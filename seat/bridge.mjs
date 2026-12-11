// The local half of the browser seat's transport, with no dependencies beyond Node:
//
// * serves seat/web/ over HTTP with the cross-origin-isolation headers (COOP/COEP), so both the
//   JSPI and the SharedArrayBuffer worker run;
// * accepts the seat's WebSocket at /link and the prover's TCP connection on --prover-port (the
//   prover runs `pqtlsn notarize <URL> --notary 127.0.0.1:<port>` as against any notary), and
//   copies bytes between them unchanged in both directions. The link is sealed end to end
//   (ML-KEM-1024 / ML-DSA-87) by the two parties, so this bridge is not trusted.
//
//   node seat/bridge.mjs [--http 47951] [--prover-port 47950] [--host 127.0.0.1] [--pid-file f]
//                        [--root <dir>] [--no-coi]
//
// --root: the directory served (default the built site, seat/../site; seat/site.mjs makes it).
// --no-coi: serve without COOP/COEP, as GitHub Pages does (only the JSPI worker runs then).
//
// One session at a time: a WebSocket waits for the next prover connection and the other way round.
// Prints a JSON line per event (listening, paired, closed with byte counts).
import { createServer } from "node:http";
import { createServer as tcpServer } from "node:net";
import { createHash } from "node:crypto";
import { readFile, stat, writeFile } from "node:fs/promises";
import { join, normalize, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : dflt; };
const host = opt("--host", "127.0.0.1");
const httpPort = +opt("--http", "47951");
const proverPort = +opt("--prover-port", "47950");
const pidFile = opt("--pid-file", null);
// Measurement only: once `--hold-at` bytes have gone to the seat, hold the rest for `--hold-ms`
// (the seat waits with its prepared state, as it would for a request account to be read).
const holdAt = +opt("--hold-at", "0"), holdMs = +opt("--hold-ms", "0");
// Where the page's POST /result goes (one JSON object per line).
const resultFile = opt("--result-file", null);
const root = opt("--root", join(dirname(fileURLToPath(import.meta.url)), "..", "site"));
const coi = !argv.includes("--no-coi");
const log = (o) => console.log(JSON.stringify({ t: Date.now(), ...o }));

const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".wasm": "application/wasm", ".json": "application/json", ".txt": "text/plain; charset=utf-8" };

// --- WebSocket (RFC 6455), server side, binary messages only ------------------------------------
function wsAccept(req, socket) {
  const key = req.headers["sec-websocket-key"];
  const accept = createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  socket.setNoDelay(true);
  let buf = Buffer.alloc(0);
  const conn = { onmessage: null, onclose: null, closed: false };
  conn.send = (data) => {
    if (conn.closed) return;
    const n = data.length;
    const head = n < 126 ? Buffer.from([0x82, n]) : n < 65536 ? Buffer.from([0x82, 126, n >> 8, n & 255]) : (() => { const h = Buffer.alloc(10); h[0] = 0x82; h[1] = 127; h.writeBigUInt64BE(BigInt(n), 2); return h; })();
    socket.write(Buffer.concat([head, data]));
  };
  conn.close = () => {
    if (conn.closed) return;
    conn.closed = true;
    socket.end(Buffer.from([0x88, 0]));
    conn.onclose && conn.onclose();
  };
  socket.on("data", (chunk) => {
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
    for (;;) {
      if (buf.length < 2) return;
      const op = buf[0] & 15, masked = buf[1] & 128;
      let len = buf[1] & 127, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      const mask = masked ? buf.subarray(off, off + 4) : null;
      if (masked) off += 4;
      if (buf.length < off + len) return;
      const payload = Buffer.from(buf.subarray(off, off + len));
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      buf = buf.subarray(off + len);
      if (op === 2 || op === 0 || op === 1) conn.onmessage && conn.onmessage(payload);
      else if (op === 8) { conn.close(); socket.destroy(); return; }
      else if (op === 9) socket.write(Buffer.concat([Buffer.from([0x8a, payload.length]), payload]));
    }
  });
  socket.on("close", () => { if (!conn.closed) { conn.closed = true; conn.onclose && conn.onclose(); } });
  socket.on("error", () => {});
  return conn;
}

// --- pairing ------------------------------------------------------------------------------------
let waitingWs = null, waitingTcp = null;
function pair(ws, tcp) {
  const counts = { to_seat: 0, to_prover: 0 };
  const t = Date.now();
  log({ event: "paired" });
  // A prover that connected first: its bytes so far were held; stop holding, send them first.
  if (tcp.hold) tcp.off("data", tcp.hold);
  ws.onmessage = (b) => { counts.to_prover += b.length; tcp.write(b); };
  let held = null, holdDone = false;
  const toSeat = (b) => {
    if (held) { held.push(b); return; }
    if (holdMs > 0 && !holdDone && counts.to_seat <= holdAt && counts.to_seat + b.length > holdAt) {
      holdDone = true;
      const k = holdAt - counts.to_seat;
      counts.to_seat += k;
      if (k > 0) ws.send(b.subarray(0, k));
      held = [b.subarray(k)];
      log({ event: "hold", at: holdAt, ms: holdMs });
      setTimeout(() => { const q = held; held = null; log({ event: "resume" }); for (const c of q) toSeat(c); }, holdMs);
      return;
    }
    counts.to_seat += b.length;
    ws.send(b);
  };
  tcp.on("data", toSeat);
  let done = false;
  const end = (who) => {
    if (done) return;
    done = true;
    log({ event: "closed", by: who, ms: Date.now() - t, ...counts });
    ws.close();
    tcp.end();
  };
  ws.onclose = () => end("seat");
  tcp.on("end", () => end("prover"));
  tcp.on("error", () => end("prover-error"));
  for (const b of tcp.pending || []) { counts.to_seat += b.length; ws.send(b); }
}

const http = createServer(async (req, res) => {
  if (req.method === "POST" && req.url === "/result") {
    let body = "";
    req.on("data", (d) => { body += d; if (body.length > 1 << 22) req.destroy(); });
    req.on("end", async () => {
      if (resultFile) await writeFile(resultFile, body + "\n", { flag: "a" });
      log({ event: "result", bytes: body.length });
      res.writeHead(204);
      res.end();
    });
    return;
  }
  // As GitHub Pages serves it: a directory's index.html, and a directory named without its
  // trailing slash redirected to it (the seat page is site/sol/ and loads relative paths).
  const u = new URL(req.url, "http://x");
  let path = normalize(u.pathname).replace(/^\/+/, "");
  if (path === "" || path.endsWith("/")) path += "index.html";
  if (path.includes("..")) { res.writeHead(400); res.end(); return; }
  try {
    if ((await stat(join(root, path))).isDirectory()) { res.writeHead(301, { location: `${u.pathname}/${u.search}` }); res.end(); return; }
    const body = await readFile(join(root, path));
    const ext = path.slice(path.lastIndexOf("."));
    res.writeHead(200, {
      "content-type": TYPES[ext] || "application/octet-stream",
      ...(coi ? { "cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp" } : {}),
      "cache-control": "no-store",
    });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
http.on("upgrade", (req, socket) => {
  if (new URL(req.url, "http://x").pathname !== "/link") { socket.destroy(); return; }
  const ws = wsAccept(req, socket);
  log({ event: "seat-connected" });
  if (waitingTcp) { const t = waitingTcp; waitingTcp = null; pair(ws, t); }
  else { waitingWs = ws; ws.onclose = () => { if (waitingWs === ws) waitingWs = null; }; }
});
const tcp = tcpServer((sock) => {
  sock.setNoDelay(true);
  log({ event: "prover-connected" });
  if (waitingWs) { const w = waitingWs; waitingWs = null; pair(w, sock); }
  else {
    sock.pending = [];
    sock.hold = (b) => sock.pending.push(b);
    sock.on("data", sock.hold);
    sock.once("close", () => { if (waitingTcp === sock) waitingTcp = null; });
    waitingTcp = sock;
  }
});

http.listen(httpPort, host, () => log({ event: "listening", http: `http://${host}:${httpPort}/`, prover: `${host}:${proverPort}` }));
tcp.listen(proverPort, host);
if (pidFile) await writeFile(pidFile, String(process.pid));
