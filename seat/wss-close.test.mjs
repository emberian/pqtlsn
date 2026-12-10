// Review W1 (Devin, transports): bytes still queued in web/wss.js's own pending list (the socket's
// buffer above the high water mark) must reach the socket on close(), before its close frame.
// Node, no dependencies, a stub WebSocket: `node seat/wss-close.test.mjs`.
const sent = [];
let closedAt = -1;
class StubWS {
  static OPEN = 1;
  constructor() { this.readyState = 0; this.bufferedAmount = 0; setTimeout(() => { this.readyState = 1; this.onopen(); }, 0); }
  send(c) { sent.push(c.length); this.bufferedAmount += c.length; }
  close() { if (closedAt < 0) closedAt = sent.length; this.readyState = 3; }
}
globalThis.WebSocket = StubWS;
const { dialWss, MESSAGE } = await import(new URL("./web/wss.js", import.meta.url));
const t = await dialWss("wss://203.0.113.7:443/");
t.ws.bufferedAmount = 8 << 20; // above the high water mark: send() queues in pending
t.send(new Uint8Array(3 * MESSAGE));
t.close();
// The socket drains; the tail must follow before the close frame.
setTimeout(() => { t.ws.bufferedAmount = 0; }, 20);
setTimeout(() => {
  const total = sent.reduce((a, b) => a + b, 0);
  const ok = total === 3 * MESSAGE && closedAt === sent.length;
  console.log(ok ? "ok" : `FAIL: sent ${total} of ${3 * MESSAGE} bytes, ws.close() after ${closedAt} of ${sent.length} sends`);
  process.exit(ok ? 0 : 1);
}, 300);
