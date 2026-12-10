// Found on devnet (2026-12-10): api.devnet.solana.com answers 429 to a confirmation poll, and the
// page's rpc() threw, failing a CreateSeat that had landed. web/solana.js's rpc() must ask again.
// Node, no dependencies, a loopback HTTP server answering 429 (Retry-After: 0), 429, then the
// result: `node seat/solana-rpc-429.test.mjs`.
import { createServer } from "node:http";
const answers = [
  [429, { "retry-after": "0" }, ""],
  [429, {}, ""],
  [200, { "content-type": "application/json" }, JSON.stringify({ jsonrpc: "2.0", id: 1, result: 7 })],
];
let asked = 0;
const server = createServer((req, res) => {
  req.resume();
  req.on("end", () => { const [s, h, b] = answers[Math.min(asked++, 2)]; res.writeHead(s, h); res.end(b); });
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const { rpc } = await import(new URL("./web/solana.js", import.meta.url));
const got = await rpc(`http://127.0.0.1:${server.address().port}/`, "getSlot");
server.close();
if (got !== 7 || asked !== 3) { console.error(`FAIL: result ${got} after ${asked} asks`); process.exit(1); }
console.log("ok: two 429s, then the result");
