// The chain page's registration box takes the prover's link (its registration, its wss URL, or
// both) or the fragment a prover wrote for the tab through a relay (web/chain.js `proverLink`, by
// web/wss.js `fragmentLink`): a seat that already made its keys serves without reloading. Offline:
// no browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { proverLink } from "./web/chain.js";
import { wssTicket } from "./web/wss.js";

// A registration (86 bytes) whose ticket is 16 bytes of 0x5c, and a wss URL asking for that ticket.
const TICKET = "5c".repeat(16);
const REG = "c6336407" + "1151" + TICKET + "01".repeat(32) + "02".repeat(32);
const URL1 = `wss://prover.example.org/tunnel/pqtlsn/${TICKET}`;
const PAIR = "cd".repeat(64);

test("a registration, a wss URL, or both in the order to try them, and a relay's pairing", () => {
  assert.deepEqual(proverLink(`  ${REG}\n`), { direct: REG });
  assert.deepEqual(proverLink(`#direct=${REG}&relay=${PAIR}`), { direct: REG, relay: PAIR });
  assert.deepEqual(proverLink(`direct=${REG}`), { direct: REG });
  assert.deepEqual(proverLink(`wss=${URL1}`), { wss: URL1 }, "a prover reached only through its tunnel");
  assert.deepEqual(proverLink(`direct=${REG}&wss=${URL1}`), { direct: REG, wss: URL1 });
  assert.deepEqual(proverLink(`#wss=${URL1}&direct=${REG}`), { direct: REG, wss: URL1, wssFirst: true });
  assert.deepEqual(proverLink(`wss=${URL1}&relay=${PAIR}`), { wss: URL1, relay: PAIR }, "a relay behind a proxy");
  assert.deepEqual(proverLink(`wss=wss://[2001:db8::1]:8443/pqtlsn/${TICKET}`), { wss: `wss://[2001:db8::1]:8443/pqtlsn/${TICKET}` });
  // A relayed seat whose prover's router mapped a port: the prover's own endpoint, tried first.
  const RELAY = "cb".repeat(6) + "11".repeat(16) + "03".repeat(64);
  assert.deepEqual(proverLink(`prover_direct=${REG}&direct=${RELAY}&relay=${PAIR}`), { direct: RELAY, relay: PAIR, prover: { direct: REG } });
  assert.deepEqual(proverLink(`prover_wss=${URL1}&prover_direct=${REG}&direct=${RELAY}&relay=${PAIR}`),
    { direct: RELAY, relay: PAIR, prover: { direct: REG, wss: URL1, wssFirst: true } });
});

test("anything else is refused, never read as a link", () => {
  assert.throws(() => proverLink(""), /no registration/);
  assert.throws(() => proverLink(`#relay=${PAIR}`), /neither direct= .* nor wss=/);
  assert.throws(() => proverLink(`#direct=${REG}&relay=${PAIR}&link=ws://x`), /names link=/);
  assert.throws(() => proverLink(`direct=${REG}&direct=${REG}`), /twice/);
  assert.throws(() => proverLink("abc"), /not a registration. Paste its hex/, "odd-length hex is not a registration");
  assert.throws(() => proverLink(`direct=${REG}&relay=${PAIR.slice(2)}`), /64 bytes/);
  assert.throws(() => proverLink(`prover_direct=${REG}&direct=${REG}`), /beside a relay/, "the prover's own endpoint names a relay's beside it");
  assert.throws(() => proverLink(`prover_direct=${REG}&prover_wss=${URL1.replace("5c5c", "5d5c")}&direct=${REG}&relay=${PAIR}`), /another ticket/);
  // A URL for another ticket than the registration's is not the same endpoint.
  assert.throws(() => proverLink(`direct=${REG}&wss=${URL1.replace("5c5c", "5d5c")}`), /another ticket/);
});

test("a wss URL is plain: wss://, a host, a port, unreserved path segments, the ticket last", () => {
  assert.deepEqual([...wssTicket(URL1)], Array(16).fill(0x5c));
  for (const bad of [
    URL1.replace("wss://", "ws://"),
    URL1.replace("wss://", "https://"),
    URL1.replace("prover.example.org", "user@prover.example.org"),
    URL1 + "?x=1",
    URL1 + "#f",
    URL1.replace("/pqtlsn/", "/other/"),
    URL1.slice(0, -1),
    URL1.replace("5c5c", "5C5C"),
    URL1.replace("example.org", "example.org:0"),
    URL1.replace("example.org", "example.org:65536"),
    URL1.replace("example.org", "exa_mple.org"),
    URL1.replace("prover.example.org", "-prover.example.org"),
    URL1.replace("/tunnel/", "/tun%20nel/"),
    URL1.replace("/tunnel/", "//"),
    `wss://[zz]/pqtlsn/${TICKET}`,
  ]) assert.throws(() => wssTicket(bad), /the wss URL/, bad);
});
