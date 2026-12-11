// The chain page's registration box takes the prover's registration or the fragment a prover wrote
// for the tab (web/chain.js `proverLink`): a relayed seat that already made its keys serves without
// reloading. Offline: no browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { proverLink } from "./web/chain.js";

const REG = "ab".repeat(86), PAIR = "cd".repeat(64);

test("a registration, or a fragment naming direct= and relay=", () => {
  assert.deepEqual(proverLink(`  ${REG}\n`), { direct: REG });
  assert.deepEqual(proverLink(`#direct=${REG}&relay=${PAIR}`), { direct: REG, relay: PAIR });
  assert.deepEqual(proverLink(`direct=${REG}`), { direct: REG }, "no relay: the page's own fragment still applies");
});

test("anything else is refused, never read as a registration", () => {
  assert.throws(() => proverLink(""), /registration is needed/);
  assert.throws(() => proverLink(`#relay=${PAIR}`), /naming direct=/);
  assert.throws(() => proverLink(`#direct=${REG}&relay=${PAIR}&link=ws://x`), /names link=/);
  assert.throws(() => proverLink("abc"), /naming direct=/, "odd-length hex is not a registration");
});
