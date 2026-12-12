// What run-chain.mjs and run-escrow.mjs write for `pqtlsn-sol` (local-relay.mjs): the pairing where
// `ask` reads it, the fragment it gives the tab, and a seat entry reached through the relay alone
// (a `tcp` left beside it would win). Offline: a scratch directory, no validator.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pairing, relaySeat, relayArgs, askedFragment } from "./local-relay.mjs";

test("the pairing is ask's file, owner-only, and the fragment names the relay's registration and it", async () => {
  const home = await mkdtemp(join(tmpdir(), "local-relay-"));
  const { fragment, fragmentFile } = await pairing(home, "local", "tab", "AB".repeat(86));
  const p = await readFile(join(home, "local", "relay-tab", "pairing"), "utf8");
  const [, session, ticket] = /^session ([0-9a-f]{64})\nticket ([0-9a-f]{64})\n$/.exec(p) || [];
  assert.ok(session && ticket, p);
  assert.equal((await stat(join(home, "local", "relay-tab", "pairing"))).mode & 0o777, 0o600);
  assert.equal(fragment, `direct=${"ab".repeat(86)}&relay=${session}${ticket}`);
  assert.equal(fragmentFile, join(home, "local", "relay-tab", "fragment"));
});

test("a seat entry seat create wrote is replaced, tcp and all; another is appended; other tables stay", async () => {
  const dir = await mkdtemp(join(tmpdir(), "local-relay-"));
  const f = join(dir, "profiles.toml");
  await writeFile(f, 'default = "local"\n\n[local]\ncluster = "local"\n\n[local.seats.other]\naccount = "X"\ntcp = "127.0.0.1:1"\nkeys = "/k"\n\n[local.seats.other.serve]\nlisten = "127.0.0.1:1"\n');
  await relaySeat(f, "local", "other", "Y", "127.0.0.1:47972", "/d/relay.hex");
  await relaySeat(f, "local", "tab", "Z", "127.0.0.1:47972", "/d/relay.hex");
  const t = await readFile(f, "utf8");
  assert.ok(!t.includes('tcp = "127.0.0.1:1"'), t);
  assert.match(t, /\[local\.seats\.other\]\naccount = "Y"\nrelay = "127\.0\.0\.1:47972"\nrelay_registration = "\/d\/relay\.hex"\n/);
  assert.match(t, /\[local\.seats\.other\.serve\]\nlisten = "127\.0\.0\.1:1"\n/);
  assert.match(t, /\n\[local\.seats\.tab\]\naccount = "Z"\nrelay = /);
  // Neither entry lets ask open a port on this network's router.
  assert.equal((t.match(/\nrelay_map_ports = false\n/g) || []).length, 2, t);
  assert.equal((t.match(/\[local\.seats\.other\]/g) || []).length, 1);
});

test("the relay listens on loopback only, lists the provers given, and admits the page's origin", () => {
  const a = relayArgs({ wt: 1, wss: 2, provers: 3, http: 4, cert: "c", key: "k", registration: "r", secret: "s", proversList: "p" });
  assert.deepEqual(a.filter((x) => /:\d+$/.test(x)), ["127.0.0.1:1", "127.0.0.1:3", "127.0.0.1:2", "http://127.0.0.1:4"]);
  assert.equal(a[a.indexOf("--provers") + 1], "p");
});

test("the tab is given the fragment ask wrote only if it is the pairing's and names no port the router mapped", async () => {
  const home = await mkdtemp(join(tmpdir(), "local-relay-"));
  const { fragment } = await pairing(home, "local", "tab", "cd".repeat(86));
  assert.equal(askedFragment(fragment, fragment), fragment);
  // As ask builds it after a mapping: the prover's own endpoint first, then the relay's part.
  assert.throws(() => askedFragment(`prover_direct=${"ef".repeat(86)}&${fragment}`, fragment), /router for a port/);
  assert.throws(() => askedFragment(`prover_wss=wss://203.0.113.9:1/x&prover_direct=${"ef".repeat(86)}&${fragment}`, fragment), /prover_wss, prover_direct/);
  assert.throws(() => askedFragment(fragment.replace(/relay=./, "relay=0"), fragment), /not the one its pairing gives/);
});
