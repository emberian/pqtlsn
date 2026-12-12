// What a link can and cannot do to the demo pages' cluster (sol/apps/lib/chain.js), and what the
// pages tell a visitor before a wallet signs: the browser-path review's F1 and F2, in Node. The
// same hostile links in a browser are in pages.test.mjs.
//
//   node --test sol/apps/test/links.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..", "..");
const site = mkdtempSync(join(tmpdir(), "pqtlsn-apps-links-"));
execFileSync("node", [join(root, "seat", "site.mjs"), "--no-build", "--out", site], { stdio: "ignore", env: { ...process.env, SEAT_COMMIT: "test" } });
process.on("exit", () => rmSync(site, { recursive: true, force: true }));
const mod = (p) => import(pathToFileURL(join(site, "sol", p)).href);

const { b58encode, b58decode } = await mod("explorer/codec.js");
const { CLUSTERS } = await mod("explorer/clusters.js");
const { clusterFromQuery, scope, mine, SERVICES } = await mod("lib/chain.js");
const { summarize: summarizeIn, ata, pda, createAtaIx, transferIx } = await mod("solana.js");
const { EscrowIx } = await mod("lib/escrow.js");

const key = (n) => b58encode(new Uint8Array(32).fill(n));
const ATTACKER = key(7), VICTIM = key(3);
const hostile = (cluster) => new URLSearchParams({ cluster, rpc: "https://api.devnet.solana.com", sol: ATTACKER, escrow: ATTACKER, lockfile: ATTACKER, sentry: ATTACKER, mint: ATTACKER, seat: ATTACKER, prover: ATTACKER, sentryAdmin: ATTACKER, builder: ATTACKER, program: ATTACKER });
const rent = async (n) => (n + 128) * 6960;
/** What the page shows before a wallet signs on cluster `c`, `payer` paying. */
const summarize = async (c, payer, txs, spend, rentOf) => summarizeIn(scope(c), payer, txs, spend, rentOf, await mine(c, payer));

test("a named cluster's program ids, mint and services are the page's own, whatever the link says", () => {
  for (const name of ["devnet", "mainnet"]) {
    const c = clusterFromQuery(hostile(name));
    assert.equal(c.name, name);
    assert.equal(c.custom, false);
    assert.deepEqual({ ...c.programs }, CLUSTERS[name].programs);
    assert.equal(c.mint, CLUSTERS[name].mint);
    assert.deepEqual({ ...c.services }, SERVICES[name]);
    assert.ok(!JSON.stringify({ programs: c.programs, services: c.services, mint: c.mint }).includes(ATTACKER));
    assert.deepEqual([...c.ignored].sort(), ["builder", "escrow", "lockfile", "mint", "program", "prover", "seat", "sentry", "sentryAdmin", "sol"]);
    assert.throws(() => { c.programs.escrow = ATTACKER; });
  }
  assert.equal(clusterFromQuery(hostile("mainnet")).programs.escrow, null, "mainnet has no escrow, and a link gives it none");
});

test("a custom cluster takes nothing from the link: no ids, no endpoint, no services, no project labels", () => {
  for (const name of ["custom", "localnet", "anything"]) {
    const c = clusterFromQuery(hostile(name));
    assert.equal(c.name, "custom");
    assert.equal(c.custom, true);
    assert.equal(c.entered, false);
    assert.equal(c.url, null);
    assert.equal(c.mint, null);
    assert.ok(Object.values(c.programs).every((v) => v === null));
    assert.deepEqual(Object.keys(c.services), []);
    assert.equal(c.wallet, "solana:localnet");
  }
});

test("a page asks no wallet to sign for a program its cluster does not know", async () => {
  const c = clusterFromQuery(new URLSearchParams({ cluster: "devnet" }));
  const evil = { program: b58decode(ATTACKER), keys: [{ key: b58decode(VICTIM), signer: true, writable: true }], data: Uint8Array.of(1) };
  await assert.rejects(summarize(c, b58decode(VICTIM), [[evil]], {}, rent), new RegExp(`names program ${ATTACKER}, not devnet's built into this page: nothing was signed`));
  // Mainnet knows the system programs and sol-pqtlsn's id, none of its applications.
  const m = clusterFromQuery(new URLSearchParams({ cluster: "mainnet", escrow: ATTACKER }));
  await assert.rejects(summarize(m, b58decode(VICTIM), [[evil]], {}, rent), /, not mainnet's .*: nothing was signed/);
});

test("Accept is summarised by full program id, the visitor's writable accounts and the most that leaves them", async () => {
  const c = clusterFromQuery(new URLSearchParams({ cluster: "devnet" }));
  const eix = new EscrowIx({ program: c.programs.escrow, mint: c.mint, pda });
  const myToken = await ata(VICTIM, c.mint);
  const accept = await eix.accept(VICTIM, b58decode(key(5)), myToken, new Uint8Array(32));
  const s = await summarize(c, b58decode(VICTIM), [[accept]], { tokens: 10_000_000n }, rent);
  assert.deepEqual(s.txs[0].programs.map((p) => p.id), [CLUSTERS.devnet.programs.escrow]);
  assert.match(s.txs[0].programs[0].words, /the escrow \(the project's, devnet\)/);
  assert.deepEqual(s.txs[0].writable.map((w) => w.address).sort(), [VICTIM, b58encode(myToken)].sort());
  assert.equal(s.tokens, 10_000_000n);
  assert.equal(s.lamports, 5000n, "one signature's fee, nothing else in lamports");
});

test("System transfers and associated-account creations from the payer are counted from the instructions", async () => {
  const c = clusterFromQuery(new URLSearchParams({ cluster: "devnet" }));
  const transfer = transferIx(VICTIM, key(6), 1_000_000n);
  const s = await summarize(c, b58decode(VICTIM), [[await createAtaIx(VICTIM, VICTIM, c.mint), transfer]], { rentBytes: [100] }, rent);
  assert.equal(s.lamports, 1_000_000n + 5000n + BigInt(await rent(170)) + BigInt(await rent(100)));
});
