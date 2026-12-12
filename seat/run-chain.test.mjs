// The browser subset of the matrix is the tables' (explorer/combos.json, printed by sol-wire's
// `combos` example): `run-chain.mjs --list` offers one run for each engine of every default row it
// can drive that the tables serve on a browser seat (a self-proving joint request; `pqtlsn-sol ask`
// writes its mode's default engines, so only default rows are asked), names every other default
// browser-served row as not driven with its reason (a pool request needs a prover daemon; the tab's
// limits serve no prover-held tail), and offers nothing the tables refuse for a browser seat.
// Offline: no browser, no chain.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const C = JSON.parse(readFileSync(new URL("../explorer/combos.json", import.meta.url)));
const script = fileURLToPath(new URL("run-chain.mjs", import.meta.url));
const name = (p) => [p.mode, p.shape, p.check, p.prover_pay, p.allows].join("/");

test("run-chain.mjs --list is the table's browser rows: each driven under all its engines, or named", () => {
  const r = spawnSync(process.execPath, [script, "--list"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const runs = r.stdout.trim().split("\n");
  const named = r.stderr.trim().split("\n").filter(Boolean).map((l) => l.replace(/ \(.*\)$/, ""));
  const served = C.policies.filter((p) => !p.refused && p.default && p.seats.includes("browser"));
  assert.ok(served.length > 0);
  let driven = 0;
  for (const p of served) {
    if (named.includes(`not driven by this script: ${name(p)}`)) continue;
    for (const e of p.engines) assert.ok(runs.includes(`--check ${p.check} --engine ${e}`), `${name(p)} under ${e} is neither run nor named`);
    driven += p.engines.length;
  }
  assert.equal(runs.length, driven, "a run the table has no row for");
  assert.ok(driven >= 6, "the three checks under both engines at least");
  // Every self-proving joint row is driven: what is only named needs a prover daemon or a tail.
  for (const p of served) assert.equal(named.includes(`not driven by this script: ${name(p)}`), p.mode === "pool" || p.shape !== "joint", name(p));
  // What the tables refuse for a browser seat is never offered nor named.
  for (const p of C.policies.filter((p) => !p.refused && !p.seats.includes("browser"))) assert.ok(!named.includes(`not driven by this script: ${name(p)}`), name(p));
});

test("a run the table has no browser-seat row for is refused before anything starts", () => {
  for (const [args, why] of [
    [["--check", "tags", "--engine", "resumption"], /under authenticated or asymmetric only/],
    [["--check", "close"], /no such request for a browser seat/],
    [["--transport", "quic"], /--transport webtransport\|wss/],
  ]) {
    const r = spawnSync(process.execPath, [script, "--dir", "unused", ...args], { encoding: "utf8" });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, why);
  }
});
