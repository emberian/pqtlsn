// The browser subset of the matrix is the table's (explorer/combos.json, printed from the wire
// crate's `combos`): `run-chain.mjs --list` offers one run for each engine of every row it can
// drive that the table serves on a browser seat (a self-proving joint request, fully disclosed
// or a fact), names every other browser-served row as not driven, and offers nothing the table
// refuses for a browser seat. Offline: no browser, no chain.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const C = JSON.parse(readFileSync(new URL("../explorer/combos.json", import.meta.url)));
const script = fileURLToPath(new URL("run-chain.mjs", import.meta.url));
const name = (p) => [p.mode, p.disclosure, p.shape, p.check, p.prover_pay].join("/");

test("run-chain.mjs --list is the table's browser rows: each driven under all its engines, or named", () => {
  const r = spawnSync(process.execPath, [script, "--list"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const runs = r.stdout.trim().split("\n");
  const named = r.stderr.trim().split("\n").filter(Boolean);
  const served = C.policies.filter((p) => !p.refused && p.seats.includes("browser"));
  assert.ok(served.length > 0);
  let driven = 0;
  for (const p of served) {
    if (named.includes(`not driven by this script: ${name(p)}`)) continue;
    const d = p.disclosure === "full" ? "" : `--disclosure ${p.disclosure} `;
    for (const e of p.engines) assert.ok(runs.includes(`${d}--check ${p.check} --engine ${e}`), `${name(p)} under ${e} is neither run nor named`);
    driven += p.engines.length;
  }
  assert.equal(runs.length, driven, "a run the table has no row for");
  assert.ok(driven >= 8, "the three checks under both engines and the two facts at least");
  // Every self-proving joint row is driven: what is only named needs a claimant.
  for (const p of served) assert.equal(named.includes(`not driven by this script: ${name(p)}`), p.mode === "pool", name(p));
  // What the table refuses for a browser seat (a tail) is never offered.
  for (const p of C.policies.filter((p) => !p.refused && !p.seats.includes("browser"))) assert.ok(!named.includes(`not driven by this script: ${name(p)}`) && p.shape !== "joint", name(p));
});

test("a run the table has no browser-seat row for is refused before anything starts", () => {
  for (const [args, why] of [
    [["--check", "tags", "--engine", "resumption"], /under authenticated or asymmetric only/],
    [["--check", "close"], /no such request for a browser seat/],
    // A fact is proved under the asymmetric engine, and the table has no fact under a check.
    [["--disclosure", "fact", "--engine", "authenticated"], /on a browser seat under asymmetric only/],
    [["--disclosure", "fact", "--check", "tags"], /no such request for a browser seat/],
    [["--disclosure", "fact+subject", "--other-seat"], /the refutation of the fully disclosed row/],
  ]) {
    const r = spawnSync(process.execPath, [script, "--dir", "unused", ...args], { encoding: "utf8" });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, why);
  }
});
