// node --test explorer/test/sources.test.mjs
// What the page keeps by hand is checked against where it comes from.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { FAULT, NO_ANSWER } from "../words.js";
import { CLUSTERS } from "../clusters.js";
import { CLUSTERS as SEAT_CLUSTERS, SEAT_LEN, KEY_RECORD_LEN } from "../../seat/web/chain.js";
import { FILES } from "./serve.mjs";

const root = new URL("../../", import.meta.url);
const src = (p) => readFileSync(new URL(p, root), "utf8");

test("the program's fault and no-answer codes are the page's", () => {
  const open = src("sol/program/src/open.rs");
  const mod = (name) => {
    const body = open.split(`pub mod ${name} {`)[1].split("}")[0];
    return Object.fromEntries([...body.matchAll(/pub const (\w+): u32 = (0x[0-9a-f]+|\d+);/g)].map(([, k, v]) => [k, Number(v)]));
  };
  assert.deepEqual(mod("fault"), FAULT);
  assert.deepEqual(mod("no_answer"), NO_ANSWER);
});

test("devnet's program, mint and genesis are the seat page's", () => {
  const a = CLUSTERS.devnet, b = SEAT_CLUSTERS.devnet;
  assert.equal(a.programs.sol, b.program);
  assert.equal(a.mint, b.mint);
  assert.equal(a.genesis, b.genesis);
  assert.equal(a.rpc, b.rpc[0]);
});

test("mainnet and devnet in both pages are crates/pqtlsn-sol-wire/src/cluster.rs's", () => {
  const rs = src("crates/pqtlsn-sol-wire/src/cluster.rs");
  const one = (name) => {
    const body = rs.split(`pub const ${name}: Cluster = Cluster {`)[1].split("};")[0];
    const f = (k) => { const m = body.match(new RegExp(`${k}: (?:Some\\()?"([^"]+)"`)); return m ? m[1] : null; };
    return { genesis: f("genesis"), rpc: f("rpc"), program: f("program"), mint: f("mint") };
  };
  for (const [k, name] of [["mainnet", "MAINNET"], ["devnet", "DEVNET"]]) {
    const w = one(name), e = CLUSTERS[k], s = SEAT_CLUSTERS[k];
    assert.equal(e.genesis, w.genesis, k);
    assert.equal(s.genesis, w.genesis, k);
    // A cluster with no default endpoint there (mainnet: its public one refuses web pages) has none here.
    assert.equal(e.rpc || null, w.rpc, k);
    assert.equal(s.rpc[0] || null, w.rpc, k);
    assert.equal(e.mint, w.mint, k);
    assert.equal(s.mint, w.mint, k);
    assert.equal(e.programs.sol, w.program, k);
    assert.equal(s.program || null, w.program, k);
  }
});

test("devnet's program ids are sol/DEVNET.md's, and a program it does not list is not deployed here", () => {
  const md = src("sol/DEVNET.md");
  const row = (name) => (md.match(new RegExp(`^\\| ${name} \\| \\[\`([1-9A-HJ-NP-Za-km-z]{32,44})\``, "m")) || [])[1] || null;
  const P = CLUSTERS.devnet.programs;
  assert.equal(P.sol, row("sol-pqtlsn"));
  assert.equal(P.consumer, row("example consumer"));
  assert.equal(P.sentry, row("registry sentry"));
  assert.equal(CLUSTERS.devnet.mint, row("DREGG \\(devnet test\\) mint"));
  // The deployment table: any program it lists beyond these must be in clusters.js too.
  const table = md.slice(md.indexOf("| | address |"), md.indexOf("\n\n", md.indexOf("| | address |")));
  for (const [k, word] of [["escrow", /escrow/i], ["lockfile", /lockfile/i], ["feeds", /feeds/i]]) {
    const listed = table.split("\n").find((l) => word.test(l.split("|")[1] || ""));
    if (listed) assert.equal(P[k], (listed.match(/\[`([1-9A-HJ-NP-Za-km-z]{32,44})`/) || [])[1], `${k} is deployed (sol/DEVNET.md): add its id to clusters.js`);
    else assert.equal(P[k], null, `${k}: in clusters.js but not deployed per sol/DEVNET.md`);
  }
});

test("every module the page imports is served, and nothing else in explorer/ is", () => {
  const dir = new URL("../", import.meta.url);
  const seen = new Set(["index.html", "layouts.json", "layouts-sol.json", "combos.json", "pqtlsn_extract.wasm"]);
  const todo = ["explorer.js"];
  while (todo.length) {
    const f = todo.pop();
    if (seen.has(f)) continue;
    seen.add(f);
    for (const [, m] of readFileSync(new URL(f, dir), "utf8").matchAll(/from "\.\/([\w.-]+\.js)"/g)) todo.push(m);
  }
  assert.deepEqual([...seen].sort(), [...FILES].sort());
  const html = readFileSync(new URL("index.html", dir), "utf8");
  assert.match(html, /<script type="module" src="explorer.js"><\/script>/);
  for (const f of readdirSync(dir).filter((f) => /\.(js|json|html)$/.test(f))) assert.ok(FILES.includes(f), `${f} is in explorer/ but not served`);
});

test("the page makes only reads: no transaction, signing or key API is referenced", () => {
  for (const f of FILES.filter((f) => f.endsWith(".js"))) {
    const s = readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
    assert.doesNotMatch(s, /sendTransaction|simulateTransaction|requestAirdrop|signTransaction|signMessage|localStorage|eval\(|new Function|innerHTML|insertAdjacentHTML|document\.write/, f);
  }
});

test("the seat page's rent figures are the layouts' (a CreateSeat's summary before a wallet signs)", () => {
  const L = JSON.parse(src("explorer/layouts.json"));
  assert.equal(SEAT_LEN, L.seat.len);
  assert.equal(KEY_RECORD_LEN, L.seat_consts.KEY_LEN);
});
