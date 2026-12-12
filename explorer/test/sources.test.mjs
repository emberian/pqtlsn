// node --test explorer/test/sources.test.mjs
// What the page keeps by hand is checked against where it comes from.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { FAULT, NO_ANSWER, PROGRAM_ERRORS, programErrorWords } from "../words.js";
import { CLUSTERS } from "../clusters.js";
import { SEAT_LEN, TAB_HEIGHT, KEY_RECORD_LEN, REQUEST } from "../../seat/web/chain.js";
import { seatLen } from "../codec.js";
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

test("the program's refusal codes are process.rs's, in pqtlsn-sol's words", () => {
  const body = src("sol/program/src/process.rs").split("pub mod err {")[1].split("\n}")[0];
  const codes = [...body.matchAll(/pub const (\w+): u32 = (\d+);/g)].map(([, k, v]) => [Number(v), k]);
  assert.deepEqual(PROGRAM_ERRORS.map(([c, n]) => [c, n]), codes);
  const base = src("sol/client/src/errors.rs").split("pub const BASE: &[(u32, &str, &str)] = &[")[1].split("];")[0];
  const rows = [...base.matchAll(/\((\d+), "([A-Z_]+)", "((?:[^"\\]|\\.)*)"\)/g)].map(([, c, n, t]) => [Number(c), n, t]);
  assert.deepEqual(PROGRAM_ERRORS, rows);
  // Only the program's own instruction's code is worded: another program's code 37 is not ENGINE.
  const at = (i) => ["other", "sol"][i];
  assert.match(programErrorWords({ InstructionError: [1, { Custom: 37 }] }, "sol", at), /^ENGINE \(code 37\)/);
  assert.equal(programErrorWords({ InstructionError: [0, { Custom: 37 }] }, "sol", at), null);
});

test("mainnet and devnet are sol/wire/src/cluster.rs's", () => {
  const rs = src("sol/wire/src/cluster.rs");
  const one = (name) => {
    const body = rs.split(`pub const ${name}: Cluster = Cluster {`)[1].split("};")[0];
    const f = (k) => { const m = body.match(new RegExp(`${k}: (?:Some\\()?"([^"]+)"`)); return m ? m[1] : null; };
    const apps = Object.fromEntries(["escrow", "lockfile", "sentry", "feeds", "consumer"].map((k) => [k, f(k)]));
    return { genesis: f("genesis"), rpc: f("rpc"), program: f("program"), mint: f("mint"), apps };
  };
  for (const [k, name] of [["mainnet", "MAINNET"], ["devnet", "DEVNET"]]) {
    const w = one(name), e = CLUSTERS[k];
    assert.equal(e.genesis, w.genesis, k);
    // A cluster with no default endpoint there (mainnet: its public one refuses web pages) has none here.
    assert.equal(e.rpc || null, w.rpc, k);
    assert.equal(e.mint, w.mint, k);
    assert.equal(e.programs.sol, w.program, k);
    for (const [app, id] of Object.entries(w.apps)) assert.equal(e.programs[app], id, `${k} ${app}`);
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
  // The one thing kept beyond the session: the endpoint the visitor chose, in clusters.js, under its
  // one key (`rpcKey`); no other module touches localStorage.
  const LOCAL = "const local = () => { try { return globalThis.localStorage || null; } catch { return null; } };";
  for (const f of FILES.filter((f) => f.endsWith(".js"))) {
    let s = readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
    if (f === "clusters.js") {
      assert.ok(s.includes(LOCAL), "clusters.js reaches localStorage through `local` alone");
      assert.deepEqual(s.match(/storage\?\.setItem\([^,]*,/g), ["storage?.setItem(rpcKey(name),"], "and writes only the endpoint's key");
      s = s.replace(LOCAL, "");
    }
    assert.doesNotMatch(s, /sendTransaction|simulateTransaction|requestAirdrop|signTransaction|signMessage|localStorage|eval\(|new Function|innerHTML|insertAdjacentHTML|document\.write/, f);
  }
});

test("the seat page's rent figures are the layouts' (a CreateSeat's summary before a wallet signs)", () => {
  const L = JSON.parse(src("explorer/layouts.json"));
  assert.equal(SEAT_LEN, seatLen(L, TAB_HEIGHT));
  const wasm = src("seat/wasm/src/lib.rs");
  assert.match(wasm, new RegExp(`pub const TAB_HEIGHT: usize = ${TAB_HEIGHT};`), "the tab key's height is the wasm seat's");
  assert.equal(KEY_RECORD_LEN, L.seat_consts.KEY_LEN);
});

test("the seat page looks for its work where the layouts put a request's magic, state, deadline and seats", () => {
  const L = JSON.parse(src("explorer/layouts.json"));
  const at = Object.fromEntries(L.request_head.fields.map((f) => [f.name, f]));
  assert.equal(REQUEST.magic, L.magic.request);
  assert.equal(REQUEST.state, at.STATE.at);
  assert.equal(REQUEST.open, L.states.OPEN);
  assert.deepEqual([REQUEST.deadline, at.DEADLINE_SLOT.len], [at.DEADLINE_SLOT.at, 8]);
  assert.deepEqual([REQUEST.seats, REQUEST.maxSeats], [at.SEATS.at, L.request_consts.MAX_SEATS]);
  assert.equal(at.SEATS.len, 32 * REQUEST.maxSeats);
  assert.deepEqual([REQUEST.engines, REQUEST.authenticatedOnly], [at.ENGINES.at, L.engines.AUTHENTICATED_ONLY]);
  assert.equal(REQUEST.struck, at.STRUCK.at);
  assert.ok(REQUEST.engines > REQUEST.deadline && REQUEST.struck > REQUEST.deadline, "both in the slice the tab reads from the deadline on");
});
