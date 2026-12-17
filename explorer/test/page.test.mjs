// node --test explorer/test/page.test.mjs                       (replays test/devnet-*.json: no network)
// EXPLORER_LIVE=1 node --test explorer/test/page.test.mjs       (live devnet, read-only)
// EXPLORER_RECORD=1 node --test explorer/test/page.test.mjs     (live, and rewrites the recordings)
//
// The page in headless Chromium (Playwright from ~/tools/playwright, never installed here). The
// replayed run answers each RPC call from a recording of what the page asked devnet, so it checks
// the whole page, decryption included, on the chain's real bytes; an unrecorded call fails it.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { serve } from "./serve.mjs";
import { readTape, stamped } from "./tape.mjs";

const PW = process.env.PLAYWRIGHT || join(homedir(), "tools/playwright/node_modules/playwright/index.mjs");
const LIVE = !!process.env.EXPLORER_LIVE || !!process.env.EXPLORER_RECORD;
const RECORD = !!process.env.EXPLORER_RECORD;
// Where Playwright is not installed, the page tests are skipped; under PQTLSN_NO_SKIP (CI) that fails.
const NO_PW = !existsSync(PW) && `no Playwright at ${PW} (set PLAYWRIGHT)`;
if (NO_PW && process.env.PQTLSN_NO_SKIP) throw new Error(`PQTLSN_NO_SKIP: ${NO_PW}`);
const RPC = "https://api.devnet.solana.com/";

// A released, settled and closed devnet request (sol/DEVNET.md, a stranger's self request, 2026-12-11):
// its response is opened from its transactions alone.
const CLOSED = { request: "4pwjoHAwtqCt2J1cNhDP5srBiU79uqLy1q3eHbyFfHkc", tape: "devnet-4pwjoHAw.json", body: '"unixtime":1797131325', seat: "2YTP2FDVgDVo3pigKxkcu7KUjda1WqkrioXL1N8apwCs" };

const idle = () => document.body.dataset.done === "1";

// A replay runs only from a recording of the devnet deployment clusters.js names (tape.mjs); a
// test whose recording is missing or of another deployment is skipped, its reason naming the file.
const noTape = (name) => !LIVE && readTape(new URL(name, import.meta.url), "EXPLORER_RECORD=1 node --test explorer/test/page.test.mjs").skip;

// Every browser and server a test opened, closed after the file however its test ended (a test
// that times out or throws leaves nothing running to hold the process open).
const open_ = new Set();
after(async () => { for (const close of open_) await close(); });

/** The page at `#/route`, its RPC answered from recording `tapeName` (`edit(tape)` may change it);
 *  `throttle(method, n)` (n: the call's number) may answer instead with `{ status, body }` (an
 *  endpoint that limits or refuses), or null to let the call through. */
async function open(route, tapeName, edit = null, query = "cluster=devnet", throttle = null) {
  const { chromium } = await import(PW);
  const srv = await serve();
  const browser = await chromium.launch();
  const close = async () => { open_.delete(close); await browser.close(); srv.close(); };
  open_.add(close);
  try {
    return await load(browser, route, tapeName, edit, query, srv, close, throttle);
  } catch (e) {
    await close();
    throw e;
  }
}

async function load(browser, route, tapeName, edit, query, srv, close, throttle) {
  const page = await browser.newPage();
  // Every status line the page shows, kept as it changes (window.__statuses).
  await page.addInitScript(() => {
    window.__statuses = [];
    document.addEventListener("DOMContentLoaded", () => { const el = document.getElementById("status"); new MutationObserver(() => window.__statuses.push(el.textContent)).observe(el, { childList: true, characterData: true, subtree: true }); });
  });
  const errors = [];
  // A live endpoint's HTTP 429 is logged by the browser and asked again by the page: not an error.
  page.on("console", (m) => { if (m.type() === "error" && !(LIVE && /status of 429/.test(m.text()))) errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(e.message));
  const tapePath = tapeName && new URL(tapeName, import.meta.url);
  const tape = !LIVE && tapePath ? readTape(tapePath).tape : {};
  if (edit) edit(tape);
  const recorded = {};
  const unrecorded = [];
  // Every JSON-RPC call the page makes, by method: the budgets below are counted here, at the wire.
  const calls = { total: 0, byMethod: {} };
  await page.route(RPC, async (r) => {
    const req = JSON.parse(r.request().postData());
    calls.total++;
    calls.byMethod[req.method] = (calls.byMethod[req.method] || 0) + 1;
    const t = throttle?.(req.method, calls.total);
    if (t) return r.fulfill({ status: t.status, contentType: "application/json", body: JSON.stringify(t.body ?? {}) });
    const key = req.method + JSON.stringify(req.params);
    if (LIVE) {
      const res = await r.fetch();
      const body = await res.json();
      if (res.status() === 200 && !body.error) recorded[key] = body.result;
      return r.fulfill({ response: res, json: body });
    }
    if (!(key in tape)) { unrecorded.push(key.slice(0, 160)); return r.fulfill({ status: 500, body: "not in the recording" }); }
    return r.fulfill({ json: { jsonrpc: "2.0", id: req.id, result: tape[key] } });
  });
  await page.goto(`${srv.url}?${query}#/${route}`);
  await page.waitForFunction(idle, null, { timeout: LIVE ? 240000 : 60000 });
  const text = await page.textContent("main");
  const done = async () => {
    if (RECORD && tapePath) writeFileSync(tapePath, JSON.stringify(stamped(recorded), null, 0) + "\n");
    await close();
  };
  // The signatures the page was given for an address (from the recording, or live): a request's
  // budget is counted against the transactions it has.
  const sigsOf = (addr) => Object.entries(LIVE ? recorded : tape).filter(([k]) => k.startsWith(`getSignaturesForAddress["${addr}"`)).reduce((n, [, v]) => n + v.length, 0);
  return { page, text, errors, unrecorded, calls, sigsOf, done };
}

// What the page may ask the endpoint (a public one limits each address; ember saw the explorer
// hammer api.devnet.solana.com into HTTP 429 on a cold load: 64 calls in a minute, 34 refused).
const BUDGET = {
  // the genesis hash, the slot, the slot time (getRecentPerformanceSamples), one getProgramAccounts
  // sliced to the magic (the list without the bodies), one getMultipleAccounts for the requests on
  // screen and one for the seats.
  overview: 6,
  // the request and its seat (getMultipleAccounts each), its signatures (one page), one
  // getTransaction per transaction it has, the sentry's accounts (one getProgramAccounts), the slot
  // and the slot time.
  request: (txs) => 6 + txs,
};

test("a cold load of the overview stays within its call budget, and a reload asks almost nothing", { skip: NO_PW || noTape("devnet-overview.json"), timeout: 300000 }, async () => {
  const { page, text, errors, unrecorded, calls, done } = await open("", "devnet-overview.json");
  try {
    assert.deepEqual(unrecorded, []);
    assert.deepEqual(errors, []);
    assert.match(text, /✓ is devnet's/);
    assert.match(text, /Seats \(\d+/);
    assert.ok(calls.total <= BUDGET.overview, `a cold overview made ${calls.total} calls (budget ${BUDGET.overview}): ${JSON.stringify(calls.byMethod)}`);
    assert.equal(calls.byMethod.getTransaction || 0, 0, "the overview reads no transaction");
    assert.equal(calls.byMethod.getProgramAccounts, 1, "one getProgramAccounts lists the program");
    const before = calls.total;
    await page.reload();
    await page.waitForFunction(idle, null, { timeout: 60000 });
    assert.ok(calls.total - before <= 1, `a reload made ${calls.total - before} calls`);
  } finally {
    await done();
  }
});

test("the overview shows nothing under a list that fits on one page", { skip: NO_PW || (LIVE && "replay only") || noTape("devnet-overview.json"), timeout: 300000 }, async () => {
  const { text, errors, unrecorded, done } = await open("", "devnet-overview.json");
  try {
    assert.deepEqual(unrecorded, []);
    assert.deepEqual(errors, []);
    assert.match(text, /Requests \(0 open accounts\)/);
    assert.match(text, /Seats \(3\)/);
    assert.doesNotMatch(text, /null/, "no list is followed by the word null");
  } finally {
    await done();
  }
});

test("the overview names every account kind of the deployment it reads, decoding only those it has a layout for", { skip: NO_PW || (LIVE && "replay only") || noTape("devnet-overview.json"), timeout: 300000 }, async () => {
  const L = JSON.parse(readFileSync(new URL("../layouts.json", import.meta.url)));
  // The attestation accounts in the recording, by their names in `pqtlsn_sol_wire::attest` (written out here, not read
  // from layouts.json, so a generator that swapped two names fails).
  const ATTEST = { PQSLATT4: "attestation", PQSLTCA1: "ca", PQSLCRL1: "crl", PQSLTCB2: "tcb", PQSLQEI2: "qe" };
  const { page, errors, unrecorded, done } = await open("", "devnet-overview.json");
  try {
    assert.deepEqual(unrecorded, []);
    assert.deepEqual(errors, []);
    // "Accounts by layout": magic, count, what the page makes of it.
    const rows = (await page.$$eval("tr", (trs) => trs.map((tr) => [...tr.cells].map((c) => [c.textContent, c.className]))))
      .filter((r) => r.length === 3 && /^PQSL/.test(r[0][0])).map(([[m], , [what, cls]]) => ({ m, what, cls }));
    assert.ok(rows.some((r) => r.m === "PQSLATT4"), `the recording holds an attestation record: ${rows.map((r) => r.m)}`);
    for (const { m, what, cls } of rows) {
      assert.doesNotMatch(what, /unknown layout/, `${m}: the deployment's own build wrote it`);
      assert.notEqual(cls, "warn", `${m}: ${what}`);
      if (!Object.values(L.magic).includes(m)) assert.match(what, /not decoded/, `${m}: named, not decoded`);
      if (m in ATTEST) assert.ok(what.startsWith(`attest::${ATTEST[m]}:`), `${m}: named as attest::${ATTEST[m]}, not ${what}`);
    }
    for (const m of Object.keys(ATTEST)) assert.ok(rows.some((r) => r.m === m), `the recording's ${m} accounts are listed`);
  } finally {
    await done();
  }
});

test("a closed devnet request's response is opened from its transactions, every check passing", { skip: NO_PW || noTape(CLOSED.tape), timeout: 300000 }, async () => {
  const { page, text, errors, unrecorded, calls, sigsOf, done } = await open(`request/${CLOSED.request}`, CLOSED.tape);
  try {
    assert.deepEqual(unrecorded, [], "every RPC call is in the recording");
    const has = sigsOf(CLOSED.request);
    assert.ok(has > 0 && (calls.byMethod.getTransaction || 0) <= has, `opening the request read ${calls.byMethod.getTransaction} transactions; it has ${has}`);
    assert.ok(calls.total <= BUDGET.request(has), `opening one request made ${calls.total} calls (budget ${BUDGET.request(has)}): ${JSON.stringify(calls.byMethod)}`);
    assert.deepEqual(errors, []);
    assert.match(text, /There is no account at this address now/);
    assert.match(text, /✓ TLS_CHACHA20_POLY1305_SHA256/);
    assert.match(text, /✓ opens the pad commitment/);
    assert.match(text, /✓ opens the secret commitment of the statement/);
    assert.match(text, /✓ verifies under the seat's key \(one-time leaf \d+\)/);
    assert.match(text, /✓ opens the lock its endorsement signed/);
    assert.match(text, /✓ is the statement's, as the program found at Commit/);
    const tags = await page.$$eval("td", (tds) => tds.map((t) => t.textContent).filter((t) => /verifies|fails/.test(t)));
    assert.ok(tags.length >= 1 && tags.every((t) => t.startsWith("✓ verifies")), `record tags: ${tags}`);
    assert.ok(text.includes(CLOSED.body), "the decrypted body holds the server's answer");
    assert.ok(text.includes(`Served by seat ${CLOSED.seat}`));
    assert.doesNotMatch(text, /✗/);
    await page.setViewportSize({ width: 390, height: 800 });
    assert.ok((await page.evaluate(() => document.documentElement.scrollWidth)) <= 390, "nothing overflows a phone's width");
  } finally {
    await done();
  }
});

test("the same request with one ciphertext byte changed in its Write fails its tag and the seat's endorsement, which signs the records, while the released secret still opens", { skip: NO_PW || (LIVE && "replay only") || noTape(CLOSED.tape), timeout: 120000 }, async () => {
  const { b58decode, b58encode } = await import("../codec.js");
  const L = JSON.parse(readFileSync(new URL("../layouts.json", import.meta.url)));
  // A byte inside record 0's ciphertext: past the endorsement and the record's 5-byte header.
  const target = L.request_consts.BUFFER_RECORDS - L.request_consts.BUFFER_HEAD + 10;
  const flip = (tape) => {
    for (const [k, tx] of Object.entries(tape)) {
      if (!k.startsWith("getTransaction")) continue;
      for (const ix of tx.transaction.message.instructions) {
        const d = b58decode(ix.data);
        if (d[0] !== L.tags.WRITE) continue;
        const offset = d[1] | (d[2] << 8) | (d[3] << 16) | (d[4] << 24);
        const i = target - offset;
        if (i < 0 || 5 + i >= d.length) continue;
        d[5 + i] ^= 1;
        ix.data = b58encode(d);
        return;
      }
    }
    throw new Error("no Write of record 0 in the recording");
  };
  const { text, done } = await open(`request/${CLOSED.request}`, CLOSED.tape, flip);
  try {
    assert.match(text, /✗ fails/, "a record fails its tag");
    assert.match(text, /✗ does not verify under the seat's key/, "the seat's endorsement signs the records: the changed Write is not what it signed");
    assert.match(text, /✓ opens the secret commitment of the statement/, "the secret is still the seat's: only the records changed");
  } finally {
    await done();
  }
});

// A sentry reading's request (crates.io's document for anyhow 1.0.93): the checksum the sentry
// stored is in the response decrypted from the chain. Cargo's own index gives the same checksum.
const ANYHOW = { request: "HtMCoXaME78Hbje5Wu8BSce4ZbthKwSbqHxNuvVVy53r", tape: "devnet-HtMCoXaM.json", checksum: "4c95c10ba0b00a02636238b814946408b1322d5ac4760326e6fb8ec956d85775" };

test("a sentry reading's request opens to crates.io's document holding the checksum the sentry stored", { skip: NO_PW || noTape(ANYHOW.tape), timeout: 300000 }, async () => {
  const { text, errors, unrecorded, done } = await open(`request/${ANYHOW.request}`, ANYHOW.tape);
  try {
    assert.deepEqual(unrecorded, []);
    assert.deepEqual(errors, []);
    assert.match(text, /✓ opens the secret commitment of the statement/);
    assert.match(text, /✓ verifies under the seat's key/);
    assert.doesNotMatch(text, /✗/);
    assert.ok(text.includes(`anyhow 1.0.93 (first reading`), text.slice(0, 400));
    assert.ok(text.includes(`checksum ${ANYHOW.checksum} ✓ found in the decrypted body`));
    assert.ok(text.includes(`"checksum":"${ANYHOW.checksum}"`));
  } finally {
    await done();
  }
});

test("the devnet sentry's artifacts decode: checksums, a yank, the seat each reading is as good as", { skip: NO_PW || noTape("devnet-sentry.json"), timeout: 300000 }, async () => {
  const { text, errors, unrecorded, done } = await open("sentry", "devnet-sentry.json");
  try {
    assert.deepEqual(unrecorded, []);
    assert.deepEqual(errors, []);
    assert.match(text, /reads ?crates\.io/);
    assert.ok(text.includes(`anyhow 1.0.93`) && text.includes(ANYHOW.checksum));
    // log 0.4.10 is yanked on crates.io (cargo's index: yanked true, this checksum).
    assert.match(text, /log 0\.4\.10 +yanked/);
    assert.ok(text.includes("1b9ad466a945c9c40f6f9a449c55675547e59bc75a2722d4689042ab3ae80c9c"));
    assert.match(text, /As trustworthy as seat \w+ alone/);
  } finally {
    await done();
  }
});

// A pool request served by the devnet prover (sol/DEVNET.md), settled and closed: its
// query is read from its CreateRequest and the program's extractor (wasm) answers it on the bytes
// decrypted here.
const POOL = { request: "CBDX1fJWex2UEQFbqcn1jXwnc4MZvrXgbtfAJRLyE5ae", tape: "devnet-CBDX1fJW.json" };
const WASM_BUILT = existsSync(new URL("../pqtlsn_extract.wasm", import.meta.url));
if (!WASM_BUILT && process.env.PQTLSN_NO_SKIP) throw new Error("PQTLSN_NO_SKIP: explorer/pqtlsn_extract.wasm not built (seat/build.sh)");

test("a closed request's query is answered by the program's own extractor on the decrypted response", { skip: NO_PW || (!WASM_BUILT && "explorer/pqtlsn_extract.wasm not built (seat/build.sh)") || noTape(POOL.tape), timeout: 300000 }, async () => {
  const { text, errors, unrecorded, done } = await open(`request/${POOL.request}`, POOL.tape);
  try {
    assert.deepEqual(unrecorded, []);
    assert.deepEqual(errors, []);
    assert.doesNotMatch(text, /✗/);
    assert.match(text, /serverapi\.kraken\.com/);
    assert.match(text, /the JSON number at \/result\/unixtime/);
    assert.match(text, /✓ is the template digest the request names/);
    assert.match(text, /server's Datequery 0.*1797131478 \(JSON number\)✓ stands/);
    assert.ok(text.includes('"unixtime":1797131478'));
    // Settlement, from the Settle transaction's token balances: 286.23 out of the escrow = 92.2 + 90.2 + 5% of 182.4,
    // and the prover's bond of 94.71 back to it.
    assert.match(text, /the request's escrow\w+−286\.23 DREGG/);
    assert.match(text, /the prover\w+\+186\.91 DREGG/);
    assert.match(text, /the seat's owner4L2m9w6m5QmNZv3XgRKiNKLBgNXPXQYv8pZfmeKBRwBo\+90\.2 DREGG/);
    assert.match(text, /the builders\w+\+9\.12 DREGG/);
  } finally {
    await done();
  }
});

// A seat that endorsed a commitment under the authenticated engine and never released it: the
// request's Settle logged the missing release against it (pqtlsn/unreleased), which the seat's own
// transactions carry.
const UNRELEASED = { seat: "CkeQGbjeKxsfYDvZ2rHs37hRwtrEdKj1sfvA4T3fWRCh", request: "U7BkGvHsSxyH43WR3Cgx2QS98jrd76APDHDL97PS69C", tape: "devnet-CkeQGbje.json" };
// The recording must carry the event under the tag the program logs now (layouts.json): one made
// before the event was renamed from pqtlsn/silent holds a strike this explorer does not read.
const unreleasedTag = JSON.parse(readFileSync(new URL("../layouts.json", import.meta.url))).unreleased_event.tag;
const oldTag = (name) => !LIVE && existsSync(new URL(name, import.meta.url)) && !readFileSync(new URL(name, import.meta.url), "utf8").includes(Buffer.from(unreleasedTag).toString("base64"))
  && `${name} holds no ${unreleasedTag} event (recorded before the event was renamed from pqtlsn/silent): re-record a seat struck by the current program (EXPLORER_RECORD=1)`;

test("a seat's missing release is told from the ledger: a commitment it endorsed and never released, logged at Settle", { skip: NO_PW || noTape(UNRELEASED.tape) || oldTag(UNRELEASED.tape), timeout: 300000 }, async () => {
  const { text, errors, unrecorded, done } = await open(`seat/${UNRELEASED.seat}`, UNRELEASED.tape);
  try {
    assert.deepEqual(unrecorded, []);
    assert.deepEqual(errors, []);
    assert.match(text, /0 releases, 1 missing release logged against it/);
    assert.ok(text.includes(`${UNRELEASED.request}unreleased: committed inside its commit-by bound, not released by the release end, expired at the deadline. Logged against it.`));
  } finally {
    await done();
  }
});

test("live: the overview reads devnet and every current-layout fulfilled request's values are in its decrypted response", { skip: NO_PW || (!LIVE && "set EXPLORER_LIVE=1"), timeout: 600000 }, async () => {
  const { page, text, errors, done } = await open("", null);
  try {
    assert.deepEqual(errors, []);
    assert.match(text, /✓ is devnet's/);
    const fulfilled = await page.$$eval("tr", (rows) => rows.filter((r) => /^fulfilled/.test(r.children[1]?.textContent || "")).map((r) => r.querySelector("a").textContent));
    for (const req of fulfilled) {
      await page.goto(page.url().replace(/#.*$/, `#/request/${req}`));
      await page.waitForFunction(idle, null, { timeout: 240000 });
      const t = await page.textContent("main");
      assert.doesNotMatch(t, /✗/, req);
      assert.match(t, /✓ is the R the request account stores/, req);
      assert.match(t, /query 0.*\(JSON [a-z]+\) ✓ as stored/, `${req}: the extractor's value on the server's bytes is the chain's`);
    }
    console.log(`live: ${fulfilled.length} fulfilled request account(s) of the current layout checked`);
  } finally {
    await done();
  }
});

test("a devnet link naming other program ids reads devnet's own, and says it ignored them", { skip: NO_PW || (LIVE && "replay only") || noTape(CLOSED.tape), timeout: 120000 }, async () => {
  const attacker = "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR"; // any other address
  const { page, text, unrecorded, done } = await open(`request/${CLOSED.request}`, CLOSED.tape, null, `cluster=devnet&program=${attacker}&sol=${attacker}&sentry=${attacker}`);
  try {
    assert.deepEqual(unrecorded, [], "every call names devnet's own programs (the recording has no other)");
    assert.match(text, /✓ opens the secret commitment of the statement/);
    assert.equal(await page.inputValue("#program"), "FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb");
    assert.match(await page.textContent("#cluster-note"), /This link tried to set program=, sol=, sentry=: ignored/);
  } finally { await done(); }
});

test("behind an endpoint that limits (HTTP 429 every third call) and refuses listings (HTTP 403): the overview says what it cannot list and offers a lookup, through which a request opens with every check passing", { skip: NO_PW || (LIVE && "replay only") || noTape("devnet-overview.json") || noTape(CLOSED.tape), timeout: 300000 }, async () => {
  const seen = { listings: 0, limited: 0 };
  // Mainnet's public endpoint to a web page answers getProgramAccounts, like everything, with this.
  const throttle = (method, n) => {
    if (method === "getProgramAccounts") { seen.listings++; return { status: 403, body: { jsonrpc: "2.0", id: 1, error: { code: 403, message: "Access forbidden" } } }; }
    if (n % 3 === 0) { seen.limited++; return { status: 429, body: {} }; }
    return null;
  };
  const both = (tape) => Object.assign(tape, readTape(new URL("devnet-overview.json", import.meta.url)).tape, readTape(new URL(CLOSED.tape, import.meta.url)).tape);
  const { page, text, errors, unrecorded, done } = await open("", null, both, "cluster=devnet", throttle);
  try {
    assert.match(text, /✓ is devnet's/, "the cluster is read and checked");
    assert.match(text, /This endpoint does not list a program's accounts \(getProgramAccounts: Access forbidden \(403\)\), so the lists of open requests and seats cannot be drawn here/);
    assert.equal(seen.listings, 1, "asked once: a refusal is not asked again");
    assert.ok(seen.limited > 0);
    assert.ok((await page.evaluate(() => window.__statuses)).some((x) => /rate-limiting this page \(HTTP 429\): retrying in/.test(x)), "the page said it was retrying");
    await page.fill("#lookup input", CLOSED.request);
    await page.click("#lookup button");
    await page.waitForFunction((r) => document.body.dataset.route === `#/request/${r}` && document.body.dataset.done === "1", CLOSED.request, { timeout: 120000 });
    const t = await page.textContent("main");
    assert.match(t, /✓ opens the secret commitment of the statement/);
    assert.match(t, /✓ verifies under the seat's key/);
    assert.doesNotMatch(t, /✗/);
    assert.deepEqual(unrecorded, []);
    assert.deepEqual(errors.filter((e) => !/status of (403|429)/.test(e)), []);
  } finally {
    await done();
  }
});

test("a request by its requester and nonce: its address is derived (no listing) and opened", { skip: NO_PW || (LIVE && "replay only") || noTape("devnet-overview.json") || noTape(CLOSED.tape), timeout: 300000 }, async () => {
  const both = (tape) => Object.assign(tape, readTape(new URL("devnet-overview.json", import.meta.url)).tape, readTape(new URL(CLOSED.tape, import.meta.url)).tape);
  const { page, done } = await open("", null, both);
  try {
    // The closed request's CreateRequest carries its nonce and names its requester (the recording's
    // bytes, decoded as the page decodes them); the page is given those two and derives the address.
    const tape = readTape(new URL(CLOSED.tape, import.meta.url)).tape;
    const { Layouts, b58decode: dec } = await import("../codec.js");
    const { programInstructions } = await import("../rpc.js");
    const { CLUSTERS: C } = await import("../clusters.js");
    const L = new Layouts(JSON.parse(readFileSync(new URL("../layouts.json", import.meta.url), "utf8")));
    let found = null;
    for (const [k, v] of Object.entries(tape)) {
      if (!k.startsWith("getTransaction") || !v) continue;
      for (const ix of programInstructions(v, C.devnet.programs.sol, dec)) {
        const d = L.ixData(ix.data);
        if (d.name === "CREATE_REQUEST" && L.roles(d.name, ix.accounts, d).request === CLOSED.request) found = { signer: L.roles(d.name, ix.accounts, d).requester, nonce: d.nonce };
      }
    }
    assert.ok(found?.signer, "the requester and nonce of the recorded request");
    const inputs = page.locator("#lookup input");
    await inputs.nth(1).fill(found.signer);
    await inputs.nth(2).fill(String(found.nonce));
    await page.locator("#lookup button", { hasText: "open the request" }).click();
    await page.waitForFunction((r) => document.body.dataset.route === `#/request/${r}` && document.body.dataset.done === "1", CLOSED.request, { timeout: 120000 });
    assert.match(await page.textContent("main"), /✓ opens the secret commitment of the statement/);
  } finally {
    await done();
  }
});
