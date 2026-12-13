// The demo pages in headless Chromium (Playwright), served as seat/site.mjs assembles them:
//
//   node --test sol/apps/test/pages.test.mjs                  replay recorded devnet RPC (offline)
//   APPS_RECORD=1 node --test sol/apps/test/pages.test.mjs    live devnet reads, rewriting the tapes
//   APPS_LIVE_WRITE=1 APPS_KEY_A=a.json APPS_KEY_B=b.json node --test sol/apps/test/pages.test.mjs
//        live devnet writes: two funded throwaway keys (Solana keypair files) as injected Wallet
//        Standard wallets; creates an attestation and a payment and settles it (minutes; costs devnet SOL)
//
// PLAYWRIGHT=<path to playwright/index.mjs> (default ~/tools/playwright).

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join, dirname, extname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..", "..");
const { b58encode: b58 } = await import(pathToFileURL(join(root, "explorer", "codec.js")).href);
const { readTape, stamped } = await import(pathToFileURL(join(root, "explorer", "test", "tape.mjs")).href);
const { readKeypair, freshKeypair, injectWallet: injectNodeWallet, confirmSummaries } = await import(pathToFileURL(join(root, "seat", "node-key.mjs")).href);
const PW = process.env.PLAYWRIGHT || join(homedir(), "tools/playwright/node_modules/playwright/index.mjs");
const NO_PW = !existsSync(PW) && `no Playwright at ${PW} (set PLAYWRIGHT)`;
// Without Playwright the page tests are skipped; under PQTLSN_NO_SKIP (CI) that fails.
if (NO_PW && process.env.PQTLSN_NO_SKIP) throw new Error(`PQTLSN_NO_SKIP: ${NO_PW}`);
const RECORD = !!process.env.APPS_RECORD, WRITE = !!process.env.APPS_LIVE_WRITE;
// A replay runs only from a recording of the devnet deployment explorer/clusters.js names
// (explorer/test/tape.mjs); a missing recording or one of another deployment skips its test by name.
const noTape = (tape) => !(RECORD || WRITE) && readTape(join(here, `${tape}.json`), "APPS_RECORD=1 node --test sol/apps/test/pages.test.mjs").skip;
const RPC = "https://api.devnet.solana.com";
// The devnet attestation of sol/DEVNET.md ("A lockfile attestation, filled by a keeper and then
// flagged"): subject 9JNNrMfs…, 12 crates.io entries, log 0.4.10 yanked, time 0.3.36 with an advisory.
const SUBJECT = "9JNNrMfsoYrPS7sKfH1zHfbXfm57BKiP6gqvYH5gxXWz";
const ATTESTATION = "Dce1qwyP2UPvPmhzdzbAmyo5BAqJPKhcNLwyTuFLeBTC";

let site, server, base;
async function up() {
  if (server) return;
  site = mkdtempSync(join(tmpdir(), "pqtlsn-apps-pages-"));
  execFileSync("node", [join(root, "seat", "site.mjs"), "--no-build", "--out", site], { stdio: "ignore", env: { ...process.env, SEAT_COMMIT: "test" } });
  const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".json": "application/json", ".wasm": "application/wasm", ".svg": "image/svg+xml" };
  server = createServer((req, res) => {
    let p = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (p.endsWith("/")) p += "index.html";
    const f = join(site, p);
    if (!f.startsWith(site) || !existsSync(f)) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "content-type": TYPES[extname(f)] || "application/octet-stream" });
    res.end(readFileSync(f));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
}
after(() => { server?.close(); server?.closeAllConnections?.(); if (site) rmSync(site, { recursive: true, force: true }); });

/** A Wallet Standard wallet in the page holding `key` (seat/node-key.mjs), and a visitor who
 *  confirms each signing summary (kept in `window.__signSummaries`). */
async function injectWallet(page, key, name) {
  await confirmSummaries(page);
  return injectNodeWallet(page, key, { name, chain: "solana:devnet" });
}

/** A page whose devnet RPC is replayed from `tape` (or live, and recorded when APPS_RECORD). Reads
 *  are counted per method. `edit(method, params, result)` may change a replayed answer;
 *  `throttle(method, params, n)` (n: the call's number) may answer instead, `{ status, body }` (an
 *  endpoint that limits or refuses), or null to let the call through. */
async function open(browser, path, tape, { edit = null, missing = null, throttle = null, live = RECORD || WRITE } = {}) {
  await up();
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error" && !/status of 429/.test(m.text())) errors.push(m.text()); });
  const tapePath = tape && join(here, `${tape}.json`);
  const recorded = {}, calls = {};
  let served = 0;
  const replay = !live && tapePath ? readTape(tapePath).tape : {};
  await page.route(`${RPC}/**`, async (r) => r.fallback());
  await page.route(RPC, async (r) => {
    const body = JSON.parse(r.request().postData());
    const k = `${body.method}${JSON.stringify(body.params)}`;
    calls[body.method] = (calls[body.method] || 0) + 1;
    const t = throttle?.(body.method, body.params, ++served);
    if (t) return r.fulfill({ status: t.status, contentType: "application/json", body: JSON.stringify(t.body ?? {}) });
    if (live) {
      const res = await r.fetch();
      const j = await res.json().catch(() => null);
      if (j && !j.error && res.status() === 200) recorded[k] = j.result;
      return r.fulfill({ response: res });
    }
    if (!(k in replay)) {
      // The pages read the devnet test mint's decimals (one account, recorded after the tapes
      // were): Token-2022, 6 decimals, as sol/DEVNET.md says.
      const isMint = body.method === "getMultipleAccounts" && body.params[0].length === 1 && body.params[0][0] === DEV.mint;
      const m = isMint ? { context: { slot: SLOT }, value: [{ owner: TOKEN22, lamports: 1e7, data: [Buffer.from(mintAccount().data).toString("base64"), "base64"], executable: false, rentEpoch: 0 }] }
        : missing ? missing(body.method, body.params) : undefined;
      if (m !== undefined) return r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ jsonrpc: "2.0", id: body.id, result: m }) });
      return r.fulfill({ status: 500, body: JSON.stringify({ error: `not in the tape: ${k.slice(0, 200)}` }) });
    }
    const result = edit ? edit(body.method, body.params, structuredClone(replay[k])) : replay[k];
    return r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ jsonrpc: "2.0", id: body.id, result }) });
  });
  return { ctx, page, errors, calls, save: () => { if (RECORD && tapePath) writeFileSync(tapePath, JSON.stringify(stamped(recorded)) + "\n"); } };
}

const text = (page, sel) => page.locator(sel).innerText();
/** Opens every fold of a payment's view (all its terms, the other routes, conceding), as a visitor
 *  clicking each. */
const openFolds = (page) => page.evaluate(() => document.querySelectorAll("#view details").forEach((d) => { d.open = true; }));
/** The text of `sel` with every fold in it open, as a visitor clicking each: a closed <details>
 *  renders no text (the watchtower folds each entry's evidence, the checks, the terms, the badge). */
const allText = async (page, sel) => { await page.locator(sel).evaluate((el) => el.querySelectorAll("details").forEach((d) => { d.open = true; })); return page.locator(sel).innerText(); };

test("watchtower: the devnet attestation, every reader check made in the browser, within its RPC budget", { skip: NO_PW || (WRITE && "write run") || noTape("tape-watchtower"), timeout: 300000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const { page, errors, calls, save } = await open(browser, "", "tape-watchtower");
    await page.goto(`${base}/sol/watchtower/#program=${SUBJECT}`);
    await page.locator(`#att-${ATTESTATION}`).waitFor({ timeout: RECORD ? 240000 : 60000 });
    save();
    // The verdict leads, in words, before anything is opened.
    assert.match(await text(page, `#att-${ATTESTATION} .verdict`), /^COMPLETE · 12 of 12 entries checked · 2 flags$/);
    // A program with several attestations: the newest in full, each older one folded to its verdict line.
    const cards = await page.locator("#view > .card").evaluateAll((l) => l.map((c) => [c.tagName, c.open ?? null, c.querySelector(".verdict")?.innerText]));
    assert.equal(cards[0][0], "DIV", "the newest is shown in full");
    for (const [tag, open, line] of cards.slice(1)) { assert.equal(tag, "DETAILS"); assert.equal(open, false, "older ones start closed"); assert.match(line, /^[A-Z]+ · \d+ of \d+ entries checked( · \d+ flags?)? · created /); }
    const t = await allText(page, `#att-${ATTESTATION}`);
    assert.match(t, /COMPLETE/);
    assert.match(t, /recomputed here from the posted entries: equal/);
    assert.match(t, /signed by the upgrade authority 4zrxtw5c\S+, still the program's/);
    assert.match(t, /log 0\.4\.10/);
    assert.match(t, /YANKED/);
    assert.match(t, /ADVISORY time 0\.3\.36: GHSA-r6v5-fh4h-64xc/);
    assert.match(t, /the crates\.io sentry this site knows/);
    assert.match(t, /OSV: \d+ of 12 entries read, \d+ with an advisory/);
    assert.equal((t.match(/✓ 2YTP…pwCs read this checksum · first/g) || []).length, 12, "each of the 12 entries read by the bb2 seat with the lockfile's checksum (its first reading; log 0.4.10 has a later one too)");
    const n = Object.values(calls).reduce((a, b) => a + b, 0);
    // The page's reads, and one for the cluster's slot time (getRecentPerformanceSamples).
    assert.ok(n <= 10, `at most 10 RPC calls for a 12-entry attestation, made ${n}: ${JSON.stringify(calls)}`);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("watchtower: one changed byte of a posted checksum fails the digest and that entry's reading", { skip: NO_PW || ((RECORD || WRITE) && "replay only") || noTape("tape-watchtower"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const flip = (method, params, result) => {
      if (method !== "getProgramAccounts" || params[0] !== "3APsKsVfativarp96qeeGXC9GBB9A72pJfcVNQgXSnYX" || !JSON.stringify(params).includes(SUBJECT)) return result;
      const list = Array.isArray(result) ? result : result.value;
      for (const a of list) {
        const d = Buffer.from(a.account.data[0], "base64");
        const head = JSON.parse(readFileSync(join(site, "sol/explorer/layouts-sol.json"), "utf8")).lockfile.attestation.len;
        d[head] ^= 1; // the first entry's checksum, first byte
        a.account.data[0] = d.toString("base64");
      }
      return result;
    };
    const { page } = await open(browser, "", "tape-watchtower", { edit: flip });
    await page.goto(`${base}/sol/watchtower/#program=${SUBJECT}`);
    await page.locator(`#att-${ATTESTATION}`).waitFor({ timeout: 60000 });
    const t = await allText(page, `#att-${ATTESTATION}`);
    assert.match(t, /✗ Failed here: digest differs\./, "the verdict names the failed check");
    assert.match(t, /✗ recomputed here, and it differs from the stored one/);
    assert.match(t, /✗ 2YTP…pwCs read 4785bdd1c96b…/);
  } finally { await browser.close(); }
});

test("live: attest a program from a Cargo.lock with a wallet; the recorded readings count while posting", { skip: NO_PW || (!WRITE && "set APPS_LIVE_WRITE=1"), timeout: 1800000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null);
    const me = await injectWallet(page, readKeypair(process.env.APPS_KEY_A), "pqtlsn test wallet A");
    await page.goto(`${base}/sol/watchtower/`);
    // The subject's own 12 entries (subject.lock, rebuilt from the devnet attestation: its digest is
    // the attestation's D), all read by the bb2 seat already, and one more the keeper must read.
    // itoa joins the program package's dependencies, so its closure holds it.
    const extra = '\n[[package]]\nname = "itoa"\nversion = "1.0.19"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4"\n';
    const lockText = readFileSync(join(here, "subject.lock"), "utf8").replace(' "time-core",\n]', ' "time-core",\n "itoa",\n]');
    assert.ok(lockText.includes(' "itoa",'), "subject.lock's program package lists its dependencies");
    await page.locator("#attest-own").click();
    await page.locator("#paste-open").click();
    await page.locator("#paste").fill(lockText + extra);
    await page.locator("#lock-found", { hasText: "13 crates.io packages reachable from lockfile-subject" }).waitFor({ timeout: 30000 });
    await page.locator("#subject").fill(SUBJECT);
    await page.locator("#subject").dispatchEvent("change");
    await page.locator("#connect:not([disabled])").click();
    await page.locator("#wallet .addr").waitFor();
    assert.equal(await page.locator("#wallet .addr").innerText(), me);
    await page.locator("#attest:not([disabled])").waitFor({ timeout: 30000 }).catch(async (e) => {
      throw new Error(`${e.message}; the button says: ${await page.locator("#attest").getAttribute("title")}; ${await text(page, "#subject-info")} ${await text(page, "#lock-summary")} ${errors.join(" | ")}`);
    });
    await page.locator("#attest").click();
    await page.locator("#progress .ok").first().waitFor({ timeout: 600000 });
    const log = await text(page, "#progress");
    console.log(log);
    assert.match(log, /12 readings count now; 1 missing/);
    assert.match(log, /Sealed\./);
    // The devnet keeper reads itoa 1.0.19 through the bb2 seat and fills it.
    await page.waitForFunction(() => /COMPLETE: 13 of 13 present/.test(document.querySelector("#progress").innerText), null, { timeout: 900000 });
    console.log(await text(page, "#progress"));
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("live: a release bounty on a crates.io version, proposed, accepted, read through the devnet prover, submitted and released", { skip: NO_PW || (!WRITE && "set APPS_LIVE_WRITE=1"), timeout: 1800000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const A = await open(browser, "", null), B = await open(browser, "", null);
    await injectWallet(A.page, readKeypair(process.env.APPS_KEY_A), "pqtlsn test wallet A");
    const b = await injectWallet(B.page, readKeypair(process.env.APPS_KEY_B), "pqtlsn test wallet B");
    // A (the payer): serde 1.0.219 is published and not yanked, readable now; the devnet seat neutral.
    const P = A.page;
    await P.goto(`${base}/sol/escrow/`);
    await P.locator("#connect:not([disabled])").click();
    await P.locator("#wallet .addr").waitFor();
    await P.locator("#preset").selectOption("bounty");
    await P.locator("#payee").fill(b);
    await P.locator("#amount").fill("10");
    await P.locator("#amount").dispatchEvent("input");
    await P.locator("#propose:not([disabled])").click();
    await P.locator("#propose-log .ok a").last().waitFor({ timeout: 120000 });
    const link = await P.locator("#propose-log .ok a").last().getAttribute("href");
    console.log("payment", link);
    // B (the payee) reads the terms, accepts, and asks the devnet prover; the page submits the
    // reading when it is FULFILLED, and the payment is released at once.
    await B.page.goto(link.replace(/^https?:\/\/[^/]+/, base));
    await B.page.locator("#connect:not([disabled])").click();
    await B.page.locator("#actions button", { hasText: "Accept" }).click();
    await B.page.getByText(/^Payment \S+: ACTIVE$/).waitFor({ timeout: 120000 });
    await B.page.locator("#actions button", { hasText: "Ask the devnet prover" }).click();
    await B.page.locator("#pay-log .ok", { hasText: "submitted" }).last().waitFor({ timeout: 900000 });
    console.log(await text(B.page, "#pay-log"));
    await B.page.reload();
    await B.page.locator("#connect:not([disabled])").click();
    await B.page.locator("#actions button", { hasText: "Settle" }).click();
    await B.page.locator("#view", { hasText: "RELEASED" }).waitFor({ timeout: 120000 });
    const t = await text(B.page, "#view");
    console.log(t);
    assert.match(t, /row 2: q neutral seats read the condition met: released/);
    assert.deepEqual([...A.errors, ...B.errors], []);
  } finally { await browser.close(); }
});

// --- hostile links (the browser-path review, F1 and F2) and the badge's verdict (F5) ------------

const ATTACKER = b58(new Uint8Array(32).fill(7)); // the attacker's program (any address)
const ATTACKER_SEAT = b58(new Uint8Array(32).fill(8));
const ATTACKER_ADMIN = b58(new Uint8Array(32).fill(9));
/** An answer for what the tape lacks: no such account. */
const noAccounts = (method, params) => (method === "getMultipleAccounts" ? { context: { slot: 400000000 }, value: params[0].map(() => null) } : undefined);
const badgeAlt = (page) => page.locator(`#att-${ATTESTATION} img`).getAttribute("alt");

test("watchtower: a link's lockfile=, seat= and sentryAdmin= change nothing; the page names them as ignored", { skip: NO_PW || ((RECORD || WRITE) && "replay only") || noTape("tape-watchtower"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    // The tape answers only for the built-in lockfile program: a substituted one would be refused.
    const { page, errors } = await open(browser, "", "tape-watchtower");
    await page.goto(`${base}/sol/watchtower/?cluster=devnet&lockfile=${ATTACKER}&sentry=${ATTACKER}&seat=${ATTACKER_SEAT}&sentryAdmin=${ATTACKER_ADMIN}#program=${SUBJECT}`);
    await page.locator(`#att-${ATTESTATION}`).waitFor({ timeout: 60000 });
    assert.match(await text(page, "#cluster-notice"), /This link tried to set sentry=, lockfile=, seat=, sentryAdmin=: ignored/);
    const t = await allText(page, `#att-${ATTESTATION}`);
    assert.match(t, /an account of the lockfile attestation program 3APsKsVfativarp96qeeGXC9GBB9A72pJfcVNQgXSnYX/);
    assert.doesNotMatch(t, new RegExp(ATTACKER));
    assert.match(t, /the crates\.io sentry this site knows/);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("watchtower: an attestation naming another seat and sentry gets no project label, however the link names them; its badge is red", { skip: NO_PW || ((RECORD || WRITE) && "replay only") || noTape("tape-watchtower"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  await up();
  const { b58decode } = await import(pathToFileURL(join(site, "sol", "explorer", "codec.js")).href);
  const browser = await chromium.launch();
  try {
    const A = JSON.parse(readFileSync(join(site, "sol/explorer/layouts-sol.json"), "utf8")).lockfile.attestation;
    const at = (n) => A.fields.find((x) => x.name === n).at;
    // The attacker's attestation: the devnet one with its seat and sentry replaced.
    const swap = (method, params, result) => {
      if (method !== "getProgramAccounts" || !JSON.stringify(params).includes(SUBJECT)) return result;
      for (const a of Array.isArray(result) ? result : result.value) {
        const d = Buffer.from(a.account.data[0], "base64");
        // The accepted seats are the account's last bytes (the accept list, sol/wire/src/accept.rs): the
        // last place the tape attestation's seat appears (each entry's counted seat comes before it).
        const seatAt = d.lastIndexOf(Buffer.from(b58decode("2YTP2FDVgDVo3pigKxkcu7KUjda1WqkrioXL1N8apwCs")));
        assert.ok(seatAt > 0, "the attestation lists the project's seat");
        d.set(b58decode(ATTACKER_SEAT), seatAt);
        d.set(b58decode(ATTACKER), at("SENTRY"));
        a.account.data[0] = d.toString("base64");
      }
      return result;
    };
    const { page } = await open(browser, "", "tape-watchtower", { edit: swap, missing: noAccounts });
    await page.goto(`${base}/sol/watchtower/?seat=${ATTACKER_SEAT}&sentryAdmin=${ATTACKER_ADMIN}#program=${SUBJECT}`);
    await page.locator(`#att-${ATTESTATION}`).waitFor({ timeout: 60000 });
    const t = await allText(page, `#att-${ATTESTATION}`);
    // The attestation's own seat gets no project label (the flags' readings, by the project's seat,
    // keep theirs: those evidence accounts are not the attacker's).
    assert.match(t, new RegExp(`Vouched for by seat ${ATTACKER_SEAT}\\. A value here`));
    assert.doesNotMatch(t, new RegExp(`${ATTACKER_SEAT} \\(the project's`));
    assert.match(t, /✗ another sentry than the one this site knows/);
    assert.match(t, /✗ Failed here: [^\n]*another sentry/, "the verdict names the failed check");
    assert.match(await badgeAlt(page), /fails: .*another sentry/);
  } finally { await browser.close(); }
});

test("watchtower: a program redeployed since its attestation fails check 6, and the badge says so in red", { skip: NO_PW || ((RECORD || WRITE) && "replay only") || noTape("tape-watchtower"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const redeploy = (method, params, result) => {
      if (method !== "getMultipleAccounts" || params[0][0] !== SUBJECT || params[0].length < 2) return result;
      const pd = result.value[1];
      const d = Buffer.from(pd.data[0], "base64");
      d.writeBigUInt64LE(d.readBigUInt64LE(4) + 1n, 4); // ProgramData's deploy slot
      pd.data[0] = d.toString("base64");
      return result;
    };
    const { page } = await open(browser, "", "tape-watchtower", { edit: redeploy });
    await page.goto(`${base}/sol/watchtower/#program=${SUBJECT}`);
    await page.locator(`#att-${ATTESTATION}`).waitFor({ timeout: 60000 });
    // Read before anything is opened: a failed check opens the checks by itself.
    assert.equal(await page.locator(`#att-${ATTESTATION} details.fold`, { hasText: "The checks this page made" }).getAttribute("open"), "", "a failed check opens the checks");
    assert.match(await allText(page, `#att-${ATTESTATION}`), /✗ deployed again at slot/);
    const alt = await badgeAlt(page);
    assert.match(alt, /fails: redeployed since/);
    assert.doesNotMatch(alt, /complete/);
  } finally { await browser.close(); }
});

test("escrow: a mainnet link naming an escrow program and a mint reads and offers nothing", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const { page, calls } = await open(browser, "", null, { live: false });
    await page.goto(`${base}/sol/escrow/?cluster=mainnet&rpc=${encodeURIComponent(RPC)}&escrow=${ATTACKER}&mint=${ATTACKER}&sol=${ATTACKER}#payment=${ATTACKER_SEAT}`);
    await page.locator("#status", { hasText: "No payments program or endpoint on this cluster." }).waitFor({ timeout: 30000 });
    assert.match(await text(page, "#cluster-notice"), /This link tried to set sol=, escrow=, mint=: ignored/);
    assert.equal(await page.locator("#actions button").count(), 0);
    assert.deepEqual(calls, {});
  } finally { await browser.close(); }
});

test("escrow: a devnet link naming another escrow program shows the attacker's payment as no payment", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const lies = (method, params) => {
      if (method === "getGenesisHash") return "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
      if (method === "getSlot") return 400000000;
      // The payment exists and belongs to the attacker's program.
      if (method === "getMultipleAccounts") return { context: { slot: 400000000 }, value: params[0].map((a) => (a === ATTACKER_SEAT ? { owner: ATTACKER, lamports: 1e7, data: [Buffer.alloc(1336).toString("base64"), "base64"], executable: false, rentEpoch: 0 } : null)) };
      return undefined;
    };
    const { page, errors, calls } = await open(browser, "", null, { live: false, missing: lies });
    await page.goto(`${base}/sol/escrow/?cluster=devnet&escrow=${ATTACKER}&mint=${ATTACKER}#payment=${ATTACKER_SEAT}`);
    await page.locator("#view h2", { hasText: "No such payment" }).waitFor({ timeout: 30000 }).catch(async (e) => { throw new Error(`${e.message}; status: ${await text(page, "#status")}; calls ${JSON.stringify(calls)}; ${errors.join(" | ")}`); });
    assert.match(await text(page, "#view"), /is not a payment of program 33xxZQhFCBv5EnBXLndKUkwqqBp2dHAtTcQK7nt3wTgT on devnet\./);
    assert.equal(await page.locator("#actions button").count(), 0);
  } finally { await browser.close(); }
});

test("escrow: a custom-cluster link fills nothing; the visitor types the ids and confirms they are not the project's", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const { page, calls } = await open(browser, "", null, { live: false });
    await page.goto(`${base}/sol/escrow/?cluster=custom&rpc=${encodeURIComponent(RPC)}&escrow=${ATTACKER}&sol=${ATTACKER}&mint=${ATTACKER}#payment=${ATTACKER_SEAT}`);
    await page.locator("#view .custom h2").waitFor({ timeout: 30000 });
    assert.match(await text(page, "#cluster-notice"), /CUSTOM DEPLOYMENT: not the project's programs/);
    for (const v of await page.locator("#view .custom input:not([type=checkbox])").evaluateAll((es) => es.map((e) => e.value))) assert.equal(v, "");
    assert.deepEqual(calls, {}, "nothing read before the visitor confirms");
    // Typed in, not confirmed: refused.
    const inputs = page.locator("#view .custom input:not([type=checkbox])");
    await inputs.nth(0).fill("http://127.0.0.1:8899");
    for (let i = 1; i <= 4; i++) await inputs.nth(i).fill(ATTACKER);
    await page.locator("#view .custom button", { hasText: "Use this deployment" }).click();
    assert.match(await text(page, "#view .custom .bad"), /confirm that these are not the project's programs/);
    await page.locator("#custom-ack").check();
    await Promise.all([page.waitForEvent("load"), page.locator("#view .custom button", { hasText: "Use this deployment" }).click()]);
    await page.locator("#cluster-notice", { hasText: "Entered in this tab" }).waitFor({ timeout: 30000 });
    assert.match(await text(page, "#cluster-notice"), new RegExp(`escrow ${ATTACKER}`));
  } finally { await browser.close(); }
});

test("the seat tab: a link's program= is never the program it signs for; a custom one is typed and confirmed", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const { page } = await open(browser, "", null, { live: false });
    for (const [query, want] of [[`cluster=devnet&program=${ATTACKER}`, "FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb"], [`cluster=custom&rpc=127.0.0.1:1&program=${ATTACKER}`, ""], [`rpc=127.0.0.1:1&program=${ATTACKER}`, ""]]) {
      await page.goto(`${base}/sol/?chain=1&signer=throwaway&${query}`);
      await page.waitForFunction(() => window.seatChain && window.seatChain.ready, null, { timeout: 120000 });
      assert.equal(await page.locator("#program").inputValue(), want, query);
      assert.equal(await page.locator("#program").evaluate((e) => e.readOnly), want !== "", query);
      if (!want) {
        assert.equal(await page.locator("#rpc").inputValue(), "", `${query}: no endpoint from the link on a custom cluster`);
        assert.ok(await page.locator("#chain-custom").isVisible());
        // Typed, not confirmed: nothing is signed.
        await page.fill("#rpc", "127.0.0.1:1");
        await page.fill("#program", ATTACKER);
        const err = await page.evaluate(async () => { try { await window.seatChain.createSeat(); return null; } catch (e) { return e.message; } });
        assert.match(err || "", /confirm that the program id you typed is not the project's/);
      }
    }
  } finally { await browser.close(); }
});

// --- the review of the two wallet pages (PQTLSN_KIMI_REVIEW_PAGES_CODE): F1, F2, F6, F7, F9 -------
//
// Offline: a fake devnet answers every RPC call from accounts the test writes, and records every
// transaction the page sends (its instructions decoded); a fake `pqtlsn-sol prover bridge` answers the page's
// fetches. The wallets are throwaway Ed25519 keys made here.

const DEV = { sol: "FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb", escrow: "33xxZQhFCBv5EnBXLndKUkwqqBp2dHAtTcQK7nt3wTgT", sentry: "9Lr7roZLtrFMox8ryiiAb8Zm9VQdgejm9E76hBgGQq1P",
  lockfile: "3APsKsVfativarp96qeeGXC9GBB9A72pJfcVNQgXSnYX", mint: "3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca", genesis: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
  seat: "H5NAcYMNaEGNAsjjM5TMKVfrkZwreSu4tcSnuDf6bE5o", prover: "9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn", sentryAdmin: "4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP" };
const TOKEN22 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", LOADER = "BPFLoaderUpgradeab1e11111111111111111111111", SYSTEM = "11111111111111111111111111111111";
const SLOT = 400_000_000;
const addrOf = (n) => b58(new Uint8Array(32).fill(n));


/** The site's own modules and layouts, as a page loads them. */
async function siteModules() {
  await up();
  const m = (p) => import(pathToFileURL(join(site, "sol", p)).href);
  const [codec, crypto, es, lf, sol] = await Promise.all([m("explorer/codec.js"), m("explorer/crypto.js"), m("lib/escrow.js"), m("lib/lockfile.js"), m("solana.js")]);
  const L = JSON.parse(readFileSync(join(site, "sol/explorer/layouts.json"), "utf8")), S = JSON.parse(readFileSync(join(site, "sol/explorer/layouts-sol.json"), "utf8"));
  const pda = sol.pda;
  return { ...codec, keccak256: crypto.keccak256, es, lf, L, S, pda };
}

/** Bytes of a table `t` with named fields set (numbers little-endian at the field's width). */
function fill(t, sets, M, magic = t.magic) {
  const d = new Uint8Array(t.len);
  if (magic) d.set(M.utf8(magic), 0);
  for (const [name, v] of Object.entries(sets)) {
    const f = t.fields.find((x) => x.name === name);
    if (!f) throw new Error(`no field ${name}`);
    if (v instanceof Uint8Array) d.set(v, f.at);
    else if (typeof v === "string") d.set(M.b58decode(v), f.at);
    else { let x = BigInt(v); for (let i = 0; i < f.len; i++) { d[f.at + i] = Number(x & 255n); x >>= 8n; } }
  }
  return d;
}

/** A legacy transaction's instructions: `{ program, data }`. */
function txInstructions(raw, M) {
  const b = Buffer.from(raw, "base64");
  let i = 0;
  const cu = () => { let n = 0, s = 0; for (;;) { const x = b[i++]; n |= (x & 0x7f) << s; if (!(x & 0x80)) return n; s += 7; } };
  const nsig = cu();
  i += 64 * nsig + 3;
  const keys = Array.from({ length: cu() }, () => { const k = M.b58encode(b.subarray(i, i + 32)); i += 32; return k; });
  i += 32;
  return Array.from({ length: cu() }, () => {
    const program = keys[b[i++]];
    const accounts = Array.from({ length: cu() }, () => keys[b[i++]]);
    const n = cu();
    const data = b.subarray(i, i + n); i += n;
    return { program, accounts, data: Uint8Array.from(data) };
  });
}

/** The fake devnet: `accounts` (address → { owner, data, executable }) answers reads; every sent
 *  transaction is decoded into `sent` and confirmed; `onSend(ixs)` may change the accounts. */
function fakeDevnet(M, accounts, { onSend = () => {} } = {}) {
  const sent = [];
  const acct = (a) => { const x = accounts.get(a); return x ? { owner: x.owner, lamports: x.lamports ?? 10_000_000, data: [Buffer.from(x.data).toString("base64"), "base64"], executable: !!x.executable, rentEpoch: 0 } : null; };
  const answer = (method, params) => {
    switch (method) {
      case "getGenesisHash": return DEV.genesis;
      case "getSlot": return SLOT;
      case "getMultipleAccounts": return { context: { slot: SLOT }, value: params[0].map(acct) };
      case "getAccountInfo": return { context: { slot: SLOT }, value: acct(params[0]) };
      case "getBalance": return { context: { slot: SLOT }, value: 5_000_000_000 };
      case "getSignaturesForAddress": return [];
      case "getTransaction": return null;
      case "getProgramAccounts": {
        // The accounts of the program the filters (dataSize, memcmp) select, as a validator lists them.
        const [program, cfg = {}] = params;
        const ok = (x) => (cfg.filters || []).every((f) => {
          if (f.dataSize !== undefined) return x.data.length === f.dataSize;
          const b = M.b58decode(f.memcmp.bytes), o = f.memcmp.offset;
          return x.data.length >= o + b.length && b.every((v, i) => x.data[o + i] === v);
        });
        const list = [...accounts].filter(([, x]) => x.owner === program && ok(x)).map(([pubkey]) => ({ pubkey, account: acct(pubkey) }));
        return cfg.withContext ? { context: { slot: SLOT }, value: list } : list;
      }
      case "getMinimumBalanceForRentExemption": return 1_000_000;
      case "getLatestBlockhash": return { context: { slot: SLOT }, value: { blockhash: b58(new Uint8Array(32).fill(3)), lastValidBlockHeight: 1000 } };
      case "getBlockHeight": return 900;
      // A minute a sample at devnet's measured 240 ms a slot (sol/wire/src/timing.rs).
      case "getRecentPerformanceSamples": return Array.from({ length: params[0] }, (_, i) => ({ slot: SLOT - 250 * i, numSlots: 250, numTransactions: 1000, numNonVoteTransactions: 100, samplePeriodSecs: 60 }));
      case "getSignatureStatuses": return { context: { slot: SLOT }, value: params[0].map(() => ({ slot: SLOT, confirmations: 1, err: null, confirmationStatus: "confirmed" })) };
      case "sendTransaction": {
        const ixs = txInstructions(params[0], M);
        sent.push(ixs);
        onSend(ixs);
        return M.b58encode(Buffer.from(params[0], "base64").subarray(1, 65));
      }
      default: return undefined;
    }
  };
  return { sent, answer };
}

/** A payment of the devnet escrow in bytes: PROPOSED unless `state`, released if `cond`/`target`
 *  hold (GE 1 by default), its topic id computed under `base` (the sol-pqtlsn the escrow that wrote
 *  it reads), its terms hash over its terms (`Payment::read`: the fixed fields, one key, the target,
 *  the name and the neutral lists, which end it). `seat` is the payer's own (null: none), `neutral`
 *  the neutral seats; `sets` overrides fields (EVIDENCE, DEADLINE, ...). */
function paymentAccount(M, { payer, payee, seat = null, neutral, url, query, queryIndex = 0, base = DEV.sol, state = 0, notBefore = 1_700_000_000, provers = [], deposit = 6_000_000, condition = 1, target = "1", kind = 2, sets = {} }) {
  const { S, es } = M;
  const P = S.escrow.payment;
  const name = M.utf8(es.parseUrl(url).host), t = M.utf8(target);
  const far = Math.floor(Date.now() / 1000) + 30 * 86_400;
  const fixed = fill(P, { STATE: state, ROW: 0xff, PAYER: payer, PAYEE: payee, ID: 7, AMOUNT: 4_000_000, PAYEE_DEPOSIT: deposit, NOT_BEFORE: notBefore,
    DEADLINE: far, ACCEPT_BY: far - 86_400, MAX_SKEW_S: 600, CONDITION: condition, Q: 1, N_KEYS: 1, NAME_ONLY: 0, VALUE_KIND: kind, TARGET_LEN: t.length,
    QUERY_INDEX: queryIndex, NAME_LEN: name.length, OWN_SEAT: seat ? 1 : 0, TEMPLATE: es.getTemplate(url).digest, ...(seat ? { SEAT: seat } : {}), QUERY: query, ...sets }, M);
  const d = M.cat(fixed, new Uint8Array(32).fill(0x33), t, name, M.acceptWire({ seats: neutral, provers }));
  const at = (n) => P.fields.find((x) => x.name === n).at;
  d.set(es.topicId(S, es.decodePayment({ owner: DEV.escrow, data: d }, DEV.escrow, S), base), at("TOPIC_ID"));
  d.set(M.keccak256(M.utf8(S.escrow.domains.TERMS), d.subarray(S.escrow.consts.TERMS)), at("TERMS_HASH"));
  return { owner: DEV.escrow, data: d };
}

// A seat of height 1: the fixed part, then a 1-byte bitmap.
const seatAccount = (M, owner) => ({ owner: DEV.sol, data: fill({ ...M.L.seat, len: M.L.seat.len + 1, magic: M.L.magic.seat }, { OWNER: owner, HEIGHT: 1 }, M) });
const mintAccount = () => { const d = new Uint8Array(82); d[44] = 6; d[45] = 1; return { owner: TOKEN22, data: d }; };

/** A FULFILLED request of the devnet sol-pqtlsn answering `query` with `value`, read now. */
function fulfilled(M, { requester, payer = requester, seat, submitter, query, value = "5" }) {
  const { L } = M;
  const cur = { head_len: L.request_head.len, magic: L.magic.request };
  const head = fill({ ...L.request_head, len: cur.head_len, magic: cur.magic }, { STATE: L.states.FULFILLED, N_QUERIES: 1, REQUESTER: requester, PAYER: payer, N_SEATS: 1, SEATS: seat, SEAT: seat, SUBMITTER: submitter,
    RESULT_DATE: Math.floor(Date.now() / 1000) - 5, RESULT_KIND: 2, RESULT_LEN: value.length, RESULT_VALUE: M.utf8(value), DEADLINE_SLOT: SLOT + 1000 }, M);
  const d = new Uint8Array(cur.head_len + query.length);
  d.set(head);
  d.set(query, cur.head_len);
  return { owner: DEV.sol, data: d };
}

const tagsSent = (sent, program) => sent.flat().filter((x) => x.program === program).map((x) => x.data[0]);

test("escrow: Accept is offered to the payee for a payment whose readings and query this page can ask exactly (F1, F2, F10)", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const B = freshKeypair(), A = addrOf(41), other = addrOf(42);
  const seats = [addrOf(51), addrOf(52), addrOf(53)];
  const url = "https://api.kraken.com/0/public/Time";
  const accounts = new Map([[DEV.mint, mintAccount()], [seats[0], seatAccount(M, A)], [seats[1], seatAccount(M, B.address)], [seats[2], seatAccount(M, other)]]);
  const T = JSON.parse(readFileSync(join(here, "fixtures.json"), "utf8")).escrow.query_typed;
  // The pool route copies the query's bytes into its request: every query of the first index is
  // asked exactly, whatever its keys; a later index, or another base program, is not offered.
  const cases = [
    ["nested", addrOf(61), { query: M.es.encodeQuery(M.L, { pointer: "/a/b" }) }, true, /query 0 of the request: key "a" → key "b", a number/],
    ["another base program", addrOf(62), { query: M.es.encodeQuery(M.L, { pointer: "/a/b" }), base: addrOf(99) }, false, /not this page's sol-pqtlsn/],
    ["a key holding a slash", addrOf(63), { query: M.unhex(T.key_slash) }, true, /query 0 of the request: key "a\/b", a number/],
    ["a key of digits", addrOf(64), { query: M.unhex(T.key_zero) }, true, /query 0 of the request: key "0", a number/],
    ["query index 1", addrOf(65), { query: M.es.encodeQuery(M.L, { pointer: "/a/b" }), queryIndex: 1 }, false, /query 1 of a request/],
    ["no seat of the payer's, a pure payment", addrOf(66), { query: M.es.encodeQuery(M.L, { pointer: "/a/b" }), seat: null, deposit: 0 }, true, /deposits nothing[\s\S]*names no seat of its own: only neutral seats release it/],
  ];
  for (const [, pay, o] of cases) accounts.set(pay, paymentAccount(M, { payer: A, payee: B.address, seat: seats[0], neutral: seats.slice(2), url, ...o }));
  const chain = fakeDevnet(M, accounts);
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: chain.answer });
    await injectWallet(page, B, "B");
    await page.goto(`${base}/sol/escrow/`);
    await page.locator("#connect:not([disabled])").click();
    await page.locator("#wallet .addr").waitFor();
    for (const [label, pay, o, accept, words] of cases) {
      await page.evaluate(([p, u]) => { location.hash = new URLSearchParams({ payment: p, url: u }).toString(); }, [pay, url]);
      await page.locator("#view h2", { hasText: `Payment ${pay.slice(0, 4)}` }).waitFor({ timeout: 30000 });
      await page.locator("#actions > *").first().waitFor();
      await openFolds(page);
      const t = await text(page, "#view");
      assert.match(t, words, label);
      assert.match(t, /released if\s+value ≥ target, target "1", in a reading; refunded otherwise/, label);
      assert.match(t, /refunds after \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC with no release/, label);
      const button = page.locator("#actions button", { hasText: "Accept" });
      assert.equal(await button.count(), accept ? 1 : 0, `${label}: ${await text(page, "#actions")}`);
      if (accept) assert.equal(await button.innerText(), o.deposit === 0 ? "Accept (you deposit nothing)" : "Accept, depositing 6 DREGG", label);
    }
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

/** The page's Settle, Release and Refund: whom each pays, from the instructions it sent. */
test("escrow: Settle pays the payee on a release and the payer on a refund, then closes; the payer releases now, the payee refunds now", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const A = freshKeypair(), B = freshKeypair(), N = freshKeypair();
  const seats = [addrOf(81), addrOf(82)];
  const url = "https://api.kraken.com/0/public/Time", query = M.es.encodeQuery(M.L, { pointer: "/result/unixtime" });
  const now = Math.floor(Date.now() / 1000);
  const mk = (sets) => paymentAccount(M, { payer: A.address, payee: B.address, seat: seats[0], neutral: [seats[1]], url, query, state: 1, sets });
  const released = addrOf(91), late = addrOf(92), waiting = addrOf(93);
  const accounts = new Map([[DEV.mint, mintAccount()], [seats[0], seatAccount(M, A.address)], [seats[1], seatAccount(M, addrOf(83))],
    // The neutral seat's reading counted (bit 1): released. Past deadline + skew with none: refunded. Neither yet.
    [released, mk({ EVIDENCE: 2 })], [late, mk({ NOT_BEFORE: now - 9 * 86_400, ACCEPT_BY: now - 8 * 86_400, DEADLINE: now - 700 })], [waiting, mk({})]]);
  const chain = fakeDevnet(M, accounts);
  const ataOf = async (owner) => M.b58encode((await M.pda([M.b58decode(owner), M.b58decode(TOKEN22), M.b58decode(DEV.mint)], "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"))[0]);
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: chain.answer });
    await injectWallet(page, N, "N");
    await page.goto(`${base}/sol/escrow/`);
    await page.locator("#connect:not([disabled])").click();
    await page.locator("#wallet .addr").waitFor();
    const show = async (pay) => {
      await page.evaluate(([p, u]) => { location.hash = new URLSearchParams({ payment: p, url: u }).toString(); }, [pay, url]);
      await page.locator("#view h2", { hasText: `Payment ${pay.slice(0, 4)}` }).waitFor({ timeout: 30000 });
      await page.locator("#actions > *").first().waitFor();
      await openFolds(page);
    };
    const escrowIxs = (from) => chain.sent.slice(from).flat().filter((x) => x.program === DEV.escrow);
    // Released: anyone settles, to the payee's DREGG account, and closes, the rent to the payer.
    await show(released);
    assert.match(await text(page, "#view"), /released now if settled \(row 2: q neutral seats read the condition met: released\)/);
    assert.equal(await page.locator("#actions button", { hasText: /^Release now|^Refund now/ }).count(), 0, "a third party neither releases nor refunds");
    let from = chain.sent.length;
    await page.locator("#actions button", { hasText: "Settle (anyone): 10 DREGG to the payee" }).click();
    await page.locator("#pay-log .ok", { hasText: "settled and closed" }).waitFor({ timeout: 30000 }).catch(async (e) => { throw new Error(`${e.message}: ${await text(page, "#pay-log")}`); });
    let [settle, close] = escrowIxs(from);
    assert.deepEqual([settle.data[0], close.data[0]], [5, 6]);
    assert.equal(settle.accounts[3], await ataOf(B.address), "a release pays the payee's account");
    assert.deepEqual([close.accounts[3], close.accounts[6]], [await ataOf(A.address), A.address], "the close: the payer's account and rent");
    // Past the deadline and the skew with no release: refunded to the payer.
    await show(late);
    assert.match(await text(page, "#view"), /refunded if settled now \(row 3: no reading released it by the deadline: refunded\)/);
    from = chain.sent.length;
    await page.locator("#actions button", { hasText: "Settle (anyone): 10 DREGG to the payer" }).click();
    await page.locator("#pay-log .ok", { hasText: "settled and closed" }).waitFor({ timeout: 30000 }).catch(async (e) => { throw new Error(`${e.message}: ${await text(page, "#pay-log")}`); });
    [settle] = escrowIxs(from);
    assert.equal(settle.accounts[3], await ataOf(A.address), "a refund pays the payer's account");
    // Neither yet: no Settle, and what settles it said.
    await show(waiting);
    assert.match(await text(page, "#view"), /Released when one reading through the payer's seat or readings from 1 neutral seat meet the condition \(submitted within 600 s of their server Date\)\./);
    assert.equal(await page.locator("#actions button", { hasText: "Settle" }).count(), 0);
    assert.deepEqual(errors, []);
    // The payer's Release pays the payee; the payee's Refund pays the payer.
    for (const [key, word, to] of [[A, "Release now", B.address], [B, "Refund now", A.address]]) {
      const { page: p2, errors: e2 } = await open(browser, "", null, { live: false, missing: chain.answer });
      await injectWallet(p2, key, "party");
      await p2.goto(`${base}/sol/escrow/#${new URLSearchParams({ payment: waiting, url })}`);
      await p2.locator("#connect:not([disabled])").click();
      from = chain.sent.length;
      await p2.locator("#actions button", { hasText: word }).waitFor({ state: "attached" });
      await openFolds(p2);
      await p2.locator("#actions button", { hasText: word }).click();
      await p2.locator("#pay-log .ok", { hasText: "and closed" }).waitFor({ timeout: 30000 });
      const [concede, shut] = escrowIxs(from);
      assert.deepEqual([concede.data[0], shut.data[0], concede.accounts[0], concede.accounts[3]], [4, 6, key.address, await ataOf(to)], word);
      assert.deepEqual(e2, []);
    }
  } finally { await browser.close(); }
});

/** The weather refund as a payer proposes it on the page: the preset's question, condition and
 *  times, in the Propose the page sends. */
test("escrow: the weather preset proposes the weather refund (api.weather.gov, geo+json, more than 2.5 mm, readings from the observation)", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const A = freshKeypair(), B = freshKeypair();
  const accounts = new Map([[DEV.mint, mintAccount()], [DEV.seat, seatAccount(M, addrOf(84))]]);
  const chain = fakeDevnet(M, accounts);
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: chain.answer });
    await injectWallet(page, A, "A");
    await page.goto(`${base}/sol/escrow/`);
    await page.locator("#connect:not([disabled])").click();
    await page.locator("#wallet .addr").waitFor();
    await page.locator("#preset").selectOption("weather");
    await page.locator("#obs-time").fill("2026-12-10T23:53");
    await page.locator("#obs-time").dispatchEvent("input");
    // An accept-by to come (the preset's deadline is three days after a past observation).
    await page.locator("#details > summary").click();
    await page.locator("#accept-by").fill(await page.locator("#deadline").inputValue());
    await page.locator("#payee").fill(B.address);
    await page.locator("#payee").dispatchEvent("input");
    assert.equal(await page.locator("#url").inputValue(), "https://api.weather.gov/stations/KSEA/observations/2026-12-10T23:53:00Z");
    assert.equal(await text(page, "#question-info"), "NWS reports null when no rain was recorded, and a null releases nothing. It keeps observations about a week.");
    assert.equal(await page.locator("#crate").isVisible(), false, "the weather sentence shows only its own blanks");
    await page.locator("#propose:not([disabled])").click({ timeout: 10000 }).catch(async (e) => { throw new Error(`${e.message}: ${await page.locator("#propose").getAttribute("title")}`); });
    const deadline = Date.now() + 30000;
    let ix;
    while (!(ix = chain.sent.flat().find((x) => x.program === DEV.escrow && x.data[0] === 0)) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 200));
    assert.ok(ix, `a Propose was sent: ${await text(page, "#propose-log")}`);
    const obs = Date.UTC(2026, 11, 10, 23, 53) / 1000, d = ix.data.subarray(1);
    const u64 = (at) => Number(new DataView(d.buffer, d.byteOffset + at, 8).getBigUint64(0, true));
    // payee (32), id, amount, payee deposit, not before, deadline, accept by (u64 each), skew (u32), condition, q, n_neutral, own seat, name only.
    assert.equal(M.b58encode(d.subarray(0, 32)), B.address);
    assert.deepEqual([u64(40), u64(48), u64(56), u64(64)], [10_000_000, 0, obs, obs + 3 * 86_400], "10 DREGG, no deposit, readings from the observation to three days after");
    assert.deepEqual([...d.subarray(84, 90)], [M.es.CONDITIONS.gt, 1, 1, 0, 0, 1], "more than, q = 1 of the devnet seat, no seat of the payer's, one key");
    assert.equal(M.hex(d.subarray(90, 122)), "2813ef6c0475e42c87418f56d46d4e34d3172c4596a5ecc4f6588353fa0acdbb");
    const text_ = new TextDecoder().decode(d);
    for (const want of ["2.5", "api.weather.gov"]) assert.ok(text_.includes(want), want);
    const q = M.es.encodeQuery(M.L, { pointer: "/properties/precipitationLast6Hours/value", type: "number", contentType: "application/geo+json" });
    assert.ok(M.hex(d).includes(M.hex(q)), "the geo+json query");
    assert.deepEqual(ix.accounts.slice(7), [DEV.seat], "the devnet seat its neutral seat, no seat of the payer's");
    // Every byte: the terms the old field-per-term form sent for these inputs (encodePropose of the
    // same values; only the id, a timestamp, and the accept-by typed here are taken from the data).
    const url = "https://api.weather.gov/stations/KSEA/observations/2026-12-10T23:53:00Z";
    const same = M.es.encodePropose({ payee: B.address, id: BigInt(u64(32)), amount: 10_000_000n, payeeDeposit: 0n, notBefore: obs, deadline: obs + 3 * 86_400, acceptBy: u64(72),
      maxSkewS: 600, condition: M.es.CONDITIONS.gt, q: 1, nNeutral: 1, ownSeat: false, nameOnly: false, keys: [M.unhex("2813ef6c0475e42c87418f56d46d4e34d3172c4596a5ecc4f6588353fa0acdbb")],
      valueKind: M.es.TYPES.number, target: "2.5", queryIndex: 0, template: M.es.getTemplate(url).digest, name: "api.weather.gov", query: q,
      images: [], platforms: [], floors: { maxStatus: 1, minTcbEval: 0, minTcbDate: 0 }, provers: [] });
    assert.equal(M.hex(d), M.hex(same), "the sentence form proposes byte-identical terms");
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("escrow: a pool reading the page asked for is followed from the chain: FULFILLED, then submitted, settled and closed in one transaction (F6, F12, F3)", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const A = freshKeypair(), B = addrOf(43), owner = addrOf(44);
  const seats = [addrOf(54), addrOf(55), DEV.seat];
  const url = "https://api.kraken.com/0/public/Time", pay = addrOf(66), R = addrOf(67);
  const query = M.es.encodeQuery(M.L, { pointer: "/result/unixtime" });
  const accounts = new Map([[DEV.mint, mintAccount()], [seats[0], seatAccount(M, A.address)], [seats[1], seatAccount(M, B)], [DEV.seat, seatAccount(M, owner)],
    [pay, paymentAccount(M, { payer: A.address, payee: B, seat: seats[0], neutral: seats.slice(2), url, query, state: 1 })], [R, fulfilled(M, { requester: A.address, seat: DEV.seat, submitter: DEV.prover, query })]]);
  // The page's CloseRequest closes the request, as the program would.
  const chain = fakeDevnet(M, accounts, { onSend: (ixs) => { if (ixs.some((x) => x.program === DEV.sol && x.data[0] === M.L.tags.CLOSE_REQUEST)) accounts.delete(R); } });
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: chain.answer });
    await injectWallet(page, A, "A");
    // Where the flow stood when the tab was lost: the request created, nothing since.
    await page.addInitScript(([k, v]) => localStorage.setItem(k, v), [`pqtlsn-pending escrow-proof devnet ${DEV.escrow} ${pay} ${A.address}`, JSON.stringify({ route: "pool", request: R, sig: "1".repeat(64), lastValid: 1000 })]);
    await page.goto(`${base}/sol/escrow/#${new URLSearchParams({ payment: pay, url })}`);
    await page.locator("#connect:not([disabled])").click();
    await page.locator("#actions button", { hasText: "resume it from the chain" }).click();
    await page.locator("#pay-log .ok", { hasText: "the request is closed" }).waitFor({ timeout: 60000 }).catch(async (e) => { throw new Error(`${e.message}: ${await text(page, "#pay-log")} ${errors.join(" | ")}`); });
    const log = await text(page, "#pay-log");
    assert.match(log, /request \S+: FULFILLED, value 5/);
    assert.match(log, /✓ submitted, settled and closed/);
    assert.deepEqual(tagsSent(chain.sent, DEV.escrow), [3], "one Submit to the payment");
    const T = M.L.tags;
    assert.deepEqual(tagsSent(chain.sent, DEV.sol), [T.SETTLE, T.CLOSE_REQUEST], "the request settled and closed by its requester");
    // One transaction: the Submit first in it, so the payment takes the reading before the request closes.
    const carrying = chain.sent.filter((t) => t.some((x) => x.program === DEV.escrow));
    assert.equal(carrying.length, 1);
    const tx = carrying[0], at = (f) => tx.findIndex(f);
    assert.ok(at((x) => x.program === DEV.sol && x.data[0] === T.CLOSE_REQUEST) > at((x) => x.program === DEV.escrow), "Submit, then the close, in the same transaction");
    assert.equal(await page.evaluate((k) => localStorage.getItem(k), `pqtlsn-pending escrow-proof devnet ${DEV.escrow} ${pay} ${A.address}`), null, "nothing left to resume");
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("escrow: a committed request its seat does not release is reopened after its release end, not ended, and settled only past its deadline", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const A = freshKeypair(), B = addrOf(48), owner = addrOf(49);
  const seats = [addrOf(59), addrOf(60), DEV.seat];
  const url = "https://api.kraken.com/0/public/Time", pay = addrOf(70), R = addrOf(71);
  const query = M.es.encodeQuery(M.L, { pointer: "/result/unixtime" });
  const window = M.L.request_consts.RELEASE_WINDOW_SLOTS;
  const L = M.L;
  const account = (sets) => {
    const d = new Uint8Array(L.request_head.len + query.length);
    d.set(fill({ ...L.request_head, magic: L.magic.request }, { N_QUERIES: 1, REQUESTER: A.address, PAYER: A.address, N_SEATS: 1, SEATS: DEV.seat, MODE: L.modes.POOL, ...sets }, M));
    d.set(query, L.request_head.len);
    return { owner: DEV.sol, data: d };
  };
  // COMMITTED under a seat whose commit-by slot leaves its release end at `SLOT + endAfter`, and a
  // deadline `deadlineAfter` slots from now.
  const committed = (endAfter, deadlineAfter = 1000) => account({ STATE: L.states.COMMITTED, SEAT: DEV.seat, SUBMITTER: DEV.prover,
    DEADLINE_SLOT: SLOT + deadlineAfter, COMMIT_SLOT: SLOT - window, COMMIT_BY: SLOT - window + endAfter });
  const accounts = new Map([[DEV.mint, mintAccount()], [seats[0], seatAccount(M, A.address)], [seats[1], seatAccount(M, B)], [DEV.seat, seatAccount(M, owner)],
    [pay, paymentAccount(M, { payer: A.address, payee: B, seat: seats[0], neutral: seats.slice(2), url, query, state: 1 })], [R, committed(0)]]);
  // The program's Reopen, as the fake chain applies it: OPEN again, attempt 1, the committed fields zeroed.
  const reopened = (deadlineAfter) => account({ STATE: L.states.OPEN, ATTEMPT: 1, DEADLINE_SLOT: SLOT + deadlineAfter });
  const chain = fakeDevnet(M, accounts, { onSend: (ixs) => {
    if (ixs.some((x) => x.program === DEV.sol && x.data[0] === L.tags.REOPEN)) accounts.set(R, reopened(1000));
    if (ixs.some((x) => x.program === DEV.sol && x.data[0] === L.tags.CLOSE_REQUEST)) accounts.delete(R);
  } });
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: chain.answer });
    await injectWallet(page, A, "A");
    await page.addInitScript(([k, v]) => localStorage.setItem(k, v), [`pqtlsn-pending escrow-proof devnet ${DEV.escrow} ${pay} ${A.address}`, JSON.stringify({ route: "pool", request: R, sig: "1".repeat(64), lastValid: 1000 })]);
    await page.goto(`${base}/sol/escrow/#${new URLSearchParams({ payment: pay, url })}`);
    await page.locator("#connect:not([disabled])").click();
    await page.locator("#actions button", { hasText: "resume it from the chain" }).click();
    // The release end is the current slot: the seat may still release, so nothing is sent.
    await page.locator("#pay-log", { hasText: "COMMITTED" }).waitFor({ timeout: 60000 });
    assert.deepEqual(tagsSent(chain.sent, DEV.sol), [], `nothing while the seat's release can still land: ${await text(page, "#pay-log")}`);
    // One slot past it, before the deadline: the page reopens it, and follows it open again.
    accounts.set(R, committed(-1));
    await page.locator("#pay-log", { hasText: "OPEN (attempt 2)" }).waitFor({ timeout: 60000 }).catch(async (e) => { throw new Error(`${e.message}: ${await text(page, "#pay-log")}`); });
    const T = L.tags;
    assert.deepEqual(tagsSent(chain.sent, DEV.sol), [T.REOPEN], "a Reopen, no Settle: a reopened request is not an end");
    const reopenIx = chain.sent.flat().find((x) => x.program === DEV.sol && x.data[0] === T.REOPEN);
    assert.equal(reopenIx.accounts[0], R, "it names the request");
    assert.match(await text(page, "#pay-log"), /reopened/);
    // Past the deadline with no new commitment: settled and closed, nothing submitted to the payment.
    accounts.set(R, reopened(-1));
    await page.locator("#pay-log .ok", { hasText: "the request is closed" }).waitFor({ timeout: 60000 }).catch(async (e) => { throw new Error(`${e.message}: ${await text(page, "#pay-log")}`); });
    assert.deepEqual(tagsSent(chain.sent, DEV.sol), [T.REOPEN, T.SETTLE, T.CLOSE_REQUEST]);
    assert.deepEqual(tagsSent(chain.sent, DEV.escrow), [], "nothing submitted to the payment");
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("escrow: the bridge's reading stays open until the payment has it, then the bridge settles and closes it (F9)", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const A = freshKeypair(), B = addrOf(45), requester = addrOf(46);
  const seats = [addrOf(56), addrOf(57), addrOf(58)];
  const url = "https://api.example.com/v1/price", pay = addrOf(68), R = addrOf(69);
  const query = M.es.encodeQuery(M.L, { pointer: "/data/0/price" });
  const accounts = new Map([[DEV.mint, mintAccount()], [seats[0], seatAccount(M, A.address)], [seats[1], seatAccount(M, B)], [seats[2], seatAccount(M, addrOf(47))],
    [pay, paymentAccount(M, { payer: A.address, payee: B, seat: seats[0], neutral: seats.slice(2), url, query, state: 1 })]]);
  const chain = fakeDevnet(M, accounts);
  const events = [];
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: chain.answer });
    await page.route("http://127.0.0.1:47999/**", async (r) => {
      const u = new URL(r.request().url()), m = r.request().method();
      const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "authorization, content-type", "access-control-allow-methods": "GET, POST" };
      if (m === "OPTIONS") return r.fulfill({ status: 204, headers: cors });
      const json = (o) => r.fulfill({ status: 200, contentType: "application/json", headers: cors, body: JSON.stringify(o) });
      events.push(`${m} ${u.pathname}`);
      if (u.pathname === "/v1/hello") return json({ bridge: 2, relay: true, program: DEV.sol, requester });
      if (u.pathname === "/v1/prove") {
        events.push(JSON.parse(r.request().postData()));
        // The bridge's prover answers the request and, asked not to settle, leaves it open.
        accounts.set(R, fulfilled(M, { requester, seat: seats[2], submitter: requester, query }));
        return json({ job: 0 });
      }
      if (u.pathname === "/v1/jobs/0") return json({ job: 0, state: "done", exit: 0, log: [], result: { request: R, settled: false } });
      if (u.pathname === "/v1/jobs/0/finish") { events.push({ sentBeforeFinish: chain.sent.length }); accounts.delete(R); return json({ job: 1 }); }
      if (u.pathname === "/v1/jobs/1") return json({ job: 1, state: "done", exit: 0, log: [], result: { request: R, closed: true } });
      return r.fulfill({ status: 404, body: "{}" });
    });
    await injectWallet(page, A, "A");
    await page.goto(`${base}/sol/escrow/#${new URLSearchParams({ payment: pay, url })}`);
    await page.locator("#connect:not([disabled])").click();
    const panel = page.locator(".card", { hasText: "Your own prover, through pqtlsn-sol prover bridge" });
    await panel.waitFor({ state: "attached" });
    await openFolds(page);
    const cmd = await panel.locator("pre").innerText();
    // The bridge reads its cluster, programs and keypair from the profile: the command names none.
    for (const want of ["pqtlsn-sol init --cluster devnet", "pqtlsn-sol prover bridge --max-seat-fee 0"]) assert.ok(cmd.includes(want), `${want} in ${cmd}`);
    for (const gone of ["--rpc", "--program", "--keypair", "--token"]) assert.ok(!cmd.includes(gone), `${gone} in ${cmd}`);
    await panel.locator("input.wide").fill(`https://emberian.github.io/pqtlsn/sol/prove/#bridge=127.0.0.1:47999&token=${"ab".repeat(32)}`);
    await panel.locator("input[name=tcp]").fill("1.2.3.4:5");
    await panel.locator("button", { hasText: "Prove through my bridge" }).click();
    await page.locator("#pay-log .ok", { hasText: "the request is closed" }).waitFor({ timeout: 60000 }).catch(async (e) => { throw new Error(`${e.message}: ${await text(page, "#pay-log")}`); });
    const job = events.find((e) => typeof e === "object" && "url" in e);
    assert.deepEqual([job.no_settle, job.pointer, job.type, job.seat_tcp], [true, "/data/0/price", "number", "1.2.3.4:5"]);
    assert.deepEqual(tagsSent(chain.sent, DEV.escrow), [3], "the payment took the reading");
    assert.equal(events.find((e) => e.sentBeforeFinish != null)?.sentBeforeFinish, 1, "the bridge was asked to finish only after the payment took the reading");
    assert.match(await text(page, "#pay-log"), /the bridge settled and closed the request/);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("escrow: a seat in a browser tab is asked through a pool prover: one listed seat, that prover listed first (the payment's other provers after it) and paid its fee, the tab's link shown; no relay offered", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const A = freshKeypair(), B = addrOf(48), prover = addrOf(49);
  // The payment takes neutral readings from three provers, the pool prover the second of them.
  const listed = [addrOf(120), prover, addrOf(121)];
  const seats = [addrOf(59), addrOf(60), addrOf(61)];
  const url = "https://api.example.com/v1/price", pay = addrOf(62);
  const query = M.es.encodeQuery(M.L, { pointer: "/data/0/price" });
  const accounts = new Map([[DEV.mint, mintAccount()], [seats[0], seatAccount(M, A.address)], [seats[1], seatAccount(M, B)], [seats[2], seatAccount(M, addrOf(47))],
    [pay, paymentAccount(M, { payer: A.address, payee: B, seat: seats[0], neutral: seats.slice(2), url, query, state: 1, provers: listed })]]);
  // CreateRequest makes the request, OPEN, as the program would.
  const chain = fakeDevnet(M, accounts, { onSend: (ixs) => {
    const c = ixs.find((x) => x.program === DEV.sol && x.data[0] === M.L.tags.CREATE_REQUEST);
    if (!c) return;
    const head = fill({ ...M.L.request_head, magic: M.L.magic.request }, { STATE: M.L.states.OPEN, N_QUERIES: 1, REQUESTER: A.address, PAYER: A.address, N_SEATS: 1, SEATS: seats[0], N_PROVERS: 3, PROVERS: M.cat(...[prover, listed[0], listed[2]].map(M.b58decode)), DEADLINE_SLOT: SLOT + 3000 }, M);
    const d = new Uint8Array(head.length + query.length);
    d.set(head);
    d.set(query, head.length);
    accounts.set(c.accounts[2], { owner: DEV.sol, data: d });
  } });
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: chain.answer });
    await injectWallet(page, A, "A");
    await page.goto(`${base}/sol/escrow/#${new URLSearchParams({ payment: pay, url })}`);
    await page.locator("#connect:not([disabled])").click();
    const card = page.locator(".card", { hasText: "A seat in a browser tab, served by a pool prover" });
    await card.waitFor({ state: "attached" });
    await openFolds(page);
    const bridgeCard = page.locator(".card", { hasText: "Your own prover, through pqtlsn-sol prover bridge" });
    const ways = await bridgeCard.locator("select").nth(1).locator("option").allInnerTexts();
    assert.deepEqual(ways.map((w) => w.split(" ")[0]), ["TCP", "WebTransport"], "the bridge reaches a daemon or is dialed by a tab: no relay");
    assert.ok(!/relay/i.test(await bridgeCard.innerText()), "the page offers no relay");
    const reg = "ab".repeat(86);
    const inputs = card.locator("input");
    // the prover fee (the seat fee left blank: the stock floor), then the prover and its link (its
    // registration, or with its wss listener the fragment parameters naming that URL too).
    await card.locator("label", { hasText: "prover fee" }).locator("input").fill("2");
    await card.locator("label", { hasText: "pool prover" }).locator("input").fill(prover);
    const withWss = `direct=${reg}&wss=wss://prover.example.org/pqtlsn/${"ab".repeat(16)}`;
    await card.locator("label", { hasText: "its registration" }).locator("input").fill(withWss);
    assert.match(await card.locator("pre").innerText(), new RegExp(`/sol/\\?chain=1#${withWss.replace(/[.?]/g, "\\$&")}$`), "a link naming a wss URL goes into the fragment whole");
    await card.locator("label", { hasText: "its registration" }).locator("input").fill(`direct=${reg}&wss=ws://prover.example.org/`);
    assert.match(await card.locator("pre").innerText(), /registration: hex, or direct=/, "a wss= that is no wss URL is refused");
    await card.locator("label", { hasText: "its registration" }).locator("input").fill(reg);
    assert.equal(await inputs.count(), 4);
    const given = await card.locator("pre").innerText();
    assert.ok(given.startsWith(reg), "the registration to paste into the seat tab");
    assert.match(given, new RegExp(`/sol/\\?chain=1#direct=${reg}$`), "the seat page of this site, the registration in its fragment");
    assert.equal(await card.locator("label", { hasText: "seat" }).first().locator("select").inputValue(), seats[0], "the payer's own seat by default");
    assert.equal(await card.locator("label", { hasText: "response limit" }).count(), 0, "no limit to pick: the default ones");
    await card.locator("button", { hasText: "Ask the pool prover through this seat" }).click();
    const T = M.L.tags;
    const deadline = Date.now() + 60000;
    let create;
    while (!(create = chain.sent.flat().find((x) => x.program === DEV.sol && x.data[0] === T.CREATE_REQUEST)) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 200));
    assert.ok(create, `a CreateRequest was sent: ${await text(page, "#pay-log")}`);
    const at = (name) => { let o = 0; for (const f of M.L.create_request_data.fields) { if (f.name === name) return [o, f.len]; assert.equal(typeof f.len, "number"); o += f.len; } };
    const field = (name) => { const [o, n] = at(name); return create.data.subarray(o, o + n); };
    const u64 = (b) => new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, true);
    assert.equal(field("mode")[0], M.L.modes.POOL);
    // The provers it lists: the pool prover the tab dials first (alone able to commit for the first
    // PROVER_WINDOW_SLOTS), then the payment's other listed provers as fallbacks, none the payment refuses.
    const [pAt] = at("n_provers");
    assert.equal(create.data[pAt], 3);
    assert.deepEqual([0, 1, 2].map((k) => M.b58encode(create.data.subarray(pAt + 1 + 32 * k, pAt + 33 + 32 * k))), [prover, listed[0], listed[2]], "the pool prover first, the payment's other listed provers after it");
    assert.equal(u64(field("prover_fee")), 2_000_000n, "paid its prover fee (2 DREGG at 6 decimals)");
    assert.equal(u64(field("seat_fee")), M.es.defaultFees(M.L, M.es.getTemplate(url).encoded.length, true).seat, "left blank: the stock seat floor for its template, checked, as the CLI offers it");
    // One request of the default response limits (layouts.json's), which the floor's session
    // term covers: the checked session and one started KiB of template, nothing
    // for the response (the formula's terms for it, each its count beyond the allowance, are
    // zero; the byte limit counted with the record that crosses it).
    // Declaring AES-128-GCM: its check's terms.
    const Fc = M.L.request_consts, KIB = M.L.fees.KIB;
    assert.equal(field("suite")[0], Fc.SUITE_AES_128_GCM, "the page's pool request declares AES-128-GCM");
    const Fs = M.L.fees.SEAT, Ft = Fs.BY_SUITE[Fc.SUITE_AES_128_GCM];
    const beyond = (n, allowance) => BigInt(Math.max(n - allowance, 0));
    const floor = BigInt(Ft.CHECKED) + BigInt(Fs.PER_KB) + beyond(Fc.DEFAULT_RESPONSE_RECORDS, M.L.fees.ALLOWANCE_RECORDS) * BigInt(Ft.PER_RESPONSE_RECORD)
      + beyond(Math.ceil((Fc.DEFAULT_RESPONSE_BYTES + M.L.fees.PAST_LIMIT) / KIB), M.L.fees.ALLOWANCE_KIB) * BigInt(Ft.PER_RESPONSE_KB);
    assert.equal(u64(field("seat_fee")), floor, "the checked session, its one started KiB and the default response limits");
    assert.equal(floor, BigInt(Ft.CHECKED) + BigInt(Fs.PER_KB), "the default limits are the allowance");
    const le = (v, n) => Array.from({ length: n }, (_, i) => Number((BigInt(v) >> BigInt(8 * i)) & 255n));
    assert.deepEqual([field("n_requests")[0], ...field("max_response_records"), ...field("max_response_bytes")], [1, ...le(Fc.DEFAULT_RESPONSE_RECORDS, 2), ...le(Fc.DEFAULT_RESPONSE_BYTES, 4)], "one request, the default limits declared");
    const listedAt = M.L.accounts.CREATE_REQUEST.filter((n) => !/\(more than one request only\)/.test(n)).length - 1;
    assert.deepEqual(create.accounts.slice(listedAt), [seats[0]], "the request lists that one seat");
    await page.locator("#pay-log pre", { hasText: `#direct=${reg}` }).waitFor({ timeout: 30000 });
    await page.locator("#pay-log div", { hasText: /: OPEN$/ }).waitFor({ timeout: 30000 });
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("watchtower: the closure of the named package is attested; the sentry's first and latest readings from two seats count once under quorum 1 (Reuse), Seal follows; an empty prefunded artifact address is no artifact (F7, F8)", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const A = freshKeypair();
  const subject = addrOf(70), pd = M.b58encode((await M.pda([M.b58decode(subject)], LOADER))[0]);
  const REG = "registry+https://github.com/rust-lang/crates.io-index";
  const pkg = (name, version, checksum) => `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = "${REG}"\nchecksum = "${checksum}"\n\n`;
  // demo (the program's package) depends on itoa and ryu, and on pretty only as a dev-dependency.
  const lockText = '[[package]]\nname = "demo"\nversion = "0.1.0"\ndependencies = [\n "itoa",\n "pretty",\n "ryu",\n]\n\n' + pkg("itoa", "1.0.19", "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4")
    + pkg("pretty", "1.0.0", "11".repeat(32)) + pkg("ryu", "1.0.20", "28d3b2b1366ec20994f1fd18c3c594f05c5dd4bc44d8bb0c1c632c8d6829481f") + pkg("unrelated", "1.0.0", "22".repeat(32));
  const manifest = '[package]\nname = "demo"\nversion = "0.1.0"\n\n[dependencies]\nitoa = "1"\nryu = { version = "1" }\n\n[dev-dependencies]\npretty = "1"\n';
  const [itoa, ryu] = M.lf.readLock(lockText, "demo", { demo: manifest }).entries;
  const seats = [addrOf(71), addrOf(72), addrOf(73)];
  const sentry = M.b58encode((await M.pda([M.utf8("sentry"), M.b58decode(DEV.sentryAdmin)], DEV.sentry))[0]);
  const artOf = async (e) => M.b58encode(await M.lf.artifactAddress(M.pda, DEV.sentry, sentry, e.crate, e.version));
  // itoa's artifact: its first reading from seat 0, its latest from seat 1 (the zero prover: none listed).
  const SA = M.S.sentry.artifact, RD = M.S.sentry.reading, K = M.S.sentry.consts;
  const reading = (s, request, date) => fill({ ...RD, magic: null }, { request, seat: s, checksum: itoa.checksum, date }, M, null);
  const names = M.utf8(itoa.crate + itoa.version);
  const art = new Uint8Array(K.NAMES + names.length + K.SLOT_LEN);
  art.set(fill(SA, { SENTRY: sentry, CRATE_LEN: itoa.crate.length, VERSION_LEN: itoa.version.length, COUNT: 2, LATEST_KEPT: 1, FIRST: reading(seats[0], addrOf(80), 1_796_000_000) }, M));
  art.set(names, K.NAMES);
  art.set(reading(seats[1], addrOf(81), 1_796_000_100), K.NAMES + names.length);
  const programAccount = new Uint8Array(36); programAccount[0] = 2; programAccount.set(M.b58decode(pd), 4);
  const programData = new Uint8Array(45); programData[0] = 3; programData[4] = 9; programData[12] = 1; programData.set(M.b58decode(addrOf(82)), 13);
  const accounts = new Map([[DEV.mint, mintAccount()], [subject, { owner: LOADER, data: programAccount, executable: true }], [pd, { owner: LOADER, data: programData }],
    [await artOf(itoa), { owner: DEV.sentry, data: art }],
    // Anyone may send lamports to ryu's absent artifact: an empty System account there.
    [await artOf(ryu), { owner: SYSTEM, data: new Uint8Array(0), lamports: 1 }]]);
  const chain = fakeDevnet(M, accounts);
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: chain.answer });
    await injectWallet(page, A, "A");
    await page.goto(`${base}/sol/watchtower/`);
    // The create flow waits behind one line; its steps show one at a time.
    assert.ok(await page.locator("#create").isHidden(), "the page opens as the lookup alone");
    await page.locator("#attest-own").click();
    assert.ok(await page.locator("#paste").isHidden(), "the paste box waits behind \"Or paste it\"");
    assert.ok(await page.locator("#step-program").isHidden(), "step 2 waits for the Cargo.lock");
    await page.locator("#paste-open").click();
    await page.locator("#paste").fill(lockText);
    // The root defaults to the only path package; without its Cargo.toml its dev-dependency counts.
    await page.locator("#lock-found", { hasText: "3 crates.io packages reachable from demo" }).waitFor({ timeout: 30000 });
    assert.equal(await page.locator("#root").inputValue(), "demo");
    assert.ok(await page.locator("#root-field").isHidden(), "one path package: nothing to choose");
    assert.match(await text(page, "#lock-found"), /Dev-dependencies count until you add the Cargo\.toml of demo\./);
    let summary = await allText(page, "#step-lock");
    assert.match(summary, /3 of the lockfile's 4/);
    assert.match(summary, /Counted: the Cargo\.toml of demo was not given/);
    await page.locator("#manifests").setInputFiles([{ name: "Cargo.toml", mimeType: "text/plain", buffer: Buffer.from(manifest) }, { name: "root-Cargo.toml", mimeType: "text/plain", buffer: Buffer.from('[workspace]\nmembers = ["demo"]\n') }]);
    await page.locator("#lock-found", { hasText: "2 crates.io packages reachable from demo. Dev-dependencies left out." }).waitFor({ timeout: 30000 });
    summary = await allText(page, "#step-lock");
    assert.match(summary, /2 of the lockfile's 4/);
    assert.match(summary, /Left out: the Cargo\.toml of every path crate demo reaches was read/);
    assert.match(await text(page, "#manifest-summary"), /root-Cargo\.toml: no \[package\]/);
    assert.ok(await page.locator("#step-create").isHidden(), "step 3 waits for the program");
    await page.locator("#subject").fill(subject);
    await page.locator("#subject").dispatchEvent("change");
    // The button says why it waits; the click on Connect also blurs the program id (a change event
    // that checks it again): step 3 must stay shown under the click.
    await page.locator("#attest-why", { hasText: "Connect a wallet" }).waitFor({ timeout: 30000 });
    await page.locator("#connect:not([disabled])").click();
    await page.locator("#wallet .addr").waitFor();
    // The terms wait in one closed fold, filled with the old form's defaults.
    assert.equal(await page.locator("#terms").getAttribute("open"), null);
    await page.locator("#terms summary").click();
    const { SERVICES } = await import(pathToFileURL(join(site, "sol", "lib", "chain.js")).href);
    assert.equal(await page.locator("#seats").inputValue(), SERVICES.devnet.seat, "the deployment's seat");
    assert.equal(await page.locator("#deadline").inputValue(), String(M.L.timing.DAY_SLOTS), "at least a day, the old default");
    assert.equal(await page.locator("#quorum").inputValue(), "1");
    assert.equal(await page.locator("#bounty").inputValue(), "0");
    await page.locator("#seats").fill(seats.join(","));
    await page.locator("#seats").dispatchEvent("input");
    await page.locator("#attest:not([disabled])").waitFor({ timeout: 30000 }).catch(async (e) => { throw new Error(`${e.message}: ${await page.locator("#attest").getAttribute("title")}`); });
    await page.locator("#create-summary", { hasText: "Rent: 0.00100 SOL" }).waitFor({ timeout: 30000 });
    const plan = await text(page, "#create-summary");
    assert.match(plan, /^Publishes the 2 crates\.io packages of demo on-chain, read by 3 listed seats\.$/m);
    assert.match(plan, /^Rent: 0\.00100 SOL, returned when you close it\.$/m);
    assert.match(plan, /^No bounty, and no keeper of this project reads these seats\./m, "seats the keeper does not serve, no bounty: said before Create");
    await page.locator("#attest").click();
    await page.locator("#progress", { hasText: "Sealed" }).waitFor({ timeout: 60000 }).catch(async (e) => { throw new Error(`${e.message}: ${await text(page, "#progress")}`); });
    const log = await text(page, "#progress");
    assert.match(log, /1 reading counts now; 1 missing/);
    assert.doesNotMatch(log, /Stopped/);
    assert.deepEqual(tagsSent(chain.sent, DEV.lockfile), [0, 1, 8, 3], "Create, Post, one Reuse, Seal");
    const ixs = chain.sent.flat().filter((x) => x.program === DEV.lockfile);
    const create = ixs.find((x) => x.data[0] === 0), post = ixs.find((x) => x.data[0] === 1), reuse = ixs.find((x) => x.data[0] === 8);
    assert.equal(M.ascii(create.data.subarray(create.data.length - 5)), "\u0004demo", "Create names the root package");
    assert.equal(post.data[1], 2, "the closure's two entries posted, pretty and unrelated left out");
    assert.deepEqual([...reuse.data], [8, 0, 0, 0], "itoa's first reading");
    assert.equal(reuse.accounts[1], await artOf(itoa));
    // What is sent is what the old form sent for the same inputs: Create and Post are, byte for
    // byte, the encoder's (the one test/encode.test.mjs checks against the Rust client) under the
    // old form's defaults: the seats typed, quorum 1, no image, platform or prover, the default
    // floors, no bounty, DAY_SLOTS, no watch pool, the deployment's OSV sentry, no authority.
    const enc = new M.lf.AttIx({ program: DEV.lockfile, mint: DEV.mint, pda: M.pda });
    const closure = M.lf.readLock(lockText, "demo", { demo: manifest });
    const defaults = { subject, quorum: 1, seats, images: [], platforms: [], floors: { maxStatus: 1, minTcbEval: 0, minTcbDate: 0 }, provers: [], bounty: 0n,
      deadlineSlots: BigInt(M.L.timing.DAY_SLOTS), flagBounty: 0n, watchPool: 0n, watchSlots: 0n, osvSentry: SERVICES.devnet.osvSentry };
    const [payer, attestation] = create.accounts;
    assert.equal(payer, A.address);
    const want = await enc.create(payer, attestation, sentry, defaults, closure, null);
    assert.deepEqual([...create.data], [...want.data], "Create's data: the old form's defaults");
    assert.deepEqual(create.accounts, want.keys.map((k) => M.b58encode(k.key)), "Create's accounts");
    assert.deepEqual([...post.data], [...enc.post(payer, attestation, M.lf.postBatches(closure.entries)[0]).data], "Post's data");
    assert.deepEqual(errors.filter((e) => !/attestation is gone/.test(e)), []);
  } finally { await browser.close(); }
});

test("watchtower: an attestation the Rust program wrote is shown per entry: the seats it counted, the sentry's first and latest readings, its OSV reading; no seat reading is listed", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 180000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const X = JSON.parse(readFileSync(join(here, "fixtures.json"), "utf8")).lockfile;
  // The fixture attestation (its first entry counted by a listed and an attested seat, then flagged
  // yanked; both swept by an OSV batch reading listing an advisory for the second) under the devnet
  // lockfile program; the artifact of its first entry under the sentry program it names.
  // The flag at the address the page derives for it under the devnet lockfile program (["flag",
  // attestation, its created slot, index, kind]; the fixture's own address is under the Rust
  // generator's program id): the page reads flags there, never by listing.
  const fl = M.lf.decodeFlag({ owner: DEV.lockfile, data: M.unhex(X.flag_account) }, DEV.lockfile, M.S);
  const flagAt = M.b58encode(await new M.lf.AttIx({ program: DEV.lockfile, mint: DEV.mint, pda: M.pda }).flagAddress(X.attestation, fl.attestationSlot, fl.index, M.S.lockfile.consts[fl.kind]));
  const accounts = new Map([[DEV.mint, mintAccount()], [X.attestation, { owner: DEV.lockfile, data: M.unhex(X.account) }], [flagAt, { owner: DEV.lockfile, data: M.unhex(X.flag_account) }],
    [X.artifact, { owner: X.sentry_program, data: M.unhex(X.artifact_account) }]]);
  const chain = fakeDevnet(M, accounts);
  const listed = [];
  const answer = (method, params) => { if (method === "getProgramAccounts") listed.push(params[0]); return chain.answer(method, params); };
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: answer });
    await page.goto(`${base}/sol/watchtower/#attestation=${X.attestation}`);
    await page.locator(`#att-${X.attestation}`).waitFor({ timeout: 60000 }).catch(async (e) => { throw new Error(`${e.message}: ${await text(page, "#status")} ${errors.join(" | ")}`); });
    const t = await allText(page, `#att-${X.attestation}`);
    assert.match(t, /the closure of\s+demo: the crates\.io packages this package reaches/);
    assert.match(t, /OSV: 2 of 2 entries read, 1 with an advisory, oldest reading dated 2026-12-10/);
    const short = (a) => `${a.slice(0, 4)}…${a.slice(-4)}`;
    const row = (crate) => page.locator(`#att-${X.attestation} .entries > details`, { hasText: crate }).innerText();
    const log = await row(`${X.entries[0][0]} ${X.entries[0][1]}`), time = await row(`${X.entries[1][0]} ${X.entries[1][1]}`);
    const machine = M.b58encode(M.unhex(X.attested_machine));
    assert.match(log, new RegExp(`${short(X.seats[0])} \\(listed\\)[\\s\\S]*${short(machine)} \\(attested: counts as its machine\\)`), "the seats the entry counted: a listed one by address, an attested one as its machine");
    assert.match(log, new RegExp(`✓ ${short(X.seats[0])} read this checksum · first · listed · proved by ${short(X.prover)} · `), "the sentry's first reading");
    assert.match(log, new RegExp(`✓ ${short(X.attested_seat)} read this checksum · latest · attested, image ${X.images[0].slice(0, 12)}… on platform ${X.platforms[0].slice(0, 12)}…, as machine ${X.attested_machine.slice(0, 12)}… · proved by ${short(X.prover)} · [^\\n]*yanked when read`), "and its latest");
    assert.match(log, /none listed \(2026-12-10/);
    assert.match(log, /YANKED: its author withdrew/);
    assert.match(time, /listed: \(no flag recorded yet\) \(2026-12-10/);
    assert.match(time, /The sentry holds no reading of this version\./);
    assert.match(time, new RegExp(`0 of ${X.terms.quorum} seats so far`));
    assert.deepEqual(listed, [], "an attestation's link opens without a listing: its flags are read at their derived addresses, the sentry's artifacts at theirs");
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("behind an endpoint that limits (HTTP 429 every third call) and refuses listings (HTTP 403): the watchtower opens an attestation by its link, flags included, and says it cannot search a program; the payments page and the seat tab load", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 300000 }, async () => {
  const { chromium } = await import(PW);
  const M = await siteModules();
  const X = JSON.parse(readFileSync(join(here, "fixtures.json"), "utf8")).lockfile;
  const fl = M.lf.decodeFlag({ owner: DEV.lockfile, data: M.unhex(X.flag_account) }, DEV.lockfile, M.S);
  const flagAt = M.b58encode(await new M.lf.AttIx({ program: DEV.lockfile, mint: DEV.mint, pda: M.pda }).flagAddress(X.attestation, fl.attestationSlot, fl.index, M.S.lockfile.consts[fl.kind]));
  const B = freshKeypair(), A = addrOf(41), seats = [addrOf(51), addrOf(52), addrOf(53)], pay = addrOf(61);
  const url = "https://api.kraken.com/0/public/Time";
  const accounts = new Map([[DEV.mint, mintAccount()], [X.attestation, { owner: DEV.lockfile, data: M.unhex(X.account) }], [flagAt, { owner: DEV.lockfile, data: M.unhex(X.flag_account) }],
    [X.artifact, { owner: X.sentry_program, data: M.unhex(X.artifact_account) }], [seats[0], seatAccount(M, A)], [seats[1], seatAccount(M, B.address)], [seats[2], seatAccount(M, addrOf(42))]]);
  accounts.set(pay, paymentAccount(M, { payer: A, payee: B.address, seat: seats[0], neutral: seats.slice(2), url, query: M.es.encodeQuery(M.L, { pointer: "/a/b" }) }));
  const chain = fakeDevnet(M, accounts);
  // Mainnet's public endpoint to a web page, and api.devnet.solana.com under load.
  const seen = { listings: 0, limited: 0 };
  const throttle = (method, _params, n) => {
    if (method === "getProgramAccounts") { seen.listings++; return { status: 403, body: { jsonrpc: "2.0", id: 1, error: { code: 403, message: "Access forbidden" } } }; }
    if (n % 3 === 0) { seen.limited++; return { status: 429, body: {} }; }
    return null;
  };
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null, { live: false, missing: chain.answer, throttle });
    // Every status line the page shows, kept as it changes.
    await page.addInitScript(() => {
      window.__statuses = [];
      document.addEventListener("DOMContentLoaded", () => {
        for (const id of ["status", "chain-status"]) {
          const el = document.getElementById(id);
          if (el) new MutationObserver(() => window.__statuses.push(el.textContent)).observe(el, { childList: true, characterData: true, subtree: true });
        }
      });
    });
    await page.goto(`${base}/sol/watchtower/#attestation=${X.attestation}`);
    await page.locator(`#att-${X.attestation}`).waitFor({ timeout: 120000 }).catch(async (e) => { throw new Error(`${e.message}: ${await text(page, "#status")} ${errors.join(" | ")}`); });
    const t = await allText(page, `#att-${X.attestation}`);
    assert.match(t, /YANKED: its author withdrew/, "the flag, read at its derived address");
    assert.match(t, /OSV: 2 of 2 entries read/);
    assert.equal(seen.listings, 0, "an attestation's link needs no listing");
    assert.ok(seen.limited > 0, "the endpoint limited the page");
    assert.ok((await page.evaluate(() => window.__statuses)).some((x) => /rate-limiting this page \(HTTP 429\): retrying in/.test(x)), "and the page said it was retrying");
    // A program's attestations need the one listing this page makes: refused, and said so.
    await page.evaluate((s) => { location.hash = `program=${s}`; }, X.subject);
    await page.locator("#view", { hasText: "No search through this endpoint" }).waitFor({ timeout: 60000 });
    assert.match(await text(page, "#view"), /An attestation's own link \(#attestation=<its address>\) still opens/);
    assert.equal(seen.listings, 1);

    // The payments page reads a payment by its address (derived from its payer, payee and id): no listing.
    await page.goto(`${base}/sol/escrow/#${new URLSearchParams({ payment: pay, url })}`);
    await page.locator("#view h2", { hasText: `Payment ${pay.slice(0, 4)}` }).waitFor({ timeout: 120000 });
    await openFolds(page);
    assert.match(await text(page, "#view"), /released if\s+value ≥ target/);

    // The seat tab: its genesis check and balance reads go through the limiting endpoint.
    await page.goto(`${base}/sol/?chain=1&signer=throwaway&cluster=devnet`);
    await page.waitForFunction(() => window.seatChain && window.seatChain.ready, null, { timeout: 120000 });
    await page.locator("#chain-cluster", { hasText: "genesis hash EtWTRABZ" }).waitFor({ timeout: 60000 });
    assert.equal(seen.listings, 1, "no page but the watchtower's program search lists anything");
    assert.deepEqual(errors.filter((e) => !/status of (403|429)/.test(e)), []);
  } finally { await browser.close(); }
});
