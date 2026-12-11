// The demo pages in headless Chromium (Playwright), served as seat/site.mjs assembles them:
//
//   node --test sol/apps/test/pages.test.mjs                  replay recorded devnet RPC (offline)
//   APPS_RECORD=1 node --test sol/apps/test/pages.test.mjs    live devnet reads, rewriting the tapes
//   APPS_LIVE_WRITE=1 APPS_KEY_A=a.json APPS_KEY_B=b.json node --test sol/apps/test/pages.test.mjs
//        live devnet writes: two funded throwaway keys (Solana keypair files) as injected Wallet
//        Standard wallets; creates an attestation and a bet and settles it (minutes; costs devnet SOL)
//
// PLAYWRIGHT=<path to playwright/index.mjs> (default ~/tools/playwright).

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { createPrivateKey, sign as edSign } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join, dirname, extname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..", "..");
const PW = process.env.PLAYWRIGHT || join(homedir(), "tools/playwright/node_modules/playwright/index.mjs");
const NO_PW = !existsSync(PW) && `no Playwright at ${PW} (set PLAYWRIGHT)`;
const RECORD = !!process.env.APPS_RECORD, WRITE = !!process.env.APPS_LIVE_WRITE;
const RPC = "https://api.devnet.solana.com";
// The devnet attestation of sol/DEVNET.md ("A lockfile attestation, filled by a keeper and then
// flagged"): subject 9JNNrMfs…, 12 crates.io entries, log 0.4.10 yanked, time 0.3.36 with an advisory.
const SUBJECT = "9JNNrMfsoYrPS7sKfH1zHfbXfm57BKiP6gqvYH5gxXWz";
const ATTESTATION = "CRk2UZDbkkhuLZHokJKq9oE5Na3cLqA34UusopZYVSzW";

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

/** A Wallet Standard wallet in the page whose signatures Node makes with `keyFile`'s key. */
async function injectWallet(page, keyFile, name) {
  const kp = Uint8Array.from(JSON.parse(readFileSync(keyFile, "utf8")));
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(kp.subarray(0, 32))]), format: "der", type: "pkcs8" });
  await page.exposeFunction("__nodeSign", (msgB64) => Buffer.from(edSign(null, Buffer.from(msgB64, "base64"), priv)).toString("base64"));
  await page.addInitScript(({ pub, name }) => {
    const pk = Uint8Array.from(pub);
    const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const b58 = (b) => { let n = 0n; for (const x of b) n = (n << 8n) | BigInt(x); let s = ""; while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; } for (const x of b) { if (x) break; s = "1" + s; } return s; };
    const chains = ["solana:devnet"];
    const account = { address: b58(pk), publicKey: pk, chains, features: ["solana:signTransaction"] };
    window.__signed = 0;
    const wallet = {
      version: "1.0.0", name, icon: "data:image/svg+xml;base64,PHN2Zy8+", chains, accounts: [account],
      features: {
        "standard:connect": { version: "1.0.0", connect: async () => ({ accounts: [account] }) },
        "solana:signTransaction": { version: "1.0.0", supportedTransactionVersions: ["legacy"], signTransaction: async (...inputs) => Promise.all(inputs.map(async ({ transaction }) => {
          const tx = new Uint8Array(transaction);
          const n = tx[0], msg = tx.subarray(1 + 64 * n);
          const keys = Array.from({ length: n }, (_, i) => b58(msg.subarray(4 + 32 * i, 36 + 32 * i)));
          const at = keys.indexOf(account.address);
          if (at < 0) throw new Error("not a signer of this transaction");
          const sig = Uint8Array.from(atob(await window.__nodeSign(btoa(String.fromCharCode(...msg)))), (c) => c.charCodeAt(0));
          const out = new Uint8Array(tx); out.set(sig, 1 + 64 * at);
          window.__signed++;
          return { signedTransaction: out };
        })) },
      },
    };
    // The page's summary of each signing (sol/apps/lib/chain.js confirmSigning): kept, and confirmed
    // as a visitor would.
    window.__summaries = [];
    new MutationObserver(() => {
      const ok = document.getElementById("sign-ok");
      if (ok && !ok.dataset.seen) { ok.dataset.seen = "1"; window.__summaries.push(ok.closest("dialog").innerText); ok.click(); }
    }).observe(document, { childList: true, subtree: true });
    const register = (api) => api.register(wallet);
    window.addEventListener("wallet-standard:app-ready", (e) => register(e.detail));
    window.dispatchEvent(new CustomEvent("wallet-standard:register-wallet", { detail: register }));
  }, { pub: [...kp.subarray(32, 64)], name });
  return b58(kp.subarray(32, 64));
}
function b58(b) { const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"; let n = 0n; for (const x of b) n = (n << 8n) | BigInt(x); let s = ""; while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; } for (const x of b) { if (x) break; s = "1" + s; } return s; }

/** A page whose devnet RPC is replayed from `tape` (or live, and recorded when APPS_RECORD). Reads
 *  are counted per method. `edit(method, params, result)` may change a replayed answer. */
async function open(browser, path, tape, { edit = null, missing = null, live = RECORD || WRITE } = {}) {
  await up();
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error" && !/status of 429/.test(m.text())) errors.push(m.text()); });
  const tapePath = tape && join(here, `${tape}.json`);
  const recorded = {}, calls = {};
  const replay = !live && tapePath && existsSync(tapePath) ? JSON.parse(readFileSync(tapePath, "utf8")) : {};
  await page.route(`${RPC}/**`, async (r) => r.fallback());
  await page.route(RPC, async (r) => {
    const body = JSON.parse(r.request().postData());
    const k = `${body.method}${JSON.stringify(body.params)}`;
    calls[body.method] = (calls[body.method] || 0) + 1;
    if (live) {
      const res = await r.fetch();
      const j = await res.json().catch(() => null);
      if (j && !j.error && res.status() === 200) recorded[k] = j.result;
      return r.fulfill({ response: res });
    }
    if (!(k in replay)) {
      const m = missing ? missing(body.method, body.params) : undefined;
      if (m !== undefined) return r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ jsonrpc: "2.0", id: body.id, result: m }) });
      return r.fulfill({ status: 500, body: JSON.stringify({ error: `not in the tape: ${k.slice(0, 200)}` }) });
    }
    const result = edit ? edit(body.method, body.params, structuredClone(replay[k])) : replay[k];
    return r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ jsonrpc: "2.0", id: body.id, result }) });
  });
  return { ctx, page, errors, calls, save: () => { if (RECORD && tapePath) writeFileSync(tapePath, JSON.stringify(recorded) + "\n"); } };
}

const text = (page, sel) => page.locator(sel).innerText();

test("watchtower: the devnet attestation, every reader check made in the browser, within its RPC budget", { skip: NO_PW || (WRITE && "write run"), timeout: 300000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const { page, errors, calls, save } = await open(browser, "", "tape-watchtower");
    await page.goto(`${base}/sol/watchtower/#program=${SUBJECT}`);
    await page.locator(`#att-${ATTESTATION}`).waitFor({ timeout: RECORD ? 240000 : 60000 });
    save();
    const t = await text(page, `#att-${ATTESTATION}`);
    assert.match(t, /COMPLETE/);
    assert.match(t, /recomputed here from the posted entries: equal/);
    assert.match(t, /signed by the upgrade authority 4zrxtw5c\S+, still the program's/);
    assert.match(t, /log 0\.4\.10/);
    assert.match(t, /YANKED/);
    assert.match(t, /ADVISORY time 0\.3\.36: GHSA-r6v5-fh4h-64xc/);
    assert.match(t, /the crates\.io sentry this site knows/);
    assert.equal((t.match(/✓ Gwsa…/g) || []).length, 12, "each of the 12 entries read by the bb2 seat with the lockfile's checksum");
    const n = Object.values(calls).reduce((a, b) => a + b, 0);
    assert.ok(n <= 9, `at most 9 RPC calls for a 12-entry attestation, made ${n}: ${JSON.stringify(calls)}`);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("watchtower: one changed byte of a posted checksum fails the digest and that entry's reading", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const flip = (method, params, result) => {
      if (method !== "getProgramAccounts" || params[0] !== "APbAFZgjaBEi3phcrotKVZKiztaJUziCK1BqxGih6XtQ" || !JSON.stringify(params).includes(SUBJECT)) return result;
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
    const t = await text(page, `#att-${ATTESTATION}`);
    assert.match(t, /✗ recomputed here, and it differs from the stored one/);
    assert.match(t, /✗ Gwsa…g9S2 read 4785bdd1c96b…/);
  } finally { await browser.close(); }
});

test("live: attest a program from a Cargo.lock with a wallet; the recorded readings count while posting", { skip: NO_PW || (!WRITE && "set APPS_LIVE_WRITE=1"), timeout: 1800000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const { page, errors } = await open(browser, "", null);
    const me = await injectWallet(page, process.env.APPS_KEY_A, "pqtlsn test wallet A");
    await page.goto(`${base}/sol/watchtower/`);
    // The subject's own 12 entries (subject.lock, rebuilt from the devnet attestation: its digest is
    // the attestation's D), all read by the bb2 seat already, and one more the keeper must read.
    const extra = '\n[[package]]\nname = "itoa"\nversion = "1.0.19"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4"\n';
    await page.locator("#paste").fill(readFileSync(join(here, "subject.lock"), "utf8") + extra);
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
    assert.match(log, /12 readings already recorded; 1 missing/);
    assert.match(log, /sealed/);
    // The devnet keeper reads itoa 1.0.19 through the bb2 seat and fills it.
    await page.waitForFunction(() => /COMPLETE: 13 of 13 present/.test(document.querySelector("#progress").innerText), null, { timeout: 900000 });
    console.log(await text(page, "#progress"));
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("live: a bet on a crates.io value, proposed, accepted, read through the devnet prover, submitted and settled", { skip: NO_PW || (!WRITE && "set APPS_LIVE_WRITE=1"), timeout: 1800000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const A = await open(browser, "", null), B = await open(browser, "", null);
    const a = await injectWallet(A.page, process.env.APPS_KEY_A, "pqtlsn test wallet A");
    const b = await injectWallet(B.page, process.env.APPS_KEY_B, "pqtlsn test wallet B");
    const seatOf = async (p) => {
      await p.goto(`${base}/sol/escrow/`);
      await p.locator("#connect:not([disabled])").click();
      await p.locator("#wallet .addr").waitFor();
      await p.locator("#make-seat").click();
      await p.locator("#my-seat .addr").waitFor({ timeout: 120000 });
      return p.locator("#my-seat .addr").innerText();
    };
    const seatA = await seatOf(A.page), seatB = await seatOf(B.page);
    // A: serde 1.0.219 has been downloaded at least once (A wins), readable now.
    const P = A.page;
    await P.locator("#preset").selectOption("crate");
    await P.locator("#strike").fill("1");
    const now = new Date(Date.now() - 60000);
    await P.locator("#not-before").fill(new Date(now.getTime() - now.getTimezoneOffset() * 60000).toISOString().slice(0, 16));
    await P.locator("#party-b").fill(b);
    await P.locator("#seat-a").fill(seatA);
    await P.locator("#seat-b").fill(seatB);
    await P.locator("#stake-a").fill("10");
    await P.locator("#stake-b").fill("10");
    await P.locator("#stake-b").dispatchEvent("input");
    await P.locator("#propose:not([disabled])").click();
    await P.locator("#propose-log .ok a").waitFor({ timeout: 120000 });
    const link = await P.locator("#propose-log .ok a").last().getAttribute("href");
    console.log("bet", link);
    // B reads the terms and accepts.
    await B.page.goto(link.replace(/^https?:\/\/[^/]+/, base));
    await B.page.locator("#actions button", { hasText: "Accept" }).click();
    await B.page.locator("#bet-log .ok").waitFor({ timeout: 120000 });
    // A asks the devnet prover; the page submits the reading when it is FULFILLED.
    await P.goto(link.replace(/^https?:\/\/[^/]+/, base));
    await P.reload();
    await P.locator("#connect:not([disabled])").click();
    await P.locator("#actions button", { hasText: "Ask the devnet prover" }).click();
    await P.locator("#bet-log .ok", { hasText: "submitted" }).waitFor({ timeout: 900000 });
    console.log(await text(P, "#bet-log"));
    // Anyone settles once the window has closed (150 slots, about a minute).
    for (let i = 0; i < 30; i++) {
      await P.waitForTimeout(20000);
      await P.reload();
      await P.locator("#connect:not([disabled])").click();
      const s = P.locator("#actions button", { hasText: "Settle" });
      if (await s.count()) { await s.click(); break; }
    }
    await P.locator("#view", { hasText: "SETTLED" }).waitFor({ timeout: 120000 });
    const t = await text(P, "#view");
    console.log(t);
    assert.match(t, /row 3: .* → A has both stakes/);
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

test("watchtower: a link's lockfile=, seat= and sentryAdmin= change nothing; the page names them as ignored", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    // The tape answers only for the built-in lockfile program: a substituted one would be refused.
    const { page, errors } = await open(browser, "", "tape-watchtower");
    await page.goto(`${base}/sol/watchtower/?cluster=devnet&lockfile=${ATTACKER}&sentry=${ATTACKER}&seat=${ATTACKER_SEAT}&sentryAdmin=${ATTACKER_ADMIN}#program=${SUBJECT}`);
    await page.locator(`#att-${ATTESTATION}`).waitFor({ timeout: 60000 });
    assert.match(await text(page, "#cluster-notice"), /This link tried to set sentry=, lockfile=, seat=, sentryAdmin=: ignored/);
    const t = await text(page, `#att-${ATTESTATION}`);
    assert.match(t, /an account of the lockfile attestation program APbAFZgjaBEi3phcrotKVZKiztaJUziCK1BqxGih6XtQ/);
    assert.doesNotMatch(t, new RegExp(ATTACKER));
    assert.match(t, /the crates\.io sentry this site knows/);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
});

test("watchtower: an attestation naming another seat and sentry gets no project label, however the link names them; its badge is red", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 120000 }, async () => {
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
        d.set(b58decode(ATTACKER_SEAT), at("SEATS"));
        d.set(b58decode(ATTACKER), at("SENTRY"));
        a.account.data[0] = d.toString("base64");
      }
      return result;
    };
    const { page } = await open(browser, "", "tape-watchtower", { edit: swap, missing: noAccounts });
    await page.goto(`${base}/sol/watchtower/?seat=${ATTACKER_SEAT}&sentryAdmin=${ATTACKER_ADMIN}#program=${SUBJECT}`);
    await page.locator(`#att-${ATTESTATION}`).waitFor({ timeout: 60000 });
    const t = await text(page, `#att-${ATTESTATION}`);
    assert.doesNotMatch(t, /the project's devnet seat/);
    assert.match(t, /✗ another sentry than the one this site knows/);
    assert.match(await badgeAlt(page), /fails: .*another sentry/);
  } finally { await browser.close(); }
});

test("watchtower: a program redeployed since its attestation fails check 6, and the badge says so in red", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 120000 }, async () => {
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
    assert.match(await text(page, `#att-${ATTESTATION}`), /✗ deployed again at slot/);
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
    await page.goto(`${base}/sol/escrow/?cluster=mainnet&rpc=${encodeURIComponent(RPC)}&escrow=${ATTACKER}&mint=${ATTACKER}&sol=${ATTACKER}#bet=${ATTACKER_SEAT}`);
    await page.locator("#status", { hasText: "No escrow program" }).waitFor({ timeout: 30000 });
    assert.match(await text(page, "#cluster-notice"), /This link tried to set sol=, escrow=, mint=: ignored/);
    assert.equal(await page.locator("#actions button").count(), 0);
    assert.deepEqual(calls, {});
  } finally { await browser.close(); }
});

test("escrow: a devnet link naming another escrow program shows the attacker's bet as no bet", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const lies = (method, params) => {
      if (method === "getGenesisHash") return "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
      if (method === "getSlot") return 400000000;
      // The bet exists and belongs to the attacker's program.
      if (method === "getMultipleAccounts") return { context: { slot: 400000000 }, value: params[0].map((a) => (a === ATTACKER_SEAT ? { owner: ATTACKER, lamports: 1e7, data: [Buffer.alloc(1336).toString("base64"), "base64"], executable: false, rentEpoch: 0 } : null)) };
      return undefined;
    };
    const { page, errors, calls } = await open(browser, "", null, { live: false, missing: lies });
    await page.goto(`${base}/sol/escrow/?cluster=devnet&escrow=${ATTACKER}&mint=${ATTACKER}#bet=${ATTACKER_SEAT}`);
    await page.locator("#view h2", { hasText: "No such bet" }).waitFor({ timeout: 30000 }).catch(async (e) => { throw new Error(`${e.message}; status: ${await text(page, "#status")}; calls ${JSON.stringify(calls)}; ${errors.join(" | ")}`); });
    assert.match(await text(page, "#view"), /is not a bet of the escrow program 7kn99Z3T6fQPWWtHrc764MpGcQ8Frce3HHa2VMDVXmwg on devnet/);
    assert.equal(await page.locator("#actions button").count(), 0);
  } finally { await browser.close(); }
});

test("escrow: a custom-cluster link fills nothing; the visitor types the ids and confirms they are not the project's", { skip: NO_PW || ((RECORD || WRITE) && "replay only"), timeout: 120000 }, async () => {
  const { chromium } = await import(PW);
  const browser = await chromium.launch();
  try {
    const { page, calls } = await open(browser, "", null, { live: false });
    await page.goto(`${base}/sol/escrow/?cluster=custom&rpc=${encodeURIComponent(RPC)}&escrow=${ATTACKER}&sol=${ATTACKER}&mint=${ATTACKER}#bet=${ATTACKER_SEAT}`);
    await page.locator("#view .custom h2").waitFor({ timeout: 30000 });
    assert.match(await text(page, "#cluster-notice"), /CUSTOM DEPLOYMENT: not the project's programs/);
    for (const v of await page.locator("#view .custom input:not([type=checkbox])").evaluateAll((es) => es.map((e) => e.value))) assert.equal(v, "");
    assert.deepEqual(calls, {}, "nothing read before the visitor confirms");
    // Typed in, not confirmed: refused.
    const inputs = page.locator("#view .custom input:not([type=checkbox])");
    await inputs.nth(0).fill("http://127.0.0.1:8899");
    for (let i = 1; i <= 3; i++) await inputs.nth(i).fill(ATTACKER);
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
    for (const [query, want] of [[`cluster=devnet&program=${ATTACKER}`, "6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u"], [`cluster=custom&rpc=127.0.0.1:1&program=${ATTACKER}`, ""], [`rpc=127.0.0.1:1&program=${ATTACKER}`, ""]]) {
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
