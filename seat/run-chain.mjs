// A chain-ordered session with the seat in a browser tab, end to end on a local validator:
//
//   node seat/run-chain.mjs --dir <scratch dir> [--agave <dir with solana-test-validator, solana,
//        spl-token>] [--bin <dir with pqtlsn, pqtlsn-sol, pqtlsn_sol_program.so>] [--engine asymmetric]
//        [--url https://api.kraken.com/0/public/Time --pointer /result/unixtime --group hybrid]
//        [--other-seat] [--wallet test|phantom:<unpacked extension dir>] [--rpc-port 28899]
//        [--check off|tags|tags+close] [--disclosure full|fact|fact+subject]
//        [--fact at-least:1 --subject-pointer /result/rfc1123]
//        [--transport wss]
//   node seat/run-chain.mjs --list
//
// Which combination a run is comes from the table of combinations (explorer/combos.json, printed
// from the wire crate's `combos`; sol/client/tests/matrix.rs runs the same table with the seat in
// process): a self-proving, joint request under --check, fully disclosed or (--disclosure) a
// fact, the session under --engine, the seat a browser tab over WebRTC Direct. A run starts only
// for a row the table has for a browser seat under that engine. --list prints the arguments of
// every such row, one run per line (`[--disclosure <d>] --check <c> --engine <e>`): the browser
// subset of the matrix is one run of this script per line. The rows the table serves on a
// browser seat that this script cannot drive (a pool request needs a claimant) are named on
// stderr.
//
// A fact (--disclosure fact, or fact+subject): `pqtlsn prove --fact` is the requester and the
// prover at once: it creates the request naming the tab's seat, runs the session, posts the fact
// and waits; the tab concludes the request with its FactRelease (no secret on-chain, nothing to
// open); `pqtlsn prove` settles and closes. The run passes only if the fact is true, concluded
// by the tab's release, and the tab sent that one transaction and no Open.
//
// --wallet test: sign with a wallet the page finds through the Wallet Standard instead of the
// throwaway key: a test wallet this script injects before the page loads ("pqtlsn test wallet",
// an Ed25519 key in WebCrypto), so the page's discovery, connect and solana:signTransaction path
// runs. It is not a wallet extension.
//
// --wallet phantom:<dir>: sign with Phantom, the wallet extension as published (its .crx from the
// Chrome Web Store, unzipped into <dir>), in Chromium with a profile made for this run in
// --dir/phantom-profile: a new recovery-phrase wallet with a throwaway password, every connect and
// signature approved in Phantom's own window (seat/wallet-ext.mjs). No one's real wallet.
//
// --transport wss (with --disclosure fact, whose prover is `pqtlsn prove`): the documented path
// for a tab whose network blocks UDP (docs/RUNNING_A_PROVER.md): `prove --seat-direct ...
// --seat-wss 127.0.0.1:<port> --seat-wss-cert --seat-wss-key --seat-wss-origin <the page's>`, the
// page opened with `?chain=1&wss=<port>&transport=wss` and given the registration as always; the
// tab dials wss://127.0.0.1:<port>/pqtlsn/<ticket> and nothing else. The certificate is a
// self-signed one for 127.0.0.1 made for the run, which Chromium is told to trust by its key
// (--ignore-certificate-errors-spki-list), as a WebPKI one would be. The run passes only if the
// session ran over wss.
//
// --other-seat: the refutation. The request names a seat the requester created (another key,
// another owner) instead of the tab's; the tab must refuse the session before any work, and the
// run passes only if it did (the seat names another key and owner) and nothing was committed.
//
// 1. A fresh validator (ports 28899/29900, so it runs beside another lane's on 18899) with the
//    program and a DREGG mint (`pqtlsn-sol local-accounts`); the requester's key `keys/payer.json`.
// 2. The page (`site/`, served by bridge.mjs) with ?chain=1&signer=throwaway: the tab makes its
//    keys, a throwaway Ed25519 key airdrops itself SOL and creates the tab's seat account.
// 3. The requester creates a self-proving request naming that seat (`pqtlsn-sol create-request --self`).
// 4. The native prover listens over WebRTC Direct (`pqtlsn notarize-2pc --notary-direct ... --sol-*`);
//    the tab dials it, admits the request (it names the tab's seat), reads the chain from the
//    validator itself, waits for the commitment, and sends its Release signed by the throwaway key.
// 5. Anyone opens and settles; the buffer and request close; the tab closes its seat. The receipt
//    is verified pinned to the tab's ML-DSA-87 key.
//
// Every process started here has a PID file in --dir and is stopped by it.
import { spawn, execFileSync } from "node:child_process";
import { mkdir, writeFile, readFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";

const here = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
// The table's rows a browser seat serves, and of those the ones this script drives.
const COMBOS = JSON.parse(await readFile(join(here, "..", "explorer", "combos.json"), "utf8"));
const browserRows = COMBOS.policies.filter((p) => !p.refused && p.seats.includes("browser"));
const drives = (p) => p.mode === "self" && p.shape === "joint";
const rowName = (p) => [p.mode, p.disclosure, p.shape, p.check, p.prover_pay].join("/");
if (argv.includes("--list")) {
  for (const p of browserRows.filter(drives)) for (const e of p.engines) console.log(`${p.disclosure === "full" ? "" : `--disclosure ${p.disclosure} `}--check ${p.check} --engine ${e}`);
  for (const p of browserRows.filter((p) => !drives(p))) console.error(`not driven by this script: ${rowName(p)}`);
  process.exit(0);
}
const dir = opt("--dir", null);
if (!dir) throw new Error("--dir <scratch dir> is required");
const agave = opt("--agave", join(homedir(), "tools/agave-4.5/solana-release/bin"));
const bin = opt("--bin", null);
const P = bin ? join(bin, "pqtlsn") : join(here, "..", "target", "release", "pqtlsn");
const S = bin ? join(bin, "pqtlsn-sol") : join(here, "..", "sol", "target", "release", "pqtlsn-sol");
const SO = bin ? join(bin, "pqtlsn_sol_program.so") : join(here, "..", "sol", "target", "deploy", "pqtlsn_sol_program.so");
const engine = opt("--engine", "asymmetric");
const check = opt("--check", "off");
const disclosure = opt("--disclosure", "full");
const row = browserRows.filter(drives).find((p) => p.check === check && p.disclosure === disclosure);
if (!row) throw new Error(`--disclosure ${disclosure} --check ${check}: the table of combinations has no such request for a browser seat (--list prints the runs it has)`);
if (!row.engines.includes(engine)) {
  throw new Error(`--engine ${engine}: the table of combinations serves ${rowName(row)} on a browser seat under ${row.engines.join(" or ")} only`);
}
if (disclosure !== "full" && argv.includes("--other-seat")) throw new Error("--other-seat is the refutation of the fully disclosed row");
const transport = opt("--transport", "webrtc-direct");
if (!["webrtc-direct", "wss"].includes(transport)) throw new Error("--transport webrtc-direct|wss");
if (transport === "wss" && (disclosure === "full" || (opt("--wallet", null) || "").startsWith("phantom:"))) {
  throw new Error("--transport wss runs `pqtlsn prove` (--disclosure fact or fact+subject) in the plain browser");
}
// Only a run needs the browser (--list and a refused run do not).
const { chromium } = await import(join(homedir(), "tools/playwright/node_modules/playwright/index.mjs"));
const url = opt("--url", "https://api.kraken.com/0/public/Time");
const pointer = opt("--pointer", "/result/unixtime");
const group = opt("--group", "hybrid");
const host = new URL(url).hostname;
const otherSeat = argv.includes("--other-seat");
// A fact about the value at --pointer, and (fact+subject) whom it is about: a member of the same
// JSON object. The defaults are true of the default --url's answer.
const isFact = disclosure !== "full";
const factAsked = opt("--fact", "at-least:1");
const subjectPointer = opt("--subject-pointer", "/result/rfc1123");
const CHECK_FLAG = { tags: "tags", "tags+close": "tags-close" };
const testWallet = opt("--wallet", null) === "test";
const phantomExt = (opt("--wallet", "") || "").startsWith("phantom:") ? opt("--wallet", "").slice("phantom:".length) : null;

// The seat page asks a visitor to confirm what a wallet will sign (seat/web/chain.js confirmSigning);
// the harness confirms as one would, and keeps what it was shown.
const CONFIRM_SIGNING = `new MutationObserver(() => {
  const ok = document.getElementById("sign-ok");
  if (ok && !ok.dataset.seen) { ok.dataset.seen = "1"; (window.__signSummaries ||= []).push(ok.closest("dialog").innerText); ok.click(); }
}).observe(document, { childList: true, subtree: true });`;

// The injected test wallet (Wallet Standard: it registers on "wallet-standard:app-ready" and
// announces itself with "wallet-standard:register-wallet").
const TEST_WALLET = `(() => {
  const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const b58 = (b) => { let n = 0n; for (const x of b) n = (n << 8n) | BigInt(x); let s = ""; while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; } for (const x of b) { if (x) break; s = "1" + s; } return s; };
  let key = null, pub = null;
  const ready = crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign"]).then(async (k) => { key = k.privateKey; pub = new Uint8Array(await crypto.subtle.exportKey("raw", k.publicKey)); });
  const chains = ["solana:localnet"];
  const account = () => ({ address: b58(pub), publicKey: pub, chains, features: ["solana:signTransaction"] });
  window.__testWalletSigned = 0;
  const wallet = {
    version: "1.0.0", name: "pqtlsn test wallet", icon: "data:image/svg+xml;base64,PHN2Zy8+", chains,
    get accounts() { return pub ? [account()] : []; },
    features: {
      "standard:connect": { version: "1.0.0", connect: async () => { await ready; return { accounts: [account()] }; } },
      "solana:signTransaction": { version: "1.0.0", supportedTransactionVersions: ["legacy"], signTransaction: async (...inputs) => {
        await ready;
        return Promise.all(inputs.map(async ({ transaction }) => {
          const tx = new Uint8Array(transaction);
          if (tx[0] !== 1) throw new Error("test wallet: one signature expected");
          const message = tx.subarray(65);
          const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, message));
          const out = new Uint8Array(tx); out.set(sig, 1);
          window.__testWalletSigned++;
          return { signedTransaction: out };
        }));
      } },
    },
  };
  const register = (api) => api.register(wallet);
  window.addEventListener("wallet-standard:app-ready", (e) => register(e.detail));
  window.dispatchEvent(new CustomEvent("wallet-standard:register-wallet", { detail: register }));
})();`;
const RPC_PORT = +opt("--rpc-port", "28899"), RPC = `http://127.0.0.1:${RPC_PORT}`, HTTP = 47971, DIRECT = 47961, WSS = 47962;
const env = { ...process.env, PATH: `${agave}:${process.env.PATH}` };
await mkdir(join(dir, "keys"), { recursive: true });
await mkdir(join(dir, "logs"), { recursive: true });

const steps = [];
const log = (s) => process.stderr.write(`[run-chain] ${s}\n`);
function sh(name, cmd, args) {
  const t = Date.now();
  let out;
  try {
    out = execFileSync(cmd, args, { cwd: dir, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  } catch (e) {
    out = `${e.stdout || ""}${e.stderr || ""}`;
    steps.push({ name, ms: Date.now() - t, ok: false });
    throw new Error(`${name} failed:\n${out}`);
  }
  steps.push({ name, ms: Date.now() - t, ok: true });
  return out;
}
const procs = [];
async function bg(name, cmd, args) {
  const p = spawn(cmd, args, { cwd: dir, env, stdio: ["ignore", "pipe", "pipe"] });
  await writeFile(join(dir, `${name}.pid`), String(p.pid));
  const lines = [], out = [];
  const take = (d) => { lines.push(d.toString()); process.stderr.write(`[${name}] ${d}`); };
  p.stdout.on("data", (d) => { out.push(d.toString()); take(d); });
  p.stderr.on("data", take);
  const done = new Promise((res) => p.on("exit", (c) => res(c)));
  // What it printed on stdout, whole (the process can exit before its last bytes are read).
  const printed = new Promise((res) => p.stdout.on("end", () => res(out.join(""))));
  const h = { p, lines, printed, done, name };
  procs.push(h);
  return h;
}
const waitFor = async (f, ms, what) => {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 250))) {
    const v = await f();
    if (v) return v;
  }
  throw new Error(`timed out: ${what}`);
};
const field = (out, key) => { const m = new RegExp(`^${key} (\\S+)`, "m").exec(out); if (!m) throw new Error(`no ${key} in:\n${out}`); return m[1]; };

const result = { engine, url, steps, txs: null };
let browser = null;
try {
  // 1. validator, program, mint, requester key.
  sh("keygen-payer", "solana-keygen", ["new", "--no-bip39-passphrase", "-so", "keys/payer.json"]);
  sh("keygen-program", "solana-keygen", ["new", "--no-bip39-passphrase", "-so", "program.json"]);
  const PAYER = sh("pubkey", "solana-keygen", ["pubkey", "keys/payer.json"]).trim();
  const PROG = sh("pubkey", "solana-keygen", ["pubkey", "program.json"]).trim();
  const flags = sh("local-accounts", S, ["local-accounts", "--out", "accounts", "--owner", PAYER]);
  const TOK = /(\S+)\s+\S*token\.json/.exec(flags)?.[1] || flags.split("\n").find((l) => l.includes("token.json")).trim().split(/\s+/)[1];
  const MINT = flags.split("\n").find((l) => l.includes("mint.json")).trim().split(/\s+/)[1];
  const validator = await bg("validator", "solana-test-validator", [
    "--ledger", "ledger", "--reset", "--quiet", "--rpc-port", String(RPC_PORT), "--faucet-port", "29900",
    "--gossip-port", "28001", "--dynamic-port-range", "28100-28300",
    "--bpf-program", PROG, SO, ...flags.trim().split(/\s+/),
  ]);
  await waitFor(() => { try { execFileSync("solana", ["-u", RPC, "cluster-version"], { env, stdio: "ignore" }); return true; } catch { return false; } }, 90000, "validator");
  sh("airdrop-payer", "solana", ["-u", RPC, "airdrop", "10", "keys/payer.json"]);
  Object.assign(result, { program: PROG, payer: PAYER, mint: MINT, requester_token: TOK });

  // 2. the page; the tab creates its seat with a throwaway key.
  const bridge = await bg("bridge", "node", [join(here, "bridge.mjs"), "--http", String(HTTP), "--prover-port", "47972", "--result-file", join(dir, "page-results.jsonl")]);
  await new Promise((r) => setTimeout(r, 500));
  let page, phantom = null;
  if (phantomExt) {
    const { phantomContext } = await import("./wallet-ext.mjs");
    phantom = await phantomContext(chromium, { ext: phantomExt, profile: join(dir, "phantom-profile"), args: ["--allow-loopback-in-peer-connection"], log, shots: join(dir, "logs") });
    browser = phantom.context;
    page = await browser.newPage();
    result.wallet = "phantom";
    result.wallet_approvals = phantom.approvals;
  } else {
    const args = ["--allow-loopback-in-peer-connection"];
    if (transport === "wss") {
      // The prover's wss certificate: self-signed for 127.0.0.1, P-256, its key PKCS#8.
      sh("wss-cert", "openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "wss-key.pem", "-out", "wss-cert.pem",
        "-days", "2", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"]);
      const { X509Certificate, createHash } = await import("node:crypto");
      const spki = new X509Certificate(await readFile(join(dir, "wss-cert.pem"))).publicKey.export({ type: "spki", format: "der" });
      args.push(`--ignore-certificate-errors-spki-list=${createHash("sha256").update(spki).digest("base64")}`);
    }
    browser = await chromium.launch({ headless: true, args });
    page = await browser.newPage();
  }
  if (testWallet) await page.addInitScript(TEST_WALLET);
  page.on("console", (m) => process.stderr.write(`[page] ${m.text()}\n`));
  page.on("pageerror", (e) => process.stderr.write(`[page error] ${e}\n`));
  const pageUrl = `http://127.0.0.1:${HTTP}/sol/?chain=1${testWallet || phantomExt ? "" : "&signer=throwaway"}&report=1&rpc=127.0.0.1:${RPC_PORT}&engine=${engine}&server=${host}${transport === "wss" ? `&wss=${WSS}&transport=wss` : ""}`;
  await page.addInitScript(CONFIRM_SIGNING);
  await page.goto(pageUrl);
  await page.waitForFunction(() => window.seatChain && window.seatChain.ready, null, { timeout: 120000 });
  // On a local cluster the page takes no endpoint or program id from the address: typed here, and
  // confirmed as not the project's program, as a visitor would.
  await page.fill("#rpc", `127.0.0.1:${RPC_PORT}`);
  await page.fill("#program", PROG);
  await page.check("#custom-ack");
  const tab = async (f) => {
    const t = Date.now();
    const r = await page.evaluate(async (name) => { const s = window.seatChain; s.error = null; await s[name](); return s.error; }, f);
    steps.push({ name: `tab:${f}`, ms: Date.now() - t, ok: !r });
    if (r) throw new Error(`tab ${f}: ${r}`);
  };
  await tab("airdrop");
  await tab("createSeat");
  const seat = await page.evaluate(async () => {
    const sol = await window.seatLoad("solana.js");
    const s = window.seatChain;
    return { seat: sol.b58encode(s.seatAddress), owner: sol.b58encode(s.signer.publicKey), signer: s.signer.label, keys: s.seat.keys, expiry: s.expiry };
  });
  Object.assign(result, seat);
  log(`tab seat ${seat.seat} owned by ${seat.owner}`);
  // The seat owner's DREGG account, where settle pays the seat fee.
  sh("seat-owner-ata", "spl-token", ["-u", RPC, "--program-2022", "create-account", MINT, "--owner", seat.owner, "--fee-payer", "keys/payer.json"]);
  const STOK = /Associated token address: (\S+)/.exec(sh("seat-owner-ata-address", "spl-token", ["-u", RPC, "--program-2022", "address", "--token", MINT, "--owner", seat.owner, "--verbose"]))[1];

  // 3. the request names the tab's seat (or, refuting, a seat of the requester's own).
  let named = seat.seat;
  if (otherSeat) {
    sh("other-jorts-seed", "openssl", ["rand", "-hex", "-out", "other-jorts.seed", "32"]);
    const pk = sh("other-jorts-pk", P, ["notary-key", "--seed-file", "other-jorts.seed", "--jorts"]).trim();
    named = field(sh("create-other-seat", S, ["create-seat", "--rpc", RPC, "--program", PROG, "--keypair", "keys/payer.json", "--pk", pk,
      // No process answers for this seat: its link key names nobody's.
      "--link-key", "00".repeat(32)]), "seat");
    result.other_seat = named;
  }
  result.combination = `${rowName(row)} | ${engine} | browser ${transport}`;
  let REQ = null, prover;
  if (isFact) {
    // 3+4. `pqtlsn prove` creates the fact request naming the tab's seat (the row's check with
    // it), then listens; the tab dials and serves.
    prover = await bg("prover", P, ["prove", "--rpc", `127.0.0.1:${RPC_PORT}`, "--program", PROG, "--keypair", join(dir, "keys/payer.json"), "--confirmed",
      "--sol-client", S, "--url", url, "--pointer", pointer, "--type", "number", "--fact", factAsked,
      ...(disclosure === "fact+subject" ? ["--subject-pointer", subjectPointer, "--subject-type", "string"] : []),
      ...(check === "off" ? [] : ["--check", CHECK_FLAG[check]]),
      "--seat", named, "--token", TOK, "--seat-token", STOK, "--engine", engine, "--group", group,
      "--seat-direct", `127.0.0.1:${DIRECT}`, "--registration-out", "registration.hex", "--work", "work",
      ...(transport === "wss"
        ? ["--seat-wss", `127.0.0.1:${WSS}`, "--seat-wss-cert", "wss-cert.pem", "--seat-wss-key", "wss-key.pem", "--seat-wss-origin", `http://127.0.0.1:${HTTP}`]
        : [])]);
  } else {
    const spki = /"server_key_spki_sha256": *"([0-9a-f]{64})"/.exec(sh("probe", P, ["probe", `${host}:443`]))[1];
    sh("template", P, ["template", "--url", url, "--out", "tpl.bin"]);
    const created = sh("create-request", S, ["create-request", "--rpc", RPC, "--program", PROG, "--keypair", "keys/payer.json", "--token", TOK, "--seat", named,
      "--name", host, "--spki", spki, "--url", url, "--pointer", pointer, "--type", "number", "--template-file", "tpl.bin", "--self",
      // The request demands the row's check (`pqtlsn-sol`'s names for the table's values); the
      // prover and the tab run the check the account demands.
      ...(check === "off" ? [] : ["--check", CHECK_FLAG[check]])]);
    REQ = field(created, "request");
    result.request = REQ;
    log(`request ${REQ}`);

    // 4. the prover listens; the tab dials and serves.
    prover = await bg("prover", P, ["notarize-2pc", "--engine", engine, "--group", group, "--suite", "chacha20", "--url", url,
      "--notary-direct", `127.0.0.1:${DIRECT}`, "--registration-out", "registration.hex", "--notary-direct-wait", "120",
      "--sol-request", REQ, "--sol-rpc", `127.0.0.1:${RPC_PORT}`, "--sol-confirmed", "--sol-program", PROG, "--sol-session", join(dir, "sess"),
      "--sol-keypair", join(dir, "keys/payer.json"),
      "--sol-commit-cmd", `${S} commit --rpc ${RPC} --program ${PROG} --keypair ${join(dir, "keys/payer.json")} --request ${REQ} --session "$PQTLSN_SOL_SESSION"`,
      "--out", "receipt.pqtlsn"]);
  }
  const reg = await waitFor(async () => (await readFile(join(dir, "registration.hex"), "utf8").catch(() => "")).trim(), 60000, "registration");
  await page.fill("#registration", reg);
  const t = Date.now();
  const served = tab("serve").then(() => null, (e) => e);
  // A seat that failed leaves the prover waiting: stop it (by its PID file) rather than wait.
  const first = await Promise.race([prover.done.then(() => "prover"), served.then((e) => (e ? "seat-failed" : "seat"))]);
  if (first === "seat-failed" && prover.p.exitCode === null) {
    const pid = +(await readFile(join(dir, "prover.pid"), "utf8"));
    if (pid === prover.p.pid) prover.p.kill("SIGTERM");
  }
  const proverExit = await prover.done;
  const seatError = await served;
  result.session_wall_ms = Date.now() - t;
  result.prover_exit = proverExit;
  const tabState = await page.evaluate(() => ({ report: window.seatChain.report, releases: [...window.seatChain.releases.values()], txs: window.seatChain.txs, events: window.seatEvents }));
  Object.assign(result, { seat_report: tabState.report, releases: tabState.releases, txs: tabState.txs, events: tabState.events });
  if (otherSeat) {
    // Refused at the hello, before any OT: nothing sent beyond the refusal, nothing committed.
    const r = tabState.report || {};
    const show = sh("show", S, ["show", "--rpc", RPC, "--program", PROG, "--request", REQ]);
    result.show = show;
    result.refused = !!(r.ok === false && /the request's seat does not hold this notary's Jorts key and owner/.test(r.error || "") && proverExit !== 0 && /: CLAIMED/.test(show));
    if (!result.refused) throw new Error(`the tab served a request naming another seat: ${JSON.stringify(r)}`);
    result.ok = true;
    throw null;
  }
  if (seatError) throw seatError;
  if (proverExit !== 0) throw new Error("the prover failed");
  // What carried the session, as the tab opened it.
  result.transport = ((tabState.events || []).find((e) => e.event === "transport-open") || {}).transport;
  if (result.transport !== transport) throw new Error(`the session ran over ${result.transport}, not ${transport}`);

  if (isFact) {
    // 5. `pqtlsn prove` printed the account's outcome as it was concluded, then settled and
    // closed: the fact is true, concluded by the tab's FactRelease, which is the one transaction
    // the tab sent for the request (no Open: a fact puts no secret on-chain).
    const printed = await prover.printed;
    const proved = JSON.parse(printed.slice(printed.indexOf("{")));
    Object.assign(result, { request: proved.request, proved });
    const f = proved.fact || {};
    if (f.output !== true || f.released_by_seat !== true) throw new Error(`the fact was not concluded true by the tab's release: ${JSON.stringify(proved)}`);
    if ((disclosure === "fact+subject") !== (typeof f.subject === "string" && f.subject.length > 0)) throw new Error(`the fact's subject is not the row's: ${JSON.stringify(f)}`);
    if (proved.settled !== true) throw new Error("pqtlsn prove did not settle the request");
    await page.waitForFunction(() => [...window.seatChain.releases.values()].every((r) => r.state !== "sending"), null, { timeout: 30000 });
    const sent = (await page.evaluate(() => window.seatChain.txs)).map((t) => t.what).filter((w) => /^Release/.test(w));
    if (sent.length !== 1 || sent[0] !== "Release") throw new Error(`the tab sent ${JSON.stringify(sent)} for a fact, not its one FactRelease`);
  } else {
    // 5. open, settle, close; the tab closes its seat; verify.
    sh("open", S, ["open", "--rpc", RPC, "--program", PROG, "--keypair", "keys/payer.json", "--request", REQ, "--session", "sess", "--wait-s", "60"]);
    result.show = sh("show", S, ["show", "--rpc", RPC, "--program", PROG, "--request", REQ]);
    sh("settle", S, ["settle", "--rpc", RPC, "--program", PROG, "--keypair", "keys/payer.json", "--request", REQ, "--requester-token", TOK, "--prover-token", TOK, "--seat-token", STOK]);
    sh("close-buffer", S, ["close-buffer", "--rpc", RPC, "--program", PROG, "--keypair", "keys/payer.json", "--request", REQ]);
    sh("close-request", S, ["close-request", "--rpc", RPC, "--program", PROG, "--keypair", "keys/payer.json", "--request", REQ, "--token", TOK]);
  }
  await tab("closeSeat");
  result.seat_owner_dregg = sh("seat-owner-balance", "spl-token", ["-u", RPC, "--program-2022", "balance", "--address", STOK]).trim();
  result.verify = sh("verify", P, ["verify", isFact ? "work/receipt.pqtlsn" : "receipt.pqtlsn", "--pin", seat.keys.mldsa87_sha3]);
  result.wallet_signed = await page.evaluate(() => window.__testWalletSigned);
  result.ok = true;
} catch (e) {
  if (e !== null) result.error = String(e && e.stack || e);
} finally {
  if (browser) await browser.close();
  // Stop what this script started, by the PIDs in its PID files.
  for (const h of procs.reverse()) {
    const pid = +(await readFile(join(dir, `${h.name}.pid`), "utf8"));
    if (pid === h.p.pid && h.p.exitCode === null) { h.p.kill("SIGTERM"); await h.done; }
  }
  await writeFile(join(dir, "result.json"), JSON.stringify(result, null, 2));
  console.log(JSON.stringify({ dir, ok: !!result.ok, error: result.error && result.error.split("\n")[0], request: result.request, seat: result.seat, session_wall_ms: result.session_wall_ms }));
}
