// A sol-pqtlsn session (deferred release, in chain order) with the seat in a browser tab, end to end
// on a validator on this machine:
//
//   node seat/run-chain.mjs --dir <scratch dir> [--agave <dir with solana-test-validator>]
//        [--bin <dir with pqtlsn, pqtlsn-sol and the programs (.so and -keypair.json)>] [--engine asymmetric]
//        [--url https://api.kraken.com/0/public/Time --pointer /result/unixtime]
//        [--other-seat] [--wallet test|phantom:<unpacked extension dir>] [--rpc-port 28899]
//        [--check off|tags|tags+close] [--transport webtransport|wss]
//   node seat/run-chain.mjs --list
//
// Which combination a run is comes from the table of combinations (explorer/combos.json, printed
// by sol-wire's `combos` example from the notary's table and sol's; sol/client/tests/matrix.rs runs
// the same tables with the seat in process): a self-proving, joint request under --check, the
// session under --engine, the seat a browser tab reached through a relay over --transport (default
// webtransport). A run starts only for a row the table has for a browser seat under that engine.
// --list prints the arguments of every such row, one run per line (`--check <c> --engine <e>`): the
// browser subset of the matrix is one run of this script per line. The rows the table serves on a
// browser seat that this script cannot drive are named on stderr with the reason: a pool request
// needs a prover daemon, which this script does not run, and a prover-held tail is refused by the
// tab's own limits (its NotaryLimits
// are the default, which serve no tail: "tail not served"), not by the table.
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
// --transport wss: the tab reaches the relay over wss:// instead of WebTransport (a network that
// blocks UDP; docs/RUNNING_A_PROVER.md, "The relay"). The relay's certificate is a self-signed one
// for 127.0.0.1 made for the run, which Chromium is told to trust by its key
// (--ignore-certificate-errors-spki-list), as a WebPKI one would be. The run passes only if the
// session ran over the transport named.
//
// --other-seat: the refutation. The request lists a seat the requester created (another key,
// another owner) instead of the tab's, reached through the same relay; the session must be refused
// at its hello, before any work, and nothing committed.
//
// 1. `pqtlsn-sol local up --no-seat` on --rpc-port, its profile and keys in --dir/home
//    (PQTLSN_SOL_HOME): a validator with the programs and a payer with SOL and DREGG, the requester.
// 2. The prover's key (`pqtlsn notary key --new`, where `pqtlsn-sol` keeps it) and a relay that
//    lists it (`pqtlsn relay`, WebTransport and wss); a pairing written where `ask` reads it, so the
//    tab's fragment is known before `ask` starts.
// 3. The page (`site/`, served by bridge.mjs) with ?chain=1&signer=throwaway: the tab makes its
//    keys, a throwaway Ed25519 key airdrops itself SOL and creates the tab's seat account.
// 4. The tab's seat goes into the profile, reached through the relay; `pqtlsn-sol ask --keep`
//    creates the request listing it, and once it waits at the relay the tab is given the fragment and
//    serves: it admits the request (it lists the tab's seat), reads the chain from the validator
//    itself, endorses the statement, waits for the commitment, and sends its Release (its masked
//    secret and the token of its lock) in a transaction the throwaway key signs.
// 5. `ask` opens and settles; the receipt is verified against the request account and pinned to the
//    tab's ML-DSA-87 key; the request closes; the tab closes its seat.
//
// Every process started here has a PID file in --dir and is stopped by it.
import { spawn, execFileSync } from "node:child_process";
import { mkdir, writeFile, readFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";
import { freshKeypair, injectWallet, confirmSummaries } from "./node-key.mjs";
import { relayArgs, pairing, relaySeat, askedFragment } from "./local-relay.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
// The table's rows a browser seat serves, and of those the ones this script drives.
const COMBOS = JSON.parse(await readFile(join(here, "..", "explorer", "combos.json"), "utf8"));
// `pqtlsn-sol ask` writes its mode's default engines (no flag), so only default rows are driven.
const browserRows = COMBOS.policies.filter((p) => !p.refused && p.default && p.seats.includes("browser"));
const notDriven = (p) => (p.mode === "pool" ? "a pool request needs a prover daemon" : p.shape !== "joint" ? "the tab's limits serve no prover-held tail" : null);
const drives = (p) => !notDriven(p);
const rowName = (p) => [p.mode, p.shape, p.check, p.prover_pay, p.allows].join("/");
if (argv.includes("--list")) {
  for (const p of browserRows.filter(drives)) for (const e of p.engines) console.log(`--check ${p.check} --engine ${e}`);
  for (const p of browserRows.filter((p) => !drives(p))) console.error(`not driven by this script: ${rowName(p)} (${notDriven(p)})`);
  process.exit(0);
}
const dir = opt("--dir", null);
if (!dir) throw new Error("--dir <scratch dir> is required");
const agave = opt("--agave", join(homedir(), "tools/agave-4.5/solana-release/bin"));
const bin = opt("--bin", null);
const P = bin ? join(bin, "pqtlsn") : join(here, "..", "target", "release", "pqtlsn");
const S = bin ? join(bin, "pqtlsn-sol") : join(here, "..", "sol", "target", "release", "pqtlsn-sol");
const engine = opt("--engine", "asymmetric");
const check = opt("--check", "off");
const row = browserRows.filter(drives).find((p) => p.check === check);
if (!row) throw new Error(`--check ${check}: the table of combinations has no such request for a browser seat (--list prints the runs it has)`);
if (!row.engines.includes(engine)) {
  throw new Error(`--engine ${engine}: the table of combinations serves ${rowName(row)} on a browser seat under ${row.engines.join(" or ")} only`);
}
const transport = opt("--transport", "webtransport");
if (!["webtransport", "wss"].includes(transport)) throw new Error("--transport webtransport|wss");
// Only a run needs the browser (--list and a refused run do not).
const { chromium } = await import(join(homedir(), "tools/playwright/node_modules/playwright/index.mjs"));
const url = opt("--url", "https://api.kraken.com/0/public/Time");
const pointer = opt("--pointer", "/result/unixtime");
const host = new URL(url).hostname;
const otherSeat = argv.includes("--other-seat");
const CHECK_FLAG = { tags: "tags", "tags+close": "tags-close" };
const testWallet = opt("--wallet", null) === "test";
const phantomExt = (opt("--wallet", "") || "").startsWith("phantom:") ? opt("--wallet", "").slice("phantom:".length) : null;

const RPC_PORT = +opt("--rpc-port", "28899"), HTTP = 47971, RELAY_WT = 47961, RELAY_WSS = 47962, RELAY_PROVERS = 47972, OTHER = 47963;
const home = join(dir, "home");
const env = { ...process.env, PATH: `${agave}:${process.env.PATH}`, PQTLSN_SOL_HOME: home };
delete env.PQTLSN_SOL_PROFILE;
delete env.PQTLSN_SOL_PROFILES;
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
const json = (out) => JSON.parse(out.slice(out.indexOf("{")));
const profiles = join(home, "profiles.toml");

const result = { engine, url, transport, steps };
let browser = null;
try {
  // 1. validator, programs, the requester (the profile's payer).
  const up = json(sh("local-up", S, ["--json", "local", "up", "--no-seat", "--rpc-port", String(RPC_PORT), "--validator", join(agave, "solana-test-validator"), ...(bin ? ["--programs", bin] : [])]));
  procs.push({ name: "local", local: true });
  const PROG = up.programs.base, RPC = up.rpc;
  Object.assign(result, { program: PROG, payer: up.payer, requester_token: up.token });

  // 2. the prover's key, a relay that lists it, and the tab's pairing.
  const keyFile = join(home, "local", "prover.seed");
  const prover = json(sh("prover-key", P, ["--json", "notary", "key", "--seed-file", keyFile, "--new"]));
  await writeFile(join(dir, "provers.list"), `${prover.pin}\n`);
  sh("relay-cert", "openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "relay-key.pem", "-out", "relay-cert.pem",
    "-days", "2", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"]);
  await bg("relay", P, relayArgs({ wt: RELAY_WT, wss: RELAY_WSS, provers: RELAY_PROVERS, http: HTTP, cert: "relay-cert.pem", key: "relay-key.pem",
    registration: "relay.hex", secret: "relay.secret", proversList: "provers.list" }));
  const relayReg = await waitFor(async () => (await readFile(join(dir, "relay.hex"), "utf8").catch(() => "")).trim(), 30000, "the relay's registration");
  const seatName = otherSeat ? "other" : "tab";
  const { fragment, fragmentFile } = await pairing(home, "local", seatName, relayReg);

  // 3. the page; the tab creates its seat with a throwaway key.
  await bg("bridge", "node", [join(here, "bridge.mjs"), "--http", String(HTTP), "--result-file", join(dir, "page-results.jsonl")]);
  await new Promise((r) => setTimeout(r, 500));
  let page, phantom = null;
  if (phantomExt) {
    const { phantomContext } = await import("./wallet-ext.mjs");
    phantom = await phantomContext(chromium, { ext: phantomExt, profile: join(dir, "phantom-profile"), log, shots: join(dir, "logs") });
    browser = phantom.context;
    page = await browser.newPage();
    result.wallet = "phantom";
    result.wallet_approvals = phantom.approvals;
  } else {
    const args = [];
    if (transport === "wss") {
      const { X509Certificate, createHash } = await import("node:crypto");
      const spki = new X509Certificate(await readFile(join(dir, "relay-cert.pem"))).publicKey.export({ type: "spki", format: "der" });
      args.push(`--ignore-certificate-errors-spki-list=${createHash("sha256").update(spki).digest("base64")}`);
    }
    browser = await chromium.launch({ headless: true, args });
    page = await browser.newPage();
  }
  // A Wallet Standard wallet of a fresh key, and a visitor who confirms each signing summary.
  if (testWallet) await injectWallet(page, freshKeypair());
  await confirmSummaries(page);
  page.on("console", (m) => process.stderr.write(`[page] ${m.text()}\n`));
  page.on("pageerror", (e) => process.stderr.write(`[page error] ${e}\n`));
  const pageUrl = `http://127.0.0.1:${HTTP}/sol/?chain=1${testWallet || phantomExt ? "" : "&signer=throwaway"}&report=1&rpc=127.0.0.1:${RPC_PORT}&engine=${engine}&server=${host}&transport=${transport}`;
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
    const sol = await window.seatLoad("explorer/codec.js");
    const s = window.seatChain;
    return { seat: sol.b58encode(s.seatAddress), owner: sol.b58encode(s.signer.publicKey), signer: s.signer.label, keys: s.seat.keys, expiry: s.expiry };
  });
  Object.assign(result, seat);
  log(`tab seat ${seat.seat} owned by ${seat.owner}`);

  // 4. the request lists the tab's seat (or, refuting, a seat of the requester's own: its keys are
  // nobody's this run reaches, and the relay carries the session to the tab).
  let named = seat.seat;
  if (otherSeat) {
    named = /^seat (\S+) created/m.exec(sh("seat-create-other", S, ["seat", "create", "--name", "other", "--listen", `127.0.0.1:${OTHER}`, "--server", host]))[1];
    result.other_seat = named;
  }
  // Refuting, the tab is refused at its first hello, and the prover waits on for the seat the
  // request names (review V4: a far end with another key cannot end the session); that wait is
  // the entry's relay_wait_s, short here since the named seat never comes.
  await relaySeat(profiles, "local", seatName, named, `127.0.0.1:${RELAY_PROVERS}`, join(dir, "relay.hex"), otherSeat ? 20 : null);
  result.combination = `${rowName(row)} | ${engine} | browser over ${transport} through a relay`;
  const ask = await bg("ask", S, ["--yes", "--json", "ask", url, "--pointer", pointer, "--type", "number", "--seat", seatName, "--engine", engine,
    ...(check === "off" ? [] : ["--check", CHECK_FLAG[check]]), "--keep"]);
  // `ask` writes the tab's fragment once it waits at the relay: then the tab serves.
  const written = await waitFor(async () => (await readFile(fragmentFile, "utf8").catch(() => "")).trim(), 120000, "ask at the relay");
  await page.fill("#registration", `#${askedFragment(written, fragment)}`);
  const t = Date.now();
  const served = tab("serve").then(() => null, (e) => e);
  const askExit = await ask.done;
  const seatError = await served;
  result.session_wall_ms = Date.now() - t;
  result.ask_exit = askExit;
  const tabState = await page.evaluate(() => ({ report: window.seatChain.report, releases: [...window.seatChain.releases.values()], txs: window.seatChain.txs, events: window.seatEvents }));
  Object.assign(result, { seat_report: tabState.report, releases: tabState.releases, txs: tabState.txs, events: tabState.events });
  const asked = json((await ask.printed) || "{}");
  result.asked = asked;
  if (otherSeat) {
    // Refused at the hello, before any OT: nothing committed.
    if (askExit === 0) throw new Error(`a request naming another seat was answered: ${JSON.stringify(asked)}`);
    const req = asked.request || (/request ([1-9A-HJ-NP-Za-km-z]{32,44})/.exec(ask.lines.join("")) || [])[1];
    const r = tabState.report || {};
    result.refused = { tab: r.ok === false ? r.error : null, ask: asked.error || null };
    if (req) {
      const shown = json(sh("show", S, ["--json", "show", req]));
      result.request = req;
      result.request_state = shown.state;
      if (shown.state !== "OPEN") throw new Error(`the refused request is ${shown.state}: something was committed`);
    }
    if (r.signed) throw new Error("the tab signed for a request naming another seat");
    // Refused for the reason refuted: the prover reached the tab and found another link key than
    // the named seat's. A link that never carried the hello is refused too, and proves nothing.
    if (!/another link key than the seat's/.test(result.refused.ask || "")) {
      throw new Error(`the request naming another seat was refused, but not at the hello for the tab's link key: ${result.refused.ask}`);
    }
    result.ok = true;
    throw null;
  }
  if (seatError) throw seatError;
  if (askExit !== 0) throw new Error(`ask failed: ${asked.error || ask.lines.slice(-3).join("")}`);
  // What carried the session, as the tab opened it.
  result.transport_opened = ((tabState.events || []).find((e) => e.event === "transport-open") || {}).transport;
  if (result.transport_opened !== transport) throw new Error(`the session ran over ${result.transport_opened}, not ${transport}`);

  // 5. ask answered and settled, keeping the account; the receipt against it, pinned to the tab's key.
  result.request = asked.request;
  if (asked.state !== "FULFILLED" || asked.value === undefined) throw new Error(`the request was not answered: ${JSON.stringify(asked)}`);
  result.show = sh("show", S, ["show", asked.request]);
  result.verify = sh("verify", S, ["verify", asked.receipt, "--request", asked.request, "--pin", seat.keys.mldsa87_sha3]);
  sh("request-close", S, ["request", "close", asked.request]);
  await tab("closeSeat");
  result.wallet_signed = await page.evaluate(() => window.__walletSigned);
  result.ok = true;
} catch (e) {
  if (e !== null) result.error = String(e && e.stack || e);
} finally {
  if (browser) await browser.close();
  // Stop what this script started: its own processes by the PIDs in their PID files, the
  // validator by `local down` (its PID file).
  for (const h of procs.reverse()) {
    if (h.local) { try { execFileSync(S, ["local", "down"], { cwd: dir, env, stdio: "ignore" }); } catch {} continue; }
    const pid = +(await readFile(join(dir, `${h.name}.pid`), "utf8"));
    if (pid === h.p.pid && h.p.exitCode === null) { h.p.kill("SIGTERM"); await h.done; }
  }
  await writeFile(join(dir, "result.json"), JSON.stringify(result, null, 2));
  console.log(JSON.stringify({ dir, ok: !!result.ok, error: result.error && result.error.split("\n")[0], request: result.request, seat: result.seat, session_wall_ms: result.session_wall_ms }));
  // A failed step fails the run: its exit status says so, not only result.json.
  process.exitCode = result.ok ? 0 : 1;
}
