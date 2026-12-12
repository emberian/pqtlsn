// Conditional payments (sol/escrow, docs/ESCROW.md) end to end on a validator on this machine,
// between two keys: the payer's own seat in a browser tab, and the payee proving with the native
// prover through a relay (docs/RUNNING_A_PROVER.md, "The relay"):
//
//   node seat/run-escrow.mjs --dir <scratch dir> --site <built site dir> [--agave <dir with
//        solana-test-validator, solana, spl-token>] [--bin <dir with pqtlsn, pqtlsn-sol and the
//        programs (.so and -keypair.json)>] [--url https://crates.io/api/v1/crates/serde/1.0.219
//        --pointer /version/yanked --type bool --condition eq --target false]
//
// The default question is the release bounty: "pay the maintainer once crates.io shows serde
// 1.0.219 published and not yanked", read live from crates.io.
//
// 1. `pqtlsn-sol local up --no-seat` (its profile and keys in --dir/home, PQTLSN_SOL_HOME): a
//    validator with the base program and the escrow; the profile's payer key is A, the payee (the
//    maintainer), holding the DREGG. Keys B (keys/b.json: the payer, the funder) and N (keys/n.json,
//    the owner of the neutral seat) get SOL; A sends B DREGG to pay with.
// 2. B's own seat: the page (served by bridge.mjs from --site) with B's key as the tab's Wallet
//    Standard wallet ("pqtlsn test wallet" holding keys/b.json, injected before the page loads):
//    the tab creates its seat, owned by B. N creates the neutral seat with `pqtlsn-sol seat create`.
// 3. B proposes: 40 DREGG released to A if the condition is met by the deadline, A bonding 5 DREGG;
//    B's tab seat as the payer's own seat, N's as the neutral one. A reads the payment and accepts
//    it, naming the terms hash it read (its bond goes into the vault).
// 4. A asks the payment's question through B's seat (`pqtlsn-sol escrow ask`: the request, the
//    session, the submission, the request settled and closed); the tab, given the relay fragment,
//    serves and releases: the payer's own seat read the condition met (row 1).
// 5. Anyone settles at once: A has the 40 DREGG and its bond back. The payment closes (its rent to
//    B), the tab closes its seat.
//
// Every process started here has a PID file in --dir and is stopped by it (the validator by
// `pqtlsn-sol local down`). A failed step fails the run (a non-zero exit).
import { spawn, execFileSync } from "node:child_process";
import { mkdir, writeFile, readFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";
import { readKeypair, injectWallet, confirmSummaries } from "./node-key.mjs";
import { relayArgs, pairing, relaySeat, askedFragment } from "./local-relay.mjs";

const { chromium } = await import(join(homedir(), "tools/playwright/node_modules/playwright/index.mjs"));
const here = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const dir = opt("--dir", null);
const site = opt("--site", null);
if (!dir || !site) throw new Error("--dir <scratch dir> and --site <built site dir> are required");
const agave = opt("--agave", join(homedir(), "tools/agave-4.5/solana-release/bin"));
const bin = opt("--bin", null);
const P = bin ? join(bin, "pqtlsn") : join(here, "..", "target", "release", "pqtlsn");
const S = bin ? join(bin, "pqtlsn-sol") : join(here, "..", "sol", "target", "release", "pqtlsn-sol");
const url = opt("--url", "https://crates.io/api/v1/crates/serde/1.0.219");
const pointer = opt("--pointer", "/version/yanked");
const type = opt("--type", "bool");
const condition = opt("--condition", "eq");
const target = opt("--target", "false");
const host = new URL(url).hostname;
const AMOUNT = 40, DEPOSIT = 5; // DREGG

const RPC_PORT = 38899, HTTP = 47981, RELAY_WT = 47964, RELAY_WSS = 47965, RELAY_PROVERS = 47973;
const home = join(dir, "home");
const env = { ...process.env, PATH: `${agave}:${process.env.PATH}`, PQTLSN_SOL_HOME: home };
delete env.PQTLSN_SOL_PROFILE;
delete env.PQTLSN_SOL_PROFILES;
await mkdir(join(dir, "keys"), { recursive: true });

const steps = [];
const log = (s) => process.stderr.write(`[run-escrow] ${s}\n`);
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
  const out = [], notes = [];
  const take = (d) => process.stderr.write(`[${name}] ${d}`);
  p.stdout.on("data", (d) => { out.push(d.toString()); take(d); });
  p.stderr.on("data", (d) => { notes.push(d.toString()); take(d); });
  const done = new Promise((res) => p.on("exit", (c) => res(c)));
  const printed = new Promise((res) => p.stdout.on("end", () => res(out.join(""))));
  const noted = new Promise((res) => p.stderr.on("end", () => res(notes.join(""))));
  const h = { p, done, printed, noted, name };
  procs.push(h);
  return h;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFor = async (f, ms, what) => {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(250)) {
    const v = await f();
    if (v) return v;
  }
  throw new Error(`timed out: ${what}`);
};
const field = (out, key) => { const m = new RegExp(`^\\s*${key} ([^\\s:]+)`, "m").exec(out); if (!m) throw new Error(`no ${key} in:\n${out}`); return m[1]; };
const json = (out) => JSON.parse(out.slice(out.indexOf("{")));
const pubkey = (f) => sh("pubkey", "solana-keygen", ["pubkey", f]).trim();
// A token account's balance in DREGG base units (6 decimals), from spl-token's UI amount.
const balance = (addr, rpc) => {
  const ui = sh("balance", "spl-token", ["-u", rpc, "--program-2022", "balance", "--address", addr]).trim();
  if (!/^\d+(\.\d{1,6})?$/.test(ui)) throw new Error(`balance of ${addr}: ${ui}`);
  const [w, f = ""] = ui.split(".");
  return Number(w) * 1e6 + Number(f.padEnd(6, "0"));
};
const dregg = (units) => units / 1e6;
const profiles = join(home, "profiles.toml");

const result = { url, steps };
let browser = null;
try {
  // 1. validator, programs, keys (A is the profile's payer).
  const up = json(sh("local-up", S, ["--json", "local", "up", "--no-seat", "--rpc-port", String(RPC_PORT), "--validator", join(agave, "solana-test-validator"), ...(bin ? ["--programs", bin] : [])]));
  procs.push({ name: "local", local: true });
  if (!up.programs.escrow) throw new Error("local up deployed no escrow program (build sol/escrow for this base program first)");
  const RPC = up.rpc, PROG = up.programs.base, ESC = up.programs.escrow, A = up.payer, TOK_A = up.token;
  for (const k of ["b", "n"]) sh(`keygen-${k}`, "solana-keygen", ["new", "--no-bip39-passphrase", "-so", `keys/${k}.json`]);
  const [B, N] = ["keys/b.json", "keys/n.json"].map(pubkey);
  for (const k of ["b", "n"]) sh(`airdrop-${k}`, "solana", ["-u", RPC, "airdrop", "10", `keys/${k}.json`]);
  const MINT = /^mint *= *"([^"]+)"/m.exec(await readFile(profiles, "utf8"))[1];
  Object.assign(result, { program: PROG, escrow: ESC, mint: MINT, payee: A, payer: B });
  // B's DREGG: 100 from A, into B's associated account.
  sh("fund-b", "spl-token", ["-u", RPC, "--program-2022", "transfer", MINT, "100", B, "--from", TOK_A, "--owner", join(home, "local.json"), "--fund-recipient", "--fee-payer", join(home, "local.json")]);
  const TOK_B = /Associated token address: (\S+)/.exec(sh("ata-b", "spl-token", ["-u", RPC, "--program-2022", "address", "--token", MINT, "--owner", B, "--verbose"]))[1];

  // The prover's key, a relay that lists it, and the pairing for B's tab seat.
  const prover = json(sh("prover-key", P, ["--json", "notary", "key", "--seed-file", join(home, "local", "prover.seed"), "--new"]));
  await writeFile(join(dir, "provers.list"), `${prover.pin}\n`);
  sh("relay-cert", "openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "relay-key.pem", "-out", "relay-cert.pem",
    "-days", "2", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"]);
  await bg("relay", P, relayArgs({ wt: RELAY_WT, wss: RELAY_WSS, provers: RELAY_PROVERS, http: HTTP, cert: "relay-cert.pem", key: "relay-key.pem",
    registration: "relay.hex", secret: "relay.secret", proversList: "provers.list" }));
  const relayReg = await waitFor(async () => (await readFile(join(dir, "relay.hex"), "utf8").catch(() => "")).trim(), 30000, "the relay's registration");
  const { fragment, fragmentFile } = await pairing(home, "local", "b", relayReg);

  // 2. B's seat in the tab, signed by B's own key as the tab's wallet.
  await bg("bridge", "node", [join(here, "bridge.mjs"), "--root", site, "--http", String(HTTP)]);
  await sleep(500);
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  // B's key as the tab's Wallet Standard wallet, and a visitor who confirms each summary.
  await injectWallet(page, readKeypair(join(dir, "keys/b.json")));
  await confirmSummaries(page);
  page.on("console", (m) => process.stderr.write(`[page] ${m.text()}\n`));
  page.on("pageerror", (e) => process.stderr.write(`[page error] ${e}\n`));
  await page.goto(`http://127.0.0.1:${HTTP}/sol/?chain=1&report=1&rpc=127.0.0.1:${RPC_PORT}&server=${host}`);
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
  await tab("createSeat");
  const seat = await page.evaluate(async () => {
    const sol = await window.seatLoad("explorer/codec.js");
    const s = window.seatChain;
    return { seat: sol.b58encode(s.seatAddress), owner: sol.b58encode(s.signer.publicKey), signer: s.signer.label, keys: s.seat.keys };
  });
  if (seat.owner !== B) throw new Error(`the tab's seat is owned by ${seat.owner}, not B ${B}`);
  const SEAT_B = seat.seat;
  log(`B's seat in the tab: ${SEAT_B}`);
  await relaySeat(profiles, "local", "b", SEAT_B, `127.0.0.1:${RELAY_PROVERS}`, join(dir, "relay.hex"));
  // The neutral seat (N's): a real seat account whose daemon this run never starts.
  const SEAT_N = field(sh("seat-create-n", S, ["--keypair", "keys/n.json", "seat", "create", "--name", "n", "--listen", "127.0.0.1:47992", "--server", host]), "seat");
  Object.assign(result, { payer_seat: SEAT_B, seat_neutral: SEAT_N, payer_seat_keys: seat.keys });

  // 3. B (the payer) proposes; A (the payee) reads the terms and accepts them by their hash.
  const funded = balance(TOK_B, RPC);
  const proposed = sh("escrow-propose", S, ["--keypair", "keys/b.json", "escrow", "propose", url, "--pointer", pointer, "--type", type, "--payee", A, "--id", "1",
    "--my-seat", SEAT_B, "--neutral", SEAT_N, "--q", "1", "--amount", String(AMOUNT), "--payee-deposit", String(DEPOSIT),
    "--condition", condition, "--target", target, "--max-skew-s", "600", "--accept-by", "+10m", "--deadline", "+1h"]);
  const PAY = field(proposed, "payment");
  result.proposed = proposed;
  // A names the URL it is asked about: show and accept check it against the payment's template
  // digest (a payment stores only the digest), so A agrees to a request it has read, not to a hash.
  const terms = json(sh("escrow-show", S, ["--json", "escrow", "show", PAY, "--url", url])).terms_hash;
  const before = { a: balance(TOK_A, RPC), b: balance(TOK_B, RPC) };
  sh("escrow-accept", S, ["--yes", "escrow", "accept", PAY, "--terms-hash", terms, "--url", url]);
  const accepted = { a: balance(TOK_A, RPC), b: balance(TOK_B, RPC) };
  if (before.a - accepted.a !== DEPOSIT * 1e6) throw new Error(`accept took ${dregg(before.a - accepted.a)} DREGG from A, not its ${DEPOSIT} DREGG bond`);
  result.balances_after_accept = { a: dregg(accepted.a), b: dregg(accepted.b) };
  log(`payment ${PAY} accepted; A ${dregg(accepted.a)}, B ${dregg(accepted.b)}`);

  // 4. A asks the question through B's seat; once it waits at the relay the tab serves and releases.
  const ask = await bg("escrow-ask", S, ["--yes", "escrow", "ask", PAY, "--seat", "b", "--url", url]);
  const written = await waitFor(async () => (await readFile(fragmentFile, "utf8").catch(() => "")).trim(), 120000, "escrow ask at the relay");
  await page.fill("#registration", `#${askedFragment(written, fragment)}`);
  const t = Date.now();
  const served = tab("serve").then(() => null, (err) => err);
  const askExit = await ask.done;
  const seatError = await served;
  result.session_wall_ms = Date.now() - t;
  result.asked = await ask.printed;
  if (seatError) throw seatError;
  if (askExit !== 0) throw new Error("escrow ask failed");
  result.payment_after_submit = sh("escrow-show-submitted", S, ["escrow", "show", PAY]);
  // The ask's own cost, as it stated its request's escrow (`pqtlsn_sol_client::request_cost`): A,
  // the requester, paid the seat fee and the builders' share of it; B's seat earned the seat fee.
  // The ask names no pool, so no prover fee. The request is settled and closed when the ask exits.
  const cost = /escrow (\d+) DREGG base units: prover fee (\d+) \+ seat fee (\d+) \+ builders' fee (\d+)/.exec(await ask.noted);
  if (!cost) throw new Error("escrow ask did not state its request's escrow");
  const [total, proverFee, seatFee, builders] = cost.slice(1).map(Number);
  if (proverFee !== 0 || total !== seatFee + builders) throw new Error(`the ask's request has a prover fee: ${cost[0]}`);
  const asked = { a: balance(TOK_A, RPC), b: balance(TOK_B, RPC) };
  result.balances_after_ask = { a: dregg(asked.a), b: dregg(asked.b) };
  result.ask_cost = { seat_fee: dregg(seatFee), builders: dregg(builders) };
  if (asked.a - accepted.a !== -total || asked.b - accepted.b !== seatFee)
    throw new Error(`the ask: A ${dregg(asked.a - accepted.a)}, B +${dregg(asked.b - accepted.b)}; want A -${dregg(total)} (seat fee and builders' share), B +${dregg(seatFee)} (the seat fee)`);

  // 5. Settle at once (anyone: N here): the payer's own seat released it; the settlement closes
  // the payment in the same transaction, its rent to B.
  result.settled = sh("escrow-settle", S, ["--keypair", "keys/n.json", "escrow", "settle", PAY]);
  if (!/released \(row 1:/.test(result.settled)) throw new Error(`not released by row 1 (the payer's own seat):\n${result.settled}`);
  const after = { a: balance(TOK_A, RPC), b: balance(TOK_B, RPC) };
  result.balances_after_settle = { a: dregg(after.a), b: dregg(after.b) };
  result.payee_paid = dregg(after.a - asked.a);
  // Released: A has the amount and its bond back; B nothing more.
  if (after.a - asked.a !== (AMOUNT + DEPOSIT) * 1e6 || after.b !== asked.b)
    throw new Error(`payout: A +${dregg(after.a - asked.a)}, B ${dregg(after.b - asked.b)}; want A +${AMOUNT + DEPOSIT}, B 0`);
  if (funded - after.b !== AMOUNT * 1e6 - seatFee) throw new Error(`B paid ${dregg(funded - after.b)} net, not ${AMOUNT} less the seat fee its seat earned`);
  await tab("closeSeat");
  result.payer_seat_fee = dregg(seatFee);
  result.wallet_signed = await page.evaluate(() => window.__walletSigned);
  result.ok = true;
} catch (err) {
  result.error = String((err && err.stack) || err);
} finally {
  if (browser) await browser.close();
  for (const h of procs.reverse()) {
    if (h.local) { try { execFileSync(S, ["local", "down"], { cwd: dir, env, stdio: "ignore" }); } catch {} continue; }
    const pid = +(await readFile(join(dir, `${h.name}.pid`), "utf8"));
    if (pid === h.p.pid && h.p.exitCode === null) { h.p.kill("SIGTERM"); await h.done; }
  }
  await writeFile(join(dir, "result.json"), JSON.stringify(result, null, 2));
  console.log(JSON.stringify({ dir, ok: !!result.ok, error: result.error && result.error.split("\n")[0], payment: result.proposed && field(result.proposed, "payment"), payee_paid: result.payee_paid, payer_seat_fee: result.payer_seat_fee }));
  // A failed step fails the run: its exit status says so, not only result.json.
  process.exitCode = result.ok ? 0 : 1;
}
