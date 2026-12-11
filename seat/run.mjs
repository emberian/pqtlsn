// One notarized session with the notary in a headless browser tab, driven by Playwright:
// starts the bridge, opens the seat page, runs the native prover against a live TLS 1.3 server
// through the bridge, verifies the receipt pinned to the tab's key, and writes what it measured.
//
//   node seat/run.mjs [--browser chromium|firefox|webkit] [--mode jspi|sab]
//                     [--engine asymmetric|authenticated] [--url https://www.google.com/]
//                     [--group pure|hybrid|mlkem768|auto] [--out <dir>] [--pqtlsn <path to the CLI>]
//                     [--direct local|bb2|persvati] [--transport webtransport|wss]
//                     [--tcp-via bb2] [--no-coi]
//                     [--relay bb2 [--prover-host local|bb2|persvati] --prover-key <seed file on that host>]
//                     [--device "<Playwright device>"] [--disclose]
//
// --disclose: the prover puts the released server secret in the receipt (`notarize --disclose`), and
// the run records the response's body (`pqtlsn verify --body`), so a run that the server
// answered and one it closed are told apart.
//
// --device emulates a phone's viewport, user agent and touch (not its CPU, memory or network).
// The page's visibilityState is recorded once a second. Headless Chromium never hides a page
// (another tab in front, a minimized window, a CDP freeze: measured 2026-12-10, the page stayed
// "visible" with its timers on time), so background tabs are not testable here.
//
// --direct: the prover listens for the tab over WebTransport (`notarize --notary-webtransport`) on
// this Mac or on bb2 (its binary built there beforehand, see BB2_PQTLSN below); the page dials it
// from the registration the prover prints. Without it, the prover reaches the tab through the
// bridge's WebSocket. The page is the built site (seat/site.mjs) either way. The receipt is
// verified on this Mac, pinned to the tab's key. --tcp-via bb2: the TCP baseline over the same
// path, the prover on bb2 reaching the bridge through an ssh reverse tunnel (TCP over ssh).
// --transport makes the page use only the one named.
//
// --relay bb2: the prover (on this Mac, or on --prover-host, a PROVERS entry) has no public address
// and reaches the tab through the relay (`pqtlsn relay`, already running on that host, see RELAYS)
// with `notarize --notary-relay`; its key (--prover-key, a seed file on the prover host) must be
// one the relay lists. This script draws the pairing (session id and ticket) and opens the page
// with its fragment (the relay's registration, then relay=<session id><ticket>), so the tab dials the
// relay first, by WebTransport; the prover then starts with that pairing (`--notary-relay-pairing`)
// and `--pin` set to the tab's key, so the relay, which sees the ticket, cannot answer as the
// seat. The relay holds the tab's half for 30 s, which the prover must dial within.
//
// Playwright is the persistent install at ~/tools/playwright (never installed here).
import { spawn } from "node:child_process";
import { mkdir, writeFile, readFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";
import { randomBytes } from "node:crypto";

const { chromium, firefox, webkit, devices } = await import(join(homedir(), "tools/playwright/node_modules/playwright/index.mjs"));
const here = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const browserName = opt("--browser", "chromium");
const mode = opt("--mode", "jspi");
const engine = opt("--engine", "asymmetric");
const url = opt("--url", "https://www.google.com/");
const group = opt("--group", "pure");
const disclose = argv.includes("--disclose") ? ["--disclose"] : [];
const out = opt("--out", join(here, "target", "runs", `${browserName}-${mode}-${engine}-${Date.now()}`));
const pqtlsn = opt("--pqtlsn", join(here, "..", "target", "release", "pqtlsn"));
const httpPort = +opt("--http", "47951"), proverPort = +opt("--prover-port", "47950");
await mkdir(out, { recursive: true });
const direct = opt("--direct", null);
const directPort = +opt("--direct-port", "47960");
const onlyTransport = opt("--transport", null);
// Where each prover host runs from: the binary, the address the tab reaches, the scratch dir.
const PROVERS = {
  local: { bind: `127.0.0.1:${directPort}` },
  bb2: {
    ssh: "bb2",
    // PQTLSN_BB2_BIN / PQTLSN_BB2_DIR: another lane's prover build on bb2.
    bin: process.env.PQTLSN_BB2_BIN || "/home/build/pqtlsn-lanes/pqtlsn-opus-page-and-tab-seat-bin/pqtlsn",
    bind: `0.0.0.0:${directPort}`,
    public: `2.31.77.40:${directPort}`,
    dir: process.env.PQTLSN_BB2_DIR || "/home/build/pqtlsn-lanes/pqtlsn-opus-page-and-tab-seat-bin/runs",
  },
  // persvati on the home LAN (ssh persvati-lan; see ~/swarm/MACHINES.md): a release build of the same
  // tree under the lane's own directory in /home/ember/mdpool/pqtlsn.
  persvati: {
    ssh: "persvati-lan",
    bin: process.env.PQTLSN_PERSVATI_BIN || "/home/ember/mdpool/pqtlsn/seat-runs-bin/pqtlsn",
    bind: `0.0.0.0:${directPort}`,
    public: `${process.env.PQTLSN_PERSVATI_ADDR || "192.168.50.120"}:${directPort}`,
    dir: process.env.PQTLSN_PERSVATI_DIR || "/home/ember/mdpool/pqtlsn/seat-runs-bin/runs",
  },
};

// Relays already running (`pqtlsn relay`): where provers dial them and where each keeps its
// registration (--registration-out).
const RELAYS = {
  bb2: {
    ssh: "bb2",
    at: process.env.PQTLSN_RELAY_AT || "2.31.77.40:47972",
    registration: process.env.PQTLSN_RELAY_REGISTRATION || "/home/build/pqtlsn-lanes/pqtlsn-relay-bin/registration.hex",
  },
};
const relayName = opt("--relay", null);

function start(cmd, args, logName) {
  const p = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
  const lines = [];
  const take = (d) => { const s = d.toString(); lines.push(s); process.stderr.write(`[${logName}] ${s}`); };
  p.stdout.on("data", take);
  p.stderr.on("data", take);
  const done = new Promise((res) => p.on("exit", (code) => res(code)));
  return { p, lines, done };
}

const resultFile = join(out, "page-results.jsonl");
// --hold-at <bytes> --hold-ms <ms>: passed to the bridge (a prepared seat waiting).
const holdArgs = ["--hold-at", opt("--hold-at", "0"), "--hold-ms", opt("--hold-ms", "0")];
const coiArgs = argv.includes("--no-coi") ? ["--no-coi"] : [];
// --site <dir>: serve this built site (seat/site.mjs --out) instead of the tree's site/.
if (opt("--site", null)) coiArgs.push("--root", opt("--site", null));
const bridge = start("node", [join(here, "bridge.mjs"), "--http", String(httpPort), "--prover-port", String(proverPort), "--pid-file", join(out, "bridge.pid"), "--result-file", resultFile, ...holdArgs, ...coiArgs], "bridge");
await new Promise((r) => setTimeout(r, 500));
// The seat page is the site's sol/; a session through the bridge names its link (without one,
// and without #direct=, the page offers a deferred-release session).
let pageUrl = `http://127.0.0.1:${httpPort}/sol/?mode=${mode}&engine=${engine}&report=1${direct || relayName ? "" : `&link=ws://127.0.0.1:${httpPort}/link`}`;
if (onlyTransport) pageUrl += `&transport=${onlyTransport}`;
// --ff-pref name=value (repeatable): a Firefox preference, for comparing its WASM compilers.
const ffPrefs = Object.fromEntries(argv.flatMap((a, i) => (a === "--ff-pref" ? [argv[i + 1].split("=")] : [])).map(([k, v]) => [k, v === "true" ? true : v === "false" ? false : v]));
// --stock firefox:<binary> | chrome:<binary>: a browser as installed, not Playwright's build,
// started headless with a throwaway profile; the page reports through the bridge.
const stock = opt("--stock", null);

async function playwrightTab() {
  const launcher = { chromium, firefox, webkit }[browserName];
  const browser = await launcher.launch(browserName === "firefox" ? { headless: true, firefoxUserPrefs: ffPrefs } : { headless: true });
  const device = opt("--device", null);
  const context = await browser.newContext(device ? { ...devices[device] } : {});
  const page = await context.newPage();
  // The seat page's visibility, sampled every second (timers of a hidden page may run late).
  await page.addInitScript(() => {
    window.seatVisibility = [];
    const t0 = performance.now();
    const mark = () => window.seatVisibility.push([Math.round(performance.now() - t0), document.visibilityState]);
    document.addEventListener("visibilitychange", mark);
    setInterval(mark, 1000);
  });
  page.on("console", (m) => process.stderr.write(`[page] ${m.text()}\n`));
  page.on("pageerror", (e) => process.stderr.write(`[page error] ${e}\n`));
  await page.goto(pageUrl);
  return {
    async keys() {
      await page.waitForFunction(() => window.seatDone || window.seatEvents.some((e) => e.event === "keys"), null, { timeout: 120000, polling: 500 });
      const early = await page.evaluate(() => window.seatResult);
      if (early && !early.ok) throw new Error("seat failed before the session: " + early.error);
      return page.evaluate(() => window.seatEvents.find((e) => e.event === "keys"));
    },
    async done() {
      await page.waitForFunction(() => window.seatDone, null, { timeout: 600000, polling: 500 });
      return page.evaluate(() => ({ result: window.seatResult, events: window.seatEvents, user_agent: navigator.userAgent }));
    },
    visibility: () => page.evaluate(() => window.seatVisibility),
    close: () => browser.close(),
  };
}

async function stockTab() {
  const [kind, bin] = [stock.slice(0, stock.indexOf(":")), stock.slice(stock.indexOf(":") + 1)];
  const profile = join(out, "profile");
  await mkdir(profile, { recursive: true });
  const args = kind === "firefox" ? ["--headless", "--no-remote", "--profile", profile, pageUrl] : ["--headless=new", `--user-data-dir=${profile}`, "--no-first-run", pageUrl];
  const proc = start(bin, args, "browser");
  await writeFile(join(out, "browser.pid"), String(proc.p.pid));
  const lines = async () => (await readFile(resultFile, "utf8").catch(() => "")).split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const until = async (f, ms) => {
    for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 200))) {
      const v = f(await lines());
      if (v) return v;
    }
    throw new Error("timed out waiting for the page");
  };
  return {
    async keys() {
      const got = await until((ls) => ls.find((l) => l.keys || l.result), 120000);
      if (got.result) throw new Error("seat failed before the session: " + got.result.error);
      return got.keys;
    },
    done: () => until((ls) => ls.find((l) => l.result), 600000),
    async close() {
      // The PID this script started (in browser.pid), and only that.
      proc.p.kill("SIGTERM");
      await proc.done;
    },
  };
}

/** Stops a prover started on a build box over ssh: the PID in its run directory's prover.pid (the
 *  timeout(1) that runs it), after checking that PID is still that command. */
function remoteStop(h, rdir) {
  return async () => {
    const c = start("ssh", ["-o", "BatchMode=yes", h.ssh, `p=$(cat ${rdir}/prover.pid) && grep -q timeout /proc/$p/cmdline && kill $p`], "stop");
    await c.done;
  };
}

/** The prover listening over WebTransport; resolves once it has printed its registration. */
async function directProver(receipt) {
  const h = PROVERS[direct];
  if (!h) throw new Error(`--direct ${direct}: one of ${Object.keys(PROVERS).join(", ")}`);
  const common = ["notarize", url, "--engine", engine, "--group", group, ...disclose, "--notary-webtransport", h.bind, ...(h.public ? ["--notary-webtransport-public", h.public] : [])];
  let p;
  if (h.ssh) {
    const rdir = `${h.dir}/${out.split("/").pop()}`;
    // timeout(1) on the box: the prover ends there even if this ssh is cut.
    const cmd = `mkdir -p ${rdir} && cd ${rdir} && echo $$ > prover.pid && exec timeout 900 /usr/bin/time -v ${h.bin} ${common.join(" ")} -o receipt.pqtlsn`;
    p = start("ssh", ["-o", "BatchMode=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", h.ssh, cmd], "prover");
    p.stop = remoteStop(h, rdir);
    p.fetch = async () => {
      const c = start("scp", ["-q", "-o", "BatchMode=yes", `${h.ssh}:${rdir}/receipt.pqtlsn`, receipt], "scp");
      if ((await c.done) !== 0) throw new Error("could not fetch the receipt");
    };
  } else {
    p = start("/usr/bin/time", ["-l", pqtlsn, ...common, "-o", receipt], "prover");
    p.fetch = async () => {};
  }
  for (const end = Date.now() + 120000; Date.now() < end; await new Promise((r) => setTimeout(r, 100))) {
    const m = /registration ([0-9a-f]+)/.exec(p.lines.join(""));
    if (m) { p.registration = m[1]; return p; }
  }
  throw new Error("the prover printed no registration");
}

/** The relay's registration and a fresh pairing: the fragment the page opens with. */
async function relayPairing() {
  const r = RELAYS[relayName];
  if (!r) throw new Error(`--relay ${relayName}: one of ${Object.keys(RELAYS).join(", ")}`);
  const reg = start("ssh", ["-o", "BatchMode=yes", r.ssh, `cat ${r.registration}`], "relay-registration");
  if ((await reg.done) !== 0) throw new Error("could not read the relay's registration");
  const registration = reg.lines.join("").trim();
  if (!/^[0-9a-f]+$/.test(registration)) throw new Error("the relay's registration is not hex");
  const session = randomBytes(32).toString("hex"), ticket = randomBytes(32).toString("hex");
  return { ...r, registration, pairing: `session ${session}\nticket ${ticket}\n`, fragment: `direct=${registration}&relay=${session}${ticket}` };
}

/** The prover behind the relay, pinned to the tab's key, with the pairing the tab already holds. */
async function relayProver(relay, keys, receipt) {
  const hostName = opt("--prover-host", "local");
  const h = PROVERS[hostName];
  const key = opt("--prover-key", null);
  if (!h) throw new Error(`--prover-host ${hostName}: one of ${Object.keys(PROVERS).join(", ")}`);
  if (!key) throw new Error("--relay needs --prover-key (a seed file on the prover host that the relay lists)");
  const args = ["notarize", url, "--engine", engine, "--group", group, ...disclose, "--notary-relay", relay.at, "--notary-relay-registration", "relay.hex",
    "--notary-relay-pairing", "relay.pairing", "--pin", keys.mldsa87_sha3, "--prover-key", key];
  let p;
  if (h.ssh) {
    const rdir = `${h.dir}/${out.split("/").pop()}`;
    const files = `umask 077 && printf '%s\\n' ${relay.registration} > relay.hex && printf '${relay.pairing.replace(/\n/g, "\\n")}' > relay.pairing`;
    const cmd = `mkdir -p ${rdir} && cd ${rdir} && ${files} && echo $$ > prover.pid && exec timeout 900 /usr/bin/time -v ${h.bin} ${args.join(" ")} -o receipt.pqtlsn`;
    p = start("ssh", ["-o", "BatchMode=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", h.ssh, cmd], "prover");
    p.stop = remoteStop(h, rdir);
    p.fetch = async () => {
      const c = start("scp", ["-q", "-o", "BatchMode=yes", `${h.ssh}:${rdir}/receipt.pqtlsn`, receipt], "scp");
      if ((await c.done) !== 0) throw new Error("could not fetch the receipt");
    };
  } else {
    await writeFile(join(out, "relay.hex"), relay.registration + "\n", { mode: 0o600 });
    await writeFile(join(out, "relay.pairing"), relay.pairing, { mode: 0o600 });
    const local = args.map((a) => (a === "relay.hex" || a === "relay.pairing" ? join(out, a) : a));
    p = start("/usr/bin/time", ["-l", pqtlsn, ...local, "-o", receipt], "prover");
    await writeFile(join(out, "prover.pid"), String(p.p.pid));
    p.fetch = async () => {};
  }
  for (const end = Date.now() + 60000; Date.now() < end; await new Promise((res) => setTimeout(res, 100))) {
    const m = /relay fragment #(\S+)/.exec(p.lines.join(""));
    if (m) {
      if (m[1] !== relay.fragment) throw new Error("the prover printed another fragment than the tab's");
      return p;
    }
    if (p.p.exitCode !== null) break;
  }
  throw new Error("the prover printed no relay fragment");
}

let result = { browser: stock || browserName, mode, engine, url, group, firefox_prefs: ffPrefs, transport: direct ? `${onlyTransport || "webtransport"}:${direct}` : "websocket-bridge" };
let tab = null, prover = null;
try {
  const receipt = join(out, "receipt.pqtlsn");
  let t = 0;
  if (direct) {
    prover = await directProver(receipt);
    // In the fragment: the registration is a secret and the query reaches the page's server.
    pageUrl += `#direct=${prover.registration}`;
    result.registration = prover.registration;
    t = Date.now();
  }
  const relay = relayName ? await relayPairing() : null;
  if (relay) {
    pageUrl += `#${relay.fragment}`;
    result.transport = `relay:${relayName}<-${opt("--prover-host", "local")}`;
  }
  tab = stock ? await stockTab() : await playwrightTab();
  const keys = await tab.keys();
  const via = opt("--tcp-via", null);
  if (relay) {
    t = Date.now();
    prover = await relayProver(relay, keys, receipt);
  } else if (!direct && via) {
    const h = PROVERS[via];
    const rdir = `${h.dir}/${out.split("/").pop()}`;
    const cmd = `mkdir -p ${rdir} && cd ${rdir} && echo $$ > prover.pid && exec timeout 900 /usr/bin/time -v ${h.bin} notarize ${url} --engine ${engine} --group ${group} --notary 127.0.0.1:${proverPort} -o receipt.pqtlsn`;
    t = Date.now();
    prover = start("ssh", ["-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-R", `${proverPort}:127.0.0.1:${proverPort}`, h.ssh, cmd], "prover");
    prover.stop = remoteStop(h, rdir);
    prover.fetch = async () => {
      const c = start("scp", ["-q", "-o", "BatchMode=yes", `${h.ssh}:${rdir}/receipt.pqtlsn`, receipt], "scp");
      if ((await c.done) !== 0) throw new Error("could not fetch the receipt");
    };
    result.transport = `tcp-over-ssh:${via}`;
  } else if (!direct) {
    t = Date.now();
    prover = start("/usr/bin/time", ["-l", pqtlsn, "notarize", url, "--engine", engine, "--group", group, ...disclose, "--notary", `127.0.0.1:${proverPort}`, "-o", receipt], "prover");
  }
  const code = await prover.done;
  if (code === 0 && prover.fetch) await prover.fetch();
  result.prover_exit = code;
  result.prover_wall_ms = Date.now() - t;
  const d = await tab.done();
  result.seat = d.result;
  if (tab.visibility) result.visibility = await tab.visibility().catch(() => null);
  result.events = d.events;
  result.user_agent = d.user_agent;
  result.prover_log = prover.lines.join("");
  if (code === 0) {
    const v = start(pqtlsn, ["verify", receipt, "--pin", keys.mldsa87_sha3], "verify");
    result.verify_exit = await v.done;
    result.verify_log = v.lines.join("");
    if (disclose.length) {
      const b = start(pqtlsn, ["verify", receipt, "--pin", keys.mldsa87_sha3, "--body", "-"], "body");
      result.body_exit = await b.done;
      result.response_body = b.lines.join("").slice(0, 2000);
    }
  }
} catch (e) {
  result.error = String(e && e.stack || e);
} finally {
  if (tab) await tab.close();
  // A tab that failed before or during the session leaves the prover waiting for it (up to its own
  // accept timeout, ten minutes): stop the process this script started (ssh or the local prover).
  if (prover && prover.p.exitCode === null && prover.p.signalCode === null) {
    if (prover.stop) await prover.stop();
    prover.p.kill("SIGTERM");
    await prover.done;
    result.prover_stopped = true;
  }
  bridge.p.kill("SIGTERM");
  await bridge.done;
  result.bridge_log = bridge.lines.join("");
  await writeFile(join(out, "result.json"), JSON.stringify(result, null, 2));
  console.log(JSON.stringify({ out, ok: result.verify_exit === 0, seat_ok: result.seat && result.seat.ok, signed: result.seat && result.seat.signed, error: result.error }));
}
