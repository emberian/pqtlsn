// One notarized session with the notary in a headless browser tab, driven by Playwright:
// starts the bridge, opens the seat page, runs the native prover against a live TLS 1.3 server
// through the bridge, verifies the receipt pinned to the tab's key, and writes what it measured.
//
//   node seat/run.mjs [--browser chromium|firefox|webkit] [--mode jspi|sab]
//                     [--engine asymmetric|authenticated] [--url https://www.google.com/]
//                     [--group pure|hybrid|auto] [--out <dir>] [--pqtlsn <path to the CLI>]
//                     [--direct local|bb2|persvati] [--webtransport] [--transport webtransport|webrtc-direct]
//                     [--tcp-via bb2] [--no-coi]
//                     [--relay bb2 --prover-host persvati --prover-key <seed file on that host>]
//                     [--device "<Playwright device>"]
//
// --device emulates a phone's viewport, user agent and touch (not its CPU, memory or network).
// The page's visibilityState is recorded once a second. Headless Chromium never hides a page
// (another tab in front, a minimized window, a CDP freeze: measured 2026-12-10, the page stayed
// "visible" with its timers on time), so background tabs are not testable here.
//
// --direct: the prover listens for the tab over WebRTC Direct (`notarize-2pc --notary-direct`) on
// this Mac or on bb2 (its binary built there beforehand, see BB2_PQTLSN below); the page dials it
// from the registration the prover prints. Without it, the prover reaches the tab through the
// bridge's WebSocket. The page is the built site (seat/site.mjs) either way. The receipt is
// verified on this Mac, pinned to the tab's key. --tcp-via bb2: the TCP baseline over the same
// path, the prover on bb2 reaching the bridge through an ssh reverse tunnel (TCP over ssh).
// --webtransport (with --direct): the prover also offers WebTransport (`--notary-webtransport`, UDP
// port --wt-port, default 47961) and the page dials that where the browser has it; --transport
// makes the page use only the one named.
//
// --relay bb2: the prover (on --prover-host, a PROVERS entry) has no public address and reaches the tab
// through the relay (`pqtlsn relay`, already running on that host, see RELAYS) with
// `notarize-2pc --notary-relay`; its key (--prover-key, a seed file on the prover host) must be one
// the relay lists. The page gets the fragment the prover prints (the relay's registration, then
// relay=<session id><ticket>) and dials the relay, by WebTransport where it can.
//
// Playwright is the persistent install at ~/tools/playwright (never installed here).
import { spawn } from "node:child_process";
import { mkdir, writeFile, readFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";

const { chromium, firefox, webkit, devices } = await import(join(homedir(), "tools/playwright/node_modules/playwright/index.mjs"));
const here = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const browserName = opt("--browser", "chromium");
const mode = opt("--mode", "jspi");
const engine = opt("--engine", "asymmetric");
const url = opt("--url", "https://www.google.com/");
const group = opt("--group", "pure");
const out = opt("--out", join(here, "target", "runs", `${browserName}-${mode}-${engine}-${Date.now()}`));
const pqtlsn = opt("--pqtlsn", join(here, "..", "target", "release", "pqtlsn"));
const httpPort = +opt("--http", "47951"), proverPort = +opt("--prover-port", "47950");
await mkdir(out, { recursive: true });
const direct = opt("--direct", null);
const directPort = +opt("--direct-port", "47960");
const wtPort = +opt("--wt-port", "47961");
const webtransport = argv.includes("--webtransport");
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
    registration: process.env.PQTLSN_RELAY_REGISTRATION || "/home/build/pqtlsn-lanes/pqtlsn-opus-loose-ends-runs/registration.hex",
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
// The seat page is the site's sol/; a relayed session through the bridge names its link (without
// one, and without #direct=, the page offers a chain-ordered session).
let pageUrl = `http://127.0.0.1:${httpPort}/sol/?mode=${mode}&engine=${engine}&report=1${direct || relayName ? "" : `&link=ws://127.0.0.1:${httpPort}/link`}`;
if (onlyTransport) pageUrl += `&transport=${onlyTransport}`;
// --ff-pref name=value (repeatable): a Firefox preference, for comparing its WASM compilers.
const ffPrefs = Object.fromEntries(argv.flatMap((a, i) => (a === "--ff-pref" ? [argv[i + 1].split("=")] : [])).map(([k, v]) => [k, v === "true" ? true : v === "false" ? false : v]));
// --stock firefox:<binary> | chrome:<binary>: a browser as installed, not Playwright's build,
// started headless with a throwaway profile; the page reports through the bridge.
const stock = opt("--stock", null);

async function playwrightTab() {
  const launcher = { chromium, firefox, webkit }[browserName];
  // Chromium gathers no loopback candidates for WebRTC unless told to (a prover on this Mac).
  const chromeArgs = direct === "local" ? ["--allow-loopback-in-peer-connection"] : [];
  const browser = await launcher.launch(browserName === "firefox" ? { headless: true, firefoxUserPrefs: ffPrefs } : { headless: true, args: chromeArgs });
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

/** The prover listening over WebRTC Direct; resolves once it has printed its registration. */
async function directProver(receipt) {
  const h = PROVERS[direct];
  if (!h) throw new Error(`--direct ${direct}: one of ${Object.keys(PROVERS).join(", ")}`);
  const common = ["notarize-2pc", "--engine", engine, "--group", group, "--url", url, "--notary-direct", h.bind, ...(h.public ? ["--notary-direct-public", h.public] : [])];
  if (webtransport) common.push("--notary-webtransport", h.bind.replace(/:\d+$/, `:${wtPort}`));
  let p;
  if (h.ssh) {
    const rdir = `${h.dir}/${out.split("/").pop()}`;
    // timeout(1) on the box: the prover ends there even if this ssh is cut.
    const cmd = `mkdir -p ${rdir} && cd ${rdir} && echo $$ > prover.pid && exec timeout 900 /usr/bin/time -v ${h.bin} ${common.join(" ")} --out receipt.pqtlsn`;
    p = start("ssh", ["-o", "BatchMode=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", h.ssh, cmd], "prover");
    p.stop = remoteStop(h, rdir);
    p.fetch = async () => {
      const c = start("scp", ["-q", "-o", "BatchMode=yes", `${h.ssh}:${rdir}/receipt.pqtlsn`, receipt], "scp");
      if ((await c.done) !== 0) throw new Error("could not fetch the receipt");
    };
  } else {
    p = start("/usr/bin/time", ["-l", pqtlsn, ...common, "--out", receipt], "prover");
    p.fetch = async () => {};
  }
  for (const end = Date.now() + 120000; Date.now() < end; await new Promise((r) => setTimeout(r, 100))) {
    const m = /registration ([0-9a-f]+)/.exec(p.lines.join(""));
    if (m) { p.registration = m[1]; return p; }
  }
  throw new Error("the prover printed no registration");
}

/** The prover behind a relay (--relay): resolves once it has printed the tab's fragment. */
async function relayProver() {
  const r = RELAYS[relayName];
  const hostName = opt("--prover-host", "persvati");
  const h = PROVERS[hostName];
  if (!r || !h || !h.ssh) throw new Error(`--relay ${relayName} --prover-host ${hostName}: a relay of ${Object.keys(RELAYS).join(", ")} and a remote prover host`);
  const key = opt("--prover-key", null);
  if (!key) throw new Error("--relay needs --prover-key (a seed file on the prover host that the relay lists)");
  const reg = start("ssh", ["-o", "BatchMode=yes", r.ssh, `cat ${r.registration}`], "relay-registration");
  if ((await reg.done) !== 0) throw new Error("could not read the relay's registration");
  const registration = reg.lines.join("").trim();
  if (!/^[0-9a-f]+$/.test(registration)) throw new Error("the relay's registration is not hex");
  const rdir = `${h.dir}/${out.split("/").pop()}`;
  const args = ["notarize-2pc", "--engine", engine, "--group", group, "--url", url, "--notary-relay", r.at, "--notary-relay-registration", "relay.hex", "--prover-key", key];
  const cmd = `mkdir -p ${rdir} && cd ${rdir} && printf '%s\\n' ${registration} > relay.hex && echo $$ > prover.pid && exec timeout 900 /usr/bin/time -v ${h.bin} ${args.join(" ")} --out receipt.pqtlsn`;
  const p = start("ssh", ["-o", "BatchMode=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", h.ssh, cmd], "prover");
  p.stop = remoteStop(h, rdir);
  p.fetch = async () => {
    const c = start("scp", ["-q", "-o", "BatchMode=yes", `${h.ssh}:${rdir}/receipt.pqtlsn`, join(out, "receipt.pqtlsn")], "scp");
    if ((await c.done) !== 0) throw new Error("could not fetch the receipt");
  };
  for (const end = Date.now() + 120000; Date.now() < end; await new Promise((res) => setTimeout(res, 100))) {
    const m = /relay fragment #(\S+)/.exec(p.lines.join(""));
    if (m) { p.fragment = m[1]; return p; }
    if (p.p.exitCode !== null) break;
  }
  throw new Error("the prover printed no relay fragment");
}

let result = { browser: stock || browserName, mode, engine, url, group, firefox_prefs: ffPrefs, transport: direct ? `${webtransport ? "webtransport-offered" : "webrtc-direct"}:${direct}` : "websocket-bridge" };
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
  } else if (relayName) {
    prover = await relayProver();
    pageUrl += `#${prover.fragment}`;
    result.transport = `relay:${relayName}<-${opt("--prover-host", "persvati")}`;
    t = Date.now();
  }
  tab = stock ? await stockTab() : await playwrightTab();
  const keys = await tab.keys();
  const via = opt("--tcp-via", null);
  if (!direct && !relayName && via) {
    const h = PROVERS[via];
    const rdir = `${h.dir}/${out.split("/").pop()}`;
    const cmd = `mkdir -p ${rdir} && cd ${rdir} && echo $$ > prover.pid && exec timeout 900 /usr/bin/time -v ${h.bin} notarize-2pc --engine ${engine} --group ${group} --notary 127.0.0.1:${proverPort} --url ${url} --out receipt.pqtlsn`;
    t = Date.now();
    prover = start("ssh", ["-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-R", `${proverPort}:127.0.0.1:${proverPort}`, h.ssh, cmd], "prover");
    prover.stop = remoteStop(h, rdir);
    prover.fetch = async () => {
      const c = start("scp", ["-q", "-o", "BatchMode=yes", `${h.ssh}:${rdir}/receipt.pqtlsn`, receipt], "scp");
      if ((await c.done) !== 0) throw new Error("could not fetch the receipt");
    };
    result.transport = `tcp-over-ssh:${via}`;
  } else if (!direct && !relayName) {
    t = Date.now();
    prover = start("/usr/bin/time", ["-l", pqtlsn, "notarize-2pc", "--engine", engine, "--group", group, "--notary", `127.0.0.1:${proverPort}`, "--url", url, "--out", receipt], "prover");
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
