// One notarized session with the notary in a headless browser tab, driven by Playwright:
// starts the bridge, opens the seat page, runs the native prover against a live TLS 1.3 server
// through the bridge, verifies the receipt pinned to the tab's key, and writes what it measured.
//
//   node seat/run.mjs [--browser chromium|firefox|webkit] [--mode jspi|sab]
//                     [--engine asymmetric|authenticated] [--url https://www.google.com/]
//                     [--group pure|hybrid|auto] [--out <dir>] [--pqtlsn <path to the CLI>]
//
// Playwright is the persistent install at ~/tools/playwright (never installed here).
import { spawn } from "node:child_process";
import { mkdir, writeFile, readFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";

const { chromium, firefox, webkit } = await import(join(homedir(), "tools/playwright/node_modules/playwright/index.mjs"));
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
const bridge = start("node", [join(here, "bridge.mjs"), "--http", String(httpPort), "--prover-port", String(proverPort), "--pid-file", join(out, "bridge.pid"), "--result-file", resultFile, ...holdArgs], "bridge");
await new Promise((r) => setTimeout(r, 500));
const pageUrl = `http://127.0.0.1:${httpPort}/?mode=${mode}&engine=${engine}`;
// --ff-pref name=value (repeatable): a Firefox preference, for comparing its WASM compilers.
const ffPrefs = Object.fromEntries(argv.flatMap((a, i) => (a === "--ff-pref" ? [argv[i + 1].split("=")] : [])).map(([k, v]) => [k, v === "true" ? true : v === "false" ? false : v]));
// --stock firefox:<binary> | chrome:<binary>: a browser as installed, not Playwright's build,
// started headless with a throwaway profile; the page reports through the bridge.
const stock = opt("--stock", null);

async function playwrightTab() {
  const launcher = { chromium, firefox, webkit }[browserName];
  const browser = await launcher.launch(browserName === "firefox" ? { headless: true, firefoxUserPrefs: ffPrefs } : { headless: true });
  const page = await browser.newPage();
  page.on("console", (m) => process.stderr.write(`[page] ${m.text()}\n`));
  page.on("pageerror", (e) => process.stderr.write(`[page error] ${e}\n`));
  await page.goto(pageUrl);
  return {
    async keys() {
      await page.waitForFunction(() => window.seatDone || window.seatEvents.some((e) => e.event === "keys"), null, { timeout: 120000 });
      const early = await page.evaluate(() => window.seatResult);
      if (early && !early.ok) throw new Error("seat failed before the session: " + early.error);
      return page.evaluate(() => window.seatEvents.find((e) => e.event === "keys"));
    },
    async done() {
      await page.waitForFunction(() => window.seatDone, null, { timeout: 600000 });
      return page.evaluate(() => ({ result: window.seatResult, events: window.seatEvents, user_agent: navigator.userAgent }));
    },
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

let result = { browser: stock || browserName, mode, engine, url, group, firefox_prefs: ffPrefs };
let tab = null;
try {
  tab = stock ? await stockTab() : await playwrightTab();
  const keys = await tab.keys();
  const receipt = join(out, "receipt.pqtlsn");
  const t = Date.now();
  const prover = start("/usr/bin/time", ["-l", pqtlsn, "notarize-2pc", "--engine", engine, "--group", group, "--notary", `127.0.0.1:${proverPort}`, "--url", url, "--out", receipt], "prover");
  const code = await prover.done;
  result.prover_exit = code;
  result.prover_wall_ms = Date.now() - t;
  const d = await tab.done();
  result.seat = d.result;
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
  bridge.p.kill("SIGTERM");
  await bridge.done;
  result.bridge_log = bridge.lines.join("");
  await writeFile(join(out, "result.json"), JSON.stringify(result, null, 2));
  console.log(JSON.stringify({ out, ok: result.verify_exit === 0, seat_ok: result.seat && result.seat.ok, signed: result.seat && result.seat.signed, error: result.error }));
}
