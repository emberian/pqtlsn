// Drive tier 1 (WebRTC Direct) in real browsers against `transport_bench` on loopback.
//
//   node tests/browser/bench.mjs echo                       # every browser, 1 MiB echo
//   node tests/browser/bench.mjs replay <dir> [rtt_ms...]   # notary.trace in the browser,
//                                                           # prover.trace natively, per RTT
// Env: BROWSERS=chromium,firefox,webkit  RATE_MBIT=100  BIN=<transport_bench path>
//      TRANSPORT=webtransport (echo, replay: the endpoint also offers WebTransport and the page
//      dials it, seat/web/wt.js; no emulator)
// Every server process this starts is a child that exits when its stdin closes; the static file
// server and the browsers are closed before exit.
import { chromium, firefox, webkit } from "/Users/ember/tools/playwright/node_modules/playwright/index.mjs";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "../../../..");
const BIN = process.env.BIN || join(repo, "target/debug/examples/transport_bench");
const [mode = "echo", traceDir, ...rtts] = process.argv.slice(2);

const files = {
  "/": [join(here, "page.html"), "text/html"],
  "/seat/rtc-direct.js": [join(repo, "seat/web/rtc-direct.js"), "text/javascript"],
  "/seat/wss.js": [join(repo, "seat/web/wss.js"), "text/javascript"],
  "/seat/rtc-ice.js": [join(repo, "seat/web/rtc-ice.js"), "text/javascript"],
  "/seat/wt.js": [join(repo, "seat/web/wt.js"), "text/javascript"],
};
const http = createServer((req, res) => {
  const f = files[req.url];
  if (!f) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "content-type": f[1] });
  res.end(readFileSync(f[0]));
});
await new Promise((r) => http.listen(0, "127.0.0.1", r));
const origin = `http://127.0.0.1:${http.address().port}/`;

function server(args) {
  const p = spawn(BIN, args, { stdio: ["pipe", "pipe", "inherit"] });
  const lines = createInterface({ input: p.stdout });
  const results = [];
  let reg, onResult;
  const extra = {};
  const regP = new Promise((resolve, reject) => {
    lines.on("line", (l) => {
      if (l.startsWith("STUN ")) extra.stun = l.slice(5);
      if (l.startsWith("ANSWER")) { extra.answer = l; if (extra.onAnswer) extra.onAnswer(l); }
      if (l.startsWith("WSS ")) { const [, url, spki] = l.split(" "); extra.wss = url; extra.spki = spki; }
      if (l.startsWith("REG ")) { reg = l.slice(4); resolve(reg); }
      if (l.startsWith("RESULT ")) { results.push(JSON.parse(l.slice(7))); if (onResult) onResult(); }
    });
    p.on("exit", (c) => reject(new Error(`transport_bench exited ${c}`)));
  });
  return {
    extra,
    reg: regP,
    nextResult: () => results.length ? Promise.resolve(results.shift()) : new Promise((r) => { onResult = () => { onResult = null; r(results.shift()); }; }),
    write: (l) => p.stdin.write(l + "\n"),
    stop: () => new Promise((r) => { p.on("exit", r); p.stdin.end(); }),
  };
}

const launchers = { chromium, firefox, webkit };
const transport = process.env.TRANSPORT || "webrtc-direct";
const wtArgs = transport === "webtransport" ? ["--webtransport", process.env.WT_PORT || "0"] : [];
const wanted = (process.env.BROWSERS || "chromium,firefox,webkit").split(",");
const out = [];
// wss mode: the server's certificate is generated per run; its SPKI hash is the only thing the
// browser is told to trust (Chromium); Firefox and WebKit take the context's ignoreHTTPSErrors.
let wssServer = null;
if (mode === "wss") {
  wssServer = server(["wss", ...(process.env.BIND ? ["--bind", process.env.BIND] : [])]);
  await wssServer.reg;
}
for (const name of wanted) {
  let browser;
  try {
    // Chromium gathers no loopback candidates without this switch; the endpoint is on 127.0.0.1.
    const args = name === "chromium" ? ["--allow-loopback-in-peer-connection"] : [];
    // Tier 2's test sends IP-literal host candidates, which Chromium otherwise hides behind mDNS.
    if (mode === "ice" && name === "chromium") args.push("--disable-features=WebRtcHideLocalIpsWithMdns");
    if (wssServer && name === "chromium") args.push(`--ignore-certificate-errors-spki-list=${wssServer.extra.spki}`);
    // Firefox likewise gathers loopback candidates only with this pref.
    const firefoxUserPrefs = {
      "media.peerconnection.ice.loopback": true,
      "media.peerconnection.ice.obfuscate_host_addresses": false,
    };
    browser = await launchers[name].launch(name === "firefox" ? { firefoxUserPrefs } : { args });
  } catch (e) {
    out.push({ browser: name, error: `launch: ${String(e.message).split("\n")[0]}` });
    continue;
  }
  const page = await (await browser.newContext({ ignoreHTTPSErrors: !!wssServer && name !== "chromium" })).newPage();
  page.on("console", (m) => console.error(`[${name}] ${m.text()}`));
  await page.goto(origin);
  await page.waitForFunction(() => window.ready === true);
  try {
    if (mode === "ice") {
      const s = server(["ice"]);
      await s.reg;
      const off = await page.evaluate(([u]) => window.bench.iceOffer(u), [`stun:${s.extra.stun}`]);
      const ans = new Promise((r) => { s.extra.onAnswer = r; });
      s.write(`OFFER ${off.hex}`);
      const line = await ans;
      if (!line.startsWith("ANSWER ")) throw new Error(line);
      const answerHex = line.slice(7);
      const r = await page.evaluate(([a]) => window.bench.iceAnswer(a, 1 << 20), [answerHex]);
      out.push({ browser: name, mode, offer_bytes: off.bytes, answer_bytes: answerHex.length / 2, ...r });
      await s.stop();
    } else if (mode === "wss") {
      const r = await page.evaluate(([url]) => window.bench.echo(null, 1 << 20, url), [wssServer.extra.wss]);
      out.push({ browser: name, mode, url: wssServer.extra.wss, ...r });
    } else if (mode === "speed") {
      // Upload then download, one connection each.
      for (const dir of [0, 1]) {
        const s = server(["speed", ...(process.env.BIND ? ["--bind", process.env.BIND] : []), ...wtArgs]);
        const reg = await s.reg;
        const r = await page.evaluate(([reg, n, d, tr]) => window.bench.speed(reg, n, d, tr), [reg, Number(process.env.ECHO_BYTES || 16 << 20), dir, transport]);
        out.push({ browser: name, mode, transport, ...r });
        await s.stop();
      }
    } else if (mode === "echo") {
      const s = server(["echo", ...(process.env.BIND ? ["--bind", process.env.BIND] : []), ...wtArgs]);
      const reg = await s.reg;
      const r = await page.evaluate(([reg, n, tr]) => window.bench.echo(reg, n, null, tr), [reg, Number(process.env.ECHO_BYTES || 1 << 20), transport]);
      out.push({ browser: name, mode, reg_bytes: reg.length / 2, ...r });
      await s.stop();
    } else {
      const notary = readFileSync(join(traceDir, "notary.trace"), "utf8");
      for (const rtt of rtts.length ? rtts.map(Number) : [0]) {
        const args = ["replay", "--trace", join(traceDir, "prover.trace")];
        if (process.env.BIND) args.push("--bind", process.env.BIND);
        if (rtt > 0) args.push("--delay-ms", String(rtt / 2));
        if (process.env.RATE_MBIT) args.push("--rate-mbit", process.env.RATE_MBIT);
        if (process.env.QUEUE_KB) args.push("--queue-kb", process.env.QUEUE_KB);
        args.push(...wtArgs);
        const s = server(args);
        const reg = await s.reg;
        const r = await page.evaluate(([reg, tr, how]) => window.bench.replay(reg, tr, how), [reg, notary, transport]);
        const prover = await s.nextResult();
        out.push({ browser: name, rtt_ms: rtt, rate_mbit: Number(process.env.RATE_MBIT || 0), browser_side: r, prover_side: prover });
        await s.stop();
      }
    }
  } catch (e) {
    out.push({ browser: name, error: String(e.message).split("\n")[0] });
  }
  await browser.close();
}
if (wssServer) await wssServer.stop();
http.close();
console.log(JSON.stringify(out, null, 1));
