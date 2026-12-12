// The page `pqtlsn-sol prover bridge` links to (seat/prove/, published at sol/prove/), against a stand-in
// bridge that answers as sol/client/src/cli/bridge.rs does (the token, the Host and Origin
// checks, CORS with Access-Control-Allow-Private-Network, /v1/hello, /v1/prove, /v1/jobs/<n>).
//
//   node seat/prove.test.mjs          (needs Playwright at ~/tools/playwright, or PLAYWRIGHT=)
//
// Checks: the fragment is read and taken off the address bar; what the bridge is fixed to is shown;
// nothing is sent until the "public" box is ticked; the job body is the fields bridge.rs reads;
// the job's registration becomes a link to the seat page; a link naming a non-loopback bridge is
// refused before anything is sent.
import { createServer } from "node:http";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join, dirname, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const here = dirname(fileURLToPath(import.meta.url));
const { chromium } = await import(process.env.PLAYWRIGHT || join(homedir(), "tools/playwright/node_modules/playwright/index.mjs"));
const out = mkdtempSync(join(tmpdir(), "prove-test-"));
execFileSync("node", [join(here, "site.mjs"), "--no-build", "--out", out], { stdio: "ignore" });

const listen = (srv) => new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv.address().port)));
const site = createServer((req, res) => {
  let p = normalize(new URL(req.url, "http://x").pathname).replace(/^\/+/, "");
  if (p === "" || p.endsWith("/")) p += "index.html";
  try { res.writeHead(200, { "content-type": p.endsWith(".js") ? "text/javascript" : "text/html" }); res.end(readFileSync(join(out, p))); } catch { res.writeHead(404); res.end(); }
});
const sitePort = await listen(site);
const origin = `http://127.0.0.1:${sitePort}`;

const token = "ab".repeat(32);
const seen = { posts: [], unauthorized: 0, any: 0 };
let polls = 0;
const bridge = createServer((req, res) => {
  seen.any++;
  const cors = { "access-control-allow-origin": origin, vary: "Origin", "access-control-allow-headers": "authorization, content-type", "access-control-allow-methods": "GET, POST", "access-control-allow-private-network": "true" };
  if (req.method === "OPTIONS") { res.writeHead(204, cors); return res.end(); }
  if (req.headers.authorization !== `Bearer ${token}`) { seen.unauthorized++; res.writeHead(401); return res.end("{}"); }
  if (req.headers.host !== `127.0.0.1:${bridgePort}` || (req.headers.origin && req.headers.origin !== origin)) { res.writeHead(403); return res.end("{}"); }
  const send = (s, j) => { res.writeHead(s, { ...cors, "content-type": "application/json" }); res.end(JSON.stringify(j)); };
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", () => {
    if (req.method === "GET" && req.url === "/v1/hello") return send(200, { bridge: 1, version: "test", requester: "REQUESTER111", program: "PROGRAM111", max_seat_fee: 300000000, max_requests: 5, seat_direct: true });
    if (req.method === "POST" && req.url === "/v1/prove") { seen.posts.push(JSON.parse(body)); return send(200, { job: 0 }); }
    if (req.method === "GET" && req.url === "/v1/jobs/0") {
      polls++;
      return polls < 2
        ? send(200, { job: 0, state: "running", exit: null, registration: "00ff".repeat(27), log: ["creating the request"], result: null })
        : send(200, { job: 0, state: "done", exit: 0, registration: "00ff".repeat(27), log: ["settled"], result: { request: "REQ111", state: "FULFILLED" } });
    }
    send(404, { error: "no such endpoint" });
  });
});
const bridgePort = await listen(bridge);

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto(`${origin}/sol/prove/#bridge=127.0.0.1:${bridgePort}&token=${token}`);
  await page.waitForFunction(() => window.proveReady === true, null, { timeout: 30000 });
  assert.equal(new URL(page.url()).hash, "", "the token is taken off the address bar");
  assert.match(await page.textContent("#hello"), /requester, who pays: REQUESTER111/);

  await page.fill("#seat", "SEAT111");
  await page.click("#go");
  assert.match(await page.textContent("#status"), /refused: .*tick the box/);
  assert.equal(seen.posts.length, 0, "nothing is sent before the box is ticked");

  await page.fill("#headers", "Accept: application/json\n");
  await page.fill("#redact", "Authorization, X-Key");
  await page.check("#public");
  await page.click("#go");
  await page.waitForFunction(() => window.proveDone, null, { timeout: 30000 });
  assert.deepEqual(seen.posts[0], {
    url: "https://api.kraken.com/0/public/Time", headers: ["Accept: application/json"], redact_headers: ["Authorization", "X-Key"],
    seat: "SEAT111", pointer: "/result/unixtime", type: "number", seat_fee: 300000000, response_is_public: true, seat_direct: true,
  });
  assert.equal(await page.getAttribute("#seat-link", "href"), `../?chain=1#direct=${"00ff".repeat(27)}`);
  assert.match(await page.textContent("#job-result"), /FULFILLED/);
  assert.deepEqual(errors, []);

  // A link naming a bridge that is not on this machine: refused before anything is sent.
  const before = seen.any;
  const p2 = await browser.newPage();
  await p2.goto(`${origin}/sol/prove/#bridge=evil.example:${bridgePort}&token=${token}`);
  await p2.waitForFunction(() => /error: /.test(document.getElementById("status").textContent), null, { timeout: 30000 });
  assert.match(await p2.textContent("#status"), /bridge=evil\.example:\d+ is not on this machine .*Nothing was sent\./);
  assert.equal(seen.any, before, "no request reached any bridge");
  console.log("ok: the prove page drives a bridge, and refuses one off this machine");
} finally {
  await browser.close();
  site.close();
  bridge.close();
  rmSync(out, { recursive: true, force: true });
}
