// A static server for the explorer's tests: serves explorer/ at /sol/explorer/ as seat/site.mjs publishes it, the
// index's <style> pinned in its CSP by hash (the same rule as site.mjs's fill()). Only the files
// listed in FILES are served, as on the site.
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
/** EXPLORER_SITE=<dir>: serve <dir>/sol/explorer/ as seat/site.mjs assembled it, byte for byte. */
const SITE = process.env.EXPLORER_SITE;
import { FILES } from "../site-files.mjs";
export { FILES };
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript", json: "application/json", wasm: "application/wasm" };

export async function indexHtml() {
  const html = await readFile(join(DIR, "index.html"), "utf8");
  const style = /<style>([\s\S]*?)<\/style>/.exec(html)[1];
  return html.replace("@STYLE_HASH@", `sha256-${createHash("sha256").update(style).digest("base64")}`);
}

export function serve(port = 0) {
  return new Promise((resolve) => {
    const srv = createServer(async (req, res) => {
      const path = new URL(req.url, "http://x").pathname.replace(/^\/sol\/explorer\//, "/");
      const name = path === "/" ? "index.html" : path.slice(1);
      if (!FILES.includes(name)) { res.writeHead(404); res.end(); return; }
      const body = SITE ? await readFile(join(SITE, "sol", "explorer", name)) : name === "index.html" ? await indexHtml() : await readFile(join(DIR, name));
      res.writeHead(200, { "content-type": TYPES[name.split(".").pop()] });
      res.end(body);
    });
    srv.listen(port, "127.0.0.1", () => resolve({ url: `http://127.0.0.1:${srv.address().port}/sol/explorer/`, close: () => srv.close() }));
  });
}
