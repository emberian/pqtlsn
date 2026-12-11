// Assemble the static page (site/) from seat/web and the reproducible wasm (seat/build.sh):
//
//   node seat/site.mjs [--no-build] [--out <dir>]      -> site/ and its SHA256SUMS
//
// site/index.html is a plain index (seat/home.html, no script); the seat page is site/sol/.
// sol/index.html is the root of trust: it carries the manifest (the SHA-256 of every other file the
// page runs and the commit it was built from) and loads page.js with subresource integrity;
// page.js refuses any file whose hash is not the manifest's. Nothing is fetched from another
// origin. The same commit gives the same bytes on any machine (the wasm by build.sh's recipe; the
// rest are copies and hashes). The commit: `git rev-parse HEAD`, with "-dirty" if the working
// tree differs from it, or SEAT_COMMIT when there is no git (a synced copy).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { FILES as EXPLORER } from "../explorer/site-files.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const out = opt("--out", join(root, "site"));

// What the page loads, besides index.html and page.js; page.js checks each against the manifest,
// and with each every module it imports (its closure, below: the explorer's codec and clusters too).
const ENTRIES = ["worker.js", "wt.js", "wss.js", "relay.js", "ring.js", "chain.js", "pqtlsn_seat.wasm"];

if (!argv.includes("--no-build")) execFileSync(join(here, "build.sh"), { stdio: "inherit" });

function commit() {
  if (process.env.SEAT_COMMIT) return process.env.SEAT_COMMIT;
  const git = (...a) => execFileSync("git", ["-C", root, ...a], { encoding: "utf8" }).trim();
  const head = git("rev-parse", "HEAD");
  return git("status", "--porcelain", "--untracked-files=no") ? `${head}-dirty` : head;
}

const sha = (alg, b) => createHash(alg).update(b);
const files = {};
for (const name of ["page.js", ...ENTRIES, "solana.js", "release.js"]) files[name] = await readFile(join(here, "web", name));

/** A template with its <style> pinned by hash in its CSP and the other placeholders filled. */
async function fill(path, values) {
  let html = await readFile(path, "utf8");
  const style = /<style>([\s\S]*?)<\/style>/.exec(html)[1];
  values = { STYLE_HASH: `sha256-${sha("sha256", style).digest("base64")}`, ...values };
  for (const [k, v] of Object.entries(values)) html = html.replace(`@${k}@`, v);
  if (/@[A-Z_]+@/.test(html)) throw new Error(`${path} has an unfilled placeholder`);
  return Buffer.from(html);
}
// The site: a plain index at the root about pqtlsn (no script), and its Solana application,
// sol-pqtlsn, under sol/: the seat page (https://emberian.github.io/pqtlsn/sol/) and the explorer
// (sol/explorer/). Every page loads only relative paths.
// SHA256SUMS lists every file served but itself (Pages deployed by Actions runs no Jekyll).
// The explorer (read-only, no script from elsewhere) under sol/explorer/: its listed files only, its
// index's <style> pinned in its CSP like the others; layouts.json is committed, generated from the
// wire crate (`cargo run -q -p pqtlsn-sol-wire --example layouts -- --json`), so no cargo here.
const explorerDir = join(root, "explorer");
const explorer = {};
for (const n of EXPLORER) explorer[`sol/explorer/${n}`] = n === "index.html" ? await fill(join(explorerDir, n), {}) : await readFile(join(explorerDir, n));
// Where the explorer was first published, /explorer/: a page that sends the address on to
// /sol/explorer/ with its query and #/route, for the links already out.
explorer["explorer/index.html"] = await fill(join(here, "moved.html"), {});
explorer["explorer/moved.js"] = await readFile(join(here, "moved.js"));
// The page `pqtlsn-sol prover bridge` links to (sol/prove/): it drives the native prover on the visitor's
// machine. Its script is pinned by subresource integrity, as the seat page's is.
const proveJs = await readFile(join(here, "prove", "prove.js"));
explorer["sol/prove/prove.js"] = proveJs;
explorer["sol/prove/index.html"] = await fill(join(here, "prove", "index.html"), { PROVE_SRI: `sha384-${sha("sha384", proveJs).digest("base64")}` });
// The demo pages (sol/apps/): the watchtower (sol/watchtower/) and the escrow (sol/escrow/), with
// their shared modules in sol/lib/. They import the explorer's modules (sol/explorer/) and the seat
// page's solana.js (sol/solana.js). Each page's index.html is its root of trust: an import map
// pins every module it loads by subresource integrity (sha384), its entry script carries its own,
// the import map itself is pinned in the Content-Security-Policy by hash, and its manifest lists
// the SHA-256 of the generated layouts it reads (checked before they are used).
const appsDir = join(root, "sol", "apps");
const APP_LIB = ["chain.js", "lockfile.js", "escrow.js", "ui.js"];
for (const n of APP_LIB) explorer[`sol/lib/${n}`] = await readFile(join(appsDir, "lib", n));
const siteFile = (path) => explorer[path] ?? (path.startsWith("sol/") && files[path.slice(4)]) ?? null;
/** Every module `entry` (a site path) imports, transitively, by its static `from "..."` clauses. */
function closure(entry, seen = new Set()) {
  if (seen.has(entry)) return seen;
  const b = siteFile(entry);
  if (!b) throw new Error(`${entry}: imported but not on the site`);
  seen.add(entry);
  for (const m of String(b).matchAll(/(?:^|\n)\s*(?:import|export)\s[^;]*?from\s+"(\.{1,2}\/[^"]+)"/g)) {
    const to = new URL(m[1], `https://x/${entry}`).pathname.slice(1);
    closure(to, seen);
  }
  return seen;
}
// The seat page's manifest: its entries and everything they import, by their paths under sol/.
const seatChecked = [...new Set(ENTRIES.flatMap((n) => (n.endsWith(".js") ? [...closure(`sol/${n}`)].map((p) => p.slice(4)) : [n])))];
const manifest = { commit: commit(), files: Object.fromEntries(seatChecked.map((n) => [n, sha("sha256", siteFile(`sol/${n}`)).digest("hex")])) };
const seatHtml = await fill(join(here, "web", "index.html"), {
  MANIFEST: JSON.stringify(manifest),
  PAGE_SRI: `sha384-${sha("sha384", files["page.js"]).digest("base64")}`,
});
for (const app of ["watchtower", "escrow"]) {
  const entry = `sol/${app}/${app}.js`;
  explorer[entry] = await readFile(join(appsDir, app, `${app}.js`));
  const mods = [...closure(entry)];
  const rel = (p) => { const r = new URL(`https://x/${p}`).pathname; return r.startsWith(`/sol/${app}/`) ? `./${r.slice(`/sol/${app}/`.length)}` : `..${r.slice("/sol".length)}`; };
  const importmap = JSON.stringify({ imports: {}, integrity: Object.fromEntries(mods.map((p) => [rel(p), `sha384-${sha("sha384", siteFile(p)).digest("base64")}`])) });
  const appManifest = { commit: manifest.commit, files: Object.fromEntries(["sol/explorer/layouts.json", "sol/explorer/layouts-sol.json"].map((p) => [p, sha("sha256", explorer[p]).digest("hex")])) };
  explorer[`sol/${app}/index.html`] = await fill(join(appsDir, app, "index.html"), {
    MANIFEST: JSON.stringify(appManifest),
    IMPORTMAP: importmap,
    IMPORTMAP_HASH: `sha256-${sha("sha256", importmap).digest("base64")}`,
    ENTRY_SRI: `sha384-${sha("sha384", explorer[entry]).digest("base64")}`,
  });
}
const all = {
  "index.html": await fill(join(here, "home.html"), { COMMIT: manifest.commit }),
  "sol/index.html": seatHtml,
  ...Object.fromEntries(Object.entries(files).map(([n, b]) => [`sol/${n}`, b])),
  ...explorer,
};

await rm(out, { recursive: true, force: true });
await mkdir(join(out, "sol"), { recursive: true });
await mkdir(join(out, "sol", "explorer"), { recursive: true });
await mkdir(join(out, "explorer"), { recursive: true });
await mkdir(join(out, "sol", "prove"), { recursive: true });
for (const d of ["lib", "watchtower", "escrow"]) await mkdir(join(out, "sol", d), { recursive: true });
for (const [name, bytes] of Object.entries(all)) await writeFile(join(out, name), bytes);
const sums = Object.keys(all).sort().map((n) => `${sha("sha256", all[n]).digest("hex")}  ${n}\n`).join("");
await writeFile(join(out, "SHA256SUMS"), sums);
process.stdout.write(sums);
console.log(`site: ${out} (commit ${manifest.commit}); SHA256SUMS ${sha("sha256", sums).digest("hex")}`);
