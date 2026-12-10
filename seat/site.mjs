// Assemble the static page (site/) from seat/web and the reproducible wasm (seat/build.sh):
//
//   node seat/site.mjs [--no-build] [--out <dir>]      -> site/ and its SHA256SUMS
//
// index.html is the root of trust: it carries the manifest (the SHA-256 of every other file the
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

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const out = opt("--out", join(root, "site"));

// What the page runs, besides index.html and page.js: page.js checks each against the manifest.
const CHECKED = ["worker.js", "rtc-direct.js", "chain.js", "solana.js", "pqtlsn_seat.wasm"];

if (!argv.includes("--no-build")) execFileSync(join(here, "build.sh"), { stdio: "inherit" });

function commit() {
  if (process.env.SEAT_COMMIT) return process.env.SEAT_COMMIT;
  const git = (...a) => execFileSync("git", ["-C", root, ...a], { encoding: "utf8" }).trim();
  const head = git("rev-parse", "HEAD");
  return git("status", "--porcelain", "--untracked-files=no") ? `${head}-dirty` : head;
}

const sha = (alg, b) => createHash(alg).update(b);
const files = {};
for (const name of ["page.js", ...CHECKED]) files[name] = await readFile(join(here, "web", name));
const manifest = { commit: commit(), files: Object.fromEntries(CHECKED.map((n) => [n, sha("sha256", files[n]).digest("hex")])) };

let html = await readFile(join(here, "web", "index.html"), "utf8");
const style = /<style>([\s\S]*?)<\/style>/.exec(html)[1];
html = html
  .replace("@STYLE_HASH@", `sha256-${sha("sha256", style).digest("base64")}`)
  .replace("@MANIFEST@", JSON.stringify(manifest))
  .replace("@PAGE_SRI@", `sha384-${sha("sha384", files["page.js"]).digest("base64")}`);
if (/@[A-Z_]+@/.test(html)) throw new Error("index.html has an unfilled placeholder");

await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });
const all = { "index.html": Buffer.from(html), ...files, ".nojekyll": Buffer.alloc(0) };
for (const [name, bytes] of Object.entries(all)) await writeFile(join(out, name), bytes);
const sums = Object.keys(all).sort().map((n) => `${sha("sha256", all[n]).digest("hex")}  ${n}\n`).join("");
await writeFile(join(out, "SHA256SUMS"), sums);
process.stdout.write(sums);
console.log(`site: ${out} (commit ${manifest.commit}); SHA256SUMS ${sha("sha256", sums).digest("hex")}`);
