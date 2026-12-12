// The demo pages' encoders against the Rust clients' bytes (fixtures.json, printed by
// `cd sol && SOL_PQTLSN_DREGG_MINT=… SOL_PQTLSN_BUILDER=… cargo run -q -p pqtlsn-sol-client --example
// apps_fixtures > apps/test/fixtures.json`): the Cargo.lock reading, the entries digest, every
// lockfile-attestation instruction, the escrow's Propose (and the terms hash of the payment it
// makes), its other instructions, and a pool request's CreateRequest.
// The modules are imported from the site as seat/site.mjs assembles it, so their relative imports
// resolve as they do when published.
//
//   node --test sol/apps/test/encode.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..", "..");
const site = mkdtempSync(join(tmpdir(), "pqtlsn-apps-site-"));
execFileSync("node", [join(root, "seat", "site.mjs"), "--no-build", "--out", site], { stdio: "ignore", env: { ...process.env, SEAT_COMMIT: "test" } });
process.on("exit", () => rmSync(site, { recursive: true, force: true }));
const mod = (p) => import(pathToFileURL(join(site, "sol", p)).href);

const F = JSON.parse(readFileSync(join(here, "fixtures.json"), "utf8"));
const L = JSON.parse(readFileSync(join(site, "sol", "explorer", "layouts.json"), "utf8"));
const S = JSON.parse(readFileSync(join(site, "sol", "explorer", "layouts-sol.json"), "utf8"));
const { b58encode, b58decode, hex, unhex, utf8 } = await mod("explorer/codec.js");
const { pda, ata, fitsLegacy, withUnitLimit, CU_MAX } = await mod("solana.js");
const codec = await mod("explorer/codec.js");
const lf = await mod("lib/lockfile.js");
const es = await mod("lib/escrow.js");

/** An instruction as the fixtures print it. */
const asJson = (ix) => ({ program: b58encode(ix.program), data: hex(ix.data), keys: ix.keys.map((k) => [b58encode(k.key), k.signer, k.writable]) });

test("a Cargo.lock's closure is read as the Rust client reads it", () => {
  const X = F.lockfile;
  assert.deepEqual(lf.pathPackages(X.text), [X.root], "the root the page offers by default");
  const lock = lf.readLock(X.text, X.root, X.manifests);
  assert.deepEqual(lock.entries.map((e) => [e.crate, e.version, hex(e.checksum)]), X.entries);
  assert.deepEqual(lock.others, X.others);
  assert.deepEqual(lock.paths, X.paths);
  assert.deepEqual(lock.unread, []);
  assert.equal(lock.lockfileEntries, X.lockfile_entries);
  assert.equal(hex(lock.sha256), X.sha256);
  assert.equal(hex(lf.entriesDigest(lock.entries)), X.digest);
  assert.equal(lf.heapLen(lock.entries), X.heap_len);
  assert.deepEqual(lf.postBatches(lock.entries, 60).map(hex), X.post_batches_60);
  // Without demo's Cargo.toml its dev-dependency `pretty` is an edge like any other, and demo is
  // listed as unread; `pretty` is in the lockfile, so that closure is a different attestation.
  const blind = lf.readLock(X.text, X.root, {});
  assert.deepEqual(blind.entries.map((e) => e.crate), [...X.entries.map((e) => e[0]), "pretty"].sort());
  assert.deepEqual(blind.unread, [X.root]);
  assert.notEqual(hex(lf.entriesDigest(blind.entries)), X.digest);
});

test("a lockfile's closure is refused where the Rust refuses it", () => {
  const pkg = (name, version, source, deps = [], checksum = source?.includes("crates.io") || source?.startsWith("sparse") ? "ab".repeat(32) : null) =>
    `[[package]]\nname = "${name}"\nversion = "${version}"\n${source ? `source = "${source}"\n` : ""}${checksum ? `checksum = "${checksum}"\n` : ""}${deps.length ? `dependencies = [\n${deps.map((d) => ` "${d}",\n`).join("")}]\n` : ""}\n`;
  const REG = "registry+https://github.com/rust-lang/crates.io-index";
  assert.throws(() => lf.readLock(pkg("app", "0.1.0", null, ["a"]) + pkg("a", "1.0.0", REG, [], ""), "app"), /a 1\.0\.0: no crates\.io checksum/);
  assert.throws(() => lf.readLock(pkg("app", "0.1.0", null, ["1bad"]) + pkg("1bad", "1.0.0", REG), "app"), /sentry reads/);
  assert.throws(() => lf.readLock(pkg("app", "0.1.0", null) + pkg("serde", "1.0.0", REG), "serde"), /serde is not a path package of the lockfile; its path packages: app/);
  const two = pkg("app", "0.1.0", null, ["syn"]) + pkg("syn", "1.0.109", REG) + pkg("syn", "2.0.87", REG);
  assert.throws(() => lf.readLock(two, "app"), /app 0\.1\.0: dependency "syn" names 2 packages/);
  assert.deepEqual(lf.readLock(two.replace('"syn",', '"syn 2.0.87",'), "app").entries.map((e) => e.version), ["2.0.87"], "a version tells them apart");
  assert.throws(() => lf.readLock(two.replace('"syn",', '"syn 3.0.0",'), "app"), /names no package/);
  const git = "git+https://example.com/syn#abc";
  const placed = pkg("app", "0.1.0", null, [`syn 2.0.87 (${git})`]) + pkg("syn", "2.0.87", REG) + pkg("syn", "2.0.87", git);
  assert.deepEqual(lf.readLock(placed, "app").others, [["syn", "2.0.87", git]], "a source tells one version from two places apart");
  assert.throws(() => lf.readLock(placed.replace(`(${git})`, `(${git}`), "app"), /an unclosed source/);
  assert.throws(() => lf.readLock(pkg("app", "0.1.0", null) + pkg("app", "0.2.0", null), "app"), /names 2 path packages/);
  assert.throws(() => lf.readLock('[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "a",\n[[package]]\n', "app"), /a table header inside a dependencies array/);
  assert.deepEqual(lf.readLock('[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["a", "b"] # one line\n' + pkg("a", "1.0.0", REG) + pkg("b", "1.0.0", REG), "app").entries.map((e) => e.crate), ["a", "b"]);
});

test("a member's Cargo.toml drops its dev-only dependencies, in every form TOML writes them", () => {
  const REG = "registry+https://github.com/rust-lang/crates.io-index";
  const pkg = (name, version, deps = [], source = REG) =>
    `[[package]]\nname = "${name}"\nversion = "${version}"\n${source ? `source = "${source}"\nchecksum = "${"ab".repeat(32)}"\n` : ""}${deps.length ? `dependencies = [\n${deps.map((d) => ` "${d}",\n`).join("")}]\n` : ""}\n`;
  // closure.rs's dev_lock: app depends on serde (normal, renamed), rand (normal and dev), proptest
  // (dev, renamed), tempfile (dev under a target table, workspace form), cc (build).
  const lock = [pkg("app", "0.1.0", ["cc", "proptest", "rand", "serde", "tempfile"], null), pkg("serde", "1.0.215"), pkg("rand", "0.8.5", ["rand_core"]), pkg("rand_core", "0.6.4"),
    pkg("proptest", "1.5.0", ["bit-set", "rand"]), pkg("bit-set", "0.5.3", ["bit-vec"]), pkg("bit-vec", "0.6.3"), pkg("tempfile", "3.14.0", ["fastrand"]), pkg("fastrand", "2.2.0"),
    pkg("cc", "1.2.1"), pkg("unrelated", "1.0.0")].join("");
  const APP = `
[package]
name = "app"
version = "0.1.0"
description = """
Not a table:
[dev-dependencies]
serde = "1"
"""

[dependencies]
s = { package = "serde", version = "1" }
rand = "0.8"

[build-dependencies]
cc = "1"

[dev-dependencies]
pt = { package = "proptest", version = "1" }
rand = "0.8"
serde = "1"

[target.'cfg(unix)'.dev-dependencies]
tempfile.workspace = true
`;
  const names = (c) => c.entries.map((e) => `${e.crate} ${e.version}`);
  const want = ["cc 1.2.1", "rand 0.8.5", "rand_core 0.6.4", "serde 1.0.215"];
  const c = lf.readLock(lock, "app", { app: APP });
  assert.deepEqual(names(c), want);
  assert.deepEqual([c.paths, c.unread, c.others, c.lockfileEntries], [["app"], [], [], 10]);
  assert.equal(lf.readLock(lock, "app", {}).entries.length, 9, "without the manifest every edge counts, `unrelated` still out");
  // The same dependencies in other TOML: sub-tables, dotted keys, a multi-line inline table, quoted keys.
  const other = `[package]
name = "app" # the root
keywords = [
  "[dev-dependencies]",
  ["nested"],
]
[dependencies.s]
package = "serde"
version = "1"
[dependencies]
"rand" = { version = "0.8",
  features = ["std"], }
[target."cfg(unix)".build-dependencies]
cc.version = "1"
[dev-dependencies]
pt.package = 'proptest'
pt.version = "1"
[target.'cfg(windows)'.dev-dependencies.tempfile]
workspace = true
`;
  assert.deepEqual(names(lf.readLock(lock, "app", new Map([["app", other]]))), want);
  // A dev-dependency named also as a build dependency under a target stays.
  assert.deepEqual(names(lf.readLock(lock, "app", { app: APP + "[target.'cfg(unix)'.build-dependencies]\nproptest = \"1\"\n" })), ["bit-set 0.5.3", "bit-vec 0.6.3", "cc 1.2.1", "proptest 1.5.0", "rand 0.8.5", "rand_core 0.6.4", "serde 1.0.215"]);
  assert.equal(lf.manifestName(other), "app");
  assert.equal(lf.manifestName("[workspace]\nmembers = [\"a\"]\n"), null);
  assert.throws(() => lf.readLock(lock, "app", { app: APP.replace('name = "app"', 'name = "helper"') }), /the Cargo\.toml supplied for app is helper's/);
  assert.throws(() => lf.readLock(lock, "app", { app: "dev-dependencies = 1\n[package]\nname = \"app\"\n" }), /app's Cargo\.toml: dev-dependencies is not a table/);
  for (const bad of ["[package\nname = \"app\"\n", "[package]\nname = \"app\" x\n", "[package]\nname = \"app\n", "[package]\nd = \"\"\"never closed\n"]) assert.throws(() => lf.manifestName(bad), /line \d+:/, bad);
});

test("every lockfile-attestation instruction is the Rust client's", async () => {
  const X = F.lockfile;
  const ix = new lf.AttIx({ program: X.program, mint: F.mint, pda });
  const lock = lf.readLock(X.text, X.root, X.manifests);
  const floors = { maxStatus: X.floors.max_status, minTcbEval: X.floors.min_tcb_eval, minTcbDate: X.floors.min_tcb_date };
  const t = { subject: X.subject, quorum: X.terms.quorum, seats: X.seats, images: X.images, platforms: X.platforms, floors, provers: X.provers, bounty: BigInt(X.terms.bounty), deadlineSlots: BigInt(X.terms.deadline_slots),
    flagBounty: BigInt(X.terms.flag_bounty), watchPool: BigInt(X.terms.watch_pool), watchSlots: BigInt(X.terms.watch_slots), osvSentry: X.osv_sentry };
  assert.deepEqual(asJson(await ix.create(X.payer, X.attestation, X.sentry, t, lock, X.payer)), X.create);
  assert.equal(lf.accountLen(S, lock, t), X.account_len, "the account the page creates is the Rust client's size, its lists included");
  await assert.rejects(ix.create(X.payer, X.attestation, X.sentry, t, { ...lock, root: "" }, X.payer), /root package/);
  await assert.rejects(ix.create(X.payer, X.attestation, X.sentry, t, { ...lock, root: "r".repeat(65) }, X.payer), /1 to 64 bytes/);
  assert.deepEqual(lf.postBatches(lock.entries, 900).map((b) => asJson(ix.post(X.payer, X.attestation, b))), X.post);
  const payerToken = await ata(X.payer, F.mint);
  assert.equal(b58encode(payerToken), F.ata);
  // Fill reads the open request itself (an attested seat's appraisal is its copy) and the results
  // account of its list: response 1 of a list of two.
  const at = { index: 1, digests: [new Uint8Array(32).fill(0x31), new Uint8Array(32).fill(0x32)], results: X.fill.keys[3][0] };
  assert.deepEqual(asJson(await ix.fill(X.attestation, X.sentry, X.fill.keys[2][0], payerToken, 1, at)), X.fill);
  assert.throws(() => lf.atBytes({ ...at, index: 2 }), /index below their count/, "no response past the list");
  assert.deepEqual([...lf.atBytes({ index: 0, digests: [at.digests[0]] }).subarray(0, 2)], [0, 1], "a single request is response 0 of a list of one");
  assert.deepEqual(asJson(ix.reuse(X.attestation, X.artifact, 1, true)), X.reuse);
  assert.deepEqual(asJson(await ix.sweep(X.payer, X.attestation, X.osv_sentry, X.sweep.keys[3][0], 0, 2)), X.sweep);
  assert.deepEqual(asJson(await ix.seal(X.payer, X.attestation, payerToken)), X.seal);
  assert.deepEqual(asJson(await ix.reclaim(X.attestation, payerToken)), X.reclaim);
  assert.deepEqual(asJson(await ix.close(X.payer, X.attestation, payerToken)), X.close);
  assert.deepEqual(asJson(await ix.createAta(X.payer, X.seats[1])), X.create_ata);
  assert.equal(b58encode(await ix.escrow(X.attestation)), X.escrow);
  assert.equal(b58encode(await ix.programData(X.subject)), X.program_data);
  const made = lf.decodeAttestation({ owner: X.program, data: unhex(X.account) }, X.program, S).createdSlot;
  assert.equal(b58encode(await ix.flagAddress(X.attestation, made, 1, S.lockfile.consts.ADVISORY)), X.flag_address, "the flag of the attestation as created (its CREATED_SLOT in the seeds)");
  const e0 = lock.entries[0];
  const art = await lf.artifactAddress(pda, X.sentry_program, X.sentry, e0.crate, e0.version);
  assert.equal(b58encode(art), X.artifact);
});

test("the page posts as many entries a transaction as its transactions hold: the sol workspace's closure in a few, by the Rust client's rule", async () => {
  const X = F.lockfile;
  const ix = new lf.AttIx({ program: X.program, mint: F.mint, pda });
  const payer = X.payer;
  // The page's own transactions are legacy, with the unit limit sendAll sets.
  const room = lf.postRoom((n) => fitsLegacy(payer, withUnitLimit([ix.post(payer, X.attestation, new Uint8Array(n))], CU_MAX)));
  assert.equal(room, X.post_room_legacy, "the room the Rust client finds for a legacy transaction");
  assert.ok(!fitsLegacy(payer, withUnitLimit([ix.post(payer, X.attestation, new Uint8Array(room + 1))], CU_MAX)), "one byte more does not fit");
  // The closure frozen beside the fixtures, the input of the batch counts apps_fixtures prints.
  const closure = readFileSync(join(here, "closure.txt"), "utf8").split("\n").filter((l) => l && !l.startsWith("#"))
    .map((l) => { const [crate, version] = l.split(" "); return { crate, version, checksum: new Uint8Array(32) }; });
  assert.equal(closure.length, X.closure_entries);
  const batches = lf.postBatches(closure, room);
  assert.equal(batches.length, X.closure_posts_legacy);
  assert.ok(batches.length < X.closure_posts_900, `${batches.length} transactions, ${X.closure_posts_900} in 900-B batches`);
  assert.ok(batches.every((b) => fitsLegacy(payer, withUnitLimit([ix.post(payer, X.attestation, b)], CU_MAX))), "every batch fits");
});

test("the lists are refused where the programs refuse them, and read back as written", () => {
  const m = "6d".repeat(32), p = "70".repeat(32);
  const e = (i) => i.toString(16).padStart(2, "0").repeat(32);
  assert.ok(codec.acceptWire({ images: [m], platforms: [p] }).length > 0, "an image on a platform alone");
  assert.ok(codec.acceptWire({ images: [m], platforms: [m] }).length > 0, "one value in two lists is two entries");
  assert.throws(() => codec.acceptWire({ provers: [F.lockfile.payer] }), /no seat/);
  assert.throws(() => codec.acceptWire({ seats: [F.lockfile.seats[0]], images: [m] }), /together or neither/, "an image on no platform");
  assert.throws(() => codec.acceptWire({ seats: [F.lockfile.seats[0]], platforms: [p] }), /together or neither/, "a platform for no image");
  assert.throws(() => codec.acceptWire({ platforms: [p] }), /no seat/, "platforms alone");
  assert.throws(() => codec.acceptWire({ images: [m, m], platforms: [p] }), /twice/);
  assert.throws(() => codec.acceptWire({ images: [m], platforms: [p, p] }), /twice/);
  const many = Array.from({ length: 19 }, (_, i) => e(i + 1));
  assert.throws(() => codec.acceptWire({ images: many.slice(0, 10), platforms: many.slice(10) }), new RegExp(`at most ${codec.MAX_LISTED}`), "nineteen entries");
  assert.equal(codec.acceptWire({ images: many.slice(0, 10), platforms: many.slice(10, 18) }).length, 4 + 13 + 32 * codec.MAX_LISTED, "eighteen entries are the longest form (accept::MAX_LEN)");
  const nine = Array.from({ length: 9 }, (_, i) => b58encode(unhex(e(i + 1))));
  assert.throws(() => codec.acceptWire({ seats: nine }), new RegExp(`at most ${codec.MAX_SEATS} seats`));
  assert.ok(codec.acceptWire({ seats: nine.slice(0, 8) }).length > 0, "eight seats");
  const lists = { seats: [F.lockfile.seats[0]], images: [m], platforms: [p], floors: { maxStatus: 0, minTcbEval: 17, minTcbDate: -5 }, provers: [F.lockfile.payer] };
  const w = codec.acceptWire(lists);
  assert.deepEqual(codec.acceptOf(w, { exact: true }), { ...lists, len: w.length });
  assert.equal(codec.acceptOf(codec.cat(w, Uint8Array.of(0)), { exact: true }), null, "a byte after the lists of an account");
  assert.equal(codec.acceptOf(codec.cat(w, Uint8Array.of(0))).len, w.length, "the lists at the front of instruction data");
  assert.equal(codec.acceptOf(w.subarray(0, w.length - 1)), null, "short");
  const twice = codec.cat(Uint8Array.of(0, 2), unhex(m), unhex(m), Uint8Array.of(1), unhex(p), new Uint8Array(13), Uint8Array.of(0));
  assert.equal(codec.acceptOf(twice), null, "an entry twice");
  assert.equal(codec.acceptOf(codec.cat(Uint8Array.of(0, 0, 0), new Uint8Array(13), Uint8Array.of(0))), null, "no seat and no image");
  assert.equal(codec.acceptOf(codec.cat(Uint8Array.of(0, 1), unhex(m), Uint8Array.of(0), new Uint8Array(13), Uint8Array.of(0))), null, "an image on no platform");
  assert.equal(codec.acceptOf(codec.cat(Uint8Array.of(0, 0, 1), unhex(p), new Uint8Array(13), Uint8Array.of(0))), null, "a platform alone");
  const nineSeats = codec.cat(Uint8Array.of(9), ...Array.from({ length: 9 }, (_, i) => unhex(e(i + 1))), Uint8Array.of(0, 0), new Uint8Array(13), Uint8Array.of(0));
  assert.equal(codec.acceptOf(nineSeats), null, "nine seats");
});

test("an attestation, a flag and an artifact as the programs leave them decode: the seats each entry counted, its OSV reading, the sentry's first and latest readings", async () => {
  const X = F.lockfile;
  const sr = await mod("explorer/sentry.js");
  const a = lf.decodeAttestation({ owner: X.program, data: unhex(X.account) }, X.program, S);
  assert.deepEqual([a.seats, a.images, a.platforms, a.provers, a.floors], [X.seats, X.images, X.platforms, X.provers, { maxStatus: 1, minTcbEval: 17, minTcbDate: 0 }]);
  assert.equal(a.root, X.root);
  assert.deepEqual(a.entries[0].counted, [X.seats[0], b58encode(unhex(X.attested_machine))], "a listed seat as its address, then an attested seat nobody listed as its machine");
  assert.deepEqual([a.entries[0].state, a.entries[1].counted], ["PRESENT", []]);
  // Swept by one OSV batch reading dated 1_796_930_720: nothing listed for the first, an advisory for the second.
  assert.deepEqual(a.entries.map((e) => [e.advisory, e.advisoryDate]), [["NONE", 1_796_930_720], ["LISTED", 1_796_930_720]]);
  assert.deepEqual(lf.advisorySummary(a), { read: 2, listed: 1, oldest: 1_796_930_720 });
  assert.deepEqual([a.failEntry, a.failRequester, a.failReading], [null, null, null]);
  const f = lf.decodeFlag({ owner: X.program, data: unhex(X.flag_account) }, X.program, S);
  assert.deepEqual([f.kind, f.index, f.quorum, f.evidence.map((e) => e.seat)], ["YANKED", 0, 2, [X.attested_seat]]);
  assert.equal(lf.decodeFlag({ owner: X.program, data: unhex(X.flag_account).subarray(0, unhex(X.flag_account).length - 1) }, X.program, S), null, "a length no quorum gives");
  const listed = sr.readingOf(unhex(X.reading_listed), S.sentry);
  const attested = sr.readingOf(unhex(X.reading_attested), S.sentry);
  assert.deepEqual([listed.seat, listed.prover, listed.attested], [X.seats[0], X.prover, null]);
  assert.deepEqual([attested.seat, attested.attested], [X.attested_seat, { image: X.images[0], platform: X.platforms[0], machine: X.attested_machine, status: 0, tcbEval: 17, tcbDate: 1_700_000_000 }]);
  // The artifact of the first entry: both readings, the second yanked and the latest (its slot
  // added, the yank marked on it).
  const d = unhex(X.artifact_account);
  const art = sr.artifactOf(d, S.sentry);
  assert.deepEqual([art.crate, art.version, art.count, art.alarm, art.yanked], [X.entries[0][0], X.entries[0][1], 2, null, true]);
  assert.deepEqual([art.first.seat, art.latest.seat, art.firstYanked.seat], [X.seats[0], X.attested_seat, X.attested_seat]);
  assert.equal(art.first.checksum, X.entries[0][2]);
  const K = S.sentry.consts, A = S.sentry.artifact.fields, at = (n) => A.find((f) => f.name === n).at;
  assert.equal(d.length, K.NAMES + art.crate.length + art.version.length + K.SLOT_LEN, "the latest's slot, and no copy of the yank");
  assert.equal(sr.artifactOf(d.subarray(0, d.length - 1), S.sentry), null, "a length no artifact has");
  assert.equal(sr.artifactOf(codec.cat(d, new Uint8Array(K.ALARM_LEN)), S.sentry), null, "an alarm slot with no alarm raised is no artifact");
  // Read once: the latest is the first; a yank on the first is that reading.
  const once = d.slice(0, d.length - K.SLOT_LEN);
  once[at("LATEST_KEPT")] = 0;
  once[at("FIRST_YANKED")] = K.YANK_FIRST;
  const o = sr.artifactOf(once, S.sentry);
  assert.deepEqual([o.latest, o.firstYanked], [o.first, o.first]);
  once[at("FIRST_YANKED")] = K.YANK_LATEST;
  assert.equal(sr.artifactOf(once, S.sentry), null, "a yank marked on a latest slot that is not there");
  // The sentry's account: its name, keys and lists exactly.
  const s = sr.sentryOf(unhex(X.sentry_account), S.sentry);
  assert.deepEqual([s.name, s.source, s.spkis, s.seats, s.images, s.platforms], ["crates.io", "crates.io", [X.sentry_spki], X.seats, X.images, X.platforms]);
  assert.equal(sr.sentryOf(codec.cat(unhex(X.sentry_account), Uint8Array.of(0)), S.sentry), null, "a byte after the lists");
});

test("a crates.io reading's request template is the sentry's", () => {
  const X = F.lockfile.sentry_template;
  const t = es.getTemplate(`https://crates.io/api/v1/crates/${X.crate}/${X.version}`);
  assert.equal(hex(t.digest), X.crates_io);
});

test("a URL's port other than 443 is in its template's Host, as pqtlsn notarize sends it; the default is not", () => {
  // The bytes of crates/pqtlsn-cli/src/main.rs a_non_default_port_is_in_the_host_header_and_the_seat_accepts_it.
  const req = (host) => `GET /v1/x HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n`;
  const text = (url) => new TextDecoder().decode(es.getTemplate(url).text);
  assert.equal(text("https://api.example:8443/v1/x"), req("api.example:8443"));
  assert.equal(text("https://api.example/v1/x"), req("api.example"));
  assert.equal(text("https://api.example:443/v1/x"), req("api.example"));
  assert.notEqual(hex(es.getTemplate("https://api.example:8443/v1/x").digest), hex(es.getTemplate("https://api.example/v1/x").digest));
  for (const bad of ["https://api.example:0/x", "https://api.example:65536/x", "https://api.example:08443/x", "https://api.example:/x", "https://api.example:8a/x"]) assert.throws(() => es.parseUrl(bad), /not a URL port/, bad);
});

test("an IPv6 literal URL is bracketed in its template's Host and named bare, as pqtlsn notarize does", () => {
  // crates/pqtlsn-cli/src/notarize.rs an_ipv6_literal_url_is_bracketed_in_the_host_header.
  const req = (host) => `GET /v1/x HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n`;
  const text = (url) => new TextDecoder().decode(es.getTemplate(url).text);
  assert.equal(text("https://[2001:db8::1]/v1/x"), req("[2001:db8::1]"));
  assert.equal(text("https://[2001:DB8:0:0::1]:8443/v1/x"), req("[2001:db8::1]:8443"));
  assert.equal(text("https://[::1]:443/v1/x"), req("[::1]"));
  assert.equal(es.parseUrl("https://[2001:db8::1]:8443/v1/x").host, "2001:db8::1");
  // Rust's Ipv6Addr spelling: the first longest zero run, a lone zero group kept, IPv4-mapped dotted.
  for (const [a, want] of [["::", "::"], ["0:0:0:0:0:0:0:1", "::1"], ["1:0:0:2:0:0:0:3", "1:0:0:2::3"], ["1:0:0:2:0:0:3:4", "1::2:0:0:3:4"],
    ["1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7"], ["::ffff:1.2.3.4", "::ffff:1.2.3.4"], ["::FFFF:0102:0304", "::ffff:1.2.3.4"], ["64:ff9b::1.2.3.4", "64:ff9b::102:304"]]) {
    assert.equal(es.ipv6(a), want, a);
  }
  for (const bad of ["https://2001:db8::1/x", "https://[2001:db8::1/x", "https://[2001:db8::1]x/x", "https://[fe80::1%25eth0]/x", "https://[not:an:ip]/x", "https://[]/x", "https://[1::2::3]/x", "https://[1:2:3:4:5:6:7:8:9]/x"]) {
    assert.throws(() => es.parseUrl(bad), /not a URL host/, bad);
  }
  for (const bad of ["https://[::1]:0/x", "https://[::1]:65536/x", "https://[::1]:/x"]) assert.throws(() => es.parseUrl(bad), /not a URL port/, bad);
});

test("the escrow's Propose, its terms hash and its other instructions are the Rust client's", async () => {
  const X = F.escrow;
  const eix = new es.EscrowIx({ program: X.program, mint: F.mint, pda });
  assert.equal(hex(es.encodeQuery(L, { pointer: "/properties/precipitationLast6Hours/value", type: "number", contentType: "application/geo+json" })), X.query_number);
  assert.equal(hex(es.encodeQuery(L, { pointer: "/a/0/b-c", type: "string", maxBody: 4096, requireDate: true })), X.query_string);
  const keys = [unhex(X.keys.slice(0, 64)), unhex(X.keys.slice(64))];
  // The weather refund's terms: released if the 6-hour precipitation is above 2.5 mm.
  const p = { payee: X.payee, id: 77n, amount: 40_000_000n, payeeDeposit: 6_000_000n, notBefore: 1_796_946_780, deadline: 1_797_205_980, acceptBy: 1_796_900_000,
    maxSkewS: 600, condition: es.CONDITIONS.gt, q: 1, nNeutral: 2, ownSeat: true, nameOnly: false, keys, valueKind: es.TYPES.number, target: "2.5", queryIndex: 0,
    template: unhex(X.template), name: "api.weather.gov", query: unhex(X.query_number),
    images: [X.neutral_image], platforms: [X.neutral_platform], floors: { maxStatus: 0, minTcbEval: 17, minTcbDate: 1_700_000_000 }, provers: [X.neutral_prover] };
  const tok = async (owner) => (await pda([b58decode(owner), b58decode("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"), b58decode(F.mint)], "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"))[0];
  const payerToken = await tok(X.payer), payeeToken = await tok(X.payee);
  assert.deepEqual(asJson(await eix.propose(X.payer, payerToken, X.seats, p)), X.propose);
  // A pure payment naming no seat of the payer's: one neutral seat, nothing else listed.
  const bare = { ...p, id: 78n, payeeDeposit: 0n, ownSeat: false, nNeutral: 1, images: [], platforms: [], provers: [] };
  assert.deepEqual(asJson(await eix.propose(X.payer, payerToken, X.seats.slice(1, 2), bare)), X.propose_bare);
  const pay = await eix.payment(X.payer, X.payee, 77n);
  assert.equal(b58encode(pay), X.payment_address);
  assert.equal(b58encode(await eix.payment(X.payer, X.payee, 78n)), X.bare_address);
  assert.equal(b58encode(await eix.vault(pay)), X.vault);
  // The payment the program writes from these terms, read back: its terms hash, recomputed here.
  const d = unhex(X.payment_account);
  const b = es.decodePayment({ owner: X.program, data: d }, X.program, S);
  assert.equal(es.decodePayment({ owner: X.program, data: d.subarray(0, d.length - 1) }, X.program, S), null, "a byte short");
  assert.equal(es.paymentLen(S, p), d.length, "the page sizes the payment as the program does");
  assert.equal(es.decodePayment({ owner: X.program, data: codec.cat(d, Uint8Array.of(0)) }, X.program, S), null, "a byte over");
  assert.equal(hex(b.termsHashComputed), X.terms_hash);
  assert.equal(hex(b.topicId), X.topic_id);
  assert.deepEqual([b.payer, b.payee, b.amount, b.payeeDeposit, b.condition, b.target, b.name, b.seat, b.neutral], [X.payer, X.payee, 40_000_000n, 6_000_000n, es.CONDITIONS.gt, "2.5", "api.weather.gov", X.seats[0], X.seats.slice(1)]);
  assert.deepEqual([b.notBefore, b.deadline, b.acceptBy, b.maxSkewS, b.refundAfter, b.state, b.row], [1_796_946_780, 1_797_205_980, 1_796_900_000, 600, 1_797_205_980 + 600, "PROPOSED", 0xff]);
  assert.deepEqual([b.images, b.platforms, b.floors, b.provers], [[X.neutral_image], [X.neutral_platform], { maxStatus: 0, minTcbEval: 17, minTcbDate: 1_700_000_000 }, [X.neutral_prover]]);
  assert.deepEqual([b.evidence, b.attested, es.releasedRow(b)], [[], [], null]);
  const rq = es.readQuery(L, b.query);
  assert.deepEqual(rq.segs.map(es.segWords), ['key "properties"', 'key "precipitationLast6Hours"', 'key "value"']);
  assert.deepEqual([rq.type, rq.contentType, rq.maxBody, rq.requireDate], ["number", "application/geo+json", 65536, true]);
  assert.equal(es.acceptRefusal(L, b), null, "the pool prover asks a geo+json query exactly");
  assert.match(es.bridgeRefusal(L, b), /the content type "application\/geo\+json"/, "the bridge asks application/json only");
  // The bare payment: no seat of the payer's, index 0 names nothing.
  const k = es.decodePayment({ owner: X.program, data: unhex(X.bare_account) }, X.program, S);
  assert.deepEqual([k.seat, k.neutral, k.payeeDeposit, k.images, es.seatAt(k, 0), es.seatAt(k, 1), es.seatAt(k, 0xff)], [null, X.seats.slice(1, 2), 0n, [], null, X.seats[1], "an attested seat"]);
  assert.equal(es.paymentLen(S, bare), unhex(X.bare_account).length);
  const th = unhex(X.terms_hash);
  assert.deepEqual(asJson(await eix.accept(X.payee, pay, payeeToken, th)), X.accept);
  assert.deepEqual(asJson(eix.submit(X.payee, pay, b58decode(X.submit.keys[2][0]))), X.submit);
  assert.deepEqual(asJson(await eix.concede(X.payer, pay, payeeToken)), X.release);
  assert.deepEqual(asJson(await eix.concede(X.payee, pay, payerToken)), X.refund);
  assert.deepEqual(asJson(await eix.settle(X.payee, pay, payeeToken)), X.settle);
  assert.deepEqual(asJson(await eix.cancel(X.payee, pay, payerToken, X.payer)), X.cancel);
  assert.deepEqual(asJson(await eix.close(X.payee, pay, payerToken, X.payer)), X.close);
  assert.deepEqual((await eix.settleAndClose(X.payee, pay, payeeToken, payerToken, X.payer)).map(asJson), X.settle_and_close);
});

test("a reading meets the condition as pqtlsn_escrow::meets reads it, and readings release as released() counts them", () => {
  const X = F.escrow;
  const b = es.decodePayment({ owner: X.program, data: unhex(X.payment_account) }, X.program, S);
  const r = (value, kind = es.TYPES.number) => ({ code: 0, kind, value: utf8(value) });
  assert.equal(es.meets(b, r("3.3")), true, "3.3 mm > 2.5");
  assert.equal(es.meets(b, r("2.5")), false, "not above");
  assert.equal(es.meets(b, r("2.50000000000000001")), true, "exactly, at scale 18");
  assert.equal(es.meets(b, r("null", es.TYPES.null)), null, "a null: nothing reported");
  assert.equal(es.meets(b, r("3e0")), null, "a number the condition cannot read");
  assert.equal(es.meets(b, { ...r("3.3"), code: 1 }), null, "no value");
  const yanked = { ...b, condition: es.CONDITIONS.eq, valueKind: es.TYPES.bool, target: "false" };
  assert.deepEqual([es.meets(yanked, r("false", es.TYPES.bool)), es.meets(yanked, r("true", es.TYPES.bool))], [true, false]);
  assert.equal(es.decimalE18("-1.5"), -1_500_000_000_000_000_000n);
  // The payer's own seat releases alone; neutral seats (listed and attested) by q.
  assert.equal(es.releasedRow({ ...b, evidence: [0], q: 3 }), 1);
  assert.equal(es.releasedRow({ ...b, evidence: [1], attested: ["aa"], q: 2 }), 2);
  assert.equal(es.releasedRow({ ...b, evidence: [2], q: 2 }), null);
});

test("the escrow page's default fees are the Rust client's, by the stock floors", () => {
  assert.ok(F.pool.default_fees.length > 0);
  for (const [n, checked, seat, prover, requests, maxRecords, maxBytes, suite] of F.pool.default_fees) {
    assert.deepEqual(es.defaultFees(L, n, checked, { requests, maxRecords, maxBytes, suite }), { seat: BigInt(seat), prover: BigInt(prover) }, `${n} B, checked ${checked}, ${requests} requests, limits ${maxRecords} / ${maxBytes}, suite ${suite}`);
  }
  // The page's own requests declare the default limits (layouts.json's), which the session floor
  // covers; one that declares none is priced as the largest.
  const C = L.request_consts;
  const [n, checked, seat, prover] = F.pool.default_fees.find(([, c, , , r, rec, by, s]) => c && r === 1 && rec === C.DEFAULT_RESPONSE_RECORDS && by === C.DEFAULT_RESPONSE_BYTES && s === C.SUITE_AES_128_GCM);
  assert.deepEqual(es.defaultFees(L, n, checked), { seat: BigInt(seat), prover: BigInt(prover) });
  const [, , seatNone] = F.pool.default_fees.find(([m, c, , , r, rec, by, s]) => m === n && c && r === 1 && rec === 0 && by === 0 && s === C.SUITE_AES_128_GCM);
  // A checked request declaring ChaCha20-Poly1305 is priced above the same one declaring AES-128-GCM.
  const [, , seatChaCha] = F.pool.default_fees.find(([m, c, , , r, rec, by, s]) => m === n && c && r === 1 && rec === C.DEFAULT_RESPONSE_RECORDS && by === C.DEFAULT_RESPONSE_BYTES && s === C.SUITE_CHACHA20_POLY1305);
  assert.ok(BigInt(seatChaCha) > BigInt(seat), "the check under ChaCha20-Poly1305 costs more");
  assert.ok(BigInt(seatNone) > BigInt(seat), "the largest limits cost more than the default ones");
});

test("a pool request asking a payment's question is the Rust client's, at the default response limits or declared ones", async () => {
  const X = F.pool;
  const reqTok = (await pda([b58decode(X.requester), b58decode("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"), b58decode(F.mint)], "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"))[0];
  const c = { nonce: 123456789n, proverFee: 5n, seatFee: 6n, deadlineSlot: 999999n, check: X.check, provers: X.provers, spki: new Uint8Array(32).fill(0x33), name: "api.kraken.com",
    templateBytes: Uint8Array.of(0, 0, 0, 1, 0x58, 0, 0, 0, 0), url: X.url, query: unhex(F.escrow.query_number) };
  const ctx = { L, pda, program: X.program, mint: b58decode(F.mint), builderToken: b58decode(X.builder_token) };
  const seats = X.seats.map(b58decode);
  assert.ok(seats.length > 1, "the fixture lists several seats");
  const { ix, request, escrow, template } = await es.poolRequestIx(ctx, b58decode(X.requester), reqTok, seats, c);
  assert.deepEqual(asJson(ix), X.create_request);
  // Its template's upload first, the request last: one transaction when it all fits, and the
  // CreateRequest alone after the writes when it does not.
  const tb = unhex(X.template_bytes);
  assert.equal(hex(tb), hex(c.templateBytes), "the fixture's template is the one the request names");
  const up = es.poolRequestTxs(ctx, b58decode(X.requester), request, tb, BigInt(X.template_rent), [], ix, () => true);
  assert.equal(b58encode(up.buffer), b58encode(template), "the template buffer CreateRequest takes is the one written");
  assert.equal(b58encode(template), X.template_buffer);
  assert.equal(es.DEADLINE_SLOTS, BigInt(X.deadline_slots), "the escrow page's pool request gets the client's default deadline");
  assert.deepEqual(up.txs.map((t) => t.map(asJson)), [[...X.create_template, X.write_template, X.create_request]]);
  const tight = es.poolRequestTxs(ctx, b58decode(X.requester), request, tb, BigInt(X.template_rent), [], ix, (ixs) => !ixs.includes(ix) && ixs.length <= 3);
  assert.deepEqual(tight.txs.map((t) => t.map(asJson)), [[...X.create_template, X.write_template], [X.create_request]]);
  // A longer template is written in as many pieces as the transactions carry, tiling it.
  const long = new Uint8Array(2500).map((_, i) => i & 255);
  const parts = es.poolRequestTxs(ctx, b58decode(X.requester), request, long, 1n, [], ix, (ixs) => ixs.reduce((n, x) => n + x.data.length, 0) <= 1000).txs;
  const writes = parts.flat().filter((x) => x.data[0] === L.tags.WRITE);
  assert.deepEqual(writes.map((x) => codec.uint(x.data, 1, 4)), writes.reduce((o, x, i) => [...o, i ? o[i - 1] + writes[i - 1].data.length - 5 : 0], []), "each write starts where the last ended");
  assert.equal(writes.reduce((n, x) => n + x.data.length - 5, 0), long.length);
  assert.equal(hex(codec.cat(...writes.map((x) => x.data.subarray(5)))), hex(long));
  assert.ok(parts.at(-1).includes(ix), "CreateRequest last");
  assert.deepEqual(asJson(es.closeTemplateIx(ctx, b58decode(X.requester), request, template)), X.close_template);
  assert.deepEqual(asJson(await es.reopenIx(ctx, request, b58decode(F.pool.finish.prover_token))), X.reopen);
  await assert.rejects(es.poolRequestIx(ctx, b58decode(X.requester), reqTok, [], c), /1 to \d+ seats/, "a request lists a seat");
  await assert.rejects(es.poolRequestIx(ctx, b58decode(X.requester), reqTok, [seats[0], seats[0]], c), /no two the same/);
  await assert.rejects(es.poolRequestIx(ctx, b58decode(X.requester), reqTok, Array(L.request_consts.MAX_SEATS + 1).fill(0).map((_, i) => new Uint8Array(32).fill(i + 1)), c), /1 to \d+ seats/);
  // The provers it lists, refused before signing as the program refuses them (NOT_NAMED).
  assert.ok(X.provers.length > 1, "the fixture lists several provers");
  const lists = (provers) => es.poolRequestIx(ctx, b58decode(X.requester), reqTok, seats, { ...c, provers });
  await assert.rejects(lists(Array(L.request_consts.MAX_PROVERS + 1).fill(0).map((_, i) => new Uint8Array(32).fill(i + 1))), /0 to \d+ provers/, "more than MAX_PROVERS");
  await assert.rejects(lists([X.provers[0], X.provers[0]]), /no two the same/);
  await assert.rejects(lists([X.provers[0], new Uint8Array(32)]), /none zero/);
  // None listed: the count byte is 0 and the keys' bytes are gone, the data otherwise the same.
  const open = (await lists([])).ix.data, at = L.create_request_data.fields.find((f) => f.name === "n_provers").at;
  assert.equal(ix.data[at], X.provers.length);
  assert.equal(hex(open), hex(codec.cat(ix.data.subarray(0, at), Uint8Array.of(0), ix.data.subarray(at + 1 + 32 * X.provers.length))));
  assert.equal(b58encode(request), X.request);
  assert.equal(b58encode(escrow), X.escrow);
  // Declared limits: those two fields, the rest the same bytes; undeclared, the default ones.
  const big = (await es.poolRequestIx(ctx, b58decode(X.requester), reqTok, seats, { ...c, maxRecords: 12, maxBytes: 16384 })).ix.data;
  const fat = (n) => L.create_request_data.fields.find((f) => f.name === n).at;
  const [rAt, bAt] = [fat("max_response_records"), fat("max_response_bytes")];
  assert.deepEqual([codec.uint(big, rAt, 2), codec.uint(big, bAt, 4)], [12, 16384]);
  assert.deepEqual([codec.uint(ix.data, rAt, 2), codec.uint(ix.data, bAt, 4)], [L.request_consts.DEFAULT_RESPONSE_RECORDS, L.request_consts.DEFAULT_RESPONSE_BYTES]);
  assert.equal(hex(codec.cat(big.subarray(0, rAt), big.subarray(bAt + 4))), hex(codec.cat(ix.data.subarray(0, rAt), ix.data.subarray(bAt + 4))));
});

// Review F2 and F10: the query a payment signs is typed (a key and an index are different segments)
// and has terms beyond its path. What the page shows and what it proves must be those bytes.
test("a key holding '/' or digits is shown as one key; the pool route asks any query, the bridge only what a pointer gives back", async () => {
  const T = F.escrow.query_typed;
  const segs = (k) => es.readQuery(L, unhex(T[k])).segs.map(es.segWords);
  assert.deepEqual(segs("key_slash"), ['key "a/b"']);
  assert.deepEqual(segs("nested_a_b"), ['key "a"', 'key "b"']);
  assert.deepEqual(segs("key_zero"), ['key "0"']);
  assert.deepEqual(segs("index_zero"), ["index 0"]);
  assert.deepEqual(segs("mixed"), ['key "data"', "index 0", 'key "0"', 'key "x/y"']);
  // The bridge sends a pointer and a type: only the queries that text gives back exactly.
  assert.deepEqual(es.nativeQuery(L, unhex(T.nested_a_b)), { pointer: "/a/b", type: "number" });
  assert.deepEqual(es.nativeQuery(L, unhex(T.index_zero)), { pointer: "/0", type: "number" });
  for (const k of ["key_slash", "key_zero", "mixed"]) assert.equal(es.nativeQuery(L, unhex(T[k])), null, k);
  assert.equal(es.nativeQuery(L, unhex(F.escrow.query_string)), null, "a 4096-byte limit: not the bridge's defaults");
  // A query with the CLI's defaults (Date required) is one the bridge asks; one without the Date
  // rule is not (the bridge requires it), nor one of another content type.
  assert.deepEqual(es.nativeQuery(L, es.encodeQuery(L, { pointer: "/result/unixtime" })), { pointer: "/result/unixtime", type: "number" });
  assert.equal(es.nativeQuery(L, unhex(F.escrow.query_number)), null, "application/geo+json: not the bridge's defaults");
  const noDate = es.encodeQuery(L, { pointer: "/a/b", requireDate: false });
  assert.equal(es.nativeQuery(L, noDate), null);
  // A payment asking each of those: the pool route asks every one exactly (Accept is offered), the
  // bridge only the pointer queries, with the reason; a later query index neither.
  const payment = (query, queryIndex = 0) => {
    const d = unhex(F.escrow.payment_account);
    const f = (n) => S.escrow.payment.fields.find((x) => x.name === n).at;
    d.set(query, f("QUERY"));
    d[f("QUERY_INDEX")] = queryIndex;
    return es.decodePayment({ owner: "escrow", data: d }, "escrow", S);
  };
  for (const q of [unhex(T.nested_a_b), unhex(T.key_slash), unhex(T.key_zero), unhex(F.escrow.query_string), noDate]) assert.equal(es.acceptRefusal(L, payment(q)), null);
  assert.equal(es.bridgeRefusal(L, payment(unhex(T.nested_a_b))), null);
  assert.match(es.bridgeRefusal(L, payment(unhex(T.key_slash))), /a key holding '\/' or only digits/);
  assert.match(es.bridgeRefusal(L, payment(unhex(T.key_zero))), /a key holding '\/' or only digits/);
  assert.match(es.bridgeRefusal(L, payment(unhex(F.escrow.query_string))), /a body limit of 4096 bytes/);
  assert.match(es.bridgeRefusal(L, payment(noDate)), /no server Date required/);
  assert.match(es.acceptRefusal(L, payment(unhex(T.nested_a_b), 1)), /query 1 of a request/);
  assert.match(es.bridgeRefusal(L, payment(unhex(T.nested_a_b), 1)), /query 1 of a request/);
  // The page never proposes what the base program would refuse.
  for (const k of ['a"b', "a\\b", "a\u0001b"]) assert.throws(() => es.encodeQuery(L, { pointer: `/${k}` }), /quote, a backslash or a control/, k);
  assert.throws(() => es.encodeQuery(L, { pointer: "/a", contentType: "application/json; charset=utf-8" }), /content type/);
});

test("integers are encoded at their width or refused, never truncated", () => {
  assert.deepEqual([...codec.le(258, 2)], [2, 1]);
  assert.deepEqual([...codec.le((1n << 64n) - 1n, 8)], Array(8).fill(255));
  for (const bad of [-1, 1n << 64n, 1.5, "x"]) assert.throws(() => codec.le(bad, 8), undefined, String(bad));
  assert.throws(() => codec.le(65536, 2));
});

test("the escrow page's Settle and close of a request are the Rust client's", async () => {
  const X = F.pool, Y = X.finish;
  const ctx = { L, pda, program: X.program, mint: b58decode(F.mint) };
  const req = b58decode(X.request);
  const reqTok = (await pda([b58decode(X.requester), b58decode("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"), b58decode(F.mint)], "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"))[0];
  assert.deepEqual(asJson(await es.settleIx(ctx, req, b58decode(X.seat), b58decode(Y.prover_token), reqTok, b58decode(Y.owner_token), b58decode(Y.builder_token))), Y.settle);
  // The fixture's settled request is a pool request (MODE 0): its CloseRequest takes its template buffer.
  const head = { BUFFER_LEN: 5, BUFFER: b58decode(Y.buffer), SUBMITTER: b58decode(Y.submitter), REQUESTER: b58decode(X.requester), PAYER: b58decode(Y.payer), MODE: L.modes.POOL };
  assert.deepEqual((await es.closeSettledIxs(ctx, b58decode(X.requester), req, head, reqTok)).map(asJson), Y.close_by_requester);
  assert.deepEqual((await es.closeSettledIxs(ctx, b58decode(Y.stranger), req, head, reqTok)).map(asJson), Y.close_by_stranger);
  const self = (await es.closeSettledIxs(ctx, b58decode(X.requester), req, { ...head, MODE: L.modes.SELF }, reqTok)).map(asJson);
  assert.deepEqual(self.at(-1).keys, Y.close_by_requester.at(-1).keys.slice(0, -1), "a self request has no template buffer to close");
});
