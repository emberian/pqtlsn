// The lockfile attestation (sol/lockfile, docs/LOCKFILE_ATTESTATION.md) for the watchtower page:
// a program's dependency closure in a Cargo.lock as sol/client/src/closure.rs computes it, the
// entries digest, the instructions the CLI's `attest` sends, and the accounts decoded by
// layouts-sol.json (printed by the program crates' own constants:
// sol/client/examples/explorer_layouts.rs). No offset is written here. Every builder and the
// closure are checked against the Rust client (test/encode.test.mjs, fixtures from
// sol/client/examples/apps_fixtures.rs).

import { decode, owned, ascii, b58encode, hex, unhex, utf8, cat, key, le, uint, addressOrNone as addr } from "../explorer/codec.js";
import { keccak256, sha256 } from "../explorer/crypto.js";
import { readingOf } from "../explorer/sentry.js";
import { meta, createAtaIx, SYSTEM, TOKEN_2022, UPGRADEABLE_LOADER } from "../solana.js";

export const CRATES_IO_SOURCES = ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"];
const MAX_CRATE = 64, MAX_VERSION = 64;
/** `pqtlsn_lockfile_attestation::layout::MAX_ROOT`: the longest root package name. */
const MAX_ROOT = 64;

/** pqtlsn_registry_sentry::valid_crate / valid_version. */
export const validCrate = (c) => c.length > 0 && c.length <= MAX_CRATE && /^[A-Za-z][A-Za-z0-9_-]*$/.test(c);
export const validVersion = (v) => v.length > 0 && v.length <= MAX_VERSION && /^[A-Za-z0-9.+-]+$/.test(v);

const cmpBytes = (a, b) => {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
};

// --- a program's dependency closure (sol/client/src/closure.rs, line for line) -------------------
//
// The lockfile records, for each package, the packages its `dependencies` name, with no kind. For a
// registry package those are its normal and build dependencies; for a path package they also hold
// its dev-dependencies, which its manifest tells apart. The closure walks from the root path package
// over all edges but a path package's dev-only ones.

/** Rust's `char::is_whitespace` (Unicode White_Space): `str::trim` and `trim_start` trim it. */
const RUST_WS = "[\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]";
const TRIM = new RegExp(`^${RUST_WS}+|${RUST_WS}+$`, "g"), TRIM_START = new RegExp(`^${RUST_WS}+`);
const trim = (s) => s.replace(TRIM, ""), trimStart = (s) => s.replace(TRIM_START, "");
const bytesOrder = (a, b) => cmpBytes(utf8(a), utf8(b));

/** `key = "value"` (`closure::value`). */
function value(line, key) {
  if (!line.startsWith(key)) return null;
  const rest = trimStart(line.slice(key.length));
  if (!rest.startsWith("=")) return null;
  const v = trim(rest.slice(1));
  return v.length >= 2 && v.startsWith('"') && v.endsWith('"') ? v.slice(1, -1) : null;
}

/** The strings of one line of a `dependencies` array, into `deps`; true once the array closes
 *  (`closure::array_line`). */
function arrayLine(rest, deps) {
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i];
    if (c === " " || c === "\t" || c === ",") continue;
    if (c === "#") return false;
    if (c === "]") {
      const tail = trim(rest.slice(i + 1));
      if (tail === "" || tail.startsWith("#")) return true;
      throw new Error(`text after a dependencies array: ${tail}`);
    }
    if (c === '"') {
      const end = rest.indexOf('"', i + 1);
      if (end < 0) throw new Error(`an unterminated dependency string: ${rest}`);
      const s = rest.slice(i + 1, end);
      if (s.includes("\\")) throw new Error(`an escape in a dependency string: ${s}`);
      deps.push(s);
      i = end;
      continue;
    }
    throw new Error(`not a dependency string: ${rest}`);
  }
  return false;
}

/** The `[[package]]` tables of a lockfile with their `dependencies` arrays (`closure::packages`):
 *  `[{ name, version, source, checksum, deps }]`, source and checksum undefined when absent. */
export function lockPackages(text) {
  const pkgs = [];
  let inPkg = false, inArray = false;
  // Rust's str::lines: split on \n, a trailing \r dropped; trim() then removes the rest.
  for (const raw of text.split("\n")) {
    const line = trim(raw);
    if (inArray) {
      if (line.startsWith("[")) throw new Error(`a table header inside a dependencies array: ${line}`);
      inArray = !arrayLine(line, pkgs[pkgs.length - 1].deps);
      continue;
    }
    if (line.startsWith("[")) {
      inPkg = line === "[[package]]";
      if (inPkg) pkgs.push({ deps: [] });
      continue;
    }
    if (!inPkg) continue;
    const p = pkgs[pkgs.length - 1];
    if (line.startsWith("dependencies") && trimStart(line.slice(12)).startsWith("=")) {
      const rest = trimStart(trimStart(line.slice(12)).slice(1));
      if (!rest.startsWith("[")) throw new Error(`dependencies is not an array: ${line}`);
      inArray = !arrayLine(rest.slice(1), p.deps);
      continue;
    }
    for (const k of ["name", "version", "source", "checksum"]) {
      const v = value(line, k);
      if (v != null) p[k] = v;
    }
  }
  if (inArray) throw new Error("an unterminated dependencies array");
  for (const p of pkgs) {
    if (p.name == null) throw new Error("a [[package]] with no name");
    if (p.version == null) throw new Error(`${p.name}: a [[package]] with no version`);
  }
  return pkgs;
}

const isCratesIo = (p) => p.source != null && CRATES_IO_SOURCES.includes(p.source);

/** The one package a dependency string (`name`, `name version` or `name version (source)`) names
 *  (`closure::resolve`): its index. */
function resolve(pkgs, byName, dep) {
  const q = JSON.stringify(dep);
  const at = dep.indexOf(" (");
  let head = dep, source = null;
  if (at >= 0) {
    head = dep.slice(0, at);
    const s = dep.slice(at + 2);
    if (!s.endsWith(")")) throw new Error(`dependency ${q}: an unclosed source`);
    source = s.slice(0, -1);
  }
  const words = head.split(" ");
  const name = words[0];
  if (!name) throw new Error(`dependency ${q}: no name`);
  const version = words[1];
  if (words.length > 2 || version === "") throw new Error(`dependency ${q}: not \`name\`, \`name version\` or \`name version (source)\``);
  const found = (byName.get(name) || []).filter((i) => (version === undefined || pkgs[i].version === version) && (source === null || pkgs[i].source === source));
  if (found.length === 1) return found[0];
  throw new Error(found.length ? `dependency ${q} names ${found.length} packages of the lockfile` : `dependency ${q} names no package of the lockfile`);
}

/** The lockfile's path packages (no source), sorted: the candidates for the root
 *  (`closure::path_packages`). Empty for a lockfile that does not read. */
export function pathPackages(text) {
  let pkgs;
  try { pkgs = lockPackages(text); } catch { return []; }
  return [...new Set(pkgs.filter((p) => p.source == null).map((p) => p.name))].sort(bytesOrder);
}

// --- the TOML of a Cargo.toml, as far as the closure reads it --------------------------------------
//
// What `closure::dev_only` takes from a manifest (through the toml crate): `package.name`, and the
// keys of the dependency tables at the top and under `target.<cfg>`, each with the `package` it
// renames, in any TOML form (a `[dependencies]` table, `[dependencies.x]`, dotted keys, inline
// tables). Every statement is scanned so that nothing inside a string or an array is taken for a
// table header; values other than strings are skipped, not kept.

const BARE = /[A-Za-z0-9_-]+/y, SCALAR = /[A-Za-z0-9_:.+-]+/y, TIME = / [0-9][0-9:.+Z-]*/y;

/** Every key path a manifest assigns, in order: `[{ path, str }]` (`str` a string value, else
 *  undefined), with `table: true` for a table header or an inline table. Throws on TOML it cannot
 *  read. */
export function tomlPaths(text) {
  const out = [], n = text.length;
  let i = text.startsWith("﻿") ? 1 : 0, table = [];
  const fail = (m) => { throw new Error(`line ${text.slice(0, i).split("\n").length}: ${m}`); };
  const ws = () => { while (text[i] === " " || text[i] === "\t") i++; };
  const comment = () => { if (text[i] === "#") while (i < n && text[i] !== "\n") i++; };
  const blank = () => { for (;;) { ws(); comment(); if (text[i] === "\n" || (text[i] === "\r" && text[i + 1] === "\n")) i += text[i] === "\r" ? 2 : 1; else return; } };
  const ESC = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", e: "\x1b", '"': '"', "\\": "\\" };
  const escape = () => {
    const c = text[i++];
    if (c in ESC) return ESC[c];
    const len = { x: 2, u: 4, U: 8 }[c];
    const h = len ? text.slice(i, i + len) : "";
    if (!len || !new RegExp(`^[0-9a-fA-F]{${len}}$`).test(h)) fail("a bad escape in a string");
    i += len;
    return String.fromCodePoint(parseInt(h, 16));
  };
  const basic = () => {
    let s = "";
    for (i++; ; ) {
      if (i >= n || text[i] === "\n") fail("an unterminated string");
      const c = text[i++];
      if (c === '"') return s;
      s += c === "\\" ? escape() : c;
    }
  };
  const literal = () => {
    const end = text.indexOf("'", i + 1);
    if (end < 0 || text.slice(i + 1, end).includes("\n")) fail("an unterminated string");
    const s = text.slice(i + 1, end);
    i = end + 1;
    return s;
  };
  // A multi-line string: skipped (no name the closure reads is one), escapes honoured.
  const multi = (q) => {
    for (i += 3; ; ) {
      if (i >= n) fail("an unterminated multi-line string");
      if (q === '"' && text[i] === "\\") { i += 2; continue; }
      if (text.startsWith(q.repeat(3), i)) {
        i += 3;
        for (let k = 0; k < 2 && text[i] === q; k++) i++;
        return;
      }
      i++;
    }
  };
  const key = () => {
    const parts = [];
    for (;;) {
      ws();
      if (text[i] === '"') parts.push(basic());
      else if (text[i] === "'") parts.push(literal());
      else {
        BARE.lastIndex = i;
        const m = BARE.exec(text);
        if (!m) fail("a key expected");
        parts.push(m[0]);
        i += m[0].length;
      }
      ws();
      if (text[i] !== ".") return parts;
      i++;
    }
  };
  // One value at `path` (null inside an array: its elements are no keys).
  const val = (path) => {
    const c = text[i];
    if (text.startsWith('"""', i) || text.startsWith("'''", i)) { multi(c); if (path) out.push({ path }); return; }
    if (c === '"' || c === "'") { const s = c === '"' ? basic() : literal(); if (path) out.push({ path, str: s }); return; }
    if (c === "[") {
      for (i++; ; ) {
        blank();
        if (text[i] === "]") { i++; break; }
        val(null);
        blank();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; break; }
        fail("an array wants , or ]");
      }
      if (path) out.push({ path });
      return;
    }
    if (c === "{") {
      if (path) out.push({ path, table: true });
      for (i++; ; ) {
        blank();
        if (text[i] === "}") { i++; break; }
        const k = key();
        if (text[i] !== "=") fail("= expected in an inline table");
        i++;
        ws();
        val(path && [...path, ...k]);
        blank();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; break; }
        fail("an inline table wants , or }");
      }
      return;
    }
    SCALAR.lastIndex = i;
    const m = SCALAR.exec(text);
    if (!m) fail("a value expected");
    i += m[0].length;
    if (/^\d{4}-\d{2}-\d{2}$/.test(m[0])) { TIME.lastIndex = i; const t = TIME.exec(text); if (t) i += t[0].length; }
    if (path) out.push({ path });
  };
  for (;;) {
    blank();
    if (i >= n) return out;
    if (text.startsWith("[[", i)) {
      i += 2;
      table = key();
      if (!text.startsWith("]]", i)) fail("]] expected");
      i += 2;
      out.push({ path: table, table: true });
    } else if (text[i] === "[") {
      i++;
      table = key();
      if (text[i] !== "]") fail("] expected");
      i++;
      out.push({ path: table, table: true });
    } else {
      const k = key();
      if (text[i] !== "=") fail("= expected");
      i++;
      ws();
      val([...table, ...k]);
    }
    ws();
    comment();
    if (i < n && text[i] !== "\n" && !text.startsWith("\r\n", i)) fail("text after a statement");
  }
}

const samePath = (a, b) => a.length === b.length && a.every((x, k) => x === b[k]);

/** The `[package] name` of a manifest's text, or null if it has none. Throws on TOML it cannot read. */
export function manifestName(text) {
  const p = tomlPaths(text).find((x) => samePath(x.path, ["package", "name"]));
  return p?.str ?? null;
}

const KEPT = ["dependencies", "build-dependencies", "build_dependencies"], DEV = ["dev-dependencies", "dev_dependencies"];

/** The names `name`'s manifest lists as dev-dependencies and not as normal or build dependencies,
 *  in any target table (`closure::dev_only`). */
export function devOnly(name, text) {
  let paths;
  try { paths = tomlPaths(text); } catch (e) { throw new Error(`${name}'s Cargo.toml: ${e.message}`); }
  const named = paths.find((x) => samePath(x.path, ["package", "name"]))?.str;
  if (named !== name) throw new Error(`the Cargo.toml supplied for ${name} is ${named ?? "no package"}'s`);
  const deps = new Map();
  for (const { path, str, table } of paths) {
    if (path[0] === "target" && path.length <= 2 && !table) throw new Error(`${name}'s Cargo.toml: ${path.join(".")} is not a table`);
    const at = [...KEPT, ...DEV].includes(path[0]) ? 0 : path[0] === "target" && [...KEPT, ...DEV].includes(path[2]) ? 2 : -1;
    if (at < 0 || path.length <= at) continue;
    if (path.length === at + 1) {
      if (!table) throw new Error(`${name}'s Cargo.toml: ${path[at]} is not a table`);
      continue;
    }
    const id = JSON.stringify(path.slice(0, at + 2));
    const d = deps.get(id) || { kind: path[at], key: path[at + 1], real: null };
    if (path.length === at + 3 && path[at + 2] === "package" && str !== undefined) d.real = str;
    deps.set(id, d);
  }
  const kept = new Set(), dev = new Set();
  for (const d of deps.values()) (KEPT.includes(d.kind) ? kept : dev).add(d.real ?? d.key);
  return new Set([...dev].filter((x) => !kept.has(x)));
}

/** The closure of `root` (a path package of the lockfile `text`, by name) over normal and build
 *  dependencies (`closure::closure`), path packages' dev-only edges dropped by their manifests
 *  (`manifests`: a Map or object, package name to Cargo.toml text): `{ entries: [{crate, version,
 *  checksum}], others: [[name, version, source]], paths, unread, lockfileEntries }`, entries sorted
 *  by (crate, version) bytes and deduplicated; `unread` the reached path packages whose manifest
 *  was not given (their dev-dependencies counted). Throws where the Rust refuses, and past
 *  `maxEntries` entries. */
export function closure(text, root, manifests = {}, { maxEntries = Infinity } = {}) {
  const man = manifests instanceof Map ? manifests : new Map(Object.entries(manifests));
  const pkgs = lockPackages(text);
  const byName = new Map();
  pkgs.forEach((p, i) => byName.set(p.name, [...(byName.get(p.name) || []), i]));
  const roots = (byName.get(root) || []).filter((i) => pkgs[i].source == null);
  if (!roots.length) throw new Error(`${root} is not a path package of the lockfile; its path packages: ${pathPackages(text).join(", ")}`);
  if (roots.length > 1) throw new Error(`${root} names ${roots.length} path packages of the lockfile`);
  const seen = new Array(pkgs.length).fill(false), stack = [roots[0]];
  const out = { entries: [], others: [], paths: [], unread: [], lockfileEntries: 0 };
  while (stack.length) {
    const i = stack.pop();
    if (seen[i]) continue;
    seen[i] = true;
    const p = pkgs[i];
    let gone = new Set();
    if (p.source == null) {
      if (man.has(p.name)) gone = devOnly(p.name, man.get(p.name));
      else out.unread.push(p.name);
    }
    for (const d of p.deps) {
      let q;
      try { q = resolve(pkgs, byName, d); } catch (e) { throw new Error(`${p.name} ${p.version}: ${e.message}`); }
      if (!seen[q] && !gone.has(pkgs[q].name)) stack.push(q);
    }
  }
  const all = new Set();
  pkgs.forEach((p, i) => {
    if (isCratesIo(p)) all.add(JSON.stringify([p.name, p.version]));
    if (!seen[i]) return;
    if (p.source == null) out.paths.push(p.name);
    else if (isCratesIo(p)) {
      if (!p.checksum || !/^[0-9a-fA-F]{64}$/.test(p.checksum)) throw new Error(`${p.name} ${p.version}: no crates.io checksum (Cargo.lock v1?)`);
      if (!validCrate(p.name) || !validVersion(p.version)) throw new Error(`${p.name} ${p.version}: not a name and version the sentry reads`);
      out.entries.push({ crate: p.name, version: p.version, checksum: unhex(p.checksum.toLowerCase()) });
    } else out.others.push([p.name, p.version, p.source]);
  });
  out.lockfileEntries = all.size;
  out.entries.sort((a, b) => bytesOrder(a.crate, b.crate) || bytesOrder(a.version, b.version));
  out.entries = out.entries.filter((e, i, l) => i === 0 || !(e.crate === l[i - 1].crate && e.version === l[i - 1].version && hex(e.checksum) === hex(l[i - 1].checksum)));
  if (out.entries.length > maxEntries) throw new Error(`${root} reaches ${out.entries.length} crates.io entries, at most ${maxEntries}`);
  out.others.sort((a, b) => bytesOrder(a[0], b[0]) || bytesOrder(a[1], b[1]) || bytesOrder(a[2], b[2]));
  out.paths.sort(bytesOrder);
  out.unread.sort(bytesOrder);
  return out;
}

/** A Cargo.lock as the attestation takes it (`lockfile::of_text`): the closure of `root` under
 *  `manifests` ([`closure`]), with `root` and the SHA-256 of the file's bytes (`bytes`, when known;
 *  else its text's UTF-8). */
export function readLock(text, root, manifests = {}, { bytes = utf8(text), maxEntries } = {}) {
  return { root, ...closure(text, root, manifests, { maxEntries }), sha256: sha256(bytes) };
}

/** One step of the entries digest (`digest_step`). */
export const digestStep = (prev, crate, version, checksum) =>
  keccak256(prev, Uint8Array.of(utf8(crate).length), utf8(crate), Uint8Array.of(utf8(version).length), utf8(version), checksum);
/** The entries digest D the program computes as entries are posted. */
export const entriesDigest = (entries) => entries.reduce((d, e) => digestStep(d, e.crate, e.version, e.checksum), new Uint8Array(32));
export const heapLen = (entries) => entries.reduce((n, e) => n + utf8(e.crate).length + utf8(e.version).length, 0);

/** `Post` data (after the tag), in batches of at most `maxBytes` (`Lock::post_batches`). */
export function postBatches(entries, maxBytes = 900) {
  const out = [];
  for (const e of entries) {
    const c = utf8(e.crate), v = utf8(e.version);
    const one = [c.length, ...c, v.length, ...v, ...e.checksum];
    const last = out[out.length - 1];
    if (last && last.length + one.length <= maxBytes && last[0] < 255) { last[0]++; last.push(...one); } else out.push([1, ...one]);
  }
  return out.map((b) => Uint8Array.from(b));
}

/** The instruction builders of one deployment: `program`, `mint`, `base` (the sol-pqtlsn program
 *  whose requests and seats it reads), `token` (Token-2022) and `system` are base58 strings or
 *  bytes. PDAs come from `pda(seeds, program)` (../solana.js `pda`). */
export class AttIx {
  constructor({ program, mint, base, token = TOKEN_2022, system = SYSTEM, pda }) {
    Object.assign(this, { program: key(program), mint: key(mint), base: base == null ? null : key(base), token: key(token), system: key(system), pda });
  }
  ix(keys, data) { return { program: this.program, keys, data }; }
  async escrow(att) { return (await this.pda([utf8("escrow"), key(att)], this.program))[0]; }
  async flagAddress(att, index, kind) { return (await this.pda([utf8("flag"), key(att), le(index, 2), Uint8Array.of(kind)], this.program))[0]; }
  /** The base program's attestation record of `seat` (`["attest", seat]`, which need not exist). */
  async seatRecord(seat) {
    if (!this.base) throw new Error("no sol-pqtlsn program to read seats of");
    return (await this.pda([utf8("attest"), key(seat)], this.base))[0];
  }
  /** The program's ProgramData under the upgradeable loader. */
  async programData(subject) { return (await this.pda([key(subject)], key(UPGRADEABLE_LOADER)))[0]; }

  /** `Create`: terms {subject, quorum, seats, measurements, floors {maxStatus, minTcbEval,
   *  minTcbDate}, provers, bounty, deadlineSlots, flagBounty, watchPool, watchSlots,
   *  osvSentry|null}; `lock` from readLock (its root package named in the attestation);
   *  `authority` (the payer, when it is the subject's upgrade authority and signs as such) or null. */
  async create(payer, att, sentry, t, lock, authority = null) {
    const root = utf8(lock.root || "");
    if (root.length < 1 || root.length > MAX_ROOT) throw new Error(`the root package ${JSON.stringify(lock.root)}: 1 to ${MAX_ROOT} bytes`);
    const d = cat(Uint8Array.of(0), key(t.subject), Uint8Array.of(t.quorum), acceptWire(t), le(t.bounty, 8), le(t.deadlineSlots, 8),
      le(lock.entries.length, 2), le(heapLen(lock.entries), 4), le(Math.min(lock.others.length, 65535), 2), lock.sha256,
      le(t.flagBounty, 8), le(t.watchPool, 8), le(t.watchSlots, 8), t.osvSentry ? key(t.osvSentry) : new Uint8Array(32), Uint8Array.of(root.length), root);
    const keys = [meta(payer, true, true), meta(att, true, true), meta(sentry, false, false), meta(t.subject, false, false), meta(await this.programData(t.subject), false, false),
      meta(await this.escrow(att), false, true), meta(this.mint, false, false), meta(this.token, false, false), meta(this.system, false, false)];
    if (authority) keys.push(meta(authority, true, false));
    return this.ix(keys, d);
  }
  post(payer, att, batch) { return this.ix([meta(payer, true, false), meta(att, false, true)], cat(Uint8Array.of(1), batch)); }
  /** `Fill {index}` with the open crates.io reading `request` (served by `seat`) under `sentry`
   *  (the attestation's), paying `requesterToken` while OPEN. */
  async fill(att, sentry, request, seat, requesterToken, index) {
    return this.ix([meta(att, false, true), meta(sentry, false, false), meta(request, false, false), meta(await this.seatRecord(seat), false, false), meta(await this.escrow(att), false, true),
      meta(requesterToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], cat(Uint8Array.of(2), le(index, 2)));
  }
  /** `Reuse {index, which}`: while POSTING, count the first (`latest` false) or latest reading of
   *  `artifact` (the attestation's sentry's of entry `index`), unpaid. */
  reuse(att, artifact, index, latest) {
    return this.ix([meta(att, false, true), meta(artifact, false, false)], cat(Uint8Array.of(8), le(index, 2), Uint8Array.of(latest ? 1 : 0)));
  }
  /** `Sweep {first, n}` with the OSV batch reading `request` (served by `seat`) of entries
   *  `first .. first + n` under `osvSentry`. */
  async sweep(caller, att, osvSentry, request, seat, first, n) {
    return this.ix([meta(caller, true, false), meta(att, false, true), meta(osvSentry, false, false), meta(request, false, false), meta(await this.seatRecord(seat), false, false)],
      cat(Uint8Array.of(7), le(first, 2), le(n, 2)));
  }
  async seal(payer, att, payerToken) {
    return this.ix([meta(payer, true, false), meta(att, false, true), meta(payerToken, false, true), meta(await this.escrow(att), false, true), meta(this.mint, false, false), meta(this.token, false, false)], Uint8Array.of(3));
  }
  async reclaim(att, payerToken) {
    return this.ix([meta(att, false, true), meta(await this.escrow(att), false, true), meta(payerToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], Uint8Array.of(4));
  }
  async close(payer, att, payerToken) {
    return this.ix([meta(payer, true, true), meta(att, false, true), meta(await this.escrow(att), false, true), meta(payerToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], Uint8Array.of(5));
  }
  /** The associated token program's CreateIdempotent of `owner`'s DREGG account. */
  createAta(payer, owner) { return createAtaIx(payer, owner, this.mint); }
  /** The system program's CreateAccount of `len` bytes owned by this program. */
  createAccount(payer, att, lamports, len) {
    return { program: this.system, keys: [meta(payer, true, true), meta(att, true, true)], data: cat(le(0, 4), le(lamports, 8), le(len, 8), this.program) };
  }
}

/** The most seats, measurements and provers together (pqtlsn_sol_wire::accept::MAX_LISTED). */
export const MAX_LISTED = 8;

/** The lists an application accepts answers by, in pqtlsn_sol_wire::accept's wire form: seats
 *  (addresses), measurements (32-byte hex or bytes), floors {maxStatus, minTcbEval, minTcbDate}
 *  and provers (addresses). Throws where the programs refuse them. */
export function acceptWire({ seats = [], measurements = [], floors = {}, provers = [] }) {
  const m = measurements.map((x) => (typeof x === "string" ? unhex(x) : x));
  if (seats.length + m.length + provers.length > MAX_LISTED) throw new Error(`at most ${MAX_LISTED} seats, measurements and provers together`);
  if (seats.length + m.length === 0) throw new Error("the lists accept no seat: name a seat or a measurement");
  if (m.some((x) => x.length !== 32)) throw new Error("a measurement is 32 bytes");
  for (const l of [seats.map((s) => hex(key(s))), m.map(hex), provers.map((p) => hex(key(p)))]) if (new Set(l).size !== l.length) throw new Error("an entry twice in its list");
  const f = cat(Uint8Array.of(floors.maxStatus ?? 1), le(floors.minTcbEval ?? 0, 4), le(BigInt(floors.minTcbDate ?? 0), 8));
  return cat(Uint8Array.of(seats.length), ...seats.map(key), Uint8Array.of(m.length), ...m, f, Uint8Array.of(provers.length), ...provers.map(key));
}

/** An i64 field (`decode` reads only unsigned ones), as a Number. */
export const i64 = (b) => Number(new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true));

/** The lists of a decoded head `f` (a sentry's or an attestation's, fields named alike). */
function listsOf(f, C) {
  const list = (b, n) => Array.from({ length: Math.min(n, C.MAX_LISTED ?? MAX_LISTED) }, (_, i) => b.subarray(32 * i, 32 * i + 32));
  return {
    seats: list(f.SEATS, f.N_SEATS).map(b58encode), measurements: list(f.MEASUREMENTS, f.N_MEASUREMENTS).map(hex),
    floors: { maxStatus: f.MAX_STATUS, minTcbEval: f.MIN_TCB_EVAL, minTcbDate: i64(f.MIN_TCB_DATE) }, provers: list(f.PROVERS, f.N_PROVERS).map(b58encode),
  };
}
export { listsOf };

/** The sentry's artifact of (crate, version). */
export const artifactKey = (crate, version) => keccak256(utf8(crate), Uint8Array.of(0), utf8(version));
export async function artifactAddress(pda, sentryProgram, sentry, crate, version) {
  return (await pda([utf8("artifact"), key(sentry), artifactKey(crate, version)], key(sentryProgram)))[0];
}

// --- the accounts -----------------------------------------------------------------------------

const STATE_NAMES = ["POSTING", "OPEN", "COMPLETE", "FAILED", "LAPSED"];
const ADVISORY_NAMES = ["UNREAD", "NONE", "LISTED"];

/** The attestation in account `acc` (an RPC read) of the lockfile program `program`, decoded by
 *  `S.lockfile` (layouts-sol.json); null for any other account. Each entry carries the seats it
 *  counted and what its latest OSV batch reading said (`advisory` UNREAD, NONE or LISTED, dated
 *  `advisoryDate`, the server's Date in unix seconds). */
export function decodeAttestation(acc, program, S) {
  const T = S.lockfile, A = T.attestation, E = T.entry, C = T.consts;
  const d = owned(acc, program, A, { min: true });
  if (!d) return null;
  const f = decode(A, d);
  const lists = listsOf(f, C);
  const nEntries = f.N_ENTRIES;
  // An entry is its fields, then QUORUM x 32: the seats it counted, COUNT of them set.
  if (f.QUORUM > C.MAX_QUORUM) return null;
  const stride = E.len + 32 * f.QUORUM;
  const heap = A.len + nEntries * stride;
  if (d.length < heap + f.HEAP_LEN) return null;
  const entries = [];
  for (let i = 0; i < f.POSTED; i++) {
    const at0 = A.len + i * stride;
    const e = decode(E, d, at0);
    const at = heap + e.NAME;
    const crate = ascii(d.subarray(at, at + e.CRATE_LEN)), version = ascii(d.subarray(at + e.CRATE_LEN, at + e.CRATE_LEN + e.VERSION_LEN));
    const n = Math.min(e.COUNT, f.QUORUM);
    const counted = Array.from({ length: n }, (_, k) => b58encode(d.subarray(at0 + E.len + 32 * k, at0 + E.len + 32 * k + 32)));
    entries.push({ index: i, crate, version, checksum: e.CHECKSUM, state: ["WANTED", "PRESENT", "MISMATCH"][e.STATE] || `state ${e.STATE}`, counted,
      advisory: ADVISORY_NAMES[e.ADVISORY] || `advisory ${e.ADVISORY}`, advisoryDate: Number(e.ADVISORY_DATE) });
  }
  return {
    subject: b58encode(f.SUBJECT), payer: b58encode(f.PAYER), sentry: b58encode(f.SENTRY), sentryProgram: b58encode(f.SENTRY_PROGRAM),
    root: ascii(f.ROOT.subarray(0, Math.min(f.ROOT_LEN, f.ROOT.length))),
    authority: addr(f.AUTHORITY), authoritySigned: f.AUTHORITY_SIGNED === 1, digest: f.DIGEST, lockfileSha256: f.LOCKFILE_SHA256,
    failRequester: addr(f.FAIL_REQUESTER), failEntry: f.FAIL_ENTRY === C.NONE ? null : f.FAIL_ENTRY, failReading: readingOf(f.FAIL_READING, S.sentry),
    ...lists, quorum: f.QUORUM, state: STATE_NAMES[f.STATE] || `state ${f.STATE}`, stateCode: f.STATE,
    nEntries, posted: f.POSTED, present: f.PRESENT, others: f.OTHERS, heapLen: f.HEAP_LEN,
    bounty: f.BOUNTY, owed: f.OWED, paid: f.PAID, deadlineSlots: f.DEADLINE_SLOTS, deadlineSlot: f.DEADLINE_SLOT,
    createdSlot: f.CREATED_SLOT, deploySlot: f.DEPLOY_SLOT, doneSlot: f.DONE_SLOT,
    osvSentry: addr(f.OSV_SENTRY), flagBounty: f.FLAG_BOUNTY, watchPool: f.WATCH_POOL, watchSlots: f.WATCH_SLOTS, watchUntil: f.WATCH_UNTIL,
    flagPaid: f.FLAG_PAID, nFlags: f.N_FLAGS, nConfirmed: f.N_CONFIRMED, entries,
  };
}

/** What attestation `a`'s OSV batch readings say (the CLI's `advisory_summary`): entries read,
 *  entries listed, the oldest reading's Date (0 when none was read). */
export function advisorySummary(a) {
  const read = a.entries.filter((e) => e.advisory !== "UNREAD");
  return { read: read.length, listed: read.filter((e) => e.advisory === "LISTED").length, oldest: read.length ? Math.min(...read.map((e) => e.advisoryDate)) : 0 };
}

/** The flag in account `acc` of the lockfile program `program`, decoded, or null; its evidence
 *  in the order the seats counted. Its length says its quorum (EVIDENCE + quorum x EV_LEN). */
export function decodeFlag(acc, program, S) {
  const T = S.lockfile, F = T.flag, V = T.evidence, C = T.consts;
  const d = owned(acc, program, F, { min: true });
  if (!d) return null;
  const at = F.fields.find((x) => x.name === "EVIDENCE").at;
  const quorum = (d.length - at) / C.EV_LEN;
  if (!Number.isInteger(quorum) || quorum < 1 || quorum > C.MAX_QUORUM) return null;
  const f = decode(F, d);
  const evidence = [];
  for (let k = 0; k < Math.min(f.N_COUNTED, quorum); k++) {
    const e = decode(V, d, at + k * V.len);
    evidence.push({ seat: b58encode(e.SEAT), request: b58encode(e.REQUEST), requester: b58encode(e.REQUESTER), date: Number(e.DATE), slot: e.SLOT });
  }
  return {
    attestation: b58encode(f.ATTESTATION), index: f.INDEX, quorum, kind: f.KIND === C.YANKED ? "YANKED" : f.KIND === C.ADVISORY ? "ADVISORY" : `kind ${f.KIND}`,
    confirmed: f.STATE === C.CONFIRMED, id: ascii(f.ID.subarray(0, f.ID_LEN)), latestListed: f.LATEST_LISTED === 1,
    createdSlot: f.CREATED_SLOT, confirmedSlot: f.CONFIRMED_SLOT, latestDate: Number(f.LATEST_DATE), latestSlot: f.LATEST_SLOT,
    paid: f.PAID, latestRequest: addr(f.LATEST_REQUEST), latestSeat: addr(f.LATEST_SEAT), evidence,
  };
}

/** The upgradeable loader's ProgramData in account `acc`: `{ slot, authority }` (authority null
 *  when immutable), or null for an account that is not one. Layout of the loader's
 *  `UpgradeableLoaderState::ProgramData` (bincode: u32 tag 3, u64 slot, Option<Pubkey>). */
export function decodeProgramData(acc) {
  const d = acc?.owner === UPGRADEABLE_LOADER ? acc.data : null;
  if (!d || d.length < 45 || d[0] !== 3 || d[1] || d[2] || d[3]) return null;
  return { slot: uint(d, 4, 8), authority: d[12] === 1 ? b58encode(d.subarray(13, 45)) : null };
}

/** The upgradeable loader's Program account `acc`: the ProgramData address it names, or null. */
export function decodeProgramAccount(acc) {
  const d = acc?.owner === UPGRADEABLE_LOADER ? acc.data : null;
  if (!d || d.length < 36 || d[0] !== 2 || d[1] || d[2] || d[3]) return null;
  return b58encode(d.subarray(4, 36));
}

