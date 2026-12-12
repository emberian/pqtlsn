// The lockfile attestation (sol/lockfile, docs/LOCKFILE_ATTESTATION.md) for the watchtower page:
// reading a Cargo.lock as sol/client/src/lockfile.rs reads it, the entries digest, the instructions
// the CLI's `attest` sends, and the accounts decoded by layouts-sol.json (printed by the program
// crates' own constants: sol/client/examples/explorer_layouts.rs). No offset is written here.
// Every builder is checked byte for byte against the Rust client (test/encode.test.mjs, fixtures
// from sol/client/examples/apps_fixtures.rs).

import { decode, owned, ascii, b58encode, hex, unhex, isZero, utf8, cat, key, le, uint, addressOrNone as addr } from "../explorer/codec.js";
import { keccak256, sha256 } from "../explorer/crypto.js";
import { meta, createAtaIx, SYSTEM, TOKEN_2022, UPGRADEABLE_LOADER } from "../solana.js";

export const CRATES_IO_SOURCES = ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"];
const MAX_CRATE = 64, MAX_VERSION = 64;

/** pqtlsn_registry_sentry::valid_crate / valid_version. */
export const validCrate = (c) => c.length > 0 && c.length <= MAX_CRATE && /^[A-Za-z][A-Za-z0-9_-]*$/.test(c);
export const validVersion = (v) => v.length > 0 && v.length <= MAX_VERSION && /^[A-Za-z0-9.+-]+$/.test(v);

const cmpBytes = (a, b) => {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
};

/** `key = "value"` (sol/client/src/lockfile.rs `value`). */
function value(line, key) {
  if (!line.startsWith(key)) return null;
  const rest = line.slice(key.length).trimStart();
  if (!rest.startsWith("=")) return null;
  const v = rest.slice(1).trim();
  return v.length >= 2 && v.startsWith('"') && v.endsWith('"') ? v.slice(1, -1) : null;
}

/** A Cargo.lock as the attestation takes it: `{ entries: [{crate, version, checksum}], others:
 *  [[name, version, source]], paths: [name], sha256 }`, entries sorted by (crate, version) bytes and
 *  deduplicated. Throws where `lockfile::parse` refuses. `text` is the file's text; `bytes` its
 *  bytes when known (the SHA-256 is of the bytes). */
export function parseLock(text, bytes = utf8(text)) {
  const pkgs = [];
  let inPkg = false;
  // Rust's str::lines: split on \n, a trailing \r dropped; trim() then removes the rest.
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (line.startsWith("[")) {
      inPkg = line === "[[package]]";
      if (inPkg) pkgs.push({});
      continue;
    }
    if (!inPkg || !pkgs.length) continue;
    const p = pkgs[pkgs.length - 1];
    for (const k of ["name", "version", "source", "checksum"]) {
      const v = value(line, k);
      if (v != null) p[k] = v;
    }
  }
  const lock = { entries: [], others: [], paths: [], sha256: sha256(bytes) };
  for (const p of pkgs) {
    if (p.name == null) throw new Error("a [[package]] with no name");
    if (p.version == null) throw new Error("a [[package]] with no version");
    if (p.source == null) lock.paths.push(p.name);
    else if (CRATES_IO_SOURCES.includes(p.source)) {
      if (!p.checksum || !/^[0-9a-fA-F]{64}$/.test(p.checksum)) throw new Error(`${p.name} ${p.version}: no crates.io checksum (Cargo.lock v1?)`);
      if (!validCrate(p.name) || !validVersion(p.version)) throw new Error(`${p.name} ${p.version}: not a name and version the sentry reads`);
      lock.entries.push({ crate: p.name, version: p.version, checksum: unhex(p.checksum.toLowerCase()) });
    } else lock.others.push([p.name, p.version, p.source]);
  }
  lock.entries.sort((a, b) => cmpBytes(utf8(a.crate), utf8(b.crate)) || cmpBytes(utf8(a.version), utf8(b.version)));
  lock.entries = lock.entries.filter((e, i, l) => i === 0 || !(e.crate === l[i - 1].crate && e.version === l[i - 1].version && hex(e.checksum) === hex(l[i - 1].checksum)));
  return lock;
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

/** The instruction builders of one deployment: `program`, `mint`, `token` (Token-2022) and `system`
 *  are base58 strings or bytes. PDAs come from `pda(seeds, program)` (../solana.js `pda`). */
export class AttIx {
  constructor({ program, mint, token = TOKEN_2022, system = SYSTEM, pda }) {
    Object.assign(this, { program: key(program), mint: key(mint), token: key(token), system: key(system), pda });
  }
  ix(keys, data) { return { program: this.program, keys, data }; }
  async escrow(att) { return (await this.pda([utf8("escrow"), key(att)], this.program))[0]; }
  async flagAddress(att, index, kind) { return (await this.pda([utf8("flag"), key(att), le(index, 2), Uint8Array.of(kind)], this.program))[0]; }
  /** The program's ProgramData under the upgradeable loader. */
  async programData(subject) { return (await this.pda([key(subject)], key(UPGRADEABLE_LOADER)))[0]; }

  /** `Create`: terms {subject, quorum, seats, measurements, floors {maxStatus, minTcbEval,
   *  minTcbDate}, provers, bounty, deadlineSlots, flagBounty, watchPool, watchSlots,
   *  osvSentry|null}; `lock` from parseLock; `authority` (the payer, when it is the subject's
   *  upgrade authority and signs as such) or null. */
  async create(payer, att, sentry, t, lock, authority = null) {
    const d = cat(Uint8Array.of(0), key(t.subject), Uint8Array.of(t.quorum), acceptWire(t), le(t.bounty, 8), le(t.deadlineSlots, 8),
      le(lock.entries.length, 2), le(heapLen(lock.entries), 4), le(Math.min(lock.others.length, 65535), 2), lock.sha256,
      le(t.flagBounty, 8), le(t.watchPool, 8), le(t.watchSlots, 8), t.osvSentry ? key(t.osvSentry) : new Uint8Array(32));
    const keys = [meta(payer, true, true), meta(att, true, true), meta(sentry, false, false), meta(t.subject, false, false), meta(await this.programData(t.subject), false, false),
      meta(await this.escrow(att), false, true), meta(this.mint, false, false), meta(this.token, false, false), meta(this.system, false, false)];
    if (authority) keys.push(meta(authority, true, false));
    return this.ix(keys, d);
  }
  post(payer, att, batch) { return this.ix([meta(payer, true, false), meta(att, false, true)], cat(Uint8Array.of(1), batch)); }
  async fill(att, seatReading, requesterToken, index) {
    return this.ix([meta(att, false, true), meta(seatReading, false, false), meta(await this.escrow(att), false, true), meta(requesterToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], cat(Uint8Array.of(2), le(index, 2)));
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

/** The sentry's artifact of (crate, version), and a seat's reading of it through a prover. */
export const artifactKey = (crate, version) => keccak256(utf8(crate), Uint8Array.of(0), utf8(version));
export async function artifactAddress(pda, sentryProgram, sentry, crate, version) {
  return (await pda([utf8("artifact"), key(sentry), artifactKey(crate, version)], key(sentryProgram)))[0];
}
/** A seat's first reading of an artifact through one prover (its request's submitter). */
export async function seatReadingAddress(pda, sentryProgram, artifact, seat, prover) {
  return (await pda([utf8("reading"), key(artifact), key(seat), key(prover)], key(sentryProgram)))[0];
}

// --- the accounts -----------------------------------------------------------------------------

const STATE_NAMES = ["POSTING", "OPEN", "COMPLETE", "FAILED", "LAPSED"];

/** The attestation in account `acc` (an RPC read) of the lockfile program `program`, decoded by
 *  `S.lockfile` (layouts-sol.json); null for any other account. */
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
    entries.push({ index: i, crate, version, checksum: e.CHECKSUM, state: ["WANTED", "PRESENT", "MISMATCH"][e.STATE] || `state ${e.STATE}`, counted });
  }
  const sr = S.sentry.seat_reading;
  const failReading = isZero(f.FAIL_READING) ? null : { sentry: addr(decode(sr, f.FAIL_READING).SENTRY), requester: addr(decode(sr, f.FAIL_READING).REQUESTER) };
  return {
    subject: b58encode(f.SUBJECT), payer: b58encode(f.PAYER), sentry: b58encode(f.SENTRY), sentryProgram: b58encode(f.SENTRY_PROGRAM),
    authority: addr(f.AUTHORITY), authoritySigned: f.AUTHORITY_SIGNED === 1, digest: f.DIGEST, lockfileSha256: f.LOCKFILE_SHA256,
    failAddress: addr(f.FAIL_ADDRESS), failEntry: f.FAIL_ENTRY === C.NONE ? null : f.FAIL_ENTRY, failReading,
    ...lists, quorum: f.QUORUM, state: STATE_NAMES[f.STATE] || `state ${f.STATE}`, stateCode: f.STATE,
    nEntries, posted: f.POSTED, present: f.PRESENT, others: f.OTHERS, heapLen: f.HEAP_LEN,
    bounty: f.BOUNTY, owed: f.OWED, paid: f.PAID, deadlineSlots: f.DEADLINE_SLOTS, deadlineSlot: f.DEADLINE_SLOT,
    createdSlot: f.CREATED_SLOT, deploySlot: f.DEPLOY_SLOT, doneSlot: f.DONE_SLOT,
    osvSentry: addr(f.OSV_SENTRY), flagBounty: f.FLAG_BOUNTY, watchPool: f.WATCH_POOL, watchSlots: f.WATCH_SLOTS, watchUntil: f.WATCH_UNTIL,
    flagPaid: f.FLAG_PAID, nFlags: f.N_FLAGS, nConfirmed: f.N_CONFIRMED, entries,
  };
}

/** The flag in account `acc` of the lockfile program `program`, decoded, or null; its evidence
 *  in the order the seats counted. */
export function decodeFlag(acc, program, S) {
  const T = S.lockfile, F = T.flag, V = T.evidence, C = T.consts;
  const d = owned(acc, program, F, { min: true });
  if (!d) return null;
  const f = decode(F, d);
  const evidence = [];
  for (let k = 0; k < Math.min(f.N_COUNTED, C.MAX_QUORUM); k++) {
    const e = decode(V, f.EVIDENCE, k * V.len);
    evidence.push({ seat: b58encode(e.SEAT), request: b58encode(e.REQUEST), requester: b58encode(e.REQUESTER), date: Number(e.DATE), slot: e.SLOT });
  }
  return {
    attestation: b58encode(f.ATTESTATION), index: f.INDEX, kind: f.KIND === C.YANKED ? "YANKED" : f.KIND === C.ADVISORY ? "ADVISORY" : `kind ${f.KIND}`,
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

