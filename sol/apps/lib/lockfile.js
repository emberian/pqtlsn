// The lockfile attestation (sol/lockfile, docs/LOCKFILE_ATTESTATION.md) for the watchtower page:
// reading a Cargo.lock as sol/client/src/lockfile.rs reads it, the entries digest, the instructions
// the CLI's `attest` sends, and the accounts decoded by layouts-sol.json (printed by the program
// crates' own constants: sol/client/examples/explorer_layouts.rs). No offset is written here.
// Every builder is checked byte for byte against the Rust client (test/encode.test.mjs, fixtures
// from sol/client/examples/apps_fixtures.rs).

import { decode, ascii, b58encode, b58decode, hex, unhex, isZero, utf8 } from "../explorer/codec.js";
import { keccak256, sha256 } from "../explorer/crypto.js";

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

const le = (n, bytes) => { const o = new Uint8Array(bytes); let v = BigInt(n); for (let i = 0; i < bytes; i++) { o[i] = Number(v & 255n); v >>= 8n; } return o; };
const cat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
const key = (k) => (typeof k === "string" ? b58decode(k) : k);
const meta = (k, signer, writable) => ({ key: key(k), signer, writable });

/** The instruction builders of one deployment: `program`, `mint`, `token` (Token-2022), `system`,
 *  `ata` (the associated token program) are base58 strings or bytes. PDAs come from `pda(seeds,
 *  program)` (async, solana.js findProgramAddress) so this file holds no curve arithmetic. */
export class AttIx {
  constructor({ program, mint, token = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", system = new Uint8Array(32), ata = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", pda }) {
    Object.assign(this, { program: key(program), mint: key(mint), token: key(token), system: key(system), ataProgram: key(ata), pda });
  }
  ix(keys, data) { return { program: this.program, keys, data }; }
  async escrow(att) { return (await this.pda([utf8("escrow"), key(att)], this.program))[0]; }
  async flagAddress(att, index, kind) { return (await this.pda([utf8("flag"), key(att), le(index, 2), Uint8Array.of(kind)], this.program))[0]; }
  async ata(owner) { return (await this.pda([key(owner), this.token, this.mint], this.ataProgram))[0]; }
  /** The program's ProgramData under the upgradeable loader. */
  async programData(subject) { return (await this.pda([key(subject)], b58decode("BPFLoaderUpgradeab1e11111111111111111111111")))[0]; }

  /** `Create`: terms {subject, quorum, seats, bounty, deadlineSlots, flagBounty, watchPool,
   *  watchSlots, osvSentry|null}; `lock` from parseLock; `authority` (the payer, when it is the
   *  subject's upgrade authority and signs as such) or null. */
  async create(payer, att, sentry, t, lock, authority = null) {
    const d = cat(Uint8Array.of(0), key(t.subject), Uint8Array.of(t.quorum, t.seats.length), ...t.seats.map(key), le(t.bounty, 8), le(t.deadlineSlots, 8),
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
  async createAta(payer, owner) {
    return { program: this.ataProgram, keys: [meta(payer, true, true), meta(await this.ata(owner), false, true), meta(owner, false, false), meta(this.mint, false, false), meta(this.system, false, false), meta(this.token, false, false)], data: Uint8Array.of(1) };
  }
  /** The system program's CreateAccount of `len` bytes owned by this program. */
  createAccount(payer, att, lamports, len) {
    return { program: this.system, keys: [meta(payer, true, true), meta(att, true, true)], data: cat(le(0, 4), le(lamports, 8), le(len, 8), this.program) };
  }
}

/** The sentry's artifact of (crate, version) and a seat's reading of it. */
export const artifactKey = (crate, version) => keccak256(utf8(crate), Uint8Array.of(0), utf8(version));
export async function artifactAddress(pda, sentryProgram, sentry, crate, version) {
  return (await pda([utf8("artifact"), key(sentry), artifactKey(crate, version)], key(sentryProgram)))[0];
}
export async function seatReadingAddress(pda, sentryProgram, artifact, seat) {
  return (await pda([utf8("reading"), key(artifact), key(seat)], key(sentryProgram)))[0];
}

// --- the accounts -----------------------------------------------------------------------------

const STATE_NAMES = ["POSTING", "OPEN", "COMPLETE", "FAILED", "LAPSED"];
const addr = (b) => (b && !isZero(b) ? b58encode(b) : null);

/** An attestation's bytes decoded by `S.lockfile` (layouts-sol.json), or null when its magic or
 *  size is not one these layouts describe. */
export function decodeAttestation(d, S) {
  const T = S.lockfile, A = T.attestation, E = T.entry, C = T.consts;
  if (d.length < A.len || ascii(d.subarray(0, 8)) !== A.magic) return null;
  const f = decode(A, d);
  const nSeats = Math.min(f.N_SEATS, C.MAX_SEATS);
  const seats = Array.from({ length: nSeats }, (_, i) => b58encode(f.SEATS.subarray(32 * i, 32 * i + 32)));
  const nEntries = f.N_ENTRIES;
  const heap = A.len + nEntries * E.len;
  if (d.length < heap + f.HEAP_LEN) return null;
  const entries = [];
  for (let i = 0; i < f.POSTED; i++) {
    const e = decode(E, d, A.len + i * E.len);
    const at = heap + e.NAME;
    const crate = ascii(d.subarray(at, at + e.CRATE_LEN)), version = ascii(d.subarray(at + e.CRATE_LEN, at + e.CRATE_LEN + e.VERSION_LEN));
    entries.push({ index: i, crate, version, checksum: e.CHECKSUM, state: ["WANTED", "PRESENT", "MISMATCH"][e.STATE] || `state ${e.STATE}`, seatBits: e.SEATS, counted: seats.filter((_, k) => e.SEATS & (1 << k)) });
  }
  const sr = S.sentry.seat_reading;
  const failReading = isZero(f.FAIL_READING) ? null : { sentry: addr(decode(sr, f.FAIL_READING).SENTRY), requester: addr(decode(sr, f.FAIL_READING).REQUESTER) };
  return {
    subject: b58encode(f.SUBJECT), payer: b58encode(f.PAYER), sentry: b58encode(f.SENTRY), sentryProgram: b58encode(f.SENTRY_PROGRAM),
    authority: addr(f.AUTHORITY), authoritySigned: f.AUTHORITY_SIGNED === 1, digest: f.DIGEST, lockfileSha256: f.LOCKFILE_SHA256,
    failAddress: addr(f.FAIL_ADDRESS), failEntry: f.FAIL_ENTRY === C.NONE ? null : f.FAIL_ENTRY, failReading,
    seats, quorum: f.QUORUM, state: STATE_NAMES[f.STATE] || `state ${f.STATE}`, stateCode: f.STATE,
    nEntries, posted: f.POSTED, present: f.PRESENT, others: f.OTHERS, heapLen: f.HEAP_LEN,
    bounty: f.BOUNTY, owed: f.OWED, paid: f.PAID, deadlineSlots: f.DEADLINE_SLOTS, deadlineSlot: f.DEADLINE_SLOT,
    createdSlot: f.CREATED_SLOT, deploySlot: f.DEPLOY_SLOT, doneSlot: f.DONE_SLOT,
    osvSentry: addr(f.OSV_SENTRY), flagBounty: f.FLAG_BOUNTY, watchPool: f.WATCH_POOL, watchSlots: f.WATCH_SLOTS, watchUntil: f.WATCH_UNTIL,
    flagPaid: f.FLAG_PAID, nFlags: f.N_FLAGS, nConfirmed: f.N_CONFIRMED, entries,
  };
}

/** A flag's bytes decoded, or null. `seats` are the attestation's accepted seats (evidence is
 *  per seat index). */
export function decodeFlag(d, S, seats = []) {
  const T = S.lockfile, F = T.flag, V = T.evidence, C = T.consts;
  if (d.length < F.len || ascii(d.subarray(0, 8)) !== F.magic) return null;
  const f = decode(F, d);
  const evidence = [];
  for (let k = 0; k < C.MAX_SEATS; k++) {
    if (!(f.SEATS & (1 << k))) continue;
    const e = decode(V, f.EVIDENCE, k * V.len);
    evidence.push({ seatIndex: k, seat: seats[k] || null, request: b58encode(e.REQUEST), requester: b58encode(e.REQUESTER), date: Number(e.DATE), slot: e.SLOT });
  }
  return {
    attestation: b58encode(f.ATTESTATION), index: f.INDEX, kind: f.KIND === C.YANKED ? "YANKED" : f.KIND === C.ADVISORY ? "ADVISORY" : `kind ${f.KIND}`,
    confirmed: f.STATE === C.CONFIRMED, id: ascii(f.ID.subarray(0, f.ID_LEN)), latestListed: f.LATEST_LISTED === 1,
    createdSlot: f.CREATED_SLOT, confirmedSlot: f.CONFIRMED_SLOT, latestDate: Number(f.LATEST_DATE), latestSlot: f.LATEST_SLOT,
    paid: f.PAID, latestRequest: addr(f.LATEST_REQUEST), latestSeat: addr(f.LATEST_SEAT), evidence,
  };
}

/** The upgradeable loader's ProgramData: `{ slot, authority }` (authority null when immutable),
 *  or null for bytes that are not one. Layout of the loader's `UpgradeableLoaderState::ProgramData`
 *  (bincode: u32 tag 3, u64 slot, Option<Pubkey>). */
export function decodeProgramData(d) {
  if (!d || d.length < 45 || d[0] !== 3 || d[1] || d[2] || d[3]) return null;
  const slot = new DataView(d.buffer, d.byteOffset + 4, 8).getBigUint64(0, true);
  return { slot, authority: d[12] === 1 ? b58encode(d.subarray(13, 45)) : null };
}

/** The upgradeable loader's Program account: the ProgramData address it names. */
export function decodeProgramAccount(d) {
  if (!d || d.length < 36 || d[0] !== 2 || d[1] || d[2] || d[3]) return null;
  return b58encode(d.subarray(4, 36));
}

export { hex, unhex };
