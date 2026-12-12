// The registry sentry's accounts, decoded by layouts-sol.json (generated from the sentry crate's
// constants: `sol/client/examples/explorer_layouts.rs`): sentries, and artifacts with their first
// and latest readings, their first yank and their first alarm.

import { decode, ascii, hex, isZero, acceptOf, addressOrNone as addr } from "./codec.js";

const magicOf = (d) => ascii(d.subarray(0, 8));
/** An i64 field (`decode` reads only unsigned ones), as a Number. */
const i64 = (b) => Number(new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true));

/** Every sentry account of `program`, decoded; unknown magics are counted, never decoded. One
 *  getProgramAccounts: the sentry view's list of everything the program keeps. */
export async function readSentry(rpc, program, S) {
  return decodeSentryAccounts(await rpc.programAccounts(program, null), S);
}

/** The accounts of `program` among `addrs`, decoded as `readSentry` decodes them: one
 *  getMultipleAccounts a hundred, no listing (an address the program does not own is left out). */
export async function readSentryAt(rpc, program, S, addrs) {
  const accts = addrs.length ? await rpc.accounts(addrs) : [];
  return decodeSentryAccounts(accts.map((a, i) => (a && a.owner === program ? { address: addrs[i], data: a.data } : null)).filter(Boolean), S);
}

/** `{ address, data }` accounts of a sentry program, decoded. */
export function decodeSentryAccounts(all, S) {
  const out = { sentries: [], artifacts: [], unknown: [] };
  for (const a of all) {
    const m = magicOf(a.data);
    const art = m === S.artifact.magic ? artifactOf(a.data, S) : null;
    const sentry = m === S.sentry.magic ? sentryOf(a.data, S) : null;
    if (sentry) out.sentries.push({ address: a.address, ...sentry });
    else if (art) out.artifacts.push({ address: a.address, ...art });
    else out.unknown.push({ address: a.address, magic: m });
  }
  return out;
}


/** A stored reading: its request, the seat that served it (and, if that seat is attested, the
 *  appraisal its answer was committed under: its image, its platform, its machine (the SHA-256 of
 *  its PPID, what a seat accepted by its image counts as), all hex, and Intel's TCB status,
 *  evaluation number and date), its prover (the request's submitter), the values. */
export function readingOf(b, S) {
  const r = decode(S.reading, b);
  if (isZero(b.subarray(0, S.reading.len))) return null;
  const attested = r.attested === 1 ? { image: hex(r.image), platform: hex(r.platform), machine: hex(r.ppid_hash), status: r.status, tcbEval: r.tcb_eval, tcbDate: i64(r.tcb_date) } : null;
  return { request: addr(r.request), seat: addr(r.seat), prover: addr(r.submitter), attested, serverId: hex(r.server_id), checksum: hex(r.checksum), created: r.created, date: r.date, slot: r.slot, yanked: r.yanked === 1 };
}

function sub(d, S, table, field, base = 0) {
  const f = S[table].fields.find((x) => x.name === field);
  return d.subarray(base + f.at, base + f.at + f.len);
}

/** A sentry's bytes `d` (`S` the sentry layouts), or null for bytes no sentry has
 *  (`pqtlsn_registry_sentry::SentryView`): the head, then exactly its name, its keys' server ids,
 *  its keys, and the accepted lists to the end. */
export function sentryOf(d, S) {
  if (d.length < S.sentry.len || magicOf(d) !== S.sentry.magic) return null;
  const s = decode(S.sentry, d);
  if (s.N_KEYS < 1 || s.N_KEYS > S.consts.MAX_KEYS) return null;
  const nameAt = S.sentry.len, idsAt = nameAt + s.NAME_LEN, spkisAt = idsAt + 32 * s.N_KEYS, acceptAt = spkisAt + 32 * s.N_KEYS;
  const lists = acceptAt <= d.length ? acceptOf(d.subarray(acceptAt), { exact: true }) : null;
  if (!lists) return null;
  return {
    admin: addr(s.ADMIN), maxAge: s.MAX_AGE, sourceCode: s.SOURCE,
    source: s.SOURCE === S.consts.SOURCE_CRATES_IO ? "crates.io" : s.SOURCE === S.consts.SOURCE_OSV ? "OSV" : `source ${s.SOURCE}`,
    name: ascii(d.subarray(nameAt, idsAt)),
    spkis: Array.from({ length: s.N_KEYS }, (_, i) => hex(d.subarray(spkisAt + 32 * i, spkisAt + 32 * i + 32))),
    seats: lists.seats, images: lists.images, platforms: lists.platforms, provers: lists.provers, floors: lists.floors,
  };
}

/** An artifact's bytes `d` (magic, sentry and names as stored; `S` the sentry layouts), or null
 *  for a length or a marker no artifact has: the head holding the first reading, the crate and
 *  version names, exactly their lengths, at NAMES, then each slot only once needed, in this order:
 *  the latest reading (LATEST_KEPT 1; otherwise the latest is the first), the first yanked reading
 *  (FIRST_YANKED 3; 1 marks it as the first, 2 as the latest), the artifact_alarm record (ALARM
 *  set) (`pqtlsn_registry_sentry::layout::artifact::Slots`, `History::read`, `alarm`). */
export function artifactOf(d, S) {
  const K = S.consts;
  if (d.length < K.NAMES || magicOf(d) !== S.artifact.magic) return null;
  const a = decode(S.artifact, d);
  if (a.LATEST_KEPT > 1 || a.FIRST_YANKED > K.YANK_SLOT || (a.FIRST_YANKED === K.YANK_LATEST && !a.LATEST_KEPT)) return null;
  const names = a.CRATE_LEN + a.VERSION_LEN, latestAt = K.NAMES + names;
  const yankAt = latestAt + (a.LATEST_KEPT ? K.SLOT_LEN : 0);
  const alarmAt = yankAt + (a.FIRST_YANKED === K.YANK_SLOT ? K.SLOT_LEN : 0);
  if (d.length !== alarmAt + (a.ALARM ? K.ALARM_LEN : 0)) return null;
  const at = (o) => readingOf(d.subarray(o, o + K.SLOT_LEN), S);
  const first = a.COUNT ? at(S.artifact.fields.find((x) => x.name === "FIRST").at) : null;
  const latest = a.COUNT ? (a.LATEST_KEPT ? at(latestAt) : first) : null;
  const firstYanked = { [K.YANK_FIRST]: first, [K.YANK_LATEST]: latest, [K.YANK_SLOT]: a.FIRST_YANKED === K.YANK_SLOT ? at(yankAt) : null }[a.FIRST_YANKED] ?? null;
  const al = a.ALARM ? decode(S.artifact_alarm, d, alarmAt) : null;
  return {
    sentry: addr(a.SENTRY), crate: ascii(d.subarray(K.NAMES, K.NAMES + a.CRATE_LEN)), version: ascii(d.subarray(K.NAMES + a.CRATE_LEN, latestAt)),
    alarm: a.ALARM === K.ALARM_CHANGED ? "CHANGED" : a.ALARM === K.ALARM_REPUBLISHED ? "REPUBLISHED" : a.ALARM ? `alarm ${a.ALARM}` : null,
    yanked: a.YANKED === 1, count: a.COUNT, alarmCount: a.ALARM_COUNT, first, latest, firstYanked,
    alarmA: al ? readingOf(sub(d, S, "artifact_alarm", "ALARM_A", alarmAt), S) : null, alarmB: al ? readingOf(sub(d, S, "artifact_alarm", "ALARM_B", alarmAt), S) : null,
    alarmSlot: al ? al.ALARM_SLOT : null, alarmBy: al ? addr(al.ALARM_BY) : null,
  };
}

/** A publication time in nanoseconds since the epoch, as crates.io's `created_at`. */
export const fromNs = (ns) => (ns ? new Date(Number(ns / 1000000n)).toISOString() : "—");
