// The registry sentry's accounts, decoded by layouts-sol.json (generated from the sentry crate's
// constants: `sol/client/examples/explorer_layouts.rs`): sentries, and artifacts with their first
// and latest readings, their first yank and their first alarm.

import { decode, ascii, hex, isZero, addressOrNone as addr } from "./codec.js";

const magicOf = (d) => ascii(d.subarray(0, 8));
/** An i64 field (`decode` reads only unsigned ones), as a Number. */
const i64 = (b) => Number(new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true));

/** Every sentry account of `program`, decoded; unknown magics are counted, never decoded. */
export async function readSentry(rpc, program, S) {
  const all = await rpc.programAccounts(program, null);
  const out = { sentries: [], artifacts: [], unknown: [] };
  for (const a of all) {
    const m = magicOf(a.data);
    const art = m === S.artifact.magic ? artifactOf(a.data, S) : null;
    if (m === S.sentry.magic && a.data.length >= S.sentry.len) out.sentries.push({ address: a.address, ...sentryOf(a.data, S) });
    else if (art) out.artifacts.push({ address: a.address, ...art });
    else out.unknown.push({ address: a.address, magic: m });
  }
  return out;
}


/** A stored reading: its request, the seat that served it (and, if that seat is attested, the
 *  measurement and Intel appraisal its record named when the reading was recorded), its prover
 *  (the request's submitter), the values. */
export function readingOf(b, S) {
  const r = decode(S.reading, b);
  if (isZero(b.subarray(0, S.reading.len))) return null;
  const attested = r.attested === 1 ? { measurement: hex(r.measurement), status: r.status, tcbEval: r.tcb_eval, tcbDate: i64(r.tcb_date) } : null;
  return { request: addr(r.request), seat: addr(r.seat), prover: addr(r.submitter), attested, serverId: hex(r.server_id), checksum: hex(r.checksum), created: r.created, date: r.date, slot: r.slot, yanked: r.yanked === 1 };
}

function sub(d, S, table, field, base = 0) {
  const f = S[table].fields.find((x) => x.name === field);
  return d.subarray(base + f.at, base + f.at + f.len);
}

function sentryOf(d, S) {
  const s = decode(S.sentry, d);
  const list = (b, n) => Array.from({ length: n }, (_, i) => b.subarray(32 * i, 32 * i + 32));
  return {
    admin: addr(s.ADMIN), maxAge: s.MAX_AGE,
    source: s.SOURCE === S.consts.SOURCE_CRATES_IO ? "crates.io" : s.SOURCE === S.consts.SOURCE_OSV ? "OSV" : `source ${s.SOURCE}`,
    name: ascii(s.NAME.subarray(0, s.NAME_LEN)),
    spkis: list(s.SPKIS, s.N_KEYS).map(hex), seats: list(s.SEATS, s.N_SEATS).map(addr),
    measurements: list(s.MEASUREMENTS, s.N_MEASUREMENTS).map(hex), provers: list(s.PROVERS, s.N_PROVERS).map(addr),
    floors: { maxStatus: s.MAX_STATUS, minTcbEval: s.MIN_TCB_EVAL, minTcbDate: i64(s.MIN_TCB_DATE) },
  };
}

/** An artifact's bytes `d` (magic, sentry and names as stored; `S` the sentry layouts), or null
 *  for a length no artifact has: the head, then the crate and version names, exactly their lengths,
 *  at NAMES; a first yank adds a reading (the first yanked) after the names, a first alarm the
 *  artifact_alarm record after that (`pqtlsn_registry_sentry::layout::artifact`, `History::read`,
 *  `alarm`). */
export function artifactOf(d, S) {
  const K = S.consts;
  if (d.length < K.NAMES || magicOf(d) !== S.artifact.magic) return null;
  const a = decode(S.artifact, d);
  const names = a.CRATE_LEN + a.VERSION_LEN, yankAt = K.NAMES + names, alarmAt = yankAt + K.YANK_LEN;
  if (![yankAt, alarmAt, alarmAt + K.ALARM_LEN].includes(d.length)) return null;
  const rd = (f) => readingOf(sub(d, S, "artifact", f), S);
  const yank = d.length >= alarmAt ? d.subarray(yankAt, alarmAt) : null;
  const alarmed = a.ALARM !== 0 && d.length === alarmAt + K.ALARM_LEN;
  const al = alarmed ? decode(S.artifact_alarm, d, alarmAt) : null;
  return {
    sentry: addr(a.SENTRY), crate: ascii(d.subarray(K.NAMES, K.NAMES + a.CRATE_LEN)), version: ascii(d.subarray(K.NAMES + a.CRATE_LEN, yankAt)),
    alarm: a.ALARM === K.ALARM_CHANGED ? "CHANGED" : a.ALARM === K.ALARM_REPUBLISHED ? "REPUBLISHED" : a.ALARM ? `alarm ${a.ALARM}` : null,
    yanked: a.YANKED === 1, count: a.COUNT, alarmCount: a.ALARM_COUNT,
    first: a.COUNT ? rd("FIRST") : null, latest: a.COUNT ? rd("LATEST") : null,
    // An unset yank slot (an alarm's added it before any yank) has a zero request.
    firstYanked: yank && !isZero(yank.subarray(0, 32)) ? readingOf(yank, S) : null,
    alarmA: alarmed ? readingOf(sub(d, S, "artifact_alarm", "ALARM_A", alarmAt), S) : null, alarmB: alarmed ? readingOf(sub(d, S, "artifact_alarm", "ALARM_B", alarmAt), S) : null,
    alarmSlot: al ? al.ALARM_SLOT : null, alarmBy: al ? addr(al.ALARM_BY) : null,
  };
}

/** A publication time in nanoseconds since the epoch, as crates.io's `created_at`. */
export const fromNs = (ns) => (ns ? new Date(Number(ns / 1000000n)).toISOString() : "—");
