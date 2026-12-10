// The registry sentry's accounts, decoded by layouts-sol.json (generated from the sentry crate's
// constants: `sol/client/examples/explorer_layouts.rs`): sentries, artifacts with their readings,
// yanks and alarms, and each seat's first reading.

import { decode, ascii, b58encode, hex, isZero } from "./codec.js";

const magicOf = (d) => ascii(d.subarray(0, 8));

/** Every sentry account of `program`, decoded; unknown magics are counted, never decoded. */
export async function readSentry(rpc, program, S) {
  const all = await rpc.programAccounts(program, null);
  const out = { sentries: [], artifacts: [], readings: [], unknown: [] };
  for (const a of all) {
    const m = magicOf(a.data);
    if (m === S.sentry.magic && a.data.length >= S.sentry.len) out.sentries.push({ address: a.address, ...sentryOf(a.data, S) });
    else if (m === S.artifact.magic && a.data.length >= S.artifact.len) out.artifacts.push({ address: a.address, ...artifactOf(a.data, S) });
    else if (m === S.seat_reading.magic && a.data.length >= S.seat_reading.len) out.readings.push({ address: a.address, ...seatReadingOf(a.data, S) });
    else out.unknown.push({ address: a.address, magic: m });
  }
  return out;
}

const addr = (b) => (b && !isZero(b) ? b58encode(b) : null);

export function readingOf(b, S) {
  const r = decode(S.reading, b);
  if (isZero(b.subarray(0, S.reading.len))) return null;
  return { request: addr(r.request), seat: addr(r.seat), serverId: hex(r.server_id), checksum: hex(r.checksum), created: r.created, date: r.date, slot: r.slot, yanked: r.yanked === 1 };
}

function sub(d, S, table, field) {
  const f = S[table].fields.find((x) => x.name === field);
  return d.subarray(f.at, f.at + f.len);
}

function sentryOf(d, S) {
  const s = decode(S.sentry, d);
  const list = (b, n) => Array.from({ length: n }, (_, i) => b.subarray(32 * i, 32 * i + 32));
  return {
    solProgram: addr(s.SOL_PROGRAM), admin: addr(s.ADMIN), maxAge: s.MAX_AGE,
    source: s.SOURCE === S.consts.SOURCE_CRATES_IO ? "crates.io" : s.SOURCE === S.consts.SOURCE_OSV ? "OSV" : `source ${s.SOURCE}`,
    name: ascii(s.NAME.subarray(0, s.NAME_LEN)),
    spkis: list(s.SPKIS, s.N_KEYS).map(hex), seats: list(s.SEATS, s.N_SEATS).map(addr),
  };
}

function artifactOf(d, S) {
  const a = decode(S.artifact, d);
  const rd = (f) => readingOf(sub(d, S, "artifact", f), S);
  return {
    sentry: addr(a.SENTRY), crate: ascii(a.CRATE.subarray(0, a.CRATE_LEN)), version: ascii(a.VERSION.subarray(0, a.VERSION_LEN)),
    alarm: a.ALARM === S.consts.ALARM_CHANGED ? "CHANGED" : a.ALARM === S.consts.ALARM_REPUBLISHED ? "REPUBLISHED" : a.ALARM ? `alarm ${a.ALARM}` : null,
    yanked: a.YANKED === 1, count: a.COUNT, alarmCount: a.ALARM_COUNT,
    first: rd("FIRST"), latest: rd("LATEST"), firstYanked: rd("FIRST_YANKED"), alarmA: rd("ALARM_A"), alarmB: rd("ALARM_B"),
    alarmSlot: a.ALARM_SLOT, alarmBy: addr(a.ALARM_BY),
  };
}

function seatReadingOf(d, S) {
  const r = decode(S.seat_reading, d);
  return { sentry: addr(r.SENTRY), artifact: addr(r.ARTIFACT), slot: r.SLOT, requester: addr(r.REQUESTER), reading: readingOf(sub(d, S, "seat_reading", "READING"), S) };
}

/** A publication time in nanoseconds since the epoch, as crates.io's `created_at`. */
export const fromNs = (ns) => (ns ? new Date(Number(ns / 1000000n)).toISOString() : "—");
