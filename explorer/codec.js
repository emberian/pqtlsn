// Bytes to values for the explorer. Every offset comes from layouts.json, which the wire crate's
// own generator prints (`cargo run -q -p pqtlsn-sol-wire --example layouts -- --json`); nothing
// here knows a field's position. An account is decoded only when its 8-byte magic is the one the
// layouts were generated for; any other is reported as an unknown layout, never guessed at.

import { sha256, keccak256 } from "./crypto.js";

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function b58encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; s = "1" + s; }
  return s;
}

export function b58decode(s) {
  let n = 0n;
  for (const c of s) {
    const v = B58.indexOf(c);
    if (v < 0) throw new Error(`not base58: ${c}`);
    n = n * 58n + BigInt(v);
  }
  const out = [];
  while (n > 0n) { out.unshift(Number(n & 0xffn)); n >>= 8n; }
  for (const c of s) { if (c !== "1") break; out.unshift(0); }
  return new Uint8Array(out);
}

export function b64decode(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64encode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

/** A 32-byte address from base58 text, or the bytes themselves; anything else is refused. */
export function key(k) {
  const b = typeof k === "string" ? b58decode(k) : k;
  if (!(b instanceof Uint8Array) || b.length !== 32) throw new Error(`not a 32-byte address: ${typeof k === "string" ? k : `${b?.length} bytes`}`);
  return b;
}
export const isAddress = (s) => { try { key(s); return true; } catch { return false; } };
/** Base58 of an address field, or null when the field is empty (all zero) or absent. */
export const addressOrNone = (b) => (b && !b.every((x) => x === 0) ? b58encode(b) : null);

export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
/** Bytes of even-length hex text; anything else is refused. */
export function unhex(s) {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(s)) throw new Error(`not hex: ${s.length > 16 ? s.slice(0, 16) + "…" : s}`);
  return new Uint8Array((s.match(/../g) || []).map((x) => parseInt(x, 16)));
}
export const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
export const isZero = (b) => b.every((x) => x === 0);
export const ascii = (b) => new TextDecoder("latin1").decode(b);
export const utf8 = (s) => new TextEncoder().encode(s);
/** The byte strings `parts` one after another. */
export function cat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** `n` as an unsigned little-endian integer of `bytes` bytes. A negative, fractional or too wide
 *  value is refused, never truncated to another number. */
export function le(n, bytes) {
  let v;
  try { v = BigInt(n); } catch { throw new Error(`${n}: not an integer`); }
  if (v < 0n || v >= 1n << BigInt(8 * bytes)) throw new Error(`${n}: not a ${8 * bytes}-bit unsigned integer`);
  const o = new Uint8Array(bytes);
  for (let i = 0; i < bytes; i++) { o[i] = Number(v & 255n); v >>= 8n; }
  return o;
}

/** The unsigned little-endian integer of `len` (1, 2, 4 or 8) bytes at `at` in `b` (8: a BigInt). */
export function uint(b, at, len) {
  const dv = new DataView(b.buffer, b.byteOffset + at, len);
  if (len === 1) return dv.getUint8(0);
  if (len === 2) return dv.getUint16(0, true);
  if (len === 4) return dv.getUint32(0, true);
  if (len === 8) return dv.getBigUint64(0, true);
  throw new Error(`no integer of ${len} bytes`);
}

// -- whose answers an application accepts (pqtlsn_sol_wire::accept) --------------------------------

/** The most entries over the four lists: seats, images, platforms and provers
 *  (`pqtlsn_sol_wire::accept::MAX_LISTED`). */
export const MAX_LISTED = 18;
/** The most seats listed by address (`accept::MAX_SEATS`). */
export const MAX_SEATS = 8;
/** Bytes of floors in the wire form (`accept::Floors::LEN`). */
const FLOORS_LEN = 13;

/** The lists an application accepts answers by, in `pqtlsn_sol_wire::accept`'s wire form (`n_seats
 *  u8, seats, n_images u8, images, n_platforms u8, platforms, floors, n_provers u8, provers`),
 *  which instructions carry and accounts keep as their tail: seats (addresses), images and
 *  platforms (32-byte hex or bytes: an attested seat is accepted iff its image is listed AND its
 *  platform is listed AND it meets the floors), floors {maxStatus, minTcbEval, minTcbDate} and
 *  provers (addresses). Throws where the programs refuse them. */
export function acceptWire({ seats = [], images = [], platforms = [], floors = {}, provers = [] }) {
  const bytes = (l) => l.map((x) => (typeof x === "string" ? unhex(x) : x));
  const im = bytes(images), pl = bytes(platforms);
  if (seats.length > MAX_SEATS) throw new Error(`at most ${MAX_SEATS} seats listed by address`);
  if (seats.length + im.length + pl.length + provers.length > MAX_LISTED) throw new Error(`at most ${MAX_LISTED} seats, images, platforms and provers together`);
  if (seats.length + im.length === 0) throw new Error("the lists accept no seat: name a seat or an image");
  if ((im.length === 0) !== (pl.length === 0)) throw new Error("images and platforms are listed together or neither: an image on no platform, or a platform for no image, accepts nothing");
  if (im.some((x) => x.length !== 32)) throw new Error("an image is 32 bytes");
  if (pl.some((x) => x.length !== 32)) throw new Error("a platform is 32 bytes");
  for (const l of [seats.map((s) => hex(key(s))), im.map(hex), pl.map(hex), provers.map((p) => hex(key(p)))]) if (new Set(l).size !== l.length) throw new Error("an entry twice in its list");
  // The earliest TCB date is an i64: written in two's complement, as Rust's `to_le_bytes`.
  const date = BigInt(floors.minTcbDate ?? 0);
  if (BigInt.asIntN(64, date) !== date) throw new Error(`${date}: not a 64-bit signed integer`);
  const f = cat(Uint8Array.of(floors.maxStatus ?? 1), le(floors.minTcbEval ?? 0, 4), le(BigInt.asUintN(64, date), 8));
  return cat(Uint8Array.of(seats.length), ...seats.map(key), Uint8Array.of(im.length), ...im, Uint8Array.of(pl.length), ...pl, f, Uint8Array.of(provers.length), ...provers.map(key));
}

/** The lists in the wire form at the front of `b` (`Accept::parse`): `{ seats, images, platforms,
 *  floors, provers, len }` (seats and provers base58, images and platforms hex, `len` the bytes
 *  read), or null for what the programs refuse (more than MAX_SEATS seats or MAX_LISTED entries,
 *  an entry twice in its list, images without platforms or platforms without images, no seat and
 *  no image, short bytes). With `exact`, the lists must be the whole of `b`, as an account keeps
 *  them (`Accept::exact`). */
export function acceptOf(b, { exact = false } = {}) {
  let at = 0;
  const list = () => {
    if (at >= b.length) return null;
    const n = b[at], end = at + 1 + 32 * n;
    if (end > b.length) return null;
    const l = Array.from({ length: n }, (_, i) => b.subarray(at + 1 + 32 * i, at + 33 + 32 * i));
    at = end;
    return l;
  };
  const seats = list(), images = seats && list(), platforms = images && list();
  if (!platforms || at + FLOORS_LEN > b.length) return null;
  const dv = new DataView(b.buffer, b.byteOffset + at, FLOORS_LEN);
  const floors = { maxStatus: dv.getUint8(0), minTcbEval: dv.getUint32(1, true), minTcbDate: Number(dv.getBigInt64(5, true)) };
  at += FLOORS_LEN;
  const provers = list();
  if (!provers || (exact && at !== b.length)) return null;
  const distinct = (l) => new Set(l.map(hex)).size === l.length;
  if (seats.length > MAX_SEATS || seats.length + images.length + platforms.length + provers.length > MAX_LISTED || seats.length + images.length === 0
    || (images.length === 0) !== (platforms.length === 0) || ![seats, images, platforms, provers].every(distinct)) return null;
  return { seats: seats.map(b58encode), images: images.map(hex), platforms: platforms.map(hex), floors, provers: provers.map(b58encode), len: at };
}

// --- program addresses -----------------------------------------------------------------------------
// A program address must not be an Ed25519 point: y (255 bits, little-endian) decompresses iff
// (y^2 - 1) / (d y^2 + 1) is a square mod p (curve25519-dalek's `decompress`, which the runtime uses).
const ED_P = (1n << 255n) - 19n;
function modpow(b, e) {
  let r = 1n;
  b %= ED_P;
  while (e > 0n) { if (e & 1n) r = (r * b) % ED_P; b = (b * b) % ED_P; e >>= 1n; }
  return r;
}
const ED_D = (((-121665n * modpow(121666n, ED_P - 2n)) % ED_P) + ED_P) % ED_P;
/** Whether 32 bytes decompress to an Ed25519 point. */
export function onCurve(bytes) {
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? bytes[i] & 0x7f : bytes[i]);
  y %= ED_P;
  const y2 = (y * y) % ED_P;
  const u = (y2 - 1n + ED_P) % ED_P, v = (ED_D * y2 + 1n) % ED_P;
  const x2 = (u * modpow(v, ED_P - 2n)) % ED_P;
  return x2 === 0n || modpow(x2, (ED_P - 1n) / 2n) === 1n;
}
const PDA_TAG = new TextEncoder().encode("ProgramDerivedAddress");
/** [address bytes, bump] of the program address of `seeds` (bytes) under `program` (base58 or
 *  bytes), as `find_program_address`: an address is derived, never searched for on the chain. */
export function programAddress(seeds, program) {
  for (let bump = 255; bump >= 0; bump--) {
    const h = sha256(...seeds, Uint8Array.of(bump), key(program), PDA_TAG);
    if (!onCurve(h)) return [h, bump];
  }
  throw new Error("no program address");
}
/** `account::request`'s address: ["request", requester, nonce u64 le] under `program`, base58. */
export function requestAddress(program, requester, nonce) {
  return b58encode(programAddress([utf8("request"), key(requester), le(BigInt(nonce), 8)], program)[0]);
}

/** `create_with_seed(base, seed, owner)`: the address SHA-256(base ‖ seed ‖ owner). */
export const seedAddress = (base, seed, owner) => sha256(key(base), seed, key(owner));
/** `account::request::buffer_seed`: the request address's first 32 hex digits. */
export const bufferSeed = (request) => utf8(hex(key(request)).slice(0, 32));
/** `account::request::template_seed`: `t`, then the request address's first 31 hex digits. */
export const templateSeed = (request) => utf8("t" + hex(key(request)).slice(0, 31));
/** `account::request::results_seed`: `r`, then the request address's first 31 hex digits. */
export const resultsSeed = (request) => utf8("r" + hex(key(request)).slice(0, 31));

/** A request template as seats receive it (`pqtlsn_tls::request::encode_template`): `u32 len ‖
 *  text with private bytes zeroed ‖ u32 count ‖ count × (u32 start, u32 end)`, big-endian. Null
 *  unless `b` is exactly one such encoding with its private bytes zero (as `decode_template`). */
/** The row of the table of combinations (`C`: combos.json, printed from the wire crate's `combos`,
 * the one place a combination is supported or refused) for a request's policy: found by the
 * policy's bytes as the account holds them (`H` its decoded head). A supported row says what
 * serves it (`engines`, `splits`, `seats`); a refused one names its rule (`refused`) and carries
 * the rule's message (`why`). `null`: bytes no row has. */
export function combination(C, H) {
  const key = [H.MODE, H.REQUEST_SHAPE, H.CHECK, H.PROVER_PAY, H.ENGINES, H.ANSWER].map((b) => Number(b ?? 0)).join(".");
  const row = C.policies.find((p) => p.key === key);
  if (!row) return null;
  return row.refused ? { ...row, why: (C.rules.find((x) => x.name === row.refused) || {}).why || "" } : row;
}

export function decodeTemplate(b) {
  if (!b || b.length < 8) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  const len = dv.getUint32(0, false);
  if (4 + len + 4 > b.length) return null;
  const text = b.subarray(4, 4 + len);
  const count = dv.getUint32(4 + len, false);
  if (count > text.length || 8 + len + 8 * count !== b.length) return null;
  const ranges = [];
  for (let i = 0, at = 8 + len; i < count; i++, at += 8) {
    const s = dv.getUint32(at, false), e = dv.getUint32(at + 4, false);
    if (s > e || e > text.length || text.subarray(s, e).some((x) => x !== 0)) return null;
    ranges.push([s, e]);
  }
  return { text, ranges };
}

/** `{ field: value }` of a table `t` ({ fields: [{ name, at, len, ty }] }) read at `base` in `b`:
 *  integers for u8..u64 (u64 as BigInt), bytes otherwise; a field past the end is left out. */
export function decode(t, b, base = 0) {
  const out = {};
  for (const f of t.fields) {
    if (base + f.at + f.len > b.length) continue;
    const isInt = /^u(8|16|32|64)\b/.test(f.ty) && [1, 2, 4, 8].includes(f.len);
    out[f.name] = isInt ? uint(b, base + f.at, f.len) : b.slice(base + f.at, base + f.at + f.len);
  }
  return out;
}

/** Bytes of a seat account whose keys have `height` (`seat::len`): the fixed part (layouts.json
 *  `seat.len`, where `LEAVES` starts), then the leaf bitmap, one bit per leaf. */
export const seatLen = (L, height) => L.seat.len + Math.ceil(2 ** height / 8);

/** The key height of seat account data `d` (`seat::height_of`): its magic, a HEIGHT from 1 to
 *  `jorts::MAX_HEIGHT` and exactly `seatLen` of it bytes; null for anything else. `L` is
 *  layouts.json. */
export function seatHeight(L, d) {
  if (!d || d.length <= L.seat.len || ascii(d.subarray(0, 8)) !== L.magic.seat) return null;
  const h = d[L.seat.fields.find((f) => f.name === "HEIGHT").at];
  return h >= 1 && h <= L.seat_consts.MAX_HEIGHT && d.length === seatLen(L, h) ? h : null;
}

/** The data of `acc` (`{ owner, data }`, as an RPC read gives it) when it is an account of the
 *  program `owner` (base58) in the layout of table `t` (`{ magic, len }`): its first 8 bytes the
 *  magic, its length `t.len` (at least `t.len` with `min`, for an account with a tail). Null for
 *  anything else at the address: no account, another program's, an empty one someone funded,
 *  another layout. Every account a page shows from the chain is read through this, never decoded
 *  first and checked after. */
export function owned(acc, owner, t, { min = false } = {}) {
  if (!acc || acc.owner !== owner || !acc.data) return null;
  const d = acc.data;
  if (min ? d.length < t.len : d.length !== t.len) return null;
  return ascii(d.subarray(0, 8)) === t.magic ? d : null;
}

/** layouts.json's tables of a `pqtlsn/statement`: kinds 1, 2 and 4 share one, kind 3 has its own. */
export const STATEMENT_TABLES = { shared: "statement_pqtlsn_statement_kinds_1_2_and_4", resumed: "statement_pqtlsn_statement_kind_3" };

/** The layouts, with lookups. `L` is layouts.json parsed. */
export class Layouts {
  constructor(L) {
    this.L = L;
    this.tagName = Object.fromEntries(Object.entries(L.tags).map(([n, t]) => [t, n]));
    this.stateName = Object.fromEntries(Object.entries(L.states).map(([n, v]) => [v, n]));
  }

  /** `{ field: value }` of a fixed table: integers for u8..u64 (u64 as BigInt), bytes otherwise. */
  fields(table, b, base = 0) {
    const t = this.L[table];
    if (!t) throw new Error(`no table ${table}`);
    return decode(t, b, base);
  }

  /** Which account a program's data is, by its magic and length. */
  kind(data) {
    const m = ascii(data.subarray(0, 8));
    const M = this.L.magic;
    if (seatHeight(this.L, data) !== null) return { kind: "seat", magic: m };
    if (this.isRequest(data)) return { kind: "request", magic: m, version: m[7] };
    if (m === M.key) return { kind: "key", magic: m };
    // Same family, another version: the last character is the layout's version.
    for (const [k, mm] of Object.entries(M)) {
      if (m.slice(0, 7) === mm.slice(0, 7)) return { kind: "unknown", family: k, magic: m, version: m[7] };
    }
    return { kind: "unknown", magic: m, family: null };
  }

  /** A seat account's fields, and `LEAVES`, its leaf bitmap (the bytes after the fixed part). */
  seat(data) {
    const out = this.fields("seat", data);
    for (const f of this.L.seat.fields) if (!(f.name in out)) out[f.name] = null;
    out.LEAVES = data.slice(this.L.seat.len);
    return out;
  }


  /** Whether `data` is a request account: its magic, and at least its head. */
  isRequest(data) {
    return ascii(data.subarray(0, 8)) === this.L.magic.request && data.length >= this.L.request_head.len;
  }

  /** A request account: its head, queries, result rows, listed and struck seats. A pool request's
   *  template bytes are in its template buffer (`requestTemplate`). */
  request(data) {
    if (!this.isRequest(data)) throw new Error(`not a request these decoders know: ${ascii(data.subarray(0, 8))}`);
    const h = decode(this.L.request_head, data);
    const c = this.L.request_consts;
    const n = Math.min(h.N_QUERIES, c.MAX_QUERIES);
    const queries = [];
    const Q = c.QUERY;
    const queryBytes = [];
    for (let k = 0; k < n; k++) queryBytes.push(data.slice(Q + k * c.QUERY_SIZE, Q + (k + 1) * c.QUERY_SIZE));
    for (const b of queryBytes) queries.push(this.query(b));
    // Query 0's result is in the head; the others in rows at RESULTS.
    const results = [];
    if (n > 0) results.push({ code: h.RESULT_CODE, kind: h.RESULT_KIND, value: h.RESULT_VALUE.slice(0, h.RESULT_LEN) });
    for (let k = 1; k < n; k++) {
      const at = h.RESULTS + (k - 1) * c.RESULT_ROW_LEN;
      if (!h.RESULTS || at + c.RESULT_ROW_LEN > data.length) break;
      const row = data.subarray(at, at + c.RESULT_ROW_LEN);
      results.push({ code: uint(row, 0, 4), kind: row[4], value: row.slice(8, 8 + row[5]) });
    }
    // Each response's entry, right after the result rows (`request::ENTRY_LEN` each): the code of
    // its first query that did not match and that query, whether it was read whole, its Date.
    const entries = [];
    for (let i = 0; i < Math.min(h.N_REQUESTS, c.MAX_REQUESTS); i++) {
      const at = h.RESULTS + (Math.max(n, 1) - 1) * c.RESULT_ROW_LEN + i * c.ENTRY_LEN;
      if (!h.RESULTS || at + c.ENTRY_LEN > data.length) break;
      const e = data.subarray(at, at + c.ENTRY_LEN);
      entries.push({ code: uint(e, 0, 4), query: e[4], whole: (e[5] & 1) === 1, firstMatch: (e[5] & 2) === 2, date: uint(e, 8, 8) });
    }
    const url = h.URL.slice(0, Math.min(h.URL_LEN, h.URL.length));
    // The seats it lists (N_SEATS of the MAX_SEATS slots at SEATS); the serving one is SEAT, zero
    // until a Commit recorded it.
    const seats = [];
    for (let k = 0; k < Math.min(h.N_SEATS, c.MAX_SEATS); k++) seats.push(h.SEATS.slice(32 * k, 32 * (k + 1)));
    // The listed seats a Reopen struck from this request (bit k of STRUCK is SEATS[k]).
    const struck = seats.filter((_, k) => (h.STRUCK >> k) & 1);
    // The provers a pool request lists (N_PROVERS of the MAX_PROVERS slots at PROVERS): the first
    // may commit at any slot, the others from `fallbacksFrom` (OPENED_SLOT + PROVER_WINDOW_SLOTS,
    // `request::commit_from`); none listed, any prover.
    const provers = [];
    for (let k = 0; k < Math.min(h.N_PROVERS, c.MAX_PROVERS); k++) provers.push(h.PROVERS.slice(32 * k, 32 * (k + 1)));
    const fallbacksFrom = h.OPENED_SLOT + BigInt(c.PROVER_WINDOW_SLOTS);
    return { head: h, queries, queryBytes, queryAt: Q, results, entries, url, seats, struck, provers, fallbacksFrom };
  }

  /** The address of the results account of the request at `request` made by `requester` under
   *  `program` (responses 1.. of a list keep their rows there): `create_with_seed(requester,
   *  results_seed(request), program)`. */
  resultsAccount(program, requester, request) {
    return seedAddress(requester, resultsSeed(request), program);
  }

  /** Each response of a decoded request `r` (`request`) at address `request`: `{ i, entry, read,
   *  values, usable }`. `read`: the program read it to its end (`i` below RESPONSES and its entry
   *  whole); `values` each query's `{ code, kind, value }` as the program wrote them (response 0's
   *  in the request account, the others' in `results`, `{ address, data }` of the results account as
   *  read, or null where that account is not given or is not this request's: as `account::response`,
   *  taken only at the address `resultsAccount` derives for the request under `program`, since the
   *  request's response buffer carries the same head at a length its submitter chose); `usable`:
   *  what `account::response` returns it for (a concluded FULFILLED, UNANSWERED or NO_ANSWER
   *  request, read, every query matched). */
  responses(r, request, program, results = null) {
    const h = r.head, c = this.L.request_consts, S = this.L.states;
    const q = r.queries.length, n = Math.min(h.N_REQUESTS, c.MAX_REQUESTS);
    const len = n > 1 ? c.RESULTS_HEAD + (n - 1) * q * c.RESULT_ROW_LEN : 0;
    const resultsOk = n <= 1 || (!!results && eq(key(results.address), this.resultsAccount(program, h.REQUESTER, request))
      && results.data.length === len && eq(results.data.subarray(0, c.RESULTS_HEAD), key(request)));
    if (results && resultsOk) results = results.data;
    const concluded = [S.FULFILLED, S.UNANSWERED, S.NO_ANSWER].includes(h.STATE);
    const out = [];
    for (let i = 0; i < n; i++) {
      const entry = r.entries[i] || null;
      const read = !!entry && entry.whole && i < h.RESPONSES;
      let values = null;
      if (i === 0) {
        // Query 0's value is in the head; its code is the entry's when query 0 failed first.
        values = r.results.map((v, k) => (k === 0 ? { ...v, code: entry && entry.query === 0 ? entry.code : 0 } : v));
      } else if (resultsOk) {
        values = [];
        for (let k = 0; k < q; k++) {
          const at = c.RESULTS_HEAD + ((i - 1) * q + k) * c.RESULT_ROW_LEN;
          const row = results.subarray(at, at + c.RESULT_ROW_LEN);
          values.push({ code: uint(row, 0, 4), kind: row[4], value: row.slice(8, 8 + Math.min(row[5], 128)) });
        }
      }
      out.push({ i, entry, read, values, usable: concluded && read && entry.code === 0 && q >= 1 && resultsOk });
    }
    return out;
  }

  /** The address of the template buffer of the request at `request` made by `requester` under
   *  `program`: `create_with_seed(requester, template_seed(request), program)`. */
  templateBuffer(program, requester, request) {
    return seedAddress(requester, templateSeed(request), program);
  }

  /** A pool request's template from its template buffer (`account::request::request_template`):
   *  `buffer` the buffer account's data, `data` the request account's, `request` its address. Null
   *  unless the buffer's head names the request, its length is the head and TEMPLATE_LEN, and the
   *  bytes' template digest is the request's TEMPLATE. */
  requestTemplate(request, data, buffer) {
    if (!this.isRequest(data) || !buffer) return null;
    const h = decode(this.L.request_head, data), c = this.L.request_consts;
    const n = h.TEMPLATE_LEN;
    if (!(n >= 1 && n <= this.L.limits["request::MAX_TEMPLATE"]) || buffer.length !== c.BUFFER_HEAD + n || !eq(buffer.subarray(0, c.BUFFER_HEAD), key(request))) return null;
    const t = buffer.slice(c.BUFFER_HEAD);
    const dom = this.L.domains.find((d) => d.domain.endsWith("request-template")).domain;
    return eq(keccak256(utf8(dom), t), h.TEMPLATE) ? t : null;
  }

  /** A `pqtlsn_sol_extract::Query`. */
  query(b) {
    const f = this.fields("query", b);
    const Q = this.L.query_consts;
    // The struct's array fields, element by element.
    const segIndex = (i) => uint(f.seg_index, 4 * i, 4);
    const path = [];
    let start = 0;
    for (let i = 0; i < f.nseg && i < Q.MAX_SEGS; i++) {
      if (f.seg_kind[i] === Q.SEG_KEY) {
        const end = f.seg_end[i];
        path.push({ key: ascii(f.path.subarray(start, end)) });
        start = end;
      } else path.push({ index: segIndex(i) });
    }
    return {
      kind: f.extract_kind === Q.EXTRACT_JSON ? "json" : "range",
      expectedType: f.expected_type,
      contentType: ascii(f.ctype.subarray(0, f.ctype_len)),
      maxBody: f.max_body,
      requireDate: f.require_date === 1,
      rangeOffset: f.range_offset,
      rangeLen: f.range_len,
      path,
    };
  }

  /** A `pqtlsn/statement` (`pqtlsn_wire::statement`): its tag and version checked, its kind read
   *  from its head and the kind's table applied, its length the kind's. `kind` 1 (shared handshake,
   *  relayed release) names `resp_commit`, kind 2 (deferred release, what `Commit` takes for a
   *  public request) `pad_commit`, kind 4 (sealed release, what it takes for a sealed request)
   *  `masked_commit`, kind 3 (partitioned resumption) `position` and `resp_commit`. Anything else
   *  is refused, never read as one of them. */
  statement(b) {
    const c = this.L.statement_consts;
    const head = this.L[STATEMENT_TABLES.shared];
    const at = (name) => head.fields.find((f) => f.name === name).at;
    if (b.length < at("kind") + 1) throw new Error(`a statement of ${b.length} bytes`);
    if (ascii(b.subarray(0, c.TAG.length)) !== c.TAG) throw new Error(`not a ${c.TAG}: ${ascii(b.subarray(0, c.TAG.length))}`);
    if (b[at("version")] !== c.VERSION) throw new Error(`${c.TAG} version ${b[at("version")]}, not ${c.VERSION}`);
    const kind = b[at("kind")];
    const K = c.KINDS;
    const table = kind === K.RESUMED ? STATEMENT_TABLES.resumed : [K.SHARED_RELAYED, K.SHARED_DEFERRED, K.SHARED_SEALED].includes(kind) ? STATEMENT_TABLES.shared : null;
    if (!table) throw new Error(`${c.TAG} of kind ${kind}, which version ${c.VERSION} does not have`);
    if (b.length !== this.L[table].len) throw new Error(`a kind ${kind} statement is ${this.L[table].len} bytes, not ${b.length}`);
    const s = this.fields(table, b);
    if (kind === K.SHARED_RELAYED) { s.resp_commit = s.pad_commit; delete s.pad_commit; }
    if (kind === K.SHARED_SEALED) { s.masked_commit = s.pad_commit; delete s.pad_commit; }
    return s;
  }

  /** The prover's admission block of a sol-pqtlsn session (`pqtlsn_sol_wire::context::Admission`). */
  admission(b) {
    if (b.length !== this.L.admission_block.len) throw new Error(`an admission block is ${this.L.admission_block.len} bytes, not ${b.length}`);
    return this.fields("admission_block", b);
  }

  /** `CREATE_REQUEST` data (with its tag), its variable fields placed by their lengths: a `_len`
   *  field adds its value in bytes to the offsets after it, a count with a `unit` (`n_provers`) its
   *  value times the unit. `provers` is the listed provers' 32-byte keys, in order. */
  createRequest(d) {
    const t = this.L.create_request_data;
    const lens = {};
    const out = {};
    for (const f of t.fields) {
      const at = f.at + f.after.reduce((s, v) => s + lens[v], 0);
      const len = typeof f.len === "number" ? f.len : f.len === "rest" ? d.length - at : lens[f.len];
      if (at + len > d.length) throw new Error(`CREATE_REQUEST: ${f.name} runs past the data`);
      const v = d.subarray(at, at + len);
      if (f.unit) lens[f.name] = uint(d, at, len) * f.unit;
      else if (f.name.endsWith("_len")) lens[f.name] = uint(d, at, len);
      out[f.name] = /^u(8|16|32|64)$/.test(f.ty) ? uint(d, at, len) : v.slice();
    }
    const pv = out.provers;
    out.provers = [];
    for (let at = 0; at < pv.length; at += 32) out.provers.push(pv.slice(at, at + 32));
    const qs = this.L.request_consts.QUERY_SIZE;
    const qb = out.queries;
    if (qb.length % qs) throw new Error(`CREATE_REQUEST: ${qb.length} query bytes, not a multiple of ${qs}`);
    out.queries = [];
    out.queryBytes = [];
    for (let at = 0; at < qb.length; at += qs) { out.queryBytes.push(qb.slice(at, at + qs)); out.queries.push(this.query(qb.subarray(at, at + qs))); }
    return out;
  }

  /** Data of `tag` decoded into its fields, by the derived tables; `null` for a tag with none. */
  ixData(d) {
    const tag = d[0];
    const name = this.tagName[tag];
    const T = this.L;
    const take = (table) => this.fields(table, d);
    switch (name) {
      case "COMMIT": {
        // A public request's (the pad and salt posted) or a sealed one's (the pad sealed to its
        // recipient, which nothing here can open), told apart by their lengths.
        const sealed = T.commit_data_of_a_sealed_request;
        if (d.length === sealed.len) {
          const f = take("commit_data_of_a_sealed_request");
          return { name, sealed: true, statement: this.statement(f.statement), statementBytes: f.statement, sealed_pad: f.sealed_pad };
        }
        if (d.length !== T.commit_data.len) throw new Error(`COMMIT data is ${T.commit_data.len} or ${sealed.len} bytes, not ${d.length}`);
        const f = take("commit_data");
        return { name, sealed: false, statement: this.statement(f.statement), statementBytes: f.statement, pad: f.pad, salt: f.salt };
      }
      case "WRITE": {
        const at = T.write_data.fields.find((x) => x.name === "bytes").at;
        return { name, offset: take("write_data").offset, bytes: d.slice(at) };
      }
      case "RELEASE": {
        if (d.length !== T.release_data.len) throw new Error(`RELEASE data is ${T.release_data.len} bytes, not ${d.length}`);
        return { name, ...take("release_data") };
      }
      case "CREATE_REQUEST": {
        const c = this.createRequestNamed(d);
        return { name, ...c };
      }
      case "OPEN": return { name, budget: d.length >= 5 ? uint(d, 1, 4) : null };
      case undefined:
        return { name: `tag ${tag} (not in these layouts: retired or newer)` };
      default: return { name };
    }
  }

  /** The account list of instruction `name` as its tag's doc comment gives it (layouts.json
   *  `accounts`); a `CREATE_REQUEST` (`d` its decoded data) without the entries its request does not
   *  take: a self request's template buffer, a single request's results account. */
  accountList(name, d = null) {
    const list = this.L.accounts[name] || [];
    if (name === "CREATE_REQUEST" && d) return list.filter((a) => (d.mode === this.L.modes.POOL || !/\(pool only\)/.test(a)) && (d.n_requests > 1 || !/\(more than one request only\)/.test(a)));
    return list;
  }

  /** `{ role: address }` of an instruction's accounts, by `accountList`; `{}` for an instruction
   *  with no list there. */
  roles(name, addresses, d = null) {
    return Object.fromEntries(this.accountList(name, d).map((a, i) => [a.split(" ")[0], addresses[i]]).filter(([, a]) => a));
  }

  /** The seats a `CREATE_REQUEST` (`d` its decoded data) lists: its accounts from the list's
   *  `seat...` entry on. */
  listedSeats(addresses, d) {
    const at = this.accountList("CREATE_REQUEST", d).findIndex((a) => a.startsWith("seat"));
    return at < 0 ? [] : addresses.slice(at);
  }

  createRequestNamed(d) {
    const c = this.createRequest(d);
    // The generator names the variable fields as LAYOUTS.md prints them.
    return {
      request_bump: c.request_bump, escrow_bump: c.escrow_bump,
      nonce: c.nonce, prover_fee: c.prover_fee, seat_fee: c.seat_fee, deadline_slot: c.deadline_slot,
      mode: c.mode, shape: c.shape, prover_pay: c.prover_pay, check: c.check, engines: c.engines, answer: c.answer, recipient: c.recipient,
      n_requests: c.n_requests, max_response_records: c.max_response_records, max_response_bytes: c.max_response_bytes,
      provers: c.provers, spki_sha256: c.spki_sha256, server_name: c.name,
      template: c.template, url: c.url, queries: c.queries, queryBytes: c.queryBytes,
    };
  }
}
