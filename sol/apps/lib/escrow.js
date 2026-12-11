// The two-sided escrow (sol/escrow, docs/ESCROW.md) and the sol-pqtlsn request that answers a
// bet, for the escrow page: the query and request template a bet pins, the bet decoded by
// layouts-sol.json, its terms hash, and the instructions `pqtlsn-sol escrow` and `create-request`
// send. Offsets come from the generated layouts (layouts.json: the wire crate's; layouts-sol.json:
// the escrow crate's); each builder is checked against the Rust client (test/encode.test.mjs).

import { decode, ascii, b58encode, b58decode, hex, unhex, isZero, utf8 } from "../explorer/codec.js";
import { keccak256 } from "../explorer/crypto.js";

const le = (n, bytes) => { const o = new Uint8Array(bytes); let v = BigInt(n); for (let i = 0; i < bytes; i++) { o[i] = Number(v & 255n); v >>= 8n; } return o; };
const be32 = (n) => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const cat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
const key = (k) => (typeof k === "string" ? b58decode(k) : k);
const meta = (k, signer, writable) => ({ key: key(k), signer, writable });
const field = (t, name) => { const f = t.fields.find((x) => x.name === name); if (!f) throw new Error(`no field ${name} in ${t.title}`); return f; };

export const TYPES = { raw: 0, string: 1, number: 2, bool: 3, null: 4 };

/** A JSON-pointer query (`Query::json`) encoded by layouts.json's query table, as `pqtlsn-sol
 *  escrow propose` and `create-request` build it: `/a/0/b` (a segment that parses as a u32 is an
 *  index), the type, the content type the response must carry, the body's size limit, and whether
 *  the server's `Date` is required. */
export function encodeQuery(L, { pointer, type = "number", contentType = "application/json", maxBody = 65536, requireDate = false }) {
  const Q = L.query, C = L.query_consts;
  if (!pointer.startsWith("/") && pointer !== "") throw new Error("a JSON pointer starts with /");
  const segs = pointer === "" ? [] : pointer.split("/").slice(1);
  if (segs.length > C.MAX_SEGS) throw new Error(`at most ${C.MAX_SEGS} segments`);
  const out = new Uint8Array(Q.len);
  const put = (name, bytes) => { const f = field(Q, name); if (bytes.length > f.len) throw new Error(`${name}: at most ${f.len} bytes`); out.set(bytes, f.at); };
  const ct = utf8(contentType);
  put("max_body", le(maxBody, 4));
  put("extract_kind", [C.EXTRACT_JSON]);
  put("expected_type", [TYPES[type] ?? type]);
  put("require_date", [requireDate ? 1 : 0]);
  put("ctype_len", [ct.length]);
  put("nseg", [segs.length]);
  put("ctype", ct);
  const segIndex = field(Q, "seg_index"), segKind = field(Q, "seg_kind"), segEnd = field(Q, "seg_end"), path = field(Q, "path");
  let end = 0;
  segs.forEach((s, i) => {
    const n = /^\+?[0-9]+$/.test(s) ? Number(s.replace(/^\+/, "")) : NaN;
    if (Number.isSafeInteger(n) && n <= 0xffffffff) {
      out[segKind.at + i] = C.SEG_INDEX;
      out.set(le(n, 4), segIndex.at + 4 * i);
    } else {
      const k = utf8(s);
      if (end + k.length > path.len) throw new Error(`the pointer's keys exceed ${path.len} bytes`);
      out.set(k, path.at + end);
      end += k.length;
      out[segKind.at + i] = C.SEG_KEY;
    }
    if (end > 255) throw new Error("the pointer's keys are too long");
    out[segEnd.at + i] = end;
  });
  return out;
}

/** An https URL as `pqtlsn prove` reads it (crates/pqtlsn-cli `parse_https_url`). */
export function parseUrl(url) {
  if (!url.startsWith("https://")) throw new Error("only https:// URLs");
  const rest = url.slice(8);
  if (rest.includes("#") || rest.includes("@")) throw new Error("no fragment or userinfo in the URL");
  const i = rest.indexOf("/");
  const authority = i >= 0 ? rest.slice(0, i) : rest, path = i >= 0 ? rest.slice(i) : "/";
  const c = authority.lastIndexOf(":");
  const host = c >= 0 ? authority.slice(0, c) : authority;
  if (!host || /[\0\r\n\s]/.test(authority)) throw new Error("not a URL host");
  if (/[\0\r\n]/.test(path)) throw new Error("not a URL path");
  const port = c >= 0 ? Number(authority.slice(c + 1)) : 443;
  if (!(Number.isInteger(port) && port >= 1 && port <= 65535 && (c < 0 || /^[1-9][0-9]*$/.test(authority.slice(c + 1))))) throw new Error("not a URL port");
  return { host, port, path };
}

/** The public GET a prover sends for `url` (pqtlsn_tls::http::build_get_request with no extra
 *  header, as `pqtlsn notarize` builds it: Host names a port other than 443), encoded as seats
 *  receive it (`encode_template`, no private range), and its digest (`template_digest`: Keccak-256
 *  of "pqtlsn/request-template" and the encoding). A port is in the template, so a bet's terms
 *  name it; nothing binds the port a prover dials (docs/ESCROW.md). */
export function getTemplate(url) {
  const { host, port, path } = parseUrl(url);
  const hostHeader = port === 443 ? host : `${host}:${port}`;
  const text = utf8(`GET ${path} HTTP/1.1\r\nHost: ${hostHeader}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
  const encoded = cat(be32(text.length), text, be32(0));
  return { host, port, text, encoded, digest: templateDigest(encoded) };
}
export const templateDigest = (encoded) => keccak256(utf8("pqtlsn/request-template"), encoded);

/** `pqtlsn_escrow::decimal_e18`'s acceptance: a decimal a GE/GT/LE/LT rule reads. */
export function decimalOk(s) {
  const m = /^(-?)([0-9]+)(?:\.([0-9]+))?$/.exec(s);
  if (!m) return false;
  const [, , int, frac = ""] = m;
  return int.length <= 20 && !(int.length > 1 && int[0] === "0") && frac.length <= 18;
}

export const RULES = { ge: 1, gt: 2, le: 3, lt: 4, eq: 5 };
export const RULE_WORDS = { 1: "value ≥ strike", 2: "value > strike", 3: "value ≤ strike", 4: "value < strike", 5: "value = strike (bytes)" };
export const STATE_WORDS = ["PROPOSED", "ACTIVE", "WINDOW", "SETTLED", "REFUNDED"];
export const ROW_WORDS = {
  0: "a concession: the other party has both stakes",
  1: "a party's own seat said the other side: that side has both stakes",
  2: "each party's own seat said the side against itself… contested: each party its stake",
  3: "neutral seats (at least q) said one side, none the other: that side has both stakes",
  4: "neutral seats said both sides: contested, each party its stake",
  5: "fewer than q neutral seats said one side: each party its stake",
  6: "nothing by the expiry: each party its stake",
};

/** `Propose` data (after the tag), `Propose::encode`. `p`: partyB, id, stakeA, stakeB, notBefore,
 *  acceptDeadlineSlot, windowSlots, expirySlot, maxSkewS, rule, q, nNeutral, nameOnly, keys
 *  (32-byte SPKI hashes), strikeKind, strike (text), queryIndex, baseProgram, template (32), name,
 *  query (bytes). */
export function encodePropose(p) {
  const keys = cat(...(p.keys || []));
  const strike = utf8(p.strike), name = utf8(p.name);
  if (strike.length > 128 || name.length > 255 || keys.length > 32 * 4) throw new Error("terms beyond their limits");
  return cat(key(p.partyB), ...[p.id, p.stakeA, p.stakeB, p.notBefore, p.acceptDeadlineSlot, p.windowSlots, p.expirySlot].map((v) => le(v, 8)), le(p.maxSkewS, 4),
    Uint8Array.of(p.rule, p.q, p.nNeutral, p.nameOnly ? 1 : 0, keys.length / 32), keys, Uint8Array.of(p.strikeKind, strike.length), strike,
    Uint8Array.of(p.queryIndex || 0), key(p.baseProgram), p.template, Uint8Array.of(name.length), name, p.query);
}

/** The escrow program's PDAs and instructions (sol/client/src/escrow.rs `EscrowIx`). */
export class EscrowIx {
  constructor({ program, mint, token = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", system = new Uint8Array(32), pda }) {
    Object.assign(this, { program: key(program), mint: key(mint), token: key(token), system: key(system), pda });
  }
  async bet(a, b, id) { return (await this.pda([utf8("bet"), key(a), key(b), le(id, 8)], this.program))[0]; }
  async vault(bet) { return (await this.pda([utf8("bvault"), key(bet)], this.program))[0]; }
  ix(keys, data) { return { program: this.program, keys, data }; }
  async propose(partyA, aToken, seats, p) {
    const bet = await this.bet(partyA, p.partyB, p.id);
    return this.ix([meta(partyA, true, true), meta(bet, false, true), meta(await this.vault(bet), false, true), meta(aToken, false, true), meta(this.mint, false, false), meta(this.token, false, false), meta(this.system, false, false), ...seats.map((s) => meta(s, false, false))],
      cat(Uint8Array.of(0), encodePropose(p)));
  }
  async accept(partyB, bet, bToken, termsHash) {
    return this.ix([meta(partyB, true, false), meta(bet, false, true), meta(await this.vault(bet), false, true), meta(bToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], cat(Uint8Array.of(1), termsHash));
  }
  async closeLike(tag, payer, bet, aToken, partyA) {
    return this.ix([meta(payer, true, false), meta(bet, false, true), meta(await this.vault(bet), false, true), meta(aToken, false, true), meta(this.mint, false, false), meta(this.token, false, false), meta(partyA, false, true)], Uint8Array.of(tag));
  }
  cancel(payer, bet, aToken, partyA) { return this.closeLike(2, payer, bet, aToken, partyA); }
  close(payer, bet, aToken, partyA) { return this.closeLike(6, payer, bet, aToken, partyA); }
  submit(payer, bet, request) { return this.ix([meta(payer, true, false), meta(bet, false, true), meta(request, false, false)], Uint8Array.of(3)); }
  async concede(loser, bet, winnerToken) {
    return this.ix([meta(loser, true, false), meta(bet, false, true), meta(await this.vault(bet), false, true), meta(winnerToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], Uint8Array.of(4));
  }
  async settle(payer, bet, aToken, bToken) {
    return this.ix([meta(payer, true, false), meta(bet, false, true), meta(await this.vault(bet), false, true), meta(aToken, false, true), meta(bToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], Uint8Array.of(5));
  }
}

/** A bet decoded by `S.escrow` (layouts-sol.json), with its terms hash recomputed from its bytes;
 *  null when the magic or size is not the layouts'. */
export function decodeBet(d, S) {
  const B = S.escrow.bet, C = S.escrow.consts;
  if (d.length !== B.len || ascii(d.subarray(0, 8)) !== B.magic) return null;
  const f = decode(B, d);
  const nN = Math.min(f.N_NEUTRAL, C.MAX_NEUTRAL), nK = Math.min(f.N_KEYS, C.MAX_KEYS);
  const bits = (m) => Array.from({ length: 10 }, (_, j) => j).filter((j) => m & (1 << j));
  return {
    state: STATE_WORDS[f.STATE] || `state ${f.STATE}`, stateCode: f.STATE, row: f.ROW, winner: ["", "A", "B", "refund"][f.WINNER] ?? "?",
    forA: bits(f.FOR_A), forB: bits(f.FOR_B), nEvidence: f.N_EVIDENCE, windowEndSlot: f.WINDOW_END_SLOT, settleSlot: f.SETTLE_SLOT,
    termsHash: f.TERMS_HASH, termsHashComputed: keccak256(utf8(S.escrow.domains.TERMS), d.subarray(C.TERMS)),
    partyA: b58encode(f.PARTY_A), partyB: b58encode(f.PARTY_B), id: f.ID, stakeA: f.STAKE_A, stakeB: f.STAKE_B, notBefore: Number(f.NOT_BEFORE),
    acceptDeadlineSlot: f.ACCEPT_DEADLINE_SLOT, windowSlots: f.WINDOW_SLOTS, expirySlot: f.EXPIRY_SLOT, maxSkewS: f.MAX_SKEW_S,
    rule: f.RULE, q: f.Q, nameOnly: f.NAME_ONLY === 1, strikeKind: f.STRIKE_KIND, strike: ascii(f.STRIKE.subarray(0, f.STRIKE_LEN)), queryIndex: f.QUERY_INDEX,
    name: ascii(f.NAME.subarray(0, f.NAME_LEN)), baseProgram: b58encode(f.BASE_PROGRAM), topicId: f.TOPIC_ID, template: f.TEMPLATE,
    seatA: b58encode(f.SEAT_A), seatB: b58encode(f.SEAT_B), neutral: Array.from({ length: nN }, (_, j) => b58encode(f.NEUTRAL.subarray(32 * j, 32 * j + 32))),
    keys: Array.from({ length: nK }, (_, j) => f.KEYS.subarray(32 * j, 32 * j + 32)), query: f.QUERY,
  };
}

/** The query a request or bet stores, back in words: `{ pointer, type, contentType, maxBody,
 *  requireDate }`, or null for a byte-range query. */
export function readQuery(L, q) {
  const Q = L.query, C = L.query_consts;
  const f = decode(Q, q);
  if (f.extract_kind !== C.EXTRACT_JSON) return null;
  const segs = [];
  let start = 0;
  for (let i = 0; i < f.nseg; i++) {
    if (f.seg_kind[i] === C.SEG_INDEX) segs.push(String(new DataView(f.seg_index.buffer, f.seg_index.byteOffset + 4 * i, 4).getUint32(0, true)));
    else { segs.push(ascii(f.path.subarray(start, f.seg_end[i]))); }
    start = f.seg_end[i];
  }
  const type = Object.entries(TYPES).find(([, v]) => v === f.expected_type)?.[0] || `type ${f.expected_type}`;
  return { pointer: segs.map((s) => "/" + s).join(""), type, contentType: ascii(f.ctype.subarray(0, f.ctype_len)), maxBody: f.max_body, requireDate: f.require_date === 1 };
}

/** A pool request asking exactly a bet's question (`CreateRequest`, layouts.json's
 *  create_request_data in field order): `c` holds nonce, proverFee, seatFee, deadlineSlot,
 *  claimWindow, prover (32 or null for any), spki (32), name, templateBytes (the encoding),
 *  url, query. Accounts as `Ix::create_request` with the requester paying. */
export async function poolRequestIx({ L, pda, program, mint, builderToken, token = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }, requester, requesterToken, seat, c) {
  const T = L.create_request_data;
  const name = utf8(c.name), url = utf8(c.url);
  const d = cat(Uint8Array.of(T.tag), ...[c.nonce, c.proverFee, c.seatFee, c.deadlineSlot, c.claimWindow].map((v) => le(v, 8)),
    Uint8Array.of(L.modes.POOL, L.shapes.JOINT, L.disclosure.FULL, L.prover_pay.ON_ANSWER, c.check || 0), new Uint8Array(L.request_consts.FACT_POLICY_LEN),
    c.prover ? key(c.prover) : new Uint8Array(32), c.spki, Uint8Array.of(name.length), name, templateDigest(c.templateBytes),
    le(c.templateBytes.length, 2), c.templateBytes, le(url.length, 2), url, c.query);
  // The fixed head must sit where the layouts say (a moved field is a refusal here, not a request
  // the program misreads).
  for (const [n, at] of [["nonce", 1], ["mode", 41], ["prover", 80]]) if (field(T, n).at !== at) throw new Error(`create_request_data.${n} moved: the page is older than these layouts`);
  const p = key(program);
  const req = (await pda([utf8("request"), key(requester), le(c.nonce, 8)], p))[0];
  const esc = (await pda([utf8("escrow"), req], p))[0];
  const names = L.accounts.CREATE_REQUEST;
  const keys = [meta(requester, true, true), meta(requester, true, false), meta(req, false, true), meta(esc, false, true), meta(seat, false, false), meta(requesterToken, false, true),
    meta(mint, false, false), meta(token, false, false), meta(new Uint8Array(32), false, false), meta(builderToken, false, false)];
  if (names.length !== keys.length) throw new Error("CreateRequest's accounts changed: the page is older than these layouts");
  return { ix: { program: p, keys, data: d }, request: req, escrow: esc };
}

export { hex, unhex, isZero };

/** `CreateSeat` of a seat owned by `owner` with first key `pk` (40 bytes) and `expiry` (slot), on the
 *  cluster of `genesis` (32 bytes). The escrow page makes one with a random `pk` nobody holds: a
 *  party's own seat that can never sign, so it never testifies (the bet then rests on its neutral
 *  seats); its link key hash is random too, a key nobody holds. Its address is the digest of what
 *  it was created with (sol-pqtlsn's `Pdas::seat`). */
export async function createSeatIx({ L, pda, program }, owner, genesis, pk, expiry, linkKey) {
  const p = key(program);
  if (linkKey.length !== 32) throw new Error("a link key hash is 32 bytes");
  const created = cat(genesis, pk, le(expiry, 8), linkKey);
  const digest = keccak256(utf8("sol-pqtlsn/seat/v2"), key(owner), created);
  const seat = (await pda([utf8("seat"), digest], p))[0];
  const rec = (await pda([utf8("jorts-key"), pk.subarray(0, 20), pk.subarray(20, 40)], p))[0];
  const names = L.accounts.CREATE_SEAT;
  if (names.length !== 4) throw new Error("CreateSeat's accounts changed: the page is older than these layouts");
  return { seat, ix: { program: p, keys: [meta(owner, true, true), meta(seat, false, true), meta(rec, false, true), meta(new Uint8Array(32), false, false)], data: cat(Uint8Array.of(L.tags.CREATE_SEAT), created) } };
}

/** Whether `d` is a live seat's bytes in a layout these layouts know (the current one, or the
 *  retired one a build still reads). */
export const isSeat = (L, d) => !!d && (d.length === L.seat.len || d.length === L.seat_consts.RETIRED_LEN);
