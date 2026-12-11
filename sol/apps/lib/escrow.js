// The two-sided escrow (sol/escrow, docs/ESCROW.md) and the sol-pqtlsn request that answers a
// bet, for the escrow page: the query and request template a bet pins, the bet decoded by
// layouts-sol.json, its terms hash, and the instructions `pqtlsn-sol escrow` and `create-request`
// send. Offsets come from the generated layouts (layouts.json: the wire crate's; layouts-sol.json:
// the escrow crate's); each builder is checked against the Rust client (test/encode.test.mjs).

import { decode, ascii, b58encode, b58decode, hex, unhex, isZero, utf8, eq } from "../explorer/codec.js";
import { keccak256 } from "../explorer/crypto.js";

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
const be32 = (n) => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const cat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
const key = (k) => (typeof k === "string" ? b58decode(k) : k);
const meta = (k, signer, writable) => ({ key: key(k), signer, writable });
const field = (t, name) => { const f = t.fields.find((x) => x.name === name); if (!f) throw new Error(`no field ${name} in ${t.title}`); return f; };

export const TYPES = { raw: 0, string: 1, number: 2, bool: 3, null: 4 };

/** A JSON-pointer query (`Query::json`) encoded by layouts.json's query table, as `pqtlsn-sol
 *  escrow propose` and `create-request` build it: `/a/0/b` (a segment that parses as a u32 is an
 *  index), the type, the content type the response must carry, the body's size limit, and whether
 *  the server's `Date` is required. What the base program's validator (`Query::validate`) refuses
 *  is refused here: a key with a quote, a backslash or a control byte, a content type that is not
 *  visible ASCII without `;`, a JSON query of no JSON type. */
export function encodeQuery(L, { pointer, type = "number", contentType = "application/json", maxBody = 65536, requireDate = false }) {
  const Q = L.query, C = L.query_consts;
  if (!pointer.startsWith("/") && pointer !== "") throw new Error("a JSON pointer starts with /");
  const segs = pointer === "" ? [] : pointer.split("/").slice(1);
  if (segs.length > C.MAX_SEGS) throw new Error(`at most ${C.MAX_SEGS} segments`);
  const t = TYPES[type] ?? type;
  if (!(t >= C.TYPE_STRING && t <= C.TYPE_NULL)) throw new Error(`${type}: a JSON value is a string, number, bool or null`);
  const out = new Uint8Array(Q.len);
  const put = (name, bytes) => { const f = field(Q, name); if (bytes.length > f.len) throw new Error(`${name}: at most ${f.len} bytes`); out.set(bytes, f.at); };
  const ct = utf8(contentType);
  if (!ct.length || ct.some((b) => b < 0x21 || b > 0x7e || b === 0x3b)) throw new Error("the content type: visible ASCII, no ';'");
  put("max_body", le(maxBody, 4));
  put("extract_kind", [C.EXTRACT_JSON]);
  put("expected_type", [t]);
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
      if (k.some((b) => b < 0x20 || b === 0x22 || b === 0x5c)) throw new Error(`the key ${JSON.stringify(s)}: the base program takes no key with a quote, a backslash or a control character`);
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
 *  (32-byte SPKI hashes), strikeKind, strike (text), queryIndex, template (32), name, query (bytes).
 *  A bet names no base program: the escrow reads the one it was built for. */
export function encodePropose(p) {
  const keys = cat(...(p.keys || []));
  const strike = utf8(p.strike), name = utf8(p.name);
  if (strike.length > 128 || name.length > 255 || keys.length > 32 * 4) throw new Error("terms beyond their limits");
  return cat(key(p.partyB), ...[p.id, p.stakeA, p.stakeB, p.notBefore, p.acceptDeadlineSlot, p.windowSlots, p.expirySlot].map((v) => le(v, 8)), le(p.maxSkewS, 4),
    Uint8Array.of(p.rule, p.q, p.nNeutral, p.nameOnly ? 1 : 0, keys.length / 32), keys, Uint8Array.of(p.strikeKind, strike.length), strike,
    Uint8Array.of(p.queryIndex || 0), p.template, Uint8Array.of(name.length), name, p.query);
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
    name: ascii(f.NAME.subarray(0, f.NAME_LEN)), topicId: f.TOPIC_ID, template: f.TEMPLATE,
    seatA: b58encode(f.SEAT_A), seatB: b58encode(f.SEAT_B), neutral: Array.from({ length: nN }, (_, j) => b58encode(f.NEUTRAL.subarray(32 * j, 32 * j + 32))),
    keys: Array.from({ length: nK }, (_, j) => f.KEYS.subarray(32 * j, 32 * j + 32)), query: f.QUERY,
  };
}

const strict = new TextDecoder("utf-8", { fatal: true });

/** The query a request or bet stores, every term of it: `{ segs, type, contentType, maxBody,
 *  requireDate }` for a JSON query, its segments typed as the chain reads them (`{ key, text }`:
 *  an object member, `text` null when its bytes are not UTF-8; `{ index }`: an array element), or
 *  `{ range: { offset, len }, ... }` for a byte range; null for bytes of neither kind. A key `"0"`
 *  and the index 0, or the key `"a/b"` and the keys `a` then `b`, are different queries: nothing
 *  here joins segments into text. */
export function readQuery(L, q) {
  const Q = L.query, C = L.query_consts;
  if (!q || q.length !== Q.len) return null;
  const f = decode(Q, q);
  const type = f.extract_kind === C.EXTRACT_RANGE ? "raw" : Object.entries(TYPES).find(([, v]) => v === f.expected_type)?.[0] || `type ${f.expected_type}`;
  const head = { type, contentType: ascii(f.ctype.subarray(0, Math.min(f.ctype_len, f.ctype.length))), maxBody: f.max_body, requireDate: f.require_date === 1 };
  if (f.extract_kind === C.EXTRACT_RANGE) return { ...head, range: { offset: f.range_offset, len: f.range_len } };
  if (f.extract_kind !== C.EXTRACT_JSON || f.nseg > C.MAX_SEGS) return null;
  const segs = [];
  let start = 0;
  for (let i = 0; i < f.nseg; i++) {
    if (f.seg_kind[i] === C.SEG_INDEX) segs.push({ index: new DataView(f.seg_index.buffer, f.seg_index.byteOffset + 4 * i, 4).getUint32(0, true) });
    else {
      const k = f.path.slice(start, Math.max(start, f.seg_end[i]));
      let text = null;
      try { text = strict.decode(k); } catch { text = null; }
      segs.push({ key: k, text });
      start = f.seg_end[i];
    }
  }
  return { ...head, segs };
}

/** One segment in words that cannot be mistaken for another: `key "a/b"`, `index 0`. */
export const segWords = (s) => ("index" in s ? `index ${s.index}` : s.text != null ? `key ${JSON.stringify(s.text)}` : `key 0x${hex(s.key)}`);

/** The `{ pointer, type }` a native prover (`pqtlsn bridge` → `pqtlsn prove` → `pqtlsn-sol
 *  create-request`) turns back into exactly the query bytes `q`, at a request's only query, with
 *  its defaults (application/json, 65,536 body bytes, no Date required); null when no pointer text
 *  does (a key holding `/` or digits, another content type, limit or Date rule, a byte range). */
export function nativeQuery(L, q) {
  const r = readQuery(L, q);
  if (!r || !r.segs || !["number", "string", "bool"].includes(r.type)) return null;
  const parts = r.segs.map((s) => ("index" in s ? String(s.index) : s.text));
  if (parts.some((p) => p == null || p.includes("/"))) return null;
  const pointer = parts.map((p) => "/" + p).join("");
  try { return eq(encodeQuery(L, { pointer, type: r.type }), q) ? { pointer, type: r.type } : null; } catch { return null; }
}

/** A pool request asking exactly a bet's question (`CreateRequest`), its data built field by field
 *  in the order layouts.json's create_request_data lists them, each fixed field at its width; a
 *  field this page has no value for is refused, never guessed. `c` holds nonce, proverFee,
 *  seatFee, deadlineSlot, claimWindow, prover (32 or null for any), spki (32), name,
 *  templateBytes (the encoding), url, query. Accounts as `Ix::create_request`, the requester
 *  paying. */
export async function poolRequestIx({ L, pda, program, mint, builderToken, token = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }, requester, requesterToken, seat, c) {
  const T = L.create_request_data;
  const name = utf8(c.name), url = utf8(c.url);
  const vals = {
    tag: Uint8Array.of(T.tag), nonce: le(c.nonce, 8), prover_fee: le(c.proverFee, 8), seat_fee: le(c.seatFee, 8), deadline_slot: le(c.deadlineSlot, 8), claim_window: le(c.claimWindow, 8),
    mode: Uint8Array.of(L.modes.POOL), shape: Uint8Array.of(L.shapes.JOINT), disclosure: L.disclosure ? Uint8Array.of(L.disclosure.FULL) : null, prover_pay: Uint8Array.of(L.prover_pay.ON_ANSWER),
    check: Uint8Array.of(c.check || 0), fact_policy: L.request_consts.FACT_POLICY_LEN ? new Uint8Array(L.request_consts.FACT_POLICY_LEN) : null,
    prover: c.prover ? key(c.prover) : new Uint8Array(32), spki_sha256: c.spki, name_len: Uint8Array.of(name.length), name, template: templateDigest(c.templateBytes),
    template_len: le(c.templateBytes.length, 2), "template bytes": c.templateBytes, url_len: le(url.length, 2), url, queries: c.query,
  };
  const d = cat(...T.fields.map((f) => {
    const v = vals[f.name];
    if (v == null) throw new Error(`create_request_data.${f.name}: a field this page does not know (it is older than these layouts)`);
    if (typeof f.len === "number" && v.length !== f.len) throw new Error(`create_request_data.${f.name}: ${v.length} bytes, the layouts say ${f.len}`);
    return v;
  }));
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

/** The owner (base58) of `acc` if it is a live seat, in the current layout, of `program` (what
 *  the escrow's `Propose` takes: owner, length, magic); null for any other account. */
export function liveSeatOwner(L, acc, program) {
  if (!acc || acc.owner !== program || acc.data.length !== L.seat.len || ascii(acc.data.subarray(0, 8)) !== L.magic.seat) return null;
  const f = L.seat.fields.find((x) => x.name === "OWNER");
  return b58encode(acc.data.subarray(f.at, f.at + 32));
}

/** The base program's `Settle` of `request` (`Ix::settle_to`): anyone may send it once the request
 *  may settle. Token accounts: the prover's (its submitter's), the requester's, the seat owner's,
 *  and the builders' account the request stored. */
export async function settleIx({ L, pda, program, mint, token = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }, request, seat, proverToken, requesterToken, ownerToken, builderToken) {
  const p = key(program);
  const esc = (await pda([utf8("escrow"), key(request)], p))[0];
  if (L.accounts.SETTLE.length !== 9) throw new Error("Settle's accounts changed: the page is older than these layouts");
  return { program: p, data: Uint8Array.of(L.tags.SETTLE), keys: [meta(request, false, true), meta(esc, false, true), meta(seat, false, false), meta(proverToken, false, true),
    meta(requesterToken, false, true), meta(ownerToken, false, true), meta(mint, false, false), meta(token, false, false), meta(builderToken, false, true)] };
}

/** `Ix::close_settled`: the buffer first if `Commit` made one (its rent to the submitter), then the
 *  settled request, closed by `closer` (signing if it is the requester; anyone after CLOSE_GRACE),
 *  its rent to the payer it records. `head` is the request's decoded head. */
export async function closeSettledIxs({ L, pda, program, mint, token = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }, closer, request, head, requesterToken) {
  const p = key(program);
  const esc = (await pda([utf8("escrow"), key(request)], p))[0];
  if (L.accounts.CLOSE_REQUEST.length !== 7 || L.accounts.CLOSE_BUFFER.length !== 3) throw new Error("CloseRequest's accounts changed: the page is older than these layouts");
  const out = [];
  if (head.BUFFER_LEN) out.push({ program: p, data: Uint8Array.of(L.tags.CLOSE_BUFFER), keys: [meta(request, false, true), meta(head.BUFFER, false, true), meta(head.SUBMITTER, false, true)] });
  const byRequester = eq(key(closer), head.REQUESTER);
  out.push({ program: p, data: Uint8Array.of(L.tags.CLOSE_REQUEST), keys: [meta(closer, byRequester, false), meta(request, false, true), meta(esc, false, true), meta(requesterToken, false, true),
    meta(mint, false, false), meta(token, false, false), meta(head.PAYER, false, true)] });
  return out;
}

/** `pqtlsn_escrow::topic_id` of a decoded bet under `baseProgram`: equal to the bet's stored one
 *  exactly when the escrow program that wrote the bet reads `baseProgram`'s requests and seats. */
export function topicId(S, b, baseProgram) {
  const n = utf8(b.name);
  const skew = new Uint8Array(4);
  new DataView(skew.buffer).setUint32(0, b.maxSkewS, true);
  return keccak256(utf8(S.escrow.domains.TOPIC), key(baseProgram), Uint8Array.of(n.length), n, b.template, Uint8Array.of(b.queryIndex), b.query, skew);
}

/** Why this page will not offer Accept on a bet whose question its own provers cannot ask exactly
 *  (the pool prover copies the query into a one-query request; the bridge sends a JSON pointer and
 *  a type), or null when both can. A bet answerable only by other tools is accepted with them. */
export function acceptRefusal(L, b) {
  if (b.queryIndex !== 0) return `the question is query ${b.queryIndex} of a request, and this page's provers make one-query requests: neither could answer it`;
  if (nativeQuery(L, b.query)) return null;
  const r = readQuery(L, b.query);
  if (!r) return "its query is not one this page can read";
  if (r.range) return "its question is a byte range of the body, which this page's provers do not ask";
  const why = [];
  if (r.segs.some((s) => "key" in s && (s.text == null || s.text.includes("/") || /^\+?[0-9]+$/.test(s.text)))) why.push("a key holding '/' or only digits, which no pointer text names apart from other segments");
  if (r.contentType !== "application/json") why.push(`the content type ${JSON.stringify(r.contentType)}`);
  if (r.maxBody !== 65536) why.push(`a body limit of ${r.maxBody} bytes`);
  if (r.requireDate) why.push("a server Date required");
  if (!["number", "string", "bool"].includes(r.type)) why.push(`a ${r.type} value`);
  return `this page's provers cannot ask exactly its query (${why.join("; ") || "its bytes are not the ones a pointer gives"})`;
}
