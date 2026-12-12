// Conditional payments (sol/escrow, docs/ESCROW.md) and the sol-pqtlsn request that answers one,
// for the escrow page: the query and request template a payment pins, the payment decoded by
// layouts-sol.json, its terms hash, and the instructions `pqtlsn-sol escrow` and `pqtlsn-sol request
// create` send. Offsets come from the generated layouts (layouts.json: the wire crate's; layouts-sol.json:
// the escrow crate's); each builder is checked against the Rust client (test/encode.test.mjs).

import { decode, owned, ascii, b58encode, hex, unhex, utf8, eq, cat, key, le, uint, seedAddress, templateSeed, acceptOf, MAX_SEATS, MAX_LISTED, seatHeight } from "../explorer/codec.js";
import { keccak256 } from "../explorer/crypto.js";
import { meta, SYSTEM, TOKEN_2022 } from "../solana.js";

const be32 = (n) => le(n, 4).reverse();
const field = (t, name) => { const f = t.fields.find((x) => x.name === name); if (!f) throw new Error(`no field ${name} in ${t.title}`); return f; };

export const TYPES = { raw: 0, string: 1, number: 2, bool: 3, null: 4 };

/** A JSON-pointer query (`Query::json`) encoded by layouts.json's query table, as `pqtlsn-sol
 *  escrow propose` and `request create` build it: `/a/0/b` (a segment that parses as a u32 is an
 *  index), the type, the content type the response must carry, the body's size limit, and whether
 *  the server's `Date` is required. What the base program's validator (`Query::validate`) refuses
 *  is refused here: a key with a quote, a backslash or a control byte, a content type that is not
 *  visible ASCII without `;`, a JSON query of no JSON type. */
export function encodeQuery(L, { pointer, type = "number", contentType = "application/json", maxBody = 65536, requireDate = true }) {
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

/** An IPv6 address's text as Rust's `Ipv6Addr` prints it (the longest run of two or more zero
 *  groups, the first of equal ones, as `::`; lower-case hex; an IPv4-mapped address as
 *  `::ffff:a.b.c.d`), or null when `s` is not one (a zone included). */
export function ipv6(s) {
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return null;
  const v4 = (t) => {
    const o = t.split(".");
    return o.length === 4 && o.every((x) => /^(0|[1-9][0-9]{0,2})$/.test(x) && Number(x) <= 255) ? o.map(Number) : null;
  };
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const groups = (h) => {
    if (h === "") return [];
    const out = [];
    const parts = h.split(":");
    for (const [i, g] of parts.entries()) {
      if (i === parts.length - 1 && g.includes(".")) {
        const o = v4(g);
        if (!o) return null;
        out.push((o[0] << 8) | o[1], (o[2] << 8) | o[3]);
      } else if (/^[0-9a-fA-F]{1,4}$/.test(g)) out.push(parseInt(g, 16));
      else return null;
    }
    return out;
  };
  const head = groups(halves[0]), tail = halves.length === 2 ? groups(halves[1]) : [];
  if (!head || !tail || (halves.length === 2 && halves[0].includes(".")) ) return null;
  const n = head.length + tail.length;
  if (halves.length === 1 ? n !== 8 : n > 7) return null;
  const seg = [...head, ...Array(8 - n).fill(0), ...tail];
  if (seg.slice(0, 5).every((x) => x === 0) && seg[5] === 0xffff) return `::ffff:${seg[6] >> 8}.${seg[6] & 255}.${seg[7] >> 8}.${seg[7] & 255}`;
  let best = { at: 0, len: 0 }, cur = { at: 0, len: 0 };
  seg.forEach((x, i) => {
    if (x !== 0) { cur = { at: i + 1, len: 0 }; return; }
    cur = { at: cur.len ? cur.at : i, len: cur.len + 1 };
    if (cur.len > best.len) best = { ...cur };
  });
  const hx = (a) => a.map((x) => x.toString(16)).join(":");
  return best.len > 1 ? `${hx(seg.slice(0, best.at))}::${hx(seg.slice(best.at + best.len))}` : hx(seg);
}

/** An https URL as `pqtlsn-sol ask` reads it (`pqtlsn_cli::notarize::parse_https_url`): an IPv6
 *  literal in brackets, its host then the address without them in Rust's spelling (`ipv6`). */
export function parseUrl(url) {
  if (!url.startsWith("https://")) throw new Error("only https:// URLs");
  const rest = url.slice(8);
  if (rest.includes("#") || rest.includes("@")) throw new Error("no fragment or userinfo in the URL");
  const i = rest.indexOf("/");
  const authority = i >= 0 ? rest.slice(0, i) : rest, path = i >= 0 ? rest.slice(i) : "/";
  if (/[\0\r\n\s]/.test(authority)) throw new Error("not a URL host");
  if (/[\0\r\n]/.test(path)) throw new Error("not a URL path");
  let host, portText = null;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    host = close > 0 ? ipv6(authority.slice(1, close)) : null;
    if (!host) throw new Error("not a URL host: an IPv6 address in brackets");
    const after = authority.slice(close + 1);
    if (after !== "" && !after.startsWith(":")) throw new Error("not a URL host");
    if (after !== "") portText = after.slice(1);
  } else {
    if (authority.split(":").length > 2) throw new Error("not a URL host: an IPv6 literal goes in brackets");
    const c = authority.lastIndexOf(":");
    host = c >= 0 ? authority.slice(0, c) : authority;
    if (c >= 0) portText = authority.slice(c + 1);
  }
  if (!host) throw new Error("not a URL host");
  const port = portText === null ? 443 : Number(portText);
  if (!(Number.isInteger(port) && port >= 1 && port <= 65535 && (portText === null || /^[1-9][0-9]*$/.test(portText)))) throw new Error("not a URL port");
  return { host, port, path };
}

/** A URL's Host value: the host (an IPv6 literal in brackets), with the port unless it is 443
 *  (`pqtlsn_cli::notarize::HttpsUrl::host_header`). */
export const hostHeader = ({ host, port }) => {
  const name = host.includes(":") ? `[${host}]` : host;
  return port === 443 ? name : `${name}:${port}`;
};

/** The public GET a prover sends for `url` (pqtlsn_tls::http::build_get_request with no extra
 *  header, as `pqtlsn notarize` builds it: Host names a port other than 443), encoded as seats
 *  receive it (`encode_template`, no private range), and its digest (`template_digest`: Keccak-256
 *  of "pqtlsn/request-template" and the encoding). A port is in the template, so a payment's terms
 *  name it; nothing binds the port a prover dials (docs/ESCROW.md). */
export function getTemplate(url) {
  const u = parseUrl(url);
  const text = utf8(`GET ${u.path} HTTP/1.1\r\nHost: ${hostHeader(u)}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
  const encoded = cat(be32(text.length), text, be32(0));
  return { host: u.host, port: u.port, text, encoded, digest: templateDigest(encoded) };
}
export const templateDigest = (encoded) => keccak256(utf8("pqtlsn/request-template"), encoded);

/** `pqtlsn_escrow::decimal_e18`'s acceptance: a decimal a ≥ > ≤ < condition reads. */
export function decimalOk(s) {
  const m = /^(-?)([0-9]+)(?:\.([0-9]+))?$/.exec(s);
  if (!m) return false;
  const [, , int, frac = ""] = m;
  return int.length <= 20 && !(int.length > 1 && int[0] === "0") && frac.length <= 18;
}

/** `pqtlsn_escrow::decimal_e18`: the value at scale 18 as a BigInt, or null for text it does not read. */
export function decimalE18(s) {
  if (!decimalOk(s)) return null;
  const neg = s.startsWith("-"), [int, frac = ""] = (neg ? s.slice(1) : s).split(".");
  const x = BigInt(int) * 10n ** 18n + BigInt((frac + "0".repeat(18)).slice(0, 18));
  return neg ? -x : x;
}

/** `pqtlsn_escrow::meets`: whether a reading (`{ kind, value }`, a request's result row) meets the
 *  decoded payment's condition; null for a value of another kind or one the condition cannot read. */
export function meets(b, r) {
  if (!r || r.code || r.kind !== b.valueKind) return null;
  const v = ascii(r.value);
  if (b.condition === CONDITIONS.eq) return v === b.target;
  const x = decimalE18(v), t = decimalE18(b.target);
  if (x === null || t === null) return null;
  return { 1: x >= t, 2: x > t, 3: x <= t, 4: x < t }[b.condition] ?? null;
}

/** `pqtlsn_escrow::condition`: how the value is compared with the target. */
export const CONDITIONS = { ge: 1, gt: 2, le: 3, lt: 4, eq: 5 };
export const CONDITION_WORDS = { 1: "value ≥ target", 2: "value > target", 3: "value ≤ target", 4: "value < target", 5: "value = target (its bytes)" };
export const STATE_WORDS = ["PROPOSED", "ACTIVE", "RELEASED", "REFUNDED"];
/** `pqtlsn_escrow::row`: how a payment was settled. */
export const ROW_WORDS = {
  0: "conceded: the payer released it, or the payee refunded it",
  1: "the payer's own seat read the condition met: released",
  2: "q neutral seats read the condition met: released",
  3: "no reading released it by the deadline: refunded",
};

/** `Propose` data (after the tag), `Propose::encode`. `p`: payee, id, amount, payeeDeposit,
 *  notBefore, deadline, acceptBy (Unix seconds), maxSkewS, condition, q, nNeutral, ownSeat (the
 *  first seat account is the payer's own), nameOnly, keys (32-byte SPKI hashes), valueKind, target
 *  (text), queryIndex, template (32), name, query (bytes), and the neutral side's other lists:
 *  images and platforms (32 bytes or hex each: an attested seat whose image is listed, on a listed
 *  platform, over the floors, is a neutral seat; both listed or neither), floors {maxStatus,
 *  minTcbEval, minTcbDate}, provers (addresses: the only provers of neutral readings; none, anyone).
 *  A payment names no base program: the escrow reads the one it was built for. */
export function encodePropose(p) {
  const keys = cat(...(p.keys || []));
  const target = utf8(p.target), name = utf8(p.name);
  const bytes = (l) => (l || []).map((x) => (typeof x === "string" ? unhex(x) : x));
  const im = bytes(p.images), pl = bytes(p.platforms), pr = (p.provers || []).map(key), f = p.floors || {};
  if (target.length > 128 || name.length > 255 || keys.length > 32 * 4 || p.nNeutral > MAX_SEATS || p.nNeutral + im.length + pl.length + pr.length > MAX_LISTED) throw new Error("terms beyond their limits");
  return cat(key(p.payee), ...[p.id, p.amount, p.payeeDeposit || 0n, p.notBefore, p.deadline, p.acceptBy].map((v) => le(v, 8)), le(p.maxSkewS, 4),
    Uint8Array.of(p.condition, p.q, p.nNeutral, p.ownSeat ? 1 : 0, p.nameOnly ? 1 : 0, keys.length / 32), keys, Uint8Array.of(p.valueKind, target.length), target,
    Uint8Array.of(p.queryIndex || 0), p.template, Uint8Array.of(name.length), name, p.query,
    Uint8Array.of(im.length), ...im, Uint8Array.of(pl.length), ...pl, Uint8Array.of(f.maxStatus ?? 1), le(f.minTcbEval ?? 0, 4), le(BigInt(f.minTcbDate ?? 0), 8), Uint8Array.of(pr.length), ...pr);
}

/** Bytes of the payment `encodePropose(p)` makes (`Propose::payment_len`): its fixed part, the
 *  keys, the target, the name and the neutral lists, then the attested evidence if an image is
 *  listed. */
export function paymentLen(S, p) {
  const C = S.escrow.consts, im = (p.images || []).length;
  const lists = 4 + 32 * (p.nNeutral + im + (p.platforms || []).length + (p.provers || []).length) + 13;
  return C.KEYS + 32 * (p.keys || []).length + utf8(p.target).length + utf8(p.name).length + lists + (im ? C.ATT_LEN : 0);
}

/** The escrow program's PDAs and instructions (sol/client/src/escrow.rs `EscrowIx`). */
export class EscrowIx {
  constructor({ program, mint, token = TOKEN_2022, system = SYSTEM, pda }) {
    Object.assign(this, { program: key(program), mint: key(mint), token: key(token), system: key(system), pda });
  }
  async payment(payer, payee, id) { return (await this.pda([utf8("payment"), key(payer), key(payee), le(id, 8)], this.program))[0]; }
  async vault(payment) { return (await this.pda([utf8("pvault"), key(payment)], this.program))[0]; }
  ix(keys, data) { return { program: this.program, keys, data }; }
  /** `Propose`: `seats` are the payer's own seat (when `p.ownSeat`), then the neutral ones. */
  async propose(payer, payerToken, seats, p) {
    const payment = await this.payment(payer, p.payee, p.id);
    return this.ix([meta(payer, true, true), meta(payment, false, true), meta(await this.vault(payment), false, true), meta(payerToken, false, true), meta(this.mint, false, false), meta(this.token, false, false), meta(this.system, false, false), ...seats.map((s) => meta(s, false, false))],
      cat(Uint8Array.of(0), encodePropose(p)));
  }
  /** `Accept`: `payeeToken` gives the payee's deposit (any account when it is zero: nothing moves). */
  async accept(payee, payment, payeeToken, termsHash) {
    return this.ix([meta(payee, true, false), meta(payment, false, true), meta(await this.vault(payment), false, true), meta(payeeToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], cat(Uint8Array.of(1), termsHash));
  }
  async closeLike(tag, any, payment, payerToken, payer) {
    return this.ix([meta(any, true, false), meta(payment, false, true), meta(await this.vault(payment), false, true), meta(payerToken, false, true), meta(this.mint, false, false), meta(this.token, false, false), meta(payer, false, true)], Uint8Array.of(tag));
  }
  cancel(any, payment, payerToken, payer) { return this.closeLike(2, any, payment, payerToken, payer); }
  close(any, payment, payerToken, payer) { return this.closeLike(6, any, payment, payerToken, payer); }
  /** `Submit` the reading `request` (a seat the payment does not list counts by the appraisal
   *  `Commit` copied into it). */
  submit(any, payment, request) {
    return this.ix([meta(any, true, false), meta(payment, false, true), meta(request, false, false)], Uint8Array.of(3));
  }
  /** `Concede`: the payer releases now (`toToken` the payee's), the payee refunds now (`toToken`
   *  the payer's). */
  async concede(party, payment, toToken) {
    return this.ix([meta(party, true, false), meta(payment, false, true), meta(await this.vault(payment), false, true), meta(toToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], Uint8Array.of(4));
  }
  /** `Settle`: `toToken` a DREGG account of whoever it pays (the payee on a release, the payer on
   *  a refund). */
  async settle(any, payment, toToken) {
    return this.ix([meta(any, true, false), meta(payment, false, true), meta(await this.vault(payment), false, true), meta(toToken, false, true), meta(this.mint, false, false), meta(this.token, false, false)], Uint8Array.of(5));
  }
  /** `Settle` and `Close` in one transaction (`EscrowIx::settle_and_close`): the vault paid and the
   *  payment's and vault's rent back to the payer at once. */
  async settleAndClose(any, payment, toToken, payerToken, payer) { return [await this.settle(any, payment, toToken), await this.close(any, payment, payerToken, payer)]; }
}

/** The payment in account `acc` (an RPC read) of the escrow program `program`, decoded by
 *  `S.escrow` (layouts-sol.json), with its terms hash recomputed from its bytes; null for any other
 *  account. A payment is sized to its terms (`Payment::read`): its fixed fields, then the keys, the
 *  target, the name and the neutral lists in the accept wire form (`acceptOf`), which end the
 *  terms; then, with an image listed, the machines (PPID hashes, hex) of the attested neutral seats
 *  counted (each machine once), and nothing else. Seat index 0 is the payer's own seat (`seat`,
 *  null when the terms name none), `1 + k` the neutral seat `k`. */
export function decodePayment(acc, program, S) {
  const P = S.escrow.payment, C = S.escrow.consts;
  const d = owned(acc, program, P, { min: true });
  if (!d) return null;
  const f = decode(P, d);
  if (f.N_KEYS > C.MAX_KEYS || f.TARGET_LEN > C.MAX_TARGET || f.OWN_SEAT > 1) return null;
  const keysAt = C.KEYS, targetAt = keysAt + 32 * f.N_KEYS, nameAt = targetAt + f.TARGET_LEN, listsAt = nameAt + f.NAME_LEN;
  if (listsAt > d.length) return null;
  const lists = acceptOf(d.subarray(listsAt));
  if (!lists) return null;
  const termsEnd = listsAt + lists.len;
  if (d.length - termsEnd !== (lists.images.length ? C.ATT_LEN : 0)) return null;
  const evidence = Array.from({ length: 1 + lists.seats.length }, (_, j) => j).filter((j) => f.EVIDENCE & (1 << j));
  const attested = lists.images.length ? Array.from({ length: Math.min(f.N_ATT, C.MAX_NEUTRAL) }, (_, j) => hex(d.subarray(termsEnd + 32 * j, termsEnd + 32 * j + 32))) : [];
  const maxSkewS = f.MAX_SKEW_S, deadline = Number(f.DEADLINE);
  return {
    state: STATE_WORDS[f.STATE] || `state ${f.STATE}`, stateCode: f.STATE, row: f.ROW, settledAt: Number(f.SETTLED_AT),
    evidence, attested, termsHash: f.TERMS_HASH, termsHashComputed: keccak256(utf8(S.escrow.domains.TERMS), d.subarray(C.TERMS, termsEnd)),
    payer: b58encode(f.PAYER), payee: b58encode(f.PAYEE), id: f.ID, amount: f.AMOUNT, payeeDeposit: f.PAYEE_DEPOSIT,
    notBefore: Number(f.NOT_BEFORE), deadline, acceptBy: Number(f.ACCEPT_BY), maxSkewS, refundAfter: deadline + maxSkewS,
    condition: f.CONDITION, q: f.Q, nameOnly: f.NAME_ONLY === 1, valueKind: f.VALUE_KIND, target: ascii(d.subarray(targetAt, nameAt)), queryIndex: f.QUERY_INDEX,
    name: ascii(d.subarray(nameAt, listsAt)), topicId: f.TOPIC_ID, template: f.TEMPLATE,
    seat: f.OWN_SEAT === 1 ? b58encode(f.SEAT) : null, neutral: lists.seats,
    keys: Array.from({ length: f.N_KEYS }, (_, j) => d.slice(keysAt + 32 * j, keysAt + 32 * j + 32)), query: f.QUERY,
    // The neutral side's other lists.
    images: lists.images, platforms: lists.platforms, floors: lists.floors, provers: lists.provers,
  };
}

/** The seat a payment counts at index `j` (`EV_EVIDENCE`'s index): the payer's own at 0, neutral
 *  `j - 1` after; 0xff is an attested neutral seat nobody listed. */
export const seatAt = (b, j) => (j === 0xff ? "an attested seat" : j === 0 ? b.seat : b.neutral[j - 1]) || null;

/** Whether the payment's readings release it now (`pqtlsn_escrow::released`): the payer's own seat,
 *  or q neutral seats (listed and attested, each once). Its row, or null. */
export function releasedRow(b) {
  if (b.evidence.includes(0)) return 1;
  return b.evidence.filter((j) => j >= 1).length + b.attested.length >= b.q ? 2 : null;
}

const strict = new TextDecoder("utf-8", { fatal: true });

/** The query a request or payment stores, every term of it: `{ segs, type, contentType, maxBody,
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
    if (f.seg_kind[i] === C.SEG_INDEX) segs.push({ index: uint(f.seg_index, 4 * i, 4) });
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

/** The `{ pointer, type }` a native prover (`pqtlsn-sol prover bridge` → `pqtlsn-sol ask` → its
 *  `CreateRequest`) turns back into exactly the query bytes `q`, at a request's only query, with
 *  its defaults, which are the CLI's (application/json, 65,536 body bytes, the server's Date
 *  required: what a payment's skew is checked by); null when no pointer text
 *  does (a key holding `/` or digits, another content type, limit or Date rule, a byte range). */
export function nativeQuery(L, q) {
  const r = readQuery(L, q);
  if (!r || !r.segs || !["number", "string", "bool"].includes(r.type)) return null;
  const parts = r.segs.map((s) => ("index" in s ? String(s.index) : s.text));
  if (parts.some((p) => p == null || p.includes("/"))) return null;
  const pointer = parts.map((p) => "/" + p).join("");
  try { return eq(encodeQuery(L, { pointer, type: r.type }), q) ? { pointer, type: r.type } : null; } catch { return null; }
}

/** The deadline a pool request is given, in slots after its creation: the client's default for
 *  one request of the default response limit (`pqtlsn_sol_client::answer::deadline_slots(1,
 *  request::default_limits(1).1)`), which holds three attempts (a session, the commit window of a
 *  response at that limit, the release window and finality each), so a seat that stays silent
 *  costs an attempt and the request is reopened, not lost. */
export const DEADLINE_SLOTS = 8037n;

/** The client's default deadline for one request whose response limit is `maxBytes`: the default
 *  limit's (`DEADLINE_SLOTS`), or a limit a preset of this page declares (`deadline_slots(1, 8192)`:
 *  8 KiB, the weather preset's). A limit this page has no deadline for is refused, never guessed. */
export function deadlineSlots(L, maxBytes) {
  const known = { [L.request_consts.DEFAULT_RESPONSE_BYTES]: DEADLINE_SLOTS, 8192: 8361n };
  const d = known[maxBytes ?? L.request_consts.DEFAULT_RESPONSE_BYTES];
  if (d == null) throw new Error(`no deadline known for a response limit of ${maxBytes} bytes`);
  return d;
}

/** The fees a pool request offers by default, as the Rust client offers them for a seat it knows
 *  no floors of (`pqtlsn_sol_client::answer::default_fees`, by the rule of `pqtlsn_sol_wire::fees`,
 *  from layouts.json's `fees`): each party's stock session floor (under the check the greater of
 *  BASE and CHECKED), its floor for each started KiB of the template, for each request after the
 *  first, under the check for each record the response limit allows beyond the allowance, for each
 *  such record opened (with the check or without), for each started KiB beyond the allowance of
 *  what the byte limit lets a prover commit (the limit and the record that crosses it,
 *  `PAST_LIMIT` bytes), and for each query after the first a KiB of what an `Open` budgets (those
 *  bytes and `RECORD_COST` for each record, the crossing one too). The page's requests are one
 *  request of the default limits and one query (layouts.json's `request_consts.DEFAULT_RESPONSE_*`,
 *  what a client declares when nothing measured the server), which the session floor covers; a
 *  limit of 0 is priced as the largest, as the program stores it. DREGG base units. */
export function defaultFees(L, templateLen, checked, { requests = 1, maxRecords, maxBytes, queries = 1 } = {}) {
  const F = L.fees, C = L.request_consts, KIB = BigInt(F.KIB);
  const stored = (v, dflt, largest) => BigInt(v == null ? dflt : v || largest);
  const records = stored(maxRecords, C.DEFAULT_RESPONSE_RECORDS, C.LARGEST_RECORDS), bytes = stored(maxBytes, C.DEFAULT_RESPONSE_BYTES, C.MAX_BUFFER);
  const over = (n, allowance) => (n > allowance ? n - allowance : 0n);
  const up = (n) => (n + KIB - 1n) / KIB;
  const kib = up(BigInt(templateLen));
  const committed = bytes + BigInt(F.PAST_LIMIT);
  const opened = over(records, BigInt(F.ALLOWANCE_RECORDS));
  const extraRecords = checked ? opened : 0n;
  const extraKib = over(up(committed), BigInt(F.ALLOWANCE_KIB));
  const q = BigInt(Math.min(Math.max(queries, 1), C.MAX_QUERIES)) - 1n;
  const queryKib = q * up(committed + (records + 1n) * BigInt(F.RECORD_COST));
  const floor = (f) => {
    const base = BigInt(f.BASE), c = BigInt(f.CHECKED);
    return (checked && c > base ? c : base) + kib * BigInt(f.PER_KB) + BigInt(Math.max(requests - 1, 0)) * BigInt(f.PER_REQUEST)
      + extraRecords * BigInt(f.PER_RESPONSE_RECORD) + extraKib * BigInt(f.PER_RESPONSE_KB)
      + opened * BigInt(f.PER_OPENED_RECORD) + queryKib * BigInt(f.PER_QUERY_KB);
  };
  return { seat: floor(F.SEAT), prover: floor(F.PROVER) };
}

/** A pool request asking exactly a payment's question (`CreateRequest`), its data built field by field
 *  in the order layouts.json's create_request_data lists them, each fixed field at its width; a
 *  field this page has no value for is refused, never guessed. `c` holds nonce, proverFee,
 *  seatFee, deadlineSlot, check, provers (0 to MAX_PROVERS addresses: the first commits at any
 *  slot, the others once its window has passed, `request::commit_from`; none, any prover), spki
 *  (32), name, templateBytes (the encoding), url, query, and the response limits it declares,
 *  maxRecords and maxBytes (by default layouts.json's `request_consts.DEFAULT_RESPONSE_*`, which the
 *  session floor covers; `defaultFees` prices larger ones). The engines byte is the pool
 *  default (`policy::Engines::default_for`: the authenticated engine only), as every client writes it. `seats` are the 1 to MAX_SEATS seats
 *  it lists, any one of which may serve it. Accounts as `Ix::create_request`, the requester paying,
 *  its template buffer (`template`: the requester writes it first, `templateUpload`), the seats
 *  last. */
export async function poolRequestIx({ L, pda, program, mint, builderToken, token = TOKEN_2022 }, requester, requesterToken, seats, c) {
  const T = L.create_request_data;
  const name = utf8(c.name), url = utf8(c.url);
  const p = key(program);
  const [req, requestBump] = await pda([utf8("request"), key(requester), le(c.nonce, 8)], p);
  const [esc, escrowBump] = await pda([utf8("escrow"), req], p);
  // The provers it lists, refused here as the program refuses them (NOT_NAMED): more than
  // MAX_PROVERS, a zero key, or one twice.
  const provers = (c.provers || []).map((a) => key(a));
  const most = L.request_consts.MAX_PROVERS;
  if (provers.length > most || provers.some((a) => a.every((x) => x === 0)) || new Set(provers.map(hex)).size !== provers.length) throw new Error(`a pool request lists 0 to ${most} provers, none zero, no two the same`);
  const vals = {
    tag: Uint8Array.of(T.tag), request_bump: Uint8Array.of(requestBump), escrow_bump: Uint8Array.of(escrowBump), nonce: le(c.nonce, 8), prover_fee: le(c.proverFee, 8), seat_fee: le(c.seatFee, 8), deadline_slot: le(c.deadlineSlot, 8),
    mode: Uint8Array.of(L.modes.POOL), shape: Uint8Array.of(L.shapes.JOINT), prover_pay: Uint8Array.of(L.prover_pay.ON_ANSWER),
    check: Uint8Array.of(c.check || 0), engines: Uint8Array.of(L.engines.AUTHENTICATED_ONLY),
    // A payment's reading is public: anyone reads the answer, so no recipient.
    answer: Uint8Array.of(L.answer.PUBLIC), recipient: new Uint8Array(32),
    // One request, of the response limits it declares.
    n_requests: Uint8Array.of(1), max_response_records: le(c.maxRecords ?? L.request_consts.DEFAULT_RESPONSE_RECORDS, 2), max_response_bytes: le(c.maxBytes ?? L.request_consts.DEFAULT_RESPONSE_BYTES, 4),
    n_provers: Uint8Array.of(provers.length), provers: cat(...provers), spki_sha256: c.spki, name_len: Uint8Array.of(name.length), name, template: templateDigest(c.templateBytes),
    url_len: le(url.length, 2), url, queries: c.query,
  };
  const d = cat(...T.fields.map((f) => {
    const v = vals[f.name];
    if (v == null) throw new Error(`create_request_data.${f.name}: a field this page does not know (it is older than these layouts)`);
    if (typeof f.len === "number" && v.length !== f.len) throw new Error(`create_request_data.${f.name}: ${v.length} bytes, the layouts say ${f.len}`);
    return v;
  }));
  const tpl = seedAddress(requester, templateSeed(req), p);
  // A single request takes no results account.
  const names = L.accounts.CREATE_REQUEST.filter((n) => !/\(more than one request only\)/.test(n));
  const keys = [meta(requester, true, true), meta(requester, true, false), meta(req, false, true), meta(esc, false, true), meta(requesterToken, false, true),
    meta(mint, false, false), meta(token, false, false), meta(SYSTEM, false, false), meta(builderToken, false, false), meta(tpl, false, true)];
  if (names.findIndex((n) => n.startsWith("seat")) !== keys.length || names.length !== keys.length + 1 || !names[keys.length - 1].startsWith("template")) throw new Error("CreateRequest's accounts changed: the page is older than these layouts");
  if (!seats.length || seats.length > L.request_consts.MAX_SEATS || new Set(seats.map((s) => hex(key(s)))).size !== seats.length) throw new Error(`a request lists 1 to ${L.request_consts.MAX_SEATS} seats, no two the same`);
  for (const s of seats) keys.push(meta(s, false, false));
  return { ix: { program: p, keys, data: d }, request: req, escrow: esc, template: tpl };
}

/** The transactions that make a pool request, in order (`pqtlsn_sol_client::Ix::template_upload`):
 *  `before` (what its creation needs first, such as token accounts), the template buffer's
 *  creation (`create_with_seed(requester, template_seed(request), program)`, `head (32) ‖
 *  template`: a transfer of its `rent` and `AllocateWithSeed`, which assigns it to the program;
 *  `CreateAccountWithSeed` refuses an address anyone sent lamports to first), the `Write`s of
 *  `templateBytes` from offset 0 (the first template byte) and `create`, the `CreateRequest`, in as
 *  few transactions as `fits(ixs)` allows: each write as long as its transaction carries,
 *  `CreateRequest` with the last. Returns `{ buffer, txs }`. */
export function poolRequestTxs({ L, program }, requester, request, templateBytes, rent, before, create, fits) {
  const p = key(program), seed = templateSeed(request);
  const buffer = seedAddress(requester, seed, p);
  if (L.accounts.WRITE.length !== 3) throw new Error("Write's accounts changed: the page is older than these layouts");
  const fund = { program: key(SYSTEM), keys: [meta(requester, true, true), meta(buffer, false, true)], data: cat(le(2, 4), le(rent, 8)) };
  const alloc = { program: key(SYSTEM), keys: [meta(buffer, false, true), meta(requester, true, false)],
    data: cat(le(9, 4), key(requester), le(seed.length, 8), seed, le(L.request_consts.BUFFER_HEAD + templateBytes.length, 8), p) };
  const write = (at, n) => ({ program: p, keys: [meta(requester, true, false), meta(request, false, false), meta(buffer, false, true)],
    data: cat(Uint8Array.of(L.tags.WRITE), le(at, 4), templateBytes.subarray(at, at + n)) });
  const txs = [];
  let cur = [...before, fund, alloc];
  for (let at = 0; at < templateBytes.length;) {
    // The most bytes from `at` the transaction being built carries.
    let lo = 0, hi = templateBytes.length - at;
    if (!fits([...cur, write(at, hi)])) {
      while (hi - lo > 1) { const mid = lo + ((hi - lo) >> 1); if (fits([...cur, write(at, mid)])) lo = mid; else hi = mid; }
      hi = lo;
    }
    if (hi === 0) {
      if (!cur.length) throw new Error("a transaction carries no byte of the template");
      txs.push(cur);
      cur = [];
      continue;
    }
    cur = [...cur, write(at, hi)];
    at += hi;
    if (at < templateBytes.length) { txs.push(cur); cur = []; }
  }
  if (fits([...cur, create])) txs.push([...cur, create]);
  else { if (cur.length) txs.push(cur); txs.push([create]); }
  return { buffer, txs };
}

/** `CloseBuffer` of a template buffer no request took (its head zero), by its maker: its rent back. */
export function closeTemplateIx({ L, program }, requester, request, buffer) {
  if (L.accounts.CLOSE_BUFFER.length !== 3) throw new Error("CloseBuffer's accounts changed: the page is older than these layouts");
  return { program: key(program), data: Uint8Array.of(L.tags.CLOSE_BUFFER), keys: [meta(request, false, true), meta(buffer, false, true), meta(requester, true, true)] };
}

/** The owner (base58) of `acc` if it is a live seat, in the current layout, of `program` (what
 *  the escrow's `Propose` takes: owner, magic, the length its key height gives); null for any
 *  other account. */
export function liveSeatOwner(L, acc, program) {
  const d = owned(acc, program, { magic: L.magic.seat, len: L.seat.len }, { min: true });
  return d && seatHeight(L, d) !== null ? b58encode(decode(L.seat, d).OWNER) : null;
}

/** The base program's `Settle` of `request` (`Ix::settle_to`): anyone may send it once the request
 *  may settle. Token accounts: the prover's (its submitter's), the requester's, the seat owner's,
 *  and the builders' account the request stored. */
export async function settleIx({ L, pda, program, mint, token = TOKEN_2022 }, request, seat, proverToken, requesterToken, ownerToken, builderToken) {
  const p = key(program);
  const esc = (await pda([utf8("escrow"), key(request)], p))[0];
  if (L.accounts.SETTLE.length !== 9) throw new Error("Settle's accounts changed: the page is older than these layouts");
  return { program: p, data: Uint8Array.of(L.tags.SETTLE), keys: [meta(request, false, true), meta(esc, false, true), meta(seat, false, false), meta(proverToken, false, true),
    meta(requesterToken, false, true), meta(ownerToken, false, true), meta(mint, false, false), meta(token, false, false), meta(builderToken, false, true)] };
}

/** The base program's `Reopen` of `request` (`Ix::reopen`): no signer; anyone may send it once a
 *  committed request's release end has passed without a release, before its deadline. It returns
 *  the committing prover's bond to `proverToken` (the submitter's DREGG account) and opens the
 *  request for another attempt. */
export async function reopenIx({ L, pda, program, mint, token = TOKEN_2022 }, request, proverToken) {
  const p = key(program);
  const esc = (await pda([utf8("escrow"), key(request)], p))[0];
  if ((L.accounts.REOPEN || []).length !== 5) throw new Error("Reopen's accounts changed: the page is older than these layouts");
  return { program: p, data: Uint8Array.of(L.tags.REOPEN), keys: [meta(request, false, true), meta(esc, false, true), meta(proverToken, false, true), meta(mint, false, false), meta(token, false, false)] };
}

/** `Ix::close_settled`: the buffer first if `Commit` made one (its rent to the submitter), then the
 *  settled request, closed by `closer` (signing if it is the requester; anyone after CLOSE_GRACE),
 *  with a pool request's template buffer, every rent to the payer it records. `head` is the
 *  request's decoded head. */
export async function closeSettledIxs({ L, pda, program, mint, token = TOKEN_2022 }, closer, request, head, requesterToken) {
  const p = key(program);
  const esc = (await pda([utf8("escrow"), key(request)], p))[0];
  if (L.accounts.CLOSE_REQUEST.length !== 7 || L.accounts.CLOSE_BUFFER.length !== 3) throw new Error("CloseRequest's accounts changed: the page is older than these layouts");
  const out = [];
  if (head.BUFFER_LEN) out.push({ program: p, data: Uint8Array.of(L.tags.CLOSE_BUFFER), keys: [meta(request, false, true), meta(head.BUFFER, false, true), meta(head.SUBMITTER, false, true)] });
  const byRequester = eq(key(closer), head.REQUESTER);
  const keys = [meta(closer, byRequester, false), meta(request, false, true), meta(esc, false, true), meta(requesterToken, false, true),
    meta(mint, false, false), meta(token, false, false), meta(head.PAYER, false, true)];
  if (head.MODE === L.modes.POOL) keys.push(meta(seedAddress(head.REQUESTER, templateSeed(request), p), false, true));
  out.push({ program: p, data: Uint8Array.of(L.tags.CLOSE_REQUEST), keys });
  return out;
}

/** `pqtlsn_escrow::topic_id` of a decoded payment under `baseProgram`: equal to the payment's
 *  stored one exactly when the escrow program that wrote it reads `baseProgram`'s requests and seats. */
export function topicId(S, b, baseProgram) {
  const n = utf8(b.name);
  return keccak256(utf8(S.escrow.domains.TOPIC), key(baseProgram), Uint8Array.of(n.length), n, b.template, Uint8Array.of(b.queryIndex), b.query, le(b.maxSkewS, 4));
}

/** Why this page will not offer Accept on a payment whose question its pool provers cannot ask
 *  (a pool request copies the payment's query bytes into a one-query request, so any query the base
 *  program takes is asked exactly; one that is query 1 or later of a request is not), or null when
 *  they can. */
export function acceptRefusal(L, b) {
  if (b.queryIndex !== 0) return `the question is query ${b.queryIndex} of a request, and this page's provers make one-query requests: none could answer it`;
  if (!readQuery(L, b.query)) return "its query is not one this page can read";
  return null;
}

/** Why the bridge (`pqtlsn-sol prover bridge`, which takes a JSON pointer and a type and asks them
 *  with the CLI's defaults: application/json, 65,536 body bytes, the server's Date required) cannot
 *  ask exactly this payment's query, or null when it can. The pool route asks any query. */
export function bridgeRefusal(L, b) {
  if (b.queryIndex !== 0) return `the question is query ${b.queryIndex} of a request`;
  if (nativeQuery(L, b.query)) return null;
  const r = readQuery(L, b.query);
  if (!r) return "its query is not one this page can read";
  if (r.range) return "its question is a byte range of the body, which the bridge does not ask";
  const why = [];
  if (r.segs.some((s) => "key" in s && (s.text == null || s.text.includes("/") || /^\+?[0-9]+$/.test(s.text)))) why.push("a key holding '/' or only digits, which no pointer text names apart from other segments");
  if (r.contentType !== "application/json") why.push(`the content type ${JSON.stringify(r.contentType)}`);
  if (r.maxBody !== 65536) why.push(`a body limit of ${r.maxBody} bytes`);
  if (!r.requireDate) why.push("no server Date required");
  if (!["number", "string", "bool"].includes(r.type)) why.push(`a ${r.type} value`);
  return `the bridge asks a JSON pointer with the CLI's defaults, and this query has ${why.join("; ") || "bytes no pointer gives"}`;
}
