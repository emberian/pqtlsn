// Opening a committed response buffer in the browser, as the program does on-chain
// (sol/program/src/open.rs): the records tile the buffer (`pqtlsn_sol_wire::records::tile`), each
// is opened with the committed session's suite (TLS_CHACHA20_POLY1305_SHA256 or TLS_AES_128_GCM_SHA256)
// under the server application traffic secret, its
// inner content type is its last non-zero byte, and a KeyUpdate moves the next record to the next
// secret. What this file concludes is shown beside the program's own result, never in its place.

import { chachaPolyOpen, aesGcmOpen, trafficKeyIv, nextTrafficSecret, keccak256 } from "./crypto.js";
import { eq } from "./codec.js";
import { FAULT, NO_ANSWER } from "./words.js";

const ALERT = 21, HANDSHAKE = 22, APPLICATION_DATA = 23;

/** The records as `records::tile` accepts them, or `{ error }` where it would refuse. */
export function tile(buf, { tagLen = 16, maxPayload = (1 << 14) + 256 } = {}) {
  const recs = [];
  let at = 0;
  while (at < buf.length) {
    const h = buf.subarray(at, at + 5);
    if (h.length < 5) return { error: `a header cut short at byte ${at}` };
    if (h[0] !== 0x17 || h[1] !== 0x03 || h[2] !== 0x03) return { error: `record ${recs.length} at byte ${at}: header ${Array.from(h.subarray(0, 3), (x) => x.toString(16)).join(" ")}, not 17 03 03` };
    const len = (h[3] << 8) | h[4];
    if (len <= tagLen || len > maxPayload || at + 5 + len > buf.length) return { error: `record ${recs.length} at byte ${at}: length ${len}` };
    recs.push({ at, header: buf.slice(at, at + 5), ct: buf.subarray(at + 5, at + 5 + len - tagLen), tag: buf.slice(at + 5 + len - tagLen, at + 5 + len) });
    at += 5 + len;
  }
  if (!recs.length) return { error: "no records" };
  return { records: recs };
}

/** pqtlsn_wire::records::over_limit: records of framed lengths `lens` (5 + payload each, as the
 *  buffer holds them) against at most `maxRecords` records and `maxBytes` bytes: `{ over: "within"
 *  }`, `{ over: "crossed", at }` when records 0..at are within both limits and records 0..=at are
 *  not, and the list ends at `at` (Commit writes OVER = 1), or `{ over: "past" }` when records
 *  follow the crossing one (Commit refuses them). */
export function overLimit(lens, maxRecords, maxBytes) {
  let count = 0, bytes = 0, crossed = null;
  for (const len of lens) {
    if (crossed !== null) return { over: "past" };
    count++;
    bytes += len;
    if (count > maxRecords || bytes > maxBytes) crossed = count - 1;
  }
  return crossed === null ? { over: "within" } : { over: "crossed", at: crossed };
}

function nonceFor(iv, seq) {
  const n = Uint8Array.from(iv);
  let s = BigInt(seq);
  for (let i = 11; i >= 4; i--) { n[i] ^= Number(s & 0xffn); s >>= 8n; }
  return n;
}

// The program's record walk (sol/program/src/open.rs `OpenState`), ported line for line: the same
// fault codes (words.js FAULT, checked against open.rs), the same alert and close rules, the same
// handshake framer, the same commit rule under the request's response check
// (crates/pqtlsn-wire/src/check.rs `step`, `updates`, `verdict`).
const KEY_UPDATE = 24, NEW_SESSION_TICKET = 4;
const RULE_CLOSED = 0x80000000;
// pqtlsn_wire::check::UPDATE: set by a KeyUpdate record the rule follows, for the next record alone.
const RULE_UPDATE = 0x40000000;
// The KeyUpdates the rule followed (two bits), at most layouts.json `check.MAX_FOLLOWED_KEY_UPDATES`.
const RULE_FOLLOWED_SHIFT = 28, RULE_FOLLOWED = 0x30000000;
const INDEX_MAX = 0xfffff;

/** pqtlsn_wire::check::key_update: a record's whole inner plaintext (content, then type) is one
 *  KeyUpdate and nothing else. */
export function isKeyUpdate(inner) {
  return inner.length === 6 && inner[0] === 24 && inner[1] === 0 && inner[2] === 0 && inner[3] === 1 && inner[4] <= 1 && inner[5] === 22;
}

/** Handshake messages across records (open.rs `Framer`). */
class Framer {
  constructor(o = null) {
    this.hdr = o ? [...o.hdr] : [0, 0, 0, 0];
    this.hdrLen = o ? o.hdrLen : 0;
    this.need = o ? o.need : 0;
    this.keyUpdate = o ? o.keyUpdate : 0;
    this.fault = o ? o.fault : 0;
  }
  feed(b) {
    let i = 0;
    while (i < b.length && this.fault === 0) {
      if (this.keyUpdate) { this.fault = FAULT.BAD_HANDSHAKE; return; } // a KeyUpdate ends its record
      if (this.hdrLen < 4) {
        this.hdr[this.hdrLen & 3] = b[i++];
        this.hdrLen++;
        if (this.hdrLen === 4) {
          this.need = (this.hdr[1] << 16) | (this.hdr[2] << 8) | this.hdr[3];
          const ok = (this.hdr[0] === NEW_SESSION_TICKET && this.need > 0) || (this.hdr[0] === KEY_UPDATE && this.need === 1);
          if (!ok) this.fault = FAULT.BAD_HANDSHAKE;
        }
        continue;
      }
      const take = Math.min(this.need, b.length - i);
      if (this.hdr[0] === KEY_UPDATE && take === 1 && b[i] > 1) { this.fault = FAULT.BAD_HANDSHAKE; return; }
      this.need -= take;
      i += take;
      if (this.need === 0) {
        if (this.hdr[0] === KEY_UPDATE) this.keyUpdate = 1;
        this.hdrLen = 0;
      }
    }
  }
  mid() { return this.hdrLen !== 0; }
}

/** pqtlsn_wire::check::step: the commit rule on record `index` (kinds from layouts.json `faulted`;
 *  `maxFollowed`: layouts.json `check.MAX_FOLLOWED_KEY_UPDATES`, past which a lone KeyUpdate passes
 *  as a handshake record and moves nothing). */
export function ruleStep(rule, index, tagOk, last, closeNotify, keyUpdate, F, maxFollowed) {
  rule = (rule & ~RULE_UPDATE) >>> 0;
  if (rule & 0xff) return rule;
  let kind;
  if (!tagOk) kind = F.BAD_TAG;
  else if (rule & RULE_CLOSED) kind = F.AFTER_CLOSE;
  else if (last === HANDSHAKE && keyUpdate && (rule & RULE_FOLLOWED) >>> RULE_FOLLOWED_SHIFT < maxFollowed) return ((rule + (1 << RULE_FOLLOWED_SHIFT)) | RULE_UPDATE) >>> 0;
  else if (last === HANDSHAKE || last === APPLICATION_DATA) kind = 0;
  else if (last === ALERT) { if (closeNotify) return (rule | RULE_CLOSED) >>> 0; kind = F.ALERT; }
  else if (last === 0) kind = F.PADDED;
  else kind = F.CONTENT_TYPE;
  return kind ? (rule | kind | (Math.min(index, INDEX_MAX) << 8)) >>> 0 : rule;
}

/** pqtlsn_wire::check::updates: the record just judged moves the server to its next secret. */
export function ruleUpdates(rule) {
  return (rule & RULE_UPDATE) !== 0;
}

/** pqtlsn_wire::check::verdict: the FAULTED code under the request's check, or null. `over`: the
 *  records cross the request's limit at their last record (the request's OVER), so NO_CLOSE does
 *  not apply. */
export function ruleVerdict(rule, records, check, F, C, over = false) {
  if (!(check & C.TAGS)) return null;
  if (rule & 0xff) return (rule & 0x0fffffff) >>> 0;
  if (check & C.CLOSE && !(rule & RULE_CLOSED) && !over) return (F.NO_CLOSE | (Math.min(Math.max(records - 1, 0), INDEX_MAX) << 8)) >>> 0;
  return null;
}

/** The suites the program opens, by the low byte of their code point (account::request::SUITE):
 *  the record key's length and the AEAD. */
export const SUITES = {
  0x01: { name: "TLS_AES_128_GCM_SHA256", aead: "AES-128-GCM", keyLen: 16, open: aesGcmOpen },
  0x03: { name: "TLS_CHACHA20_POLY1305_SHA256", aead: "ChaCha20-Poly1305", keyLen: 32, open: chachaPolyOpen },
};

/** Opens every record under `secret` (SATS_0) as the program does, under `suite` (a key of
 *  `SUITES`, the statement's code point's low byte). `check` is the request's CHECK
 *  byte; `over` its OVER (the records cross its response limit); `faulted`, `checkBits`:
 *  layouts.json `faulted` and `check`. Returns each record's row, the application data the program's extractor reads
 *  (the records' up to the first fault), and `verdict`: the program's outcome where the TLS layer
 *  or the commit rule decides it ({ state: "FAULTED" | "NO_ANSWER", code } as RESULT_CODE stores
 *  it), else null (the extractor decides: `chainOutcome`). */
export function openRecords(secret, records, { suite = 0x03, check = 0, over = false, faulted = {}, checkBits = { TAGS: 1, CLOSE: 2, MAX_FOLLOWED_KEY_UPDATES: 2 } } = {}) {
  const S = SUITES[suite];
  if (!S) throw new Error(`suite 0x13${suite.toString(16).padStart(2, "0")}: the program opens no such suite`);
  let sec = secret, { key, iv } = trafficKeyIv(secret, S.keyLen), seq = 0, epoch = 0;
  let fault = 0, closed = false, alertCode = 0, rule = 0;
  let framer = new Framer();
  const out = [];
  const app = [];
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    const o = S.open(key, nonceFor(iv, seq), r.header, r.ct, r.tag);
    const row = { i, seq, epoch, len: r.ct.length, ok: o.ok, tag: r.tag, expected: o.expected, at: r.at };
    out.push(row);
    const pt = o.pt || new Uint8Array(0);
    let k = pt.length - 1;
    while (k >= 0 && pt[k] === 0) k--;
    const haveLast = o.ok && k >= 0;
    const type = haveLast ? pt[k] : 0;
    const content = haveLast ? pt.subarray(0, k) : new Uint8Array(0);
    const trailing = haveLast ? pt.length - 1 - k : pt.length;
    // judge: the commit rule reads every record, after a fault too.
    const last = haveLast && trailing === 0 ? type : 0;
    const closeNotify = last === ALERT && content.length === 2 && content[1] === 0;
    const keyUpdate = o.ok && last !== 0 && isKeyUpdate(pt);
    rule = ruleStep(rule, i, o.ok, last, closeNotify, keyUpdate, faulted, checkBits.MAX_FOLLOWED_KEY_UPDATES);
    row.type = haveLast ? type : null;
    row.ptLen = content.length;
    const checked = (check & checkBits.TAGS) !== 0;
    // end_content: after a fault nothing counts. Returns whether the framer completed a KeyUpdate
    // that moves the key without the check.
    const endContent = () => {
      if (fault) return false;
      if (!o.ok) { fault = FAULT.BAD_TAG; return false; }
      if (closed) { fault = FAULT.AFTER_CLOSE; return false; }
      // Under the check a KeyUpdate the rule does not follow stays recorded: a record after it
      // whose tag holds under the unchanged key is the server's (STALE_KEY); one whose tag fails
      // was the rule's, above.
      if (framer.keyUpdate) { fault = FAULT.STALE_KEY; return false; }
      if (!haveLast) { fault = FAULT.NO_CONTENT_TYPE; return false; }
      if (type !== HANDSHAKE && framer.mid()) { fault = FAULT.SPLIT_HANDSHAKE; return false; }
      if (type === APPLICATION_DATA) { app.push(content); row.what = "application data"; }
      else if (type === HANDSHAKE) {
        const spec = new Framer(framer);
        spec.feed(content);
        if (spec.fault) { fault = spec.fault; row.what = "a malformed handshake message"; return false; }
        const ku = spec.keyUpdate !== 0;
        framer = spec;
        if (!checked || ruleUpdates(rule)) framer.keyUpdate = 0;
        row.what = ku ? "KeyUpdate" : "NewSessionTicket";
        return ku && !checked;
      } else if (type === ALERT) {
        if (content.length !== 2) { fault = FAULT.BAD_CONTENT_TYPE; row.what = "a malformed alert"; return false; }
        if (content[1] === 0) { closed = true; row.what = "close_notify"; }
        else {
          row.what = `alert: level ${content[0]}, description ${content[1]}`;
          if (alertCode === 0) { alertCode = (0x200 | (content[0] << 8) | content[1]) >>> 0; closed = true; }
        }
      } else { fault = FAULT.BAD_CONTENT_TYPE; row.what = `content type ${type}`; }
      return false;
    };
    const framed = endContent();
    // end_record: under the check the rule moves the key (as the check moved), after a fault too;
    // without it the framer's KeyUpdate does.
    if (checked ? ruleUpdates(rule) : framed) {
      sec = nextTrafficSecret(sec);
      ({ key, iv } = trafficKeyIv(sec, S.keyLen));
      seq = 0;
      epoch++;
    } else {
      seq++;
    }
    if (!row.what) row.what = !o.ok ? "" : !haveLast ? "no content type" : type === ALERT ? "alert" : type === HANDSHAKE ? "handshake" : type === APPLICATION_DATA ? "application data" : `content type ${type}`;
  }
  // The program's conclusion, as far as the TLS layer and the rule decide it (open.rs `conclude`).
  let verdict = null;
  const rv = ruleVerdict(rule, records.length, check, faulted, checkBits, over);
  if (rv !== null) verdict = { state: "FAULTED", code: rv };
  else if (fault) verdict = { state: "NO_ANSWER", code: 0x100 | fault };
  else if (framer.mid()) verdict = { state: "NO_ANSWER", code: 0x100 | FAULT.SPLIT_HANDSHAKE };
  else if (alertCode) verdict = { state: "NO_ANSWER", code: alertCode };
  const total = app.reduce((n, b) => n + b.length, 0);
  const plaintext = new Uint8Array(total);
  let at = 0;
  for (const b of app) { plaintext.set(b, at); at += b.length; }
  return { records: out, plaintext, fault, alertCode, closed, rule, verdict };
}

/** open.rs `conclude` after the TLS layer, with process.rs's 408 rule: the outcome from the walk
 *  `w` of the application data by the program's splitter and extractors (extract.js `responses`)
 *  when `opened.verdict` is null. `requests` is the request's N_REQUESTS, `over` its OVER, `shape`
 *  its REQUEST_SHAPE; `L` the layouts. `{ state, code, query, response, date, status }`: for
 *  UNANSWERED the response and query that did not match (RESULT_RESPONSE, RESULT_QUERY), and the
 *  `Date` (BigInt) the program records (RESULT_DATE): response 0's when FULFILLED, the failing
 *  response's when UNANSWERED. */
export function chainOutcome(opened, w, { requests = 1, over = false, shape = null } = {}, L) {
  if (opened.verdict) return opened.verdict;
  if (!w || w.code) return null;
  const C = L.request_consts;
  const code = (name) => Number(Object.entries(L.extract_errors).find(([, n]) => n === name)[0]);
  const truncated = { state: "NO_ANSWER", code: 0x100 | FAULT.TRUNCATED };
  const whole = w.messages.filter((m) => m.whole);
  const failed = whole.find((m) => m.code !== 0);
  const unanswered = (m) => ({ state: "UNANSWERED", code: m.code, query: m.query, response: m.i, date: m.date, status: m.status });
  let o;
  if (w.whole >= requests) {
    if (failed) o = unanswered(failed);
    // Bytes after the last response: the server's, and nobody's answer to a query.
    else if (w.splitError === code("TrailingBytes")) o = { state: "UNANSWERED", code: code("TrailingBytes"), query: 0, response: requests, date: 0n, status: 0 };
    else return { state: "FULFILLED", code: 0, date: whole[0].date };
  } else if (over) {
    // Fewer whole responses than requests, past the limit: the server sent more than allowed.
    o = { state: "UNANSWERED", code: C.OVER_LIMIT, query: 0, response: w.whole, date: 0n, status: 0 };
  } else if (w.atBoundary) {
    // The stream ended cleanly between two responses: of several requests, the missing ones may be
    // the prover's, withheld; of one, a stream with no response is cut short.
    return requests > 1 ? { state: "NO_ANSWER", code: C.INCOMPLETE } : truncated;
  } else {
    // Response `whole` was cut short or refused: truncation is the response's; else its first
    // failing query, unless an earlier response failed first.
    const part = w.messages.find((m) => !m.whole);
    if (!part || part.values.some((v) => v.code === 0 || v.code === code("Truncated"))) return truncated;
    o = failed ? unanswered(failed) : unanswered(part);
  }
  if (o.status === 408 && shape !== L.shapes.JOINT) return { state: "NO_ANSWER", code: NO_ANSWER.STATUS | 408 };
  return o;
}

/** An HTTP/1.1 response split for display: status line, headers, the body as sent, and the body
 *  de-chunked. A display aid only: the program's extractor is what decides. */
export function splitHttp(bytes) {
  const s = new TextDecoder("latin1").decode(bytes);
  const he = s.indexOf("\r\n\r\n");
  if (he < 0) return { head: s, headers: [], body: new Uint8Array(0), decoded: new Uint8Array(0), complete: false };
  const lines = s.slice(0, he).split("\r\n");
  const headers = lines.slice(1).map((l) => { const c = l.indexOf(":"); return [l.slice(0, c), l.slice(c + 1).trim()]; });
  const body = bytes.subarray(he + 4);
  const te = headers.find(([k]) => k.toLowerCase() === "transfer-encoding");
  let decoded = body;
  if (te && te[1].toLowerCase() === "chunked") {
    const parts = [];
    let at = 0;
    const t = new TextDecoder("latin1").decode(body);
    for (;;) {
      const nl = t.indexOf("\r\n", at);
      if (nl < 0) break;
      const n = parseInt(t.slice(at, nl), 16);
      if (!Number.isFinite(n) || n === 0) break;
      parts.push(body.subarray(nl + 2, nl + 2 + n));
      at = nl + 2 + n + 2;
    }
    decoded = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
    let o = 0;
    for (const p of parts) { decoded.set(p, o); o += p.length; }
  }
  return { status: lines[0], headers, body, decoded, complete: true };
}

/** Every place `needle` occurs in `hay`. */
export function findAll(hay, needle) {
  const out = [];
  if (!needle.length) return out;
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    out.push(i);
  }
  return out;
}

/** The checks that tie a sealed request's release to the statement the seat endorsed, with no
 *  pad on-chain: `Keccak-256("pqtlsn/masked" ‖ masked)` opens the statement's `masked_commit`
 *  (what the program's Release checked), the records' Keccak-256 is `R`, and the token opens the
 *  lock. Nothing is decrypted: the pad is sealed to the request's recipient. */
export function sealedChecks({ masked, token, lock, records, statement, respCommit, domains }) {
  const D = (name) => new TextEncoder().encode(domains.find((d) => d.domain === name).domain);
  const maskedCommit = keccak256(D("pqtlsn/masked"), masked);
  const R = keccak256(records);
  const lockDomain = new TextEncoder().encode(domains.find((d) => d.domain.startsWith("sol-pqtlsn/release-lock/")).domain);
  const opens = keccak256(lockDomain, token);
  return {
    maskedCommit,
    maskedOk: statement ? eq(maskedCommit, statement.masked_commit) : null,
    R,
    rOk: respCommit ? eq(R, respCommit) : null,
    lock: opens,
    lockOk: lock ? eq(opens, lock) : null,
  };
}

/** The checks that tie a released request's public bytes to the statement the seat endorsed:
 *  `SATS_0 = masked xor pad` opens `sats_commit`, the pad and salt open `pad_commit`, the records'
 *  Keccak-256 is `R`, and the released token opens the lock the endorsement signed
 *  (`Keccak-256(release-lock domain ‖ token)`). Domains from layouts.json. */
export function releaseChecks({ masked, token, lock, pad, salt, records, statement, respCommit, domains }) {
  const D = (name) => new TextEncoder().encode(domains.find((d) => d.domain === name).domain);
  const secret = masked.map((x, i) => x ^ pad[i]);
  const sats = keccak256(D("pqtlsn/sats"), secret);
  const padC = keccak256(D("pqtlsn/pad"), pad, salt);
  const R = keccak256(records);
  const lockDomain = new TextEncoder().encode(domains.find((d) => d.domain.startsWith("sol-pqtlsn/release-lock/")).domain);
  const opens = keccak256(lockDomain, token);
  return {
    secret,
    satsCommit: sats,
    satsOk: statement ? eq(sats, statement.sats_commit) : null,
    padCommit: padC,
    padOk: statement ? eq(padC, statement.pad_commit) : null,
    R,
    rOk: respCommit ? eq(R, respCommit) : null,
    lock: opens,
    lockOk: lock ? eq(opens, lock) : null,
  };
}
