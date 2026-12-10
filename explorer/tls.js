// Opening a sealed response buffer in the browser, as the program does on-chain
// (sol/program/src/open.rs): the records tile the buffer (`pqtlsn_sol_wire::records::tile`), each
// is opened with TLS_CHACHA20_POLY1305_SHA256 under the server application traffic secret, its
// inner content type is its last non-zero byte, and a KeyUpdate moves the next record to the next
// secret. What this file concludes is shown beside the program's own result, never in its place.

import { chachaPolyOpen, trafficKeyIv, nextTrafficSecret, keccak256 } from "./crypto.js";
import { eq } from "./codec.js";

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

function nonceFor(iv, seq) {
  const n = Uint8Array.from(iv);
  let s = BigInt(seq);
  for (let i = 11; i >= 4; i--) { n[i] ^= Number(s & 0xffn); s >>= 8n; }
  return n;
}

/** Opens every record under `secret` (SATS_0). Returns each record's checks, the application data
 *  of the records whose tags verified, in order, and what the TLS layer said. */
export function openRecords(secret, records) {
  let sec = secret, { key, iv } = trafficKeyIv(secret), seq = 0, epoch = 0;
  const out = [];
  const app = [];
  let fault = null, alert = null, closed = false;
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    const o = chachaPolyOpen(key, nonceFor(iv, seq), r.header, r.ct, r.tag);
    const row = { i, seq, epoch, len: r.ct.length, ok: o.ok, tag: r.tag, expected: o.expected, at: r.at };
    out.push(row);
    seq++;
    if (!o.ok) { fault ??= `record ${i}: the tag does not verify`; continue; }
    let end = o.pt.length;
    while (end > 0 && o.pt[end - 1] === 0) end--;
    if (end === 0) { row.type = null; fault ??= `record ${i}: no content type`; continue; }
    row.type = o.pt[end - 1];
    const body = o.pt.subarray(0, end - 1);
    row.ptLen = body.length;
    if (closed) { fault ??= `record ${i}: after close_notify`; continue; }
    if (row.type === APPLICATION_DATA) { app.push(body); row.what = "application data"; }
    else if (row.type === ALERT) {
      if (body.length >= 2 && body[0] === 1 && body[1] === 0) { closed = true; row.what = "close_notify"; }
      else { alert = { level: body[0], description: body[1] }; row.what = `alert ${body[0]}/${body[1]}`; }
    } else if (row.type === HANDSHAKE) {
      const kinds = [];
      let at = 0, keyUpdate = false;
      while (at + 4 <= body.length) {
        const t = body[at], n = (body[at + 1] << 16) | (body[at + 2] << 8) | body[at + 3];
        kinds.push(t === 4 ? "NewSessionTicket" : t === 24 ? "KeyUpdate" : `handshake ${t}`);
        if (t === 24) keyUpdate = true;
        at += 4 + n;
      }
      row.what = kinds.join(", ") || "handshake";
      if (keyUpdate) {
        sec = nextTrafficSecret(sec);
        ({ key, iv } = trafficKeyIv(sec));
        seq = 0;
        epoch++;
      }
    } else { row.what = `content type ${row.type}`; fault ??= `record ${i}: content type ${row.type}`; }
  }
  const total = app.reduce((n, b) => n + b.length, 0);
  const plaintext = new Uint8Array(total);
  let at = 0;
  for (const b of app) { plaintext.set(b, at); at += b.length; }
  return { records: out, plaintext, fault, alert, closed };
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

/** The checks that tie a released request's public bytes to the statement the seat signed:
 *  `SATS_0 = masked xor pad` opens `sats_commit`, the pad and salt open `pad_commit`, and the
 *  buffer's Keccak-256 is `R`. Domains from layouts.json. */
export function releaseChecks({ masked, pad, salt, buffer, statement, respCommit, domains }) {
  const D = (name) => new TextEncoder().encode(domains.find((d) => d.domain === name).domain);
  const secret = masked.map((x, i) => x ^ pad[i]);
  const sats = keccak256(D("pqtlsn/sats"), secret);
  const padC = keccak256(D("pqtlsn/pad"), pad, salt);
  const R = keccak256(buffer);
  return {
    secret,
    satsCommit: sats,
    satsOk: statement ? eq(sats, statement.sats_commit) : null,
    padCommit: padC,
    padOk: statement ? eq(padC, statement.pad_commit) : null,
    R,
    rOk: respCommit ? eq(R, respCommit) : null,
  };
}
