// Bytes to values for the explorer. Every offset comes from layouts.json, which the wire crate's
// own generator prints (`cargo run -q -p pqtlsn-sol-wire --example layouts -- --json`); nothing
// here knows a field's position. An account is decoded only when its 8-byte magic is the one the
// layouts were generated for; any other is reported as an unknown layout, never guessed at.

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

export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (s) => new Uint8Array((s.match(/../g) || []).map((x) => parseInt(x, 16)));
export const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
export const isZero = (b) => b.every((x) => x === 0);
export const ascii = (b) => new TextDecoder("latin1").decode(b);
export const utf8 = (s) => new TextEncoder().encode(s);

function u(b, at, len) {
  const dv = new DataView(b.buffer, b.byteOffset + at, len);
  if (len === 1) return dv.getUint8(0);
  if (len === 2) return dv.getUint16(0, true);
  if (len === 4) return dv.getUint32(0, true);
  if (len === 8) return dv.getBigUint64(0, true);
  throw new Error(`no integer of ${len} bytes`);
}

/** A request template as seats receive it (`pqtlsn_tls::request::encode_template`): `u32 len ‖
 *  text with private bytes zeroed ‖ u32 count ‖ count × (u32 start, u32 end)`, big-endian. Null
 *  unless `b` is exactly one such encoding with its private bytes zero (as `decode_template`). */
/** The row of the table of combinations (`C`: combos.json, printed from the wire crate's `combos`,
 * the one place a combination is supported or refused) for a request's policy: found by the
 * policy's bytes as the account holds them (`H` its decoded head, `policy` its decoded fact
 * policy; a retired layout without a field holds that field's zero). A supported row says what
 * serves it (`engines`, `splits`, `seats`); a refused one names its rule (`refused`) and carries
 * the rule's message (`why`). `null`: bytes no row has. */
export function combination(C, H, policy) {
  const key = [H.MODE, H.DISCLOSURE, policy && policy.subject ? 1 : 0, H.REQUEST_SHAPE, H.CHECK, H.PROVER_PAY].map((b) => Number(b ?? 0)).join(".");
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
    out[f.name] = isInt ? u(b, base + f.at, f.len) : b.slice(base + f.at, base + f.at + f.len);
  }
  return out;
}

/** The layouts, with lookups. `L` is layouts.json parsed. */
export class Layouts {
  constructor(L) {
    this.L = L;
    this.tagName = Object.fromEntries(Object.entries(L.tags).map(([n, t]) => [t, n]));
    this.stateName = Object.fromEntries(Object.entries(L.states).map(([n, v]) => [v, n]));
    // Retired CreateRequest tags still in the ledger: the current fields less those each predates.
    this.createRetired = new Map((L.create_request_retired || []).map((r) => [r.tag, r.without]));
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
    if (m === M.seat && data.length === this.L.seat.len) return { kind: "seat", magic: m };
    // The layout before the link key (PQSLSEA1): the same fields but LINK_KEY. The program still
    // closes and pays such a seat, but it serves no new request.
    if (M.seat_retired && m === M.seat_retired && data.length === this.L.seat_consts.RETIRED_LEN) return { kind: "seat", magic: m, retired: true };
    if (m === M.seat_closed) return { kind: "seat_closed", magic: m };
    const rl = this.requestLayout(data);
    if (rl) return { kind: "request", magic: m, layout: rl, version: m[7], current: rl.current };
    if (m === M.key) return { kind: "key", magic: m };
    // Same family, another version: the last character is the layout's version.
    for (const [k, mm] of Object.entries(M)) {
      if (m.slice(0, 7) === mm.slice(0, 7)) return { kind: "unknown", family: k, magic: m, version: m[7] };
    }
    return { kind: "unknown", magic: m, family: null };
  }

  /** A seat in the current layout, or the retired one (`LINK_KEY` null: it has none). */
  seat(data) {
    const out = this.fields("seat", data);
    for (const f of this.L.seat.fields) if (!(f.name in out)) out[f.name] = null;
    return out;
  }

  seatClosed(data) {
    const c = this.L.seat_consts;
    return data.length === c.CLOSED_LEN ? { OWNER: data.slice(c.CLOSED_OWNER, c.CLOSED_OWNER + 32) } : { OWNER: null };
  }

  /** The request layout an account is in (`request_layouts`: the current one and those a build
   *  still reads), by its magic; null for any other or an account shorter than its head. */
  requestLayout(data) {
    const m = ascii(data.subarray(0, 8));
    const list = this.L.request_layouts || [{ magic: this.L.magic.request, head_len: this.L.request_head.len, current: true }];
    const l = list.find((x) => x.magic === m);
    return l && data.length >= l.head_len ? l : null;
  }

  /** The request account in any layout `requestLayout` knows: its head (the current head's fields
   *  that lie within this layout's), queries, result rows and template bytes. A field an older
   *  layout lacks reads as the crate's readers read it: no builders' share, the prover paid on any
   *  answer (`request::u64_or_zero`, `request::prover_pay`). */
  request(data) {
    const layout = this.requestLayout(data);
    if (!layout) throw new Error(`not a request layout these decoders know: ${ascii(data.subarray(0, 8))}`);
    const t = this.L.request_head;
    const h = decode({ fields: t.fields.filter((f) => f.at + f.len <= layout.head_len) }, data);
    h.BUILDER_ON_PROVER ??= 0n;
    h.BUILDER_ON_SEAT ??= 0n;
    h.PROVER_PAY ??= this.L.prover_pay.ON_ANSWER;
    const c = this.L.request_consts;
    const n = Math.min(h.N_QUERIES, c.MAX_QUERIES);
    const queries = [];
    const Q = layout.head_len;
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
      results.push({ code: u(row, 0, 4), kind: row[4], value: row.slice(8, 8 + row[5]) });
    }
    const template = h.TEMPLATE_LEN ? data.slice(data.length - h.TEMPLATE_LEN) : null;
    const url = h.URL.slice(0, Math.min(h.URL_LEN, h.URL.length));
    return { head: h, layout, queries, queryBytes, queryAt: Q, results, template, url, policy: this.policy(h.FACT_POLICY) };
  }

  /** A `pqtlsn_sol_extract::Query`. */
  query(b) {
    const f = this.fields("query", b);
    const Q = this.L.query_consts;
    // The struct's array fields, element by element.
    const segIndex = (i) => u(f.seg_index, 4 * i, 4);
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

  /** A FactPolicy's bytes, or null when the first byte is zero (no fact). */
  policy(b) {
    if (!b || b[0] === 0) return null;
    const F = this.L.fact;
    const pred = b[0] & ~F.SUBJECT_FLAG;
    const name = Object.entries(F).find(([k, v]) => v === pred && !["SUBJECT_FLAG", "KIND_FACT"].includes(k));
    const constant = b.slice(2, 2 + b[1]);
    return { predicate: name ? name[0] : `predicate ${pred}`, subject: (b[0] & F.SUBJECT_FLAG) !== 0, constant };
  }

  statement(b) {
    return this.fields("statement_h_c", b);
  }

  /** `CREATE_REQUEST` data (with its tag), its variable fields placed by their lengths. A retired
   *  tag's data lacks the fixed fields `without` (layouts.json `create_request_retired`): the
   *  fields after one sit that much earlier. */
  createRequest(d, without = []) {
    const t = this.L.create_request_data;
    const lens = {};
    const out = {};
    let gone = 0;
    for (const f of t.fields) {
      if (without.includes(f.name)) {
        if (typeof f.len !== "number" || f.after.length) throw new Error(`CREATE_REQUEST: a retired tag cannot lack ${f.name}`);
        gone += f.len;
        continue;
      }
      const at = f.at - gone + f.after.reduce((s, v) => s + lens[v], 0);
      const len = typeof f.len === "number" ? f.len : f.len === "rest" ? d.length - at : lens[f.len];
      if (at + len > d.length) throw new Error(`CREATE_REQUEST: ${f.name} runs past the data`);
      const v = d.subarray(at, at + len);
      if (f.name.endsWith("_len")) lens[f.name] = u(d, at, len);
      out[f.name] = /^u(8|16|32|64)$/.test(f.ty) ? u(d, at, len) : v.slice();
    }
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
        const f = take("commit_data");
        return { name, statement: this.statement(f.statement), statementBytes: f.statement, buffer_len: f.buffer_len };
      }
      case "SEAL": return { name, ...take("seal_data") };
      case "WRITE": {
        const at = T.write_data.fields.find((x) => x.name === "bytes").at;
        return { name, offset: take("write_data").offset, bytes: d.slice(at) };
      }
      case "RELEASE": return { name, ...take("release_data") };
      case "CREATE_REQUEST": {
        const c = this.createRequestNamed(d);
        return { name, ...c };
      }
      case "OPEN": return { name, budget: d.length >= 5 ? u(d, 1, 4) : null };
      case undefined:
        if (this.createRetired.has(tag)) return { name: "CREATE_REQUEST", retiredTag: tag, ...this.createRequestNamed(d, this.createRetired.get(tag)) };
        return { name: `tag ${tag} (not in these layouts: retired or newer)` };
      default: return { name };
    }
  }

  /** `{ role: address }` of an instruction's accounts, by the list in its tag's doc comment
   *  (layouts.json `accounts`); `{}` for an instruction with no list there. */
  roles(name, addresses) {
    const list = this.L.accounts[name] || [];
    return Object.fromEntries(list.map((a, i) => [a.split(" ")[0], addresses[i]]).filter(([, a]) => a));
  }

  createRequestNamed(d, without = []) {
    const c = this.createRequest(d, without);
    // The generator names the variable fields as LAYOUTS.md prints them.
    return {
      nonce: c.nonce, prover_fee: c.prover_fee, seat_fee: c.seat_fee, deadline_slot: c.deadline_slot,
      claim_window: c.claim_window, mode: c.mode, shape: c.shape, disclosure: c.disclosure, prover_pay: c.prover_pay,
      fact_policy: c.fact_policy, prover: c.prover, spki_sha256: c.spki_sha256, server_name: c.name,
      template: c.template, template_bytes: c["template bytes"], url: c.url, queries: c.queries, queryBytes: c.queryBytes,
    };
  }
}
