// node --test explorer/test/decode.test.mjs
// The explorer's decoders and checks against fixtures the wire crate generates
// (`cargo run -q -p pqtlsn-sol-wire --example explorer_fixtures > explorer/test/fixtures.json`).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Layouts, unhex, hex, ascii, cat, b58encode, decodeTemplate, combination } from "../codec.js";
import { solContext, contextCheck } from "../history.js";
import { keccak256 } from "../crypto.js";
import { verify, releaseDigest } from "../jorts.js";
import { releaseChecks, tile } from "../tls.js";
import { extractor } from "../extract.js";
import { existsSync } from "node:fs";

const read = (f) => JSON.parse(readFileSync(new URL(f, import.meta.url)));
const L = new Layouts(read("../layouts.json"));
const F = read("./fixtures.json");

test("a seat decodes by its magic and the generated offsets", () => {
  const d = unhex(F.seat.data);
  assert.equal(L.kind(d).kind, "seat");
  const s = L.seat(d);
  assert.equal(hex(s.OWNER), F.seat.OWNER);
  assert.equal(hex(s.PK_SEED), F.seat.PK_SEED);
  assert.equal(s.EPOCH, F.seat.EPOCH);
  assert.equal(s.ATTESTED_UNTIL, F.seat.ATTESTED_UNTIL, "until when an attested seat's registration counts (0: never attested)");
  assert.equal(String(s.EXPIRY), F.seat.EXPIRY);
  assert.equal(s.LINK_KEY.length, 32, "the current layout carries the link key's hash");
});

test("a request decodes: head, queries, result rows, template, policy", () => {
  const d = unhex(F.request.data);
  assert.equal(L.kind(d).kind, "request");
  const r = L.request(d);
  assert.equal(r.head.STATE, F.request.STATE);
  assert.equal(r.head.PROVER_PAY, F.request.PROVER_PAY);
  assert.equal(String(r.head.PROVER_FEE), F.request.PROVER_FEE);
  assert.equal(String(r.head.BUILDER_ON_PROVER), F.request.BUILDER_ON_PROVER);
  assert.equal(ascii(r.url), F.request.url);
  assert.equal(r.queries.length, 2);
  assert.deepEqual(r.queries[0].path.map((s) => s.key ?? s.index), F.request.q0);
  assert.deepEqual(r.queries[1].path.map((s) => s.key ?? s.index), F.request.q1);
  assert.equal(r.queries[0].contentType, "application/json");
  assert.ok(r.queries[0].requireDate);
  assert.equal(ascii(r.results[0].value), F.request.value0);
  assert.equal(r.results[1].code, F.request.code1);
  assert.equal(hex(r.template), F.request.template);
});

test("a request's policy is found in the table of combinations by its bytes, supported or refused with the rule's message", () => {
  const C = read("../combos.json");
  // Every row has its own key, and every refusal names a rule the table has.
  assert.equal(new Set(C.policies.map((p) => p.key)).size, C.policies.length);
  for (const p of C.policies) assert.ok(p.refused ? C.rules.some((r) => r.name === p.refused) : p.engines.length && p.seats.length, p.key);
  // The fixture account: a pool request paid on a match.
  const r = L.request(unhex(F.request.data));
  const row = combination(C, r.head);
  assert.ok(row && !row.refused, JSON.stringify(row));
  assert.deepEqual([row.mode, row.shape, row.check, row.prover_pay], ["pool", "joint", "off", "on-match"]);
  assert.deepEqual(row.engines, ["authenticated", "asymmetric"]);
  // A pool request with a tail: refused, with the message the program's refusal has in the table.
  const pool = L.request(unhex(F.request.data)).head;
  const tail = combination(C, { ...pool, MODE: L.L.modes.POOL, REQUEST_SHAPE: 2, CHECK: 0, PROVER_PAY: 0 });
  assert.equal(tail.refused, "PoolTail");
  assert.match(tail.why, /a pool request is joint/);
  assert.equal(combination(C, { ...pool, CHECK: 2 }), null, "a check byte no axis has");
});

test("another version of a layout is unknown, never decoded", () => {
  const d = unhex(F.request.data);
  d[7] = "Z".charCodeAt(0);
  const k = L.kind(d);
  assert.equal(k.kind, "unknown");
  assert.equal(k.family, "request");
  assert.equal(k.version, "Z");
  const s = unhex(F.seat.data);
  s[7] = "9".charCodeAt(0);
  assert.equal(L.kind(s).kind, "unknown");
});

test("CreateRequest data decodes through its variable-length fields", () => {
  const c = L.ixData(unhex(F.create_request.data));
  assert.equal(c.name, "CREATE_REQUEST");
  assert.equal(String(c.nonce), F.create_request.nonce);
  assert.equal(String(c.deadline_slot), F.create_request.deadline_slot);
  assert.equal(c.prover_pay, F.create_request.prover_pay);
  assert.equal(ascii(c.server_name), F.create_request.name);
  assert.equal(hex(c.template_bytes), F.create_request.template);
  assert.equal(ascii(c.url), F.create_request.url);
  assert.equal(c.queries.length, F.create_request.queries);
});

test("the statement decodes by its kind, and its digest is Keccak-256 of its bytes", () => {
  const b = unhex(F.statement.data);
  const s = L.statement(b);
  assert.equal(b.length, L.L.limits["statement::SHARED_LEN"]);
  assert.equal(s.kind, F.statement.kind);
  assert.equal(s.kind, L.L.statement_consts.KINDS.SHARED_DEFERRED, "the kind Commit takes");
  assert.equal(s.suite, F.statement.suite);
  assert.equal(String(s.time_unix), F.statement.time_unix);
  assert.equal(hex(s.server_id), F.statement.server_id);
  assert.equal(hex(s.sats_commit), F.statement.sats_commit);
  assert.equal(hex(s.pad_commit), F.statement.pad_commit);
  assert.equal(hex(s.context), F.statement.context);
  assert.equal(s.resp_commit, undefined, "a deferred statement names no response commitment");
  assert.equal(hex(keccak256(b)), F.statement.digest);
  const c = L.ixData(cat(Uint8Array.of(L.L.tags.COMMIT), b, Uint8Array.of(7, 0, 0, 0)));
  assert.equal(c.name, "COMMIT");
  assert.equal(c.buffer_len, 7);
  assert.equal(hex(c.statementBytes), F.statement.data);
});

test("the statement's context is the hash of the program, the seat's genesis, the request and its submitter", () => {
  const S = F.statement;
  const parts = { program: unhex(S.program), genesis: unhex(S.genesis), request: unhex(S.request), submitter: unhex(S.submitter) };
  assert.equal(hex(solContext(L.L.domains, parts)), S.context);
  for (const k of Object.keys(parts)) {
    const other = Uint8Array.from(parts[k]);
    other[0] ^= 1;
    assert.notEqual(hex(solContext(L.L.domains, { ...parts, [k]: other })), S.context, k);
  }
  // As the explorer checks it from a request's ledger: the Commit's signer is the submitter.
  const b58 = (x) => b58encode(x);
  const g = { commit: { accounts: [b58(parts.submitter), b58(parts.request), "seat", "buffer"], d: { statement: L.statement(unhex(S.data)) } } };
  const ok = contextCheck(g, L, { program: b58(parts.program), request: b58(parts.request), genesis: b58(parts.genesis) });
  assert.equal(ok.ok, true);
  assert.equal(contextCheck(g, L, { program: b58(parts.program), request: b58(parts.request), genesis: b58(parts.program) }).ok, false, "another genesis");
  assert.equal(contextCheck(g, L, { program: b58(parts.program), request: b58(parts.request), genesis: null }).ok, null, "no seat account: not checked");
});

test("a statement of another tag, version, kind or length is refused, never read as one", () => {
  const b = unhex(F.statement.data);
  const bad = (f, why) => { const x = Uint8Array.from(b); const y = f(x) || x; assert.throws(() => L.statement(y), why); };
  bad((x) => { x[0] ^= 1; }, /not a pqtlsn\/statement/);
  bad((x) => { x[16] = 2; }, /version 2/);
  bad((x) => { x[17] = 4; }, /kind 4/);
  bad((x) => { x[17] = 3; }, /kind 3 statement is 319 bytes/);
  bad((x) => x.subarray(0, x.length - 1), /354/);
  bad((x) => cat(x, Uint8Array.of(0)), /356/);
  // Kind 1: the same table, its last field the relayed response's commitment.
  const k1 = Uint8Array.from(b);
  k1[17] = L.L.statement_consts.KINDS.SHARED_RELAYED;
  const s1 = L.statement(k1);
  assert.equal(hex(s1.resp_commit), F.statement.pad_commit);
  assert.equal(s1.pad_commit, undefined);
  // Kind 3: its own table.
  const k3 = cat(b.subarray(0, 286), Uint8Array.of(L.L.statement_consts.POSITIONS.OFF_PATH), b.subarray(323, 355));
  k3[17] = L.L.statement_consts.KINDS.RESUMED;
  const s3 = L.statement(k3);
  assert.equal(s3.position, 1);
  assert.equal(hex(s3.resp_commit), F.statement.pad_commit);
  assert.equal(hex(s3.context), F.statement.context);
  // Commit data of another length (the 487 bytes of the retired statement) is refused.
  assert.throws(() => L.ixData(cat(Uint8Array.of(L.L.tags.COMMIT), new Uint8Array(486))), /COMMIT data is 360 bytes, not 487/);
});

test("masked xor pad opens the secret and pad commitments; R and the seat's signature check", () => {
  const R = F.release, s = L.statement(unhex(F.statement.data));
  const buffer = unhex(R.buffer);
  const c = releaseChecks({ masked: unhex(R.masked), pad: unhex(R.pad), salt: unhex(R.salt), buffer, statement: s, respCommit: null, domains: L.L.domains });
  assert.equal(hex(c.secret), R.sats);
  assert.ok(c.satsOk);
  assert.ok(c.padOk);
  assert.equal(tile(buffer).records.length, 1);
  const dom = L.L.domains.find((d) => d.domain.startsWith("sol-pqtlsn/release/")).domain;
  const dig = releaseDigest(dom, { program: unhex(R.program), request: unhex(R.request), statementDigest: unhex(F.statement.digest), respCommit: c.R, nRecords: 1, masked: unhex(R.masked) });
  assert.equal(hex(dig), R.digest);
  assert.equal(verify(unhex(R.pk), dig, unhex(R.sig)), R.leaf);
  const bad = unhex(R.digest);
  bad[31] ^= 1;
  assert.equal(verify(unhex(R.pk), bad, unhex(R.sig)), null);
  const wrongPad = unhex(R.pad);
  wrongPad[0] ^= 1;
  const w = releaseChecks({ masked: unhex(R.masked), pad: wrongPad, salt: unhex(R.salt), buffer, statement: s, respCommit: null, domains: L.L.domains });
  assert.ok(!w.satsOk && !w.padOk);
});

test("account roles come from the tags' doc comments", () => {
  assert.deepEqual(L.roles("COMMIT", ["a", "b", "c", "d"]), { submitter: "a", request: "b", seat: "c", buffer: "d" });
  assert.equal(L.roles("RELEASE", ["p", "r", "s"]).seat, "s");
});

const WASM = new URL("../pqtlsn_extract.wasm", import.meta.url);
// Without the built extractor its test is skipped; under PQTLSN_NO_SKIP (CI) that fails.
if (!existsSync(WASM) && process.env.PQTLSN_NO_SKIP) throw new Error("PQTLSN_NO_SKIP: explorer/pqtlsn_extract.wasm not built (seat/build.sh)");
test("the wasm extractor returns what pqtlsn-sol-extract returns for the same query and bytes", { skip: !existsSync(WASM) && "explorer/pqtlsn_extract.wasm not built (seat/build.sh)" }, async () => {
  const X = await extractor(readFileSync(WASM));
  const E = F.extract;
  const a = X.run(unhex(E.q0), unhex(E.response));
  assert.equal(a.code, 0);
  assert.equal(hex(a.value), E.value0);
  assert.equal(a.kind, E.kind0);
  assert.equal(String(a.dateUnix), E.date0);
  assert.equal(String(a.bodyLen), E.body_len0);
  const b = X.run(unhex(E.q1), unhex(E.response));
  assert.equal(b.code, E.code1);
  assert.notEqual(b.code, 0);
  assert.equal(b.value.length, 0);
});

test("a request template decodes with its private ranges, and anything else is refused", () => {
  const text = new TextEncoder().encode("GET /x HTTP/1.1\r\nCookie: \0\0\0\0\r\n\r\n");
  const enc = new Uint8Array(4 + text.length + 4 + 8);
  const dv = new DataView(enc.buffer);
  dv.setUint32(0, text.length);
  enc.set(text, 4);
  dv.setUint32(4 + text.length, 1);
  dv.setUint32(8 + text.length, 25);
  dv.setUint32(12 + text.length, 29);
  const t = decodeTemplate(enc);
  assert.deepEqual(t.ranges, [[25, 29]]);
  assert.equal(ascii(t.text.subarray(0, 6)), "GET /x");
  const nonzero = Uint8Array.from(enc);
  nonzero[4 + 25] = 1;
  assert.equal(decodeTemplate(nonzero), null, "a private byte that is not zero");
  assert.equal(decodeTemplate(enc.subarray(0, enc.length - 1)), null, "cut short");
  assert.equal(decodeTemplate(unhex(F.request.template)), null, "raw text is not an encoding");
});

test("the buffer is rebuilt from the Writes into the last Commit's buffer only (a lapsed claim's are another buffer)", async () => {
  const { rebuildBuffer } = await import("../history.js");
  const w = (slot, buffer, offset, bytes) => ({ slot, accounts: ["submitter", "req", buffer], d: { name: "WRITE", offset, bytes: Uint8Array.from(bytes) } });
  const g = {
    commit: { slot: 20, accounts: ["submitter2", "req", "seat", "bufB"], d: { buffer_len: 4 } },
    writes: [w(10, "bufA", 0, [9, 9, 9, 9]), w(21, "bufB", 0, [1, 2]), w(22, "bufB", 2, [3, 4]), w(23, "bufA", 0, [7, 7])],
    seal: { slot: 30 },
  };
  const b = rebuildBuffer(g, L);
  assert.deepEqual([...b.bytes], [1, 2, 3, 4]);
  assert.equal(b.covered, 4);
});
