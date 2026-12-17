// node --test explorer/test/decode.test.mjs
// The explorer's decoders and checks against fixtures the wire crate generates
// (`cargo run -q -p pqtlsn-sol-wire --example explorer_fixtures > explorer/test/fixtures.json`).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Layouts, unhex, hex, ascii, cat, b58encode, b64encode, le, decodeTemplate, combination } from "../codec.js";
import { solContext, contextCheck, unreleasedEvents, requestEvents, gather, openFromLedger, reopenedAttempts, templateFromLedger } from "../history.js";
import { keccak256 } from "../crypto.js";
import { verify, signatureIn, sigLen, endorsementDigest } from "../jorts.js";
import { releaseEnd } from "../words.js";
import { releaseChecks, sealedChecks, tile } from "../tls.js";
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
  assert.equal(s.HEIGHT, F.seat.HEIGHT, "its keys' height");
  assert.equal(s.LEAVES.length, 2 ** s.HEIGHT / 8, "the leaf bitmap: the account's tail, sized by the height");
  assert.equal(s.LEAVES.reduce((n, b) => n + [...b.toString(2)].filter((c) => c === "1").length, 0), F.seat.signatures);
  // The length the height gives, and no other: one byte more or less, or another height, is no seat.
  assert.equal(L.kind(cat(d, Uint8Array.of(0))).kind, "unknown");
  assert.equal(L.kind(d.subarray(0, d.length - 1)).kind, "unknown");
  const taller = Uint8Array.from(d);
  taller[L.L.seat.fields.find((f) => f.name === "HEIGHT").at] = 11;
  assert.equal(L.kind(taller).kind, "unknown", "height 11 with a height-10 bitmap");
  const h16 = cat(d.subarray(0, L.L.seat.len), new Uint8Array(8192));
  h16[L.L.seat.fields.find((f) => f.name === "HEIGHT").at] = 16;
  assert.equal(L.kind(h16).kind, "seat", "a seat process's height: 8,192 bytes of bitmap");
  assert.equal(h16.length, L.L.seat_consts.MAX_LEN);
});

test("a request decodes: head, queries, result rows, listed and struck seats, attempt, policy", () => {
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
  assert.equal(r.head.ENGINES, F.request.ENGINES, "the engines the request accepts");
  assert.equal(r.head.ATTEMPT, F.request.ATTEMPT, "the attempt");
  assert.deepEqual(r.struck.map(hex), F.request.seats.filter((_, k) => (F.request.STRUCK >> k) & 1), "the struck seats are the listed ones STRUCK's bits name");
  assert.ok(r.struck.length > 0 && r.struck.length < r.seats.length, "the fixture strikes some listed seats, not all");
  assert.equal(r.head.N_SEATS, F.request.N_SEATS);
  assert.deepEqual(r.seats.map(hex), F.request.seats, "the listed seats, past the first slot");
  assert.equal(hex(r.head.SEAT), F.request.SEAT);
  assert.equal(hex(r.head.RELEASE_LOCK), F.request.RELEASE_LOCK);
  assert.equal(String(r.head.COMMIT_BY), F.request.COMMIT_BY);
  assert.equal(String(releaseEnd(r.head.COMMIT_BY, L.L)), F.request.release_end, "the release end is request::release_end of COMMIT_BY");
  assert.equal(String(r.head.OPENED_SLOT), F.request.OPENED_SLOT, "the slot its window runs from: its Reopen's");
  assert.deepEqual(r.provers.map(hex), F.request.provers, "the listed provers, in order, the first the one with the window");
  assert.equal(String(r.fallbacksFrom), F.request.fallbacks_from, "the later provers commit from OPENED_SLOT + PROVER_WINDOW_SLOTS (request::commit_from)");
});

test("a pool request's template is read from its template buffer, and only from one that names the request and hashes to its digest", () => {
  const d = unhex(F.request.data), buf = unhex(F.template_buffer.data), at = unhex(F.template_buffer.request);
  assert.equal(hex(L.requestTemplate(at, d, buf)), F.template_buffer.template);
  const other = Uint8Array.from(at);
  other[0] ^= 1;
  assert.equal(L.requestTemplate(other, d, buf), null, "a buffer whose head names another request");
  const byte = Uint8Array.from(buf);
  byte[byte.length - 1] ^= 1;
  assert.equal(L.requestTemplate(at, d, byte), null, "a template that does not hash to the request's digest");
  assert.equal(L.requestTemplate(at, d, cat(buf, Uint8Array.of(0))), null, "a buffer longer than the head and TEMPLATE_LEN");
  assert.equal(L.requestTemplate(at, d, null), null, "no buffer");
});

test("a request's policy is found in the table of combinations by its bytes, supported or refused with the rule's message", () => {
  const C = read("../combos.json");
  // Every row has its own key, and every refusal names a rule the table has.
  assert.equal(new Set(C.policies.map((p) => p.key)).size, C.policies.length);
  for (const p of C.policies) assert.ok(p.refused ? C.rules.some((r) => r.name === p.refused) : p.engines.length && p.seats.length, p.key);
  // The fixture account: a pool request paid on a match, accepting the authenticated engine only.
  const r = L.request(unhex(F.request.data));
  const row = combination(C, r.head);
  assert.ok(row && !row.refused, JSON.stringify(row));
  assert.deepEqual([row.mode, row.check, row.prover_pay, row.allows, row.suite, row.default], ["pool", "off", "on-match", "authenticated-only", "TLS_AES_128_GCM_SHA256", true]);
  assert.equal(combination(C, { ...r.head, SUITE: 0x02 }).refused, "ChainSuite", "a request declaring AES-256-GCM: refused at CreateRequest");
  assert.deepEqual(row.engines, ["authenticated"], "an authenticated-only request is served under that engine alone");
  const any = combination(C, { ...r.head, ENGINES: L.L.engines.ANY });
  assert.deepEqual([any.allows, any.default, any.refused], ["any", false, "PoolAnyEngine"], "the same pool policy accepting any engine: refused at CreateRequest");
  assert.match(any.why, /a pool request is authenticated-only/);
  const pool = L.request(unhex(F.request.data)).head;
  assert.equal(combination(C, { ...pool, CHECK: 2 }), null, "a check byte no axis has");
  const sealedPool = combination(C, { ...pool, MODE: L.L.modes.POOL, CHECK: 0, PROVER_PAY: 0, ENGINES: L.L.engines.AUTHENTICATED_ONLY, ANSWER: L.L.answer.SEALED });
  assert.equal(sealedPool.refused, "PoolSealed", "a sealed answer is self-proving");
  const sealedSelf = combination(C, { ...pool, MODE: L.L.modes.SELF, CHECK: 0, PROVER_PAY: 0, ENGINES: L.L.engines.ANY, ANSWER: L.L.answer.SEALED });
  assert.equal(sealedSelf.answer, "sealed");
  assert.ok(!sealedSelf.refused && sealedSelf.engines.length);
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
  assert.deepEqual([c.request_bump, c.escrow_bump], [F.create_request.request_bump, F.create_request.escrow_bump], "the two bumps before the terms");
  assert.equal(String(c.nonce), F.create_request.nonce);
  assert.equal(String(c.deadline_slot), F.create_request.deadline_slot);
  assert.equal(c.prover_pay, F.create_request.prover_pay);
  assert.equal(ascii(c.server_name), F.create_request.name);
  assert.equal(c.engines, F.create_request.engines, "the engines byte");
  assert.equal(hex(c.template), hex(keccak256(new TextEncoder().encode("pqtlsn/request-template"), unhex(F.create_request.template))), "the template's digest; its bytes are in the template buffer");
  assert.equal(ascii(c.url), F.create_request.url);
  assert.equal(c.queries.length, F.create_request.queries);
  assert.deepEqual(c.provers.map(hex), F.create_request.provers, "the listed provers, 32 bytes each after their count");
  // The same request listing none: the count says 0 and everything after moves back by the keys'
  // bytes, so the fields after still decode to the same values.
  const d = unhex(F.create_request.data);
  const at = L.L.create_request_data.fields.find((f) => f.name === "n_provers").at;
  assert.equal(d[at], F.create_request.provers.length);
  const open = L.ixData(cat(d.subarray(0, at), Uint8Array.of(0), d.subarray(at + 1 + 32 * d[at])));
  assert.deepEqual(open.provers, []);
  assert.deepEqual([ascii(open.server_name), ascii(open.url), open.queries.length, hex(open.template)], [ascii(c.server_name), ascii(c.url), c.queries.length, hex(c.template)]);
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
  const [pad, salt] = [1, 2].map((v) => new Uint8Array(32).fill(v));
  const c = L.ixData(cat(Uint8Array.of(L.L.tags.COMMIT), b, pad, salt));
  assert.equal(c.name, "COMMIT");
  assert.deepEqual([c.pad[0], c.salt[0], c.resp_commit], [1, 2, undefined], "pad and salt in that order after the statement, and no R: the program hashes the buffer");
  assert.equal(hex(c.statementBytes), F.statement.data);
});

test("the statement's context is the hash of the program, the seat's genesis, the request, its submitter and the seat", () => {
  const S = F.statement;
  const parts = { program: unhex(S.program), genesis: unhex(S.genesis), request: unhex(S.request), submitter: unhex(S.submitter), seat: unhex(S.seat) };
  assert.equal(hex(solContext(L.L.domains, parts)), S.context);
  for (const k of Object.keys(parts)) {
    const other = Uint8Array.from(parts[k]);
    other[0] ^= 1;
    assert.notEqual(hex(solContext(L.L.domains, { ...parts, [k]: other })), S.context, k);
  }
  // As the explorer checks it from a request's ledger: the Commit's signer is the submitter.
  const b58 = (x) => b58encode(x);
  const g = { commit: { accounts: [b58(parts.submitter), b58(parts.request), b58(parts.seat), "attestation", "buffer"], d: { statement: L.statement(unhex(S.data)) } } };
  const ok = contextCheck(g, L, { program: b58(parts.program), request: b58(parts.request), genesis: b58(parts.genesis) });
  assert.equal(ok.ok, true);
  const otherSeat = { commit: { ...g.commit, accounts: [b58(parts.submitter), b58(parts.request), b58(parts.program), "attestation", "buffer"] } };
  assert.equal(contextCheck(otherSeat, L, { program: b58(parts.program), request: b58(parts.request), genesis: b58(parts.genesis) }).ok, false, "a Commit naming another seat");
  assert.equal(contextCheck(g, L, { program: b58(parts.program), request: b58(parts.request), genesis: b58(parts.program) }).ok, false, "another genesis");
  assert.equal(contextCheck(g, L, { program: b58(parts.program), request: b58(parts.request), genesis: null }).ok, null, "no seat account: not checked");
});

test("a statement of another tag, version, kind or length is refused, never read as one", () => {
  const b = unhex(F.statement.data);
  const bad = (f, why) => { const x = Uint8Array.from(b); const y = f(x) || x; assert.throws(() => L.statement(y), why); };
  bad((x) => { x[0] ^= 1; }, /not a pqtlsn\/statement/);
  bad((x) => { x[16] = 1; }, /version 1/);
  bad((x) => { x[17] = 5; }, /kind 5/);
  bad((x) => { x[17] = 3; }, /kind 3 statement is 351 bytes/);
  bad((x) => x.subarray(0, x.length - 1), /386/);
  bad((x) => cat(x, Uint8Array.of(0)), /388/);
  // Kind 1: the same table, its last field the relayed response's commitment.
  const k1 = Uint8Array.from(b);
  k1[17] = L.L.statement_consts.KINDS.SHARED_RELAYED;
  const s1 = L.statement(k1);
  assert.equal(hex(s1.resp_commit), F.statement.pad_commit);
  assert.equal(s1.pad_commit, undefined);
  // Kind 3: its own table.
  const k3 = cat(b.subarray(0, 318), Uint8Array.of(L.L.statement_consts.POSITIONS.OFF_PATH), b.subarray(355, 387));
  k3[17] = L.L.statement_consts.KINDS.RESUMED;
  const s3 = L.statement(k3);
  assert.equal(s3.position, 1);
  assert.equal(hex(s3.resp_commit), F.statement.pad_commit);
  assert.equal(hex(s3.context), F.statement.context);
  // Commit data of another length is refused, never read as one.
  assert.throws(() => L.ixData(cat(Uint8Array.of(L.L.tags.COMMIT), new Uint8Array(L.L.commit_data.len))), new RegExp(`COMMIT data is ${L.L.commit_data.len} or ${L.L.commit_data_of_a_sealed_request.len} bytes, not ${L.L.commit_data.len + 1}`));
});

test("masked xor pad opens the secret and pad commitments, the token opens the lock, and the seat's endorsement verifies", () => {
  const R = F.release, s = L.statement(unhex(F.statement.data));
  const records = unhex(R.records);
  const args = { masked: unhex(R.masked), token: unhex(R.token), lock: unhex(R.lock), pad: unhex(R.pad), salt: unhex(R.salt), records, statement: s, respCommit: null, domains: L.L.domains };
  const c = releaseChecks(args);
  assert.equal(hex(c.secret), R.sats);
  assert.ok(c.satsOk && c.padOk && c.lockOk);
  assert.equal(tile(records).records.length, 1);
  assert.equal(releaseChecks({ ...args, respCommit: c.R }).rOk, true);
  const otherToken = unhex(R.token);
  otherToken[0] ^= 1;
  assert.equal(releaseChecks({ ...args, token: otherToken }).lockOk, false, "a token that does not open the lock");
  assert.equal(releaseChecks({ ...args, token: unhex(R.lock) }).lockOk, false, "the lock itself is not its own token");
  // The endorsement, field by field as the program rebuilds it at Commit.
  const parts = {
    program_id: unhex(R.program), request: unhex(R.request), instance: BigInt(R.instance), attempt: Number(R.attempt), seat: unhex(R.seat),
    statement_digest: unhex(F.statement.digest), resp_commit: unhex(R.resp_commit), lock: unhex(R.lock), commit_by: BigInt(R.commit_by),
  };
  assert.equal(R.resp_commit, hex(keccak256(records)), "R is the Keccak-256 of the records");
  const dig = endorsementDigest(L.L, parts);
  assert.equal(hex(dig), R.digest);
  assert.equal(verify(unhex(R.pk), R.height, dig, unhex(R.sig)), R.leaf);
  assert.equal(unhex(R.sig).length, sigLen(R.height));
  assert.equal(verify(unhex(R.pk), R.height + 1, dig, unhex(R.sig)), null, "read as a taller key's");
  assert.equal(verify(unhex(R.pk), R.height, dig, null), null);
  for (const k of Object.keys(parts)) {
    let other;
    if (typeof parts[k] === "bigint") other = parts[k] + 1n;
    else if (typeof parts[k] === "number") other = parts[k] + 1;
    else { other = Uint8Array.from(parts[k]); other[0] ^= 1; }
    assert.equal(verify(unhex(R.pk), R.height, endorsementDigest(L.L, { ...parts, [k]: other }), unhex(R.sig)), null, `an endorsement read with another ${k}`);
  }
  assert.deepEqual(L.L.endorsement_digest.order, Object.keys(parts), "every field of the message is in the digest, in the order the generator checked");
  // The buffer's endorsement: lock, commit-by slot (u64 LE), the signature field (the height-10
  // signature, then zeros to the tallest key's length).
  const field = L.L.buffer_endorsement.fields.find((f) => f.name === "sig").len;
  assert.equal(field, L.L.limits["jorts::MAX_SIG_LEN"]);
  const padded = cat(unhex(R.sig), new Uint8Array(field - unhex(R.sig).length));
  assert.equal(hex(cat(unhex(R.lock), le(BigInt(R.commit_by), 8), padded)), R.in_buffer);
  const be = L.fields("buffer_endorsement", unhex(R.in_buffer));
  assert.deepEqual([hex(be.lock), String(be.commit_by), hex(signatureIn(be.sig, R.height))], [R.lock, R.commit_by, R.sig]);
  assert.equal(signatureIn(be.sig, R.height - 1), null, "a shorter key's signature with bytes after it");
  const dirty = Uint8Array.from(be.sig);
  dirty[field - 1] = 1;
  assert.equal(signatureIn(dirty, R.height), null, "a byte past the signature is not zero");
  assert.equal(L.L.buffer_endorsement.len, L.L.request_consts.BUFFER_RECORDS - L.L.request_consts.BUFFER_HEAD);
  assert.equal(String(releaseEnd(BigInt(R.commit_by), L.L)), R.release_end);
  const wrongPad = unhex(R.pad);
  wrongPad[0] ^= 1;
  const w = releaseChecks({ ...args, pad: wrongPad });
  assert.ok(!w.satsOk && !w.padOk);
});

test("account roles come from the tags' doc comments", () => {
  assert.deepEqual(L.roles("COMMIT", ["a", "b", "c", "d", "e"]), { submitter: "a", request: "b", seat: "c", attestation: "d", buffer: "e" });
  assert.equal(L.roles("RELEASE", ["p", "r", "s"]).seat, "s");
  const self = ["payer", "requester", "request", "escrow", "requester_token", "mint", "token", "system", "builder", "seat0", "seat1"];
  const pool = [...self.slice(0, 9), "template", "seat0", "seat1"];
  const M = L.L.modes;
  assert.deepEqual(L.listedSeats(pool, { mode: M.POOL }), ["seat0", "seat1"], "a pool request's seats are its trailing accounts, after its template buffer");
  assert.deepEqual(L.listedSeats(self, { mode: M.SELF }), ["seat0", "seat1"], "a self request has no template buffer before them");
  assert.equal(L.roles("CREATE_REQUEST", pool, { mode: M.POOL }).template, "template");
  assert.equal(L.roles("CREATE_REQUEST", self, { mode: M.SELF }).template, undefined, "a self request's first seat is not read as a template buffer");
});

const WASM = new URL("../pqtlsn_extract.wasm", import.meta.url);
// Without the built extractor its test is skipped; under PQTLSN_NO_SKIP (CI) that fails.
if (!existsSync(WASM) && process.env.PQTLSN_NO_SKIP) throw new Error("PQTLSN_NO_SKIP: explorer/pqtlsn_extract.wasm not built (seat/build.sh)");
test("the wasm walk returns what pqtlsn-sol-extract returns for the same queries and bytes", { skip: !existsSync(WASM) && "explorer/pqtlsn_extract.wasm not built (seat/build.sh)" }, async () => {
  const X = await extractor(readFileSync(WASM));
  const E = F.extract;
  const w = X.responses([unhex(E.q0), unhex(E.q1)], 1, unhex(E.response));
  assert.deepEqual([w.code, w.whole, w.messages.length], [0, 1, 1], "one response, read whole");
  const [a, b] = w.messages[0].values;
  assert.equal(a.code, 0);
  assert.equal(hex(a.value), E.value0);
  assert.equal(a.kind, E.kind0);
  assert.equal(String(w.messages[0].date), E.date0);
  assert.equal(b.code, E.code1);
  assert.notEqual(b.code, 0);
  assert.equal(b.value.length, 0);
  assert.deepEqual([w.messages[0].code, w.messages[0].query], [E.code1, 1], "the entry names the first query that did not match");
  // The control: a query that does not decode is refused, and nothing is walked.
  const bad = unhex(E.q0);
  bad.fill(0xff, 0, 8);
  assert.notEqual(X.responses([bad], 1, unhex(E.response)).code, 0);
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

test("the buffer is the Writes into the Commit's buffer before the Commit: the endorsement, then the records", async () => {
  const { rebuildBuffer } = await import("../history.js");
  const C = L.L.request_consts, split = C.BUFFER_RECORDS - C.BUFFER_HEAD;
  const w = (n, buffer, offset, bytes) => ({ n, accounts: ["submitter", "req", buffer], d: { name: "WRITE", offset, bytes: Uint8Array.from(bytes) } });
  const endorsement = Uint8Array.from({ length: split }, (_, i) => i & 0xff);
  const g = {
    commit: { n: 20, accounts: ["submitter2", "req", "seat", "att", "bufB"], d: {} },
    writes: [w(10, "bufA", split, [9, 9, 9, 9]), w(11, "bufB", 0, endorsement), w(12, "bufB", split, [1, 2]), w(13, "bufB", split + 2, [3, 4]), w(21, "bufB", split, [7, 7])],
  };
  const b = rebuildBuffer(g, L);
  assert.deepEqual([...b.records], [1, 2, 3, 4], "another prover's buffer and anything after the Commit are not in it");
  assert.deepEqual([...b.lock], [...endorsement.subarray(0, 32)]);
  assert.equal(b.commitBy, new DataView(endorsement.buffer, 32, 8).getBigUint64(0, true), "the commit-by slot after the lock, little-endian");
  assert.equal(b.sig.length, L.L.limits["jorts::MAX_SIG_LEN"]);
  assert.deepEqual([...b.sig], [...endorsement.subarray(40)]);
  assert.equal(b.writes, 3);
  // A close of the buffer before the Commit: what was written before it went with the account.
  const close = { n: 12.5, accounts: ["req", "bufB", "submitter2"], d: { name: "CLOSE_BUFFER" } };
  const c = rebuildBuffer({ ...g, bufferCloses: [close] }, L);
  assert.deepEqual([...c.records], [0, 0, 3, 4], "only the Write after the close");
  assert.equal(c.writes, 1);
});

test("an address created again is read as its latest instance, whose creation slot the endorsement signs", () => {
  const ev = (slot, name, accounts, d = {}) => ({ slot, ixs: [{ accounts, d: { name, ...d } }] });
  const req = "req";
  const events = [
    ev(100, "CREATE_REQUEST", ["payer", "requester", req]), ev(110, "COMMIT", ["sub", req, "seat", "att", "buf"]),
    ev(900, "SETTLE", [req]), ev(901, "CLOSE_REQUEST", ["requester", req]), ev(950, "CREATE_REQUEST", ["payer", "requester", req]),
  ];
  const g = gather(events, req);
  assert.equal(g.instance, 950n);
  assert.equal(g.commit, null, "the first instance's Commit is not the second's");
  assert.equal(g.earlier.length, 1);
  assert.equal(g.earlier[0].commit.slot, 110);
  assert.equal(openFromLedger(g, L, { program: "x", request: req }).stage, "uncommitted");
});

test("each Reopen ends an attempt: its Commit, its seat's endorsement checked for that attempt, and the seat it struck, once each", () => {
  const S = F.statement, R = F.release, b58 = (x) => b58encode(unhex(x));
  const [submitter, request, seat, buffer, other] = [b58(S.submitter), b58(S.request), b58(S.seat), b58encode(new Uint8Array(32).fill(0xbb)), b58encode(new Uint8Array(32).fill(0xcc))];
  const attestation = b58encode(new Uint8Array(32).fill(0xaa));
  const atRecords = L.L.request_consts.BUFFER_RECORDS - L.L.request_consts.BUFFER_HEAD;
  const ix = (accounts, data) => ({ accounts, d: L.ixData(data) });
  const tag = new TextEncoder().encode(L.L.unreleased_event.tag);
  const unreleasedLog = (s) => `Program data: ${[tag, unhex(S.request), unhex(s)].map(b64encode).join(" ")}`;
  const write = (off, bytes) => ix([submitter, request, buffer], cat(Uint8Array.of(L.L.tags.WRITE), le(off, 4), bytes));
  const commit = ix([submitter, request, seat, attestation, buffer], cat(Uint8Array.of(L.L.tags.COMMIT), unhex(S.data), unhex(R.pad), unhex(R.salt)));
  const reopen = ix([request, seat, submitter, seat, seat], Uint8Array.of(L.L.tags.REOPEN));
  const closeBuf = ix([request, buffer, submitter], Uint8Array.of(L.L.tags.CLOSE_BUFFER));
  const created = Number(R.instance), n = Number(R.attempt);
  // Attempts 0 .. n-1 each committed this seat's endorsement of attempt n and were reopened, the
  // seat logged as unreleased at every second one; attempt n is open.
  const events = [{ slot: created, ixs: [ix([submitter, submitter, request], unhex(F.create_request.data))] }];
  for (let a = 0; a < n; a++) {
    events.push({ slot: created + 10 * a + 1, ixs: [write(0, unhex(R.in_buffer)), write(atRecords, unhex(R.records)), commit] });
    events.push({ slot: created + 10 * a + 5, ixs: [reopen], logs: a % 2 ? [] : [unreleasedLog(R.seat), unreleasedLog(hex(new Uint8Array(32).fill(7)))] });
    events.push({ slot: created + 10 * a + 6, ixs: [closeBuf] });
  }
  events.push({ slot: created + 10 * n + 1, ixs: [ix([other, request, other, other], Uint8Array.of(L.L.tags.OPEN))] });
  const g = gather(events, request);
  assert.equal(g.reopened.length, n);
  assert.equal(g.commit, null, "the open attempt has no Commit");
  assert.equal(g.attempt, n);
  const seats = { [seat]: { pk: unhex(R.pk), height: R.height, epoch: 0, genesis: b58(S.genesis) } };
  const at = reopenedAttempts(g, L, { program: b58(S.program), request, seats });
  assert.deepEqual(at.map((a) => a.attempt), [...Array(n).keys()]);
  // The endorsement signs attempt n: under every earlier attempt's number it does not verify.
  for (const a of at) assert.equal(a.jorts.ok, false, `attempt ${a.attempt}`);
  for (const a of at) assert.equal(String(a.reopenSlot), String(created + 10 * a.attempt + 5));
  // Only the log naming this request and its serving seat strikes, and only where it was logged.
  assert.deepEqual(at.map((a) => a.struck.includes(seat)), at.map((a) => a.attempt % 2 === 0));
  // Its buffer is rebuilt from the Writes after the close before it: each attempt's own.
  for (const a of at) assert.equal(hex(a.buffer.records), R.records);
  assert.equal(openFromLedger(g, L, { program: b58(S.program), request }).stage, "uncommitted");
});

test("a pool request's template is rebuilt from the Writes into the template buffer its CreateRequest names, before it", () => {
  const req = "req", tbuf = "tbuf", rbuf = "rbuf";
  const T = unhex(F.template_buffer.template);
  const w = (n, buffer, offset, bytes) => ({ slot: n, ixs: [{ accounts: ["requester", req, buffer], d: { name: "WRITE", offset, bytes: Uint8Array.from(bytes) } }] });
  const create = (n) => ({ slot: n, ixs: [{ accounts: ["payer", "requester", req, "esc", "tok", "mint", "tp", "sys", "bld", tbuf, "seat0"], d: { name: "CREATE_REQUEST", mode: L.L.modes.POOL } }] });
  const half = Math.floor(T.length / 2);
  const events = [w(1, tbuf, 0, [9, 9, 9]), create(2), { slot: 3, ixs: [{ accounts: [req], d: { name: "SETTLE" } }] }, { slot: 4, ixs: [{ accounts: ["requester", req], d: { name: "CLOSE_REQUEST" } }] },
    w(5, tbuf, half, T.subarray(half)), w(6, rbuf, 0, [1, 2, 3]), w(7, tbuf, 0, T.subarray(0, half)), create(8), w(9, tbuf, 0, [7])];
  const g = gather(events, req);
  const t = templateFromLedger(g, L);
  assert.equal(t.buffer, tbuf);
  assert.equal(hex(t.bytes), F.template_buffer.template, "the second instance's two Writes, not the first's, the response buffer's or one after its CreateRequest");
  assert.equal(t.writes, 2);
  const self = gather([{ slot: 1, ixs: [{ accounts: ["payer", "requester", req, "esc", "tok", "mint", "tp", "sys", "bld", "seat0"], d: { name: "CREATE_REQUEST", mode: L.L.modes.SELF } }] }], req);
  assert.equal(templateFromLedger(self, L), null, "a self request has no template buffer");
  assert.deepEqual(L.listedSeats(self.create.accounts, self.create.d), ["seat0"], "and its seats begin where a pool request's template buffer is");
  assert.deepEqual(L.listedSeats(g.create.accounts, g.create.d), ["seat0"]);
});

test("a missing release is read from a Settle's logs only as the program logs it: its tag, the request, the seat", () => {
  const tag = new TextEncoder().encode(L.L.unreleased_event.tag);
  const [req, seat] = [new Uint8Array(32).fill(4), new Uint8Array(32).fill(5)];
  const line = (...f) => `Program data: ${f.map(b64encode).join(" ")}`;
  assert.deepEqual(unreleasedEvents(["Program log: x", line(tag, req, seat)], L), [{ request: b58encode(req), seat: b58encode(seat) }]);
  assert.deepEqual(unreleasedEvents([line(new TextEncoder().encode("pqtlsn/seat"), req, seat)], L), [], "another event's tag");
  assert.deepEqual(unreleasedEvents([line(tag, req)], L), [], "a field missing");
  assert.deepEqual(unreleasedEvents([line(tag, req, seat.subarray(1))], L), [], "a field cut short");
});

test("a request's conclusion is read from its logs as the program logs it (pqtlsn_sol_wire::account::event::request_event)", () => {
  const X = F.request_event;
  const line = (...f) => `Program data: ${f.map(b64encode).join(" ")}`;
  const [e, ...more] = requestEvents(["Program log: x", line(unhex(X.tag), unhex(X.body))], L);
  assert.equal(more.length, 0);
  assert.deepEqual({ ...e, value: hex(e.value) }, {
    kind: "CONCLUDED", request: b58encode(unhex(X.request)), state: X.state, code: 0, responses: 1, seat: b58encode(unhex(X.seat)),
    submitter: b58encode(unhex(X.submitter)), slot: BigInt(X.slot), check: X.check, over: X.over === 1, resultKind: X.kind, value: X.value,
  });
  // The limit crossing is its own byte: cleared, the event says within the limit.
  const within = unhex(X.body).slice();
  within[L.L.request_event.body.OVER] = 0;
  assert.deepEqual(requestEvents([line(unhex(X.tag), within)], L).map((x) => [x.check, x.over]), [[X.check, false]]);
  // Uncommitted: no seat, no submitter.
  const body = unhex(X.body), o = L.L.request_event.body;
  const none = body.slice();
  none.fill(0, o.SEAT, o.SLOT);
  none[o.KIND] = L.L.request_event.kinds.SETTLED;
  assert.deepEqual(requestEvents([line(unhex(X.tag), none)], L).map((x) => [x.kind, x.seat, x.submitter]), [["SETTLED", null, null]]);
  // Refused: another tag, a body cut short, a length that is not the value's, an unknown kind, a field more.
  assert.deepEqual(requestEvents([line(new TextEncoder().encode(L.L.unreleased_event.tag), body)], L), []);
  assert.deepEqual(requestEvents([line(unhex(X.tag), body.subarray(0, body.length - 1))], L), []);
  const long = cat(body, new Uint8Array([0]));
  assert.deepEqual(requestEvents([line(unhex(X.tag), long)], L), []);
  const odd = body.slice();
  odd[o.KIND] = 9;
  assert.deepEqual(requestEvents([line(unhex(X.tag), odd)], L), []);
  assert.deepEqual(requestEvents([line(unhex(X.tag), body, body)], L), []);
});

test("a request rebuilt from its instructions alone: the seat's endorsement verifies, the token opens its lock, R, the pad and the secret check", () => {
  const S = F.statement, R = F.release, b58 = (x) => b58encode(unhex(x));
  const [submitter, request, seat, buffer] = [b58(S.submitter), b58(S.request), b58(S.seat), b58encode(new Uint8Array(32).fill(0xbb))];
  const attestation = b58encode(new Uint8Array(32).fill(0xaa));
  const records = unhex(R.records), atRecords = L.L.request_consts.BUFFER_RECORDS - L.L.request_consts.BUFFER_HEAD;
  const ix = (accounts, data) => ({ accounts, d: L.ixData(data) });
  const create = ix([submitter, submitter, request, seat, seat, seat, seat, seat, seat, seat], unhex(F.create_request.data));
  // The request's earlier attempts: a Reopen each, so the Commit below is of attempt R.attempt.
  const reopen = ix([request, seat, submitter, seat, seat], Uint8Array.of(L.L.tags.REOPEN));
  const ledger = (endorsement, { written = records, token = unhex(R.token), created = Number(R.instance), reopens = Number(R.attempt) } = {}) => [
    { slot: created, ixs: [create] },
    ...Array.from({ length: reopens }, (_, i) => ({ slot: created + 0.5, ixs: [reopen] })),
    { slot: created + 1, ixs: [ix([submitter, request, buffer], cat(Uint8Array.of(L.L.tags.WRITE), le(0, 4), endorsement))] },
    { slot: created + 2, ixs: [ix([submitter, request, buffer], cat(Uint8Array.of(L.L.tags.WRITE), le(atRecords, 4), written))] },
    { slot: created + 3, ixs: [ix([submitter, request, seat, attestation, buffer], cat(Uint8Array.of(L.L.tags.COMMIT), unhex(S.data), unhex(R.pad), unhex(R.salt)))] },
    { slot: created + 4, ixs: [ix([submitter, request, seat], cat(Uint8Array.of(L.L.tags.RELEASE), unhex(R.masked), token))] },
  ];
  const seatAcct = { pk: unhex(F.release.pk), height: F.release.height, epoch: 0, genesis: b58(S.genesis) };
  const open = (events) => openFromLedger(gather(events, request), L, { program: b58(S.program), request, seat: seatAcct });
  const good = unhex(R.in_buffer);
  const o = open(ledger(good));
  assert.equal(o.stage, "released");
  assert.equal(o.jorts.ok, true, "the endorsement verifies under the seat's key");
  assert.equal(o.jorts.leaf, R.leaf);
  assert.equal(o.context.ok, true);
  assert.ok(o.checks.lockOk && o.checks.padOk && o.checks.satsOk);
  assert.equal(hex(o.respCommit), hex(keccak256(records)), "R: the program's hash of the records the Writes left");
  assert.equal(o.checks.rOk, null, "no request account read: nothing stored to hold R against");
  assert.equal(o.servingSeat, seat);
  assert.equal(String(o.instance), R.instance);
  assert.equal(String(o.attempt), String(R.attempt), "the attempt is the number of Reopens before the Commit");
  assert.equal(String(o.commitBy), R.commit_by);
  assert.equal(String(o.releaseEnd), R.release_end);
  const others = (x) => [x.checks.lockOk, x.checks.padOk, x.checks.satsOk, x.context.ok];
  // Each piece changed alone fails its own check, and only it.
  const otherLock = Uint8Array.from(good);
  otherLock[0] ^= 1;
  const o2 = open(ledger(otherLock));
  assert.equal(o2.jorts.ok, false, "a lock the seat did not sign");
  assert.equal(o2.checks.lockOk, false, "and the token no longer opens it");
  assert.ok(o2.checks.padOk && o2.checks.satsOk);
  const otherBy = Uint8Array.from(good);
  otherBy.set(le(BigInt(R.commit_by) + 1n, 8), 32);
  const o5 = open(ledger(otherBy));
  assert.equal(o5.jorts.ok, false, "a commit-by slot the seat did not sign");
  assert.deepEqual(others(o5), [true, true, true, true]);
  assert.equal(o5.releaseEnd, o5.commitBy + BigInt(L.L.request_consts.RELEASE_WINDOW_SLOTS));
  const o6 = open(ledger(good, { created: Number(R.instance) + 1 }));
  assert.equal(o6.jorts.ok, false, "another instance of the request at its address");
  assert.deepEqual(others(o6), [true, true, true, true]);
  const o7 = open(ledger(good, { reopens: Number(R.attempt) - 1 }));
  assert.equal(o7.jorts.ok, false, "another attempt of the request: one Reopen fewer");
  assert.deepEqual(others(o7), [true, true, true, true]);
  const otherRecords = Uint8Array.from(records);
  otherRecords[otherRecords.length - 1] ^= 1;
  const o3 = open(ledger(good, { written: otherRecords }));
  assert.equal(o3.jorts.ok, false, "records whose R the seat did not endorse");
  assert.equal(o3.checks.rOk, null, "no request account read: R is checked by the seat's signature alone");
  assert.ok(o3.checks.lockOk && o3.checks.padOk && o3.checks.satsOk);
  const t = unhex(R.token);
  t[31] ^= 1;
  const o4 = open(ledger(good, { token: t }));
  assert.equal(o4.checks.lockOk, false, "a token that does not open the lock");
  assert.equal(o4.jorts.ok, true);
  assert.equal(o4.checks.satsOk, true);
  assert.equal(open(ledger(good).slice(0, -1)).stage, "unreleased");
  // Without its CreateRequest (and no account), the instance is unknown: the signature is not checked.
  assert.equal(open(ledger(good).slice(1)).jorts, null);
});

test("a sealed request decodes: its statement (kind 4), its Commit with the pad sealed, its head, its CreateRequest, and its release checks against the masked commitment", () => {
  const S = F.sealed;
  const st = L.statement(unhex(S.statement));
  assert.equal(st.kind, S.kind);
  assert.equal(hex(st.masked_commit), S.masked_commit, "kind 4's last field is the masked-secret commitment");
  assert.equal(st.pad_commit, undefined, "and no pad commitment");
  const c = L.ixData(unhex(S.commit));
  assert.equal(c.name, "COMMIT");
  assert.equal(c.sealed, true);
  assert.equal(hex(c.sealed_pad), S.sealed_pad);
  assert.equal(c.pad, undefined, "a sealed Commit posts no pad");
  assert.equal(c.resp_commit, undefined, "and no R: the program hashes the buffer");
  assert.equal(hex(c.statement.masked_commit), S.masked_commit);
  const d = unhex(S.request);
  assert.equal(L.kind(d).kind, "request");
  const r = L.request(d);
  assert.equal(r.head.STATE, S.STATE);
  assert.equal(r.head.STATE, L.L.states.SEALED);
  assert.equal(r.head.ANSWER, L.L.answer.SEALED);
  assert.equal(hex(r.head.RECIPIENT), S.recipient);
  assert.equal(hex(r.head.MASKED_COMMIT), S.masked_commit);
  assert.equal(hex(r.head.MASKED), S.masked);
  assert.equal(hex(r.head.SEALED_PAD), S.sealed_pad);
  const cr = L.ixData(unhex(S.create_request));
  assert.equal(cr.answer, L.L.answer.SEALED);
  assert.equal(hex(cr.recipient), S.recipient, "the recipient follows the provers");
  assert.equal(cr.provers.length, 0);
  // The release checks as the program's Release made them: the masked secret opens the commitment;
  // another does not.
  const masked = unhex(S.masked), token = unhex(F.release.token), lock = unhex(F.release.lock), records = unhex(F.release.records);
  const ok = sealedChecks({ masked, token, lock, records, statement: st, respCommit: unhex(S.resp_commit), domains: L.L.domains });
  assert.deepEqual([ok.maskedOk, ok.rOk, ok.lockOk], [true, true, true]);
  const bad = masked.slice();
  bad[0] ^= 1;
  assert.equal(sealedChecks({ masked: bad, token, lock, records, statement: st, respCommit: unhex(S.resp_commit), domains: L.L.domains }).maskedOk, false);
});
