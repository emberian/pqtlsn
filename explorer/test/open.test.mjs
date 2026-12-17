// node --test explorer/test/open.test.mjs
//
// The explorer reaches the program's verdict on a released response (reviewer F1): tls.js's port of
// sol/program/src/open.rs and chainOutcome, with the program's extractor in wasm, against
//  - open-vectors.json: sealed buffers from sol/client/tests/open_concludes.rs's generator and what
//    the program's own OpenState::open concludes for each (cargo run -q -p pqtlsn-sol-client
//    --example explorer_open_vectors > ../explorer/test/open-vectors.json, from sol/);
//  - records built here with node's ChaCha20-Poly1305: the reviewer's HTTP 200 followed by a fatal
//    alert, application data after a close_notify, and the response check's rules.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { createCipheriv } from "node:crypto";
import { tile, openRecords, chainOutcome } from "../tls.js";
import { trafficKeyIv, nextTrafficSecret, keccak256 } from "../crypto.js";
import { extractor } from "../extract.js";
import { Layouts, b58decode, b58encode, b64encode, cat, hex } from "../codec.js";
import { gather, openFromLedger, requestEvents, unreleasedEvents, wholeHistory } from "../history.js";

const L = JSON.parse(readFileSync(new URL("../layouts.json", import.meta.url)));
const WASM = new URL("../pqtlsn_extract.wasm", import.meta.url);
const VECTORS = new URL("./open-vectors.json", import.meta.url);
// Without the built extractor or the vectors the parity test is skipped; under PQTLSN_NO_SKIP (CI) that fails.
if ((!existsSync(WASM) || !existsSync(VECTORS)) && process.env.PQTLSN_NO_SKIP) throw new Error("PQTLSN_NO_SKIP: explorer/pqtlsn_extract.wasm (seat/build.sh) or open-vectors.json missing");
const unhex = (s) => Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
const opts = (check) => ({ check, checkBits: L.check });

function verdict(X, secret, buffer, check, queries, { requests = 1, over = false, suite = 0x03 } = {}) {
  const t = tile(buffer);
  assert.ok(!t.error, t.error);
  const opened = openRecords(secret, t.records, { ...opts(check), over, suite });
  const walk = opened.verdict ? null : X.responses(queries, requests, opened.plaintext);
  return { opened, walk, outcome: chainOutcome(opened, walk, { requests, over }, L) };
}

test("the explorer reaches the program's own outcome on every generated buffer", { skip: (!existsSync(WASM) && "explorer/pqtlsn_extract.wasm not built (seat/build.sh)") || (!existsSync(VECTORS) && "no open-vectors.json") }, async () => {
  const X = await extractor(readFileSync(WASM));
  const cases = JSON.parse(readFileSync(VECTORS));
  const seen = {};
  for (const [i, c] of cases.entries()) {
    const { outcome, walk } = verdict(X, unhex(c.secret), Uint8Array.from(Buffer.from(c.buffer, "base64")), c.check, c.queries.map(unhex), { requests: c.requests, over: c.over, suite: c.suite });
    const want = c.outcome;
    const un = outcome.state === "UNANSWERED";
    const got = { state: outcome.state, code: outcome.code, query: un ? outcome.query : null, response: un ? outcome.response : null, date: outcome.date == null ? null : String(outcome.date) };
    const at = `case ${i} (suite ${c.suite}, ${c.requests} requests, check ${c.check}${c.over ? ", over" : ""})`;
    assert.deepEqual(got, { state: want.state, code: want.code, query: want.query ?? null, response: want.response ?? null, date: want.date ?? null }, at);
    // Each response read whole: its entry and every query's result, as the program wrote them.
    if (walk) {
      assert.equal(walk.whole, c.responses, `${at}: responses read whole`);
      assert.deepEqual(walk.messages.filter((m) => m.whole).map((m) => ({ code: m.code, query: m.query, date: String(m.date), first_match: m.firstMatch, values: m.values.map((v) => [v.code, v.kind, Buffer.from(v.value).toString("hex")]) })), c.entries, `${at}: entries`);
    }
    seen[want.state] = (seen[want.state] || 0) + 1;
    if (c.suite === 0x01) seen[`AES-128-GCM ${want.state}`] = 1;
    seen[`${c.requests > 1 ? "list " : ""}${want.code === L.request_consts.OVER_LIMIT ? "OVER_LIMIT" : want.code === L.request_consts.INCOMPLETE ? "INCOMPLETE" : want.state}`] = 1;
  }
  // The vectors reach every kind of conclusion the program has, of one request and of a list.
  for (const s of ["FULFILLED", "UNANSWERED", "NO_ANSWER", "FAULTED", "list FULFILLED", "list UNANSWERED", "list OVER_LIMIT", "list INCOMPLETE", "list NO_ANSWER", "AES-128-GCM FULFILLED", "AES-128-GCM NO_ANSWER"]) assert.ok(seen[s] > 0, `no ${s} case among ${JSON.stringify(seen)}`);
});

// --- records built here ------------------------------------------------------------------------

const SECRET = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
/** One TLS 1.3 record under `secret` at `seq`: content, its type, `pad` zeros. */
function seal(secret, seq, content, type, pad = 0) {
  const { key, iv } = trafficKeyIv(secret);
  const nonce = Uint8Array.from(iv);
  let s = BigInt(seq);
  for (let i = 11; i >= 4; i--) { nonce[i] ^= Number(s & 0xffn); s >>= 8n; }
  const inner = Buffer.concat([Buffer.from(content), Buffer.from([type]), Buffer.alloc(pad)]);
  const header = Buffer.from([0x17, 0x03, 0x03, (inner.length + 16) >> 8, (inner.length + 16) & 0xff]);
  const c = createCipheriv("chacha20-poly1305", Buffer.from(key), Buffer.from(nonce), { authTagLength: 16 });
  c.setAAD(header, { plaintextLength: inner.length });
  return Buffer.concat([header, c.update(inner), c.final(), c.getAuthTag()]);
}
const HTTP = Buffer.from("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nDate: Wed, 09 Dec 2026 12:00:00 GMT\r\n\r\n{}");
const buf = (...recs) => Uint8Array.from(Buffer.concat(recs));
const tls = (b, check = 0) => openRecords(SECRET, tile(b).records, opts(check));

test("a fatal alert after a whole HTTP 200 is the program's NO_ANSWER with the alert's code (reviewer F1)", () => {
  const o = tls(buf(seal(SECRET, 0, HTTP, 23), seal(SECRET, 1, [2, 40], 21)));
  assert.deepEqual(o.verdict, { state: "NO_ANSWER", code: 0x200 | (2 << 8) | 40 });
  assert.equal(o.records.every((r) => r.ok), true, "every tag verifies, and still no answer");
  assert.equal(chainOutcome(o, null, {}, L).state, "NO_ANSWER", "no query is run, no value stands");
});

test("application data after a close_notify or a fatal alert is the program's AFTER_CLOSE", () => {
  for (const alert of [[1, 0], [2, 40]]) {
    const o = tls(buf(seal(SECRET, 0, HTTP.subarray(0, 40), 23), seal(SECRET, 1, alert, 21), seal(SECRET, 2, HTTP.subarray(40), 23)));
    assert.deepEqual(o.verdict, { state: "NO_ANSWER", code: 0x100 | 5 }, `alert ${alert}`);
  }
});

test("a whole response then a close_notify leaves the verdict to the extractor", () => {
  const o = tls(buf(seal(SECRET, 0, HTTP, 23), seal(SECRET, 1, [1, 0], 21)));
  assert.equal(o.verdict, null);
  assert.equal(Buffer.from(o.plaintext).toString(), HTTP.toString());
});

test("under the response check: a padded record and a missing close_notify are FAULTED with the record's index", () => {
  const padded = tls(buf(seal(SECRET, 0, HTTP, 23, 3), seal(SECRET, 1, [1, 0], 21)), L.check.TAGS);
  assert.deepEqual(padded.verdict, { state: "FAULTED", code: L.faulted.PADDED | (0 << 8) });
  assert.equal(tls(buf(seal(SECRET, 0, HTTP, 23, 3), seal(SECRET, 1, [1, 0], 21))).verdict, null, "padding is no fault without the check");
  const noClose = tls(buf(seal(SECRET, 0, HTTP.subarray(0, 50), 23), seal(SECRET, 1, HTTP.subarray(50), 23)), L.check.TAGS | L.check.CLOSE);
  assert.deepEqual(noClose.verdict, { state: "FAULTED", code: L.faulted.NO_CLOSE | (1 << 8) });
  const alert = tls(buf(seal(SECRET, 0, HTTP, 23), seal(SECRET, 1, [2, 40], 21)), L.check.TAGS);
  assert.deepEqual(alert.verdict, { state: "FAULTED", code: L.faulted.ALERT | (1 << 8) }, "under the check the rule speaks first");
});

test("under the check a KeyUpdate alone in its record is followed as the check follows it; one sharing its record is not", () => {
  const next = nextTrafficSecret(SECRET);
  const ku = seal(SECRET, 1, [24, 0, 0, 1, 0], 22);
  const genuine = buf(seal(SECRET, 0, HTTP.subarray(0, 40), 23), ku, seal(next, 0, HTTP.subarray(40), 23), seal(next, 1, [1, 0], 21));
  for (const check of [L.check.TAGS, L.check.TAGS | L.check.CLOSE]) {
    const o = tls(genuine, check);
    assert.equal(o.verdict, null, "answered: the extractor decides");
    assert.equal(Buffer.from(o.plaintext).toString(), HTTP.toString());
    assert.deepEqual(o.records.map((r) => r.epoch), [0, 0, 1, 1]);
  }
  // The attack of open.rs's module doc: after the lone update, records under the old key fail where
  // the check failed them, the rule's BAD_TAG.
  const attack = buf(seal(SECRET, 0, HTTP.subarray(0, 40), 23), ku, seal(SECRET, 2, HTTP.subarray(40), 23));
  assert.deepEqual(tls(attack, L.check.TAGS).verdict, { state: "FAULTED", code: L.faulted.BAD_TAG | (2 << 8) });
  // A ticket and a KeyUpdate in one record: neither side moves; a record after it under the old key is STALE_KEY.
  const shared = seal(SECRET, 1, [4, 0, 0, 4, 0, 0, 0, 1, 24, 0, 0, 1, 0], 22);
  const stale = buf(seal(SECRET, 0, HTTP.subarray(0, 40), 23), shared, seal(SECRET, 2, HTTP.subarray(40), 23));
  assert.deepEqual(tls(stale, L.check.TAGS).verdict, { state: "NO_ANSWER", code: 0x100 | 8 });
  assert.deepEqual(tls(stale).verdict, { state: "NO_ANSWER", code: 0x100 | 1 }, "without the check the framer follows it: the old-key tag fails");
});

test("a record under another key is BAD_TAG, and the records after it count for nothing", () => {
  const other = Uint8Array.from({ length: 32 }, () => 7);
  const o = tls(buf(seal(other, 0, HTTP, 23), seal(SECRET, 1, [1, 0], 21)));
  assert.deepEqual(o.verdict, { state: "NO_ANSWER", code: 0x100 | 1 });
  assert.equal(o.plaintext.length, 0);
});

// --- a closed request, opened from its transactions alone -----------------------------------------

const LL = new Layouts(L);
const FX = JSON.parse(readFileSync(new URL("./fixtures.json", import.meta.url)));
const addr = (n) => b58encode(Uint8Array.from({ length: 32 }, () => n));
const [PAYER, REQUEST, SEAT, BUFFER, PROGRAM, ESCROW, OTHER] = [1, 2, 3, 4, 5, 6, 7].map(addr);
const u32 = (n) => Uint8Array.of(n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24);

/** The transactions a released request leaves (CreateRequest with `check` listing one seat, the
 *  endorsement and then the records in Writes of `chunk` bytes, Commit, Release), oldest first, as
 *  getTransaction returns them. */
function closedLedger(check, records, chunk = records.length) {
  const pad = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 ^ i);
  const create = unhex(FX.create_request.data);
  create[L.create_request_data.fields.find((f) => f.name === "check").at] = check;
  const atRecords = L.request_consts.BUFFER_RECORDS - L.request_consts.BUFFER_HEAD;
  const ixs = [[[PAYER, PAYER, REQUEST, ESCROW, OTHER, OTHER, OTHER, OTHER, OTHER, SEAT], create]];
  ixs.push([[PAYER, REQUEST, BUFFER], cat(Uint8Array.of(L.tags.WRITE), u32(0), new Uint8Array(atRecords))]);
  for (let at = 0; at < records.length; at += chunk) ixs.push([[PAYER, REQUEST, BUFFER], cat(Uint8Array.of(L.tags.WRITE), u32(atRecords + at), records.subarray(at, at + chunk))]);
  ixs.push([[PAYER, REQUEST, SEAT, OTHER, BUFFER], cat(Uint8Array.of(L.tags.COMMIT), unhex(FX.statement.data), pad, new Uint8Array(32))]);
  ixs.push([[PAYER, REQUEST, SEAT], cat(Uint8Array.of(L.tags.RELEASE), SECRET.map((x, i) => x ^ pad[i]), new Uint8Array(32))]);
  return ixs.map(([accounts, data], i) => {
    const keys = [...accounts.filter((a, j) => accounts.indexOf(a) === j), PROGRAM];
    return {
      signature: `sig${i}`, slot: 100 + i, blockTime: 1797000000 + i, meta: { err: null, logMessages: [] },
      transaction: { message: { accountKeys: keys, instructions: [{ programIdIndex: keys.length - 1, accounts: accounts.map((a) => keys.indexOf(a)), data: b58encode(data) }] } },
    };
  });
}

/** An RPC that answers from `txs` as a node with the whole ledger does: signatures newest first,
 *  `limit` of them before `before`. */
function ledgerRpc(txs) {
  const newest = [...txs].reverse();
  const asked = [];
  return {
    asked,
    async signaturePage(address, { limit, before }) {
      asked.push(limit);
      const from = before ? newest.findIndex((t) => t.signature === before) + 1 : 0;
      return newest.slice(from, from + limit).map((t) => ({ signature: t.signature, slot: t.slot, err: null }));
    },
    async tx(sig) { return txs.find((t) => t.signature === sig) ?? null; },
  };
}

test("a closed request's response is opened from the ledger under the check its CreateRequest named", async () => {
  const cases = [
    [L.check.TAGS, buf(seal(SECRET, 0, HTTP, 23, 3), seal(SECRET, 1, [1, 0], 21)), { state: "FAULTED", code: L.faulted.PADDED | (0 << 8) }],
    [L.check.TAGS | L.check.CLOSE, buf(seal(SECRET, 0, HTTP, 23)), { state: "FAULTED", code: L.faulted.NO_CLOSE | (0 << 8) }],
  ];
  for (const [check, records, want] of cases) {
    assert.equal(tls(records).verdict, null, `check ${check}: without the check these records leave the verdict to the extractor`);
    const events = await wholeHistory(ledgerRpc(closedLedger(check, records)), LL, PROGRAM, REQUEST);
    const o = openFromLedger(gather(events, REQUEST), LL, { program: PROGRAM, request: REQUEST });
    assert.equal(o.stage, "released");
    assert.equal(hex(o.respCommit), hex(keccak256(records)), "R is the Keccak-256 of the records the Writes left in the buffer");
    assert.equal(o.check, check);
    assert.deepEqual(o.opened.verdict, want, `check ${check}`);
  }
});

test("an event counts only where the program itself logged it, in a transaction that succeeded", async () => {
  const E = L.request_event, records = buf(seal(SECRET, 0, HTTP, 23, 3), seal(SECRET, 1, [1, 0], 21));
  const body = unhex(FX.request_event.body);
  body[E.body.KIND] = E.kinds.SETTLED;
  body[E.body.CHECK] = 0;
  body.set(b58decode(REQUEST), E.body.REQUEST);
  const data = (...f) => `Program data: ${f.map(b64encode).join(" ")}`;
  const tag = (t) => new TextEncoder().encode(t);
  const lines = [data(tag(E.tag), body), data(tag(L.unreleased_event.tag), b58decode(REQUEST), b58decode(SEAT))];
  const run = (id, depth, ...within) => [`Program ${id} invoke [${depth}]`, ...within, `Program ${id} success`];
  /** What is read of a closed request of check TAGS whose Settle's transaction logged `logs`. */
  const settled = async (logs, err = null) => {
    const txs = closedLedger(L.check.TAGS, records);
    const named = [REQUEST, ESCROW, SEAT, OTHER, OTHER, OTHER, OTHER, OTHER, OTHER], keys = [PAYER, REQUEST, ESCROW, SEAT, OTHER, PROGRAM];
    txs.push({ signature: "settle", slot: 200, blockTime: 1797000200, meta: { err, logMessages: logs }, transaction: { message: { accountKeys: keys, instructions: [{ programIdIndex: 5, accounts: named.map((a) => keys.indexOf(a)), data: b58encode(Uint8Array.of(L.tags.SETTLE)) }] } } });
    const events = await wholeHistory(ledgerRpc(txs), LL, PROGRAM, REQUEST);
    const o = openFromLedger(gather(events, REQUEST), LL, { program: PROGRAM, request: REQUEST });
    return { events: events.flatMap((e) => [...requestEvents(e.logs, LL), ...unreleasedEvents(e.logs, LL)]).length, check: o.check, verdict: o.opened.verdict };
  };
  const read = { events: 2, check: 0, verdict: null };
  assert.deepEqual(await settled(run(PROGRAM, 1, ...lines)), read);
  assert.deepEqual(await settled(run(PROGRAM, 1, ...run(OTHER, 2), ...lines)), read, "after a program it called returned");
  assert.deepEqual(await settled(run(OTHER, 1, ...run(PROGRAM, 2, ...lines))), read, "called by another program");
  const none = { events: 0, check: L.check.TAGS, verdict: { state: "FAULTED", code: L.faulted.PADDED | (0 << 8) } };
  assert.deepEqual(await settled([...run(PROGRAM, 1), ...run(OTHER, 1, ...lines)]), none, "another program's, beside it");
  assert.deepEqual(await settled(run(PROGRAM, 1, ...run(OTHER, 2, ...lines))), none, "another program's, called by it");
  assert.deepEqual(await settled(run(OTHER, 1, ...run(PROGRAM, 2), ...lines)), none, "its caller's");
  assert.deepEqual(await settled(run(OTHER, 1, `Program log: Program ${PROGRAM} invoke [2]`, ...lines)), none, "a printed line is no invocation");
  assert.deepEqual(await settled(run(PROGRAM, 1, ...lines), { InstructionError: [1, { Custom: 1 }] }), none, "a transaction that failed changed nothing");
});

test("a request with more transactions than a few pages is read to its CreateRequest, and its buffer whole", async () => {
  // One-byte Writes: a Write is any slice, so a valid request may have any number of transactions.
  const records = buf(seal(SECRET, 0, HTTP, 23, 200), seal(SECRET, 1, [1, 0], 21));
  const txs = closedLedger(L.check.TAGS, records, 1);
  assert.ok(txs.length > 300, `${txs.length} transactions`);
  const rpc = ledgerRpc(txs);
  const events = await wholeHistory(rpc, LL, PROGRAM, REQUEST);
  assert.equal(events.length, txs.length);
  assert.ok(rpc.asked.length > 3, "read past three pages");
  const g = gather(events, REQUEST);
  assert.ok(g.create, "the CreateRequest, the oldest transaction, is read");
  const o = openFromLedger(g, LL, { program: PROGRAM, request: REQUEST });
  assert.deepEqual([...o.buffer.records], [...records], "every Write is in the buffer");
  assert.deepEqual(o.opened.verdict, { state: "FAULTED", code: L.faulted.PADDED | (0 << 8) }, "under the CreateRequest's check");
  assert.equal(await wholeHistory(ledgerRpc(txs), LL, PROGRAM, REQUEST, { alive: () => false }), null, "a page navigated away from stops reading");
});
