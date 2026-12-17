// A request's life from the ledger: every transaction that named it, its program instructions
// decoded by layouts.json, and from them the bytes a released request made public (the buffer
// written by Write, the seat's endorsement in it, the statement, pad and R at Commit, the masked
// secret and token at Release), and the attempts a Reopen ended. A closed
// request's account is gone, but these instructions stay in the ledger, so its response can still
// be opened from them.

import { b58decode, b58encode, b64decode, ascii, eq } from "./codec.js";
import { verify, signatureIn, endorsementDigest } from "./jorts.js";
import { programInstructions } from "./rpc.js";
import { keccak256, overLimit } from "./crypto.js";
import { tile, openRecords, splitHttp, releaseChecks, sealedChecks, SUITES } from "./tls.js";

/** One page of the transactions that named `address` (its newest `limit`, or those before
 *  `before`), oldest first, with this program's instructions in it. `events.older` is the
 *  signature to ask the next page before, or null when this page was the last. One
 *  getSignaturesForAddress and one getTransaction per signature (each cached for the session). */
export async function history(rpc, L, program, address, { limit = 50, before = null, onTx = () => {} } = {}) {
  const page = await rpc.signaturePage(address, { limit, before });
  const sigs = [...page].reverse();
  const events = [];
  events.older = page.length === limit ? page[page.length - 1].signature : null;
  for (const s of sigs) {
    const tx = await rpc.tx(s.signature);
    onTx(events.length + 1, sigs.length);
    if (!tx) { events.push({ sig: s.signature, slot: s.slot, err: s.err, missing: true, ixs: [] }); continue; }
    const ixs = programInstructions(tx, program, b58decode).map((ix) => {
      let d;
      try { d = L.ixData(ix.data); } catch (e) { d = { name: `tag ${ix.data[0]}`, error: e.message }; }
      return { ...ix, d };
    });
    events.push({ sig: s.signature, slot: tx.slot, time: tx.blockTime, err: tx.meta?.err ?? null, ixs, logs: programLogs(tx, program), signer: tx.transaction.message.accountKeys[0], tokens: tokenMoves(tx) });
  }
  return events;
}

/** The `Program data:` lines `program` itself logged in a transaction that succeeded: each line is the
 *  program's on top of the invocation stack the `invoke`/`success`/`failed` lines make (as
 *  `pqtlsn-sol verify` attributes them), so another program's line with an event's bytes is not taken. */
export function programLogs(tx, program) {
  const stack = [], out = [];
  if (tx.meta?.err) return out;
  for (const line of tx.meta?.logMessages || []) {
    if (line.startsWith("Program data: ")) {
      if (stack.at(-1) === program) out.push(line);
      continue;
    }
    const [word, id, what] = line.split(" ");
    if (word !== "Program") continue;
    if (what === "invoke") stack.push(id);
    else if ((what === "success" || what?.startsWith("failed")) && stack.at(-1) === id) stack.pop();
  }
  return out;
}

/** Every transaction that named `address`, oldest first: `history`'s pages, each before the last,
 *  until the RPC has no older one. A request's reconstruction needs all of them (its CreateRequest
 *  is the oldest; its Writes have no bound on their number), so there is no cap. `onTx(i)` counts
 *  transactions read; `alive()` false stops the reading and returns null. */
export async function wholeHistory(rpc, L, program, address, { onTx = () => {}, alive = () => true } = {}) {
  let events = [];
  for (let before = null; ;) {
    const read = events.length;
    const page = await history(rpc, L, program, address, { limit: 100, before, onTx: (i) => onTx(read + i) });
    events = [...page, ...events];
    if (!alive()) return null;
    if (!page.older) return events;
    before = page.older;
  }
}

/** The token balance changes of a transaction, by token account: `{ account: { owner, mint, delta
 *  (BigInt base units) } }`, from the RPC's own pre and post balances. */
export function tokenMoves(tx) {
  const m = tx.transaction.message;
  const keys = [...m.accountKeys, ...(tx.meta?.loadedAddresses?.writable || []), ...(tx.meta?.loadedAddresses?.readonly || [])];
  const out = {};
  const amt = (b) => BigInt(b?.uiTokenAmount?.amount ?? 0);
  for (const b of tx.meta?.preTokenBalances || []) out[keys[b.accountIndex]] = { owner: b.owner, mint: b.mint, delta: -amt(b) };
  for (const b of tx.meta?.postTokenBalances || []) {
    const k = keys[b.accountIndex];
    out[k] = { owner: b.owner, mint: b.mint, delta: (out[k]?.delta ?? 0n) + amt(b) };
  }
  for (const k of Object.keys(out)) if (out[k].delta === 0n) delete out[k];
  return out;
}

/** The public pieces of a request, gathered from its successful instructions that name it, each
 *  with its place in ledger order (`n`: transactions oldest first, instructions in order within
 *  one) and its transaction's logs. The account each instruction names is read from the
 *  instruction's own accounts.
 *
 *  An address holds one request at a time, but a request settled and closed may be created again
 *  at it (the same requester and nonce): each CreateRequest begins an instance. What is returned
 *  is the latest instance, with `instance` its creation slot (the program's CREATED_SLOT, which
 *  the seat's endorsement signs) and `earlier` the instances before it. Within an instance each
 *  Reopen ends an attempt: `reopened` lists the attempts it ended (`{ attempt, commit, reopen }`,
 *  oldest first), `commit` is the current attempt's (null until it commits) and `attempt` its
 *  number, the ATTEMPT the seat's endorsement signs. The Writes and buffer closes of every
 *  instance are kept (`writes`, `bufferCloses`): a buffer is the submitter's account for the
 *  address, and lives until it is closed. */
export function gather(events, address) {
  const fresh = () => ({ create: null, commit: null, release: null, opens: [], settles: [], closes: [], reopened: [], other: [] });
  const instances = [fresh()];
  const writes = [], bufferCloses = [];
  let n = 0;
  for (const e of events) {
    if (e.err) continue;
    for (const ix of e.ixs) {
      n++;
      if (!ix.accounts.includes(address)) continue;
      const at = { n, sig: e.sig, slot: e.slot, time: e.time, accounts: ix.accounts, d: ix.d, tokens: e.tokens, logs: e.logs || [] };
      let g = instances[instances.length - 1];
      if (ix.d.name === "CREATE_REQUEST" && (g.create || g.commit || g.settles.length || g.closes.length)) instances.push((g = fresh()));
      switch (ix.d.name) {
        case "CREATE_REQUEST": g.create = at; break;
        case "COMMIT": g.commit = at; break;
        case "REOPEN": g.reopened.push({ attempt: g.reopened.length, commit: g.commit, reopen: at }); g.commit = null; break;
        case "WRITE": writes.push(at); break;
        case "RELEASE": g.release = at; break;
        case "OPEN": g.opens.push(at); break;
        case "SETTLE": g.settles.push(at); break;
        case "CLOSE_BUFFER": bufferCloses.push(at); g.closes.push(at); break;
        case "CLOSE_REQUEST": g.closes.push(at); break;
        default: g.other.push(at);
      }
    }
  }
  const g = instances[instances.length - 1];
  return { ...g, writes, bufferCloses, earlier: instances.slice(0, -1), attempt: g.reopened.length, instance: g.create?.slot != null ? BigInt(g.create.slot) : null };
}

/** The buffer a Commit took (`commit`, the current attempt's by default), as the Writes before it
 *  left it: each Write into the buffer that Commit names, before it in ledger order and after that
 *  buffer's last close, at its offset past the buffer's head. A buffer is written while its head is
 *  zero and `Commit` sets the head, so nothing written after the Commit landed. Its first bytes are
 *  the seat's endorsement (layouts.json `buffer_endorsement`: the release lock, the commit-by slot,
 *  the seat's Jorts signature); the records follow. Null without a Commit. */
export function rebuildBuffer(g, L, commit = g.commit) {
  if (!commit) return null;
  const E = L.L.buffer_endorsement;
  const split = E.len;
  const buffer = L.roles("COMMIT", commit.accounts).buffer;
  const since = Math.max(0, ...(g.bufferCloses || []).filter((c) => c.n < commit.n && L.roles("CLOSE_BUFFER", c.accounts).buffer === buffer).map((c) => c.n));
  const mine = g.writes.filter((w) => w.n > since && w.n < commit.n && L.roles("WRITE", w.accounts).buffer === buffer);
  const end = mine.reduce((m, w) => Math.max(m, w.d.offset + w.d.bytes.length), split);
  const space = new Uint8Array(end);
  let covered = 0;
  for (const w of mine) { space.set(w.d.bytes, w.d.offset); covered += w.d.bytes.length; }
  const en = L.fields("buffer_endorsement", space);
  return { space, covered, lock: en.lock, commitBy: en.commit_by, sig: en.sig, records: space.slice(split), writes: mine.length };
}

/** A pool request's template as its requester wrote it, from the ledger alone: the Writes into the
 *  template buffer its CreateRequest names, before the CreateRequest and after that buffer's last
 *  close, each at its offset from the first template byte. Null for a request with no template
 *  buffer (a self request) or no CreateRequest read. The caller checks the bytes against the
 *  template digest the CreateRequest carries. */
export function templateFromLedger(g, L) {
  if (!g.create) return null;
  const buffer = L.roles("CREATE_REQUEST", g.create.accounts, g.create.d).template;
  if (!buffer) return null;
  // An earlier instance at the address took its own upload to the same buffer address at its
  // CreateRequest, and its CloseRequest closed it: only Writes after both count.
  const since = Math.max(0, ...(g.earlier || []).map((e) => e.create?.n ?? 0),
    ...(g.bufferCloses || []).filter((c) => c.n < g.create.n && L.roles("CLOSE_BUFFER", c.accounts).buffer === buffer).map((c) => c.n));
  const mine = g.writes.filter((w) => w.n > since && w.n < g.create.n && L.roles("WRITE", w.accounts).buffer === buffer);
  const space = new Uint8Array(mine.reduce((m, w) => Math.max(m, w.d.offset + w.d.bytes.length), 0));
  for (const w of mine) space.set(w.d.bytes, w.d.offset);
  return { buffer, bytes: space, writes: mine.length };
}

/** The context a sol-pqtlsn session signs at offset 50 of its statement
 *  (`pqtlsn_sol_wire::context::context`): Keccak-256(domain ‖ program ‖ genesis ‖ request ‖
 *  submitter ‖ seat), the domain from layouts.json. */
export function solContext(domains, { program, genesis, request, submitter, seat }) {
  const D = domains.find((d) => d.domain.startsWith("sol-pqtlsn/context/")).domain;
  return keccak256(new TextEncoder().encode(D), program, genesis, request, submitter, seat);
}

/** The context check `Commit` made, made again from the ledger: the statement's context against
 *  the hash of the program, the genesis the serving seat's account declares (`genesis`, base58;
 *  null when the seat's account is not readable here), the request's address, the key that signed
 *  the Commit as the request's submitter, and the seat the Commit names. `commit` is the current
 *  attempt's by default. */
export function contextCheck(g, L, { program, request, genesis }, commit = g.commit) {
  const { submitter, seat } = L.roles("COMMIT", commit.accounts);
  if (!genesis || !submitter || !seat) return { ok: null, submitter, seat, genesis };
  const want = solContext(L.L.domains, { program: b58decode(program), genesis: b58decode(genesis), request: b58decode(request), submitter: b58decode(submitter), seat: b58decode(seat) });
  return { ok: eq(want, commit.d.statement.context), want, submitter, seat, genesis };
}

/** The missing releases a transaction's logs record against a seat: every `pqtlsn/unreleased`
 *  event (`sol_log_data`, logged as `Program data: <base64 field> ...`) as `{ request, seat }`
 *  (base58). The tag is layouts.json's `unreleased_event`. */
export function unreleasedEvents(logs, L) {
  const tag = L.L.unreleased_event?.tag;
  const out = [];
  if (!tag) return out;
  for (const line of logs || []) {
    if (!line.startsWith("Program data: ")) continue;
    const f = line.slice("Program data: ".length).trim().split(" ").map((x) => { try { return b64decode(x); } catch { return null; } });
    if (f.length === 3 && f[0] && ascii(f[0]) === tag && f[1]?.length === 32 && f[2]?.length === 32) out.push({ request: b58encode(f[1]), seat: b58encode(f[2]) });
  }
  return out;
}

/** The request events a transaction's logs record: every `pqtlsn/request` event (`sol_log_data`,
 *  `Program data: <tag> <body>`, layouts.json's `request_event`), which the program logs when an
 *  `Open` concludes a request and when `Settle` pays it out, as `{ kind: "CONCLUDED" | "SETTLED",
 *  request, state, code, responses, seat, submitter, slot (BigInt), check, over, resultKind, value
 *  (bytes) }`, addresses base58 and a zero seat or submitter null; `check` and `over` (true when the
 *  committed records cross the request's limit) are what its commitment recorded. A body not of the layout's shape is left out. */
export function requestEvents(logs, L) {
  const E = L.L.request_event;
  const out = [];
  if (!E) return out;
  const o = E.body;
  for (const line of logs || []) {
    if (!line.startsWith("Program data: ")) continue;
    const f = line.slice("Program data: ".length).trim().split(" ").map((x) => { try { return b64decode(x); } catch { return null; } });
    if (f.length !== 2 || !f[0] || !f[1] || ascii(f[0]) !== E.tag) continue;
    const b = f[1];
    if (b.length < o.VALUE || b[o.RESULT_LEN] > 128 || b.length !== o.VALUE + b[o.RESULT_LEN]) continue;
    const kind = Object.keys(E.kinds).find((k) => E.kinds[k] === b[o.KIND]);
    if (!kind) continue;
    const dv = new DataView(b.buffer, b.byteOffset, b.length);
    const addr = (at) => { const a = b.subarray(at, at + 32); return a.every((x) => x === 0) ? null : b58encode(a); };
    out.push({
      kind, request: b58encode(b.subarray(o.REQUEST, o.REQUEST + 32)), state: b[o.STATE], code: dv.getUint32(o.CODE, true), responses: b[o.RESPONSES],
      seat: addr(o.SEAT), submitter: addr(o.SUBMITTER), slot: dv.getBigUint64(o.SLOT, true), check: b[o.CHECK], over: b[o.OVER] === 1, resultKind: b[o.RESULT_KIND], value: b.slice(o.VALUE, o.VALUE + b[o.RESULT_LEN]),
    });
  }
  return out;
}

/** Everything the page shows for a request from its ledger: the serving seat's endorsement
 *  checked, and for a released one the commitments checked, the records opened, the HTTP response.
 *  `account` (decoded request, if it still exists) gives `R`, the lock, the commit-by slot, the
 *  statement digest, the instance and the attempt as the chain stored them; the ledger alone gives
 *  them too (the Commit's data, the buffer's endorsement, the CreateRequest's slot, the Reopens
 *  before the Commit). `seat` (`{ pk, epoch,
 *  genesis }` of the serving seat's account) checks the endorsement's signature and the statement's
 *  context. `commitBy` and `releaseEnd` (BigInt slots) are the seat's bound on the commitment and
 *  the last slot its release could land, `RELEASE_WINDOW_SLOTS` after it. */
/** What a Commit (`commit`) put on-chain for attempt `attempt` of the request, checked from the
 *  ledger: its statement and digest, its context, the buffer it took, the serving seat's Jorts
 *  signature on its endorsement (with `seat`, `{ pk, epoch, genesis }` of that seat's account),
 *  and the commit-by slot and release end its endorsement set. `instance` is the request's
 *  creation slot (null when unknown here: the signature is then not checked). */
function committed(g, L, commit, { program, request, instance, attempt, seat }) {
  const statement = commit.d.statement;
  const statementDigest = keccak256(commit.d.statementBytes);
  const context = contextCheck(g, L, { program, request, genesis: seat?.genesis ?? null }, commit);
  const buf = rebuildBuffer(g, L, commit);
  // R: the program hashes the buffer's records at Commit (the instruction does not carry it).
  const respCommit = keccak256(buf.records);
  const commitBy = buf.commitBy;
  const releaseEnd = commitBy + BigInt(L.L.request_consts.RELEASE_WINDOW_SLOTS);
  // The seat's Jorts signature on its endorsement: if it verifies, the seat signed this statement
  // and these records for this instance and attempt of the request, with this lock and commit-by
  // slot, under the key its account holds now.
  let jorts = null;
  const servingSeat = context.seat;
  if (seat?.pk && servingSeat && instance != null) {
    const digest = endorsementDigest(L.L, {
      program_id: b58decode(program), request: b58decode(request), instance, attempt, seat: b58decode(servingSeat),
      statement_digest: statementDigest, resp_commit: respCommit, lock: buf.lock, commit_by: commitBy,
    });
    const leaf = verify(seat.pk, seat.height, digest, signatureIn(buf.sig, seat.height));
    jorts = { leaf, ok: leaf !== null, digest, epoch: seat.epoch };
  }
  const commitSlot = commit.slot != null ? BigInt(commit.slot) : null;
  return { statement, statementDigest, respCommit, context, buffer: buf, jorts, servingSeat, submitter: context.submitter, engine: statement.engine, instance, attempt, commitBy, releaseEnd, commitSlot };
}

/** The attempts a Reopen ended (`g.reopened`), each as the ledger says it went: what its Commit put
 *  on-chain (`committed`), the Reopen's slot and transaction, and whether that Reopen struck the
 *  serving seat (the program logs `pqtlsn/unreleased` for the seat it strikes, under the authenticated
 *  engine only). `seats` maps a seat's address to `{ pk, height, epoch, genesis }` of its account, for the
 *  seats readable here. */
export function reopenedAttempts(g, L, { account = null, program, request, seats = {} } = {}) {
  const instance = account ? account.head.CREATED_SLOT : g.instance;
  return g.reopened.map(({ attempt, commit, reopen }) => {
    const reopenSlot = reopen.slot != null ? BigInt(reopen.slot) : null;
    if (!commit) return { attempt, reopen, reopenSlot, struck: [] };
    const seat = L.roles("COMMIT", commit.accounts).seat;
    const c = committed(g, L, commit, { program, request, instance, attempt, seat: seats[seat] || null });
    const struck = unreleasedEvents(reopen.logs, L).filter((e) => e.request === request).map((e) => e.seat);
    return { ...c, commit, reopen, reopenSlot, struck };
  });
}

export function openFromLedger(g, L, { account = null, program, request, seat = null } = {}) {
  if (!g.commit) return { stage: "uncommitted", attempt: account ? account.head.ATTEMPT : g.attempt };
  const instance = account ? account.head.CREATED_SLOT : g.instance;
  const attempt = account ? account.head.ATTEMPT : g.attempt;
  const base = committed(g, L, g.commit, { program, request, instance, attempt, seat });
  const { statement, statementDigest, buffer: buf, commitBy } = base;
  // The R the request account stores, when it is read: the rebuilt records are checked against it.
  const respCommit = account ? account.head.RESP_COMMIT : null;
  if (!g.release) return { stage: "unreleased", ...base };
  // A sealed request: its pad was sealed to the recipient at Commit, never posted, so nothing is
  // opened here; the release is checked as the program checked it, against the masked commitment.
  if (g.commit.d.sealed) {
    const checks = sealedChecks({ masked: g.release.d.masked, token: g.release.d.token, lock: buf.lock, records: buf.records, statement, respCommit, domains: L.L.domains });
    const recipient = account ? account.head.RECIPIENT : g.create?.d?.recipient ?? null;
    const accountOk = account
      ? { stmt: eq(statementDigest, account.head.STATEMENT_DIGEST), r: eq(base.respCommit, account.head.RESP_COMMIT), lock: eq(buf.lock, account.head.RELEASE_LOCK), masked: eq(g.release.d.masked, account.head.MASKED) }
      : null;
    return { stage: "sealed", ...base, checks, recipient, sealedPad: g.commit.d.sealed_pad, nRecords: tile(buf.records).records?.length ?? null, accountOk, program, request };
  }
  const checks = releaseChecks({
    masked: g.release.d.masked,
    token: g.release.d.token,
    lock: buf.lock,
    pad: g.commit.d.pad,
    salt: g.commit.d.salt,
    records: buf.records,
    statement,
    respCommit,
    domains: L.L.domains,
  });
  const t = tile(buf.records);
  if (t.error) return { stage: "released", ...base, checks, error: `the records do not tile: ${t.error}` };
  // Once the account is closed, its check and limit crossing as the commitment recorded them are
  // in the request events its conclusion and settlement logged (their CHECK and OVER).
  const logged = account ? null : [...g.opens, ...g.settles].sort((a, b) => a.n - b.n)
    .flatMap((a) => requestEvents(a.logs, L)).filter((e) => e.request === request && e.seat).at(-1) ?? null;
  // The request's response check decides parts of the outcome: from its account, or once closed
  // its logged event, or without one its CreateRequest.
  const check = account ? account.head.CHECK ?? 0 : logged ? logged.check : g.create?.d?.check ?? 0;
  // How many requests the stream answers, and whether its records cross the request's limits (its
  // OVER, which Commit computed from them; once closed the logged event's OVER, or without one
  // computed from the CreateRequest's limits, 0 there being the largest).
  const C = L.L.request_consts;
  const requests = account ? account.head.N_REQUESTS : g.create?.d?.n_requests ?? 1;
  const limits = account ? [account.head.MAX_RESPONSE_RECORDS, account.head.MAX_RESPONSE_BYTES]
    : [g.create?.d?.max_response_records || C.LARGEST_RECORDS, g.create?.d?.max_response_bytes || C.MAX_BUFFER];
  const crossing = overLimit(t.records.map((r) => 5 + r.ct.length + r.tag.length), ...limits);
  const over = account ? account.head.OVER === 1 : logged ? logged.over : crossing.over === "crossed";
  // The suite the statement names, which Commit admitted (policy ChainSuite) and Open reads.
  const suiteOk = statement.suite >> 8 === 0x13 && SUITES[statement.suite & 0xff] !== undefined;
  const opened = suiteOk
    ? openRecords(checks.secret, t.records, { suite: statement.suite & 0xff, check, over, checkBits: L.L.check })
    : openRecords(checks.secret, t.records, { check, over, checkBits: L.L.check });
  const http = splitHttp(opened.plaintext);
  const nRecords = t.records.length;
  const accountOk = account
    ? { stmt: eq(statementDigest, account.head.STATEMENT_DIGEST), n: account.head.N_RECORDS === nRecords, r: eq(base.respCommit, account.head.RESP_COMMIT), lock: eq(buf.lock, account.head.RELEASE_LOCK), commitBy: account.head.COMMIT_BY === commitBy }
    : null;
  return { stage: "released", ...base, checks, records: t.records, opened, http, suiteOk, nRecords, accountOk, program, request, check, requests, limits, crossing, over };
}
