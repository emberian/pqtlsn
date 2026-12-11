// A request's life from the ledger: every transaction that named it, its program instructions
// decoded by layouts.json, and from them the bytes a released request made public (the statement at
// Commit, the buffer written by Write, the pad at Seal, the masked secret at Release). A closed
// request's account is gone, but these instructions stay in the ledger, so its response can still
// be opened from them.

import { b58decode, eq } from "./codec.js";
import { verify, releaseDigest } from "./jorts.js";
import { programInstructions } from "./rpc.js";
import { keccak256 } from "./crypto.js";
import { tile, openRecords, splitHttp, releaseChecks } from "./tls.js";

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
    events.push({ sig: s.signature, slot: tx.slot, time: tx.blockTime, err: tx.meta?.err ?? null, ixs, logs: tx.meta?.logMessages || [], signer: tx.transaction.message.accountKeys[0], tokens: tokenMoves(tx) });
  }
  return events;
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

/** The public pieces of a request, gathered from its successful instructions that name it. The
 *  account each instruction names is read from the instruction's own accounts (the request is
 *  found by address; the buffer is the account `Commit` names after the seat). */
export function gather(events, address) {
  const g = { create: null, claim: [], commit: null, writes: [], seal: null, release: null, opens: [], settles: [], closes: [], other: [] };
  for (const e of events) {
    if (e.err) continue;
    for (const ix of e.ixs) {
      if (!ix.accounts.includes(address)) continue;
      const at = { sig: e.sig, slot: e.slot, time: e.time, accounts: ix.accounts, d: ix.d, tokens: e.tokens };
      switch (ix.d.name) {
        case "CREATE_REQUEST": g.create = at; break;
        case "CLAIM": g.claim.push(at); break;
        case "COMMIT": g.commit = at; break;
        case "WRITE": g.writes.push(at); break;
        case "SEAL": g.seal = at; break;
        case "RELEASE": g.release = at; break;
        case "OPEN": g.opens.push(at); break;
        case "SETTLE": g.settles.push(at); break;
        case "CLOSE_REQUEST": case "CLOSE_BUFFER": g.closes.push(at); break;
        default: g.other.push(at);
      }
    }
  }
  return g;
}

/** The buffer as the Writes left it before Seal: `buffer_len` zero bytes from the last Commit, each
 *  Write into the buffer that Commit named, after it, at its offset in ledger order. (A claim that
 *  lapsed and was taken by another prover leaves an earlier Commit and its Writes, into another
 *  buffer.) Null without a Commit. */
export function rebuildBuffer(g, L) {
  if (!g.commit) return null;
  const buffer = L.roles("COMMIT", g.commit.accounts).buffer;
  const buf = new Uint8Array(g.commit.d.buffer_len);
  let covered = 0;
  for (const w of g.writes) {
    if (w.slot < g.commit.slot || L.roles("WRITE", w.accounts).buffer !== buffer) continue;
    if (g.seal && w.slot > g.seal.slot) continue;
    const end = Math.min(buf.length, w.d.offset + w.d.bytes.length);
    buf.set(w.d.bytes.subarray(0, end - w.d.offset), w.d.offset);
    covered += end - w.d.offset;
  }
  return { bytes: buf, covered };
}

/** The context a sol-pqtlsn session signs at offset 50 of its statement
 *  (`pqtlsn_sol_wire::context::context`): Keccak-256(domain ‖ program ‖ genesis ‖ request ‖
 *  submitter), the domain from layouts.json. */
export function solContext(domains, { program, genesis, request, submitter }) {
  const D = domains.find((d) => d.domain.startsWith("sol-pqtlsn/context/")).domain;
  return keccak256(new TextEncoder().encode(D), program, genesis, request, submitter);
}

/** The context check `Commit` made, made again from the ledger: the statement's context against
 *  the hash of the program, the genesis the seat's account declares (`genesis`, base58; null when
 *  the seat's account is not readable here), the request's address and the key that signed the
 *  Commit as the request's submitter. */
export function contextCheck(g, L, { program, request, genesis }) {
  const submitter = L.roles("COMMIT", g.commit.accounts).submitter;
  if (!genesis || !submitter) return { ok: null, submitter, genesis };
  const want = solContext(L.L.domains, { program: b58decode(program), genesis: b58decode(genesis), request: b58decode(request), submitter: b58decode(submitter) });
  return { ok: eq(want, g.commit.d.statement.context), want, submitter, genesis };
}

/** Everything the page shows for a released request: the commitments checked, the records opened,
 *  the HTTP response. `account` (decoded request, if it still exists) gives `R` as the chain stored
 *  it; without it `R` is checked against the seat's release signature's message instead (shown,
 *  not verified here). `seat` (`{ pk, epoch, genesis }` of the seat's account) checks the seat's
 *  release signature and the statement's context. */
export function openFromLedger(g, L, { account = null, program, request, seat = null } = {}) {
  if (!g.commit || !g.seal || !g.release) return { stage: !g.commit ? "uncommitted" : !g.seal ? "unsealed" : "unreleased" };
  const statement = g.commit.d.statement;
  const context = contextCheck(g, L, { program, request, genesis: seat?.genesis ?? null });
  const buf = rebuildBuffer(g, L);
  const respCommit = account ? account.head.RESP_COMMIT : null;
  const checks = releaseChecks({
    masked: g.release.d.masked,
    pad: g.seal.d.pad,
    salt: g.seal.d.salt,
    buffer: buf.bytes,
    statement,
    respCommit,
    domains: L.L.domains,
  });
  const statementDigest = keccak256(g.commit.d.statementBytes);
  const t = tile(buf.bytes);
  if (t.error) return { stage: "released", statement, statementDigest, context, checks, buffer: buf, error: `the buffer does not tile: ${t.error}` };
  // The seat's release signature, over R and the record count as computed here: if it verifies, these
  // are the bytes the seat released on, whether or not the account that stored R still exists.
  let jorts = null;
  if (seat?.pk) {
    const D = L.L.domains.find((d) => d.domain.startsWith("sol-pqtlsn/release/")).domain;
    const digest = releaseDigest(D, { program: b58decode(program), request: b58decode(request), statementDigest, respCommit: checks.R, nRecords: t.records.length, masked: g.release.d.masked });
    const leaf = verify(seat.pk, digest, g.release.d.sig);
    jorts = { leaf, ok: leaf !== null, digest, epoch: seat.epoch };
  }
  // The request's response check and shape decide parts of the outcome: from its account, or its
  // CreateRequest once closed.
  const check = account ? account.head.CHECK ?? 0 : g.create?.d?.check ?? 0;
  const shape = account ? account.head.REQUEST_SHAPE : g.create?.d?.shape ?? null;
  const opened = openRecords(checks.secret, t.records, { check, faulted: L.L.faulted, checkBits: L.L.check });
  const http = splitHttp(opened.plaintext);
  const suiteOk = statement.suite === 0x1303;
  const nRecords = t.records.length;
  const accountOk = account ? { stmt: eq(statementDigest, account.head.STATEMENT_DIGEST), n: account.head.N_RECORDS === nRecords } : null;
  return { stage: "released", statement, statementDigest, context, checks, buffer: buf, records: t.records, opened, http, suiteOk, nRecords, accountOk, jorts, program, request, check, shape };
}
