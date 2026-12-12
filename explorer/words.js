// What the program's codes mean, in words. The extractor's codes come from layouts.json
// (`extract_errors`); the TLS-layer faults and the no-answer kinds are the program's
// (`sol/program/src/open.rs`, `mod fault` and `mod no_answer`; test/words.test.mjs reads that file
// and checks these against it).

export const FAULT = { BAD_TAG: 1, NO_CONTENT_TYPE: 2, BAD_CONTENT_TYPE: 3, BAD_HANDSHAKE: 4, AFTER_CLOSE: 5, SPLIT_HANDSHAKE: 6, TRUNCATED: 7, STALE_KEY: 8 };
export const NO_ANSWER = { ALERT: 0x200, STATUS: 0x300 };
const FAULT_WORDS = {
  BAD_TAG: "a record failed its tag",
  NO_CONTENT_TYPE: "a record with no content type",
  BAD_CONTENT_TYPE: "a record of a content type TLS does not allow here",
  BAD_HANDSHAKE: "a malformed handshake message after the handshake",
  AFTER_CLOSE: "a record after close_notify",
  SPLIT_HANDSHAKE: "a handshake message split across a KeyUpdate",
  TRUNCATED: "the records stop before the HTTP response ends",
  STALE_KEY: "a record after a server KeyUpdate not alone in its record, under the key before it",
};

/** A result code in words: 0, an extractor refusal, a TLS fault, an alert or an HTTP status. */
export function codeWords(code, L) {
  if (code === 0) return "matched";
  // The request-level codes of a list of requests (account.rs `request::OVER_LIMIT`, `INCOMPLETE`).
  const C = L.request_consts || {};
  if (code === C.OVER_LIMIT) return "OVER_LIMIT: the server sent more than the request's response limit before its last response ended";
  if (code === C.INCOMPLETE) return "INCOMPLETE: fewer whole responses than requests, the stream ending cleanly between two (the prover may have sent fewer requests than the list, or the server closed early; nobody is paid)";
  if (code < 0x100) return `the extractor refused: ${L.extract_errors[String(code)] || `code ${code}`}`;
  if ((code & ~0xff) === 0x100) {
    const n = Object.entries(FAULT).find(([, v]) => v === (code & 0xff));
    return `no HTTP response at the TLS layer: ${n ? FAULT_WORDS[n[0]] : `fault ${code & 0xff}`}`;
  }
  // The program ORs these together (open.rs, process.rs `conclude`), so 408 under a tail is 0x398.
  if (code === (NO_ANSWER.STATUS | 408)) return "HTTP 408 (request timeout) under a tail the prover sends itself: nobody's answer";
  if (code >= NO_ANSWER.ALERT && code < 0x400) {
    // ALERT | level << 8 | description: level 2 (fatal) leaves 0x2__, level 1 (warning) 0x3__.
    return `the server sent a ${code & 0x100 ? "warning" : "fatal"} alert, description ${code & 0xff}`;
  }
  return `code 0x${code.toString(16)}`;
}

/** The last slot a release can land for a request whose serving seat signed `commitBy` (its
 *  COMMIT_BY, a BigInt): `RELEASE_WINDOW_SLOTS` after it (`request::release_end`). */
export const releaseEnd = (commitBy, L) => BigInt(commitBy) + BigInt(L.request_consts.RELEASE_WINDOW_SLOTS);

/** The request's state in words, with the code of an expired one. */
export function stateWords(h, L) {
  const S = L.states, E = L.expired, self = h.MODE === L.modes.SELF;
  switch (h.STATE) {
    case S.OPEN: return `${h.ATTEMPT ? `open again, attempt ${h.ATTEMPT + 1} (an earlier commitment's seat did not release, and it was reopened)` : "open"}: ${self ? "its requester proves it itself" : "waiting for a prover's commitment (the first whole one is taken)"}`;
    case S.COMMITTED: return `committed: the response and the seat's endorsement are on-chain; waiting for the seat's release${h.COMMIT_BY != null ? `, which can land until slot ${releaseEnd(h.COMMIT_BY, L)}; after it, before the deadline, anyone may reopen the request` : ""}`;
    case S.RELEASED: return h.SETTLED
      ? "released, settled unopened: nobody opened the response within the open grace, so no outcome was computed and nobody was paid (both fees back to the requester, a bond to the prover)"
      : "released: the seat released the key; anyone may open the response (the seat, paid only for a concluded outcome, opens it; settled unopened after the open grace, it pays nobody)";
    case S.FULFILLED: return "fulfilled: the server's response answered every query";
    case S.UNANSWERED: return "unanswered: the server answered, but not the question asked";
    case S.NO_ANSWER: return h.RESULT_CODE === L.request_consts?.INCOMPLETE ? "no answer: fewer whole HTTP responses than requests" : "no answer: the records carry no HTTP response";
    case S.EXPIRED: {
      const c = h.RESULT_CODE;
      const why = c === E.UNCOMMITTED ? "nobody committed a response in time, or every seat it listed was struck"
        : c === E.SEAT_SILENT ? "the seat endorsed the commitment with its own commit-by slot, the commitment landed before it, the seat did not release by the release end that slot sets, and nobody reopened the request before its deadline: logged against the seat"
        : c === E.UNRELEASED ? "not released by the release end, under the asymmetric engine, and not reopened before the deadline: there the seat endorses before the prover's proof, so a silent seat and a failed proof look alike, and nobody is logged"
        : `code ${c}`;
      return `expired: ${why}`;
    }
    case S.FAULTED: {
      // RESULT_CODE: record << 8 | kind (layouts.json `faulted`, account.rs `request::faulted`).
      const F = L.faulted || {}, c = h.RESULT_CODE, kind = c & 0xff, rec = c >>> 8;
      const what = {
        [F.BAD_TAG]: `record ${rec} fails its tag`,
        [F.PADDED]: `record ${rec} is padded (its last plaintext byte is zero)`,
        [F.CONTENT_TYPE]: `record ${rec} has a content type other than handshake or application data`,
        [F.ALERT]: `record ${rec} is an alert other than close_notify`,
        [F.AFTER_CLOSE]: `record ${rec} comes after the close_notify`,
        [F.NO_CLOSE]: "the committed records do not end in a close_notify",
      }[kind] || `code 0x${c.toString(16)}`;
      return `faulted: the prover committed a response its own check refuses (${what}); the requester gets the prover's fee back`;
    }
    case S.SEALED: return "sealed: the seat's release opened the computation's commitment to its masked secret and concluded the request; the response is readable by the request's recipient alone, and the chain never read it";
    default: return `state ${h.STATE}`;
  }
}

export const TYPE_WORDS = (L) => {
  const Q = L.query_consts;
  return { [Q.TYPE_RAW]: "bytes", [Q.TYPE_STRING]: "JSON string", [Q.TYPE_NUMBER]: "JSON number", [Q.TYPE_BOOL]: "JSON boolean", [Q.TYPE_NULL]: "JSON null" };
};

/** The base program's refusal codes (`sol/program/src/process.rs` `mod err`), each with its name and
 *  cause as `pqtlsn-sol` words them (`sol/client/src/errors.rs` `BASE`; test/sources.test.mjs
 *  checks these against it). */
export const PROGRAM_ERRORS = [
  [1, "WRONG_STATE", "the request (or seat) is not in a state that takes this instruction (at Commit: another commitment came first)"],
  [2, "DEADLINE", "the request's deadline has passed (or, at Settle, has not)"],
  [3, "STATEMENT", "the statement is not this request's: another kind, context, server, template, engine or session shape"],
  [5, "SIGNATURE", "a Jorts signature does not verify under the seat's current key: at Commit the seat's endorsement in the buffer, at RotateSeatRoot the rotation"],
  [6, "LEAF_USED", "the signature's Jorts leaf was taken by a Commit before"],
  [9, "SATS", "the seat's masked secret, xor the posted pad, is not the secret the statement commits to (a sealed request: it does not open the statement's masked-secret commitment)"],
  [11, "OPEN", "Open past the conclusion, or over records Commit would not have taken"],
  [12, "QUERY", "the request's query is malformed"],
  [13, "TOO_EARLY", "too early: the release window, the deadline (a committed request reopens before it), the open grace or the close grace has not passed"],
  [14, "STALE", "the statement's time is more than 300 s from the chain's clock"],
  [19, "SEAT_EXPIRED", "the seat's key has expired"],
  [21, "PAD", "the pad and salt posted at Commit do not open the statement's pad commitment"],
  [22, "IN_USE", "the account to close is still referred to (a request whose buffer is open)"],
  [23, "TEMPLATE", "the template's bytes do not hash to the template digest the request names, or are a HEAD request (no query can be answered from its bodiless response)"],
  [24, "MODE", "the request's terms do not fit its mode (fees, provers, template buffer, shape; a pool request sealed or allowing the asymmetric engine)"],
  [25, "BUFFER", "a buffer: not the submitter's for this request, a write past its end or into a buffer a Commit or CreateRequest took, at Commit not whole application-data records, at CreateRequest a template buffer of another length or with its head set"],
  [26, "POLICY", "the request's policy: one this program does not know, or a statement the policy does not allow"],
  [27, "NOT_NAMED", "a Commit by a key the request does not allow at its slot (in self mode any key but the requester; in a pool request that lists provers a key it does not list, or a later listed one before the first prover's window has passed); at CreateRequest more than 4 provers, a zero key or one twice"],
  [28, "KEY_USED", "a seat created with, or rotating to, a Jorts key the program accepted before"],
  [29, "BUILDER", "the builders' account is not the build's associated DREGG account, or does not exist or take a transfer"],
  [30, "ATTESTATION", "an attested-seat instruction refused: the quote, the collateral or the binding did not check (the log names why)"],
  [32, "SEAT_ATTESTED", "RotateSeatRoot of an attested seat: its key is the one its attestation names"],
  [33, "ATTESTATION_LAPSED", "the attested seat's last registration no longer counts: it registers a fresh quote first"],
  [34, "LOCK", "the release token does not open the release lock the serving seat's endorsement signed"],
  [35, "SEATS", "a seat the request does not list: at CreateRequest none, more than 4 or one twice; at Commit a seat not among them"],
  [36, "LATE", "at Commit, the seat's commit-by slot has come (the seat no longer waits for this commitment), or it is past the request's deadline: the prover asks the seat again"],
  [37, "ENGINE", "at Commit, a statement of an engine the request refuses (an asymmetric session of an authenticated-only request)"],
  [38, "STRUCK", "at Commit, a seat struck from the request: its silence ended an earlier attempt"],
];

/** `NAME (code n): cause` of a transaction error (`meta.err`) the program raised, or null for any
 *  other: `program` is the program id, `programAt(i)` the program of top-level instruction `i`. */
export function programErrorWords(err, program, programAt) {
  const ie = err?.InstructionError;
  const code = ie?.[1]?.Custom;
  if (code == null || programAt(ie[0]) !== program) return null;
  const row = PROGRAM_ERRORS.find(([c]) => c === code);
  return row ? `${row[1]} (code ${code}): ${row[2]}` : `code ${code}`;
}
