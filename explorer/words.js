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
  STALE_KEY: "a record after the server's KeyUpdate, under the key before it",
};

/** A result code in words: 0, an extractor refusal, a TLS fault, an alert or an HTTP status. */
export function codeWords(code, L) {
  if (code === 0) return "matched";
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
    case S.OPEN: return self ? "open: its requester proves it itself" : "open: waiting for a prover's commitment (the first whole one is taken)";
    case S.COMMITTED: return `committed: the response and the seat's endorsement are on-chain; waiting for the seat's release${h.COMMIT_BY != null ? `, which can land until slot ${releaseEnd(h.COMMIT_BY, L)}` : ""}`;
    case S.RELEASED: return "released: the seat released the key; anyone may open the response";
    case S.FULFILLED: return "fulfilled: the server's response answered every query";
    case S.UNANSWERED: return "unanswered: the server answered, but not the question asked";
    case S.NO_ANSWER: return "no answer: the records carry no HTTP response";
    case S.EXPIRED: {
      const c = h.RESULT_CODE;
      const why = c === E.UNCOMMITTED ? "nobody committed a response in time"
        : c === E.SEAT_SILENT ? "the seat endorsed the commitment with its own commit-by slot, the commitment landed before it, and the seat did not release by the release end that slot sets: logged against the seat"
        : c === E.UNRELEASED ? "not released by the release end, under the asymmetric engine: there the seat endorses before the prover's proof, so a silent seat and a failed proof look alike, and nobody is logged"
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
    default: return `state ${h.STATE}`;
  }
}

export const TYPE_WORDS = (L) => {
  const Q = L.query_consts;
  return { [Q.TYPE_RAW]: "bytes", [Q.TYPE_STRING]: "JSON string", [Q.TYPE_NUMBER]: "JSON number", [Q.TYPE_BOOL]: "JSON boolean", [Q.TYPE_NULL]: "JSON null" };
};
