//! Opening a committed response on-chain, one transaction at a time: the state machine between the
//! revealed server application traffic secret and the extracted value, reading the committed
//! response buffer (design D11: the upload is the commitment, `R = Keccak-256(records)` fixed at
//! `Commit`, and the buffer cannot change after it). Pure logic over the hash oracle, so it runs (and is tested)
//! on the host exactly as on SBF.
//!
//! Per record, from record 0, in order:
//! 1. its header (checked at `Commit`: `17 03 03` and a length a record can have) and tag are read
//!    from the buffer;
//! 2. its ciphertext is decrypted and authenticated under the committed session's suite
//!    (`account::request::SUITE`: ChaCha20-Poly1305 or AES-128-GCM, `pqtlsn_sbf_crypto::aead`);
//! 3. the plaintext, whose content type is its last non-zero byte (RFC 8446 section 5.4), is fed
//!    *speculatively* to the HTTP/JSON extractor, the handshake framer and the alert reader, holding
//!    back the trailing non-zero byte and zeros, since only the record's end tells which it was;
//! 4. at the record's end the tag decides whether anything counts, and the content type decides
//!    which of the three speculative states is kept.
//!
//! A request asks one to [`MAX_QUERIES`] queries of each response: each has its own extractor
//! (a committed one and a speculative one, in [`Readers`]), fed the same bytes. A session of
//! several requests gets their responses in one stream: the message splitter
//! ([`pqtlsn_sol_extract::Splitter`], committed and speculative as well) finds where each ends, and
//! at each end the extractors are finished, the response's entry and values are passed on
//! ([`Put`]), and the extractors start again for the next response. A response's values are
//! written as its message ends, inside a record whose tag is still to come: a record that turns
//! out not to count leaves writes for a response past those that ended in the records that count
//! ([`OpenState::responses`]), which the next one to end there overwrites.
//!
//! **Early exit.** A query takes its value at its first occurrence unless it asks for the whole body
//! (`pqtlsn_sol_extract::WHOLE`): once every query of a response holds its value, the rest of that
//! response's body is counted by its framing and not parsed ([`Extractor::skimming`]), and its bytes
//! need no plaintext. Nor does anything after the TLS layer faulted or the splitter stopped. Such
//! bytes of an application-data record ([`OpenState::read_type`], from its last bytes) are only
//! authenticated (`Record::absorb`): the tag still covers every byte, the content type and padding
//! are the ones read, and each response of a list exits on its own. The answer then means "the first
//! occurrence; the rest not parsed" (`account::request::FIRST_MATCH`, each entry's
//! `ENTRY_FIRST_MATCH`); every other decision (the commit rule, the framing, FAULTED, INCOMPLETE,
//! OVER_LIMIT) is the one reading every byte makes (`sol/client/tests/open_early_exit.rs`).
//!
//! Anyone may open, with no lock: an `Open` carries no data but how far to go, so nothing an opener
//! sends can change what is opened. Opening concludes after the last committed record, and then:
//! * the records carry a whole HTTP response to every request, each answering every query: the
//!   values stand ([`Outcome::Fulfilled`]);
//! * they carry a whole HTTP response to every request, and one does not answer one or more
//!   queries (status, framing, content type, size, extraction), or the records crossed the
//!   request's response limit before the last response ended ([`OVER_LIMIT`]): the server answered
//!   the question as the requester posed it ([`Outcome::Unanswered`]; each query's own result is
//!   set either way);
//! * of several requests, fewer whole responses than requests, the stream ending cleanly after the
//!   last of them ([`INCOMPLETE`], [`Outcome::NoAnswer`]): the prover may have sent fewer requests
//!   than the list, and a server that closes early looks the same;
//! * they carry no HTTP response ([`Outcome::NoAnswer`]): a record that fails its tag, records that
//!   stop before the HTTP message ends, a fatal server alert, a malformed inner plaintext or
//!   handshake message. On-chain none of these can be told from an on-path party's doing (a flipped
//!   bit, a forged alert before the server's MAC, a reset), so none is anyone's fault;
//! * under the request's response check (`account::request::CHECK_TAGS`), the records hold one the
//!   submitter's own commit rule refuses ([`Outcome::Faulted`]): the prover checked every record
//!   inside the computation before it committed (`pqtlsn_mpc::respcheck`), so it committed that one
//!   knowingly. The rule ([`OpenState::rule`]) is judged on every record, after a fault of the TLS
//!   layer too (records are still decrypted in order). Under the check the chain reads every
//!   record as the check read it, under the same key at the same sequence number: both move to the
//!   server's next traffic secret exactly where the rule says ([`pqtlsn_wire::check::updates`]),
//!   after a record whose whole inner plaintext is one `KeyUpdate`
//!   ([`pqtlsn_wire::check::key_update`]), judged from the same facts (the check's one opened bit,
//!   the chain's decrypted record). Moving by anything else would judge a record the check never
//!   read under that key: a server the requester runs could seal the records after its `KeyUpdate`
//!   under the old key (the check, not moving, passes them, an honest prover commits) and fail them
//!   under the new one, and neither AEAD binds a ciphertext to one key. A `KeyUpdate` that is not
//!   alone in its record (after a ticket, or split across records), or a lone one past the
//!   [`pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES`] the rule follows, moves neither side; a record
//!   after it whose tag holds under the unchanged key the server sealed against TLS, and it is
//!   nobody's answer ([`fault::STALE_KEY`], NO_ANSWER); one whose tag fails there failed in the
//!   check too, so a prover that committed it is FAULTED for it.

use pqtlsn_sbf_crypto::aead::{Record, RecordKey};
use pqtlsn_sbf_crypto::hkdf::{self, Sha256};
use pqtlsn_sol_extract::{Error as ExtractError, Extractor, Query, Splitter};
use pqtlsn_sol_wire::account::request::{CHECK_TAGS, INCOMPLETE, OVER_LIMIT, SUITE_AES_128_GCM, SUITE_CHACHA20_POLY1305};
use pqtlsn_sol_wire::ix::{absorb_cu, opener_cu, QUERY_CU};
use pqtlsn_wire::check as commit_rule;

/// Most queries one request asks of its response.
pub const MAX_QUERIES: usize = pqtlsn_sol_wire::account::request::MAX_QUERIES;

/// The queries and their extractors, in the request account beside [`OpenState`]
/// (`crate::tail`): `ext[k]` holds what query `k` has kept of the current response through the
/// last record that ended, `spec[k]` what it has read of the open record, kept only if that record
/// is application data. `requests` is how many responses the stream answers
/// (`account::request::N_REQUESTS`).
pub struct Readers<'a> {
    pub queries: &'a [Query],
    pub ext: &'a mut [Extractor],
    pub spec: &'a mut [Extractor],
    pub requests: u32,
}

impl Readers<'_> {
    /// Every query's extractor in its initial state.
    pub fn reset(&mut self) {
        for e in self.ext.iter_mut().chain(self.spec.iter_mut()) {
            *e = Extractor::new();
        }
    }
}

/// One query's result in one response: its extractor's error code (0 when it matched), the value's
/// JSON type (0 for a byte range) and its bytes.
pub struct QueryResult<'a> {
    pub code: u32,
    pub kind: u8,
    pub value: &'a [u8],
}

/// What [`OpenState::open`] passes on as a response ends ([`Readers`]): each query's result, then
/// the response's entry. Written by the caller where the response's values go
/// (`account::request::ENTRY_LEN`, the head and the result rows, the results account).
pub enum Put<'a> {
    /// Query `k`'s result in response `response`.
    Query { response: u32, k: usize, result: QueryResult<'a> },
    /// Response `response` was read to its end: the code of its first query that did not match (0
    /// when every one did), that query, the server's `Date` on it (0 without one), and whether a
    /// query took its value at its first occurrence and parsed nothing after it
    /// (`pqtlsn_sol_extract::Extractor::skimming`).
    Entry { response: u32, code: u32, query: u8, date_unix: u64, first_match: bool },
}

/// What the responses read so far say of the request: response 0's `Date`, and the first response
/// with a query that did not match. Kept like the extractors, committed and speculative.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// Response 0's `Date` (unix seconds, 0 without one).
    pub date0: u64,
    /// The first failing response's `Date`.
    pub date: u64,
    /// Its first failing query's code.
    pub code: u32,
    /// One more than the first failing response's index; 0 while every response matched.
    pub failed: u32,
    /// Its status code, as its query 0's extractor read it.
    pub status: u16,
    pub query: u8,
    pub reserved: [u8; 5],
}

/// TLS inner content types (RFC 8446 section 5.1).
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
/// Handshake message types allowed after the handshake.
const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;

/// Why the records carry no HTTP response at the TLS layer (stored as `0x100 | code` in the result).
pub mod fault {
    pub const BAD_TAG: u32 = 1;
    pub const NO_CONTENT_TYPE: u32 = 2;
    pub const BAD_CONTENT_TYPE: u32 = 3;
    pub const BAD_HANDSHAKE: u32 = 4;
    pub const AFTER_CLOSE: u32 = 5;
    pub const SPLIT_HANDSHAKE: u32 = 6;
    pub const TRUNCATED: u32 = 7;
    /// Under the response check: a record after a server `KeyUpdate` the commit rule does not
    /// follow (one not alone in its record: after a ticket, or split across records; or a lone one
    /// past `pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES`) whose tag holds under the key before it. RFC 8446 section 7.2 puts every record after the update
    /// under the next key, so a TLS client would not have read this one; the server sealed it.
    pub const STALE_KEY: u32 = 8;
}

/// A server alert other than `close_notify`, stored as `ALERT | level << 8 | description`; an HTTP
/// status the prover could have provoked under its request's shape, stored as `STATUS | status`.
pub mod no_answer {
    pub const ALERT: u32 = 0x200;
    pub const STATUS: u32 = 0x300;
}

/// Errors of the instruction itself (the transaction fails; nothing changes). None is reachable
/// for a buffer `Commit` took: `records::tile` checked the headers and lengths this walk reads, and
/// `Record::update` refuses only an output shorter than its input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// Opening was asked for past the last record.
    OutOfOrder,
    /// The header is not a TLS 1.3 application-data record header of a valid length.
    BadHeader,
    /// A record's bytes run past the buffer.
    ChunkLength,
}

/// Handshake messages across records: header bytes seen and body bytes still owed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Framer {
    hdr: [u8; 4],
    hdr_len: u32,
    need: u32,
    /// 1 when a `KeyUpdate` completed in the current record; under the response check it stays 1
    /// in [`OpenState::framer`] when the commit rule does not follow it (it was not alone in its
    /// record).
    key_update: u32,
    fault: u32,
}

impl Framer {
    fn feed(&mut self, mut b: &[u8]) {
        while !b.is_empty() && self.fault == 0 {
            if self.key_update != 0 {
                // RFC 8446 section 5.1: a KeyUpdate ends its record.
                self.fault = fault::BAD_HANDSHAKE;
                return;
            }
            if self.hdr_len < 4 {
                self.hdr[self.hdr_len as usize & 3] = b[0];
                self.hdr_len += 1;
                b = &b[1..];
                if self.hdr_len == 4 {
                    self.need = u32::from_be_bytes([0, self.hdr[1], self.hdr[2], self.hdr[3]]);
                    match self.hdr[0] {
                        NEW_SESSION_TICKET if self.need > 0 => {}
                        KEY_UPDATE if self.need == 1 => {}
                        _ => self.fault = fault::BAD_HANDSHAKE,
                    }
                }
                continue;
            }
            let take = core::cmp::min(self.need as usize, b.len());
            if self.hdr[0] == KEY_UPDATE && take == 1 && b[0] > 1 {
                self.fault = fault::BAD_HANDSHAKE;
                return;
            }
            self.need -= take as u32;
            b = &b[take..];
            if self.need == 0 {
                if self.hdr[0] == KEY_UPDATE {
                    self.key_update = 1;
                }
                self.hdr_len = 0;
            }
        }
    }

    fn mid_message(&self) -> bool {
        self.hdr_len != 0
    }
}

/// The open state of a request, kept in the request account between transactions. All-integer
/// `repr(C)`; offsets are multiples of 8.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenState {
    /// The secret as reconstructed from the seats' shares (`SATS_0`).
    pub secret0: [u8; 32],
    /// The current server application traffic secret (advanced by `KeyUpdate`).
    pub secret: [u8; 32],
    /// The record key of [`Self::secret`]: 32 bytes under ChaCha20-Poly1305, the first 16 under
    /// AES-128-GCM (the rest zero).
    pub key: [u8; 32],
    pub iv: [u8; 12],
    /// Fault code of the TLS layer, sticky (0 none).
    pub fault: u32,
    /// Record sequence number under the current key.
    pub seq: u64,
    /// The open record's tag, given at its beginning.
    pub tag: [u8; 16],
    /// Trailing zeros of the open record's plaintext not yet passed on.
    pub pending_zeros: u32,
    /// 1 when `pending_last` holds the open record's last non-zero byte so far.
    pub have_last: u8,
    pub pending_last: u8,
    /// 1 after a `close_notify`.
    pub closed: u8,
    /// The open record's first content bytes (before its type byte), at most 8 kept: an alert's
    /// two, a `KeyUpdate`'s five; `alert_len` counts up to 8.
    pub alert_len: u8,
    pub alert: [u8; 8],
    /// Server alert (0 none): `ALERT | level << 8 | description`.
    pub alert_code: u32,
    /// The committed session's suite (`account::request::SUITE`).
    pub suite: u32,
    /// The open record. The AES-128-GCM opener's per-key tables are not kept here: [`Self::open`]
    /// makes them at its start ([`Self::record_key`], about 1,900 CU).
    pub record: Record,
    /// The buffer offset of the next byte to open.
    pub offset: u32,
    /// The end of the open record's ciphertext in the buffer (its tag follows); 0 with none open.
    pub record_end: u32,
    /// The start of the open record's ciphertext in the buffer (after its header).
    pub record_start: u32,
    /// The buffer offset of the open record's content type byte, read from the record's last
    /// bytes ([`Self::probe`]) once nothing reads its next content bytes; valid under
    /// [`PROBE_DIRECT`].
    pub content_end: u32,
    /// Whether the open record was probed: 0 not yet, [`PROBE_OPENED`] (read byte by byte as ever),
    /// [`PROBE_DIRECT`] (application data whose content ends at [`Self::content_end`]: its content
    /// bytes are passed on as they are, no byte held back, and those nothing reads are only
    /// authenticated).
    pub probe: u32,
    /// Ciphertext bytes so far that were authenticated and never decrypted: content nothing read
    /// ([`OpenState::unread`]) and the type byte and padding of a [`PROBE_DIRECT`] record.
    pub unread_bytes: u32,
    /// Records opened to their end.
    pub records: u32,
    /// The commit rule's state over the records so far ([`pqtlsn_wire::check::step`], the rule
    /// the prover applied before committing).
    pub rule: u32,
    pub framer: Framer,
    pub framer_spec: Framer,
    /// Where the responses end, through the last record that ended, and through the open one.
    pub split: Splitter,
    pub split_spec: Splitter,
    pub verdict: Verdict,
    pub verdict_spec: Verdict,
}

/// [`OpenState::probe`]: the record's last bytes did not say it is application data whose
/// content the opener has not passed yet; it is opened byte by byte.
pub const PROBE_OPENED: u32 = 1;
/// [`OpenState::probe`]: application data, its content type byte at [`OpenState::content_end`].
pub const PROBE_DIRECT: u32 = 2;
/// How many of a record's last plaintext bytes [`OpenState::probe`] reads for its content type: a
/// record padded with more zeros than this is opened byte by byte.
pub const PROBE_BYTES: u32 = 64;

/// What a record costs in [`OpenState::open`]'s budget besides its ciphertext bytes
/// ([`pqtlsn_sol_wire::ix::RECORD_COST`]).
pub const RECORD_COST: usize = pqtlsn_sol_wire::ix::RECORD_COST as usize;

/// What a concluded opening says; each query's result went to the caller's `put`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Every query matched. The server's `Date` (0 without one).
    Fulfilled { date_unix: u64 },
    /// A whole HTTP response to every request, and query `query` of response `response` is the
    /// first that did not match, with `code` (or the records crossed the limit, [`OVER_LIMIT`],
    /// before response `response` ended; or bytes followed the last response, `TrailingBytes`
    /// with `response` the request count). That response's `Date` (0 without one): an
    /// authenticated "as of then, no such value". Its status code (0 if its status line did not
    /// parse).
    Unanswered { code: u32, query: u8, response: u32, date_unix: u64, status: u16 },
    /// `0x100 | fault` or a server alert ([`no_answer::ALERT`]).
    NoAnswer(u32),
    /// Under the response check: `record << 8 | kind` of the first record the commit rule refuses
    /// (`pqtlsn_wire::check::NO_CLOSE` at the last record when the rule wanted a `close_notify` there).
    Faulted(u32),
}

/// Result of feeding one transaction's worth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// More records to come.
    More,
    Done(Outcome),
}

impl OpenState {
    /// The state right after the secret was reconstructed (and checked against the statement),
    /// for records of `suite` (`account::request::SUITE`); `false`, and nothing changed, for a
    /// suite the program does not open.
    #[must_use]
    pub fn reveal<S: Sha256>(&mut self, sha: &S, x: &mut Readers<'_>, secret: &[u8; 32], suite: u8) -> bool {
        if !matches!(suite, SUITE_AES_128_GCM | SUITE_CHACHA20_POLY1305) {
            return false;
        }
        self.suite = u32::from(suite);
        self.secret0 = *secret;
        self.secret = *secret;
        self.set_keys(sha);
        self.fault = 0;
        self.seq = 0;
        self.tag = [0; 16];
        self.pending_zeros = 0;
        self.have_last = 0;
        self.pending_last = 0;
        self.closed = 0;
        self.alert_len = 0;
        self.alert = [0; 8];
        self.alert_code = 0;
        self.record = Record::ZERO;
        (self.offset, self.record_end, self.records, self.rule) = (0, 0, 0, 0);
        (self.record_start, self.content_end, self.probe, self.unread_bytes) = (0, 0, 0, 0);
        self.framer = Framer::default();
        self.framer_spec = Framer::default();
        self.split = Splitter::new();
        self.split_spec = Splitter::new();
        self.verdict = Verdict::default();
        self.verdict_spec = Verdict::default();
        x.reset();
        true
    }

    /// The record key and IV of [`Self::secret`] under the suite (RFC 8446 section 7.3).
    fn set_keys<S: Sha256>(&mut self, sha: &S) {
        if self.suite == u32::from(SUITE_AES_128_GCM) {
            let (key, iv) = hkdf::traffic_key_iv::<_, 16>(sha, &self.secret);
            self.key = [0; 32];
            self.key[..16].copy_from_slice(&key);
            self.iv = iv;
        } else {
            (self.key, self.iv) = hkdf::traffic_key_iv::<_, 32>(sha, &self.secret);
        }
    }

    /// What opens records under [`Self::key`]: for AES-128-GCM the round keys and GHASH tables,
    /// made again in every transaction instead of kept in the account.
    #[must_use]
    pub fn record_key(&self) -> RecordKey {
        if self.suite == u32::from(SUITE_AES_128_GCM) {
            let mut k = [0u8; 16];
            k.copy_from_slice(&self.key[..16]);
            RecordKey::aes128_gcm(&k)
        } else {
            RecordKey::chacha20_poly1305(&self.key)
        }
    }

    /// Responses read to their end in the records that ended.
    #[must_use]
    pub fn responses(&self) -> u32 {
        self.split.messages
    }

    /// A copy of the open state stored at the start of `b` (a request account from
    /// [`crate::tail::OPEN`]), for a client.
    #[must_use]
    pub fn read(b: &[u8]) -> Option<Self> {
        if b.len() < core::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: the length is checked, the read is unaligned, and every field is an integer or an
        // array of integers, so every bit pattern is a value.
        Some(unsafe { core::ptr::read_unaligned(b.as_ptr().cast::<Self>()) })
    }

    /// Where opening stands: records opened to their end, and the buffer offset of the next byte.
    #[must_use]
    pub fn position(&self) -> (u32, u32) {
        (self.records, self.offset)
    }

    /// Pass plaintext bytes known to be record content to the three speculative readers.
    fn emit<P: FnMut(Put<'_>)>(&mut self, x: &mut Readers<'_>, b: &[u8], put: &mut P) {
        self.http(x, b, put);
        self.framer_spec.feed(b);
        let have = self.alert_len as usize;
        let take = core::cmp::min(b.len(), 8usize.saturating_sub(have));
        self.alert[have..have + take].copy_from_slice(&b[..take]);
        self.alert_len = core::cmp::min(have + b.len(), 8) as u8;
    }

    /// The HTTP side of [`Self::emit`]: the splitter, and the current response's extractors fed
    /// only that response's bytes (an interim 1xx before a response is skipped by both, inside its
    /// exchange). A splitting that ended (a framing fault, a `101`, bytes after the last response)
    /// takes nothing more: the response it refused keeps what its extractors made
    /// of it.
    fn http<P: FnMut(Put<'_>)>(&mut self, x: &mut Readers<'_>, mut b: &[u8], put: &mut P) {
        while !b.is_empty() && self.split_spec.err == 0 {
            let (msg, end) = match self.split_spec.feed(b) {
                Ok(Some(n)) => (b.get(..n).unwrap_or(b), true),
                Ok(None) => (b, false),
                Err(ExtractError::TrailingBytes) => return,
                Err(_) => (b, false),
            };
            for (e, q) in x.spec.iter_mut().zip(x.queries) {
                let _ = e.feed(q, msg);
            }
            b = &b[msg.len()..];
            if end {
                self.end_response(x, put);
            }
        }
    }

    /// A response ended in the open record: finish its extractors, pass its results and entry on,
    /// and start the next response's (or, after the last response, take no more bytes).
    fn end_response<P: FnMut(Put<'_>)>(&mut self, x: &mut Readers<'_>, put: &mut P) {
        let response = self.split_spec.messages.saturating_sub(1);
        let mut first: Option<(u32, u8)> = None;
        for (k, (e, q)) in x.spec.iter_mut().zip(x.queries).enumerate() {
            let result = match e.finish(q) {
                Ok(out) => {
                    put(Put::Query { response, k, result: QueryResult { code: 0, kind: out.kind, value: out.value() } });
                    continue;
                }
                Err(err) => u32::from(err.code()),
            };
            put(Put::Query { response, k, result: QueryResult { code: result, kind: 0, value: &[] } });
            first.get_or_insert((result, k as u8));
        }
        // The `Date` and the status are headers of the one response: query 0's extractor read them
        // as every other did.
        let (date_unix, status) = x.spec.first().map_or((0, 0), |e| (e.date_unix, e.status));
        let (code, query) = first.unwrap_or((0, 0));
        let first_match = x.spec.iter().any(|e| e.skim != 0);
        put(Put::Entry { response, code, query, date_unix, first_match });
        let v = &mut self.verdict_spec;
        if response == 0 {
            v.date0 = date_unix;
        }
        if code != 0 && v.failed == 0 {
            *v = Verdict { failed: response + 1, code, query, date: date_unix, status, ..*v };
        }
        for e in x.spec.iter_mut() {
            *e = Extractor::new();
        }
        if self.split_spec.messages >= x.requests {
            self.split_spec.stop();
        }
    }

    fn emit_zeros<P: FnMut(Put<'_>)>(&mut self, x: &mut Readers<'_>, mut n: u32, put: &mut P) {
        const Z: [u8; 64] = [0; 64];
        while n > 0 {
            let k = core::cmp::min(n, 64);
            self.emit(x, &Z[..k as usize], put);
            n -= k;
        }
    }

    /// One decrypted piece of the open record's inner plaintext.
    fn plaintext<P: FnMut(Put<'_>)>(&mut self, x: &mut Readers<'_>, pt: &[u8], put: &mut P) {
        match pt.iter().rposition(|&b| b != 0) {
            None => self.pending_zeros = self.pending_zeros.saturating_add(pt.len() as u32),
            Some(k) => {
                if self.have_last != 0 {
                    let last = [self.pending_last];
                    self.emit(x, &last, put);
                }
                let z = self.pending_zeros;
                self.emit_zeros(x, z, put);
                self.emit(x, &pt[..k], put);
                self.pending_last = pt[k];
                self.have_last = 1;
                self.pending_zeros = (pt.len() - 1 - k) as u32;
            }
        }
    }

    /// The open record ended: check its tag, judge it by the commit rule, keep what its content
    /// type says, and move to the server's next traffic secret where a `KeyUpdate` says so: under
    /// the check where the rule says ([`commit_rule::updates`]), as the check moved, after a fault
    /// of the TLS layer too; without it where the framer completed one (RFC 8446 section 4.6.3).
    /// Otherwise the sequence number advances, after a fault too, so the next record decrypts as
    /// the check decrypted it.
    fn end_record<S: Sha256>(&mut self, sha: &S, x: &mut Readers<'_>, check: u8, rk: &RecordKey) {
        let tag = self.tag;
        let tag_ok = self.record.finish(rk, &tag);
        self.judge(tag_ok);
        let framed = self.end_content(x, tag_ok, check);
        let update = if check & CHECK_TAGS != 0 { commit_rule::updates(self.rule) } else { framed };
        if update {
            // RFC 8446 section 7.2: the next record is under the next secret, from 0.
            self.secret = hkdf::next_traffic_secret(sha, &self.secret);
            self.set_keys(sha);
            self.seq = 0;
        } else {
            self.seq = self.seq.wrapping_add(1);
        }
    }

    /// The commit rule on the record that just ended, read as the check read it: the tag, the last
    /// inner-plaintext byte, whether it is a 3-byte alert with description 0, and whether its whole
    /// inner plaintext is one `KeyUpdate`. Without the check the rule's state is not read.
    fn judge(&mut self, tag_ok: bool) {
        // The last plaintext byte: 0 if the record ended in padding.
        let last = if self.have_last != 0 && self.pending_zeros == 0 { self.pending_last } else { 0 };
        // With the type byte last and no padding after it, `alert_len` counts the bytes before it
        // (up to 8): two of them is a 3-byte inner plaintext, five a 6-byte one.
        let close_notify = last == ALERT && self.alert_len == 2 && self.alert[1] == 0;
        let a = &self.alert;
        let key_update = tag_ok && last != 0 && self.alert_len == 5 && commit_rule::key_update(&[a[0], a[1], a[2], a[3], a[4], last]);
        self.rule = commit_rule::step(self.rule, self.records, tag_ok, last, close_notify, key_update);
    }

    /// What the record's content type keeps; whether it completed a `KeyUpdate` that moves the key
    /// without the check (the framer's).
    fn end_content(&mut self, x: &mut Readers<'_>, tag_ok: bool, check: u8) -> bool {
        if self.fault != 0 {
            return false;
        }
        if !tag_ok {
            self.fault = fault::BAD_TAG;
            return false;
        }
        if self.closed != 0 {
            self.fault = fault::AFTER_CLOSE;
            return false;
        }
        if self.framer.key_update != 0 {
            self.fault = fault::STALE_KEY;
            return false;
        }
        if self.have_last == 0 {
            self.fault = fault::NO_CONTENT_TYPE;
            return false;
        }
        let ty = self.pending_last;
        if ty != HANDSHAKE && self.framer.mid_message() {
            self.fault = fault::SPLIT_HANDSHAKE;
            return false;
        }
        match ty {
            APPLICATION_DATA => {
                x.ext.copy_from_slice(x.spec);
                self.split = self.split_spec;
                self.verdict = self.verdict_spec;
            }
            HANDSHAKE => {
                if self.framer_spec.fault != 0 {
                    self.fault = self.framer_spec.fault;
                    return false;
                }
                let ku = self.framer_spec.key_update != 0;
                self.framer = self.framer_spec;
                // Under the check a `KeyUpdate` the rule does not follow stays recorded: the next
                // records stay under the same secret, numbered on, and one that passes its tag
                // there is the server's `STALE_KEY`, one that fails it the prover's (the rule's)
                // fault. One the rule follows moves the key in `end_record`, as without the check.
                if check & CHECK_TAGS == 0 || commit_rule::updates(self.rule) {
                    self.framer.key_update = 0;
                }
                return ku && check & CHECK_TAGS == 0;
            }
            ALERT => {
                if self.alert_len != 2 {
                    self.fault = fault::BAD_CONTENT_TYPE;
                    return false;
                }
                if self.alert[1] == 0 {
                    self.closed = 1;
                } else if self.alert_code == 0 {
                    self.alert_code = no_answer::ALERT | u32::from(self.alert[0]) << 8 | u32::from(self.alert[1]);
                    self.closed = 1;
                }
            }
            _ => {
                self.fault = fault::BAD_CONTENT_TYPE;
            }
        }
        false
    }

    /// How many of the open record's next content bytes nothing reads, by the readers' state through
    /// the bytes passed on so far (the speculative one): what only their count decides. All of them
    /// when nothing reads content at all (the TLS layer faulted or closed, the splitter refused or
    /// stopped: a byte after the last response is `TrailingBytes` whatever it is). Inside a run of
    /// body data, the rest of the run when every query of the response either holds its value at
    /// its first occurrence ([`Extractor::skimming`]: the rest of the body is counted, not parsed)
    /// or has failed (it reads nothing more). Otherwise none.
    #[must_use]
    pub fn unread(&self, x: &Readers<'_>) -> u64 {
        if self.fault != 0 || self.closed != 0 || self.split_spec.err != 0 || self.split_spec.stopped() {
            return u64::MAX;
        }
        let Some(mut n) = self.split_spec.in_body_data() else { return 0 };
        for e in x.spec.iter() {
            if e.err != 0 {
                continue;
            }
            match e.in_body_data() {
                Some(r) if e.skimming() => n = n.min(r),
                _ => return 0,
            }
        }
        n
    }

    /// Pass on `n` content bytes of the open record unseen, `n` at most [`Self::unread`]: what
    /// [`Self::emit`] would make of them, for the readers that would read them at all.
    fn skip_content<P: FnMut(Put<'_>)>(&mut self, x: &mut Readers<'_>, n: u64, put: &mut P) {
        if self.fault != 0 || self.closed != 0 || self.split_spec.err != 0 {
            return;
        }
        // After the last response: `TrailingBytes`, recorded as `feed` records it.
        if self.split_spec.stopped() {
            let _ = self.split_spec.skip(n);
            return;
        }
        let ended = self.split_spec.skip(n) == Ok(true);
        for e in x.spec.iter_mut() {
            if e.err == 0 {
                let _ = e.skip(n);
            }
        }
        if ended {
            self.end_response(x, put);
        }
    }

    /// The open record's content type and the buffer offset of its type byte, from its last
    /// [`PROBE_BYTES`] plaintext bytes, decrypted where they lie ([`Record::peek`]); `None` when they
    /// are all zero (padding).
    fn read_type(&self, rk: &RecordKey, buf: &[u8]) -> Option<(u8, u32)> {
        let m = (self.record_end - self.record_start).min(PROBE_BYTES);
        let ct = buf.get((self.record_end - m) as usize..self.record_end as usize)?;
        let mut pt = [0u8; PROBE_BYTES as usize];
        let out = pt.get_mut(..m as usize)?;
        if !self.record.peek(rk, u64::from(self.record_end - m - self.record_start), ct, out) {
            return None;
        }
        let j = out.iter().rposition(|&b| b != 0)?;
        Some((out[j], self.record_end - m + j as u32))
    }

    /// Open the next `budget` ciphertext bytes of `buf`, the committed records of `n_records`
    /// records (`pqtlsn_wire::records::tile` held at `Commit`), from where the last call stopped: the
    /// open record's ciphertext in pieces of at most 64 bytes, at least one, each record's tag taken
    /// at its end; concludes after the last record. An error leaves nothing changed that the caller
    /// keeps (the transaction fails).
    ///
    /// **Early exit.** Content bytes nothing reads ([`Self::unread`]: a response whose every query
    /// took its value at its first occurrence, inside a run of its body data; anything after the
    /// splitter or the TLS layer stopped reading) are authenticated and never decrypted, once the
    /// record's last bytes say it is application data ([`Self::read_type`], [`PROBE_DIRECT`]): its
    /// tag still covers every byte, its content type and padding are the ones read there, and each
    /// skipped byte is passed on by its count alone. Every decision is the one byte-by-byte opening
    /// makes; only what a query parses after its value differs, which is the query's choice
    /// (`pqtlsn_sol_extract::WHOLE`). An authenticated byte costs [`absorb_cu`] of the budget's
    /// rate a byte ([`opener_cu`] and [`QUERY_CU`] for each query).
    ///
    /// As each response ends its queries' results and its entry go to `put` ([`Put`]), query 0
    /// first. `check` is the request's `account::request::CHECK`: under `CHECK_TAGS` a record the
    /// commit rule refuses concludes [`Outcome::Faulted`]. `over` is `account::request::OVER`:
    /// the committed records cross the request's limit at their last record.
    #[allow(clippy::too_many_arguments)]
    pub fn open<S: Sha256>(
        &mut self,
        sha: &S,
        x: &mut Readers<'_>,
        buf: &[u8],
        n_records: u32,
        budget: u32,
        check: u8,
        over: bool,
        mut put: impl FnMut(Put<'_>),
    ) -> Result<Progress, OpenError> {
        let mut left = budget.max(1) as usize;
        let mut chunk = [0u8; 64];
        let mut progressed = false;
        // The budget's rate a byte decrypted and read, and a byte only authenticated.
        let suite = self.suite as u8;
        let full = u64::from(opener_cu(suite).0 + QUERY_CU * x.queries.len() as u32);
        let absorb = u64::from(absorb_cu(suite));
        // Made again after a `KeyUpdate` changes the key.
        let mut rk = self.record_key();
        let mut keyed = self.key;
        loop {
            if self.records >= n_records {
                return Err(OpenError::OutOfOrder);
            }
            let at = self.offset as usize;
            if self.record_end == 0 {
                // A record's fixed cost (its key block, its tag, the content-type decision), in
                // ciphertext bytes of the budget: many small records stop sooner than few large.
                if progressed && left < RECORD_COST {
                    return Ok(Progress::More);
                }
                left = left.saturating_sub(RECORD_COST);
                let header: [u8; 5] = buf.get(at..at + 5).and_then(|h| h.try_into().ok()).ok_or(OpenError::BadHeader)?;
                let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
                if header[..3] != [0x17, 0x03, 0x03] || len <= 16 {
                    return Err(OpenError::BadHeader);
                }
                let end = at + 5 + len;
                self.tag = buf.get(end - 16..end).and_then(|t| t.try_into().ok()).ok_or(OpenError::ChunkLength)?;
                if self.key != keyed {
                    rk = self.record_key();
                    keyed = self.key;
                }
                self.record = Record::begin(&rk, &self.iv, self.seq, &header);
                self.pending_zeros = 0;
                self.have_last = 0;
                self.pending_last = 0;
                self.alert_len = 0;
                x.spec.copy_from_slice(x.ext);
                self.framer_spec = self.framer;
                self.split_spec = self.split;
                self.verdict_spec = self.verdict;
                self.offset = (at + 5) as u32;
                self.record_start = self.offset;
                self.record_end = (end - 16) as u32;
                self.probe = 0;
                continue;
            }
            if left == 0 {
                return Ok(Progress::More);
            }
            // Once nothing reads the next content bytes, the record's last bytes say whether it is
            // application data whose content is still to come; read once a record.
            if self.probe == 0 && self.unread(x) > 0 {
                left = left.saturating_sub(PROBE_BYTES as usize);
                self.probe = match self.read_type(&rk, buf) {
                    Some((APPLICATION_DATA, end)) if self.offset <= end => {
                        // Everything before the offset is content: what was held back as a
                        // possible type byte and padding goes on now.
                        if self.have_last != 0 {
                            let last = [self.pending_last];
                            self.emit(x, &last, &mut put);
                        }
                        let z = self.pending_zeros;
                        self.emit_zeros(x, z, &mut put);
                        (self.have_last, self.pending_zeros) = (0, 0);
                        self.content_end = end;
                        PROBE_DIRECT
                    }
                    _ => PROBE_OPENED,
                };
            }
            if self.probe == PROBE_DIRECT {
                let skip = if self.offset >= self.content_end {
                    // The type byte and the padding after it: known, only authenticated.
                    u64::from(self.record_end - self.offset)
                } else {
                    let unread = self.unread(x).min(u64::from(self.content_end - self.offset));
                    // The content up to the type byte unread: the type byte and padding with it.
                    if unread == u64::from(self.content_end - self.offset) {
                        u64::from(self.record_end - self.offset)
                    } else {
                        unread
                    }
                };
                if skip > 0 {
                    // As much as the budget's rest pays for, at least a byte.
                    let n = skip.min((left as u64 * full / absorb.max(1)).max(1));
                    let c = buf.get(at..at + n as usize).ok_or(OpenError::ChunkLength)?;
                    self.record.absorb(&rk, c);
                    let content = n.min(u64::from(self.content_end.saturating_sub(self.offset)));
                    if content > 0 {
                        self.skip_content(x, content, &mut put);
                    }
                    self.offset += n as u32;
                    self.unread_bytes = self.unread_bytes.saturating_add(n as u32);
                    left = left.saturating_sub((n * absorb).div_ceil(full) as usize);
                } else {
                    // Content a reader reads: decrypted and passed on as it is (no byte held
                    // back: the type byte is known to be after it).
                    let n = ((self.content_end - self.offset) as usize).min(64);
                    let c = buf.get(at..at + n).ok_or(OpenError::ChunkLength)?;
                    if !self.record.update(&rk, c, &mut chunk[..n]) {
                        return Err(OpenError::ChunkLength);
                    }
                    let pt = chunk;
                    self.emit(x, &pt[..n], &mut put);
                    self.offset += n as u32;
                    left = left.saturating_sub(n);
                }
                progressed = true;
                if self.offset == self.record_end {
                    // What byte-by-byte opening would hold at the record's end.
                    (self.have_last, self.pending_last) = (1, APPLICATION_DATA);
                    self.pending_zeros = self.record_end - self.content_end - 1;
                }
            } else {
                let n = ((self.record_end - self.offset) as usize).min(64);
                let c = buf.get(at..at + n).ok_or(OpenError::ChunkLength)?;
                // After a fault too: the commit rule reads every record.
                let out = &mut chunk[..n];
                if !self.record.update(&rk, c, out) {
                    return Err(OpenError::ChunkLength);
                }
                let pt = chunk;
                self.plaintext(x, &pt[..n], &mut put);
                self.offset += n as u32;
                left = left.saturating_sub(n);
                progressed = true;
            }
            if self.offset == self.record_end {
                self.end_record(sha, x, check, &rk);
                self.offset += 16;
                self.record_end = 0;
                self.probe = 0;
                self.records += 1;
                if self.records == n_records {
                    return Ok(Progress::Done(self.conclude(x, check, over)));
                }
            }
        }
    }

    fn conclude(&mut self, x: &mut Readers<'_>, check: u8, over: bool) -> Outcome {
        // Under the check the rule read every record as the check did; a stream that crossed the
        // limit ends where the prover had to stop reading, not at a `close_notify`.
        if let Some(code) = commit_rule::verdict(self.rule, self.records, check, over) {
            return Outcome::Faulted(code);
        }
        if self.fault != 0 {
            return Outcome::NoAnswer(0x100 | self.fault);
        }
        if self.framer.mid_message() {
            return Outcome::NoAnswer(0x100 | fault::SPLIT_HANDSHAKE);
        }
        if self.alert_code != 0 {
            return Outcome::NoAnswer(self.alert_code);
        }
        let (whole, v) = (self.split.messages, self.verdict);
        let failed = |v: Verdict| Outcome::Unanswered { code: v.code, query: v.query, response: v.failed - 1, date_unix: v.date, status: v.status };
        if whole >= x.requests {
            return match (v.failed, self.split.error()) {
                (0, Some(ExtractError::TrailingBytes)) => Outcome::Unanswered {
                    code: u32::from(ExtractError::TrailingBytes.code()),
                    query: 0,
                    response: x.requests,
                    date_unix: 0,
                    status: 0,
                },
                (0, _) => Outcome::Fulfilled { date_unix: v.date0 },
                _ => failed(v),
            };
        }
        // Fewer whole responses than requests. Past the limit: the server's, whatever came before.
        if over {
            return Outcome::Unanswered { code: OVER_LIMIT, query: 0, response: whole, date_unix: 0, status: 0 };
        }
        // The stream ended cleanly between two responses: of several requests, the missing ones
        // may be the prover's, withheld (of one, a stream with no response is cut short).
        if self.split.at_boundary() {
            return Outcome::NoAnswer(if x.requests > 1 { INCOMPLETE } else { 0x100 | fault::TRUNCATED });
        }
        // Response `whole` was cut short or refused: truncation is the response's, not a query's
        // (every extractor reads the same message); else its first failing query, unless an
        // earlier response failed first.
        let mut first: Option<(u32, u8)> = None;
        for (k, (e, q)) in x.ext.iter_mut().zip(x.queries).enumerate() {
            match e.finish(q) {
                Ok(_) | Err(ExtractError::Truncated) => return Outcome::NoAnswer(0x100 | fault::TRUNCATED),
                Err(err) => {
                    first.get_or_insert((u32::from(err.code()), k as u8));
                }
            }
        }
        if v.failed != 0 {
            return failed(v);
        }
        let (date_unix, status) = x.ext.first().map_or((0, 0), |e| (e.date_unix, e.status));
        match first {
            Some((code, query)) => Outcome::Unanswered { code, query, response: whole, date_unix, status },
            None => Outcome::NoAnswer(0x100 | fault::TRUNCATED),
        }
    }
}
