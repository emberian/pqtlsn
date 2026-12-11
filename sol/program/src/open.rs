//! Opening a committed response on-chain, one transaction at a time: the state machine between the
//! revealed server application traffic secret and the extracted value, reading the sealed response
//! buffer (design D11: the upload is the commitment, `R = Keccak-256(buffer)` fixed at `Seal`, and
//! the buffer cannot change after it). Pure logic over the hash oracle, so it runs (and is tested)
//! on the host exactly as on SBF.
//!
//! Per record, from record 0, in order:
//! 1. its header (checked at `Seal`: `17 03 03` and a length a record can have) and tag are read
//!    from the buffer;
//! 2. its ciphertext is decrypted and authenticated (`RecordOpen`);
//! 3. the plaintext, whose content type is its last non-zero byte (RFC 8446 section 5.4), is fed
//!    *speculatively* to the HTTP/JSON extractor, the handshake framer and the alert reader, holding
//!    back the trailing non-zero byte and zeros, since only the record's end tells which it was;
//! 4. at the record's end the tag decides whether anything counts, and the content type decides
//!    which of the three speculative states is kept.
//!
//! A request asks one to [`MAX_QUERIES`] queries of the same response: each has its own extractor
//! (a committed one and a speculative one, in [`Readers`]), fed the same bytes.
//!
//! Anyone may open, with no lock: an `Open` carries no data but how far to go, so nothing an opener
//! sends can change what is opened. Opening concludes after the last sealed record, and then:
//! * the records carry a whole HTTP response that answers every query: the values stand
//!   ([`Outcome::Fulfilled`]);
//! * they carry a whole HTTP response that does not answer one or more (status, framing, content
//!   type, size, extraction): the server answered the question as the requester posed it
//!   ([`Outcome::Unanswered`]; each query's own result is set either way);
//! * they carry no HTTP response ([`Outcome::NoAnswer`]): a record that fails its tag, records that
//!   stop before the HTTP message ends, a fatal server alert, a malformed inner plaintext or
//!   handshake message. On-chain none of these can be told from an on-path party's doing (a flipped
//!   bit, a forged alert before the server's MAC, a reset), so none is anyone's fault;
//! * under the request's response check (`account::request::CHECK_TAGS`), the records hold one the
//!   submitter's own commit rule refuses ([`Outcome::Faulted`]): the prover checked every record
//!   inside the computation before it committed (`pqtlsn_mpc::respcheck`), so it committed that one
//!   knowingly. The rule ([`OpenState::rule`]) is judged on every record, after a fault of the TLS
//!   layer too (records are still decrypted in order). Under the check the chain reads every
//!   record as the check read it: under the first application secret at the sequence number of its
//!   position, never following a server's `KeyUpdate` (the check did not), so a record after one
//!   fails its tag as it failed in the check, which the prover's rule refused; one whose tag holds
//!   under the old key the server sealed against TLS, and it is nobody's answer
//!   ([`fault::STALE_KEY`], NO_ANSWER) as it is without the check. Following the update
//!   instead would judge a record the check never read: a server the requester runs could seal the
//!   records after its `KeyUpdate` under the old key (the check passes them, an honest prover
//!   commits) and fail them under the new one, and ChaCha20-Poly1305 does not bind a ciphertext to
//!   one key.

use pqtlsn_sbf_crypto::hkdf::{self, Sha256};
use pqtlsn_sbf_crypto::record::RecordOpen;
use pqtlsn_sol_extract::{Error as ExtractError, Extractor, Query};
use pqtlsn_sol_wire::account::request::{rule_step, rule_verdict, CHECK_TAGS};

/// Most queries one request asks of its response.
pub const MAX_QUERIES: usize = pqtlsn_sol_wire::account::request::MAX_QUERIES;

/// The queries and their extractors, in the request account beside [`OpenState`]
/// (`crate::tail`): `ext[k]` holds what query `k` has kept through the last record that ended,
/// `spec[k]` what it has read of the open record, kept only if that record is application data.
pub struct Readers<'a> {
    pub queries: &'a [Query],
    pub ext: &'a mut [Extractor],
    pub spec: &'a mut [Extractor],
}

impl Readers<'_> {
    /// Every query's extractor in its initial state.
    pub fn reset(&mut self) {
        for e in self.ext.iter_mut().chain(self.spec.iter_mut()) {
            *e = Extractor::new();
        }
    }
}

/// One query's result as [`OpenState::open`] concludes it: its extractor's error code (0 when it
/// matched), the value's JSON type (0 for a byte range) and its bytes.
pub struct QueryResult<'a> {
    pub code: u32,
    pub kind: u8,
    pub value: &'a [u8],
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
    /// Under the response check: a record after the server's `KeyUpdate` whose tag holds under the
    /// key before it. RFC 8446 section 7.2 puts every record after the update under the next key,
    /// so a TLS client would not have read this one; the server sealed it.
    pub const STALE_KEY: u32 = 8;
}

/// A server alert other than `close_notify`, stored as `ALERT | level << 8 | description`; an HTTP
/// status the prover could have provoked under its request's shape, stored as `STATUS | status`.
pub mod no_answer {
    pub const ALERT: u32 = 0x200;
    pub const STATUS: u32 = 0x300;
}

/// Errors of the instruction itself (the transaction fails; nothing changes). None is reachable
/// for a buffer `Seal` took: `records::tile` checked the headers and lengths this walk reads, and
/// `RecordOpen::update` refuses only an output shorter than its input.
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
    /// in [`OpenState::framer`], the update not followed.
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
    /// Bytes of the open record's alert, at most 2 kept.
    pub alert_len: u8,
    pub alert: [u8; 4],
    /// Server alert (0 none): `ALERT | level << 8 | description`.
    pub alert_code: u32,
    pub record: RecordOpen,
    /// The buffer offset of the next byte to open.
    pub offset: u32,
    /// The end of the open record's ciphertext in the buffer (its tag follows); 0 with none open.
    pub record_end: u32,
    /// Records opened to their end.
    pub records: u32,
    /// The commit rule's state over the records so far (`account::request::rule_step`, the rule
    /// the prover applied before committing). Zero in an account written before it (the field was
    /// padding).
    pub rule: u32,
    pub framer: Framer,
    pub framer_spec: Framer,
}

/// What a record costs in [`OpenState::open`]'s budget besides its ciphertext bytes.
pub const RECORD_COST: usize = 256;

/// What a concluded opening says; each query's result went to the caller's `put`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Every query matched. The server's `Date` (0 without one).
    Fulfilled { date_unix: u64 },
    /// A whole HTTP response, and query `query` is the first that did not match, with `code`.
    /// The server's `Date` (0 without one): an authenticated "as of then, no such value". The
    /// response's status code (0 if its status line did not parse).
    Unanswered { code: u32, query: u8, date_unix: u64, status: u16 },
    /// `0x100 | fault` or a server alert ([`no_answer::ALERT`]).
    NoAnswer(u32),
    /// Under the response check: `record << 8 | kind` of the first record the commit rule refuses
    /// (`faulted::NO_CLOSE` at the last record when the rule wanted a `close_notify` there).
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
    /// The state right after the secret was reconstructed (and checked against the statement).
    pub fn reveal<S: Sha256>(&mut self, sha: &S, x: &mut Readers<'_>, secret: &[u8; 32]) {
        let (key, iv) = hkdf::traffic_key_iv(sha, secret);
        self.secret0 = *secret;
        self.secret = *secret;
        self.key = key;
        self.iv = iv;
        self.fault = 0;
        self.seq = 0;
        self.tag = [0; 16];
        self.pending_zeros = 0;
        self.have_last = 0;
        self.pending_last = 0;
        self.closed = 0;
        self.alert_len = 0;
        self.alert = [0; 4];
        self.alert_code = 0;
        self.record = RecordOpen::begin(&key, &iv, 0, &[0; 5]);
        (self.offset, self.record_end, self.records, self.rule) = (0, 0, 0, 0);
        self.framer = Framer::default();
        self.framer_spec = Framer::default();
        x.reset();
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
    fn emit(&mut self, x: &mut Readers<'_>, b: &[u8]) {
        for (e, q) in x.spec.iter_mut().zip(x.queries) {
            let _ = e.feed(q, b);
        }
        self.framer_spec.feed(b);
        let have = self.alert_len as usize;
        let take = core::cmp::min(b.len(), 4usize.saturating_sub(have));
        self.alert[have..have + take].copy_from_slice(&b[..take]);
        self.alert_len = core::cmp::min(have + b.len(), 4) as u8;
    }

    fn emit_zeros(&mut self, x: &mut Readers<'_>, mut n: u32) {
        const Z: [u8; 64] = [0; 64];
        while n > 0 {
            let k = core::cmp::min(n, 64);
            self.emit(x, &Z[..k as usize]);
            n -= k;
        }
    }

    /// One decrypted piece of the open record's inner plaintext.
    fn plaintext(&mut self, x: &mut Readers<'_>, pt: &[u8]) {
        match pt.iter().rposition(|&b| b != 0) {
            None => self.pending_zeros = self.pending_zeros.saturating_add(pt.len() as u32),
            Some(k) => {
                if self.have_last != 0 {
                    let last = [self.pending_last];
                    self.emit(x, &last);
                }
                let z = self.pending_zeros;
                self.emit_zeros(x, z);
                self.emit(x, &pt[..k]);
                self.pending_last = pt[k];
                self.have_last = 1;
                self.pending_zeros = (pt.len() - 1 - k) as u32;
            }
        }
    }

    /// The open record ended: check its tag, judge it by the commit rule, and keep what its content
    /// type says. After a fault the record counts for nothing but the rule, and the sequence number
    /// still advances, so the next record decrypts as the check decrypted it.
    fn end_record<S: Sha256>(&mut self, sha: &S, x: &mut Readers<'_>, check: u8) {
        let tag = self.tag;
        let tag_ok = self.record.finish(&tag);
        self.judge(tag_ok);
        let seq = self.seq;
        self.end_content(sha, x, tag_ok, check);
        if self.fault != 0 {
            self.seq = seq.wrapping_add(1);
        }
    }

    /// The commit rule on the record that just ended, read as the check read it (the tag, the last
    /// inner-plaintext byte, whether it is a 3-byte alert with description 0). Under the check the
    /// record was opened as the check opened it (`end_content` does not follow a `KeyUpdate`);
    /// without it the rule's state is not read.
    fn judge(&mut self, tag_ok: bool) {
        // The last plaintext byte: 0 if the record ended in padding.
        let last = if self.have_last != 0 && self.pending_zeros == 0 { self.pending_last } else { 0 };
        // With the type byte last, `alert_len` counts the bytes before it (up to 4): two of them
        // is a 3-byte inner plaintext.
        let close_notify = last == ALERT && self.alert_len == 2 && self.alert[1] == 0;
        self.rule = rule_step(self.rule, self.records, tag_ok, last, close_notify);
    }

    fn end_content<S: Sha256>(&mut self, sha: &S, x: &mut Readers<'_>, tag_ok: bool, check: u8) {
        if self.fault != 0 {
            return;
        }
        if !tag_ok {
            self.fault = fault::BAD_TAG;
            return;
        }
        if self.closed != 0 {
            self.fault = fault::AFTER_CLOSE;
            return;
        }
        if self.framer.key_update != 0 {
            self.fault = fault::STALE_KEY;
            return;
        }
        if self.have_last == 0 {
            self.fault = fault::NO_CONTENT_TYPE;
            return;
        }
        let ty = self.pending_last;
        if ty != HANDSHAKE && self.framer.mid_message() {
            self.fault = fault::SPLIT_HANDSHAKE;
            return;
        }
        match ty {
            APPLICATION_DATA => x.ext.copy_from_slice(x.spec),
            HANDSHAKE => {
                if self.framer_spec.fault != 0 {
                    self.fault = self.framer_spec.fault;
                    return;
                }
                let ku = self.framer_spec.key_update != 0;
                self.framer = self.framer_spec;
                // Under the check the next records stay under the first secret, numbered on, and
                // the update stays recorded: a record that passes its tag under the old key after it
                // is the server's `STALE_KEY`, one that fails it the prover's (the rule's) fault.
                if check & CHECK_TAGS == 0 {
                    self.framer.key_update = 0;
                }
                if ku && check & CHECK_TAGS == 0 {
                    // RFC 8446 section 7.2: the next record is under the next secret, from 0.
                    self.secret = hkdf::next_traffic_secret(sha, &self.secret);
                    let (key, iv) = hkdf::traffic_key_iv(sha, &self.secret);
                    self.key = key;
                    self.iv = iv;
                    self.seq = 0;
                    return;
                }
            }
            ALERT => {
                if self.alert_len != 2 {
                    self.fault = fault::BAD_CONTENT_TYPE;
                    return;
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
                return;
            }
        }
        self.seq = self.seq.wrapping_add(1);
    }

    /// Open the next `budget` ciphertext bytes of `buf`, the sealed buffer of `n_records` records
    /// (`pqtlsn_sol_wire::records::tile` held at `Seal`), from where the last call stopped: whole
    /// 64-byte chunks of the open record, at least one, each record's tag taken at its end;
    /// concludes after the last record. An error leaves nothing changed that the caller keeps (the
    /// transaction fails).
    ///
    /// At the conclusion each query's result is passed to `put(k, result)`, query 0 first. `check`
    /// is the request's `account::request::CHECK`: under `CHECK_TAGS` a record the commit rule
    /// refuses concludes [`Outcome::Faulted`].
    #[allow(clippy::too_many_arguments)]
    pub fn open<S: Sha256>(
        &mut self,
        sha: &S,
        x: &mut Readers<'_>,
        buf: &[u8],
        n_records: u32,
        budget: u32,
        check: u8,
        put: impl FnMut(usize, QueryResult<'_>),
    ) -> Result<Progress, OpenError> {
        let mut left = budget.max(1) as usize;
        let mut chunk = [0u8; 64];
        let mut progressed = false;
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
                self.record = RecordOpen::begin(&self.key, &self.iv, self.seq, &header);
                self.pending_zeros = 0;
                self.have_last = 0;
                self.pending_last = 0;
                self.alert_len = 0;
                x.spec.copy_from_slice(x.ext);
                self.framer_spec = self.framer;
                self.offset = (at + 5) as u32;
                self.record_end = (end - 16) as u32;
                continue;
            }
            if left == 0 {
                return Ok(Progress::More);
            }
            let n = ((self.record_end - self.offset) as usize).min(64);
            let c = buf.get(at..at + n).ok_or(OpenError::ChunkLength)?;
            // After a fault too: the commit rule reads every record.
            let out = &mut chunk[..n];
            if !self.record.update(c, out) {
                return Err(OpenError::ChunkLength);
            }
            let pt = chunk;
            self.plaintext(x, &pt[..n]);
            self.offset += n as u32;
            left = left.saturating_sub(n);
            progressed = true;
            if self.offset == self.record_end {
                self.end_record(sha, x, check);
                self.offset += 16;
                self.record_end = 0;
                self.records += 1;
                if self.records == n_records {
                    return Ok(Progress::Done(self.conclude(x, check, put)));
                }
            }
        }
    }

    fn conclude(&mut self, x: &mut Readers<'_>, check: u8, mut put: impl FnMut(usize, QueryResult<'_>)) -> Outcome {
        // Under the check the rule read every record as the check did.
        if let Some(code) = rule_verdict(self.rule, self.records, check) {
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
        // Truncation is the response's, not a query's: every extractor reads the same message.
        let mut first: Option<(u32, u8)> = None;
        for (k, (e, q)) in x.ext.iter_mut().zip(x.queries).enumerate() {
            match e.finish(q) {
                Ok(out) => put(k, QueryResult { code: 0, kind: out.kind, value: out.value() }),
                Err(ExtractError::Truncated) => return Outcome::NoAnswer(0x100 | fault::TRUNCATED),
                Err(err) => {
                    let code = u32::from(err.code());
                    put(k, QueryResult { code, kind: 0, value: &[] });
                    first.get_or_insert((code, k as u8));
                }
            }
        }
        // The `Date` is a header of the one response: query 0's extractor read it as every other did.
        let (date_unix, status) = x.ext.first().map_or((0, 0), |e| (e.date_unix, e.status));
        match first {
            None => Outcome::Fulfilled { date_unix },
            Some((code, query)) => Outcome::Unanswered { code, query, date_unix, status },
        }
    }
}
