//! Opening a committed response on-chain, one transaction at a time: the state machine between the
//! revealed server application traffic secret and the extracted value. Pure logic over the two
//! hash oracles, so it runs (and is tested) on the host exactly as on SBF.
//!
//! Per record, from record 0, in order:
//! 1. the record joins the response commitment's tree (`RecordStream`), header and tag first;
//! 2. its ciphertext is decrypted and authenticated (`RecordOpen`);
//! 3. the plaintext, whose content type is its last non-zero byte (RFC 8446 section 5.4), is fed
//!    *speculatively* to the HTTP/JSON extractor, the handshake framer and the alert reader, holding
//!    back the trailing non-zero byte and zeros, since only the record's end tells which it was;
//! 4. at the record's end the tag decides whether anything counts, and the content type decides
//!    which of the three speculative states is kept.
//!
//! Every transaction's stream, completed by the Merkle proof it carries
//! ([`OpenState::matches`]), must give the commitment the submitter posted before the key was
//! released, so a wrong chunk fails its transaction and nothing a streamer sends can undo
//! progress: anyone may stream, with no lock. The stream concludes after the last committed
//! record, and then:
//! * a record that fails its tag, or committed records that stop before the HTTP message ends, are
//!   the submitter's fault ([`Outcome::Faulted`]): the first is not the server's record, the
//!   second is the submitter cutting the server's answer short;
//! * every other way the server's records fail the query (status, framing, content type, size,
//!   extraction, a server alert, a malformed inner plaintext or handshake message, which passed the
//!   server's own MAC) is the server's answer, and nobody's fault ([`Outcome::Unanswered`]);
//! * otherwise the value stands ([`Outcome::Fulfilled`]).

use pqtlsn_sbf_crypto::hkdf::{self, Sha256};
use pqtlsn_sbf_crypto::record::RecordOpen;
use pqtlsn_sol_extract::{Error as ExtractError, Extractor, Output, Query};
use pqtlsn_sol_wire::records::{RecordStream, RESPONSE_DOMAIN};
use pqtlsn_sol_wire::Keccak;

/// TLS inner content types (RFC 8446 section 5.1).
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
/// Handshake message types allowed after the handshake.
const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;

/// Why the submitter is at fault (stored as `0x100 | code` in the result).
pub mod fault {
    pub const BAD_TAG: u32 = 1;
    pub const NO_CONTENT_TYPE: u32 = 2;
    pub const BAD_CONTENT_TYPE: u32 = 3;
    pub const BAD_HANDSHAKE: u32 = 4;
    pub const AFTER_CLOSE: u32 = 5;
    pub const SPLIT_HANDSHAKE: u32 = 6;
    pub const TRUNCATED: u32 = 7;
}

/// Why the response does not answer: an extractor error code, or a server alert.
pub mod unanswered {
    pub const ALERT: u32 = 0x200;
}

/// Errors of the instruction itself (the transaction fails; nothing changes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// A record began while one was open, or ciphertext came with none open, or past the last.
    OutOfOrder,
    /// The header is not a TLS 1.3 application-data record header of a valid length.
    BadHeader,
    /// Ciphertext not in whole 64-byte chunks (except at a record's end) or past its end.
    ChunkLength,
    /// The stream with its proof does not give the committed records.
    Commitment,
}

/// Handshake messages across records: header bytes seen and body bytes still owed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Framer {
    hdr: [u8; 4],
    hdr_len: u32,
    need: u32,
    /// 1 when a `KeyUpdate` completed in the current record.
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
    pub unanswered: u32,
    pub record: RecordOpen,
    pub stream: [u8; STREAM_BYTES],
    pub framer: Framer,
    pub framer_spec: Framer,
    pub ext: Extractor,
    pub ext_spec: Extractor,
}

/// [`RecordStream::BYTES`] rounded up to 8.
pub const STREAM_BYTES: usize = (RecordStream::BYTES + 7) & !7;

/// The commitment a stream is checked against, as the submitter posted it: the session, the
/// number of records and their commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Committed {
    pub sid: [u8; 32],
    pub n_records: u32,
    pub resp_commit: [u8; 32],
}

/// What a concluded stream says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Fulfilled(Output),
    Unanswered(u32),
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
    pub fn reveal<S: Sha256>(&mut self, sha: &S, query: &Query, secret: &[u8; 32]) {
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
        self.unanswered = 0;
        self.record = RecordOpen::begin(&key, &iv, 0, &[0; 5]);
        self.stream = [0; STREAM_BYTES];
        RecordStream::new().write(&mut self.stream[..RecordStream::BYTES]);
        self.framer = Framer::default();
        self.framer_spec = Framer::default();
        let _ = query;
        self.ext = Extractor::new();
        self.ext_spec = self.ext;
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

    /// Where the stream stands: records completed, and the next chunk of the open record if one
    /// is open.
    #[must_use]
    pub fn position(&self) -> (u32, Option<u32>) {
        let rs = self.stream();
        (rs.records(), rs.open().then(|| rs.next_chunk()))
    }

    /// Whether the records streamed so far, completed by `proof` (the roots right of them,
    /// [`RecordStream::proof`]), are the committed ones: [`RecordStream::commitment_with`] equal to
    /// `resp_commit`, with the whole proof used.
    #[must_use]
    pub fn matches<K: Keccak>(&self, h: &K, c: &Committed, mut proof: &[[u8; 32]]) -> bool {
        self.stream().commitment_with(h, RESPONSE_DOMAIN, &c.sid, c.n_records, &mut proof) == Some(c.resp_commit) && proof.is_empty()
    }

    fn stream(&self) -> RecordStream {
        // Always written by `reveal` or `save_stream`: the read cannot fail on our own bytes.
        RecordStream::read(&self.stream[..RecordStream::BYTES]).unwrap_or_default()
    }

    fn save_stream(&mut self, rs: &RecordStream) {
        rs.write(&mut self.stream[..RecordStream::BYTES]);
    }

    /// Pass plaintext bytes known to be record content to the three speculative readers.
    fn emit(&mut self, query: &Query, b: &[u8]) {
        let _ = self.ext_spec.feed(query, b);
        self.framer_spec.feed(b);
        let have = self.alert_len as usize;
        let take = core::cmp::min(b.len(), 4usize.saturating_sub(have));
        self.alert[have..have + take].copy_from_slice(&b[..take]);
        self.alert_len = core::cmp::min(have + b.len(), 4) as u8;
    }

    fn emit_zeros(&mut self, query: &Query, mut n: u32) {
        const Z: [u8; 64] = [0; 64];
        while n > 0 {
            let k = core::cmp::min(n, 64);
            self.emit(query, &Z[..k as usize]);
            n -= k;
        }
    }

    /// One decrypted piece of the open record's inner plaintext.
    fn plaintext(&mut self, query: &Query, pt: &[u8]) {
        match pt.iter().rposition(|&b| b != 0) {
            None => self.pending_zeros = self.pending_zeros.saturating_add(pt.len() as u32),
            Some(k) => {
                if self.have_last != 0 {
                    let last = [self.pending_last];
                    self.emit(query, &last);
                }
                let z = self.pending_zeros;
                self.emit_zeros(query, z);
                self.emit(query, &pt[..k]);
                self.pending_last = pt[k];
                self.have_last = 1;
                self.pending_zeros = (pt.len() - 1 - k) as u32;
            }
        }
    }

    /// The open record ended: check its tag and keep what its content type says.
    fn end_record<S: Sha256>(&mut self, sha: &S) {
        let tag = self.tag;
        let tag_ok = self.record.finish(&tag);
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
            APPLICATION_DATA => self.ext = self.ext_spec,
            HANDSHAKE => {
                if self.framer_spec.fault != 0 {
                    self.fault = self.framer_spec.fault;
                    return;
                }
                let ku = self.framer_spec.key_update != 0;
                self.framer = self.framer_spec;
                self.framer.key_update = 0;
                if ku {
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
                } else if self.unanswered == 0 {
                    self.unanswered = unanswered::ALERT | u32::from(self.alert[0]) << 8 | u32::from(self.alert[1]);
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

    /// Begin the next record. Errors leave the state unchanged.
    pub fn begin<K: Keccak>(&mut self, h: &K, n_records: u32, header: &[u8; 5], tag: &[u8; 16]) -> Result<(), StreamError> {
        let mut rs = self.stream();
        if rs.records() >= n_records {
            return Err(StreamError::OutOfOrder);
        }
        rs.begin(h, header, tag).map_err(|e| match e {
            pqtlsn_sol_wire::records::StreamError::OutOfOrder => StreamError::OutOfOrder,
            _ => StreamError::BadHeader,
        })?;
        self.save_stream(&rs);
        self.tag = *tag;
        self.record = RecordOpen::begin(&self.key, &self.iv, self.seq, header);
        self.pending_zeros = 0;
        self.have_last = 0;
        self.pending_last = 0;
        self.alert_len = 0;
        self.ext_spec = self.ext;
        self.framer_spec = self.framer;
        Ok(())
    }

    /// Ciphertext of the open record: whole 64-byte chunks, the last of a record possibly
    /// shorter. Concludes when the last committed record ends.
    pub fn ciphertext<K: Keccak, S: Sha256>(&mut self, h: &K, sha: &S, query: &Query, c: &Committed, ct: &[u8]) -> Result<Progress, StreamError> {
        let Committed { sid, n_records, resp_commit } = c;
        let (sid, n_records, resp_commit) = (sid, *n_records, resp_commit);
        let mut rs = self.stream();
        // Validate the chunking before touching anything.
        {
            if !rs.open() && !ct.is_empty() {
                return Err(StreamError::OutOfOrder);
            }
            let remaining = rs.remaining() as usize;
            if ct.len() > remaining || (ct.len() < remaining && !ct.len().is_multiple_of(64)) {
                return Err(StreamError::ChunkLength);
            }
        }
        let mut buf = [0u8; 64];
        for c in ct.chunks(64) {
            if rs.chunk(h, c).is_err() {
                return Err(StreamError::ChunkLength);
            }
            if self.fault == 0 {
                let out = &mut buf[..c.len()];
                if !self.record.update(c, out) {
                    return Err(StreamError::ChunkLength);
                }
                let pt = buf;
                self.plaintext(query, &pt[..c.len()]);
            }
        }
        self.save_stream(&rs);
        if rs.open() {
            return Ok(Progress::More);
        }
        // `rs.chunk` completed the record (or it had no ciphertext left; a record always has at
        // least the content-type byte, so `remaining` was positive at its beginning).
        if !ct.is_empty() {
            self.end_record(sha);
        }
        if rs.records() < n_records {
            return Ok(Progress::More);
        }
        match rs.finish(h, RESPONSE_DOMAIN, sid) {
            Some(r) if r == *resp_commit => {}
            _ => return Err(StreamError::Commitment),
        }
        Ok(Progress::Done(self.conclude(query)))
    }

    fn conclude(&mut self, query: &Query) -> Outcome {
        // Only a record that fails its tag is not the server's: every other TLS-layer oddity
        // passed the server's own MAC under a key nobody on the prover's side held at commit.
        if self.fault == fault::BAD_TAG {
            return Outcome::Faulted(self.fault);
        }
        if self.fault != 0 {
            return Outcome::Unanswered(0x100 | self.fault);
        }
        if self.framer.mid_message() {
            return Outcome::Unanswered(0x100 | fault::SPLIT_HANDSHAKE);
        }
        if self.unanswered != 0 {
            return Outcome::Unanswered(self.unanswered);
        }
        match self.ext.finish(query) {
            Ok(out) => Outcome::Fulfilled(out),
            Err(ExtractError::Truncated) => Outcome::Faulted(fault::TRUNCATED),
            Err(e) => Outcome::Unanswered(u32::from(e.code())),
        }
    }
}
