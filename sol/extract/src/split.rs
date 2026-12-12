//! The message splitter: where each HTTP/1.1 response of a stream ends, whatever its status,
//! content type or body, so the program can read a session's responses one by one, each with
//! the extractors of [`crate::Extractor`] fed only that response's bytes.
//!
//! It frames a response exactly as the extractor does and refuses what the extractor's framing
//! refuses, at the same byte: the status line `HTTP/1.1 SP 3DIGIT SP reason CRLF`, header names
//! that are tokens, values of VCHAR, SP and HTAB, no obs-fold, no bare CR or LF, the same line and
//! header-count caps; one `Content-Length` (digits) or one `Transfer-Encoding: chunked`, never
//! both, never neither; chunks without extensions or trailers. What it does not judge is what the
//! extractor judges of a response's content: the status may be any of 200 to 599 (a 429 is a whole
//! response that answers nothing, and the next one is the answer to the next request), and the
//! content type, encoding, `Date` and body size are not read. An interim response (a 1xx other than
//! `101`, [`crate::interim`]) is skipped as the extractor skips it, its head held to the same rules
//! and refused with a framing header ([`Error::InterimFraming`]): it is part of the exchange whose
//! final response follows, so it never counts as a message and never moves a later response onto
//! another request, and a stream that ends after one ends inside that exchange
//! ([`Splitter::at_boundary`] is false). `101` and a status outside 100 to 599 are refused. A 204
//! or 304 ends with its header section (RFC 9112 section 6.3, rule 1).
//!
//! The state is a few integers ([`Splitter`], 40 bytes, every bit pattern a value), so the program
//! keeps it in the request account between transactions, as a committed and a speculative copy.
//! Errors are sticky: a stream the splitter refuses has no message after the one it refused.

use crate::{class, interim, is_ows, span, Error, C_FIELD, C_TCHAR, MAX_HEADERS, MAX_LINE};

// Phases, as the extractor's.
const P_STATUS: u8 = 0;
const P_LINE_START: u8 = 1;
const P_NAME: u8 = 2;
const P_VALUE_OWS: u8 = 3;
const P_VALUE: u8 = 4;
const P_LINE_LF: u8 = 5;
const P_HEAD_LF: u8 = 6;
const P_BODY_CL: u8 = 7;
const P_CHUNK_SIZE: u8 = 8;
const P_CHUNK_SIZE_LF: u8 = 9;
const P_CHUNK_DATA: u8 = 10;
const P_CHUNK_DATA_CR: u8 = 11;
const P_CHUNK_DATA_LF: u8 = 12;
const P_LAST_CR: u8 = 13;
const P_LAST_LF: u8 = 14;
/// [`Splitter::stop`]: every further byte is refused.
const P_STOPPED: u8 = 16;

// The framing headers.
const H_CL: u8 = 0;
const H_TE: u8 = 1;
const H_OTHER: u8 = 0xff;
const NAMES: [&[u8]; 2] = [b"content-length", b"transfer-encoding"];
const ALL_CAND: u8 = 0b11;

const STATUS_PREFIX: &[u8; 9] = b"HTTP/1.1 ";
const STATUS_REASON: u16 = 13;

/// The splitter's state: all zero bytes is the start of a stream ([`Splitter::new`]).
/// `#[repr(C)]`, integers only, no padding (asserted).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Splitter {
    /// Content-Length, or the chunk size being read.
    pub cl: u64,
    /// Body or chunk-data bytes still to come.
    pub remaining: u64,
    /// Messages that ended.
    pub messages: u32,
    /// Bytes in the current head line so far.
    pub line_len: u32,
    pub header_count: u16,
    /// Position in the status line, a header name, a value matcher or a chunk size.
    pub hpos: u16,
    pub status: u16,
    /// First error code ([`Error::code`]), 0 if none.
    pub err: u8,
    pub phase: u8,
    pub hdr_cand: u8,
    pub hdr_id: u8,
    pub seen_hdr: u8,
    pub vstate: u8,
    /// Nonzero once an interim response of the current exchange was skipped: the stream is inside
    /// that exchange, not between two messages, until its final response ends.
    pub interim: u8,
    pub reserved: [u8; 3],
}

const _: () = assert!(core::mem::size_of::<Splitter>() == Splitter::SIZE);
const _: () = assert!(Splitter::SIZE == 8 + 8 + 4 + 4 + 2 * 3 + 6 + 4);
const _: () = assert!(core::mem::align_of::<Splitter>() <= 8);

impl Default for Splitter {
    fn default() -> Self {
        Self::new()
    }
}

fn bit(i: u8) -> u8 {
    1u8.checked_shl(u32::from(i)).unwrap_or(0)
}

impl Splitter {
    pub const SIZE: usize = 40;

    /// The start of a stream: all zero bytes.
    pub const fn new() -> Self {
        Self {
            cl: 0,
            remaining: 0,
            messages: 0,
            line_len: 0,
            header_count: 0,
            hpos: 0,
            status: 0,
            err: 0,
            phase: P_STATUS,
            hdr_cand: 0,
            hdr_id: 0,
            seen_hdr: 0,
            vstate: 0,
            interim: 0,
            reserved: [0; 3],
        }
    }

    /// The recorded error, if any.
    pub fn error(&self) -> Option<Error> {
        match self.err {
            0 => None,
            c => Some(Error::from_code(c).unwrap_or(Error::CorruptState)),
        }
    }

    /// Whether the splitter stands between two messages: no byte of the next one seen (an interim
    /// response of it included), no error, not stopped. A stream that ends here ended cleanly
    /// after [`Splitter::messages`] messages.
    pub fn at_boundary(&self) -> bool {
        self.err == 0 && self.phase == P_STATUS && self.hpos == 0 && self.interim == 0
    }

    /// Whether [`Splitter::stop`] was called and no byte came after.
    pub fn stopped(&self) -> bool {
        self.err == 0 && self.phase == P_STOPPED
    }

    /// The caller reads no more messages: any further byte is [`Error::TrailingBytes`]. Called
    /// between messages.
    pub fn stop(&mut self) {
        if self.err == 0 {
            self.phase = P_STOPPED;
        }
    }

    /// Body bytes the current run of body data still holds (the rest of a `Content-Length` body or
    /// of a chunk), when the splitter is in one; `None` otherwise.
    pub fn in_body_data(&self) -> Option<u64> {
        (self.err == 0 && matches!(self.phase, P_BODY_CL | P_CHUNK_DATA)).then_some(self.remaining)
    }

    /// Take the next `n` bytes of the stream without seeing them, where nothing of them but their
    /// count decides anything: inside a run of body data ([`Splitter::in_body_data`] at least
    /// `n`), as [`Splitter::feed`] counts them, `Ok(true)` when the message ends with the last of
    /// them; after [`Splitter::stop`], [`Error::TrailingBytes`] as `feed` of any byte. Anything else
    /// is [`Error::CorruptState`], recorded; an error already recorded is returned.
    pub fn skip(&mut self, n: u64) -> Result<bool, Error> {
        if let Some(e) = self.error() {
            return Err(e);
        }
        if n == 0 {
            return self.fail(Error::CorruptState);
        }
        match self.phase {
            P_STOPPED => self.fail(Error::TrailingBytes),
            P_BODY_CL | P_CHUNK_DATA if n <= self.remaining => {
                self.remaining = self.remaining.wrapping_sub(n);
                if self.remaining != 0 {
                    return Ok(false);
                }
                if self.phase == P_BODY_CL {
                    self.end_message(0);
                    return Ok(true);
                }
                self.phase = P_CHUNK_DATA_CR;
                Ok(false)
            }
            _ => self.fail(Error::CorruptState),
        }
    }

    fn fail<T>(&mut self, e: Error) -> Result<T, Error> {
        self.err = e.code();
        Err(e)
    }

    /// Feed the next bytes of the stream (any split). `Ok(Some(n))` when the current message ends
    /// with `bytes[n - 1]`: the first `n` bytes were consumed, and the rest belong to the next
    /// message (feed them again). `Ok(None)` when every byte was consumed inside a message. The
    /// first error is recorded and returned by this and every later call.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Option<usize>, Error> {
        if let Some(e) = self.error() {
            return Err(e);
        }
        match self.feed_inner(bytes) {
            Ok(end) => Ok(end),
            Err(e) => self.fail(e),
        }
    }

    fn feed_inner(&mut self, bytes: &[u8]) -> Result<Option<usize>, Error> {
        let mut at = 0usize;
        while let Some(rest) = bytes.get(at..).filter(|r| !r.is_empty()) {
            let n = match self.phase {
                P_BODY_CL | P_CHUNK_DATA => {
                    let n = usize::try_from(self.remaining).unwrap_or(usize::MAX).min(rest.len());
                    if n == 0 {
                        return Err(Error::CorruptState);
                    }
                    self.remaining = self.remaining.wrapping_sub(n as u64);
                    at = at.wrapping_add(n);
                    if self.remaining == 0 {
                        if self.phase == P_BODY_CL {
                            return Ok(Some(self.end_message(at)));
                        }
                        self.phase = P_CHUNK_DATA_CR;
                    }
                    continue;
                }
                P_NAME => {
                    let n = span(rest, C_TCHAR);
                    if n > 0 {
                        self.name_run(rest.get(..n).unwrap_or(&[]));
                    }
                    n
                }
                P_VALUE if self.hdr_id == H_OTHER => span(rest, C_FIELD),
                P_STATUS if self.hpos >= STATUS_REASON => span(rest, C_FIELD),
                _ => 0,
            };
            if n == 0 {
                let b = rest.first().copied().unwrap_or(0);
                at = at.wrapping_add(1);
                if self.byte(b)? {
                    return Ok(Some(self.end_message(at)));
                }
            } else {
                if self.phase != P_NAME {
                    self.line_len = self.line_len.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
                }
                if self.line_len > MAX_LINE {
                    return Err(Error::LineTooLong);
                }
                at = at.wrapping_add(n);
            }
        }
        Ok(None)
    }

    /// The message ended with the byte before `at`: count it and start the next one.
    fn end_message(&mut self, at: usize) -> usize {
        *self = Self { messages: self.messages.saturating_add(1), ..Self::new() };
        at
    }

    fn name_run(&mut self, run: &[u8]) {
        self.line_len = self.line_len.saturating_add(u32::try_from(run.len()).unwrap_or(u32::MAX));
        if self.hdr_cand != 0 {
            let at = usize::from(self.hpos);
            for (i, name) in NAMES.iter().enumerate() {
                let i = u8::try_from(i).unwrap_or(H_OTHER);
                if !name.get(at..at.saturating_add(run.len())).is_some_and(|w| w.eq_ignore_ascii_case(run)) {
                    self.hdr_cand &= !bit(i);
                }
            }
        }
        self.hpos = self.hpos.saturating_add(u16::try_from(run.len()).unwrap_or(u16::MAX));
    }

    fn line_byte(&mut self) -> Result<(), Error> {
        self.line_len = self.line_len.saturating_add(1);
        if self.line_len > MAX_LINE {
            return Err(Error::LineTooLong);
        }
        Ok(())
    }

    /// One byte; `Ok(true)` when it ends the message.
    fn byte(&mut self, b: u8) -> Result<bool, Error> {
        match self.phase {
            P_STATUS => self.status_byte(b).map(|()| false),
            P_LINE_START => self.line_start(b).map(|()| false),
            P_NAME => self.name_byte(b).map(|()| false),
            P_VALUE_OWS | P_VALUE => self.value_byte(b).map(|()| false),
            P_LINE_LF => {
                if b != b'\n' {
                    return Err(Error::BareCr);
                }
                self.phase = P_LINE_START;
                self.line_len = 0;
                Ok(false)
            }
            P_HEAD_LF => {
                if b != b'\n' {
                    return Err(Error::BareCr);
                }
                self.end_of_head()
            }
            P_CHUNK_SIZE => self.chunk_size_byte(b).map(|()| false),
            P_CHUNK_SIZE_LF => {
                if b != b'\n' {
                    return Err(Error::BadChunkSize);
                }
                if self.cl == 0 {
                    self.phase = P_LAST_CR;
                    return Ok(false);
                }
                self.remaining = self.cl;
                self.cl = 0;
                self.phase = P_CHUNK_DATA;
                Ok(false)
            }
            P_CHUNK_DATA_CR => {
                if b != b'\r' {
                    return Err(Error::BadChunkTerminator);
                }
                self.phase = P_CHUNK_DATA_LF;
                Ok(false)
            }
            P_CHUNK_DATA_LF => {
                if b != b'\n' {
                    return Err(Error::BadChunkTerminator);
                }
                self.phase = P_CHUNK_SIZE;
                self.hpos = 0;
                self.cl = 0;
                Ok(false)
            }
            P_LAST_CR => {
                if b != b'\r' {
                    return Err(Error::Trailers);
                }
                self.phase = P_LAST_LF;
                Ok(false)
            }
            P_LAST_LF => {
                if b != b'\n' {
                    return Err(Error::BadChunkTerminator);
                }
                Ok(true)
            }
            P_STOPPED => Err(Error::TrailingBytes),
            _ => Err(Error::CorruptState),
        }
    }

    fn status_byte(&mut self, b: u8) -> Result<(), Error> {
        if b == b'\n' {
            return Err(Error::BareLf);
        }
        if b != b'\r' {
            self.line_byte()?;
        }
        let pos = self.hpos;
        match pos {
            0..=8 => {
                if b != STATUS_PREFIX.get(usize::from(pos)).copied().unwrap_or(0) {
                    return Err(if (5..8).contains(&pos) { Error::BadVersion } else { Error::BadStatusLine });
                }
            }
            9..=11 => {
                if !b.is_ascii_digit() {
                    return Err(Error::BadStatusLine);
                }
                self.status = self.status.saturating_mul(10).saturating_add(u16::from(b.wrapping_sub(b'0')));
                if pos == 11 && !(200..=599).contains(&self.status) && !interim(self.status) {
                    return Err(Error::BadStatus);
                }
            }
            12 => {
                if b != b' ' {
                    return Err(Error::BadStatusLine);
                }
            }
            _ => {
                if b == b'\r' {
                    self.phase = P_LINE_LF;
                    return Ok(());
                }
                if class(b) & C_FIELD == 0 {
                    return Err(Error::BadReason);
                }
                return Ok(());
            }
        }
        self.hpos = pos.saturating_add(1).min(STATUS_REASON);
        Ok(())
    }

    fn line_start(&mut self, b: u8) -> Result<(), Error> {
        match b {
            b'\r' => {
                self.phase = P_HEAD_LF;
                Ok(())
            }
            b'\n' => Err(Error::BareLf),
            b' ' | b'\t' => Err(Error::ObsFold),
            _ => {
                self.header_count = self.header_count.saturating_add(1);
                if self.header_count > MAX_HEADERS {
                    return Err(Error::TooManyHeaders);
                }
                self.phase = P_NAME;
                self.hpos = 0;
                self.hdr_cand = ALL_CAND;
                self.name_byte(b)
            }
        }
    }

    fn name_byte(&mut self, b: u8) -> Result<(), Error> {
        if b == b'\n' {
            return Err(Error::BareLf);
        }
        self.line_byte()?;
        if b == b':' {
            if self.hpos == 0 {
                return Err(Error::BadHeaderName);
            }
            let mut id = H_OTHER;
            for (i, name) in NAMES.iter().enumerate() {
                let i = u8::try_from(i).unwrap_or(H_OTHER);
                if self.hdr_cand & bit(i) != 0 && usize::from(self.hpos) == name.len() {
                    id = i;
                }
            }
            // As the extractor: an interim response frames nothing.
            if interim(self.status) && id != H_OTHER {
                return Err(Error::InterimFraming);
            }
            if id != H_OTHER {
                if self.seen_hdr & bit(id) != 0 {
                    return Err(if id == H_CL { Error::DuplicateContentLength } else { Error::DuplicateTransferEncoding });
                }
                self.seen_hdr |= bit(id);
            }
            self.hdr_id = id;
            self.hpos = 0;
            self.vstate = 0;
            self.phase = P_VALUE_OWS;
            return Ok(());
        }
        if class(b) & C_TCHAR == 0 {
            return Err(Error::BadHeaderName);
        }
        let lb = b.to_ascii_lowercase();
        for (i, name) in NAMES.iter().enumerate() {
            let i = u8::try_from(i).unwrap_or(H_OTHER);
            if name.get(usize::from(self.hpos)) != Some(&lb) {
                self.hdr_cand &= !bit(i);
            }
        }
        self.hpos = self.hpos.saturating_add(1);
        Ok(())
    }

    fn value_byte(&mut self, b: u8) -> Result<(), Error> {
        if b == b'\n' {
            return Err(Error::BareLf);
        }
        if b == b'\r' {
            self.end_of_value()?;
            self.phase = P_LINE_LF;
            return Ok(());
        }
        self.line_byte()?;
        if class(b) & C_FIELD == 0 {
            return Err(Error::BadHeaderValue);
        }
        if self.phase == P_VALUE_OWS {
            if is_ows(b) {
                return Ok(());
            }
            self.phase = P_VALUE;
        }
        match self.hdr_id {
            H_CL => match (b, self.vstate) {
                (b'0'..=b'9', 0 | 1) => {
                    let d = u64::from(b.wrapping_sub(b'0'));
                    self.cl = self.cl.checked_mul(10).and_then(|v| v.checked_add(d)).ok_or(Error::BadContentLength)?;
                    if self.cl > u64::from(u32::MAX) {
                        return Err(Error::BodyTooLarge);
                    }
                    self.vstate = 1;
                }
                (b' ' | b'\t', 1 | 2) => self.vstate = 2,
                _ => return Err(Error::BadContentLength),
            },
            H_TE => {
                if self.vstate == 0 {
                    if let Some(&c) = b"chunked".get(usize::from(self.hpos)) {
                        if b.to_ascii_lowercase() != c {
                            return Err(Error::BadTransferEncoding);
                        }
                        self.hpos = self.hpos.saturating_add(1);
                        return Ok(());
                    }
                }
                if !is_ows(b) {
                    return Err(Error::BadTransferEncoding);
                }
                self.vstate = 2;
            }
            _ => {}
        }
        Ok(())
    }

    fn end_of_value(&mut self) -> Result<(), Error> {
        match self.hdr_id {
            H_CL if self.vstate == 0 => Err(Error::BadContentLength),
            H_TE if usize::from(self.hpos) != 7 => Err(Error::BadTransferEncoding),
            _ => Ok(()),
        }
    }

    /// The header section ended; `Ok(true)` when the message ends with it.
    fn end_of_head(&mut self) -> Result<bool, Error> {
        // An interim response: its exchange's final response comes next, read as the first.
        if interim(self.status) {
            *self = Self { messages: self.messages, interim: 1, ..Self::new() };
            return Ok(false);
        }
        let (cl, te) = (self.seen_hdr & bit(H_CL) != 0, self.seen_hdr & bit(H_TE) != 0);
        if cl && te {
            return Err(Error::ContentLengthAndTransferEncoding);
        }
        if self.status == 204 || self.status == 304 {
            return Ok(true);
        }
        match (cl, te) {
            (false, false) => Err(Error::CloseDelimited),
            (true, _) => {
                self.remaining = self.cl;
                self.phase = P_BODY_CL;
                Ok(self.cl == 0)
            }
            (false, true) => {
                self.cl = 0;
                self.hpos = 0;
                self.phase = P_CHUNK_SIZE;
                Ok(false)
            }
        }
    }

    fn chunk_size_byte(&mut self, b: u8) -> Result<(), Error> {
        match b {
            b'\r' => {
                if self.hpos == 0 {
                    return Err(Error::BadChunkSize);
                }
                self.phase = P_CHUNK_SIZE_LF;
                Ok(())
            }
            b';' => Err(Error::ChunkExtension),
            _ => {
                let d = match b {
                    b'0'..=b'9' => b.wrapping_sub(b'0'),
                    b'a'..=b'f' => b.wrapping_sub(b'a').wrapping_add(10),
                    b'A'..=b'F' => b.wrapping_sub(b'A').wrapping_add(10),
                    _ => return Err(Error::BadChunkSize),
                };
                self.hpos = self.hpos.saturating_add(1);
                if self.hpos > 16 {
                    return Err(Error::BadChunkSize);
                }
                self.cl = self.cl.checked_mul(16).and_then(|v| v.checked_add(u64::from(d))).ok_or(Error::BadChunkSize)?;
                if self.cl > u64::from(u32::MAX) {
                    return Err(Error::BodyTooLarge);
                }
                Ok(())
            }
        }
    }
}
