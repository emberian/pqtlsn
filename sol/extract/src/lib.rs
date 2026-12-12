//! A streaming, strict reader of one HTTP/1.1 response that extracts one value from it: the
//! Solana program runs it over the decrypted application data a few hundred bytes per
//! transaction, with its whole state ([`Extractor`], 256 bytes of integers) stored in an account
//! between transactions; the prover and verifiers off-chain run the same code.
//!
//! The rules (sol-pqtlsn plan §5 and attacks A2, A4) refuse instead of skipping or guessing:
//!
//! * **HTTP.** One final status line `HTTP/1.1 200 reason`, after any interim responses (a 1xx
//!   other than `101`, [`interim`]), each skipped whole as RFC 9110 section 15.2 says a client
//!   does: its head is held to the same rules (and may carry no `Content-Length` or
//!   `Transfer-Encoding`, [`Error::InterimFraming`]), and none of its headers is the response's.
//!   `101 Switching Protocols` and every other status are refused. Header
//!   names are tokens matched case-insensitively; values hold VCHAR, SP and HTAB only; no obs-fold,
//!   no bare CR or LF. One `Content-Length` (digits) or one `Transfer-Encoding: chunked`, never
//!   both, never neither (no close-delimited body). `Content-Encoding` only as `identity`.
//!   `Content-Type` required, once, starting with the query's media type. `Date`, when present
//!   (required if the query says so), once and an IMF-fixdate. Chunks without extensions or
//!   trailers; nothing after the end of the message; [`Extractor::finish`] before the end is
//!   truncation.
//! * **JSON.** Up to the target, the body is RFC 8259: a full tokenizer (escapes, UTF-8, surrogate
//!   pairs, the number grammar, literals), depth at most [`MAX_DEPTH`]. On the path, keys are
//!   compared byte for byte and a key with an escape is refused. The target is a scalar of the
//!   query's type, at most [`MAX_VALUE`] bytes raw. A query takes its target at its first
//!   occurrence and parses nothing after it but the message's framing ([`Extractor::skimming`]); one
//!   that asks for the whole body ([`WHOLE`]) also holds the rest to the grammar: the body exactly
//!   one value, and a second occurrence of the selected key refused.
//! * **Lists** ([`EXTRACT_EACH`]). The same rules on every element of the range; the output lists
//!   the array's length and the targets found, at most [`MAX_VALUE`] bytes in all.
//!
//! * **Several responses** ([`Splitter`]). A session of several requests gets their responses in
//!   one stream; the splitter frames each by the rules above whatever its status or content, and
//!   the program feeds each response's bytes to fresh extractors.
//!
//! Errors are sticky: the first is recorded in the state, and every later call returns it.

#![no_std]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo
)]

mod date;
mod error;
mod query;
mod split;

pub use date::{parse_imf_fixdate, IMF_FIXDATE_LEN};
pub use error::Error;
pub use query::{
    Query, Seg, EXTRACT_EACH, EXTRACT_JSON, EXTRACT_RANGE, SEG_EACH, SEG_INDEX, SEG_KEY, TYPE_BOOL, TYPE_LIST, TYPE_NULL, TYPE_NUMBER, TYPE_RAW,
    TYPE_STRING, WHOLE,
};
pub use split::Splitter;

/// Longest required `Content-Type` prefix.
pub const MAX_CTYPE: usize = 48;

/// Whether `status` is an interim response's (RFC 9110 section 15.2): a 1xx other than `101
/// Switching Protocols`, after which the connection speaks another protocol. An interim response
/// is followed by the final response to the same request, on the same exchange; the extractor and
/// the splitter skip its head (a 1xx ends with its header section, RFC 9112 section 6.3) and read
/// the final response as the answer, so an interim response never counts as one and never moves
/// a later response onto another request.
#[must_use]
pub const fn interim(status: u16) -> bool {
    status >= 100 && status <= 199 && status != 101
}
/// Most JSON pointer segments.
pub const MAX_SEGS: usize = 6;
/// Most bytes of all key segments together.
pub const MAX_PATH: usize = 96;
/// Longest extracted value (raw token, or byte range).
pub const MAX_VALUE: usize = 128;
/// Deepest JSON nesting (containers open at once).
pub const MAX_DEPTH: u8 = 32;
/// Longest status or header line, CRLF excluded.
pub const MAX_LINE: u32 = 8192;
/// Most header lines.
pub const MAX_HEADERS: u16 = 100;

// HTTP phases.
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
const P_DONE: u8 = 15;

// Known headers (index into NAMES; bit in hdr_cand / seen_hdr).
const H_CL: u8 = 0;
const H_TE: u8 = 1;
const H_CE: u8 = 2;
const H_CT: u8 = 3;
const H_DATE: u8 = 4;
const H_OTHER: u8 = 0xff;
const NAMES: [&[u8]; 5] = [b"content-length", b"transfer-encoding", b"content-encoding", b"content-type", b"date"];
const ALL_CAND: u8 = 0b1_1111;

// Status line: "HTTP/1.1 " is positions 0..9, the code 9..12, the SP 12, then the reason.
const STATUS_PREFIX: &[u8; 9] = b"HTTP/1.1 ";
const STATUS_REASON: u16 = 13;

// JSON states.
const J_VALUE: u8 = 0;
const J_ARR_FIRST: u8 = 1;
const J_OBJ_FIRST: u8 = 2;
const J_OBJ_KEY: u8 = 3;
const J_KEY: u8 = 4;
const J_COLON: u8 = 5;
const J_AFTER: u8 = 6;
const J_END: u8 = 7;
const J_STR: u8 = 8;
const J_NUM: u8 = 9;
const J_LIT: u8 = 10;

// Number sub-states (jsub while J_NUM).
const N_MINUS: u8 = 0;
const N_ZERO: u8 = 1;
const N_INT: u8 = 2;
const N_DOT: u8 = 3;
const N_FRAC: u8 = 4;
const N_E: u8 = 5;
const N_ESIGN: u8 = 6;
const N_EXP: u8 = 7;

// String sub-state (jsub while J_STR / J_KEY).
const S_NORMAL: u8 = 0;
const S_ESC: u8 = 1;

// Surrogate tracking.
const SU_NONE: u8 = 0;
const SU_WANT_BACKSLASH: u8 = 1;
const SU_WANT_U: u8 = 2;
const SU_IN_LOW: u8 = 3;

// capture: 0 = not the target (yet).
// kflags.
const K_ONPATH: u8 = 1; // this key is in an object on the path: escapes refused
const K_CMP: u8 = 2; // compare it against the path's key segment
const K_MISMATCH: u8 = 4;
const K_MATCH: u8 = 8; // the next value is the member the path selects

const LITS: [&[u8]; 3] = [b"true", b"false", b"null"];

const CAP_ON: u8 = 1;
const CAP_DONE: u8 = 2;

// `each` (list queries): the array not reached yet, open, closed.
const EACH_OPEN: u8 = 1;
const EACH_CLOSED: u8 = 2;
/// A list output's head: the array's element count, u16 le.
const LIST_HEAD: u8 = 2;

/// The extracted value. `#[repr(C)]` integers only, like the state.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
    /// Unix seconds of the `Date` header, 0 if absent (only possible when not required).
    pub date_unix: u64,
    /// Length of the (de-chunked) body.
    pub body_len: u64,
    /// [`TYPE_RAW`] for a byte range, [`TYPE_LIST`] for a list, else the JSON type `TYPE_*`.
    pub kind: u8,
    /// Bytes used in `value`.
    pub len: u8,
    pub reserved: [u8; 6],
    pub value: [u8; MAX_VALUE],
}

const _: () = assert!(core::mem::size_of::<Output>() == Output::SIZE);

impl Output {
    pub const SIZE: usize = 8 + 8 + 1 + 1 + 6 + MAX_VALUE;

    /// The extracted bytes: a number token as written, a string's raw bytes between the quotes
    /// (escapes not decoded), `true`/`false`/`null`, the byte range, or a list ([`EXTRACT_EACH`]).
    pub fn value(&self) -> &[u8] {
        self.value.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

/// The streaming state. `#[repr(C)]`, only integers and integer arrays, no padding (asserted), so
/// every bit pattern is a value, it holds no pointer, and `Copy` duplicates it exactly (the
/// program keeps a committed and a speculative copy). All zero bytes is the initial state
/// ([`Extractor::new`]) for every query. The query is not stored: pass the same one to every
/// call, as the program does from its request account.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extractor {
    /// Content-Length, or the chunk size being read.
    pub cl: u64,
    /// Body or chunk-data bytes still to come.
    pub remaining: u64,
    /// De-chunked body bytes so far.
    pub body_len: u64,
    pub date_unix: u64,
    /// Bytes in the current head line so far.
    pub line_len: u32,
    /// Bit `i` set: the open container at depth `i + 1` is an array.
    pub nest: u32,
    /// Element counter of the on-path array at depth `i + 1`.
    pub elem: [u32; MAX_SEGS],
    pub header_count: u16,
    /// Position in the status line, a header name, or a value matcher.
    pub hpos: u16,
    pub status: u16,
    pub hex_val: u16,
    /// First error code, 0 if none.
    pub err: u8,
    pub phase: u8,
    pub hdr_cand: u8,
    pub hdr_id: u8,
    pub seen_hdr: u8,
    pub vstate: u8,
    pub date_len: u8,
    pub jstate: u8,
    pub jsub: u8,
    pub lit: u8,
    pub hexn: u8,
    pub depth: u8,
    /// Depth up to which every open container is the value the path's prefix selects.
    pub pm: u8,
    /// Bit `i`: the path's key at depth `i + 1` has been seen in the current on-path object.
    pub seen_key: u8,
    pub key_pos: u8,
    pub kflags: u8,
    pub utf8_need: u8,
    pub utf8_lo: u8,
    pub utf8_hi: u8,
    pub surr: u8,
    pub capture: u8,
    pub found: u8,
    pub out_type: u8,
    pub out_len: u8,
    /// A list query: where in `out` the current item's length byte is.
    pub item: u8,
    /// A list query: whether its array is open or closed ([`EACH_OPEN`], [`EACH_CLOSED`]).
    pub each: u8,
    /// 1 once the query has its value and does not read the whole body ([`Query::whole`] 0): the
    /// rest of the body is counted, not parsed ([`Extractor::skimming`]).
    pub skim: u8,
    pub date_buf: [u8; IMF_FIXDATE_LEN],
    pub out: [u8; MAX_VALUE],
}

const _: () = assert!(core::mem::size_of::<Extractor>() == Extractor::SIZE);
// No padding anywhere: the size is the sum of the fields.
const _: () = assert!(Extractor::SIZE == 4 * 8 + 4 * 2 + 4 * MAX_SEGS + 4 * 2 + 27 + IMF_FIXDATE_LEN + MAX_VALUE);
const _: () = assert!(core::mem::align_of::<Extractor>() <= 8);

const fn is_tchar(b: u8) -> bool {
    matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z')
}

// Byte classes, one table lookup per byte in the run scanners.
const C_TCHAR: u8 = 1; // RFC 9110 token
const C_FIELD: u8 = 2; // VCHAR, SP, HTAB: header values, the reason phrase
const C_JPLAIN: u8 = 4; // JSON string byte that needs no state: 0x20..=0x7f but '"' and '\\'
const C_DIGIT: u8 = 8;
const C_JWS: u8 = 16; // JSON whitespace

// Evaluated at compile time: an out-of-range index would fail the build, not panic at run time.
#[allow(clippy::indexing_slicing)]
const CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut c = 0;
        if is_tchar(b) {
            c |= C_TCHAR;
        }
        if is_ows(b) || matches!(b, 0x21..=0x7e) {
            c |= C_FIELD;
        }
        if matches!(b, 0x20..=0x7f) && b != b'"' && b != b'\\' {
            c |= C_JPLAIN;
        }
        if b.is_ascii_digit() {
            c |= C_DIGIT;
        }
        if is_json_ws(b) {
            c |= C_JWS;
        }
        t[i] = c;
        i = i.wrapping_add(1);
    }
    t
};

fn class(b: u8) -> u8 {
    CLASS.get(usize::from(b)).copied().unwrap_or(0)
}

/// Length of the prefix of `s` whose bytes all have a class in `mask`.
fn span(s: &[u8], mask: u8) -> usize {
    s.iter().position(|&b| class(b) & mask == 0).unwrap_or(s.len())
}

/// Length of the prefix of `s` that is complete JSON string content needing no carried state:
/// plain ASCII, whole well-formed UTF-8 sequences and (if `escapes`) two-byte escapes other than
/// `\u`. Anything else (a quote, a control byte, `\u`, a sequence cut by the end of `s` or
/// malformed) stops it, and the byte-at-a-time path decides.
fn string_span(s: &[u8], escapes: bool) -> usize {
    let mut j = 0usize;
    let at = |k: usize| s.get(k).copied().unwrap_or(0);
    let cont = |k: usize, lo: u8, hi: u8| (lo..=hi).contains(&at(k));
    while let Some(&b) = s.get(j) {
        if class(b) & C_JPLAIN != 0 {
            j = j.wrapping_add(1);
            continue;
        }
        let j1 = j.wrapping_add(1);
        if b == b'\\' {
            if escapes && matches!(at(j1), b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                j = j.wrapping_add(2);
                continue;
            }
            return j;
        }
        let n = {
            let (j2, j3) = (j.wrapping_add(2), j.wrapping_add(3));
            match b {
                0xc2..=0xdf if cont(j1, 0x80, 0xbf) => 2,
                0xe0 if cont(j1, 0xa0, 0xbf) && cont(j2, 0x80, 0xbf) => 3,
                0xe1..=0xec | 0xee..=0xef if cont(j1, 0x80, 0xbf) && cont(j2, 0x80, 0xbf) => 3,
                0xed if cont(j1, 0x80, 0x9f) && cont(j2, 0x80, 0xbf) => 3,
                0xf0 if cont(j1, 0x90, 0xbf) && cont(j2, 0x80, 0xbf) && cont(j3, 0x80, 0xbf) => 4,
                0xf1..=0xf3 if cont(j1, 0x80, 0xbf) && cont(j2, 0x80, 0xbf) && cont(j3, 0x80, 0xbf) => 4,
                0xf4 if cont(j1, 0x80, 0x8f) && cont(j2, 0x80, 0xbf) && cont(j3, 0x80, 0xbf) => 4,
                _ => return j,
            }
        };
        j = j.wrapping_add(n);
    }
    j
}

const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

const fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

const fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

fn bit(i: u8) -> u8 {
    1u8.checked_shl(u32::from(i)).unwrap_or(0)
}

impl Default for Extractor {
    fn default() -> Self {
        Extractor::new()
    }
}

impl Extractor {
    pub const SIZE: usize = 256;

    /// The initial state: all zero bytes.
    pub const fn new() -> Extractor {
        Extractor {
            cl: 0,
            remaining: 0,
            body_len: 0,
            date_unix: 0,
            line_len: 0,
            nest: 0,
            elem: [0; MAX_SEGS],
            header_count: 0,
            hpos: 0,
            status: 0,
            hex_val: 0,
            err: 0,
            phase: 0,
            hdr_cand: 0,
            hdr_id: 0,
            seen_hdr: 0,
            vstate: 0,
            date_len: 0,
            jstate: 0,
            jsub: 0,
            lit: 0,
            hexn: 0,
            depth: 0,
            pm: 0,
            seen_key: 0,
            key_pos: 0,
            kflags: 0,
            utf8_need: 0,
            utf8_lo: 0,
            utf8_hi: 0,
            surr: 0,
            capture: 0,
            found: 0,
            out_type: 0,
            out_len: 0,
            item: 0,
            each: 0,
            skim: 0,
            date_buf: [0; IMF_FIXDATE_LEN],
            out: [0; MAX_VALUE],
        }
    }

    /// Validate `q` and return the initial state (the same for every query).
    pub fn init(q: &Query) -> Result<Extractor, Error> {
        q.validate()?;
        Ok(Extractor::new())
    }

    /// View the first [`Extractor::SIZE`] bytes of `buf` (an account's data) as the state.
    /// `None` if `buf` is shorter or not 8-byte aligned (Solana account data is).
    pub fn from_bytes_mut(buf: &mut [u8]) -> Option<&mut Extractor> {
        let bytes = buf.get_mut(..Extractor::SIZE)?;
        let ptr = bytes.as_mut_ptr().cast::<Extractor>();
        if !ptr.is_aligned() {
            return None;
        }
        // SAFETY: `ptr` is valid for reads and writes of `SIZE == size_of::<Extractor>()` bytes,
        // exclusively borrowed for the returned lifetime, and aligned (checked above).
        // `Extractor` is `repr(C)` of integers and integer arrays with no padding (asserted at
        // compile time), so every byte pattern is a valid value and every write of a value leaves
        // initialised bytes.
        Some(unsafe { &mut *ptr })
    }

    /// Shared counterpart of [`Extractor::from_bytes_mut`].
    pub fn from_bytes(buf: &[u8]) -> Option<&Extractor> {
        let bytes = buf.get(..Extractor::SIZE)?;
        let ptr = bytes.as_ptr().cast::<Extractor>();
        if !ptr.is_aligned() {
            return None;
        }
        // SAFETY: as in `from_bytes_mut`, for a shared borrow.
        Some(unsafe { &*ptr })
    }

    /// The recorded error, if any.
    pub fn error(&self) -> Option<Error> {
        match self.err {
            0 => None,
            c => Some(Error::from_code(c).unwrap_or(Error::CorruptState)),
        }
    }

    /// Whether the query has its value and the rest of the body is counted, not parsed: its value
    /// was taken at its first occurrence ([`Query::whole`] 0), and nothing after it is read but the
    /// message's framing (chunk sizes and their line ends, the `Content-Length`, `max_body`), which
    /// still decides whether the response is whole. No error is recorded.
    pub fn skimming(&self) -> bool {
        self.err == 0 && self.skim != 0
    }

    /// Body bytes the current run of body data still holds (the rest of a `Content-Length` body, or
    /// of a chunk), when the extractor is in one; `None` otherwise.
    pub fn in_body_data(&self) -> Option<u64> {
        (self.err == 0 && matches!(self.phase, P_BODY_CL | P_CHUNK_DATA)).then_some(self.remaining)
    }

    /// Take the next `n` body bytes without seeing them: what [`Extractor::feed`] does with them
    /// while [`Extractor::skimming`] in a run of body data ([`Extractor::in_body_data`] at least
    /// `n`), which reads nothing of them but their count. Anything else is
    /// [`Error::CorruptState`], recorded; an error already recorded is returned.
    pub fn skip(&mut self, n: u64) -> Result<(), Error> {
        self.sticky()?;
        if self.skim == 0 || !matches!(self.phase, P_BODY_CL | P_CHUNK_DATA) || n == 0 || n > self.remaining {
            return self.fail(Error::CorruptState);
        }
        self.remaining = self.remaining.wrapping_sub(n);
        if self.remaining == 0 {
            self.phase = if self.phase == P_BODY_CL { P_DONE } else { P_CHUNK_DATA_CR };
        }
        self.body_len = self.body_len.saturating_add(n);
        Ok(())
    }

    /// Whether the message has ended (every further byte is [`Error::TrailingBytes`]) with no
    /// error: what [`Splitter`] must agree with.
    pub fn done(&self) -> bool {
        self.err == 0 && self.phase == P_DONE
    }

    fn sticky(&self) -> Result<(), Error> {
        match self.error() {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }

    fn fail<T>(&mut self, e: Error) -> Result<T, Error> {
        self.err = e.code();
        Err(e)
    }

    /// Feed the next bytes of the response (any split). The first error is recorded and returned
    /// by this and every later call.
    pub fn feed(&mut self, q: &Query, bytes: &[u8]) -> Result<(), Error> {
        self.sticky()?;
        // The query is validated before the first byte and again by `finish`, so no output is
        // ever produced under an invalid query; between them every access is bounds-checked
        // anyway. (Validating on every feed cost ~1,350 CU per call on SBF.)
        if self.phase == P_STATUS && self.hpos == 0 {
            if let Err(e) = q.validate() {
                return self.fail(e);
            }
        }
        match self.feed_inner(q, bytes) {
            Ok(()) => Ok(()),
            Err(e) => self.fail(e),
        }
    }

    /// The bytes, a run at a time where the state allows (body data, header names and values the
    /// rules do not inspect, the reason phrase), else one at a time through [`Extractor::byte`].
    fn feed_inner(&mut self, q: &Query, mut bytes: &[u8]) -> Result<(), Error> {
        while let Some((&b, rest)) = bytes.split_first() {
            let n = match self.phase {
                P_BODY_CL | P_CHUNK_DATA => {
                    let n = usize::try_from(self.remaining).unwrap_or(usize::MAX).min(bytes.len());
                    let (run, after) = bytes.split_at_checked(n).ok_or(Error::CorruptState)?;
                    if n == 0 {
                        return Err(Error::CorruptState);
                    }
                    self.remaining = self.remaining.wrapping_sub(n as u64);
                    if self.remaining == 0 {
                        self.phase = if self.phase == P_BODY_CL { P_DONE } else { P_CHUNK_DATA_CR };
                    }
                    if self.skim != 0 {
                        self.body_len = self.body_len.saturating_add(n as u64);
                    } else {
                        self.body_run(q, run)?;
                    }
                    bytes = after;
                    continue;
                }
                P_NAME => {
                    let n = span(bytes, C_TCHAR);
                    if n > 0 {
                        self.name_run(bytes.get(..n).unwrap_or(&[]))?;
                    }
                    n
                }
                P_VALUE if self.hdr_id == H_OTHER || (self.hdr_id == H_CT && self.vstate == 2) => span(bytes, C_FIELD),
                P_STATUS if self.hpos >= STATUS_REASON => span(bytes, C_FIELD),
                _ => 0,
            };
            if n == 0 {
                self.byte(q, b)?;
                bytes = rest;
            } else {
                if self.phase != P_NAME {
                    self.line_len = self.line_len.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
                }
                if self.line_len > MAX_LINE {
                    return Err(Error::LineTooLong);
                }
                bytes = bytes.get(n..).unwrap_or(&[]);
            }
        }
        Ok(())
    }

    /// A run of header-name token bytes.
    fn name_run(&mut self, run: &[u8]) -> Result<(), Error> {
        self.line_len = self.line_len.saturating_add(u32::try_from(run.len()).unwrap_or(u32::MAX));
        if self.hdr_cand != 0 {
            let at = usize::from(self.hpos);
            for (i, name) in NAMES.iter().enumerate() {
                let i = u8::try_from(i).unwrap_or(H_OTHER);
                let same = name.get(at..at.saturating_add(run.len())).is_some_and(|w| w.eq_ignore_ascii_case(run));
                if !same {
                    self.hdr_cand &= !bit(i);
                }
            }
        }
        self.hpos = self.hpos.saturating_add(u16::try_from(run.len()).unwrap_or(u16::MAX));
        Ok(())
    }

    /// The stream ended: the message must be complete and the value found.
    pub fn finish(&mut self, q: &Query) -> Result<Output, Error> {
        self.sticky()?;
        if let Err(e) = q.validate() {
            return self.fail(e);
        }
        match self.finish_inner(q) {
            Ok(o) => Ok(o),
            Err(e) => self.fail(e),
        }
    }

    fn finish_inner(&mut self, q: &Query) -> Result<Output, Error> {
        if self.phase > P_DONE {
            return Err(Error::CorruptState);
        }
        if self.phase != P_DONE {
            return Err(Error::Truncated);
        }
        if q.extract_kind == EXTRACT_JSON || q.extract_kind == EXTRACT_EACH {
            // A query that took its value at its first occurrence parsed nothing after it.
            if self.skim == 0 {
                if self.jstate == J_NUM {
                    self.end_number()?;
                }
                if self.jstate != J_END {
                    return Err(Error::JsonIncomplete);
                }
            }
            if q.extract_kind == EXTRACT_EACH {
                if self.each != EACH_CLOSED {
                    return Err(Error::TargetNotFound);
                }
                self.out_type = TYPE_LIST;
            } else if self.found != 1 || self.capture != CAP_DONE || self.out_type != q.expected_type {
                return Err(Error::TargetNotFound);
            }
        } else {
            let end = u64::from(q.range_offset).saturating_add(u64::from(q.range_len));
            if self.body_len < end {
                return Err(Error::BodyTooShort);
            }
            self.out_type = TYPE_RAW;
            self.out_len = u8::try_from(q.range_len).map_err(|_| Error::InvalidQuery)?;
        }
        Ok(Output { date_unix: self.date_unix, body_len: self.body_len, kind: self.out_type, len: self.out_len, reserved: [0; 6], value: self.out })
    }

    // ---------------------------------------------------------------- HTTP

    fn line_byte(&mut self) -> Result<(), Error> {
        self.line_len = self.line_len.saturating_add(1);
        if self.line_len > MAX_LINE {
            return Err(Error::LineTooLong);
        }
        Ok(())
    }

    fn byte(&mut self, q: &Query, b: u8) -> Result<(), Error> {
        match self.phase {
            P_STATUS => self.status_byte(b),
            P_LINE_START => self.line_start(b),
            P_NAME => self.name_byte(b),
            P_VALUE_OWS | P_VALUE => self.value_byte(q, b),
            P_LINE_LF => {
                if b != b'\n' {
                    return Err(Error::BareCr);
                }
                self.phase = P_LINE_START;
                self.line_len = 0;
                Ok(())
            }
            P_HEAD_LF => {
                if b != b'\n' {
                    return Err(Error::BareCr);
                }
                self.end_of_head(q)
            }
            P_CHUNK_SIZE => self.chunk_size_byte(b),
            P_CHUNK_SIZE_LF => {
                if b != b'\n' {
                    return Err(Error::BadChunkSize);
                }
                if self.cl == 0 {
                    self.phase = P_LAST_CR;
                    return Ok(());
                }
                if self.body_len.saturating_add(self.cl) > u64::from(q.max_body) {
                    return Err(Error::BodyTooLarge);
                }
                self.remaining = self.cl;
                self.cl = 0;
                self.phase = P_CHUNK_DATA;
                Ok(())
            }
            P_CHUNK_DATA_CR => {
                if b != b'\r' {
                    return Err(Error::BadChunkTerminator);
                }
                self.phase = P_CHUNK_DATA_LF;
                Ok(())
            }
            P_CHUNK_DATA_LF => {
                if b != b'\n' {
                    return Err(Error::BadChunkTerminator);
                }
                self.phase = P_CHUNK_SIZE;
                self.hpos = 0;
                self.cl = 0;
                Ok(())
            }
            P_LAST_CR => {
                if b != b'\r' {
                    return Err(Error::Trailers);
                }
                self.phase = P_LAST_LF;
                Ok(())
            }
            P_LAST_LF => {
                if b != b'\n' {
                    return Err(Error::BadChunkTerminator);
                }
                self.phase = P_DONE;
                Ok(())
            }
            P_DONE => Err(Error::TrailingBytes),
            // Body data is consumed a run at a time in `feed_inner`.
            P_BODY_CL | P_CHUNK_DATA => Err(Error::CorruptState),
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
                let want = STATUS_PREFIX.get(usize::from(pos)).copied().unwrap_or(0);
                if b != want {
                    return Err(if (5..8).contains(&pos) { Error::BadVersion } else { Error::BadStatusLine });
                }
            }
            9..=11 => {
                if !b.is_ascii_digit() {
                    return Err(Error::BadStatusLine);
                }
                self.status = self.status.saturating_mul(10).saturating_add(u16::from(b.wrapping_sub(b'0')));
                if pos == 11 && self.status != 200 && !interim(self.status) {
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
                if !(is_ows(b) || matches!(b, 0x21..=0x7e)) {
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
            // An interim response's headers are not the response's: none is read, and a framing
            // header in one is refused.
            if interim(self.status) {
                if id == H_CL || id == H_TE {
                    return Err(Error::InterimFraming);
                }
                id = H_OTHER;
            }
            if id != H_OTHER {
                if self.seen_hdr & bit(id) != 0 {
                    return Err(match id {
                        H_CL => Error::DuplicateContentLength,
                        H_TE => Error::DuplicateTransferEncoding,
                        H_CE => Error::ContentEncoding,
                        H_CT => Error::DuplicateContentType,
                        _ => Error::DuplicateDate,
                    });
                }
                self.seen_hdr |= bit(id);
            }
            self.hdr_id = id;
            self.hpos = 0;
            self.vstate = 0;
            self.date_len = 0;
            self.phase = P_VALUE_OWS;
            return Ok(());
        }
        if !is_tchar(b) {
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

    fn value_byte(&mut self, q: &Query, b: u8) -> Result<(), Error> {
        if b == b'\n' {
            return Err(Error::BareLf);
        }
        if b == b'\r' {
            self.end_of_value(q)?;
            self.phase = P_LINE_LF;
            return Ok(());
        }
        self.line_byte()?;
        if !(is_ows(b) || matches!(b, 0x21..=0x7e)) {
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
                        // Larger than any max_body: refuse here, before it can overflow.
                        return Err(Error::BodyTooLarge);
                    }
                    self.vstate = 1;
                }
                (b' ' | b'\t', 1 | 2) => self.vstate = 2,
                _ => return Err(Error::BadContentLength),
            },
            H_TE => self.match_word(b, b"chunked", Error::BadTransferEncoding)?,
            H_CE => self.match_word(b, b"identity", Error::ContentEncoding)?,
            H_CT => {
                let ct = q.content_type();
                match self.vstate {
                    0 => match ct.get(usize::from(self.hpos)) {
                        Some(&c) => {
                            if !b.eq_ignore_ascii_case(&c) {
                                return Err(Error::ContentTypeMismatch);
                            }
                            self.hpos = self.hpos.saturating_add(1);
                        }
                        None => {
                            self.vstate = match b {
                                b';' => 2,
                                b' ' | b'\t' => 1,
                                _ => return Err(Error::ContentTypeMismatch),
                            }
                        }
                    },
                    1 => match b {
                        b';' => self.vstate = 2,
                        b' ' | b'\t' => {}
                        _ => return Err(Error::ContentTypeMismatch),
                    },
                    _ => {}
                }
            }
            H_DATE => {
                if let Some(slot) = self.date_buf.get_mut(usize::from(self.date_len)) {
                    *slot = b;
                    self.date_len = self.date_len.saturating_add(1);
                } else if !is_ows(b) {
                    return Err(Error::BadDate);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn match_word(&mut self, b: u8, word: &[u8], e: Error) -> Result<(), Error> {
        if self.vstate == 0 {
            if let Some(&c) = word.get(usize::from(self.hpos)) {
                if b.to_ascii_lowercase() != c {
                    return Err(e);
                }
                self.hpos = self.hpos.saturating_add(1);
                return Ok(());
            }
        }
        if is_ows(b) {
            self.vstate = 2;
            Ok(())
        } else {
            Err(e)
        }
    }

    fn end_of_value(&mut self, q: &Query) -> Result<(), Error> {
        match self.hdr_id {
            H_CL if self.vstate == 0 => Err(Error::BadContentLength),
            H_TE if usize::from(self.hpos) != 7 => Err(Error::BadTransferEncoding),
            H_CE if usize::from(self.hpos) != 8 => Err(Error::ContentEncoding),
            H_CT if self.vstate == 0 && usize::from(self.hpos) != q.content_type().len() => Err(Error::ContentTypeMismatch),
            H_DATE => {
                let s = self.date_buf.get(..usize::from(self.date_len)).unwrap_or(&[]);
                self.date_unix = parse_imf_fixdate(s).ok_or(Error::BadDate)?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn end_of_head(&mut self, q: &Query) -> Result<(), Error> {
        // An interim response ends here: the final response's status line comes next, read as
        // the first.
        if interim(self.status) {
            *self = Extractor::new();
            return Ok(());
        }
        let seen = |h: u8| self.seen_hdr & bit(h) != 0;
        if !seen(H_CT) {
            return Err(Error::MissingContentType);
        }
        if q.require_date != 0 && !seen(H_DATE) {
            return Err(Error::MissingDate);
        }
        match (seen(H_CL), seen(H_TE)) {
            (true, true) => Err(Error::ContentLengthAndTransferEncoding),
            (false, false) => Err(Error::CloseDelimited),
            (true, false) => {
                if self.cl > u64::from(q.max_body) {
                    return Err(Error::BodyTooLarge);
                }
                self.remaining = self.cl;
                self.phase = if self.cl == 0 { P_DONE } else { P_BODY_CL };
                Ok(())
            }
            (false, true) => {
                self.cl = 0;
                self.hpos = 0;
                self.phase = P_CHUNK_SIZE;
                Ok(())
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
                let d = hex_digit(b).ok_or(Error::BadChunkSize)?;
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

    /// A run of body bytes (all of them, or the rest of a chunk).
    fn body_run(&mut self, q: &Query, run: &[u8]) -> Result<(), Error> {
        let start = self.body_len;
        self.body_len = start.saturating_add(run.len() as u64);
        if q.extract_kind != EXTRACT_RANGE {
            return self.json_run(q, run);
        }
        let off = u64::from(q.range_offset);
        let end = off.saturating_add(u64::from(q.range_len));
        let (lo, hi) = (start.max(off), self.body_len.min(end));
        if lo < hi {
            // lo >= start, lo >= off and hi > lo, so the differences below are exact.
            let src = usize::try_from(lo.wrapping_sub(start)).ok().zip(usize::try_from(hi.wrapping_sub(start)).ok());
            let dst = usize::try_from(lo.wrapping_sub(off)).ok().zip(usize::try_from(hi.wrapping_sub(off)).ok());
            let (Some((s0, s1)), Some((d0, d1))) = (src, dst) else { return Err(Error::InvalidQuery) };
            let src = run.get(s0..s1).ok_or(Error::InvalidQuery)?;
            self.out.get_mut(d0..d1).ok_or(Error::InvalidQuery)?.copy_from_slice(src);
        }
        if q.whole == 0 && self.body_len >= end {
            self.skim = 1;
        }
        Ok(())
    }

    /// JSON over a run of body bytes: runs of string content, digits and whitespace in one step,
    /// every other byte through [`Extractor::json_byte`].
    fn json_run(&mut self, q: &Query, run: &[u8]) -> Result<(), Error> {
        let mut i = 0usize;
        while let Some(&b) = run.get(i) {
            let rest = run.get(i..).unwrap_or(&[]);
            let plain_str = self.jsub == S_NORMAL && self.hexn == 0 && self.utf8_need == 0 && self.surr == SU_NONE;
            let n = match self.jstate {
                J_STR if plain_str => {
                    let n = string_span(rest, true);
                    self.push_slice(rest.get(..n).unwrap_or(&[]))?;
                    n
                }
                J_KEY if plain_str => {
                    let n = string_span(rest, false);
                    if n > 0 && self.kflags & (K_CMP | K_MISMATCH) == K_CMP {
                        let seg = q.key(usize::from(self.depth.saturating_sub(1)));
                        let at = usize::from(self.key_pos);
                        if seg.get(at..at.saturating_add(n)) == rest.get(..n) {
                            self.key_pos = u8::try_from(at.saturating_add(n)).unwrap_or(u8::MAX);
                        } else {
                            self.kflags |= K_MISMATCH;
                        }
                    }
                    n
                }
                J_NUM if matches!(self.jsub, N_INT | N_FRAC | N_EXP) => {
                    let n = span(rest, C_DIGIT);
                    self.push_slice(rest.get(..n).unwrap_or(&[]))?;
                    n
                }
                J_VALUE | J_ARR_FIRST | J_OBJ_FIRST | J_OBJ_KEY | J_COLON | J_AFTER | J_END => span(rest, C_JWS),
                _ => 0,
            };
            if n == 0 {
                self.json_byte(q, b)?;
                i = i.wrapping_add(1);
                // A value completes only at a byte taken one at a time. Its first occurrence is
                // the answer unless the query reads the whole body: the rest is counted, not
                // parsed (the run's bytes are already in `body_len`).
                if q.whole == 0 && self.has_value(q) {
                    self.skim = 1;
                    return Ok(());
                }
            } else {
                i = i.wrapping_add(n);
            }
        }
        Ok(())
    }

    /// Whether the JSON target is complete: a scalar query's one value taken, a list query's array
    /// closed.
    fn has_value(&self, q: &Query) -> bool {
        if q.extract_kind == EXTRACT_EACH {
            self.each == EACH_CLOSED
        } else {
            self.found == 1 && self.capture == CAP_DONE
        }
    }

    // ---------------------------------------------------------------- JSON

    fn push_slice(&mut self, s: &[u8]) -> Result<(), Error> {
        if self.capture == CAP_ON {
            let at = usize::from(self.out_len);
            let end = at.saturating_add(s.len());
            self.out.get_mut(at..end).ok_or(Error::TargetTooLong)?.copy_from_slice(s);
            self.out_len = u8::try_from(end).map_err(|_| Error::TargetTooLong)?;
        }
        Ok(())
    }

    fn push(&mut self, b: u8) -> Result<(), Error> {
        if self.capture == CAP_ON {
            let slot = self.out.get_mut(usize::from(self.out_len)).ok_or(Error::TargetTooLong)?;
            *slot = b;
            self.out_len = self.out_len.saturating_add(1);
        }
        Ok(())
    }

    fn value_done(&mut self) {
        if self.capture == CAP_ON {
            if self.each == EACH_OPEN {
                // A list item ends: its length into its head, and the next element may capture.
                let len = self.out_len.wrapping_sub(self.item).wrapping_sub(1);
                if let Some(slot) = self.out.get_mut(usize::from(self.item)) {
                    *slot = len;
                }
                self.capture = 0;
            } else {
                self.capture = CAP_DONE;
            }
        }
        self.jstate = if self.depth == 0 { J_END } else { J_AFTER };
    }

    fn top_is_array(&self) -> bool {
        let shift = u32::from(self.depth.saturating_sub(1));
        self.nest.checked_shr(shift).unwrap_or(0) & 1 == 1
    }

    fn end_number(&mut self) -> Result<(), Error> {
        if !matches!(self.jsub, N_ZERO | N_INT | N_FRAC | N_EXP) {
            return Err(Error::JsonBadNumber);
        }
        self.value_done();
        Ok(())
    }

    /// Whether the value starting now is the one the path's first `depth` segments select.
    fn value_on_path(&mut self, q: &Query) -> bool {
        let matched = self.kflags & K_MATCH != 0;
        self.kflags &= !K_MATCH;
        if self.depth == 0 {
            return true;
        }
        if self.depth != self.pm || self.depth > q.nseg {
            return false;
        }
        let lvl = usize::from(self.depth.saturating_sub(1));
        if self.top_is_array() {
            let Some(&e) = self.elem.get(lvl) else { return false };
            match q.seg_kind.get(lvl) {
                Some(&SEG_INDEX) => q.seg_index.get(lvl) == Some(&e),
                Some(&SEG_EACH) => e >= q.range_offset && u64::from(e) < u64::from(q.range_offset).saturating_add(u64::from(q.range_len)),
                _ => false,
            }
        } else {
            matched
        }
    }

    fn begin_value(&mut self, q: &Query, b: u8) -> Result<(), Error> {
        let on_path = self.value_on_path(q);
        if on_path && self.depth == q.nseg {
            let ty = match b {
                b'"' => TYPE_STRING,
                b'-' | b'0'..=b'9' => TYPE_NUMBER,
                b't' | b'f' => TYPE_BOOL,
                b'n' => TYPE_NULL,
                b'{' | b'[' => return Err(Error::TargetNotScalar),
                _ => return Err(Error::JsonSyntax),
            };
            if ty != q.expected_type {
                return Err(Error::TargetTypeMismatch);
            }
            if self.each == EACH_OPEN {
                // A list item: `index u16 le, len u8`, then the value.
                let lvl = q.each_level().ok_or(Error::CorruptState)?;
                let ix = u16::try_from(self.elem.get(lvl).copied().ok_or(Error::CorruptState)?).map_err(|_| Error::InvalidQuery)?;
                let at = self.out_len;
                let [lo, hi] = ix.to_le_bytes();
                for (k, b) in [lo, hi, 0].into_iter().enumerate() {
                    *self.out.get_mut(usize::from(at).saturating_add(k)).ok_or(Error::TargetTooLong)? = b;
                }
                self.item = at.saturating_add(2);
                self.out_len = at.saturating_add(3);
                self.found = self.found.saturating_add(1);
            } else {
                self.found = self.found.saturating_add(1);
                if self.found > 1 {
                    return Err(Error::DuplicateTarget);
                }
                self.out_len = 0;
            }
            self.capture = CAP_ON;
            self.out_type = ty;
        }
        match b {
            b'{' | b'[' => {
                if self.depth >= MAX_DEPTH {
                    return Err(Error::JsonDepth);
                }
                let mask = 1u32.checked_shl(u32::from(self.depth)).unwrap_or(0);
                if b == b'[' {
                    self.nest |= mask;
                } else {
                    self.nest &= !mask;
                }
                self.depth = self.depth.saturating_add(1);
                if on_path {
                    self.pm = self.depth;
                    let lvl = self.depth.saturating_sub(1);
                    self.seen_key &= !bit(lvl);
                    if let Some(e) = self.elem.get_mut(usize::from(lvl)) {
                        *e = 0;
                    }
                    // A list query's array: the path reaches it once (keys on the path are unique).
                    if b == b'[' && q.each_level() == Some(usize::from(lvl)) {
                        self.each = EACH_OPEN;
                        self.out_len = LIST_HEAD;
                    }
                }
                self.jstate = if b == b'[' { J_ARR_FIRST } else { J_OBJ_FIRST };
            }
            b'"' => {
                self.start_string();
                self.jstate = J_STR;
            }
            b'-' | b'0'..=b'9' => {
                self.jsub = match b {
                    b'-' => N_MINUS,
                    b'0' => N_ZERO,
                    _ => N_INT,
                };
                self.jstate = J_NUM;
                self.push(b)?;
            }
            b't' | b'f' | b'n' => {
                self.lit = match b {
                    b't' => 0,
                    b'f' => 1,
                    _ => 2,
                };
                self.jsub = 1;
                self.jstate = J_LIT;
                self.push(b)?;
            }
            _ => return Err(Error::JsonSyntax),
        }
        Ok(())
    }

    fn start_string(&mut self) {
        self.jsub = S_NORMAL;
        self.hexn = 0;
        self.utf8_need = 0;
        self.surr = SU_NONE;
    }

    fn start_key(&mut self, q: &Query) {
        self.start_string();
        self.jstate = J_KEY;
        self.key_pos = 0;
        self.kflags = 0;
        if self.depth == self.pm && self.depth >= 1 {
            self.kflags |= K_ONPATH;
            let lvl = usize::from(self.depth.saturating_sub(1));
            if lvl < usize::from(q.nseg) && q.seg_kind.get(lvl) == Some(&SEG_KEY) {
                self.kflags |= K_CMP;
            }
        }
    }

    fn close(&mut self, q: &Query, array: bool) -> Result<(), Error> {
        if self.depth == 0 || self.top_is_array() != array {
            return Err(Error::JsonSyntax);
        }
        if self.depth == self.pm {
            let lvl = usize::from(self.depth.saturating_sub(1));
            if array && self.each == EACH_OPEN && q.each_level() == Some(lvl) {
                // The list's array ends: its element count heads the output, and must cover the range.
                let n = if self.jstate == J_ARR_FIRST { 0 } else { u64::from(self.elem.get(lvl).copied().unwrap_or(0)).saturating_add(1) };
                if n < u64::from(q.range_offset).saturating_add(u64::from(q.range_len)) {
                    return Err(Error::ListTooShort);
                }
                let count = u16::try_from(n).map_err(|_| Error::ListTooLong)?.to_le_bytes();
                self.out.get_mut(..2).ok_or(Error::CorruptState)?.copy_from_slice(&count);
                self.each = EACH_CLOSED;
            }
            self.pm = self.pm.saturating_sub(1);
        }
        self.depth = self.depth.saturating_sub(1);
        self.value_done();
        Ok(())
    }

    /// One byte of string content or its closing quote. `Ok(true)` at the closing quote.
    fn string_byte(&mut self, b: u8) -> Result<bool, Error> {
        if self.utf8_need > 0 {
            if b < self.utf8_lo || b > self.utf8_hi {
                return Err(Error::JsonBadUtf8);
            }
            self.utf8_need = self.utf8_need.saturating_sub(1);
            self.utf8_lo = 0x80;
            self.utf8_hi = 0xbf;
            return Ok(false);
        }
        if self.hexn > 0 {
            let d = hex_digit(b).ok_or(Error::JsonBadEscape)?;
            self.hex_val = self.hex_val.checked_shl(4).unwrap_or(0) | u16::from(d);
            self.hexn = self.hexn.saturating_sub(1);
            if self.hexn == 0 {
                let v = self.hex_val;
                let high = (0xd800..=0xdbff).contains(&v);
                let low = (0xdc00..=0xdfff).contains(&v);
                if self.surr == SU_IN_LOW {
                    if !low {
                        return Err(Error::JsonLoneSurrogate);
                    }
                    self.surr = SU_NONE;
                } else if high {
                    self.surr = SU_WANT_BACKSLASH;
                } else if low {
                    return Err(Error::JsonLoneSurrogate);
                }
            }
            return Ok(false);
        }
        if self.jsub == S_ESC {
            self.jsub = S_NORMAL;
            if self.surr == SU_WANT_U {
                if b != b'u' {
                    return Err(Error::JsonLoneSurrogate);
                }
                self.surr = SU_IN_LOW;
                self.hexn = 4;
                self.hex_val = 0;
                return Ok(false);
            }
            match b {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                b'u' => {
                    self.hexn = 4;
                    self.hex_val = 0;
                }
                _ => return Err(Error::JsonBadEscape),
            }
            return Ok(false);
        }
        if self.surr == SU_WANT_BACKSLASH {
            if b != b'\\' {
                return Err(Error::JsonLoneSurrogate);
            }
            self.surr = SU_WANT_U;
            self.jsub = S_ESC;
            return Ok(false);
        }
        let (need, lo, hi) = match b {
            b'"' => return Ok(true),
            b'\\' => {
                self.jsub = S_ESC;
                return Ok(false);
            }
            0x00..=0x1f => return Err(Error::JsonControlChar),
            0x20..=0x7f => return Ok(false),
            0xc2..=0xdf => (1, 0x80, 0xbf),
            0xe0 => (2, 0xa0, 0xbf),
            0xe1..=0xec | 0xee..=0xef => (2, 0x80, 0xbf),
            0xed => (2, 0x80, 0x9f),
            0xf0 => (3, 0x90, 0xbf),
            0xf1..=0xf3 => (3, 0x80, 0xbf),
            0xf4 => (3, 0x80, 0x8f),
            _ => return Err(Error::JsonBadUtf8),
        };
        self.utf8_need = need;
        self.utf8_lo = lo;
        self.utf8_hi = hi;
        Ok(false)
    }

    fn json_byte(&mut self, q: &Query, b: u8) -> Result<(), Error> {
        if self.jstate == J_NUM {
            let next = match (self.jsub, b) {
                (N_MINUS, b'0') => Some(N_ZERO),
                (N_MINUS, b'1'..=b'9') => Some(N_INT),
                (N_INT, b'0'..=b'9') => Some(N_INT),
                (N_ZERO | N_INT, b'.') => Some(N_DOT),
                (N_ZERO | N_INT | N_FRAC, b'e' | b'E') => Some(N_E),
                (N_DOT | N_FRAC, b'0'..=b'9') => Some(N_FRAC),
                (N_E, b'+' | b'-') => Some(N_ESIGN),
                (N_E | N_ESIGN | N_EXP, b'0'..=b'9') => Some(N_EXP),
                (N_ZERO, b'0'..=b'9') => return Err(Error::JsonBadNumber),
                _ => None,
            };
            if let Some(n) = next {
                self.jsub = n;
                return self.push(b);
            }
            self.end_number()?;
        }
        match self.jstate {
            J_VALUE | J_ARR_FIRST | J_OBJ_FIRST | J_OBJ_KEY | J_COLON | J_AFTER | J_END if is_json_ws(b) => Ok(()),
            J_VALUE => self.begin_value(q, b),
            J_ARR_FIRST => {
                if b == b']' {
                    self.close(q, true)
                } else {
                    self.begin_value(q, b)
                }
            }
            J_OBJ_FIRST | J_OBJ_KEY => match b {
                b'}' if self.jstate == J_OBJ_FIRST => self.close(q, false),
                b'"' => {
                    self.start_key(q);
                    Ok(())
                }
                _ => Err(Error::JsonSyntax),
            },
            J_KEY => {
                let closed = self.string_byte(b)?;
                if self.jsub == S_ESC && self.kflags & K_ONPATH != 0 {
                    return Err(Error::EscapedKeyOnPath);
                }
                if closed {
                    let lvl = self.depth.saturating_sub(1);
                    let seg = q.key(usize::from(lvl));
                    if self.kflags & (K_CMP | K_MISMATCH) == K_CMP && usize::from(self.key_pos) == seg.len() {
                        if self.seen_key & bit(lvl) != 0 {
                            return Err(Error::DuplicateKeyOnPath);
                        }
                        self.seen_key |= bit(lvl);
                        self.kflags |= K_MATCH;
                    }
                    self.jstate = J_COLON;
                } else if self.kflags & (K_CMP | K_MISMATCH) == K_CMP {
                    let seg = q.key(usize::from(self.depth.saturating_sub(1)));
                    if seg.get(usize::from(self.key_pos)) == Some(&b) {
                        self.key_pos = self.key_pos.saturating_add(1);
                    } else {
                        self.kflags |= K_MISMATCH;
                    }
                }
                Ok(())
            }
            J_COLON => {
                if b != b':' {
                    return Err(Error::JsonSyntax);
                }
                self.jstate = J_VALUE;
                Ok(())
            }
            J_AFTER => match b {
                b',' => {
                    if self.top_is_array() {
                        if self.depth == self.pm {
                            if let Some(e) = self.elem.get_mut(usize::from(self.depth.saturating_sub(1))) {
                                *e = e.saturating_add(1);
                            }
                        }
                        self.jstate = J_VALUE;
                    } else {
                        self.jstate = J_OBJ_KEY;
                    }
                    Ok(())
                }
                b']' => self.close(q, true),
                b'}' => self.close(q, false),
                _ => Err(Error::JsonSyntax),
            },
            J_END => Err(Error::JsonSyntax),
            J_STR => {
                if self.string_byte(b)? {
                    self.value_done();
                    Ok(())
                } else {
                    self.push(b)
                }
            }
            J_LIT => {
                let word = LITS.get(usize::from(self.lit)).copied().unwrap_or(b"");
                if word.get(usize::from(self.jsub)) != Some(&b) {
                    return Err(Error::JsonBadLiteral);
                }
                self.push(b)?;
                self.jsub = self.jsub.saturating_add(1);
                if usize::from(self.jsub) == word.len() {
                    self.value_done();
                }
                Ok(())
            }
            _ => Err(Error::CorruptState),
        }
    }
}
