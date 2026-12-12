//! What the consumer program asks of a response: stored in its request account, never chosen by
//! the submitter.

use crate::{Error, MAX_CTYPE, MAX_PATH, MAX_SEGS, MAX_VALUE};

/// Extract `body[range_offset .. range_offset + range_len]` of the de-chunked body, unparsed.
pub const EXTRACT_RANGE: u8 = 0;
/// Extract the scalar a JSON pointer selects; the body must be exactly one valid JSON value.
pub const EXTRACT_JSON: u8 = 1;
/// A list query: one path segment is [`SEG_EACH`], over the elements `range_offset ..
/// range_offset + range_len` of an array; the rest of the path is followed from each of them. The
/// output ([`TYPE_LIST`]) is the array's element count, then every element in range whose target is
/// present (`index u16 le, len u8, value`). An element where the path selects nothing adds nothing:
/// the response says, authenticated, that it has no target. A target of another type, a target that
/// is a container, or an array shorter than the range is refused. The body must be exactly one
/// valid JSON value, under every rule of [`EXTRACT_JSON`].
pub const EXTRACT_EACH: u8 = 2;

/// [`Query::whole`]: read the whole body before the value counts. A JSON query's value then counts
/// only if the body is exactly one valid JSON value in which the path selects it once (a second
/// occurrence is [`crate::Error::DuplicateTarget`] or [`crate::Error::DuplicateKeyOnPath`]); without
/// it the value counts at its first occurrence, and nothing after it is parsed (the framing still
/// is: the message must end where its `Content-Length` or its last chunk says, within `max_body`).
/// A byte range reads the same either way.
pub const WHOLE: u8 = 1;

/// Output kind of a byte-range extraction.
pub const TYPE_RAW: u8 = 0;
/// A JSON string; the value is the raw bytes between the quotes, escapes left as written.
pub const TYPE_STRING: u8 = 1;
/// A JSON number; the value is the token exactly as written.
pub const TYPE_NUMBER: u8 = 2;
/// `true` or `false`; the value is the literal.
pub const TYPE_BOOL: u8 = 3;
/// `null`.
pub const TYPE_NULL: u8 = 4;
/// The output kind of a list query ([`EXTRACT_EACH`]); never an expected type.
pub const TYPE_LIST: u8 = 5;

/// A path segment that names an object member by its exact (unescaped, escape-free) key bytes.
pub const SEG_KEY: u8 = 0;
/// A path segment that selects an array element by its zero-based position.
pub const SEG_INDEX: u8 = 1;
/// A list query's segment ([`EXTRACT_EACH`]): every element of an array in the query's range.
pub const SEG_EACH: u8 = 2;

/// One JSON pointer segment. Segments are typed: a key matches only an object member, an index
/// only an array element (so `/0` never selects the member `"0"` of an object, unlike RFC 6901).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg<'a> {
    Key(&'a [u8]),
    Index(u32),
    /// Every element of the query's range ([`EXTRACT_EACH`] only).
    Each,
}

/// The query, `#[repr(C)]` with no padding and only integer fields: every bit pattern is a value
/// (whether it is a *valid* query is [`Query::validate`]). Byte layout, little-endian, as
/// [`Query::encode`] writes it:
///
/// | offset | size | field |
/// |---|---|---|
/// | 0 | 4 | `max_body` |
/// | 4 | 4 | `range_offset` |
/// | 8 | 24 | `seg_index[6]` |
/// | 32 | 2 | `range_len` |
/// | 34 | 1 | `extract_kind` |
/// | 35 | 1 | `expected_type` |
/// | 36 | 1 | `require_date` |
/// | 37 | 1 | `ctype_len` |
/// | 38 | 1 | `nseg` |
/// | 39 | 1 | `whole` (0 or [`WHOLE`]) |
/// | 40 | 6 | `seg_kind[6]` |
/// | 46 | 6 | `seg_end[6]` (end offset of each key in `path`) |
/// | 52 | 48 | `ctype` |
/// | 100 | 96 | `path` (key segments' bytes, concatenated) |
///
/// Every unused byte must be zero, so a query has exactly one encoding.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Query {
    pub max_body: u32,
    pub range_offset: u32,
    pub seg_index: [u32; MAX_SEGS],
    pub range_len: u16,
    pub extract_kind: u8,
    pub expected_type: u8,
    pub require_date: u8,
    pub ctype_len: u8,
    pub nseg: u8,
    /// [`WHOLE`]: the response's body is read to its end before the value counts. 0 (every query
    /// a builder here makes): the value counts at its first occurrence, the rest of the body
    /// counted but not parsed ([`crate::Extractor::skimming`]).
    pub whole: u8,
    pub seg_kind: [u8; MAX_SEGS],
    pub seg_end: [u8; MAX_SEGS],
    pub ctype: [u8; MAX_CTYPE],
    pub path: [u8; MAX_PATH],
}

const _: () = assert!(core::mem::size_of::<Query>() == Query::SIZE);
const _: () = assert!(core::mem::size_of::<Query>() == 4 + 4 + 24 + 2 + 6 + 6 + 6 + 48 + 96);

/// Whether any byte is nonzero: an OR over all of them, no branch per byte.
fn any_nonzero(s: &[u8]) -> bool {
    s.iter().fold(0u8, |a, &b| a | b) != 0
}

const fn is_vchar(b: u8) -> bool {
    matches!(b, 0x21..=0x7e)
}

impl Query {
    pub const SIZE: usize = 196;

    const fn zero() -> Query {
        Query {
            max_body: 0,
            range_offset: 0,
            seg_index: [0; MAX_SEGS],
            range_len: 0,
            extract_kind: 0,
            expected_type: 0,
            require_date: 0,
            ctype_len: 0,
            nseg: 0,
            whole: 0,
            seg_kind: [0; MAX_SEGS],
            seg_end: [0; MAX_SEGS],
            ctype: [0; MAX_CTYPE],
            path: [0; MAX_PATH],
        }
    }

    fn with_head(content_type: &[u8], max_body: u32, require_date: bool) -> Result<Query, Error> {
        let mut q = Query::zero();
        q.max_body = max_body;
        q.require_date = u8::from(require_date);
        let n = content_type.len();
        q.ctype.get_mut(..n).ok_or(Error::InvalidQuery)?.copy_from_slice(content_type);
        q.ctype_len = u8::try_from(n).map_err(|_| Error::InvalidQuery)?;
        Ok(q)
    }

    /// A JSON-pointer query. An empty `path` selects the root value (which must then be a scalar).
    pub fn json(content_type: &[u8], path: &[Seg<'_>], expected_type: u8, max_body: u32, require_date: bool) -> Result<Query, Error> {
        let mut q = Query::with_head(content_type, max_body, require_date)?;
        q.extract_kind = EXTRACT_JSON;
        q.put_path(path, expected_type)?;
        q.validate()?;
        Ok(q)
    }

    /// A list query ([`EXTRACT_EACH`]): `path` holds exactly one [`Seg::Each`], over the `count`
    /// elements from `first`; each element's target is of `expected_type`.
    #[allow(clippy::too_many_arguments)]
    pub fn each(
        content_type: &[u8],
        path: &[Seg<'_>],
        first: u32,
        count: u16,
        expected_type: u8,
        max_body: u32,
        require_date: bool,
    ) -> Result<Query, Error> {
        let mut q = Query::with_head(content_type, max_body, require_date)?;
        q.extract_kind = EXTRACT_EACH;
        q.range_offset = first;
        q.range_len = count;
        q.put_path(path, expected_type)?;
        q.validate()?;
        Ok(q)
    }

    fn put_path(&mut self, path: &[Seg<'_>], expected_type: u8) -> Result<(), Error> {
        let q = self;
        q.expected_type = expected_type;
        if path.len() > MAX_SEGS {
            return Err(Error::InvalidQuery);
        }
        let mut end = 0usize;
        for (i, seg) in path.iter().enumerate() {
            match *seg {
                Seg::Key(k) => {
                    let new_end = end.checked_add(k.len()).ok_or(Error::InvalidQuery)?;
                    q.path.get_mut(end..new_end).ok_or(Error::InvalidQuery)?.copy_from_slice(k);
                    end = new_end;
                    *q.seg_kind.get_mut(i).ok_or(Error::InvalidQuery)? = SEG_KEY;
                }
                Seg::Index(ix) => {
                    *q.seg_kind.get_mut(i).ok_or(Error::InvalidQuery)? = SEG_INDEX;
                    *q.seg_index.get_mut(i).ok_or(Error::InvalidQuery)? = ix;
                }
                Seg::Each => *q.seg_kind.get_mut(i).ok_or(Error::InvalidQuery)? = SEG_EACH,
            }
            *q.seg_end.get_mut(i).ok_or(Error::InvalidQuery)? = u8::try_from(end).map_err(|_| Error::InvalidQuery)?;
        }
        q.nseg = u8::try_from(path.len()).map_err(|_| Error::InvalidQuery)?;
        Ok(())
    }

    /// The level of a list query's [`SEG_EACH`] segment (`None` for any other query).
    pub fn each_level(&self) -> Option<usize> {
        if self.extract_kind != EXTRACT_EACH {
            return None;
        }
        self.seg_kind.iter().take(usize::from(self.nseg)).position(|&k| k == SEG_EACH)
    }

    /// A byte-range query: `len` (1..=128) bytes at `offset` of the de-chunked body.
    pub fn byte_range(content_type: &[u8], offset: u32, len: u16, max_body: u32, require_date: bool) -> Result<Query, Error> {
        let mut q = Query::with_head(content_type, max_body, require_date)?;
        q.extract_kind = EXTRACT_RANGE;
        q.range_offset = offset;
        q.range_len = len;
        q.validate()?;
        Ok(q)
    }

    /// The same query, read to the end of the body before its value counts ([`WHOLE`]).
    #[must_use]
    pub const fn read_whole(mut self) -> Query {
        self.whole = WHOLE;
        self
    }

    /// The required media type prefix.
    pub fn content_type(&self) -> &[u8] {
        self.ctype.get(..usize::from(self.ctype_len)).unwrap_or(&[])
    }

    fn key_start(&self, i: usize) -> usize {
        match i.checked_sub(1) {
            None => 0,
            Some(p) => usize::from(self.seg_end.get(p).copied().unwrap_or(0)),
        }
    }

    /// Bytes of key segment `i` (empty for an index segment or out of range).
    pub(crate) fn key(&self, i: usize) -> &[u8] {
        let start = self.key_start(i);
        let end = usize::from(self.seg_end.get(i).copied().unwrap_or(0));
        self.path.get(start..end).unwrap_or(&[])
    }

    /// Segment `i` of the path, if `i < nseg`.
    pub fn segment(&self, i: usize) -> Option<Seg<'_>> {
        if i >= usize::from(self.nseg) {
            return None;
        }
        match *self.seg_kind.get(i)? {
            SEG_KEY => Some(Seg::Key(self.key(i))),
            SEG_INDEX => Some(Seg::Index(*self.seg_index.get(i)?)),
            SEG_EACH => Some(Seg::Each),
            _ => None,
        }
    }

    /// Whether the query is well formed and canonical (every unused byte zero).
    pub fn validate(&self) -> Result<(), Error> {
        let bad = Err(Error::InvalidQuery);
        let ctl = usize::from(self.ctype_len);
        if self.whole > WHOLE || self.require_date > 1 || ctl == 0 || ctl > MAX_CTYPE {
            return bad;
        }
        let (used, unused) = self.ctype.split_at_checked(ctl).ok_or(Error::InvalidQuery)?;
        if used.iter().any(|&b| !is_vchar(b) || b == b';') || any_nonzero(unused) {
            return bad;
        }
        match self.extract_kind {
            EXTRACT_RANGE => {
                let len_ok = self.range_len >= 1 && usize::from(self.range_len) <= MAX_VALUE;
                let rest_zero = self.expected_type == 0
                    && self.nseg == 0
                    && self.seg_index == [0; MAX_SEGS]
                    && self.seg_kind == [0; MAX_SEGS]
                    && self.seg_end == [0; MAX_SEGS]
                    && !any_nonzero(&self.path);
                if !len_ok || !rest_zero {
                    return bad;
                }
            }
            EXTRACT_JSON | EXTRACT_EACH => {
                let n = usize::from(self.nseg);
                let list = self.extract_kind == EXTRACT_EACH;
                // A list query's range: at least one element, every index a u16 (the output's).
                let range_ok = if list {
                    self.range_len >= 1 && u64::from(self.range_offset).saturating_add(u64::from(self.range_len)) <= 1 << 16
                } else {
                    self.range_offset == 0 && self.range_len == 0
                };
                if !range_ok || !(TYPE_STRING..=TYPE_NULL).contains(&self.expected_type) || n > MAX_SEGS {
                    return bad;
                }
                let mut each = 0usize;
                let mut end = 0usize;
                for i in 0..MAX_SEGS {
                    let kind = self.seg_kind.get(i).copied().unwrap_or(0xff);
                    let ix = self.seg_index.get(i).copied().unwrap_or(1);
                    let e = usize::from(self.seg_end.get(i).copied().unwrap_or(0xff));
                    if i >= n {
                        if kind != 0 || ix != 0 || e != 0 {
                            return bad;
                        }
                        continue;
                    }
                    match kind {
                        SEG_KEY => {
                            if ix != 0 || e < end || e > MAX_PATH {
                                return bad;
                            }
                            let key = self.path.get(end..e).unwrap_or(&[]);
                            if key.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\') {
                                return bad;
                            }
                        }
                        SEG_INDEX => {
                            if e != end {
                                return bad;
                            }
                        }
                        SEG_EACH if list => {
                            if e != end || ix != 0 {
                                return bad;
                            }
                            each = each.saturating_add(1);
                        }
                        _ => return bad,
                    }
                    end = e;
                }
                // A list query has exactly one SEG_EACH; a scalar query none (refused above).
                if self.path.get(end..).is_none_or(any_nonzero) || (list && each != 1) {
                    return bad;
                }
            }
            _ => return bad,
        }
        Ok(())
    }

    /// The canonical little-endian encoding (layout in the type's documentation).
    pub fn encode(&self) -> [u8; Query::SIZE] {
        let mut out = [0u8; Query::SIZE];
        let mut w = Writer { out: &mut out, at: 0 };
        w.put(&self.max_body.to_le_bytes());
        w.put(&self.range_offset.to_le_bytes());
        for ix in self.seg_index {
            w.put(&ix.to_le_bytes());
        }
        w.put(&self.range_len.to_le_bytes());
        w.put(&[self.extract_kind, self.expected_type, self.require_date, self.ctype_len, self.nseg, self.whole]);
        w.put(&self.seg_kind);
        w.put(&self.seg_end);
        w.put(&self.ctype);
        w.put(&self.path);
        out
    }

    /// Decode exactly [`Query::SIZE`] bytes and [`validate`](Query::validate) the result.
    pub fn decode(bytes: &[u8]) -> Result<Query, Error> {
        if bytes.len() != Query::SIZE {
            return Err(Error::InvalidQuery);
        }
        let mut r = Reader { inp: bytes, at: 0 };
        let mut q = Query::zero();
        q.max_body = u32::from_le_bytes(r.take());
        q.range_offset = u32::from_le_bytes(r.take());
        for ix in q.seg_index.iter_mut() {
            *ix = u32::from_le_bytes(r.take());
        }
        q.range_len = u16::from_le_bytes(r.take());
        let [a, b, c, d, e, f] = r.take::<6>();
        (q.extract_kind, q.expected_type, q.require_date, q.ctype_len, q.nseg, q.whole) = (a, b, c, d, e, f);
        q.seg_kind = r.take();
        q.seg_end = r.take();
        q.ctype = r.take();
        q.path = r.take();
        q.validate()?;
        Ok(q)
    }
}

struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn put(&mut self, b: &[u8]) {
        let end = self.at.saturating_add(b.len());
        if let Some(dst) = self.out.get_mut(self.at..end) {
            dst.copy_from_slice(b);
        }
        self.at = end;
    }
}

struct Reader<'a> {
    inp: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        let end = self.at.saturating_add(N);
        if let Some(src) = self.inp.get(self.at..end) {
            a.copy_from_slice(src);
        }
        self.at = end;
        a
    }
}
