//! What the consumer program asks of a response: stored in its request account, never chosen by
//! the submitter.

use crate::{Error, MAX_CTYPE, MAX_PATH, MAX_SEGS, MAX_VALUE};

/// Extract `body[range_offset .. range_offset + range_len]` of the de-chunked body, unparsed.
pub const EXTRACT_RANGE: u8 = 0;
/// Extract the scalar a JSON pointer selects; the body must be exactly one valid JSON value.
pub const EXTRACT_JSON: u8 = 1;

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

/// A path segment that names an object member by its exact (unescaped, escape-free) key bytes.
pub const SEG_KEY: u8 = 0;
/// A path segment that selects an array element by its zero-based position.
pub const SEG_INDEX: u8 = 1;

/// One JSON pointer segment. Segments are typed: a key matches only an object member, an index
/// only an array element (so `/0` never selects the member `"0"` of an object, unlike RFC 6901).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg<'a> {
    Key(&'a [u8]),
    Index(u32),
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
/// | 39 | 1 | `reserved` (0) |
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
    pub reserved: u8,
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
            reserved: 0,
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
            }
            *q.seg_end.get_mut(i).ok_or(Error::InvalidQuery)? = u8::try_from(end).map_err(|_| Error::InvalidQuery)?;
        }
        q.nseg = u8::try_from(path.len()).map_err(|_| Error::InvalidQuery)?;
        q.validate()?;
        Ok(q)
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
            _ => None,
        }
    }

    /// Whether the query is well formed and canonical (every unused byte zero).
    pub fn validate(&self) -> Result<(), Error> {
        let bad = Err(Error::InvalidQuery);
        let ctl = usize::from(self.ctype_len);
        if self.reserved != 0 || self.require_date > 1 || ctl == 0 || ctl > MAX_CTYPE {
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
            EXTRACT_JSON => {
                let n = usize::from(self.nseg);
                if self.range_offset != 0 || self.range_len != 0 || !(TYPE_STRING..=TYPE_NULL).contains(&self.expected_type) || n > MAX_SEGS {
                    return bad;
                }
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
                        _ => return bad,
                    }
                    end = e;
                }
                if self.path.get(end..).is_none_or(any_nonzero) {
                    return bad;
                }
            }
            _ => return bad,
        }
        Ok(())
    }

    /// Whether `self` and `other` select two members of the **same JSON object**: both JSON
    /// queries of the same content type whose paths are equal but for the last segment, which is a
    /// key in both and differs (`/account/balance` and `/account/owner`). The extractor refuses a
    /// key seen twice on a path (`DuplicateKeyOnPath`), so in one response such a pair reads one
    /// object, not two. A fact's subject query must be this to its value query
    /// (`pqtlsn_sol_wire::fact`, [`Query::serves_fact`]).
    pub fn same_object(&self, other: &Query) -> bool {
        let n = usize::from(self.nseg);
        let Some(last) = n.checked_sub(1) else { return false };
        let both_json = self.extract_kind == EXTRACT_JSON && other.extract_kind == EXTRACT_JSON;
        let prefix_equal = (0..last).all(|i| self.segment(i) == other.segment(i));
        let last_keys_differ = matches!((self.segment(last), other.segment(last)), (Some(Seg::Key(a)), Some(Seg::Key(b))) if a != b);
        both_json && self.nseg == other.nseg && self.content_type() == other.content_type() && prefix_equal && last_keys_differ
    }

    /// Whether `self`, as a fact's value query, and `subject`, its subject query if the fact has
    /// one, are queries the fact protocol can serve: `self` a JSON query of `value_type` (the
    /// type the predicate reads, `pqtlsn_sol_wire::fact::FactPolicy::value_type`), `subject` a
    /// member of the same object ([`Query::same_object`]). The seat refuses any other after the
    /// session, so `CreateRequest` and the stock client refuse them before anything is funded.
    pub fn serves_fact(&self, subject: Option<&Query>, value_type: u8) -> bool {
        self.extract_kind == EXTRACT_JSON && self.expected_type == value_type && subject.is_none_or(|s| self.same_object(s))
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
        w.put(&[self.extract_kind, self.expected_type, self.require_date, self.ctype_len, self.nseg, self.reserved]);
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
        (q.extract_kind, q.expected_type, q.require_date, q.ctype_len, q.nseg, q.reserved) = (a, b, c, d, e, f);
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
