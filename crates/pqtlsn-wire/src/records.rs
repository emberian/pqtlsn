//! The commitment to one direction's TLS 1.3 records.
//!
//! A protected record is `header (5) || ciphertext || tag (16)`; the header is the AEAD's
//! additional data and its length field covers ciphertext and tag. Record `i` (its sequence
//! number) contributes a tree over
//!
//! * the header-and-tag leaf `Keccak-256("pqtlsn/rhdr" || i || header || tag)`, then
//! * one leaf per 64-byte ciphertext chunk `j` (the last may be shorter),
//!   `Keccak-256("pqtlsn/chunk" || i || j || chunk)`,
//!
//! (`i`, `j` 4 bytes LE). Chunk `j` is exactly ChaCha20 keystream block `j + 1` (block 0 keys
//! Poly1305), or AES-GCM counter blocks `4j + 2 ..= 4j + 5`, so one chunk opens on its own with a
//! Merkle path. The direction's root is the [`crate::merkle`] tree over the record roots in sequence
//! order, and the commitment is
//! `Keccak-256(domain || sid || n_records (4, LE) || root)` with domain [`RESPONSE_DOMAIN`] or
//! [`REQUEST_DOMAIN`]. `n_records` fixes which record is last, so a stream cut short does not match.
//!
//! [`RecordStream`] builds it leaf by leaf from record 0, as the program does across transactions;
//! [`commitment`] is the same over whole records, as the seats and the prover compute it.

use crate::merkle::Frontier;
use crate::Keccak;

/// Domain of the response records' commitment.
pub const RESPONSE_DOMAIN: &[u8] = b"pqtlsn/resp/v1";
/// Domain of the request records' commitment.
pub const REQUEST_DOMAIN: &[u8] = b"pqtlsn/req/v1";
/// Domain of a record's header-and-tag leaf.
pub const HEADER_DOMAIN: &[u8] = b"pqtlsn/rhdr";
/// Domain of a ciphertext chunk leaf.
pub const CHUNK_DOMAIN: &[u8] = b"pqtlsn/chunk";
/// Bytes of ciphertext per chunk leaf.
pub const CHUNK: usize = 64;
/// AEAD tag length of every TLS 1.3 suite.
pub const TAG: usize = 16;
/// Largest protected record payload (ciphertext and tag), RFC 8446 §5.2.
pub const MAX_PAYLOAD: usize = (1 << 14) + 256;
/// Most plaintext bytes of one request record made inside the computation: a TLS record's `2^14`
/// less its content-type byte. A seat's default `max_request_len`, and what a pool request's template
/// carries (its one joint record).
pub const MAX_REQUEST_RECORD: usize = (1 << 14) - 1;

/// The most requests one session sends, each its own request record (`pqtlsn_tls::request`).
pub const MAX_REQUESTS: usize = 32;

/// Where a response's records stand against a declared limit ([`over_limit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// Every record is within both limits.
    Within,
    /// Records `0..at` are within both limits, records `0..=at` are not, and record `at` is the
    /// last: the stream an honest prover commits when the server sends more than the limit.
    Crossed { at: u32 },
    /// Records follow the one that crossed a limit: never committable.
    Past,
}

/// [`Over`] of records of framed lengths `lens` (each `5 + payload`, the tag included, as a
/// buffer holds it) against at most `max_records` records and `max_bytes` bytes. The one function
/// the prover's read, its commit rule, the seat and the program judge a limit by.
#[must_use]
pub fn over_limit(lens: impl IntoIterator<Item = usize>, max_records: u32, max_bytes: u32) -> Over {
    let (mut count, mut bytes) = (0u64, 0u64);
    let mut crossed: Option<u32> = None;
    for len in lens {
        if crossed.is_some() {
            return Over::Past;
        }
        count += 1;
        bytes = bytes.saturating_add(len as u64);
        if count > u64::from(max_records) || bytes > u64::from(max_bytes) {
            crossed = Some(u32::try_from(count - 1).unwrap_or(u32::MAX));
        }
    }
    crossed.map_or(Over::Within, |at| Over::Crossed { at })
}

/// The most bytes of response records (framed, as a buffer holds them) a prover can commit under
/// a declared byte limit of `max_bytes`: every record within it and the one that crosses it
/// ([`over_limit`]), at most `5 + MAX_PAYLOAD` bytes. The one basis the response's fee is priced on
/// (`pqtlsn_sol_wire::fees`), the relay is sized by and the seat books
/// (`pqtlsn_mpc::session::response_ceiling`, which adds each record's four-byte relay framing).
#[must_use]
pub const fn committed_ceiling(max_bytes: u32) -> u64 {
    max_bytes as u64 + (5 + MAX_PAYLOAD) as u64
}

/// Inner plaintext bytes, record by record, of the response one request is expected to get: a
/// `NewSessionTicket` (up to 256 bytes), the HTTP answer in one record of up to 4 KiB, and
/// `close_notify`, which is what a server sends for a small API answer. A checked session's
/// preprocessing is made for one per request (`pqtlsn_mpc::respcheck`), a seat books memory per
/// record beyond them (`pqtlsn_mpc::daemon::session_memory`), and the fee's model measured its
/// baseline session on it (`pqtlsn_sol_wire::fees::EXPECTED_KIB`). What a request declares when its
/// client measured nothing of its server is larger (`pqtlsn_sol_wire::account::request::default_limits`).
pub const EXPECTED_RESPONSE: [usize; 3] = [256, 4096, 3];

/// [`EXPECTED_RESPONSE`] framed as a buffer holds it (each record `5 + inner + TAG`): 4,418 bytes.
pub const EXPECTED_RESPONSE_BYTES: usize = {
    let mut sum = 0;
    let mut i = 0;
    while i < EXPECTED_RESPONSE.len() {
        sum += 5 + EXPECTED_RESPONSE[i] + TAG;
        i += 1;
    }
    sum
};

/// Frontier depth of one record's tree: at most `1 + ceil(16,640 / 64) = 261` leaves.
pub const RECORD_DEPTH: usize = 10;
/// Frontier depth of the tree over records: fewer than `2^16` records per direction.
pub const RECORDS_DEPTH: usize = 16;

/// The records a sealed response buffer holds (design D11): every header `17 03 03` with a length
/// [`split`] accepts, the records tiling the buffer exactly. `None` otherwise, or for an empty
/// buffer: a record the program would refuse to open cannot be sealed.
#[must_use]
pub fn tile(buf: &[u8]) -> Option<u32> {
    let (mut at, mut n) = (0usize, 0u32);
    while at < buf.len() {
        let h = buf.get(at..at + 5)?;
        if h[..3] != [0x17, 0x03, 0x03] {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
        split(buf.get(at..at + 5 + len)?)?;
        at += 5 + len;
        n = n.checked_add(1)?;
    }
    (n > 0).then_some(n)
}

/// `Keccak-256` of the records as the wire carried them, concatenated: the response commitment `R`
/// the program fixes at `Seal` over the uploaded buffer.
#[must_use]
pub fn buffer_commitment<H: Keccak>(h: &H, records: &[&[u8]]) -> [u8; 32] {
    h.hashv(records)
}

/// A protected record split into header, ciphertext and tag; `None` unless the header's length is
/// the rest of the record, within RFC 8446's limit, with at least one ciphertext byte (the inner
/// content type is always encrypted).
#[must_use]
pub fn split(record: &[u8]) -> Option<([u8; 5], &[u8], [u8; TAG])> {
    let header: [u8; 5] = record.get(..5)?.try_into().ok()?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if len != record.len() - 5 || len > MAX_PAYLOAD || len <= TAG {
        return None;
    }
    let tag = record[record.len() - TAG..].try_into().ok()?;
    Some((header, &record[5..record.len() - TAG], tag))
}

#[must_use]
pub fn header_leaf<H: Keccak>(h: &H, i: u32, header: &[u8; 5], tag: &[u8; TAG]) -> [u8; 32] {
    h.hashv(&[HEADER_DOMAIN, &i.to_le_bytes(), header, tag])
}

#[must_use]
pub fn chunk_leaf<H: Keccak>(h: &H, i: u32, j: u32, chunk: &[u8]) -> [u8; 32] {
    h.hashv(&[CHUNK_DOMAIN, &i.to_le_bytes(), &j.to_le_bytes(), chunk])
}

/// Why a stream was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// A record header with a wrong content type, version or length.
    BadHeader,
    /// A record began while another was still open, or a chunk came with none open.
    OutOfOrder,
    /// A chunk of the wrong length: every chunk is 64 bytes but a record's last.
    ChunkLength,
    /// More records than the tree holds.
    TooMany,
}

/// The commitment built from record 0 onwards, one leaf at a time. Its state is fixed-size, so an
/// account can hold it between transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C)]
pub struct RecordStream {
    records: Frontier<RECORDS_DEPTH>,
    record: Frontier<RECORD_DEPTH>,
    /// Ciphertext bytes of the open record still to come (0: no record open).
    remaining: u32,
    /// Index of the next chunk of the open record.
    next_chunk: u32,
}

impl RecordStream {
    #[must_use]
    pub const fn new() -> Self {
        Self { records: Frontier::new(), record: Frontier::new(), remaining: 0, next_chunk: 0 }
    }

    /// Records completed so far; the open record, if any, has this index.
    #[must_use]
    pub const fn records(&self) -> u32 {
        self.records.count()
    }

    /// Whether a record is open (its header was given and chunks remain).
    #[must_use]
    pub const fn open(&self) -> bool {
        self.remaining != 0
    }

    /// Ciphertext bytes still to come in the open record.
    #[must_use]
    pub const fn remaining(&self) -> u32 {
        self.remaining
    }

    /// Index of the next chunk of the open record.
    #[must_use]
    pub const fn next_chunk(&self) -> u32 {
        self.next_chunk
    }

    /// Begin the next record with its header and tag. Only application-data records of TLS 1.3
    /// (`0x17 0x03 0x03`) are accepted.
    pub fn begin<H: Keccak>(&mut self, h: &H, header: &[u8; 5], tag: &[u8; TAG]) -> Result<(), StreamError> {
        if self.open() {
            return Err(StreamError::OutOfOrder);
        }
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[..3] != [0x17, 0x03, 0x03] || len > MAX_PAYLOAD || len <= TAG {
            return Err(StreamError::BadHeader);
        }
        if u64::from(self.records.count()) + 1 >= 1 << RECORDS_DEPTH {
            return Err(StreamError::TooMany);
        }
        self.record = Frontier::new();
        let ok = self.record.push(h, header_leaf(h, self.records.count(), header, tag));
        debug_assert!(ok);
        self.remaining = (len - TAG) as u32;
        self.next_chunk = 0;
        Ok(())
    }

    /// The next 64-byte chunk of the open record (shorter only as the record's last). Completes
    /// the record after its last chunk.
    pub fn chunk<H: Keccak>(&mut self, h: &H, chunk: &[u8]) -> Result<(), StreamError> {
        if !self.open() {
            return Err(StreamError::OutOfOrder);
        }
        if chunk.len() != (self.remaining as usize).min(CHUNK) {
            return Err(StreamError::ChunkLength);
        }
        let ok = self.record.push(h, chunk_leaf(h, self.records.count(), self.next_chunk, chunk));
        debug_assert!(ok, "a record has at most 261 chunks");
        self.next_chunk += 1;
        self.remaining -= chunk.len() as u32;
        if self.remaining == 0 {
            let root = self.record.root(h);
            if !self.records.push(h, root) {
                return Err(StreamError::TooMany);
            }
        }
        Ok(())
    }

    /// The commitment over the records completed so far; `None` while a record is open.
    #[must_use]
    pub fn finish<H: Keccak>(&self, h: &H, domain: &[u8], sid: &[u8; 32]) -> Option<[u8; 32]> {
        (!self.open()).then(|| h.hashv(&[domain, sid, &self.records.count().to_le_bytes(), &self.records.root(h)]))
    }

    /// The commitment the whole stream would have, from what was streamed so far and `proof`
    /// ([`RecordStream::proof`]): the open record's tree completed by the roots right of its pushed
    /// leaves, then the tree over `n_records` records completed the same way. Equal to the
    /// commitment posted before the key was released only if every leaf streamed so far is the
    /// committed one, so a stream is checked at every transaction, not only at its end. `proof` is
    /// left holding what was not needed; `None` for a short proof or more records than `n_records`.
    #[must_use]
    pub fn commitment_with<H: Keccak>(&self, h: &H, domain: &[u8], sid: &[u8; 32], n_records: u32, proof: &mut &[[u8; 32]]) -> Option<[u8; 32]> {
        let mut records = self.records;
        if self.open() {
            let total = self.record.count() + self.remaining.div_ceil(CHUNK as u32);
            let root = self.record.root_with(h, total, proof)?;
            if !records.push(h, root) {
                return None;
            }
        }
        let root = records.root_with(h, n_records, proof)?;
        Some(h.hashv(&[domain, sid, &n_records.to_le_bytes(), &root]))
    }

    /// The proof [`RecordStream::commitment_with`] takes after a stream of `records` (whole
    /// protected records, in order) has reached record `record`, leaf `leaf` of it (`leaf` leaves of
    /// that record pushed: the header-and-tag leaf and `leaf - 1` chunks; `0` when no record is
    /// open, `record` then being the number of records completed). Host side: it hashes the
    /// records right of the position again for every element, which is fine for a client.
    pub fn proof<H: Keccak>(h: &H, records: &[&[u8]], record: u32, leaf: u32, mut emit: impl FnMut([u8; 32])) -> Result<(), StreamError> {
        let leaves_of = |i: u32, lo: u32, hi: u32| -> Result<[u8; 32], StreamError> {
            let (header, ct, tag) = split(records.get(i as usize).ok_or(StreamError::OutOfOrder)?).ok_or(StreamError::BadHeader)?;
            let mut f = Frontier::<RECORD_DEPTH>::new();
            for j in lo..hi {
                let l = if j == 0 {
                    header_leaf(h, i, &header, &tag)
                } else {
                    chunk_leaf(h, i, j - 1, ct.chunks(CHUNK).nth(j as usize - 1).ok_or(StreamError::ChunkLength)?)
                };
                if !f.push(h, l) {
                    return Err(StreamError::TooMany);
                }
            }
            Ok(f.root(h))
        };
        let record_leaves = |i: u32| -> Result<u32, StreamError> {
            let (_, ct, _) = split(records.get(i as usize).ok_or(StreamError::OutOfOrder)?).ok_or(StreamError::BadHeader)?;
            Ok(1 + ct.len().div_ceil(CHUNK) as u32)
        };
        let n = u32::try_from(records.len()).map_err(|_| StreamError::TooMany)?;
        let mut err = Ok(());
        let mut done = record;
        if leaf > 0 {
            let total = record_leaves(record)?;
            crate::merkle::right_proof(
                leaf,
                total,
                |lo, hi| {
                    leaves_of(record, lo, hi).unwrap_or_else(|e| {
                        err = Err(e);
                        [0; 32]
                    })
                },
                &mut emit,
            );
            done += 1;
        }
        err?;
        let mut err = Ok(());
        crate::merkle::right_proof(
            done,
            n,
            |lo, hi| {
                let mut f = Frontier::<RECORDS_DEPTH>::new();
                for i in lo..hi {
                    match record_leaves(i).and_then(|t| leaves_of(i, 0, t)) {
                        Ok(r) => {
                            let _ = f.push(h, r);
                        }
                        Err(e) => err = Err(e),
                    }
                }
                f.root(h)
            },
            &mut emit,
        );
        err
    }

    /// Length of [`RecordStream::write`].
    pub const BYTES: usize = Frontier::<RECORDS_DEPTH>::BYTES + Frontier::<RECORD_DEPTH>::BYTES + 8;

    pub fn write(&self, out: &mut [u8]) {
        let a = Frontier::<RECORDS_DEPTH>::BYTES;
        let b = a + Frontier::<RECORD_DEPTH>::BYTES;
        self.records.write(&mut out[..a]);
        self.record.write(&mut out[a..b]);
        out[b..b + 4].copy_from_slice(&self.remaining.to_le_bytes());
        out[b + 4..b + 8].copy_from_slice(&self.next_chunk.to_le_bytes());
    }

    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTES {
            return None;
        }
        let a = Frontier::<RECORDS_DEPTH>::BYTES;
        let b = a + Frontier::<RECORD_DEPTH>::BYTES;
        Some(Self {
            records: Frontier::read(&bytes[..a])?,
            record: Frontier::read(&bytes[a..b])?,
            remaining: u32::from_le_bytes(bytes[b..b + 4].try_into().ok()?),
            next_chunk: u32::from_le_bytes(bytes[b + 4..b + 8].try_into().ok()?),
        })
    }

    /// Feed one whole protected record (the same leaves as [`RecordStream::begin`] and its
    /// chunks); returns the record's own root ([`record_root`]).
    pub fn record<H: Keccak>(&mut self, h: &H, record: &[u8]) -> Result<[u8; 32], StreamError> {
        if self.open() {
            return Err(StreamError::OutOfOrder);
        }
        if u64::from(self.records.count()) + 1 >= 1 << RECORDS_DEPTH {
            return Err(StreamError::TooMany);
        }
        let root = record_root(h, self.records.count(), record)?;
        if !self.records.push(h, root) {
            return Err(StreamError::TooMany);
        }
        Ok(root)
    }
}

/// The root of record `i`'s own tree (its header-and-tag leaf, then its chunk leaves): what a proof
/// about one record's contents starts from. Only protected records of TLS 1.3 (`0x17 0x03 0x03`,
/// as [`RecordStream::begin`] accepts) have one.
pub fn record_root<H: Keccak>(h: &H, i: u32, record: &[u8]) -> Result<[u8; 32], StreamError> {
    let (header, ct, tag) = split(record).ok_or(StreamError::BadHeader)?;
    if header[..3] != [0x17, 0x03, 0x03] {
        return Err(StreamError::BadHeader);
    }
    let mut f = Frontier::<RECORD_DEPTH>::new();
    let mut ok = f.push(h, header_leaf(h, i, &header, &tag));
    for (j, c) in ct.chunks(CHUNK).enumerate() {
        ok &= f.push(h, chunk_leaf(h, i, j as u32, c));
    }
    if !ok {
        return Err(StreamError::TooMany);
    }
    Ok(f.root(h))
}

/// The commitment over whole records (each `header || ciphertext || tag`), in sequence order.
pub fn commitment<'a, H: Keccak>(h: &H, domain: &[u8], sid: &[u8; 32], records: impl IntoIterator<Item = &'a [u8]>) -> Result<[u8; 32], StreamError> {
    commitment_and_roots(h, domain, sid, records, |_| {})
}

/// [`commitment`], handing `each` every record's [`record_root`] in order: one pass over the
/// records for both.
pub fn commitment_and_roots<'a, H: Keccak>(
    h: &H,
    domain: &[u8],
    sid: &[u8; 32],
    records: impl IntoIterator<Item = &'a [u8]>,
    mut each: impl FnMut([u8; 32]),
) -> Result<[u8; 32], StreamError> {
    let mut s = RecordStream::new();
    for r in records {
        each(s.record(h, r)?);
    }
    Ok(s.finish(h, domain, sid).expect("whole records leave none open"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::node;
    use crate::test_hash::H;

    fn rec(len: usize, fill: u8) -> [u8; 400] {
        let mut r = [fill; 400];
        r[..3].copy_from_slice(&[0x17, 0x03, 0x03]);
        r[3..5].copy_from_slice(&(len as u16).to_be_bytes());
        r
    }

    /// The limit is crossed by the first record past either bound, which is kept; a record after
    /// it is past the limit. At the bounds exactly, every record is within.
    #[test]
    fn a_limit_is_crossed_by_one_record_and_past_after_it() {
        assert_eq!(over_limit([], 0, 0), Over::Within);
        assert_eq!(over_limit([100, 100, 100], 3, 300), Over::Within, "both limits met exactly");
        assert_eq!(over_limit([100, 100, 100], 2, 300), Over::Crossed { at: 2 }, "the record limit");
        assert_eq!(over_limit([100, 100, 100], 3, 299), Over::Crossed { at: 2 }, "the byte limit");
        assert_eq!(over_limit([100, 100, 100], 3, 150), Over::Past, "a record after the crossing one");
        assert_eq!(over_limit([400], 3, 300), Over::Crossed { at: 0 });
        assert_eq!(over_limit([100; 4], 1, 10_000), Over::Past);
        assert_eq!(over_limit([1 << 15; 3], u32::MAX, u32::MAX), Over::Within);
    }

    /// Design D11: a buffer seals only as whole records, each header `17 03 03` with a length a
    /// record can have; its commitment is the Keccak of the bytes as uploaded.
    #[test]
    fn a_buffer_tiles_into_records_with_application_data_headers_or_not_at_all() {
        let (a, b) = (rec(16 + 200, 1), rec(16 + 64, 2));
        let (a, b) = (&a[..5 + 216], &b[..5 + 80]);
        let buf = [a, b].concat();
        assert_eq!(tile(&buf), Some(2));
        let mut v = buf.clone();
        v[a.len() + 2] = 0x01; // the second header 17 03 01
        assert_eq!(tile(&v), None);
        let mut v = buf.clone();
        v[a.len()] = 0x15; // an alert's outer type
        assert_eq!(tile(&v), None);
        assert_eq!(tile(&buf[..buf.len() - 1]), None, "a record cut short");
        assert_eq!(tile(&[buf.clone(), [0x17u8].to_vec()].concat()), None, "trailing bytes");
        assert_eq!(tile(&[]), None, "no record");
        assert_eq!(tile(&rec(16, 0)[..5 + 16]), None, "no content-type byte");
        assert_eq!(buffer_commitment(&H, &[a, b]), H.hash(&buf));
    }

    #[test]
    fn one_short_record_by_hand() {
        let r = rec(16 + 10, 3);
        let r = &r[..5 + 26];
        let (hd, ct, tag) = split(r).unwrap();
        let root = node(&H, &header_leaf(&H, 0, &hd, &tag), &chunk_leaf(&H, 0, 0, ct));
        let want = H.hashv(&[RESPONSE_DOMAIN, &[5; 32], &1u32.to_le_bytes(), &root]);
        assert_eq!(commitment(&H, RESPONSE_DOMAIN, &[5; 32], [r]).unwrap(), want);
    }

    #[test]
    fn binds_order_count_direction_session_and_chunk_position() {
        let (a, b) = (rec(16 + 200, 1), rec(16 + 64, 2));
        let (a, b) = (&a[..5 + 216], &b[..5 + 80]);
        let c = commitment(&H, RESPONSE_DOMAIN, &[0; 32], [a, b]).unwrap();
        assert_ne!(c, commitment(&H, RESPONSE_DOMAIN, &[0; 32], [b, a]).unwrap());
        assert_ne!(c, commitment(&H, RESPONSE_DOMAIN, &[0; 32], [a]).unwrap());
        assert_ne!(c, commitment(&H, REQUEST_DOMAIN, &[0; 32], [a, b]).unwrap());
        assert_ne!(c, commitment(&H, RESPONSE_DOMAIN, &[1; 32], [a, b]).unwrap());
        // A chunk moved to another (i, j) is another leaf.
        assert_ne!(chunk_leaf(&H, 0, 1, &[1; 64]), chunk_leaf(&H, 0, 0, &[1; 64]));
        assert_ne!(chunk_leaf(&H, 1, 0, &[1; 64]), chunk_leaf(&H, 0, 0, &[1; 64]));
        // One flipped ciphertext bit.
        let mut a2 = [0u8; 221];
        a2.copy_from_slice(a);
        a2[100] ^= 1;
        assert_ne!(c, commitment(&H, RESPONSE_DOMAIN, &[0; 32], [&a2[..], b]).unwrap());
    }

    #[test]
    fn every_prefix_of_a_stream_checks_against_the_commitment_with_its_proof() {
        let (a, b, c) = (rec(16 + 200, 1), rec(16 + 64, 2), rec(16 + 130, 3));
        let recs: [&[u8]; 3] = [&a[..5 + 216], &b[..5 + 80], &c[..5 + 146]];
        let sid = [4; 32];
        let want = commitment(&H, RESPONSE_DOMAIN, &sid, recs).unwrap();
        let check = |s: &RecordStream, i: u32, leaf: u32| {
            let mut proof = [[0u8; 32]; 32];
            let mut len = 0;
            RecordStream::proof(&H, &recs, i, leaf, |x| {
                proof[len] = x;
                len += 1;
            })
            .unwrap();
            let mut p = &proof[..len];
            assert_eq!(s.commitment_with(&H, RESPONSE_DOMAIN, &sid, 3, &mut p), Some(want), "record {i} leaf {leaf}");
            assert!(p.is_empty());
            (proof, len)
        };
        let mut s = RecordStream::new();
        check(&s, 0, 0);
        for (i, r) in recs.iter().enumerate() {
            let (hd, ct, tag) = split(r).unwrap();
            s.begin(&H, &hd, &tag).unwrap();
            check(&s, i as u32, 1);
            for (j, ch) in ct.chunks(64).enumerate() {
                // A wrong chunk in place of the right one never checks, whatever proof comes with it.
                let mut forged = s;
                let mut bad = [0u8; 64];
                bad[..ch.len()].copy_from_slice(ch);
                bad[0] ^= 1;
                forged.chunk(&H, &bad[..ch.len()]).unwrap();
                s.chunk(&H, ch).unwrap();
                let (proof, len) = check(&s, if s.open() { i as u32 } else { i as u32 + 1 }, if s.open() { j as u32 + 2 } else { 0 });
                let mut p = &proof[..len];
                assert_ne!(forged.commitment_with(&H, RESPONSE_DOMAIN, &sid, 3, &mut p), Some(want));
            }
        }
        // Too few records committed for the stream.
        let mut p: &[[u8; 32]] = &[];
        assert_eq!(s.commitment_with(&H, RESPONSE_DOMAIN, &sid, 2, &mut p), None);
    }

    #[test]
    fn streaming_matches_and_refuses_misuse() {
        let a = rec(16 + 200, 1);
        let a = &a[..5 + 216];
        let (hd, ct, tag) = split(a).unwrap();
        let mut s = RecordStream::new();
        assert_eq!(s.chunk(&H, &ct[..64]), Err(StreamError::OutOfOrder));
        s.begin(&H, &hd, &tag).unwrap();
        assert_eq!(s.begin(&H, &hd, &tag), Err(StreamError::OutOfOrder));
        assert_eq!(s.chunk(&H, &ct[..63]), Err(StreamError::ChunkLength));
        assert!(s.finish(&H, RESPONSE_DOMAIN, &[0; 32]).is_none());
        for c in ct.chunks(64) {
            // Round-trip the state through its bytes between "transactions".
            let mut buf = [0u8; RecordStream::BYTES];
            s.write(&mut buf);
            s = RecordStream::read(&buf).unwrap();
            s.chunk(&H, c).unwrap();
        }
        assert_eq!(s.finish(&H, RESPONSE_DOMAIN, &[0; 32]), commitment(&H, RESPONSE_DOMAIN, &[0; 32], [a]).ok());
        let mut bad = hd;
        bad[0] = 0x16;
        assert_eq!(s.begin(&H, &bad, &tag), Err(StreamError::BadHeader));
        assert!(split(&a[..a.len() - 1]).is_none());
    }

    /// Audit N9, N2: one pass gives the commitment and every record's root, equal to the stream's
    /// and to `record_root`; a record that is not `17 03 03` (another outer type, or a protected
    /// record under another legacy version) has no root, as the stream refuses it.
    #[test]
    fn one_pass_gives_the_commitment_and_the_record_roots_of_protected_records_only() {
        let (a, b) = (rec(16 + 200, 1), rec(16 + 64, 2));
        let (a, b) = (&a[..5 + 216], &b[..5 + 80]);
        let mut roots = [[0u8; 32]; 2];
        let mut k = 0;
        let c = commitment_and_roots(&H, RESPONSE_DOMAIN, &[7; 32], [a, b], |r| {
            roots[k] = r;
            k += 1;
        })
        .unwrap();
        let mut s = RecordStream::new();
        for r in [a, b] {
            let (hd, ct, tag) = split(r).unwrap();
            s.begin(&H, &hd, &tag).unwrap();
            for c in ct.chunks(CHUNK) {
                s.chunk(&H, c).unwrap();
            }
        }
        assert_eq!(Some(c), s.finish(&H, RESPONSE_DOMAIN, &[7; 32]), "the begin/chunk stream");
        assert_eq!(roots, [record_root(&H, 0, a).unwrap(), record_root(&H, 1, b).unwrap()]);
        for (at, v) in [(0usize, 0x16u8), (2, 0x01)] {
            let mut x = a.to_vec();
            x[at] = v;
            assert_eq!(record_root(&H, 0, &x), Err(StreamError::BadHeader), "byte {at} = {v:#04x}");
            assert_eq!(commitment(&H, RESPONSE_DOMAIN, &[7; 32], [&x[..]]), Err(StreamError::BadHeader));
        }
    }
}
