//! Off-chain attested seats (AMD SEV-SNP, AWS Nitro Enclaves): the record by which a seat's owner
//! says where the seat's attestation document is and what its digest is.
//!
//! The program cannot check these documents. Both platforms sign with ECDSA P-384 (SNP: the
//! report under the VCEK, the VCEK under AMD's ASK and ARK; Nitro: the `COSE_Sign1` and its
//! certificate chain to AWS's root), Solana has no P-384 precompile, and P-384 verified in BPF is
//! far beyond a transaction's compute budget. So the document lives wherever its owner puts it
//! ([`record::URI`]) and the chain holds only its SHA-256: a reader fetches it, compares the
//! digest, and checks it off-chain (`pqtlsn seat-attestation verify --platform snp|nitro`).
//!
//! The record is the owner's **claim**, unverified by anyone on-chain. It is a separate account
//! type from the TDX `attestation` account (`super::attest`), with another magic and length, so
//! `attested_seat` never reads it: a consumer program cannot accept an SNP or Nitro seat at all.
//!
//! What a document must bind is the TDX binding (`pqtlsn_attest::binding::report_data`), the
//! same 64 bytes: SNP's `REPORT_DATA`, Nitro's `user_data`. See `docs/DESIGN.md`, "Attested
//! seats".

/// `[owner s w, seat, record w, system]` [`post`] data. The seat's owner writes (or rewrites) the
/// seat's document record at [`DOC_SEED`]`‖seat`. The program records the seat's current Jorts
/// key with it: the record speaks for that key only, so a rotation ends it.
pub const POST_ATTEST_DOC: u8 = 43;

pub const DOC_SEED: &[u8] = b"attest-doc";

/// AMD SEV-SNP. The document is the 1,184-byte `ATTESTATION_REPORT` followed by the VCEK
/// certificate (DER); the ASK and ARK are the verifier's pinned AMD roots.
pub const PLATFORM_SNP: u8 = 2;
/// AWS Nitro Enclaves. The document is the NSM's `COSE_Sign1` attestation document, as returned.
pub const PLATFORM_NITRO: u8 = 3;

/// The longest document URI a record holds.
pub const MAX_URI: usize = 128;

/// A seat's document record, PDA `[DOC_SEED, seat]`.
pub mod record {
    pub const MAGIC: [u8; 8] = *b"PQSLDOC1";
    pub const SEAT: usize = 8; // 32
    /// [`super::PLATFORM_SNP`] or [`super::PLATFORM_NITRO`].
    pub const PLATFORM: usize = 40; // u8
    /// The seat's Jorts key (seed ‖ root) when the record was written, copied by the program from
    /// the seat: the key the document must bind.
    pub const PK: usize = 41; // 40
    /// Keccak-256 of the seat's ML-DSA-87 link key, which the document must bind as well.
    pub const LINK_KEY_HASH: usize = 81; // 32
    /// SHA-256 of the whole document, as stored at [`URI`].
    pub const DOC_DIGEST: usize = 113; // 32
    /// Slot of the write.
    pub const SLOT: usize = 145; // u64
    pub const URI_LEN: usize = 153; // u8
    /// Where the document is (`https://…`), zero-padded to [`super::MAX_URI`].
    pub const URI: usize = 154; // 128
    pub const BUMP: usize = 282; // u8
    pub const LEN: usize = 283;
}

/// [`POST_ATTEST_DOC`] data after the tag: platform (1), link key hash (32), document SHA-256
/// (32), URI length (1), URI (that many bytes, at most [`MAX_URI`]).
pub mod post {
    pub const PLATFORM: usize = 0;
    pub const LINK_KEY_HASH: usize = 1;
    pub const DOC_DIGEST: usize = 33;
    pub const URI_LEN: usize = 65;
    pub const URI: usize = 66;
}

/// The parts of [`POST_ATTEST_DOC`] data: (platform, link key hash, document digest, URI), if the
/// platform is one this record is for and the URI fits.
#[must_use]
pub fn post_parts(d: &[u8]) -> Option<(u8, &[u8; 32], &[u8; 32], &[u8])> {
    let platform = *d.get(post::PLATFORM)?;
    if platform != PLATFORM_SNP && platform != PLATFORM_NITRO {
        return None;
    }
    let n = usize::from(*d.get(post::URI_LEN)?);
    if n == 0 || n > MAX_URI || d.len() != post::URI + n {
        return None;
    }
    Some((platform, d[post::LINK_KEY_HASH..post::DOC_DIGEST].try_into().ok()?, d[post::DOC_DIGEST..post::URI_LEN].try_into().ok()?, &d[post::URI..]))
}

/// What a reader takes from a seat's document record ([`claimed_document`]). Nothing here is
/// verified: it says which document to fetch and what the document must bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claimed<'a> {
    pub platform: u8,
    pub pk: &'a [u8; 40],
    pub link_key_hash: &'a [u8; 32],
    pub doc_digest: &'a [u8; 32],
    pub uri: &'a [u8],
    pub slot: u64,
}

/// The document record of `seat_address`, if `record_data` is the record of that seat, names the
/// seat's current key and the seat account's link key, and the seat (`seat_data`) is live at
/// `slot`. The caller has checked that
/// both accounts are owned by the program. The reader then fetches the document, compares its
/// SHA-256 with `doc_digest`, and checks it off-chain; until then it is a claim.
#[must_use]
pub fn claimed_document<'a>(seat_address: &[u8; 32], seat_data: &[u8], record_data: &'a [u8], slot: u64) -> Option<Claimed<'a>> {
    use crate::account::seat as st;
    use record as rc;
    if seat_data.get(..8)? != st::MAGIC || seat_data.len() != st::LEN || record_data.get(..8)? != rc::MAGIC || record_data.len() != rc::LEN {
        return None;
    }
    if record_data[rc::SEAT..rc::SEAT + 32] != *seat_address || record_data[rc::PK..rc::PK + 40] != seat_data[st::PK_SEED..st::PK_SEED + 40] {
        return None;
    }
    // The link key provers pin is the seat account's: a document binding another key does not
    // speak for this seat, whatever the record says.
    if record_data[rc::LINK_KEY_HASH..rc::LINK_KEY_HASH + 32] != seat_data[st::LINK_KEY..st::LINK_KEY + 32] {
        return None;
    }
    if slot > u64::from_le_bytes(seat_data[st::EXPIRY..st::EXPIRY + 8].try_into().ok()?) {
        return None;
    }
    let platform = record_data[rc::PLATFORM];
    let n = usize::from(record_data[rc::URI_LEN]);
    if (platform != PLATFORM_SNP && platform != PLATFORM_NITRO) || n == 0 || n > MAX_URI {
        return None;
    }
    Some(Claimed {
        platform,
        pk: record_data[rc::PK..rc::PK + 40].try_into().ok()?,
        link_key_hash: record_data[rc::LINK_KEY_HASH..rc::LINK_KEY_HASH + 32].try_into().ok()?,
        doc_digest: record_data[rc::DOC_DIGEST..rc::DOC_DIGEST + 32].try_into().ok()?,
        uri: &record_data[rc::URI..rc::URI + n],
        slot: u64::from_le_bytes(record_data[rc::SLOT..rc::SLOT + 8].try_into().ok()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::seat as st;

    fn seat(pk: u8, expiry: u64) -> [u8; st::LEN] {
        let mut s = [0u8; st::LEN];
        s[..8].copy_from_slice(&st::MAGIC);
        s[st::PK_SEED..st::PK_SEED + 40].copy_from_slice(&[pk; 40]);
        s[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
        s
    }

    fn rec(seat_addr: &[u8; 32], pk: u8, platform: u8, uri: &[u8]) -> [u8; record::LEN] {
        let mut r = [0u8; record::LEN];
        r[..8].copy_from_slice(&record::MAGIC);
        r[record::SEAT..record::SEAT + 32].copy_from_slice(seat_addr);
        r[record::PLATFORM] = platform;
        r[record::PK..record::PK + 40].copy_from_slice(&[pk; 40]);
        r[record::DOC_DIGEST] = 0xdd;
        r[record::URI_LEN] = uri.len() as u8;
        r[record::URI..record::URI + uri.len()].copy_from_slice(uri);
        r
    }

    #[test]
    fn claimed_only_while_the_key_and_seat_hold() {
        let a = [7u8; 32];
        let s = seat(9, 100);
        let r = rec(&a, 9, PLATFORM_NITRO, b"https://example.org/doc");
        let c = claimed_document(&a, &s, &r, 100).unwrap();
        assert_eq!((c.platform, c.doc_digest[0], c.uri), (PLATFORM_NITRO, 0xdd, &b"https://example.org/doc"[..]));
        assert!(claimed_document(&a, &s, &r, 101).is_none(), "expired seat");
        assert!(claimed_document(&[8; 32], &s, &r, 100).is_none(), "another seat");
        assert!(claimed_document(&a, &seat(10, 100), &r, 100).is_none(), "rotated key");
        assert!(claimed_document(&a, &s, &rec(&a, 9, super::super::attest::PLATFORM_TDX, b"u"), 100).is_none(), "not SNP or Nitro");
        assert!(claimed_document(&a, &s, &rec(&a, 9, PLATFORM_SNP, b""), 100).is_none(), "no URI");
        let mut other_link = r;
        other_link[record::LINK_KEY_HASH] = 1;
        assert!(claimed_document(&a, &s, &other_link, 100).is_none(), "a link key that is not the seat account's");
    }

    #[test]
    fn a_document_record_is_never_a_tdx_attestation() {
        let a = [7u8; 32];
        let s = seat(9, 100);
        let r = rec(&a, 9, PLATFORM_SNP, b"https://example.org/doc");
        for root in [crate::attest::INTEL_ROOT, crate::attest::TEST_ROOT] {
            assert!(crate::attest::attested_seat(&a, &s, &r, 0, 0, &root).is_none());
        }
    }

    #[test]
    fn post_parts_bounds() {
        let mut d = [0u8; post::URI + 3];
        d[post::PLATFORM] = PLATFORM_SNP;
        d[post::URI_LEN] = 3;
        assert!(post_parts(&d).is_some());
        d[post::PLATFORM] = 1;
        assert!(post_parts(&d).is_none());
        d[post::PLATFORM] = PLATFORM_NITRO;
        d[post::URI_LEN] = 4;
        assert!(post_parts(&d).is_none(), "length disagrees");
        let mut long = [0u8; post::URI + MAX_URI + 1];
        long[post::PLATFORM] = PLATFORM_NITRO;
        long[post::URI_LEN] = (MAX_URI + 1) as u8;
        assert!(post_parts(&long).is_none(), "URI too long");
    }
}
