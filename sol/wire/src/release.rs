//! The seat's release, as the program takes it: its masked secret, `SATS_0 ⊕ pad` as the
//! application stage gave it to the seat, and its Jorts Everyday80 signature over
//! [`SeatRelease::digest`], posted by the seat itself once it has read the response commitment
//! ([`SeatRelease`]).
//!
//! The prover holds the pad and posts it with its commitment, where the program checks it against
//! the pad commitment the seat signed; the seat never holds `SATS_0`. So the released masked
//! secret xor the posted pad is the secret, for anyone, the program included, and the commitment
//! in the signed statement says whether it is. Nothing from the prover is needed after its
//! commitment.
//!
//! [`SeatRelease::digest`] binds the masked secret to the commitment the seat read: a signature
//! made for one response commitment `R` is worthless for another, whatever happens to the request
//! account's commitment path later. It is the one message the seat's hash-based key signs for the
//! program; it names the notary's statement by [`SeatRelease::statement_digest`], Keccak-256 of the
//! statement's bytes ([`pqtlsn_wire::statement::Statement::digest`]), which the seat signs with
//! ML-DSA-87 only.

use pqtlsn_wire::Keccak;

/// Domain of [`SeatRelease::digest`].
pub const RELEASE_DOMAIN: &[u8] = b"sol-pqtlsn/release/v3";

/// Bytes of the masked secret: `SATS_0` of a SHA-256 suite, the only hash the program opens
/// under.
pub const MASKED_LEN: usize = 32;

/// The seat's release for a request, with the commitment fields as the seat read them from the
/// request account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatRelease {
    pub program_id: [u8; 32],
    pub request: [u8; 32],
    /// Keccak-256 of the 355 bytes of the session's `pqtlsn/statement` (kind 2), as `Commit`
    /// stored it (`account::request::STATEMENT_DIGEST`).
    pub statement_digest: [u8; 32],
    pub resp_commit: [u8; 32],
    pub n_records: u32,
    /// `SATS_0 ⊕ pad`.
    pub masked: [u8; MASKED_LEN],
}

/// Length of [`SeatRelease::to_bytes`].
pub const RELEASE_BYTES: usize = 32 * 4 + 4 + MASKED_LEN;

impl SeatRelease {
    /// The fields in order, integers little-endian: how a serving process hands a release to a
    /// signer process.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; RELEASE_BYTES] {
        let mut b = [0u8; RELEASE_BYTES];
        b[..32].copy_from_slice(&self.program_id);
        b[32..64].copy_from_slice(&self.request);
        b[64..96].copy_from_slice(&self.statement_digest);
        b[96..128].copy_from_slice(&self.resp_commit);
        b[128..132].copy_from_slice(&self.n_records.to_le_bytes());
        b[132..].copy_from_slice(&self.masked);
        b
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != RELEASE_BYTES {
            return None;
        }
        let a = |i: usize| -> [u8; 32] { b[i..i + 32].try_into().expect("32 bytes") };
        Some(Self {
            program_id: a(0),
            request: a(32),
            statement_digest: a(64),
            resp_commit: a(96),
            n_records: u32::from_le_bytes(b[128..132].try_into().ok()?),
            masked: a(132),
        })
    }

    /// What the seat signs: `Keccak-256(domain || program_id || request || statement_digest ||
    /// resp_commit || n_records (4, LE) || masked)`.
    #[must_use]
    pub fn digest<H: Keccak>(&self, h: &H) -> [u8; 32] {
        h.hashv(&[
            RELEASE_DOMAIN,
            &self.program_id,
            &self.request,
            &self.statement_digest,
            &self.resp_commit,
            &self.n_records.to_le_bytes(),
            &self.masked,
        ])
    }
}

/// What a release opens to, as the program's `Release` computes it: the secret `masked ⊕ pad`,
/// if it opens the statement's SATS commitment ([`pqtlsn_wire::digest::sats_commitment`]), else `None`
/// (and nothing lands).
#[must_use]
pub fn open<H: Keccak>(h: &H, masked: &[u8; MASKED_LEN], pad: &[u8; MASKED_LEN], sats_commit: &[u8; 32]) -> Option<[u8; MASKED_LEN]> {
    let mut secret = *masked;
    secret.iter_mut().zip(pad).for_each(|(s, p)| *s ^= p);
    (pqtlsn_wire::digest::sats_commitment(h, &secret) == *sats_commit).then_some(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    #[test]
    fn the_digest_binds_every_field() {
        let base =
            SeatRelease { program_id: [1; 32], request: [2; 32], statement_digest: [3; 32], resp_commit: [4; 32], n_records: 5, masked: [7; 32] };
        let d = base.digest(&H);
        for other in [
            SeatRelease { program_id: [0; 32], ..base },
            SeatRelease { request: [0; 32], ..base },
            SeatRelease { statement_digest: [0; 32], ..base },
            SeatRelease { resp_commit: [0; 32], ..base },
            SeatRelease { n_records: 4, ..base },
            SeatRelease { masked: [6; 32], ..base },
        ] {
            assert_ne!(d, other.digest(&H));
        }
        assert_eq!(SeatRelease::from_bytes(&base.to_bytes()), Some(base));
        assert_eq!(SeatRelease::from_bytes(&base.to_bytes()[1..]), None);
    }
}
