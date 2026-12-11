//! The bytes a pqtlsn session commits to, which a verifier recomputes from what is revealed to it.
//!
//! Every value is a Keccak-256 with the legacy `0x01` padding ([`Keccak`]); integers are
//! little-endian; every field has a fixed width. The crate is `no_std`, allocates nothing and has
//! no dependencies: the hash is supplied by the caller (the host's software permutation in
//! `pqtlsn_crypto::keccak::Keccak256`, or a hash syscall where one exists), so every party runs the
//! same encoders.
//!
//! * [`digest`]: the commitment to the server application traffic secret, the server identity,
//!   the transcript and share digests.
//! * [`merkle`] and [`records`]: the commitment to a direction's TLS records, a Merkle tree whose
//!   leaves are each record's header-and-tag and its 64-byte ciphertext chunks, built and checked
//!   in one pass from record 0 with a fixed-size frontier.
//! * [`statement`]: `pqtlsn/statement` v1, what the seats sign, in its three kinds.
//! * [`table`]: which sessions exist, the one table the session, the seat and the prover decide by.
//! * [`check`]: the response check's commit rule.

#![no_std]

pub mod check;
pub mod digest;
pub mod merkle;
pub mod records;
pub mod statement;
pub mod table;

/// Keccak-256 with the legacy `0x01` padding over the concatenation of `parts`. It is not
/// SHA3-256, which pads with `0x06`.
pub trait Keccak {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32];

    fn hash(&self, data: &[u8]) -> [u8; 32] {
        self.hashv(&[data])
    }
}

/// Constant-time equality of two byte strings of the same length (`false` for different lengths).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

#[cfg(test)]
pub(crate) mod test_hash {
    /// The host's software Keccak-256, for the crate's own tests.
    pub struct H;
    impl crate::Keccak for H {
        fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
            pqtlsn_crypto::keccak::keccak256_parts(parts)
        }
    }
}
