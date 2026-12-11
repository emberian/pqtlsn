//! The bytes sol-pqtlsn's three parties agree on: the notary seats (`pqtlsn-mpc`), the prover's
//! command line (`pqtlsn-cli`), and the Solana program.
//!
//! Every value the chain recomputes is a Keccak-256 with the legacy `0x01` padding, as
//! `sol_keccak256` computes it ([`Keccak`]); integers are little-endian; every field has a fixed
//! width. The crate is `no_std`, allocates nothing and has no dependencies: the hash is supplied by
//! the caller (the host's software permutation in `pqtlsn_crypto::keccak::Keccak256`, the syscall
//! on-chain), so host and program run the same encoders.
//!
//! * [`digest`]: the commitment to the server application traffic secret, the server identity,
//!   the transcript and share digests.
//! * [`merkle`] and [`records`]: the commitment to a direction's TLS records, a Merkle tree whose
//!   leaves are each record's header-and-tag and its 64-byte ciphertext chunks, built and checked
//!   in one pass from record 0 with a fixed-size frontier.
//! * [`statement`]: the fixed-width statement the seats sign (ML-DSA-87 over its bytes for
//!   verifiers off-chain, Jorts Everyday80 over its Keccak-256 digest for the program).
//! * [`release`]: what the seat signs to release its masked secret.
//! * [`fact`]: a FACT outcome: the request's predicate, the submitter's posted output, what a seat
//!   signs for it.
//! * [`combos`]: which combinations of a request's policy, its session and its deployment exist,
//!   and for every other who refuses it, where, and with which message: the one table every
//!   component decides by.
//! * [`cluster`]: the Solana clusters the clients know by name, and mainnet's notice.
//! * [`jorts`]: the Everyday80 one-time-signature-under-a-Merkle-tree verifier.

#![no_std]

pub mod account;
pub mod attest;
pub mod attest_doc;
pub mod cluster;
pub mod combos;
pub mod digest;
pub mod fact;
pub mod ix;
pub mod jorts;
pub mod merkle;
pub mod records;
pub mod release;
pub mod statement;

/// Keccak-256 with the legacy `0x01` padding over the concatenation of `parts`: exactly
/// `sol_keccak256` (`solana_program::keccak::hashv`). It is not SHA3-256, which pads with `0x06`.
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
