//! The bytes sol-pqtlsn's parties agree on: its seats, its prover and client, and the Solana
//! programs. The notary's own bytes (the digests a session commits to, the record commitments,
//! the [`pqtlsn_wire::Keccak`] trait every encoder takes) are `pqtlsn-wire`'s; this crate adds what
//! only the chain needs.
//!
//! Every value the chain recomputes is a Keccak-256 with the legacy `0x01` padding, as
//! `sol_keccak256` computes it; integers are little-endian; every field has a fixed width. The
//! crate is `no_std` and allocates nothing: the hash is supplied by the caller (the host's software
//! permutation in `pqtlsn_crypto::keccak::Keccak256`, the syscall on-chain), so host and program run
//! the same encoders.
//!
//! * [`statement`]: the fixed-width statement the seats sign (ML-DSA-87 over its bytes for
//!   verifiers off-chain, Jorts Everyday80 over its Keccak-256 digest for the program).
//! * [`release`]: what the seat signs to release its masked secret.
//! * [`combos`]: which combinations of a request's policy, its session and its deployment exist,
//!   and for every other who refuses it, where, and with which message: the one table every
//!   component decides by.
//! * [`cluster`]: the Solana clusters the clients know by name, and mainnet's notice.
//! * [`jorts`]: the Everyday80 one-time-signature-under-a-Merkle-tree verifier.

#![no_std]

pub mod account;
pub mod attest;
pub mod cluster;
pub mod combos;
pub mod ix;
pub mod jorts;
pub mod release;
pub mod statement;

/// A Solana address from its base58 text, at compile time where it is a constant (a malformed one
/// fails the build): the programs' fixed ids, mints and build settings.
pub const fn base58_32(s: &[u8]) -> [u8; 32] {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < s.len() {
        let mut v = 0usize;
        while v < 58 && ALPHABET[v] != s[i] {
            v += 1;
        }
        assert!(v < 58, "not base58");
        // out = out * 58 + v, big-endian.
        let mut carry = v as u32;
        let mut j = 32;
        while j > 0 {
            j -= 1;
            let x = out[j] as u32 * 58 + carry;
            out[j] = x as u8;
            carry = x >> 8;
        }
        assert!(carry == 0, "base58 value too large");
        i += 1;
    }
    out
}

#[cfg(test)]
pub(crate) mod test_hash {
    /// The host's software Keccak-256, for the crate's own tests.
    pub struct H;
    impl pqtlsn_wire::Keccak for H {
        fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
            pqtlsn_crypto::keccak::keccak256_parts(parts)
        }
    }
}
