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
//! * [`context`]: the 32 bytes a session for a request signs as its context
//!   (`pqtlsn_wire::statement::Core::context`), and the prover's admission block for the seat.
//! * [`release`]: what the seat signs with its Jorts Everyday80 key to release its masked secret,
//!   naming the notary's statement by its Keccak-256 digest.
//! * [`policy`]: which combinations of a request's policy, a session the notary's table
//!   (`pqtlsn_wire::table`) accepts and its deployment exist, and for every other who refuses it,
//!   where, and with which message: the one table every sol-pqtlsn component decides by.
//! * [`account`], [`ix`]: the program's accounts and instructions.
//! * [`fees`]: the least fees a seat and a prover take for a request, and the stock ones a client
//!   offers.
//! * [`accept`]: the seats (by address, or by an attested seat's measurement) and provers an
//!   application accepts answers from.
//! * [`cluster`]: the Solana clusters the clients know by name, and mainnet's notice.
//! * [`deployment`]: the base program every program built on sol-pqtlsn reads, fixed at build.
//! * [`jorts`]: the Everyday80 one-time-signature-under-a-Merkle-tree verifier.
//! * [`timing`]: the slot times and wall-clock needs every count of slots is derived from.

#![no_std]

pub mod accept;
pub mod account;
pub mod attest;
pub mod cluster;
pub mod context;
pub mod deployment;
pub mod fees;
pub mod ix;
pub mod jorts;
pub mod policy;
pub mod release;
pub mod timing;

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
