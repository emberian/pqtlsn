//! The garbling hash from fixed-key AES: Guo, Katz, Wang, Yu, *Efficient and Secure Multiparty
//! Computation from Fixed-Key Block Ciphers*, S&P 2020 (ePrint 2019/074).
//!
//! ```text
//! sigma(hi || lo) = (hi xor lo) || hi                      (a linear orthomorphism, §7.3)
//! MMO_sigma(x)    = pi(sigma(x)) xor sigma(x)              (pi = AES-128 under a fixed public key)
//! H_S(x, i)       = MMO_sigma(S xor x xor i)               (S public, chosen per garbling, §5)
//! ```
//!
//! With `pi` an ideal permutation, `MMO_sigma` is circular correlation robust (Thm. 5:
//! `eps = 2pq/2^rho + q^2/2^(k+1)` for `p` permutation queries, `q` oracle queries, `rho` the
//! min-entropy of the global offset), and `H_S` is then circular correlation robust *for naturally
//! derived keys* (Thm. 3: `eps' = 2 eps + q^2/2^(k+1)`), which is exactly the property the
//! half-gates proof of Zahur, Rosulek and Evans uses (GKWY §5), and what every other use here
//! needs: the two-party authenticated garbling and leaky AND (`pqtlsn_mpc::krrw`,
//! `pqtlsn_mpc::triple`), the multi-party garbled rows and half-AND (`pqtlsn_mpc::garble`,
//! `pqtlsn_mpc::triple`), the OT-based multiplication (`pqtlsn_mpc::arith`) and Ferret's GGM
//! trees. Each use hashes a key and its offset by one party's `Delta` at indices no other key
//! uses. One AES call per hash.
//!
//! `rho` is 127 here (the offset's lsb is 1). The model is classical: as for every 128-bit-label
//! garbling, a recorded transcript gives a quantum adversary nothing better than a search for the
//! 127-bit offset, which no choice of hash changes.
//!
//! AES runs on the CPU's AES instructions where present (ARMv8 Crypto Extensions, AES-NI), else
//! on the `aes` crate's constant-time bitsliced fallback; either way a fixed-key permutation with
//! no secret-dependent table lookups.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Block};

/// The fixed public AES-128 key: `"pqtlsn/fkaes/v1!"`.
pub const FIXED_KEY: [u8; 16] = *b"pqtlsn/fkaes/v1!";

#[inline(always)]
fn sigma(x: u128) -> u128 {
    let (hi, lo) = (x >> 64, x as u64 as u128);
    ((hi ^ lo) << 64) | hi
}

#[inline(always)]
fn block(x: u128) -> Block {
    Array::from(x.to_le_bytes())
}

#[inline(always)]
fn word(b: &Block) -> u128 {
    u128::from_le_bytes(b.0)
}

/// `H_S` for one garbling.
#[derive(Clone)]
pub struct GarbleHash {
    pi: Aes128,
    s: u128,
}

impl GarbleHash {
    /// The hash keyed by the garbler's public `s`.
    #[must_use]
    pub fn new(s: u128) -> Self {
        Self { pi: Aes128::new(&Array::from(FIXED_KEY)), s }
    }

    /// The garbler's public key `S`.
    #[must_use]
    pub fn key(&self) -> u128 {
        self.s
    }

    /// `H_S(x, i)`.
    #[inline]
    #[must_use]
    pub fn hash(&self, x: u128, i: u64) -> u128 {
        let [h] = self.hash_n([x], [i]);
        h
    }

    /// `N` independent hashes in one pass through the cipher's parallel pipeline.
    #[inline]
    #[must_use]
    pub fn hash_n<const N: usize>(&self, x: [u128; N], i: [u64; N]) -> [u128; N] {
        let mut sig = [0u128; N];
        let mut blocks = [Block::default(); N];
        for k in 0..N {
            sig[k] = sigma(self.s ^ x[k] ^ u128::from(i[k]));
            blocks[k] = block(sig[k]);
        }
        self.pi.encrypt_blocks(&mut blocks);
        let mut out = [0u128; N];
        for k in 0..N {
            out[k] = word(&blocks[k]) ^ sig[k];
        }
        out
    }
}

/// Whether AES runs on hardware instructions on this CPU.
#[must_use]
pub fn hardware_accelerated() -> bool {
    aes::hardware_accelerated()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 197 Appendix C.1: the permutation is AES-128.
    #[test]
    fn aes128_known_answer() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        let mut b = Array::from(pt);
        Aes128::new(&Array::from(key)).encrypt_block(&mut b);
        assert_eq!(b.0, [0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a]);
    }

    #[test]
    fn definition_batching_and_separation() {
        let h = GarbleHash::new(0x0123_4567_89ab_cdef_0f1e_2d3c_4b5a_6978);
        let (x, i) = (0xdead_beef_u128 << 70 | 5, 77u64);
        // H_S(x, i) = AES(sigma(S ^ x ^ i)) ^ sigma(S ^ x ^ i), computed independently.
        let y = sigma(h.key() ^ x ^ u128::from(i));
        let mut b = block(y);
        Aes128::new(&Array::from(FIXED_KEY)).encrypt_block(&mut b);
        assert_eq!(h.hash(x, i), word(&b) ^ y);
        // sigma is the orthomorphism of GKWY §7.3: linear, and sigma(x) ^ x is a permutation
        // (here: injective on a sample, and linear).
        assert_eq!(sigma(x ^ y), sigma(x) ^ sigma(y));
        assert_eq!(sigma(1u128 << 64) ^ (1u128 << 64), 1);
        // Batched equals one at a time; index and key separate outputs.
        let xs = [x, x ^ 1, x ^ (1 << 100), 3];
        let is = [1u64, 2, 3, 4];
        let batch = h.hash_n(xs, is);
        for k in 0..4 {
            assert_eq!(batch[k], h.hash(xs[k], is[k]));
        }
        assert_ne!(h.hash(x, i), h.hash(x, i + 1));
        assert_ne!(h.hash(x, i), GarbleHash::new(h.key() ^ 1).hash(x, i));
    }
}
