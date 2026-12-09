//! A tweakable correlation-robust hash: Matyas-Meyer-Oseas over the ChaCha20 permutation.
//!
//! `H(x, y, tweak) = P(c || x || y || tweak) + (c || x || y || tweak)` where `P` is the 20-round
//! ChaCha permutation, `c` a domain constant, and `+` the word-wise addition of the ChaCha block
//! function. The input encoding is injective and the tweak occupies its own state words (it is
//! concatenated, never XORed into the data), so in the ideal-permutation model the function is a
//! tweakable circular correlation-robust hash: outputs on inputs offset by an unknown `Delta` are
//! unpredictable without querying the permutation on a state that contains `Delta`.

use crate::chacha20;

/// `"pqtlsn ccr hash!"`.
const DOMAIN: [u32; 4] = [
    u32::from_le_bytes(*b"pqtl"),
    u32::from_le_bytes(*b"sn c"),
    u32::from_le_bytes(*b"cr h"),
    u32::from_le_bytes(*b"ash!"),
];

#[inline(always)]
fn put(s: &mut [u32; 16], at: usize, v: u128) {
    s[at] = v as u32;
    s[at + 1] = (v >> 32) as u32;
    s[at + 2] = (v >> 64) as u32;
    s[at + 3] = (v >> 96) as u32;
}

#[inline(always)]
fn get(s: &[u32; 16], at: usize) -> u128 {
    u128::from(s[at]) | (u128::from(s[at + 1]) << 32) | (u128::from(s[at + 2]) << 64) | (u128::from(s[at + 3]) << 96)
}

/// The full 512-bit output as four 128-bit blocks.
#[inline]
#[must_use]
pub fn hash4(x: u128, y: u128, tweak: u128) -> [u128; 4] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&DOMAIN);
    put(&mut s, 4, x);
    put(&mut s, 8, y);
    put(&mut s, 12, tweak);
    let o = chacha20::block_words(&s);
    [get(&o, 0), get(&o, 4), get(&o, 8), get(&o, 12)]
}

/// One 128-bit output block.
#[inline]
#[must_use]
pub fn hash(x: u128, tweak: u128) -> u128 {
    hash4(x, 0, tweak)[0]
}

/// A tweak from a 32-bit domain tag, a 32-bit sub-index and a 64-bit counter.
#[inline]
#[must_use]
pub const fn tweak(domain: u32, sub: u32, counter: u64) -> u128 {
    ((domain as u128) << 96) | ((sub as u128) << 64) | counter as u128
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_inputs_and_tweaks_give_distinct_outputs() {
        let a = hash4(1, 2, 3);
        assert_ne!(a, hash4(1, 2, 4));
        assert_ne!(a, hash4(1, 3, 3));
        assert_ne!(a, hash4(2, 2, 3));
        assert_ne!(a[0], a[1]);
        assert_eq!(hash(1, 3), hash4(1, 0, 3)[0]);
        assert_eq!(tweak(1, 2, 3), (1u128 << 96) | (2u128 << 64) | 3);
        // Avalanche sanity: flipping one input bit changes about half the output bits.
        let d = (hash(5, 9) ^ hash(5 ^ (1 << 77), 9)).count_ones();
        assert!((32..=96).contains(&d), "{d}");
    }
}
