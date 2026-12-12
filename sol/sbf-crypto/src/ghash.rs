//! Multiplication by a fixed `H` in GF(2^128) in GCM's bit order (NIST SP 800-38D section 6.3),
//! with two 4-bit tables of multiples of `H` (512 B per key) and the reduction deferred to the end
//! of each product. Table lookups are indexed by data, so this is not constant time, which on-chain
//! is no concern (everything it hashes is public once the secret is released).
//!
//! An element is `(hi, lo)`: the 16-byte block read as two big-endian words, the most significant
//! bit of `hi` the coefficient of `x^0`.
//!
//! Measured in SBF (`REACH_STUDIES_2026-12-12.md` section 2.2): 441 CU a block and 267 CU of setup,
//! against 795 for Shoup's single 4-bit table and 3,479 bit by bit.

/// Times `x`.
#[inline(always)]
const fn mulx(hi: u64, lo: u64) -> (u64, u64) {
    ((hi >> 1) ^ (0xe100_0000_0000_0000 & 0u64.wrapping_sub(lo & 1)), (lo >> 1) | (hi << 63))
}

/// Fills `m[2n], m[2n + 1]` with `n * v` for every nibble `n` (bit 3 of `n` the coefficient of
/// `x^0`) and returns `v * x^4`.
#[inline(always)]
fn build4(m: &mut [u64; 32], hi: u64, lo: u64) -> (u64, u64) {
    m[0] = 0;
    m[1] = 0;
    let (mut vh, mut vl) = (hi, lo);
    let mut i = 8;
    while i > 0 {
        m[(2 * i) & 31] = vh;
        m[(2 * i + 1) & 31] = vl;
        (vh, vl) = mulx(vh, vl);
        i >>= 1;
    }
    let mut i = 2;
    while i < 16 {
        let mut j = 1;
        while j < i {
            m[(2 * (i + j)) & 31] = m[(2 * i) & 31] ^ m[(2 * j) & 31];
            m[(2 * (i + j) + 1) & 31] = m[(2 * i + 1) & 31] ^ m[(2 * j + 1) & 31];
            j += 1;
        }
        i <<= 1;
    }
    (vh, vl)
}

/// The 256-bit unreduced product as a little-endian integer: the `x^0` coefficient is the top bit
/// of byte 31.
type Acc = [u8; 32];

#[inline(always)]
fn word_at(acc: &Acc, off: usize) -> u64 {
    let mut t = [0u8; 8];
    if let Some(w) = acc.get(off..off + 8) {
        t.copy_from_slice(w);
    }
    u64::from_le_bytes(t)
}

/// The accumulator reduced modulo `x^128 + x^7 + x^2 + x + 1`.
#[inline(always)]
fn fold(acc: &Acc) -> (u64, u64) {
    let (a0, a1, a2, a3) = (word_at(acc, 24), word_at(acc, 16), word_at(acc, 8), word_at(acc, 0));
    let a1 = a1 ^ a3 ^ (a3 >> 1) ^ (a3 >> 2) ^ (a3 >> 7);
    let a2 = a2 ^ (a3 << 63) ^ (a3 << 62) ^ (a3 << 57);
    let a0 = a0 ^ a2 ^ (a2 >> 1) ^ (a2 >> 2) ^ (a2 >> 7);
    let a1 = a1 ^ (a2 << 63) ^ (a2 << 62) ^ (a2 << 57);
    (a0, a1)
}

/// XORs `v` into the three words of `win`, lowest first.
#[inline(always)]
fn xor3(win: &mut [u8; 24], v: [u64; 3]) {
    let mut k = 0;
    while k < 3 {
        let mut t = [0u8; 8];
        t.copy_from_slice(&win[8 * k..8 * k + 8]);
        win[8 * k..8 * k + 8].copy_from_slice(&(u64::from_le_bytes(t) ^ v[k]).to_le_bytes());
        k += 1;
    }
}

/// The per-key state: `m[2n..]` is `n * H` with `n` the high nibble of a byte, `m[32 + 2n..]` with
/// `n` its low nibble. All-integer `repr(C)`, 512 B.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ghash {
    pub m: [u64; 64],
}

impl Ghash {
    pub const ZERO: Self = Self { m: [0; 64] };

    /// The tables for `H = (hi, lo)`.
    #[inline(never)]
    #[must_use]
    pub fn new(hi: u64, lo: u64) -> Self {
        let mut g = Self::ZERO;
        let (a, b) = g.m.split_at_mut(32);
        if let (Ok(a), Ok(b)) = (<&mut [u64; 32]>::try_from(a), <&mut [u64; 32]>::try_from(b)) {
            let (h4, l4) = build4(a, hi, lo);
            build4(b, h4, l4);
        }
        g
    }

    /// `(hi, lo) * H`.
    ///
    /// `X * H = sum_i (byte_i * H) * x^(8 i)`: the unreduced product is accumulated in a 32-byte
    /// buffer where multiplying by `x^(8 i)` is a byte offset, and folded once at the end. Bytes
    /// `j` and `j + 8` of the block are 64 bits apart, so their entries share three words. A loop
    /// on purpose: unrolled, the backend computes every table index first and spills them.
    #[inline(never)]
    #[must_use]
    pub fn mul(&self, hi: u64, lo: u64) -> (u64, u64) {
        let m = &self.m;
        let ent = |w: u64, j: usize| {
            let b = ((w >> (56 - 8 * (j & 7))) & 0xff) as usize;
            let (p, q) = ((b >> 4) & 15, b & 15);
            (m[2 * p] ^ m[32 + 2 * q], m[2 * p + 1] ^ m[33 + 2 * q])
        };
        let mut acc: Acc = [0; 32];
        let mut j = 0usize;
        while j < 8 {
            let (h, l) = ent(hi, j);
            let (h2, l2) = ent(lo, j);
            if let Some(win) = acc.get_mut(8 - j..).and_then(|s| s.first_chunk_mut::<24>()) {
                xor3(win, [l2, l ^ h2, h]);
            }
            j += 1;
        }
        fold(&acc)
    }
}
