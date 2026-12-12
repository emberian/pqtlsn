//! `GF(2^128) = GF(2)[x] / (x^128 + x^7 + x^2 + x + 1)`, constant time, no tables.
//!
//! Bit `i` of a `u128` is the coefficient of `x^i`. This is the field of the MPC engine's
//! information-theoretic MACs and of the OT-extension consistency check; GHASH is the same field
//! with bits reflected ([`mul_gcm`]).

/// Low 64 bits of the carry-less product, by integer multiplication with three-bit holes: in the
/// low word every bit position collects at most 16 partial products, and the sixteenth can only
/// carry out of the word.
#[inline(always)]
fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = 0x2222_2222_2222_2222;
    const M2: u64 = 0x4444_4444_4444_4444;
    const M3: u64 = 0x8888_8888_8888_8888;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

/// Full 64 x 64 -> 128 carry-less product.
#[inline(always)]
fn clmul64(x: u64, y: u64) -> u128 {
    let lo = bmul64(x, y);
    let hi = bmul64(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
    (u128::from(hi) << 64) | u128::from(lo)
}

/// Carry-less 128 x 128 -> 256 product as `(low, high)`.
#[inline]
#[must_use]
pub fn clmul(a: u128, b: u128) -> (u128, u128) {
    let (a0, a1) = (a as u64, (a >> 64) as u64);
    let (b0, b1) = (b as u64, (b >> 64) as u64);
    let lo = clmul64(a0, b0);
    let hi = clmul64(a1, b1);
    let mid = clmul64(a0 ^ a1, b0 ^ b1) ^ lo ^ hi;
    (lo ^ (mid << 64), hi ^ (mid >> 64))
}

/// Reduce a 256-bit polynomial modulo `x^128 + x^7 + x^2 + x + 1`.
#[inline]
#[must_use]
pub fn reduce(lo: u128, hi: u128) -> u128 {
    let t = (hi >> 127) ^ (hi >> 126) ^ (hi >> 121);
    lo ^ hi ^ (hi << 1) ^ (hi << 2) ^ (hi << 7) ^ t ^ (t << 1) ^ (t << 2) ^ (t << 7)
}

/// Field multiplication.
#[inline]
#[must_use]
pub fn mul(a: u128, b: u128) -> u128 {
    let (lo, hi) = clmul(a, b);
    reduce(lo, hi)
}

/// `sum_i a_i * b_i`, reducing once.
#[must_use]
pub fn inner_product(a: &[u128], b: &[u128]) -> u128 {
    let (mut lo, mut hi) = (0u128, 0u128);
    for (x, y) in a.iter().zip(b) {
        let (l, h) = clmul(*x, *y);
        lo ^= l;
        hi ^= h;
    }
    reduce(lo, hi)
}

/// `x^-1`: `x (x^127 + x^6 + x + 1) = x^128 + x^7 + x^2 + x = 1`.
#[cfg(any(test, target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const X_INV: u128 = (1 << 127) | (1 << 6) | (1 << 1) | 1;

/// `b x^-1`, without a branch on `b`.
#[cfg(any(test, target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
fn div_x(b: u128) -> u128 {
    (b >> 1) ^ (X_INV & 0u128.wrapping_sub(b & 1))
}

/// Horner's rule over a stream: `acc <- (acc + x) chi` per absorbed `x`, so after `x_1 .. x_n`
/// the value is `sum_j x_j chi^(n - j + 1)`.
///
/// On x86, x86_64 and aarch64 this is POLYVAL (RFC 8452) from RustCrypto's `polyval`, which runs
/// CLMUL / PMULL when the CPU has them and its constant-time portable multiply otherwise.
/// POLYVAL's field is this one with the bits of every element reversed: for `a' = rev(a) =
/// x^127 a(1/x)` the modulus becomes its reciprocal `x^128 + x^127 + x^126 + x^121 + 1`, and
/// `(a b)' = a' b' x^-127`. POLYVAL's product is `dot(a', b') = a' b' x^-128`, so `(a b)' =
/// dot(a', (b x^-1)')`: the key is `rev(chi x^-1)`, each block `rev(x)` (little-endian bytes,
/// POLYVAL's order), and the hash `rev(acc)`. Elsewhere it is [`mul`] one term at a time.
#[derive(Debug)]
pub struct Horner(imp::Horner);

impl Horner {
    /// An empty accumulator with multiplier `chi`.
    #[must_use]
    pub fn new(chi: u128) -> Self {
        Self(imp::Horner::new(chi))
    }

    /// `acc <- (acc + x) chi`.
    #[inline]
    pub fn absorb(&mut self, x: u128) {
        self.0.absorb(x);
    }

    /// The accumulated value; the accumulator restarts from zero with the same `chi`.
    #[must_use]
    pub fn take(&mut self) -> u128 {
        self.0.take()
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
mod imp {
    use polyval::universal_hash::{UhfBackend, UniversalHash as _};
    use polyval::{Block, ParBlocks, Polyval};
    use zeroize::Zeroize;

    fn block(x: u128) -> Block {
        x.reverse_bits().to_le_bytes().into()
    }

    /// POLYVAL keyed with `rev(chi x^-1)`; up to four reversed blocks wait for one aggregated
    /// four-block step.
    pub(super) struct Horner {
        state: Polyval,
        pending: [u128; 4],
        n: usize,
    }

    impl core::fmt::Debug for Horner {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("Horner").finish_non_exhaustive()
        }
    }

    impl Horner {
        pub(super) fn new(chi: u128) -> Self {
            Self { state: Polyval::new(&block(super::div_x(chi))), pending: [0; 4], n: 0 }
        }

        #[inline]
        pub(super) fn absorb(&mut self, x: u128) {
            self.pending[self.n] = x;
            self.n += 1;
            if self.n == 4 {
                let blocks: ParBlocks = self.pending.map(block).into();
                self.state.proc_par_blocks(&blocks);
                self.n = 0;
            }
        }

        pub(super) fn take(&mut self) -> u128 {
            for x in &self.pending[..self.n] {
                self.state.proc_block(&block(*x));
            }
            self.n = 0;
            let tag: [u8; 16] = self.state.finalize_reset().into();
            u128::from_le_bytes(tag).reverse_bits()
        }
    }

    impl Drop for Horner {
        fn drop(&mut self) {
            self.pending.zeroize();
        }
    }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
mod imp {
    #[derive(Debug)]
    pub(super) struct Horner {
        chi: u128,
        acc: u128,
    }

    impl Horner {
        pub(super) fn new(chi: u128) -> Self {
            Self { chi, acc: 0 }
        }

        #[inline]
        pub(super) fn absorb(&mut self, x: u128) {
            self.acc = super::mul(self.acc ^ x, self.chi);
        }

        pub(super) fn take(&mut self) -> u128 {
            core::mem::take(&mut self.acc)
        }
    }
}

/// `sum_g chi^(g + 1) v[g]`: [`Horner`] over `v` from its last element.
#[must_use]
pub fn powers_dot(v: &[u128], chi: u128) -> u128 {
    let mut h = Horner::new(chi);
    for x in v.iter().rev() {
        h.absorb(*x);
    }
    h.take()
}

/// GHASH multiplication: the operands are big-endian blocks whose most significant bit is the
/// coefficient of `x^0` (NIST SP 800-38D).
#[inline]
#[must_use]
pub fn mul_gcm(x: u128, y: u128) -> u128 {
    mul(x.reverse_bits(), y.reverse_bits()).reverse_bits()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow(a: u128, b: u128) -> u128 {
        let (mut r, mut a) = (0u128, a);
        for i in 0..128 {
            if (b >> i) & 1 == 1 {
                r ^= a;
            }
            let top = a >> 127;
            a = (a << 1) ^ (top * 0x87);
        }
        r
    }

    #[test]
    fn matches_shift_and_add() {
        let mut x: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
        let mut y: u128 = 0xdead_beef_cafe_f00d_0bad_c0de_1234_5678;
        for _ in 0..500 {
            assert_eq!(mul(x, y), slow(x, y));
            x = slow(x, 0x1_0000_0000_0000_0003) ^ y.rotate_left(17);
            y = slow(y, x | 1) ^ 0x9e37_79b9;
        }
        assert_eq!(mul(u128::MAX, u128::MAX), slow(u128::MAX, u128::MAX));
        assert_eq!(mul(1, y), y);
        assert_eq!(inner_product(&[x, y, 7], &[y, x, 9]), slow(7, 9));
    }

    /// xorshift128+ over two words: test inputs only.
    fn rng(s: &mut (u64, u64)) -> u128 {
        let mut word = || {
            let (mut a, b) = *s;
            a ^= a << 23;
            a ^= a >> 17;
            a ^= b ^ (b >> 26);
            *s = (b, a);
            a.wrapping_add(b)
        };
        (u128::from(word()) << 64) | u128::from(word())
    }

    const EDGES: [u128; 10] = [0, 1, 2, 3, 1 << 127, 1 << 64, (1 << 64) - 1, u128::MAX, X_INV, 0x87];

    /// One absorbed term is one product: the bit-reversal mapping onto POLYVAL (and the `x^-1`
    /// in its key) against the portable multiply, on edge and random operands.
    #[test]
    fn horner_single_term_is_mul() {
        let mut s = (0x9e37_79b9_7f4a_7c15, 0xbf58_476d_1ce4_e5b9);
        let mut pairs: Vec<(u128, u128)> = EDGES.iter().flat_map(|a| EDGES.iter().map(move |b| (*a, *b))).collect();
        pairs.extend((0..100_000).map(|_| (rng(&mut s), rng(&mut s))));
        pairs.extend((0..128).flat_map(|i| (0..128).step_by(9).map(move |j| (1u128 << i, 1u128 << j))));
        for (a, b) in pairs {
            let mut h = Horner::new(b);
            h.absorb(a);
            assert_eq!(h.take(), mul(a, b), "{a:#x} * {b:#x}");
        }
        assert_eq!(div_x(1), X_INV);
        assert_eq!(mul(div_x(0x1234_5678), 2), 0x1234_5678);
    }

    /// Streams of every length around the four-block step, `take` restarting the accumulator,
    /// and [`powers_dot`] against one power at a time.
    #[test]
    fn horner_streams_match_one_term_at_a_time() {
        let mut s = (0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210);
        let chis: Vec<u128> = EDGES.into_iter().chain((0..6).map(|_| rng(&mut s))).collect();
        for chi in chis {
            let mut h = Horner::new(chi);
            for n in [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 64, 65, 257] {
                let v: Vec<u128> = (0..n).map(|i| if i % 5 == 0 { EDGES[i % EDGES.len()] } else { rng(&mut s) }).collect();
                let want = v.iter().fold(0u128, |acc, x| slow(acc ^ x, chi));
                for x in &v {
                    h.absorb(*x);
                }
                assert_eq!(h.take(), want, "n = {n}, chi = {chi:#x}");
                let (mut direct, mut p) = (0u128, chi);
                for x in &v {
                    direct ^= slow(*x, p);
                    p = slow(p, chi);
                }
                assert_eq!(powers_dot(&v, chi), direct, "n = {n}, chi = {chi:#x}");
            }
        }
    }

    #[test]
    fn gcm_convention() {
        // NIST GCM test case 2: H = AES_0(0), C = 0388dace60b6a392f328c2b971b2fe78, GHASH = f38cbb1ad69223dcc3457ae5b6b0f885.
        let h = 0x66e94bd4ef8a2c3b884cfa59ca342b2eu128;
        let c = 0x0388dace60b6a392f328c2b971b2fe78u128;
        let len = 0x00000000000000000000000000000080u128;
        let y = mul_gcm(mul_gcm(c, h) ^ len, h);
        assert_eq!(y, 0xf38cbb1ad69223dcc3457ae5b6b0f885u128);
    }
}
