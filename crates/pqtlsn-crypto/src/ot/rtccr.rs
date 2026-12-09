//! The hash of three-halves garbling: a *randomized tweakable circular correlation robust* (RTCCR)
//! family, as Rosulek and Roy, *Three Halves Make a Whole?*, CRYPTO 2021 (ePrint 2021/749),
//! Def. 2, Lemma 5, Lemma 6 and the instantiations of App. A, recommend it (§2.3):
//!
//! ```text
//! sigma(X_L || X_R) = alpha X_L || alpha X_R            (in GF(2^64), alpha = x, App. A.1)
//! F_k(Y)            = AES_k(Y) xor sigma(Y)              (k uniform per garbling)
//! U(tau)            = u_L tau || u_R tau                 (u_L, u_R uniform in GF(2^64), App. A.2)
//! H(X, tau)         = F_k(X xor U(tau))
//! ```
//!
//! `X_L` is the low 64 bits of a `u128`, `X_R` the high 64; `GF(2^64)` is `GF(2)[x] / (x^64 + x^4 +
//! x^3 + x + 1)`. The garbler draws `(k, u_L, u_R)` for each garbling and publishes them with it,
//! after all of its queries, which is the order Def. 2 requires.
//!
//! **What the scheme needs and why this meets it.** Three-halves needs `H` with `(kappa + d)/2 = 65`
//! output bits that is RTCCR for the linear maps `L_ab(Delta) = 0 || (a Delta_L xor b Delta_R)`,
//! `a, b in {0, 1}` (Thm. 3). The caller keeps bits `0..=64` of [`SlicedHash::hash_n`]: the low 64
//! bits, where `L_ab` lands, and bit 64, where it contributes nothing. Truncation keeps CCR.
//! * Lemma 5: with `AES_k` an ideal permutation for fixed `k`, `F_k` is CCR for a class `L` if
//!   `sigma` is linear and `sigma xor L` is invertible for every `L` in it. Here `sigma xor L_ab` acts
//!   on `(Delta_L, Delta_R)` as `[[alpha + a, b], [0, alpha]]` over `GF(2^64)`, with determinant
//!   `alpha (alpha + a)`, nonzero because `alpha` is neither 0 nor 1. The bound is `5 q^2 / 2^128`
//!   for `q` queries (the five bad events of the proof, each at most `q^2 / 2^n`).
//! * `alpha = x` is also outside `GF(4)`, so `sigma` serves the wider class `L_abcd` of the paper's
//!   §6.2 as well (App. A.1); that optimization is not used here.
//! * Lemma 6: `F_k` is a PRF for uniform `k` (AES a PRP, `sigma` public and linear), and
//!   `(X, tau) -> X xor U(tau)` is universal (`tau != tau'` collide with probability `2^-64` per
//!   half, since `u_L, u_R` are uniform), so `{H_{k,U}}` is RTCCR.
//!
//! **Why not [`super::aes_hash::GarbleHash`].** That hash is GKWY's `MMO_sigma` with the
//! orthomorphism `sigma(hi || lo) = (hi xor lo) || hi`, fixed public key, and the tweak xored in.
//! It is circular correlation robust for the maps `0` and identity (what half-gates needs), but
//! Lemma 5 fails for `L_ab`: `sigma xor L_ab` has a kernel for some `(a, b)` whichever half carries
//! the label (test `gkwy_sigma_is_singular_for_a_sliced_map`). And the tweak enters as `S xor tau`,
//! which is not a universal hash of `(X, tau)`, so Lemma 6 does not apply. Both are changed here.
//!
//! The model is classical, as for every 128-bit-label garbling: a recorded transcript gives a
//! quantum adversary nothing better than a search for the 127-bit offset.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Block};

/// `x^64 + x^4 + x^3 + x + 1`, without the leading term.
const POLY: u64 = 0x1b;

/// Multiply by `x` in `GF(2^64)`, without branching on the value.
#[inline(always)]
#[must_use]
pub fn gf64_mul_x(v: u64) -> u64 {
    (v << 1) ^ (POLY & 0u64.wrapping_sub(v >> 63))
}

/// Multiply in `GF(2^64)` (shift and add, branch-free).
#[must_use]
pub fn gf64_mul(a: u64, b: u64) -> u64 {
    let (mut acc, mut a) = (0u64, a);
    for i in 0..64 {
        acc ^= a & 0u64.wrapping_sub((b >> i) & 1);
        a = gf64_mul_x(a);
    }
    acc
}

/// `sigma(X_L || X_R) = x X_L || x X_R`.
#[inline(always)]
#[must_use]
pub fn sigma(v: u128) -> u128 {
    u128::from(gf64_mul_x(v as u64)) | (u128::from(gf64_mul_x((v >> 64) as u64)) << 64)
}

/// One member `H_{k,U}` of the family.
#[derive(Clone)]
pub struct SlicedHash {
    pi: Aes128,
    key: u128,
    u: u128,
    /// `U(b << 8i)` for every byte position `i` and byte `b`: `U` is `GF(2)`-linear in `tau`.
    table: Box<[[u128; 256]; 8]>,
}

impl SlicedHash {
    /// The member with AES key `key` and `u = u_L || u_R` (low half `u_L`).
    #[must_use]
    pub fn new(key: u128, u: u128) -> Self {
        let (ul, ur) = (u as u64, (u >> 64) as u64);
        let mut basis = [0u128; 64];
        let (mut l, mut r) = (ul, ur);
        for b in &mut basis {
            *b = u128::from(l) | (u128::from(r) << 64);
            l = gf64_mul_x(l);
            r = gf64_mul_x(r);
        }
        let mut table = Box::new([[0u128; 256]; 8]);
        for (i, row) in table.iter_mut().enumerate() {
            for (byte, e) in row.iter_mut().enumerate() {
                *e = (0..8).filter(|bit| byte >> bit & 1 == 1).fold(0, |acc, bit| acc ^ basis[8 * i + bit]);
            }
        }
        Self { pi: Aes128::new(&Array::from(key.to_le_bytes())), key, u, table }
    }

    /// The public description `(k, u)`, sent with the garbling.
    #[must_use]
    pub fn params(&self) -> (u128, u128) {
        (self.key, self.u)
    }

    /// `U(tau)`.
    #[inline(always)]
    #[must_use]
    pub fn tweak(&self, tau: u64) -> u128 {
        let b = tau.to_le_bytes();
        self.table[0][b[0] as usize]
            ^ self.table[1][b[1] as usize]
            ^ self.table[2][b[2] as usize]
            ^ self.table[3][b[3] as usize]
            ^ self.table[4][b[4] as usize]
            ^ self.table[5][b[5] as usize]
            ^ self.table[6][b[6] as usize]
            ^ self.table[7][b[7] as usize]
    }

    /// `N` hashes `H(x_i, tau_i)` in one pass through the cipher's parallel pipeline, all 128 bits.
    #[inline]
    #[must_use]
    pub fn hash_n<const N: usize>(&self, x: [u128; N], tau: [u64; N]) -> [u128; N] {
        let mut y = [0u128; N];
        let mut blocks = [Block::default(); N];
        for k in 0..N {
            y[k] = x[k] ^ self.tweak(tau[k]);
            blocks[k] = Array::from(y[k].to_le_bytes());
        }
        self.pi.encrypt_blocks(&mut blocks);
        let mut out = [0u128; N];
        for k in 0..N {
            out[k] = u128::from_le_bytes(blocks[k].0) ^ sigma(y[k]);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Degree of a `GF(2)` polynomial held in a `u128` (`None` for zero).
    fn deg(p: u128) -> Option<u32> {
        (p != 0).then(|| 127 - p.leading_zeros())
    }

    fn poly_mod(mut a: u128, m: u128) -> u128 {
        let dm = deg(m).unwrap();
        while let Some(da) = deg(a) {
            if da < dm {
                break;
            }
            a ^= m << (da - dm);
        }
        a
    }

    fn poly_gcd(mut a: u128, mut b: u128) -> u128 {
        while b != 0 {
            let r = poly_mod(a, b);
            a = b;
            b = r;
        }
        a
    }

    /// `x^64 + x^4 + x^3 + x + 1` is irreducible (Rabin's test: `x^(2^64) = x` mod `f`, and
    /// `gcd(x^(2^32) - x, f) = 1`; 2 is the only prime dividing 64), so `GF(2^64)` is a field,
    /// which both `U` (universality) and `sigma` (invertibility) need.
    #[test]
    fn the_modulus_is_irreducible() {
        let f = (1u128 << 64) | u128::from(POLY);
        let mut p = 2u64; // x
        for k in 1..=64 {
            p = gf64_mul(p, p); // x^(2^k)
            if k == 32 {
                assert_eq!(poly_gcd(f, u128::from(p ^ 2)), 1, "x^(2^32) - x shares a factor with f");
            }
        }
        assert_eq!(p, 2, "x^(2^64) != x");
    }

    #[test]
    fn field_arithmetic() {
        // x * x^63 = x^64 = x^4 + x^3 + x + 1.
        assert_eq!(gf64_mul(2, 1 << 63), POLY);
        assert_eq!(gf64_mul_x(1 << 63), POLY);
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..200 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let (a, b, c) = (s, s.rotate_left(17) ^ 0x55, s.rotate_left(41));
            assert_eq!(gf64_mul(a, b), gf64_mul(b, a));
            assert_eq!(gf64_mul(a, b ^ c), gf64_mul(a, b) ^ gf64_mul(a, c));
            assert_eq!(gf64_mul(gf64_mul(a, b), c), gf64_mul(a, gf64_mul(b, c)));
            assert_eq!(gf64_mul_x(a), gf64_mul(a, 2));
        }
    }

    /// `alpha = x` is not in `GF(4)` (`x^4 != x`), and `sigma xor L_ab` is invertible for every
    /// `(a, b)`: shown by exhibiting its inverse, `[[alpha + a, b], [0, alpha]]^-1`.
    #[test]
    fn sigma_meets_lemma_5_for_the_sliced_maps() {
        let x4 = gf64_mul(gf64_mul(2, 2), gf64_mul(2, 2));
        assert_ne!(x4, 2);
        let inv = |v: u64| {
            // v^(2^64 - 2)
            let (mut r, mut b) = (1u64, v);
            for i in 0..64 {
                if (u64::MAX - 1) >> i & 1 == 1 {
                    r = gf64_mul(r, b);
                }
                b = gf64_mul(b, b);
            }
            r
        };
        for a in 0..2u64 {
            for b in 0..2u64 {
                let m = |d: u128| sigma(d) ^ u128::from((a * (d as u64)) ^ (b * ((d >> 64) as u64)));
                // Solve m(d) = y for d: d_R = y_R / alpha, d_L = (y_L - b d_R) / (alpha + a).
                let solve = |y: u128| {
                    let dr = gf64_mul((y >> 64) as u64, inv(2));
                    let dl = gf64_mul(y as u64 ^ (b * dr), inv(2 ^ a));
                    u128::from(dl) | (u128::from(dr) << 64)
                };
                let mut s = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128 ^ (a << 9 | b << 3) as u128;
                for _ in 0..64 {
                    s = s.rotate_left(29).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835) | 1;
                    assert_eq!(solve(m(s)), s, "(a, b) = ({a}, {b})");
                }
            }
        }
    }

    /// GKWY's orthomorphism, as used by [`super::super::aes_hash`], is not enough for three-halves:
    /// for each choice of the half that carries the label, some `L_ab` makes `sigma xor L_ab`
    /// singular, so Lemma 5 cannot be applied.
    #[test]
    fn gkwy_sigma_is_singular_for_a_sliced_map() {
        let gkwy = |x: u128| {
            let (hi, lo) = (x >> 64, x as u64 as u128);
            ((hi ^ lo) << 64) | hi
        };
        let v = 0xdead_beef_u128;
        // Label bits in the low half; the map adding the high half there. Kernel: hi = lo = v.
        let d = (v << 64) | v;
        assert_eq!(gkwy(d) ^ (d >> 64), 0);
        // Label bits in the high half; the map adding the low half there. Kernel: hi = 0, lo = v.
        assert_eq!(gkwy(v) ^ (v << 64), 0);
    }

    /// Definition, batching, tweak linearity and separation; and the PRF key matters.
    #[test]
    fn definition_and_tweak() {
        let h = SlicedHash::new(0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100, 0x1234_5678_9abc_def0_0fed_cba9_8765_4321);
        let (ul, ur) = (0x0fed_cba9_8765_4321u64, 0x1234_5678_9abc_def0u64);
        for tau in [0u64, 1, 2, 3, 255, 256, 0xdead_beef, u64::MAX] {
            assert_eq!(h.tweak(tau), u128::from(gf64_mul(ul, tau)) | (u128::from(gf64_mul(ur, tau)) << 64));
        }
        assert_eq!(h.tweak(5) ^ h.tweak(9), h.tweak(5 ^ 9));
        let (x, tau) = (0xdead_beef_u128 << 70 | 5, 77u64);
        let y = x ^ h.tweak(tau);
        let mut b = Array::from(y.to_le_bytes());
        Aes128::new(&Array::from(h.params().0.to_le_bytes())).encrypt_block(&mut b);
        let [one] = h.hash_n([x], [tau]);
        assert_eq!(one, u128::from_le_bytes(b.0) ^ sigma(y));
        let xs = [x, x ^ 1, x ^ (1 << 100), 3, 4, 5];
        let ts = [1u64, 2, 3, 4, 5, 6];
        let batch = h.hash_n(xs, ts);
        for k in 0..6 {
            assert_eq!(batch[k], h.hash_n([xs[k]], [ts[k]])[0]);
        }
        let [a, b2] = h.hash_n([x, x], [tau, tau + 1]);
        assert_ne!(a, b2);
        let other = SlicedHash::new(h.params().0 ^ 1, h.params().1);
        assert_ne!(other.hash_n([x], [tau])[0], a);
    }
}
