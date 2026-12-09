//! Prime fields `F_p` for pseudo-Mersenne `p = 2^K - C`, constant time.
//!
//! Two instances matter: [`Fe25519`] (`2^255 - 19`, the X25519 leg of `X25519MLKEM768` and its
//! elliptic-curve-to-field conversion) and [`Fe1305`] (`2^130 - 5`, Poly1305 tags computed on
//! additive shares). Elements are four little-endian 64-bit limbs, always fully reduced.

use crate::ct::mask64;
use crate::rng::Prg;
use zeroize::Zeroize;

/// An element of `F_p`, `p = 2^K - C`, with `130 <= K <= 255` and `C < 2^16`.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Fp<const K: u32, const C: u64>(pub(crate) [u64; 4]);

/// `F_{2^255 - 19}`.
pub type Fe25519 = Fp<255, 19>;
/// `F_{2^130 - 5}`.
pub type Fe1305 = Fp<130, 5>;

impl<const K: u32, const C: u64> core::fmt::Debug for Fp<K, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Fp<{K},{C}>(0x")?;
        for l in self.0.iter().rev() {
            write!(f, "{l:016x}")?;
        }
        write!(f, ")")
    }
}

impl<const K: u32, const C: u64> Zeroize for Fp<K, C> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[inline(always)]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = u128::from(a) + u128::from(b) + u128::from(carry);
    (t as u64, (t >> 64) as u64)
}

#[inline(always)]
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = u128::from(a).wrapping_sub(u128::from(b)).wrapping_sub(u128::from(borrow));
    (t as u64, ((t >> 64) as u64) & 1)
}

impl<const K: u32, const C: u64> Fp<K, C> {
    pub const ZERO: Self = Self([0; 4]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    /// Bit length of the modulus.
    pub const BITS: u32 = K;

    /// The modulus as limbs.
    #[must_use]
    pub const fn modulus() -> [u64; 4] {
        // 2^K - C: all ones below bit K, minus (C - 1).
        let mut m = [0u64; 4];
        let mut i = 0;
        while i < 4 {
            let lo = 64 * i as u32;
            m[i] = if K >= lo + 64 {
                u64::MAX
            } else if K > lo {
                (1u64 << (K - lo)) - 1
            } else {
                0
            };
            i += 1;
        }
        m[0] -= C - 1;
        m
    }

    /// Subtract `p` if the value is at least `p` (the value must be below `2p`).
    #[inline]
    fn cond_sub_p(v: [u64; 4]) -> [u64; 4] {
        let p = Self::modulus();
        let mut r = [0u64; 4];
        let mut borrow = 0;
        for i in 0..4 {
            let (d, b) = sbb(v[i], p[i], borrow);
            r[i] = d;
            borrow = b;
        }
        let keep = mask64(borrow == 1); // borrowed: v < p, keep v
        [
            (v[0] & keep) | (r[0] & !keep),
            (v[1] & keep) | (r[1] & !keep),
            (v[2] & keep) | (r[2] & !keep),
            (v[3] & keep) | (r[3] & !keep),
        ]
    }

    /// Reduce a value of up to 512 bits.
    fn reduce_wide(t: [u64; 8]) -> Self {
        // t = lo + 2^K * hi == lo + C * hi (mod p). Each fold removes about K - 16 bits; four
        // folds bring any 512-bit value below 2^K + 2^32 < 2p for every supported K.
        let (w, s) = ((K / 64) as usize, K % 64);
        let fold = |t: [u64; 8]| -> [u64; 8] {
            let mut out = [0u64; 8];
            let mut carry: u128 = 0;
            for i in 0..8 {
                let lo = if i < w {
                    t[i]
                } else if i == w && s != 0 {
                    t[i] & ((1u64 << s) - 1)
                } else {
                    0
                };
                let j = i + w;
                let hi = if j < 8 {
                    let a = if s == 0 { t[j] } else { t[j] >> s };
                    let b = if s != 0 && j + 1 < 8 { t[j + 1] << (64 - s) } else { 0 };
                    a | b
                } else {
                    0
                };
                let acc = u128::from(lo) + u128::from(hi) * u128::from(C) + carry;
                out[i] = acc as u64;
                carry = acc >> 64;
            }
            debug_assert_eq!(carry, 0);
            out
        };
        let r = fold(fold(fold(fold(t))));
        debug_assert_eq!(r[4] | r[5] | r[6] | r[7], 0);
        let mut v = [r[0], r[1], r[2], r[3]];
        v = Self::cond_sub_p(v);
        v = Self::cond_sub_p(v);
        Self(v)
    }

    #[must_use]
    pub fn from_u64(v: u64) -> Self {
        Self::reduce_wide([v, 0, 0, 0, 0, 0, 0, 0])
    }

    /// The element `bytes mod p` for up to 32 little-endian bytes.
    #[must_use]
    pub fn from_bytes_le(bytes: &[u8]) -> Self {
        assert!(bytes.len() <= 32);
        let mut b = [0u8; 32];
        b[..bytes.len()].copy_from_slice(bytes);
        let mut t = [0u64; 8];
        for i in 0..4 {
            t[i] = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
        }
        b.zeroize();
        Self::reduce_wide(t)
    }

    /// The element `bytes mod p` for exactly 64 little-endian bytes (near-uniform sampling).
    #[must_use]
    pub fn from_wide_bytes_le(bytes: &[u8; 64]) -> Self {
        let mut t = [0u64; 8];
        for i in 0..8 {
            t[i] = u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap());
        }
        Self::reduce_wide(t)
    }

    /// Canonical little-endian encoding.
    #[must_use]
    pub fn to_bytes_le(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[8 * i..8 * i + 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    /// The canonical representative as limbs.
    #[must_use]
    pub fn limbs(&self) -> [u64; 4] {
        self.0
    }

    /// A uniform element.
    #[must_use]
    pub fn random(prg: &mut Prg) -> Self {
        let mut w = [0u8; 64];
        prg.fill(&mut w);
        let r = Self::from_wide_bytes_le(&w);
        w.zeroize();
        r
    }

    #[inline]
    #[must_use]
    pub fn add(&self, o: &Self) -> Self {
        let mut r = [0u64; 4];
        let mut c = 0;
        for i in 0..4 {
            let (s, cc) = adc(self.0[i], o.0[i], c);
            r[i] = s;
            c = cc;
        }
        debug_assert_eq!(c, 0);
        Self(Self::cond_sub_p(r))
    }

    #[inline]
    #[must_use]
    pub fn neg(&self) -> Self {
        let p = Self::modulus();
        let mut r = [0u64; 4];
        let mut b = 0;
        for i in 0..4 {
            let (d, bb) = sbb(p[i], self.0[i], b);
            r[i] = d;
            b = bb;
        }
        // p - 0 = p must map to 0.
        Self(Self::cond_sub_p(r))
    }

    #[inline]
    #[must_use]
    pub fn sub(&self, o: &Self) -> Self {
        self.add(&o.neg())
    }

    #[must_use]
    pub fn mul(&self, o: &Self) -> Self {
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry: u128 = 0;
            for j in 0..4 {
                let acc = u128::from(t[i + j]) + u128::from(self.0[i]) * u128::from(o.0[j]) + carry;
                t[i + j] = acc as u64;
                carry = acc >> 64;
            }
            t[i + 4] = carry as u64;
        }
        Self::reduce_wide(t)
    }

    #[inline]
    #[must_use]
    pub fn square(&self) -> Self {
        self.mul(self)
    }

    /// `self^e` for a public exponent given as little-endian limbs.
    #[must_use]
    pub fn pow(&self, e: &[u64; 4]) -> Self {
        let mut acc = Self::ONE;
        for i in (0..256).rev() {
            acc = acc.square();
            if (e[i / 64] >> (i % 64)) & 1 == 1 {
                acc = acc.mul(self);
            }
        }
        acc
    }

    /// The inverse (`0` maps to `0`), by Fermat.
    #[must_use]
    pub fn invert(&self) -> Self {
        let mut e = Self::modulus();
        e[0] -= 2; // p is odd and far above 2, no borrow
        self.pow(&e)
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        core::hint::black_box(self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    /// `if choice { a } else { b }` without a branch.
    #[inline]
    #[must_use]
    pub fn select(choice: bool, a: &Self, b: &Self) -> Self {
        let m = mask64(choice);
        Self([
            (a.0[0] & m) | (b.0[0] & !m),
            (a.0[1] & m) | (b.0[1] & !m),
            (a.0[2] & m) | (b.0[2] & !m),
            (a.0[3] & m) | (b.0[3] & !m),
        ])
    }

    /// Bit `i` of the canonical representative.
    #[inline]
    #[must_use]
    pub fn bit(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    /// `2^i` as a field element (`i < K`).
    #[must_use]
    pub fn pow2(i: usize) -> Self {
        assert!((i as u32) < K);
        let mut l = [0u64; 4];
        l[i / 64] = 1 << (i % 64);
        Self(l)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise<const K: u32, const C: u64>() {
        type F<const K: u32, const C: u64> = Fp<K, C>;
        let mut prg = Prg::new(&[3u8; 32], u64::from(K));
        let p = F::<K, C>::modulus();
        // p - 1 is -1.
        let mut m1 = p;
        m1[0] -= 1;
        let minus_one: F<K, C> = Fp(m1);
        assert_eq!(minus_one.add(&F::ONE), F::ZERO);
        assert_eq!(minus_one.mul(&minus_one), F::ONE);
        assert_eq!(F::<K, C>::ZERO.neg(), F::ZERO);
        // 2^K = C.
        assert_eq!(F::<K, C>::pow2(K as usize - 1).add(&F::pow2(K as usize - 1)), F::from_u64(C));
        for _ in 0..200 {
            let (a, b, c) = (F::<K, C>::random(&mut prg), F::random(&mut prg), F::random(&mut prg));
            assert_eq!(a.add(&b).sub(&b), a);
            assert_eq!(a.mul(&b), b.mul(&a));
            assert_eq!(a.mul(&b.add(&c)), a.mul(&b).add(&a.mul(&c)));
            assert_eq!(a.mul(&b).mul(&c), a.mul(&b.mul(&c)));
            if !a.is_zero() {
                assert_eq!(a.mul(&a.invert()), F::ONE);
            }
            assert_eq!(F::<K, C>::from_bytes_le(&a.to_bytes_le()), a);
            let mut rebuilt = F::<K, C>::ZERO;
            for i in 0..K as usize {
                if a.bit(i) {
                    rebuilt = rebuilt.add(&F::pow2(i));
                }
            }
            assert_eq!(rebuilt, a);
            assert_eq!(F::select(true, &a, &b), a);
            assert_eq!(F::select(false, &a, &b), b);
        }
    }

    #[test]
    fn field_axioms_25519_and_1305() {
        exercise::<255, 19>();
        exercise::<130, 5>();
    }

    #[test]
    fn known_values() {
        // 2^255 - 19 and 2^130 - 5.
        assert_eq!(Fe25519::modulus(), [u64::MAX - 18, u64::MAX, u64::MAX, u64::MAX >> 1]);
        assert_eq!(Fe1305::modulus(), [u64::MAX - 4, u64::MAX, 3, 0]);
        // All-ones 32 bytes is 2^256 - 1 = 2 * 19 - 1 = 37 mod 2^255 - 19.
        assert_eq!(Fe25519::from_bytes_le(&[0xff; 32]), Fe25519::from_u64(37));
    }
}
