//! Wei25519: the short-Weierstrass model `y^2 = x^3 + a x + b` of Curve25519.
//!
//! With `A = 486662` and Curve25519 written `v^2 = u^3 + A u^2 + u`, the map is `x = u + A/3`,
//! `y = v`, and `a = 1 - A^2/3`, `b = (2 A^3 - 9 A) / 27`. Points are affine and carry both
//! coordinates, which is what the affine addition law evaluated inside the MPC needs.

use crate::field::Fe25519;
use crate::rng::Prg;
use crate::x25519;
use zeroize::Zeroize;

const MONTGOMERY_A: u64 = 486_662;

/// The prime subgroup order `l = 2^252 + 27742317777372353535851937790883648493`, little endian.
pub const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn montgomery_a() -> Fe25519 {
    Fe25519::from_u64(MONTGOMERY_A)
}

/// The coefficient `a = 1 - A^2 / 3`.
#[must_use]
pub fn curve_a() -> Fe25519 {
    let a = montgomery_a();
    Fe25519::ONE.sub(&a.square().mul(&Fe25519::from_u64(3).invert()))
}

/// The coefficient `b = (2 A^3 - 9 A) / 27`.
#[must_use]
pub fn curve_b() -> Fe25519 {
    let a = montgomery_a();
    let two_a3 = Fe25519::from_u64(2).mul(&a.square().mul(&a));
    let nine_a = Fe25519::from_u64(9).mul(&a);
    two_a3.sub(&nine_a).mul(&Fe25519::from_u64(27).invert())
}

/// `A / 3`: `x = u + delta`.
#[must_use]
pub fn delta() -> Fe25519 {
    montgomery_a().mul(&Fe25519::from_u64(3).invert())
}

/// `v >> s` for `0 < s < 64`.
fn shr(v: [u64; 4], s: u32) -> [u64; 4] {
    let mut r = [0u64; 4];
    for i in 0..4 {
        r[i] = v[i] >> s;
        if i + 1 < 4 {
            r[i] |= v[i + 1] << (64 - s);
        }
    }
    r
}

/// A square root of `x` if one exists; of the two roots, the one whose canonical encoding has an
/// even least-significant bit. Variable time.
///
/// Since `p = 5 mod 8`, `r = x^((p + 3) / 8)` satisfies `r^2 = x` or `r^2 = -x` whenever `x` is a
/// square; in the second case `r * sqrt(-1)` is a root, with `sqrt(-1) = 2^((p - 1) / 4)`.
#[must_use]
pub fn sqrt(x: &Fe25519) -> Option<Fe25519> {
    let p = Fe25519::modulus();
    let mut e = p;
    e[0] += 3;
    let mut r = x.pow(&shr(e, 3));
    if r.square() != *x {
        let mut e = p;
        e[0] -= 1;
        r = r.mul(&Fe25519::from_u64(2).pow(&shr(e, 2)));
        if r.square() != *x {
            return None;
        }
    }
    Some(if r.bit(0) { r.neg() } else { r })
}

/// An affine point of Wei25519; never the point at infinity.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WeiPoint {
    pub x: Fe25519,
    pub y: Fe25519,
}

impl Zeroize for WeiPoint {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
    }
}

impl WeiPoint {
    /// Image of the X25519 base point `u = 9`, with the even-root `y`.
    #[must_use]
    pub fn basepoint() -> Self {
        Self::from_montgomery_u(&Fe25519::from_u64(9)).expect("u = 9 is on Curve25519")
    }

    /// Canonical lift of a Montgomery u-coordinate (even-root `y`); `None` if `u` is not on the
    /// curve (it is on the twist).
    #[must_use]
    pub fn from_montgomery_u(u: &Fe25519) -> Option<Self> {
        // v^2 = u (u^2 + A u + 1)
        let rhs = u.mul(&u.square().add(&montgomery_a().mul(u)).add(&Fe25519::ONE));
        let y = sqrt(&rhs)?;
        Some(Self { x: u.add(&delta()), y })
    }

    /// The Montgomery u-coordinate `x - A/3`.
    #[must_use]
    pub fn to_montgomery_u(&self) -> Fe25519 {
        self.x.sub(&delta())
    }

    /// Whether `y^2 = x^3 + a x + b`.
    #[must_use]
    pub fn is_on_curve(&self) -> bool {
        let rhs = self.x.square().add(&curve_a()).mul(&self.x).add(&curve_b());
        self.y.square() == rhs
    }

    /// The inverse `(x, -y)`.
    #[must_use]
    pub fn neg(&self) -> Self {
        Self { x: self.x, y: self.y.neg() }
    }

    /// Affine chord-and-tangent addition of public points (variable time); `None` if the sum is
    /// the point at infinity.
    #[must_use]
    pub fn add(&self, other: &Self) -> Option<Self> {
        let lambda = if self.x == other.x {
            if self.y != other.y || self.y.is_zero() {
                return None;
            }
            let num = Fe25519::from_u64(3).mul(&self.x.square()).add(&curve_a());
            num.mul(&self.y.add(&self.y).invert())
        } else {
            other.y.sub(&self.y).mul(&other.x.sub(&self.x).invert())
        };
        let x = lambda.square().sub(&self.x).sub(&other.x);
        let y = lambda.mul(&self.x.sub(&x)).sub(&self.y);
        Some(Self { x, y })
    }

    /// `k * self` for the 256-bit little-endian integer `scalar` (no clamping, no reduction), in
    /// time independent of the scalar. `None` if the result is the point at infinity.
    ///
    /// The Montgomery ladder gives `u(kP) = X1/Z1` and `u((k+1)P) = X2/Z2`. Writing `P = (u, v)`
    /// and `kP = (u1, v1)`, the chord addition law for `kP + P` rearranges (Okeya-Sakurai) to
    ///
    /// ```text
    /// 2 v v1 = (u1 u + 1)(u1 + u + 2A) - 2A - (u1 - u)^2 u2
    /// ```
    ///
    /// so with `N = Z2 ((X1 u + Z1)(X1 + u Z1 + 2A Z1) - 2A Z1^2) - (X1 - u Z1)^2 X2` and
    /// `D = 2 v Z1^2 Z2`: `v1 = N / D` and `u1 = 2 v X1 Z1 Z2 / D`. When `(k+1)P` is the point at
    /// infinity (`Z2 = 0`) the result is `-P`.
    #[must_use]
    pub fn mul(&self, scalar: &[u8; 32]) -> Option<Self> {
        if self.y.is_zero() {
            // The point of order two (public): the ladder's differential addition needs u != 0.
            return if scalar[0] & 1 == 1 { Some(*self) } else { None };
        }
        let u = self.to_montgomery_u();
        let v = self.y;
        let two_a = Fe25519::from_u64(2 * MONTGOMERY_A);
        let ((mut x1, mut z1), (mut x2, mut z2)) = x25519::ladder(scalar, &u);

        let mut uz1 = u.mul(&z1);
        let mut t0 = x1.mul(&u).add(&z1);
        let mut t1 = x1.add(&uz1).add(&two_a.mul(&z1));
        let mut t2 = t0.mul(&t1).sub(&two_a.mul(&z1.square()));
        let mut t3 = x1.sub(&uz1).square().mul(&x2);
        let mut n = z2.mul(&t2).sub(&t3);
        let mut w = v.add(&v).mul(&z1).mul(&z2); // 2 v Z1 Z2
        let mut d_inv = w.mul(&z1).invert();
        let mut u1 = x1.mul(&w).mul(&d_inv);
        let mut v1 = n.mul(&d_inv);

        let wraps = z2.is_zero(); // (k + 1) P = O, so k P = -P
        let out = Self {
            x: Fe25519::select(wraps, &self.x, &u1.add(&delta())),
            y: Fe25519::select(wraps, &v.neg(), &v1),
        };
        let infinity = z1.is_zero();
        for t in [
            &mut x1, &mut z1, &mut x2, &mut z2, &mut uz1, &mut t0, &mut t1, &mut t2, &mut t3, &mut n,
            &mut w, &mut d_inv, &mut u1, &mut v1,
        ] {
            t.zeroize();
        }
        if infinity {
            None
        } else {
            Some(out)
        }
    }

    /// Variable-time double-and-add reference (tests and public scalars).
    #[must_use]
    pub fn mul_vartime(&self, scalar: &[u8; 32]) -> Option<Self> {
        let mut acc: Option<Self> = None;
        for i in (0..256).rev() {
            acc = acc.and_then(|p| p.add(&p));
            if (scalar[i / 8] >> (i % 8)) & 1 == 1 {
                acc = match acc {
                    Some(p) => p.add(self),
                    None => Some(*self),
                };
            }
        }
        acc
    }

    /// True iff `8 * self` is the point at infinity.
    #[must_use]
    pub fn is_low_order(&self) -> bool {
        let mut eight = [0u8; 32];
        eight[0] = 8;
        self.mul_vartime(&eight).is_none()
    }
}

/// A secret scalar `8 * k` with `k` uniform in `[1, l)`, little endian (it fits in 256 bits).
/// Multiplying by it lands in the prime-order subgroup.
#[must_use]
pub fn random_cofactor_scalar(prg: &mut Prg) -> [u8; 32] {
    let mut k = [0u8; 32];
    loop {
        prg.fill(&mut k);
        k[31] &= 0x1f; // l < 2^253
        // Rejection sampling: which candidates are rejected is independent of the accepted one.
        let mut borrow = 0u16;
        let mut nonzero = 0u8;
        for i in 0..32 {
            borrow = (u16::from(k[i]).wrapping_sub(u16::from(GROUP_ORDER[i])).wrapping_sub(borrow) >> 8) & 1;
            nonzero |= k[i];
        }
        if core::hint::black_box(borrow) == 1 && core::hint::black_box(nonzero) != 0 {
            break;
        }
    }
    let mut out = [0u8; 32];
    let mut carry = 0u8;
    for i in 0..32 {
        out[i] = (k[i] << 3) | carry;
        carry = k[i] >> 5;
    }
    k.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prg(stream: u64) -> Prg {
        Prg::new(&[0x25; 32], stream)
    }

    fn scalar(prg: &mut Prg) -> [u8; 32] {
        let mut s = [0u8; 32];
        prg.fill(&mut s);
        s
    }

    fn small(k: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = k;
        s
    }

    /// `a + b` as 256-bit integers (the caller keeps the sum below 2^256).
    fn add_scalars(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let t = u16::from(a[i]) + u16::from(b[i]) + carry;
            out[i] = t as u8;
            carry = t >> 8;
        }
        assert_eq!(carry, 0);
        out
    }

    /// A random point of the curve (any order).
    fn random_point(prg: &mut Prg) -> WeiPoint {
        loop {
            if let Some(p) = WeiPoint::from_montgomery_u(&Fe25519::random(prg)) {
                return if prg.next_bool() { p } else { p.neg() };
            }
        }
    }

    #[test]
    fn curve_constants_and_basepoint() {
        // The published Wei25519 parameters (draft-ietf-lwig-curve-representations).
        assert_eq!(
            crate::hex(&curve_a().to_bytes_le().iter().rev().copied().collect::<Vec<_>>()),
            "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144"
        );
        assert_eq!(
            crate::hex(&curve_b().to_bytes_le().iter().rev().copied().collect::<Vec<_>>()),
            "7b425ed097b425ed097b425ed097b425ed097b425ed097b4260b5e9c7710c864"
        );
        let g = WeiPoint::basepoint();
        assert!(g.is_on_curve());
        assert_eq!(g.to_montgomery_u(), Fe25519::from_u64(9));
        assert!(!g.y.bit(0));
        assert!(g.neg().is_on_curve());
        assert_eq!(g.add(&g.neg()), None);
        assert!(!g.is_low_order());
    }

    #[test]
    fn sqrt_returns_even_roots() {
        let mut prg = prg(1);
        let (mut squares, mut non_squares) = (0, 0);
        for _ in 0..200 {
            let x = Fe25519::random(&mut prg);
            let r = sqrt(&x.square()).unwrap();
            assert!(r == x || r == x.neg());
            assert!(!r.bit(0));
            match sqrt(&x) {
                Some(r) => {
                    assert_eq!(r.square(), x);
                    squares += 1;
                }
                None => non_squares += 1,
            }
        }
        assert!(squares > 50 && non_squares > 50);
        assert_eq!(sqrt(&Fe25519::ZERO), Some(Fe25519::ZERO));
    }

    #[test]
    fn group_order_annihilates_basepoint() {
        let g = WeiPoint::basepoint();
        assert_eq!(g.mul_vartime(&GROUP_ORDER), None);
        assert_eq!(g.mul(&GROUP_ORDER), None);
        let mut lm1 = GROUP_ORDER;
        lm1[0] -= 1;
        assert_eq!(g.mul_vartime(&lm1), Some(g.neg()));
        assert_eq!(g.mul(&lm1), Some(g.neg()));
        assert_eq!(g.mul(&add_scalars(&GROUP_ORDER, &small(1))), Some(g));
    }

    #[test]
    fn mul_matches_mul_vartime() {
        let mut prg = prg(2);
        let g = WeiPoint::basepoint();
        for k in 0..=20u8 {
            assert_eq!(g.mul(&small(k)), g.mul_vartime(&small(k)), "k = {k}");
        }
        assert_eq!(g.mul(&small(0)), None);
        assert_eq!(g.mul(&small(1)), Some(g));
        assert_eq!(g.mul(&[0xff; 32]), g.mul_vartime(&[0xff; 32]));
        for _ in 0..40 {
            let p = random_point(&mut prg);
            let k = scalar(&mut prg);
            let r = p.mul(&k);
            assert_eq!(r, p.mul_vartime(&k));
            assert!(r.unwrap().is_on_curve());
            let n = p.neg();
            assert_eq!(n.mul(&k), r.map(|q| q.neg()));
        }
    }

    #[test]
    fn mul_on_small_order_points() {
        // Every point of the order-8 subgroup, each scalar 0..=17.
        let mut prg = prg(3);
        let mut seen_orders = [false; 9];
        for _ in 0..60 {
            let Some(t) = random_point(&mut prg).mul_vartime(&GROUP_ORDER) else {
                seen_orders[1] = true;
                continue;
            };
            assert!(t.is_low_order());
            let order = (1..=8u8).find(|k| t.mul_vartime(&small(*k)).is_none()).unwrap();
            seen_orders[order as usize] = true;
            for k in 0..=17u8 {
                assert_eq!(t.mul(&small(k)), t.mul_vartime(&small(k)), "order {order}, k = {k}");
            }
            let k = scalar(&mut prg);
            assert_eq!(t.mul(&k), t.mul_vartime(&k));
        }
        assert!(seen_orders[2] && seen_orders[4] && seen_orders[8]);
    }

    #[test]
    fn agrees_with_x25519() {
        let mut prg = prg(4);
        for i in 0..40 {
            let p = if i == 0 { WeiPoint::basepoint() } else { random_point(&mut prg) };
            let k = scalar(&mut prg);
            let mut clamped = k;
            clamped[0] &= 248;
            clamped[31] &= 127;
            clamped[31] |= 64;
            let expect = x25519::x25519(&k, &p.to_montgomery_u().to_bytes_le());
            match p.mul(&clamped) {
                Some(q) => assert_eq!(q.to_montgomery_u().to_bytes_le(), expect),
                None => assert_eq!(expect, [0u8; 32]),
            }
        }
        let k = scalar(&mut prg);
        let mut clamped = k;
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;
        assert_eq!(
            WeiPoint::basepoint().mul(&clamped).unwrap().to_montgomery_u().to_bytes_le(),
            x25519::x25519_base(&k)
        );
    }

    #[test]
    fn scalar_multiplication_is_additive() {
        let mut prg = prg(5);
        for _ in 0..30 {
            let p = random_point(&mut prg);
            let (mut a, mut b) = (scalar(&mut prg), scalar(&mut prg));
            a[31] &= 0x7f;
            b[31] &= 0x7f;
            let (pa, pb) = (p.mul(&a).unwrap(), p.mul(&b).unwrap());
            assert_eq!(pa.add(&pb), p.mul(&add_scalars(&a, &b)));
            assert_eq!(pa.add(&pa), p.mul(&add_scalars(&a, &a)));
        }
    }

    #[test]
    fn twist_u_has_no_lift() {
        // u = 2 is the base point of the quadratic twist.
        assert_eq!(WeiPoint::from_montgomery_u(&Fe25519::from_u64(2)), None);
        let mut prg = prg(6);
        let (mut on, mut off) = (0, 0);
        for _ in 0..200 {
            match WeiPoint::from_montgomery_u(&Fe25519::random(&mut prg)) {
                Some(p) => {
                    assert!(p.is_on_curve());
                    assert!(!p.y.bit(0));
                    on += 1;
                }
                None => off += 1,
            }
        }
        assert!(on > 50 && off > 50);
    }

    #[test]
    fn low_order_points() {
        // u = 0: the point (0, 0) of order two, y = 0.
        let two = WeiPoint::from_montgomery_u(&Fe25519::ZERO).unwrap();
        assert!(two.is_on_curve());
        assert!(two.y.is_zero());
        assert_eq!(two.add(&two), None);
        assert!(two.is_low_order());
        assert_eq!(two.mul(&small(2)), None);
        assert_eq!(two.mul(&small(3)), Some(two));
        assert_eq!(two.mul_vartime(&small(3)), Some(two));
        // u = 1: order four, doubling to (0, 0).
        let four = WeiPoint::from_montgomery_u(&Fe25519::ONE).unwrap();
        assert!(four.is_on_curve());
        assert_eq!(four.add(&four), Some(two));
        assert_eq!(four.mul(&small(2)), Some(two));
        assert_eq!(four.mul(&small(3)), Some(four.neg()));
        assert_eq!(four.mul(&small(4)), None);
        assert!(four.is_low_order());
        // An order-eight point: halve nothing, just project a random point onto the 8-torsion.
        let mut prg = prg(7);
        let eight = loop {
            if let Some(t) = random_point(&mut prg).mul_vartime(&GROUP_ORDER) {
                if t.mul_vartime(&small(4)).is_some() {
                    break t;
                }
            }
        };
        assert!(eight.is_low_order());
        assert_eq!(eight.mul(&small(4)), Some(two));
        assert!(!eight.add(&WeiPoint::basepoint()).unwrap().is_low_order());
    }

    #[test]
    fn cofactor_scalars_land_in_the_prime_subgroup() {
        let mut prg = prg(8);
        for _ in 0..20 {
            let s = random_cofactor_scalar(&mut prg);
            assert_eq!(s[0] & 7, 0);
            assert_ne!(s, [0u8; 32]);
            // s / 8 < l
            let mut k = [0u8; 32];
            for i in 0..32 {
                k[i] = (s[i] >> 3) | if i + 1 < 32 { s[i + 1] << 5 } else { 0 };
            }
            let lt = (0..32).rev().find(|&i| k[i] != GROUP_ORDER[i]).map(|i| k[i] < GROUP_ORDER[i]);
            assert_eq!(lt, Some(true));
            let p = random_point(&mut prg);
            let q = p.mul(&s).unwrap();
            assert_eq!(q.mul_vartime(&GROUP_ORDER), None);
            assert!(!q.is_low_order());
        }
    }
}
