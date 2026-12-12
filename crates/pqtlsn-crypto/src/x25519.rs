//! X25519 (RFC 7748) from `curve25519-dalek`, and the projective Montgomery ladder on Curve25519,
//! `v^2 = u^3 + 486662 u^2 + u`, whose `(X:Z)` pairs [`crate::wei25519`] recovers `y` from (the
//! crate keeps its ladder internal).

use curve25519_dalek::montgomery::MontgomeryPoint;

use crate::field::Fe25519;
use zeroize::Zeroize;

/// The u-coordinate 9 of the base point.
pub const BASEPOINT_U: [u8; 32] = [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// `(A - 2) / 4` for `A = 486662`.
const A24: u64 = 121_665;

/// Unclamped constant-time Montgomery ladder over all 256 bits of the little-endian `scalar` `k`.
///
/// Returns projective `((X2, Z2), (X3, Z3))` with `X2/Z2 = u(k*P)` and `X3/Z3 = u((k+1)*P)` for a
/// point `P` with u-coordinate `u`; `Z = 0` encodes the point at infinity. For `u = 0` (the point
/// of order two) the differential addition degenerates and the second pair is `(0, 0)`.
#[must_use]
pub fn ladder(scalar: &[u8; 32], u: &Fe25519) -> ((Fe25519, Fe25519), (Fe25519, Fe25519)) {
    let x1 = *u;
    let a24 = Fe25519::from_u64(A24);
    let (mut x2, mut z2) = (Fe25519::ONE, Fe25519::ZERO);
    let (mut x3, mut z3) = (x1, Fe25519::ONE);
    let mut swap = false;
    for i in (0..256).rev() {
        let bit = (scalar[i / 8] >> (i % 8)) & 1 == 1;
        swap ^= bit;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = bit;

        let mut a = x2.add(&z2);
        let mut aa = a.square();
        let mut b = x2.sub(&z2);
        let mut bb = b.square();
        let mut e = aa.sub(&bb);
        let mut c = x3.add(&z3);
        let mut d = x3.sub(&z3);
        let mut da = d.mul(&a);
        let mut cb = c.mul(&b);
        x3 = da.add(&cb).square();
        z3 = x1.mul(&da.sub(&cb).square());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&a24.mul(&e)));
        for t in [&mut a, &mut aa, &mut b, &mut bb, &mut e, &mut c, &mut d, &mut da, &mut cb] {
            t.zeroize();
        }
    }
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);
    ((x2, z2), (x3, z3))
}

/// Exchange `a` and `b` if `choice`, without a branch.
#[inline]
fn cswap(choice: bool, a: &mut Fe25519, b: &mut Fe25519) {
    let (na, nb) = (Fe25519::select(choice, b, a), Fe25519::select(choice, a, b));
    *a = na;
    *b = nb;
}

/// RFC 7748 X25519: the scalar is clamped and the top bit of `u` is ignored (`curve25519-dalek`).
#[must_use]
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint(*u).mul_clamped(*scalar).to_bytes()
}

/// X25519 with the base point `u = 9`.
#[must_use]
pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*scalar).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

    fn arr(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    #[test]
    fn rfc7748_single_shot_vectors() {
        let k = arr("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = arr("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(hex(&x25519(&k, &u)), "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        let k = arr("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u = arr("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(hex(&x25519(&k, &u)), "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    }

    #[test]
    fn rfc7748_iterated_vectors() {
        let (mut k, mut u) = (BASEPOINT_U, BASEPOINT_U);
        for i in 1..=1000 {
            let r = x25519(&k, &u);
            u = k;
            k = r;
            if i == 1 {
                assert_eq!(hex(&k), "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
            }
        }
        assert_eq!(hex(&k), "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    }

    #[test]
    fn rfc7748_diffie_hellman() {
        let a = arr("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b = arr("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let (pa, pb) = (x25519_base(&a), x25519_base(&b));
        assert_eq!(hex(&pa), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(hex(&pb), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        assert_eq!(hex(&x25519(&a, &pb)), shared);
        assert_eq!(hex(&x25519(&b, &pa)), shared);
    }

    #[test]
    fn ladder_returns_consecutive_multiples() {
        // u(2 * B) and u(3 * B) from k = 2, against k = 3 and the doubling formula.
        let u = Fe25519::from_u64(9);
        let scalar = |k: u8| {
            let mut s = [0u8; 32];
            s[0] = k;
            s
        };
        let affine = |(x, z): (Fe25519, Fe25519)| x.mul(&z.invert());
        let (two, three) = ladder(&scalar(2), &u);
        let (three_again, four) = ladder(&scalar(3), &u);
        assert_eq!(affine(three), affine(three_again));
        // u(2P) = (u^2 - 1)^2 / (4 u (u^2 + A u + 1))
        let dbl = |u: Fe25519| {
            let num = u.square().sub(&Fe25519::ONE).square();
            let den = Fe25519::from_u64(4).mul(&u).mul(&u.square().add(&Fe25519::from_u64(486_662).mul(&u)).add(&Fe25519::ONE));
            num.mul(&den.invert())
        };
        assert_eq!(affine(two), dbl(u));
        assert_eq!(affine(four), dbl(dbl(u)));
        // k = 0: the first pair is the point at infinity, the second is P.
        let (zero, one) = ladder(&scalar(0), &u);
        assert!(zero.1.is_zero());
        assert_eq!(affine(one), u);
    }

    /// The hand-written X25519 over [`ladder`] that `curve25519-dalek` replaced, kept only until the
    /// differential test below has run.
    mod hand {
        use super::super::*;
        use zeroize::Zeroize;

        /// RFC 7748 X25519: the scalar is clamped and the top bit of `u` is ignored.
        #[must_use]
        pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
            let mut k = *scalar;
            k[0] &= 248;
            k[31] &= 127;
            k[31] |= 64;
            let mut ub = *u;
            ub[31] &= 127;
            let ((mut x2, mut z2), (mut x3, mut z3)) = ladder(&k, &Fe25519::from_bytes_le(&ub));
            let out = x2.mul(&z2.invert()).to_bytes_le();
            k.zeroize();
            for t in [&mut x2, &mut z2, &mut x3, &mut z3] {
                t.zeroize();
            }
            out
        }

        /// X25519 with the base point `u = 9`.
        #[must_use]
        pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
            x25519(scalar, &BASEPOINT_U)
        }
    }

    /// `curve25519-dalek` against the replaced X25519: random scalars against random 32-byte `u`
    /// (top bit set half the time, so masking is exercised; values at and above `p`; the small-order
    /// points), and the base-point form.
    #[test]
    fn differential_against_the_replaced_implementation() {
        let mut prg = crate::rng::Prg::new(&[0x25; 32], 19);
        let mut us: Vec<[u8; 32]> = (0..3000).map(|_| prg.bytes(32).try_into().unwrap()).collect();
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        for d in 0..20u8 {
            let mut v = p;
            v[0] = v[0].wrapping_add(d);
            us.push(v);
        }
        for small in [0u64, 1] {
            us.push(Fe25519::from_u64(small).to_bytes_le());
        }
        us.push(Fe25519::from_u64(1).neg().to_bytes_le());
        for u in &us {
            let k: [u8; 32] = prg.bytes(32).try_into().unwrap();
            assert_eq!(x25519(&k, u), hand::x25519(&k, u), "{}", hex(u));
            assert_eq!(x25519_base(&k), hand::x25519(&k, &BASEPOINT_U));
        }
    }
}
