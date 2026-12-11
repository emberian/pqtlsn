//! P-256 ECDSA verification in resumable steps, for a Solana program that must verify an Intel
//! signature over a document too large for the secp256r1 precompile (the precompile must see the
//! message inside its own transaction, at most 4,096 bytes; Intel's TDX TCB info is 5.5 KB as of
//! 2026-12). One verification costs about 10M compute units in software (`sol/bench`: a field
//! multiplication 1,674 CU, a doubling 22K, an addition 25K), so it runs over several transactions,
//! its state held in an account between them.
//!
//! [`start`] takes the key, the message's SHA-256, the signature `(r, s)` and `w = s⁻¹ mod n`
//! supplied by the caller (checked: `s·w = 1`; computing it on chain would cost more than a whole
//! transaction), and sets up Shamir's joint ladder for `u1·G + u2·Q` with `u1 = e·w`, `u2 = r·w`.
//! [`step`] runs ladder bits while its budget lasts. [`verified`] accepts iff the ladder finished at
//! a point `R ≠ ∞` with `x(R) ≡ r (mod n)`, compared in projective coordinates (`X = r·Z`, or
//! `X = (r + n)·Z` when `r + n < p`), so no inversion is ever needed. The group law is the complete
//! Renes–Costello–Batina formulas for `a = −3` as `primeorder` 0.13 implements them, over `p256`'s
//! field; the host test checks the ladder against `p256`'s own verification.

use crate::{Error, Result};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::{Field, PrimeField};
use p256::{FieldBytes, FieldElement, Scalar, U256};

/// Bytes of the ladder's state.
pub const STATE_LEN: usize = 483;

mod at {
    pub const KEY: usize = 0; // 64, x ‖ y
    pub const SIG: usize = 64; // 64, r ‖ s
    pub const E: usize = 128; // 32, the message's SHA-256
    pub const U1: usize = 160; // 32
    pub const U2: usize = 192; // 32
    pub const ACC: usize = 224; // 96, projective X ‖ Y ‖ Z
    pub const GQ: usize = 320; // 96, G + Q projective
    pub const BIT: usize = 416; // u16: bits still to run (256 down to 0)
    pub const STARTED: usize = 418; // u8
}

/// `b` of P-256 (big-endian).
const B: [u8; 32] = hex32(b"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
const GX: [u8; 32] = hex32(b"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
const GY: [u8; 32] = hex32(b"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
/// `n` (the group order) and `p − n`, big-endian: `r + n < p` iff `r < p − n`.
const P_MINUS_N: [u8; 32] = hex32(b"000000000000000000000000000000004319055358e8617b0c46353d039cdaae");

const fn nibble(c: u8) -> u8 {
    if c <= b'9' {
        c - b'0'
    } else {
        c - b'a' + 10
    }
}

const fn hex32(h: &[u8; 64]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(h[2 * i]) << 4) | nibble(h[2 * i + 1]);
        i += 1;
    }
    out
}

fn fe(b: &[u8]) -> Result<FieldElement> {
    let mut r = FieldBytes::default();
    r.copy_from_slice(b);
    Option::from(FieldElement::from_bytes(&r)).ok_or(Error::Malformed("field element"))
}

fn scalar(b: &[u8]) -> Option<Scalar> {
    let mut r = FieldBytes::default();
    r.copy_from_slice(b);
    Option::from(Scalar::from_repr(r))
}

#[derive(Clone, Copy)]
struct Point {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
}

impl Point {
    fn read(b: &[u8]) -> Result<Self> {
        Ok(Self { x: fe(&b[..32])?, y: fe(&b[32..64])?, z: fe(&b[64..96])? })
    }

    fn write(&self, b: &mut [u8]) {
        b[..32].copy_from_slice(&self.x.to_bytes());
        b[32..64].copy_from_slice(&self.y.to_bytes());
        b[64..96].copy_from_slice(&self.z.to_bytes());
    }

    /// Renes–Costello–Batina Algorithm 4 (complete addition, `a = −3`).
    fn add(&self, rhs: &Self, b: &FieldElement) -> Self {
        let (xx, yy, zz) = (self.x * rhs.x, self.y * rhs.y, self.z * rhs.z);
        let xy_pairs = ((self.x + self.y) * (rhs.x + rhs.y)) - (xx + yy);
        let yz_pairs = ((self.y + self.z) * (rhs.y + rhs.z)) - (yy + zz);
        let xz_pairs = ((self.x + self.z) * (rhs.x + rhs.z)) - (xx + zz);
        let bzz_part = xz_pairs - (*b * zz);
        let bzz3_part = bzz_part.double() + bzz_part;
        let yy_m_bzz3 = yy - bzz3_part;
        let yy_p_bzz3 = yy + bzz3_part;
        let zz3 = zz.double() + zz;
        let bxz_part = (*b * xz_pairs) - (zz3 + xx);
        let bxz3_part = bxz_part.double() + bxz_part;
        let xx3_m_zz3 = xx.double() + xx - zz3;
        Self {
            x: (yy_p_bzz3 * xy_pairs) - (yz_pairs * bxz3_part),
            y: (yy_p_bzz3 * yy_m_bzz3) + (xx3_m_zz3 * bxz3_part),
            z: (yy_m_bzz3 * yz_pairs) + (xy_pairs * xx3_m_zz3),
        }
    }

    /// Algorithm 5 (mixed addition with an affine point `(ax, ay)`, never the identity here).
    fn add_affine(&self, ax: &FieldElement, ay: &FieldElement, b: &FieldElement) -> Self {
        let (xx, yy) = (self.x * ax, self.y * ay);
        let xy_pairs = ((self.x + self.y) * (*ax + ay)) - (xx + yy);
        let yz_pairs = (*ay * self.z) + self.y;
        let xz_pairs = (*ax * self.z) + self.x;
        let bz_part = xz_pairs - (*b * self.z);
        let bz3_part = bz_part.double() + bz_part;
        let yy_m_bzz3 = yy - bz3_part;
        let yy_p_bzz3 = yy + bz3_part;
        let z3 = self.z.double() + self.z;
        let bxz_part = (*b * xz_pairs) - (z3 + xx);
        let bxz3_part = bxz_part.double() + bxz_part;
        let xx3_m_zz3 = xx.double() + xx - z3;
        Self {
            x: (yy_p_bzz3 * xy_pairs) - (yz_pairs * bxz3_part),
            y: (yy_p_bzz3 * yy_m_bzz3) + (xx3_m_zz3 * bxz3_part),
            z: (yy_m_bzz3 * yz_pairs) + (xy_pairs * xx3_m_zz3),
        }
    }

    /// Algorithm 6 (doubling, `a = −3`).
    fn double(&self, b: &FieldElement) -> Self {
        let (xx, yy, zz) = (self.x.square(), self.y.square(), self.z.square());
        let xy2 = (self.x * self.y).double();
        let xz2 = (self.x * self.z).double();
        let bzz_part = (*b * zz) - xz2;
        let bzz3_part = bzz_part.double() + bzz_part;
        let yy_m_bzz3 = yy - bzz3_part;
        let yy_p_bzz3 = yy + bzz3_part;
        let y_frag = yy_p_bzz3 * yy_m_bzz3;
        let x_frag = yy_m_bzz3 * xy2;
        let zz3 = zz.double() + zz;
        let bxz2_part = (*b * xz2) - (zz3 + xx);
        let bxz6_part = bxz2_part.double() + bxz2_part;
        let xx3_m_zz3 = xx.double() + xx - zz3;
        let y = y_frag + (xx3_m_zz3 * bxz6_part);
        let yz2 = (self.y * self.z).double();
        let x = x_frag - (bxz6_part * yz2);
        let z = (yz2 * yy).double().double();
        Self { x, y, z }
    }
}

/// Set up the verification of `sig = r ‖ s` by `key = x ‖ y` over a message whose SHA-256 is
/// `digest`, with the caller's `w = s⁻¹ mod n`. Refused: `r` or `s` outside `[1, n − 1]`, a key
/// not on the curve, `s·w ≠ 1`.
pub fn start(st: &mut [u8; STATE_LEN], key: &[u8; 64], digest: &[u8; 32], sig: &[u8; 64], w: &[u8; 32]) -> Result<()> {
    let bad = Error::Signature("software P-256");
    let (r, s, w) = (scalar(&sig[..32]).ok_or(bad)?, scalar(&sig[32..]).ok_or(bad)?, scalar(w).ok_or(bad)?);
    if bool::from(r.is_zero()) || bool::from(s.is_zero()) || s * w != Scalar::ONE {
        return Err(bad);
    }
    let b = fe(&B)?;
    let (qx, qy) = (fe(&key[..32])?, fe(&key[32..])?);
    // y² = x³ − 3x + b.
    if qy.square() != qx.square() * qx - (qx.double() + qx) + b {
        return Err(Error::Signature("key not on P-256"));
    }
    let e = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::clone_from_slice(digest));
    let (u1, u2) = (e * w, r * w);
    let g = Point { x: fe(&GX)?, y: fe(&GY)?, z: FieldElement::ONE };
    let gq = g.add_affine(&qx, &qy, &b);
    st.fill(0);
    st[at::KEY..at::KEY + 64].copy_from_slice(key);
    st[at::SIG..at::SIG + 64].copy_from_slice(sig);
    st[at::E..at::E + 32].copy_from_slice(digest);
    st[at::U1..at::U1 + 32].copy_from_slice(&u1.to_repr());
    st[at::U2..at::U2 + 32].copy_from_slice(&u2.to_repr());
    let identity = Point { x: FieldElement::ZERO, y: FieldElement::ONE, z: FieldElement::ZERO };
    identity.write(&mut st[at::ACC..at::ACC + 96]);
    gq.write(&mut st[at::GQ..at::GQ + 96]);
    st[at::BIT..at::BIT + 2].copy_from_slice(&256u16.to_le_bytes());
    st[at::STARTED] = 1;
    Ok(())
}

/// Bits still to run (0 when the ladder is done).
#[must_use]
pub fn remaining(st: &[u8; STATE_LEN]) -> u16 {
    u16::from_le_bytes([st[at::BIT], st[at::BIT + 1]])
}

/// Run ladder bits while `more()` (asked before each bit) allows; the state is written back.
pub fn step(st: &mut [u8; STATE_LEN], mut more: impl FnMut() -> bool) -> Result<()> {
    if st[at::STARTED] != 1 {
        return Err(Error::Malformed("ladder not started"));
    }
    let mut bit = remaining(st);
    if bit == 0 {
        return Ok(());
    }
    let b = fe(&B)?;
    let (gx, gy) = (fe(&GX)?, fe(&GY)?);
    let (qx, qy) = (fe(&st[at::KEY..at::KEY + 32])?, fe(&st[at::KEY + 32..at::KEY + 64])?);
    let gq = Point::read(&st[at::GQ..at::GQ + 96])?;
    let mut acc = Point::read(&st[at::ACC..at::ACC + 96])?;
    let (u1, u2): ([u8; 32], [u8; 32]) = (st[at::U1..at::U1 + 32].try_into().expect("32"), st[at::U2..at::U2 + 32].try_into().expect("32"));
    let bit_of = |u: &[u8; 32], i: u16| (u[31 - usize::from(i / 8)] >> (i % 8)) & 1 == 1;
    while bit > 0 && more() {
        bit -= 1;
        // Doubling the identity is the identity: skip it while the ladder has not begun.
        if !bool::from(acc.z.is_zero()) {
            acc = acc.double(&b);
        }
        acc = match (bit_of(&u1, bit), bit_of(&u2, bit)) {
            (false, false) => acc,
            (true, false) => acc.add_affine(&gx, &gy, &b),
            (false, true) => acc.add_affine(&qx, &qy, &b),
            (true, true) => acc.add(&gq, &b),
        };
    }
    acc.write(&mut st[at::ACC..at::ACC + 96]);
    st[at::BIT..at::BIT + 2].copy_from_slice(&bit.to_le_bytes());
    Ok(())
}

/// Whether the finished ladder verifies its signature: `R = u1·G + u2·Q ≠ ∞` and `x(R) ≡ r (mod n)`.
pub fn verified(st: &[u8; STATE_LEN]) -> Result<()> {
    let bad = Err(Error::Signature("software P-256"));
    if st[at::STARTED] != 1 || remaining(st) != 0 {
        return Err(Error::Malformed("ladder not finished"));
    }
    let acc = Point::read(&st[at::ACC..at::ACC + 96])?;
    if bool::from(acc.z.is_zero()) {
        return bad;
    }
    let r_bytes = &st[at::SIG..at::SIG + 32];
    let r = fe(r_bytes)?;
    if acc.x == r * acc.z {
        return Ok(());
    }
    // r + n < p: x(R) may be r + n.
    if r_bytes < &P_MINUS_N[..] {
        let n_fe = fe(&hex32(b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"))?;
        if acc.x == (r + n_fe) * acc.z {
            return Ok(());
        }
    }
    bad
}

/// Whether the ladder's state is a verification of exactly `(key, digest, sig)`.
#[must_use]
pub fn is_for(st: &[u8; STATE_LEN], key: &[u8; 64], digest: &[u8; 32], sig: &[u8; 64]) -> bool {
    st[at::KEY..at::KEY + 64] == key[..] && st[at::E..at::E + 32] == digest[..] && st[at::SIG..at::SIG + 64] == sig[..]
}

#[cfg(all(test, feature = "host"))]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashSigner;

    fn run(key: &[u8; 64], digest: &[u8; 32], sig: &[u8; 64]) -> Result<()> {
        let s = scalar(&sig[32..]).ok_or(Error::Signature("s"))?;
        let w: [u8; 32] = Option::<Scalar>::from(s.invert()).ok_or(Error::Signature("s"))?.to_repr().into();
        let mut st = [0u8; STATE_LEN];
        start(&mut st, key, digest, sig, &w)?;
        // Resumed in uneven pieces, as transactions would.
        let mut n = 0;
        while remaining(&st) > 0 {
            n += 1;
            let mut budget = 1 + (n * 7) % 40;
            step(&mut st, || {
                budget -= 1;
                budget > 0
            })?;
        }
        verified(&st)
    }

    /// `P_MINUS_N` is `p − n` of the two published constants, and an `r` just below it whose
    /// point has `x = r + n` verifies (review A9: the constant was 2^96 too small, so such an `r`
    /// was refused).
    #[test]
    fn p_minus_n_is_exact_and_the_wrapped_x_verifies() {
        let p = hex32(b"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
        let n = hex32(b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let mut d = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let v = i16::from(p[i]) - i16::from(n[i]) - borrow;
            d[i] = v.rem_euclid(256) as u8;
            borrow = i16::from(v < 0);
        }
        assert_eq!(d, P_MINUS_N);
        // r = p − n − 1: the largest r with r + n < p. A finished state at the affine point with
        // x = r + n (any y: `verified` compares x alone).
        let mut r = P_MINUS_N;
        r[31] -= 1;
        let mut st = [0u8; STATE_LEN];
        st[at::STARTED] = 1;
        st[at::SIG..at::SIG + 32].copy_from_slice(&r);
        let x = fe(&r).unwrap() + fe(&n).unwrap();
        Point { x, y: FieldElement::ONE, z: FieldElement::ONE }.write(&mut st[at::ACC..at::ACC + 96]);
        assert_eq!(verified(&st), Ok(()));
        // The same point for an r at or above p − n is not r's.
        st[at::SIG..at::SIG + 32].copy_from_slice(&P_MINUS_N);
        assert!(verified(&st).is_err());
    }

    #[test]
    fn agrees_with_p256_on_real_and_random_signatures() {
        use p256::ecdsa::{Signature, SigningKey};
        for seed in 1u8..12 {
            let sk = SigningKey::from_bytes(&FieldBytes::from([seed; 32])).unwrap();
            let digest = [seed.wrapping_mul(37); 32];
            let sig: Signature = sk.sign_prehash(&digest).unwrap();
            let point = sk.verifying_key().to_encoded_point(false);
            let key: [u8; 64] = point.as_bytes()[1..].try_into().unwrap();
            let sig_b: [u8; 64] = sig.to_bytes().into();
            assert_eq!(run(&key, &digest, &sig_b), Ok(()), "seed {seed}");
            // high-S (n − s) verifies too, as ECDSA allows.
            let hi = Signature::from_scalars(sig.r(), -*sig.s()).unwrap();
            assert_eq!(run(&key, &digest, &hi.to_bytes().into()), Ok(()));
            let mut d2 = digest;
            d2[5] ^= 1;
            assert!(run(&key, &d2, &sig_b).is_err(), "another message");
            let mut s2 = sig_b;
            s2[40] ^= 1;
            assert!(run(&key, &digest, &s2).is_err(), "another signature");
            let other = SigningKey::from_bytes(&FieldBytes::from([seed + 100; 32])).unwrap();
            let ok: [u8; 64] = other.verifying_key().to_encoded_point(false).as_bytes()[1..].try_into().unwrap();
            assert!(run(&ok, &digest, &sig_b).is_err(), "another key");
        }
    }

    #[test]
    fn refuses_a_wrong_inverse_and_off_curve_keys() {
        let sk = p256::ecdsa::SigningKey::from_bytes(&FieldBytes::from([3; 32])).unwrap();
        let (sig, _): (p256::ecdsa::Signature, _) = sk.sign_prehash(&[9; 32]).map(|s| (s, ())).unwrap();
        let key: [u8; 64] = sk.verifying_key().to_encoded_point(false).as_bytes()[1..].try_into().unwrap();
        let mut st = [0u8; STATE_LEN];
        let wrong: [u8; 32] = (Scalar::ONE + Scalar::ONE).to_repr().into();
        assert!(start(&mut st, &key, &[9; 32], &sig.to_bytes().into(), &wrong).is_err());
        let mut off = key;
        off[63] ^= 1;
        let w: [u8; 32] = Option::<Scalar>::from(sig.s().invert()).unwrap().to_repr().into();
        assert!(start(&mut st, &off, &[9; 32], &sig.to_bytes().into(), &w).is_err());
        assert!(verified(&st).is_err(), "never started");
    }
}
