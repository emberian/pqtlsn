//! A seat's release, as the program takes it: the seat's Shamir share of the server application
//! traffic secret and its Jorts Everyday80 signature over [`release_digest`], posted by the seat
//! itself once it has seen the response commitment finalized ([`SeatRelease`]).
//!
//! Under chain-ordered release the application stage shares `SATS_0` itself among the seats
//! (Shamir over GF(2^8), bytewise, seat `k` at the point `k + 1`; the prover's pad is the constant
//! zero), so any `t` released shares give the secret to anyone, the program included
//! ([`reconstruct`]), and the commitment in the signed statement says whether they did. Nothing
//! from the prover is needed after its commitment.
//!
//! [`SeatRelease::digest`] binds the share to the commitment the seat read: a signature made for one response
//! commitment `R` (or one share) is worthless for another, whatever happens to the request
//! account's commitment path later.

use crate::Keccak;

/// Domain of [`release_digest`].
pub const RELEASE_DOMAIN: &[u8] = b"sol-pqtlsn/release/v1";

/// Bytes of a share: `SATS_0` of a SHA-256 suite, the only hash the program opens under.
pub const SHARE_LEN: usize = 32;

/// A seat's release of its share for a request, with the commitment fields as the seat read them
/// from the request account at finalized commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatRelease {
    pub program_id: [u8; 32],
    pub request: [u8; 32],
    pub statement_digest: [u8; 32],
    pub resp_commit: [u8; 32],
    pub n_records: u32,
    pub seat: u8,
    pub share: [u8; SHARE_LEN],
}

/// Length of [`SeatRelease::to_bytes`].
pub const RELEASE_BYTES: usize = 32 * 4 + 4 + 1 + SHARE_LEN;

impl SeatRelease {
    /// The fields in order, integers little-endian: how a serving process hands a release to a
    /// signer process.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; RELEASE_BYTES] {
        let mut b = [0u8; RELEASE_BYTES];
        b[..32].copy_from_slice(&self.program_id);
        b[32..64].copy_from_slice(&self.request);
        b[64..96].copy_from_slice(&self.statement_digest);
        b[96..128].copy_from_slice(&self.resp_commit);
        b[128..132].copy_from_slice(&self.n_records.to_le_bytes());
        b[132] = self.seat;
        b[133..].copy_from_slice(&self.share);
        b
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != RELEASE_BYTES {
            return None;
        }
        let a = |i: usize| -> [u8; 32] { b[i..i + 32].try_into().expect("32 bytes") };
        Some(Self {
            program_id: a(0),
            request: a(32),
            statement_digest: a(64),
            resp_commit: a(96),
            n_records: u32::from_le_bytes(b[128..132].try_into().ok()?),
            seat: b[132],
            share: a(133),
        })
    }

    /// What the seat signs: `Keccak-256(domain || program_id || request || statement_digest ||
    /// resp_commit || n_records (4, LE) || seat || share)`.
    #[must_use]
    pub fn digest<H: Keccak>(&self, h: &H) -> [u8; 32] {
        h.hashv(&[
            RELEASE_DOMAIN,
            &self.program_id,
            &self.request,
            &self.statement_digest,
            &self.resp_commit,
            &self.n_records.to_le_bytes(),
            &[self.seat],
            &self.share,
        ])
    }
}

/// Multiplication in GF(2^8) with the AES polynomial `x^8 + x^4 + x^3 + x + 1` (the field of
/// `pqtlsn_mpc::shamir`). Public data only: not constant time.
#[must_use]
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            acc ^= a;
        }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1;
    }
    acc
}

/// `a^254`, the inverse of a nonzero `a`.
#[must_use]
pub fn gf_inv(a: u8) -> u8 {
    let mut acc = a;
    for _ in 0..6 {
        acc = gf_mul(gf_mul(acc, acc), a);
    }
    gf_mul(acc, acc)
}

/// The secret shared by `shares` (`(seat, share)`, seat `k` at the point `k + 1`): Lagrange
/// interpolation at zero, `sum_j share_j * prod_{m != j} x_m / (x_m - x_j)`. `None` if two shares
/// name the same seat or a seat is 255. With exactly `t` shares of a degree `t - 1` sharing this is
/// the secret; with wrong shares it is some other value, which the caller checks against the
/// secret's commitment.
#[must_use]
pub fn reconstruct(shares: &[(u8, [u8; SHARE_LEN])]) -> Option<[u8; SHARE_LEN]> {
    interpolate_at(shares, 0)
}

/// The polynomial through `shares` (seat `k` at the point `k + 1`) evaluated at `x`: at `0` the
/// secret, at `k + 1` the share seat `k` should hold. `None` for a repeated or out-of-range point.
#[must_use]
pub fn interpolate_at(shares: &[(u8, [u8; SHARE_LEN])], x: u8) -> Option<[u8; SHARE_LEN]> {
    let mut out = [0u8; SHARE_LEN];
    for (j, (sj, yj)) in shares.iter().enumerate() {
        let xj = sj.checked_add(1)?;
        let (mut num, mut den) = (1u8, 1u8);
        for (m, (sm, _)) in shares.iter().enumerate() {
            if m == j {
                continue;
            }
            let xm = sm.checked_add(1)?;
            if xm == xj {
                return None;
            }
            num = gf_mul(num, x ^ xm);
            den = gf_mul(den, xm ^ xj);
        }
        let l = gf_mul(num, gf_inv(den));
        for (o, y) in out.iter_mut().zip(yj) {
            *o ^= gf_mul(l, *y);
        }
    }
    Some(out)
}

/// Shares of `secret` for seats `0..out.len()` under the polynomial with the given higher
/// coefficients (degree `coeffs.len()`, so `coeffs.len() + 1` shares reconstruct), as
/// `pqtlsn_mpc::shamir::share_with_coeffs` computes them: for tests and clients.
pub fn share(secret: &[u8; SHARE_LEN], coeffs: &[[u8; SHARE_LEN]], out: &mut [[u8; SHARE_LEN]]) {
    for (seat, o) in out.iter_mut().enumerate() {
        let x = (seat + 1) as u8;
        let mut acc = [0u8; SHARE_LEN];
        for row in coeffs.iter().rev().chain(core::iter::once(secret)) {
            for (a, c) in acc.iter_mut().zip(row) {
                *a = gf_mul(*a, x) ^ c;
            }
        }
        *o = acc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The polynomial through any `t` shares gives every other share, and the secret at 0.
    #[test]
    fn interpolation_gives_every_share() {
        let secret = [0x5a; SHARE_LEN];
        let coeffs = [[0x11; SHARE_LEN], [0xc3; SHARE_LEN]];
        let mut shares = [[0u8; SHARE_LEN]; 6];
        share(&secret, &coeffs, &mut shares);
        let pts = [(1u8, shares[1]), (3, shares[3]), (4, shares[4])];
        assert_eq!(reconstruct(&pts), Some(secret));
        for (k, sh) in shares.iter().enumerate() {
            assert_eq!(interpolate_at(&pts, k as u8 + 1).as_ref(), Some(sh), "seat {k}");
        }
        let mut wrong = shares[2];
        wrong[0] ^= 1;
        assert_ne!(interpolate_at(&pts, 3), Some(wrong));
        assert_eq!(interpolate_at(&[(1, shares[1]), (1, shares[1])], 0), None);
    }
    use crate::test_hash::H;

    #[test]
    fn the_field_is_the_aes_field() {
        // FIPS 197 section 4.2: {57} * {83} = {c1}.
        assert_eq!(gf_mul(0x57, 0x83), 0xc1);
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1);
        }
    }

    #[test]
    fn any_t_shares_reconstruct_and_t_minus_one_or_a_wrong_one_do_not() {
        let secret = [0x5a; 32];
        let coeffs = [[0x11; 32], [0x7e; 32]]; // t = 3
        let mut sh = [[0u8; 32]; 5];
        share(&secret, &coeffs, &mut sh);
        for a in 0..5u8 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    let pts = [(a, sh[a as usize]), (b, sh[b as usize]), (c, sh[c as usize])];
                    assert_eq!(reconstruct(&pts), Some(secret));
                    let mut bad = pts;
                    bad[1].1[7] ^= 1;
                    assert_ne!(reconstruct(&bad), Some(secret));
                }
                assert_ne!(reconstruct(&[(a, sh[a as usize]), (b, sh[b as usize])]), Some(secret));
            }
        }
        assert_eq!(reconstruct(&[(1, sh[1]), (1, sh[1])]), None);
        assert_eq!(reconstruct(&[(255, sh[1])]), None);
        // t = 1: the share is the secret.
        let mut one = [[0u8; 32]; 1];
        share(&secret, &[], &mut one);
        assert_eq!(one[0], secret);
    }

    #[test]
    fn the_digest_binds_every_field() {
        let base = SeatRelease {
            program_id: [1; 32],
            request: [2; 32],
            statement_digest: [3; 32],
            resp_commit: [4; 32],
            n_records: 5,
            seat: 6,
            share: [7; 32],
        };
        let d = base.digest(&H);
        for other in [
            SeatRelease { program_id: [0; 32], ..base },
            SeatRelease { request: [0; 32], ..base },
            SeatRelease { statement_digest: [0; 32], ..base },
            SeatRelease { resp_commit: [0; 32], ..base },
            SeatRelease { n_records: 4, ..base },
            SeatRelease { seat: 5, ..base },
            SeatRelease { share: [6; 32], ..base },
        ] {
            assert_ne!(d, other.digest(&H));
        }
        assert_eq!(SeatRelease::from_bytes(&base.to_bytes()), Some(base));
        assert_eq!(SeatRelease::from_bytes(&base.to_bytes()[1..]), None);
    }
}
