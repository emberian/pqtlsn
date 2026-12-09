//! Correlated-OT extension: IKNP with the KOS15 consistency check. In the MPC engine it runs once
//! per ordered pair, for the base COTs of the first [`super::ferret`] iteration
//! ([`super::ferret::SETUP`]`.base()` of them); every later COT comes from Ferret.
//!
//! From 128 base OTs the two parties stretch any number of correlated OTs under one global
//! `Delta` held by the [`CotSender`]. For every bit `x` of the [`CotReceiver`] the outputs satisfy
//!
//! ```text
//! M = K xor x * Delta        (M at the receiver, K at the sender)
//! ```
//!
//! which is an information-theoretic MAC on `x` under the key `(K, Delta)`: the receiver cannot
//! open `x` as its complement without `Delta`.
//!
//! The roles of the base OTs are reversed: the COT sender is the base-OT *receiver* with the bits
//! of `Delta` as its choices.
//!
//! Active security against a receiver that sends an inconsistent matrix comes from the KOS check
//! ([`receiver_check_x`], [`receiver_check_t`], [`sender_check`]): after the matrix is fixed, a
//! random linear combination of all rows over `GF(2^128)` is opened and must satisfy the MAC
//! relation. The last [`CHECK_BITS`] rows of an extension are sacrificed to mask the opened
//! combination. As in KOS, a cheating receiver passes with probability `2^-c` only by guessing
//! `c` bits of `Delta`, which leaves forgeries at `2^-(128 - c)`. (Roy, ePrint 2022/192, points
//! out that the published KOS proof has a gap for which no attack on this single-batch form is
//! known; SoftSpokenOT's check is the drop-in tightening.)

use super::OtError;
use crate::gf128;
use crate::rng::Prg;

/// Number of base OTs, the width of `Delta`.
pub const KAPPA: usize = 128;
/// Extra rows sacrificed by the consistency check.
pub const CHECK_BITS: usize = 128;

/// Transpose one 8 x 8 bit block (byte `i`, bit `j` <-> byte `j`, bit `i`).
#[inline(always)]
fn transpose8(mut x: u64) -> u64 {
    let mut t = (x ^ (x >> 7)) & 0x00aa_00aa_00aa_00aa;
    x ^= t ^ (t << 7);
    t = (x ^ (x >> 14)) & 0x0000_cccc_0000_cccc;
    x ^= t ^ (t << 14);
    t = (x ^ (x >> 28)) & 0x0000_0000_f0f0_f0f0;
    x ^ t ^ (t << 28)
}

/// Rows of a column-major bit matrix: `cols` holds 128 columns of `nbytes` bytes each; row `r`
/// has bit `j` equal to bit `r` of column `j`.
fn transpose(cols: &[u8], nbytes: usize) -> Vec<u128> {
    debug_assert_eq!(cols.len(), KAPPA * nbytes);
    let mut rows = vec![0u128; nbytes * 8];
    for r in 0..nbytes {
        let out = &mut rows[8 * r..8 * r + 8];
        for g in 0..16 {
            let mut x = 0u64;
            for c in 0..8 {
                x |= u64::from(cols[(8 * g + c) * nbytes + r]) << (8 * c);
            }
            let y = transpose8(x);
            for (i, o) in out.iter_mut().enumerate() {
                *o |= u128::from((y >> (8 * i)) as u8) << (8 * g);
            }
        }
    }
    rows
}

/// The party whose bits are authenticated: holds both seeds of every base OT.
pub struct CotReceiver {
    g0: Vec<Prg>,
    g1: Vec<Prg>,
}

impl CotReceiver {
    /// From the base-OT sender output (both strings of each of the 128 OTs).
    #[must_use]
    pub fn new(seed_pairs: &[(u128, u128)]) -> Self {
        assert_eq!(seed_pairs.len(), KAPPA);
        Self {
            g0: seed_pairs.iter().map(|p| Prg::from_block(p.0, 0)).collect(),
            g1: seed_pairs.iter().map(|p| Prg::from_block(p.1, 0)).collect(),
        }
    }

    /// Extend by `8 * bits.len()` correlated OTs with the packed choice bits `bits` (bit `i` is
    /// bit `i % 8` of byte `i / 8`). Returns the matrix message for the sender and the MACs.
    #[must_use]
    pub fn extend(&mut self, bits: &[u8]) -> (Vec<u8>, Vec<u128>) {
        let n = bits.len();
        let mut t = vec![0u8; KAPPA * n];
        let mut u = vec![0u8; KAPPA * n];
        for j in 0..KAPPA {
            let (tc, uc) = (&mut t[j * n..(j + 1) * n], &mut u[j * n..(j + 1) * n]);
            self.g0[j].fill(tc);
            self.g1[j].fill(uc);
            for i in 0..n {
                uc[i] ^= tc[i] ^ bits[i];
            }
        }
        let macs = transpose(&t, n);
        zeroize::Zeroize::zeroize(&mut t);
        (u, macs)
    }
}

/// The party holding `Delta` and the MAC keys: knows one seed of every base OT.
pub struct CotSender {
    delta: u128,
    g: Vec<Prg>,
}

impl CotSender {
    /// The base-OT choice bits for `delta`: bit `j` of `delta` for OT `j`.
    #[must_use]
    pub fn base_choices(delta: u128) -> Vec<bool> {
        (0..KAPPA).map(|j| (delta >> j) & 1 == 1).collect()
    }

    /// From the base-OT receiver output for the choices [`Self::base_choices`]`(delta)`.
    #[must_use]
    pub fn new(delta: u128, seeds: &[u128]) -> Self {
        assert_eq!(seeds.len(), KAPPA);
        Self { delta, g: seeds.iter().map(|s| Prg::from_block(*s, 0)).collect() }
    }

    #[must_use]
    pub fn delta(&self) -> u128 {
        self.delta
    }

    /// Extend by `8 * nbytes` correlated OTs given the receiver's matrix `u`. Returns the keys.
    pub fn extend(&mut self, nbytes: usize, u: &[u8]) -> Result<Vec<u128>, OtError> {
        if u.len() != KAPPA * nbytes {
            return Err(OtError::Malformed);
        }
        let mut q = vec![0u8; KAPPA * nbytes];
        for j in 0..KAPPA {
            let qc = &mut q[j * nbytes..(j + 1) * nbytes];
            self.g[j].fill(qc);
            let m = (crate::ct::mask64((self.delta >> j) & 1 == 1)) as u8;
            let uc = &u[j * nbytes..(j + 1) * nbytes];
            for i in 0..nbytes {
                qc[i] ^= uc[i] & m;
            }
        }
        let keys = transpose(&q, nbytes);
        zeroize::Zeroize::zeroize(&mut q);
        Ok(keys)
    }
}

/// The public coefficients `chi_t` of the check, expanded from a seed both parties agreed on
/// *after* the matrix was sent.
#[must_use]
pub fn check_coefficients(seed: &[u8; 32], count: usize) -> Vec<u128> {
    let mut prg = Prg::new(seed, 0x6b6f_735f_6368_6563); // "kos_chec"
    (0..count).map(|_| prg.next_u128()).collect()
}

#[inline]
fn bit(bits: &[u8], i: usize) -> bool {
    (bits[i / 8] >> (i % 8)) & 1 == 1
}

/// `x~ = sum_{t < m} chi_t x_t + (x_m .. x_(m+127) as a field element)`: the receiver's opened
/// bit combination. `bits` holds `m + 128` bits, `chi.len() == m`. It depends only on the bits,
/// so a party extending the same bits towards several peers sends the same `x~` to all of them,
/// which is how the peers know it used the same bits with each.
#[must_use]
pub fn receiver_check_x(bits: &[u8], chi: &[u128]) -> u128 {
    let m = chi.len();
    assert_eq!(bits.len() * 8, m + CHECK_BITS);
    let mut x = 0u128;
    for (t, c) in chi.iter().enumerate() {
        x ^= c & crate::ct::mask128(bit(bits, t));
    }
    let mut tail = [0u8; 16];
    tail.copy_from_slice(&bits[m / 8..]);
    x ^ u128::from_le_bytes(tail)
}

fn combine(values: &[u128], chi: &[u128]) -> u128 {
    let m = chi.len();
    assert_eq!(values.len(), m + CHECK_BITS);
    let mut acc = gf128::inner_product(&values[..m], chi);
    for h in 0..CHECK_BITS {
        acc ^= gf128::mul(values[m + h], 1u128 << h);
    }
    acc
}

/// `t~ = sum chi_t M_t + sum_h X^h M_(m+h)`: the receiver's opened MAC combination.
#[must_use]
pub fn receiver_check_t(macs: &[u128], chi: &[u128]) -> u128 {
    combine(macs, chi)
}

/// The sender's verdict: `t~ == q~ + x~ * Delta`.
pub fn sender_check(delta: u128, keys: &[u128], chi: &[u128], x_tilde: u128, t_tilde: u128) -> Result<(), OtError> {
    let q = combine(keys, chi);
    if crate::ct::ct_eq(&(q ^ gf128::mul(x_tilde, delta)).to_le_bytes(), &t_tilde.to_le_bytes()) {
        Ok(())
    } else {
        Err(OtError::ConsistencyCheck)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ot::base::{sender_respond, BaseOtReceiver};

    fn setup(prg: &mut Prg) -> (CotSender, CotReceiver) {
        let delta = prg.next_u128() | 1;
        let (state, m1) = BaseOtReceiver::start(&CotSender::base_choices(delta), b"ext-test", prg);
        let (pairs, m2) = sender_respond(&m1, KAPPA, b"ext-test", prg).unwrap();
        (CotSender::new(delta, &state.finish(&m2).unwrap()), CotReceiver::new(&pairs))
    }

    #[test]
    fn transpose_matches_naive() {
        let mut prg = Prg::new(&[1u8; 32], 0);
        let n = 5;
        let cols = prg.bytes(KAPPA * n);
        let rows = transpose(&cols, n);
        for r in 0..8 * n {
            for j in 0..KAPPA {
                let want = (cols[j * n + r / 8] >> (r % 8)) & 1;
                assert_eq!(((rows[r] >> j) & 1) as u8, want);
            }
        }
    }

    #[test]
    fn mac_relation_holds_and_the_check_accepts() {
        let mut prg = Prg::new(&[2u8; 32], 0);
        let (mut s, mut r) = setup(&mut prg);
        for round in 0..2 {
            let m = 1024;
            let bits = prg.bytes((m + CHECK_BITS) / 8);
            let (u, macs) = r.extend(&bits);
            let keys = s.extend(bits.len(), &u).unwrap();
            for t in 0..m + CHECK_BITS {
                let want = keys[t] ^ if bit(&bits, t) { s.delta() } else { 0 };
                assert_eq!(macs[t], want, "round {round} row {t}");
            }
            let chi = check_coefficients(&prg.seed(), m);
            let (x, t) = (receiver_check_x(&bits, &chi), receiver_check_t(&macs, &chi));
            sender_check(s.delta(), &keys, &chi, x, t).unwrap();
            assert_eq!(sender_check(s.delta(), &keys, &chi, x ^ 1, t), Err(OtError::ConsistencyCheck));
        }
    }

    #[test]
    fn an_inconsistent_matrix_is_caught() {
        let mut prg = Prg::new(&[3u8; 32], 0);
        let (mut s, mut r) = setup(&mut prg);
        let m = 512;
        let bits = prg.bytes((m + CHECK_BITS) / 8);
        let (mut u, macs) = r.extend(&bits);
        // Flip one bit of one column: row 9 now uses a different choice bit in column 40 only.
        u[40 * bits.len() + 1] ^= 2;
        let keys = s.extend(bits.len(), &u).unwrap();
        let chi = check_coefficients(&prg.seed(), m);
        let (x, t) = (receiver_check_x(&bits, &chi), receiver_check_t(&macs, &chi));
        let verdict = sender_check(s.delta(), &keys, &chi, x, t);
        // The tampered row is consistent only if bit 40 of Delta is zero (the KOS guessing bound).
        if (s.delta() >> 40) & 1 == 1 {
            assert_eq!(verdict, Err(OtError::ConsistencyCheck));
        } else {
            verdict.unwrap();
        }
        assert_eq!(s.extend(3, &u).unwrap_err(), OtError::Malformed);
    }

    #[test]
    fn an_inconsistent_matrix_is_caught_for_every_delta_bit() {
        // Tamper one row in all 128 columns with independent garbage: the check must fail.
        let mut prg = Prg::new(&[4u8; 32], 0);
        let (mut s, mut r) = setup(&mut prg);
        let m = 256;
        let bits = prg.bytes((m + CHECK_BITS) / 8);
        let (mut u, macs) = r.extend(&bits);
        for j in 0..KAPPA {
            u[j * bits.len()] ^= (prg.next_u64() & 1) as u8;
        }
        let keys = s.extend(bits.len(), &u).unwrap();
        let chi = check_coefficients(&prg.seed(), m);
        let (x, t) = (receiver_check_x(&bits, &chi), receiver_check_t(&macs, &chi));
        assert_eq!(sender_check(s.delta(), &keys, &chi, x, t), Err(OtError::ConsistencyCheck));
    }
}
