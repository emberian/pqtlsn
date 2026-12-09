//! Correlated-OT extension: IKNP with the consistency check of SoftSpokenOT. In the MPC engine
//! it runs once per ordered pair, for the base COTs of the first [`super::ferret`] iteration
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
//! **Consistency check.** A receiver that sends an inconsistent matrix is caught by the check of
//! Roy, "SoftSpokenOT" (CRYPTO 2022, ePrint 2022/192, Fig. 9) instantiated for IKNP (`p = q = 2`,
//! `k = 1`, the repetition code): after the matrix is fixed the sender picks a linear hash
//! `R = [R' | I_128]` with `R'` uniform (expanded from a seed), the receiver opens `U~ = R x`
//! (128 bits) and the hash of `V~ = R M` (128 rows), and the sender checks
//! `V~ = R K xor U~ Delta^T` ([`consistency_proof`], [`verify_consistency`]). `R` is
//! `2^-128`-almost universal and its last 128 columns are the identity, so the sacrificed last
//! [`CHECK_BITS`] rows hide what `U~` reveals. Thm. 4.5 bounds a cheating receiver's advantage by
//! `2^-127 + 2^-64` (the second term only for the pre-commitment property); passing with
//! inconsistent columns still requires guessing the bits of `Delta` they touch, a selective
//! abort the base-OT layer already concedes. This replaces the KOS15 check, whose Lemma 1 Roy
//! shows false (Sect. 4.1, a collision counterexample and a `2^(-3 lambda / 5)` attack with
//! `2^(lambda / 5)` queries), with no sound proof known.
//!
//! The `GF(2^128)` combination functions ([`check_coefficients`], [`combine_bits`],
//! [`combine_macs`], [`verify_combination`]) are a different, standard tool: a batched MAC check
//! that opened bits match MACs that are already correct, used by the MPC engine to show that a
//! party fixed the same bits towards every peer.

use super::OtError;
use crate::gf128;
use crate::keccak::Sponge;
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

/// The public coefficients `chi_t` of a batched MAC check, expanded from a seed both parties
/// agreed on *after* the checked values were fixed.
#[must_use]
pub fn check_coefficients(seed: &[u8; 32], count: usize) -> Vec<u128> {
    let mut prg = Prg::new(seed, 0x6b6f_735f_6368_6563); // "kos_chec"
    (0..count).map(|_| prg.next_u128()).collect()
}

#[inline]
fn bit(bits: &[u8], i: usize) -> bool {
    (bits[i / 8] >> (i % 8)) & 1 == 1
}

/// `x~ = sum_{t < m} chi_t x_t + (x_m .. x_(m+127) as a field element)`: the opened bit
/// combination. `bits` holds `m + 128` bits, `chi.len() == m`. It depends only on the bits, so a
/// party that holds MACs on the same bits towards several peers sends the same `x~` to all of
/// them, which is how the peers know it used the same bits with each.
#[must_use]
pub fn combine_bits(bits: &[u8], chi: &[u128]) -> u128 {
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

/// `t~ = sum chi_t M_t + sum_h X^h M_(m+h)`: the matching MAC combination.
#[must_use]
pub fn combine_macs(macs: &[u128], chi: &[u128]) -> u128 {
    combine(macs, chi)
}

/// The key holder's verdict: `t~ == q~ + x~ * Delta`.
pub fn verify_combination(delta: u128, keys: &[u128], chi: &[u128], x_tilde: u128, t_tilde: u128) -> Result<(), OtError> {
    let q = combine(keys, chi);
    if crate::ct::ct_eq(&(q ^ gf128::mul(x_tilde, delta)).to_le_bytes(), &t_tilde.to_le_bytes()) {
        Ok(())
    } else {
        Err(OtError::ConsistencyCheck)
    }
}

/// The first `rows` columns of `R'`, one 128-bit column per extension row, from the sender's seed.
fn hash_columns(seed: &[u8; 32], rows: usize) -> Vec<u128> {
    let mut prg = Prg::new(seed, 0x736f_6674_7370_6b6e); // "softspkn"
    (0..rows).map(|_| prg.next_u128()).collect()
}

/// `R v` for 128-bit rows `v` (the last 128 rows enter through the identity block).
fn hash_rows(cols: &[u128], v: &[u128]) -> [u128; CHECK_BITS] {
    let m = cols.len();
    let mut out = [0u128; CHECK_BITS];
    out.copy_from_slice(&v[m..m + CHECK_BITS]);
    for (c, row) in cols.iter().zip(&v[..m]) {
        let mut c = *c;
        while c != 0 {
            let j = c.trailing_zeros() as usize;
            out[j] ^= row;
            c &= c - 1;
        }
    }
    out
}

fn digest_rows(rows: &[u128; CHECK_BITS]) -> [u8; 32] {
    let mut h = Sponge::new(136, 0x06);
    h.absorb(b"pqtlsn/softspoken-check");
    for r in rows {
        h.absorb(&r.to_le_bytes());
    }
    let mut d = [0u8; 32];
    h.squeeze(&mut d);
    d
}

/// The receiver's answer to the sender's challenge `seed`: `U~ = R x` and `H(R M)`. `bits` are
/// the packed choice bits of one extension (`m + 128` of them), `macs` its MACs.
#[must_use]
pub fn consistency_proof(seed: &[u8; 32], bits: &[u8], macs: &[u128]) -> (u128, [u8; 32]) {
    let total = 8 * bits.len();
    assert!(total == macs.len() && total > CHECK_BITS);
    let cols = hash_columns(seed, total - CHECK_BITS);
    let x: Vec<u128> = (0..total).map(|i| u128::from(bit(bits, i))).collect();
    // U~ bit j is the parity of the x_i whose column has bit j set, plus x_(m+j).
    let ux = hash_rows(&cols, &x);
    let u_tilde = ux.iter().enumerate().fold(0u128, |a, (j, v)| a | ((v & 1) << j));
    (u_tilde, digest_rows(&hash_rows(&cols, macs)))
}

/// The sender's verdict on [`consistency_proof`]: `H(R K xor U~ Delta^T) == H(R M)`.
pub fn verify_consistency(seed: &[u8; 32], delta: u128, keys: &[u128], u_tilde: u128, digest: &[u8; 32]) -> Result<(), OtError> {
    assert!(keys.len() > CHECK_BITS);
    let cols = hash_columns(seed, keys.len() - CHECK_BITS);
    let mut rk = hash_rows(&cols, keys);
    for (j, r) in rk.iter_mut().enumerate() {
        *r ^= delta & crate::ct::mask128((u_tilde >> j) & 1 == 1);
    }
    if crate::ct::ct_eq(&digest_rows(&rk), digest) {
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
            let seed = prg.seed();
            let (ut, d) = consistency_proof(&seed, &bits, &macs);
            verify_consistency(&seed, s.delta(), &keys, ut, &d).unwrap();
            assert_eq!(verify_consistency(&seed, s.delta(), &keys, ut ^ 1, &d), Err(OtError::ConsistencyCheck));
            // The combination check used for cross-peer consistency also accepts honest values.
            let chi = check_coefficients(&seed, m);
            verify_combination(s.delta(), &keys, &chi, combine_bits(&bits, &chi), combine_macs(&macs, &chi)).unwrap();
        }
    }

    /// `U~` is `R x`, computed bit by bit from a dense `R`.
    #[test]
    fn the_linear_hash_matches_its_definition() {
        let mut prg = Prg::new(&[6u8; 32], 0);
        let m = 40;
        let bits = prg.bytes((m + CHECK_BITS) / 8);
        let macs: Vec<u128> = (0..m + CHECK_BITS).map(|_| prg.next_u128()).collect();
        let seed = prg.seed();
        let cols = hash_columns(&seed, m);
        let (ut, _) = consistency_proof(&seed, &bits, &macs);
        for j in 0..CHECK_BITS {
            let mut want = bit(&bits, m + j);
            for i in 0..m {
                want ^= bit(&bits, i) & ((cols[i] >> j) & 1 == 1);
            }
            assert_eq!((ut >> j) & 1 == 1, want, "row {j}");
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
        let seed = prg.seed();
        let (ut, d) = consistency_proof(&seed, &bits, &macs);
        let verdict = verify_consistency(&seed, s.delta(), &keys, ut, &d);
        // The tampered row is consistent only if bit 40 of Delta is zero (a selective abort).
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
        let seed = prg.seed();
        let (ut, d) = consistency_proof(&seed, &bits, &macs);
        assert_eq!(verify_consistency(&seed, s.delta(), &keys, ut, &d), Err(OtError::ConsistencyCheck));
    }
}
