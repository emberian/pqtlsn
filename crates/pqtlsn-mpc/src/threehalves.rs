//! Three-halves garbling with free XOR: Rosulek and Roy, *Three Halves Make a Whole? Beating the
//! Half-Gates Lower Bound for Garbled Circuits*, CRYPTO 2021 (ePrint 2021/749), §5, Figs. 3-6,
//! the parity-leaking ("ODD") construction for AND gates. An AND gate costs three 64-bit
//! ciphertexts and five control bits, `1.5 kappa + 5 = 197` bits, against 256 for half-gates;
//! XOR and NOT are free. Januzelli, Rosulek and Roy (ePrint 2025/876) prove `1.5 kappa` optimal for
//! free-XOR garbling in Minicrypt.
//!
//! **Labels are sliced.** A label `X` is `X_L || X_R`, `X_L` the low 64 bits (its lsb is the colour
//! bit), `X_R` the high 64. The offset `Delta` has `lsb(Delta) = 1`. An AND gate with input zero-labels
//! `a, b` uses the colour-0 labels `A_0 = a xor lsb(a) Delta`, `B_0` likewise; `A_1 = A_0 xor Delta`.
//! The evaluator holding `A_i, B_j` computes each half of the output label with its own linear
//! combination of `H(A_i)`, `H(B_j)`, `H(A_i xor B_j)`, the gate ciphertexts, and the halves of
//! `A_i, B_j`; which combination of label halves it applies (the *control matrix* `R_ij`) is
//! itself garbled, so that its marginal view is independent of the gate's truth table.
//!
//! With `t` the gate's truth table in colour order and `R` the control matrix, the garbler solves
//! (Eq. 9) for the output label `C` and the ciphertexts:
//!
//! ```text
//! z || [C; G] = V^-1 ( r || (R xor [0 | t]) [A_0; B_0; Delta] )  xor  V^-1 M H
//! H = [H(A_0), H(A_1), H(B_0), H(B_1), H(A_0 xor B_0), H(A_0 xor B_1)]   tweaks 3g, 3g, 3g+1, 3g+1, 3g+2, 3g+2
//! ```
//!
//! and the evaluator (Fig. 6) recovers its two rows:
//!
//! ```text
//! r_ij || X_ij = V_ij (z || [0; G]) xor [[1 0 1], [0 1 1]] [H(A, 3g); H(B, 3g+1); H(A xor B, 3g+2)]
//! R_ij = DecodeR(r_ij) = r_ij,L S_1 xor r_ij,R S_2 xor (R_p)_ij;      E = X_ij xor R_ij [A; B]
//! ```
//!
//! Every value in these equations is 65 bits: a control bit (bit 64 of a `u128` here) next to a
//! 64-bit label half (bits 0..64). `V`, `V^-1`, `M`, `K`, `S_1`, `S_2`, `R_p`, `R̄_a`, `R̄_b` and
//! the distribution `R̄_$` are the paper's (Eqs. 3, 5-7, 10; Figs. 3-4), transcribed below and
//! checked in the tests against the identities the paper states for them (`KV = 0`, `KM = 0`,
//! `V^-1 V = I`, Eq. 7, `K R_$ = 0`, `K r = 0`, Eq. 12, uniform marginal views). The zero-label of
//! the output wire is `C` (the paper's `W_k = C xor lsb(C) Delta` is its colour-0 label).
//!
//! `H` is [`pqtlsn_crypto::ot::rtccr::SlicedHash`] truncated to 65 bits, randomized tweakable
//! circular correlation robust for the maps `L_ab(Delta) = a Delta_L xor b Delta_R` as Thm. 3
//! requires; the garbler draws it per garbling and publishes `(k, u)` with the tables.
//!
//! The garbler draws two bits per AND gate (`R̄_$`) from its PRG. The paper's §6.1 (three control
//! bits instead of five) and §6.2 (fewer hash calls) are not used: §6.1's proof is only sketched
//! there, and §6.2 changes the security parameter.
//!
//! The scheme is semi-honest on its own. [`crate::gtp`] obtains security against a malicious
//! garbler by proving, after the fact, everything the evaluator decoded.

use crate::circuit::{Gate, Gates, Source};
use pqtlsn_crypto::ct::mask128;
use pqtlsn_crypto::ot::rtccr::SlicedHash;
use pqtlsn_crypto::rng::Prg;

/// Bytes of one AND gate's three 64-bit ciphertexts; its five control bits are packed separately.
pub const HALF_BYTES_PER_AND: usize = 24;
/// Control bits per AND gate.
pub const CONTROL_BITS_PER_AND: usize = 5;

/// Wire bytes of `ands` garbled AND gates.
#[must_use]
pub const fn table_bytes(ands: usize) -> usize {
    HALF_BYTES_PER_AND * ands + (CONTROL_BITS_PER_AND * ands).div_ceil(8)
}

const LO: u128 = (1u128 << 64) - 1;
/// The 65 bits a hash contributes: label half and control bit.
const H65: u128 = (1u128 << 65) - 1;

#[inline(always)]
fn lsb(x: u128) -> bool {
    x & 1 == 1
}

/// `V` (Eq. 4 / §5.1), rows `00L, 00R, 01L, 01R, 10L, 10R, 11L, 11R`; bit `c` of a row is column
/// `c` of `(C_L, C_R, G_0, G_1, G_2)`.
pub(crate) const V: [u8; 8] = [0b00001, 0b00010, 0b10001, 0b11010, 0b10101, 0b10010, 0b00101, 0b01010];

/// `V^-1` (Eq. 10), a left inverse of `V`: five rows over the eight rows of `V`.
pub(crate) const V_INV: [u8; 5] = [0b0000_0001, 0b0000_0010, 0b0011_0011, 0b0000_1111, 0b0101_0000];

/// `M` (Eq. 3): which hash outputs enter each of the evaluator's eight equations. Columns
/// `H(A_0), H(A_1), H(B_0), H(B_1), H(A_0 xor B_0), H(A_0 xor B_1)`.
pub(crate) const M: [u8; 8] = [0b010001, 0b010100, 0b100001, 0b101000, 0b100010, 0b100100, 0b010010, 0b011000];

/// `K` (§5.1), a basis of the cokernel of `M`, over the eight rows.
#[cfg(test)]
pub(crate) const K: [u8; 3] = [0b0101_0101, 0b1010_1010, 0b1101_1000];

/// A 2x4 marginal view: two rows over `(A_L, A_R, B_L, B_R)` (bit 0 = `A_L`).
type Marginal = [u8; 2];

/// The basis of the control-matrix subspace for parity-leaking gates (Fig. 3).
pub(crate) const S1: Marginal = [0b0111, 0b1001];
pub(crate) const S2: Marginal = [0b1001, 0b1110];

/// `R_p` for odd-parity gates (Fig. 4), as its four marginal views `00, 01, 10, 11`.
pub(crate) const RP: [Marginal; 4] = [[0b0100, 0b0010], [0b0100, 0b0000], [0b0000, 0b0010], [0b0000, 0b0000]];

/// `R̄_a`, `R̄_b` (Fig. 3): per marginal view, the coefficients `(c_1, c_2)` over `(S_1, S_2)`, as
/// bits `c_1 | c_2 << 1`.
pub(crate) const RBAR_A: [u8; 4] = [0b00, 0b11, 0b10, 0b01];
pub(crate) const RBAR_B: [u8; 4] = [0b00, 0b01, 0b11, 0b10];

/// `c_1 S_1 xor c_2 S_2 xor (R_p)_ij`.
#[inline(always)]
fn decode_r(rbar: u8, ij: usize) -> Marginal {
    let m1 = 0u8.wrapping_sub(rbar & 1);
    let m2 = 0u8.wrapping_sub(rbar >> 1 & 1);
    [(S1[0] & m1) ^ (S2[0] & m2) ^ RP[ij][0], (S1[1] & m1) ^ (S2[1] & m2) ^ RP[ij][1]]
}

/// One row of a marginal view applied to the halves of `(A, B)`: a 64-bit half in the low bits.
#[inline(always)]
fn apply_row(row: u8, a: u128, b: u128) -> u128 {
    let sel = |bit: u8, v: u128| v & mask128(row >> bit & 1 == 1);
    (sel(0, a) ^ sel(1, a >> 64) ^ sel(2, b) ^ sel(3, b >> 64)) & LO
}

/// `sum_k [row bit k] v[k]`.
#[inline(always)]
fn combine<const N: usize>(row: u8, v: &[u128; N]) -> u128 {
    let mut acc = 0;
    for (k, x) in v.iter().enumerate() {
        acc ^= x & mask128(row >> k & 1 == 1);
    }
    acc
}

/// One garbled AND gate: three 64-bit ciphertexts and five control bits (bit `k` of `z` is the
/// control part of entry `k` of `z || [C; G]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct GarbledAnd {
    pub g: [u64; 3],
    pub z: u8,
}

/// Garble one AND gate (gate number `gid`, session-wide) with input zero-labels `la`, `lb`;
/// returns the output zero-label. `rbar` holds the two random bits of `R̄_$`.
#[inline]
#[must_use]
pub fn garble_and(h: &SlicedHash, delta: u128, la: u128, lb: u128, gid: u64, rbar: u8) -> (u128, GarbledAnd) {
    let (pa, pb) = (lsb(la), lsb(lb));
    let a0 = la ^ (delta & mask128(pa));
    let b0 = lb ^ (delta & mask128(pb));
    let t0 = 3 * gid;
    let hs = h.hash_n([a0, a0 ^ delta, b0, b0 ^ delta, a0 ^ b0, a0 ^ b0 ^ delta], [t0, t0, t0 + 1, t0 + 1, t0 + 2, t0 + 2]);
    let hs = hs.map(|x| x & H65);
    // Truth table in colour order: t_ij = AND(value of A_i, value of B_j) = (pa ^ i) & (pb ^ j).
    let t: [bool; 4] = [pa & pb, pa & !pb, !pa & pb, !pa & !pb];
    // Eq. 5: K [0 | t] = [[p, 0], [0, p], [a, b]] with p = 1, a = t_10 ^ t_11, b = t_01 ^ t_11.
    let a = 0u8.wrapping_sub(u8::from(t[2] ^ t[3]));
    let b = 0u8.wrapping_sub(u8::from(t[1] ^ t[3]));
    let mut rhs = [0u128; 8];
    for ij in 0..4 {
        let (i, j) = (ij >> 1 == 1, ij & 1 == 1);
        let rb = (RBAR_A[ij] & a) ^ (RBAR_B[ij] & b) ^ (rbar & 0b11);
        let r = decode_r(rb, ij);
        let (ai, bj) = (a0 ^ (delta & mask128(i)), b0 ^ (delta & mask128(j)));
        let td = delta & mask128(t[ij]);
        rhs[2 * ij] = (u128::from(rb & 1) << 64) | (apply_row(r[0], ai, bj) ^ (td & LO));
        rhs[2 * ij + 1] = (u128::from(rb >> 1 & 1) << 64) | (apply_row(r[1], ai, bj) ^ (td >> 64));
    }
    for (row, m) in rhs.iter_mut().zip(M) {
        *row ^= combine(m, &hs);
    }
    let out: [u128; 5] = core::array::from_fn(|k| combine(V_INV[k], &rhs));
    let c = (out[0] & LO) | ((out[1] & LO) << 64);
    let z = (0..5).fold(0u8, |acc, k| acc | (((out[k] >> 64) as u8 & 1) << k));
    (c, GarbledAnd { g: [out[2] as u64, out[3] as u64, out[4] as u64], z })
}

/// Evaluate one AND gate on active labels `a`, `b`.
#[inline]
#[must_use]
pub fn evaluate_and(h: &SlicedHash, a: u128, b: u128, gid: u64, gate: &GarbledAnd) -> u128 {
    let ij = (usize::from(lsb(a)) << 1) | usize::from(lsb(b));
    let t0 = 3 * gid;
    let [ha, hb, hab] = h.hash_n([a, b, a ^ b], [t0, t0 + 1, t0 + 2]).map(|x| x & H65);
    let zbit = |k: usize| u128::from(gate.z >> k & 1) << 64;
    let v5 = [zbit(0), zbit(1), zbit(2) | u128::from(gate.g[0]), zbit(3) | u128::from(gate.g[1]), zbit(4) | u128::from(gate.g[2])];
    let sl = combine(V[2 * ij], &v5) ^ ha ^ hab;
    let sr = combine(V[2 * ij + 1], &v5) ^ hb ^ hab;
    let rb = ((sl >> 64) as u8 & 1) | (((sr >> 64) as u8 & 1) << 1);
    let r = decode_r(rb, ij);
    ((sl ^ apply_row(r[0], a, b)) & LO) | (((sr ^ apply_row(r[1], a, b)) & LO) << 64)
}

/// Garbled AND gates, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tables {
    pub gates: Vec<GarbledAnd>,
}

impl Tables {
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        Self { gates: Vec::with_capacity(n) }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.gates.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.gates.is_empty()
    }

    /// Wire form: the ciphertexts (24 bytes per gate, little-endian), then the control bits packed
    /// five per gate, lsb first. [`table_bytes`] bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.gates.len();
        let mut out = Vec::with_capacity(table_bytes(n));
        for g in &self.gates {
            for x in g.g {
                out.extend_from_slice(&x.to_le_bytes());
            }
        }
        let mut bits = vec![0u8; (CONTROL_BITS_PER_AND * n).div_ceil(8)];
        for (k, g) in self.gates.iter().enumerate() {
            for b in 0..CONTROL_BITS_PER_AND {
                let p = CONTROL_BITS_PER_AND * k + b;
                bits[p / 8] |= (g.z >> b & 1) << (p % 8);
            }
        }
        out.extend_from_slice(&bits);
        out
    }

    /// Parse `ands` gates; `None` unless the length is exactly [`table_bytes`]`(ands)` and the
    /// padding bits are zero.
    #[must_use]
    pub fn from_bytes(bytes: &[u8], ands: usize) -> Option<Self> {
        if bytes.len() != table_bytes(ands) {
            return None;
        }
        let (halves, bits) = bytes.split_at(HALF_BYTES_PER_AND * ands);
        let used = CONTROL_BITS_PER_AND * ands;
        if !used.is_multiple_of(8) && bits[used / 8] >> (used % 8) != 0 {
            return None;
        }
        let gates = halves
            .chunks_exact(HALF_BYTES_PER_AND)
            .enumerate()
            .map(|(k, c)| {
                let g = core::array::from_fn(|i| u64::from_le_bytes(c[8 * i..8 * i + 8].try_into().unwrap()));
                let z = (0..CONTROL_BITS_PER_AND).fold(0u8, |acc, b| {
                    let p = CONTROL_BITS_PER_AND * k + b;
                    acc | ((bits[p / 8] >> (p % 8) & 1) << b)
                });
                GarbledAnd { g, z }
            })
            .collect();
        Some(Self { gates })
    }
}

/// Where a resumable garbling or evaluation stands: the next gate, and the number of the next AND
/// gate (session-wide, so tweaks never repeat under one hash).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    pub gate: usize,
    pub and: u64,
}

impl Position {
    #[must_use]
    pub const fn start(gate_base: u64) -> Self {
        Self { gate: 0, and: gate_base }
    }

    #[must_use]
    pub fn done(&self, c: &impl Gates) -> bool {
        self.gate == c.len()
    }
}

/// Garble from `pos` until `max_ands` AND gates are garbled or the circuit ends, appending to
/// `out`. `label0` (one entry per wire) must hold the zero-labels of every input wire before the
/// first chunk; `prg` supplies `R̄_$` (one draw per AND gate, so chunking does not change the result).
#[allow(clippy::too_many_arguments)]
pub fn garble_chunk(
    c: &impl Gates,
    h: &SlicedHash,
    delta: u128,
    label0: &mut [u128],
    pos: &mut Position,
    max_ands: usize,
    prg: &mut Prg,
    out: &mut Tables,
) {
    assert!(lsb(delta), "the free-XOR offset must have lsb 1 (point and permute)");
    assert_eq!(label0.len(), c.wires() as usize);
    let mut budget = max_ands;
    while pos.gate < c.len() {
        match c.gate(pos.gate) {
            Gate::Xor { a, b, out } => label0[out as usize] = label0[a as usize] ^ label0[b as usize],
            Gate::Inv { a, out } => label0[out as usize] = label0[a as usize] ^ delta,
            Gate::And { a, b, out: o } => {
                if budget == 0 {
                    return;
                }
                budget -= 1;
                let rbar = (prg.next_u64() & 0b11) as u8;
                let (w, g) = garble_and(h, delta, label0[a as usize], label0[b as usize], pos.and, rbar);
                label0[o as usize] = w;
                out.gates.push(g);
                pos.and += 1;
            }
        }
        pos.gate += 1;
    }
}

/// Evaluate from `pos` with `tables`, stopping when they are used up before the next AND gate, or
/// at the end of the circuit.
pub fn evaluate_chunk(c: &impl Gates, h: &SlicedHash, labels: &mut [u128], pos: &mut Position, tables: &[GarbledAnd]) {
    assert_eq!(labels.len(), c.wires() as usize);
    let mut t = 0usize;
    while pos.gate < c.len() {
        match c.gate(pos.gate) {
            Gate::Xor { a, b, out } => labels[out as usize] = labels[a as usize] ^ labels[b as usize],
            Gate::Inv { a, out } => labels[out as usize] = labels[a as usize],
            Gate::And { a, b, out } => {
                if t == tables.len() {
                    return;
                }
                labels[out as usize] = evaluate_and(h, labels[a as usize], labels[b as usize], pos.and, &tables[t]);
                t += 1;
                pos.and += 1;
            }
        }
        pos.gate += 1;
    }
    assert_eq!(t, tables.len(), "more garbled gates than AND gates");
}

/// Garble all of `c` (see [`garble_chunk`]).
#[must_use]
pub fn garble(c: &impl Gates, h: &SlicedHash, delta: u128, label0: &mut [u128], gate_base: u64, prg: &mut Prg) -> Tables {
    let mut out = Tables::with_capacity(c.ands());
    let mut pos = Position::start(gate_base);
    garble_chunk(c, h, delta, label0, &mut pos, usize::MAX, prg, &mut out);
    out
}

/// Evaluate all of `c` (see [`evaluate_chunk`]).
pub fn evaluate(c: &impl Gates, h: &SlicedHash, labels: &mut [u128], tables: &Tables, gate_base: u64) {
    assert_eq!(tables.len(), c.ands());
    let mut pos = Position::start(gate_base);
    evaluate_chunk(c, h, labels, &mut pos, &tables.gates);
    assert!(pos.done(c));
}

/// The input wires of `c` with their sources, for callers that assign input labels.
pub fn input_wires(c: &impl Gates) -> impl Iterator<Item = (usize, Source)> + '_ {
    c.inputs().iter().map(|(w, s)| (*w as usize, *s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, bytes_to_bits, Builder, Circuit};
    use crate::gadgets;
    use pqtlsn_crypto::kdf::HashAlg;

    // ---- The paper's matrices, checked against the identities it states. ----

    /// Row `r` of a matrix given as row bitmasks, as a vector over its columns.
    fn bit(m: &[u8], r: usize, c: usize) -> u8 {
        m[r] >> c & 1
    }

    /// `A B` over GF(2), with `A` (`n x k`) and `B` (`k x m`) as row bitmasks.
    fn mul(a: &[u8], b: &[u8], k: usize, m: usize) -> Vec<u8> {
        a.iter().map(|&row| (0..m).fold(0u8, |acc, c| acc | (((0..k).fold(0u8, |s, i| s ^ ((row >> i & 1) & (b[i] >> c & 1)))) << c))).collect()
    }

    /// The full 8x6 control matrix (Eq. 6) from four marginal views: columns
    /// `A_L, A_R, B_L, B_R, Delta_L, Delta_R`; the Delta block of view `ij` is `i R_ijA xor j R_ijB`.
    fn full(views: [Marginal; 4]) -> [u8; 8] {
        let mut r = [0u8; 8];
        for ij in 0..4 {
            let (i, j) = ((ij >> 1) as u8, (ij & 1) as u8);
            for s in 0..2 {
                let v = views[ij][s];
                let (ra, rb) = (v & 0b11, v >> 2 & 0b11);
                let d = (ra * i) ^ (rb * j);
                r[2 * ij + s] = v | (d << 4);
            }
        }
        r
    }

    fn views_from_rbar(rbar: [u8; 4]) -> [Marginal; 4] {
        core::array::from_fn(|ij| {
            let m1 = 0u8.wrapping_sub(rbar[ij] & 1);
            let m2 = 0u8.wrapping_sub(rbar[ij] >> 1 & 1);
            [(S1[0] & m1) ^ (S2[0] & m2), (S1[1] & m1) ^ (S2[1] & m2)]
        })
    }

    #[test]
    fn the_matrices_satisfy_the_papers_identities() {
        // K V = 0 and K M = 0: V and M span the gate space G; rank V = 5 (V^-1 V = I).
        assert!(mul(&K, &V, 8, 5).iter().all(|&r| r == 0));
        assert!(mul(&K, &M, 8, 6).iter().all(|&r| r == 0));
        assert_eq!(mul(&V_INV, &V, 8, 5), vec![1, 2, 4, 8, 16]);
        // The ciphertext columns of V are M's columns H(A_1), H(B_1), H(A_0 xor B_1).
        for r in 0..8 {
            assert_eq!(bit(&V, r, 2), bit(&M, r, 1));
            assert_eq!(bit(&V, r, 3), bit(&M, r, 3));
            assert_eq!(bit(&V, r, 4), bit(&M, r, 5));
        }
        // Eq. 12: V^-1 M.
        assert_eq!(mul(&V_INV, &M, 8, 6), vec![0b010001, 0b010100, 0b000011, 0b001100, 0b110000]);
        // M's column space has dimension 5 (it equals that of V): rank by elimination.
        let rank = |rows: &[u8]| {
            let mut v: Vec<u8> = rows.to_vec();
            let mut r = 0;
            for c in 0..8 {
                if let Some(p) = (r..v.len()).find(|&i| v[i] >> c & 1 == 1) {
                    v.swap(r, p);
                    for i in 0..v.len() {
                        if i != r && v[i] >> c & 1 == 1 {
                            v[i] ^= v[r];
                        }
                    }
                    r += 1;
                }
            }
            r
        };
        let transpose =
            |m: &[u8], cols: usize| -> Vec<u8> { (0..cols).map(|c| (0..m.len()).fold(0u8, |acc, r| acc | (bit(m, r, c) << r))).collect() };
        assert_eq!(rank(&transpose(&M, 6)), 5);
        assert_eq!(rank(&transpose(&V, 5)), 5);
        // Eq. 7: K R_p, K R_a, K R_b (columns Delta_L, Delta_R are bits 4, 5).
        let kr = |views: [Marginal; 4]| mul(&K, &full(views), 8, 6);
        assert_eq!(kr(RP), vec![1 << 4, 1 << 5, 0]);
        assert_eq!(kr(views_from_rbar(RBAR_A)), vec![0, 0, 1 << 4]);
        assert_eq!(kr(views_from_rbar(RBAR_B)), vec![0, 0, 1 << 5]);
        // K R_$ = 0 on the span (every view the same combination of S_1, S_2).
        for c in 0..4 {
            assert_eq!(kr(views_from_rbar([c; 4])), vec![0, 0, 0]);
        }
        // R_p is not in the span of S (it must be added publicly), and the compressed vectors
        // r = [r_00L r_00R ... r_11R] are in the gate space: K r = 0.
        assert!((0..4).all(|c| views_from_rbar([c; 4]) != RP));
        for a in 0..2u8 {
            for b in 0..2u8 {
                for c in 0..4u8 {
                    let rb: [u8; 4] = core::array::from_fn(|ij| (RBAR_A[ij] * a) ^ (RBAR_B[ij] * b) ^ c);
                    let r = rb.iter().enumerate().fold(0u8, |acc, (ij, x)| acc | ((x & 1) << (2 * ij)) | ((x >> 1 & 1) << (2 * ij + 1)));
                    assert!(K.iter().all(|k| (k & r).count_ones() % 2 == 0), "a={a} b={b} c={c}");
                }
            }
        }
    }

    /// Each marginal view `R̄_ij` is uniform for every truth table, so it reveals nothing of it
    /// (§5.1; Hybrid 3).
    #[test]
    fn marginal_views_are_independent_of_the_truth_table() {
        for ij in 0..4 {
            for (a, b) in [(0u8, 0u8), (0, 1), (1, 0), (1, 1)] {
                let mut seen = [0u32; 4];
                for c in 0..4u8 {
                    seen[((RBAR_A[ij] * a) ^ (RBAR_B[ij] * b) ^ c) as usize] += 1;
                }
                assert_eq!(seen, [1; 4]);
            }
        }
    }

    // ---- Correctness, authenticity, and the wire form. ----

    fn setup(prg: &mut Prg) -> (u128, SlicedHash) {
        (prg.next_u128() | 1, SlicedHash::new(prg.next_u128(), prg.next_u128()))
    }

    /// Garble, encode an input, evaluate: every wire's active label is the label of its clear
    /// value (so the decoded value is right and the other label never appears).
    fn round_trip(c: &Circuit, inputs: &[bool], prg: &mut Prg, base: u64) -> Vec<bool> {
        let (delta, h) = setup(prg);
        let mut l0 = vec![0u128; c.wires as usize];
        for (w, _) in input_wires(c) {
            l0[w] = prg.next_u128();
        }
        let tables = garble(c, &h, delta, &mut l0, base, prg);
        let tables = Tables::from_bytes(&tables.to_bytes(), c.ands).unwrap();
        let mut act = vec![0u128; c.wires as usize];
        for ((w, _), x) in input_wires(c).zip(inputs) {
            act[w] = l0[w] ^ (delta & mask128(*x));
        }
        evaluate(c, &h, &mut act, &tables, base);
        let clear = c.eval(inputs);
        for w in 0..c.wires as usize {
            assert_eq!(act[w], l0[w] ^ (delta & mask128(clear[w])), "wire {w}");
        }
        clear
    }

    /// Every gate type, every input, every permute bit and every `R̄_$`: one AND gate on fixed
    /// zero-labels with each colour, checked exhaustively.
    #[test]
    fn one_and_gate_exhaustively() {
        let mut prg = Prg::from_os();
        let (delta, h) = setup(&mut prg);
        for pa in [false, true] {
            for pb in [false, true] {
                for rbar in 0..4u8 {
                    let la = (prg.next_u128() & !1) | u128::from(pa);
                    let lb = (prg.next_u128() & !1) | u128::from(pb);
                    let gid = prg.next_u64() >> 3;
                    let (c0, g) = garble_and(&h, delta, la, lb, gid, rbar);
                    for x in [false, true] {
                        for y in [false, true] {
                            let e = evaluate_and(&h, la ^ (delta & mask128(x)), lb ^ (delta & mask128(y)), gid, &g);
                            assert_eq!(e, c0 ^ (delta & mask128(x & y)), "pa={pa} pb={pb} rbar={rbar} x={x} y={y}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn every_gate_type_on_every_input() {
        let mut b = Builder::new();
        let x = b.input(0);
        let y = b.input(1);
        let a = b.and(x, y);
        let nx = b.not(x);
        let o = b.or(nx, y);
        let m = b.mux(a, o, x);
        let n = b.and(m, nx);
        let _ = b.xor(n, a);
        let c = b.finish();
        let mut prg = Prg::from_os();
        for v in 0..4u8 {
            round_trip(&c, &[v & 1 == 1, v & 2 == 2], &mut prg, 7);
        }
    }

    /// Known answer through the whole stack: SHA-256 of a two-share secret equals the native
    /// digest (FIPS 180-4 via `pqtlsn_crypto::sha2`).
    #[test]
    fn garbled_sha256_matches_native() {
        let mut b = Builder::new();
        let s0 = b.inputs(0, 256);
        let s1 = b.inputs(1, 256);
        let msg = b.xor_many(&s0, &s1);
        let digest = gadgets::sha2(&mut b, HashAlg::Sha256, &msg);
        let c = b.finish();
        let mut prg = Prg::from_os();
        let (a, k) = (prg.bytes(32), prg.bytes(32));
        let mut inputs = bytes_to_bits(&a);
        inputs.extend(bytes_to_bits(&k));
        let wires = round_trip(&c, &inputs, &mut prg, 1 << 40);
        let out: Vec<bool> = digest.iter().map(|d| Circuit::read(&wires, *d)).collect();
        let joint: Vec<u8> = a.iter().zip(&k).map(|(x, y)| x ^ y).collect();
        assert_eq!(bits_to_bytes(&out), pqtlsn_crypto::sha2::sha256(&joint));
    }

    /// Chunks of any size equal one piece (with the same coin stream).
    #[test]
    fn chunked_equals_whole() {
        let mut b = Builder::new();
        let x = b.inputs(0, 128);
        let y = b.inputs(1, 128);
        let _ = gadgets::add_2e128(&mut b, &x, &y);
        let c = b.finish();
        let mut prg = Prg::from_os();
        let (delta, h) = setup(&mut prg);
        let mut l0 = vec![0u128; c.wires as usize];
        for (w, _) in input_wires(&c) {
            l0[w] = prg.next_u128();
        }
        let seed = prg.seed();
        let mut whole_l0 = l0.clone();
        let whole = garble(&c, &h, delta, &mut whole_l0, 9, &mut Prg::new(&seed, 0));
        for k in [1usize, 3, 7, 1000] {
            let mut l = l0.clone();
            let mut pos = Position::start(9);
            let mut coins = Prg::new(&seed, 0);
            let mut chunks = Vec::new();
            while !pos.done(&c) {
                let mut t = Tables::default();
                garble_chunk(&c, &h, delta, &mut l, &mut pos, k, &mut coins, &mut t);
                chunks.push(t);
            }
            assert_eq!(chunks.iter().flat_map(|t| t.gates.clone()).collect::<Vec<_>>(), whole.gates);
            assert_eq!(l, whole_l0);
            let mut act = vec![0u128; c.wires as usize];
            for (w, _) in input_wires(&c) {
                act[w] = l0[w] ^ (delta & mask128(prg.next_bool()));
            }
            let mut one = act.clone();
            evaluate(&c, &h, &mut one, &whole, 9);
            let mut pos = Position::start(9);
            for t in &chunks {
                evaluate_chunk(&c, &h, &mut act, &mut pos, &t.gates);
            }
            assert!(pos.done(&c));
            assert_eq!(act, one, "chunk {k}");
        }
    }

    /// Evaluating under another gate number, under another hash, or with any single flipped bit of
    /// a ciphertext or control bit that the evaluator's row uses, yields a label that is neither
    /// label of the output wire: the evaluator cannot be steered to the other value.
    #[test]
    fn a_wrong_index_hash_or_ciphertext_gives_no_valid_label() {
        let mut prg = Prg::from_os();
        let (delta, h) = setup(&mut prg);
        let other = SlicedHash::new(h.params().0, h.params().1 ^ (1 << 70));
        let (la, lb) = (prg.next_u128(), prg.next_u128());
        let (c0, g) = garble_and(&h, delta, la, lb, 5, 2);
        let valid = |e: u128| e == c0 || e == c0 ^ delta;
        for v in 0..4u8 {
            let (a, b) = (la ^ (delta & mask128(v & 1 == 1)), lb ^ (delta & mask128(v & 2 == 2)));
            let honest = evaluate_and(&h, a, b, 5, &g);
            assert_eq!(honest, c0 ^ (delta & mask128(v == 3)));
            assert!(!valid(evaluate_and(&h, a, b, 6, &g)), "input {v}: wrong index");
            assert!(!valid(evaluate_and(&other, a, b, 5, &g)), "input {v}: wrong hash");
            let ij = (usize::from(lsb(a)) << 1) | usize::from(lsb(b));
            for k in 0..3 {
                let mut bad = g;
                bad.g[k] ^= 1 << 17;
                let used = (V[2 * ij] | V[2 * ij + 1]) >> (k + 2) & 1 == 1;
                let e = evaluate_and(&h, a, b, 5, &bad);
                assert_eq!(e == honest, !used, "input {v}: ciphertext {k}");
                assert!(!valid(e) || e == honest, "input {v}: ciphertext {k} gave the other label");
            }
            for k in 0..5 {
                let mut bad = g;
                bad.z ^= 1 << k;
                let used = (V[2 * ij] | V[2 * ij + 1]) >> k & 1 == 1;
                let e = evaluate_and(&h, a, b, 5, &bad);
                assert_eq!(e == honest, !used, "input {v}: control bit {k}");
                assert!(e != (honest ^ delta), "input {v}: control bit {k} gave the other label");
            }
        }
    }

    #[test]
    fn wire_form_is_exact() {
        let mut prg = Prg::from_os();
        for n in [0usize, 1, 7, 8, 9, 64, 100] {
            let t = Tables {
                gates: (0..n).map(|_| GarbledAnd { g: [prg.next_u64(), prg.next_u64(), prg.next_u64()], z: (prg.next_u64() & 31) as u8 }).collect(),
            };
            let b = t.to_bytes();
            assert_eq!(b.len(), table_bytes(n));
            assert_eq!(Tables::from_bytes(&b, n).unwrap(), t);
            assert!(Tables::from_bytes(&b, n + 1).is_none());
            if (5 * n) % 8 != 0 {
                let mut pad = b.clone();
                *pad.last_mut().unwrap() |= 0x80;
                assert!(Tables::from_bytes(&pad, n).is_none(), "nonzero padding accepted");
            }
        }
        assert_eq!(table_bytes(1_000_000) as f64 / 1e6, 24.625);
    }
}
