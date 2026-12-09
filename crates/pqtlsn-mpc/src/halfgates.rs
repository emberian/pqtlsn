//! Half-gates garbling with free XOR: Zahur, Rosulek, Evans, *Two Halves Make a Whole*,
//! Eurocrypt 2015 (ePrint 2014/756), Fig. 2, over a circuit of XOR, AND and NOT gates.
//!
//! * The garbler holds a global offset `R` with `lsb(R) = 1`; every wire has labels `W^0` and
//!   `W^1 = W^0 xor R`. XOR gates are free (`W^0_c = W^0_a xor W^0_b`), NOT gates are free
//!   (`W^0_c = W^0_a xor R`, the evaluator keeps its label).
//! * An AND gate is two half gates and costs two 128-bit ciphertexts `(T_G, T_E)`, four hash
//!   calls to garble and two to evaluate:
//!
//! ```text
//! garble  p_a = lsb W^0_a, p_b = lsb W^0_b, j, j' = 2g, 2g + 1
//!         T_G = H(W^0_a, j) xor H(W^1_a, j) xor p_b R        W^0_G = H(W^0_a, j) xor p_a T_G
//!         T_E = H(W^0_b, j') xor H(W^1_b, j') xor W^0_a      W^0_E = H(W^0_b, j') xor p_b (T_E xor W^0_a)
//!         W^0_c = W^0_G xor W^0_E
//! eval    s_a = lsb W_a, s_b = lsb W_b
//!         W_c = H(W_a, j) xor s_a T_G xor H(W_b, j') xor s_b (T_E xor W_a)
//! ```
//!
//! `H(W, j)` is [`pqtlsn_crypto::ot::aes_hash::GarbleHash`]: `MMO_sigma(S xor W xor j)` over
//! fixed-key AES with the garbler's public `S` (Guo, Katz, Wang, Yu, ePrint 2019/074, §5 and §7.3).
//! ZRE15 prove privacy, obliviousness and authenticity (Thm. 1) for a hash that is circular
//! correlation robust for naturally derived keys; GKWY Thm. 3 with Thm. 5 shows this one is, with
//! AES modelled as a random permutation. The garbler's four hashes of a gate go through the cipher
//! in one call, the evaluator's two likewise. Indices are never reused within a session: the
//! caller passes the first unused gate number.
//!
//! Garbling and evaluation are resumable ([`Position`]): a chunk ends just before the AND gate that
//! would exceed its budget, so the garbler can send tables as it produces them and the evaluator
//! consume them as they arrive, and neither holds the whole table.
//!
//! The scheme is semi-honest on its own. [`crate::gtp`] obtains security against a malicious
//! garbler by proving, after the fact, everything the evaluator decoded.

use crate::circuit::{Gate, Gates, Source};
use pqtlsn_crypto::ct::mask128;
use pqtlsn_crypto::ot::aes_hash::GarbleHash;

/// Two ciphertexts per AND gate.
pub const BLOCKS_PER_AND: usize = 2;

#[inline(always)]
fn lsb(x: u128) -> bool {
    x & 1 == 1
}

/// Where a resumable garbling or evaluation stands: the next gate, and the index of the next AND
/// gate (session-wide, so hash indices never repeat).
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

/// Garble from `pos` until `max_ands` AND gates are garbled or the circuit ends, appending
/// `(T_G, T_E)` per AND gate to `out`. `label0` (one entry per wire) must hold the zero-labels of
/// every input wire before the first chunk. AND gate number `g` (session-wide) uses indices `2g`
/// and `2g + 1`.
pub fn garble_chunk(c: &impl Gates, h: &GarbleHash, delta: u128, label0: &mut [u128], pos: &mut Position, max_ands: usize, out: &mut Vec<u128>) {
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
                let (wa, wb) = (label0[a as usize], label0[b as usize]);
                let (pa, pb) = (lsb(wa), lsb(wb));
                let (j, j1) = (2 * pos.and, 2 * pos.and + 1);
                let [ha0, ha1, hb0, hb1] = h.hash_n([wa, wa ^ delta, wb, wb ^ delta], [j, j, j1, j1]);
                let tg = ha0 ^ ha1 ^ (delta & mask128(pb));
                let wg = ha0 ^ (tg & mask128(pa));
                let te = hb0 ^ hb1 ^ wa;
                let we = hb0 ^ ((te ^ wa) & mask128(pb));
                label0[o as usize] = wg ^ we;
                out.push(tg);
                out.push(te);
                pos.and += 1;
            }
        }
        pos.gate += 1;
    }
}

/// Evaluate from `pos` with the ciphertexts `tables` (two per AND gate), stopping when they are
/// used up before the next AND gate, or at the end of the circuit.
pub fn evaluate_chunk(c: &impl Gates, h: &GarbleHash, labels: &mut [u128], pos: &mut Position, tables: &[u128]) {
    assert_eq!(labels.len(), c.wires() as usize);
    assert_eq!(tables.len() % BLOCKS_PER_AND, 0);
    let mut t = 0usize;
    while pos.gate < c.len() {
        match c.gate(pos.gate) {
            Gate::Xor { a, b, out } => labels[out as usize] = labels[a as usize] ^ labels[b as usize],
            Gate::Inv { a, out } => labels[out as usize] = labels[a as usize],
            Gate::And { a, b, out } => {
                if t == tables.len() {
                    return;
                }
                let (wa, wb) = (labels[a as usize], labels[b as usize]);
                let (tg, te) = (tables[t], tables[t + 1]);
                let (j, j1) = (2 * pos.and, 2 * pos.and + 1);
                let [ha, hb] = h.hash_n([wa, wb], [j, j1]);
                labels[out as usize] = ha ^ (tg & mask128(lsb(wa))) ^ hb ^ ((te ^ wa) & mask128(lsb(wb)));
                t += 2;
                pos.and += 1;
            }
        }
        pos.gate += 1;
    }
    assert_eq!(t, tables.len(), "more ciphertexts than AND gates");
}

/// Garble all of `c` (see [`garble_chunk`]); returns `2 * c.ands` ciphertexts.
#[must_use]
pub fn garble(c: &impl Gates, h: &GarbleHash, delta: u128, label0: &mut [u128], gate_base: u64) -> Vec<u128> {
    let mut out = Vec::with_capacity(BLOCKS_PER_AND * c.ands());
    let mut pos = Position::start(gate_base);
    garble_chunk(c, h, delta, label0, &mut pos, usize::MAX, &mut out);
    out
}

/// Evaluate all of `c` (see [`evaluate_chunk`]).
pub fn evaluate(c: &impl Gates, h: &GarbleHash, labels: &mut [u128], tables: &[u128], gate_base: u64) {
    assert_eq!(tables.len(), BLOCKS_PER_AND * c.ands());
    let mut pos = Position::start(gate_base);
    evaluate_chunk(c, h, labels, &mut pos, tables);
    assert!(pos.done(c));
}

/// The input wires of `c` with their sources, for callers that assign input labels.
pub fn input_wires(c: &impl Gates) -> impl Iterator<Item = (usize, Source)> + '_ {
    c.inputs().iter().map(|(w, s)| (*w as usize, *s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, bytes_to_bits, Bit, Builder, Circuit};
    use crate::gadgets;
    use pqtlsn_crypto::kdf::HashAlg;
    use pqtlsn_crypto::rng::Prg;
    use pqtlsn_crypto::ot::aes_hash::GarbleHash;

    /// Garble, encode an input, evaluate, decode: equals clear evaluation on every wire.
    fn round_trip(c: &Circuit, inputs: &[bool], prg: &mut Prg, base: u64) -> Vec<bool> {
        let delta = prg.next_u128() | 1;
        let mut l0 = vec![0u128; c.wires as usize];
        for (w, _) in input_wires(c) {
            l0[w] = prg.next_u128();
        }
        let h = GarbleHash::new(prg.next_u128());
        let tables = garble(c, &h, delta, &mut l0, base);
        let mut act = vec![0u128; c.wires as usize];
        for ((w, _), x) in input_wires(c).zip(inputs) {
            act[w] = l0[w] ^ (delta & mask128(*x));
        }
        evaluate(c, &h, &mut act, &tables, base);
        let clear = c.eval(inputs);
        // Every wire's active label is the label of its clear value: the decoded value is right
        // and the other label (which would let the evaluator flip it) never appears.
        for w in 0..c.wires as usize {
            assert_eq!(act[w], l0[w] ^ (delta & mask128(clear[w])), "wire {w}");
        }
        clear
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
        let _ = (m, Bit::ZERO);
        let c = b.finish();
        let mut prg = Prg::from_os();
        for v in 0..4u8 {
            round_trip(&c, &[v & 1 == 1, v & 2 == 2], &mut prg, 7);
        }
    }

    /// A known answer for the whole stack: SHA-256 of a two-share secret through the garbled
    /// circuit equals the native digest (FIPS 180-4 via `pqtlsn_crypto::sha2`).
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

    /// Garbling and evaluating in chunks of any size equals doing it in one piece.
    #[test]
    fn chunked_equals_whole() {
        let mut b = Builder::new();
        let x = b.inputs(0, 32);
        let y = b.inputs(1, 32);
        let s = crate::gadgets::add(&mut b, &x, &y);
        let _ = s;
        let c = b.finish();
        let mut prg = Prg::from_os();
        let delta = prg.next_u128() | 1;
        let h = GarbleHash::new(prg.next_u128());
        let mut l0 = vec![0u128; c.wires as usize];
        for (w, _) in input_wires(&c) {
            l0[w] = prg.next_u128();
        }
        let mut whole_l0 = l0.clone();
        let whole = garble(&c, &h, delta, &mut whole_l0, 9);
        for k in [1usize, 3, 7, 1000] {
            let mut l = l0.clone();
            let mut pos = Position::start(9);
            let mut chunks = Vec::new();
            while !pos.done(&c) {
                let mut t = Vec::new();
                garble_chunk(&c, &h, delta, &mut l, &mut pos, k, &mut t);
                chunks.push(t);
            }
            assert_eq!(chunks.concat(), whole);
            assert_eq!(l, whole_l0);
            let mut act = vec![0u128; c.wires as usize];
            for (w, _) in input_wires(&c) {
                act[w] = l0[w] ^ (delta & mask128(prg.next_bool()));
            }
            let mut one = act.clone();
            evaluate(&c, &h, &mut one, &whole, 9);
            let mut pos = Position::start(9);
            for t in &chunks {
                evaluate_chunk(&c, &h, &mut act, &mut pos, t);
            }
            assert!(pos.done(&c));
            assert_eq!(act, one, "chunk {k}");
        }
    }

    /// Evaluating under another gate index, or with a corrupted ciphertext that the row uses,
    /// yields a label that is neither label of the wire: the evaluator cannot be steered to the
    /// other value. (With row reduction the row `lsb W_a = 0` never reads `T_G`.)
    #[test]
    fn a_wrong_index_or_ciphertext_gives_no_valid_label() {
        let mut b = Builder::new();
        let x = b.input(0);
        let y = b.input(1);
        let _ = b.and(x, y);
        let c = b.finish();
        let mut prg = Prg::from_os();
        let delta = prg.next_u128() | 1;
        let mut l0 = vec![0u128; c.wires as usize];
        l0[0] = prg.next_u128();
        l0[1] = prg.next_u128();
        let h = GarbleHash::new(prg.next_u128());
        let tables = garble(&c, &h, delta, &mut l0, 5);
        for v in 0..4u8 {
            let mut act = vec![0u128; c.wires as usize];
            act[0] = l0[0] ^ (delta & mask128(v & 1 == 1));
            act[1] = l0[1] ^ (delta & mask128(v & 2 == 2));
            let mut wrong_index = act.clone();
            evaluate(&c, &h, &mut wrong_index, &tables, 6);
            assert!(wrong_index[2] != l0[2] && wrong_index[2] != l0[2] ^ delta, "input {v}");
            let mut bad = tables.clone();
            bad[0] ^= 1 << 64;
            let mut wrong_table = act.clone();
            evaluate(&c, &h, &mut wrong_table, &bad, 5);
            let used = lsb(act[0]);
            let valid = wrong_table[2] == l0[2] ^ (delta & mask128(v == 3));
            assert_eq!(valid, !used, "input {v}");
            assert!(wrong_table[2] != l0[2] ^ (delta & mask128(v != 3)), "input {v}: never the other label");
        }
    }
}
