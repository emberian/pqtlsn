//! Multi-party authenticated garbling with partial half-gates and batched circuit authentication:
//! Yang, Wang, Zhang, "More Efficient MPC from Improved Triple Generation and Authenticated
//! Garbling", CCS 2020 (ePrint 2019/1104), protocol `Pi_mpc` of Figures 6 and 7, for three or more
//! parties. Party 0 is the evaluator (their `P_1`), parties `1..n` garble; party 1 (their `P_2`)
//! has `lsb(Delta) = 1` and gives the point-and-permute bits.
//!
//! Per AND gate `(alpha, beta, gamma)` garbler `i` sends two half-gate rows
//!
//! ```text
//! G0 = H(L_a0, 2t) ^ H(L_a1, 2t) ^ R_i          R_i: i's share of lambda_b Delta_i
//! G1 = H(L_b0, 2t+1) ^ H(L_b1, 2t+1) ^ L_a0 ^ S_i  S_i: i's share of lambda_a Delta_i
//! L_g0 = H(L_a0, 2t) ^ H(L_b0, 2t+1) ^ T_i       T_i: i's share of (lambda_ab ^ lambda_g) Delta_i
//! ```
//!
//! and, for each other garbler `j`, four rows `H(L_au, L_bv, t, j) ^ M_j[r^i_uv]` carrying its MAC
//! under `j`'s key on its share of `r_uv = (u ^ lambda_a)(v ^ lambda_b) ^ lambda_g`: `(4n - 6) kappa`
//! bits per garbler, against `4 n kappa` for WRK17's rows. Nothing in a table carries a MAC under
//! the evaluator's key: instead the evaluator sends every garbler the masked values `Lambda` of all
//! AND outputs with a hash of the labels it holds (which only the right `Lambda` matches), and every
//! garbler proves, in one `GF(2^128)` polynomial hash per stage, that its MACs on
//! `t_g = (Lambda_a ^ lambda_a)(Lambda_b ^ lambda_b) ^ Lambda_g ^ lambda_g` sum to zero with the
//! evaluator's (step 12). The evaluator opens its output-mask shares to a garbler only after that
//! check, so no party outputs from an unchecked circuit.
//!
//! The tables depend on the circuit and the preprocessing only, so a stage can be garbled before
//! its inputs exist ([`Party::ywz_garble`], then [`Party::ywz_evaluate`]): the handshake stage is
//! garbled before the `ClientHello`, and only masked inputs, input labels and the check cross the
//! network after the `ServerHello`.
//!
//! The hashes: `H_S` of Guo, Katz, Wang, Yu (fixed-key AES; circular correlation robust for
//! naturally derived keys), with `H(L_a, L_b, t, j) = H_S(L_a, i) ^ H_S(L_b, i + 1)` and every index
//! used once per key; the paper proves `Pi_mpc` with `H` a random oracle (Theorem 4.1).

use crate::abit::{pack_bits, unpack_bits, AuthBits};
use crate::circuit::{Bit, Gate, Source};
use crate::error::{cheat, Check, MpcError, Result};
use crate::garble::{wire_rows, Handle, Output, Stage, StageResult};
use crate::party::{Fault, Party};
use pqtlsn_crypto::ct::ct_eq;
use pqtlsn_crypto::gf128;
use pqtlsn_crypto::keccak::{sha3_256_parts, Sponge};
use pqtlsn_crypto::ot::aes_hash::GarbleHash;

#[inline]
fn mask128(b: bool) -> u128 {
    0u128.wrapping_sub(u128::from(b))
}

/// Garbler `g`'s hash for the stage whose first AND gate is `gate_base`.
fn stage_hash(sid: &[u8; 32], g: usize, gate_base: u64) -> GarbleHash {
    let k = sha3_256_parts(&[b"pqtlsn/ywz-garble/hash", sid, &(g as u32).to_le_bytes(), &gate_base.to_le_bytes()]);
    GarbleHash::new(u128::from_le_bytes(k[..16].try_into().unwrap()))
}

/// Hash indices of AND gate `g` (stage-local): the two half-gate indices, then two per row and
/// other garbler. At most five parties, so `2 + 4 * 3 * 2 = 26 < 64` indices per gate.
#[inline]
fn idx(g: usize) -> u64 {
    (g as u64) << 6
}

#[inline]
fn row_idx(g: usize, uv: usize, slot: usize, others: usize) -> u64 {
    idx(g) | (2 + 2 * (uv * others + slot)) as u64
}

/// The garbled form of one stage at one party, made before any input exists.
pub struct Garbled {
    shape: [u8; 32],
    gate_base: u64,
    /// Every wire's authenticated mask shares.
    masks: AuthBits,
    /// `lambda_a & lambda_b` per AND gate.
    sigma: AuthBits,
    /// Garblers: each wire's zero label.
    label0: Vec<u128>,
    /// Evaluator: each garbler's table, and garbler 1's point-and-permute bits.
    tables: Vec<Vec<u8>>,
    bbits: Vec<u8>,
    /// The full masks of this party's own input wires.
    my_lambda: Vec<u8>,
    /// Evaluator: whether `tables` and `bbits` are in.
    received: bool,
}

impl Drop for Garbled {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.label0);
        zeroize::Zeroize::zeroize(&mut self.masks.bits);
    }
}

fn party_inputs(stage: &Stage) -> Vec<(u32, usize)> {
    stage
        .circuit
        .inputs
        .iter()
        .filter_map(|(wire, s)| match s {
            Source::Party(p) => Some((*wire, *p)),
            Source::Carried => None,
        })
        .collect()
}

fn owned(inputs: &[(u32, usize)], p: usize) -> Vec<u32> {
    inputs.iter().filter(|(_, o)| *o == p).map(|(w, _)| *w).collect()
}

fn out_wires(o: &Output) -> Vec<u32> {
    o.bits.iter().filter_map(|b| if let Bit::Wire(w) = b { Some(*w) } else { None }).collect()
}

/// Bytes of one garbler's table per AND gate: two half-gate rows and four rows per other garbler.
fn gate_bytes(n: usize) -> usize {
    16 * (2 + 4 * (n - 2))
}

impl Party {
    /// Evaluate `stage` with [`Party::ywz_garble`] then [`Party::ywz_evaluate`].
    /// The evaluator reads the tables only after its masked inputs are out, which saves a round.
    pub(crate) fn run_stage_ywz(&mut self, stage: &Stage, my_inputs: &[u8]) -> Result<StageResult> {
        let g = self.ywz_garble_send(stage)?;
        self.ywz_evaluate(stage, g, my_inputs)
    }

    /// [`Party::ywz_garble_send`], and at the evaluator the tables received: everything that does
    /// not need an input, done (garbling a stage ahead).
    pub fn ywz_garble(&mut self, stage: &Stage) -> Result<Garbled> {
        let mut g = self.ywz_garble_send(stage)?;
        self.ywz_receive_tables(stage, &mut g)?;
        Ok(g)
    }

    /// The evaluator's half of round 2: every garbler's table and garbler 1's point-and-permute
    /// bits. A no-op at a garbler or once received.
    fn ywz_receive_tables(&mut self, stage: &Stage, g: &mut Garbled) -> Result<()> {
        let (me, n, ands) = (self.me(), self.n(), stage.circuit.ands);
        if me != 0 || g.received {
            return Ok(());
        }
        for (k, t) in g.tables.iter_mut().enumerate().skip(1) {
            // In pieces: a stage's table grows with it past any frame a link carries.
            *t = self.net.recv_chunked(k, ands * gate_bytes(n))?;
        }
        g.bbits = unpack_bits(&self.net.recv(1)?, ands)?;
        g.received = true;
        Ok(())
    }

    /// The function-dependent part of a stage (Figure 6 steps 6-8): masks for every wire, the
    /// opened triple offsets giving `lambda_a & lambda_b` per AND gate, the input-mask shares to
    /// each input's owner, and every garbler's table to the evaluator. Two rounds; no input needed.
    /// Carried wires must already exist.
    pub fn ywz_garble_send(&mut self, stage: &Stage) -> Result<Garbled> {
        let (me, n) = (self.me(), self.n());
        if !(3..=5).contains(&n) {
            return Err(MpcError::Protocol("this engine serves three to five parties"));
        }
        let c = &stage.circuit;
        let nw = c.wires as usize;
        let delta = self.pre.delta;
        let evaluator = me == 0;
        if stage.carried.len() != c.carried() {
            return Err(MpcError::Protocol("stage inputs do not match the circuit"));
        }
        let inputs = party_inputs(stage);
        let n_fresh = inputs.len() + c.ands;
        self.ensure_abits(n_fresh)?;
        self.ensure_triples(c.ands, self.triple_batch)?;
        let fresh = self.pre.pool.take(n_fresh);
        let [ta, tb, tc] = self.take_triples(c.ands);
        let gate_base = self.pre.counter;
        self.pre.counter += c.ands as u64;
        self.pre.evaluated_ands += c.ands as u64;

        // Masks for every wire; zero labels of input wires (garblers).
        let mut masks = AuthBits::zeros(n, me, nw);
        let mut label0 = if evaluator { Vec::new() } else { vec![0u128; nw] };
        let (mut next_fresh, mut next_carried) = (0usize, 0usize);
        for (wire, src) in &c.inputs {
            let wi = *wire as usize;
            match src {
                Source::Carried => {
                    let h = stage.carried[next_carried] as usize;
                    next_carried += 1;
                    if h >= self.wires.len() {
                        return Err(MpcError::Protocol("unknown session wire"));
                    }
                    masks.set_row(wi, &self.wires.masks, h);
                    if !evaluator {
                        label0[wi] = self.wires.label0[h];
                    }
                }
                Source::Party(_) => {
                    masks.set_row(wi, &fresh, next_fresh);
                    next_fresh += 1;
                    if !evaluator {
                        label0[wi] = self.prg.next_u128();
                    }
                }
            }
        }
        let mut ef = AuthBits::zeros(n, me, 2 * c.ands);
        let mut g_idx = 0usize;
        for gate in &c.gates {
            match *gate {
                Gate::Xor { a, b, out } => masks.set_xor(out as usize, a as usize, b as usize),
                Gate::Inv { a, out } => masks.set_copy(out as usize, a as usize),
                Gate::And { a, b, out } => {
                    masks.set_row(out as usize, &fresh, next_fresh);
                    next_fresh += 1;
                    ef.set_row(2 * g_idx, &masks, a as usize);
                    ef.xor_row(2 * g_idx, &ta, g_idx);
                    ef.set_row(2 * g_idx + 1, &masks, b as usize);
                    ef.xor_row(2 * g_idx + 1, &tb, g_idx);
                    g_idx += 1;
                }
            }
        }

        // ---- Round 1: agree on the stage, open the triple offsets, input-mask shares to owners.
        let shape = sha3_256_parts(&[
            b"pqtlsn/ywz",
            &stage.id,
            &c.wires.to_le_bytes(),
            &(c.gates.len() as u64).to_le_bytes(),
            &(c.ands as u64).to_le_bytes(),
            &(c.inputs.len() as u64).to_le_bytes(),
        ]);
        self.net.broadcast(&shape)?;
        self.open_send(&ef)?;
        for p in (0..n).filter(|p| *p != me) {
            let wires = owned(&inputs, p);
            if !wires.is_empty() {
                self.send_shares(p, &wire_rows(&masks, n, me, &wires), false)?;
            }
        }
        let shapes = self.net.recv_broadcasts()?;
        for p in self.net.peers() {
            if shapes[p] != shape {
                return cheat(Check::PublicInput, p);
            }
        }
        let ef_open = self.open_recv(&ef)?;
        drop(ef);
        let my_wires = owned(&inputs, me);
        let mut my_lambda = Vec::new();
        if !my_wires.is_empty() {
            let rows = wire_rows(&masks, n, me, &my_wires);
            my_lambda = rows.bits.clone();
            for p in self.net.peers().collect::<Vec<_>>() {
                let theirs = self.recv_shares(p, &rows)?;
                my_lambda.iter_mut().zip(&theirs).for_each(|(l, t)| *l ^= t);
            }
        }
        // sigma = lambda_a & lambda_b for every AND gate, from the triple (step 7).
        let mut sigma = tc;
        for g in 0..c.ands {
            let (e, f) = (ef_open[2 * g] == 1, ef_open[2 * g + 1] == 1);
            if e {
                sigma.xor_row(g, &tb, g);
            }
            if f {
                sigma.xor_row(g, &ta, g);
            }
            sigma.add_const(g, e && f, delta);
        }
        drop((ta, tb));

        // ---- Round 2: the tables (step 8). ----
        let gb = gate_bytes(n);
        let others = n - 2;
        let tables = vec![Vec::new(); n];
        let bbits = Vec::new();
        if !evaluator {
            let peers: Vec<usize> = self.net.peers().collect();
            let garblers: Vec<usize> = peers.iter().copied().filter(|p| *p != 0).collect();
            let h = stage_hash(&self.sid, me, gate_base);
            let mut table = vec![0u8; c.ands * gb];
            let mut b_out = Vec::with_capacity(if me == 1 { c.ands } else { 0 });
            // This garbler's share of x * Delta_me, for an authenticated share row.
            let share_delta = |v: &AuthBits, i: usize| -> u128 { peers.iter().fold(delta & mask128(v.bits[i] == 1), |acc, &p| acc ^ v.key(i, p)) };
            let mut g_idx = 0usize;
            for gate in &c.gates {
                match *gate {
                    Gate::Xor { a, b, out } => label0[out as usize] = label0[a as usize] ^ label0[b as usize],
                    Gate::Inv { a, out } => label0[out as usize] = label0[a as usize] ^ delta,
                    Gate::And { a, b, out } => {
                        let (a, b, out) = (a as usize, b as usize, out as usize);
                        let (la0, lb0) = (label0[a], label0[b]);
                        let j = idx(g_idx);
                        let [ha0, ha1, hb0, hb1] = h.hash_n([la0, la0 ^ delta, lb0, lb0 ^ delta], [j, j, j + 1, j + 1]);
                        let r = share_delta(&masks, b);
                        let s = share_delta(&masks, a);
                        let t = share_delta(&sigma, g_idx) ^ share_delta(&masks, out);
                        let entry = &mut table[g_idx * gb..(g_idx + 1) * gb];
                        entry[..16].copy_from_slice(&(ha0 ^ ha1 ^ r).to_le_bytes());
                        entry[16..32].copy_from_slice(&(hb0 ^ hb1 ^ la0 ^ s).to_le_bytes());
                        let lg0 = ha0 ^ hb0 ^ t;
                        label0[out] = lg0;
                        if me == 1 {
                            b_out.push((lg0 & 1) as u8);
                        }
                        for (slot, &q) in garblers.iter().enumerate() {
                            let base = sigma.mac(g_idx, q) ^ masks.mac(out, q);
                            for uv in 0..4 {
                                let (u, v) = (uv >> 1 == 1, uv & 1 == 1);
                                let mut m = base;
                                if u {
                                    m ^= masks.mac(b, q);
                                }
                                if v {
                                    m ^= masks.mac(a, q);
                                }
                                let i = row_idx(g_idx, uv, slot, others);
                                let [x, y] = h.hash_n([la0 ^ (delta & mask128(u)), lb0 ^ (delta & mask128(v))], [i, i | 1]);
                                let at = 32 + 16 * (uv * others + slot);
                                entry[at..at + 16].copy_from_slice(&(m ^ x ^ y).to_le_bytes());
                            }
                        }
                        g_idx += 1;
                    }
                }
            }
            if self.fault == Fault::GarbledRow {
                // Both half-gate rows and the first MAC row of every gate.
                for e in table.chunks_mut(gb) {
                    e[0] ^= 1;
                    e[16] ^= 1;
                    e[32] ^= 1;
                }
            }
            self.net.send_chunked(0, &table)?;
            if me == 1 {
                if self.fault == Fault::MaskedOutput && !b_out.is_empty() {
                    // A wrong point-and-permute bit: a wrong masked value on gate 0's output.
                    b_out[0] ^= 1;
                }
                self.net.send(0, pack_bits(&b_out))?;
            }
        }
        Ok(Garbled { shape, gate_base, masks, sigma, label0, tables, bbits, my_lambda, received: false })
    }

    /// The online part of a stage garbled by [`Party::ywz_garble`] (Figure 7): masked inputs, input
    /// labels, evaluation, `Lambda` and the label hash to every garbler, the batched check, then
    /// outputs. Five rounds, and the echo round of the broadcast inputs.
    pub fn ywz_evaluate(&mut self, stage: &Stage, mut gb: Garbled, my_inputs: &[u8]) -> Result<StageResult> {
        let (me, n) = (self.me(), self.n());
        let w = n - 1;
        let c = &stage.circuit;
        let nw = c.wires as usize;
        let delta = self.pre.delta;
        let evaluator = me == 0;
        let inputs = party_inputs(stage);
        if my_inputs.len() != c.inputs_of(me) || my_inputs.len() != gb.my_lambda.len() {
            return Err(MpcError::Protocol("stage inputs do not match the circuit"));
        }
        let shape = sha3_256_parts(&[
            b"pqtlsn/ywz",
            &stage.id,
            &c.wires.to_le_bytes(),
            &(c.gates.len() as u64).to_le_bytes(),
            &(c.ands as u64).to_le_bytes(),
            &(c.inputs.len() as u64).to_le_bytes(),
        ]);
        if shape != gb.shape {
            return Err(MpcError::Protocol("a stage evaluated with another stage's garbling"));
        }
        // ---- Round 1: masked inputs (broadcast); then the evaluator reads the tables. ----
        let my_masked: Vec<u8> = gb.my_lambda.iter().zip(my_inputs).map(|(l, x)| l ^ (x & 1)).collect();
        self.net.broadcast(&pack_bits(&my_masked))?;
        self.ywz_receive_tables(stage, &mut gb)?;
        let Garbled { gate_base, ref masks, ref sigma, ref label0, ref tables, ref bbits, .. } = gb;
        let masked_in = self.net.recv_broadcasts()?;
        let mut z_in: Vec<(u32, u8)> = Vec::with_capacity(inputs.len());
        for p in 0..n {
            let wires = owned(&inputs, p);
            let vals = if p == me { my_masked.clone() } else { unpack_bits(&masked_in[p], wires.len())? };
            z_in.extend(wires.into_iter().zip(vals));
        }

        // ---- Round 2: input labels to the evaluator. ----
        if !evaluator {
            let mut msg = Vec::with_capacity(16 * z_in.len());
            for (wire, z) in &z_in {
                msg.extend_from_slice(&(label0[*wire as usize] ^ (delta & mask128(*z == 1))).to_le_bytes());
            }
            if self.fault == Fault::InputLabel && !msg.is_empty() {
                msg[0] ^= 1;
            }
            self.net.send(0, msg)?;
            // A garbler's output-mask shares go now: nobody can use an output before the
            // evaluator's check, and the evaluator opens its own shares only after it (round 5).
            for o in &stage.outputs {
                let rows = wire_rows(masks, n, me, &out_wires(o));
                for &p in o.to.iter().filter(|p| **p != me) {
                    self.send_shares(p, &rows, self.fault == Fault::OutputMask)?;
                }
            }
        }

        // Masked values of every wire: the evaluator computes them, garblers receive them.
        let mut lam = vec![0u8; nw];
        for (wire, z) in &z_in {
            lam[*wire as usize] = *z;
        }
        // Carried wires: the evaluator's stored masked values.
        let carried_wires: Vec<(usize, usize)> = {
            let mut v = Vec::new();
            let mut k = 0;
            for (wire, src) in &c.inputs {
                if *src == Source::Carried {
                    v.push((*wire as usize, stage.carried[k] as usize));
                    k += 1;
                }
            }
            v
        };
        let mut labels = if evaluator { vec![0u128; nw * w] } else { Vec::new() };
        let mut early: Vec<Option<Vec<u8>>> = vec![None; stage.outputs.len()];
        let and_outs: Vec<usize> = c.gates.iter().filter_map(|g| if let Gate::And { out, .. } = g { Some(*out as usize) } else { None }).collect();
        if evaluator {
            for &(wi, h) in &carried_wires {
                lam[wi] = self.wires.masked[h];
                labels[wi * w..(wi + 1) * w].copy_from_slice(&self.wires.labels[h * w..(h + 1) * w]);
            }
            for g in 1..n {
                let msg = self.net.recv(g)?;
                if msg.len() != 16 * z_in.len() {
                    return Err(MpcError::Malformed("input labels"));
                }
                for (k, (wire, _)) in z_in.iter().enumerate() {
                    labels[*wire as usize * w + g - 1] = u128::from_le_bytes(msg[16 * k..16 * k + 16].try_into().unwrap());
                }
            }
            // The garblers' output-mask shares, checked now, used only after the check.
            for (k, o) in stage.outputs.iter().enumerate() {
                if o.to.contains(&0) {
                    let rows = wire_rows(masks, n, me, &out_wires(o));
                    let mut lambda = rows.bits.clone();
                    for g in 1..n {
                        let theirs = self.recv_shares(g, &rows)?;
                        lambda.iter_mut().zip(&theirs).for_each(|(l, t)| *l ^= t);
                    }
                    early[k] = Some(lambda);
                }
            }
            // ---- Evaluation (step 10). ----
            let gbytes = gate_bytes(n);
            let others = n - 2;
            let hashes: Vec<Option<GarbleHash>> = (0..n).map(|g| (g > 0).then(|| stage_hash(&self.sid, g, gate_base))).collect();
            // m_ij[i * n + j] = M_j[r^i_uv]: party i's MAC under j's key on its share of r_uv.
            let mut mij = vec![0u128; n * n];
            let mut g_idx = 0usize;
            for gate in &c.gates {
                match *gate {
                    Gate::Xor { a, b, out } => {
                        let (a, b, out) = (a as usize, b as usize, out as usize);
                        lam[out] = lam[a] ^ lam[b];
                        for s in 0..w {
                            labels[out * w + s] = labels[a * w + s] ^ labels[b * w + s];
                        }
                    }
                    Gate::Inv { a, out } => {
                        let (a, out) = (a as usize, out as usize);
                        lam[out] = lam[a] ^ 1;
                        for s in 0..w {
                            labels[out * w + s] = labels[a * w + s];
                        }
                    }
                    Gate::And { a, b, out } => {
                        let (a, b, out) = (a as usize, b as usize, out as usize);
                        let (u, v) = (lam[a] == 1, lam[b] == 1);
                        let uv = (usize::from(u) << 1) | usize::from(v);
                        // (a) the evaluator's own MACs on its share of r_uv.
                        for q in 1..n {
                            let mut m = sigma.mac(g_idx, q) ^ masks.mac(out, q);
                            if u {
                                m ^= masks.mac(b, q);
                            }
                            if v {
                                m ^= masks.mac(a, q);
                            }
                            mij[q] = m;
                        }
                        // (b) every garbler's MACs for the other garblers, from row uv.
                        for i in 1..n {
                            let h = hashes[i].as_ref().expect("garbler hash");
                            let (la, lb) = (labels[a * w + i - 1], labels[b * w + i - 1]);
                            let entry = &tables[i][g_idx * gbytes..(g_idx + 1) * gbytes];
                            for (slot, q) in (1..n).filter(|q| *q != i).enumerate() {
                                let ix = row_idx(g_idx, uv, slot, others);
                                let [x, y] = h.hash_n([la, lb], [ix, ix | 1]);
                                let at = 32 + 16 * (uv * others + slot);
                                mij[i * n + q] = u128::from_le_bytes(entry[at..at + 16].try_into().unwrap()) ^ x ^ y;
                            }
                        }
                        // (c) each garbler's output label.
                        for i in 1..n {
                            let h = hashes[i].as_ref().expect("garbler hash");
                            let (la, lb) = (labels[a * w + i - 1], labels[b * w + i - 1]);
                            let entry = &tables[i][g_idx * gbytes..(g_idx + 1) * gbytes];
                            let g0 = u128::from_le_bytes(entry[..16].try_into().unwrap());
                            let g1 = u128::from_le_bytes(entry[16..32].try_into().unwrap());
                            let j = idx(g_idx);
                            let [hxa, hxb] = h.hash_n([la, lb], [j, j + 1]);
                            let mut l = hxa ^ hxb ^ (g0 & mask128(u)) ^ ((g1 ^ la) & mask128(v));
                            for q in (0..n).filter(|q| *q != i) {
                                l ^= mij[q * n + i];
                            }
                            labels[out * w + i - 1] = l;
                        }
                        // (d) the masked value from garbler 1's label.
                        lam[out] = bbits[g_idx] ^ (labels[out * w] & 1) as u8;
                        g_idx += 1;
                    }
                }
            }
        }

        // ---- Round 3: Lambda of the AND outputs and the carried wires, a hash of the labels the
        // evaluator holds on them (only the right Lambda matches it), and chi, to every garbler.
        let label_hash = |labels: &mut dyn Iterator<Item = u128>| -> [u8; 32] {
            let mut h = Sponge::new(136, 0x06);
            for l in labels {
                h.absorb(&l.to_le_bytes());
            }
            let mut d = [0u8; 32];
            h.squeeze(&mut d);
            d
        };
        let sent_wires: Vec<usize> = and_outs.iter().copied().chain(carried_wires.iter().map(|(wi, _)| *wi)).collect();
        let chi: u128;
        if evaluator {
            chi = self.prg.next_u128() | 1;
            let mut sent: Vec<u8> = sent_wires.iter().map(|o| lam[*o]).collect();
            if self.fault == Fault::MaskedOutput && !sent.is_empty() {
                sent[0] ^= 1;
            }
            for g in 1..n {
                let d = label_hash(&mut sent_wires.iter().map(|o| labels[o * w + g - 1]));
                let mut msg = pack_bits(&sent);
                msg.extend_from_slice(&d);
                msg.extend_from_slice(&chi.to_le_bytes());
                self.net.send(g, msg)?;
            }
        } else {
            let msg = self.net.recv(0)?;
            let len = sent_wires.len().div_ceil(8);
            if msg.len() != len + 48 {
                return Err(MpcError::Malformed("masked values"));
            }
            let got = unpack_bits(&msg[..len], sent_wires.len())?;
            for (o, z) in sent_wires.iter().zip(&got) {
                lam[*o] = *z;
            }
            let d = label_hash(&mut sent_wires.iter().map(|o| label0[*o] ^ (delta & mask128(lam[*o] == 1))));
            // (A garbler colluding against the evaluator skips it: then only step 12 remains.)
            if !ct_eq(&d, &msg[len..len + 32]) && !matches!(self.fault, Fault::SkipChecks | Fault::MaskedOutput) {
                return cheat(Check::Label, 0);
            }
            chi = u128::from_le_bytes(msg[len + 32..].try_into().unwrap());
            for gate in &c.gates {
                match *gate {
                    Gate::Xor { a, b, out } => lam[out as usize] = lam[a as usize] ^ lam[b as usize],
                    Gate::Inv { a, out } => lam[out as usize] = lam[a as usize] ^ 1,
                    Gate::And { .. } => {}
                }
            }
        }

        // ---- Round 4: the batched check that every AND output's Lambda is right (step 12): each
        // garbler hashes its MACs under the evaluator's key on its share of t_g, the evaluator the
        // matching keys and its own share; the hashes sum to zero.
        if !evaluator {
            let mut z = gf128::Horner::new(chi);
            let mut g_idx = 0usize;
            for gate in &c.gates {
                let Gate::And { a, b, out } = *gate else { continue };
                let (a, b, out) = (a as usize, b as usize, out as usize);
                let mut m = sigma.mac(g_idx, 0) ^ masks.mac(out, 0);
                if lam[a] == 1 {
                    m ^= masks.mac(b, 0);
                }
                if lam[b] == 1 {
                    m ^= masks.mac(a, 0);
                }
                z.absorb(m);
                g_idx += 1;
            }
            self.net.send(0, z.take().to_le_bytes().to_vec())?;
        } else {
            let mut horner = gf128::Horner::new(chi);
            let mut g_idx = 0usize;
            for gate in &c.gates {
                let Gate::And { a, b, out } = *gate else { continue };
                let (a, b, out) = (a as usize, b as usize, out as usize);
                let (u, v) = (lam[a] == 1, lam[b] == 1);
                let mut t = u8::from(u && v) ^ lam[out] ^ sigma.bits[g_idx] ^ masks.bits[out];
                let mut k = 0u128;
                for q in 1..n {
                    k ^= sigma.key(g_idx, q) ^ masks.key(out, q);
                    if u {
                        k ^= masks.key(b, q);
                    }
                    if v {
                        k ^= masks.key(a, q);
                    }
                }
                if u {
                    t ^= masks.bits[b];
                }
                if v {
                    t ^= masks.bits[a];
                }
                // M_0[t^0] = the keys on the garblers' shares ^ t^0 Delta_0.
                horner.absorb(k ^ (delta & mask128(t == 1)));
                g_idx += 1;
            }
            let mut z = horner.take();
            for g in 1..n {
                let m = self.net.recv(g)?;
                z ^= u128::from_le_bytes(m.as_slice().try_into().map_err(|_| MpcError::Malformed("check value"))?);
            }
            if z != 0 {
                return Err(MpcError::Cheat { check: Check::Garbling, peer: None });
            }
        }

        // ---- Round 5: outputs. The evaluator opens its mask shares only after its check passed.
        if evaluator {
            for o in &stage.outputs {
                let rows = wire_rows(masks, n, me, &out_wires(o));
                for &p in o.to.iter().filter(|p| **p != me) {
                    self.send_shares(p, &rows, self.fault == Fault::OutputMask)?;
                }
            }
        }
        let mut results = Vec::with_capacity(stage.outputs.len());
        for (k, o) in stage.outputs.iter().enumerate() {
            if !o.to.contains(&me) {
                results.push(None);
                continue;
            }
            let wires = out_wires(o);
            let lambda = match early[k].take() {
                Some(l) => l,
                None => {
                    let rows = wire_rows(masks, n, me, &wires);
                    let mut lambda = rows.bits.clone();
                    for p in self.net.peers().collect::<Vec<_>>() {
                        let theirs = self.recv_shares(p, &rows)?;
                        lambda.iter_mut().zip(&theirs).for_each(|(l, t)| *l ^= t);
                    }
                    lambda
                }
            };
            let mut k = 0;
            let bits: Vec<u8> = o
                .bits
                .iter()
                .map(|b| match b {
                    Bit::Const(c) => u8::from(*c),
                    Bit::Wire(wire) => {
                        k += 1;
                        lam[*wire as usize] ^ lambda[k - 1]
                    }
                })
                .collect();
            results.push(Some(bits));
        }

        // ---- Keep. ----
        let mut kept = Vec::with_capacity(stage.keep.len());
        for b in &stage.keep {
            let h = self.wires.len() as Handle;
            match *b {
                Bit::Wire(wire) => {
                    let wi = wire as usize;
                    self.wires.masks.push_row(masks, wi);
                    if evaluator {
                        self.wires.masked.push(lam[wi]);
                        self.wires.labels.extend_from_slice(&labels[wi * w..(wi + 1) * w]);
                    } else {
                        self.wires.label0.push(label0[wi]);
                    }
                }
                Bit::Const(v) => {
                    self.wires.masks.push_zero();
                    if evaluator {
                        self.wires.masked.push(u8::from(v));
                        self.wires.labels.resize(self.wires.labels.len() + w, 0);
                    } else {
                        self.wires.label0.push(delta & mask128(v));
                    }
                }
            }
            kept.push(h);
        }
        zeroize::Zeroize::zeroize(&mut labels);
        drop(gb);
        // Every party saw the same masked inputs (an input owner colluding with the evaluator could
        // otherwise show garblers different inputs).
        self.net.check_broadcasts()?;
        Ok(StageResult { outputs: results, kept })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, Builder};
    use crate::party::{all_ok, local_parties, run_all};
    use pqtlsn_crypto::rng::Prg;

    /// A random circuit over every party's 16 input bits and 16 carried bits: layers of AND and
    /// XOR (with inversions) over earlier wires, including an AND of a wire with itself. Outputs:
    /// 8 bits to everyone, 8 to party 0 alone, 8 to the last party alone; keeps 16 bits.
    fn random_stage(n: usize, carried: &[Handle], seed: u8) -> Stage {
        let mut prg = Prg::new(&[seed; 32], 0);
        let mut b = Builder::new();
        let mut pool: Vec<Bit> = (0..n).flat_map(|p| b.inputs(p, 16)).collect();
        if !carried.is_empty() {
            pool.extend(b.carried(carried.len()));
        }
        for _ in 0..400 {
            let x = pool[prg.below(pool.len() as u64) as usize];
            let y = pool[prg.below(pool.len() as u64) as usize];
            let z = match prg.below(4) {
                0 => b.and(x, x),
                1 | 2 => b.and(x, y),
                _ => {
                    let t = b.xor(x, y);
                    b.not(t)
                }
            };
            pool.push(z);
        }
        let tail = pool.len() - 40;
        let pick = |k: usize| pool[tail + k];
        let all: Vec<usize> = (0..n).collect();
        Stage {
            id: [seed; 32],
            circuit: b.finish(),
            carried: carried.to_vec(),
            outputs: vec![
                Output { bits: (0..8).map(pick).collect(), to: all },
                Output { bits: (8..16).map(pick).collect(), to: vec![0] },
                Output { bits: (16..24).map(pick).collect(), to: vec![n - 1] },
            ],
            keep: (24..40).map(pick).collect(),
        }
    }

    fn inputs_of(n: usize, p: usize, seed: u8) -> Vec<u8> {
        let _ = n;
        Prg::new(&[seed ^ p as u8; 32], 1).bytes(16).iter().map(|b| b & 1).collect()
    }

    /// Run two stages (the second carrying the first's kept bits) under `f`; return every party's
    /// outputs of both stages.
    fn two_stages(n: usize, ywz: bool) -> Vec<(Vec<Option<Vec<u8>>>, Vec<Option<Vec<u8>>>)> {
        let (mut parties, _) = local_parties(n);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let s1 = random_stage(n, &[], 7);
        all_ok(run_all(&mut parties, |p| {
            let me = p.me();
            let x = inputs_of(n, me, 7);
            let first = if ywz {
                // Garbled before the inputs are known, then evaluated.
                let g = p.ywz_garble(&s1)?;
                p.ywz_evaluate(&s1, g, &x)?
            } else {
                p.run_stage_multiparty(&s1, &x)?
            };
            let s2 = random_stage(n, &first.kept, 9);
            let second = if ywz { p.run_stage_ywz(&s2, &inputs_of(n, me, 9))? } else { p.run_stage_multiparty(&s2, &inputs_of(n, me, 9))? };
            Ok((first.outputs, second.outputs))
        }))
        .unwrap()
    }

    /// The clear values of both stages' outputs.
    fn clear(n: usize) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let s1 = random_stage(n, &[], 7);
        let x1: Vec<bool> = (0..n).flat_map(|p| inputs_of(n, p, 7)).map(|b| b == 1).collect();
        let w1 = s1.circuit.eval(&x1);
        let read = |w: &[bool], bits: &[Bit]| -> Vec<u8> { bits.iter().map(|b| u8::from(crate::circuit::Circuit::read(w, *b))).collect() };
        let kept: Vec<bool> = s1.keep.iter().map(|b| crate::circuit::Circuit::read(&w1, *b)).collect();
        let s2 = random_stage(n, &(0..16).collect::<Vec<_>>(), 9);
        let mut x2: Vec<bool> = (0..n).flat_map(|p| inputs_of(n, p, 9)).map(|b| b == 1).collect();
        x2.extend(&kept);
        let w2 = s2.circuit.eval(&x2);
        (s1.outputs.iter().map(|o| read(&w1, &o.bits)).collect(), s2.outputs.iter().map(|o| read(&w2, &o.bits)).collect())
    }

    #[test]
    fn ywz_matches_the_clear_circuit_and_wrk17_for_three_to_five_parties() {
        for n in 3..=5 {
            let (c1, c2) = clear(n);
            let y = two_stages(n, true);
            let wrk = two_stages(n, false);
            for (p, (o1, o2)) in y.iter().enumerate() {
                for (k, o) in o1.iter().enumerate() {
                    let want = (k == 0 || (k == 1 && p == 0) || (k == 2 && p == n - 1)).then(|| c1[k].clone());
                    assert_eq!(*o, want, "n {n} party {p} stage 1 output {k}");
                }
                for (k, o) in o2.iter().enumerate() {
                    let want = (k == 0 || (k == 1 && p == 0) || (k == 2 && p == n - 1)).then(|| c2[k].clone());
                    assert_eq!(*o, want, "n {n} party {p} stage 2 output {k}");
                }
            }
            assert_eq!(y, wrk, "n {n}");
            let _ = bits_to_bytes(&[]);
        }
    }

    /// Every deviation aborts every party before it outputs anything, and some party names a
    /// failed check, an honest one unless the deviating party caught itself first and every honest
    /// party aborted on that (which check depends on where the wrong value first shows: a
    /// corrupted row or label usually breaks the evaluator's labels, which the garblers' label hash
    /// catches; a wrong masked value is caught by that hash or by the batched check).
    #[test]
    fn deviations_abort_before_any_output() {
        for (party, fault) in
            [(2, Fault::GarbledRow), (1, Fault::GarbledRow), (2, Fault::InputLabel), (0, Fault::MaskedOutput), (1, Fault::OutputMask)]
        {
            let n = 3;
            let (mut parties, _) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            parties[party].inject_fault(fault);
            let s1 = random_stage(n, &[], 7);
            let r = run_all(&mut parties, |p| {
                let x = inputs_of(n, p.me(), 7);
                p.run_stage_ywz(&s1, &x)
            });
            // Nobody outputs. Some party names a failed check: usually an honest one, but the
            // deviating party runs the same label hash over the same broken labels, and when it
            // aborts first every honest party sees `PeerAborted` at its next receive, before any
            // output (2 runs in 30 on bb2, 2026-12-10). The run_all mesh aborts on the first error.
            assert!(r.iter().all(Result::is_err), "{fault:?} at {party}: a party output: {r:?}");
            let caught = r.iter().any(|x| matches!(x, Err(MpcError::Cheat { .. })));
            assert!(caught, "{fault:?} at {party}: no party named a check: {r:?}");
            let honest_named = r.iter().enumerate().filter(|(p, _)| *p != party).any(|(_, x)| matches!(x, Err(MpcError::Cheat { .. })));
            let honest_aborted = r.iter().enumerate().filter(|(p, _)| *p != party).all(|(_, x)| matches!(x, Err(MpcError::PeerAborted)));
            assert!(honest_named || honest_aborted, "{fault:?} at {party}: {r:?}");
        }
    }

    /// Every garbler corrupt against an honest evaluator: garbler 1 gives a wrong point-and-permute
    /// bit and neither garbler checks the label hash. Only the batched check (step 12), under the
    /// evaluator's keys, stands; the evaluator aborts before it opens or takes any output.
    #[test]
    fn all_garblers_corrupt_are_caught_by_the_batched_check() {
        let n = 3;
        let (mut parties, _) = local_parties(n);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        parties[1].inject_fault(Fault::MaskedOutput);
        parties[2].inject_fault(Fault::SkipChecks);
        let s1 = random_stage(n, &[], 7);
        let r = run_all(&mut parties, |p| {
            let x = inputs_of(n, p.me(), 7);
            p.run_stage_ywz(&s1, &x)
        });
        assert_eq!(r[0].as_ref().err(), Some(&MpcError::Cheat { check: Check::Garbling, peer: None }), "{r:?}");
    }

    #[test]
    fn a_stage_evaluates_only_with_its_own_garbling() {
        let n = 3;
        let (mut parties, _) = local_parties(n);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let (s1, s2) = (random_stage(n, &[], 7), random_stage(n, &[], 8));
        let r = run_all(&mut parties, |p| {
            let g = p.ywz_garble(&s1)?;
            p.ywz_evaluate(&s2, g, &inputs_of(n, p.me(), 7))
        });
        assert!(r.iter().all(Result::is_err) && r.iter().any(|x| matches!(x, Err(MpcError::Protocol(_)))));
    }
}
