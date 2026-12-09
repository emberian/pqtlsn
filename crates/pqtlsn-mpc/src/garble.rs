//! The stage every authenticated engine evaluates ([`Stage`], [`Output`], [`Handle`]) and
//! [`Party::run_stage`], which picks the engine by the number of computing parties: two run
//! KRRW18 ([`crate::krrw`]), three to five Yang-Wang-Zhang ([`crate::ywz`]); more are refused
//! ([`crate::session::Config::check`]). Secrets persist between stages as [`Handle`]s, so a
//! computation can pause for public data (a transcript hash) that only exists later.
//!
//! In tests only, the multi-party authenticated garbling of Wang, Ranellucci, Katz (CCS 2017)
//! (`run_stage_multiparty`, below) is an independent engine both are checked against, deviation
//! paths included. Party 0 is the evaluator; every other party is a garbler.
//!
//! Every wire `w` carries a secret mask `lambda_w`, held as authenticated bits ([`crate::abit`]),
//! and each garbler `i` holds labels `L^i_{w,0}` and `L^i_{w,1} = L^i_{w,0} xor Delta_i`, with the
//! *same* `Delta_i` that keys its MACs. The evaluator learns only masked values
//! `z^_w = value xor lambda_w` and one label per garbler.
//!
//! * XOR and NOT gates are free.
//! * For an AND gate the parties derive, from one authenticated triple, authenticated shares of
//!   the four possible masked outputs. Garbler `i` encrypts, under the two input labels of each
//!   row, its share bit, its MACs on that bit, and its output label offset by its keys for
//!   everyone else's share bits. The evaluator decrypts one row per garbler, **verifies the MAC
//!   on every share bit it used**, and recombines the output labels. A garbler that encrypts a
//!   wrong bit must forge a MAC; a corrupted row aborts with a probability that does not depend
//!   on the wire's value, because the evaluator's row choice is masked.
//! * Outputs open by revealing mask shares under MAC to the recipient. A garbler that receives
//!   an output gets the masked value from the evaluator together with the label that proves it.
//!
//! A stage takes four rounds whatever the circuit: (A) open the triple offsets and send input
//! masks to their owners, (B) garbled tables and masked inputs, (C) input labels and output
//! masks, (D) masked outputs for garbler recipients. With more than two parties a fifth round
//! compares everyone's record of the broadcast messages.

use crate::abit::{pack_bits, unpack_bits, AuthBits};
use crate::circuit::{Bit, Circuit};
use crate::error::{cheat, Check, MpcError, Result};
use crate::party::Party;
use pqtlsn_crypto::ct::{ct_eq, mask128};
use pqtlsn_crypto::keccak::Sponge;
#[cfg(test)]
use {
    crate::circuit::{Gate, Source},
    crate::party::Fault,
    pqtlsn_crypto::keccak::sha3_256_parts,
    pqtlsn_crypto::ot::aes_hash::GarbleHash,
};

/// A secret bit held by the session between stages.
pub type Handle = u32;

/// One party's view of the session's persistent secret wires.
pub struct Wires {
    pub(crate) masks: AuthBits,
    /// Garblers: the zero-label of each wire.
    pub(crate) label0: Vec<u128>,
    /// Evaluator (with two parties, both parties): the masked value of each wire.
    pub(crate) masked: Vec<u8>,
    /// Evaluator: one label per garbler per wire.
    pub(crate) labels: Vec<u128>,
}

impl Wires {
    #[must_use]
    pub fn new(n: usize, me: usize) -> Self {
        Self { masks: AuthBits::new(n, me), label0: Vec::new(), masked: Vec::new(), labels: Vec::new() }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.masks.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.masks.is_empty()
    }
}

impl Drop for Wires {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.label0);
        zeroize::Zeroize::zeroize(&mut self.labels);
        zeroize::Zeroize::zeroize(&mut self.masks.bits);
    }
}

/// Bits to open, and to whom.
#[derive(Clone, Debug)]
pub struct Output {
    pub bits: Vec<Bit>,
    /// Recipients, ascending. All parties: a public output.
    pub to: Vec<usize>,
}

/// One evaluation: a circuit, the session secrets it consumes, what it opens and what it keeps.
pub struct Stage {
    /// Binds every public value the circuit was built from; parties with different views abort.
    pub id: [u8; 32],
    pub circuit: Circuit,
    /// Session wires bound to the circuit's carried inputs, in declaration order.
    pub carried: Vec<Handle>,
    pub outputs: Vec<Output>,
    /// Bits retained as session secrets.
    pub keep: Vec<Bit>,
}

/// What a party gets out of a stage.
#[derive(Debug)]
pub struct StageResult {
    /// For each [`Output`]: its bits (one per byte) if this party is a recipient.
    pub outputs: Vec<Option<Vec<u8>>>,
    /// Handles of the kept bits, in order.
    pub kept: Vec<Handle>,
}

/// Garbler `garbler`'s row hash for the stage whose first AND gate is `gate_base`: `H_S` of Guo,
/// Katz, Wang, Yu (S&P 2020) over fixed-key AES ([`pqtlsn_crypto::ot::aes_hash`]), circular
/// correlation robust for naturally derived keys (their Thm. 3 with Thm. 5) with AES an ideal
/// permutation. `S` is public, fixed by the session, the garbler and the stage.
#[cfg(test)]
fn row_hash(sid: &[u8; 32], garbler: usize, gate_base: u64) -> GarbleHash {
    let k = sha3_256_parts(&[b"pqtlsn/wrk-garble/hash", sid, &(garbler as u32).to_le_bytes(), &gate_base.to_le_bytes()]);
    GarbleHash::new(u128::from_le_bytes(k[..16].try_into().unwrap()))
}

/// The pad for one garbled row of the stage's AND gate `gate`: block `k` is
/// `H_S(L_a, i) xor H_S(L_b, i + 1)`, with `i` distinct for every gate, row and block. Each index
/// is used with one key, `L_a` or `L_a xor Delta` (likewise `L_b`), which is the
/// naturally-derived-keys setting of the hash; on every row but the one the evaluator opens, one of
/// the two keys is offset by the garbler's `Delta`.
#[cfg(test)]
#[inline]
fn row_pad(h: &GarbleHash, la: u128, lb: u128, gate: u64, row: usize, out: &mut [u128]) {
    debug_assert!(out.len() <= 256);
    let base = (gate * 4 + row as u64) << 9;
    for (k, o) in out.iter_mut().enumerate() {
        let i = base | (k as u64) << 1;
        let [x, y] = h.hash_n([la, lb], [i, i | 1]);
        *o = x ^ y;
    }
}

pub(crate) fn wire_rows(src: &AuthBits, n: usize, me: usize, wires: &[u32]) -> AuthBits {
    let mut out = AuthBits::zeros(n, me, wires.len());
    for (i, w) in wires.iter().enumerate() {
        out.set_row(i, src, *w as usize);
    }
    out
}

impl Party {
    /// Send this party's shares of `vals` to `to`, with a digest of their MACs under `to`'s key.
    pub(crate) fn send_shares(&mut self, to: usize, vals: &AuthBits, tamper: bool) -> Result<()> {
        let mut msg = pack_bits(&vals.bits);
        if tamper && !msg.is_empty() {
            msg[0] ^= 1;
        }
        let mut h = Sponge::new(136, 0x06);
        for i in 0..vals.len() {
            h.absorb(&vals.mac(i, to).to_le_bytes());
        }
        let mut d = [0u8; 32];
        h.squeeze(&mut d);
        msg.extend_from_slice(&d);
        self.net.send(to, msg)
    }

    /// Receive `from`'s shares of `vals` and verify their MACs against this party's keys.
    pub(crate) fn recv_shares(&mut self, from: usize, vals: &AuthBits) -> Result<Vec<u8>> {
        let len = vals.len();
        let msg = self.net.recv(from)?;
        if msg.len() != len.div_ceil(8) + 32 {
            return Err(MpcError::Malformed("mask shares"));
        }
        let theirs = unpack_bits(&msg[..msg.len() - 32], len)?;
        let mut h = Sponge::new(136, 0x06);
        for (i, t) in theirs.iter().enumerate() {
            h.absorb(&(vals.key(i, from) ^ (self.pre.delta & mask128(*t == 1))).to_le_bytes());
        }
        let mut d = [0u8; 32];
        h.squeeze(&mut d);
        if !ct_eq(&d, &msg[msg.len() - 32..]) {
            return cheat(Check::Mac, from);
        }
        Ok(theirs)
    }

    /// Evaluate `stage`. `my_inputs` are this party's private input bits (one per byte) in the
    /// circuit's declaration order.
    /// With two parties this is KRRW18's half-gates authenticated garbling ([`crate::krrw`]);
    /// with three to five, Yang-Wang-Zhang's multi-party garbling with partial half-gates and
    /// batched circuit authentication ([`crate::ywz`]); more are refused.
    pub fn run_stage(&mut self, stage: &Stage, my_inputs: &[u8]) -> Result<StageResult> {
        match self.n() {
            2 => self.run_stage_2pc(stage, my_inputs),
            3..=5 => self.run_stage_ywz(stage, my_inputs),
            _ => Err(MpcError::Protocol("at most five parties compute")),
        }
    }

    /// WRK17 multi-party authenticated garbling, the test oracle of [`crate::krrw`] and
    /// [`crate::ywz`]. It also runs with two parties.
    #[cfg(test)]
    pub(crate) fn run_stage_multiparty(&mut self, stage: &Stage, my_inputs: &[u8]) -> Result<StageResult> {
        let (me, n) = (self.me(), self.n());
        let w = n - 1;
        let c = &stage.circuit;
        let nw = c.wires as usize;
        let delta = self.pre.delta;
        let evaluator = me == 0;
        if my_inputs.len() != c.inputs_of(me) || stage.carried.len() != c.carried() {
            return Err(MpcError::Protocol("stage inputs do not match the circuit"));
        }
        let party_inputs: Vec<(u32, usize)> = c
            .inputs
            .iter()
            .filter_map(|(wire, s)| match s {
                Source::Party(p) => Some((*wire, *p)),
                Source::Carried => None,
            })
            .collect();
        let n_fresh = party_inputs.len() + c.ands;
        self.ensure_abits(n_fresh)?;
        self.ensure_triples(c.ands, self.triple_batch)?;
        let fresh = self.pre.pool.take(n_fresh);
        let [ta, tb, tc] = self.take_triples(c.ands);
        let gate_base = self.pre.counter;
        self.pre.counter += c.ands as u64;
        self.pre.evaluated_ands += c.ands as u64;

        // ---- Masks (everyone) and zero-labels (garblers) for every wire. ----
        let mut masks = AuthBits::zeros(n, me, nw);
        let mut label0 = if evaluator { Vec::new() } else { vec![0u128; nw] };
        let mut masked = if evaluator { vec![0u8; nw] } else { Vec::new() };
        let mut labels = if evaluator { vec![0u128; nw * w] } else { Vec::new() };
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
                    if evaluator {
                        masked[wi] = self.wires.masked[h];
                        labels[wi * w..(wi + 1) * w].copy_from_slice(&self.wires.labels[h * w..(h + 1) * w]);
                    } else {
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
                Gate::Xor { a, b, out } => {
                    masks.set_xor(out as usize, a as usize, b as usize);
                    if !evaluator {
                        label0[out as usize] = label0[a as usize] ^ label0[b as usize];
                    }
                }
                Gate::Inv { a, out } => {
                    masks.set_copy(out as usize, a as usize);
                    if !evaluator {
                        label0[out as usize] = label0[a as usize] ^ delta;
                    }
                }
                Gate::And { a, b, out } => {
                    masks.set_row(out as usize, &fresh, next_fresh);
                    next_fresh += 1;
                    if !evaluator {
                        label0[out as usize] = self.prg.next_u128();
                    }
                    ef.set_row(2 * g_idx, &masks, a as usize);
                    ef.xor_row(2 * g_idx, &ta, g_idx);
                    ef.set_row(2 * g_idx + 1, &masks, b as usize);
                    ef.xor_row(2 * g_idx + 1, &tb, g_idx);
                    g_idx += 1;
                }
            }
        }

        // ---- Round A: agree on the stage, open the triple offsets, send input masks to owners. ----
        let shape = sha3_256_parts(&[
            &stage.id,
            &c.wires.to_le_bytes(),
            &(c.gates.len() as u64).to_le_bytes(),
            &(c.ands as u64).to_le_bytes(),
            &(c.inputs.len() as u64).to_le_bytes(),
        ]);
        self.net.broadcast(&shape)?;
        self.open_send(&ef)?;
        let owners: Vec<usize> = (0..n).filter(|p| party_inputs.iter().any(|(_, o)| o == p)).collect();
        let owned = |p: usize| -> Vec<u32> { party_inputs.iter().filter(|(_, o)| *o == p).map(|(w, _)| *w).collect() };
        for &p in owners.iter().filter(|p| **p != me) {
            let rows = wire_rows(&masks, n, me, &owned(p));
            self.send_shares(p, &rows, false)?;
        }
        let shapes = self.net.recv_broadcasts()?;
        for p in self.net.peers() {
            if shapes[p] != shape {
                return cheat(Check::PublicInput, p);
            }
        }
        let ef_open = self.open_recv(&ef)?;
        drop(ef);
        let my_wires = owned(me);
        let mut my_masked: Vec<u8> = Vec::new();
        if !my_wires.is_empty() {
            let rows = wire_rows(&masks, n, me, &my_wires);
            let mut lambda = rows.bits.clone();
            for p in self.net.peers().collect::<Vec<_>>() {
                let theirs = self.recv_shares(p, &rows)?;
                for (l, t) in lambda.iter_mut().zip(&theirs) {
                    *l ^= t;
                }
            }
            my_masked = lambda.iter().zip(my_inputs).map(|(l, x)| l ^ (x & 1)).collect();
        }

        // sigma = lambda_a & lambda_b for every AND gate, from the triple.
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

        // ---- Round B: masked inputs (broadcast) and garbled tables (to the evaluator). ----
        self.net.broadcast(&pack_bits(&my_masked))?;
        let row_bytes = 16 * (w + 1);
        let gate_bytes = 1 + 4 * row_bytes;
        if !evaluator {
            let peers: Vec<usize> = self.net.peers().collect();
            let mut table = vec![0u8; c.ands * gate_bytes];
            let hash = row_hash(&self.sid, me, gate_base);
            let mut pad = vec![0u128; w + 2];
            let mut g_idx = 0usize;
            for gate in &c.gates {
                let Gate::And { a, b, out } = *gate else { continue };
                let (a, b, out) = (a as usize, b as usize, out as usize);
                let entry = &mut table[g_idx * gate_bytes..(g_idx + 1) * gate_bytes];
                let mut bits = 0u8;
                for row in 0..4 {
                    let (i, j) = (row >> 1 == 1, row & 1 == 1);
                    // This garbler's authenticated share of the row's masked output.
                    let mut bit = sigma.bits[g_idx] ^ masks.bits[out];
                    if i {
                        bit ^= masks.bits[b];
                    }
                    if j {
                        bit ^= masks.bits[a];
                    }
                    row_pad(&hash, label0[a] ^ (delta & mask128(i)), label0[b] ^ (delta & mask128(j)), g_idx as u64, row, &mut pad);
                    let mut key_sum = 0u128;
                    let cells = &mut entry[1 + row * row_bytes..1 + (row + 1) * row_bytes];
                    for (s, &p) in peers.iter().enumerate() {
                        let mut mac = sigma.mac(g_idx, p) ^ masks.mac(out, p);
                        let mut key = sigma.key(g_idx, p) ^ masks.key(out, p);
                        if i {
                            mac ^= masks.mac(b, p);
                            key ^= masks.key(b, p);
                        }
                        if j {
                            mac ^= masks.mac(a, p);
                            key ^= masks.key(a, p);
                        }
                        if p == 0 {
                            // The evaluator's share carries the public constant i & j.
                            key ^= delta & mask128(i && j);
                        }
                        key_sum ^= key;
                        cells[16 * s..16 * s + 16].copy_from_slice(&(mac ^ pad[s]).to_le_bytes());
                    }
                    let label = label0[out] ^ (delta & mask128(bit == 1)) ^ key_sum;
                    cells[16 * w..].copy_from_slice(&(label ^ pad[w]).to_le_bytes());
                    bits |= (bit ^ (pad[w + 1] & 1) as u8) << row;
                }
                entry[0] = bits;
                g_idx += 1;
            }
            if self.fault == Fault::GarbledRow && c.ands > 0 {
                // Corrupt the MAC for the evaluator in every row of the first gate.
                let s = peers.iter().position(|p| *p == 0).expect("evaluator is a peer");
                for row in 0..4 {
                    table[1 + row * row_bytes + 16 * s] ^= 1;
                }
            }
            self.net.send(0, table)?;
        }
        let masked_in = self.net.recv_broadcasts()?;
        // Masked value of every private input wire, as broadcast by its owner.
        let mut z_in: Vec<(u32, u8)> = Vec::with_capacity(party_inputs.len());
        for p in 0..n {
            let wires = owned(p);
            let vals = if p == me { my_masked.clone() } else { unpack_bits(&masked_in[p], wires.len())? };
            z_in.extend(wires.into_iter().zip(vals));
        }

        // ---- Round C: input labels (to the evaluator) and output mask shares (to recipients). ----
        let out_wires = |o: &Output| -> Vec<u32> { o.bits.iter().filter_map(|b| if let Bit::Wire(w) = b { Some(*w) } else { None }).collect() };
        if !evaluator {
            let mut msg = Vec::with_capacity(16 * z_in.len());
            for (wire, z) in &z_in {
                msg.extend_from_slice(&(label0[*wire as usize] ^ (delta & mask128(*z == 1))).to_le_bytes());
            }
            if self.fault == Fault::InputLabel && !msg.is_empty() {
                msg[0] ^= 1;
            }
            self.net.send(0, msg)?;
        }
        for o in &stage.outputs {
            let rows = wire_rows(&masks, n, me, &out_wires(o));
            for &p in o.to.iter().filter(|p| **p != me) {
                self.send_shares(p, &rows, self.fault == Fault::OutputMask)?;
            }
        }

        // ---- Evaluation. ----
        if evaluator {
            let mut tables: Vec<Vec<u8>> = vec![Vec::new(); n];
            for g in 1..n {
                tables[g] = self.net.recv(g)?;
                if tables[g].len() != c.ands * gate_bytes {
                    return Err(MpcError::Malformed("garbled table"));
                }
            }
            for g in 1..n {
                let msg = self.net.recv(g)?;
                if msg.len() != 16 * z_in.len() {
                    return Err(MpcError::Malformed("input labels"));
                }
                for (k, (wire, z)) in z_in.iter().enumerate() {
                    let wi = *wire as usize;
                    masked[wi] = *z;
                    labels[wi * w + g - 1] = u128::from_le_bytes(msg[16 * k..16 * k + 16].try_into().unwrap());
                }
            }
            let hashes: Vec<GarbleHash> = (0..n).map(|g| row_hash(&self.sid, g, gate_base)).collect();
            let mut pad = vec![0u128; w + 2];
            let mut g_idx = 0usize;
            // Scratch per AND gate: the bit and MAC fields each garbler's row carried.
            let mut row_bit = vec![0u8; n];
            let mut row_mac = vec![0u128; n * n]; // [garbler][subject party]
            let mut row_label = vec![0u128; n];
            for gate in &c.gates {
                match *gate {
                    Gate::Xor { a, b, out } => {
                        let (a, b, out) = (a as usize, b as usize, out as usize);
                        masked[out] = masked[a] ^ masked[b];
                        for s in 0..w {
                            labels[out * w + s] = labels[a * w + s] ^ labels[b * w + s];
                        }
                    }
                    Gate::Inv { a, out } => {
                        let (a, out) = (a as usize, out as usize);
                        masked[out] = masked[a] ^ 1;
                        for s in 0..w {
                            labels[out * w + s] = labels[a * w + s];
                        }
                    }
                    Gate::And { a, b, out } => {
                        let (a, b, out) = (a as usize, b as usize, out as usize);
                        let (i, j) = (masked[a] == 1, masked[b] == 1);
                        let row = (usize::from(i) << 1) | usize::from(j);
                        let mut z = sigma.bits[g_idx] ^ masks.bits[out] ^ u8::from(i && j);
                        if i {
                            z ^= masks.bits[b];
                        }
                        if j {
                            z ^= masks.bits[a];
                        }
                        for g in 1..n {
                            row_pad(&hashes[g], labels[a * w + g - 1], labels[b * w + g - 1], g_idx as u64, row, &mut pad);
                            let entry = &tables[g][g_idx * gate_bytes..(g_idx + 1) * gate_bytes];
                            let cells = &entry[1 + row * row_bytes..1 + (row + 1) * row_bytes];
                            let bit = ((entry[0] >> row) & 1) ^ (pad[w + 1] & 1) as u8;
                            // Garbler g's peers in ascending order: every party but g.
                            let mut s = 0;
                            for p in 0..n {
                                if p == g {
                                    continue;
                                }
                                let v = u128::from_le_bytes(cells[16 * s..16 * s + 16].try_into().unwrap()) ^ pad[s];
                                row_mac[g * n + p] = v;
                                s += 1;
                            }
                            row_label[g] = u128::from_le_bytes(cells[16 * w..].try_into().unwrap()) ^ pad[w];
                            // The evaluator's key for garbler g's share of this row.
                            let mut key = sigma.key(g_idx, g) ^ masks.key(out, g);
                            if i {
                                key ^= masks.key(b, g);
                            }
                            if j {
                                key ^= masks.key(a, g);
                            }
                            if row_mac[g * n] != key ^ (delta & mask128(bit == 1)) {
                                return cheat(Check::Mac, g);
                            }
                            row_bit[g] = bit;
                            z ^= bit;
                        }
                        masked[out] = z;
                        for g in 1..n {
                            // The evaluator's own MAC under garbler g's key on its share.
                            let mut mac = sigma.mac(g_idx, g) ^ masks.mac(out, g);
                            if i {
                                mac ^= masks.mac(b, g);
                            }
                            if j {
                                mac ^= masks.mac(a, g);
                            }
                            let mut label = row_label[g] ^ mac;
                            for other in 1..n {
                                if other != g {
                                    label ^= row_mac[other * n + g];
                                }
                            }
                            labels[out * w + g - 1] = label;
                        }
                        g_idx += 1;
                    }
                }
            }
        }

        // ---- Outputs. ----
        let mut results: Vec<Option<Vec<u8>>> = Vec::with_capacity(stage.outputs.len());
        let mut lambdas: Vec<Option<Vec<u8>>> = Vec::with_capacity(stage.outputs.len());
        for o in &stage.outputs {
            if !o.to.contains(&me) {
                lambdas.push(None);
                continue;
            }
            let rows = wire_rows(&masks, n, me, &out_wires(o));
            let mut lambda = rows.bits.clone();
            for p in self.net.peers().collect::<Vec<_>>() {
                let theirs = self.recv_shares(p, &rows)?;
                for (l, t) in lambda.iter_mut().zip(&theirs) {
                    *l ^= t;
                }
            }
            lambdas.push(Some(lambda));
        }
        // Round D: the evaluator tells garbler recipients the masked values, proved by labels.
        if evaluator {
            for o in &stage.outputs {
                let wires = out_wires(o);
                let mut z: Vec<u8> = wires.iter().map(|w| masked[*w as usize]).collect();
                if self.fault == Fault::MaskedOutput && !z.is_empty() {
                    z[0] ^= 1;
                }
                for &p in o.to.iter().filter(|p| **p != 0) {
                    let mut h = Sponge::new(136, 0x06);
                    for wire in &wires {
                        h.absorb(&labels[*wire as usize * w + p - 1].to_le_bytes());
                    }
                    let mut d = [0u8; 32];
                    h.squeeze(&mut d);
                    let mut msg = pack_bits(&z);
                    msg.extend_from_slice(&d);
                    self.net.send(p, msg)?;
                }
            }
        }
        for (o, lambda) in stage.outputs.iter().zip(lambdas) {
            let Some(lambda) = lambda else {
                results.push(None);
                continue;
            };
            let wires = out_wires(o);
            let z: Vec<u8> = if evaluator {
                wires.iter().map(|w| masked[*w as usize]).collect()
            } else {
                let msg = self.net.recv(0)?;
                if msg.len() != wires.len().div_ceil(8) + 32 {
                    return Err(MpcError::Malformed("masked outputs"));
                }
                let z = unpack_bits(&msg[..msg.len() - 32], wires.len())?;
                let mut h = Sponge::new(136, 0x06);
                for (wire, zb) in wires.iter().zip(&z) {
                    h.absorb(&(label0[*wire as usize] ^ (delta & mask128(*zb == 1))).to_le_bytes());
                }
                let mut d = [0u8; 32];
                h.squeeze(&mut d);
                if !ct_eq(&d, &msg[msg.len() - 32..]) {
                    return cheat(Check::Label, 0);
                }
                z
            };
            let mut k = 0;
            let bits: Vec<u8> = o
                .bits
                .iter()
                .map(|b| match b {
                    Bit::Const(c) => u8::from(*c),
                    Bit::Wire(_) => {
                        k += 1;
                        z[k - 1] ^ lambda[k - 1]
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
                    self.wires.masks.push_row(&masks, wi);
                    if evaluator {
                        self.wires.masked.push(masked[wi]);
                        self.wires.labels.extend_from_slice(&labels[wi * w..(wi + 1) * w]);
                    } else {
                        self.wires.label0.push(label0[wi]);
                    }
                }
                Bit::Const(v) => {
                    // A public constant: zero mask, and labels chosen so the active label is zero.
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
        zeroize::Zeroize::zeroize(&mut label0);
        zeroize::Zeroize::zeroize(&mut labels);
        // With more than two parties, make sure every party saw the same masked inputs: an input
        // owner colluding with the evaluator could otherwise show different garblers outputs for
        // different inputs wherever an output is linear in that input.
        self.net.check_broadcasts()?;
        Ok(StageResult { outputs: results, kept })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, bytes_to_bits, Builder};
    use crate::gadgets;
    use crate::party::{all_ok, local_parties, run_all};
    use pqtlsn_crypto::kdf::HashAlg;

    fn everyone(n: usize) -> Vec<usize> {
        (0..n).collect()
    }

    /// `(x0 & x1) ^ x2`-style mixing of every party's byte, a kept secret, and a second stage
    /// that consumes it.
    #[test]
    fn two_stages_with_private_inputs_carried_secrets_and_private_outputs() {
        for n in [2usize, 3, 4] {
            let (mut parties, stats) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            // Stage 1: s = AND of all parties' bytes; t = XOR of all bytes. Open t; keep s and a constant.
            let mut b = Builder::new();
            let ins: Vec<Vec<Bit>> = (0..n).map(|p| b.inputs(p, 8)).collect();
            let mut s = ins[0].clone();
            let mut t = ins[0].clone();
            for inp in &ins[1..] {
                s = s.iter().zip(inp).map(|(x, y)| b.and(*x, *y)).collect();
                t = b.xor_many(&t, inp);
            }
            let not_t: Vec<Bit> = t.iter().map(|x| b.not(*x)).collect();
            let mut keep = s.clone();
            keep.push(Bit::ONE);
            let stage1 = Stage { id: [1; 32], circuit: b.finish(), carried: vec![], outputs: vec![Output { bits: not_t, to: everyone(n) }], keep };
            let inputs: Vec<u8> = (0..n).map(|p| 0xf0 | (0x0b + 3 * p as u8)).collect();
            let before = stats.snapshot();
            let r1 = all_ok(run_all(&mut parties, |p| {
                let bits: Vec<u8> = bytes_to_bits(&[inputs[p.me()]]).into_iter().map(u8::from).collect();
                p.run_stage(&stage1, &bits)
            }))
            .unwrap();
            let want_t = !inputs.iter().fold(0u8, |a, x| a ^ x);
            let want_s = inputs.iter().fold(0xffu8, |a, x| a & x);
            for r in &r1 {
                let bits: Vec<bool> = r.outputs[0].as_ref().unwrap().iter().map(|x| *x == 1).collect();
                assert_eq!(bits_to_bytes(&bits), vec![want_t], "n = {n}");
                assert_eq!(r.kept, (0..9).collect::<Vec<u32>>());
            }
            // Preprocessing happened inside the first stage; a second stage with a full pool
            // would take exactly four rounds, which the next block checks.
            let _ = before;
            // Stage 2: u = (s ^ c) & v where c is the kept constant bit spread over a byte and v
            // is the last party's fresh input; u goes only to party n - 1, s & 1 only to party 0.
            let mut b = Builder::new();
            let s = b.carried(8);
            let one = b.carried(1)[0];
            let v = b.inputs(n - 1, 8);
            let u: Vec<Bit> = s
                .iter()
                .zip(&v)
                .map(|(x, y)| {
                    let x1 = b.xor(*x, one);
                    b.and(x1, *y)
                })
                .collect();
            let stage2 = Stage {
                id: [2; 32],
                circuit: b.finish(),
                carried: (0..9).collect(),
                outputs: vec![Output { bits: u, to: vec![n - 1] }, Output { bits: vec![s[0], Bit::ONE], to: vec![0] }],
                keep: vec![],
            };
            let pool_abits = stage2.circuit.inputs_of(n - 1) + stage2.circuit.ands;
            let ands = stage2.circuit.ands;
            all_ok(run_all(&mut parties, |p| {
                p.ensure_abits(pool_abits)?;
                p.ensure_triples(ands, 1 << 16)
            }))
            .unwrap();
            let before = stats.snapshot();
            let v_val = 0x5au8;
            let r2 = all_ok(run_all(&mut parties, |p| {
                let bits: Vec<u8> = if p.me() == n - 1 { bytes_to_bits(&[v_val]).into_iter().map(u8::from).collect() } else { vec![] };
                p.run_stage(&stage2, &bits)
            }))
            .unwrap();
            // Two parties: KRRW18's five rounds (the batch check adds one). More: YWZ20 with
            // garbling and evaluation in one call, seven (`crate::ywz`: open the triple offsets;
            // tables and masked inputs; input labels; Lambda and the label hash; the check value;
            // the evaluator's output-mask shares; the broadcast comparison).
            assert_eq!(stats.snapshot().since(&before).rounds, if n == 2 { 5 } else { 7 }, "n = {n}");
            let u_bits: Vec<bool> = r2[n - 1].outputs[0].as_ref().unwrap().iter().map(|x| *x == 1).collect();
            assert_eq!(bits_to_bytes(&u_bits), vec![(want_s ^ 0xff) & v_val], "n = {n}");
            assert_eq!(r2[0].outputs[1].as_ref().unwrap(), &vec![want_s & 1, 1]);
            for (p, r) in r2.iter().enumerate() {
                assert_eq!(r.outputs[0].is_some(), p == n - 1);
                assert_eq!(r.outputs[1].is_some(), p == 0);
            }
        }
    }

    #[test]
    fn sha256_of_a_shared_secret_matches_native() {
        let n = 3;
        let (mut parties, _) = local_parties(n);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        // The message is the XOR of three 32-byte inputs; nobody knows it.
        let mut b = Builder::new();
        let ins: Vec<Vec<Bit>> = (0..n).map(|p| b.inputs(p, 256)).collect();
        let mut msg = ins[0].clone();
        for i in &ins[1..] {
            msg = b.xor_many(&msg, i);
        }
        let digest = gadgets::sha2(&mut b, HashAlg::Sha256, &msg);
        let stage =
            Stage { id: [3; 32], circuit: b.finish(), carried: vec![], outputs: vec![Output { bits: digest, to: everyone(n) }], keep: vec![] };
        let secrets: Vec<[u8; 32]> = (0..n).map(|p| [0x11 * (p as u8 + 1); 32]).collect();
        let r = all_ok(run_all(&mut parties, |p| {
            let bits: Vec<u8> = bytes_to_bits(&secrets[p.me()]).into_iter().map(u8::from).collect();
            p.run_stage(&stage, &bits)
        }))
        .unwrap();
        let joint: Vec<u8> = (0..32).map(|i| secrets.iter().fold(0, |a, s| a ^ s[i])).collect();
        let want = pqtlsn_crypto::sha2::sha256(&joint);
        for res in &r {
            let bits: Vec<bool> = res.outputs[0].as_ref().unwrap().iter().map(|x| *x == 1).collect();
            assert_eq!(bits_to_bytes(&bits), want);
        }
    }

    fn and_stage(n: usize) -> Stage {
        let mut b = Builder::new();
        let ins: Vec<Vec<Bit>> = (0..n).map(|p| b.inputs(p, 8)).collect();
        let mut s = ins[0].clone();
        for inp in &ins[1..] {
            s = s.iter().zip(inp).map(|(x, y)| b.and(*x, *y)).collect();
        }
        // A second layer so that a wrong label meets another AND gate.
        let s2: Vec<Bit> = (0..8).map(|i| b.and(s[i], s[(i + 1) % 8])).collect();
        Stage { id: [4; 32], circuit: b.finish(), carried: vec![], outputs: vec![Output { bits: s2, to: everyone(n) }], keep: vec![] }
    }

    /// Every deviation is caught by an honest party before that party outputs anything.
    #[test]
    fn deviations_abort_before_any_output() {
        let n = 3;
        let cases: [(usize, Fault, usize, Check, Option<usize>); 6] = [
            (1, Fault::GarbledRow, 0, Check::Mac, Some(1)),
            (2, Fault::InputLabel, 0, Check::Mac, Some(2)),
            (1, Fault::OutputMask, 0, Check::Mac, Some(1)),
            (2, Fault::OpenShare, 0, Check::Mac, Some(2)),
            (0, Fault::MaskedOutput, 1, Check::Label, Some(0)),
            (0, Fault::OutputMask, 2, Check::Mac, Some(0)),
        ];
        for (cheater, fault, witness, check, peer) in cases {
            let (mut parties, _) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let stage = and_stage(n);
            let (ab, an) = (stage.circuit.inputs.len() + stage.circuit.ands, stage.circuit.ands);
            all_ok(run_all(&mut parties, |p| {
                p.ensure_abits(ab)?;
                p.ensure_triples(an, 1 << 16)
            }))
            .unwrap();
            parties[cheater].fault = fault;
            // WRK17, the reference engine (three or more parties run `crate::ywz`, tested there).
            let r = run_all(&mut parties, |p| p.run_stage_multiparty(&stage, &[1; 8]));
            // The designated witness names the cheater unless another honest party's abort
            // reached it first; some honest party always does.
            let expected = MpcError::Cheat { check, peer };
            assert!(
                r.iter().enumerate().any(|(p, res)| p != cheater && res.as_ref().err() == Some(&expected)),
                "{fault:?} by party {cheater}: {r:?}"
            );
            assert!(
                matches!(r[witness], Err(MpcError::PeerAborted)) || r[witness].as_ref().err() == Some(&expected),
                "{fault:?} by party {cheater}, seen by {witness}: {:?}",
                r[witness]
            );
            for (p, res) in r.iter().enumerate() {
                if p != cheater {
                    assert!(res.is_err(), "{fault:?}: honest party {p} must not output");
                }
            }
        }
    }

    /// Two parties (KRRW18): every deviation is caught before the honest party outputs. A wrong
    /// garbled row, a wrong input label or a wrong masked output fails the batch check of the
    /// AND gates; mask shares and openings are MAC-checked as with more parties.
    #[test]
    fn two_party_deviations_abort_before_any_output() {
        let cases: [(usize, Fault, Check); 6] = [
            (1, Fault::GarbledRow, Check::Garbling),
            (1, Fault::InputLabel, Check::Garbling),
            (1, Fault::OutputMask, Check::Mac),
            (1, Fault::OpenShare, Check::Mac),
            (0, Fault::MaskedOutput, Check::Garbling),
            (0, Fault::OutputMask, Check::Mac),
        ];
        for (cheater, fault, check) in cases {
            let (mut parties, _) = local_parties(2);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let stage = and_stage(2);
            let (ab, an) = (stage.circuit.inputs.len() + stage.circuit.ands, stage.circuit.ands);
            all_ok(run_all(&mut parties, |p| {
                p.ensure_abits(ab)?;
                p.ensure_triples(an, 1 << 16)
            }))
            .unwrap();
            parties[cheater].fault = fault;
            let r = run_all(&mut parties, |p| p.run_stage(&stage, &[1; 8]));
            let honest = 1 - cheater;
            assert_eq!(r[honest].as_ref().err(), Some(&MpcError::Cheat { check, peer: Some(cheater) }), "{fault:?}");
        }
    }

    #[test]
    fn parties_with_different_public_views_abort() {
        let (mut parties, _) = local_parties(2);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let (a, mut b) = (and_stage(2), and_stage(2));
        b.id = [9; 32];
        let r = run_all(&mut parties, |p| p.run_stage(if p.me() == 0 { &a } else { &b }, &[1; 8]));
        assert!(r.iter().all(Result::is_err));
        assert!(r.iter().any(|x| matches!(x, Err(MpcError::Cheat { check: Check::PublicInput, .. }))), "{r:?}");
    }
}
