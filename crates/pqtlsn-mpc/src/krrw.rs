//! Two-party authenticated garbling with half-gates: Katz, Ranellucci, Rosulek, Wang, "Optimizing
//! Authenticated Garbling for Faster Secure Two-Party Computation" (CRYPTO 2018, ePrint 2018/578),
//! Fig. 3, as the `n = 2` case of [`Party::run_stage`].
//!
//! Party 1 garbles (`P_A`, `lsb(Delta_1) = 1`), party 0 evaluates (`P_B`). Every wire `w` has an
//! authenticated mask `lambda_w = r_w xor s_w` (`r` held by the garbler, `s` by the evaluator), and
//! the garbler's labels are `L_{w,0}` and `L_{w,0} xor Delta_1`, the same `Delta_1` that keys its
//! MACs. For an AND gate `(a, b, g)` with the triple-derived share `<r*|s*>` of `lambda_a lambda_b`
//! the garbler sends only the two half-gate rows and one bit:
//!
//! ```text
//! G_0 = H(L_{a,0}, 2j) xor H(L_{a,1}, 2j) xor K[s_b] xor r_b Delta_1
//! G_1 = H(L_{b,0}, 2j+1) xor H(L_{b,1}, 2j+1) xor K[s_a] xor r_a Delta_1 xor L_{a,0}
//! L_{g,0} = H(L_{a,0}, 2j) xor H(L_{b,0}, 2j+1) xor K[s_g] xor r_g Delta_1 xor K[s*] xor r* Delta_1
//! b_g = lsb(L_{g,0})
//! ```
//!
//! The evaluator completes the rows with its MACs (`G_0 xor M[s_b]` is the plain half-gate row
//! for `lambda_b Delta_1`), evaluates, and reads `z^_g = b_g xor lsb(L_g)`. The rows carry no MAC:
//! corrupting them can only make the evaluator's masked values wrong, and an abort then depends on
//! masked values alone, which neither party can predict.
//!
//! **Authentication in one batch (KRRW18 Sec. 3.1, steps 6-8).** After evaluation the evaluator
//! sends the masked value of every AND output (one bit per gate). Both parties then hold
//! authenticated shares of `c_g = (z^_a xor lambda_a)(z^_b xor lambda_b) xor z^_g xor lambda_g`,
//! which is zero for every gate exactly when every masked value is right. Since `c = 0` means the
//! two shares are equal, each party proves its shares by a hash of its MACs alone: the evaluator
//! first (round D: this convinces the garbler that the masked outputs it is told are right), the
//! garbler second (round E: this convinces the evaluator that the garbled circuit was right).
//! Nobody outputs before its check. Revealing masked values to the garbler is harmless because
//! it does not know `s` (KRRW18 Thm. 1, random-oracle model for `H`).
//!
//! Rounds per stage: (A) stage agreement, triple offsets, input masks to their owners; (B)
//! masked inputs and garbled rows; (C) input labels and output mask shares; (D) masked AND
//! outputs and the evaluator's check hash; (E) the garbler's check hash. Five, against four for
//! WRK17's four-row tables, for 2 x 128 + 1 bits per AND gate instead of 4 x 256 + 4.
//!
//! **Garbled ahead.** The rows depend on the circuit and the preprocessing only, so a stage can be
//! garbled before its inputs exist ([`Party::krrw_garble`], then [`Party::krrw_evaluate`]), the
//! order of WRK17 Fig. 2 (tables in the function-dependent phase) and KRRW18 Fig. 3 (tables
//! before input processing). Ahead go the stage agreement, the triple offsets and the rows; the
//! input masks to their owners, the masked inputs, the input labels, the output mask shares and
//! the check stay online, so no output is fixed or decodable before its stage's inputs are given.
//! The session garbles its handshake, application-key and first request stages so before the
//! `ClientHello` ([`crate::session::SessionParty::garble_ahead`]).

use crate::abit::{pack_bits, unpack_bits, AuthBits};
use crate::circuit::{Bit, Gate, Source};
use crate::error::{cheat, Check, MpcError, Result};
use crate::garble::{wire_rows, Handle, Output, Stage, StageResult};
use crate::party::{Fault, Party};
use pqtlsn_crypto::ct::{ct_eq, mask128};
use pqtlsn_crypto::keccak::{sha3_256_parts, Sponge};
use pqtlsn_crypto::ot::aes_hash::GarbleHash;

const GARBLER: usize = 1;
const EVALUATOR: usize = 0;

/// The garbling hash of one stage: `H_S` of Guo, Katz, Wang, Yu (S&P 2020) over fixed-key
/// AES-128 ([`pqtlsn_crypto::ot::aes_hash`]), circular correlation robust for naturally derived
/// keys in the ideal-permutation model, which is what half-gates garbling needs; KRRW18 state
/// their theorem with `H` a random oracle, which no concrete hash is. `S` is public, fixed by the
/// session identifier and the stage's first gate index.
fn stage_hash(sid: &[u8; 32], gate_base: u64) -> GarbleHash {
    let k = sha3_256_parts(&[b"pqtlsn/krrw/stage-hash", sid, &gate_base.to_le_bytes()]);
    GarbleHash::new(u128::from_le_bytes(k[..16].try_into().unwrap()))
}

/// This party's authenticated share of `c_g` for every AND gate, from public masked values.
/// `rows` holds three rows per AND gate `(a, b, out)`: `lambda_a lambda_b xor lambda_out`,
/// `lambda_a`, `lambda_b` ([`Garbled`]).
fn check_shares(rows: &AuthBits, ands: impl Iterator<Item = (usize, usize, usize)>, n_ands: usize, masked: &[u8], delta: u128) -> AuthBits {
    let mut c = AuthBits::zeros(2, rows.me(), n_ands);
    for (g, (a, b, out)) in ands.enumerate() {
        let (za, zb, zg) = (masked[a] == 1, masked[b] == 1, masked[out] == 1);
        c.set_row(g, rows, 3 * g);
        if za {
            c.xor_row(g, rows, 3 * g + 2);
        }
        if zb {
            c.xor_row(g, rows, 3 * g + 1);
        }
        c.add_const(g, (za && zb) ^ zg, delta);
    }
    c
}

/// The AND gates of `c` in order, as `(a, b, out)`.
fn and_gates(c: &crate::circuit::Circuit) -> impl Iterator<Item = (usize, usize, usize)> + '_ {
    c.gates.iter().filter_map(|g| match *g {
        Gate::And { a, b, out } => Some((a as usize, b as usize, out as usize)),
        _ => None,
    })
}

/// `H(M[c_g])` over all gates: the opening of shares that must equal the peer's.
fn mac_digest(c: &AuthBits, peer: usize) -> [u8; 32] {
    let mut s = Sponge::new(136, 0x06);
    s.absorb(b"pqtlsn/krrw/check");
    for g in 0..c.len() {
        s.absorb(&c.mac(g, peer).to_le_bytes());
    }
    let mut d = [0u8; 32];
    s.squeeze(&mut d);
    d
}

/// What the peer's [`mac_digest`] must be if its shares equal ours: `H(K[c] xor c Delta)`.
fn expected_digest(c: &AuthBits, peer: usize, delta: u128) -> [u8; 32] {
    let mut s = Sponge::new(136, 0x06);
    s.absorb(b"pqtlsn/krrw/check");
    for g in 0..c.len() {
        s.absorb(&(c.key(g, peer) ^ (delta & mask128(c.bits[g] == 1))).to_le_bytes());
    }
    let mut d = [0u8; 32];
    s.squeeze(&mut d);
    d
}

/// One two-party stage garbled before its inputs exist ([`Party::krrw_garble`]): what each party
/// keeps of the function-dependent part (WRK17 Fig. 2 step 4, KRRW18 Fig. 3 step 2) for the
/// online part ([`Party::krrw_evaluate`]).
pub struct Garbled {
    /// The stage this was garbled for; the online part refuses any other.
    pub(crate) id: [u8; 32],
    /// The garbling hash, fixed by the session identifier at garbling time (a prepared session's
    /// identifier changes at its bind) and the stage's first AND gate.
    hash: GarbleHash,
    /// Three authenticated rows per AND gate `(a, b, out)`, all the online part needs of the
    /// gate's masks: `lambda_a lambda_b xor lambda_out`, `lambda_a`, `lambda_b`. (Not every
    /// wire's mask: a handshake stage has 3.5 million wires for 333 thousand AND gates.)
    and_rows: AuthBits,
    /// The masks of the party input wires, in declaration order.
    in_rows: AuthBits,
    /// The masks of each output's wires.
    out_rows: Vec<AuthBits>,
    /// Garbler: the zero label of each party input wire, in declaration order.
    in_label0: Vec<u128>,
    /// Evaluator: the garbler's rows, and their point-and-permute bits.
    table: Vec<u8>,
    tbits: Vec<u8>,
    received: bool,
    /// The full masks of this party's own input wires, once their owners have them: in round A
    /// of a stage run at once, in the online part of a stage garbled ahead.
    my_lambda: Option<Vec<u8>>,
    /// The handles of the kept wires, reserved at garbling (masks and zero labels set; masked
    /// values and the evaluator's labels set by the online part).
    pub(crate) kept: Vec<Handle>,
}

impl Drop for Garbled {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.in_label0);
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

impl Party {
    /// [`Party::run_stage`] for two parties: [`Party::krrw_garble_send`] then
    /// [`Party::krrw_evaluate`], with the input masks to their owners in round A.
    pub(crate) fn run_stage_2pc(&mut self, stage: &Stage, my_inputs: &[u8]) -> Result<StageResult> {
        let g = self.krrw_garble_send(stage, true)?;
        self.krrw_evaluate(stage, g, my_inputs)
    }

    /// Garble `stage` before any of its inputs exist: [`Party::krrw_garble_send`], and at the
    /// evaluator the garbler's rows received, so that nothing of the stage is still in the network
    /// when its inputs arrive. Its kept wires get their handles now; a later stage may carry them
    /// (and be garbled ahead too), but runs online only after this one has.
    ///
    /// Sound for the same reason the protocol is: WRK17 (Fig. 2) and KRRW18 (Fig. 3) send the
    /// tables before input processing. What crosses the network here is the shape, the triple
    /// offsets (each `lambda xor` a fresh triple bit, uniform) and the rows; the input masks to
    /// their owners, the masked inputs, the input labels, every output mask share and the
    /// consistency check stay in [`Party::krrw_evaluate`], so no output is fixed or decodable
    /// before its stage's inputs are given.
    pub fn krrw_garble(&mut self, stage: &Stage) -> Result<Garbled> {
        let mut g = self.krrw_garble_send(stage, false)?;
        self.krrw_receive_rows(stage, &mut g)?;
        Ok(g)
    }

    /// The evaluator's receipt of the garbler's rows; a no-op at the garbler or once received.
    fn krrw_receive_rows(&mut self, stage: &Stage, g: &mut Garbled) -> Result<()> {
        if self.me() != EVALUATOR || g.received {
            return Ok(());
        }
        let ands = stage.circuit.ands;
        // The rows go in pieces (a stage's rows grow with it past any frame a link carries); this
        // party knows their length from its own circuit.
        let table = self.net.recv_chunked(GARBLER, 32 * ands + ands.div_ceil(8))?;
        g.tbits = unpack_bits(&table[32 * ands..], ands)?;
        g.table = table;
        g.received = true;
        Ok(())
    }

    /// The function-dependent part of `stage`: masks for every wire, the opened triple offsets
    /// giving `lambda_a lambda_b` per AND gate, and the garbler's rows to the evaluator (round A
    /// and the garbler's half of round B). With `owner_masks` the input-mask shares go to the
    /// inputs' owners in round A too (a stage run at once). Carried wires must have handles
    /// (their masked values need not exist yet).
    pub(crate) fn krrw_garble_send(&mut self, stage: &Stage, owner_masks: bool) -> Result<Garbled> {
        let me = self.me();
        let n = 2;
        let peer = 1 - me;
        let c = &stage.circuit;
        let nw = c.wires as usize;
        let delta = self.pre.delta;
        let evaluator = me == EVALUATOR;
        if (delta & 1) as usize != me {
            return Err(MpcError::Protocol("two-party garbling needs lsb(Delta) = 0 for the evaluator and 1 for the garbler"));
        }
        if stage.carried.len() != c.carried() {
            return Err(MpcError::Protocol("stage inputs do not match the circuit"));
        }
        let party_inputs = party_inputs(stage);
        let n_fresh = party_inputs.len() + c.ands;
        self.ensure_abits(n_fresh)?;
        self.ensure_triples(c.ands, self.triple_batch)?;
        let fresh = self.pre.pool.take(n_fresh);
        let [ta, tb, tc] = self.take_triples(c.ands);
        let gate_base = self.pre.counter;
        self.pre.counter += c.ands as u64;
        self.pre.evaluated_ands += c.ands as u64;
        let hash = stage_hash(&self.sid, gate_base);

        // ---- Masks for every wire; zero labels of the input wires (garbler).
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
        let mut ands: Vec<(usize, usize, usize)> = Vec::with_capacity(c.ands);
        let mut ef = AuthBits::zeros(n, me, 2 * c.ands);
        for gate in &c.gates {
            match *gate {
                Gate::Xor { a, b, out } => masks.set_xor(out as usize, a as usize, b as usize),
                Gate::Inv { a, out } => masks.set_copy(out as usize, a as usize),
                Gate::And { a, b, out } => {
                    let g = ands.len();
                    masks.set_row(out as usize, &fresh, next_fresh);
                    next_fresh += 1;
                    ef.set_row(2 * g, &masks, a as usize);
                    ef.xor_row(2 * g, &ta, g);
                    ef.set_row(2 * g + 1, &masks, b as usize);
                    ef.xor_row(2 * g + 1, &tb, g);
                    ands.push((a as usize, b as usize, out as usize));
                }
            }
        }

        // ---- Round A: agree on the stage, open the triple offsets (and, run at once, send the
        // input masks to their owners).
        let shape = sha3_256_parts(&[
            &stage.id,
            &c.wires.to_le_bytes(),
            &(c.gates.len() as u64).to_le_bytes(),
            &(c.ands as u64).to_le_bytes(),
            &(c.inputs.len() as u64).to_le_bytes(),
        ]);
        self.net.broadcast(&shape)?;
        self.open_send(&ef)?;
        let input_wires: Vec<u32> = party_inputs.iter().map(|(w, _)| *w).collect();
        let in_rows = wire_rows(&masks, n, me, &input_wires);
        if owner_masks {
            self.send_owner_masks(&in_rows, &party_inputs)?;
        }
        let shapes = self.net.recv_broadcasts()?;
        if shapes[peer] != shape {
            return cheat(Check::PublicInput, peer);
        }
        let ef_open = self.open_recv(&ef)?;
        drop(ef);
        let my_lambda = if owner_masks { Some(self.recv_owner_masks(&in_rows, &party_inputs)?) } else { None };
        drop(in_rows);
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

        // ---- The garbler's rows (to the evaluator).
        if !evaluator {
            let mut rows = Vec::with_capacity(32 * c.ands + c.ands.div_ceil(8));
            let mut bits = vec![0u8; c.ands];
            let mut g = 0usize;
            for gate in &c.gates {
                match *gate {
                    Gate::Xor { a, b, out } => label0[out as usize] = label0[a as usize] ^ label0[b as usize],
                    Gate::Inv { a, out } => label0[out as usize] = label0[a as usize] ^ delta,
                    Gate::And { a, b, out } => {
                        let (a, b, out) = (a as usize, b as usize, out as usize);
                        let j = 2 * g as u64;
                        let [ha0, ha1, hb0, hb1] = hash.hash_n([label0[a], label0[a] ^ delta, label0[b], label0[b] ^ delta], [j, j, j + 1, j + 1]);
                        let share = |w: usize| masks.key(w, EVALUATOR) ^ (delta & mask128(masks.bits[w] == 1));
                        let mut g0 = ha0 ^ ha1 ^ share(b);
                        let mut g1 = hb0 ^ hb1 ^ share(a) ^ label0[a];
                        let sig = sigma.key(g, EVALUATOR) ^ (delta & mask128(sigma.bits[g] == 1));
                        label0[out] = ha0 ^ hb0 ^ share(out) ^ sig;
                        bits[g] = (label0[out] & 1) as u8;
                        if self.fault == Fault::GarbledRow {
                            g0 ^= 1 << 64;
                            g1 ^= 1 << 64;
                            bits[g] ^= 1;
                        }
                        rows.extend_from_slice(&g0.to_le_bytes());
                        rows.extend_from_slice(&g1.to_le_bytes());
                        g += 1;
                    }
                }
            }
            rows.extend_from_slice(&pack_bits(&bits));
            self.net.send_chunked(EVALUATOR, &rows)?;
        }

        // ---- The kept wires' handles: masks and zero labels now, masked values online.
        let mut kept = Vec::with_capacity(stage.keep.len());
        for b in &stage.keep {
            let hnd = self.wires.len() as Handle;
            match *b {
                Bit::Wire(wire) => {
                    self.wires.masks.push_row(&masks, wire as usize);
                    if !evaluator {
                        self.wires.label0.push(label0[wire as usize]);
                    }
                }
                Bit::Const(v) => {
                    self.wires.masks.push_zero();
                    if !evaluator {
                        self.wires.label0.push(delta & mask128(v));
                    }
                }
            }
            self.wires.masked.push(0);
            if evaluator {
                self.wires.labels.push(0);
            }
            kept.push(hnd);
        }
        let in_label0 = if evaluator { Vec::new() } else { party_inputs.iter().map(|(w, _)| label0[*w as usize]).collect() };
        zeroize::Zeroize::zeroize(&mut label0);
        let mut and_rows = AuthBits::new(n, me);
        for (g, &(a, b, out)) in ands.iter().enumerate() {
            and_rows.push_row(&sigma, g);
            and_rows.xor_row(3 * g, &masks, out);
            and_rows.push_row(&masks, a);
            and_rows.push_row(&masks, b);
        }
        let input_wires: Vec<u32> = party_inputs.iter().map(|(w, _)| *w).collect();
        let in_rows = wire_rows(&masks, n, me, &input_wires);
        let out_rows = stage.outputs.iter().map(|o| wire_rows(&masks, n, me, &out_wires(o))).collect();
        Ok(Garbled {
            id: stage.id,
            hash,
            and_rows,
            in_rows,
            out_rows,
            in_label0,
            table: Vec::new(),
            tbits: Vec::new(),
            received: false,
            my_lambda,
            kept,
        })
    }

    /// This party's shares of the masks of the peer's input wires, to the peer (WRK17 steps 5-6).
    /// `in_rows`: the masks of every party input wire, in declaration order.
    fn send_owner_masks(&mut self, in_rows: &AuthBits, party_inputs: &[(u32, usize)]) -> Result<()> {
        let peer = 1 - self.me();
        let at: Vec<u32> = (0..party_inputs.len() as u32).filter(|k| party_inputs[*k as usize].1 == peer).collect();
        if !at.is_empty() {
            let rows = wire_rows(in_rows, 2, self.me(), &at);
            self.send_shares(peer, &rows, false)?;
        }
        Ok(())
    }

    /// The full masks of this party's own input wires, from the peer's checked shares.
    fn recv_owner_masks(&mut self, in_rows: &AuthBits, party_inputs: &[(u32, usize)]) -> Result<Vec<u8>> {
        let me = self.me();
        let at: Vec<u32> = (0..party_inputs.len() as u32).filter(|k| party_inputs[*k as usize].1 == me).collect();
        if at.is_empty() {
            return Ok(Vec::new());
        }
        let rows = wire_rows(in_rows, 2, me, &at);
        let theirs = self.recv_shares(1 - me, &rows)?;
        Ok(rows.bits.iter().zip(&theirs).map(|(l, t)| l ^ t).collect())
    }

    /// The online part of a stage garbled by [`Party::krrw_garble_send`]: input processing
    /// (the input masks to their owners if not sent yet, masked inputs both ways, input labels),
    /// the output mask shares, evaluation, the batched check (rounds D and E), the outputs, and
    /// the kept wires' masked values (and the evaluator's labels). Every wire `stage` carries
    /// must have its masked value: a stage that kept it has run online.
    pub(crate) fn krrw_evaluate(&mut self, stage: &Stage, mut gb: Garbled, my_inputs: &[u8]) -> Result<StageResult> {
        let me = self.me();
        let peer = 1 - me;
        let c = &stage.circuit;
        let nw = c.wires as usize;
        let delta = self.pre.delta;
        let evaluator = me == EVALUATOR;
        if gb.id != stage.id {
            return Err(MpcError::Protocol("the stage garbled is not the stage run"));
        }
        if my_inputs.len() != c.inputs_of(me) || stage.carried.len() != c.carried() {
            return Err(MpcError::Protocol("stage inputs do not match the circuit"));
        }
        let party_inputs = party_inputs(stage);
        let (my_wires, peer_wires) = (owned(&party_inputs, me), owned(&party_inputs, peer));

        // ---- Masked values (and the evaluator's labels) of carried wires.
        let mut masked = vec![0u8; nw];
        let mut labels = if evaluator { vec![0u128; nw] } else { Vec::new() };
        let mut next_carried = 0usize;
        for (wire, src) in &c.inputs {
            if let Source::Carried = src {
                let (wi, h) = (*wire as usize, stage.carried[next_carried] as usize);
                next_carried += 1;
                masked[wi] = self.wires.masked[h];
                if evaluator {
                    labels[wi] = self.wires.labels[h];
                }
            }
        }

        // ---- Round A (garbled ahead): the input masks to their owners.
        let my_lambda = match gb.my_lambda.take() {
            Some(l) => l,
            None => {
                self.send_owner_masks(&gb.in_rows, &party_inputs)?;
                self.recv_owner_masks(&gb.in_rows, &party_inputs)?
            }
        };
        let my_masked: Vec<u8> = my_lambda.iter().zip(my_inputs).map(|(l, x)| l ^ (x & 1)).collect();

        // ---- Round B: masked inputs both ways (a stage run at once: the rows came first).
        self.net.send(peer, pack_bits(&my_masked))?;
        self.krrw_receive_rows(stage, &mut gb)?;
        let theirs = unpack_bits(&self.net.recv(peer)?, peer_wires.len())?;
        for (w, z) in my_wires.iter().zip(&my_masked).chain(peer_wires.iter().zip(&theirs)) {
            masked[*w as usize] = *z;
        }

        // ---- Round C: input labels (to the evaluator) and output mask shares (to recipients).
        let Garbled { ref hash, ref and_rows, ref out_rows, ref in_label0, ref table, ref tbits, ref kept, .. } = gb;
        if !evaluator {
            let mut msg = Vec::with_capacity(16 * party_inputs.len());
            for ((w, _), l0) in party_inputs.iter().zip(in_label0) {
                let mut l = l0 ^ (delta & mask128(masked[*w as usize] == 1));
                if self.fault == Fault::InputLabel {
                    l ^= 1 << 64;
                }
                msg.extend_from_slice(&l.to_le_bytes());
            }
            self.net.send(EVALUATOR, msg)?;
        }
        for (o, rows) in stage.outputs.iter().zip(out_rows) {
            if o.to.contains(&peer) {
                self.send_shares(peer, rows, self.fault == Fault::OutputMask)?;
            }
        }
        // The garbler's input labels, then the output mask shares from the peer, read in the
        // order they were sent; the mask shares are used only after the checks.
        if evaluator {
            let msg = self.net.recv(GARBLER)?;
            if msg.len() != 16 * party_inputs.len() {
                return Err(MpcError::Malformed("input labels"));
            }
            for (k, (w, _)) in party_inputs.iter().enumerate() {
                labels[*w as usize] = u128::from_le_bytes(msg[16 * k..16 * k + 16].try_into().unwrap());
            }
        }
        let mut lambdas: Vec<Option<Vec<u8>>> = Vec::with_capacity(stage.outputs.len());
        for (o, rows) in stage.outputs.iter().zip(out_rows) {
            if o.to.contains(&me) {
                let theirs = self.recv_shares(peer, rows)?;
                lambdas.push(Some(rows.bits.iter().zip(&theirs).map(|(a, b)| a ^ b).collect()));
            } else {
                lambdas.push(None);
            }
        }

        // ---- Evaluation.
        if evaluator {
            let mut g = 0usize;
            for gate in &c.gates {
                match *gate {
                    Gate::Xor { a, b, out } => {
                        let (a, b, out) = (a as usize, b as usize, out as usize);
                        masked[out] = masked[a] ^ masked[b];
                        labels[out] = labels[a] ^ labels[b];
                    }
                    Gate::Inv { a, out } => {
                        masked[out as usize] = masked[a as usize] ^ 1;
                        labels[out as usize] = labels[a as usize];
                    }
                    Gate::And { a, b, out } => {
                        let (a, b, out) = (a as usize, b as usize, out as usize);
                        let j = 2 * g as u64;
                        let g0 = u128::from_le_bytes(table[32 * g..32 * g + 16].try_into().unwrap()) ^ and_rows.mac(3 * g + 2, GARBLER);
                        let g1 = u128::from_le_bytes(table[32 * g + 16..32 * g + 32].try_into().unwrap()) ^ and_rows.mac(3 * g + 1, GARBLER);
                        let (u, v) = (mask128(masked[a] == 1), mask128(masked[b] == 1));
                        let [la, lb] = hash.hash_n([labels[a], labels[b]], [j, j + 1]);
                        let l = la ^ lb ^ and_rows.mac(3 * g, GARBLER) ^ (u & g0) ^ (v & (g1 ^ labels[a]));
                        labels[out] = l;
                        masked[out] = tbits[g] ^ (l & 1) as u8;
                        g += 1;
                    }
                }
            }
        }

        // ---- Round D: the masked AND outputs and the evaluator's check hash.
        let verify = self.fault == Fault::None;
        let c_shares = if evaluator {
            let mut z: Vec<u8> = and_gates(c).map(|(_, _, out)| masked[out]).collect();
            if self.fault == Fault::MaskedOutput && !z.is_empty() {
                z[0] ^= 1;
                let first = and_gates(c).next().expect("an AND gate").2;
                masked[first] ^= 1;
            }
            let cs = check_shares(and_rows, and_gates(c), c.ands, &masked, delta);
            let mut msg = pack_bits(&z);
            msg.extend_from_slice(&mac_digest(&cs, GARBLER));
            self.net.send(GARBLER, msg)?;
            cs
        } else {
            let msg = self.net.recv(EVALUATOR)?;
            if msg.len() != c.ands.div_ceil(8) + 32 {
                return Err(MpcError::Malformed("masked AND outputs"));
            }
            let z = unpack_bits(&msg[..msg.len() - 32], c.ands)?;
            // Replay the circuit on masked values.
            let mut g = 0usize;
            for gate in &c.gates {
                match *gate {
                    Gate::Xor { a, b, out } => masked[out as usize] = masked[a as usize] ^ masked[b as usize],
                    Gate::Inv { a, out } => masked[out as usize] = masked[a as usize] ^ 1,
                    Gate::And { out, .. } => {
                        masked[out as usize] = z[g];
                        g += 1;
                    }
                }
            }
            let cs = check_shares(and_rows, and_gates(c), c.ands, &masked, delta);
            if verify && !ct_eq(&expected_digest(&cs, EVALUATOR, delta), &msg[msg.len() - 32..]) {
                return cheat(Check::Garbling, EVALUATOR);
            }
            // ---- Round E: the garbler's check hash.
            self.net.send(EVALUATOR, mac_digest(&cs, EVALUATOR).to_vec())?;
            cs
        };
        if evaluator {
            let msg = self.net.recv(GARBLER)?;
            if verify && !ct_eq(&expected_digest(&c_shares, GARBLER, delta), &msg) {
                return cheat(Check::Garbling, GARBLER);
            }
        }
        drop(c_shares);

        // ---- Outputs (all checks have passed).
        let mut results: Vec<Option<Vec<u8>>> = Vec::with_capacity(stage.outputs.len());
        for (o, lambda) in stage.outputs.iter().zip(lambdas) {
            let Some(lambda) = lambda else {
                results.push(None);
                continue;
            };
            let mut k = 0;
            let bits: Vec<u8> = o
                .bits
                .iter()
                .map(|b| match b {
                    Bit::Const(v) => u8::from(*v),
                    Bit::Wire(w) => {
                        k += 1;
                        masked[*w as usize] ^ lambda[k - 1]
                    }
                })
                .collect();
            results.push(Some(bits));
        }

        // ---- Kept: the masked values (and the evaluator's labels) of the handles reserved.
        for (b, h) in stage.keep.iter().zip(kept) {
            let h = *h as usize;
            if let Bit::Wire(wire) = *b {
                self.wires.masked[h] = masked[wire as usize];
                if evaluator {
                    self.wires.labels[h] = labels[wire as usize];
                }
            } else if let Bit::Const(v) = *b {
                self.wires.masked[h] = u8::from(v);
            }
        }
        let kept = gb.kept.clone();
        zeroize::Zeroize::zeroize(&mut labels);
        Ok(StageResult { outputs: results, kept })
    }
}

#[cfg(test)]
mod tests {
    use crate::circuit::{Bit, Circuit};
    use crate::garble::{Stage, StageResult};
    use crate::party::{all_ok, local_parties, run_all, Party};
    use crate::session::{application_stage, handshake_stage, open_stage, Config, Mode};
    use pqtlsn_crypto::rng::Prg;
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};

    /// Expected outputs and kept bits of `stage` evaluated in the clear on `inputs` (per party,
    /// in declaration order) and `carried` values.
    fn plain(stage: &Stage, inputs: &[Vec<u8>], carried: &[bool]) -> (Vec<Vec<u8>>, Vec<bool>) {
        let c: &Circuit = &stage.circuit;
        let mut next = vec![0usize; inputs.len()];
        let mut nc = 0;
        let vals: Vec<bool> = c
            .inputs
            .iter()
            .map(|(_, s)| match s {
                crate::circuit::Source::Party(p) => {
                    next[*p] += 1;
                    inputs[*p][next[*p] - 1] == 1
                }
                crate::circuit::Source::Carried => {
                    nc += 1;
                    carried[nc - 1]
                }
            })
            .collect();
        let w = c.eval(&vals);
        let outs = stage.outputs.iter().map(|o| o.bits.iter().map(|b| u8::from(Circuit::read(&w, *b))).collect()).collect();
        let kept = stage.keep.iter().map(|b: &Bit| Circuit::read(&w, *b)).collect();
        (outs, kept)
    }

    /// Differential test on the real circuits: the handshake stage (ML-KEM-1024 decode, G,
    /// HKDF to CHTS/SHTS, master secret kept) and the application-key stage that consumes the
    /// kept master secret, run with identical random inputs through KRRW18 (`run_stage`, two
    /// parties) and through the WRK17 engine (`run_stage_multiparty`, also two
    /// parties), and evaluated in the clear. All three agree on every output, and the opened
    /// master secret agrees with the clear value.
    #[test]
    fn krrw_matches_wrk17_and_the_clear_circuit_on_the_handshake_stages() {
        let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let mut prg = Prg::from_os();
        let (ek_hash, hello) = (prg.seed(), prg.bytes(32));
        let hs = handshake_stage(&cfg, &ek_hash);
        let inputs: Vec<Vec<u8>> = (0..2).map(|p| (0..hs.circuit.inputs_of(p)).map(|_| u8::from(prg.next_bool())).collect()).collect();
        let (want_hs, want_kept) = plain(&hs, &inputs, &[]);
        let want_master = &want_kept[16 * 32..];
        let mut engines: Vec<(Vec<Option<Vec<u8>>>, Vec<Option<Vec<u8>>>)> = Vec::new();
        for wrk in [false, true] {
            let (mut parties, _) = local_parties(2);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let run = |p: &mut Party, st: &Stage, inp: &[u8]| -> crate::error::Result<StageResult> {
                if wrk {
                    p.run_stage_multiparty(st, inp)
                } else {
                    p.run_stage(st, inp)
                }
            };
            let r1 = all_ok(run_all(&mut parties, |p| run(p, &hs, &inputs[p.me()]))).unwrap();
            assert!(r1.iter().all(|r| r.outputs.iter().zip(&want_hs).all(|(g, w)| g.as_ref().is_none_or(|g| g == w))));
            // The handshake stage keeps CHTS || SHTS (16 hl bits) and the master secret.
            let (secrets, master) = r1[0].kept.split_at(16 * 32);
            let (secrets, master) = (secrets.to_vec(), master.to_vec());
            let op = open_stage(&cfg, "handshake-secrets", &secrets, &hello);
            let r_open = all_ok(run_all(&mut parties, |p| run(p, &op, &[]))).unwrap();
            let want_secrets: Vec<u8> = want_kept[..16 * 32].iter().map(|b| u8::from(*b)).collect();
            for r in &r_open {
                assert_eq!(r.outputs[0].as_ref().unwrap(), &want_secrets, "CHTS || SHTS, wrk17 = {wrk}");
            }
            let ap = application_stage(&cfg, &master);
            let mut ap_prg = Prg::new(&[7u8; 32], 0);
            let ap_in: Vec<Vec<u8>> = (0..2).map(|p| (0..ap.circuit.inputs_of(p)).map(|_| u8::from(ap_prg.next_bool())).collect()).collect();
            let (want_ap, _) = plain(&ap, &ap_in, want_master);
            let r2 = all_ok(run_all(&mut parties, |p| run(p, &ap, &ap_in[p.me()]))).unwrap();
            for r in &r2 {
                for (got, want) in r.outputs.iter().zip(&want_ap) {
                    if let Some(g) = got {
                        assert_eq!(g, want, "application output, wrk17 = {wrk}");
                    }
                }
            }
            engines.push((r_open[0].outputs.clone(), r2[0].outputs.clone()));
        }
        assert_eq!(engines[0], engines[1]);
    }

    /// Each party's garbling of `stage` ahead, handed out once per party to the online part.
    fn garble_all(parties: &mut [Party], stage: &Stage) -> std::sync::Mutex<Vec<Option<super::Garbled>>> {
        std::sync::Mutex::new(all_ok(run_all(parties, |p| p.krrw_garble(stage))).unwrap().into_iter().map(Some).collect())
    }

    fn evaluate_all(
        parties: &mut [Party],
        stage: &Stage,
        g: &std::sync::Mutex<Vec<Option<super::Garbled>>>,
        inputs: &[Vec<u8>],
    ) -> Vec<crate::error::Result<StageResult>> {
        run_all(parties, |p| {
            let mine = g.lock().unwrap()[p.me()].take().unwrap();
            p.krrw_evaluate(stage, mine, &inputs[p.me()])
        })
    }

    /// The handshake stage and the application stage that carries its master secret, both garbled
    /// before any input exists (the application stage before the handshake stage has run), then
    /// run online in order, the handshake secrets opened in between: every output agrees with the
    /// clear circuit. A garbling refuses to run as another stage, and a garbler that corrupted its
    /// rows ahead is caught by the evaluator's check online.
    #[test]
    fn stages_garbled_ahead_match_the_clear_circuit_and_a_bad_row_is_caught_online() {
        use crate::error::{Check, MpcError};
        use crate::party::Fault;
        let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let mut prg = Prg::from_os();
        let (ek_hash, hello) = (prg.seed(), prg.bytes(32));
        let hs = handshake_stage(&cfg, &ek_hash);
        let inputs: Vec<Vec<u8>> = (0..2).map(|p| (0..hs.circuit.inputs_of(p)).map(|_| u8::from(prg.next_bool())).collect()).collect();
        let (want_hs, want_kept) = plain(&hs, &inputs, &[]);
        let want_secrets: Vec<u8> = want_kept[..16 * 32].iter().map(|b| u8::from(*b)).collect();

        let (mut parties, _) = local_parties(2);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let hs_g = garble_all(&mut parties, &hs);
        let master = hs_g.lock().unwrap()[0].as_ref().unwrap().kept[16 * 32..].to_vec();
        let ap = application_stage(&cfg, &master);
        let ap_in: Vec<Vec<u8>> = (0..2).map(|p| (0..ap.circuit.inputs_of(p)).map(|_| u8::from(prg.next_bool())).collect()).collect();
        let (want_ap, _) = plain(&ap, &ap_in, &want_kept[16 * 32..]);
        let ap_g = garble_all(&mut parties, &ap);
        println!(
            "handshake stage: {} wires, {} AND gates; application stage: {} wires, {} AND gates",
            hs.circuit.wires, hs.circuit.ands, ap.circuit.wires, ap.circuit.ands
        );

        let r1 = all_ok(evaluate_all(&mut parties, &hs, &hs_g, &inputs)).unwrap();
        assert!(r1.iter().all(|r| r.outputs.iter().zip(&want_hs).all(|(g, w)| g.as_ref().is_none_or(|g| g == w))));
        let op = open_stage(&cfg, "handshake-secrets", &r1[0].kept[..16 * 32], &hello);
        let r_open = all_ok(run_all(&mut parties, |p| p.run_stage(&op, &[]))).unwrap();
        for r in &r_open {
            assert_eq!(r.outputs[0].as_ref().unwrap(), &want_secrets, "CHTS || SHTS");
        }
        let r2 = all_ok(evaluate_all(&mut parties, &ap, &ap_g, &ap_in)).unwrap();
        for r in &r2 {
            for (got, want) in r.outputs.iter().zip(&want_ap) {
                if let Some(g) = got {
                    assert_eq!(g, want, "application output");
                }
            }
        }

        // The handshake stage garbled again; its garbling offered as the application stage's.
        let again = garble_all(&mut parties, &hs);
        let mine = again.lock().unwrap()[1].take().unwrap();
        assert!(matches!(parties[1].krrw_evaluate(&ap, mine, &ap_in[1]), Err(MpcError::Protocol(_))));

        // A garbler that corrupts its rows ahead: the evaluator refuses online.
        let (mut parties, _) = local_parties(2);
        parties[1].inject_fault(Fault::GarbledRow);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let bad = garble_all(&mut parties, &hs);
        let r = evaluate_all(&mut parties, &hs, &bad, &inputs);
        assert!(matches!(r[0], Err(MpcError::Cheat { check: Check::Garbling, .. })), "{:?}", r[0].as_ref().err());
    }
}
