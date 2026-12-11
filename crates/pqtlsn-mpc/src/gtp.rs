//! The asymmetric two-party engine: garble-then-prove (Xie, Yang, Wang, Yu, *Lightweight
//! Authentication of Web Data via Garble-Then-Prove*, USENIX Security 2024; full version ePrint
//! 2023/964, §4: functionality `F_GP2PC` in Fig. 3, protocol `Pi_GP2PC` in Fig. 4).
//!
//! # Why this construction
//!
//! Every secret the notary holds in a session is single-use: its share of the ephemeral ML-KEM
//! (and X25519) key, its Poly1305 and Shamir randomness. Once the prover has committed to the
//! response ciphertext, the notary can open all of them to the prover. Garble-then-prove spends
//! that fact on one semi-honest garbling plus a VOLE zero-knowledge proof of everything the notary
//! saw. The alternative, dual execution with asymmetric privacy (TLSNotary DEAP,
//! `pb:2026-tlsnotary-docs-dual-execution-asymmetric-privacy-deap.txt`), garbles every circuit
//! twice (once per direction) and defers an equality check; its stated leak is the same ("Alice,
//! if malicious, has potentially learned Bob's entire input") and its second garbling costs as
//! much as the whole proof here. With the abit layer's COTs the proof costs one random
//! authenticated bit and one bit of communication per AND gate (QuickSilver), against 256 bits of
//! garbled table per AND gate; with silent OT under the abit layer it costs almost only the bit.
//!
//! # Roles
//!
//! * The **prover** (party 0) garbles every stage with three-halves garbling and free XOR
//!   ([`crate::threehalves`], Rosulek-Roy 2021: 197 bits per AND gate) under its offset `Delta_0`
//!   (`lsb = 1`), and is the QuickSilver prover.
//! * The **notary** (party 1) evaluates, and is the QuickSilver verifier with key `Delta_1`.
//!
//! Both roles draw on the same pool of two-party authenticated bits ([`crate::abit`], relation
//! `M = K xor x Delta`). A notary row (bit `r`, MAC under `Delta_0`) is an input-wire OT: the
//! notary sends `e = y xor r`, the prover sets the wire's zero-label to its key `xor e Delta_0`,
//! and the notary's MAC is the active label of `y`. A prover row (bit `r`, MAC under `Delta_1`)
//! is a commitment: the prover sends `e = x xor r` and the notary's key becomes `K xor e Delta_1`.
//!
//! # One stage (`Pi_GP2PC` steps 3-7)
//!
//! 1. notary -> prover: `e` for the notary's inputs (omitted when it has none).
//! 2. prover -> notary: the stage id; commitments to the prover's inputs **and to the decoding
//!    bits ("pads") of every output wire that only the prover receives**; the prover's input
//!    labels; the garbled tables; the decoding bits of every wire the notary receives.
//! 3. notary -> prover: for every output wire the prover receives, the value (outputs to both) or
//!    `lsb` of the active label (prover-only outputs, i.e. the value masked by the committed pad),
//!    with a commitment `c = SHA3-256(mu ‖ rho)` to the digest `mu` of those active labels
//!    (`rho` 32 uniform bytes).
//! 4. prover -> notary: `mu'`, the digest of `W^0 xor z Delta_0` for the values `z` it obtained.
//! 5. notary -> prover: `rho` if `mu' = mu`; otherwise an empty message, and the notary aborts.
//!    The prover aborts unless `c` opens to its own `mu'`.
//!
//! Steps 3-5 are the equality test of §4.2's extension to `F^noerr_GP2PC` (there `[HKE12]`; here
//! commit-then-compare in the random oracle model). A notary cannot produce a label it did not
//! evaluate to, and `c` binds it to its labels before it sees `mu'`, so it cannot alter a value
//! the prover receives. The prover learns whether the two digests are equal and nothing else
//! about the notary's labels (`c` hides `mu` under `rho`). One test per stage that gives the
//! prover outputs, so the prover holds checked outputs before it uses any of them (in a two-party
//! session with a joint ChaCha20 request: five tests, one extra round trip and 64 bytes each).
//!
//! Kept wires stay as labels (zero-labels at the prover, active labels at the notary), so a stage
//! can consume the secrets of an earlier one after a pause for public data.
//!
//! The pad commitments are the one departure from Fig. 4, which has no prover-only outputs: there
//! every value the prover obtains is first decoded by the notary ("Any value that needs to be
//! revealed to both parties is revealed to V first", §3.2.2). The request stage gives the prover a
//! private output (its additive share of the Poly1305 `r`). Committing to that wire's decoding bit
//! before the notary sends `lsb` of the active label makes the notary hold the value under a pad
//! the proof binds, so it is covered exactly like an opened value. Without it a cheating garbler
//! could route any secret into a prover-only output and pass the proof.
//!
//! # Reveal and prove (`Pi_GP2PC` steps 8-10), only after the response commitment
//!
//! 6. notary -> prover: all of its stage inputs `y`, and `tau = SHA3-256` of its input labels. The
//!    prover recomputes the labels `W^0 xor y Delta_0` and aborts unless they hash to `tau`, so the
//!    notary cannot open inputs other than the ones it evaluated with. (Fig. 4 step 9, the prover
//!    re-checking its outputs, is not needed: the equality tests of step 5 already fix them.)
//!    `tau` is sent in the clear, as in Fig. 4 step 8: it comes after the response commitment,
//!    together with `y`, and the labels it covers are abit MACs (translated by a constant the
//!    garbler chose, when the stage was garbled ahead), which a garbler cannot skew by a function
//!    of the notary's secrets.
//! 7. prover -> notary: QuickSilver `d_i` for every AND gate of every stage, the circuit being
//!    each stage's circuit with `y` as public constants and the carried wires as IT-MACs.
//! 8. notary -> prover: challenge `chi`. 9. prover -> notary: `(U, V)` and the digest of the MACs
//!    of every wire the notary decoded (value, or value xor committed pad).
//!
//! # Security statement
//!
//! Assumptions: the abit layer's (ML-KEM-1024 endemic base OT, IKNP with the SoftSpokenOT check, as stated
//! in [`crate::abit`]; a party does not learn the other's `Delta`); three-halves privacy and
//! authenticity (Rosulek-Roy, ePrint 2021/749, Thm. 3) for the randomized tweakable circular
//! correlation robust hash [`pqtlsn_crypto::ot::rtccr`] (keyed AES as an ideal permutation, its
//! Lemmas 5 and 6), drawn per stage by the prover and published in the stage header after it
//! garbled; SHA3-256 collision resistance for the batched digests, and SHA3-256 as a random oracle
//! for the commitment of the equality test;
//! QuickSilver soundness `(t + 3) / 2^128` for `t` proved AND gates (ePrint 2021/076 Thm. 2).
//!
//! **Prover's privacy against a malicious notary.** The notary sees: `e` bits masked by the
//! prover's uniform abit bits; one label per wire of an honest garbling (privacy, ZRE15); the
//! decoded outputs it is meant to receive (handshake traffic secrets, request ciphertext and tag,
//! its Shamir share of `SATS_0 xor pad`, the prover's `r` share masked by a uniform pad); a
//! perfectly zero-knowledge proof. The private request bytes enter only as the prover's garbled
//! inputs and as the proof's witness, so the notary learns nothing about them beyond the
//! ciphertext, under a key derived from the prover's ML-KEM share (MLWE). It may still choose its
//! own inputs freely (making the handshake fail) and, in the Gilboa sub-protocols this engine
//! shares with the authenticated one ([`crate::arith`]), choose its error: on the X25519 leg a
//! predicate of its choosing about the ephemeral slope, observed once through the server's
//! `Finished`; on the Poly1305 powers the commitments of [`crate::reqtag`] turn any error into an
//! abort before the tag exists.
//!
//! **What a malicious prover can do.** It can garble any function `f'` of the notary's inputs
//! (and feed any input labels), so during the session every bit it receives may be an arbitrary
//! function of the notary's key share: it *can* learn the handshake secret, and hence every
//! session key including `SATS_0`, **before the response is committed** (`F_GP2PC` gives a
//! corrupted `P` the outputs of `f'`). It can then forge server records. That gains no receipt:
//! each bit it received is one the notary also holds (in the clear, or under a committed pad), and
//! the notary signs only after the proof shows every such bit equals the stage circuits' value on
//! the prover's committed inputs, the notary's own inputs and the carried state; a substituted
//! function fails that with probability `1 - (t + 3) / 2^128`. Its other deviations (wrong input
//! labels, a wrong pad, a false `d_i`, `U`, `V` or opening digest) fail the same check, and the
//! tests in this module and in `tests/asymmetric.rs` show each one refused.
//!
//! **What a deviating garbler learns and still keeps its receipt.** The proof is over values, not
//! labels. A garbler that XORs a value `D` (lsb clear) into a three-halves ciphertext of an AND
//! gate moves the evaluator's output label by `D` or not according to the colours of the gate's
//! operands, i.e. their values xor its own permute bits ([`GtpFault::SkewAnds`]). On a gate whose
//! output no other AND gate reads, every decoded value stays right and the proof verifies; the
//! notary's label of any output wire that gate reaches through XORs then depends on the operands.
//! With the equality test the prover sees only whether the notary's digest equals the one it
//! expects: one bit per test, and the first unequal test ends the session with no receipt. So over
//! a session's `k` tests it learns at most `log2(k + 1)` bits (`k = 5` above), and a prover that
//! ends with a receipt learns only that every test passed: the selective-failure bit
//! (`a_skewing_garbler_learns_one_abort_bit_from_the_label_equality_test`).
//!
//! Until 2026-12-09 (commits up to `736b447`) the notary sent `mu` itself in the clear in step 3,
//! where §4.2 runs an equality test. That is the defect Huang, Katz and Evans warn of for dual
//! execution (IEEE S&P 2012, §III-C): a generator that knows every output-label pair and sees the
//! evaluator's hash can test candidate output values. §4.2 places the test to protect the prover
//! (`F^noerr`), and under its functionality a corrupted prover may learn `f'(x', y)` anyway (§4.1),
//! so the leak broke this module's stronger property (no leak while the cheat keeps its receipt),
//! not Garble-then-Prove's theorem. Against that, the garbler above hashed candidates for the
//! skewed gates' operands and learned, undetected and with a receipt, up to `min(log2 W, 2 T)` bits
//! per stage with outputs to the prover (`W` its work, `T` the skewed gates no other AND gate reads
//! that reach those outputs): about 40 to 48 bits of a 128-bit AES request key (the operands of the
//! last-round S-boxes give its last round key nearly byte by byte), at most about 48 of the 256 bits
//! of the resumption engine's `Sb(hs)`, top-carry bits of the ChaCha20 request key, roughly 20
//! coefficients of the notary's ML-KEM key-generation shares (MLWE intact), and nothing about the
//! handshake secret or `SATS_0`. No secret whole, no forged receipt, and nothing carried across
//! sessions (every input of the notary is single-use). The proved tail ([`crate::tailproof`],
//! from `736b447`) additionally gave the garbler, through the reverse proof's `(U, V)`, up to
//! about 56 operand bits of the last compression that derives `CATS_1` per session (plus about a
//! third of `log2 W`), against at least 200 bits it never reaches (independent review
//! `PQTLSN_OPUS_GTP_LABEL_REVIEW`, F1 and F2).
//!
//! So this engine gives **no forged receipt** but **not peek resistance**: a prover that learns
//! the keys early can read the response and walk away, indistinguishable from a dropped
//! connection, and retry with a new session. The authenticated engine ([`crate::garble`]) gives
//! both. Receipts carry the engine identity so a verifier can refuse asymmetric receipts where it
//! needs the anti-reroll property.
//!
//! **When the notary signs.** Only if, in this order: (a) the hellos bind the joint key share and
//! the server flight verifies under the notary's own policy with the opened `SHTS` (shared session
//! code); (b) the statement matches the notary's own view (group, suite, certificate digest, its
//! request commitment over the records it decoded, its response commitment, fixed before it
//! revealed anything); (c) after it revealed its inputs, the QuickSilver proof of every stage
//! verifies. No statement is signed twice and nothing is revealed twice.

use crate::abit::{pack_bits, unpack_bits, AuthBits};
use crate::circuit::{Bit, Circuit, Gate, Gates, Packed, Source};
use crate::error::{cheat, Check, MpcError, Result};
use crate::garble::{Handle, Output, Stage, StageResult};
use crate::party::Party;
use crate::quicksilver::{commit_ands, PBit, Prover, Verifier, MASK_BITS};
use crate::threehalves::{self, GarbledAnd, Tables};
use pqtlsn_crypto::ct::{ct_eq, mask128};
use pqtlsn_crypto::keccak::Sponge;
use pqtlsn_crypto::ot::rtccr::SlicedHash;
use zeroize::Zeroize;

/// The garbler and prover.
pub const PROVER: usize = 0;
/// The evaluator and verifier.
pub const NOTARY: usize = 1;

/// A deliberate deviation, for tests that show the honest side refusing. Injected only with
/// `Gtp::inject_fault`, under `cfg(test)` or the `fault-injection` feature.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum GtpFault {
    #[default]
    None,
    /// (Prover) garble the first AND gate as `a & !b`: a different function.
    WrongFunction,
    /// (Prover) send the label of the flipped value for its first input wire, while committing
    /// to the true value.
    WrongInput,
    /// (Prover) commit to the flipped pad of its first prover-only output wire.
    WrongPad,
    /// (Prover) send a stage id for other public data.
    StageId,
    /// (Prover) flip the first QuickSilver `d_i`.
    ProofD,
    /// (Prover) flip a bit of `U`.
    ProofU,
    /// (Prover) flip a bit of the opening digest.
    ProofOpening,
    /// (Notary) return a flipped first output bit to the prover.
    NotaryWrongOutput,
    /// (Notary) reveal its first input bit flipped.
    NotaryWrongReveal,
    /// (Prover) after garbling stage `fault_stage`, XOR `D0_k` (bit 0 clear) into ciphertext
    /// `g[0]` and `D1_k` into `g[1]` of its `k`-th AND gate ([`skew`]). Every decoded value stays
    /// right; the evaluator's output label of gate `k` moves by `c_a D0_k ‖ c_b D1_k`, with
    /// `(c_a, c_b)` the colours of its operands (each operand's value xor the garbler's permute
    /// bit). On a stage whose AND outputs no other AND gate reads, the forward proof still
    /// verifies: the label-skew deviation of review F1.
    SkewAnds,
    /// (Prover) send output bit `i` of an opened attestation ([`Gtp::attest_open`]) flipped, for
    /// `i` the index given to [`Gtp::inject_fault`] (counted over the wires the notary decodes).
    OpenedOutput,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// Stages may run.
    Session,
    /// The notary's inputs were opened; no stage may run.
    Revealed,
    /// The proof verified.
    Proven,
}

/// Who receives an output.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Vis {
    Both,
    Notary,
    Prover,
    Nobody,
}

fn vis(o: &Output) -> Vis {
    match (o.to.contains(&PROVER), o.to.contains(&NOTARY)) {
        (true, true) => Vis::Both,
        (false, true) => Vis::Notary,
        (true, false) => Vis::Prover,
        (false, false) => Vis::Nobody,
    }
}

fn wires(o: &Output) -> impl Iterator<Item = usize> + '_ {
    o.bits.iter().filter_map(|b| if let Bit::Wire(w) = b { Some(*w as usize) } else { None })
}

/// Wires the prover alone receives, in output order: each gets a committed pad.
fn prover_only(outputs: &[Output]) -> Vec<usize> {
    outputs.iter().filter(|o| vis(o) == Vis::Prover).flat_map(wires).collect()
}

/// Random authenticated bits one stage draws from the pool: the notary's inputs, the prover's
/// commitments (inputs and pads), and one per AND gate for the proof.
#[must_use]
pub fn abits_for(stage: &Stage) -> usize {
    let c = &stage.circuit;
    c.inputs_of(PROVER) + c.inputs_of(NOTARY) + prover_only(&stage.outputs).len() + c.ands
}

/// What a stage leaves for the proof.
struct Record {
    /// The slot-compiled stage circuit, packed (8 B/gate) until the proof.
    circuit: Packed,
    carried: Vec<Handle>,
    outputs: Vec<Output>,
    keep: Vec<Bit>,
    /// Notary: its private inputs (revealed later). Prover: unused.
    inputs: Vec<u8>,
    /// Prover: the committed bits (its inputs, then the pads).
    commit_bits: Vec<u8>,
    /// Prover: their MACs under `Delta_1`. Notary: its keys.
    commit_macs: Vec<u128>,
    /// Notary: the value it holds for each wire it decoded, in output order (the masked value for
    /// prover-only wires).
    seen: Vec<u8>,
    /// Prover: zero-labels of the notary's input wires. Notary: its active labels for them.
    notary_labels: Vec<u128>,
}

impl Drop for Record {
    fn drop(&mut self) {
        self.inputs.zeroize();
        self.commit_bits.zeroize();
        self.commit_macs.zeroize();
        self.notary_labels.zeroize();
    }
}

/// A stage between its garbling and its online part.
struct Garbled {
    id: [u8; 32],
    /// The stage's position among this party's stages (for stage-level faults).
    stage_index: usize,
    /// The slot-compiled circuit, packed.
    circuit: Packed,
    delta: u128,
    carried: Vec<Handle>,
    outputs: Vec<Output>,
    keep: Vec<Bit>,
    /// Handles of the kept wires, if assigned when garbling ahead.
    kept: Vec<Handle>,
    hash: SlicedHash,
    /// Three-halves gate-number base (gate `g` uses tweaks `3g .. 3g + 2`).
    base: u64,
    /// Pool rows: the notary's input OTs, and the prover's commitments (inputs, then pads).
    vrows: AuthBits,
    crows: AuthBits,
    np: usize,
    nv: usize,
    /// Notary input labels are independent of `e` and translated online.
    translate: bool,
    /// Prover: zero-labels of the input wires (`input_wires` order) and the slot array after
    /// garbling; its committed pads.
    in_label0: Vec<u128>,
    label0: Vec<u128>,
    pads: Vec<u8>,
    /// Notary: its active labels, and the stored tables of a stage garbled ahead.
    act: Vec<u128>,
    tables: Vec<Vec<GarbledAnd>>,
    /// The prover's committed input bits (prover) or their `e` (notary); the pads' `e` (notary);
    /// the decoding bits of the notary's outputs (notary).
    e_in: Vec<u8>,
    e_pad: Vec<u8>,
    decode: Vec<u8>,
    /// Prover: zero-labels of the notary's input wires. Notary: its active labels for them.
    notary_labels: Vec<u128>,
}

impl Drop for Garbled {
    fn drop(&mut self) {
        self.in_label0.zeroize();
        self.label0.zeroize();
        self.act.zeroize();
        self.e_in.zeroize();
        self.notary_labels.zeroize();
    }
}

/// Wires the notary decodes (outputs to it, alone or with the prover), in output order.
fn notary_wires(outputs: &[Output]) -> Vec<usize> {
    outputs.iter().filter(|o| matches!(vis(o), Vis::Both | Vis::Notary)).flat_map(wires).collect()
}

/// One party's state of the asymmetric engine.
pub struct Gtp {
    /// Session wires: zero-labels at the prover, active labels at the notary.
    labels: Vec<u128>,
    records: Vec<Record>,
    /// Stages garbled ahead of their inputs ([`Gtp::pregarble`]).
    pending: Vec<Garbled>,
    phase: Phase,
    pub(crate) fault: GtpFault,
    /// The stage (counted from zero) at which a stage-level fault applies.
    pub(crate) fault_stage: usize,
    /// Prover, after the reveal: the notary's revealed inputs `y`, and the clear value of every
    /// kept wire (by handle), from which stages attested after the reveal are evaluated.
    revealed_y: Vec<u8>,
    clear: Vec<u8>,
    /// Tests: the prover's view of output processing, for the label-skew tests.
    #[cfg(test)]
    probe: Probe,
}

/// Prover, tests only: what output processing showed it, stage by stage.
#[cfg(test)]
#[derive(Default)]
struct Probe {
    /// Per stage: the labels it expects for the wires it receives (`W^0 xor z Delta_0`).
    expected: Vec<Vec<u128>>,
    /// Per stage: every message it received from the notary in output processing.
    received: Vec<Vec<Vec<u8>>>,
    /// Per stage: the zero-labels of the notary's input wires.
    notary_labels: Vec<Vec<u128>>,
}

impl Default for Gtp {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Gtp {
    fn drop(&mut self) {
        self.labels.zeroize();
        self.revealed_y.zeroize();
        self.clear.zeroize();
    }
}

/// `c` with its first AND gate computing `a & !b` (an inserted NOT on a fresh last wire).
fn with_first_and_negated(c: &Circuit) -> Circuit {
    let mut c2 = c.clone();
    let fresh = c2.wires;
    c2.wires += 1;
    if let Some(i) = c2.gates.iter().position(|g| matches!(g, Gate::And { .. })) {
        let Gate::And { a, b, out } = c2.gates[i] else { unreachable!() };
        c2.gates[i] = Gate::And { a, b: fresh, out };
        c2.gates.insert(i, Gate::Inv { a: b, out: fresh });
    }
    c2
}

fn label_digest(labels: impl Iterator<Item = u128>) -> [u8; 32] {
    let mut h = Sponge::new(136, 0x06);
    h.absorb(b"pqtlsn/gtp/labels");
    for l in labels {
        h.absorb(&l.to_le_bytes());
    }
    let mut d = [0u8; 32];
    h.squeeze(&mut d);
    d
}

/// The notary's commitment to its label digest `mu` with opening `rho`.
fn label_commit(mu: &[u8; 32], rho: &[u8]) -> [u8; 32] {
    let mut h = Sponge::new(136, 0x06);
    h.absorb(b"pqtlsn/gtp/label-commit");
    h.absorb(mu);
    h.absorb(rho);
    let mut c = [0u8; 32];
    h.squeeze(&mut c);
    c
}

impl Gtp {
    /// Make this side deviate as `fault` says, at stage `stage` for stage-level faults. For tests.
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn inject_fault(&mut self, fault: GtpFault, stage: usize) {
        self.fault = fault;
        self.fault_stage = stage;
    }

    #[must_use]
    pub fn new() -> Self {
        Self {
            labels: Vec::new(),
            records: Vec::new(),
            pending: Vec::new(),
            phase: Phase::Session,
            fault: GtpFault::None,
            fault_stage: 0,
            revealed_y: Vec::new(),
            clear: Vec::new(),
            #[cfg(test)]
            probe: Probe::default(),
        }
    }

    /// Whether the reveal-and-prove phase completed with an accepted proof.
    #[must_use]
    pub fn proven(&self) -> bool {
        self.phase == Phase::Proven
    }

    /// Whether the notary's inputs have been opened.
    #[must_use]
    pub fn revealed(&self) -> bool {
        self.phase != Phase::Session
    }

    /// AND gates the proof will cover so far.
    #[must_use]
    pub fn proof_ands(&self) -> usize {
        self.records.iter().map(|r| r.circuit.ands()).sum()
    }

    /// Evaluate `stage`: the prover garbles, the notary evaluates. `my_inputs` are this party's
    /// private input bits (one per byte) in the circuit's declaration order. If `stage` was
    /// garbled ahead ([`Gtp::pregarble`]), only its online part runs.
    ///
    /// The circuit is first compiled to reused storage slots ([`Circuit::compile_slots`]), so
    /// every label array has one entry per *live* value; tables go over the wire in chunks of
    /// [`CHUNK_ANDS`] AND gates as they are produced, and the notary evaluates each chunk as it
    /// arrives.
    pub fn run_stage(&mut self, party: &mut Party, stage: &Stage, my_inputs: &[u8]) -> Result<StageResult> {
        if self.pending.iter().any(|g| g.id == stage.id) {
            return self.run_pregarbled(party, &stage.id, my_inputs);
        }
        let me = party.me();
        let (mut g, compiled) = self.setup(party, stage)?;
        if my_inputs.len() != if me == PROVER { g.np } else { g.nv } {
            return Err(MpcError::Protocol("stage inputs do not match the circuit"));
        }
        // ---- Round 1: the notary derandomises its input OTs. ----
        let e_v = Self::notary_e(party, &g, my_inputs)?;
        if me == PROVER {
            // ---- Round 2: header with the input labels, table chunks as garbled, trailer. ----
            self.prover_input_labels(party, &mut g, stage, Some(&e_v));
            let mut head = self.header(&g);
            head.extend(self.prover_inputs(&mut g, my_inputs, None));
            party.net.send(NOTARY, head)?;
            self.prover_garble(party, &mut g, compiled.as_ref())?;
        } else {
            drop(compiled);
            let head = party.net.recv(PROVER)?;
            let rest = self.check_header(&mut g, &head)?;
            g.act = vec![0u128; g.circuit.wires() as usize];
            self.notary_inputs(&mut g, stage.carried.as_slice(), rest, my_inputs, &e_v)?;
            let chunks = g.circuit.ands().div_ceil(CHUNK_ANDS).max(1);
            let mut pos = threehalves::Position::start(g.base);
            for i in 0..chunks {
                let t = Self::recv_chunk(party, &g, i, chunks)?;
                threehalves::evaluate_chunk(&g.circuit, &g.hash, &mut g.act, &mut pos, &t);
            }
            if !pos.done(&g.circuit) {
                return Err(MpcError::Malformed("garbled tables"));
            }
            self.notary_trailer(party, &mut g)?;
        }
        self.finish(party, g, my_inputs, &e_v)
    }

    /// Garble `stage` before its inputs exist: the prover sends the whole garbled circuit now, and
    /// [`Gtp::run_pregarbled`] later costs one input flight each way and the outputs. Returns the
    /// handles of the kept wires, which later stages may carry before this one has run online.
    ///
    /// The notary's input wires get independent zero-labels `L`; once the notary sends
    /// `e = y xor r` for its abit row `(r, M = K xor r Delta_0)`, the prover sends the translation
    /// `T = L xor K xor e Delta_0` and the notary's active label is `M xor T = L xor y Delta_0`.
    /// `T` is uniform to the notary (it is masked by `L`), and the notary still cannot compute the
    /// other label without `Delta_0`: the input-wire OT keeps the properties it has when the
    /// prover garbles with `K xor e Delta_0` directly (the "offline garbling with online input
    /// translation" of Xie, Yang, Wang, Yu, ePrint 2023/964 §4: their garbling is
    /// input-independent and preprocessed).
    pub fn pregarble(&mut self, party: &mut Party, stage: &Stage) -> Result<Vec<Handle>> {
        let me = party.me();
        let (mut g, compiled) = self.setup(party, stage)?;
        g.translate = true;
        if me == PROVER {
            self.prover_input_labels(party, &mut g, stage, None);
            party.net.send(NOTARY, self.header(&g))?;
            self.prover_garble(party, &mut g, compiled.as_ref())?;
            drop(compiled);
            g.kept = g
                .keep
                .iter()
                .map(|b| {
                    self.push_label(match *b {
                        Bit::Wire(w) => g.label0[w as usize],
                        Bit::Const(v) => party.pre.delta & mask128(v),
                    })
                })
                .collect();
        } else {
            drop(compiled);
            let head = party.net.recv(PROVER)?;
            if !self.check_header(&mut g, &head)?.is_empty() {
                return Err(MpcError::Malformed("garbled stage header"));
            }
            let chunks = g.circuit.ands().div_ceil(CHUNK_ANDS).max(1);
            for i in 0..chunks {
                let t = Self::recv_chunk(party, &g, i, chunks)?;
                g.tables.push(t);
            }
            self.notary_trailer(party, &mut g)?;
            g.kept = g.keep.iter().map(|_| self.push_label(0)).collect();
        }
        let kept = g.kept.clone();
        self.pending.push(g);
        Ok(kept)
    }

    /// The online part of a stage garbled by [`Gtp::pregarble`] with id `id`: one flight of input
    /// bits from the notary, one of input labels and translations from the prover, evaluation of
    /// the stored tables, and the outputs.
    pub fn run_pregarbled(&mut self, party: &mut Party, id: &[u8; 32], my_inputs: &[u8]) -> Result<StageResult> {
        let me = party.me();
        if self.phase != Phase::Session {
            return Err(MpcError::Protocol("the notary's inputs were already revealed"));
        }
        let at = self.pending.iter().position(|g| &g.id == id).ok_or(MpcError::Protocol("no stage was garbled under this id"))?;
        let mut g = self.pending.remove(at);
        if my_inputs.len() != if me == PROVER { g.np } else { g.nv } {
            return Err(MpcError::Protocol("stage inputs do not match the circuit"));
        }
        let e_v = Self::notary_e(party, &g, my_inputs)?;
        let carried = g.carried.clone();
        if me == PROVER {
            let msg = self.prover_inputs(&mut g, my_inputs, Some(&e_v));
            party.net.send(NOTARY, msg)?;
        } else {
            let msg = party.net.recv(PROVER)?;
            g.act = vec![0u128; g.circuit.wires() as usize];
            self.notary_inputs(&mut g, &carried, &msg, my_inputs, &e_v)?;
            let mut pos = threehalves::Position::start(g.base);
            for t in core::mem::take(&mut g.tables) {
                threehalves::evaluate_chunk(&g.circuit, &g.hash, &mut g.act, &mut pos, &t);
            }
            if !pos.done(&g.circuit) {
                return Err(MpcError::Malformed("garbled tables"));
            }
        }
        self.finish(party, g, my_inputs, &e_v)
    }

    /// Stages garbled ahead and not yet run.
    #[must_use]
    pub fn pregarbled(&self) -> usize {
        self.pending.len()
    }

    /// A stage the proof covers but nobody garbles: the prover commits to its inputs (one flight,
    /// `e = x xor r` on its commitment rows), and the proof shows that every output bit is zero
    /// on those inputs and the carried wires, at one authenticated bit and one bit of traffic per
    /// AND gate (QuickSilver), with no garbled table. It asserts a relation between values the
    /// computation already holds, which the prover could otherwise choose freely: the resumption
    /// engine's inner HMAC digests ([`crate::resumption::attest_stage`]). An attested stage has no
    /// notary input (the notary's values are constants of its circuit), keeps nothing, and its
    /// outputs go to the notary alone; it may carry only wires of stages already run (the proof
    /// replays the stages in the order they ran).
    pub fn attest(&mut self, party: &mut Party, stage: &Stage, my_inputs: &[u8]) -> Result<()> {
        if party.n() != 2 {
            return Err(MpcError::Protocol("the asymmetric engine runs between a prover and one notary"));
        }
        if self.phase != Phase::Session {
            return Err(MpcError::Protocol("the notary's inputs were already revealed"));
        }
        let known: usize = self.records.iter().map(|r| r.keep.len()).sum();
        if stage.carried.len() != stage.circuit.carried() || stage.carried.iter().any(|h| *h as usize >= known) {
            return Err(MpcError::Protocol("an attested stage carries only wires of stages already run"));
        }
        let shape = stage.circuit.inputs_of(NOTARY) == 0
            && stage.keep.is_empty()
            && stage.outputs.iter().all(|o| o.to == [NOTARY])
            && !stage.outputs.iter().flat_map(|o| &o.bits).any(|b| matches!(b, Bit::Const(true)));
        if !shape {
            return Err(MpcError::Protocol("an attested stage has no notary input, keeps nothing, and asserts zeros to the notary"));
        }
        let (compiled, outputs, _) = compile(stage);
        let np = compiled.inputs_of(PROVER);
        if my_inputs.len() != if party.me() == PROVER { np } else { 0 } {
            return Err(MpcError::Protocol("stage inputs do not match the circuit"));
        }
        party.ensure_abits(np)?;
        let crows = party.pre.pool.take(np);
        let delta = party.pre.delta;
        let mut record = Record {
            circuit: Packed::new(&compiled).ok_or(MpcError::Protocol("a stage needs more than 2^20 live values"))?,
            carried: stage.carried.clone(),
            outputs,
            keep: Vec::new(),
            inputs: Vec::new(),
            commit_bits: Vec::new(),
            commit_macs: Vec::new(),
            seen: Vec::new(),
            notary_labels: Vec::new(),
        };
        if party.me() == PROVER {
            let x: Vec<u8> = my_inputs.iter().map(|b| b & 1).collect();
            let e: Vec<u8> = x.iter().zip(&crows.bits).map(|(x, r)| x ^ r).collect();
            party.net.send(NOTARY, pack_bits(&e))?;
            record.commit_macs = (0..np).map(|i| crows.mac(i, NOTARY)).collect();
            record.commit_bits = x;
        } else {
            let e = unpack_bits(&party.net.recv(PROVER)?, np)?;
            record.commit_macs = (0..np).map(|i| crows.key(i, PROVER) ^ (delta & mask128(e[i] == 1))).collect();
            record.seen = vec![0; notary_wires(&record.outputs).len()];
        }
        self.records.push(record);
        Ok(())
    }

    /// Labels of the notary's input wires of the last stage run, in input order: zero-labels at
    /// the prover, active labels at the notary (abit MACs under `Delta_0`, translated when the
    /// stage was garbled ahead), so not skewable by the garbler beyond a known constant.
    pub(crate) fn last_notary_input_labels(&self) -> &[u128] {
        self.records.last().map_or(&[], |r| &r.notary_labels)
    }

    fn push_label(&mut self, l: u128) -> Handle {
        self.labels.push(l);
        (self.labels.len() - 1) as Handle
    }

    /// Checks, slot compilation, the pool rows and the garbling's gate-number base of one stage.
    /// The full compiled circuit is returned only when a test garbles a wrong function from it;
    /// otherwise it is dropped here and the prover garbles from the packed form (8 bytes per gate
    /// instead of 16: the 16-byte copy of the handshake stage, about 48 MB, is not held while it is garbled).
    fn setup(&mut self, party: &mut Party, stage: &Stage) -> Result<(Garbled, Option<Circuit>)> {
        if party.n() != 2 {
            return Err(MpcError::Protocol("the asymmetric engine runs between a prover and one notary"));
        }
        if self.phase != Phase::Session {
            return Err(MpcError::Protocol("the notary's inputs were already revealed"));
        }
        if party.me() == PROVER && party.pre.delta & 1 == 0 {
            return Err(MpcError::Protocol("the garbler's Delta needs lsb 1; set it before setup_ot"));
        }
        if stage.carried.len() != stage.circuit.carried() || stage.carried.iter().any(|h| *h as usize >= self.labels.len()) {
            return Err(MpcError::Protocol("unknown session wire"));
        }
        if self.pending.iter().any(|g| g.id == stage.id) {
            return Err(MpcError::Protocol("a stage with this id is already garbled"));
        }
        let (compiled, outputs, keep) = compile(stage);
        let (np, nv) = (compiled.inputs_of(PROVER), compiled.inputs_of(NOTARY));
        let n_commit = np + prover_only(&outputs).len();
        party.ensure_abits(nv + n_commit)?;
        let vrows = party.pre.pool.take(nv);
        let crows = party.pre.pool.take(n_commit);
        // Gate numbers come from the party's tweak counter, which persists across the sessions of
        // a pair (same Delta_0), so no tweak is ever used twice; the hash is also fresh per stage.
        let base = party.pre.counter;
        party.pre.counter += compiled.ands as u64;
        let hash = if party.me() == PROVER { SlicedHash::new(party.prg.next_u128(), party.prg.next_u128()) } else { SlicedHash::new(0, 0) };
        let g = Garbled {
            id: stage.id,
            stage_index: self.records.len() + self.pending.len(),
            circuit: Packed::new(&compiled).ok_or(MpcError::Protocol("a stage needs more than 2^20 live values"))?,
            delta: party.pre.delta,
            carried: stage.carried.clone(),
            outputs,
            keep,
            kept: Vec::new(),
            hash,
            base,
            vrows,
            crows,
            np,
            nv,
            translate: false,
            in_label0: Vec::new(),
            label0: Vec::new(),
            pads: Vec::new(),
            act: Vec::new(),
            tables: Vec::new(),
            e_in: Vec::new(),
            e_pad: Vec::new(),
            decode: Vec::new(),
            notary_labels: Vec::new(),
        };
        let keep_full = self.fault == GtpFault::WrongFunction && party.me() == PROVER;
        Ok((g, keep_full.then_some(compiled)))
    }

    fn fault_at(&self, g: &Garbled, f: GtpFault) -> bool {
        self.fault == f && self.fault_stage == g.stage_index
    }

    /// Round 1: the notary's `e = y xor r` for its input wires (nothing if it has none).
    fn notary_e(party: &mut Party, g: &Garbled, my_inputs: &[u8]) -> Result<Vec<u8>> {
        if g.nv == 0 {
            Ok(Vec::new())
        } else if party.me() == NOTARY {
            let e: Vec<u8> = my_inputs.iter().zip(&g.vrows.bits).map(|(y, r)| (y & 1) ^ r).collect();
            party.net.send(PROVER, pack_bits(&e))?;
            Ok(e)
        } else {
            unpack_bits(&party.net.recv(NOTARY)?, g.nv)
        }
    }

    /// Prover: the zero-labels of every input wire, in `input_wires` order. A notary input wire
    /// gets `K xor e Delta_0` when `e` is known, an independent label (translated online) if not.
    fn prover_input_labels(&self, party: &mut Party, g: &mut Garbled, stage: &Stage, e_v: Option<&[u8]>) {
        let delta = party.pre.delta;
        g.translate = e_v.is_none();
        g.label0 = vec![0u128; g.circuit.wires() as usize];
        let wires: Vec<(usize, Source)> = threehalves::input_wires(&g.circuit).collect();
        let (mut kv, mut kc) = (0usize, 0usize);
        for (w, src) in wires {
            let l = match src {
                Source::Party(PROVER) => party.prg.next_u128(),
                Source::Party(_) => {
                    let l = match e_v {
                        Some(e) => g.vrows.key(kv, NOTARY) ^ (delta & mask128(e[kv] == 1)),
                        None => party.prg.next_u128(),
                    };
                    g.notary_labels.push(l);
                    kv += 1;
                    l
                }
                Source::Carried => {
                    kc += 1;
                    self.labels[stage.carried[kc - 1] as usize]
                }
            };
            g.label0[w] = l;
            g.in_label0.push(l);
        }
    }

    fn header(&self, g: &Garbled) -> Vec<u8> {
        let mut head = Vec::with_capacity(HEADER);
        head.extend_from_slice(&g.id);
        if self.fault_at(g, GtpFault::StageId) {
            head[0] ^= 1;
        }
        let (k, u) = g.hash.params();
        head.extend_from_slice(&k.to_le_bytes());
        head.extend_from_slice(&u.to_le_bytes());
        head
    }

    /// Notary: check the stage id and take the hash's description `(k, u)`; returns the rest of
    /// the message.
    fn check_header<'m>(&self, g: &mut Garbled, head: &'m [u8]) -> Result<&'m [u8]> {
        if head.len() < HEADER {
            return Err(MpcError::Malformed("garbled stage header"));
        }
        if !ct_eq(&head[..32], &g.id) {
            return cheat(Check::PublicInput, PROVER);
        }
        let word = |i: usize| u128::from_le_bytes(head[i..i + 16].try_into().unwrap());
        g.hash = SlicedHash::new(word(32), word(48));
        Ok(&head[HEADER..])
    }

    /// Prover: commitments to its inputs (`e = x xor r` on its commitment rows), the active
    /// labels of its input wires, and with `e_v` the translations of the notary's input labels.
    fn prover_inputs(&self, g: &mut Garbled, my_inputs: &[u8], e_v: Option<&[u8]>) -> Vec<u8> {
        let delta_of = |x: bool, d: u128| d & mask128(x);
        let delta = g.delta;
        let x: Vec<u8> = my_inputs.iter().map(|x| x & 1).collect();
        let e_in: Vec<u8> = x.iter().zip(&g.crows.bits).map(|(x, r)| x ^ r).collect();
        let mut msg = pack_bits(&e_in);
        msg.reserve(16 * g.np + if g.translate { 16 * g.nv } else { 0 });
        let wires: Vec<Source> = threehalves::input_wires(&g.circuit).map(|(_, s)| s).collect();
        let (mut kp, mut kv) = (0usize, 0usize);
        for (src, l) in wires.iter().zip(&g.in_label0) {
            match src {
                Source::Party(PROVER) => {
                    let mut b = x[kp] == 1;
                    if kp == 0 && self.fault_at(g, GtpFault::WrongInput) {
                        b = !b;
                    }
                    msg.extend_from_slice(&(l ^ delta_of(b, delta)).to_le_bytes());
                    kp += 1;
                }
                Source::Party(_) => {
                    if let (true, Some(e)) = (g.translate, e_v) {
                        let t = l ^ g.vrows.key(kv, NOTARY) ^ delta_of(e[kv] == 1, delta);
                        msg.extend_from_slice(&t.to_le_bytes());
                    }
                    kv += 1;
                }
                Source::Carried => {}
            }
        }
        g.e_in = x;
        msg
    }

    /// Notary: its active labels of every input wire from the prover's input message.
    fn notary_inputs(&self, g: &mut Garbled, carried: &[Handle], msg: &[u8], my_inputs: &[u8], e_v: &[u8]) -> Result<()> {
        let pb = g.np.div_ceil(8);
        let want = pb + 16 * g.np + if g.translate { 16 * g.nv } else { 0 };
        if msg.len() != want {
            return Err(MpcError::Malformed("garbled stage inputs"));
        }
        g.e_in = unpack_bits(&msg[..pb], g.np)?;
        let mut at = pb;
        let mut next = || {
            at += 16;
            u128::from_le_bytes(msg[at - 16..at].try_into().unwrap())
        };
        let wires: Vec<(usize, Source)> = threehalves::input_wires(&g.circuit).collect();
        let (mut kv, mut kc) = (0usize, 0usize);
        for (w, src) in wires {
            g.act[w] = match src {
                Source::Party(PROVER) => next(),
                Source::Party(_) => {
                    let m = g.vrows.mac(kv, PROVER) ^ if g.translate { next() } else { 0 };
                    g.notary_labels.push(m);
                    kv += 1;
                    m
                }
                Source::Carried => {
                    kc += 1;
                    self.labels[carried[kc - 1] as usize]
                }
            };
        }
        let _ = (my_inputs, e_v);
        Ok(())
    }

    /// Prover: garble chunk by chunk, sending each; then the trailer (the committed pads of the
    /// prover-only outputs and the decoding bits of the notary's outputs).
    fn prover_garble(&self, party: &mut Party, g: &mut Garbled, full: Option<&Circuit>) -> Result<()> {
        let nw = g.circuit.wires() as usize;
        let skewed = self.fault_at(g, GtpFault::SkewAnds);
        match full.filter(|_| self.fault_at(g, GtpFault::WrongFunction)) {
            Some(c) => {
                g.label0.push(0);
                stream_tables(party, &with_first_and_negated(c), g.delta, g.base, &g.hash, &mut g.label0, false)?;
            }
            None => stream_tables(party, &g.circuit, g.delta, g.base, &g.hash, &mut g.label0, skewed)?,
        }
        g.label0.truncate(nw);
        let p_only = prover_only(&g.outputs);
        g.pads = p_only.iter().map(|w| (g.label0[*w] & 1) as u8).collect();
        if self.fault_at(g, GtpFault::WrongPad) && !g.pads.is_empty() {
            g.pads[0] ^= 1;
        }
        let e_pad: Vec<u8> = g.pads.iter().zip(&g.crows.bits[g.np..]).map(|(x, r)| x ^ r).collect();
        let mut tail = pack_bits(&e_pad);
        let decode: Vec<u8> = notary_wires(&g.outputs).iter().map(|w| (g.label0[*w] & 1) as u8).collect();
        tail.extend_from_slice(&pack_bits(&decode));
        party.net.send(NOTARY, tail)
    }

    fn recv_chunk(party: &mut Party, g: &Garbled, i: usize, chunks: usize) -> Result<Vec<GarbledAnd>> {
        let msg = party.net.recv(PROVER)?;
        let ands = g.circuit.ands();
        let want = if i + 1 < chunks { CHUNK_ANDS } else { ands - (chunks - 1) * CHUNK_ANDS };
        Ok(Tables::from_bytes(&msg, want).ok_or(MpcError::Malformed("garbled tables"))?.gates)
    }

    fn notary_trailer(&self, party: &mut Party, g: &mut Garbled) -> Result<()> {
        let tail = party.net.recv(PROVER)?;
        let n_pad = prover_only(&g.outputs).len();
        let nd = notary_wires(&g.outputs).len();
        if tail.len() != n_pad.div_ceil(8) + nd.div_ceil(8) {
            return Err(MpcError::Malformed("garbled stage trailer"));
        }
        g.e_pad = unpack_bits(&tail[..n_pad.div_ceil(8)], n_pad)?;
        g.decode = unpack_bits(&tail[n_pad.div_ceil(8)..], nd)?;
        Ok(())
    }

    /// Decoding, round 3 (the prover's values with the labels' digest), the kept wires and the
    /// stage's record for the proof.
    fn finish(&mut self, party: &mut Party, mut g: Garbled, my_inputs: &[u8], _e_v: &[u8]) -> Result<StageResult> {
        let delta = party.pre.delta;
        let n_commit = g.np + g.pads.len().max(g.e_pad.len());
        let to_prover: Vec<(usize, bool)> = g
            .outputs
            .iter()
            .filter(|o| matches!(vis(o), Vis::Both | Vis::Prover))
            .flat_map(|o| {
                let both = vis(o) == Vis::Both;
                wires(o).map(move |w| (w, both))
            })
            .collect();
        let mut record = Record {
            circuit: core::mem::replace(
                &mut g.circuit,
                Packed::new(&Circuit { wires: 0, gates: Vec::new(), inputs: Vec::new(), ands: 0 }).expect("empty"),
            ),
            carried: g.carried.clone(),
            outputs: g.outputs.clone(),
            keep: g.keep.clone(),
            inputs: Vec::new(),
            commit_bits: Vec::new(),
            commit_macs: Vec::new(),
            seen: Vec::new(),
            notary_labels: core::mem::take(&mut g.notary_labels),
        };
        let mut results: Vec<Option<Vec<u8>>> = Vec::with_capacity(g.outputs.len());
        let fill = g.kept.is_empty();
        let mut kept = core::mem::take(&mut g.kept);
        if party.me() == PROVER {
            let label0 = &g.label0;
            let mut got: Vec<u8> = Vec::new();
            if !to_prover.is_empty() {
                // ---- Round 3: the values, and the notary's commitment to its labels' digest. ----
                let msg = party.net.recv(NOTARY)?;
                if msg.len() != to_prover.len().div_ceil(8) + 32 {
                    return Err(MpcError::Malformed("outputs to the prover"));
                }
                let vals = unpack_bits(&msg[..msg.len() - 32], to_prover.len())?;
                got = to_prover.iter().zip(&vals).map(|((w, both), v)| if *both { *v } else { v ^ (label0[*w] & 1) as u8 }).collect();
                let labels: Vec<u128> = to_prover.iter().zip(&got).map(|((w, _), z)| label0[*w] ^ (delta & mask128(*z == 1))).collect();
                let mu = label_digest(labels.iter().copied());
                // ---- Round 4: the prover's digest; the notary opens its commitment only if the
                // two are equal (the equality test of §4.2), and aborts otherwise. ----
                party.net.send(NOTARY, mu.to_vec())?;
                let open = party.net.recv(NOTARY)?;
                #[cfg(test)]
                {
                    self.probe.expected.push(labels.clone());
                    self.probe.received.push(vec![msg.clone(), open.clone()]);
                    self.probe.notary_labels.push(record.notary_labels.clone());
                }
                if open.len() != 32 || !ct_eq(&label_commit(&mu, &open), &msg[msg.len() - 32..]) {
                    return cheat(Check::Label, NOTARY);
                }
            }
            let mut k = 0usize;
            for o in &g.outputs {
                if !matches!(vis(o), Vis::Both | Vis::Prover) {
                    results.push(None);
                    continue;
                }
                results.push(Some(
                    o.bits
                        .iter()
                        .map(|b| match b {
                            Bit::Const(v) => u8::from(*v),
                            Bit::Wire(_) => {
                                k += 1;
                                got[k - 1]
                            }
                        })
                        .collect(),
                ));
            }
            if fill {
                for b in &g.keep {
                    kept.push(self.push_label(match *b {
                        Bit::Wire(w) => label0[w as usize],
                        Bit::Const(v) => delta & mask128(v),
                    }));
                }
            }
            record.commit_bits = core::mem::take(&mut g.e_in);
            record.commit_bits.extend_from_slice(&g.pads);
            record.commit_macs = (0..n_commit).map(|i| g.crows.mac(i, NOTARY)).collect();
        } else {
            let act = &g.act;
            record.commit_macs = (0..n_commit)
                .map(|i| g.crows.key(i, PROVER) ^ (delta & mask128((if i < g.np { g.e_in[i] } else { g.e_pad[i - g.np] }) == 1)))
                .collect();
            let mut value = vec![0u8; act.len()];
            for (w, d) in notary_wires(&g.outputs).iter().zip(&g.decode) {
                value[*w] = (act[*w] & 1) as u8 ^ d;
            }
            for o in &g.outputs {
                match vis(o) {
                    Vis::Both | Vis::Notary => record.seen.extend(wires(o).map(|w| value[w])),
                    Vis::Prover => record.seen.extend(wires(o).map(|w| (act[w] & 1) as u8)),
                    Vis::Nobody => {}
                }
            }
            // ---- Round 3: the prover's values, with a commitment to the labels' digest. ----
            if !to_prover.is_empty() {
                let mut vals: Vec<u8> = to_prover.iter().map(|(w, both)| if *both { value[*w] } else { (act[*w] & 1) as u8 }).collect();
                if self.fault_at(&g, GtpFault::NotaryWrongOutput) {
                    vals[0] ^= 1;
                }
                let mu = label_digest(to_prover.iter().map(|(w, _)| act[*w]));
                let rho = party.prg.bytes(32);
                let mut out = pack_bits(&vals);
                out.extend_from_slice(&label_commit(&mu, &rho));
                party.net.send(PROVER, out)?;
                // ---- Round 4: open only to a prover whose digest is equal. ----
                let theirs = party.net.recv(PROVER)?;
                if theirs.len() != 32 || !ct_eq(&mu, &theirs) {
                    value.zeroize();
                    party.net.send(PROVER, Vec::new())?;
                    return cheat(Check::Label, PROVER);
                }
                party.net.send(PROVER, rho)?;
            }
            for o in &g.outputs {
                if !matches!(vis(o), Vis::Both | Vis::Notary) {
                    results.push(None);
                    continue;
                }
                results.push(Some(
                    o.bits
                        .iter()
                        .map(|b| match b {
                            Bit::Const(v) => u8::from(*v),
                            Bit::Wire(w) => value[*w as usize],
                        })
                        .collect(),
                ));
            }
            record.inputs = my_inputs.iter().map(|y| y & 1).collect();
            for (i, b) in g.keep.iter().enumerate() {
                let l = match *b {
                    Bit::Wire(w) => act[w as usize],
                    Bit::Const(_) => 0,
                };
                if fill {
                    kept.push(self.push_label(l));
                } else {
                    self.labels[kept[i] as usize] = l;
                }
            }
            value.zeroize();
        }
        self.records.push(record);
        Ok(StageResult { outputs: results, kept })
    }

    /// The pool rows the proof consumes: one per AND gate of every stage, then the VOPE mask.
    fn proof_rows(&self, party: &mut Party) -> Result<AuthBits> {
        let need = self.proof_ands() + MASK_BITS;
        party.ensure_abits(need)?;
        Ok(party.pre.pool.take(need))
    }

    /// Notary: if `accept`, open every stage input to the prover and verify its proof. Returns
    /// whether a proof was run (and verified); an invalid proof is an error. Call only once the
    /// response commitment is fixed. The two halves are [`Gtp::notary_reveal`] and
    /// [`Gtp::notary_verify`], between which stages may be attested with opened outputs
    /// ([`Gtp::attest_open`]).
    pub fn notary_reveal_and_verify(&mut self, party: &mut Party, accept: bool) -> Result<bool> {
        if !self.notary_reveal(party, accept)? {
            return Ok(self.proven() && accept);
        }
        self.notary_verify(party)
    }

    /// Notary, first half: if `accept`, open every stage input to the prover (with `tau`, the
    /// digest of its input labels). Returns whether it revealed.
    pub fn notary_reveal(&mut self, party: &mut Party, accept: bool) -> Result<bool> {
        if !accept || self.phase != Phase::Session {
            party.net.send(PROVER, Vec::new())?;
            return Ok(false);
        }
        self.phase = Phase::Revealed;
        let mut y: Vec<u8> = self.records.iter().flat_map(|r| r.inputs.iter().copied()).collect();
        let tau = label_digest(self.records.iter().flat_map(|r| r.notary_labels.iter().copied()));
        if self.fault == GtpFault::NotaryWrongReveal && !y.is_empty() {
            y[0] ^= 1;
        }
        let mut msg = pack_bits(&y);
        msg.extend_from_slice(&tau);
        party.net.send(PROVER, msg)?;
        y.zeroize();
        Ok(true)
    }

    /// Notary, second half: receive the proof of every stage (garbled or attested, before or
    /// after the reveal) and verify it. An invalid proof is an error.
    pub fn notary_verify(&mut self, party: &mut Party) -> Result<bool> {
        if self.phase != Phase::Revealed {
            return Err(MpcError::Protocol("the notary verifies once, after it revealed"));
        }
        let rows = self.proof_rows(party)?;
        let total = self.proof_ands();
        let dmsg = party.net.recv(PROVER)?;
        let d = unpack_bits(&dmsg, total)?;
        // The challenge is drawn only now, after every d_i is fixed.
        let chi = party.prg.next_u128();
        party.net.send(PROVER, chi.to_le_bytes().to_vec())?;
        let delta = party.pre.delta;
        let mut verifier = Verifier::new(delta, chi);
        let mut state: Vec<u128> = Vec::new();
        let mut at = 0usize;
        for r in &self.records {
            let c = &r.circuit;
            let (mut kp, mut kv, mut kc) = (0usize, 0usize, 0usize);
            let inputs: Vec<u128> = c
                .inputs()
                .iter()
                .map(|(_, s)| match s {
                    Source::Party(PROVER) => {
                        kp += 1;
                        r.commit_macs[kp - 1]
                    }
                    Source::Party(_) => {
                        kv += 1;
                        verifier.constant(r.inputs[kv - 1] == 1)
                    }
                    Source::Carried => {
                        kc += 1;
                        state[r.carried[kc - 1] as usize]
                    }
                })
                .collect();
            let vole: Vec<u128> = (at..at + c.ands()).map(|i| rows.key(i, PROVER)).collect();
            let keys = verifier.circuit(c, &inputs, &vole, &d[at..at + c.ands()]);
            at += c.ands();
            let (mut s, mut pad) = (0usize, kp);
            for o in &r.outputs {
                let v = vis(o);
                for w in wires(o) {
                    match v {
                        Vis::Both | Vis::Notary => verifier.open(keys[w], r.seen[s] == 1),
                        Vis::Prover => {
                            verifier.open(keys[w] ^ r.commit_macs[pad], r.seen[s] == 1);
                            pad += 1;
                        }
                        Vis::Nobody => continue,
                    }
                    s += 1;
                }
            }
            for b in &r.keep {
                state.push(match *b {
                    Bit::Wire(w) => keys[w as usize],
                    Bit::Const(v) => verifier.constant(v),
                });
            }
        }
        let ans = party.net.recv(PROVER)?;
        if ans.len() != 64 {
            return Err(MpcError::Malformed("proof answer"));
        }
        let u = u128::from_le_bytes(ans[..16].try_into().unwrap());
        let v = u128::from_le_bytes(ans[16..32].try_into().unwrap());
        let opened: [u8; 32] = ans[32..].try_into().unwrap();
        let mask: Vec<u128> = (total..total + MASK_BITS).map(|i| rows.key(i, PROVER)).collect();
        if !verifier.check(&mask, u, v, &opened) {
            return cheat(Check::Proof, PROVER);
        }
        self.phase = Phase::Proven;
        Ok(true)
    }

    /// The prover's inputs of record `r` in declaration order: committed bits, the revealed `y`
    /// (from `yk`), and carried values from `state`.
    fn proof_inputs<T: Copy>(
        r: &Record,
        y: &[u8],
        yk: &mut usize,
        state: &[T],
        committed: impl Fn(usize) -> T,
        public: impl Fn(bool) -> T,
    ) -> Vec<T> {
        let (mut kp, mut kc) = (0usize, 0usize);
        r.circuit
            .inputs()
            .iter()
            .map(|(_, s)| match s {
                Source::Party(PROVER) => {
                    kp += 1;
                    committed(kp - 1)
                }
                Source::Party(_) => {
                    *yk += 1;
                    public(y[*yk - 1] == 1)
                }
                Source::Carried => {
                    kc += 1;
                    state[r.carried[kc - 1] as usize]
                }
            })
            .collect()
    }

    /// Prover: receive the notary's inputs, check them against its labels, and prove every value
    /// the notary decoded. Returns `false` if the notary declined the statement. The two halves
    /// are [`Gtp::prover_accept_reveal`] and [`Gtp::prover_send_proof`].
    pub fn prover_prove(&mut self, party: &mut Party) -> Result<bool> {
        if !self.prover_accept_reveal(party)? {
            return Ok(false);
        }
        self.prover_send_proof(party)
    }

    /// Prover, first half: receive the notary's inputs and check them against its labels; then
    /// evaluate every stage in the clear, so that [`Gtp::kept_clear`] gives the value of every
    /// session wire and [`Gtp::attest_open`] can run. Returns `false` if the notary declined.
    pub fn prover_accept_reveal(&mut self, party: &mut Party) -> Result<bool> {
        let msg = party.net.recv(NOTARY)?;
        if msg.is_empty() {
            return Ok(false);
        }
        if self.phase != Phase::Session {
            return Err(MpcError::Protocol("the notary's inputs were already revealed"));
        }
        let nv: usize = self.records.iter().map(|r| r.notary_labels.len()).sum();
        if msg.len() != nv.div_ceil(8) + 32 {
            return Err(MpcError::Malformed("revealed notary inputs"));
        }
        let y = unpack_bits(&msg[..msg.len() - 32], nv)?;
        let delta = party.pre.delta;
        let tau =
            label_digest(self.records.iter().flat_map(|r| r.notary_labels.iter().copied()).zip(&y).map(|(l, b)| l ^ (delta & mask128(*b == 1))));
        if !ct_eq(&tau, &msg[msg.len() - 32..]) {
            return cheat(Check::Label, NOTARY);
        }
        self.phase = Phase::Revealed;
        let mut state: Vec<u8> = Vec::new();
        let mut yk = 0usize;
        for r in &self.records {
            let inputs = Self::proof_inputs(r, &y, &mut yk, &state, |i| r.commit_bits[i], u8::from);
            let w = eval_clear(&r.circuit, &inputs);
            for b in &r.keep {
                state.push(match *b {
                    Bit::Wire(x) => w[x as usize],
                    Bit::Const(v) => u8::from(v),
                });
            }
        }
        self.clear = state;
        self.revealed_y = y;
        Ok(true)
    }

    /// Prover, after [`Gtp::prover_accept_reveal`]: the clear value of session wire `h`.
    #[must_use]
    pub fn kept_clear(&self, h: Handle) -> Option<u8> {
        if self.phase == Phase::Session {
            None
        } else {
            self.clear.get(h as usize).copied()
        }
    }

    /// A stage the proof covers, attested **after** the notary's reveal and before the proof,
    /// whose outputs are **opened**: the prover evaluates it in the clear on its inputs and the
    /// carried wires, and sends its input commitments (`e = x xor r`) with every output bit; the
    /// notary takes those bits as the values it decoded, and the proof opens each output wire's
    /// MAC against them ([`Verifier::open`]). So the notary learns the outputs and nothing else
    /// about the carried values (QuickSilver's zero knowledge), and a prover that sends a wrong
    /// output bit fails the proof, except with probability `(t + 3) / 2^128`. A relation the honest
    /// prover can state only once it knows the session's secrets (it learns them at the reveal):
    /// a fact about the response ([`crate::fact`]). Like [`Gtp::attest`]: no notary input, keeps
    /// nothing, carries only wires of stages already run; every output goes to the notary (and
    /// may go to the prover too). Returns the outputs (constants included) at both parties.
    pub fn attest_open(&mut self, party: &mut Party, stage: &Stage, my_inputs: &[u8]) -> Result<Vec<Vec<u8>>> {
        if party.n() != 2 {
            return Err(MpcError::Protocol("the asymmetric engine runs between a prover and one notary"));
        }
        if self.phase != Phase::Revealed {
            return Err(MpcError::Protocol("an opened attestation runs after the reveal and before the proof"));
        }
        let known: usize = self.records.iter().map(|r| r.keep.len()).sum();
        if stage.carried.len() != stage.circuit.carried() || stage.carried.iter().any(|h| *h as usize >= known) {
            return Err(MpcError::Protocol("an attested stage carries only wires of stages already run"));
        }
        let shape = stage.circuit.inputs_of(NOTARY) == 0 && stage.keep.is_empty() && stage.outputs.iter().all(|o| o.to.contains(&NOTARY));
        if !shape {
            return Err(MpcError::Protocol("an opened attestation has no notary input, keeps nothing, and opens to the notary"));
        }
        let (compiled, outputs, _) = compile(stage);
        let np = compiled.inputs_of(PROVER);
        if my_inputs.len() != if party.me() == PROVER { np } else { 0 } {
            return Err(MpcError::Protocol("stage inputs do not match the circuit"));
        }
        party.ensure_abits(np)?;
        let crows = party.pre.pool.take(np);
        let delta = party.pre.delta;
        let nw = notary_wires(&outputs);
        let mut record = Record {
            circuit: Packed::new(&compiled).ok_or(MpcError::Protocol("a stage needs more than 2^20 live values"))?,
            carried: stage.carried.clone(),
            outputs,
            keep: Vec::new(),
            inputs: Vec::new(),
            commit_bits: Vec::new(),
            commit_macs: Vec::new(),
            seen: Vec::new(),
            notary_labels: Vec::new(),
        };
        if party.me() == PROVER {
            let x: Vec<u8> = my_inputs.iter().map(|b| b & 1).collect();
            let mut kc = 0usize;
            let mut kp = 0usize;
            let inputs: Vec<u8> = compiled
                .inputs
                .iter()
                .map(|(_, s)| match s {
                    Source::Party(PROVER) => {
                        kp += 1;
                        x[kp - 1]
                    }
                    Source::Carried => {
                        kc += 1;
                        self.clear[stage.carried[kc - 1] as usize]
                    }
                    Source::Party(_) => 0,
                })
                .collect();
            let w = eval_clear(&record.circuit, &inputs);
            let e: Vec<u8> = x.iter().zip(&crows.bits).map(|(x, r)| x ^ r).collect();
            let mut seen: Vec<u8> = nw.iter().map(|i| w[*i]).collect();
            if self.fault == GtpFault::OpenedOutput && self.fault_stage < seen.len() {
                seen[self.fault_stage] ^= 1;
            }
            let mut msg = pack_bits(&e);
            msg.extend_from_slice(&pack_bits(&seen));
            party.net.send(NOTARY, msg)?;
            record.commit_macs = (0..np).map(|i| crows.mac(i, NOTARY)).collect();
            record.commit_bits = x;
            record.seen = seen;
        } else {
            let msg = party.net.recv(PROVER)?;
            if msg.len() != np.div_ceil(8) + nw.len().div_ceil(8) {
                return Err(MpcError::Malformed("opened attestation"));
            }
            let e = unpack_bits(&msg[..np.div_ceil(8)], np)?;
            record.commit_macs = (0..np).map(|i| crows.key(i, PROVER) ^ (delta & mask128(e[i] == 1))).collect();
            record.seen = unpack_bits(&msg[np.div_ceil(8)..], nw.len())?;
        }
        let mut k = 0usize;
        let values = record
            .outputs
            .iter()
            .map(|o| {
                o.bits
                    .iter()
                    .map(|b| match b {
                        Bit::Const(v) => u8::from(*v),
                        Bit::Wire(_) => {
                            k += 1;
                            record.seen[k - 1]
                        }
                    })
                    .collect()
            })
            .collect();
        self.records.push(record);
        Ok(values)
    }

    /// Prover, second half: the proof of every stage, after [`Gtp::prover_accept_reveal`].
    pub fn prover_send_proof(&mut self, party: &mut Party) -> Result<bool> {
        if self.phase != Phase::Revealed {
            return Err(MpcError::Protocol("the prover proves once, after the reveal"));
        }
        let mut y = core::mem::take(&mut self.revealed_y);
        let rows = self.proof_rows(party)?;
        let total = self.proof_ands();
        // Pass 1: clear values and the d_i.
        let mut d: Vec<u8> = Vec::with_capacity(total);
        let (mut at, mut yk) = (0usize, 0usize);
        let mut state: Vec<u8> = Vec::new();
        for r in &self.records {
            let inputs = Self::proof_inputs(r, &y, &mut yk, &state, |i| r.commit_bits[i], u8::from);
            let w = commit_ands(&r.circuit, &inputs, &rows.bits[at..at + r.circuit.ands()], &mut d);
            at += r.circuit.ands();
            for b in &r.keep {
                state.push(match *b {
                    Bit::Wire(x) => w[x as usize],
                    Bit::Const(v) => u8::from(v),
                });
            }
        }
        if self.fault == GtpFault::ProofD && !d.is_empty() {
            d[0] ^= 1;
        }
        party.net.send(NOTARY, pack_bits(&d))?;
        drop(d);
        let chi_msg = party.net.recv(NOTARY)?;
        let chi = u128::from_le_bytes(chi_msg.as_slice().try_into().map_err(|_| MpcError::Malformed("challenge"))?);
        // Pass 2: the MACs, folded into U and V gate by gate.
        let mut prover = Prover::new(chi);
        let (mut at, mut yk) = (0usize, 0usize);
        let mut state: Vec<PBit> = Vec::new();
        for r in &self.records {
            let c = &r.circuit;
            let inputs = Self::proof_inputs(r, &y, &mut yk, &state, |i| PBit { bit: r.commit_bits[i], mac: r.commit_macs[i] }, PBit::constant);
            let vole: Vec<PBit> = (at..at + c.ands()).map(|i| PBit { bit: rows.bits[i], mac: rows.mac(i, NOTARY) }).collect();
            let w = prover.circuit(c, &inputs, &vole);
            at += c.ands();
            let mut pad = c.inputs().iter().filter(|(_, s)| *s == Source::Party(PROVER)).count();
            for o in &r.outputs {
                let v = vis(o);
                for x in wires(o) {
                    match v {
                        Vis::Both | Vis::Notary => prover.open(w[x]),
                        Vis::Prover => {
                            let p = PBit { bit: r.commit_bits[pad], mac: r.commit_macs[pad] };
                            prover.open(PBit { bit: w[x].bit ^ p.bit, mac: w[x].mac ^ p.mac });
                            pad += 1;
                        }
                        Vis::Nobody => {}
                    }
                }
            }
            for b in &r.keep {
                state.push(match *b {
                    Bit::Wire(x) => w[x as usize],
                    Bit::Const(v) => PBit::constant(v),
                });
            }
        }
        let mask: Vec<PBit> = (total..total + MASK_BITS).map(|i| PBit { bit: rows.bits[i], mac: rows.mac(i, NOTARY) }).collect();
        let (mut u, v, mut opened) = prover.finish(&mask);
        if self.fault == GtpFault::ProofU {
            u ^= 1;
        }
        if self.fault == GtpFault::ProofOpening {
            opened[0] ^= 1;
        }
        let mut ans = u.to_le_bytes().to_vec();
        ans.extend_from_slice(&v.to_le_bytes());
        ans.extend_from_slice(&opened);
        party.net.send(NOTARY, ans)?;
        y.zeroize();
        self.clear.zeroize();
        self.phase = Phase::Proven;
        Ok(true)
    }
}

/// Every wire's clear value of `c` on `inputs` (in `c.inputs()` order).
fn eval_clear(c: &impl Gates, inputs: &[u8]) -> Vec<u8> {
    let mut w = vec![0u8; c.wires() as usize];
    for ((wire, _), v) in c.inputs().iter().zip(inputs) {
        w[*wire as usize] = *v;
    }
    for i in 0..c.len() {
        match c.gate(i) {
            Gate::Xor { a, b, out } => w[out as usize] = w[a as usize] ^ w[b as usize],
            Gate::Inv { a, out } => w[out as usize] = w[a as usize] ^ 1,
            Gate::And { a, b, out } => w[out as usize] = w[a as usize] & w[b as usize],
        }
    }
    w
}

/// The skew [`GtpFault::SkewAnds`] puts on the `k`-th AND gate of a stage: `(D0_k, D1_k)`, into
/// ciphertexts `g[0]` and `g[1]`. `D0_k` has bit 0 clear, so the colour bit never moves.
#[cfg_attr(not(any(test, feature = "fault-injection")), allow(dead_code))]
pub(crate) fn skew(k: usize) -> (u64, u64) {
    let mix = |x: u64| {
        let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    (mix(2 * k as u64) & !1, mix(2 * k as u64 + 1))
}

/// Garble `c` chunk by chunk, sending each chunk to the notary as it is produced. With `skewed`
/// (a test deviation, [`GtpFault::SkewAnds`]), every AND gate's tables are skewed by [`skew`].
fn stream_tables(party: &mut Party, c: &impl Gates, delta: u128, base: u64, hash: &SlicedHash, label0: &mut [u128], skewed: bool) -> Result<()> {
    let chunks = c.ands().div_ceil(CHUNK_ANDS).max(1);
    let mut pos = threehalves::Position::start(base);
    let mut k = 0usize;
    for _ in 0..chunks {
        let mut t = Tables::with_capacity(CHUNK_ANDS);
        threehalves::garble_chunk(c, hash, delta, label0, &mut pos, CHUNK_ANDS, &mut party.prg, &mut t);
        if skewed {
            for gate in &mut t.gates {
                let (d0, d1) = skew(k);
                gate.g[0] ^= d0;
                gate.g[1] ^= d1;
                k += 1;
            }
        }
        party.net.send(NOTARY, t.to_bytes())?;
    }
    debug_assert!(pos.done(c));
    Ok(())
}

/// AND gates per streamed chunk of garbled tables (394 kB).
pub const CHUNK_ANDS: usize = 1 << 14;

/// Stage header: the stage id and the hash's description `(k, u)`.
const HEADER: usize = 64;

/// `stage`'s circuit over reused storage slots, with its outputs and kept bits renamed to slots.
fn compile(stage: &Stage) -> (Circuit, Vec<Output>, Vec<Bit>) {
    let mut live: Vec<u32> = Vec::new();
    for o in &stage.outputs {
        live.extend(o.bits.iter().filter_map(|b| if let Bit::Wire(w) = b { Some(*w) } else { None }));
    }
    live.extend(stage.keep.iter().filter_map(|b| if let Bit::Wire(w) = b { Some(*w) } else { None }));
    let (c, slots) = stage.circuit.compile_slots(&live);
    let mut it = slots.into_iter();
    let mut rename = |b: &Bit| match b {
        Bit::Wire(_) => Bit::Wire(it.next().expect("one slot per live wire")),
        Bit::Const(v) => Bit::Const(*v),
    };
    let outputs = stage.outputs.iter().map(|o| Output { bits: o.bits.iter().map(&mut rename).collect(), to: o.to.clone() }).collect();
    let keep = stage.keep.iter().map(&mut rename).collect();
    (c, outputs, keep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, bytes_to_bits, Builder};
    use crate::party::{all_ok, local_parties, run_all, AsParty};

    struct Two {
        party: Party,
        gtp: Gtp,
    }

    impl AsParty for Two {
        fn party(&mut self) -> &mut Party {
            &mut self.party
        }
    }

    thread_local! {
        static AHEAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Run `f` with stages run directly, then with both stages garbled ahead.
    fn both_ways(f: impl Fn()) {
        for ahead in [false, true] {
            AHEAD.with(|a| a.set(ahead));
            f();
        }
        AHEAD.with(|a| a.set(false));
    }

    const A: u8 = 0b1011_0110;
    const B: u8 = 0b0110_0101; // s = A ^ B = 0b1101_0011: s_0 = 1

    /// Stage 0: prover input `a`, notary input `b`, `s = a ^ b` kept with a constant; the notary
    /// alone gets `a & b`; both get `!(s_0 & s_1)` and a constant.
    /// Stage 1: carried `s` and the constant; prover input `z` (honestly zero); the prover alone
    /// gets `s & z` (its first AND gate); both get `(s_0 ^ 1) & s_1`; the notary alone `s_2 & s_3`.
    fn stages() -> [Stage; 2] {
        let mut b = Builder::new();
        let a = b.inputs(PROVER, 8);
        let y = b.inputs(NOTARY, 8);
        let s = b.xor_many(&a, &y);
        let ab: Vec<Bit> = a.iter().zip(&y).map(|(x, z)| b.and(*x, *z)).collect();
        let t = b.and(s[0], s[1]);
        let nt = b.not(t);
        let mut keep = s.clone();
        keep.push(Bit::ONE);
        let s0 = Stage {
            id: [10; 32],
            circuit: b.finish(),
            carried: vec![],
            outputs: vec![Output { bits: ab, to: vec![NOTARY] }, Output { bits: vec![nt, Bit::ONE], to: vec![PROVER, NOTARY] }],
            keep,
        };
        let mut b = Builder::new();
        let s = b.carried(8);
        let one = b.carried(1)[0];
        let z = b.inputs(PROVER, 8);
        let mut o: Vec<Bit> = s.iter().zip(&z).map(|(x, y)| b.and(*x, *y)).collect();
        o.push(Bit::ZERO);
        let f = b.xor(s[0], one);
        let both = b.and(f, s[1]);
        let nota = b.and(s[2], s[3]);
        let s1 = Stage {
            id: [11; 32],
            circuit: b.finish(),
            carried: (0..9).collect(),
            outputs: vec![
                Output { bits: o, to: vec![PROVER] },
                Output { bits: vec![both], to: vec![PROVER, NOTARY] },
                Output { bits: vec![nota], to: vec![NOTARY] },
            ],
            keep: vec![],
        };
        [s0, s1]
    }

    fn bits(x: u8) -> Vec<u8> {
        bytes_to_bits(&[x]).into_iter().map(u8::from).collect()
    }

    fn byte(v: &[u8]) -> u8 {
        bits_to_bytes(&v[..8].iter().map(|b| *b == 1).collect::<Vec<_>>())[0]
    }

    fn pair() -> Vec<Two> {
        pair_with(None)
    }

    /// With `Some(seed)`, the session id and each party's randomness (its `Delta`, base OTs,
    /// labels, permute bits, openings) come from `seed` and the party's index instead of the OS:
    /// one seed is one garbling, whatever the inputs.
    fn pair_with(seed: Option<[u8; 32]>) -> Vec<Two> {
        let (parties, _) = local_parties(2);
        let mut ps: Vec<Two> = parties
            .into_iter()
            .map(|mut party| {
                if let Some(s) = seed {
                    let me = party.me();
                    party.sid = s;
                    party.prg = pqtlsn_crypto::rng::Prg::new(&s, 1 + me as u64);
                    party.pre = crate::abit::Pre::new(2, me, &mut party.prg);
                }
                party.pre.delta |= u128::from(party.me() == PROVER);
                Two { party, gtp: Gtp::new() }
            })
            .collect();
        all_ok(run_all(&mut ps, |p| p.party.setup_ot())).unwrap();
        ps
    }

    /// Run both stages; returns each party's stage results. With `AHEAD`, both stages are
    /// garbled before either has inputs (stage 1 carrying stage 0's kept wires by the handles
    /// `pregarble` returned), then run online.
    fn session(ps: &mut [Two], stages: &[Stage; 2]) -> Result<Vec<[StageResult; 2]>> {
        let ahead = AHEAD.with(std::cell::Cell::get);
        all_ok(run_all(ps, |p| {
            let me = p.party.me();
            if ahead {
                let kept = p.gtp.pregarble(&mut p.party, &stages[0])?;
                assert_eq!(kept, (0..9).collect::<Vec<Handle>>());
                p.gtp.pregarble(&mut p.party, &stages[1])?;
                assert_eq!(p.gtp.pregarbled(), 2);
            }
            let r0 = p.gtp.run_stage(&mut p.party, &stages[0], &bits(if me == PROVER { A } else { B }))?;
            let r1 = p.gtp.run_stage(&mut p.party, &stages[1], &if me == PROVER { bits(0) } else { vec![] })?;
            Ok([r0, r1])
        }))
    }

    fn prove(ps: &mut [Two]) -> Vec<Result<bool>> {
        run_all(ps, |p| if p.party.me() == PROVER { p.gtp.prover_prove(&mut p.party) } else { p.gtp.notary_reveal_and_verify(&mut p.party, true) })
    }

    /// An attested relation: a garbled stage keeps the prover's input `a`; the attested stage
    /// asserts `a == y` for the prover's committed `y`. With `y = a` the proof verifies; with any
    /// other `y` the session runs to the end and the notary refuses at the proof. An attested
    /// stage that carries a wire of a stage not yet run, or takes a notary input, is refused.
    #[test]
    fn an_attested_relation_is_proved_and_a_false_one_is_refused() {
        let mut b = Builder::new();
        let a = b.inputs(PROVER, 8);
        let y = b.inputs(NOTARY, 8);
        let s = b.xor_many(&a, &y);
        let s0 = Stage { id: [20; 32], circuit: b.finish(), carried: vec![], outputs: vec![Output { bits: s, to: vec![NOTARY] }], keep: a };
        let attest = || {
            let mut b = Builder::new();
            let y = b.inputs(PROVER, 8);
            let a = b.carried(8);
            // An AND gate, so the proof has a multiplication to check: (a ^ y) & 1 per bit.
            let d: Vec<Bit> = a.iter().zip(&y).map(|(x, z)| b.xor(*x, *z)).collect();
            let d: Vec<Bit> = d.iter().map(|x| b.and(*x, *x)).collect();
            Stage { id: [21; 32], circuit: b.finish(), carried: (0..8).collect(), outputs: vec![Output { bits: d, to: vec![NOTARY] }], keep: vec![] }
        };
        for (claimed, ok) in [(A, true), (A ^ 0x10, false)] {
            let mut ps = pair();
            all_ok(run_all(&mut ps, |p| {
                let me = p.party.me();
                // Carrying a wire of a stage that has not run is refused.
                assert!(p.gtp.attest(&mut p.party, &attest(), &if me == PROVER { bits(claimed) } else { vec![] }).is_err());
                p.gtp.run_stage(&mut p.party, &s0, &bits(if me == PROVER { A } else { B }))?;
                p.gtp.attest(&mut p.party, &attest(), &if me == PROVER { bits(claimed) } else { vec![] })
            }))
            .unwrap();
            let r = prove(&mut ps);
            if ok {
                assert!(r.iter().all(|x| matches!(x, Ok(true))), "{r:?}");
            } else {
                assert!(matches!(r[NOTARY], Err(MpcError::Cheat { check: Check::Proof, .. })), "{:?}", r[NOTARY]);
            }
        }
        // A notary input is refused.
        let mut b = Builder::new();
        let x = b.inputs(NOTARY, 1);
        let bad = Stage { id: [22; 32], circuit: b.finish(), carried: vec![], outputs: vec![Output { bits: x, to: vec![NOTARY] }], keep: vec![] };
        let mut ps = pair();
        let r = run_all(&mut ps, |p| p.gtp.attest(&mut p.party, &bad, &[]));
        assert!(r.iter().all(Result::is_err));
    }

    /// An opened attestation after the reveal: stage 0 keeps the prover's `a` (the notary sees only
    /// `a ^ y`); after the reveal the attested stage opens `a0 & a1`, `a2 & a3` and `a4 ^ a5` to the
    /// notary. Honest: both get the true bits and the proof verifies. A prover that sends a flipped
    /// output bit is refused at the proof. Before the reveal, an opened attestation is refused.
    #[test]
    fn an_opened_attestation_opens_its_outputs_and_a_false_one_is_refused() {
        let mut b = Builder::new();
        let a = b.inputs(PROVER, 8);
        let y = b.inputs(NOTARY, 8);
        let s = b.xor_many(&a, &y);
        let s0 = Stage { id: [23; 32], circuit: b.finish(), carried: vec![], outputs: vec![Output { bits: s, to: vec![NOTARY] }], keep: a };
        let fact = || {
            let mut b = Builder::new();
            let a = b.carried(8);
            let o = vec![b.and(a[0], a[1]), b.and(a[2], a[3]), b.xor(a[4], a[5])];
            Stage {
                id: [24; 32],
                circuit: b.finish(),
                carried: (0..8).collect(),
                outputs: vec![Output { bits: o, to: vec![PROVER, NOTARY] }],
                keep: vec![],
            }
        };
        let bit = |i: u8| (A >> i) & 1;
        let want = vec![bit(0) & bit(1), bit(2) & bit(3), bit(4) ^ bit(5)];
        for lie in [false, true] {
            let mut ps = pair();
            if lie {
                ps[PROVER].gtp.inject_fault(GtpFault::OpenedOutput, 0);
            }
            let r = run_all(&mut ps, |p| {
                let me = p.party.me();
                p.gtp.run_stage(&mut p.party, &s0, &bits(if me == PROVER { A } else { B }))?;
                assert!(p.gtp.attest_open(&mut p.party, &fact(), &[]).is_err());
                if me == PROVER {
                    assert!(p.gtp.prover_accept_reveal(&mut p.party)?);
                    assert_eq!(p.gtp.kept_clear(0), Some(bit(0)));
                    let out = p.gtp.attest_open(&mut p.party, &fact(), &[])?;
                    p.gtp.prover_send_proof(&mut p.party)?;
                    Ok(out)
                } else {
                    assert!(p.gtp.notary_reveal(&mut p.party, true)?);
                    let out = p.gtp.attest_open(&mut p.party, &fact(), &[])?;
                    p.gtp.notary_verify(&mut p.party)?;
                    Ok(out)
                }
            });
            if lie {
                assert!(matches!(r[NOTARY], Err(MpcError::Cheat { check: Check::Proof, .. })), "{:?}", r[NOTARY]);
            } else {
                for p in [PROVER, NOTARY] {
                    assert_eq!(r[p].as_ref().unwrap(), &vec![want.clone()], "party {p}");
                }
            }
        }
    }

    #[test]
    fn honest_stages_match_the_authenticated_engine_and_the_proof_verifies() {
        both_ways(|| {
            let st = stages();
            let mut ps = pair();
            let r = session(&mut ps, &st).unwrap();
            let s = A ^ B;
            let bit = |i: u8| (s >> i) & 1;
            // Stage 0: the notary gets a & b, both get !(s0 & s1) and the constant.
            assert_eq!(r[NOTARY][0].outputs[0].as_deref().map(byte), Some(A & B));
            assert!(r[PROVER][0].outputs[0].is_none());
            for p in [PROVER, NOTARY] {
                assert_eq!(r[p][0].outputs[1], Some(vec![1 ^ (bit(0) & bit(1)), 1]));
                assert_eq!(r[p][1].outputs[1], Some(vec![(bit(0) ^ 1) & bit(1)]));
            }
            // Stage 1: z = 0 hides s from the prover; the notary alone gets s2 & s3.
            assert_eq!(r[PROVER][1].outputs[0], Some(vec![0; 9]));
            assert!(r[NOTARY][1].outputs[0].is_none());
            assert_eq!(r[NOTARY][1].outputs[2], Some(vec![bit(2) & bit(3)]));
            assert!(r[PROVER][1].outputs[2].is_none());

            // The authenticated engine on the same stages and inputs gives the same outputs.
            let (mut auth, _) = local_parties(2);
            all_ok(run_all(&mut auth, Party::setup_ot)).unwrap();
            // Its party 0 evaluates and party 1 garbles; outputs follow the same `to` lists.
            let ra = all_ok(run_all(&mut auth, |p| {
                let me = p.me();
                let r0 = p.run_stage(&st[0], &bits(if me == PROVER { A } else { B }))?;
                let r1 = p.run_stage(&st[1], &if me == PROVER { bits(0) } else { vec![] })?;
                Ok([r0, r1])
            }))
            .unwrap();
            for p in [PROVER, NOTARY] {
                for j in 0..2 {
                    assert_eq!(r[p][j].outputs, ra[p][j].outputs, "party {p} stage {j}");
                }
            }

            let v = prove(&mut ps);
            assert_eq!(v, vec![Ok(true), Ok(true)]);
            assert!(ps[NOTARY].gtp.proven());
            // Nothing runs, and nothing is revealed, a second time.
            let again = run_all(&mut ps, |p| p.gtp.run_stage(&mut p.party, &st[1], &[]));
            assert!(again.iter().all(Result::is_err));
        });
    }

    /// A prover deviation in stage 1 that lets it read the secret `s_0` (honestly hidden by
    /// `z = 0`): it learns it during the session, and the proof is then refused.
    fn prover_cheat_leaks_then_fails(fault: GtpFault) {
        let st = stages();
        let mut ps = pair();
        ps[PROVER].gtp.fault = fault;
        ps[PROVER].gtp.fault_stage = 1;
        let r = session(&mut ps, &st).unwrap();
        let s0 = (A ^ B) & 1;
        assert_eq!(s0, 1);
        if fault != GtpFault::WrongPad {
            assert_eq!(r[PROVER][1].outputs[0].as_ref().unwrap()[0], s0, "{fault:?}: the cheat reads s_0");
        }
        let v = prove(&mut ps);
        assert_eq!(v[NOTARY], Err(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) }), "{fault:?}");
        assert!(!ps[NOTARY].gtp.proven());
    }

    #[test]
    fn a_prover_that_garbles_another_function_is_refused() {
        both_ways(|| {
            prover_cheat_leaks_then_fails(GtpFault::WrongFunction);
        });
    }

    #[test]
    fn a_prover_that_feeds_other_inputs_than_it_committed_is_refused() {
        both_ways(|| {
            prover_cheat_leaks_then_fails(GtpFault::WrongInput);
        });
    }

    #[test]
    fn a_prover_that_commits_a_wrong_pad_is_refused() {
        both_ways(|| {
            prover_cheat_leaks_then_fails(GtpFault::WrongPad);
        });
    }

    #[test]
    fn a_prover_that_lies_in_the_proof_is_refused() {
        both_ways(|| {
            for fault in [GtpFault::ProofD, GtpFault::ProofU, GtpFault::ProofOpening] {
                let st = stages();
                let mut ps = pair();
                ps[PROVER].gtp.fault = fault;
                session(&mut ps, &st).unwrap();
                let v = prove(&mut ps);
                assert_eq!(v[NOTARY], Err(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) }), "{fault:?}");
            }
        });
    }

    #[test]
    fn a_prover_with_other_public_data_is_refused_at_the_stage() {
        let st = stages();
        let mut ps = pair();
        ps[PROVER].gtp.fault = GtpFault::StageId;
        let r = run_all(&mut ps, |p| {
            let me = p.party.me();
            p.gtp.run_stage(&mut p.party, &st[0], &bits(if me == PROVER { A } else { B }))
        });
        assert_eq!(r[NOTARY].as_ref().err(), Some(&MpcError::Cheat { check: Check::PublicInput, peer: Some(PROVER) }));
    }

    #[test]
    fn a_notary_that_alters_an_output_or_opens_a_wrong_share_is_refused() {
        both_ways(|| {
            let st = stages();
            let mut ps = pair();
            ps[NOTARY].gtp.fault = GtpFault::NotaryWrongOutput;
            let r = run_all(&mut ps, |p| {
                let me = p.party.me();
                p.gtp.run_stage(&mut p.party, &st[0], &bits(if me == PROVER { A } else { B }))
            });
            assert_eq!(r[PROVER].as_ref().err(), Some(&MpcError::Cheat { check: Check::Label, peer: Some(NOTARY) }));

            let mut ps = pair();
            ps[NOTARY].gtp.fault = GtpFault::NotaryWrongReveal;
            session(&mut ps, &st).unwrap();
            let v = prove(&mut ps);
            assert_eq!(v[PROVER], Err(MpcError::Cheat { check: Check::Label, peer: Some(NOTARY) }));
        });
    }

    /// AND gates of [`terminal_stage`].
    const G: usize = 3;

    /// `G` AND gates on the notary's inputs, `c_k = y_{2k} & y_{2k+1}`, none read by another AND
    /// gate; both parties receive `c_0 ^ ... ^ c_{G-1}`.
    fn terminal_stage() -> Stage {
        let mut b = Builder::new();
        let y = b.inputs(NOTARY, 2 * G);
        let c: Vec<Bit> = (0..G).map(|k| b.and(y[2 * k], y[2 * k + 1])).collect();
        let o = c[1..].iter().fold(c[0], |acc, x| b.xor(acc, *x));
        Stage { id: [30; 32], circuit: b.finish(), carried: vec![], outputs: vec![Output { bits: vec![o], to: vec![PROVER, NOTARY] }], keep: vec![] }
    }

    fn ybits(y: usize) -> Vec<u8> {
        (0..2 * G).map(|i| (y >> i) as u8 & 1).collect()
    }

    /// The shift a [`GtpFault::SkewAnds`] garbler puts on the notary's label of
    /// [`terminal_stage`]'s output wire when the notary's input is `y`, computed from the
    /// zero-labels `l` of the notary's input wires (whose lsbs are the permute bits).
    fn predicted_shift(l: &[u128], y: &[u8]) -> u128 {
        (0..G).fold(0, |acc, k| {
            let (d0, d1) = skew(k);
            let ca = (l[2 * k] & 1) as u8 ^ y[2 * k];
            let cb = (l[2 * k + 1] & 1) as u8 ^ y[2 * k + 1];
            acc ^ (u128::from(d0) & mask128(ca == 1)) ^ ((u128::from(d1) << 64) & mask128(cb == 1))
        })
    }

    /// Review F1: a garbler that skews the ciphertexts of AND gates no other AND gate reads keeps
    /// every decoded value right, so the forward proof would verify; the notary's label of an
    /// output to the prover then moves by [`predicted_shift`], a function of the gates' operand
    /// colours. Before the equality test the notary sent the digest of its labels in the clear,
    /// and this garbler recovered the notary's whole input by hashing the 64 candidates (unique
    /// match, and a verified proof, for every input, both ways). Now the prover's view of output
    /// processing is the honest output, a commitment the digest attack finds nothing in, and
    /// whether the notary opened it; the notary opens exactly when `y` is the input whose operand
    /// colours are all zero, a point the garbler reads off its own zero labels. That predicate is
    /// the one bit (the selective-failure bit), and a failure ends the session.
    ///
    /// Each sweep is one pair of seeds over all 64 inputs. Garbled ahead, the garbler's labels
    /// are fixed before any input and exactly one input opens. Directly, the notary's input
    /// labels are `K xor e Delta` with `e = y xor r`, so the point moves with `y` by the fixed
    /// `r xor lsb(K)`: a sweep opens on every input or on none, and the seeds from zero up to the
    /// first that opens (`skewed_run` asserts each one's law) show the opened case too.
    #[test]
    fn a_skewing_garbler_learns_one_abort_bit_from_the_label_equality_test() {
        both_ways(|| {
            skewed_sweep([0x5e; 32]);
        });
        let seed = |s: u32| {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&s.to_le_bytes());
            k
        };
        // Seed 21 is the first (2026-12-09); any change in how the parties draw moves it.
        assert!((0..4096).any(|s| skewed_run(seed(s), 0).0), "a seed whose pads match the garbler's colours");
    }

    fn skewed_point(l: &[u128]) -> usize {
        (0..2 * G).fold(0, |a, i| a | ((l[i] & 1) as usize) << i)
    }

    /// One run of [`terminal_stage`] under [`GtpFault::SkewAnds`] on the notary's input `y`, both
    /// parties' randomness from `seed`. Asserts the run's whole law; returns whether the notary
    /// opened, and the garbler's zero labels of the notary's inputs.
    fn skewed_run(seed: [u8; 32], y: usize) -> (bool, Vec<u128>) {
        let st = terminal_stage();
        let yb = ybits(y);
        let mut ps = pair_with(Some(seed));
        ps[PROVER].gtp.inject_fault(GtpFault::SkewAnds, 0);
        // `AHEAD` is this thread's; the parties run on their own.
        let ahead = AHEAD.with(std::cell::Cell::get);
        let r = run_all(&mut ps, |p| {
            let me = p.party.me();
            if ahead {
                p.gtp.pregarble(&mut p.party, &st)?;
            }
            p.gtp.run_stage(&mut p.party, &st, &if me == NOTARY { yb.clone() } else { vec![] })
        });
        let honest = (0..G).fold(0, |a, k| a ^ (yb[2 * k] & yb[2 * k + 1]));
        let g = &ps[PROVER].gtp;
        let (e, l) = (g.probe.expected[0][0], g.probe.notary_labels[0].clone());
        let [msg, open] = &g.probe.received[0][..] else { panic!("three flights") };
        let (vals, c) = msg.split_at(msg.len() - 32);
        assert_eq!(vals, [honest], "the values are the honest ones");
        // The clear-digest attack finds nothing in the commitment.
        assert!((0..1usize << (2 * G)).all(|y| label_digest(core::iter::once(e ^ predicted_shift(&l, &ybits(y)))) != c));
        let opened = !open.is_empty();
        assert_eq!(opened, predicted_shift(&l, &yb) == 0, "the notary opens exactly when the labels agree");
        assert_eq!(opened, y == skewed_point(&l), "the labels agree exactly at the garbler's point");
        if opened {
            assert!(r.iter().all(Result::is_ok), "{:?}", r.iter().map(|x| x.as_ref().err()).collect::<Vec<_>>());
            assert_eq!(prove(&mut ps), vec![Ok(true), Ok(true)]);
        } else {
            assert_eq!(r[NOTARY].as_ref().err(), Some(&MpcError::Cheat { check: Check::Label, peer: Some(PROVER) }));
            assert_eq!(r[PROVER].as_ref().err(), Some(&MpcError::Cheat { check: Check::Label, peer: Some(NOTARY) }));
        }
        (opened, l)
    }

    /// [`skewed_run`] on all 64 inputs under one `seed`; returns the inputs the notary opened on.
    fn skewed_sweep(seed: [u8; 32]) -> Vec<usize> {
        let runs: Vec<(usize, bool, Vec<u128>)> = (0..1usize << (2 * G)).map(|y| (y, skewed_run(seed, y))).map(|(y, (o, l))| (y, o, l)).collect();
        let opened_on: Vec<usize> = runs.iter().filter(|r| r.1).map(|r| r.0).collect();
        if AHEAD.with(std::cell::Cell::get) {
            let l = &runs[0].2;
            assert!(runs.iter().all(|r| &r.2 == l), "garbled ahead, one seed is one garbling");
            assert_eq!(opened_on, vec![skewed_point(l)], "the notary opens on exactly one input");
        } else {
            let shift = skewed_point(&runs[0].2);
            assert!(runs.iter().all(|(y, _, l)| skewed_point(l) ^ y == shift), "the point moves with y by r xor lsb(K)");
            assert!(opened_on.is_empty() || opened_on.len() == runs.len(), "{opened_on:?}");
        }
        opened_on
    }

    /// The proved tail's commitment ([`crate::keyupdate::cats1_equality_stage`]) in miniature.
    /// Stage A keeps `c_k = y_{2k} & y_{2k+1}` (AND gates no other AND gate reads) and decodes it
    /// to the notary alone; stage B carries it, takes the notary's re-input `x = c` and gives
    /// `kept xor x` to both. With [`GtpFault::SkewAnds`] on A, for one garbling per mode and every
    /// notary input: the notary decodes A right; B's equality test opens exactly at the garbler's
    /// point and both sides refuse at `Check::Label` elsewhere, so the skewed kept labels reach
    /// the prover as that one bit; and wherever B completes (honestly, or skewed at the point) the
    /// notary's labels of `x` are `W^0 xor x Delta_0` for the prover's zero-labels `W^0`, the
    /// IT-MACs the reverse proof starts from ([`crate::tailproof::Checker`]), and the forward
    /// proof verifies.
    #[test]
    fn a_skewed_kept_label_shows_only_at_the_equality_stage_and_the_input_labels_stay_macs() {
        let a = {
            let mut b = Builder::new();
            let y = b.inputs(NOTARY, 2 * G);
            let c: Vec<Bit> = (0..G).map(|k| b.and(y[2 * k], y[2 * k + 1])).collect();
            Stage { id: [40; 32], circuit: b.finish(), carried: vec![], outputs: vec![Output { bits: c.clone(), to: vec![NOTARY] }], keep: c }
        };
        let eq = {
            let mut b = Builder::new();
            let kept = b.carried(G);
            let x = b.inputs(NOTARY, G);
            let zero = b.xor_many(&kept, &x);
            Stage {
                id: [41; 32],
                circuit: b.finish(),
                carried: (0..G as Handle).collect(),
                outputs: vec![Output { bits: zero, to: vec![PROVER, NOTARY] }],
                keep: vec![],
            }
        };
        // Whether B opened, and the garbler's zero-labels of A's notary inputs.
        let run = |y: usize, skew: bool| -> (bool, Vec<u128>) {
            let yb = ybits(y);
            let c: Vec<u8> = (0..G).map(|k| yb[2 * k] & yb[2 * k + 1]).collect();
            let mut ps = pair_with(Some([0x3c; 32]));
            if skew {
                ps[PROVER].gtp.inject_fault(GtpFault::SkewAnds, 0);
            }
            let ahead = AHEAD.with(std::cell::Cell::get);
            let r = run_all(&mut ps, |p| {
                let notary = p.party.me() == NOTARY;
                if ahead {
                    assert_eq!(p.gtp.pregarble(&mut p.party, &a)?, (0..G as Handle).collect::<Vec<_>>());
                    p.gtp.pregarble(&mut p.party, &eq)?;
                }
                let ra = p.gtp.run_stage(&mut p.party, &a, &if notary { yb.clone() } else { vec![] })?;
                Ok((ra, p.gtp.run_stage(&mut p.party, &eq, &if notary { c.clone() } else { vec![] })))
            });
            let r: Vec<(StageResult, Result<StageResult>)> = r.into_iter().map(Result::unwrap).collect();
            assert_eq!(r[NOTARY].0.outputs[0].as_deref(), Some(&c[..]), "A decodes right");
            let l = ps[PROVER].gtp.records[0].notary_labels.clone();
            let [_, open] = &ps[PROVER].gtp.probe.received[0][..] else { panic!("three flights") };
            let opened = !open.is_empty();
            assert_eq!(opened, !skew || y == skewed_point(&l), "B opens exactly at the garbler's point");
            if opened {
                for (_, rb) in &r {
                    assert_eq!(rb.as_ref().unwrap().outputs[0].as_deref(), Some(&[0u8; G][..]));
                }
                let delta = ps[PROVER].party.pre.delta;
                let (w0, act) = (ps[PROVER].gtp.last_notary_input_labels(), ps[NOTARY].gtp.last_notary_input_labels());
                assert_eq!(w0.len(), G);
                assert!(w0.iter().zip(act).zip(&c).all(|((w, m), x)| *m == w ^ (delta & mask128(*x == 1))), "IT-MACs under Delta_0");
                assert_eq!(prove(&mut ps), vec![Ok(true), Ok(true)]);
            } else {
                assert_eq!(r[NOTARY].1.as_ref().err(), Some(&MpcError::Cheat { check: Check::Label, peer: Some(PROVER) }));
                assert_eq!(r[PROVER].1.as_ref().err(), Some(&MpcError::Cheat { check: Check::Label, peer: Some(NOTARY) }));
            }
            (opened, l)
        };
        both_ways(|| {
            assert!(run(0b10_1101, false).0);
            let runs: Vec<(usize, bool, Vec<u128>)> = (0..1usize << (2 * G)).map(|y| (y, run(y, true))).map(|(y, (o, l))| (y, o, l)).collect();
            let opened_on: Vec<usize> = runs.iter().filter(|r| r.1).map(|r| r.0).collect();
            if AHEAD.with(std::cell::Cell::get) {
                assert!(runs.iter().all(|r| r.2 == runs[0].2), "garbled ahead, one seed is one garbling");
                assert_eq!(opened_on, vec![skewed_point(&runs[0].2)]);
            } else {
                assert!(opened_on.is_empty() || opened_on.len() == runs.len(), "{opened_on:?}");
            }
        });
    }

    /// A stage garbled ahead runs online once; an id nobody garbled, or garbling the same id
    /// twice, is refused before any message.
    #[test]
    fn a_stage_garbled_ahead_runs_once() {
        let st = stages();
        // A refused call aborts the mesh, so each refusal ends its own pair.
        let mut ps = pair();
        all_ok(run_all(&mut ps, |p| p.gtp.pregarble(&mut p.party, &st[0]).map(|_| ()))).unwrap();
        let twice = run_all(&mut ps, |p| p.gtp.pregarble(&mut p.party, &st[0]));
        assert!(twice.iter().all(|r| matches!(r, Err(MpcError::Protocol(_)))));
        let mut ps = pair();
        let other = run_all(&mut ps, |p| p.gtp.run_pregarbled(&mut p.party, &[99; 32], &[]));
        assert!(other.iter().all(|r| matches!(r, Err(MpcError::Protocol(_)))));
        let mut ps = pair();
        all_ok(run_all(&mut ps, |p| p.gtp.pregarble(&mut p.party, &st[0]).map(|_| ()))).unwrap();
        all_ok(run_all(&mut ps, |p| {
            let me = p.party.me();
            p.gtp.run_pregarbled(&mut p.party, &st[0].id, &bits(if me == PROVER { A } else { B }))
        }))
        .unwrap();
        assert_eq!(ps[PROVER].gtp.pregarbled(), 0);
        let again = run_all(&mut ps, |p| p.gtp.run_pregarbled(&mut p.party, &st[0].id, &bits(0)));
        assert!(again.iter().all(|r| matches!(r, Err(MpcError::Protocol(_)))));
    }
}
