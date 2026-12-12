//! The in-MPC response check: before the prover commits a response, the prover (party 0) and the
//! seat (party 1) jointly learn, for each server record, one bit (its tag is correct) and, when it
//! is, the record's last plaintext byte, for a 3-byte inner plaintext its two alert bytes, and for
//! a 6-byte inner plaintext whether it is one server `KeyUpdate`
//! (`pqtlsn_wire::check::key_update`). Nothing else: no key material, no keystream, no tag. The
//! server write key and IV are carried wires (kept from the stage that derives them); the
//! ciphertext and the received tag are public to both (the prover shows them; the application it
//! commits them to may publish them anyway). It reads records under
//! `TLS_CHACHA20_POLY1305_SHA256` (the steps below) and `TLS_AES_128_GCM_SHA256` ("AES-128-GCM"
//! below); `TLS_AES_256_GCM_SHA384` gets no check ([`NOT_CHECKED`]).
//!
//! # Segments: following a server `KeyUpdate`
//!
//! [`check`] reads a response in segments: a segment ends after every record of 27 bytes (the
//! only size of a record whose inner plaintext is one `KeyUpdate`, which the rule follows), once
//! it holds [`SEGMENT_RECORDS`] records, and at the end. Each stage of a run holds the material of
//! every record of its segment at once (at a seat under the authenticated engine about 47 MiB a
//! ChaCha20 record made on demand, about 39 KiB a byte of AES-128-GCM record), so bounding a segment bounds what a check holds, whatever the response
//! limit lets the server send: a seat books one segment (`crate::daemon::session_memory`), and every
//! limit the chain allows is one a seat can book. Each segment is one run of the steps below
//! ([`check_segment`], under AES-128-GCM [`gcm_check_segment`]), under the key of its
//! generation, from the sequence number where the last one stopped. After a segment the commit
//! rule (`pqtlsn_wire::check::step`, `updates`) says, from what both parties learned, whether its
//! last record moved the server to its next traffic secret: then `SATS_(n+1)` is derived from the
//! kept `SATS_n` (`key_update_sha256`, theorem `PqTlsn.Circuit.KeyUpdate.keyUpdate_eval`) and its
//! key and IV from it ([`server_keys_stage`]), all kept wires, and the next segment starts at
//! sequence number 0. An opening application moves by the same rule on the same facts, so the
//! check and the chain read every record under the same key at the same number. The rule follows
//! at most [`pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES`] updates a response: each costs the
//! two key stages (200,507 AND gates; under AES-128-GCM 200,497 and a key stage of 12,961 or
//! 39,205) and a segment more, which the fee prices that many times and
//! the seat books (`crate::daemon::session_memory`); past them a lone `KeyUpdate` passes as a
//! handshake record and nothing is derived, so the records a TLS server seals under its next key
//! fail and the honest prover commits none of them.
//!
//! Under ChaCha20-Poly1305, per record, with `p = 2^130 - 5` and `k` Poly1305 blocks:
//! 1. **Key block** ([`key_blocks_stage`], every record's in one stage): ChaCha20 block 0 gives the
//!    clamped `r` and `s`; the prover receives `r - R_S` for the seat's random `R_S`; `r`, `s`, the
//!    last plaintext byte and the first two are kept.
//! 2. **Ladder**: the shares of `P_j = r^j`, `j = 1..k`, by Gilboa multiplication ([`Party::arith_mul`]),
//!    as `mpc_record` makes the request's tag; every record's ladder side by side, so a doubling is
//!    one multiplication round for all records. A cheating OT sender can add an error of its choice
//!    proportional to a power of `r` (`arith::tests::a_skewing_sender_turns_an_altered_ciphertext_into_the_honest_tag`):
//!    nothing below trusts the ladder.
//! 3. **Commitment**: the seat commits to its shares with IT-MACs over `F_p` under the prover's `Δ`
//!    (`M = K + Δ x`, [`commit_seat_shares`]). Opening another value needs `Δ`.
//! 4. **Challenge `ρ`** (a coin toss after the commitment). Each party forms its share of
//!    `A = Σ_(j<k) ρ^j P_(j+1)`, `B = Σ_(j<k) ρ^j P_j` (`P_0 = 1`) and `acc = Σ_i c_i P_(k-i)`.
//! 5. **Inputs fixed** (a stage with no gates keeps both parties' shares of `A`, `B`, `acc`), then
//!    **challenge `λ1, λ2`** (a second coin toss).
//! 6. **Record** (the Lean-emitted `resp_record`, theorem `PqTlsn.Circuit.RespCheck.respRecord_eval`),
//!    kept, not output: `ok = (A = r B) ∧ ((acc + s) mod 2^128 = T)` and the seat's
//!    `Zs = As + λ1 Bs + λ2 accs`.
//!
//! Once per segment:
//! 7. **Challenges `μ_i`** ([`mus`]: a third coin toss, after every `Zs_i` is kept; `μ_0 = 1`, one
//!    for every record), and one MAC check on carried wires: `Z = Σ μ_i Zs_i` (`resp_fold`, one
//!    step of the sum per record, `respFold_eval`), then `mac = (Δ Z + K = M)` with
//!    `K = Σ μ_i K_i`, `M = Σ μ_i M_i` each party's own (`resp_mac`, `respMac_eval`). One `Δ`
//!    product per segment instead of one per record (about 25k AND fewer per record after the
//!    first: a public `μ` folds its multiplier).
//! 8. **Verdicts** (`resp_gate`, `respGate_eval`): per record `pass = ok ∧ mac` and the gated bytes.
//!
//! # Why a seat cannot force a pass
//!
//! The adversary is the seat, with the path. `N` records, record `i` of `k_i` blocks; a challenge
//! is 128 bits of a coin, so "negligible" below is a count over `2^128`.
//!
//! **What is fixed before each coin.**
//! - Before `ρ`: the committed values. The seat's choice bits in the commitment's OTs and the
//!   offsets it then sends define one `x̃_(i,j)` per power, and its MAC on it; with the prover's
//!   share that is `P̃_(i,j)`. Every record's ladder is over (steps 1 and 2 run for all records
//!   before the one commitment of step 3), so nothing the seat did in them can still move.
//! - Before `λ`: the wires `As_i, Bs_i, accs_i` (the stage of step 5), hence their differences
//!   `(α_i, β_i, γ_i)` from the same combinations of the committed values, `ρ` being known.
//! - Before `μ`: the wires `Zs_i` (the record stage), hence `e_i = α_i + λ1 β_i + λ2 γ_i`, the
//!   difference of `Zs_i` from the combination the seat holds a MAC on.
//!
//! **The steps.**
//! 1. *Wires are the committed values.* If some `(α_i, β_i, γ_i) ≠ 0`, then `e_i ≠ 0` except with
//!    probability `2^-128` (over `λ`). If some `e_i ≠ 0`, then `E = Σ μ_i e_i ≠ 0` except with
//!    probability `2^-128` (over `μ`; `μ_0 = 1` costs nothing, the others being independent of it).
//!    With `E ≠ 0` the check `Δ Z + K = M` needs the seat's `M` to be off by `Δ E`: a guess of `Δ`,
//!    `1/p`, and the bit `mac` is all the seat ever sees that depends on `Δ`.
//! 2. *The committed values are the powers.* On the committed values `A − r B` is
//!    `Q_i(ρ) = Σ_(j<k) ρ^j (P̃_(i,j+1) − r P̃_(i,j))` with `P̃_(i,0) = 1`, a polynomial whose
//!    coefficients were fixed before `ρ`. `ok` needs `Q_i(ρ) = 0`: every coefficient is zero, that
//!    is `P̃_(i,j) = r^j` for all `j`, except with probability `(k_i − 1)/2^128`.
//! 3. *So the verdict is the tag check.* `acc` is then the record's Poly1305 accumulator and `ok`
//!    compares its tag with the received one.
//!
//! In all, for one run (one segment), a pass on a record the server did not send has probability
//! at most `(Σ_i (k_i − 1) + N + 1)/2^128 + 1/p`: about `2^-118` for one 16 KiB record
//! (`k = 1030`). A response read in `S` segments has `S` runs ("Segments", below).
//!
//! **What a seat that knew a coin in time would do** (each is a test with its control, in which the
//! coin is known and the forgery passes):
//! - `ρ` before committing: two skews of one doubling, `d0 = −ρ d1`, cancel in `Q(ρ)` and absorb a
//!   changed ciphertext block
//!   (`tests::a_seat_passes_an_altered_record_only_if_it_knew_rho_before_committing`).
//! - `λ` before committing: commitments off by `a_(j+1) = −λ1 a_j` make `Zs` agree with its MAC
//!   for every `ρ` while `accs` is off by a chosen amount, which passes a changed tag
//!   (`tests::a_seat_passes_a_changed_tag_only_if_it_knew_lambda_before_its_inputs_were_fixed`).
//! - Two records with one `μ`: opposite offsets on the two accumulator shares cancel in `Σ μ_i Zs_i`
//!   and pass two changed tags
//!   (`tests::a_seat_skewing_two_records_by_opposite_amounts_passes_only_if_they_share_a_mu`,
//!   `tests::every_record_has_its_own_mu`).
//!
//! **What may be shared, and what the order is for.** One `ρ` and one `λ` serve every record: each
//! record's `Q_i` and `(α_i, β_i, γ_i)` are fixed before them, and the bound above counts every
//! record. A `μ` belongs to one record. No coin serves two sessions: a coin is a hash of the
//! session id, its label and both parties' fresh seeds, each committed before either is opened
//! (`tests::a_party_opening_another_seed_than_it_committed_to_is_refused`,
//! `tests::a_replayed_seed_does_not_repeat_a_coin`), and the whole check, every segment of it, runs
//! once per session (`SessionParty::check_response`): the party that opens last can stop when it has seen a coin,
//! which ends the session, and cannot toss again over the same keys. `ρ` after the commitments is
//! what step 2 stands on. `λ` after step 5 is what makes step 1 a count of roots: tossed together
//! with `ρ` it would leave the seat choosing `(α, β, γ)` with `λ` in hand, and the argument would
//! rest on the seat not knowing `r`. `μ` needs only to come after step 5 too (then `E` is a nonzero
//! polynomial of degree 2 in `λ, μ`); it has its own toss, after the `Zs_i`.
//!
//! The seat can force "fail" (it can stop anyway), never "pass". A failed or aborted check faults
//! nobody: the prover commits nothing.
//!
//! **Segments.** The argument above is for one run over records whose keys are fixed before its
//! first coin. A response read in segments is one run per segment, each with its own `Δ`, `R_S`,
//! commitment and three tosses, over records no other run reads (each record is in exactly one
//! segment, under one key and one sequence number). A segment's keys are fixed before its run
//! starts: they are derived from the kept secret on the rule's verdict on the previous segment,
//! which both parties hold before the next run's first stage. So each run is the run argued
//! above, and a pass on a record the server did not send has probability at most
//! `(Σ_i (k_i − 1) + N + S)/2^128 + S/p` for `S` segments (`S = 1` for a response of at most
//! [`SEGMENT_RECORDS`] records without a 27-byte one). What
//! "once" protects is kept record by record: no record is checked twice, and a failed or aborted
//! segment ends the check (`SessionParty::check_response` runs once per session); the seat that
//! stops after seeing a segment's verdicts or a coin cannot have any record judged again.
//!
//! The prover gains nothing by forcing "pass" (it could commit anyway), so its inputs are not
//! checked. It holds `Δ` and learns `K`; neither says anything of `r`, `s` or the seat's shares.
//!
//! # AES-128-GCM
//!
//! A GCM tag is `GHASH_H(header, ct) ⊕ E_K(J0)` with `H = E_K(0^128)`: once the ciphertext and the
//! received tag are public, the whole verdict is one Boolean function of the carried key and IV.
//! So it is computed whole, as Lean-emitted programs, in the engine: no ladder, no commitment, no
//! coin, and nothing an engine's party computes outside a stage.
//!
//! * The server key and IV from the kept `SATS_n` by `traffic_keys_sha256_k16` (theorem
//!   `PqTlsn.Circuit.Resumption.trafficKeys_eval` at `kl = 16`); the next secret by the same
//!   `key_update_sha256` as under ChaCha20 (the TLS 1.3 next secret does not depend on the AEAD).
//! * **Key stage** ([`gcm_key_stage`], once per key generation and count of powers `K`): the round
//!   keys and `H^1 .. H^K` (`gcm_key_k{K}`, theorem `PqTlsn.Circuit.GcmCheck.gcm_key_eval`), kept.
//!   `K` is 8 or 32, whichever spends fewer `GF(2^128)` products on the segment ([`gcm_powers`]),
//!   from the public record lengths, so both parties take the same.
//! * **Record stages** ([`gcm_record_stage`], the segment's records in stages of at most
//!   [`GCM_STAGE_BYTES`] of ciphertext, a longer record alone, [`gcm_stage_groups`]): per record
//!   `gcm_record_k{K}_g{G}` (theorem `gcm_record_eval`) on the round keys, the IV, the powers and
//!   the record's public layout ([`gcm_record_public`], `PqTlsn.Circuit.GcmCheck.recordInput`), its
//!   26 bits output to both. GHASH runs by Paterson and Stockmeyer: a product of a public block
//!   with a carried power folds to XOR, so a record costs two AES blocks (`E_K(J0)` and the
//!   keystream of its last block, 10,240 AND), the tag comparison and its Horner steps in `H^K`
//!   (2,187 AND each, `ceil(m / K) - 1` for `m` GHASH blocks): 10,391 AND for `close_notify`,
//!   14,749 for 331 bytes, 27,871 for 4 KiB, 80,359 for 16 KiB. The XOR forms are not free in
//!   memory: a 16 KiB record's stage has 10.8 million wires (the products with public blocks run
//!   `gf128_mul_pub`, theorem `PqTlsn.Circuit.Gf128Pub.gf128pub_circuit_eval`, which folds to about
//!   8,600 XOR gates for a public operand where `gf128_mul` gave 21,000), hence the stages by bytes.
//!
//! Splitting a segment's records over several stages changes nothing the argument below stands
//! on: there is no coin, each verdict is a function of the carried keys and the record's public
//! bytes alone, and the commit rule runs on the segment's verdicts once all of them are known,
//! whatever stage computed each.
//!
//! **Why a seat cannot force a pass.** `gcm_record_eval` states that `pass` is 1 exactly when the
//! received tag is SP 800-38D's tag of the record under the RFC 8446 nonce of its sequence number
//! and generation, and that the gated bytes are those of the decrypted inner plaintext; the
//! layout the stage feeds it is `recordInput`'s (`tests::the_gcm_record_programs_are_aes_gcm_open_and_the_rule_s_facts`
//! pins it against AES-GCM). The engines evaluate the stages' circuits against a malicious seat:
//! under the authenticated engine a deviation aborts before any output opens; under the
//! asymmetric one the seat evaluates the prover's garbling and cannot return a value other than
//! the one it evaluated (the equality test of each stage). So a pass on a record the server did
//! not send is a GCM forgery under a key neither party sees: for a record of `m` GHASH blocks at
//! most `m / 2^128` over `H` (a nonzero polynomial of degree at most `m`), plus the advantage
//! against AES as a permutation. The stage ids name the whole records (header, ciphertext, tag),
//! the generation and the first sequence number: the tags enter as public constants, which the
//! engines' shape check does not compare, so parties holding different records abort there.
//! Nothing is random in the check, so "once" protects no coin here; it still runs once per
//! session, as under ChaCha20. The seat can force "fail" (it can stop anyway), never "pass". The
//! prover gains nothing by forcing "pass"; under the asymmetric engine a garbling other than the
//! stages' is refused at the proof, before the seat releases.

use crate::circuit::{const_bytes, Bit, Builder};
use crate::error::{MpcError, Result};
use crate::gadgets;
use crate::garble::{Handle, Output, Stage, StageResult};
use crate::party::Party;
use crate::xorand::{Artifact, Program};
use pqtlsn_crypto::aead::chacha20_poly1305_mac_data;
use pqtlsn_crypto::field::Fe1305;
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::tls13::CipherSuite;
use pqtlsn_crypto::{poly1305, tls13};

/// Runs a stage on whichever engine the session uses, and lends its party.
pub trait Engine {
    fn party(&mut self) -> &mut Party;
    fn run(&mut self, stage: &Stage, inputs: &[u8]) -> Result<StageResult>;
    /// Run the stage `recipe` builds. An engine that holds stages until a later proof (the
    /// asymmetric one) keeps the recipe instead of the circuit and rebuilds it then
    /// ([`crate::gtp::Recipe`]): the check's per-record stages grow with the response.
    fn run_rebuildable(&mut self, recipe: crate::gtp::Recipe, inputs: &[u8]) -> Result<StageResult> {
        let stage = recipe()?;
        self.run(&stage, inputs)
    }
}

/// What the check opened about one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The record's tag is correct.
    pub pass: bool,
    /// Its last plaintext byte (the content type when unpadded); 0 unless `pass`.
    pub last: u8,
    /// Its first two plaintext bytes when the inner plaintext is 3 bytes (an alert's level and
    /// description); 0 otherwise or unless `pass`.
    pub alert: [u8; 2],
    /// `pass`, and the inner plaintext is one server `KeyUpdate`
    /// (`pqtlsn_wire::check::key_update`): six bytes, so the record is 27. False for every other
    /// record, which the computation does not compare.
    pub key_update: bool,
}

fn from_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

fn fe_bits(v: &Fe1305) -> Vec<u8> {
    (0..130).map(|i| u8::from(v.bit(i))).collect()
}

fn fe_const(v: &Fe1305) -> Vec<Bit> {
    (0..130).map(|i| if v.bit(i) { Bit::ONE } else { Bit::ZERO }).collect()
}

fn fe_from_bits(b: &[u8]) -> Fe1305 {
    let mut b = b.to_vec();
    b.resize(136, 0);
    Fe1305::from_bytes_le(&from_bits(&b))
}

/// A record's ciphertext and tag: `header(5) ‖ ct ‖ tag(16)`.
fn split(record: &[u8]) -> Result<(&[u8], &[u8])> {
    if record.len() < 5 + 1 + 16 || record[..3] != [0x17, 0x03, 0x03] || usize::from(u16::from_be_bytes([record[3], record[4]])) != record.len() - 5 {
        return Err(MpcError::Malformed("a response record"));
    }
    Ok((&record[5..record.len() - 16], &record[record.len() - 16..]))
}

/// The Poly1305 blocks of a record's MAC input, as field elements.
fn mac_blocks(ct: &[u8]) -> Vec<Fe1305> {
    poly1305::blocks(&chacha20_poly1305_mac_data(&tls13::record_aad(ct.len() + 16), ct))
}

/// Bits each record keeps from [`key_blocks_stage`]: `r` (130), `s` (128), the last plaintext byte
/// (8), the first two (16) and the first five (40).
const KEPT_PER_RECORD: usize = 322;

/// The inner-plaintext length of a record whose inner plaintext is one `KeyUpdate`.
const KEY_UPDATE_LEN: usize = 6;

/// Step 1 for every record at once: record `i` is sequence number `first_seq + i` of generation
/// `generation` with ciphertext `cts[i]` (the inner plaintext's length), two parties. Carries
/// `key ‖ iv` (352 handles). The seat inputs `R_S` (130 bits) per record; output `i`, to the
/// prover, is `r_i − R_S,i mod p`. Keeps, per record, `r` (130), `s` (128), the last plaintext
/// byte (8), when the ciphertext is 3 bytes the first two (16), and when it is 6 bytes the first
/// five (40) (constant zero otherwise).
#[must_use]
pub fn key_blocks_stage(key_iv: &[Handle], generation: u32, first_seq: u64, cts: &[&[u8]]) -> Stage {
    let mut b = Builder::new();
    let key = b.carried(256);
    let iv = b.carried(96);
    let mut outputs = Vec::with_capacity(cts.len());
    let mut keep = Vec::with_capacity(KEPT_PER_RECORD * cts.len());
    let mut id: Vec<Vec<u8>> = vec![b"pqtlsn/respcheck/key-blocks".to_vec(), generation.to_be_bytes().to_vec(), first_seq.to_be_bytes().to_vec()];
    for (i, ct) in cts.iter().enumerate() {
        let seq = first_seq + i as u64;
        let mut seq_pad = [0u8; 12];
        seq_pad[4..].copy_from_slice(&seq.to_be_bytes());
        let nonce = b.xor_many(&iv, &const_bytes(&seq_pad));
        let block0 = gadgets::chacha20_block(&mut b, &key, 0, &nonce);
        let clamp = const_bytes(&poly1305::clamp_r(&[0xff; 16]));
        let mut r: Vec<Bit> = (0..128).map(|i| b.and(block0[i], clamp[i])).collect();
        r.extend([Bit::ZERO, Bit::ZERO]);
        let s = block0[128..256].to_vec();
        let l = ct.len();
        let blk = gadgets::chacha20_block(&mut b, &key, 1 + ((l - 1) / 64) as u32, &nonce);
        let off = (l - 1) % 64;
        let last = b.xor_many(&blk[8 * off..8 * off + 8], &const_bytes(&ct[l - 1..]));
        let alert = if l == 3 { b.xor_many(&blk[..16], &const_bytes(&ct[..2])) } else { vec![Bit::ZERO; 16] };
        let head = if l == KEY_UPDATE_LEN { b.xor_many(&blk[..40], &const_bytes(&ct[..5])) } else { vec![Bit::ZERO; 40] };
        let rs = b.inputs(1, 130);
        let r0 = gadgets::sub_mod(&mut b, &r, &rs, &Fe1305::modulus());
        outputs.push(Output { bits: r0, to: vec![0] });
        keep.extend(r);
        keep.extend(s);
        keep.extend(last);
        keep.extend(alert);
        keep.extend(head);
        id.push((l as u64).to_le_bytes().to_vec());
        id.push(ct.to_vec());
    }
    let id = sha3_256_parts(&id.iter().map(Vec::as_slice).collect::<Vec<_>>());
    Stage { id, circuit: b.finish(), carried: key_iv.to_vec(), outputs, keep }
}

/// The record-layer AEADs the check reads: the suites a checked session may run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Aead {
    ChaCha20Poly1305,
    Aes128Gcm,
}

fn aead(suite: CipherSuite) -> Result<Aead> {
    match suite {
        CipherSuite::ChaCha20Poly1305Sha256 => Ok(Aead::ChaCha20Poly1305),
        CipherSuite::Aes128GcmSha256 => Ok(Aead::Aes128Gcm),
        CipherSuite::Aes256GcmSha384 => Err(MpcError::Protocol(NOT_CHECKED)),
    }
}

/// Why a suite gets no response check: `TLS_AES_256_GCM_SHA384` (no emitted program reads it).
pub const NOT_CHECKED: &str = "the response check runs under TLS_CHACHA20_POLY1305_SHA256 or TLS_AES_128_GCM_SHA256";

/// The server write key and IV from the kept `SATS_n` of `suite` (256 handles), `n` the
/// generation, kept as `key ‖ iv`. ChaCha20-Poly1305: `traffic_keys_sha256` (theorem
/// `PqTlsn.Circuit.Resumption.trafficKeys_eval`), 352 handles for [`check_segment`].
/// AES-128-GCM: `traffic_keys_sha256_k16` (the same theorem at `kl = 16`), 224 handles for
/// [`gcm_check_segment`]. Opens nothing.
pub fn server_keys_stage(suite: CipherSuite, sats: &[Handle], generation: u32) -> Result<Stage> {
    if sats.len() != 256 {
        return Err(MpcError::Protocol("the response check carries SATS_0 of a SHA-256 suite"));
    }
    let (program, label): (Program, &[u8]) = match aead(suite)? {
        Aead::ChaCha20Poly1305 => (Program::TrafficKeysSha256, b"pqtlsn/respcheck/server-keys"),
        Aead::Aes128Gcm => (Program::TrafficKeysSha256K16, b"pqtlsn/respcheck/gcm-server-keys"),
    };
    let mut b = Builder::new();
    let s = b.carried(256);
    let keep = program.prog().instantiate(&mut b, &s);
    Ok(Stage { id: sha3_256_parts(&[label, &generation.to_be_bytes()]), circuit: b.finish(), carried: sats.to_vec(), outputs: vec![], keep })
}

/// `SATS_(n+1) = HKDF-Expand-Label(SATS_n, "traffic upd", "", 32)` from the kept `SATS_n` (256
/// handles), `n` the generation, kept: `key_update_sha256` (theorem
/// `PqTlsn.Circuit.KeyUpdate.keyUpdate_eval`). Opens nothing: the release names `SATS_0`, from
/// which every generation follows.
pub fn next_secret_stage(sats: &[Handle], generation: u32) -> Result<Stage> {
    if sats.len() != 256 {
        return Err(MpcError::Protocol("the response check carries SATS_0 of a SHA-256 suite"));
    }
    let mut b = Builder::new();
    let s = b.carried(256);
    let keep = crate::xorand::Program::KeyUpdateSha256.prog().instantiate(&mut b, &s);
    Ok(Stage {
        id: sha3_256_parts(&[b"pqtlsn/respcheck/next-secret", &generation.to_be_bytes()]),
        circuit: b.finish(),
        carried: sats.to_vec(),
        outputs: vec![],
        keep,
    })
}

/// Step 2: this party's shares of `r_i^1 .. r_i^(k_i)` from its share of each record's `r_i` (the
/// ladder of `mpc_record`), every record's ladder side by side: each doubling is one
/// multiplication round for all records that still need it, record 0's products first.
fn ladders(p: &mut Party, r: &[Fe1305], ks: &[usize], dev: &Deviation) -> Result<Vec<Vec<Fe1305>>> {
    let mut powers: Vec<Vec<Fe1305>> = r.iter().map(|x| vec![*x]).collect();
    loop {
        let (mut xs, mut ys, mut at) = (Vec::new(), Vec::new(), Vec::new());
        for (i, pw) in powers.iter().enumerate() {
            let m = pw.len();
            if m < ks[i] {
                let cnt = m.min(ks[i] - m);
                xs.extend_from_slice(&pw[..cnt]);
                ys.extend(std::iter::repeat_n(pw[m - 1], cnt));
                at.push((i, cnt));
            }
        }
        if at.is_empty() {
            return Ok(powers);
        }
        // The deviations act on record 0's ladder, whose products lead the round.
        let m0 = powers[0].len();
        let skew: Vec<Fe1305> =
            if p.me() == 1 && at[0].0 == 0 { dev.skew.iter().filter(|(at, _)| *at == m0).map(|(_, d)| *d).collect() } else { Vec::new() };
        let more = p.mul_skewed(&xs, &ys, &skew)?;
        let mut off = 0;
        for (i, cnt) in at {
            let m = powers[i].len();
            let mut add = more[off..off + cnt].to_vec();
            if i == 0 && p.me() == 1 && dev.compensate {
                for (j, d) in skew.iter().enumerate() {
                    add[j] = add[j].add(&d.mul(&powers[0][m - 1]));
                }
            }
            powers[i].extend(add);
            off += cnt;
        }
    }
}

/// Step 3: the seat commits to `xs` (its values) under the prover's `delta`. Returns the prover's
/// keys `K`, or the seat's MACs `M`, with `M = K + delta * x` for every committed `x`. One Gilboa
/// product per value: `delta` on every OT of the prover, the bits of a random `u` as the seat's
/// choices, then `x - u` in the clear.
pub(crate) fn commit_seat_shares(p: &mut Party, delta: &Fe1305, xs: &[Fe1305]) -> Result<Vec<Fe1305>> {
    let n = xs.len();
    if p.me() == 0 {
        let prod = p.arith_mul(&vec![*delta; n], &vec![Fe1305::ZERO; n])?;
        let msg = p.net.recv(1)?;
        if msg.len() != 17 * n {
            return Err(MpcError::Malformed("commitment offsets"));
        }
        Ok((0..n)
            .map(|j| {
                let d = Fe1305::from_bytes_le(&msg[17 * j..17 * j + 17]);
                prod[j].neg().sub(&delta.mul(&d))
            })
            .collect())
    } else {
        let u: Vec<Fe1305> = (0..n).map(|_| Fe1305::random(&mut p.prg)).collect();
        let prod = p.arith_mul(&vec![Fe1305::ZERO; n], &u)?;
        let mut msg = Vec::with_capacity(17 * n);
        for (x, uj) in xs.iter().zip(&u) {
            msg.extend_from_slice(&x.sub(uj).to_bytes_le()[..17]);
        }
        p.net.send(0, msg)?;
        Ok(prod)
    }
}

/// A public challenge neither party chose: each commits to a seed, then both open.
pub(crate) fn coin_toss(p: &mut Party, tag: &[u8]) -> Result<[u8; 32]> {
    let me = (p.me() as u32).to_le_bytes();
    let seed = p.prg.seed();
    p.net.broadcast(&sha3_256_parts(&[b"pqtlsn/respcheck/toss", tag, &p.sid, &me, &seed]))?;
    let coms = p.net.recv_broadcasts()?;
    p.net.check_broadcasts()?;
    p.net.broadcast(&seed)?;
    let seeds = p.net.recv_broadcasts()?;
    p.net.check_broadcasts()?;
    let mut all = vec![seed];
    for q in p.net.peers() {
        let s: [u8; 32] = seeds[q].as_slice().try_into().map_err(|_| MpcError::Malformed("coin toss seed"))?;
        if sha3_256_parts(&[b"pqtlsn/respcheck/toss", tag, &p.sid, &(q as u32).to_le_bytes(), &s]).as_slice() != coms[q].as_slice() {
            return Err(MpcError::Cheat { check: crate::error::Check::Broadcast, peer: Some(q) });
        }
        all.push(s);
    }
    all.sort_unstable();
    let parts: Vec<&[u8]> = [b"pqtlsn/respcheck/coins".as_slice(), tag, &p.sid].into_iter().chain(all.iter().map(<[u8; 32]>::as_slice)).collect();
    let coins = sha3_256_parts(&parts);
    #[cfg(test)]
    OPENED.with(|o| o.borrow_mut().push((tag.to_vec(), coins)));
    Ok(coins)
}

#[cfg(test)]
thread_local! {
    /// The coins this party has seen opened so far (label, coins): what a deviating party has in
    /// hand at any point of the protocol. The tests run each party on a thread of its own.
    pub(crate) static OPENED: std::cell::RefCell<Vec<(Vec<u8>, [u8; 32])>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) fn challenge(coins: &[u8; 32], i: u8) -> Fe1305 {
    Fe1305::from_bytes_le(&sha3_256_parts(&[b"pqtlsn/respcheck/challenge", coins, &[i]])[..16])
}

/// The record-batching challenges of step 7: `μ_0 = 1` and, for `i ≥ 1`, 128 bits of the coins and
/// the index as eight bytes, so no two records of a stream share one, however many records.
pub(crate) fn mus(coins: &[u8; 32], records: usize) -> Vec<Fe1305> {
    (0..records as u64)
        .map(|i| if i == 0 { Fe1305::ONE } else { Fe1305::from_bytes_le(&sha3_256_parts(&[b"pqtlsn/respcheck/mu", coins, &i.to_le_bytes()])[..16]) })
        .collect()
}

/// A seat's deviations, for the tests that show they gain nothing. Empty in a session.
#[derive(Clone, Default)]
pub(crate) struct Deviation {
    /// `(m, d)`: on the ladder's doubling `m` of record 0, skew product `i` (the `i`-th entry with
    /// that `m`) by `d`.
    pub skew: Vec<(usize, Fe1305)>,
    /// Take `d * (own share of r^m)` back out, so the skew is exactly `d * r^m`.
    pub compensate: bool,
    /// `(i, d)`: `d` is added to the seat's kept share of `acc` of record `i`.
    pub acc_offsets: Vec<(usize, Fe1305)>,
    /// `(i, a)`: the seat commits to its share of `P_(j+1)` of record `i` plus `a[j]`, and goes on
    /// computing with the share.
    pub commit_lies: Vec<(usize, Vec<Fe1305>)>,
    /// `(i, t)`: when the seat commits, if it already holds `ρ` it commits to powers of record `i`
    /// off by `a_1 = −ρ a_2`, `a_2 (c_(k−2) − ρ c_(k−1)) = t`: the MAC combination then moves by
    /// `λ2 t` for every `λ`, which covers an accumulator share moved by `t`. If `ρ` is not out yet
    /// it commits to its shares.
    #[cfg(test)]
    pub lie_if_rho_is_out: Option<(usize, Fe1305)>,
    /// Not a deviation: challenges known before they are tossed (see [`Rig`]).
    pub rig: Rig,
    /// Not a deviation: the prover records the challenges it used (`ρ, λ1, λ2, μ_1, ..`).
    pub used: Option<std::sync::Arc<std::sync::Mutex<Vec<Fe1305>>>>,
}

/// Challenges both parties use in place of the tossed ones: the coin a seat could predict. Only the
/// tests' controls set one, to show that the deviation beside it is a forgery whenever its coin is
/// known in time, so that the same deviation failing in the protocol is the coin's doing.
#[derive(Clone, Default)]
pub(crate) struct Rig {
    pub rho: Option<Fe1305>,
    pub lambda: Option<(Fe1305, Fe1305)>,
    pub mu: Option<Vec<Fe1305>>,
}

/// Check a whole response (`records`, each `17 03 03 ‖ len ‖ ct ‖ tag`, from sequence number 0 under
/// `SATS_0`) of a session under `suite` from the kept `SATS_0` (`sats`, 256 handles), segment by
/// segment (module documentation): the verdict of every record, under the generation and
/// sequence number the commit rule puts it at. Both parties pass the same records (the caller has
/// the prover show them to the seat); a disagreement aborts at the first stage of a segment whose
/// id binds the records. `TLS_AES_256_GCM_SHA384` is refused ([`NOT_CHECKED`]).
pub fn check<E: Engine>(e: &mut E, suite: CipherSuite, sats: &[Handle], records: &[Vec<u8>]) -> Result<Vec<Verdict>> {
    let aead = aead(suite)?;
    let mut secret = sats.to_vec();
    let mut generation = 0u32;
    let mut key_iv = e.run(&server_keys_stage(suite, &secret, generation)?, &[])?.kept;
    // AES-128-GCM: the key stages run under this generation's key, by their count of powers.
    let mut gcm_keys = GcmKeys::default();
    let (mut rule, mut first_seq) = (0u32, 0u64);
    let mut verdicts = Vec::with_capacity(records.len());
    for seg in segments(records) {
        let v = match aead {
            Aead::ChaCha20Poly1305 => check_segment(e, &key_iv, &records[seg.clone()], generation, first_seq)?,
            Aead::Aes128Gcm => gcm_check_segment(e, &key_iv, &mut gcm_keys, &records[seg.clone()], generation, first_seq)?,
        };
        for (i, x) in seg.clone().zip(&v) {
            rule = judge(rule, i, &records[i], x);
        }
        verdicts.extend(v);
        if pqtlsn_wire::check::updates(rule) {
            secret = e.run(&next_secret_stage(&secret, generation)?, &[])?.kept;
            generation += 1;
            key_iv = e.run(&server_keys_stage(suite, &secret, generation)?, &[])?.kept;
            gcm_keys = GcmKeys::default();
            first_seq = 0;
        } else {
            first_seq += seg.len() as u64;
        }
    }
    Ok(verdicts)
}

/// The most records one segment of [`check`] reads (module documentation, "Segments"): sixteen,
/// about 1.5 M AND gates of material at once, against one more MAC check (about 36 k AND) and the
/// rounds of one more run for every sixteen records past them.
pub const SEGMENT_RECORDS: usize = 16;

/// Where [`check`]'s segments end: after every record of `5 + 6 + 16` bytes, once a segment holds
/// [`SEGMENT_RECORDS`] records, and at the end.
fn segments(records: &[Vec<u8>]) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, r) in records.iter().enumerate() {
        if is_key_update_size(r) || i + 1 - start == SEGMENT_RECORDS || i + 1 == records.len() {
            out.push(start..i + 1);
            start = i + 1;
        }
    }
    out
}

/// Record `index` (`rec`) with its verdict `v` judged into `rule` by the commit rule
/// (`pqtlsn_wire::check::step`), on the facts the chain computes from the decrypted record.
fn judge(rule: u32, index: usize, rec: &[u8], v: &Verdict) -> u32 {
    // The inner plaintext is the record less its header and tag.
    let close_notify = v.last == 21 && rec.len() == 5 + 3 + 16 && pqtlsn_wire::check::close_notify(&v.alert);
    pqtlsn_wire::check::step(rule, u32::try_from(index).unwrap_or(u32::MAX), v.pass, v.last, close_notify, v.key_update)
}

/// One segment: `records` at sequence numbers from `first_seq` of generation `generation`, under
/// the carried server `key ‖ iv` (352 handles), each record's verdict.
pub fn check_segment<E: Engine>(e: &mut E, key_iv: &[Handle], records: &[Vec<u8>], generation: u32, first_seq: u64) -> Result<Vec<Verdict>> {
    check_with(e, key_iv, records, generation, first_seq, &Deviation::default())
}

pub(crate) fn check_with<E: Engine>(
    e: &mut E,
    key_iv: &[Handle],
    records: &[Vec<u8>],
    generation: u32,
    first_seq: u64,
    dev: &Deviation,
) -> Result<Vec<Verdict>> {
    if e.party().n() != 2 {
        return Err(MpcError::Protocol("the response check is two-party"));
    }
    let me = e.party().me();
    let parsed: Vec<(&[u8], &[u8])> = records.iter().map(|r| split(r)).collect::<Result<_>>()?;
    // 1. Every record's key block, in one stage.
    let cts: Vec<&[u8]> = parsed.iter().map(|(ct, _)| *ct).collect();
    let rs: Vec<Fe1305> = cts.iter().map(|_| Fe1305::random(&mut e.party().prg)).collect();
    let inputs: Vec<u8> = if me == 1 { rs.iter().flat_map(fe_bits).collect() } else { Vec::new() };
    let (kiv, owned): (Vec<Handle>, Vec<Vec<u8>>) = (key_iv.to_vec(), cts.iter().map(|c| c.to_vec()).collect());
    let out = e.run_rebuildable(
        std::sync::Arc::new(move || Ok(key_blocks_stage(&kiv, generation, first_seq, &owned.iter().map(Vec::as_slice).collect::<Vec<_>>()))),
        &inputs,
    )?;
    let r: Vec<Fe1305> = if me == 0 {
        out.outputs.iter().map(|o| o.as_deref().map(fe_from_bits).ok_or(MpcError::Protocol("the prover's share of r"))).collect::<Result<_>>()?
    } else {
        rs
    };
    let kept: Vec<Vec<Handle>> = out.kept.chunks(KEPT_PER_RECORD).map(<[Handle]>::to_vec).collect();
    // 2. The ladders, side by side.
    let ks: Vec<usize> = cts.iter().map(|ct| mac_blocks(ct).len()).collect();
    let powers = ladders(e.party(), &r, &ks, dev)?;
    // 3. The seat's commitments, under the prover's delta.
    let delta = Fe1305::random(&mut e.party().prg);
    let mut flat: Vec<Vec<Fe1305>> = powers.clone();
    if me == 1 {
        for (i, lies) in &dev.commit_lies {
            for (x, a) in flat[*i].iter_mut().zip(lies) {
                *x = x.add(a);
            }
        }
    }
    #[cfg(test)]
    if let (1, Some((i, t))) = (me, dev.lie_if_rho_is_out) {
        let out = OPENED.with(|o| o.borrow().iter().rev().find(|(tag, _)| tag == b"rho").map(|(_, c)| challenge(c, 0)));
        if let Some(rho) = dev.rig.rho.or(out) {
            let blocks = mac_blocks(parsed[i].0);
            let k = blocks.len();
            let a2 = t.mul(&blocks[k - 2].sub(&rho.mul(&blocks[k - 1])).invert());
            flat[i][0] = flat[i][0].sub(&rho.mul(&a2));
            flat[i][1] = flat[i][1].add(&a2);
        }
    }
    let flat: Vec<Fe1305> = flat.into_iter().flatten().collect();
    let macs = commit_seat_shares(e.party(), &delta, &flat)?;
    // 4. rho; every party's shares of A, B, acc, and the matching MAC combinations.
    let rho = challenge(&coin_toss(e.party(), b"rho")?, 0);
    let rho = dev.rig.rho.unwrap_or(rho);
    let mut lin = Vec::with_capacity(records.len());
    let mut at = 0;
    for (i, (ct, _)) in parsed.iter().enumerate() {
        let pw = &powers[i];
        let k = pw.len();
        let blocks = mac_blocks(ct);
        // Coefficients on P_1 .. P_k (index q - 1): A has rho^(q-1), B has rho^q (q < k), acc c_(k-q).
        let mut ca = Vec::with_capacity(k);
        let mut cb = Vec::with_capacity(k);
        let mut rp = Fe1305::ONE;
        for q in 1..=k {
            ca.push(rp);
            rp = rp.mul(&rho);
            cb.push(if q < k { rp } else { Fe1305::ZERO });
        }
        let cacc: Vec<Fe1305> = (1..=k).map(|q| blocks[k - q]).collect();
        let dot = |c: &[Fe1305], v: &[Fe1305]| c.iter().zip(v).fold(Fe1305::ZERO, |a, (x, y)| a.add(&x.mul(y)));
        let (a, mut b, mut acc) = (dot(&ca, pw), dot(&cb, pw), dot(&cacc, pw));
        if me == 0 {
            b = b.add(&Fe1305::ONE);
        }
        if me == 1 {
            for (_, d) in dev.acc_offsets.iter().filter(|(r, _)| *r == i) {
                acc = acc.add(d);
            }
        }
        let tags = &macs[at..at + k];
        at += k;
        lin.push(([a, b, acc], [dot(&ca, tags), dot(&cb, tags), dot(&cacc, tags)]));
    }
    // 5. The shares of A, B, acc become input wires, fixed before lambda. Every stage after the
    //    key blocks names the whole records, received tags included: the tags enter the verdict
    //    as public constants, which the engines' shape check does not compare.
    let ids: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
    let fixed = fixed_stage(&ids);
    // In declaration order: per record A, B, acc, each party's own.
    let mine: Vec<u8> = lin.iter().flat_map(|(v, _)| v.iter().flat_map(fe_bits)).collect();
    let fixed = e.run(&fixed, &mine)?.kept;
    let coins = coin_toss(e.party(), b"lambda")?;
    let (l1, l2) = dev.rig.lambda.unwrap_or((challenge(&coins, 1), challenge(&coins, 2)));
    // 6. Per record (the Lean-emitted `resp_record`, in one stage): `ok = (A = r B) ∧ (tag = T)` and
    //    the seat's `Zs = As + λ1 Bs + λ2 accs`, both kept; nothing is output yet.
    let owned_ids: std::sync::Arc<Vec<Vec<u8>>> = std::sync::Arc::new(records.to_vec());
    let recipe: crate::gtp::Recipe = {
        let (fixed, kept, ids) = (fixed.clone(), kept.clone(), owned_ids.clone());
        std::sync::Arc::new(move || {
            let ids: Vec<&[u8]> = ids.iter().map(Vec::as_slice).collect();
            let tags: Vec<&[u8]> = ids.iter().map(|r| split(r).map(|(_, tag)| tag)).collect::<Result<_>>()?;
            Ok(record_stage(&fixed, &kept, &tags, (l1, l2), &coins, &ids))
        })
    };
    // Per record: `ok`, then `Zs` (130).
    let oz = e.run_rebuildable(recipe, &[])?.kept;
    // 7. Challenges `μ_i` (a third coin toss, after every `Zs_i` is fixed), `μ_0 = 1`: one MAC check
    //    for the session, on `Z = Σ μ_i Zs_i` formed from the kept `Zs_i` (`resp_fold`) and
    //    `K = Σ μ_i K_i`, `M = Σ μ_i M_i`, which each party combines alone.
    let mu_coins = coin_toss(e.party(), b"mu")?;
    let mu = dev.rig.mu.clone().unwrap_or_else(|| mus(&mu_coins, parsed.len()));
    if let (0, Some(used)) = (me, &dev.used) {
        let mut used = used.lock().map_err(|_| MpcError::Protocol("the challenge record"))?;
        used.extend([rho, l1, l2]);
        used.extend_from_slice(&mu[1..]);
    }
    let verdict: crate::gtp::Recipe = {
        let (oz, kept, mu, ids) = (oz.clone(), kept.clone(), mu.clone(), owned_ids.clone());
        std::sync::Arc::new(move || Ok(verdict_stage(&oz, &kept, &mu, (&coins, &mu_coins), &ids.iter().map(Vec::as_slice).collect::<Vec<_>>())))
    };
    // Each party's MAC side of `Zs_i` (the prover's key `K_i`, the seat's MAC `M_i`), batched by `μ`.
    let batched = mu.iter().zip(&lin).fold(Fe1305::ZERO, |acc, (m, (_, [ta, tb, tacc]))| acc.add(&m.mul(&ta.add(&l1.mul(tb)).add(&l2.mul(tacc)))));
    let mut my_inputs = if me == 0 { fe_bits(&delta) } else { Vec::new() };
    my_inputs.extend(fe_bits(&batched));
    let out = e.run_rebuildable(verdict, &my_inputs)?;
    out.outputs
        .iter()
        .zip(&ids)
        .map(|(o, id)| {
            let v = o.as_ref().ok_or(MpcError::Protocol("a verdict"))?;
            let six = is_key_update_size(id);
            if v.len() != 25 + usize::from(six) {
                return Err(MpcError::Malformed("a verdict"));
            }
            let pass = v[0] == 1;
            let last = from_bits(&v[1..9])[0];
            let al = from_bits(&v[9..25]);
            Ok(Verdict { pass, last, alert: [al[0], al[1]], key_update: six && v[25] == 1 })
        })
        .collect()
}

/// Step 5's stage for the records `ids`: per record, `A`, `B`, `acc` as each party's input (130
/// bits each, declared `A_p A_s B_p B_s acc_p acc_s`), kept. No gate.
fn fixed_stage(ids: &[&[u8]]) -> Stage {
    let mut b = Builder::new();
    let mut keep = Vec::with_capacity(780 * ids.len());
    for _ in ids {
        for party in [0usize, 1, 0, 1, 0, 1] {
            keep.extend(b.inputs(party, 130));
        }
    }
    Stage {
        id: sha3_256_parts(&[&[b"pqtlsn/respcheck/fixed".as_slice()], ids].concat()),
        circuit: b.finish(),
        carried: vec![],
        outputs: vec![],
        keep,
    }
}

/// Step 6's stage: per record `resp_record` on the fixed shares (`fixed`, 780 handles each), `r`
/// and `s` (the first 258 kept wires of its key block, `kept[i]`), its received tag and the
/// challenges `λ1, λ2`. Keeps `ok` and `Zs` (131 per record); outputs nothing.
fn record_stage(fixed: &[Handle], kept: &[Vec<Handle>], tags: &[&[u8]], (l1, l2): (Fe1305, Fe1305), coins: &[u8; 32], ids: &[&[u8]]) -> Stage {
    let mut b = Builder::new();
    let mut carried = Vec::new();
    let mut keep = Vec::new();
    for (i, tag) in tags.iter().enumerate() {
        // Ap As Bp Bs accp accs, as the fixed stage declared them.
        let mut x = b.carried(780);
        carried.extend_from_slice(&fixed[780 * i..780 * (i + 1)]);
        x.extend(b.carried(258));
        carried.extend_from_slice(&kept[i][..258]);
        x.extend(const_bytes(tag));
        x.extend(fe_const(&l1));
        x.extend(fe_const(&l2));
        keep.extend(Artifact::RespRecord.circuit().instantiate(&mut b, &x));
    }
    Stage {
        id: sha3_256_parts(&[&[b"pqtlsn/respcheck/record".as_slice(), coins.as_slice()], ids].concat()),
        circuit: b.finish(),
        carried,
        outputs: vec![],
        keep,
    }
}

/// Whether a record (`17 03 03 ‖ len ‖ ct ‖ tag`) has the six-byte inner plaintext of a
/// `KeyUpdate`: the records the check asks `resp_key_update` of, and after which a segment ends.
fn is_key_update_size(record: &[u8]) -> bool {
    record.len() == 5 + KEY_UPDATE_LEN + 16
}

/// Steps 7 and 8 in one stage: `Z = Σ μ_i Zs_i` (`resp_fold`) from the kept `ok ‖ Zs` (`oz`, 131
/// per record), the MAC check (`resp_mac`) on the prover's `Δ` and `K` and the seat's `M` (its
/// inputs, in that order), and per record (`resp_gate`) `pass = ok ∧ mac` and the gated last and
/// alert bytes (`kept[i][258..282]`), output to both; for a record of six inner-plaintext bytes
/// (`ids[i]`, the whole record, is 27 bytes) one bit more, `resp_key_update` of `pass` and the
/// bytes (the first five, `kept[i][282..322]`, then the last), output to both.
fn verdict_stage(oz: &[Handle], kept: &[Vec<Handle>], mu: &[Fe1305], (coins, mu_coins): (&[u8; 32], &[u8; 32]), ids: &[&[u8]]) -> Stage {
    let mut b = Builder::new();
    let mut carried = Vec::new();
    let mut gates = Vec::with_capacity(mu.len());
    let mut z: Option<Vec<Bit>> = None;
    for (i, mu_i) in mu.iter().enumerate() {
        let w = b.carried(131);
        carried.extend_from_slice(&oz[131 * i..131 * (i + 1)]);
        let la = b.carried(24);
        carried.extend_from_slice(&kept[i][258..282]);
        let head = if is_key_update_size(ids[i]) {
            carried.extend_from_slice(&kept[i][282..KEPT_PER_RECORD]);
            Some(b.carried(40))
        } else {
            None
        };
        let zi = w[1..].to_vec();
        z = Some(match z {
            None => zi,
            Some(mut x) => {
                x.extend(zi);
                x.extend(fe_const(mu_i));
                Artifact::RespFold.circuit().instantiate(&mut b, &x)
            }
        });
        gates.push((w[0], la, head));
    }
    let mut x = b.inputs(0, 130);
    x.extend(z.unwrap_or_default());
    x.extend(b.inputs(0, 130));
    x.extend(b.inputs(1, 130));
    let mac = Artifact::RespMac.circuit().instantiate(&mut b, &x)[0];
    let outputs = gates
        .into_iter()
        .map(|(ok, la, head)| {
            let mut x = vec![ok, mac];
            x.extend_from_slice(&la);
            let mut bits = Artifact::RespGate.circuit().instantiate(&mut b, &x);
            if let Some(head) = head {
                // pass, then the inner plaintext: the five bytes, then the last.
                let mut y = vec![bits[0]];
                y.extend(head);
                y.extend_from_slice(&la[..8]);
                bits.extend(Artifact::RespKeyUpdate.circuit().instantiate(&mut b, &y));
            }
            Output { bits, to: vec![0, 1] }
        })
        .collect();
    Stage {
        id: sha3_256_parts(&[&[b"pqtlsn/respcheck/mac".as_slice(), coins.as_slice(), mu_coins.as_slice()], ids].concat()),
        circuit: b.finish(),
        carried,
        outputs,
        keep: vec![],
    }
}

/// The key stages a check under AES-128-GCM ran under the current key generation: the kept round
/// keys and powers of `H` ([`gcm_key_stage`]) by their count `K`, each run once per generation.
#[derive(Default)]
pub struct GcmKeys(Vec<(usize, Vec<Handle>)>);

/// The GHASH blocks of a TLS 1.3 record whose ciphertext (the inner plaintext) has `l` bytes: the
/// 5-byte header as AAD (one block), the ciphertext, the lengths block.
#[must_use]
pub fn gcm_blocks(l: usize) -> usize {
    2 + l.div_ceil(16)
}

/// Secret `GF(2^128)` products a segment of records of `ms` GHASH blocks spends with `k` powers:
/// the odd powers `H^3 .. H^(k-1)` of the key stage and each record's Horner steps
/// (`ceil(m / k) - 1`; a product with a public block costs none). `None` when a record has more
/// blocks than the largest emitted class for `k` holds.
#[must_use]
pub fn gcm_products(ms: &[usize], k: usize) -> Option<usize> {
    let (_, groups) = Program::GCM_RECORD_GROUPS.iter().find(|(kk, _)| *kk == k)?;
    let most = k * groups.last()?;
    ms.iter().try_fold((k - 1) / 2, |acc, m| (*m <= most).then(|| acc + m.div_ceil(k) - 1))
}

/// The count of powers `K` of a segment whose records have `ms` GHASH blocks: of the emitted ones
/// (8, 32), the one that spends the fewest products ([`gcm_products`]), 8 on a tie. Both parties
/// derive it from the public record lengths. A record no class holds (more than 1,056 blocks,
/// past any TLS 1.3 record) is refused.
pub fn gcm_powers(ms: &[usize]) -> Result<usize> {
    Program::GCM_RECORD_GROUPS
        .iter()
        .filter_map(|(k, _)| gcm_products(ms, *k).map(|p| (p, *k)))
        .min()
        .map(|(_, k)| k)
        .ok_or(MpcError::Malformed("a response record longer than a TLS 1.3 record"))
}

/// The record verdict program for a record of `m` GHASH blocks under `k` powers: the smallest
/// emitted group count `G` with `k G >= m`.
pub(crate) fn gcm_class(k: usize, m: usize) -> Result<(usize, Program)> {
    let (_, groups) = Program::GCM_RECORD_GROUPS.iter().find(|(kk, _)| *kk == k).ok_or(MpcError::Protocol("no such GCM key stage"))?;
    let g = *groups.iter().find(|g| k * **g >= m).ok_or(MpcError::Malformed("a response record longer than a TLS 1.3 record"))?;
    Ok((g, Program::gcm_record(k, g).ok_or(MpcError::Protocol("no such GCM record program"))?))
}

/// AES-128-GCM, once per key generation and count of powers `k`: from the carried server write key
/// (128 handles) the round keys and `H^1 .. H^k`, `H = AES_K(0^128)` (the Lean-emitted
/// `gcm_key_k{k}`, theorem `PqTlsn.Circuit.GcmCheck.gcm_key_eval`), kept (`1408 + 128 k`
/// handles). Opens nothing.
pub fn gcm_key_stage(key: &[Handle], generation: u32, k: usize) -> Result<Stage> {
    if key.len() != 128 {
        return Err(MpcError::Protocol("the AES-128-GCM check carries a 128-bit server key"));
    }
    let program = Program::gcm_key(k).ok_or(MpcError::Protocol("no such GCM key stage"))?;
    let mut b = Builder::new();
    let x = b.carried(128);
    let keep = program.prog().instantiate(&mut b, &x);
    Ok(Stage {
        id: sha3_256_parts(&[b"pqtlsn/respcheck/gcm-key", &generation.to_be_bytes(), &(k as u64).to_be_bytes()]),
        circuit: b.finish(),
        carried: key.to_vec(),
        outputs: vec![],
        keep,
    })
}

/// The public inputs of `recordProg k g` for `record` (`17 03 03 ‖ len ‖ ct ‖ tag`) at sequence
/// number `seq`, as `PqTlsn.Circuit.GcmCheck.recordInput` lays them out from `pubBase k` on:
/// `[seq]64`, `[2 + (l - 1) / 16]32` (the counter of the last ciphertext block), the one-hot of
/// `(l - 1) mod 16`, `l = 3`, `l = 6`, the received tag, and the record's GHASH blocks (header,
/// ciphertext, lengths) reversed in `k g` slots of 128 bits, zero past them; `l` the ciphertext's
/// length. Every bit a constant.
pub fn gcm_record_public(k: usize, g: usize, seq: u64, record: &[u8]) -> Result<Vec<Bit>> {
    let (ct, tag) = split(record)?;
    let l = ct.len();
    let blocks = pqtlsn_crypto::gcm::ghash_blocks(&record[..5], ct);
    if blocks.len() > k * g {
        return Err(MpcError::Protocol("a GCM record past its program's slots"));
    }
    let mut x = Vec::with_capacity(242 + 128 * k * g);
    x.extend(const_bytes(&seq.to_be_bytes()));
    x.extend(const_bytes(&u32::try_from(2 + (l - 1) / 16).map_err(|_| MpcError::Malformed("a response record"))?.to_be_bytes()));
    x.extend((0..16).map(|o| Bit::Const(o == (l - 1) % 16)));
    x.push(Bit::Const(l == 3));
    x.push(Bit::Const(l == KEY_UPDATE_LEN));
    x.extend(const_bytes(tag));
    for blk in blocks.iter().rev() {
        x.extend(const_bytes(blk));
    }
    x.resize(242 + 128 * k * g, Bit::ZERO);
    Ok(x)
}

/// AES-128-GCM, the records of one record stage ([`gcm_stage_groups`]): record `i` is sequence number
/// `first_seq + i` of generation `generation`. Carries the key stage's round keys and powers
/// (`powers`, `1408 + 128 k`) and the server IV (`iv`, 96); per record the emitted
/// `gcm_record_k{k}_g{G}` (theorem `PqTlsn.Circuit.GcmCheck.gcm_record_eval`) on them and the
/// record's public layout ([`gcm_record_public`]), its 26 bits output to both parties: `pass`,
/// gated by it the last inner-plaintext byte, for `l = 3` the first two, and whether a 6-byte
/// inner plaintext is one `KeyUpdate`. The id names the whole records: the tags enter the
/// verdict as public constants, which the engines' shape check does not compare.
pub fn gcm_record_stage(powers: &[Handle], iv: &[Handle], k: usize, generation: u32, first_seq: u64, records: &[Vec<u8>]) -> Result<Stage> {
    if powers.len() != 1408 + 128 * k || iv.len() != 96 {
        return Err(MpcError::Protocol("the AES-128-GCM check carries the round keys, the powers of H and the IV"));
    }
    let mut b = Builder::new();
    let kept = b.carried(powers.len());
    let ivw = b.carried(96);
    let mut carried = powers.to_vec();
    carried.extend_from_slice(iv);
    let mut id: Vec<Vec<u8>> = vec![
        b"pqtlsn/respcheck/gcm-record".to_vec(),
        generation.to_be_bytes().to_vec(),
        first_seq.to_be_bytes().to_vec(),
        (k as u64).to_be_bytes().to_vec(),
        (records.len() as u64).to_be_bytes().to_vec(),
    ];
    let mut outputs = Vec::with_capacity(records.len());
    for (i, rec) in records.iter().enumerate() {
        let (ct, _) = split(rec)?;
        let (g, program) = gcm_class(k, gcm_blocks(ct.len()))?;
        let mut x = kept[..1408].to_vec();
        x.extend_from_slice(&ivw);
        x.extend_from_slice(&kept[1408..]);
        x.extend(gcm_record_public(k, g, first_seq + i as u64, rec)?);
        outputs.push(Output { bits: program.prog().instantiate(&mut b, &x), to: vec![0, 1] });
        id.push((rec.len() as u64).to_be_bytes().to_vec());
        id.push(rec.clone());
    }
    let id = sha3_256_parts(&id.iter().map(Vec::as_slice).collect::<Vec<_>>());
    Ok(Stage { id, circuit: b.finish(), carried, outputs, keep: vec![] })
}

/// AES-128-GCM, one segment: `records` at sequence numbers from `first_seq` of generation
/// `generation`, under the carried server `key ‖ iv` (224 handles), each record's verdict. The key
/// stage for the segment's count of powers ([`gcm_powers`]) runs once per generation (`keys`).
pub fn gcm_check_segment<E: Engine>(
    e: &mut E,
    key_iv: &[Handle],
    keys: &mut GcmKeys,
    records: &[Vec<u8>],
    generation: u32,
    first_seq: u64,
) -> Result<Vec<Verdict>> {
    if e.party().n() != 2 {
        return Err(MpcError::Protocol("the response check is two-party"));
    }
    if key_iv.len() != 224 {
        return Err(MpcError::Protocol("the AES-128-GCM check carries the server key and IV"));
    }
    let ms: Vec<usize> = records.iter().map(|r| split(r).map(|(ct, _)| gcm_blocks(ct.len()))).collect::<Result<_>>()?;
    let k = gcm_powers(&ms)?;
    let powers = match keys.0.iter().find(|(kk, _)| *kk == k) {
        Some((_, h)) => h.clone(),
        None => {
            let h = e.run(&gcm_key_stage(&key_iv[..128], generation, k)?, &[])?.kept;
            keys.0.push((k, h.clone()));
            h
        }
    };
    let mut verdicts = Vec::with_capacity(records.len());
    for group in gcm_stage_groups(records) {
        let (powers, iv, owned) = (powers.clone(), key_iv[128..].to_vec(), records[group.clone()].to_vec());
        let at = first_seq + group.start as u64;
        let out = e.run_rebuildable(std::sync::Arc::new(move || gcm_record_stage(&powers, &iv, k, generation, at, &owned)), &[])?;
        for o in &out.outputs {
            let v = o.as_ref().ok_or(MpcError::Protocol("a verdict"))?;
            if v.len() != 26 {
                return Err(MpcError::Malformed("a verdict"));
            }
            let al = from_bits(&v[9..25]);
            verdicts.push(Verdict { pass: v[0] == 1, last: from_bits(&v[1..9])[0], alert: [al[0], al[1]], key_update: v[25] == 1 });
        }
    }
    Ok(verdicts)
}

/// The most ciphertext bytes one AES-128-GCM record stage holds: a stage's memory grows with its
/// records' bytes (the XOR forms of the GHASH products, about 39 KiB a byte at a seat under the
/// authenticated engine), so a segment's records are read in stages of at most this many bytes,
/// and a longer record in a stage of its own ([`gcm_stage_groups`]).
pub const GCM_STAGE_BYTES: usize = 8 << 10;

/// The record stages of a segment under AES-128-GCM: consecutive records grouped while their
/// ciphertexts total at most [`GCM_STAGE_BYTES`], a longer record alone.
fn gcm_stage_groups(records: &[Vec<u8>]) -> Vec<std::ops::Range<usize>> {
    let mut out: Vec<std::ops::Range<usize>> = Vec::new();
    let mut bytes = 0;
    for (i, r) in records.iter().enumerate() {
        let len = r.len().saturating_sub(5 + 16);
        match out.last_mut() {
            Some(last) if bytes + len <= GCM_STAGE_BYTES => {
                last.end = i + 1;
                bytes += len;
            }
            _ => {
                out.push(i..i + 1);
                bytes = len;
            }
        }
    }
    out
}

/// What the check costs a session whose response has inner plaintexts of `inner` bytes, record
/// by record (a checked session's preprocessing is made for
/// [`pqtlsn_wire::records::EXPECTED_RESPONSE`] per request; a response with more or longer records
/// makes the rest of its material on demand, and so does a server `KeyUpdate` the check follows:
/// no server measured sends one, so no session's preprocessing is made for the
/// [`pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES`] it may follow, which the fee prices and the
/// seat books instead): every stage it evaluates under `suite`, the server-key stage and each
/// segment's ([`segments`]), built on placeholder handles (and, under ChaCha20-Poly1305,
/// challenges: the gate count moves slightly with their constant bits), and the number of `F_p`
/// products of its ladders and commitments (each takes 130 authenticated bits of OT; none under
/// AES-128-GCM). Empty for a suite the check refuses.
#[must_use]
pub fn sizing(suite: CipherSuite, inner: &[usize]) -> (Vec<Stage>, usize) {
    let mut prg = pqtlsn_crypto::rng::Prg::new(&[0x5a; 32], 0);
    let records: Vec<Vec<u8>> = inner
        .iter()
        .map(|l| {
            let mut r = vec![0x17, 0x03, 0x03];
            r.extend(u16::try_from(l + 16).unwrap_or(u16::MAX).to_be_bytes());
            r.extend(prg.bytes(l + 16));
            r
        })
        .collect();
    let parsed: Vec<(&[u8], &[u8])> = records.iter().map(|r| split(r).expect("a sizing record")).collect();
    let Ok(server_keys) = server_keys_stage(suite, &[0; 256], 0) else { return (Vec::new(), 0) };
    let mut stages = vec![server_keys];
    if suite == CipherSuite::Aes128GcmSha256 {
        let mut keyed: Vec<usize> = Vec::new();
        for seg in segments(&records) {
            let ms: Vec<usize> = parsed[seg.clone()].iter().map(|(ct, _)| gcm_blocks(ct.len())).collect();
            let Ok(k) = gcm_powers(&ms) else { continue };
            if !keyed.contains(&k) {
                keyed.push(k);
                stages.push(gcm_key_stage(&[0; 128], 0, k).expect("128 handles"));
            }
            for group in gcm_stage_groups(&records[seg.clone()]) {
                let group = seg.start + group.start..seg.start + group.end;
                stages.push(gcm_record_stage(&vec![0; 1408 + 128 * k], &[0; 96], k, 0, group.start as u64, &records[group]).expect("sized records"));
            }
        }
        return (stages, 0);
    }
    for seg in segments(&records) {
        let cts: Vec<&[u8]> = parsed[seg.clone()].iter().map(|(ct, _)| *ct).collect();
        let tags: Vec<&[u8]> = parsed[seg.clone()].iter().map(|(_, t)| *t).collect();
        let ids: Vec<&[u8]> = records[seg.clone()].iter().map(Vec::as_slice).collect();
        let n = seg.len();
        let kept: Vec<Vec<Handle>> = (0..n).map(|_| vec![0; KEPT_PER_RECORD]).collect();
        let coins = prg.seed();
        let mu = mus(&prg.seed(), n);
        stages.extend([
            key_blocks_stage(&[0; 352], 0, seg.start as u64, &cts),
            fixed_stage(&ids),
            record_stage(&vec![0; 780 * n], &kept, &tags, (challenge(&coins, 1), challenge(&coins, 2)), &coins, &ids),
            verdict_stage(&vec![0; 131 * n], &kept, &mu, (&coins, &coins), &ids),
        ]);
    }
    let products = parsed.iter().map(|(ct, _)| 2 * mac_blocks(ct).len() - 1).sum();
    (stages, products)
}

/// Why an honest prover does not commit a checked response ([`commit_rule`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Record `.0` failed its tag: altered on the path (or by the seat's abort).
    BadTag(usize),
    /// Record `.0` ends in a zero byte: padded, so its content type is not what the check saw.
    Padded(usize),
    /// Record `.0` is an alert other than `close_notify` (level, description), or an alert record
    /// that is not exactly two bytes.
    Alert(usize, u8, u8),
    /// Record `.0` has a content type the rule refuses.
    ContentType(usize, u8),
    /// The policy requires `close_notify` and the stream did not end in one (nor at the record
    /// that crossed the response limit).
    NoCloseNotify,
    /// Records follow the one that crossed the response limit
    /// ([`pqtlsn_wire::records::Over::Past`]): the prover reads no further than that record.
    PastLimit,
}

/// The prover's commit rule over the checked records: how many to commit (through the first
/// `close_notify`), or why not to commit at all. Record by record it is the rule
/// ([`pqtlsn_wire::check::step`]) an application that opens what was committed applies to it:
/// every committed record passes its tag; each is handshake (22) or application data (23), except
/// that the last may be `close_notify` (21, a 3-byte inner plaintext with description 0); none is
/// padded; under `require_close_notify` the last is `close_notify`, unless the records cross the
/// response limit `(max records, max bytes)` at their last record
/// ([`pqtlsn_wire::records::over_limit`]): the server sent more than the limit and the prover
/// stopped there, which only the server can cause ([`pqtlsn_wire::check::verdict`]'s `over`).
/// A committed record that breaks it is then the committer's deviation.
pub fn commit_rule(records: &[Vec<u8>], verdicts: &[Verdict], require_close_notify: bool, limit: (u32, u32)) -> std::result::Result<usize, Refusal> {
    use pqtlsn_wire::check::{refusal, verdict, ALERT, BAD_TAG, CLOSE, CLOSED, PADDED, TAGS};
    use pqtlsn_wire::records::{over_limit, Over};
    if records.len() != verdicts.len() {
        // A verdict per record, or nothing is known of the ones without.
        return Err(Refusal::BadTag(records.len().min(verdicts.len())));
    }
    let over = match over_limit(records.iter().map(Vec::len), limit.0, limit.1) {
        Over::Past => return Err(Refusal::PastLimit),
        o => matches!(o, Over::Crossed { .. }),
    };
    let mut rule = 0;
    for (i, (rec, v)) in records.iter().zip(verdicts).enumerate() {
        rule = judge(rule, i, rec, v);
        match refusal(rule) {
            0 if rule & CLOSED != 0 => return Ok(i + 1),
            0 => {}
            BAD_TAG => return Err(Refusal::BadTag(i)),
            PADDED => return Err(Refusal::Padded(i)),
            ALERT => return Err(Refusal::Alert(i, v.alert[0], v.alert[1])),
            // A content type the rule refuses (after a `close_notify` nothing is reached: the
            // rule commits through it).
            _ => return Err(Refusal::ContentType(i, v.last)),
        }
    }
    let check = if require_close_notify { TAGS | CLOSE } else { TAGS };
    if verdict(rule, u32::try_from(records.len()).unwrap_or(u32::MAX), check, over).is_some() {
        return Err(Refusal::NoCloseNotify);
    }
    Ok(records.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::party::{all_ok, local_parties, run_all};
    use pqtlsn_crypto::aead::chacha20_poly1305_seal;
    use pqtlsn_crypto::rng::Prg;

    fn bits(bytes: &[u8]) -> Vec<u8> {
        bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)).collect()
    }

    /// The authenticated engine on a bare party.
    struct Auth<'a>(&'a mut Party);
    impl Engine for Auth<'_> {
        fn party(&mut self) -> &mut Party {
            self.0
        }
        fn run(&mut self, stage: &Stage, inputs: &[u8]) -> Result<StageResult> {
            self.0.run_stage(stage, inputs)
        }
    }

    /// The asymmetric engine, keeping the per-record stages as recipes as a session does.
    struct Asym<'a>(&'a mut Party, crate::gtp::Gtp);
    impl Engine for Asym<'_> {
        fn party(&mut self) -> &mut Party {
            self.0
        }
        fn run(&mut self, stage: &Stage, inputs: &[u8]) -> Result<StageResult> {
            self.1.run_stage(self.0, stage, inputs)
        }
        fn run_rebuildable(&mut self, recipe: crate::gtp::Recipe, inputs: &[u8]) -> Result<StageResult> {
            let stage = recipe()?;
            let out = self.1.run_stage(self.0, &stage, inputs)?;
            self.1.rebuildable(&stage.id, recipe)?;
            Ok(out)
        }
    }

    /// Seal `inner` (content ‖ type) as record `seq` under `key`, `iv`.
    fn seal(key: &[u8; 32], iv: &[u8; 12], seq: u64, inner: &[u8]) -> Vec<u8> {
        let aad = tls13::record_aad(inner.len() + 16);
        let mut rec = aad.to_vec();
        rec.extend(chacha20_poly1305_seal(key, &tls13::record_nonce(iv, seq), &aad, inner));
        rec
    }

    /// A ticket-like handshake record, an HTTP response of 330 bytes, and `close_notify`.
    fn stream(key: &[u8; 32], iv: &[u8; 12]) -> Vec<Vec<u8>> {
        let mut nst = vec![0x04, 0, 0, 0xc4];
        nst.resize(200, 0x41);
        nst.push(22);
        let mut http = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".to_vec();
        http.resize(330, b'7');
        http.push(23);
        vec![seal(key, iv, 0, &nst), seal(key, iv, 1, &http), seal(key, iv, 2, &[1, 0, 21])]
    }

    /// Two parties with the server key and IV as kept wires (the prover inputs them here; in a
    /// session they come from `traffic_keys_sha256` on the kept `SATS_0`).
    fn run_check(asym: bool, records: Vec<Vec<u8>>, key: [u8; 32], iv: [u8; 12], dev: Deviation) -> (Vec<Vec<Verdict>>, crate::net::Traffic) {
        let (res, traffic) = run_check_each(asym, [records.clone(), records], key, iv, dev);
        (all_ok(res).unwrap(), traffic)
    }

    /// [`run_check`] with each party's own records (the prover's first).
    fn run_check_each(
        asym: bool,
        records: [Vec<Vec<u8>>; 2],
        key: [u8; 32],
        iv: [u8; 12],
        dev: Deviation,
    ) -> (Vec<Result<Vec<Verdict>>>, crate::net::Traffic) {
        let (mut parties, stats) = local_parties(2);
        if asym {
            // The garble-then-prove garbler (the prover) keeps the offset with lsb 1.
            for p in &mut parties {
                p.pre.delta |= u128::from(p.me() == 0);
            }
        }
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let before = stats.snapshot();
        let res = run_all(&mut parties, |p| {
            let mut b = Builder::new();
            let k = b.inputs(0, 352);
            let st = Stage { id: [9; 32], circuit: b.finish(), carried: vec![], outputs: vec![], keep: k };
            let mut kiv = key.to_vec();
            kiv.extend_from_slice(&iv);
            let mine = if p.me() == 0 { bits(&kiv) } else { Vec::new() };
            let records = &records[p.me()];
            if asym {
                let mut e = Asym(p, crate::gtp::Gtp::new());
                let kept = e.run(&st, &mine)?.kept;
                check_with(&mut e, &kept, records, 0, 0, &dev)
            } else {
                let mut e = Auth(p);
                let kept = e.run(&st, &mine)?.kept;
                check_with(&mut e, &kept, records, 0, 0, &dev)
            }
        });
        (res, stats.snapshot().since(&before))
    }

    fn key_iv(seed: u8) -> ([u8; 32], [u8; 12]) {
        let mut prg = Prg::new(&[seed; 32], 0);
        (prg.bytes(32).try_into().unwrap(), prg.bytes(12).try_into().unwrap())
    }

    /// No response limit.
    const NONE: (u32, u32) = (u32::MAX, u32::MAX);

    /// Rows R9 and N6: records that cross the response limit at their last record need no
    /// `close_notify` under `tags+close`, by the rule the chain applies
    /// (`pqtlsn_wire::check::verdict`'s `over`); the same records within the limit (the control)
    /// do; a record after the crossing one is never committed; the exemption is from the close
    /// alone, not from a tag.
    #[test]
    fn the_commit_rule_exempts_a_crossed_limit_from_close() {
        use pqtlsn_wire::check::{step, verdict, CLOSE, TAGS};
        let rec = |len: usize| vec![0u8; 5 + len + 16];
        let ok = |last: u8| Verdict { pass: true, last, alert: [0, 0], key_update: false };
        let bad = Verdict { pass: false, last: 0, alert: [0, 0], key_update: false };
        let recs = vec![rec(100), rec(100), rec(100)];
        let v = [ok(23), ok(23), ok(23)];
        assert_eq!(commit_rule(&recs, &v, true, NONE), Err(Refusal::NoCloseNotify));
        assert_eq!(commit_rule(&recs, &v, true, (3, 363)), Err(Refusal::NoCloseNotify), "at the limit exactly: within");
        assert_eq!(commit_rule(&recs, &v, true, (2, 1000)), Ok(3), "crossed by the record limit");
        assert_eq!(commit_rule(&recs, &v, true, (10, 362)), Ok(3), "crossed by the byte limit");
        assert_eq!(commit_rule(&recs, &v, true, (1, 1000)), Err(Refusal::PastLimit));
        assert_eq!(commit_rule(&recs, &[ok(23), ok(23), bad], true, (2, 1000)), Err(Refusal::BadTag(2)));
        // The chain's verdict on the same records, with and without `over`.
        let rule = (0..3).fold(0, |r, i| step(r, i, true, 23, false, false));
        assert!(verdict(rule, 3, TAGS | CLOSE, false).is_some());
        assert_eq!(verdict(rule, 3, TAGS | CLOSE, true), None);
    }

    #[test]
    fn the_commit_rule_commits_through_close_notify_and_refuses_what_open_would_fault() {
        let rec = |len: usize| vec![0u8; 5 + len + 16];
        let ok = |last: u8| Verdict { pass: true, last, alert: [0, 0], key_update: false };
        let close = Verdict { pass: true, last: 21, alert: [1, 0], key_update: false };
        let recs = vec![rec(201), rec(331), rec(3), rec(40)];
        // Through close_notify; what follows it is not committed.
        assert_eq!(commit_rule(&recs, &[ok(22), ok(23), close, ok(23)], true, NONE), Ok(3));
        assert_eq!(commit_rule(&recs[..2], &[ok(22), ok(23)], false, NONE), Ok(2));
        assert_eq!(commit_rule(&recs[..2], &[ok(22), ok(23)], true, NONE), Err(Refusal::NoCloseNotify));
        let bad = Verdict { pass: false, last: 0, alert: [0, 0], key_update: false };
        assert_eq!(commit_rule(&recs[..3], &[ok(22), bad, close], false, NONE), Err(Refusal::BadTag(1)));
        assert_eq!(commit_rule(&recs[..3], &[ok(22), ok(0), close], false, NONE), Err(Refusal::Padded(1)));
        assert_eq!(commit_rule(&recs[..3], &[ok(22), ok(24), close], false, NONE), Err(Refusal::ContentType(1, 24)));
        let fatal = Verdict { pass: true, last: 21, alert: [2, 40], key_update: false };
        assert_eq!(commit_rule(&recs[..3], &[ok(22), ok(23), fatal], false, NONE), Err(Refusal::Alert(2, 2, 40)));
        // An alert record of another length: Open's alert reader refuses it.
        assert_eq!(commit_rule(&recs[..3], &[ok(22), close, close], false, NONE), Err(Refusal::Alert(1, 1, 0)));
    }

    /// Audit N27: one `close_notify` predicate (`pqtlsn_wire::check::close_notify`): the commit
    /// rule and the receipt's decryption judge the same authenticated alert alike, whatever its
    /// level (RFC 8446 section 6: the level is ignored in TLS 1.3), and another description is no
    /// close in either.
    #[test]
    fn the_commit_rule_and_the_decryption_agree_on_close_notify() {
        use pqtlsn_tls::record::RecordKeys;
        let suite = CipherSuite::ChaCha20Poly1305Sha256;
        let sats = [9u8; 32];
        let k = RecordKeys::new(suite, &sats);
        for (alert, closes) in [([1u8, 0u8], true), ([2, 0], true), ([1, 1], false), ([2, 40], false)] {
            let data = k.seal(0, 23, b"x").unwrap().encode();
            let last = k.seal(1, 21, &alert).unwrap().encode();
            let opened =
                crate::notarize::decrypt_response(suite, &sats, &[data.clone(), last.clone()], pqtlsn_wire::table::Check::Off, false).unwrap();
            // Under the check the receipt reads by the rule: an alert other than close_notify stops it.
            let checked =
                crate::notarize::decrypt_response(suite, &sats, &[data.clone(), last.clone()], pqtlsn_wire::table::Check::TagsAndClose, false);
            let rule = commit_rule(
                &[data, last],
                &[Verdict { pass: true, last: 23, alert: [0, 0], key_update: false }, Verdict { pass: true, last: 21, alert, key_update: false }],
                true,
                NONE,
            );
            assert_eq!((opened.close_notify, rule.is_ok()), (closes, closes), "{alert:?}");
            assert_eq!(checked.map(|o| o.close_notify).ok(), closes.then_some(true), "{alert:?}");
        }
    }

    #[test]
    fn honest_records_pass_and_show_their_types_in_both_engines() {
        for asym in [false, true] {
            let (key, iv) = key_iv(1);
            let (v, traffic) = run_check(asym, stream(&key, &iv), key, iv, Deviation::default());
            eprintln!("asymmetric={asym}: three records (201, 331, 3 bytes), {} bytes moved", traffic.bytes);
            for party in &v {
                assert_eq!(
                    party,
                    &vec![
                        Verdict { pass: true, last: 22, alert: [0, 0], key_update: false },
                        Verdict { pass: true, last: 23, alert: [0, 0], key_update: false },
                        Verdict { pass: true, last: 21, alert: [1, 0], key_update: false },
                    ],
                    "asymmetric={asym}"
                );
            }
        }
    }

    /// From a kept traffic secret, as in a session (`SATS_0` kept by the application stage): the
    /// server-key stage, then the check, on records sealed under the keys RFC 8446 derives.
    #[test]
    fn the_check_runs_from_the_kept_traffic_secret() {
        let secret: [u8; 32] = Prg::new(&[5; 32], 0).bytes(32).try_into().unwrap();
        let (key, iv) = tls13::record_keys(tls13::CipherSuite::ChaCha20Poly1305Sha256, &secret);
        let key: [u8; 32] = key.try_into().unwrap();
        let records = stream(&key, &iv);
        let (mut parties, _) = local_parties(2);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let v = all_ok(run_all(&mut parties, |p| {
            let mut b = Builder::new();
            let k = b.inputs(0, 256);
            let st = Stage { id: [8; 32], circuit: b.finish(), carried: vec![], outputs: vec![], keep: k };
            let mine = if p.me() == 0 { bits(&secret) } else { Vec::new() };
            let mut e = Auth(p);
            let sats = e.run(&st, &mine)?.kept;
            check(&mut e, CipherSuite::ChaCha20Poly1305Sha256, &sats, &records)
        }))
        .unwrap();
        for party in &v {
            assert!(party.iter().all(|x| x.pass));
            assert_eq!(party.iter().map(|x| x.last).collect::<Vec<_>>(), vec![22, 23, 21]);
        }
    }

    #[test]
    fn an_on_path_flip_of_one_bit_fails_that_record_and_opens_nothing_of_it() {
        for asym in [false, true] {
            let (key, iv) = key_iv(2);
            let mut recs = stream(&key, &iv);
            recs[1][5 + 40] ^= 0x08;
            let (v, _) = run_check(asym, recs.clone(), key, iv, Deviation::default());
            for party in &v {
                assert!(party[0].pass && party[2].pass, "asymmetric={asym}");
                assert_eq!(party[1], Verdict { pass: false, last: 0, alert: [0, 0], key_update: false }, "asymmetric={asym}");
            }
            // The tag alone.
            let mut recs = stream(&key, &iv);
            let n = recs[2].len();
            recs[2][n - 1] ^= 0x80;
            let (v, _) = run_check(asym, recs, key, iv, Deviation::default());
            assert!(!v[0][2].pass && v[0][0].pass && v[0][1].pass, "asymmetric={asym}");
        }
    }

    /// The received tags enter the verdict as public constants, which the engines' shape check does
    /// not compare: a seat shown other tags than the prover holds (the same ciphertexts) is refused
    /// at the first stage naming the whole records, before any verdict.
    #[test]
    fn parties_holding_records_that_differ_only_in_a_tag_are_refused_at_the_stage() {
        use crate::error::Check;
        for asym in [false, true] {
            let (key, iv) = key_iv(4);
            let recs = stream(&key, &iv);
            let mut other = recs.clone();
            let n = other[1].len();
            other[1][n - 3] ^= 0x10;
            let (res, _) = run_check_each(asym, [recs, other], key, iv, Deviation::default());
            assert!(
                matches!(all_ok(res), Err(MpcError::Cheat { check: Check::PublicInput, .. })),
                "asymmetric={asym}: records differing in a tag were checked"
            );
        }
    }

    /// The attack of `arith::tests::a_skewing_sender_turns_an_altered_ciphertext_into_the_honest_tag`
    /// against the check: the path changes the block of record 0 multiplied by `r^4`, the seat skews
    /// the ladder so the accumulator equals the honest one. The recurrence `A = r B` over the
    /// committed shares catches it.
    #[test]
    fn a_seat_that_skews_the_ladder_cannot_turn_a_flipped_record_into_a_pass() {
        for asym in [false, true] {
            let (key, iv) = key_iv(3);
            let honest = stream(&key, &iv);
            let mut recs = honest.clone();
            // Record 0: 201 bytes, so k = 2 + 13 = 15 blocks; block i is multiplied by r^(k - i).
            let ct = &honest[0][5..honest[0].len() - 16];
            let k = mac_blocks(ct).len();
            let m = 8; // the last doubling's receiver factor r^8 (powers 9..15 come from it)
            let a = k - m; // the block multiplied by r^m: the aad block is 0, so ct block a - 1
            recs[0][5 + 16 * (a - 1)] ^= 0x01;
            let altered = mac_blocks(&recs[0][5..recs[0].len() - 16]);
            let delta = altered[a].sub(&mac_blocks(ct)[a]);
            // Product 0 of doubling m makes r^(m+1), the power of block k - m - 1.
            let d = delta.neg().mul(&altered[k - m - 1].invert());
            // Control: with the skewed power r^(m+1) + d r^m, the altered blocks accumulate to the
            // honest accumulator for every r, so a tag check alone would pass.
            let mut prg = Prg::new(&[33; 32], 0);
            let r = Fe1305::random(&mut prg);
            let pw: Vec<Fe1305> = (1..=k)
                .scan(Fe1305::ONE, |x, _| {
                    *x = x.mul(&r);
                    Some(*x)
                })
                .collect();
            let mut skewed = pw.clone();
            skewed[m] = skewed[m].add(&d.mul(&pw[m - 1]));
            let acc = |c: &[Fe1305], p: &[Fe1305]| c.iter().enumerate().fold(Fe1305::ZERO, |a, (i, x)| a.add(&x.mul(&p[k - 1 - i])));
            assert_eq!(acc(&altered, &skewed), acc(&mac_blocks(ct), &pw));
            let dev = Deviation { skew: vec![(m, d)], compensate: true, ..Deviation::default() };
            let (v, _) = run_check(asym, recs, key, iv, dev);
            assert!(!v[0][0].pass && !v[1][0].pass, "asymmetric={asym}");
            assert!(v[0][1].pass && v[0][2].pass, "asymmetric={asym}");
        }
    }

    /// The path changes only a tag; the seat moves its share of the accumulator by the same amount
    /// (`F-B`: without the MAC that is a pass). The session's one MAC check, over `Σ μ_i Zs_i`,
    /// catches it in whichever record (`μ_0 = 1` or a random `μ_i`), and then no record passes.
    #[test]
    fn a_seat_that_shifts_its_accumulator_cannot_pass_a_changed_tag() {
        for asym in [false, true] {
            for at in 0..3 {
                let (key, iv) = key_iv(4);
                let mut recs = stream(&key, &iv);
                let n = recs[at].len();
                let t = u128::from_le_bytes(recs[at][n - 16..].try_into().unwrap()).wrapping_add(1);
                recs[at][n - 16..].copy_from_slice(&t.to_le_bytes());
                let dev = Deviation { acc_offsets: vec![(at, Fe1305::ONE)], ..Deviation::default() };
                let (v, _) = run_check(asym, recs, key, iv, dev);
                for party in &v {
                    assert!(party.iter().all(|x| !x.pass), "asymmetric={asym}, record {at}");
                }
            }
        }
    }

    /// One application record of `len` inner bytes (content, then type 23).
    fn one_record(key: &[u8; 32], iv: &[u8; 12], len: usize) -> Vec<Vec<u8>> {
        let mut inner = vec![b'x'; len - 1];
        inner.push(23);
        vec![seal(key, iv, 0, &inner)]
    }

    /// Step `ρ` of the argument: the commitments come before `ρ`. A seat that knew `ρ` when it ran
    /// the ladder passes a record whose ciphertext the path changed: it skews two products of the
    /// last doubling by `d0 = −ρ d1`, which cancels in `A − r B` at that `ρ` and nowhere else, and
    /// `d1` is chosen so the skewed powers accumulate the altered blocks to the honest accumulator.
    /// Control: with `ρ` known (rigged) the altered record passes; with `ρ` tossed after the
    /// commitments, the same seat fails.
    #[test]
    fn a_seat_passes_an_altered_record_only_if_it_knew_rho_before_committing() {
        for asym in [false, true] {
            let (key, iv) = key_iv(6);
            let honest = one_record(&key, &iv, 70);
            let ct = &honest[0][5..honest[0].len() - 16];
            let blocks = mac_blocks(ct);
            let k = blocks.len();
            // k = 7: the last doubling has receiver factor r^4 and makes r^5, r^6, r^7.
            let m = 4;
            assert_eq!(k, 7);
            let mut recs = honest.clone();
            // Block k - m (multiplied by r^m) is ciphertext block k - m - 1: block 0 is the aad's.
            recs[0][5 + 16 * (k - m - 1)] ^= 0x01;
            let altered = mac_blocks(&recs[0][5..recs[0].len() - 16]);
            let change = altered[k - m].sub(&blocks[k - m]);
            let guess = Fe1305::random(&mut Prg::new(&[61; 32], 0));
            // Products 0 and 1 make r^(m+1), r^(m+2), the powers of blocks k-m-1 and k-m-2:
            // change + c[k-m-1] d0 + c[k-m-2] d1 = 0 with d0 = -guess d1.
            let d1 = change.neg().mul(&altered[k - m - 2].sub(&guess.mul(&altered[k - m - 1])).invert());
            let d0 = guess.mul(&d1).neg();
            let dev = Deviation { skew: vec![(m, d0), (m, d1)], compensate: true, ..Deviation::default() };
            let known = Deviation { rig: Rig { rho: Some(guess), ..Rig::default() }, ..dev.clone() };
            let (v, _) = run_check(asym, recs.clone(), key, iv, known);
            assert_eq!(
                v[0],
                vec![Verdict { pass: true, last: 23, alert: [0, 0], key_update: false }],
                "control, asymmetric={asym}: a known rho passes the altered record"
            );
            let (v, _) = run_check(asym, recs, key, iv, dev);
            assert!(!v[0][0].pass && !v[1][0].pass, "asymmetric={asym}");
        }
    }

    /// Step `λ` of the argument: the seat's `A, B, acc` are kept wires before `λ`. A seat that knew
    /// `λ1, λ2` when it committed passes a record whose tag the path moved by `t`: it adds `t` to its
    /// accumulator share and commits to powers off by `a_(j+1) = −λ1 a_j`, with `a_1` solving
    /// `a_1 (1 + λ2 Σ_j c_(k−j) (−λ1)^(j−1)) = λ2 t`. Then `As + λ1 Bs + λ2 accs` equals the same
    /// combination of the committed values for every `ρ`, so the MAC check passes on wires that are
    /// not the committed ones. Control: with `λ` known the changed tag passes; tossed after the
    /// inputs are fixed, the same seat fails.
    #[test]
    fn a_seat_passes_a_changed_tag_only_if_it_knew_lambda_before_its_inputs_were_fixed() {
        for asym in [false, true] {
            let (key, iv) = key_iv(7);
            let mut recs = one_record(&key, &iv, 20);
            let blocks = mac_blocks(&recs[0][5..recs[0].len() - 16]);
            let k = blocks.len();
            let n = recs[0].len();
            let t = u128::from_le_bytes(recs[0][n - 16..].try_into().unwrap()).wrapping_add(1);
            recs[0][n - 16..].copy_from_slice(&t.to_le_bytes());
            let mut prg = Prg::new(&[62; 32], 0);
            let (l1, l2) = (Fe1305::random(&mut prg), Fe1305::random(&mut prg));
            // (-l1)^(j-1) for j = 1..k, and the sum over the powers' blocks c_(k-j).
            let pw: Vec<Fe1305> = (0..k)
                .scan(Fe1305::ONE, |x, _| {
                    let v = *x;
                    *x = x.mul(&l1).neg();
                    Some(v)
                })
                .collect();
            let sum = (1..=k).fold(Fe1305::ZERO, |a, j| a.add(&blocks[k - j].mul(&pw[j - 1])));
            let a1 = l2.mul(&Fe1305::ONE.add(&l2.mul(&sum)).invert());
            let lies: Vec<Fe1305> = pw.iter().map(|x| x.mul(&a1)).collect();
            let dev = Deviation { acc_offsets: vec![(0, Fe1305::ONE)], commit_lies: vec![(0, lies)], ..Deviation::default() };
            let known = Deviation { rig: Rig { lambda: Some((l1, l2)), ..Rig::default() }, ..dev.clone() };
            let (v, _) = run_check(asym, recs.clone(), key, iv, known);
            assert_eq!(
                v[0],
                vec![Verdict { pass: true, last: 23, alert: [0, 0], key_update: false }],
                "control, asymmetric={asym}: a known lambda passes the changed tag"
            );
            let (v, _) = run_check(asym, recs, key, iv, dev);
            assert!(!v[0][0].pass && !v[1][0].pass, "asymmetric={asym}");
        }
    }

    /// Step `μ` of the argument: every `Zs_i` is a kept wire before `μ`, and no two records share a
    /// `μ`. The path moves two records' tags by `+1` and `−1` and the seat moves its two accumulator
    /// shares by the same amounts: the errors `λ2` and `−λ2` of the two `Zs` cancel in `Σ μ_i Zs_i`
    /// exactly when the two records have the same `μ`. Controls: with `μ` constant (records 0 and 1),
    /// or one `μ` for every record after the first (records 1 and 2), both changed tags pass; with
    /// the tossed `μ_i` no record passes.
    #[test]
    fn a_seat_skewing_two_records_by_opposite_amounts_passes_only_if_they_share_a_mu() {
        let shared = Fe1305::random(&mut Prg::new(&[63; 32], 0));
        for (asym, (up, down), same) in [
            (false, (0, 1), vec![Fe1305::ONE; 3]),
            (true, (0, 1), vec![Fe1305::ONE; 3]),
            (false, (1, 2), vec![Fe1305::ONE, shared, shared]),
            (false, (2, 0), vec![Fe1305::ONE; 3]),
        ] {
            let (key, iv) = key_iv(8);
            let mut recs = stream(&key, &iv);
            for (at, plus) in [(up, true), (down, false)] {
                let n = recs[at].len();
                let t = u128::from_le_bytes(recs[at][n - 16..].try_into().unwrap());
                let t = if plus { t.wrapping_add(1) } else { t.wrapping_sub(1) };
                recs[at][n - 16..].copy_from_slice(&t.to_le_bytes());
            }
            let dev = Deviation { acc_offsets: vec![(up, Fe1305::ONE), (down, Fe1305::ONE.neg())], ..Deviation::default() };
            let known = Deviation { rig: Rig { mu: Some(same), ..Rig::default() }, ..dev.clone() };
            let (v, _) = run_check(asym, recs.clone(), key, iv, known);
            assert!(v[0].iter().all(|x| x.pass), "control, asymmetric={asym}, records {up} and {down}: a shared mu passes both changed tags");
            let (v, _) = run_check(asym, recs, key, iv, dev);
            for party in &v {
                assert!(party.iter().all(|x| !x.pass), "asymmetric={asym}, records {up} and {down}");
            }
        }
    }

    /// No two records share a `μ`, in a stream of any length (an index cut to one byte would give
    /// records 1 and 257 the same one), and `μ_0 = 1`.
    #[test]
    fn every_record_has_its_own_mu() {
        let mu = mus(&[3; 32], 600);
        assert_eq!(mu[0], Fe1305::ONE);
        let mut seen = std::collections::HashSet::new();
        assert!(mu.iter().all(|m| seen.insert(m.to_bytes_le().to_vec())), "two records share a mu");
        assert_ne!(mus(&[4; 32], 2)[1], mu[1], "mu does not depend on the coins");
    }

    /// The coin toss against a party that opens another seed than the one it committed to (what it
    /// would do to steer a challenge after seeing the other party's seed): refused.
    #[test]
    fn a_party_opening_another_seed_than_it_committed_to_is_refused() {
        use crate::error::Check;
        let (mut parties, _) = local_parties(2);
        let res = run_all(&mut parties, |p| {
            if p.me() == 0 {
                return coin_toss(p, b"rho").map(|_| ());
            }
            let (a, b) = (p.prg.seed(), p.prg.seed());
            p.net.broadcast(&sha3_256_parts(&[b"pqtlsn/respcheck/toss", b"rho", &p.sid, &1u32.to_le_bytes(), &a]))?;
            p.net.recv_broadcasts()?;
            p.net.broadcast(&b)?;
            p.net.recv_broadcasts()?;
            Ok(())
        });
        assert!(matches!(res[0], Err(MpcError::Cheat { check: Check::Broadcast, peer: Some(1) })), "{:?}", res[0]);
    }

    /// A challenge is new at every toss: a seat that replays one seed (and its commitment) in two
    /// tosses of one session under one label gets two different coins, the prover's seed being fresh.
    #[test]
    fn a_replayed_seed_does_not_repeat_a_coin() {
        let (mut parties, _) = local_parties(2);
        let replayed = [7u8; 32];
        let coins = all_ok(run_all(&mut parties, |p| {
            let mut coins = Vec::new();
            for _ in 0..2 {
                if p.me() == 0 {
                    coins.push(coin_toss(p, b"mu")?);
                } else {
                    p.net.broadcast(&sha3_256_parts(&[b"pqtlsn/respcheck/toss", b"mu", &p.sid, &1u32.to_le_bytes(), &replayed]))?;
                    p.net.recv_broadcasts()?;
                    p.net.broadcast(&replayed)?;
                    p.net.recv_broadcasts()?;
                }
            }
            Ok(coins)
        }))
        .unwrap();
        assert_ne!(coins[0][0], coins[0][1]);
    }

    /// The order of step 3 and step 4, against a seat that uses whatever coin is already open: it
    /// moves its accumulator share by the amount the path moved the tag and, if it holds `ρ` when
    /// it commits, commits to the powers that cover it. Control: holding `ρ` (rigged), the changed
    /// tag passes. In the protocol the seat commits before `ρ` is tossed and fails.
    #[test]
    fn a_seat_that_would_use_rho_at_its_commitment_does_not_have_it() {
        for asym in [false, true] {
            let (key, iv) = key_iv(10);
            let mut recs = one_record(&key, &iv, 20);
            let n = recs[0].len();
            let t = u128::from_le_bytes(recs[0][n - 16..].try_into().unwrap()).wrapping_add(1);
            recs[0][n - 16..].copy_from_slice(&t.to_le_bytes());
            let dev = Deviation { acc_offsets: vec![(0, Fe1305::ONE)], lie_if_rho_is_out: Some((0, Fe1305::ONE)), ..Deviation::default() };
            let guess = Fe1305::random(&mut Prg::new(&[64; 32], 0));
            let known = Deviation { rig: Rig { rho: Some(guess), ..Rig::default() }, ..dev.clone() };
            let (v, _) = run_check(asym, recs.clone(), key, iv, known);
            assert!(v[0][0].pass && v[1][0].pass, "control, asymmetric={asym}: holding rho at the commitment passes the changed tag");
            let (v, _) = run_check(asym, recs, key, iv, dev);
            assert!(!v[0][0].pass && !v[1][0].pass, "asymmetric={asym}");
        }
    }

    /// No challenge serves twice: within a session `ρ, λ1, λ2` and every `μ_i` differ, and a second
    /// session over the same records and keys uses none of the first one's.
    #[test]
    fn no_challenge_repeats_within_a_session_or_in_the_next() {
        let used = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (key, iv) = key_iv(9);
        for _ in 0..2 {
            let dev = Deviation { used: Some(used.clone()), ..Deviation::default() };
            run_check(false, stream(&key, &iv), key, iv, dev);
        }
        let used = used.lock().unwrap();
        // Per session: rho, lambda1, lambda2, and mu for the second and third record.
        assert_eq!(used.len(), 10);
        let mut seen = std::collections::HashSet::new();
        for c in used.iter() {
            assert!(*c != Fe1305::ZERO && *c != Fe1305::ONE && seen.insert(c.to_bytes_le().to_vec()), "a challenge is constant or repeats");
        }
    }

    /// `SATS_(n+1)` from `SATS_n` (RFC 8446 section 7.2).
    fn next_secret(s: &[u8; 32]) -> [u8; 32] {
        pqtlsn_crypto::kdf::hkdf_expand_label(pqtlsn_crypto::kdf::HashAlg::Sha256, s, "traffic upd", b"", 32).try_into().unwrap()
    }

    /// Seal `inner` as record `seq` under the keys RFC 8446 derives from `secret`.
    fn seal_under(secret: &[u8; 32], seq: u64, inner: &[u8]) -> Vec<u8> {
        seal_in(CipherSuite::ChaCha20Poly1305Sha256, secret, seq, inner)
    }

    /// Seal `inner` as record `seq` under `suite`'s keys RFC 8446 derives from `secret`.
    fn seal_in(suite: CipherSuite, secret: &[u8; 32], seq: u64, inner: &[u8]) -> Vec<u8> {
        let (key, iv) = tls13::record_keys(suite, secret);
        let aad = tls13::record_aad(inner.len() + 16);
        let mut rec = aad.to_vec();
        rec.extend(pqtlsn_crypto::aead::seal(suite.aead(), &key, &tls13::record_nonce(&iv, seq), &aad, inner));
        rec
    }

    /// Two parties with `SATS_0` as kept wires (the prover inputs it here; in a session the
    /// application stage keeps it), the whole-response check ([`check`]) on `records`.
    fn run_stream(asym: bool, records: &[Vec<u8>], secret: [u8; 32]) -> (Vec<Verdict>, crate::net::Traffic) {
        run_stream_in(CipherSuite::ChaCha20Poly1305Sha256, asym, records, secret)
    }

    /// [`run_stream`] under `suite`.
    fn run_stream_in(suite: CipherSuite, asym: bool, records: &[Vec<u8>], secret: [u8; 32]) -> (Vec<Verdict>, crate::net::Traffic) {
        let (res, traffic) = run_stream_each(suite, asym, [records.to_vec(), records.to_vec()], secret);
        let v = all_ok(res).unwrap();
        assert_eq!(v[0], v[1], "both parties learn the same verdicts");
        (v[0].clone(), traffic)
    }

    /// [`run_stream_in`] with each party's own records (the prover's first).
    fn run_stream_each(
        suite: CipherSuite,
        asym: bool,
        records: [Vec<Vec<u8>>; 2],
        secret: [u8; 32],
    ) -> (Vec<Result<Vec<Verdict>>>, crate::net::Traffic) {
        let (mut parties, stats) = local_parties(2);
        if asym {
            for p in &mut parties {
                p.pre.delta |= u128::from(p.me() == 0);
            }
        }
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let before = stats.snapshot();
        let res = run_all(&mut parties, |p| {
            let mut b = Builder::new();
            let k = b.inputs(0, 256);
            let st = Stage { id: [8; 32], circuit: b.finish(), carried: vec![], outputs: vec![], keep: k };
            let mine = if p.me() == 0 { bits(&secret) } else { Vec::new() };
            let records = &records[p.me()];
            if asym {
                let mut e = Asym(p, crate::gtp::Gtp::new());
                let sats = e.run(&st, &mine)?.kept;
                check(&mut e, suite, &sats, records)
            } else {
                let mut e = Auth(p);
                let sats = e.run(&st, &mine)?.kept;
                check(&mut e, suite, &sats, records)
            }
        });
        (res, stats.snapshot().since(&before))
    }

    /// The test stream around a record in the middle: a ticket and the first piece of an answer
    /// under `SATS_0` (sequence numbers 0, 1), `middle` (2), then the rest of the answer and
    /// `close_notify` under `rest` from sequence number `from`.
    fn around(s0: &[u8; 32], middle: &[u8], rest: &[u8; 32], from: u64) -> Vec<Vec<u8>> {
        around_in(CipherSuite::ChaCha20Poly1305Sha256, s0, middle, rest, from)
    }

    /// [`around`] under `suite`.
    fn around_in(suite: CipherSuite, s0: &[u8; 32], middle: &[u8], rest: &[u8; 32], from: u64) -> Vec<Vec<u8>> {
        let mut nst = vec![0x04, 0, 0, 0x40];
        nst.resize(68, 0x41);
        nst.push(22);
        let mut a = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n".to_vec();
        a.push(23);
        vec![
            seal_in(suite, s0, 0, &nst),
            seal_in(suite, s0, 1, &a),
            seal_in(suite, s0, 2, middle),
            seal_in(suite, rest, from, b"\r\n{}\x17"),
            seal_in(suite, rest, from + 1, &[1, 0, 21]),
        ]
    }

    /// A server `KeyUpdate` alone in its record, then the rest under `SATS_1` from sequence number 0
    /// (TLS as specified), with `request_update` 0 and 1: the check opens the update's bit, moves
    /// to `SATS_1` by the commit rule, and passes every record; the prover commits all five. The
    /// controls, each the same stream with one thing changed: the rest sealed under `SATS_0`,
    /// numbered on (the attack of `open.rs`'s module doc), fails after the update and is not
    /// committed; a "KeyUpdate" with one byte more in its record (seven bytes, so not compared)
    /// moves nothing, and the rest under `SATS_1` fails; a six-byte record that is not one ends a
    /// segment, opens a 0 and moves nothing, and the rest under `SATS_0` numbered on passes.
    /// Both engines.
    #[test]
    fn a_server_key_update_alone_in_its_record_moves_the_check_to_the_next_secret() {
        let s0: [u8; 32] = Prg::new(&[0x4b; 32], 0).bytes(32).try_into().unwrap();
        let s1 = next_secret(&s0);
        for asym in [false, true] {
            for b in [0u8, 1] {
                let recs = around(&s0, &[24, 0, 0, 1, b, 22], &s1, 0);
                let (v, _) = run_stream(asym, &recs, s0);
                assert!(v.iter().all(|x| x.pass), "asymmetric={asym}, b={b}: {v:?}");
                assert_eq!(v.iter().map(|x| x.key_update).collect::<Vec<_>>(), [false, false, true, false, false], "asymmetric={asym}");
                assert_eq!(v.iter().map(|x| x.last).collect::<Vec<_>>(), [22, 23, 22, 23, 21]);
                assert_eq!(commit_rule(&recs, &v, true, NONE), Ok(5), "asymmetric={asym}, b={b}");
            }
            let attack = around(&s0, &[24, 0, 0, 1, 0, 22], &s0, 3);
            let (v, _) = run_stream(asym, &attack, s0);
            assert!(v[2].key_update && !v[3].pass && !v[4].pass, "asymmetric={asym}: {v:?}");
            assert_eq!(commit_rule(&attack, &v, true, NONE), Err(Refusal::BadTag(3)));
            let forged = around(&s0, &[24, 0, 0, 1, 0, 0x41, 22], &s1, 0);
            let (v, _) = run_stream(asym, &forged, s0);
            assert!(v[2].pass && !v[2].key_update && !v[3].pass, "asymmetric={asym}: {v:?}");
            assert_eq!(commit_rule(&forged, &v, true, NONE), Err(Refusal::BadTag(3)));
            let six = around(&s0, b"hello\x17", &s0, 3);
            assert_eq!(six[2].len(), 27);
            let (v, _) = run_stream(asym, &six, s0);
            assert!(v.iter().all(|x| x.pass && !x.key_update), "asymmetric={asym}: {v:?}");
            assert_eq!(commit_rule(&six, &v, true, NONE), Ok(5));
        }
    }

    /// Segments hold at most [`SEGMENT_RECORDS`] records, end after every 27-byte record, and
    /// cover every record once, in order.
    #[test]
    fn a_segment_holds_at_most_sixteen_records_and_ends_after_every_key_update_size() {
        let recs = |lens: &[usize]| lens.iter().map(|l| vec![0u8; 5 + l + 16]).collect::<Vec<_>>();
        assert_eq!(segments(&recs(&[100; 16])), [0..16]);
        assert_eq!(segments(&recs(&[100; 17])), [0..16, 16..17]);
        assert_eq!(segments(&recs(&[100; 40])), [0..16, 16..32, 32..40]);
        let mut lens = vec![100; 20];
        lens[3] = 6;
        assert_eq!(segments(&recs(&lens)), [0..4, 4..20], "a key update size ends a segment and the count starts again");
        lens[19] = 6;
        assert_eq!(segments(&recs(&lens)), [0..4, 4..20]);
        assert_eq!(segments(&recs(&[])), Vec::<std::ops::Range<usize>>::new());
    }

    /// A response longer than one segment: eighteen records under `SATS_0` (an answer in seventeen
    /// pieces and `close_notify`), read in two runs, the second from sequence number 16; every
    /// record passes and the prover commits all of them. The control, the same stream with one bit
    /// of record 16 (the first of the second segment) flipped, fails that record alone.
    #[test]
    fn a_response_past_one_segment_is_checked_in_runs_numbered_on() {
        let s0: [u8; 32] = Prg::new(&[0x5e; 32], 0).bytes(32).try_into().unwrap();
        let mut recs: Vec<Vec<u8>> = (0..17u64)
            .map(|i| {
                let mut inner = format!("piece {i:02} of the answer").into_bytes();
                inner.push(23);
                seal_under(&s0, i, &inner)
            })
            .collect();
        recs.push(seal_under(&s0, 17, &[1, 0, 21]));
        assert_eq!(segments(&recs).len(), 2);
        let (v, _) = run_stream(false, &recs, s0);
        assert!(v.iter().all(|x| x.pass), "{v:?}");
        assert_eq!(v[17].last, 21);
        assert_eq!(commit_rule(&recs, &v, true, NONE), Ok(18));
        let mut flipped = recs.clone();
        flipped[16][9] ^= 1;
        let (v, _) = run_stream(false, &flipped, s0);
        assert_eq!(v.iter().map(|x| x.pass).collect::<Vec<_>>(), (0..18).map(|i| i != 16).collect::<Vec<_>>());
    }

    /// The emitted `resp_key_update` (theorem `respKeyUpdate_eval`) and the predicate an opening
    /// application runs (`pqtlsn_wire::check::key_update`) agree: on both `KeyUpdate` records with
    /// `pass` 1 and 0, on every six-byte inner plaintext one byte value away from either, and on
    /// random ones.
    #[test]
    fn the_emitted_key_update_bit_is_the_rule_s_predicate() {
        let c = Artifact::RespKeyUpdate.circuit();
        let eval = |pass: bool, inner: &[u8; 6]| {
            let mut x = vec![pass];
            x.extend(inner.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1 == 1)));
            c.eval(&x)[0]
        };
        let mut cases: Vec<[u8; 6]> = Vec::new();
        for b in [0u8, 1] {
            let ku = [24, 0, 0, 1, b, 22];
            for at in 0..6 {
                for v in 0..=255u8 {
                    let mut x = ku;
                    x[at] = v;
                    cases.push(x);
                }
            }
        }
        let mut prg = Prg::new(&[0x6b; 32], 0);
        cases.extend((0..4096).map(|_| <[u8; 6]>::try_from(prg.bytes(6)).unwrap()));
        let mut ones = 0;
        for x in &cases {
            let want = pqtlsn_wire::check::key_update(x);
            assert_eq!(eval(true, x), want, "{x:?}");
            assert!(!eval(false, x), "{x:?}");
            ones += usize::from(want);
        }
        assert!(ones >= 2);
    }

    const GCM: CipherSuite = CipherSuite::Aes128GcmSha256;

    /// [`stream`] (a ticket-like record of 201 bytes, an HTTP response of 331, `close_notify`)
    /// under `suite`'s keys from `secret`, sequence numbers 0, 1, 2.
    fn stream_in(suite: CipherSuite, secret: &[u8; 32]) -> Vec<Vec<u8>> {
        let mut nst = vec![0x04, 0, 0, 0xc4];
        nst.resize(200, 0x41);
        nst.push(22);
        let mut http = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".to_vec();
        http.resize(330, b'7');
        http.push(23);
        vec![seal_in(suite, secret, 0, &nst), seal_in(suite, secret, 1, &http), seal_in(suite, secret, 2, &[1, 0, 21])]
    }

    fn secret(seed: u8) -> [u8; 32] {
        Prg::new(&[seed; 32], 0).bytes(32).try_into().unwrap()
    }

    /// Under `TLS_AES_128_GCM_SHA256`, from a kept `SATS_0` as in a session (the server-key stage
    /// `traffic_keys_sha256_k16`, then the key and record stages) on records sealed under the keys
    /// RFC 8446 derives: every record passes with its type, the alert's bytes open, both engines.
    #[test]
    fn the_gcm_check_runs_from_the_kept_traffic_secret_and_passes_honest_records_in_both_engines() {
        let s0 = secret(0x31);
        for asym in [false, true] {
            let (v, traffic) = run_stream_in(GCM, asym, &stream_in(GCM, &s0), s0);
            eprintln!("asymmetric={asym}: three AES-128-GCM records (201, 331, 3 bytes), {} bytes moved", traffic.bytes);
            assert_eq!(
                v,
                vec![
                    Verdict { pass: true, last: 22, alert: [0, 0], key_update: false },
                    Verdict { pass: true, last: 23, alert: [0, 0], key_update: false },
                    Verdict { pass: true, last: 21, alert: [1, 0], key_update: false },
                ],
                "asymmetric={asym}"
            );
        }
    }

    /// One ciphertext bit flipped on the path (record 1), or one tag bit (record 2): that record
    /// fails and opens nothing of itself, the others pass, both engines.
    #[test]
    fn a_flipped_gcm_ciphertext_or_tag_bit_fails_that_record_and_opens_nothing_of_it() {
        let s0 = secret(0x32);
        let closed = Verdict { pass: false, last: 0, alert: [0, 0], key_update: false };
        for asym in [false, true] {
            let mut recs = stream_in(GCM, &s0);
            recs[1][5 + 40] ^= 0x08;
            let (v, _) = run_stream_in(GCM, asym, &recs, s0);
            assert!(v[0].pass && v[2].pass, "asymmetric={asym}: {v:?}");
            assert_eq!(v[1], closed, "asymmetric={asym}");
            let mut recs = stream_in(GCM, &s0);
            let n = recs[2].len();
            recs[2][n - 1] ^= 0x80;
            let (v, _) = run_stream_in(GCM, asym, &recs, s0);
            assert!(v[0].pass && v[1].pass, "asymmetric={asym}: {v:?}");
            assert_eq!(v[2], closed, "asymmetric={asym}: a close_notify with a bad tag shows no alert");
        }
    }

    /// The shared rule judges a stream under either suite alike: the same streams (honest, cut
    /// before `close_notify`, the first two records swapped, a record dropped from the middle)
    /// sealed under ChaCha20-Poly1305 and under AES-128-GCM get the same verdicts and the same
    /// [`commit_rule`] outcome, both engines.
    #[test]
    fn truncated_and_reordered_streams_get_the_same_commit_rule_outcome_under_both_suites() {
        let s0 = secret(0x33);
        type Shape = fn(Vec<Vec<u8>>) -> Vec<Vec<u8>>;
        let shapes: [(&str, Shape); 4] = [
            ("honest", |r| r),
            ("truncated", |mut r| {
                r.pop();
                r
            }),
            ("reordered", |mut r| {
                r.swap(0, 1);
                r
            }),
            ("dropped", |mut r| {
                r.remove(1);
                r
            }),
        ];
        let want = [Ok(3), Err(Refusal::NoCloseNotify), Err(Refusal::BadTag(0)), Err(Refusal::BadTag(1))];
        for asym in [false, true] {
            for ((name, shape), want) in shapes.iter().zip(want) {
                let mut outcomes = Vec::new();
                for suite in [CipherSuite::ChaCha20Poly1305Sha256, GCM] {
                    let recs = shape(stream_in(suite, &s0));
                    let (v, _) = run_stream_in(suite, asym, &recs, s0);
                    outcomes.push((v.clone(), commit_rule(&recs, &v, true, NONE)));
                }
                assert_eq!(outcomes[0], outcomes[1], "asymmetric={asym}, {name}");
                assert_eq!(outcomes[1].1, want, "asymmetric={asym}, {name}");
            }
        }
    }

    /// [`a_server_key_update_alone_in_its_record_moves_the_check_to_the_next_secret`] under
    /// AES-128-GCM: a lone server `KeyUpdate` moves the check to `SATS_1` (`key_update_sha256`, then
    /// `traffic_keys_sha256_k16` and a fresh key stage) and every record passes; the controls (the
    /// rest under `SATS_0` numbered on; seven bytes, not compared; six bytes that are no
    /// `KeyUpdate`) as there. Both engines.
    #[test]
    fn a_server_key_update_alone_in_its_record_moves_the_gcm_check_to_the_next_secret() {
        let s0 = secret(0x4c);
        let s1 = next_secret(&s0);
        for asym in [false, true] {
            for b in [0u8, 1] {
                let recs = around_in(GCM, &s0, &[24, 0, 0, 1, b, 22], &s1, 0);
                let (v, _) = run_stream_in(GCM, asym, &recs, s0);
                assert!(v.iter().all(|x| x.pass), "asymmetric={asym}, b={b}: {v:?}");
                assert_eq!(v.iter().map(|x| x.key_update).collect::<Vec<_>>(), [false, false, true, false, false], "asymmetric={asym}");
                assert_eq!(v.iter().map(|x| x.last).collect::<Vec<_>>(), [22, 23, 22, 23, 21]);
                assert_eq!(commit_rule(&recs, &v, true, NONE), Ok(5), "asymmetric={asym}, b={b}");
            }
            let attack = around_in(GCM, &s0, &[24, 0, 0, 1, 0, 22], &s0, 3);
            let (v, _) = run_stream_in(GCM, asym, &attack, s0);
            assert!(v[2].key_update && !v[3].pass && !v[4].pass, "asymmetric={asym}: {v:?}");
            assert_eq!(commit_rule(&attack, &v, true, NONE), Err(Refusal::BadTag(3)));
            let forged = around_in(GCM, &s0, &[24, 0, 0, 1, 0, 0x41, 22], &s1, 0);
            let (v, _) = run_stream_in(GCM, asym, &forged, s0);
            assert!(v[2].pass && !v[2].key_update && !v[3].pass, "asymmetric={asym}: {v:?}");
            assert_eq!(commit_rule(&forged, &v, true, NONE), Err(Refusal::BadTag(3)));
            let six = around_in(GCM, &s0, b"hello\x17", &s0, 3);
            assert_eq!(six[2].len(), 27);
            let (v, _) = run_stream_in(GCM, asym, &six, s0);
            assert!(v.iter().all(|x| x.pass && !x.key_update), "asymmetric={asym}: {v:?}");
            assert_eq!(commit_rule(&six, &v, true, NONE), Ok(5));
        }
    }

    /// [`a_response_past_one_segment_is_checked_in_runs_numbered_on`] under AES-128-GCM: eighteen
    /// records in two segments, the second from sequence number 16 under the same key stage; the
    /// control with a bit of record 16 flipped fails it alone. Both engines.
    #[test]
    fn a_gcm_response_past_one_segment_is_checked_in_runs_numbered_on() {
        let s0 = secret(0x5f);
        let mut recs: Vec<Vec<u8>> = (0..17u64)
            .map(|i| {
                let mut inner = format!("piece {i:02} of the answer").into_bytes();
                inner.push(23);
                seal_in(GCM, &s0, i, &inner)
            })
            .collect();
        recs.push(seal_in(GCM, &s0, 17, &[1, 0, 21]));
        assert_eq!(segments(&recs).len(), 2);
        for asym in [false, true] {
            let (v, _) = run_stream_in(GCM, asym, &recs, s0);
            assert!(v.iter().all(|x| x.pass), "asymmetric={asym}: {v:?}");
            assert_eq!(v[17].last, 21);
            assert_eq!(commit_rule(&recs, &v, true, NONE), Ok(18));
            let mut flipped = recs.clone();
            flipped[16][9] ^= 1;
            let (v, _) = run_stream_in(GCM, asym, &flipped, s0);
            assert_eq!(v.iter().map(|x| x.pass).collect::<Vec<_>>(), (0..18).map(|i| i != 16).collect::<Vec<_>>(), "asymmetric={asym}");
        }
    }

    /// The received tags enter the GCM verdict as public constants: a seat shown other tags than
    /// the prover holds (the same ciphertexts) is refused at the record stage, whose id names the
    /// whole records, before any verdict. Both engines.
    #[test]
    fn gcm_parties_holding_records_that_differ_only_in_a_tag_are_refused_at_the_stage() {
        use crate::error::Check;
        let s0 = secret(0x34);
        for asym in [false, true] {
            let recs = stream_in(GCM, &s0);
            let mut other = recs.clone();
            let n = other[1].len();
            other[1][n - 3] ^= 0x10;
            let (res, _) = run_stream_each(GCM, asym, [recs, other], s0);
            assert!(
                matches!(all_ok(res), Err(MpcError::Cheat { check: Check::PublicInput, .. })),
                "asymmetric={asym}: records differing in a tag were checked"
            );
        }
    }

    /// `TLS_AES_256_GCM_SHA384` gets no check: refused before any stage.
    #[test]
    fn the_check_refuses_aes_256_gcm() {
        assert!(matches!(sizing(CipherSuite::Aes256GcmSha384, &[331]), (s, 0) if s.is_empty()));
        assert_eq!(server_keys_stage(CipherSuite::Aes256GcmSha384, &[0; 256], 0).err(), Some(MpcError::Protocol(NOT_CHECKED)));
        let (res, _) = run_stream_each(CipherSuite::Aes256GcmSha384, false, [Vec::new(), Vec::new()], secret(1));
        assert!(res.iter().all(|r| r.as_ref().err() == Some(&MpcError::Protocol(NOT_CHECKED))), "{res:?}");
    }

    /// The count of powers a segment takes: 8 while every record has at most 64 GHASH blocks and
    /// it costs no more, otherwise 32; a record past 1,056 blocks is refused. Each record's class
    /// is the smallest `G` with `K G >= m`.
    #[test]
    fn a_segment_takes_the_cheaper_count_of_powers_and_each_record_its_smallest_class() {
        let m = |ls: &[usize]| ls.iter().map(|l| gcm_blocks(*l)).collect::<Vec<_>>();
        assert_eq!(gcm_powers(&m(&[3])).unwrap(), 8);
        assert_eq!(gcm_powers(&m(&[201, 331, 3])).unwrap(), 8);
        // 62 blocks: K = 8 costs 3 + 7 products, K = 32 costs 15 + 1.
        assert_eq!(gcm_powers(&m(&[960])).unwrap(), 8);
        // Six records of 62 blocks: 3 + 42 against 15 + 6.
        assert_eq!(gcm_powers(&m(&[960; 6])).unwrap(), 32);
        assert_eq!(gcm_powers(&m(&[4096])).unwrap(), 32);
        assert_eq!(gcm_powers(&m(&[3, 16384])).unwrap(), 32);
        assert_eq!(gcm_powers(&m(&[16624])).unwrap(), 32, "a TLS 1.3 record's largest inner plaintext");
        assert!(gcm_powers(&m(&[16641 + 16 * 14])).is_err());
        assert_eq!(gcm_products(&m(&[4096]), 32), Some(15 + 8));
        assert_eq!(gcm_products(&m(&[4096]), 8), None);
        for (k, l, g) in [(8usize, 1usize, 1usize), (8, 96, 1), (8, 97, 2), (8, 992, 8), (32, 480, 1), (32, 481, 2), (32, 16384, 33)] {
            assert_eq!(gcm_class(k, gcm_blocks(l)).unwrap().0, g, "k {k} l {l}");
        }
        assert!(gcm_class(8, gcm_blocks(993)).is_err());
    }

    /// A segment's GCM records are read in stages of at most [`GCM_STAGE_BYTES`] of ciphertext,
    /// consecutive and covering every record once; a longer record is a stage alone.
    #[test]
    fn gcm_record_stages_hold_at_most_eight_kib_of_ciphertext() {
        let recs = |lens: &[usize]| lens.iter().map(|l| vec![0u8; 5 + l + 16]).collect::<Vec<_>>();
        assert_eq!(gcm_stage_groups(&recs(&[201, 331, 3])), [0..3]);
        assert_eq!(gcm_stage_groups(&recs(&[4096, 4096, 1])), [0..2, 2..3]);
        assert_eq!(gcm_stage_groups(&recs(&[16000, 16000, 3])), [0..1, 1..2, 2..3]);
        assert_eq!(gcm_stage_groups(&recs(&[3, 16000, 3, 3])), [0..1, 1..2, 2..4]);
        assert_eq!(gcm_stage_groups(&recs(&[8192])), [0..1]);
        assert_eq!(gcm_stage_groups(&recs(&[100; 16])), [0..16]);
        assert_eq!(gcm_stage_groups(&recs(&[])), Vec::<std::ops::Range<usize>>::new());
    }

    /// The emitted record verdicts in the clear against AES-128-GCM (`pqtlsn_crypto::aead`, which
    /// the stand-in server and the chain's opener use): for random keys, IVs, sequence numbers
    /// and inner plaintexts of random and edge lengths up to a TLS 1.3 record's largest, under
    /// each count of powers that holds the record (and the largest class, past its blocks),
    /// `gcm_key_k{K}` then `gcm_record_k{K}_g{G}` on [`gcm_record_public`] give `pass` exactly
    /// when the record opens, and then its last byte, a 3-byte one's alert bytes and whether a
    /// 6-byte one is one `KeyUpdate` (`pqtlsn_wire::check::key_update`); a flipped ciphertext or
    /// tag bit, or the header of another length, gives all zero. The controls show the
    /// comparison pins the layout: the GHASH slots in record order, the sequence number
    /// little-endian, or the one-hot off by one each fail an honest record.
    #[test]
    fn the_gcm_record_programs_are_aes_gcm_open_and_the_rule_s_facts() {
        use crate::circuit::bytes_to_bits;
        let mut prg = Prg::new(&[0x6c; 32], 0);
        // A TLS 1.3 record carries at most 2^14 + 256 bytes of ciphertext and tag.
        let mut lens = vec![1usize, 2, 3, 5, 6, 7, 15, 16, 17, 31, 32, 33, 96, 97, 331, 480, 481, 992, 993, 4096, 16384, 16385, 16624];
        lens.extend((0..24).map(|_| 1 + prg.below(16624) as usize));
        lens.extend((0..12).map(|_| 1 + prg.below(992) as usize));
        let consts = |x: Vec<Bit>| x.into_iter().map(|b| matches!(b, Bit::Const(true))).collect::<Vec<bool>>();
        let mut cases = 0;
        for (n, l) in lens.iter().copied().enumerate() {
            let key = prg.bytes(16);
            let iv: [u8; 12] = prg.bytes(12).try_into().unwrap();
            let seq = if n % 3 == 0 { 0 } else { prg.next_u64() >> (n % 40) };
            let mut inner = prg.bytes(l);
            match l {
                3 => inner = vec![prg.below(3) as u8, if n % 2 == 0 { 0 } else { 40 }, 21],
                6 if n % 2 == 0 => inner = vec![24, 0, 0, 1, (n / 2 % 2) as u8, 22],
                _ => inner[l - 1] = [22u8, 23, 21, 0, 24][n % 5],
            }
            let aad = tls13::record_aad(l + 16);
            let nonce = tls13::record_nonce(&iv, seq);
            let sealed = pqtlsn_crypto::aead::seal(GCM.aead(), &key, &nonce, &aad, &inner);
            let mut honest = aad.to_vec();
            honest.extend(&sealed);
            let m = gcm_blocks(l);
            let mut variants = vec![honest.clone()];
            let mut ct_flip = honest.clone();
            ct_flip[5 + prg.below(l as u64) as usize] ^= 1 << prg.below(8);
            variants.push(ct_flip);
            let mut tag_flip = honest.clone();
            let at = honest.len() - 1 - prg.below(16) as usize;
            tag_flip[at] ^= 1 << prg.below(8);
            variants.push(tag_flip);
            for k in [8usize, 32] {
                let Some((g, program)) = gcm_class(k, m).ok() else { continue };
                let keyed = Program::gcm_key(k).unwrap().prog().eval(&bytes_to_bits(&key));
                assert_eq!(keyed.len(), 1408 + 128 * k);
                let mut classes = vec![(g, program)];
                if n % 7 == 0 && k == 32 && g != 33 {
                    classes.push((33, Program::GcmRecordK32G33));
                }
                for (g, program) in classes {
                    let input = |public: Vec<bool>| {
                        let mut x = keyed[..1408].to_vec();
                        x.extend(bytes_to_bits(&iv));
                        x.extend_from_slice(&keyed[1408..]);
                        x.extend(public);
                        x
                    };
                    let mut want_honest = Vec::new();
                    for rec in &variants {
                        let out = program.prog().eval(&input(consts(gcm_record_public(k, g, seq, rec).unwrap())));
                        let opened = pqtlsn_crypto::aead::open(GCM.aead(), &key, &nonce, &aad, &rec[5..]);
                        let want: Vec<bool> = match &opened {
                            Some(pt) => {
                                let mut w = vec![true];
                                w.extend(bytes_to_bits(&[pt[l - 1]]));
                                w.extend(bytes_to_bits(if l == 3 { &pt[..2] } else { &[0, 0] }));
                                w.push(l == 6 && pqtlsn_wire::check::key_update(pt));
                                w
                            }
                            None => vec![false; 26],
                        };
                        assert_eq!(opened.is_some(), *rec == honest, "l {l}: the native opener");
                        assert_eq!(out, want, "k {k} g {g} l {l} seq {seq} honest {}", *rec == honest);
                        if *rec == honest {
                            want_honest = want;
                        }
                        cases += 1;
                    }
                    // Controls on the honest record: each layout transposed fails it.
                    let public = consts(gcm_record_public(k, g, seq, &honest).unwrap());
                    let mut forward = public.clone();
                    let slots = &mut forward[242..242 + 128 * m];
                    let blocks: Vec<Vec<bool>> = slots.chunks(128).rev().map(<[bool]>::to_vec).collect();
                    slots.copy_from_slice(&blocks.concat());
                    let mut le = public.clone();
                    le[..64].copy_from_slice(&bytes_to_bits(&seq.to_le_bytes()));
                    let mut shifted = public.clone();
                    shifted[96..112].rotate_right(1);
                    for (what, bad) in [("slots in record order", forward), ("seq little-endian", le), ("one-hot off by one", shifted)] {
                        if bad == public {
                            continue;
                        }
                        assert_ne!(program.prog().eval(&input(bad)), want_honest, "control {what}: k {k} g {g} l {l} seq {seq}");
                    }
                }
            }
            // The header of another length: refused before any program.
            let mut other = honest.clone();
            other[4] ^= 1;
            assert!(gcm_record_public(32, 33, seq, &other).is_err());
        }
        assert!(cases > 250, "{cases}");
    }

    /// Two parties with `SATS_0` kept (as [`run_stream_each`]) running `f` on the engine: its
    /// traffic.
    fn run_engine(asym: bool, secret: [u8; 32], f: &(dyn Fn(&mut dyn Engine, &[Handle]) -> Result<()> + Sync)) -> crate::net::Traffic {
        let (mut parties, stats) = local_parties(2);
        if asym {
            for p in &mut parties {
                p.pre.delta |= u128::from(p.me() == 0);
            }
        }
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let mut b = Builder::new();
        let k = b.inputs(0, 256);
        let st = Stage { id: [8; 32], circuit: b.finish(), carried: vec![], outputs: vec![], keep: k };
        let kept = all_ok(run_all(&mut parties, |p| {
            let mine = if p.me() == 0 { bits(&secret) } else { Vec::new() };
            if asym {
                let mut e = Asym(p, crate::gtp::Gtp::new());
                e.run(&st, &mine).map(|o| (o.kept, Some(e.1)))
            } else {
                Auth(p).run(&st, &mine).map(|o| (o.kept, None))
            }
        }))
        .unwrap();
        let before = stats.snapshot();
        let gtps: Vec<std::sync::Mutex<Option<(Vec<Handle>, Option<crate::gtp::Gtp>)>>> =
            kept.into_iter().map(|k| std::sync::Mutex::new(Some(k))).collect();
        all_ok(run_all(&mut parties, |p| {
            let (sats, gtp) = gtps[p.me()].lock().unwrap().take().unwrap();
            match gtp {
                Some(g) => f(&mut Asym(p, g), &sats),
                None => f(&mut Auth(p), &sats),
            }
        }))
        .unwrap();
        stats.snapshot().since(&before)
    }

    /// `cargo test -p pqtlsn-mpc --lib -- respcheck::tests::gcm_and_chacha_rounds_and_bytes --ignored --nocapture`:
    /// the check from a kept `SATS_0` under `TLS_AES_128_GCM_SHA256` beside
    /// `TLS_CHACHA20_POLY1305_SHA256`, on one harness (two in-process parties, every triple and
    /// abit made on demand), both engines: per stream its AND gates (summed over the stages
    /// [`sizing`] builds), rounds and bytes, then the overhead a segment pays whatever its records
    /// (the server-key stage, and under AES-128-GCM the key stage for each count of powers),
    /// measured alone, and the per-record cost of a one-record stream less that overhead.
    #[test]
    #[ignore = "measurement"]
    fn gcm_and_chacha_rounds_and_bytes() {
        let s0 = secret(0x7e);
        let shapes: [(&str, Vec<usize>); 6] = [
            ("3 (close_notify)", vec![3]),
            ("331", vec![331]),
            ("4096", vec![4096]),
            ("16384", vec![16384]),
            ("201 + 331 + 3", vec![201, 331, 3]),
            ("201 + 16384 x2 + 3", vec![201, 16384, 16384, 3]),
        ];
        let ands = |stages: &[Stage]| stages.iter().map(|s| s.circuit.ands).sum::<usize>();
        for asym in [false, true] {
            let engine = if asym { "asymmetric" } else { "authenticated" };
            // The overhead alone: the server-key stage, and the key stages.
            for suite in [CipherSuite::ChaCha20Poly1305Sha256, GCM] {
                let keys = server_keys_stage(suite, &[0; 256], 0).unwrap();
                let t = run_engine(asym, s0, &|e, sats| e.run(&server_keys_stage(suite, sats, 0)?, &[]).map(|_| ()));
                println!(
                    "MEASURE {engine} | {suite:?} | overhead: server keys | AND {} | rounds {} | messages {} | MB {:.3}",
                    keys.circuit.ands,
                    t.rounds,
                    t.messages,
                    t.bytes as f64 / 1e6
                );
            }
            for k in [8usize, 32] {
                let st = gcm_key_stage(&[0; 128], 0, k).unwrap();
                let t = run_engine(asym, s0, &|e, sats| {
                    let kiv = e.run(&server_keys_stage(GCM, sats, 0)?, &[])?.kept;
                    e.run(&gcm_key_stage(&kiv[..128], 0, k)?, &[]).map(|_| ())
                });
                let alone = run_engine(asym, s0, &|e, sats| e.run(&server_keys_stage(GCM, sats, 0)?, &[]).map(|_| ()));
                println!(
                    "MEASURE {engine} | {GCM:?} | overhead: key stage K={k} | AND {} | rounds {} | messages {} | MB {:.3}",
                    st.circuit.ands,
                    t.rounds - alone.rounds,
                    t.messages - alone.messages,
                    (t.bytes - alone.bytes) as f64 / 1e6
                );
            }
            for (name, lens) in &shapes {
                for suite in [CipherSuite::ChaCha20Poly1305Sha256, GCM] {
                    let recs: Vec<Vec<u8>> = lens
                        .iter()
                        .enumerate()
                        .map(|(i, len)| {
                            let mut inner = if *len == 3 { vec![1, 0] } else { vec![b'x'; len - 1] };
                            inner.push(if *len == 3 { 21 } else { 23 });
                            seal_in(suite, &s0, i as u64, &inner)
                        })
                        .collect();
                    let (stages, products) = sizing(suite, lens);
                    let start = std::time::Instant::now();
                    let (v, t) = run_stream_in(suite, asym, &recs, s0);
                    assert!(v.iter().all(|x| x.pass));
                    let k = if suite == GCM { gcm_powers(&lens.iter().map(|l| gcm_blocks(*l)).collect::<Vec<_>>()).unwrap() } else { 0 };
                    println!(
                        "MEASURE {engine} | {suite:?} | {name} | K {k} | AND {} (+ {products} F_p products) | rounds {} | messages {} | MB {:.3} | wall ms {}",
                        ands(&stages),
                        t.rounds,
                        t.messages,
                        t.bytes as f64 / 1e6,
                        start.elapsed().as_millis()
                    );
                }
            }
        }
    }

    /// `cargo test -p pqtlsn-mpc --lib -- respcheck::tests::rounds_and_bytes --ignored --nocapture`:
    /// the check's rounds and bytes on two in-process parties, every triple and abit made on
    /// demand, for the streams of the study's table (inner plaintext bytes per record), both engines.
    #[test]
    #[ignore = "measurement"]
    fn rounds_and_bytes() {
        let (key, iv) = key_iv(3);
        let shapes: [(&str, Vec<usize>); 5] = [
            ("1: 331", vec![331]),
            ("3: 201 + 331 + 3", vec![201, 331, 3]),
            ("4: 201 + 331 + 331 + 3", vec![201, 331, 331, 3]),
            ("6: 201 + 331 x4 + 3", vec![201, 331, 331, 331, 331, 3]),
            ("4: 201 + 16384 x2 + 3", vec![201, 16384, 16384, 3]),
        ];
        for asym in [false, true] {
            for (name, lens) in &shapes {
                let recs: Vec<Vec<u8>> = lens
                    .iter()
                    .enumerate()
                    .map(|(i, len)| {
                        let mut inner = if *len == 3 { vec![1, 0] } else { vec![b'x'; len - 1] };
                        inner.push(if *len == 3 { 21 } else { 23 });
                        seal(&key, &iv, i as u64, &inner)
                    })
                    .collect();
                let start = std::time::Instant::now();
                let (v, t) = run_check(asym, recs, key, iv, Deviation::default());
                assert!(v.iter().all(|p| p.iter().all(|x| x.pass)));
                println!(
                    "MEASURE {} | {name} | rounds {} | messages {} | bytes {} | wall ms {}",
                    if asym { "asymmetric" } else { "authenticated" },
                    t.rounds,
                    t.messages,
                    t.bytes,
                    start.elapsed().as_millis()
                );
            }
        }
    }
}

#[cfg(test)]
mod cost {
    use super::*;
    use pqtlsn_crypto::rng::Prg;

    /// `cargo test -p pqtlsn-mpc --lib -- respcheck::cost --ignored --nocapture`: the AND gates of
    /// each stage of the check, for random challenges (constant folding depends on them).
    #[test]
    #[ignore = "measurement"]
    fn stage_and_counts() {
        let mut prg = Prg::new(&[5; 32], 0);
        let ands = |art: Artifact, carried: usize, consts: usize, prg: &mut Prg| {
            let mut b = Builder::new();
            let mut x = b.carried(carried);
            for _ in 0..consts {
                x.extend(fe_const(&Fe1305::from_bytes_le(&prg.bytes(16))));
            }
            art.circuit().instantiate(&mut b, &x);
            b.finish().ands
        };
        let key_block = key_blocks_stage(&vec![0; 352], 0, 0, &[&[0u8; 331]]).circuit.ands;
        let server_keys = server_keys_stage(CipherSuite::ChaCha20Poly1305Sha256, &vec![0; 256], 0).unwrap().circuit.ands;
        // resp_record: six shares, r (carried), s, then the tag (constant) and two challenges.
        let record = {
            let mut b = Builder::new();
            let mut x = b.carried(780 + 258);
            x.extend(const_bytes(&prg.bytes(16)));
            x.extend(fe_const(&Fe1305::from_bytes_le(&prg.bytes(16))));
            x.extend(fe_const(&Fe1305::from_bytes_le(&prg.bytes(16))));
            Artifact::RespRecord.circuit().instantiate(&mut b, &x);
            b.finish().ands
        };
        let fold = ands(Artifact::RespFold, 260, 1, &mut prg);
        let mac = ands(Artifact::RespMac, 520, 0, &mut prg);
        let gate = ands(Artifact::RespGate, 26, 0, &mut prg);
        let mul = ands(Artifact::MulModP1305, 260, 0, &mut prg);
        let key_update = ands(Artifact::RespKeyUpdate, 49, 0, &mut prg);
        let next_secret = next_secret_stage(&vec![0; 256], 0).unwrap().circuit.ands;
        eprintln!("server keys {server_keys}; key block {key_block}; record {record}; fold {fold}; mac {mac}; gate {gate}; mul_mod_p1305 {mul}");
        eprintln!(
            "KeyUpdate bit {key_update} per 27-byte record; one followed update: next secret {next_secret} + server keys {server_keys} = {}",
            next_secret + server_keys
        );
        for n in [1usize, 3, 6] {
            let per = n * (key_block + record + gate) + (n - 1) * fold + mac;
            eprintln!("{n} records: {} AND with the server keys, {per} without", per + server_keys);
        }
        for l in [331usize, 16384] {
            let (stages, _) = sizing(CipherSuite::ChaCha20Poly1305Sha256, &[l]);
            let (gates, wires): (usize, u64) =
                stages[1..].iter().fold((0, 0), |(g, w), s| (g + s.circuit.gates.len(), w + u64::from(s.circuit.wires)));
            eprintln!("ChaCha20 one record of {l} bytes: {gates} gates, {wires} wires over its segment's stages");
        }
    }

    /// `cargo test -p pqtlsn-mpc --lib -- respcheck::cost::gcm_stage_and_counts --ignored --nocapture`:
    /// the AND gates of each stage of the AES-128-GCM check: the server keys, each key stage, and
    /// one record's verdict by inner-plaintext length under each count of powers that holds it
    /// (a record's cost does not depend on its neighbours: one program per record in the stage),
    /// and a followed `KeyUpdate`.
    #[test]
    #[ignore = "measurement"]
    fn gcm_stage_and_counts() {
        let gcm = CipherSuite::Aes128GcmSha256;
        let server_keys = server_keys_stage(gcm, &[0; 256], 0).unwrap().circuit.ands;
        let next_secret = next_secret_stage(&[0; 256], 0).unwrap().circuit.ands;
        let mut prg = Prg::new(&[0x3d; 32], 0);
        // One product of a public block with a secret power, as the record programs replay it
        // (`gf128_mul_pub`), beside the general multiplier on the same operands: rows by kind, and
        // the XOR gates and wires the replay emits.
        let block: Vec<Bit> = prg.bytes(16).iter().flat_map(|v| (0..8).map(move |i| Bit::Const((v >> i) & 1 == 1))).collect();
        for art in [Artifact::Gf128MulPub, Artifact::Gf128Mul] {
            let mul = art.circuit();
            let and_rows = mul.and_rows();
            let mut b = Builder::new();
            let mut x = block.clone();
            x.extend(b.carried(128));
            mul.instantiate(&mut b, &x);
            let c = b.finish();
            eprintln!(
                "{}: {} rows, {and_rows} AND rows, {} linear; with a public operand: {} AND, {} gates, {} wires past its 128 inputs",
                art.name(),
                mul.rows.len(),
                mul.rows.len() - and_rows,
                c.ands,
                c.gates.len(),
                c.wires - 128
            );
        }
        for k in [8usize, 32] {
            let key = gcm_key_stage(&[0; 128], 0, k).unwrap().circuit.ands;
            eprintln!("GCM K={k}: key stage {key} AND; server keys {server_keys}; a followed KeyUpdate: next secret {next_secret} + server keys {server_keys} + key stage {key} = {}", next_secret + server_keys + key);
            for l in [3usize, 6, 27, 331, 496, 992, 4096, 16384, 16624] {
                let m = gcm_blocks(l);
                let Ok((g, _)) = gcm_class(k, m) else { continue };
                let mut rec = vec![0x17, 3, 3];
                rec.extend(u16::try_from(l + 16).unwrap().to_be_bytes());
                rec.extend(prg.bytes(l + 16));
                let st = gcm_record_stage(&vec![0; 1408 + 128 * k], &[0; 96], k, 0, 0, &[rec]).unwrap();
                eprintln!(
                    "GCM K={k} record of {l} bytes (m {m}, G {g}): {} AND, {} gates, {} wires",
                    st.circuit.ands,
                    st.circuit.gates.len(),
                    st.circuit.wires
                );
            }
        }
    }
}
