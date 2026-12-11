//! The TLS 1.3 key schedule with opened inner HMAC states (SHA-256 suites with a 32-byte key):
//! 18 SHA-256 compressions in the computation instead of 26 (19 instead of 27 for
//! `X25519MLKEM768`), after Xie, Yang, Wang, Yu, *Garble-then-Prove*, ePrint 2023/964, §5.
//!
//! **On** for every configuration [`shape_fits`] admits ([`applies`]). It was withdrawn for the
//! defect below and is back with the repair, which an independent review accepted; the session
//! tests `tests/kschedule.rs` run the attack through both engines and a quorum.
//!
//! # The defect, and the repair (review F1)
//!
//! The first version took each inner digest from seat 1 alone, and the circuit did not tie a
//! digest to its label, so whoever supplied it chose the label: a two-party notary that input the
//! `derived` digest in the `c hs traffic` slot was shown `D` by Ms, derived `MS`, `CATS_0` and the
//! client write key, and read the prover's request (`tests::a_digest_of_another_label_is_refused`
//! keeps that attack against the ungated program `ks_h2_sha256`).
//!
//! Now every party, the prover included, inputs its own copy of each digest, and each stage is a
//! Lean program gated on agreement (`PqTlsn.Circuit.KeyScheduleGated`, `ks_*_gated_sha256_nN`): it
//! ORs every bit of every seat's copy XOR the prover's into a flag, ANDs each output of the stage,
//! opened or kept, with "flag clear", and opens the flag. The prover's copy is the one the stage
//! computes on. Theorems: `h2G_refuses` .. `a2G_refuses` (on **any** input in which some party's
//! copy differs from the prover's in any bit, every output is `0` and the flag `1`),
//! `h2G_eval` .. `a2G_eval`, and `schedule_rfc8446`: on the digests every party computes from the
//! opened `IV1` (`inner_from_iv`), H2, Ms, A1 and A2 chained by value from H1's outputs are
//! RFC 8446 §7.1 and §7.3, flags clear. H1 is `KeySchedule.h1_eval` (it opens `IV1(HS)` and keeps
//! `IV2(HS)`). `PqTlsn.Circuit.KeyScheduleWired.schedule_wired` chains all five by their wiring:
//! from H1's program on the rounded shares, each stage runs on the input built from the previous
//! stage's outputs with the slices taken below and in `session/party.rs` (`out[..512] ++
//! out[768..1024]`, `kept()[256..512]`, `state_from_bits`, ...), and every opened value, the client
//! keys and every flag are RFC 8446's. `tests::the_five_stages_compute_rfc_8446` checks the same
//! slices against the instantiated circuits.
//!
//! # The flag is load-bearing
//!
//! A refused stage outputs zeros, and zeros are public: after a refused H2, Ms would compute `MS`
//! from `IV2(D) = 0`, and A1 and A2 would give a client key anyone can compute. No gate can fail
//! closed, since any constant it output would be public too. So privacy rests on every honest
//! party refusing a stage whose flag is set before it runs the next, above all before the request
//! stage. That is not left to the caller: a stage's result is reachable only as [`Accepted`],
//! which [`accept`] returns only with the flag clear, and the session's runner
//! (`SessionParty::ks_run`) returns nothing else.
//!
//! What a single malicious party obtains by inputting another digest (another label, another
//! transcript hash, anything): the flag and zeros. Zeros carry into the next stage as the kept
//! values, so nothing derived from a secret leaves any later stage either; the honest parties stop
//! at the flag. It cannot choose the label, because the stage computes on the prover's copy and
//! opens nothing unless every copy equals it. Revealing the flag reveals only whether the copies
//! agree, and every digest is a function of values every party already holds (the opened `IV1`
//! and the transcript hashes), so it says nothing a party could not compute.
//!
//! * Authenticated engine (two to five parties): every party's inputs are authenticated and every
//!   gate, the comparison and the gating included, is evaluated by the maliciously secure
//!   computation. A malicious seat, or all seats together, or the prover, gets the above. Against
//!   a prover the stages promise what they did before (it holds no digest it could use to change
//!   the computation: its copy must equal every seat's).
//! * Asymmetric engine (prover garbles, notary evaluates): the comparison and gating are gates of
//!   the garbled stage, so they are among the gates the QuickSilver proof covers. A notary that
//!   inputs another digest (by its choice of OT labels) evaluates an honestly garbled gate and
//!   decodes zeros and a set flag. A prover that garbles the stage without the gate is the cheating
//!   garbler the engine already admits (it could read `SATS_0` that way before): the proof refuses
//!   it after the response commitment, and it never gains the notary-side view this defect gave.
//!
//! The random-oracle argument under "Why each engine's promise survives" below is about honest
//! digests; the gate is what makes every digest a stage computes on an honest one (equal to the
//! prover's, which an honest prover computes from the opened `IV1`).
//!
//! # What is opened, and to whom
//!
//! For each secret HMAC key `k` in {`HS`, `D` = Derive-Secret(HS, "derived"), `MS`, `CATS_0`}
//! the computation outputs `IV1(k) = f(H0, kpad(k) xor ipad)` **to every party** and keeps
//! `IV2(k) = f(H0, kpad(k) xor opad)`. Every party then computes each inner hash
//! `SHA-256(kpad(k) xor ipad || m)` locally ([`pqtlsn_crypto::hmac_states::inner`]) from `IV1(k)`
//! and a public `m` (an `HkdfLabel` with a transcript hash, or a constant), and the digest
//! re-enters the next stage as the seats' input, compared across seats exactly like a transcript
//! hash ([`crate::session`]'s `transcript_input`). Each HMAC under `k` then costs one compression
//! in the computation, `f(IV2(k), inner || pad)`, plus two per key. `IV2` is never opened: `IV2(HS)`
//! would give a seat the client key (the prover's private request bytes) and the prover every
//! server key (the response before it is committed). Nothing is opened to one party only.
//!
//! # Why each engine's promise survives
//!
//! Random-oracle model for the SHA-256 compression function `f`, as Garble-then-Prove states its
//! own variant (§5, App. E). Each key `k` here is uniform and unknown to every party, the prover
//! and every seat: `HS` is an oracle output on the ML-KEM shared secret (unknown by the KEM's
//! security and the sharing of its decapsulation key: it needs every party's share), the others
//! are oracle outputs keyed by the previous `IV2`. (The seat-side claim, no client key, needs `k`
//! hidden from the seats as much as the prover-side claim needs it hidden from the prover.) `IV1(k)` and `IV2(k)` are the oracle's answers at the distinct points
//! `(H0, k xor ipad)` and `(H0, k xor opad)`; given `IV1(k)`, `IV2(k)` stays uniform unless `f` is
//! queried at `(H0, k xor opad)`, which needs `k` (probability `q / 2^256` per key over `q`
//! queries). With `IV2(k)` uniform and secret, `f(IV2(k), d)` on fresh `d` is uniform, so
//! `CHTS, SHTS, D, MS, CATS_0, SATS_0` and the client key keep their joint distribution apart from
//! what is opened anyway; distinct inner messages collide with probability `q^2 / 2^256`. Total
//! loss `4q / 2^256 + q^2 / 2^256`.
//! * Authenticated engine: the prover still learns nothing toward `SATS_0` before `t` seats
//!   release, so it still cannot read the response before committing (peek resistance).
//! * Asymmetric engine: the honest flow still gives the prover nothing toward `SATS_0` (a prover
//!   that garbles another function can learn it, as before, and is caught by the proof), and the
//!   notary nothing toward the client key, which needs `IV2(CATS_0)`.
//!
//! Outside the random-oracle model the assumptions are those of HMAC's own proof (Bellare,
//! CRYPTO 2006): `f` keyed through its data input a PRF under the ipad/opad related keys, `f` keyed
//! through its chaining input a PRF; with the inner key public, the inner hash must also be
//! collision resistant on the messages the protocol fixes.
//!
//! # Stages
//!
//! Each is a Lean-emitted program with a theorem (`PqTlsn.Circuit.KeySchedule`): H1 `h1_eval`
//! (`hybridH1_eval` for the hybrid group), H2 `h2_eval`, Ms `ms_eval`, A1 `a1_eval`, A2 `a2_eval`.
//! None takes a value that exists only after the `ClientHello` other than seat inputs, so under
//! the asymmetric engine all five are garbled ahead.
//!
//! | stage | carried | every party inputs | opened to every party (gated) | kept (gated) | compressions |
//! |---|---|---|---|---|---|
//! | H1 | | (shares) | `IV1(HS)` | `IV2(HS)` | 4 (5 hybrid) |
//! | H2 | `IV2(HS)` | inner digests of `c hs traffic`, `s hs traffic` (transcript hash through the `ServerHello`), `derived` | `IV1(D)` | `CHTS ‖ SHTS ‖ IV2(D)` | 5 |
//! | Ms | `CHTS ‖ SHTS ‖ IV2(D)` | `inner(D, 0^32)` | `CHTS ‖ SHTS`, `IV1(MS)` | `IV2(MS)` | 3 |
//! | A1 | `IV2(MS)` | inner digests of `c ap traffic`, `s ap traffic` (transcript hash through the server `Finished`) | `IV1(CATS_0)`, `SATS_0` commitment; `SATS_0 xor pad` as Shamir shares to the seats | `CATS_0 ‖ IV2(CATS_0) ‖ SATS_0` | 4 |
//! | A2 | `IV2(CATS_0)` | inner digests of `key`, `iv` | | `key ‖ iv` | 2 |

use crate::circuit::Builder;
use crate::gadgets::Bits;
use crate::garble::{Handle, Output, Stage};
use crate::session::{Config, KeyExchange};
use crate::xorand::Program;
use pqtlsn_crypto::hmac_states::inner;
use pqtlsn_crypto::kdf::{hkdf_label, HashAlg};

/// Whether a session runs the opened-inner-state schedule: every configuration it can be built
/// for ([`shape_fits`]). Others run the handshake and application stages, which fix every label
/// inside the circuit.
#[must_use]
pub fn applies(cfg: &Config) -> bool {
    shape_fits(cfg)
}

/// Whether the stages here can be built for this configuration: SHA-256 with a 32-byte client
/// key, the shared key exchange, and a party count with an emitted H1 program.
#[must_use]
pub fn shape_fits(cfg: &Config) -> bool {
    cfg.key_exchange == KeyExchange::Shared && cfg.suite.hash() == HashAlg::Sha256 && cfg.suite.aead().key_len() == 32 && h1_program(cfg).is_some()
}

fn h1_program(cfg: &Config) -> Option<Program> {
    let n = cfg.computing();
    let k = crate::gadgets::decode_rounding_bits(n)?;
    if cfg.group.has_x25519() {
        Program::ks_h1_hybrid(n, k)
    } else {
        Program::ks_h1(n, k)
    }
}

fn id(tag: &str, cfg: &Config, extra: &[u8]) -> [u8; 32] {
    let n = cfg.computing() as u8;
    crate::session::stage_id(
        tag,
        &[&cfg.group.id().to_be_bytes(), &cfg.suite.id().to_be_bytes(), &[n, cfg.mode.seats() as u8, cfg.mode.threshold() as u8], extra],
    )
}

/// Stage H1: decode, `G`, `HS = HKDF-Extract(early derived, K [‖ X25519 secret])`; opens
/// `IV1(HS)` (output 0) and keeps `IV2(HS)`. Party inputs: the rounded shares (as the handshake
/// stage), then for the hybrid group each party's 255-bit X25519 share. No transcript hash.
#[must_use]
pub fn h1_stage(cfg: &Config, ek_hash: &[u8; 32]) -> Stage {
    let n = cfg.computing();
    let program = h1_program(cfg).expect("kschedule::shape_fits");
    let mut b = Builder::new();
    let width = crate::gadgets::decode_rounding_bits(n).expect("rounded decode");
    let w_in: Vec<Bits> = (0..n).map(|p| b.inputs(p, 256 * width)).collect();
    let u_in: Vec<Bits> = if cfg.group.has_x25519() { (0..n).map(|p| b.inputs(p, 255)).collect() } else { Vec::new() };
    let mut x: Bits = w_in.into_iter().flatten().collect();
    x.extend(crate::circuit::const_bytes(ek_hash));
    x.extend(u_in.into_iter().flatten());
    let out = program.prog().instantiate(&mut b, &x);
    Stage {
        id: id("ks-h1", cfg, ek_hash),
        circuit: b.finish(),
        carried: vec![],
        outputs: vec![Output { bits: out[..256].to_vec(), to: (0..n).collect() }],
        keep: out[256..512].to_vec(),
    }
}

/// The emitted gated program of stage `idx` (H2, Ms, A1, A2) for this party count.
fn gated(cfg: &Config, idx: usize) -> Program {
    Program::ks_gated(cfg.computing()).expect("kschedule::shape_fits")[idx]
}

/// Every party's copy of a `bytes`-byte digest: the prover's first, then one per seat.
fn digest_inputs(b: &mut Builder, n: usize, bytes: usize) -> (Bits, Bits) {
    let mine = b.inputs(0, 8 * bytes);
    let seats = (1..n).flat_map(|p| b.inputs(p, 8 * bytes)).collect();
    (mine, seats)
}

/// The agreement flag (the gated program's last output), opened to every party.
fn flag_output(out: &[crate::circuit::Bit], n: usize) -> Output {
    Output { bits: vec![*out.last().expect("gated program")], to: (0..n).collect() }
}

/// Stage H2 (`ks_h2_gated_sha256_nN`): from `IV2(HS)` and every party's [`h2_digests`]: keeps
/// `CHTS ‖ SHTS ‖ IV2(D)`, opens `IV1(D)` (output 0); the flag is output 1. With any party's digest
/// differing from the prover's, every value is zero and the flag one (`h2G_refuses`).
#[must_use]
pub fn h2_stage(cfg: &Config, iv2_hs: &[Handle]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let mut x = b.carried(256);
    let (mine, seats) = digest_inputs(&mut b, n, 96);
    x.extend(mine);
    x.extend(seats);
    let out = gated(cfg, 0).prog().instantiate(&mut b, &x);
    let mut keep = out[..512].to_vec();
    keep.extend_from_slice(&out[768..1024]);
    let outputs = vec![Output { bits: out[512..768].to_vec(), to: (0..n).collect() }, flag_output(&out, n)];
    Stage { id: id("ks-h2-gated", cfg, &[]), circuit: b.finish(), carried: iv2_hs.to_vec(), outputs, keep }
}

/// Stage Ms (`ks_ms_gated_sha256_nN`), run when the handshake secrets may open: from
/// `CHTS ‖ SHTS ‖ IV2(D)` and every party's [`ms_digest`]: opens `CHTS ‖ SHTS` (output 0) and
/// `IV1(MS)` (output 1), keeps `IV2(MS)`; the flag is output 2. The opened `CHTS ‖ SHTS` are gated
/// too (`msG_refuses`).
#[must_use]
pub fn ms_stage(cfg: &Config, secrets_and_iv2_d: &[Handle]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let secrets = b.carried(512);
    let mut x = b.carried(256);
    let (mine, seats) = digest_inputs(&mut b, n, 32);
    x.extend(mine);
    x.extend(secrets);
    x.extend(seats);
    let out = gated(cfg, 1).prog().instantiate(&mut b, &x);
    let outputs = vec![
        Output { bits: out[512..1024].to_vec(), to: (0..n).collect() },
        Output { bits: out[..256].to_vec(), to: (0..n).collect() },
        flag_output(&out, n),
    ];
    Stage { id: id("ks-ms-gated", cfg, &[]), circuit: b.finish(), carried: secrets_and_iv2_d.to_vec(), outputs, keep: out[256..512].to_vec() }
}

/// Stage A1 (`ks_a1_gated_sha256_nN`): from `IV2(MS)` and every party's [`a1_digests`]:
/// `SATS_0 xor pad` (`session::sats_release`: itself with one seat, Shamir shares with more;
/// outputs `0 .. seats`), the `SATS_0` commitment (output
/// `seats`), `IV1(CATS_0)` (output `seats + 1`), the flag (output `seats + 2`); keeps
/// `CATS_0 ‖ IV2(CATS_0) ‖ SATS_0` (`SATS_0` for a fact proved after the reveal, `crate::fact`, as
/// the application stage keeps it). Inputs after the digests: the prover's pad (and its salt under
/// chain-ordered release), then the seats' Shamir coefficients, as the application stage.
///
/// The release is computed outside the Lean program, from its gated `SATS_0` and commitment
/// (`a1G_refuses`): on a mismatch the Lean outputs are zero but the release outputs are the
/// release of zero, that is the prover's fresh pad (with one seat; Shamir shares of it with more)
/// and the pad commitment. No secret is in them, and every party stops at the flag.
#[must_use]
pub fn a1_stage(cfg: &Config, iv2_ms: &[Handle]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let mut x = b.carried(256);
    let (mine, seats) = digest_inputs(&mut b, n, 64);
    x.extend(mine);
    x.extend(seats);
    let out = gated(cfg, 2).prog().instantiate(&mut b, &x);
    let (cats, sats, iv1, iv2, commitment) = (&out[..256], &out[256..512], &out[512..768], &out[768..1024], &out[1024..1280]);
    let mut outputs = crate::session::sats_release(&mut b, cfg, sats, commitment);
    outputs.push(Output { bits: iv1.to_vec(), to: (0..n).collect() });
    outputs.push(flag_output(&out, n));
    let mut keep = cats.to_vec();
    keep.extend_from_slice(iv2);
    keep.extend_from_slice(sats);
    // The release circuit (`sats_release`): another circuit, another id.
    Stage { id: id("ks-a1-gated", cfg, crate::session::release_id_part(cfg)), circuit: b.finish(), carried: iv2_ms.to_vec(), outputs, keep }
}

/// Stage A2 (`ks_a2_gated_sha256_nN`): from `IV2(CATS_0)` and every party's [`a2_digests`]: keeps
/// the client write `key ‖ iv`; the flag is output 0 (`a2G_refuses`).
#[must_use]
pub fn a2_stage(cfg: &Config, iv2_cats: &[Handle]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let mut x = b.carried(256);
    let (mine, seats) = digest_inputs(&mut b, n, 64);
    x.extend(mine);
    x.extend(seats);
    let out = gated(cfg, 3).prog().instantiate(&mut b, &x);
    let outputs = vec![flag_output(&out, n)];
    Stage { id: id("ks-a2-gated", cfg, &[]), circuit: b.finish(), carried: iv2_cats.to_vec(), outputs, keep: out[..352].to_vec() }
}

/// This party's input bits for a gated stage's digests: every party inputs its own copy.
#[must_use]
pub fn digest_bits(digests: &[u8]) -> Vec<u8> {
    crate::session::to_bits(digests)
}

/// The result of key-schedule stage `idx` (0 H1, 1 H2, 2 Ms, 3 A1, 4 A2) after [`accept`]: the
/// only form in which a session sees what a stage opened or kept, so no caller can carry a refused
/// stage's zeros into the next (module documentation, "The flag is load-bearing").
pub struct Accepted(crate::garble::StageResult);

impl Accepted {
    /// The handles of the wires the stage keeps.
    #[must_use]
    pub fn kept(&self) -> &[Handle] {
        &self.0.kept
    }

    /// Public output `i` (one bit per byte), which every party receives.
    ///
    /// # Panics
    ///
    /// If output `i` does not exist or is not this party's.
    #[must_use]
    pub fn public(&self, i: usize) -> &[u8] {
        self.0.outputs[i].as_deref().expect("a public output of the stage")
    }

    /// The whole result, read only.
    #[must_use]
    pub fn result(&self) -> &crate::garble::StageResult {
        &self.0
    }
}

/// Accept stage `idx`'s result: H1 has no flag; every gated stage (H2, Ms, A1, A2) has its flag as
/// its last output ([`flag_output`]), and is refused if that is set (some party's digest differs
/// from the prover's, and every value the stage computed is zero) or missing.
///
/// # Errors
///
/// [`crate::error::MpcError::Cheat`] (`PublicInput`, no peer: the flag does not say who) when the
/// flag is set or missing.
pub fn accept(idx: usize, out: crate::garble::StageResult) -> crate::error::Result<Accepted> {
    if idx > 0 && out.outputs.last().and_then(|o| o.as_deref()) != Some(&[0]) {
        return Err(crate::error::MpcError::Cheat { check: crate::error::Check::PublicInput, peer: None });
    }
    Ok(Accepted(out))
}

/// A SHA-256 chaining value from its 256 output bits (word `i` bit `j` at `32 i + j`).
#[must_use]
pub fn state_from_bits(bits: &[u8]) -> [u32; 8] {
    assert_eq!(bits.len(), 256);
    core::array::from_fn(|i| (0..32).fold(0u32, |w, j| w | (u32::from(bits[32 * i + j] & 1) << j)))
}

fn expand_inner(iv1: &[u32; 8], len: usize, label: &str, ctx: &[u8]) -> [u8; 32] {
    let mut info = hkdf_label(len, label, ctx);
    info.push(1);
    inner(iv1, &info)
}

/// Review F1's attack on H2: [`h2_digests`] with the inner digest of `derived` in the
/// `c hs traffic` slot (without the gate, Ms would open `D` where `CHTS` belongs).
#[must_use]
pub fn mislabeled_h2_digests(iv1_hs: &[u32; 8], hello_hash: &[u8]) -> Vec<u8> {
    let mut d = h2_digests(iv1_hs, hello_hash);
    d[..32].copy_from_slice(&expand_inner(iv1_hs, 32, "derived", &pqtlsn_crypto::sha2::sha256(b"")));
    d
}

/// The A1 route of the same attack: [`a1_digests`] with the `c ap traffic` digest in the
/// `s ap traffic` slot (without the gate, the release would hand the seats `CATS_0` in place of
/// `SATS_0`).
#[must_use]
pub fn mislabeled_a1_digests(iv1_ms: &[u32; 8], handshake_hash: &[u8]) -> Vec<u8> {
    let mut d = a1_digests(iv1_ms, handshake_hash);
    d.copy_within(..32, 32);
    d
}

/// The seats' input to H2: the inner digests of `CHTS`, `SHTS` (on the transcript hash through
/// the `ServerHello`) and `D` (on `SHA-256("")`), from the opened `IV1(HS)`.
#[must_use]
pub fn h2_digests(iv1_hs: &[u32; 8], hello_hash: &[u8]) -> Vec<u8> {
    let mut d = expand_inner(iv1_hs, 32, "c hs traffic", hello_hash).to_vec();
    d.extend(expand_inner(iv1_hs, 32, "s hs traffic", hello_hash));
    d.extend(expand_inner(iv1_hs, 32, "derived", &pqtlsn_crypto::sha2::sha256(b"")));
    d
}

/// The seats' input to Ms: `inner(D, 0^32)` from the opened `IV1(D)`.
#[must_use]
pub fn ms_digest(iv1_d: &[u32; 8]) -> Vec<u8> {
    inner(iv1_d, &[0u8; 32]).to_vec()
}

/// The seats' input to A1: the inner digests of `CATS_0`, `SATS_0` (on the transcript hash
/// through the server `Finished`) from the opened `IV1(MS)`.
#[must_use]
pub fn a1_digests(iv1_ms: &[u32; 8], handshake_hash: &[u8]) -> Vec<u8> {
    let mut d = expand_inner(iv1_ms, 32, "c ap traffic", handshake_hash).to_vec();
    d.extend(expand_inner(iv1_ms, 32, "s ap traffic", handshake_hash));
    d
}

/// The seats' input to A2: the inner digests of the client write key (32 bytes) and IV (12) from
/// the opened `IV1(CATS_0)`.
#[must_use]
pub fn a2_digests(iv1_cats: &[u32; 8]) -> Vec<u8> {
    let mut d = expand_inner(iv1_cats, 32, "key", &[]).to_vec();
    d.extend(expand_inner(iv1_cats, 12, "iv", &[]));
    d
}

/// SHA-256 compressions of the key schedule inside the computation (each H1 counts the extract;
/// constant-input compressions fold away): `(before, after)`.
#[must_use]
pub const fn compressions(hybrid: bool) -> (usize, usize) {
    if hybrid {
        (27, 19)
    } else {
        (26, 18)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, Circuit};
    use crate::session::Mode;
    use pqtlsn_crypto::field::Fe25519;
    use pqtlsn_crypto::hmac_states::key_states;
    use pqtlsn_crypto::kdf::{self, hkdf_expand_label, hkdf_extract};
    use pqtlsn_crypto::rng::Prg;
    use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};

    fn bits(bytes: &[u8]) -> Vec<bool> {
        bytes.iter().flat_map(|b| (0..8).map(move |j| (b >> j) & 1 == 1)).collect()
    }

    fn state_bits(s: &[u32; 8]) -> Vec<bool> {
        s.iter().flat_map(|w| (0..32).map(move |j| (w >> j) & 1 == 1)).collect()
    }

    fn read(w: &[bool], bits: &[crate::circuit::Bit]) -> Vec<u8> {
        bits.iter().map(|b| u8::from(Circuit::read(w, *b))).collect()
    }

    /// Seat inputs for a digest input: every seat inputs the same bytes, in seat order.
    fn seats(n: usize, d: &[u8]) -> Vec<bool> {
        (0..n).flat_map(|_| digest_bits(d).into_iter().map(|b| b == 1)).collect()
    }

    /// All five stages in the clear, chained through what each opens and keeps and through the
    /// locally computed inner digests, against the native RFC 8446 schedule: ML-KEM and hybrid
    /// groups, two to four parties. Also: the stages open exactly the `IV1` values, and a seat
    /// that inputs another digest raises the flag.
    #[test]
    fn the_five_stages_compute_rfc_8446() {
        let alg = HashAlg::Sha256;
        let mut prg = Prg::new(&[0x3e; 32], 0);
        for group in [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
            for mode in [Mode::TwoParty, Mode::Quorum { seats: 2, threshold: 2 }, Mode::Quorum { seats: 3, threshold: 2 }] {
                let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, mode);
                assert!(shape_fits(&cfg));
                let n = mode.parties();
                let k = crate::gadgets::decode_rounding_bits(n).unwrap();
                let (ekh, hh1, hh2) = (prg.seed(), alg.hash(&prg.seed()), alg.hash(&prg.seed()));
                // Native.
                let rs: Vec<Vec<u64>> = (0..n).map(|_| (0..256).map(|_| prg.below(1 << k)).collect()).collect();
                let mut m = [0u8; 32];
                for i in 0..256 {
                    let s = rs.iter().map(|r| r[i]).sum::<u64>() % (1 << k);
                    if ((s >> (k - 1)) ^ (s >> (k - 2))) & 1 == 1 {
                        m[i / 8] |= 1 << (i % 8);
                    }
                }
                let us: Vec<Fe25519> = if group.has_x25519() { (0..n).map(|_| Fe25519::random(&mut prg)).collect() } else { Vec::new() };
                let mut ikm = pqtlsn_crypto::keccak::sha3_512(&[&m[..], &ekh[..]].concat())[..32].to_vec();
                if let Some((u0, rest)) = us.split_first() {
                    ikm.extend_from_slice(&rest.iter().fold(*u0, |a, u| a.add(u)).to_bytes_le());
                }
                let hs = hkdf_extract(alg, &tls13::early_derived(alg), &ikm);
                let chts = kdf::derive_secret(alg, &hs, "c hs traffic", &hh1);
                let shts = kdf::derive_secret(alg, &hs, "s hs traffic", &hh1);
                let d = kdf::derive_secret(alg, &hs, "derived", &alg.hash(b""));
                let ms = hkdf_extract(alg, &d, &[0u8; 32]);
                let cats = kdf::derive_secret(alg, &ms, "c ap traffic", &hh2);
                let sats = kdf::derive_secret(alg, &ms, "s ap traffic", &hh2);
                let key = hkdf_expand_label(alg, &cats, "key", b"", 32);
                let iv = hkdf_expand_label(alg, &cats, "iv", b"", 12);

                // H1.
                let st = h1_stage(&cfg, &ekh);
                let mut x: Vec<bool> = rs.iter().flat_map(|r| r.iter().flat_map(move |v| (0..k).map(move |j| (v >> j) & 1 == 1))).collect();
                for u in &us {
                    x.extend(bits(&u.to_bytes_le()).into_iter().take(255));
                }
                let w = st.circuit.eval(&x);
                let (iv1_hs, iv2_hs) = key_states(&hs);
                let opened = read(&w, &st.outputs[0].bits);
                assert_eq!(state_from_bits(&opened), iv1_hs, "{group:?} n {n}: H1 opens IV1(HS)");
                let kept: Vec<bool> = st.keep.iter().map(|b| Circuit::read(&w, *b)).collect();
                assert_eq!(kept, state_bits(&iv2_hs), "H1 keeps IV2(HS)");

                // H2.
                let st = h2_stage(&cfg, &[0; 256]);
                let dg = h2_digests(&iv1_hs, &hh1);
                let mut x = kept.clone();
                x.extend(seats(n, &dg));
                let w = st.circuit.eval(&x);
                let kept2: Vec<bool> = st.keep.iter().map(|b| Circuit::read(&w, *b)).collect();
                assert_eq!(bits_to_bytes(&kept2[..512]), [chts.clone(), shts.clone()].concat(), "H2: CHTS ‖ SHTS");
                let (iv1_d, iv2_d) = key_states(&d);
                assert_eq!(kept2[512..], state_bits(&iv2_d)[..], "H2 keeps IV2(D)");
                assert_eq!(state_from_bits(&read(&w, &st.outputs[0].bits)), iv1_d, "H2 opens IV1(D)");
                assert!(!Circuit::read(&w, st.outputs[1].bits[0]));
                // The last seat's copy with one bit flipped: the flag, and nothing else.
                let mut y = x.clone();
                let last = y.len() - 1;
                y[last] = !y[last];
                let wy = st.circuit.eval(&y);
                assert!(Circuit::read(&wy, st.outputs[1].bits[0]), "a seat with another digest raises the flag");
                assert!(st.keep.iter().chain(&st.outputs[0].bits).all(|b| !Circuit::read(&wy, *b)), "and every value is zero");

                // Ms.
                let st = ms_stage(&cfg, &[0; 768]);
                let mut x = kept2.clone();
                x.extend(seats(n, &ms_digest(&iv1_d)));
                let w = st.circuit.eval(&x);
                assert_eq!(from(&read(&w, &st.outputs[0].bits)), [chts, shts].concat(), "Ms opens CHTS ‖ SHTS");
                let (iv1_ms, iv2_ms) = key_states(&ms);
                assert_eq!(state_from_bits(&read(&w, &st.outputs[1].bits)), iv1_ms, "Ms opens IV1(MS)");
                let kept3: Vec<bool> = st.keep.iter().map(|b| Circuit::read(&w, *b)).collect();
                assert_eq!(kept3, state_bits(&iv2_ms));

                // A1, with a zero pad and zero Shamir coefficients: every seat's share is SATS_0.
                let st = a1_stage(&cfg, &[0; 256]);
                let mut x = kept3.clone();
                x.extend(seats(n, &a1_digests(&iv1_ms, &hh2)));
                x.resize(st.circuit.inputs.len(), false);
                let w = st.circuit.eval(&x);
                let s = mode.seats();
                assert_eq!(from(&read(&w, &st.outputs[s].bits)), crate::quorum::sats_commitment(&sats).to_vec(), "A1 commitment");
                if mode.threshold() == 1 {
                    assert_eq!(from(&read(&w, &st.outputs[0].bits)), sats, "the one share of SATS_0 xor 0");
                }
                let (iv1_c, iv2_c) = key_states(&cats);
                assert_eq!(state_from_bits(&read(&w, &st.outputs[s + 1].bits)), iv1_c, "A1 opens IV1(CATS_0)");
                let kept4: Vec<bool> = st.keep.iter().map(|b| Circuit::read(&w, *b)).collect();
                assert_eq!(bits_to_bytes(&kept4[..256]), cats, "A1 keeps CATS_0");
                assert_eq!(kept4[256..512], state_bits(&iv2_c)[..]);
                assert_eq!(bits_to_bytes(&kept4[512..]), sats, "A1 keeps SATS_0 (for a fact)");

                // A2.
                let st = a2_stage(&cfg, &[0; 256]);
                let mut x = kept4[256..512].to_vec();
                x.extend(seats(n, &a2_digests(&iv1_c)));
                let w = st.circuit.eval(&x);
                let kv: Vec<bool> = st.keep.iter().map(|b| Circuit::read(&w, *b)).collect();
                assert_eq!(bits_to_bytes(&kv), [key, iv].concat(), "A2: key ‖ iv");
                println!(
                    "{group:?} n {n}: H1 {} H2 {} Ms {} A1 {} A2 {} AND",
                    h1_stage(&cfg, &ekh).circuit.ands,
                    h2_stage(&cfg, &[0; 256]).circuit.ands,
                    ms_stage(&cfg, &[0; 768]).circuit.ands,
                    a1_stage(&cfg, &[0; 256]).circuit.ands,
                    a2_stage(&cfg, &[0; 256]).circuit.ands
                );
            }
        }
    }

    /// Review F1. Without the gate (the ungated program `ks_h2_sha256`, which took the digests
    /// from seat 1 alone), a two-party notary that puts the inner digest of `derived` in the
    /// `c hs traffic` slot gets `D` where `CHTS` belongs and derives the client write key. The
    /// gated stages take the prover's copy too: the same notary input raises the flag and every
    /// value of H2 is zero, so Ms opens zeros; and a prover with the wrong digest is refused the
    /// same way.
    #[test]
    fn a_digest_of_another_label_is_refused() {
        let alg = HashAlg::Sha256;
        let mut prg = Prg::new(&[0x7d; 32], 0);
        for group in [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
            let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
            assert!(shape_fits(&cfg));
            let (hs, hh1, hh2) = (prg.seed().to_vec(), alg.hash(&prg.seed()), alg.hash(&prg.seed()));
            let d = kdf::derive_secret(alg, &hs, "derived", &alg.hash(b""));
            let cats = kdf::derive_secret(alg, &hkdf_extract(alg, &d, &[0u8; 32]), "c ap traffic", &hh2);
            let key = hkdf_expand_label(alg, &cats, "key", b"", 32);
            let (iv1_hs, iv2_hs) = key_states(&hs);
            let honest = h2_digests(&iv1_hs, &hh1);
            let evil = mislabeled_h2_digests(&iv1_hs, &hh1);
            assert_eq!(evil[..32], expand_inner(&iv1_hs, 32, "derived", &alg.hash(b"")));
            let bits = |d: &[u8]| -> Vec<bool> { digest_bits(d).into_iter().map(|b| b == 1).collect() };

            // The ungated program: D in the CHTS slot, then the client key from the notary's view.
            let mut x = state_bits(&iv2_hs);
            x.extend(bits(&evil));
            let out = Program::KsH2Sha256.prog().eval(&x);
            let opened = from(&out[..256].iter().map(|b| u8::from(*b)).collect::<Vec<u8>>());
            assert_eq!(opened, d, "{group:?}: ungated, D where CHTS belongs");
            let ms = hkdf_extract(alg, &opened, &[0u8; 32]);
            let stolen = hkdf_expand_label(alg, &kdf::derive_secret(alg, &ms, "c ap traffic", &hh2), "key", b"", 32);
            assert_eq!(stolen, key, "{group:?}: ungated, the notary derives the client write key");

            // The gated stage: the notary's copy, then the prover's with the evil digest.
            let st = h2_stage(&cfg, &[0; 256]);
            for (prover, notary) in [(&honest, &evil), (&evil, &honest)] {
                let mut x = state_bits(&iv2_hs);
                x.extend(bits(prover));
                x.extend(bits(notary));
                let w = st.circuit.eval(&x);
                assert!(Circuit::read(&w, st.outputs[1].bits[0]), "{group:?}: the flag");
                assert!(st.keep.iter().chain(&st.outputs[0].bits).all(|b| !Circuit::read(&w, *b)), "{group:?}: every value zero");
                // Ms on the zero kept values opens zeros, not D.
                let kept: Vec<bool> = st.keep.iter().map(|b| Circuit::read(&w, *b)).collect();
                let ms_st = ms_stage(&cfg, &[0; 768]);
                let mut y = kept;
                y.extend(seats(2, &ms_digest(&state_from_bits(&read(&w, &st.outputs[0].bits)))));
                let wm = ms_st.circuit.eval(&y);
                assert!(from(&read(&wm, &ms_st.outputs[0].bits)).iter().all(|b| *b == 0), "{group:?}: Ms opens zeros");
            }
        }
    }

    fn from(bits: &[u8]) -> Vec<u8> {
        bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
    }
}
