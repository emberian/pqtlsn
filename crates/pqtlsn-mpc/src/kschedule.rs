//! The TLS 1.3 key schedule with opened inner HMAC states (SHA-256 suites with a 32-byte key):
//! 18 SHA-256 compressions in the computation instead of 26 (19 instead of 27 for
//! `X25519MLKEM768`), after Xie, Yang, Wang, Yu, *Garble-then-Prove*, ePrint 2023/964, §5.
//!
//! **No session runs these stages** ([`applies`]). Each digest below is seat 1's input alone and
//! the circuit does not tie it to its label, so the argument under "Why each engine's promise
//! survives" holds only for honest digests: a notary that inputs the `derived` digest in the
//! `c hs traffic` slot is shown `D` by Ms, and from it derives `MS`, `CATS_0` and the client write
//! key (`tests::a_notary_digest_of_another_label_opens_the_client_key`). The statements below about
//! what the notary learns are false against such a notary.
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
//! own variant (§5, App. E). Each key `k` here is uniform and unknown to the prover before the
//! release: `HS` is an oracle output on the ML-KEM shared secret (unknown by the KEM's
//! security and the sharing of its decapsulation key), the others are oracle outputs keyed by
//! the previous `IV2`. `IV1(k)` and `IV2(k)` are the oracle's answers at the distinct points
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
//! | stage | carried | seats input | opened to every party | kept | compressions |
//! |---|---|---|---|---|---|
//! | H1 | | (shares) | `IV1(HS)` | `IV2(HS)` | 4 (5 hybrid) |
//! | H2 | `IV2(HS)` | inner digests of `c hs traffic`, `s hs traffic` (transcript hash through the `ServerHello`), `derived` | `IV1(D)` | `CHTS ‖ SHTS ‖ IV2(D)` | 5 |
//! | Ms | `CHTS ‖ SHTS ‖ IV2(D)` | `inner(D, 0^32)` | `CHTS ‖ SHTS`, `IV1(MS)` | `IV2(MS)` | 3 |
//! | A1 | `IV2(MS)` | inner digests of `c ap traffic`, `s ap traffic` (transcript hash through the server `Finished`) | `IV1(CATS_0)`, `SATS_0` commitment; `SATS_0 xor pad` as Shamir shares to the seats | `CATS_0 ‖ IV2(CATS_0)` | 4 |
//! | A2 | `IV2(CATS_0)` | inner digests of `key`, `iv` | | `key ‖ iv` | 2 |

use crate::circuit::Builder;
use crate::gadgets::Bits;
use crate::garble::{Handle, Output, Stage};
use crate::session::{Config, KeyExchange};
use crate::xorand::Program;
use pqtlsn_crypto::hmac_states::inner;
use pqtlsn_crypto::kdf::{hkdf_label, HashAlg};

/// Whether a session runs the opened-inner-state schedule. None does: the stages take each inner
/// digest from seat 1 alone, so the label is chosen by whoever supplies it, and a two-party notary
/// that puts the `derived` digest in the `c hs traffic` slot is shown `D`, then the client key
/// (`tests::a_notary_digest_of_another_label_opens_the_client_key`). Sessions run the handshake and
/// application stages, which fix every label inside the circuit.
#[must_use]
pub fn applies(cfg: &Config) -> bool {
    ENABLED && shape_fits(cfg)
}

/// Off until every party's digest enters each stage and gates what it opens (review F1).
const ENABLED: bool = false;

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
    let committee = cfg.committee.map_or([0; 16], crate::session::Committee::to_bytes);
    crate::session::stage_id(
        tag,
        &[&cfg.group.id().to_be_bytes(), &cfg.suite.id().to_be_bytes(), &[n, cfg.mode.seats() as u8, cfg.mode.threshold() as u8], &committee, extra],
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

/// A stage whose program takes `carried` session bits and `digests` seat-input bytes, returning
/// the program's outputs and the seats-disagree output (if any).
fn with_digests(cfg: &Config, program: Program, carried: usize, digests: usize) -> (Builder, Bits, Vec<Output>) {
    let n = cfg.computing();
    let mut b = Builder::new();
    let mut x = b.carried(carried);
    let (d, agree) = crate::session::transcript_input(&mut b, n, digests);
    x.extend(d);
    let out = program.prog().instantiate(&mut b, &x);
    (b, out, crate::session::agree_output(agree, n))
}

/// Stage H2: from `IV2(HS)` and the inner digests [`h2_digests`]: keeps `CHTS ‖ SHTS ‖ IV2(D)`,
/// opens `IV1(D)` (output 0); the seats-disagree flag is output 1.
#[must_use]
pub fn h2_stage(cfg: &Config, iv2_hs: &[Handle]) -> Stage {
    let n = cfg.computing();
    let (b, out, agree) = with_digests(cfg, Program::KsH2Sha256, 256, 96);
    let mut keep = out[..512].to_vec();
    keep.extend_from_slice(&out[768..1024]);
    let mut outputs = vec![Output { bits: out[512..768].to_vec(), to: (0..n).collect() }];
    outputs.extend(agree);
    Stage { id: id("ks-h2", cfg, &[]), circuit: b.finish(), carried: iv2_hs.to_vec(), outputs, keep }
}

/// Stage Ms, run when the handshake secrets may open: from `CHTS ‖ SHTS ‖ IV2(D)` and
/// [`ms_digest`]: opens `CHTS ‖ SHTS` (output 0) and `IV1(MS)` (output 1), keeps `IV2(MS)`; the
/// seats-disagree flag is output 2.
#[must_use]
pub fn ms_stage(cfg: &Config, secrets_and_iv2_d: &[Handle]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let secrets = b.carried(512);
    let mut x = b.carried(256);
    let (d, agree) = crate::session::transcript_input(&mut b, n, 32);
    x.extend(d);
    let out = Program::KsMsSha256.prog().instantiate(&mut b, &x);
    let mut outputs = vec![Output { bits: secrets, to: (0..n).collect() }, Output { bits: out[..256].to_vec(), to: (0..n).collect() }];
    outputs.extend(crate::session::agree_output(agree, n));
    Stage { id: id("ks-ms", cfg, &[]), circuit: b.finish(), carried: secrets_and_iv2_d.to_vec(), outputs, keep: out[256..512].to_vec() }
}

/// Stage A1: from `IV2(MS)` and [`a1_digests`]: `SATS_0 xor pad` as Shamir shares (outputs
/// `0 .. seats`), the `SATS_0` commitment (output `seats`), `IV1(CATS_0)` (output `seats + 1`), the
/// seats-disagree flag (output `seats + 2`); keeps `CATS_0 ‖ IV2(CATS_0)`. Inputs after the
/// digests: the prover's pad (none under chain-ordered release), then the seats' Shamir
/// coefficients, as the application stage.
#[must_use]
pub fn a1_stage(cfg: &Config, iv2_ms: &[Handle]) -> Stage {
    let n = cfg.computing();
    let (mut b, out, agree) = with_digests(cfg, Program::KsA1Sha256, 256, 64);
    let (cats, sats, iv1, iv2, commitment) = (&out[..256], &out[256..512], &out[512..768], &out[768..1024], &out[1024..1280]);
    let mut outputs = crate::session::sats_release(&mut b, cfg, sats, commitment);
    outputs.push(Output { bits: iv1.to_vec(), to: (0..n).collect() });
    outputs.extend(agree);
    let mut keep = cats.to_vec();
    keep.extend_from_slice(iv2);
    // No pad under chain-ordered release (`sats_release`): another circuit, another id.
    let extra: &[u8] = if crate::session::prover_pad_len(cfg) == 0 { b"chain-ordered" } else { &[] };
    Stage { id: id("ks-a1", cfg, extra), circuit: b.finish(), carried: iv2_ms.to_vec(), outputs, keep }
}

/// Stage A2: from `IV2(CATS_0)` and [`a2_digests`]: keeps the client write `key ‖ iv`; the
/// seats-disagree flag is output 0.
#[must_use]
pub fn a2_stage(cfg: &Config, iv2_cats: &[Handle]) -> Stage {
    let (b, out, agree) = with_digests(cfg, Program::KsA2Sha256, 256, 64);
    Stage { id: id("ks-a2", cfg, &[]), circuit: b.finish(), carried: iv2_cats.to_vec(), outputs: agree, keep: out[..352].to_vec() }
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
    use crate::session::{transcript_bits, Mode};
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
        (1..n).flat_map(|s| transcript_bits(s, d).into_iter().map(|b| b == 1)).collect()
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
                if n > 2 {
                    assert!(!Circuit::read(&w, st.outputs[1].bits[0]));
                    let mut y = x.clone();
                    let last = y.len() - 1;
                    y[last] = !y[last];
                    assert!(Circuit::read(&st.circuit.eval(&y), st.outputs[1].bits[0]), "a seat with another digest raises the flag");
                }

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
                assert_eq!(kept4[256..], state_bits(&iv2_c)[..]);

                // A2.
                let st = a2_stage(&cfg, &[0; 256]);
                let mut x = kept4[256..].to_vec();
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

    /// Review F1: in a two-party session the notary is the only supplier of the H2 digests, so it
    /// may put the inner digest of `derived` in the `c hs traffic` slot. Ms then opens `D` where
    /// `CHTS` belongs, and from `D` and the handshake hash (which it holds) the notary derives the
    /// client write key: the prover's request. The stages as written cannot refuse this, which is
    /// why no session runs them ([`applies`]).
    #[test]
    fn a_notary_digest_of_another_label_opens_the_client_key() {
        let alg = HashAlg::Sha256;
        let mut prg = Prg::new(&[0x7d; 32], 0);
        for group in [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
            let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
            assert!(shape_fits(&cfg));
            assert!(!applies(&cfg), "{group:?}: a session runs the opened schedule");
            let (hs, hh1, hh2) = (prg.seed().to_vec(), alg.hash(&prg.seed()), alg.hash(&prg.seed()));
            let d = kdf::derive_secret(alg, &hs, "derived", &alg.hash(b""));
            let cats = kdf::derive_secret(alg, &hkdf_extract(alg, &d, &[0u8; 32]), "c ap traffic", &hh2);
            let key = hkdf_expand_label(alg, &cats, "key", b"", 32);
            let (iv1_hs, iv2_hs) = key_states(&hs);

            // H2, the notary (seat 1) supplying the `derived` digest in the CHTS slot.
            let mut dg = h2_digests(&iv1_hs, &hh1);
            dg[..32].copy_from_slice(&expand_inner(&iv1_hs, 32, "derived", &alg.hash(b"")));
            let st = h2_stage(&cfg, &[0; 256]);
            let mut x = state_bits(&iv2_hs);
            x.extend(seats(2, &dg));
            let w = st.circuit.eval(&x);
            let kept: Vec<bool> = st.keep.iter().map(|b| Circuit::read(&w, *b)).collect();
            let iv1_d = state_from_bits(&read(&w, &st.outputs[0].bits));

            // Ms opens "CHTS" to every party.
            let st = ms_stage(&cfg, &[0; 768]);
            let mut x = kept;
            x.extend(seats(2, &ms_digest(&iv1_d)));
            let w = st.circuit.eval(&x);
            let opened = from(&read(&w, &st.outputs[0].bits));
            assert_eq!(opened[..32], d[..], "{group:?}: Ms opened D in the CHTS slot");

            // The notary's view alone: the opened slot and the handshake hash give the client key.
            let ms = hkdf_extract(alg, &opened[..32], &[0u8; 32]);
            let stolen = hkdf_expand_label(alg, &kdf::derive_secret(alg, &ms, "c ap traffic", &hh2), "key", b"", 32);
            assert_eq!(stolen, key, "{group:?}: the notary derived the client write key");
        }
    }

    fn from(bits: &[u8]) -> Vec<u8> {
        bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
    }
}
