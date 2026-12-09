//! The asymmetric two-party engine (garble-then-prove, `pqtlsn_mpc::gtp`).
//!
//! * `same_inputs_*`: the session's real stage circuits with identical party inputs through the
//!   asymmetric engine, the authenticated engine and the native (`ClearEngine`) key schedule.

mod common;

use pqtlsn_crypto::field::Fe1305;
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::mlkem::{self, ML_KEM_1024};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::{chacha20, poly1305};
use pqtlsn_mpc::garble::{Stage, StageResult};
use pqtlsn_mpc::gtp::{Gtp, NOTARY, PROVER};
use pqtlsn_mpc::party::{all_ok, local_parties, run_all, AsParty, Party};
use pqtlsn_mpc::session::{application_stage, handshake_stage, open_stage, request_stage, Config, Mode};

const REQUEST: &[u8] = b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn to_bits(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)).collect()
}

fn from_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

/// Either engine behind one stage-running interface.
enum Engine {
    Authenticated,
    Asymmetric(Gtp),
}

struct Seat {
    party: Party,
    engine: Engine,
}

impl AsParty for Seat {
    fn party(&mut self) -> &mut Party {
        &mut self.party
    }
}

impl Seat {
    fn run(&mut self, stage: &Stage, inputs: &[u8]) -> pqtlsn_mpc::error::Result<StageResult> {
        match &mut self.engine {
            Engine::Authenticated => self.party.run_stage(stage, inputs),
            Engine::Asymmetric(g) => g.run_stage(&mut self.party, stage, inputs),
        }
    }
}

/// Inputs both engines get: real ML-KEM-1024 key shares, a stock encapsulation to the joint key,
/// each party's `DecLin` share, transcript hashes, the Poly1305 and pad randomness.
struct Fixture {
    cfg: Config,
    ek_hash: [u8; 32],
    ct: Vec<u8>,
    shared_secret: [u8; 32],
    w_bits: [Vec<u8>; 2],
    hello_hash: Vec<u8>,
    handshake_hash: Vec<u8>,
    pad: Vec<u8>,
    r_notary: Fe1305,
}

fn fixture() -> Fixture {
    let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    let mut prg = Prg::from_os();
    let rho = prg.seed();
    let (s0, t0) = mlkem::keygen_share(&ML_KEM_1024, &rho, &mut prg);
    let (s1, t1) = mlkem::keygen_share(&ML_KEM_1024, &rho, &mut prg);
    let ek = mlkem::combine_public_shares(&ML_KEM_1024, &rho, &[t0, t1]);
    let (ct, shared_secret) = mlkem::encapsulate(&ML_KEM_1024, &ek, &mut prg).unwrap();
    let w = |s, holds_v| -> Vec<u8> {
        let p = mlkem::decaps_share(s, &ct, holds_v).unwrap();
        p.iter().flat_map(|c| (0..12).map(move |k| ((c >> k) & 1) as u8)).collect()
    };
    let w_bits = [w(s0, true), w(s1, false)];
    Fixture {
        cfg,
        ek_hash: sha3_256(&ek),
        ct,
        shared_secret,
        w_bits,
        hello_hash: prg.bytes(32),
        handshake_hash: prg.bytes(32),
        pad: prg.bytes(32),
        r_notary: Fe1305::random(&mut prg),
    }
}

/// The opened handshake secrets, the notary's share of `SATS_0 xor pad`, the request ciphertext and
/// the prover's share of `r`, from one engine.
struct Outcome {
    chts_shts: Vec<u8>,
    sats_share: Vec<u8>,
    ciphertext: Vec<u8>,
    r_prover: Vec<u8>,
}

fn run(f: &Fixture, asymmetric: bool) -> (Vec<Seat>, Outcome) {
    let (parties, _) = local_parties(2);
    let mut seats: Vec<Seat> = parties
        .into_iter()
        .map(|mut party| {
            party.triple_batch = 1 << 20;
            Seat { party, engine: if asymmetric { Engine::Asymmetric(Gtp::new()) } else { Engine::Authenticated } }
        })
        .collect();
    all_ok(run_all(&mut seats, |s| s.party.setup_ot())).unwrap();
    let cfg = f.cfg;
    let mut inner = REQUEST.to_vec();
    inner.push(0x17);
    let mut flags = vec![false; inner.len()];
    flags[bearer_range()].fill(true);
    let private: Vec<u8> = inner.iter().zip(&flags).filter(|(_, p)| **p).flat_map(|(b, _)| to_bits(&[*b])).collect();
    let outs = all_ok(run_all(&mut seats, |s| {
        let me = s.party.me();
        let hs = handshake_stage(&cfg, &f.ek_hash, &f.ct, &f.hello_hash);
        let r = s.run(&hs, &f.w_bits[me])?;
        let (secrets, master) = r.kept.split_at(16 * 32);
        let opened = s.run(&open_stage(&cfg, "handshake-secrets", secrets, b"flight"), &[])?;
        let ap = application_stage(&cfg, master, &f.handshake_hash);
        let a = s.run(&ap, &if me == PROVER { to_bits(&f.pad) } else { vec![] })?;
        let rq = request_stage(&cfg, &a.kept, 0, &inner, &flags);
        let mine = if me == PROVER { private.clone() } else { (0..130).map(|i| u8::from(f.r_notary.bit(i))).collect() };
        let q = s.run(&rq, &mine)?;
        Ok((opened, a, q))
    }))
    .unwrap();
    let (p, n) = (&outs[PROVER], &outs[NOTARY]);
    assert_eq!(p.0.outputs[0], n.0.outputs[0], "both parties see the same handshake secrets");
    assert_eq!(p.2.outputs[0], n.2.outputs[0], "both parties see the same ciphertext");
    assert!(p.1.outputs[0].is_none() && p.2.outputs[1].as_ref().is_some() && n.2.outputs[1].is_none());
    let outcome = Outcome {
        chts_shts: from_bits(p.0.outputs[0].as_ref().unwrap()),
        sats_share: from_bits(n.1.outputs[0].as_ref().unwrap()),
        ciphertext: from_bits(p.2.outputs[0].as_ref().unwrap()),
        r_prover: from_bits(&{
            let mut b = p.2.outputs[1].clone().unwrap();
            b.resize(136, 0);
            b
        }),
    };
    (seats, outcome)
}

/// The native key schedule (`ClearEngine` runs the same functions) on the same secret.
fn check_against_native(f: &Fixture, o: &Outcome, engine: &str) {
    let alg = f.cfg.suite.hash();
    let hs = tls13::handshake_secret(alg, &f.shared_secret);
    let (chts, shts) = tls13::handshake_traffic_secrets(alg, &hs, &f.hello_hash);
    assert_eq!(o.chts_shts, [chts, shts].concat(), "{engine}: CHTS || SHTS");
    let ms = tls13::master_secret(alg, &hs);
    let (cats, sats) = tls13::application_traffic_secrets(alg, &ms, &f.handshake_hash);
    let padded: Vec<u8> = sats.iter().zip(&f.pad).map(|(s, p)| s ^ p).collect();
    assert_eq!(o.sats_share, padded, "{engine}: the notary's (t = 1) share of SATS_0 xor pad");
    let (key, iv) = tls13::traffic_keys(alg, &cats, 32);
    let key: [u8; 32] = key.try_into().unwrap();
    let nonce = tls13::record_nonce(&iv, 0);
    let mut want = REQUEST.to_vec();
    want.push(0x17);
    chacha20::xor_keystream(&key, 1, &nonce, &mut want);
    assert_eq!(o.ciphertext, want, "{engine}: request ciphertext under the real client key");
    let block0 = chacha20::block(&key, 0, &nonce);
    let r = Fe1305::from_bytes_le(&poly1305::clamp_r(&block0[..16].try_into().unwrap()));
    let sum = Fe1305::from_bytes_le(&o.r_prover).add(&f.r_notary);
    assert_eq!(sum.to_bytes_le(), r.to_bytes_le(), "{engine}: additive shares of the Poly1305 r");
}

/// Differential test on the real stage circuits: same inputs, three implementations.
#[test]
fn same_inputs_same_outputs_across_engines_and_native() {
    let _g = common::serial();
    let f = fixture();
    let (mut seats, asym) = run(&f, true);
    check_against_native(&f, &asym, "asymmetric");
    // The proof of all four stages verifies.
    let v = run_all(&mut seats, |s| {
        let me = s.party.me();
        let Engine::Asymmetric(g) = &mut s.engine else { unreachable!() };
        if me == PROVER {
            g.prover_prove(&mut s.party)
        } else {
            g.notary_reveal_and_verify(&mut s.party, true)
        }
    });
    assert_eq!(v, vec![Ok(true), Ok(true)]);
    drop(seats);
    let (_, auth) = run(&f, false);
    check_against_native(&f, &auth, "authenticated");
    assert_eq!(asym.chts_shts, auth.chts_shts);
    assert_eq!(asym.sats_share, auth.sats_share);
    assert_eq!(asym.ciphertext, auth.ciphertext);
}
