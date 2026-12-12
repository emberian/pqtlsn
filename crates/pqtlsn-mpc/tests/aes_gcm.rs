//! `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384` with the request encrypted inside the
//! computation ([`pqtlsn_mpc::aesgcm`]), end to end against the offline test server, under both
//! engines and in a quorum.
//!
//! What each run shows: the server, holding only its own client-write key, authenticates and
//! decrypts the record the parties produced (so the in-circuit GHASH tag is right and the
//! counter blocks follow RFC 8446 §5.3 and SP 800-38D); the bearer value the prover marked
//! private reaches the server, while the template every seat checked and signed carries zeros
//! there; the released `SATS_0` decrypts the response.

use pqtlsn_test_support as common;

use common::server::{ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::notarize::decrypt_response;
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};
use pqtlsn_tls::request::{check_templates, decode_template};

const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-aes-0123456789abcdefghijklmnopqrstuv\r\nConnection: close\r\n\r\n";

fn bearer() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn run(group: NamedGroup, suite: CipherSuite, mode: Mode, engine: Engine) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = Config::new(group, suite, mode);
    cfg.engine = engine;
    cfg.max_request_len = REQUEST.len();
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer()]);
    let n = r.unwrap_or_else(|e| panic!("{suite:?} {engine:?} {mode:?}: {e}"));
    // The server opened the MPC's record with its own key: ciphertext, tag and nonce are right,
    // and it saw the private value.
    assert_eq!(seen.request, REQUEST);
    assert!(seen.client_finished_ok);
    assert_eq!(n.response_plaintext, RESPONSE);
    assert_eq!(decrypt_response(suite, &seen.sats, &n.response_records, pqtlsn_wire::table::Check::Off, false).unwrap().plaintext, RESPONSE);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    // What the seats checked and signed: the template, zeros in the hole.
    let (template, holes) = decode_template(&n.request_template).unwrap();
    assert_eq!(holes, vec![bearer()]);
    assert!(template[bearer()].iter().all(|b| *b == 0));
    assert!(!n.request_template.windows(10).any(|w| w == &REQUEST[bearer()][..10]));
    assert_eq!(check_templates(&n.request_template, "notary.test").unwrap().2, n.statement.request_template);
    assert_eq!(n.statement.suite, suite);
    println!("{suite:?} {engine:?} {mode:?}\n{}", session.report());
}

#[test]
fn aes128_gcm_request_authenticated() {
    run(NamedGroup::MlKem768, CipherSuite::Aes128GcmSha256, Mode::TwoParty, Engine::Authenticated);
}

#[test]
fn aes256_gcm_request_authenticated() {
    run(NamedGroup::MlKem1024, CipherSuite::Aes256GcmSha384, Mode::TwoParty, Engine::Authenticated);
}

#[test]
fn aes128_gcm_request_asymmetric() {
    run(NamedGroup::MlKem768, CipherSuite::Aes128GcmSha256, Mode::TwoParty, Engine::Asymmetric);
}

#[test]
fn aes256_gcm_request_asymmetric() {
    run(NamedGroup::MlKem1024, CipherSuite::Aes256GcmSha384, Mode::TwoParty, Engine::Asymmetric);
}

#[test]
fn aes128_gcm_request_hybrid_group() {
    run(NamedGroup::X25519MlKem768, CipherSuite::Aes128GcmSha256, Mode::TwoParty, Engine::Authenticated);
}

/// `X25519MLKEM768` with the SHA-384 key schedule: the X25519 sum and the ML-KEM key enter one
/// SHA-384 `HKDF-Extract`.
#[test]
fn aes256_gcm_request_hybrid_group() {
    run(NamedGroup::X25519MlKem768, CipherSuite::Aes256GcmSha384, Mode::TwoParty, Engine::Authenticated);
}

#[test]
fn aes256_gcm_request_hybrid_group_asymmetric() {
    run(NamedGroup::X25519MlKem768, CipherSuite::Aes256GcmSha384, Mode::TwoParty, Engine::Asymmetric);
}

/// Three parties (two seats, both needed): every seat garbles the AES and GHASH stages.
#[test]
fn aes256_gcm_request_two_of_two_quorum() {
    run(NamedGroup::MlKem768, CipherSuite::Aes256GcmSha384, Mode::Quorum { seats: 2, threshold: 2 }, Engine::Authenticated);
}

/// The key-update split under AES-128-GCM, in a 2-of-2 quorum with seat 2 holding the server
/// connection (the split is refused with one notary): the header block through the bearer line
/// and the `KeyUpdate` are AES-GCM records made inside the computation under `CATS_0`'s key; the
/// rest is sealed by the seats under the opened `CATS_1` (`pqtlsn_mpc::keyupdate`). The server
/// follows the update and reads the whole request.
#[test]
fn aes128_gcm_key_update_split() {
    use pqtlsn_mpc::keyupdate::RequestSplit;
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = Config::new(NamedGroup::MlKem768, CipherSuite::Aes128GcmSha256, Mode::Quorum { seats: 2, threshold: 2 });
    cfg.max_request_len = REQUEST.len();
    cfg.request_split = RequestSplit::KeyUpdate { ask_server: false };
    cfg.wire_seat = Some(2);
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, seen) = common::run_relayed(&mut session, 2, pki, ServerFault::None, common::server::Shape::Fixed, REQUEST, &[bearer()]);
    let n = r.unwrap();
    assert_eq!(seen.client_updates, 1);
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.request_records.len(), 3, "header block, KeyUpdate, tail");
    assert_eq!(n.response_plaintext, RESPONSE);
    println!("AES-128-GCM key-update split\n{}", session.report());
}

// ---------------------------------------------------------------------------------------------
// The real AES stages through both engines and natively, on identical inputs.
// ---------------------------------------------------------------------------------------------

use pqtlsn_crypto::rng::Prg;
use pqtlsn_mpc::circuit::Builder;
use pqtlsn_mpc::garble::{Stage, StageResult};
use pqtlsn_mpc::gtp::{Gtp, PROVER};
use pqtlsn_mpc::party::{all_ok, local_parties, run_all, AsParty, Party};
use pqtlsn_tls::request::ByteClass;

struct Seat {
    party: Party,
    gtp: Option<Gtp>,
}

impl AsParty for Seat {
    fn party(&mut self) -> &mut Party {
        &mut self.party
    }
}

impl Seat {
    fn run(&mut self, stage: &Stage, inputs: &[u8]) -> pqtlsn_mpc::error::Result<StageResult> {
        match &mut self.gtp {
            None => self.party.run_stage(stage, inputs),
            Some(g) => g.run_stage(&mut self.party, stage, inputs),
        }
    }
}

fn to_bits(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)).collect()
}

fn from_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

/// The prover's key and IV enter as its inputs and are kept, standing in for the application
/// stage; then the record's two stages. Returns the opened ciphertext and tag, as both parties
/// saw them.
fn record_through(asymmetric: bool, suite: CipherSuite, key: &[u8], iv: &[u8], seq: u64) -> (Vec<u8>, Vec<u8>) {
    let cfg = Config::new(NamedGroup::MlKem768, suite, Mode::TwoParty);
    let (parties, _) = local_parties(2);
    let mut seats: Vec<Seat> = parties
        .into_iter()
        .map(|mut party| {
            party.triple_batch = 1 << 20;
            // The prover garbles with point-and-permute on the lowest bit of its offset, as
            // `Session` sets it up.
            if asymmetric && party.me() == PROVER {
                party.pre.delta |= 1;
            }
            Seat { party, gtp: asymmetric.then(Gtp::new) }
        })
        .collect();
    all_ok(run_all(&mut seats, |s| s.party.setup_ot())).unwrap();
    let mut inner = REQUEST.to_vec();
    inner.push(0x17);
    let mut classes = vec![ByteClass::Public; inner.len()];
    classes[bearer()].fill(ByteClass::Printable);
    let private: Vec<u8> = inner.iter().zip(&classes).filter(|(_, c)| c.is_private()).flat_map(|(b, _)| to_bits(&[*b])).collect();
    let key_iv: Vec<u8> = [to_bits(key), to_bits(iv)].concat();
    let outs = all_ok(run_all(&mut seats, |s| {
        let me = s.party.me();
        let mut b = Builder::new();
        let bits = b.inputs(PROVER, key_iv.len());
        let load = Stage { id: [7; 32], circuit: b.finish(), carried: vec![], outputs: vec![], keep: bits };
        let held = s.run(&load, if me == PROVER { &key_iv } else { &[] })?;
        let rq = pqtlsn_mpc::aesgcm::request_stage(&cfg, &held.kept, seq, &inner, &classes);
        let q = s.run(&rq, if me == PROVER { &private } else { &[] })?;
        let ct = from_bits(q.outputs[0].as_ref().expect("ciphertext"));
        assert_eq!(q.outputs[1].as_deref(), Some(&[1u8][..]), "the private bytes are printable");
        let aad = pqtlsn_crypto::tls13::record_aad(ct.len() + 16);
        let t = s.run(&pqtlsn_mpc::aesgcm::tag_stage(&cfg, &q.kept, seq, &aad, &ct), &[])?;
        Ok((ct, from_bits(t.outputs[0].as_ref().expect("tag"))))
    }))
    .unwrap();
    assert_eq!(outs[0], outs[1], "both parties open the same record");
    if asymmetric {
        // The notary signs only after the QuickSilver proof of every stage verifies.
        let v = run_all(&mut seats, |s| {
            let me = s.party.me();
            let g = s.gtp.as_mut().unwrap();
            if me == PROVER {
                g.prover_prove(&mut s.party)
            } else {
                g.notary_reveal_and_verify(&mut s.party, true)
            }
        });
        assert_eq!(v, vec![Ok(true), Ok(true)]);
    }
    outs[0].clone()
}

/// Differential on the real record stages: the authenticated engine, the asymmetric engine (with
/// its proof) and `pqtlsn_crypto::aead::seal` agree on the record for the same key, IV and private
/// bytes, under both AES suites and a sequence number other than 0.
#[test]
fn aes_stages_agree_across_engines_and_native() {
    let _g = serial();
    let mut prg = Prg::from_os();
    for (suite, seq) in [(CipherSuite::Aes128GcmSha256, 0u64), (CipherSuite::Aes256GcmSha384, 3)] {
        let key = prg.bytes(suite.aead().key_len());
        let iv = prg.bytes(12);
        let auth = record_through(false, suite, &key, &iv, seq);
        let asym = record_through(true, suite, &key, &iv, seq);
        assert_eq!(auth, asym, "{suite:?}: the engines agree");
        let mut inner = REQUEST.to_vec();
        inner.push(0x17);
        let aad = pqtlsn_crypto::tls13::record_aad(inner.len() + 16);
        let nonce = pqtlsn_crypto::tls13::record_nonce(&iv.clone().try_into().unwrap(), seq);
        let sealed = pqtlsn_crypto::aead::seal(suite.aead(), &key, &nonce, &aad, &inner);
        assert_eq!([auth.0, auth.1].concat(), sealed, "{suite:?}: the record is AES-GCM under the key");
    }
}
