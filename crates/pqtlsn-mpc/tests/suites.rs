//! The remaining group and suite: pure `MLKEM768`, and the CNSA 2.0 suite's SHA-384 key schedule.

mod common;

use common::{key_schedule, server_key_exchange};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::quorum::Statement;
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};

fn handshake_and_release(engine: &mut dyn HandshakeEngine, prg: &mut Prg) {
    let (group, suite) = (engine.group(), engine.suite());
    let hl = suite.hash().out_len();
    let share = engine.client_key_share().unwrap();
    let server = server_key_exchange(group, &share, prg);
    let (hello_hash, handshake_hash) = (prg.bytes(hl), prg.bytes(hl));
    let want = key_schedule(suite, &server.shared_secret, &hello_hash, &handshake_hash);
    let hs = engine.handshake_secrets(&server.share, &hello_hash).unwrap();
    assert_eq!((hs.client, hs.server), (want.chts, want.shts));
    engine.application_keys(&handshake_hash).unwrap();
    let statement = Statement {
        group,
        suite,
        server_cert_digest: [1; 32],
        req_commit: engine.request_commitment(),
        resp_ciphertext_commit: [2; 32],
    };
    let release = engine.commit_and_release(&statement).unwrap();
    assert_eq!(release.server_application_traffic_secret, want.sats);
}

#[test]
fn mlkem768_pure_post_quantum_handshake() {
    let mut cfg = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.max_request_len = 0;
    let mut session = Session::new(cfg).unwrap();
    handshake_and_release(&mut session, &mut Prg::from_os());
    println!("{}", session.report());
}

#[test]
fn sha384_key_schedule_for_the_cnsa_suite() {
    let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::Aes256GcmSha384, Mode::TwoParty);
    let mut session = Session::new(cfg).unwrap();
    handshake_and_release(&mut session, &mut Prg::from_os());
    println!("{}", session.report());
    // Record encryption under AES-256-GCM is not available inside the MPC.
    assert!(matches!(session.encrypt_request(b"GET / HTTP/1.1\r\n\r\n", &[]), Err(MpcError::Protocol(_))));
}

/// The clear engine drives the same seam for every group and suite, including records.
#[test]
fn clear_engine_matches_the_server_for_all_groups_and_suites() {
    let mut prg = Prg::from_os();
    for group in [NamedGroup::MlKem768, NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
        for suite in [CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes256GcmSha384] {
            let mut engine = ClearEngine::new(group, suite);
            let hl = suite.hash().out_len();
            let share = engine.client_key_share().unwrap();
            let server = server_key_exchange(group, &share, &mut prg);
            let (h1, h2) = (prg.bytes(hl), prg.bytes(hl));
            let want = key_schedule(suite, &server.shared_secret, &h1, &h2);
            let hs = engine.handshake_secrets(&server.share, &h1).unwrap();
            assert_eq!((hs.client, hs.server), (want.chts.clone(), want.shts.clone()));
            engine.application_keys(&h2).unwrap();
            let record = engine.encrypt_request(b"GET / HTTP/1.1\r\n\r\n", &[]).unwrap();
            let nonce = pqtlsn_crypto::tls13::record_nonce(&want.client_iv, 0);
            let inner = pqtlsn_crypto::aead::open(suite.aead(), &want.client_key, &nonce, &record[..5], &record[5..]).unwrap();
            assert_eq!(&inner[..inner.len() - 1], b"GET / HTTP/1.1\r\n\r\n");
            let statement = Statement { group, suite, server_cert_digest: [0; 32], req_commit: engine.request_commitment(), resp_ciphertext_commit: [0; 32] };
            assert_eq!(engine.commit_and_release(&statement).unwrap().server_application_traffic_secret, want.sats);
        }
    }
}
