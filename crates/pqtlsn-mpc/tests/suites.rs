//! The remaining group and suite: pure `MLKEM768`, the CNSA 2.0 suite's SHA-384 key schedule,
//! and the clear engine on every combination.

mod common;

use common::server::{self, ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki, HOST};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::notarize::decrypt_response;
use pqtlsn_mpc::quorum::Statement;
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};
use pqtlsn_tls::client::{build_client_hello_with_suites, read_record, write_plain_record};
use pqtlsn_tls::wire::CONTENT_HANDSHAKE;
use pqtlsn_tls::{CipherSuite as TlsSuite, NamedGroup as TlsGroup};

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n";

#[test]
fn mlkem768_pure_post_quantum_session() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.max_request_len = REQUEST.len();
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[]);
    assert_eq!(r.unwrap().response_plaintext, RESPONSE);
    assert_eq!(seen.request, REQUEST);
    println!("{}", session.report());
}

/// SHA-384 handshake and release against the test server. Record encryption under AES-256-GCM
/// is not available inside the MPC, so no request is sent.
#[test]
fn sha384_key_schedule_for_the_cnsa_suite() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let group = NamedGroup::MlKem1024;
    let cfg = Config::new(group, CipherSuite::Aes256GcmSha384, Mode::TwoParty);
    let mut session = Session::new(cfg, policy).unwrap();
    let (port, srv) = server::serve(pki, group, cfg.suite, ServerFault::None);
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let share = session.client_key_share().unwrap();
    let mut prg = Prg::from_os();
    let sid = prg.seed();
    let ch = build_client_hello_with_suites(HOST, TlsGroup::from_mpc(group), &share, &prg.seed(), &sid, &[b"http/1.1".to_vec()], &[TlsSuite::from_mpc(cfg.suite).code()]).unwrap();
    write_plain_record(&mut stream, CONTENT_HANDSHAKE, &ch).unwrap();
    let sh = read_record(&mut stream).unwrap().payload;
    session.handshake(&ch, &sh).unwrap();
    let flight: Vec<Vec<u8>> = (0..3).map(|_| read_record(&mut stream).unwrap().encode()).collect();
    let outcome = session.server_flight(&flight).unwrap();
    session.application_keys().unwrap();
    assert!(matches!(session.encrypt_request(REQUEST, &[]), Err(MpcError::Protocol(_))));
    let resp = session.response(&[]).unwrap();
    let st = Statement { group, suite: cfg.suite, server_cert_digest: outcome.server_cert_digest, req_commit: session.request_commitment(), resp_ciphertext_commit: resp };
    let release = session.commit_and_release(&st).unwrap();
    drop(stream);
    let seen = srv.join().unwrap();
    assert_eq!(release.server_application_traffic_secret, seen.sats);
    println!("{}", session.report());
}

/// The clear engine drives the same seam for every group and suite, including records.
#[test]
fn clear_engine_matches_the_server_for_all_groups_and_suites() {
    for group in [NamedGroup::MlKem768, NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
        for suite in [CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes256GcmSha384] {
            let (pki, policy) = test_pki();
            let mut engine = ClearEngine::new(group, suite, policy);
            let (r, seen) = run_against_test_server(&mut engine, pki, ServerFault::None, REQUEST, &[]);
            let n = r.unwrap_or_else(|e| panic!("{group:?} {suite:?}: {e}"));
            assert_eq!(seen.request, REQUEST);
            assert!(seen.client_finished_ok);
            assert_eq!(n.response_plaintext, RESPONSE);
            assert_eq!(decrypt_response(TlsSuite::from_mpc(suite), &seen.sats, &n.response_records).unwrap(), RESPONSE);
        }
    }
}
