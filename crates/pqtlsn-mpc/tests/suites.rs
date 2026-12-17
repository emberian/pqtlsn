//! The remaining group and suite: pure `MLKEM768`, the CNSA 2.0 suite's SHA-384 key schedule,
//! and the clear engine on every combination.

use pqtlsn_test_support as common;

use common::server::{self, ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki, HOST};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::notarize::decrypt_response;
use pqtlsn_mpc::quorum::Statement;
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};
use pqtlsn_tls::flight::{build_client_hello, FlightReader};
use pqtlsn_tls::record::{read_record, write_plain_record};
use pqtlsn_tls::wire::CONTENT_HANDSHAKE;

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

/// SHA-384 handshake and release against the test server, driven step by step with no request
/// (requests under the AES suites are `tests/aes_gcm.rs`).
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
    let ch = build_client_hello(HOST, group, &share, &prg.seed(), &sid, &[b"http/1.1".to_vec()], &[cfg.suite]).unwrap();
    write_plain_record(&mut stream, CONTENT_HANDSHAKE, &ch).unwrap();
    let sh = read_record(&mut stream).unwrap().payload;
    let secrets = session.handshake(&ch, &sh).unwrap();
    let mut reader = FlightReader::new(cfg.suite, &secrets.server);
    let mut flight = Vec::new();
    while !reader.finished() {
        let r = read_record(&mut stream).unwrap();
        reader.push_record(&r).unwrap();
        flight.push(r.encode());
    }
    let outcome = session.server_flight(&flight).unwrap();
    let commitments = session.application_keys().unwrap();
    let resp = session.response(&[]).unwrap();
    let st = Statement {
        group,
        suite: cfg.suite,
        time_unix: pqtlsn_mpc::quorum::unix_now(),
        server_name: HOST.into(),
        server_key: outcome.server_key,
        req_commit: session.request_commitment(),
        sats_commitment: commitments.sats,
        cats_commitment: commitments.cats,
        seat_keys: HandshakeEngine::seat_keys(&session),
        request_template: [0; 32],
        context: [0; 32],
        part: pqtlsn_mpc::quorum::Part::Shared {
            hello_hash: outcome.hello_hash.clone(),
            handshake_hash: outcome.handshake_hash.clone(),
            server_handshake_traffic_secret: secrets.server.clone(),
            release: pqtlsn_wire::statement::Release::Relayed { resp_commit: resp },
        },
    };
    assert_eq!(outcome.hello_hash.len(), 48);
    let release = session.commit_and_release(&st).unwrap();
    drop(stream);
    let seen = srv.join().unwrap();
    assert_eq!(release.server_application_traffic_secret, seen.sats);
    assert_eq!(pqtlsn_mpc::quorum::sats_commitment(&seen.sats), commitments.sats);
    assert_eq!(release.client_application_traffic_secret, seen.cats);
    assert_eq!(pqtlsn_mpc::quorum::cats_commitment(&seen.cats), commitments.cats);
    println!("{}", session.report());
}

/// The clear engine drives the same seam for every group and suite, including records.
#[test]
fn clear_engine_matches_the_server_for_all_groups_and_suites() {
    for group in [NamedGroup::MlKem768, NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
        for suite in [CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes128GcmSha256, CipherSuite::Aes256GcmSha384] {
            let (pki, policy) = test_pki();
            let mut engine = ClearEngine::new(group, suite, policy);
            let (r, seen) = run_against_test_server(&mut engine, pki, ServerFault::None, REQUEST, &[]);
            let n = r.unwrap_or_else(|e| panic!("{group:?} {suite:?}: {e}"));
            assert_eq!(seen.request, REQUEST);
            assert!(seen.client_finished_ok);
            assert_eq!(n.response_plaintext, RESPONSE);
            assert_eq!(decrypt_response(suite, &seen.sats, &n.response_records, pqtlsn_wire::table::Check::Off, false).unwrap().plaintext, RESPONSE);
            assert!(n.response_close_notify);
        }
    }
}
