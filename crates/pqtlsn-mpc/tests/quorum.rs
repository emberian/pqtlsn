//! Mode B: the prover and a `(t, N)` quorum of notary seats, end to end over a socket, with the
//! release of the server traffic secret deferred until a quorum has signed the statement.

mod common;

use common::server::{ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::quorum::verify_release;
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};

const REQUEST: &[u8] =
    b"POST /v1/messages HTTP/1.1\r\nHost: notary.test\r\nx-api-key: sk-quorum-SECRETSECRETSECRET\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

fn key_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(11).position(|w| w == b"x-api-key: ").unwrap() + 11;
    start..start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap()
}

#[test]
fn two_of_three_quorum_with_deferred_decryption() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 3, threshold: 2 });
    let mut session = Session::new(cfg, policy).unwrap();
    // One seat releases a share that breaks its commitment: two good shares remain.
    session.parties[3].party.inject_fault(Fault::WrongShareRelease);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.rejected_seats, vec![2]);
    assert_eq!(n.release.signatures.len(), 3);
    verify_release(&session.seat_keys(), 2, &n.release).unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    // Anti-reroll: the session attests exactly one response.
    let mut other = n.statement.clone();
    other.resp_ciphertext_commit = [0xee; 32];
    assert!(matches!(session.commit_and_release(&other), Err(MpcError::Refused(_))));
    println!("{}", session.report());
}

/// The hybrid group with three parties: the X25519 leg runs the multi-party ECtF.
#[test]
fn hybrid_group_with_two_seats() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 2, threshold: 2 });
    // Inside the request grammar every seat checks (`pqtlsn_tls::request`): a public request line,
    // `Connection: close`, the hidden bytes in a header value.
    let request = b"GET / HTTP/1.1\r\nHost: notary.test\r\nX-Token: secret\r\nConnection: close\r\n\r\n";
    cfg.max_request_len = request.len();
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, request, &[44..50]);
    let n = r.unwrap();
    assert_eq!(seen.request, request);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    println!("{}", session.report());
}
