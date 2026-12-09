//! Attacks on the whole notary, each run end to end against a TLS 1.3 server over a real socket.
//!
//! Every test here was first written as the attack succeeding against the tree before its fix
//! (see `PQTLSN_OPUS_MALICE_PASS.md` for the output of those runs); each now asserts that the
//! attack is refused.

mod common;

use common::server::ServerFault;
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};

/// What the seats are shown: a bearer token hidden behind 40 private bytes.
const TEMPLATE: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer 0123456789012345678901234567890123456789\r\nConnection: close\r\n\r\n";

/// What the prover actually encrypts: the same length, with the private value ending the header,
/// adding a second `Host` and a header of its own, and padding out the rest of the hole.
fn injected() -> Vec<u8> {
    let hole = private_range();
    let mut v = TEMPLATE.to_vec();
    let payload = b"x\r\nHost: evil.test\r\nX-Pwned: 1\r\nY: ";
    let mut fill = payload.to_vec();
    fill.resize(hole.len(), b'z');
    v[hole].copy_from_slice(&fill);
    v
}

fn private_range() -> std::ops::Range<usize> {
    let start = TEMPLATE.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    start..start + 40
}

fn cfg(engine: Engine) -> Config {
    let mut c = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    c.engine = engine;
    c
}

/// Hypothesis 1. Bytes flagged private are the prover's raw inputs to the request stage, and the
/// seats see zeros there. Unless the computation constrains them, a "redacted header value" can
/// carry CR LF and so a header (here a second `Host`), a different body or a second request, that
/// no seat ever sees and that the server acts on.
fn crlf_in_a_private_value(engine: Engine) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::new(cfg(engine), policy).unwrap();
    let request = injected();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, &request, &[private_range()]);
    // The server never received the injected request ...
    assert!(!seen.request.windows(9).any(|w| w == b"evil.test"), "the server saw the injected header");
    // ... because every seat refused to encrypt it.
    assert_eq!(r.unwrap_err(), MpcError::Refused("a private request byte is outside its byte class"));
    assert!(session.parties[1..].iter().all(|p| p.signed_statement().is_none()));
}

#[test]
fn crlf_in_a_private_value_is_refused_authenticated() {
    crlf_in_a_private_value(Engine::Authenticated);
}

#[test]
fn crlf_in_a_private_value_is_refused_asymmetric() {
    crlf_in_a_private_value(Engine::Asymmetric);
}

/// Hypotheses 2 and 3. Before, the statement named the request only by a chain over its
/// ciphertext (no one without the client key could tell what was asked) and carried nothing a
/// layer above could have fixed before the session. Now it carries the digest of the template
/// every party checked, the template travels with the result, and the application context set
/// before key generation is signed.
#[test]
fn the_statement_names_the_request_template_and_the_context() {
    use pqtlsn_mpc::quorum::SignedMessage;
    use pqtlsn_tls::request::{check_template, ByteClass};
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut c = cfg(Engine::Asymmetric);
    c.context = [0x3c; 32];
    let mut session = Session::new(c, policy).unwrap();
    let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, TEMPLATE, &[private_range()]);
    let n = r.unwrap();
    let signed = SignedMessage::parse(&n.release.signed_message).unwrap().statement;
    assert_eq!(signed.context, [0x3c; 32]);
    let (checked, digest) = check_template(&n.request_template, "notary.test").unwrap();
    assert_eq!(signed.request_template, digest);
    // The template shows the request with the token's bytes as a printable-ASCII hole.
    assert_eq!(checked.target, "/v1/models");
    assert!(checked.classes[private_range()].iter().all(|k| *k == ByteClass::Printable));
    assert!(!n.request_template.windows(10).any(|w| w == &TEMPLATE[private_range()][..10]));
}
