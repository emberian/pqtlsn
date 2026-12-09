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

/// Hypothesis 5. A notary listening on a socket took the prover's configuration as given: a peer
/// that has proved nothing (identities are trust-on-first-use) could ask for unsealed links, so
/// that every MPC message and the notary's released share cross the network in the clear, or for
/// a `max_request_len` of `u32::MAX`, which the notary would size its preprocessing (and build a
/// request circuit) for. Each must be refused at the hello, before any work.
#[test]
fn a_notary_refuses_an_unsealed_or_oversized_hello() {
    use pqtlsn_mpc::remote::{serve_notary, NotaryConfig, NotaryLimits};
    use std::io::{Read, Write};
    fn block(s: &mut std::net::TcpStream, b: &[u8]) {
        s.write_all(&(b.len() as u32).to_be_bytes()).unwrap();
        s.write_all(b).unwrap();
    }
    for (seal, max_len) in [(false, 256u32), (true, u32::MAX)] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let notary = std::thread::spawn(move || {
            let notary = NotaryConfig {
                policy: Box::new(|_| Some(pqtlsn_tls::flight::FlightPolicy::web("notary.test", 0))),
                engines: vec![Engine::Asymmetric, Engine::Authenticated],
                identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[3; 32])),
                limits: NotaryLimits::default(),
            };
            let (stream, _) = listener.accept().unwrap();
            serve_notary(stream, &notary, |_| {})
        });
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        let mut cfg = vec![];
        cfg.extend_from_slice(&NamedGroup::MlKem768.id().to_be_bytes());
        cfg.extend_from_slice(&CipherSuite::ChaCha20Poly1305Sha256.id().to_be_bytes());
        cfg.push(Engine::Asymmetric.id());
        cfg.extend_from_slice(&max_len.to_be_bytes());
        cfg.push(u8::from(seal));
        cfg.extend_from_slice(&[0; 32]);
        cfg.push(40);
        block(&mut s, b"pqtlsn-remote-v1");
        block(&mut s, &cfg);
        block(&mut s, &pqtlsn_crypto::mldsa::SigningKey::from_seed(&[4; 32]).public_key());
        block(&mut s, &[1; 32]);
        block(&mut s, b"notary.test");
        let mut len = [0u8; 4];
        s.read_exact(&mut len).unwrap();
        let mut verdict = vec![0; u32::from_be_bytes(len) as usize];
        s.read_exact(&mut verdict).unwrap();
        assert_ne!(verdict, b"ok", "seal {seal}, max_request_len {max_len}");
        drop(s);
        assert!(matches!(notary.join().unwrap(), Err(MpcError::Refused(_))));
    }
}

/// Hypothesis 8. A server may send `KeyUpdate` at any time after its `Finished` (RFC 8446 section
/// 4.6.3); its later records are under `SATS_1 = HKDF-Expand-Label(SATS_0, "traffic upd", "", Hl)`.
/// Anyone holding the released `SATS_0` derives `SATS_1`, so the committed records still open to
/// what the server sent. Before, every record after the update failed to open and an honest
/// session's receipt did not verify. A `KeyUpdate` that shares its record with other bytes, and
/// any post-handshake message other than `NewSessionTicket` and `KeyUpdate`, is refused.
#[test]
fn a_server_key_update_is_followed_and_nothing_else_is_skipped() {
    use pqtlsn_crypto::kdf::hkdf_expand_label;
    use pqtlsn_mpc::notarize::decrypt_response;
    use pqtlsn_tls::record::RecordKeys;
    use pqtlsn_tls::wire::{CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_HANDSHAKE};
    let suite = CipherSuite::ChaCha20Poly1305Sha256;
    let s0 = vec![0x11; 32];
    let s1 = hkdf_expand_label(suite.hash(), &s0, "traffic upd", b"", 32);
    let (k0, k1) = (RecordKeys::new(suite, &s0), RecordKeys::new(suite, &s1));
    let rec = |k: &RecordKeys, seq, ty, c: &[u8]| k.seal(seq, ty, c).unwrap().encode();
    let ticket = [4u8, 0, 0, 2, 0xaa, 0xbb];
    let update = [24u8, 0, 0, 1, 0];
    let records = vec![
        rec(&k0, 0, CONTENT_APPLICATION_DATA, b"HTTP/1.1 200 OK\r\n"),
        rec(&k0, 1, CONTENT_HANDSHAKE, &ticket),
        rec(&k0, 2, CONTENT_HANDSHAKE, &update),
        rec(&k1, 0, CONTENT_APPLICATION_DATA, b"\r\n"),
        rec(&k1, 1, CONTENT_ALERT, &[1, 0]),
    ];
    let opened = decrypt_response(suite, &s0, &records).unwrap();
    assert_eq!(opened.plaintext, b"HTTP/1.1 200 OK\r\n\r\n");
    assert!(opened.close_notify);
    // Other post-handshake messages, and a KeyUpdate sharing its record, are refused.
    let cert_request = [13u8, 0, 0, 0];
    assert!(decrypt_response(suite, &s0, &[rec(&k0, 0, CONTENT_HANDSHAKE, &cert_request)]).is_err());
    assert!(decrypt_response(suite, &s0, &[rec(&k0, 0, CONTENT_HANDSHAKE, &[&update[..], &ticket[..]].concat())]).is_err());
}

/// Hypothesis 7, measurement: one authenticated two-party session at `rho` 40 and 64
/// (`--ignored --nocapture` prints both phase tables).
#[test]
#[ignore = "measurement"]
fn rho_64_measurement() {
    for rho in [40u32, 64] {
        let _g = serial();
        let (pki, policy) = test_pki();
        let mut c = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        c.rho = rho;
        let mut session = Session::new(c, policy).unwrap();
        let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, TEMPLATE, &[private_range()]);
        r.unwrap();
        println!("rho = {rho}\n{}", session.report());
    }
}
