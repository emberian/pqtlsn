//! Attacks on the whole notary, each run end to end against a TLS 1.3 server over a real socket;
//! each test asserts that its attack is refused.

use pqtlsn_test_support as common;

use common::server::ServerFault;
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};
use pqtlsn_wire::table::Check;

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

/// The statement carries the digest of the request template every party checked (a chain over
/// the ciphertext alone would not say what was asked), the template travels with the result, and
/// the application context set before key generation is signed, so a layer above can fix it
/// before the session.
#[test]
fn the_statement_names_the_request_template_and_the_context() {
    use pqtlsn_mpc::quorum::SignedMessage;
    use pqtlsn_tls::request::{check_templates, ByteClass};
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut c = cfg(Engine::Asymmetric);
    c.context = [0x3c; 32];
    let mut session = Session::new(c, policy).unwrap();
    let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, TEMPLATE, &[private_range()]);
    let n = r.unwrap();
    let signed = SignedMessage::parse(&n.release.signed_message).unwrap().statement;
    assert_eq!(signed.context, [0x3c; 32]);
    let (_, checked, digest) = check_templates(&n.request_template, "notary.test").unwrap();
    let checked = &checked[0];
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
/// request circuit) for. Each must be refused at the hello, before any work, with a verdict the
/// prover reads and reports (not a reset).
#[test]
fn a_notary_refuses_an_unsealed_or_oversized_hello() {
    use pqtlsn_mpc::remote::{connect_prover, serve_notary, NotaryConfig, NotaryLimits};
    let (_, policy) = test_pki();
    for (seal, max_len, why) in [
        (false, 256, "the notary does not run unsealed links"),
        (true, u32::MAX as usize, "the notary preprocesses fewer request bytes than the prover asked for"),
    ] {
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
            serve_notary(stream, &notary, |_| {}).err()
        });
        let mut c = cfg(Engine::Asymmetric);
        c.seal_links = seal;
        c.max_request_len = max_len;
        let prover = connect_prover(c, policy.clone(), std::net::TcpStream::connect(addr).unwrap()).err();
        assert_eq!(prover, Some(MpcError::Refused(why)), "seal {seal}, max_request_len {max_len}");
        assert_eq!(notary.join().unwrap(), Some(MpcError::Refused(why)));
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
    for check in [Check::Off, Check::Tags] {
        let opened = decrypt_response(suite, &s0, &records, check, false).unwrap();
        assert_eq!(opened.plaintext, b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(opened.close_notify);
        // Other post-handshake messages, and a KeyUpdate sharing its record, are refused.
        let cert_request = [13u8, 0, 0, 0];
        assert!(decrypt_response(suite, &s0, &[rec(&k0, 0, CONTENT_HANDSHAKE, &cert_request)], check, false).is_err());
        assert!(decrypt_response(suite, &s0, &[rec(&k0, 0, CONTENT_HANDSHAKE, &[&update[..], &ticket[..]].concat())], check, false).is_err());
    }
}

/// Under the response check a receipt follows a server `KeyUpdate` by the commit rule
/// (`pqtlsn_wire::check`), as the check and the chain's `Open` do, never by handshake framing: a
/// `KeyUpdate` after a ticket in one record, or split across two records, is framed but not
/// followed, so reading stops at the record after it; a lone 27-byte `KeyUpdate` record that
/// framing reads as the tail of a ticket split across records is followed, and what the server
/// sealed under the next key opens. The control is the same streams without the check (RFC 8446
/// framing), which reads each of them the other way.
#[test]
fn a_checked_receipt_follows_key_updates_by_the_commit_rule_alone() {
    use pqtlsn_crypto::kdf::hkdf_expand_label;
    use pqtlsn_mpc::notarize::{open_response, Stopped};
    use pqtlsn_tls::record::RecordKeys;
    use pqtlsn_tls::wire::{CONTENT_APPLICATION_DATA as DATA, CONTENT_HANDSHAKE as HS};
    let suite = CipherSuite::ChaCha20Poly1305Sha256;
    let s0 = vec![0x22; 32];
    let s1 = hkdf_expand_label(suite.hash(), &s0, "traffic upd", b"", 32);
    let (k0, k1) = (RecordKeys::new(suite, &s0), RecordKeys::new(suite, &s1));
    let rec = |k: &RecordKeys, seq, ty, c: &[u8]| k.seal(seq, ty, c).unwrap().encode();
    let update = [24u8, 0, 0, 1, 0];
    let stopped_at = |r: Result<_, Stopped>| r.err().map(|s| s.record);
    // A ticket then a KeyUpdate in one record: framing follows, the rule does not.
    let shared = |next: &RecordKeys, seq| vec![rec(&k0, 0, HS, &[&[4u8, 0, 0, 1, 7][..], &update[..]].concat()), rec(next, seq, DATA, b"after")];
    assert_eq!(open_response(suite, &s0, &shared(&k1, 0), Check::Off, false).unwrap().plaintext, b"after");
    assert_eq!(stopped_at(open_response(suite, &s0, &shared(&k1, 0), Check::Tags, false)), Some(1), "sealed under the next key: its tag fails");
    assert_eq!(stopped_at(open_response(suite, &s0, &shared(&k0, 1), Check::Tags, false)), Some(1), "sealed under the old key: STALE_KEY");
    // A KeyUpdate split across two records: framing follows, the rule does not.
    let split = vec![rec(&k0, 0, HS, &update[..2]), rec(&k0, 1, HS, &update[2..]), rec(&k1, 0, DATA, b"after")];
    assert_eq!(open_response(suite, &s0, &split, Check::Off, false).unwrap().plaintext, b"after");
    assert_eq!(stopped_at(open_response(suite, &s0, &split, Check::Tags, false)), Some(2));
    // A ticket whose header claims five body bytes, its body split so that the second record is
    // exactly a lone KeyUpdate's inner plaintext: framing reads it as the ticket's tail and keeps
    // the key; the rule follows it.
    let hidden = |next: &RecordKeys, seq| vec![rec(&k0, 0, HS, &[4u8, 0, 0, 5]), rec(&k0, 1, HS, &update), rec(next, seq, DATA, b"after")];
    assert_eq!(open_response(suite, &s0, &hidden(&k1, 0), Check::Tags, false).unwrap().plaintext, b"after");
    assert_eq!(stopped_at(open_response(suite, &s0, &hidden(&k1, 0), Check::Off, false)), Some(2), "framing: under the old key the tag fails");
    assert_eq!(open_response(suite, &s0, &hidden(&k0, 2), Check::Off, false).unwrap().plaintext, b"after");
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
