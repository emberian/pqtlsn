//! Live servers through the notarization driver with one ordinary client behind the engine seam
//! (`ClearEngine`): the same hello checks, flight delimiting and verification, record layer and
//! response decryption the multi-party engines use. Ignored by default (network):
//! `cargo test -p pqtlsn-mpc --test live -- --ignored`.

use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::notarize::{notarize, notarize_resumed, Timing};
use pqtlsn_tls::flight::FlightPolicy;
use pqtlsn_tls::http::{build_get_request, completeness, Completeness};

fn live_get(host: &str, group: NamedGroup) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut engine = ClearEngine::new(group, CipherSuite::ChaCha20Poly1305Sha256, FlightPolicy::web(host, now));
    let request = build_get_request(host, "/", &[]).unwrap();
    let mut tcp = std::net::TcpStream::connect((host, 443)).unwrap();
    let n = notarize(&mut engine, &mut tcp, host, &request, &[], Timing::default()).unwrap();
    assert!(!n.flight.certificate_chain.is_empty());
    assert!(
        n.response_plaintext.starts_with(b"HTTP/1.1 "),
        "{}",
        String::from_utf8_lossy(&n.response_plaintext[..64.min(n.response_plaintext.len())])
    );
    let c = completeness(&n.response_plaintext, "GET").unwrap();
    println!(
        "{host} {}: {} flight records, {} response records, {} bytes, close_notify {}, {c:?}",
        group.name(),
        n.flight_records.len(),
        n.response_records.len(),
        n.response_plaintext.len(),
        n.response_close_notify
    );
    assert!(c == Completeness::Complete || (c == Completeness::CloseDelimited && n.response_close_notify));
}

#[test]
#[ignore = "live Internet test"]
fn live_google_pure_mlkem1024() {
    live_get("www.google.com", NamedGroup::MlKem1024);
}

#[test]
#[ignore = "live Internet test"]
fn live_cloudflare_hybrid_x25519mlkem768() {
    live_get("pq.cloudflareresearch.com", NamedGroup::X25519MlKem768);
}

/// The clear reference of the resumption engine against a live server: a full handshake that
/// yields a ticket, then a `psk_dhe_ke` resumption of it from this address.
fn live_resumed_get(host: &str, group: NamedGroup) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut engine = ClearEngine::new(group, CipherSuite::ChaCha20Poly1305Sha256, FlightPolicy::web(host, now)).resuming();
    let request = build_get_request(host, "/", &[]).unwrap();
    let mut ticket = std::net::TcpStream::connect((host, 443)).unwrap();
    let mut connect = || std::net::TcpStream::connect((host, 443));
    let n = notarize_resumed(&mut engine, &mut ticket, &mut connect, host, &request, &[], Timing::default()).unwrap();
    assert!(!n.flight.certificate_chain.is_empty(), "the chain of the ticket connection");
    assert!(n.response_plaintext.starts_with(b"HTTP/1.1 "));
    println!("{host} {} resumed: {} response records, {} bytes", group.name(), n.response_records.len(), n.response_plaintext.len());
}

#[test]
#[ignore = "network"]
fn live_resumed_google_pure_mlkem1024() {
    live_resumed_get("www.google.com", NamedGroup::MlKem1024);
}

#[test]
#[ignore = "network"]
fn live_resumed_cloudflare_hybrid_x25519mlkem768() {
    live_resumed_get("pq.cloudflareresearch.com", NamedGroup::X25519MlKem768);
}

/// A server that will not negotiate ChaCha20 (an AWS FIPS endpoint: `X25519MLKEM768` with AES-GCM
/// only, as `pqtlsn probe` showed on 2026-12-09), notarized with the request encrypted inside the
/// computation under each AES suite and each two-party engine. The response is the service's
/// 404 for `GET /`, which exercises every phase.
fn live_aes_only_mpc(suite: CipherSuite, engine: pqtlsn_mpc::session::Engine) {
    use pqtlsn_mpc::session::{Config, Mode, Session};
    let host = "kms-fips.us-east-1.amazonaws.com";
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let request = build_get_request(host, "/", &[("Authorization".into(), "Bearer not-a-real-credential".into())]).unwrap();
    let start = request.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let private = start..start + "not-a-real-credential".len();
    let mut cfg = Config::new(NamedGroup::X25519MlKem768, suite, Mode::TwoParty);
    cfg.engine = engine;
    cfg.max_request_len = request.len();
    let mut session = Session::new(cfg, FlightPolicy::web(host, now)).unwrap();
    let mut tcp = std::net::TcpStream::connect((host, 443)).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
    let n = notarize(&mut session, &mut tcp, host, &request, std::slice::from_ref(&private), Timing::default()).unwrap();
    assert_eq!(n.statement.suite, suite);
    assert!(n.response_plaintext.starts_with(b"HTTP/1.1 "));
    println!(
        "{host} {suite:?} {engine:?}: {}\n{}",
        String::from_utf8_lossy(n.response_plaintext.split(|b| *b == b'\r').next().unwrap()),
        session.report()
    );
}

#[test]
#[ignore = "live Internet test"]
fn live_aes128_only_server_authenticated() {
    live_aes_only_mpc(CipherSuite::Aes128GcmSha256, pqtlsn_mpc::session::Engine::Authenticated);
}

#[test]
#[ignore = "live Internet test"]
fn live_aes256_only_server_asymmetric() {
    live_aes_only_mpc(CipherSuite::Aes256GcmSha384, pqtlsn_mpc::session::Engine::Asymmetric);
}
