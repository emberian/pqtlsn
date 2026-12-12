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
    let n = notarize(&mut engine, &mut tcp, host, &[pqtlsn_mpc::notarize::Request::new(&request, &[])], Timing::default()).unwrap();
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
    let n = notarize_resumed(&mut engine, &mut ticket, &mut connect, host, &[pqtlsn_mpc::notarize::Request::new(&request, &[])], Timing::default())
        .unwrap();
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
    let n =
        notarize(&mut session, &mut tcp, host, &[pqtlsn_mpc::notarize::Request::new(&request, std::slice::from_ref(&private))], Timing::default())
            .unwrap();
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

/// Crate versions for the batch measurement: lockfile entries of a Solana program (squads-v3's).
const CRATES: [(&str, &str); 22] = [
    ("ahash", "0.7.6"),
    ("aho-corasick", "0.7.18"),
    ("anyhow", "1.0.60"),
    ("arrayref", "0.3.6"),
    ("arrayvec", "0.7.2"),
    ("autocfg", "1.1.0"),
    ("base64", "0.12.3"),
    ("base64", "0.13.0"),
    ("bincode", "1.3.3"),
    ("bitflags", "1.3.2"),
    ("bitmaps", "2.1.0"),
    ("blake3", "1.3.1"),
    ("block-buffer", "0.10.2"),
    ("block-buffer", "0.9.0"),
    ("block-padding", "0.2.1"),
    ("borsh", "0.9.3"),
    ("borsh-derive", "0.9.3"),
    ("borsh-derive-internal", "0.9.3"),
    ("borsh-schema-derive-internal", "0.9.3"),
    ("bs58", "0.3.1"),
    ("bs58", "0.4.0"),
    ("bumpalo", "3.10.0"),
];

/// Contract section 3, the live run: one two-party session (authenticated engine, deferred
/// release, `tags+close`) of 22 GETs of `/api/v1/crates/<crate>/<version>` to crates.io, one request
/// a second, a generic User-Agent. crates.io completes no pure ML-KEM group (probe of 2026-12-12),
/// so X25519MLKEM768. Run once, by hand:
/// `cargo test --release -p pqtlsn-mpc --test live -- --ignored crates_io_batch --nocapture`.
#[test]
#[ignore = "live Internet test: run once, by hand"]
fn crates_io_batch_measurement() {
    use pqtlsn_mpc::release::Ledger;
    use pqtlsn_mpc::session::{Config, Mode, ResponseCheck, Session};
    let host = "crates.io";
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let requests: Vec<pqtlsn_mpc::notarize::Request> = CRATES
        .iter()
        .enumerate()
        .map(|(i, (c, v))| {
            let close = if i + 1 == CRATES.len() { "Connection: close\r\n" } else { "" };
            let text =
                format!("GET /api/v1/crates/{c}/{v} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: application/json\r\n{close}\r\n");
            pqtlsn_mpc::notarize::Request::new(text.as_bytes(), &[])
        })
        .collect();
    let ledger = Ledger::new(std::time::Duration::from_secs(120));
    let context = [0xc7; 32];
    ledger.open(context);
    let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    cfg.response_check = ResponseCheck::TagsAndClose;
    cfg.context = context;
    cfg.requests = requests.len() as u8;
    cfg.max_request_len = requests.iter().map(|r| r.text.len()).max().unwrap();
    let mut s = Session::unprepared(cfg, FlightPolicy::web(host, now)).unwrap();
    s.parties[0].set_deferred_prover(ledger.prover());
    s.parties[1].set_deferred_seat(ledger.seat());
    s.prepare().unwrap();
    let mut connect = || std::net::TcpStream::connect((host, 443));
    let timing = Timing { request_gap: std::time::Duration::from_secs(1), ..Timing::default() };
    let started = std::time::Instant::now();
    let r = pqtlsn_mpc::notarize::notarize_connecting(&mut s, &mut connect, host, &requests, timing);
    let elapsed = started.elapsed();
    let n = r.unwrap_or_else(|e| panic!("{e:?} {:?}\n{}", s.last_errors, s.report()));
    let methods = vec!["GET"; requests.len()];
    let each = pqtlsn_tls::http::completeness_each(&n.response_plaintext, &methods);
    let statuses: Vec<String> =
        n.response_plaintext.windows(12).filter(|w| w.starts_with(b"HTTP/1.1 ")).map(|w| String::from_utf8_lossy(&w[9..12]).into_owned()).collect();
    let sizes: Vec<usize> = n.response_records.iter().map(Vec::len).collect();
    println!("{}", s.report());
    println!("crates.io: {} request records, {} response records ({} bytes), close_notify {}, statuses {statuses:?}, answers {each:?}, over {:?}, driver {elapsed:?}", n.request_records.len(), n.response_records.len(), sizes.iter().sum::<usize>(), n.response_close_notify, n.response_over);
    println!("record sizes {sizes:?}");
    assert!(ledger.entry(&context).unwrap().commitment.is_some(), "committed");
}
