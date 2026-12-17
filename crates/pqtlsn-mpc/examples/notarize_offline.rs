//! Notarize one HTTPS GET with a prover and one notary against an in-process TLS 1.3 server (the
//! one the end-to-end tests use: a test root, an Ed25519 certificate for `notary.test`), then
//! encode, decode and verify the receipt. Runs offline:
//!
//! ```text
//! cargo run --release -p pqtlsn-mpc --example notarize_offline [asymmetric|authenticated]
//! ```

use pqtlsn_test_support as common;

use common::server::{serve, ServerFault};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::notarize::{notarize, Timing};
use pqtlsn_mpc::receipt::{Disclose, Receipt, ReceiptExt};
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};

fn main() {
    let engine = match std::env::args().nth(1).as_deref() {
        Some("authenticated") => Engine::Authenticated,
        _ => Engine::Asymmetric,
    };
    // A fresh test PKI, and the policy every party verifies the server against.
    let (pki, policy) = common::test_pki();
    let request = b"GET /balance HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer s3cret\r\nConnection: close\r\n\r\n";
    // The bearer token never leaves the prover in the clear.
    let start = request.windows(6).position(|w| w == b"s3cret").unwrap();
    let private = [start..start + 6];

    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = engine;
    cfg.max_request_len = request.len();
    // Both parties in this process: links, base OTs and preprocessing happen here.
    let mut session = Session::new(cfg, policy).expect("session");

    let (port, server) = serve(pki, cfg.group, cfg.suite, ServerFault::None);
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let n = notarize(&mut session, &mut tcp, common::HOST, &[pqtlsn_mpc::notarize::Request::new(request, &private)], Timing::default())
        .expect("notarize");
    drop(tcp);
    let seen = server.join().expect("server");
    assert_eq!(seen.request, request, "the server read the request the prover meant");

    // The receipt, through its byte format, verified as a third party would.
    let bytes = Receipt::new(&n, session.seat_keys(), Disclose::ALL).to_bytes();
    let v = Receipt::from_bytes(&bytes).map_err(pqtlsn_mpc::MpcError::from).and_then(|r| r.verify()).expect("the receipt verifies");
    println!("{}", session.report());
    println!(
        "receipt: {} bytes, engine {:?} (peek resistant: {}), {} of {} seats signed, server {}, close_notify {:?}, HTTP {:?}",
        bytes.len(),
        v.engine(),
        v.peek_resistant(),
        v.signers.len(),
        v.seats,
        v.statement.server_name,
        v.close_notify,
        v.http
    );
    println!("response: {}", String::from_utf8_lossy(v.response_plaintext.as_deref().unwrap_or_default()));
}
