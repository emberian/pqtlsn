//! Mode A: the prover and one notary, end to end against a stock TLS 1.3 server key exchange.

mod common;

use common::{key_schedule, server_key_exchange};
use pqtlsn_crypto::aead;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_mpc::quorum::{verify_release, Statement};
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};

const REQUEST: &[u8] = b"GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nAccept: application/json\r\n\r\n";

fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn full_session(group: NamedGroup) {
    let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    let mut session = Session::new(cfg).unwrap();
    let mut prg = Prg::from_os();

    // ClientHello key share: a stock server encapsulates to it.
    let client_share = session.client_key_share().unwrap();
    let server = server_key_exchange(group, &client_share, &mut prg);
    let (hello_hash, handshake_hash) = (prg.bytes(32), prg.bytes(32));
    let want = key_schedule(cfg.suite, &server.shared_secret, &hello_hash, &handshake_hash);

    // Handshake traffic secrets are opened and equal the server's.
    let hs = session.handshake_secrets(&server.share, &hello_hash).unwrap();
    assert_eq!(hs.client, want.chts);
    assert_eq!(hs.server, want.shts);

    // Application keys stay shared; the request is encrypted with the bearer token blinded.
    session.application_keys(&handshake_hash).unwrap();
    let private = bearer_range();
    let record = session.encrypt_request(REQUEST, &[private.clone()]).unwrap();
    // The server, holding the real client write key, accepts the record and reads the request.
    let nonce = tls13::record_nonce(&want.client_iv, 0);
    let inner = aead::chacha20_poly1305_open(&want.client_key, &nonce, &record[..5], &record[5..])
        .expect("the server authenticates the record");
    assert_eq!(&inner[..inner.len() - 1], REQUEST);
    assert_eq!(inner[inner.len() - 1], 0x17);
    assert_eq!(record[..5], tls13::record_aad(REQUEST.len() + 1 + 16));

    // The notary signs the statement; only then does the server traffic secret exist anywhere.
    let statement = Statement {
        group,
        suite: cfg.suite,
        server_cert_digest: [0xce; 32],
        req_commit: session.request_commitment(),
        resp_ciphertext_commit: [0xc7; 32],
    };
    let release = session.commit_and_release(&statement).unwrap();
    assert_eq!(release.server_application_traffic_secret, want.sats);
    verify_release(&session.seat_keys(), 1, &release).unwrap();
    println!("{}", session.report());
}

#[test]
fn mlkem1024_pure_post_quantum_session() {
    full_session(NamedGroup::MlKem1024);
}

#[test]
fn x25519mlkem768_hybrid_session() {
    full_session(NamedGroup::X25519MlKem768);
}

/// `cargo test -p pqtlsn-mpc --test two_party -- --ignored unsealed --nocapture`: the same
/// session without the link encryption layer, to read off its cost.
#[test]
#[ignore = "measurement"]
fn unsealed_links_measurement() {
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.seal_links = false;
    let mut session = Session::new(cfg).unwrap();
    let mut prg = Prg::from_os();
    let client_share = session.client_key_share().unwrap();
    let server = server_key_exchange(cfg.group, &client_share, &mut prg);
    let (h1, h2) = (prg.bytes(32), prg.bytes(32));
    session.handshake_secrets(&server.share, &h1).unwrap();
    session.application_keys(&h2).unwrap();
    session.encrypt_request(REQUEST, &[bearer_range()]).unwrap();
    println!("{}", session.report());
}
