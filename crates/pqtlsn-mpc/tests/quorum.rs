//! Mode B: the prover and a `(t, N)` quorum of notary seats, end to end, with the release of the
//! server traffic secret deferred until a quorum has signed the statement.

mod common;

use common::{key_schedule, server_key_exchange};
use pqtlsn_crypto::aead;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::quorum::{verify_release, Statement};
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};

const REQUEST: &[u8] = b"POST /v1/messages HTTP/1.1\r\nHost: api.example.com\r\nx-api-key: sk-quorum-SECRETSECRETSECRET\r\nContent-Length: 2\r\n\r\n{}";

#[test]
fn two_of_three_quorum_with_deferred_decryption() {
    let group = NamedGroup::MlKem1024;
    let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 3, threshold: 2 });
    let mut session = Session::new(cfg).unwrap();
    let mut prg = Prg::from_os();

    let client_share = session.client_key_share().unwrap();
    let server = server_key_exchange(group, &client_share, &mut prg);
    let (hello_hash, handshake_hash) = (prg.bytes(32), prg.bytes(32));
    let want = key_schedule(cfg.suite, &server.shared_secret, &hello_hash, &handshake_hash);

    let hs = session.handshake_secrets(&server.share, &hello_hash).unwrap();
    assert_eq!((hs.client, hs.server), (want.chts.clone(), want.shts.clone()));
    session.application_keys(&handshake_hash).unwrap();

    let start = REQUEST.windows(11).position(|w| w == b"x-api-key: ").unwrap() + 11;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    let record = session.encrypt_request(REQUEST, &[start..end]).unwrap();
    let inner = aead::chacha20_poly1305_open(&want.client_key, &tls13::record_nonce(&want.client_iv, 0), &record[..5], &record[5..])
        .expect("the server authenticates the record");
    assert_eq!(&inner[..inner.len() - 1], REQUEST);

    // The server's response exists only as ciphertext; the prover commits to it unread.
    let response = aead::chacha20_poly1305_seal(
        &tls13::traffic_keys(cfg.suite.hash(), &want.sats, 32).0.try_into().unwrap(),
        &tls13::record_nonce(&tls13::traffic_keys(cfg.suite.hash(), &want.sats, 32).1, 0),
        &tls13::record_aad(18 + 16),
        b"HTTP/1.1 200 OK\r\n\r\n\x17"[..18].as_ref(),
    );
    let statement = Statement {
        group,
        suite: cfg.suite,
        server_cert_digest: [0xce; 32],
        req_commit: session.request_commitment(),
        resp_ciphertext_commit: pqtlsn_crypto::keccak::sha3_256(&response),
    };
    // One seat is offline for the release and another releases a share that breaks its
    // commitment: a quorum of two signatures still forms, and ... only one good share is left.
    session.parties[3].party.fault = Fault::WrongShareRelease;
    let release = session.commit_and_release(&statement).unwrap();
    assert_eq!(release.rejected_seats, vec![2]);
    assert_eq!(release.receipts.len(), 3);
    verify_release(&session.seat_keys(), 2, &release).unwrap();
    assert_eq!(release.server_application_traffic_secret, want.sats);

    // With the released secret the prover (and nobody before this point) reads the response.
    let (key, iv) = tls13::traffic_keys(cfg.suite.hash(), &release.server_application_traffic_secret, 32);
    let plain = aead::chacha20_poly1305_open(&key.try_into().unwrap(), &tls13::record_nonce(&iv, 0), &tls13::record_aad(18 + 16), &response)
        .expect("the released secret decrypts the committed response");
    assert_eq!(&plain[..17], b"HTTP/1.1 200 OK\r\n");

    // Anti-reroll: the session attests exactly one response.
    let mut other = statement.clone();
    other.resp_ciphertext_commit = [0xee; 32];
    assert!(matches!(session.commit_and_release(&other), Err(MpcError::Refused(_))));
    println!("{}", session.report());
}

/// The hybrid group with three parties: the X25519 leg runs the multi-party ECtF.
#[test]
fn hybrid_group_with_two_seats() {
    let group = NamedGroup::X25519MlKem768;
    let mut cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 2, threshold: 2 });
    cfg.max_request_len = 64;
    let mut session = Session::new(cfg).unwrap();
    let mut prg = Prg::from_os();
    let client_share = session.client_key_share().unwrap();
    let server = server_key_exchange(group, &client_share, &mut prg);
    let (hello_hash, handshake_hash) = (prg.bytes(32), prg.bytes(32));
    let want = key_schedule(cfg.suite, &server.shared_secret, &hello_hash, &handshake_hash);
    let hs = session.handshake_secrets(&server.share, &hello_hash).unwrap();
    assert_eq!((hs.client, hs.server), (want.chts.clone(), want.shts.clone()));
    session.application_keys(&handshake_hash).unwrap();
    let record = session.encrypt_request(b"GET /secret HTTP/1.1\r\n\r\n", &[4..11]).unwrap();
    let inner = aead::chacha20_poly1305_open(&want.client_key, &tls13::record_nonce(&want.client_iv, 0), &record[..5], &record[5..]).unwrap();
    assert_eq!(&inner[..inner.len() - 1], b"GET /secret HTTP/1.1\r\n\r\n");
    // A second record uses the next sequence number.
    let record2 = session.encrypt_request(b"x", &[]).unwrap();
    let inner2 = aead::chacha20_poly1305_open(&want.client_key, &tls13::record_nonce(&want.client_iv, 1), &record2[..5], &record2[5..]).unwrap();
    assert_eq!(inner2, b"x\x17");
    // One seat refuses: with t = N = 2 nothing is released.
    session.parties[2].party.fault = Fault::RefuseToSign;
    let statement = Statement { group, suite: cfg.suite, server_cert_digest: [0; 32], req_commit: session.request_commitment(), resp_ciphertext_commit: [1; 32] };
    assert!(matches!(session.commit_and_release(&statement), Err(MpcError::Refused(_))));
    session.parties[2].party.fault = Fault::None;
    let release = session.commit_and_release(&statement).unwrap();
    assert_eq!(release.server_application_traffic_secret, want.sats);
    println!("{}", session.report());
}
