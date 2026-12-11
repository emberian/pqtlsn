//! The split-hybrid key exchange (`crate::split`): the prover alone holds ML-KEM-768, the notary
//! alone the X25519 scalar, and only the key schedule is computed jointly. End to end against the
//! stock-primitive test server under both evaluation cores, the attacks of the security statement
//! as tests, and each party's deviations.
//!
//! `cargo test -p pqtlsn-mpc --features fault-injection --test split_hybrid -- --test-threads=1`

use pqtlsn_test_support as common;

use common::server::{ServerFault, RESPONSE};
use common::{key_schedule, run_against_test_server, serial, test_pki, HOST};
use pqtlsn_crypto::mlkem::{self, ML_KEM_768};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_crypto::x25519;
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::quorum::{verify_release, SignedMessage};
use pqtlsn_mpc::receipt::Receipt;
use pqtlsn_mpc::session::{Config, Engine, HandshakeEngine, KeyExchange, Mode, Session};
use pqtlsn_tls::flight::build_client_hello;
use pqtlsn_tls::wire::*;

const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

const GROUP: NamedGroup = NamedGroup::X25519MlKem768;
const SUITE: CipherSuite = CipherSuite::ChaCha20Poly1305Sha256;

fn cfg(engine: Engine) -> Config {
    let mut c = Config::new(GROUP, SUITE, Mode::TwoParty);
    c.engine = engine;
    c.key_exchange = KeyExchange::SplitHybrid;
    c.max_request_len = REQUEST.len();
    c
}

/// A whole session against the test server: the server checks the client `Finished` and
/// decrypts the request the computation encrypted; the released secret is the server's; the
/// receipt names the split key exchange and the core.
fn full_session(engine: Engine) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::new(cfg(engine), policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert!(seen.client_finished_ok);
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    verify_release(&session.seat_keys(), 1, &n.release).unwrap();
    assert!(session.key_consumed_everywhere());
    let m = SignedMessage::parse(&n.release.signed_message).unwrap();
    assert_eq!((m.engine, m.key_exchange), (engine, KeyExchange::SplitHybrid));
    let signed = pqtlsn_mpc::quorum::signed_part(&n.release.signed_message).unwrap();
    let w = pqtlsn_sol_wire::statement::Statement::from_bytes(signed).unwrap();
    assert_eq!(w.engine, KeyExchange::SplitHybrid.engine_byte(engine), "the signed statement's engine byte");
    let v = Receipt::from_bytes(&Receipt::new(&n, session.seat_keys(), true).to_bytes()).unwrap().verify().unwrap();
    assert_eq!((v.engine, v.key_exchange, v.peek_resistant), (engine, KeyExchange::SplitHybrid, engine == Engine::Authenticated));
    println!("{}", session.report());
}

#[test]
fn split_hybrid_session_authenticated_core() {
    full_session(Engine::Authenticated);
}

#[test]
fn split_hybrid_session_asymmetric_core() {
    full_session(Engine::Asymmetric);
}

/// A `ClientHello` for `share`, and a `ServerHello` answering it with `ct || Y`.
fn hellos(share: &[u8], server_share: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut prg = Prg::from_os();
    let sid = prg.seed();
    let ch = build_client_hello(HOST, GROUP, share, &prg.seed(), &sid, &[b"http/1.1".to_vec()], &[SUITE]).unwrap();
    let mut body = vec![3, 3];
    body.extend_from_slice(&prg.seed());
    encode_vec8(&mut body, &sid);
    body.extend_from_slice(&[0x13, 0x03, 0]);
    let mut exts = EXT_SUPPORTED_VERSIONS.to_be_bytes().to_vec();
    exts.extend_from_slice(&[0, 2, 3, 4]);
    let mut ks = GROUP.id().to_be_bytes().to_vec();
    encode_vec16(&mut ks, server_share);
    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    encode_vec16(&mut exts, &ks);
    encode_vec16(&mut body, &exts);
    (ch, handshake_message(HS_SERVER_HELLO, &body))
}

/// A session with links and base OTs (triples are made when the handshake stage needs them).
fn keyed(engine: Engine, faults: [Fault; 2]) -> (Session, Vec<u8>) {
    let (_, policy) = test_pki();
    let mut s = Session::unprepared(cfg(engine), policy).unwrap();
    s.setup().unwrap();
    for (p, f) in faults.into_iter().enumerate() {
        s.parties[p].party.inject_fault(f);
    }
    let share = s.client_key_share().unwrap();
    (s, share)
}

/// Security statement, attack 1 (PRIOR_ART Q6-A): the prover relays the `ServerHello`, so it can
/// answer the ClientHello itself, encapsulating to its own key and choosing `Y = y B`. It then
/// knows `K` and `ss = y X`, and every secret: the opened CHTS and SHTS are exactly what it
/// computes alone. Neither ML-KEM nor the notary's X25519 stops this; the notary's own
/// `CertificateVerify` check does (the next test).
#[test]
fn a_prover_playing_the_server_knows_every_secret() {
    let _g = serial();
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (mut s, share) = keyed(engine, [Fault::None; 2]);
        let (ek, x_pub) = share.split_at(ML_KEM_768.ek_len());
        let mut prg = Prg::from_os();
        let (ct, k) = mlkem::encapsulate(&ML_KEM_768, ek, &mut prg).unwrap();
        let y = prg.seed();
        let mut server_share = ct;
        server_share.extend_from_slice(&x25519::x25519_base(&y));
        let (ch, sh) = hellos(&share, &server_share);
        let secrets = s.handshake(&ch, &sh).unwrap();
        let ss = x25519::x25519(&y, x_pub.try_into().unwrap());
        let hello_hash = SUITE.hash().hash(&[ch, sh].concat());
        let mine = key_schedule(SUITE, &[&k[..], &ss[..]].concat(), &hello_hash, &hello_hash);
        assert_eq!((secrets.client, secrets.server), (mine.chts, mine.shts), "{engine:?}");
        assert!(s.key_consumed_everywhere());
    }
}

/// ...and that prover, holding every secret but not the server's certificate key, cannot get past
/// the notary: a flight whose `CertificateVerify` is not over the notary's own transcript is
/// refused, nothing reaches the server, nothing is signed.
#[test]
fn a_server_without_a_valid_certificate_verify_is_refused() {
    let _g = serial();
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (pki, policy) = test_pki();
        let mut session = Session::unprepared(cfg(engine), policy).unwrap();
        session.setup().unwrap();
        let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::BadCertificateVerify, REQUEST, &[]);
        assert_eq!(r.unwrap_err(), MpcError::Refused("the server flight does not verify"), "{engine:?}");
        assert_eq!(session.last_errors[1], Some(MpcError::Refused("the server flight does not verify")), "the notary refuses itself");
        assert!(!seen.client_finished_ok && seen.request.is_empty());
        assert!(session.parties.iter().all(|p| p.signed_statement().is_none()));
    }
}

/// Security statement, point 3: a small-order `Y` would fix `ss` for whoever chose it. The
/// notary's all-zero check refuses it, and the key is consumed anyway.
#[test]
fn a_small_order_server_x25519_share_is_refused_by_the_notary() {
    let _g = serial();
    let order8: [u8; 32] = [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e,
        0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
    ];
    for y in [[0u8; 32], order8] {
        let (mut s, share) = keyed(Engine::Authenticated, [Fault::None; 2]);
        let (ct, _) = mlkem::encapsulate(&ML_KEM_768, &share[..ML_KEM_768.ek_len()], &mut Prg::from_os()).unwrap();
        let (ch, sh) = hellos(&share, &[&ct[..], &y[..]].concat());
        assert!(s.handshake(&ch, &sh).is_err());
        assert_eq!(s.last_errors[1], Some(MpcError::Malformed("server X25519 share has small order")));
        assert!(s.key_consumed_everywhere());
    }
}

/// Security statement, point 4: each party checks the other's public half after the reveal. A
/// prover publishing an encapsulation key that fails FIPS 203's check is refused by the notary;
/// a notary publishing a small-order X25519 point is refused by the prover.
#[test]
fn an_invalid_public_half_is_refused_by_the_other_party() {
    let _g = serial();
    for cheater in [0usize, 1] {
        let (_, policy) = test_pki();
        let mut s = Session::unprepared(cfg(Engine::Authenticated), policy).unwrap();
        s.setup().unwrap();
        s.parties[cheater].party.inject_fault(Fault::BadPublicHalf);
        assert!(s.client_key_share().is_err());
        let honest = 1 - cheater;
        assert_eq!(s.last_errors[honest], Some(MpcError::Cheat { check: Check::PublicInput, peer: Some(cheater) }));
    }
    // Without the fault the same session generates a share every party accepts.
    let (_, share) = keyed(Engine::Authenticated, [Fault::None; 2]);
    mlkem::validate_ek(&ML_KEM_768, &share[..ML_KEM_768.ek_len()]).unwrap();
}

/// Each party may input a wrong half of `K || ss`. The secrets then differ from the server's:
/// the flight does not open under the opened SHTS at either party, nothing reaches the server,
/// and nothing is signed. Under both cores.
#[test]
fn a_wrong_half_from_either_party_ends_in_a_refused_flight() {
    let _g = serial();
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        for cheater in [0usize, 1] {
            let (pki, policy) = test_pki();
            let mut session = Session::unprepared(cfg(engine), policy).unwrap();
            session.setup().unwrap();
            session.parties[cheater].party.inject_fault(Fault::WrongKeyHalf);
            let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[]);
            assert!(r.is_err(), "{engine:?} cheater {cheater}");
            assert!(!seen.client_finished_ok && seen.request.is_empty(), "{engine:?} cheater {cheater}");
            assert!(session.parties.iter().all(|p| p.signed_statement().is_none()));
            assert!(session.key_consumed_everywhere());
        }
    }
}

/// The split key exchange refuses what it does not cover.
#[test]
fn the_split_key_exchange_is_two_party_hybrid_sha256_only() {
    let (_, policy) = test_pki();
    let mut c = cfg(Engine::Authenticated);
    c.mode = Mode::Quorum { seats: 3, threshold: 2 };
    assert!(Session::unprepared(c, policy.clone()).is_err());
    let mut c = cfg(Engine::Authenticated);
    c.group = NamedGroup::MlKem768;
    assert!(Session::unprepared(c, policy.clone()).is_err());
    let mut c = cfg(Engine::Authenticated);
    c.suite = CipherSuite::Aes256GcmSha384;
    assert!(Session::unprepared(c, policy).is_err());
}
