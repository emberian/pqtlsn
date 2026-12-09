//! The exchange this notary is for, offline: a `POST` to an LLM-style API with a private
//! `x-api-key` and a 10 kB JSON prompt, and a 50 kB chunked response in 1,400-byte records with a
//! `NewSessionTicket` first, a server `KeyUpdate` halfway, and `close_notify` at the end.
//!
//! The request is split at a client `KeyUpdate` (`pqtlsn_mpc::keyupdate`): the request line and
//! the credential line inside the computation, the rest sealed by the notary under `CATS_1`.
//! Run: `cargo test --release -p pqtlsn-mpc --features fault-injection --test realistic`
//! (each MPC test peaks at 1-3 GB; they run one at a time). `--ignored measure_` prints the
//! per-mode cost tables.

mod common;

use common::server::{large_body, ServerFault, Shape};
use common::{run_shaped, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::keyupdate::{self, RequestSplit};
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::session::{Config, Engine, HandshakeEngine, Mode, Session};
use pqtlsn_mpc::view::view;
use pqtlsn_mpc::{ClearEngine, Receipt};
use pqtlsn_tls::http::Completeness;
use std::ops::Range;

/// A response of 50 kB: chunks of 4 kB, records of 1,400 bytes, a server KeyUpdate halfway.
const SHAPE: Shape = Shape::Large { body: 50_000, chunk: 4096, record: 1400 };

/// The request, and the range of its credential. The credential header comes first, so the
/// computation encrypts only the request line and that line.
fn request(body_len: usize) -> (Vec<u8>, Range<usize>) {
    let key = format!("sk-ant-api03-{}", "Q".repeat(95));
    let body = large_body(body_len);
    let mut r = format!(
        "POST /v1/messages HTTP/1.1\r\nx-api-key: {key}\r\nHost: notary.test\r\nanthropic-version: 2023-06-01\r\n\
         content-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let at = r.windows(key.len()).position(|w| w == key.as_bytes()).unwrap();
    r.extend_from_slice(&body);
    (r, at..at + key.len())
}

fn config(engine: Engine, split: RequestSplit, max_request_len: usize) -> Config {
    let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = engine;
    cfg.request_split = split;
    cfg.max_request_len = max_request_len;
    cfg
}

/// What the server saw is exactly the request, across one client key update; the response opens
/// across the server's; the receipt verifies with the response disclosed; the tail records open
/// under the `CATS_1` handed over after the commitment, to the template's public tail.
fn check_exchange(n: &pqtlsn_mpc::Notarized, seen: &common::server::Seen, req: &[u8], cred: &Range<usize>, cats1: &[u8]) {
    assert_eq!(seen.request, req, "the server received another request");
    assert_eq!(seen.client_updates, 1);
    assert_eq!(n.response_plaintext, seen.response);
    assert!(n.response_close_notify);
    // Head (request line and credential line), KeyUpdate, one tail record (10 kB < 16 kB).
    assert_eq!(n.request_records.len(), 3);
    let split = keyupdate::split_point(&pqtlsn_tls::request::redact(req, std::slice::from_ref(cred)), std::slice::from_ref(cred));
    assert_eq!(&req[split - 2..split], b"\r\n");
    assert!(split < 200, "the computation encrypts {split} bytes");
    let tail = keyupdate::open_tail(CipherSuite::ChaCha20Poly1305Sha256, cats1, &n.request_records[2..]).unwrap();
    assert_eq!(tail, req[split..]);
}

#[test]
fn the_clear_engine_splits_the_request_at_a_key_update() {
    let (req, cred) = request(10_000);
    let (pki, policy) = test_pki();
    let mut e = ClearEngine::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, policy);
    e.request_split = RequestSplit::KeyUpdate { ask_server: true };
    let (r, seen) = run_shaped(&mut e, pki, ServerFault::None, SHAPE, &req, std::slice::from_ref(&cred));
    let n = r.unwrap();
    let cats1 = e.client_update_secret().unwrap();
    check_exchange(&n, &seen, &req, &cred, &cats1);
    assert_eq!(pqtlsn_tls::http::completeness(&n.response_plaintext).unwrap(), Completeness::Complete);
}

/// Both engines, two parties, the split request against the realistic response; the receipt goes
/// through its byte format and verifies with the response disclosed.
#[test]
fn two_party_key_update_split_end_to_end() {
    let _g = serial();
    let (req, cred) = request(10_000);
    for engine in [Engine::Asymmetric, Engine::Authenticated] {
        let (pki, policy) = test_pki();
        let mut s = Session::new(config(engine, RequestSplit::KeyUpdate { ask_server: true }, 200), policy).unwrap();
        let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, SHAPE, &req, std::slice::from_ref(&cred));
        let n = r.unwrap();
        let cats1 = s.client_update_secret().expect("handed over after the response commitment");
        check_exchange(&n, &seen, &req, &cred, &cats1);
        // The notary's CATS_1 is the prover's.
        assert_eq!(s.parties[1].client_update_commitment(), keyupdate::client_update_commitment(&cats1));
        let receipt = Receipt::from_bytes(&Receipt::new(&n, s.seat_keys(), true).to_bytes()).unwrap();
        let v = receipt.verify().unwrap();
        assert_eq!(v.close_notify, Some(true));
        assert_eq!(v.http, Some(Completeness::Complete));
        // The relying party: the request as attested, the credential hidden, the tail opened.
        let rp = view(&receipt, Some(&n.request_template), Some(&cats1)).unwrap();
        let r = rp.request.as_ref().unwrap();
        assert_eq!((r.method.as_str(), r.target.as_str(), r.tail_opened), ("POST", "/v1/messages", true));
        assert_eq!(r.hidden, vec![(cred.clone(), pqtlsn_tls::request::ByteClass::Printable)]);
        assert!(r.render().starts_with("POST /v1/messages HTTP/1.1\r\nx-api-key: [hidden: 108 bytes, Printable]\r\nHost: notary.test"));
        assert!(!r.render().contains("QQQQ"));
        // Disclosed SATS_0 with close_notify, a template, CATS_1: only the credential's value stays
        // unchecked, and under the asymmetric engine that the prover could have peeked.
        let hidden_line = "the hidden bytes' values (only their positions, lengths and classes are attested)";
        assert_eq!(rp.unchecked.last(), Some(&hidden_line));
        assert_eq!(rp.unchecked.len(), if engine == Engine::Asymmetric { 2 } else { 1 }, "{:?}", rp.unchecked);
        // Another CATS_1, another template, or none: refused, or listed as unchecked.
        let mut wrong = cats1.clone();
        wrong[0] ^= 1;
        assert!(view(&receipt, Some(&n.request_template), Some(&wrong)).is_err());
        let mut other = n.request_template.clone();
        let at = other.len() - 20;
        other[at] ^= 1;
        assert!(view(&receipt, Some(&other), None).is_err());
        let bare = view(&receipt, None, None).unwrap();
        assert!(bare.request.is_none() && bare.unchecked.iter().any(|u| u.starts_with("what was asked")));
        println!("{engine:?}, key-update split, 10 kB prompt, 50 kB response:\n{}", s.report());
    }
}

/// In the quorum every seat would hold `CATS_1`: one corrupt seat could let the prover put another
/// tail on the wire. Refused at configuration, and by every party if asked anyway.
#[test]
fn the_quorum_refuses_a_split_without_relaying_seats() {
    let (_, policy) = test_pki();
    let mut cfg = config(Engine::Authenticated, RequestSplit::KeyUpdate { ask_server: false }, 200);
    cfg.mode = Mode::Quorum { seats: 3, threshold: 2 };
    assert!(matches!(Session::unprepared(cfg, policy.clone()), Err(MpcError::Protocol(_))));
    cfg.request_split = RequestSplit::Joint;
    assert!(Session::unprepared(cfg, policy).is_ok());
}

/// Seat 1 hands the prover a tail record with a flipped bit: the digest comparison catches it
/// before any request byte is written to the server.
#[test]
fn a_tampered_tail_record_is_refused_before_the_request_is_sent() {
    let _g = serial();
    let (req, cred) = request(2_000);
    let (pki, policy) = test_pki();
    let mut s = Session::new(config(Engine::Asymmetric, RequestSplit::KeyUpdate { ask_server: false }, 200), policy).unwrap();
    s.parties[1].party.inject_fault(Fault::TailTamper);
    let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, Shape::Fixed, &req, std::slice::from_ref(&cred));
    assert!(r.is_err());
    assert!(matches!(s.last_errors[0], Some(MpcError::Cheat { check: Check::Broadcast, peer: Some(1) })), "{:?}", s.last_errors);
    assert!(seen.request.is_empty(), "request bytes reached the server");
}

/// A seat hands over a wrong `CATS_1` after the commitment: the prover's tail does not open under
/// it, and the prover names the seat.
#[test]
fn a_wrong_cats1_is_refused_by_the_prover() {
    let _g = serial();
    let (req, cred) = request(2_000);
    let (pki, policy) = test_pki();
    let mut s = Session::new(config(Engine::Asymmetric, RequestSplit::KeyUpdate { ask_server: false }, 200), policy).unwrap();
    s.parties[1].party.inject_fault(Fault::WrongClientUpdate);
    let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, Shape::Fixed, &req, std::slice::from_ref(&cred));
    assert!(r.is_err());
    assert_eq!(seen.request, req, "the request itself went through");
    assert!(matches!(s.last_errors[0], Some(MpcError::Cheat { check: Check::PublicInput, peer: Some(1) })), "{:?}", s.last_errors);
}

/// The cost of the same exchange (10 kB prompt, 50 kB response) under each request mode and
/// engine, two parties in one process: the per-phase table of each session.
#[test]
#[ignore = "measurement"]
fn measure_request_modes() {
    let _g = serial();
    let (req, cred) = request(10_000);
    for engine in [Engine::Asymmetric, Engine::Authenticated] {
        for (split, max) in [(RequestSplit::KeyUpdate { ask_server: false }, 200), (RequestSplit::Joint, req.len())] {
            let (pki, policy) = test_pki();
            let start = std::time::Instant::now();
            let mut s = Session::new(config(engine, split, max), policy).unwrap();
            let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, SHAPE, &req, std::slice::from_ref(&cred));
            let n = r.unwrap();
            assert_eq!(seen.request, req);
            assert_eq!(n.response_plaintext, seen.response);
            println!("== {engine:?} {split:?}: total wall {:.2} s\n{}", start.elapsed().as_secs_f64(), s.report());
        }
    }
}

/// Every seat on the path ([`pqtlsn_mpc::relay`]): a quorum may then split the request, because each
/// honest seat sees every record that goes up. The seats check the hellos, flight, response and the
/// request records against their log; a relaying seat without a log refuses.
#[test]
fn a_relayed_quorum_splits_the_request() {
    let _g = serial();
    let (req, cred) = request(10_000);
    for with_log in [true, false] {
        let (pki, policy) = test_pki();
        let mut cfg = config(Engine::Authenticated, RequestSplit::KeyUpdate { ask_server: true }, 200);
        cfg.mode = Mode::Quorum { seats: 2, threshold: 2 };
        cfg.relay = true;
        let (port, server) = common::server::serve_shaped(pki, cfg.group, cfg.suite, ServerFault::None, SHAPE);
        let front = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = front.local_addr().unwrap();
        let (log, relay) = pqtlsn_mpc::relay::spawn(front, format!("127.0.0.1:{port}")).unwrap();
        let mut s = Session::new(cfg, policy).unwrap();
        if with_log {
            for p in &mut s.parties[1..] {
                p.wire_log = Some(log.clone());
            }
        }
        let mut tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(60))).unwrap();
        let r = pqtlsn_mpc::notarize(&mut s, &mut tcp, common::HOST, &req, std::slice::from_ref(&cred), pqtlsn_mpc::Timing::default());
        drop(tcp);
        let seen = server.join().unwrap();
        let _ = relay.join();
        if with_log {
            let n = r.unwrap();
            check_exchange(&n, &seen, &req, &cred, &s.client_update_secret().unwrap());
            println!("relayed 2-of-2 quorum, key-update split:\n{}", s.report());
        } else {
            assert!(r.is_err());
            assert!(matches!(s.last_errors[1], Some(MpcError::Protocol(_))), "{:?}", s.last_errors);
        }
    }
}
