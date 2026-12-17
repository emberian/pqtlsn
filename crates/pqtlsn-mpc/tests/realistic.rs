//! The exchange this notary is for, offline: a `POST` to an LLM-style API with a private
//! `x-api-key` and a 10 kB JSON prompt, and a 50 kB chunked response in 1,400-byte records with a
//! `NewSessionTicket` first, a server `KeyUpdate` halfway, and `close_notify` at the end.
//!
//! The request is split at a client `KeyUpdate` (`pqtlsn_mpc::keyupdate`): the request line and
//! the credential line inside the computation, the rest sealed by the seats under `CATS_1`. Only a
//! quorum that names the seat holding the server connection runs the split; with one notary it is
//! refused (`a_two_party_split_is_refused`).
//! Run: `cargo test --release -p pqtlsn-mpc --features fault-injection --test realistic`
//! (each MPC test peaks at 1-3 GB; they run one at a time). `--ignored measure_` prints the
//! per-mode cost tables.

use pqtlsn_test_support as common;

use common::server::{large_body, ServerFault, Shape};
use common::{run_shaped, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::keyupdate::{self, RequestSplit};
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::receipt::RequestBinding;
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};
use pqtlsn_mpc::view::view;
use pqtlsn_mpc::{ClearEngine, Disclose, Receipt, ReceiptExt};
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

/// A 2-of-2 quorum splitting the request, seat 2 holding the server connection
/// ([`common::run_relayed`]).
fn quorum_split(ask_server: bool) -> Config {
    let mut cfg = config(Engine::Authenticated, RequestSplit::KeyUpdate { ask_server }, 200);
    cfg.mode = Mode::Quorum { seats: 2, threshold: 2 };
    cfg.wire_seat = Some(2);
    cfg
}

/// What the server saw is exactly the request, across one client key update; the response opens
/// across the server's; the released `CATS_0` is the server's; the tail records open under the
/// `CATS_1` it determines, to the template's public tail.
fn check_exchange(n: &pqtlsn_mpc::Notarized, seen: &common::server::Seen, req: &[u8], cred: &Range<usize>) {
    assert_eq!(seen.request, req, "the server received another request");
    assert_eq!(n.release.client_application_traffic_secret, seen.cats, "the released client secret is the server's CATS_0");
    let cats1 = keyupdate::next_traffic_secret(CipherSuite::ChaCha20Poly1305Sha256.hash(), &seen.cats);
    assert_eq!(seen.client_updates, 1);
    assert_eq!(n.response_plaintext, seen.response);
    assert!(n.response_close_notify);
    // Head (request line and credential line), KeyUpdate, one tail record (10 kB < 16 kB).
    assert_eq!(n.request_records.len(), 3);
    let split = keyupdate::split_point(&pqtlsn_tls::request::redact(req, std::slice::from_ref(cred)), std::slice::from_ref(cred));
    assert_eq!(&req[split - 2..split], b"\r\n");
    assert!(split < 200, "the computation encrypts {split} bytes");
    let tail = keyupdate::open_tail(CipherSuite::ChaCha20Poly1305Sha256, &cats1, &n.request_records[2..]).unwrap();
    assert_eq!(tail, req[split..]);
}

#[test]
fn the_clear_engine_splits_the_request_at_a_key_update() {
    let (req, cred) = request(10_000);
    let (pki, policy) = test_pki();
    let mut e = ClearEngine::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, policy);
    e.request_split = RequestSplit::KeyUpdate { ask_server: true };
    let (r, seen) = run_shaped(&mut e, pki, ServerFault::None, SHAPE, &[pqtlsn_mpc::notarize::Request::new(&req, std::slice::from_ref(&cred))]);
    let n = r.unwrap();
    check_exchange(&n, &seen, &req, &cred);
    assert_eq!(pqtlsn_tls::http::completeness(&n.response_plaintext, "POST").unwrap(), Completeness::Complete);
}

/// Review F2. With one notary, the notary alone holds `CATS_1` until the response is committed and
/// seals the tail, and the tail digests compare the notary's digest only with the prover's digest
/// of what the notary handed it. A notary that seals another tail ([`Fault::SubstituteTail`])
/// passes, and the server executes the notary's body under the prover's credential; the prover
/// finds out when `CATS_1` is handed over, after the server has answered. Refused at
/// configuration, for both engines, with or without the notary holding the connection.
#[test]
fn a_two_party_split_is_refused() {
    let (_, policy) = test_pki();
    for engine in [Engine::Asymmetric, Engine::Authenticated] {
        for ask_server in [false, true] {
            for wire_seat in [None, Some(1)] {
                let mut cfg = config(engine, RequestSplit::KeyUpdate { ask_server }, 200);
                cfg.wire_seat = wire_seat;
                assert!(cfg.check().is_err(), "{cfg:?}");
                assert!(matches!(Session::unprepared(cfg, policy.clone()), Err(MpcError::Protocol(_))), "{cfg:?}");
            }
        }
    }
}

/// A prover-held tail (`RequestSplit::ProverTail`, `pqtlsn notarize --prover-tail`) with one
/// notary, under both engines: the computation encrypts the head (the request line through the
/// headers, the credential among them), and after a client `KeyUpdate` the prover alone seals the
/// private body under `CATS_1`, which the notary never holds. The server receives exactly the
/// request across that one update; the tail records open under the prover's `CATS_1` to the body;
/// the receipt names the split and verifies. With `CATS_0` disclosed the verifier opens the head,
/// the `KeyUpdate` and the body to exactly the request; with it withheld the relying party's view
/// lists the body as the prover's report, attested only by its length.
#[test]
fn a_prover_held_tail_is_notarized_with_one_notary() {
    let _g = serial();
    let (req, cred) = request(3_000);
    let body = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let private = [cred.clone(), body..req.len()];
    for engine in [Engine::Asymmetric, Engine::Authenticated] {
        let (pki, policy) = test_pki();
        let split = RequestSplit::ProverTail { ask_server: false };
        let mut s = Session::new(config(engine, split, body + 1), policy).unwrap();
        let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, SHAPE, &[pqtlsn_mpc::notarize::Request::new(&req, &private)]);
        let n = r.unwrap();
        assert_eq!(seen.request, req, "{engine:?}: the server received another request");
        assert_eq!(seen.client_updates, 1, "{engine:?}");
        assert_eq!(n.response_plaintext, seen.response);
        // Head, KeyUpdate, one tail record (3 kB < 16 kB), the tail the prover's body.
        assert_eq!(n.request_records.len(), 3, "{engine:?}");
        let cats1 = s.parties[0].client_update().expect("the prover holds CATS_1").to_vec();
        assert_eq!(keyupdate::open_tail(CipherSuite::ChaCha20Poly1305Sha256, &cats1, &n.request_records[2..]).unwrap(), req[body..]);
        assert_eq!(n.release.client_application_traffic_secret, seen.cats, "{engine:?}");
        assert_eq!(keyupdate::next_traffic_secret(CipherSuite::ChaCha20Poly1305Sha256.hash(), &seen.cats), cats1, "{engine:?}");
        let receipt = Receipt::from_bytes(&Receipt::new(&n, s.seat_keys(), Disclose::ALL).to_bytes()).unwrap();
        let v = receipt.verify().unwrap();
        assert!(matches!(v.attested, pqtlsn_mpc::receipt::Attested::Shared { request_split, .. } if request_split == split), "{engine:?}");
        assert_eq!(v.request_plaintext, Some(vec![req.clone()]), "{engine:?}: the disclosed CATS_0 opens head and body");
        let rp = view(&receipt).unwrap();
        assert!(rp.request_opened, "{engine:?}");
        assert!(rp.unchecked.iter().any(|u| u.starts_with("that the server received the body records")), "{engine:?}");
        let withheld = view(&Receipt::new(&n, s.seat_keys(), Disclose::RESPONSE)).unwrap();
        assert!(!withheld.request_opened && withheld.verified.request_plaintext.is_none(), "{engine:?}");
    }
}

/// The notary as another process would run it (sharing only sockets with the prover): the notary
/// holds the server connection through its own relay (`NotaryLimits::hold_connection`,
/// `Config::wire_seat`), and the prover's configuration crosses the hello. The notary checks its
/// log against everything the prover relays; the receipt says it saw exactly the request records
/// reach the server.
#[test]
fn a_remote_notary_holding_the_connection_notarizes_the_request() {
    use pqtlsn_mpc::remote::{connect_prover, serve_notary, NotaryConfig, NotaryLimits, Upstream};
    let _g = serial();
    let (req, cred) = request(300);
    for engine in [Engine::Asymmetric, Engine::Authenticated] {
        let (pki, policy) = test_pki();
        let mut cfg = config(engine, RequestSplit::Joint, req.len());
        cfg.wire_seat = Some(1);
        let (port, server) = common::server::serve_shaped(pki, cfg.group, cfg.suite, ServerFault::None, SHAPE);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let notary_policy = policy.clone();
        let notary = NotaryConfig {
            policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
            engines: vec![engine],
            identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[9; 32])),
            limits: NotaryLimits { hold_connection: Some(Upstream::Address(format!("127.0.0.1:{port}"))), ..NotaryLimits::default() },
        };
        let notary = std::thread::spawn(move || serve_notary(listener.accept().unwrap().0, &notary, |_| {}));
        let mut s = connect_prover(cfg, policy, std::net::TcpStream::connect(addr).unwrap()).unwrap();
        s.prepare().unwrap();
        let relay = s.server_address().expect("the notary holding the connection names its relay");
        let mut tcp = std::net::TcpStream::connect(relay).unwrap();
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(60))).unwrap();
        let r = pqtlsn_mpc::notarize(
            &mut s,
            &mut tcp,
            common::HOST,
            &[pqtlsn_mpc::notarize::Request::new(&req, std::slice::from_ref(&cred))],
            pqtlsn_mpc::Timing::default(),
        );
        drop(tcp);
        let seen = server.join().unwrap();
        let n = r.unwrap();
        assert_eq!(seen.request, req);
        assert_eq!(n.response_plaintext, seen.response);
        let v = Receipt::new(&n, s.seat_keys(), Disclose::ALL).verify().unwrap();
        assert_eq!(v.request_binding(), RequestBinding::Seat(1));
        println!("{engine:?}, remote notary holding the connection:\n{}", s.report());
        drop(s);
        let report = notary.join().unwrap().unwrap();
        assert_eq!((report.cfg.wire_seat, report.cfg.request_split), (Some(1), RequestSplit::Joint));
        assert!(report.signed.is_some());
    }
}

/// In the quorum every seat would hold `CATS_1`: the seat holding the server connection could put
/// another tail on the wire by itself (`the_wire_seat_of_a_quorum_can_replace_the_tail`). Refused
/// at configuration unless that seat is named, and so trusted, for request binding.
#[test]
fn the_quorum_refuses_a_split_without_a_named_wire_seat() {
    let (_, policy) = test_pki();
    let mut cfg = config(Engine::Authenticated, RequestSplit::KeyUpdate { ask_server: false }, 200);
    cfg.mode = Mode::Quorum { seats: 3, threshold: 2 };
    assert!(matches!(Session::unprepared(cfg, policy.clone()), Err(MpcError::Protocol(_))));
    for not_a_seat in [0, 4] {
        cfg.wire_seat = Some(not_a_seat);
        assert!(matches!(Session::unprepared(cfg, policy.clone()), Err(MpcError::Protocol(_))));
    }
    cfg.wire_seat = Some(3);
    assert_eq!(cfg.request_binding(), RequestBinding::Seat(3));
    assert!(Session::unprepared(cfg, policy.clone()).is_ok());
    cfg.wire_seat = None;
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
    let mut s = Session::new(quorum_split(false), policy).unwrap();
    s.parties[1].party.inject_fault(Fault::TailTamper);
    let (r, seen) = common::run_relayed(&mut s, 2, pki, ServerFault::None, Shape::Fixed, &req, std::slice::from_ref(&cred));
    assert!(r.is_err());
    assert!(matches!(s.last_errors[0], Some(MpcError::Cheat { check: Check::Broadcast, peer: Some(1) })), "{:?}", s.last_errors);
    assert!(seen.request.is_empty(), "request bytes reached the server");
}

/// Review F2, the quorum: seat 1 seals another tail and reports that tail's digest, so its digest
/// and the prover's agree. Seat 2 sealed the agreed tail itself, its digest differs, and every
/// party stops before any request byte is written to the server. (Who is named is not reliable
/// here: the prover sees seat 2 disagree with two matching digests.)
#[test]
fn a_substituted_tail_is_refused_by_an_honest_seat() {
    let _g = serial();
    let (req, cred) = request(2_000);
    let (pki, policy) = test_pki();
    let mut s = Session::new(quorum_split(false), policy).unwrap();
    s.parties[1].party.inject_fault(Fault::SubstituteTail);
    let (r, seen) = common::run_relayed(&mut s, 2, pki, ServerFault::None, Shape::Fixed, &req, std::slice::from_ref(&cred));
    assert!(r.is_err());
    assert!(matches!(s.last_errors[2], Some(MpcError::Cheat { check: Check::Broadcast, .. })), "{:?}", s.last_errors);
    assert!(seen.request.is_empty(), "request bytes reached the server");
}

/// A seat hands over a wrong `CATS_1` after the commitment: the prover's tail does not open under
/// it, and the prover names the seat.
#[test]
fn a_wrong_cats1_is_refused_by_the_prover() {
    let _g = serial();
    let (req, cred) = request(2_000);
    let (pki, policy) = test_pki();
    let mut s = Session::new(quorum_split(false), policy).unwrap();
    s.parties[1].party.inject_fault(Fault::WrongClientUpdate);
    let (r, seen) = common::run_relayed(&mut s, 2, pki, ServerFault::None, Shape::Fixed, &req, std::slice::from_ref(&cred));
    assert!(r.is_err());
    assert_eq!(seen.request, req, "the request itself went through");
    assert!(matches!(s.last_errors[0], Some(MpcError::Cheat { check: Check::PublicInput, peer: Some(1) })), "{:?}", s.last_errors);
}

/// The cost of the same exchange (10 kB prompt, 50 kB response): the joint request under each
/// engine with two parties, and the split in a relayed 2-of-2 quorum; the per-phase table of each
/// session.
#[test]
#[ignore = "measurement"]
fn measure_request_modes() {
    let _g = serial();
    let (req, cred) = request(10_000);
    for engine in [Engine::Asymmetric, Engine::Authenticated] {
        let (pki, policy) = test_pki();
        let start = std::time::Instant::now();
        let mut s = Session::new(config(engine, RequestSplit::Joint, req.len()), policy).unwrap();
        let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, SHAPE, &[pqtlsn_mpc::notarize::Request::new(&req, std::slice::from_ref(&cred))]);
        let n = r.unwrap();
        assert_eq!(seen.request, req);
        assert_eq!(n.response_plaintext, seen.response);
        println!("== {engine:?} joint: total wall {:.2} s\n{}", start.elapsed().as_secs_f64(), s.report());
    }
    let (pki, policy) = test_pki();
    let start = std::time::Instant::now();
    let mut s = Session::new(quorum_split(false), policy).unwrap();
    let (r, seen) = common::run_relayed(&mut s, 2, pki, ServerFault::None, SHAPE, &req, std::slice::from_ref(&cred));
    let n = r.unwrap();
    assert_eq!(seen.request, req);
    assert_eq!(n.response_plaintext, seen.response);
    println!("== 2-of-2 quorum, key-update split: total wall {:.2} s\n{}", start.elapsed().as_secs_f64(), s.report());
}

/// The seat holding the server connection ([`pqtlsn_mpc::relay`]) named: a quorum may then split
/// the request, trusting that seat for it. It checks the hellos, flight, response and the request
/// records against its log; without a log it refuses. The receipt goes through its byte format and
/// verifies with both secrets disclosed, and a relying party opens the whole request under
/// `CATS_0`, the tail under the `CATS_1` it determines.
#[test]
fn a_relayed_quorum_splits_the_request() {
    let _g = serial();
    let (req, cred) = request(10_000);
    for with_log in [true, false] {
        let (pki, policy) = test_pki();
        let mut cfg = config(Engine::Authenticated, RequestSplit::KeyUpdate { ask_server: true }, 200);
        cfg.mode = Mode::Quorum { seats: 2, threshold: 2 };
        cfg.wire_seat = Some(2);
        let (port, server) = common::server::serve_shaped(pki, cfg.group, cfg.suite, ServerFault::None, SHAPE);
        let front = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = front.local_addr().unwrap();
        let (log, relay) = pqtlsn_mpc::relay::spawn(front, format!("127.0.0.1:{port}")).unwrap();
        let mut s = Session::new(cfg, policy).unwrap();
        if with_log {
            s.parties[2].wire_log = Some(log.clone());
        }
        let mut tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(60))).unwrap();
        let r = pqtlsn_mpc::notarize(
            &mut s,
            &mut tcp,
            common::HOST,
            &[pqtlsn_mpc::notarize::Request::new(&req, std::slice::from_ref(&cred))],
            pqtlsn_mpc::Timing::default(),
        );
        drop(tcp);
        let seen = server.join().unwrap();
        let _ = relay.join();
        if with_log {
            let n = r.unwrap();
            check_exchange(&n, &seen, &req, &cred);
            // Every seat's CATS_1 is the one the prover was handed and the released CATS_0 determines.
            let cats1 = keyupdate::next_traffic_secret(CipherSuite::ChaCha20Poly1305Sha256.hash(), &seen.cats);
            for party in 0..=2 {
                assert_eq!(s.parties[party].client_update(), Some(&cats1[..]), "party {party}");
            }
            let receipt = Receipt::from_bytes(&Receipt::new(&n, s.seat_keys(), Disclose::ALL).to_bytes()).unwrap();
            let v = receipt.verify().unwrap();
            assert_eq!(v.request_binding(), RequestBinding::Seat(2));
            assert_eq!(v.close_notify, Some(true));
            assert_eq!(v.http, Some(vec![Completeness::Complete]));
            // The relying party: the request as attested, its records opened under the disclosed
            // CATS_0 to exactly the request, the credential included.
            let rp = view(&receipt).unwrap();
            assert_eq!(rp.verified.request_plaintext, Some(vec![req.clone()]));
            let r = &rp.verified.requests[0];
            assert_eq!((r.method.as_str(), r.target.as_str(), rp.request_opened), ("POST", "/v1/messages", true));
            assert_eq!(r.hidden, vec![(cred.clone(), pqtlsn_tls::request::ByteClass::Printable)]);
            assert!(r.render().starts_with("POST /v1/messages HTTP/1.1\r\nx-api-key: [hidden: 108 bytes, Printable]\r\nHost: notary.test"));
            assert!(!r.render().contains("QQQQ"));
            // What stays unchecked: the seat holding the connection's word (it also held `CATS_1`,
            // so the tail rests on it). Nothing else: the credential's value is disclosed.
            assert_eq!(
                rp.unchecked,
                ["that the server received exactly the request records, beyond the word of the one seat that held the connection to the server"]
            );
            // Another CATS_0 than the signed one, or another template carried: refused. No CATS_0:
            // the hidden bytes and the records' contents listed as unchecked.
            let mut wrong = receipt.clone();
            wrong.disclosed_cats.as_mut().unwrap()[0] ^= 1;
            assert!(view(&wrong).is_err());
            let mut other = receipt.clone();
            let at = other.request_template.len() - 20;
            other.request_template[at] ^= 1;
            assert!(view(&other).is_err());
            let bare = view(&Receipt::new(&n, s.seat_keys(), Disclose::RESPONSE)).unwrap();
            assert!(!bare.request_opened);
            assert!(bare.unchecked.iter().any(|u| u.starts_with("the hidden bytes' values")));
            assert!(bare.unchecked.iter().any(|u| u.starts_with("that the request records open to the templates")));
            println!("relayed 2-of-2 quorum, key-update split:\n{}", s.report());
        } else {
            assert!(r.is_err());
            assert!(matches!(s.last_errors[2], Some(MpcError::Protocol(_))), "{:?}", s.last_errors);
        }
    }
}

/// A proxy that forwards everything down and, up, every record but the protected ones after the
/// first `keep`: the prover, which holds the connection, sending only a prefix of the request.
fn withholding_proxy(front: std::net::TcpListener, port: u16, keep: usize) {
    use std::io::{Read, Write};
    let (mut prover, _) = front.accept().unwrap();
    let mut server = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (mut p2, mut s2) = (prover.try_clone().unwrap(), server.try_clone().unwrap());
    let down = std::thread::spawn(move || {
        let _ = std::io::copy(&mut s2, &mut p2);
        let _ = p2.shutdown(std::net::Shutdown::Write);
    });
    let (mut pending, mut buf, mut protected) = (Vec::new(), vec![0u8; 1 << 16], 0);
    while let Ok(n) = prover.read(&mut buf) {
        if n == 0 {
            break;
        }
        pending.extend_from_slice(&buf[..n]);
        while pending.len() >= 5 {
            let len = 5 + usize::from(u16::from_be_bytes([pending[3], pending[4]]));
            if pending.len() < len {
                break;
            }
            let record: Vec<u8> = pending.drain(..len).collect();
            if record[0] == pqtlsn_tls::wire::CONTENT_APPLICATION_DATA {
                protected += 1;
                if protected > keep {
                    continue;
                }
            }
            server.write_all(&record).unwrap();
        }
    }
    let _ = server.shutdown(std::net::Shutdown::Write);
    down.join().unwrap();
}

/// GLM audit B1. Without a seat on the wire the prover holds the connection and can send the
/// server a prefix of the request records: here the client `Finished` and not the request record. The seats cannot tell and sign; the receipt says the server received
/// a prefix ([`RequestBinding::Prover`]), and, the request being inside the grammar (exact
/// `Content-Length`, one request), the server never took the prefix for a request: there is no
/// response that the receipt could present as the answer.
#[test]
fn a_prover_holding_the_connection_can_send_only_a_prefix() {
    let _g = serial();
    let (req, cred) = request(100);
    let (pki, policy) = test_pki();
    let cfg = config(Engine::Asymmetric, RequestSplit::Joint, req.len());
    let mut s = Session::new(cfg, policy).unwrap();
    let (port, server) = common::server::serve_shaped(pki, cfg.group, cfg.suite, ServerFault::None, Shape::Fixed);
    let front = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = front.local_addr().unwrap();
    let proxy = std::thread::spawn(move || withholding_proxy(front, port, 1));
    let mut tcp = std::net::TcpStream::connect(addr).unwrap();
    let timing =
        pqtlsn_mpc::Timing { first_byte: std::time::Duration::from_secs(3), response_idle: std::time::Duration::from_secs(1), ..Default::default() };
    let r = pqtlsn_mpc::notarize(&mut s, &mut tcp, common::HOST, &[pqtlsn_mpc::notarize::Request::new(&req, std::slice::from_ref(&cred))], timing);
    drop(tcp);
    let seen = server.join().unwrap();
    proxy.join().unwrap();
    let n = r.unwrap();
    // One request record, withheld: the server got the empty prefix of the request.
    assert_eq!(n.request_records.len(), 1);
    assert!(seen.request.is_empty(), "the server got {} bytes", seen.request.len());
    assert!(seen.response.is_empty() && n.response_records.is_empty());
    let v = Receipt::new(&n, s.seat_keys(), Disclose::ALL).verify().unwrap();
    assert_eq!(v.request_binding(), RequestBinding::Prover);
    assert_eq!(v.close_notify, Some(false));
    assert_ne!(v.http, Some(vec![Completeness::Complete]));
    // No proper prefix of the request is a complete HTTP/1.1 request.
    let complete = |r: &[u8]| {
        let Some(end) = r.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
        let head = String::from_utf8_lossy(&r[..end]).to_ascii_lowercase();
        let cl = head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
        r.len() >= end + 4 + cl
    };
    assert!(complete(&req) && (0..req.len()).all(|k| !complete(&req[..k])));
}

/// The key-update split in a quorum trusts one seat. Every seat holds `CATS_1`, and a connection
/// has one far end: with the seats in a chain (prover, seat 1, seat 2, server), seat 2 seals a
/// tail of its own and sends it to the server in place of the agreed one, under the prover's
/// credential, while seat 1, which saw the agreed tail go by, signs. So the configuration must name seat 2 as the seat holding the
/// server connection (without it the split is refused), and the receipt says so.
#[test]
fn the_wire_seat_of_a_quorum_can_replace_the_tail() {
    let _g = serial();
    let (req, cred) = request(2_000);
    let (pki, policy) = test_pki();
    let mut cfg = config(Engine::Authenticated, RequestSplit::KeyUpdate { ask_server: false }, 200);
    cfg.mode = Mode::Quorum { seats: 2, threshold: 2 };
    assert!(matches!(Session::unprepared(cfg, policy.clone()), Err(MpcError::Protocol(_))));
    cfg.wire_seat = Some(2);
    let (port, server) = common::server::serve_shaped(pki, cfg.group, cfg.suite, ServerFault::None, Shape::Fixed);
    let at_seat2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let seat2 = at_seat2.local_addr().unwrap();
    let (log2, relay2) = pqtlsn_mpc::relay::spawn(at_seat2, format!("127.0.0.1:{port}")).unwrap();
    let at_seat1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let seat1 = at_seat1.local_addr().unwrap();
    let (log1, relay1) = pqtlsn_mpc::relay::spawn(at_seat1, seat2.to_string()).unwrap();
    let mut s = Session::new(cfg, policy).unwrap();
    s.parties[1].wire_log = Some(log1);
    s.parties[2].wire_log = Some(log2);
    s.parties[2].party.inject_fault(Fault::ForgeTail);
    let mut tcp = std::net::TcpStream::connect(seat1).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(60))).unwrap();
    let r = pqtlsn_mpc::notarize(
        &mut s,
        &mut tcp,
        common::HOST,
        &[pqtlsn_mpc::notarize::Request::new(&req, std::slice::from_ref(&cred))],
        pqtlsn_mpc::Timing::default(),
    );
    drop(tcp);
    let seen = server.join().unwrap();
    let _ = relay1.join();
    let _ = relay2.join();
    let n = r.unwrap();
    // The server answered a request the seats did not agree; both seats signed the agreed one.
    assert_eq!(seen.request.len(), req.len());
    assert_ne!(seen.request, req);
    assert!(!seen.response.is_empty());
    let v = Receipt::new(&n, s.seat_keys(), Disclose::ALL).verify().unwrap();
    assert_eq!(v.signers.len(), 2);
    assert_eq!(v.request_binding(), RequestBinding::Seat(2));
}
