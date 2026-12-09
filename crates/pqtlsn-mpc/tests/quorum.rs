//! Mode B: the prover and a `(t, N)` quorum of notary seats, end to end over a socket, with the
//! release of the server traffic secret deferred until a quorum has signed the statement.

mod common;

use common::server::{ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::quorum::{verify_release, SignedMessage};
use pqtlsn_mpc::session::{Committee, Config, HandshakeEngine, Mode, Session};
use pqtlsn_mpc::Receipt;

const REQUEST: &[u8] =
    b"POST /v1/messages HTTP/1.1\r\nHost: notary.test\r\nx-api-key: sk-quorum-SECRETSECRETSECRET\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

fn key_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(11).position(|w| w == b"x-api-key: ").unwrap() + 11;
    start..start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap()
}

#[test]
fn two_of_three_quorum_with_deferred_decryption() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 3, threshold: 2 });
    let mut session = Session::new(cfg, policy).unwrap();
    // One seat releases a share that breaks its commitment: two good shares remain.
    session.parties[3].party.inject_fault(Fault::WrongShareRelease);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.rejected_seats, vec![2]);
    assert_eq!(n.release.signatures.len(), 3);
    verify_release(&session.seat_keys(), 2, &n.release).unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    // Anti-reroll: the session attests exactly one response.
    let mut other = n.statement.clone();
    other.resp_ciphertext_commit = [0xee; 32];
    assert!(matches!(session.commit_and_release(&other), Err(MpcError::Refused(_))));
    println!("{}", session.report());
}

/// The hybrid group with three parties: the X25519 leg runs the multi-party ECtF.
#[test]
fn hybrid_group_with_two_seats() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 2, threshold: 2 });
    // Inside the request grammar every seat checks (`pqtlsn_tls::request`): a public request line,
    // `Connection: close`, the hidden bytes in a header value.
    let request = b"GET / HTTP/1.1\r\nHost: notary.test\r\nX-Token: secret\r\nConnection: close\r\n\r\n";
    cfg.max_request_len = request.len();
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, request, &[44..50]);
    let n = r.unwrap();
    assert_eq!(seen.request, request);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    println!("{}", session.report());
}

/// Five parties (3-of-4): the largest quorum with a Lean-emitted handshake program
/// (`handshake_mlkem_sha256_n5_k7`, 7-bit rounded shares). Every seat signs, any three release,
/// and the receipt verifies under the seats' keys.
#[test]
fn three_of_four_quorum() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let cfg = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 4, threshold: 3 });
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.signatures.len(), 4);
    verify_release(&session.seat_keys(), 3, &n.release).unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    Receipt::new(&n, session.seat_keys(), true).verify().unwrap();
    println!("{}", session.report());
}

/// `X25519MLKEM768` under `TLS_AES_256_GCM_SHA384` in a quorum: the SHA-384 key schedule with the
/// X25519 leg's multi-party ECtF, and the request under AES-256-GCM inside the computation.
#[test]
fn hybrid_group_sha384_with_two_seats() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::Aes256GcmSha384, Mode::Quorum { seats: 2, threshold: 2 });
    cfg.max_request_len = REQUEST.len();
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert!(seen.client_finished_ok);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    println!("{}", session.report());
}

/// A 2-of-3 quorum whose first seat holds the server connection ([`pqtlsn_mpc::relay`]) with the
/// whole request inside the computation: the seats sign that seat's name as the request binding,
/// and the receipt reports it.
#[test]
fn relayed_quorum_with_a_joint_request() {
    use pqtlsn_mpc::relay::RequestBinding;
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::Aes128GcmSha256, Mode::Quorum { seats: 3, threshold: 2 });
    cfg.max_request_len = REQUEST.len();
    cfg.wire_seat = Some(1);
    let (port, server) = common::server::serve(pki, cfg.group, cfg.suite, ServerFault::None);
    let front = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = front.local_addr().unwrap();
    let (log, relay) = pqtlsn_mpc::relay::spawn(front, format!("127.0.0.1:{port}")).unwrap();
    let mut session = Session::new(cfg, policy).unwrap();
    session.parties[1].wire_log = Some(log);
    let mut tcp = std::net::TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(60))).unwrap();
    let r = pqtlsn_mpc::notarize(&mut session, &mut tcp, common::HOST, REQUEST, &[key_range()], pqtlsn_mpc::Timing::default());
    drop(tcp);
    let seen = server.join().unwrap();
    let _ = relay.join();
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    assert_eq!(Receipt::new(&n, session.seat_keys(), true).verify().unwrap().request_binding, RequestBinding::Seat(1));
    println!("{}", session.report());
}

/// 2-of-3 whose committee is seats 1 and 2 (`f = 1`).
fn committee_of(seats: &[usize]) -> Config {
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 3, threshold: 2 });
    cfg.committee = Some(Committee::new(seats).unwrap());
    cfg
}

/// Three parties compute (the prover and seats 1, 2); seat 3 only checks, holds a share and signs.
/// Seat 1 releases a share that breaks its commitment, so the secret opens only if the share seat 3
/// received outside the computation is right.
#[test]
fn a_committee_of_two_computes_and_the_seat_outside_it_holds_a_share() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(committee_of(&[1, 2]), policy).unwrap();
    session.parties[1].party.inject_fault(Fault::WrongShareRelease);
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.rejected_seats, vec![0]);
    assert_eq!(n.release.signatures.len(), 3, "the seat outside the committee signs too");
    verify_release(&session.seat_keys(), 2, &n.release).unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    assert_eq!(SignedMessage::parse(&n.release.signed_message).unwrap().committee, vec![1, 2]);
    // Seat 3 ran no part of the computation.
    assert_eq!((session.parties[3].party.pre.evaluated_ands, session.parties[3].party.pre.made_triples), (0, 0));
    assert!(session.parties[1].party.pre.evaluated_ands > 0);
    let mut other = n.statement.clone();
    other.resp_ciphertext_commit = [0xee; 32];
    assert!(matches!(session.commit_and_release(&other), Err(MpcError::Refused(_))));
    println!("{}", session.report());
}

/// A seat outside the committee that holds a wrong share, or that goes away, cannot stop the
/// session: nobody waits on it, and the committee's two shares release.
#[test]
fn a_corrupt_or_stopped_seat_outside_the_committee_cannot_stop_the_session() {
    let _g = serial();
    for fault in [Fault::WrongShareCommitted, Fault::Stop] {
        let (pki, policy) = test_pki();
        let mut session = Session::unprepared(committee_of(&[1, 2]), policy).unwrap();
        session.parties[3].party.inject_fault(fault);
        session.prepare().unwrap();
        let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
        let n = r.unwrap_or_else(|e| panic!("{fault:?}: {e:?}"));
        assert_eq!(n.release.server_application_traffic_secret, seen.sats, "{fault:?}");
        if fault == Fault::Stop {
            assert_eq!(n.release.signatures.iter().map(|s| s.seat).collect::<Vec<_>>(), vec![0, 1]);
        } else {
            // Its share carries no commitment the prover can check; the secret's commitment finds it.
            assert_eq!(n.release.signatures.len(), 3);
            assert_eq!(n.release.corrected_seats, vec![2]);
        }
    }
}

/// A committee seat that goes away stops its session: the computation needs every committee seat,
/// and honest seats cannot agree who failed. The prover retries with a committee without it; that
/// session succeeds while the same seat, now outside the committee, is still gone.
#[test]
fn a_stopped_committee_seat_is_routed_around_by_the_next_committee() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut first = Session::unprepared(committee_of(&[1, 2]), policy).unwrap();
    first.parties[2].party.inject_fault(Fault::Stop);
    first.prepare().unwrap();
    let (r, _) = run_against_test_server(&mut first, pki, ServerFault::None, REQUEST, &[key_range()]);
    assert!(r.is_err());
    let (pki, policy) = test_pki();
    let mut retry = Session::unprepared(committee_of(&[1, 3]), policy).unwrap();
    retry.parties[2].party.inject_fault(Fault::Stop);
    retry.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut retry, pki, ServerFault::None, REQUEST, &[key_range()]);
    let n = r.unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.release.signatures.iter().map(|s| s.seat).collect::<Vec<_>>(), vec![0, 2]);
}

/// The prover colluding with committee seat 1 shows seat 3 a forged response, and both send seat 3
/// the digest of the forgery; seat 1 signs whatever the prover proposes. Seat 2's digest disagrees,
/// so seat 3 refuses the forgery, and the statement over it gets one signature, not two.
#[test]
fn a_prover_and_a_committee_seat_get_no_receipt_for_a_forged_response() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(committee_of(&[1, 2]), policy).unwrap();
    session.parties[0].party.inject_fault(Fault::ForgeResponse);
    session.parties[1].party.inject_fault(Fault::Collude);
    session.prepare().unwrap();
    let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    assert!(matches!(r, Err(MpcError::Refused("fewer than t seats signed the statement"))), "{r:?}");
    assert!(session.parties[1].signed_statement().is_some(), "the colluding seat signed the forgery");
    assert!(session.parties[2].signed_statement().is_none() && session.parties[3].signed_statement().is_none());
}

/// The committee across processes' transport: three seat daemons from a roster on loopback TCP
/// (the shape of seats on separate hosts), committee {1, 2}, against the offline server. Seat 3 is
/// reached only through the mesh, computes nothing, and still signs.
#[test]
fn a_committee_over_the_tcp_mesh_notarizes() {
    use pqtlsn_crypto::mldsa;
    use pqtlsn_mpc::daemon::{Admission, DaemonConfig, Deadlines};
    use pqtlsn_mpc::mesh::{connect_quorum, peek_hello, serve_join, serve_seat, Hello, QuorumSeat, Roster, RosterSeat};
    use pqtlsn_mpc::remote::{NotaryConfig, NotaryLimits};
    use pqtlsn_mpc::session::Engine;
    use std::sync::Arc;

    let _g = serial();
    let (pki, policy) = test_pki();
    let listeners: Vec<std::net::TcpListener> = (0..3).map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let keys: Vec<mldsa::SigningKey> = (0..3u8).map(|i| mldsa::SigningKey::from_seed(&[60 + i; 32])).collect();
    let roster = Roster {
        seats: listeners.iter().zip(&keys).map(|(l, k)| RosterSeat { address: l.local_addr().unwrap().to_string(), key: k.public_key() }).collect(),
        threshold: 2,
    };
    for (l, k) in listeners.into_iter().zip(keys) {
        let seat_policy = policy.clone();
        let notary = Arc::new(NotaryConfig {
            policy: Box::new(move |name| (name == seat_policy.server_name).then(|| seat_policy.clone())),
            engines: vec![Engine::Authenticated],
            identity: Arc::new(k),
            limits: NotaryLimits { puzzle_bits: 4, ..Default::default() },
        });
        let daemon =
            DaemonConfig { admission: Admission::new(4, usize::MAX), deadlines: Deadlines::default(), quorum: Some(QuorumSeat::new(roster.clone())) };
        std::thread::spawn(move || {
            for s in l.incoming() {
                let s = s.unwrap();
                let (notary, daemon) = (notary.clone(), daemon.clone());
                std::thread::spawn(move || match peek_hello(&s) {
                    Ok(Hello::Join) => serve_join(s, daemon.quorum.as_ref().unwrap()).map(drop),
                    Ok(_) => serve_seat(s, &notary, &daemon, |_| {}).map(drop),
                    Err(e) => Err(e),
                });
            }
        });
    }
    let mut cfg = committee_of(&[1, 2]);
    cfg.mode = roster.mode();
    let mut session = connect_quorum(cfg, policy, &roster).unwrap();
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    let n = r.unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.release.signatures.len(), 3);
    assert_eq!(SignedMessage::parse(&n.release.signed_message).unwrap().committee, vec![1, 2]);
    println!("{}", session.report());
}
