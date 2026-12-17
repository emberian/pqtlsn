//! Mode B: the prover and a `(t, N)` quorum of notary seats, end to end over a socket, with the
//! release of the server traffic secret deferred until a quorum has signed the statement.

use pqtlsn_test_support as common;

use common::server::{ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::quorum::verify_release;
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};
use pqtlsn_mpc::{Disclose, Receipt, ReceiptExt};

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
    if let pqtlsn_mpc::quorum::Part::Shared { release, .. } = &mut other.part {
        *release = pqtlsn_wire::statement::Release::Relayed { resp_commit: [0xee; 32] };
    }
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
    Receipt::new(&n, session.seat_keys(), Disclose::ALL).verify().unwrap();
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
    let r = pqtlsn_mpc::notarize(
        &mut session,
        &mut tcp,
        common::HOST,
        &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[key_range()])],
        pqtlsn_mpc::Timing::default(),
    );
    drop(tcp);
    let seen = server.join().unwrap();
    let _ = relay.join();
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    assert_eq!(Receipt::new(&n, session.seat_keys(), Disclose::ALL).verify().unwrap().request_binding(), RequestBinding::Seat(1));
    println!("{}", session.report());
}

/// 2-of-3, every seat computing.
fn two_of_three() -> Config {
    Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 3, threshold: 2 })
}

/// Every seat computes (design D12), so a seat of the set that does not take part stops the
/// session before anything exists that it could release: no seat holds a share, a handshake
/// secret or a signed statement, and the prover holds no release. A seat that was absent from a
/// session therefore cannot sign an interpolated share of it later and be paid for it: the
/// session that reached a commitment ran with every seat.
#[test]
fn a_seat_that_does_not_take_part_stops_the_session_before_any_share_exists() {
    let _g = serial();
    for stopped in 1..=3 {
        let (pki, policy) = test_pki();
        let mut session = Session::unprepared(two_of_three(), policy).unwrap();
        session.parties[stopped].party.inject_fault(Fault::Stop);
        session.prepare().unwrap();
        let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
        assert!(r.is_err(), "seat {stopped} stopped and the session went on");
        for (k, p) in session.parties.iter().enumerate().skip(1) {
            assert!(p.clear_secrets().is_empty(), "seat {k} holds a secret of a session seat {stopped} left");
            assert!(p.signed_statement().is_none(), "seat {k} signed");
        }
    }
}

/// A seat that commits to a wrong share: with every seat computing its share carries a
/// commitment, which matches the wrong share, and a 2-of-3 set cannot decode around it (radius
/// zero); the `t`-subsets checked against the secret's commitment find the right pair and name it.
#[test]
fn a_wrongly_committed_share_is_found_through_the_secrets_commitment() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(two_of_three(), policy).unwrap();
    session.parties[3].party.inject_fault(Fault::WrongShareCommitted);
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    let n = r.unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.release.signatures.len(), 3);
    assert_eq!(n.release.corrected_seats, vec![2]);
    assert!(n.release.rejected_seats.is_empty());
}

/// The prover colluding with seat 1 shows seat 3 a forged response, and both send seat 3 the
/// digest of the forgery; seat 2's digest disagrees, so seat 3 stops the session at the relay:
/// nobody honest signs, and there is no receipt.
#[test]
fn a_prover_and_a_seat_get_no_receipt_for_a_forged_response() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(two_of_three(), policy).unwrap();
    session.parties[0].party.inject_fault(Fault::ForgeResponse);
    session.parties[1].party.inject_fault(Fault::Collude);
    session.prepare().unwrap();
    let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    assert!(r.is_err(), "{r:?}");
    assert!(session.parties[2].signed_statement().is_none() && session.parties[3].signed_statement().is_none());
}

/// Seat daemons from a roster on loopback TCP (the shape of seats on separate hosts), serving the
/// seats in `up`; the roster names `n` seats.
fn mesh_roster(policy: &pqtlsn_tls::flight::FlightPolicy, n: usize, up: &[usize]) -> pqtlsn_mpc::mesh::Roster {
    mesh_roster_under(policy, n, up, || pqtlsn_mpc::remote::NotaryLimits { puzzle_bits: 4, ..Default::default() })
}

/// [`mesh_roster`], each seat under its own `limits()`.
fn mesh_roster_under(
    policy: &pqtlsn_tls::flight::FlightPolicy,
    n: usize,
    up: &[usize],
    limits: impl Fn() -> pqtlsn_mpc::remote::NotaryLimits,
) -> pqtlsn_mpc::mesh::Roster {
    use pqtlsn_crypto::mldsa;
    use pqtlsn_mpc::daemon::{Admission, DaemonConfig, Deadlines};
    use pqtlsn_mpc::mesh::{peek_hello, serve_join, serve_seat, Hello, QuorumSeat, Roster, RosterSeat};
    use pqtlsn_mpc::remote::NotaryConfig;
    use pqtlsn_mpc::session::Engine;
    use std::sync::Arc;

    let listeners: Vec<std::net::TcpListener> = (0..n).map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let keys: Vec<mldsa::SigningKey> = (0..n as u8).map(|i| mldsa::SigningKey::from_seed(&[60 + i; 32])).collect();
    let roster = Roster {
        seats: listeners.iter().zip(&keys).map(|(l, k)| RosterSeat { address: l.local_addr().unwrap().to_string(), key: k.public_key() }).collect(),
        threshold: n / 2 + 1,
    };
    for (j, (l, k)) in listeners.into_iter().zip(keys).enumerate() {
        if !up.contains(&(j + 1)) {
            continue; // dropped: nothing listens at its address
        }
        let seat_policy = policy.clone();
        let notary = Arc::new(NotaryConfig {
            policy: Box::new(move |name| (name == seat_policy.server_name).then(|| seat_policy.clone())),
            engines: vec![Engine::Authenticated],
            identity: Arc::new(k),
            limits: limits(),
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
    roster
}

/// The quorum across processes' transport: three seat daemons, every seat computing, against the
/// offline server; all three sign.
#[test]
fn a_quorum_over_the_tcp_mesh_notarizes() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let roster = mesh_roster(&policy, 3, &[1, 2, 3]);
    let mut cfg = two_of_three();
    cfg.mode = roster.mode();
    let mut session = pqtlsn_mpc::mesh::connect_quorum(cfg, policy, &roster).unwrap();
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[key_range()]);
    let n = r.unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.release.signatures.len(), 3);
    println!("{}", session.report());
}

/// Audit N11, N14: a quorum seat holds the prover's key to its per-prover budget, as a pair's
/// seat does, and the stock quorum client presents a long-term key, so a seat that lists its
/// provers serves it. A key the seats do not list is refused; the listed key's session that ends
/// without a release is its failure at every seat, and under a budget of one failure its next
/// hello is refused.
#[test]
fn quorum_seats_serve_a_listed_key_and_hold_it_to_its_budget() {
    use pqtlsn_crypto::mldsa::SigningKey;
    use pqtlsn_mpc::remote::{NotaryLimits, ProverBudget, ProverLedger};
    let _g = serial();
    let (_, policy) = test_pki();
    let key = || SigningKey::from_seed(&[0x33; 32]);
    let listed = pqtlsn_crypto::keccak::sha3_256(&key().public_key());
    let budget = ProverBudget { sessions: 8, failures: 1, window: std::time::Duration::from_secs(60) };
    let roster = mesh_roster_under(&policy, 3, &[1, 2, 3], || NotaryLimits {
        puzzle_bits: 4,
        provers: Some(vec![listed]),
        per_prover: Some((budget, std::sync::Arc::new(ProverLedger::default()))),
        ..Default::default()
    });
    let mut cfg = two_of_three();
    cfg.mode = roster.mode();
    let refused = |e: Option<MpcError>, why: &str| matches!(e, Some(MpcError::Refused(r)) if r == why);
    let unlisted = pqtlsn_mpc::mesh::connect_quorum(cfg, policy.clone(), &roster).err();
    assert!(refused(unlisted.clone(), "the notary does not serve this prover's key"), "{unlisted:?}");
    drop(pqtlsn_mpc::mesh::connect_quorum_as(cfg, policy.clone(), &roster, key()).unwrap());
    // The seats book the hang-up when they read it.
    let failed = "too many of this prover's sessions at the notary ended without a release; refused until they leave the window";
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let again = pqtlsn_mpc::mesh::connect_quorum_as(cfg, policy.clone(), &roster, key()).err();
        if refused(again.clone(), failed) {
            break;
        }
        assert!(std::time::Instant::now() < until, "the key's unreleased session was not its failure: {again:?}");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// A roster seat whose daemon is down: the prover cannot open the mesh, so no session (and no
/// share) exists for it, or for the two seats that are up.
#[test]
fn a_roster_seat_that_is_down_stops_the_mesh_before_the_client_hello() {
    let _g = serial();
    let (_, policy) = test_pki();
    let roster = mesh_roster(&policy, 3, &[1, 2]);
    let mut cfg = two_of_three();
    cfg.mode = roster.mode();
    assert!(pqtlsn_mpc::mesh::connect_quorum(cfg, policy, &roster).is_err());
}
