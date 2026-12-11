//! Mode A: the prover and one notary, end to end against a TLS 1.3 server built from the stock
//! primitives, over a real socket.

use pqtlsn_test_support as common;

use common::server::{ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::quorum::verify_release;
use pqtlsn_mpc::session::{Config, Mode, Session};

pub const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

pub fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn full_session(group: NamedGroup) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    // The server verified the client Finished and decrypted the request the MPC encrypted.
    assert!(seen.client_finished_ok);
    assert_eq!(seen.request, REQUEST);
    // The released secret is the server's, and it decrypts the committed response.
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    verify_release(&session.seat_keys(), 1, &n.release).unwrap();
    assert!(session.key_consumed_everywhere());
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
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.seal_links = false;
    let mut session = Session::new(cfg, policy).unwrap();
    run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]).0.unwrap();
    println!("{}", session.report());
}

/// Study T3: a deferred session that runs the response check makes the check's triples
/// (authenticated engine) and authenticated bits (both engines) in its preprocessing, for a
/// response of `respcheck::EXPECTED_RESPONSE`: against the test server's ticket, one HTTP record
/// and `close_notify`, no party makes another triple or bit once `prepare` has run, in the
/// `response` phase or any other. The control: an HTTP record of 12 KiB, longer than the expected
/// one, makes the rest of its ladder's bits on demand, which the same counters see.
#[test]
fn a_checked_session_of_the_expected_size_makes_nothing_after_its_preprocessing() {
    use common::server::Shape;
    use pqtlsn_mpc::release::Ledger;
    use pqtlsn_mpc::session::{Engine, ResponseCheck};
    let _g = serial();
    let mut long = b"HTTP/1.1 200 OK\r\nContent-Length: 12288\r\nConnection: close\r\n\r\n".to_vec();
    long.resize(long.len() + 12288, b'7');
    let long: &'static [u8] = Box::leak(long.into_boxed_slice());
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        for (shape, expected) in [(Shape::Fixed, true), (Shape::Bytes(long), false)] {
            let ledger = Ledger::new(std::time::Duration::from_secs(60));
            let context = [0x7a ^ u8::from(expected); 32];
            ledger.open(context);
            let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
            cfg.engine = engine;
            cfg.release = pqtlsn_wire::table::Release::Deferred;
            cfg.context = context;
            cfg.response_check = ResponseCheck::TagsAndClose;
            let (pki, policy) = test_pki();
            let mut s = Session::unprepared(cfg, policy).unwrap();
            s.parties[0].set_deferred_prover(ledger.prover());
            s.parties[1].set_deferred_seat(ledger.seat());
            s.prepare().unwrap();
            let made = |s: &Session| s.parties.iter().map(|p| (p.party.pre.made_triples, p.party.pre.made_abits)).collect::<Vec<_>>();
            let prepared = made(&s);
            let (r, _) = common::run_shaped(&mut s, pki, ServerFault::None, shape, REQUEST, &[bearer_range()]);
            let n = r.unwrap_or_else(|e| panic!("{engine:?} expected {expected}: {e:?} {:?}", s.last_errors));
            assert_eq!(n.response_records.len(), 3, "a ticket, the HTTP record, close_notify");
            if expected {
                let response = s.phases.iter().find(|p| p.name == "response").expect("a response phase");
                println!("{engine:?} response phase: {} bytes, {} rounds, {:?}", response.traffic.bytes, response.traffic.rounds, response.wall);
                assert_eq!(made(&s), prepared, "{engine:?}: material made after preprocessing");
            } else {
                assert!(made(&s).iter().zip(&prepared).all(|(a, b)| a.1 > b.1), "{engine:?}: the longer record's bits are made on demand");
            }
        }
    }
}
