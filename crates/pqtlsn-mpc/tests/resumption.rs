//! The resumption engine (Ticket to Hide, ePrint 2026/540; `pqtlsn_mpc::resumption`) end to end
//! against the offline server issuing and resuming tickets (`common::server::serve_resumption`):
//! sessions in both post-quantum groups, the clear reference doing the same resumption, and each
//! party's deviations refused; then the same over the remote link (a seat serving the engine on
//! loopback TCP, `remote::{serve_notary, connect_prover_as}`), and a seat asked to hold the
//! connection refused at the hello.
//!
//! Run as `cargo test -p pqtlsn-mpc --features fault-injection --test resumption -- --test-threads=1`.

use pqtlsn_test_support as common;

use common::server::{ResumeFault, RESPONSE};
use common::{run_resumption, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::gtp::{NOTARY, PROVER};
use pqtlsn_mpc::quorum::{server_key_digest, signed_part, verify_release, Part, SignedMessage};
use pqtlsn_mpc::receipt::Attested;
use pqtlsn_mpc::resumption::Cheat;
use pqtlsn_mpc::session::{Config, Engine, Mode};
use pqtlsn_mpc::{ClearEngine, Disclose, Receipt, ReceiptExt, Session};
use pqtlsn_wire::statement::{Kind, NotaryPosition, Statement as WireStatement};

const REQUEST: &[u8] = b"GET /balance HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer s3cr3t-t0k3n-xyz\r\nConnection: close\r\n\r\n";

fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn resumption(group: NamedGroup) -> Config {
    let mut c = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    c.engine = Engine::Resumption;
    c.max_request_len = REQUEST.len();
    c
}

/// A whole session: the notary's ticket connection (relayed by the prover) issues a ticket, the
/// resumed connection carries the request the garbled stages encrypted, the released `SATS_0` is
/// the server's, and the statement is a resumed one (kind 3: no transcript, the notary off the
/// connection's path), whose receipt carries no hellos and the certificate chain the notary
/// verified in its own connection, and verifies, through its bytes, as the resumed shape.
fn resumption_session(group: NamedGroup) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::new(resumption(group), policy).unwrap();
    let (r, seen) = run_resumption(&mut session, pki, ResumeFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert!(seen.ticket.client_finished_ok, "the notary's full handshake completed");
    assert!(seen.binder_ok, "the prover offered the notary's ticket with a valid binder");
    assert!(seen.resumed.client_finished_ok);
    assert_eq!(seen.resumed.request, REQUEST, "the server decrypted the request the garbled stages encrypted");
    assert_eq!(n.release.server_application_traffic_secret, seen.resumed.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    verify_release(&session.seat_keys(), 1, &n.release).unwrap();
    let m = SignedMessage::parse(&n.release.signed_message).unwrap();
    assert_eq!(m.engine, Engine::Resumption);
    assert_eq!(m.statement.kind(), Kind::Resumed);
    assert!(matches!(m.statement.part, Part::Resumed { position: NotaryPosition::OffPath, .. }));
    // The signed part is the wire's kind 3, and reads back as itself.
    let head = signed_part(&n.release.signed_message).unwrap();
    let wire = WireStatement::from_bytes(head).unwrap();
    assert_eq!(head.len(), pqtlsn_wire::statement::RESUMED_LEN);
    assert_eq!(&wire.to_bytes()[..], head);
    assert_eq!(wire.resp_commit(), m.statement.resp_commit());
    assert_eq!(Some(m.statement.server_key), server_key_digest(&n.flight.certificate_chain));
    let receipt = Receipt::new(&n, session.seat_keys(), Disclose::ALL);
    assert_eq!(receipt.hellos, None, "no hellos leave the prover");
    let v = Receipt::from_bytes(&receipt.to_bytes()).unwrap().verify().unwrap();
    assert_eq!(v.attested, Attested::Resumed { privacy: NotaryPosition::OffPath });
    assert_eq!(v.engine(), Engine::Resumption);
    assert!(!v.peek_resistant() && v.response_bound);
    assert_eq!(v.response_plaintext.as_deref(), Some(RESPONSE));
    // The template the receipt carries is the one the seat signed, and frames the response.
    assert_eq!(
        (v.requests[0].method.as_str(), v.requests[0].template.as_slice()),
        ("GET", &pqtlsn_tls::request::redact(REQUEST, &[bearer_range()])[..])
    );
    assert_eq!(v.http, Some(vec![pqtlsn_tls::http::Completeness::Complete]));
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().proven(), "the notary signed after the proof");
    assert_eq!(session.pool().1, 0, "no AND triples");
    println!("{}", session.report());
}

#[test]
fn resumption_mlkem1024_session() {
    resumption_session(NamedGroup::MlKem1024);
}

#[test]
fn resumption_x25519mlkem768_session() {
    resumption_session(NamedGroup::X25519MlKem768);
}

/// The clear reference runs the same resumption against the same server (one party holding every
/// secret, decapsulating with the full FO transform): the server reads the request, the released
/// secret is the server's, the response opens.
#[test]
fn the_clear_engine_does_the_same_resumption() {
    for group in [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
        let (pki, policy) = test_pki();
        let mut clear = ClearEngine::new(group, CipherSuite::ChaCha20Poly1305Sha256, policy).resuming();
        let (r, seen) = run_resumption(&mut clear, pki, ResumeFault::None, REQUEST, &[bearer_range()]);
        let n = r.unwrap();
        assert!(seen.binder_ok);
        assert_eq!(seen.resumed.request, REQUEST);
        assert_eq!(n.release.server_application_traffic_secret, seen.resumed.sats);
        assert_eq!(n.response_plaintext, RESPONSE);
        assert_eq!(n.statement.kind(), Kind::Resumed);
    }
}

/// The server's misbehaviours the prover sees: no ticket (the ticket phase fails); a fall-back to
/// a full handshake (the prover refuses: no certificate check exists for that connection); a
/// wrong resumed `Finished`. None reaches a signature.
#[test]
fn server_faults_end_the_session_before_any_signature() {
    for fault in [ResumeFault::NoTicket, ResumeFault::FullHandshake, ResumeFault::BadFinished] {
        let _g = serial();
        let (pki, policy) = test_pki();
        let mut session = Session::new(resumption(NamedGroup::MlKem1024), policy).unwrap();
        let (r, _) = run_resumption(&mut session, pki, fault, REQUEST, &[bearer_range()]);
        assert!(r.is_err(), "{fault:?}");
        assert!(session.parties[NOTARY].signed_statement().is_none(), "{fault:?}");
    }
}

/// A prover whose session succeeds on the wire but which committed to the attested relation a
/// transcript hash other than its inner digests': the notary refuses at the proof.
#[test]
fn a_prover_attesting_another_transcript_hash_gets_no_receipt() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::new(resumption(NamedGroup::MlKem1024), policy).unwrap();
    session.parties[PROVER].inject_resumption_cheat(Cheat::WrongAttestedHash);
    let (r, seen) = run_resumption(&mut session, pki, ResumeFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.resumed.request, REQUEST, "the TLS session itself succeeded");
    assert!(r.is_err());
    assert_eq!(session.last_errors[NOTARY], Some(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) }));
    assert!(session.parties[NOTARY].signed_statement().is_none());
}

/// The paper's gap at session level: a prover that feeds the `"derived"` inner digest in the CHTS
/// slot (and so holds the master secret's salt during the session) is refused at the proof, and
/// nothing is signed.
#[test]
fn a_prover_feeding_the_derived_digest_gets_no_receipt() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::new(resumption(NamedGroup::MlKem1024), policy).unwrap();
    session.parties[PROVER].inject_resumption_cheat(Cheat::DerivedDigest);
    let (r, _) = run_resumption(&mut session, pki, ResumeFault::None, REQUEST, &[bearer_range()]);
    assert!(r.is_err());
    assert!(session.parties[NOTARY].signed_statement().is_none());
}

/// A notary that hands over a wrong inner HMAC state makes the prover's handshake secrets wrong:
/// the resumed flight does not decrypt (the driver's record layer fails first) or does not verify,
/// and the prover aborts before anything about its transcript depends on the notary's choice.
#[test]
fn a_notary_with_a_wrong_inner_state_is_caught_by_the_prover() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::new(resumption(NamedGroup::MlKem1024), policy).unwrap();
    session.parties[NOTARY].inject_resumption_cheat(Cheat::WrongInnerState);
    let (r, _) = run_resumption(&mut session, pki, ResumeFault::None, REQUEST, &[bearer_range()]);
    assert!(matches!(r, Err(MpcError::Tls(_) | MpcError::Refused(_))), "{r:?}");
    assert!(session.parties[NOTARY].signed_statement().is_none());
}

// ---- Over the remote link: the prover in this process, the seat behind `serve_notary` on
// loopback TCP, as `pqtlsn notary serve` with `resumption` among its engines serves it.

use pqtlsn_crypto::mldsa::SigningKey;
use pqtlsn_mpc::remote::{connect_prover_as, encode_config, serve_notary, NotaryConfig, NotaryLimits, NotaryReport, Upstream, MAGIC};
use pqtlsn_mpc::resumption::Cheat as Deviation;
use pqtlsn_wire::table::Rule;

/// What a remote session left: the prover's result, what the server saw, the seat keys, and the
/// seat's report.
struct Remote {
    prover: Result<pqtlsn_mpc::notarize::Notarized, MpcError>,
    seen: common::server::Resumed,
    seat_keys: Vec<Vec<u8>>,
    seat: Result<NotaryReport, MpcError>,
}

/// A seat serving the resumption engine under `limits`, on loopback.
fn seat(
    limits: NotaryLimits,
    policy: &pqtlsn_tls::flight::FlightPolicy,
) -> (std::net::SocketAddr, std::thread::JoinHandle<Result<NotaryReport, MpcError>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let np = policy.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| np.clone())),
        engines: vec![Engine::Resumption],
        identity: std::sync::Arc::new(SigningKey::from_seed(&[8; 32])),
        limits,
    };
    (addr, std::thread::spawn(move || serve_notary(listener.accept().unwrap().0, &notary, |_| {})))
}

/// One resumption session over the remote link: the prover deviating as `prover`, the seat as
/// `notary`, the server as `fault`.
fn remote_resumption(prover: Deviation, notary: Deviation, fault: ResumeFault) -> Remote {
    let _g = serial();
    let (pki, policy) = test_pki();
    let (addr, seat) = seat(NotaryLimits { resumption_cheat: notary, ..NotaryLimits::default() }, &policy);
    let stream = std::net::TcpStream::connect(addr).unwrap();
    let mut session = connect_prover_as(resumption(NamedGroup::MlKem1024), policy, stream, SigningKey::from_seed(&[9; 32])).unwrap();
    session.parties[PROVER].inject_resumption_cheat(prover);
    session.prepare().unwrap();
    let (r, seen) = run_resumption(&mut session, pki, fault, REQUEST, &[bearer_range()]);
    let seat_keys = session.seat_keys();
    drop(session);
    Remote { prover: r, seen, seat_keys, seat: seat.join().unwrap() }
}

/// The seat signed nothing (its report, or its error, says so).
fn signed_nothing(r: &Remote) -> bool {
    r.seat.as_ref().map_or(true, |rep| rep.signed.is_none())
}

/// A session with the seat in another process's place: the statement the seat signed is the
/// receipt's, kind 3, and the receipt verifies through its bytes as the resumed shape with the
/// notary off the connection's path; no hellos leave the prover.
#[test]
fn a_remote_resumption_session_gets_a_kind_three_receipt() {
    let r = remote_resumption(Deviation::None, Deviation::None, ResumeFault::None);
    let n = r.prover.unwrap_or_else(|e| panic!("prover {e:?}, seat {:?}", r.seat.as_ref().err()));
    assert_eq!(r.seen.resumed.request, REQUEST, "the server decrypted the request the garbled stages encrypted");
    assert_eq!(n.release.server_application_traffic_secret, r.seen.resumed.sats);
    let report = r.seat.unwrap();
    assert_eq!(report.signed.as_deref(), Some(&n.release.signed_message[..]), "the seat signed the receipt's statement");
    let head = signed_part(&n.release.signed_message).unwrap();
    assert_eq!(WireStatement::from_bytes(head).unwrap().kind(), Kind::Resumed);
    let receipt = Receipt::new(&n, r.seat_keys, Disclose::ALL);
    assert_eq!(receipt.hellos, None, "no hellos leave the prover");
    let v = Receipt::from_bytes(&receipt.to_bytes()).unwrap().verify().unwrap();
    assert_eq!(v.attested, Attested::Resumed { privacy: NotaryPosition::OffPath });
    assert_eq!(v.response_plaintext.as_deref(), Some(RESPONSE));
}

/// The server's three misbehaviours, over the remote link: none reaches the seat's signature.
#[test]
fn remote_server_faults_end_the_session_before_any_signature() {
    for fault in [ResumeFault::NoTicket, ResumeFault::FullHandshake, ResumeFault::BadFinished] {
        let r = remote_resumption(Deviation::None, Deviation::None, fault);
        assert!(r.prover.is_err(), "{fault:?}");
        assert!(signed_nothing(&r), "{fault:?}");
    }
}

/// The three cheats, over the remote link: a prover attesting another transcript hash, or feeding
/// the `"derived"` digest, is refused at the seat's proof check and gets no signature; a seat
/// handing over a wrong inner state is caught by the prover, which signs and releases nothing to
/// a statement.
#[test]
fn remote_cheats_get_no_receipt() {
    let r = remote_resumption(Deviation::WrongAttestedHash, Deviation::None, ResumeFault::None);
    assert_eq!(r.seen.resumed.request, REQUEST, "the TLS session itself succeeded");
    assert!(r.prover.is_err());
    assert!(matches!(r.seat, Err(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) })), "{:?}", r.seat.as_ref().err());
    let r = remote_resumption(Deviation::DerivedDigest, Deviation::None, ResumeFault::None);
    assert!(r.prover.is_err());
    assert!(signed_nothing(&r));
    let r = remote_resumption(Deviation::None, Deviation::WrongInnerState, ResumeFault::None);
    assert!(matches!(r.prover, Err(MpcError::Tls(_) | MpcError::Refused(_))), "{:?}", r.prover.as_ref().err());
    assert!(signed_nothing(&r));
}

/// A resumption session asking the seat to hold the server connection: the prover's own
/// configuration check refuses it before it dials, and a seat whose operator lets it hold
/// connections refuses a prover that asks anyway at the hello, by the table's
/// `ResumptionOffPath`, before any work. The position a resumed statement names is a fact of the
/// configuration the seat ran.
#[test]
fn a_seat_asked_to_hold_a_resumed_connection_refuses_at_the_hello() {
    let _g = serial();
    let (_, policy) = test_pki();
    let cfg = Config { wire_seat: Some(1), ..resumption(NamedGroup::MlKem1024) };
    let rule = Rule::ResumptionOffPath;
    assert_eq!(cfg.check(), Err(rule.why()));
    let (addr, seat) = seat(NotaryLimits { hold_connection: Some(Upstream::Port(443)), ..NotaryLimits::default() }, &policy);
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    let block = |s: &mut std::net::TcpStream, b: &[u8]| {
        use std::io::Write;
        s.write_all(&(b.len() as u32).to_be_bytes()).and_then(|()| s.write_all(b)).unwrap();
    };
    for b in [&MAGIC[..], &encode_config(&cfg), &SigningKey::from_seed(&[9; 32]).public_key(), &[3u8; 32], common::HOST.as_bytes()] {
        block(&mut s, b);
    }
    let verdict = {
        use std::io::Read;
        let mut l = [0u8; 4];
        s.read_exact(&mut l).unwrap();
        let mut v = vec![0u8; u32::from_be_bytes(l) as usize];
        s.read_exact(&mut v).unwrap();
        v
    };
    assert_eq!(verdict, rule.name().as_bytes());
    assert_eq!(seat.join().unwrap().unwrap_err(), MpcError::Refused(rule.why()), "the seat reports the table's message");
}
