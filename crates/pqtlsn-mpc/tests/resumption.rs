//! The resumption engine (Ticket to Hide, ePrint 2026/540; `pqtlsn_mpc::resumption`) end to end
//! against the offline server issuing and resuming tickets (`common::server::serve_resumption`):
//! sessions in both post-quantum groups, the clear reference doing the same resumption, and each
//! party's deviations refused.
//!
//! Run as `cargo test -p pqtlsn-mpc --features fault-injection --test resumption -- --test-threads=1`.

use pqtlsn_test_support as common;

use common::server::{ResumeFault, RESPONSE};
use common::{run_resumption, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::gtp::{NOTARY, PROVER};
use pqtlsn_mpc::quorum::{server_key_digest, verify_release, SignedMessage};
use pqtlsn_mpc::resumption::Cheat;
use pqtlsn_mpc::session::{Config, Engine, Mode};
use pqtlsn_mpc::{ClearEngine, Receipt, Session};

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
/// the server's, and the receipt names the engine, carries no hellos and zero transcript fields,
/// and the certificate chain the notary verified in its own connection.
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
    assert!(m.statement.hello_hash.iter().chain(&m.statement.handshake_hash).chain(&m.statement.server_handshake_traffic_secret).all(|b| *b == 0));
    assert_eq!(Some(m.statement.server_key), server_key_digest(&n.flight.certificate_chain));
    let receipt = Receipt::new(&n, session.seat_keys(), true);
    assert!(receipt.client_hello.is_empty() && receipt.server_hello.is_empty(), "no hellos leave the prover");
    let v = Receipt::from_bytes(&receipt.to_bytes()).unwrap().verify().unwrap();
    assert_eq!(v.engine, Engine::Resumption);
    assert!(!v.peek_resistant);
    assert_eq!(v.response_plaintext.as_deref(), Some(RESPONSE));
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
        assert!(n.statement.hello_hash.iter().all(|b| *b == 0));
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
