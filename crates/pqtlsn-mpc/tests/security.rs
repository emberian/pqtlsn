//! What every party refuses: hellos that do not bind the joint key share, bytes shown to one
//! party and not another, a server flight that does not verify, a second decapsulation, and a
//! deviating co-party.

mod common;

use common::server::{self, ServerFault};
use common::{run_against_test_server, serial, test_pki, HOST};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};
use pqtlsn_tls::flight::{build_client_hello, FlightReader};
use pqtlsn_tls::record::{read_record, write_plain_record};
use pqtlsn_tls::wire::*;

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n";

fn cfg(group: NamedGroup) -> Config {
    let mut c = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    c.max_request_len = REQUEST.len();
    c
}

/// A `ClientHello` for `share` and a `ServerHello` answering it with a fresh encapsulation.
fn hellos(group: NamedGroup, share: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut prg = Prg::from_os();
    let sid = prg.seed();
    let ch = build_client_hello(HOST, group, share, &prg.seed(), &sid, &[b"http/1.1".to_vec()], &[CipherSuite::ChaCha20Poly1305Sha256]).unwrap();
    let kx = common::server_key_exchange(group, share, &mut prg);
    let mut body = vec![3, 3];
    body.extend_from_slice(&prg.seed());
    encode_vec8(&mut body, &sid);
    body.extend_from_slice(&[0x13, 0x03, 0]);
    let mut exts = EXT_SUPPORTED_VERSIONS.to_be_bytes().to_vec();
    exts.extend_from_slice(&[0, 2, 3, 4]);
    let mut ks = group.id().to_be_bytes().to_vec();
    encode_vec16(&mut ks, &kx.share);
    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    encode_vec16(&mut exts, &ks);
    encode_vec16(&mut body, &exts);
    (ch, handshake_message(HS_SERVER_HELLO, &body))
}

/// A session that has generated its key share, without preprocessing: the hello checks run
/// before any garbled stage, so none is needed.
fn keyed(group: NamedGroup, fault: Fault) -> (Session, Vec<u8>) {
    let (_, policy) = test_pki();
    let mut s = Session::unprepared(cfg(group), policy).unwrap();
    s.setup().unwrap();
    s.parties[0].party.inject_fault(fault);
    let share = s.client_key_share().unwrap();
    (s, share)
}

/// The prover substitutes a key share of its own in the ClientHello and skips its own check;
/// the seat refuses before any garbled stage, and the attempt has consumed every key share.
#[test]
fn a_clienthello_without_the_joint_share_is_refused_and_burns_the_key() {
    let group = NamedGroup::MlKem768;
    let (mut s, share) = keyed(group, Fault::SkipChecks);
    let mut other = share.clone();
    other[5] ^= 1;
    let (ch, sh) = hellos(group, &other);
    let evaluated = s.parties[1].party.pre.evaluated_ands;
    assert_eq!(s.handshake(&ch, &sh).unwrap_err(), MpcError::Cheat { check: Check::Transcript, peer: Some(0) });
    // The seat refused before the handshake stage: it evaluated no gate of it.
    assert_eq!(s.last_errors[1], Some(MpcError::Cheat { check: Check::Transcript, peer: Some(0) }));
    assert_eq!(s.parties[1].party.pre.evaluated_ands, evaluated, "no garbled stage ran");
    // No retry: every party's key share is gone, and a new key needs a new session.
    assert!(s.key_consumed_everywhere());
    let (ch, sh) = hellos(group, &share);
    assert!(s.handshake(&ch, &sh).is_err());
    assert!(matches!(s.client_key_share(), Err(MpcError::Protocol(_))));
}

/// The old seam took the transcript hash and the server share as two prover-supplied values.
/// Now each party derives both from the same bytes; a prover that shows the seat a ServerHello
/// other than its own is caught by the digest exchange, before any garbled stage.
#[test]
fn a_seat_shown_other_hellos_than_the_prover_uses_refuses() {
    let group = NamedGroup::MlKem1024;
    let (mut s, share) = keyed(group, Fault::RelayTamper);
    let (ch, sh) = hellos(group, &share);
    let evaluated = s.parties[1].party.pre.evaluated_ands;
    assert!(matches!(s.handshake(&ch, &sh).unwrap_err(), MpcError::Cheat { check: Check::Broadcast, .. }));
    // The seat names the prover.
    assert_eq!(s.last_errors[1], Some(MpcError::Cheat { check: Check::Broadcast, peer: Some(0) }));
    assert_eq!(s.parties[1].party.pre.evaluated_ands, evaluated);
    assert!(s.key_consumed_everywhere());
}

/// The same hellos pass when nobody deviates (the control for the two tests above).
#[test]
fn honest_hellos_pass_the_binding_check() {
    let _g = serial();
    let group = NamedGroup::MlKem768;
    let (mut s, share) = keyed(group, Fault::None);
    let (ch, sh) = hellos(group, &share);
    s.handshake(&ch, &sh).unwrap();
    assert!(s.key_consumed_everywhere());
}

fn flight_refused(fault: ServerFault) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg(NamedGroup::MlKem768), policy).unwrap();
    session.setup().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, fault, REQUEST, &[]);
    assert_eq!(r.unwrap_err(), MpcError::Refused("the server flight does not verify"), "{fault:?}");
    // Nothing reached the server after the flight, and nothing was signed or released.
    assert!(!seen.client_finished_ok && seen.request.is_empty());
    assert!(session.key_consumed_everywhere());
}

#[test]
fn a_bad_certificate_verify_is_refused() {
    flight_refused(ServerFault::BadCertificateVerify);
}

#[test]
fn a_bad_server_finished_is_refused() {
    flight_refused(ServerFault::BadFinished);
}

#[test]
fn a_certificate_for_another_name_is_refused() {
    flight_refused(ServerFault::WrongName);
}

/// Without the FO re-encryption, a ServerHello whose ciphertext is not the one the server keyed
/// from is not rejected inside the MPC: it yields handshake secrets unrelated to the server's, so
/// the first flight record does not open under the opened SHTS and the session ends there, with
/// the key share consumed and nothing sent to the server.
#[test]
fn a_tampered_ciphertext_ends_in_a_refused_flight() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg(NamedGroup::MlKem768), policy).unwrap();
    session.setup().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::CorruptCiphertext, REQUEST, &[]);
    assert_eq!(r.unwrap_err(), MpcError::Tls("cryptographic error: record authentication failed".into()));
    assert!(!seen.client_finished_ok && seen.request.is_empty());
    assert!(session.key_consumed_everywhere());
}

/// The prover shows the seat a different encrypted flight than it holds itself: caught by the
/// relay's digest comparison, before the seat verifies anything.
#[test]
fn a_flight_shown_differently_to_the_seat_is_refused() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg(NamedGroup::MlKem768), policy).unwrap();
    session.prepare().unwrap();
    // Tamper only the relays after the hellos.
    let group = session.config().group;
    let (port, server) = server::serve(pki, group, CipherSuite::ChaCha20Poly1305Sha256, ServerFault::None);
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let share = session.client_key_share().unwrap();
    let mut prg = Prg::from_os();
    let sid = prg.seed();
    let ch = build_client_hello(HOST, group, &share, &prg.seed(), &sid, &[b"http/1.1".to_vec()], &[CipherSuite::ChaCha20Poly1305Sha256]).unwrap();
    write_plain_record(&mut stream, CONTENT_HANDSHAKE, &ch).unwrap();
    let sh = read_record(&mut stream).unwrap().payload;
    let secrets = session.handshake(&ch, &sh).unwrap();
    let mut reader = FlightReader::new(CipherSuite::ChaCha20Poly1305Sha256, &secrets.server);
    let mut flight = Vec::new();
    while !reader.finished() {
        let r = read_record(&mut stream).unwrap();
        reader.push_record(&r).unwrap();
        flight.push(r.encode());
    }
    session.parties[0].party.inject_fault(Fault::RelayTamper);
    let phases = session.phases.len();
    assert!(matches!(session.server_flight(&flight).unwrap_err(), MpcError::Cheat { check: Check::Broadcast, .. }));
    assert_eq!(session.last_errors[1], Some(MpcError::Cheat { check: Check::Broadcast, peer: Some(0) }));
    // The failed phase moved no more than the relay's two rounds.
    assert!(session.phases[phases].traffic.rounds <= 2);
    drop(stream);
    let _ = server.join();
}

/// The clear engine refuses the same hellos and the same second decapsulation.
#[test]
fn the_clear_engine_applies_the_same_checks() {
    let group = NamedGroup::MlKem768;
    let (_, policy) = test_pki();
    let mut clear = ClearEngine::new(group, CipherSuite::ChaCha20Poly1305Sha256, policy);
    let share = clear.client_key_share().unwrap();
    let mut other = share.clone();
    other[0] ^= 1;
    let (ch, sh) = hellos(group, &other);
    assert!(matches!(clear.handshake(&ch, &sh), Err(MpcError::Refused(_))));
    let (ch, sh) = hellos(group, &share);
    assert_eq!(clear.handshake(&ch, &sh).unwrap_err(), MpcError::KeyShareConsumed);
}

/// A notary that garbles wrong half-gate rows is caught by the prover's batch check of the AND
/// gates (KRRW18); a prover that announces a wrong masked AND output is caught by the notary's
/// half of the same check. The key share is gone either way.
#[test]
fn a_deviating_party_aborts_the_handshake() {
    let _g = serial();
    for (cheater, fault, check) in [(1usize, Fault::GarbledRow, Check::Garbling), (0, Fault::MaskedOutput, Check::Garbling)] {
        let group = NamedGroup::MlKem768;
        let (_, policy) = test_pki();
        let mut s = Session::unprepared(cfg(group), policy).unwrap();
        s.setup().unwrap();
        let share = s.client_key_share().unwrap();
        let (ch, sh) = hellos(group, &share);
        s.parties[cheater].party.inject_fault(fault);
        assert_eq!(s.handshake(&ch, &sh).unwrap_err(), MpcError::Cheat { check, peer: Some(cheater) }, "{fault:?}");
        assert!(s.key_consumed_everywhere());
        assert!(s.application_keys().is_err());
    }
}

/// A party that cheats while the triples are made is caught before the TLS session starts.
#[test]
fn a_bad_triple_aborts_preprocessing() {
    let _g = serial();
    let (_, policy) = test_pki();
    let mut session = Session::unprepared(cfg(NamedGroup::MlKem768), policy).unwrap();
    session.parties[1].party.inject_fault(Fault::TripleShare);
    assert_eq!(session.prepare().unwrap_err(), MpcError::Cheat { check: Check::Triple, peer: None });
    assert_eq!(session.pool(), (0, 0));
}
