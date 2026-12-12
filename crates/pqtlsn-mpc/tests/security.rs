//! What every party refuses: hellos that do not bind the joint key share, bytes shown to one
//! party and not another, a server flight that does not verify, a second decapsulation, and a
//! deviating co-party.

use pqtlsn_test_support as common;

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

/// Each party derives the transcript hash and the server share from the same hello bytes; a
/// prover that shows the seat a ServerHello other than its own is caught by the digest exchange,
/// before any garbled stage.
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

/// A notary that garbles wrong half-gate rows (before the `ClientHello`, where the handshake
/// stage is garbled) is caught by the prover's batch check of the AND gates (KRRW18) when the
/// handshake runs; a prover that announces a wrong masked AND output is caught by the notary's
/// half of the same check. The key share is gone either way.
#[test]
fn a_deviating_party_aborts_the_handshake() {
    use pqtlsn_mpc::party::{all_ok, run_all};
    use pqtlsn_mpc::session::SessionParty;
    let _g = serial();
    for (cheater, fault, check) in [(1usize, Fault::GarbledRow, Check::Garbling), (0, Fault::MaskedOutput, Check::Garbling)] {
        let group = NamedGroup::MlKem768;
        let (_, policy) = test_pki();
        let mut s = Session::unprepared(cfg(group), policy).unwrap();
        s.setup().unwrap();
        // Key generation honest; the deviation from the stages garbled ahead on.
        let share = all_ok(run_all(&mut s.parties, SessionParty::keygen)).unwrap().remove(0);
        s.parties[cheater].party.inject_fault(fault);
        all_ok(run_all(&mut s.parties, SessionParty::garble_ahead)).unwrap();
        let (ch, sh) = hellos(group, &share);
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

/// Study D2 (S3): a seat that inputs another transcript hash through the server `Finished` than
/// the one every other party holds would make `SATS_0`, the client keys and the SATS commitment
/// from it. Every party inputs the hash to the application stage, and its differ bits
/// (`PqTlsn.Circuit.Agree.differ_eval`), opened to every party, end the session there: no request
/// record is made, the server sees no request, and no seat signs a statement. Under both engines,
/// with one seat (against the prover) and with two (seat 2 against seat 1). The control: the
/// honest session's bits are clear, so it runs through.
#[test]
fn a_seat_with_another_transcript_hash_ends_the_session_at_the_application_stage() {
    use pqtlsn_mpc::session::Engine;
    let _g = serial();
    for (engine, mode, cheater) in [
        (Engine::Authenticated, Mode::TwoParty, 1),
        (Engine::Asymmetric, Mode::TwoParty, 1),
        (Engine::Authenticated, Mode::Quorum { seats: 2, threshold: 2 }, 2),
    ] {
        for fault in [Fault::None, Fault::WrongTranscript] {
            let (pki, policy) = test_pki();
            let mut c = cfg(NamedGroup::MlKem768);
            c.engine = engine;
            c.mode = mode;
            let mut s = Session::unprepared(c, policy).unwrap();
            s.parties[cheater].party.inject_fault(fault);
            s.prepare().unwrap();
            let (r, seen) = run_against_test_server(&mut s, pki, ServerFault::None, REQUEST, &[]);
            if fault == Fault::None {
                let n = r.unwrap_or_else(|e| panic!("{engine:?} {mode:?}: {e:?} {:?}", s.last_errors));
                assert_eq!(n.release.server_application_traffic_secret, seen.sats, "{engine:?} {mode:?}");
                continue;
            }
            assert_eq!(r.err(), Some(MpcError::Cheat { check: Check::PublicInput, peer: None }), "{engine:?} {mode:?}");
            assert_eq!(s.phases.last().map(|p| p.name), Some("application-keys"), "{engine:?} {mode:?}");
            assert!(seen.request.is_empty(), "{engine:?} {mode:?}: the server received no request");
            assert!(s.parties.iter().all(|p| p.request_records().is_empty() && p.signed_statement().is_none()), "{engine:?} {mode:?}");
        }
    }
}

/// GLM construction D at the session: under the response check the seat endorses exactly the
/// records the commit rule admitted of those it checked, by their commitment. A prover that shows
/// the seat any other records for its endorsement gets none, and nothing is committed; the honest
/// control commits the admitted records.
#[test]
fn a_prover_showing_other_records_than_the_checked_ones_gets_no_endorsement() {
    use pqtlsn_mpc::release::Ledger;
    use pqtlsn_mpc::session::{Engine, ResponseCheck};
    let _g = serial();
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        for fault in [Fault::None, Fault::OtherRecords] {
            let ledger = Ledger::new(std::time::Duration::from_secs(60));
            let context = [0x5c; 32];
            ledger.open(context);
            let mut c = cfg(NamedGroup::MlKem768);
            c.engine = engine;
            c.release = pqtlsn_wire::table::Release::Deferred;
            c.context = context;
            c.response_check = ResponseCheck::Tags;
            let (pki, policy) = test_pki();
            let mut s = Session::unprepared(c, policy).unwrap();
            s.parties[0].set_deferred_prover(ledger.prover());
            s.parties[1].set_deferred_seat(ledger.seat());
            s.parties[0].party.inject_fault(fault);
            s.prepare().unwrap();
            let (r, _) = run_against_test_server(&mut s, pki, ServerFault::None, REQUEST, &[]);
            let committed = ledger.entry(&context).unwrap().commitment;
            if fault == Fault::None {
                r.unwrap_or_else(|e| panic!("{engine:?}: {e:?} {:?}", s.last_errors));
                assert!(committed.is_some(), "{engine:?}: the honest session commits");
                continue;
            }
            // The seat's own refusal: it compared the records with the ones its check admitted.
            // (The endorsement also names their commitment, so even a seat that skipped the
            // comparison would leave the prover's true records unendorsed; the error says which
            // stopped it.)
            let refused = MpcError::Refused("the records to commit are not the ones the response check admitted");
            assert!(r.is_err(), "{engine:?}: other records got an endorsement");
            assert!(s.last_errors.iter().any(|e| e.as_ref() == Some(&refused)), "{engine:?}: {:?}", s.last_errors);
            assert_eq!(committed, None, "{engine:?}: nothing committed");
            assert!(s.parties.iter().all(|p| p.signed_statement().is_none()), "{engine:?}");
        }
    }
}

/// A deferred session (response check `check`) of `n` GETs against the kept-alive stand-in answering each in
/// three records, both parties in this process with a ledger, the prover under `fault`: the
/// session's result, whether the ledger holds a commitment, and the parties' last errors.
fn deferred_batch(
    engine: pqtlsn_mpc::session::Engine,
    n: usize,
    limit: (u32, u32),
    check: pqtlsn_mpc::session::ResponseCheck,
    fault: Fault,
) -> (Result<pqtlsn_mpc::Notarized, MpcError>, bool, Vec<Option<MpcError>>) {
    use pqtlsn_mpc::release::Ledger;
    let ledger = Ledger::new(std::time::Duration::from_secs(60));
    let context = [0x6b; 32];
    ledger.open(context);
    let mut c = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    c.engine = engine;
    c.release = pqtlsn_wire::table::Release::Deferred;
    c.response_check = check;
    c.context = context;
    (c.requests, c.max_request_len) = (n as u8, 96);
    (c.max_response_records, c.max_response_bytes) = limit;
    let (pki, policy) = test_pki();
    let mut s = Session::unprepared(c, policy).unwrap();
    s.parties[0].set_deferred_prover(ledger.prover());
    s.parties[1].set_deferred_seat(ledger.seat());
    s.parties[0].party.inject_fault(fault);
    s.prepare().unwrap();
    let timing = pqtlsn_mpc::Timing { request_gap: std::time::Duration::ZERO, ..Default::default() };
    let shape = common::server::Shape::KeepAlive(common::server::KeepAlive::three(600));
    let (r, _) = common::run_timed(&mut s, pki, ServerFault::None, shape, &common::gets(n), timing);
    let committed = ledger.entry(&context).unwrap().commitment.is_some();
    (r, committed, s.last_errors.clone())
}

/// Contract row "seat": a prover that makes fewer records than its list has (it skips the last
/// request's record and goes on to the response) gets no endorsement: the seat counts its records
/// against the list whose digest it bound, before it endorses. (Under `tags`, so that the commit
/// rule admits what the server answered to the requests it got: under `tags+close` the missing
/// last request leaves the stream without `close_notify` and the rule refuses first.) The
/// control, the same list with every record made, commits. Under both engines.
#[test]
fn a_seat_refuses_a_record_count_other_than_the_lists() {
    use pqtlsn_mpc::session::{Engine, ResponseCheck};
    let _g = serial();
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (r, committed, _) = deferred_batch(engine, 3, (u32::MAX, u32::MAX), ResponseCheck::Tags, Fault::None);
        r.unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
        assert!(committed, "{engine:?}: the honest list commits");
        let (r, committed, errors) = deferred_batch(engine, 3, (u32::MAX, u32::MAX), ResponseCheck::Tags, Fault::ShortList);
        assert!(r.is_err() && !committed, "{engine:?}: a short list got an endorsement");
        let refused = MpcError::Refused("a deferred session sends one record per request of its list, or a prover-held tail");
        assert_eq!(errors[1], Some(refused), "{engine:?}: {errors:?}");
    }
}

/// Contract row P11, checked: a prover that shows the seat a stream crossing the response limit
/// though the server's stayed within it (the `close_notify` dropped, forged records past the
/// limit, so that the stream would need no `close_notify`) gets no endorsement: the first forged
/// record fails its tag in the check and the commit rule refuses the stream. The control: the
/// honest stream, within the limit and closed, commits.
#[test]
fn a_padded_over_gets_no_endorsement() {
    use pqtlsn_mpc::session::{Engine, ResponseCheck};
    let _g = serial();
    // Two answers of three records and close_notify: seven records, within a limit of eight.
    let limit = (8, u32::MAX);
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (r, committed, _) = deferred_batch(engine, 2, limit, ResponseCheck::TagsAndClose, Fault::None);
        assert_eq!(r.unwrap_or_else(|e| panic!("{engine:?}: {e:?}")).response_over, pqtlsn_wire::records::Over::Within);
        assert!(committed, "{engine:?}");
        let (r, committed, errors) = deferred_batch(engine, 2, limit, ResponseCheck::TagsAndClose, Fault::PadOver);
        assert!(r.is_err() && !committed, "{engine:?}: a padded over got an endorsement");
        let refused = MpcError::Refused("the checked response breaks the commit rule");
        assert!(errors.iter().all(|e| e.as_ref() == Some(&refused)), "{engine:?}: {errors:?}");
    }
}

/// A deferred AES-128-GCM session with the response check (`tags+close`) against the stand-in
/// server answering under AES-128-GCM in three records (a ticket, the answer, `close_notify`), both
/// parties in this process with a ledger, party `cheater` deviating as `fault` in stage `stage` of
/// the check alone (0 the server keys, 1 the key stage, 2 the record stage: one segment): the
/// session's result, the ledger's entry, the parties' last errors, whether any party signed.
fn gcm_checked(
    engine: pqtlsn_mpc::session::Engine,
    fault: Option<(usize, pqtlsn_mpc::session::CheckFault, usize)>,
    context: [u8; 32],
) -> (Result<pqtlsn_mpc::Notarized, MpcError>, pqtlsn_mpc::release::Entry, Vec<Option<MpcError>>, bool) {
    use pqtlsn_mpc::release::Ledger;
    use pqtlsn_mpc::session::ResponseCheck;
    let ledger = Ledger::new(std::time::Duration::from_secs(60));
    ledger.open(context);
    let mut c = Config::new(NamedGroup::MlKem768, CipherSuite::Aes128GcmSha256, Mode::TwoParty);
    c.engine = engine;
    c.release = pqtlsn_wire::table::Release::Deferred;
    c.context = context;
    c.response_check = ResponseCheck::TagsAndClose;
    let (pki, policy) = test_pki();
    let mut s = Session::unprepared(c, policy).unwrap();
    s.parties[0].set_deferred_prover(ledger.prover());
    s.parties[1].set_deferred_seat(ledger.seat());
    if let Some((cheater, f, stage)) = fault {
        s.parties[cheater].inject_check_fault(f, stage);
    }
    s.prepare().unwrap();
    let (r, _) = common::run_shaped(
        &mut s,
        pki,
        ServerFault::None,
        server::Shape::Bytes(server::RESPONSE),
        &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[])],
    );
    let signed = s.parties.iter().any(|p| p.signed_statement().is_some());
    (r, ledger.entry(&context).unwrap(), s.last_errors.clone(), signed)
}

/// Deviations inside the stages of the AES-128-GCM response check, each armed for one stage of the
/// check and no other (`SessionParty::inject_check_fault`), in a deferred session against the
/// stand-in server under AES-128-GCM. Authenticated engine: a corrupted garbled row (the seat
/// garbles; in the key stage and in the record stage), a flipped output-mask share, a flipped opened
/// share, a wrong masked output: the honest party names the cheater by the engine's check
/// before any verdict opens, nothing is committed, nothing released or signed. Asymmetric engine
/// (the prover garbles, the seat evaluates): a seat returning a flipped verdict bit is caught by
/// the prover's equality test of the record stage; a prover sending a stage id for other public
/// data is refused by the seat at that stage; a prover garbling another function for the record
/// stage (its first AND gate negated) turns verdicts to fails, the commit rule refuses on both
/// sides; in each nothing is committed, released or signed. (A garbling that keeps the verdicts
/// is refused at the proof, before the seat releases: `tests/asymmetric.rs`.) The honest control
/// commits, releases and signs.
#[test]
fn deviations_in_the_gcm_check_stages_are_caught_as_each_engine_promises() {
    use pqtlsn_mpc::gtp::GtpFault;
    use pqtlsn_mpc::session::{CheckFault, Engine};
    let _g = serial();
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (r, entry, errors, signed) = gcm_checked(engine, None, [0x81; 32]);
        r.unwrap_or_else(|e| panic!("{engine:?}: {e:?} {errors:?}"));
        assert!(entry.commitment.is_some() && entry.release.is_some() && signed, "{engine:?}: the honest control");
    }
    let auth = [
        (1usize, Fault::GarbledRow, 1usize, Check::Garbling),
        (1, Fault::GarbledRow, 2, Check::Garbling),
        (1, Fault::OutputMask, 2, Check::Mac),
        (0, Fault::OutputMask, 2, Check::Mac),
        (1, Fault::OpenShare, 2, Check::Mac),
        (0, Fault::MaskedOutput, 2, Check::Garbling),
    ];
    for (n, (cheater, fault, stage, check)) in auth.into_iter().enumerate() {
        let (r, entry, errors, signed) =
            gcm_checked(Engine::Authenticated, Some((cheater, CheckFault::Authenticated(fault), stage)), [0x90 + n as u8; 32]);
        assert!(r.is_err(), "{fault:?} by {cheater} at stage {stage}: a receipt");
        assert_eq!(errors[1 - cheater], Some(MpcError::Cheat { check, peer: Some(cheater) }), "{fault:?} by {cheater} at stage {stage}: {errors:?}");
        assert!(
            entry.commitment.is_none() && entry.release.is_none() && !signed,
            "{fault:?} by {cheater} at stage {stage}: committed, released or signed"
        );
    }
    let refused = MpcError::Refused("the checked response breaks the commit rule");
    let asym = [
        (1usize, GtpFault::NotaryWrongOutput, MpcError::Cheat { check: Check::Label, peer: Some(1) }),
        (0, GtpFault::StageId, MpcError::Cheat { check: Check::PublicInput, peer: Some(0) }),
        (0, GtpFault::WrongFunction, refused),
    ];
    for (n, (cheater, fault, want)) in asym.into_iter().enumerate() {
        let (r, entry, errors, signed) = gcm_checked(Engine::Asymmetric, Some((cheater, CheckFault::Asymmetric(fault), 2)), [0xa0 + n as u8; 32]);
        assert!(r.is_err(), "{fault:?}: a receipt");
        assert_eq!(errors[1 - cheater], Some(want), "{fault:?}: {errors:?}");
        assert!(entry.commitment.is_none() && entry.release.is_none() && !signed, "{fault:?}: committed, released or signed");
    }
}
