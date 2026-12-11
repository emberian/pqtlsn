//! The opened-inner-state key schedule (`pqtlsn_mpc::kschedule`) against review F1's attack, at
//! session level, through each engine that runs it.
//!
//! The attack: a party inputs another label's inner digest, so that a stage computes on the wrong
//! digest. At H2 it is the `derived` digest in the `c hs traffic` slot (without the gate Ms opens
//! `D` where `CHTS` belongs, and the notary derives the client write key); at A1, under two-party
//! chain-ordered release, the `c ap traffic` digest in the `s ap traffic` slot (without the gate
//! the release hands the notary `CATS_0` in place of `SATS_0`). Each test asserts that every
//! honest party refuses at that stage (`Cheat { PublicInput }`, the agreement flag), that no party
//! runs the next stage, and that no request record exists, at any party or at the server.
//!
//! The quorum is a 2-of-3 under the authenticated engine (the multi-party path, built and tested
//! by `tests/quorum.rs`; it is off the chain, which takes one seat).

use pqtlsn_test_support as common;

use common::server::ServerFault;
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::chain::FakeChain;
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::identity::{JortsSeat, SeatIdentity};
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::quorum::ReleaseOrder;
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};
use std::sync::Arc;

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: notary.test\r\nX-Token: secret\r\nConnection: close\r\n\r\n";
const PRIVATE: std::ops::Range<usize> = 44..50;
const PROVER: usize = 0;
const NOTARY: usize = 1;

const ACCT: [u8; 32] = [0xac; 32];
const SEAT: [u8; 32] = [0x5e; 32];
const OWNER: [u8; 32] = [0x0e; 32];

fn cfg(engine: Engine, mode: Mode) -> Config {
    let mut c = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, mode);
    c.engine = engine;
    c.max_request_len = REQUEST.len();
    c
}

/// Where the attack is refused: the stage whose flag is set, counted in key-schedule stages run.
#[derive(Clone, Copy, Debug)]
enum At {
    /// H2 (stage 2 of 5): Ms never runs, so `CHTS ‖ SHTS` never open and no client `Finished` exists.
    H2,
    /// A1 (stage 4 of 5): A2 never runs, so no client write key exists.
    A1,
}

fn refused(mut session: Session, pki: common::server::TestPki, cheater: usize, fault: Fault, at: At) {
    let label = format!("{:?} {:?}, party {cheater} {fault:?}", session.config().engine, session.config().mode);
    assert!(pqtlsn_mpc::kschedule::applies(session.config()), "{label}: the session runs the key-schedule stages");
    session.parties[cheater].party.inject_fault(fault);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[PRIVATE]);
    assert!(r.is_err(), "{label}: no receipt");
    for (p, e) in session.last_errors.iter().enumerate().filter(|(p, _)| *p != cheater) {
        assert_eq!(*e, Some(MpcError::Cheat { check: Check::PublicInput, peer: None }), "{label}: party {p} refuses at the flag");
    }
    let last = match at {
        At::H2 => 2,
        At::A1 => 4,
    };
    for (p, party) in session.parties.iter().enumerate() {
        assert_eq!(party.key_schedule_stages_run(), last, "{label}: party {p} stops at {at:?}");
        assert!(party.request_records().is_empty(), "{label}: party {p} holds no request record");
    }
    assert!(seen.request.is_empty(), "{label}: the server got {} request bytes", seen.request.len());
    if matches!(at, At::H2) {
        assert!(!seen.client_finished_ok, "{label}: no client Finished");
    }
}

fn session(engine: Engine, mode: Mode) -> (Session, common::server::TestPki) {
    let (pki, policy) = test_pki();
    (Session::new(cfg(engine, mode), policy).unwrap(), pki)
}

/// A two-party session under chain-ordered release for request account [`ACCT`] on a fake chain:
/// the notary's seat holds its Jorts key (journaled under `tag`) with [`OWNER`].
fn chain_ordered(engine: Engine, tag: &str) -> (Session, common::server::TestPki) {
    use pqtlsn_tls::request::{encode_template, redact, template_digest};
    let mut c = cfg(engine, Mode::TwoParty);
    c.release = ReleaseOrder::ChainOrdered;
    c.context = ACCT;
    let (pki, policy) = test_pki();
    let journal = std::env::temp_dir().join(format!("pqtlsn-kschedule-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_file(&journal);
    let key = pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]);
    let chain = Arc::new(FakeChain::default());
    let mldsa = pqtlsn_crypto::mldsa::SigningKey::generate(&mut Prg::from_os());
    chain.add_seat(SEAT, OWNER, key.public_key(), &mldsa.public_key());
    let submitter = [0x5b; 32];
    chain.register(
        ACCT,
        ed25519_dalek::SigningKey::from_bytes(&submitter).verifying_key().to_bytes(),
        1_000,
        template_digest(&encode_template(&redact(REQUEST, &[PRIVATE]), &[PRIVATE])),
    );
    let mut s = Session::unprepared(c, policy).unwrap();
    let id = Arc::new(SeatIdentity { mldsa, jorts: Some(JortsSeat::new(key, Some(&journal)).unwrap()) });
    s.set_identity(NOTARY, id.clone());
    s.parties[PROVER].set_deferred_prover(Arc::new(pqtlsn_mpc::chain::ChainProver { view: chain.clone(), committer: chain.clone(), submitter }));
    s.parties[NOTARY].set_deferred_seat(Arc::new(pqtlsn_mpc::chain::ChainSeat {
        view: chain.clone(),
        poll: std::time::Duration::from_millis(5),
        timeout: std::time::Duration::from_secs(20),
        releaser: chain,
        owner: OWNER,
        min_seat_fee: 0,
        signer: id,
        prover_accounts: None,
    }));
    s.prepare().unwrap();
    (s, pki)
}

/// Review F1 as found: the notary puts the `derived` digest in H2's `c hs traffic` slot.
#[test]
fn a_notary_with_another_labels_digest_is_refused_at_h2_authenticated() {
    let _g = serial();
    let (s, pki) = session(Engine::Authenticated, Mode::TwoParty);
    refused(s, pki, NOTARY, Fault::KsHandshakeLabel, At::H2);
}

/// The same notary as the evaluator of the asymmetric engine, choosing its OT inputs freely: it
/// decodes zeros and the flag.
#[test]
fn a_notary_with_another_labels_digest_is_refused_at_h2_asymmetric() {
    let _g = serial();
    let (s, pki) = session(Engine::Asymmetric, Mode::TwoParty);
    refused(s, pki, NOTARY, Fault::KsHandshakeLabel, At::H2);
}

/// The prover with the wrong digest: the notary's own copy refuses it.
#[test]
fn a_prover_with_another_labels_digest_is_refused_at_h2() {
    let _g = serial();
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (s, pki) = session(engine, Mode::TwoParty);
        refused(s, pki, PROVER, Fault::KsHandshakeLabel, At::H2);
    }
}

/// A 2-of-3 quorum whose seat 1 (the seat the withdrawn version took every digest from) cheats:
/// the prover's and the other seats' copies refuse it.
#[test]
fn a_quorum_seat_with_another_labels_digest_is_refused_at_h2() {
    let _g = serial();
    let (s, pki) = session(Engine::Authenticated, Mode::Quorum { seats: 3, threshold: 2 });
    refused(s, pki, 1, Fault::KsHandshakeLabel, At::H2);
}

/// The A1 route under two-party chain-ordered release: a notary that puts the `c ap traffic`
/// digest in the `s ap traffic` slot would receive `CATS_0` as its release output.
#[test]
fn a_notary_with_another_labels_digest_is_refused_at_a1_chain_ordered() {
    let _g = serial();
    for (engine, tag) in [(Engine::Authenticated, "a1-notary-auth"), (Engine::Asymmetric, "a1-notary-asym")] {
        let (s, pki) = chain_ordered(engine, tag);
        refused(s, pki, NOTARY, Fault::KsApplicationLabel, At::A1);
    }
}

/// The prover at A1, chain-ordered: refused the same way.
#[test]
fn a_prover_with_another_labels_digest_is_refused_at_a1_chain_ordered() {
    let _g = serial();
    for (engine, tag) in [(Engine::Authenticated, "a1-prover-auth"), (Engine::Asymmetric, "a1-prover-asym")] {
        let (s, pki) = chain_ordered(engine, tag);
        refused(s, pki, PROVER, Fault::KsApplicationLabel, At::A1);
    }
}
