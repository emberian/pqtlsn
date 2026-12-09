//! What the session refuses: a second decapsulation, a deviating co-party, and what a malformed
//! server ciphertext leads to once the FO re-encryption is gone.

mod common;

use common::{key_schedule, server_key_exchange};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};

fn cfg(group: NamedGroup) -> Config {
    let mut c = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    c.max_request_len = 0;
    c
}

/// The ephemeral key decapsulates exactly once, also at run time and also for the clear engine.
#[test]
fn the_ephemeral_key_decapsulates_once() {
    let group = NamedGroup::MlKem768;
    let mut prg = Prg::from_os();
    let mut session = Session::new(cfg(group)).unwrap();
    let share = session.client_key_share().unwrap();
    assert!(matches!(session.client_key_share(), Err(MpcError::Protocol(_))), "one key share per session");
    let server = server_key_exchange(group, &share, &mut prg);
    let hello = prg.bytes(32);
    let first = session.handshake_secrets(&server.share, &hello).unwrap();
    let want = key_schedule(CipherSuite::ChaCha20Poly1305Sha256, &server.shared_secret, &hello, &hello);
    assert_eq!(first.server, want.shts);
    // A second ciphertext, even a perfectly valid one, is refused by every party.
    let again = server_key_exchange(group, &share, &mut prg);
    assert_eq!(session.handshake_secrets(&again.share, &hello).unwrap_err(), MpcError::KeyShareConsumed);

    let mut clear = ClearEngine::new(group, CipherSuite::ChaCha20Poly1305Sha256);
    let share = clear.client_key_share().unwrap();
    let server = server_key_exchange(group, &share, &mut prg);
    clear.handshake_secrets(&server.share, &hello).unwrap();
    assert_eq!(clear.handshake_secrets(&server.share, &hello).unwrap_err(), MpcError::KeyShareConsumed);
}

/// Without the FO check a malformed ciphertext is not rejected inside the MPC; it produces
/// handshake secrets unrelated to the server's, so the server's Finished cannot verify.
#[test]
fn a_malformed_ciphertext_yields_unrelated_secrets() {
    let group = NamedGroup::MlKem768;
    let mut prg = Prg::from_os();
    let mut session = Session::new(cfg(group)).unwrap();
    let share = session.client_key_share().unwrap();
    let mut server = server_key_exchange(group, &share, &mut prg);
    let hello = prg.bytes(32);
    let want = key_schedule(CipherSuite::ChaCha20Poly1305Sha256, &server.shared_secret, &hello, &hello);
    // Corrupt the ciphertext heavily: every coefficient of v moves.
    let n = server.share.len();
    for b in &mut server.share[n - 128..] {
        *b ^= 0x5a;
    }
    let got = session.handshake_secrets(&server.share, &hello).unwrap();
    assert_ne!(got.server, want.shts);
    assert_ne!(got.client, want.chts);
}

/// A notary that garbles a wrong row is caught by the prover's MAC check; a prover that lies
/// about an output is caught by the notary's label check. Neither side outputs handshake secrets.
#[test]
fn a_deviating_party_aborts_the_handshake() {
    for (cheater, fault, check) in [(1usize, Fault::GarbledRow, Check::Mac), (0, Fault::MaskedOutput, Check::Label)] {
        let group = NamedGroup::MlKem768;
        let mut prg = Prg::from_os();
        let mut session = Session::new(cfg(group)).unwrap();
        let share = session.client_key_share().unwrap();
        let server = server_key_exchange(group, &share, &mut prg);
        session.parties[cheater].party.fault = fault;
        let err = session.handshake_secrets(&server.share, &prg.bytes(32)).unwrap_err();
        assert_eq!(err, MpcError::Cheat { check, peer: Some(cheater) }, "{fault:?}");
        // The session is dead: nothing further can be derived from it.
        assert!(session.application_keys(&prg.bytes(32)).is_err());
    }
}

/// A party that cheats while the triples are made is caught before the TLS session starts.
#[test]
fn a_bad_triple_aborts_preprocessing() {
    let mut session = Session::unprepared(cfg(NamedGroup::MlKem768)).unwrap();
    session.parties[1].party.fault = Fault::TripleShare;
    assert_eq!(session.prepare().unwrap_err(), MpcError::Cheat { check: Check::Triple, peer: None });
    assert_eq!(session.pool(), (0, 0));
}
