//! Sealed release (`pqtlsn_wire::table::Release::Sealed`, the statement's kind 4): the session
//! commits to the seat's masked secret in the computation, and nothing on the statement opens the
//! prover's pad.
//!
//! The application stage instantiates the Lean-emitted `masked_commit_h32`
//! (`PqTlsn.Circuit.Release.maskedCommit_eval`) on the output wires of `release_masked_h32`
//! (`PqTlsn.Circuit.Release.mask_eval`), in the pad commitment's place: the prover inputs no salt
//! and the statement carries `Keccak-256("pqtlsn/masked" || SATS_0 xor pad)`. Here a real
//! two-party session (both engines, the response check on, as a chain request runs it) is run
//! against the stand-in server with the reference application ([`Ledger`]), and its outputs go
//! through the functions the chain and a sealed answer's recipient use: the seat's release opens
//! the statement's masked commitment (`pqtlsn_sol_wire::release::opens_masked` is this digest);
//! the prover's pad, xor the release, opens the statement's SATS commitment to the server's own
//! secret; another pad does not; and the pad occurs nowhere in the statement message.

use pqtlsn_test_support as common;

use common::server::ServerFault;
use common::{serial, test_pki};
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::release::Ledger;
use pqtlsn_mpc::session::{application_stage, Config, Engine, Mode, ResponseCheck, Session};
use pqtlsn_wire::digest::{masked_commitment, sats_commitment};
use pqtlsn_wire::statement::Kind;
use pqtlsn_wire::table::Release;

const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_sealed_session_commits_to_the_masked_secret_and_never_to_the_pad() {
    let _g = serial();
    for (i, engine) in [Engine::Authenticated, Engine::Asymmetric].into_iter().enumerate() {
        let ledger = Ledger::new(std::time::Duration::from_secs(60));
        let context = [0x5e ^ i as u8; 32];
        ledger.open(context);
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.engine = engine;
        cfg.release = Release::Sealed;
        cfg.context = context;
        cfg.response_check = ResponseCheck::TagsAndClose;
        let (pki, policy) = test_pki();
        let mut s = Session::unprepared(cfg, policy).unwrap();
        s.parties[0].set_deferred_prover(ledger.prover());
        s.parties[1].set_deferred_seat(ledger.seat());
        s.prepare().unwrap();
        let (r, seen) = common::run_shaped(
            &mut s,
            pki,
            ServerFault::None,
            common::server::Shape::Fixed,
            &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[bearer_range()])],
        );
        let n = r.unwrap_or_else(|e| panic!("{engine:?}: {e:?} {:?}", s.last_errors));
        let st = &n.statement;
        assert_eq!((st.kind(), st.pad_commit()), (Kind::SharedSealed, None), "{engine:?}: a sealed statement names no pad commitment");
        let masked_commit = st.masked_commit().expect("a sealed statement's masked commitment");

        // What the application holds: the prover's pad with its commitment, the seat's release.
        let entry = ledger.entry(&context).unwrap();
        let (_, _, pad) = entry.commitment.expect("committed");
        let masked = entry.release.expect("released");
        // The chain's check at `Release`: the seat's masked secret opens the statement's commitment.
        assert_eq!(masked_commitment(&Keccak256, &masked), masked_commit, "{engine:?}");
        let mut other = masked.clone();
        other[0] ^= 1;
        assert_ne!(masked_commitment(&Keccak256, &other), masked_commit, "{engine:?}: one bit off is refused");
        // The recipient's check: masked xor pad opens the SATS commitment, to the server's secret.
        let sats: Vec<u8> = masked.iter().zip(&pad).map(|(m, p)| m ^ p).collect();
        assert_eq!(sats_commitment(&Keccak256, &sats), st.sats_commitment, "{engine:?}");
        assert_eq!(sats, seen.sats, "{engine:?}: the server's own SATS_0");
        let mut wrong = pad.clone();
        wrong[31] ^= 0x80;
        let not: Vec<u8> = masked.iter().zip(&wrong).map(|(m, p)| m ^ p).collect();
        assert_ne!(sats_commitment(&Keccak256, &not), st.sats_commitment, "{engine:?}: a wrong pad opens nothing");
        // The release alone is not the secret, and the statement the seat signed carries no pad.
        assert_ne!(masked, sats);
        assert!(!contains(&n.release.signed_message, &pad), "{engine:?}: the pad is in the statement message");
        assert!(!contains(&n.release.signed_message, &sats), "{engine:?}: SATS_0 is in the statement message");
        println!("{engine:?}\n{}", s.report());
    }
}

/// The cost of the masked commitment in the computation, against the deferred release it is a
/// variant of: the application stage's AND gates and inputs under each release order. Sealed
/// replaces the pad commitment's Keccak-f by the masked commitment's, and drops the prover's
/// 256-bit salt; both are one Keccak-f[1600] of the release, so the AND count is equal and the
/// sealed stage has 256 fewer inputs. The masked commitment by itself is the difference to a
/// relayed (no-commitment) one-seat stage.
#[test]
fn the_masked_commitment_costs_what_the_pad_commitment_cost() {
    let ands = |release: Release, engine: Engine| {
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        (cfg.release, cfg.engine) = (release, engine);
        let st = application_stage(&cfg, &vec![0; 256]);
        (st.circuit.ands, st.circuit.inputs.len())
    };
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (relayed, relayed_in) = ands(Release::Relayed, engine);
        let (deferred, deferred_in) = ands(Release::Deferred, engine);
        let (sealed, sealed_in) = ands(Release::Sealed, engine);
        println!(
            "SEALED_COST {{\"engine\":\"{engine:?}\",\"relayed_ands\":{relayed},\"deferred_ands\":{deferred},\"sealed_ands\":{sealed},\"masked_commit_ands\":{},\"deferred_inputs\":{deferred_in},\"sealed_inputs\":{sealed_in},\"relayed_inputs\":{relayed_in}}}",
            sealed - relayed
        );
        assert_eq!(sealed, deferred, "{engine:?}: one Keccak-f in place of another");
        assert_eq!(deferred_in, sealed_in + 256, "{engine:?}: no salt");
        assert!(sealed > relayed, "{engine:?}: the masked commitment is in the stage");
    }
}
