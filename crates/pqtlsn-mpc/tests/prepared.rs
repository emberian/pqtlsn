//! Prepared sessions end to end: links, base OTs, preprocessing, the key share and the stages
//! garbled ahead are made before a request exists; one `bind` names the request account, the
//! server, the template and the response check; the session then runs as any other and its
//! statement carries the bound session id.

use pqtlsn_test_support as common;

use common::server::ServerFault;
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::chain::{link_key_hash, ChainProver, ChainSeat, FakeChain};
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::identity::{JortsSeat, SeatIdentity};
use pqtlsn_mpc::quorum::{statement_digest, verify_release, ReleaseOrder, SignedMessage};
use pqtlsn_mpc::remote::{bind_prover, prepare_prover, serve_notary, NotaryConfig, NotaryLimits, Prepared, SeatKey, NOT_THE_SEAT};
use pqtlsn_mpc::session::{BindAt, Binding, Config, Engine, Mode, ResponseCheck, Session};
use pqtlsn_tls::flight::FlightPolicy;
use pqtlsn_tls::request::{encode_template, redact, template_digest};
use std::sync::Arc;
use std::time::Duration;

const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn template_of(request: &[u8]) -> [u8; 32] {
    let private = [bearer_range()];
    template_digest(&encode_template(&redact(request, &private), &private))
}

const ACCT: [u8; 32] = [0xac; 32];
const SUBMITTER_SEED: [u8; 32] = [0x5b; 32];
const SEAT: [u8; 32] = [0x5e; 32];
const OWNER: [u8; 32] = [0x0e; 32];

fn solana(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn seat_link() -> mldsa::SigningKey {
    mldsa::SigningKey::from_seed(&[7; 32])
}

fn prover_key() -> mldsa::SigningKey {
    mldsa::SigningKey::from_seed(&[8; 32])
}

fn config(engine: Engine, release: ReleaseOrder) -> Config {
    let mut c = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    c.engine = engine;
    c.release = release;
    c
}

fn refusal<T>(r: pqtlsn_mpc::error::Result<T>) -> &'static str {
    match r {
        Err(MpcError::Refused(why)) => why,
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("served"),
    }
}

/// A seat that lists the prover prepares sessions for it while the request does not exist; a bind
/// then gets exactly what a hello gets: refused for a request that is not claimed, for another
/// key's submitter signature, never sent to a far end that is not the request's seat; and for the
/// claimed request the session runs, the seat releases after the commitment, and the statement
/// the seat signed carries the session id of the binding.
fn a_prepared_session_serves_a_request_made_after_it(engine: Engine) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let chain = Arc::new(FakeChain::default());
    let jorts = || pqtlsn_crypto::jorts::JortsKey::generate([6; 32], [7; 20]);
    let journal = std::env::temp_dir().join(format!("pqtlsn-prepared-{engine:?}-{}", std::process::id()));
    let _ = std::fs::remove_file(&journal);
    let prover_digest = pqtlsn_crypto::keccak::sha3_256(&prover_key().public_key());
    let identity: Arc<SeatIdentity> = Arc::new(SeatIdentity { mldsa: seat_link(), jorts: Some(JortsSeat::new(jorts(), Some(&journal)).unwrap()) });
    let watch = ChainSeat {
        view: chain.clone(),
        poll: Duration::from_millis(5),
        timeout: Duration::from_secs(30),
        releaser: chain.clone(),
        owner: OWNER,
        min_seat_fee: 0,
        signer: identity.clone(),
        prover_accounts: Some(vec![(prover_digest, solana(&SUBMITTER_SEED))]),
    };
    let deferred = |seed: [u8; 32]| -> Option<Arc<dyn pqtlsn_mpc::release::DeferredProver>> {
        Some(Arc::new(ChainProver { view: chain.clone(), committer: chain.clone(), submitter: seed }))
    };
    let prepared = Prepared::new(2, 2, Duration::from_secs(300));
    let held = prepared.held.clone();
    let notary_policy = policy.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![Engine::Asymmetric, Engine::Authenticated],
        identity,
        limits: NotaryLimits { deferred: Some(Arc::new(watch)), prepared: Some(prepared), ..NotaryLimits::default() },
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, results) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        std::thread::scope(|s| {
            for c in listener.incoming().take(3) {
                let (tx, notary) = (tx.clone(), &notary);
                s.spawn(move || tx.send(serve_notary(c.unwrap(), notary, |_| {})).unwrap());
            }
        });
    });
    let seat = SeatKey::Keccak256(link_key_hash(&seat_link().public_key()));
    let prepare =
        || prepare_prover(config(engine, ReleaseOrder::ChainOrdered), std::net::TcpStream::connect(addr).unwrap(), prover_key(), seat).unwrap();
    let binding = Binding {
        context: ACCT,
        template: template_of(REQUEST),
        release: ReleaseOrder::ChainOrdered,
        response_check: ResponseCheck::Off,
        server_name: common::HOST.into(),
    };

    // Everything request-independent, with no request account on the chain at all.
    let mut session = prepare();
    assert!(!session.bound());
    session.prepare_ahead().unwrap();
    let prepared_sid = session.parties[0].party.sid;
    assert_eq!(held.held(), 1);

    // A bind for a request that is not claimed: what the hello says of it, and the session is over.
    let mut early = prepare();
    early.setup().unwrap();
    let why = refusal(bind_prover(&mut early, &binding, policy.clone(), deferred(SUBMITTER_SEED), seat));
    assert!(why.starts_with("the request account is not claimed"), "{why}");
    assert!(results.recv().unwrap().is_err());
    drop(early);

    // The request is created, claimed by the submitter, naming the seat.
    chain.add_seat(SEAT, OWNER, jorts().public_key(), &seat_link().public_key());
    chain.register(ACCT, solana(&SUBMITTER_SEED), 1_000, template_of(REQUEST));

    // Another key's signature on the bound session id is not the submitter's.
    let mut stranger = prepare();
    stranger.setup().unwrap();
    let why = refusal(bind_prover(&mut stranger, &binding, policy.clone(), deferred([0x42; 32]), seat));
    assert!(why.starts_with("the hello's Solana signature is missing or not by the request's submitter"), "{why}");
    assert!(results.recv().unwrap().is_err());
    drop(stranger);
    assert_eq!(held.held(), 1, "the two refused sessions hold no place");

    // A request whose seat account names another link key than the far end's: nothing is sent,
    // and the session is still whole.
    let other_seat = SeatKey::Keccak256([0x99; 32]);
    assert_eq!(
        bind_prover(&mut session, &binding, policy.clone(), deferred(SUBMITTER_SEED), other_seat).err(),
        Some(MpcError::Refused(NOT_THE_SEAT))
    );
    // The request's first record is prepared for before the bind, then the bind names it.
    session.garble_request(common::HOST, REQUEST, &[bearer_range()]).unwrap();
    let other = Binding { template: template_of(&REQUEST.to_ascii_lowercase()), ..binding.clone() };
    assert_eq!(
        bind_prover(&mut session, &other, policy.clone(), deferred(SUBMITTER_SEED), seat).err(),
        Some(MpcError::Refused("the session prepared another request than the binding names"))
    );
    bind_prover(&mut session, &binding, policy.clone(), deferred(SUBMITTER_SEED), seat).unwrap();
    assert!(session.bound());
    assert_eq!(held.held(), 0);
    assert_eq!(session.config().context, ACCT);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    verify_release(&[seat_link().public_key()], 1, &n.release).unwrap();
    let signed = SignedMessage::parse(&n.release.signed_message).unwrap();
    assert_eq!(signed.sid, binding.session_id(&prepared_sid), "the statement names the bound session id");
    assert_ne!(signed.sid, prepared_sid);
    assert_eq!(signed.statement.context, ACCT);
    assert_eq!(signed.statement.request_template, template_of(REQUEST));
    assert_eq!(signed.engine, engine);
    let digest = statement_digest(&n.release.signed_message).unwrap();
    assert_eq!(*chain.pending.lock().unwrap(), vec![(ACCT, digest, true)], "one commitment, released");
    println!("prover\n{}", session.report());
    drop(session);
    let report = results.recv().unwrap().unwrap();
    assert_eq!(report.signed.as_deref(), Some(&n.release.signed_message[..]));
    // The seat reports the configuration it ran: the bound one, not the prepared one.
    assert_eq!((report.cfg.context, report.cfg.response_check), (binding.context, binding.response_check));
    assert_ne!(report.cfg.context, config(engine, ReleaseOrder::ChainOrdered).context);
    let names: Vec<&str> = report.phases.iter().map(|p| p.name).collect();
    assert_eq!(
        names,
        [
            "links",
            "base-ot",
            "preprocessing",
            "keygen",
            "garble-ahead",
            "garble-request",
            "bind",
            "handshake",
            "server-flight",
            "application-keys",
            "request",
            "response",
            "release"
        ]
    );
    for p in &report.phases {
        println!(
            "  seat {:<18} {:>8.1} ms sent {:>10} B received {:>10} B {:>4} rounds",
            p.name,
            p.wall.as_secs_f64() * 1e3,
            p.traffic.bytes,
            p.traffic.received,
            p.traffic.rounds
        );
    }
    if engine == Engine::Asymmetric {
        let received = |name: &str| report.phases.iter().find(|p| p.name == name).unwrap().traffic.received;
        assert!(received("garble-request") > 100_000, "the request stage's tables crossed before the handshake");
    }
    let _ = std::fs::remove_file(&journal);
}

#[test]
fn a_prepared_asymmetric_session_serves_a_request_made_after_it() {
    a_prepared_session_serves_a_request_made_after_it(Engine::Asymmetric);
}

#[test]
fn a_prepared_authenticated_session_serves_a_request_made_after_it() {
    a_prepared_session_serves_a_request_made_after_it(Engine::Authenticated);
}

/// Every party in one process: a prepared session bound to one template encrypts no other, and
/// the refusal comes before the handshake has consumed anything; bound to the request it then
/// carries, it is notarized.
#[test]
fn a_bound_session_encrypts_only_the_template_it_was_bound_to() {
    let _g = serial();
    let session = |request: &[u8]| {
        let (pki, policy) = test_pki();
        let mut cfg = config(Engine::Asymmetric, ReleaseOrder::Relayed);
        cfg.bind = BindAt::Message;
        cfg.seal_links = false;
        let mut s = Session::unprepared(cfg, FlightPolicy::web(String::new(), 0)).unwrap();
        s.prepare_ahead().unwrap();
        let b = Binding {
            context: [3; 32],
            template: template_of(request),
            release: ReleaseOrder::Relayed,
            response_check: ResponseCheck::Off,
            server_name: common::HOST.into(),
        };
        let before = s.parties[0].party.sid;
        s.bind(&b, policy.clone()).unwrap();
        assert!(s.parties.iter().all(|p| p.party.sid == b.session_id(&before)), "every party moved to the bound session id");
        assert_eq!(s.bind(&b, policy).err(), Some(MpcError::Refused("a session is bound once")));
        (s, pki)
    };
    let other: Vec<u8> = REQUEST.to_vec().iter().map(|b| if *b == b'v' { b'w' } else { *b }).collect();
    let (mut s, pki) = session(&other);
    let (r, _) = run_against_test_server(&mut s, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(r.err(), Some(MpcError::Refused("the request is not the template the session was bound to")));
    assert!(!s.key_consumed_everywhere(), "refused before the handshake");
    let (mut s, pki) = session(REQUEST);
    let (r, seen) = run_against_test_server(&mut s, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap_or_else(|e| panic!("{e:?}: {:?} after {:?}", s.last_errors, s.phases.iter().map(|p| p.name).collect::<Vec<_>>()));
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.statement.context, [3; 32]);
}
