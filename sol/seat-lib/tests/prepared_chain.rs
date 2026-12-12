//! A prepared session bound to a request account made after it: the bind is admitted by the
//! chain seat's rule exactly as a hello is (a request that is not open, a submitter key the seat
//! does not serve with the prover's key, a far end that is not the seat are refused), and the
//! session then releases after the chain's commitment. (Prepared sessions as such: `pqtlsn-mpc`'s
//! `tests/prepared.rs`.)

use pqtlsn_test_support as common;

use common::server::ServerFault;
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::quorum::{statement_digest, verify_release, SignedMessage};
use pqtlsn_mpc::remote::{bind_prover, prepare_prover, serve_notary, NotaryConfig, NotaryLimits, Prepared, SeatKey, NOT_THE_SEAT};
use pqtlsn_mpc::session::{Binding, Config, Engine, Mode, ResponseCheck};
use pqtlsn_sol_seat::chain::{link_key_hash, session_context, solana_address, ChainProver, ChainSeat, FakeChain, FakeCommitter, Sessions};
use pqtlsn_sol_seat::jorts::JortsKey;
use pqtlsn_sol_seat::release_key::JortsSeat;
use pqtlsn_sol_wire::fees::Floors;
use pqtlsn_sol_wire::policy::SeatKind;
use pqtlsn_tls::request::{encode_template, redact, template_digest};
use pqtlsn_wire::table::Release;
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
    solana_address(seed)
}

/// The context of a session for [`ACCT`] submitted by the key of `seed`, on the default chain.
fn context(seed: &[u8; 32]) -> [u8; 32] {
    session_context(&FakeChain::default().cluster, &ACCT, &solana(seed), &SEAT)
}

fn seat_link() -> mldsa::SigningKey {
    mldsa::SigningKey::from_seed(&[7; 32])
}

fn prover_key() -> mldsa::SigningKey {
    mldsa::SigningKey::from_seed(&[8; 32])
}

fn config(engine: Engine, release: Release) -> Config {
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
/// then gets exactly what a hello gets: refused for a request that is not open, for a submitter
/// key the seat does not list with the prover's key, never sent to a far end that is not the seat;
/// and for the open request the session runs, the seat endorses, releases after the commitment, and
/// the statement the seat signed carries the session id of the binding.
fn a_prepared_session_serves_a_request_made_after_it(engine: Engine) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let chain = Arc::new(FakeChain::default());
    let jorts = || JortsKey::generate([6; 32], [7; 20], 10);
    let journal = std::env::temp_dir().join(format!("pqtlsn-prepared-{engine:?}-{}", std::process::id()));
    let _ = std::fs::remove_file(&journal);
    let prover_digest = pqtlsn_crypto::keccak::sha3_256(&prover_key().public_key());
    let identity = Arc::new(seat_link());
    let release_key = Arc::new(JortsSeat::new(jorts(), Some(&journal)).unwrap());
    let watch = ChainSeat {
        kind: SeatKind::Daemon,
        view: chain.clone(),
        poll: Duration::from_millis(5),
        releaser: chain.clone(),
        journal: None,
        address: SEAT,
        owner: OWNER,
        fees: Floors::NONE,
        release_key,
        prover_accounts: Some(vec![(prover_digest, solana(&SUBMITTER_SEED))]),
        sessions: Sessions::default(),
    };
    let deferred = |seed: [u8; 32]| -> Option<Arc<dyn pqtlsn_mpc::release::DeferredProver>> {
        let committer = Arc::new(FakeCommitter { chain: chain.clone(), submitter: solana(&seed) });
        Some(Arc::new(ChainProver { view: chain.clone(), committer, submitter: seed, request: ACCT, seat: SEAT }))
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
    let prepare = || prepare_prover(config(engine, Release::Deferred), std::net::TcpStream::connect(addr).unwrap(), prover_key(), seat).unwrap();
    // The limits the request account declares (a request created declaring none has the largest).
    let binding = Binding {
        context: context(&SUBMITTER_SEED),
        template: template_of(REQUEST),
        release: Release::Deferred,
        response_check: ResponseCheck::Off,
        max_response_records: u32::from(pqtlsn_sol_wire::account::request::LARGEST_RECORDS),
        max_response_bytes: pqtlsn_sol_wire::account::request::MAX_BUFFER,
        server_name: common::HOST.into(),
    };

    // Everything request-independent, with no request account on the chain at all.
    let mut session = prepare();
    assert!(!session.bound());
    session.prepare_ahead().unwrap();
    let prepared_sid = session.parties[0].party.sid;
    assert_eq!(held.held(), 1);

    // A bind for a request that is not there: what the hello says of it, and the session is over.
    let mut early = prepare();
    early.setup().unwrap();
    let why = refusal(bind_prover(&mut early, &binding, policy.clone(), deferred(SUBMITTER_SEED), seat));
    assert!(why.starts_with("the request account is not open"), "{why}");
    assert!(results.recv().unwrap().is_err());
    drop(early);

    // The request is created, any prover, listing the seat.
    chain.add_seat(SEAT, OWNER, jorts().public_key(), 10, &seat_link().public_key());
    chain.register(ACCT, [0x0d; 32], 1_000, template_of(REQUEST));

    // Another Solana key, proven over the bound session id (under the context that key would
    // sign), is not the one the seat's operator listed with this prover key.
    let mut stranger = prepare();
    stranger.setup().unwrap();
    let theirs = Binding { context: context(&[0x42; 32]), ..binding.clone() };
    let why = refusal(bind_prover(&mut stranger, &theirs, policy.clone(), deferred([0x42; 32]), seat));
    assert!(why.starts_with("the notary serves this prover's key only for sessions submitted by the Solana key"), "{why}");
    assert!(results.recv().unwrap().is_err());
    drop(stranger);
    assert_eq!(held.held(), 1, "the two refused sessions hold no place");
    // A pool request is authenticated-only: an asymmetric session serves the requester's own.
    if engine == Engine::Asymmetric {
        chain.register(ACCT, solana(&SUBMITTER_SEED), 1_000, template_of(REQUEST));
        chain.set_self_mode(ACCT);
    }

    // A seat account that names another link key than the far end's: nothing is sent,
    // and the session is still whole.
    let other_seat = SeatKey::Keccak256([0x99; 32]);
    assert_eq!(
        bind_prover(&mut session, &binding, policy.clone(), deferred(SUBMITTER_SEED), other_seat).err(),
        Some(MpcError::Refused(NOT_THE_SEAT))
    );
    // The request's first record is prepared for before the bind, then the bind names it.
    session.garble_request(common::HOST, &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[bearer_range()])]).unwrap();
    let other = Binding { template: template_of(&REQUEST.to_ascii_lowercase()), ..binding.clone() };
    assert_eq!(
        bind_prover(&mut session, &other, policy.clone(), deferred(SUBMITTER_SEED), seat).err(),
        Some(MpcError::Refused("the session prepared another request than the binding names"))
    );
    bind_prover(&mut session, &binding, policy.clone(), deferred(SUBMITTER_SEED), seat).unwrap();
    assert!(session.bound());
    assert_eq!(held.held(), 0);
    assert_eq!(session.config().context, context(&SUBMITTER_SEED));
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    verify_release(&[seat_link().public_key()], 1, &n.release).unwrap();
    let signed = SignedMessage::parse(&n.release.signed_message).unwrap();
    assert_eq!(signed.sid, binding.session_id(&prepared_sid), "the statement names the bound session id");
    assert_ne!(signed.sid, prepared_sid);
    assert_eq!(signed.statement.context, context(&SUBMITTER_SEED));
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
    assert_ne!(report.cfg.context, config(engine, Release::Deferred).context);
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

/// Item 1 (warm pool) at a chain seat under its daemon's memory budget: a prepared session is
/// booked at its hello (`daemon::prepared_memory`), a second one that would leave no room for a
/// running session is refused, and at the bind the booking moves to what the binding's limits need,
/// which the seat holds to the request account's. A request declaring 200 checked response records
/// needs more than the whole budget holds: the bind is refused as never admitted at that limit (a
/// smaller one fits) and the session gives its booking back. The same request declaring 3 records is bound by a session prepared in its place,
/// which endorses and releases after the chain's commitment.
#[test]
fn a_chain_seat_books_a_bound_prepared_session_by_its_requests_limits() {
    use pqtlsn_mpc::daemon::{prepared_memory, Admission, DaemonConfig, Deadlines};
    use pqtlsn_mpc::remote::serve_notary_admitted;
    use pqtlsn_mpc::session::BindAt;
    use pqtlsn_sol_wire::account::request as rq;
    let _g = serial();
    let (pki, policy) = test_pki();
    let chain = Arc::new(FakeChain::default());
    let jorts = || JortsKey::generate([6; 32], [7; 20], 10);
    let journal = std::env::temp_dir().join(format!("pqtlsn-prepared-budget-{}", std::process::id()));
    let _ = std::fs::remove_file(&journal);
    let prover_digest = pqtlsn_crypto::keccak::sha3_256(&prover_key().public_key());
    let watch = ChainSeat {
        kind: SeatKind::Daemon,
        view: chain.clone(),
        poll: Duration::from_millis(5),
        releaser: chain.clone(),
        journal: None,
        address: SEAT,
        owner: OWNER,
        fees: Floors::NONE,
        release_key: Arc::new(JortsSeat::new(jorts(), Some(&journal)).unwrap()),
        prover_accounts: Some(vec![(prover_digest, solana(&SUBMITTER_SEED))]),
        sessions: Sessions::default(),
    };
    let committer = Arc::new(FakeCommitter { chain: chain.clone(), submitter: solana(&SUBMITTER_SEED) });
    let prover: Arc<dyn pqtlsn_mpc::release::DeferredProver> =
        Arc::new(ChainProver { view: chain.clone(), committer, submitter: SUBMITTER_SEED, request: ACCT, seat: SEAT });
    let notary_policy = policy.clone();
    let notary = Arc::new(NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![Engine::Asymmetric],
        identity: Arc::new(seat_link()),
        limits: NotaryLimits {
            deferred: Some(Arc::new(watch)),
            prepared: Some(Prepared::new(2, 2, Duration::from_secs(300))),
            ..NotaryLimits::default()
        },
    });
    let cfg = config(Engine::Asymmetric, Release::Deferred);
    let one = prepared_memory(&cfg);
    // Room for one prepared session and a running one beside it, not for two prepared: and not for
    // the session of the largest limits (the asymmetric engine holds one segment of the check's
    // records and keeps 3 MiB of each past it, so only a limit near the largest exceeds it).
    let budget = one * 2;
    let largest = pqtlsn_mpc::session::Config {
        response_check: ResponseCheck::TagsAndClose,
        max_response_records: u32::from(rq::LARGEST_RECORDS),
        max_response_bytes: rq::MAX_BUFFER,
        max_response_len: pqtlsn_mpc::session::response_ceiling(u32::from(rq::LARGEST_RECORDS), rq::MAX_BUFFER),
        ..cfg
    };
    assert!(pqtlsn_mpc::daemon::session_memory(&largest) > budget, "the premise: the largest limits are beyond the budget");
    let admission = Admission::new(4, budget);
    let daemon = DaemonConfig { admission: admission.clone(), deadlines: Deadlines::default(), quorum: None };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, ends) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for c in listener.incoming() {
            let (notary, daemon, tx) = (notary.clone(), daemon.clone(), tx.clone());
            std::thread::spawn(move || tx.send(serve_notary_admitted(c.unwrap(), &notary, Some(&daemon), |_| {}).map(|r| r.signed.is_some())));
        }
    });
    let settle = |want: (usize, usize)| {
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while admission.in_use() != want && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(admission.in_use(), want);
    };
    // The requester's own request (an asymmetric session serves only that), checked.
    chain.add_seat(SEAT, OWNER, jorts().public_key(), 10, &seat_link().public_key());
    chain.register(ACCT, solana(&SUBMITTER_SEED), 1_000, template_of(REQUEST));
    chain.set_self_mode(ACCT);
    chain.set_check(ACCT, rq::CHECK_TAGS | rq::CHECK_CLOSE);
    let seat = SeatKey::Keccak256(link_key_hash(&seat_link().public_key()));
    let busy = "the notary is at its session cap or memory budget";
    let prepare = || {
        let mut s = prepare_prover(cfg, std::net::TcpStream::connect(addr).unwrap(), prover_key(), seat)?;
        s.prepare_ahead()?;
        s.garble_request(common::HOST, &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[bearer_range()])])?;
        Ok::<_, MpcError>(s)
    };
    let binding = |records: u16, bytes: u32| Binding {
        context: context(&SUBMITTER_SEED),
        template: template_of(REQUEST),
        release: Release::Deferred,
        response_check: ResponseCheck::TagsAndClose,
        max_response_records: u32::from(records),
        max_response_bytes: bytes,
        server_name: common::HOST.into(),
    };

    let mut held = prepare().unwrap();
    assert_eq!((admission.in_use(), admission.prepared()), ((1, one), 1));
    assert_eq!(refusal(prepare()), busy, "a second would leave no running session room");

    // The largest limits declared, as the request account says: beyond the whole budget, refused
    // at the bind, booking returned.
    chain.set_limits(ACCT, 1, rq::LARGEST_RECORDS, rq::MAX_BUFFER);
    assert_eq!(
        refusal(bind_prover(&mut held, &binding(rq::LARGEST_RECORDS, rq::MAX_BUFFER), policy.clone(), Some(prover.clone()), seat)),
        "the notary's whole memory budget holds no session of the response limit the prover declared; a smaller limit fits"
    );
    drop(held);
    settle((0, 0));
    assert_eq!(chain.pending.lock().unwrap().len(), 0, "nothing endorsed");

    // 3 records declared: bound in its place, booked for the bound session, released.
    chain.set_limits(ACCT, 1, 3, 16 << 10);
    let mut bound = prepare().unwrap();
    bind_prover(&mut bound, &binding(3, 16 << 10), policy.clone(), Some(prover.clone()), seat).unwrap();
    let bound_cfg = binding(3, 16 << 10).bound_config(&pqtlsn_mpc::session::Config { bind: BindAt::Message, ..cfg }).unwrap();
    assert_eq!((admission.in_use(), admission.prepared()), ((1, pqtlsn_mpc::daemon::session_memory(&bound_cfg)), 0));
    let (r, seen) = run_against_test_server(&mut bound, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    drop(bound);
    let seat_ends: Vec<_> = ends.try_iter().collect();
    let n = r.unwrap_or_else(|e| panic!("{e:?}; the seat's sessions ended {seat_ends:?}"));
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert!(chain.pending.lock().unwrap().iter().any(|(a, _, released)| *a == ACCT && *released), "released after the commitment");
    settle((0, 0));
    let _ = std::fs::remove_file(&journal);
}
