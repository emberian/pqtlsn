//! Prepared sessions end to end: links, base OTs, preprocessing, the key share and the stages
//! garbled ahead are made before a request exists; one `bind` names the request account, the
//! server, the template and the response check; the session then runs as any other and its
//! statement carries the bound session id.

use pqtlsn_test_support as common;

use common::server::ServerFault;
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::quorum::{statement_digest, verify_release, SignedMessage};
use pqtlsn_mpc::release::{DeferredProver, Ledger, LedgerSeat, Verdict, LEDGER_VERDICTS};
use pqtlsn_mpc::remote::{bind_prover, prepare_prover, serve_notary, NotaryConfig, NotaryLimits, Prepared, SeatKey, NOT_THE_SEAT};
use pqtlsn_mpc::session::{BindAt, Binding, Config, Engine, Mode, ResponseCheck, Session};
use pqtlsn_tls::flight::FlightPolicy;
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

/// A prover whose admission block is another context's: what a prover that cannot prove its
/// place in the application sends.
struct Stranger(Arc<dyn DeferredProver>);

impl DeferredProver for Stranger {
    fn admission(&self, _cfg: &Config, sid: &[u8; 32]) -> pqtlsn_mpc::error::Result<Vec<u8>> {
        Ok(Ledger::admission(&[0x42; 32], sid).to_vec())
    }
    fn request(&self, cfg: &Config, template: &[u8; 32], count: usize) -> pqtlsn_mpc::error::Result<()> {
        self.0.request(cfg, template, count)
    }
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        self.0.response_admissible(records)
    }
    fn commit(&self, message: &[u8], endorsement: &[u8], records: &[Vec<u8>], pad: &[u8], salt: Option<&[u8; 32]>) -> pqtlsn_mpc::error::Result<()> {
        self.0.commit(message, endorsement, records, pad, salt)
    }
    fn verdicts(&self) -> &'static [Verdict] {
        self.0.verdicts()
    }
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

/// A seat that lists the prover prepares sessions for it while the deferred session's context does
/// not exist; a bind then gets exactly what a hello gets: refused for a context the application
/// does not serve, for another admission block, never sent to a far end that is not the named
/// seat; and for a served context the session runs, the seat releases after the commitment, and
/// the statement the seat signed carries the session id of the binding.
fn a_prepared_session_serves_a_request_made_after_it(engine: Engine) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let ledger = Ledger::new(Duration::from_secs(30));
    let prover_digest = pqtlsn_crypto::keccak::sha3_256(&prover_key().public_key());
    let identity = Arc::new(seat_link());
    let watch = LedgerSeat { ledger: ledger.clone(), provers: Some(vec![prover_digest]) };
    let deferred = || Some(ledger.prover());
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
    let seat = SeatKey::Keccak256({
        use pqtlsn_wire::Keccak;
        pqtlsn_crypto::keccak::Keccak256.hash(&seat_link().public_key())
    });
    let prepare = || prepare_prover(config(engine, Release::Deferred), std::net::TcpStream::connect(addr).unwrap(), prover_key(), seat).unwrap();
    let binding = Binding {
        context: ACCT,
        template: template_of(REQUEST),
        release: Release::Deferred,
        response_check: ResponseCheck::Off,
        max_response_records: u32::MAX,
        max_response_bytes: u32::MAX,
        server_name: common::HOST.into(),
    };

    // Everything request-independent, before the application serves the context at all.
    let mut session = prepare();
    assert!(!session.bound());
    session.prepare_ahead().unwrap();
    let prepared_sid = session.parties[0].party.sid;
    assert_eq!(held.held(), 1);

    // A bind for a context the application does not serve: what the hello says of it, and the
    // session is over.
    let mut early = prepare();
    early.setup().unwrap();
    let why = refusal(bind_prover(&mut early, &binding, policy.clone(), deferred(), seat));
    assert_eq!(why, LEDGER_VERDICTS[0].why);
    assert!(results.recv().unwrap().is_err());
    drop(early);

    // The application serves the context.
    ledger.open(ACCT);

    // Another context's admission block on the bound session id.
    let mut stranger = prepare();
    stranger.setup().unwrap();
    let why = refusal(bind_prover(&mut stranger, &binding, policy.clone(), Some(Arc::new(Stranger(ledger.prover()))), seat));
    assert_eq!(why, LEDGER_VERDICTS[1].why);
    assert!(results.recv().unwrap().is_err());
    drop(stranger);
    assert_eq!(held.held(), 1, "the two refused sessions hold no place");

    // A request whose seat account names another link key than the far end's: nothing is sent,
    // and the session is still whole.
    let other_seat = SeatKey::Keccak256([0x99; 32]);
    assert_eq!(bind_prover(&mut session, &binding, policy.clone(), deferred(), other_seat).err(), Some(MpcError::Refused(NOT_THE_SEAT)));
    // The request's first record is prepared for before the bind, then the bind names it.
    session.garble_request(common::HOST, &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[bearer_range()])]).unwrap();
    let other = Binding { template: template_of(&REQUEST.to_ascii_lowercase()), ..binding.clone() };
    assert_eq!(
        bind_prover(&mut session, &other, policy.clone(), deferred(), seat).err(),
        Some(MpcError::Refused("the session prepared another request than the binding names"))
    );
    bind_prover(&mut session, &binding, policy.clone(), deferred(), seat).unwrap();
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
    let entry = ledger.entry(&ACCT).unwrap();
    assert_eq!(entry.commitment.map(|c| c.0), Some(digest), "one commitment, of the signed statement");
    assert!(entry.release.is_some(), "released");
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
    // The stages' tables cross before the handshake: the prover garbles under the asymmetric
    // engine (the seat receives them), the seat under the authenticated engine (it sends them).
    let moved = |name: &str| {
        let t = &report.phases.iter().find(|p| p.name == name).unwrap().traffic;
        if engine == Engine::Asymmetric {
            t.received
        } else {
            t.bytes
        }
    };
    assert!(moved("garble-ahead") > 1_000_000, "the handshake and application stages' tables crossed before the handshake");
    assert!(moved("garble-request") > 100_000, "the request stage's tables crossed before the handshake");
}

#[test]
fn a_prepared_asymmetric_session_serves_a_request_made_after_it() {
    a_prepared_session_serves_a_request_made_after_it(Engine::Asymmetric);
}

#[test]
fn a_prepared_authenticated_session_serves_a_request_made_after_it() {
    a_prepared_session_serves_a_request_made_after_it(Engine::Authenticated);
}

/// A prover that says it committed and committed nothing.
struct Withholding(Arc<dyn DeferredProver>);

impl DeferredProver for Withholding {
    fn admission(&self, cfg: &Config, sid: &[u8; 32]) -> pqtlsn_mpc::error::Result<Vec<u8>> {
        self.0.admission(cfg, sid)
    }
    fn request(&self, cfg: &Config, template: &[u8; 32], count: usize) -> pqtlsn_mpc::error::Result<()> {
        self.0.request(cfg, template, count)
    }
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        self.0.response_admissible(records)
    }
    fn commit(&self, _: &[u8], _: &[u8], _: &[Vec<u8>], _: &[u8], _: Option<&[u8; 32]>) -> pqtlsn_mpc::error::Result<()> {
        Ok(())
    }
    fn verdicts(&self) -> &'static [Verdict] {
        self.0.verdicts()
    }
}

/// Over TCP: when the seat's application refuses the statement (here: no commitment within its
/// wait), the seat ends the session with the application's reason, which is what its daemon logs,
/// and the prover sees the seat abort; nothing is committed, released or signed.
#[test]
fn a_seat_whose_application_refuses_says_why() {
    use pqtlsn_mpc::remote::connect_prover_with;
    let _g = serial();
    let (pki, policy) = test_pki();
    let ledger = Ledger::new(Duration::from_secs(1));
    ledger.open(ACCT);
    let notary_policy = policy.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![Engine::Authenticated],
        identity: Arc::new(seat_link()),
        limits: NotaryLimits { deferred: Some(ledger.seat()), ..NotaryLimits::default() },
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let served = std::thread::spawn(move || serve_notary(listener.accept().unwrap().0, &notary, |_| {}));
    let seat = SeatKey::Keccak256({
        use pqtlsn_wire::Keccak;
        pqtlsn_crypto::keccak::Keccak256.hash(&seat_link().public_key())
    });
    let mut cfg = config(Engine::Authenticated, Release::Deferred);
    cfg.context = ACCT;
    let prover = Arc::new(Withholding(ledger.prover()));
    let mut session = connect_prover_with(cfg, policy, std::net::TcpStream::connect(addr).unwrap(), prover_key(), Some(prover), seat).unwrap();
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    assert_eq!(r.err(), Some(MpcError::PeerAborted), "the prover sees the seat end the session");
    drop(session);
    let seat_end = served.join().unwrap();
    assert_eq!(seat_end.err(), Some(MpcError::Refused("no commitment within the wait")), "the seat says why");
    assert_eq!(ledger.entry(&ACCT).unwrap(), pqtlsn_mpc::release::Entry::default(), "nothing committed, nothing released");
}

/// A seat whose application charges every deferred session to one key, `SUBMITTER`, whatever the
/// prover's ML-DSA key: as a chain seat charges the request's submitter.
struct Charging(LedgerSeat);

const SUBMITTER: [u8; 32] = [0x5b; 32];

impl pqtlsn_mpc::release::DeferredSeat for Charging {
    fn admit(
        &self,
        a: &pqtlsn_mpc::release::Admission<'_>,
    ) -> Result<(Box<dyn pqtlsn_mpc::release::SeatHold>, Option<[u8; 32]>), pqtlsn_mpc::release::Refusal> {
        self.0.admit(a).map(|(hold, _)| (hold, Some(SUBMITTER)))
    }
    fn prepares_for(&self, k: &[u8; 32]) -> Option<bool> {
        self.0.prepares_for(k)
    }
    fn verdicts(&self) -> &'static [Verdict] {
        self.0.verdicts()
    }
}

/// Study F11 and P5, over TCP: a deferred session is charged to the key the seat's application
/// names. A session that lost its request to another session's commitment (the seat's application
/// says [`pqtlsn_mpc::release::OTHER_COMMITMENT`]) is not that key's failure; a session the seat
/// endorsed and whose prover never committed (the seat's wait ends) is, and at a budget of one
/// failure the key's next hello is refused, from another ML-DSA key as well.
#[test]
fn a_deferred_session_is_charged_to_its_submitter_and_a_lost_race_is_not_its_failure() {
    use pqtlsn_mpc::release::OTHER_COMMITMENT;
    use pqtlsn_mpc::remote::{connect_prover_with, ProverBudget, ProverLedger};
    let _g = serial();
    const OTHER: [u8; 32] = [0xad; 32];
    let ledger = Ledger::new(Duration::from_millis(500));
    ledger.open(ACCT);
    ledger.open(OTHER);
    let budget = ProverBudget { sessions: 8, failures: 1, window: Duration::from_secs(60) };
    let charged = Arc::new(ProverLedger::default());
    let seat = SeatKey::Keccak256({
        use pqtlsn_wire::Keccak;
        pqtlsn_crypto::keccak::Keccak256.hash(&seat_link().public_key())
    });
    // One session for `context` by `key`, committing through `prover`: the prover's result and the
    // seat's.
    let run = |context: [u8; 32], key: mldsa::SigningKey, prover: Arc<dyn DeferredProver>| {
        let (pki, policy) = test_pki();
        let notary_policy = policy.clone();
        let notary = NotaryConfig {
            policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
            engines: vec![Engine::Asymmetric],
            identity: Arc::new(seat_link()),
            limits: NotaryLimits {
                deferred: Some(Arc::new(Charging(LedgerSeat { ledger: ledger.clone(), provers: None }))),
                per_prover: Some((budget, charged.clone())),
                ..NotaryLimits::default()
            },
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let served = std::thread::spawn(move || serve_notary(listener.accept().unwrap().0, &notary, |_| {}));
        let mut cfg = config(Engine::Asymmetric, Release::Deferred);
        cfg.context = context;
        let r = connect_prover_with(cfg, policy, std::net::TcpStream::connect(addr).unwrap(), key, Some(prover), seat).and_then(|mut session| {
            session.prepare()?;
            run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]).0
        });
        (r.map(drop), served.join().unwrap().map(drop))
    };
    // The control: an honest session commits and the seat releases.
    let (p, s) = run(ACCT, prover_key(), ledger.prover());
    p.unwrap();
    s.unwrap();
    // A second session for the same context: the seat endorses its statement, the prover cannot
    // commit over the first commitment, and the seat's application says another one won.
    let (p, s) = run(ACCT, prover_key(), ledger.prover());
    assert_eq!(p.err(), Some(MpcError::Refused("the context holds another commitment")));
    assert_eq!(s.err(), Some(MpcError::Refused(OTHER_COMMITMENT)));
    // Not a failure: the key still has its one failure, which a prover that never commits spends.
    let (p, s) = run(OTHER, prover_key(), Arc::new(Withholding(ledger.prover())));
    assert_eq!(p.err(), Some(MpcError::PeerAborted));
    assert_eq!(s.err(), Some(MpcError::Refused("no commitment within the wait")), "endorsed, never committed");
    assert_eq!(ledger.entry(&OTHER).unwrap(), pqtlsn_mpc::release::Entry::default());
    // The failure is the submitter's: its next session is refused at the hello, under another
    // ML-DSA key too.
    let (p, _) = run(OTHER, mldsa::SigningKey::from_seed(&[0x31; 32]), ledger.prover());
    assert_eq!(refusal(p), "too many of this prover's sessions at the notary ended without a release; refused until they leave the window");
}

/// Every party in one process: a prepared session bound to one template encrypts no other, and
/// the refusal comes before the handshake has consumed anything; bound to the request it then
/// carries, it is notarized.
#[test]
fn a_bound_session_encrypts_only_the_template_it_was_bound_to() {
    let _g = serial();
    let session = |request: &[u8]| {
        let (pki, policy) = test_pki();
        let mut cfg = config(Engine::Asymmetric, Release::Relayed);
        cfg.bind = BindAt::Message;
        cfg.seal_links = false;
        let mut s = Session::unprepared(cfg, FlightPolicy::web(String::new(), 0)).unwrap();
        s.prepare_ahead().unwrap();
        let b = Binding {
            context: [3; 32],
            template: template_of(request),
            release: Release::Relayed,
            response_check: ResponseCheck::Off,
            max_response_records: u32::MAX,
            max_response_bytes: u32::MAX,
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

/// A prover that, once handed the seat's endorsement, says so on `parked` and waits for `go`
/// before it commits: a prover that stalls between the endorsement and its commitment.
struct Parking {
    inner: Arc<dyn DeferredProver>,
    parked: std::sync::mpsc::SyncSender<()>,
    go: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl DeferredProver for Parking {
    fn admission(&self, cfg: &Config, sid: &[u8; 32]) -> pqtlsn_mpc::error::Result<Vec<u8>> {
        self.inner.admission(cfg, sid)
    }
    fn request(&self, cfg: &Config, template: &[u8; 32], count: usize) -> pqtlsn_mpc::error::Result<()> {
        self.inner.request(cfg, template, count)
    }
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        self.inner.response_admissible(records)
    }
    fn commit(&self, message: &[u8], endorsement: &[u8], records: &[Vec<u8>], pad: &[u8], salt: Option<&[u8; 32]>) -> pqtlsn_mpc::error::Result<()> {
        self.parked.send(()).unwrap();
        self.go.lock().unwrap().recv().unwrap();
        self.inner.commit(message, endorsement, records, pad, salt)
    }
    fn verdicts(&self) -> &'static [Verdict] {
        self.inner.verdicts()
    }
}

/// Round 3: a deferred session that endorsed and waits for its commitment holds no place in the
/// daemon's admission. A daemon admitting one session at a time serves a first session to its
/// endorsement; its prover then stalls before committing. Meanwhile the daemon books nothing for it
/// (the authenticated engine's state is freed: no session and no byte in use, one waiting), and a
/// second prover's session is admitted and served to its release. Then the first prover commits,
/// and its session is released too. Without the slot's return at the endorsement the second hello
/// is refused at the session cap.
#[test]
fn a_session_waiting_for_its_commitment_holds_no_daemon_slot() {
    use pqtlsn_mpc::daemon::{Admission, DaemonConfig, Deadlines};
    use pqtlsn_mpc::remote::{connect_prover_with, serve_notary_admitted};
    let _g = serial();
    // A test server of its own for each session, and a notary that trusts both.
    let ((first_pki, first_policy), (pki, policy)) = (test_pki(), test_pki());
    let ledger = Ledger::new(Duration::from_secs(600));
    let (first, second) = ([0xa1; 32], [0xa2; 32]);
    ledger.open(first);
    ledger.open(second);
    let mut notary_policy = policy.clone();
    notary_policy.roots = pqtlsn_tls::webpki::Roots::Custom(vec![first_pki.root_der.clone(), pki.root_der.clone()]);
    let notary = Arc::new(NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![Engine::Authenticated],
        identity: Arc::new(seat_link()),
        limits: NotaryLimits { deferred: Some(ledger.seat()), ..NotaryLimits::default() },
    });
    let admission = Admission::new(1, usize::MAX);
    let daemon = DaemonConfig { admission: admission.clone(), deadlines: Deadlines::default(), quorum: None };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seats = {
        let notary = notary.clone();
        std::thread::spawn(move || {
            let ends: Vec<_> = (0..2)
                .map(|_| {
                    let (stream, _) = listener.accept().unwrap();
                    let (notary, daemon) = (notary.clone(), daemon.clone());
                    std::thread::spawn(move || serve_notary_admitted(stream, &notary, Some(&daemon), |_| {}))
                })
                .collect();
            ends.into_iter().map(|t| t.join().unwrap()).collect::<Vec<_>>()
        })
    };
    let seat = SeatKey::Keccak256({
        use pqtlsn_wire::Keccak;
        pqtlsn_crypto::keccak::Keccak256.hash(&seat_link().public_key())
    });
    let connect = |context: [u8; 32], policy: &FlightPolicy, prover: Arc<dyn DeferredProver>| {
        let mut cfg = config(Engine::Authenticated, Release::Deferred);
        cfg.context = context;
        connect_prover_with(cfg, policy.clone(), std::net::TcpStream::connect(addr).unwrap(), prover_key(), Some(prover), seat)
    };
    let (parked_tx, parked) = std::sync::mpsc::sync_channel(1);
    let (go, go_rx) = std::sync::mpsc::channel();
    let parking = Arc::new(Parking { inner: ledger.prover(), parked: parked_tx, go: std::sync::Mutex::new(go_rx) });
    let mut stalled = connect(first, &first_policy, parking).unwrap();
    let stalled_run = std::thread::spawn(move || {
        stalled.prepare().unwrap();
        run_against_test_server(&mut stalled, first_pki, ServerFault::None, REQUEST, &[bearer_range()]).0
    });
    parked.recv_timeout(Duration::from_secs(600)).expect("the first session reaches its endorsement");
    // The seat frees the session's state and place right after its endorsement left.
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while admission.waiting() != 1 && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!((admission.in_use(), admission.waiting()), ((0, 0), 1), "a session waiting for its commitment books nothing but its wait");
    // A second session meanwhile: admitted under the cap of one, served to its release.
    let mut served = connect(second, &policy, ledger.prover()).expect("admitted while the first waits");
    assert_eq!(admission.in_use().0, 1);
    served.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut served, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(r.unwrap().release.server_application_traffic_secret, seen.sats);
    assert!(ledger.entry(&second).unwrap().release.is_some());
    drop(served);
    // The first prover commits at last: its session is released.
    go.send(()).unwrap();
    let n = stalled_run.join().unwrap().unwrap();
    verify_release(&[seat_link().public_key()], 1, &n.release).unwrap();
    assert!(ledger.entry(&first).unwrap().release.is_some());
    assert!(seats.join().unwrap().iter().all(Result::is_ok));
    assert_eq!((admission.in_use(), admission.waiting()), ((0, 0), 0));
}

/// Item 1 (warm pool), the seat's half, over TCP under a daemon's admission: a prepared session is
/// booked in the same budget as a running one, at what it holds until its bind
/// (`daemon::prepared_memory`). With a budget of two and a half such sessions, one prepared session
/// is held; a second is refused at its hello (it would leave no room for a running session), and a
/// session bound at its hello is admitted in the place kept beside the prepared one and served to
/// its release. A bind whose response limit needs more than the budget has left is refused and
/// gives the booking back; a session prepared after it binds to a served request in its place and
/// is released, its booking moved to the bound session's; one never bound gives its booking back at
/// the seat's limit.
#[test]
fn a_seat_books_prepared_sessions_in_its_budget_and_keeps_a_place_for_a_running_one() {
    use pqtlsn_mpc::daemon::{prepared_memory, Admission, DaemonConfig, Deadlines};
    use pqtlsn_mpc::remote::{connect_prover_with, serve_notary_admitted};
    let _g = serial();
    // One stand-in server key for every session of the test, which the seat's policy trusts.
    let (first, key_der) = common::server::pki_named(common::HOST);
    let (root, leaf) = (first.root_der.clone(), first.leaf_der().to_vec());
    let pki = || common::server::pki_from_der(root.clone(), leaf.clone(), &key_der);
    let policy = common::policy(&root);
    let ledger = Ledger::new(Duration::from_secs(60));
    let (prepared_ctx, hello_ctx) = ([0xb1; 32], [0xb2; 32]);
    ledger.open(prepared_ctx);
    ledger.open(hello_ctx);
    let prover_digest = pqtlsn_crypto::keccak::sha3_256(&prover_key().public_key());
    let cfg = config(Engine::Asymmetric, Release::Deferred);
    let one = prepared_memory(&pqtlsn_mpc::session::Config { bind: BindAt::Message, ..cfg });
    // A seat daemon whose prepared sessions stay unbound for at most `ttl`, admitting within a
    // budget of two and a half prepared sessions.
    let start = |ttl: Duration| {
        let notary_policy = policy.clone();
        let notary = Arc::new(NotaryConfig {
            policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
            engines: vec![Engine::Asymmetric],
            identity: Arc::new(seat_link()),
            limits: NotaryLimits {
                deferred: Some(Arc::new(LedgerSeat { ledger: ledger.clone(), provers: Some(vec![prover_digest]) })),
                prepared: Some(Prepared::new(2, 2, ttl)),
                ..NotaryLimits::default()
            },
        });
        let admission = Admission::new(4, one * 5 / 2);
        let daemon = DaemonConfig { admission: admission.clone(), deadlines: Deadlines::default(), quorum: None };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for c in listener.incoming() {
                let (notary, daemon) = (notary.clone(), daemon.clone());
                std::thread::spawn(move || serve_notary_admitted(c.unwrap(), &notary, Some(&daemon), |_| {}));
            }
        });
        (addr, admission)
    };
    let (addr, admission) = start(Duration::from_secs(600));
    let seat = SeatKey::Keccak256({
        use pqtlsn_wire::Keccak;
        pqtlsn_crypto::keccak::Keccak256.hash(&seat_link().public_key())
    });
    let prepare_at = |addr: std::net::SocketAddr| prepare_prover(cfg, std::net::TcpStream::connect(addr).unwrap(), prover_key(), seat);
    let prepare = || prepare_at(addr);
    let busy = "the notary is at its session cap or memory budget";
    let settle = |admission: &Admission, want: (usize, usize)| {
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while admission.in_use() != want && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(admission.in_use(), want);
    };
    let binding = |records: u32, bytes: u32| Binding {
        context: prepared_ctx,
        template: template_of(REQUEST),
        release: Release::Deferred,
        response_check: ResponseCheck::TagsAndClose,
        max_response_records: records,
        max_response_bytes: bytes,
        server_name: common::HOST.into(),
    };

    // One prepared session, booked whole; a second would leave no running session room.
    let mut held = prepare().unwrap();
    held.prepare_ahead().unwrap();
    assert_eq!((admission.in_use(), admission.prepared()), ((1, one), 1));
    assert_eq!(refusal(prepare()), busy);
    assert_eq!(admission.in_use(), (1, one), "the refused hello booked nothing");

    // The control: a session bound at its hello is admitted beside it and released.
    let mut running = connect_prover_with(
        pqtlsn_mpc::session::Config { context: hello_ctx, ..cfg },
        policy.clone(),
        std::net::TcpStream::connect(addr).unwrap(),
        prover_key(),
        Some(ledger.prover()),
        seat,
    )
    .unwrap();
    running.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut running, pki(), ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(r.unwrap().release.server_application_traffic_secret, seen.sats);
    assert!(ledger.entry(&hello_ctx).unwrap().release.is_some());
    drop(running);
    settle(&admission, (1, one));

    // A bind whose response limit lets the check read a thousand records (within the relayed
    // response the session was prepared for): more than the whole budget holds, so never admitted
    // at that limit (a smaller one fits). Refused, and the session's end gives its booking back.
    held.garble_request(common::HOST, &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[bearer_range()])]).unwrap();
    assert_eq!(
        refusal(bind_prover(&mut held, &binding(1000, 1 << 20), policy.clone(), Some(ledger.prover()), seat)),
        "the notary's whole memory budget holds no session of the response limit the prover declared; a smaller limit fits"
    );
    drop(held);
    settle(&admission, (0, 0));
    assert_eq!(admission.prepared(), 0);

    // Prepared again, bound to the served request with a limit the budget takes: its booking moves
    // to the bound session's, and the session is released.
    let preparing = std::time::Instant::now();
    let mut bound = prepare().unwrap();
    bound.prepare_ahead().unwrap();
    let prep = preparing.elapsed();
    bound.garble_request(common::HOST, &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[bearer_range()])]).unwrap();
    bind_prover(&mut bound, &binding(3, 16 << 10), policy.clone(), Some(ledger.prover()), seat).unwrap();
    assert_eq!(admission.prepared(), 0, "bound: a running session now");
    let bound_cfg = binding(3, 16 << 10).bound_config(&pqtlsn_mpc::session::Config { bind: BindAt::Message, ..cfg }).unwrap();
    let rebooked = pqtlsn_mpc::daemon::session_memory(&bound_cfg);
    assert_ne!(rebooked, one, "the bound limits are not the prepared ones");
    assert_eq!(admission.in_use(), (1, rebooked), "booked for the bound session, in place of the prepared booking");
    let (r, seen) = run_against_test_server(&mut bound, pki(), ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(r.unwrap().release.server_application_traffic_secret, seen.sats);
    assert!(ledger.entry(&prepared_ctx).unwrap().release.is_some());
    drop(bound);
    settle(&admission, (0, 0));

    // Never bound, at a seat that holds a prepared session for a short limit: the seat drops it at
    // its limit and its booking with it. The limit runs from the hello, so preparing counts
    // against it: it is four times what preparing took on this machine above (at least two
    // seconds), so a slow runner's preparation does not reach it.
    let ttl = (prep * 4).max(Duration::from_secs(2));
    let (short, admission) = start(ttl);
    let mut idle = prepare_at(short).unwrap();
    idle.prepare_ahead().unwrap();
    assert_eq!((admission.in_use(), admission.prepared()), ((1, one), 1));
    std::thread::sleep(ttl);
    settle(&admission, (0, 0));
    assert_eq!(admission.prepared(), 0);
}
