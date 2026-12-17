//! Mode A: the prover and one notary, end to end against a TLS 1.3 server built from the stock
//! primitives, over a real socket.

use pqtlsn_test_support as common;

use common::server::{ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::quorum::verify_release;
use pqtlsn_mpc::session::{Config, HandshakeEngine, Mode, Session};

pub const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

pub fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn full_session(group: NamedGroup) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    // The server verified the client Finished and decrypted the request the MPC encrypted.
    assert!(seen.client_finished_ok);
    assert_eq!(seen.request, REQUEST);
    // The released secret is the server's, and it decrypts the committed response.
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    verify_release(&session.seat_keys(), 1, &n.release).unwrap();
    assert!(session.key_consumed_everywhere());
    println!("{}", session.report());
}

#[test]
fn mlkem1024_pure_post_quantum_session() {
    full_session(NamedGroup::MlKem1024);
}

#[test]
fn x25519mlkem768_hybrid_session() {
    full_session(NamedGroup::X25519MlKem768);
}

/// `cargo test -p pqtlsn-mpc --test two_party -- --ignored unsealed --nocapture`: the same
/// session without the link encryption layer, to read off its cost.
#[test]
#[ignore = "measurement"]
fn unsealed_links_measurement() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.seal_links = false;
    let mut session = Session::new(cfg, policy).unwrap();
    run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]).0.unwrap();
    println!("{}", session.report());
}

/// Study T3: a deferred session that runs the response check makes the check's triples
/// (authenticated engine) and authenticated bits (both engines) in its preprocessing, for a
/// response of `pqtlsn_wire::records::EXPECTED_RESPONSE`: against the test server's ticket, one HTTP record
/// and `close_notify`, no party makes another triple or bit once `prepare` has run, in the
/// `response` phase or any other. The control: an HTTP record of 12 KiB, longer than the expected
/// one, makes the rest of its ladder's bits on demand, which the same counters see.
#[test]
fn a_checked_session_of_the_expected_size_makes_nothing_after_its_preprocessing() {
    use common::server::Shape;
    use pqtlsn_mpc::release::Ledger;
    use pqtlsn_mpc::session::{Engine, ResponseCheck};
    let _g = serial();
    let mut long = b"HTTP/1.1 200 OK\r\nContent-Length: 12288\r\nConnection: close\r\n\r\n".to_vec();
    long.resize(long.len() + 12288, b'7');
    let long: &'static [u8] = Box::leak(long.into_boxed_slice());
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        for (shape, expected) in [(Shape::Fixed, true), (Shape::Bytes(long), false)] {
            let ledger = Ledger::new(std::time::Duration::from_secs(60));
            let context = [0x7a ^ u8::from(expected); 32];
            ledger.open(context);
            let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
            cfg.engine = engine;
            cfg.release = pqtlsn_wire::table::Release::Deferred;
            cfg.context = context;
            cfg.response_check = ResponseCheck::TagsAndClose;
            let (pki, policy) = test_pki();
            let mut s = Session::unprepared(cfg, policy).unwrap();
            s.parties[0].set_deferred_prover(ledger.prover());
            s.parties[1].set_deferred_seat(ledger.seat());
            s.prepare().unwrap();
            let made = |s: &Session| s.parties.iter().map(|p| (p.party.pre.made_triples, p.party.pre.made_abits)).collect::<Vec<_>>();
            let prepared = made(&s);
            let (r, _) = common::run_shaped(&mut s, pki, ServerFault::None, shape, &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[bearer_range()])]);
            let n = r.unwrap_or_else(|e| panic!("{engine:?} expected {expected}: {e:?} {:?}", s.last_errors));
            assert_eq!(n.response_records.len(), 3, "a ticket, the HTTP record, close_notify");
            if expected {
                let response = s.phases.iter().find(|p| p.name == "response").expect("a response phase");
                println!("{engine:?} response phase: {} bytes, {} rounds, {:?}", response.traffic.bytes, response.traffic.rounds, response.wall);
                assert_eq!(made(&s), prepared, "{engine:?}: material made after preprocessing");
            } else {
                assert!(made(&s).iter().zip(&prepared).all(|(a, b)| a.1 > b.1), "{engine:?}: the longer record's bits are made on demand");
            }
        }
    }
}

/// A paced session of `requests` GETs against the kept-alive stand-in (`shape`), `cfg` with its
/// `requests` set: the session and what the server saw.
fn batch(
    cfg: Config,
    requests: usize,
    shape: common::server::KeepAlive,
) -> (pqtlsn_mpc::error::Result<pqtlsn_mpc::Notarized>, common::server::Seen, Session) {
    let (pki, policy) = test_pki();
    let mut s = Session::new(cfg, policy).unwrap();
    let timing = pqtlsn_mpc::Timing { request_gap: std::time::Duration::from_millis(200), ..Default::default() };
    let (r, seen) = common::run_timed(&mut s, pki, ServerFault::None, common::server::Shape::KeepAlive(shape), &common::gets(requests), timing);
    (r, seen, s)
}

/// Contract row "honest", the session's part: a list of four requests is four request records at
/// sequence numbers 0 to 3, one per request, sent on a clock over one kept-alive connection; the
/// server answers each in three records and closes after the last, whose request says
/// `Connection: close`; the opened stream splits into four whole answers by the templates' methods,
/// and the receipt carries the four templates under the list's digest. Under both engines.
#[test]
fn a_session_of_four_requests_makes_four_records() {
    use pqtlsn_mpc::session::Engine;
    use pqtlsn_tls::http::{completeness_each, Completeness};
    let _g = serial();
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        (cfg.engine, cfg.requests, cfg.max_request_len) = (engine, 4, 96);
        let (r, seen, s) = batch(cfg, 4, common::server::KeepAlive::three(600));
        let n = r.unwrap_or_else(|e| panic!("{engine:?}: {e:?} {:?}", s.last_errors));
        let list = common::gets(4);
        assert_eq!(n.request_records.len(), 4, "{engine:?}");
        assert_eq!((seen.answered, seen.request.clone()), (4, list.iter().flat_map(|r| r.text.clone()).collect::<Vec<u8>>()));
        assert_eq!(n.response_records.len(), 4 * 3 + 1, "three records an answer, then close_notify");
        assert!(n.response_close_notify);
        assert_eq!(completeness_each(&n.response_plaintext, &["GET"; 4]).unwrap(), [Completeness::Complete; 4]);
        assert_eq!(n.statement.request_template, pqtlsn_tls::request::list_digest(&list));
        assert_eq!(s.phases.iter().filter(|p| p.name == "request-next").count(), 3);
        let v = pqtlsn_mpc::ReceiptExt::verify(&<pqtlsn_mpc::Receipt as pqtlsn_mpc::ReceiptExt>::new(&n, s.seat_keys(), pqtlsn_mpc::Disclose::ALL))
            .unwrap();
        assert_eq!(v.requests.iter().map(|r| r.target.as_str()).collect::<Vec<_>>(), ["/item/0", "/item/1", "/item/2", "/item/3"]);
        assert_eq!(v.http, Some(vec![Completeness::Complete; 4]));
        println!("{engine:?}\n{}", s.report());
    }
}

/// One measured batch session: `n` GETs answered in `records` records of a `body`-byte body each,
/// two parties, deferred release with `tags+close` (the configuration of a chain request), the
/// stand-in server, no pacing (the cost of the computation, not of the clock). Prints the report
/// and one line of JSON per run.
fn measure_batch(engine: pqtlsn_mpc::session::Engine, n: usize, records: usize, body: usize) {
    use pqtlsn_mpc::release::Ledger;
    use pqtlsn_mpc::session::ResponseCheck;
    let ledger = Ledger::new(std::time::Duration::from_secs(60));
    let context = [n as u8 ^ (records as u8) << 6; 32];
    ledger.open(context);
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = engine;
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    cfg.response_check = ResponseCheck::TagsAndClose;
    cfg.context = context;
    cfg.requests = n as u8;
    cfg.max_request_len = 96;
    let (pki, policy) = test_pki();
    let mut s = Session::unprepared(cfg, policy).unwrap();
    s.parties[0].set_deferred_prover(ledger.prover());
    s.parties[1].set_deferred_seat(ledger.seat());
    s.prepare().unwrap();
    let shape = common::server::KeepAlive { records, body, too_many_at: None, close_after: None };
    let timing = pqtlsn_mpc::Timing { request_gap: std::time::Duration::ZERO, ..Default::default() };
    let (r, seen) = common::run_timed(&mut s, pki, ServerFault::None, common::server::Shape::KeepAlive(shape), &common::gets(n), timing);
    let notarized = r.unwrap_or_else(|e| panic!("{n} x {records}: {e:?} {:?}", s.last_errors));
    assert_eq!((seen.answered, notarized.response_records.len()), (n, n * records + 1));
    assert!(ledger.entry(&context).unwrap().commitment.is_some(), "committed");
    let pre = &s.parties[0].party.pre;
    let phases: Vec<String> = s
        .phases
        .iter()
        .map(|p| {
            format!(
                "{{\"phase\":\"{}\",\"wall_ms\":{:.1},\"bytes\":{},\"rounds\":{}}}",
                p.name,
                p.wall.as_secs_f64() * 1e3,
                p.traffic.bytes,
                p.traffic.rounds
            )
        })
        .collect();
    let response_bytes: usize = notarized.response_records.iter().map(Vec::len).sum();
    println!("{}", s.report());
    println!(
        "BATCH {{\"engine\":\"{engine:?}\",\"requests\":{n},\"records_per_response\":{records},\"body\":{body},\"response_records\":{},\"response_record_bytes\":{response_bytes},\"made_triples\":{},\"made_abits\":{},\"evaluated_ands\":{},\"phases\":[{}]}}",
        notarized.response_records.len(),
        pre.made_triples,
        pre.made_abits,
        pre.evaluated_ands,
        phases.join(",")
    );
}

/// Contract section 3: `PQTLSN_BATCH="1x3x1900 4x3x1900 ..."` (requests x records per response x
/// body bytes), authenticated engine unless `PQTLSN_BATCH_ENGINE=asymmetric`.
/// `cargo test --release -p pqtlsn-mpc --test two_party -- --ignored batch_cost --nocapture`
#[test]
#[ignore = "measurement"]
fn batch_cost_measurement() {
    let _g = serial();
    let engine = match std::env::var("PQTLSN_BATCH_ENGINE").as_deref() {
        Ok("asymmetric") => pqtlsn_mpc::session::Engine::Asymmetric,
        _ => pqtlsn_mpc::session::Engine::Authenticated,
    };
    let runs = std::env::var("PQTLSN_BATCH").unwrap_or_else(|_| "1x3x1900 4x3x1900 10x3x1900 22x3x1900 4x6x1900 4x3x7600".into());
    for run in runs.split_whitespace() {
        let v: Vec<usize> = run.split('x').map(|x| x.parse().unwrap()).collect();
        measure_batch(engine, v[0], v[1], v[2]);
    }
}

/// Contract rows N7 and R9, the session's part: a server that cuts its answers into many small
/// records crosses a declared record limit; the prover stops reading at the crossing record, keeps
/// it, the check runs on no more than the limit plus that one record, and the stream commits with
/// no `close_notify` (`tags+close`), its crossing computed by `pqtlsn_wire::records::over_limit`.
/// The same with a byte limit. The control: the same server under a limit it stays within
/// commits every record through `close_notify`. Under both engines.
#[test]
fn a_response_in_tiny_records_stops_at_the_record_limit() {
    use pqtlsn_mpc::release::Ledger;
    use pqtlsn_mpc::session::{Engine, ResponseCheck};
    use pqtlsn_wire::records::Over;
    let _g = serial();
    // Two answers of 21 records each (a head, then 20 pieces of a 600-byte body), close_notify.
    let shape = common::server::KeepAlive { records: 21, body: 600, too_many_at: None, close_after: None };
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        // The head record is 117 bytes framed and each piece 52: 400 bytes are crossed by record 6.
        for (limit, over, kept) in
            [((43, u32::MAX), Over::Within, 43), ((10, u32::MAX), Over::Crossed { at: 10 }, 11), ((u32::MAX, 400), Over::Crossed { at: 6 }, 7)]
        {
            let ledger = Ledger::new(std::time::Duration::from_secs(60));
            let context = [0x4e; 32];
            ledger.open(context);
            let mut cfg = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
            cfg.engine = engine;
            cfg.release = pqtlsn_wire::table::Release::Deferred;
            cfg.response_check = ResponseCheck::TagsAndClose;
            cfg.context = context;
            (cfg.requests, cfg.max_request_len) = (2, 96);
            (cfg.max_response_records, cfg.max_response_bytes) = limit;
            let (pki, policy) = test_pki();
            let mut s = Session::unprepared(cfg, policy).unwrap();
            s.parties[0].set_deferred_prover(ledger.prover());
            s.parties[1].set_deferred_seat(ledger.seat());
            s.prepare().unwrap();
            let timing = pqtlsn_mpc::Timing { request_gap: std::time::Duration::ZERO, ..Default::default() };
            let (r, _) = common::run_timed(&mut s, pki, ServerFault::None, common::server::Shape::KeepAlive(shape), &common::gets(2), timing);
            let n = r.unwrap_or_else(|e| panic!("{engine:?} {limit:?}: {e:?} {:?}", s.last_errors));
            assert_eq!((n.response_over, n.response_records.len()), (over, kept), "{engine:?} {limit:?}");
            assert_eq!(n.response_close_notify, over == Over::Within, "{engine:?} {limit:?}");
            let committed = ledger.entry(&context).unwrap().commitment.expect("committed");
            assert_eq!(committed.1.len(), kept, "{engine:?} {limit:?}: the committed records are the read ones");
            let lens: Vec<usize> = committed.1.iter().map(Vec::len).collect();
            assert_eq!(pqtlsn_wire::records::over_limit(lens, limit.0, limit.1), over);
        }
    }
}

/// Contract row P10: a session bound to a list (its digest in the binding) encrypts that list and
/// no other: the same requests reordered, one repeated in place of another, or one from outside
/// the list are refused before any request record exists, and the server receives nothing; the
/// bound list itself (the control) runs. Under both engines.
#[test]
fn a_request_outside_the_bound_list_is_refused() {
    use pqtlsn_mpc::session::{BindAt, Binding, Engine, ResponseCheck};
    use pqtlsn_tls::flight::FlightPolicy;
    let _g = serial();
    let list = common::gets(3);
    let outside = common::gets(10).pop().unwrap();
    let cases = [
        (list.clone(), true),
        (vec![list[1].clone(), list[0].clone(), list[2].clone()], false),
        (vec![list[0].clone(), list[0].clone(), list[2].clone()], false),
        (vec![list[0].clone(), list[1].clone(), outside], false),
    ];
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        for (case, honest) in &cases {
            let (pki, policy) = test_pki();
            let mut cfg = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
            (cfg.engine, cfg.bind, cfg.requests, cfg.max_request_len) = (engine, BindAt::Message, 3, 96);
            let mut s = Session::unprepared(cfg, FlightPolicy::web(String::new(), 0)).unwrap();
            s.prepare_ahead().unwrap();
            let binding = Binding {
                context: [0x10; 32],
                template: pqtlsn_tls::request::list_digest(&list),
                release: pqtlsn_wire::table::Release::Relayed,
                response_check: ResponseCheck::Off,
                max_response_records: u32::MAX,
                max_response_bytes: u32::MAX,
                server_name: common::HOST.into(),
            };
            s.bind(&binding, policy).unwrap();
            let timing = pqtlsn_mpc::Timing { request_gap: std::time::Duration::ZERO, ..Default::default() };
            let shape = common::server::Shape::KeepAlive(common::server::KeepAlive::three(600));
            let (r, seen) = common::run_timed(&mut s, pki, ServerFault::None, shape, case, timing);
            if *honest {
                assert_eq!(r.unwrap_or_else(|e| panic!("{engine:?}: {e:?}")).request_records.len(), 3);
                continue;
            }
            assert_eq!(r.err(), Some(pqtlsn_mpc::MpcError::Refused("the request is not the template the session was bound to")), "{engine:?}");
            assert!(seen.request.is_empty(), "{engine:?}: the server received no request");
            assert!(s.phases.iter().all(|p| !p.name.starts_with("request")), "{engine:?}: no record was made");
        }
    }
}

/// The clear engine (the reference the sessions are compared with) sends a list the same way:
/// request `i` sealed at sequence number `i` under the client key, paced, one answer each; and a
/// list it was not handed whole cannot be continued past its end.
#[test]
fn the_clear_engine_sends_a_list_as_a_session_does() {
    let (pki, policy) = test_pki();
    let mut e = pqtlsn_mpc::ClearEngine::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, policy);
    let timing = pqtlsn_mpc::Timing { request_gap: std::time::Duration::from_millis(50), ..Default::default() };
    let shape = common::server::Shape::KeepAlive(common::server::KeepAlive::three(300));
    let list = common::gets(5);
    let (r, seen) = common::run_timed(&mut e, pki, ServerFault::None, shape, &list, timing);
    let n = r.unwrap();
    assert_eq!((n.request_records.len(), seen.answered), (5, 5));
    assert_eq!(seen.request, list.iter().flat_map(|r| r.text.clone()).collect::<Vec<u8>>());
    assert_eq!(n.statement.request_template, pqtlsn_tls::request::list_digest(&list));
    assert!(e.next_request().is_err(), "no request is left");
}

/// The driver's end of the read when a server closes early (row N5, the prover's part): the
/// server answers two of four requests and closes with `close_notify`; the prover reads both
/// answers and the close, writes nothing more, still makes every record (the seat counts them),
/// and what it commits is a clean stream of two whole answers.
#[test]
fn a_server_that_closes_after_two_of_four_ends_the_read_cleanly() {
    use pqtlsn_tls::http::{completeness_each, Completeness};
    let (pki, policy) = test_pki();
    let mut e = pqtlsn_mpc::ClearEngine::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, policy);
    let timing = pqtlsn_mpc::Timing { request_gap: std::time::Duration::from_millis(100), ..Default::default() };
    let shape = common::server::Shape::KeepAlive(common::server::KeepAlive { close_after: Some(2), ..common::server::KeepAlive::three(300) });
    let (r, seen) = common::run_timed(&mut e, pki, ServerFault::None, shape, &common::gets(4), timing);
    let n = r.unwrap();
    assert_eq!((n.request_records.len(), seen.answered), (4, 2));
    assert!(n.response_close_notify);
    assert_eq!(completeness_each(&n.response_plaintext, &["GET"; 4]).unwrap(), [Completeness::Complete; 2]);
}

/// The clear engine with a request stage that takes `delay`: a session whose online work is
/// slow (a loaded seat, a chain read inside the stage), against a server's wait for the request.
struct SlowRequest {
    inner: pqtlsn_mpc::ClearEngine,
    delay: std::time::Duration,
}

impl HandshakeEngine for SlowRequest {
    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
    fn suite(&self) -> CipherSuite {
        self.inner.suite()
    }
    fn client_key_share(&mut self) -> pqtlsn_mpc::Result<Vec<u8>> {
        self.inner.client_key_share()
    }
    fn handshake(&mut self, client_hello: &[u8], server_hello: &[u8]) -> pqtlsn_mpc::Result<pqtlsn_mpc::session::HandshakeSecrets> {
        self.inner.handshake(client_hello, server_hello)
    }
    fn server_flight(&mut self, records: &[Vec<u8>]) -> pqtlsn_mpc::Result<pqtlsn_mpc::session::FlightOutcome> {
        self.inner.server_flight(records)
    }
    fn application_keys(&mut self) -> pqtlsn_mpc::Result<pqtlsn_mpc::quorum::SecretCommitments> {
        self.inner.application_keys()
    }
    fn encrypt_request(&mut self, requests: &[pqtlsn_tls::request::Request]) -> pqtlsn_mpc::Result<Vec<Vec<u8>>> {
        std::thread::sleep(self.delay);
        self.inner.encrypt_request(requests)
    }
    fn next_request(&mut self) -> pqtlsn_mpc::Result<Vec<u8>> {
        self.inner.next_request()
    }
    fn prepare_request(&mut self, server_name: &str, requests: &[pqtlsn_tls::request::Request]) -> pqtlsn_mpc::Result<()> {
        self.inner.prepare_request(server_name, requests)
    }
    fn request_commitment(&self) -> [u8; 32] {
        self.inner.request_commitment()
    }
    fn request_template(&self) -> [u8; 32] {
        self.inner.request_template()
    }
    fn context(&self) -> [u8; 32] {
        self.inner.context()
    }
    fn release_order(&self) -> pqtlsn_wire::table::Release {
        self.inner.release_order()
    }
    fn response_check(&self) -> pqtlsn_wire::table::Check {
        self.inner.response_check()
    }
    fn pad_commitment(&self) -> Option<[u8; 32]> {
        self.inner.pad_commitment()
    }
    fn masked_commitment(&self) -> Option<[u8; 32]> {
        self.inner.masked_commitment()
    }
    fn seat_keys(&self) -> [u8; 32] {
        self.inner.seat_keys()
    }
    fn response(&mut self, records: &[Vec<u8>]) -> pqtlsn_mpc::Result<[u8; 32]> {
        self.inner.response(records)
    }
    fn max_response_len(&self) -> usize {
        self.inner.max_response_len()
    }
    fn response_limit(&self) -> (u32, u32) {
        self.inner.response_limit()
    }
    fn commit_and_release(&mut self, statement: &pqtlsn_mpc::Statement) -> pqtlsn_mpc::Result<pqtlsn_mpc::quorum::Release> {
        self.inner.commit_and_release(statement)
    }
}

/// A session of `requests` whose request stage takes `delay`, against a server that waits `wait`
/// for the request after its ticket ([`common::server::Shape::Idle`]).
fn idle_server_session(
    delay: std::time::Duration,
    wait: std::time::Duration,
    requests: &[pqtlsn_tls::request::Request],
) -> (pqtlsn_mpc::Result<pqtlsn_mpc::Notarized>, common::server::Seen) {
    let (pki, policy) = test_pki();
    let mut e = SlowRequest { inner: pqtlsn_mpc::ClearEngine::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, policy), delay };
    common::run_shaped(&mut e, pki, ServerFault::None, common::server::Shape::Idle(wait), requests)
}

/// Devnet run 11 (request CEeWsbnA): a request stage longer than the server's wait for a first
/// request met a closed connection, and the session committed the server's ticket and its
/// `close_notify`, which the program concluded NO_ANSWER (truncated). The driver now reads what
/// arrived before it writes the request: the server's close ends the session with
/// `ClosedBeforeRequest`, nothing committed, the server never sent a request, for one request and
/// for a list alike. The control: the same slow stage against a server that waits longer is
/// answered.
#[test]
fn a_server_closed_before_the_request_is_written_ends_the_session_uncommitted() {
    use std::time::Duration;
    let slow = Duration::from_millis(600);
    for list in [vec![pqtlsn_tls::request::Request::new(REQUEST, &[bearer_range()])], common::gets(3)] {
        let (r, seen) = idle_server_session(slow, Duration::from_millis(100), &list);
        match r {
            Err(pqtlsn_mpc::MpcError::ClosedBeforeRequest { waited }) => assert!(waited >= slow, "{waited:?}"),
            other => panic!("a session that met a closed connection: {:?}", other.map(|n| n.response_records.len())),
        }
        assert!(seen.request.is_empty(), "no request reached the server");
        assert_eq!(seen.answered, 0);
    }
    let (r, seen) = idle_server_session(slow, Duration::from_secs(5), &[pqtlsn_tls::request::Request::new(REQUEST, &[bearer_range()])]);
    let n = r.expect("a request in time is answered");
    assert_eq!((seen.answered, n.response_plaintext.as_slice()), (1, RESPONSE));
}

/// One checked deferred session (`tags+close`) against the stand-in answering in `shape`: the
/// session's result, the records the ledger committed, the AND gates the prover evaluated and the
/// response phase's rounds.
fn checked_session(
    engine: pqtlsn_mpc::session::Engine,
    shape: common::server::Shape<'static>,
    context: [u8; 32],
) -> (pqtlsn_mpc::error::Result<pqtlsn_mpc::Notarized>, Option<Vec<Vec<u8>>>, u64, u64) {
    let (r, committed, ands, rounds, _) = checked_session_traffic(engine, shape, context);
    (r, committed, ands, rounds)
}

/// [`checked_session`], and the bytes every party sent over the whole session, its preprocessing
/// included.
fn checked_session_traffic(
    engine: pqtlsn_mpc::session::Engine,
    shape: common::server::Shape<'static>,
    context: [u8; 32],
) -> (pqtlsn_mpc::error::Result<pqtlsn_mpc::Notarized>, Option<Vec<Vec<u8>>>, u64, u64, u64) {
    checked_session_in(CipherSuite::ChaCha20Poly1305Sha256, engine, shape, context)
}

/// [`checked_session_traffic`] under `suite` (the stand-in server answers under it).
fn checked_session_in(
    suite: CipherSuite,
    engine: pqtlsn_mpc::session::Engine,
    shape: common::server::Shape<'static>,
    context: [u8; 32],
) -> (pqtlsn_mpc::error::Result<pqtlsn_mpc::Notarized>, Option<Vec<Vec<u8>>>, u64, u64, u64) {
    use pqtlsn_mpc::release::Ledger;
    use pqtlsn_mpc::session::ResponseCheck;
    let ledger = Ledger::new(std::time::Duration::from_secs(60));
    ledger.open(context);
    let mut cfg = Config::new(NamedGroup::MlKem1024, suite, Mode::TwoParty);
    cfg.engine = engine;
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    cfg.context = context;
    cfg.response_check = ResponseCheck::TagsAndClose;
    let (pki, policy) = test_pki();
    let mut s = Session::unprepared(cfg, policy).unwrap();
    s.parties[0].set_deferred_prover(ledger.prover());
    s.parties[1].set_deferred_seat(ledger.seat());
    s.prepare().unwrap();
    let (r, _) = common::run_shaped(&mut s, pki, ServerFault::None, shape, &[pqtlsn_mpc::notarize::Request::new(REQUEST, &[bearer_range()])]);
    let committed = ledger.entry(&context).and_then(|e| e.commitment).map(|c| c.1);
    let rounds = s.phases.iter().find(|p| p.name == "response").map_or(0, |p| p.traffic.rounds);
    let bytes = s.phases.iter().map(|p| p.traffic.bytes).sum();
    (r, committed, s.parties[0].party.pre.evaluated_ands, rounds, bytes)
}

/// Server `KeyUpdate` (BATCH_BUILD section 5), the session's part: a stand-in server that updates
/// its keys halfway through its answer (`Shape::Updated`: the update alone in its record, the rest
/// and `close_notify` under the next generation) is checked under `tags+close` (the check opens the
/// update's bit, derives `SATS_1` and its keys in the computation, and reads the rest from sequence
/// number 0), the prover commits all five records, and they decrypt from the released `SATS_0` to
/// the server's answer. The control: the same server sealing the rest under the old key, numbered
/// on (`stale`, the attack of `sol/program/src/open.rs`'s module doc): the check fails the record
/// after the update, the prover commits nothing. The AND gates and rounds of each, beside the same
/// answer in one record with no update.
#[test]
fn a_checked_session_follows_a_server_key_update_and_commits_the_answer() {
    use common::server::Shape;
    use pqtlsn_mpc::session::Engine;
    let _g = serial();
    let http = RESPONSE;
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (r, committed, plain_ands, plain_rounds) = checked_session(engine, Shape::Bytes(http), [0x51; 32]);
        r.unwrap_or_else(|e| panic!("{engine:?}, no update: {e:?}"));
        assert_eq!(committed.map(|c| c.len()), Some(3));
        let updated = Shape::Updated { http, updates: 1, stale: false };
        let (r, committed, ands, rounds) = checked_session(engine, updated, [0x52; 32]);
        let n = r.unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
        let committed = committed.expect("committed");
        assert_eq!(committed.len(), 5, "{engine:?}: a ticket, the first half, the KeyUpdate, the rest, close_notify");
        assert_eq!(committed[2].len(), 27, "the KeyUpdate alone in its record");
        assert_eq!(n.response_records, committed);
        let opened = pqtlsn_mpc::notarize::decrypt_response(
            CipherSuite::ChaCha20Poly1305Sha256,
            &n.release.server_application_traffic_secret,
            &committed,
            pqtlsn_wire::table::Check::TagsAndClose,
            false,
        )
        .unwrap();
        assert_eq!((opened.plaintext.as_slice(), opened.close_notify), (http, true), "{engine:?}");
        println!(
            "KEYUPDATE {engine:?}: no update {plain_ands} AND, response phase {plain_rounds} rounds; one update {ands} AND (+{}), {rounds} rounds",
            ands - plain_ands
        );
        let stale = Shape::Updated { http, updates: 1, stale: true };
        let (r, committed, _, _) = checked_session(engine, stale, [0x53; 32]);
        assert!(r.is_err(), "{engine:?}: the prover committed a stream the check refuses");
        assert_eq!(committed, None, "{engine:?}: nothing committed");
    }
}

/// The response check under `TLS_AES_128_GCM_SHA256` in a session (`respcheck`'s GCM path): a
/// deferred two-party session against the stand-in server answering under AES-128-GCM checks the
/// answer under `tags+close` and commits its records, and they decrypt from the released `SATS_0`
/// to the server's answer; a server `KeyUpdate` alone in its record is followed (the check derives
/// `SATS_1`, its AES key and IV and a new key stage in the computation) and all five records are
/// committed; the control, the server sealing past its update under the old key, numbered on:
/// nothing committed. Both engines. Prints (`GCMSESSION`) AND gates and response-phase rounds.
#[test]
fn a_checked_aes128_gcm_session_commits_the_answer_and_follows_a_server_key_update() {
    use common::server::Shape;
    use pqtlsn_mpc::session::Engine;
    let _g = serial();
    let http = RESPONSE;
    let gcm = CipherSuite::Aes128GcmSha256;
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (r, committed, ands, rounds, bytes) = checked_session_in(gcm, engine, Shape::Bytes(http), [0x71; 32]);
        let n = r.unwrap_or_else(|e| panic!("{engine:?}, AES-128-GCM: {e:?}"));
        let committed = committed.expect("committed");
        assert_eq!(committed.len(), 3, "{engine:?}: a ticket, the answer, close_notify");
        let opened = pqtlsn_mpc::notarize::decrypt_response(
            gcm,
            &n.release.server_application_traffic_secret,
            &committed,
            pqtlsn_wire::table::Check::TagsAndClose,
            false,
        )
        .unwrap();
        assert_eq!((opened.plaintext.as_slice(), opened.close_notify), (http, true), "{engine:?}");
        println!("GCMSESSION {engine:?}: no update {ands} AND, response phase {rounds} rounds, {bytes} B in all");
        let (r, committed, ands, rounds, _) = checked_session_in(gcm, engine, Shape::Updated { http, updates: 1, stale: false }, [0x72; 32]);
        let n = r.unwrap_or_else(|e| panic!("{engine:?}, AES-128-GCM, one update: {e:?}"));
        let committed = committed.expect("one update: committed");
        assert_eq!(committed.len(), 5, "{engine:?}: a ticket, the first half, the KeyUpdate, the rest, close_notify");
        assert_eq!(committed[2].len(), 27, "the KeyUpdate alone in its record");
        let opened = pqtlsn_mpc::notarize::decrypt_response(
            gcm,
            &n.release.server_application_traffic_secret,
            &committed,
            pqtlsn_wire::table::Check::TagsAndClose,
            false,
        )
        .unwrap();
        assert_eq!((opened.plaintext.as_slice(), opened.close_notify), (http, true), "{engine:?}");
        println!("GCMSESSION {engine:?}: one update {ands} AND, response phase {rounds} rounds");
        let (r, committed, _, _, _) = checked_session_in(gcm, engine, Shape::Updated { http, updates: 1, stale: true }, [0x73; 32]);
        assert!(r.is_err(), "{engine:?}: the prover committed a stream the check refuses");
        assert_eq!(committed, None, "{engine:?}: nothing committed");
    }
}

/// `cargo test -p pqtlsn-mpc --test two_party checked_fee_terms_under_both_suites -- --ignored --nocapture`:
/// the response check's fee terms (`sol/wire/src/fees.rs`: `PER_RESPONSE_RECORD_KB`,
/// `PER_RESPONSE_KIB_KB`, `KEY_UPDATE_KB`) measured the same way under ChaCha20-Poly1305 and
/// AES-128-GCM: whole two-party sessions (preprocessing included), the authenticated engine,
/// `tags+close`, against the stand-in server answering under the suite, each pair differing in one
/// thing. A record: the stand-in's answer in 13 records against 5 (`Shape::Cut`, the same bytes,
/// eight records more). A KiB: one answer of 32,000 body bytes against the stand-in's short one,
/// each cut in two records (the same records). A followed `KeyUpdate`: two updates against none
/// over the same seven records (`Shape::Updated` against `Shape::Cut`, as `KEY_UPDATE_KB` was).
#[test]
#[ignore = "measurement"]
fn checked_fee_terms_under_both_suites() {
    use common::server::Shape;
    use pqtlsn_mpc::session::Engine;
    let _g = serial();
    let http = RESPONSE;
    let body = vec![b'7'; 32_000];
    let mut big = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    big.extend(&body);
    let big: &'static [u8] = Box::leak(big.into_boxed_slice());
    for suite in [CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes128GcmSha256] {
        let run = |name: &str, shape: Shape<'static>, records: usize, context: u8| {
            let (r, committed, ands, rounds, bytes) = checked_session_in(suite, Engine::Authenticated, shape, [context; 32]);
            r.unwrap_or_else(|e| panic!("{suite:?} {name}: {e:?}"));
            assert_eq!(committed.map(|c| c.len()), Some(records), "{suite:?} {name}");
            println!("FEE {suite:?} | {name} | {records} records | {bytes} bytes | {ands} AND | response rounds {rounds}");
            bytes
        };
        let cut5 = run("cut 5", Shape::Cut { http, records: 5 }, 7, 0x91);
        let cut13 = run("cut 13", Shape::Cut { http, records: 13 }, 15, 0x92);
        let short2 = run("short answer in 2", Shape::Cut { http, records: 2 }, 4, 0x93);
        let big2 = run("32,000 B answer in 2", Shape::Cut { http: big, records: 2 }, 4, 0x94);
        let updated2 = run("two updates", Shape::Updated { http, updates: 2, stale: false }, 7, 0x95);
        let kib = (big.len() - http.len()) as f64 / 1024.0;
        println!(
            "FEETERMS {suite:?} | a record {:.0} kB | a KiB {:.0} kB | a followed KeyUpdate {:.0} kB",
            (cut13 as f64 - cut5 as f64) / 8.0 / 1000.0,
            (big2 as f64 - short2 as f64) / kib / 1000.0,
            (updated2 as f64 - cut5 as f64) / 2.0 / 1000.0
        );
    }
}

/// The cap on followed server `KeyUpdate`s (`pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES`, two),
/// in a session against the stand-in server (`Shape::Updated`): a server that updates twice is
/// followed both times and the prover commits its seven records; one that updates three times, as
/// TLS specifies, is followed twice, its records after the third update fail under the second
/// update's key, and the honest prover commits nothing; the same three-update server sealing past
/// its third update under the key before it (`stale`: the rule did not move, nor did the server)
/// passes the check and is committed, and on-chain that is the server's `STALE_KEY`
/// (`sol/program/src/open.rs`), nobody's fault. Prints (`KEYUPDATE2`) the bytes, AND gates and
/// response-phase rounds of two updates beside the same records with none (`Shape::Cut`, the
/// control): the measurement the fee's `KEY_UPDATE_KB` and the check's cap stand on.
#[test]
fn a_checked_session_follows_two_server_key_updates_and_not_a_third() {
    use common::server::Shape;
    use pqtlsn_mpc::session::Engine;
    let _g = serial();
    let http = RESPONSE;
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (r, committed, plain_ands, plain_rounds, plain_bytes) = checked_session_traffic(engine, Shape::Cut { http, records: 5 }, [0x61; 32]);
        r.unwrap_or_else(|e| panic!("{engine:?}, five pieces, no update: {e:?}"));
        assert_eq!(committed.map(|c| c.len()), Some(7), "{engine:?}: a ticket, five pieces, close_notify");
        let (r, committed, ands, rounds, bytes) = checked_session_traffic(engine, Shape::Updated { http, updates: 2, stale: false }, [0x62; 32]);
        let n = r.unwrap_or_else(|e| panic!("{engine:?}, two updates: {e:?}"));
        let committed = committed.expect("two updates: committed");
        assert_eq!(committed.len(), 7, "{engine:?}: a ticket, three pieces, two KeyUpdates, close_notify");
        let opened = pqtlsn_mpc::notarize::decrypt_response(
            CipherSuite::ChaCha20Poly1305Sha256,
            &n.release.server_application_traffic_secret,
            &committed,
            pqtlsn_wire::table::Check::TagsAndClose,
            false,
        )
        .unwrap();
        assert_eq!((opened.plaintext.as_slice(), opened.close_notify), (http, true), "{engine:?}");
        println!(
            "KEYUPDATE2 {engine:?}: five pieces {plain_bytes} B, {plain_ands} AND, {plain_rounds} rounds; two updates {bytes} B (+{}), {ands} AND (+{}), {rounds} rounds (+{})",
            bytes - plain_bytes,
            ands - plain_ands,
            rounds - plain_rounds
        );
        let (r, committed, _, _) = checked_session(engine, Shape::Updated { http, updates: 3, stale: false }, [0x63; 32]);
        assert!(r.is_err(), "{engine:?}: the prover committed past a third update the rule does not follow");
        assert_eq!(committed, None, "{engine:?}: three updates, nothing committed");
        let (_, committed, _, _) = checked_session(engine, Shape::Updated { http, updates: 3, stale: true }, [0x64; 32]);
        let committed = committed.expect("three updates, the last not acted on by the server: committed");
        assert_eq!(committed.len(), 9, "{engine:?}: a ticket, four pieces, three KeyUpdates, close_notify");
    }
}
