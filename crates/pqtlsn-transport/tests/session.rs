//! The report's test 3, natively: a whole asymmetric notarized session with the notary dialing the
//! prover over WebRTC Direct, over `wss://` and over WebTransport (as the browser seat does),
//! sends, phase by phase, exactly the bytes and rounds of the same session over TCP. In every
//! session, each phase's bytes from the seat are the bytes the prover received in it.

#[path = "../../pqtlsn-mpc/tests/common/mod.rs"]
mod common;
mod wsscommon;

use common::server::ServerFault;
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::net::Link;
use pqtlsn_mpc::quorum::verify_release;
use pqtlsn_mpc::remote::{connect_prover, connect_prover_link, serve_notary, serve_notary_link, NotaryConfig, NotaryLimits};
use pqtlsn_mpc::session::{Config, Engine as SessionEngine, Mode, Phase};
use pqtlsn_transport::admission::{Admission, Bounds};
use pqtlsn_transport::rtc::{dial_direct, generate_certificate, DirectConfig, DirectEndpoint};
use std::time::{Duration, Instant};

const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Transport {
    Tcp,
    Direct,
    Wss,
    Wt,
}

/// The notary's per-phase (name, bytes, rounds).
fn shape(phases: &[Phase]) -> Vec<(&'static str, u64, u64)> {
    phases.iter().map(|p| (p.name, p.traffic.bytes, p.traffic.rounds)).collect()
}

/// The notary's per-phase (name, bytes, rounds), and the session's wall time.
fn session_on(t: Transport) -> (Vec<(&'static str, u64, u64)>, Duration) {
    let (phases, wall) = session_with(t, SessionEngine::Asymmetric);
    (shape(&phases), wall)
}

/// One whole session over `t`: the notary's phases, and the session's wall time. Every phase's
/// bytes from the notary are the bytes the prover received in that phase.
fn session_with(t: Transport, engine: SessionEngine) -> (Vec<Phase>, Duration) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let notary_policy = policy.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![engine],
        identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[7; 32])),
        limits: NotaryLimits::default(),
    };
    let notary_key = notary.public_key();
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = engine;
    let t0 = Instant::now();
    let (mut session, server, endpoint) = match t {
        Transport::Tcp => {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || serve_notary(listener.accept().unwrap().0, &notary, |_| {}));
            (connect_prover(cfg, policy, std::net::TcpStream::connect(addr).unwrap()).unwrap(), server, None)
        }
        Transport::Direct => {
            // The prover listens; the notary (the browser's role) dials it from the registration.
            let ep = DirectEndpoint::bind(DirectConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                public: None,
                cert: generate_certificate(),
                admission: Admission::new(Bounds::default()),
            })
            .unwrap();
            let reg = ep.registration();
            let server = std::thread::spawn(move || {
                let link: Box<dyn Link> = dial_direct(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
                serve_notary_link(link, &notary, |_| {})
            });
            let a = ep.accept(Duration::from_secs(10)).expect("the notary's link");
            // In the solo flow the claim lands after preprocessing; here nothing checks a chain.
            a.permit.claimed(Instant::now()).unwrap();
            (connect_prover_link(cfg, policy, a.link).unwrap(), server, Some(Box::new(ep) as Box<dyn std::any::Any>))
        }
        Transport::Wss => {
            let pki = wsscommon::pki("127.0.0.1");
            let l = pqtlsn_transport::wss::WssListener::bind(pqtlsn_transport::wss::WssConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                chain: pki.leaf.0.clone(),
                key: pki.leaf.1.clone(),
                admission: Admission::new(Bounds::default()),
                // The notary here is native: it sends no `Origin`.
                origins: pqtlsn_transport::wss::Origins::Any,
                ticket: wsscommon::TICKET,
            })
            .unwrap();
            let addr = l.local_addr();
            let server = std::thread::spawn(move || serve_notary_link(Box::new(wsscommon::dial(addr, &pki.root).unwrap()), &notary, |_| {}));
            let a = l.accept(Duration::from_secs(10)).expect("the notary's link");
            a.permit.claimed(Instant::now()).unwrap();
            (connect_prover_link(cfg, policy, a.link).unwrap(), server, Some(Box::new(l) as Box<dyn std::any::Any>))
        }
        Transport::Wt => {
            use pqtlsn_transport::registration::Registration;
            use pqtlsn_transport::wt::{dial, WtConfig, WtEndpoint};
            let ep = WtEndpoint::bind(WtConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                public: None,
                secret: b"session test".to_vec(),
                admission: Admission::new(Bounds::default()),
            })
            .unwrap();
            let reg = Registration { addr: ep.addr(), certhash: [0; 32], ticket: ep.ticket(), webtransport: Some(ep.offer().unwrap()) };
            let server = std::thread::spawn(move || {
                serve_notary_link(dial(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap(), &notary, |_| {})
            });
            let a = ep.accept(Duration::from_secs(10)).expect("the notary's link");
            a.permit.claimed(Instant::now()).unwrap();
            (connect_prover_link(cfg, policy, a.link).unwrap(), server, Some(Box::new(ep) as Box<dyn std::any::Any>))
        }
    };
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    verify_release(&[notary_key], 1, &n.release).unwrap();
    let received: Vec<(&'static str, u64)> = session.phases.iter().map(|p| (p.name, p.traffic.received)).collect();
    drop(session);
    let report = server.join().unwrap().unwrap();
    let wall = t0.elapsed();
    drop(endpoint);
    println!("{t:?} {engine:?}: {:.2} s", wall.as_secs_f64());
    for p in &report.phases {
        println!(
            "  {:<18} {:>8.1} ms {:>10} B {:>4} messages {:>4} rounds",
            p.name,
            p.wall.as_secs_f64() * 1e3,
            p.traffic.bytes,
            p.traffic.messages,
            p.traffic.rounds
        );
    }
    let sent: Vec<(&'static str, u64)> = report.phases.iter().map(|p| (p.name, p.traffic.bytes)).collect();
    assert_eq!(received, sent, "{t:?}: per phase, the bytes the seat sent are the bytes the prover received");
    (report.phases, wall)
}

/// Review V4: a link whose far end is not the seat the prover names does not end the attempt.
/// Over wss (the ticket admits both: a seat operator that kept another seat's registration, say),
/// a notary under another key dials first and is refused at its hello; the named seat dials after
/// that refusal, and the session completes with it.
#[test]
fn a_wrong_key_link_first_then_the_seat_and_the_session_completes() {
    use pqtlsn_mpc::remote::{connect_prover_first, SeatKey, NOT_THE_SEAT};
    let _g = serial();
    let (pki, policy) = test_pki();
    let notary = |seed: u8| {
        let p = policy.clone();
        NotaryConfig {
            policy: Box::new(move |name| (name == common::HOST).then(|| p.clone())),
            engines: vec![SessionEngine::Asymmetric],
            identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[seed; 32])),
            limits: NotaryLimits::default(),
        }
    };
    let (seat, other) = (notary(7), notary(8));
    let seat_key = seat.public_key();
    let pin = SeatKey::Sha3(pqtlsn_crypto::keccak::sha3_256(&seat_key));
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = SessionEngine::Asymmetric;
    let tls = wsscommon::pki("127.0.0.1");
    let l = pqtlsn_transport::wss::WssListener::bind(pqtlsn_transport::wss::WssConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        chain: tls.leaf.0.clone(),
        key: tls.leaf.1.clone(),
        admission: Admission::new(Bounds::default()),
        origins: pqtlsn_transport::wss::Origins::Any,
        ticket: wsscommon::TICKET,
    })
    .unwrap();
    let addr = l.local_addr();
    let root = tls.root.clone();
    // One thread dials as both, in order: the other notary's hello has ended before the seat dials.
    let dialers = std::thread::spawn(move || {
        let first = serve_notary_link(Box::new(wsscommon::dial(addr, &root).unwrap()), &other, |_| {});
        let second = serve_notary_link(Box::new(wsscommon::dial(addr, &root).unwrap()), &seat, |_| {});
        (first.map(|_| ()), second)
    });
    let mut refusals = Vec::new();
    let (mut session, _permit) = connect_prover_first(
        cfg,
        policy.clone(),
        // As `pqtlsn prove` takes a link (`DirectEndpoints::accept`): claimed at once, so the
        // listener does not close it at the unproved hello timeout while the session runs.
        |step| {
            l.accept(step).map(|a| {
                a.permit.claimed(Instant::now()).unwrap();
                (a.link, a.permit)
            })
        },
        Instant::now() + Duration::from_secs(60),
        || pqtlsn_crypto::mldsa::SigningKey::from_seed(&[2; 32]),
        None,
        pin,
        |e| refusals.push(e.clone()),
    )
    .expect("the seat, after the other notary");
    assert_eq!(refusals, vec![pqtlsn_mpc::error::MpcError::Refused(NOT_THE_SEAT)], "one refusal: the other key");
    session.preprocess().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    verify_release(&[seat_key], 1, &n.release).unwrap();
    drop(session);
    let (first, second) = dialers.join().unwrap();
    assert!(first.is_err(), "the other notary served nothing");
    second.unwrap();
    drop(l);
}

#[test]
fn asymmetric_session_over_webrtc_direct_and_wss_matches_tcp() {
    let (tcp, _) = session_on(Transport::Tcp);
    let (direct, _) = session_on(Transport::Direct);
    assert_eq!(direct, tcp, "WebRTC Direct");
    let (wss, _) = session_on(Transport::Wss);
    assert_eq!(wss, tcp, "wss");
}

#[test]
fn asymmetric_session_over_webtransport_matches_tcp() {
    let (tcp, _) = session_on(Transport::Tcp);
    let (wt, _) = session_on(Transport::Wt);
    assert_eq!(wt, tcp, "WebTransport");
}

/// The authenticated engine (the one whose 37 MB seat upload WebRTC Direct could not carry in a
/// browser) over WebTransport: the same bytes and rounds as TCP in every phase but the request's.
/// There the request tag's stage folds the session's fresh public coins into its circuit as
/// constants (reqtag::checked_tag_with), so its size, and with it the phase's bytes, varies from
/// one session to the next on any transport; the request phase compares by messages and rounds.
/// That each byte the seat sent arrived is [`session_with`]'s check, within each session.
#[test]
fn authenticated_session_over_webtransport_matches_tcp() {
    let (tcp, _) = session_with(Transport::Tcp, SessionEngine::Authenticated);
    let (wt, _) = session_with(Transport::Wt, SessionEngine::Authenticated);
    let exact = |phases: &[Phase]| -> Vec<_> {
        phases.iter().map(|p| (p.name, (p.name != "request").then_some(p.traffic.bytes), p.traffic.messages, p.traffic.rounds)).collect()
    };
    assert_eq!(exact(&wt), exact(&tcp), "WebTransport");
    assert!(tcp.iter().any(|p| p.name == "request"), "the session has a request phase");
}
