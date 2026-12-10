//! The report's test 3, natively: a whole asymmetric notarized session with the notary dialing the
//! prover over WebRTC Direct, over `wss://` and over WebTransport (as the browser seat does),
//! sends, phase by phase, exactly the bytes and rounds of the same session over TCP.

#[path = "../../pqtlsn-mpc/tests/common/mod.rs"]
mod common;
mod wsscommon;

use common::server::ServerFault;
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::net::Link;
use pqtlsn_mpc::quorum::verify_release;
use pqtlsn_mpc::remote::{connect_prover, connect_prover_link, serve_notary, serve_notary_link, NotaryConfig, NotaryLimits};
use pqtlsn_mpc::session::{Config, Engine as SessionEngine, Mode};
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

/// The notary's per-phase (name, bytes, rounds), and the session's wall time.
fn session_on(t: Transport) -> (Vec<(&'static str, u64, u64)>, Duration) {
    session_with(t, SessionEngine::Asymmetric)
}

fn session_with(t: Transport, engine: SessionEngine) -> (Vec<(&'static str, u64, u64)>, Duration) {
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
                origins: pqtlsn_transport::wss::Origins::Only(Vec::new()),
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
    drop(session);
    let report = server.join().unwrap().unwrap();
    let wall = t0.elapsed();
    drop(endpoint);
    println!("{t:?} {engine:?}: {:.2} s", wall.as_secs_f64());
    for p in &report.phases {
        println!("  {:<18} {:>8.1} ms {:>10} B {:>4} rounds", p.name, p.wall.as_secs_f64() * 1e3, p.traffic.bytes, p.traffic.rounds);
    }
    (report.phases.iter().map(|p| (p.name, p.traffic.bytes, p.traffic.rounds)).collect(), wall)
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
/// browser) over WebTransport: the same bytes and rounds as TCP.
#[test]
fn authenticated_session_over_webtransport_matches_tcp() {
    let (tcp, _) = session_with(Transport::Tcp, SessionEngine::Authenticated);
    let (wt, _) = session_with(Transport::Wt, SessionEngine::Authenticated);
    assert_eq!(wt, tcp, "WebTransport");
}
