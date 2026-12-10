//! Tier 3: a relay prover splices a browser (over WebRTC Direct) to a prover with no public
//! address (over outbound TCP) only for a request whose claim names it, carries a whole session
//! byte for byte (the same per-phase bytes and rounds as TCP), and enforces its cap.

#[path = "../../pqtlsn-mpc/tests/common/mod.rs"]
mod common;

use common::server::ServerFault;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::net::Link;
use pqtlsn_mpc::remote::{connect_prover, connect_prover_link, serve_notary, serve_notary_link, NotaryConfig, NotaryLimits};
use pqtlsn_mpc::session::{Config, Engine, Mode};
use pqtlsn_transport::admission::{Admission, Bounds};
use pqtlsn_transport::relay::{join, Claim, ClaimCheck, End, Relay, RelayConfig, RequestId, TcpLink};
use pqtlsn_transport::rtc::{dial_direct, generate_certificate, DirectConfig, DirectEndpoint};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const RELAY: [u8; 32] = [0xaa; 32];
const REQ: RequestId = [7; 32];
/// The rendezvous secret the prover handed its seat with the relay's address.
const TICKET: [u8; 32] = [0x5e; 32];
const PROVER_PROOF: &[u8] = b"the claimant's signature";

/// A scripted chain: the claim state per request, changeable during a test.
struct Chain(Mutex<Claim>);

impl ClaimCheck for Chain {
    fn claim(&self, r: &RequestId) -> Claim {
        if *r == REQ {
            self.0.lock().unwrap().clone()
        } else {
            Claim::Closed
        }
    }
    fn authenticate(&self, r: &RequestId, challenge: &[u8; 32], proof: &[u8]) -> bool {
        // Stands for a signature check: the proof binds the challenge.
        *r == REQ && proof.len() == PROVER_PROOF.len() + 32 && &proof[..32] == challenge && &proof[32..] == PROVER_PROOF
    }
}

fn prove(ch: &[u8; 32]) -> Vec<u8> {
    [ch.as_slice(), PROVER_PROOF].concat()
}

/// A relay with a WebRTC Direct endpoint for browsers and a TCP listener for provers.
struct Setup {
    chain: Arc<Chain>,
    ep: Arc<DirectEndpoint>,
    prover_addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    relay: Arc<Relay>,
}

fn setup(claim: Claim, cap: u64) -> Setup {
    let chain = Arc::new(Chain(Mutex::new(claim)));
    let mut cfg = RelayConfig::new(RELAY);
    cfg.session_cap = cap;
    cfg.recheck = Duration::from_millis(100);
    let relay = Relay::new(cfg, chain.clone());
    let ep = Arc::new(
        DirectEndpoint::bind(DirectConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            public: None,
            cert: generate_certificate(),
            admission: Admission::new(Bounds::default()),
        })
        .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let prover_addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    relay.listen_provers(listener, Admission::new(Bounds::default()), stop.clone());
    let (ep2, stop2, r2) = (ep.clone(), stop.clone(), relay.clone());
    std::thread::spawn(move || {
        while !stop2.load(std::sync::atomic::Ordering::Acquire) {
            if let Some(a) = ep2.accept(Duration::from_millis(100)) {
                let r = r2.clone();
                std::thread::spawn(move || r.serve(a.link, Some(a.permit)));
            }
        }
    });
    Setup { chain, ep, prover_addr, stop, relay }
}

impl Drop for Setup {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
    }
}

fn browser(s: &Setup) -> std::io::Result<Box<dyn Link>> {
    let l = dial_direct(&s.ep.registration(), "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10))?;
    join(l, &REQ, &TICKET, None, Duration::from_secs(10))
}

fn prover(s: &Setup, proof: &dyn Fn(&[u8; 32]) -> Vec<u8>) -> std::io::Result<Box<dyn Link>> {
    let t = std::net::TcpStream::connect(s.prover_addr)?;
    join(Box::new(TcpLink(t)), &REQ, &TICKET, Some(proof), Duration::from_secs(10))
}

fn session(links: Option<(Box<dyn Link>, Box<dyn Link>)>) -> Vec<(&'static str, u64, u64)> {
    let _g = common::serial();
    let (pki, policy) = common::test_pki();
    let np = policy.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |n| (n == common::HOST).then(|| np.clone())),
        engines: vec![Engine::Asymmetric],
        identity: Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[7; 32])),
        limits: NotaryLimits::default(),
    };
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = Engine::Asymmetric;
    let (mut session, server) = match links {
        None => {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let a = l.local_addr().unwrap();
            let server = std::thread::spawn(move || serve_notary(l.accept().unwrap().0, &notary, |_| {}));
            (connect_prover(cfg, policy, std::net::TcpStream::connect(a).unwrap()).unwrap(), server)
        }
        Some((b, p)) => {
            let server = std::thread::spawn(move || serve_notary_link(b, &notary, |_| {}));
            (connect_prover_link(cfg, policy, p).unwrap(), server)
        }
    };
    session.prepare().unwrap();
    let req: &[u8] =
        b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";
    let s = req.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let e = s + req[s..].iter().position(|b| *b == b'\r').unwrap();
    let (r, _) = common::run_against_test_server(&mut session, pki, ServerFault::None, req, &[s..e]);
    r.unwrap();
    drop(session);
    let report = server.join().unwrap().unwrap();
    report.phases.iter().map(|p| (p.name, p.traffic.bytes, p.traffic.rounds)).collect()
}

#[test]
fn a_session_through_a_named_relay_matches_tcp() {
    let tcp = session(None);
    // Unclaimed while preparing (the solo flow), then claimed naming this relay.
    let s = setup(Claim::Unclaimed, 64 << 20);
    let p = std::thread::spawn({
        let addr = s.prover_addr;
        move || join(Box::new(TcpLink(std::net::TcpStream::connect(addr).unwrap())), &REQ, &TICKET, Some(&prove), Duration::from_secs(10))
    });
    let b = browser(&s).unwrap();
    let p = p.join().unwrap().unwrap();
    *s.chain.0.lock().unwrap() = Claim::Claimed { relay: Some(RELAY) };
    assert_eq!(session(Some((b, p))), tcp);
}

#[test]
fn a_claim_naming_another_relay_or_a_wrong_proof_is_refused_and_a_later_one_cuts() {
    let s = setup(Claim::Claimed { relay: Some([0xbb; 32]) }, 64 << 20);
    assert!(browser(&s).is_err(), "claim names another relay");
    *s.chain.0.lock().unwrap() = Claim::Unclaimed;
    assert!(prover(&s, &|_| b"forged".to_vec()).is_err(), "not the prover");
    // Spliced while unclaimed; the claim then lands naming another relay: the splice is cut.
    let pt = std::thread::spawn({
        let addr = s.prover_addr;
        move || join(Box::new(TcpLink(std::net::TcpStream::connect(addr).unwrap())), &REQ, &TICKET, Some(&prove), Duration::from_secs(10))
    });
    let mut b = browser(&s).unwrap();
    let mut p = pt.join().unwrap().unwrap();
    b.send(b"ping").unwrap();
    let mut buf = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        got += p.recv(&mut buf[got..], Duration::from_secs(5)).unwrap();
    }
    assert_eq!(&buf, b"ping");
    *s.chain.0.lock().unwrap() = Claim::Claimed { relay: Some([0xbb; 32]) };
    let mut ended = false;
    for _ in 0..50 {
        match p.recv(&mut buf, Duration::from_millis(100)) {
            Ok(0) | Err(_) if !matches!(p.recv(&mut buf, Duration::from_millis(1)), Ok(n) if n > 0) => {
                ended = true;
                break;
            }
            _ => {}
        }
    }
    assert!(ended, "the relay cut the splice");
    std::thread::sleep(Duration::from_millis(300));
    assert!(s.relay.finished().iter().any(|(r, sp)| *r == REQ && sp.ended == End::Claim), "{:?}", s.relay.finished());
}

#[test]
fn the_session_cap_ends_a_splice() {
    let s = setup(Claim::Claimed { relay: Some(RELAY) }, 1 << 20);
    let pt = std::thread::spawn({
        let addr = s.prover_addr;
        move || join(Box::new(TcpLink(std::net::TcpStream::connect(addr).unwrap())), &REQ, &TICKET, Some(&prove), Duration::from_secs(10))
    });
    let mut b = browser(&s).unwrap();
    let mut p = pt.join().unwrap().unwrap();
    let sender = std::thread::spawn(move || {
        let chunk = vec![1u8; 64 * 1024];
        for _ in 0..64 {
            if b.send(&chunk).is_err() {
                break;
            }
        }
        b
    });
    let mut total = 0usize;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match p.recv(&mut buf, Duration::from_secs(5)) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
    let _b = sender.join().unwrap();
    assert!(total <= 1 << 20, "no more than the cap crossed: {total}");
    assert!(total > 512 << 10, "the splice carried bytes up to the cap: {total}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(s.relay.finished().iter().any(|(r, sp)| *r == REQ && sp.ended == End::Cap), "{:?}", s.relay.finished());
}
