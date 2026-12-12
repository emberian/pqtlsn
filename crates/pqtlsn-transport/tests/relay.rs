//! The relay: a browser seat (over WebTransport, or `wss://`) and a prover with no public address
//! (over outbound TCP) both dial it, and it splices them only for a prover its check admits,
//! carries a whole session byte for byte (the same per-phase bytes and rounds as TCP), enforces its
//! cap, holds a flooding browser within its small buffers, and cannot answer as the seat to a
//! prover that pins the seat's key.

use pqtlsn_test_support as common;
mod wsscommon;

use common::server::ServerFault;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::net::Link;
use pqtlsn_mpc::remote::{connect_prover, connect_prover_link, serve_notary, serve_notary_link, NotaryConfig, NotaryLimits};
use pqtlsn_mpc::session::{Config, Engine, Mode};
use pqtlsn_transport::admission::Admission;
use pqtlsn_transport::pipe::Buffers;
use pqtlsn_transport::relay::{
    join, refusal_of, Admitted, Carried, ClaimCheck, End, Limits, Listed, Prove, Refusal, Relay, RelayDial, RelayLinks, SessionId, TcpLink,
};
use pqtlsn_transport::wt::{dial, WtConfig, WtEndpoint};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SESSION: SessionId = [7; 32];
/// The rendezvous secret the prover handed its seat with the relay's address.
const TICKET: [u8; 32] = [0x5e; 32];
const PROVER_PROOF: &[u8] = b"the prover's signature";
const KIND: u8 = 0x7e;

/// A scripted check: whether the one voucher it knows is open, changeable during a test.
struct Script(Mutex<bool>);

impl ClaimCheck for Script {
    fn kind(&self) -> u8 {
        KIND
    }
    fn admit(&self, s: &SessionId, challenge: &[u8; 32], proof: &[u8]) -> Result<Admitted, Refusal> {
        // Stands for a signature check: the proof binds the challenge.
        if *s != SESSION || proof.len() != PROVER_PROOF.len() + 32 || &proof[..32] != challenge || &proof[32..] != PROVER_PROOF {
            return Err(Refusal::NotTheProver);
        }
        if *self.0.lock().unwrap() {
            Ok(Admitted { key: [1; 32], voucher: Some([2; 32]) })
        } else {
            Err(Refusal::Closed)
        }
    }
    fn holds(&self, _: &Admitted) -> bool {
        *self.0.lock().unwrap()
    }
}

fn prove(kind: u8, _: &SessionId, ch: &[u8; 32]) -> std::io::Result<Vec<u8>> {
    assert_eq!(kind, KIND);
    Ok([ch.as_slice(), PROVER_PROOF].concat())
}

/// How the browser half reaches the relay.
#[derive(Clone, Copy)]
enum Over {
    Wt,
    Wss,
}

/// A relay with a WebTransport endpoint and a `wss://` listener for browsers (one admission and
/// the relay's buffers, as `pqtlsn relay` binds them) and a TCP listener for provers.
struct Setup {
    script: Arc<Script>,
    wt: Arc<WtEndpoint>,
    wss_addr: std::net::SocketAddr,
    wss_root: Vec<u8>,
    prover_addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    relay: Arc<Relay>,
}

fn setup(open: bool, cap: u64) -> Setup {
    let script = Arc::new(Script(Mutex::new(open)));
    setup_with(script.clone(), script, cap)
}

/// A relay under `check`; `script` is what [`setup`]'s tests change (unread by another check).
fn setup_with(check: Arc<dyn ClaimCheck>, script: Arc<Script>, cap: u64) -> Setup {
    let limits = Limits { session_cap: cap, recheck: Duration::from_millis(100), ..Limits::default() };
    let browsers = Admission::new(limits.browser_bounds());
    let provers = Admission::new(limits.prover_bounds());
    let relay = Relay::new(limits, check);
    let wt = Arc::new(
        WtEndpoint::bind(WtConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            public: None,
            secret: b"relay test".to_vec(),
            admission: browsers.clone(),
            buffers: Buffers::RELAY,
        })
        .unwrap(),
    );
    let tls = wsscommon::pki("127.0.0.1");
    let wss = pqtlsn_transport::wss::WssListener::bind(pqtlsn_transport::wss::WssConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        tls: pqtlsn_transport::wss::Tls::Here { chain: tls.leaf.0.clone(), key: tls.leaf.1.clone() },
        admission: browsers,
        origins: pqtlsn_transport::wss::Origins::Any,
        ticket: wsscommon::TICKET,
        buffers: Buffers::RELAY,
    })
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let prover_addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    relay.listen_provers(listener, provers, stop.clone());
    let wss_addr = wss.local_addr();
    let (wt2, stop2, r2) = (wt.clone(), stop.clone(), relay.clone());
    std::thread::spawn(move || {
        while !stop2.load(Ordering::Acquire) {
            for a in [wt2.accept(Duration::from_millis(50)), wss.accept(Duration::from_millis(50))].into_iter().flatten() {
                let r = r2.clone();
                std::thread::spawn(move || r.serve(Carried::Pipe(a.link), Some(a.permit), a.peer.ip()));
            }
        }
    });
    Setup { script, wt, wss_addr, wss_root: tls.root, prover_addr, stop, relay }
}

impl Drop for Setup {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

fn browser(s: &Setup, over: Over) -> std::io::Result<Box<dyn Link>> {
    let l: Box<dyn Link> = match over {
        Over::Wt => dial(&s.wt.registration()?, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10))?,
        Over::Wss => Box::new(wsscommon::dial(s.wss_addr, &s.wss_root)?),
    };
    join(l, &SESSION, &TICKET, None, Duration::from_secs(10))
}

/// The prover's half, on a thread (it waits at the relay for its browser).
fn prover_joins(s: &Setup) -> std::thread::JoinHandle<std::io::Result<Box<dyn Link>>> {
    let addr = s.prover_addr;
    std::thread::spawn(move || {
        join(Box::new(TcpLink(std::net::TcpStream::connect(addr)?)), &SESSION, &TICKET, Some(&prove as &Prove), Duration::from_secs(10))
    })
}

/// The prover's long-term key, as `--prover-key` names it.
fn prover_key() -> pqtlsn_crypto::mldsa::SigningKey {
    pqtlsn_crypto::mldsa::SigningKey::from_seed(&[2; 32])
}

fn notary(seed: u8, policy: &pqtlsn_tls::flight::FlightPolicy) -> NotaryConfig {
    let p = policy.clone();
    NotaryConfig {
        policy: Box::new(move |n| (n == common::HOST).then(|| p.clone())),
        engines: vec![Engine::Asymmetric],
        identity: Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[seed; 32])),
        limits: NotaryLimits::default(),
    }
}

fn config() -> Config {
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = Engine::Asymmetric;
    cfg
}

const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

fn bearer() -> std::ops::Range<usize> {
    let s = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    s..s + REQUEST[s..].iter().position(|b| *b == b'\r').unwrap()
}

/// One asymmetric session, over TCP (`None`) or the two halves of a splice: the notary's
/// per-phase (name, bytes, rounds).
fn session(links: Option<(Box<dyn Link>, Box<dyn Link>)>) -> Vec<(&'static str, u64, u64)> {
    let _g = common::serial();
    let (pki, policy) = common::test_pki();
    let notary = notary(7, &policy);
    let (mut session, server) = match links {
        None => {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let a = l.local_addr().unwrap();
            let server = std::thread::spawn(move || serve_notary(l.accept().unwrap().0, &notary, |_| {}));
            (connect_prover(config(), policy, std::net::TcpStream::connect(a).unwrap()).unwrap(), server)
        }
        Some((b, p)) => {
            let server = std::thread::spawn(move || serve_notary_link(b, &notary, |_| {}));
            (connect_prover_link(config(), policy, p).unwrap(), server)
        }
    };
    session.prepare().unwrap();
    let (r, _) = common::run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer()]);
    r.unwrap();
    drop(session);
    let report = server.join().unwrap().unwrap();
    report.phases.iter().map(|p| (p.name, p.traffic.bytes, p.traffic.rounds)).collect()
}

#[test]
fn a_session_through_an_admitting_relay_matches_tcp() {
    let tcp = session(None);
    let s = setup(true, 64 << 20);
    let p = prover_joins(&s);
    let b = browser(&s, Over::Wt).unwrap();
    let p = p.join().unwrap().unwrap();
    assert_eq!(session(Some((b, p))), tcp);
}

/// The relay sees the ticket, so it can take the browser's place. A prover that pins its seat's key
/// (`SeatKey`, as `pqtlsn notarize --pin` names it, or an application that knows its seat's key)
/// refuses that far end at its hello, waits on, and runs the session with its seat when the seat
/// dials, as over a direct transport (review V4).
#[test]
fn whoever_holds_the_ticket_is_not_the_seat_to_a_prover_that_pins_it() {
    use pqtlsn_mpc::remote::{connect_prover_first, SeatKey, NOT_THE_SEAT};
    let _g = common::serial();
    let (pki, policy) = common::test_pki();
    let (seat, impostor) = (notary(7, &policy), notary(8, &policy));
    let seat_key = seat.public_key();
    // The relay its operator runs: it serves this prover's key only.
    let listed = Listed { provers: [pqtlsn_crypto::keccak::sha3_256(&prover_key().public_key())].into() };
    let s = setup_with(Arc::new(listed), Arc::new(Script(Mutex::new(false))), 64 << 20);
    // The impostor first (the relay itself, or anyone the fragment leaked to), then the seat, as
    // browsers that dial again while the relay still splices the last link.
    let wt = s.wt.clone();
    let (pair_tx, pair_rx) = std::sync::mpsc::channel::<(SessionId, [u8; 32])>();
    let dialers = std::thread::spawn(move || {
        let (session, ticket) = pair_rx.recv().unwrap();
        let mut out = Vec::new();
        for who in [impostor, seat] {
            let until = Instant::now() + Duration::from_secs(30);
            let l = loop {
                let l = dial(&wt.registration().unwrap(), "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
                match join(l, &session, &ticket, None, Duration::from_secs(10)) {
                    Ok(l) => break l,
                    Err(e) if refusal_of(&e) == Some(Refusal::Busy as u8) && Instant::now() < until => std::thread::sleep(Duration::from_millis(200)),
                    Err(e) => panic!("{e}"),
                }
            };
            out.push(serve_notary_link(l, &who, |_| {}).map(|_| ()));
        }
        out
    });
    // As `pqtlsn notarize --notary-relay` takes links: the relay's registration from a file,
    // one link at a time, the next dialed once the last was refused.
    let dir = std::env::temp_dir().join(format!("pqtlsn-relay-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let reg_file = dir.join("relay.hex");
    std::fs::write(&reg_file, format!("{}\n", pqtlsn_crypto::hex(&s.wt.registration().unwrap().encode()))).unwrap();
    let addr = s.prover_addr;
    let dial =
        RelayDial { at: addr.to_string(), registration: reg_file, pairing: None, fragment_out: None, wait: Duration::from_secs(60), vouch: None };
    let links = RelayLinks::new(&dial, Some(prover_key()), Box::new(move || std::net::TcpStream::connect(addr))).unwrap();
    // The page's half of the fragment: the session id and ticket the browsers join with.
    let rest = links.fragment.split("&relay=").nth(1).unwrap();
    let pairing = pqtlsn_crypto::parse_hex(rest).unwrap();
    pair_tx.send((pairing[..32].try_into().unwrap(), pairing[32..].try_into().unwrap())).unwrap();
    links.wait_first().unwrap();
    let mut refusals = Vec::new();
    let (mut session, ()) = connect_prover_first(
        config(),
        policy,
        |step| links.next(step, |e| panic!("{e}")),
        links.until,
        prover_key,
        None,
        SeatKey::Sha3(pqtlsn_crypto::keccak::sha3_256(&seat_key)),
        |e| {
            links.refused();
            refusals.push(e.clone());
        },
    )
    .expect("the seat, after the impostor");
    assert_eq!(refusals, vec![pqtlsn_mpc::error::MpcError::Refused(NOT_THE_SEAT)], "one refusal: the impostor's key");
    session.preprocess().unwrap();
    let (r, _) = common::run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer()]);
    pqtlsn_mpc::quorum::verify_release(&[seat_key], 1, &r.unwrap().release).unwrap();
    drop(session);
    let out = dialers.join().unwrap();
    assert!(out[0].is_err(), "the impostor served nothing");
    assert!(out[1].is_ok(), "{:?}", out[1]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A prover nothing vouches for, or whose proof is forged, is refused; a voucher that closes
/// while the session runs cuts the splice.
#[test]
fn a_closed_voucher_or_a_wrong_proof_is_refused_and_a_closing_one_cuts() {
    let s = setup(false, 64 << 20);
    let closed = prover_joins(&s).join().unwrap();
    assert_eq!(closed.err().and_then(|e| refusal_of(&e)), Some(Refusal::Closed as u8));
    *s.script.0.lock().unwrap() = true;
    let forged = |_: u8, _: &SessionId, _: &[u8; 32]| Ok(b"forged".to_vec());
    let forged = join(
        Box::new(TcpLink(std::net::TcpStream::connect(s.prover_addr).unwrap())),
        &SESSION,
        &TICKET,
        Some(&forged as &Prove),
        Duration::from_secs(10),
    );
    assert_eq!(forged.err().and_then(|e| refusal_of(&e)), Some(Refusal::NotTheProver as u8));
    let pt = prover_joins(&s);
    let mut b = browser(&s, Over::Wt).unwrap();
    let mut p = pt.join().unwrap().unwrap();
    b.send(b"ping").unwrap();
    let mut buf = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        got += p.recv(&mut buf[got..], Duration::from_secs(5)).unwrap();
    }
    assert_eq!(&buf, b"ping");
    *s.script.0.lock().unwrap() = false;
    // The end of the stream, or a closed link: a receive that only timed out is not a cut.
    let mut ended = false;
    for _ in 0..50 {
        match p.recv(&mut buf, Duration::from_millis(100)) {
            Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {}
            Ok(n) if n > 0 => panic!("bytes after the cut"),
            Ok(_) | Err(_) => {
                ended = true;
                break;
            }
        }
    }
    assert!(ended, "the relay cut the splice");
    std::thread::sleep(Duration::from_millis(300));
    assert!(s.relay.finished().iter().any(|sp| sp.session == SESSION && sp.ended == End::Vouch), "{:?}", s.relay.finished());
}

/// A browser over `wss://` is spliced the same way, and the cap ends a splice.
#[test]
fn the_session_cap_ends_a_splice_over_wss() {
    let s = setup(true, 1 << 20);
    let pt = prover_joins(&s);
    let mut b = browser(&s, Over::Wss).unwrap();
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
    assert!(s.relay.finished().iter().any(|sp| sp.session == SESSION && sp.ended == End::Cap), "{:?}", s.relay.finished());
}

/// A browser that floods over WebTransport while its prover reads nothing is held by QUIC's flow
/// control at the relay's small windows (`Buffers::RELAY`), not buffered at the prover endpoint's
/// 64 MiB or cut off, over both transports: its sends stop after about the relay's windows, and
/// every byte arrives once the prover reads.
#[test]
fn a_flooding_browser_is_held_within_the_relays_buffers() {
    const N: usize = 48 << 20;
    for over in [Over::Wt, Over::Wss] {
        let s = setup(true, 64 << 20);
        let pt = prover_joins(&s);
        let mut b = browser(&s, over).unwrap();
        let mut p = pt.join().unwrap().unwrap();
        let sent = Arc::new(AtomicU64::new(0));
        let sender = std::thread::spawn({
            let sent = sent.clone();
            move || {
                let chunk = vec![3u8; 64 << 10];
                for _ in 0..N / chunk.len() {
                    if b.send(&chunk).is_err() {
                        break;
                    }
                    sent.fetch_add(chunk.len() as u64, Ordering::AcqRel);
                }
                b
            }
        });
        std::thread::sleep(Duration::from_secs(3));
        // The native dialer queues up to 4 MiB and 16 MiB in flight of its own; the relay holds
        // its windows and buffers; the prover's socket the rest.
        let held = sent.load(Ordering::Acquire);
        assert!(held < 32 << 20, "the browser was not held: {held} bytes taken while nobody read");
        let mut got = 0usize;
        let mut buf = vec![0u8; 1 << 16];
        let until = Instant::now() + Duration::from_secs(60);
        while got < N && Instant::now() < until {
            match p.recv(&mut buf, Duration::from_millis(500)) {
                Ok(0) => break,
                Ok(n) => {
                    assert!(buf[..n].iter().all(|&x| x == 3));
                    got += n;
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {}
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(got, N, "every byte arrives once the prover reads");
        let _b = sender.join().unwrap();
    }
}
