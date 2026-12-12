//! The offline TLS 1.3 server the session tests run against ([`server`]), its key-exchange half
//! and key schedule computed with the stock (non-MPC) primitives (the reference every MPC output is
//! compared against), and the runners that notarize one request against it. A test crate of its own
//! so that every test, example and other workspace links it as a dependency instead of reaching
//! into `pqtlsn-mpc/tests` by `#[path]`.

pub mod server;

use pqtlsn_mpc::error::Result as MpcResult;
use pqtlsn_mpc::notarize::{notarize, notarize_resumed, Notarized, Timing};
use pqtlsn_mpc::session::HandshakeEngine;
use pqtlsn_tls::flight::FlightPolicy;
pub use pqtlsn_tls::request::Request;
use pqtlsn_tls::webpki::{P256CaPolicy, Roots};
use server::{Seen, ServerFault};
use std::sync::{Mutex, MutexGuard};

use pqtlsn_crypto::kdf::HashAlg;
use pqtlsn_crypto::mlkem::{self, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::x25519;

pub struct Server {
    pub share: Vec<u8>,
    pub shared_secret: Vec<u8>,
}

/// Encapsulate (and, for the hybrid group, run X25519) against the client's `key_share`.
pub fn server_key_exchange(group: NamedGroup, client_share: &[u8], prg: &mut Prg) -> Server {
    assert_eq!(client_share.len(), group.client_share_len());
    let params = if group.mlkem_rank() == 4 { ML_KEM_1024 } else { ML_KEM_768 };
    let (ek, rest) = client_share.split_at(params.ek_len());
    let (ct, k) = mlkem::encapsulate(&params, ek, prg).expect("the joint encapsulation key is valid");
    let mut share = ct;
    let mut ss = k.to_vec();
    if group.has_x25519() {
        let y = prg.seed();
        share.extend_from_slice(&x25519::x25519_base(&y));
        ss.extend_from_slice(&x25519::x25519(&y, rest.try_into().unwrap()));
    }
    Server { share, shared_secret: ss }
}

pub struct Expected {
    pub chts: Vec<u8>,
    pub shts: Vec<u8>,
    pub cats: Vec<u8>,
    pub sats: Vec<u8>,
    pub client_key: [u8; 32],
    pub client_iv: [u8; 12],
}

/// The whole key schedule from the server's view.
pub fn key_schedule(suite: CipherSuite, shared_secret: &[u8], hello_hash: &[u8], handshake_hash: &[u8]) -> Expected {
    let alg: HashAlg = suite.hash();
    let hs = tls13::handshake_secret(alg, shared_secret);
    let (chts, shts) = tls13::handshake_traffic_secrets(alg, &hs, hello_hash);
    let ms = tls13::master_secret(alg, &hs);
    let (cats, sats) = tls13::application_traffic_secrets(alg, &ms, handshake_hash);
    let (key, iv) = tls13::traffic_keys(alg, &cats, 32);
    Expected { chts, shts, cats, sats, client_key: key.try_into().unwrap(), client_iv: iv }
}

/// Sessions hold gigabytes of preprocessing; tests in one binary run them one at a time.
pub fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub const HOST: &str = "notary.test";

/// The policy every party applies to the test server.
pub fn policy(root_der: &[u8]) -> FlightPolicy {
    FlightPolicy {
        server_name: HOST.into(),
        alpn_protocols: vec![b"http/1.1".to_vec()],
        now_unix: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
        p256_ca_policy: P256CaPolicy::ReportOnly,
        roots: Roots::Custom(vec![root_der.to_vec()]),
    }
}

/// A fresh PKI and the policy that trusts it.
pub fn test_pki() -> (server::TestPki, FlightPolicy) {
    let pki = server::pki();
    let p = policy(&pki.root_der);
    (pki, p)
}

/// One notarized request against a fresh test server.
pub fn run_against_test_server(
    engine: &mut dyn HandshakeEngine,
    pki: server::TestPki,
    fault: ServerFault,
    request: &[u8],
    private: &[std::ops::Range<usize>],
) -> (MpcResult<Notarized>, Seen) {
    run_shaped(engine, pki, fault, server::Shape::Fixed, &[Request::new(request, private)])
}

/// A session of `requests` against a fresh test server answering in `shape`.
pub fn run_shaped(
    engine: &mut dyn HandshakeEngine,
    pki: server::TestPki,
    fault: ServerFault,
    shape: server::Shape<'static>,
    requests: &[Request],
) -> (MpcResult<Notarized>, Seen) {
    run_timed(engine, pki, fault, shape, requests, Timing::default())
}

/// [`run_shaped`] with the driver's `timing`.
pub fn run_timed(
    engine: &mut dyn HandshakeEngine,
    pki: server::TestPki,
    fault: ServerFault,
    shape: server::Shape<'static>,
    requests: &[Request],
    timing: Timing,
) -> (MpcResult<Notarized>, Seen) {
    let (port, server) = server::serve_shaped(pki, engine.group(), engine.suite(), fault, shape);
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(60))).unwrap();
    let r = notarize(engine, &mut stream, HOST, requests, timing);
    drop(stream);
    (r, server.join().unwrap())
}

/// `n` GETs of `/item/<i>` for the test host: every one but the last without a `Connection`
/// header, the last with `Connection: close` ([`pqtlsn_tls::request::check_requests`]).
#[must_use]
pub fn gets(n: usize) -> Vec<Request> {
    (0..n)
        .map(|i| {
            let connection = if i + 1 == n { "Connection: close\r\n" } else { "" };
            Request::new(format!("GET /item/{i} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: pqtlsn/0.1\r\n{connection}\r\n").as_bytes(), &[])
        })
        .collect()
}

/// [`run_shaped`] with seat `wire` holding the server connection through its own relay
/// ([`pqtlsn_mpc::relay`]): the prover connects to that relay, and the seat checks its log.
pub fn run_relayed(
    session: &mut pqtlsn_mpc::session::Session,
    wire: usize,
    pki: server::TestPki,
    fault: ServerFault,
    shape: server::Shape<'static>,
    request: &[u8],
    private: &[std::ops::Range<usize>],
) -> (MpcResult<Notarized>, Seen) {
    let (port, server) = server::serve_shaped(pki, session.group(), session.suite(), fault, shape);
    let front = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = front.local_addr().unwrap();
    let (log, relay) = pqtlsn_mpc::relay::spawn(front, format!("127.0.0.1:{port}")).unwrap();
    session.parties[wire].wire_log = Some(log);
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(60))).unwrap();
    let r = notarize(session, &mut stream, HOST, &[Request::new(request, private)], Timing::default());
    drop(stream);
    let seen = server.join().unwrap();
    let _ = relay.join();
    (r, seen)
}

/// One notarized request as a resumption against a fresh resumption server
/// ([`server::serve_resumption`]): the ticket connection first, then the resumed one.
pub fn run_resumption(
    engine: &mut dyn HandshakeEngine,
    pki: server::TestPki,
    fault: server::ResumeFault,
    request: &[u8],
    private: &[std::ops::Range<usize>],
) -> (MpcResult<Notarized>, server::Resumed) {
    let (port, server) = server::serve_resumption(pki, engine.group(), engine.suite(), fault);
    let mut ticket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut connect = || std::net::TcpStream::connect(("127.0.0.1", port));
    let r = notarize_resumed(engine, &mut ticket, &mut connect, HOST, &[Request::new(request, private)], Timing::default());
    drop(ticket);
    (r, server.join().unwrap())
}
