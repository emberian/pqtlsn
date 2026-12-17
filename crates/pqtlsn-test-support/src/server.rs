//! A minimal TLS 1.3 server for offline end-to-end tests: one connection, any of the three suites, the
//! client's single ML-KEM or hybrid key share, an Ed25519 certificate from a test root, and
//! a fixed HTTP response, or one answer per request on a kept-alive connection ([`Shape::KeepAlive`]). Built from the stock (non-MPC) primitives only.

use pqtlsn_crypto::aead;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_tls::wire::*;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SigningKey, PKCS_ED25519};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::JoinHandle;

/// A deliberate server misbehaviour.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ServerFault {
    None,
    /// Sign `CertificateVerify` over a different transcript.
    BadCertificateVerify,
    /// Send a wrong `Finished`.
    BadFinished,
    /// Present a certificate for another name.
    WrongName,
    /// Send a ServerHello whose ciphertext differs from the one the keys come from.
    CorruptCiphertext,
    /// Send the encrypted flight as six records (every message split, Certificate across two
    /// records), with a pause of [`SLOW_GAP`] before each: longer than any silence a reader could
    /// take for the end of the flight.
    SlowSplitFlight,
}

/// The pause between flight records under [`ServerFault::SlowSplitFlight`].
pub const SLOW_GAP: std::time::Duration = std::time::Duration::from_millis(700);

pub struct TestPki {
    pub root_der: Vec<u8>,
    chain: Vec<Vec<u8>>,
    other_chain: Vec<Vec<u8>>,
    leaf_key: KeyPair,
}

pub fn pki() -> TestPki {
    pki_until(None)
}

/// [`pki`] with a leaf certificate valid until `not_after` (Unix seconds), or far into the future.
pub fn pki_until(not_after: Option<u64>) -> TestPki {
    let root_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = root_params.self_signed(&root_key).unwrap();
    let issuer = Issuer::new(root_params, root_key);
    let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut leaf = CertificateParams::new(vec!["notary.test".to_string()]).unwrap();
    if let Some(t) = not_after {
        leaf.not_after = rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_secs(t);
    }
    let leaf = leaf.signed_by(&leaf_key, &issuer).unwrap();
    let other = CertificateParams::new(vec!["elsewhere.test".to_string()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
    TestPki { root_der: root.der().to_vec(), chain: vec![leaf.der().to_vec()], other_chain: vec![other.der().to_vec()], leaf_key }
}

/// [`pki`] for the DNS name `name`, with the leaf key, the root and the leaf as DER, so that a
/// stand-in server keeps one key across runs ([`pki_from_der`]).
pub fn pki_named(name: &str) -> (TestPki, Vec<u8>) {
    pki_with(name, KeyPair::generate_for(&PKCS_ED25519).unwrap(), KeyPair::generate_for(&PKCS_ED25519).unwrap())
}

/// [`pki_named`] with both Ed25519 keys derived from `seed` (the root's seed SHA3-256 of
/// `seed ‖ "root"`, the leaf's of `seed ‖ "leaf"`). Every certificate byte is the same on every
/// call: Ed25519 signs deterministically, and rcgen derives each serial from the key and fixes the
/// default names and validity. A fixture's pinned root then survives its regeneration.
pub fn pki_seeded(name: &str, seed: &[u8; 32]) -> TestPki {
    let key = |label: &[u8]| {
        // PKCS#8 v1 of an Ed25519 private key (RFC 8410): the fixed head, then the 32-byte seed.
        let mut der = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
        der.extend_from_slice(&pqtlsn_crypto::keccak::sha3_256(&[&seed[..], label].concat()));
        KeyPair::try_from(der.as_slice()).unwrap()
    };
    pki_with(name, key(b"root"), key(b"leaf")).0
}

fn pki_with(name: &str, root_key: KeyPair, leaf_key: KeyPair) -> (TestPki, Vec<u8>) {
    let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = root_params.self_signed(&root_key).unwrap();
    let issuer = Issuer::new(root_params, root_key);
    let leaf = CertificateParams::new(vec![name.to_string()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
    let key_der = leaf_key.serialize_der();
    (TestPki { root_der: root.der().to_vec(), chain: vec![leaf.der().to_vec()], other_chain: vec![leaf.der().to_vec()], leaf_key }, key_der)
}

/// A [`TestPki`] from a root, a leaf and the leaf's PKCS#8 key, as [`pki_named`] gave them.
pub fn pki_from_der(root_der: Vec<u8>, leaf_der: Vec<u8>, key_der: &[u8]) -> TestPki {
    let leaf_key = KeyPair::try_from(key_der).unwrap();
    TestPki { root_der, chain: vec![leaf_der.clone()], other_chain: vec![leaf_der], leaf_key }
}

impl TestPki {
    /// The leaf certificate (DER).
    pub fn leaf_der(&self) -> &[u8] {
        &self.chain[0]
    }
}

/// Serve every connection on `listener`, a thread per connection, each answered with the HTTP
/// bytes `response` returns when the connection arrives (a stand-in server whose answer changes
/// between connections).
pub fn serve_forever_with(
    listener: TcpListener,
    pki: TestPki,
    group: NamedGroup,
    suite: CipherSuite,
    response: std::sync::Arc<dyn Fn() -> Vec<u8> + Send + Sync>,
) {
    serve_each(listener, pki, group, suite, response, |http| Shape::Bytes(http));
}

/// [`serve_forever_with`] by a server that ends its answers with no `close_notify`: it closes the
/// connection after the response (as servers that never send one do).
pub fn serve_forever_unclosed(
    listener: TcpListener,
    pki: TestPki,
    group: NamedGroup,
    suite: CipherSuite,
    response: std::sync::Arc<dyn Fn() -> Vec<u8> + Send + Sync>,
) {
    serve_each(listener, pki, group, suite, response, |http| Shape::Unclosed(http));
}

/// [`serve_forever_with`] by a server that updates its keys in the middle of each answer
/// ([`Shape::Updated`], halfway through the HTTP bytes, as TLS specifies).
pub fn serve_forever_updated(
    listener: TcpListener,
    pki: TestPki,
    group: NamedGroup,
    suite: CipherSuite,
    response: std::sync::Arc<dyn Fn() -> Vec<u8> + Send + Sync>,
) {
    serve_each(listener, pki, group, suite, response, |http| Shape::Updated { http, updates: 1, stale: false });
}

/// [`serve_forever_with`] by a server that completes a handshake in any of the three suites: each
/// connection's in the first of AES-128-GCM, ChaCha20-Poly1305 and AES-256-GCM its client offers
/// (a server offering both suites the program opens, as most do).
pub fn serve_forever_any_suite(listener: TcpListener, pki: TestPki, group: NamedGroup, response: std::sync::Arc<dyn Fn() -> Vec<u8> + Send + Sync>) {
    let pki = std::sync::Arc::new(pki);
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let (pki, response) = (pki.clone(), response.clone());
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(120)));
            let Some(suite) = offered_suite(&s) else { return };
            let http = response();
            let _ = run(&mut s, &pki, group, suite, ServerFault::None, Shape::Bytes(&http), &mut Seen::default());
        });
    }
}

/// The suite a server taking any of the three answers the ClientHello waiting on `s` in, read
/// without consuming it.
fn offered_suite(s: &TcpStream) -> Option<CipherSuite> {
    let mut head = [0u8; 5];
    let len = loop {
        match s.peek(&mut head) {
            Ok(5) => break 5 + usize::from(u16::from_be_bytes([head[3], head[4]])),
            Ok(0) | Err(_) => return None,
            Ok(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    };
    let mut rec = vec![0u8; len];
    loop {
        match s.peek(&mut rec) {
            Ok(n) if n == len => break,
            Ok(0) | Err(_) => return None,
            Ok(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
    let body = parse_handshake_message(&rec[5..], HS_CLIENT_HELLO).ok()?;
    let offered = parse_client_hello_body(body).ok()?.cipher_suites;
    [CipherSuite::Aes128GcmSha256, CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes256GcmSha384].into_iter().find(|c| offered.contains(&c.id()))
}

fn serve_each(
    listener: TcpListener,
    pki: TestPki,
    group: NamedGroup,
    suite: CipherSuite,
    response: std::sync::Arc<dyn Fn() -> Vec<u8> + Send + Sync>,
    shape: for<'a> fn(&'a [u8]) -> Shape<'a>,
) {
    let pki = std::sync::Arc::new(pki);
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let (pki, response) = (pki.clone(), response.clone());
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(120)));
            // The connection's own answer, dropped with it.
            let http = response();
            let _ = run(&mut s, &pki, group, suite, ServerFault::None, shape(&http), &mut Seen::default());
        });
    }
}

pub const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"balance\":42}";

/// `server_application_traffic_secret_0` of the last full handshake, published as soon as the
/// server derives it (before it reads the request): an oracle for tests that give a deviating
/// prover the most any deviation could teach it, the session's secret before its commitment.
/// Tests that read it hold the `serial()` guard.
pub static SATS_ORACLE: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);

/// What the server saw.
#[derive(Debug, Default)]
pub struct Seen {
    pub request: Vec<u8>,
    pub client_finished_ok: bool,
    /// `server_application_traffic_secret_0` as the server derived it.
    pub sats: Vec<u8>,
    /// `client_application_traffic_secret_0` as the server derived it.
    pub cats: Vec<u8>,
    /// Client `KeyUpdate` messages followed while reading the request.
    pub client_updates: usize,
    /// The application data the server sent, in order.
    pub response: Vec<u8>,
    /// Requests answered ([`Shape::KeepAlive`]: one per whole request read; otherwise one).
    pub answered: usize,
}

/// How the server answers a complete request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape<'a> {
    /// `NewSessionTicket`, [`RESPONSE`] in one record, `close_notify`.
    Fixed,
    /// `NewSessionTicket`, then a JSON body of `body` bytes, `Transfer-Encoding: chunked` with
    /// chunks of `chunk` bytes, the HTTP bytes cut into records of `record` bytes; halfway through,
    /// a server `KeyUpdate` and the rest under the next generation; then `close_notify`.
    Large { body: usize, chunk: usize, record: usize },
    /// `NewSessionTicket`, these HTTP bytes in one record, `close_notify`.
    Bytes(&'a [u8]),
    /// `NewSessionTicket`, these HTTP bytes in one record, and no `close_notify`.
    Unclosed(&'a [u8]),
    /// `NewSessionTicket`, these HTTP bytes cut into `records` records as even as they go,
    /// `close_notify`: [`Shape::Updated`]'s records without its `KeyUpdate`s.
    Cut { http: &'a [u8], records: usize },
    /// `NewSessionTicket`, then the HTTP bytes cut into `updates + 1` records as even as they go,
    /// each after the first behind a server `KeyUpdate` alone in its record and under the next
    /// generation from sequence number 0, then `close_notify` under the last. With `stale` the
    /// records after the last `KeyUpdate` and the `close_notify` stay under the generation before
    /// it, numbered on (no TLS server does that: the attack a requester's own server could run
    /// against a response check that moved by a rule the chain did not share).
    Updated { http: &'a [u8], updates: usize, stale: bool },
    /// No ticket; the connection kept alive across requests, each whole request answered as
    /// [`KeepAlive`] says, in order, until one says `Connection: close` (then `close_notify`).
    KeepAlive(KeepAlive),
    /// `NewSessionTicket` as soon as the client `Finished` is read, then a wait of this long for
    /// the request: none by then, `close_notify` and the connection closed, as api.kraken.com does
    /// after 15 s; one in time is answered as [`Shape::Fixed`] (no second ticket).
    Idle(std::time::Duration),
}

/// How a server that keeps its connection alive answers each request ([`Shape::KeepAlive`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeepAlive {
    /// Records per answer: the head, then the body cut into `records - 1` pieces as even as they
    /// go (one record: the whole answer).
    pub records: usize,
    /// Body bytes of each answer ([`keep_alive_answer`]).
    pub body: usize,
    /// Answer this request (counted from 0) with a 429 and no body.
    pub too_many_at: Option<usize>,
    /// After this many answers send `close_notify` and close, whatever was asked.
    pub close_after: Option<usize>,
}

impl KeepAlive {
    /// Three records an answer, as crates.io sends its API answers (a head, then the body in two),
    /// with a body of `body` bytes.
    #[must_use]
    pub const fn three(body: usize) -> Self {
        Self { records: 3, body, too_many_at: None, close_after: None }
    }
}

/// The answer to request `i` under `k` (`close`: its request said `Connection: close`): a 200 with
/// a JSON body of exactly `k.body` bytes (`k.body >= 16`) naming `i`, or the 429.
#[must_use]
pub fn keep_alive_answer(k: &KeepAlive, i: usize, close: bool) -> Vec<u8> {
    let connection = if close { "close" } else { "keep-alive" };
    if k.too_many_at == Some(i) {
        return format!("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: {connection}\r\n\r\n").into_bytes();
    }
    let mut body = format!("{{\"n\":{i},\"pad\":\"").into_bytes();
    let fill = k.body - body.len() - 2;
    body.extend((0..fill).map(|j| b'a' + (j % 26) as u8));
    body.extend_from_slice(b"\"}");
    let mut http = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n", body.len())
        .into_bytes();
    http.extend(body);
    http
}

/// The body [`Shape::Large`] sends: deterministic JSON of exactly `len` bytes (`len >= 16`).
#[must_use]
pub fn large_body(len: usize) -> Vec<u8> {
    let mut v = b"{\"text\":\"".to_vec();
    let fill = len - v.len() - 2;
    v.extend((0..fill).map(|i| b'a' + (i % 26) as u8));
    v.extend_from_slice(b"\"}");
    v
}

/// Whether `req` holds a whole HTTP/1.1 request: the header section and `Content-Length` bytes.
fn request_complete(req: &[u8]) -> bool {
    let Some(end) = req.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
    let head = String::from_utf8_lossy(&req[..end]).to_ascii_lowercase();
    let cl = head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
    req.len() >= end + 4 + cl
}

const KEY_UPDATE: [u8; 4] = [24, 0, 0, 1];

fn read_record(s: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 5];
    s.read_exact(&mut h)?;
    let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
    let mut p = vec![0u8; len];
    s.read_exact(&mut p)?;
    Ok((h[0], p))
}

fn record(ty: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![ty, 3, 3];
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// The client's key share in `group`, the one group this server takes. A hello with none (a client
/// probing its groups in turn) is answered as a server that sends no HelloRetryRequest answers it:
/// a `handshake_failure` alert, and the connection ends.
fn share_in(s: &mut TcpStream, shares: Vec<(u16, Vec<u8>)>, group: NamedGroup) -> std::io::Result<Vec<u8>> {
    if let Some((_, share)) = shares.into_iter().find(|(g, _)| *g == group.id()) {
        return Ok(share);
    }
    s.write_all(&record(CONTENT_ALERT, &[2, 40]))?;
    Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("no key share in {}", group.name())))
}

struct Dir {
    suite: CipherSuite,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}

impl Dir {
    fn new(suite: CipherSuite, secret: &[u8]) -> Self {
        let (key, iv) = tls13::record_keys(suite, secret);
        Self { suite, key, iv, seq: 0 }
    }

    fn seal(&mut self, ty: u8, content: &[u8]) -> Vec<u8> {
        let mut inner = content.to_vec();
        inner.push(ty);
        let aad = tls13::record_aad(inner.len() + 16);
        let ct = aead::seal(self.suite.aead(), &self.key, &tls13::record_nonce(&self.iv, self.seq), &aad, &inner);
        self.seq += 1;
        record(CONTENT_APPLICATION_DATA, &ct)
    }

    fn open(&mut self, payload: &[u8]) -> Option<(u8, Vec<u8>)> {
        let aad = tls13::record_aad(payload.len());
        let mut inner = aead::open(self.suite.aead(), &self.key, &tls13::record_nonce(&self.iv, self.seq), &aad, payload)?;
        self.seq += 1;
        let ty = inner.pop()?;
        Some((ty, inner))
    }
}

/// Serve one connection on a fresh local port. Returns the port and the server thread.
pub fn serve(pki: TestPki, group: NamedGroup, suite: CipherSuite, fault: ServerFault) -> (u16, JoinHandle<Seen>) {
    serve_shaped(pki, group, suite, fault, Shape::Fixed)
}

/// Serve every connection on a fresh local port with one PKI, a thread per connection (soak runs).
pub fn serve_forever(pki: TestPki, group: NamedGroup, suite: CipherSuite) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let pki = std::sync::Arc::new(pki);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { continue };
            let pki = pki.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(120)));
                let _ = run(&mut s, &pki, group, suite, ServerFault::None, Shape::Fixed, &mut Seen::default());
            });
        }
    });
    port
}

/// Serve every connection on `listener` with one PKI, a thread per connection, each answered as
/// `shape` says (a stand-in server that keeps its connections alive for the requests of a list,
/// for the probe and the session alike).
pub fn serve_forever_shaped(listener: TcpListener, pki: TestPki, group: NamedGroup, suite: CipherSuite, shape: Shape<'static>) {
    let pki = std::sync::Arc::new(pki);
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let pki = pki.clone();
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(120)));
            let _ = run(&mut s, &pki, group, suite, ServerFault::None, shape, &mut Seen::default());
        });
    }
}

/// [`serve`] with a chosen response [`Shape`].
pub fn serve_shaped(pki: TestPki, group: NamedGroup, suite: CipherSuite, fault: ServerFault, shape: Shape<'static>) -> (u16, JoinHandle<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(120))).unwrap();
        let mut seen = Seen::default();
        let _ = run(&mut s, &pki, group, suite, fault, shape, &mut seen);
        seen
    });
    (port, h)
}

fn run(
    s: &mut TcpStream,
    pki: &TestPki,
    group: NamedGroup,
    suite: CipherSuite,
    fault: ServerFault,
    shape: Shape<'_>,
    seen: &mut Seen,
) -> std::io::Result<()> {
    let mut prg = Prg::from_os();
    let (transcript, chts, ms) = full_handshake(s, pki, group, suite, fault, &mut prg)?;
    let alg = suite.hash();
    let (cats, sats) = tls13::application_traffic_secrets(alg, &ms, &alg.hash(&transcript));
    seen.sats = sats.clone();
    seen.cats = cats.clone();
    *SATS_ORACLE.lock().unwrap() = Some(sats.clone());
    if client_finished(s, suite, &chts, &transcript, seen)?.is_none() {
        return Ok(());
    }
    respond(s, suite, &cats, &sats, shape, seen)
}

/// A full handshake through the server `Finished`: returns `ClientHello .. server Finished`, the
/// client handshake traffic secret and the master secret.
fn full_handshake(
    s: &mut TcpStream,
    pki: &TestPki,
    group: NamedGroup,
    suite: CipherSuite,
    fault: ServerFault,
    prg: &mut Prg,
) -> std::io::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (_, ch) = read_record(s)?;
    let body = parse_handshake_message(&ch, HS_CLIENT_HELLO).unwrap();
    let hello = parse_client_hello_body(body).unwrap();
    let share = share_in(s, hello.key_shares().unwrap(), group)?;
    let kx = super::server_key_exchange(group, &share, prg);

    let mut sh_body = vec![3, 3];
    sh_body.extend_from_slice(&prg.seed());
    encode_vec8(&mut sh_body, &hello.legacy_session_id);
    sh_body.extend_from_slice(&suite.id().to_be_bytes());
    sh_body.push(0);
    let mut exts = Vec::new();
    exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    exts.extend_from_slice(&[0, 2, 3, 4]);
    let mut ks = group.id().to_be_bytes().to_vec();
    let mut sent_share = kx.share.clone();
    if fault == ServerFault::CorruptCiphertext {
        let n = sent_share.len();
        for b in &mut sent_share[n / 2..n / 2 + 64] {
            *b ^= 0x5a;
        }
    }
    encode_vec16(&mut ks, &sent_share);
    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    encode_vec16(&mut exts, &ks);
    encode_vec16(&mut sh_body, &exts);
    let sh = handshake_message(HS_SERVER_HELLO, &sh_body);
    s.write_all(&record(CONTENT_HANDSHAKE, &sh))?;
    s.write_all(&record(CONTENT_CHANGE_CIPHER_SPEC, &[1]))?;

    let alg = suite.hash();
    let mut transcript = ch.clone();
    transcript.extend_from_slice(&sh);
    let hs = tls13::handshake_secret(alg, &kx.shared_secret);
    let (chts, shts) = tls13::handshake_traffic_secrets(alg, &hs, &alg.hash(&transcript));
    let mut out = Dir::new(suite, &shts);

    let mut flight = Vec::new();
    let ee = handshake_message(HS_ENCRYPTED_EXTENSIONS, &[0, 0]);
    transcript.extend_from_slice(&ee);
    flight.extend_from_slice(&ee);
    let chain = if fault == ServerFault::WrongName { &pki.other_chain } else { &pki.chain };
    let mut cert_list = Vec::new();
    for c in chain {
        encode_vec24(&mut cert_list, c);
        cert_list.extend_from_slice(&[0, 0]);
    }
    let mut cert_body = vec![0];
    encode_vec24(&mut cert_body, &cert_list);
    let cert = handshake_message(HS_CERTIFICATE, &cert_body);
    transcript.extend_from_slice(&cert);
    flight.extend_from_slice(&cert);
    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    let mut th = alg.hash(&transcript);
    if fault == ServerFault::BadCertificateVerify {
        th[0] ^= 1;
    }
    signed.extend_from_slice(&th);
    let sig = pki.leaf_key.sign(&signed).unwrap();
    let mut cv_body = 0x0807u16.to_be_bytes().to_vec();
    encode_vec16(&mut cv_body, &sig);
    let cv = handshake_message(HS_CERTIFICATE_VERIFY, &cv_body);
    transcript.extend_from_slice(&cv);
    flight.extend_from_slice(&cv);
    let mut fin_data = tls13::finished_verify_data(alg, &shts, &alg.hash(&transcript));
    if fault == ServerFault::BadFinished {
        fin_data[0] ^= 1;
    }
    let fin = handshake_message(HS_FINISHED, &fin_data);
    transcript.extend_from_slice(&fin);
    flight.extend_from_slice(&fin);
    if fault == ServerFault::SlowSplitFlight {
        // EE | first half of Certificate | second half | CV first byte | rest of CV | Finished.
        let (e, c, v) = (ee.len(), ee.len() + cert.len(), ee.len() + cert.len() + cv.len());
        let cuts = [0, e, e + cert.len() / 2, c, c + 1, v, flight.len()];
        for w in cuts.windows(2) {
            std::thread::sleep(SLOW_GAP);
            s.write_all(&out.seal(CONTENT_HANDSHAKE, &flight[w[0]..w[1]]))?;
            s.flush()?;
        }
    } else {
        // EncryptedExtensions and Certificate in one record, CertificateVerify and Finished in another.
        let split = ee.len() + cert.len();
        s.write_all(&out.seal(CONTENT_HANDSHAKE, &flight[..split]))?;
        s.write_all(&out.seal(CONTENT_HANDSHAKE, &flight[split..]))?;
    }

    Ok((transcript, chts, tls13::master_secret(alg, &hs)))
}

/// Read the client `Finished` (over `transcript`, through the server `Finished`); returns it if it
/// decrypted, and records whether it verified.
fn client_finished(s: &mut TcpStream, suite: CipherSuite, chts: &[u8], transcript: &[u8], seen: &mut Seen) -> std::io::Result<Option<Vec<u8>>> {
    let alg = suite.hash();
    let mut cin = Dir::new(suite, chts);
    loop {
        let (ty, payload) = read_record(s)?;
        if ty == CONTENT_CHANGE_CIPHER_SPEC {
            continue;
        }
        let Some((_, msg)) = cin.open(&payload) else { return Ok(None) };
        let want = handshake_message(HS_FINISHED, &tls13::finished_verify_data(alg, chts, &alg.hash(transcript)));
        seen.client_finished_ok = msg == want;
        return Ok(Some(msg));
    }
}

/// The request under `cats` (following client `KeyUpdate`s), then the response under `sats` in
/// `shape`, then `close_notify` (unless the shape is [`Shape::Unclosed`]).
fn respond(s: &mut TcpStream, suite: CipherSuite, cats: &[u8], sats: &[u8], shape: Shape<'_>, seen: &mut Seen) -> std::io::Result<()> {
    if let Shape::KeepAlive(k) = shape {
        return keep_alive(s, suite, cats, sats, &k, seen);
    }
    if let Shape::Idle(wait) = shape {
        return idle(s, suite, cats, sats, wait, seen);
    }
    seen.answered = 1;
    let alg = suite.hash();
    // The request: application data until a whole HTTP request, following client KeyUpdates
    // (RFC 8446 section 4.6.3: the next record is the first, number 0, of the next generation).
    let next = |secret: &[u8]| pqtlsn_crypto::kdf::hkdf_expand_label(alg, secret, "traffic upd", b"", alg.out_len());
    let mut in_secret = cats.to_vec();
    let mut app_in = Dir::new(suite, &in_secret);
    let mut asked = false;
    while !request_complete(&seen.request) {
        let (_, payload) = read_record(s)?;
        let Some((ty, content)) = app_in.open(&payload) else { return Ok(()) };
        match ty {
            CONTENT_APPLICATION_DATA => seen.request.extend_from_slice(&content),
            CONTENT_HANDSHAKE if content.len() == 5 && content[..4] == KEY_UPDATE && content[4] <= 1 => {
                in_secret = next(&in_secret);
                app_in = Dir::new(suite, &in_secret);
                seen.client_updates += 1;
                asked |= content[4] == 1;
            }
            _ => return Ok(()),
        }
    }
    let mut out_secret = sats.to_vec();
    let mut app_out = Dir::new(suite, &out_secret);
    let mut update = |s: &mut TcpStream, app_out: &mut Dir| -> std::io::Result<()> {
        s.write_all(&app_out.seal(CONTENT_HANDSHAKE, &[24, 0, 0, 1, 0]))?;
        out_secret = next(&out_secret);
        *app_out = Dir::new(suite, &out_secret);
        Ok(())
    };
    s.write_all(&app_out.seal(CONTENT_HANDSHAKE, &handshake_message(HS_NEW_SESSION_TICKET, &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0x42, 0, 0])))?;
    if asked {
        update(s, &mut app_out)?;
    }
    match shape {
        Shape::Fixed => {
            s.write_all(&app_out.seal(CONTENT_APPLICATION_DATA, RESPONSE))?;
            seen.response = RESPONSE.to_vec();
        }
        Shape::Bytes(http) | Shape::Unclosed(http) => {
            s.write_all(&app_out.seal(CONTENT_APPLICATION_DATA, http))?;
            seen.response = http.to_vec();
        }
        Shape::Cut { http, records } => {
            for i in 0..records {
                s.write_all(&app_out.seal(CONTENT_APPLICATION_DATA, &http[http.len() * i / records..http.len() * (i + 1) / records]))?;
            }
            seen.response = http.to_vec();
        }
        Shape::Updated { http, updates, stale } => {
            let pieces = updates + 1;
            for i in 0..pieces {
                if i > 0 {
                    if stale && i == updates {
                        s.write_all(&app_out.seal(CONTENT_HANDSHAKE, &[24, 0, 0, 1, 0]))?;
                    } else {
                        update(s, &mut app_out)?;
                    }
                }
                s.write_all(&app_out.seal(CONTENT_APPLICATION_DATA, &http[http.len() * i / pieces..http.len() * (i + 1) / pieces]))?;
            }
            seen.response = http.to_vec();
        }
        Shape::Large { body, chunk, record } => {
            let mut http = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
            for c in large_body(body).chunks(chunk) {
                http.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
                http.extend_from_slice(c);
                http.extend_from_slice(b"\r\n");
            }
            http.extend_from_slice(b"0\r\n\r\n");
            let pieces: Vec<&[u8]> = http.chunks(record).collect();
            for (i, p) in pieces.iter().enumerate() {
                if i == pieces.len() / 2 {
                    update(s, &mut app_out)?;
                }
                s.write_all(&app_out.seal(CONTENT_APPLICATION_DATA, p))?;
            }
            seen.response = http;
        }
        Shape::KeepAlive(_) | Shape::Idle(_) => unreachable!("answered above"),
    }
    if !matches!(shape, Shape::Unclosed(_)) {
        s.write_all(&app_out.seal(CONTENT_ALERT, &[1, 0]))?;
    }
    s.flush()?;
    Ok(())
}

/// [`Shape::Idle`]: the ticket at once, then `wait` for the request; none whole by then,
/// `close_notify`, the write side shut and the client read to its end; one in time, [`RESPONSE`]
/// and `close_notify`.
fn idle(s: &mut TcpStream, suite: CipherSuite, cats: &[u8], sats: &[u8], wait: std::time::Duration, seen: &mut Seen) -> std::io::Result<()> {
    let mut app_in = Dir::new(suite, cats);
    let mut app_out = Dir::new(suite, sats);
    s.write_all(&app_out.seal(CONTENT_HANDSHAKE, &handshake_message(HS_NEW_SESSION_TICKET, &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0x42, 0, 0])))?;
    s.flush()?;
    let until = std::time::Instant::now() + wait;
    while !request_complete(&seen.request) {
        let left = until.saturating_duration_since(std::time::Instant::now());
        let arrived = !left.is_zero() && {
            s.set_read_timeout(Some(left))?;
            let mut b = [0u8; 1];
            match s.peek(&mut b) {
                Ok(n) => n > 0,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => false,
                Err(e) => return Err(e),
            }
        };
        if !arrived {
            s.write_all(&app_out.seal(CONTENT_ALERT, &[1, 0]))?;
            s.flush()?;
            let _ = s.shutdown(std::net::Shutdown::Write);
            s.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
            let mut sink = [0u8; 4096];
            while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
            return Ok(());
        }
        s.set_read_timeout(Some(std::time::Duration::from_secs(120)))?;
        let (_, payload) = read_record(s)?;
        let Some((ty, content)) = app_in.open(&payload) else { return Ok(()) };
        if ty != CONTENT_APPLICATION_DATA {
            return Ok(());
        }
        seen.request.extend_from_slice(&content);
    }
    seen.answered = 1;
    s.write_all(&app_out.seal(CONTENT_APPLICATION_DATA, RESPONSE))?;
    seen.response = RESPONSE.to_vec();
    s.write_all(&app_out.seal(CONTENT_ALERT, &[1, 0]))?;
    s.flush()
}

/// The length of the whole HTTP/1.1 request at the start of `buf`, if one is there.
fn request_len(buf: &[u8]) -> Option<usize> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    let cl = head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
    (buf.len() >= end + 4 + cl).then_some(end + 4 + cl)
}

/// [`Shape::KeepAlive`]: answer each whole request as it arrives, in order; after the answer to a
/// request that says `Connection: close`, or after `close_after` answers, `close_notify`, then a
/// lingering close (stop sending, read the client to its end) so that requests still in flight do
/// not make the connection reset.
fn keep_alive(s: &mut TcpStream, suite: CipherSuite, cats: &[u8], sats: &[u8], k: &KeepAlive, seen: &mut Seen) -> std::io::Result<()> {
    let mut app_in = Dir::new(suite, cats);
    let mut app_out = Dir::new(suite, sats);
    let mut pending = Vec::new();
    loop {
        while let Some(n) = request_len(&pending) {
            let req: Vec<u8> = pending.drain(..n).collect();
            let close = String::from_utf8_lossy(&req).to_ascii_lowercase().contains("\r\nconnection: close\r\n");
            let http = keep_alive_answer(k, seen.answered, close);
            let pieces = k.records.max(1);
            let head = http.windows(4).position(|w| w == b"\r\n\r\n").map_or(http.len(), |p| p + 4);
            let (h, body) = http.split_at(head);
            if pieces == 1 || body.is_empty() {
                s.write_all(&app_out.seal(CONTENT_APPLICATION_DATA, &http))?;
            } else {
                s.write_all(&app_out.seal(CONTENT_APPLICATION_DATA, h))?;
                for piece in body.chunks(body.len().div_ceil(pieces - 1)) {
                    s.write_all(&app_out.seal(CONTENT_APPLICATION_DATA, piece))?;
                }
            }
            s.flush()?;
            seen.response.extend_from_slice(&http);
            seen.answered += 1;
            if close || k.close_after == Some(seen.answered) {
                s.write_all(&app_out.seal(CONTENT_ALERT, &[1, 0]))?;
                s.flush()?;
                let _ = s.shutdown(std::net::Shutdown::Write);
                let mut sink = [0u8; 4096];
                while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
                return Ok(());
            }
        }
        let Ok((_, payload)) = read_record(s) else { return Ok(()) };
        let Some((ty, content)) = app_in.open(&payload) else { return Ok(()) };
        if ty != CONTENT_APPLICATION_DATA {
            return Ok(());
        }
        seen.request.extend_from_slice(&content);
        pending.extend_from_slice(&content);
    }
}

/// A deliberate misbehaviour of the resumption server ([`serve_resumption`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResumeFault {
    None,
    /// The ticket connection completes but no `NewSessionTicket` is sent.
    NoTicket,
    /// The second connection ignores the PSK and answers as a full handshake does.
    FullHandshake,
    /// The resumed server `Finished` is wrong.
    BadFinished,
}

/// What the resumption server saw on its two connections.
#[derive(Debug, Default)]
pub struct Resumed {
    /// The ticket connection.
    pub ticket: Seen,
    /// The resumed connection (`sats` there is the resumed `SATS_0`).
    pub resumed: Seen,
    /// Whether the resumed `ClientHello` offered the issued ticket with a binder that verified.
    pub binder_ok: bool,
}

/// Serve two connections on a fresh local port: a full handshake that issues a real
/// `NewSessionTicket` (RFC 8446 section 4.6.1), then a `psk_dhe_ke` resumption of that ticket
/// (binder checked; `EncryptedExtensions` and `Finished`, no certificate), with the request and
/// [`RESPONSE`] as [`serve`] answers them.
pub fn serve_resumption(pki: TestPki, group: NamedGroup, suite: CipherSuite, fault: ResumeFault) -> (u16, JoinHandle<Resumed>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let mut r = Resumed::default();
        let mut prg = Prg::from_os();
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(120))).unwrap();
        let ticket = issue_ticket(&mut s, &pki, group, suite, fault, &mut prg, &mut r.ticket).ok().flatten();
        drop(s);
        // Without a ticket the client never comes back; with one it may still fail before it does.
        if let Some(t) = ticket {
            if let Some(mut s) = accept_within(&listener, std::time::Duration::from_secs(60)) {
                s.set_read_timeout(Some(std::time::Duration::from_secs(120))).unwrap();
                let _ = resume(&mut s, group, suite, fault, &t, &mut prg, &mut r);
            }
        }
        r
    });
    (port, h)
}

/// The next connection on `listener`, or `None` after `wait`.
fn accept_within(listener: &TcpListener, wait: std::time::Duration) -> Option<TcpStream> {
    listener.set_nonblocking(true).ok()?;
    let until = std::time::Instant::now() + wait;
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).ok()?;
                return Some(s);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
}

/// The ticket connection: a full handshake, the client `Finished`, then one ticket under
/// `SATS_0`; returns `(ticket, psk)`.
fn issue_ticket(
    s: &mut TcpStream,
    pki: &TestPki,
    group: NamedGroup,
    suite: CipherSuite,
    fault: ResumeFault,
    prg: &mut Prg,
    seen: &mut Seen,
) -> std::io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let alg = suite.hash();
    let (transcript, chts, ms) = full_handshake(s, pki, group, suite, ServerFault::None, prg)?;
    let (_, sats) = tls13::application_traffic_secrets(alg, &ms, &alg.hash(&transcript));
    let Some(fin) = client_finished(s, suite, &chts, &transcript, seen)? else { return Ok(None) };
    if !seen.client_finished_ok || fault == ResumeFault::NoTicket {
        return Ok(None);
    }
    let mut t = transcript;
    t.extend_from_slice(&fin);
    let rms = tls13::resumption_master_secret(alg, &ms, &alg.hash(&t));
    let nonce = [0u8, 1];
    let psk = tls13::resumption_psk(alg, &rms, &nonce);
    let ticket = prg.bytes(48);
    let mut body = 600u32.to_be_bytes().to_vec();
    body.extend_from_slice(&prg.bytes(4));
    encode_vec8(&mut body, &nonce);
    encode_vec16(&mut body, &ticket);
    encode_vec16(&mut body, &[]);
    let mut out = Dir::new(suite, &sats);
    s.write_all(&out.seal(CONTENT_HANDSHAKE, &handshake_message(HS_NEW_SESSION_TICKET, &body)))?;
    s.flush()?;
    // The client closes with close_notify.
    let _ = read_record(s);
    Ok(Some((ticket, psk)))
}

/// The resumed connection.
fn resume(
    s: &mut TcpStream,
    group: NamedGroup,
    suite: CipherSuite,
    fault: ResumeFault,
    t: &(Vec<u8>, Vec<u8>),
    prg: &mut Prg,
    r: &mut Resumed,
) -> std::io::Result<()> {
    let alg = suite.hash();
    let (ticket, psk) = t;
    let (_, ch) = read_record(s)?;
    let hello = parse_client_hello_body(parse_handshake_message(&ch, HS_CLIENT_HELLO).unwrap()).unwrap();
    let early = tls13::early_secret(alg, psk);
    let Ok((n, binders)) = pqtlsn_tls::flight::binder_prefix(&ch) else { return Ok(()) };
    let offered = hello.extension(EXT_PRE_SHARED_KEY).and_then(|b| {
        let mut c = Cursor::new(b);
        let mut ic = Cursor::new(c.vec16().ok()?);
        ic.vec16().ok().map(<[u8]>::to_vec)
    });
    let binder = tls13::psk_binder(alg, &tls13::resumption_binder_key(alg, &early), &alg.hash(&ch[..n]));
    r.binder_ok = offered.as_deref() == Some(ticket.as_slice()) && binders.first() == Some(&binder);
    if !r.binder_ok {
        return Ok(());
    }
    let share = share_in(s, hello.key_shares().unwrap(), group)?;
    let kx = super::server_key_exchange(group, &share, prg);
    let mut sh_body = vec![3, 3];
    sh_body.extend_from_slice(&prg.seed());
    encode_vec8(&mut sh_body, &hello.legacy_session_id);
    sh_body.extend_from_slice(&suite.id().to_be_bytes());
    sh_body.push(0);
    let mut exts = Vec::new();
    exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    exts.extend_from_slice(&[0, 2, 3, 4]);
    let mut ks = group.id().to_be_bytes().to_vec();
    encode_vec16(&mut ks, &kx.share);
    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    encode_vec16(&mut exts, &ks);
    if fault != ResumeFault::FullHandshake {
        exts.extend_from_slice(&EXT_PRE_SHARED_KEY.to_be_bytes());
        exts.extend_from_slice(&[0, 2, 0, 0]);
    }
    encode_vec16(&mut sh_body, &exts);
    let sh = handshake_message(HS_SERVER_HELLO, &sh_body);
    s.write_all(&record(CONTENT_HANDSHAKE, &sh))?;
    s.write_all(&record(CONTENT_CHANGE_CIPHER_SPEC, &[1]))?;
    if fault == ResumeFault::FullHandshake {
        return Ok(());
    }
    let mut transcript = ch.clone();
    transcript.extend_from_slice(&sh);
    let hs = tls13::psk_handshake_secret(alg, &early, &kx.shared_secret);
    let (chts, shts) = tls13::handshake_traffic_secrets(alg, &hs, &alg.hash(&transcript));
    let ee = handshake_message(HS_ENCRYPTED_EXTENSIONS, &[0, 0]);
    transcript.extend_from_slice(&ee);
    let mut fin_data = tls13::finished_verify_data(alg, &shts, &alg.hash(&transcript));
    if fault == ResumeFault::BadFinished {
        fin_data[0] ^= 1;
    }
    let fin = handshake_message(HS_FINISHED, &fin_data);
    transcript.extend_from_slice(&fin);
    let mut out = Dir::new(suite, &shts);
    s.write_all(&out.seal(CONTENT_HANDSHAKE, &[ee, fin].concat()))?;
    s.flush()?;
    let ms = tls13::master_secret(alg, &hs);
    let (cats, sats) = tls13::application_traffic_secrets(alg, &ms, &alg.hash(&transcript));
    r.resumed.sats = sats.clone();
    r.resumed.cats = cats.clone();
    if client_finished(s, suite, &chts, &transcript, &mut r.resumed)?.is_none() || !r.resumed.client_finished_ok {
        return Ok(());
    }
    respond(s, suite, &cats, &sats, Shape::Fixed, &mut r.resumed)
}
