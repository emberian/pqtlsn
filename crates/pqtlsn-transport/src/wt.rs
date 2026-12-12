//! WebTransport over HTTP/3 on the prover's public UDP port: how a browser seat reaches a prover
//! (browsers with `serverCertificateHashes`: Chromium 100+, Firefox 125+, Safari 26.4+). The
//! certificate is self-signed and short-lived, its SHA-256 travels in the registration
//! ([`crate::registration`]), and no name or certificate authority is involved. The browser's
//! upload runs on its own QUIC stack (paced CUBIC/BBR). A tab whose network blocks UDP takes
//! [`crate::wss`] instead.
//!
//! **Stack.** `quinn-proto` (QUIC) and `wtransport-proto` (HTTP/3 frames, QPACK with the static
//! table, WebTransport stream signals), both sans-IO: one driver thread owns the socket (the
//! crate's [`Datagrams`], so a test or benchmark can put a link emulator in front) and every session
//! is a [`Pipe`] link, the blocking model of [`crate::wss`], with no async runtime in the prover.
//!
//! **Certificates.** ECDSA P-256, one per epoch of [`EPOCH_SECS`] (6 days), valid from a day
//! before its epoch starts to [`VALID_SECS`] later (13 days; the W3C limit is 14). Each is a pure
//! function of the endpoint's secret and the epoch number (the key is derived, the signature is
//! RFC 6979 deterministic, every field fixed): a pool prover computes the registration's hashes
//! from the secret without binding the endpoint ([`registration`]), and rotation needs no state. The
//! endpoint serves the current epoch's certificate; the registration names the current and the
//! next, so one handed out at any moment stays good for at least one more epoch.
//!
//! **Admission and the ticket.** A new QUIC connection costs a stateless Retry first (so a
//! spoofed source cannot take another address's admission slot), then an admission permit
//! ([`crate::admission`], shared with the wss listener) before any handshake work. The session
//! request (extended CONNECT) must name the path `/pqtlsn/<ticket, hex>`, the registration's
//! ticket (`crate::registration::ticket` of the same secret, which the wss listener also
//! admits); anything else is refused and the connection closed. A stranger who finds the port
//! gets a QUIC handshake (one ECDSA signature) before the ticket is seen, within the admission's
//! handshake bounds.
//!
//! **The stream.** Once the session is accepted the prover opens one bidirectional WebTransport
//! stream (the browser takes it from `incomingBidirectionalStreams`) carrying the link's bytes
//! with no framing of their own, exactly the bytes of a TCP link. The prover opens it so that it
//! exists before either side has anything to say.

use crate::admission::{Admission, Permit};
use crate::datagram::{Datagrams, Udp};
use crate::pipe::{Buffers, Pipe, PipeLink};
use crate::registration::{Registration, TICKET_LEN};
use crate::Accepted;
use bytes::BytesMut;
use pqtlsn_mpc::net::Link;
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, Event, IdleTimeout, ServerConfig, StreamEvent,
    StreamId, TransportConfig, VarInt, WriteError,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wtransport_proto::frame::Frame;
use wtransport_proto::headers::Headers;
use wtransport_proto::session::{SessionRequest, SessionResponse};

/// Seconds in one certificate epoch.
pub const EPOCH_SECS: u64 = 6 * 86_400;
/// How long before its epoch a certificate is valid (clock skew).
pub const EARLY_SECS: u64 = 86_400;
/// A certificate's whole validity: `notAfter - notBefore`, under the 14 days browsers accept.
pub const VALID_SECS: u64 = 13 * 86_400;
// Under the browsers' 14 days, and the served certificate is valid through its whole epoch.
const _: () = assert!(VALID_SECS < 14 * 86_400 && EARLY_SECS + EPOCH_SECS <= VALID_SECS);
/// The path a session asks for is this, then the ticket in lowercase hex.
pub const PATH_PREFIX: &str = "/pqtlsn/";
/// Bytes the peer may send on a stream before the session request (or response) is complete.
const MAX_HEADERS: usize = 16 * 1024;
/// Link bytes handed to QUIC per write.
const WRITE_CHUNK: usize = 64 * 1024;
/// Datagrams sent per connection before the driver reads the socket again (so acknowledgements
/// are seen while a large flight goes out).
const BURST: usize = 64;
/// How long a closed link waits for QUIC to deliver what it holds before the connection goes.
pub const LINGER: Duration = Duration::from_secs(30);
/// How long a stopping driver keeps finishing links the protocol closed.
const STOP_GRACE: Duration = Duration::from_secs(10);
/// HTTP/3 error codes used here.
const H3_NO_ERROR: u32 = 0x100;
const H3_REQUEST_REJECTED: u32 = 0x10b;
/// `WEBTRANSPORT_STREAM` (a bidirectional stream's signal), the control stream's type.
const WT_BIDI_SIGNAL: u64 = 0x41;
const CONTROL_STREAM: u64 = 0x00;
const HEADERS_FRAME: u64 = 0x01;
const SETTINGS_FRAME: u64 = 0x04;
const DOMAIN_KEY: &[u8] = b"pqtlsn/webtransport/certificate-key/v1";
const DOMAIN_SERIAL: &[u8] = b"pqtlsn/webtransport/serial/v1";

// --- certificates -------------------------------------------------------------------------------

/// The epoch of a Unix time.
#[must_use]
pub fn epoch_at(unix_secs: u64) -> u64 {
    unix_secs / EPOCH_SECS
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// One epoch's certificate.
pub struct EpochCert {
    /// The DER certificate.
    pub der: Vec<u8>,
    /// Its private key, PKCS#8 DER.
    pub pkcs8: Vec<u8>,
}

impl EpochCert {
    /// SHA-256 of the DER certificate: what `serverCertificateHashes` names.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        pqtlsn_crypto::sha2::sha256(&self.der)
    }
}

fn derive(domain: &[u8], secret: &[u8], epoch: u64, counter: u8) -> [u8; 32] {
    let mut m = Vec::with_capacity(domain.len() + 4 + secret.len() + 9);
    m.extend_from_slice(domain);
    m.extend_from_slice(&(secret.len() as u32).to_be_bytes());
    m.extend_from_slice(secret);
    m.extend_from_slice(&epoch.to_be_bytes());
    m.push(counter);
    pqtlsn_crypto::sha2::sha256(&m)
}

/// rcgen's view of a P-256 key: RFC 6979 signatures, so the certificate is deterministic.
struct DetKey {
    key: p256::ecdsa::SigningKey,
    point: Vec<u8>,
}

impl rcgen::PublicKeyData for DetKey {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for DetKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use p256::ecdsa::signature::Signer;
        let sig: p256::ecdsa::Signature = self.key.sign(msg);
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

/// The certificate of `epoch` for an endpoint whose secret is `secret`.
pub fn certificate(secret: &[u8], epoch: u64) -> io::Result<EpochCert> {
    use p256::pkcs8::EncodePrivateKey;
    let bad = |e: &dyn std::fmt::Display| io::Error::other(format!("webtransport certificate: {e}"));
    // A scalar outside [1, n) has probability about 2^-32; the next counter takes it.
    let key = (0u8..=255)
        .find_map(|c| p256::ecdsa::SigningKey::from_bytes(&derive(DOMAIN_KEY, secret, epoch, c).into()).ok())
        .ok_or_else(|| bad(&"no scalar"))?;
    let point = key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let det = DetKey { key, point };
    let start = epoch.checked_mul(EPOCH_SECS).ok_or_else(|| bad(&"epoch out of range"))?;
    let not_before = start.saturating_sub(EARLY_SECS);
    let time =
        |s: u64| i64::try_from(s).ok().and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok()).ok_or_else(|| bad(&"time out of range"));
    let mut p = rcgen::CertificateParams::new(vec!["pqtlsn".to_string()]).map_err(|e| bad(&e))?;
    p.not_before = time(not_before)?;
    p.not_after = time(not_before + VALID_SECS)?;
    let mut serial = derive(DOMAIN_SERIAL, secret, epoch, 0);
    serial[0] &= 0x7f;
    p.serial_number = Some(rcgen::SerialNumber::from_slice(&serial[..16]));
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, "pqtlsn webtransport");
    p.distinguished_name = dn;
    // Fixed whichever rcgen features are on (its default is feature-dependent).
    let spki = rcgen::PublicKeyData::subject_public_key_info(&det);
    p.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(pqtlsn_crypto::sha2::sha256(&spki)[..20].to_vec());
    let cert = p.self_signed(&det).map_err(|e| bad(&e))?;
    let pkcs8 = det.key.to_pkcs8_der().map_err(|e| bad(&e))?.as_bytes().to_vec();
    Ok(EpochCert { der: cert.der().to_vec(), pkcs8 })
}

/// The registration of an endpoint with this secret reached at `addr`, at Unix time `unix_secs`:
/// its ticket and the hashes of the current and the next epoch's certificates.
pub fn registration_at(secret: &[u8], addr: SocketAddr, unix_secs: u64) -> io::Result<Registration> {
    let e = epoch_at(unix_secs);
    Ok(Registration {
        addr,
        ticket: crate::registration::ticket(secret),
        certhashes: [certificate(secret, e)?.hash(), certificate(secret, e + 1)?.hash()],
    })
}

/// [`registration_at`] now.
pub fn registration(secret: &[u8], addr: SocketAddr) -> io::Result<Registration> {
    registration_at(secret, addr, unix_now())
}

/// The path a session to an endpoint with this ticket asks for.
#[must_use]
pub fn path(ticket: &[u8; TICKET_LEN]) -> String {
    let mut s = String::from(PATH_PREFIX);
    for b in ticket {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// --- QUIC and TLS configuration ----------------------------------------------------------------

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// QUIC's transport settings; the windows are the endpoint's [`Buffers`]: the bytes a browser may
/// send ahead of what the link has read (per stream and per connection), and those sent and not
/// yet acknowledged.
fn transport(b: &Buffers) -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    // The session request, the data stream, and room for a browser's extra; its control stream
    // and two QPACK streams.
    t.max_concurrent_bidi_streams(VarInt::from_u32(4));
    t.max_concurrent_uni_streams(VarInt::from_u32(8));
    t.stream_receive_window(VarInt::from_u32(b.stream_window));
    t.receive_window(VarInt::from_u32(b.conn_window));
    t.send_window(b.send_window);
    // A session can sit quiet between phases for up to a minute (the prover talks to the
    // server meanwhile): keep-alives hold the path, the idle timeout catches a vanished peer.
    t.max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(30_000))));
    t.keep_alive_interval(Some(Duration::from_secs(5)));
    // Browsers require HTTP/3 datagram support for WebTransport; none is used, and received
    // ones are dropped.
    t.datagram_receive_buffer_size(Some(16 * 1024));
    // No DF bit on the socket: stay at the 1200-byte minimum rather than probe through
    // fragmentation (a VPN path's MTU is often 1280).
    t.mtu_discovery_config(None);
    Arc::new(t)
}

fn server_config(secret: &[u8], epoch: u64, buffers: &Buffers) -> io::Result<Arc<ServerConfig>> {
    let c = certificate(secret, epoch)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.pkcs8));
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(c.der)], key)
        .map_err(io::Error::other)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let mut s = ServerConfig::with_crypto(Arc::new(crypto));
    s.transport_config(transport(buffers));
    Ok(Arc::new(s))
}

/// The native dialer's check of the server: its certificate's hash is one of the registration's
/// (what a browser does with `serverCertificateHashes`), and the handshake is signed by it.
#[derive(Debug)]
struct Pinned {
    hashes: Vec<[u8; 32]>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let h = pqtlsn_crypto::sha2::sha256(end_entity);
        if self.hashes.contains(&h) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
        }
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn client_config(hashes: &[[u8; 32]]) -> io::Result<ClientConfig> {
    let provider = provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { hashes: hashes.to_vec(), provider }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let mut c = ClientConfig::new(Arc::new(crypto));
    c.transport_config(transport(&Buffers::PROVER));
    Ok(c)
}

// --- HTTP/3 framing ----------------------------------------------------------------------------

fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// A varint at the start of `b` and its length, or `None` if `b` is too short.
fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    let rest = b.get(1..len)?;
    Some((rest.iter().fold(u64::from(first & 0x3f), |v, &x| (v << 8) | u64::from(x)), len))
}

fn frame(ty: u64, payload: &[u8], out: &mut Vec<u8>) {
    put_varint(out, ty);
    put_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

/// The control stream's opening: its type, then SETTINGS: no QPACK dynamic table, extended
/// CONNECT, HTTP/3 datagrams, WebTransport (draft 02's switch for Chromium, the session count
/// of later drafts for the others).
fn control_stream_bytes() -> Vec<u8> {
    let mut s = Vec::new();
    for (id, v) in [(0x01u64, 0u64), (0x07, 0), (0x08, 1), (0x33, 1), (0x2b60_3742, 1), (0xc671_706a, 1)] {
        put_varint(&mut s, id);
        put_varint(&mut s, v);
    }
    let mut out = Vec::new();
    put_varint(&mut out, CONTROL_STREAM);
    frame(SETTINGS_FRAME, &s, &mut out);
    out
}

fn headers_frame(h: &Headers) -> Vec<u8> {
    let f = h.generate_frame();
    let mut out = Vec::new();
    frame(HEADERS_FRAME, f.payload(), &mut out);
    out
}

/// The first HEADERS frame in `buf`, skipping frames of other (reserved, unknown) types.
/// `Ok(None)`: more bytes are needed. `Err`: a frame that cannot be a session's headers.
fn first_headers(buf: &[u8]) -> Result<Option<Headers>, ()> {
    let mut b = buf;
    loop {
        let Some((ty, n)) = get_varint(b) else { return Ok(None) };
        let Some((len, m)) = get_varint(&b[n..]) else { return Ok(None) };
        let len = usize::try_from(len).map_err(|_| ())?;
        if len > MAX_HEADERS {
            return Err(());
        }
        let Some(payload) = b.get(n + m..n + m + len) else { return Ok(None) };
        match ty {
            HEADERS_FRAME => {
                let f = Frame::new_headers(std::borrow::Cow::Borrowed(payload));
                return Headers::with_frame(&f).map(Some).map_err(|_| ());
            }
            // DATA before HEADERS, or any frame only a control stream may carry.
            0x00 | 0x03 | 0x04 | 0x05 | 0x07 | 0x0d => return Err(()),
            _ => b = &b[n + m + len..],
        }
    }
}

// --- the endpoint ------------------------------------------------------------------------------

/// Configuration of a WebTransport endpoint.
pub struct WtConfig {
    /// The UDP address to bind.
    pub bind: SocketAddr,
    /// The address browsers reach, if not the bound one (port forwarding, 1:1 NAT).
    pub public: Option<SocketAddr>,
    /// The endpoint's long-term secret: its certificates and its ticket derive from it (the wss
    /// listener beside it takes the same ticket).
    pub secret: Vec<u8>,
    pub admission: Admission,
    /// What each link holds ([`Buffers::PROVER`] at a prover's endpoint, [`Buffers::RELAY`] at a
    /// relay's).
    pub buffers: Buffers,
}

/// A WebTransport endpoint: one UDP socket, any number of browsers.
pub struct WtEndpoint {
    running: Running,
    secret: Vec<u8>,
    ticket: [u8; TICKET_LEN],
    accepted: std::sync::Mutex<Receiver<Accepted>>,
}

/// Opened links waiting for the prover to take them.
const ACCEPT_QUEUE: usize = 16;

impl WtEndpoint {
    pub fn bind(cfg: WtConfig) -> io::Result<Self> {
        let net = Box::new(Udp::bind(cfg.bind)?);
        Self::bind_on(cfg, net)
    }

    /// [`WtEndpoint::bind`] on a datagram endpoint the caller made (`cfg.bind` is unused).
    pub fn bind_on(cfg: WtConfig, net: Box<dyn Datagrams>) -> io::Result<Self> {
        let ticket = crate::registration::ticket(&cfg.secret);
        let (tx, rx) = mpsc::sync_channel(ACCEPT_QUEUE);
        let server = Server {
            secret: cfg.secret.clone(),
            epoch: u64::MAX,
            config: None,
            admission: cfg.admission,
            accept: tx,
            path: path(&ticket),
            buffers: cfg.buffers,
        };
        let running = spawn(net, cfg.public, Some(server))?;
        Ok(Self { running, secret: cfg.secret, ticket, accepted: std::sync::Mutex::new(rx) })
    }

    /// The address browsers reach.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.running.local
    }

    /// The session ticket.
    #[must_use]
    pub fn ticket(&self) -> [u8; TICKET_LEN] {
        self.ticket
    }

    /// This endpoint's registration, now.
    pub fn registration(&self) -> io::Result<Registration> {
        registration(&self.secret, self.running.local)
    }

    /// The next opened link, waiting at most `timeout`.
    pub fn accept(&self, timeout: Duration) -> Option<Accepted> {
        self.accepted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).recv_timeout(timeout).ok()
    }
}

/// Dial a WebTransport prover from its registration, as a browser does (the native counterpart
/// of `seat/web/wt.js`), from a UDP socket bound to `bind`.
pub fn dial(reg: &Registration, bind: SocketAddr, timeout: Duration) -> io::Result<Box<dyn Link>> {
    dial_on(reg, Box::new(Udp::bind(bind)?), timeout)
}

/// [`dial`] from a datagram endpoint the caller made.
pub fn dial_on(reg: &Registration, net: Box<dyn Datagrams>, timeout: Duration) -> io::Result<Box<dyn Link>> {
    let target = reg.addr;
    let running = spawn(net, None, None)?;
    let (tx, rx) = mpsc::channel();
    running.send(Cmd::Dial(Dialing {
        target,
        hashes: reg.certhashes.to_vec(),
        path: path(&reg.ticket),
        reply: tx,
        deadline: Instant::now() + timeout,
    }));
    let (link, pipe) = rx
        .recv_timeout(timeout + Duration::from_secs(1))
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "webtransport session did not open"))??;
    Ok(Box::new(OwnedLink { link, pipe, _running: running }))
}

/// A dialer's link, which keeps its socket's driver running while it lives.
struct OwnedLink {
    link: PipeLink,
    pipe: Arc<Pipe>,
    _running: Running,
}

impl Link for OwnedLink {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.link.send(bytes)
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.link.recv(buf, timeout)
    }
    fn close(&mut self) {
        self.link.close();
    }
}

impl Drop for OwnedLink {
    fn drop(&mut self) {
        self.link.close();
        // The driver ends the connection once QUIC has delivered everything (or after LINGER).
        let until = Instant::now() + LINGER;
        while !self.pipe.remote_closed() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

// --- the driver --------------------------------------------------------------------------------

type DialReply = Sender<io::Result<(PipeLink, Arc<Pipe>)>>;

struct Dialing {
    target: SocketAddr,
    hashes: Vec<[u8; 32]>,
    path: String,
    reply: DialReply,
    deadline: Instant,
}

enum Cmd {
    Dial(Dialing),
}

struct Server {
    secret: Vec<u8>,
    /// The epoch `config` serves.
    epoch: u64,
    config: Option<Arc<ServerConfig>>,
    admission: Admission,
    accept: SyncSender<Accepted>,
    path: String,
    buffers: Buffers,
}

impl Server {
    /// The server configuration of the current epoch, rebuilt when the epoch turns; the error
    /// that kept it from being built, if one did (asked again on the next call).
    fn config(&mut self) -> io::Result<Arc<ServerConfig>> {
        let e = epoch_at(unix_now());
        if e != self.epoch || self.config.is_none() {
            self.epoch = e;
            self.config = Some(server_config(&self.secret, e, &self.buffers).inspect_err(|_| self.config = None)?);
        }
        Ok(self.config.clone().expect("built above"))
    }
}

/// Where a session's link goes once it is open.
enum Hand {
    Queue(SyncSender<Accepted>),
    Dialer(DialReply, Instant),
    Done,
}

struct Conn {
    q: Connection,
    server: bool,
    permit: Option<Permit>,
    /// Server: the path a request must name. Client: the path it asks for.
    path: String,
    /// Our control stream and what is still to be written on it.
    control: Option<(StreamId, Vec<u8>)>,
    /// The session's request stream, what was read from it, and what is still to be written.
    request: Option<StreamId>,
    req_in: Vec<u8>,
    req_out: Vec<u8>,
    /// The peer's unidirectional streams (control, QPACK): read and dropped.
    peer_uni: Vec<StreamId>,
    /// The session is accepted (server) or its response was 200 (client).
    session: bool,
    /// The data stream; the bytes of its signal still to write (server) or still to parse
    /// (client), and whether the signal is through.
    data: Option<StreamId>,
    data_head: Vec<u8>,
    data_ready: bool,
    pipe: Arc<Pipe>,
    hand: Hand,
    /// When the data stream's FIN was queued, and whether the peer has acknowledged everything.
    finished: Option<Instant>,
    acked: bool,
    closed: bool,
    peer: SocketAddr,
}

impl Conn {
    fn new(q: Connection, server: bool, permit: Option<Permit>, path: String, pipe: Arc<Pipe>, hand: Hand, peer: SocketAddr) -> Self {
        Self {
            q,
            server,
            permit,
            path,
            control: None,
            request: None,
            req_in: Vec::new(),
            req_out: Vec::new(),
            peer_uni: Vec::new(),
            session: false,
            data: None,
            data_head: Vec::new(),
            data_ready: false,
            pipe,
            hand,
            finished: None,
            acked: false,
            closed: false,
            peer,
        }
    }

    fn close(&mut self, now: Instant, code: u32, why: &'static str) {
        if !self.closed {
            self.log_stats(why);
        }
        if !self.closed {
            self.closed = true;
            self.q.close(now, VarInt::from_u32(code), bytes::Bytes::from_static(why.as_bytes()));
        }
        self.ended(why);
    }

    /// `PQTLSN_WT_STATS=1`: one line of the connection's QUIC statistics on stderr when it ends
    /// (for measurements on a real path; nothing in it is secret).
    fn log_stats(&self, why: &str) {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if !*ON.get_or_init(|| std::env::var_os("PQTLSN_WT_STATS").is_some_and(|v| v == "1")) {
            return;
        }
        let s = self.q.stats();
        eprintln!(
            "WTSTATS server={} why={why} rtt_ms={:.1} cwnd={} lost_packets={} lost_bytes={} congestion_events={} sent_packets={} udp_tx={} udp_rx={} udp_tx_bytes={} udp_rx_bytes={}",
            self.server,
            s.path.rtt.as_secs_f64() * 1e3,
            s.path.cwnd,
            s.path.lost_packets,
            s.path.lost_bytes,
            s.path.congestion_events,
            s.path.sent_packets,
            s.udp_tx.datagrams,
            s.udp_rx.datagrams,
            s.udp_tx.bytes,
            s.udp_rx.bytes,
        );
    }

    /// The connection is over (closed here or by the peer): the link ends, and a closed
    /// connection gives its admission slot back at once rather than when QUIC has drained it (a
    /// refused dialer's own CONNECTION_CLOSE arrives as a fresh connection, and would hold its
    /// source's slot for the drain time).
    fn ended(&mut self, why: &'static str) {
        self.pipe.set_remote_closed();
        self.permit = None;
        self.fail_dialer(why);
    }

    fn fail_dialer(&mut self, why: &'static str) {
        if let Hand::Dialer(reply, _) = std::mem::replace(&mut self.hand, Hand::Done) {
            let _ = reply.send(Err(io::Error::new(io::ErrorKind::ConnectionRefused, why)));
        }
    }

    fn handed(&self) -> bool {
        matches!(self.hand, Hand::Done) && self.data_ready
    }

    /// The handshake finished: our control stream, and (client) the session request.
    fn connected(&mut self) {
        if let Some(id) = self.q.streams().open(Dir::Uni) {
            self.control = Some((id, control_stream_bytes()));
        }
        if !self.server {
            if let Some(id) = self.q.streams().open(Dir::Bi) {
                let authority = self.q.remote_address();
                if let Ok(req) = SessionRequest::new(format!("https://{authority}{}", self.path)) {
                    self.req_out = headers_frame(req.headers());
                }
                self.request = Some(id);
            }
        }
    }

    /// Everything the connection has for us: events, new streams, readable bytes.
    fn events(&mut self, now: Instant) {
        while let Some(ev) = self.q.poll() {
            match ev {
                Event::Connected => self.connected(),
                Event::ConnectionLost { reason } => {
                    if !self.closed {
                        self.log_stats(&reason.to_string());
                    }
                    self.closed = true;
                    self.ended("connection lost");
                }
                Event::Stream(StreamEvent::Finished { id }) if Some(id) == self.data => self.acked = true,
                Event::Stream(StreamEvent::Stopped { id, .. }) if Some(id) == self.data => self.pipe.set_remote_closed(),
                Event::DatagramReceived => while self.q.datagrams().recv().is_some() {},
                _ => {}
            }
        }
        if self.closed {
            return;
        }
        while let Some(id) = self.q.streams().accept(Dir::Uni) {
            self.peer_uni.push(id);
        }
        while let Some(id) = self.q.streams().accept(Dir::Bi) {
            // Client: the server's data stream may arrive with (or before) the response.
            let wanted = if self.server { self.request.is_none() } else { self.data.is_none() };
            if wanted && self.server {
                self.request = Some(id);
            } else if wanted {
                self.data = Some(id);
            } else {
                let _ = self.q.recv_stream(id).stop(VarInt::from_u32(H3_REQUEST_REJECTED));
                let _ = self.q.send_stream(id).reset(VarInt::from_u32(H3_REQUEST_REJECTED));
            }
        }
        let mut sink = Vec::new();
        for id in std::mem::take(&mut self.peer_uni) {
            if read(&mut self.q, id, &mut sink, usize::MAX) != Read::Ended {
                self.peer_uni.push(id);
            }
            sink.clear();
        }
        if let Some(id) = self.request {
            let mut got = Vec::new();
            let r = read(&mut self.q, id, &mut got, MAX_HEADERS + 64);
            if !self.session {
                self.req_in.extend_from_slice(&got);
                if self.req_in.len() > MAX_HEADERS || matches!(r, Read::Ended | Read::Failed) {
                    return self.close(now, H3_REQUEST_REJECTED, "bad session request");
                }
                match first_headers(&self.req_in) {
                    Ok(None) => {}
                    Err(()) => return self.close(now, H3_REQUEST_REJECTED, "bad session request"),
                    Ok(Some(h)) if self.server => self.request_received(h, now),
                    Ok(Some(h)) => self.response_received(h, now),
                }
            } else if matches!(r, Read::Ended | Read::Failed) {
                // The session's stream ended (CLOSE_WEBTRANSPORT_SESSION and FIN, or a reset):
                // the session is over.
                self.pipe.set_remote_closed();
            }
        }
        if let Some(id) = self.data {
            let mut got = Vec::new();
            // A holding pipe takes no more than it has room for; QUIC keeps the rest, and its flow
            // control stops the peer once the window is spent.
            let r = read(&mut self.q, id, &mut got, self.pipe.in_room());
            if !self.server && !self.data_ready {
                self.data_head.extend_from_slice(&got);
                got.clear();
                match (get_varint(&self.data_head), self.request) {
                    _ if !self.session => {}
                    (Some((WT_BIDI_SIGNAL, n)), Some(req)) => match get_varint(&self.data_head[n..]) {
                        Some((sid, m)) if sid == u64::from(req) => {
                            got = self.data_head.split_off(n + m);
                            self.data_head.clear();
                            self.data_ready = true;
                            if let Hand::Dialer(reply, _) = std::mem::replace(&mut self.hand, Hand::Done) {
                                let _ = reply.send(Ok((PipeLink::new(self.pipe.clone(), None), self.pipe.clone())));
                            }
                        }
                        Some(_) => return self.close(now, H3_REQUEST_REJECTED, "stream of another session"),
                        None => {}
                    },
                    (Some(_), _) => return self.close(now, H3_REQUEST_REJECTED, "not a webtransport stream"),
                    (None, _) if self.data_head.len() > 16 => return self.close(now, H3_REQUEST_REJECTED, "not a webtransport stream"),
                    (None, _) => {}
                }
            }
            if !got.is_empty() && !self.pipe.push_in(&got) {
                return self.close(now, H3_REQUEST_REJECTED, "flooded");
            }
            if matches!(r, Read::Ended | Read::Failed) {
                self.pipe.set_remote_closed();
            }
        }
    }

    /// Server: the session request is in. Accept it if it names our path.
    fn request_received(&mut self, h: Headers, now: Instant) {
        let ok = SessionRequest::try_from(h).is_ok_and(|r| {
            let (got, want) = (r.path().as_bytes(), self.path.as_bytes());
            got.len() == want.len() && got.iter().zip(want).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0
        });
        if !ok {
            let mut resp = headers_frame(SessionResponse::not_found().headers());
            if let Some(id) = self.request {
                let _ = write_all(&mut self.q, id, &mut resp);
                let _ = self.q.send_stream(id).finish();
            }
            return self.close(now, H3_REQUEST_REJECTED, "no such session");
        }
        let mut resp = SessionResponse::ok();
        // Chromium checks this for a draft-02 session.
        resp.add("sec-webtransport-http3-draft", "draft02");
        self.req_out = headers_frame(resp.headers());
        self.session = true;
        let Some(req) = self.request else { return };
        let Some(id) = self.q.streams().open(Dir::Bi) else { return self.close(now, H3_REQUEST_REJECTED, "no stream") };
        put_varint(&mut self.data_head, WT_BIDI_SIGNAL);
        // The session id is the request stream's QUIC stream id.
        put_varint(&mut self.data_head, u64::from(req));
        self.data = Some(id);
        self.data_ready = true;
        let permit = self.permit.clone();
        if permit.as_ref().is_some_and(|p| p.opened(now).is_err()) {
            return self.close(now, H3_REQUEST_REJECTED, "admission");
        }
        if let (Hand::Queue(tx), Some(permit)) = (std::mem::replace(&mut self.hand, Hand::Done), permit) {
            let link = PipeLink::new(self.pipe.clone(), Some(permit.clone()));
            let a = Accepted { link, permit, peer: self.peer };
            if tx.try_send(a).is_err() {
                self.close(now, H3_REQUEST_REJECTED, "accept queue full");
            }
        }
    }

    /// Client: the session response is in.
    fn response_received(&mut self, h: Headers, now: Instant) {
        match SessionResponse::try_from(h) {
            Ok(r) if r.code().is_successful() => self.session = true,
            _ => self.close(now, H3_NO_ERROR, "session refused"),
        }
    }

    /// Move what is queued into QUIC's streams; close a finished link.
    fn writes(&mut self, now: Instant) {
        if self.closed {
            return;
        }
        if let Some((id, buf)) = self.control.as_mut() {
            if write_all(&mut self.q, *id, buf).is_err() {
                return self.close(now, H3_REQUEST_REJECTED, "control stream");
            }
        }
        if let Some(id) = self.request {
            if write_all(&mut self.q, id, &mut self.req_out).is_err() {
                return self.close(now, H3_REQUEST_REJECTED, "request stream");
            }
        }
        let Some(id) = self.data else { return };
        if !self.data_ready {
            return;
        }
        if self.server && write_all(&mut self.q, id, &mut self.data_head).is_err() {
            return self.close(now, H3_REQUEST_REJECTED, "data stream");
        }
        if !self.data_head.is_empty() {
            return;
        }
        while self.finished.is_none() && self.pipe.has_out() {
            let chunk = self.pipe.peek_out(WRITE_CHUNK);
            match self.q.send_stream(id).write(&chunk) {
                Ok(n) => self.pipe.consume_out(n),
                Err(WriteError::Blocked) => break,
                // Stopped by the peer: nothing more of the link can be delivered.
                Err(_) => return self.close(now, H3_NO_ERROR, "stream stopped"),
            }
        }
        if self.finished.is_none() && self.pipe.local_done() {
            let _ = self.q.send_stream(id).finish();
            self.finished = Some(now);
        }
        if let Some(t) = self.finished {
            if self.acked || now.saturating_duration_since(t) >= LINGER {
                self.close(now, H3_NO_ERROR, "done");
            }
        }
    }

    /// Run deadlines: the admission permit's, a dial's, the connection's own timers.
    fn timers(&mut self, now: Instant) {
        if self.q.poll_timeout().is_some_and(|t| t <= now) {
            self.q.handle_timeout(now);
        }
        if !self.closed && self.permit.as_ref().is_some_and(|p| p.expired(now)) {
            self.close(now, H3_REQUEST_REJECTED, "admission deadline");
        }
        if let Hand::Dialer(_, deadline) = &self.hand {
            if now >= *deadline {
                self.close(now, H3_NO_ERROR, "dial timed out");
            }
        }
    }
}

#[derive(PartialEq, Eq)]
enum Read {
    /// Read what there was; more may come.
    More,
    /// The peer finished the stream (everything is read).
    Ended,
    /// Reset, or not a readable stream.
    Failed,
}

/// Append what is readable on `id` (at most about `max` bytes) to `out`.
fn read(q: &mut Connection, id: StreamId, out: &mut Vec<u8>, max: usize) -> Read {
    let mut stream = q.recv_stream(id);
    let Ok(mut chunks) = stream.read(true) else { return Read::Failed };
    let r = loop {
        if out.len() >= max {
            break Read::More;
        }
        match chunks.next(max - out.len()) {
            Ok(Some(c)) => out.extend_from_slice(&c.bytes),
            Ok(None) => break Read::Ended,
            Err(quinn_proto::ReadError::Blocked) => break Read::More,
            Err(_) => break Read::Failed,
        }
    };
    let _ = chunks.finalize();
    r
}

/// Write as much of `buf` as `id` takes; the rest stays in `buf`.
fn write_all(q: &mut Connection, id: StreamId, buf: &mut Vec<u8>) -> Result<(), ()> {
    while !buf.is_empty() {
        match q.send_stream(id).write(buf) {
            Ok(n) => {
                buf.drain(..n);
            }
            Err(WriteError::Blocked) => return Ok(()),
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

struct Running {
    local: SocketAddr,
    cmds: Sender<Cmd>,
    wake: crate::datagram::Wake,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn send(&self, c: Cmd) {
        let _ = self.cmds.send(c);
        (self.wake)();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        (self.wake)();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Driver {
    net: Box<dyn Datagrams>,
    ep: Endpoint,
    server: Option<Server>,
    conns: HashMap<ConnectionHandle, Conn>,
    cmds: Receiver<Cmd>,
    wake: crate::datagram::Wake,
    stop: Arc<AtomicBool>,
    out: Vec<u8>,
}

fn spawn(net: Box<dyn Datagrams>, public: Option<SocketAddr>, server: Option<Server>) -> io::Result<Running> {
    let local = public.unwrap_or_else(|| net.local_addr());
    let wake = net.waker();
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let mut server = server;
    // Build the first certificate now, so a bad secret fails the bind rather than every browser.
    let config = match server.as_mut() {
        Some(s) => Some(s.config().map_err(|e| io::Error::new(e.kind(), format!("webtransport: the server certificate: {e}")))?),
        None => None,
    };
    let ep = Endpoint::new(Arc::new(EndpointConfig::default()), config, false, None);
    let mut d = Driver { net, ep, server, conns: HashMap::new(), cmds: rx, wake: wake.clone(), stop: stop.clone(), out: Vec::new() };
    let thread = std::thread::Builder::new().name("pqtlsn-wt".into()).spawn(move || d.run())?;
    Ok(Running { local, cmds: tx, wake, stop, thread: Some(thread) })
}

impl Driver {
    fn run(&mut self) {
        let mut buf = vec![0u8; 65_536];
        let mut stopping: Option<Instant> = None;
        let mut busy = false;
        loop {
            if self.stop.load(Ordering::Acquire) {
                let since = *stopping.get_or_insert_with(Instant::now);
                let closing = self.conns.values().any(|c| !c.closed && c.handed() && c.pipe.local_closed());
                if !closing || since.elapsed() >= STOP_GRACE {
                    break;
                }
            }
            while let Ok(c) = self.cmds.try_recv() {
                self.command(c);
            }
            let now = Instant::now();
            let next = self.conns.values_mut().filter_map(|c| c.q.poll_timeout()).min().unwrap_or(now + Duration::from_millis(100));
            let wait =
                if busy { Duration::ZERO } else { next.saturating_duration_since(now).clamp(Duration::from_micros(200), Duration::from_millis(100)) };
            // Everything that has arrived, the first datagram waited for.
            let mut w = wait;
            for _ in 0..256 {
                match self.net.recv(&mut buf, w) {
                    Ok(Some((n, src))) => self.datagram(src, &buf[..n]),
                    Ok(None) => break,
                    Err(_) => return self.shutdown(),
                }
                w = Duration::ZERO;
            }
            busy = self.service(Instant::now());
        }
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let now = Instant::now();
        for c in self.conns.values_mut() {
            c.close(now, H3_NO_ERROR, "endpoint closed");
        }
        // Send the CONNECTION_CLOSE frames.
        let _ = self.service(now);
    }

    fn command(&mut self, c: Cmd) {
        match c {
            Cmd::Dial(d) => {
                let config = match client_config(&d.hashes) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = d.reply.send(Err(e));
                        return;
                    }
                };
                let now = Instant::now();
                match self.ep.connect(now, config, d.target, &d.target.ip().to_string()) {
                    Ok((ch, q)) => {
                        let w = self.wake.clone();
                        let pipe = Pipe::new(Box::new(move || w()), Buffers::PROVER);
                        self.conns.insert(ch, Conn::new(q, false, None, d.path, pipe, Hand::Dialer(d.reply, d.deadline), d.target));
                    }
                    Err(e) => {
                        let _ = d.reply.send(Err(io::Error::other(e)));
                    }
                }
            }
        }
    }

    fn datagram(&mut self, src: SocketAddr, b: &[u8]) {
        let now = Instant::now();
        // The endpoint answers new connections with the current epoch's certificate.
        if let Some(s) = self.server.as_mut() {
            let epoch = s.epoch;
            match s.config() {
                Ok(c) if s.epoch != epoch => self.ep.set_server_config(Some(c)),
                Ok(_) => {}
                // Once per epoch: browsers are refused until a certificate is built.
                Err(e) if s.epoch != epoch => eprintln!("webtransport: the certificate for epoch {}: {e}", s.epoch),
                Err(_) => {}
            }
        }
        self.out.clear();
        let Some(ev) = self.ep.handle(now, src, None, None, BytesMut::from(b), &mut self.out) else { return };
        match ev {
            DatagramEvent::ConnectionEvent(ch, ev) => {
                if let Some(c) = self.conns.get_mut(&ch) {
                    c.q.handle_event(ev);
                }
            }
            DatagramEvent::Response(t) => self.net.send_to(&self.out[..t.size], t.destination),
            DatagramEvent::NewConnection(incoming) => {
                let Some(server) = self.server.as_mut() else { return self.ep.ignore(incoming) };
                // A stateless Retry first: only a source that receives at its address goes on to
                // take an admission slot.
                if !incoming.remote_address_validated() {
                    if incoming.may_retry() {
                        match self.ep.retry(incoming, &mut self.out) {
                            Ok(t) => self.net.send_to(&self.out[..t.size], t.destination),
                            Err(e) => self.ep.ignore(e.into_incoming()),
                        }
                    } else {
                        self.ep.ignore(incoming);
                    }
                    return;
                }
                let peer = incoming.remote_address();
                let Ok(permit) = server.admission.begin(peer.ip(), now) else { return self.ep.ignore(incoming) };
                let Ok(config) = server.config() else { return self.ep.ignore(incoming) };
                let (accept, path, buffers) = (server.accept.clone(), server.path.clone(), server.buffers);
                self.out.clear();
                match self.ep.accept(incoming, now, &mut self.out, Some(config)) {
                    Ok((ch, q)) => {
                        let w = self.wake.clone();
                        let pipe = Pipe::new(Box::new(move || w()), buffers);
                        self.conns.insert(ch, Conn::new(q, true, Some(permit), path, pipe, Hand::Queue(accept), peer));
                    }
                    Err(e) => {
                        if let Some(t) = e.response {
                            self.net.send_to(&self.out[..t.size], t.destination);
                        }
                    }
                }
            }
        }
    }

    /// Advance every connection; whether any still had datagrams to send (so the next read
    /// should not wait).
    fn service(&mut self, now: Instant) -> bool {
        let mut busy = false;
        let mut drained = Vec::new();
        for (&ch, c) in &mut self.conns {
            c.timers(now);
            c.events(now);
            c.writes(now);
            c.events(now);
            while let Some(ev) = c.q.poll_endpoint_events() {
                if let Some(back) = self.ep.handle_event(ch, ev) {
                    c.q.handle_event(back);
                }
            }
            let mut sent = 0;
            loop {
                self.out.clear();
                let Some(t) = c.q.poll_transmit(now, 1, &mut self.out) else { break };
                self.net.send_to(&self.out[..t.size], t.destination);
                sent += 1;
                if sent >= BURST {
                    busy = true;
                    break;
                }
            }
            if c.q.is_drained() {
                c.pipe.set_remote_closed();
                c.fail_dialer("connection closed");
                drained.push(ch);
            }
        }
        for ch in drained {
            self.conns.remove(&ch);
        }
        busy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip() {
        for v in [0u64, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, 0x2b60_3742, 0xc671_706a, (1 << 62) - 1] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            assert_eq!(get_varint(&b), Some((v, b.len())));
            assert_eq!(get_varint(&b[..b.len() - 1]), None);
        }
    }

    #[test]
    fn a_certificate_is_a_function_of_secret_and_epoch_and_lasts_13_days() {
        let a = certificate(b"secret", 1000).unwrap();
        assert_eq!(a.der, certificate(b"secret", 1000).unwrap().der);
        assert_ne!(a.hash(), certificate(b"secret", 1001).unwrap().hash());
        assert_ne!(a.hash(), certificate(b"other", 1000).unwrap().hash());
        // rustls takes the pair (the key matches the certificate).
        assert!(server_config(b"secret", 1000, &Buffers::PROVER).is_ok());
        let o = registration_at(b"secret", "198.51.100.7:4434".parse().unwrap(), 1000 * EPOCH_SECS + 5).unwrap();
        assert_eq!(o.ticket, crate::registration::ticket(b"secret"));
        assert_eq!(o.certhashes, [a.hash(), certificate(b"secret", 1001).unwrap().hash()]);
    }

    #[test]
    fn headers_frames_are_found_past_unknown_frames_and_bounded() {
        let req = SessionRequest::new("https://198.51.100.7:4434/pqtlsn/00ff").unwrap();
        let mut b = Vec::new();
        frame(0x21, b"grease", &mut b);
        b.extend_from_slice(&headers_frame(req.headers()));
        for cut in 0..b.len() {
            assert!(matches!(first_headers(&b[..cut]), Ok(None)), "cut at {cut}");
        }
        let h = first_headers(&b).unwrap().unwrap();
        assert_eq!(SessionRequest::try_from(h).unwrap().path(), "/pqtlsn/00ff");
        let mut big = Vec::new();
        put_varint(&mut big, HEADERS_FRAME);
        put_varint(&mut big, (MAX_HEADERS + 1) as u64);
        assert!(first_headers(&big).is_err());
        let mut data = Vec::new();
        frame(0x00, b"x", &mut data);
        assert!(first_headers(&data).is_err());
    }
}
