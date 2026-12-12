//! WebSocket over TLS for browsers whose network blocks UDP (where WebTransport, `crate::wt`,
//! cannot run). Same host, same admission, same [`Link`]. The tab dials the URL its fragment names
//! (`crate::registration::Link`): `wss://<host>[:port][/prefix]/pqtlsn/<ticket, hex>`, where the
//! host is the prover's bare IP address or a name.
//!
//! Who terminates TLS ([`Tls`]):
//!
//! - **This listener** ([`Tls::Here`]), with a WebPKI certificate for the prover's IP address
//!   (below) or for a name that resolves to it.
//! - **A proxy on the prover's host** ([`Tls::Proxy`]) the prover already has: its own web server
//!   (Caddy, nginx) on a host with a name, or a tunnel (cloudflared, ngrok, a Tailscale Funnel), so
//!   a prover with no public address and no certificate of its own needs no relay. The listener
//!   then speaks plain WebSocket and binds loopback only: only processes on the host reach it, and
//!   the ticket travels inside the proxy's TLS up to the host. Every connection comes from the
//!   proxy, so the per-source admission bounds apply to the address the proxy reports in a header
//!   named by the operator, read once the request has passed the ticket and origin checks
//!   ([`crate::admission`], "Behind a proxy"); without one, the proxy's clients share one source's
//!   bounds.
//!
//! A page served over https may open only `wss://` (mixed-content rules), and a browser accepts a
//! `wss://203.0.113.7/` certificate only from the WebPKI: Let's Encrypt has issued IP-address
//! certificates since January 2026, short-lived profile only (about 6 days), validated by
//! http-01 or tls-alpn-01. So the listener:
//!
//! - takes its certificate as DER and swaps it while running ([`WssListener::set_certificate`]):
//!   the prover renews every few days without a restart;
//! - answers the ACME **tls-alpn-01** challenge itself on the same port
//!   ([`WssListener::set_acme_challenge`]): a ClientHello offering only `acme-tls/1` gets the
//!   challenge certificate and the connection is closed after the handshake (RFC 8737). Renewal
//!   therefore works while the listener holds port 443.
//!
//! **Obtaining an IP-address certificate** (ember's to do on a host with a public address; Let's Encrypt
//! issues IP-address certificates only under the `shortlived` profile, valid 6 days, by http-01):
//!
//! 1. Open TCP 80 (the challenge) and the listener's port (443, so UDP-blocked networks that pass
//!    only web traffic reach it) to the prover's public IPv4 address `A.B.C.D`.
//! 2. Certbot 5.4 or later (`--ip-address` arrived in 5.3; webroot for IP addresses in 5.4), with
//!    nothing else on port 80: `certbot certonly --standalone --preferred-profile shortlived
//!    --ip-address A.B.C.D`. The files land in `/etc/letsencrypt/live/A.B.C.D/`. Try `--staging`
//!    first.
//! 3. Renewal runs at half the lifetime (3 days) from certbot's timer. Its `--deploy-hook` (set
//!    with `certbot reconfigure`) tells the prover to call [`load_pem`] and
//!    [`WssListener::set_certificate`]; open connections keep their session.
//! 4. Without port 80, an ACME client that speaks tls-alpn-01 can validate on the listener's own
//!    port: install its challenge certificate with [`WssListener::set_acme_challenge`]. Certbot
//!    does not speak tls-alpn-01.
//!
//! **Who may open a link.** As at the WebTransport endpoint (`crate::wt`), the upgrade request
//! must name the path `/pqtlsn/<ticket, hex>`, the ticket of the prover's registration
//! (`crate::registration`): a stranger who finds the port gets a TLS handshake and a 404, never a
//! link the prover would take (review V4, 2026-12-11; before, the first WebSocket anyone opened
//! was the prover's seat link for that attempt). The ticket travels inside TLS, so an observer of
//! the path does not learn it. With an
//! [`Origins::Only`] list, a request without `Origin` is refused too: the list exists to keep
//! pages other than the seat's from dialing, and a client that sends no `Origin` is not the
//! seat's page.
//!
//! The certificate authenticates nothing pqtlsn relies on: the link layer above authenticates
//! the prover by its ML-DSA key and seals every byte. It only gets the browser to open the socket. A
//! proxy's TLS is the same: the proxy carries the sealed link and can do to it what a relay can
//! (delay or cut it), nothing more.
//!
//! Messages are binary, at most [`MESSAGE`] bytes each way (the listener refuses larger ones, so
//! a peer cannot make it buffer more), and carry the link's bytes with no meaning to their
//! boundaries. Pings are answered by tungstenite. Each connection has one I/O thread that owns
//! the socket; the protocol talks to it through the same [`Pipe`] the WebTransport links use.

use crate::admission::{Admission, Permit};
use crate::pipe::{Buffers, Pipe, PipeLink};
use crate::Accepted;
use rustix::fd::{AsFd, BorrowedFd};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig, ServerConnection};
use rustls::sign::CertifiedKey;
use rustls::StreamOwned;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Message, WebSocket};

/// The largest WebSocket message either way.
pub const MESSAGE: usize = 64 * 1024;
/// The ALPN protocol of the ACME tls-alpn-01 challenge (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// A connection's byte stream under the WebSocket: TLS ended here, or plain behind a proxy.
enum Stream {
    Tls(Box<StreamOwned<ServerConnection, Sock>>),
    Plain(Sock),
}

impl Stream {
    fn sock(&self) -> &Sock {
        match self {
            Self::Tls(s) => &s.sock,
            Self::Plain(s) => s,
        }
    }
    fn sock_mut(&mut self) -> &mut Sock {
        match self {
            Self::Tls(s) => &mut s.sock,
            Self::Plain(s) => s,
        }
    }
    /// TLS records are waiting for the socket.
    fn wants_write(&self) -> bool {
        match self {
            Self::Tls(s) => s.conn.wants_write(),
            Self::Plain(_) => false,
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tls(s) => s.read(buf),
            Self::Plain(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tls(s) => s.write(buf),
            Self::Plain(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tls(s) => s.flush(),
            Self::Plain(s) => s.flush(),
        }
    }
}

/// A connection's socket. Until the upgrade completes, every read and write runs within one
/// absolute deadline (each first sets the socket's timeouts to what is left of it, and fails once
/// it is spent), so a peer that trickles bytes cannot hold a handshake slot past it; after the
/// upgrade the socket is nonblocking and the I/O thread polls it.
struct Sock {
    tcp: TcpStream,
    deadline: Option<Instant>,
}

impl Sock {
    fn within_deadline(&self) -> io::Result<()> {
        let Some(d) = self.deadline else { return Ok(()) };
        let left = d.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "the handshake deadline passed"));
        }
        self.tcp.set_read_timeout(Some(left))?;
        self.tcp.set_write_timeout(Some(left))
    }
}

impl Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.within_deadline()?;
        self.tcp.read(buf)
    }
}

impl Write for Sock {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.within_deadline()?;
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.within_deadline()?;
        self.tcp.flush()
    }
}

fn certified(chain: Vec<Vec<u8>>, pkcs8_key: Vec<u8>) -> io::Result<Arc<CertifiedKey>> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_key));
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    Ok(Arc::new(CertifiedKey::new(chain.into_iter().map(CertificateDer::from).collect(), signer)))
}

/// A certificate chain and PKCS#8 key from the PEM files an ACME client writes (certbot:
/// `/etc/letsencrypt/live/<ip>/fullchain.pem` and `privkey.pem`), for [`WssConfig`] and
/// [`WssListener::set_certificate`].
pub fn load_pem(fullchain: &std::path::Path, privkey: &std::path::Path) -> io::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    use rustls::pki_types::pem::PemObject;
    let bad = |e: rustls::pki_types::pem::Error| io::Error::new(ErrorKind::InvalidData, e.to_string());
    let chain = CertificateDer::pem_file_iter(fullchain).map_err(bad)?.map(|c| c.map(|c| c.to_vec())).collect::<Result<Vec<_>, _>>().map_err(bad)?;
    let key = PrivatePkcs8KeyDer::from_pem_file(privkey).map_err(bad)?;
    if chain.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "no certificate in the chain file"));
    }
    Ok((chain, key.secret_pkcs8_der().to_vec()))
}

/// The current certificate, and the ACME challenge certificate while a validation runs.
#[derive(Debug)]
struct Resolver {
    current: RwLock<Arc<CertifiedKey>>,
    challenge: RwLock<Option<Arc<CertifiedKey>>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let acme = hello.alpn().is_some_and(|mut a| a.any(|p| p == ACME_TLS_ALPN));
        if acme {
            return self.challenge.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        }
        Some(self.current.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone())
    }
}

/// Who terminates the browser's TLS (module documentation).
#[derive(Clone, Debug)]
pub enum Tls {
    /// This listener, with this certificate.
    Here {
        /// The certificate chain, leaf first, as DER.
        chain: Vec<Vec<u8>>,
        /// The leaf's private key, PKCS#8 DER.
        key: Vec<u8>,
    },
    /// A proxy on this host: the listener speaks plain WebSocket on a loopback address.
    Proxy {
        /// The request header in which the proxy names the browser's address (`x-forwarded-for`,
        /// `x-real-ip`, `cf-connecting-ip`, ...): its last comma-separated element, the one the
        /// proxy itself wrote, is the source the admission bounds count. It must be a header the
        /// proxy sets on every request, overwriting or appending to what the browser sent. `None`:
        /// every connection counts as the proxy's address, one source.
        client_header: Option<String>,
    },
}

/// Configuration of a WebSocket listener.
pub struct WssConfig {
    pub bind: SocketAddr,
    pub tls: Tls,
    pub admission: Admission,
    /// The pages whose scripts may dial this listener.
    pub origins: Origins,
    /// The registration's ticket: the upgrade request must name [`crate::wt::path`] of it.
    pub ticket: [u8; crate::registration::TICKET_LEN],
    /// What each link holds ([`Buffers::PROVER`] at a prover's endpoint, [`Buffers::RELAY`] at a
    /// relay's).
    pub buffers: Buffers,
}

/// Which web pages may open a link: the `Origin` a browser sends with the upgrade request.
///
/// A WebSocket is not held by the same-origin policy, so without this check any page could make
/// its visitors' browsers dial the prover, each visitor a fresh source for the admission bounds.
/// A browser always sends `Origin`; a request without one is not a page's script (a native or
/// Node seat): [`Origins::Any`] lets it through, [`Origins::Only`] refuses it.
#[derive(Clone, Debug)]
pub enum Origins {
    /// Exactly these origins (`scheme://host[:port]`, compared as ASCII without case).
    Only(Vec<String>),
    /// Any page. For a listener that only loopback can reach, or a benchmark.
    Any,
}

impl Origins {
    /// Whether an upgrade request carrying `origin` (if any) may proceed.
    #[must_use]
    pub fn allow(&self, origin: Option<&[u8]>) -> bool {
        match (self, origin) {
            (Self::Any, _) => true,
            (Self::Only(_), None) => false,
            (Self::Only(list), Some(o)) => list.iter().any(|a| a.as_bytes().eq_ignore_ascii_case(o)),
        }
    }
}

/// A listening `wss://` endpoint.
pub struct WssListener {
    local: SocketAddr,
    /// The certificates, when TLS ends here.
    resolver: Option<Arc<Resolver>>,
    accepted: Receiver<Accepted>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Opened links waiting for the prover to take them.
const ACCEPT_QUEUE: usize = 16;

impl WssListener {
    pub fn bind(cfg: WssConfig) -> io::Result<Self> {
        let (resolver, front) = match cfg.tls {
            Tls::Here { chain, key } => {
                let resolver = Arc::new(Resolver { current: RwLock::new(certified(chain, key)?), challenge: RwLock::new(None) });
                let mut tls = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(io::Error::other)?
                    .with_no_client_auth()
                    .with_cert_resolver(resolver.clone());
                tls.alpn_protocols = vec![b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()];
                (Some(resolver), Front::Tls(Arc::new(tls)))
            }
            Tls::Proxy { client_header } => {
                if !cfg.bind.ip().is_loopback() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "a plain WebSocket listener binds a loopback address, not {}: the proxy that terminates TLS runs on this host",
                            cfg.bind
                        ),
                    ));
                }
                (None, Front::Proxy(client_header.map(|h| h.trim().to_ascii_lowercase())))
            }
        };
        let front = Arc::new(front);
        let listener = TcpListener::bind(cfg.bind)?;
        let local = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let (tx, rx) = mpsc::sync_channel(ACCEPT_QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let admission = cfg.admission;
        let origins = Arc::new(cfg.origins);
        let path: Arc<str> = crate::wt::path(&cfg.ticket).into();
        let buffers = cfg.buffers;
        let thread = std::thread::Builder::new().name("pqtlsn-wss".into()).spawn(move || {
            while !stop2.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((sock, peer)) => {
                        // Admission before any work; a refused connection is just closed. Behind a
                        // proxy the source is known only from the request (`handshake`).
                        let permit = match *front {
                            Front::Tls(_) => admission.begin(peer.ip(), Instant::now()),
                            Front::Proxy(_) => admission.begin_unattributed(Instant::now()),
                        };
                        let Ok(permit) = permit else { continue };
                        let (front, tx, origins, path) = (front.clone(), tx.clone(), origins.clone(), path.clone());
                        let _ = std::thread::Builder::new()
                            .name("pqtlsn-wss-hs".into())
                            .spawn(move || handshake(sock, peer, &front, &origins, &path, permit, &tx, buffers));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        })?;
        Ok(Self { local, resolver, accepted: rx, stop, thread: Some(thread) })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The next opened link, waiting at most `timeout`.
    pub fn accept(&self, timeout: Duration) -> Option<Accepted> {
        self.accepted.recv_timeout(timeout).ok()
    }

    fn resolver(&self) -> io::Result<&Resolver> {
        self.resolver.as_deref().ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "this listener's TLS is its proxy's: it holds no certificate"))
    }

    /// Serve this certificate to every later connection (a renewal).
    pub fn set_certificate(&self, chain: Vec<Vec<u8>>, pkcs8_key: Vec<u8>) -> io::Result<()> {
        let r = self.resolver()?;
        let k = certified(chain, pkcs8_key)?;
        *r.current.write().unwrap_or_else(std::sync::PoisonError::into_inner) = k;
        Ok(())
    }

    /// Answer `acme-tls/1` handshakes with this challenge certificate (the one an ACME client
    /// builds with the `acmeIdentifier` extension), or stop answering them (`None`).
    pub fn set_acme_challenge(&self, cert: Option<(Vec<u8>, Vec<u8>)>) -> io::Result<()> {
        let r = self.resolver()?;
        let k = cert.map(|(c, k)| certified(vec![c], k)).transpose()?;
        *r.challenge.write().unwrap_or_else(std::sync::PoisonError::into_inner) = k;
        Ok(())
    }
}

impl Drop for WssListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// How a listener meets its browsers: TLS here, or plain behind a proxy whose client address is
/// in this header (lower case; `None`: the proxy's own address).
enum Front {
    Tls(Arc<ServerConfig>),
    Proxy(Option<String>),
}

/// The address a proxy reports in the value of its client header: the last comma-separated
/// element, an IP address, possibly with a port (`203.0.113.7`, `203.0.113.7:5000`,
/// `2001:db8::1`, `[2001:db8::1]:5000`).
fn reported_client(value: &[u8]) -> Option<IpAddr> {
    let last = std::str::from_utf8(value).ok()?.rsplit(',').next()?.trim();
    last.parse::<IpAddr>().ok().or_else(|| last.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

/// TLS (when it ends here), then the WebSocket upgrade to the ticket's `path` from an allowed
/// origin, both within the permit's handshake time
/// ([`crate::admission::Bounds::handshake_timeout`]), counted from the connection's admission.
/// Behind a proxy, the source the proxy reports is attributed to the permit once the path and the
/// origin passed, before the upgrade is answered.
#[allow(clippy::too_many_arguments)]
fn handshake(
    sock: TcpStream,
    peer: SocketAddr,
    front: &Front,
    origins: &Origins,
    path: &str,
    permit: Permit,
    tx: &SyncSender<Accepted>,
    buffers: Buffers,
) {
    let Some(deadline) = permit.deadline() else { return };
    let _ = sock.set_nonblocking(false);
    let _ = sock.set_nodelay(true);
    let sock = Sock { tcp: sock, deadline: Some(deadline) };
    let (stream, client_header) = match front {
        Front::Tls(tls) => {
            let Ok(mut conn) = ServerConnection::new(tls.clone()) else { return };
            // rustls's writer returns Ok(0) when its plaintext limit is reached, which tungstenite
            // takes for a reset connection. The I/O thread bounds what is buffered instead: it
            // takes no more link bytes while rustls still holds records the socket has not taken.
            conn.set_buffer_limit(None);
            let mut s = StreamOwned::new(conn, sock);
            while s.conn.is_handshaking() {
                if s.conn.complete_io(&mut s.sock).is_err() {
                    return;
                }
            }
            if s.conn.alpn_protocol() == Some(ACME_TLS_ALPN) {
                // RFC 8737 section 3: the validation is the handshake itself; close at once.
                s.conn.send_close_notify();
                let _ = s.conn.complete_io(&mut s.sock);
                return;
            }
            (Stream::Tls(Box::new(s)), None)
        }
        Front::Proxy(h) => (Stream::Plain(sock), Some(h.as_deref())),
    };
    let client = std::cell::Cell::new(peer.ip());
    let config = WebSocketConfig::default().max_message_size(Some(MESSAGE)).max_frame_size(Some(MESSAGE));
    let check = |req: &tungstenite::handshake::server::Request, resp: tungstenite::handshake::server::Response| {
        let refuse = |why: &str, status| {
            let mut refused = tungstenite::handshake::server::ErrorResponse::new(Some(why.into()));
            *refused.status_mut() = status;
            Err(refused)
        };
        // Compared as bytes, in constant time: the path carries the ticket.
        let (got, want) = (req.uri().path().as_bytes(), path.as_bytes());
        if !(got.len() == want.len() && got.iter().zip(want).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0) {
            return refuse("not found", tungstenite::http::StatusCode::NOT_FOUND);
        }
        if !origins.allow(req.headers().get("origin").map(tungstenite::http::HeaderValue::as_bytes)) {
            return refuse("origin not allowed", tungstenite::http::StatusCode::FORBIDDEN);
        }
        // Behind a proxy: the source its admission bounds count, as the proxy reports it.
        if let Some(header) = client_header {
            if let Some(name) = header {
                let Some(ip) = req.headers().get_all(name).iter().next_back().and_then(|v| reported_client(v.as_bytes())) else {
                    return refuse("no client address from the proxy", tungstenite::http::StatusCode::BAD_REQUEST);
                };
                client.set(ip);
            }
            if permit.attribute(client.get(), Instant::now()).is_err() {
                return refuse("too many connections from this address", tungstenite::http::StatusCode::TOO_MANY_REQUESTS);
            }
        }
        Ok(resp)
    };
    let Ok(mut ws) = tungstenite::accept_hdr_with_config(stream, check, Some(config)) else { return };
    if permit.opened(Instant::now()).is_err() {
        return;
    }
    let peer = SocketAddr::new(client.get(), if client.get() == peer.ip() { peer.port() } else { 0 });
    let sock = ws.get_mut().sock_mut();
    sock.deadline = None;
    if sock.tcp.set_nonblocking(true).is_err() {
        return;
    }
    let Ok((wake_rx, wake)) = waker() else { return };
    let pipe = Pipe::new(wake, buffers);
    let link = PipeLink::new(pipe.clone(), Some(permit.clone()));
    if tx.try_send(Accepted { link, permit: permit.clone(), peer }).is_ok() {
        io_loop(ws, pipe, permit, wake_rx);
    }
}

/// How long the I/O thread sleeps in `poll` at most (the permit's expiry is checked this often).
const POLL: Duration = Duration::from_millis(500);

/// Wakes the I/O thread: a one-byte datagram that a loopback UDP socket sends to itself (dropped
/// when the socket's buffer is full, so a byte is already waiting). The socket is connected to its
/// own address, so it takes datagrams from no other; a datagram socket rather than a socketpair
/// because Windows has none, and the I/O thread polls it beside the connection's socket either way.
fn waker() -> io::Result<(UdpSocket, Box<dyn Fn() + Send + Sync>)> {
    let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    rx.connect(rx.local_addr()?)?;
    rx.set_nonblocking(true)?;
    let tx = rx.try_clone()?;
    tx.set_nonblocking(true)?;
    Ok((
        rx,
        Box::new(move || {
            let _ = tx.send(&[0]);
        }),
    ))
}

/// The connection's I/O thread: moves link bytes into WebSocket messages and received messages
/// into the link, never blocking on one direction while the other has work (the TCP mesh's
/// reader thread gives the same guarantee: two peers sending large flights at once cannot
/// deadlock). A holding pipe ([`Buffers::hold`]) reads the socket only while it has room for a
/// whole message, so TCP's flow control holds a peer that sends faster than the link is read.
fn io_loop(mut ws: WebSocket<Stream>, pipe: Arc<Pipe>, permit: Permit, wake_rx: UdpSocket) {
    let mut backlog = 0usize;
    let mut want_write;
    let ws_backlog = pipe.buffers().ws_backlog;
    loop {
        // Out: link bytes become messages while tungstenite's backlog is small.
        while backlog < ws_backlog && !ws.get_ref().wants_write() && pipe.has_out() {
            let chunk = pipe.peek_out(MESSAGE);
            let n = chunk.len();
            match ws.write(Message::Binary(chunk.into())) {
                Ok(()) => {
                    pipe.consume_out(n);
                    backlog += n;
                }
                Err(e) if would_block(&e) => {
                    // Queued: the frame is in tungstenite's buffer.
                    pipe.consume_out(n);
                    backlog += n;
                    break;
                }
                Err(_) => return pipe.set_remote_closed(),
            }
        }
        match ws.flush() {
            Ok(()) => {
                backlog = 0;
                want_write = false;
            }
            Err(e) if would_block(&e) => want_write = true,
            Err(_) => return pipe.set_remote_closed(),
        }
        // In: everything readable now, including what rustls has already decrypted, while the
        // pipe has room for it.
        let mut room = pipe.in_room() >= MESSAGE;
        while room {
            match ws.read() {
                Ok(Message::Binary(b)) => {
                    if !pipe.push_in(&b) {
                        return;
                    }
                    room = pipe.in_room() >= MESSAGE;
                }
                // Text is not ours; pings were answered inside `read`.
                Ok(Message::Text(_)) => return pipe.set_remote_closed(),
                Ok(Message::Close(_)) => {
                    pipe.set_remote_closed();
                    let _ = ws.flush();
                    return;
                }
                Ok(_) => {}
                Err(e) if would_block(&e) => break,
                Err(_) => return pipe.set_remote_closed(),
            }
        }
        if permit.expired(Instant::now()) {
            return pipe.set_remote_closed();
        }
        if pipe.local_done() && !want_write {
            let _ = ws.close(None);
            let _ = ws.flush();
            // Wait (bounded) for the peer's close frame, then end.
            let until = Instant::now() + Duration::from_secs(2);
            while Instant::now() < until {
                match ws.read() {
                    Ok(Message::Close(_)) | Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => break,
                    Err(e) if would_block(&e) => wait(ws.get_ref().sock().tcp.as_fd(), wake_rx.as_fd(), true, false, Duration::from_millis(50)),
                    Err(_) => break,
                    Ok(_) => {}
                }
            }
            return pipe.set_remote_closed();
        }
        wait(ws.get_ref().sock().tcp.as_fd(), wake_rx.as_fd(), room, want_write, POLL);
        let mut sink = [0u8; 64];
        while wake_rx.recv(&mut sink).is_ok() {}
    }
}

/// Block until the socket is readable (if `read`) or writable (if `write`), the waker fires, or
/// `timeout`.
fn wait(sock: BorrowedFd<'_>, wake: BorrowedFd<'_>, read: bool, write: bool, timeout: Duration) {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let mut flags = PollFlags::empty();
    if read {
        flags |= PollFlags::IN;
    }
    if write {
        flags |= PollFlags::OUT;
    }
    let mut fds = [PollFd::from_borrowed_fd(sock, flags), PollFd::from_borrowed_fd(wake, PollFlags::IN)];
    let t = Timespec { tv_sec: timeout.as_secs() as _, tv_nsec: timeout.subsec_nanos() as _ };
    let _ = poll(&mut fds, Some(&t));
}

fn would_block(e: &tungstenite::Error) -> bool {
    matches!(e, tungstenite::Error::Io(io) if matches!(io.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted))
}
