//! Tier 1b: WebSocket over TLS on the prover's bare IP address, for browsers whose network blocks
//! UDP (where WebRTC Direct cannot run). Same host, same admission, same [`Link`].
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
//! The certificate authenticates nothing pqtlsn relies on: the link layer above authenticates
//! the prover by its ML-DSA key and seals every byte. It only gets the browser to open the socket.
//!
//! Messages are binary, at most [`MESSAGE`] bytes each way (the listener refuses larger ones, so
//! a peer cannot make it buffer more), and carry the link's bytes with no meaning to their
//! boundaries. Pings are answered by tungstenite.

use crate::admission::{Admission, Permit};
use crate::Accepted;
use pqtlsn_mpc::net::Link;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig, ServerConnection};
use rustls::sign::CertifiedKey;
use rustls::StreamOwned;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpListener, TcpStream};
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

type Tls = StreamOwned<ServerConnection, TcpStream>;

fn certified(chain: Vec<Vec<u8>>, pkcs8_key: Vec<u8>) -> io::Result<Arc<CertifiedKey>> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_key));
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    Ok(Arc::new(CertifiedKey::new(chain.into_iter().map(CertificateDer::from).collect(), signer)))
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

/// Configuration of a WebSocket-over-TLS listener.
pub struct WssConfig {
    pub bind: SocketAddr,
    /// The certificate chain, leaf first, as DER.
    pub chain: Vec<Vec<u8>>,
    /// The leaf's private key, PKCS#8 DER.
    pub key: Vec<u8>,
    pub admission: Admission,
}

/// A listening `wss://` endpoint.
pub struct WssListener {
    local: SocketAddr,
    resolver: Arc<Resolver>,
    accepted: Receiver<Accepted>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Opened links waiting for the prover to take them.
const ACCEPT_QUEUE: usize = 16;

impl WssListener {
    pub fn bind(cfg: WssConfig) -> io::Result<Self> {
        let resolver = Arc::new(Resolver { current: RwLock::new(certified(cfg.chain, cfg.key)?), challenge: RwLock::new(None) });
        let mut tls = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_cert_resolver(resolver.clone());
        tls.alpn_protocols = vec![b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()];
        let tls = Arc::new(tls);
        let listener = TcpListener::bind(cfg.bind)?;
        let local = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let (tx, rx) = mpsc::sync_channel(ACCEPT_QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let admission = cfg.admission;
        let thread = std::thread::Builder::new().name("pqtlsn-wss".into()).spawn(move || {
            while !stop2.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((sock, peer)) => {
                        // Admission before any TLS work; a refused connection is just closed.
                        let Ok(permit) = admission.begin(peer.ip(), Instant::now()) else { continue };
                        let (tls, tx) = (tls.clone(), tx.clone());
                        let _ = std::thread::Builder::new().name("pqtlsn-wss-hs".into()).spawn(move || handshake(sock, peer, &tls, permit, &tx));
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

    /// Serve this certificate to every later connection (a renewal).
    pub fn set_certificate(&self, chain: Vec<Vec<u8>>, pkcs8_key: Vec<u8>) -> io::Result<()> {
        let k = certified(chain, pkcs8_key)?;
        *self.resolver.current.write().unwrap_or_else(std::sync::PoisonError::into_inner) = k;
        Ok(())
    }

    /// Answer `acme-tls/1` handshakes with this challenge certificate (the one an ACME client
    /// builds with the `acmeIdentifier` extension), or stop answering them (`None`).
    pub fn set_acme_challenge(&self, cert: Option<(Vec<u8>, Vec<u8>)>) -> io::Result<()> {
        let k = cert.map(|(c, k)| certified(vec![c], k)).transpose()?;
        *self.resolver.challenge.write().unwrap_or_else(std::sync::PoisonError::into_inner) = k;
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

/// TLS, then the WebSocket upgrade, within the permit's handshake time.
fn handshake(sock: TcpStream, peer: SocketAddr, tls: &Arc<ServerConfig>, permit: Permit, tx: &SyncSender<Accepted>) {
    let deadline = Instant::now() + HANDSHAKE;
    let _ = sock.set_nonblocking(false);
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(HANDSHAKE));
    let _ = sock.set_write_timeout(Some(HANDSHAKE));
    let Ok(conn) = ServerConnection::new(tls.clone()) else { return };
    let mut s: Tls = StreamOwned::new(conn, sock);
    while s.conn.is_handshaking() {
        if Instant::now() >= deadline || s.conn.complete_io(&mut s.sock).is_err() {
            return;
        }
    }
    if s.conn.alpn_protocol() == Some(ACME_TLS_ALPN) {
        // RFC 8737 section 3: the validation is the handshake itself; close at once.
        s.conn.send_close_notify();
        let _ = s.conn.complete_io(&mut s.sock);
        return;
    }
    let config = WebSocketConfig::default().max_message_size(Some(MESSAGE)).max_frame_size(Some(MESSAGE));
    let Ok(ws) = tungstenite::accept_with_config(s, Some(config)) else { return };
    if permit.opened(Instant::now()).is_err() {
        return;
    }
    let link = WssLink { ws, permit: permit.clone(), pending: Vec::new(), at: 0, closed: false };
    let _ = tx.try_send(Accepted { link: Box::new(link), permit, peer, remote_certhash: None });
}

/// How long TLS plus the upgrade may take (the admission's handshake bound also applies).
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long one send may stay blocked on a peer that does not read.
const SEND_STALL: Duration = Duration::from_secs(120);

/// A WebSocket as a [`Link`]: used from the protocol's thread only, no driver thread.
pub struct WssLink {
    ws: WebSocket<Tls>,
    permit: Permit,
    /// The unread rest of the last message.
    pending: Vec<u8>,
    at: usize,
    closed: bool,
}

impl WssLink {
    fn check(&mut self) -> io::Result<()> {
        if self.closed {
            return Err(ErrorKind::BrokenPipe.into());
        }
        if self.permit.expired(Instant::now()) {
            self.close();
            return Err(io::Error::new(ErrorKind::TimedOut, "unclaimed for too long"));
        }
        Ok(())
    }

    fn set_timeouts(&mut self, read: Duration, write: Duration) {
        let s = &self.ws.get_ref().sock;
        let _ = s.set_read_timeout(Some(read.max(Duration::from_millis(1))));
        let _ = s.set_write_timeout(Some(write));
    }
}

fn would_block(e: &tungstenite::Error) -> bool {
    matches!(e, tungstenite::Error::Io(io) if matches!(io.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut))
}

fn io_err(e: tungstenite::Error) -> io::Error {
    match e {
        tungstenite::Error::Io(e) => e,
        e => io::Error::other(e),
    }
}

impl Link for WssLink {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.check()?;
        self.set_timeouts(SEND_STALL, SEND_STALL);
        for c in bytes.chunks(MESSAGE) {
            match self.ws.write(Message::Binary(c.to_vec().into())) {
                Ok(()) => {}
                Err(e) if would_block(&e) => return Err(io::Error::new(ErrorKind::TimedOut, "peer stopped reading")),
                Err(e) => return Err(io_err(e)),
            }
        }
        self.ws.flush().map_err(io_err)
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let until = Instant::now() + timeout;
        loop {
            if self.at < self.pending.len() {
                let n = buf.len().min(self.pending.len() - self.at);
                buf[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
                self.at += n;
                return Ok(n);
            }
            if self.closed {
                return Ok(0);
            }
            self.check()?;
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            self.set_timeouts(left, SEND_STALL);
            match self.ws.read() {
                Ok(Message::Binary(b)) => {
                    self.pending = b.to_vec();
                    self.at = 0;
                }
                Ok(Message::Close(_)) => {
                    self.closed = true;
                    return Ok(0);
                }
                // Text is not ours; pings were answered inside `read`.
                Ok(Message::Text(_)) => {
                    self.close();
                    return Err(io::Error::new(ErrorKind::InvalidData, "text message"));
                }
                Ok(_) => {}
                Err(e) if would_block(&e) => {
                    // A pong queued by `read` goes out with the next flush.
                    let _ = self.ws.flush();
                }
                Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => {
                    self.closed = true;
                    return Ok(0);
                }
                Err(e) => {
                    self.closed = true;
                    return Err(io_err(e));
                }
            }
        }
    }

    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.set_timeouts(Duration::from_secs(2), Duration::from_secs(2));
            let _ = self.ws.close(None);
            let _ = self.ws.flush();
        }
    }
}

impl Drop for WssLink {
    fn drop(&mut self) {
        self.close();
    }
}
