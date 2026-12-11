//! A test CA with an IP-address leaf (as Let's Encrypt issues for a bare IP), and a native
//! `wss://` client as a [`Link`], for the WebSocket-over-TLS tests.
#![allow(dead_code)]

use pqtlsn_mpc::net::Link;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use tungstenite::{Message, WebSocket};

pub struct Pki {
    pub root: Vec<u8>,
    /// Leaf chain (DER) and PKCS#8 key for each name asked for.
    pub leaf: (Vec<Vec<u8>>, Vec<u8>),
}

/// A CA and a leaf for `name` (an IP literal becomes an IP-address SAN).
pub fn pki(name: &str) -> Pki {
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = root_params.self_signed(&root_key).unwrap();
    let issuer = Issuer::new(root_params, root_key);
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec![name.to_string()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
    Pki { root: root.der().to_vec(), leaf: (vec![leaf.der().to_vec()], leaf_key.serialize_der()) }
}

pub fn client_config(root: &[u8], alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(root.to_vec())).unwrap();
    let mut c = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(c)
}

type Tls = StreamOwned<ClientConnection, TcpStream>;

/// A finished TLS handshake to `addr` (by its IP), and the leaf certificate the server sent.
pub fn tls(addr: SocketAddr, cfg: Arc<ClientConfig>) -> io::Result<(Tls, Vec<u8>)> {
    let sock = TcpStream::connect(addr)?;
    sock.set_read_timeout(Some(Duration::from_secs(10)))?;
    let conn = ClientConnection::new(cfg, ServerName::IpAddress(addr.ip().into())).map_err(io::Error::other)?;
    let mut s = StreamOwned::new(conn, sock);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock)?;
    }
    let leaf = s.conn.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec()).unwrap_or_default();
    Ok((s, leaf))
}

/// The browser's role: `wss://<addr>/` as a [`Link`].
pub struct WssClient {
    ws: WebSocket<Tls>,
    pending: Vec<u8>,
    at: usize,
}

/// The ticket the tests' listeners are bound with.
pub const TICKET: [u8; pqtlsn_transport::registration::TICKET_LEN] = [0x5c; 16];

/// `wss://<addr>/pqtlsn/<TICKET>`, with no `Origin` (not a page).
pub fn dial(addr: SocketAddr, root: &[u8]) -> io::Result<WssClient> {
    dial_from(addr, root, None)
}

/// [`dial`] as a page at `origin` would, sending that `Origin` header.
pub fn dial_from(addr: SocketAddr, root: &[u8], origin: Option<&str>) -> io::Result<WssClient> {
    dial_path(addr, root, origin, &pqtlsn_transport::wt::path(&TICKET))
}

/// [`dial_from`] asking for `path`.
pub fn dial_path(addr: SocketAddr, root: &[u8], origin: Option<&str>, path: &str) -> io::Result<WssClient> {
    use tungstenite::client::IntoClientRequest;
    let (s, _) = tls(addr, client_config(root, &[b"http/1.1"]))?;
    let mut req = format!("wss://{addr}{path}").into_client_request().map_err(|e| io::Error::other(e.to_string()))?;
    if let Some(o) = origin {
        req.headers_mut().insert("origin", o.parse().map_err(|_| io::Error::other("origin header"))?);
    }
    let (ws, _) = tungstenite::client(req, s).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(WssClient { ws, pending: Vec::new(), at: 0 })
}

impl Link for WssClient {
    fn send(&mut self, b: &[u8]) -> io::Result<()> {
        for c in b.chunks(16 * 1024) {
            self.ws.write(Message::Binary(c.to_vec().into())).map_err(io::Error::other)?;
        }
        self.ws.flush().map_err(io::Error::other)
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        loop {
            if self.at < self.pending.len() {
                let n = buf.len().min(self.pending.len() - self.at);
                buf[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
                self.at += n;
                return Ok(n);
            }
            self.ws.get_ref().sock.set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
            match self.ws.read() {
                Ok(Message::Binary(b)) => {
                    self.pending = b.to_vec();
                    self.at = 0;
                }
                Ok(Message::Close(_)) => return Ok(0),
                Ok(_) => {}
                Err(tungstenite::Error::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return Err(e),
                Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => return Ok(0),
                Err(e) => return Err(io::Error::other(e)),
            }
        }
    }
    fn close(&mut self) {
        let _ = self.ws.close(None);
        let _ = self.ws.flush();
    }
}
