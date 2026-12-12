//! How the prover reaches its notary seats: a seat daemon over TCP ([`connect_seat`]), a browser
//! tab seat that dials this prover over WebTransport or wss ([`DirectArgs`], [`bind_direct`]), a
//! session prepared with a seat before its request ([`prepare_with_seat`]), a quorum's roster
//! ([`read_roster`]).

use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::session::{Config, Session};
use std::time::Duration;

/// A session prepared with a seat daemon for no request yet: links, base OTs, preprocessing, the
/// key share and the stages garbled ahead, in this process's memory and the seat's and nowhere
/// else (`pqtlsn_mpc::remote::prepare_prover`).
pub struct PreparedSeat {
    pub session: std::sync::Mutex<Option<Session>>,
    pub group: NamedGroup,
    pub suite: CipherSuite,
}

/// Prepare a session with the seat daemon at `addr`, which this prover knows by `seat` (the link
/// key its application names), under `cfg` (everything but the request). The
/// seat must hold prepared sessions for this prover's key (its `limits.prepared`).
pub fn prepare_with_seat(
    addr: &str,
    cfg: Config,
    identity: pqtlsn_crypto::mldsa::SigningKey,
    seat: pqtlsn_mpc::remote::SeatKey,
    idle: Duration,
    request: Option<(&str, &[u8], &[std::ops::Range<usize>])>,
) -> Result<PreparedSeat, String> {
    let link = connect_seat(addr)?;
    let mut s = pqtlsn_mpc::remote::prepare_prover(cfg, link, identity, seat).map_err(|e| e.to_string())?;
    s.parties[0].party.net.set_idle(Some(idle));
    s.prepare_ahead().map_err(|e| format!("{e}\n{}", s.report()))?;
    // A prover that already knows its request (not yet what it is for) prepares for it too.
    if let Some((server, plain, private)) = request {
        s.garble_request(server, &[pqtlsn_mpc::notarize::Request::new(plain, private)]).map_err(|e| format!("{e}\n{}", s.report()))?;
    }
    Ok(PreparedSeat { session: std::sync::Mutex::new(Some(s)), group: cfg.group, suite: cfg.suite })
}

/// How a browser tab seat reaches this prover (`pqtlsn notarize --notary-webtransport`): WebTransport always, and `wss://` beside it when asked for. The tab tries
/// them in the order its link names them (`pqtlsn_transport::registration::Link`,
/// `seat/web/page.js`); this prover takes the first link to open.
pub struct DirectArgs {
    /// The WebTransport endpoint's UDP address.
    pub bind: std::net::SocketAddr,
    /// The address tabs reach the WebTransport endpoint at, if not the bound one (a forwarded or
    /// 1:1-NATed address).
    pub public: Option<std::net::SocketAddr>,
    /// Where to write the endpoint's link (one line, mode 0600, `Link::text`): its registration's
    /// hex, or with a wss listener the fragment parameters naming both.
    pub registration_out: Option<std::path::PathBuf>,
    pub wait: Duration,
    /// The endpoint's secret to keep across runs, so the registration's ticket stays the same and
    /// its certificate hashes turn on schedule (a pool prover whose registration its seats hold):
    /// created there on first use. Default: a fresh one.
    pub secret_file: Option<std::path::PathBuf>,
    /// A `wss://` listener (`pqtlsn_transport::wss`) for a tab whose network blocks UDP; it
    /// admits the registration's ticket.
    pub wss: Option<WssArgs>,
    /// Map the WebTransport port (and a wss listener's, when the tab dials it at its IP address)
    /// on the router this gateway names (`pqtlsn_transport::portmap`), for a prover behind a NAT:
    /// the mapped public address goes in the registration, and the mapping is removed when the
    /// endpoints are dropped. Not beside `public`.
    pub portmap: Option<pqtlsn_transport::portmap::Gateway>,
}

/// The wss listener: where to listen, who terminates TLS, the URL the tab dials and the pages that
/// may dial it.
pub struct WssArgs {
    pub bind: std::net::SocketAddr,
    pub tls: WssTls,
    /// The URL the tab dials, `wss://<host>[:port][/prefix]` (the ticket's path is appended): the
    /// proxy in front of the listener, or the listener at the name its certificate is for.
    /// Default (TLS here): `wss://<the registration's IP>:<the listener's port>`.
    pub url: Option<String>,
    pub origins: Vec<String>,
}

/// Who terminates the tab's TLS for the wss listener (`pqtlsn_transport::wss::Tls`).
pub enum WssTls {
    /// The listener, with an ACME client's PEM files (a certificate for the prover's IP address,
    /// or for the name in the URL), re-read when they change.
    Here { fullchain: std::path::PathBuf, privkey: std::path::PathBuf },
    /// A proxy on this host (Caddy, nginx, cloudflared, ngrok, a Tailscale Funnel): the listener
    /// speaks plain WebSocket on a loopback address; `client_header` is where the proxy reports
    /// the browser's address.
    Proxy { client_header: Option<String> },
}

/// The wss listener's flags, shared by every command that binds one (its address flag is the
/// command's own: `--notary-wss`, `--wss`); [`WssFlags::args`] reads them.
#[derive(clap::Args, Clone, Debug, Default)]
#[command(group(clap::ArgGroup::new("wss_tls").args(["wss_cert", "wss_behind_proxy"])))]
pub struct WssFlags {
    /// The wss listener's certificate chain (PEM, leaf first): a WebPKI certificate for this
    /// host's IP address, or for the name in `--wss-url`.
    #[arg(long, value_name = "FILE", requires = "wss_key", conflicts_with = "wss_behind_proxy")]
    pub wss_cert: Option<std::path::PathBuf>,
    /// The wss listener's private key (PEM, PKCS#8).
    #[arg(long, value_name = "FILE", requires = "wss_cert")]
    pub wss_key: Option<std::path::PathBuf>,
    /// The wss listener sits behind a proxy on this host that terminates TLS for it (your own web
    /// server with a name, or a tunnel: cloudflared, ngrok, a Tailscale Funnel): it speaks plain
    /// WebSocket on a loopback address, and `--wss-url` is the proxy's URL. The proxy must forward
    /// WebSocket upgrades to it, path unchanged.
    #[arg(long, requires = "wss_url")]
    pub wss_behind_proxy: bool,
    /// The request header in which the proxy reports the browser's address (`X-Forwarded-For`,
    /// `X-Real-IP`, `CF-Connecting-IP`): the admission bounds count each browser by it. It must be
    /// one the proxy sets on every request; without it, all browsers share one source's bounds.
    #[arg(long, value_name = "HEADER", requires = "wss_behind_proxy")]
    pub wss_client_header: Option<String>,
    /// The URL the tab dials, `wss://<host>[:port][/prefix]` (the ticket's path is appended):
    /// the proxy's, or this listener's at the name its certificate is for. Default:
    /// `wss://<the registration's IP>:<the listener's port>`.
    #[arg(long, value_name = "URL")]
    pub wss_url: Option<String>,
    /// A page origin that may dial the wss listener; may be repeated (default: any).
    #[arg(long, value_name = "ORIGIN")]
    pub wss_origin: Vec<String>,
}

impl WssFlags {
    /// The listener the flags describe at `bind` (the command's `flag`), or none; flags without
    /// an address, or an address without a way to terminate TLS, are refused.
    pub fn args(&self, bind: Option<std::net::SocketAddr>, flag: &str) -> Result<Option<WssArgs>, String> {
        let Some(bind) = bind else {
            let any = self.wss_cert.is_some() || self.wss_behind_proxy || self.wss_url.is_some() || !self.wss_origin.is_empty();
            return if any { Err(format!("the --wss-* flags describe a wss listener: give {flag}")) } else { Ok(None) };
        };
        let tls = match (&self.wss_cert, &self.wss_key, self.wss_behind_proxy) {
            (Some(c), Some(k), false) => WssTls::Here { fullchain: c.clone(), privkey: k.clone() },
            (None, None, true) => {
                if !bind.ip().is_loopback() {
                    return Err(format!("{flag} {bind}: behind a proxy the listener binds a loopback address (127.0.0.1 or [::1])"));
                }
                WssTls::Proxy { client_header: self.wss_client_header.clone() }
            }
            _ => {
                return Err(format!(
                    "{flag} needs --wss-cert and --wss-key (TLS ends at the listener) or --wss-behind-proxy (at a proxy on this host)"
                ))
            }
        };
        if let Some(u) = &self.wss_url {
            pqtlsn_transport::registration::wss_url(u, &[0; pqtlsn_transport::registration::TICKET_LEN]).map_err(|e| format!("--wss-url: {e}"))?;
        }
        Ok(Some(WssArgs { bind, tls, url: self.wss_url.clone(), origins: self.wss_origin.clone() }))
    }
}

/// The endpoint secret kept in `path` (a `secret <hex>` line, written with mode 0600 where the
/// platform has modes), made on first use: 32 bytes from the operating system.
pub fn direct_secret(path: &std::path::Path) -> Result<Vec<u8>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => text
            .lines()
            .find_map(|l| l.strip_prefix("secret "))
            .and_then(|h| hex::decode(h.trim()).ok())
            .filter(|k| k.len() >= 32)
            .ok_or_else(|| format!("{}: no `secret` line of at least 32 bytes in hex", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let secret = pqtlsn_crypto::rng::os_seed().to_vec();
            let at = |e: std::io::Error| format!("{}: {e}", path.display());
            let tmp = path.with_extension("tmp");
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o.open(&tmp).map_err(at)?;
            std::io::Write::write_all(&mut f, format!("secret {}\n", hex::encode(&secret)).as_bytes()).and_then(|()| f.sync_all()).map_err(at)?;
            std::fs::rename(&tmp, path).map_err(at)?;
            Ok(secret)
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Write `bytes` to `path` owner-only, whole or not at all
/// ([`pqtlsn_transport::registration::write_private`]): a registration, whose ticket admits a seat.
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    pqtlsn_transport::registration::write_private(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// The registration a WebTransport endpoint with the secret kept at `secret_file` has now at
/// `addr` (the public address given, else the bound one), without binding it: what a pool prover
/// gives its tab seats ahead of any session (its certificate hashes turn every
/// `pqtlsn_transport::wt::EPOCH_SECS`, so it is rewritten when they do).
pub fn direct_registration(
    secret_file: &std::path::Path,
    addr: std::net::SocketAddr,
) -> Result<pqtlsn_transport::registration::Registration, String> {
    pqtlsn_transport::wt::registration(&direct_secret(secret_file)?, addr).map_err(|e| e.to_string())
}

/// The endpoints a seat in a browser tab dials ([`bind_direct`], and a relay's, [`bind_endpoints`]):
/// they carry the link and must live as long as the session.
pub struct DirectEndpoints {
    pub wt: pqtlsn_transport::wt::WtEndpoint,
    #[cfg(unix)]
    pub wss: Option<pqtlsn_transport::wss::WssListener>,
    /// The URL a tab dials for the wss listener, ticket included.
    pub wss_url: Option<String>,
    /// The tab tries wss first: the listener is behind a proxy (a tunnel that carries TCP only).
    pub wss_first: bool,
    /// The router's port mappings, removed when these are dropped.
    pub leases: Vec<pqtlsn_transport::portmap::Lease>,
    /// Until when links are taken.
    pub until: std::time::Instant,
}

impl DirectEndpoints {
    /// What a tab is handed to reach these endpoints now: the registration (its certificate
    /// hashes turn every `pqtlsn_transport::wt::EPOCH_SECS`) and the wss URL.
    pub fn link(&self) -> Result<pqtlsn_transport::registration::Link, String> {
        Ok(pqtlsn_transport::registration::Link {
            registration: Some(self.wt.registration().map_err(|e| e.to_string())?),
            wss: self.wss_url.clone(),
            wss_first: self.wss_first,
        })
    }

    /// The next link either endpoint opened within about `step`, and its admission permit.
    /// The link is marked claimed at once: the session it carries is this prover's one
    /// session with its seat.
    pub fn accept(&self, step: Duration) -> Option<(Box<dyn pqtlsn_mpc::net::Link>, pqtlsn_transport::admission::Permit)> {
        let (a, how) = self.accept_any(step)?;
        eprintln!("a link opened from {} over {how}", a.peer);
        a.permit.claimed(std::time::Instant::now()).ok()?;
        Some((Box::new(a.link), a.permit))
    }

    /// The next link either endpoint opened within about `step`, unclaimed, and what carries it.
    pub fn accept_any(&self, step: Duration) -> Option<(pqtlsn_transport::Accepted, &'static str)> {
        let step = step / 2;
        None.or_else(|| self.wt.accept(step).map(|a| (a, "WebTransport"))).or_else(|| self.wss_accept(step))
    }

    /// The wss listener's address, if there is one.
    #[cfg(unix)]
    pub fn wss_addr(&self) -> Option<std::net::SocketAddr> {
        self.wss.as_ref().map(pqtlsn_transport::wss::WssListener::local_addr)
    }

    #[cfg(not(unix))]
    pub fn wss_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }

    /// Serve a renewed certificate on the wss listener from now on.
    #[cfg(unix)]
    pub fn set_wss_certificate(&self, chain: Vec<Vec<u8>>, key: Vec<u8>) -> std::io::Result<()> {
        self.wss.as_ref().map_or(Ok(()), |w| w.set_certificate(chain, key))
    }

    #[cfg(not(unix))]
    pub fn set_wss_certificate(&self, _: Vec<Vec<u8>>, _: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }

    #[cfg(unix)]
    fn wss_accept(&self, step: Duration) -> Option<(pqtlsn_transport::Accepted, &'static str)> {
        self.wss.as_ref().and_then(|w| w.accept(step)).map(|a| (a, "wss"))
    }

    #[cfg(not(unix))]
    fn wss_accept(&self, _: Duration) -> Option<(pqtlsn_transport::Accepted, &'static str)> {
        None
    }
}

/// Bind a WebTransport endpoint (and wss beside it if asked) and hand out its registration (a
/// secret: its ticket is what admits a browser, `pqtlsn_transport::registration`; a dialer without
/// it never gets a link on either). The session then takes the first link whose far end is its
/// seat ([`pqtlsn_mpc::remote::connect_prover_first`]).
///
/// Both endpoints share one admission (the bounds are per prover, not per transport).
pub fn bind_direct(d: &DirectArgs) -> Result<DirectEndpoints, String> {
    use pqtlsn_transport::admission::{Admission, Bounds};
    let (eps, reg) = bind_endpoints(d, &Admission::new(Bounds::default()), pqtlsn_transport::pipe::Buffers::PROVER)?;
    for l in &eps.leases {
        eprintln!("the router forwards {} to this host ({}, renewed while this runs, removed at exit)", l.external(), l.method());
    }
    let link = eps.link()?;
    eprintln!("registration {} (WebTransport at {}); waiting for the seat", hex::encode(reg.encode()), reg.addr);
    if let (Some(at), Some(url)) = (eps.wss_addr(), &eps.wss_url) {
        eprintln!("wss listening at {at}, dialed as {url}; the seat's page fragment: #{}", link.fragment());
    }
    if let Some(path) = &d.registration_out {
        write_private(path, format!("{}\n", link.text()).as_bytes())?;
    }
    Ok(eps)
}

/// [`bind_direct`]'s endpoints, bound, and their registration now; nothing printed or written.
/// Both share `admission`; each link holds `buffers` (a prover's, or a relay's).
pub fn bind_endpoints(
    d: &DirectArgs,
    admission: &pqtlsn_transport::admission::Admission,
    buffers: pqtlsn_transport::pipe::Buffers,
) -> Result<(DirectEndpoints, pqtlsn_transport::registration::Registration), String> {
    use pqtlsn_transport::datagram::Datagrams;
    use pqtlsn_transport::portmap::{map, Protocol};
    let secret = match &d.secret_file {
        Some(p) => direct_secret(p)?,
        None => pqtlsn_crypto::rng::os_seed().to_vec(),
    };
    let udp = pqtlsn_transport::datagram::Udp::bind(d.bind).map_err(|e| format!("WebTransport {}: {e}", d.bind))?;
    let mut leases = Vec::new();
    let public = match (&d.portmap, d.public) {
        (Some(_), Some(p)) => return Err(format!("the public address {p} is given: there is no port to map")),
        (Some(gw), None) => {
            let lease = map(gw, Protocol::Udp, d.bind.ip(), udp.local_addr().port())
                .map_err(|e| format!("no port mapping for WebTransport's UDP port {}: {e}", udp.local_addr().port()))?;
            let at = lease.external();
            leases.push(lease);
            Some(at)
        }
        (None, p) => p,
    };
    let wt = pqtlsn_transport::wt::WtEndpoint::bind_on(
        pqtlsn_transport::wt::WtConfig { bind: d.bind, public, secret, admission: admission.clone(), buffers },
        Box::new(udp),
    )
    .map_err(|e| format!("WebTransport {}: {e}", d.bind))?;
    let reg = wt.registration().map_err(|e| e.to_string())?;
    // The wss listener is Unix-only (`pqtlsn_transport::wss` runs its I/O on poll(2)): elsewhere
    // wss is refused before anything listens.
    #[cfg(not(unix))]
    if d.wss.is_some() {
        return Err("wss runs on Unix only; on this platform the seat dials WebTransport".into());
    }
    #[cfg(not(unix))]
    let (wss, wss_url, wss_first) = ((), None, false);
    #[cfg(unix)]
    let (wss, wss_url, wss_first) = match &d.wss {
        Some(w) => {
            let tls = match &w.tls {
                WssTls::Here { fullchain, privkey } => {
                    let (chain, key) = pqtlsn_transport::wss::load_pem(fullchain, privkey).map_err(|e| format!("wss certificate: {e}"))?;
                    pqtlsn_transport::wss::Tls::Here { chain, key }
                }
                WssTls::Proxy { client_header } => {
                    if w.url.is_none() {
                        return Err("behind a proxy the tab dials the proxy: give its URL (--wss-url wss://<host>[:port][/prefix])".into());
                    }
                    pqtlsn_transport::wss::Tls::Proxy { client_header: client_header.clone() }
                }
            };
            let proxied = matches!(w.tls, WssTls::Proxy { .. });
            let origins =
                if w.origins.is_empty() { pqtlsn_transport::wss::Origins::Any } else { pqtlsn_transport::wss::Origins::Only(w.origins.clone()) };
            let l = pqtlsn_transport::wss::WssListener::bind(pqtlsn_transport::wss::WssConfig {
                bind: w.bind,
                tls,
                admission: admission.clone(),
                origins,
                ticket: reg.ticket,
                buffers,
            })
            .map_err(|e| format!("wss {}: {e}", w.bind))?;
            // The tab dials the URL given, else the listener at the registration's IP: through
            // the router's mapping of its port when there is one.
            let base = match (&w.url, &d.portmap) {
                (Some(u), _) => u.clone(),
                (None, Some(gw)) => {
                    let lease = map(gw, Protocol::Tcp, w.bind.ip(), l.local_addr().port())
                        .map_err(|e| format!("no port mapping for the wss listener's TCP port {}: {e}", l.local_addr().port()))?;
                    let at = lease.external();
                    leases.push(lease);
                    pqtlsn_transport::registration::wss_base_at(at)
                }
                (None, None) => pqtlsn_transport::registration::wss_base_at(std::net::SocketAddr::new(reg.addr.ip(), l.local_addr().port())),
            };
            let url = pqtlsn_transport::registration::wss_url(&base, &reg.ticket).map_err(|e| format!("the wss URL: {e}"))?;
            (Some(l), Some(url), proxied)
        }
        None => (None, None, false),
    };
    #[cfg(not(unix))]
    let _ = wss;
    let eps = DirectEndpoints {
        wt,
        #[cfg(unix)]
        wss,
        wss_url,
        wss_first,
        leases,
        until: std::time::Instant::now() + d.wait,
    };
    Ok((eps, reg))
}

/// A TCP connection to a seat at `addr` (`host:port`), each address tried for at most 30 s.
pub fn connect_seat(addr: &str) -> Result<std::net::TcpStream, String> {
    use std::net::ToSocketAddrs;
    let mut last = format!("notary {addr}: resolves to no address");
    for a in addr.to_socket_addrs().map_err(|e| format!("notary {addr}: {e}"))? {
        match std::net::TcpStream::connect_timeout(&a, Duration::from_secs(30)) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("notary {addr} ({a}): {e}"),
        }
    }
    Err(last)
}

/// A roster file: `{"threshold": t, "seats": [{"address": "host:port", "key": "<hex>"}, ...]}`.
pub fn read_roster(path: &str) -> Result<pqtlsn_mpc::mesh::Roster, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let bad = || format!("{path}: expected {{\"threshold\": t, \"seats\": [{{\"address\", \"key\"}}]}}");
    let threshold = v.get("threshold").and_then(serde_json::Value::as_u64).ok_or_else(bad)? as usize;
    let seats = v
        .get("seats")
        .and_then(|s| s.as_array())
        .ok_or_else(bad)?
        .iter()
        .map(|s| {
            let address = s.get("address").and_then(|a| a.as_str()).ok_or_else(bad)?.to_string();
            let key = hex::decode(s.get("key").and_then(|k| k.as_str()).ok_or_else(bad)?).map_err(|e| format!("{path}: {e}"))?;
            Ok(pqtlsn_mpc::mesh::RosterSeat { address, key })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(pqtlsn_mpc::mesh::Roster { seats, threshold })
}
