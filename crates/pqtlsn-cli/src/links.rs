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
        s.garble_request(server, plain, private).map_err(|e| format!("{e}\n{}", s.report()))?;
    }
    Ok(PreparedSeat { session: std::sync::Mutex::new(Some(s)), group: cfg.group, suite: cfg.suite })
}

/// How a browser tab seat reaches this prover (`pqtlsn notarize --notary-webtransport`): WebTransport always, and `wss://` beside it when asked for. The tab takes the
/// first it can (`seat/web/page.js`); this prover takes the first link to open.
pub struct DirectArgs {
    /// The WebTransport endpoint's UDP address.
    pub bind: std::net::SocketAddr,
    pub public: Option<std::net::SocketAddr>,
    pub registration_out: Option<std::path::PathBuf>,
    pub wait: Duration,
    /// The endpoint's secret to keep across runs, so the registration's ticket stays the same and
    /// its certificate hashes turn on schedule (a pool prover whose registration its seats hold):
    /// created there on first use. Default: a fresh one.
    pub secret_file: Option<std::path::PathBuf>,
    /// A `wss://` listener (`pqtlsn_transport::wss`) for a tab whose network blocks UDP; it
    /// admits the registration's ticket.
    pub wss: Option<WssArgs>,
}

/// The wss listener: where to listen, the certificate (an ACME client's PEM files for the prover's IP
/// address) and the pages that may dial it.
pub struct WssArgs {
    pub bind: std::net::SocketAddr,
    pub fullchain: std::path::PathBuf,
    pub privkey: std::path::PathBuf,
    pub origins: Vec<String>,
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
    /// Until when links are taken.
    pub until: std::time::Instant,
}

impl DirectEndpoints {
    /// The next link either endpoint opened within about `step`, and its admission permit.
    /// The link is marked claimed at once: the session it carries is this prover's one
    /// session with its seat.
    pub fn accept(&self, step: Duration) -> Option<(Box<dyn pqtlsn_mpc::net::Link>, pqtlsn_transport::admission::Permit)> {
        let (a, how) = self.accept_any(step)?;
        eprintln!("a link opened from {} over {how}", a.peer);
        a.permit.claimed(std::time::Instant::now()).ok()?;
        Some((a.link, a.permit))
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
    let (eps, reg) = bind_endpoints(d)?;
    if let Some(at) = eps.wss_addr() {
        eprintln!(
            "wss listening at {at}: a tab whose network blocks UDP opens the seat page with wss={} and is given the registration as always (it dials wss://<the registration's address>:{}/pqtlsn/<its ticket>)",
            at.port(),
            at.port()
        );
    }
    let text = hex::encode(reg.encode());
    eprintln!("registration {text} (WebTransport at {}); waiting for the seat", reg.addr);
    if let Some(path) = &d.registration_out {
        write_private(path, format!("{text}\n").as_bytes())?;
    }
    Ok(eps)
}

/// [`bind_direct`]'s endpoints, bound, and their registration now; nothing printed or written.
pub fn bind_endpoints(d: &DirectArgs) -> Result<(DirectEndpoints, pqtlsn_transport::registration::Registration), String> {
    use pqtlsn_transport::admission::{Admission, Bounds};
    let secret = match &d.secret_file {
        Some(p) => direct_secret(p)?,
        None => pqtlsn_crypto::rng::os_seed().to_vec(),
    };
    let admission = Admission::new(Bounds::default());
    let wt = pqtlsn_transport::wt::WtEndpoint::bind(pqtlsn_transport::wt::WtConfig {
        bind: d.bind,
        public: d.public,
        secret,
        admission: admission.clone(),
    })
    .map_err(|e| format!("WebTransport {}: {e}", d.bind))?;
    let reg = wt.registration().map_err(|e| e.to_string())?;
    // The wss listener is Unix-only (`pqtlsn_transport::wss` runs its I/O on poll(2)): elsewhere
    // wss is refused before anything listens.
    #[cfg(not(unix))]
    if d.wss.is_some() {
        return Err("wss runs on Unix only; on this platform the seat dials WebTransport".into());
    }
    #[cfg(not(unix))]
    let wss = ();
    #[cfg(unix)]
    let wss = match &d.wss {
        Some(w) => {
            let (chain, key) = pqtlsn_transport::wss::load_pem(&w.fullchain, &w.privkey).map_err(|e| format!("wss certificate: {e}"))?;
            let origins =
                if w.origins.is_empty() { pqtlsn_transport::wss::Origins::Any } else { pqtlsn_transport::wss::Origins::Only(w.origins.clone()) };
            let l = pqtlsn_transport::wss::WssListener::bind(pqtlsn_transport::wss::WssConfig {
                bind: w.bind,
                chain,
                key,
                admission: admission.clone(),
                origins,
                ticket: reg.ticket,
            })
            .map_err(|e| format!("wss {}: {e}", w.bind))?;
            Some(l)
        }
        None => None,
    };
    #[cfg(not(unix))]
    let _ = wss;
    let eps = DirectEndpoints {
        wt,
        #[cfg(unix)]
        wss,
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
