//! `pqtlsn relay`: a relay for provers without a public address (`pqtlsn_transport::relay`), and
//! the prover's side of it (`prove --seat-relay`, `notarize-2pc --notary-relay`).
//!
//! The relay binds the endpoints a browser tab seat dials (WebRTC Direct, and WebTransport beside
//! it) and a TCP port its provers dial out to. It serves the provers its operator lists (the
//! SHA3-256 of each one's ML-DSA-87 public key, as `pqtlsn notary-key --seed-file FILE` prints
//! it) and nobody else; it reads no chain. A listed prover proves its key over the relay's
//! challenge, then waits for the seat that holds its ticket; the relay splices the two links and
//! carries the session's sealed link unread.
//!
//! The prover hands its seat one fragment for the page, `direct=<the relay's registration>&relay=<session
//! id><ticket>` (hex), the same way it would hand over its own registration: a secret for that
//! seat, since its ticket is what pairs a browser with this prover.

use super::{connect_seat, direct_certificate, write_private};
use pqtlsn_mpc::net::Link;
use pqtlsn_transport::relay::{self, Listed, Refusal, Relay, RelayConfig, TcpLink};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// `pqtlsn relay`.
#[derive(clap::Args, Clone)]
pub(crate) struct RelayArgs {
    /// The WebRTC Direct endpoint browser seats dial (UDP `ip:port`).
    #[arg(long)]
    direct: SocketAddr,
    /// The address seats reach, if not the bound one (a forwarded or 1:1-NATed address); its IP
    /// is also `--webtransport`'s.
    #[arg(long)]
    direct_public: Option<SocketAddr>,
    /// Beside `--direct`, a WebTransport endpoint on this UDP `ip:port` (its certificate hashes go
    /// in the registration and turn every six days, `pqtlsn_transport::wt::EPOCH_SECS`: the relay
    /// rewrites `--registration-out` when they do).
    #[arg(long)]
    webtransport: Option<SocketAddr>,
    /// The file that keeps the relay's DTLS certificate (made on first use), so its registration
    /// stays the same across restarts.
    #[arg(long)]
    cert: PathBuf,
    /// Where to write the relay's registration (hex, one line), for its provers to pass on.
    #[arg(long)]
    registration_out: Option<PathBuf>,
    /// The TCP `ip:port` provers dial.
    #[arg(long)]
    provers_listen: SocketAddr,
    /// The provers served: one SHA3-256 (hex) of an ML-DSA-87 public key per line (`#` starts a
    /// comment). Read once at start.
    #[arg(long)]
    provers: PathBuf,
    /// At most this many MiB per session, both ways summed (an authenticated session with the
    /// response check moves about 141 MB).
    #[arg(long, default_value_t = 256)]
    session_cap_mib: u64,
    /// Exit after this many sessions have been spliced and ended.
    #[arg(long)]
    sessions: Option<u64>,
}

/// The prover digests listed in `path`.
fn read_provers(path: &Path) -> Result<HashSet<[u8; 32]>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let l = line.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        let d = hex::decode(l).ok().and_then(|b| <[u8; 32]>::try_from(b).ok());
        out.insert(d.ok_or_else(|| format!("{}:{}: a SHA3-256 in hex (64 digits)", path.display(), n + 1))?);
    }
    if out.is_empty() {
        return Err(format!("{}: lists no prover", path.display()));
    }
    Ok(out)
}

pub(crate) fn relay(a: &RelayArgs) -> Result<(), String> {
    use pqtlsn_transport::admission::{Admission, Bounds};
    use pqtlsn_transport::rtc::{certificate_from_der, DirectConfig, DirectEndpoint};
    use pqtlsn_transport::wt::{WtConfig, WtEndpoint};
    let provers = read_provers(&a.provers)?;
    let (cert_der, key) = direct_certificate(&a.cert)?;
    // The identity a chain claim would name; a listed relay reads no claim, so it only labels logs.
    let identity = pqtlsn_crypto::sha2::sha256(&cert_der);
    let browsers = Admission::new(Bounds::default());
    let ep = DirectEndpoint::bind(DirectConfig {
        bind: a.direct,
        public: a.direct_public,
        cert: certificate_from_der(cert_der, key.clone()),
        admission: browsers.clone(),
    })
    .map_err(|e| format!("WebRTC Direct {}: {e}", a.direct))?;
    let wt = match a.webtransport {
        Some(bind) => {
            let public = a.direct_public.map(|p| SocketAddr::new(p.ip(), bind.port()));
            Some(
                WtEndpoint::bind(WtConfig { bind, public, secret: key, admission: browsers.clone() })
                    .map_err(|e| format!("WebTransport {bind}: {e}"))?,
            )
        }
        None => None,
    };
    let listener = std::net::TcpListener::bind(a.provers_listen).map_err(|e| format!("--provers-listen {}: {e}", a.provers_listen))?;
    let mut cfg = RelayConfig::new(identity);
    cfg.session_cap = a.session_cap_mib << 20;
    let relay = Relay::new(cfg, Arc::new(Listed { provers: provers.clone() }));
    let stop = Arc::new(AtomicBool::new(false));
    let _provers_thread = relay.listen_provers(listener, Admission::new(Bounds::default()), stop.clone());
    eprintln!(
        "{}",
        serde_json::json!({ "event": "start", "relay": hex::encode(identity), "provers": provers.len(), "provers_listen": a.provers_listen.to_string(),
            "direct": ep.registration().addr.to_string(), "webtransport": wt.as_ref().map(|w| w.addr().to_string()) })
    );
    let mut written = String::new();
    let mut checked: Option<Instant> = None;
    let mut seen = 0u64;
    let step = Duration::from_millis(50);
    loop {
        // The registration, again whenever the WebTransport certificate hashes have turned.
        if checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
            checked = Some(Instant::now());
            let mut reg = ep.registration();
            if let Some(w) = &wt {
                reg.webtransport = Some(w.offer().map_err(|e| e.to_string())?);
            }
            let text = hex::encode(reg.encode());
            if text != written {
                eprintln!("{}", serde_json::json!({ "event": "registration", "registration": text }));
                if let Some(p) = &a.registration_out {
                    write_private(p, format!("{text}\n").as_bytes())?;
                }
                written = text;
            }
        }
        for acc in [ep.accept(step), wt.as_ref().and_then(|w| w.accept(step))].into_iter().flatten() {
            let r = relay.clone();
            let peer = acc.peer;
            std::thread::spawn(move || {
                if let Err(e) = r.serve(acc.link, Some(acc.permit)) {
                    eprintln!("{}", serde_json::json!({ "event": "refused", "peer": peer.to_string(), "error": e.to_string() }));
                }
            });
        }
        let total = relay.total_finished();
        if total > seen {
            let done = relay.finished();
            let new = usize::try_from(total - seen).unwrap_or(usize::MAX).min(done.len());
            for (session, s) in &done[done.len() - new..] {
                eprintln!(
                    "{}",
                    serde_json::json!({ "event": "spliced", "session": hex::encode(session), "to_prover": s.to_prover,
                        "to_browser": s.to_browser, "ended": format!("{:?}", s.ended) })
                );
            }
            seen = total;
        }
        if a.sessions.is_some_and(|n| seen >= n) {
            stop.store(true, std::sync::atomic::Ordering::Release);
            return Ok(());
        }
    }
}

/// How this prover reaches a browser seat through a relay (`prove --seat-relay`,
/// `notarize-2pc --notary-relay`).
pub(crate) struct RelayDial {
    /// The relay's prover port, `host:port`.
    pub at: String,
    /// A file holding the relay's registration (hex), read when the session starts.
    pub registration: PathBuf,
    /// Keeps the session id and ticket (made on first use), so the seat's fragment is the same
    /// on every run; default fresh ones.
    pub pairing: Option<PathBuf>,
    /// Where to write the seat's fragment (one line, mode 0600).
    pub fragment_out: Option<PathBuf>,
    /// How long to wait for the seat.
    pub wait: Duration,
}

/// The session id and ticket kept in `path` (`session <hex>` and `ticket <hex>` lines, mode
/// 0600), made on first use.
pub(crate) fn pairing(path: &Path) -> Result<([u8; 32], [u8; 32]), String> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let field = |k: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(k))
                    .and_then(|h| hex::decode(h.trim()).ok())
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| format!("{}: no `{k}` line of 32 bytes", path.display()))
            };
            Ok((field("session ")?, field("ticket ")?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let p = fresh_pairing();
            write_private(path, format!("session {}\nticket {}\n", hex::encode(p.0), hex::encode(p.1)).as_bytes())?;
            Ok(p)
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn fresh_pairing() -> ([u8; 32], [u8; 32]) {
    let (mut session, mut ticket) = ([0u8; 32], [0u8; 32]);
    pqtlsn_crypto::rng::os_random(&mut session);
    pqtlsn_crypto::rng::os_random(&mut ticket);
    (session, ticket)
}

/// The fragment a seat's page takes for a session through the relay whose registration is
/// `registration` (hex).
pub(crate) fn fragment(registration: &str, session: &[u8; 32], ticket: &[u8; 32]) -> String {
    format!("direct={registration}&relay={}{}", hex::encode(session), hex::encode(ticket))
}

/// The relay's registration as `file` holds it (hex), checked.
pub(crate) fn read_registration(file: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let text = text.trim().to_ascii_lowercase();
    hex::decode(&text)
        .ok()
        .and_then(|b| pqtlsn_transport::registration::Registration::decode(&b))
        .ok_or_else(|| format!("{}: not a registration in hex", file.display()))?;
    Ok(text)
}

/// Dial the relay, prove `key` to it, hand out the seat's fragment, and wait for the seat: the
/// link that then carries the session. A relay that had no seat for this session within its
/// pairing timeout (or still holds this prover's last attempt) is dialed again until `d.wait`.
pub(crate) fn accept_relay(d: &RelayDial, key: &pqtlsn_crypto::mldsa::SigningKey) -> Result<Box<dyn Link>, String> {
    let registration = read_registration(&d.registration)?;
    let (session, ticket) = match &d.pairing {
        Some(p) => pairing(p)?,
        None => fresh_pairing(),
    };
    let frag = fragment(&registration, &session, &ticket);
    eprintln!("relay fragment #{frag} (a secret for the seat); waiting for the seat through {}", d.at);
    if let Some(p) = &d.fragment_out {
        write_private(p, format!("{frag}\n").as_bytes())?;
    }
    let until = Instant::now() + d.wait;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("no seat joined through the relay in {} s", d.wait.as_secs()));
        }
        let s = connect_seat(&d.at).map_err(|e| e.replace("notary", "relay"))?;
        let _ = s.set_nodelay(true);
        let prove = |challenge: &[u8; 32]| relay::prover_proof(key, &session, challenge);
        match relay::join(Box::new(TcpLink(s)), &session, &ticket, Some(&prove), left) {
            Ok(link) => {
                eprintln!("seat joined through the relay {}", d.at);
                return Ok(link);
            }
            Err(e) if matches!(relay::refusal_of(&e), Some(c) if c == Refusal::NoCounterpart as u8 || c == Refusal::Busy as u8) => {
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => return Err(format!("relay {}: {e}", d.at)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pairing file is made once and read back the same; the fragment carries the
    /// registration, then the session id and the ticket.
    #[test]
    fn a_kept_pairing_gives_the_same_fragment_on_every_run() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-relay-pairing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("seat.pairing");
        let _ = std::fs::remove_file(&p);
        let first = pairing(&p).unwrap();
        assert_eq!(pairing(&p).unwrap(), first);
        let f = fragment("ab", &first.0, &first.1);
        assert_eq!(f, format!("direct=ab&relay={}{}", hex::encode(first.0), hex::encode(first.1)));
        let list = dir.join("provers");
        std::fs::write(&list, format!("# ours\n{}\n\n", hex::encode([3u8; 32]))).unwrap();
        assert_eq!(read_provers(&list).unwrap(), [[3u8; 32]].into());
        std::fs::write(&list, "beef\n").unwrap();
        assert!(read_provers(&list).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
