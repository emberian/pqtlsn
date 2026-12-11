//! `pqtlsn relay`: a relay for provers without a public address (`pqtlsn_transport::relay`), and
//! the prover's side of it (`pqtlsn notarize --notary-relay`).
//!
//! The relay binds the endpoint a browser tab seat dials (WebTransport, and `wss://` beside it for
//! a network that blocks UDP) and a TCP port its provers dial out to. It serves the provers its
//! operator lists (the SHA3-256 of each one's ML-DSA-87 public key, as `pqtlsn notary key
//! --seed-file FILE` prints it as `pin`) and nobody else; it reads no chain. A listed prover proves its key
//! over the relay's challenge, then waits for the seat that holds its ticket; the relay splices the
//! two links and carries the session's sealed link unread. The prover pins the seat's link key
//! (`--pin`, or what its application knows the seat by), so the relay, which sees the ticket, cannot answer
//! in the seat's place.
//!
//! The prover's side (`pqtlsn_transport::relay::RelayLinks`) hands its seat one fragment for the
//! page, `direct=<the relay's registration>&relay=<session id><ticket>` (hex), the same way it would
//! hand over its own registration: a secret for that seat, since its ticket is what pairs a browser
//! with this prover.

use pqtlsn_cli::links::{bind_endpoints, write_private, DirectArgs, WssArgs};
use pqtlsn_transport::relay::{Listed, Relay, RelayConfig};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// `pqtlsn relay`.
#[derive(clap::Args, Clone)]
pub(crate) struct RelayArgs {
    /// The WebTransport endpoint browser seats dial (UDP `ip:port`). Its certificate hashes go in
    /// the registration and turn every six days (`pqtlsn_transport::wt::EPOCH_SECS`): the relay
    /// rewrites `--registration-out` when they do.
    #[arg(long)]
    webtransport: SocketAddr,
    /// The address seats reach, if not the bound one (a forwarded or 1:1-NATed address).
    #[arg(long)]
    public: Option<SocketAddr>,
    /// The file that keeps the endpoint's secret (made on first use), so the registration's ticket
    /// stays the same across restarts and its certificate hashes turn on schedule.
    #[arg(long)]
    secret: PathBuf,
    /// Where to write the relay's registration (hex, one line), for its provers to pass on.
    #[arg(long)]
    registration_out: Option<PathBuf>,
    /// Beside `--webtransport`, a `wss://` listener on this TCP `ip:port` for a tab whose network
    /// blocks UDP: the tab's page carries `?wss=<port>` and dials `wss://<the registration's
    /// address>:<port>/pqtlsn/<its ticket>`. Needs `--wss-cert` and `--wss-key`: a WebPKI
    /// certificate for the relay's IP address (`pqtlsn_transport::wss`), re-read when the files
    /// change.
    #[arg(long, requires_all = ["wss_cert", "wss_key"])]
    wss: Option<SocketAddr>,
    /// `--wss`'s certificate chain (PEM, leaf first).
    #[arg(long, requires = "wss")]
    wss_cert: Option<PathBuf>,
    /// `--wss`'s private key (PEM, PKCS#8).
    #[arg(long, requires = "wss")]
    wss_key: Option<PathBuf>,
    /// A page origin allowed to dial `--wss` (repeatable; default any page).
    #[arg(long, requires = "wss")]
    wss_origin: Vec<String>,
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

/// When `--wss-cert` and `--wss-key` last changed, to reload a renewed certificate.
fn modified(paths: &[&Path]) -> Option<Vec<SystemTime>> {
    paths.iter().map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok()).collect()
}

pub(crate) fn relay(a: &RelayArgs) -> Result<(), String> {
    use pqtlsn_transport::admission::{Admission, Bounds};
    let provers = read_provers(&a.provers)?;
    let wss = a.wss.map(|bind| WssArgs {
        bind,
        fullchain: a.wss_cert.clone().expect("required by clap"),
        privkey: a.wss_key.clone().expect("required by clap"),
        origins: a.wss_origin.clone(),
    });
    // The browsers' endpoints, as a prover's own (`--seat-direct`); the relay takes their links
    // for as long as it runs, so no wait applies.
    let d =
        DirectArgs { bind: a.webtransport, public: a.public, registration_out: None, wait: Duration::ZERO, secret_file: Some(a.secret.clone()), wss };
    let (ep, reg) = bind_endpoints(&d)?;
    // The identity a chain claim would name; a listed relay reads no claim, so it only labels logs.
    let identity = pqtlsn_crypto::sha2::sha256(&[b"pqtlsn/relay/identity/v1".as_slice(), &reg.ticket].concat());
    let listener = std::net::TcpListener::bind(a.provers_listen).map_err(|e| format!("--provers-listen {}: {e}", a.provers_listen))?;
    let mut cfg = RelayConfig::new(identity);
    cfg.session_cap = a.session_cap_mib << 20;
    let relay = Relay::new(cfg, Arc::new(Listed { provers: provers.clone() }));
    let stop = Arc::new(AtomicBool::new(false));
    let _provers_thread = relay.listen_provers(listener, Admission::new(Bounds::default()), stop.clone());
    eprintln!(
        "{}",
        serde_json::json!({ "event": "start", "relay": hex::encode(identity), "provers": provers.len(), "provers_listen": a.provers_listen.to_string(),
            "webtransport": reg.addr.to_string(), "wss": ep.wss_addr().map(|w| w.to_string()) })
    );
    let wss_files: Option<[&Path; 2]> = d.wss.as_ref().map(|w| [w.fullchain.as_path(), w.privkey.as_path()]);
    let mut wss_seen = wss_files.and_then(|f| modified(&f));
    let mut written = String::new();
    let mut checked: Option<Instant> = None;
    let mut seen = 0u64;
    let step = Duration::from_millis(50);
    loop {
        if checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
            checked = Some(Instant::now());
            // The registration, again whenever the WebTransport certificate hashes have turned.
            let text = hex::encode(ep.wt.registration().map_err(|e| e.to_string())?.encode());
            if text != written {
                eprintln!("{}", serde_json::json!({ "event": "registration", "registration": text }));
                if let Some(p) = &a.registration_out {
                    write_private(p, format!("{text}\n").as_bytes())?;
                }
                written = text;
            }
            // A renewed wss certificate (six-day WebPKI certificates for an IP address).
            if let Some(files) = wss_files {
                let now = modified(&files);
                if now != wss_seen {
                    let r = pqtlsn_transport::wss::load_pem(files[0], files[1]).and_then(|(chain, key)| ep.set_wss_certificate(chain, key));
                    eprintln!(
                        "{}",
                        serde_json::json!({ "event": "wss_certificate", "reloaded": r.is_ok(), "error": r.err().map(|e| e.to_string()) })
                    );
                    wss_seen = now;
                }
            }
        }
        if let Some((acc, how)) = ep.accept_any(step) {
            let r = relay.clone();
            let peer = acc.peer;
            std::thread::spawn(move || {
                if let Err(e) = r.serve(acc.link, Some(acc.permit)) {
                    eprintln!("{}", serde_json::json!({ "event": "refused", "peer": peer.to_string(), "over": how, "error": e.to_string() }));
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The provers file: one digest per line, comments and blank lines skipped; anything else, or
    /// no prover at all, is refused.
    #[test]
    fn the_provers_file_lists_digests() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-relay-provers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let list = dir.join("provers");
        std::fs::write(&list, format!("# ours\n{}\n\n", hex::encode([3u8; 32]))).unwrap();
        assert_eq!(read_provers(&list).unwrap(), [[3u8; 32]].into());
        std::fs::write(&list, "beef\n").unwrap();
        assert!(read_provers(&list).is_err());
        std::fs::write(&list, "# none\n").unwrap();
        assert!(read_provers(&list).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
