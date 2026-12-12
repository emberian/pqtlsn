//! A relay (`pqtlsn_transport::relay`) run by this process: `pqtlsn relay`, or beside a daemon
//! that starts one with a flag. It binds the endpoints a browser tab seat dials (WebTransport, and
//! `wss://` beside it for a network that blocks UDP) with the relay's small buffers
//! (`pqtlsn_transport::pipe::Buffers::RELAY`) and the admission bounds of its [`Limits`], and a TCP
//! port its provers dial out to; it rewrites its registration when the WebTransport certificate
//! hashes turn, reloads a renewed wss certificate, and logs one JSON line per splice.
//!
//! Whom it serves is its check's: the operator's list of prover keys
//! (`pqtlsn_transport::relay::Listed`), or an application's check.

use crate::links::{bind_endpoints, write_private, DirectArgs, WssArgs, WssTls};
use pqtlsn_transport::admission::Admission;
use pqtlsn_transport::relay::{Carried, ClaimCheck, Limits, Relay};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Where a relay listens and what it keeps.
pub struct HostConfig {
    /// The WebTransport endpoint browser seats dial (UDP).
    pub webtransport: SocketAddr,
    /// The address seats reach, if not the bound one (a forwarded or 1:1-NATed address).
    pub public: Option<SocketAddr>,
    /// The file that keeps the endpoint's secret (made on first use): the registration's ticket
    /// stays the same across restarts and its certificate hashes turn on schedule.
    pub secret: PathBuf,
    /// Where to write the relay's link (one line, `pqtlsn_transport::registration::Link::text`:
    /// its registration's hex, or with a wss listener the fragment parameters naming its URL too),
    /// rewritten when the registration turns.
    pub registration_out: Option<PathBuf>,
    /// A `wss://` listener beside the WebTransport endpoint.
    pub wss: Option<WssArgs>,
    /// The TCP address provers dial.
    pub provers_listen: SocketAddr,
    pub limits: Limits,
}

/// A running relay: it stops when dropped.
pub struct Host {
    pub relay: Arc<Relay>,
    /// The link seats are given (`Link::text`), as it stands now.
    pub registration: String,
    /// The TCP address provers dial, as bound.
    pub provers: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Result<(), String>>>,
}

impl Host {
    /// Wait until `sessions` splices have ended (or forever), or the relay's thread fails.
    pub fn wait(mut self, sessions: Option<u64>) -> Result<(), String> {
        loop {
            if self.thread.as_ref().is_some_and(std::thread::JoinHandle::is_finished) {
                return self.thread.take().map_or(Ok(()), |t| t.join().unwrap_or_else(|_| Err("the relay's thread panicked".into())));
            }
            if sessions.is_some_and(|n| self.relay.total_finished() >= n) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// When `paths` last changed, to reload a renewed certificate.
fn modified(paths: &[&Path]) -> Option<Vec<SystemTime>> {
    paths.iter().map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok()).collect()
}

/// Bind the relay's endpoints and serve on threads of its own, admitting provers by `check`;
/// `log` gets one JSON object per event (start, registration, refused, spliced), each stamped `t`
/// (Unix milliseconds) as the daemons' lines are, so a reader of the log can tell which UTC day a
/// `spliced` event's `egress_spent_today` is of (`pqtlsn-sol status`).
pub fn start(cfg: HostConfig, check: Arc<dyn ClaimCheck>, log: Arc<dyn Fn(Value) + Send + Sync>) -> Result<Host, String> {
    let log: Arc<dyn Fn(Value) + Send + Sync> = Arc::new(move |mut v: Value| {
        if let Value::Object(m) = &mut v {
            let t = SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
            m.insert("t".into(), json!(u64::try_from(t).unwrap_or(u64::MAX)));
        }
        log(v);
    });
    let d = DirectArgs {
        bind: cfg.webtransport,
        public: cfg.public,
        registration_out: None,
        wait: Duration::ZERO,
        secret_file: Some(cfg.secret.clone()),
        wss: cfg.wss,
        portmap: None,
    };
    let browsers = Admission::new(cfg.limits.browser_bounds());
    let (ep, reg) = bind_endpoints(&d, &browsers, pqtlsn_transport::pipe::Buffers::RELAY)?;
    let listener = std::net::TcpListener::bind(cfg.provers_listen).map_err(|e| format!("relay provers port {}: {e}", cfg.provers_listen))?;
    let provers_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let provers = Admission::new(cfg.limits.prover_bounds());
    let limits = cfg.limits.clone();
    let relay = Relay::new(cfg.limits, check);
    let stop = Arc::new(AtomicBool::new(false));
    let provers_thread = relay.listen_provers(listener, provers, stop.clone());
    let registration = ep.link()?.text();
    log(json!({ "event": "start", "provers_listen": cfg.provers_listen.to_string(), "webtransport": reg.addr.to_string(),
        "wss": ep.wss_addr().map(|w| w.to_string()), "sessions": limits.sessions, "session_cap": limits.session_cap,
        "egress_per_day": limits.egress_per_day, "memory_bound": limits.memory_bound(&pqtlsn_transport::pipe::Buffers::RELAY) }));
    let (r, s, registration_out) = (relay.clone(), stop.clone(), cfg.registration_out);
    let thread = std::thread::Builder::new()
        .name("pqtlsn-relay".into())
        .spawn(move || {
            let wss_files: Option<[PathBuf; 2]> = d.wss.as_ref().and_then(|w| match &w.tls {
                WssTls::Here { fullchain, privkey } => Some([fullchain.clone(), privkey.clone()]),
                WssTls::Proxy { .. } => None,
            });
            let mut wss_seen = wss_files.as_ref().and_then(|f| modified(&[&f[0], &f[1]]));
            let mut written = String::new();
            let mut checked: Option<Instant> = None;
            let mut seen = 0u64;
            while !s.load(Ordering::Acquire) {
                if checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    checked = Some(Instant::now());
                    // The link, again whenever the WebTransport certificate hashes have turned.
                    let text = ep.link()?.text();
                    if text != written {
                        log(json!({ "event": "registration", "registration": text }));
                        if let Some(p) = &registration_out {
                            write_private(p, format!("{text}\n").as_bytes())?;
                        }
                        written = text;
                    }
                    // A renewed wss certificate (six-day WebPKI certificates for an IP address).
                    if let Some(f) = &wss_files {
                        let now = modified(&[&f[0], &f[1]]);
                        if now != wss_seen {
                            let res = pqtlsn_transport::wss::load_pem(&f[0], &f[1]).and_then(|(chain, key)| ep.set_wss_certificate(chain, key));
                            log(json!({ "event": "wss_certificate", "reloaded": res.is_ok(), "error": res.err().map(|e| e.to_string()) }));
                            wss_seen = now;
                        }
                    }
                }
                if let Some((acc, how)) = ep.accept_any(Duration::from_millis(50)) {
                    let (r, log) = (r.clone(), log.clone());
                    let peer = acc.peer;
                    std::thread::spawn(move || {
                        if let Err(e) = r.serve(Carried::Pipe(acc.link), Some(acc.permit), peer.ip()) {
                            log(json!({ "event": "refused", "peer": peer.to_string(), "over": how, "error": e.to_string() }));
                        }
                    });
                }
                let total = r.total_finished();
                if total > seen {
                    let done = r.finished();
                    let new = usize::try_from(total - seen).unwrap_or(usize::MAX).min(done.len());
                    for sp in &done[done.len() - new..] {
                        let u = r.usage();
                        log(json!({ "event": "spliced", "session": hex::encode(sp.session), "key": hex::encode(sp.prover.key),
                            "voucher": sp.prover.voucher.map(hex::encode), "to_prover": sp.to_prover, "to_browser": sp.to_browser,
                            "ended": format!("{:?}", sp.ended), "egress_spent_today": u.egress_spent }));
                    }
                    seen = total;
                }
            }
            let _ = provers_thread.join();
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    Ok(Host { relay, registration, provers: provers_addr, stop, thread: Some(thread) })
}

/// The relay's bounds as flags, shared by every command that starts a relay.
#[derive(clap::Args, Clone, Debug)]
pub struct LimitArgs {
    /// Sessions spliced at once.
    #[arg(long, default_value_t = Limits::default().sessions)]
    pub relay_sessions: usize,
    /// Halves waiting for their counterpart at once, on each side.
    #[arg(long, default_value_t = Limits::default().waiting)]
    pub relay_waiting: usize,
    /// At most this many MiB per session, both ways summed (an authenticated session with the
    /// response check through a relay moved 167.8 MB).
    #[arg(long, default_value_t = Limits::default().session_cap >> 20)]
    pub relay_session_cap_mib: u64,
    /// The most the relay sends in one UTC day, GiB; past it, new sessions are refused until the
    /// next day.
    #[arg(long, default_value_t = Limits::default().egress_per_day >> 30)]
    pub relay_egress_gib_per_day: u64,
}

impl LimitArgs {
    #[must_use]
    pub fn limits(&self) -> Limits {
        Limits {
            sessions: self.relay_sessions,
            waiting: self.relay_waiting,
            session_cap: self.relay_session_cap_mib << 20,
            egress_per_day: self.relay_egress_gib_per_day << 30,
            ..Limits::default()
        }
    }
}

/// The prover digests listed in `path` (one SHA3-256 of an ML-DSA-87 key in hex per line, `#`
/// starts a comment), for [`pqtlsn_transport::relay::Listed`].
pub fn read_provers(path: &Path) -> Result<std::collections::HashSet<[u8; 32]>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = std::collections::HashSet::new();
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

/// One JSON line on standard error per event.
#[must_use]
pub fn stderr_log() -> Arc<dyn Fn(Value) + Send + Sync> {
    Arc::new(|v| eprintln!("{v}"))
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
