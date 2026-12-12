//! `pqtlsn-sol relay`, and `--relay` beside `prover run` and `seat run`: a relay for provers
//! without a public address that anyone may run for anyone (`crate::relay`). Its browsers' port is
//! UDP and its provers' port is TCP; both are the one `ip:port` given. It keeps its endpoint secret
//! and writes its registration in `<PQTLSN_SOL_HOME>/<profile>/relay/`.

use crate::ctx::{Ctx, Global};
use crate::out::Out;
use crate::profile::{self, Res};
use crate::relay::{Conflicts, RequestVouched};
use pqtlsn_cli::links::{WssArgs, WssFlags};
use pqtlsn_cli::relay_host::{self, Host, HostConfig, LimitArgs};
use pqtlsn_sol_seat::chain::ChainView;
use pqtlsn_transport::relay::{ClaimCheck, Listed};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

/// A relay beside a daemon.
#[derive(clap::Args, Clone, Debug)]
pub struct RelayFlags {
    /// Run a relay beside this daemon: browsers dial UDP `ip:port` (WebTransport), provers dial
    /// TCP `ip:port`. It admits a prover that proves its key may commit an OPEN request of the
    /// program, and refuses requests this daemon serves itself.
    #[arg(long, value_name = "IP:PORT")]
    pub relay: Option<SocketAddr>,
    /// The address browsers reach the relay at, if not the bound one.
    #[arg(long, requires = "relay", value_name = "IP:PORT")]
    pub relay_public: Option<SocketAddr>,
    /// The least prover fee plus seat fee (DREGG base units) a request must escrow for the relay to
    /// carry its sessions.
    #[arg(long, requires = "relay", default_value_t = 0)]
    pub relay_min_fees: u64,
    #[command(flatten)]
    pub limits: LimitArgs,
}

/// `pqtlsn-sol relay`.
#[derive(clap::Args)]
pub struct Args {
    /// Browsers dial UDP `ip:port` (WebTransport), provers dial TCP `ip:port`.
    #[arg(long, value_name = "IP:PORT")]
    pub listen: SocketAddr,
    /// The address browsers reach, if not the bound one (a forwarded or 1:1-NATed address).
    #[arg(long, value_name = "IP:PORT")]
    pub public: Option<SocketAddr>,
    /// A `wss://` listener on this TCP `ip:port` beside WebTransport, for tabs whose network
    /// blocks UDP; the relay's link names its URL. TLS ends at the listener (`--wss-cert`,
    /// `--wss-key`: a WebPKI certificate for the relay's IP address or `--wss-url`'s name, re-read
    /// when the files change) or at a proxy on this host (`--wss-behind-proxy`).
    #[arg(long, requires = "wss_tls")]
    pub wss: Option<SocketAddr>,
    #[command(flatten)]
    pub wss_flags: WssFlags,
    /// Serve only the provers this file lists (one SHA3-256 of an ML-DSA-87 key per line, the
    /// pin `prover run` prints), reading no chain, instead of any prover a request vouches for.
    #[arg(long)]
    pub provers: Option<PathBuf>,
    /// The least prover fee plus seat fee (DREGG base units) a request must escrow for the relay to
    /// carry its sessions.
    #[arg(long, default_value_t = 0, conflicts_with = "provers")]
    pub min_fees: u64,
    #[command(flatten)]
    pub limits: LimitArgs,
    /// Exit after this many sessions have been spliced and ended.
    #[arg(long)]
    pub sessions: Option<u64>,
}

/// Where a profile's relay keeps its secret and writes its registration.
fn dir(ctx: &Ctx) -> Res<PathBuf> {
    let d = profile::home().join(&ctx.name).join("relay");
    std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    Ok(d)
}

fn config(ctx: &Ctx, listen: SocketAddr, public: Option<SocketAddr>, wss: Option<WssArgs>, limits: &LimitArgs) -> Res<HostConfig> {
    let d = dir(ctx)?;
    Ok(HostConfig {
        webtransport: listen,
        public,
        secret: d.join("secret"),
        registration_out: Some(d.join("registration.hex")),
        wss,
        provers_listen: listen,
        limits: limits.limits(),
    })
}

fn chain_check(ctx: &Ctx, min_fees: u64, conflicts: Conflicts) -> Arc<dyn ClaimCheck> {
    Arc::new(RequestVouched { view: ctx.chain.clone() as Arc<dyn ChainView>, min_fees, conflicts })
}

fn started(h: &Host, ctx: &Ctx, out: &Out) {
    out.note(format!(
        "relay: registration {} (written to {}); give provers the address and this registration",
        h.registration,
        profile::home().join(&ctx.name).join("relay").join("registration.hex").display()
    ));
}

/// Start the relay `flags` asks for beside a daemon that serves `conflicts` itself.
pub fn beside(ctx: &Ctx, flags: &RelayFlags, conflicts: Conflicts, out: &Out) -> Res<Option<Host>> {
    let Some(listen) = flags.relay else { return Ok(None) };
    let cfg = config(ctx, listen, flags.relay_public, None, &flags.limits)?;
    let h = relay_host::start(cfg, chain_check(ctx, flags.relay_min_fees, conflicts), relay_host::stderr_log())?;
    started(&h, ctx, out);
    Ok(Some(h))
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let wss = a.wss_flags.args(a.wss, "--wss")?;
    let cfg = config(&ctx, a.listen, a.public, wss, &a.limits)?;
    let check: Arc<dyn ClaimCheck> = match &a.provers {
        Some(file) => {
            let provers = relay_host::read_provers(file)?;
            out.note(format!("relay: serves the {} provers {} lists, reading no chain", provers.len(), file.display()));
            Arc::new(Listed { provers })
        }
        None => chain_check(&ctx, a.min_fees, Conflicts::default()),
    };
    let h = relay_host::start(cfg, check, relay_host::stderr_log())?;
    started(&h, &ctx, out);
    h.wait(a.sessions)
}
