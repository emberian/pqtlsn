//! `pqtlsn-sol seat create`: the seat's two keys, its account and its profile entry in one step.

use crate::ctx::{Ctx, Global};
use crate::out::{b58, parse_dregg, Out};
use crate::profile::{self, Res};
use crate::seat_host::{keys_dir, Keys, LINK_SEED, RELEASE_SEED};
use pqtlsn_cli::daemon::{Config, EngineName, Limits, PerProver, PreparedLimits};
use pqtlsn_cli::notarize::EngineChoice;
use pqtlsn_crypto::hex;

/// The daemon configuration's name of an engine.
const fn engine_name(e: EngineChoice) -> EngineName {
    match e {
        EngineChoice::Authenticated => EngineName::Authenticated,
        EngineChoice::Asymmetric => EngineName::Asymmetric,
        EngineChoice::Resumption => EngineName::Resumption,
    }
}

#[derive(clap::Args)]
pub struct Args {
    /// The seat's name in the profile (lowercase letters, digits, -).
    #[arg(long)]
    pub name: String,
    /// `host:port` the seat's daemon listens on (`seat run`).
    #[arg(long)]
    pub listen: String,
    /// `host:port` provers reach it at, written to the profile (default: the listen address,
    /// 127.0.0.1 for an unspecified host).
    #[arg(long)]
    pub tcp: Option<String>,
    /// A server name it notarizes (repeat for several; default: any).
    #[arg(long = "server")]
    pub servers: Vec<String>,
    /// An engine it serves (repeat for several; default: asymmetric and authenticated; a
    /// chain-ordered session never resumes, so resumption serves relayed sessions only).
    #[arg(long = "engine", value_enum)]
    pub engines: Vec<EngineChoice>,
    /// The least seat fee, in DREGG, it works for (a request paying less is refused at the hello;
    /// default the stock 67, with the stock floors under the check and per KiB of template beside
    /// it in the entry's defaults).
    #[arg(long, value_parser = parse_dregg)]
    pub min_fee: Option<u64>,
    /// The release key's lifetime in slots from now (10,000,000 is about 46 days; `seat rotate`
    /// renews it).
    #[arg(long, default_value_t = 10_000_000)]
    pub expiry_slots: u64,
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let mut ctx = Ctx::load(g)?;
    let engines = (!a.engines.is_empty()).then(|| a.engines.into_iter().map(engine_name).collect());
    let servers = (!a.servers.is_empty()).then_some(a.servers);
    make(&mut ctx, &a.name, &a.listen, a.tcp, servers, engines, a.min_fee, a.expiry_slots, out)
}

/// `seat create --name NAME --listen LISTEN [--servers ...]` with every other option at its
/// default: what `local up` makes its seat with.
pub fn create(ctx: &mut Ctx, name: &str, listen: &str, servers: Option<Vec<String>>, out: &mut Out) -> Res<()> {
    make(ctx, name, listen, None, servers, None, None, 10_000_000, out)
}

/// Leading zero bits of the hello puzzle a stock seat asks: about a quarter of a second of a
/// prover's CPU (`docs/RUNNING_A_SEAT.md`), once per session against a session of 14 to 24 s, and
/// what makes a fresh submitter key cost something, since the failure budget binds one key.
pub const STOCK_PUZZLE_BITS: u8 = 18;
/// Sessions of one submitter key a stock seat lets end without its release in
/// [`STOCK_FAILURE_WINDOW_S`] before it refuses the key's hellos: a session that endorsed and was
/// never committed, or broke off, is one (losing a race to another commitment is not). An honest
/// key fails when its server misbehaves under the response check, or its commitment cannot land in
/// time; eight an hour is above that, and below what a sitter spends leaves at.
pub const STOCK_FAILURES: u32 = 8;
/// The window [`STOCK_FAILURES`] counts in (seconds).
pub const STOCK_FAILURE_WINDOW_S: u64 = 3_600;

/// The daemon configuration `seat create` writes: listening on `listen`, serving `engines` and
/// `servers` (`None`: the defaults), with the hello puzzle and a per-key failure budget on
/// ([`STOCK_PUZZLE_BITS`], [`STOCK_FAILURES`]), so a stock seat bounds what provers that never
/// commit cost it (each such session spends one of its key's endorsements); and prepared sessions
/// held for the provers the seat lists (`prover_accounts` in its entry), at the daemon's defaults
/// (one at a time, for ten minutes), for no other key.
#[must_use]
pub fn stock_serve(listen: &str, engines: Option<Vec<EngineName>>, servers: Option<Vec<String>>) -> Config {
    Config {
        listen: listen.to_string(),
        identity: None,
        engines,
        servers,
        roots: None,
        max_sessions: None,
        memory_budget_mb: None,
        deadlines_s: None,
        limits: Some(Limits {
            puzzle_bits: Some(STOCK_PUZZLE_BITS),
            per_prover: Some(PerProver { sessions: None, failures: Some(STOCK_FAILURES), window_s: Some(STOCK_FAILURE_WINDOW_S) }),
            prepared: Some(PreparedLimits::default()),
            ..Limits::default()
        }),
        roster_file: None,
        log: None,
    }
}

/// The address provers reach a daemon listening on `listen` at: the same, with an unspecified
/// host (`0.0.0.0`, `[::]`) as this machine's loopback.
fn reach(listen: &str) -> Res<String> {
    let at: std::net::SocketAddr = listen.parse().map_err(|_| format!("--listen {listen}: a host:port (an IP address and a port)"))?;
    Ok(if at.ip().is_unspecified() { format!("127.0.0.1:{}", at.port()) } else { at.to_string() })
}

#[allow(clippy::too_many_arguments)]
fn make(
    ctx: &mut Ctx,
    name: &str,
    listen: &str,
    tcp: Option<String>,
    servers: Option<Vec<String>>,
    engines: Option<Vec<EngineName>>,
    min_fee: Option<u64>,
    expiry_slots: u64,
    out: &mut Out,
) -> Res<()> {
    super::check_name(name)?;
    if ctx.profile.seats.contains_key(name) {
        return Err(format!("profile \"{}\" has a seat \"{name}\" already ({}): choose another name", ctx.name, ctx.path.display()));
    }
    let tcp = match tcp {
        Some(t) => t,
        None => reach(listen)?,
    };
    if servers.as_ref().is_some_and(Vec::is_empty) || engines.as_ref().is_some_and(Vec::is_empty) {
        return Err("--servers and --engines name at least one each, or are left out".into());
    }
    let owner = ctx.keypair()?;
    let dir = keys_dir(&ctx.name, name);
    // The seeds: new, or both left by an attempt whose account never landed (no profile entry
    // names them, and the program refuses a second seat of one release key).
    // The directory is the seat's alone: its seeds, and the release key's journal beside them.
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (link, release) = (dir.join(LINK_SEED), dir.join(RELEASE_SEED));
    let reused = link.exists() && release.exists();
    if reused {
        out.note(format!("keys {}: left by an earlier attempt, used", dir.display()));
    } else {
        if link.exists() || release.exists() {
            return Err(format!("{}: holds one seed of two; a seed is never overwritten: move the directory away to start again", dir.display()));
        }
        crate::keys::new_seed(&link)?;
        crate::keys::new_seed(&release)?;
    }
    let keys = Keys::read(&dir)?;
    let pk = keys.release_public()?;
    let (_, link_hash, pin) = keys.link_forms();
    let genesis = crate::net::addr("genesis", &ctx.profile.genesis)?;
    let expiry = ctx.chain.slot()?.checked_add(expiry_slots).ok_or("--expiry-slots: too far")?;
    let ix = ctx.ix()?;
    let height = pqtlsn_sol_wire::jorts::SEAT_HEIGHT as u8;
    let seat = ix.pdas.seat(&owner.address(), &genesis, &pk, height, expiry, &link_hash);
    let landed = ctx.chain.send("create_seat", &[ix.create_seat(owner.address(), &genesis, &pk, height, expiry, &link_hash)], &[&owner])?;
    out.note(landed.line());
    // The journal is made now, beside the seed, so the count printed is the key's own.
    let left = keys.release_key()?.endorsements_left();
    ctx.profile.seats.insert(
        name.to_string(),
        profile::Seat {
            account: Some(b58(&seat)),
            tcp: Some(tcp.clone()),
            keys: Some(dir.clone()),
            min_fee: min_fee.unwrap_or(profile::Seat::default().min_fee),
            serve: Some(stock_serve(listen, engines, servers)),
            ..profile::Seat::default()
        },
    );
    ctx.save()?;
    out.line(format!("keys {}/{{{LINK_SEED},{RELEASE_SEED}}} (0600)", dir.display()));
    out.line(format!(
        "seat {} created (release key {} endorsed sessions left, link key pin {}); added to profile \"{}\" as \"{name}\", reached at {tcp}",
        b58(&seat),
        super::count(u64::from(left)),
        hex(&pin),
        ctx.name
    ));
    out.set("seat", b58(&seat));
    out.set("name", name);
    out.set("profile", ctx.name.clone());
    out.set("keys", dir.display().to_string());
    out.set("pin", hex(&pin));
    out.set("endorsements_left", left);
    out.set("expiry_slot", expiry);
    out.set("tcp", tcp);
    out.set("tx", landed.json());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fix 7 (lifecycle 2.7 row 5): a stock seat's daemon, as `seat run` builds it from the
    /// configuration `seat create` writes, asks the hello puzzle and keeps a failure budget per
    /// submitter key: a key whose sessions end without the seat's release that often is refused,
    /// another key is not, and the budget's failures leave the window.
    #[test]
    fn a_stock_seat_asks_a_puzzle_and_keeps_a_failure_budget() {
        use pqtlsn_mpc::remote::ProverLedger;
        let hooks = pqtlsn_cli::daemon::Hooks {
            identity: Some(std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[1; 32]))),
            deferred: Some(pqtlsn_mpc::release::Ledger::new(std::time::Duration::from_secs(1)).seat()),
            ..pqtlsn_cli::daemon::Hooks::default()
        };
        let built = pqtlsn_cli::daemon::check(&stock_serve("127.0.0.1:0", None, None), &hooks, None).unwrap();
        assert_eq!(built.limits.puzzle_bits, STOCK_PUZZLE_BITS);
        let (budget, _) = built.limits.per_prover.expect("a per-key budget");
        assert_eq!((budget.failures, budget.window), (STOCK_FAILURES, std::time::Duration::from_secs(STOCK_FAILURE_WINDOW_S)));
        let ledger = ProverLedger::default();
        let t0 = std::time::Instant::now();
        for i in 0..STOCK_FAILURES {
            let at = t0 + std::time::Duration::from_secs(u64::from(i));
            ledger.admit([1; 32], &budget, at).expect("within the budget");
            ledger.finish([1; 32], at, false);
        }
        let next = t0 + std::time::Duration::from_secs(60);
        assert_eq!(ledger.admit([1; 32], &budget, next), Err(&b"prover over its failure budget"[..]));
        assert!(ledger.admit([2; 32], &budget, next).is_ok(), "another key");
        assert!(ledger.admit([1; 32], &budget, t0 + budget.window + std::time::Duration::from_secs(1)).is_ok(), "the failures left the window");
        // Prepared sessions at the daemon's defaults, for listed keys only (no puzzle of their own).
        let p = built.limits.prepared.expect("prepared sessions held");
        assert_eq!(
            (p.per_key, p.max, p.ttl.as_secs(), p.puzzle_bits),
            (pqtlsn_cli::daemon::PREPARED_PER_KEY, pqtlsn_cli::daemon::PREPARED_MAX, pqtlsn_cli::daemon::PREPARED_TTL_S, 0)
        );
    }
}
