//! `pqtlsn-sol seat create`: the seat's two keys, its account and its profile entry in one step.

use crate::ctx::{Ctx, Global};
use crate::out::{b58, parse_dregg, Out};
use crate::profile::{self, Res};
use crate::seat_host::{keys_dir, Keys, LINK_SEED, RELEASE_SEED};
use pqtlsn_cli::daemon::{Config, EngineName};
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
    /// The least seat fee, in DREGG, it works for (a request paying less is refused at the hello).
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
    make(&mut ctx, &a.name, &a.listen, a.tcp, servers, engines, a.min_fee.unwrap_or(0), a.expiry_slots, out)
}

/// `seat create --name NAME --listen LISTEN [--servers ...]` with every other option at its
/// default: what `local up` makes its seat with.
pub fn create(ctx: &mut Ctx, name: &str, listen: &str, servers: Option<Vec<String>>, out: &mut Out) -> Res<()> {
    make(ctx, name, listen, None, servers, None, 0, 10_000_000, out)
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
    min_fee: u64,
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
    let pk = keys.release_public();
    let (_, link_hash, pin) = keys.link_forms();
    let genesis = crate::net::addr("genesis", &ctx.profile.genesis)?;
    let expiry = ctx.chain.slot()?.checked_add(expiry_slots).ok_or("--expiry-slots: too far")?;
    let ix = ctx.ix()?;
    let seat = ix.pdas.seat(&owner.address(), &genesis, &pk, expiry, &link_hash);
    let landed = ctx.chain.send("create_seat", &[ix.create_seat(owner.address(), &genesis, &pk, expiry, &link_hash)], &[&owner])?;
    out.note(landed.line());
    // The journal is made now, beside the seed, so the count printed is the key's own.
    let left = keys.release_key()?.releases_left();
    ctx.profile.seats.insert(
        name.to_string(),
        profile::Seat {
            account: Some(b58(&seat)),
            tcp: Some(tcp.clone()),
            keys: Some(dir.clone()),
            min_fee,
            serve: Some(Config {
                listen: listen.to_string(),
                identity: None,
                engines,
                servers,
                roots: None,
                max_sessions: None,
                memory_budget_mb: None,
                deadlines_s: None,
                limits: None,
                roster_file: None,
                log: None,
            }),
            ..profile::Seat::default()
        },
    );
    ctx.save()?;
    out.line(format!("keys {}/{{{LINK_SEED},{RELEASE_SEED}}} (0600)", dir.display()));
    out.line(format!(
        "seat {} created (release key {} releases left, link key pin {}); added to profile \"{}\" as \"{name}\", reached at {tcp}",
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
    out.set("releases_left", left);
    out.set("expiry_slot", expiry);
    out.set("tcp", tcp);
    out.set("tx", landed.json());
    Ok(())
}
