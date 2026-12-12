//! `pqtlsn-sol seat run` and `seat signer`: the notary daemon (`pqtlsn_cli::daemon`) and its signer
//! (`pqtlsn_cli::signer`), with sol-pqtlsn's release rule (`pqtlsn_sol_seat::chain::ChainSeat`)
//! and release key (`pqtlsn_sol_seat::release_key`).

use crate::attested_seat;
use crate::ctx::{Ctx, Global};
use crate::image;
use crate::out::{b58, Out};
use crate::profile::{self, Res};
use crate::seat_host::{keys_dir, prover_accounts, release_journal, Keys, Log, TxReleaser, Work};
use pqtlsn_cli::daemon::{self, Hooks};
use pqtlsn_crypto::hex;
use pqtlsn_mpc::release::{Admission, DeferredSeat, SeatHold, Verdict};
use pqtlsn_sol_seat::chain::{ChainSeat, ChainView};
use pqtlsn_sol_seat::release_key::ReleaseKey;
use pqtlsn_sol_wire::account::seat as st;
use pqtlsn_sol_wire::policy::SeatKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// How often a session looks for its request's commitment.
const POLL: Duration = Duration::from_millis(500);

#[derive(clap::Args)]
pub struct Args {
    /// The seat's name in the profile.
    pub name: String,
    /// An attested seat runs as one identity of a seat image (`<profile>/<index>`), which `seat
    /// supervise` starts: the image's description names it (`--image`), its index sets its port and
    /// its endpoint hint, and its sessions draw from the image's shared pool.
    #[arg(long, value_name = "PROFILE/INDEX", requires = "image")]
    pub identity: Option<image::Identity>,
    /// The image's description (`/etc/pqtlsn-sol/image.toml`), with `--identity`.
    #[arg(long, value_name = "IMAGE_TOML", requires = "identity")]
    pub image: Option<PathBuf>,
    /// A relay beside this seat (`pqtlsn-sol relay`): it carries tab seats' sessions, but not for
    /// a request that also lists this seat (cutting the tab's link would send the prover here).
    #[command(flatten)]
    pub relay: crate::cli::relay::RelayFlags,
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let s = ctx.profile.seats.get(&a.name).cloned().ok_or_else(|| missing(&ctx, &a.name))?;
    if s.attested.is_some() {
        if a.relay.relay.is_some() {
            return Err(format!("seats.{}: an attested seat runs in a seat image, which starts no relay; run `pqtlsn-sol relay` beside it", a.name));
        }
        let (Some(id), Some(image)) = (a.identity, a.image) else {
            return Err(format!(
                "seats.{}: an attested seat runs in a seat image, as an identity `seat supervise` starts (`--identity <profile>/<index> --image <image.toml>`)",
                a.name
            ));
        };
        return run_attested(g, ctx, &a.name, &id, &image, out);
    }
    if a.identity.is_some() {
        return Err(format!("seats.{}: --identity is an attested seat's, in a seat image", a.name));
    }
    let ctx = Arc::new(ctx);
    let name = a.name;
    if a.relay.relay.is_some() && s.serve.is_none() {
        return Err(format!("seats.{name} has no serve table: no seat runs here for a relay to stand beside"));
    }
    let serve = s.serve.clone().ok_or_else(|| format!("seats.{name} has no serve table: it is in this profile's address book, not run here"))?;
    let (seat, _) = ctx.seat(&name)?;
    let payer = Arc::new(ctx.keypair()?);
    let owner = payer.address();
    // The keys: in this process from the seat's directory, or in its signer.
    let (identity, release_key): (Arc<dyn pqtlsn_mpc::identity::Identity>, Arc<dyn ReleaseKey>) = match &serve.identity {
        None => {
            let dir = s.keys.as_ref().ok_or_else(|| format!("seats.{name}: no keys directory and no signer (serve.identity.signer_socket)"))?;
            let keys = Keys::read(dir)?;
            (Arc::new(keys.link_key()), Arc::new(keys.release_key()?))
        }
        Some(i) if i.seed_file.is_some() => {
            return Err(format!(
            "seats.{name}.serve.identity.seed_file: a seat's keys are in its keys directory (seats.{name}.keys); serve.identity names a signer only"
        ))
        }
        Some(i) => signer_keys(&name, i)?,
    };
    // The seat account, checked before anything is served: a mismatch is the operator's to fix
    // now, not every prover's to be refused by.
    check_account(&ctx, &name, &seat, &owner, &*release_key, &identity.public_key())?;
    let log = log_of(&serve)?;
    let mint_builder = (ctx.mint()?, ctx.builder()?);
    let releaser = Arc::new(TxReleaser::new(ctx.chain.clone(), payer.clone(), mint_builder.0, mint_builder.1, seat, log.clone()));
    // Each endorsed session's token and masked secret, kept beside the seat's keys (the keys
    // directory `seat create` made, also for a seat whose keys its signer holds).
    let dir = match &s.keys {
        Some(d) => profile::expand(d),
        None => {
            let d = keys_dir(&ctx.name, &name);
            pqtlsn_private_file::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
            d
        }
    };
    let journal = release_journal(&dir, &ctx.chain.base_program(), &seat)?;
    let view = ctx.chain.clone() as Arc<dyn ChainView>;
    let recovery = crate::seat_host::recovery(view.clone(), journal.clone(), releaser.clone(), POLL);
    let deferred = ChainSeat {
        kind: SeatKind::Daemon,
        view,
        poll: POLL,
        releaser,
        journal: Some(journal),
        owner,
        address: seat,
        fees: s.floors(),
        sessions: pqtlsn_sol_seat::chain::Sessions::default(),
        release_key,
        prover_accounts: prover_accounts(&name, &s)?,
    };
    let engines = serve.engines.as_ref().map_or(2, Vec::len);
    let servers = serve.servers.as_ref().map_or_else(|| "any server".to_string(), |v| v.join(", "));
    out.line(format!("serving on {} for {servers} ({engines} engines); releases post as {}", serve.listen, b58(&owner)));
    out.note(format!(
        "seat {} of profile \"{}\", link key pin {}",
        b58(&seat),
        ctx.name,
        hex(&pqtlsn_crypto::keccak::sha3_256(&identity.public_key()))
    ));
    if let Some(l) = profile::one_suite_floors_line(&s.one_suite_floors()) {
        out.note(format!("seats.{name}: {l}"));
    }
    let settler = {
        let (ctx, payer, open_lamports) = (ctx.clone(), payer.clone(), s.open_lamports);
        Box::new(move |log: daemon::Log| crate::seat_host::settle_loop(&ctx, &seat, &payer, open_lamports, &log)) as Work
    };
    let _relay = crate::cli::relay::beside(&ctx, &a.relay, crate::relay::Conflicts { seats: vec![seat], prover: None }, out)?;
    let hooks = Hooks {
        identity: Some(identity),
        deferred: Some(Arc::new(deferred)),
        background: vec![("settler".into(), settler), ("recovery".into(), recovery)],
        log: Some(log),
        ..Hooks::default()
    };
    daemon::run(&serve, hooks)
}

fn missing(ctx: &Ctx, name: &str) -> String {
    let known: Vec<&str> = ctx.profile.seats.keys().map(String::as_str).collect();
    format!(
        "profile \"{}\" has no seat \"{name}\" (it has: {}); `pqtlsn-sol seat create --name {name} --listen HOST:PORT` makes one",
        ctx.name,
        if known.is_empty() { "none".into() } else { known.join(", ") }
    )
}

/// The link key and the release key in the seat's signer (`seat signer`).
#[cfg(unix)]
fn signer_keys(name: &str, i: &daemon::Identity) -> Res<(Arc<dyn pqtlsn_mpc::identity::Identity>, Arc<dyn ReleaseKey>)> {
    let sock = i.signer_socket.as_ref().ok_or_else(|| format!("seats.{name}.serve.identity: a signer_socket"))?;
    let uid = i.signer_uid.unwrap_or_else(pqtlsn_mpc::signer::my_uid);
    let remote =
        Arc::new(pqtlsn_mpc::signer::RemoteSigner::connect(sock, uid).map_err(|e| {
            format!("the signer at {}: {e:?} (start it: `pqtlsn-sol seat signer {name} --socket {}`)", sock.display(), sock.display())
        })?);
    let release = pqtlsn_sol_seat::signer::RemoteReleaseKey::of(remote.clone())
        .map_err(|e| format!("the signer at {}: {e:?}", sock.display()))?
        .ok_or_else(|| {
            format!(
                "the signer at {} holds no release key: it is not `pqtlsn-sol seat signer` (a plain `pqtlsn notary signer` cannot sign releases)",
                sock.display()
            )
        })?;
    Ok((remote, Arc::new(release)))
}

#[cfg(not(unix))]
fn signer_keys(name: &str, _: &daemon::Identity) -> Res<(Arc<dyn pqtlsn_mpc::identity::Identity>, Arc<dyn ReleaseKey>)> {
    Err(format!("seats.{name}.serve.identity.signer_socket: a signer needs a Unix system"))
}

/// The seat account at `seat` is a live seat of the profile's program, owned by `owner`, pinning
/// release key `key` (its public key, at its height) and naming link key `link`.
fn check_account(ctx: &Ctx, name: &str, seat: &[u8; 32], owner: &[u8; 32], key: &dyn ReleaseKey, link: &[u8]) -> Res<()> {
    let d = ctx.chain.owned("seat", seat, &ctx.base())?;
    let Some(height) = st::height_of(&d) else {
        return Err(format!("{} (\"{name}\") is not a seat account", b58(seat)));
    };
    if height != key.height() {
        return Err(format!("seat {} has keys of height {height}, this seat's key has {}: these are not its keys", b58(seat), key.height()));
    }
    let pk = key.public_key();
    if d[st::OWNER..st::OWNER + 32] != owner[..] {
        return Err(format!(
            "seat {} is owned by {}, not by this profile's keypair {}: its releases and fees are its owner's",
            b58(seat),
            b58(d[st::OWNER..st::OWNER + 32].try_into().expect("32")),
            b58(owner)
        ));
    }
    if d[st::PK_SEED..st::PK_SEED + 40] != pk[..] {
        return Err(format!(
            "seat {} pins another release key than this seat's ({}): a rotation landed that these keys do not know; `pqtlsn-sol seat rotate {name}` finishes one this machine began",
            b58(seat),
            hex(&d[st::PK_SEED..st::PK_SEED + 40])
        ));
    }
    if d[st::LINK_KEY..st::LINK_KEY + 32] != pqtlsn_sol_seat::chain::link_key_hash(link)[..] {
        return Err(format!("seat {} names another link key than this seat's: no prover would run a session with it", b58(seat)));
    }
    let (slot, _) = ctx.chain.clock()?;
    let expiry = u64::from_le_bytes(d[st::EXPIRY..st::EXPIRY + 8].try_into().expect("8"));
    if slot > expiry {
        return Err(format!("seat {}'s key expired at slot {expiry} (now {slot}): `pqtlsn-sol seat rotate {name}` gives it a new one", b58(seat)));
    }
    Ok(())
}

/// The daemon's log sink as its configuration names it: stderr (`"-"`, the default) or a file.
fn log_of(cfg: &daemon::Config) -> Res<Log> {
    match cfg.log.as_deref() {
        None | Some("-") => Ok(Arc::new(|l: &str| eprintln!("{l}"))),
        Some(f) => {
            let file =
                std::sync::Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(f).map_err(|e| format!("serve.log {f}: {e}"))?);
            Ok(Arc::new(move |l: &str| {
                use std::io::Write;
                if let Ok(mut w) = file.lock() {
                    let _ = writeln!(w, "{l}");
                }
            }))
        }
    }
}

/// A seat in a trust domain, identity `id` of the image `image_file` describes: booted (keys, host
/// input, chain, registration), then served, its sessions admitted by its own daemon's caps and by
/// the image's shared pool.
fn run_attested(g: &Global, ctx: Ctx, name: &str, id: &image::Identity, image_file: &Path, out: &mut Out) -> Res<()> {
    let image = image::Image::load(image_file)?;
    if name != image::SEAT || id.profile != ctx.name || !image.runs(id) {
        return Err(format!("identity {id} of seat \"{name}\" of profile \"{}\": not an identity {} runs", ctx.name, image_file.display()));
    }
    let mut ctx = super::supervise::identity_ctx(g, id)?;
    let plan = attested_seat::Plan::of(&ctx.profile, name, None)?;
    if let Some(l) = ctx.profile.seats.get(name).and_then(|s| profile::one_suite_floors_line(&s.one_suite_floors())) {
        out.note(format!("seats.{name}: {l}"));
    }
    let open_lamports = ctx.profile.seats.get(name).map_or(crate::finish::SEAT_OPEN_LAMPORTS, |s| s.open_lamports);
    let pool = Arc::new(image::Pool::open(Path::new(image::POOL_DIR), &image)?);
    let log = log_of(&plan.serve)?;
    let (serve, fees, prover_accounts) = (plan.serve.clone(), plan.fees, plan.prover_accounts.clone());
    let mut seat = attested_seat::Seat::boot(plan, &ctx.profile, &log, id, &image.profiles())?;
    // From here every read and send is the seat's own view: the host's key in place, the pinned
    // roots. The profile file is not written.
    ctx.profile.rpc.clone_from(&seat.rpc);
    ctx.chain = seat.chain.clone();
    let deferred = seat.chain_seat(POLL, fees, prover_accounts);
    let clock = seat.clock.clone();
    let ctx = Arc::new(ctx);
    let (address, payer) = (seat.seat, seat.payer.clone());
    let settler: Work = Box::new(move |log: daemon::Log| crate::seat_host::settle_loop(&ctx, &address, &payer, open_lamports, &log));
    let mut background = vec![("settler".to_string(), settler), ("recovery".to_string(), seat.recovery(POLL))];
    if let Some(r) = seat.renewals() {
        background.push(("attestation".into(), r));
    }
    out.line(format!(
        "serving on {} for {} ({} engines); releases post as {}",
        serve.listen,
        serve.servers.as_ref().map_or_else(|| "any server".to_string(), |v| v.join(", ")),
        serve.engines.as_ref().map_or(2, Vec::len),
        b58(&seat.payer.address())
    ));
    let end = seat.end_with_the_key(log.clone());
    let hooks = Hooks {
        identity: Some(seat.identity.clone()),
        deferred: Some(Arc::new(deferred)),
        serving: Some(Arc::new(move || clock.ok())),
        on_admission: Some(Box::new(move |admission: &Arc<pqtlsn_mpc::daemon::Admission>| {
            admission.bound_by_pool(move |bytes, prepared| pool.take(bytes, prepared).map(|h| Box::new(h) as Box<dyn pqtlsn_mpc::daemon::PoolPlace>));
            end(admission);
        })),
        background,
        log: Some(log),
    };
    daemon::run(&serve, hooks)
}

/// What stands for an attested seat's rule in a check of its image (`seat supervise
/// --check-image`): it refuses everything (no seat is booted by a check).
pub(super) struct Unbooted;

impl DeferredSeat for Unbooted {
    fn admit(&self, _: &Admission<'_>) -> Result<(Box<dyn SeatHold>, Option<[u8; 32]>), pqtlsn_mpc::release::Refusal> {
        Err(Verdict { name: "NotBooted", why: "a check of an image serves nothing" }.into())
    }
    fn prepares_for(&self, _: &[u8; 32]) -> Option<bool> {
        Some(false)
    }
    fn verdicts(&self) -> &'static [Verdict] {
        &[]
    }
}

#[derive(clap::Args)]
pub struct SignerArgs {
    /// The seat's name in the profile (its keys directory holds the seeds).
    pub name: String,
    /// The Unix socket to serve on; its directory must be this user's and not group- or
    /// world-writable.
    #[arg(long)]
    pub socket: PathBuf,
    /// Another uid allowed to connect (this user always may), as many as needed.
    #[arg(long = "allow-uid")]
    pub allow_uids: Vec<u32>,
}

#[cfg(unix)]
pub fn signer(g: &Global, a: SignerArgs, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let s = ctx.profile.seats.get(&a.name).ok_or_else(|| missing(&ctx, &a.name))?;
    let dir = profile::expand(s.keys.as_ref().ok_or_else(|| format!("seats.{}: no keys directory: its keys are not on this machine", a.name))?);
    let keys = Keys::read(&dir)?;
    let release = keys.release_key()?;
    // The signer reads each request it endorses for itself, at finalized; checked now.
    ctx.chain.slot()?;
    let (left, pk) = (release.endorsements_left(), release.public_key());
    let view = ctx.chain.clone() as Arc<dyn ChainView>;
    let extension = Arc::new(pqtlsn_sol_seat::signer::JortsExtension::new(release, view));
    let servers = s.serve.as_ref().and_then(|c| c.servers.clone()).unwrap_or_default();
    let journal = dir.join(crate::seat_host::SIGNER_JOURNAL);
    let args = pqtlsn_cli::signer::SignerArgs {
        socket: &a.socket,
        seed_file: &dir.join(crate::seat_host::LINK_SEED),
        journal: Some(&journal),
        servers,
        allow_uids: &a.allow_uids,
    };
    let name = a.name.clone();
    let socket = a.socket.display().to_string();
    let json = out.json();
    pqtlsn_cli::signer::serve(&args, Some(extension), |pin, uids| {
        let line = format!(
            "signer for seat \"{name}\" on {socket} for uids {uids:?}: link key pin {}, release key {} ({} endorsed sessions left)",
            hex(pin),
            hex(&pk),
            super::count(u64::from(left))
        );
        if json {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    })
}

/// `seat signer` where there are no Unix sockets: refused before anything is read.
#[cfg(not(unix))]
pub fn signer(_: &Global, a: SignerArgs, _: &mut Out) -> Res<()> {
    Err(format!(
        "seat signer {}: the signer serves the seat's keys over a Unix socket and admits each caller by its uid (the kernel's peer \
         credentials), which this platform does not offer; run the seat with its keys in its directory (seats.{}.keys, no \
         serve.identity), or run the signer on Linux or macOS",
        a.name, a.name
    ))
}
