//! `pqtlsn-sol seat run` and `seat signer`: the notary daemon (`pqtlsn_cli::daemon`) and its signer
//! (`pqtlsn_cli::signer`), with sol-pqtlsn's release rule (`pqtlsn_sol_seat::chain::ChainSeat`)
//! and release key (`pqtlsn_sol_seat::release_key`).

use crate::attested_seat;
use crate::ctx::{Ctx, Global};
use crate::out::{b58, Out};
use crate::profile::{self, Res};
use crate::seat_host::{prover_accounts, Keys, Log, TxReleaser, Work, LINK_SEED, SIGNER_JOURNAL};
use pqtlsn_cli::daemon::{self, Hooks};
use pqtlsn_crypto::hex;
use pqtlsn_mpc::release::{Admission, DeferredSeat, SeatHold, Verdict};
use pqtlsn_sol_seat::chain::{ChainSeat, ChainView};
use pqtlsn_sol_seat::release_key::ReleaseKey;
use pqtlsn_sol_wire::account::seat as st;
use pqtlsn_sol_wire::policy::SeatKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// How often a session looks for its request's commitment.
const POLL: Duration = Duration::from_millis(500);

#[derive(clap::Args)]
pub struct Args {
    /// The seat's name in the profile.
    pub name: String,
    /// Start nothing: read this attested seat's entry and its daemon configuration as the image's
    /// boot would, the files they name under this staged root filesystem, and print what the image
    /// pins (`seat/image/build.sh` runs it on every image it builds).
    #[arg(long, value_name = "ROOTFS")]
    pub check_image: Option<PathBuf>,
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let s = ctx.profile.seats.get(&a.name).cloned().ok_or_else(|| missing(&ctx, &a.name))?;
    if let Some(root) = &a.check_image {
        return check_image(&ctx, &a.name, root, out);
    }
    if s.attested.is_some() {
        return run_attested(ctx, &a.name, out);
    }
    let ctx = Arc::new(ctx);
    let name = a.name;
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
    check_account(&ctx, &name, &seat, &owner, &release_key.public_key(), &identity.public_key())?;
    let log = log_of(&serve)?;
    let mint_builder = (ctx.mint()?, ctx.builder()?);
    let releaser = Arc::new(TxReleaser::new(ctx.chain.clone(), payer.clone(), mint_builder.0, mint_builder.1, seat, log.clone()));
    let deferred = ChainSeat {
        kind: SeatKind::Daemon,
        view: ctx.chain.clone() as Arc<dyn ChainView>,
        poll: POLL,
        timeout: Duration::from_secs(s.chain_timeout_s),
        releaser,
        owner,
        min_seat_fee: s.min_fee,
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
    let settler = {
        let (ctx, payer) = (ctx.clone(), payer.clone());
        Box::new(move |log: daemon::Log| crate::seat_host::settle_loop(&ctx, &seat, &payer, &log)) as Work
    };
    let hooks = Hooks {
        identity: Some(identity),
        deferred: Some(Arc::new(deferred)),
        background: vec![("settler".into(), settler)],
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
/// release key `pk` and naming link key `link`.
fn check_account(ctx: &Ctx, name: &str, seat: &[u8; 32], owner: &[u8; 32], pk: &[u8; 40], link: &[u8]) -> Res<()> {
    let d = ctx.chain.owned("seat", seat, &ctx.base())?;
    if d.get(..8) == Some(&st::CLOSED_MAGIC[..]) {
        return Err(format!("seat {} (\"{name}\") is closed", b58(seat)));
    }
    if d.len() != st::LEN || d[..8] != st::MAGIC {
        return Err(format!("{} (\"{name}\") is not a seat account", b58(seat)));
    }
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

/// A seat in a trust domain: booted (keys, host input, chain, registration), then served.
fn run_attested(mut ctx: Ctx, name: &str, out: &mut Out) -> Res<()> {
    let plan = attested_seat::Plan::of(&ctx.profile, name, None)?;
    let log = log_of(&plan.serve)?;
    let (serve, min_fee, prover_accounts, timeout) = (plan.serve.clone(), plan.min_fee, plan.prover_accounts.clone(), plan.chain_timeout);
    let mut seat = attested_seat::Seat::boot(plan, &ctx.profile, &log)?;
    // From here every read and send is the seat's own view: the host's key in place, the pinned
    // roots. The profile file is not written.
    ctx.profile.rpc.clone_from(&seat.rpc);
    ctx.chain = seat.chain.clone();
    let deferred = seat.chain_seat(POLL, timeout, min_fee, prover_accounts);
    let clock = seat.clock.clone();
    let ctx = Arc::new(ctx);
    let (address, payer) = (seat.seat, seat.payer.clone());
    let settler: Work = Box::new(move |log: daemon::Log| crate::seat_host::settle_loop(&ctx, &address, &payer, &log));
    let mut background = vec![("settler".to_string(), settler)];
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
    let hooks = Hooks {
        identity: Some(seat.identity.clone()),
        deferred: Some(Arc::new(deferred)),
        serving: Some(Arc::new(move || clock.ok())),
        on_admission: Some(Box::new(seat.end_with_the_key(log.clone()))),
        background,
        log: Some(log),
    };
    daemon::run(&serve, hooks)
}

/// What stands for an attested seat's rule in a check of its image: it refuses everything (no
/// seat is booted by a check).
struct Unbooted;

impl DeferredSeat for Unbooted {
    fn admit(&self, _: &Admission<'_>) -> Result<(Box<dyn SeatHold>, Option<[u8; 32]>), Verdict> {
        Err(Verdict { name: "NotBooted", why: "a check of an image serves nothing" })
    }
    fn prepares_for(&self, _: &[u8; 32]) -> Option<bool> {
        Some(false)
    }
    fn verdicts(&self) -> &'static [Verdict] {
        &[]
    }
}

/// `seat run NAME --check-image ROOTFS`: the boot's whole reading of the seat's entry and its
/// daemon configuration, files under `root`, nothing made or started.
fn check_image(ctx: &Ctx, name: &str, root: &std::path::Path, out: &mut Out) -> Res<()> {
    let plan = attested_seat::Plan::of(&ctx.profile, name, Some(root))?;
    let hooks = Hooks {
        // No key is made: this one stands where the seat's would and signs nothing.
        identity: Some(Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[0; 32]))),
        deferred: Some(Arc::new(Unbooted)),
        ..Hooks::default()
    };
    daemon::check(&plan.serve, &hooks, Some(root)).map_err(|e| format!("seats.{name}.serve: {e}"))?;
    // One JSON object, the same for the same image (build.sh records it in inputs.txt).
    let fields: serde_json::Map<String, serde_json::Value> = plan.chain_view_fields().into_iter().map(|(k, v)| (k.to_string(), v.into())).collect();
    out.line(serde_json::Value::Object(fields.clone()).to_string());
    for (k, v) in fields {
        out.set(&k, v);
    }
    Ok(())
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

pub fn signer(g: &Global, a: SignerArgs, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let s = ctx.profile.seats.get(&a.name).ok_or_else(|| missing(&ctx, &a.name))?;
    let dir = profile::expand(s.keys.as_ref().ok_or_else(|| format!("seats.{}: no keys directory: its keys are not on this machine", a.name))?);
    let keys = Keys::read(&dir)?;
    let release = keys.release_key()?;
    // The signer reads each commitment itself, at the profile's commitment; checked now.
    ctx.chain.slot()?;
    let (left, pk) = (release.releases_left(), release.public_key());
    let view = ctx.chain.clone() as Arc<dyn ChainView>;
    let extension = Arc::new(pqtlsn_sol_seat::signer::JortsExtension::new(release, view));
    let servers = s.serve.as_ref().and_then(|c| c.servers.clone()).unwrap_or_default();
    let journal = dir.join(SIGNER_JOURNAL);
    let args = pqtlsn_cli::signer::SignerArgs {
        socket: &a.socket,
        seed_file: &dir.join(LINK_SEED),
        journal: Some(&journal),
        servers,
        allow_uids: &a.allow_uids,
    };
    let name = a.name.clone();
    let socket = a.socket.display().to_string();
    let json = out.json();
    pqtlsn_cli::signer::serve(&args, Some(extension), |pin, uids| {
        let line = format!(
            "signer for seat \"{name}\" on {socket} for uids {uids:?}: link key pin {}, release key {} ({} releases left)",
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Review A2: what `seat/image/build.sh` asks of the binary it puts into an image
    /// (`seat run attested --check-image ROOTFS`) is the seat's whole reading of the image's
    /// profiles file, so no image is built whose seat would stop at it after boot. Every deployment
    /// in the tree passes it (one without a program yet is refused for that alone), and a file the
    /// boot would refuse is refused by the check.
    #[test]
    fn every_deployment_passes_the_seats_own_reading_of_its_image() {
        let deployments = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../seat/image/deployments"));
        let scratch = std::env::temp_dir().join(format!("pqtlsn-image-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        let mut seen = 0;
        for d in std::fs::read_dir(deployments).unwrap().map(|d| d.unwrap().path()).filter(|d| d.is_dir()) {
            // The staged root, as build.sh lays it out.
            let stage = scratch.join(d.file_name().unwrap());
            let etc = stage.join("etc/pqtlsn-sol");
            std::fs::create_dir_all(etc.join("rpc-roots")).unwrap();
            for r in std::fs::read_dir(d.join("rpc-roots")).unwrap().map(|r| r.unwrap().path()) {
                std::fs::copy(&r, etc.join("rpc-roots").join(r.file_name().unwrap())).unwrap();
            }
            let text = std::fs::read_to_string(d.join("profiles.toml")).unwrap();
            let file = etc.join("profiles.toml");
            std::fs::write(&file, &text).unwrap();
            let g = Global { profiles: Some(file.clone()), profile: None, ..Global::default() };
            let ctx = match Ctx::load(&g) {
                Ok(c) => c,
                Err(e) if text.contains("base = \"\"") => {
                    assert!(e.contains("programs.base"), "{}: {e}", d.display());
                    continue;
                }
                Err(e) => panic!("{}: {e}", d.display()),
            };
            check_image(&ctx, "attested", &stage, &mut Out::new(true)).unwrap_or_else(|e| panic!("{}: {e}", d.display()));
            seen += 1;
            // The same profile with a part the boot reads gone wrong.
            let wrong = |edit: &dyn Fn(&mut crate::profile::Seat)| {
                let mut c = Ctx::load(&g).unwrap();
                edit(c.profile.seats.get_mut("attested").unwrap());
                check_image(&c, "attested", &stage, &mut Out::new(true)).expect_err("refused")
            };
            assert!(wrong(&|s| s.serve.as_mut().unwrap().engines = Some(vec![])).contains("engines"));
            assert!(wrong(
                &|s| s.serve.as_mut().unwrap().roots = Some(pqtlsn_cli::daemon::RootsConfig::Files(vec!["/etc/pqtlsn-sol/none.der".into()]))
            )
            .contains("none.der"));
            assert!(wrong(&|s| s.serve.as_mut().unwrap().log = Some("/var/log/seat.log".into())).contains("no disk"));
            assert!(wrong(&|s| s.attested.as_mut().unwrap().rpc_roots = vec!["/etc/pqtlsn-sol/rpc-roots/none.der".into()]).contains("none.der"));
            assert!(wrong(&|s| s.keys = Some("/k".into())).contains("makes its keys at boot"));
            // A key mistyped in the file is refused when it is read, never taken as a default.
            std::fs::write(&file, text.replace("puzzle_bits = 18", "puzzle_bits = \"eighteen\"")).unwrap();
            let e = Ctx::load(&g).err().expect("refused");
            assert!(e.contains("puzzle_bits"), "{}: {e}", d.display());
            std::fs::write(&file, text.replace("expiry_slots", "expiry_slot")).unwrap();
            assert!(Ctx::load(&g).err().expect("refused").contains("expiry_slot"), "{}", d.display());
        }
        assert!(seen >= 2, "the devnet deployments");
        std::fs::remove_dir_all(&scratch).unwrap();
    }
}
