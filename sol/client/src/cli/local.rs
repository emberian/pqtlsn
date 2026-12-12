//! `pqtlsn-sol local up|down`: a validator on this machine with every program deployed, a funded
//! payer, a seat serving, and the profile `local` that names them all.

use crate::ctx::{Ctx, Global};
use crate::out::{b58, Out};
use crate::profile::{self, ClusterName, Profiles, Res};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Start a validator with sol-pqtlsn and its applications deployed, fund a payer with SOL and
    /// DREGG, create and start a seat, and write the profile (`local` unless --profile).
    Up(Box<UpArgs>),
    /// Stop what `local up` started (by its PID files) and keep the ledger.
    Down,
}

#[derive(clap::Args)]
pub struct UpArgs {
    /// The `solana-test-validator` to run (Agave 4.5 or later takes v1 transactions, which the
    /// watchtower's requests need).
    #[arg(long, default_value = "solana-test-validator", env = "PQTLSN_SOL_VALIDATOR")]
    pub validator: PathBuf,
    /// The directory holding the programs (`<name>.so` and `<name>-keypair.json`, as
    /// `cargo-build-sbf` writes them). Default: `../deploy` beside this binary, which is
    /// `sol/target/deploy` for a source build.
    #[arg(long)]
    pub programs: Option<PathBuf>,
    /// The validator's RPC port; its other ports follow from it (faucet +1001, gossip +2, the
    /// dynamic range +100 to +400).
    #[arg(long, default_value_t = 18899)]
    pub rpc_port: u16,
    /// The seat to create and start (its name in the profile).
    #[arg(long, default_value = "mine")]
    pub seat: String,
    /// Where the seat listens.
    #[arg(long, default_value = "127.0.0.1:47910")]
    pub seat_listen: String,
    /// Server names the seat serves (repeat; default: api.kraken.com, api.npmjs.org, crates.io).
    #[arg(long = "server")]
    pub servers: Vec<String>,
    /// Start no seat.
    #[arg(long)]
    pub no_seat: bool,
    /// Where the DREGG-shaped mint is placed (default: mainnet's address, which the default build
    /// of the program pins). A build with another `SOL_PQTLSN_DREGG_MINT` (the attest-test-root
    /// build, which refuses mainnet's) names its mint here.
    #[arg(long)]
    pub mint: Option<String>,
    /// A base program build to load in place of the programs directory's, at the id `--base-id`
    /// names: a build with no keypair (the `attest-test-root` build, which runs only at
    /// `TEST_ROOT_PROGRAM`). The applications that pin the base program must pin this id.
    #[arg(long, requires = "base_id")]
    pub base_so: Option<PathBuf>,
    /// The id (base58) the `--base-so` build is loaded at.
    #[arg(long, requires = "base_so")]
    pub base_id: Option<String>,
    /// An owner (base58) given an associated DREGG account with 1,000,000 DREGG, as the payer is
    /// (repeat for several: a consumer program's PDA that pays its requests' fees, say).
    #[arg(long = "dregg-for")]
    pub dregg_for: Vec<String>,
    /// Start the ledger at this slot (`solana-test-validator --warp-slot`): a second validator
    /// standing in for the first must be ahead of every slot a seat already read from it, since a
    /// seat takes no account from a chain behind what it has seen.
    #[arg(long)]
    pub warp_slot: Option<u64>,
}

/// DREGG minted to the payer, base units (1,000,000 DREGG).
const PAYER_DREGG: u64 = 1_000_000_000_000;
/// SOL airdropped to the payer, lamports.
const PAYER_SOL: u64 = 100_000_000_000;

/// The applications `local up` deploys beside the base program: (profile key, file stem). Each pins
/// the base program at build (`pqtlsn_sol_wire::deployment::BASE_PROGRAM`, from
/// `SOL_PQTLSN_BASE_PROGRAM`), so each must have been built for this one.
const APPS: [(&str, &str); 5] = [
    ("escrow", "pqtlsn_escrow"),
    ("feeds", "pqtlsn_feeds"),
    ("lockfile", "pqtlsn_lockfile_attestation"),
    ("sentry", "pqtlsn_registry_sentry"),
    ("consumer", "pqtlsn_sol_consumer"),
];

/// How to build the applications for the base program `base` (from `sol/`).
fn build_line(base: &[u8; 32]) -> String {
    format!(
        "cd sol && for c in escrow feeds/program sentry lockfile consumer; do (cd $c && SOL_PQTLSN_BASE_PROGRAM={} cargo-build-sbf --arch v3 -- --ignore-rust-version); done",
        b58(base)
    )
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    if !cfg!(unix) {
        // It runs solana-test-validator, which Agave builds for Linux and macOS only, and stops what
        // it started by signal, telling its processes by their command lines.
        return Err("`pqtlsn-sol local` runs solana-test-validator, which runs on Linux and macOS only (on Windows, run it under WSL)".into());
    }
    match c {
        Cmd::Up(a) => up(g, &a, out),
        Cmd::Down => down(g, out),
    }
}

fn programs_dir(a: &UpArgs) -> Res<PathBuf> {
    if let Some(d) = &a.programs {
        return Ok(d.clone());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let d = exe.parent().and_then(Path::parent).map(|p| p.join("deploy")).ok_or("no directory beside this binary")?;
    if a.base_so.is_some() || d.join("pqtlsn_sol_program.so").exists() {
        Ok(d)
    } else {
        Err(format!(
            "no programs in {}: build them (cd sol/program && cargo-build-sbf --arch v3, and the applications likewise) or name the directory with --programs",
            d.display()
        ))
    }
}

/// The address of `<dir>/<stem>-keypair.json`.
fn program_id(dir: &Path, stem: &str) -> Res<[u8; 32]> {
    Ok(crate::keys::keypair(&dir.join(format!("{stem}-keypair.json")))?.address())
}

/// Whether the program at `so` was built for `base`: the id is a compile-time constant, which SBF
/// code holds either as 32 contiguous bytes or as `lddw` immediates (eight 4-byte halves, apart),
/// so every 4-byte quarter of it must appear. Another base's build fails this but for a 2^-32
/// coincidence per quarter.
fn built_for(so: &Path, base: &[u8; 32]) -> Res<bool> {
    let b = std::fs::read(so).map_err(|e| format!("{}: {e}", so.display()))?;
    Ok(base.chunks(4).all(|q| b.windows(4).any(|w| w == q)))
}

/// An account file for `solana-test-validator --account`.
fn account_file(dir: &Path, name: &str, address: &[u8; 32], owner: &[u8; 32], data: &[u8]) -> Res<PathBuf> {
    let j = serde_json::json!({
        "pubkey": b58(address),
        "account": {
            "lamports": 10_000_000u64,
            "data": [pqtlsn_crypto::base64(data), "base64"],
            "owner": b58(owner),
            "executable": false,
            "rentEpoch": 0,
            "space": data.len(),
        }
    });
    let p = dir.join(name);
    std::fs::write(&p, j.to_string()).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(p)
}

/// `cmd` started in its own process group with stdin closed and its output in `log`; its PID
/// written to `pid_file` with `mark`, a part of its command line only it has (so a PID the system
/// reused for another process is never taken for it). It outlives this process; `exited` says
/// whether it has ended meanwhile. If the PID file cannot be written the child is stopped: a
/// process nothing names could not be stopped later.
fn spawn(cmd: &mut std::process::Command, log: &Path, pid_file: &Path, mark: &str) -> Res<std::process::Child> {
    let f = std::fs::File::create(log).map_err(|e| format!("{}: {e}", log.display()))?;
    let f2 = f.try_clone().map_err(|e| e.to_string())?;
    cmd.stdin(std::process::Stdio::null()).stdout(f).stderr(f2);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(cmd, 0);
    let mut child = cmd.spawn().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if let Err(e) = std::fs::write(pid_file, format!("{}\n{mark}\n", child.id())) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("{}: {e} (the process it would name was stopped)", pid_file.display()));
    }
    Ok(child)
}

/// Whether a child this process started has ended.
fn exited(child: &mut std::process::Child) -> bool {
    !matches!(child.try_wait(), Ok(None))
}

/// The process `pid_file` names, if it is running and is still the one [`spawn`] started: its
/// command line (`ps`) carries the file's mark.
#[cfg(unix)]
fn ours(pid_file: &Path) -> Option<rustix::process::Pid> {
    let text = std::fs::read_to_string(pid_file).ok()?;
    let mut lines = text.lines();
    let n: i32 = lines.next()?.trim().parse().ok()?;
    let mark = lines.next().filter(|m| !m.is_empty())?;
    let pid = rustix::process::Pid::from_raw(n)?;
    rustix::process::test_kill_process(pid).ok()?;
    let ps = std::process::Command::new("ps").args(["-ww", "-o", "command=", "-p", &n.to_string()]).output().ok()?;
    String::from_utf8_lossy(&ps.stdout).contains(mark).then_some(pid)
}
/// Never reached: [`run`] refuses `local` off Unix.
#[cfg(not(unix))]
fn ours(_: &Path) -> Option<u32> {
    None
}

/// The last lines of `log`, for an error.
fn tail(log: &Path) -> String {
    let t = std::fs::read_to_string(log).unwrap_or_default();
    let lines: Vec<&str> = t.lines().collect();
    lines[lines.len().saturating_sub(8)..].join("\n")
}

fn up(g: &Global, a: &UpArgs, out: &mut Out) -> Res<()> {
    let name = g.profile.clone().unwrap_or_else(|| "local".into());
    let dir = profile::home().join(&name);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let validator_pid = dir.join("validator.pid");
    if ours(&validator_pid).is_some() {
        return Err(format!(
            "profile \"{name}\": a validator `local up` started is running ({}): `pqtlsn-sol local down` first",
            validator_pid.display()
        ));
    }
    let programs = programs_dir(a)?;
    let (base, base_so) = match (&a.base_id, &a.base_so) {
        (Some(id), Some(so)) => (crate::net::addr("--base-id", id)?, so.clone()),
        _ => (program_id(&programs, "pqtlsn_sol_program")?, programs.join("pqtlsn_sol_program.so")),
    };
    let dregg_for = a.dregg_for.iter().map(|o| crate::net::addr("--dregg-for", o)).collect::<Res<Vec<_>>>()?;

    // The payer, made once and kept across runs.
    let keypair_path = g.keypair.clone().unwrap_or_else(|| profile::home().join(format!("{name}.json")));
    let payer = if profile::expand(&keypair_path).exists() { crate::keys::keypair(&keypair_path)? } else { crate::keys::new_keypair(&keypair_path)? };
    let me = payer.address();

    // A DREGG-shaped mint at mainnet's address (the program's default build pins it; a local
    // validator is the only place such an account is made), the payer's associated account, and
    // the builders' account the program's build names.
    let mint = crate::net::addr("--mint", a.mint.as_deref().unwrap_or(pqtlsn_sol_wire::cluster::MAINNET.mint))?;
    let builder = crate::net::addr("builder", pqtlsn_sol_wire::cluster::MAINNET.builder)?;
    let token_program = crate::net::addr("token", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")?;
    let accounts = dir.join("accounts");
    std::fs::create_dir_all(&accounts).map_err(|e| format!("{}: {e}", accounts.display()))?;
    let payer_token = crate::associated_token(&me, &mint);
    let builder_token = crate::associated_token(&builder, &mint);
    let minted = PAYER_DREGG.checked_mul(1 + dregg_for.len() as u64).ok_or("--dregg-for: too many")?;
    let mut files = vec![
        (mint, account_file(&accounts, "mint.json", &mint, &token_program, &crate::token::mint(&mint, minted))?),
        (
            payer_token,
            account_file(&accounts, "payer_token.json", &payer_token, &token_program, &crate::token::associated_account(&mint, &me, PAYER_DREGG))?,
        ),
        (
            builder_token,
            account_file(&accounts, "builders.json", &builder_token, &token_program, &crate::token::associated_account(&mint, &builder, 0))?,
        ),
    ];
    let mut funded = Vec::new();
    for owner in &dregg_for {
        let t = crate::associated_token(owner, &mint);
        let f = account_file(
            &accounts,
            &format!("dregg-{}.json", b58(owner)),
            &t,
            &token_program,
            &crate::token::associated_account(&mint, owner, PAYER_DREGG),
        )?;
        files.push((t, f));
        funded.push((*owner, t));
    }

    let ledger = dir.join("ledger");
    let mut cmd = std::process::Command::new(&a.validator);
    // Every port derived from the RPC port, so a second validator on this machine (another
    // profile's, a test's) does not collide on the defaults (gossip 8000, the dynamic range).
    let port = |d: u16| a.rpc_port.checked_add(d).ok_or_else(|| format!("--rpc-port {}: too high for its derived ports", a.rpc_port));
    cmd.arg("--ledger").arg(&ledger).args(["--reset", "--quiet", "--rpc-port", &a.rpc_port.to_string()]);
    cmd.args(["--faucet-port", &port(1001)?.to_string(), "--gossip-port", &port(2)?.to_string()]);
    cmd.args(["--dynamic-port-range", &format!("{}-{}", port(100)?, port(400)?)]);
    if let Some(s) = a.warp_slot {
        cmd.args(["--warp-slot", &s.to_string()]);
    }
    cmd.arg("--bpf-program").arg(b58(&base)).arg(&base_so);
    let mut deployed = vec![("base", base)];
    let mut skipped = Vec::new();
    for (key, stem) in APPS {
        let so = programs.join(format!("{stem}.so"));
        if !so.exists() {
            skipped.push(format!("{key} (no {stem}.so)"));
            continue;
        }
        if !built_for(&so, &base)? {
            skipped.push(format!("{key} ({stem}.so was built for another base program than {})", b58(&base)));
            continue;
        }
        let id = program_id(&programs, stem)?;
        if key == "consumer" {
            // Upgradeable, the payer its authority: the watchtower's subject on day one.
            cmd.arg("--upgradeable-program").arg(b58(&id)).arg(&so).arg(b58(&me));
        } else {
            cmd.arg("--bpf-program").arg(b58(&id)).arg(&so);
        }
        deployed.push((key, id));
    }
    for (address, file) in &files {
        cmd.arg("--account").arg(b58(address)).arg(file);
    }
    let log = dir.join("validator.log");
    let mut validator = spawn(&mut cmd, &log, &validator_pid, &ledger.display().to_string())?;
    let rpc = format!("http://127.0.0.1:{}", a.rpc_port);
    let start = Instant::now();
    loop {
        if pqtlsn_sol_seat::chain::RpcChain::genesis_hash(&[rpc.as_str()]).is_ok() {
            break;
        }
        if exited(&mut validator) {
            return Err(format!("the validator exited; {}:\n{}", log.display(), tail(&log)));
        }
        if start.elapsed() > Duration::from_secs(120) {
            return Err(format!("the validator did not answer at {rpc} within 120 s; {}:\n{}", log.display(), tail(&log)));
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    let id = |k: &str| deployed.iter().find(|(n, _)| *n == k).map(|(_, a)| b58(a));
    let init = super::init::Args {
        cluster: ClusterName::Local,
        rpc: vec![rpc.clone()],
        commitment: None,
        base: Some(b58(&base)),
        escrow: id("escrow"),
        lockfile: id("lockfile"),
        sentry: id("sentry"),
        feeds: id("feeds"),
        consumer: id("consumer"),
        priority_fee: 0,
        no_token: true,
    };
    let g = Global { profile: Some(name.clone()), keypair: Some(keypair_path), ..g.clone() };
    let mut p = super::init::profile_of(&g, &init, &name, true)?;
    p.mint = b58(&mint);
    p.local = Some(profile::Local { dir: dir.clone(), rpc_port: a.rpc_port });
    // A reset ledger has none of the old seats.
    let path = g.profiles_path();
    let mut file = Profiles::load(&path)?;
    file.profiles.insert(name.clone(), p);
    file.default.get_or_insert_with(|| name.clone());
    file.save(&path)?;

    let mut ctx = Ctx::load(&g)?;
    ctx.chain.airdrop(&me, PAYER_SOL)?;
    let v1 = ctx.chain.v1()?;
    out.line(format!(
        "validator {rpc}   {}",
        if v1 { "v1 transactions on" } else { "legacy transactions only (an Agave before 4.5: the watchtower's requests will not fit)" }
    ));
    out.line(format!("programs {}", deployed.iter().map(|(k, a)| format!("{k} {}", b58(a))).collect::<Vec<_>>().join("   ")));
    for s in &skipped {
        out.note(format!("not deployed: {s}"));
    }
    if !skipped.is_empty() {
        out.note(format!("build the applications for this base program with: {}", build_line(&base)));
    }
    out.line(format!("payer {} (100 SOL, {} DREGG in {})", b58(&me), crate::out::dregg(PAYER_DREGG), b58(&payer_token)));
    out.set("rpc", rpc);
    out.set("v1", v1);
    out.set("programs", deployed.iter().map(|(k, a)| ((*k).to_string(), serde_json::Value::from(b58(a)))).collect::<serde_json::Map<_, _>>());
    out.set("payer", b58(&me));
    out.set("token", b58(&payer_token));
    for (owner, t) in &funded {
        out.line(format!("DREGG for {} ({} DREGG in {})", b58(owner), crate::out::dregg(PAYER_DREGG), b58(t)));
        out.push("dregg_for", serde_json::json!({"owner": b58(owner), "token": b58(t)}));
    }
    out.set("profile", name.clone());
    out.set("dir", dir.display().to_string());

    if !a.no_seat {
        // A port another process holds would leave the seat unable to serve after its account is made.
        std::net::TcpListener::bind(&a.seat_listen)
            .map_err(|e| format!("--seat-listen {}: {e} (another seat or program listens there: choose another address)", a.seat_listen))?;
        let servers =
            if a.servers.is_empty() { vec!["api.kraken.com".into(), "api.npmjs.org".into(), "crates.io".into()] } else { a.servers.clone() };
        super::seat::create(&mut ctx, &a.seat, &a.seat_listen, Some(servers), out)?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--profiles").arg(&path).arg("--profile").arg(&name).args(["seat", "run", &a.seat]);
        let (log, pid) = (dir.join(format!("seat-{}.log", a.seat)), dir.join(format!("seat-{}.pid", a.seat)));
        let mut seat = spawn(&mut cmd, &log, &pid, &format!("--profile {name} seat run {}", a.seat))?;
        // Serving once its own log says so (a connection to the address could be another
        // process's), and while it is alive.
        let start = Instant::now();
        loop {
            if exited(&mut seat) {
                return Err(format!("the seat exited; {}:\n{}", log.display(), tail(&log)));
            }
            if std::fs::read_to_string(&log).is_ok_and(|l| l.contains("serving on")) {
                break;
            }
            if start.elapsed() > Duration::from_secs(60) {
                return Err(format!("the seat did not start serving on {} within 60 s; {}:\n{}", a.seat_listen, log.display(), tail(&log)));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        out.line(format!("seat {} serving at {} (log {})", a.seat, a.seat_listen, log.display()));
        // The payer's own registry sentry for crates.io, trusting this seat: what the lockfile
        // watchtower reads its entries through.
        if id("sentry").is_some() {
            let trust = super::sentry::TrustArgs { spki: vec![], accept: super::sentry::AcceptArgs::default(), max_age_s: 3600 };
            super::sentry::init(&ctx, &super::sentry::InitArgs { source: super::sentry::Source::CratesIo, name: None, trust }, out)?;
        }
    }
    out.line(format!("profile \"{name}\" written to {}; stop with `pqtlsn-sol local down`", path.display()));
    Ok(())
}

fn down(g: &Global, out: &mut Out) -> Res<()> {
    let path = g.profiles_path();
    let file = Profiles::load(&path)?;
    let (name, p) = file.select(g.profile.as_deref(), &path)?;
    let l = p.local.as_ref().ok_or_else(|| format!("profile \"{name}\" was not made by `local up`: nothing of it to stop"))?;
    let mut pids: Vec<PathBuf> = std::fs::read_dir(&l.dir)
        .map_err(|e| format!("{}: {e}", l.dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|f| f.extension().is_some_and(|x| x == "pid"))
        .collect();
    // The seats before the validator they read.
    pids.sort_by_key(|f| f.file_name().is_some_and(|n| n == "validator.pid"));
    // Off Unix nothing is ever stopped here: `run` refuses `local` there.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut stopped: Vec<String> = Vec::new();
    for f in pids {
        // A PID file whose process ended, or whose PID now names another process, is only removed.
        #[cfg(unix)]
        if let Some(pid) = ours(&f) {
            let what = f.file_stem().and_then(|s| s.to_str()).unwrap_or("?").to_string();
            rustix::process::kill_process(pid, rustix::process::Signal::TERM).map_err(|e| format!("{what} ({}): {e}", f.display()))?;
            let t = Instant::now();
            while ours(&f).is_some() && t.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(200));
            }
            if ours(&f).is_some() {
                return Err(format!(
                    "{what} (PID {}) is still running 20 s after SIGTERM; its PID file {} is kept{}",
                    pid.as_raw_nonzero(),
                    f.display(),
                    if stopped.is_empty() { String::new() } else { format!(" (stopped before it: {})", stopped.join(", ")) }
                ));
            }
            stopped.push(what);
        }
        std::fs::remove_file(&f).map_err(|e| format!("{}: {e}", f.display()))?;
    }
    out.line(if stopped.is_empty() { "nothing was running".to_string() } else { format!("stopped {}", stopped.join(", ")) });
    out.set("stopped", stopped);
    Ok(())
}
