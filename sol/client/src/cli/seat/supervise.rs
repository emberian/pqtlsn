//! `pqtlsn-sol seat supervise [IMAGE]`: what the seat image's `/init` runs. It reads the image's
//! description (`crate::image`), makes the session pool every identity shares, and runs each
//! identity of each deployment as its own `pqtlsn-sol seat run attested --identity <profile>/<k>`
//! process, for as long as the TD runs:
//!
//! - an identity whose key serves no more (it signed its last endorsement, or its expiry is near)
//!   and whose sessions have all ended exits ([`EXIT_KEY_SPENT`]); a successor with a fresh key, a
//!   fresh quote and a new seat account takes its place at once, on the same port;
//! - an identity that crashes (or is killed, by the kernel's OOM killer say) is started again with a
//!   fresh key after [`RESTART_FIRST`], doubling to [`RESTART_MAX`] while it keeps crashing within
//!   [`HEALTHY`] of its start; after [`MAX_QUICK_CRASHES`] such crashes in a row its place stays empty
//!   for this boot (each registration costs rent that stays on the chain). Its successor releases
//!   what it endorsed and could not release (its journal is in its deployment's directory);
//! - an identity of a deployment the host's input does not name exits ([`EXIT_NOT_RUN`]) and is not
//!   started again: the host runs only the deployments it gives an owner and a payer for.
//!
//! Every seat an identity leaves behind is closed, its rent back to the owner, by the deployment's
//! closer here ([`attested_seat::Closer`]): the seat of an identity whose process ended (each
//! process's key lived in its memory only), once no request it serves can still be released; and
//! at boot, the seats an earlier boot of the deployment left (registered with one of this boot's
//! endpoints before this boot began). `CloseSeat` is the owner's, so the closer reads the host's
//! input as the identities do: with the owner's address only, it names the command for the operator.
//!
//! The same thread of each deployment keeps the platform's Intel collateral posted to the
//! deployment's program, paid by the host's fee payer ([`crate::collateral::Upkeep`]): it learns
//! the platform from the first quote an identity prints, fetches Intel's collateral every 12 hours,
//! posts a document once the chain's copy is three days old (or at once when Intel's says something
//! new), and retries a failed fetch or post after a minute, doubling to an hour. A registration is
//! refused against collateral more than seven days old, so without this a TD seat nobody tends
//! stops registering a week after the last post anyone made, and lapses two days later.
//!
//! One process per identity, not N identities in one process: each identity's daemon, key, journal,
//! chain view and registration loop are then exactly the single seat's, and one identity's crash,
//! memory exhaustion or end of key is its own (the kernel ends a process, frees its memory and drops
//! its pool places), never the others'. The supervisor holds no seat's key; it is the one process
//! whose failure ends every identity (`/init` then powers the VM off).
//!
//! Every line an identity prints goes to the console through here, whole, with the identity and
//! its generation added (`"identity":"mainnet/1","generation":3`), so the console of a TD running
//! several identities reads as one log.

use super::run::Unbooted;
use crate::attested_seat;
use crate::ctx::{Ctx, Global};
use crate::image::{self, Identity, Image, Pool, EXIT_KEY_SPENT, EXIT_NOT_RUN, SEAT};
use crate::out::Out;
use crate::profile::{Profiles, Res};
use pqtlsn_cli::daemon::{self, Hooks};
use pqtlsn_mpc::daemon::LogValue;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// The first wait before a crashed identity is started again.
pub const RESTART_FIRST: Duration = Duration::from_secs(20);
/// The longest wait before a crashed identity is started again.
pub const RESTART_MAX: Duration = Duration::from_secs(3600);
/// An identity that ran this long before it crashed counts as having served: its crash count starts
/// over.
pub const HEALTHY: Duration = Duration::from_secs(3600);
/// Quick crashes in a row after which an identity's place stays empty for this boot.
pub const MAX_QUICK_CRASHES: u32 = 8;

#[derive(clap::Args)]
pub struct Args {
    /// The image's description.
    #[arg(default_value = image::IMAGE_FILE)]
    pub image: PathBuf,
    /// Start nothing: read the image's description, and every identity's seat entry and daemon
    /// configuration with the files they name under this staged root filesystem, as the boot
    /// would; print what the image pins (`seat/image/build.sh` runs it on every image it builds).
    #[arg(long, value_name = "ROOTFS")]
    pub check_image: Option<PathBuf>,
}

pub fn supervise(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let image = Image::load(&a.image)?;
    let profiles = Profiles::load(&g.profiles_path())?;
    image.check_against(&profiles)?;
    match &a.check_image {
        Some(root) => check(g, &image, root, out),
        None => run(g, &image, &a.image),
    }
}

/// The context identity `id` runs in: its deployment's profile, as that identity runs it.
pub(super) fn identity_ctx(g: &Global, id: &Identity) -> Res<Ctx> {
    let mut ctx = Ctx::load(&Global { profile: Some(id.profile.clone()), ..g.clone() })?;
    ctx.profile = image::profile_of(&ctx.profile, id)?;
    Ok(ctx)
}

/// `seat supervise --check-image ROOTFS`: the boot's whole reading of the image, files under
/// `root`, nothing made or started. One JSON object, the same for the same image (`build.sh`
/// records it in `inputs.txt`).
fn check(g: &Global, image: &Image, root: &Path, out: &mut Out) -> Res<()> {
    let mut deployments = serde_json::Map::new();
    for d in &image.deployments {
        let mut listen = Vec::new();
        let mut view = serde_json::Map::new();
        for index in 0..d.identities {
            let id = Identity { profile: d.profile.clone(), index };
            let ctx = identity_ctx(g, &id)?;
            let plan = attested_seat::Plan::of(&ctx.profile, SEAT, Some(root)).map_err(|e| format!("{id}: {e}"))?;
            let hooks = Hooks {
                // No key is made: this one stands where the seat's would and signs nothing.
                identity: Some(Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[0; 32]))),
                deferred: Some(Arc::new(Unbooted)),
                ..Hooks::default()
            };
            daemon::check(&plan.serve, &hooks, Some(root)).map_err(|e| format!("{id}: seats.{SEAT}.serve: {e}"))?;
            listen.push(serde_json::Value::from(plan.serve.listen.clone()));
            view = plan.chain_view_fields().into_iter().map(|(k, v)| (k.to_string(), v.into())).collect();
        }
        view.insert("identities".into(), d.identities.into());
        view.insert("listen".into(), listen.into());
        deployments.insert(d.profile.clone(), view.into());
    }
    let line = serde_json::json!({
        "pool": {"max_sessions": image.max_sessions, "memory_budget_mb": image.memory_budget_mb, "max_prepared": image.max_prepared},
        "deployments": deployments,
    });
    out.line(line.to_string());
    if let serde_json::Value::Object(m) = line {
        for (k, v) in m {
            out.set(&k, v);
        }
    }
    Ok(())
}

/// What the kernel, the initrd and the identities' processes take beside their sessions (MiB), at
/// most: what the pool must leave of the VM's memory.
pub const RESERVE_MIB: usize = 1024;

/// `MemTotal` of `/proc/meminfo`, in MiB.
fn mem_total_mib() -> Option<usize> {
    let m = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: usize = m.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.trim().trim_end_matches("kB").trim().parse().ok()?;
    Some(kb >> 10)
}

/// A count in a log line, as a JSON number (the identity's own lines carry `generation` as one too).
fn num(n: impl TryInto<u64>) -> LogValue {
    LogValue::Num(n.try_into().unwrap_or(u64::MAX))
}

/// The console: whole lines, one writer at a time.
#[derive(Clone)]
struct Console(Arc<Mutex<()>>);

impl Console {
    fn line(&self, l: &str) {
        let _g = self.0.lock();
        let mut e = std::io::stderr().lock();
        let _ = e.write_all(format!("{l}\n").as_bytes());
    }

    fn say(&self, ev: &str, fields: Vec<(&str, LogValue)>) {
        self.line(&pqtlsn_mpc::daemon::log_line(ev, &fields));
    }
}

/// `line`, one an identity printed, with the identity and its generation in it: a JSON object's
/// last fields, or a prefix on any other line.
fn tag(line: &str, id: &Identity, generation: u32) -> String {
    let t = line.trim_end();
    match t.strip_suffix('}') {
        Some(head) if t.starts_with('{') => format!("{head},\"identity\":\"{id}\",\"generation\":{generation}}}"),
        _ => format!("[{id} #{generation}] {t}"),
    }
}

/// What an identity's process tells the loop: the seat account it registered (its `seat` log
/// line), a quote it printed (its `quote` line, which names the platform), or how it ended.
enum Event {
    Seat(usize, u32, [u8; 32]),
    Quote(usize, Vec<u8>),
    Ended(usize, u32, Ended),
}

/// What the loop hands a deployment's upkeep thread ([`upkeep`]): a seat retired, or a quote of
/// the platform.
enum Upkept {
    Retired([u8; 32]),
    Quote(Vec<u8>),
}

/// The full quote a line an identity printed carries, if it is a `quote` or `registered` line with
/// one (`attested_seat::Registrar`).
fn quote_of(line: &str) -> Option<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if !matches!(v["ev"].as_str(), Some("quote" | "registered")) {
        return None;
    }
    pqtlsn_crypto::parse_hex(v["quote"].as_str()?)
}

/// The seat account a line an identity printed names, if it is the identity's `seat` line
/// (`attested_seat::Seat::boot`).
fn seat_of(line: &str) -> Option<[u8; 32]> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if v["ev"].as_str() != Some("seat") {
        return None;
    }
    crate::net::addr("seat", v["seat"].as_str()?).ok()
}

/// How an identity's process ended, as the supervisor acts on it.
#[derive(Debug, PartialEq, Eq)]
enum Ended {
    KeySpent,
    NotRun,
    Crashed(String),
}

fn ended(status: ExitStatus) -> Ended {
    match status.code() {
        Some(EXIT_KEY_SPENT) => Ended::KeySpent,
        Some(EXIT_NOT_RUN) => Ended::NotRun,
        Some(c) => Ended::Crashed(format!("exit status {c}")),
        None => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                Ended::Crashed(status.signal().map_or_else(|| "no status".into(), |s| format!("signal {s}")))
            }
            #[cfg(not(unix))]
            Ended::Crashed("no status".into())
        }
    }
}

/// What the supervisor does next with a place, given how its identity ended after running `ran`,
/// and the quick crashes in a row before this one.
fn next(e: &Ended, ran: Duration, quick: u32) -> (Option<Duration>, u32) {
    match e {
        Ended::KeySpent => (Some(Duration::ZERO), 0),
        Ended::NotRun => (None, 0),
        Ended::Crashed(_) => {
            let quick = if ran >= HEALTHY { 1 } else { quick + 1 };
            if quick > MAX_QUICK_CRASHES {
                return (None, quick);
            }
            let wait = RESTART_FIRST.saturating_mul(1 << (quick - 1).min(16)).min(RESTART_MAX);
            (Some(wait), quick)
        }
    }
}

enum State {
    Running(Instant),
    Waiting(Instant),
    Off,
}

struct Place {
    id: Identity,
    generation: u32,
    quick: u32,
    state: State,
    /// The seat account its running generation registered.
    seat: Option<[u8; 32]>,
}

/// The upkeep of `image`'s deployment `d`, for the life of the supervisor. Its closer
/// ([`attested_seat::Closer`]): the seats an earlier boot left (by this boot's start, `booted`),
/// then each seat retired, each looked at again every [`attested_seat::CLOSE_EVERY`] until it is
/// closed. Its collateral ([`crate::collateral::Upkeep`]): a round whenever one is due, once a
/// quote has named the platform.
fn upkeep(g: Global, image: Image, d: usize, booted: i64, rx: mpsc::Receiver<Upkept>, console: Console) {
    let dep = &image.deployments[d];
    let id = Identity { profile: dep.profile.clone(), index: 0 };
    let (c2, id2) = (console.clone(), id.clone());
    let log: crate::seat_host::Log = Arc::new(move |l: &str| c2.line(&tag(l, &id2, 0)));
    let plan = match identity_ctx(&g, &id).and_then(|ctx| attested_seat::Plan::of(&ctx.profile, SEAT, None).map(|p| (p, ctx))) {
        Ok(x) => x,
        Err(e) => return console.say("closer_unstarted", vec![("deployment", dep.profile.clone().into()), ("error", e.into())]),
    };
    let names: Vec<String> = image.deployments.iter().map(|d| d.profile.clone()).collect();
    let mut collateral = plan.0.upkeep();
    if collateral.is_none() {
        crate::seat_host::say(&log, "collateral_upkeep", &[("action", "none: a test platform's collateral is its harness's to post".into())]);
    }
    let Some(c) = attested_seat::Closer::start(&plan.0, &plan.1.profile, &id, &names, dep.identities, log.clone()) else { return };
    let mut pending = loop {
        match c.earlier(booted) {
            Ok(s) => break s,
            Err(e) => {
                crate::seat_host::say(&log, "closer_unread", &[("error", e)]);
                std::thread::sleep(attested_seat::CLOSE_EVERY);
            }
        }
    };
    if !pending.is_empty() {
        crate::seat_host::say(&log, "earlier_boot_seats", &[("seats", pending.iter().map(crate::out::b58).collect::<Vec<_>>().join(","))]);
    }
    // Each message: a seat to close, or the platform to keep the collateral of.
    fn take(m: Upkept, pending: &mut Vec<[u8; 32]>, collateral: &mut Option<crate::collateral::Upkeep>, log: &crate::seat_host::Log) {
        match m {
            Upkept::Retired(seat) => pending.push(seat),
            Upkept::Quote(q) => {
                if let Some((fmspc, ca)) = collateral.as_mut().and_then(|u| u.learn(&q)) {
                    crate::seat_host::say(log, "collateral_platform", &[("fmspc", pqtlsn_crypto::hex(&fmspc)), ("ca", ca.name().into())]);
                }
            }
        }
    }
    loop {
        if let Some(u) = collateral.as_mut() {
            let now = c.chain().clock().map_or_else(|_| crate::pcs::unix_now(), |(_, unix)| unix);
            if u.due(now) {
                u.round(c.chain(), c.payer(), now, &log);
            }
        }
        pending.retain(|seat| match c.close(seat) {
            Ok(attested_seat::Closing::Wait(why)) => {
                crate::seat_host::say(&log, "seat_close_waits", &[("seat", crate::out::b58(seat)), ("why", why)]);
                true
            }
            Ok(attested_seat::Closing::Outside(command)) => {
                crate::seat_host::say(&log, "seat_close_outside", &[("seat", crate::out::b58(seat)), ("command", command)]);
                false
            }
            Ok(attested_seat::Closing::Closed(_) | attested_seat::Closing::Gone) => false,
            Err(e) => {
                crate::seat_host::say(&log, "seat_close_failed", &[("seat", crate::out::b58(seat)), ("error", e)]);
                true
            }
        });
        // Wake for the next collateral round when it comes before the next look at the seats.
        let wait = collateral.as_ref().filter(|u| u.platform().is_some()).map_or(attested_seat::CLOSE_EVERY, |u| {
            let now = crate::pcs::unix_now();
            Duration::from_secs(u64::try_from(u.next().saturating_sub(now)).unwrap_or(0)).clamp(Duration::from_secs(1), attested_seat::CLOSE_EVERY)
        });
        match rx.recv_timeout(wait) {
            Ok(m) => take(m, &mut pending, &mut collateral, &log),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
        while let Ok(m) = rx.try_recv() {
            take(m, &mut pending, &mut collateral, &log);
        }
    }
}

fn run(g: &Global, image: &Image, image_path: &Path) -> Res<()> {
    let exe = std::env::current_exe().map_err(|e| format!("this program's own path: {e}"))?;
    let profiles = g.profiles_path();
    let pool = Pool::create(Path::new(image::POOL_DIR), image)?;
    let console = Console(Arc::new(Mutex::new(())));
    let (sessions, mib) = pool.size();
    // The VM's memory, beside the pool sized for it: a VM smaller than the image's pool is a VM the
    // pool overcommits (its platform differs too: RTMR0 names the machine type).
    let total = mem_total_mib();
    let fits = total.map_or_else(
        || "unknown".to_string(),
        |t| if mib + RESERVE_MIB <= t { "yes".into() } else { format!("no: the pool and {RESERVE_MIB} MiB for the rest are more than the VM has") },
    );
    console.say(
        "image",
        vec![
            ("deployments", image.deployments.iter().map(|d| format!("{}x{}", d.profile, d.identities)).collect::<Vec<_>>().join(",").into()),
            ("pool_sessions", num(sessions)),
            ("pool_mib", num(mib)),
            ("mem_total_mib", total.map_or_else(|| "unread".into(), num)),
            ("pool_fits", fits.into()),
        ],
    );
    let (tx, rx) = mpsc::channel::<Event>();
    let booted = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let upkept: Vec<mpsc::Sender<Upkept>> = (0..image.deployments.len())
        .map(|d| {
            let (utx, urx) = mpsc::channel();
            let (g, image, console) = (g.clone(), image.clone(), console.clone());
            let _ = std::thread::Builder::new().name("upkeep".into()).spawn(move || upkeep(g, image, d, booted, urx, console));
            utx
        })
        .collect();
    let deployment_of = |id: &Identity| image.deployments.iter().position(|d| d.profile == id.profile).unwrap_or(0);
    let mut places: Vec<Place> =
        image.identities().into_iter().map(|id| Place { id, generation: 0, quick: 0, state: State::Waiting(Instant::now()), seat: None }).collect();
    loop {
        let now = Instant::now();
        for (i, p) in places.iter_mut().enumerate() {
            if matches!(p.state, State::Waiting(at) if at <= now) {
                p.generation += 1;
                p.state = match start(&exe, &profiles, image_path, &p.id, p.generation, i, &tx, &console) {
                    Ok(pid) => {
                        console.say(
                            "identity_started",
                            vec![("identity", p.id.to_string().into()), ("generation", num(p.generation)), ("pid", num(pid))],
                        );
                        State::Running(Instant::now())
                    }
                    Err(e) => {
                        console.say("identity_unstarted", vec![("identity", p.id.to_string().into()), ("error", e.into())]);
                        State::Waiting(Instant::now() + RESTART_FIRST)
                    }
                };
            }
        }
        if places.iter().all(|p| matches!(p.state, State::Off)) {
            console.say("supervisor_done", vec![("why", "no identity of this image runs: the host named none, or each gave up".into())]);
            return Ok(());
        }
        let wake = places.iter().filter_map(|p| if let State::Waiting(at) = p.state { Some(at) } else { None }).min();
        let got = match wake {
            Some(at) => rx.recv_timeout(at.saturating_duration_since(Instant::now())),
            None => rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected),
        };
        let (i, generation, e) = match got {
            Ok(Event::Ended(i, generation, e)) => (i, generation, e),
            Ok(Event::Seat(i, generation, seat)) => {
                if places[i].generation == generation {
                    places[i].seat = Some(seat);
                }
                continue;
            }
            Ok(Event::Quote(i, quote)) => {
                let _ = upkept[deployment_of(&places[i].id)].send(Upkept::Quote(quote));
                continue;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err("the supervisor lost its identities".into()),
        };
        let p = &mut places[i];
        if generation != p.generation {
            continue;
        }
        // Its seat retires with it: its key was in that process's memory only.
        if let Some(seat) = p.seat.take() {
            let _ = upkept[deployment_of(&p.id)].send(Upkept::Retired(seat));
        }
        let ran = if let State::Running(at) = p.state { at.elapsed() } else { Duration::ZERO };
        let (again, quick) = next(&e, ran, p.quick);
        p.quick = quick;
        let (why, action) = match (&e, again) {
            (Ended::KeySpent, _) => (
                "its key serves no more (spent, or near its expiry) and its sessions ended".to_string(),
                "a successor with a fresh key starts now".to_string(),
            ),
            (Ended::NotRun, _) => ("the host's input names no identity of this deployment".into(), "not started again this boot".into()),
            (Ended::Crashed(how), Some(w)) => (format!("crashed ({how})"), format!("a successor with a fresh key starts in {} s", w.as_secs())),
            (Ended::Crashed(how), None) => (format!("crashed ({how})"), format!("{quick} quick crashes in a row: this place stays empty this boot")),
        };
        console.say(
            "identity_exited",
            vec![
                ("identity", p.id.to_string().into()),
                ("generation", num(generation)),
                ("ran_s", num(ran.as_secs())),
                ("why", why.into()),
                ("action", action.into()),
            ],
        );
        p.state = again.map_or(State::Off, |w| State::Waiting(Instant::now() + w));
    }
}

/// Start generation `generation` of identity `id` (place `i`): its process, the threads that carry
/// its lines to the console, and the one that tells the loop when it ends. Its PID.
#[allow(clippy::too_many_arguments)]
fn start(
    exe: &Path,
    profiles: &Path,
    image: &Path,
    id: &Identity,
    generation: u32,
    i: usize,
    tx: &mpsc::Sender<Event>,
    console: &Console,
) -> Res<u32> {
    let mut child = Command::new(exe)
        .arg("--profiles")
        .arg(profiles)
        .args(["--profile", &id.profile, "seat", "run", SEAT, "--identity", &id.to_string(), "--image"])
        .arg(image)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", exe.display()))?;
    let pid = child.id();
    let carry = |r: Box<dyn std::io::Read + Send>| {
        let (console, id, tx) = (console.clone(), id.clone(), tx.clone());
        move || {
            // Bytes, not UTF-8 lines: a line that is not UTF-8 is carried (lossily), never the end of
            // the carrying, which would leave the identity blocked on a full pipe.
            let mut r = std::io::BufReader::new(r);
            let mut l = Vec::new();
            while matches!(r.read_until(b'\n', &mut l), Ok(n) if n > 0) {
                let line = String::from_utf8_lossy(&l);
                if let Some(seat) = seat_of(&line) {
                    let _ = tx.send(Event::Seat(i, generation, seat));
                }
                if let Some(q) = quote_of(&line) {
                    let _ = tx.send(Event::Quote(i, q));
                }
                console.line(&tag(&line, &id, generation));
                l.clear();
            }
        }
    };
    let out = carry(Box::new(child.stdout.take().expect("piped")));
    let err = carry(Box::new(child.stderr.take().expect("piped")));
    let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| std::thread::Builder::new().name(name.into()).spawn(f).map(|_| ());
    let tx = tx.clone();
    let waited = spawn(
        "identity-wait",
        Box::new(move || {
            let e = child.wait().map_or_else(|e| Ended::Crashed(format!("its status unread: {e}")), ended);
            let _ = tx.send(Event::Ended(i, generation, e));
        }),
    );
    spawn("identity-out", Box::new(out)).and(spawn("identity-err", Box::new(err))).and(waited).map_err(|e| format!("a thread: {e}"))?;
    Ok(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review A2, for the image as a whole: what `seat/image/build.sh` asks of the binary it puts
    /// into an image (`seat supervise IMAGE --check-image ROOTFS`) is the boot's whole reading of
    /// the image's description and profiles file for every identity, so no image is built whose
    /// seats would stop at it. Every deployment in the tree passes it (one with a profile that has
    /// no program yet is refused for that alone), and what the boot would refuse is refused here.
    #[test]
    fn every_deployment_passes_the_images_own_reading_of_itself() {
        let deployments = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../seat/image/deployments"));
        let scratch = std::env::temp_dir().join(format!("pqtlsn-image-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        let mut seen = Vec::new();
        for d in std::fs::read_dir(deployments).unwrap().map(|d| d.unwrap().path()).filter(|d| d.is_dir()) {
            // The staged root, as build.sh lays it out.
            let stage = scratch.join(d.file_name().unwrap());
            let etc = stage.join("etc/pqtlsn-sol");
            std::fs::create_dir_all(etc.join("rpc-roots")).unwrap();
            for r in std::fs::read_dir(d.join("rpc-roots")).unwrap().map(|r| r.unwrap().path()) {
                std::fs::copy(&r, etc.join("rpc-roots").join(r.file_name().unwrap())).unwrap();
            }
            let (text, image_text) =
                (std::fs::read_to_string(d.join("profiles.toml")).unwrap(), std::fs::read_to_string(d.join("image.toml")).unwrap());
            let (file, image_file) = (etc.join("profiles.toml"), etc.join("image.toml"));
            std::fs::write(&file, &text).unwrap();
            std::fs::write(&image_file, &image_text).unwrap();
            let g = Global { profiles: Some(file.clone()), profile: None, ..Global::default() };
            let checked = |g: &Global| supervise(g, Args { image: image_file.clone(), check_image: Some(stage.clone()) }, &mut Out::new(true));
            if text.contains("base = \"\"") {
                assert!(checked(&g).unwrap_err().contains("programs.base"), "{}", d.display());
                // What does not need the program: the identities, their ports, their caps.
                Image::parse(&image_text).unwrap().check_against(&Profiles::load(&file).unwrap()).unwrap_or_else(|e| panic!("{}: {e}", d.display()));
                continue;
            }
            checked(&g).unwrap_or_else(|e| panic!("{}: {e}", d.display()));
            seen.push(d.file_name().unwrap().to_string_lossy().into_owned());
            let image = Image::parse(&image_text).unwrap();
            let first = image.deployments[0].profile.clone();
            // The same image with a part the boot reads gone wrong.
            let wrong = |edit: &dyn Fn(&mut crate::profile::Seat)| {
                let mut p = Profiles::load(&file).unwrap();
                edit(p.profiles.get_mut(&first).unwrap().seats.get_mut(SEAT).unwrap());
                p.save(&file).unwrap();
                let e = checked(&g).expect_err("refused");
                std::fs::write(&file, &text).unwrap();
                e
            };
            assert!(wrong(&|s| s.serve.as_mut().unwrap().engines = Some(vec![])).contains("engines"));
            assert!(wrong(
                &|s| s.serve.as_mut().unwrap().roots = Some(pqtlsn_cli::daemon::RootsConfig::Files(vec!["/etc/pqtlsn-sol/none.der".into()]))
            )
            .contains("none.der"));
            assert!(wrong(&|s| s.serve.as_mut().unwrap().log = Some("/var/log/seat.log".into())).contains("no disk"));
            assert!(wrong(&|s| s.attested.as_mut().unwrap().rpc_roots = vec!["/etc/pqtlsn-sol/rpc-roots/none.der".into()]).contains("none.der"));
            assert!(wrong(&|s| s.keys = Some("/k".into())).contains("makes its keys at boot"));
            assert!(wrong(&|s| s.serve.as_mut().unwrap().max_sessions = Some(image.max_sessions + 1)).contains("above the image's"));
            let more_prepared = |s: &mut crate::profile::Seat| {
                let limits = s.serve.as_mut().unwrap().limits.get_or_insert_with(Default::default);
                limits.prepared = Some(pqtlsn_cli::daemon::PreparedLimits { max: Some(image.max_prepared as usize + 1), ..Default::default() });
            };
            assert!(wrong(&more_prepared).contains("above the image's max_prepared"));
            assert!(wrong(&|s| s.serve.as_mut().unwrap().listen = "0.0.0.0:0".into()).contains("a port it names"));
            // An image that runs an identity of a profile the file lacks, or two on one port.
            let with_image = |t: &str| {
                std::fs::write(&image_file, t).unwrap();
                let e = checked(&g).expect_err("refused");
                std::fs::write(&image_file, &image_text).unwrap();
                e
            };
            assert!(with_image(&format!("{image_text}\n[[deployment]]\nprofile = \"nowhere\"\n")).contains("no such profile"));
            if let Some(second) = image.deployments.get(1) {
                // The second deployment's seat moved to the port just past the first's identities
                // (the tree's images keep them further apart): passed as it is, refused once the
                // image runs one identity more of the first.
                let mut p = Profiles::load(&file).unwrap();
                let listen = p.profiles.get(&first).unwrap().seats.get(SEAT).unwrap().serve.as_ref().unwrap().listen.clone();
                let beside = image::listen_of(&listen, image.deployments[0].identities).unwrap();
                p.profiles.get_mut(&second.profile).unwrap().seats.get_mut(SEAT).unwrap().serve.as_mut().unwrap().listen = beside;
                p.save(&file).unwrap();
                checked(&g).unwrap_or_else(|e| panic!("{}, ports adjacent: {e}", d.display()));
                let mut crowded = image.clone();
                crowded.deployments[0].identities += 1;
                assert!(with_image(&toml::to_string(&crowded).unwrap()).contains("both listen on port"), "{}", d.display());
                std::fs::write(&file, &text).unwrap();
            }
            // A key mistyped in either file is refused when it is read, never taken as a default.
            std::fs::write(&file, text.replace("puzzle_bits = 18", "puzzle_bits = \"eighteen\"")).unwrap();
            assert!(checked(&g).expect_err("refused").contains("puzzle_bits"), "{}", d.display());
            std::fs::write(&file, text.replace("expiry_slots", "expiry_slot")).unwrap();
            assert!(checked(&g).expect_err("refused").contains("expiry_slot"), "{}", d.display());
            std::fs::write(&file, &text).unwrap();
            assert!(with_image(&image_text.replace("identities", "identites")).contains("identites"));
        }
        seen.sort();
        assert_eq!(seen, ["devnet", "devnet-mainnet", "devnet-public", "mainnet"], "the deployments with a program");
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    /// Item 1(a) of the waste audit: the supervisor learns each identity's seat from its `seat`
    /// line, the one `attested_seat::Seat::boot` prints, and from no other line.
    #[test]
    fn the_seat_an_identity_registered_is_read_from_its_seat_line() {
        let seat = [0x3c; 32];
        let fields = [("seat", crate::out::b58(&seat)), ("owner", crate::out::b58(&[1; 32])), ("expiry_slot", "7".to_string())];
        let f: Vec<(&str, LogValue)> = fields.iter().map(|(k, v)| (*k, v.clone().into())).collect();
        assert_eq!(seat_of(&pqtlsn_mpc::daemon::log_line("seat", &f)), Some(seat));
        assert_eq!(seat_of(&pqtlsn_mpc::daemon::log_line("seat_closed", &f)), None);
        assert_eq!(seat_of("[devnet/0 #1] seat 3c3c"), None);
    }

    #[test]
    fn a_line_names_its_identity() {
        let id: Identity = "mainnet/1".parse().unwrap();
        assert_eq!(tag(r#"{"t":1,"ev":"keys"}"#, &id, 3), r#"{"t":1,"ev":"keys","identity":"mainnet/1","generation":3}"#);
        let v: serde_json::Value = serde_json::from_str(&tag(r#"{"t":1,"ev":"x","a":"}"}"#, &id, 1)).unwrap();
        assert_eq!((v["ev"].as_str(), v["identity"].as_str(), v["generation"].as_u64()), (Some("x"), Some("mainnet/1"), Some(1)));
        assert_eq!(tag("serving on 0.0.0.0:47911\n", &id, 2), "[mainnet/1 #2] serving on 0.0.0.0:47911");
    }

    /// A spent key is replaced at once; a crash waits longer each time it repeats quickly, and after
    /// [`MAX_QUICK_CRASHES`] the place stays empty; a crash after a healthy run starts the count over;
    /// a deployment the host does not run is never started again.
    #[test]
    fn the_supervisor_replaces_spent_keys_and_backs_off_crashes() {
        assert_eq!(next(&Ended::KeySpent, Duration::from_secs(5), 7), (Some(Duration::ZERO), 0));
        assert_eq!(next(&Ended::NotRun, Duration::ZERO, 0), (None, 0));
        let crash = Ended::Crashed("signal 9".into());
        let mut quick = 0;
        let mut waits = Vec::new();
        loop {
            match next(&crash, Duration::from_secs(10), quick) {
                (Some(w), q) => {
                    waits.push(w.as_secs());
                    quick = q;
                }
                (None, q) => {
                    assert_eq!(q, MAX_QUICK_CRASHES + 1);
                    break;
                }
            }
        }
        assert_eq!(waits, [20, 40, 80, 160, 320, 640, 1280, 2560]);
        assert_eq!(next(&crash, HEALTHY, 6), (Some(RESTART_FIRST), 1), "after an hour's run the count starts over");
    }

    #[cfg(unix)]
    #[test]
    fn exit_statuses_are_read_as_the_seat_means_them() {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(ended(ExitStatus::from_raw(EXIT_KEY_SPENT << 8)), Ended::KeySpent);
        assert_eq!(ended(ExitStatus::from_raw(EXIT_NOT_RUN << 8)), Ended::NotRun);
        assert_eq!(ended(ExitStatus::from_raw(1 << 8)), Ended::Crashed("exit status 1".into()));
        assert_eq!(ended(ExitStatus::from_raw(0)), Ended::Crashed("exit status 0".into()), "a daemon that returns is not a spent key");
        assert_eq!(ended(ExitStatus::from_raw(9)), Ended::Crashed("signal 9".into()));
    }
}
