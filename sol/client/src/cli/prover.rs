//! `pqtlsn-sol prover`: answer other people's requests for their fees.

mod bridge;

use crate::answer::{self, Question};
use crate::ctx::{Ctx, Global};
use crate::finish::{chore, send_chore, Chore, Role};
use crate::keeper::{self, KeepArgs, Keeper};
use crate::out::{b58, dregg, Out};
use crate::profile::{self, ClusterName, Res};
use pqtlsn_sol_seat::soltx::{Address, Keypair};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::fees::Asked;
use pqtlsn_sol_wire::policy;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Answer pool requests for their prover fee, through the profile's seats, until stopped.
    ///
    /// Each round it first finishes what it owes for the requests it committed (opens a released
    /// response, reopens one its seat did not release by the release end, settles once the program
    /// takes it, closes its buffers), then answers the best-paying open pool request it is willing
    /// and able to serve: a session with one of the request's seats that is not struck from it
    /// (the next tried if one refuses or stalls), its upload and its one `Commit` (with the bond,
    /// under the check), the seat's release, the answer opened and settled. A request it fails to
    /// answer (no seat it lists can be reached, say) is a failed row, passed over for a minute, and
    /// the round goes on with the next best (up to four tries a round); `--rounds` ends a run that
    /// exits 1 if any entry failed. Another prover's commitment landing first is a clean loss: its
    /// upload closed, nothing else moved. A
    /// commitment its seat does not release is reopened before the deadline (its bond back) and
    /// answered again through the next seat. One line per answer, loss and chore; `--json`, one
    /// object per line as it happens.
    ///
    /// What it serves is `[<profile>.prover]`: `min_fee`, `min_fee_checked`, `min_fee_per_kb` and
    /// `max_bond` (DREGG base units), `servers` (absent: any), `seats` (names in the profile;
    /// absent: every seat it can reach), `poll_s` (the rounds' pace when nothing wakes it: a pool
    /// request that opens or reopens wakes the next round at once through the RPC websocket's
    /// `programSubscribe`, and the poll is what remains while the websocket is absent or down). Without that section: the stock floors (69
    /// DREGG a session, 110 under the check (88 for a request declaring AES-128-GCM), 4.2 a started
    /// KiB of template, and the batch and response terms: `pqtlsn_sol_wire::fees`), a bond up to
    /// 395.64 DREGG, every seat. A listed seat the profile has no entry for is reached where its
    /// attestation record says it answers, if it is an attested seat (an application's keeper names
    /// a listed prover and lists TD seats nobody named): its link key is still the seat account's.
    /// It creates its keypair's DREGG account if missing, and on a local cluster a keypair file
    /// that does not exist yet, funded.
    ///
    /// It keeps sessions prepared ahead with each seat it dials over tcp (`[<profile>.prover.warm]`:
    /// `sessions` per seat, default 1, 0 for none; `ttl_s`, default the seat's limit less 30 s;
    /// `max_mb`, default 4096; `max_request_len`, default 768; `requests`, default [1]; `group`,
    /// default hybrid): links, base OTs, preprocessing, key share and stages garbled ahead, made
    /// before any request and bound to one it takes, which then runs from its handshake. A seat
    /// prepares only for prover keys it lists (this prover's pin) or against its puzzle; until one
    /// does, and for a request no held session fits, the session runs cold. One `warm:` line per
    /// change.
    ///
    /// With `[<profile>.prover.direct]` it also keeps an endpoint open that a seat in a browser tab
    /// dials (WebTransport, and wss beside it), and serves through it a pool request that names
    /// this prover and lists a seat the profile has no entry for (and none it has): it waits
    /// `wait_s` for the link whose far end proves that seat's link key, and refuses every other at
    /// its hello. It prints the endpoint's registration and keeps it, rewritten when its
    /// certificate hashes turn, in `<PQTLSN_SOL_HOME>/<profile>/prover-direct/registration.hex`:
    /// the tab's holder pastes it into the seat page, whose Serve then dials whenever an open
    /// request lists the tab's seat.
    Run(RunArgs),
    /// The registrations a seat in a browser tab dials to reach `[<profile>.prover.direct]`, one per
    /// certificate epoch (six days) from now, computed from its kept secret without binding it:
    /// what an operator publishes ahead (a page that carries the prover's registration picks the
    /// one of the current epoch).
    Registration(RegistrationArgs),
    /// A loopback HTTP endpoint through which a web page (the escrow page's "prove through my
    /// bridge", `seat/prove`) drives this machine's prover: each job creates a request with the
    /// profile's key, answers it and settles it; the page chooses the URL, the seat and how it is
    /// reached (a seat daemon's public address, a browser seat through a relay, or a browser seat
    /// dialing this bridge), within the caps given here.
    Bridge(bridge::Args),
}

#[derive(clap::Args)]
pub struct RunArgs {
    #[command(flatten)]
    pub keep: KeepArgs,
    /// A relay beside this prover (`pqtlsn-sol relay`): it carries other provers' sessions, but
    /// not for a request this prover could commit itself (it would compete for it).
    #[command(flatten)]
    pub relay: super::relay::RelayFlags,
    /// Answer only this request (base58; repeat for several), whatever else is open: a requester
    /// proving its own pool request, a test serving its own. The chores for requests this key
    /// committed are done whatever it names.
    #[arg(long = "request", value_name = "ADDRESS")]
    pub requests: Vec<String>,
}

#[derive(clap::Args)]
pub struct RegistrationArgs {
    /// How many epochs, the current one first.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=120))]
    pub epochs: u64,
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    match c {
        Cmd::Run(a) => prover_run(g, a, out),
        Cmd::Registration(a) => registration(g, &a, out),
        Cmd::Bridge(a) => bridge::run(g, a, out),
    }
}

/// The endpoint's secret file: the one `[prover.direct]` names, else
/// `<PQTLSN_SOL_HOME>/<profile>/prover-direct.secret`.
fn direct_secret_file(ctx: &Ctx, d: &profile::ProverDirect) -> std::path::PathBuf {
    d.secret.as_deref().map_or_else(|| profile::home().join(&ctx.name).join("prover-direct.secret"), profile::expand)
}

/// What `[prover.direct]` binds. Its registration names `public`, else the router's mapping
/// (`map_ports`), else `bind`, which a tab must be able to dial: an unspecified bind address
/// (`0.0.0.0`, `::`) needs one of the other two.
fn direct_args(ctx: &Ctx, d: &profile::ProverDirect) -> Res<pqtlsn_cli::links::DirectArgs> {
    if d.public.is_none() && !d.map_ports && d.bind.ip().is_unspecified() {
        return Err(format!(
            "[{}.prover.direct] binds {}: name `public`, the address tabs dial (the registration carries it), or set map_ports = true behind a home router",
            ctx.name, d.bind
        ));
    }
    if d.public.is_some() && d.map_ports {
        return Err(format!("[{}.prover.direct]: `public` and map_ports exclude each other (the mapping decides the public address)", ctx.name));
    }
    let secret = direct_secret_file(ctx, d);
    if let Some(dir) = secret.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(pqtlsn_cli::links::DirectArgs {
        bind: d.bind,
        public: d.public,
        registration_out: None,
        wait: Duration::from_secs(d.wait_s),
        secret_file: Some(secret),
        wss: d.wss.as_ref().map(|w| wss_args(ctx, w)).transpose()?,
        portmap: d.map_ports.then(pqtlsn_transport::portmap::Gateway::discover),
    })
}

/// `[prover.direct.wss]` as the listener's arguments: TLS at the listener (`fullchain`, `privkey`)
/// or at a proxy (`behind_proxy`, with `url`).
fn wss_args(ctx: &Ctx, w: &profile::ProverWss) -> Res<pqtlsn_cli::links::WssArgs> {
    use pqtlsn_cli::links::WssTls;
    let tls = match (&w.fullchain, &w.privkey, w.behind_proxy) {
        (Some(c), Some(k), false) => WssTls::Here { fullchain: profile::expand(c), privkey: profile::expand(k) },
        (None, None, true) if w.url.is_some() => WssTls::Proxy { client_header: w.client_header.clone() },
        _ => {
            return Err(format!(
                "[{}.prover.direct.wss]: `fullchain` and `privkey` (TLS ends at the listener), or `behind_proxy = true` with `url` (TLS ends at a proxy on this host)",
                ctx.name
            ))
        }
    };
    Ok(pqtlsn_cli::links::WssArgs { bind: w.bind, tls, url: w.url.clone(), origins: w.origins.clone() })
}

/// The seat page's query and fragment for a link.
fn seat_page_link(link: &pqtlsn_transport::registration::Link) -> String {
    format!("?chain=1#{}", link.fragment())
}

/// The links of `d` (the profile of `ctx`'s `[prover.direct]`) for `epochs` certificate epochs,
/// the current one first: each epoch's number and its link (`Link::text`: the registration's hex,
/// or with a wss listener the fragment parameters naming its URL too), computed from the kept
/// secret without binding anything. A mapped endpoint's address is the router's, known only once
/// `prover run` maps it.
pub fn registrations(ctx: &Ctx, d: &profile::ProverDirect, epochs: u64) -> Res<Vec<(u64, String)>> {
    if d.map_ports {
        return Err(format!(
            "[{}.prover.direct] maps its ports: the address is the router's, known once `prover run` maps it (it writes the link to prover-direct/registration.hex)",
            ctx.name
        ));
    }
    let args = direct_args(ctx, d)?;
    let secret = pqtlsn_cli::links::direct_secret(args.secret_file.as_deref().expect("direct_args keeps a secret"))?;
    let at = d.public.unwrap_or(d.bind);
    let wss = args.wss.as_ref().map(|w| {
        let base = w.url.clone().unwrap_or_else(|| pqtlsn_transport::registration::wss_base_at(std::net::SocketAddr::new(at.ip(), w.bind.port())));
        pqtlsn_transport::registration::wss_url(&base, &pqtlsn_transport::registration::ticket(&secret))
    });
    let wss = wss.transpose()?;
    let wss_first = args.wss.as_ref().is_some_and(|w| matches!(w.tls, pqtlsn_cli::links::WssTls::Proxy { .. }));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |t| t.as_secs());
    let first = pqtlsn_transport::wt::epoch_at(now);
    (first..first + epochs)
        .map(|e| {
            let reg =
                pqtlsn_transport::wt::registration_at(&secret, at, (e * pqtlsn_transport::wt::EPOCH_SECS).max(now)).map_err(|e| e.to_string())?;
            Ok((e, pqtlsn_transport::registration::Link { registration: Some(reg), wss: wss.clone(), wss_first }.text()))
        })
        .collect()
}

fn registration(g: &Global, a: &RegistrationArgs, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let d = ctx.profile.prover.as_ref().and_then(|p| p.direct.as_ref()).ok_or_else(|| {
        format!("profile \"{}\" has no [{}.prover.direct]: the endpoint a tab dials (bind = \"ip:port\", and public if another)", ctx.name, ctx.name)
    })?;
    let at = d.public.unwrap_or(d.bind);
    let mut rows = Vec::new();
    let links = registrations(&ctx, d, a.epochs)?;
    for (e, text) in &links {
        let from = e * pqtlsn_transport::wt::EPOCH_SECS;
        out.line(format!("epoch {e} (from {}): {text}", crate::out::iso_date(from)));
        rows.push(json!({ "epoch": e, "from_unix": from, "from": crate::out::iso_date(from), "registration": text }));
    }
    let now = pqtlsn_transport::registration::Link::parse(&links[0].1)?;
    out.note(format!(
        "each is good from its epoch's start to the end of the next epoch; a tab dials {at}{}; the seat page now: {}",
        now.wss.as_ref().map_or_else(String::new, |u| format!(" (and {u})")),
        seat_page_link(&now)
    ));
    if out.json() {
        println!(
            "{}",
            json!({ "address": at.to_string(), "wss_url": now.wss, "epoch_secs": pqtlsn_transport::wt::EPOCH_SECS, "registrations": rows })
        );
    }
    Ok(())
}

/// The keypair of `ctx`, made and funded when it is a local cluster's and does not exist yet.
fn keypair_made(ctx: &Ctx, out: &Out) -> Res<Keypair> {
    let path = profile::expand(&ctx.keypair_path()?);
    if path.exists() {
        return ctx.keypair();
    }
    if ctx.profile.cluster != ClusterName::Local {
        return Err(format!("{}: no keypair there (a keypair is made here only for a local cluster)", path.display()));
    }
    let k = crate::keys::new_keypair(&path)?;
    out.note(format!("made the keypair {} ({})", path.display(), b58(&k.address())));
    Ok(k)
}

/// Lamports a prover on a local cluster is given when it has less than a tenth of them.
const LOCAL_FUNDING: u64 = 10_000_000_000;

fn prover_run(g: &Global, a: RunArgs, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let kp = keypair_made(&ctx, out)?;
    let me = kp.address();
    if ctx.profile.cluster == ClusterName::Local && ctx.chain.balance(&me)? < LOCAL_FUNDING / 10 {
        ctx.chain.airdrop(&me, LOCAL_FUNDING)?;
        out.note(format!("{} funded with {} SOL (local cluster)", b58(&me), LOCAL_FUNDING / 1_000_000_000));
    }
    // The prover fee is paid into this account.
    let (token, create) = ctx.token_to("prover", &me, &me, out)?;
    if let Some(ix) = create {
        out.note(ctx.chain.send("create token account", &[ix], &[&kp])?.line());
    }
    let cfg = ctx.profile.prover.clone().unwrap_or_default();
    let names: Vec<String> = if cfg.seats.is_empty() {
        ctx.profile.seats.iter().filter(|(_, s)| s.account.is_some() && (s.tcp.is_some() || s.relay.is_some())).map(|(n, _)| n.clone()).collect()
    } else {
        cfg.seats.clone()
    };
    let mut seats = HashMap::new();
    for n in &names {
        let e = ctx.profile.seats.get(n).ok_or_else(|| format!("prover.seats names \"{n}\", which is not in [{}.seats]", ctx.name))?;
        let (addr, _) = ctx.seat(n)?;
        let kind = match (&e.tcp, &e.relay) {
            (Some(_), _) => policy::SeatKind::Daemon,
            (None, Some(_)) => policy::SeatKind::Browser,
            (None, None) => return Err(format!("seats.{n} says neither tcp nor relay: a prover cannot reach it")),
        };
        seats.insert(addr, (n.clone(), kind));
    }
    let direct = match &cfg.direct {
        Some(d) => Some(Direct::bind(&ctx, d, out)?),
        None => None,
    };
    if seats.is_empty() && direct.is_none() {
        return Err(format!(
            "profile \"{}\" has no seat a prover can reach (an entry with an account and tcp or relay) and no [{}.prover.direct] for tabs to dial",
            ctx.name, ctx.name
        ));
    }
    let only = a.requests.iter().map(|r| crate::net::addr("--request", r)).collect::<Res<Vec<_>>>()?;
    let seed = answer::prover_seed(&ctx, out)?;
    let pin = answer::prover_pin(&seed);
    out.note(format!(
        "prover {} (key pin {}) answers {}{} for at least {} DREGG (under the check {} declaring ChaCha20-Poly1305, {} declaring AES-128-GCM, with a bond up to {} DREGG), plus {} DREGG a started KiB of template, through {}; paid into {}",
        b58(&me),
        pqtlsn_crypto::hex(&pin),
        cfg.servers.as_ref().map_or_else(|| "any server".to_string(), |s| s.join(", ")),
        if only.is_empty() { String::new() } else { format!(" (request {} only)", only.iter().map(b58).collect::<Vec<_>>().join(", ")) },
        dregg(cfg.min_fee),
        dregg(cfg.min_fee.max(cfg.min_fee_checked)),
        dregg(cfg.min_fee.max(cfg.min_fee_checked_aes128)),
        dregg(cfg.max_bond),
        dregg(cfg.min_fee_per_kb),
        names.iter().cloned().chain(direct.as_ref().map(|d| format!("tabs that dial {}", d.at))).collect::<Vec<_>>().join(", "),
        b58(&token),
    ));
    if let Some(l) = profile::one_suite_floors_line(&cfg.one_suite_floors()) {
        out.note(format!("prover: {l}"));
    }
    let warm = warm_pool(&ctx, &cfg.warm, &seats, seed);
    out.note(match &warm {
        Some(w) => {
            let s = w.settings();
            format!(
                "warm: {} session{} prepared ahead with each of {} ({}), each held up to {}, within {} MiB ({} MiB a session)",
                s.sessions,
                if s.sessions == 1 { "" } else { "s" },
                w.seats().iter().map(|a| seats.get(a).map_or_else(|| b58(a), |(n, _)| n.clone())).collect::<Vec<_>>().join(", "),
                s.classes.iter().map(crate::warm::Class::name).collect::<Vec<_>>().join("; "),
                s.ttl.map_or_else(|| format!("the seat's limit less {} s", crate::warm::MARGIN.as_secs()), |t| format!("{} s", t.as_secs())),
                s.max_mb,
                s.classes.iter().map(crate::warm::Class::mib).max().unwrap_or(0),
            )
        }
        None if cfg.warm.sessions == 0 => "warm: none ([prover.warm] sessions = 0): every session is prepared after its request".to_string(),
        None => "warm: none (no seat it dials over tcp): every session is prepared after its request".to_string(),
    });
    let _relay = super::relay::beside(&ctx, &a.relay, crate::relay::Conflicts { seats: Vec::new(), prover: Some(me) }, out)?;
    let keep = KeepArgs { rounds: a.keep.rounds, every_s: a.keep.every_s.or(Some(cfg.poll_s)) };
    // A request that opens (or reopens) wakes the next round at once; the poll stays, for the
    // chores and for whenever the RPC's websocket is not there.
    let watch = pqtlsn_sol_seat::subscribe::Subscription::program(
        ctx.chain.rpc(),
        &ctx.base(),
        memcmp(&[(rq::STATE, &[rq::OPEN]), (rq::MODE, &[rq::MODE_POOL])]),
        "the program's open pool requests",
    );
    let mut p = Prover {
        ctx: &ctx,
        kp,
        me,
        cfg,
        seats,
        direct,
        mine: HashMap::new(),
        tried: HashMap::new(),
        skipped: HashMap::new(),
        attested: HashMap::new(),
        resumed: false,
        only,
        alternates: std::collections::VecDeque::new(),
        answer_failed: false,
        warm,
        watch,
        woken: None,
    };
    keeper::run(&mut p, &keep, out)
}

/// The pool `prover run` keeps by `[prover.warm]` (`w`): the authenticated engine's sessions (every
/// pool request's), one class per count of requests, prepared under this prover's key (`seed`)
/// with each seat of `seats` it dials over tcp; `None` with no session asked for or no such seat.
fn warm_pool(ctx: &Ctx, w: &profile::ProverWarm, seats: &HashMap<Address, (String, policy::SeatKind)>, seed: [u8; 32]) -> Option<crate::warm::Pool> {
    let mut dialed: Vec<crate::warm::Seat> =
        seats.iter().filter_map(|(a, (n, _))| Some(crate::warm::Seat { address: *a, tcp: ctx.profile.seats.get(n)?.tcp.clone()? })).collect();
    dialed.sort_by_key(|s| s.address);
    if w.sessions == 0 || dialed.is_empty() {
        return None;
    }
    // The suites in the operator's order, each for every count of requests: with each seat the pool
    // holds a later class only while every earlier one is held (`crate::warm`).
    let classes = w
        .suites
        .iter()
        .flat_map(|s| {
            w.requests.iter().map(move |&requests| crate::warm::Class {
                engine: pqtlsn_mpc::session::Engine::Authenticated,
                group: w.group.group(),
                suite: s.suite(),
                requests,
                max_request_len: w.max_request_len,
                // A pool request's answer is public (`policy::Rule::PoolSealed`).
                release: policy::Answer::Public.release(),
            })
        })
        .collect();
    let settings =
        crate::warm::Settings { sessions: w.sessions, ttl: (w.ttl_s > 0).then(|| Duration::from_secs(w.ttl_s)), max_mb: w.max_mb, classes };
    let view: std::sync::Arc<dyn pqtlsn_sol_seat::chain::ChainView> = ctx.chain.clone();
    Some(crate::warm::Pool::resident(view, seed, dialed, settings))
}

/// A request this prover tried: at which of its attempts ([`rq::ATTEMPT`]), its own failures,
/// consecutive transient contention/capacity refusals, when it may try again, when it last did,
/// the request's deadline (after which it is forgotten), and the slot a seat said it serves the
/// request again from, if one refused it so.
struct Tried {
    attempt: u32,
    failures: u32,
    /// Consecutive transient seat contention/capacity refusals on this attempt (drives capped
    /// exponential backoff without burning [`MAX_ATTEMPTS`]).
    busy: u32,
    next: Instant,
    last: Instant,
    deadline: u64,
    /// The slot from which a seat that refused the last try serves the request again
    /// ([`answer::Outcome::Later`]): that seat's endorsement of another session was outstanding.
    /// The request is tried again from it, and the refusal is not one of this prover's failures.
    back_at: Option<u64>,
}

/// Whether a failed attempt's error reports transient seat contention or capacity (`request busy`
/// or `busy`): retried with bounded exponential backoff until the request's deadline instead of
/// burning [`MAX_ATTEMPTS`].
fn is_busy_refusal(err: &str) -> bool {
    err.contains(pqtlsn_sol_seat::chain::REQUEST_BUSY_WHY)
        || err.contains(pqtlsn_mpc::daemon::BUSY_WHY)
        || err.contains(pqtlsn_sol_seat::chain::REQUEST_BUSY)
}

/// Backoff after `tries` consecutive transient busy/contention refusals: [`BUSY_RETRY`] doubling
/// up to [`BUSY_RETRY_MAX`].
fn busy_backoff(tries: u32) -> Duration {
    let shift = tries.saturating_sub(1).min(4);
    BUSY_RETRY.saturating_mul(1u32 << shift).min(BUSY_RETRY_MAX)
}

impl Tried {
    /// Prepare for trying `attempt` of a request with `deadline` at `now`.
    fn begin(&mut self, attempt: u32, deadline: u64, now: Instant) {
        if self.attempt != attempt {
            self.attempt = attempt;
            self.failures = 0;
            self.busy = 0;
        }
        self.deadline = deadline;
        self.last = now;
        self.next = now + RETRY;
        self.back_at = None;
    }

    /// Record the outcome of an attempt at `now`:
    /// - answered or lost: not tried again on this attempt (`u32::MAX`);
    /// - told by a seat when to come back (`back_at`): retry from that slot, not a failure;
    /// - transient seat contention/capacity refusal (`request busy` / `busy`): exponential backoff
    ///   bounded by the request's deadline, without counting toward [`MAX_ATTEMPTS`];
    /// - any other failure: retry after [`RETRY`], at most [`MAX_ATTEMPTS`] times.
    fn finish<T>(&mut self, result: &Res<T>, now: Instant) {
        self.last = now;
        match (result, self.back_at) {
            (_, Some(_)) => {
                self.busy = 0;
            }
            (Ok(_), None) => {
                self.failures = u32::MAX;
                self.busy = 0;
            }
            (Err(why), None) if is_busy_refusal(why) => {
                self.busy = self.busy.saturating_add(1);
                self.next = now + busy_backoff(self.busy);
            }
            (Err(_), None) => {
                self.failures = self.failures.saturating_add(1);
                self.busy = 0;
                self.next = now + RETRY;
            }
        }
    }

    /// Whether to try the request again at its attempt `attempt`, the cluster at `slot`: a later
    /// attempt than the one tried (the request was reopened) is new work; a request a seat said to
    /// come back to at a slot waits for that slot instead of [`RETRY`].
    fn again(&self, attempt: u32, slot: u64) -> bool {
        self.again_at(attempt, slot, Instant::now())
    }

    fn again_at(&self, attempt: u32, slot: u64, now: Instant) -> bool {
        if attempt != self.attempt {
            return true;
        }
        if self.deadline != 0 && slot >= self.deadline {
            return false;
        }
        match self.back_at {
            Some(at) => self.failures < MAX_ATTEMPTS && slot >= at,
            None => self.failures < MAX_ATTEMPTS && now >= self.next,
        }
    }
}

/// A request it failed on is tried again after this long, at most [`MAX_ATTEMPTS`] times, and
/// forgotten [`FORGET`] after the last try or at its deadline.
const RETRY: Duration = Duration::from_secs(60);
/// First backoff after a transient seat contention/capacity refusal (`request busy` / `busy`).
const BUSY_RETRY: Duration = Duration::from_secs(15);
/// Ceiling on exponential backoff for transient seat contention/capacity refusals.
const BUSY_RETRY_MAX: Duration = Duration::from_secs(240);
/// The most requests one round tries to answer: one it fails on gives way to the next best, so a
/// request nobody can serve (its seat gone) does not cost the round its work, and the chores owed
/// wait for at most this many failed attempts before the next round.
const ANSWERS_A_ROUND: usize = 4;
const MAX_ATTEMPTS: u32 = 3;
const FORGET: Duration = Duration::from_secs(3600);
/// Chores that failed this many times in a row are given up (and reported): an account the prover
/// cannot settle against is its operator's to look at.
const MAX_CHORE_FAILURES: u32 = 20;

struct Prover<'a> {
    ctx: &'a Ctx,
    kp: Keypair,
    me: Address,
    cfg: profile::Prover,
    /// The seats it proves through: name and what runs them.
    seats: HashMap<Address, (String, policy::SeatKind)>,
    /// The endpoint tabs dial (`[prover.direct]`).
    direct: Option<Direct>,
    /// Requests it committed and still owes something for, or holds an upload for, with the
    /// chores that failed in a row.
    mine: HashMap<Address, u32>,
    tried: HashMap<Address, Tried>,
    /// Why each request was last passed over (reported when it changes).
    skipped: HashMap<Address, String>,
    /// Seats a request lists that the profile has no entry for, looked up once each: whether the
    /// base program's attestation record of it names where it answers (an attested seat a keeper
    /// listed: reached there, `answer::reach`, its link key pinned by the seat account).
    attested: HashMap<Address, bool>,
    resumed: bool,
    /// `--request`: the only requests it answers (empty: any).
    only: Vec<Address>,
    /// This round's next choices after its best answer, best first: offered one at a time in place
    /// of an answer that failed.
    alternates: std::collections::VecDeque<Entry>,
    /// The entry just worked was an answer, and it failed.
    answer_failed: bool,
    /// The sessions it keeps prepared with its seats (`[prover.warm]`).
    warm: Option<crate::warm::Pool>,
    /// Its wake-up when a pool request opens or reopens (`programSubscribe`).
    watch: pqtlsn_sol_seat::subscribe::Subscription,
    /// When the last wait ended on a notification: wake-ups come at most one a [`WAKE_GAP`].
    woken: Option<Instant>,
}

/// The least time between two rounds a notification starts: however many requests open at once
/// (or however often a hostile requester writes one), the prover's own reads stay paced.
const WAKE_GAP: Duration = Duration::from_secs(1);

/// The endpoint `prover run` keeps open for seats in browser tabs, and where its registration is
/// kept for its operator to publish.
pub struct Direct {
    eps: std::sync::Arc<std::sync::Mutex<pqtlsn_cli::links::DirectEndpoints>>,
    /// The address its registration names.
    at: std::net::SocketAddr,
    wait: Duration,
    file: std::path::PathBuf,
    /// The link last written to `file` (`Link::text`).
    written: String,
}

impl Direct {
    /// Bind `[prover.direct]`'s endpoint `d` for the profile of `ctx`, and write its registration.
    pub fn bind(ctx: &Ctx, d: &profile::ProverDirect, out: &Out) -> Res<Self> {
        let args = direct_args(ctx, d)?;
        let admission = pqtlsn_transport::admission::Admission::new(pqtlsn_transport::admission::Bounds::default());
        let (eps, reg) = pqtlsn_cli::links::bind_endpoints(&args, &admission, pqtlsn_transport::pipe::Buffers::PROVER)?;
        let dir = profile::home().join(&ctx.name).join("prover-direct");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for l in &eps.leases {
            out.note(format!("the router forwards {} to this host ({}, renewed while this runs, removed at exit)", l.external(), l.method()));
        }
        let mut me = Self {
            eps: std::sync::Arc::new(std::sync::Mutex::new(eps)),
            at: reg.addr,
            wait: args.wait,
            file: dir.join("registration.hex"),
            written: String::new(),
        };
        me.refresh(out)?;
        Ok(me)
    }

    /// How a session reaches the tab that dials this endpoint: links taken until its wait passed.
    #[must_use]
    pub fn reach(&self) -> answer::Reach {
        answer::Reach::Listening(self.eps.clone(), self.wait)
    }

    /// The link written last (the registration's hex, or the fragment parameters naming its wss URL
    /// too), and the file it is kept in.
    #[must_use]
    pub fn registration(&self) -> (&str, &std::path::Path) {
        (&self.written, &self.file)
    }

    /// Write the endpoint's link when it changed (its certificate hashes turn every
    /// `pqtlsn_transport::wt::EPOCH_SECS`), and say so.
    fn refresh(&mut self, out: &Out) -> Res<()> {
        let link =
            self.eps.lock().unwrap_or_else(std::sync::PoisonError::into_inner).link().map_err(|e| format!("the direct endpoint's link: {e}"))?;
        let text = link.text();
        if text != self.written {
            pqtlsn_cli::links::write_private(&self.file, format!("{text}\n").as_bytes())?;
            out.note(format!(
                "tabs dial {} (WebTransport{}); link {text}, kept in {}: a tab seat's holder pastes it into the seat page ({}) and presses Serve",
                self.at,
                link.wss.as_ref().map_or_else(String::new, |u| format!(", and {u}")),
                self.file.display(),
                seat_page_link(&link),
            ));
            self.written = text;
        }
        Ok(())
    }
}

/// The seat of the request whose account is `d` that a tab dialing this prover's endpoint is
/// taken to be: with an endpoint (`direct`), a pool request that lists this prover (`me`) and
/// lists no seat of `seats` (the profile's) is served through the first seat it lists, whose
/// holder was told this prover's registration. The session runs only with the link whose far end
/// proves that seat's link key.
#[must_use]
pub fn tab_seat(seats: &HashMap<Address, (String, policy::SeatKind)>, direct: bool, me: &Address, d: &[u8]) -> Option<Address> {
    if !direct || !rq::provers(d).is_some_and(|p| p.contains(me)) {
        return None;
    }
    let listed = rq::seats(d)?;
    if listed.iter().any(|s| seats.contains_key(s)) {
        return None;
    }
    listed.first().copied()
}

/// One piece of work.
enum Entry {
    /// A chore for a request it committed or uploaded for.
    Chore(Address, Chore),
    /// A read or a write that failed while finding work (what, why): reported as a failed row,
    /// the work found beside it still done.
    Failed(String, String),
    /// Answer a pool request through these of its seats (as it lists them), at its attempt
    /// `attempt`, sending the template read from its template buffer.
    Answer { request: Address, url: String, template: Vec<u8>, fee: u64, attempt: u32, seats: Vec<Address> },
}

/// The engine of every session a prover runs.
const ENGINE: policy::Engine = policy::Engine::Authenticated;

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn key_at(d: &[u8], at: usize) -> Address {
    d.get(at..at + 32).and_then(|b| b.try_into().ok()).unwrap_or([0; 32])
}

fn u32_at(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
}

/// The request's URL as stored.
fn url_of(d: &[u8]) -> Option<String> {
    let n = usize::from(u16::from_le_bytes(d.get(rq::URL_LEN..rq::URL_LEN + 2)?.try_into().ok()?));
    String::from_utf8(d.get(rq::URL..rq::URL + n.min(rq::MAX_URL))?.to_vec()).ok()
}

/// Why this prover will not serve the request whose account is `d` at `slot`, `template` the
/// template its template buffer holds (`rq::request_template`: `None` when there is none that
/// checks), or the URL it asks and the listed seats it would run the session with, in the
/// request's order.
///
/// # Seam contract: prover to chain
///
/// *The prover guarantees:* it spends a session on a request (and under a check bonds its
/// commitment) only after this function took it: an open pool request this key may commit, at
/// least [`answer::SESSION_SLOTS`] before its deadline, at a fee and a bond its operator accepts,
/// whose policy the table takes ([`policy::request`]) and a session of its engine serves (the
/// engines the request allows included) over one of its listed seats that this prover reaches
/// and that is not struck from it ([`policy::servable_by`]), whose template is one this client
/// sends to its URL's host in the template's own bytes, and whose server identity is that host
/// with the pinned key.
///
/// *It assumes:* the view of the first RPC endpoint that answers (the RPC provider is trusted for the
/// chain). A view that lies can make it run a session for a request it cannot then commit; what
/// it commits is still only what its session with the seat produced.
pub fn servable(
    cfg: &profile::Prover,
    seats: &HashMap<Address, (String, policy::SeatKind)>,
    me: &Address,
    d: &[u8],
    template: Option<&[u8]>,
    slot: u64,
) -> Result<(String, Vec<Address>), String> {
    if !rq::is_request(d) {
        return Err("not a request of this layout".into());
    }
    if d[rq::MODE] != rq::MODE_POOL {
        return Err("not a pool request".into());
    }
    let policy = policy::Request::read(d).ok_or("a policy this build does not know")?;
    policy::request(&policy).map_err(|rule| rule.why().to_string())?;
    if d[rq::STATE] != rq::OPEN {
        return Err(format!("{}, not open", rq::state_name(d[rq::STATE])));
    }
    let deadline = u64_at(d, rq::DEADLINE_SLOT);
    let need = answer::session_slots(d[rq::N_REQUESTS]);
    if slot.saturating_add(need) >= deadline {
        return Err(format!("within {need} slots of its deadline {deadline}: no time for a session"));
    }
    match rq::commit_from(d, me) {
        None => return Err("lists other provers".into()),
        Some(from) if slot < from => return Err(format!("lists this prover after its first: its window passes at slot {from}")),
        Some(_) => {}
    }
    // The least it takes, by the rule every party prices with: its session floor (the greater
    // one under the check) and each started KiB of the template.
    let fee = u64_at(d, rq::PROVER_FEE);
    let floor = cfg.floors().floor(Asked::of_request(d).ok_or("not a request of this layout")?);
    if fee < floor.total {
        let terms = if d[rq::PROVER_PAY] == rq::PAY_ON_MATCH { " (paid only on a match)" } else { "" };
        return Err(format!("prover fee {} DREGG{terms} below {}", dregg(fee), answer::floor_line(&floor)));
    }
    if rq::check(d).unwrap_or(0) & rq::CHECK_TAGS != 0 {
        let bond = rq::bond(d).unwrap_or(u64::MAX);
        if bond > cfg.max_bond {
            return Err(format!("a checked request: its commitment posts a bond of {} DREGG, above max_bond {}", dregg(bond), dregg(cfg.max_bond)));
        }
    }
    let url = url_of(d).ok_or("no URL")?;
    let u = pqtlsn_cli::notarize::parse_https_url(&url)?;
    if cfg.servers.as_ref().is_some_and(|s| !s.iter().any(|h| h.eq_ignore_ascii_case(&u.host))) {
        return Err(format!("server {} not served", u.host));
    }
    let template = template.ok_or("no template buffer holding the template it names")?;
    let list = pqtlsn_cli::notarize::Request::of_templates(&u, template).map_err(|e| format!("its template: {e}"))?;
    if list.len() != usize::from(d[rq::N_REQUESTS]) {
        return Err(format!("its template lists {} requests, not the {} it names", list.len(), d[rq::N_REQUESTS]));
    }
    // The statement names the URL's host and the key the server presents; the program checks it
    // against SERVER_ID at Commit.
    let id = pqtlsn_wire::digest::server_id(&pqtlsn_crypto::keccak::Keccak256, u.host.as_bytes(), &key_at(d, rq::SPKI_SHA256));
    if id != Some(key_at(d, rq::SERVER_ID)) {
        return Err("its SERVER_ID is not its URL's host with its pinned key".into());
    }
    let listed = rq::seats(d).ok_or("no seats listed")?;
    let reached: Vec<&Address> = listed.iter().filter(|s| seats.contains_key(*s)).collect();
    if reached.is_empty() {
        return Err("lists no seat this prover reaches".into());
    }
    let live: Vec<&Address> = reached.into_iter().filter(|s| !rq::struck(d, s)).collect();
    if live.is_empty() {
        return Err("every seat it lists that this prover reaches is struck from it (it endorsed and did not release)".into());
    }
    let mine: Vec<Address> = live.iter().filter(|s| policy::servable_by(&policy, ENGINE, seats[**s].1)).map(|s| **s).collect();
    if mine.is_empty() {
        return Err(format!(
            "it allows the {} engines: no session of this prover's {} engine serves its policy over the seats it lists that this prover reaches",
            policy.engines.name(),
            ENGINE.name()
        ));
    }
    Ok((url, mine))
}

impl Prover<'_> {
    /// The program's requests in `filters` (getProgramAccounts memcmp filters): discovery only,
    /// each read back before it is acted on.
    fn list(&self, filters: &[(usize, &[u8])]) -> Res<Vec<(Address, Vec<u8>)>> {
        self.ctx.chain.program_accounts(&self.ctx.base(), memcmp(filters))
    }
}

/// The memcmp filters (JSON) of the program's request accounts with `filters` (offset, bytes): the
/// request magic first. What discovery lists and what its subscription wakes on.
fn memcmp(filters: &[(usize, &[u8])]) -> Value {
    std::iter::once((0, &rq::MAGIC[..]))
        .chain(filters.iter().copied())
        .map(|(offset, bytes)| json!({"memcmp": {"offset": offset, "bytes": b58_any(bytes)}}))
        .collect()
}

/// Bytes as base58 (a memcmp filter's).
fn b58_any(b: &[u8]) -> String {
    pqtlsn_sol_seat::chain::base58(b)
}

impl Keeper for Prover<'_> {
    type Entry = Entry;
    const EVERY_S: u64 = 5;

    /// The chores owed first, each read on its own; then new work. A read that fails is a failed
    /// row of its own ([`Entry::Failed`]) and never hides the chores already found.
    fn wanted(&mut self, out: &Out) -> Res<Vec<Entry>> {
        let mut wanted = Vec::new();
        for e in self.watch.events() {
            out.note(e);
        }
        if let Some(w) = &self.warm {
            for e in w.events() {
                out.note(e.line());
            }
        }
        if let Some(d) = &mut self.direct {
            if let Err(e) = d.refresh(out) {
                wanted.push(Entry::Failed("registration".into(), e));
            }
        }
        let program = self.ctx.base();
        // What an earlier run left: every request this key committed, and every pool request
        // still on-chain beside which this key holds an upload (a run that stopped between its
        // upload and its commitment).
        if !self.resumed {
            let found = self.list(&[(rq::SUBMITTER, &self.me)]).and_then(|committed| {
                let pool = self.list(&[(rq::MODE, &[rq::MODE_POOL])])?;
                let buffers: Vec<Address> = pool.iter().map(|(k, _)| pqtlsn_sol_seat::commit::buffer(&program, &self.me, k)).collect();
                let mut held = Vec::new();
                for (keys, accounts) in pool.chunks(100).zip(buffers.chunks(100)) {
                    let got = self.ctx.chain.accounts(accounts)?;
                    held.extend(keys.iter().zip(got).filter(|(_, a)| a.is_some()).map(|((k, _), _)| *k));
                }
                Ok(committed.into_iter().map(|(k, _)| k).chain(held).collect::<Vec<_>>())
            });
            match found {
                Ok(keys) => {
                    for k in keys {
                        self.mine.entry(k).or_insert(0);
                    }
                    self.resumed = true;
                }
                Err(e) => wanted.push(Entry::Failed("resume".into(), format!("listing this key's requests and uploads: {e}"))),
            }
        }
        let slot = self.ctx.chain.slot()?;
        let keys: Vec<Address> = self.mine.keys().copied().collect();
        for key in keys {
            let read = || -> Res<(Option<Vec<u8>>, bool)> {
                let d = self.ctx.chain.account(&key)?.filter(|a| a.owner == program).map(|a| a.data);
                Ok((d, self.ctx.chain.account(&pqtlsn_sol_seat::commit::buffer(&program, &self.me, &key))?.is_some()))
            };
            let (d, buffer) = match read() {
                Ok(x) => x,
                Err(e) => {
                    wanted.push(Entry::Failed(b58(&key), format!("reading a request it committed: {e}")));
                    continue;
                }
            };
            match chore(Role::Prover, &self.me, d.as_deref(), slot, buffer) {
                Chore::Wait => {}
                Chore::Done => {
                    self.mine.remove(&key);
                }
                c => wanted.push(Entry::Chore(key, c)),
            }
        }
        self.tried.retain(|_, t| slot <= t.deadline && t.last.elapsed() < FORGET);
        // What this key can bond: a checked request whose bond is more is passed over before any
        // session is spent on it.
        let funds = match self.ctx.token_of(&self.me).and_then(|t| self.ctx.chain.account(&t)) {
            Ok(a) => a.filter(|a| a.owner == crate::TOKEN_2022).map_or(0, |a| crate::token::amount(&a.data)),
            Err(e) => {
                wanted.push(Entry::Failed("funds".into(), format!("reading this key's DREGG account: {e}")));
                0
            }
        };
        // Every request it would answer, with its fee: the best is this round's answer, the next
        // ones its alternates.
        let mut answers: Vec<(u64, Entry)> = Vec::new();
        let open = self.list(&[(rq::STATE, &[rq::OPEN]), (rq::MODE, &[rq::MODE_POOL])]).and_then(|listed| {
            // Each request's template buffer, read beside it.
            let buffers: Vec<Address> =
                listed.iter().map(|(k, d)| self.ctx.ix().map(|ix| ix.pdas.template(&key_at(d, rq::REQUESTER), k))).collect::<Res<_>>()?;
            let read = self.ctx.chain.accounts(&buffers)?;
            Ok(listed.into_iter().zip(read).map(|((k, d), b)| (k, d, b.filter(|b| b.owner == program).map(|b| b.data))).collect::<Vec<_>>())
        });
        match open {
            Err(e) => wanted.push(Entry::Failed("discovery".into(), format!("listing pool requests: {e}"))),
            Ok(listed) => {
                let mut unknown: Vec<Address> = Vec::new();
                for s in listed.iter().flat_map(|(_, d, _)| rq::seats(d).unwrap_or_default().to_vec()) {
                    if !self.seats.contains_key(&s) && !self.attested.contains_key(&s) && !unknown.contains(&s) {
                        unknown.push(s);
                    }
                }
                for chunk in unknown.chunks(100) {
                    let records: Vec<Address> = chunk.iter().map(|s| crate::attest::attestation_address(&program, s)).collect();
                    match self.ctx.chain.accounts(&records) {
                        Ok(got) => {
                            for (s, a) in chunk.iter().zip(got) {
                                let at = a.filter(|a| a.owner == program).and_then(|a| crate::sentry::record_endpoint(&a.data));
                                self.attested.insert(*s, at.is_some());
                            }
                        }
                        Err(e) => wanted.push(Entry::Failed("discovery".into(), format!("reading attestation records: {e}"))),
                    }
                }
                for (key, d, buffer) in listed {
                    if !self.only.is_empty() && !self.only.contains(&key) {
                        continue;
                    }
                    let attempt = u32_at(&d, rq::ATTEMPT);
                    if self.tried.get(&key).is_some_and(|t| !t.again(attempt, slot)) {
                        continue;
                    }
                    let template = buffer.as_deref().and_then(|b| rq::request_template(&pqtlsn_crypto::keccak::Keccak256, &key, &d, b));
                    // The requester chose the URL: its host must resolve to public addresses only.
                    // A tab that dials this prover's endpoint is one more seat it reaches, and so is
                    // a listed attested seat whose record names where it answers.
                    let tab = tab_seat(&self.seats, self.direct.is_some(), &self.me, &d);
                    let attested: Vec<Address> =
                        rq::seats(&d).unwrap_or_default().iter().copied().filter(|s| self.attested.get(s) == Some(&true)).collect();
                    let more;
                    let reached = if tab.is_none() && attested.is_empty() {
                        &self.seats
                    } else {
                        more = self
                            .seats
                            .clone()
                            .into_iter()
                            .chain(tab.map(|t| (t, ("a tab dialing this prover".to_string(), policy::SeatKind::Browser))))
                            .chain(
                                attested.into_iter().map(|s| (s, ("an attested seat, where its record says".to_string(), policy::SeatKind::Daemon))),
                            )
                            .collect::<HashMap<_, _>>();
                        &more
                    };
                    let r = servable(&self.cfg, reached, &self.me, &d, template, slot).and_then(|(url, seats)| {
                        let bond = rq::bond(&d).unwrap_or(0);
                        if bond > funds {
                            return Err(format!("its commitment posts a bond of {} DREGG; this key holds {}", dregg(bond), dregg(funds)));
                        }
                        let u = pqtlsn_cli::notarize::parse_https_url(&url)?;
                        pqtlsn_cli::public::resolve_public(&u.host, u.port).map(|_| (url, seats))
                    });
                    match r {
                        Ok((url, seats)) => {
                            let fee = u64_at(&d, rq::PROVER_FEE);
                            let template = template.map(<[u8]>::to_vec).unwrap_or_default();
                            answers.push((fee, Entry::Answer { request: key, url, template, fee, attempt, seats }));
                        }
                        Err(why) => {
                            if self.skipped.insert(key, why.clone()).as_deref() != Some(why.as_str()) {
                                out.note(format!("{}  passed over: {why}", b58(&key)));
                            }
                        }
                    }
                }
            }
        }
        // The best-paid first; of equal fees, the first listed.
        answers.sort_by_key(|a| std::cmp::Reverse(a.0));
        let mut answers = answers.into_iter().map(|(_, e)| e).take(ANSWERS_A_ROUND);
        wanted.extend(answers.next());
        self.alternates = answers.collect();
        self.answer_failed = false;
        Ok(wanted)
    }

    /// Until the next poll, or until a pool request opens or reopens (a notification of its
    /// subscription, the first since the last round included), at most one a [`WAKE_GAP`].
    fn idle(&mut self, d: Duration, out: &Out) {
        let end = Instant::now() + d;
        if let Some(gap) = self.woken.and_then(|t| WAKE_GAP.checked_sub(t.elapsed())) {
            std::thread::sleep(gap.min(d));
        }
        let left = end.saturating_duration_since(Instant::now());
        self.woken = (self.watch.wait(left) == pqtlsn_sol_seat::subscribe::Woken::Notified).then(Instant::now);
        if self.woken.is_some() {
            out.note("a pool request opened or changed: looking now");
        }
    }

    fn instead_of_failed(&mut self) -> Option<Entry> {
        if std::mem::take(&mut self.answer_failed) {
            self.alternates.pop_front()
        } else {
            None
        }
    }

    fn label(&self, e: &Entry) -> String {
        match e {
            Entry::Chore(k, _) | Entry::Answer { request: k, .. } => b58(k),
            Entry::Failed(what, _) => what.clone(),
        }
    }

    fn work(&mut self, e: Entry, out: &Out) -> Res<Value> {
        match e {
            Entry::Failed(_, why) => Err(why),
            Entry::Chore(key, c) => {
                let r = send_chore(self.ctx, &self.kp, &key, c, out);
                let failures = self.mine.entry(key).or_insert(0);
                match r {
                    Ok(landed) => {
                        *failures = 0;
                        let what = match c {
                            Chore::Open => "opened",
                            Chore::Reopen => "reopened (its seat did not release; its bond back)",
                            Chore::Settle => "settled",
                            Chore::CloseBuffer => "buffer closed",
                            Chore::Wait | Chore::Done => "nothing",
                        };
                        Ok(
                            json!({"request": b58(&key), "chore": what, "line": what, "landed": landed.iter().map(crate::net::Landed::json).collect::<Vec<_>>()}),
                        )
                    }
                    Err(e) => {
                        *failures += 1;
                        if *failures >= MAX_CHORE_FAILURES {
                            self.mine.remove(&key);
                            return Err(format!("{e} (given up after {MAX_CHORE_FAILURES} tries)"));
                        }
                        Err(e)
                    }
                }
            }
            Entry::Answer { request, url, template, fee, attempt, seats } => {
                // Until it is answered or lost, a failure here gives way to the round's next choice.
                self.answer_failed = true;
                let deadline = self.ctx.chain.account(&request)?.map_or(0, |a| u64_at(&a.data, rq::DEADLINE_SLOT));
                let now = Instant::now();
                let t = self.tried.entry(request).or_insert(Tried { attempt, failures: 0, busy: 0, next: now, last: now, deadline, back_at: None });
                t.begin(attempt, deadline, now);
                let r = self.answer_one(&request, &url, &template, fee, seats, out);
                self.answer_failed = r.is_err();
                if let Some(t) = self.tried.get_mut(&request) {
                    t.finish(&r, Instant::now());
                }
                r
            }
        }
    }
}

impl Prover<'_> {
    /// Answer `request` through `seats`, sending `template`, or lose it to a commitment that
    /// landed first. Whatever happens, the request is followed afterwards for what this key is
    /// owed or holds there (its settlement, an upload left behind).
    fn answer_one(&mut self, request: &Address, url: &str, template: &[u8], fee: u64, seats: Vec<Address>, out: &Out) -> Res<Value> {
        let ctx = self.ctx;
        let d = crate::finish::request(ctx, request)?;
        let mut list = pqtlsn_cli::notarize::Request::of_templates(&pqtlsn_cli::notarize::parse_https_url(url)?, template)?;
        // Resolved and checked once; every connection below dials these addresses.
        let pin = pqtlsn_cli::public::resolve_public(&list[0].url.host, list[0].url.port)?;
        for r in &mut list {
            r.url.pin.clone_from(&pin);
        }
        let server = &list[0].url;
        // The server presents the pinned key now, at the public addresses checked: otherwise the
        // session could never be committed.
        let pinned = key_at(&d, rq::SPKI_SHA256);
        let presented = answer::server_key_at(server, &answer::server_roots(ctx)?)?;
        if presented != pinned {
            return Err(format!(
                "{} presents the key {}, not the {} the request pins",
                server.host,
                pqtlsn_crypto::hex(&presented),
                pqtlsn_crypto::hex(&pinned)
            ));
        }
        let q = Question {
            requests: list,
            query: Vec::new(),
            seats,
            pool: None,
            seat_fee: None,
            deadline_slots: None,
            limits: None,
            check: None,
            spki_sha256: Some(pinned),
            template: Some(key_at(&d, rq::TEMPLATE)),
            sealed_to: None,
        };
        // A seat the profile has no entry for, and no attestation record naming where it answers,
        // is a tab that dials this prover's endpoint.
        let reach_by = match (q.seats.as_slice(), &self.direct) {
            ([s], Some(d)) if !self.seats.contains_key(s) && self.attested.get(s) != Some(&true) => Some(d.reach()),
            _ => None,
        };
        // Its settlement and its buffer's close ride with its last `Open` when they fit.
        let outcome = answer::attempt(
            ctx,
            request,
            &q,
            reach_by,
            pqtlsn_mpc::session::Engine::Authenticated,
            Some(crate::finish::Finish::Prover),
            self.warm.as_ref(),
            out,
        );
        self.mine.entry(*request).or_insert(0);
        match outcome? {
            answer::Outcome::Lost { by } => Ok(json!({
                "request": b58(request),
                "lost_to": b58(&by),
                "line": format!("lost: {} committed it first; this upload closed, nothing else moved", b58(&by)),
            })),
            // A seat holds its endorsement of another session of the request: tried again from the
            // slot it named, and the round goes on with its next choice meanwhile.
            answer::Outcome::Later { until, why } => {
                if let Some(t) = self.tried.get_mut(request) {
                    t.back_at = Some(until);
                }
                Err(format!("{why}; tried again from slot {until}"))
            }
            answer::Outcome::Answered(ans) => {
                // Paid now if the program takes the settlement (an opened answer concludes at once),
                // unless the last `Open` carried it.
                let settled = if ans.finished { Ok(Vec::new()) } else { crate::finish::settle_as(ctx, &self.kp, request, false, out) };
                let mut row = ans.json();
                row["prover_fee"] = fee.into();
                row["settled"] = settled.is_ok().into();
                row["line"] = format!(
                    "answered for {} DREGG through seat {}{}  {} {}  {}",
                    dregg(fee),
                    b58(&ans.seat),
                    if ans.prepared { " (a session prepared ahead)" } else { "" },
                    ans.line(),
                    ans.state_name,
                    match &settled {
                        Ok(_) => "settled".to_string(),
                        Err(e) => format!("not settled yet ({e})"),
                    }
                )
                .into();
                Ok(row)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_wire::fees::Floors;

    const SEAT: [u8; 32] = [5; 32];

    fn cfg() -> profile::Prover {
        profile::Prover {
            min_fee: 100,
            min_fee_checked: 0,
            min_fee_per_kb: 0,
            servers: Some(vec!["api.kraken.com".into()]),
            ..profile::Prover::default()
        }
    }

    fn seats() -> HashMap<Address, (String, policy::SeatKind)> {
        HashMap::from([(SEAT, ("mine".to_string(), policy::SeatKind::Daemon))])
    }

    /// The template of a plain GET of `url`, as its template buffer holds it.
    fn template(url: &str) -> Vec<u8> {
        pqtlsn_cli::notarize::Request::get(url).unwrap().template().unwrap().0
    }

    fn request(url: &str) -> Vec<u8> {
        let mut d = vec![0u8; rq::HEAD_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::OPEN;
        d[rq::MODE] = rq::MODE_POOL;
        // A pool request is authenticated-only (policy::Rule::PoolAnyEngine).
        d[rq::ENGINES] = rq::ENGINES_AUTHENTICATED_ONLY;
        d[rq::SUITE] = rq::SUITE_CHACHA20_POLY1305;
        d[rq::N_SEATS] = 1;
        // One request, declaring the response a session's floor covers (`Asked::plain`).
        d[rq::N_REQUESTS] = 1;
        d[rq::MAX_RESPONSE_RECORDS..rq::MAX_RESPONSE_RECORDS + 2].copy_from_slice(&3u16.to_le_bytes());
        d[rq::MAX_RESPONSE_BYTES..rq::MAX_RESPONSE_BYTES + 4].copy_from_slice(&(5u32 * 1024).to_le_bytes());
        d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&1000u64.to_le_bytes());
        d[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&100u64.to_le_bytes());
        d[rq::SEATS..rq::SEATS + 32].copy_from_slice(&SEAT);
        d[rq::URL_LEN..rq::URL_LEN + 2].copy_from_slice(&(url.len() as u16).to_le_bytes());
        d[rq::URL..rq::URL + url.len()].copy_from_slice(url.as_bytes());
        let r = pqtlsn_cli::notarize::Request::get(url).unwrap();
        let t = r.template().unwrap().0;
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&pqtlsn_tls::request::template_digest(&t));
        d[rq::TEMPLATE_LEN..rq::TEMPLATE_LEN + 2].copy_from_slice(&(t.len() as u16).to_le_bytes());
        d[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32].copy_from_slice(&[0x5b; 32]);
        let id = pqtlsn_wire::digest::server_id(&pqtlsn_crypto::keccak::Keccak256, r.url.host.as_bytes(), &[0x5b; 32]).unwrap();
        d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&id);
        d
    }

    /// Every refusal names its cause, the table's among them, and every pool policy the program
    /// takes is one this prover serves over either kind of seat.
    #[test]
    fn serves_only_what_it_is_configured_and_able_to() {
        let (c, s, me) = (cfg(), seats(), [1; 32]);
        let url = "https://api.kraken.com/0/public/Time";
        let (ok, tpl) = (request(url), template(url));
        assert_eq!(servable(&c, &s, &me, &ok, Some(&tpl), 10).unwrap(), (url.to_string(), vec![SEAT]));
        // A session must have room before the deadline.
        assert!(servable(&c, &s, &me, &ok, Some(&tpl), 1000 - answer::SESSION_SLOTS - 1).is_ok());
        assert!(servable(&c, &s, &me, &ok, Some(&tpl), 1000 - answer::SESSION_SLOTS).unwrap_err().contains("deadline"));
        let mut cheap = ok.clone();
        cheap[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&99u64.to_le_bytes());
        assert!(servable(&c, &s, &me, &cheap, Some(&tpl), 10).unwrap_err().contains("below"));
        let listing = |provers: &[Address]| {
            let mut d = ok.clone();
            d[rq::N_PROVERS] = provers.len() as u8;
            for (i, p) in provers.iter().enumerate() {
                d[rq::PROVERS + 32 * i..rq::PROVERS + 32 * (i + 1)].copy_from_slice(p);
            }
            d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&5_000u64.to_le_bytes());
            d
        };
        assert!(servable(&c, &s, &me, &listing(&[[2; 32]]), Some(&tpl), 10).unwrap_err().contains("other provers"));
        assert!(servable(&c, &s, &me, &listing(&[me]), Some(&tpl), 10).is_ok());
        // Listed after another: passed over until the first's window has passed (opened at slot 0).
        let fallback = listing(&[[2; 32], me]);
        let edge = rq::PROVER_WINDOW_SLOTS;
        assert!(servable(&c, &s, &me, &fallback, Some(&tpl), edge - 1).unwrap_err().contains(&format!("passes at slot {edge}")));
        assert!(servable(&c, &s, &me, &fallback, Some(&tpl), edge).is_ok());
        // The template comes from its buffer, in the form this client sends: none (no buffer, or
        // one that does not check), one with a hole, or one for another host, is passed over; a
        // POST with headers and a body of kilobytes is served.
        assert!(servable(&c, &s, &me, &ok, None, 10).unwrap_err().contains("template buffer"));
        let held = pqtlsn_cli::notarize::Request {
            headers: vec!["X-Key: k".into()],
            redact_headers: vec!["X-Key".into()],
            ..pqtlsn_cli::notarize::Request::get(url).unwrap()
        };
        assert!(servable(&c, &s, &me, &ok, Some(&held.template().unwrap().0), 10).unwrap_err().contains("template"));
        assert!(servable(&c, &s, &me, &ok, Some(&template("https://example.com/x")), 10).unwrap_err().contains("template"));
        let post = pqtlsn_cli::notarize::Request {
            headers: vec!["Content-Type: application/json".into()],
            data: Some(vec![b' '; 12_000]),
            ..pqtlsn_cli::notarize::Request::get(url).unwrap()
        };
        assert!(servable(&c, &s, &me, &ok, Some(&post.template().unwrap().0), 10).is_ok());
        // A struck seat is no seat to run a session with.
        let mut struck = ok.clone();
        struck[rq::STRUCK] = 1;
        assert!(servable(&c, &s, &me, &struck, Some(&tpl), 10).unwrap_err().contains("struck"));
        // The per-kB floor: a template's every started KiB at min_fee_per_kb, on top of min_fee.
        let kb = profile::Prover { min_fee: 40, min_fee_per_kb: 60, ..cfg() };
        assert!(servable(&kb, &s, &me, &ok, Some(&tpl), 10).is_ok(), "40 + 60 for one started KiB: the fee of 100");
        let mut big = ok.clone();
        big[rq::TEMPLATE_LEN..rq::TEMPLATE_LEN + 2].copy_from_slice(&1025u16.to_le_bytes());
        assert!(servable(&kb, &s, &me, &big, Some(&tpl), 10).unwrap_err().contains("min_fee_per_kb"), "two started KiB: 160");
        let mut seat = ok.clone();
        seat[rq::SEATS] ^= 1;
        assert!(servable(&c, &s, &me, &seat, Some(&tpl), 10).unwrap_err().contains("seat"));
        // Any of its seats: a request listing an unknown seat first and this prover's second is
        // served through the second alone.
        let mut two = ok.clone();
        two[rq::N_SEATS] = 2;
        two[rq::SEATS..rq::SEATS + 32].copy_from_slice(&[6; 32]);
        two[rq::SEATS + 32..rq::SEATS + 64].copy_from_slice(&SEAT);
        assert_eq!(servable(&c, &s, &me, &two, Some(&tpl), 10).unwrap().1, vec![SEAT]);
        assert!(servable(&c, &s, &me, &request("https://example.com/x"), Some(&tpl), 10).unwrap_err().contains("not served"));
        let mut id = ok.clone();
        id[rq::SERVER_ID] ^= 1;
        assert!(servable(&c, &s, &me, &id, Some(&tpl), 10).unwrap_err().contains("SERVER_ID"));
        let mut own = ok.clone();
        own[rq::MODE] = rq::MODE_SELF;
        assert!(servable(&c, &s, &me, &own, Some(&tpl), 10).is_err());
        // Only an open request: one committed (by anyone) is no session's.
        let mut committed = ok.clone();
        committed[rq::STATE] = rq::COMMITTED;
        assert!(servable(&c, &s, &me, &committed, Some(&tpl), 10).unwrap_err().contains("not open"));
        // A checked request: served with the stock profile's bond, priced at min_fee_checked.
        let mut checked = ok.clone();
        checked[rq::CHECK] = rq::CHECK_TAGS;
        let stock_seat = Floors::SEAT.floor(Asked::of_request(&checked).unwrap()).total;
        checked[rq::SEAT_FEE..rq::SEAT_FEE + 8].copy_from_slice(&stock_seat.to_le_bytes());
        checked[rq::BUILDER_ON_SEAT..rq::BUILDER_ON_SEAT + 8].copy_from_slice(&rq::builder_share(stock_seat).to_le_bytes());
        assert!(servable(&c, &s, &me, &checked, Some(&tpl), 10).is_ok(), "the default max_bond covers a stock seat fee's bond");
        assert!(servable(&profile::Prover { max_bond: rq::bond(&checked).unwrap() - 1, ..cfg() }, &s, &me, &checked, Some(&tpl), 10)
            .unwrap_err()
            .contains("bond"));
        let pricey = profile::Prover { min_fee_checked: 101, ..cfg() };
        assert!(servable(&pricey, &s, &me, &checked, Some(&tpl), 10).unwrap_err().contains("min_fee_checked"));
        assert!(servable(&pricey, &s, &me, &ok, Some(&tpl), 10).is_ok(), "min_fee_checked does not price an unchecked request");
        // The table judges the policy: a pool request allowing either engine is the program's refusal.
        let mut any = ok;
        any[rq::ENGINES] = rq::ENGINES_ANY;
        assert_eq!(servable(&c, &s, &me, &any, Some(&tpl), 10).unwrap_err(), policy::Rule::PoolAnyEngine.why());
        for r in policy::Request::all().filter(|r| r.mode == policy::Mode::Pool && policy::request(r).is_ok()) {
            for kind in [policy::SeatKind::Daemon, policy::SeatKind::Browser] {
                assert!(policy::servable_by(&r, ENGINE, kind), "{r:?} over a {} seat: never served", kind.name());
            }
        }
    }

    /// With an endpoint tabs dial, a pool request that lists this prover and lists no seat of the
    /// profile is served through its first listed seat, a browser seat, which the table serves
    /// under this prover's engine; one open to any prover, one listing others, or one listing a seat
    /// the profile reaches is not, and without the endpoint none is.
    #[test]
    fn a_tab_seat_is_served_only_for_a_request_that_lists_this_prover() {
        let (c, me) = (cfg(), [1; 32]);
        let url = "https://api.kraken.com/0/public/Time";
        let tpl = template(url);
        let none = HashMap::new();
        let mut d = request(url);
        let tab = [9; 32];
        d[rq::SEATS..rq::SEATS + 32].copy_from_slice(&tab);
        assert_eq!(tab_seat(&none, true, &me, &d), None, "open to any prover: no tab dials an unnamed one");
        d[rq::N_PROVERS] = 1;
        d[rq::PROVERS..rq::PROVERS + 32].copy_from_slice(&me);
        assert_eq!(tab_seat(&none, true, &me, &d), Some(tab));
        assert_eq!(tab_seat(&none, false, &me, &d), None, "no endpoint: nothing dials it");
        assert_eq!(tab_seat(&none, true, &[2; 32], &d), None, "lists another prover");
        let mut both = d.clone();
        both[rq::N_SEATS] = 2;
        both[rq::SEATS + 32..rq::SEATS + 64].copy_from_slice(&SEAT);
        assert_eq!(tab_seat(&seats(), true, &me, &both), None, "a seat the profile reaches is dialed instead");
        let with_tab: HashMap<_, _> = [(tab, ("tab".to_string(), policy::SeatKind::Browser))].into();
        assert_eq!(servable(&c, &with_tab, &me, &d, Some(&tpl), 10).unwrap().1, vec![tab]);
        assert!(servable(&c, &none, &me, &d, Some(&tpl), 10).unwrap_err().contains("reaches"), "without the tab: passed over");
    }

    /// A `[prover]` section that names no `max_bond` gets the default, as `Prover::default()` does:
    /// the stock daemon serves checked requests, up to a stock seat's fee for the longest template
    /// a pool request carries.
    #[test]
    fn a_profile_without_max_bond_bonds_by_default() {
        let p: profile::Prover = toml::from_str("min_fee = 5").unwrap();
        assert_eq!((p.min_fee, p.max_bond), (5, profile::Prover::default().max_bond));
        let longest = Floors::SEAT.floor(Asked { template_len: rq::MAX_TEMPLATE, ..Asked::plain(true) }).total;
        assert!(p.max_bond >= longest + rq::builder_share(longest), "{longest}");
    }

    /// A stock prover daemon prices a pool request by its template's size: a 12 kB template
    /// offered the fees a client offers by default for a 1 kB one is passed over, and so refused
    /// by a stock seat at its hello (`check_seat_fee` on the profile's stock seat floors); the
    /// fees the client offers by default for the 12 kB template are taken by both.
    #[test]
    fn a_twelve_kilobyte_pool_request_is_priced_by_its_size() {
        use pqtlsn_sol_seat::chain::{check_seat_fee, Registration};
        let (s, me) = (seats(), [1; 32]);
        let url = "https://api.kraken.com/0/public/Time";
        let post = pqtlsn_cli::notarize::Request {
            headers: vec!["Content-Type: application/json".into()],
            data: Some(vec![b' '; 12_000]),
            ..pqtlsn_cli::notarize::Request::get(url).unwrap()
        };
        let tpl = post.template().unwrap().0;
        let mut d = request(url);
        d[rq::CHECK] = rq::CHECK_TAGS;
        d[rq::TEMPLATE_LEN..rq::TEMPLATE_LEN + 2].copy_from_slice(&(tpl.len() as u16).to_le_bytes());
        let offer = |d: &mut Vec<u8>, template_len: usize| {
            let (seat, prover) = answer::default_fees(&[profile::Seat::default().floors()], true, Asked { template_len, ..Asked::plain(true) });
            let (seat, prover) = (seat.total, prover.unwrap().total);
            d[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&prover.to_le_bytes());
            d[rq::SEAT_FEE..rq::SEAT_FEE + 8].copy_from_slice(&seat.to_le_bytes());
            d[rq::BUILDER_ON_SEAT..rq::BUILDER_ON_SEAT + 8].copy_from_slice(&rq::builder_share(seat).to_le_bytes());
        };
        let stock = profile::Prover::default();
        let seat = profile::Seat::default().floors();
        offer(&mut d, 1_000);
        let why = servable(&stock, &s, &me, &d, Some(&tpl), 10).unwrap_err();
        assert!(why.contains("below") && why.contains("min_fee_per_kb"), "{why}");
        assert!(check_seat_fee(&Registration::read(&d).unwrap(), &seat).is_err(), "a stock seat refuses it too");
        offer(&mut d, tpl.len());
        assert!(servable(&stock, &s, &me, &d, Some(&tpl), 10).is_ok(), "the client's default for 12 kB");
        assert!(check_seat_fee(&Registration::read(&d).unwrap(), &seat).is_ok());
    }

    /// The group's options are consistent.
    #[test]
    fn the_prover_group_is_consistent() {
        use clap::CommandFactory;
        #[derive(clap::Parser)]
        struct T {
            #[command(subcommand)]
            c: Cmd,
        }
        T::command().debug_assert();
    }

    /// A request it failed on is tried again after RETRY, a bounded number of times; one it
    /// answered or lost is tried again only once reopened.
    #[test]
    fn a_failed_request_is_tried_again_a_bounded_number_of_times() {
        let now = Instant::now();
        let t = |failures: u32, next: Instant| Tried { attempt: 0, failures, busy: 0, next, last: now, deadline: 0, back_at: None };
        assert!(t(0, now).again(0, 0) && t(2, now).again(0, 0));
        assert!(!t(3, now).again(0, 0), "bounded");
        assert!(!t(0, now + RETRY).again(0, 0), "not before RETRY");
        assert!(!t(u32::MAX, now).again(0, 0), "answered: not again at this attempt");
        assert!(t(u32::MAX, now + RETRY).again(1, 0), "reopened: the next attempt is new work");
        // A seat said when to come back: from that slot, whatever RETRY says, and not before.
        let told = Tried { back_at: Some(500), ..t(1, now + RETRY) };
        assert!(!told.again(0, 499) && told.again(0, 500), "from the slot the seat named");
        assert!(Tried { back_at: Some(500), ..t(0, now) }.again(1, 0), "reopened: at once");
    }

    /// F-02: consecutive `"request busy"` / `"busy"` contention refusals apply capped exponential
    /// backoff bounded by the request's deadline and never burn `MAX_ATTEMPTS` to permanently
    /// abandon an unexpired open request.
    #[test]
    fn transient_busy_refusals_back_off_without_permanent_abandonment() {
        let deadline = 5_000;
        let mut clock = Instant::now();
        let mut t = Tried { attempt: 0, failures: 0, busy: 0, next: clock, last: clock, deadline, back_at: None };
        let req_busy = format!("request X: no session committed it: seat S: refused: {}", pqtlsn_sol_seat::chain::REQUEST_BUSY_WHY);
        let seat_busy = format!("request X: no session committed it: seat S: refused: {}", pqtlsn_mpc::daemon::BUSY_WHY);
        let literal_busy = "seat S: request busy".to_string();

        // Four consecutive busy polls (and a fifth hitting the cap) never increment `failures`
        // and stay retryable before the request's deadline.
        let expected_waits =
            [Duration::from_secs(15), Duration::from_secs(30), Duration::from_secs(60), Duration::from_secs(120), Duration::from_secs(240)];
        let errors = [&req_busy, &req_busy, &seat_busy, &req_busy, &literal_busy];
        for (i, (err, wait)) in errors.iter().zip(expected_waits).enumerate() {
            assert!(t.again_at(0, 100 + i as u64 * 10, clock), "poll {}: retryable before deadline", i + 1);
            t.begin(0, deadline, clock);
            t.finish::<()>(&Err((*err).clone()), clock);
            assert_eq!(t.failures, 0, "poll {}: busy refusal must not burn MAX_ATTEMPTS", i + 1);
            assert_eq!(t.busy, (i + 1) as u32);
            assert!(!t.again_at(0, 100 + i as u64 * 10, clock + wait - Duration::from_secs(1)), "poll {}: backs off for {wait:?}", i + 1);
            clock += wait;
            assert!(t.again_at(0, 100 + i as u64 * 10, clock), "poll {}: retryable once backoff elapsed", i + 1);
        }

        // Bounded by the request's deadline: once `slot >= deadline`, retries stop.
        assert!(!t.again_at(0, deadline, clock), "stops at deadline");

        // Genuine non-busy failures still count toward MAX_ATTEMPTS = 3 and stop afterwards.
        for f in 1..=MAX_ATTEMPTS {
            t.begin(0, deadline, clock);
            t.finish::<()>(&Err("request X: no session committed it: seat S: connection refused".into()), clock);
            assert_eq!(t.failures, f);
            assert_eq!(t.busy, 0);
            clock += RETRY;
        }
        assert!(!t.again_at(0, 400, clock), "non-busy failures still stop after MAX_ATTEMPTS");
        assert!(t.again_at(1, 400, clock), "reopened attempt starts fresh");
    }
}
