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
use pqtlsn_sol_wire::policy;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Answer pool requests for their prover fee, through the profile's seats, until stopped.
    ///
    /// Each round it first finishes what it owes for the requests it committed (opens a released
    /// response, settles once the program takes it, closes its buffers), then answers the
    /// best-paying open pool request it is willing and able to serve: a session with one of the
    /// request's seats (the next tried if one refuses or stalls), its upload and its one `Commit`
    /// (with the bond, under the check), the seat's release, the answer opened and settled. Another
    /// prover's commitment landing first is a clean loss: its upload closed, nothing else moved. One
    /// line per answer, loss and chore; `--json`, one object per line as it happens.
    ///
    /// What it serves is `[<profile>.prover]`: `min_fee`, `min_fee_checked` and `max_bond` (DREGG
    /// base units), `servers` (absent: any), `seats` (names in the profile; absent: every seat it
    /// can reach), `poll_s`. Without that section: any fee, a bond up to 1,500 DREGG, every seat.
    /// It creates its keypair's DREGG account if missing, and on a local cluster a keypair file
    /// that does not exist yet, funded.
    Run(RunArgs),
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
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    match c {
        Cmd::Run(a) => prover_run(g, a, out),
        Cmd::Bridge(a) => bridge::run(g, a, out),
    }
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
    if seats.is_empty() {
        return Err(format!("profile \"{}\" has no seat a prover can reach (an entry with an account and tcp or relay)", ctx.name));
    }
    let pin = answer::prover_pin(&answer::prover_seed(&ctx, out)?);
    out.note(format!(
        "prover {} (key pin {}) answers {} for at least {} DREGG ({} under the check, with a bond up to {} DREGG) through {}; paid into {}",
        b58(&me),
        pqtlsn_crypto::hex(&pin),
        cfg.servers.as_ref().map_or_else(|| "any server".to_string(), |s| s.join(", ")),
        dregg(cfg.min_fee),
        dregg(cfg.min_fee.max(cfg.min_fee_checked)),
        dregg(cfg.max_bond),
        names.join(", "),
        b58(&token),
    ));
    let keep = KeepArgs { rounds: a.keep.rounds, every_s: a.keep.every_s.or(Some(cfg.poll_s)) };
    let mut p = Prover { ctx: &ctx, kp, me, cfg, seats, mine: HashMap::new(), tried: HashMap::new(), skipped: HashMap::new(), resumed: false };
    keeper::run(&mut p, &keep, out)
}

/// A request this prover tried: its own failures, when it may try again, when it last did, and
/// the request's deadline (after which it is forgotten).
struct Tried {
    failures: u32,
    next: Instant,
    last: Instant,
    deadline: u64,
}

impl Tried {
    fn again(&self) -> bool {
        self.failures < MAX_ATTEMPTS && Instant::now() >= self.next
    }
}

/// A request it failed on is tried again after this long, at most [`MAX_ATTEMPTS`] times, and
/// forgotten [`FORGET`] after the last try or at its deadline.
const RETRY: Duration = Duration::from_secs(60);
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
    /// Requests it committed and still owes something for, or holds an upload for, with the
    /// chores that failed in a row.
    mine: HashMap<Address, u32>,
    tried: HashMap<Address, Tried>,
    /// Why each request was last passed over (reported when it changes).
    skipped: HashMap<Address, String>,
    resumed: bool,
}

/// One piece of work.
enum Entry {
    /// A chore for a request it committed or uploaded for.
    Chore(Address, Chore),
    /// A read or a write that failed while finding work (what, why): reported as a failed row,
    /// the work found beside it still done.
    Failed(String, String),
    /// Answer a pool request through these of its seats (as it lists them).
    Answer { request: Address, url: String, fee: u64, seats: Vec<Address> },
}

/// The engine of every session a prover runs.
const ENGINE: policy::Engine = policy::Engine::Authenticated;

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn key_at(d: &[u8], at: usize) -> Address {
    d.get(at..at + 32).and_then(|b| b.try_into().ok()).unwrap_or([0; 32])
}

/// The request's URL as stored.
fn url_of(d: &[u8]) -> Option<String> {
    let n = usize::from(u16::from_le_bytes(d.get(rq::URL_LEN..rq::URL_LEN + 2)?.try_into().ok()?));
    String::from_utf8(d.get(rq::URL..rq::URL + n.min(rq::MAX_URL))?.to_vec()).ok()
}

/// The least prover fee this prover takes for the request whose account is `d`: `min_fee`, and
/// under the response check the greater of that and `min_fee_checked`.
fn fee_floor(cfg: &profile::Prover, d: &[u8]) -> u64 {
    if rq::check(d).unwrap_or(0) & rq::CHECK_TAGS == 0 {
        cfg.min_fee
    } else {
        cfg.min_fee.max(cfg.min_fee_checked)
    }
}

/// Why this prover will not serve the request whose account is `d` at `slot`, or the URL it asks
/// and the listed seats it would run the session with, in the request's order.
///
/// # Seam contract: prover to chain
///
/// *The prover guarantees:* it spends a session on a request (and under a check bonds its
/// commitment) only after this function took it: an open pool request this key may commit, at
/// least [`answer::SESSION_SLOTS`] before its deadline, at a fee and a bond its operator accepts,
/// whose policy the table takes ([`policy::request`]) and a session of its engine serves over one
/// of its listed seats this prover reaches ([`policy::servable_by`]), whose template is the plain
/// GET of its URL and whose server identity is that URL's host with the pinned key.
///
/// *It assumes:* the view of the first RPC endpoint that answers (the RPC provider is trusted for the
/// chain). A view that lies can make it run a session for a request it cannot then commit; what
/// it commits is still only what its session with the seat produced.
pub fn servable(
    cfg: &profile::Prover,
    seats: &HashMap<Address, (String, policy::SeatKind)>,
    me: &Address,
    d: &[u8],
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
    if slot.saturating_add(answer::SESSION_SLOTS) >= deadline {
        return Err(format!("within {} slots of its deadline {deadline}: no time for a session", answer::SESSION_SLOTS));
    }
    if !rq::may_commit(d, me) {
        return Err("names another prover".into());
    }
    let fee = u64_at(d, rq::PROVER_FEE);
    let floor = fee_floor(cfg, d);
    if fee < floor {
        let terms = if d[rq::PROVER_PAY] == rq::PAY_ON_MATCH { " (paid only on a match)" } else { "" };
        let checked = if floor > cfg.min_fee { " (min_fee_checked: a checked request)" } else { "" };
        return Err(format!("prover fee {} DREGG{terms} below {} DREGG{checked}", dregg(fee), dregg(floor)));
    }
    if rq::check(d).unwrap_or(0) & rq::CHECK_TAGS != 0 {
        let bond = rq::bond(d).unwrap_or(u64::MAX);
        if bond > cfg.max_bond {
            return Err(format!("a checked request: its commitment posts a bond of {} DREGG, above max_bond {}", dregg(bond), dregg(cfg.max_bond)));
        }
    }
    let url = url_of(d).ok_or("no URL")?;
    let r = pqtlsn_cli::notarize::Request::get(&url)?;
    if cfg.servers.as_ref().is_some_and(|s| !s.iter().any(|h| h.eq_ignore_ascii_case(&r.url.host))) {
        return Err(format!("server {} not served", r.url.host));
    }
    if pqtlsn_tls::request::template_digest(&r.template()?.0) != key_at(d, rq::TEMPLATE) {
        return Err("its template is not the plain GET of its URL".into());
    }
    // The statement names the URL's host and the key the server presents; the program checks it
    // against SERVER_ID at Commit.
    let id = pqtlsn_wire::digest::server_id(&pqtlsn_crypto::keccak::Keccak256, r.url.host.as_bytes(), &key_at(d, rq::SPKI_SHA256));
    if id != Some(key_at(d, rq::SERVER_ID)) {
        return Err("its SERVER_ID is not its URL's host with its pinned key".into());
    }
    let listed = rq::seats(d).ok_or("no seats listed")?;
    let reached: Vec<&Address> = listed.iter().filter(|s| seats.contains_key(*s)).collect();
    if reached.is_empty() {
        return Err("lists no seat this prover reaches".into());
    }
    let mine: Vec<Address> = reached.iter().filter(|s| policy::servable_by(&policy, ENGINE, seats[**s].1)).map(|s| **s).collect();
    if mine.is_empty() {
        return Err(format!("no session of the {} engine serves its policy over the seats it lists that this prover reaches", ENGINE.name()));
    }
    Ok((url, mine))
}

impl Prover<'_> {
    /// The program's requests in `filters` (getProgramAccounts memcmp filters): discovery only,
    /// each read back before it is acted on.
    fn list(&self, filters: &[(usize, &[u8])]) -> Res<Vec<(Address, Vec<u8>)>> {
        let f: Vec<Value> = std::iter::once((0, &rq::MAGIC[..]))
            .chain(filters.iter().copied())
            .map(|(offset, bytes)| json!({"memcmp": {"offset": offset, "bytes": b58_any(bytes)}}))
            .collect();
        self.ctx.chain.program_accounts(&self.ctx.base(), Value::Array(f))
    }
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
        let mut best: Option<(u64, Address, String, Vec<Address>)> = None;
        match self.list(&[(rq::STATE, &[rq::OPEN]), (rq::MODE, &[rq::MODE_POOL])]) {
            Err(e) => wanted.push(Entry::Failed("discovery".into(), format!("listing pool requests: {e}"))),
            Ok(listed) => {
                for (key, d) in listed {
                    if self.tried.get(&key).is_some_and(|t| !t.again()) {
                        continue;
                    }
                    // The requester chose the URL: its host must resolve to public addresses only.
                    let r = servable(&self.cfg, &self.seats, &self.me, &d, slot).and_then(|(url, seats)| {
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
                            if best.as_ref().is_none_or(|b| fee > b.0) {
                                best = Some((fee, key, url, seats));
                            }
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
        if let Some((fee, request, url, seats)) = best {
            wanted.push(Entry::Answer { request, url, fee, seats });
        }
        Ok(wanted)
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
            Entry::Answer { request, url, fee, seats } => {
                let deadline = self.ctx.chain.account(&request)?.map_or(0, |a| u64_at(&a.data, rq::DEADLINE_SLOT));
                let t = self.tried.entry(request).or_insert(Tried { failures: 0, next: Instant::now(), last: Instant::now(), deadline });
                (t.last, t.next) = (Instant::now(), Instant::now() + RETRY);
                let r = self.answer_one(&request, &url, fee, seats, out);
                if let Some(t) = self.tried.get_mut(&request) {
                    // Answered or lost: the request is committed, never tried again. Failed: again
                    // after RETRY, a bounded number of times, while it stays open.
                    t.failures = if r.is_ok() { u32::MAX } else { t.failures.saturating_add(1) };
                }
                r
            }
        }
    }
}

impl Prover<'_> {
    /// Answer `request` through `seats`, or lose it to a commitment that landed first. Whatever
    /// happens, the request is followed afterwards for what this key is owed or holds there (its
    /// settlement, an upload left behind).
    fn answer_one(&mut self, request: &Address, url: &str, fee: u64, seats: Vec<Address>, out: &Out) -> Res<Value> {
        let ctx = self.ctx;
        let d = crate::finish::request(ctx, request)?;
        let mut r = pqtlsn_cli::notarize::Request::get(url)?;
        // Resolved and checked once; every connection below dials these addresses.
        r.url.pin = pqtlsn_cli::public::resolve_public(&r.url.host, r.url.port)?;
        // The server presents the pinned key now, at the public addresses checked: otherwise the
        // session could never be committed.
        let pinned = key_at(&d, rq::SPKI_SHA256);
        let presented = answer::server_key_at(&r.url, &answer::server_roots(ctx)?)?;
        if presented != pinned {
            return Err(format!(
                "{} presents the key {}, not the {} the request pins",
                r.url.host,
                pqtlsn_crypto::hex(&presented),
                pqtlsn_crypto::hex(&pinned)
            ));
        }
        let q = Question {
            request: r,
            query: Vec::new(),
            seats,
            pool: None,
            seat_fee: None,
            deadline_slots: None,
            check: None,
            spki_sha256: Some(pinned),
            template: Some(key_at(&d, rq::TEMPLATE)),
        };
        let outcome = answer::attempt(ctx, request, &q, None, pqtlsn_mpc::session::Engine::Authenticated, out);
        self.mine.entry(*request).or_insert(0);
        match outcome? {
            answer::Outcome::Lost { by } => Ok(json!({
                "request": b58(request),
                "lost_to": b58(&by),
                "line": format!("lost: {} committed it first; this upload closed, nothing else moved", b58(&by)),
            })),
            answer::Outcome::Answered(ans) => {
                // Paid now if the program takes the settlement (an opened answer concludes at once).
                let settled = crate::finish::settle_as(ctx, &self.kp, request, false, out);
                let mut row = ans.json();
                row["prover_fee"] = fee.into();
                row["settled"] = settled.is_ok().into();
                row["line"] = format!(
                    "answered for {} DREGG through seat {}  {} {}  {}",
                    dregg(fee),
                    b58(&ans.seat),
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

    const SEAT: [u8; 32] = [5; 32];

    fn cfg() -> profile::Prover {
        profile::Prover { min_fee: 100, servers: Some(vec!["api.kraken.com".into()]), ..profile::Prover::default() }
    }

    fn seats() -> HashMap<Address, (String, policy::SeatKind)> {
        HashMap::from([(SEAT, ("mine".to_string(), policy::SeatKind::Daemon))])
    }

    fn request(url: &str) -> Vec<u8> {
        let mut d = vec![0u8; rq::HEAD_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::OPEN;
        d[rq::MODE] = rq::MODE_POOL;
        d[rq::N_SEATS] = 1;
        d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&1000u64.to_le_bytes());
        d[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&100u64.to_le_bytes());
        d[rq::SEATS..rq::SEATS + 32].copy_from_slice(&SEAT);
        d[rq::URL_LEN..rq::URL_LEN + 2].copy_from_slice(&(url.len() as u16).to_le_bytes());
        d[rq::URL..rq::URL + url.len()].copy_from_slice(url.as_bytes());
        let r = pqtlsn_cli::notarize::Request::get(url).unwrap();
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&pqtlsn_tls::request::template_digest(&r.template().unwrap().0));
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
        let ok = request(url);
        assert_eq!(servable(&c, &s, &me, &ok, 10).unwrap(), (url.to_string(), vec![SEAT]));
        // A session must have room before the deadline.
        assert!(servable(&c, &s, &me, &ok, 1000 - answer::SESSION_SLOTS - 1).is_ok());
        assert!(servable(&c, &s, &me, &ok, 1000 - answer::SESSION_SLOTS).unwrap_err().contains("deadline"));
        let mut cheap = ok.clone();
        cheap[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&99u64.to_le_bytes());
        assert!(servable(&c, &s, &me, &cheap, 10).unwrap_err().contains("below"));
        let mut other = ok.clone();
        other[rq::PROVER..rq::PROVER + 32].copy_from_slice(&[2; 32]);
        assert!(servable(&c, &s, &me, &other, 10).unwrap_err().contains("another prover"));
        let mut named = ok.clone();
        named[rq::PROVER..rq::PROVER + 32].copy_from_slice(&me);
        assert!(servable(&c, &s, &me, &named, 10).is_ok());
        let mut tpl = ok.clone();
        tpl[rq::TEMPLATE] ^= 1;
        assert!(servable(&c, &s, &me, &tpl, 10).unwrap_err().contains("template"));
        let mut seat = ok.clone();
        seat[rq::SEATS] ^= 1;
        assert!(servable(&c, &s, &me, &seat, 10).unwrap_err().contains("seat"));
        // Any of its seats: a request listing an unknown seat first and this prover's second is
        // served through the second alone.
        let mut two = ok.clone();
        two[rq::N_SEATS] = 2;
        two[rq::SEATS..rq::SEATS + 32].copy_from_slice(&[6; 32]);
        two[rq::SEATS + 32..rq::SEATS + 64].copy_from_slice(&SEAT);
        assert_eq!(servable(&c, &s, &me, &two, 10).unwrap().1, vec![SEAT]);
        assert!(servable(&c, &s, &me, &request("https://example.com/x"), 10).unwrap_err().contains("not served"));
        let mut id = ok.clone();
        id[rq::SERVER_ID] ^= 1;
        assert!(servable(&c, &s, &me, &id, 10).unwrap_err().contains("SERVER_ID"));
        let mut own = ok.clone();
        own[rq::MODE] = rq::MODE_SELF;
        assert!(servable(&c, &s, &me, &own, 10).is_err());
        // Only an open request: one committed (by anyone) is no session's.
        let mut committed = ok.clone();
        committed[rq::STATE] = rq::COMMITTED;
        assert!(servable(&c, &s, &me, &committed, 10).unwrap_err().contains("not open"));
        // A checked request: served with the stock profile's bond, priced at min_fee_checked.
        let mut checked = ok.clone();
        checked[rq::CHECK] = rq::CHECK_TAGS;
        checked[rq::SEAT_FEE..rq::SEAT_FEE + 8].copy_from_slice(&answer::SEAT_FEE.to_le_bytes());
        checked[rq::BUILDER_ON_SEAT..rq::BUILDER_ON_SEAT + 8].copy_from_slice(&rq::builder_share(answer::SEAT_FEE).to_le_bytes());
        assert!(servable(&c, &s, &me, &checked, 10).is_ok(), "the default max_bond covers a default seat fee's bond");
        assert!(servable(&profile::Prover { max_bond: rq::bond(&checked).unwrap() - 1, ..cfg() }, &s, &me, &checked, 10)
            .unwrap_err()
            .contains("bond"));
        let pricey = profile::Prover { min_fee_checked: 101, ..cfg() };
        assert!(servable(&pricey, &s, &me, &checked, 10).unwrap_err().contains("min_fee_checked"));
        assert!(servable(&pricey, &s, &me, &ok, 10).is_ok(), "min_fee_checked does not price an unchecked request");
        // The table judges the policy: a pool request with a tail is the program's refusal.
        let mut tail = ok;
        tail[rq::REQUEST_SHAPE] = rq::SHAPE_PROVER_TAIL;
        assert_eq!(servable(&c, &s, &me, &tail, 10).unwrap_err(), policy::Rule::PoolTail.why());
        for r in policy::Request::all().filter(|r| r.mode == policy::Mode::Pool && policy::request(r).is_ok()) {
            for kind in [policy::SeatKind::Daemon, policy::SeatKind::Browser] {
                assert!(policy::servable_by(&r, ENGINE, kind), "{r:?} over a {} seat: never served", kind.name());
            }
        }
    }

    /// A `[prover]` section that names no `max_bond` gets the default, as `Prover::default()` does:
    /// the stock daemon serves checked requests.
    #[test]
    fn a_profile_without_max_bond_bonds_by_default() {
        let p: profile::Prover = toml::from_str("min_fee = 5").unwrap();
        assert_eq!((p.min_fee, p.max_bond), (5, profile::Prover::default().max_bond));
        assert!(p.max_bond >= answer::SEAT_FEE + rq::builder_share(answer::SEAT_FEE));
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

    /// A request it failed on is tried again after RETRY, a bounded number of times.
    #[test]
    fn a_failed_request_is_tried_again_a_bounded_number_of_times() {
        let now = Instant::now();
        let t = |failures: u32, next: Instant| Tried { failures, next, last: now, deadline: 0 };
        assert!(t(0, now).again() && t(2, now).again());
        assert!(!t(3, now).again(), "bounded");
        assert!(!t(0, now + RETRY).again(), "not before RETRY");
        assert!(!t(u32::MAX, now).again(), "answered: never again");
    }
}
