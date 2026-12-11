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
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Answer pool requests for their prover fee, through the profile's seats, until stopped.
    ///
    /// Each round it first finishes what it owes for the requests it claimed (opens a released
    /// response, settles once the program takes it, closes its buffers, the orphan of a lapsed
    /// claim included), then claims the best-paying pool request it is willing and able to serve
    /// and answers it: the session with the request's seat, the commitment, the seat's release,
    /// the answer opened and settled. One line per claim, answer and chore; `--json`, one object
    /// per line as it happens.
    ///
    /// What it serves is `[<profile>.prover]`: `min_fee` and `max_bond` (DREGG base units),
    /// `servers` (absent: any), `seats` (names in the profile; absent: every seat it can reach),
    /// `poll_s`. Without that section: any fee, no checked request, every seat. It creates its
    /// keypair's DREGG account if missing, and on a local cluster a keypair file that does not
    /// exist yet, funded.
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
        "prover {} (key pin {}) answers {} for at least {} DREGG through {}; paid into {}{}",
        b58(&me),
        pqtlsn_crypto::hex(&pin),
        cfg.servers.as_ref().map_or_else(|| "any server".to_string(), |s| s.join(", ")),
        dregg(cfg.min_fee),
        names.join(", "),
        b58(&token),
        if cfg.max_bond > 0 { format!("; checked requests with a bond up to {} DREGG", dregg(cfg.max_bond)) } else { String::new() }
    ));
    let claims = profile::home().join(&ctx.name).join(format!("prover-{}.claims", b58(&me)));
    let mine = read_claims(&claims)?;
    let keep = KeepArgs { rounds: a.keep.rounds, every_s: a.keep.every_s.or(Some(cfg.poll_s)) };
    let mut p = Prover { ctx: &ctx, kp, me, cfg, seats, mine, claims, tried: HashMap::new(), skipped: HashMap::new(), resumed: false };
    keeper::run(&mut p, &keep, out)
}

/// The requests a prover claimed and still owes something for, kept across runs (one address a
/// line): a claim that lapsed and was reopened names this key nowhere on-chain, and its upload's
/// rent is still this key's.
/// No file is no claims; a file it cannot read, or a line that is not an address, is an error (a
/// claim forgotten is rent and a bond nobody collects).
fn read_claims(path: &std::path::Path) -> Res<HashMap<Address, u32>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| crate::net::addr("claim", l.trim()).map(|a| (a, 0)).map_err(|e| format!("{}: {e}", path.display())))
        .collect()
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
    /// Requests it claimed and still owes something for, with the chores that failed in a row.
    mine: HashMap<Address, u32>,
    claims: PathBuf,
    tried: HashMap<Address, Tried>,
    /// Why each request was last passed over (reported when it changes).
    skipped: HashMap<Address, String>,
    resumed: bool,
}

/// One piece of work.
enum Entry {
    /// A chore for a request it claimed.
    Chore(Address, Chore),
    /// A read or a write that failed while finding work (what, why): reported as a failed row,
    /// the work found beside it still done.
    Failed(String, String),
    /// Claim and answer a pool request.
    Answer { request: Address, url: String, fee: u64 },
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

/// Why this prover will not serve the request whose account is `d` at `slot`, or the URL it asks.
///
/// # Seam contract: prover to chain
///
/// *The prover guarantees:* it claims (and under a check bonds for) a request only after this
/// function took it: a pool request, open or a lapsed claim, before its deadline, at a fee and a
/// bond its operator accepts, whose policy the table takes ([`policy::request`]) and a session of
/// its engine serves over the request's seat ([`policy::servable_by`]), whose template is the
/// plain GET of its URL and whose server identity is that URL's host with the pinned key.
///
/// *It assumes:* the view of the first RPC endpoint that answers (the RPC provider is trusted for the
/// chain). A view that lies can make it claim a request it
/// cannot then commit; what it commits is still only what its session with the seat produced.
fn servable(
    cfg: &profile::Prover,
    seats: &HashMap<Address, (String, policy::SeatKind)>,
    me: &Address,
    d: &[u8],
    slot: u64,
) -> Result<String, String> {
    if !rq::is_request(d) {
        return Err("not a request of this layout".into());
    }
    if d[rq::MODE] != rq::MODE_POOL {
        return Err("not a pool request".into());
    }
    let policy = policy::Request::read(d).ok_or("a policy this build does not know")?;
    policy::request(&policy).map_err(|rule| rule.why().to_string())?;
    if slot >= u64_at(d, rq::DEADLINE_SLOT) {
        return Err("past its deadline".into());
    }
    // A claim that lapsed with nothing sealed is open to the next claim, which reopens it.
    let lapsed = d[rq::STATE] == rq::CLAIMED && slot > u64_at(d, rq::CLAIM_SLOT).saturating_add(u64_at(d, rq::CLAIM_WINDOW));
    if d[rq::STATE] != rq::OPEN && !lapsed {
        return Err("neither open nor a lapsed claim".into());
    }
    let named = key_at(d, rq::PROVER);
    if named != [0; 32] && named != *me {
        return Err("names another prover".into());
    }
    let fee = u64_at(d, rq::PROVER_FEE);
    if fee < cfg.min_fee {
        let terms = if d[rq::PROVER_PAY] == rq::PAY_ON_MATCH { " (paid only on a match)" } else { "" };
        return Err(format!("prover fee {} DREGG{terms} below {}", dregg(fee), dregg(cfg.min_fee)));
    }
    if rq::check(d).unwrap_or(0) & rq::CHECK_TAGS != 0 {
        let bond = rq::bond(d).unwrap_or(u64::MAX);
        if bond > cfg.max_bond {
            return Err(format!("a checked request: its claim posts a bond of {} DREGG, above max_bond {}", dregg(bond), dregg(cfg.max_bond)));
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
    let (_, kind) = seats.get(&key_at(d, rq::SEAT)).ok_or("a seat this prover does not reach")?;
    if !policy::servable_by(&policy, ENGINE, *kind) {
        return Err(format!("no session of the {} engine serves its policy over this seat ({})", ENGINE.name(), kind.name()));
    }
    Ok(url)
}

impl Prover<'_> {
    /// The claims file rewritten whole: a temporary file beside it, renamed over it.
    fn save_claims(&self) -> Res<()> {
        let text: String = self.mine.keys().map(|k| format!("{}\n", b58(k))).collect();
        let at = |e: std::io::Error| format!("the claims file {}: {e}", self.claims.display());
        if let Some(dir) = self.claims.parent() {
            std::fs::create_dir_all(dir).map_err(at)?;
        }
        let tmp = self.claims.with_extension("claims.tmp");
        std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &self.claims)).map_err(at)
    }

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
        // What an earlier run claimed and did not finish: every request whose submitter is this
        // key, beside the claims file.
        if !self.resumed {
            match self.list(&[(rq::SUBMITTER, &self.me)]) {
                Ok(listed) => {
                    for (k, _) in listed {
                        self.mine.entry(k).or_insert(0);
                    }
                    self.resumed = true;
                    if let Err(e) = self.save_claims() {
                        wanted.push(Entry::Failed("claims".into(), e));
                    }
                }
                Err(e) => wanted.push(Entry::Failed("resume".into(), format!("listing this key's requests: {e}"))),
            }
        }
        let slot = self.ctx.chain.slot()?;
        let program = self.ctx.base();
        let keys: Vec<Address> = self.mine.keys().copied().collect();
        for key in keys {
            let read = || -> Res<(Option<Vec<u8>>, bool)> {
                let d = self.ctx.chain.account(&key)?.filter(|a| a.owner == program).map(|a| a.data);
                Ok((d, self.ctx.chain.account(&pqtlsn_sol_seat::commit::buffer(&program, &self.me, &key))?.is_some()))
            };
            let (d, buffer) = match read() {
                Ok(x) => x,
                Err(e) => {
                    wanted.push(Entry::Failed(b58(&key), format!("reading a claimed request: {e}")));
                    continue;
                }
            };
            match chore(Role::Prover, &self.me, d.as_deref(), slot, buffer) {
                Chore::Wait => {}
                Chore::Done => {
                    self.mine.remove(&key);
                    if let Err(e) = self.save_claims() {
                        wanted.push(Entry::Failed("claims".into(), e));
                    }
                }
                c => wanted.push(Entry::Chore(key, c)),
            }
        }
        self.tried.retain(|_, t| slot <= t.deadline && t.last.elapsed() < FORGET);
        let mut best: Option<(u64, Address, String)> = None;
        for state in [rq::OPEN, rq::CLAIMED] {
            let listed = match self.list(&[(rq::STATE, &[state]), (rq::MODE, &[rq::MODE_POOL])]) {
                Ok(l) => l,
                Err(e) => {
                    wanted.push(Entry::Failed("discovery".into(), format!("listing pool requests: {e}")));
                    continue;
                }
            };
            for (key, d) in listed {
                if self.tried.get(&key).is_some_and(|t| !t.again()) {
                    continue;
                }
                // The requester chose the URL: its host must resolve to public addresses only.
                let r = servable(&self.cfg, &self.seats, &self.me, &d, slot).and_then(|url| {
                    let u = pqtlsn_cli::notarize::parse_https_url(&url)?;
                    pqtlsn_cli::public::resolve_public(&u.host, u.port).map(|_| url)
                });
                match r {
                    Ok(url) => {
                        let fee = u64_at(&d, rq::PROVER_FEE);
                        if best.as_ref().is_none_or(|b| fee > b.0) {
                            best = Some((fee, key, url));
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
        if let Some((fee, request, url)) = best {
            wanted.push(Entry::Answer { request, url, fee });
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
                            let saved = self.save_claims().err().map_or_else(String::new, |s| format!("; {s}"));
                            return Err(format!("{e} (given up after {MAX_CHORE_FAILURES} tries){saved}"));
                        }
                        Err(e)
                    }
                }
            }
            Entry::Answer { request, url, fee } => {
                let deadline = self.ctx.chain.account(&request)?.map_or(0, |a| u64_at(&a.data, rq::DEADLINE_SLOT));
                let t = self.tried.entry(request).or_insert(Tried { failures: 0, next: Instant::now(), last: Instant::now(), deadline });
                (t.last, t.next) = (Instant::now(), Instant::now() + RETRY);
                let r = self.claim_and_answer(&request, &url, fee, out);
                if let Some(t) = self.tried.get_mut(&request) {
                    // Answered: never claimed again. Failed: again after RETRY, a bounded number of
                    // times (the claim lapses and any prover, this one included, may take it).
                    t.failures = if r.is_ok() { u32::MAX } else { t.failures.saturating_add(1) };
                }
                r
            }
        }
    }
}

impl Prover<'_> {
    fn claim_and_answer(&mut self, request: &Address, url: &str, fee: u64, out: &Out) -> Res<Value> {
        let ctx = self.ctx;
        let d = crate::finish::request(ctx, request)?;
        let mut r = pqtlsn_cli::notarize::Request::get(url)?;
        // Resolved and checked once; every connection below dials these addresses.
        r.url.pin = pqtlsn_cli::public::resolve_public(&r.url.host, r.url.port)?;
        // The server presents the pinned key now, at the public addresses checked: otherwise the
        // session could never be committed, and the claim (and its bond) would be for nothing.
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
        let ix = ctx.ix()?.claim_for(self.me, *request, &d).ok_or("not a request")?;
        out.note(ctx.chain.send("claim", &[ix], &[&self.kp])?.line());
        self.mine.insert(*request, 0);
        // Claimed: answer it even if the claim cannot be recorded (this run still owes its chores),
        // and fail the row after.
        let saved = self.save_claims();
        let q = Question {
            request: r,
            query: Vec::new(),
            seat: key_at(&d, rq::SEAT),
            pool: None,
            seat_fee: None,
            deadline_slots: None,
            check: policy::Check::Off,
            spki_sha256: Some(pinned),
            template: Some(key_at(&d, rq::TEMPLATE)),
        };
        let unsaved = saved.err();
        let ans = answer::answer(ctx, request, &q, out).map_err(|e| unsaved.as_ref().map_or_else(|| e.clone(), |s| format!("{e}; and {s}")))?;
        // Paid now if the program takes the settlement (an opened answer concludes at once).
        let settled = crate::finish::settle_as(ctx, &self.kp, request, false, out);
        let mut row = ans.json();
        row["prover_fee"] = fee.into();
        row["settled"] = settled.is_ok().into();
        row["line"] = format!(
            "claimed for {} DREGG  {} {}  {}",
            dregg(fee),
            ans.line(),
            ans.state_name,
            match &settled {
                Ok(_) => "settled".to_string(),
                Err(e) => format!("not settled yet ({e})"),
            }
        )
        .into();
        match unsaved {
            Some(s) => Err(format!("request {} {} (claimed and answered), but {s}", b58(request), ans.state_name)),
            None => Ok(row),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEAT: [u8; 32] = [5; 32];

    /// Audit #17: the claims file is what this key still owes for. No file is no claims; a file
    /// that cannot be read, or holds a line that is not an address, is an error rather than an
    /// empty set that forgets them.
    #[test]
    fn the_claims_file_is_read_or_refused() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-claims-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(read_claims(&dir.join("absent")).unwrap().is_empty());
        let a = [7u8; 32];
        let good = dir.join("good");
        std::fs::write(&good, format!("{}\n\n", b58(&a))).unwrap();
        assert_eq!(read_claims(&good).unwrap().keys().collect::<Vec<_>>(), vec![&a]);
        let bad = dir.join("bad");
        std::fs::write(&bad, format!("{}\nnot-an-address\n", b58(&a))).unwrap();
        assert!(read_claims(&bad).is_err(), "a malformed line");
        assert!(read_claims(&dir).is_err(), "a directory, not a file");
        std::fs::remove_dir_all(&dir).unwrap();
    }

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
        d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&1000u64.to_le_bytes());
        d[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&100u64.to_le_bytes());
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&SEAT);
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
        let ok = request("https://api.kraken.com/0/public/Time");
        assert_eq!(servable(&c, &s, &me, &ok, 10).unwrap(), "https://api.kraken.com/0/public/Time");
        assert!(servable(&c, &s, &me, &ok, 1000).unwrap_err().contains("deadline"));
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
        seat[rq::SEAT] ^= 1;
        assert!(servable(&c, &s, &me, &seat, 10).unwrap_err().contains("seat"));
        assert!(servable(&c, &s, &me, &request("https://example.com/x"), 10).unwrap_err().contains("not served"));
        let mut id = ok.clone();
        id[rq::SERVER_ID] ^= 1;
        assert!(servable(&c, &s, &me, &id, 10).unwrap_err().contains("SERVER_ID"));
        let mut own = ok.clone();
        own[rq::MODE] = rq::MODE_SELF;
        assert!(servable(&c, &s, &me, &own, 10).is_err());
        // A claim that lapsed unsealed is servable (the claim reopens it); one in its window, or
        // past the deadline, is not.
        let mut claimed = ok.clone();
        claimed[rq::STATE] = rq::CLAIMED;
        claimed[rq::CLAIM_SLOT..rq::CLAIM_SLOT + 8].copy_from_slice(&100u64.to_le_bytes());
        claimed[rq::CLAIM_WINDOW..rq::CLAIM_WINDOW + 8].copy_from_slice(&50u64.to_le_bytes());
        assert!(servable(&c, &s, &me, &claimed, 150).unwrap_err().contains("lapsed"));
        assert!(servable(&c, &s, &me, &claimed, 151).is_ok());
        // A checked request: served only with a bond the operator accepts (none by default).
        let mut checked = ok.clone();
        checked[rq::CHECK] = rq::CHECK_TAGS;
        checked[rq::SEAT_FEE..rq::SEAT_FEE + 8].copy_from_slice(&1_000u64.to_le_bytes());
        checked[rq::BUILDER_ON_SEAT..rq::BUILDER_ON_SEAT + 8].copy_from_slice(&50u64.to_le_bytes());
        assert!(servable(&c, &s, &me, &checked, 10).unwrap_err().contains("bond"));
        assert!(servable(&profile::Prover { max_bond: 1_050, ..cfg() }, &s, &me, &checked, 10).is_ok());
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
