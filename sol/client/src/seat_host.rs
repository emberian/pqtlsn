//! A seat this machine runs (`pqtlsn-sol seat run`): its keys directory, its releases posted and
//! what it is owed settled, both in this process through the profile's chain ([`crate::net::Chain`]).
//!
//! The keys directory of seat `<name>` of profile `<profile>` is
//! `$PQTLSN_SOL_HOME/<profile>/seat-<name>/`:
//!
//! - `link.seed`: the ML-DSA-87 key provers run their sessions with (its Keccak-256 is the seat
//!   account's `LINK_KEY`, its SHA3-256 the pin a receipt is checked against);
//! - `release.seed`: the Jorts Everyday80 key the seat account pins, of `jorts::SEAT_HEIGHT`
//!   (65,536 leaves), which signs endorsements, with its leaf journal beside it
//!   (`jorts-<key>.journal`, `pqtlsn_sol_seat::release_key::JortsSeat`) and its public tree
//!   (`jorts-<pk_seed>-h16.leaves`, `pqtlsn_sol_seat::release_key::cached_key`: made once, seconds
//!   on several cores, then read back by every command and restart);
//! - `releases-<seat>.journal`: each endorsed session's release token and masked secret, written by
//!   `seat run` before the endorsement is signed, read against the chain when it starts and every
//!   [`RECOVER_EVERY`] after, and dropped once nothing can release it
//!   (`pqtlsn_sol_seat::release_key::ReleaseJournal`, [`recovery`]);
//! - `signer.journal`: the statements a `seat signer` signed;
//! - during a rotation, `release.next.seed` and `release.next.expiry`; after it, the retired key
//!   as `release.<epoch>.seed`.

use crate::net::Chain;
use crate::profile::{self, Res};
use pqtlsn_mpc::error::{MpcError, Result as MpcResult};
use pqtlsn_sol_seat::chain::{base58, ChainView, Releaser};
use pqtlsn_sol_seat::release_key::{cached_key, JortsSeat, ReleaseJournal};
use pqtlsn_sol_seat::soltx::{Address, Keypair};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::jorts::SEAT_HEIGHT;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const LINK_SEED: &str = "link.seed";
pub const RELEASE_SEED: &str = "release.seed";
pub const NEXT_RELEASE_SEED: &str = "release.next.seed";
pub const NEXT_RELEASE_EXPIRY: &str = "release.next.expiry";
pub const SIGNER_JOURNAL: &str = "signer.journal";

/// Where the log lines of a running seat go (`pqtlsn_cli::daemon::Log`).
pub type Log = pqtlsn_cli::daemon::Log;

/// The keys directory `seat create` makes for seat `name` of profile `profile`.
#[must_use]
pub fn keys_dir(profile: &str, name: &str) -> PathBuf {
    profile::home().join(profile).join(format!("seat-{name}"))
}

/// A seat's keys, read from its directory.
pub struct Keys {
    pub dir: PathBuf,
    /// The link key's seed (ML-DSA-87).
    pub link: [u8; 32],
    /// The release key's seed (Jorts Everyday80).
    pub release: [u8; 32],
}

impl Keys {
    /// The seeds in `dir` (`~/` expanded); each must be owner-only.
    pub fn read(dir: &Path) -> Res<Self> {
        let dir = profile::expand(dir);
        Ok(Self { link: crate::keys::seed(&dir.join(LINK_SEED))?, release: crate::keys::seed(&dir.join(RELEASE_SEED))?, dir })
    }

    /// The link key (in this process).
    #[must_use]
    pub fn link_key(&self) -> pqtlsn_crypto::mldsa::SigningKey {
        pqtlsn_crypto::mldsa::SigningKey::from_seed(&self.link)
    }

    /// The release key's public key (`pk_seed || pk_root`), without opening its journal; its
    /// public tree is made and kept in the directory the first time ([`cached_key`]).
    pub fn release_public(&self) -> Res<[u8; 40]> {
        Ok(cached_key(&self.release, SEAT_HEIGHT, &self.dir)
            .map_err(|e| format!("{}: the release key's tree: {e}", self.dir.display()))?
            .public_key())
    }

    /// The public key of another release seed of this seat (a rotation's next key), its tree kept
    /// in the directory too.
    pub fn public_of(&self, seed: &[u8; 32]) -> Res<[u8; 40]> {
        Ok(cached_key(seed, SEAT_HEIGHT, &self.dir).map_err(|e| format!("{}: a release key's tree: {e}", self.dir.display()))?.public_key())
    }

    /// The release key with its journal, held by this process until it is dropped. A journal
    /// another process holds (a running `seat run` or `seat signer`) is an error naming it.
    pub fn release_key(&self) -> Res<JortsSeat> {
        let seed = self.dir.join(RELEASE_SEED);
        JortsSeat::beside(&self.release, &seed, SEAT_HEIGHT).map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                format!(
                    "{}: the release key's journal is held by another process (stop `seat run` or `seat signer` of this seat first)",
                    self.dir.display()
                )
            } else {
                format!("{}: the release key's journal: {e}", self.dir.display())
            }
        })
    }

    /// `(link key, Keccak-256 of it, SHA3-256 of it)`: what the seat account names, and the pin.
    #[must_use]
    pub fn link_forms(&self) -> (Vec<u8>, [u8; 32], [u8; 32]) {
        link_forms(&self.link_key().public_key())
    }
}

/// `(key, Keccak-256, SHA3-256)` of an ML-DSA-87 link key.
#[must_use]
pub fn link_forms(link: &[u8]) -> (Vec<u8>, [u8; 32], [u8; 32]) {
    (link.to_vec(), pqtlsn_sol_seat::chain::link_key_hash(link), pqtlsn_crypto::keccak::sha3_256(link))
}

/// Pairs of a prover key's SHA3-256 and the Solana address it claims with (`ChainSeat`'s
/// `prover_accounts`).
pub type ProverAccounts = Vec<([u8; 32], [u8; 32])>;

/// Work beside the daemon, handed its log (`pqtlsn_cli::daemon::Hooks::background`).
pub type Work = Box<dyn FnOnce(Log) + Send>;

/// A seat entry's `prover_accounts` as `ChainSeat` takes it; `None` when it lists none.
pub fn prover_accounts(name: &str, s: &profile::Seat) -> Res<Option<ProverAccounts>> {
    if s.prover_accounts.is_empty() {
        return Ok(None);
    }
    s.prover_accounts
        .iter()
        .map(|(k, a)| {
            let key = pqtlsn_crypto::parse_hex_array::<32>(k.trim()).ok_or_else(|| {
                format!("seats.{name}.prover_accounts: {k} is not a prover key's SHA3-256 (64 hex digits, the pin `prover run` prints)")
            })?;
            Ok((key, crate::net::addr(&format!("seats.{name}.prover_accounts.{k}"), a)?))
        })
        .collect::<Res<Vec<_>>>()
        .map(Some)
}

/// One structured log line (`pqtlsn_mpc::daemon::log_line`) with string fields.
pub fn say(log: &Log, ev: &str, fields: &[(&str, String)]) {
    let f: Vec<(&str, pqtlsn_mpc::daemon::LogValue)> = fields.iter().map(|(k, v)| (*k, v.clone().into())).collect();
    log(&pqtlsn_mpc::daemon::log_line(ev, &f));
}

/// The least priority fee a seat's release offers, in micro-lamports a compute unit, over the
/// profile's own when that is lower: the mainnet image's `priority_fee`, near the medium level on
/// mainnet (7,772 on 2026-12-10, `sol/DEPLOY.md`), so a release lands under load inside its window
/// (`RELEASE_WINDOW_SLOTS` after the commit-by slot), which nobody else can extend. It is paid on
/// the units the release asks: alone, what its simulation used and a margin (`net::Chain::send`;
/// 7,473-8,411 CU, about 100 lamports); with the first `Open` (its budget picked by simulation,
/// `TxReleaser`), the same: a small response's 60,331 CU asks 67,364 and pays 674 lamports.
pub const RELEASE_PRIORITY_FEE: u64 = 10_000;

/// The seat's releases, posted from this process through the profile's chain, paid by `payer`,
/// at the profile's priority fee or [`RELEASE_PRIORITY_FEE`], whichever is higher.
/// The first post of a request's release carries the request's first `Open` when the cluster takes
/// the pair in one transaction (`Ix::release_and_open_budget`, at the largest budget a simulation
/// fits); a repost, or a pair the cluster refuses, is the release alone. `pqtlsn_sol_seat::chain::post_until_seen` decides by the request account
/// whether it landed.
pub struct TxReleaser {
    pub chain: Arc<Chain>,
    pub payer: Arc<Keypair>,
    pub mint: Address,
    pub builder: Address,
    pub seat: Address,
    pub log: Log,
    sent_with_open: Mutex<HashSet<Address>>,
}

impl TxReleaser {
    #[must_use]
    pub fn new(chain: Arc<Chain>, payer: Arc<Keypair>, mint: Address, builder: Address, seat: Address, log: Log) -> Self {
        Self { chain, payer, mint, builder, seat, log, sent_with_open: Mutex::new(HashSet::new()) }
    }
}

impl TxReleaser {
    /// The release with the first `Open` of `request`, its budget the largest a simulation of the
    /// pair fits under the compute target (`pqtlsn_sol_seat::opening::pick`, from
    /// `open_budget_after_release`, capped by the rest of the response); `None` when the request
    /// has no buffer to open (or is sealed), cannot be read, or the pair is refused in simulation.
    fn pair(&self, ix: &crate::Ix, request: &[u8; 32], masked: &[u8; 32], token: &[u8; 32]) -> Option<[pqtlsn_sol_seat::soltx::Instruction; 2]> {
        let payer = self.payer.address();
        let d = self.chain.account(request).ok().flatten()?.data;
        ix.release_and_open(payer, *request, self.seat, masked, token, &d)?;
        let buffer: Address = d.get(rq::BUFFER..rq::BUFFER + 32)?.try_into().ok()?;
        let records = self.chain.account(&buffer).ok().flatten().map(|a| a.data).unwrap_or_default();
        let cap = records.get(rq::BUFFER_RECORDS..).and_then(|r| crate::finish::work_left(&d, r)).unwrap_or(u32::MAX);
        let model = crate::open_budget_after_release(*d.get(rq::SUITE)?, usize::from(*d.get(rq::N_QUERIES)?));
        let make = |b: u32| ix.release_and_open_budget(payer, *request, self.seat, masked, token, &d, b);
        let picked = pqtlsn_sol_seat::opening::pick(model, cap, None, |b| match make(b) {
            Some(both) => self.chain.simulate_units(&both, &[&self.payer]).unwrap_or_else(pqtlsn_sol_seat::opening::Sim::Refused),
            None => pqtlsn_sol_seat::opening::Sim::Refused("no buffer".into()),
        });
        match picked {
            Ok(p) => make(p.budget),
            Err(e) => {
                say(&self.log, "release_open_unsimulated", &[("request", base58(request)), ("error", e)]);
                None
            }
        }
    }
}

impl Releaser for TxReleaser {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], token: &[u8; 32]) -> MpcResult<()> {
        let ix = crate::Ix::new(self.chain.base_program(), self.mint, self.builder);
        let payer = self.payer.address();
        let fee = self.chain.priority_fee().max(RELEASE_PRIORITY_FEE);
        let first = self.sent_with_open.lock().map(|mut s| s.insert(*request)).unwrap_or(false);
        if first {
            if let Some(both) = self.pair(&ix, request, masked, token) {
                match self.chain.send_priced("release+open", &both, &[&self.payer], fee) {
                    Ok(l) => {
                        say(&self.log, "release_posted", &[("request", base58(request)), ("tx", l.line()), ("signature", base58(&l.signature))]);
                        return Ok(());
                    }
                    Err(e) => say(&self.log, "release_open_refused", &release_failure(request, &e)),
                }
            }
        }
        match self.chain.send_priced("release", &[ix.release(payer, *request, self.seat, masked, token)], &[&self.payer], fee) {
            Ok(l) => {
                say(&self.log, "release_posted", &[("request", base58(request)), ("tx", l.line()), ("signature", base58(&l.signature))]);
                Ok(())
            }
            Err(e) => {
                say(&self.log, "release_failed", &release_failure(request, &e));
                // The RPC's refusal, whole, when the chain refused it; otherwise (the endpoint
                // serves another cluster, the transaction does not build) the log has the words.
                Err(match e.cause {
                    Some(cause) => cause.into_mpc("posting the seat's release"),
                    None => MpcError::Protocol("posting the release (the seat's log names the cause)"),
                })
            }
        }
    }
}

/// A failed release's log fields: the request, the cause in words, and, when the chain refused or
/// failed it, the RPC's own words (its code and message, the program's error number and log line).
fn release_failure(request: &[u8; 32], e: &crate::net::SendError) -> Vec<(&'static str, String)> {
    let mut fields = vec![("request", base58(request)), ("error", e.words.clone())];
    if let Some(pqtlsn_sol_seat::soltx::TxError::Rpc(r) | pqtlsn_sol_seat::soltx::TxError::Failed(r)) = &e.cause {
        fields.push(("rpc", r.to_string()));
    }
    fields
}

/// The release journal of the seat account `seat` in its keys directory `dir`, opened (made the
/// first time), held by this process until it is dropped.
pub fn release_journal(dir: &Path, program: &Address, seat: &Address) -> Res<Arc<ReleaseJournal>> {
    let path = ReleaseJournal::path_in(&profile::expand(dir), seat);
    ReleaseJournal::open(&path, program, seat).map(Arc::new).map_err(|e| {
        if e.kind() == std::io::ErrorKind::WouldBlock {
            format!("{}: held by another process (a `seat run` of this seat is running)", path.display())
        } else {
            format!("{}: {e}", path.display())
        }
    })
}

/// How long the recovery waits before it reads the chain again after a read failed.
const RECOVERY_RETRY: Duration = Duration::from_secs(5);

/// How often the recovery reads the release journal against the chain while reads succeed: well
/// inside a release window (600 slots, some 240 s), which starts at the commit-by slot.
pub const RECOVER_EVERY: Duration = Duration::from_secs(30);

/// The seat's recovery, for the life of the process: a pass over `journal`
/// (`pqtlsn_sol_seat::chain::recover`) at start and every [`RECOVER_EVERY`] after (every
/// [`RECOVERY_RETRY`] while the chain cannot be read). So a session endorsed before a restart, or
/// one whose hold ended while the chain could not be read, is still released inside its window:
/// each authenticated-engine session whose request holds its commitment, or may still, and whose
/// release no hold of this process is posting, is waited for and released through `releaser` on
/// a thread of its own; and the line of every session nothing can release any more is dropped from
/// the journal. A log line for each pass that finds something, and one per release with its
/// outcome.
pub fn recovery(view: Arc<dyn ChainView>, journal: Arc<ReleaseJournal>, releaser: Arc<dyn Releaser>, poll: Duration) -> Work {
    Box::new(move |log: Log| loop {
        let pause = match pqtlsn_sol_seat::chain::recover(&journal, &*view) {
            Err(e) => {
                say(&log, "recovery_unread", &[("error", format!("{e:?}"))]);
                RECOVERY_RETRY
            }
            Ok(r) => {
                if !r.owed.is_empty() || r.forgotten > 0 {
                    say(&log, "recovery", &[("owed", r.owed.len().to_string()), ("forgotten", r.forgotten.to_string())]);
                }
                for (p, claim) in r.owed {
                    let (view, releaser, log) = (view.clone(), releaser.clone(), log.clone());
                    let _ = std::thread::Builder::new().name("recovery".into()).spawn(move || {
                        let request = base58(&p.endorsement.request);
                        match pqtlsn_sol_seat::chain::release_pending(&p, &*view, &*releaser, poll) {
                            Ok(()) => say(&log, "recovered_release", &[("request", request)]),
                            Err(e) => say(&log, "recovery_failed", &[("request", request), ("error", format!("{e:?}"))]),
                        }
                        // The next pass may take the session again, or drop its line.
                        drop(claim);
                    });
                }
                RECOVER_EVERY
            }
        };
        std::thread::sleep(pause);
    })
}

/// How often the settler looks at the seat's requests.
pub const SETTLE_EVERY: Duration = Duration::from_secs(60);

/// The requests that name `seat` and are not settled, read through `chain`.
pub fn unsettled_requests(chain: &Chain, seat: &Address) -> Res<Vec<(Address, Vec<u8>)>> {
    let filters = serde_json::json!([
        {"memcmp": {"offset": 0, "bytes": base58(&rq::MAGIC)}},
        {"memcmp": {"offset": rq::SEAT, "bytes": base58(seat)}},
        {"memcmp": {"offset": rq::SETTLED, "bytes": base58(&[0])}},
    ]);
    chain.program_accounts(&chain.base_program(), filters)
}

/// The seat's settler, for the life of `seat run`: every [`SETTLE_EVERY`] a [`settle_round`], paid
/// by `payer`, opening a released request for at most `open_lamports` (the seat entry's
/// `open_lamports`). One line per action, or per failure with its cause.
pub fn settle_loop(ctx: &crate::ctx::Ctx, seat: &Address, payer: &Keypair, open_lamports: u64, log: &Log) -> ! {
    let mut waiting: HashSet<Address> = HashSet::new();
    loop {
        waiting = settle_round(ctx, seat, payer, open_lamports, &waiting, log);
        std::thread::sleep(SETTLE_EVERY);
    }
}

/// One round of the seat's settler: it reads the requests that name `seat` and are not settled,
/// and for each that owes the seat something (`crate::finish::chore` for the seat) and was already
/// so on the round before (`waiting`: the requester and the prover act first, so the seat does not
/// race their transactions and pay for ones that fail, devnet 2026-12-11):
///
/// * a released request nobody has opened to its end is opened to its conclusion, `payer` paying,
///   when what the rest costs at most ([`crate::finish::open_cost`] at the profile's priority fee)
///   is within `open_lamports`; otherwise it is left (logged once a round), and settles after the
///   open grace paying nobody (docs/DESIGN.md §4: an unopened release pays the seat nothing). The
///   seat opens without first computing the outcome: the program decides it, and an outcome that
///   pays the seat nothing (NO_ANSWER without the check, INCOMPLETE) costs at most the same budget;
/// * a concluded one it is owed a fee by is settled.
///
/// Returns the requests to act on next round.
pub fn settle_round(
    ctx: &crate::ctx::Ctx,
    seat: &Address,
    payer: &Keypair,
    open_lamports: u64,
    waiting: &HashSet<Address>,
    log: &Log,
) -> HashSet<Address> {
    use crate::finish::{chore, Chore, Role};
    // The seat's own role ignores whose key reads it; the payer stands in.
    let me = payer.address();
    // Its progress notes go to stderr with the log; the outcome is the log line.
    let quiet = crate::out::Out::new(true);
    let mut next = HashSet::new();
    let (slot, requests) = match ctx.chain.slot().and_then(|slot| unsettled_requests(&ctx.chain, seat).map(|r| (slot, r))) {
        Ok(r) => r,
        Err(e) => {
            say(log, "settle_unread", &[("error", e)]);
            return waiting.clone();
        }
    };
    for (req, d) in requests {
        let todo = chore(Role::Seat, &me, Some(&d), slot, false);
        if !matches!(todo, Chore::Settle | Chore::Open) {
            continue;
        }
        if !waiting.contains(&req) {
            next.insert(req);
            continue;
        }
        let lines = |l: &[crate::net::Landed]| l.iter().map(crate::net::Landed::line).collect::<Vec<_>>().join("; ");
        if todo == Chore::Open {
            match open_within(ctx, payer, &req, &d, open_lamports, &quiet) {
                Ok(Ok(l)) => say(log, "opened", &[("request", base58(&req)), ("tx", lines(&l))]),
                Ok(Err((opens, lamports))) => {
                    say(
                        log,
                        "open_over_budget",
                        &[
                            ("request", base58(&req)),
                            ("opens", opens.to_string()),
                            ("lamports", lamports.to_string()),
                            ("open_lamports", open_lamports.to_string()),
                        ],
                    );
                    next.insert(req);
                }
                Err(e) => {
                    say(log, "open_failed", &[("request", base58(&req)), ("error", e)]);
                    next.insert(req);
                }
            }
            continue;
        }
        match crate::finish::settle_as(ctx, payer, &req, false, &quiet) {
            Ok(l) => say(log, "settled", &[("request", base58(&req)), ("tx", lines(&l))]),
            Err(e) => {
                say(log, "settle_failed", &[("request", base58(&req)), ("error", e)]);
                next.insert(req);
            }
        }
    }
    next
}

/// Open the released request `req` (its account `d`) to its conclusion if the rest costs at most
/// `open_lamports` ([`crate::finish::open_cost`] at the profile's priority fee): `Ok(Ok(landed))`
/// once opened, `Ok(Err((opens, lamports)))` when over budget (nothing sent).
pub fn open_within(
    ctx: &crate::ctx::Ctx,
    payer: &Keypair,
    req: &Address,
    d: &[u8],
    open_lamports: u64,
    out: &crate::out::Out,
) -> Res<Result<Vec<crate::net::Landed>, (u32, u64)>> {
    let buffer: Address = d.get(rq::BUFFER..rq::BUFFER + 32).and_then(|b| b.try_into().ok()).ok_or("a request account too short")?;
    let records = ctx.chain.owned("buffer", &buffer, &ctx.base())?;
    let (opens, lamports) = records
        .get(rq::BUFFER_RECORDS..)
        .and_then(|r| crate::finish::open_cost(d, r, ctx.chain.priority_fee()))
        .ok_or_else(|| format!("request {}: its open state or its buffer does not read", base58(req)))?;
    if lamports > open_lamports {
        return Ok(Err((opens, lamports)));
    }
    crate::finish::open(ctx, payer, req, Duration::ZERO, out).map(Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A seat whose release the RPC refuses logs the RPC's own words (the program's error number
    /// and the line it logged) and returns them whole, not a pointer to its log.
    #[test]
    fn a_refused_release_carries_the_rpcs_words() {
        use std::io::{Read, Write};
        let genesis = base58(&[9; 32]);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let g = genesis.clone();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut req = Vec::new();
                let mut b = [0u8; 4096];
                while !String::from_utf8_lossy(&req).contains("\"jsonrpc\"") || !req.ends_with(b"}") {
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&b[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&req);
                let result = if req.contains("getGenesisHash") {
                    format!("\"{g}\"")
                } else if req.contains("getLatestBlockhash") {
                    format!("{{\"value\":{{\"blockhash\":\"{}\",\"lastValidBlockHeight\":9}}}}", base58(&[3; 32]))
                } else if req.contains("simulateTransaction") {
                    r#"{"value":{"err":{"InstructionError":[0,{"Custom":6}]},"logs":["Program log: release: the release window has passed"],"unitsConsumed":700}}"#.into()
                } else {
                    r#"{"value":null}"#.into()
                };
                let body = format!("{{\"jsonrpc\":\"2.0\",\"result\":{result},\"id\":1}}");
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        let a = |n: u8| base58(&[n; 32]);
        let toml = format!(
            "cluster = \"local\"\nrpc = [\"http://127.0.0.1:{port}\"]\ngenesis = \"{genesis}\"\ncommitment = \"confirmed\"\nmint = \"{}\"\nbuilder = \"{}\"\nprograms = {{ base = \"{}\" }}\n",
            a(4),
            a(5),
            a(6)
        );
        let profile: profile::Profile = toml::from_str(&toml).unwrap();
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = lines.clone();
        let log: Log = Arc::new(move |line: &str| seen.lock().unwrap().push(line.to_string()));
        let releaser =
            TxReleaser::new(Arc::new(Chain::new(&profile).unwrap()), Arc::new(Keypair::from_seed(&[7; 32])), [4; 32], [5; 32], [8; 32], log);
        let err = releaser.release(&[1; 32], &[2; 32], &[3; 32]).unwrap_err();
        let MpcError::Rpc { what, refusal } = &err else { panic!("the RPC's refusal, whole: {err}") };
        assert_eq!(
            (*what, refusal.method.as_str(), refusal.instruction, refusal.custom),
            ("posting the seat's release", "simulateTransaction", Some(0), Some(6))
        );
        let logged = lines.lock().unwrap().join("\n");
        assert!(logged.contains("release_failed"), "{logged}");
        for part in ["the program's error 6", "its log: release: the release window has passed"] {
            assert!(logged.contains(part), "{part:?} in the seat's log: {logged}");
            assert!(err.to_string().contains(part), "{part:?} in {err}");
        }
    }
}
