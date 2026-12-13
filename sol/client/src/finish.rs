//! Finishing a request: the `Open`, `Settle`, `CloseBuffer` and `CloseRequest` a party sends for
//! a request it has an interest in. Nobody is paid to send them (review 1.1: a reward for them
//! would be farmed), so each party's own software sends the ones that pay it or return its rent:
//!
//! - the prover (`pqtlsn-sol ask`, `pqtlsn-sol prover run`): for a request it committed, it opens
//!   a released response (an opened FULFILLED, or UNANSWERED under `PAY_ON_ANSWER`, pays its fee),
//!   reopens it when its seat did not release by the release end and the deadline has not come
//!   (its bond comes back, and another attempt may answer it), settles it at the deadline
//!   otherwise and once the request may settle (its bond comes back with it), and closes its
//!   buffer (its rent); an upload no commitment took (another prover's landed first, or the
//!   attempt it committed was reopened) it closes at once;
//! - the seat (`pqtlsn-sol seat run`): for a request it released, it opens the response to its
//!   conclusion if nobody has (a released request settled unopened pays nobody, the seat
//!   included: docs/DESIGN.md §4), within its SOL budget ([`open_cost`]), then settles once the
//!   request may settle, which pays its fee;
//! - the requester closes the request itself (`ask`, `request close`): that rent is its payer's.
//!
//! [`chore`] is the rule, a function of the account alone; the keepers run it on every round.
//! Each party is paid into its DREGG account as [`Ctx::payout_token_to`] resolves it (the
//! profile's `token` for the profile's own key, else the owner's associated account); an
//! associated account that does not exist yet is created in the settling transaction, paid by the
//! sender, and if a party's account refuses plain Token-2022 CPI transfers (such as `MemoTransfer`
//! or a frozen account), a clean 165-byte auxiliary Token-2022 account owned by that party is
//! created (or reused) in the same transaction so `Reopen` and `Settle` cannot be griefed.

use crate::ctx::Ctx;
use crate::net::Landed;
use crate::out::{b58, Out};
use crate::profile::Res;
use pqtlsn_sol_seat::opening;
use pqtlsn_sol_seat::soltx::{Address, Instruction, Keypair};
use pqtlsn_sol_wire::account::{payout, request as rq};
use std::time::{Duration, Instant};

/// Whose interest the request is followed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The key that committed the request (its `SUBMITTER`): a pool prover, or a self-proving
    /// requester.
    Prover,
    /// The seat's owner, which released it.
    Seat,
}

/// What to send next for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chore {
    /// Nothing yet: a window has not ended.
    Wait,
    /// Open the released response ([`open`]).
    Open,
    /// Return the unreleased commitment's request to OPEN for another attempt, its bond back
    /// ([`reopen_as`]).
    Reopen,
    /// Pay out, or expire ([`settle_as`]).
    Settle,
    /// This prover's buffer rent back ([`close_buffer_as`]).
    CloseBuffer,
    /// Nothing more this party has an interest in.
    Done,
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn key_at(d: &[u8], at: usize) -> Address {
    d.get(at..at + 32).and_then(|b| b.try_into().ok()).unwrap_or([0; 32])
}

/// The last slot the serving seat's release lands for the request at `d`: the release window
/// after the commit-by slot its endorsement signed (`rq::release_end`, as `sol/program` computes
/// it), whatever slot the prover committed at.
fn release_end_of(d: &[u8]) -> u64 {
    rq::release_end(u64_at(d, rq::COMMIT_BY))
}

/// What may be done at `slot` about the committed, unreleased request at `d`, by the program's
/// partition of the slots after its release end (`sol/program`, `reopen` and `settle`): nothing
/// through the release end (the seat's release may land), then `Reopen` before the deadline, then
/// `Settle` (which expires it). At no slot do both apply.
#[must_use]
pub fn unreleased(d: &[u8], slot: u64) -> Chore {
    if slot <= release_end_of(d) {
        Chore::Wait
    } else if slot < u64_at(d, rq::DEADLINE_SLOT) {
        Chore::Reopen
    } else {
        Chore::Settle
    }
}

/// The next chore for `role` (as key `me`) on the request whose account is `d` (`None`: closed) at
/// `slot`; `my_buffer` says whether a buffer this key made for the request still exists. The same
/// windows the program applies (`sol/program`, `settle`), so a chore returned here lands.
#[must_use]
pub fn chore(role: Role, me: &Address, d: Option<&[u8]>, slot: u64, my_buffer: bool) -> Chore {
    let Some(d) = d.filter(|d| rq::is_request(d)) else {
        // The request is closed: a buffer left behind is an orphan, closed at once.
        return if role == Role::Prover && my_buffer { Chore::CloseBuffer } else { Chore::Done };
    };
    let state = d[rq::STATE];
    let mine = d[rq::SUBMITTER..rq::SUBMITTER + 32] == me[..];
    let release_end = release_end_of(d);
    if d[rq::SETTLED] != 0 {
        // Settled: only a buffer's rent is left for the prover (`CloseRequest` waits for it).
        let buffer_open = u32::from_le_bytes(d[rq::BUFFER_LEN..rq::BUFFER_LEN + 4].try_into().expect("4 bytes")) != 0;
        return if role == Role::Prover && my_buffer && (buffer_open || !mine) { Chore::CloseBuffer } else { Chore::Done };
    }
    match role {
        Role::Seat => match state {
            // Released and not yet opened to its end: settling it unopened pays the seat nothing,
            // only an opened outcome may, so it opens (its daemon after the prover had its turn,
            // `seat_host::settle_round`) until the open grace ends.
            rq::RELEASED if slot <= release_end.saturating_add(rq::OPEN_GRACE) => Chore::Open,
            // Its release may still be landing until the release window ends.
            rq::COMMITTED if slot <= release_end => Chore::Wait,
            // Otherwise it settles exactly what pays it: what `payout` (the program's `Settle`)
            // gives the seat now, a concluded outcome but NO_ANSWER without the response check and
            // INCOMPLETE (a sealed answer is concluded by the release itself). The rest, a release
            // unopened past the grace and a commitment unreleased, are the prover's to settle (its
            // bond) or the requester's (its escrow).
            _ if payout(d, state).is_some_and(|p| p.seat > 0) => Chore::Settle,
            _ => Chore::Done,
        },
        // Not committed by this key (open, or another key's commitment won): only an upload of its
        // own is left, which no commitment took and which closes at once.
        Role::Prover if !mine => {
            if my_buffer {
                Chore::CloseBuffer
            } else {
                Chore::Done
            }
        }
        Role::Prover => match state {
            // A sealed answer has nothing to open: its release concluded it.
            rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED | rq::SEALED => Chore::Settle,
            rq::RELEASED if slot > release_end.saturating_add(rq::OPEN_GRACE) => Chore::Settle,
            rq::RELEASED => Chore::Open,
            // Unreleased by the end of its release window: reopened before the deadline (its bond
            // back, the serving seat struck under the authenticated engine), else it expires
            // (EXPIRED_UNRELEASED_BY_SEAT or EXPIRED_UNRELEASED), the prover fee back to the requester
            // and a bond to this key.
            rq::COMMITTED => unreleased(d, slot),
            _ => Chore::Done,
        },
    }
}

/// The slot after which the request at `d` may settle, if it may not now: a released request after
/// the open grace (an opened one concludes, and settles, at once), a committed one after its
/// release window and from its deadline on (before it, it reopens instead), an open one after its
/// deadline (at once if every seat it lists is struck). `None` once it may settle, or has.
#[must_use]
pub fn settles_from(d: &[u8]) -> Option<u64> {
    if !rq::is_request(d) || d[rq::SETTLED] != 0 {
        return None;
    }
    match d[rq::STATE] {
        rq::RELEASED => Some(release_end_of(d).saturating_add(rq::OPEN_GRACE)),
        rq::COMMITTED => Some(release_end_of(d).max(u64_at(d, rq::DEADLINE_SLOT).saturating_sub(1))),
        rq::OPEN if rq::all_struck(d) => None,
        rq::OPEN => Some(u64_at(d, rq::DEADLINE_SLOT)),
        _ => None,
    }
}

/// Whether a request in `state` has its outcome (settled or not). A sealed answer ([`rq::SEALED`])
/// has it at its release: the program never opens it, and only its recipient reads it
/// ([`crate::unseal`]).
#[must_use]
pub const fn concluded(state: u8) -> bool {
    matches!(state, rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED | rq::EXPIRED | rq::SEALED)
}

/// The request account at `req`: one the profile's base program made, at the requester and nonce
/// it records, or an error naming what is there instead.
pub fn request(ctx: &Ctx, req: &Address) -> Res<Vec<u8>> {
    let d = ctx.chain.owned("request", req, &ctx.base())?;
    ctx.ix()?.pdas.check_request(req, &ctx.base(), &d).map_err(|why| format!("request {}: {why}", b58(req)))?;
    Ok(d)
}

/// Open the released response of `req` to its conclusion, as many `Open`s as it takes, `payer`
/// paying; first waiting up to `wait` for the seat's release. A request somebody concluded
/// meanwhile (the seat's release carries the first `Open`) needs none.
pub fn open(ctx: &Ctx, payer: &Keypair, req: &Address, wait: Duration, out: &Out) -> Res<Vec<Landed>> {
    let ix = ctx.ix()?;
    let start = Instant::now();
    let mut landed = Vec::new();
    // The committed records (they never change) and what the last `Open` learned of their cost.
    let mut records: Option<Vec<u8>> = None;
    let mut memory = None;
    loop {
        let d = request(ctx, req)?;
        match d[rq::STATE] {
            rq::RELEASED => {
                let buffer = key_at(&d, rq::BUFFER);
                if records.is_none() {
                    records = Some(ctx.chain.owned("buffer", &buffer, &ctx.base())?);
                }
                let r = records.as_deref().and_then(|r| r.get(rq::BUFFER_RECORDS..)).unwrap_or(&[]);
                let make = |b: u32| vec![ix.open(payer.address(), *req, &d, buffer, b)];
                let picked = pick_open(ctx, payer, &d, r, crate::open_budget(d[rq::SUITE], usize::from(d[rq::N_QUERIES])), memory, &make)?;
                memory = picked.memory;
                let l = ctx.chain.send("open", &make(picked.budget), &[payer])?;
                out.note(l.line());
                landed.push(l);
            }
            s if concluded(s) => return Ok(landed),
            rq::COMMITTED if start.elapsed() < wait => std::thread::sleep(Duration::from_millis(400)),
            rq::COMMITTED => {
                return Err(format!(
                    "request {}: its seat did not release within {} s (still COMMITTED); it may release until slot {}, and reopens after it, before its deadline {}",
                    b58(req),
                    wait.as_secs(),
                    release_end_of(&d),
                    u64_at(&d, rq::DEADLINE_SLOT)
                ))
            }
            s => return Err(format!("request {} is {}: nothing to open", b58(req), rq::state_name(s))),
        }
    }
}

/// The budget of the next `Open` of the released request at `d` (its buffer's records `records`,
/// from `rq::BUFFER_RECORDS`): the largest whose transaction, `make(budget)`, a simulation fits
/// under the compute target ([`opening::pick`]), starting from `model` (the program's constant:
/// [`crate::open_budget`], or `open_budget_after_release` beside a release) or from what the last
/// `Open` of the request learned (`memory`), capped by the rest of the response ([`work_left`]).
/// At most [`opening::MAX_SIMULATIONS`] simulations; a refusal for another reason is returned.
pub fn pick_open(
    ctx: &Ctx,
    payer: &Keypair,
    d: &[u8],
    records: &[u8],
    model: u32,
    memory: Option<u64>,
    make: &dyn Fn(u32) -> Vec<Instruction>,
) -> Res<opening::Picked> {
    let cap = work_left(d, records).unwrap_or(u32::MAX);
    opening::pick(model, cap, memory, |b| ctx.chain.simulate_units(&make(b), &[payer]).unwrap_or_else(opening::Sim::Refused))
}

/// The `Open` budget the rest of the released request at `d` takes, its buffer's records being
/// `records` (the buffer's bytes from `rq::BUFFER_RECORDS`): what is left of the record being
/// opened, then for each record after it its ciphertext and the fixed cost per record, as the fee
/// model counts them ([`crate::open_budget`] bytes an `Open`; what [`open_cost`] prices). The
/// program meters each `Open` by the units left, so this is an estimate of how many it takes. `None` if the request's open state or the
/// records do not read.
#[must_use]
pub fn work_left(d: &[u8], records: &[u8]) -> Option<u32> {
    use pqtlsn_sol_program::open::{OpenState, RECORD_COST};
    use pqtlsn_sol_program::tail;
    let s = OpenState::read(d.get(tail::open(tail::n_queries(d)?)..)?)?;
    let n_records = u32::from_le_bytes(d.get(rq::N_RECORDS..rq::N_RECORDS + 4)?.try_into().ok()?);
    let (mut work, mut at, mut next) = (0usize, s.offset as usize, s.records);
    if s.record_end != 0 {
        work = (s.record_end.checked_sub(s.offset)?) as usize;
        at = s.record_end as usize + 16;
        next += 1;
    }
    for _ in next..n_records {
        let header = records.get(at..at + 5)?;
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        work += RECORD_COST + len.checked_sub(16)?;
        at += 5 + len;
    }
    u32::try_from(work).ok()
}

/// The SOL a seat's daemon spends at most opening one released request to its conclusion, unless
/// its profile says otherwise (`seats.<name>.open_lamports`): 0.001 SOL, which covers the largest
/// request the program admits ([`rq::MAX_COMMITTED`] bytes in 257 records, eight queries,
/// AES-128-GCM: 28 `Open`s) at 10,000 micro-lamports a compute unit, the mainnet image's priority
/// fee, with room (`the_seat_s_budget_opens_the_largest_request`).
pub const SEAT_OPEN_LAMPORTS: u64 = 1_000_000;

/// The `Open`s the rest of the released request at `d` takes (its buffer's records being
/// `records`, from `rq::BUFFER_RECORDS`: [`work_left`] over [`crate::open_budget`]) and what they
/// cost at most, lamports, at `priority_fee` micro-lamports a compute unit: one signature each and
/// a whole transaction's units ([`pqtlsn_sol_seat::soltx::CU_MAX`]), whatever the simulation then
/// asks. What the seat's daemon weighs against its budget before it opens
/// (`seat_host::settle_round`). `None` if the open state or the records do not read.
#[must_use]
pub fn open_cost(d: &[u8], records: &[u8], priority_fee: u64) -> Option<(u32, u64)> {
    let budget = crate::open_budget(*d.get(rq::SUITE)?, usize::from(*d.get(rq::N_QUERIES)?)).max(1);
    let opens = work_left(d, records)?.div_ceil(budget);
    let units = u64::from(pqtlsn_sol_seat::soltx::CU_MAX).saturating_mul(priority_fee).div_ceil(1_000_000);
    Some((opens, u64::from(opens).saturating_mul(pqtlsn_sol_wire::fees::cost::BASE_FEE_LAMPORTS.saturating_add(units))))
}

/// Whose finish rides with a request's last `Open` ([`open_finishing`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finish {
    /// The requester's: `Settle`, `CloseBuffer` and `CloseRequest`, the request gone after.
    Requester,
    /// The committing prover's: `Settle` and `CloseBuffer` of its own buffer.
    Prover,
}

/// What [`open_finishing`] did.
pub struct Opened {
    pub landed: Vec<Landed>,
    /// The request's bytes as its conclusion left them: read from the chain, or, when the
    /// requester's last transaction closed it, from a simulation of that transaction's `Open` (its
    /// conclusion slot taken from the landing, the rest the same bytes an `Open` concludes with).
    pub concluded: Vec<u8>,
    /// The request's results account as the conclusion left it (a list of more than one request;
    /// none otherwise), read as `concluded` is.
    pub results: ResultsAccount,
    /// Whether the finish landed with the last `Open` (settled, and for the requester closed).
    pub finished: bool,
}

impl Opened {
    /// What concluded `req`, as the chain holds it now: the request and its results account.
    pub fn read(ctx: &Ctx, req: &Address, landed: Vec<Landed>) -> Res<Self> {
        let concluded = request(ctx, req)?;
        let results = results(ctx, req, &concluded)?;
        Ok(Self { landed, concluded, results, finished: false })
    }
}

/// A request's results account as read: the address it was read at and its bytes (empty when the
/// request has none, or it is closed or not the program's).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResultsAccount {
    pub address: Address,
    pub data: Vec<u8>,
}

impl ResultsAccount {
    /// As `account::response` takes it.
    #[must_use]
    pub fn as_results(&self) -> pqtlsn_sol_wire::account::Results<'_> {
        pqtlsn_sol_wire::account::Results { address: self.address, data: &self.data }
    }
}

/// The results account of the request `req` whose account bytes are `d`, as the chain holds it
/// (none for a request of one request; empty bytes for one closed).
pub fn results(ctx: &Ctx, req: &Address, d: &[u8]) -> Res<ResultsAccount> {
    let ix = ctx.ix()?;
    match ix.results_of(req, d) {
        Some(at) => {
            Ok(ResultsAccount { address: at, data: ctx.chain.account(&at)?.filter(|a| a.owner == ctx.base()).map(|a| a.data).unwrap_or_default() })
        }
        None => Ok(ResultsAccount::default()),
    }
}

/// Open the released response of `req` to its conclusion as [`open`] does, `payer` paying, and
/// send `finish` with its last `Open` when they fit one transaction: each `Open`'s budget is the
/// largest a simulation fits ([`pick_open`]), and when it covers the rest of the response and the
/// finish creates no DREGG account, that `Open` and the finish go in one transaction (one fewer;
/// the compute target leaves the finish its room). Otherwise the `Open` goes alone. A finish that
/// does not fit, or somebody else's `Open` that lands first, refuses the whole transaction; the
/// request is then read again and finished as it stands.
pub fn open_finishing(ctx: &Ctx, payer: &Keypair, req: &Address, finish: Finish, wait: Duration, out: &Out) -> Res<Opened> {
    let ix = ctx.ix()?;
    let me = payer.address();
    let start = Instant::now();
    let mut landed = Vec::new();
    let (mut records, mut memory): (Option<Vec<u8>>, Option<u64>) = (None, None);
    loop {
        let d = request(ctx, req)?;
        match d[rq::STATE] {
            rq::RELEASED => {}
            s if concluded(s) => return Opened::read(ctx, req, landed),
            rq::COMMITTED if start.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(400));
                continue;
            }
            _ => {
                landed.extend(open(ctx, payer, req, Duration::ZERO, out)?);
                return Opened::read(ctx, req, landed);
            }
        }
        let buffer = key_at(&d, rq::BUFFER);
        if records.is_none() {
            records = Some(ctx.chain.owned("buffer", &buffer, &ctx.base())?);
        }
        let r = records.as_deref().and_then(|r| r.get(rq::BUFFER_RECORDS..)).unwrap_or(&[]);
        let (settle, requester_token) = settle_ixs(ctx, &me, req, &d, out)?;
        let mine = match finish {
            Finish::Requester => key_at(&d, rq::REQUESTER) == me,
            Finish::Prover => key_at(&d, rq::SUBMITTER) == me,
        };
        // The largest budget a simulation fits ([`pick_open`]); it concludes the request when it
        // covers the rest of the response.
        let make = |b: u32| vec![ix.open(me, *req, &d, buffer, b)];
        let picked = pick_open(ctx, payer, &d, r, crate::open_budget(d[rq::SUITE], usize::from(d[rq::N_QUERIES])), memory, &make)?;
        memory = picked.memory;
        let last = ix.open(me, *req, &d, buffer, picked.budget);
        let plain_open = |landed: &mut Vec<Landed>| -> Res<()> {
            let l = ctx.chain.send("open", std::slice::from_ref(&last), &[payer])?;
            out.note(l.line());
            landed.push(l);
            Ok(())
        };
        let ends = work_left(&d, r).is_some_and(|w| picked.units.is_some() && picked.budget >= w);
        if !(ends && mine && settle.len() == 1) {
            plain_open(&mut landed)?;
            continue;
        }
        // The conclusion as that `Open` leaves it (the requester's transaction closes the account
        // and its results account, so they are read from a simulation first).
        let results_at = ix.results_of(req, &d);
        let watched: Vec<Address> = [*req].into_iter().chain(results_at).collect();
        let mut after = ctx.chain.simulate_after(std::slice::from_ref(&last), &[payer], &watched)?.into_iter();
        let concluded_d = after.next().flatten().map(|a| a.data).filter(|c| concluded(c[rq::STATE]));
        let results_d = ResultsAccount { address: results_at.unwrap_or_default(), data: after.next().flatten().map(|a| a.data).unwrap_or_default() };
        let Some(concluded_d) = concluded_d else {
            plain_open(&mut landed)?;
            continue;
        };
        let mut ixs = vec![last.clone()];
        ixs.extend(settle);
        let what = match finish {
            Finish::Requester => {
                ixs.extend(ix.close_settled(me, *req, &concluded_d, requester_token).ok_or("not a request")?);
                "open+settle+close"
            }
            Finish::Prover => {
                ixs.push(ix.close_buffer(*req, me));
                "open+settle+close_buffer"
            }
        };
        match ctx.chain.send(what, &ixs, &[payer]) {
            Ok(l) => {
                out.note(l.line());
                let mut concluded_d = concluded_d;
                // The conclusion's slot is the landing's, not the simulation's.
                if let (Some(slot), Some(at)) = (l.slot, concluded_d.get_mut(rq::RESULT_SLOT..rq::RESULT_SLOT + 8)) {
                    at.copy_from_slice(&slot.to_le_bytes());
                }
                landed.push(l);
                return Ok(if finish == Finish::Prover {
                    Opened { finished: true, ..Opened::read(ctx, req, landed)? }
                } else {
                    Opened { landed, concluded: concluded_d, results: results_d, finished: true }
                });
            }
            // Another `Open` (anyone may send one) landed first: as the request now stands.
            Err(e) if request(ctx, req).is_ok_and(|now| now != d) => out.note(format!("request {}: {e}; reading it again", b58(req))),
            // The finish beside it does not fit (or fails): the `Open` alone, and look again.
            Err(e) => {
                out.note(format!("request {}: {e}; opening without the finish", b58(req)));
                plain_open(&mut landed)?;
            }
        }
    }
}

/// Settle `req` with `payer` signing and paying (the program takes a settlement from anyone):
/// the prover, the requester and the seat's owner each paid into their DREGG account. With
/// `close_too`, `payer` must be the requester: its buffer and the request close in the same
/// transaction. A request settled already is only closed (with `close_too`), and so is one another
/// party settled between this reading and the landing (the prover settles at once too): the
/// settling transaction then fails, and the close alone follows it.
pub fn settle_as(ctx: &Ctx, payer: &Keypair, req: &Address, close_too: bool, out: &Out) -> Res<Vec<Landed>> {
    settle_as_read(ctx, payer, req, &request(ctx, req)?, close_too, out)
}

/// [`settle_as`] of `req` as it was read, `d` (the request's bytes, as [`request`] or a listing
/// of the program's accounts gave them).
pub fn settle_as_read(ctx: &Ctx, payer: &Keypair, req: &Address, d: &[u8], close_too: bool, out: &Out) -> Res<Vec<Landed>> {
    settle_as_with(ctx, payer, req, d, close_too, ("", &[]), out)
}

/// Instructions that ride first in a request's settling transaction, and what they are called.
pub type Lead<'a> = (&'a str, &'a [Instruction]);

/// [`settle_as_read`] with `lead` first in the same transaction: an application's instruction that
/// reads the concluded request before it closes (the escrow's `Submit`). A refused `lead` refuses
/// the whole transaction, and nothing lands.
pub fn settle_as_with(ctx: &Ctx, payer: &Keypair, req: &Address, d: &[u8], close_too: bool, lead: Lead<'_>, out: &Out) -> Res<Vec<Landed>> {
    match settle_once(ctx, payer, req, d, close_too, lead, out) {
        Err(e) if close_too && d[rq::SETTLED] == 0 => {
            let now = request(ctx, req)?;
            if now[rq::SETTLED] == 0 {
                return Err(e);
            }
            out.note(format!("request {}: settled by another party meanwhile; closing it", b58(req)));
            settle_once(ctx, payer, req, &now, true, lead, out)
        }
        r => r,
    }
}

/// The instructions that settle `req` as read (`d`), `me` paying for any DREGG account they create
/// (the prover, the requester and the seat's owner are each paid into theirs), and the requester's
/// DREGG account; no settlement for a request settled already, but the requester's account (and its
/// creation) still, for the close that follows.
pub fn settle_ixs(ctx: &Ctx, me: &Address, req: &Address, d: &[u8], out: &Out) -> Res<(Vec<Instruction>, Address)> {
    let ix = ctx.ix()?;
    let requester = key_at(d, rq::REQUESTER);
    let mut ixs = Vec::new();
    let (requester_token, create) = ctx.payout_token_to("requester", &requester, me, out)?;
    ixs.extend(create);
    if d[rq::SETTLED] == 0 {
        // The serving seat and its owner, as `Commit` recorded them (the owner is paid even once
        // the seat has closed); a request never committed has neither, and the program reads no
        // seat or prover account for it (the requester's stand in).
        let state = d[rq::STATE];
        let settled_state = match state {
            rq::OPEN | rq::COMMITTED => rq::EXPIRED,
            s => s,
        };
        let pay = payout(d, settled_state);
        // While RELEASED (open_finishing before the final Open concludes), the final outcome is
        // not yet known, so prepare both worker accounts conservatively; once the outcome is
        // known, skip creating an account for a party owed 0 DREGG.
        let prover_paid = state == rq::RELEASED || pay.is_none_or(|p| p.prover > 0);
        let seat_paid = state == rq::RELEASED || pay.is_none_or(|p| p.seat > 0);
        let seat = key_at(d, rq::SEAT);
        let submitter = key_at(d, rq::SUBMITTER);
        let owner = if seat == [0; 32] { requester } else { key_at(d, rq::SEAT_OWNER) };
        let prover_token = if submitter == [0; 32] || submitter == requester {
            requester_token
        } else if prover_paid {
            let (t, create) = ctx.payout_token_to("prover", &submitter, me, out)?;
            ixs.extend(create);
            t
        } else {
            ctx.token_of(&submitter)?
        };
        let owner_token = if owner == requester {
            requester_token
        } else if owner == submitter {
            prover_token
        } else if seat_paid {
            let (t, create) = ctx.payout_token_to("seat owner", &owner, me, out)?;
            ixs.extend(create);
            t
        } else {
            ctx.token_of(&owner)?
        };
        ixs.push(ix.settle_to(*req, seat, prover_token, requester_token, owner_token, ix.builder_token_of(d)));
    }
    Ok((ixs, requester_token))
}

fn settle_once(ctx: &Ctx, payer: &Keypair, req: &Address, d: &[u8], close_too: bool, (lead_what, lead): Lead<'_>, out: &Out) -> Res<Vec<Landed>> {
    let ix = ctx.ix()?;
    let me = payer.address();
    let requester = key_at(d, rq::REQUESTER);
    if close_too && requester != me {
        return Err(format!(
            "request {}: only its requester {} closes it at once; {} may settle it, and anyone may close it {} slots after",
            b58(req),
            b58(&requester),
            b58(&me),
            rq::CLOSE_GRACE
        ));
    }
    let (settle, requester_token) = settle_ixs(ctx, &me, req, d, out)?;
    let mut ixs = lead.to_vec();
    ixs.extend(settle);
    let mut what = String::new();
    if d[rq::SETTLED] == 0 {
        what.push_str("settle");
    } else if !close_too {
        return Ok(Vec::new());
    }
    if close_too {
        ixs.extend(ix.close_settled(me, *req, d, requester_token).ok_or("not a request")?);
        what.push_str(if what.is_empty() { "close" } else { "+close" });
    }
    let mut landed = Vec::new();
    if !lead.is_empty() {
        // One transaction if the cluster carries it (decided by its size, before anything is
        // sent; the units of these instructions are far below a transaction's), else the lead
        // first on its own.
        let fits =
            crate::net::transaction(&ixs, &[payer], &[0; 32], ctx.chain.priority_fee(), pqtlsn_sol_seat::soltx::CU_MAX, || ctx.chain.v1()).is_ok();
        if fits {
            what = format!("{lead_what}+{what}");
        } else {
            let l = ctx.chain.send(lead_what, lead, &[payer])?;
            out.note(l.line());
            landed.push(l);
            ixs.drain(..lead.len());
        }
    }
    let l = ctx.chain.send(&what, &ixs, &[payer])?;
    out.note(l.line());
    landed.push(l);
    Ok(landed)
}

/// `Reopen` of `req`, `payer` sending it (anyone may): the request committed and unreleased past
/// its release end, before its deadline, is open again; the committing prover's bond, if it posted
/// one, returns to its DREGG account (created in the same transaction if missing, paid by `payer`).
pub fn reopen_as(ctx: &Ctx, payer: &Keypair, req: &Address, out: &Out) -> Res<Landed> {
    let ix = ctx.ix()?;
    let d = request(ctx, req)?;
    let submitter = key_at(&d, rq::SUBMITTER);
    let mut ixs = Vec::new();
    let prover_token = if rq::bond_posted(&d) == Some(true) {
        let (t, create) = ctx.payout_token_to("prover", &submitter, &payer.address(), out)?;
        ixs.extend(create);
        t
    } else {
        // Not read by the program without a bond.
        ctx.token_of(&submitter)?
    };
    ixs.push(ix.reopen(*req, prover_token));
    let l = ctx.chain.send("reopen", &ixs, &[payer])?;
    out.note(l.line());
    Ok(l)
}

/// The buffer `payer` made for `req` closed, its rent back to `payer`: the request's own after the
/// settlement, an upload no commitment took (another key's commitment won, or none came, or the
/// attempt it committed was reopened) at once. A buffer already gone is done (`None`): the program
/// returns a buffer's rent to its maker alone, whoever closes it, and a requester's
/// `open+settle+close` closes the request's buffer with the request; one that goes while this
/// close is on its way (the send refused, the account gone after it) is done too.
pub fn close_buffer_as(ctx: &Ctx, payer: &Keypair, req: &Address, out: &Out) -> Res<Option<Landed>> {
    let ix = ctx.ix()?;
    let buffer = ix.pdas.buffer(&payer.address(), req);
    let gone = |what: &str| {
        out.note(format!("request {}: this key's buffer {} is closed already ({what}); its rent came back to this key", b58(req), b58(&buffer)));
        Ok(None)
    };
    if ctx.chain.account(&buffer)?.is_none() {
        return gone("before this close");
    }
    match ctx.chain.send("close_buffer", &[ix.close_buffer(*req, payer.address())], &[payer]) {
        Ok(l) => {
            out.note(l.line());
            Ok(Some(l))
        }
        Err(e) if ctx.chain.account(&buffer).is_ok_and(|a| a.is_none()) => gone(&format!("while this close was sent: {e}")),
        Err(e) => Err(e.to_string()),
    }
}

/// Close the settled request `req` (its buffer first): at once by its requester, by anyone after
/// [`rq::CLOSE_GRACE`]. The escrow's residue goes to the requester's DREGG account, the rent to
/// the payer the request records.
pub fn close_request_as(ctx: &Ctx, payer: &Keypair, req: &Address, out: &Out) -> Res<Landed> {
    let ix = ctx.ix()?;
    let d = request(ctx, req)?;
    if d[rq::SETTLED] == 0 {
        let from = settles_from(&d).map_or_else(|| "now".to_string(), |s| format!("after slot {s}"));
        return Err(format!("request {} is {} and not settled: settle it first ({from})", b58(req), rq::state_name(d[rq::STATE])));
    }
    let requester = key_at(&d, rq::REQUESTER);
    let mut ixs = Vec::new();
    let (token, create) = ctx.payout_token_to("requester", &requester, &payer.address(), out)?;
    ixs.extend(create);
    ixs.extend(ix.close_settled(payer.address(), *req, &d, token).ok_or("not a request")?);
    let l = ctx.chain.send("close_request", &ixs, &[payer])?;
    out.note(l.line());
    Ok(l)
}

/// Settle and close this key's own requests that ended with no commitment (OPEN past the deadline,
/// or with every listed seat struck), and close every one settled already, whatever its outcome:
/// what a keeper leaves behind when the prover its pool request named never committed it
/// ([`crate::answer::awaited`]), or when its own finish lost a race with the prover's settlement
/// and the process stopped before closing (each closes the prover's buffer with the request, its
/// rent to the prover). At most once a minute in a process, as one listing of the base program's
/// requests; how many it finished.
pub fn sweep(ctx: &Ctx, out: &Out) -> Res<usize> {
    static LAST: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
    {
        let mut last = LAST.lock().expect("not poisoned");
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return Ok(0);
        }
        *last = Some(Instant::now());
    }
    let payer = ctx.keypair()?;
    let me = payer.address();
    let filters = serde_json::json!([
        {"memcmp": {"offset": 0, "bytes": pqtlsn_sol_seat::chain::base58(&rq::MAGIC)}},
        {"memcmp": {"offset": rq::REQUESTER, "bytes": b58(&me)}},
    ]);
    let slot = ctx.chain.slot()?;
    let mut n = 0;
    for (req, d) in ctx.chain.program_accounts(&ctx.base(), filters)? {
        if !rq::is_request(&d) {
            continue;
        }
        if !swept(&d, slot) {
            continue;
        }
        let settled = d[rq::SETTLED] != 0;
        match settle_as_read(ctx, &payer, &req, &d, true, out) {
            Ok(_) => n += 1,
            Err(e) => out.note(format!("request {} ({}): {e}", b58(&req), if settled { "settled, not closed" } else { "expired, never committed" })),
        }
    }
    Ok(n)
}

/// Whether [`sweep`] finishes its requester's request at `d` at `slot`: settled already, whatever
/// its outcome (only the close is left), or open and past the time it may settle with no commitment.
#[must_use]
pub fn swept(d: &[u8], slot: u64) -> bool {
    rq::is_request(d) && (d[rq::SETTLED] != 0 || (d[rq::STATE] == rq::OPEN && settles_from(d).is_none_or(|from| slot > from)))
}

/// What a requester does once its answer is read: settle, and close the buffer and the request,
/// in one transaction (the profile's keypair signing).
pub fn finish(ctx: &Ctx, req: &Address, out: &Out) -> Res<Vec<Landed>> {
    finish_with(ctx, req, ("", &[]), out)
}

/// [`finish`] with `lead` first in its transaction ([`settle_as_with`]).
pub fn finish_with(ctx: &Ctx, req: &Address, lead: Lead<'_>, out: &Out) -> Res<Vec<Landed>> {
    settle_as_with(ctx, &ctx.keypair()?, req, &request(ctx, req)?, true, lead, out)
}

/// Send `c` for `req` as `payer` ([`chore`]'s answer); what landed.
pub fn send_chore(ctx: &Ctx, payer: &Keypair, req: &Address, c: Chore, out: &Out) -> Res<Vec<Landed>> {
    match c {
        Chore::Wait | Chore::Done => Ok(Vec::new()),
        Chore::Open => open(ctx, payer, req, Duration::ZERO, out),
        Chore::Reopen => reopen_as(ctx, payer, req, out).map(|l| vec![l]),
        Chore::Settle => settle_as(ctx, payer, req, false, out),
        Chore::CloseBuffer => close_buffer_as(ctx, payer, req, out).map(|l| l.into_iter().collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: [u8; 32] = [1; 32];

    fn request(state: u8) -> Vec<u8> {
        let mut d = vec![0u8; rq::HEAD_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = state;
        d[rq::MODE] = rq::MODE_POOL;
        if state != rq::OPEN {
            d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&ME);
        }
        for (at, v) in [(rq::DEADLINE_SLOT, 1_000u64), (rq::COMMIT_SLOT, 120), (rq::COMMIT_BY, 400), (rq::SEAT_FEE, 100)] {
            d[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        d
    }

    /// The seat's budget opens the largest request the program admits at the mainnet image's
    /// priority fee, and `open_cost` counts a fresh request's `Open`s as `work_left` over the
    /// budget: three 16 KiB records under ChaCha20-Poly1305 with one query.
    #[test]
    fn the_seat_s_budget_opens_the_largest_request() {
        use pqtlsn_sol_wire::account::request::{LARGEST_RECORDS, MAX_COMMITTED, SUITE_AES_128_GCM, SUITE_CHACHA20_POLY1305};
        let per = pqtlsn_sol_wire::fees::cost::BASE_FEE_LAMPORTS + u64::from(pqtlsn_sol_seat::soltx::CU_MAX) * 10_000 / 1_000_000;
        let work = u64::from(MAX_COMMITTED) + (u64::from(LARGEST_RECORDS) + 1) * pqtlsn_sol_program::open::RECORD_COST as u64;
        let opens = work.div_ceil(u64::from(crate::open_budget(SUITE_AES_128_GCM, rq::MAX_QUERIES)));
        assert!(opens * per <= SEAT_OPEN_LAMPORTS, "{opens} Opens at {per} lamports");
        let mut d = vec![0u8; pqtlsn_sol_program::tail::len(1, 1)];
        d[..8].copy_from_slice(&rq::MAGIC);
        (d[rq::N_QUERIES], d[rq::N_REQUESTS], d[rq::SUITE]) = (1, 1, SUITE_CHACHA20_POLY1305);
        d[rq::N_RECORDS..rq::N_RECORDS + 4].copy_from_slice(&3u32.to_le_bytes());
        let len = 16_400usize;
        let one = [&[0x17, 3, 3][..], &(len as u16).to_be_bytes(), &vec![0u8; len]].concat();
        let records = one.repeat(3);
        let want = (3 * (pqtlsn_sol_program::open::RECORD_COST + len - 16)) as u32;
        assert_eq!(work_left(&d, &records), Some(want));
        let n = want.div_ceil(crate::open_budget(SUITE_CHACHA20_POLY1305, 1));
        assert_eq!(open_cost(&d, &records, 10_000), Some((n, u64::from(n) * per)));
        assert_eq!(open_cost(&d, &records, 0), Some((n, u64::from(n) * 5_000)), "no priority fee: the signatures");
    }

    /// A sealed answer is concluded by its release: nothing to open, settled at once by its prover
    /// and its seat, and `settles_from` says now.
    #[test]
    fn a_sealed_answer_settles_at_once_and_is_never_opened() {
        let d = request(rq::SEALED);
        assert!(concluded(rq::SEALED));
        assert_eq!(chore(Role::Prover, &ME, Some(&d), 0, false), Chore::Settle);
        assert_eq!(chore(Role::Seat, &[2; 32], Some(&d), 0, false), Chore::Settle);
        assert_eq!(settles_from(&d), None);
    }

    /// The windows are the program's: a chore is never sent before the program takes it, and every
    /// state a request can stop in has one for the party that is owed something.
    #[test]
    fn each_party_finishes_what_it_is_owed_once_the_program_takes_it() {
        use Chore::*;
        let end = rq::release_end(400);
        let grace = end + rq::OPEN_GRACE;
        // The window runs from the commit-by slot the seat signed, whenever the prover committed.
        let mut late = request(rq::COMMITTED);
        late[rq::COMMIT_SLOT..rq::COMMIT_SLOT + 8].copy_from_slice(&399u64.to_le_bytes());
        assert_eq!(settles_from(&late), Some(end));
        let p = |state: u8, slot: u64, buf: bool| chore(Role::Prover, &ME, Some(&request(state)), slot, buf);
        let s = |state: u8, slot: u64| chore(Role::Seat, &ME, Some(&request(state)), slot, false);
        for st in [rq::FULFILLED, rq::UNANSWERED, rq::FAULTED] {
            assert_eq!((p(st, 500, true), s(st, 500)), (Settle, Settle));
        }
        assert_eq!((p(rq::NO_ANSWER, 500, true), s(rq::NO_ANSWER, 500)), (Settle, Done));
        let mut checked = request(rq::NO_ANSWER);
        checked[rq::CHECK] = rq::CHECK_TAGS;
        assert_eq!(chore(Role::Seat, &ME, Some(&checked), 500, false), Settle);
        // Released: both open (an unopened release pays the seat nothing); past the grace the
        // prover settles for its bond, and the seat has nothing left to gain.
        assert_eq!((p(rq::RELEASED, 500, true), s(rq::RELEASED, 500)), (Open, Open));
        assert_eq!((p(rq::RELEASED, grace, true), s(rq::RELEASED, grace)), (Open, Open));
        assert_eq!((p(rq::RELEASED, grace + 1, true), s(rq::RELEASED, grace + 1)), (Settle, Done));
        assert_eq!(p(rq::COMMITTED, end, true), Wait, "the release lands through the release end");
        // Past the release end, Reopen until the deadline, Settle from it: never both.
        let mut short = request(rq::COMMITTED);
        short[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&(end + 5).to_le_bytes());
        let ps = |slot| chore(Role::Prover, &ME, Some(&short), slot, true);
        assert_eq!((ps(end + 1), ps(end + 4), ps(end + 5), ps(end + 6)), (Reopen, Reopen, Settle, Settle));
        // A deadline inside the release window: no slot reopens, it expires after the release end.
        assert_eq!(p(rq::COMMITTED, end + 1, true), Settle);
        assert_eq!(s(rq::COMMITTED, end), Wait, "the seat's release may be landing");
        assert_eq!(s(rq::COMMITTED, end + 1), Done);
        // Open: nothing is this key's but an upload no commitment took, closed at once; after a
        // reopen that is the buffer its commitment used (the request's submitter is zero again).
        assert_eq!((p(rq::OPEN, 500, true), p(rq::OPEN, 500, false)), (CloseBuffer, Done));
        let mut settled = request(rq::FULFILLED);
        settled[rq::SETTLED] = 1;
        settled[rq::BUFFER_LEN] = 1;
        assert_eq!(chore(Role::Prover, &ME, Some(&settled), 2_000, true), CloseBuffer);
        assert_eq!(chore(Role::Seat, &ME, Some(&settled), 2_000, false), Done);
        settled[rq::BUFFER_LEN] = 0;
        assert_eq!(chore(Role::Prover, &ME, Some(&settled), 2_000, false), Done);
        // Another key committed: this key's upload is a loser's, closed at once, whatever the state.
        for st in [rq::COMMITTED, rq::RELEASED, rq::FULFILLED] {
            let mut other = request(st);
            other[rq::SUBMITTER] = 9;
            assert_eq!(chore(Role::Prover, &ME, Some(&other), 500, true), CloseBuffer);
            assert_eq!(chore(Role::Prover, &ME, Some(&other), 500, false), Done);
        }
        assert_eq!(chore(Role::Prover, &ME, None, 0, true), CloseBuffer);
        assert_eq!(chore(Role::Prover, &ME, None, 0, false), Done);
        assert_eq!(chore(Role::Seat, &ME, None, 0, false), Done);
    }

    /// A checked batch that ended short of its responses (NO_ANSWER, INCOMPLETE) pays the seat
    /// nothing (`payout`, what the program's `Settle` pays): its settlement is the prover's, for
    /// its bond, and the seat's daemon does not volunteer it (review ECON-01). The control: an
    /// ordinary checked NO_ANSWER pays the seat, which settles it.
    #[test]
    fn a_checked_incomplete_batch_is_the_provers_settlement_for_its_bond() {
        let mut d = request(rq::NO_ANSWER);
        d[rq::CHECK] = rq::CHECK_TAGS | rq::CHECK_CLOSE;
        d[rq::N_REQUESTS] = 2;
        d[rq::BUILDER_ON_SEAT..rq::BUILDER_ON_SEAT + 8].copy_from_slice(&5u64.to_le_bytes());
        d[rq::RESULT_CODE..rq::RESULT_CODE + 4].copy_from_slice(&rq::INCOMPLETE.to_le_bytes());
        assert_eq!(payout(&d, rq::NO_ANSWER).map(|p| p.seat), Some(0));
        assert_eq!(chore(Role::Seat, &[2; 32], Some(&d), 500, false), Chore::Done);
        assert_eq!(chore(Role::Prover, &ME, Some(&d), 500, false), Chore::Settle);
        d[rq::RESULT_CODE..rq::RESULT_CODE + 4].copy_from_slice(&(0x100u32 | 7).to_le_bytes());
        assert_eq!(payout(&d, rq::NO_ANSWER).map(|p| p.seat), Some(100));
        assert_eq!(chore(Role::Seat, &[2; 32], Some(&d), 500, false), Chore::Settle);
        assert_eq!(chore(Role::Prover, &ME, Some(&d), 500, false), Chore::Settle);
    }

    /// `settles_from` is the last slot the program refuses a settlement in: one slot later the
    /// committing prover settles, whether the deadline or the release end comes last.
    #[test]
    fn a_request_settles_the_slot_after_settles_from() {
        let mut late = request(rq::COMMITTED);
        late[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&5_000u64.to_le_bytes());
        for d in [request(rq::RELEASED), request(rq::COMMITTED), late] {
            let from = settles_from(&d).unwrap();
            assert_ne!(chore(Role::Prover, &ME, Some(&d), from, true), Chore::Settle, "state {} at {from}", d[rq::STATE]);
            assert_eq!(chore(Role::Prover, &ME, Some(&d), from + 1, true), Chore::Settle, "state {} after {from}", d[rq::STATE]);
        }
        assert_eq!(settles_from(&request(rq::OPEN)), Some(1_000));
        let mut struck = request(rq::OPEN);
        (struck[rq::N_SEATS], struck[rq::STRUCK]) = (1, 1);
        assert_eq!(settles_from(&struck), None, "every listed seat struck: it settles at once");
        assert_eq!(settles_from(&request(rq::FULFILLED)), None);
    }

    /// Bug B of the waste audit: the requester's sweep closes every request of its own that is
    /// settled, whatever the outcome (a pool request the prover settled while the requester's own
    /// settling transaction failed is FULFILLED and settled, never closed otherwise), and settles an
    /// open one past its deadline; it leaves alone what is not settled and may still be answered.
    #[test]
    fn the_sweep_closes_every_settled_request_and_expires_open_ones() {
        for st in [rq::FULFILLED, rq::UNANSWERED, rq::NO_ANSWER, rq::FAULTED, rq::EXPIRED] {
            let mut d = request(st);
            assert!(!swept(&d, 500), "state {st}, not settled");
            d[rq::SETTLED] = 1;
            assert!(swept(&d, 500), "state {st}, settled: closed");
        }
        assert!(!swept(&request(rq::OPEN), 1_000), "open through its deadline");
        assert!(swept(&request(rq::OPEN), 1_001), "open past it: settled (expired) and closed");
        assert!(!swept(&request(rq::COMMITTED), 5_000), "a commitment: the prover's to finish");
        assert!(!swept(&[0u8; 8], 0), "not a request");
    }
}
