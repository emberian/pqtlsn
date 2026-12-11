//! Finishing a request: the `Open`, `Settle`, `CloseBuffer` and `CloseRequest` a party sends for
//! a request it has an interest in. Nobody is paid to send them (review 1.1: a reward for them
//! would be farmed), so each party's own software sends the ones that pay it or return its rent:
//!
//! - the prover (`pqtlsn-sol ask`, `pqtlsn-sol prover run`): for a request it claimed, it opens a
//!   released response (an opened FULFILLED, or UNANSWERED under `PAY_ON_ANSWER`, pays its fee),
//!   settles once the request may settle, and closes its buffer (its rent), including the orphan
//!   upload of a claim that lapsed;
//! - the seat (`pqtlsn-sol seat run`): for a request it released, it settles once the request may
//!   settle, which pays its fee;
//! - the requester closes the request itself (`ask`, `request close`): that rent is its payer's.
//!
//! [`chore`] is the rule, a function of the account alone; the keepers run it on every round.
//! Each party is paid into its DREGG account as [`Ctx::token_of`] names it (the profile's `token`
//! for the profile's own key, else the owner's associated account); an associated account that
//! does not exist yet is created in the settling transaction, paid by the sender, and said so.

use crate::ctx::Ctx;
use crate::net::Landed;
use crate::out::{b58, Out};
use crate::profile::Res;
use pqtlsn_sol_seat::soltx::{Address, Keypair};
use pqtlsn_sol_wire::account::request as rq;
use std::time::{Duration, Instant};

/// Whose interest the request is followed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The key that claimed the request (or, self-proving, created it).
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
    /// Pay out, expire, or reopen a lapsed claim ([`settle_as`]).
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
    let (deadline, commit) = (u64_at(d, rq::DEADLINE_SLOT), u64_at(d, rq::COMMIT_SLOT));
    let release_end = rq::release_end(deadline, commit);
    if d[rq::SETTLED] != 0 {
        // Settled: only a buffer's rent is left for the prover (`CloseRequest` waits for it).
        let buffer_open = u32::from_le_bytes(d[rq::BUFFER_LEN..rq::BUFFER_LEN + 4].try_into().expect("4 bytes")) != 0;
        return if role == Role::Prover && my_buffer && (buffer_open || !mine) { Chore::CloseBuffer } else { Chore::Done };
    }
    match role {
        Role::Seat => match state {
            // Without the response check NO_ANSWER pays the seat nothing (`sol/program`, `settle`).
            rq::NO_ANSWER if rq::check(d).unwrap_or(0) & rq::CHECK_TAGS == 0 => Chore::Done,
            rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED => Chore::Settle,
            rq::RELEASED if slot > release_end.saturating_add(rq::OPEN_GRACE) => Chore::Settle,
            rq::RELEASED => Chore::Wait,
            // Its release may still be landing until the release window ends; after it, nothing is
            // owed to it.
            rq::COMMITTED if slot <= release_end => Chore::Wait,
            _ => Chore::Done,
        },
        // Another key holds it now (a lapsed claim of this one was reopened and taken, or it never
        // was this one's): only an orphaned upload is left.
        Role::Prover if !mine => {
            if my_buffer {
                Chore::CloseBuffer
            } else {
                Chore::Done
            }
        }
        Role::Prover => match state {
            rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED => Chore::Settle,
            rq::RELEASED if slot > release_end.saturating_add(rq::OPEN_GRACE) => Chore::Settle,
            rq::RELEASED => Chore::Open,
            rq::COMMITTED if slot > release_end => Chore::Settle,
            rq::COMMITTED => Chore::Wait,
            // Claimed with nothing sealed: only an upload's rent is this prover's. A lapsed claim is
            // taken by the next `Claim` itself, so with no upload there is nothing to do. A bond (a
            // checked request) is owed back too: at the reopening or the expiry.
            rq::CLAIMED if !my_buffer && rq::bond_posted(d) != Some(true) => Chore::Done,
            rq::CLAIMED => {
                let lapsed = slot > u64_at(d, rq::CLAIM_SLOT).saturating_add(u64_at(d, rq::CLAIM_WINDOW));
                // Past the deadline it expires; a pool claim that lapsed before it reopens (and the
                // upload becomes an orphan, the bond comes back). Either is a `Settle`, after which
                // the buffer closes.
                if slot > deadline || (lapsed && d[rq::MODE] == rq::MODE_POOL) {
                    Chore::Settle
                } else {
                    Chore::Wait
                }
            }
            _ => Chore::Done,
        },
    }
}

/// The slot after which the request at `d` may settle, if it may not now: a released request after
/// the open grace (an opened one concludes, and settles, at once), a committed one after its
/// release window, a claimed one after its claim window (a pool claim that lapses reopens) or its
/// deadline. `None` once it may settle, or has.
#[must_use]
pub fn settles_from(d: &[u8]) -> Option<u64> {
    if !rq::is_request(d) || d[rq::SETTLED] != 0 {
        return None;
    }
    let (deadline, commit) = (u64_at(d, rq::DEADLINE_SLOT), u64_at(d, rq::COMMIT_SLOT));
    match d[rq::STATE] {
        rq::RELEASED => Some(rq::release_end(deadline, commit).saturating_add(rq::OPEN_GRACE)),
        rq::COMMITTED => Some(rq::release_end(deadline, commit)),
        rq::CLAIMED if d[rq::MODE] == rq::MODE_POOL => Some(u64_at(d, rq::CLAIM_SLOT).saturating_add(u64_at(d, rq::CLAIM_WINDOW)).min(deadline)),
        rq::OPEN | rq::CLAIMED => Some(deadline),
        _ => None,
    }
}

/// Whether a request in `state` has its outcome (settled or not).
#[must_use]
pub const fn concluded(state: u8) -> bool {
    matches!(state, rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED | rq::EXPIRED)
}

/// The request account at `req`: one the profile's base program made, at the requester and nonce
/// it records, or an error naming what is there instead.
pub fn request(ctx: &Ctx, req: &Address) -> Res<Vec<u8>> {
    let d = ctx.chain.owned("request", req, &ctx.base())?;
    ctx.ix()?.pdas.check_request(req, &ctx.base(), &d).map_err(|why| format!("request {}: {why}", b58(req)))?;
    Ok(d)
}

/// The seat account `seat`'s owner, live or closed (a closed seat's tombstone keeps it: it is
/// still paid for a release made before the close).
pub fn seat_owner(ctx: &Ctx, seat: &Address) -> Res<Address> {
    let d = ctx.chain.owned("seat", seat, &ctx.base())?;
    pqtlsn_sol_wire::account::seat::owner(&d).ok_or_else(|| format!("seat {}: an account of the program, but not a seat, live or closed", b58(seat)))
}

/// Open the released response of `req` to its conclusion, as many `Open`s as it takes, `payer`
/// paying; first waiting up to `wait` for the seat's release. A request somebody concluded
/// meanwhile (the seat's release carries the first `Open`) needs none.
pub fn open(ctx: &Ctx, payer: &Keypair, req: &Address, wait: Duration, out: &Out) -> Res<Vec<Landed>> {
    let ix = ctx.ix()?;
    let start = Instant::now();
    let mut landed = Vec::new();
    loop {
        let d = request(ctx, req)?;
        match d[rq::STATE] {
            rq::RELEASED => {
                let budget = crate::open_budget(usize::from(d[rq::N_QUERIES]));
                let l = ctx.chain.send("open", &[ix.open(payer.address(), *req, key_at(&d, rq::BUFFER), budget)], &[payer])?;
                out.note(l.line());
                landed.push(l);
            }
            s if concluded(s) => return Ok(landed),
            rq::COMMITTED if start.elapsed() < wait => std::thread::sleep(Duration::from_millis(400)),
            rq::COMMITTED => {
                return Err(format!(
                    "request {}: its seat did not release within {} s (still COMMITTED); it may release until slot {}",
                    b58(req),
                    wait.as_secs(),
                    rq::release_end(u64_at(&d, rq::DEADLINE_SLOT), u64_at(&d, rq::COMMIT_SLOT))
                ))
            }
            s => return Err(format!("request {} is {}: nothing to open", b58(req), rq::state_name(s))),
        }
    }
}

/// Settle `req` with `payer` signing and paying (the program takes a settlement from anyone):
/// the prover, the requester and the seat's owner each paid into their DREGG account. With
/// `close_too`, `payer` must be the requester: its buffer and the request close in the same
/// transaction. A request settled already is only closed (with `close_too`).
pub fn settle_as(ctx: &Ctx, payer: &Keypair, req: &Address, close_too: bool, out: &Out) -> Res<Vec<Landed>> {
    let ix = ctx.ix()?;
    let d = request(ctx, req)?;
    let me = payer.address();
    let requester = key_at(&d, rq::REQUESTER);
    if close_too && requester != me {
        return Err(format!(
            "request {}: only its requester {} closes it at once; {} may settle it, and anyone may close it {} slots after",
            b58(req),
            b58(&requester),
            b58(&me),
            rq::CLOSE_GRACE
        ));
    }
    let mut ixs = Vec::new();
    let (requester_token, create) = ctx.token_to("requester", &requester, &me, out)?;
    ixs.extend(create);
    let mut what = String::new();
    if d[rq::SETTLED] == 0 {
        let seat = key_at(&d, rq::SEAT);
        let owner = seat_owner(ctx, &seat)?;
        // A request reopened by a lapse records no submitter: nothing is paid to a prover, and the
        // program reads the requester's account in its place.
        let submitter = key_at(&d, rq::SUBMITTER);
        let prover_token = if submitter == [0; 32] {
            requester_token
        } else {
            let (t, create) = ctx.token_to("prover", &submitter, &me, out)?;
            ixs.extend(create);
            t
        };
        let (owner_token, create) = ctx.token_to("seat owner", &owner, &me, out)?;
        ixs.extend(create);
        ixs.push(ix.settle_to(*req, seat, prover_token, requester_token, owner_token, ix.builder_token_of(&d)));
        what.push_str("settle");
    } else if !close_too {
        return Ok(Vec::new());
    }
    if close_too {
        ixs.extend(ix.close_settled(me, *req, &d, requester_token).ok_or("not a request")?);
        what.push_str(if what.is_empty() { "close" } else { "+close" });
    }
    let l = ctx.chain.send(&what, &ixs, &[payer])?;
    out.note(l.line());
    Ok(vec![l])
}

/// The buffer `payer` made for `req` closed, its rent back to `payer`: after the settlement, or
/// at once for the orphan of a claim that lapsed (the request reopened, or closed).
pub fn close_buffer_as(ctx: &Ctx, payer: &Keypair, req: &Address, out: &Out) -> Res<Landed> {
    let ix = ctx.ix()?;
    let me = payer.address();
    let close = match ctx.chain.account(req)? {
        Some(a) if a.owner == ctx.base() && rq::is_request(&a.data) => ix.close_buffer_for(*req, &a.data, None, me).ok_or("not a request")?,
        _ => ix.close_buffer(*req, me),
    };
    let l = ctx.chain.send("close_buffer", &[close], &[payer])?;
    out.note(l.line());
    Ok(l)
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
    let (token, create) = ctx.token_to("requester", &requester, &payer.address(), out)?;
    ixs.extend(create);
    ixs.extend(ix.close_settled(payer.address(), *req, &d, token).ok_or("not a request")?);
    let l = ctx.chain.send("close_request", &ixs, &[payer])?;
    out.note(l.line());
    Ok(l)
}

/// What a requester does once its answer is read: settle, and close the buffer and the request,
/// in one transaction (the profile's keypair signing).
pub fn finish(ctx: &Ctx, req: &Address, out: &Out) -> Res<Vec<Landed>> {
    settle_as(ctx, &ctx.keypair()?, req, true, out)
}

/// Send `c` for `req` as `payer` ([`chore`]'s answer); what landed.
pub fn send_chore(ctx: &Ctx, payer: &Keypair, req: &Address, c: Chore, out: &Out) -> Res<Vec<Landed>> {
    match c {
        Chore::Wait | Chore::Done => Ok(Vec::new()),
        Chore::Open => open(ctx, payer, req, Duration::ZERO, out),
        Chore::Settle => settle_as(ctx, payer, req, false, out),
        Chore::CloseBuffer => close_buffer_as(ctx, payer, req, out).map(|l| vec![l]),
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
        d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&ME);
        for (at, v) in [(rq::DEADLINE_SLOT, 1_000u64), (rq::CLAIM_SLOT, 100), (rq::CLAIM_WINDOW, 50), (rq::COMMIT_SLOT, 120)] {
            d[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        d
    }

    /// The windows are the program's: a chore is never sent before the program takes it, and every
    /// state a request can stop in has one for the party that is owed something.
    #[test]
    fn each_party_finishes_what_it_is_owed_once_the_program_takes_it() {
        use Chore::*;
        let end = rq::release_end(1_000, 120);
        let grace = end + rq::OPEN_GRACE;
        let p = |state: u8, slot: u64, buf: bool| chore(Role::Prover, &ME, Some(&request(state)), slot, buf);
        let s = |state: u8, slot: u64| chore(Role::Seat, &ME, Some(&request(state)), slot, false);
        for st in [rq::FULFILLED, rq::UNANSWERED, rq::FAULTED] {
            assert_eq!((p(st, 500, true), s(st, 500)), (Settle, Settle));
        }
        assert_eq!((p(rq::NO_ANSWER, 500, true), s(rq::NO_ANSWER, 500)), (Settle, Done));
        let mut checked = request(rq::NO_ANSWER);
        checked[rq::CHECK] = rq::CHECK_TAGS;
        assert_eq!(chore(Role::Seat, &ME, Some(&checked), 500, false), Settle);
        assert_eq!((p(rq::RELEASED, 500, true), s(rq::RELEASED, 500)), (Open, Wait));
        assert_eq!((p(rq::RELEASED, grace, true), s(rq::RELEASED, grace)), (Open, Wait));
        assert_eq!((p(rq::RELEASED, grace + 1, true), s(rq::RELEASED, grace + 1)), (Settle, Settle));
        assert_eq!(p(rq::COMMITTED, end, true), Wait);
        assert_eq!(p(rq::COMMITTED, end + 1, true), Settle);
        assert_eq!(s(rq::COMMITTED, end), Wait, "the seat's release may be landing");
        assert_eq!(s(rq::COMMITTED, end + 1), Done);
        assert_eq!(p(rq::CLAIMED, 150, true), Wait);
        assert_eq!(p(rq::CLAIMED, 151, true), Settle);
        assert_eq!(p(rq::CLAIMED, 1_001, true), Settle);
        assert_eq!((p(rq::CLAIMED, 151, false), p(rq::CLAIMED, 1_001, false)), (Done, Done));
        let mut bonded = request(rq::CLAIMED);
        bonded[rq::CHECK] = rq::CHECK_TAGS;
        let pb = |slot: u64| chore(Role::Prover, &ME, Some(&bonded), slot, false);
        assert_eq!((pb(150), pb(151), pb(1_001)), (Wait, Settle, Settle));
        let mut own = request(rq::CLAIMED);
        own[rq::MODE] = rq::MODE_SELF;
        assert_eq!(chore(Role::Prover, &ME, Some(&own), 151, true), Wait, "a self claim does not lapse before its deadline");
        let mut settled = request(rq::FULFILLED);
        settled[rq::SETTLED] = 1;
        settled[rq::BUFFER_LEN] = 1;
        assert_eq!(chore(Role::Prover, &ME, Some(&settled), 2_000, true), CloseBuffer);
        assert_eq!(chore(Role::Seat, &ME, Some(&settled), 2_000, false), Done);
        settled[rq::BUFFER_LEN] = 0;
        assert_eq!(chore(Role::Prover, &ME, Some(&settled), 2_000, false), Done);
        let mut other = request(rq::CLAIMED);
        other[rq::SUBMITTER] = 9;
        assert_eq!(chore(Role::Prover, &ME, Some(&other), 151, true), CloseBuffer);
        assert_eq!(chore(Role::Prover, &ME, Some(&other), 151, false), Done);
        assert_eq!(chore(Role::Prover, &ME, None, 0, true), CloseBuffer);
        assert_eq!(chore(Role::Prover, &ME, None, 0, false), Done);
        assert_eq!(chore(Role::Seat, &ME, None, 0, false), Done);
    }

    /// `settles_from` is the last slot `chore` waits through: one slot later the prover settles.
    #[test]
    fn a_request_settles_the_slot_after_settles_from() {
        for state in [rq::RELEASED, rq::COMMITTED, rq::CLAIMED] {
            let d = request(state);
            let from = settles_from(&d).unwrap();
            assert_ne!(chore(Role::Prover, &ME, Some(&d), from, true), Chore::Settle, "state {state} at {from}");
            assert_eq!(chore(Role::Prover, &ME, Some(&d), from + 1, true), Chore::Settle, "state {state} after {from}");
        }
        assert_eq!(settles_from(&request(rq::FULFILLED)), None);
    }
}
