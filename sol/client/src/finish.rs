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
            rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED => Chore::Settle,
            rq::RELEASED if slot > release_end.saturating_add(rq::OPEN_GRACE) => Chore::Settle,
            rq::RELEASED => Chore::Open,
            // Unreleased by the end of its release window: reopened before the deadline (its bond
            // back, the serving seat struck under the authenticated engine), else it expires
            // (EXPIRED_SEAT_SILENT or EXPIRED_UNRELEASED), the prover fee back to the requester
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
        // The serving seat; a request never committed has none, and the program reads no seat or
        // prover account for it (the requester's stand in).
        let seat = key_at(&d, rq::SEAT);
        let submitter = key_at(&d, rq::SUBMITTER);
        let owner = if seat == [0; 32] { requester } else { seat_owner(ctx, &seat)? };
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

/// `Reopen` of `req`, `payer` sending it (anyone may): the request committed and unreleased past
/// its release end, before its deadline, is open again; the committing prover's bond, if it posted
/// one, returns to its DREGG account (created in the same transaction if missing, paid by `payer`).
pub fn reopen_as(ctx: &Ctx, payer: &Keypair, req: &Address, out: &Out) -> Res<Landed> {
    let ix = ctx.ix()?;
    let d = request(ctx, req)?;
    let submitter = key_at(&d, rq::SUBMITTER);
    let mut ixs = Vec::new();
    let prover_token = if rq::bond_posted(&d) == Some(true) {
        let (t, create) = ctx.token_to("prover", &submitter, &payer.address(), out)?;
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
/// attempt it committed was reopened) at once.
pub fn close_buffer_as(ctx: &Ctx, payer: &Keypair, req: &Address, out: &Out) -> Res<Landed> {
    let ix = ctx.ix()?;
    let l = ctx.chain.send("close_buffer", &[ix.close_buffer(*req, payer.address())], &[payer])?;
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

/// Settle and close this key's own requests that ended with no commitment (OPEN past the deadline,
/// or with every listed seat struck), and close those settled already: what a keeper leaves behind
/// when the prover its pool request named never committed it ([`crate::answer::awaited`]). At most
/// once a minute in a process, as one listing of the base program's requests; how many it finished.
pub fn sweep_expired(ctx: &Ctx, out: &Out) -> Res<usize> {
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
        let open_and_over = d[rq::STATE] == rq::OPEN && d[rq::SETTLED] == 0 && (slot >= u64_at(&d, rq::DEADLINE_SLOT) || rq::all_struck(&d));
        let expired_settled = d[rq::STATE] == rq::EXPIRED && d[rq::SETTLED] != 0;
        if !(open_and_over || expired_settled) {
            continue;
        }
        match settle_as(ctx, &payer, &req, true, out) {
            Ok(_) => n += 1,
            Err(e) => out.note(format!("request {} (expired, never committed): {e}", b58(&req))),
        }
    }
    Ok(n)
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
        Chore::Reopen => reopen_as(ctx, payer, req, out).map(|l| vec![l]),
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
        if state != rq::OPEN {
            d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&ME);
        }
        for (at, v) in [(rq::DEADLINE_SLOT, 1_000u64), (rq::COMMIT_SLOT, 120), (rq::COMMIT_BY, 400)] {
            d[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        d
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
        assert_eq!((p(rq::RELEASED, 500, true), s(rq::RELEASED, 500)), (Open, Wait));
        assert_eq!((p(rq::RELEASED, grace, true), s(rq::RELEASED, grace)), (Open, Wait));
        assert_eq!((p(rq::RELEASED, grace + 1, true), s(rq::RELEASED, grace + 1)), (Settle, Settle));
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
}
