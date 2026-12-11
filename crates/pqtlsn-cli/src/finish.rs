//! Finishing a request: the `Open`, `Settle` and `CloseBuffer` a party sends for a request it has
//! an interest in. Nobody is paid to send them (review 1.1: a reward for them would be farmed), so
//! each party's own software sends the ones that pay it or return its rent:
//!
//! - the prover (`pqtlsn prove`, `pqtlsn prover-daemon`): for a request it claimed, it opens a
//!   released response (an opened FULFILLED, or UNANSWERED under `PAY_ON_ANSWER`, pays its fee),
//!   settles once the request may settle, and closes its buffer (its rent), including the orphan
//!   upload of a claim that lapsed;
//! - the seat (`pqtlsn seat` with chain order): for a request it released, it settles once the
//!   request may settle, which pays its fee;
//! - the requester closes the request itself (`pqtlsn prove` in mode A, `pqtlsn-sol
//!   close-request`): that rent is its payer's.
//!
//! [`chore`] is the rule, a function of the account alone; the daemons run it on every poll.

use pqtlsn_sol_wire::account::request as rq;

/// Whose interest the request is followed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// The key that claimed the request (or, in mode A, created it).
    Prover,
    /// The seat's owner, which released it.
    Seat,
}

/// What to send next for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Chore {
    /// Nothing yet: a window has not ended.
    Wait,
    /// Open the released response (`pqtlsn-sol open`).
    Open,
    /// `pqtlsn-sol settle`: pay out, expire, or reopen a lapsed claim.
    Settle,
    /// `pqtlsn-sol close-buffer`: this prover's buffer rent back.
    CloseBuffer,
    /// Nothing more this party has an interest in.
    Done,
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

/// The next chore for `role` (as key `me`) on the request whose account is `d` (`None`: closed) at
/// `slot`; `my_buffer` says whether a buffer this key made for the request still exists. The same
/// windows the program applies (`sol/program`, `settle`), so a chore returned here lands.
pub(crate) fn chore(role: Role, me: &[u8; 32], d: Option<&[u8]>, slot: u64, my_buffer: bool) -> Chore {
    let Some((d, layout)) = d.and_then(|d| rq::layout(d).map(|l| (d, l))) else {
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
    if !layout.is_current() {
        // Funded before an upgrade past its layout: nothing it waits for can come, and it settles
        // at once (`sol/DEPLOY.md`, "Upgrading in place"). The seat is owed only for a release.
        return match role {
            Role::Seat if matches!(state, rq::RELEASED | rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED) => Chore::Settle,
            Role::Prover if mine => Chore::Settle,
            Role::Prover if my_buffer => Chore::CloseBuffer,
            _ => Chore::Done,
        };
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
        Role::Prover if !mine => {
            // Another key holds it now (a lapsed claim of this one was reopened and taken, or it
            // never was this one's): only an orphaned upload is left.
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
            // taken by the next `Claim` itself, so with no upload there is nothing to do.
            // A bond (a checked request) is owed back too: at the reopening or the expiry.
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
/// deadline. `None` once it may settle (a request of a retired layout may at once), or has.
pub(crate) fn settles_from(d: &[u8]) -> Option<u64> {
    if !rq::layout(d)?.is_current() || d[rq::SETTLED] != 0 {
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

/// The seat's settler (`pqtlsn notary-daemon` with `chain.settle_cmd`): every `poll`, each request
/// this seat released (a `release-<request>.bin` file the releaser wrote in `dir`) is read through
/// `view`; once it may settle, `cmd` runs (`sh -c`) with `PQTLSN_SOL_REQUEST` set to it; once
/// nothing more is owed, its file moves to `dir/settled/`. Runs for the daemon's life.
pub(crate) fn seat_settler(
    view: &dyn pqtlsn_mpc::chain::ChainView,
    dir: &std::path::Path,
    owner: &[u8; 32],
    cmd: &str,
    poll: std::time::Duration,
    log: &(dyn Fn(&str) + Send + Sync),
) -> ! {
    loop {
        if let (Ok(entries), Ok(slot)) = (std::fs::read_dir(dir), view.slot()) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let Some(b58) = name.strip_prefix("release-").and_then(|n| n.strip_suffix(".bin")) else { continue };
                let Some(request) = pqtlsn_mpc::chain::base58_decode(b58).and_then(|b| <[u8; 32]>::try_from(b).ok()) else { continue };
                let Ok(d) = view.account(&request) else { continue };
                match chore(Role::Seat, owner, d.as_deref(), slot, false) {
                    Chore::Settle => {
                        let ok = std::process::Command::new("sh")
                            .arg("-c")
                            .arg(cmd)
                            .env("PQTLSN_SOL_REQUEST", b58)
                            .stdin(std::process::Stdio::null())
                            .status()
                            .is_ok_and(|s| s.success());
                        log(&serde_json::json!({ "event": if ok { "settled" } else { "settle_failed" }, "request": b58, "slot": slot }).to_string());
                    }
                    Chore::Done => {
                        let to = dir.join("settled");
                        let _ = std::fs::create_dir_all(&to);
                        let _ = std::fs::rename(e.path(), to.join(&name));
                    }
                    _ => {}
                }
            }
        }
        std::thread::sleep(poll);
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
        // Concluded: settle at once, both.
        for st in [rq::FULFILLED, rq::UNANSWERED, rq::FAULTED] {
            assert_eq!((p(st, 500, true), s(st, 500)), (Settle, Settle));
        }
        // NO_ANSWER pays the seat only under the response check.
        assert_eq!((p(rq::NO_ANSWER, 500, true), s(rq::NO_ANSWER, 500)), (Settle, Done));
        let mut checked = request(rq::NO_ANSWER);
        checked[rq::CHECK] = rq::CHECK_TAGS;
        assert_eq!(chore(Role::Seat, &ME, Some(&checked), 500, false), Settle);
        // Released: the prover opens; either settles after the open grace, not before.
        assert_eq!((p(rq::RELEASED, 500, true), s(rq::RELEASED, 500)), (Open, Wait));
        assert_eq!((p(rq::RELEASED, grace, true), s(rq::RELEASED, grace)), (Open, Wait));
        assert_eq!((p(rq::RELEASED, grace + 1, true), s(rq::RELEASED, grace + 1)), (Settle, Settle));
        // Committed, never released: the prover settles (an expiry) once the release window ends;
        // nothing is owed to the seat.
        assert_eq!(p(rq::COMMITTED, end, true), Wait);
        assert_eq!(p(rq::COMMITTED, end + 1, true), Settle);
        assert_eq!(s(rq::COMMITTED, end), Wait, "the seat's release may be landing");
        assert_eq!(s(rq::COMMITTED, end + 1), Done);
        // Claimed: a lapsed pool claim with an upload is reopened (so the upload can close); past
        // the deadline it expires. Without an upload nothing is this prover's.
        assert_eq!(p(rq::CLAIMED, 150, true), Wait);
        assert_eq!(p(rq::CLAIMED, 151, true), Settle);
        assert_eq!(p(rq::CLAIMED, 1_001, true), Settle);
        assert_eq!((p(rq::CLAIMED, 151, false), p(rq::CLAIMED, 1_001, false)), (Done, Done));
        // With a bond posted (a checked request) the claimant is owed it back: settled at the lapse.
        let mut bonded = request(rq::CLAIMED);
        bonded[rq::CHECK] = rq::CHECK_TAGS;
        let pb = |slot: u64| chore(Role::Prover, &ME, Some(&bonded), slot, false);
        assert_eq!((pb(150), pb(151), pb(1_001)), (Wait, Settle, Settle));
        let mut own = request(rq::CLAIMED);
        own[rq::MODE] = rq::MODE_SELF;
        assert_eq!(chore(Role::Prover, &ME, Some(&own), 151, true), Wait, "a self claim does not lapse before its deadline");
        // Settled: the buffer's rent, then nothing.
        let mut settled = request(rq::FULFILLED);
        settled[rq::SETTLED] = 1;
        settled[rq::BUFFER_LEN] = 1;
        assert_eq!(chore(Role::Prover, &ME, Some(&settled), 2_000, true), CloseBuffer);
        assert_eq!(chore(Role::Seat, &ME, Some(&settled), 2_000, false), Done);
        settled[rq::BUFFER_LEN] = 0;
        assert_eq!(chore(Role::Prover, &ME, Some(&settled), 2_000, false), Done);
        // Another key holds it (this one's claim lapsed and was retaken): only the orphan.
        let mut other = request(rq::CLAIMED);
        other[rq::SUBMITTER] = 9;
        assert_eq!(chore(Role::Prover, &ME, Some(&other), 151, true), CloseBuffer);
        assert_eq!(chore(Role::Prover, &ME, Some(&other), 151, false), Done);
        // Closed: an orphan buffer, or nothing.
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

    /// A request of a retired layout settles at once, by whoever is owed something from it: the
    /// program serves it nothing else (`sol/DEPLOY.md`, "Upgrading in place").
    #[test]
    fn a_request_of_a_retired_layout_settles_at_once() {
        use Chore::*;
        for l in rq::RETIRED {
            let old = |state: u8| {
                let mut d = request(state);
                d[..8].copy_from_slice(&l.magic);
                d.truncate(l.head_len);
                d
            };
            for st in [rq::CLAIMED, rq::COMMITTED, rq::RELEASED, rq::FULFILLED] {
                assert_eq!(chore(Role::Prover, &ME, Some(&old(st)), 101, true), Settle, "{:?} {st}", l.magic);
                assert_eq!(settles_from(&old(st)), None);
            }
            assert_eq!(chore(Role::Seat, &ME, Some(&old(rq::RELEASED)), 101, false), Settle);
            assert_eq!(chore(Role::Seat, &ME, Some(&old(rq::COMMITTED)), 101, false), Done, "nothing owed to a seat that did not release");
            let mut other = old(rq::CLAIMED);
            other[rq::SUBMITTER] = 9;
            assert_eq!(chore(Role::Prover, &ME, Some(&other), 101, true), CloseBuffer);
            let mut settled = old(rq::FULFILLED);
            settled[rq::SETTLED] = 1;
            settled[rq::BUFFER_LEN] = 1;
            assert_eq!(chore(Role::Prover, &ME, Some(&settled), 101, true), CloseBuffer);
        }
    }
}
