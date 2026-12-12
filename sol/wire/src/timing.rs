//! Time on the chain: every count of slots the protocol fixes, from the wall-clock time it must
//! cover and the slot times of the clusters it runs on.
//!
//! Measured on 2026-12-12 (`pqtlsn-research/SPEED_MEMORY_OPS_2026-12-12.md` §1.1): mainnet-beta
//! 211-217 ms a slot (Agave 4.5.0-rc.1), devnet 238-243 ms (4.5.0), a local test validator 288 ms;
//! finalized trailed confirmed by 0 to 2 slots on each.
//!
//! Two rules turn a wall-clock need into slots, and back:
//! * a count of slots that must last **at least** a time is that time at [`FASTEST_SLOT_MS`]
//!   ([`lasting`]): a cluster whose slots are slower only makes it last longer;
//! * a count of slots turned into a time it takes **at most** is taken at [`SLOWEST_SLOT_MS`]
//!   ([`at_most_ms`]): a cluster whose slots are faster only makes it pass sooner.
//!
//! The needs themselves are the `*_MS` constants below, each with what it covers. The counts the
//! program fixes ([`crate::account::request::RELEASE_WINDOW_SLOTS`],
//! [`crate::account::request::PROVER_WINDOW_SLOTS`], the graces, the longest deadline) and the
//! counts the seat and the clients plan with (`pqtlsn_sol_seat::chain::COMMIT_BASE`,
//! `pqtlsn_sol_seat::commit::{WAVE_SLOTS, LAND_SLOTS}`, `pqtlsn_sol_client::answer::SESSION_SLOTS`)
//! are written as numbers where they are defined; a test beside each holds it to its derivation
//! here.

/// The fastest a slot is taken to pass, for every count of slots that must last at least a time:
/// 150 ms, 29% below the fastest slots measured (211 ms, mainnet-beta), so a cluster may speed up
/// that much again before any such count falls short of its time.
pub const FASTEST_SLOT_MS: u64 = 150;

/// The slowest a slot is taken to pass on average, for every time computed from a count of slots
/// that must not be exceeded (the statement skew `Commit` allows, the seat's and the prover's
/// waits on a session's chain phase): 600 ms, 1.5 times the 400 ms slot the clusters ran at until
/// they sped up. The slowest measured is a local test validator's 288 ms; a cluster whose leaders
/// fall behind stretches its slots, and a time that is too short here refuses honest work.
pub const SLOWEST_SLOT_MS: u64 = 600;

/// The slot time a page shows a count of slots at ("≈ in 4 min") before it has read the cluster's
/// own from its recent performance samples: 230 ms, within 10% of every cluster measured
/// (mainnet-beta 211-217 ms, devnet 238-243 ms). Nothing counts with it: a window or a wait is
/// counted at [`FASTEST_SLOT_MS`] or [`SLOWEST_SLOT_MS`]; this only turns slots into the times
/// people read.
pub const TYPICAL_SLOT_MS: u64 = 230;

/// How far a finalized read trails the cluster's newest slot, at most, wherever a count of slots
/// budgets for it: 32, the root depth of the vote-lockout rule (a slot is rooted 31 votes after
/// it), which a cluster finalizing by lockouts shows, and 16 times the 0-2 slots measured on the
/// clusters that finalize as they confirm. A longer lag shortens what the windows leave for the
/// work they budget for (a commitment may land after its commit-by slot, a release after its
/// release end): liveness only. The seat releases over a commitment it read at finalized, whatever
/// the lag, so commit-before-release does not rest on this number.
pub const FINALITY_SLOTS: u64 = 32;

/// The longest a prover takes to see a request it may commit: the slowest poll in use (the devnet
/// prover daemon's 20 s; the client's default is 5 s).
pub const DISCOVERY_MS: u64 = 20_000;

/// The longest a whole session takes, cold: 60.0 s measured over a home uplink to a devnet seat,
/// 46 s of it the computation's traffic (a pool session with its prover beside the seat: 19.5 s).
pub const SESSION_MS: u64 = 60_000;

/// The pause between the requests of one session (the driver's `Timing::request_gap`).
pub const REQUEST_GAP_MS: u64 = 1_000;

/// One send of a transaction before it is sent again unconfirmed (`pqtlsn_sol_seat::soltx::
/// RESEND_EVERY`): the time the last transaction of an upload, the one carrying `Commit`, is given
/// to land.
pub const RESEND_MS: u64 = 8_000;

/// An upload wave's own time beside its finalization: the blockhash read, the landing and the
/// confirmation poll (2.4 s measured on devnet, and the client's 0.5 s polling quantum).
pub const WAVE_MS: u64 = 3_200;

/// The endorsement's way back to the prover and the prover's reads before its first transaction:
/// its check of the endorsement, the request, its buffer and the rent, about 8 agreed reads at
/// 0.8 s over post-quantum TLS from a home uplink.
pub const ENDORSED_READS_MS: u64 = 6_400;

/// What a seat is given to land its release once it reads the commitment at finalized: two of its
/// sends (`pqtlsn_sol_seat::soltx::SUBMIT_TIMEOUT`, 120 s each, resending every [`RESEND_MS`]): one,
/// and one more through another endpoint after the first failed. The proof check under the
/// asymmetric engine takes about a second of it.
pub const RELEASE_MS: u64 = 240_000;

/// A day.
pub const DAY_MS: u64 = 86_400_000;

/// The slots that last at least `ms` milliseconds: `ms` at [`FASTEST_SLOT_MS`], rounded up.
#[must_use]
pub const fn lasting(ms: u64) -> u64 {
    ms.div_ceil(FASTEST_SLOT_MS)
}

/// The most milliseconds `slots` slots take: `slots` at [`SLOWEST_SLOT_MS`].
#[must_use]
pub const fn at_most_ms(slots: u64) -> u64 {
    slots.saturating_mul(SLOWEST_SLOT_MS)
}

/// Slots that last at least a day ([`DAY_MS`]): 576,000. The graces after a release end and a
/// settlement ([`crate::account::request::OPEN_GRACE`], [`crate::account::request::CLOSE_GRACE`]),
/// the least an attested seat's key serves, and the applications' "a day" windows.
pub const DAY_SLOTS: u64 = 576_000;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::request as rq;

    /// Each count of slots the program fixes is its wall-clock need at the slot time its rule
    /// takes, and the slot times sit on the right side of every measured one: a constant edited
    /// without its derivation, or a derivation moved, fails here.
    #[test]
    fn the_programs_slot_counts_are_their_times_at_the_measured_slot_times() {
        // Measured: 211-217 ms mainnet-beta, 238-243 ms devnet, 288 ms local.
        const { assert!(FASTEST_SLOT_MS < 211 && SLOWEST_SLOT_MS > 288) };
        assert_eq!(rq::PROVER_WINDOW_SLOTS, FINALITY_SLOTS + lasting(DISCOVERY_MS + SESSION_MS + RESEND_MS));
        assert_eq!(rq::RELEASE_WINDOW_SLOTS, FINALITY_SLOTS + lasting(RELEASE_MS));
        assert_eq!(DAY_SLOTS, lasting(DAY_MS));
        assert_eq!((rq::OPEN_GRACE, rq::CLOSE_GRACE), (DAY_SLOTS, DAY_SLOTS));
        // The longest deadline bounds how long an escrow stays locked: a year at most, so at the
        // slowest slot.
        assert_eq!(rq::MAX_DEADLINE_SLOTS, 365 * DAY_MS / SLOWEST_SLOT_MS);
        assert_eq!(rq::STATEMENT_SKEW, pqtlsn_wire::statement::STATEMENT_TIME_SKEW + at_most_ms(rq::MAX_COMMIT_WINDOW_SLOTS).div_ceil(1000));
        // At the measured slot times, in seconds: the prover's window, the release window, a day.
        let secs = |slots: u64, ms: u64| slots * ms / 1000;
        assert_eq!((secs(rq::PROVER_WINDOW_SLOTS, 215), secs(rq::RELEASE_WINDOW_SLOTS, 215), secs(DAY_SLOTS, 215)), (133, 350, 123_840));
    }

    /// The slot time the pages show is a measured one to within 10%, and between the two bounds
    /// everything is counted at.
    #[test]
    fn the_shown_slot_time_is_within_a_tenth_of_every_measured_one() {
        const { assert!(FASTEST_SLOT_MS < TYPICAL_SLOT_MS && TYPICAL_SLOT_MS < SLOWEST_SLOT_MS) };
        for measured in [211, 217, 238, 243] {
            assert!(TYPICAL_SLOT_MS.abs_diff(measured) * 10 <= measured, "{TYPICAL_SLOT_MS} ms against {measured} ms");
        }
    }

    #[test]
    fn lasting_rounds_up_and_at_most_saturates() {
        assert_eq!((lasting(0), lasting(1), lasting(150), lasting(151)), (0, 1, 1, 2));
        assert_eq!(at_most_ms(u64::MAX), u64::MAX);
    }
}
