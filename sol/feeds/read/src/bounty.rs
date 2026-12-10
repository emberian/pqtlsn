//! The sponsorship bounty (`docs/FEEDS.md` §3): accrual at `rate` a second up to `cap`, kept as an
//! amount, paid in full to a reading at most [`crate::FRESH_S`] old and less, linearly, to an older
//! one, nothing at the topic's `max_skew_s`. The unpaid part stays accrued.

/// What a listed seat has accrued by `t`: `min(cap, banked + rate × max(0, t − last_paid))`, in
/// `u128` and saturating.
#[must_use]
pub fn accrued(banked: u64, rate: u64, cap: u64, last_paid: i64, t: i64) -> u64 {
    let dt = u128::try_from(i128::from(t) - i128::from(last_paid)).unwrap_or(0);
    let a = u128::from(banked).saturating_add(u128::from(rate).saturating_mul(dt));
    a.min(u128::from(cap)) as u64
}

/// The part of `accrued` paid to a reading `age` seconds old (`now − date`, at least 0) on a topic
/// of `max_skew_s` (above `FRESH_S`), at most `balance`: all of it up to `FRESH_S`, none from
/// `max_skew_s`, floored in between.
#[must_use]
pub fn paid(accrued: u64, age: i64, max_skew_s: u32, balance: u64) -> u64 {
    let age = age.max(0);
    let skew = i64::from(max_skew_s);
    let p = if age <= crate::FRESH_S {
        accrued
    } else if age >= skew {
        0
    } else {
        // skew > age > FRESH_S, so both factors are positive and the quotient at most `accrued`.
        (u128::from(accrued) * (skew - age) as u128 / (skew - crate::FRESH_S) as u128) as u64
    };
    p.min(balance)
}

/// One seat's slot of a sponsorship.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub last_paid: i64,
    pub banked: u64,
}

/// A refresh at `now` of a reading dated `date`: the slot after it and the amount paid.
#[must_use]
pub fn refresh(slot: Slot, rate: u64, cap: u64, now: i64, date: u64, max_skew_s: u32, balance: u64) -> (Slot, u64) {
    let a = accrued(slot.banked, rate, cap, slot.last_paid, now);
    let age = i64::try_from(i128::from(now) - i128::from(date)).unwrap_or(i64::MAX);
    let p = paid(a, age, max_skew_s, balance);
    (Slot { last_paid: now, banked: a - p }, p)
}

/// New terms at time `t`: every slot's accrual up to `t` is kept as an amount at the old terms.
#[must_use]
pub fn settle_terms(slot: Slot, old_rate: u64, old_cap: u64, t: i64) -> Slot {
    Slot { last_paid: t, banked: accrued(slot.banked, old_rate, old_cap, slot.last_paid, t) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SKEW: u32 = 600;

    #[test]
    fn a_lone_keeper_is_paid_the_cap_at_cap_over_rate_and_at_twice_that() {
        let (rate, cap) = (10, 36_000);
        for wait in [cap / rate, 2 * cap / rate] {
            let (s, p) = refresh(Slot { last_paid: 0, banked: 0 }, rate, cap, wait as i64, wait, SKEW, u64::MAX);
            assert_eq!((p, s.banked), (cap, 0));
        }
    }

    #[test]
    fn a_reading_of_half_the_slope_is_paid_half_and_the_rest_stays_banked() {
        let (rate, cap) = (1, 1_000);
        let now = 5_000i64;
        let age = (i64::from(SKEW) + 60) / 2;
        let (s, p) = refresh(Slot { last_paid: 0, banked: 0 }, rate, cap, now, (now - age) as u64, SKEW, u64::MAX);
        assert_eq!((p, s.banked), (500, 500));
        // One second later a fresh reading: the other half and the second's accrual.
        let (s, p) = refresh(s, rate, cap, now + 1, (now + 1) as u64, SKEW, u64::MAX);
        assert_eq!((p, s.banked), (501, 0));
        // At max_skew nothing is paid, and the whole accrual stays.
        let (s, p) = refresh(Slot { last_paid: 0, banked: 0 }, rate, cap, now, (now - i64::from(SKEW)) as u64, SKEW, u64::MAX);
        assert_eq!((p, s.banked), (0, 1_000));
    }

    /// Over any run, the total paid is at most `rate × T + cap` at the highest terms in force,
    /// because `banked ≤ cap` always.
    #[test]
    fn total_paid_never_exceeds_rate_times_time_plus_cap() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % m
        };
        for _ in 0..200 {
            let (mut rate, mut cap) = (1 + next(50), 1 + next(5_000));
            let (mut max_rate, mut max_cap) = (rate, cap);
            let mut s = Slot { last_paid: 0, banked: 0 };
            let (mut now, mut total) = (0i64, 0u128);
            for _ in 0..300 {
                now += next(400) as i64;
                if next(10) == 0 {
                    // New terms at `now`.
                    s = settle_terms(s, rate, cap, now);
                    rate = 1 + next(50);
                    cap = 1 + next(5_000);
                    max_rate = max_rate.max(rate);
                    max_cap = max_cap.max(cap);
                }
                let age = next(700) as i64 - 60;
                let (n, p) = refresh(s, rate, cap, now, (now - age) as u64, SKEW, u64::MAX);
                s = n;
                total += u128::from(p);
                assert!(s.banked <= cap);
                assert!(total <= u128::from(max_rate) * now as u128 + u128::from(max_cap), "total {total} at {now}");
            }
        }
    }

    #[test]
    fn new_terms_keep_the_accrual_as_an_amount() {
        // 1,000 banked at rate 10: a cut to rate 1 keeps it (capped at the new cap when it next
        // accrues), a raise does not multiply it.
        let s = settle_terms(Slot { last_paid: 0, banked: 0 }, 10, 5_000, 100);
        assert_eq!(s, Slot { last_paid: 100, banked: 1_000 });
        assert_eq!(accrued(s.banked, 1, 5_000, s.last_paid, 100), 1_000);
        assert_eq!(accrued(s.banked, 1, 600, s.last_paid, 100), 600);
        assert_eq!(accrued(s.banked, 100, 50_000, s.last_paid, 101), 1_100);
    }

    #[test]
    fn the_vault_bounds_the_payment_and_overflow_saturates() {
        assert_eq!(paid(1_000, 0, SKEW, 300), 300);
        assert_eq!(accrued(u64::MAX, u64::MAX, u64::MAX, i64::MIN, i64::MAX), u64::MAX);
        assert_eq!(accrued(5, 10, 100, 50, 10), 5, "a clock behind last_paid accrues nothing");
    }
}
