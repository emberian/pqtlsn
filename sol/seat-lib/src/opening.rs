//! How many bytes one `Open` asks for: the largest budget whose transaction fits under the compute
//! limit, found by simulating, before each `Open` the stock client, the seat's daemon and the pages
//! send (`sol/client/src/finish.rs`, `seat/web/release.js` mirrors it line for line).
//!
//! The program's constants (`pqtlsn_sol_wire::ix::open_budget`, `RECORD_COST`, `opener_cu`) price
//! a byte from a measured response; what a byte costs depends on its content (JSON nesting and
//! escapes, a response ending, a value taken early and the rest only authenticated), so a constant
//! budget is either optimistic (every `Open` runs out of units and the request is stuck RELEASED:
//! devnet, 2026-12-12, a crates.io batch at ~99 CU a byte against the 89 assumed) or wasteful. The
//! search starts from the constant (or from the units a byte cost in the last `Open` of the same
//! request), grows the budget while the simulation leaves headroom and shrinks it when it runs out,
//! at most [`MAX_SIMULATIONS`] simulations a transaction; [`FLOOR`] is what it sends when none fits,
//! which always advances (the program takes at least one piece of a record whatever the budget).

use crate::soltx::CU_MAX;

/// The units a picked budget's simulation may use: 95% of [`CU_MAX`], the rest a margin for what
/// can differ when the transaction lands (another `Open` of the same request landing first makes
/// this one read other bytes).
pub const TARGET_CU: u64 = CU_MAX as u64 * 95 / 100;
/// The most simulations one `Open` costs.
pub const MAX_SIMULATIONS: usize = 3;
/// The least budget sent: one 64-byte piece.
pub const FLOOR: u32 = 64;

/// What simulating an `Open` of a budget said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sim {
    /// It succeeded using this many units.
    Units(u64),
    /// It ran out of compute units.
    OutOfUnits,
    /// It failed otherwise (the reason): nothing to pick.
    Refused(String),
}

/// The budget to send, the units its simulation used (`None` for [`FLOOR`] sent unsimulated or
/// unfitted), and what to remember for the next `Open` of the same request: units a budget byte
/// cost, in thousandths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Picked {
    pub budget: u32,
    pub units: Option<u64>,
    pub memory: Option<u64>,
}

/// `n` rounded down to whole 64-byte pieces, within `[FLOOR, cap]` (`cap` itself when it is below
/// the next piece: the rest of the response).
fn clamp(n: u64, cap: u32) -> u32 {
    let n = u32::try_from(n).unwrap_or(u32::MAX);
    if n >= cap {
        return cap.max(FLOOR);
    }
    (n & !63).max(FLOOR)
}

/// The largest budget up to `cap` (the rest of the response, `u32::MAX` when unknown) whose `Open`
/// fits under [`TARGET_CU`], by `simulate`: first `model` (the program's constant), or the budget
/// `memory` (units a byte in thousandths, from the last `Open` of this request) says fits; then
/// toward [`TARGET_CU`] by the units the simulation used, larger while it fits and the response has
/// more, smaller (halved) when it ran out; at most [`MAX_SIMULATIONS`] simulations. With nothing
/// fitting, [`FLOOR`]. An `Open` the simulation refuses for another reason is that reason.
pub fn pick(model: u32, cap: u32, memory: Option<u64>, mut simulate: impl FnMut(u32) -> Sim) -> Result<Picked, String> {
    let mut b = match memory {
        Some(m) if m > 0 => clamp(TARGET_CU * 1000 / m, cap),
        _ => clamp(u64::from(model), cap),
    };
    // The largest budget that fit, with its units; the smallest that did not.
    let mut fit: Option<(u32, u64)> = None;
    let mut over: Option<u32> = None;
    for _ in 0..MAX_SIMULATIONS {
        match simulate(b) {
            // Within the limit but past the target: too large, by as much as it is past.
            Sim::Units(u) if u > TARGET_CU => {
                over = Some(over.map_or(b, |o| o.min(b)));
                let floor = fit.map_or(FLOOR, |(f, _)| f + 64);
                let next = clamp(u64::from(b) * TARGET_CU / u, cap).max(floor);
                if next >= b {
                    break;
                }
                b = next;
            }
            Sim::Units(u) => {
                if fit.is_none_or(|(f, _)| b > f) {
                    fit = Some((b, u));
                }
                // The rest of the response fits, or the transaction is nearly full.
                if b >= cap || u >= TARGET_CU * 9 / 10 {
                    break;
                }
                let mut next = clamp(u64::from(b) * TARGET_CU / u.max(1), cap);
                if let Some(o) = over {
                    next = next.min(o.saturating_sub(64).max(FLOOR));
                }
                if next <= b {
                    break;
                }
                b = next;
            }
            Sim::OutOfUnits => {
                over = Some(over.map_or(b, |o| o.min(b)));
                let floor = fit.map_or(FLOOR, |(f, _)| f + 64);
                if b <= floor {
                    break;
                }
                b = clamp(u64::from(b) / 2, cap).max(floor);
            }
            Sim::Refused(why) => return Err(why),
        }
    }
    Ok(match fit {
        Some((budget, units)) => Picked { budget, units: Some(units), memory: Some(units * 1000 / u64::from(budget.max(1))) },
        None => Picked { budget: FLOOR, units: None, memory },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A simulator of `Open`s costing `rate` units a byte and `fixed` a transaction, recording the
    /// budgets it was asked.
    fn sim(rate: u64, fixed: u64, asked: &mut Vec<u32>) -> impl FnMut(u32) -> Sim + '_ {
        move |b| {
            asked.push(b);
            let u = fixed + rate * u64::from(b);
            if u > u64::from(CU_MAX) {
                Sim::OutOfUnits
            } else {
                Sim::Units(u)
            }
        }
    }

    /// The devnet red: the constant (14,336 bytes) at 99 units a byte runs out; the search halves,
    /// then grows to fill the transaction, in three simulations, and the next `Open` of the same
    /// request starts from what it learned and fits at once.
    #[test]
    fn an_optimistic_constant_shrinks_then_grows_and_is_remembered() {
        let mut asked = Vec::new();
        let p = pick(14_336, u32::MAX, None, sim(99, 20_000, &mut asked)).unwrap();
        assert_eq!(asked, [14_336, 7_168, 13_056]);
        assert_eq!(p.budget, 13_056);
        assert!(p.units.unwrap() <= TARGET_CU);
        let mut again = Vec::new();
        let q = pick(14_336, u32::MAX, p.memory, sim(99, 20_000, &mut again)).unwrap();
        assert_eq!(again.len(), 1, "remembered: one simulation");
        assert!(q.units.unwrap() <= TARGET_CU && q.budget >= 12_000, "{q:?}");
    }

    /// A cheap response (the early exit's tail, 20 units a byte): the budget grows past the
    /// constant toward the target, so fewer `Open`s; capped by the rest of the response.
    #[test]
    fn a_cheap_response_grows_past_the_constant_and_stops_at_its_end() {
        let mut asked = Vec::new();
        let p = pick(14_336, u32::MAX, None, sim(20, 20_000, &mut asked)).unwrap();
        assert!(p.budget > 3 * 14_336 && p.units.unwrap() <= TARGET_CU, "{p:?} after {asked:?}");
        let mut asked = Vec::new();
        let p = pick(14_336, 30_001, None, sim(20, 20_000, &mut asked)).unwrap();
        assert_eq!((p.budget, asked.len()), (30_001, 2), "the rest of the response, then stop: {asked:?}");
    }

    /// Bytes so costly that nothing above the floor fits in three tries: the floor, which always
    /// advances; and a refusal for another reason is passed on.
    #[test]
    fn nothing_fitting_sends_the_floor_and_a_refusal_is_the_reason() {
        let mut asked = Vec::new();
        let p = pick(14_336, u32::MAX, None, sim(1_000_000, 0, &mut asked)).unwrap();
        assert_eq!((p.budget, p.units, asked.len()), (FLOOR, None, MAX_SIMULATIONS));
        assert_eq!(pick(14_336, u32::MAX, None, |_| Sim::Refused("WRONG_STATE".into())), Err("WRONG_STATE".into()));
    }

    /// The fee prices a KiB's share of `Open` signatures at the units a picked `Open` fills.
    #[test]
    fn the_fee_counts_the_units_an_open_fills() {
        assert_eq!(TARGET_CU, pqtlsn_sol_wire::fees::cost::OPEN_TX_CU);
    }
}
