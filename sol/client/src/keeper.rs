//! The one keeper loop (`feeds keep`, `sentry keep`, `lockfile keep`, `lockfile watch`, `prover
//! run`): each round asks what is wanted, works each entry, and reports one row per entry. An entry
//! that fails is reported with its cause and the loop goes on; the command then exits 1
//! (`Out::entry_failed`), so a script never reads success over a failed entry.
//!
//! Output: prose, one line a row (`itoa 1.0.19  request 5ths… FULFILLED  recorded 1/1  6.1 s`,
//! or `itoa 1.0.19  FAILED: <cause>`); with `--json`, one JSON object a row on stdout as it happens
//! (a log a script reads line by line, since a keeper may run until stopped), then one closing
//! object (`rounds`, `entries`, `failed`, and `error` if any).

use crate::out::Out;
use crate::profile::Res;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// How long a keeper runs.
#[derive(clap::Args, Clone, Debug, Default)]
pub struct KeepArgs {
    /// Rounds to run, then exit, at least one (default: the keeper's own: until stopped, or until
    /// nothing is wanted for one that serves a finite list of work).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub rounds: Option<u64>,
    /// Seconds between the starts of two rounds (default: the keeper's own).
    #[arg(long)]
    pub every_s: Option<u64>,
}

/// One kind of keeper.
pub trait Keeper {
    type Entry;
    /// Seconds between the starts of two rounds unless `--every-s` says otherwise.
    const EVERY_S: u64 = 10;
    /// The least time between two entries (a registry asks API clients for at most one request a
    /// second).
    const ENTRY_GAP: Duration = Duration::ZERO;
    /// What is wanted now.
    fn wanted(&mut self, out: &Out) -> Res<Vec<Self::Entry>>;
    /// How an entry is named in its row (`itoa 1.0.19`).
    fn label(&self, e: &Self::Entry) -> String;
    /// Work one entry: the row's fields (prose: `label` and the value of `"line"` if set).
    /// Progress goes to `out.note`.
    fn work(&mut self, e: Self::Entry, out: &Out) -> Res<Value>;
    /// Whether a round with nothing wanted ends the run (when `--rounds` is not given).
    fn done_when_idle(&self) -> bool {
        false
    }
    /// Work to do in place of the entry that just failed, in the same round (`None`: none). A
    /// keeper whose round takes one piece of work out of several (a prover answers one request a
    /// round) offers its next choice here, so one entry that cannot be worked does not end the
    /// round's work; the failed entry is still a failed row.
    fn instead_of_failed(&mut self) -> Option<Self::Entry> {
        None
    }
    /// Wait up to `d` before the next round. A keeper that a subscription tells of new work (a
    /// pool prover, of a request opened) ends the wait when it comes; the default waits it all.
    fn idle(&mut self, d: Duration, _out: &Out) {
        std::thread::sleep(d);
    }
}

/// Run `k` for `a.rounds` rounds (or until stopped, or until idle where the keeper says so). A
/// failed `wanted` is a failed round, reported and retried next round; a failed entry is a row
/// with `"error"`, and the round goes on with what the keeper offers in its place
/// ([`Keeper::instead_of_failed`]), then the rest of the round's entries.
pub fn run<K: Keeper>(k: &mut K, a: &KeepArgs, out: &mut Out) -> Res<()> {
    let every = Duration::from_secs(a.every_s.unwrap_or(K::EVERY_S));
    let (mut round, mut entries, mut failed) = (0u64, 0u64, 0u64);
    if a.rounds == Some(0) {
        // No round asked for: no work (the command line refuses `--rounds 0` before this).
        out.set("rounds", 0);
        return Ok(());
    }
    let emit = |out: &mut Out, prose: String, row: Value| {
        if out.json() {
            println!("{row}");
        } else {
            out.line(prose);
        }
    };
    loop {
        let start = Instant::now();
        let mut idle = false;
        match k.wanted(out) {
            Err(e) => {
                failed += 1;
                out.entry_failed();
                emit(out, format!("round {round}  FAILED: {e}"), json!({"round": round, "error": e}));
            }
            Ok(list) => {
                idle = list.is_empty();
                if idle {
                    out.note(format!("round {round}: nothing wanted"));
                }
                let mut last: Option<Instant> = None;
                let mut queue: std::collections::VecDeque<K::Entry> = list.into();
                while let Some(e) = queue.pop_front() {
                    if let Some(rest) = last.and_then(|t| K::ENTRY_GAP.checked_sub(t.elapsed())) {
                        std::thread::sleep(rest);
                    }
                    let label = k.label(&e);
                    let t = Instant::now();
                    let r = k.work(e, out);
                    last = Some(Instant::now());
                    entries += 1;
                    let secs = (t.elapsed().as_secs_f64() * 10.0).round() / 10.0;
                    match r {
                        Ok(mut row) => {
                            let line = row.get("line").and_then(Value::as_str).map(str::to_string).unwrap_or_default();
                            if let Value::Object(m) = &mut row {
                                m.remove("line");
                                m.insert("entry".into(), label.clone().into());
                                m.insert("round".into(), round.into());
                                m.insert("secs".into(), secs.into());
                            }
                            emit(out, format!("{label}  {line}  {secs:.1} s"), row);
                        }
                        Err(why) => {
                            failed += 1;
                            out.entry_failed();
                            emit(out, format!("{label}  FAILED: {why}"), json!({"entry": label, "round": round, "error": why, "secs": secs}));
                            if let Some(next) = k.instead_of_failed() {
                                queue.push_front(next);
                            }
                        }
                    }
                }
            }
        }
        round += 1;
        let over = match a.rounds {
            Some(n) => round >= n,
            None => idle && k.done_when_idle(),
        };
        if over {
            out.set("rounds", round);
            out.set("entries", entries);
            out.set("failed", failed);
            return Ok(());
        }
        if let Some(rest) = every.checked_sub(start.elapsed()) {
            k.idle(rest, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wants two entries a round, the second of which always fails.
    struct Two(u64);

    impl Keeper for Two {
        type Entry = u64;
        const EVERY_S: u64 = 0;
        fn wanted(&mut self, _: &Out) -> Res<Vec<u64>> {
            self.0 += 1;
            Ok(vec![2 * self.0, 2 * self.0 + 1])
        }
        fn label(&self, e: &u64) -> String {
            format!("entry {e}")
        }
        fn work(&mut self, e: u64, _: &Out) -> Res<Value> {
            if e % 2 == 1 {
                Err(format!("odd {e}"))
            } else {
                Ok(json!({"line": "ok"}))
            }
        }
    }

    #[test]
    fn a_failed_entry_is_counted_and_the_loop_goes_on() {
        let mut out = Out::new(false);
        run(&mut Two(0), &KeepArgs { rounds: Some(2), every_s: None }, &mut out).unwrap();
        assert_eq!(out.field("entries"), Some(&json!(4)));
        assert_eq!(out.field("failed"), Some(&json!(2)));
        assert_eq!(out.finish(Ok(())), std::process::ExitCode::from(1));
    }

    /// Wants one of three choices a round, the best first: the first fails, the second is offered
    /// in its place and is worked; the third is never needed. A chore before the choice fails too
    /// and is offered nothing in its place.
    struct Choice {
        offered: Vec<u64>,
        worked: Vec<u64>,
    }

    impl Keeper for Choice {
        type Entry = u64;
        const EVERY_S: u64 = 0;
        fn wanted(&mut self, _: &Out) -> Res<Vec<u64>> {
            self.offered = vec![2, 3];
            Ok(vec![0, 1])
        }
        fn label(&self, e: &u64) -> String {
            format!("entry {e}")
        }
        fn work(&mut self, e: u64, _: &Out) -> Res<Value> {
            self.worked.push(e);
            if e < 2 {
                Err(format!("entry {e} cannot be worked"))
            } else {
                Ok(json!({}))
            }
        }
        fn instead_of_failed(&mut self) -> Option<u64> {
            // Only the choice (entry 1) has alternatives; the chore (entry 0) has none.
            (self.worked.last() == Some(&1)).then(|| self.offered.remove(0))
        }
    }

    #[test]
    fn an_entry_that_fails_gives_way_to_the_keepers_next_choice_in_the_same_round() {
        let mut out = Out::new(false);
        let mut k = Choice { offered: Vec::new(), worked: Vec::new() };
        run(&mut k, &KeepArgs { rounds: Some(1), every_s: None }, &mut out).unwrap();
        assert_eq!(k.worked, vec![0, 1, 2], "the next choice, in the same round; the third is not needed");
        assert_eq!(out.field("entries"), Some(&json!(3)));
        assert_eq!(out.field("failed"), Some(&json!(2)));
        assert_eq!(out.finish(Ok(())), std::process::ExitCode::from(1), "a bounded run still reports the failures");
    }

    /// Wants one entry, then nothing.
    struct Once(bool);

    impl Keeper for Once {
        type Entry = ();
        const EVERY_S: u64 = 0;
        fn wanted(&mut self, _: &Out) -> Res<Vec<()>> {
            Ok(if std::mem::replace(&mut self.0, true) { vec![] } else { vec![()] })
        }
        fn label(&self, (): &()) -> String {
            "once".into()
        }
        fn work(&mut self, (): (), _: &Out) -> Res<Value> {
            Ok(json!({}))
        }
        fn done_when_idle(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_keeper_of_finite_work_stops_when_idle() {
        let mut out = Out::new(false);
        run(&mut Once(false), &KeepArgs::default(), &mut out).unwrap();
        assert_eq!(out.field("rounds"), Some(&json!(2)));
        assert_eq!(out.finish(Ok(())), std::process::ExitCode::SUCCESS);
    }
}
