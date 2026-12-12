//! What this crate and the engine above it take from the platform: a monotonic clock, the wall
//! clock, sleeping, and worker threads. Every caller goes through here, on every target, so a seat
//! compiled to `wasm32-unknown-unknown` (a notary seat in a browser tab, whose `std` has no
//! clock and no threads) runs the same protocol code as a native one.
//!
//! * Native: [`Instant`] is `std::time::Instant`, [`unix_time`] reads `SystemTime`,
//!   [`parallelism`] is the machine's, and [`each`] runs its items on scoped threads.
//! * `wasm32-unknown-unknown`: the clocks are the host page's (`pqtlsn-host`: `performance.now()`,
//!   `Date.now()`), [`parallelism`] is 1, and [`each`] runs its items in order on the calling
//!   thread. Operating-system randomness there is the host's `crypto.getRandomValues`, registered
//!   with `getrandom` by `pqtlsn-host`, so [`crate::rng::os_random`] is unchanged.
//!
//! Work split with [`each`] must not depend on how it is scheduled: every caller splits into
//! chunks whose results do not depend on the chunk count (Ferret's code and trees), so one
//! worker and many give the same bytes.

pub use core::time::Duration;

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use std::time::Instant;

/// Time since the Unix epoch on this machine's clock (zero if the clock is before it).
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[must_use]
pub fn unix_time() -> Duration {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default()
}

/// Block the calling thread for `d`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn sleep(d: Duration) {
    std::thread::sleep(d);
}

/// Worker threads this process can run at once, read once: on Linux the standard library asks the
/// scheduler for the affinity mask and parses the cgroup's CPU quota files on every call (about
/// 5 µs, paid by every sealed link frame).
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[must_use]
pub fn parallelism() -> usize {
    static P: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *P.get_or_init(|| std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get))
}

/// `work` on every item, each on its own scoped thread when there are several, and their results
/// in item order. One item runs on the calling thread.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn each<T: Send, R: Send>(items: impl IntoIterator<Item = T>, work: impl Fn(T) -> R + Sync) -> Vec<R> {
    let mut items: Vec<T> = items.into_iter().collect();
    if items.len() <= 1 {
        return items.pop().map(&work).into_iter().collect();
    }
    let work = &work;
    std::thread::scope(|sc| {
        let hs: Vec<_> = items.into_iter().map(|t| sc.spawn(move || work(t))).collect();
        hs.into_iter().map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p))).collect()
    })
}

/// A point on the host's monotonic clock (`performance.now()`), with the part of
/// `std::time::Instant`'s interface the engine uses.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(Duration);

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
impl Instant {
    #[must_use]
    pub fn now() -> Self {
        Self(Duration::from_secs_f64(pqtlsn_host::monotonic_ms().max(0.0) / 1000.0))
    }

    #[must_use]
    pub fn elapsed(&self) -> Duration {
        Self::now().saturating_duration_since(*self)
    }

    #[must_use]
    pub fn checked_duration_since(&self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0)
    }

    #[must_use]
    pub fn saturating_duration_since(&self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }

    #[must_use]
    pub fn duration_since(&self, earlier: Self) -> Duration {
        self.saturating_duration_since(earlier)
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
impl core::ops::Add<Duration> for Instant {
    type Output = Self;
    fn add(self, d: Duration) -> Self {
        Self(self.0 + d)
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
impl core::ops::Sub<Instant> for Instant {
    type Output = Duration;
    fn sub(self, earlier: Self) -> Duration {
        self.saturating_duration_since(earlier)
    }
}

/// Time since the Unix epoch on the host's clock (`Date.now()`).
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[must_use]
pub fn unix_time() -> Duration {
    Duration::from_secs_f64(pqtlsn_host::wall_ms().max(0.0) / 1000.0)
}

/// Return after `d` on the host's clock (the seat's one thread has nothing else to do).
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub fn sleep(d: Duration) {
    pqtlsn_host::sleep(d.as_secs_f64() * 1000.0);
}

/// One: this target has no threads.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[must_use]
pub fn parallelism() -> usize {
    1
}

/// `work` on every item in order on the calling thread, and their results.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub fn each<T: Send, R: Send>(items: impl IntoIterator<Item = T>, work: impl Fn(T) -> R + Sync) -> Vec<R> {
    items.into_iter().map(work).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_keeps_item_order_on_one_worker_and_many() {
        let one = each([7u64], |x| x * 3);
        let many = each(0..9u64, |x| x * x);
        assert_eq!((one, many), (vec![21], (0..9).map(|x| x * x).collect::<Vec<_>>()));
        assert!(each(Vec::<u8>::new(), |x| x).is_empty());
    }
}
