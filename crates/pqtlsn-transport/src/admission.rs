//! What bounds a prover's endpoint while connections arrive for requests nobody has claimed yet.
//!
//! In the solo flow the browser seat dials the prover and the two run links, base OT and
//! preprocessing *before* the prover claims the request on-chain. So the endpoint must accept a
//! connection that no claim vouches for, from anyone. Each such connection costs the prover a
//! transport handshake (cheap) and then a prepared session (an asymmetric session holds about
//! 490 MB, `daemon.rs`). Every transport of this crate takes a [`Permit`] from one shared
//! [`Admission`] before it does any work for a new peer, and these are the bounds:
//!
//! | bound | what it stops | default |
//! |---|---|---|
//! | [`Bounds::max_handshaking`] | a flood of half-open handshakes (QUIC, TLS) | 32 |
//! | [`Bounds::handshake_timeout`] | a peer that starts a handshake and stalls | 10 s |
//! | [`Bounds::max_unclaimed`] | prepared sessions nobody claims: memory and CPU | 4 |
//! | [`Bounds::hello_timeout`] | an open link whose peer never completes the session hello | 10 s |
//! | [`Bounds::unclaimed_ttl`] | holding an unclaimed slot forever | 300 s |
//! | [`Bounds::max_per_source`] | one source taking every slot | 1 |
//! | [`Bounds::new_per_source`] | connect, prepare, drop, repeat from one source | 4 per 60 s |
//! | [`Bounds::max_claimed`] | sessions after their claim (the prover's own capacity) | 16 |
//! | [`Bounds::max_sources`] | the per-source table itself (many IPv6 prefixes) | 4096 |
//!
//! An unclaimed slot must be earned by protocol progress: a link is opened by its transport
//! handshake alone, which anyone can complete, so it keeps its slot past
//! [`Bounds::hello_timeout`] only once the session's hello on it has completed (the peer answered
//! with its key and signed the session id; the caller then calls [`Permit::proved`]). A dialer that
//! opens a link and says nothing frees the slot within the hello timeout, not the unclaimed TTL.
//!
//! A *source* is an IPv4 address or an IPv6 /64 (one subscriber's usual allocation); an
//! IPv4-mapped IPv6 address counts as its IPv4 address. A slot is released when the last clone of
//! its permit is dropped, which every transport does when its link closes.
//!
//! **Behind a proxy.** A listener behind a proxy on its own host (`crate::wss`, `Tls::Proxy`) sees
//! every connection come from the proxy, so the TCP peer names no source. Such a connection takes
//! an *unattributed* permit at accept ([`Admission::begin_unattributed`]), which counts against
//! [`Bounds::max_handshaking`] and the handshake deadline only; once its upgrade request has passed
//! the listener's ticket and origin checks, the listener names the source the proxy reported and
//! [`Permit::attribute`] applies the per-source bounds to it. A dialer without the ticket therefore
//! spends no source's rate, and a source reported falsely (a header the proxy does not overwrite)
//! spreads one dialer over many sources, as many addresses would, without passing any bound
//! counted over all sources.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The limits of one [`Admission`].
#[derive(Clone, Debug)]
pub struct Bounds {
    /// Transport handshakes in progress, over all sources.
    pub max_handshaking: usize,
    /// How long a handshake may take before its slot is taken back.
    pub handshake_timeout: Duration,
    /// Open links whose request has no claim yet, over all sources.
    pub max_unclaimed: usize,
    /// How long an open, unclaimed link may go before its session hello completes
    /// ([`Permit::proved`]).
    pub hello_timeout: Duration,
    /// How long a link may stay unclaimed before it is closed.
    pub unclaimed_ttl: Duration,
    /// Handshaking plus unclaimed links per source.
    pub max_per_source: usize,
    /// At most this many new connections per source in each window of this length.
    pub new_per_source: (u32, Duration),
    /// Claimed links, over all sources.
    pub max_claimed: usize,
    /// Sources tracked at once; a new source is refused while the table is full of live ones.
    pub max_sources: usize,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            max_handshaking: 32,
            handshake_timeout: Duration::from_secs(10),
            max_unclaimed: 4,
            hello_timeout: Duration::from_secs(10),
            unclaimed_ttl: Duration::from_secs(300),
            max_per_source: 1,
            new_per_source: (4, Duration::from_secs(60)),
            max_claimed: 16,
            max_sources: 4096,
        }
    }
}

/// Why a connection was not admitted, or lost its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Handshaking,
    Unclaimed,
    Claimed,
    PerSource,
    Rate,
    Sources,
}

/// The source key of an address: an IPv4 address, or the top 64 bits of an IPv6 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    V4([u8; 4]),
    V6Prefix([u8; 8]),
}

impl Source {
    #[must_use]
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Self::V4(a.octets()),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4.octets()),
                None => {
                    let o = a.octets();
                    let mut p = [0u8; 8];
                    p.copy_from_slice(&o[..8]);
                    Self::V6Prefix(p)
                }
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Handshaking,
    Unclaimed,
    Claimed,
}

struct Entry {
    /// Handshaking plus unclaimed permits of this source.
    active: usize,
    /// Starts of this source's admissions inside the current window.
    starts: Vec<Instant>,
}

struct Inner {
    bounds: Bounds,
    handshaking: usize,
    unclaimed: usize,
    claimed: usize,
    sources: HashMap<Source, Entry>,
}

impl Inner {
    fn prune(&mut self, now: Instant) {
        let window = self.bounds.new_per_source.1;
        self.sources.retain(|_, e| {
            e.starts.retain(|t| now.saturating_duration_since(*t) < window);
            e.active > 0 || !e.starts.is_empty()
        });
    }

    /// Count a new connection of `source` against its per-source bounds, or refuse it.
    fn enter(&mut self, source: Source, now: Instant) -> Result<(), Refusal> {
        let b = &self.bounds;
        let (max_per_source, rate, max_sources) = (b.max_per_source, b.new_per_source.0 as usize, b.max_sources);
        if !self.sources.contains_key(&source) && self.sources.len() >= max_sources {
            return Err(Refusal::Sources);
        }
        let e = self.sources.entry(source).or_insert(Entry { active: 0, starts: Vec::new() });
        if e.active >= max_per_source {
            return Err(Refusal::PerSource);
        }
        if e.starts.len() >= rate {
            return Err(Refusal::Rate);
        }
        e.active += 1;
        e.starts.push(now);
        Ok(())
    }

    fn leave(&mut self, source: Option<Source>, stage: Stage) {
        match stage {
            Stage::Handshaking => self.handshaking -= 1,
            Stage::Unclaimed => self.unclaimed -= 1,
            Stage::Claimed => {
                self.claimed -= 1;
                return;
            }
        }
        if let Some(e) = source.and_then(|s| self.sources.get_mut(&s)) {
            e.active -= 1;
        }
    }
}

/// The shared admission state of one prover endpoint (every transport on it shares one).
#[derive(Clone)]
pub struct Admission(Arc<Mutex<Inner>>);

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Admission {
    #[must_use]
    pub fn new(bounds: Bounds) -> Self {
        Self(Arc::new(Mutex::new(Inner { bounds, handshaking: 0, unclaimed: 0, claimed: 0, sources: HashMap::new() })))
    }

    /// A handshaking permit for a new connection from `ip`, or why not.
    pub fn begin(&self, ip: IpAddr, now: Instant) -> Result<Permit, Refusal> {
        let source = Source::of(ip);
        let mut g = lock(&self.0);
        g.prune(now);
        if g.handshaking >= g.bounds.max_handshaking {
            return Err(Refusal::Handshaking);
        }
        g.enter(source, now)?;
        g.handshaking += 1;
        Ok(self.permit(Some(source), now))
    }

    /// A handshaking permit for a new connection whose source is not known yet (it came through a
    /// proxy, module documentation): only [`Bounds::max_handshaking`] applies until
    /// [`Permit::attribute`] names its source.
    pub fn begin_unattributed(&self, now: Instant) -> Result<Permit, Refusal> {
        let mut g = lock(&self.0);
        g.prune(now);
        if g.handshaking >= g.bounds.max_handshaking {
            return Err(Refusal::Handshaking);
        }
        g.handshaking += 1;
        Ok(self.permit(None, now))
    }

    fn permit(&self, source: Option<Source>, now: Instant) -> Permit {
        Permit(Arc::new(PermitInner {
            admission: self.0.clone(),
            state: Mutex::new(PermitState { stage: Stage::Handshaking, source, since: now, proved: false, revoked: None }),
        }))
    }

    /// Counts of (handshaking, unclaimed, claimed) permits.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize) {
        let g = lock(&self.0);
        (g.handshaking, g.unclaimed, g.claimed)
    }
}

struct PermitState {
    stage: Stage,
    /// Whose per-source bounds the permit counts against; `None` until a proxied connection is
    /// attributed.
    source: Option<Source>,
    since: Instant,
    /// The session hello on this link has completed.
    proved: bool,
    revoked: Option<Refusal>,
}

struct PermitInner {
    admission: Arc<Mutex<Inner>>,
    state: Mutex<PermitState>,
}

impl Drop for PermitInner {
    fn drop(&mut self) {
        let s = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        lock(&self.admission).leave(s.source, s.stage);
    }
}

/// One connection's slot. Clones share it; the slot is freed when the last clone is dropped.
#[derive(Clone)]
pub struct Permit(Arc<PermitInner>);

impl Permit {
    fn state(&self) -> MutexGuard<'_, PermitState> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn advance(&self, from: Stage, to: Stage, now: Instant) -> Result<(), Refusal> {
        let mut s = self.state();
        if let Some(r) = s.revoked {
            return Err(r);
        }
        if s.stage != from {
            return Ok(());
        }
        let mut g = lock(&self.0.admission);
        let full = match to {
            Stage::Unclaimed => (g.unclaimed >= g.bounds.max_unclaimed).then_some(Refusal::Unclaimed),
            Stage::Claimed => (g.claimed >= g.bounds.max_claimed).then_some(Refusal::Claimed),
            Stage::Handshaking => None,
        };
        if let Some(r) = full {
            drop(g);
            s.revoked = Some(r);
            return Err(r);
        }
        g.leave(s.source, from);
        match to {
            Stage::Unclaimed => {
                g.unclaimed += 1;
                if let Some(e) = s.source.and_then(|src| g.sources.get_mut(&src)) {
                    e.active += 1;
                }
            }
            Stage::Claimed => g.claimed += 1,
            Stage::Handshaking => {}
        }
        s.stage = to;
        s.since = now;
        Ok(())
    }

    /// Name the source of a permit from [`Admission::begin_unattributed`], while it is still
    /// handshaking: the per-source bounds apply to it from now on, or the permit is refused (and
    /// expired). A permit that has a source keeps it.
    pub fn attribute(&self, ip: IpAddr, now: Instant) -> Result<(), Refusal> {
        let mut s = self.state();
        if let Some(r) = s.revoked {
            return Err(r);
        }
        if s.source.is_some() || s.stage != Stage::Handshaking {
            return Ok(());
        }
        let source = Source::of(ip);
        let mut g = lock(&self.0.admission);
        g.prune(now);
        match g.enter(source, now) {
            Ok(()) => {
                s.source = Some(source);
                Ok(())
            }
            Err(r) => {
                s.revoked = Some(r);
                Err(r)
            }
        }
    }

    /// The transport handshake finished: the link is open and unclaimed.
    pub fn opened(&self, now: Instant) -> Result<(), Refusal> {
        self.advance(Stage::Handshaking, Stage::Unclaimed, now)
    }

    /// The session's hello on this link has completed (the peer presented its key and signed the
    /// session id): the link keeps its unclaimed slot until [`Bounds::unclaimed_ttl`] rather than
    /// [`Bounds::hello_timeout`].
    pub fn proved(&self) {
        self.state().proved = true;
    }

    /// The request this link serves has been claimed (the caller checked the chain): the link
    /// leaves the unclaimed pool and its source's count, and no longer expires.
    pub fn claimed(&self, now: Instant) -> Result<(), Refusal> {
        self.advance(Stage::Unclaimed, Stage::Claimed, now)
    }

    /// Whether the link should be closed now: its handshake or its unclaimed time ran out, or it
    /// was refused a stage.
    #[must_use]
    pub fn expired(&self, now: Instant) -> bool {
        let s = self.state();
        let g = lock(&self.0.admission);
        s.revoked.is_some()
            || match s.stage {
                Stage::Handshaking => now.saturating_duration_since(s.since) >= g.bounds.handshake_timeout,
                Stage::Unclaimed => now.saturating_duration_since(s.since) >= if s.proved { g.bounds.unclaimed_ttl } else { g.bounds.hello_timeout },
                Stage::Claimed => false,
            }
    }

    /// When [`Permit::expired`] turns true as the permit stands: the end of its handshake, or of
    /// its hello while unproved, or of its unclaimed TTL; `None` once claimed (or revoked: it has
    /// already expired). A transport reads its peer's first bytes until this instant at most.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        let s = self.state();
        let g = lock(&self.0.admission);
        if s.revoked.is_some() {
            return Some(s.since);
        }
        match s.stage {
            Stage::Handshaking => Some(s.since + g.bounds.handshake_timeout),
            Stage::Unclaimed => Some(s.since + if s.proved { g.bounds.unclaimed_ttl } else { g.bounds.hello_timeout }),
            Stage::Claimed => None,
        }
    }

    /// Whether the request has been claimed.
    #[must_use]
    pub fn is_claimed(&self) -> bool {
        self.state().stage == Stage::Claimed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, d))
    }

    #[test]
    fn per_source_rate_and_pool_bounds_hold_and_release() {
        let a = Admission::new(Bounds { max_unclaimed: 2, max_per_source: 1, new_per_source: (2, Duration::from_secs(60)), ..Bounds::default() });
        let t = Instant::now();
        let p1 = a.begin(v4(1), t).unwrap();
        assert_eq!(a.begin(v4(1), t).err(), Some(Refusal::PerSource));
        p1.opened(t).unwrap();
        assert_eq!(a.counts(), (0, 1, 0));
        // Claiming frees the source's slot; the second start in the window is still allowed.
        p1.claimed(t).unwrap();
        let p2 = a.begin(v4(1), t).unwrap();
        drop(p2);
        // Two starts used in this window: the third is refused even though nothing is active.
        assert_eq!(a.begin(v4(1), t).err(), Some(Refusal::Rate));
        assert!(a.begin(v4(1), t + Duration::from_secs(61)).is_ok());
        // The unclaimed pool is global.
        let q1 = a.begin(v4(2), t).unwrap();
        let q2 = a.begin(v4(3), t).unwrap();
        let q3 = a.begin(v4(4), t).unwrap();
        q1.opened(t).unwrap();
        q2.opened(t).unwrap();
        assert_eq!(q3.opened(t), Err(Refusal::Unclaimed));
        assert!(q3.expired(t));
        drop((q1, q2, q3, p1));
        assert_eq!(a.counts(), (0, 0, 0));
    }

    /// A proxied connection counts only against the handshake pool until it is attributed; then
    /// its source's bounds apply, a refused attribution expires the permit, and every slot comes
    /// back when the permits are dropped.
    #[test]
    fn unattributed_permits_take_their_source_bounds_when_attributed() {
        let a = Admission::new(Bounds { max_handshaking: 3, max_per_source: 1, new_per_source: (2, Duration::from_secs(60)), ..Bounds::default() });
        let t = Instant::now();
        let u1 = a.begin_unattributed(t).unwrap();
        let u2 = a.begin_unattributed(t).unwrap();
        // Unattributed permits from the one proxy do not meet a per-source bound.
        assert_eq!(a.counts(), (2, 0, 0));
        u1.attribute(v4(1), t).unwrap();
        // The same source again: its one slot is taken.
        assert_eq!(u2.attribute(v4(1), t), Err(Refusal::PerSource));
        assert!(u2.expired(t), "a refused attribution expires the permit");
        assert_eq!(u2.opened(t), Err(Refusal::PerSource));
        let u3 = a.begin_unattributed(t).unwrap();
        assert_eq!(a.begin_unattributed(t).err(), Some(Refusal::Handshaking), "the handshake pool is global");
        u3.attribute(v4(2), t).unwrap();
        // Attributing twice keeps the first source.
        u3.attribute(v4(1), t).unwrap();
        u1.opened(t).unwrap();
        u3.opened(t).unwrap();
        assert_eq!(a.counts(), (1, 2, 0));
        drop((u1, u2, u3));
        assert_eq!(a.counts(), (0, 0, 0));
        // The slots came back; the refused attribution spent no start of v4(1)'s, so it has one
        // left in this window.
        drop(a.begin(v4(1), t).unwrap());
        assert_eq!(a.begin(v4(1), t).err(), Some(Refusal::Rate));
    }

    #[test]
    fn deadlines_and_ipv6_prefixes() {
        let a = Admission::new(Bounds::default());
        let t = Instant::now();
        let p = a.begin(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1)), t).unwrap();
        // Another address in the same /64 is the same source.
        assert_eq!(a.begin(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 9, 9, 9, 9)), t).err(), Some(Refusal::PerSource));
        assert!(!p.expired(t + Duration::from_secs(9)));
        assert!(p.expired(t + Duration::from_secs(10)));
        p.opened(t).unwrap();
        // Opened, with no session hello: the slot goes at the hello timeout.
        assert!(!p.expired(t + Duration::from_secs(9)));
        assert!(p.expired(t + Duration::from_secs(10)));
        // Proved: it stays until the unclaimed TTL.
        p.proved();
        assert!(!p.expired(t + Duration::from_secs(299)));
        assert!(p.expired(t + Duration::from_secs(300)));
        p.claimed(t).unwrap();
        assert!(!p.expired(t + Duration::from_secs(100_000)));
    }
}
