//! Sessions prepared with a seat before their request exists (`pqtlsn_mpc::remote::prepare_prover`):
//! links, base OTs, preprocessing, the key share and the stages garbled ahead, held in this
//! process's memory and the seat's, and bound to a request when one comes
//! (`pqtlsn_cli::notarize::bind_prepared`). Everything before the handshake then leaves the
//! request's path: over a WAN that is the preprocessing's tens of megabytes each way.
//!
//! A [`Pool`] holds them per seat. `prover run` keeps one resident ([`Pool::resident`]): up to
//! [`Settings::sessions`] per seat and [`Class`], dropped before the seat's own limit and prepared
//! again in the background, within [`Settings::max_mb`] of this process's memory. `ask` prepares
//! one while its request is created ([`Pool::one`]).
//!
//! A held session is taken only for a seat the request lists and that is not struck from it (the
//! caller asks per seat, [`crate::answer::attempt`]), and only when that seat's account names the
//! link key the session's far end proved at its hello: a session prepared with seat A is never
//! bound to a request for seat B, nor to seat A after its account names another key. A seat
//! prepares sessions only for prover keys it lists, or against its puzzle
//! (`pqtlsn_mpc::remote::Prepared`): one that refuses rests a while and is asked again.
//!
//! Nothing of a held session is ever written anywhere: its key share, correlations and Deltas are
//! single-use and live in the two processes only; a restart drops every one.

use crate::out::b58;
use pqtlsn_cli::links::PreparedSeat;
use pqtlsn_cli::notarize::HttpsUrl;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::remote::SeatKey;
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};
use pqtlsn_sol_seat::chain::{self, ChainView};
use pqtlsn_sol_seat::soltx::Address;
use pqtlsn_sol_wire::account::request as rq;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How long before the seat's own limit a held session is dropped: the bind must reach the seat
/// before its limit (`pqtlsn_mpc::remote::Prepared::ttl`), and a session is taken once the request
/// was read and the seat's account checked, a few seconds before its bind.
pub const MARGIN: Duration = Duration::from_secs(30);

/// How long a seat that refused a preparation, or could not be reached, rests before it is asked
/// again; doubled after each failure in a row, up to [`REST_MAX`].
pub const REST: Duration = Duration::from_secs(30);
pub const REST_MAX: Duration = Duration::from_secs(600);

/// How long whether a server completes a handshake in a group is remembered ([`Pool::serves`]).
const PROBE_KEPT: Duration = Duration::from_secs(600);

/// What a held session is prepared as: every value of its configuration its preparation fixes
/// (the bind gives it the rest: `pqtlsn_cli::notarize::prepared_fits`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Class {
    pub engine: Engine,
    pub group: NamedGroup,
    pub suite: CipherSuite,
    /// The requests a session sends: a request is bound only to a session of its own count.
    pub requests: u8,
    /// The longest request record its preprocessing covers.
    pub max_request_len: usize,
    /// Its release order, which the preparation fixes (it shapes the application stage): the one
    /// a request's answer kind takes (`policy::Answer::release`, through
    /// `pqtlsn_sol_seat::chain::Registration::configure`), so a sealed request is bound only to a
    /// session prepared sealed.
    pub release: pqtlsn_wire::table::Release,
}

impl Class {
    /// The configuration a session of this class is prepared under: two parties, its release
    /// order, and the relay ceiling of the largest response limit a request declares, so that any
    /// request's limits fit within what its hello booked.
    #[must_use]
    pub fn config(&self) -> Config {
        let mut c = Config::new(self.group, self.suite, Mode::TwoParty);
        c.engine = self.engine;
        c.requests = self.requests;
        c.max_request_len = self.max_request_len;
        c.release = self.release;
        c.max_response_len = pqtlsn_mpc::session::response_ceiling(u32::from(rq::LARGEST_RECORDS), rq::MAX_BUFFER);
        c
    }

    /// The memory one held session of this class keeps, in MiB: a prepared session's booking
    /// (`pqtlsn_mpc::daemon::prepared_memory`: the session's peak at its expected response), since
    /// it holds its preprocessing until it runs.
    #[must_use]
    pub fn mib(&self) -> u64 {
        (pqtlsn_mpc::daemon::prepared_memory(&self.config()) >> 20) as u64
    }

    #[must_use]
    pub fn name(&self) -> String {
        let engine = format!("{:?}", self.engine).to_lowercase();
        let requests = if self.requests == 1 { "1 request".to_string() } else { format!("{} requests", self.requests) };
        format!("{engine} {} {} {}, {requests} of up to {} B", self.group.name(), self.suite.name(), self.release.name(), self.max_request_len)
    }
}

/// What a resident pool keeps.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Sessions held per seat and class; 0: none.
    pub sessions: usize,
    /// The longest a session is held, if shorter than the seat's limit less [`MARGIN`].
    pub ttl: Option<Duration>,
    /// The most memory the held and preparing sessions together may keep (MiB, by [`Class::mib`]).
    /// The session running a request comes on top.
    pub max_mb: u64,
    pub classes: Vec<Class>,
}

/// A seat a pool prepares with: its account, and its daemon's address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seat {
    pub address: Address,
    pub tcp: String,
}

/// What happened in a pool, for the prover's status.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// A session is ready: its seat, class, and how long it may be held.
    Ready { seat: Address, class: Class, secs: f64, held_for: Duration },
    /// A held session's time ran out before a request took it.
    Expired { seat: Address },
    /// A held session was dropped: its seat's account names another link key than the one its far
    /// end proved.
    LinkChanged { seat: Address },
    /// A preparation failed (a seat that prepares for no such key, or is busy, or unreachable): the
    /// seat rests for this long.
    Rests { seat: Address, why: String, rest: Duration },
}

impl Event {
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Ready { seat, class, secs, held_for } => {
                format!("warm: a session with seat {} is prepared ({}, {secs:.1} s); held up to {} s", b58(seat), class.name(), held_for.as_secs())
            }
            Self::Expired { seat } => format!("warm: a session with seat {} was not taken in time and is dropped; preparing another", b58(seat)),
            Self::LinkChanged { seat } => format!("warm: seat {}'s account names another link key: its held sessions are dropped", b58(seat)),
            Self::Rests { seat, why, rest } => {
                format!("warm: seat {} prepares no session now ({why}); asked again in {} s", b58(seat), rest.as_secs())
            }
        }
    }
}

/// A held session taken for a request: bind it (`pqtlsn_cli::notarize::bind_prepared`), then run it
/// (`Notary::Prepared`).
pub struct Taken {
    pub prepared: PreparedSeat,
    /// How long ago its preparation finished.
    pub age: Duration,
}

struct Held {
    seat: Address,
    /// The Keccak-256 of the link key the session's far end proved (its seat account's at the hello).
    link: [u8; 32],
    class: Class,
    session: Session,
    made: Instant,
    until: Instant,
}

#[derive(Default)]
struct State {
    held: Vec<Held>,
    /// Preparations running: seat and class.
    filling: Vec<(Address, Class)>,
    /// Seats that refused or failed a class (its place in [`Settings::classes`]): until when that
    /// class rests at that seat, why, and failures in a row. A seat that refuses a later class (a
    /// stock seat holds one session per prover key) still prepares the earlier ones.
    resting: HashMap<(Address, usize), (Instant, String, u32)>,
    events: Vec<Event>,
    /// Whether a server completed a handshake in a group and suite, and when that was learned.
    /// Keyed by host, port, and the group's and suite's code points.
    probed: HashMap<(String, u16, u16, u16), (bool, Instant)>,
}

struct Inner {
    view: Arc<dyn ChainView>,
    /// This prover's ML-DSA-87 identity seed (`crate::answer::prover_seed`): the key the seat lists.
    seed: [u8; 32],
    seats: Vec<Seat>,
    settings: Settings,
    state: Mutex<State>,
    changed: Condvar,
    stop: AtomicBool,
}

/// Sessions prepared with seats ahead of their requests.
pub struct Pool {
    inner: Arc<Inner>,
}

impl Pool {
    /// A pool that keeps `settings` for `seats` until it is dropped: a thread drops each session
    /// before its time runs out and prepares the next while there is room.
    #[must_use]
    pub fn resident(view: Arc<dyn ChainView>, seed: [u8; 32], seats: Vec<Seat>, settings: Settings) -> Self {
        let pool = Self::new(view, seed, seats, settings);
        let inner = pool.inner.clone();
        std::thread::Builder::new()
            .name("pqtlsn-warm".into())
            .spawn(move || {
                while !inner.stop.load(Ordering::Acquire) {
                    inner.keep();
                    let st = inner.lock();
                    let _ = inner.changed.wait_timeout(st, Duration::from_millis(500));
                }
            })
            .expect("a thread for the warm pool");
        pool
    }

    /// One session of `class` prepared with `seat` now, on a thread of its own, for a request to
    /// `url`'s server about to be created, whose group and suite were just chosen by a handshake
    /// with it: [`Pool::take`] waits for it. Nothing is prepared again.
    #[must_use]
    pub fn one(view: Arc<dyn ChainView>, seed: [u8; 32], seat: Seat, class: Class, url: &HttpsUrl) -> Self {
        let settings = Settings { sessions: 1, ttl: None, max_mb: u64::MAX, classes: vec![class] };
        let pool = Self::new(view, seed, vec![seat.clone()], settings);
        {
            let mut st = pool.inner.lock();
            st.probed.insert((url.host.clone(), url.port, class.group.id(), class.suite.id()), (true, Instant::now()));
            pool.inner.start(&mut st, &seat, class);
        }
        pool
    }

    fn new(view: Arc<dyn ChainView>, seed: [u8; 32], seats: Vec<Seat>, settings: Settings) -> Self {
        Self {
            inner: Arc::new(Inner {
                view,
                seed,
                seats,
                settings,
                state: Mutex::new(State::default()),
                changed: Condvar::new(),
                stop: AtomicBool::new(false),
            }),
        }
    }

    #[must_use]
    pub fn settings(&self) -> &Settings {
        &self.inner.settings
    }

    /// The seats it prepares with.
    #[must_use]
    pub fn seats(&self) -> Vec<Address> {
        self.inner.seats.iter().map(|s| s.address).collect()
    }

    /// Whether this pool prepares with `seat`.
    #[must_use]
    pub fn has_seat(&self, seat: &Address) -> bool {
        self.inner.seats.iter().any(|s| s.address == *seat)
    }

    /// A held session with `seat` whose far end proved the link key whose Keccak-256 is `link`, of
    /// a class whose server `url` completes a handshake in, and whose configuration `fits` the
    /// request; a session that was preparing for `seat` is waited for (up to `wait`). A held
    /// session with `seat` under another link key is dropped: its seat's account changed.
    pub fn take(
        &self,
        seat: &Address,
        link: &[u8; 32],
        url: &HttpsUrl,
        roots: &[Vec<u8>],
        wait: Duration,
        fits: impl Fn(&Config) -> bool,
    ) -> Option<Taken> {
        {
            let st = self.inner.lock();
            if !st.held.iter().any(|h| h.seat == *seat) && !st.filling.iter().any(|(s, _)| s == seat) {
                return None;
            }
        }
        // The classes this server takes, probed outside the lock.
        let served: Vec<Class> = self.inner.settings.classes.iter().copied().filter(|c| self.serves(url, c.group, c.suite, roots)).collect();
        let until = Instant::now() + wait;
        let mut st = self.inner.lock();
        loop {
            self.inner.expire(&mut st);
            let before = st.held.len();
            st.held.retain(|h| h.seat != *seat || h.link == *link);
            if st.held.len() != before {
                st.events.push(Event::LinkChanged { seat: *seat });
            }
            let at = st.held.iter().position(|h| h.seat == *seat && served.contains(&h.class) && fits(h.session.config()));
            if let Some(i) = at {
                let h = st.held.swap_remove(i);
                self.inner.changed.notify_all();
                let prepared = PreparedSeat { session: Mutex::new(Some(h.session)), group: h.class.group, suite: h.class.suite };
                return Some(Taken { prepared, age: h.made.elapsed() });
            }
            let preparing = st.filling.iter().any(|(s, c)| s == seat && served.contains(c));
            let now = Instant::now();
            if !preparing || now >= until {
                return None;
            }
            st = self.inner.changed.wait_timeout(st, until - now).map_or_else(|e| e.into_inner().0, |r| r.0);
        }
    }

    /// Whether the server of `url` completes a plain handshake in `group` and `suite`, remembered
    /// for a while: a prepared session made its key share in one group.
    fn serves(&self, url: &HttpsUrl, group: NamedGroup, suite: CipherSuite, roots: &[Vec<u8>]) -> bool {
        let key = (url.host.clone(), url.port, group.id(), suite.id());
        if let Some((ok, at)) = self.inner.lock().probed.get(&key) {
            if at.elapsed() < PROBE_KEPT {
                return *ok;
            }
        }
        let ok = pqtlsn_cli::notarize::clear_get(url, group, suite, roots).is_ok();
        self.inner.lock().probed.insert(key, (ok, Instant::now()));
        ok
    }

    /// What happened since the last call.
    pub fn events(&self) -> Vec<Event> {
        std::mem::take(&mut self.inner.lock().events)
    }

    /// Sessions held now, per seat, and how many are preparing.
    #[must_use]
    pub fn held(&self) -> Vec<(Address, usize, usize)> {
        let st = self.inner.lock();
        self.inner
            .seats
            .iter()
            .map(|s| (s.address, st.held.iter().filter(|h| h.seat == s.address).count(), st.filling.iter().filter(|(a, _)| *a == s.address).count()))
            .collect()
    }

    /// The pool's state as one line.
    #[must_use]
    pub fn status(&self) -> String {
        let st = self.inner.lock();
        let now = Instant::now();
        let seats: Vec<String> = self
            .inner
            .seats
            .iter()
            .map(|s| {
                let held: Vec<&Held> = st.held.iter().filter(|h| h.seat == s.address).collect();
                let filling = st.filling.iter().filter(|(a, _)| *a == s.address).count();
                let rest = st
                    .resting
                    .iter()
                    .filter(|((a, _), (t, ..))| *a == s.address && *t > now)
                    .map(|((_, i), (t, why, _))| {
                        let class = self.inner.settings.classes.get(*i).map_or_else(String::new, |c| format!("{}: ", c.suite.name()));
                        format!(", resting {} s ({class}{why})", (*t - now).as_secs())
                    })
                    .collect::<String>();
                let rest = (!rest.is_empty()).then_some(rest);
                format!(
                    "seat {}: {} held{}, {filling} preparing{}",
                    b58(&s.address),
                    held.len(),
                    held.iter()
                        .map(|h| h.until.saturating_duration_since(now).as_secs())
                        .min()
                        .map_or_else(String::new, |s| format!(" (the first for {s} s more)")),
                    rest.unwrap_or_default()
                )
            })
            .collect();
        seats.join("; ")
    }
}

/// A session of `engine` with the first seat of `q`, prepared on a thread of its own while the
/// request is created ([`Pool::one`]), for a request under the response check whose first seat is
/// a daemon this profile dials and whose account names a link key; its group and suite are the ones the request will declare
/// and a cold session would run (one probe handshake with the server, which the session then does not repeat). A seat that
/// prepares no session for this prover's key refuses it, and the session runs cold after the
/// request is created, as it would have.
pub fn prepare_ahead(
    ctx: &crate::ctx::Ctx,
    q: &crate::answer::Question,
    engine: pqtlsn_mpc::session::Engine,
    named: Option<CipherSuite>,
    out: &crate::out::Out,
) -> Option<Pool> {
    // A prepared session makes the response check's material whatever its bind turns out to ask
    // (`pqtlsn_mpc::session::may_check_response`), about 21 MB more each way than an unchecked
    // session makes: over a WAN that costs more than the creation it overlaps saves (measured, the
    // `docs/RUNNING_A_PROVER.md` table). So only a request under the check is prepared ahead.
    if !q.check.is_some_and(|c| c.covers(pqtlsn_sol_wire::policy::Check::Tags)) {
        return None;
    }
    let seat = q.seats[0];
    let crate::answer::Reach::Tcp(tcp) = crate::answer::reach(ctx, &seat).ok()? else { return None };
    let roots = crate::answer::server_roots(ctx).ok()?;
    // The suite the request will declare: the one named (`--suite`), else the first of
    // `answer::chain_suites` (a checked request's order) the server completes.
    let order = named.map_or_else(|| crate::answer::chain_suites(true).to_vec(), |s| vec![s]);
    let (group, suite) = order.iter().find_map(|s| {
        let choice =
            if *s == CipherSuite::Aes128GcmSha256 { pqtlsn_cli::notarize::SuiteChoice::Aes128 } else { pqtlsn_cli::notarize::SuiteChoice::Chacha20 };
        pqtlsn_cli::notarize::choose_group(q.server(), pqtlsn_cli::notarize::GroupChoice::Auto, choice, &roots).ok()
    })?;
    let list = pqtlsn_cli::notarize::mpc_requests(&q.requests).ok()?;
    let class = Class {
        engine,
        group,
        suite,
        requests: q.n_requests(),
        max_request_len: list.iter().map(|r| r.text.len()).max().unwrap_or(0),
        release: q.answer().release(),
    };
    let seed = crate::answer::prover_seed(ctx, out).ok()?;
    let view: std::sync::Arc<dyn pqtlsn_sol_seat::chain::ChainView> = ctx.chain.clone();
    out.note(format!("preparing a session with seat {} at {tcp} while the request is created", b58(&seat)));
    Some(Pool::one(view, seed, Seat { address: seat, tcp }, class, q.server()))
}

/// Which class [`Inner::keep`] prepares next with a seat holding `held`, `preparing` there or
/// not, with `kept` MiB held and preparing in the whole pool and `resting(i)` whether class `i`
/// rests at that seat: nothing while a preparation runs there; else the first class short of
/// [`Settings::sessions`], unless it rests or the memory cannot take it, and then nothing (a later
/// class waits for every earlier one).
fn next_class(settings: &Settings, held: &[Class], preparing: bool, kept: u64, resting: impl Fn(usize) -> bool) -> Option<usize> {
    if preparing {
        return None;
    }
    let (i, class) = settings.classes.iter().enumerate().find(|(_, c)| held.iter().filter(|h| *h == *c).count() < settings.sessions)?;
    (!resting(i) && kept + class.mib() <= settings.max_mb).then_some(i)
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::Release);
        self.inner.lock().held.clear();
        self.inner.changed.notify_all();
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Drop the sessions whose time ran out.
    fn expire(&self, st: &mut State) {
        let now = Instant::now();
        let gone: Vec<Address> = st.held.iter().filter(|h| h.until <= now).map(|h| h.seat).collect();
        st.held.retain(|h| h.until > now);
        st.events.extend(gone.into_iter().map(|seat| Event::Expired { seat }));
    }

    /// One pass of a resident pool: expired sessions dropped, and with each seat that prepares
    /// nothing now, a preparation of the first class (in [`Settings::classes`]' order, the operator's)
    /// short of [`Settings::sessions`], while the memory allows and that class is not resting
    /// there. A later class is prepared only while every earlier one is held, so it never takes a
    /// seat's place (a stock seat holds one session per prover key) from an earlier one.
    fn keep(self: &Arc<Self>) {
        let mut st = self.lock();
        self.expire(&mut st);
        let now = Instant::now();
        for seat in &self.seats {
            let held: Vec<Class> = st.held.iter().filter(|h| h.seat == seat.address).map(|h| h.class).collect();
            let preparing = st.filling.iter().any(|(s, _)| *s == seat.address);
            let kept: u64 = st.held.iter().map(|h| h.class.mib()).chain(st.filling.iter().map(|(_, c)| c.mib())).sum();
            let resting = |i: usize| st.resting.get(&(seat.address, i)).is_some_and(|(t, ..)| *t > now);
            if let Some(i) = next_class(&self.settings, &held, preparing, kept, resting) {
                let class = self.settings.classes[i];
                self.start(&mut st, seat, class);
            }
        }
    }

    /// Prepare one session of `class` with `seat` on a thread of its own.
    fn start(self: &Arc<Self>, st: &mut State, seat: &Seat, class: Class) {
        st.filling.push((seat.address, class));
        let (inner, seat) = (self.clone(), seat.clone());
        let spawned = std::thread::Builder::new().name("pqtlsn-warm-prepare".into()).spawn(move || {
            let started = Instant::now();
            let r = inner.prepare(&seat, class);
            let at = (seat.address, inner.settings.classes.iter().position(|c| *c == class).unwrap_or(0));
            let mut st = inner.lock();
            if let Some(i) = st.filling.iter().position(|(s, c)| *s == seat.address && *c == class) {
                st.filling.swap_remove(i);
            }
            match r {
                Ok((link, session)) if !inner.stop.load(Ordering::Acquire) => {
                    let seat_left = session.unbound_for().unwrap_or_default().saturating_sub(MARGIN);
                    let held_for = inner.settings.ttl.map_or(seat_left, |t| t.min(seat_left));
                    let made = Instant::now();
                    st.resting.remove(&at);
                    st.events.push(Event::Ready { seat: seat.address, class, secs: started.elapsed().as_secs_f64(), held_for });
                    st.held.push(Held { seat: seat.address, link, class, session, made, until: made + held_for });
                }
                Ok(_) => {}
                Err(why) => {
                    let failures = st.resting.get(&at).map_or(0, |r| r.2) + 1;
                    let rest = REST.saturating_mul(1 << (failures - 1).min(5)).min(REST_MAX);
                    st.events.push(Event::Rests { seat: seat.address, why: format!("{}: {why}", class.suite.name()), rest });
                    st.resting.insert(at, (Instant::now() + rest, why, failures));
                }
            }
            inner.changed.notify_all();
        });
        if spawned.is_err() {
            st.filling.pop();
        }
    }

    /// A session prepared with `seat` under `class`, known by the link key its account names now,
    /// and that key's Keccak-256.
    fn prepare(&self, seat: &Seat, class: Class) -> Result<([u8; 32], Session), String> {
        let link = chain::opened_link_key(&*self.view, &seat.address).map_err(|e| e.to_string())?;
        let identity = pqtlsn_crypto::mldsa::SigningKey::from_seed(&self.seed);
        let p = pqtlsn_cli::links::prepare_with_seat(
            &seat.tcp,
            class.config(),
            identity,
            SeatKey::Keccak256(link),
            pqtlsn_cli::notarize::default_seat_idle(),
            None,
        )?;
        let session = p.session.into_inner().ok().flatten().ok_or("no session")?;
        Ok((link, session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(suite: CipherSuite) -> Class {
        Class {
            engine: Engine::Authenticated,
            group: NamedGroup::X25519MlKem768,
            suite,
            requests: 1,
            max_request_len: 768,
            release: pqtlsn_wire::table::Release::Deferred,
        }
    }

    fn two_suites(max_mb: u64) -> Settings {
        Settings {
            sessions: 1,
            ttl: None,
            max_mb,
            classes: vec![class(CipherSuite::Aes128GcmSha256), class(CipherSuite::ChaCha20Poly1305Sha256)],
        }
    }

    /// `[prover.warm] suites` holds its suites in the operator's order: the first while none is
    /// held, the next only once every earlier one is held, nothing while a preparation runs with
    /// the seat; a later suite resting at the seat (a stock seat holds one session per prover key
    /// and refuses the second) never keeps the first from being prepared again once it is taken;
    /// and a first suite the memory cannot take is not passed over for a later one.
    #[test]
    fn the_warm_pool_holds_its_suites_in_order_within_its_memory() {
        let (aes, chacha) = (class(CipherSuite::Aes128GcmSha256), class(CipherSuite::ChaCha20Poly1305Sha256));
        let s = two_suites(u64::MAX);
        let none = |_: usize| false;
        assert_eq!(next_class(&s, &[], false, 0, none), Some(0), "the first suite first");
        assert_eq!(next_class(&s, &[], true, 0, none), None, "one preparation with a seat at a time");
        assert_eq!(next_class(&s, &[aes], false, aes.mib(), none), Some(1), "the next once the first is held");
        assert_eq!(next_class(&s, &[aes, chacha], false, aes.mib() + chacha.mib(), none), None, "both held");
        let second_rests = |i: usize| i == 1;
        assert_eq!(next_class(&s, &[aes], false, aes.mib(), second_rests), None, "the second rests at this seat");
        assert_eq!(next_class(&s, &[], false, 0, second_rests), Some(0), "the first is taken: prepared again");
        assert_eq!(next_class(&s, &[chacha], false, chacha.mib(), none), Some(0), "the first, missing, before anything");
        let first_rests = |i: usize| i == 0;
        assert_eq!(next_class(&s, &[], false, 0, first_rests), None, "a resting first suite is not passed over");
        let tight = two_suites(aes.mib() + chacha.mib() - 1);
        assert_eq!(next_class(&tight, &[aes], false, aes.mib(), none), None, "the second does not fit the memory");
        let small = two_suites(aes.mib() - 1);
        assert_eq!(next_class(&small, &[], false, 0, none), None, "nor is the first skipped for want of memory");
        println!("held session booking, MiB: AES-128-GCM {}, ChaCha20-Poly1305 {}", aes.mib(), chacha.mib());
    }
}
