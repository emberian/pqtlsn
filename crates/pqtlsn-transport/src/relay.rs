//! A relay for a prover without a public address. The browser seat dials the relay (WebTransport,
//! or `wss://` where UDP is blocked: [`crate::wt`], [`crate::wss`]), the NATed prover dials the
//! relay out over TCP, and the relay splices the two links byte for byte: it never parses, decrypts
//! or holds what it carries (pqtlsn's link layer seals it end to end between browser and prover).
//!
//! **Who may use a relay.** Whom its [`ClaimCheck`] admits. The one built is [`Listed`], an
//! operator's relay: it serves the provers whose ML-DSA-87 keys its operator listed (each proves
//! its key over the relay's fresh challenge) and nobody else, whatever the session, so it needs no
//! chain. A seat's link through it is no weaker than a direct one, for a prover that names its
//! seat (`pqtlsn_mpc::remote::SeatKey`: the link key the request's seat account holds): the far
//! end must present that key in the hello and hold it in the sealed link (ML-KEM-1024 under both
//! ML-DSA-87 keys), and every seat refuses unsealed links, so the relay carries ciphertext it
//! cannot read or alter unnoticed and cannot answer as the seat. For a prover that takes the key
//! as presented, the relay, which sees the ticket, can be the seat.
//! A check could instead read a chain (a sol-pqtlsn request's claim naming its relay: the
//! [`Claim::Claimed`] case). Then a session may run unclaimed for a while, under the same bounds
//! as a prover's own endpoint (the browser link's admission permit: per source, pool size,
//! unclaimed TTL); once the claim lands it must name this relay, or the splice is cut. No such
//! check is built: sol-pqtlsn's claim carries no relay.
//!
//! **The session id.** The 32 bytes both halves name: whatever the prover and its seat agreed
//! with the ticket (a fresh random id for each `pqtlsn prove`; a chain-reading check would need it
//! to be the request account's address).
//!
//! **Hellos** (relay framing, before the carried bytes; integers big-endian):
//!
//! ```text
//! browser -> relay   "PQRL" 0x02 0x01 request(32) ticket(32)                   70 bytes
//! prover  -> relay   "PQRL" 0x02 0x02 request(32) ticket_tag(ticket)(32)       70 bytes
//! relay   -> prover  challenge(32)
//! prover  -> relay   proof length (u16) proof                          (ClaimCheck::authenticate)
//! relay   -> each    status (1 byte): 0 spliced, else a Refusal code
//! ```
//!
//! **The ticket.** The prover draws 32 random bytes for each session it invites a seat to and hands
//! them to the seat with its relay's address, out of band (the same way a seat learns any prover's
//! registration). The relay pairs a browser half with a prover half only when the browser's ticket
//! hashes to the prover's tag ([`ticket_tag`]). A request account is public, so without the ticket
//! anyone could take the browser's place for a request and make the real seat's dial `Busy`; with
//! it, a stranger can wait only in a slot of its own that no prover will ever pair with. The ticket
//! is a rendezvous secret and nothing more: the session's own link layer still authenticates both
//! ends end to end, and the relay that sees the ticket can do no more with it than pair.
//!
//! **Bounds.** At most [`RelayConfig::session_cap`] bytes per session (both directions summed);
//! a half waits at most [`RelayConfig::pair_timeout`] for its counterpart; one browser and one
//! prover per (request, ticket) (a second is refused, not queued); the claim is re-read every
//! [`RelayConfig::recheck`].

use crate::admission::{Admission, Permit};
use pqtlsn_mpc::net::Link;
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The session id both halves name (module documentation, "The session id").
pub type RequestId = [u8; 32];

const MAGIC: &[u8; 4] = b"PQRL";
const VERSION: u8 = 2;
const ROLE_BROWSER: u8 = 1;
const ROLE_PROVER: u8 = 2;
const HELLO: usize = 4 + 1 + 1 + 32 + 32;

/// A session's rendezvous secret (module documentation, "The ticket").
pub type Ticket = [u8; 32];

/// What the prover's hello carries in place of the ticket: the browser's ticket must hash to it.
#[must_use]
pub fn ticket_tag(ticket: &Ticket) -> [u8; 32] {
    pqtlsn_crypto::sha2::sha256(&[b"pqtlsn/relay/ticket/v1".as_slice(), ticket].concat())
}

/// Where two halves meet: the request and the ticket's tag.
type Rendezvous = (RequestId, [u8; 32]);
const MAX_PROOF: usize = 8 * 1024;

/// What the chain says about a request, as far as a relay cares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    /// The request exists and nobody has claimed it yet.
    Unclaimed,
    /// Claimed, naming `relay` as the relay (or none).
    Claimed { relay: Option<[u8; 32]> },
    /// No such open request (unknown, expired, fulfilled).
    Closed,
    /// No chain is read: this relay's operator vouches for every prover the check authenticates,
    /// so a browser link spliced to one counts as claimed from the splice on.
    Vouched,
}

/// Who the relay serves: [`Listed`], or a view of a chain.
pub trait ClaimCheck: Send + Sync {
    /// The request's current claim state.
    fn claim(&self, request: &RequestId) -> Claim;
    /// Whether `proof` shows the dialer is the prover entitled to serve `request` (the claimant,
    /// or before the claim whoever the request's terms admit), over this relay's fresh
    /// `challenge`.
    fn authenticate(&self, request: &RequestId, challenge: &[u8; 32], proof: &[u8]) -> bool;
}

/// Why the relay refused or cut a session (the status byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    BadHello = 1,
    Closed = 2,
    OtherRelay = 3,
    Busy = 4,
    NoCounterpart = 5,
    NotTheProver = 6,
}

#[derive(Clone, Debug)]
pub struct RelayConfig {
    /// This relay's identity as claims name it.
    pub identity: [u8; 32],
    pub session_cap: u64,
    pub pair_timeout: Duration,
    pub recheck: Duration,
}

impl RelayConfig {
    #[must_use]
    pub fn new(identity: [u8; 32]) -> Self {
        // Measured 2026-12-10 (both ways summed): an asymmetric session moves about 21 MB, an
        // authenticated one about 85 MB, and the response check adds up to 56 MB to the latter. The
        // cap leaves room for those and still stops a relay being used as a general pipe.
        Self { identity, session_cap: 256 << 20, pair_timeout: Duration::from_secs(30), recheck: Duration::from_secs(2) }
    }
}

struct Half {
    link: Box<dyn Link>,
    permit: Option<Permit>,
}

/// A relay: hand it every link that arrives for relaying, from either side.
pub struct Relay {
    cfg: RelayConfig,
    check: Arc<dyn ClaimCheck>,
    /// Rendezvous with one half waiting: the waiting side's slot to receive its counterpart.
    waiting: Mutex<HashMap<(Rendezvous, u8), SyncSender<Half>>>,
    /// Rendezvous being spliced now (or handed over and about to be).
    active: Mutex<std::collections::HashSet<Rendezvous>>,
    /// The last [`LOG`] finished splices, newest last.
    log: Mutex<std::collections::VecDeque<(RequestId, Spliced)>>,
    /// Splices finished since the relay started.
    total: AtomicU64,
}

/// Finished splices the relay remembers.
const LOG: usize = 64;

/// How a spliced session ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spliced {
    pub to_prover: u64,
    pub to_browser: u64,
    pub ended: End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// One side closed.
    Closed,
    /// The session cap was reached.
    Cap,
    /// The claim named another relay, or the request closed.
    Claim,
}

fn read_exact(l: &mut dyn Link, buf: &mut [u8], until: Instant) -> io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        match l.recv(&mut buf[got..], left) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn hello(role: u8, request: &RequestId, ticket_or_tag: &[u8; 32]) -> [u8; HELLO] {
    let mut h = [0u8; HELLO];
    h[..4].copy_from_slice(MAGIC);
    h[4] = VERSION;
    h[5] = role;
    h[6..38].copy_from_slice(request);
    h[38..].copy_from_slice(ticket_or_tag);
    h
}

impl Relay {
    pub fn new(cfg: RelayConfig, check: Arc<dyn ClaimCheck>) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            check,
            waiting: Mutex::new(HashMap::new()),
            active: Mutex::new(Default::default()),
            log: Mutex::new(Default::default()),
            total: AtomicU64::new(0),
        })
    }

    /// How many splices have finished since the relay started (the last [`LOG`] of them are
    /// [`Relay::finished`]).
    #[must_use]
    pub fn total_finished(&self) -> u64 {
        self.total.load(Ordering::Acquire)
    }

    /// The most recently finished splices (request, outcome), oldest first.
    #[must_use]
    pub fn finished(&self) -> Vec<(RequestId, Spliced)> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner).iter().cloned().collect()
    }

    fn refuse<T>(link: &mut dyn Link, r: Refusal) -> io::Result<T> {
        let _ = link.send(&[r as u8]);
        link.close();
        Err(io::Error::new(ErrorKind::PermissionDenied, format!("relay refused: {r:?}")))
    }

    /// Serve one arriving link (blocking: run it on its own thread). `permit` is the link's
    /// admission slot: the browser link's from its endpoint, a prover link's from
    /// [`Relay::listen_provers`]. With one, the relay hello (and a prover's proof) must arrive
    /// before the permit's hello deadline, not merely within the pairing timeout. The half that arrived first runs the
    /// splice and returns its outcome when the session ends; the second returns `None` at once,
    /// having handed its link over.
    pub fn serve(self: &Arc<Self>, mut link: Box<dyn Link>, permit: Option<Permit>) -> io::Result<Option<Spliced>> {
        let until = Instant::now() + self.cfg.pair_timeout;
        let hello_until = permit.as_ref().and_then(Permit::deadline).map_or(until, |d| d.min(until));
        let mut h = [0u8; HELLO];
        if read_exact(link.as_mut(), &mut h, hello_until).is_err()
            || &h[..4] != MAGIC
            || h[4] != VERSION
            || !matches!(h[5], ROLE_BROWSER | ROLE_PROVER)
        {
            return Self::refuse(link.as_mut(), Refusal::BadHello);
        }
        let role = h[5];
        let request: RequestId = h[6..38].try_into().expect("32 bytes");
        let carried: [u8; 32] = h[38..].try_into().expect("32 bytes");
        let tag = if role == ROLE_BROWSER { ticket_tag(&carried) } else { carried };
        let meet: Rendezvous = (request, tag);
        match self.check.claim(&request) {
            Claim::Closed => return Self::refuse(link.as_mut(), Refusal::Closed),
            Claim::Claimed { relay } if relay != Some(self.cfg.identity) => return Self::refuse(link.as_mut(), Refusal::OtherRelay),
            _ => {}
        }
        // The link has made the relay protocol's progress (a well-formed hello naming a request
        // that is open or claimed through this relay): it keeps its slot past the admission's
        // hello timeout while it waits for its counterpart. The session's own hello runs end to
        // end through the splice, where the relay cannot see it.
        if role == ROLE_BROWSER {
            if let Some(p) = &permit {
                p.proved();
            }
        }
        if role == ROLE_PROVER {
            let mut challenge = [0u8; 32];
            pqtlsn_crypto::rng::os_random(&mut challenge);
            let mut len = [0u8; 2];
            if link.send(&challenge).is_err() || read_exact(link.as_mut(), &mut len, hello_until).is_err() {
                return Self::refuse(link.as_mut(), Refusal::BadHello);
            }
            let n = u16::from_be_bytes(len) as usize;
            if n > MAX_PROOF {
                return Self::refuse(link.as_mut(), Refusal::BadHello);
            }
            let mut proof = vec![0u8; n];
            if read_exact(link.as_mut(), &mut proof, hello_until).is_err() || !self.check.authenticate(&request, &challenge, &proof) {
                return Self::refuse(link.as_mut(), Refusal::NotTheProver);
            }
            // The request's prover, proved: its link leaves the pool of strangers (and its
            // source's count) for the bounded pool of vouched-for sessions.
            if let Some(p) = &permit {
                if p.claimed(Instant::now()).is_err() {
                    return Self::refuse(link.as_mut(), Refusal::Busy);
                }
            }
        }
        let other = if role == ROLE_BROWSER { ROLE_PROVER } else { ROLE_BROWSER };
        // Pair with a waiting counterpart, or wait for one. Taking the slot and marking the
        // rendezvous active happen under one lock, so no third half slips in between.
        let counterpart = {
            let mut w = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
            if active.contains(&meet) || w.contains_key(&(meet, role)) {
                drop((w, active));
                return Self::refuse(link.as_mut(), Refusal::Busy);
            }
            match w.remove(&(meet, other)) {
                Some(slot) => {
                    active.insert(meet);
                    Ok(slot)
                }
                None => {
                    let (tx, rx) = mpsc::sync_channel(1);
                    w.insert((meet, role), tx);
                    Err(rx)
                }
            }
        };
        match counterpart {
            Ok(slot) => {
                // The waiting side runs the splice; hand it this half. The channel holds one half
                // and its receiver lives until it has taken one (`wait_and_splice`), so this send
                // fails only if that thread is gone.
                if slot.send(Half { link, permit }).is_err() {
                    self.active.lock().unwrap_or_else(PoisonError::into_inner).remove(&meet);
                }
                Ok(None)
            }
            Err(rx) => self.wait_and_splice(meet, role, Half { link, permit }, rx, until).map(Some),
        }
    }

    fn wait_and_splice(&self, meet: Rendezvous, role: u8, mine: Half, rx: Receiver<Half>, until: Instant) -> io::Result<Spliced> {
        let theirs = match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(h) => h,
            Err(_) => {
                // Still waiting means nobody took the slot: refuse. Gone means a counterpart took it
                // (and marked the rendezvous active) and its half is being sent: take it. Refusing
                // here instead would leave the rendezvous active with nobody to clear it.
                if self.waiting.lock().unwrap_or_else(PoisonError::into_inner).remove(&(meet, role)).is_some() {
                    let mut l = mine.link;
                    return Self::refuse(l.as_mut(), Refusal::NoCounterpart);
                }
                match rx.recv() {
                    Ok(h) => h,
                    Err(_) => {
                        self.active.lock().unwrap_or_else(PoisonError::into_inner).remove(&meet);
                        let mut l = mine.link;
                        return Self::refuse(l.as_mut(), Refusal::NoCounterpart);
                    }
                }
            }
        };
        let (browser, prover) = if role == ROLE_BROWSER { (mine, theirs) } else { (theirs, mine) };
        let request = meet.0;
        let r = self.splice(request, browser, prover);
        self.active.lock().unwrap_or_else(PoisonError::into_inner).remove(&meet);
        if let Ok(sp) = &r {
            let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
            if log.len() == LOG {
                log.pop_front();
            }
            log.push_back((request, sp.clone()));
            self.total.fetch_add(1, Ordering::AcqRel);
        }
        r
    }

    /// Copy both ways until a side closes, the cap is reached, or the claim goes elsewhere.
    fn splice(&self, request: RequestId, browser: Half, prover: Half) -> io::Result<Spliced> {
        let Half { link: mut b, permit } = browser;
        let mut p = prover.link;
        b.send(&[0]).and_then(|()| p.send(&[0]))?;
        let total = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let end = Arc::new(Mutex::new(End::Closed));
        // Each direction on its own thread: a Link is used by one thread, so each thread owns the
        // receiving side of one link and sends on the other through a channel to its owner.
        let (to_b, from_p) = mpsc::sync_channel::<Vec<u8>>(64);
        let (to_p, from_b) = mpsc::sync_channel::<Vec<u8>>(64);
        let cap = self.cfg.session_cap;
        let pump = |mut link: Box<dyn Link>,
                    out: SyncSender<Vec<u8>>,
                    inbox: Receiver<Vec<u8>>,
                    total: Arc<AtomicU64>,
                    stop: Arc<AtomicBool>,
                    end: Arc<Mutex<End>>| {
            std::thread::spawn(move || {
                let mut moved = 0u64;
                let mut buf = vec![0u8; 64 * 1024];
                while !stop.load(Ordering::Acquire) {
                    while let Ok(d) = inbox.try_recv() {
                        if link.send(&d).is_err() {
                            stop.store(true, Ordering::Release);
                        }
                    }
                    match link.recv(&mut buf, Duration::from_millis(2)) {
                        Ok(0) => break,
                        Ok(n) => {
                            if total.fetch_add(n as u64, Ordering::AcqRel) + n as u64 > cap {
                                *end.lock().unwrap_or_else(PoisonError::into_inner) = End::Cap;
                                break;
                            }
                            moved += n as u64;
                            // Never block on a full channel while our own inbox fills: the other
                            // pump could be waiting on us the same way.
                            let mut d = buf[..n].to_vec();
                            loop {
                                match out.try_send(d) {
                                    Ok(()) => break,
                                    Err(mpsc::TrySendError::Full(back)) => {
                                        d = back;
                                        while let Ok(x) = inbox.try_recv() {
                                            if link.send(&x).is_err() {
                                                stop.store(true, Ordering::Release);
                                            }
                                        }
                                        if stop.load(Ordering::Acquire) {
                                            break;
                                        }
                                        std::thread::sleep(Duration::from_millis(1));
                                    }
                                    Err(mpsc::TrySendError::Disconnected(_)) => {
                                        stop.store(true, Ordering::Release);
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
                        Err(_) => break,
                    }
                }
                stop.store(true, Ordering::Release);
                // Deliver what is already in flight to this side before closing it.
                while let Ok(d) = inbox.recv_timeout(Duration::from_millis(50)) {
                    let _ = link.send(&d);
                }
                link.close();
                moved
            })
        };
        let tb = pump(b, to_p, from_p, total.clone(), stop.clone(), end.clone());
        let tp = pump(p, to_b, from_b, total.clone(), stop.clone(), end.clone());
        // The first check at once: a vouched-for (or already claimed) session's browser link
        // leaves the unclaimed pool as soon as it is spliced, not after its unclaimed TTL.
        let mut last: Option<Instant> = None;
        while !stop.load(Ordering::Acquire) {
            if last.is_some() {
                std::thread::sleep(Duration::from_millis(20));
            }
            if last.is_none_or(|t| t.elapsed() >= self.cfg.recheck) {
                last = Some(Instant::now());
                match self.check.claim(&request) {
                    Claim::Unclaimed => {}
                    Claim::Vouched => {
                        if let Some(pm) = &permit {
                            let _ = pm.claimed(Instant::now());
                        }
                    }
                    Claim::Claimed { relay } if relay == Some(self.cfg.identity) => {
                        if let Some(pm) = &permit {
                            let _ = pm.claimed(Instant::now());
                        }
                    }
                    _ => {
                        *end.lock().unwrap_or_else(PoisonError::into_inner) = End::Claim;
                        stop.store(true, Ordering::Release);
                    }
                }
            }
        }
        let to_prover = tb.join().unwrap_or(0);
        let to_browser = tp.join().unwrap_or(0);
        let ended = *end.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(Spliced { to_prover, to_browser, ended })
    }
}

/// Either side's hello: send it (the prover also proves itself with `prove(challenge)`) and wait
/// for the relay's verdict; the link then carries the session. Both sides pass the session's
/// `ticket`: the browser sends it, the prover only its [`ticket_tag`].
pub fn join(
    mut link: Box<dyn Link>,
    request: &RequestId,
    ticket: &Ticket,
    prover: Option<&dyn Fn(&[u8; 32]) -> Vec<u8>>,
    timeout: Duration,
) -> io::Result<Box<dyn Link>> {
    let until = Instant::now() + timeout;
    let h = match prover {
        Some(_) => hello(ROLE_PROVER, request, &ticket_tag(ticket)),
        None => hello(ROLE_BROWSER, request, ticket),
    };
    link.send(&h)?;
    if let Some(prove) = prover {
        let mut ch = [0u8; 32];
        read_exact(link.as_mut(), &mut ch, until)?;
        let proof = prove(&ch);
        let n = u16::try_from(proof.len()).map_err(|_| io::Error::new(ErrorKind::InvalidInput, "proof too long"))?;
        link.send(&n.to_be_bytes())?;
        link.send(&proof)?;
    }
    let mut status = [0u8; 1];
    read_exact(link.as_mut(), &mut status, until)?;
    if status[0] != 0 {
        return Err(io::Error::new(ErrorKind::PermissionDenied, Refused(status[0])));
    }
    Ok(link)
}

/// The relay's status byte when it refused a [`join`].
#[derive(Debug)]
struct Refused(u8);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "relay refused with code {}", self.0)
    }
}

impl std::error::Error for Refused {}

/// The relay's refusal code if `e` is a [`join`] the relay refused (a [`Refusal`] as `u8`), as
/// opposed to a link that failed.
#[must_use]
pub fn refusal_of(e: &io::Error) -> Option<u8> {
    e.get_ref().and_then(|r| r.downcast_ref::<Refused>()).map(|r| r.0)
}

/// The prover's side of [`join`], over TCP from `connect`: prove itself with `prove` and wait for the
/// browser that holds `ticket`. A relay that had no such browser within its pairing timeout
/// ([`Refusal::NoCounterpart`]), or still splices this session's last link ([`Refusal::Busy`]), is
/// dialed again until `until`; any other refusal (the relay does not serve this prover) and a
/// connection that fails end it.
pub fn dial_prover(
    connect: &dyn Fn() -> io::Result<std::net::TcpStream>,
    request: &RequestId,
    ticket: &Ticket,
    prove: &dyn Fn(&[u8; 32]) -> Vec<u8>,
    until: Instant,
) -> io::Result<Box<dyn Link>> {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "no browser joined through the relay in time"));
        }
        let s = connect()?;
        let _ = s.set_nodelay(true);
        match join(Box::new(TcpLink(s)), request, ticket, Some(prove), left) {
            Err(e) if matches!(refusal_of(&e), Some(c) if c == Refusal::NoCounterpart as u8 || c == Refusal::Busy as u8) => {
                std::thread::sleep(Duration::from_millis(500).min(until.saturating_duration_since(Instant::now())));
            }
            r => return r,
        }
    }
}

/// What pairs a prover with its seat at a relay: the session id and the ticket (module
/// documentation), handed to the seat in its page fragment ([`fragment`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pairing {
    pub session: RequestId,
    pub ticket: Ticket,
}

impl Pairing {
    /// A fresh session id and ticket from the operating system.
    #[must_use]
    pub fn fresh() -> Self {
        let mut p = Self { session: [0; 32], ticket: [0; 32] };
        pqtlsn_crypto::rng::os_random(&mut p.session);
        pqtlsn_crypto::rng::os_random(&mut p.ticket);
        p
    }

    /// The pairing kept in `path` (`session <hex>` and `ticket <hex>` lines, mode 0600), made on
    /// first use: a seat whose fragment stays the same for every session (a prover daemon's).
    pub fn kept(path: &std::path::Path) -> io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let field = |k: &str| {
                    text.lines()
                        .find_map(|l| l.strip_prefix(k))
                        .and_then(|h| pqtlsn_crypto::parse_hex_array::<32>(h.trim()))
                        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, format!("{}: no `{k}` line of 32 bytes", path.display())))
                };
                Ok(Self { session: field("session ")?, ticket: field("ticket ")? })
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let p = Self::fresh();
                crate::registration::write_private(
                    path,
                    format!("session {}\nticket {}\n", pqtlsn_crypto::hex(&p.session), pqtlsn_crypto::hex(&p.ticket)).as_bytes(),
                )?;
                Ok(p)
            }
            Err(e) => Err(e),
        }
    }

    /// The fragment a seat's page takes for this session through the relay whose registration is
    /// `registration` (hex): `direct=<registration>&relay=<session id><ticket>`. A secret for that
    /// seat, as a registration is.
    #[must_use]
    pub fn fragment(&self, registration: &str) -> String {
        format!("direct={registration}&relay={}{}", pqtlsn_crypto::hex(&self.session), pqtlsn_crypto::hex(&self.ticket))
    }
}

/// A relay's registration as `file` holds it (hex, as `pqtlsn relay --registration-out` writes it),
/// checked, in lower case.
pub fn read_registration(file: &std::path::Path) -> io::Result<String> {
    let text = std::fs::read_to_string(file)?.trim().to_ascii_lowercase();
    pqtlsn_crypto::parse_hex(&text)
        .and_then(|b| crate::registration::Registration::decode(&b))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, format!("{}: not a registration in hex", file.display())))?;
    Ok(text)
}

/// How a prover reaches a browser seat through a relay (`pqtlsn prove --seat-relay`,
/// `pqtlsn notarize-2pc --notary-relay`).
#[derive(Clone, Debug)]
pub struct RelayDial {
    /// The relay's prover port, `host:port`.
    pub at: String,
    /// A file holding the relay's registration (hex), read when the session starts.
    pub registration: std::path::PathBuf,
    /// Keeps the pairing ([`Pairing::kept`]), so the seat's fragment is the same on every run;
    /// default a fresh one.
    pub pairing: Option<std::path::PathBuf>,
    /// Where to write the seat's fragment (one line, mode 0600).
    pub fragment_out: Option<std::path::PathBuf>,
    /// How long to wait for the seat.
    pub wait: Duration,
}

/// The links a prover's session takes through a relay, one at a time, for
/// `pqtlsn_mpc::remote::connect_prover_first`: the far end of each must prove the seat's key, and
/// one that does not is that link's failure. The relay splices one browser to a session at a time,
/// so the next link is dialed only once the last was refused ([`RelayLinks::refused`]), until the
/// wait ends.
pub struct RelayLinks {
    connect: Box<dyn Fn() -> io::Result<std::net::TcpStream>>,
    pairing: Pairing,
    key: pqtlsn_crypto::mldsa::SigningKey,
    /// Until when links are taken.
    pub until: Instant,
    /// The page fragment to hand the seat ([`Pairing::fragment`]).
    pub fragment: String,
    first: std::cell::RefCell<Option<Box<dyn Link>>>,
    outstanding: std::cell::Cell<bool>,
}

impl RelayLinks {
    /// Read the relay's registration and the pairing, and write the seat's fragment
    /// (`d.fragment_out`); nothing is dialed yet. `connect` opens a TCP connection to `d.at`;
    /// `key` is this prover's long-term key, one the relay's operator listed.
    pub fn new(d: &RelayDial, key: pqtlsn_crypto::mldsa::SigningKey, connect: Box<dyn Fn() -> io::Result<std::net::TcpStream>>) -> io::Result<Self> {
        let registration = read_registration(&d.registration)?;
        let pairing = match &d.pairing {
            Some(p) => Pairing::kept(p)?,
            None => Pairing::fresh(),
        };
        let fragment = pairing.fragment(&registration);
        if let Some(p) = &d.fragment_out {
            crate::registration::write_private(p, format!("{fragment}\n").as_bytes())?;
        }
        Ok(Self {
            connect,
            pairing,
            key,
            until: Instant::now() + d.wait,
            fragment,
            first: std::cell::RefCell::new(None),
            outstanding: std::cell::Cell::new(false),
        })
    }

    fn dial(&self) -> io::Result<Box<dyn Link>> {
        let prove = |challenge: &[u8; 32]| prover_proof(&self.key, &self.pairing.session, challenge);
        dial_prover(&*self.connect, &self.pairing.session, &self.pairing.ticket, &prove, self.until)
    }

    /// Wait for the first browser that holds the ticket. A relay that refuses this prover (it does
    /// not list its key), cannot be reached, or has no such browser before the wait ends, ends the
    /// attempt here.
    pub fn wait_first(&self) -> io::Result<()> {
        let l = self.dial()?;
        *self.first.borrow_mut() = Some(l);
        Ok(())
    }

    /// The next link, if none is in its hello now (`connect_prover_first`'s `accept`). A dial
    /// that fails is reported to `failed` and tried again on the next call.
    pub fn next(&self, step: Duration, failed: impl FnOnce(&io::Error)) -> Option<(Box<dyn Link>, ())> {
        if self.outstanding.get() {
            std::thread::sleep(step);
            return None;
        }
        let first = self.first.borrow_mut().take();
        let l = match first {
            Some(l) => l,
            None => match self.dial() {
                Ok(l) => l,
                Err(e) => {
                    failed(&e);
                    std::thread::sleep(step);
                    return None;
                }
            },
        };
        self.outstanding.set(true);
        Some((l, ()))
    }

    /// The link last handed out was refused: the next call dials again.
    pub fn refused(&self) {
        self.outstanding.set(false);
    }
}

/// The context of a prover's proof to a relay ([`prover_proof`]).
const PROOF_CONTEXT: &[u8] = b"pqtlsn/relay/prover/v1";

/// A prover's proof to a [`Listed`] relay: its ML-DSA-87 public key, then its signature over the
/// relay's challenge and the session id (7,219 bytes, under the relay's limit).
#[must_use]
pub fn prover_proof(key: &pqtlsn_crypto::mldsa::SigningKey, session: &RequestId, challenge: &[u8; 32]) -> Vec<u8> {
    let mut prg = pqtlsn_crypto::rng::Prg::from_os();
    let mut proof = key.public_key();
    proof.extend(key.sign(&[challenge.as_slice(), session].concat(), PROOF_CONTEXT, &mut prg));
    proof
}

/// An operator's relay: it serves the provers whose ML-DSA-87 public keys hash (SHA3-256) to one
/// of `provers`, for any session, and reads no chain (module documentation). The digests are
/// what a prover's operator gets from `pqtlsn notary-key --seed-file FILE`, as a seat's
/// `limits.provers` lists them.
pub struct Listed {
    pub provers: std::collections::HashSet<[u8; 32]>,
}

impl ClaimCheck for Listed {
    fn claim(&self, _: &RequestId) -> Claim {
        Claim::Vouched
    }
    fn authenticate(&self, session: &RequestId, challenge: &[u8; 32], proof: &[u8]) -> bool {
        use pqtlsn_crypto::mldsa::{verify, PK_LEN, SIG_LEN};
        if proof.len() != PK_LEN + SIG_LEN {
            return false;
        }
        let (key, sig) = proof.split_at(PK_LEN);
        self.provers.contains(&pqtlsn_crypto::keccak::sha3_256(key)) && verify(key, &[challenge.as_slice(), session].concat(), PROOF_CONTEXT, sig)
    }
}

/// A TCP connection as a [`Link`]: how a prover without a public address reaches its relay
/// (outbound TCP passes every NAT), and how a relay takes provers ([`Relay::listen_provers`]).
pub struct TcpLink(pub std::net::TcpStream);

impl Link for TcpLink {
    fn send(&mut self, b: &[u8]) -> io::Result<()> {
        std::io::Write::write_all(&mut self.0, b)
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.0.set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        std::io::Read::read(&mut self.0, buf)
    }
    fn close(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

/// How much a [`ReadingTcpLink`] holds unread before its reader waits (the bound of what a pipe
/// link's driver holds, `crate::pipe::IN_CAP`).
const READ_AHEAD: usize = crate::pipe::IN_CAP;

/// A TCP connection as a [`Link`] that keeps reading on a thread of its own into a bounded buffer
/// while its owner is blocked sending: how a relay holds a prover's connection.
///
/// A splice pump sends on a link and receives from it on one thread. Over plain TCP that thread,
/// blocked writing to a prover whose party has stopped reading (its own bounded backlog full while
/// it sends), stops reading that prover, whose send then blocks too: both TCP buffers full, nothing
/// moves (seen 2026-12-10 on the authenticated engine, prover behind a home router 170 ms from the
/// relay: 5.2 MB unread at the relay, 3.9 MB at the prover, both `rwnd_limited`). With the relay
/// always reading, the prover's send completes, its party reads again, and the relay's send
/// completes. A browser link needs no such thread: its driver buffers what arrives the same way.
pub struct ReadingTcpLink {
    stream: std::net::TcpStream,
    chunks: Receiver<io::Result<Vec<u8>>>,
    /// Bytes buffered by the reader and not yet received.
    held: Arc<(Mutex<usize>, std::sync::Condvar)>,
    /// The front chunk's rest, after a short `recv`.
    rest: Vec<u8>,
}

impl ReadingTcpLink {
    pub fn new(stream: std::net::TcpStream) -> io::Result<Self> {
        let mut reader = stream.try_clone()?;
        let (tx, chunks) = mpsc::channel();
        let held = Arc::new((Mutex::new(0usize), std::sync::Condvar::new()));
        let h = held.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                {
                    let (m, cv) = &*h;
                    let mut g = m.lock().unwrap_or_else(PoisonError::into_inner);
                    while *g >= READ_AHEAD {
                        g = cv.wait(g).unwrap_or_else(PoisonError::into_inner);
                    }
                }
                match std::io::Read::read(&mut reader, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        *h.0.lock().unwrap_or_else(PoisonError::into_inner) += n;
                        if tx.send(Ok(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });
        Ok(Self { stream, chunks, held, rest: Vec::new() })
    }
}

impl Link for ReadingTcpLink {
    fn send(&mut self, b: &[u8]) -> io::Result<()> {
        std::io::Write::write_all(&mut self.stream, b)
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if self.rest.is_empty() {
            match self.chunks.recv_timeout(timeout) {
                Ok(Ok(c)) => self.rest = c,
                Ok(Err(e)) => return Err(e),
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(ErrorKind::TimedOut.into()),
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
            }
        }
        let n = buf.len().min(self.rest.len());
        buf[..n].copy_from_slice(&self.rest[..n]);
        self.rest.drain(..n);
        let (m, cv) = &*self.held;
        *m.lock().unwrap_or_else(PoisonError::into_inner) -= n;
        cv.notify_all();
        Ok(n)
    }
    fn close(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

impl Relay {
    /// Accept provers on `listener` until `stop`, serving each on its own thread. Anyone can open
    /// a TCP connection, so each takes a permit from `admission` (the relay's bounds for its
    /// prover side: global, per source, per-source rate) before a thread is spent on it, and is
    /// closed at once without one; an admitted link must complete its relay hello and proof
    /// within the permit's hello timeout (review R1), after which it holds a claimed slot.
    pub fn listen_provers(
        self: &Arc<Self>,
        listener: std::net::TcpListener,
        admission: Admission,
        stop: Arc<AtomicBool>,
    ) -> std::thread::JoinHandle<()> {
        let relay = self.clone();
        std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((s, peer)) => {
                        let now = Instant::now();
                        // TCP's own handshake is done: the link is open and unclaimed at once.
                        let Some(permit) = admission.begin(peer.ip(), now).ok().filter(|p| p.opened(now).is_ok()) else {
                            let _ = s.shutdown(std::net::Shutdown::Both);
                            continue;
                        };
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_nodelay(true);
                        let Ok(link) = ReadingTcpLink::new(s) else { continue };
                        let r = relay.clone();
                        std::thread::spawn(move || r.serve(Box::new(link), Some(permit)));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    const REQ: RequestId = [9; 32];

    struct Open;
    impl ClaimCheck for Open {
        fn claim(&self, _: &RequestId) -> Claim {
            Claim::Unclaimed
        }
        fn authenticate(&self, _: &RequestId, _: &[u8; 32], proof: &[u8]) -> bool {
            proof == b"ok"
        }
    }

    /// Two ends of one loopback TCP connection, as links.
    fn pair() -> (Box<dyn Link>, Box<dyn Link>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let b = l.accept().unwrap().0;
        (Box::new(TcpLink(a)), Box::new(TcpLink(b)))
    }

    fn relay(pair_timeout: Duration) -> Arc<Relay> {
        let mut cfg = RelayConfig::new([0xaa; 32]);
        cfg.pair_timeout = pair_timeout;
        Relay::new(cfg, Arc::new(Open))
    }

    /// Dial the relay as one side: the relay serves its end on a thread; returns the joined link.
    fn dial(r: &Arc<Relay>, ticket: &Ticket, prover: bool) -> io::Result<Box<dyn Link>> {
        let (mine, theirs) = pair();
        let r = r.clone();
        std::thread::spawn(move || r.serve(theirs, None));
        let ok = |_: &[u8; 32]| b"ok".to_vec();
        join(mine, &REQ, ticket, prover.then_some(&ok as &dyn Fn(&[u8; 32]) -> Vec<u8>), Duration::from_secs(5))
    }

    fn echo(a: &mut Box<dyn Link>, b: &mut Box<dyn Link>) {
        a.send(b"ping").unwrap();
        let mut buf = [0u8; 4];
        let mut got = 0;
        while got < 4 {
            got += b.recv(&mut buf[got..], Duration::from_secs(5)).unwrap();
        }
        assert_eq!(&buf, b"ping");
    }

    /// Review R1 (Devin, transports): silent prover-side TCP connections. Each must be closed
    /// within the hello deadline, not held for the pairing timeout, and only a bounded number may
    /// be open at once.
    #[test]
    fn silent_prover_connections_are_bounded_and_dropped_at_the_hello_deadline() {
        use crate::admission::Bounds;
        use std::io::Read;
        let r = relay(Duration::from_secs(30));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let bounds = Bounds {
            max_unclaimed: 2,
            max_per_source: 8,
            new_per_source: (64, Duration::from_secs(60)),
            hello_timeout: Duration::from_millis(1500),
            ..Bounds::default()
        };
        let admission = Admission::new(bounds);
        r.listen_provers(l, admission.clone(), stop.clone());
        let closed_within = |s: &mut TcpStream, d: Duration| {
            s.set_read_timeout(Some(d)).unwrap();
            // A refusal byte at most, then the end of the stream; a timeout means still open.
            let mut b = Vec::new();
            match s.read_to_end(&mut b) {
                Ok(_) => true,
                Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            }
        };
        let mut held: Vec<TcpStream> = (0..2).map(|_| TcpStream::connect(at).unwrap()).collect();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(admission.counts().1, 2, "two silent links hold the two unclaimed slots");
        // A third, past the bound: closed at once, no thread spent waiting on it.
        let mut third = TcpStream::connect(at).unwrap();
        assert!(closed_within(&mut third, Duration::from_millis(500)), "a connection past the bound");
        // The two held ones: closed at the hello deadline, long before the pairing timeout.
        let t = Instant::now();
        for s in &mut held {
            assert!(closed_within(s, Duration::from_secs(5)), "a silent connection still open after {:?}", t.elapsed());
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(admission.counts(), (0, 0, 0), "their slots are free again");
        stop.store(true, Ordering::Release);
    }

    /// A kept pairing is made once and read back the same, so a seat's fragment survives the
    /// prover's restarts; the fragment carries the registration, then the session id and the ticket.
    #[test]
    fn a_kept_pairing_gives_the_same_fragment_on_every_run() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-relay-pairing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("seat.pairing");
        let first = Pairing::kept(&p).unwrap();
        assert_eq!(Pairing::kept(&p).unwrap(), first);
        assert_ne!(Pairing::fresh(), first);
        assert_eq!(first.fragment("ab"), format!("direct=ab&relay={}{}", pqtlsn_crypto::hex(&first.session), pqtlsn_crypto::hex(&first.ticket)));
        std::fs::write(&p, "session 00\nticket 00\n").unwrap();
        assert!(Pairing::kept(&p).is_err(), "a damaged pairing is refused, not replaced");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Critique 5.2: request accounts are public, so a stranger who dials first as the request's
    /// browser must not keep the real browser out. With the ticket it waits in a rendezvous no
    /// prover pairs with, and the real pair splices beside it.
    #[test]
    fn a_stranger_without_the_ticket_cannot_take_the_browser_slot() {
        let r = relay(Duration::from_secs(3));
        let stranger = std::thread::spawn({
            let r = r.clone();
            move || dial(&r, &[1; 32], false)
        });
        std::thread::sleep(Duration::from_millis(200));
        let real = [2; 32];
        let p = std::thread::spawn({
            let r = r.clone();
            move || dial(&r, &real, true)
        });
        let mut b = dial(&r, &real, false).expect("the real browser pairs");
        let mut p = p.join().unwrap().expect("the prover pairs with the ticket's holder");
        echo(&mut b, &mut p);
        assert!(stranger.join().unwrap().is_err(), "the stranger found no counterpart");
    }

    /// Critique 5.3: a counterpart takes the waiter's slot just as the waiter's timeout fires and
    /// sends its half a moment later. The waiter must take that half; refusing it left the
    /// rendezvous active for good, and every later half for it was refused `Busy`.
    #[test]
    fn a_half_handed_over_after_the_waiters_timeout_is_spliced_not_wedged() {
        let r = relay(Duration::from_secs(5));
        let meet = (REQ, ticket_tag(&[3; 32]));
        // The counterpart's side of the race, done by hand: it has removed the waiter's slot and
        // marked the rendezvous active, and its half arrives after the waiter's deadline.
        let (tx, rx) = mpsc::sync_channel(1);
        r.active.lock().unwrap().insert(meet);
        let (mut browser_far, browser_near) = pair();
        let (mut prover_far, prover_near) = pair();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            tx.send(Half { link: prover_near, permit: None }).unwrap();
        });
        let waiter = std::thread::spawn({
            let r = r.clone();
            move || r.wait_and_splice(meet, ROLE_BROWSER, Half { link: browser_near, permit: None }, rx, Instant::now())
        });
        let mut status = [0u8; 1];
        read_exact(browser_far.as_mut(), &mut status, Instant::now() + Duration::from_secs(5)).unwrap();
        assert_eq!(status[0], 0, "spliced, not refused");
        read_exact(prover_far.as_mut(), &mut status, Instant::now() + Duration::from_secs(5)).unwrap();
        echo(&mut browser_far, &mut prover_far);
        browser_far.close();
        prover_far.close();
        assert_eq!(waiter.join().unwrap().unwrap().ended, End::Closed);
        // The rendezvous is free again: a later pair for it splices.
        let p = std::thread::spawn({
            let r = r.clone();
            move || dial(&r, &[3; 32], true)
        });
        let mut b = dial(&r, &[3; 32], false).expect("not Busy");
        let mut p = p.join().unwrap().unwrap();
        echo(&mut p, &mut b);
    }

    /// An operator's relay splices a listed prover (its key proved over the challenge and this
    /// session) and refuses an unlisted key, a listed key's proof for another session or
    /// challenge, and a truncated proof; the spliced browser link is claimed at once.
    #[test]
    fn a_listed_relay_serves_listed_provers_only() {
        use crate::admission::{Admission, Bounds};
        use pqtlsn_crypto::mldsa::SigningKey;
        let listed = SigningKey::from_seed(&[1; 32]);
        let stranger = SigningKey::from_seed(&[2; 32]);
        let check = Listed { provers: [pqtlsn_crypto::keccak::sha3_256(&listed.public_key())].into() };
        let ch = [7u8; 32];
        assert!(check.authenticate(&REQ, &ch, &prover_proof(&listed, &REQ, &ch)));
        assert!(!check.authenticate(&REQ, &ch, &prover_proof(&stranger, &REQ, &ch)));
        assert!(!check.authenticate(&[8; 32], &ch, &prover_proof(&listed, &REQ, &ch)));
        assert!(!check.authenticate(&REQ, &[6; 32], &prover_proof(&listed, &REQ, &ch)));
        let p = prover_proof(&listed, &REQ, &ch);
        assert!(!check.authenticate(&REQ, &ch, &p[..p.len() - 1]));

        let r = Relay::new(RelayConfig::new([0xaa; 32]), Arc::new(check));
        let admission = Admission::new(Bounds::default());
        let ticket = [4u8; 32];
        let dial_prover = {
            let r = r.clone();
            move |key: SigningKey| {
                let (mine, theirs) = pair();
                let r = r.clone();
                std::thread::spawn(move || r.serve(theirs, None));
                let prove = move |c: &[u8; 32]| prover_proof(&key, &REQ, c);
                join(mine, &REQ, &ticket, Some(&prove), Duration::from_secs(5))
            }
        };
        let refused = dial_prover.clone()(SigningKey::from_seed(&[2; 32])).err().expect("an unlisted prover is refused");
        assert_eq!(refusal_of(&refused), Some(Refusal::NotTheProver as u8), "{refused}");
        let p = std::thread::spawn(move || dial_prover(SigningKey::from_seed(&[1; 32])));
        let permit = admission.begin("192.0.2.1".parse().unwrap(), Instant::now()).unwrap();
        permit.opened(Instant::now()).unwrap();
        let (mine, theirs) = pair();
        let served = std::thread::spawn({
            let (r, permit) = (r.clone(), permit.clone());
            move || r.serve(theirs, Some(permit))
        });
        let mut b = join(mine, &REQ, &ticket, None, Duration::from_secs(5)).expect("spliced");
        let mut p = p.join().unwrap().expect("the listed prover is spliced");
        echo(&mut b, &mut p);
        assert!(permit.is_claimed(), "a vouched-for session's browser link is claimed once spliced");
        b.close();
        p.close();
        let _ = served.join();
    }

    /// Both ends send far more than TCP buffers hold before reading anything (a party whose
    /// backlog is full while it sends): over plain TCP links the splice wedges with both buffers
    /// full; with links that keep reading it completes.
    #[test]
    fn a_splice_does_not_wedge_when_both_ends_send_before_reading() {
        const N: usize = 24 << 20;
        let r = relay(Duration::from_secs(5));
        let reading_pair = || {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let far = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let near = l.accept().unwrap().0;
            (far, Box::new(ReadingTcpLink::new(near).unwrap()) as Box<dyn Link>)
        };
        let (pf, pn) = reading_pair();
        let (bf, bn) = reading_pair();
        for near in [pn, bn] {
            let r = r.clone();
            std::thread::spawn(move || r.serve(near, None));
        }
        let ok = |_: &[u8; 32]| b"ok".to_vec();
        let ticket = [5u8; 32];
        let end = |far: TcpStream, prover: bool| {
            // A wedged splice fails the test instead of hanging it.
            far.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
            std::thread::spawn(move || {
                let mut l =
                    join(Box::new(TcpLink(far)), &REQ, &ticket, prover.then_some(&ok as &dyn Fn(&[u8; 32]) -> Vec<u8>), Duration::from_secs(5))?;
                l.send(&vec![u8::from(prover); N])?;
                let mut got = 0;
                let mut buf = vec![0u8; 1 << 16];
                while got < N {
                    let n = l.recv(&mut buf, Duration::from_secs(20))?;
                    if n == 0 {
                        return Err(io::Error::from(ErrorKind::UnexpectedEof));
                    }
                    assert!(buf[..n].iter().all(|&b| b == u8::from(!prover)));
                    got += n;
                }
                Ok::<usize, io::Error>(got)
            })
        };
        let p = end(pf, true);
        let b = end(bf, false);
        assert_eq!(p.join().unwrap().unwrap(), N);
        assert_eq!(b.join().unwrap().unwrap(), N);
    }
}
