//! Tier 3: a prover with a public address relays for a prover without one. The browser reaches
//! the relay (tier 1 or 1b), the NATed prover dials the relay outbound, and the relay splices the
//! two links byte for byte: it never parses, decrypts or holds what it carries (pqtlsn's link
//! layer seals it end to end between browser and prover).
//!
//! **Who may use a relay.** Only a session whose on-chain claim names this relay. The chain is
//! another lane's: the relay asks a [`ClaimCheck`]. In the solo flow the browser and the prover
//! prepare *before* the claim, so a session may run unclaimed for a while, under the same bounds
//! as a prover's own endpoint (the browser link's admission permit: per source, pool size,
//! unclaimed TTL); once the claim lands it must name this relay, or the splice is cut.
//!
//! **Hellos** (relay framing, before the carried bytes; integers big-endian):
//!
//! ```text
//! browser -> relay   "PQRL" 0x01 0x01 request(32)                      38 bytes
//! prover  -> relay   "PQRL" 0x01 0x02 request(32)                      38 bytes
//! relay   -> prover  challenge(32)
//! prover  -> relay   proof length (u16) proof                          (ClaimCheck::authenticate)
//! relay   -> each    status (1 byte): 0 spliced, else a Refusal code
//! ```
//!
//! **Bounds.** At most [`RelayConfig::session_cap`] bytes per session (both directions summed);
//! a half waits at most [`RelayConfig::pair_timeout`] for its counterpart; one browser and one
//! prover per request (a second is refused, not queued); the claim is re-read every
//! [`RelayConfig::recheck`].

use crate::admission::Permit;
use pqtlsn_mpc::net::Link;
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// An on-chain request's address.
pub type RequestId = [u8; 32];

const MAGIC: &[u8; 4] = b"PQRL";
const VERSION: u8 = 1;
const ROLE_BROWSER: u8 = 1;
const ROLE_PROVER: u8 = 2;
const HELLO: usize = 4 + 1 + 1 + 32;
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
}

/// The relay's view of the chain, implemented by the on-chain side.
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
        // An asymmetric session moves about 30 MB; the cap leaves room and stops a relay being
        // used as a general pipe.
        Self { identity, session_cap: 64 << 20, pair_timeout: Duration::from_secs(30), recheck: Duration::from_secs(2) }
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
    /// Requests with one half waiting: the waiting side's slot to receive its counterpart.
    waiting: Mutex<HashMap<(RequestId, u8), SyncSender<Half>>>,
    /// Requests being spliced now.
    active: Mutex<std::collections::HashSet<RequestId>>,
    /// The last [`LOG`] finished splices, newest last.
    log: Mutex<std::collections::VecDeque<(RequestId, Spliced)>>,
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

fn hello(role: u8, request: &RequestId) -> [u8; HELLO] {
    let mut h = [0u8; HELLO];
    h[..4].copy_from_slice(MAGIC);
    h[4] = VERSION;
    h[5] = role;
    h[6..].copy_from_slice(request);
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
        })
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

    /// Serve one arriving link (blocking: run it on its own thread). `permit` is the browser
    /// link's admission slot, if it came through an endpoint. The half that arrived first runs the
    /// splice and returns its outcome when the session ends; the second returns `None` at once,
    /// having handed its link over.
    pub fn serve(self: &Arc<Self>, mut link: Box<dyn Link>, permit: Option<Permit>) -> io::Result<Option<Spliced>> {
        let until = Instant::now() + self.cfg.pair_timeout;
        let mut h = [0u8; HELLO];
        if read_exact(link.as_mut(), &mut h, until).is_err() || &h[..4] != MAGIC || h[4] != VERSION || !matches!(h[5], ROLE_BROWSER | ROLE_PROVER) {
            return Self::refuse(link.as_mut(), Refusal::BadHello);
        }
        let role = h[5];
        let request: RequestId = h[6..].try_into().expect("32 bytes");
        match self.check.claim(&request) {
            Claim::Closed => return Self::refuse(link.as_mut(), Refusal::Closed),
            Claim::Claimed { relay } if relay != Some(self.cfg.identity) => return Self::refuse(link.as_mut(), Refusal::OtherRelay),
            _ => {}
        }
        // The link has made the relay protocol's progress (a well-formed hello naming a request
        // that is open or claimed through this relay): it keeps its slot past the admission's
        // hello timeout while it waits for its counterpart. The session's own hello runs end to
        // end through the splice, where the relay cannot see it.
        if let Some(p) = &permit {
            p.proved();
        }
        if role == ROLE_PROVER {
            let mut challenge = [0u8; 32];
            pqtlsn_crypto::rng::os_random(&mut challenge);
            let mut len = [0u8; 2];
            if link.send(&challenge).is_err() || read_exact(link.as_mut(), &mut len, until).is_err() {
                return Self::refuse(link.as_mut(), Refusal::BadHello);
            }
            let n = u16::from_be_bytes(len) as usize;
            if n > MAX_PROOF {
                return Self::refuse(link.as_mut(), Refusal::BadHello);
            }
            let mut proof = vec![0u8; n];
            if read_exact(link.as_mut(), &mut proof, until).is_err() || !self.check.authenticate(&request, &challenge, &proof) {
                return Self::refuse(link.as_mut(), Refusal::NotTheProver);
            }
        }
        let other = if role == ROLE_BROWSER { ROLE_PROVER } else { ROLE_BROWSER };
        // Pair with a waiting counterpart, or wait for one.
        let counterpart = {
            let mut w = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            if self.active.lock().unwrap_or_else(PoisonError::into_inner).contains(&request) || w.contains_key(&(request, role)) {
                drop(w);
                return Self::refuse(link.as_mut(), Refusal::Busy);
            }
            match w.remove(&(request, other)) {
                Some(slot) => Ok(slot),
                None => {
                    let (tx, rx) = mpsc::sync_channel(1);
                    w.insert((request, role), tx);
                    Err(rx)
                }
            }
        };
        match counterpart {
            Ok(slot) => {
                // The waiting side runs the splice; hand it this half.
                self.active.lock().unwrap_or_else(PoisonError::into_inner).insert(request);
                if slot.send(Half { link, permit }).is_err() {
                    self.active.lock().unwrap_or_else(PoisonError::into_inner).remove(&request);
                }
                Ok(None)
            }
            Err(rx) => self.wait_and_splice(request, role, Half { link, permit }, rx, until).map(Some),
        }
    }

    fn wait_and_splice(&self, request: RequestId, role: u8, mine: Half, rx: Receiver<Half>, until: Instant) -> io::Result<Spliced> {
        let got = rx.recv_timeout(until.saturating_duration_since(Instant::now()));
        let theirs = match got {
            Ok(h) => h,
            Err(_) => {
                self.waiting.lock().unwrap_or_else(PoisonError::into_inner).remove(&(request, role));
                // A counterpart may have arrived in the gap; it is refused by its own send.
                let mut l = mine.link;
                return Self::refuse(l.as_mut(), Refusal::NoCounterpart);
            }
        };
        let (browser, prover) = if role == ROLE_BROWSER { (mine, theirs) } else { (theirs, mine) };
        let r = self.splice(request, browser, prover);
        self.active.lock().unwrap_or_else(PoisonError::into_inner).remove(&request);
        if let Ok(sp) = &r {
            let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
            if log.len() == LOG {
                log.pop_front();
            }
            log.push_back((request, sp.clone()));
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
        let mut last = Instant::now();
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(20));
            if last.elapsed() >= self.cfg.recheck {
                last = Instant::now();
                match self.check.claim(&request) {
                    Claim::Unclaimed => {}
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
/// for the relay's verdict; the link then carries the session.
pub fn join(
    mut link: Box<dyn Link>,
    request: &RequestId,
    prover: Option<&dyn Fn(&[u8; 32]) -> Vec<u8>>,
    timeout: Duration,
) -> io::Result<Box<dyn Link>> {
    let until = Instant::now() + timeout;
    link.send(&hello(if prover.is_some() { ROLE_PROVER } else { ROLE_BROWSER }, request))?;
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
        return Err(io::Error::new(ErrorKind::PermissionDenied, format!("relay refused with code {}", status[0])));
    }
    Ok(link)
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

impl Relay {
    /// Accept provers on `listener` until `stop`, serving each on its own thread.
    pub fn listen_provers(self: &Arc<Self>, listener: std::net::TcpListener, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
        let relay = self.clone();
        std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_nodelay(true);
                        let r = relay.clone();
                        std::thread::spawn(move || r.serve(Box::new(TcpLink(s)), None));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        })
    }
}
