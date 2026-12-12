//! A relay for a prover without a public address. The browser seat dials the relay (WebTransport,
//! or `wss://` where UDP is blocked: [`crate::wt`], [`crate::wss`]), the NATed prover dials the
//! relay out over TCP, and the relay splices the two links byte for byte: it never parses, decrypts
//! or holds what it carries (pqtlsn's link layer seals it end to end between browser and prover).
//!
//! **Who may use a relay.** Whom its [`ClaimCheck`] admits: the prover proves something over the
//! relay's fresh challenge, of the kind the check names ([`ClaimCheck::kind`]). The one built here is
//! [`Listed`] ([`KIND_LISTED`]): an operator's list of prover ML-DSA-87 keys. An application
//! supplies others: a check that admits whoever proves it may serve an open, funded request of the
//! application, read from the application's own records, so a relay can serve anyone's request
//! without enrolling anyone (the [`Admitted::voucher`] names that request, and the check is asked
//! again every [`Limits::recheck`] while the session runs). A seat's link through a relay is no
//! weaker than a direct one, for a prover that names its seat (`pqtlsn_mpc::remote::SeatKey`): the
//! far end must present that key in the hello and hold it in the sealed link (ML-KEM-1024 under
//! both ML-DSA-87 keys), and every seat refuses unsealed links, so the relay carries ciphertext it
//! cannot read or alter unnoticed and cannot answer as the seat. For a prover that takes the key as
//! presented, the relay, which sees the ticket, can be the seat.
//!
//! **Hellos** (relay framing, before the carried bytes; integers big-endian):
//!
//! ```text
//! browser -> relay   "PQRL" 0x03 0x01 session(32) ticket(32)                   70 bytes
//! prover  -> relay   "PQRL" 0x03 0x02 session(32) ticket_tag(ticket)(32)       70 bytes
//! relay   -> prover  kind(1) challenge(32)                          (ClaimCheck::kind)
//! prover  -> relay   proof length (u16) proof                       (ClaimCheck::admit)
//! relay   -> each    status (1 byte): 0 spliced, else a Refusal code
//! ```
//!
//! A connection the relay will not take at all (its source's rate, the relay full) gets the status
//! byte alone, then the end of the stream.
//!
//! **The session id and the ticket.** The prover draws both for each seat it invites ([`Pairing`])
//! and hands them to the seat with the relay's link (its registration, or its wss URL, or both:
//! [`crate::registration::Link`]), out of band (the page fragment). The
//! relay pairs a browser half with a prover half only when the browser's ticket hashes to the
//! prover's tag ([`ticket_tag`]), so a stranger who knows the session id can wait only in a slot of
//! its own that no prover pairs with. The ticket is a rendezvous secret and nothing more: the
//! session's link layer still authenticates both ends, and the relay, which sees it, can do no more
//! with it than pair.
//!
//! **Bounds** ([`Limits`]; the defaults fit a 1 GB, shared-core virtual machine, and
//! `docs/RUNNING_A_PROVER.md` "The relay" states the worst case they allow). Every way to make the
//! relay hold memory, a socket, a thread, CPU or egress is bounded:
//!
//! | what a peer does | the bound |
//! |---|---|
//! | opens connections and says nothing, or drips its hello a byte at a time | each side's admission ([`Limits::browser_bounds`], [`Limits::prover_bounds`]): handshakes and open-but-unproved links at once, per source, per-source rate; the hello within one absolute deadline ([`Limits::hello`]) |
//! | a half that never pairs | [`Limits::pair_timeout`]; at most [`Limits::waiting`] halves wait per side |
//! | many halves from one address | [`Limits::per_source`] per side (an IPv4 address or an IPv6 /64), waiting or spliced |
//! | many sessions for one prover key or one request | [`Limits::per_key`], [`Limits::per_voucher`] |
//! | many sessions | [`Limits::sessions`] spliced at once |
//! | a huge session | [`Limits::session_cap`] bytes, both ways summed |
//! | a session held open, quiet or slow | [`Limits::session_deadline`] from the splice; [`Limits::idle`] with no byte either way |
//! | a peer that sends faster than the other end reads | held, not buffered: each direction of a splice is one thread with one [`SPLICE_BUF`] buffer, a link's own buffers are [`crate::pipe::Buffers::RELAY`] and hold the sender (QUIC's and TCP's flow control), a prover's socket has [`TCP_BUF`] kernel buffers |
//! | the day's traffic | [`Limits::egress_per_day`]: each splice reserves its whole cap when it starts and returns what it did not use when it ends, so the day's bytes never pass the budget; past it, [`Refusal::Budget`] |
//! | a ticket replayed | it pairs only with a prover half of the same session that its check admits now; a second browser for a session being spliced is [`Refusal::Busy`] |
//! | reconnecting fast | the per-source rate of each side's admission ([`Refusal::Rate`]) |

use crate::admission::{Admission, Bounds, Permit, Source};
use crate::pipe::PipeLink;
use pqtlsn_mpc::net::Link;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The session id both halves name (module documentation, "The session id and the ticket").
pub type SessionId = [u8; 32];
/// A session's rendezvous secret.
pub type Ticket = [u8; 32];

const MAGIC: &[u8; 4] = b"PQRL";
const VERSION: u8 = 3;
const ROLE_BROWSER: u8 = 1;
const ROLE_PROVER: u8 = 2;
const HELLO: usize = 4 + 1 + 1 + 32 + 32;
/// The longest proof a prover may send.
const MAX_PROOF: usize = 8 * 1024;
/// The buffer each direction of a splice copies through, allocated once per direction.
pub const SPLICE_BUF: usize = 64 * 1024;
/// The kernel's send and receive buffers asked for on a prover's TCP connection (Linux doubles
/// what is asked for, for its own bookkeeping).
pub const TCP_BUF: usize = 256 * 1024;
/// How often a splice's monitor looks at its deadlines.
const TICK: Duration = Duration::from_millis(100);
/// How often a half waiting for its counterpart looks whether its own peer hung up.
const WAIT_STEP: Duration = Duration::from_millis(250);
/// How long a splice waits for its other direction once one side has ended its own.
/// An honest side closes as soon as the other has: a far end that holds its side open after that
/// (a stranger with a leaked ticket, whom the prover refused) delays the prover's next splice for
/// the same request by at most this.
const HALF_CLOSED: Duration = Duration::from_secs(10);

/// The proof kind of [`Listed`]: the prover's ML-DSA-87 public key and its signature over the
/// challenge and the session id ([`prover_proof`]). Other kinds are an application's.
pub const KIND_LISTED: u8 = 1;

/// What the prover's hello carries in place of the ticket: the browser's ticket must hash to it.
#[must_use]
pub fn ticket_tag(ticket: &Ticket) -> [u8; 32] {
    pqtlsn_crypto::sha2::sha256(&[b"pqtlsn/relay/ticket/v1".as_slice(), ticket].concat())
}

/// Where two halves meet: the session and the ticket's tag.
type Rendezvous = (SessionId, [u8; 32]);

/// Who a check admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Admitted {
    /// The key the prover proved ([`Limits::per_key`] counts by it).
    pub key: [u8; 32],
    /// What vouches for the session, if anything does beyond the key: an application's request
    /// ([`Limits::per_voucher`] counts by it).
    pub voucher: Option<[u8; 32]>,
}

/// Who the relay serves.
pub trait ClaimCheck: Send + Sync {
    /// The kind of proof this check takes, sent to the prover with the challenge.
    fn kind(&self) -> u8;
    /// Whether `proof`, over this relay's fresh `challenge`, admits the prover dialing for
    /// `session`, and who it is; or why not ([`Refusal::NotTheProver`], [`Refusal::Closed`],
    /// [`Refusal::Unavailable`]).
    fn admit(&self, session: &SessionId, challenge: &[u8; 32], proof: &[u8]) -> Result<Admitted, Refusal>;
    /// Whether `who` is still admitted: asked every [`Limits::recheck`] while its session is
    /// spliced; `false` cuts it. A check that cannot get an answer now says `true` (it asks again).
    fn holds(&self, who: &Admitted) -> bool;
}

/// Why the relay refused a half (the status byte). Code 3 is retired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    BadHello = 1,
    /// Nothing vouches for the session now (no such open request).
    Closed = 2,
    /// This session (or its key, or its voucher) already has its halves here.
    Busy = 4,
    NoCounterpart = 5,
    NotTheProver = 6,
    /// Too many halves, or new connections, from this source.
    Rate = 7,
    /// The relay is at its limit of waiting halves or spliced sessions.
    Full = 8,
    /// The day's egress budget is spent.
    Budget = 9,
    /// The check could not get an answer (its source of records did not answer).
    Unavailable = 10,
    /// The relay's operator also serves this session's work (a seat it lists, or a prover that
    /// could take it), so it does not carry the session: cutting it would profit the operator.
    Conflict = 11,
}

impl Refusal {
    /// Whether a prover should dial again later rather than give up.
    #[must_use]
    pub const fn retry(self) -> bool {
        matches!(self, Self::NoCounterpart | Self::Busy | Self::Rate | Self::Full | Self::Unavailable)
    }
}

/// The relay's bounds (module documentation, "Bounds").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Sessions spliced at once.
    pub sessions: usize,
    /// Halves waiting for their counterpart at once, on each side.
    pub waiting: usize,
    /// Halves (waiting or spliced) from one source, on each side.
    pub per_source: usize,
    /// Prover halves (waiting or spliced) proved by one key.
    pub per_key: usize,
    /// Prover halves (waiting or spliced) vouched for by one voucher.
    pub per_voucher: usize,
    /// Bytes a session moves, both ways summed.
    pub session_cap: u64,
    /// From a connection to its relay hello (and a prover's proof), at most.
    pub hello: Duration,
    /// How long a half waits for its counterpart.
    pub pair_timeout: Duration,
    /// How long a splice lasts at most.
    pub session_deadline: Duration,
    /// How long a splice may move no byte either way.
    pub idle: Duration,
    /// How often a spliced session's admission is asked again ([`ClaimCheck::holds`]).
    pub recheck: Duration,
    /// Bytes the relay sends in one UTC day, every splice's both directions.
    pub egress_per_day: u64,
}

impl Default for Limits {
    /// Sized for a 1 GB, shared-core machine and the sessions measured (both ways summed): an
    /// asymmetric session about 21 MB, an authenticated one about 85 MB (2026-12-10), and an
    /// authenticated pool session with the response check through a relay 167.8 MB (2026-12-11).
    /// Each running splice reserves its whole cap of the day's egress, so the budget over the cap
    /// (16) is also how many can run at once while the budget lasts. A session's release phase can sit quiet for as long as the
    /// seat waits for the commitment and its release (about 14 minutes at most, the chain's
    /// windows), so the deadline and the idle bound leave room for it.
    fn default() -> Self {
        Self {
            sessions: 32,
            waiting: 32,
            per_source: 4,
            per_key: 2,
            per_voucher: 1,
            session_cap: 256 << 20,
            hello: Duration::from_secs(10),
            pair_timeout: Duration::from_secs(30),
            session_deadline: Duration::from_secs(20 * 60),
            idle: Duration::from_secs(15 * 60),
            recheck: Duration::from_secs(15),
            // At internet egress list prices of about $0.085 to $0.12 a GB, under $0.55 a day.
            egress_per_day: 4 << 30,
        }
    }
}

impl Limits {
    /// The admission bounds of the browsers' endpoints: handshakes, links in their relay hello or
    /// waiting (proved by their hello until the pairing timeout), spliced links.
    #[must_use]
    pub fn browser_bounds(&self) -> Bounds {
        Bounds {
            max_handshaking: 32,
            handshake_timeout: self.hello,
            max_unclaimed: self.waiting,
            hello_timeout: self.hello,
            unclaimed_ttl: self.pair_timeout + self.hello,
            max_per_source: 2,
            new_per_source: (12, Duration::from_secs(60)),
            max_claimed: self.sessions,
            max_sources: 4096,
        }
    }

    /// The admission bounds of the provers' TCP port: connections in their relay hello, admitted
    /// provers (waiting or spliced).
    #[must_use]
    pub fn prover_bounds(&self) -> Bounds {
        Bounds {
            max_handshaking: 32,
            handshake_timeout: self.hello,
            max_unclaimed: 32,
            hello_timeout: self.hello,
            unclaimed_ttl: self.hello,
            max_per_source: 2,
            new_per_source: (12, Duration::from_secs(60)),
            max_claimed: self.waiting + self.sessions,
            max_sources: 4096,
        }
    }

    /// The most the relay's links hold in this process and the kernel at once, in bytes, with
    /// `buffers` on the browsers' links. A spliced session: both of its browser link's pipe queues
    /// and QUIC windows, its prover socket's kernel buffers (Linux doubles what is asked for), the
    /// two splice buffers. A browser link not spliced (in its hello, or waiting): what it can send
    /// before the relay reads past its hello, the pipe's inbound queue and QUIC's receive window
    /// (the relay sends it nothing); one still in its QUIC or TLS handshake, about 64 KiB of state.
    /// A prover connection not spliced: its socket's kernel buffers.
    #[must_use]
    pub fn memory_bound(&self, buffers: &crate::pipe::Buffers) -> u64 {
        const HANDSHAKE: u64 = 64 << 10;
        let prover = 4 * TCP_BUF as u64;
        let b = self.browser_bounds();
        let p = self.prover_bounds();
        let spliced = self.sessions as u64 * (buffers.held_at_most() + prover + 2 * SPLICE_BUF as u64);
        let browsers = b.max_unclaimed as u64 * (buffers.inbound as u64 + u64::from(buffers.conn_window)) + b.max_handshaking as u64 * HANDSHAKE;
        let provers = (p.max_unclaimed + self.waiting) as u64 * prover;
        spliced + browsers + provers
    }
}

/// How a spliced session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Both sides closed.
    Closed,
    /// [`Limits::session_cap`] was reached.
    Cap,
    /// The check no longer admits the prover ([`ClaimCheck::holds`]).
    Vouch,
    /// [`Limits::session_deadline`] passed.
    Deadline,
    /// [`Limits::idle`] passed with no byte either way.
    Idle,
}

/// A finished splice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spliced {
    pub session: SessionId,
    pub prover: Admitted,
    pub to_prover: u64,
    pub to_browser: u64,
    pub ended: End,
}

/// What the relay holds now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    /// Sessions spliced now.
    pub sessions: usize,
    /// Halves waiting: browsers, provers.
    pub waiting: (usize, usize),
    /// Bytes sent today by splices that ended, and reserved by those running.
    pub egress_spent: u64,
    pub egress_reserved: u64,
}

/// One side of a splice: a browser's link, or a prover's TCP connection ([`Carried::tcp`]). Each
/// direction of a splice runs on its own thread, one receiving from a side while the other sends
/// to it.
pub enum Carried {
    Pipe(PipeLink),
    Tcp(TcpStream),
}

/// Whether `s` is ready to read (`write`: to write) within `timeout`, by poll(2) (WSAPoll on
/// Windows). A prover's socket waits here, nonblocking, never in a socket timeout: on Windows a
/// send that times out may already have sent part of its bytes, and the socket's state is then
/// undefined (sending them again duplicated them in the stream); a receive that times out may
/// lose what arrived as it was cancelled.
fn ready(s: &TcpStream, write: bool, timeout: Duration) -> io::Result<bool> {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let mut fds = [PollFd::new(s, if write { PollFlags::OUT } else { PollFlags::IN })];
    let t = Timespec { tv_sec: timeout.as_secs() as _, tv_nsec: timeout.subsec_nanos() as _ };
    match poll(&mut fds, Some(&t)) {
        Ok(n) => Ok(n > 0),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

impl Carried {
    /// A prover's TCP connection, nonblocking (it waits in [`ready`]), with the relay's small
    /// kernel buffers.
    pub fn tcp(s: TcpStream) -> Self {
        let _ = s.set_nodelay(true);
        let _ = s.set_nonblocking(true);
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size(&s, TCP_BUF);
        let _ = rustix::net::sockopt::set_socket_send_buffer_size(&s, TCP_BUF);
        Self::Tcp(s)
    }

    fn recv(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        match self {
            Self::Pipe(l) => l.recv_some(buf, timeout),
            Self::Tcp(s) => {
                if !ready(s, false, timeout.max(Duration::from_millis(1)))? {
                    return Err(ErrorKind::TimedOut.into());
                }
                match (&*s).read(buf) {
                    Err(e) if e.kind() == ErrorKind::WouldBlock => Err(ErrorKind::TimedOut.into()),
                    r => r,
                }
            }
        }
    }

    /// Send what the side takes by `until`: the count.
    fn send_some(&self, b: &[u8], until: Instant) -> io::Result<usize> {
        match self {
            Self::Pipe(l) => l.send_some(b, until),
            Self::Tcp(s) => {
                let left = until.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
                if !ready(s, true, left)? {
                    return Ok(0);
                }
                match (&*s).write(b) {
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(0),
                    r => r,
                }
            }
        }
    }

    fn send_all(&self, mut b: &[u8], until: Instant) -> io::Result<()> {
        while !b.is_empty() {
            if Instant::now() >= until {
                return Err(ErrorKind::TimedOut.into());
            }
            let n = self.send_some(b, until)?;
            b = &b[n..];
        }
        Ok(())
    }

    fn read_exact(&self, buf: &mut [u8], until: Instant) -> io::Result<()> {
        let mut got = 0;
        while got < buf.len() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            match self.recv(&mut buf[got..], left) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => got += n,
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// No more bytes to this side; what was sent is still delivered.
    fn close_write(&self) {
        match self {
            Self::Pipe(l) => l.close_shared(),
            Self::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        }
    }

    /// The peer has closed this side (read before any carried byte: a half waiting for its
    /// counterpart sends nothing).
    fn hung_up(&self) -> bool {
        match self {
            Self::Pipe(l) => l.remote_closed(),
            // Nonblocking ([`Carried::tcp`]): a peek with nothing to read returns at once.
            Self::Tcp(s) => {
                let r = s.peek(&mut [0u8; 1]);
                match r {
                    Ok(0) => true,
                    Ok(_) => false,
                    Err(e) => e.kind() != ErrorKind::WouldBlock,
                }
            }
        }
    }

    /// End this side now, both ways.
    fn abort(&self) {
        match self {
            Self::Pipe(l) => l.abort(),
            Self::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        }
    }

    /// Send the refusal's status byte, then end the link once it is delivered.
    fn refuse<T>(&self, r: Refusal) -> io::Result<T> {
        let _ = self.send_all(&[r as u8], Instant::now() + Duration::from_secs(1));
        match self {
            Self::Pipe(l) => l.close_shared(),
            Self::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        }
        Err(io::Error::new(ErrorKind::PermissionDenied, format!("relay refused: {r:?}")))
    }
}

/// The relay's counts, all under one lock.
#[derive(Default)]
struct State {
    /// Rendezvous with one half waiting: the waiting side's slot to receive its counterpart.
    waiting: HashMap<(Rendezvous, u8), SyncSender<Half>>,
    /// Rendezvous being spliced now (or handed over and about to be).
    active: HashSet<Rendezvous>,
    sessions: usize,
    waiting_browsers: usize,
    waiting_provers: usize,
    per_source: HashMap<(Source, u8), usize>,
    per_key: HashMap<[u8; 32], usize>,
    per_voucher: HashMap<[u8; 32], usize>,
    /// The UTC day `spent` counts, and the bytes sent in it by splices that ended.
    day: u64,
    spent: u64,
    /// Bytes reserved by running splices (each its whole cap).
    reserved: u64,
}

impl State {
    fn roll(&mut self) {
        let today = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() / 86_400);
        if today != self.day {
            self.day = today;
            self.spent = 0;
        }
    }
}

/// Add one to `k`'s count (`up`), or take one away and forget a count that reaches zero.
fn bump<K: std::hash::Hash + Eq>(m: &mut HashMap<K, usize>, k: K, up: bool) {
    if up {
        *m.entry(k).or_insert(0) += 1;
    } else if let Some(v) = m.get_mut(&k) {
        *v -= 1;
        if *v == 0 {
            m.remove(&k);
        }
    }
}

/// One half's places in the relay's counts (its source's, and a prover's key's and voucher's),
/// given back when it is dropped.
struct Place {
    relay: Arc<Relay>,
    source: Source,
    role: u8,
    prover: Option<Admitted>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut s = self.relay.state();
        bump(&mut s.per_source, (self.source, self.role), false);
        if let Some(a) = self.prover {
            bump(&mut s.per_key, a.key, false);
            if let Some(v) = a.voucher {
                bump(&mut s.per_voucher, v, false);
            }
        }
    }
}

struct Half {
    link: Carried,
    permit: Option<Permit>,
    place: Place,
}

/// A relay: hand it every link that arrives for relaying, from either side.
pub struct Relay {
    limits: Limits,
    check: Arc<dyn ClaimCheck>,
    state: Mutex<State>,
    /// The last [`LOG`] finished splices, newest last.
    log: Mutex<VecDeque<Spliced>>,
    /// Splices finished since the relay started.
    total: AtomicU64,
}

/// Finished splices the relay remembers.
const LOG: usize = 64;

fn hello(role: u8, session: &SessionId, ticket_or_tag: &[u8; 32]) -> [u8; HELLO] {
    let mut h = [0u8; HELLO];
    h[..4].copy_from_slice(MAGIC);
    h[4] = VERSION;
    h[5] = role;
    h[6..38].copy_from_slice(session);
    h[38..].copy_from_slice(ticket_or_tag);
    h
}

impl Relay {
    pub fn new(limits: Limits, check: Arc<dyn ClaimCheck>) -> Arc<Self> {
        Arc::new(Self { limits, check, state: Mutex::new(State::default()), log: Mutex::default(), total: AtomicU64::new(0) })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// How many splices have finished since the relay started (the last [`LOG`] of them are
    /// [`Relay::finished`]).
    #[must_use]
    pub fn total_finished(&self) -> u64 {
        self.total.load(Ordering::Acquire)
    }

    /// The most recently finished splices, oldest first.
    #[must_use]
    pub fn finished(&self) -> Vec<Spliced> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner).iter().cloned().collect()
    }

    /// What the relay holds now.
    #[must_use]
    pub fn usage(&self) -> Usage {
        let mut s = self.state();
        s.roll();
        Usage { sessions: s.sessions, waiting: (s.waiting_browsers, s.waiting_provers), egress_spent: s.spent, egress_reserved: s.reserved }
    }

    /// Serve one arriving link from `peer` (blocking: run it on its own thread). `permit` is the
    /// link's admission slot: a browser link's from its endpoint, a prover link's from
    /// [`Relay::listen_provers`]; the relay hello (and a prover's proof) must arrive before the
    /// earlier of its hello deadline and [`Limits::hello`]. The half that arrived first runs the
    /// splice and returns its outcome when the session ends; the second returns `None` at once,
    /// having handed its link over.
    pub fn serve(self: &Arc<Self>, link: Carried, permit: Option<Permit>, peer: IpAddr) -> io::Result<Option<Spliced>> {
        let start = Instant::now();
        let hello_until = permit.as_ref().and_then(Permit::deadline).map_or(start + self.limits.hello, |d| d.min(start + self.limits.hello));
        let mut h = [0u8; HELLO];
        if link.read_exact(&mut h, hello_until).is_err() || &h[..4] != MAGIC || h[4] != VERSION || !matches!(h[5], ROLE_BROWSER | ROLE_PROVER) {
            return link.refuse(Refusal::BadHello);
        }
        let role = h[5];
        let session: SessionId = h[6..38].try_into().expect("32 bytes");
        let carried: [u8; 32] = h[38..].try_into().expect("32 bytes");
        let meet: Rendezvous = (session, if role == ROLE_BROWSER { ticket_tag(&carried) } else { carried });
        let source = Source::of(peer);
        // A place for this source before anything costs more than the hello.
        let mut place = {
            let mut s = self.state();
            let n = s.per_source.get(&(source, role)).copied().unwrap_or(0);
            if n >= self.limits.per_source {
                drop(s);
                return link.refuse(Refusal::Rate);
            }
            bump(&mut s.per_source, (source, role), true);
            Place { relay: self.clone(), source, role, prover: None }
        };
        if role == ROLE_BROWSER {
            // A well-formed hello is the browser's protocol progress: its link keeps its slot past
            // the hello timeout while it waits for its counterpart (the session's own hello runs
            // end to end through the splice, where the relay cannot see it).
            if let Some(p) = &permit {
                p.proved();
            }
        } else {
            let who = match self.prove(&link, &session, hello_until) {
                Ok(w) => w,
                Err(r) => return link.refuse(r),
            };
            {
                let mut s = self.state();
                let by_key = s.per_key.get(&who.key).copied().unwrap_or(0);
                let by_voucher = who.voucher.map_or(0, |v| s.per_voucher.get(&v).copied().unwrap_or(0));
                if by_key >= self.limits.per_key || by_voucher >= self.limits.per_voucher {
                    drop(s);
                    return link.refuse(Refusal::Busy);
                }
                bump(&mut s.per_key, who.key, true);
                if let Some(v) = who.voucher {
                    bump(&mut s.per_voucher, v, true);
                }
            }
            place.prover = Some(who);
            // The admitted prover leaves the pool of connections in their hello.
            if permit.as_ref().is_some_and(|p| p.claimed(Instant::now()).is_err()) {
                return link.refuse(Refusal::Full);
            }
        }
        let other = if role == ROLE_BROWSER { ROLE_PROVER } else { ROLE_BROWSER };
        // Pair with a waiting counterpart, or wait for one. Taking the slot, the session's place
        // and its egress, or the waiting place, happen under one lock.
        let counterpart = {
            let mut s = self.state();
            s.roll();
            if s.active.contains(&meet) || s.waiting.contains_key(&(meet, role)) {
                drop(s);
                return link.refuse(Refusal::Busy);
            }
            if s.waiting.contains_key(&(meet, other)) {
                if s.sessions >= self.limits.sessions {
                    drop(s);
                    return link.refuse(Refusal::Full);
                }
                if s.spent + s.reserved + self.limits.session_cap > self.limits.egress_per_day {
                    drop(s);
                    return link.refuse(Refusal::Budget);
                }
                let slot = s.waiting.remove(&(meet, other)).expect("checked above");
                if other == ROLE_BROWSER {
                    s.waiting_browsers -= 1;
                } else {
                    s.waiting_provers -= 1;
                }
                s.active.insert(meet);
                s.sessions += 1;
                s.reserved += self.limits.session_cap;
                Ok(slot)
            } else {
                let n = if role == ROLE_BROWSER { &mut s.waiting_browsers } else { &mut s.waiting_provers };
                if *n >= self.limits.waiting {
                    drop(s);
                    return link.refuse(Refusal::Full);
                }
                *n += 1;
                let (tx, rx) = mpsc::sync_channel(1);
                s.waiting.insert((meet, role), tx);
                Err(rx)
            }
        };
        let mine = Half { link, permit, place };
        match counterpart {
            Ok(slot) => {
                // The waiting side runs the splice; hand it this half. Its receiver lives until it
                // has taken one (`wait_and_splice`), so this fails only if that thread is gone.
                if let Err(mpsc::SendError(h)) = slot.send(mine) {
                    self.unpair(&meet, 0);
                    return h.link.refuse(Refusal::NoCounterpart);
                }
                Ok(None)
            }
            Err(rx) => self.wait_and_splice(meet, role, mine, rx, start + self.limits.pair_timeout).map(Some),
        }
    }

    /// A prover's proof, over a fresh challenge of this relay's check's kind.
    fn prove(&self, link: &Carried, session: &SessionId, until: Instant) -> Result<Admitted, Refusal> {
        let mut challenge = [0u8; 32];
        pqtlsn_crypto::rng::os_random(&mut challenge);
        let mut ask = [0u8; 33];
        ask[0] = self.check.kind();
        ask[1..].copy_from_slice(&challenge);
        let mut len = [0u8; 2];
        if link.send_all(&ask, until).is_err() || link.read_exact(&mut len, until).is_err() {
            return Err(Refusal::BadHello);
        }
        let n = usize::from(u16::from_be_bytes(len));
        if n > MAX_PROOF {
            return Err(Refusal::BadHello);
        }
        let mut proof = vec![0u8; n];
        if link.read_exact(&mut proof, until).is_err() {
            return Err(Refusal::BadHello);
        }
        self.check.admit(session, &challenge, &proof)
    }

    /// A session that ended, or will not be spliced after all, having sent `moved` bytes: its
    /// place back, and its reservation turned into what it spent.
    fn unpair(&self, meet: &Rendezvous, moved: u64) {
        let mut s = self.state();
        s.roll();
        s.active.remove(meet);
        s.sessions -= 1;
        s.reserved -= self.limits.session_cap;
        s.spent += moved;
    }

    fn wait_and_splice(self: &Arc<Self>, meet: Rendezvous, role: u8, mine: Half, rx: Receiver<Half>, until: Instant) -> io::Result<Spliced> {
        // Waited for in steps: a half whose peer hung up stops waiting, so it cannot take the
        // pairing of a counterpart that comes later (a prover that started its session elsewhere
        // and closed its relay connection).
        let waited = loop {
            let left = until.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left.min(WAIT_STEP)) {
                Err(mpsc::RecvTimeoutError::Timeout) if !left.is_zero() && !mine.link.hung_up() => {}
                r => break r,
            }
        };
        let theirs = match waited {
            Ok(h) => h,
            Err(_) => {
                // Still waiting means nobody took the slot: refuse. Gone means a counterpart took it
                // (and counted the session) and its half is on its way: take it.
                let mut s = self.state();
                if s.waiting.remove(&(meet, role)).is_some() {
                    if role == ROLE_BROWSER {
                        s.waiting_browsers -= 1;
                    } else {
                        s.waiting_provers -= 1;
                    }
                    drop(s);
                    return mine.link.refuse(Refusal::NoCounterpart);
                }
                drop(s);
                match rx.recv() {
                    Ok(h) => h,
                    Err(_) => {
                        self.unpair(&meet, 0);
                        return mine.link.refuse(Refusal::NoCounterpart);
                    }
                }
            }
        };
        let (browser, prover) = if role == ROLE_BROWSER { (mine, theirs) } else { (theirs, mine) };
        let r = self.splice(meet.0, browser, prover);
        self.unpair(&meet, r.as_ref().map_or(0, |sp| sp.to_prover + sp.to_browser));
        if let Ok(sp) = &r {
            let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
            if log.len() == LOG {
                log.pop_front();
            }
            log.push_back(sp.clone());
            self.total.fetch_add(1, Ordering::AcqRel);
        }
        r
    }

    /// Copy both ways until both sides close, or a bound ends it.
    fn splice(&self, session: SessionId, browser: Half, prover: Half) -> io::Result<Spliced> {
        let who = prover.place.prover.expect("a prover half is admitted");
        let until = Instant::now() + Duration::from_secs(5);
        if let Err(e) = browser.link.send_all(&[0], until).and_then(|()| prover.link.send_all(&[0], until)) {
            browser.link.abort();
            prover.link.abort();
            return Err(e);
        }
        // A spliced browser link no longer expires as a waiting one.
        if browser.permit.as_ref().is_some_and(|p| p.claimed(Instant::now()).is_err()) {
            browser.link.abort();
            prover.link.abort();
            return Ok(Spliced { session, prover: who, to_prover: 0, to_browser: 0, ended: End::Closed });
        }
        let started = Instant::now();
        let shared = Arc::new(Flow {
            total: AtomicU64::new(0),
            cap: self.limits.session_cap,
            stop: AtomicBool::new(false),
            capped: AtomicBool::new(false),
            last: AtomicU64::new(0),
            started,
        });
        let (b, p) = (Arc::new(browser.link), Arc::new(prover.link));
        let to_prover = pump(b.clone(), p.clone(), shared.clone());
        let to_browser = pump(p.clone(), b.clone(), shared.clone());
        let mut checked = Instant::now();
        let mut half: Option<Instant> = None;
        let ended = loop {
            std::thread::sleep(TICK);
            if to_prover.is_finished() && to_browser.is_finished() {
                break if shared.capped.load(Ordering::Acquire) { End::Cap } else { End::Closed };
            }
            if shared.capped.load(Ordering::Acquire) {
                break End::Cap;
            }
            let now = Instant::now();
            // One side has said all it will: the other gets a short while to finish.
            if (to_prover.is_finished() || to_browser.is_finished()) && now.saturating_duration_since(*half.get_or_insert(now)) >= HALF_CLOSED {
                break End::Closed;
            }
            if now.saturating_duration_since(started) >= self.limits.session_deadline {
                break End::Deadline;
            }
            if now.saturating_duration_since(shared.last_moved()) >= self.limits.idle {
                break End::Idle;
            }
            if now.saturating_duration_since(checked) >= self.limits.recheck {
                checked = now;
                if !self.check.holds(&who) {
                    break End::Vouch;
                }
            }
        };
        shared.stop.store(true, Ordering::Release);
        if !(to_prover.is_finished() && to_browser.is_finished()) || ended == End::Cap {
            b.abort();
            p.abort();
        }
        let to_prover = to_prover.join().unwrap_or(0);
        let to_browser = to_browser.join().unwrap_or(0);
        // Both links close here (the halves' places and permits go with them).
        drop((b, p, browser.place, prover.place, browser.permit, prover.permit));
        Ok(Spliced { session, prover: who, to_prover, to_browser, ended })
    }
}

/// What both directions of one splice share.
struct Flow {
    total: AtomicU64,
    cap: u64,
    stop: AtomicBool,
    capped: AtomicBool,
    /// Milliseconds from `started` to the last byte moved either way.
    last: AtomicU64,
    started: Instant,
}

impl Flow {
    fn last_moved(&self) -> Instant {
        self.started + Duration::from_millis(self.last.load(Ordering::Acquire))
    }
}

/// One direction of a splice, on its own thread with its own buffer: receive from `from`, send to
/// `to`, until `from` ends (then `to` gets the end too), the cap is reached, or the splice stops.
/// A `to` that takes nothing holds this thread, and so `from`'s flow control holds its sender.
fn pump(from: Arc<Carried>, to: Arc<Carried>, f: Arc<Flow>) -> std::thread::JoinHandle<u64> {
    std::thread::spawn(move || {
        let mut buf = vec![0u8; SPLICE_BUF].into_boxed_slice();
        let mut moved = 0u64;
        'outer: while !f.stop.load(Ordering::Acquire) {
            match from.recv(&mut buf, TICK) {
                Ok(0) => {
                    to.close_write();
                    break;
                }
                Ok(n) => {
                    if f.total.fetch_add(n as u64, Ordering::AcqRel) + n as u64 > f.cap {
                        f.capped.store(true, Ordering::Release);
                        break;
                    }
                    let mut off = 0;
                    while off < n {
                        if f.stop.load(Ordering::Acquire) {
                            break 'outer;
                        }
                        match to.send_some(&buf[off..n], Instant::now() + TICK) {
                            Ok(k) => off += k,
                            Err(_) => {
                                from.abort();
                                break 'outer;
                            }
                        }
                    }
                    moved += n as u64;
                    f.last.store(u64::try_from(f.started.elapsed().as_millis()).unwrap_or(u64::MAX), Ordering::Release);
                }
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(_) => {
                    to.close_write();
                    break;
                }
            }
        }
        moved
    })
}

/// Either side's hello: send it (the prover also proves itself with `prove(kind, challenge)`) and
/// wait for the relay's verdict; the link then carries the session. Both sides pass the session's
/// `ticket`: the browser sends it, the prover only its [`ticket_tag`].
pub fn join(mut link: Box<dyn Link>, session: &SessionId, ticket: &Ticket, prover: Option<&Prove>, timeout: Duration) -> io::Result<Box<dyn Link>> {
    let until = Instant::now() + timeout;
    let h = match prover {
        Some(_) => hello(ROLE_PROVER, session, &ticket_tag(ticket)),
        None => hello(ROLE_BROWSER, session, ticket),
    };
    link.send(&h)?;
    let mut first = [0u8; 1];
    read_exact(link.as_mut(), &mut first, until)?;
    if let Some(prove) = prover {
        // A relay that will not take this connection answers its status byte at once; one that
        // takes it asks for a proof of its kind (a status byte is never a proof kind it asks for:
        // the kinds start at 1 and a refusal is the same byte, so the challenge decides: a refusal
        // is followed by the end of the stream, a kind by 32 bytes).
        let mut challenge = [0u8; 32];
        if let Err(e) = read_exact(link.as_mut(), &mut challenge, until) {
            if e.kind() == ErrorKind::UnexpectedEof && first[0] != 0 {
                return Err(io::Error::new(ErrorKind::PermissionDenied, Refused(first[0])));
            }
            return Err(e);
        }
        let proof = prove(first[0], session, &challenge)?;
        let n = u16::try_from(proof.len()).map_err(|_| io::Error::new(ErrorKind::InvalidInput, "proof too long"))?;
        link.send(&n.to_be_bytes())?;
        link.send(&proof)?;
        read_exact(link.as_mut(), &mut first, until)?;
    }
    if first[0] != 0 {
        return Err(io::Error::new(ErrorKind::PermissionDenied, Refused(first[0])));
    }
    Ok(link)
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

/// How a prover proves itself to a relay: the proof of `kind` over `challenge` for `session`, or
/// why it cannot make one.
pub type Prove = dyn Fn(u8, &SessionId, &[u8; 32]) -> io::Result<Vec<u8>> + Send + Sync;

/// The relay's status byte when it refused a [`join`].
#[derive(Debug)]
struct Refused(u8);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = match self.0 {
            1 => "a malformed hello or proof",
            2 => "nothing vouches for this session now",
            4 => "this session, its key or its voucher already has its halves there",
            5 => "no counterpart came in time",
            6 => "the relay does not admit this prover",
            7 => "too many connections from this address",
            8 => "the relay is full",
            9 => "the relay's egress budget for today is spent",
            10 => "the relay could not check the proof now",
            11 => "the relay's operator also serves this request, so it does not carry its sessions",
            _ => "unknown code",
        };
        write!(f, "relay refused with code {} ({why})", self.0)
    }
}

impl std::error::Error for Refused {}

/// The relay's refusal code if `e` is a [`join`] the relay refused (a [`Refusal`] as `u8`), as
/// opposed to a link that failed.
#[must_use]
pub fn refusal_of(e: &io::Error) -> Option<u8> {
    e.get_ref().and_then(|r| r.downcast_ref::<Refused>()).map(|r| r.0)
}

/// How long a prover waits before dialing a relay again after a refusal it may retry.
fn backoff(code: u8) -> Duration {
    match code {
        c if c == Refusal::NoCounterpart as u8 => Duration::from_millis(200),
        c if c == Refusal::Busy as u8 => Duration::from_secs(2),
        _ => Duration::from_secs(10),
    }
}

/// The prover's side of [`join`], over TCP from `connect`: prove itself with `prove` and wait for
/// the browser that holds `ticket`. A refusal a prover may retry ([`Refusal::retry`]: no browser in
/// the pairing time, the session still spliced, the relay busy or rate-limiting this address) is
/// dialed again after a pause, until `until`; any other refusal and a connection that fails end it.
pub fn dial_prover(
    connect: &dyn Fn() -> io::Result<TcpStream>,
    session: &SessionId,
    ticket: &Ticket,
    prove: &Prove,
    until: Instant,
) -> io::Result<Box<dyn Link>> {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "no browser joined through the relay in time"));
        }
        let s = connect()?;
        let _ = s.set_nodelay(true);
        match join(Box::new(TcpLink(s)), session, ticket, Some(prove), left) {
            Err(e)
                if refusal_of(&e).is_some_and(|c| {
                    [Refusal::NoCounterpart, Refusal::Busy, Refusal::Rate, Refusal::Full, Refusal::Unavailable].iter().any(|r| *r as u8 == c)
                }) =>
            {
                let c = refusal_of(&e).expect("matched above");
                std::thread::sleep(backoff(c).min(until.saturating_duration_since(Instant::now())));
            }
            r => return r,
        }
    }
}

/// What pairs a prover with its seat at a relay: the session id and the ticket (module
/// documentation), handed to the seat in its page fragment ([`Pairing::fragment`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pairing {
    pub session: SessionId,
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

    /// The fragment a seat's page takes for this session through the relay reached by `relay`:
    /// the relay's link, then `relay=<session id><ticket>` (`direct=<registration>&relay=...`, with
    /// the relay's `wss=` where it has one). A secret for that seat, as a registration is.
    #[must_use]
    pub fn fragment(&self, relay: &crate::registration::Link) -> String {
        format!("{}&relay={}{}", relay.fragment(), pqtlsn_crypto::hex(&self.session), pqtlsn_crypto::hex(&self.ticket))
    }
}

/// A relay's link as `file` holds it (what `pqtlsn relay --registration-out` writes: its
/// registration's hex, or the fragment parameters naming its wss URL too), checked.
pub fn read_link(file: &std::path::Path) -> io::Result<crate::registration::Link> {
    let text = std::fs::read_to_string(file)?;
    crate::registration::Link::parse(&text)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{}: not a relay's link: {e}", file.display())))
}

/// An application's proof to relays whose check it serves (any kind but [`KIND_LISTED`]): the
/// proof of `kind` over the challenge for the session, or `None` for a kind it does not make.
#[derive(Clone)]
pub struct Vouch(pub Arc<dyn Fn(u8, &SessionId, &[u8; 32]) -> Option<Vec<u8>> + Send + Sync>);

impl std::fmt::Debug for Vouch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Vouch(..)")
    }
}

/// How a prover reaches a browser seat through a relay (`pqtlsn notarize --notary-relay`).
#[derive(Clone, Debug)]
pub struct RelayDial {
    /// The relay's prover port, `host:port`.
    pub at: String,
    /// A file holding the relay's link ([`read_link`]), read when the session starts.
    pub registration: std::path::PathBuf,
    /// Keeps the pairing ([`Pairing::kept`]), so the seat's fragment is the same on every run;
    /// default a fresh one.
    pub pairing: Option<std::path::PathBuf>,
    /// Where to write the seat's fragment (one line, mode 0600).
    pub fragment_out: Option<std::path::PathBuf>,
    /// How long to wait for the seat.
    pub wait: Duration,
    /// The proof for a relay whose check is an application's; a [`Listed`] relay takes the
    /// prover's key.
    pub vouch: Option<Vouch>,
}

/// The links a prover's session takes through a relay, one at a time, for
/// `pqtlsn_mpc::remote::connect_prover_first`: the far end of each must prove the seat's key, and
/// one that does not is that link's failure. The relay splices one browser to a session at a time,
/// so the next link is dialed only once the last was refused ([`RelayLinks::refused`]), until the
/// wait ends.
pub struct RelayLinks {
    connect: Box<dyn Fn() -> io::Result<TcpStream>>,
    pairing: Pairing,
    prove: Box<Prove>,
    /// Until when links are taken.
    pub until: Instant,
    /// The page fragment to hand the seat ([`Pairing::fragment`]).
    pub fragment: String,
    first: std::cell::RefCell<Option<Box<dyn Link>>>,
    outstanding: std::cell::Cell<bool>,
}

/// The proof a prover makes to a relay of either kind: [`prover_proof`] with `key` for
/// [`KIND_LISTED`], `vouch` for any other.
#[must_use]
pub fn prover(key: Option<pqtlsn_crypto::mldsa::SigningKey>, vouch: Option<Vouch>) -> Box<Prove> {
    Box::new(move |kind, session, challenge| match (kind, &key, &vouch) {
        (KIND_LISTED, Some(k), _) => Ok(prover_proof(k, session, challenge)),
        (KIND_LISTED, None, _) => {
            Err(io::Error::new(ErrorKind::InvalidInput, "the relay serves the prover keys its operator listed: this prover has no key to prove"))
        }
        (k, _, Some(v)) => (v.0)(k, session, challenge).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidInput, format!("the relay asks for a proof of kind {k}, which this prover does not make"))
        }),
        (k, _, None) => {
            Err(io::Error::new(ErrorKind::InvalidInput, format!("the relay asks for a proof of kind {k}, which this prover does not make")))
        }
    })
}

impl RelayLinks {
    /// Read the relay's registration and the pairing, and write the seat's fragment
    /// (`d.fragment_out`); nothing is dialed yet. `connect` opens a TCP connection to `d.at`;
    /// `key` is this prover's long-term key (what a [`Listed`] relay knows it by).
    pub fn new(d: &RelayDial, key: Option<pqtlsn_crypto::mldsa::SigningKey>, connect: Box<dyn Fn() -> io::Result<TcpStream>>) -> io::Result<Self> {
        let relay = read_link(&d.registration)?;
        let pairing = match &d.pairing {
            Some(p) => Pairing::kept(p)?,
            None => Pairing::fresh(),
        };
        let fragment = pairing.fragment(&relay);
        if let Some(p) = &d.fragment_out {
            crate::registration::write_private(p, format!("{fragment}\n").as_bytes())?;
        }
        Ok(Self {
            connect,
            pairing,
            prove: prover(key, d.vouch.clone()),
            until: Instant::now() + d.wait,
            fragment,
            first: std::cell::RefCell::new(None),
            outstanding: std::cell::Cell::new(false),
        })
    }

    fn dial(&self) -> io::Result<Box<dyn Link>> {
        dial_prover(&*self.connect, &self.pairing.session, &self.pairing.ticket, &*self.prove, self.until)
    }

    /// Wait for the first browser that holds the ticket. A relay that refuses this prover, cannot
    /// be reached, or has no such browser before the wait ends, ends the attempt here.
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

/// The context of a prover's proof to a [`Listed`] relay ([`prover_proof`]).
const PROOF_CONTEXT: &[u8] = b"pqtlsn/relay/prover/v1";

/// A prover's proof to a [`Listed`] relay: its ML-DSA-87 public key, then its signature over the
/// relay's challenge and the session id (7,219 bytes, under the relay's limit).
#[must_use]
pub fn prover_proof(key: &pqtlsn_crypto::mldsa::SigningKey, session: &SessionId, challenge: &[u8; 32]) -> Vec<u8> {
    let mut prg = pqtlsn_crypto::rng::Prg::from_os();
    let mut proof = key.public_key();
    proof.extend(key.sign(&[challenge.as_slice(), session].concat(), PROOF_CONTEXT, &mut prg));
    proof
}

/// An operator's relay: it serves the provers whose ML-DSA-87 public keys hash (SHA3-256) to one
/// of `provers`, for any session (module documentation). The digests are what a prover's operator
/// gets from `pqtlsn notary key --seed-file FILE` (its `pin`), as a seat's `limits.provers` lists
/// them.
pub struct Listed {
    pub provers: HashSet<[u8; 32]>,
}

impl ClaimCheck for Listed {
    fn kind(&self) -> u8 {
        KIND_LISTED
    }
    fn admit(&self, session: &SessionId, challenge: &[u8; 32], proof: &[u8]) -> Result<Admitted, Refusal> {
        use pqtlsn_crypto::mldsa::{verify, PK_LEN, SIG_LEN};
        if proof.len() != PK_LEN + SIG_LEN {
            return Err(Refusal::NotTheProver);
        }
        let (key, sig) = proof.split_at(PK_LEN);
        let pin = pqtlsn_crypto::keccak::sha3_256(key);
        if self.provers.contains(&pin) && verify(key, &[challenge.as_slice(), session].concat(), PROOF_CONTEXT, sig) {
            Ok(Admitted { key: pin, voucher: None })
        } else {
            Err(Refusal::NotTheProver)
        }
    }
    fn holds(&self, _: &Admitted) -> bool {
        true
    }
}

/// A TCP connection as a [`Link`]: how a prover without a public address reaches its relay
/// (outbound TCP passes every NAT).
pub struct TcpLink(pub TcpStream);

impl Link for TcpLink {
    fn send(&mut self, b: &[u8]) -> io::Result<()> {
        self.0.write_all(b)
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        // Waits in poll, not a socket timeout (see `ready`); then the read returns what is there.
        if !ready(&self.0, false, timeout.max(Duration::from_millis(1)))? {
            return Err(ErrorKind::TimedOut.into());
        }
        self.0.read(buf)
    }
    fn close(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

impl Relay {
    /// Accept provers on `listener` until `stop`, serving each on its own thread. Anyone can open
    /// a TCP connection, so each takes a permit from `admission` (the relay's bounds for its
    /// prover side, [`Limits::prover_bounds`]) before a thread is spent on it; one without a permit
    /// gets [`Refusal::Rate`] (or [`Refusal::Full`]) and is closed at once. An admitted link must
    /// complete its relay hello and proof within its permit's hello timeout.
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
                        let permit = admission.begin(peer.ip(), now).and_then(|p| p.opened(now).map(|()| p));
                        let permit = match permit {
                            Ok(p) => p,
                            Err(r) => {
                                let code = match r {
                                    crate::admission::Refusal::PerSource | crate::admission::Refusal::Rate => Refusal::Rate,
                                    _ => Refusal::Full,
                                };
                                let _ = s.set_nonblocking(true);
                                let _ = (&s).write(&[code as u8]);
                                let _ = s.shutdown(std::net::Shutdown::Both);
                                continue;
                            }
                        };
                        let r = relay.clone();
                        std::thread::spawn(move || r.serve(Carried::tcp(s), Some(permit), peer.ip()));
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
    use std::net::{Ipv4Addr, TcpListener};

    /// A check for tests: the proof is the challenge, the prover's key and its voucher (zero for
    /// none); a voucher in `closed` admits nothing and no longer holds.
    #[derive(Default)]
    struct Check {
        closed: Mutex<HashSet<[u8; 32]>>,
    }
    const KIND: u8 = 0x7f;

    impl ClaimCheck for Check {
        fn kind(&self) -> u8 {
            KIND
        }
        fn admit(&self, _: &SessionId, challenge: &[u8; 32], proof: &[u8]) -> Result<Admitted, Refusal> {
            if proof.len() != 96 || &proof[..32] != challenge {
                return Err(Refusal::NotTheProver);
            }
            let voucher: [u8; 32] = proof[64..].try_into().unwrap();
            if self.closed.lock().unwrap().contains(&voucher) {
                return Err(Refusal::Closed);
            }
            Ok(Admitted { key: proof[32..64].try_into().unwrap(), voucher: (voucher != [0; 32]).then_some(voucher) })
        }
        fn holds(&self, who: &Admitted) -> bool {
            who.voucher.is_none_or(|v| !self.closed.lock().unwrap().contains(&v))
        }
    }

    fn ip(d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, d))
    }

    fn relay(limits: Limits) -> (Arc<Relay>, Arc<Check>) {
        let check = Arc::new(Check::default());
        (Relay::new(limits, check.clone()), check)
    }

    /// Two ends of one loopback TCP connection.
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (a, l.accept().unwrap().0)
    }

    /// A prover's identity for [`dial`]: its key and voucher.
    type Who = ([u8; 32], [u8; 32]);

    /// Dial the relay from `from` as a browser (`None`) or as the prover `who`; the relay serves its
    /// end on a thread whose outcome is returned too.
    fn dial(
        r: &Arc<Relay>,
        from: IpAddr,
        session: [u8; 32],
        ticket: Ticket,
        who: Option<Who>,
    ) -> (io::Result<Box<dyn Link>>, std::thread::JoinHandle<io::Result<Option<Spliced>>>) {
        let (mine, theirs) = pair();
        let served = std::thread::spawn({
            let r = r.clone();
            move || r.serve(Carried::tcp(theirs), None, from)
        });
        let prove = move |k: u8, _: &SessionId, ch: &[u8; 32]| {
            assert_eq!(k, KIND);
            let (key, voucher) = who.unwrap();
            Ok([ch.as_slice(), &key, &voucher].concat())
        };
        let l = join(Box::new(TcpLink(mine)), &session, &ticket, who.is_some().then_some(&prove as &Prove), Duration::from_secs(20));
        (l, served)
    }

    /// Dial on a thread (a half that waits for its counterpart).
    fn dial_later(
        r: &Arc<Relay>,
        from: IpAddr,
        session: [u8; 32],
        ticket: Ticket,
        who: Option<Who>,
    ) -> std::thread::JoinHandle<(io::Result<Box<dyn Link>>, std::thread::JoinHandle<io::Result<Option<Spliced>>>)> {
        let r = r.clone();
        let t = std::thread::spawn(move || dial(&r, from, session, ticket, who));
        std::thread::sleep(Duration::from_millis(150));
        t
    }

    fn refused(l: &io::Result<Box<dyn Link>>) -> Option<Refusal> {
        let code = refusal_of(l.as_ref().err()?)?;
        [
            Refusal::BadHello,
            Refusal::Closed,
            Refusal::Busy,
            Refusal::NoCounterpart,
            Refusal::NotTheProver,
            Refusal::Rate,
            Refusal::Full,
            Refusal::Budget,
            Refusal::Unavailable,
            Refusal::Conflict,
        ]
        .into_iter()
        .find(|r| *r as u8 == code)
    }

    const P1: Who = ([1; 32], [0; 32]);

    /// A spliced pair: (browser, prover, the waiting half's splice outcome).
    fn spliced(r: &Arc<Relay>, session: u8, who: Who) -> (Box<dyn Link>, Box<dyn Link>, std::thread::JoinHandle<io::Result<Option<Spliced>>>) {
        let p = dial_later(r, ip(100), [session; 32], [session; 32], Some(who));
        let (b, _) = dial(r, ip(101), [session; 32], [session; 32], None);
        let (p, waiter) = p.join().unwrap();
        (b.expect("browser spliced"), p.expect("prover spliced"), waiter)
    }

    fn read_n(l: &mut Box<dyn Link>, n: usize, within: Duration) -> io::Result<usize> {
        let until = Instant::now() + within;
        let mut buf = vec![0u8; 1 << 16];
        let mut got = 0;
        while got < n && Instant::now() < until {
            match l.recv(&mut buf, Duration::from_millis(100)) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
                Err(_) => break,
            }
        }
        Ok(got)
    }

    fn ended(waiter: std::thread::JoinHandle<io::Result<Option<Spliced>>>) -> Spliced {
        waiter.join().unwrap().unwrap().expect("the waiting half ran the splice")
    }

    /// Silent prover-side TCP connections: each is closed at the hello deadline, not held for the
    /// pairing timeout, only a bounded number are open at once, and one past the bound gets its
    /// refusal at once.
    #[test]
    fn silent_prover_connections_are_bounded_and_dropped_at_the_hello_deadline() {
        let (r, _) = relay(Limits { hello: Duration::from_millis(1500), ..Limits::default() });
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
            let mut b = Vec::new();
            match s.read_to_end(&mut b) {
                Ok(_) => Some(b),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => None,
                Err(_) => Some(b),
            }
        };
        let mut held: Vec<TcpStream> = (0..2).map(|_| TcpStream::connect(at).unwrap()).collect();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(admission.counts().1, 2, "two silent links hold the two slots");
        let mut third = TcpStream::connect(at).unwrap();
        assert_eq!(closed_within(&mut third, Duration::from_millis(500)), Some(vec![Refusal::Full as u8]), "a connection past the bound");
        let t = Instant::now();
        for s in &mut held {
            assert!(closed_within(s, Duration::from_secs(5)).is_some(), "a silent connection still open after {:?}", t.elapsed());
        }
        assert!(t.elapsed() < Duration::from_secs(4));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(admission.counts(), (0, 0, 0), "their slots are free again");
        stop.store(true, Ordering::Release);
    }

    /// Reconnecting fast from one address: past the per-source rate, a connection gets the
    /// refusal byte and is closed before any thread serves it.
    #[test]
    fn a_reconnect_storm_from_one_address_is_refused_by_rate() {
        let (r, _) = relay(Limits::default());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let admission =
            Admission::new(Bounds { max_per_source: 8, new_per_source: (3, Duration::from_secs(60)), ..Limits::default().prover_bounds() });
        r.listen_provers(l, admission, stop.clone());
        let mut codes = Vec::new();
        for _ in 0..5 {
            let mut s = TcpStream::connect(at).unwrap();
            s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let mut b = [0u8; 1];
            codes.push(s.read(&mut b).ok().filter(|n| *n == 1).map(|_| b[0]));
        }
        assert_eq!(&codes[..3], &[None, None, None], "three within the rate wait for their hello");
        assert_eq!(&codes[3..], &[Some(Refusal::Rate as u8), Some(Refusal::Rate as u8)]);
        stop.store(true, Ordering::Release);
    }

    /// A hello dripped a byte at a time ends at one absolute deadline, not one per byte.
    #[test]
    fn a_slow_drip_hello_ends_at_the_hello_deadline() {
        let (r, _) = relay(Limits { hello: Duration::from_millis(800), ..Limits::default() });
        let (mut mine, theirs) = pair();
        let served = std::thread::spawn({
            let r = r.clone();
            move || r.serve(Carried::tcp(theirs), None, ip(1))
        });
        let h = hello(ROLE_BROWSER, &[1; 32], &[1; 32]);
        let t = Instant::now();
        for b in h {
            if mine.write_all(&[b]).is_err() || served.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let e = served.join().unwrap().unwrap_err();
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(e.to_string().contains("BadHello"), "{e}");
    }

    /// Halves that never pair wait at most the pairing timeout, and at most `waiting` of them
    /// wait at once; the next is refused at once.
    #[test]
    fn unpaired_halves_are_bounded_and_dropped_at_the_pairing_timeout() {
        let (r, _) = relay(Limits { waiting: 2, pair_timeout: Duration::from_millis(1000), ..Limits::default() });
        let a = dial_later(&r, ip(1), [1; 32], [1; 32], None);
        let b = dial_later(&r, ip(2), [2; 32], [2; 32], None);
        assert_eq!(r.usage().waiting, (2, 0));
        let t = Instant::now();
        assert_eq!(refused(&dial(&r, ip(3), [3; 32], [3; 32], None).0), Some(Refusal::Full));
        assert!(t.elapsed() < Duration::from_millis(500));
        assert_eq!(refused(&a.join().unwrap().0), Some(Refusal::NoCounterpart));
        assert_eq!(refused(&b.join().unwrap().0), Some(Refusal::NoCounterpart));
        assert_eq!(r.usage().waiting, (0, 0));
    }

    /// A waiting half whose peer hung up stops waiting within a step, not at the pairing timeout,
    /// so a counterpart that comes later pairs with the next live half rather than with the dead
    /// one (a prover that started its session elsewhere and closed its relay connection).
    #[test]
    fn a_waiting_half_that_hangs_up_is_dropped_not_paired() {
        let (r, _) = relay(Limits { pair_timeout: Duration::from_secs(20), ..Limits::default() });
        let who: Who = ([4; 32], [0; 32]);
        let (mine, theirs) = pair();
        let served = {
            let r = r.clone();
            std::thread::spawn(move || r.serve(Carried::tcp(theirs), None, ip(100)))
        };
        let prove = move |_: u8, _: &SessionId, ch: &[u8; 32]| Ok([ch.as_slice(), &who.0, &who.1].concat());
        // It proves itself, waits, gives up and closes its connection.
        assert!(join(Box::new(TcpLink(mine)), &[5; 32], &[5; 32], Some(&prove as &Prove), Duration::from_millis(400)).is_err());
        let t = Instant::now();
        let _ = served.join().unwrap();
        assert!(t.elapsed() < Duration::from_secs(2), "dropped after {:?}, not at the pairing timeout", t.elapsed());
        assert_eq!(r.usage().waiting, (0, 0));
        let (mut b, mut p, w) = spliced(&r, 5, who);
        b.send(b"live").unwrap();
        assert_eq!(read_n(&mut p, 4, Duration::from_secs(5)).unwrap(), 4, "the browser reached the live prover");
        drop((b, p));
        let _ = w.join();
    }

    /// One address holds at most `per_source` halves on a side; another address is not held up.
    #[test]
    fn one_address_holds_at_most_per_source_halves() {
        let (r, _) = relay(Limits { per_source: 1, pair_timeout: Duration::from_millis(800), ..Limits::default() });
        let a = dial_later(&r, ip(1), [1; 32], [1; 32], None);
        assert_eq!(refused(&dial(&r, ip(1), [2; 32], [2; 32], None).0), Some(Refusal::Rate));
        let other = dial_later(&r, ip(2), [3; 32], [3; 32], None);
        assert_eq!(r.usage().waiting, (2, 0));
        drop((a.join(), other.join()));
    }

    /// One prover key holds at most `per_key` halves, and one voucher (one request) at most
    /// `per_voucher`, whatever the session or the address.
    #[test]
    fn one_key_and_one_voucher_hold_at_most_their_halves() {
        let (r, _) = relay(Limits { per_key: 1, per_voucher: 1, pair_timeout: Duration::from_millis(800), ..Limits::default() });
        let k = ([5; 32], [9; 32]);
        let a = dial_later(&r, ip(1), [1; 32], [1; 32], Some(k));
        assert_eq!(refused(&dial(&r, ip(2), [2; 32], [2; 32], Some(([5; 32], [0; 32]))).0), Some(Refusal::Busy), "the same key");
        assert_eq!(refused(&dial(&r, ip(3), [3; 32], [3; 32], Some(([6; 32], [9; 32]))).0), Some(Refusal::Busy), "the same voucher");
        let other = dial_later(&r, ip(4), [4; 32], [4; 32], Some(([7; 32], [8; 32])));
        assert_eq!(r.usage().waiting, (0, 2));
        drop((a.join(), other.join()));
    }

    /// A check's refusal reaches the prover as its code: a stranger's proof, a closed voucher.
    #[test]
    fn the_checks_refusal_reaches_the_prover() {
        let (r, check) = relay(Limits::default());
        check.closed.lock().unwrap().insert([9; 32]);
        assert_eq!(refused(&dial(&r, ip(1), [1; 32], [1; 32], Some(([5; 32], [9; 32]))).0), Some(Refusal::Closed));
        let (mine, theirs) = pair();
        std::thread::spawn({
            let r = r.clone();
            move || r.serve(Carried::tcp(theirs), None, ip(2))
        });
        let forged = |_: u8, _: &SessionId, _: &[u8; 32]| Ok(vec![0u8; 96]);
        let l = join(Box::new(TcpLink(mine)), &[2; 32], &[2; 32], Some(&forged as &Prove), Duration::from_secs(5));
        assert_eq!(refused(&l), Some(Refusal::NotTheProver));
    }

    /// At most `sessions` splices run at once: a pair that would make one more is refused.
    #[test]
    fn at_most_sessions_splices_run_at_once() {
        let (r, _) = relay(Limits { sessions: 1, ..Limits::default() });
        let (_b, _p, _w) = spliced(&r, 1, P1);
        let p2 = dial_later(&r, ip(7), [2; 32], [2; 32], Some(([2; 32], [0; 32])));
        assert_eq!(refused(&dial(&r, ip(8), [2; 32], [2; 32], None).0), Some(Refusal::Full));
        drop(p2);
        assert_eq!(r.usage().sessions, 1);
    }

    /// The day's egress: a splice reserves its whole cap, so no new one starts when the cap would
    /// pass the budget; what a finished splice did not use comes back, what it sent is spent.
    #[test]
    fn the_egress_budget_reserves_each_cap_and_spends_what_moved() {
        let cap = 1u64 << 20;
        let (r, _) = relay(Limits { session_cap: cap, egress_per_day: cap + cap / 2, ..Limits::default() });
        let (mut b, mut p, w) = spliced(&r, 1, P1);
        assert_eq!(r.usage().egress_reserved, cap);
        let p2 = dial_later(&r, ip(7), [2; 32], [2; 32], Some(([2; 32], [0; 32])));
        assert_eq!(refused(&dial(&r, ip(8), [2; 32], [2; 32], None).0), Some(Refusal::Budget));
        drop(p2);
        b.send(&vec![1u8; 100_000]).unwrap();
        assert_eq!(read_n(&mut p, 100_000, Duration::from_secs(5)).unwrap(), 100_000);
        b.close();
        p.close();
        let sp = ended(w);
        assert_eq!((sp.to_prover, sp.ended), (100_000, End::Closed));
        let u = r.usage();
        assert_eq!((u.egress_spent, u.egress_reserved), (100_000, 0));
        // 100 kB spent and a new cap reserved fit; then 600 kB more spent leaves no room for a cap.
        let (mut b, mut p, w) = spliced(&r, 3, P1);
        b.send(&vec![1u8; 600_000]).unwrap();
        assert_eq!(read_n(&mut p, 600_000, Duration::from_secs(5)).unwrap(), 600_000);
        b.close();
        p.close();
        ended(w);
        let p4 = dial_later(&r, ip(7), [4; 32], [4; 32], Some(([4; 32], [0; 32])));
        assert_eq!(refused(&dial(&r, ip(8), [4; 32], [4; 32], None).0), Some(Refusal::Budget));
        drop(p4);
    }

    /// A session moves at most its cap, both ways summed.
    #[test]
    fn the_session_cap_ends_a_splice() {
        let (r, _) = relay(Limits { session_cap: 1 << 20, ..Limits::default() });
        let (mut b, mut p, w) = spliced(&r, 1, P1);
        let sender = std::thread::spawn(move || {
            for _ in 0..64 {
                if b.send(&[2u8; 64 << 10]).is_err() {
                    break;
                }
            }
        });
        let got = read_n(&mut p, 4 << 20, Duration::from_secs(10)).unwrap();
        assert!(got <= 1 << 20 && got > 512 << 10, "{got}");
        assert_eq!(ended(w).ended, End::Cap);
        let _ = sender.join();
    }

    /// A session that keeps trickling ends at its deadline; one that says nothing ends at the idle
    /// bound.
    #[test]
    fn a_held_session_ends_at_its_deadline_and_a_quiet_one_at_idle() {
        let (r, _) = relay(Limits { session_deadline: Duration::from_millis(1200), idle: Duration::from_millis(600), ..Limits::default() });
        let (mut b, _p, w) = spliced(&r, 1, P1);
        let t = Instant::now();
        let drip = std::thread::spawn(move || {
            while b.send(b"x").is_ok() && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        assert_eq!(ended(w).ended, End::Deadline);
        assert!(t.elapsed() < Duration::from_secs(3));
        let _ = drip.join();
        let (_b, _p, w) = spliced(&r, 2, ([2; 32], [0; 32]));
        let t = Instant::now();
        assert_eq!(ended(w).ended, End::Idle);
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    /// The check is asked again while a session runs: a voucher that closes cuts it, and the
    /// ticket replayed afterwards finds no prover the check admits.
    #[test]
    fn a_voucher_that_closes_cuts_the_session_and_a_replayed_ticket_pairs_with_nothing() {
        let (r, check) = relay(Limits { recheck: Duration::from_millis(100), pair_timeout: Duration::from_millis(600), ..Limits::default() });
        let who = ([3; 32], [9; 32]);
        let (_b, _p, w) = spliced(&r, 1, who);
        // A second browser with the same ticket while the session runs.
        assert_eq!(refused(&dial(&r, ip(9), [1; 32], [1; 32], None).0), Some(Refusal::Busy));
        check.closed.lock().unwrap().insert([9; 32]);
        assert_eq!(ended(w).ended, End::Vouch);
        assert_eq!(refused(&dial(&r, ip(100), [1; 32], [1; 32], Some(who)).0), Some(Refusal::Closed));
        assert_eq!(refused(&dial(&r, ip(9), [1; 32], [1; 32], None).0), Some(Refusal::NoCounterpart));
    }

    /// A peer that sends far more than the other end reads is held, not buffered: its sends stop
    /// while the relay holds a bounded amount, and every byte arrives once the far end reads.
    #[test]
    fn a_flood_is_held_by_flow_control_not_buffered_or_cut() {
        const N: usize = 48 << 20;
        let (r, _) = relay(Limits::default());
        let (mut b, mut p, _w) = spliced(&r, 1, P1);
        let sent = Arc::new(AtomicU64::new(0));
        let sender = std::thread::spawn({
            let sent = sent.clone();
            move || {
                let chunk = vec![7u8; 64 << 10];
                for _ in 0..N / chunk.len() {
                    b.send(&chunk).unwrap();
                    sent.fetch_add(chunk.len() as u64, Ordering::AcqRel);
                }
                b
            }
        });
        std::thread::sleep(Duration::from_secs(2));
        let held = sent.load(Ordering::Acquire);
        assert!(held < (N / 2) as u64, "the sender was not held: {held} bytes taken while nobody read");
        assert_eq!(read_n(&mut p, N, Duration::from_secs(30)).unwrap(), N, "every byte arrives once the prover reads");
        let _b = sender.join().unwrap();
    }

    /// Both ends send far more than TCP buffers hold at once, while their parties read only into
    /// their own backlogs (a prover's TCP reader thread holds up to `pqtlsn_mpc::net::LINK_BACKLOG`,
    /// a browser's page buffers what arrives): the two directions of a splice never wait on each
    /// other, so neither flight waits on the other's.
    #[test]
    fn a_splice_does_not_wedge_when_both_ends_send_at_once() {
        const N: usize = 24 << 20;
        let (r, _) = relay(Limits::default());
        // The two ends as raw sockets, joined through the relay.
        let end = |who: Option<Who>, from: IpAddr| {
            let (mine, theirs) = pair();
            let keep = mine.try_clone().unwrap();
            std::thread::spawn({
                let r = r.clone();
                move || r.serve(Carried::tcp(theirs), None, from)
            });
            let prove = move |_: u8, _: &SessionId, ch: &[u8; 32]| {
                let (key, voucher) = who.unwrap();
                Ok([ch.as_slice(), &key, &voucher].concat())
            };
            std::thread::spawn(move || {
                join(Box::new(TcpLink(mine)), &[1; 32], &[1; 32], who.is_some().then_some(&prove as &Prove), Duration::from_secs(20)).map(|_| keep)
            })
        };
        let p = end(Some(P1), ip(1));
        std::thread::sleep(Duration::from_millis(150));
        let b = end(None, ip(2)).join().unwrap().unwrap();
        let p = p.join().unwrap().unwrap();
        let run = |s: TcpStream, mine: u8| {
            let mut reader = s.try_clone().unwrap();
            let read = std::thread::spawn(move || {
                let mut got = 0;
                let mut buf = vec![0u8; 1 << 16];
                while got < N {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        return Err(io::Error::from(ErrorKind::UnexpectedEof));
                    }
                    assert!(buf[..n].iter().all(|&x| x != mine));
                    got += n;
                }
                Ok::<usize, io::Error>(got)
            });
            std::thread::spawn(move || {
                (&s).write_all(&vec![mine; N]).unwrap();
                read.join().unwrap()
            })
        };
        let pt = run(p, 1);
        let bt = run(b, 2);
        assert_eq!(pt.join().unwrap().unwrap(), N);
        assert_eq!(bt.join().unwrap().unwrap(), N);
    }

    /// A kept pairing is made once and read back the same, so a seat's fragment survives the
    /// prover's restarts; the fragment carries the relay's link, then the session id and the ticket.
    #[test]
    fn a_kept_pairing_gives_the_same_fragment_on_every_run() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-relay-pairing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("seat.pairing");
        let first = Pairing::kept(&p).unwrap();
        assert_eq!(Pairing::kept(&p).unwrap(), first);
        assert_ne!(Pairing::fresh(), first);
        let r = crate::registration::Registration { addr: "198.51.100.7:4433".parse().unwrap(), ticket: [7; 16], certhashes: [[1; 32], [2; 32]] };
        let tail = format!("&relay={}{}", pqtlsn_crypto::hex(&first.session), pqtlsn_crypto::hex(&first.ticket));
        let reg = pqtlsn_crypto::hex(&r.encode());
        assert_eq!(first.fragment(&crate::registration::Link::registration(r)), format!("direct={reg}{tail}"));
        let url = crate::registration::wss_url("wss://relay.example.org", &r.ticket).unwrap();
        let both = crate::registration::Link { registration: Some(r), wss: Some(url.clone()), wss_first: false };
        assert_eq!(first.fragment(&both), format!("direct={reg}&wss={url}{tail}"));
        // A relay's file holds its registration's hex, or its link with its wss URL.
        let f = dir.join("relay.link");
        std::fs::write(&f, format!("{}\n", reg.to_ascii_uppercase())).unwrap();
        assert_eq!(read_link(&f).unwrap(), crate::registration::Link::registration(r));
        std::fs::write(&f, format!("direct={reg}&wss={url}\n")).unwrap();
        assert_eq!(read_link(&f).unwrap(), both);
        std::fs::write(&p, "session 00\nticket 00\n").unwrap();
        assert!(Pairing::kept(&p).is_err(), "a damaged pairing is refused, not replaced");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An operator's relay admits a listed prover (its key proved over the challenge and this
    /// session) and refuses an unlisted key, a listed key's proof for another session or challenge,
    /// and a truncated proof.
    #[test]
    fn a_listed_relay_admits_listed_provers_only() {
        use pqtlsn_crypto::mldsa::SigningKey;
        let listed = SigningKey::from_seed(&[1; 32]);
        let stranger = SigningKey::from_seed(&[2; 32]);
        let pin = pqtlsn_crypto::keccak::sha3_256(&listed.public_key());
        let check = Listed { provers: [pin].into() };
        let (s, ch) = ([9u8; 32], [7u8; 32]);
        assert_eq!(check.admit(&s, &ch, &prover_proof(&listed, &s, &ch)), Ok(Admitted { key: pin, voucher: None }));
        assert_eq!(check.admit(&s, &ch, &prover_proof(&stranger, &s, &ch)), Err(Refusal::NotTheProver));
        assert_eq!(check.admit(&[8; 32], &ch, &prover_proof(&listed, &s, &ch)), Err(Refusal::NotTheProver));
        assert_eq!(check.admit(&s, &[6; 32], &prover_proof(&listed, &s, &ch)), Err(Refusal::NotTheProver));
        let p = prover_proof(&listed, &s, &ch);
        assert_eq!(check.admit(&s, &ch, &p[..p.len() - 1]), Err(Refusal::NotTheProver));
        // The prover side answers the kind it is asked with the key it has.
        assert!(prover(Some(SigningKey::from_seed(&[1; 32])), None)(KIND_LISTED, &s, &ch).is_ok());
        assert!(prover(None, None)(KIND_LISTED, &s, &ch).is_err());
        assert!(prover(Some(listed), None)(0x10, &s, &ch).is_err());
    }

    /// The defaults fit a 1 GB machine with room for the process and the system: every link,
    /// splice buffer and prover socket the bounds allow, at the relay's buffers.
    #[test]
    fn the_default_bounds_fit_a_one_gigabyte_machine() {
        let m = Limits::default().memory_bound(&crate::pipe::Buffers::RELAY);
        assert!(m <= 512 << 20, "{} MiB", m >> 20);
    }
}
