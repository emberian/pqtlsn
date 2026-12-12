//! Party-to-party transport: an in-process mesh, TCP links between processes, or [`Link`]s (a
//! byte channel some host supplies: a browser tab's WebSocket), with byte, message, round and
//! wait-time accounting, and an ML-KEM-1024 / ML-DSA-87 authenticated encryption layer for every
//! link.
//!
//! In process the peer's thread sends [`Frame`]s into a per-peer channel; over TCP a reader thread
//! per link decodes `depth (u64 LE) || length (u32 LE) || payload` from the socket into the same
//! channel; over a [`Link`] the receiving party decodes the same bytes itself, inside `recv`, so a
//! host without threads can run it. A link carries exactly the bytes a TCP link does, so the far
//! end may be a TCP peer behind a byte-for-byte bridge. Everything above `recv` (sealing, depth
//! accounting, aborts, broadcast echo) is the same code for all three.
//!
//! *Rounds* are counted as message-dependency depth: a message sent after its sender has received
//! messages of depth at most `d` has depth `d + 1`, and several messages sent back to back share a
//! depth. The largest depth is the number of sequential network flights, i.e. the wall-clock cost
//! in units of one-way latency, independent of how the threads happened to interleave.
//!
//! *Where the time goes.* Beside the counters, a process started with `PQTLSN_NET_TRACE=<file>`
//! appends one line per frame to that file ([`Trace`]): when, which way, to or from whom, its
//! depth, its bytes, and how long the call was blocked (a receive: waiting for the frame; a send:
//! in the transport's write, which is the path's bandwidth pushing back). With the peer's file
//! beside it, a session's wall time splits into flights times latency, bytes over bandwidth, each
//! side's own work, and waiting on something outside the link (the server, a chain).

use crate::error::{cheat, Check, MpcError, Result};
use pqtlsn_crypto::aead::{chacha20_poly1305_open_in_place, chacha20_poly1305_seal};
use pqtlsn_crypto::kdf::{hkdf_expand_label, hkdf_extract, HashAlg};
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::mlkem::{self, DecapsKey, ML_KEM_1024};
use pqtlsn_crypto::platform::{Duration, Instant};
use pqtlsn_crypto::rng::Prg;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use zeroize::Zeroize;

/// Shared traffic counters of a mesh.
pub struct Stats {
    bytes: AtomicU64,
    messages: AtomicU64,
    rounds: AtomicU64,
    wait_ns: AtomicU64,
    send_ns: AtomicU64,
    received: AtomicU64,
    trace: Option<Trace>,
}

impl Default for Stats {
    fn default() -> Self {
        let zero = || AtomicU64::new(0);
        Self { bytes: zero(), messages: zero(), rounds: zero(), wait_ns: zero(), send_ns: zero(), received: zero(), trace: Trace::from_env() }
    }
}

/// The per-frame trace of a process started with `PQTLSN_NET_TRACE=<file>` (measurement only:
/// times and sizes, nothing of any frame's content). Lines, appended, space separated:
///
/// ```text
/// <unix microseconds> S <to>   <depth> <bytes> <microseconds the write took>
/// <unix microseconds> R <from> <depth> <bytes> <microseconds waited for it>
/// <unix microseconds> P <label>            (a phase begins: [`Stats::mark`])
/// ```
///
/// The time is taken when the call returns. A file that cannot be opened, or a write that fails,
/// leaves the session alone.
struct Trace(Mutex<std::fs::File>);

impl Trace {
    fn from_env() -> Option<Self> {
        if cfg!(all(target_arch = "wasm32", target_os = "unknown")) {
            return None;
        }
        Self::open(std::env::var_os("PQTLSN_NET_TRACE")?.as_ref())
    }

    fn open(path: &std::path::Path) -> Option<Self> {
        std::fs::OpenOptions::new().create(true).append(true).open(path).ok().map(|f| Self(Mutex::new(f)))
    }

    fn line(&self, rest: std::fmt::Arguments<'_>) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_micros());
        if let Ok(mut f) = self.0.lock() {
            // One write per line, so two processes tracing into one file do not interleave.
            let _ = f.write_all(format!("{now} {rest}\n").as_bytes());
        }
    }
}

/// A point-in-time reading of [`Stats`].
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Traffic {
    /// Payload bytes sent by all parties (including AEAD tags on sealed links).
    pub bytes: u64,
    pub messages: u64,
    /// Message-dependency depth so far.
    pub rounds: u64,
    /// Time spent blocked in `recv` by the parties sharing these counters (one party per process
    /// over TCP: its waiting time, so wall minus wait and [`Traffic::send_ns`] is its own work).
    pub wait_ns: u64,
    /// Time spent inside sends: over TCP or a host link, in the transport's write, which returns
    /// only as fast as the path takes the bytes.
    pub send_ns: u64,
    /// Payload bytes received.
    pub received: u64,
}

impl Traffic {
    /// Traffic since `earlier`.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            bytes: self.bytes - earlier.bytes,
            messages: self.messages - earlier.messages,
            rounds: self.rounds - earlier.rounds,
            wait_ns: self.wait_ns - earlier.wait_ns,
            send_ns: self.send_ns - earlier.send_ns,
            received: self.received - earlier.received,
        }
    }
}

impl Stats {
    #[must_use]
    pub fn snapshot(&self) -> Traffic {
        Traffic {
            bytes: self.bytes.load(Ordering::Relaxed),
            messages: self.messages.load(Ordering::Relaxed),
            rounds: self.rounds.load(Ordering::Relaxed),
            wait_ns: self.wait_ns.load(Ordering::Relaxed),
            send_ns: self.send_ns.load(Ordering::Relaxed),
            received: self.received.load(Ordering::Relaxed),
        }
    }

    /// Note in the trace, if this process keeps one, that the phase `label` begins.
    pub fn mark(&self, label: &str) {
        if let Some(t) = &self.trace {
            t.line(format_args!("P {label}"));
        }
    }
}

struct Frame {
    depth: u64,
    data: Vec<u8>,
}

struct Sealed {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_ctr: u64,
    recv_ctr: u64,
}

impl Drop for Sealed {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

/// A reliable, ordered byte stream to one peer that some host carries for this process: a
/// browser tab's WebTransport stream or WebSocket, or a test's pipe. It carries exactly the bytes a
/// TCP link would (a remote hello's blocks, then frames), however the transport chunks them.
pub trait Link: Send {
    /// Send all of `bytes`.
    fn send(&mut self, bytes: &[u8]) -> std::io::Result<()>;
    /// Wait at most `timeout` for bytes and read some into `buf`: their count, 0 once the peer
    /// has closed, or an error of kind `TimedOut` or `WouldBlock` if nothing arrived.
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<usize>;
    /// Close both directions.
    fn close(&mut self);
}

/// A [`Link`] shared by its sending and receiving halves (one party uses both, from one thread).
type SharedLink = Arc<Mutex<Box<dyn Link>>>;

fn lock_link(l: &SharedLink) -> std::sync::MutexGuard<'_, Box<dyn Link>> {
    l.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The sending half of a link.
enum Tx {
    Local(Sender<Frame>),
    Tcp(TcpStream),
    Link(SharedLink),
}

/// The receiving half of a link.
enum Rx {
    /// Frames a peer thread in this process delivers.
    Chan(Receiver<Frame>),
    /// Frames this link's TCP reader thread delivers, within the link's [`Backlog`].
    Tcp(Receiver<Frame>, Arc<Backlog>),
    /// Frames this party decodes from the link inside `recv`, from the bytes buffered so far.
    Link(SharedLink, Vec<u8>),
}

/// How long one wait for a frame lasts before the abort flag and the deadline are checked.
const POLL: Duration = Duration::from_millis(20);

/// The next whole frame in `pending`, reading more from `link` for at most `wait` if there is
/// none yet. `Err`: the link is closed, failed or sent a frame over [`MAX_TCP_FRAME`], which ends
/// it as a TCP reader thread ends.
fn next_frame(link: &SharedLink, pending: &mut Vec<u8>, wait: Duration) -> std::result::Result<Option<Frame>, ()> {
    let whole = |p: &[u8]| -> std::result::Result<Option<usize>, ()> {
        if p.len() < 12 {
            return Ok(None);
        }
        let len = u32::from_le_bytes(p[8..12].try_into().unwrap()) as usize;
        if len > MAX_TCP_FRAME {
            return Err(());
        }
        Ok((p.len() >= 12 + len).then_some(12 + len))
    };
    if whole(pending)?.is_none() {
        // Read straight into the buffer's tail: at most the rest of the frame in hand, or a
        // header's worth plus a chunk when its length is not known yet.
        let have = pending.len();
        let want = if have >= 12 { 12 + u32::from_le_bytes(pending[8..12].try_into().unwrap()) as usize - have } else { 1 << 16 };
        pending.resize(have + want.min(1 << 20), 0);
        let got = lock_link(link).recv(&mut pending[have..], wait);
        pending.truncate(have + *got.as_ref().unwrap_or(&0));
        match got {
            Ok(0) => return Err(()),
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => return Ok(None),
            Err(_) => return Err(()),
        }
    }
    let Some(end) = whole(pending)? else { return Ok(None) };
    let depth = u64::from_le_bytes(pending[..8].try_into().unwrap());
    let data = pending[12..end].to_vec();
    pending.drain(..end);
    Ok(Some(Frame { depth, data }))
}

/// One party's endpoint of the mesh: parties `0..n`, one link to each other party, and every
/// party runs the computation.
pub struct Net {
    me: usize,
    n: usize,
    tx: Vec<Option<Tx>>,
    rx: Vec<Option<Rx>>,
    sealed: Vec<Option<Sealed>>,
    clock: u64,
    stats: Arc<Stats>,
    abort: Arc<AtomicBool>,
    /// Running digest of every broadcast of each party, as this party saw it.
    echo: Vec<[u8; 32]>,
    /// A receive still waiting past this fails and aborts the session ([`Net::set_deadline`],
    /// [`Net::set_phase_deadline`]).
    deadline: Option<Deadline>,
    /// Bytes this party has sent and received (frame payloads), for [`Net::set_phase_deadline`].
    moved: u64,
    /// A receive that has waited this long fails and aborts the session ([`Net::set_idle`]).
    idle: Option<Duration>,
}

/// When a waiting receive gives up.
#[derive(Clone, Copy, Debug)]
enum Deadline {
    At(Instant),
    /// `base` plus one second for every `rate` bytes moved since `moved` was read.
    Moving {
        base: Instant,
        moved: u64,
        rate: u64,
    },
}

fn nonce(ctr: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&ctr.to_be_bytes());
    n
}

impl Net {
    /// This party's index.
    #[must_use]
    pub fn id(&self) -> usize {
        self.me
    }

    /// Number of parties.
    #[must_use]
    pub fn parties(&self) -> usize {
        self.n
    }

    /// The other parties, in index order.
    pub fn peers(&self) -> impl Iterator<Item = usize> {
        let me = self.me;
        (0..self.n).filter(move |p| *p != me)
    }

    /// Drop every link, as a crashed host does: peers' receives from this party fail with
    /// [`MpcError::PeerAborted`] and their sends to it fail. The shared abort flag is left alone.
    pub fn disconnect(&mut self) {
        for t in self.tx.iter_mut() {
            match t {
                Some(Tx::Tcp(s)) => {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
                Some(Tx::Link(l)) => lock_link(l).close(),
                _ => {}
            }
            *t = None;
        }
        for r in self.rx.iter_mut() {
            *r = None;
        }
    }

    /// Fail, and abort the session, if a receive is still waiting at `deadline` (`None`: wait
    /// as long as the peer is connected). A notary sets one per phase, so that a stalled peer, or a
    /// prover waiting on a stalled server, frees the session's memory and its admission slot.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline.map(Deadline::At);
    }

    /// A phase's deadline by its size: `base` (the phase's start plus a floor) plus one second for
    /// every `min_rate` bytes this party sends and receives from now on. A peer that keeps moving
    /// the phase's bytes at `min_rate` or better is never cut, however large the phase (a browser
    /// seat's 37 MB upload on a slow path); one that stalls is cut once the floor and the bytes it
    /// did move are spent. A flat deadline had to choose between the two. `min_rate` 0: `base`.
    pub fn set_phase_deadline(&mut self, base: Instant, min_rate: u64) {
        self.deadline = Some(Deadline::Moving { base, moved: self.moved, rate: min_rate });
    }

    /// Whether the deadline has passed at `now`.
    fn past_deadline(&self, now: Instant) -> bool {
        match self.deadline {
            None => false,
            Some(Deadline::At(d)) => now >= d,
            Some(Deadline::Moving { base, moved, rate }) => {
                let bytes = self.moved.saturating_sub(moved);
                let credit = if rate == 0 { Duration::ZERO } else { Duration::from_secs_f64(bytes as f64 / rate as f64) };
                now >= base + credit
            }
        }
    }

    /// Fail, and abort the session, if any one receive waits `idle` (`None`: no limit): how a
    /// prover bounds a seat that goes silent mid-session, whose phases it does not time itself
    /// (review K8).
    pub fn set_idle(&mut self, idle: Option<Duration>) {
        self.idle = idle;
    }

    /// Mark the session dead so that every blocked party returns.
    pub fn abort(&self) {
        self.abort.store(true, Ordering::SeqCst);
    }

    /// Align this party's depth counter with the mesh maximum (phase boundaries).
    pub fn sync_clock(&mut self) {
        self.clock = self.stats.rounds.load(Ordering::Relaxed);
    }

    /// Send to party `to`.
    pub fn send(&mut self, to: usize, data: Vec<u8>) -> Result<()> {
        self.send_to(to, data)
    }

    /// Receive from party `from`.
    pub fn recv(&mut self, from: usize) -> Result<Vec<u8>> {
        self.recv_from(from)
    }

    /// Send `data` to party `to` as frames of at most [`CHUNK`] bytes, back to back (one flight:
    /// every frame has the same depth), for a message that may be longer than a link carries in
    /// one frame ([`MAX_TCP_FRAME`]). The receiver takes it with [`Net::recv_chunked`] and the
    /// length it expects.
    pub fn send_chunked(&mut self, to: usize, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return self.send_to(to, Vec::new());
        }
        data.chunks(CHUNK).try_for_each(|c| self.send_to(to, c.to_vec()))
    }

    /// Receive a message of exactly `len` bytes that party `from` sent with [`Net::send_chunked`]:
    /// its frames in order, each the size that sender cuts. `len` is what this party's own state
    /// says the message is, so a peer cannot make it hold more than that: a frame of another size
    /// ends the message as malformed.
    pub fn recv_chunked(&mut self, from: usize, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        loop {
            let want = (len - out.len()).min(CHUNK);
            let frame = self.recv_from(from)?;
            if frame.len() != want {
                return Err(MpcError::Malformed("a chunked message's frame"));
            }
            out.extend_from_slice(&frame);
            if out.len() == len {
                return Ok(out);
            }
        }
    }

    fn send_to(&mut self, to: usize, data: Vec<u8>) -> Result<()> {
        debug_assert!(to != self.me && to < self.n);
        if self.abort.load(Ordering::SeqCst) {
            return Err(MpcError::PeerAborted);
        }
        let data = match &mut self.sealed[to] {
            Some(s) => {
                let ct = chacha20_poly1305_seal(&s.send_key, &nonce(s.send_ctr), &[self.me as u8, to as u8], &data);
                s.send_ctr += 1;
                ct
            }
            None => data,
        };
        let depth = self.clock + 1;
        self.moved += data.len() as u64;
        self.stats.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        self.stats.messages.fetch_add(1, Ordering::Relaxed);
        self.stats.rounds.fetch_max(depth, Ordering::Relaxed);
        let (started, sent) = (Instant::now(), data.len());
        let r = match self.tx[to].as_mut().ok_or(MpcError::PeerAborted)? {
            Tx::Local(tx) => tx.send(Frame { depth, data }).map_err(|_| MpcError::PeerAborted),
            Tx::Tcp(s) => {
                let len = u32::try_from(data.len()).map_err(|_| MpcError::Malformed("frame too long"))?;
                let mut head = [0u8; 12];
                head[..8].copy_from_slice(&depth.to_le_bytes());
                head[8..].copy_from_slice(&len.to_le_bytes());
                s.write_all(&head).and_then(|()| s.write_all(&data)).map_err(|_| MpcError::PeerAborted)
            }
            Tx::Link(l) => {
                let len = u32::try_from(data.len()).map_err(|_| MpcError::Malformed("frame too long"))?;
                let mut frame = Vec::with_capacity(12 + data.len());
                frame.extend_from_slice(&depth.to_le_bytes());
                frame.extend_from_slice(&len.to_le_bytes());
                frame.extend_from_slice(&data);
                lock_link(l).send(&frame).map_err(|_| MpcError::PeerAborted)
            }
        };
        let took = started.elapsed();
        self.stats.send_ns.fetch_add(took.as_nanos() as u64, Ordering::Relaxed);
        if let Some(t) = &self.stats.trace {
            t.line(format_args!("S {to} {depth} {sent} {}", took.as_micros()));
        }
        r
    }

    fn recv_from(&mut self, from: usize) -> Result<Vec<u8>> {
        debug_assert!(from != self.me && from < self.n);
        let started = Instant::now();
        let frame = loop {
            let polled = match self.rx[from].as_mut().ok_or(MpcError::PeerAborted)? {
                Rx::Chan(rx) => match rx.recv_timeout(POLL) {
                    Ok(f) => Some(f),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => return Err(MpcError::PeerAborted),
                },
                Rx::Tcp(rx, backlog) => match rx.recv_timeout(POLL) {
                    Ok(f) => {
                        backlog.taken(f.data.len());
                        Some(f)
                    }
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => return Err(MpcError::PeerAborted),
                },
                Rx::Link(link, pending) => next_frame(link, pending, POLL).map_err(|()| MpcError::PeerAborted)?,
            };
            if let Some(f) = polled {
                break f;
            }
            if self.abort.load(Ordering::SeqCst) {
                return Err(MpcError::PeerAborted);
            }
            if self.past_deadline(Instant::now()) {
                self.abort();
                return Err(MpcError::Protocol("a peer missed the phase deadline"));
            }
            if self.idle.is_some_and(|i| started.elapsed() >= i) {
                self.abort();
                return Err(MpcError::Protocol("a peer was silent past the idle limit"));
            }
        };
        let waited = started.elapsed();
        self.stats.wait_ns.fetch_add(waited.as_nanos() as u64, Ordering::Relaxed);
        self.stats.received.fetch_add(frame.data.len() as u64, Ordering::Relaxed);
        if let Some(t) = &self.stats.trace {
            t.line(format_args!("R {from} {} {} {}", frame.depth, frame.data.len(), waited.as_micros()));
        }
        self.moved += frame.data.len() as u64;
        self.clock = self.clock.max(frame.depth);
        // Opened where it was received: a frame is never held twice.
        let mut data = frame.data;
        match &mut self.sealed[from] {
            Some(s) => {
                let opened = chacha20_poly1305_open_in_place(&s.recv_key, &nonce(s.recv_ctr), &[from as u8, self.me as u8], &mut data);
                s.recv_ctr += 1;
                if opened {
                    Ok(data)
                } else {
                    Err(MpcError::Cheat { check: Check::Channel, peer: Some(from) })
                }
            }
            None => Ok(data),
        }
    }

    /// Send `data` to every other party.
    pub fn send_all(&mut self, data: &[u8]) -> Result<()> {
        for p in self.peers().collect::<Vec<_>>() {
            self.send(p, data.to_vec())?;
        }
        Ok(())
    }

    /// One message from every other party, indexed by party (own slot empty).
    pub fn recv_all(&mut self) -> Result<Vec<Vec<u8>>> {
        let mut out = vec![Vec::new(); self.n];
        for p in self.peers().collect::<Vec<_>>() {
            out[p] = self.recv(p)?;
        }
        Ok(out)
    }

    fn absorb_echo(&mut self, sender: usize, data: &[u8]) {
        self.echo[sender] = sha3_256_parts(&[&self.echo[sender], &(data.len() as u64).to_le_bytes(), data]);
    }

    /// Send the same message to everyone and record it for [`Self::check_broadcasts`].
    pub fn broadcast(&mut self, data: &[u8]) -> Result<()> {
        self.absorb_echo(self.me, data);
        self.send_all(data)
    }

    /// Receive one broadcast from every other party.
    pub fn recv_broadcasts(&mut self) -> Result<Vec<Vec<u8>>> {
        let out = self.recv_all()?;
        for p in self.peers().collect::<Vec<_>>() {
            self.absorb_echo(p, &out[p]);
        }
        Ok(out)
    }

    /// Echo round: every party compares its record of all broadcasts so far with every other
    /// party's. A party that told different peers different things is caught here. With two
    /// parties there is nothing to compare.
    pub fn check_broadcasts(&mut self) -> Result<()> {
        if self.n == 2 {
            return Ok(());
        }
        let parts: Vec<&[u8]> = self.echo.iter().map(|e| e.as_slice()).collect();
        let digest = sha3_256_parts(&parts);
        self.send_all(&digest)?;
        let got = self.recv_all()?;
        for p in self.peers() {
            if got[p] != digest {
                return cheat(Check::Broadcast, p);
            }
        }
        Ok(())
    }

    /// Key every link with ML-KEM-1024 under ML-DSA-87 identities and seal all later traffic with
    /// ChaCha20-Poly1305: every connected link, and `roster[p]` is party `p`'s verification key. Two rounds.
    pub fn secure_links(&mut self, identity: &dyn crate::identity::Identity, roster: &[Vec<u8>], sid: &[u8], prg: &mut Prg) -> Result<()> {
        const CTX: &[u8] = crate::identity::LINK_CONTEXT;
        let me = self.me;
        let peers: Vec<usize> = (0..self.n).filter(|p| *p != me && self.tx[*p].is_some()).collect();
        // The lower index initiates.
        let mut dks: Vec<Option<DecapsKey>> = (0..self.n).map(|_| None).collect();
        let mut eks: Vec<Vec<u8>> = vec![Vec::new(); self.n];
        for &p in peers.iter().filter(|p| **p > me) {
            let dk = DecapsKey::generate(&ML_KEM_1024, prg);
            let ek = dk.encapsulation_key().to_vec();
            let to_sign = sha3_256_parts(&[sid, &[self.me as u8, p as u8], &ek]);
            let mut msg = ek.clone();
            msg.extend_from_slice(&identity.sign(&to_sign, CTX)?);
            self.send_to(p, msg)?;
            eks[p] = ek;
            dks[p] = Some(dk);
        }
        let mut keys: Vec<Option<[u8; 32]>> = vec![None; self.n];
        let mut transcripts: Vec<[u8; 32]> = vec![[0; 32]; self.n];
        for &p in peers.iter().filter(|p| **p < me) {
            let msg = self.recv_from(p)?;
            let ek_len = ML_KEM_1024.ek_len();
            if msg.len() != ek_len + mldsa::SIG_LEN {
                return Err(MpcError::Malformed("link hello"));
            }
            let (ek, sig) = msg.split_at(ek_len);
            let signed = sha3_256_parts(&[sid, &[p as u8, self.me as u8], ek]);
            if !mldsa::verify(&roster[p], &signed, CTX, sig) {
                return cheat(Check::Channel, p);
            }
            let (ct, k) = mlkem::encapsulate(&ML_KEM_1024, ek, prg).map_err(|_| MpcError::Malformed("link ek"))?;
            let th = sha3_256_parts(&[sid, &[p as u8, self.me as u8], ek, &ct]);
            let mut reply = ct;
            reply.extend_from_slice(&identity.sign(&th, CTX)?);
            self.send_to(p, reply)?;
            keys[p] = Some(k);
            transcripts[p] = th;
        }
        for &p in peers.iter().filter(|p| **p > me) {
            let msg = self.recv_from(p)?;
            let ct_len = ML_KEM_1024.ct_len();
            if msg.len() != ct_len + mldsa::SIG_LEN {
                return Err(MpcError::Malformed("link reply"));
            }
            let (ct, sig) = msg.split_at(ct_len);
            let th = sha3_256_parts(&[sid, &[self.me as u8, p as u8], &eks[p], ct]);
            if !mldsa::verify(&roster[p], &th, CTX, sig) {
                return cheat(Check::Channel, p);
            }
            let k = dks[p].take().expect("initiated").decapsulate(ct).map_err(|_| MpcError::Malformed("link ct"))?;
            keys[p] = Some(k);
            transcripts[p] = th;
        }
        for &p in &peers {
            let mut k = keys[p].take().expect("keyed");
            let mut prk = hkdf_extract(HashAlg::Sha384, &transcripts[p], &k);
            k.zeroize();
            let lo_to_hi: [u8; 32] = hkdf_expand_label(HashAlg::Sha384, &prk, "pqtlsn lo>hi", b"", 32).try_into().unwrap();
            let hi_to_lo: [u8; 32] = hkdf_expand_label(HashAlg::Sha384, &prk, "pqtlsn hi>lo", b"", 32).try_into().unwrap();
            prk.zeroize();
            let (send_key, recv_key) = if self.me < p { (lo_to_hi, hi_to_lo) } else { (hi_to_lo, lo_to_hi) };
            self.sealed[p] = Some(Sealed { send_key, recv_key, send_ctr: 0, recv_ctr: 0 });
        }
        Ok(())
    }
}

/// A fully connected in-process mesh of `n` endpoints sharing one set of counters.
#[must_use]
pub fn local_mesh(n: usize) -> (Vec<Net>, Arc<Stats>) {
    let stats = Arc::new(Stats::default());
    (mesh_counted_by(n, &stats), stats)
}

fn mesh_counted_by(n: usize, stats: &Arc<Stats>) -> Vec<Net> {
    assert!((2..=255).contains(&n));
    let abort = Arc::new(AtomicBool::new(false));
    let mut txs: Vec<Vec<Option<Tx>>> = (0..n).map(|_| (0..n).map(|_| None).collect()).collect();
    let mut rxs: Vec<Vec<Option<Rx>>> = (0..n).map(|_| (0..n).map(|_| None).collect()).collect();
    for i in 0..n {
        for j in 0..n {
            if i != j {
                let (tx, rx) = channel();
                txs[i][j] = Some(Tx::Local(tx));
                rxs[j][i] = Some(Rx::Chan(rx));
            }
        }
    }
    txs.into_iter()
        .zip(rxs)
        .enumerate()
        .map(|(me, (tx, rx))| Net {
            me,
            n,
            tx,
            rx,
            sealed: (0..n).map(|_| None).collect(),
            clock: 0,
            stats: stats.clone(),
            abort: abort.clone(),
            echo: vec![[0u8; 32]; n],
            deadline: None,
            moved: 0,
            idle: None,
        })
        .collect()
}

/// Largest frame a link accepts. The largest message a session sends in one frame is a two-party
/// triple batch's leaky-AND message: 16 bytes for each of 3 x 2^20 leaky triples, 50,331,664 bytes
/// sealed (measured, `PQTLSN_NET_TRACE`, 2026-12-12). A message that grows with the session
/// (the authenticated engine's garbled rows of a stage: 32 bytes an AND gate, 456 MB for the
/// response check of 253 records) goes in frames of [`CHUNK`] ([`Net::send_chunked`]); the
/// asymmetric engine's tables go in chunks of their own. A peer's frame past this ends the link.
pub const MAX_TCP_FRAME: usize = 64 << 20;

/// The frame size of a message sent in pieces ([`Net::send_chunked`]).
pub const CHUNK: usize = 4 << 20;

/// Bytes of received frames a TCP link holds for its party before its reader thread stops reading
/// the socket: then the peer's sends wait in its own kernel buffer (TCP flow control) until this
/// party receives, so an admitted peer cannot park more than this much of this party's memory per
/// link ahead of the protocol. A frame is always taken into an empty backlog, so every frame
/// arrives. At least the largest exchange both parties send before either receives (the
/// leaky-AND messages, 50.3 MB each way): such a flight must never wait on the bound in both
/// directions at once. (A two-party session's own backlog peaked at 40 MB, both engines,
/// 2026-12-09.)
pub const LINK_BACKLOG: usize = 64 << 20;

/// The most a peer can make its party hold on one link beyond what the protocol itself holds:
/// the backlog full (at most [`LINK_BACKLOG`], or one frame of up to [`MAX_TCP_FRAME`] taken into
/// an empty one), and one frame of the largest size in the party's hands (opened in place) where
/// the protocol expected a short one, before the party refuses it.
/// [`crate::daemon::session_memory`] books it per link.
pub const LINK_HOLD: usize = (if LINK_BACKLOG > MAX_TCP_FRAME { LINK_BACKLOG } else { MAX_TCP_FRAME }) + MAX_TCP_FRAME;

/// What a TCP link's reader thread has delivered and its party not yet received.
pub(crate) struct Backlog {
    cap: usize,
    queued: Mutex<usize>,
    room: Condvar,
}

impl Backlog {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self { cap, queued: Mutex::new(0), room: Condvar::new() })
    }

    /// Wait until `len` more bytes fit (or the backlog is empty), then count them. `false` when
    /// the party's end is gone (nothing will ever make room).
    fn reserve(self: &Arc<Self>, len: usize) -> bool {
        let Ok(mut q) = self.queued.lock() else { return false };
        while *q > 0 && *q + len > self.cap {
            if Arc::strong_count(self) == 1 {
                return false;
            }
            q = match self.room.wait_timeout(q, std::time::Duration::from_millis(200)) {
                Ok((g, _)) => g,
                Err(_) => return false,
            };
        }
        *q += len;
        true
    }

    fn taken(&self, len: usize) {
        if let Ok(mut q) = self.queued.lock() {
            *q = q.saturating_sub(len);
        }
        self.room.notify_all();
    }
}

/// How long one TCP write may make no progress before the link counts as dead.
pub const TCP_WRITE_STALL: Duration = Duration::from_secs(120);

/// A TCP link's reader: whole frames, each taken only once the link's backlog has room for it.
fn read_frames(mut reader: impl Read, send: &Sender<Frame>, backlog: &Arc<Backlog>) {
    let mut head = [0u8; 12];
    while reader.read_exact(&mut head).is_ok() {
        let depth = u64::from_le_bytes(head[..8].try_into().unwrap());
        let len = u32::from_le_bytes(head[8..].try_into().unwrap()) as usize;
        if len > MAX_TCP_FRAME || !backlog.reserve(len) {
            break;
        }
        let mut data = vec![0u8; len];
        if reader.read_exact(&mut data).is_err() || send.send(Frame { depth, data }).is_err() {
            break;
        }
    }
}

/// Party `me`'s endpoint of an `n`-party mesh whose links are TCP connections: `links[p]` is the
/// connected stream to party `p` (`None` for `me`). Each process has its own counters, so they
/// report this party's own traffic and waiting. A reader thread per link stops when the peer
/// closes or aborts, which every later `recv` on that link reports as [`MpcError::PeerAborted`].
pub fn tcp_net(me: usize, links: Vec<Option<TcpStream>>) -> std::io::Result<(Net, Arc<Stats>)> {
    let n = links.len();
    assert!((2..=255).contains(&n) && me < n && links[me].is_none());
    let stats = Arc::new(Stats::default());
    let mut tx = Vec::with_capacity(n);
    let mut rx = Vec::with_capacity(n);
    for (p, link) in links.into_iter().enumerate() {
        let Some(stream) = link else {
            assert_eq!(p, me, "a link to every peer");
            tx.push(None);
            rx.push(None);
            continue;
        };
        stream.set_nodelay(true)?;
        // A peer that stops reading cannot hold a send, and with it the session, forever.
        stream.set_write_timeout(Some(TCP_WRITE_STALL))?;
        let reader = stream.try_clone()?;
        let (send, recv) = channel();
        let backlog = Backlog::new(LINK_BACKLOG);
        let held = backlog.clone();
        std::thread::Builder::new().name(format!("pqtlsn-link-{p}")).spawn(move || read_frames(reader, &send, &held))?;
        tx.push(Some(Tx::Tcp(stream)));
        rx.push(Some(Rx::Tcp(recv, backlog)));
    }
    let net = Net {
        me,
        n,
        tx,
        rx,
        sealed: (0..n).map(|_| None).collect(),
        clock: 0,
        stats: stats.clone(),
        abort: Arc::new(AtomicBool::new(false)),
        echo: vec![[0u8; 32]; n],
        deadline: None,
        moved: 0,
        idle: None,
    };
    Ok((net, stats))
}

/// Party `me`'s endpoint of an `n`-party mesh whose links are [`Link`]s: `links[p]` is the link to
/// party `p` (`None` for `me`). No thread is started: each `recv` decodes frames from its link
/// itself. Counters as in [`tcp_net`].
#[must_use]
pub fn link_net(me: usize, links: Vec<Option<Box<dyn Link>>>) -> (Net, Arc<Stats>) {
    let n = links.len();
    assert!((2..=255).contains(&n) && me < n && links[me].is_none());
    let stats = Arc::new(Stats::default());
    let (mut tx, mut rx) = (Vec::with_capacity(n), Vec::with_capacity(n));
    for (p, link) in links.into_iter().enumerate() {
        match link {
            None => {
                assert_eq!(p, me, "a link to every peer");
                tx.push(None);
                rx.push(None);
            }
            Some(l) => {
                let l: SharedLink = Arc::new(Mutex::new(l));
                tx.push(Some(Tx::Link(l.clone())));
                rx.push(Some(Rx::Link(l, Vec::new())));
            }
        }
    }
    let net = Net {
        me,
        n,
        tx,
        rx,
        sealed: (0..n).map(|_| None).collect(),
        clock: 0,
        stats: stats.clone(),
        abort: Arc::new(AtomicBool::new(false)),
        echo: vec![[0u8; 32]; n],
        deadline: None,
        moved: 0,
        idle: None,
    };
    (net, stats)
}

impl Drop for Net {
    fn drop(&mut self) {
        // Close TCP links so the peer's reader thread (and this one's) end, and host links so the
        // host's transport closes.
        for t in self.tx.iter_mut().flatten() {
            match t {
                Tx::Tcp(s) => {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
                Tx::Link(l) => lock_link(l).close(),
                Tx::Local(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer that sends faster than its party receives fills the link's backlog to its bound and
    /// no further: the reader stops reading, the rest waits on the peer's side of the socket, and
    /// everything still arrives, in order, as the party receives.
    #[test]
    fn a_links_backlog_is_bounded_and_drains_in_order() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mine, _) = l.accept().unwrap();
        let backlog = Backlog::new(1_000);
        let (send, recv) = channel();
        let held = backlog.clone();
        let reader = std::thread::spawn(move || read_frames(mine, &send, &held));
        // Ten frames of 400 bytes: all of them fit in the sockets' buffers, so only the backlog
        // can hold the reader back.
        for i in 0..10u8 {
            let mut f = 0u64.to_le_bytes().to_vec();
            f.extend(400u32.to_le_bytes());
            f.extend([i; 400]);
            peer.write_all(&f).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        let parked: Vec<Frame> = recv.try_iter().collect();
        assert_eq!(parked.len(), 2, "two frames (800 B) within the 1,000 B bound, the third waits");
        backlog.taken(800);
        let mut got: Vec<u8> = parked.iter().map(|f| f.data[0]).collect();
        while got.len() < 10 {
            let f = recv.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            backlog.taken(f.data.len());
            got.push(f.data[0]);
        }
        assert_eq!(got, (0..10).collect::<Vec<u8>>());
        drop(peer);
        reader.join().unwrap();
    }

    /// Item 3 (admission from measured peaks): a peer that sends as fast as it can to a party that
    /// does not receive gets no more of the party's memory than the link's backlog, the bound
    /// `crate::daemon::session_memory` books ([`LINK_HOLD`] counts it): with frames of the largest
    /// size the reader takes one into its empty backlog and then stops reading, and the rest waits
    /// on the peer's side. A frame header past [`MAX_TCP_FRAME`] ends the link before anything is
    /// allocated for it.
    #[test]
    fn a_peer_gets_no_more_of_a_link_than_its_backlog() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mine, _) = l.accept().unwrap();
        let backlog = Backlog::new(LINK_BACKLOG);
        let (send, recv) = channel();
        let held = backlog.clone();
        let reader = std::thread::spawn(move || read_frames(mine, &send, &held));
        let sent = Arc::new(AtomicU64::new(0));
        let writer = {
            let (mut peer, sent) = (peer.try_clone().unwrap(), sent.clone());
            std::thread::spawn(move || {
                peer.set_write_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
                let mut head = 0u64.to_le_bytes().to_vec();
                head.extend(u32::try_from(MAX_TCP_FRAME).unwrap().to_le_bytes());
                let body = vec![0x5a; MAX_TCP_FRAME];
                for _ in 0..4 {
                    if peer.write_all(&head).and_then(|()| peer.write_all(&body)).is_err() {
                        return;
                    }
                    sent.fetch_add(MAX_TCP_FRAME as u64, Ordering::SeqCst);
                }
            })
        };
        writer.join().unwrap();
        let queued = *backlog.queued.lock().unwrap();
        assert!(queued <= LINK_BACKLOG.max(MAX_TCP_FRAME), "the backlog holds {queued} bytes");
        assert!(sent.load(Ordering::SeqCst) < 3 * MAX_TCP_FRAME as u64, "the peer's writes were held back once the backlog was full");
        assert!(LINK_HOLD >= queued + MAX_TCP_FRAME);
        // The control: the party receives, and what waited arrives.
        let first = recv.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(first.data.len(), MAX_TCP_FRAME);
        backlog.taken(first.data.len());
        drop((first, recv));
        let _ = peer.shutdown(std::net::Shutdown::Both);
        reader.join().unwrap();
        // A header past the largest frame: the reader ends at the header.
        let mut peer = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mine, _) = l.accept().unwrap();
        let (send, recv) = channel();
        let held = Backlog::new(LINK_BACKLOG);
        let reader = std::thread::spawn(move || read_frames(mine, &send, &held));
        let mut head = 0u64.to_le_bytes().to_vec();
        head.extend(u32::try_from(MAX_TCP_FRAME + 1).unwrap().to_le_bytes());
        peer.write_all(&head).unwrap();
        reader.join().unwrap();
        assert!(recv.try_recv().is_err(), "nothing delivered");
    }

    /// A message longer than a frame crosses in frames of [`CHUNK`] with one depth, sealed, and the
    /// receiver takes exactly the length it expects: a sender that cuts it otherwise, or a message
    /// of another length, is refused as malformed. A single frame past [`MAX_TCP_FRAME`] ends the
    /// link, which is why a message that grows with the session goes chunked.
    #[test]
    fn a_long_message_crosses_in_chunks_of_the_length_the_receiver_expects() {
        let link = || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let client = std::thread::spawn(move || TcpStream::connect(addr).unwrap());
            let (server, _) = listener.accept().unwrap();
            let (a, sa) = tcp_net(0, vec![None, Some(client.join().unwrap())]).unwrap();
            let (b, _) = tcp_net(1, vec![Some(server), None]).unwrap();
            (a, sa, b)
        };
        let (mut a, sa, mut b) = link();
        let msg: Vec<u8> = (0..2 * CHUNK + 5).map(|i| i as u8).collect();
        let before = sa.snapshot();
        a.send_chunked(1, &msg).unwrap();
        a.send_chunked(1, &[]).unwrap();
        let t = sa.snapshot().since(&before);
        assert_eq!((t.messages, t.rounds), (4, 1), "three frames and an empty one, one flight");
        assert_eq!(b.recv_chunked(0, msg.len()).unwrap(), msg);
        assert_eq!(b.recv_chunked(0, 0).unwrap(), Vec::<u8>::new());
        // The receiver expects one byte more than was sent: the last frame is the wrong size.
        a.send_chunked(1, &msg).unwrap();
        assert_eq!(b.recv_chunked(0, msg.len() + 1).err(), Some(MpcError::Malformed("a chunked message's frame")));
        // One frame past the largest a link carries: the peer's reader ends the link (the sender's
        // write then waits on a socket nobody reads, until the far end is gone).
        let (mut a, _, mut b) = link();
        let sender = std::thread::spawn(move || {
            let _ = a.send(1, vec![1; MAX_TCP_FRAME + 1]);
        });
        assert_eq!(b.recv(0), Err(MpcError::PeerAborted));
        drop(b);
        sender.join().unwrap();
    }

    /// The trace of `PQTLSN_NET_TRACE`: a line per frame sent and received (direction, peer,
    /// depth, bytes, microseconds blocked) and per phase mark, in the order they happened, and the
    /// counters beside it: bytes received, and time inside sends and receives.
    #[test]
    fn the_trace_has_a_line_per_frame_and_mark() {
        let path = std::env::temp_dir().join(format!("pqtlsn-net-trace-{}-{:x}", std::process::id(), Prg::from_os().below(u64::MAX)));
        let stats = Arc::new(Stats { trace: Trace::open(&path), ..Stats::default() });
        let mut nets = mesh_counted_by(2, &stats);
        let mut b = nets.pop().unwrap();
        let mut a = nets.pop().unwrap();
        stats.mark("one");
        a.send(1, vec![7; 300]).unwrap();
        let waiter = std::thread::spawn(move || {
            assert_eq!(b.recv(0).unwrap().len(), 300);
            // Waits for the answer's request: about 60 ms.
            assert_eq!(b.recv(0).unwrap(), vec![1]);
            b.send(0, vec![2, 2]).unwrap();
        });
        std::thread::sleep(Duration::from_millis(60));
        stats.mark("two");
        a.send(1, vec![1]).unwrap();
        assert_eq!(a.recv(1).unwrap(), vec![2, 2]);
        waiter.join().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let lines: Vec<Vec<&str>> = text.lines().map(|l| l.split(' ').collect()).collect();
        let times: Vec<u128> = lines.iter().map(|l| l[0].parse().unwrap()).collect();
        assert!(times.windows(2).all(|w| w[0] <= w[1]) && times[0] > 1_600_000_000_000_000, "unix microseconds, in order: {text}");
        let shape: Vec<String> = lines.iter().map(|l| l[1..l.len().min(5)].join(" ")).collect();
        // A send and its receive are traced by two threads, in either order: each mark's frames as a set.
        let frames = |r: std::ops::Range<usize>| {
            let mut v = shape[r].to_vec();
            v.sort();
            v
        };
        assert_eq!((shape[0].as_str(), shape[3].as_str(), shape.len()), ("P one", "P two", 8), "{text}");
        assert_eq!(frames(1..3), ["R 0 1 300", "S 1 1 300"], "{text}");
        assert_eq!(frames(4..8), ["R 0 1 1", "R 1 2 2", "S 0 2 2", "S 1 1 1"], "{text}");
        // The second receive of party 1 waited for the send that came 60 ms later.
        let second = shape.iter().position(|s| s == "R 0 1 1").unwrap();
        let waited: u64 = lines[second][5].parse().unwrap();
        assert!((40_000..5_000_000).contains(&waited), "{text}");
        let t = stats.snapshot();
        assert_eq!((t.bytes, t.received, t.messages), (303, 303, 3));
        assert!(t.wait_ns >= 40_000_000 && t.send_ns < t.wait_ns, "{t:?}");
    }

    #[test]
    fn depth_counts_flights_not_messages() {
        let (mut nets, stats) = local_mesh(3);
        let (a, rest) = nets.split_at_mut(1);
        let (b, c) = rest.split_at_mut(1);
        let (a, b, c) = (&mut a[0], &mut b[0], &mut c[0]);
        a.send(1, vec![1]).unwrap();
        a.send(2, vec![2, 2]).unwrap(); // same flight
        assert_eq!(b.recv(0).unwrap(), vec![1]);
        b.send(2, vec![3]).unwrap(); // depends on a's message: depth 2
        assert_eq!(c.recv(0).unwrap(), vec![2, 2]);
        assert_eq!(c.recv(1).unwrap(), vec![3]);
        c.send(0, vec![4]).unwrap(); // depth 3
        assert_eq!(a.recv(2).unwrap(), vec![4]);
        let t = stats.snapshot();
        assert_eq!((t.bytes, t.messages, t.rounds), (5, 4, 3));
    }

    /// Two processes' worth of endpoints over loopback TCP: depth, sealing and abort behave as in
    /// process, and each side counts only its own traffic.
    #[test]
    fn tcp_links_carry_frames_depth_and_sealing() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || TcpStream::connect(addr).unwrap());
        let (server, _) = listener.accept().unwrap();
        let client = client.join().unwrap();
        let (mut a, sa) = tcp_net(0, vec![None, Some(client)]).unwrap();
        let (mut b, sb) = tcp_net(1, vec![Some(server), None]).unwrap();
        let mut prg = Prg::new(&[3u8; 32], 0);
        let ids: Vec<mldsa::SigningKey> = (0..2).map(|_| mldsa::SigningKey::generate(&mut prg)).collect();
        let roster: Vec<Vec<u8>> = ids.iter().map(mldsa::SigningKey::public_key).collect();
        std::thread::scope(|s| {
            let r = &roster;
            let (ia, ib) = (&ids[0], &ids[1]);
            let ha = s.spawn(|| a.secure_links(ia, r, b"sid", &mut Prg::from_os()));
            let hb = s.spawn(|| b.secure_links(ib, r, b"sid", &mut Prg::from_os()));
            ha.join().unwrap().unwrap();
            hb.join().unwrap().unwrap();
        });
        let (a0, b0) = (sa.snapshot(), sb.snapshot());
        a.send(1, vec![7; 600_000]).unwrap();
        assert_eq!(b.recv(0).unwrap(), vec![7; 600_000]);
        b.send(0, b"ok".to_vec()).unwrap();
        assert_eq!(a.recv(1).unwrap(), b"ok");
        let (da, db) = (sa.snapshot().since(&a0), sb.snapshot().since(&b0));
        assert_eq!((da.bytes, db.bytes), (600_000 + 16, 2 + 16));
        assert_eq!(db.rounds, 2);
        drop(a);
        assert_eq!(b.recv(0), Err(MpcError::PeerAborted), "a closed peer is an abort");
    }

    /// A [`Link`] over a TCP socket, chunking what it sends into `chunk`-byte writes, as a test
    /// stands in for a host's transport.
    pub(crate) struct SocketLink(pub TcpStream, pub usize);

    impl Link for SocketLink {
        fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
            bytes.chunks(self.1).try_for_each(|c| self.0.write_all(c))
        }
        fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<usize> {
            self.0.set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
            self.0.read(buf)
        }
        fn close(&mut self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }
    }

    /// One endpoint on a [`Link`] (decoding frames inside `recv`, in 7-byte pieces), the other on a
    /// TCP socket with its reader thread: the bytes between them are a TCP link's, so sealing,
    /// depth, counts and a close behave exactly as in [`tcp_links_carry_frames_depth_and_sealing`].
    #[test]
    fn a_host_link_speaks_the_tcp_link_bytes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || TcpStream::connect(addr).unwrap());
        let (server, _) = listener.accept().unwrap();
        let client = client.join().unwrap();
        let (mut a, sa) = tcp_net(0, vec![None, Some(client)]).unwrap();
        let (mut b, sb) = link_net(1, vec![Some(Box::new(SocketLink(server, 7))), None]);
        let mut prg = Prg::new(&[3u8; 32], 0);
        let ids: Vec<mldsa::SigningKey> = (0..2).map(|_| mldsa::SigningKey::generate(&mut prg)).collect();
        let roster: Vec<Vec<u8>> = ids.iter().map(mldsa::SigningKey::public_key).collect();
        std::thread::scope(|s| {
            let r = &roster;
            let (ia, ib) = (&ids[0], &ids[1]);
            let ha = s.spawn(|| a.secure_links(ia, r, b"sid", &mut Prg::from_os()));
            let hb = s.spawn(|| b.secure_links(ib, r, b"sid", &mut Prg::from_os()));
            ha.join().unwrap().unwrap();
            hb.join().unwrap().unwrap();
        });
        let (a0, b0) = (sa.snapshot(), sb.snapshot());
        a.send(1, vec![7; 600_000]).unwrap();
        a.send(1, vec![]).unwrap();
        assert_eq!(b.recv(0).unwrap(), vec![7; 600_000]);
        assert_eq!(b.recv(0).unwrap(), Vec::<u8>::new());
        b.send(0, vec![9; 70_000]).unwrap();
        assert_eq!(a.recv(1).unwrap(), vec![9; 70_000]);
        let (da, db) = (sa.snapshot().since(&a0), sb.snapshot().since(&b0));
        assert_eq!((da.bytes, db.bytes), (600_000 + 16 + 16, 70_000 + 16));
        assert_eq!(db.rounds, 2);
        drop(a);
        assert_eq!(b.recv(0), Err(MpcError::PeerAborted), "a closed peer is an abort");
    }

    #[test]
    fn sealed_links_authenticate_and_encrypt() {
        let (mut nets, stats) = local_mesh(3);
        let mut prg = Prg::new(&[1u8; 32], 0);
        let ids: Vec<mldsa::SigningKey> = (0..3).map(|_| mldsa::SigningKey::generate(&mut prg)).collect();
        let roster: Vec<Vec<u8>> = ids.iter().map(mldsa::SigningKey::public_key).collect();
        std::thread::scope(|s| {
            for (net, id) in nets.iter_mut().zip(&ids) {
                let roster = &roster;
                s.spawn(move || {
                    let mut prg = Prg::from_os();
                    net.secure_links(id, roster, b"sid", &mut prg).unwrap();
                });
            }
        });
        let before = stats.snapshot();
        nets[0].send(2, b"hello seat".to_vec()).unwrap();
        assert_eq!(nets[2].recv(0).unwrap(), b"hello seat");
        assert_eq!(stats.snapshot().since(&before).bytes, 10 + 16);
        // A frame from the wrong position in the stream does not open.
        nets[0].send(1, b"one".to_vec()).unwrap();
        nets[0].send(1, b"two".to_vec()).unwrap();
        nets[1].sealed[0].as_mut().unwrap().recv_ctr = 1;
        assert_eq!(nets[1].recv(0), Err(MpcError::Cheat { check: Check::Channel, peer: Some(0) }));
    }

    #[test]
    fn a_forged_identity_is_refused() {
        let (mut nets, _) = local_mesh(2);
        let mut prg = Prg::new(&[2u8; 32], 0);
        let ids: Vec<mldsa::SigningKey> = (0..3).map(|_| mldsa::SigningKey::generate(&mut prg)).collect();
        // Party 0 signs with a key that is not the one in the roster.
        let roster = vec![ids[2].public_key(), ids[1].public_key()];
        let results: Vec<Result<()>> = std::thread::scope(|s| {
            let hs: Vec<_> = nets
                .iter_mut()
                .zip(&ids)
                .map(|(net, id)| {
                    let roster = &roster;
                    s.spawn(move || {
                        let mut prg = Prg::from_os();
                        let r = net.secure_links(id, roster, b"sid", &mut prg);
                        if r.is_err() {
                            net.abort();
                        }
                        r
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(results[1], Err(MpcError::Cheat { check: Check::Channel, peer: Some(0) }));
        assert!(results[0].is_err());
    }

    /// A receive past its deadline fails and aborts the session, so the silent peer is not waited
    /// on forever; without a deadline the same receive would block.
    #[test]
    fn a_stalled_peer_misses_the_deadline() {
        let (mut nets, _) = local_mesh(2);
        let mut b = nets.pop().unwrap();
        let mut a = nets.pop().unwrap();
        a.set_deadline(Some(Instant::now() + Duration::from_millis(150)));
        let t = Instant::now();
        assert_eq!(a.recv(1), Err(MpcError::Protocol("a peer missed the phase deadline")));
        assert!(t.elapsed() < Duration::from_secs(2));
        // The session is aborted for the other side too.
        assert_eq!(b.send(0, vec![1]), Err(MpcError::PeerAborted));
    }

    /// The size-based phase deadline: a peer that keeps sending is not cut at the floor (the
    /// deadline moves one second per `min_rate` bytes), and once it stops the receive fails at
    /// the floor plus the credit the moved bytes earned, and aborts the session.
    #[test]
    fn a_phase_deadline_moves_with_the_bytes_and_still_cuts_a_stall() {
        let (mut nets, _) = local_mesh(2);
        let mut b = nets.pop().unwrap();
        let mut a = nets.pop().unwrap();
        let floor = Duration::from_millis(300);
        // 10 kB earn a second: each 2 kB message 200 ms.
        let t = Instant::now();
        a.set_phase_deadline(t + floor, 10_000);
        let sender = std::thread::spawn(move || {
            // Ten messages 100 ms apart: one second, more than three floors.
            for _ in 0..10 {
                std::thread::sleep(Duration::from_millis(100));
                b.send(0, vec![7; 2000]).unwrap();
            }
            b
        });
        for _ in 0..10 {
            assert_eq!(a.recv(1).unwrap().len(), 2000);
        }
        assert!(t.elapsed() > floor * 3, "the sends outlasted the floor: {:?}", t.elapsed());
        let b = sender.join().unwrap();
        // 20 kB moved: the deadline is the floor plus 2 s after the phase began; then it cuts.
        assert_eq!(a.recv(1), Err(MpcError::Protocol("a peer missed the phase deadline")));
        let cut = t.elapsed();
        assert!(cut >= floor + Duration::from_secs(2) && cut < floor + Duration::from_secs(4), "cut at {cut:?}");
        drop(b);
        // A flat deadline at the same floor would have cut the same peer during its sends.
        let (mut nets, _) = local_mesh(2);
        let mut b = nets.pop().unwrap();
        let mut a = nets.pop().unwrap();
        a.set_deadline(Some(Instant::now() + floor));
        let sender = std::thread::spawn(move || {
            for _ in 0..10 {
                std::thread::sleep(Duration::from_millis(100));
                if b.send(0, vec![7; 2000]).is_err() {
                    return;
                }
            }
        });
        let got = (0..10).take_while(|_| a.recv(1).is_ok()).count();
        assert!(got < 10, "a flat deadline let all ten through");
        sender.join().unwrap();
    }

    /// Review K8: under an idle limit a receive that waits that long fails and aborts, and one
    /// answered in time does not.
    #[test]
    fn a_silent_peer_misses_the_idle_limit() {
        let (mut nets, _) = local_mesh(2);
        let mut b = nets.pop().unwrap();
        let mut a = nets.pop().unwrap();
        a.set_idle(Some(Duration::from_millis(400)));
        b.send(0, vec![7]).unwrap();
        assert_eq!(a.recv(1).unwrap(), vec![7]);
        let t = Instant::now();
        assert_eq!(a.recv(1), Err(MpcError::Protocol("a peer was silent past the idle limit")));
        assert!(t.elapsed() >= Duration::from_millis(400) && t.elapsed() < Duration::from_secs(3));
        assert_eq!(b.send(0, vec![1]), Err(MpcError::PeerAborted));
    }
}
