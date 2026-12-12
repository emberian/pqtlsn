//! The [`Link`] every message transport of this crate hands out: two byte queues shared between
//! the protocol's thread and the transport's driver thread.
//!
//! The protocol writes into `out` (blocking once [`Buffers::outbound`] bytes are queued:
//! backpressure from the transport) and reads from `inb`. The driver cuts `out` into transport
//! messages of its own size and appends whatever arrives to `inb`, so message boundaries carry no
//! meaning, as on TCP. What a full `inb` does is the pipe's [`Buffers::hold`]: a prover's endpoint
//! cuts off a peer that sends more than [`Buffers::inbound`] bytes the protocol has not read (the
//! protocol never lets that much accumulate, so only a flood does, and a protocol that stops
//! reading while it sends needs the room); a relay's holds the peer instead: its driver takes no
//! more from the transport than there is room for, so the transport's flow control stops the
//! sender, and nothing beyond these small buffers is held for it.

use crate::admission::Permit;
use pqtlsn_mpc::net::Link;
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How much one link holds in memory, at each layer, and what a full inbound buffer does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Buffers {
    /// Received bytes the pipe holds unread.
    pub inbound: usize,
    /// Bytes the protocol may queue for sending before `send` blocks.
    pub outbound: usize,
    /// A full inbound buffer holds the peer (the driver stops reading the transport) rather than
    /// cutting it off.
    pub hold: bool,
    /// WebTransport: QUIC's receive window per stream and per connection, and its send window
    /// (bytes sent and not yet acknowledged, plus those queued behind them).
    pub stream_window: u32,
    pub conn_window: u32,
    pub send_window: u64,
    /// wss: bytes the WebSocket layer may hold unsent before the I/O thread takes no more.
    pub ws_backlog: usize,
}

impl Buffers {
    /// A prover's endpoint: room for whole protocol flights, a flooding peer cut off.
    pub const PROVER: Self = Self {
        inbound: 64 << 20,
        outbound: 4 << 20,
        hold: false,
        stream_window: 16 << 20,
        conn_window: 24 << 20,
        send_window: 16 << 20,
        ws_backlog: 1 << 20,
    };
    /// A relay's endpoint (`crate::relay`): it only passes bytes on, so it holds little and holds
    /// the sender. A QUIC window of 2 MiB still moves 12 MB/s over a 170 ms path.
    pub const RELAY: Self = Self {
        inbound: 256 << 10,
        outbound: 256 << 10,
        hold: true,
        stream_window: 2 << 20,
        conn_window: 2 << 20,
        send_window: 2 << 20,
        ws_backlog: 256 << 10,
    };

    /// The most one link of these buffers holds in this process: both pipe queues, QUIC's
    /// receive and send windows (WebTransport; a wss link holds less: `ws_backlog` and one
    /// message each way).
    #[must_use]
    pub const fn held_at_most(&self) -> u64 {
        self.inbound as u64 + self.outbound as u64 + self.conn_window as u64 + self.send_window
    }
}

/// A holding pipe wakes its driver when a receive leaves at least this much room where there
/// was less (the most a wss message or a WebTransport read adds at once).
const WAKE_ROOM: usize = 64 * 1024;

/// Bytes the protocol may queue for sending before `send` blocks, at a prover's endpoint.
pub const OUT_CAP: usize = Buffers::PROVER.outbound;
/// Unread received bytes after which a prover's endpoint cuts the peer off.
pub const IN_CAP: usize = Buffers::PROVER.inbound;

#[derive(Default)]
struct State {
    out: VecDeque<u8>,
    inb: VecDeque<u8>,
    /// The protocol closed its end.
    local_closed: bool,
    /// The transport ended (peer closed, failed, timed out, or cut off).
    remote_closed: bool,
}

/// The shared half of one link.
pub struct Pipe {
    m: Mutex<State>,
    buffers: Buffers,
    cv: Condvar,
    /// Wakes the driver when there is something for it to do.
    wake: Box<dyn Fn() + Send + Sync>,
}

impl Pipe {
    pub fn new(wake: Box<dyn Fn() + Send + Sync>, buffers: Buffers) -> Arc<Self> {
        Arc::new(Self { m: Mutex::new(State::default()), buffers, cv: Condvar::new(), wake })
    }

    /// Driver: how many received bytes to take from the transport now: the room left under a
    /// holding pipe, everything under one that cuts a flood off ([`Pipe::push_in`] judges it).
    pub fn in_room(&self) -> usize {
        if self.buffers.hold {
            self.buffers.inbound.saturating_sub(self.lock().inb.len())
        } else {
            usize::MAX
        }
    }

    /// The pipe's buffers.
    pub fn buffers(&self) -> Buffers {
        self.buffers
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Driver: up to `max` queued outgoing bytes, without removing them.
    pub fn peek_out(&self, max: usize) -> Vec<u8> {
        let g = self.lock();
        let (a, b) = g.out.as_slices();
        let a = &a[..a.len().min(max)];
        let b = &b[..b.len().min(max - a.len())];
        [a, b].concat()
    }

    /// Driver: whether there are outgoing bytes.
    pub fn has_out(&self) -> bool {
        !self.lock().out.is_empty()
    }

    /// Driver: `n` outgoing bytes were taken by the transport.
    pub fn consume_out(&self, n: usize) {
        let mut g = self.lock();
        let n = n.min(g.out.len());
        g.out.drain(..n);
        drop(g);
        self.cv.notify_all();
    }

    /// Driver: bytes arrived. `false`: the unread total passed [`Buffers::inbound`]; the caller
    /// ends the transport (and this pipe is marked closed). A holding pipe's driver never passes
    /// it: it takes at most [`Pipe::in_room`].
    pub fn push_in(&self, b: &[u8]) -> bool {
        let mut g = self.lock();
        if g.inb.len() + b.len() > self.buffers.inbound {
            g.remote_closed = true;
            drop(g);
            self.cv.notify_all();
            return false;
        }
        g.inb.extend(b);
        drop(g);
        self.cv.notify_all();
        true
    }

    /// Driver: the transport ended.
    pub fn set_remote_closed(&self) {
        self.lock().remote_closed = true;
        self.cv.notify_all();
    }

    /// Driver: the protocol closed its end and every queued byte has been taken.
    pub fn local_done(&self) -> bool {
        let g = self.lock();
        g.local_closed && g.out.is_empty()
    }

    /// Driver: the protocol closed its end.
    pub fn local_closed(&self) -> bool {
        self.lock().local_closed
    }

    /// The transport has ended.
    pub fn remote_closed(&self) -> bool {
        self.lock().remote_closed
    }
}

/// The protocol's half: a [`Link`] holding its admission permit for as long as it lives.
pub struct PipeLink {
    pipe: Arc<Pipe>,
    permit: Option<Permit>,
}

impl PipeLink {
    pub fn new(pipe: Arc<Pipe>, permit: Option<Permit>) -> Self {
        Self { pipe, permit }
    }

    /// Queue `bytes` for sending, waiting at most until `until` for room: how many were queued
    /// (fewer than all only once `until` has passed). Usable from one thread while another
    /// receives ([`PipeLink::recv_some`]): a relay splices each direction on its own thread.
    pub fn send_some(&self, bytes: &[u8], until: Instant) -> io::Result<usize> {
        let p = &self.pipe;
        let mut sent = 0;
        let mut g = p.lock();
        while sent < bytes.len() {
            if g.remote_closed || g.local_closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let room = p.buffers.outbound.saturating_sub(g.out.len());
            if room == 0 {
                let now = Instant::now();
                if now >= until {
                    break;
                }
                g = p.cv.wait_timeout(g, until - now).unwrap_or_else(PoisonError::into_inner).0;
                continue;
            }
            let k = room.min(bytes.len() - sent);
            let was_empty = g.out.is_empty();
            g.out.extend(&bytes[sent..sent + k]);
            sent += k;
            if was_empty {
                drop(g);
                (p.wake)();
                g = p.lock();
            }
        }
        Ok(sent)
    }

    /// Receive what has arrived, waiting at most `timeout` ([`Link::recv`]), from a shared
    /// reference.
    pub fn recv_some(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let p = &self.pipe;
        let until = Instant::now() + timeout;
        let mut g = p.lock();
        loop {
            if !g.inb.is_empty() {
                // Copied as at most two slices of the ring, then dropped from it.
                let n = buf.len().min(g.inb.len());
                let (a, b) = g.inb.as_slices();
                let k = a.len().min(n);
                buf[..k].copy_from_slice(&a[..k]);
                buf[k..n].copy_from_slice(&b[..n - k]);
                let was_full = p.buffers.hold && g.inb.len() + WAKE_ROOM >= p.buffers.inbound;
                g.inb.drain(..n);
                drop(g);
                // A holding pipe's driver stopped reading the transport when this filled: room
                // again, so it reads on.
                if was_full {
                    (p.wake)();
                }
                return Ok(n);
            }
            if g.remote_closed || buf.is_empty() {
                return Ok(0);
            }
            let now = Instant::now();
            if now >= until {
                return Err(io::ErrorKind::TimedOut.into());
            }
            g = p.cv.wait_timeout(g, until - now).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Close the sending side ([`Link::close`]), from a shared reference: what is queued is still
    /// delivered, then the transport ends its stream.
    pub fn close_shared(&self) {
        let mut g = self.pipe.lock();
        if !g.local_closed {
            g.local_closed = true;
            drop(g);
            self.pipe.cv.notify_all();
            (self.pipe.wake)();
        }
    }

    /// End the link at once: queued bytes are dropped and both directions end.
    pub fn abort(&self) {
        let mut g = self.pipe.lock();
        g.out.clear();
        g.inb.clear();
        g.local_closed = true;
        g.remote_closed = true;
        drop(g);
        self.pipe.cv.notify_all();
        (self.pipe.wake)();
    }

    /// The transport has ended (the peer closed, failed or was cut off).
    #[must_use]
    pub fn remote_closed(&self) -> bool {
        self.pipe.remote_closed()
    }

    /// The link's admission permit, if it holds one.
    #[must_use]
    pub fn permit(&self) -> Option<&Permit> {
        self.permit.as_ref()
    }
}

impl Link for PipeLink {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        // No deadline: the transport's own deadlines end a link that stops taking bytes.
        let far = Instant::now() + Duration::from_secs(365 * 86_400);
        self.send_some(bytes, far).map(|_| ())
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.recv_some(buf, timeout)
    }

    fn close(&mut self) {
        self.close_shared();
    }
}

impl Drop for PipeLink {
    fn drop(&mut self) {
        self.close();
    }
}
