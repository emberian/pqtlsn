//! The [`Link`] every message transport of this crate hands out: two byte queues shared between
//! the protocol's thread and the transport's driver thread.
//!
//! The protocol writes into `out` (blocking once [`OUT_CAP`] bytes are queued: backpressure from
//! the transport) and reads from `inb`. The driver cuts `out` into transport messages of its own
//! size and appends whatever arrives to `inb`, so message boundaries carry no meaning, as on TCP.
//! A peer that sends more than [`IN_CAP`] bytes the protocol has not read is cut off: the
//! protocol never lets that much accumulate, so only a flood does.

use crate::admission::Permit;
use pqtlsn_mpc::net::Link;
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Bytes the protocol may queue for sending before `send` blocks.
pub const OUT_CAP: usize = 4 << 20;
/// Unread received bytes after which the peer is cut off.
pub const IN_CAP: usize = 64 << 20;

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
    cv: Condvar,
    /// Wakes the driver when there is something for it to do.
    wake: Box<dyn Fn() + Send + Sync>,
}

impl Pipe {
    pub fn new(wake: Box<dyn Fn() + Send + Sync>) -> Arc<Self> {
        Arc::new(Self { m: Mutex::new(State::default()), cv: Condvar::new(), wake })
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

    /// Driver: bytes arrived. `false`: the unread total passed [`IN_CAP`]; the caller ends the
    /// transport (and this pipe is marked closed).
    pub fn push_in(&self, b: &[u8]) -> bool {
        let mut g = self.lock();
        if g.inb.len() + b.len() > IN_CAP {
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
    _permit: Option<Permit>,
}

impl PipeLink {
    pub fn new(pipe: Arc<Pipe>, permit: Option<Permit>) -> Self {
        Self { pipe, _permit: permit }
    }
}

impl Link for PipeLink {
    fn send(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        let p = &self.pipe;
        let mut g = p.lock();
        while !bytes.is_empty() {
            if g.remote_closed || g.local_closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let room = OUT_CAP.saturating_sub(g.out.len());
            if room == 0 {
                g = p.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            let k = room.min(bytes.len());
            let was_empty = g.out.is_empty();
            g.out.extend(&bytes[..k]);
            bytes = &bytes[k..];
            if was_empty {
                drop(g);
                (p.wake)();
                g = p.lock();
            }
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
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
                g.inb.drain(..n);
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

    fn close(&mut self) {
        let mut g = self.pipe.lock();
        if !g.local_closed {
            g.local_closed = true;
            drop(g);
            self.pipe.cv.notify_all();
            (self.pipe.wake)();
        }
    }
}

impl Drop for PipeLink {
    fn drop(&mut self) {
        self.close();
    }
}
