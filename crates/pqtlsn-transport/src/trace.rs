//! A session's traffic as one side saw it, for measuring a transport without the protocol's
//! computation: the sequence of "sent n bytes" and "waited for n bytes" in order.
//!
//! [`Recording`] wraps the link a real session runs on and logs exactly that (consecutive events of
//! one kind merged). [`replay`] plays one side's trace over another link: it sends what was sent,
//! and before each later send it waits for every byte the real session had received by then. Both
//! sides replaying their own traces therefore move the session's bytes, in the session's
//! dependency order (its rounds), with no computation between them. The browser's replayer is
//! `tests/browser/replay.js`; the text form is one event per line, `S <n>` or `R <n>`.

use pqtlsn_mpc::net::Link;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Sent(usize),
    Received(usize),
}

/// One side's events, merged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace(pub Vec<Event>);

impl Trace {
    fn push(&mut self, e: Event) {
        match (self.0.last_mut(), e) {
            (Some(Event::Sent(a)), Event::Sent(b)) | (Some(Event::Received(a)), Event::Received(b)) => *a += b,
            _ => self.0.push(e),
        }
    }

    #[must_use]
    pub fn to_text(&self) -> String {
        self.0
            .iter()
            .map(|e| match e {
                Event::Sent(n) => format!("S {n}\n"),
                Event::Received(n) => format!("R {n}\n"),
            })
            .collect()
    }

    #[must_use]
    pub fn from_text(s: &str) -> Option<Self> {
        let mut t = Self::default();
        for line in s.lines().filter(|l| !l.trim().is_empty()) {
            let (k, n) = line.split_once(' ')?;
            let n: usize = n.trim().parse().ok()?;
            t.push(match k {
                "S" => Event::Sent(n),
                "R" => Event::Received(n),
                _ => return None,
            });
        }
        Some(t)
    }

    /// (bytes sent, bytes received).
    #[must_use]
    pub fn totals(&self) -> (usize, usize) {
        self.0.iter().fold((0, 0), |(s, r), e| match e {
            Event::Sent(n) => (s + n, r),
            Event::Received(n) => (s, r + n),
        })
    }

    /// The trace seen from the other end: every send becomes a receive and vice versa.
    #[must_use]
    pub fn mirrored(&self) -> Self {
        Self(
            self.0
                .iter()
                .map(|e| match *e {
                    Event::Sent(n) => Event::Received(n),
                    Event::Received(n) => Event::Sent(n),
                })
                .collect(),
        )
    }
}

/// A [`Link`] that records its traffic into a shared [`Trace`].
pub struct Recording {
    inner: Box<dyn Link>,
    trace: Arc<Mutex<Trace>>,
}

impl Recording {
    pub fn new(inner: Box<dyn Link>) -> (Self, Arc<Mutex<Trace>>) {
        let trace = Arc::new(Mutex::new(Trace::default()));
        (Self { inner, trace: trace.clone() }, trace)
    }

    fn log(&self, e: Event) {
        self.trace.lock().unwrap_or_else(PoisonError::into_inner).push(e);
    }
}

impl Link for Recording {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.inner.send(bytes)?;
        self.log(Event::Sent(bytes.len()));
        Ok(())
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let n = self.inner.recv(buf, timeout)?;
        if n > 0 {
            self.log(Event::Received(n));
        }
        Ok(n)
    }
    fn close(&mut self) {
        self.inner.close();
    }
}

/// How a replay went: its wall time and its longest single wait for bytes.
#[derive(Clone, Debug)]
pub struct Replayed {
    pub wall: Duration,
    /// (index of the `Received` event, bytes, how long it waited).
    pub slowest: (usize, usize, Duration),
    /// Sends and waits that alternate: the flights this side took part in.
    pub flights: usize,
}

/// Play `trace` over `link`; `timeout` bounds each wait.
pub fn replay(link: &mut dyn Link, trace: &Trace, timeout: Duration) -> io::Result<Replayed> {
    let t0 = Instant::now();
    let mut buf = vec![0u8; 1 << 16];
    let mut out = Vec::new();
    let mut slowest = (0, 0, Duration::ZERO);
    for (i, e) in trace.0.iter().enumerate() {
        match *e {
            Event::Sent(n) => {
                out.resize(n, 0x5a);
                link.send(&out)?;
            }
            Event::Received(n) => {
                let w = Instant::now();
                let mut left = n;
                while left > 0 {
                    let k = link.recv(&mut buf[..left.min(1 << 16)], timeout)?;
                    if k == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("closed with {left} of event {i}'s {n} bytes to go")));
                    }
                    left -= k;
                }
                let d = w.elapsed();
                if d > slowest.2 {
                    slowest = (i, n, d);
                }
            }
        }
    }
    Ok(Replayed { wall: t0.elapsed(), slowest, flights: trace.0.len() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trips_and_merges() {
        let t = Trace::from_text("S 3\nS 4\nR 5\n\nS 1\n").unwrap();
        assert_eq!(t.0, vec![Event::Sent(7), Event::Received(5), Event::Sent(1)]);
        assert_eq!(Trace::from_text(&t.to_text()), Some(t.clone()));
        assert_eq!(t.totals(), (8, 5));
        assert_eq!(t.mirrored().totals(), (5, 8));
        assert_eq!(Trace::from_text("X 1"), None);
    }
}
