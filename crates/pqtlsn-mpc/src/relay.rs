//! A notary seat on the TCP path: it forwards the connection between the prover and the server
//! and keeps its own log of every byte in both directions ([`WireLog`]). What the prover relays
//! inside the protocol (hellos, server flight, response records) a relaying seat compares with
//! its log, and it checks that the request records it helped make are exactly what went to the
//! server after the client `Finished`, with nothing else ([`WireLog::check_relayed`],
//! [`WireLog::check_request`]).
//!
//! A TCP connection has one far end. However many seats forward it, they form a chain, and only
//! the last one, the seat holding the connection to the server ([`crate::session::Config::wire_seat`]),
//! sees what the server received; a seat upstream sees what it forwarded. So the physical binding
//! below rests on that one seat, and the signed message says which seat it is
//! ([`RequestBinding`]).
//!
//! # What changes in the security argument
//!
//! Without a relay a seat knows only what the prover shows it. Every byte from the server is then
//! authenticated cryptographically (the flight by `CertificateVerify` and `Finished`, the
//! response by the AEAD under `SATS_0`, which nobody holds until it is committed), and the request
//! is bound because only the computation holds the client key. A relay adds a second, physical
//! binding, under one assumption:
//!
//! **Unmediated view.** The seat's own TCP connection to the server is not controlled by the
//! prover: the seat resolves the name and routes the packets itself, and the prover is not on that
//! path (not the seat's ISP, resolver or upstream proxy). Under it, the records in a seat's log
//! are the records the server sent and received. Ticket to Hide (ePrint 2026/540) on proxy
//! designs: "they rely heavily on a direct network connection between the verifier and the
//! server. If the prover can intercept this network traffic, then P can break soundness." The
//! same requirement appears as panzk's "unmediated" view of each committee member.
//!
//! What it buys: the server received exactly the request records, not a prefix of them (without
//! it the prover holds the socket and can withhold the last records: [`RequestBinding::Prover`]),
//! and a request record the seat did not help make cannot reach the server unseen. A client key
//! held outside the computation binds what was asked only through this observation. In a quorum
//! with the key-update split ([`crate::keyupdate`]) every seat holds `CATS_1`, so the seat holding
//! the connection could seal and send another tail by itself while every seat upstream signs what
//! it forwarded (`tests/realistic.rs`, `the_wire_seat_of_a_quorum_can_replace_the_tail`): the split
//! is then allowed only with that seat named, which the signed message records.
//!
//! What a relaying seat can now do that it could not: drop, delay, reorder or inject TCP bytes on
//! the prover's connection, and see its timing. It holds no traffic key it did not hold before,
//! so injection is rejected by the server's AEAD (or, for the generation-one request records the
//! seats hold in a split, it is the seat writing the tail, which the split already trusts it with:
//! a quorum names it, and the two-party mode refuses the split). Every one of these is a denial of
//! service. The
//! server sees the seat's address instead of the prover's.
//!
//! The response's integrity does not rest on the relay: `SATS_0` is withheld until the response
//! is committed whatever the topology. Proxy-based TLS oracles without that withholding need the
//! AEAD to be key-committing (Proxying is Enough, ePrint 2024/733); here no record is ever opened
//! under a key that was not committed before the records existed.

use crate::error::{Check, MpcError, Result};
use crate::quorum::unframe_records;
use pqtlsn_tls::wire::{CONTENT_APPLICATION_DATA, CONTENT_HANDSHAKE};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// A direction of the relayed connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    /// Prover to server.
    Up,
    /// Server to prover.
    Down,
}

/// Who saw the request records reach the server: the request-binding byte of the signed message
/// ([`crate::quorum::signed_message`]), which each seat writes from its own configuration
/// ([`crate::session::Config::wire_seat`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum RequestBinding {
    /// The prover held the connection to the server. The request records are the only records
    /// that can exist under the client key (made by the computation, or after a key-update split
    /// by the two-party notary), and the server received a **prefix** of them, in order: the
    /// prover can withhold the rest, not reorder, alter or add. No proper prefix of a request in
    /// the grammar every seat checks ([`pqtlsn_tls::request`]) is a complete HTTP/1.1 request: the
    /// header section ends in its last bytes, or an exact `Content-Length` counts the body to its
    /// last byte. So a server that frames by RFC 9112 either received the whole request or
    /// answered an incomplete one (with nothing, or an error such as 400 or 408 after a timeout or
    /// a close); a response is the answer to the signed request unless it is such an answer.
    #[default]
    Prover,
    /// Seat `k` (party index, `1..=N`) held the connection to the server, logged it and checked
    /// that exactly these records went up after the client `Finished`, nothing more: the server
    /// received exactly these if that seat is honest and its view of the server unmediated. This
    /// rests on that one seat whatever the threshold. In a quorum with a key-update split it also
    /// held `CATS_1`, so the request after the split rests on it entirely.
    Seat(usize),
}

impl RequestBinding {
    /// The signed byte: 0, or the seat's party index.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Self::Prover => 0,
            Self::Seat(k) => u8::try_from(k).expect("at most 200 parties"),
        }
    }

    /// The inverse of [`Self::byte`] for a quorum of `seats`.
    #[must_use]
    pub fn from_byte(b: u8, seats: usize) -> Option<Self> {
        match usize::from(b) {
            0 => Some(Self::Prover),
            k if k <= seats => Some(Self::Seat(k)),
            _ => None,
        }
    }
}

#[derive(Default)]
struct State {
    up: Vec<u8>,
    down: Vec<u8>,
    up_closed: bool,
    down_closed: bool,
}

/// Every byte a relaying seat forwarded, in both directions.
#[derive(Default)]
pub struct WireLog {
    state: Mutex<State>,
    changed: Condvar,
    /// Protected records the server flight took, once checked: where the response begins.
    flight: Mutex<usize>,
    /// Records this seat forwards in place of others (`Fault::ForgeTail`: a corrupt seat holding
    /// the connection; the attack in the module documentation).
    substitute: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
}

/// How long a seat waits for its log to catch up with what the prover relays: the proxy logs a
/// byte before it forwards it, so the log is normally ahead.
pub const LOG_WAIT: Duration = Duration::from_secs(5);

/// Complete TLS records in `bytes`, as wire bytes.
fn split_records(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 5 <= bytes.len() {
        let len = usize::from(u16::from_be_bytes([bytes[at + 3], bytes[at + 4]]));
        if at + 5 + len > bytes.len() {
            break;
        }
        out.push(bytes[at..at + 5 + len].to_vec());
        at += 5 + len;
    }
    out
}

/// The handshake messages carried by the plaintext handshake records of `records`, reassembled.
fn plain_handshake_messages(records: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut buf = Vec::new();
    for r in records.iter().filter(|r| r[0] == CONTENT_HANDSHAKE) {
        buf.extend_from_slice(&r[5..]);
    }
    let mut out = Vec::new();
    let mut at = 0;
    while at + 4 <= buf.len() {
        let len = (usize::from(buf[at + 1]) << 16) | (usize::from(buf[at + 2]) << 8) | usize::from(buf[at + 3]);
        if at + 4 + len > buf.len() {
            break;
        }
        out.push(buf[at..at + 4 + len].to_vec());
        at += 4 + len;
    }
    out
}

/// The protected records of a direction, in order (change_cipher_spec and plaintext records
/// skipped).
fn protected(records: &[Vec<u8>]) -> Vec<Vec<u8>> {
    records.iter().filter(|r| r[0] == CONTENT_APPLICATION_DATA).cloned().collect()
}

fn mismatch() -> MpcError {
    MpcError::Cheat { check: Check::Broadcast, peer: Some(0) }
}

impl WireLog {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Append bytes seen in `dir`.
    pub fn push(&self, dir: Dir, bytes: &[u8]) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match dir {
            Dir::Up => s.up.extend_from_slice(bytes),
            Dir::Down => s.down.extend_from_slice(bytes),
        }
        self.changed.notify_all();
    }

    /// The direction ended.
    pub fn close(&self, dir: Dir) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match dir {
            Dir::Up => s.up_closed = true,
            Dir::Down => s.down_closed = true,
        }
        self.changed.notify_all();
    }

    /// The complete records of `dir`, waiting up to `wait` until `ready` holds of them or the
    /// direction is closed.
    fn records_when(&self, dir: Dir, wait: Duration, ready: impl Fn(&[Vec<u8>]) -> bool) -> Vec<Vec<u8>> {
        let deadline = Instant::now() + wait;
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let (bytes, closed) = match dir {
                Dir::Up => (&s.up, s.up_closed),
                Dir::Down => (&s.down, s.down_closed),
            };
            let recs = split_records(bytes);
            let now = Instant::now();
            if ready(&recs) || closed || now >= deadline {
                return recs;
            }
            s = self.changed.wait_timeout(s, deadline - now).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    /// Compare what the prover relayed under `tag` (the framing of [`crate::session`]'s `relay`)
    /// with this log. `"hellos"`: the first `ClientHello` up and the first `ServerHello` down.
    /// `"server-flight"`: the first protected records down. `"response"`: the protected records
    /// down that follow the flight. A compatibility `change_cipher_spec` record is not compared.
    /// Other tags are not on the wire.
    pub fn check_relayed(&self, tag: &[u8], relayed: &[u8]) -> Result<()> {
        match tag {
            b"hellos" => {
                if relayed.len() < 4 {
                    return Err(MpcError::Malformed("relayed hellos"));
                }
                let n = u32::from_be_bytes(relayed[..4].try_into().unwrap()) as usize;
                let (ch, sh) = relayed[4..].split_at(n.min(relayed.len() - 4));
                let up = plain_handshake_messages(&self.records_when(Dir::Up, LOG_WAIT, |r| !plain_handshake_messages(r).is_empty()));
                let down = plain_handshake_messages(&self.records_when(Dir::Down, LOG_WAIT, |r| !plain_handshake_messages(r).is_empty()));
                if up.first().map(Vec::as_slice) != Some(ch) || down.first().map(Vec::as_slice) != Some(sh) || down.len() != 1 {
                    return Err(mismatch());
                }
            }
            b"server-flight" | b"response" => {
                let want = protected(&unframe_records(relayed).ok_or(MpcError::Malformed("relayed records"))?);
                let mut flight = self.flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let skip = if tag == b"response" { *flight } else { 0 };
                let need = skip + want.len();
                let down = protected(&self.records_when(Dir::Down, LOG_WAIT, |r| protected(r).len() >= need));
                if down.len() < need || down[skip..need] != want[..] {
                    return Err(mismatch());
                }
                // The response is every record logged after the flight, not a prefix of them: a
                // prover may not drop records that had reached the relay. (The flight is followed
                // by the response, so it can only be a prefix.) A record that reaches the relay
                // after the prover committed and before this check also refuses: the prover
                // commits at `close_notify`, after which there is none, or after the server was
                // idle for `Timing::response_idle`.
                if tag == b"response" && down.len() != need {
                    return Err(mismatch());
                }
                if tag == b"server-flight" {
                    *flight = want.len();
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The protected records up after the client `Finished` are exactly `request`: nothing
    /// missing, nothing more. Waits for them up to [`LOG_WAIT`].
    pub fn check_request(&self, request: &[Vec<u8>]) -> Result<()> {
        // Protected record 0 up is the client Finished.
        let up = protected(&self.records_when(Dir::Up, LOG_WAIT, |r| protected(r).len() > request.len()));
        if up.len() != request.len() + 1 || up[1..] != request[..] {
            return Err(MpcError::Refused("the request records on the wire are not the ones the seats agreed"));
        }
        Ok(())
    }

    /// The records of `dir` logged so far.
    #[must_use]
    pub fn records(&self, dir: Dir) -> Vec<Vec<u8>> {
        self.records_when(dir, Duration::ZERO, |_| true)
    }

    /// Forward `forged` up in place of `honest`, record by record (a corrupt seat's relay).
    pub(crate) fn substitute(&self, honest: &[Vec<u8>], forged: &[Vec<u8>]) {
        let mut sub = self.substitute.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        sub.extend(honest.iter().cloned().zip(forged.iter().cloned()));
    }
}

/// Copy `from` to `to`, logging each read in `dir` before forwarding it. Up, whole records are
/// forwarded, so that a registered substitution applies to a record however TCP cut it.
fn pump(mut from: TcpStream, mut to: TcpStream, log: &WireLog, dir: Dir) {
    let mut buf = vec![0u8; 1 << 16];
    let mut pending = Vec::new();
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                log.push(dir, &buf[..n]);
                let out = match dir {
                    Dir::Down => buf[..n].to_vec(),
                    Dir::Up => {
                        pending.extend_from_slice(&buf[..n]);
                        let whole = split_records(&pending);
                        pending.drain(..whole.iter().map(Vec::len).sum::<usize>());
                        let sub = log.substitute.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        whole.into_iter().flat_map(|r| sub.iter().find(|(h, _)| *h == r).map_or(r, |(_, f)| f.clone())).collect()
                    }
                };
                if to.write_all(&out).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.write_all(&pending);
    log.close(dir);
    let _ = to.shutdown(Shutdown::Write);
}

/// One relayed connection: accept the prover on `listener`, connect to `upstream` (the seat's
/// own connection to the server), and forward both ways, logging. Returns the log and the
/// relay thread (it ends when both directions have closed).
pub fn spawn(listener: TcpListener, upstream: String) -> std::io::Result<(Arc<WireLog>, JoinHandle<()>)> {
    spawn_from(listener, upstream, None)
}

/// [`spawn`], accepting the prover's connection only from address `from` (a connection from any
/// other address is closed unread). The relay waits for that connection only while someone other
/// than the relay holds the log: a session that ends without connecting frees the thread.
pub fn spawn_from(listener: TcpListener, upstream: String, from: Option<IpAddr>) -> std::io::Result<(Arc<WireLog>, JoinHandle<()>)> {
    listener.set_nonblocking(true)?;
    let log = WireLog::new();
    let l = Arc::clone(&log);
    let h = std::thread::spawn(move || {
        let prover = loop {
            match listener.accept() {
                Ok((s, peer)) if from.is_none_or(|ip| ip == peer.ip()) => break s,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Arc::strong_count(&l) == 1 {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return,
            }
        };
        // An accepted socket inherits the listener's non-blocking mode on some systems.
        if prover.set_nonblocking(false).is_err() {
            return;
        }
        let Ok(server) = TcpStream::connect(&upstream) else { return };
        let (Ok(p2), Ok(s2)) = (prover.try_clone(), server.try_clone()) else { return };
        let up_log = Arc::clone(&l);
        let up = std::thread::spawn(move || pump(prover, server, &up_log, Dir::Up));
        pump(s2, p2, &l, Dir::Down);
        let _ = up.join();
    });
    Ok((log, h))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quorum::frame_records;
    use pqtlsn_tls::wire::CONTENT_CHANGE_CIPHER_SPEC;

    fn rec(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![ty, 3, 3];
        v.extend_from_slice(&(body.len() as u16).to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    /// A log built as a relay would see a handshake, flight, request and response; each check
    /// accepts the true relay and refuses a changed one.
    #[test]
    fn the_log_accepts_what_crossed_and_refuses_anything_else() {
        let log = WireLog::default();
        let ch = vec![1, 0, 0, 2, 0xaa, 0xbb];
        let sh = vec![2, 0, 0, 1, 0xcc];
        // ClientHello split over two records, as a client may send it.
        log.push(Dir::Up, &rec(CONTENT_HANDSHAKE, &ch[..3]));
        log.push(Dir::Up, &rec(CONTENT_HANDSHAKE, &ch[3..]));
        log.push(Dir::Down, &rec(CONTENT_HANDSHAKE, &sh));
        log.push(Dir::Down, &rec(CONTENT_CHANGE_CIPHER_SPEC, &[1]));
        let flight = [rec(23, b"ee+cert"), rec(23, b"cv+fin")];
        let response = vec![rec(23, b"r0"), rec(23, b"r1")];
        for r in flight.iter().chain(&response) {
            log.push(Dir::Down, r);
        }
        let request = vec![rec(23, b"head"), rec(23, b"ku"), rec(23, b"tail")];
        log.push(Dir::Up, &rec(CONTENT_CHANGE_CIPHER_SPEC, &[1]));
        log.push(Dir::Up, &rec(23, b"finished"));
        for r in &request {
            log.push(Dir::Up, r);
        }
        log.close(Dir::Up);
        log.close(Dir::Down);
        let mut hellos = (ch.len() as u32).to_be_bytes().to_vec();
        hellos.extend_from_slice(&ch);
        hellos.extend_from_slice(&sh);
        log.check_relayed(b"hellos", &hellos).unwrap();
        // The prover's flight includes the server's change_cipher_spec, as notarize reads it.
        let mut with_ccs = vec![rec(CONTENT_CHANGE_CIPHER_SPEC, &[1])];
        with_ccs.extend(flight.iter().cloned());
        log.check_relayed(b"server-flight", &frame_records(&with_ccs)).unwrap();
        log.check_relayed(b"response", &frame_records(&response)).unwrap();
        log.check_request(&request).unwrap();
        // A changed byte anywhere, a missing or an extra record: refused.
        let mut bad = hellos.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(log.check_relayed(b"hellos", &bad).is_err());
        assert!(log.check_relayed(b"response", &frame_records(&[response[1].clone()])).is_err());
        // A prefix of the logged response (its last record dropped): refused.
        assert!(log.check_relayed(b"response", &frame_records(&response[..1])).is_err());
        assert!(log.check_relayed(b"server-flight", &frame_records(&response)).is_err());
        assert!(log.check_request(&request[..2]).is_err());
        assert!(log.check_request(&[request.clone(), vec![rec(23, b"more")]].concat()).is_err());
        let mut other = request.clone();
        other[2] = rec(23, b"tAil");
        assert!(log.check_request(&other).is_err());
    }

    /// The proxy forwards both ways unchanged and logs what it forwarded.
    #[test]
    fn the_proxy_forwards_and_logs_both_directions() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = server.local_addr().unwrap().to_string();
        let s = std::thread::spawn(move || {
            let (mut c, _) = server.accept().unwrap();
            let mut got = vec![0u8; 5];
            c.read_exact(&mut got).unwrap();
            c.write_all(b"world!").unwrap();
            got
        });
        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = front.local_addr().unwrap();
        let (log, relay) = spawn(front, upstream).unwrap();
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"hello").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut back = Vec::new();
        c.read_to_end(&mut back).unwrap();
        assert_eq!(s.join().unwrap(), b"hello");
        assert_eq!(back, b"world!");
        relay.join().unwrap();
        let st = log.state.lock().unwrap();
        assert_eq!((st.up.as_slice(), st.down.as_slice()), (&b"hello"[..], &b"world!"[..]));
    }
}
