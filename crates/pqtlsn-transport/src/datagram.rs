//! What the WebTransport driver (`crate::wt`) sends and receives datagrams through: a UDP socket,
//! or anything a test or benchmark puts in front of one (`examples/transport_bench.rs`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Wakes a driver blocked in [`Datagrams::recv`].
pub type Wake = Arc<dyn Fn() + Send + Sync>;

/// A datagram endpoint the driver owns.
pub trait Datagrams: Send + 'static {
    /// The address datagrams arrive at (the host candidate's base).
    fn local_addr(&self) -> SocketAddr;
    fn send_to(&self, b: &[u8], to: SocketAddr);
    /// Wait at most `timeout` for a datagram into `buf`: `Ok(None)` on timeout or a wake.
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<(usize, SocketAddr)>>;
    /// A function that makes a blocked [`Datagrams::recv`] return.
    fn waker(&self) -> Wake;
}

/// Socket buffers for a full QUIC window in each direction (the OS may cap them lower; that only
/// costs throughput).
pub const SOCKET_BUFFER: usize = 8 << 20;

/// A UDP socket, woken by a one-byte datagram from a loopback socket it recognises by address
/// (sent only when no wake is already pending).
pub struct Udp {
    sock: UdpSocket,
    local: SocketAddr,
    waker_sock: Arc<UdpSocket>,
    waker_addr: SocketAddr,
    target: SocketAddr,
    pending: Arc<AtomicBool>,
}

impl Udp {
    pub fn new(sock: UdpSocket) -> io::Result<Self> {
        widen_buffers(&sock);
        // `recv` waits in poll(2); this only bounds a read after a readiness that vanished (a
        // datagram dropped for a bad checksum after poll reported it, see select(2) BUGS).
        #[cfg(unix)]
        sock.set_read_timeout(Some(Duration::from_millis(5)))?;
        let local = sock.local_addr()?;
        let (any, target_ip) = match local.ip() {
            IpAddr::V4(a) => (SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), if a.is_unspecified() { Ipv4Addr::LOCALHOST.into() } else { local.ip() }),
            IpAddr::V6(a) => (SocketAddr::from((Ipv6Addr::LOCALHOST, 0)), if a.is_unspecified() { Ipv6Addr::LOCALHOST.into() } else { local.ip() }),
        };
        let waker_sock = UdpSocket::bind(any)?;
        let waker_addr = waker_sock.local_addr()?;
        Ok(Self {
            sock,
            local,
            waker_sock: Arc::new(waker_sock),
            waker_addr,
            target: SocketAddr::new(target_ip, local.port()),
            pending: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        Self::new(UdpSocket::bind(addr)?)
    }
}

impl Datagrams for Udp {
    fn local_addr(&self) -> SocketAddr {
        self.local
    }

    fn send_to(&self, b: &[u8], to: SocketAddr) {
        let _ = self.sock.send_to(b, to);
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<(usize, SocketAddr)>> {
        // Wait in poll(2), whose timeout is a high-resolution timer. SO_RCVTIMEO is counted in
        // scheduler ticks on Linux (4 ms at HZ=250): a 1 ms wait for QUIC's next paced packet
        // became 4 to 8 ms, and paced sending ran at a few hundred packets a second.
        #[cfg(unix)]
        {
            use rustix::event::{poll, PollFd, PollFlags, Timespec};
            let t = Timespec { tv_sec: timeout.as_secs() as _, tv_nsec: timeout.subsec_nanos() as _ };
            let mut fds = [PollFd::new(&self.sock, PollFlags::IN)];
            match poll(&mut fds, Some(&t)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => return Ok(None),
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
        }
        #[cfg(not(unix))]
        self.sock.set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        match self.sock.recv_from(buf) {
            Ok((_, src)) if src == self.waker_addr => {
                self.pending.store(false, Ordering::Release);
                Ok(None)
            }
            Ok((n, src)) => Ok(Some((n, src))),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => Ok(None),
            // An ICMP unreachable surfaces as a reset on some systems: not fatal for the socket.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn waker(&self) -> Wake {
        let (sock, target, pending) = (self.waker_sock.clone(), self.target, self.pending.clone());
        Arc::new(move || {
            if !pending.swap(true, Ordering::AcqRel) {
                let _ = sock.send_to(&[0], target);
            }
        })
    }
}

fn widen_buffers(sock: &UdpSocket) {
    #[cfg(unix)]
    {
        for size in [SOCKET_BUFFER, SOCKET_BUFFER / 2, SOCKET_BUFFER / 4] {
            if rustix::net::sockopt::set_socket_recv_buffer_size(sock, size).is_ok() {
                break;
            }
        }
        for size in [SOCKET_BUFFER, SOCKET_BUFFER / 2, SOCKET_BUFFER / 4] {
            if rustix::net::sockopt::set_socket_send_buffer_size(sock, size).is_ok() {
                break;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = sock;
}
