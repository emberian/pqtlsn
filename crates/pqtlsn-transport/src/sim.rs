//! A simulated network of hosts, each public or behind its own NAT, with STUN servers, for
//! testing hole punching (tier 2) without root: every host's driver runs the real `str0m` ICE
//! code over a [`SimSocket`] instead of a UDP socket.
//!
//! A NAT follows RFC 4787's two behaviours:
//! - **mapping**: which outbound flows share a public port: endpoint-independent (one port per
//!   internal address), address-dependent (one per remote IP), address-and-port-dependent (one per
//!   remote address: a "symmetric" NAT);
//! - **filtering**: which inbound packets a mapping admits: from anyone, from remote IPs it sent to,
//!   or from remote addresses it sent to.
//!
//! Delivery is immediate and lossless; hairpinning (two hosts behind one NAT) is not modelled,
//! since every NATed host has its own NAT.

use crate::datagram::{Datagrams, Wake};
use crate::stun;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// RFC 4787 section 4.1 (mapping) or 5 (filtering) behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dependence {
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
}

/// A NAT's behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Nat {
    pub mapping: Dependence,
    pub filtering: Dependence,
}

impl Nat {
    pub const FULL_CONE: Self = Self { mapping: Dependence::EndpointIndependent, filtering: Dependence::EndpointIndependent };
    pub const RESTRICTED_CONE: Self = Self { mapping: Dependence::EndpointIndependent, filtering: Dependence::AddressDependent };
    pub const PORT_RESTRICTED_CONE: Self = Self { mapping: Dependence::EndpointIndependent, filtering: Dependence::AddressAndPortDependent };
    pub const SYMMETRIC: Self = Self { mapping: Dependence::AddressAndPortDependent, filtering: Dependence::AddressAndPortDependent };
}

/// The part of the remote address a mapping or filter depends on.
fn key(d: Dependence, remote: SocketAddr) -> Option<SocketAddr> {
    match d {
        Dependence::EndpointIndependent => None,
        Dependence::AddressDependent => Some(SocketAddr::new(remote.ip(), 0)),
        Dependence::AddressAndPortDependent => Some(remote),
    }
}

struct NatBox {
    kind: Nat,
    public: IpAddr,
    inside: SocketAddr,
    next_port: u16,
    /// Mapping key -> public port.
    ports: HashMap<Option<SocketAddr>, u16>,
    /// Public port -> filter keys admitted (`None`: anyone).
    admits: HashMap<u16, HashSet<Option<SocketAddr>>>,
}

type Inbox = Sender<(Vec<u8>, SocketAddr)>;

#[derive(Default)]
struct Inner {
    /// Every host by its own address (private for a NATed host).
    hosts: HashMap<SocketAddr, Inbox>,
    /// NATs by public IP.
    nats: HashMap<IpAddr, NatBox>,
    /// The NAT in front of an internal host address.
    behind: HashMap<SocketAddr, IpAddr>,
    stun: HashSet<SocketAddr>,
    next_ip: u32,
    dropped: u64,
}

/// The network all simulated hosts share.
#[derive(Clone, Default)]
pub struct Fabric(Arc<Mutex<Inner>>);

impl Fabric {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn fresh_ip(g: &mut Inner, a: u8, b: u8) -> IpAddr {
        g.next_ip += 1;
        let n = g.next_ip;
        IpAddr::V4(Ipv4Addr::new(a, b, (n >> 8) as u8, n as u8))
    }

    /// A STUN server on a public address.
    pub fn stun_server(&self) -> SocketAddr {
        let mut g = self.lock();
        let a = SocketAddr::new(Self::fresh_ip(&mut g, 203, 0), 3478);
        g.stun.insert(a);
        a
    }

    /// A host, public (`None`) or behind its own NAT of kind `nat`.
    pub fn host(&self, nat: Option<Nat>) -> SimSocket {
        let (tx, rx) = channel();
        let mut g = self.lock();
        let local = match nat {
            None => SocketAddr::new(Self::fresh_ip(&mut g, 198, 51), 5000),
            Some(kind) => {
                let inside = SocketAddr::new(Self::fresh_ip(&mut g, 10, 0), 5000);
                let public = Self::fresh_ip(&mut g, 100, 64);
                g.nats.insert(public, NatBox { kind, public, inside, next_port: 40000, ports: HashMap::new(), admits: HashMap::new() });
                g.behind.insert(inside, public);
                inside
            }
        };
        g.hosts.insert(local, tx.clone());
        SimSocket { fabric: self.clone(), local, rx, tx }
    }

    /// Packets the NATs' filters dropped so far.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }

    fn route(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        let mut g = self.lock();
        // Out through the sender's NAT: its mapping for this remote, and a permission for replies.
        let src = match g.behind.get(&from).copied() {
            None => from,
            Some(public) => {
                let nat = g.nats.get_mut(&public).expect("the NAT of a NATed host");
                let mk = key(nat.kind.mapping, to);
                let port = match nat.ports.get(&mk) {
                    Some(&p) => p,
                    None => {
                        let p = nat.next_port;
                        nat.next_port += 1;
                        nat.ports.insert(mk, p);
                        p
                    }
                };
                nat.admits.entry(port).or_default().insert(key(nat.kind.filtering, to));
                SocketAddr::new(nat.public, port)
            }
        };
        if g.stun.contains(&to) {
            if let Some(txid) = stun::plain_binding_request(data) {
                let resp = stun::binding_response(txid, src);
                Self::deliver(&mut g, to, src, resp);
            }
            return;
        }
        Self::deliver(&mut g, src, to, data.to_vec());
    }

    /// In through the receiver's NAT, if its filter admits `src`.
    fn deliver(g: &mut Inner, src: SocketAddr, to: SocketAddr, data: Vec<u8>) {
        let dest = match g.nats.get(&to.ip()) {
            None => Some(to),
            Some(nat) => {
                let admitted = nat.admits.get(&to.port()).is_some_and(|a| a.contains(&None) || a.contains(&key(nat.kind.filtering, src)));
                admitted.then_some(nat.inside)
            }
        };
        match dest.and_then(|d| g.hosts.get(&d)) {
            Some(inbox) => {
                let _ = inbox.send((data, src));
            }
            None => g.dropped += 1,
        }
    }
}

/// One simulated host's socket.
pub struct SimSocket {
    fabric: Fabric,
    local: SocketAddr,
    rx: Receiver<(Vec<u8>, SocketAddr)>,
    tx: Inbox,
}

/// The source address of a wake-up message.
const WAKE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

impl Datagrams for SimSocket {
    fn local_addr(&self) -> SocketAddr {
        self.local
    }

    fn send_to(&self, b: &[u8], to: SocketAddr) {
        self.fabric.route(self.local, to, b);
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<(usize, SocketAddr)>> {
        match self.rx.recv_timeout(timeout) {
            Ok((_, src)) if src == WAKE => Ok(None),
            Ok((d, src)) => {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                Ok(Some((n, src)))
            }
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn waker(&self) -> Wake {
        let tx = Mutex::new(self.tx.clone());
        Arc::new(move || {
            let _ = tx.lock().unwrap_or_else(PoisonError::into_inner).send((Vec::new(), WAKE));
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recv(s: &mut SimSocket) -> Option<SocketAddr> {
        let mut b = [0u8; 64];
        s.recv(&mut b, Duration::from_millis(50)).unwrap().map(|(_, a)| a)
    }

    #[test]
    fn mappings_and_filters_behave_as_rfc_4787_describes() {
        let f = Fabric::new();
        let stun_a = f.stun_server();
        let stun_b = f.stun_server();
        let mut public = f.host(None);
        for (kind, same_port_for_two_stuns) in [(Nat::PORT_RESTRICTED_CONE, true), (Nat::SYMMETRIC, false)] {
            let mut h = f.host(Some(kind));
            let mut mapped = Vec::new();
            for s in [stun_a, stun_b] {
                h.send_to(&stun::binding_request([7; 12]), s);
                let mut b = [0u8; 64];
                let (n, _) = h.recv(&mut b, Duration::from_millis(50)).unwrap().unwrap();
                mapped.push(stun::mapped_address(&b[..n], [7; 12]).unwrap());
            }
            assert_eq!(mapped[0] == mapped[1], same_port_for_two_stuns, "{kind:?}");
            // The public host is not admitted until the NATed host has sent to it.
            public.send_to(b"x", mapped[0]);
            assert_eq!(recv(&mut h), None);
            h.send_to(b"y", public.local_addr());
            let seen = recv(&mut public).unwrap();
            public.send_to(b"z", seen);
            assert_eq!(recv(&mut h), Some(public.local_addr()), "{kind:?}");
        }
        assert!(f.dropped() >= 2);
    }
}
