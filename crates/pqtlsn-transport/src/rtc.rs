//! WebRTC data channels on one UDP socket, driven by `str0m` on one thread: the prover's end of
//! tier 1 (WebRTC Direct, [`DirectEndpoint`]) and tier 2 (hole-punched full ICE, `crate::ice`).
//!
//! **Tier 1.** The prover is an ICE-lite endpoint on a public UDP port with a long-lived DTLS
//! certificate, and gives the seats it invites `(ip, port, sha256(cert), ticket)`
//! ([`Registration`]). A browser builds the prover's SDP answer itself (`seat/web/rtc-direct.js`):
//! ICE ufrag = password = `pqtlsn+<ticket, hex><random>`, `a=ice-lite`, `a=setup:passive`, the
//! one host candidate, the certificate fingerprint. The prover learns that ufrag from the USERNAME
//! of the browser's first connectivity check (`<prover ufrag>:<browser ufrag>`), which is also the
//! only thing it needs: as an ICE-lite agent it answers checks and never sends its own. This is
//! libp2p's `webrtc-direct` v2 construction plus the ticket; nothing per request goes on-chain.
//! A check whose ufrag does not carry this endpoint's ticket gets no peer at all: no answer, no
//! DTLS, no data channel, so a stranger who finds the port cannot take the seat's place
//! (review D1).
//!
//! The prover does not know the browser's DTLS certificate in advance, so it does not verify it;
//! pqtlsn's link layer authenticates and seals everything that crosses (`pqtlsn_mpc::net`), and
//! the browser's fingerprint is reported in [`Accepted`] for anyone who wants to bind it.
//!
//! **The channel.** One data channel per seat: reliable, ordered, negotiated out of band as stream
//! id 0 (`createDataChannel("pqtlsn", {negotiated: true, id: 0})`), so no DCEP round trip. The
//! link's bytes are cut into messages of at most [`MESSAGE`] bytes (every browser accepts
//! 16 KiB; Chrome's and Firefox's limits are larger, so this is the portable size), and the SCTP
//! send buffer is [`SEND_WINDOW`], which bounds the bytes in flight and so the throughput per
//! round trip (`str0m`'s 128 KiB default would cap a 200 ms path near 0.6 MB/s; see the constant
//! for why it is not larger).
//!
//! **Before a claim.** A new browser costs a `str0m` instance only after an admission permit
//! ([`crate::admission`]): per-source, rate, handshake and unclaimed-pool bounds, and the
//! handshake (ICE, DTLS, SCTP) must finish within the handshake timeout.

use crate::admission::{Admission, Permit};
use crate::datagram::{Datagrams, Udp, Wake};
use crate::pipe::{Pipe, PipeLink};
use crate::registration::Registration;
use crate::stun;
pub use crate::Accepted;
use pqtlsn_mpc::net::Link;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use str0m::change::DirectApi;
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::config::{DtlsCert, Fingerprint};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, IceCreds, Input, Output, Rtc, RtcConfig};

/// The largest data channel message this end sends.
pub const MESSAGE: usize = 16 * 1024;
/// SCTP bytes in flight (sent and unacknowledged) per link. Measured in Chromium behind a
/// 100 Mbit/s bottleneck with a 1 MiB queue (`tests/browser/bench.mjs`): at 1 MiB nothing drops
/// and the 15.3 MB garble-ahead burst runs at line rate at 20 and 80 ms round trip; at 2 or 4 MiB
/// Chrome's larger receive window lets the window outgrow the queue, hundreds of packets drop, and
/// sctp-proto's loss recovery stretches the same burst 3 to 10 times. The cost is a cap of
/// 1 MiB per round trip (about 5 MB/s at 200 ms).
pub const SEND_WINDOW: usize = 1 << 20;
/// The data channel's label and out-of-band stream id.
pub const CHANNEL_LABEL: &str = "pqtlsn";
pub const CHANNEL_ID: u16 = 0;
/// The prefix of the ICE ufrag (and password) a browser picks for a WebRTC Direct prover.
pub const UFRAG_PREFIX: &str = "pqtlsn+";

/// A new DTLS certificate (ECDSA P-256, self-signed). A prover keeps one for as long as its
/// registration names its hash ([`certificate_from_der`] reloads it).
#[must_use]
pub fn generate_certificate() -> DtlsCert {
    str0m::crypto::from_feature_flags().dtls_provider.generate_certificate().expect("ECDSA P-256 key generation")
}

/// A certificate saved as its DER certificate and DER private key.
#[must_use]
pub fn certificate_from_der(certificate: Vec<u8>, private_key: Vec<u8>) -> DtlsCert {
    DtlsCert { certificate, private_key }
}

/// SHA-256 of the certificate's DER: the fingerprint browsers check, and what a registration
/// carries.
#[must_use]
pub fn certhash(cert: &DtlsCert) -> [u8; 32] {
    pqtlsn_crypto::sha2::sha256(&cert.certificate)
}

/// Configuration of a tier 1 endpoint.
pub struct DirectConfig {
    /// The UDP address to bind.
    pub bind: SocketAddr,
    /// The address browsers reach (and the registration names), if not the bound one: a
    /// port-forwarded or 1:1-NATed public address.
    pub public: Option<SocketAddr>,
    pub cert: DtlsCert,
    pub admission: Admission,
}

/// Something for the driver thread to do besides the socket.
pub(crate) enum Cmd {
    /// Run this prepared peer (tier 2: credentials, candidates and fingerprint already set).
    Add(Box<Peer>),
    /// Send a STUN binding request to `server` and report the mapped address (the
    /// server-reflexive candidate of this socket).
    Stun { server: SocketAddr, txid: [u8; 12], reply: Sender<SocketAddr> },
}

/// One remote browser.
pub(crate) struct Peer {
    pub(crate) rtc: Rtc,
    pub(crate) channel: ChannelId,
    pub(crate) pipe: Arc<Pipe>,
    pub(crate) permit: Permit,
    pub(crate) remote: SocketAddr,
    /// The link went to the accept queue.
    pub(crate) handed: bool,
    /// Where an opened link goes (tier 2 peers have their own).
    pub(crate) accept: Option<SyncSender<Accepted>>,
    pub(crate) open: bool,
    pub(crate) dead: bool,
    /// When the protocol closed the link and every queued byte was in SCTP's send buffer: the
    /// peer stays up until SCTP has delivered them, for at most [`LINGER`].
    pub(crate) closing: Option<Instant>,
    /// When the stream reset was sent.
    pub(crate) reset_at: Option<Instant>,
}

impl Peer {
    pub(crate) fn new(
        rtc: Rtc,
        channel: ChannelId,
        pipe: Arc<Pipe>,
        permit: Permit,
        remote: SocketAddr,
        accept: Option<SyncSender<Accepted>>,
    ) -> Self {
        Self { rtc, channel, pipe, permit, remote, handed: false, accept, open: false, dead: false, closing: None, reset_at: None }
    }
}

/// How long the connection outlives the stream reset that closes its channel.
const RESET_GRACE: Duration = Duration::from_millis(500);

/// How long a closed link waits for SCTP to deliver what it holds before the connection goes.
pub const LINGER: Duration = Duration::from_secs(30);

/// How long a stopping driver (its endpoint dropped) keeps closing links the protocol closed.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// The configuration shared by every peer of one socket.
#[derive(Clone)]
pub(crate) struct PeerSetup {
    pub(crate) cert: DtlsCert,
    /// The address the socket answers on, as remote peers see it (the local candidate).
    pub(crate) local: SocketAddr,
}

/// Which side of the offer/answer a peer plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// The prover (the SDP answerer): ICE controlled, DTLS server, SCTP server. `lite`: an ICE-lite
    /// agent that only answers checks (tier 1).
    Answer { lite: bool },
    /// The browser's side (the offerer): ICE controlling, DTLS client, SCTP client. Used by the
    /// native dialer and the tests.
    Offer,
}

impl PeerSetup {
    /// A `str0m` instance and its channel. With no `remote_fingerprint` the peer's DTLS
    /// certificate is not checked (tier 1's prover).
    pub(crate) fn rtc(&self, local: IceCreds, remote: IceCreds, remote_fingerprint: Option<[u8; 32]>, role: Role, now: Instant) -> (Rtc, ChannelId) {
        let offer = role == Role::Offer;
        let mut rtc = RtcConfig::new()
            .set_ice_lite(role == Role::Answer { lite: true })
            .set_dtls_cert(self.cert.clone())
            .set_fingerprint_verification(remote_fingerprint.is_some())
            .set_local_ice_credentials(local)
            .set_sctp_max_buffered_amount(SEND_WINDOW)
            .build(now);
        let host = Candidate::host(self.local, "udp").expect("a UDP host candidate");
        rtc.add_local_candidate(host);
        let mut api: DirectApi = rtc.direct_api();
        api.set_ice_controlling(offer);
        api.set_remote_ice_credentials(remote);
        // str0m requires an expected fingerprint before DTLS; with verification off (tier 1) it is
        // only a placeholder, and the real one is recorded from the handshake.
        api.set_remote_fingerprint(Fingerprint { hash_func: "sha-256".into(), bytes: remote_fingerprint.unwrap_or([0; 32]).to_vec() });
        api.start_dtls(offer).expect("DTLS start");
        api.start_sctp(offer);
        let channel = api.create_data_channel(ChannelConfig {
            label: CHANNEL_LABEL.into(),
            ordered: true,
            reliability: Reliability::Reliable,
            negotiated: Some(CHANNEL_ID),
            protocol: String::new(),
        });
        (rtc, channel)
    }
}

/// The socket's driver thread.
pub(crate) struct Driver {
    net: Box<dyn Datagrams>,
    setup: PeerSetup,
    /// Tier 1: accept new browsers by their first binding request, into this queue.
    lite: Option<(Admission, SyncSender<Accepted>)>,
    cmds: Receiver<Cmd>,
    wake: Wake,
    stop: Arc<AtomicBool>,
    peers: Vec<Peer>,
    by_addr: HashMap<SocketAddr, usize>,
    /// Tier 1: what a browser's ufrag must start with (`registration::ufrag_prefix`).
    ufrag_prefix: String,
    stun: Vec<([u8; 12], SocketAddr, Sender<SocketAddr>, Instant)>,
}

/// A driver thread and the way to reach it.
pub(crate) struct Running {
    pub(crate) local: SocketAddr,
    pub(crate) cmds: Sender<Cmd>,
    pub(crate) wake: Wake,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    pub(crate) fn send(&self, c: Cmd) {
        let _ = self.cmds.send(c);
        (self.wake)();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        (self.wake)();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Start a driver on `net`. `public`: the local candidate's address if not the socket's.
pub(crate) fn spawn(
    net: Box<dyn Datagrams>,
    public: Option<SocketAddr>,
    cert: DtlsCert,
    lite: Option<(Admission, SyncSender<Accepted>)>,
) -> io::Result<Running> {
    let local = public.unwrap_or_else(|| net.local_addr());
    let wake = net.waker();
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let ufrag_prefix = crate::registration::ufrag_prefix(&crate::registration::ticket(&cert.private_key));
    let mut d = Driver {
        net,
        setup: PeerSetup { cert, local },
        lite,
        cmds: rx,
        wake: wake.clone(),
        stop: stop.clone(),
        peers: Vec::new(),
        by_addr: HashMap::new(),
        ufrag_prefix,
        stun: Vec::new(),
    };
    let thread = std::thread::Builder::new().name("pqtlsn-rtc".into()).spawn(move || d.run())?;
    Ok(Running { local, cmds: tx, wake, stop, thread: Some(thread) })
}

impl Driver {
    fn run(&mut self) {
        let mut buf = vec![0u8; 2048];
        let mut stopping: Option<Instant> = None;
        loop {
            if self.stop.load(Ordering::Acquire) {
                // Links the protocol has closed finish closing first (SCTP delivers what it
                // holds, the stream reset goes out), so the browser sees the end now rather than
                // when ICE consent runs out: a prover process that exited at once left Chromium
                // waiting 13-18 s (measured, Mac -> bb2). A link counts from the moment the
                // protocol closed it, while its last bytes may still be in the pipe: a prover that
                // sends, drops its link and its endpoint at once must not lose that tail.
                let since = *stopping.get_or_insert_with(Instant::now);
                let closing = self.peers.iter().any(|p| !p.dead && p.handed && p.pipe.local_closed());
                if !closing || since.elapsed() >= STOP_GRACE {
                    break;
                }
            }
            let now = Instant::now();
            while let Ok(c) = self.cmds.try_recv() {
                self.command(c, now);
            }
            let mut next = now + Duration::from_millis(100);
            for i in 0..self.peers.len() {
                if let Some(t) = self.service(i, now) {
                    next = next.min(t);
                }
            }
            self.reap();
            self.stun.retain(|s| now.saturating_duration_since(s.3) < Duration::from_secs(5));
            let wait = next.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
            match self.net.recv(&mut buf, wait) {
                Ok(Some((n, src))) => self.datagram(src, &buf[..n], Instant::now()),
                Ok(None) => {}
                Err(_) => break,
            }
        }
        for p in &mut self.peers {
            p.rtc.disconnect();
            p.pipe.set_remote_closed();
        }
    }

    fn command(&mut self, c: Cmd, now: Instant) {
        match c {
            // Routed by `accepts` (its ICE credentials) until a packet from it is seen.
            Cmd::Add(p) => self.peers.push(*p),
            Cmd::Stun { server, txid, reply } => {
                self.net.send_to(&stun::binding_request(txid), server);
                self.stun.push((txid, server, reply, now));
            }
        }
    }

    fn datagram(&mut self, src: SocketAddr, b: &[u8], now: Instant) {
        if let Some(k) = self.stun.iter().position(|s| s.1 == src && stun::mapped_address(b, s.0).is_some()) {
            let (txid, _, reply, _) = self.stun.swap_remove(k);
            if let Some(a) = stun::mapped_address(b, txid) {
                let _ = reply.send(a);
            }
            return;
        }
        let Ok(recv) = Receive::new(Protocol::Udp, src, self.setup.local, b) else { return };
        let input = Input::Receive(now, recv);
        let i = match self.by_addr.get(&src) {
            Some(&i) => Some(i),
            None => {
                let i = self.peers.iter().position(|p| !p.dead && p.rtc.accepts(&input));
                if let Some(i) = i {
                    self.by_addr.insert(src, i);
                }
                i
            }
        };
        let i = match i {
            Some(i) => i,
            None => match self.admit(src, b, now) {
                Some(i) => i,
                None => return,
            },
        };
        let p = &mut self.peers[i];
        if p.rtc.handle_input(input).is_err() {
            p.dead = true;
        }
        self.service(i, now);
    }

    /// Tier 1: a new peer for a binding request whose USERNAME names a ufrag of ours.
    fn admit(&mut self, src: SocketAddr, b: &[u8], now: Instant) -> Option<usize> {
        let (admission, accept) = self.lite.as_ref()?;
        let (local, remote) = stun::binding_request_username(b)?;
        // RFC 8839: a password of 22 to 256 ice-chars; the ufrag doubles as the password here.
        let ok = |s: &str| s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/');
        // The ticket, compared in constant time: a stranger learns nothing from how fast a guess
        // is dropped.
        let prefix = self.ufrag_prefix.as_bytes();
        let ticketed = local.len() > prefix.len() && local.as_bytes()[..prefix.len()].iter().zip(prefix).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0;
        if !ticketed || !(22..=256).contains(&local.len()) || !ok(local) || remote.is_empty() || remote.len() > 256 || !ok(remote) {
            return None;
        }
        let permit = admission.begin(src.ip(), now).ok()?;
        let creds = IceCreds { ufrag: local.into(), pass: local.into() };
        let remote_creds = IceCreds { ufrag: remote.into(), pass: remote.into() };
        let (rtc, channel) = self.setup.rtc(creds, remote_creds, None, Role::Answer { lite: true }, now);
        let w = self.wake.clone();
        let pipe = Pipe::new(Box::new(move || w()));
        self.by_addr.insert(src, self.peers.len());
        self.peers.push(Peer::new(rtc, channel, pipe, permit, src, Some(accept.clone())));
        Some(self.peers.len() - 1)
    }

    /// Advance peer `i` to `now`: deadlines, queued bytes, and everything `str0m` has to say.
    /// The time it next wants attention.
    fn service(&mut self, i: usize, now: Instant) -> Option<Instant> {
        let net = &self.net;
        let p = &mut self.peers[i];
        if p.dead {
            return None;
        }
        if p.permit.expired(now) {
            p.rtc.disconnect();
            p.dead = true;
            return None;
        }
        if p.handed && p.pipe.local_done() {
            // Close in two steps: once SCTP has delivered everything, reset the stream (the peer
            // sees its channel close at once, rather than when ICE consent runs out), then give
            // the reset a moment to go out before the connection does.
            let since = *p.closing.get_or_insert(now);
            let waited = now.saturating_duration_since(since);
            if p.reset_at.is_none() {
                let in_flight = p.rtc.channel(p.channel).map_or(0, |mut c| c.buffered_amount());
                if in_flight == 0 || waited >= LINGER {
                    p.rtc.direct_api().close_data_channel(p.channel);
                    p.reset_at = Some(now);
                }
            }
        }
        if p.reset_at.is_some_and(|r| now.saturating_duration_since(r) >= RESET_GRACE) {
            p.rtc.disconnect();
            p.dead = true;
            return None;
        }
        if p.rtc.handle_input(Input::Timeout(now)).is_err() {
            p.dead = true;
            return None;
        }
        loop {
            if p.open && p.reset_at.is_none() {
                flush(p);
            }
            match p.rtc.poll_output() {
                Err(_) => {
                    p.dead = true;
                    return None;
                }
                Ok(Output::Timeout(t)) => {
                    if !p.rtc.is_alive() {
                        p.dead = true;
                        return None;
                    }
                    return Some(t);
                }
                Ok(Output::Transmit(t)) => {
                    net.send_to(&t.contents, t.destination);
                }
                Ok(Output::Event(e)) => match e {
                    Event::ChannelOpen(id, _) if id == p.channel => opened(p, now),
                    Event::ChannelData(d) if d.id == p.channel => {
                        if !p.pipe.push_in(&d.data) {
                            p.rtc.disconnect();
                            p.dead = true;
                            return None;
                        }
                    }
                    // Our own reset, or the peer's: the link reads end of stream now, and the
                    // connection stays up for the grace period so the reset (or its answer)
                    // goes out.
                    Event::ChannelClose(id) if id == p.channel => {
                        p.pipe.set_remote_closed();
                        p.reset_at.get_or_insert(now);
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                        p.dead = true;
                        return None;
                    }
                    _ => {}
                },
            }
        }
    }

    fn reap(&mut self) {
        if !self.peers.iter().any(|p| p.dead) {
            return;
        }
        for p in self.peers.iter().filter(|p| p.dead) {
            p.pipe.set_remote_closed();
        }
        self.peers.retain(|p| !p.dead);
        self.by_addr = self.peers.iter().enumerate().map(|(i, p)| (p.remote, i)).collect();
    }
}

/// The channel opened: the handshake is done; hand the link over if the pool has room.
fn opened(p: &mut Peer, now: Instant) {
    if p.open {
        return;
    }
    p.open = true;
    if let Some(mut ch) = p.rtc.channel(p.channel) {
        ch.set_buffered_amount_low_threshold(SEND_WINDOW / 2);
    }
    if p.permit.opened(now).is_err() {
        p.rtc.disconnect();
        p.dead = true;
        return;
    }
    let remote_certhash = p.rtc.direct_api().remote_dtls_fingerprint().map(|f| f.bytes.clone());
    let a =
        Accepted { link: Box::new(PipeLink::new(p.pipe.clone(), Some(p.permit.clone()))), permit: p.permit.clone(), peer: p.remote, remote_certhash };
    match p.accept.as_ref().map(|q| q.try_send(a)) {
        Some(Ok(())) => p.handed = true,
        Some(Err(TrySendError::Full(_) | TrySendError::Disconnected(_))) | None => {
            p.rtc.disconnect();
            p.dead = true;
        }
    }
}

/// Move queued link bytes into the channel while its send buffer has room.
fn flush(p: &mut Peer) {
    while p.pipe.has_out() {
        let chunk = p.pipe.peek_out(MESSAGE);
        let Some(mut ch) = p.rtc.channel(p.channel) else { return };
        match ch.write(true, &chunk) {
            Ok(true) => p.pipe.consume_out(chunk.len()),
            Ok(false) => return,
            Err(_) => {
                p.dead = true;
                return;
            }
        }
    }
}

/// A tier 1 WebRTC Direct endpoint: one UDP socket, any number of browsers.
pub struct DirectEndpoint {
    _running: Running,
    registration: Registration,
    /// Shared so the endpoint can be accepted on from any thread.
    accepted: std::sync::Mutex<Receiver<Accepted>>,
}

/// Opened links waiting for the prover to take them.
const ACCEPT_QUEUE: usize = 16;

impl DirectEndpoint {
    pub fn bind(cfg: DirectConfig) -> io::Result<Self> {
        let net = Box::new(Udp::bind(cfg.bind)?);
        Self::bind_on(cfg, net)
    }

    /// [`DirectEndpoint::bind`] on a datagram endpoint the caller made (`cfg.bind` is unused): a
    /// UDP socket wrapped to count or trace what crosses it.
    pub fn bind_on(cfg: DirectConfig, net: Box<dyn Datagrams>) -> io::Result<Self> {
        let hash = certhash(&cfg.cert);
        let ticket = crate::registration::ticket(&cfg.cert.private_key);
        let (tx, rx) = mpsc::sync_channel(ACCEPT_QUEUE);
        let running = spawn(net, cfg.public, cfg.cert, Some((cfg.admission, tx)))?;
        let registration = Registration { addr: running.local, certhash: hash, ticket, webtransport: None };
        Ok(Self { _running: running, registration, accepted: std::sync::Mutex::new(rx) })
    }

    /// What the prover gives the seats it invites (a secret: its ticket admits a browser): its
    /// address, certificate hash and ticket.
    #[must_use]
    pub fn registration(&self) -> Registration {
        self.registration
    }

    /// The next opened link, waiting at most `timeout`.
    pub fn accept(&self, timeout: Duration) -> Option<Accepted> {
        self.accepted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).recv_timeout(timeout).ok()
    }
}

/// A [`Link`] that keeps its socket's driver running while it lives (a dialer's own socket).
pub(crate) struct OwnedLink {
    link: Box<dyn Link>,
    pipe: Arc<Pipe>,
    _running: Running,
}

impl Link for OwnedLink {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.link.send(bytes)
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.link.recv(buf, timeout)
    }
    fn close(&mut self) {
        self.link.close();
    }
}

impl Drop for OwnedLink {
    fn drop(&mut self) {
        self.link.close();
        // The driver ends the connection once SCTP has delivered everything (or after LINGER);
        // only then may the socket go.
        let until = Instant::now() + LINGER;
        while !self.pipe.remote_closed() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Run the peer `build` makes (an offerer whose candidates are set) on its own driver over `sock`,
/// and wait for its channel to open.
pub(crate) fn run_dialer(
    net: Box<dyn Datagrams>,
    cert: DtlsCert,
    build: impl FnOnce(&PeerSetup, &Wake, Instant) -> Peer,
    timeout: Duration,
) -> io::Result<Box<dyn Link>> {
    let running = spawn(net, None, cert.clone(), None)?;
    dial_on(running, cert, build, timeout)
}

/// [`run_dialer`] on a driver that is already running (one that gathered its candidates first).
pub(crate) fn dial_on(
    running: Running,
    cert: DtlsCert,
    build: impl FnOnce(&PeerSetup, &Wake, Instant) -> Peer,
    timeout: Duration,
) -> io::Result<Box<dyn Link>> {
    let setup = PeerSetup { cert, local: running.local };
    let (tx, rx) = mpsc::sync_channel(1);
    let mut peer = build(&setup, &running.wake, Instant::now());
    peer.accept = Some(tx);
    let pipe = peer.pipe.clone();
    running.send(Cmd::Add(Box::new(peer)));
    let a = rx.recv_timeout(timeout).map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "data channel did not open"))?;
    Ok(Box::new(OwnedLink { link: a.link, pipe, _running: running }))
}

/// Dial a tier 1 prover from its registration, as a browser does (the native counterpart of
/// `seat/web/rtc-direct.js`), from a UDP socket bound to `bind`.
pub fn dial_direct(reg: &Registration, bind: SocketAddr, timeout: Duration) -> io::Result<Box<dyn Link>> {
    dial_direct_on(reg, Box::new(Udp::bind(bind)?), timeout)
}

/// [`dial_direct`] from a datagram endpoint the caller made.
pub fn dial_direct_on(reg: &Registration, net: Box<dyn Datagrams>, timeout: Duration) -> io::Result<Box<dyn Link>> {
    let mut r = [0u8; 48];
    pqtlsn_crypto::rng::os_random(&mut r);
    const CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let ice = |b: &[u8]| -> String { b.iter().map(|x| CHARS[(x & 63) as usize] as char).collect() };
    let theirs = format!("{}{}", reg.ufrag_prefix(), ice(&r[..24]));
    let mine = ice(&r[24..]);
    let target = reg.addr;
    let fp = reg.certhash;
    run_dialer(
        net,
        generate_certificate(),
        move |setup, waker, now| {
            let (mut rtc, channel) =
                setup.rtc(IceCreds { ufrag: mine.clone(), pass: mine }, IceCreds { ufrag: theirs.clone(), pass: theirs }, Some(fp), Role::Offer, now);
            rtc.add_remote_candidate(Candidate::host(target, "udp").expect("a UDP host candidate"));
            let w = waker.clone();
            let admission = Admission::new(crate::admission::Bounds::default());
            let permit = admission.begin(target.ip(), now).expect("a fresh admission admits one");
            // The dialer's own link: no stranger's hello to wait for, so it keeps its slot as a proved one.
            permit.proved();
            Peer::new(rtc, channel, Pipe::new(Box::new(move || w())), permit, target, None)
        },
        timeout,
    )
}
