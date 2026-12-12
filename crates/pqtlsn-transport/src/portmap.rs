//! Opening the prover's own port on its home router, so a tab reaches a prover behind a NAT with
//! nothing in the middle: a mapping from the router's public address to this host, asked for by
//! PCP (RFC 6887), NAT-PMP (RFC 6886) or UPnP-IGD (the WANIPConnection service), in that order.
//!
//! [`map`] asks for one port (the WebTransport endpoint's UDP port, or a wss listener's TCP port)
//! and returns a [`Lease`]: the public address and port that go in the registration (or the wss
//! URL), renewed by a thread of its own at half its lifetime and removed when the lease is dropped.
//! A process that holds a lease and is ended by SIGINT, SIGTERM or SIGHUP (on Windows: Ctrl-C,
//! Ctrl-Break, its console closing, or shutdown) removes its mappings first (each by the same
//! request that made it: PCP's with its own nonce), waiting at most [`SIGNAL_CLEANUP`] for the
//! router, then dies of the signal (on Windows, ends with the status Ctrl-C's default handler gives);
//! a second one ends it at once.
//! A mapping whose public side is not a public address (the router is itself behind a
//! carrier-grade or a second NAT) is removed again and refused: a tab could not reach it.
//!
//! **Where it asks.** PCP and NAT-PMP are spoken to the default gateway's UDP port 5351
//! ([`Gateway::discover`]: `/proc/net/route` on Linux, `route -n get default` on macOS, the IP
//! helper's best route to 0.0.0.0 on Windows). PCP is
//! tried first; a router that answers it in NAT-PMP's format (unsupported version) is asked again
//! in NAT-PMP. UPnP is found by an SSDP search (multicast to 239.255.255.250:1900); the device
//! description named by the answer's `LOCATION` is fetched, and the port is mapped by a SOAP
//! `AddPortMapping` to its WANIPConnection (or WANPPPConnection) control URL. A description is
//! fetched only from the address that answered the search, and only if that address is on this
//! host's own networks (private, link-local or loopback): an answer cannot point the prover at
//! another host. Responses are size-capped and every exchange has a deadline.
//!
//! IPv4 only: an IPv6 prover has a public address of its own (a firewall pinhole is the
//! operator's). No async runtime and no XML library: the few fields read are found by tag.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The UDP port of a router's PCP and NAT-PMP server.
pub const PMP_PORT: u16 = 5351;
/// Where an SSDP search goes.
pub const SSDP: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900));
/// The lifetime asked for (RFC 6886 recommends two hours); the router may grant less.
pub const LIFETIME: Duration = Duration::from_secs(7200);
/// How long an SSDP search waits for answers.
const SSDP_WAIT: Duration = Duration::from_secs(2);
/// Each HTTP exchange with a UPnP device: connecting, and reading its whole answer.
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
/// The most of a UPnP answer (description or SOAP) that is read.
const HTTP_MAX: usize = 128 * 1024;
/// NAT-PMP's and PCP's retransmissions: 250 ms, doubling (RFC 6886 section 3.1), four tries here.
const UDP_TRIES: u32 = 4;
/// What a mapping is called in a UPnP router's table.
const DESCRIPTION: &str = "pqtlsn prover";
/// How long a process ended by a signal waits for the router to remove its mappings.
pub const SIGNAL_CLEANUP: Duration = Duration::from_secs(3);

/// The transport protocol of a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Udp,
    Tcp,
}

impl Protocol {
    const fn iana(self) -> u8 {
        match self {
            Self::Udp => 17,
            Self::Tcp => 6,
        }
    }
    const fn pmp_opcode(self) -> u8 {
        match self {
            Self::Udp => 1,
            Self::Tcp => 2,
        }
    }
    const fn upnp(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }
}

/// Which protocol made a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Pcp,
    NatPmp,
    Upnp,
}

impl std::fmt::Display for Method {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pcp => "PCP",
            Self::NatPmp => "NAT-PMP",
            Self::Upnp => "UPnP-IGD",
        })
    }
}

/// Where a mapping is asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gateway {
    /// The router's PCP and NAT-PMP server: the default gateway, port [`PMP_PORT`].
    pub pmp: Option<SocketAddr>,
    /// Where the UPnP search is sent: [`SSDP`].
    pub ssdp: Option<SocketAddr>,
}

impl Gateway {
    /// The default gateway's PCP / NAT-PMP server, if this platform says which it is, and the
    /// SSDP multicast group.
    #[must_use]
    pub fn discover() -> Self {
        Self { pmp: default_gateway().map(|g| SocketAddr::new(IpAddr::V4(g), PMP_PORT)), ssdp: Some(SSDP) }
    }
}

/// The IPv4 default gateway: from `/proc/net/route` on Linux, `route -n get default` on macOS,
/// `GetBestRoute` to 0.0.0.0 (the default route, when its next hop is a router) on Windows.
#[must_use]
pub fn default_gateway() -> Option<Ipv4Addr> {
    #[cfg(windows)]
    return windows_default_gateway();
    #[cfg(not(windows))]
    {
        if let Ok(t) = std::fs::read_to_string("/proc/net/route") {
            return gateway_from_proc_route(&t);
        }
        if cfg!(target_os = "macos") {
            let out = std::process::Command::new("/sbin/route").args(["-n", "get", "default"]).output().ok()?;
            return gateway_from_route_get(&String::from_utf8_lossy(&out.stdout));
        }
        None
    }
}

/// The next hop of the IP helper's best route to 0.0.0.0, when it is a router (Windows).
#[cfg(windows)]
fn windows_default_gateway() -> Option<Ipv4Addr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW, MIB_IPROUTE_TYPE_INDIRECT};
    let mut row = MIB_IPFORWARDROW::default();
    // SAFETY: an out-pointer to a row of this frame; destination 0.0.0.0, any source.
    if unsafe { GetBestRoute(0, 0, &mut row) } != 0 {
        return None;
    }
    // SAFETY: both fields of the union are the same 32-bit route type.
    let indirect = unsafe { row.Anonymous1.dwForwardType } == MIB_IPROUTE_TYPE_INDIRECT as u32;
    // The next hop is an IPv4 address in network order, as it lies in memory.
    let hop = Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes());
    (indirect && !hop.is_unspecified()).then_some(hop)
}

/// The gateway of the first default route (destination 0, flags with `RTF_GATEWAY`) in the text of
/// `/proc/net/route`, whose addresses are hex of the address bytes read as a little-endian word.
#[cfg_attr(windows, allow(dead_code))]
fn gateway_from_proc_route(t: &str) -> Option<Ipv4Addr> {
    t.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let (dest, gw, flags) = (f.get(1)?, f.get(2)?, u16::from_str_radix(f.get(3)?, 16).ok()?);
        if *dest != "00000000" || flags & 0x2 == 0 {
            return None;
        }
        let g = u32::from_str_radix(gw, 16).ok()?;
        (g != 0).then(|| Ipv4Addr::from(g.to_le_bytes()))
    })
}

/// The `gateway:` line of `route -n get default` (macOS).
#[cfg_attr(windows, allow(dead_code))]
fn gateway_from_route_get(t: &str) -> Option<Ipv4Addr> {
    t.lines().find_map(|l| l.trim().strip_prefix("gateway:")).and_then(|g| g.trim().parse().ok())
}

/// Whether a tab on the Internet can reach `ip`: not private, shared (carrier-grade NAT), loopback,
/// link-local, unspecified, broadcast or multicast; for IPv6, not unique-local or link-local.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Whether `ip` is on this host's own networks: where a UPnP device may be.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local() || a.is_loopback(),
        IpAddr::V6(a) => a.is_loopback() || (a.segments()[0] & 0xffc0) == 0xfe80 || (a.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn err(kind: ErrorKind, what: impl Into<String>) -> io::Error {
    io::Error::new(kind, what.into())
}

/// The address this host sends from toward `to`.
fn local_toward(to: SocketAddr) -> io::Result<IpAddr> {
    let s = UdpSocket::bind(if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    s.connect(to)?;
    Ok(s.local_addr()?.ip())
}

/// One mapping as the router granted it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Granted {
    external: SocketAddr,
    lifetime: Duration,
}

/// How to ask again (renew) or remove one mapping.
#[derive(Clone, Debug)]
enum Way {
    Pcp { server: SocketAddr, client: Ipv4Addr, nonce: [u8; 12] },
    NatPmp { server: SocketAddr },
    Upnp { control: Url, service: String, client: Ipv4Addr },
}

/// What a lease holds now.
struct State {
    external: SocketAddr,
    /// The last renewal's failure, if the last one failed.
    error: Option<String>,
    stop: bool,
}

/// A mapping kept open: renewed at half its lifetime by its own thread, removed when dropped.
pub struct Lease {
    method: Method,
    protocol: Protocol,
    internal: u16,
    state: Arc<(Mutex<State>, Condvar)>,
    thread: Option<JoinHandle<()>>,
    /// Its entry among the mappings removed when a signal ends the process.
    live: u64,
}

impl Lease {
    /// The public address and port the router forwards to this host's port, as last granted.
    #[must_use]
    pub fn external(&self) -> SocketAddr {
        self.lock().external
    }

    /// Which protocol made the mapping.
    #[must_use]
    pub fn method(&self) -> Method {
        self.method
    }

    /// The last renewal's failure, while the mapping is not renewed.
    #[must_use]
    pub fn error(&self) -> Option<String> {
        self.lock().error.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Lease({} {:?} {} -> {})", self.method, self.protocol, self.internal, self.external())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.lock().stop = true;
        self.state.1.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // Only now, removed: a signal while the thread removes it asks the router once more.
        on_signal::forget(self.live);
    }
}

/// Map this host's `protocol` port `internal` (bound on `bind_ip`, or on every address if
/// unspecified) to a public address through `gw`: PCP, then NAT-PMP, then UPnP-IGD. The lease, or
/// why each way failed.
pub fn map(gw: &Gateway, protocol: Protocol, bind_ip: IpAddr, internal: u16) -> Result<Lease, String> {
    on_signal::watch().map_err(|e| format!("cannot watch for the signals that end this process (to remove a mapping first): {e}"))?;
    let mut why = Vec::new();
    if let Some(server) = gw.pmp {
        match map_pcp_or_pmp(server, protocol, bind_ip, internal) {
            Ok((method, way, g)) => return Ok(lease(method, way, protocol, internal, g)),
            Err(e) => why.push(format!("PCP/NAT-PMP at {server}: {e}")),
        }
    } else {
        why.push("PCP/NAT-PMP: no default gateway known".into());
    }
    if let Some(ssdp) = gw.ssdp {
        match map_upnp(ssdp, protocol, bind_ip, internal) {
            Ok((way, g)) => return Ok(lease(Method::Upnp, way, protocol, internal, g)),
            Err(e) => why.push(format!("UPnP-IGD: {e}")),
        }
    }
    Err(why.join("; "))
}

fn lease(method: Method, way: Way, protocol: Protocol, internal: u16, g: Granted) -> Lease {
    let state = Arc::new((Mutex::new(State { external: g.external, error: None, stop: false }), Condvar::new()));
    let live = on_signal::remember(way.clone(), protocol, internal, state.clone());
    let s = state.clone();
    let thread = std::thread::Builder::new().name("pqtlsn-portmap".into()).spawn(move || keep(&s, &way, protocol, internal, g)).ok();
    Lease { method, protocol, internal, state, thread, live }
}

/// The mappings this process holds, removed when SIGINT, SIGTERM or SIGHUP ends it (on Windows the
/// console's Ctrl-C, Ctrl-Break, close and shutdown events): a prover that opted in to mapping and is
/// stopped by Ctrl-C (or by its service manager) would otherwise leave the router forwarding to it
/// for the rest of the lease ([`LIFETIME`], two hours). What cannot be caught (SIGKILL,
/// `taskkill /F`) leaves the mapping to expire.
///
/// The signals are taken by a thread of its own ([`watch`], started by the first [`map`]): it asks
/// the router to remove every live mapping, each on a thread of its own and by the request that
/// made it, waits at most [`SIGNAL_CLEANUP`] for the answers, and then ends the process by the
/// signal's default action (so its parent sees it die of that signal, as before). A second signal
/// meanwhile runs the default action at once. A signal this process inherited as ignored (`nohup`,
/// a shell's background job) stays ignored.
///
/// On Windows the system runs the console control handlers on a thread of its own, one event at a
/// time: a handler that waited for the router would hold back a second Ctrl-C until it returned.
/// So the first Ctrl-C or Ctrl-Break is answered at once (handled) and the mappings are removed on
/// a thread of their own, which then ends the process as the default handler would
/// (STATUS_CONTROL_C_EXIT); one meanwhile is passed on to the default handler, which ends the
/// process at once. Closing the console and shutdown end the process as soon as a handler returns
/// (within the system's few seconds), so for those the handler removes the mappings itself before
/// passing the event on. A process started with Ctrl-C disabled gets no Ctrl-C event, as a Unix one
/// that inherited SIGINT ignored. Logoff is left alone: only a service is sent it, and a service
/// outlives a user's logoff.
mod on_signal {
    use super::{remove, Protocol, State, Way, SIGNAL_CLEANUP};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex, PoisonError};
    use std::time::Instant;

    struct Live {
        id: u64,
        way: Way,
        protocol: Protocol,
        internal: u16,
        state: Arc<(Mutex<State>, Condvar)>,
    }

    static LIVE: Mutex<Vec<Live>> = Mutex::new(Vec::new());
    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn live() -> std::sync::MutexGuard<'static, Vec<Live>> {
        LIVE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn remember(way: Way, protocol: Protocol, internal: u16, state: Arc<(Mutex<State>, Condvar)>) -> u64 {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        live().push(Live { id, way, protocol, internal, state });
        id
    }

    pub(super) fn forget(id: u64) {
        live().retain(|l| l.id != id);
    }

    /// Ask the router to remove every live mapping, each on a thread of its own, and wait at most
    /// [`SIGNAL_CLEANUP`]: how many it confirmed removed, of how many.
    #[cfg_attr(not(any(unix, windows)), allow(dead_code))]
    fn remove_all() -> (usize, usize) {
        let all: Vec<(Way, Protocol, u16, u16)> = live()
            .iter()
            .map(|l| (l.way.clone(), l.protocol, l.internal, l.state.0.lock().unwrap_or_else(PoisonError::into_inner).external.port()))
            .collect();
        let n = all.len();
        let (tx, rx) = std::sync::mpsc::channel();
        for (way, protocol, internal, port) in all {
            let tx = tx.clone();
            let _ = std::thread::Builder::new().name("pqtlsn-portmap-exit".into()).spawn(move || {
                let _ = tx.send(remove(&way, protocol, internal, port).is_ok());
            });
        }
        drop(tx);
        let until = Instant::now() + SIGNAL_CLEANUP;
        let mut removed = 0;
        for _ in 0..n {
            match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(ok) => removed += usize::from(ok),
                Err(_) => break,
            }
        }
        (removed, n)
    }

    /// Start taking the signals, once per process; the first call's outcome every time.
    #[cfg(unix)]
    pub(super) fn watch() -> std::io::Result<()> {
        static WATCHING: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
        WATCHING.get_or_init(|| start().map_err(|e| e.to_string())).clone().map_err(std::io::Error::other)
    }

    #[cfg(windows)]
    pub(super) fn watch() -> std::io::Result<()> {
        static WATCHING: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
        WATCHING
            .get_or_init(|| {
                // SAFETY: `on_console_event` is a 'static function of the handler's signature.
                if unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_console_event), 1) } == 0 {
                    Err(std::io::Error::last_os_error().to_string())
                } else {
                    Ok(())
                }
            })
            .clone()
            .map_err(std::io::Error::other)
    }

    /// The console control handler (module documentation). TRUE: handled, the process goes on;
    /// FALSE passes the event on to the next handler, the default one, which ends the process.
    #[cfg(windows)]
    unsafe extern "system" fn on_console_event(event: u32) -> windows_sys::core::BOOL {
        use std::sync::atomic::AtomicBool;
        use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_SHUTDOWN_EVENT};
        static TAKEN: AtomicBool = AtomicBool::new(false);
        let (name, ends_on_return) = match event {
            CTRL_C_EVENT => ("Ctrl-C", false),
            CTRL_BREAK_EVENT => ("Ctrl-Break", false),
            CTRL_CLOSE_EVENT => ("the console closing", true),
            CTRL_SHUTDOWN_EVENT => ("shutdown", true),
            _ => return 0,
        };
        if TAKEN.swap(true, Ordering::AcqRel) {
            return 0;
        }
        if ends_on_return {
            clean_up(name);
            return 0;
        }
        let spawned = std::thread::Builder::new().name("pqtlsn-portmap-exit".into()).spawn(move || {
            clean_up(name);
            // As the default handler ends a process on Ctrl-C or Ctrl-Break.
            const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;
            std::process::exit(STATUS_CONTROL_C_EXIT as i32);
        });
        // No thread to do it: pass the event on, and the process ends without removing them.
        i32::from(spawned.is_ok())
    }

    /// Remove the mappings and say so (`name`: what ends the process).
    #[cfg(windows)]
    fn clean_up(name: &str) {
        let (removed, n) = remove_all();
        if n > 0 {
            // Not eprintln!: a panic here, across the system's call, would abort the process.
            let _ = std::io::Write::write_fmt(
                &mut std::io::stderr(),
                format_args!("{name}: the router removed {removed} of this host's {n} port mappings; exiting\n"),
            );
        }
    }

    #[cfg(not(any(unix, windows)))]
    pub(super) fn watch() -> std::io::Result<()> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no way to remove a mapping when this process is stopped on this platform"))
    }

    #[cfg(unix)]
    fn start() -> std::io::Result<()> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        use std::sync::atomic::AtomicBool;
        let taken: Vec<i32> = [SIGINT, SIGTERM, SIGHUP].into_iter().filter(|s| !ignored(*s)).collect();
        if taken.is_empty() {
            return Ok(());
        }
        let caught = Arc::new(AtomicBool::new(false));
        for &sig in &taken {
            // In this order in the handler: a signal after the first runs its default action at
            // once, before the flag the first one set is looked at again.
            signal_hook::flag::register_conditional_default(sig, caught.clone())?;
            signal_hook::flag::register(sig, caught.clone())?;
        }
        let mut signals = signal_hook::iterator::Signals::new(&taken)?;
        std::thread::Builder::new().name("pqtlsn-portmap-signals".into()).spawn(move || {
            let Some(sig) = signals.forever().next() else { return };
            let (removed, n) = remove_all();
            if n > 0 {
                let name = signal_hook::low_level::signal_name(sig).unwrap_or("a signal");
                eprintln!("{name}: the router removed {removed} of this host's {n} port mappings; exiting");
            }
            let _ = signal_hook::low_level::emulate_default_handler(sig);
            // The default action of these three ends the process; should it not have:
            signal_hook::low_level::exit(128 + sig);
        })?;
        Ok(())
    }

    /// Whether `sig` is ignored now: as this process inherited it (`nohup`, or a shell's
    /// background job for SIGINT), since nothing here ignores a signal.
    #[cfg(unix)]
    fn ignored(sig: i32) -> bool {
        let mut old = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: with a null new action, sigaction(2) only writes the current one into `old`,
        // a zeroed (valid) `struct sigaction` this frame owns.
        let r = unsafe { libc::sigaction(sig, std::ptr::null(), old.as_mut_ptr()) };
        // SAFETY: zero-initialised and, on success, written by the kernel: a valid value either way.
        r == 0 && unsafe { old.assume_init() }.sa_sigaction == libc::SIG_IGN
    }
}

/// The lease's thread: renew at half the granted lifetime (a permanent UPnP mapping is never
/// renewed), and remove the mapping once stopped.
fn keep(state: &(Mutex<State>, Condvar), way: &Way, protocol: Protocol, internal: u16, mut g: Granted) {
    loop {
        let wait = if g.lifetime.is_zero() { Duration::from_secs(3600) } else { (g.lifetime / 2).max(Duration::from_secs(2)) };
        let until = Instant::now() + wait;
        let mut s = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        while !s.stop && Instant::now() < until {
            s = state.1.wait_timeout(s, until.saturating_duration_since(Instant::now())).unwrap_or_else(PoisonError::into_inner).0;
        }
        if s.stop {
            drop(s);
            let _ = remove(way, protocol, internal, g.external.port());
            return;
        }
        drop(s);
        if g.lifetime.is_zero() {
            continue;
        }
        let renewed = renew(way, protocol, internal, &g);
        let mut s = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        match renewed {
            Ok(n) => {
                s.external = n.external;
                s.error = None;
                g = n;
            }
            Err(e) => {
                s.error = Some(e.to_string());
                // Try again soon rather than at the lease's end.
                g.lifetime = g.lifetime.min(Duration::from_secs(60));
            }
        }
    }
}

fn renew(way: &Way, protocol: Protocol, internal: u16, g: &Granted) -> io::Result<Granted> {
    match way {
        Way::Pcp { server, client, nonce } => pcp_map(*server, *client, nonce, protocol, internal, g.external.port(), LIFETIME),
        Way::NatPmp { server } => {
            let (port, lifetime) = pmp_map(*server, protocol, internal, g.external.port(), LIFETIME)?;
            Ok(Granted { external: SocketAddr::new(g.external.ip(), port), lifetime })
        }
        Way::Upnp { control, service, client } => {
            upnp_add(control, service, protocol, *client, internal, g.external.port(), g.lifetime)?;
            Ok(g.clone())
        }
    }
}

fn remove(way: &Way, protocol: Protocol, internal: u16, external_port: u16) -> io::Result<()> {
    match way {
        Way::Pcp { server, client, nonce } => pcp_map(*server, *client, nonce, protocol, internal, external_port, Duration::ZERO).map(|_| ()),
        Way::NatPmp { server } => pmp_map(*server, protocol, internal, 0, Duration::ZERO).map(|_| ()),
        Way::Upnp { control, service, .. } => {
            let args = format!(
                "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external_port}</NewExternalPort><NewProtocol>{}</NewProtocol>",
                protocol.upnp()
            );
            soap(control, service, "DeletePortMapping", &args).map(|_| ())
        }
    }
}

// --- PCP and NAT-PMP --------------------------------------------------------------------------

/// Send `req` to `server` and return the first answer from it that `accept` takes, retransmitting
/// at 250 ms, doubling, [`UDP_TRIES`] times.
fn exchange(server: SocketAddr, req: &[u8], mut accept: impl FnMut(&[u8]) -> Option<io::Result<()>>) -> io::Result<Vec<u8>> {
    let s = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    s.connect(server)?;
    let mut buf = [0u8; 1100];
    let mut wait = Duration::from_millis(250);
    for _ in 0..UDP_TRIES {
        s.send(req)?;
        let until = Instant::now() + wait;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            s.set_read_timeout(Some(left))?;
            match s.recv(&mut buf) {
                Ok(n) => match accept(&buf[..n]) {
                    Some(Ok(())) => return Ok(buf[..n].to_vec()),
                    Some(Err(e)) => return Err(e),
                    None => {}
                },
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                // An ICMP port unreachable: nothing listens there.
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    return Err(err(ErrorKind::ConnectionRefused, "nothing answers on its port 5351"))
                }
                Err(e) => return Err(e),
            }
        }
        wait *= 2;
    }
    Err(err(ErrorKind::TimedOut, "no answer"))
}

/// The IPv4-mapped IPv6 form PCP carries addresses in.
fn mapped(a: Ipv4Addr) -> [u8; 16] {
    a.to_ipv6_mapped().octets()
}

/// A NAT-PMP server answered a PCP request: it speaks version 0 only (RFC 6887 section 9).
#[derive(Debug)]
struct SpeaksNatPmp;

impl std::fmt::Display for SpeaksNatPmp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the router speaks NAT-PMP")
    }
}

impl std::error::Error for SpeaksNatPmp {}

/// PCP's MAP request for `internal`, suggesting `external_port`, for `lifetime` (zero: remove it):
/// what was granted.
fn pcp_map(
    server: SocketAddr,
    client: Ipv4Addr,
    nonce: &[u8; 12],
    protocol: Protocol,
    internal: u16,
    external_port: u16,
    lifetime: Duration,
) -> io::Result<Granted> {
    let mut req = Vec::with_capacity(60);
    req.extend_from_slice(&[2, 1, 0, 0]);
    req.extend_from_slice(&u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX).to_be_bytes());
    req.extend_from_slice(&mapped(client));
    req.extend_from_slice(nonce);
    req.extend_from_slice(&[protocol.iana(), 0, 0, 0]);
    req.extend_from_slice(&internal.to_be_bytes());
    req.extend_from_slice(&external_port.to_be_bytes());
    req.extend_from_slice(&mapped(Ipv4Addr::UNSPECIFIED));
    let r = exchange(server, &req, |r| {
        if r.len() >= 4 && r[0] == 0 {
            return Some(Err(io::Error::other(SpeaksNatPmp)));
        }
        // Only the answer to this request: a MAP response for this nonce, protocol and port.
        (r.len() >= 60 && r[0] == 2 && r[1] == 0x81 && &r[24..36] == nonce && r[36] == protocol.iana() && r[40..42] == internal.to_be_bytes())
            .then_some(Ok(()))
    })?;
    if r[3] != 0 {
        return Err(err(ErrorKind::Other, format!("refused with PCP result {}", r[3])));
    }
    let lifetime = Duration::from_secs(u64::from(u32::from_be_bytes(r[4..8].try_into().expect("4 bytes"))));
    let port = u16::from_be_bytes([r[42], r[43]]);
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&r[44..60]).expect("16 bytes"));
    let ip = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
    Ok(Granted { external: SocketAddr::new(ip, port), lifetime })
}

/// NAT-PMP's map request (zero lifetime: remove it): the external port and the lifetime granted.
fn pmp_map(server: SocketAddr, protocol: Protocol, internal: u16, external_port: u16, lifetime: Duration) -> io::Result<(u16, Duration)> {
    let op = protocol.pmp_opcode();
    let mut req = vec![0, op, 0, 0];
    req.extend_from_slice(&internal.to_be_bytes());
    req.extend_from_slice(&external_port.to_be_bytes());
    req.extend_from_slice(&u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX).to_be_bytes());
    let r = exchange(server, &req, |r| (r.len() >= 16 && r[0] == 0 && r[1] == 128 + op && r[8..10] == internal.to_be_bytes()).then_some(Ok(())))?;
    let result = u16::from_be_bytes([r[2], r[3]]);
    if result != 0 {
        return Err(err(ErrorKind::Other, format!("refused with NAT-PMP result {result}")));
    }
    Ok((u16::from_be_bytes([r[10], r[11]]), Duration::from_secs(u64::from(u32::from_be_bytes(r[12..16].try_into().expect("4 bytes"))))))
}

/// NAT-PMP's external address.
fn pmp_external(server: SocketAddr) -> io::Result<Ipv4Addr> {
    let r = exchange(server, &[0, 0], |r| (r.len() >= 12 && r[0] == 0 && r[1] == 128).then_some(Ok(())))?;
    let result = u16::from_be_bytes([r[2], r[3]]);
    if result != 0 {
        return Err(err(ErrorKind::Other, format!("refused with NAT-PMP result {result}")));
    }
    Ok(Ipv4Addr::new(r[8], r[9], r[10], r[11]))
}

/// The client address a mapping names: the bound one, or the one this host reaches `to` from.
fn client_v4(bind_ip: IpAddr, to: SocketAddr) -> io::Result<Ipv4Addr> {
    let ip = if bind_ip.is_unspecified() { local_toward(to)? } else { bind_ip };
    match ip {
        IpAddr::V4(a) => Ok(a),
        IpAddr::V6(a) => a.to_ipv4_mapped().ok_or_else(|| err(ErrorKind::Unsupported, "an IPv6 endpoint has no NAT to map through")),
    }
}

fn map_pcp_or_pmp(server: SocketAddr, protocol: Protocol, bind_ip: IpAddr, internal: u16) -> io::Result<(Method, Way, Granted)> {
    let client = client_v4(bind_ip, server)?;
    let mut nonce = [0u8; 12];
    pqtlsn_crypto::rng::os_random(&mut nonce);
    match pcp_map(server, client, &nonce, protocol, internal, internal, LIFETIME) {
        Ok(g) => {
            let way = Way::Pcp { server, client, nonce };
            public_or_remove(&way, protocol, internal, g).map(|g| (Method::Pcp, way, g))
        }
        Err(e) if e.get_ref().is_some_and(|i| i.is::<SpeaksNatPmp>()) => {
            let (port, lifetime) = pmp_map(server, protocol, internal, internal, LIFETIME)?;
            let way = Way::NatPmp { server };
            let g = match pmp_external(server) {
                Ok(ip) => Granted { external: SocketAddr::new(IpAddr::V4(ip), port), lifetime },
                Err(e) => {
                    let _ = remove(&way, protocol, internal, port);
                    return Err(e);
                }
            };
            public_or_remove(&way, protocol, internal, g).map(|g| (Method::NatPmp, way, g))
        }
        Err(e) => Err(e),
    }
}

/// `g` if its address is public; otherwise the mapping is removed and refused.
fn public_or_remove(way: &Way, protocol: Protocol, internal: u16, g: Granted) -> io::Result<Granted> {
    if is_public(g.external.ip()) && g.external.port() != 0 {
        return Ok(g);
    }
    let _ = remove(way, protocol, internal, g.external.port());
    Err(err(
        ErrorKind::AddrNotAvailable,
        format!("the router's public side is {}, which no tab can reach (the router is behind another NAT)", g.external),
    ))
}

// --- UPnP-IGD -----------------------------------------------------------------------------------

/// An `http://` URL as UPnP devices give them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Url {
    host: IpAddr,
    port: u16,
    path: String,
}

impl Url {
    /// `http://<IP literal>[:port][/path]`; a device named by a host name is not followed.
    fn parse(s: &str) -> Option<Self> {
        let rest = s.trim().strip_prefix("http://")?;
        let (authority, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, p) = v6.split_once(']')?;
            (h.parse::<Ipv6Addr>().ok().map(IpAddr::V6)?, p.strip_prefix(':').map_or(Some(80), |p| p.parse().ok())?)
        } else {
            let (h, p) = authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p)));
            (h.parse::<Ipv4Addr>().ok().map(IpAddr::V4)?, p.map_or(Some(80), |p| p.parse().ok())?)
        };
        Some(Self { host, port, path: path.to_string() })
    }

    /// `reference` (absolute, or a path) resolved against this URL.
    fn join(&self, reference: &str) -> Option<Self> {
        let r = reference.trim();
        if r.starts_with("http://") {
            return Self::parse(r);
        }
        let path = if r.starts_with('/') {
            r.to_string()
        } else {
            let dir = self.path.rfind('/').map_or("/", |i| &self.path[..=i]);
            format!("{dir}{r}")
        };
        Some(Self { path, ..self.clone() })
    }

    fn addr(&self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }
}

/// One HTTP/1.1 exchange with a UPnP device (`Connection: close`): the status and the body
/// (chunked or not), at most [`HTTP_MAX`] bytes, within [`HTTP_TIMEOUT`].
fn http(url: &Url, method: &str, headers: &[(&str, &str)], body: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let mut s = TcpStream::connect_timeout(&url.addr(), HTTP_TIMEOUT)?;
    let deadline = Instant::now() + HTTP_TIMEOUT;
    s.set_write_timeout(Some(HTTP_TIMEOUT))?;
    let mut req = format!("{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n", url.path, url.addr(), body.len());
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())?;
    s.write_all(body)?;
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(err(ErrorKind::TimedOut, "the device did not finish its answer"));
        }
        s.set_read_timeout(Some(left))?;
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                got.extend_from_slice(&buf[..n]);
                if got.len() > HTTP_MAX {
                    return Err(err(ErrorKind::InvalidData, "the device's answer is too long"));
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let end = got.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| err(ErrorKind::InvalidData, "no end to the answer's head"))?;
    let head = String::from_utf8_lossy(&got[..end]).to_string();
    let mut body = got[end + 4..].to_vec();
    let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| err(ErrorKind::InvalidData, "no status"))?;
    let chunked = head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if chunked {
        body = dechunk(&body).ok_or_else(|| err(ErrorKind::InvalidData, "a malformed chunked body"))?;
    }
    Ok((status, body))
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&b[..eol]).ok()?.split(';').next()?.trim(), 16).ok()?;
        b = &b[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

/// The text of the first `<name>` element in `xml` (any namespace prefix), trimmed.
fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let mut from = 0;
    while let Some(i) = xml[from..].find('<').map(|i| from + i) {
        let rest = &xml[i + 1..];
        let end = rest.find('>')?;
        let open = &rest[..end];
        let local = open.split_whitespace().next().unwrap_or("").rsplit(':').next().unwrap_or("");
        if local == name && !open.starts_with('/') && !open.ends_with('/') {
            let body = &rest[end + 1..];
            let close = body.find("</")?;
            return Some(body[..close].trim());
        }
        from = i + 1;
    }
    None
}

/// The services, in order of preference, whose `AddPortMapping` maps a port.
const SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

/// The control URL and service type of the best port-mapping service a description lists.
fn control_url(description: &str, location: &Url) -> Option<(Url, String)> {
    let base = tag(description, "URLBase").and_then(Url::parse).unwrap_or_else(|| location.clone());
    let services: Vec<&str> = description.split("<service>").skip(1).map(|s| s.split("</service>").next().unwrap_or(s)).collect();
    SERVICES.iter().find_map(|want| {
        services.iter().find(|s| tag(s, "serviceType") == Some(want)).and_then(|s| Some((base.join(tag(s, "controlURL")?)?, (*want).to_string())))
    })
}

/// Search for an Internet gateway device by SSDP at `ssdp`: the first answer whose `LOCATION` is
/// an `http://` URL at the address that answered, on this host's own networks.
fn ssdp_search(ssdp: SocketAddr) -> io::Result<Url> {
    let s = UdpSocket::bind("0.0.0.0:0")?;
    let _ = s.set_multicast_ttl_v4(2);
    for st in ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"] {
        let m = format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: {st}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n\r\n");
        s.send_to(m.as_bytes(), ssdp)?;
    }
    let until = Instant::now() + SSDP_WAIT;
    let mut buf = [0u8; 2048];
    let mut refused = None;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(refused.unwrap_or_else(|| err(ErrorKind::TimedOut, "no gateway answered the SSDP search")));
        }
        s.set_read_timeout(Some(left))?;
        let (n, from) = match s.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e),
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        let Some(location) = text
            .lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("location")).map(|(_, v)| v.trim().to_string()))
        else {
            continue;
        };
        match Url::parse(&location) {
            Some(u) if u.host == from.ip() && is_local(u.host) => return Ok(u),
            _ => refused = Some(err(ErrorKind::PermissionDenied, format!("{from} answered with a LOCATION elsewhere ({location}): not followed"))),
        }
    }
}

/// A SOAP action on a UPnP service: the response body, or the device's error code.
fn soap(control: &Url, service: &str, action: &str, args: &str) -> io::Result<String> {
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>\r\n"
    );
    let soap_action = format!("\"{service}#{action}\"");
    let (status, resp) = http(control, "POST", &[("Content-Type", "text/xml; charset=\"utf-8\""), ("SOAPAction", &soap_action)], body.as_bytes())?;
    let text = String::from_utf8_lossy(&resp).to_string();
    if status == 200 {
        return Ok(text);
    }
    Err(io::Error::other(UpnpError { action: action.to_string(), status, code: tag(&text, "errorCode").and_then(|c| c.parse().ok()) }))
}

/// A UPnP device refused an action.
#[derive(Debug)]
struct UpnpError {
    action: String,
    status: u16,
    /// The `errorCode` of its SOAP fault (718: the external port is taken; 725: only permanent
    /// mappings).
    code: Option<u32>,
}

impl std::fmt::Display for UpnpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: HTTP {}", self.action, self.status)?;
        self.code.map_or(Ok(()), |c| write!(f, ", UPnP error {c}"))
    }
}

impl std::error::Error for UpnpError {}

/// The UPnP error code of a failed [`soap`], if it carried one.
fn upnp_code(e: &io::Error) -> Option<u32> {
    e.get_ref()?.downcast_ref::<UpnpError>()?.code
}

fn upnp_add(control: &Url, service: &str, protocol: Protocol, client: Ipv4Addr, internal: u16, external: u16, lease: Duration) -> io::Result<()> {
    let args = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort><NewProtocol>{}</NewProtocol><NewInternalPort>{internal}</NewInternalPort><NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{DESCRIPTION}</NewPortMappingDescription><NewLeaseDuration>{}</NewLeaseDuration>",
        protocol.upnp(),
        lease.as_secs()
    );
    soap(control, service, "AddPortMapping", &args).map(|_| ())
}

fn map_upnp(ssdp: SocketAddr, protocol: Protocol, bind_ip: IpAddr, internal: u16) -> io::Result<(Way, Granted)> {
    let location = ssdp_search(ssdp)?;
    let (status, desc) = http(&location, "GET", &[], &[])?;
    if status != 200 {
        return Err(err(ErrorKind::Other, format!("the device description: HTTP {status}")));
    }
    let desc = String::from_utf8_lossy(&desc).to_string();
    let (control, service) =
        control_url(&desc, &location).ok_or_else(|| err(ErrorKind::Unsupported, "the device offers no WANIPConnection or WANPPPConnection"))?;
    if control.host != location.host {
        return Err(err(ErrorKind::PermissionDenied, format!("the device's control URL is on another host ({}): not followed", control.host)));
    }
    let client = client_v4(bind_ip, location.addr())?;
    let resp = soap(&control, &service, "GetExternalIPAddress", "")?;
    let ip: Ipv4Addr = tag(&resp, "NewExternalIPAddress")
        .and_then(|a| a.parse().ok())
        .ok_or_else(|| err(ErrorKind::InvalidData, "no external address from the device"))?;
    if !is_public(IpAddr::V4(ip)) {
        return Err(err(
            ErrorKind::AddrNotAvailable,
            format!("the router's public side is {ip}, which no tab can reach (the router is behind another NAT)"),
        ));
    }
    // The same external port as the internal one if it is free, else the next few; a router that
    // takes only permanent mappings (error 725) gets one, removed when the lease is dropped.
    let mut lease = LIFETIME;
    let mut last = err(ErrorKind::Other, "no port");
    let mut external = internal;
    for _ in 0..8 {
        match upnp_add(&control, &service, protocol, client, internal, external, lease) {
            Ok(()) => {
                let way = Way::Upnp { control, service, client };
                return Ok((way, Granted { external: SocketAddr::new(IpAddr::V4(ip), external), lifetime: lease }));
            }
            Err(e) if upnp_code(&e) == Some(725) && !lease.is_zero() => lease = Duration::ZERO,
            Err(e) if upnp_code(&e) == Some(718) => {
                external = external.checked_add(1).unwrap_or(1024);
                last = e;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_gateway_is_read_from_the_routing_table() {
        let proc = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                    eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
                    eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
        assert_eq!(gateway_from_proc_route(proc), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(gateway_from_proc_route("Iface\tDestination\tGateway\tFlags\neth0\t00000000\t00000000\t0001\n"), None);
        let route = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.50.1\n  interface: en0\n";
        assert_eq!(gateway_from_route_get(route), Some(Ipv4Addr::new(192, 168, 50, 1)));
        assert_eq!(gateway_from_route_get("route: writing to routing socket: not in table\n"), None);
    }

    #[test]
    fn public_addresses_are_told_from_nat_ones() {
        for p in ["203.0.113.7", "8.8.8.8", "2001:db8::1", "100.128.0.1", "100.63.255.255"] {
            assert!(is_public(p.parse().unwrap()), "{p}");
        }
        for n in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "0.1.2.3",
            "fd00::1",
            "fe80::1",
            "::1",
        ] {
            assert!(!is_public(n.parse().unwrap()), "{n}");
        }
    }

    /// Windows: the gateway `GetBestRoute` gives is one of the default routes `route print` lists
    /// (destination and mask 0.0.0.0, through a gateway), its address read in the right byte order.
    #[cfg(windows)]
    #[test]
    fn the_default_gateway_is_one_route_print_lists() {
        let out = std::process::Command::new("route").args(["print", "-4", "0.0.0.0"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let listed: Vec<Ipv4Addr> = text
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                (f.len() >= 3 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0").then(|| f[2].parse().ok()).flatten()
            })
            .collect();
        assert!(!listed.is_empty(), "no default route through a gateway:\n{text}");
        let g = default_gateway().unwrap_or_else(|| panic!("no gateway; route print lists {listed:?}"));
        assert!(listed.contains(&g), "{g} is not among {listed:?}");
    }

    #[test]
    fn a_description_names_its_control_url() {
        let loc = Url::parse("http://192.168.1.1:5000/rootDesc.xml").unwrap();
        let desc = "<root><device><serviceList>\
            <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3f</controlURL></service>\
            <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ppp</controlURL></service>\
            <service>\n <serviceType> urn:schemas-upnp-org:service:WANIPConnection:1 </serviceType>\n <controlURL>ctl/IPConn</controlURL></service>\
            </serviceList></device></root>";
        let (u, s) = control_url(desc, &loc).unwrap();
        assert_eq!(
            (u, s.as_str()),
            (Url { host: loc.host, port: 5000, path: "/ctl/IPConn".into() }, "urn:schemas-upnp-org:service:WANIPConnection:1")
        );
        assert!(control_url("<root></root>", &loc).is_none());
        assert_eq!(
            tag("<s:Body><u:R xmlns:u=\"x\"><NewExternalIPAddress>203.0.113.9</NewExternalIPAddress></u:R>", "NewExternalIPAddress"),
            Some("203.0.113.9")
        );
        assert_eq!(Url::parse("http://router.local/x"), None, "a host name is not followed");
        assert_eq!(dechunk(b"4\r\nabcd\r\n2;x=y\r\nef\r\n0\r\n\r\n").as_deref(), Some(&b"abcdef"[..]));
        assert_eq!(dechunk(b"9\r\nabc\r\n"), None);
    }
}
