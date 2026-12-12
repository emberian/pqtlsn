//! Wake-ups from the cluster's RPC websocket (`programSubscribe`, `accountSubscribe`): a client that
//! waits for an account to change (a pool prover for a request to open, a keeper for its request to
//! be answered) looks when it changes, not at its next poll.
//!
//! A subscription only says when to look. Whoever holds one still reads every account through the
//! ordinary reads ([`crate::chain::RpcChain`]) before acting on it, and keeps polling: slowly while
//! the subscription is live, at its own interval while it is not. The RPC provider is trusted for
//! the chain, but its websocket may be absent, refuse the subscription or drop; each of those is an
//! outage, handled here by reconnecting with a backoff (never a spin, never an end to the run) while
//! the poll carries on.
//!
//! The websocket of an endpoint ([`ws_endpoint`]) is the one Solana's own tools use: a validator on
//! this host serves it on the port after its RPC port (`solana-test-validator --rpc-port 8899`
//! answers websockets on 8900); an HTTPS endpoint at the same host, port and path (`wss://`), as
//! the public clusters and the hosted providers do. The connection is the RPC client's own: plain
//! TCP to a loopback validator, pqtlsn's TLS 1.3 to anything else, under the endpoint's roots; the
//! WebSocket framing over it is `tungstenite`'s (the crate the relay's wss listener already uses).

use crate::chain::{base58, Conn, Endpoint, Got, RpcChain};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The first wait before reconnecting a subscription that failed or dropped; doubled after each
/// failure in a row, up to [`BACKOFF_MAX`], and back to this after a subscription that held.
pub const BACKOFF: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A subscription that held this long counts as having held: the next failure waits [`BACKOFF`].
const HELD: Duration = Duration::from_secs(60);
/// How long the connection may be silent before it is pinged, and how long after an unanswered ping
/// it is taken for dead: a connection a middlebox dropped without a word is noticed within twice
/// this, and the subscription made again.
const PING_AFTER: Duration = Duration::from_secs(30);
/// Waiting for the websocket handshake and the subscription's confirmation.
const SETUP_TIMEOUT: Duration = Duration::from_secs(20);

/// What a subscription asks: its method and its parameters (JSON), as the RPC takes them.
#[derive(Clone, Debug)]
struct Ask {
    method: &'static str,
    params: serde_json::Value,
    /// How the operator is told what it waits for (`open pool requests`, `request X`).
    what: String,
}

/// The state a subscription's thread and its holder share.
#[derive(Default)]
struct State {
    /// Notifications received, and how many of them a wait has taken.
    notified: u64,
    taken: u64,
    /// Subscribed now.
    live: bool,
    /// Lines for the operator since the holder last took them: subscribed, dropped, back.
    events: Vec<String>,
    /// The holder dropped it: the thread ends.
    stop: bool,
    /// The socket of the connection now open, for the holder's drop to shut it down.
    socket: Option<TcpStream>,
}

struct Shared {
    state: Mutex<State>,
    cv: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn event(&self, line: String) {
        self.lock().events.push(line);
    }
}

/// A subscription kept open by its own thread for as long as it is held, made again after every
/// failure; dropping it ends the thread.
pub struct Subscription {
    shared: Arc<Shared>,
}

/// What [`Subscription::wait`] ended on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woken {
    /// A notification came since the last wait (or during this one).
    Notified,
    /// The time ran out with none.
    Timeout,
}

impl Subscription {
    /// Wake-ups for the accounts `program` owns that pass `filters` (`getProgramAccounts` filters,
    /// JSON) as they are created or written, at the chain's commitment: `programSubscribe` on the
    /// first of `chain`'s endpoints whose websocket takes it. `what` names them for the operator.
    #[must_use]
    pub fn program(chain: &RpcChain, program: &[u8; 32], filters: serde_json::Value, what: &str) -> Self {
        let params = serde_json::json!([base58(program), {"encoding": "base64", "commitment": chain.commitment().rpc(), "filters": filters}]);
        Self::start(chain, Ask { method: "programSubscribe", params, what: what.to_string() })
    }

    /// Wake-ups for the account `address` as it is written (or closed), at the chain's commitment:
    /// `accountSubscribe`.
    #[must_use]
    pub fn account(chain: &RpcChain, address: &[u8; 32], what: &str) -> Self {
        let params = serde_json::json!([base58(address), {"encoding": "base64", "commitment": chain.commitment().rpc()}]);
        Self::start(chain, Ask { method: "accountSubscribe", params, what: what.to_string() })
    }

    fn start(chain: &RpcChain, ask: Ask) -> Self {
        let shared = Arc::new(Shared { state: Mutex::new(State::default()), cv: Condvar::new() });
        let endpoints: Vec<Endpoint> = chain.endpoints().to_vec();
        let s = shared.clone();
        std::thread::Builder::new()
            .name("rpc-subscription".into())
            .spawn(move || keep(&s, &endpoints, &ask))
            .map_or_else(|e| shared.event(format!("no subscription: its thread did not start ({e}); polling")), drop);
        Self { shared }
    }

    /// Wait up to `timeout` for a notification, one that came since the last wait included. Every
    /// notification before the return is taken by it: notifications that come while the holder
    /// works on the last are one wake-up.
    pub fn wait(&self, timeout: Duration) -> Woken {
        let end = Instant::now() + timeout;
        let mut st = self.shared.lock();
        loop {
            if st.notified > st.taken {
                st.taken = st.notified;
                return Woken::Notified;
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Woken::Timeout;
            }
            st = self.shared.cv.wait_timeout(st, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    /// Whether the subscription is open now: its holder may then poll slowly.
    #[must_use]
    pub fn live(&self) -> bool {
        self.shared.lock().live
    }

    /// The lines for the operator since the last call: subscribed, dropped (and why), back.
    #[must_use]
    pub fn events(&self) -> Vec<String> {
        std::mem::take(&mut self.shared.lock().events)
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        st.stop = true;
        if let Some(s) = st.socket.take() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        drop(st);
        self.shared.cv.notify_all();
    }
}

/// The websocket of RPC endpoint `e`: a loopback validator's on the port after its RPC port, an
/// HTTPS endpoint's at its own host, port and path. With the URL a WebSocket handshake names.
#[must_use]
pub fn ws_endpoint(e: &Endpoint) -> Option<(Endpoint, String)> {
    match e {
        Endpoint::Loopback(addr) => {
            let (host, port) = addr.rsplit_once(':')?;
            let ws = format!("{host}:{}", port.parse::<u16>().ok()?.checked_add(1)?);
            Some((Endpoint::Loopback(ws.clone()), format!("ws://{ws}/")))
        }
        Endpoint::Https { host, port, path, .. } => Some((e.clone(), format!("wss://{host}:{port}{path}"))),
    }
}

/// The subscription's thread: subscribe on the first endpoint that takes it, read its
/// notifications until it drops, then wait out the backoff and subscribe again; until the holder
/// drops it.
fn keep(shared: &Shared, endpoints: &[Endpoint], ask: &Ask) {
    let mut backoff = BACKOFF;
    let mut said_down = false;
    loop {
        let mut why = Vec::new();
        for e in endpoints {
            if shared.lock().stop {
                return;
            }
            let Some((ws, url)) = ws_endpoint(e) else { continue };
            let started = Instant::now();
            match session(shared, &ws, &url, ask) {
                Ok(()) => return,
                Err(Ended::Before(err)) => why.push(format!("{url}: {err}")),
                Err(Ended::After(err)) => {
                    // It held: subscribed, then dropped.
                    if started.elapsed() >= HELD {
                        backoff = BACKOFF;
                    }
                    why.push(format!("{url}: dropped ({err})"));
                    said_down = false;
                }
            }
        }
        if shared.lock().stop {
            return;
        }
        if !said_down {
            shared.event(format!(
                "no subscription to {} ({}): polling, subscribing again in {} s",
                ask.what,
                if why.is_empty() { "no endpoint has a websocket".to_string() } else { why.join("; ") },
                backoff.as_secs()
            ));
            said_down = true;
        }
        let st = shared.lock();
        let _ = shared.cv.wait_timeout_while(st, backoff, |s| !s.stop);
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// How a subscription's connection ended: before its subscription was confirmed, or after.
enum Ended {
    Before(String),
    After(String),
}

/// One connection: the handshake, the subscription, its notifications until it drops (`Err`) or
/// the holder stops it (`Ok`).
fn session(shared: &Shared, ws: &Endpoint, url: &str, ask: &Ask) -> Result<(), Ended> {
    let before = |e: &dyn std::fmt::Display| Ended::Before(e.to_string());
    let conn = Conn::open(ws).map_err(|e| before(&e))?;
    let socket = conn.socket().try_clone().map_err(|e| before(&e))?;
    socket.set_read_timeout(Some(SETUP_TIMEOUT)).map_err(|e| before(&e))?;
    {
        let mut st = shared.lock();
        if st.stop {
            return Ok(());
        }
        st.socket = Some(socket.try_clone().map_err(|e| before(&e))?);
    }
    let r = subscribed(shared, Io { conn, socket, pending: Vec::new(), at: 0, idle: None }, url, ask);
    let mut st = shared.lock();
    st.socket = None;
    st.live = false;
    if st.stop {
        return Ok(());
    }
    drop(st);
    r
}

fn subscribed(shared: &Shared, io: Io, url: &str, ask: &Ask) -> Result<(), Ended> {
    use tungstenite::Message;
    let (mut ws, _) = tungstenite::client::client(url, io).map_err(|e| Ended::Before(format!("websocket handshake: {e}")))?;
    let call = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": ask.method, "params": ask.params});
    ws.send(Message::text(call.to_string())).map_err(|e| Ended::Before(e.to_string()))?;
    // The confirmation: the subscription's id, or the endpoint's error.
    let id = loop {
        let m = ws.read().map_err(|e| Ended::Before(e.to_string()))?;
        let Message::Text(t) = m else { continue };
        let v: serde_json::Value = serde_json::from_str(t.as_str()).map_err(|_| Ended::Before("an answer that is not JSON".into()))?;
        if v["id"] == 1 {
            if let Some(id) = v["result"].as_u64() {
                break id;
            }
            return Err(Ended::Before(format!("{} refused: {}", ask.method, v["error"])));
        }
    };
    {
        let mut st = shared.lock();
        st.live = true;
        st.events.push(format!("subscribed to {} at {url}: a change wakes the next look", ask.what));
    }
    // From here a quiet connection gives `WouldBlock` after [`PING_AFTER`] (nothing taken from it),
    // so that it is pinged and a dead one noticed.
    ws.get_mut().idle = Some(PING_AFTER);
    let after = |e: &dyn std::fmt::Display| Ended::After(e.to_string());
    let mut pinged: Option<Instant> = None;
    loop {
        let m = match ws.read() {
            Ok(m) => m,
            Err(tungstenite::Error::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if shared.lock().stop {
                    return Ok(());
                }
                if pinged.is_some_and(|t| t.elapsed() >= PING_AFTER) {
                    return Err(Ended::After(format!("no answer to a ping in {} s", PING_AFTER.as_secs())));
                }
                ws.send(Message::Ping(Default::default())).map_err(|e| after(&e))?;
                pinged.get_or_insert_with(Instant::now);
                continue;
            }
            Err(e) => return Err(after(&e)),
        };
        pinged = None;
        match m {
            Message::Text(t) => {
                let v: serde_json::Value = serde_json::from_str(t.as_str()).unwrap_or_default();
                if v["params"]["subscription"].as_u64() == Some(id) {
                    shared.lock().notified += 1;
                    shared.cv.notify_all();
                }
            }
            Message::Close(c) => return Err(Ended::After(c.map_or_else(|| "closed".to_string(), |c| format!("closed: {}", c.reason)))),
            _ => {}
        }
    }
}

/// An RPC connection as the byte stream a WebSocket runs over: the plain or TLS reads of [`Conn`],
/// what one read gave beyond what was asked kept for the next. With `idle`, a read that finds
/// nothing on the connection for that long gives `WouldBlock` having taken nothing (a TLS record
/// is read only once its first byte is there, and then whole); without, it waits as the socket's
/// timeout says.
struct Io {
    conn: Conn,
    socket: TcpStream,
    pending: Vec<u8>,
    at: usize,
    idle: Option<Duration>,
}

impl Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.at == self.pending.len() {
            if let Some(idle) = self.idle {
                self.socket.set_read_timeout(Some(idle))?;
                match self.socket.peek(&mut [0u8; 1]) {
                    Ok(_) => {}
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                        return Err(std::io::ErrorKind::WouldBlock.into())
                    }
                    Err(e) => return Err(e),
                }
                self.socket.set_read_timeout(Some(SETUP_TIMEOUT))?;
            }
            match self.conn.read().map_err(|e| std::io::Error::other(e.to_string()))? {
                Got::Bytes(b) => (self.pending, self.at) = (b, 0),
                Got::Control => {}
                Got::End { .. } => return Ok(0),
            }
        }
        let n = buf.len().min(self.pending.len() - self.at);
        buf[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl Write for Io {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.conn.write(buf).map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{Cluster, Commitment};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A loopback RPC endpoint whose websocket (its port plus one) runs `serve` on each connection
    /// it accepts, numbered from 0; nothing answers on the RPC port itself.
    fn endpoint(serve: impl Fn(usize, TcpStream) + Send + Sync + 'static) -> (RpcChain, Arc<AtomicUsize>) {
        let (rpc, ws) = loop {
            let rpc = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = rpc.local_addr().unwrap().port();
            if let Ok(ws) = TcpListener::bind(("127.0.0.1", port + 1)) {
                break (rpc, ws);
            }
        };
        let port = rpc.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let serve = Arc::new(serve);
        std::thread::spawn(move || {
            let _rpc = rpc;
            for s in ws.incoming().flatten() {
                let n = count.fetch_add(1, Ordering::SeqCst);
                let serve = serve.clone();
                std::thread::spawn(move || serve(n, s));
            }
        });
        let chain = RpcChain::new(Cluster { program_id: [9; 32], genesis: [7; 32] }, &[&format!("127.0.0.1:{port}")], Commitment::Finalized).unwrap();
        (chain, accepted)
    }

    /// A pubsub server's side of one connection: the handshake, the subscription confirmed as
    /// subscription 7, then the notifications `notify` asks for (after the waits it gives) or a
    /// drop.
    fn pubsub(s: TcpStream, notify: &[Duration], then_drop: bool) {
        use tungstenite::Message;
        let mut ws = tungstenite::accept(s).unwrap();
        let call = loop {
            if let Message::Text(t) = ws.read().unwrap() {
                break serde_json::from_str::<serde_json::Value>(t.as_str()).unwrap();
            }
        };
        assert_eq!(call["method"], "programSubscribe");
        assert_eq!(call["params"][1]["commitment"], "finalized");
        ws.send(Message::text(serde_json::json!({"jsonrpc": "2.0", "result": 7, "id": call["id"]}).to_string())).unwrap();
        for wait in notify {
            std::thread::sleep(*wait);
            let n = serde_json::json!({"jsonrpc": "2.0", "method": "programNotification", "params": {"result": {"context": {"slot": 5}, "value": {}}, "subscription": 7}});
            ws.send(Message::text(n.to_string())).unwrap();
        }
        if then_drop {
            return;
        }
        // Hold the connection, answering pings, until the client goes.
        while ws.read().is_ok() {}
    }

    fn watch(chain: &RpcChain) -> Subscription {
        Subscription::program(chain, &[9; 32], serde_json::json!([{"memcmp": {"offset": 0, "bytes": "1"}}]), "test requests")
    }

    /// A request created while the holder waits wakes it then, not at the end of its wait; the
    /// notifications that come while it works are one wake-up.
    #[test]
    fn a_notification_ends_the_wait_when_it_comes() {
        let (chain, _) = endpoint(|_, s| pubsub(s, &[Duration::from_millis(500), Duration::from_millis(50), Duration::from_millis(50)], false));
        let w = watch(&chain);
        let t = Instant::now();
        assert_eq!(w.wait(Duration::from_secs(20)), Woken::Notified);
        let took = t.elapsed();
        assert!(took < Duration::from_secs(3), "woken after {took:?}, not at the end of its 20 s wait");
        assert!(w.live());
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(w.wait(Duration::from_secs(5)), Woken::Notified, "the two that came while it worked");
        assert_eq!(w.wait(Duration::from_millis(300)), Woken::Timeout, "and only one wake-up for them");
        assert!(w.events().iter().any(|e| e.starts_with("subscribed to test requests at ws://127.0.0.1:")));
    }

    /// The websocket dropping mid-run: the holder is told, the subscription is made again after
    /// the backoff, and the next notification wakes it.
    #[test]
    fn a_dropped_subscription_is_made_again() {
        let (chain, accepted) = endpoint(|n, s| match n {
            0 => pubsub(s, &[], true),
            _ => pubsub(s, &[Duration::from_millis(300)], false),
        });
        let w = watch(&chain);
        let t = Instant::now();
        assert_eq!(w.wait(Duration::from_secs(20)), Woken::Notified, "woken by the second connection's notification");
        assert!(t.elapsed() >= BACKOFF, "the second subscription waited out the backoff");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        let events = w.events().join("\n");
        assert!(events.contains("dropped"), "{events}");
        assert_eq!(events.matches("subscribed to test requests").count(), 2, "{events}");
    }

    /// No websocket that takes a subscription (here one that closes every connection at once):
    /// waits run to their end, the holder is told once, and the retries back off rather than spin.
    #[test]
    fn an_absent_websocket_backs_off_and_waits_end_on_time() {
        let (chain, accepted) = endpoint(|_, s| drop(s));
        let w = watch(&chain);
        let t = Instant::now();
        assert_eq!(w.wait(Duration::from_millis(4_500)), Woken::Timeout);
        assert!(t.elapsed() >= Duration::from_millis(4_500));
        assert!(!w.live());
        // Tries at 0, 1 and 3 s (backoff 1, 2, 4 s): never a spin.
        let tries = accepted.load(Ordering::SeqCst);
        assert!((2..=4).contains(&tries), "{tries} connections in 4.5 s");
        let events = w.events();
        assert_eq!(events.len(), 1, "told once while it stays down: {events:?}");
        assert!(events[0].starts_with("no subscription to test requests"), "{events:?}");
        drop(w);
        std::thread::sleep(Duration::from_millis(4_500));
        assert!(accepted.load(Ordering::SeqCst) <= tries + 1, "a dropped subscription stops trying");
    }

    #[test]
    fn a_websocket_is_where_solanas_tools_put_it() {
        let ws = |e: &str| ws_endpoint(&Endpoint::parse(e).unwrap()).unwrap().1;
        assert_eq!(ws("127.0.0.1:8899"), "ws://127.0.0.1:8900/");
        assert_eq!(ws("http://localhost:28999"), "ws://localhost:29000/");
        assert_eq!(ws("https://api.devnet.solana.com"), "wss://api.devnet.solana.com:443/");
        assert_eq!(ws("https://mainnet.helius-rpc.com/?api-key=k"), "wss://mainnet.helius-rpc.com:443/?api-key=k");
    }
}
