//! The kept connections of [`Endpoint::call`]: counted at a stand-in RPC server that answers
//! each request as the test says (kept alive, `Connection: close`, closed after the answer, an
//! answer cut short, no answer), over plain HTTP to a loopback address and over pqtlsn's TLS.

use pqtlsn_sol_seat::chain::{Endpoint, KEPT_IDLE, KEPT_PER_ENDPOINT};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const GET_SLOT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#;

/// How the stand-in answers one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Act {
    /// A 200 with `Content-Length`, the connection kept.
    Keep,
    /// A 200 after this many milliseconds, the connection kept.
    Slow(u64),
    /// A 200 with a chunked body in two chunks, written apart, the connection kept.
    Chunked,
    /// A 200 saying `Connection: close`; the server goes on reading, and a request that still
    /// arrives on the connection is counted as a violation (and answered).
    CloseHeader,
    /// A 200 (kept alive by its headers), then the server closes the connection.
    AnswerThenClose,
    /// The head and part of the declared body, then the connection closed.
    Cut,
    /// The connection closed without an answer.
    Drop,
}

#[derive(Default)]
struct Counts {
    accepted: AtomicUsize,
    requests: AtomicUsize,
    violations: AtomicUsize,
}

/// Serves `127.0.0.1:<port>`, each connection on its own thread; `act(i, n)` decides the answer
/// to the `i`-th request on its connection and the `n`-th request overall (both from 0). The
/// answer's body is `{"jsonrpc":"2.0","id":1,"result":n}`.
fn serve(act: impl Fn(usize, usize) -> Act + Send + Sync + 'static) -> (String, Arc<Counts>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let counts = Arc::new(Counts::default());
    let (c, act) = (counts.clone(), Arc::new(act));
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            c.accepted.fetch_add(1, Ordering::SeqCst);
            let (c, act) = (c.clone(), act.clone());
            std::thread::spawn(move || connection(s, &c, &*act));
        }
    });
    (addr, counts)
}

fn connection(mut s: TcpStream, c: &Counts, act: &dyn Fn(usize, usize) -> Act) {
    let mut pending = Vec::new();
    let mut closing = false;
    for i in 0.. {
        let Some(_) = request(&mut s, &mut pending) else { return };
        if closing {
            c.violations.fetch_add(1, Ordering::SeqCst);
        }
        let n = c.requests.fetch_add(1, Ordering::SeqCst);
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{n}}}"#);
        let ok = |connection: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{connection}\r\n{body}", body.len())
        };
        match act(i, n) {
            Act::Keep => drop(s.write_all(ok("").as_bytes())),
            Act::Slow(ms) => {
                std::thread::sleep(Duration::from_millis(ms));
                drop(s.write_all(ok("").as_bytes()));
            }
            Act::Chunked => {
                let (a, b) = body.split_at(10);
                let _ = write!(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n", a.len());
                std::thread::sleep(Duration::from_millis(20));
                let _ = write!(s, "{:x}\r\n{b}\r\n0\r\n\r\n", b.len());
            }
            Act::CloseHeader => {
                drop(s.write_all(ok("Connection: close\r\n").as_bytes()));
                closing = true;
            }
            Act::AnswerThenClose => {
                let _ = s.write_all(ok("").as_bytes());
                let _ = s.shutdown(Shutdown::Both);
                return;
            }
            Act::Cut => {
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len() + 20, body).as_bytes());
                let _ = s.shutdown(Shutdown::Both);
                return;
            }
            Act::Drop => {
                let _ = s.shutdown(Shutdown::Both);
                return;
            }
        }
    }
}

/// The next whole request (its head and `Content-Length` bytes), or `None` at the end of the
/// connection.
fn request(s: &mut TcpStream, pending: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&pending[..end]).to_ascii_lowercase();
            let len = head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
            if pending.len() >= end + 4 + len {
                return Some(pending.drain(..end + 4 + len).collect());
            }
        }
        let mut b = [0u8; 4096];
        match s.read(&mut b) {
            Ok(0) | Err(_) => return None,
            Ok(n) => pending.extend_from_slice(&b[..n]),
        }
    }
}

fn result(body: &str) -> usize {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    usize::try_from(v["result"].as_u64().unwrap()).unwrap()
}

/// Sequential calls ride one connection, each answer framed by its `Content-Length`.
#[test]
fn sequential_calls_share_one_connection() {
    let (addr, counts) = serve(|_, _| Act::Keep);
    let e = Endpoint::parse(&addr).unwrap();
    for n in 0..10 {
        assert_eq!(result(&e.call(GET_SLOT).unwrap()), n);
    }
    assert_eq!(counts.accepted.load(Ordering::SeqCst), 1);
}

/// Chunked answers are read to their last chunk, and the connection carries the next call.
#[test]
fn chunked_answers_keep_the_connection() {
    let (addr, counts) = serve(|_, _| Act::Chunked);
    let e = Endpoint::parse(&addr).unwrap();
    for n in 0..3 {
        assert_eq!(result(&e.call(GET_SLOT).unwrap()), n);
    }
    assert_eq!(counts.accepted.load(Ordering::SeqCst), 1);
}

/// Calls made at once from as many threads as an endpoint keeps idle connections open no more
/// connections than that, and none waits for another's connection.
#[test]
fn parallel_calls_use_at_most_the_kept_set() {
    let (addr, counts) = serve(|_, _| Act::Slow(20));
    let e = Endpoint::parse(&addr).unwrap();
    let start = std::time::Instant::now();
    std::thread::scope(|s| {
        for _ in 0..KEPT_PER_ENDPOINT {
            s.spawn(|| {
                for _ in 0..10 {
                    e.call(GET_SLOT).unwrap();
                }
            });
        }
    });
    let accepted = counts.accepted.load(Ordering::SeqCst);
    assert!(accepted <= KEPT_PER_ENDPOINT, "{accepted} connections for {KEPT_PER_ENDPOINT} threads");
    assert_eq!(counts.requests.load(Ordering::SeqCst), 10 * KEPT_PER_ENDPOINT);
    // Serialised, the 40 answers would take 40 × 20 ms.
    assert!(start.elapsed() < Duration::from_millis(20 * 10 * KEPT_PER_ENDPOINT as u64), "{:?}", start.elapsed());
}

/// A connection the server closed after its answer is not used again: the next call opens a
/// fresh one and succeeds.
#[test]
fn a_connection_the_server_closed_is_replaced() {
    let (addr, counts) = serve(|_, _| Act::AnswerThenClose);
    let e = Endpoint::parse(&addr).unwrap();
    for n in 0..3 {
        assert_eq!(result(&e.call(GET_SLOT).unwrap()), n);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(counts.accepted.load(Ordering::SeqCst), 3);
    assert_eq!(counts.requests.load(Ordering::SeqCst), 3);
}

/// A kept connection that the server drops as the request reaches it (its idle timeout racing
/// the request) loses that request unanswered: it is sent once more on a fresh connection, and
/// the call succeeds.
#[test]
fn a_request_a_kept_connection_drops_unanswered_is_sent_again() {
    let (addr, counts) = serve(|i, _| if i == 0 { Act::Keep } else { Act::Drop });
    let e = Endpoint::parse(&addr).unwrap();
    assert_eq!(result(&e.call(GET_SLOT).unwrap()), 0);
    // The kept connection takes the request and closes; the fresh one answers it.
    assert_eq!(result(&e.call(GET_SLOT).unwrap()), 2);
    assert_eq!(counts.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(counts.requests.load(Ordering::SeqCst), 3);
}

/// An answer that says `Connection: close` ends its connection's use, even when the server
/// leaves the socket open.
#[test]
fn connection_close_is_honoured() {
    let (addr, counts) = serve(|_, _| Act::CloseHeader);
    let e = Endpoint::parse(&addr).unwrap();
    for n in 0..5 {
        assert_eq!(result(&e.call(GET_SLOT).unwrap()), n);
    }
    assert_eq!(counts.accepted.load(Ordering::SeqCst), 5);
    assert_eq!(counts.violations.load(Ordering::SeqCst), 0, "a request on a connection its server closed");
}

/// An answer cut short is an error, and its request is not sent again (the server may have acted
/// on it); a request a fresh connection gets no answer to is an error too.
#[test]
fn an_answer_cut_short_is_an_error_and_not_resent() {
    let (addr, counts) = serve(|_, n| if n == 0 { Act::Keep } else { Act::Cut });
    let e = Endpoint::parse(&addr).unwrap();
    assert_eq!(result(&e.call(GET_SLOT).unwrap()), 0);
    assert!(e.call(GET_SLOT).is_err());
    assert_eq!(counts.requests.load(Ordering::SeqCst), 2);
    assert_eq!(counts.accepted.load(Ordering::SeqCst), 1);

    let (addr, counts) = serve(|_, _| Act::Drop);
    assert!(Endpoint::parse(&addr).unwrap().call(GET_SLOT).is_err());
    assert_eq!(counts.requests.load(Ordering::SeqCst), 1);
    assert_eq!(counts.accepted.load(Ordering::SeqCst), 1);
}

/// A connection idle for longer than [`KEPT_IDLE`] is not used again, though the server kept it.
#[test]
fn a_connection_idle_past_the_bound_is_not_used() {
    let (addr, counts) = serve(|_, _| Act::Keep);
    let e = Endpoint::parse(&addr).unwrap();
    e.call(GET_SLOT).unwrap();
    std::thread::sleep(KEPT_IDLE + Duration::from_millis(300));
    e.call(GET_SLOT).unwrap();
    assert_eq!(counts.accepted.load(Ordering::SeqCst), 2);
}

/// Over pqtlsn's TLS (X25519MLKEM768, ChaCha20-Poly1305, the certificate under a test root): the
/// requests ride one connection, each answer read across its three records, until the server
/// sends `close_notify` after its third answer; the next call opens a fresh connection.
#[test]
fn a_kept_tls_connection_carries_requests_until_the_server_closes() {
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
    use pqtlsn_test_support::server::{pki_named, serve_forever_shaped, KeepAlive, Shape};
    let (pki, _) = pki_named("localhost");
    let root = pki.root_der.clone();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_port = server.local_addr().unwrap().port();
    let shape = Shape::KeepAlive(KeepAlive { records: 3, body: 200, too_many_at: None, close_after: Some(3) });
    std::thread::spawn(move || serve_forever_shaped(server, pki, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, shape));
    // A relay in front of the server counts the connections.
    let front = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = front.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let a = accepted.clone();
    std::thread::spawn(move || {
        for client in front.incoming().flatten() {
            a.fetch_add(1, Ordering::SeqCst);
            let upstream = TcpStream::connect(("127.0.0.1", server_port)).unwrap();
            for (mut from, mut to) in [(client.try_clone().unwrap(), upstream.try_clone().unwrap()), (upstream, client)] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(Shutdown::Write);
                });
            }
        }
    });
    let e = Endpoint::parse(&format!("https://localhost:{port}/")).unwrap().with_roots(&pqtlsn_tls::webpki::Roots::Custom(vec![root]));
    for i in 0..7 {
        let body = e.call(GET_SLOT).unwrap();
        assert!(body.starts_with(&format!("{{\"n\":{},", i % 3)) && body.len() == 200, "{body}");
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}
