//! `pqtlsn bridge`: a loopback HTTP endpoint through which the web page drives this machine's
//! prover (`pqtlsn prove`). A browser cannot be the prover; the page is the user's interface to
//! the native one.
//!
//! **What it binds.** Loopback only (`127.0.0.1` or `::1`; any other address is refused at start).
//!
//! **What every request must carry.**
//! - `Authorization: Bearer <token>`: 32 random bytes drawn at start, printed on the terminal and
//!   in the page link (`#bridge=127.0.0.1:<port>&token=<hex>`; a URL fragment is never sent to any
//!   server). Compared in constant time.
//! - `Host: 127.0.0.1:<port>` (or `localhost:<port>`, `[::1]:<port>`): a page that rebinds its own
//!   name to 127.0.0.1 sends its own name, and is refused.
//! - `Origin`, when present, in the allowlist (`--origin`, default the published page,
//!   `https://emberian.github.io`). CORS preflights are answered for allowed origins only, with
//!   `Access-Control-Allow-Private-Network: true` (Chrome's Private Network Access).
//!
//! **What the page chooses, and what it cannot.** Fixed at start, out of the page's reach: the
//! keypair (which pays), the RPC endpoints, the program, the seat-fee cap (`--max-seat-fee`), how
//! many requests this bridge will create in its life (`--max-requests`), the WebTransport bind address,
//! and the working directory. The page chooses, per job: the URL (an `https://` host that resolves
//! only to public addresses), the headers it sends (the bridge adds no credential of its own), the
//! seat account and how to reach it (a TCP address that resolves only to public addresses, or
//! a browser tab dialing this prover over WebTransport), the JSON pointer and type,
//! the seat fee up to the cap, the deadline, and whether the request stays open once answered
//! (`no_settle`: a consumer such as the escrow page must read the answer before it is closed). One
//! job runs at a time, as a child `pqtlsn prove`; `POST /v1/jobs/<n>/finish` then settles and closes
//! the request job `n` left open, with this bridge's keypair (its requester), through `pqtlsn-sol`.
//!
//! **A hostile web page, without the token,** can find that something listens on the port (any page
//! can time a fetch to localhost) and nothing else: every request without the token is refused
//! once its head (at most `MAX_HEAD` bytes) is read, before its body is read or anything it says is
//! acted on, with no CORS headers, so the page cannot read even the refusal. The one exception is a
//! CORS preflight (`OPTIONS`, which a browser sends without credentials): it is answered, for the
//! allowed Host and Origin only, and does nothing.
//!
//! **A hostile page that has the token** (it was given the link, or it is a tampered copy of the
//! page) can spend what the caps allow: up to `--max-requests` requests, each escrowing at most
//! `--max-seat-fee` plus transaction fees and rent from the keypair, and each publishing a public
//! HTTPS response it chose, fetched from this machine's address with headers it supplied. It cannot
//! read files, use a credential it does not already have, reach a host (the server's or the seat's)
//! that resolves to a loopback, private, link-local or unique-local address (each is resolved once
//! and dialled at the addresses checked, `crate::public`), choose another keypair, program or RPC endpoint,
//! or sign any transaction but the fixed steps of `pqtlsn prove`. Stop the bridge (Ctrl-C) and the
//! token dies with it.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// `pqtlsn bridge`.
#[derive(clap::Args, Clone)]
pub(crate) struct BridgeArgs {
    /// Where to listen: a loopback address (port 0 picks a free one).
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,
    /// A web origin allowed to drive this bridge (repeatable); default the published page.
    #[arg(long = "origin")]
    origins: Vec<String>,
    /// The page to open, printed with the bridge's address and token in its fragment (the published
    /// one is `seat/prove/`, served at `sol/prove/`).
    #[arg(long, default_value = "https://emberian.github.io/pqtlsn/sol/prove/")]
    page: String,
    /// The Solana JSON-RPC endpoints (as `pqtlsn prove --rpc`).
    #[arg(long)]
    rpc: String,
    /// The sol-pqtlsn program id (base58).
    #[arg(long)]
    program: String,
    /// Pass `pqtlsn prove --mainnet-public-and-upgradeable` (needed for every request on mainnet).
    #[arg(long)]
    mainnet_public_and_upgradeable: bool,
    /// The keypair that pays for every request this bridge creates.
    #[arg(long)]
    keypair: PathBuf,
    /// Read the chain at confirmed rather than finalized commitment.
    #[arg(long)]
    confirmed: bool,
    /// The requester's DREGG token account (escrow and refunds).
    #[arg(long)]
    token: String,
    /// The most a job may offer its seat (DREGG base units).
    #[arg(long)]
    max_seat_fee: u64,
    /// How many requests this bridge creates before it refuses more.
    #[arg(long, default_value_t = 10)]
    max_requests: usize,
    /// Where a seat in a browser tab reaches this prover over WebTransport (UDP `ip:port` to bind);
    /// without it, jobs may only name a seat daemon by TCP.
    #[arg(long)]
    direct_bind: Option<SocketAddr>,
    /// The address the tab reaches, if not the bound one.
    #[arg(long, requires = "direct_bind")]
    direct_public: Option<SocketAddr>,
    /// Working directory: one `job-<n>` directory per job.
    #[arg(long, default_value = "pqtlsn-bridge")]
    work: PathBuf,
    /// The `pqtlsn-sol` binary (as `pqtlsn prove --sol-client`).
    #[arg(long)]
    sol_client: Option<PathBuf>,
}

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 16;
const LOG_LINES: usize = 400;

#[derive(Default)]
struct Job {
    /// A `pqtlsn prove` (it may create a request: counted against `--max-requests`), not a finish.
    proves: bool,
    /// For a prove job: a finish of its request was started.
    finishing: bool,
    running: bool,
    exit: Option<i32>,
    log: VecDeque<String>,
    result: Option<serde_json::Value>,
    work: PathBuf,
}

struct Bridge {
    args: BridgeArgs,
    token: [u8; 32],
    origins: Vec<String>,
    hosts: Vec<String>,
    jobs: Mutex<Vec<Arc<Mutex<Job>>>>,
    requester: String,
}

/// A request's head as parsed: method, path, lower-cased headers. The body is read only once the
/// token is checked ([`read_body`]).
struct Req {
    method: String,
    path: String,
    headers: HashMap<String, String>,
}

/// The request line and headers, at most [`MAX_HEAD`] bytes, read byte by byte so nothing past the
/// head is taken from the socket.
fn read_head(s: &mut TcpStream) -> Result<Req, &'static str> {
    let mut r = std::io::BufReader::with_capacity(1, s.take(MAX_HEAD as u64 + 2));
    let mut head = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = r.read_line(&mut line).map_err(|_| "read")?;
        if n == 0 {
            return Err("eof");
        }
        head.push(line.trim_end_matches(['\r', '\n']).to_string());
        if head.iter().map(String::len).sum::<usize>() > MAX_HEAD {
            return Err("head too large");
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    if head.len() < 2 {
        return Err("no request line");
    }
    let mut parts = head[0].split(' ');
    let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
    let mut headers = HashMap::new();
    for h in &head[1..] {
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok(Req { method, path, headers })
}

/// The body `req` announces, at most [`MAX_BODY`] bytes: read only for an authenticated request.
fn read_body(s: &mut TcpStream, req: &Req) -> Result<Vec<u8>, &'static str> {
    let len: usize = req.headers.get("content-length").map_or(Ok(0), |v| v.parse()).map_err(|_| "content-length")?;
    if len > MAX_BODY {
        return Err("body too large");
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).map_err(|_| "body")?;
    Ok(body)
}

fn respond(s: &mut TcpStream, status: u16, cors: Option<&str>, body: &serde_json::Value) {
    let text = body.to_string();
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Error",
    };
    let mut h = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\n");
    if let Some(o) = cors {
        h.push_str(&format!(
            "Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\nAccess-Control-Allow-Headers: authorization, content-type\r\n\
             Access-Control-Allow-Methods: GET, POST\r\nAccess-Control-Allow-Private-Network: true\r\nAccess-Control-Max-Age: 600\r\n"
        ));
    }
    h.push_str(&format!("Content-Length: {}\r\n\r\n", if status == 204 { 0 } else { text.len() }));
    let _ = s.write_all(h.as_bytes());
    if status != 204 {
        let _ = s.write_all(text.as_bytes());
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// The URL's host, and the seat's address if the page names one, resolve only to public
/// addresses (`public::resolve_public`). Checked here to refuse a job before it counts against
/// `--max-requests`; the child checks again with `--public-server`/`--public-seat` and dials the
/// addresses its own check returned, so nothing is resolved between check and connection.
fn public_targets(url: &str, seat_tcp: Option<&str>) -> Result<(), String> {
    let u = super::parse_https_url(url)?;
    crate::public::resolve_public(&u.host, u.port)?;
    if let Some(s) = seat_tcp {
        crate::public::resolve_public_addr(s)?;
    }
    Ok(())
}

fn str_field<'a>(v: &'a serde_json::Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(serde_json::Value::as_str)
}

impl Bridge {
    /// The `pqtlsn prove` arguments for a job body, checked against this bridge's limits.
    ///
    /// # Seam contract: page to bridge
    ///
    /// *The bridge guarantees:* a job is one `pqtlsn prove` with the arguments built here and
    /// nothing else of the page's. The page chooses no policy and no engine: every job asks
    /// `prove`'s default (`prove::DEFAULT_POLICY`: self-proving, joint,
    /// unchecked) under its default engine, a combination the table has over either seat the
    /// page can name (a daemon by TCP, a browser tab by WebTransport). What the page can make
    /// this machine spend, reach or publish is the module's text above.
    ///
    /// *It assumes of the page:* that it holds the token, and nothing more: what a job may
    /// reach and spend is bounded here whatever the page sends.
    ///
    /// *A breach is caught by* `tests::a_job_asks_the_one_policy_the_page_can_have` (no argument
    /// of a job changes the policy or the engine, and the table serves that policy both ways);
    /// the policy itself runs end to end in `sol/client/tests/matrix.rs` `run`, as
    /// `self/full/joint/off/on-answer`.
    fn prove_args(&self, body: &serde_json::Value, work: &std::path::Path) -> Result<Vec<String>, String> {
        let a = &self.args;
        let url = str_field(body, "url").ok_or("url")?;
        let seat_tcp = str_field(body, "seat_tcp");
        public_targets(url, seat_tcp)?;
        let mut v: Vec<String> = vec!["prove".into(), "--rpc".into(), a.rpc.clone(), "--program".into(), a.program.clone()];
        v.push("--public-server".into());
        if a.mainnet_public_and_upgradeable {
            v.push("--mainnet-public-and-upgradeable".into());
        }
        v.extend(["--keypair".into(), a.keypair.to_string_lossy().into_owned(), "--token".into(), a.token.clone(), "--url".into(), url.into()]);
        v.extend(["--work".into(), work.to_string_lossy().into_owned()]);
        if a.confirmed {
            v.push("--confirmed".into());
        }
        if let Some(c) = &a.sol_client {
            v.extend(["--sol-client".into(), c.to_string_lossy().into_owned()]);
        }
        for h in body.get("headers").and_then(|h| h.as_array()).into_iter().flatten() {
            let h = h.as_str().ok_or("headers: strings `Name: value`")?;
            v.extend(["--header".into(), h.into()]);
        }
        for h in body.get("redact_headers").and_then(|h| h.as_array()).into_iter().flatten() {
            v.extend(["--redact-header".into(), h.as_str().ok_or("redact_headers: names")?.into()]);
        }
        match str_field(body, "request") {
            Some(r) => v.extend(["--request".into(), r.into()]),
            None => {
                if body.get("response_is_public") != Some(&serde_json::Value::Bool(true)) {
                    return Err("response_is_public: the response becomes public on-chain; the page must say so and the user agree".into());
                }
                v.push("--response-is-public".into());
                v.extend(["--seat".into(), str_field(body, "seat").ok_or("seat")?.into()]);
                v.extend(["--pointer".into(), str_field(body, "pointer").ok_or("pointer")?.into()]);
                if let Some(t) = str_field(body, "type") {
                    v.extend(["--type".into(), t.into()]);
                }
                let fee = body.get("seat_fee").and_then(serde_json::Value::as_u64).ok_or("seat_fee")?;
                if fee > a.max_seat_fee {
                    return Err(format!("seat_fee {fee} is above this bridge's cap {}", a.max_seat_fee));
                }
                v.extend(["--seat-fee".into(), fee.to_string()]);
                if let Some(d) = body.get("deadline_slots").and_then(serde_json::Value::as_u64) {
                    v.extend(["--deadline-slots".into(), d.to_string()]);
                }
            }
        }
        // The request stays open once answered: whoever consumes the answer reads it first, then
        // asks this bridge to finish it (`finish_steps`).
        if body.get("no_settle") == Some(&serde_json::Value::Bool(true)) {
            v.push("--no-settle".into());
        }
        if let Some(t) = str_field(body, "seat_token") {
            v.extend(["--seat-token".into(), t.into()]);
        }
        match (seat_tcp, body.get("seat_direct").and_then(serde_json::Value::as_bool)) {
            (Some(addr), _) => v.extend(["--seat-tcp".into(), addr.into(), "--public-seat".into()]),
            (None, Some(true)) => {
                let bind = a.direct_bind.ok_or("this bridge was started without --direct-bind")?;
                v.extend(["--seat-direct".into(), bind.to_string()]);
                if let Some(p) = a.direct_public {
                    v.extend(["--seat-direct-public".into(), p.to_string()]);
                }
                v.extend(["--registration-out".into(), work.join("registration.hex").to_string_lossy().into_owned()]);
            }
            _ => return Err("seat_tcp (host:port) or seat_direct: true".into()),
        }
        Ok(v)
    }

    /// The `pqtlsn-sol` commands that finish a request this bridge's keypair created and answered
    /// and left open (`no_settle`): as its requester, settle it and close its buffer and itself in
    /// one transaction; if it was settled meanwhile (the seat settles what it released), close the
    /// buffer and the request.
    fn finish_steps(&self, request: &str) -> Vec<Vec<String>> {
        let a = &self.args;
        let first = a.rpc.split(',').map(str::trim).find(|e| !e.is_empty()).unwrap_or_default();
        let common = |cmd: &str| -> Vec<String> {
            let mut v = vec![cmd.into(), "--rpc".into(), crate::prove::rpc_url(first), "--program".into(), a.program.clone()];
            v.extend(["--keypair".into(), a.keypair.to_string_lossy().into_owned(), "--request".into(), request.into()]);
            if a.mainnet_public_and_upgradeable {
                v.push(format!("--{}", pqtlsn_sol_wire::cluster::MAINNET_ACK_FLAG));
            }
            v
        };
        let mut settle = common("settle");
        settle.extend(["--close".into(), "--prover-token".into(), a.token.clone(), "--requester-token".into(), a.token.clone()]);
        let mut close = common("close-request");
        close.extend(["--token".into(), a.token.clone()]);
        vec![settle, common("close-buffer"), close]
    }

    /// The `pqtlsn-sol` beside this executable, or `--sol-client`, or on the PATH (as `pqtlsn prove`
    /// finds it).
    fn sol_client(&self) -> PathBuf {
        if let Some(p) = &self.args.sol_client {
            return p.clone();
        }
        let name = if cfg!(windows) { "pqtlsn-sol.exe" } else { "pqtlsn-sol" };
        match std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(name))) {
            Some(p) if p.is_file() => p,
            _ => PathBuf::from(name),
        }
    }

    /// Finish the request prove job `of` answered and left open: a job of its own.
    fn finish_job(self: &Arc<Self>, of: usize) -> Result<usize, String> {
        let mut jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        if jobs.iter().any(|j| j.lock().unwrap_or_else(PoisonError::into_inner).running) {
            return Err("a job is running; one at a time".into());
        }
        let request = {
            let mut j = jobs.get(of).ok_or("no such job")?.lock().unwrap_or_else(PoisonError::into_inner);
            let open = j.proves && !j.finishing && j.exit == Some(0) && j.result.as_ref().and_then(|r| r.get("settled")) == Some(&false.into());
            let request = j.result.as_ref().and_then(|r| str_field(r, "request")).map(str::to_string);
            let request = request.filter(|_| open).ok_or("that job left no request open to finish")?;
            j.finishing = true;
            request
        };
        let id = jobs.len();
        let job = Arc::new(Mutex::new(Job { running: true, work: self.args.work.join(format!("job-{id}")), ..Job::default() }));
        jobs.push(job.clone());
        let (exe, steps) = (self.sol_client(), self.finish_steps(&request));
        std::thread::spawn(move || {
            let run = |argv: &[String], job: &Mutex<Job>| {
                let out = std::process::Command::new(&exe).args(argv).stdin(std::process::Stdio::null()).output();
                let mut j = job.lock().unwrap_or_else(PoisonError::into_inner);
                let ok = out.as_ref().is_ok_and(|o| o.status.success());
                let text = out.map_or_else(|e| e.to_string(), |o| String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned());
                j.log.push_back(format!("pqtlsn-sol {}: {}", argv[0], if ok { "ok" } else { "failed" }));
                j.log.extend(text.lines().map(str::to_string).take(LOG_LINES / 4));
                ok
            };
            let ok = run(&steps[0], &job) || (run(&steps[1], &job) && run(&steps[2], &job));
            let mut j = job.lock().unwrap_or_else(PoisonError::into_inner);
            j.running = false;
            j.exit = Some(if ok { 0 } else { 1 });
            j.result = Some(serde_json::json!({ "request": request, "closed": ok }));
        });
        Ok(id)
    }

    fn start_job(self: &Arc<Self>, body: &serde_json::Value) -> Result<usize, String> {
        let mut jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        if jobs.iter().any(|j| j.lock().unwrap_or_else(PoisonError::into_inner).running) {
            return Err("a job is running; one at a time".into());
        }
        if jobs.iter().filter(|j| j.lock().unwrap_or_else(PoisonError::into_inner).proves).count() >= self.args.max_requests {
            return Err(format!("this bridge has run its {} jobs; restart it to allow more", self.args.max_requests));
        }
        let id = jobs.len();
        let work = self.args.work.join(format!("job-{id}"));
        let argv = self.prove_args(body, &work)?;
        std::fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut child = std::process::Command::new(exe)
            .args(&argv)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("starting pqtlsn prove: {e}"))?;
        let job = Arc::new(Mutex::new(Job { proves: true, running: true, work, ..Job::default() }));
        jobs.push(job.clone());
        let (stdout, stderr) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
        let j2 = job.clone();
        let log_thread = std::thread::spawn(move || {
            for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok) {
                let mut j = j2.lock().unwrap_or_else(PoisonError::into_inner);
                if j.log.len() == LOG_LINES {
                    j.log.pop_front();
                }
                j.log.push_back(line);
            }
        });
        std::thread::spawn(move || {
            let mut out = String::new();
            let _ = std::io::BufReader::new(stdout).read_to_string(&mut out);
            let status = child.wait();
            let _ = log_thread.join();
            let mut j = job.lock().unwrap_or_else(PoisonError::into_inner);
            j.running = false;
            j.exit = Some(status.ok().and_then(|s| s.code()).unwrap_or(-1));
            j.result = serde_json::from_str(&out).ok();
        });
        Ok(id)
    }

    fn job_json(&self, id: usize) -> Option<serde_json::Value> {
        let job = self.jobs.lock().unwrap_or_else(PoisonError::into_inner).get(id)?.clone();
        let j = job.lock().unwrap_or_else(PoisonError::into_inner);
        let registration = std::fs::read_to_string(j.work.join("registration.hex")).ok().map(|s| s.trim().to_string());
        let state = match (j.running, j.exit) {
            (true, _) => "running",
            (false, Some(0)) => "done",
            _ => "failed",
        };
        Some(serde_json::json!({ "job": id, "state": state, "exit": j.exit, "registration": registration,
            "log": j.log.iter().collect::<Vec<_>>(), "result": j.result }))
    }

    fn handle(self: &Arc<Self>, mut s: TcpStream) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(req) = read_head(&mut s) else {
            respond(&mut s, 400, None, &serde_json::json!({"error": "malformed request"}));
            return;
        };
        // The token first, before anything the request says is acted on, except for a CORS
        // preflight, which a browser sends without credentials: it is answered for the allowed
        // Host and Origin only, and does nothing.
        if req.method != "OPTIONS" {
            let token = req.headers.get("authorization").and_then(|a| a.strip_prefix("Bearer ")).and_then(|t| hex::decode(t.trim()).ok());
            if !token.is_some_and(|t| ct_eq(&t, &self.token)) {
                respond(&mut s, 401, None, &serde_json::json!({"error": "token"}));
                return;
            }
        }
        if !req.headers.get("host").is_some_and(|h| self.hosts.iter().any(|a| a == h)) {
            respond(&mut s, 403, None, &serde_json::json!({"error": "Host"}));
            return;
        }
        let origin = req.headers.get("origin").cloned();
        let cors = match &origin {
            Some(o) if self.origins.iter().any(|a| a == o) => Some(o.as_str()),
            Some(_) => {
                respond(&mut s, 403, None, &serde_json::json!({"error": "Origin"}));
                return;
            }
            None => None,
        };
        if req.method == "OPTIONS" {
            respond(&mut s, 204, cors, &serde_json::Value::Null);
            return;
        }
        let Ok(body) = read_body(&mut s, &req) else {
            respond(&mut s, 400, cors, &serde_json::json!({"error": "malformed body"}));
            return;
        };
        let (status, body) = match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/hello") => (
                200,
                serde_json::json!({ "bridge": 1, "version": super::version(), "requester": self.requester, "program": self.args.program,
                    "max_seat_fee": self.args.max_seat_fee, "max_requests": self.args.max_requests, "seat_direct": self.args.direct_bind.is_some() }),
            ),
            ("POST", "/v1/prove") => {
                match serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| e.to_string()).and_then(|b| self.start_job(&b)) {
                    Ok(id) => (200, serde_json::json!({ "job": id })),
                    Err(e) => (409, serde_json::json!({ "error": e })),
                }
            }
            ("POST", p) if p.starts_with("/v1/jobs/") && p.ends_with("/finish") => {
                match p["/v1/jobs/".len()..p.len() - "/finish".len()]
                    .parse()
                    .map_err(|_| "no such job".to_string())
                    .and_then(|of| self.finish_job(of))
                {
                    Ok(id) => (200, serde_json::json!({ "job": id })),
                    Err(e) => (409, serde_json::json!({ "error": e })),
                }
            }
            ("GET", p) if p.starts_with("/v1/jobs/") => match p["/v1/jobs/".len()..].parse().ok().and_then(|id| self.job_json(id)) {
                Some(j) => (200, j),
                None => (404, serde_json::json!({"error": "no such job"})),
            },
            _ => (404, serde_json::json!({"error": "no such endpoint"})),
        };
        respond(&mut s, status, cors, &body);
    }
}

/// The public key (base58) of a Solana keypair file: a JSON array of 64 bytes, the last 32 the key.
fn keypair_pubkey(path: &std::path::Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes: Vec<u8> = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() != 64 {
        return Err(format!("{}: a keypair is 64 bytes", path.display()));
    }
    Ok(pqtlsn_sol_seat::chain::base58(&bytes[32..]))
}

pub(crate) fn bridge(a: &BridgeArgs) -> Result<(), String> {
    if !a.listen.ip().is_loopback() {
        return Err(format!("--listen {}: the bridge binds a loopback address only", a.listen));
    }
    let listener = TcpListener::bind(a.listen).map_err(|e| format!("{}: {e}", a.listen))?;
    let at = listener.local_addr().map_err(|e| e.to_string())?;
    let mut token = [0u8; 32];
    pqtlsn_crypto::rng::os_random(&mut token);
    let port = at.port();
    let bridge = Arc::new(Bridge {
        token,
        origins: if a.origins.is_empty() { vec!["https://emberian.github.io".into()] } else { a.origins.clone() },
        hosts: vec![format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")],
        jobs: Mutex::new(Vec::new()),
        requester: keypair_pubkey(&a.keypair)?,
        args: a.clone(),
    });
    let t = hex::encode(token);
    eprintln!("pqtlsn bridge: listening on http://{at} for {}", bridge.origins.join(", "));
    eprintln!("pqtlsn bridge: pays from {} (seat fee at most {}, at most {} requests)", bridge.requester, a.max_seat_fee, a.max_requests);
    eprintln!("open: {}#bridge={at}&token={t}", a.page);
    let live = Arc::new(AtomicUsize::new(0));
    for s in listener.incoming() {
        let Ok(s) = s else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        if live.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
            live.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let (b, l) = (bridge.clone(), live.clone());
        if std::thread::Builder::new()
            .spawn(move || {
                b.handle(s);
                l.fetch_sub(1, Ordering::AcqRel);
            })
            .is_err()
        {
            live.fetch_sub(1, Ordering::AcqRel);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bridge_for_test() -> (Arc<Bridge>, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let args = BridgeArgs {
            listen: at,
            origins: vec![],
            page: String::new(),
            rpc: "127.0.0.1:1".into(),
            program: "11111111111111111111111111111111".into(),
            mainnet_public_and_upgradeable: false,
            keypair: PathBuf::new(),
            confirmed: false,
            token: "t".into(),
            max_seat_fee: 300,
            max_requests: 1,
            direct_bind: None,
            direct_public: None,
            work: std::env::temp_dir(),
            sol_client: None,
        };
        let b = Arc::new(Bridge {
            args,
            token: [7; 32],
            origins: vec!["https://emberian.github.io".into()],
            hosts: vec![format!("127.0.0.1:{}", at.port())],
            jobs: Mutex::new(Vec::new()),
            requester: "me".into(),
        });
        let b2 = b.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                b2.handle(s);
            }
        });
        (b, at)
    }

    fn call(at: SocketAddr, head: &str) -> String {
        let mut s = TcpStream::connect(at).unwrap();
        s.write_all(head.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn host_origin_and_token_gate_every_request() {
        let (_b, at) = bridge_for_test();
        let host = format!("127.0.0.1:{}", at.port());
        let good = hex::encode([7u8; 32]);
        let ok = call(
            at,
            &format!("GET /v1/hello HTTP/1.1\r\nHost: {host}\r\nOrigin: https://emberian.github.io\r\nAuthorization: Bearer {good}\r\n\r\n"),
        );
        assert!(ok.starts_with("HTTP/1.1 200") && ok.contains("Access-Control-Allow-Origin: https://emberian.github.io"), "{ok}");
        let rebound = call(at, &format!("GET /v1/hello HTTP/1.1\r\nHost: evil.example:{}\r\nAuthorization: Bearer {good}\r\n\r\n", at.port()));
        assert!(rebound.starts_with("HTTP/1.1 403"), "{rebound}");
        let other =
            call(at, &format!("GET /v1/hello HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {good}\r\n\r\n"));
        assert!(other.starts_with("HTTP/1.1 403") && !other.contains("Access-Control"), "{other}");
        let bad = call(
            at,
            &format!(
                "GET /v1/hello HTTP/1.1\r\nHost: {host}\r\nOrigin: https://emberian.github.io\r\nAuthorization: Bearer {}\r\n\r\n",
                hex::encode([8u8; 32])
            ),
        );
        assert!(bad.starts_with("HTTP/1.1 401") && !bad.contains("Access-Control"), "a refusal the page cannot read: {bad}");
        let pre = call(at, &format!("OPTIONS /v1/prove HTTP/1.1\r\nHost: {host}\r\nOrigin: https://emberian.github.io\r\n\r\n"));
        assert!(pre.starts_with("HTTP/1.1 204") && pre.contains("Access-Control-Allow-Private-Network: true"), "{pre}");
    }

    /// Review K3 (Kimi, product path): without the token a request gets the token's refusal and
    /// nothing else, whatever its Host, Origin or body say: its body is never read.
    #[test]
    fn without_the_token_nothing_past_the_head_is_read_or_acted_on() {
        let (_b, at) = bridge_for_test();
        let host = format!("127.0.0.1:{}", at.port());
        for head in [
            format!("GET /v1/hello HTTP/1.1\r\nHost: evil.example:{}\r\n\r\n", at.port()),
            format!("GET /v1/hello HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\n\r\n"),
            format!("POST /v1/prove HTTP/1.1\r\nHost: {host}\r\nContent-Length: nonsense\r\n\r\n"),
            format!("POST /v1/prove HTTP/1.1\r\nHost: {host}\r\nContent-Length: 999999999\r\n\r\n"),
        ] {
            let r = call(at, &head);
            assert!(r.starts_with("HTTP/1.1 401") && !r.contains("Access-Control"), "{head:?}: {r}");
        }
        // The body of an unauthenticated request is not waited for: the refusal comes at once.
        let mut s = TcpStream::connect(at).unwrap();
        s.write_all(format!("POST /v1/prove HTTP/1.1\r\nHost: {host}\r\nContent-Length: 100\r\n\r\n").as_bytes()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut first = [0u8; 12];
        s.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"HTTP/1.1 401");
    }

    /// The page has no say in the policy: no job carries a flag of `pqtlsn prove` that changes
    /// the request's policy or the session's engine, whatever fields the page adds, and the one
    /// policy a job then asks is in the table of combinations for both ways of reaching a seat.
    #[test]
    fn a_job_asks_the_one_policy_the_page_can_have() {
        use pqtlsn_sol_wire::combos::{self, Engine, SeatKind};
        let (b, _) = bridge_for_test();
        let job = serde_json::json!({ "url": "https://1.1.1.1/", "seat": "S", "pointer": "/a", "seat_tcp": "1.2.3.4:5", "response_is_public": true,
            "seat_fee": 300, "check": "tags", "engine": "resumption", "data": "x", "prover_tail": true });
        let argv = b.prove_args(&job, std::path::Path::new("w")).unwrap();
        for flag in ["--check", "--engine", "--data"] {
            assert!(!argv.iter().any(|a| a == flag), "{flag} reaches prove from the page");
        }
        let policy = crate::prove::DEFAULT_POLICY;
        assert_eq!(combos::request(&policy), Ok(()));
        for seat in [SeatKind::Daemon, SeatKind::Browser] {
            assert!(combos::servable_by(&policy, Engine::Authenticated, seat), "{}", seat.name());
        }
    }

    #[test]
    fn a_job_over_the_fee_cap_or_without_the_public_acknowledgement_is_refused() {
        let (b, _) = bridge_for_test();
        let base =
            serde_json::json!({ "url": "https://1.1.1.1/", "seat": "S", "pointer": "/a", "seat_tcp": "1.2.3.4:5", "response_is_public": true });
        let w = std::path::Path::new("w");
        let mut over = base.clone();
        over["seat_fee"] = 301.into();
        assert!(b.prove_args(&over, w).unwrap_err().contains("cap"));
        let mut quiet = base.clone();
        quiet["seat_fee"] = 300.into();
        quiet["response_is_public"] = false.into();
        assert!(b.prove_args(&quiet, w).unwrap_err().contains("response_is_public"));
        let mut fine = base;
        fine["seat_fee"] = 300.into();
        assert!(b.prove_args(&fine, w).unwrap().iter().any(|a| a == "--response-is-public"));
        let mut inside = fine.clone();
        inside["url"] = "https://127.0.0.1/".into();
        assert!(b.prove_args(&inside, w).unwrap_err().contains("non-public"));
    }

    /// Review K1/K2 (Kimi, product path): the seat's address is the page's too, so it is held to
    /// the URL's rule; and the child connects to the addresses checked here, never resolving the
    /// names again.
    #[test]
    fn a_page_reaches_only_public_addresses_and_the_child_dials_the_checked_ones() {
        let (b, _) = bridge_for_test();
        let w = std::path::Path::new("w");
        let job = |seat_tcp: &str| {
            serde_json::json!({ "url": "https://1.1.1.1/", "seat": "S", "pointer": "/a", "seat_tcp": seat_tcp, "seat_fee": 1,
                "response_is_public": true })
        };
        for private in ["127.0.0.1:47910", "10.0.0.2:47910", "192.168.1.1:22", "[::1]:47910", "localhost:47910"] {
            assert!(b.prove_args(&job(private), w).unwrap_err().contains("non-public"), "{private}");
        }
        let argv = b.prove_args(&job("1.2.3.4:5"), w).unwrap();
        assert!(argv.iter().any(|a| a == "--public-server") && argv.iter().any(|a| a == "--public-seat"), "{argv:?}");
    }

    /// Review F9: a job may leave its request open once answered (the escrow page submits it to a
    /// bet first), and only a job that did so can be finished, once, with the bridge's keypair as
    /// requester: settle and close at once, or close what a settlement by the seat left.
    #[test]
    fn a_job_left_open_is_finished_once_by_its_requester() {
        let (b, _) = bridge_for_test();
        let w = std::path::Path::new("w");
        let mut job = serde_json::json!({ "url": "https://1.1.1.1/", "seat": "S", "pointer": "/a", "seat_tcp": "1.2.3.4:5", "response_is_public": true, "seat_fee": 0 });
        assert!(!b.prove_args(&job, w).unwrap().iter().any(|a| a == "--no-settle"), "a job settles and closes by default");
        job["no_settle"] = true.into();
        assert!(b.prove_args(&job, w).unwrap().iter().any(|a| a == "--no-settle"));
        let steps = b.finish_steps("R");
        assert_eq!(steps.iter().map(|s| s[0].as_str()).collect::<Vec<_>>(), ["settle", "close-buffer", "close-request"]);
        for s in &steps {
            let at = |f: &str| s.iter().position(|a| a == f).map(|i| s[i + 1].as_str());
            assert_eq!(
                (at("--request"), at("--program"), at("--rpc")),
                (Some("R"), Some("11111111111111111111111111111111"), Some("http://127.0.0.1:1"))
            );
        }
        assert!(steps[0].iter().any(|a| a == "--close"), "the requester settles and closes in one transaction");
        let done = |settled: bool| Job {
            proves: true,
            exit: Some(0),
            result: Some(serde_json::json!({ "request": "R", "settled": settled })),
            ..Job::default()
        };
        b.jobs.lock().unwrap().extend([Arc::new(Mutex::new(done(true))), Arc::new(Mutex::new(done(false)))]);
        assert!(b.finish_job(0).unwrap_err().contains("no request open"), "settled by prove already");
        assert!(b.finish_job(7).is_err());
        let f = b.finish_job(1).unwrap();
        let mut state = serde_json::Value::Null;
        for _ in 0..200 {
            state = b.job_json(f).unwrap();
            if state["state"] != "running" {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(state["result"]["request"], "R", "{state}");
        assert!(state["log"].as_array().unwrap().iter().any(|l| l.as_str().unwrap().starts_with("pqtlsn-sol settle")), "{state}");
        assert!(b.finish_job(1).is_err(), "a request is finished once");
        assert!(b.jobs.lock().unwrap().iter().filter(|j| j.lock().unwrap().proves).count() == 2, "a finish is not a request");
    }
}
