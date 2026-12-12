//! `pqtlsn-sol prover bridge`: a loopback HTTP endpoint through which a web page drives this
//! machine's prover. A browser cannot be the prover; the page is the user's interface to the
//! native one.
//!
//! **What it binds.** Loopback only (`127.0.0.1` or `::1`; any other address is refused at start).
//!
//! **What every request must carry.**
//! - `Authorization: Bearer <token>`: 32 random bytes drawn at start, printed on the terminal and
//!   in the page link (`#bridge=127.0.0.1:<port>&token=<hex>`; a URL fragment is never sent to any
//!   server). Compared in constant time.
//! - `Host:` the address bound (`127.0.0.1:<port>`, `[::1]:<port>`, any loopback address), or
//!   `localhost:<port>` when that is `127.0.0.1` or `::1`: a page that rebinds its own name to
//!   127.0.0.1 sends its own name, and is refused.
//! - `Origin`, when present, in the allowlist (`--origin`, default the published page,
//!   `https://emberian.github.io`). CORS preflights are answered for allowed origins only, with
//!   `Access-Control-Allow-Private-Network: true` (Chrome's Private Network Access).
//!
//! **What the page chooses, and what it cannot.** Fixed at start, out of the page's reach: the
//! profile (its cluster, programs and keypair, which pays), the seat-fee cap (`--max-seat-fee`),
//! how many requests this bridge creates in its life (`--max-requests`), the WebTransport bind
//! address. The page chooses, per job (`POST /v1/prove`, a JSON object):
//!
//! | field | what |
//! |---|---|
//! | `url` | an `https://` URL whose host resolves only to public addresses |
//! | `headers`, `redact_headers` | `Name: value` lines it sends, and names whose values stay private (the bridge adds no credential of its own) |
//! | `pointer`, `type` | the value read (`/result/unixtime`, `number`/`string`/`bool`/`raw`) |
//! | `seat` | the seat account (base58) |
//! | `seat_tcp` | the seat daemon's `host:port`, public addresses only; or |
//! | `relay` | `{"at": "host:port", "registration": "<hex>"}`: a browser seat reached through `pqtlsn relay`; the job's `fragment` is then the page fragment to hand that seat's tab; or |
//! | `seat_direct` | `true`: a browser seat that dials this bridge over WebTransport (`--direct-bind`); the job's `registration` is what to hand its tab |
//! | `seat_fee` | DREGG base units, at most the cap |
//! | `deadline_slots` | optional |
//! | `response_is_public` | must be `true`: the page said the response becomes public and the user agreed |
//! | `no_settle` | leave the request open once answered (a consumer such as the escrow page reads it first), then `POST /v1/jobs/<n>/finish` |
//! | `request` | an existing request this bridge's key created, to answer instead of creating one |
//!
//! It chooses no policy and no engine: every job is a self-proving, joint, unchecked request
//! under the authenticated engine, which the table serves over each kind of seat the page can name.
//! One job runs at a time, in this process.
//!
//! **A hostile web page, without the token,** can find that something listens on the port and
//! nothing else: every request without the token is refused once its head (at most `MAX_HEAD`
//! bytes) is read, before its body is read or anything it says is acted on, with no CORS headers,
//! so the page cannot read even the refusal. The one exception is a CORS preflight (`OPTIONS`,
//! which a browser sends without credentials): it is answered, for the allowed Host and Origin
//! only, and does nothing.
//!
//! **A hostile page that has the token** can spend what the caps allow: up to `--max-requests`
//! requests, each escrowing at most `--max-seat-fee` plus transaction fees and rent from the
//! keypair, and each publishing a public HTTPS response it chose, fetched from this machine's
//! address with headers it supplied. It cannot read files, use a credential it does not already
//! have, reach a host (the server's, the seat's or the relay's) that resolves to a loopback,
//! private, link-local or unique-local address (each is resolved once and dialled at the addresses
//! checked), choose another keypair, program or RPC endpoint, or sign any transaction but a job's
//! fixed steps. Stop the bridge (Ctrl-C) and the token dies with it.

use crate::answer::{self, Question, Reach};
use crate::ctx::{Ctx, Global};
use crate::out::{b58, dregg, parse_dregg, Out};
use crate::profile::{self, Res};
use crate::question::{pointer_query, ValueType};
use pqtlsn_sol_seat::soltx::Address;
use pqtlsn_sol_wire::account::request as rq;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

#[derive(clap::Args, Clone)]
pub struct Args {
    /// Where to listen: a loopback address (port 0 picks a free one).
    #[arg(long, default_value = "127.0.0.1:0")]
    pub listen: SocketAddr,
    /// A web origin allowed to drive this bridge (repeatable); default the published page's.
    #[arg(long = "origin")]
    pub origins: Vec<String>,
    /// The page to open, printed with the bridge's address and token in its fragment.
    #[arg(long, default_value = "https://emberian.github.io/pqtlsn/sol/prove/")]
    pub page: String,
    /// The most a job may offer its seat, in DREGG.
    #[arg(long, value_parser = parse_dregg)]
    pub max_seat_fee: u64,
    /// How many requests this bridge creates before it refuses more.
    #[arg(long, default_value_t = 10)]
    pub max_requests: usize,
    /// Where a browser seat dials this bridge over WebTransport (UDP `ip:port`, bound while its job
    /// runs); without it, a job reaches its seat by TCP or through a relay.
    #[arg(long)]
    pub direct_bind: Option<SocketAddr>,
    /// The address the tab reaches, if not the bound one.
    #[arg(long, requires = "direct_bind", conflicts_with = "direct_map_ports")]
    pub direct_public: Option<SocketAddr>,
    /// Behind a home router: map `--direct-bind`'s port on the router (PCP, NAT-PMP or UPnP-IGD)
    /// while a job waits for its tab, so the registration names the router's public address.
    #[arg(long, requires = "direct_bind")]
    pub direct_map_ports: bool,
}

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 16;
const LOG_LINES: usize = 400;
/// How long a job waits for a browser seat to reach it.
const SEAT_WAIT: Duration = Duration::from_secs(300);

#[derive(Default)]
struct Job {
    /// A job that may create a request (counted against `--max-requests`), not a finish.
    proves: bool,
    /// For a prove job: a finish of its request was started.
    finishing: bool,
    running: bool,
    ok: Option<bool>,
    log: VecDeque<String>,
    result: Option<Value>,
    dir: PathBuf,
}

/// How a job reaches its seat, as the page asked (checked).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Way {
    /// The seat daemon at this checked public address.
    Tcp(String),
    /// Through the relay at this checked public address, with its registration (hex).
    Relay { at: String, registration: String },
    /// The tab dials this bridge.
    Direct,
}

/// A job as the page asked it, checked against this bridge's limits.
#[derive(Clone, Debug)]
struct Spec {
    question: Question,
    way: Way,
    /// An existing request to answer.
    existing: Option<Address>,
    no_settle: bool,
}

struct Bridge {
    args: Args,
    ctx: Arc<Ctx>,
    token: [u8; 32],
    origins: Vec<String>,
    hosts: Vec<String>,
    jobs: Mutex<Vec<Arc<Mutex<Job>>>>,
    work: PathBuf,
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

fn respond(s: &mut TcpStream, status: u16, cors: Option<&str>, body: &Value) {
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

fn str_field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn strings(v: &Value, k: &str) -> Result<Vec<String>, String> {
    v.get(k)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|h| h.as_str().map(str::to_string).ok_or_else(|| format!("{k}: a list of strings")))
        .collect()
}

/// `host:port` resolved and checked to be public; the first address, which the job dials.
fn public_addr(what: &str, host_port: &str) -> Result<String, String> {
    let a = pqtlsn_cli::public::resolve_public_addr(host_port).map_err(|e| format!("{what}: {e}"))?;
    a.first().map(ToString::to_string).ok_or_else(|| format!("{what}: {host_port} resolves to nothing"))
}

/// A job's body, checked: the page's choices within this bridge's limits, and nothing else of the
/// page's.
///
/// # Seam contract: page to bridge
///
/// *The bridge guarantees:* a job is one self-proving, joint, unchecked request under the
/// authenticated engine (no field of the page changes the policy or the engine), for a URL, a
/// seat and a relay that resolve to public addresses only, dialed at the addresses checked here,
/// with a seat fee under the cap.
///
/// *It assumes of the page:* that it holds the token, and nothing more.
///
/// *A breach is caught by* `tests::a_job_asks_the_one_policy_the_page_can_have` and
/// `tests::a_page_reaches_only_public_addresses`.
fn spec(body: &Value, max_seat_fee: u64, direct: bool) -> Result<Spec, String> {
    let url = str_field(body, "url").ok_or("url")?;
    let mut request = pqtlsn_cli::notarize::Request::get(url)?;
    request.headers = strings(body, "headers")?;
    request.redact_headers = strings(body, "redact_headers")?;
    // Resolved and checked once; the session dials these addresses.
    request.url.pin = pqtlsn_cli::public::resolve_public(&request.url.host, request.url.port)?;
    let seat = crate::net::addr("seat", str_field(body, "seat").ok_or("seat")?)?;
    let way = match (str_field(body, "seat_tcp"), body.get("relay"), body.get("seat_direct").and_then(Value::as_bool)) {
        (Some(t), None, None | Some(false)) => Way::Tcp(public_addr("seat_tcp", t)?),
        (None, Some(r), None | Some(false)) => Way::Relay {
            at: public_addr("relay.at", str_field(r, "at").ok_or("relay.at: the relay's prover address, host:port")?)?,
            registration: {
                let h = str_field(r, "registration").ok_or("relay.registration: the relay's registration, hex")?.trim();
                if h.is_empty() || h.len() > 4096 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("relay.registration: the relay's registration, hex".into());
                }
                h.to_string()
            },
        },
        (None, None, Some(true)) if direct => Way::Direct,
        (None, None, Some(true)) => return Err("this bridge was started without --direct-bind: seat_direct is not offered".into()),
        _ => return Err("one of seat_tcp (host:port), relay ({at, registration}) or seat_direct: true".into()),
    };
    let existing = str_field(body, "request").map(|r| crate::net::addr("request", r)).transpose()?;
    let (pointer, seat_fee) = if existing.is_some() {
        (None, None)
    } else {
        if body.get("response_is_public") != Some(&Value::Bool(true)) {
            return Err("response_is_public: the response becomes public on-chain; the page must say so and the user agree".into());
        }
        let fee = body.get("seat_fee").and_then(Value::as_u64).ok_or("seat_fee")?;
        if fee > max_seat_fee {
            return Err(format!("seat_fee {} DREGG is above this bridge's cap {} DREGG", dregg(fee), dregg(max_seat_fee)));
        }
        (Some(str_field(body, "pointer").ok_or("pointer")?), Some(fee))
    };
    let ty = match str_field(body, "type").unwrap_or("number") {
        "number" => ValueType::Number,
        "string" => ValueType::String,
        "bool" => ValueType::Bool,
        "raw" => ValueType::Raw,
        t => return Err(format!("type {t}: number, string, bool or raw")),
    };
    let query = match pointer {
        Some(p) => pointer_query(p, ty.code(), "application/json", 1 << 16, true)?.encode().to_vec(),
        None => Vec::new(),
    };
    let question = Question {
        requests: vec![request],
        query,
        seats: vec![seat],
        pool: None,
        seat_fee,
        deadline_slots: body.get("deadline_slots").and_then(Value::as_u64),
        limits: None,
        check: None,
        spki_sha256: None,
        template: None,
        sealed_to: None,
    };
    Ok(Spec { question, way, existing, no_settle: body.get("no_settle") == Some(&Value::Bool(true)) })
}

impl Bridge {
    /// The job's way to its seat, its files in `dir`.
    fn reach(&self, way: &Way, dir: &std::path::Path) -> Res<Reach> {
        Ok(match way {
            Way::Tcp(at) => Reach::Tcp(at.clone()),
            Way::Relay { at, registration } => {
                let file = dir.join("relay-registration.hex");
                std::fs::write(&file, format!("{registration}\n")).map_err(|e| format!("{}: {e}", file.display()))?;
                Reach::Relay(pqtlsn_transport::relay::RelayDial {
                    at: at.clone(),
                    registration: file,
                    pairing: None,
                    fragment_out: Some(dir.join("fragment")),
                    wait: SEAT_WAIT,
                    // The session's own (`answer::session`).
                    vouch: None,
                })
            }
            Way::Direct => Reach::Direct(pqtlsn_cli::links::DirectArgs {
                bind: self.args.direct_bind.ok_or("this bridge was started without --direct-bind")?,
                public: self.args.direct_public,
                registration_out: Some(dir.join("registration.hex")),
                wait: SEAT_WAIT,
                secret_file: None,
                wss: None,
                portmap: self.args.direct_map_ports.then(pqtlsn_transport::portmap::Gateway::discover),
            }),
        })
    }

    fn start_job(self: &Arc<Self>, body: &Value) -> Result<usize, String> {
        let mut jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        if jobs.iter().any(|j| j.lock().unwrap_or_else(PoisonError::into_inner).running) {
            return Err("a job is running; one at a time".into());
        }
        if jobs.iter().filter(|j| j.lock().unwrap_or_else(PoisonError::into_inner).proves).count() >= self.args.max_requests {
            return Err(format!("this bridge has run its {} jobs; restart it to allow more", self.args.max_requests));
        }
        let spec = spec(body, self.args.max_seat_fee, self.args.direct_bind.is_some())?;
        let id = jobs.len();
        let dir = self.work.join(format!("job-{id}"));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let reach = self.reach(&spec.way, &dir)?;
        let job = Arc::new(Mutex::new(Job { proves: true, running: true, dir, ..Job::default() }));
        jobs.push(job.clone());
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let out = captured(&job);
            let r = prove(&ctx, &spec, reach, &out);
            let mut j = job.lock().unwrap_or_else(PoisonError::into_inner);
            j.running = false;
            j.ok = Some(r.is_ok());
            match r {
                Ok(v) => j.result = Some(v),
                Err(e) => j.log.push_back(format!("error: {e}")),
            }
        });
        Ok(id)
    }

    /// Finish the request prove job `of` answered and left open: a job of its own.
    fn finish_job(self: &Arc<Self>, of: usize) -> Result<usize, String> {
        let mut jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        if jobs.iter().any(|j| j.lock().unwrap_or_else(PoisonError::into_inner).running) {
            return Err("a job is running; one at a time".into());
        }
        let request = {
            let mut j = jobs.get(of).ok_or("no such job")?.lock().unwrap_or_else(PoisonError::into_inner);
            let open = j.proves && !j.finishing && j.ok == Some(true) && j.result.as_ref().and_then(|r| r.get("settled")) == Some(&false.into());
            let request = j.result.as_ref().and_then(|r| str_field(r, "request")).map(str::to_string);
            let request = request.filter(|_| open).ok_or("that job left no request open to finish")?;
            j.finishing = true;
            crate::net::addr("request", &request)?
        };
        let id = jobs.len();
        let job = Arc::new(Mutex::new(Job { running: true, dir: self.work.join(format!("job-{id}")), ..Job::default() }));
        jobs.push(job.clone());
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let out = captured(&job);
            let r = crate::finish::finish(&ctx, &request, &out);
            let mut j = job.lock().unwrap_or_else(PoisonError::into_inner);
            j.running = false;
            j.ok = Some(r.is_ok());
            if let Err(e) = &r {
                j.log.push_back(format!("error: {e}"));
            }
            j.result = Some(json!({ "request": b58(&request), "closed": r.is_ok() }));
        });
        Ok(id)
    }

    fn job_json(&self, id: usize) -> Option<Value> {
        let job = self.jobs.lock().unwrap_or_else(PoisonError::into_inner).get(id)?.clone();
        let j = job.lock().unwrap_or_else(PoisonError::into_inner);
        let read = |f: &str| std::fs::read_to_string(j.dir.join(f)).ok().map(|s| s.trim().to_string());
        let state = match (j.running, j.ok) {
            (true, _) => "running",
            (false, Some(true)) => "done",
            _ => "failed",
        };
        Some(json!({ "job": id, "state": state, "registration": read("registration.hex"), "fragment": read("fragment"),
            "log": j.log.iter().collect::<Vec<_>>(), "result": j.result }))
    }

    fn handle(self: &Arc<Self>, mut s: TcpStream) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(req) = read_head(&mut s) else {
            respond(&mut s, 400, None, &json!({"error": "malformed request"}));
            return;
        };
        let cors = match gate(&req, &self.token, &self.hosts, &self.origins) {
            Ok(cors) => cors,
            Err((status, why)) => {
                respond(&mut s, status, None, &json!({ "error": why }));
                return;
            }
        };
        if req.method == "OPTIONS" {
            respond(&mut s, 204, cors, &Value::Null);
            return;
        }
        let Ok(body) = read_body(&mut s, &req) else {
            respond(&mut s, 400, cors, &json!({"error": "malformed body"}));
            return;
        };
        let (status, body) = match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/hello") => (
                200,
                json!({ "bridge": 2, "version": crate::VERSION, "requester": b58(&self.requester()), "program": b58(&self.ctx.base()),
                    "max_seat_fee": self.args.max_seat_fee, "max_requests": self.args.max_requests, "seat_direct": self.args.direct_bind.is_some(),
                    "relay": true }),
            ),
            ("POST", "/v1/prove") => match serde_json::from_slice::<Value>(&body).map_err(|e| e.to_string()).and_then(|b| self.start_job(&b)) {
                Ok(id) => (200, json!({ "job": id })),
                Err(e) => (409, json!({ "error": e })),
            },
            ("POST", p) if p.starts_with("/v1/jobs/") && p.ends_with("/finish") => {
                match p["/v1/jobs/".len()..p.len() - "/finish".len()]
                    .parse()
                    .map_err(|_| "no such job".to_string())
                    .and_then(|of| self.finish_job(of))
                {
                    Ok(id) => (200, json!({ "job": id })),
                    Err(e) => (409, json!({ "error": e })),
                }
            }
            ("GET", p) if p.starts_with("/v1/jobs/") => match p["/v1/jobs/".len()..].parse().ok().and_then(|id| self.job_json(id)) {
                Some(j) => (200, j),
                None => (404, json!({"error": "no such job"})),
            },
            _ => (404, json!({"error": "no such endpoint"})),
        };
        respond(&mut s, status, cors, &body);
    }

    fn requester(&self) -> Address {
        self.ctx.keypair().map(|k| k.address()).unwrap_or([0; 32])
    }
}

/// What a request's head earns before its body is read: refused (a status and the reason, sent
/// with no CORS headers, so a page cannot read it), or let through with the CORS origin to answer.
/// The token comes first, except on a CORS preflight, which a browser sends without credentials:
/// that is answered for the allowed Host and Origin only, and does nothing.
fn gate<'a>(req: &'a Req, token: &[u8; 32], hosts: &[String], origins: &[String]) -> Result<Option<&'a str>, (u16, &'static str)> {
    if req.method != "OPTIONS" {
        let t = req.headers.get("authorization").and_then(|a| a.strip_prefix("Bearer ")).and_then(|t| pqtlsn_crypto::parse_hex(t.trim()));
        if !t.is_some_and(|t| ct_eq(&t, token)) {
            return Err((401, "token"));
        }
    }
    if !req.headers.get("host").is_some_and(|h| hosts.iter().any(|a| a == h)) {
        return Err((403, "Host"));
    }
    match req.headers.get("origin") {
        Some(o) if origins.iter().any(|a| a == o) => Ok(Some(o.as_str())),
        Some(_) => Err((403, "Origin")),
        None => Ok(None),
    }
}

/// An output whose progress lines go to `job`'s log.
fn captured(job: &Arc<Mutex<Job>>) -> Out {
    let j = job.clone();
    Out::captured(Arc::new(move |line: &str| {
        let mut j = j.lock().unwrap_or_else(PoisonError::into_inner);
        if j.log.len() == LOG_LINES {
            j.log.pop_front();
        }
        j.log.push_back(line.to_string());
    }))
}

/// One prove job: create the request (or take the existing one), answer it, and settle and close
/// it unless the page asked to keep it open.
fn prove(ctx: &Ctx, spec: &Spec, reach: Reach, out: &Out) -> Res<Value> {
    let mut q = spec.question.clone();
    let request = match spec.existing {
        Some(r) => {
            // An existing request: its own seats and template, which the answer checks (the job's
            // way reaches the first it lists).
            let d = crate::finish::request(ctx, &r)?;
            q.seats = rq::seats(&d).ok_or("not a request listing 1 to 4 seats")?.to_vec();
            r
        }
        None => answer::create(ctx, &q, out)?.request,
    };
    out.note(format!("request {}", b58(&request)));
    let ans = answer::answer_with(ctx, &request, &q, Some(reach), pqtlsn_mpc::session::Engine::Authenticated, out)?;
    let settled = if spec.no_settle { false } else { crate::finish::finish(ctx, &request, out).map(|_| true)? };
    let mut v = ans.json();
    v["settled"] = settled.into();
    Ok(v)
}

/// The `Host` values a request may carry: the address bound (what the printed link names), and
/// `localhost` with its port when that is the address bound.
fn allowed_hosts(at: SocketAddr) -> Vec<String> {
    let mut hosts = vec![at.to_string()];
    if at.ip() == std::net::Ipv4Addr::LOCALHOST || at.ip() == std::net::Ipv6Addr::LOCALHOST {
        hosts.push(format!("localhost:{}", at.port()));
    }
    hosts
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    if !a.listen.ip().is_loopback() {
        return Err(format!("--listen {}: the bridge binds a loopback address only", a.listen));
    }
    let ctx = Arc::new(Ctx::load(g)?);
    let me = ctx.keypair()?.address();
    let pin = answer::prover_pin(&answer::prover_seed(&ctx, out)?);
    let listener = TcpListener::bind(a.listen).map_err(|e| format!("{}: {e}", a.listen))?;
    let at = listener.local_addr().map_err(|e| e.to_string())?;
    let mut token = [0u8; 32];
    pqtlsn_crypto::rng::os_random(&mut token);
    // Each run its own directory: a job's registration and fragment are never an earlier run's.
    let mut run = [0u8; 8];
    pqtlsn_crypto::rng::os_random(&mut run);
    let work = profile::home().join(&ctx.name).join("bridge").join(format!("run-{}", pqtlsn_crypto::hex(&run)));
    let bridge = Arc::new(Bridge {
        token,
        origins: if a.origins.is_empty() { vec!["https://emberian.github.io".into()] } else { a.origins.clone() },
        hosts: allowed_hosts(at),
        jobs: Mutex::new(Vec::new()),
        args: a.clone(),
        ctx,
        work,
    });
    out.note(format!("listening on http://{at} for {}", bridge.origins.join(", ")));
    out.note(format!(
        "pays from {} (seat fee at most {} DREGG, at most {} requests); prover key pin {} (a relay lists it)",
        b58(&me),
        dregg(a.max_seat_fee),
        a.max_requests,
        pqtlsn_crypto::hex(&pin)
    ));
    let link = format!("{}#bridge={at}&token={}", a.page, pqtlsn_crypto::hex(&token));
    if out.json() {
        // It serves until stopped: its one object is printed now, a line of its own.
        println!(
            "{}",
            json!({ "listening": at.to_string(), "link": link, "token": pqtlsn_crypto::hex(&token), "prover_pin": pqtlsn_crypto::hex(&pin) })
        );
    } else {
        out.line(format!("open {link}"));
    }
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

    fn head(method: &str, headers: &[(&str, &str)]) -> Req {
        Req { method: method.into(), path: "/v1/hello".into(), headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() }
    }

    /// Without the token a request gets the token's refusal and nothing else, whatever its Host
    /// and Origin; with it, a rebound Host or a foreign Origin is refused; a preflight is answered
    /// for the allowed Host and Origin only.
    #[test]
    fn host_origin_and_token_gate_every_request() {
        let (token, hosts, origins) = ([7u8; 32], vec!["127.0.0.1:9".to_string()], vec!["https://emberian.github.io".to_string()]);
        let good = format!("Bearer {}", pqtlsn_crypto::hex(&[7u8; 32]));
        let bad = format!("Bearer {}", pqtlsn_crypto::hex(&[8u8; 32]));
        let g = |r: &Req| gate(r, &token, &hosts, &origins).map(|c| c.map(str::to_string));
        let page = ("origin", "https://emberian.github.io");
        assert_eq!(g(&head("GET", &[("host", "127.0.0.1:9"), page, ("authorization", &good)])), Ok(Some(page.1.into())));
        assert_eq!(g(&head("GET", &[("host", "127.0.0.1:9"), ("authorization", &good)])), Ok(None));
        assert_eq!(g(&head("GET", &[("host", "evil.example:9"), ("authorization", &good)])), Err((403, "Host")));
        assert_eq!(g(&head("GET", &[("host", "127.0.0.1:9"), ("origin", "https://evil.example"), ("authorization", &good)])), Err((403, "Origin")));
        for h in [
            &[("host", "127.0.0.1:9"), page, ("authorization", bad.as_str())][..],
            &[("host", "evil.example:9")],
            &[("host", "127.0.0.1:9"), ("origin", "https://evil.example")],
        ] {
            assert_eq!(g(&head("POST", h)), Err((401, "token")), "{h:?}");
        }
        assert_eq!(g(&head("OPTIONS", &[("host", "127.0.0.1:9"), page])), Ok(Some(page.1.into())));
        assert_eq!(g(&head("OPTIONS", &[("host", "127.0.0.1:9"), ("origin", "https://evil.example")])), Err((403, "Origin")));
    }

    /// Audit #19: the Host a request may carry is the address the bridge bound, which its printed
    /// link names: a bridge on 127.0.0.2 answers its own link, and no other loopback name.
    #[test]
    fn the_host_is_the_address_bound() {
        let token = [7u8; 32];
        let auth = format!("Bearer {}", pqtlsn_crypto::hex(&token));
        let ok = |bound: &str, host: &str| {
            let hosts = allowed_hosts(bound.parse().unwrap());
            gate(&head("GET", &[("host", host), ("authorization", &auth)]), &token, &hosts, &[]).is_ok()
        };
        assert!(ok("127.0.0.2:9", "127.0.0.2:9"));
        assert!(!ok("127.0.0.2:9", "127.0.0.1:9") && !ok("127.0.0.2:9", "localhost:9"));
        assert!(ok("127.0.0.1:9", "127.0.0.1:9") && ok("127.0.0.1:9", "localhost:9"));
        assert!(ok("[::1]:9", "[::1]:9") && ok("[::1]:9", "localhost:9"));
        assert!(!ok("127.0.0.1:9", "127.0.0.1:10"), "another port");
    }

    fn body(extra: Value) -> Value {
        let mut b = json!({ "url": "https://1.1.1.1/", "seat": b58(&[5; 32]), "pointer": "/a", "seat_tcp": "1.2.3.4:5", "response_is_public": true, "seat_fee": 300 });
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                b.as_object_mut().unwrap().remove(k);
            } else {
                b[k] = v.clone();
            }
        }
        b
    }

    /// The page has no say in the policy or the engine: whatever fields it adds, a job is the one
    /// self-proving, joint, unchecked request, which the table serves over each kind of seat.
    #[test]
    fn a_job_asks_the_one_policy_the_page_can_have() {
        use pqtlsn_sol_wire::policy::{self, Engine, SeatKind};
        let s =
            spec(&body(json!({ "check": "tags", "engine": "resumption", "pool": true, "prover_fee": 9, "pay_on_match": true })), 300, false).unwrap();
        assert!(s.question.check.is_none() && s.question.pool.is_none(), "self-proving, the default check (none)");
        let asked = s.question.policy(policy::Check::Off, pqtlsn_wire::table::Suite::ChaCha20Poly1305Sha256);
        assert_eq!(
            asked,
            policy::Request {
                mode: policy::Mode::SelfProving,
                check: policy::Check::Off,
                prover_pay: policy::ProverPay::OnAnswer,
                engines: policy::Engines::Any,
                answer: policy::Answer::Public,
                suite: pqtlsn_wire::table::Suite::ChaCha20Poly1305Sha256,
            }
        );
        assert_eq!(policy::request(&asked), Ok(()));
        for seat in [SeatKind::Daemon, SeatKind::Browser] {
            assert!(policy::servable_by(&asked, Engine::Authenticated, seat), "{}", seat.name());
        }
    }

    #[test]
    fn a_job_over_the_fee_cap_or_without_the_public_acknowledgement_is_refused() {
        assert!(spec(&body(json!({ "seat_fee": 301 })), 300, false).unwrap_err().contains("cap"));
        assert!(spec(&body(json!({ "response_is_public": false })), 300, false).unwrap_err().contains("response_is_public"));
        assert!(spec(&body(json!({})), 300, false).is_ok());
        // An existing request is answered as it was made: no fee, no acknowledgement asked again.
        assert!(spec(&body(json!({ "request": b58(&[3; 32]), "seat_fee": null, "response_is_public": null })), 300, false).is_ok());
    }

    /// The URL's host, the seat's and the relay's are the page's to choose, so each must resolve to
    /// public addresses only, and the job dials the addresses checked.
    #[test]
    fn a_page_reaches_only_public_addresses() {
        assert!(spec(&body(json!({ "url": "https://127.0.0.1/" })), 300, false).unwrap_err().contains("non-public"));
        for private in ["127.0.0.1:47910", "10.0.0.2:47910", "192.168.1.1:22", "[::1]:47910", "localhost:47910"] {
            assert!(spec(&body(json!({ "seat_tcp": private })), 300, false).unwrap_err().contains("non-public"), "{private}");
            let relay = json!({ "seat_tcp": null, "relay": { "at": private, "registration": "00ff" } });
            assert!(spec(&body(relay), 300, false).unwrap_err().contains("non-public"), "relay {private}");
        }
        let s = spec(&body(json!({})), 300, false).unwrap();
        assert_eq!(s.way, Way::Tcp("1.2.3.4:5".into()));
        assert_eq!(s.question.requests[0].url.pin, vec!["1.1.1.1:443".parse::<SocketAddr>().unwrap()]);
    }

    /// A browser seat is reached through a relay the page names (its registration as the relay
    /// printed it), or by dialing this bridge if it was started to be dialed; never two ways at
    /// once.
    #[test]
    fn a_job_names_one_way_to_its_seat() {
        let relay = |reg: &str| json!({ "seat_tcp": null, "relay": { "at": "1.2.3.4:47972", "registration": reg } });
        let s = spec(&body(relay("00ff")), 300, false).unwrap();
        assert_eq!(s.way, Way::Relay { at: "1.2.3.4:47972".into(), registration: "00ff".into() });
        assert!(spec(&body(relay("zz")), 300, false).unwrap_err().contains("hex"));
        assert!(spec(&body(json!({ "relay": { "at": "1.2.3.4:47972", "registration": "00" } })), 300, false).is_err(), "two ways");
        let direct = json!({ "seat_tcp": null, "seat_direct": true });
        assert!(spec(&body(direct.clone()), 300, false).unwrap_err().contains("--direct-bind"));
        assert_eq!(spec(&body(direct), 300, true).unwrap().way, Way::Direct);
        assert!(spec(&body(json!({ "seat_tcp": null })), 300, false).is_err(), "no way");
    }
}
