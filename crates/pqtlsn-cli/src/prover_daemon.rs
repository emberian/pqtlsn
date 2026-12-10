//! `pqtlsn prover-daemon`: a pool prover (mode B) left running.
//!
//! Every `poll_s` it lists the program's OPEN requests, keeps those it is willing and able to serve,
//! claims the best one with `pqtlsn-sol claim`, and answers it with a child `pqtlsn prove --request`
//! (session with the request's seat, upload, seal, open, settle, close: see [`crate::prove`]).
//!
//! **What it serves** (each request is read back through the agreeing `RpcChain` before the
//! claim; the listing itself is only discovery):
//! - mode `MODE_POOL`, state OPEN, before its deadline;
//! - naming this prover or no prover;
//! - a prover fee of at least `min_prover_fee`;
//! - a server in `servers` (`null` serves any) whose name resolves to public addresses only (a
//!   requester chose it: the daemon reaches no loopback, private, link-local or unique-local
//!   address for a stranger, and its `prove` dials the addresses it checked, `--public-server`);
//! - a template that is exactly the plain GET of its URL (no extra header): the prover then knows
//!   the request's bytes from the account alone;
//! - a seat this daemon knows how to reach: `seats` maps a seat account to `"host:port"` (its
//!   daemon, by TCP) or to `"direct"` (a browser tab that dials this prover over WebRTC Direct, at
//!   `direct.bind`; the endpoint is bound only while a request this daemon claimed runs). Its DTLS
//!   certificate is kept in `direct.cert` (made on first use), so its registration is the same for
//!   every session: the daemon writes it at start to `<work>/registration.hex` (mode 0600), and
//!   the operator gives it to those seats. It is a secret: its ticket is what admits a browser.
//!
//! **What it exposes to the network.** Nothing at all with TCP seats only: it dials out (the RPC
//! endpoints, the seats, the servers). With `direct`, one UDP port while a claimed session runs;
//! it answers only a browser whose ICE ufrag carries the registration's ticket, so a stranger who
//! finds the port gets no data channel (`pqtlsn_transport::registration`); the session's own link
//! layer then authenticates the seat. Before any claim nothing listens, so the unclaimed-link pool
//! of `pqtlsn_transport::admission` is never exposed to strangers by this daemon.
//!
//! ```json
//! { "rpc": ["https://rpc.example.org", "https://rpc2.example.net"], "program": "<base58>",
//!   "keypair": "/etc/pqtlsn-prover/prover.json", "confirmed": false, "sol_client": null,
//!   "min_prover_fee": 1000000000, "servers": ["api.kraken.com"],
//!   "seats": { "<seat base58>": "seat.example.org:47910", "<seat base58>": "direct" },
//!   "direct": { "bind": "0.0.0.0:47920", "public": null, "cert": "/var/lib/pqtlsn-prover/direct.cert" },
//!   "poll_s": 10, "timeout_s": 300, "work": "/var/lib/pqtlsn-prover", "log": "-" }
//! ```

use pqtlsn_mpc::chain::{base58, base58_decode, base64_decode, ChainView, Endpoint};
use pqtlsn_sol_wire::account::request as rq;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

/// How a seat is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reach {
    Tcp(String),
    Direct,
}

#[derive(Debug)]
struct Config {
    rpc: Vec<String>,
    program: String,
    keypair: PathBuf,
    confirmed: bool,
    sol_client: Option<PathBuf>,
    min_prover_fee: u64,
    servers: Option<Vec<String>>,
    seats: HashMap<[u8; 32], Reach>,
    /// `direct.bind`, `direct.public`, `direct.cert`.
    direct: Option<(std::net::SocketAddr, Option<std::net::SocketAddr>, PathBuf)>,
    poll: Duration,
    timeout_s: u64,
    work: PathBuf,
    log: Option<PathBuf>,
}

fn parse_config(text: &str) -> Result<Config, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let s = |k: &str| v.get(k).and_then(serde_json::Value::as_str).map(str::to_string);
    let need = |k: &str| s(k).ok_or_else(|| format!("config: \"{k}\""));
    let rpc: Vec<String> =
        v.get("rpc").and_then(|r| r.as_array()).ok_or("config: \"rpc\" (a list)")?.iter().filter_map(|e| e.as_str().map(str::to_string)).collect();
    if rpc.is_empty() {
        return Err("config: \"rpc\" lists no endpoint".into());
    }
    let mut seats = HashMap::new();
    for (k, r) in v.get("seats").and_then(|m| m.as_object()).ok_or("config: \"seats\" (seat account -> \"host:port\" or \"direct\")")? {
        let seat: [u8; 32] = base58_decode(k).and_then(|b| b.try_into().ok()).ok_or_else(|| format!("config: seat {k} is not a base58 address"))?;
        let reach = match r.as_str() {
            Some("direct") => Reach::Direct,
            Some(a) if a.contains(':') => Reach::Tcp(a.to_string()),
            _ => return Err(format!("config: seat {k}: \"host:port\" or \"direct\"")),
        };
        seats.insert(seat, reach);
    }
    let direct = match v.get("direct") {
        None | Some(serde_json::Value::Null) => None,
        Some(d) => {
            let addr = |k: &str| {
                d.get(k).and_then(|x| x.as_str()).map(|x| x.parse::<std::net::SocketAddr>().map_err(|e| format!("config: direct.{k}: {e}")))
            };
            let cert = d
                .get("cert")
                .and_then(|x| x.as_str())
                .ok_or("config: direct.cert (the file that keeps the DTLS certificate, so the registration its seats hold stays the same)")?;
            Some((addr("bind").ok_or("config: direct.bind")??, addr("public").transpose()?, PathBuf::from(cert)))
        }
    };
    if direct.is_none() && seats.values().any(|r| *r == Reach::Direct) {
        return Err("config: a seat reached \"direct\" needs \"direct\": {\"bind\": ...}".into());
    }
    let num = |k: &str, d: u64| v.get(k).map_or(Ok(d), |x| x.as_u64().ok_or_else(|| format!("config: \"{k}\" is a number")));
    Ok(Config {
        rpc,
        program: need("program")?,
        keypair: need("keypair")?.into(),
        confirmed: v.get("confirmed").and_then(serde_json::Value::as_bool).unwrap_or(false),
        sol_client: s("sol_client").map(PathBuf::from),
        min_prover_fee: num("min_prover_fee", 0)?,
        servers: match v.get("servers") {
            None | Some(serde_json::Value::Null) => None,
            Some(l) => Some(
                l.as_array().ok_or("config: \"servers\" (a list or null)")?.iter().filter_map(|x| x.as_str().map(str::to_ascii_lowercase)).collect(),
            ),
        },
        seats,
        direct,
        poll: Duration::from_secs(num("poll_s", 10)?.max(1)),
        timeout_s: num("timeout_s", 300)?,
        work: s("work").unwrap_or_else(|| "pqtlsn-prover".into()).into(),
        log: s("log").filter(|l| l != "-").map(PathBuf::from),
    })
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn key_at(d: &[u8], at: usize) -> [u8; 32] {
    d.get(at..at + 32).and_then(|b| b.try_into().ok()).unwrap_or([0; 32])
}

/// The request's URL as stored.
fn url_of(d: &[u8]) -> Option<String> {
    let n = usize::from(u16::from_le_bytes(d.get(rq::URL_LEN..rq::URL_LEN + 2)?.try_into().ok()?));
    String::from_utf8(d.get(rq::URL..rq::URL + n.min(rq::MAX_URL))?.to_vec()).ok()
}

/// Why this daemon will not serve a request, or how it reaches the request's seat.
fn servable(c: &Config, me: &[u8; 32], d: &[u8], slot: u64) -> Result<(String, Reach), String> {
    if d.get(..8) != Some(&rq::MAGIC[..]) {
        return Err("not a request of this layout".into());
    }
    if d[rq::STATE] != rq::OPEN || d[rq::MODE] != rq::MODE_POOL {
        return Err("not an open pool request".into());
    }
    if slot >= u64_at(d, rq::DEADLINE_SLOT) {
        return Err("past its deadline".into());
    }
    let named = key_at(d, rq::PROVER);
    if named != [0; 32] && named != *me {
        return Err("names another prover".into());
    }
    let fee = u64_at(d, rq::PROVER_FEE);
    if fee < c.min_prover_fee {
        return Err(format!("prover fee {fee} below {}", c.min_prover_fee));
    }
    let url_text = url_of(d).ok_or("no URL")?;
    let url = super::parse_https_url(&url_text)?;
    if c.servers.as_ref().is_some_and(|s| !s.contains(&url.host.to_ascii_lowercase())) {
        return Err(format!("server {} not served", url.host));
    }
    let (encoded, _) = super::template_encoded(&url, &[], &[], None, false)?;
    if pqtlsn_tls::request::template_digest(&encoded) != key_at(d, rq::TEMPLATE) {
        return Err("its template is not the plain GET of its URL".into());
    }
    let reach = c.seats.get(&key_at(d, rq::SEAT)).cloned().ok_or("a seat this daemon cannot reach")?;
    Ok((url_text, reach))
}

/// The program's OPEN requests (address, data) as one endpoint lists them: discovery only.
fn list_open(endpoint: &Endpoint, program: &str) -> Result<Vec<([u8; 32], Vec<u8>)>, String> {
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "getProgramAccounts", "params": [program, {
        "encoding": "base64", "commitment": "confirmed",
        "filters": [ { "memcmp": { "offset": 0, "bytes": base58(&rq::MAGIC) } },
                     { "memcmp": { "offset": rq::STATE, "bytes": base58(&[rq::OPEN]) } } ] }] });
    let text = endpoint.call(&body.to_string()).map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let list = v.get("result").and_then(|r| r.as_array()).ok_or_else(|| format!("getProgramAccounts: {}", v.get("error").unwrap_or(&v)))?;
    Ok(list
        .iter()
        .filter_map(|e| {
            let key = base58_decode(e.get("pubkey")?.as_str()?)?.try_into().ok()?;
            let data = base64_decode(e.get("account")?.get("data")?.get(0)?.as_str()?)?;
            Some((key, data))
        })
        .collect())
}

struct Log(Option<std::fs::File>);

impl Log {
    fn line(&mut self, v: serde_json::Value) {
        let l = v.to_string();
        match &mut self.0 {
            Some(f) => {
                let _ = writeln!(f, "{l}");
            }
            None => eprintln!("{l}"),
        }
    }
}

/// The base58 public key of a Solana keypair file.
fn pubkey_of(path: &std::path::Path) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes: Vec<u8> = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    bytes.get(32..64).and_then(|b| b.try_into().ok()).ok_or_else(|| format!("{}: a keypair is 64 bytes", path.display()))
}

pub(crate) fn prover_daemon(path: &str) -> Result<(), String> {
    let c = parse_config(&std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?).map_err(|e| format!("{path}: {e}"))?;
    let me = pubkey_of(&c.keypair)?;
    let commitment = if c.confirmed { pqtlsn_mpc::chain::Commitment::Confirmed } else { pqtlsn_mpc::chain::Commitment::Finalized };
    let view = super::chain_view(&c.rpc.join(","), &c.program, None, commitment)?;
    let lister = Endpoint::parse(&c.rpc[0]).map_err(|e| e.to_string())?;
    let mut log = Log(match &c.log {
        Some(p) => Some(std::fs::OpenOptions::new().create(true).append(true).open(p).map_err(|e| format!("{}: {e}", p.display()))?),
        None => None,
    });
    std::fs::create_dir_all(&c.work).map_err(|e| format!("{}: {e}", c.work.display()))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let sol_client = c.sol_client.clone().unwrap_or_else(|| exe.with_file_name(if cfg!(windows) { "pqtlsn-sol.exe" } else { "pqtlsn-sol" }));
    log.line(serde_json::json!({ "event": "start", "prover": base58(&me), "program": c.program, "seats": c.seats.len() }));
    if let Some((bind, public, cert)) = &c.direct {
        let reg = super::direct_registration(cert, public.unwrap_or(*bind))?;
        let out = c.work.join("registration.hex");
        super::write_private(&out, format!("{}\n", hex::encode(reg.encode())).as_bytes())?;
        log.line(serde_json::json!({ "event": "direct_registration", "file": out, "addr": reg.addr.to_string() }));
    }
    let mut refused: HashMap<[u8; 32], String> = HashMap::new();
    // Requests this daemon has claimed or tried to claim: never tried twice.
    let mut tried = std::collections::HashSet::new();
    loop {
        let slot = view.slot().unwrap_or(0);
        let mut best: Option<(u64, [u8; 32], String, Reach)> = None;
        match list_open(&lister, &c.program) {
            Err(e) => log.line(serde_json::json!({ "event": "list_failed", "error": e })),
            Ok(open) => {
                for (key, _) in open {
                    if tried.contains(&key) {
                        continue;
                    }
                    // Read back through the agreeing view: the listing only says where to look.
                    let d = match view.account(&key) {
                        Ok(Some(d)) => d,
                        _ => continue,
                    };
                    // The requester chose the URL: its host must resolve to public addresses only
                    // (checked again, and pinned, by the child's `--public-server`).
                    match servable(&c, &me, &d, slot).and_then(|(url, reach)| {
                        let u = super::parse_https_url(&url)?;
                        crate::public::resolve_public(&u.host, u.port).map(|_| (url, reach))
                    }) {
                        Ok((url, reach)) => {
                            let fee = u64_at(&d, rq::PROVER_FEE);
                            if best.as_ref().is_none_or(|b| fee > b.0) {
                                best = Some((fee, key, url, reach));
                            }
                        }
                        Err(why) => {
                            if refused.insert(key, why.clone()).as_deref() != Some(why.as_str()) {
                                log.line(serde_json::json!({ "event": "skip", "request": base58(&key), "why": why }));
                            }
                        }
                    }
                }
            }
        }
        if let Some((fee, key, url, reach)) = best {
            let r = base58(&key);
            log.line(serde_json::json!({ "event": "claim", "request": r, "prover_fee": fee, "url": url }));
            tried.insert(key);
            let claimed = std::process::Command::new(&sol_client)
                .args(["claim", "--rpc", &super::prove::rpc_url(&c.rpc[0]), "--program", &c.program, "--keypair"])
                .arg(&c.keypair)
                .args(["--request", &r])
                .stdin(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if claimed {
                let work = c.work.join(&r);
                let mut cmd = std::process::Command::new(&exe);
                cmd.args(["prove", "--public-server", "--rpc", &c.rpc.join(","), "--program", &c.program, "--keypair"]).arg(&c.keypair);
                cmd.args(["--request", &r, "--url", &url, "--timeout", &c.timeout_s.to_string(), "--work"]).arg(&work);
                cmd.arg("--sol-client").arg(&sol_client);
                if c.confirmed {
                    cmd.arg("--confirmed");
                }
                match &reach {
                    Reach::Tcp(addr) => {
                        cmd.args(["--seat-tcp", addr]);
                    }
                    Reach::Direct => {
                        let (bind, public, cert) = c.direct.clone().expect("checked at load");
                        cmd.args(["--seat-direct", &bind.to_string()]);
                        if let Some(p) = public {
                            cmd.args(["--seat-direct-public", &p.to_string()]);
                        }
                        cmd.arg("--seat-direct-cert").arg(cert);
                    }
                }
                let out = cmd.stdin(std::process::Stdio::null()).output();
                let (ok, result) = match &out {
                    Ok(o) => (o.status.success(), serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap_or(serde_json::Value::Null)),
                    Err(_) => (false, serde_json::Value::Null),
                };
                if let Ok(o) = &out {
                    let _ = std::fs::create_dir_all(&work);
                    let _ = std::fs::write(work.join("prove.log"), &o.stderr);
                }
                log.line(serde_json::json!({ "event": if ok { "answered" } else { "failed" }, "request": r, "result": result }));
            } else {
                log.line(serde_json::json!({ "event": "claim_failed", "request": r }));
            }
            continue;
        }
        std::thread::sleep(c.poll);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEAT: [u8; 32] = [5; 32];

    fn config() -> Config {
        parse_config(&format!(
            r#"{{"rpc": ["127.0.0.1:8899"], "program": "11111111111111111111111111111111", "keypair": "k.json",
                "min_prover_fee": 100, "servers": ["api.kraken.com"], "seats": {{"{}": "seat.example:47910"}}}}"#,
            base58(&SEAT)
        ))
        .unwrap()
    }

    fn request(url: &str) -> Vec<u8> {
        let mut d = vec![0u8; rq::HEAD_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::OPEN;
        d[rq::MODE] = rq::MODE_POOL;
        d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&1000u64.to_le_bytes());
        d[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&100u64.to_le_bytes());
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&SEAT);
        d[rq::URL_LEN..rq::URL_LEN + 2].copy_from_slice(&(url.len() as u16).to_le_bytes());
        d[rq::URL..rq::URL + url.len()].copy_from_slice(url.as_bytes());
        let u = super::super::parse_https_url(url).unwrap();
        let (t, _) = super::super::template_encoded(&u, &[], &[], None, false).unwrap();
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&pqtlsn_tls::request::template_digest(&t));
        d
    }

    #[test]
    fn serves_only_what_it_is_configured_and_able_to() {
        let c = config();
        let me = [1; 32];
        let ok = request("https://api.kraken.com/0/public/Time");
        assert_eq!(servable(&c, &me, &ok, 10).unwrap().1, Reach::Tcp("seat.example:47910".into()));
        assert!(servable(&c, &me, &ok, 1000).unwrap_err().contains("deadline"));
        let mut cheap = ok.clone();
        cheap[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&99u64.to_le_bytes());
        assert!(servable(&c, &me, &cheap, 10).unwrap_err().contains("fee"));
        let mut other = ok.clone();
        other[rq::PROVER..rq::PROVER + 32].copy_from_slice(&[2; 32]);
        assert!(servable(&c, &me, &other, 10).unwrap_err().contains("another prover"));
        let mut mine = ok.clone();
        mine[rq::PROVER..rq::PROVER + 32].copy_from_slice(&me);
        assert!(servable(&c, &me, &mine, 10).is_ok());
        let mut tpl = ok.clone();
        tpl[rq::TEMPLATE] ^= 1;
        assert!(servable(&c, &me, &tpl, 10).unwrap_err().contains("template"));
        let mut seat = ok.clone();
        seat[rq::SEAT] ^= 1;
        assert!(servable(&c, &me, &seat, 10).unwrap_err().contains("seat"));
        assert!(servable(&c, &me, &request("https://example.com/x"), 10).unwrap_err().contains("not served"));
        let mut self_mode = ok;
        self_mode[rq::MODE] = rq::MODE_SELF;
        assert!(servable(&c, &me, &self_mode, 10).is_err());
    }

    #[test]
    fn a_direct_seat_needs_a_direct_endpoint() {
        let text = format!(r#"{{"rpc": ["127.0.0.1:1"], "program": "p", "keypair": "k", "seats": {{"{}": "direct"}}}}"#, base58(&SEAT));
        assert!(parse_config(&text).unwrap_err().contains("direct"));
        // Review D1: a direct endpoint needs the file that keeps its certificate (and so its ticket).
        let text = format!(
            r#"{{"rpc": ["127.0.0.1:1"], "program": "p", "keypair": "k", "seats": {{"{}": "direct"}}, "direct": {{"bind": "127.0.0.1:47920"}}}}"#,
            base58(&SEAT)
        );
        assert!(parse_config(&text).unwrap_err().contains("direct.cert"));
    }

    /// Review D1: the registration the daemon writes at start, from its kept certificate, is the
    /// one the endpoint `prove --seat-direct-cert` binds with that certificate hands out, ticket
    /// included, on every run.
    #[test]
    fn the_daemons_registration_is_the_endpoints_on_every_run() {
        use pqtlsn_transport::admission::{Admission, Bounds};
        use pqtlsn_transport::rtc::{certificate_from_der, DirectConfig, DirectEndpoint};
        let dir = std::env::temp_dir().join(format!("pqtlsn-daemon-direct-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_file = dir.join("direct.cert");
        let _ = std::fs::remove_file(&cert_file);
        let bind: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let public: std::net::SocketAddr = "198.51.100.7:47920".parse().unwrap();
        let reg = super::super::direct_registration(&cert_file, public).unwrap();
        assert_eq!(super::super::direct_registration(&cert_file, public).unwrap(), reg, "the same file, the same registration");
        let (cert, key) = super::super::direct_certificate(&cert_file).unwrap();
        let ep = DirectEndpoint::bind(DirectConfig {
            bind,
            public: Some(public),
            cert: certificate_from_der(cert, key),
            admission: Admission::new(Bounds::default()),
        })
        .unwrap();
        assert_eq!(ep.registration(), reg);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
