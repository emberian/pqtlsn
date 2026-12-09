#![forbid(unsafe_code)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::notarize::{notarize as mpc_notarize, Notarized, Timing};
use pqtlsn_mpc::receipt::{Receipt, Verified};
use pqtlsn_mpc::session::{Config, Engine, KeyExchange, Mode, Session};
use pqtlsn_tls::flight::FlightPolicy;

#[derive(Parser)]
#[command(name = "pqtlsn", version, about = "Post-quantum TLS 1.3 notary client")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum GroupChoice {
    /// Try pure MLKEM1024 first, then X25519MLKEM768 if the server rejects the pure share.
    Auto,
    /// Pure MLKEM1024 (0x0202).
    Pure,
    /// RFC 10024 X25519MLKEM768 (0x11EC).
    Hybrid,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum EngineChoice {
    /// Authenticated garbling: actively secure, peek resistant (the prover cannot read the
    /// response before the notary signs).
    Authenticated,
    /// Garble-then-prove: an order of magnitude less traffic; no forged receipt, but a cheating
    /// prover can read the response before committing to it (it then gets no receipt).
    Asymmetric,
    /// Ticket to Hide (Little, Roche, Varia, ePrint 2026/540) on garble-then-prove: the notary
    /// fetches a resumption ticket over its own full handshake and holds the PSK and the key
    /// exchange; the notarized connection resumes it (psk_dhe_ke). Needs a server that resumes
    /// from the prover's address; not peek resistant; in-process notary only for now.
    Resumption,
}

impl EngineChoice {
    fn engine(self) -> Engine {
        match self {
            Self::Authenticated => Engine::Authenticated,
            Self::Asymmetric => Engine::Asymmetric,
            Self::Resumption => Engine::Resumption,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Probe live TLS servers for pure MLKEM1024 and hybrid X25519MLKEM768 support.
    Probe { host_port: String },
    /// Notarize one HTTPS GET with the prover and one notary running the TLS client in MPC.
    #[command(name = "notarize-2pc")]
    Notarize2pc {
        #[arg(long)]
        url: String,
        #[arg(long)]
        redact_header: Vec<String>,
        /// Extra HTTP header as `Name: value`; may be repeated.
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long, default_value = "auto")]
        group: GroupChoice,
        /// Put the released server traffic secret in the receipt, so anyone can read the response.
        #[arg(long)]
        disclose_response: bool,
        #[arg(long, default_value = "authenticated")]
        engine: EngineChoice,
        /// Split the X25519MLKEM768 key exchange instead of sharing it: this prover alone holds
        /// the ML-KEM-768 key, the notary alone the X25519 scalar, and only the key schedule is
        /// computed jointly. Privacy against the notary then rests on ML-KEM alone; the receipt
        /// says its integrity rests on X25519 during the session (`pqtlsn_mpc::split_hybrid`).
        #[arg(long)]
        split_hybrid: bool,
        /// Where to write the receipt (its byte format is `pqtlsn_mpc::receipt`).
        #[arg(long, default_value = "receipt.pqtlsn")]
        out: String,
        /// Run the notary in another process (see `notary-serve`) at `host:port` instead of in
        /// this one.
        #[arg(long)]
        notary: Option<String>,
    },
    /// Serve as the notary of `notarize-2pc --notary`: one session per connection, in this
    /// process; verifies each server for the name the prover asks for against the web roots.
    NotaryServe {
        #[arg(long)]
        listen: String,
        /// Engines to serve (repeatable); default both.
        #[arg(long)]
        engine: Vec<EngineChoice>,
        /// Also serve the split-hybrid key exchange (`notarize-2pc --split-hybrid`): what this
        /// notary signs for it rests on X25519 not being broken by the prover during the session.
        #[arg(long)]
        serve_split_hybrid: bool,
        /// Stop after this many sessions.
        #[arg(long)]
        sessions: Option<usize>,
    },
    /// Notarize one HTTPS GET with the prover and `n` notary seats, `t` of which release.
    NotarizeQuorum {
        #[arg(short)]
        t: u16,
        #[arg(short)]
        n: u16,
        #[arg(long)]
        url: String,
        #[arg(long)]
        redact_header: Vec<String>,
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long, default_value = "auto")]
        group: GroupChoice,
        #[arg(long)]
        disclose_response: bool,
        #[arg(long, default_value = "receipt.pqtlsn")]
        out: String,
    },
    /// Verify a receipt file and print what it attests.
    Verify {
        receipt: String,
        /// SHA3-256 (hex) of a seat verification key you trust; repeat for each seat. Without
        /// any, the keys the receipt carries are used and printed for you to compare.
        #[arg(long = "pin")]
        pins: Vec<String>,
    },
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("system clock before epoch").as_secs()
}

fn split_host_port(host_port: &str) -> Result<(String, u16), String> {
    let (host, port) = host_port.rsplit_once(':').ok_or("expected host:port")?;
    if host.is_empty() {
        return Err("empty host".into());
    }
    let port = port.parse::<u16>().map_err(|_| "invalid port")?;
    Ok((host.to_string(), port))
}

struct HttpsUrl {
    host: String,
    port: u16,
    path: String,
}

fn parse_https_url(url: &str) -> Result<HttpsUrl, String> {
    let rest = url.strip_prefix("https://").ok_or("only https:// URLs are supported")?;
    if rest.contains('#') || rest.contains('@') {
        return Err("fragments and userinfo are not accepted in HTTPS URLs".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("invalid URL authority".into());
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("IPv6 literals are not yet supported by this CLI".into());
        }
        (h.to_string(), p.parse::<u16>().map_err(|_| "invalid HTTPS port")?)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err("empty URL host".into());
    }
    Ok(HttpsUrl { host, port, path: path.to_string() })
}

fn parse_headers(raw: &[String]) -> Result<Vec<(String, String)>, String> {
    raw.iter()
        .map(|h| {
            let (name, value) = h.split_once(':').ok_or_else(|| format!("header {h:?} is not `Name: value`"))?;
            Ok((name.trim().to_string(), value.trim().to_string()))
        })
        .collect()
}

/// One plain TLS client (the clear engine) through the notarization driver: `GET /` in `group`.
fn clear_get(host: &str, port: u16, group: NamedGroup) -> Result<Notarized, String> {
    let request = pqtlsn_tls::http::build_get_request(host, "/", &[]).map_err(|e| e.to_string())?;
    let mut engine = ClearEngine::new(group, CipherSuite::ChaCha20Poly1305Sha256, FlightPolicy::web(host, now_unix()));
    let mut stream = connect(host, port)?;
    mpc_notarize(&mut engine, &mut stream, host, &request, &[], Timing::default()).map_err(|e| e.to_string())
}

fn connect(host: &str, port: u16) -> Result<std::net::TcpStream, String> {
    let stream = std::net::TcpStream::connect((host, port)).map_err(|e| format!("{host}:{port}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

fn probe(host_port: &str) -> Result<(), String> {
    let (host, port) = split_host_port(host_port)?;
    let mut rows = Vec::new();
    for group in [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768, NamedGroup::MlKem768] {
        let start = std::time::Instant::now();
        let mut row = serde_json::json!({ "group": group.name(), "group_code": format!("{:#06x}", group.id()) });
        match clear_get(&host, port, group) {
            Ok(n) => {
                row["supported"] = true.into();
                row["cipher_suite"] = CipherSuite::ChaCha20Poly1305Sha256.name().into();
                row["certificate_chain_len"] = n.flight.certificate_chain.len().into();
                row["status_line"] = String::from_utf8_lossy(n.response_plaintext.split(|b| *b == b'\r').next().unwrap_or_default()).into();
            }
            Err(e) => {
                row["supported"] = false.into();
                row["error"] = e.into();
            }
        }
        row["elapsed_ms"] = (start.elapsed().as_millis() as u64).into();
        rows.push(row);
    }
    let out = serde_json::json!({ "host": host, "port": port, "probes": rows });
    println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
    Ok(())
}

/// The group to run the MPC handshake in: `auto` asks the server with a plain client first (the
/// prover's own connection, no secrets involved).
fn choose_group(url: &HttpsUrl, choice: GroupChoice) -> Result<NamedGroup, String> {
    let candidates: &[NamedGroup] = match choice {
        GroupChoice::Auto => &[NamedGroup::MlKem1024, NamedGroup::X25519MlKem768],
        GroupChoice::Pure => return Ok(NamedGroup::MlKem1024),
        GroupChoice::Hybrid => return Ok(NamedGroup::X25519MlKem768),
    };
    let mut errors = Vec::new();
    for group in candidates {
        match clear_get(&url.host, url.port, *group) {
            Ok(_) => return Ok(*group),
            Err(e) => errors.push(format!("{}: {e}", group.name())),
        }
    }
    Err(format!("no post-quantum group completed a probe handshake ({})", errors.join("; ")))
}

/// Byte ranges of the values of the named headers in `request`.
fn header_value_ranges(request: &[u8], names: &[String]) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut at = 0;
    for line in request.split(|b| *b == b'\n') {
        let len = line.len() + 1;
        if let Some(colon) = line.iter().position(|b| *b == b':') {
            let name = String::from_utf8_lossy(&line[..colon]);
            if names.iter().any(|n| n.eq_ignore_ascii_case(name.trim())) {
                let mut start = at + colon + 1;
                while request.get(start) == Some(&b' ') {
                    start += 1;
                }
                let end = at + line.len() - usize::from(line.ends_with(b"\r"));
                out.push(start..end.max(start));
            }
        }
        at += len;
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn notarize(
    url_text: &str,
    seats: usize,
    threshold: usize,
    redact_headers: &[String],
    raw_headers: &[String],
    choice: GroupChoice,
    disclose_response: bool,
    engine: Engine,
    key_exchange: KeyExchange,
    notary: Option<&str>,
    out: &str,
) -> Result<(), String> {
    let url = parse_https_url(url_text)?;
    let headers = parse_headers(raw_headers)?;
    let group = match key_exchange {
        KeyExchange::Shared => choose_group(&url, choice)?,
        KeyExchange::SplitHybrid if matches!(choice, GroupChoice::Pure) => {
            return Err("--split-hybrid needs the hybrid group X25519MLKEM768".into());
        }
        KeyExchange::SplitHybrid => NamedGroup::X25519MlKem768,
    };
    let request = pqtlsn_tls::http::build_get_request(&url.host, &url.path, &headers).map_err(|e| e.to_string())?;
    let private = header_value_ranges(&request, redact_headers);
    if private.len() != redact_headers.len() {
        return Err("every --redact-header must name a header given with --header".into());
    }
    let mode = if seats == 1 { Mode::TwoParty } else { Mode::Quorum { seats, threshold } };
    let mut cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, mode);
    cfg.max_request_len = request.len();
    cfg.engine = engine;
    cfg.key_exchange = key_exchange;
    let started = std::time::Instant::now();
    let policy = FlightPolicy::web(url.host.clone(), now_unix());
    let mut session = match notary {
        None => Session::new(cfg, policy).map_err(|e| e.to_string())?,
        Some(addr) => {
            let link = std::net::TcpStream::connect(addr).map_err(|e| format!("notary {addr}: {e}"))?;
            let mut s = pqtlsn_mpc::remote::connect_prover(cfg, policy, link).map_err(|e| e.to_string())?;
            s.prepare().map_err(|e| e.to_string())?;
            s
        }
    };
    let n = if engine == Engine::Resumption {
        if notary.is_some() {
            return Err("--engine resumption runs the notary in this process for now".into());
        }
        // The notary's ticket connection, relayed from this address, then the resumed one.
        let mut ticket = connect(&url.host, url.port)?;
        let mut open = || connect(&url.host, url.port).map_err(std::io::Error::other);
        pqtlsn_mpc::notarize_resumed(&mut session, &mut ticket, &mut open, &url.host, &request, &private, Timing::default())
    } else {
        let mut stream = connect(&url.host, url.port)?;
        mpc_notarize(&mut session, &mut stream, &url.host, &request, &private, Timing::default())
    }
    .map_err(|e| format!("{e}\n{}", session.report()))?;
    eprintln!("{}", session.report());
    eprintln!("total wall time including preprocessing: {:.2} s", started.elapsed().as_secs_f64());
    let receipt = Receipt::new(&n, session.seat_keys(), disclose_response);
    let verified = receipt.verify().map_err(|e| format!("the receipt just produced does not verify: {e}"))?;
    std::fs::write(out, receipt.to_bytes()).map_err(|e| format!("writing {out}: {e}"))?;
    eprintln!("receipt written to {out} ({} bytes)", receipt.to_bytes().len());
    println!("{}", serde_json::to_string_pretty(&render(&verified)).map_err(|e| e.to_string())?);
    Ok(())
}

/// The JSON rendering of a verified receipt.
fn render(v: &Verified) -> serde_json::Value {
    let st = &v.statement;
    let mut out = serde_json::json!({
        "valid": true,
        "server_name": st.server_name,
        "time_unix": st.time_unix,
        "group": format!("{} ({:#06x})", st.group.name(), st.group.id()),
        "cipher_suite": format!("{} ({:#06x})", st.suite.name(), st.suite.id()),
        "engine": format!("{:?}", v.engine),
        "key_exchange": format!("{:?}", v.key_exchange),
        "peek_resistant": v.peek_resistant,
        "seats": v.seats,
        "threshold": v.threshold,
        "signers": v.signers,
        "seat_key_sha3_256": v.seat_key_digests.iter().map(hex::encode).collect::<Vec<_>>(),
        "hello_hash": hex::encode(&st.hello_hash),
        "handshake_hash": hex::encode(&st.handshake_hash),
        "server_handshake_traffic_secret": hex::encode(&st.server_handshake_traffic_secret),
        "server_cert_digest": hex::encode(st.server_cert_digest),
        "request_commitment": hex::encode(st.req_commit),
        "response_commitment": hex::encode(st.resp_ciphertext_commit),
        "sats_commitment": hex::encode(st.sats_commitment),
        "response_records": v.response_record_digests.iter().map(|(seq, d)| serde_json::json!({"seq": seq, "sha3_256": hex::encode(d)})).collect::<Vec<_>>(),
    });
    if let Some(p) = &v.response_plaintext {
        out["close_notify"] = v.close_notify.into();
        out["http"] = v.http.map(|c| format!("{c:?}")).into();
        out["response_bytes"] = p.len().into();
        out["response_head"] = String::from_utf8_lossy(&p[..p.len().min(200)]).into();
    }
    out
}

fn notary_serve(listen: &str, engines: &[EngineChoice], split_hybrid: bool, sessions: Option<usize>) -> Result<(), String> {
    use pqtlsn_mpc::remote::{serve_notary, NotaryConfig};
    let engines: Vec<Engine> =
        if engines.is_empty() { vec![Engine::Authenticated, Engine::Asymmetric] } else { engines.iter().map(|e| e.engine()).collect() };
    let mut seed = [0u8; 32];
    pqtlsn_crypto::rng::os_random(&mut seed);
    let notary = NotaryConfig {
        policy: Box::new(|name| Some(FlightPolicy::web(name.to_string(), now_unix()))),
        engines,
        identity_seed: seed,
        limits: pqtlsn_mpc::remote::NotaryLimits { split_hybrid, ..Default::default() },
    };
    eprintln!("notary key (ML-DSA-87) sha3-256: {}", hex::encode(pqtlsn_crypto::keccak::sha3_256(&notary.public_key())));
    let listener = std::net::TcpListener::bind(listen).map_err(|e| e.to_string())?;
    eprintln!("listening on {}", listener.local_addr().map_err(|e| e.to_string())?);
    for (served, conn) in (1usize..).zip(listener.incoming()) {
        let stream = conn.map_err(|e| e.to_string())?;
        let started = std::time::Instant::now();
        let mut online = (0f64, 0u64, 0f64);
        let r = serve_notary(stream, &notary, |p| {
            eprintln!(
                "  {:<18} {:>9.1} ms {:>11} B sent {:>4} rounds, waiting {:>8.1} ms, working {:>8.1} ms",
                p.name,
                p.wall.as_secs_f64() * 1e3,
                p.traffic.bytes,
                p.traffic.rounds,
                p.traffic.wait_ns as f64 / 1e6,
                p.wall.as_secs_f64() * 1e3 - p.traffic.wait_ns as f64 / 1e6
            );
            if !matches!(p.name, "links" | "base-ot" | "preprocessing") {
                online.0 += p.wall.as_secs_f64() * 1e3;
                online.1 += p.traffic.bytes;
                online.2 += p.traffic.wait_ns as f64 / 1e6;
            }
        });
        match r {
            Ok(rep) => eprintln!(
                "session served ({:?}, {:?}, group {:#06x}): online {:.1} ms, {} B sent, waiting {:.1} ms; signed: {}; {:.2} s",
                rep.cfg.engine,
                rep.cfg.key_exchange,
                rep.cfg.group.id(),
                online.0,
                online.1,
                online.2,
                rep.signed.is_some(),
                started.elapsed().as_secs_f64()
            ),
            Err(e) => eprintln!("session failed: {e}"),
        }
        if sessions.is_some_and(|n| served >= n) {
            break;
        }
    }
    Ok(())
}

fn verify(path: &str, pinned: &[String]) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    let receipt = Receipt::from_bytes(&bytes).map_err(|e| format!("parsing receipt: {e}"))?;
    let verified = if pinned.is_empty() {
        eprintln!("note: no --pin given; the seat keys are the ones the receipt carries, compare seat_key_sha3_256 with keys you trust");
        receipt.verify()
    } else {
        let pins = pinned
            .iter()
            .map(|h| hex::decode(h).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or_else(|| format!("--pin {h}: expected 64 hex digits")))
            .collect::<Result<Vec<_>, _>>()?;
        receipt.verify_pinned(&pins)
    };
    match verified {
        Ok(v) => {
            let mut out = render(&v);
            // The seats verified the chain under their roots; re-check it under the web's.
            let chain = receipt.verify_chain(&pqtlsn_tls::webpki::Roots::Mozilla, pqtlsn_tls::webpki::P256CaPolicy::ChromeSunset2027);
            out["certificate_chain_valid_under_mozilla_roots"] = chain.is_ok().into();
            println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
            Ok(())
        }
        Err(e) => {
            println!("{}", serde_json::json!({ "valid": false, "reason": e.to_string() }));
            Err("receipt does not verify".into())
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Probe { host_port } => probe(&host_port),
        Commands::NotaryServe { listen, engine, serve_split_hybrid, sessions } => notary_serve(&listen, &engine, serve_split_hybrid, sessions),
        Commands::Notarize2pc { url, redact_header, headers, group, disclose_response, engine, split_hybrid, notary, out } => {
            let kx = if split_hybrid { KeyExchange::SplitHybrid } else { KeyExchange::Shared };
            notarize(&url, 1, 1, &redact_header, &headers, group, disclose_response, engine.engine(), kx, notary.as_deref(), &out)
        }
        Commands::NotarizeQuorum { t, n, url, redact_header, headers, group, disclose_response, out } => notarize(
            &url,
            usize::from(n),
            usize::from(t),
            &redact_header,
            &headers,
            group,
            disclose_response,
            Engine::Authenticated,
            KeyExchange::Shared,
            None,
            &out,
        ),
        Commands::Verify { receipt, pins } => verify(&receipt, &pins),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
