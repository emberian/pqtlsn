#![forbid(unsafe_code)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use pqtlsn_crypto::tls13::CipherSuite as MpcSuite;
use pqtlsn_mpc::notarize::{decrypt_response, notarize as mpc_notarize, Timing};
use pqtlsn_mpc::quorum::{cert_chain_digest, count_valid_receipts, request_commitment, response_commitment, signed_engine, Receipt, Statement, SIGNED_HEADER_LEN};
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};
use pqtlsn_tls::flight::FlightPolicy;
use pqtlsn_tls::receipt::{verify_receipt, PqNotarizedReceipt};
use pqtlsn_tls::{connect_tcp, ClientConfig, NamedGroup};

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
}

impl EngineChoice {
    fn engine(self) -> Engine {
        match self {
            Self::Authenticated => Engine::Authenticated,
            Self::Asymmetric => Engine::Asymmetric,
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
    },
    /// Verify a receipt JSON file.
    Verify { receipt_json: String },
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs()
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
    let rest = url
        .strip_prefix("https://")
        .ok_or("only https:// URLs are supported")?;
    if rest.contains('#') || rest.contains('@') {
        return Err("fragments and userinfo are not accepted in HTTPS URLs".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err("invalid URL authority".into());
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("IPv6 literals are not yet supported by this CLI".into());
        }
        (
            h.to_string(),
            p.parse::<u16>().map_err(|_| "invalid HTTPS port")?,
        )
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err("empty URL host".into());
    }
    Ok(HttpsUrl {
        host,
        port,
        path: path.to_string(),
    })
}

fn parse_headers(raw: &[String]) -> Result<Vec<(String, String)>, String> {
    raw.iter()
        .map(|h| {
            let (name, value) = h
                .split_once(':')
                .ok_or_else(|| format!("header {h:?} is not `Name: value`"))?;
            Ok((name.trim().to_string(), value.trim().to_string()))
        })
        .collect()
}

fn probe(host_port: &str) -> Result<(), String> {
    let (host, port) = split_host_port(host_port)?;
    let groups = [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768];
    let mut rows = Vec::new();
    for group in groups {
        let start = std::time::Instant::now();
        let config = ClientConfig::new(host.clone(), group, now_unix());
        match connect_tcp(&host, port, &config, Duration::from_secs(8)) {
            Ok(conn) => {
                let ev = conn.evidence();
                rows.push(serde_json::json!({
                    "group": group.iana_name(),
                    "group_code": format!("{:#06x}", group.code()),
                    "supported": true,
                    "cipher_suite": format!("{:#06x}", ev.cipher_suite.code()),
                    "certificate_chain_len": ev.certificate_chain.len(),
                    "verified_intermediates": ev.certificate_report.verified_intermediate_count,
                    "p256_ca_key_in_verified_path": ev.certificate_report.p256_ca_key_in_verified_path,
                    "elapsed_ms": start.elapsed().as_millis(),
                }));
            }
            Err(e) => rows.push(serde_json::json!({
                "group": group.iana_name(),
                "group_code": format!("{:#06x}", group.code()),
                "supported": false,
                "error": e.to_string(),
                "elapsed_ms": start.elapsed().as_millis(),
            })),
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "host": host,
            "port": port,
            "probes": rows,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

/// The group to run the MPC handshake in: `auto` asks the server with a plain software
/// handshake first (the prover's own connection, no secrets involved).
fn choose_group(url: &HttpsUrl, choice: GroupChoice) -> Result<NamedGroup, String> {
    let candidates: &[NamedGroup] = match choice {
        GroupChoice::Auto => &[NamedGroup::MlKem1024, NamedGroup::X25519MlKem768],
        GroupChoice::Pure => return Ok(NamedGroup::MlKem1024),
        GroupChoice::Hybrid => return Ok(NamedGroup::X25519MlKem768),
    };
    let mut errors = Vec::new();
    for group in candidates {
        let config = ClientConfig::new(url.host.clone(), *group, now_unix());
        match connect_tcp(&url.host, url.port, &config, Duration::from_secs(10)) {
            Ok(_) => return Ok(*group),
            Err(e) => errors.push(format!("{}: {e}", group.iana_name())),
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

fn hex_all(v: &[Vec<u8>]) -> Vec<String> {
    v.iter().map(hex::encode).collect()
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
    notary: Option<&str>,
) -> Result<(), String> {
    let url = parse_https_url(url_text)?;
    let headers = parse_headers(raw_headers)?;
    let group = choose_group(&url, choice)?;
    let mpc_group = group.to_mpc().ok_or("the MPC client does not implement this group")?;
    let request = pqtlsn_tls::http::build_get_request(&url.host, &url.path, &headers).map_err(|e| e.to_string())?;
    let private = header_value_ranges(&request, redact_headers);
    if private.len() != redact_headers.len() {
        return Err("every --redact-header must name a header given with --header".into());
    }
    let mode = if seats == 1 { Mode::TwoParty } else { Mode::Quorum { seats, threshold } };
    let mut cfg = Config::new(mpc_group, MpcSuite::ChaCha20Poly1305Sha256, mode);
    cfg.max_request_len = request.len();
    cfg.engine = engine;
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
    let mut stream = std::net::TcpStream::connect((url.host.as_str(), url.port)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();
    let n = mpc_notarize(&mut session, &mut stream, &url.host, &request, &private, Timing::default()).map_err(|e| format!("{e}\n{}", session.report()))?;
    eprintln!("{}", session.report());
    eprintln!("total wall time including preprocessing: {:.2} s", started.elapsed().as_secs_f64());
    let head = String::from_utf8_lossy(&n.response_plaintext[..n.response_plaintext.len().min(200)]).to_string();
    let receipt = serde_json::json!({
        "type": "pqtlsn-mpc-receipt-v1",
        "url": url_text,
        "host": url.host,
        "port": url.port,
        "group": format!("{:#06x}", mpc_group.id()),
        "cipher_suite": format!("{:#06x}", MpcSuite::ChaCha20Poly1305Sha256.id()),
        "seats": seats,
        "threshold": threshold,
        "engine": format!("{engine:?}"),
        "redacted_headers": redact_headers,
        "statement": hex::encode(n.statement.to_bytes()),
        "signed_message": hex::encode(&n.release.signed_message),
        "seat_public_keys": hex_all(&session.seat_keys()),
        "receipts": n.release.receipts.iter().map(|r| serde_json::json!({"seat": r.seat, "signature": hex::encode(&r.signature)})).collect::<Vec<_>>(),
        "certificate_chain": hex_all(&n.flight.certificate_chain),
        "client_hello": hex::encode(&n.client_hello),
        "server_hello": hex::encode(&n.server_hello),
        "request_records": hex_all(&n.request_records),
        "response_records": hex_all(&n.response_records),
        "server_application_traffic_secret": if disclose_response { Some(hex::encode(&n.release.server_application_traffic_secret)) } else { None },
        "response_head": if disclose_response { Some(head) } else { None },
    });
    println!("{}", serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?);
    Ok(())
}

fn notary_serve(listen: &str, engines: &[EngineChoice], sessions: Option<usize>) -> Result<(), String> {
    use pqtlsn_mpc::remote::{serve_notary, NotaryConfig};
    let engines: Vec<Engine> =
        if engines.is_empty() { vec![Engine::Authenticated, Engine::Asymmetric] } else { engines.iter().map(|e| e.engine()).collect() };
    let mut seed = [0u8; 32];
    pqtlsn_crypto::rng::os_random(&mut seed);
    let notary = NotaryConfig { policy: Box::new(|name| Some(FlightPolicy::web(name.to_string(), now_unix()))), engines, identity_seed: seed };
    eprintln!("notary key (ML-DSA-87) sha3-256: {}", hex::encode(pqtlsn_crypto::keccak::sha3_256(&notary.public_key())));
    let listener = std::net::TcpListener::bind(listen).map_err(|e| e.to_string())?;
    eprintln!("listening on {}", listener.local_addr().map_err(|e| e.to_string())?);
    let mut served = 0usize;
    for conn in listener.incoming() {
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
                "session served ({:?}, group {:#06x}): online {:.1} ms, {} B sent, waiting {:.1} ms; signed: {}; {:.2} s",
                rep.cfg.engine,
                rep.cfg.group.id(),
                online.0,
                online.1,
                online.2,
                rep.signed.is_some(),
                started.elapsed().as_secs_f64()
            ),
            Err(e) => eprintln!("session failed: {e}"),
        }
        served += 1;
        if sessions.is_some_and(|n| served >= n) {
            break;
        }
    }
    Ok(())
}

fn unhex(v: &serde_json::Value, what: &str) -> Result<Vec<u8>, String> {
    hex::decode(v.as_str().ok_or(format!("{what} missing"))?).map_err(|e| format!("{what}: {e}"))
}

fn unhex_list(v: &serde_json::Value, what: &str) -> Result<Vec<Vec<u8>>, String> {
    v.as_array().ok_or(format!("{what} missing"))?.iter().map(|x| unhex(x, what)).collect()
}

/// Check an MPC receipt: the statement is the tail of the signed message, at least `t` distinct
/// seats signed it under ML-DSA-87, and its digests match the certificate chain and records the
/// receipt carries. With a disclosed secret, decrypt the response.
fn verify_mpc(v: &serde_json::Value) -> Result<(), String> {
    let statement = Statement::from_bytes(&unhex(&v["statement"], "statement")?).map_err(|e| e.to_string())?;
    let signed = unhex(&v["signed_message"], "signed_message")?;
    let seats = v["seats"].as_u64().ok_or("seats")? as usize;
    let threshold = v["threshold"].as_u64().ok_or("threshold")? as usize;
    if !signed.ends_with(&statement.to_bytes()) || signed.len() != SIGNED_HEADER_LEN + 32 * seats + 100 {
        return Err("the statement is not what the seats signed".into());
    }
    if signed[32..36] != [(seats >> 8) as u8, seats as u8, (threshold >> 8) as u8, threshold as u8] {
        return Err("the signed quorum shape differs from the receipt's".into());
    }
    // The engine is the seats' own claim; the receipt's label must agree with it.
    let engine = signed_engine(&signed).map_err(|e| e.to_string())?;
    if v["engine"].as_str().is_some_and(|label| label != format!("{engine:?}")) {
        return Err("the receipt's engine label differs from the engine the seats signed".into());
    }
    let keys = unhex_list(&v["seat_public_keys"], "seat_public_keys")?;
    let receipts: Vec<Receipt> = v["receipts"]
        .as_array()
        .ok_or("receipts")?
        .iter()
        .map(|r| Ok(Receipt { seat: r["seat"].as_u64().ok_or("seat")? as usize, signature: unhex(&r["signature"], "signature")? }))
        .collect::<Result<_, String>>()?;
    let valid = count_valid_receipts(&keys, &signed, &receipts);
    let chain = unhex_list(&v["certificate_chain"], "certificate_chain")?;
    let requests = unhex_list(&v["request_records"], "request_records")?;
    let responses = unhex_list(&v["response_records"], "response_records")?;
    let checks = [
        ("signatures", valid >= threshold),
        ("certificate chain digest", cert_chain_digest(&chain) == statement.server_cert_digest),
        ("request commitment", request_commitment(&requests) == statement.req_commit),
        ("response commitment", response_commitment(&responses) == statement.resp_ciphertext_commit),
    ];
    let mut report = serde_json::json!({
        "valid": checks.iter().all(|c| c.1),
        "valid_signatures": valid,
        "threshold": threshold,
        "checks": checks.iter().map(|(k, ok)| serde_json::json!({"check": k, "ok": ok})).collect::<Vec<_>>(),
        "group": format!("{:#06x}", statement.group.id()),
        "cipher_suite": format!("{:#06x}", statement.suite.id()),
        "engine": format!("{engine:?}"),
        "peek_resistant": engine == Engine::Authenticated,
    });
    if let Some(s) = v["server_application_traffic_secret"].as_str() {
        let sats = hex::decode(s).map_err(|e| e.to_string())?;
        let plain = decrypt_response(pqtlsn_tls::CipherSuite::from_mpc(statement.suite), &sats, &responses).map_err(|e| e.to_string())?;
        report["response_bytes"] = serde_json::json!(plain.len());
        report["response_head"] = serde_json::json!(String::from_utf8_lossy(&plain[..plain.len().min(200)]));
    }
    println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    if report["valid"] == serde_json::json!(true) {
        Ok(())
    } else {
        Err("receipt does not verify".into())
    }
}

fn verify(path: &str) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| format!("parsing receipt: {e}"))?;
    if value["type"] == serde_json::json!("pqtlsn-mpc-receipt-v1") {
        return verify_mpc(&value);
    }
    let receipt: PqNotarizedReceipt =
        serde_json::from_slice(&bytes).map_err(|e| format!("parsing receipt: {e}"))?;
    let report = verify_receipt(&receipt, now_unix()).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Probe { host_port } => probe(&host_port),
        Commands::NotaryServe { listen, engine, sessions } => notary_serve(&listen, &engine, sessions),
        Commands::Notarize2pc { url, redact_header, headers, group, disclose_response, engine, notary } => {
            notarize(&url, 1, 1, &redact_header, &headers, group, disclose_response, engine.engine(), notary.as_deref())
        }
        Commands::NotarizeQuorum { t, n, url, redact_header, headers, group, disclose_response } => {
            notarize(&url, usize::from(n), usize::from(t), &redact_header, &headers, group, disclose_response, Engine::Authenticated, None)
        }
        Commands::Verify { receipt_json } => verify(&receipt_json),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
