#![forbid(unsafe_code)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use pqtlsn_tls::commitment::Direction;
use pqtlsn_tls::receipt::{
    build_statement, disclose_byte, generate_reference_keys, sign_statement, verify_receipt,
    PqNotarizedReceipt,
};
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

#[derive(Subcommand)]
enum Commands {
    /// Probe live TLS servers for pure MLKEM1024 and hybrid X25519MLKEM768 support.
    Probe { host_port: String },
    /// Perform a notarized HTTPS exchange in the two-party profile.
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
    },
    /// Perform a threshold-quorum notarized HTTPS exchange.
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

fn connect_for_choice(
    url: &HttpsUrl,
    choice: GroupChoice,
) -> Result<(pqtlsn_tls::TlsConnection<std::net::TcpStream>, NamedGroup), String> {
    let candidates: &[NamedGroup] = match choice {
        GroupChoice::Auto => &[NamedGroup::MlKem1024, NamedGroup::X25519MlKem768],
        GroupChoice::Pure => &[NamedGroup::MlKem1024],
        GroupChoice::Hybrid => &[NamedGroup::X25519MlKem768],
    };
    let mut errors = Vec::new();
    for group in candidates {
        let config = ClientConfig::new(url.host.clone(), *group, now_unix());
        match connect_tcp(&url.host, url.port, &config, Duration::from_secs(10)) {
            Ok(conn) => return Ok((conn, *group)),
            Err(e) => errors.push(format!("{}: {e}", group.iana_name())),
        }
    }
    Err(format!(
        "no requested PQ TLS group completed the handshake ({})",
        errors.join("; ")
    ))
}

fn notarize(
    url_text: &str,
    threshold: u16,
    count: u16,
    redact_headers: &[String],
    raw_headers: &[String],
    choice: GroupChoice,
) -> Result<(), String> {
    if threshold == 0 || threshold > count || count > 64 {
        return Err("threshold parameters must satisfy 0 < t <= n <= 64".into());
    }
    let url = parse_https_url(url_text)?;
    let headers = parse_headers(raw_headers)?;
    let (mut conn, _group) = connect_for_choice(&url, choice)?;
    let exchange = pqtlsn_tls::http::get(&mut conn, &url.host, &url.path, &headers, 4_000_000)
        .map_err(|e| e.to_string())?;
    if !(200..600).contains(&exchange.status_code) {
        return Err(format!("invalid HTTP status {}", exchange.status_code));
    }

    let mut disclosures = Vec::new();
    // Disclose the first leaf of the first ciphertext response record: enough to authenticate the
    // status line/head start while leaving the remainder redacted. Request leaves stay hidden when
    // any header is marked redacted; otherwise the first leaf authenticates the request line.
    if let Some(record) = conn
        .observations()
        .iter()
        .find(|r| r.direction == Direction::ServerToClient && r.inner_content_type == Some(23))
    {
        if let pqtlsn_tls::commitment::RecordEpoch::Application(epoch) = record.epoch {
            disclosures.push(
                disclose_byte(&conn, Direction::ServerToClient, epoch, record.sequence, 0)
                    .map_err(|e| e.to_string())?,
            );
        }
    }
    if redact_headers.is_empty() {
        if let Some(record) = conn
            .observations()
            .iter()
            .find(|r| r.direction == Direction::ClientToServer && r.inner_content_type == Some(23))
        {
            if let pqtlsn_tls::commitment::RecordEpoch::Application(epoch) = record.epoch {
                disclosures.push(
                    disclose_byte(&conn, Direction::ClientToServer, epoch, record.sequence, 0)
                        .map_err(|e| e.to_string())?,
                );
            }
        }
    }

    let mut normalized_redactions = redact_headers.to_vec();
    normalized_redactions.sort();
    normalized_redactions.dedup();
    let statement = build_statement(
        &conn,
        url_text,
        url.port,
        &exchange.request,
        &normalized_redactions,
        threshold,
        count,
        now_unix(),
    )
    .map_err(|e| e.to_string())?;
    let keys = generate_reference_keys(count);
    let receipt = sign_statement(statement, &keys, disclosures).map_err(|e| e.to_string())?;
    let encoded = serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?;
    println!("{encoded}");
    Ok(())
}

fn verify(path: &str) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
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
        Commands::Notarize2pc {
            url,
            redact_header,
            headers,
            group,
        } => notarize(&url, 2, 2, &redact_header, &headers, group),
        Commands::NotarizeQuorum {
            t,
            n,
            url,
            redact_header,
            headers,
            group,
        } => notarize(&url, t, n, &redact_header, &headers, group),
        Commands::Verify { receipt_json } => verify(&receipt_json),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
