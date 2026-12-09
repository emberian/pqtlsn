use pqtlsn_tls::{connect_tcp, ClientConfig, NamedGroup};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn main() {
    let host = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "www.google.com".into());
    let group = if std::env::args().nth(2).as_deref() == Some("hybrid") {
        NamedGroup::X25519MlKem768
    } else {
        NamedGroup::MlKem1024
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cfg = ClientConfig::new(host.clone(), group, now);
    let mut conn = connect_tcp(&host, 443, &cfg, Duration::from_secs(8)).unwrap();
    let x = pqtlsn_tls::http::get(&mut conn, &host, "/", &[], 2_000_000).unwrap();
    println!(
        "status={} body={} records={}",
        x.status_code,
        x.body.len(),
        conn.observations().len()
    );
    println!(
        "head={}",
        String::from_utf8_lossy(&x.response_head)
            .lines()
            .next()
            .unwrap_or("")
    );
}
