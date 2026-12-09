use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqtlsn_tls::{connect_tcp, ClientConfig, NamedGroup};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn live_get(host: &str, group: NamedGroup) {
    let cfg = ClientConfig::new(host.to_string(), group, now());
    let mut conn = connect_tcp(host, 443, &cfg, Duration::from_secs(10)).unwrap();
    assert_eq!(conn.evidence().group, group);
    assert_eq!(conn.evidence().cipher_suite.code(), 0x1302);
    let exchange = pqtlsn_tls::http::get(&mut conn, host, "/", &[], 2_000_000).unwrap();
    assert_eq!(exchange.status_code, 200);
    assert!(!exchange.body.is_empty());
    assert!(conn
        .observations()
        .iter()
        .any(|r| r.direction == pqtlsn_tls::commitment::Direction::ServerToClient));
}

#[test]
#[ignore = "live Internet test"]
fn live_google_pure_mlkem1024_http_get() {
    live_get("www.google.com", NamedGroup::MlKem1024);
}

#[test]
#[ignore = "live Internet test"]
fn live_cloudflare_hybrid_x25519mlkem768_http_get() {
    live_get("pq.cloudflareresearch.com", NamedGroup::X25519MlKem768);
}
