//! A local stand-in for a package registry's API, for the registry sentry's alarm paths
//! (`docs/REGISTRY_SENTRY.md`): a TLS 1.3 server (the end-to-end tests' server: X25519MLKEM768,
//! ChaCha20-Poly1305, an Ed25519 certificate for `--name` under a root of its own) that answers
//! every connection with `200 OK`, `Content-Type: application/json`, the current `Date`, and the
//! JSON body it reads from `DIR/body.json` when the connection arrives. Rewriting that file between
//! sessions makes the "registry" contradict itself.
//!
//! The PKI is made on the first run and kept in `DIR` (`root.der`, `leaf.der`, `leaf.key`), so the
//! server's key is the same on every run; the leaf key's SPKI SHA-256 is printed (what a sentry
//! pins) and `root.der` is what the seat (`"roots"`) and the prover (`pqtlsn prove --roots`) trust.
//!
//! ```text
//! cargo run --release -p pqtlsn-mpc --example standin_registry -- DIR [PORT] [NAME] [BIND]
//! ```
//!
//! `BIND` is the address it listens on, `127.0.0.1` by default. A client that dials the name at
//! port 443 (the feeds keeper, `pqtlsn-sol feeds keep`) needs `0.0.0.0` with `PORT` 443 on macOS,
//! which lets an unprivileged process take a low port on the wildcard address only.

#[path = "../tests/common/mod.rs"]
mod common;

use common::server::{pki_from_der, pki_named, serve_forever_with};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use std::path::PathBuf;

/// `Thu, 10 Dec 2026 19:34:00 GMT` (IMF-fixdate) of unix second `t`.
fn imf_fixdate(t: u64) -> String {
    let (days, rem) = (t / 86_400, t % 86_400);
    // Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days % 7) as usize];
    let mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(m - 1) as usize];
    format!("{wd}, {d:02} {mon} {y} {:02}:{:02}:{:02} GMT", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(args.next().expect("usage: standin_registry DIR [PORT] [NAME] [BIND]"));
    let port: u16 = args.next().map_or(8443, |p| p.parse().expect("PORT"));
    let name = args.next().unwrap_or_else(|| "localhost".into());
    let bind: std::net::IpAddr = args.next().map_or(std::net::Ipv4Addr::LOCALHOST.into(), |b| b.parse().expect("BIND: an IP address"));
    std::fs::create_dir_all(&dir).expect("DIR");
    let (root, leaf, key) = (dir.join("root.der"), dir.join("leaf.der"), dir.join("leaf.key"));
    let pki = if key.exists() {
        pki_from_der(std::fs::read(&root).expect("root.der"), std::fs::read(&leaf).expect("leaf.der"), &std::fs::read(&key).expect("leaf.key"))
    } else {
        let (pki, key_der) = pki_named(&name);
        std::fs::write(&root, &pki.root_der).expect("root.der");
        std::fs::write(&leaf, pki.leaf_der()).expect("leaf.der");
        std::fs::write(&key, key_der).expect("leaf.key");
        pki
    };
    let spki = pqtlsn_tls::webpki::leaf_spki_sha256(pki.leaf_der()).expect("leaf SPKI");
    let listener = std::net::TcpListener::bind((bind, port)).expect("bind");
    println!("standin {name} {bind}:{port} spki {}", spki.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let body_file = dir.join("body.json");
    let response = std::sync::Arc::new(move || {
        let body = std::fs::read(&body_file).unwrap_or_default();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nDate: {}\r\nConnection: close\r\n\r\n",
            body.len(),
            imf_fixdate(now)
        )
        .into_bytes();
        http.extend_from_slice(&body);
        http
    });
    serve_forever_with(listener, pki, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, response);
}
