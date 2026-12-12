//! The built `pqtlsn` binary reads a URL's port by the escrow page's rule (`parseUrl` in
//! sol/apps/lib/escrow.js, pinned by sol/apps/test/encode.test.mjs): canonical decimal, 1 to 65535,
//! no sign, no leading zero, for a name and for a bracketed IPv6 literal alike. A spelling the page
//! refuses must not become a template here under its canonical port.

use std::process::{Command, Output};

fn pqtlsn(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqtlsn")).args(args).output().expect("run pqtlsn")
}

#[test]
fn template_port_spelling_matches_the_browser() {
    let dir = std::env::temp_dir().join(format!("pqtlsn-template-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (url, host) in [
        ("https://api.example:8443/v1/x", "api.example:8443"),
        ("https://api.example:443/v1/x", "api.example"),
        ("https://api.example:65535/v1/x", "api.example:65535"),
        ("https://[2001:db8::1]:8443/v1/x", "[2001:db8::1]:8443"),
        ("https://[2001:db8::1]:1/v1/x", "[2001:db8::1]:1"),
    ] {
        let file = dir.join("t.bin");
        let o = pqtlsn(&["template", url, "-o", file.to_str().unwrap()]);
        assert!(o.status.success(), "{url}: {}", String::from_utf8_lossy(&o.stderr));
        let encoded = std::fs::read(&file).unwrap();
        let header = format!("\r\nHost: {host}\r\n");
        assert!(encoded.windows(header.len()).any(|w| w == header.as_bytes()), "{url}: no {header:?} in the template");
    }
    std::fs::remove_dir_all(&dir).unwrap();

    for url in [
        "https://api.example:08443/v1/x",
        "https://api.example:+8443/v1/x",
        "https://api.example:0443/v1/x",
        "https://api.example:0/v1/x",
        "https://api.example:65536/v1/x",
        "https://api.example:/v1/x",
        "https://[2001:db8::1]:08443/v1/x",
        "https://[2001:db8::1]:+8443/v1/x",
        "https://[2001:db8::1]:/v1/x",
    ] {
        let o = pqtlsn(&["template", url]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(1), "{url} was accepted: {}", String::from_utf8_lossy(&o.stdout));
        assert!(err.contains("invalid HTTPS port") && err.contains("no sign or leading zero"), "{url}: {err}");
    }

    // `notarize` reads the URL by the same parser, before it dials anything.
    let o = pqtlsn(&["notarize", "https://api.example:08443/v1/x"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("invalid HTTPS port \"08443\""), "{}", String::from_utf8_lossy(&o.stderr));
}
