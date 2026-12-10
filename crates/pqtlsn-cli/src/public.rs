//! Public addresses only: what a stranger may make this machine dial. The bridge's page chooses a
//! URL and a seat's address, and a pool request chooses the URL the prover daemon fetches; each is
//! resolved once, refused unless every address it resolves to is public, and connected to at the
//! addresses that check returned, never by its name again (`pqtlsn prove --public-server`,
//! `--public-seat`). A name whose answers change between two resolutions therefore cannot pass with
//! a public address and then be dialled at a private one (review K1/K2, 2026-12-10).

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

/// Whether `ip` is an address a stranger must not make this machine reach: loopback, private,
/// link-local, shared (CGNAT), unique-local, unspecified, multicast or documentation.
pub(crate) fn non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_documentation()
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || o[0] == 0
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => non_public(IpAddr::V4(v4)),
            None => {
                let s = a.segments();
                a.is_loopback()
                    || a.is_unspecified()
                    || a.is_multicast()
                    || (s[0] & 0xfe00) == 0xfc00
                    || (s[0] & 0xffc0) == 0xfe80
                    || s[0] == 0x2001 && s[1] == 0x0db8
            }
        },
    }
}

/// `host:port` resolved once: its addresses if there is one and every one is public. The caller
/// connects to these and does not resolve `host` again.
pub(crate) fn resolve_public(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|e| format!("{host}: {e}"))?.collect();
    checked(host, addrs)
}

/// [`resolve_public`] of `host:port` (`[v6]:port` for an IPv6 literal).
pub(crate) fn resolve_public_addr(host_port: &str) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = host_port.to_socket_addrs().map_err(|e| format!("{host_port}: {e}"))?.collect();
    checked(host_port, addrs)
}

fn checked(host: &str, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, String> {
    if addrs.is_empty() || addrs.iter().any(|a| non_public(a.ip())) {
        return Err(format!("{host} resolves to a non-public address; only public hosts are reached for a stranger"));
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_public_addresses_are_refused() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.0.1",
        ] {
            assert!(non_public(a.parse().unwrap()), "{a}");
        }
        for a in ["1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
            assert!(!non_public(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn literals_resolve_to_themselves_and_one_private_answer_refuses_the_name() {
        assert_eq!(resolve_public("1.1.1.1", 443).unwrap(), ["1.1.1.1:443".parse::<SocketAddr>().unwrap()]);
        assert!(resolve_public("127.0.0.1", 443).is_err());
        assert!(resolve_public("10.0.0.8", 80).is_err());
        assert!(resolve_public_addr("[::1]:47910").is_err());
        assert_eq!(resolve_public_addr("1.2.3.4:5").unwrap(), ["1.2.3.4:5".parse::<SocketAddr>().unwrap()]);
        let mixed = vec!["1.1.1.1:443".parse().unwrap(), "192.168.0.1:443".parse().unwrap()];
        assert!(checked("mixed.example", mixed).is_err(), "any private answer refuses the name");
        assert!(checked("none.example", Vec::new()).is_err());
    }
}
