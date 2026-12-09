//! The few STUN (RFC 8489) pieces the endpoints need outside str0m: reading the USERNAME of an
//! incoming binding request (to learn the credentials a browser chose for this prover) and a
//! binding request to a public STUN server with its XOR-MAPPED-ADDRESS (the server-reflexive
//! address of a prover behind NAT).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAGIC: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// The attributes of a STUN message of type `ty`, or `None` if `b` is not one.
fn attributes(b: &[u8], ty: u16) -> Option<impl Iterator<Item = (u16, &[u8])>> {
    if b.len() < 20 || u16::from_be_bytes([b[0], b[1]]) != ty || u32::from_be_bytes([b[4], b[5], b[6], b[7]]) != MAGIC {
        return None;
    }
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    let body = b.get(20..20 + len)?;
    let mut rest = body;
    Some(std::iter::from_fn(move || {
        if rest.len() < 4 {
            return None;
        }
        let t = u16::from_be_bytes([rest[0], rest[1]]);
        let l = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let v = rest.get(4..4 + l)?;
        rest = rest.get((4 + l).next_multiple_of(4)..).unwrap_or(&[]);
        Some((t, v))
    }))
}

/// The `(local, remote)` ufrags of a binding request's USERNAME `local:remote`, where `local` is
/// the receiver's.
#[must_use]
pub fn binding_request_username(b: &[u8]) -> Option<(&str, &str)> {
    let (_, v) = attributes(b, BINDING_REQUEST)?.find(|(t, _)| *t == ATTR_USERNAME)?;
    std::str::from_utf8(v).ok()?.split_once(':')
}

/// A binding request with transaction id `txid` and no attributes (RFC 8489 section 6).
#[must_use]
pub fn binding_request(txid: [u8; 12]) -> Vec<u8> {
    let mut m = Vec::with_capacity(20);
    m.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&MAGIC.to_be_bytes());
    m.extend_from_slice(&txid);
    m
}

/// The transaction id of a binding request with no USERNAME (a STUN server's query, not an ICE
/// connectivity check).
#[must_use]
pub fn plain_binding_request(b: &[u8]) -> Option<[u8; 12]> {
    let mut attrs = attributes(b, BINDING_REQUEST)?;
    if attrs.any(|(t, _)| t == ATTR_USERNAME) {
        return None;
    }
    b.get(8..20)?.try_into().ok()
}

/// A binding success response to `txid` reporting `mapped` (what a STUN server sends).
#[must_use]
pub fn binding_response(txid: [u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&MAGIC.to_be_bytes());
    key[4..].copy_from_slice(&txid);
    let mut v = vec![0u8, 0];
    v.extend_from_slice(&(mapped.port() ^ (MAGIC >> 16) as u16).to_be_bytes());
    match mapped.ip() {
        IpAddr::V4(a) => {
            v[1] = 1;
            v.extend(a.octets().iter().zip(key).map(|(x, k)| x ^ k));
        }
        IpAddr::V6(a) => {
            v[1] = 2;
            v.extend(a.octets().iter().zip(key).map(|(x, k)| x ^ k));
        }
    }
    let mut m = Vec::with_capacity(24 + v.len());
    m.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    m.extend_from_slice(&((4 + v.len()) as u16).to_be_bytes());
    m.extend_from_slice(&MAGIC.to_be_bytes());
    m.extend_from_slice(&txid);
    m.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    m.extend_from_slice(&(v.len() as u16).to_be_bytes());
    m.extend_from_slice(&v);
    m
}

/// The XOR-MAPPED-ADDRESS of a binding success response to transaction `txid`.
#[must_use]
pub fn mapped_address(b: &[u8], txid: [u8; 12]) -> Option<SocketAddr> {
    if b.get(8..20)? != txid {
        return None;
    }
    let (_, v) = attributes(b, BINDING_SUCCESS)?.find(|(t, _)| *t == ATTR_XOR_MAPPED_ADDRESS)?;
    let port = u16::from_be_bytes([*v.get(2)?, *v.get(3)?]) ^ (MAGIC >> 16) as u16;
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&MAGIC.to_be_bytes());
    key[4..].copy_from_slice(&txid);
    let ip = match *v.get(1)? {
        1 => {
            let a: [u8; 4] = v.get(4..8)?.try_into().ok()?;
            IpAddr::V4(Ipv4Addr::from(std::array::from_fn::<u8, 4, _>(|i| a[i] ^ key[i])))
        }
        2 => {
            let a: [u8; 16] = v.get(4..20)?.try_into().ok()?;
            IpAddr::V6(Ipv6Addr::from(std::array::from_fn::<u8, 16, _>(|i| a[i] ^ key[i])))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_username_and_xor_mapped_address() {
        // A binding request with USERNAME "abcd:ef" (7 bytes, padded to 8).
        let mut m = binding_request([1; 12]);
        m[2..4].copy_from_slice(&12u16.to_be_bytes());
        m.extend_from_slice(&[0, 6, 0, 7]);
        m.extend_from_slice(b"abcd:ef\0");
        assert_eq!(binding_request_username(&m), Some(("abcd", "ef")));
        assert_eq!(binding_request_username(&m[..25]), None);

        // A success response mapping 192.0.2.1:32853 (the RFC 5769 test vector's address).
        let txid = [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];
        let mut r = Vec::new();
        r.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        r.extend_from_slice(&12u16.to_be_bytes());
        r.extend_from_slice(&MAGIC.to_be_bytes());
        r.extend_from_slice(&txid);
        r.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]);
        assert_eq!(mapped_address(&r, txid), Some("192.0.2.1:32853".parse().unwrap()));
        assert_eq!(mapped_address(&r, [0; 12]), None);
        // Our own response encodes the same bytes, and IPv6 round-trips.
        assert_eq!(binding_response(txid, "192.0.2.1:32853".parse().unwrap()), r);
        let a6: SocketAddr = "[2001:db8::7]:9".parse().unwrap();
        assert_eq!(mapped_address(&binding_response(txid, a6), txid), Some(a6));
        assert_eq!(plain_binding_request(&binding_request(txid)), Some(txid));
        assert_eq!(plain_binding_request(&m), None, "a connectivity check carries USERNAME");
    }
}
