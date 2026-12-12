//! `pqtlsn-crypto`: the primitive layer of the post-quantum TLS 1.3 notary.
//!
//! Everything a TLS 1.3 client and an MPC engine need, with no elliptic curve in any key agreement
//! or oblivious transfer that the protocol relies on. The standard functions come from maintained
//! crates (RustCrypto `sha2`, `sha3`, `shake`, `keccak`, `hmac`, `hkdf`, `aes`, `aes-gcm`, `ghash`,
//! `polyval`, `chacha20`, `subtle`; `curve25519-dalek`; `hpke`; `fips204`); the modules here add
//! only what those crates do not expose and the MPC needs (compression functions, HMAC chaining
//! states, block-level keystreams, Poly1305 blocks as field elements, the projective Montgomery
//! ladder, GHASH block layout) and the protocol constructions themselves. This crate forbids
//! `unsafe`; the SIMD backends of the dependencies are theirs.
//!
//! * [`mlkem`]: FIPS 203 ML-KEM-768 and ML-KEM-1024 (key generation, encapsulation, constant-time
//!   FO decapsulation) and the additive-share linear helpers for distributed key generation and
//!   distributed decapsulation over `Z_3329[X]/(X^256 + 1)`; its own, because the shares, K-PKE and
//!   FO-less decapsulation are internals no ML-KEM crate exposes (checked against RustCrypto
//!   `ml-kem` in `tests/mlkem_differential.rs`).
//! * [`mldsa`]: FIPS 204 ML-DSA-87 signatures for notary attestations.
//! * [`ot`]: Masny-Rindal endemic base OT over ML-KEM-1024's K-PKE and SoftSpokenOT-checked correlated OT extension,
//!   whose outputs are the information-theoretic MACs (authenticated bits) of the MPC engine.
//! * [`keccak`], [`sha2`], [`kdf`], [`tls13`]: SHA-3 / SHAKE / `Keccak-f[1600]`, SHA-256 / SHA-384,
//!   HMAC, HKDF and the RFC 8446 key schedule.
//! * [`aes`], [`gcm`], [`chacha20`], [`poly1305`], [`aead`]: AES-256-GCM and ChaCha20-Poly1305 with
//!   the block-level keystream and MAC-input helpers the MPC engine uses for blinded request bytes.
//! * [`field`], [`x25519`], [`wei25519`]: `F_p` for `p = 2^k - c` (arithmetic on shares), X25519,
//!   and its short-Weierstrass model for the hybrid `X25519MLKEM768` group.
//! * [`sealed`]: HPKE base mode (X25519, HKDF-SHA256, ChaCha20-Poly1305) to an Ed25519 key's
//!   Curve25519 form: the box a sealed answer's prover posts its pad in, for the request's
//!   recipient. It is classical, and nothing the protocol's own security rests on goes through it.
#![forbid(unsafe_code)]

pub mod aead;
pub mod aes;
pub mod chacha20;
pub mod ct;
pub mod field;
pub mod gcm;
pub mod gf128;
pub mod hmac_states;
pub mod kdf;
pub mod keccak;
pub mod mldsa;
pub mod mlkem;
pub mod ot;
pub mod parallel_hash;
pub mod platform;
pub mod poly1305;
pub mod rng;
pub mod sealed;
pub mod sha2;
pub mod tls13;
pub mod wei25519;
pub mod x25519;

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}

/// Bytes of a hex string (either case), or `None` when it is not one: an odd length or a character
/// that is not a hex digit. The parser for anything a user or a peer hands over.
pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let v = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    s.chunks(2).map(|p| Some((v(p[0])? << 4) | v(p[1])?)).collect()
}

/// Exactly `N` bytes of hex ([`parse_hex`]), or `None`.
pub fn parse_hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    parse_hex(s)?.try_into().ok()
}

/// Bytes of a hex test vector or constant, whitespace ignored; panics on a malformed one.
pub fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    parse_hex(&s).expect("not hex")
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (RFC 4648 §4), as JSON-RPC takes a transaction.
pub fn base64(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let v = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= c.len() { BASE64[(v >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

/// Bytes of standard base64 (RFC 4648 §4), ASCII whitespace ignored (a PEM body), padding optional
/// but, if present, exactly what completes the last quantum and only at the end; the bits the last
/// symbol carries beyond the data zero (section 3.5: one encoding per bytes). `None` for anything
/// else, a dangling sixth of a byte included.
pub fn base64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits, mut pad, mut symbols) = (0u32, 0u32, 0usize, 0usize);
    for &c in s.iter().filter(|c| !c.is_ascii_whitespace()) {
        if c == b'=' {
            pad += 1;
            continue;
        }
        if pad > 0 {
            return None;
        }
        acc = ((acc << 6) | BASE64.iter().position(|&a| a == c)? as u32) & 0xfff;
        bits += 6;
        symbols += 1;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    let padding_ok = match symbols % 4 {
        0 => pad == 0,
        2 => pad == 0 || pad == 2,
        3 => pad == 0 || pad == 1,
        _ => false,
    };
    (padding_ok && acc & ((1 << bits) - 1) == 0).then_some(out)
}

#[cfg(test)]
mod text_tests {
    use super::*;

    #[test]
    fn hex_and_base64_round_trip_and_refuse_what_is_not_theirs() {
        let b: Vec<u8> = (0..=255u8).collect();
        assert_eq!(parse_hex(&hex(&b)), Some(b.clone()));
        assert_eq!(parse_hex("0aFf"), Some(vec![10, 255]));
        for bad in ["0", "0g", "+1", "0 1"] {
            assert_eq!(parse_hex(bad), None, "{bad}");
        }
        for n in 0..8 {
            assert_eq!(base64_decode(base64(&b[..n]).as_bytes()), Some(b[..n].to_vec()));
        }
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode(b"Zm9v\nYg=="), Some(b"foob".to_vec()));
        assert_eq!(base64_decode(b"Zm9vY"), None, "a dangling sixth of a byte");
        assert_eq!(base64_decode(b"Zm=9v"), None, "padding inside");
        assert_eq!(base64_decode(b"Zm9v!"), None);
        // Audit N8: padding that does not complete the quantum, excess padding, and set bits past
        // the data are refused; the canonical forms, padded or not, are read.
        for bad in [&b"Zg="[..], b"Zh==", b"Zg===", b"Zm9v=", b"Zm9=v", b"Z", b"Zm9vZ===", b"Zm9vYh=="] {
            assert_eq!(base64_decode(bad), None, "{}", String::from_utf8_lossy(bad));
        }
        for (good, want) in [(&b"Zg=="[..], &b"f"[..]), (b"Zg", b"f"), (b"Zm8=", b"fo"), (b"Zm8", b"fo"), (b"", b"")] {
            assert_eq!(base64_decode(good).as_deref(), Some(want), "{}", String::from_utf8_lossy(good));
        }
    }
}
