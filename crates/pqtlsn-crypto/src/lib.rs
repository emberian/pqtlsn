//! `pqtlsn-crypto`: the self-contained primitive layer of the post-quantum TLS 1.3 notary.
//!
//! Everything a TLS 1.3 client and an MPC engine need, in safe Rust, with no elliptic curve in any
//! key agreement or oblivious transfer that the protocol relies on:
//!
//! * [`mlkem`]: FIPS 203 ML-KEM-768 and ML-KEM-1024 (key generation, encapsulation, constant-time
//!   FO decapsulation) and the additive-share linear helpers for distributed key generation and
//!   distributed decapsulation over `Z_3329[X]/(X^256 + 1)`.
//! * [`mldsa`]: FIPS 204 ML-DSA-87 signatures for notary attestations.
//! * [`ot`]: Masny-Rindal endemic base OT over ML-KEM-1024's K-PKE and SoftSpokenOT-checked correlated OT extension,
//!   whose outputs are the information-theoretic MACs (authenticated bits) of the MPC engine.
//! * [`keccak`], [`sha2`], [`kdf`], [`tls13`]: SHA-3 / SHAKE / `Keccak-f[1600]`, SHA-256 / SHA-384,
//!   HMAC, HKDF and the RFC 8446 key schedule.
//! * [`aes`], [`gcm`], [`chacha20`], [`poly1305`], [`aead`]: AES-256-GCM and ChaCha20-Poly1305 with
//!   the block-level keystream and MAC-input helpers the MPC engine uses for blinded request bytes.
//! * [`field`], [`x25519`], [`wei25519`]: `F_p` for `p = 2^k - c`, X25519, and its short-Weierstrass
//!   model for the hybrid `X25519MLKEM768` group.
#![forbid(unsafe_code)]

pub mod aead;
pub mod aes;
pub mod chacha20;
pub mod ct;
pub mod field;
pub mod gcm;
pub mod gf128;
pub mod hmac_states;
pub mod jorts;
pub mod kdf;
pub mod keccak;
pub mod mldsa;
pub mod mlkem;
pub mod ot;
pub mod platform;
pub mod poly1305;
pub mod rng;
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

/// Bytes of a hex string; panics on a malformed one (test vectors and constants only).
pub fn unhex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    let v = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("not a hex digit"),
    };
    s.chunks(2).map(|p| (v(p[0]) << 4) | v(p[1])).collect()
}
