//! The TLS 1.3 key schedule (RFC 8446 section 7) in the clear, the supported groups and suites.
//!
//! The MPC engine evaluates exactly these derivations on shared secrets; this module is the
//! reference it is tested against and what a party uses once a secret has been opened to it.

use crate::aead::AeadAlg;
use crate::kdf::{derive_secret, hkdf_expand_label, hkdf_extract, hmac, HashAlg};

/// Key-exchange groups the notary speaks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NamedGroup {
    /// `MLKEM768` (0x0201), draft-ietf-tls-mlkem.
    MlKem768,
    /// `MLKEM1024` (0x0202), draft-ietf-tls-mlkem; no elliptic curve anywhere.
    MlKem1024,
    /// `X25519MLKEM768` (0x11EC), RFC 10024: shares and secrets are ML-KEM first, X25519 second.
    X25519MlKem768,
}

impl NamedGroup {
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::MlKem768 => 0x0201,
            Self::MlKem1024 => 0x0202,
            Self::X25519MlKem768 => 0x11EC,
        }
    }

    /// The IANA name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "MLKEM768",
            Self::MlKem1024 => "MLKEM1024",
            Self::X25519MlKem768 => "X25519MLKEM768",
        }
    }

    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0201 => Some(Self::MlKem768),
            0x0202 => Some(Self::MlKem1024),
            0x11EC => Some(Self::X25519MlKem768),
            _ => None,
        }
    }

    /// ML-KEM module rank `k`.
    #[must_use]
    pub const fn mlkem_rank(self) -> usize {
        match self {
            Self::MlKem768 | Self::X25519MlKem768 => 3,
            Self::MlKem1024 => 4,
        }
    }

    #[must_use]
    pub const fn has_x25519(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }

    /// Length of the client `key_share` (`ek`, then the X25519 public value if hybrid).
    #[must_use]
    pub const fn client_share_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
            Self::X25519MlKem768 => 1184 + 32,
        }
    }

    /// Length of the server `key_share` (ciphertext, then the X25519 public value if hybrid).
    #[must_use]
    pub const fn server_share_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
            Self::X25519MlKem768 => 1088 + 32,
        }
    }

    /// Length of the (EC)DHE input to the key schedule.
    #[must_use]
    pub const fn shared_secret_len(self) -> usize {
        match self {
            Self::MlKem768 | Self::MlKem1024 => 32,
            Self::X25519MlKem768 => 64,
        }
    }
}

/// Cipher suites the notary speaks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CipherSuite {
    /// `TLS_AES_256_GCM_SHA384` (0x1302), the CNSA 2.0 suite.
    Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (0x1303).
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    /// The IANA name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }

    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    #[must_use]
    pub const fn hash(self) -> HashAlg {
        match self {
            Self::Aes256GcmSha384 => HashAlg::Sha384,
            Self::ChaCha20Poly1305Sha256 => HashAlg::Sha256,
        }
    }

    #[must_use]
    pub const fn aead(self) -> AeadAlg {
        match self {
            Self::Aes256GcmSha384 => AeadAlg::Aes256Gcm,
            Self::ChaCha20Poly1305Sha256 => AeadAlg::ChaCha20Poly1305,
        }
    }
}

/// `Derive-Secret(HKDF-Extract(0, 0), "derived", "")`: the salt of the handshake secret when no
/// PSK is in use. Public.
#[must_use]
pub fn early_derived(alg: HashAlg) -> Vec<u8> {
    let zeros = vec![0u8; alg.out_len()];
    let early = hkdf_extract(alg, &zeros, &zeros);
    derive_secret(alg, &early, "derived", &alg.hash(b""))
}

/// `Handshake Secret = HKDF-Extract(early_derived, shared_secret)`.
#[must_use]
pub fn handshake_secret(alg: HashAlg, shared_secret: &[u8]) -> Vec<u8> {
    hkdf_extract(alg, &early_derived(alg), shared_secret)
}

/// `(client_handshake_traffic_secret, server_handshake_traffic_secret)` for
/// `transcript_hash = Hash(ClientHello..ServerHello)`.
#[must_use]
pub fn handshake_traffic_secrets(alg: HashAlg, handshake_secret: &[u8], transcript_hash: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (
        derive_secret(alg, handshake_secret, "c hs traffic", transcript_hash),
        derive_secret(alg, handshake_secret, "s hs traffic", transcript_hash),
    )
}

/// `Derive-Secret(handshake_secret, "derived", "")`: the salt of the master secret.
#[must_use]
pub fn handshake_derived(alg: HashAlg, handshake_secret: &[u8]) -> Vec<u8> {
    derive_secret(alg, handshake_secret, "derived", &alg.hash(b""))
}

/// `Master Secret = HKDF-Extract(Derive-Secret(handshake_secret, "derived", ""), 0)`.
#[must_use]
pub fn master_secret(alg: HashAlg, handshake_secret: &[u8]) -> Vec<u8> {
    hkdf_extract(alg, &handshake_derived(alg, handshake_secret), &vec![0u8; alg.out_len()])
}

/// `(client_application_traffic_secret_0, server_application_traffic_secret_0)` for
/// `transcript_hash = Hash(ClientHello..server Finished)`.
#[must_use]
pub fn application_traffic_secrets(alg: HashAlg, master_secret: &[u8], transcript_hash: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (
        derive_secret(alg, master_secret, "c ap traffic", transcript_hash),
        derive_secret(alg, master_secret, "s ap traffic", transcript_hash),
    )
}

/// `(write_key, write_iv)` of a traffic secret.
#[must_use]
pub fn traffic_keys(alg: HashAlg, traffic_secret: &[u8], key_len: usize) -> (Vec<u8>, [u8; 12]) {
    let key = hkdf_expand_label(alg, traffic_secret, "key", b"", key_len);
    let iv: [u8; 12] = hkdf_expand_label(alg, traffic_secret, "iv", b"", 12).try_into().unwrap();
    (key, iv)
}

/// `(write_key, write_iv)` of a traffic secret for `suite` (both suites have 32-byte keys).
#[must_use]
pub fn record_keys(suite: CipherSuite, traffic_secret: &[u8]) -> ([u8; 32], [u8; 12]) {
    let (mut key, iv) = traffic_keys(suite.hash(), traffic_secret, crate::aead::KEY_LEN);
    let out: [u8; 32] = key[..].try_into().expect("32-byte key");
    zeroize::Zeroize::zeroize(&mut key);
    (out, iv)
}

/// `finished_key` of a handshake traffic secret.
#[must_use]
pub fn finished_key(alg: HashAlg, traffic_secret: &[u8]) -> Vec<u8> {
    hkdf_expand_label(alg, traffic_secret, "finished", b"", alg.out_len())
}

/// `verify_data = HMAC(finished_key, transcript_hash)`.
#[must_use]
pub fn finished_verify_data(alg: HashAlg, traffic_secret: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    hmac(alg, &finished_key(alg, traffic_secret), &[transcript_hash])
}

/// The per-record nonce: the IV with the big-endian sequence number XORed into its tail.
#[must_use]
pub fn record_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *iv;
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    n
}

/// The additional data of a protected record: its five-byte header
/// (`application_data`, legacy version 0x0303, ciphertext length including the tag).
#[must_use]
pub fn record_aad(ciphertext_len: usize) -> [u8; 5] {
    assert!(ciphertext_len <= 16384 + 256);
    [0x17, 0x03, 0x03, (ciphertext_len >> 8) as u8, ciphertext_len as u8]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

    /// RFC 8448 section 3, "Simple 1-RTT Handshake" (`TLS_AES_128_GCM_SHA256`, X25519).
    #[test]
    fn rfc8448_simple_1rtt_key_schedule() {
        let alg = HashAlg::Sha256;
        let ecdhe = unhex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let hello_hash = unhex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
        let finished_hash = unhex("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");

        assert_eq!(hex(&early_derived(alg)), "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");
        let hs = handshake_secret(alg, &ecdhe);
        assert_eq!(hex(&hs), "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac");
        let (chts, shts) = handshake_traffic_secrets(alg, &hs, &hello_hash);
        assert_eq!(hex(&chts), "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21");
        assert_eq!(hex(&shts), "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
        let (hk, hiv) = traffic_keys(alg, &shts, 16);
        assert_eq!(hex(&hk), "3fce516009c21727d0f2e4e86ee403bc");
        assert_eq!(hex(&hiv), "5d313eb2671276ee13000b30");
        assert_eq!(
            hex(&handshake_derived(alg, &hs)),
            "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4"
        );
        let ms = master_secret(alg, &hs);
        assert_eq!(hex(&ms), "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919");
        let (cats, sats) = application_traffic_secrets(alg, &ms, &finished_hash);
        assert_eq!(hex(&cats), "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");
        assert_eq!(hex(&sats), "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643");
        let (sk, siv) = traffic_keys(alg, &sats, 16);
        assert_eq!(hex(&sk), "9f02283b6c9c07efc26bb9f2ac92e356");
        assert_eq!(hex(&siv), "cf782b88dd83549aadf1e984");
        let (ck, civ) = traffic_keys(alg, &cats, 16);
        assert_eq!(hex(&ck), "17422dda596ed5d9acd890e3c63f5051");
        assert_eq!(hex(&civ), "5b78923dee08579033e523d9");
        assert_eq!(hex(&finished_key(alg, &shts)), "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8");
    }

    #[test]
    fn nonce_and_header() {
        let iv = [0x11u8; 12];
        assert_eq!(record_nonce(&iv, 0), iv);
        assert_eq!(record_nonce(&iv, 1)[11], 0x10);
        assert_eq!(record_nonce(&iv, 1 << 56)[4], 0x10);
        assert_eq!(record_aad(0x1234), [0x17, 3, 3, 0x12, 0x34]);
        assert_eq!(NamedGroup::from_id(0x11EC), Some(NamedGroup::X25519MlKem768));
        assert_eq!(CipherSuite::from_id(0x1302).unwrap().hash(), HashAlg::Sha384);
    }
}
