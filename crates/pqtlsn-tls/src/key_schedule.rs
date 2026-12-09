//! RFC 8446 TLS 1.3 HKDF key schedule, generic over the cipher suite's hash.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};

use crate::error::{crypto, Result};

pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// TLS 1.3 cipher suites supported by this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    pub fn from_u16(value: u16) -> Option<Self> {
        match value {
            TLS_AES_128_GCM_SHA256 => Some(Self::Aes128GcmSha256),
            TLS_AES_256_GCM_SHA384 => Some(Self::Aes256GcmSha384),
            TLS_CHACHA20_POLY1305_SHA256 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub fn code(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => TLS_AES_128_GCM_SHA256,
            Self::Aes256GcmSha384 => TLS_AES_256_GCM_SHA384,
            Self::ChaCha20Poly1305Sha256 => TLS_CHACHA20_POLY1305_SHA256,
        }
    }

    pub fn iana_name(self) -> &'static str {
        match self {
            Self::Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            Self::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }

    /// The `pqtlsn-crypto` name of this suite, if the MPC client implements it.
    #[must_use]
    pub fn to_mpc(self) -> Option<pqtlsn_crypto::tls13::CipherSuite> {
        pqtlsn_crypto::tls13::CipherSuite::from_id(self.code())
    }

    /// The suite of a `pqtlsn-crypto` name.
    #[must_use]
    pub fn from_mpc(s: pqtlsn_crypto::tls13::CipherSuite) -> Self {
        Self::from_u16(s.id()).expect("every MPC suite is a TLS suite")
    }

    pub fn hash(self) -> HashAlgorithm {
        match self {
            Self::Aes256GcmSha384 => HashAlgorithm::Sha384,
            _ => HashAlgorithm::Sha256,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            _ => 32,
        }
    }

    pub fn offered_codes() -> [u16; 3] {
        // CNSA-preferred AES-256-GCM first, then the widely deployed ChaCha20 suite, then AES-128
        // for interoperability with servers which explicitly select it.
        [
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
            TLS_AES_128_GCM_SHA256,
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha256,
    Sha384,
}

impl HashAlgorithm {
    pub fn out_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    pub fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
                    .expect("HMAC-SHA256 accepts all key lengths");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            Self::Sha384 => {
                let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
                    .expect("HMAC-SHA384 accepts all key lengths");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
        }
    }

    /// RFC 5869 `HKDF-Extract(salt, ikm)`, with no length normalisation beyond HMAC itself.
    pub fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        let zeroes = vec![0u8; self.out_len()];
        let salt = if salt.is_empty() { &zeroes } else { salt };
        self.hmac(salt, ikm)
    }

    /// RFC 5869 `HKDF-Expand(prk, info, out_len)`.
    pub fn hkdf_expand(self, prk: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>> {
        let hash_len = self.out_len();
        if out_len > 255 * hash_len {
            return crypto("HKDF output length exceeds RFC 5869's maximum");
        }
        let mut out = Vec::with_capacity(out_len.next_multiple_of(hash_len));
        let mut previous = Vec::new();
        let mut counter = 1u8;
        while out.len() < out_len {
            let mut input = previous.clone();
            input.extend_from_slice(info);
            input.push(counter);
            previous = self.hmac(prk, &input);
            out.extend_from_slice(&previous);
            counter = counter.checked_add(1).expect("HKDF block counter fits");
        }
        out.truncate(out_len);
        Ok(out)
    }

    /// RFC 8446 §7.1 `HKDF-Expand-Label`.
    pub fn hkdf_expand_label(
        &self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        out_len: usize,
    ) -> Result<Vec<u8>> {
        if label.len() + 6 > 255 || context.len() > 255 {
            return crypto("TLS HKDF label or context is too long");
        }
        let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
        info.extend_from_slice(&(out_len as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        self.hkdf_expand(secret, &info, out_len)
    }

    /// RFC 8446 `Derive-Secret(secret, label, messages)`; this function hashes `messages`.
    pub fn derive_secret(&self, secret: &[u8], label: &[u8], messages: &[u8]) -> Result<Vec<u8>> {
        let th = self.hash(messages);
        self.hkdf_expand_label(secret, label, &th, self.out_len())
    }
}

/// Secrets and key material for one epoch of one direction.
#[derive(Clone, Debug)]
pub struct TrafficKeys {
    pub secret: Vec<u8>,
    pub key: Vec<u8>,
    pub iv: [u8; 12],
}

impl TrafficKeys {
    pub fn new(suite: CipherSuite, secret: Vec<u8>) -> Result<Self> {
        let hash = suite.hash();
        let key = hash.hkdf_expand_label(&secret, b"key", b"", suite.key_len())?;
        let iv_bytes = hash.hkdf_expand_label(&secret, b"iv", b"", 12)?;
        Ok(Self {
            secret,
            key,
            iv: iv_bytes.try_into().expect("HKDF iv length"),
        })
    }

    /// RFC 8446 §7.2 `application_traffic_secret_{N+1}`.
    pub fn next_epoch(&self, suite: CipherSuite) -> Result<Self> {
        let next = suite.hash().hkdf_expand_label(
            &self.secret,
            b"traffic upd",
            b"",
            suite.hash().out_len(),
        )?;
        Self::new(suite, next)
    }
}

/// TLS 1.3 per-record nonce: static IV XOR big-endian sequence number in its rightmost eight bytes.
pub fn record_nonce(iv: &[u8; 12], sequence: u64) -> [u8; 12] {
    let mut nonce = *iv;
    for (dst, src) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
        *dst ^= src;
    }
    nonce
}

/// The complete public-key-input part of the TLS 1.3 handshake key schedule.
pub struct HandshakeSecrets {
    pub early_secret: Vec<u8>,
    pub handshake_secret: Vec<u8>,
    pub client_handshake_traffic: Vec<u8>,
    pub server_handshake_traffic: Vec<u8>,
}

impl HandshakeSecrets {
    /// No-PSK TLS 1.3 key schedule through `ServerHello`.
    pub fn new(
        suite: CipherSuite,
        shared_secret: &[u8],
        client_hello_plus_server_hello: &[u8],
    ) -> Result<Self> {
        let hash = suite.hash();
        let zeros = vec![0u8; hash.out_len()];
        let early_secret = hash.hkdf_extract(&zeros, &zeros);
        let derived = hash.derive_secret(&early_secret, b"derived", b"")?;
        let handshake_secret = hash.hkdf_extract(&derived, shared_secret);
        let hello_hash = hash.hash(client_hello_plus_server_hello);
        let client_handshake_traffic = hash.hkdf_expand_label(
            &handshake_secret,
            b"c hs traffic",
            &hello_hash,
            hash.out_len(),
        )?;
        let server_handshake_traffic = hash.hkdf_expand_label(
            &handshake_secret,
            b"s hs traffic",
            &hello_hash,
            hash.out_len(),
        )?;
        Ok(Self {
            early_secret,
            handshake_secret,
            client_handshake_traffic,
            server_handshake_traffic,
        })
    }

    /// Master secret and application traffic secrets at `Transcript-Hash(ClientHello..server Finished)`.
    pub fn application_secrets(
        &self,
        suite: CipherSuite,
        transcript_through_server_finished: &[u8],
    ) -> Result<ApplicationSecrets> {
        let hash = suite.hash();
        let zeros = vec![0u8; hash.out_len()];
        let derived = hash.derive_secret(&self.handshake_secret, b"derived", b"")?;
        let master_secret = hash.hkdf_extract(&derived, &zeros);
        let transcript_hash = hash.hash(transcript_through_server_finished);
        let client_application = hash.hkdf_expand_label(
            &master_secret,
            b"c ap traffic",
            &transcript_hash,
            hash.out_len(),
        )?;
        let server_application = hash.hkdf_expand_label(
            &master_secret,
            b"s ap traffic",
            &transcript_hash,
            hash.out_len(),
        )?;
        Ok(ApplicationSecrets {
            master_secret,
            client_application,
            server_application,
        })
    }
}

pub struct ApplicationSecrets {
    pub master_secret: Vec<u8>,
    pub client_application: Vec<u8>,
    pub server_application: Vec<u8>,
}

/// The TLS 1.3 Finished verify-data calculation for one handshake traffic secret.
pub fn finished_verify_data(
    suite: CipherSuite,
    base_traffic_secret: &[u8],
    transcript_prefix: &[u8],
) -> Result<Vec<u8>> {
    let hash = suite.hash();
    let finished_key =
        hash.hkdf_expand_label(base_traffic_secret, b"finished", b"", hash.out_len())?;
    let transcript_hash = hash.hash(transcript_prefix);
    Ok(hash.hmac(&finished_key, &transcript_hash))
}
