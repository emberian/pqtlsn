//! TLS 1.3 AEAD record protection.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;

use crate::error::{crypto, Result};
use crate::key_schedule::CipherSuite;

pub const AEAD_TAG_LEN: usize = 16;

/// One instantiated AEAD, keyed for exactly one direction and epoch.
pub enum RecordAead {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

impl RecordAead {
    pub fn new(suite: CipherSuite, key: &[u8]) -> Result<Self> {
        match suite {
            CipherSuite::Aes128GcmSha256 => Ok(Self::Aes128(Box::new(
                Aes128Gcm::new_from_slice(key).map_err(|_| {
                    crate::error::Error::Crypto("bad AES-128-GCM key length".into())
                })?,
            ))),
            CipherSuite::Aes256GcmSha384 => Ok(Self::Aes256(Box::new(
                Aes256Gcm::new_from_slice(key).map_err(|_| {
                    crate::error::Error::Crypto("bad AES-256-GCM key length".into())
                })?,
            ))),
            CipherSuite::ChaCha20Poly1305Sha256 => Ok(Self::ChaCha20(Box::new(
                ChaCha20Poly1305::new_from_slice(key).map_err(|_| {
                    crate::error::Error::Crypto("bad ChaCha20-Poly1305 key length".into())
                })?,
            ))),
        }
    }

    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match self {
            Self::Aes128(c) => c.encrypt(nonce.into(), payload),
            Self::Aes256(c) => c.encrypt(nonce.into(), payload),
            Self::ChaCha20(c) => c.encrypt(nonce.into(), payload),
        }
        .map_err(|_| crate::error::Error::Crypto("AEAD encryption failed".into()))
    }

    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>> {
        if ciphertext_and_tag.len() < AEAD_TAG_LEN {
            return crypto("TLS ciphertext shorter than its AEAD tag");
        }
        let payload = Payload {
            msg: ciphertext_and_tag,
            aad,
        };
        match self {
            Self::Aes128(c) => c.decrypt(nonce.into(), payload),
            Self::Aes256(c) => c.decrypt(nonce.into(), payload),
            Self::ChaCha20(c) => c.decrypt(nonce.into(), payload),
        }
        .map_err(|_| crate::error::Error::Crypto("AEAD authentication failed".into()))
    }
}
