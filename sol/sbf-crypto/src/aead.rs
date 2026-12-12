//! The record openers of the suites the program opens, behind one interface: a [`RecordKey`]
//! made from the traffic key at the start of each transaction, and the [`Record`] state that
//! lives in an account between transactions.

use crate::gcm::{GcmKey, GcmRecordOpen};
use crate::record::RecordOpen;

/// What opens records under one traffic key. Not stored: built again where it is needed (the
/// AES-128-GCM form costs about 1,900 CU: the key expansion, `H` and its tables).
/// The AES-128-GCM variant is 688 bytes and the ChaCha20 one 32; with no heap there is nothing to
/// box it in, and one lives on the stack of the call that opens records.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKey {
    /// `TLS_CHACHA20_POLY1305_SHA256`.
    ChaCha20Poly1305([u8; 32]),
    /// `TLS_AES_128_GCM_SHA256`.
    Aes128Gcm(GcmKey),
}

impl RecordKey {
    #[must_use]
    pub fn chacha20_poly1305(key: &[u8; 32]) -> Self {
        Self::ChaCha20Poly1305(*key)
    }

    #[must_use]
    pub fn aes128_gcm(key: &[u8; 16]) -> Self {
        Self::Aes128Gcm(GcmKey::new(key))
    }
}

/// A record being opened under either suite. All-integer `repr(C)`: the slot of the other suite
/// stays zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    chacha: RecordOpen,
    gcm: GcmRecordOpen,
}

impl Record {
    pub const ZERO: Self = Self { chacha: RecordOpen::ZERO, gcm: GcmRecordOpen::ZERO };

    /// Start record `seq` with the 5-byte record header.
    #[must_use]
    pub fn begin(k: &RecordKey, iv: &[u8; 12], seq: u64, header: &[u8; 5]) -> Self {
        match k {
            RecordKey::ChaCha20Poly1305(key) => Self { chacha: RecordOpen::begin(key, iv, seq, header), gcm: GcmRecordOpen::ZERO },
            RecordKey::Aes128Gcm(g) => Self { chacha: RecordOpen::ZERO, gcm: GcmRecordOpen::begin(g, iv, seq, header) },
        }
    }

    /// Decrypt the next `ct.len()` ciphertext bytes into `out[..ct.len()]`, authenticating them,
    /// under the key the record began with. Returns `false` (and does nothing) if `out` is shorter
    /// than `ct`.
    #[must_use]
    pub fn update(&mut self, k: &RecordKey, ct: &[u8], out: &mut [u8]) -> bool {
        match k {
            RecordKey::ChaCha20Poly1305(_) => self.chacha.update(ct, out),
            RecordKey::Aes128Gcm(g) => self.gcm.update(g, ct, out),
        }
    }

    /// Authenticate the next `ct.len()` ciphertext bytes without decrypting them, leaving the
    /// state [`Self::update`] of the same bytes would: the record's tag still covers every byte,
    /// and an `update` after it decrypts from where it ends.
    pub fn absorb(&mut self, k: &RecordKey, ct: &[u8]) {
        match k {
            RecordKey::ChaCha20Poly1305(_) => self.chacha.absorb(ct),
            RecordKey::Aes128Gcm(g) => self.gcm.absorb(g, ct),
        }
    }

    /// Decrypt `ct`, the record's ciphertext from byte `at` on, into `out[..ct.len()]`, the state
    /// unchanged and nothing authenticated (whether the bytes count is the record's tag's, at its
    /// end). Returns `false` (and does nothing) if `out` is shorter than `ct`.
    #[must_use]
    pub fn peek(&self, k: &RecordKey, at: u64, ct: &[u8], out: &mut [u8]) -> bool {
        match k {
            RecordKey::ChaCha20Poly1305(_) => self.chacha.peek(at, ct, out),
            RecordKey::Aes128Gcm(g) => self.gcm.peek(g, at, ct, out),
        }
    }

    /// Whether `tag` is the record's tag over everything absorbed.
    #[must_use]
    pub fn finish(self, k: &RecordKey, tag: &[u8; 16]) -> bool {
        match k {
            RecordKey::ChaCha20Poly1305(_) => self.chacha.finish(tag),
            RecordKey::Aes128Gcm(g) => self.gcm.finish(g, tag),
        }
    }
}
