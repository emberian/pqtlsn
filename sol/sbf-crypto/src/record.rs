//! One TLS 1.3 ChaCha20-Poly1305 record (RFC 8446 section 5.2, RFC 8439 section 2.8), opened
//! incrementally: the ciphertext may arrive in any number of pieces of any length, across
//! transactions, and the state between pieces is [`RecordOpen`] itself.

use crate::chacha20::{self, Key};
use crate::poly1305::Poly1305;

/// The record nonce: the IV with the 64-bit sequence number XORed into its last eight bytes.
#[must_use]
pub fn nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *iv;
    let s = seq.to_be_bytes();
    let mut i = 0;
    while i < 8 {
        n[4 + i] ^= s[i];
        i += 1;
    }
    n
}

/// The state of a record being opened. All-integer `repr(C)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordOpen {
    key: Key,
    /// Counter of the block in `ks`.
    counter: u32,
    /// Keystream bytes of block `counter`; `ks_pos` of them are used.
    ks: [u8; 64],
    ks_pos: u32,
    poly: Poly1305,
    ct_len: u64,
}

impl RecordOpen {
    /// A state that opens nothing (every field zero), for a slot not in use.
    pub const ZERO: Self = Self { key: Key { key: [0; 8], nonce: [0; 3] }, counter: 0, ks: [0; 64], ks_pos: 0, poly: Poly1305::ZERO, ct_len: 0 };

    /// Start record `seq` with the 5-byte record header (the AEAD's additional data).
    #[must_use]
    pub fn begin(key: &[u8; 32], iv: &[u8; 12], seq: u64, header: &[u8; 5]) -> Self {
        let k = Key::new(key, &nonce(iv, seq));
        let mut block0 = [0u8; 64];
        chacha20::block(&k, 0, &mut block0);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&block0[..32]);
        let mut poly = Poly1305::new(&otk);
        poly.update(header);
        poly.pad16();
        Self { key: k, counter: 0, ks: [0; 64], ks_pos: 64, poly, ct_len: 0 }
    }

    /// Decrypt the next `ct.len()` ciphertext bytes into `out[..ct.len()]`, authenticating them.
    /// Returns `false` (and does nothing) if `out` is shorter than `ct`.
    #[must_use]
    pub fn update(&mut self, ct: &[u8], out: &mut [u8]) -> bool {
        if out.len() < ct.len() {
            return false;
        }
        self.poly.update(ct);
        self.ct_len = self.ct_len.wrapping_add(ct.len() as u64);
        // Whole blocks at a block boundary: eight bytes at a time.
        let mut ct = ct;
        let mut out = out;
        while self.ks_pos >= 64 && ct.len() >= 64 {
            let (c, rest) = ct.split_at(64);
            let (o, orest) = core::mem::take(&mut out).split_at_mut(64);
            self.counter = self.counter.wrapping_add(1);
            let c: &[u8; 64] = match c.try_into() {
                Ok(c) => c,
                Err(_) => return false,
            };
            let o: &mut [u8; 64] = match o.try_into() {
                Ok(o) => o,
                Err(_) => return false,
            };
            chacha20::xor_block(&self.key, self.counter, c, o);
            ct = rest;
            out = orest;
        }
        for (o, c) in out.iter_mut().zip(ct.iter()) {
            if self.ks_pos >= 64 {
                self.counter = self.counter.wrapping_add(1);
                chacha20::block(&self.key, self.counter, &mut self.ks);
                self.ks_pos = 0;
            }
            *o = c ^ self.ks[(self.ks_pos & 63) as usize];
            self.ks_pos += 1;
        }
        true
    }

    /// Authenticate the next `ct.len()` ciphertext bytes without decrypting them: afterwards the
    /// state is the one [`Self::update`] of the same bytes leaves (the keystream block of a piece
    /// that ends inside one is made, so the next `update` continues from it).
    pub fn absorb(&mut self, ct: &[u8]) {
        self.poly.update(ct);
        self.ct_len = self.ct_len.wrapping_add(ct.len() as u64);
        // Blocks 1.. are the keystream; `counter` is the last one made, `ks_pos` how much of it
        // is used (64: none left).
        let done = self.ct_len / 64;
        let pos = (self.ct_len % 64) as u32;
        if pos == 0 {
            self.counter = done as u32;
            self.ks_pos = 64;
        } else {
            self.counter = (done as u32).wrapping_add(1);
            chacha20::block(&self.key, self.counter, &mut self.ks);
            self.ks_pos = pos;
        }
    }

    /// Decrypt `ct`, the record's ciphertext from byte `at` on, into `out[..ct.len()]`, leaving
    /// the state as it is: nothing is authenticated (the record's tag, at its end, says whether
    /// these bytes count). Returns `false` (and does nothing) if `out` is shorter than `ct`.
    #[must_use]
    pub fn peek(&self, at: u64, ct: &[u8], out: &mut [u8]) -> bool {
        if out.len() < ct.len() {
            return false;
        }
        let mut ks = [0u8; 64];
        let mut made = u64::MAX;
        for (i, (o, c)) in out.iter_mut().zip(ct.iter()).enumerate() {
            let p = at.wrapping_add(i as u64);
            if p / 64 != made {
                made = p / 64;
                chacha20::block(&self.key, (made as u32).wrapping_add(1), &mut ks);
            }
            *o = c ^ ks[(p % 64) as usize];
        }
        true
    }

    /// Ciphertext bytes absorbed so far.
    #[must_use]
    pub fn ct_len(&self) -> u64 {
        self.ct_len
    }

    /// Whether `tag` is the record's tag over everything absorbed.
    #[must_use]
    pub fn finish(mut self, tag: &[u8; 16]) -> bool {
        self.poly.pad16();
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&5u64.to_le_bytes());
        lens[8..].copy_from_slice(&self.ct_len.to_le_bytes());
        self.poly.update(&lens);
        let t = self.poly.finish();
        let mut d = 0u8;
        let mut i = 0;
        while i < 16 {
            d |= t[i] ^ tag[i];
            i += 1;
        }
        d == 0
    }
}
