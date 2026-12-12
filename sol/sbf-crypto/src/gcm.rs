//! One TLS 1.3 AES-128-GCM record (RFC 8446 section 5.2, NIST SP 800-38D with a 96-bit nonce),
//! opened incrementally like [`crate::record::RecordOpen`]: the ciphertext may arrive in any number
//! of pieces of any length, across transactions, and the state between pieces is
//! [`GcmRecordOpen`].
//!
//! What depends on the key alone ([`GcmKey`]: 176 B of round keys and 512 B of GHASH tables) is not
//! part of the record's state but passed to every call. It costs about 1,900 CU to rebuild, so a
//! caller that keeps the record across transactions rebuilds it at the start of each instead of
//! storing it.

use crate::aes::{self, Ctr, RoundKeys};
use crate::ghash::Ghash;
use crate::record::nonce;

/// Everything derived from the key alone: the round keys and the GHASH tables of
/// `H = AES_K(0^128)`. All-integer `repr(C)`, 688 B.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GcmKey {
    pub rk: RoundKeys,
    pub g: Ghash,
}

impl GcmKey {
    /// Key expansion and the GHASH tables of AES-128 key `key`.
    #[must_use]
    pub fn new(key: &[u8; 16]) -> Self {
        let rk = RoundKeys::new(key);
        let (h0, h1) = aes::encrypt(&rk, 0, 0);
        Self { rk, g: Ghash::new(h0.swap_bytes(), h1.swap_bytes()) }
    }
}

/// The state of a record being opened. All-integer `repr(C)`, 112 B.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GcmRecordOpen {
    ctr: Ctr,
    /// `AES_K(nonce || 1)` as a GHASH element.
    mask: [u64; 2],
    /// The GHASH accumulator.
    y: [u64; 2],
    ct_len: u64,
    aad_len: u64,
    /// Counter of the next keystream block.
    counter: u32,
    /// Bytes of the current 16-byte block already taken, `0..16`: `ks[pos..]` is unused keystream
    /// and `buf[..pos]` ciphertext not yet hashed.
    pos: u32,
    ks: [u8; 16],
    buf: [u8; 16],
}

#[inline(always)]
fn words(b: &[u8; 16]) -> (u64, u64) {
    let (mut x, mut y) = ([0u8; 8], [0u8; 8]);
    x.copy_from_slice(&b[..8]);
    y.copy_from_slice(&b[8..]);
    (u64::from_le_bytes(x), u64::from_le_bytes(y))
}

impl GcmRecordOpen {
    /// A state that opens nothing (every field zero), for a slot not in use.
    pub const ZERO: Self =
        Self { ctr: Ctr { p0: 0, p1: 0, k3: 0 }, mask: [0; 2], y: [0; 2], ct_len: 0, aad_len: 0, counter: 0, pos: 0, ks: [0; 16], buf: [0; 16] };

    /// Start record `seq` with the 5-byte record header (the AEAD's additional data).
    #[must_use]
    pub fn begin(k: &GcmKey, iv: &[u8; 12], seq: u64, header: &[u8; 5]) -> Self {
        Self::begin_nonce(k, &nonce(iv, seq), header)
    }

    /// Start a message under nonce `n` with additional data `aad`.
    #[must_use]
    pub fn begin_nonce(k: &GcmKey, n: &[u8; 12], aad: &[u8]) -> Self {
        let n0 = u64::from_le_bytes([n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7]]);
        let n2 = u32::from_le_bytes([n[8], n[9], n[10], n[11]]);
        let ctr = Ctr::new(&k.rk, n0, n2);
        let (m0, m1) = ctr.block(&k.rk, 1);
        let mut y = (0u64, 0u64);
        for chunk in aad.chunks(16) {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            let (c0, c1) = words(&b);
            y = k.g.mul(y.0 ^ c0.swap_bytes(), y.1 ^ c1.swap_bytes());
        }
        Self {
            ctr,
            mask: [m0.swap_bytes(), m1.swap_bytes()],
            y: [y.0, y.1],
            ct_len: 0,
            aad_len: aad.len() as u64,
            counter: 2,
            pos: 0,
            ks: [0; 16],
            buf: [0; 16],
        }
    }

    /// Decrypt the next `ct.len()` ciphertext bytes into `out[..ct.len()]`, authenticating them.
    /// Returns `false` (and does nothing) if `out` is shorter than `ct`.
    #[must_use]
    pub fn update(&mut self, k: &GcmKey, ct: &[u8], out: &mut [u8]) -> bool {
        if out.len() < ct.len() {
            return false;
        }
        self.ct_len = self.ct_len.wrapping_add(ct.len() as u64);
        let mut ct = ct;
        let mut out = out;
        loop {
            // Whole blocks at a block boundary, as words.
            while self.pos == 0 {
                let Some((c, rest)) = ct.split_first_chunk::<16>() else { break };
                let Some((o, orest)) = core::mem::take(&mut out).split_first_chunk_mut::<16>() else { return true };
                let (c0, c1) = words(c);
                let (k0, k1) = self.ctr.block(&k.rk, self.counter);
                self.counter = self.counter.wrapping_add(1);
                o[..8].copy_from_slice(&(c0 ^ k0).to_le_bytes());
                o[8..].copy_from_slice(&(c1 ^ k1).to_le_bytes());
                let (y0, y1) = k.g.mul(self.y[0] ^ c0.swap_bytes(), self.y[1] ^ c1.swap_bytes());
                self.y = [y0, y1];
                ct = rest;
                out = orest;
            }
            if ct.is_empty() {
                return true;
            }
            // Bytes up to the next block boundary (or the end of the input).
            let pos = (self.pos & 15) as usize;
            if pos == 0 {
                let (k0, k1) = self.ctr.block(&k.rk, self.counter);
                self.counter = self.counter.wrapping_add(1);
                self.ks[..8].copy_from_slice(&k0.to_le_bytes());
                self.ks[8..].copy_from_slice(&k1.to_le_bytes());
            }
            let take = core::cmp::min(16 - pos, ct.len());
            let (c, rest) = ct.split_at(take);
            let Some((o, orest)) = core::mem::take(&mut out).split_at_mut_checked(take) else { return true };
            for ((o, c), (b, s)) in o.iter_mut().zip(c).zip(self.buf[pos..].iter_mut().zip(&self.ks[pos..])) {
                *b = *c;
                *o = *c ^ *s;
            }
            ct = rest;
            out = orest;
            if pos + take == 16 {
                self.absorb_buf(k);
            } else {
                self.pos = (pos + take) as u32;
            }
        }
    }

    /// Authenticate the next `ct.len()` ciphertext bytes without decrypting them: afterwards the
    /// state is the one [`Self::update`] of the same bytes leaves (the keystream block of a piece
    /// that ends inside one is made, so the next `update` continues from it).
    pub fn absorb(&mut self, k: &GcmKey, ct: &[u8]) {
        self.ct_len = self.ct_len.wrapping_add(ct.len() as u64);
        let mut ct = ct;
        let pos = (self.pos & 15) as usize;
        if pos != 0 {
            let take = core::cmp::min(16 - pos, ct.len());
            let (c, rest) = ct.split_at(take);
            self.buf[pos..pos + take].copy_from_slice(c);
            ct = rest;
            if pos + take == 16 {
                self.absorb_buf(k);
            } else {
                self.pos = (pos + take) as u32;
            }
        }
        if self.pos == 0 {
            while let Some((c, rest)) = ct.split_first_chunk::<16>() {
                let (c0, c1) = words(c);
                let (y0, y1) = k.g.mul(self.y[0] ^ c0.swap_bytes(), self.y[1] ^ c1.swap_bytes());
                self.y = [y0, y1];
                ct = rest;
            }
            if !ct.is_empty() {
                self.buf[..ct.len()].copy_from_slice(ct);
                self.pos = ct.len() as u32;
            }
        }
        // Keystream blocks are numbered from 2; `counter` is the next one to make, and a block
        // part-used has its keystream in `ks`.
        let done = (self.ct_len / 16) as u32;
        self.counter = done.wrapping_add(2);
        if self.pos != 0 {
            let (k0, k1) = self.ctr.block(&k.rk, self.counter);
            self.counter = self.counter.wrapping_add(1);
            self.ks[..8].copy_from_slice(&k0.to_le_bytes());
            self.ks[8..].copy_from_slice(&k1.to_le_bytes());
        }
    }

    /// Decrypt `ct`, the record's ciphertext from byte `at` on, into `out[..ct.len()]`, leaving
    /// the state as it is: nothing is authenticated (the record's tag, at its end, says whether
    /// these bytes count). Returns `false` (and does nothing) if `out` is shorter than `ct`.
    #[must_use]
    pub fn peek(&self, k: &GcmKey, at: u64, ct: &[u8], out: &mut [u8]) -> bool {
        if out.len() < ct.len() {
            return false;
        }
        let mut ks = [0u8; 16];
        let mut made = u64::MAX;
        for (i, (o, c)) in out.iter_mut().zip(ct.iter()).enumerate() {
            let p = at.wrapping_add(i as u64);
            if p / 16 != made {
                made = p / 16;
                let (k0, k1) = self.ctr.block(&k.rk, (made as u32).wrapping_add(2));
                ks[..8].copy_from_slice(&k0.to_le_bytes());
                ks[8..].copy_from_slice(&k1.to_le_bytes());
            }
            *o = c ^ ks[(p % 16) as usize];
        }
        true
    }

    #[inline(always)]
    fn absorb_buf(&mut self, k: &GcmKey) {
        let (c0, c1) = words(&self.buf);
        let (y0, y1) = k.g.mul(self.y[0] ^ c0.swap_bytes(), self.y[1] ^ c1.swap_bytes());
        self.y = [y0, y1];
        self.pos = 0;
    }

    /// Ciphertext bytes absorbed so far.
    #[must_use]
    pub fn ct_len(&self) -> u64 {
        self.ct_len
    }

    /// The tag over everything absorbed.
    #[must_use]
    pub fn tag(mut self, k: &GcmKey) -> [u8; 16] {
        let pos = (self.pos & 15) as usize;
        if pos != 0 {
            self.buf[pos..].fill(0);
            self.absorb_buf(k);
        }
        let (y0, y1) = k.g.mul(self.y[0] ^ self.aad_len.wrapping_mul(8), self.y[1] ^ self.ct_len.wrapping_mul(8));
        let mut t = [0u8; 16];
        t[..8].copy_from_slice(&(y0 ^ self.mask[0]).to_be_bytes());
        t[8..].copy_from_slice(&(y1 ^ self.mask[1]).to_be_bytes());
        t
    }

    /// Whether `tag` is the record's tag over everything absorbed.
    #[must_use]
    pub fn finish(self, k: &GcmKey, tag: &[u8; 16]) -> bool {
        let t = self.tag(k);
        let mut d = 0u8;
        let mut i = 0;
        while i < 16 {
            d |= t[i] ^ tag[i];
            i += 1;
        }
        d == 0
    }
}
