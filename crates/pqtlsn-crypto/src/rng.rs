//! Randomness: the operating system's generator and a ChaCha20 stream expander.

use crate::chacha20;
use zeroize::Zeroize;

/// Fill `buf` from the operating system. Panics if the OS generator is unavailable: there is no
/// safe way to continue a cryptographic protocol without it.
pub fn os_random(buf: &mut [u8]) {
    getrandom::getrandom(buf).expect("operating system randomness is unavailable");
}

/// A fresh 32-byte seed from the operating system.
#[must_use]
pub fn os_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    os_random(&mut s);
    s
}

/// A ChaCha20 keystream used as a pseudorandom generator: seeded once, read forever (2^64 blocks).
pub struct Prg {
    state: [u32; 16],
    buf: [u8; 64],
    pos: usize,
}

impl Drop for Prg {
    fn drop(&mut self) {
        self.state.zeroize();
        self.buf.zeroize();
    }
}

impl Prg {
    /// A generator keyed by `seed` with a 64-bit `stream` identifier for domain separation.
    #[must_use]
    pub fn new(seed: &[u8; 32], stream: u64) -> Self {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&stream.to_le_bytes());
        let mut state = chacha20::init_state(seed, 0, &nonce);
        state[13] = 0; // words 12 and 13 form a 64-bit block counter
        Self { state, buf: [0; 64], pos: 64 }
    }

    /// A generator keyed by fresh operating-system randomness.
    #[must_use]
    pub fn from_os() -> Self {
        let mut seed = os_seed();
        let p = Self::new(&seed, 0);
        seed.zeroize();
        p
    }

    /// A generator keyed by a 128-bit seed (OT-extension base seeds).
    #[must_use]
    pub fn from_block(seed: u128, stream: u64) -> Self {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(&seed.to_le_bytes());
        key[16..].copy_from_slice(b"pqtlsn-prg-seed\0");
        let p = Self::new(&key, stream);
        key.zeroize();
        p
    }

    #[inline]
    fn refill(&mut self) {
        self.buf = chacha20::words_to_bytes(&chacha20::block_words(&self.state));
        self.state[12] = self.state[12].wrapping_add(1);
        if self.state[12] == 0 {
            self.state[13] = self.state[13].wrapping_add(1);
        }
        self.pos = 0;
    }

    /// Fill `out` with the next bytes of the stream.
    pub fn fill(&mut self, out: &mut [u8]) {
        let mut done = 0;
        while done < out.len() {
            if self.pos == 64 {
                self.refill();
            }
            let n = (64 - self.pos).min(out.len() - done);
            out[done..done + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            done += n;
        }
    }

    /// The next `n` bytes.
    #[must_use]
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }

    /// The next 32 bytes.
    #[must_use]
    pub fn seed(&mut self) -> [u8; 32] {
        let mut v = [0u8; 32];
        self.fill(&mut v);
        v
    }

    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        u64::from_le_bytes(b)
    }

    #[must_use]
    pub fn next_u128(&mut self) -> u128 {
        let mut b = [0u8; 16];
        self.fill(&mut b);
        u128::from_le_bytes(b)
    }

    #[must_use]
    pub fn next_bool(&mut self) -> bool {
        let mut b = [0u8; 1];
        self.fill(&mut b);
        b[0] & 1 == 1
    }

    /// Uniform in `0..bound` by rejection (`bound > 0`).
    #[must_use]
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0);
        let zone = u64::MAX - (u64::MAX % bound + 1) % bound;
        loop {
            let v = self.next_u64();
            if v <= zone {
                return v % bound;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_is_chunking_independent_and_separated() {
        let seed = [7u8; 32];
        let mut a = Prg::new(&seed, 1);
        let mut b = Prg::new(&seed, 1);
        let whole = a.bytes(300);
        let mut parts = b.bytes(1);
        parts.extend(b.bytes(130));
        parts.extend(b.bytes(169));
        assert_eq!(whole, parts);
        assert_ne!(whole, Prg::new(&seed, 2).bytes(300));
        let mut p = Prg::from_os();
        for _ in 0..1000 {
            assert!(p.below(7) < 7);
        }
    }
}
