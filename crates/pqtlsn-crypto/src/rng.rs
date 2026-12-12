//! Randomness: the operating system's generator and a ChaCha20 stream expander.

#[cfg(any(test, not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))))]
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

/// The keystream of ChaCha20 with a 64-bit block counter (words 12, 13) and a 64-bit nonce
/// (words 14, 15): Bernstein's original layout, RustCrypto's `ChaCha20Legacy` on x86, x86_64 and
/// aarch64 (vector backends), [`chacha20`]'s rounds elsewhere.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
struct Stream(::chacha20::ChaCha20Legacy);

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
impl Stream {
    fn new(key: &[u8; 32], nonce: u64) -> Self {
        use ::chacha20::cipher::KeyIvInit as _;
        Self(::chacha20::ChaCha20Legacy::new(key.into(), &nonce.to_le_bytes().into()))
    }

    /// The next `out.len()` keystream bytes (any length; the stream resumes where it stopped).
    fn write(&mut self, out: &mut [u8]) {
        use ::chacha20::cipher::StreamCipher as _;
        self.0.write_keystream(out);
    }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
struct Stream {
    state: [u32; 16],
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
impl Stream {
    fn new(key: &[u8; 32], nonce: u64) -> Self {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&nonce.to_le_bytes());
        let mut state = chacha20::init_state(key, 0, &n);
        state[13] = 0;
        Self { state }
    }

    /// The next `out.len()` keystream bytes; `out.len()` is a multiple of 64 here.
    fn write(&mut self, out: &mut [u8]) {
        debug_assert_eq!(out.len() % 64, 0);
        for chunk in out.chunks_mut(64) {
            let mut ks = chacha20::words_to_bytes(&chacha20::block_words(&self.state));
            chunk.copy_from_slice(&ks);
            ks.zeroize();
            self.state[12] = self.state[12].wrapping_add(1);
            if self.state[12] == 0 {
                self.state[13] = self.state[13].wrapping_add(1);
            }
        }
    }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
impl Drop for Stream {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

/// Bytes [`Prg`] generates ahead: four blocks, one step of the vector backends.
const AHEAD: usize = 256;

/// A ChaCha20 keystream used as a pseudorandom generator: seeded once, read forever (2^64 blocks).
pub struct Prg {
    stream: Stream,
    buf: [u8; AHEAD],
    pos: usize,
}

impl Drop for Prg {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl Prg {
    /// A generator keyed by `seed` with a 64-bit `stream` identifier for domain separation.
    #[must_use]
    pub fn new(seed: &[u8; 32], stream: u64) -> Self {
        Self { stream: Stream::new(seed, stream), buf: [0; AHEAD], pos: AHEAD }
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

    /// Fill `out` with the next bytes of the stream: what is left of the buffered block run first,
    /// then whole runs straight into `out`, then the tail through the buffer.
    pub fn fill(&mut self, out: &mut [u8]) {
        let n = (AHEAD - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        let rest = &mut out[n..];
        if rest.is_empty() {
            return;
        }
        let direct = rest.len() / AHEAD * AHEAD;
        self.stream.write(&mut rest[..direct]);
        let tail = &mut rest[direct..];
        if !tail.is_empty() {
            self.stream.write(&mut self.buf);
            tail.copy_from_slice(&self.buf[..tail.len()]);
            self.pos = tail.len();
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
        // The stream is ChaCha20's block function on (seed, 64-bit counter, 64-bit stream id),
        // however it is read.
        let mut c = Prg::new(&seed, 1);
        let mut mixed = Vec::new();
        for n in [16usize, 300, 7, 512, 1, 1000, 255, 256, 3] {
            mixed.extend(c.bytes(n));
        }
        let mut want = Vec::new();
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&1u64.to_le_bytes());
        let mut st = chacha20::init_state(&seed, 0, &nonce);
        st[13] = 0;
        while want.len() < mixed.len() {
            want.extend_from_slice(&chacha20::words_to_bytes(&chacha20::block_words(&st)));
            st[12] += 1;
        }
        assert_eq!(mixed, want[..mixed.len()]);
        let mut p = Prg::from_os();
        for _ in 0..1000 {
            assert!(p.below(7) < 7);
        }
    }
}
