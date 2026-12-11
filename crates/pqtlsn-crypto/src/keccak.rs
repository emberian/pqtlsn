//! `Keccak-f[1600]`, SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202), and Keccak-256 with the
//! original `0x01` padding (the submission's, which Ethereum also uses), the hash of the notary's
//! statement and record commitments.

/// Round constants of the iota step.
pub const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Rotation offsets of the rho step, indexed `x + 5 y`.
pub const RHO: [u32; 25] = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

/// The `Keccak-f[1600]` permutation on 25 lanes indexed `x + 5 y`.
pub fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in RC {
        // theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // rho and pi: B[y, 2x + 3y] = rot(A[x, y])
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(RHO[x + 5 * y]);
            }
        }
        // chi
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // iota
        a[0] ^= rc;
    }
}

/// A Keccak sponge with byte rate `rate` and domain-separation suffix `suffix`.
#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    rate: usize,
    suffix: u8,
    pos: usize,
    squeezing: bool,
}

impl Sponge {
    #[must_use]
    pub const fn new(rate: usize, suffix: u8) -> Self {
        Self { state: [0; 25], rate, suffix, pos: 0, squeezing: false }
    }

    #[inline]
    fn xor_byte(&mut self, i: usize, b: u8) {
        self.state[i / 8] ^= u64::from(b) << (8 * (i % 8));
    }

    pub fn absorb(&mut self, mut data: &[u8]) {
        assert!(!self.squeezing, "absorb after squeeze");
        // Whole lanes when aligned.
        while !data.is_empty() {
            if self.pos.is_multiple_of(8) && data.len() >= 8 && self.rate - self.pos >= 8 {
                self.state[self.pos / 8] ^= u64::from_le_bytes(data[..8].try_into().unwrap());
                self.pos += 8;
                data = &data[8..];
            } else {
                self.xor_byte(self.pos, data[0]);
                self.pos += 1;
                data = &data[1..];
            }
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn finish_absorb(&mut self) {
        self.xor_byte(self.pos, self.suffix);
        self.xor_byte(self.rate - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.squeezing = true;
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.finish_absorb();
        }
        for o in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            *o = (self.state[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
            self.pos += 1;
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.state);
    }
}

/// SHA-3 and SHAKE rates and suffixes.
pub const SHA3_256_RATE: usize = 136;
pub const SHA3_512_RATE: usize = 72;
pub const SHAKE128_RATE: usize = 168;
pub const SHAKE256_RATE: usize = 136;
pub const SHA3_SUFFIX: u8 = 0x06;
pub const SHAKE_SUFFIX: u8 = 0x1f;

#[must_use]
pub fn shake128() -> Sponge {
    Sponge::new(SHAKE128_RATE, SHAKE_SUFFIX)
}

#[must_use]
pub fn shake256() -> Sponge {
    Sponge::new(SHAKE256_RATE, SHAKE_SUFFIX)
}

/// SHA3-256 of the concatenation of `parts`.
#[must_use]
pub fn sha3_256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Sponge::new(SHA3_256_RATE, SHA3_SUFFIX);
    for p in parts {
        s.absorb(p);
    }
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    sha3_256_parts(&[data])
}

/// Padding suffix of the original Keccak submission (`0x01`).
pub const KECCAK_SUFFIX: u8 = 0x01;

/// Keccak-256 of the concatenation of `parts`: rate 136, suffix `0x01`. Not SHA3-256 (suffix
/// `0x06`): the hash the statement's commitments use.
#[must_use]
pub fn keccak256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Sponge::new(SHA3_256_RATE, KECCAK_SUFFIX);
    for p in parts {
        s.absorb(p);
    }
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

/// [`keccak256_parts`] behind `pqtlsn_wire`'s hash trait (the statement's and records' bytes).
#[derive(Clone, Copy, Debug, Default)]
pub struct Keccak256;

impl pqtlsn_wire::Keccak for Keccak256 {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        keccak256_parts(parts)
    }
}

/// SHA3-512 of the concatenation of `parts`.
#[must_use]
pub fn sha3_512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut s = Sponge::new(SHA3_512_RATE, SHA3_SUFFIX);
    for p in parts {
        s.absorb(p);
    }
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    out
}

#[must_use]
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    sha3_512_parts(&[data])
}

/// SHAKE256 of the concatenation of `parts` into `out`.
pub fn shake256_parts(parts: &[&[u8]], out: &mut [u8]) {
    let mut s = shake256();
    for p in parts {
        s.absorb(p);
    }
    s.squeeze(out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn fips202_known_answers() {
        assert_eq!(hex(&sha3_256(b"")), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(hex(&sha3_256(b"abc")), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        assert_eq!(
            hex(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        let mut out = [0u8; 32];
        shake256_parts(&[b""], &mut out);
        assert_eq!(hex(&out), "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
        let mut s = shake128();
        s.absorb(b"");
        s.squeeze(&mut out);
        assert_eq!(hex(&out), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    }

    #[test]
    fn keccak256_is_the_legacy_padded_hash() {
        // Keccak-256 with the original padding (Ethereum's too); SHA3-256 of the same input differs.
        assert_eq!(hex(&keccak256_parts(&[b""])), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
        assert_eq!(hex(&keccak256_parts(&[b"a", b"bc"])), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
        assert_ne!(keccak256_parts(&[b"abc"]), sha3_256(b"abc"));
    }

    #[test]
    fn absorb_and_squeeze_are_chunking_independent() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut a = shake128();
        a.absorb(&data);
        let mut whole = [0u8; 500];
        a.squeeze(&mut whole);
        let mut b = shake128();
        for c in data.chunks(13) {
            b.absorb(c);
        }
        let mut parts = [0u8; 500];
        for c in parts.chunks_mut(37) {
            b.squeeze(c);
        }
        assert_eq!(whole, parts);
    }
}
