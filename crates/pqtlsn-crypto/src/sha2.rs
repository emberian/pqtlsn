//! SHA-256, SHA-384 and SHA-512 (FIPS 180-4), from RustCrypto `sha2` (SHA-NI / ARMv8 SHA2 where the
//! CPU has them), with the single-block compression functions and the initial values exposed for the
//! MPC circuits that mirror them gate for gate and for the split HMAC of [`crate::hmac_states`].

use sha2::Digest;

pub const IV256: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
pub const IV512: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];
pub const IV384: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

/// The SHA-256 compression function on one block.
pub fn compress256(state: &mut [u32; 8], block: &[u8; 64]) {
    sha2::block_api::compress256(state, core::slice::from_ref(block));
}

/// The SHA-512 compression function on one block (also SHA-384's).
pub fn compress512(state: &mut [u64; 8], block: &[u8; 128]) {
    sha2::block_api::compress512(state, core::slice::from_ref(block));
}

/// Streaming SHA-256.
#[derive(Clone, Default)]
pub struct Sha256(sha2::Sha256);

impl Sha256 {
    #[must_use]
    pub fn new() -> Self {
        Self(sha2::Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// Streaming SHA-384.
#[derive(Clone, Default)]
pub struct Sha384(sha2::Sha384);

impl Sha384 {
    #[must_use]
    pub fn new() -> Self {
        Self(sha2::Sha384::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[must_use]
    pub fn finalize(self) -> [u8; 48] {
        self.0.finalize().into()
    }
}

/// Streaming SHA-512.
#[derive(Clone, Default)]
pub struct Sha512(sha2::Sha512);

impl Sha512 {
    #[must_use]
    pub fn new() -> Self {
        Self(sha2::Sha512::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[must_use]
    pub fn finalize(self) -> [u8; 64] {
        self.0.finalize().into()
    }
}

#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(data).into()
}

#[must_use]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    sha2::Sha384::digest(data).into()
}

#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    sha2::Sha512::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn fips180_known_answers() {
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(
            hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(hex(&sha384(b"abc")), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
        assert_eq!(hex(&sha384(b"")), "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        let million = vec![b'a'; 1_000_000];
        assert_eq!(hex(&sha256(&million)), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
        assert_eq!(hex(&sha384(&million)), "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985");
    }

    #[test]
    fn chunking_independent() {
        let data: Vec<u8> = (0..700u32).map(|i| (i * 31 + 5) as u8).collect();
        let (mut a, mut b) = (Sha256::new(), Sha384::new());
        for c in data.chunks(19) {
            a.update(c);
            b.update(c);
        }
        assert_eq!(a.finalize(), sha256(&data));
        assert_eq!(b.finalize(), sha384(&data));
    }

    /// The hand-written SHA-2 this module replaced, kept only until the differential test below has run.
    #[allow(clippy::needless_range_loop)]
    mod hand {
        use super::super::{IV256, IV384, IV512};
        use zeroize::Zeroize;

        pub const K256: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
            0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
            0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
            0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
            0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
            0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        pub const K512: [u64; 80] = [
            0x428a2f98d728ae22,
            0x7137449123ef65cd,
            0xb5c0fbcfec4d3b2f,
            0xe9b5dba58189dbbc,
            0x3956c25bf348b538,
            0x59f111f1b605d019,
            0x923f82a4af194f9b,
            0xab1c5ed5da6d8118,
            0xd807aa98a3030242,
            0x12835b0145706fbe,
            0x243185be4ee4b28c,
            0x550c7dc3d5ffb4e2,
            0x72be5d74f27b896f,
            0x80deb1fe3b1696b1,
            0x9bdc06a725c71235,
            0xc19bf174cf692694,
            0xe49b69c19ef14ad2,
            0xefbe4786384f25e3,
            0x0fc19dc68b8cd5b5,
            0x240ca1cc77ac9c65,
            0x2de92c6f592b0275,
            0x4a7484aa6ea6e483,
            0x5cb0a9dcbd41fbd4,
            0x76f988da831153b5,
            0x983e5152ee66dfab,
            0xa831c66d2db43210,
            0xb00327c898fb213f,
            0xbf597fc7beef0ee4,
            0xc6e00bf33da88fc2,
            0xd5a79147930aa725,
            0x06ca6351e003826f,
            0x142929670a0e6e70,
            0x27b70a8546d22ffc,
            0x2e1b21385c26c926,
            0x4d2c6dfc5ac42aed,
            0x53380d139d95b3df,
            0x650a73548baf63de,
            0x766a0abb3c77b2a8,
            0x81c2c92e47edaee6,
            0x92722c851482353b,
            0xa2bfe8a14cf10364,
            0xa81a664bbc423001,
            0xc24b8b70d0f89791,
            0xc76c51a30654be30,
            0xd192e819d6ef5218,
            0xd69906245565a910,
            0xf40e35855771202a,
            0x106aa07032bbd1b8,
            0x19a4c116b8d2d0c8,
            0x1e376c085141ab53,
            0x2748774cdf8eeb99,
            0x34b0bcb5e19b48a8,
            0x391c0cb3c5c95a63,
            0x4ed8aa4ae3418acb,
            0x5b9cca4f7763e373,
            0x682e6ff3d6b2b8a3,
            0x748f82ee5defb2fc,
            0x78a5636f43172f60,
            0x84c87814a1f0ab72,
            0x8cc702081a6439ec,
            0x90befffa23631e28,
            0xa4506cebde82bde9,
            0xbef9a3f7b2c67915,
            0xc67178f2e372532b,
            0xca273eceea26619c,
            0xd186b8c721c0c207,
            0xeada7dd6cde0eb1e,
            0xf57d4f7fee6ed178,
            0x06f067aa72176fba,
            0x0a637dc5a2c898a6,
            0x113f9804bef90dae,
            0x1b710b35131c471b,
            0x28db77f523047d84,
            0x32caab7b40c72493,
            0x3c9ebe0a15c9bebc,
            0x431d67c49c100d4c,
            0x4cc5d4becb3e42b6,
            0x597f299cfc657e2a,
            0x5fcb6fab3ad6faec,
            0x6c44198c4a475817,
        ];
        /// The SHA-256 compression function.
        pub fn compress256(state: &mut [u32; 8], block: &[u8; 64]) {
            let mut w = [0u32; 64];
            for i in 0..16 {
                w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *s = s.wrapping_add(v);
            }
            w.zeroize();
        }

        /// The SHA-512 compression function (also SHA-384's).
        pub fn compress512(state: &mut [u64; 8], block: &[u8; 128]) {
            let mut w = [0u64; 80];
            for i in 0..16 {
                w[i] = u64::from_be_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
            }
            for i in 16..80 {
                let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
                let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
                w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
            for i in 0..80 {
                let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
                let ch = (e & f) ^ (!e & g);
                let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K512[i]).wrapping_add(w[i]);
                let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *s = s.wrapping_add(v);
            }
            w.zeroize();
        }

        /// Streaming SHA-256.
        #[derive(Clone)]
        pub struct Sha256 {
            state: [u32; 8],
            buf: [u8; 64],
            len: u64,
        }

        impl Default for Sha256 {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Sha256 {
            #[must_use]
            pub const fn new() -> Self {
                Self { state: IV256, buf: [0; 64], len: 0 }
            }

            pub fn update(&mut self, mut data: &[u8]) {
                let mut pos = (self.len % 64) as usize;
                self.len += data.len() as u64;
                while !data.is_empty() {
                    let n = (64 - pos).min(data.len());
                    self.buf[pos..pos + n].copy_from_slice(&data[..n]);
                    pos += n;
                    data = &data[n..];
                    if pos == 64 {
                        compress256(&mut self.state, &self.buf);
                        pos = 0;
                    }
                }
            }

            #[must_use]
            pub fn finalize(mut self) -> [u8; 32] {
                let bits = self.len * 8;
                let pos = (self.len % 64) as usize;
                let mut pad = [0u8; 72];
                pad[0] = 0x80;
                let padlen = if pos < 56 { 56 - pos } else { 120 - pos };
                pad[padlen..padlen + 8].copy_from_slice(&bits.to_be_bytes());
                self.update(&pad[..padlen + 8]);
                let mut out = [0u8; 32];
                for i in 0..8 {
                    out[4 * i..4 * i + 4].copy_from_slice(&self.state[i].to_be_bytes());
                }
                self.state.zeroize();
                self.buf.zeroize();
                out
            }
        }

        /// Streaming SHA-512 core with a selectable initial value and output length.
        #[derive(Clone)]
        pub struct Sha512Core<const OUT: usize> {
            state: [u64; 8],
            buf: [u8; 128],
            len: u128,
        }

        /// Streaming SHA-384.
        pub type Sha384 = Sha512Core<48>;
        /// Streaming SHA-512.
        pub type Sha512 = Sha512Core<64>;

        impl<const OUT: usize> Default for Sha512Core<OUT> {
            fn default() -> Self {
                Self::new()
            }
        }

        impl<const OUT: usize> Sha512Core<OUT> {
            #[must_use]
            pub const fn new() -> Self {
                assert!(OUT == 48 || OUT == 64);
                Self { state: if OUT == 48 { IV384 } else { IV512 }, buf: [0; 128], len: 0 }
            }

            pub fn update(&mut self, mut data: &[u8]) {
                let mut pos = (self.len % 128) as usize;
                self.len += data.len() as u128;
                while !data.is_empty() {
                    let n = (128 - pos).min(data.len());
                    self.buf[pos..pos + n].copy_from_slice(&data[..n]);
                    pos += n;
                    data = &data[n..];
                    if pos == 128 {
                        compress512(&mut self.state, &self.buf);
                        pos = 0;
                    }
                }
            }

            #[must_use]
            pub fn finalize(mut self) -> [u8; OUT] {
                let bits = self.len * 8;
                let pos = (self.len % 128) as usize;
                let mut pad = [0u8; 144];
                pad[0] = 0x80;
                let padlen = if pos < 112 { 112 - pos } else { 240 - pos };
                pad[padlen..padlen + 16].copy_from_slice(&bits.to_be_bytes());
                self.update(&pad[..padlen + 16]);
                let mut full = [0u8; 64];
                for i in 0..8 {
                    full[8 * i..8 * i + 8].copy_from_slice(&self.state[i].to_be_bytes());
                }
                self.state.zeroize();
                self.buf.zeroize();
                let mut out = [0u8; OUT];
                out.copy_from_slice(&full[..OUT]);
                out
            }
        }

        #[must_use]
        pub fn sha256(data: &[u8]) -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(data);
            h.finalize()
        }

        #[must_use]
        pub fn sha384(data: &[u8]) -> [u8; 48] {
            let mut h = Sha384::new();
            h.update(data);
            h.finalize()
        }

        #[must_use]
        pub fn sha512(data: &[u8]) -> [u8; 64] {
            let mut h = Sha512::new();
            h.update(data);
            h.finalize()
        }
    }

    /// The crate against the hand-written implementation it replaced: every length 0 ..= 300 (all
    /// padding cases of both block sizes), random contents, random chunkings, and the compression
    /// functions on random states and blocks.
    #[test]
    fn differential_against_the_replaced_implementation() {
        let mut prg = crate::rng::Prg::new(&[0x5a; 32], 7);
        for len in 0..=300usize {
            let data = prg.bytes(len);
            assert_eq!(sha256(&data), hand::sha256(&data), "{len}");
            assert_eq!(sha384(&data), hand::sha384(&data), "{len}");
            assert_eq!(sha512(&data), hand::sha512(&data), "{len}");
            let (mut a, mut b, mut c) = (Sha256::new(), Sha384::new(), Sha512::new());
            let mut rest = &data[..];
            while !rest.is_empty() {
                let n = (prg.below(70) as usize).min(rest.len());
                a.update(&rest[..n]);
                b.update(&rest[..n]);
                c.update(&rest[..n]);
                rest = &rest[n..];
            }
            assert_eq!(a.finalize(), hand::sha256(&data));
            assert_eq!(b.finalize(), hand::sha384(&data));
            assert_eq!(c.finalize(), hand::sha512(&data));
        }
        for _ in 0..2000 {
            let s256: [u32; 8] = core::array::from_fn(|_| prg.next_u64() as u32);
            let b64: [u8; 64] = prg.bytes(64).try_into().unwrap();
            let (mut x, mut y) = (s256, s256);
            compress256(&mut x, &b64);
            hand::compress256(&mut y, &b64);
            assert_eq!(x, y);
            let s512: [u64; 8] = core::array::from_fn(|_| prg.next_u64());
            let b128: [u8; 128] = prg.bytes(128).try_into().unwrap();
            let (mut x, mut y) = (s512, s512);
            compress512(&mut x, &b128);
            hand::compress512(&mut y, &b128);
            assert_eq!(x, y);
        }
    }
}
