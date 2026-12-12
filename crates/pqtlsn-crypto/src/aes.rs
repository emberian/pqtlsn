//! AES-128 and AES-256 (FIPS 197), encryption direction, from RustCrypto `aes`: AES-NI / ARMv8 AES
//! where the CPU has them, constant-time fixsliced software otherwise. The MPC engine evaluates the
//! cipher (key schedule included) on shared state in its own circuit; this is the clear reference.

use aes::cipher::{BlockCipherEncrypt, KeyInit};

enum Key {
    Aes128(aes::Aes128),
    Aes256(aes::Aes256),
}

/// AES-128 or AES-256 (FIPS 197) under one expanded key, encryption direction only.
pub struct Aes(Key);

impl Aes {
    /// Expand a 16- or 32-byte `key`.
    ///
    /// # Panics
    ///
    /// On any other key length.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        Self(match key.len() {
            16 => Key::Aes128(aes::Aes128::new_from_slice(key).expect("16 bytes")),
            32 => Key::Aes256(aes::Aes256::new_from_slice(key).expect("32 bytes")),
            n => panic!("an AES key is 16 or 32 bytes, not {n}"),
        })
    }

    /// One block.
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut b = aes::Block::from(*block);
        match &self.0 {
            Key::Aes128(k) => k.encrypt_block(&mut b),
            Key::Aes256(k) => k.encrypt_block(&mut b),
        }
        b.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

    #[test]
    fn aes256_fips197_c3() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = unhex("00112233445566778899aabbccddeeff").try_into().unwrap();
        let aes = Aes::new(&key);
        assert_eq!(hex(&aes.encrypt_block(&pt)), "8ea2b7ca516745bfeafc49904b496089");
    }

    /// FIPS 197 (2001) Appendix C.1 and (2023) Appendix B.
    #[test]
    fn aes128_fips197_c1_and_b() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = unhex("00112233445566778899aabbccddeeff").try_into().unwrap();
        assert_eq!(hex(&Aes::new(&key).encrypt_block(&pt)), "69c4e0d86a7b0430d8cdb78070b4c55a");
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let pt: [u8; 16] = unhex("3243f6a8885a308d313198a2e0370734").try_into().unwrap();
        assert_eq!(hex(&Aes::new(&key).encrypt_block(&pt)), "3925841d02dc09fbdc118597196a0b32");
    }

    /// The hand-written AES the crate replaced, kept only until the differential test below has run.
    #[allow(dead_code)]
    mod hand {
        use zeroize::Zeroize;

        /// Multiplication by `x` in `GF(2^8) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1)`.
        #[inline(always)]
        fn xtime(a: u8) -> u8 {
            (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7))
        }

        /// Multiplication in `GF(2^8)`: eight masked additions, no branch on either operand.
        #[inline(always)]
        fn gmul(mut a: u8, b: u8) -> u8 {
            let mut r = 0u8;
            for i in 0..8 {
                r ^= a & 0u8.wrapping_sub((b >> i) & 1);
                a = xtime(a);
            }
            r
        }

        /// Squaring in `GF(2^8)`.
        #[inline(always)]
        fn gsq(a: u8) -> u8 {
            gmul(a, a)
        }

        /// `x^254`, the inverse of `x` in `GF(2^8)` with `0 -> 0`.
        #[inline(always)]
        fn ginv(x: u8) -> u8 {
            let x2 = gsq(x);
            let x3 = gmul(x2, x);
            let x12 = gsq(gsq(x3));
            let x15 = gmul(x12, x3);
            let x240 = gsq(gsq(gsq(gsq(x15))));
            let x252 = gmul(x240, x12);
            gmul(x252, x2)
        }

        /// The AES S-box, constant time and table free.
        #[inline]
        #[must_use]
        pub fn sbox(x: u8) -> u8 {
            let b = ginv(x);
            b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
        }

        /// AES-128 or AES-256 (FIPS 197), encryption direction only. Constant time: no secret-indexed
        /// table lookups and no secret-dependent branches.
        pub struct Aes {
            rk: [[u8; 16]; 15],
            /// `Nr`: 10 for a 16-byte key, 14 for a 32-byte key.
            nr: usize,
        }

        impl Drop for Aes {
            fn drop(&mut self) {
                self.rk.zeroize();
            }
        }

        impl Aes {
            /// Expand a 16- or 32-byte `key` into its round keys (FIPS 197 Algorithm 2).
            ///
            /// # Panics
            ///
            /// On any other key length.
            #[must_use]
            pub fn new(key: &[u8]) -> Self {
                let nk = key.len() / 4;
                let nr = match key.len() {
                    16 => 10,
                    32 => 14,
                    n => panic!("an AES key is 16 or 32 bytes, not {n}"),
                };
                let mut w = [[0u8; 4]; 60];
                for (i, word) in w.iter_mut().take(nk).enumerate() {
                    word.copy_from_slice(&key[4 * i..4 * i + 4]);
                }
                let mut rcon = 1u8;
                for i in nk..4 * (nr + 1) {
                    let mut t = w[i - 1];
                    if i % nk == 0 {
                        t = [sbox(t[1]) ^ rcon, sbox(t[2]), sbox(t[3]), sbox(t[0])];
                        rcon = xtime(rcon);
                    } else if nk > 6 && i % nk == 4 {
                        t = [sbox(t[0]), sbox(t[1]), sbox(t[2]), sbox(t[3])];
                    }
                    for j in 0..4 {
                        w[i][j] = w[i - nk][j] ^ t[j];
                    }
                    t.zeroize();
                }
                let mut rk = [[0u8; 16]; 15];
                for (r, k) in rk.iter_mut().enumerate().take(nr + 1) {
                    for c in 0..4 {
                        k[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
                    }
                }
                w.zeroize();
                Self { rk, nr }
            }

            /// Encrypt one block.
            #[must_use]
            pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
                let mut s = *block;
                add_round_key(&mut s, &self.rk[0]);
                for r in 1..self.nr {
                    s = sub_shift(&s);
                    mix_columns(&mut s);
                    add_round_key(&mut s, &self.rk[r]);
                }
                s = sub_shift(&s);
                add_round_key(&mut s, &self.rk[self.nr]);
                s
            }

            /// The round keys, `round_keys()[r]` being the one added in round `r` (`r <= Nr`).
            #[must_use]
            pub fn round_keys(&self) -> &[[u8; 16]] {
                &self.rk[..=self.nr]
            }
        }

        #[inline(always)]
        fn add_round_key(s: &mut [u8; 16], k: &[u8; 16]) {
            for (a, b) in s.iter_mut().zip(k) {
                *a ^= b;
            }
        }

        /// SubBytes then ShiftRows. Byte `4c + r` is row `r` of column `c`; row `r` rotates left by `r`.
        #[inline(always)]
        fn sub_shift(s: &[u8; 16]) -> [u8; 16] {
            core::array::from_fn(|i| {
                let (c, r) = (i / 4, i % 4);
                sbox(s[4 * ((c + r) % 4) + r])
            })
        }

        /// MixColumns: each column is multiplied by `{03}x^3 + {01}x^2 + {01}x + {02}`.
        #[inline(always)]
        fn mix_columns(s: &mut [u8; 16]) {
            for col in s.chunks_exact_mut(4) {
                let [a0, a1, a2, a3] = [col[0], col[1], col[2], col[3]];
                let all = a0 ^ a1 ^ a2 ^ a3;
                col[0] = a0 ^ all ^ xtime(a0 ^ a1);
                col[1] = a1 ^ all ^ xtime(a1 ^ a2);
                col[2] = a2 ^ all ^ xtime(a2 ^ a3);
                col[3] = a3 ^ all ^ xtime(a3 ^ a0);
            }
        }
    }

    /// `aes` against the replaced AES: random 16- and 32-byte keys, random blocks.
    #[test]
    fn differential_against_the_replaced_implementation() {
        let mut prg = crate::rng::Prg::new(&[0xae; 32], 29);
        for i in 0..2000 {
            let key = prg.bytes(if i % 2 == 0 { 16 } else { 32 });
            let (new, old) = (Aes::new(&key), hand::Aes::new(&key));
            for _ in 0..8 {
                let block: [u8; 16] = prg.bytes(16).try_into().unwrap();
                assert_eq!(new.encrypt_block(&block), old.encrypt_block(&block), "{i}");
            }
        }
    }
}
