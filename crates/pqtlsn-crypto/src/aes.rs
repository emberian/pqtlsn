//! AES-128 and AES-256 (FIPS 197), encryption direction, constant time and table free.
//!
//! The S-box is computed as inversion in `GF(2^8)` followed by the affine map, with every field
//! multiplication done by masked shift-and-add. [`Aes::round_keys`] exposes the key schedule so
//! the MPC engine can evaluate the cipher on shared state.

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

    /// FIPS 197 figure 7.
    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, //
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, //
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, //
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, //
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, //
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, //
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, //
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, //
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, //
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, //
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, //
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, //
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, //
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, //
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, //
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
    ];

    #[test]
    fn aes_sbox_matches_table() {
        for x in 0..=255u8 {
            assert_eq!(sbox(x), SBOX[x as usize], "sbox({x:#04x})");
        }
    }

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
        let aes = Aes::new(&key);
        assert_eq!(hex(&aes.encrypt_block(&pt)), "3925841d02dc09fbdc118597196a0b32");
        // Appendix A.1: the last round key, w[40..44].
        assert_eq!(aes.round_keys().len(), 11);
        assert_eq!(hex(&aes.round_keys()[10]), "d014f9a8c9ee2589e13f0cc8b6630ca6");
    }

    #[test]
    fn aes256_key_schedule() {
        // FIPS 197 appendix C.3: round[0], round[1], round[2] and round[14] k_sch.
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let aes = Aes::new(&key);
        let rk = aes.round_keys();
        assert_eq!(rk[0][..], key[..16]);
        assert_eq!(rk[1][..], key[16..]);
        assert_eq!(hex(&rk[2]), "a573c29fa176c498a97fce93a572c09c");
        assert_eq!(hex(&rk[14]), "24fc79ccbf0979e9371ac23c6d68de36");
    }
}
