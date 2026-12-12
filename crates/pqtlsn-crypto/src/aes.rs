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
}
