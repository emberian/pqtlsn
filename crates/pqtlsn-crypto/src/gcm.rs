//! AES-GCM (NIST SP 800-38D) with 128- and 256-bit keys and 96-bit nonces, from RustCrypto
//! `aes-gcm` and `ghash`, and the counter-block and GHASH-input layouts the MPC engine evaluates on
//! shares.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use ghash::universal_hash::UniversalHash;

#[cfg(test)]
const TAG_LEN: usize = 16;

/// J0-style counter block: `nonce || be32(counter)`. (Counter 1 is the tag mask block, 2.. are
/// the data blocks.)
#[must_use]
pub fn counter_block(nonce: &[u8; 12], counter: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..12].copy_from_slice(nonce);
    b[12..].copy_from_slice(&counter.to_be_bytes());
    b
}

/// The GHASH input as 16-byte blocks: aad zero-padded, ciphertext zero-padded, then
/// `be64(8 * aad_len) || be64(8 * ct_len)`.
#[must_use]
pub fn ghash_blocks(aad: &[u8], ciphertext: &[u8]) -> Vec<[u8; 16]> {
    let mut out = Vec::with_capacity(aad.len().div_ceil(16) + ciphertext.len().div_ceil(16) + 1);
    for part in [aad, ciphertext] {
        for chunk in part.chunks(16) {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            out.push(b);
        }
    }
    let mut len = [0u8; 16];
    len[..8].copy_from_slice(&(8 * aad.len() as u64).to_be_bytes());
    len[8..].copy_from_slice(&(8 * ciphertext.len() as u64).to_be_bytes());
    out.push(len);
    out
}

/// `GHASH_H` over `ghash_blocks(aad, ciphertext)` (Horner: `y = (y ^ block) * H`), by `ghash`.
#[must_use]
pub fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut g = ghash::GHash::new(&ghash::Key::from(*h));
    g.update_padded(aad);
    g.update_padded(ciphertext);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(8 * aad.len() as u64).to_be_bytes());
    lens[8..].copy_from_slice(&(8 * ciphertext.len() as u64).to_be_bytes());
    g.update(&[ghash::Block::from(lens)]);
    g.finalize().into()
}

enum Cipher {
    Aes128(aes_gcm::Aes128Gcm),
    Aes256(aes_gcm::Aes256Gcm),
}

/// AES-GCM under one key: the expanded key and `H` made once, for every message sealed or opened
/// under it (a TLS connection's records), wiped on drop.
pub struct AesGcm(Cipher);

impl AesGcm {
    /// # Panics
    ///
    /// On a key that is not 16 or 32 bytes.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        Self(match key.len() {
            16 => Cipher::Aes128(aes_gcm::Aes128Gcm::new_from_slice(key).expect("16 bytes")),
            32 => Cipher::Aes256(aes_gcm::Aes256Gcm::new_from_slice(key).expect("32 bytes")),
            n => panic!("an AES key is 16 or 32 bytes, not {n}"),
        })
    }

    /// `ciphertext || 16-byte tag`.
    #[must_use]
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let (n, p) = (&(*nonce).into(), Payload { msg: plaintext, aad });
        match &self.0 {
            Cipher::Aes128(c) => c.encrypt(n, p),
            Cipher::Aes256(c) => c.encrypt(n, p),
        }
        .expect("a TLS record is far below GCM's length limit")
    }

    /// `None` on a bad tag (constant-time compare) or input shorter than a tag.
    #[must_use]
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
        let (n, p) = (&(*nonce).into(), Payload { msg: ciphertext_and_tag, aad });
        match &self.0 {
            Cipher::Aes128(c) => c.decrypt(n, p),
            Cipher::Aes256(c) => c.decrypt(n, p),
        }
        .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::Aes;
    use crate::gf128::mul_gcm;
    use crate::{hex, unhex};

    /// Audit N7: one keyed context over many messages gives the bytes a fresh context gives each,
    /// and the streaming GHASH is the GHASH of the block list (`ghash_blocks`).
    #[test]
    fn one_context_for_many_messages_gives_the_same_bytes() {
        for key in [[7u8; 16].to_vec(), [9u8; 32].to_vec()] {
            let ctx = AesGcm::new(&key);
            for (i, len) in [0usize, 1, 15, 16, 17, 100, 16_385].into_iter().enumerate() {
                let (nonce, aad) = ([i as u8; 12], vec![0x17u8; 5 + i]);
                let pt: Vec<u8> = (0..len).map(|j| (j * 31 + i) as u8).collect();
                let sealed = ctx.seal(&nonce, &aad, &pt);
                assert_eq!(sealed, AesGcm::new(&key).seal(&nonce, &aad, &pt), "{} {len}", key.len());
                assert_eq!(ctx.open(&nonce, &aad, &sealed), Some(pt.clone()));
                let h = Aes::new(&key).encrypt_block(&[0u8; 16]);
                let by_blocks = ghash_blocks(&aad, &pt).iter().fold(0u128, |y, b| mul_gcm(y ^ u128::from_be_bytes(*b), u128::from_be_bytes(h)));
                assert_eq!(ghash(&h, &aad, &pt), by_blocks.to_be_bytes());
            }
        }
    }

    const K: &str = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
    const IV: &str = "cafebabefacedbaddecaf888";
    const P: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                     1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
    const C: &str = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                     8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad";
    const AAD: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";

    /// Seal against the expected `ciphertext || tag`, then open it back.
    fn check(key: &str, iv: &str, aad: &str, pt: &str, ct: &str, tag: &str) {
        let key = unhex(key);
        let iv: [u8; 12] = unhex(iv).try_into().unwrap();
        let (aad, pt) = (unhex(aad), unhex(pt));
        let sealed = AesGcm::new(&key).seal(&iv, &aad, &pt);
        assert_eq!(hex(&sealed), format!("{}{}", hex(&unhex(ct)), tag));
        assert_eq!(AesGcm::new(&key).open(&iv, &aad, &sealed), Some(pt));
    }

    #[test]
    fn gcm_nist_test_cases_1_to_4() {
        const K: &str = "feffe9928665731c6d6a8f9467308308";
        const CT: &str = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                          21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985";
        check(&"00".repeat(16), &"00".repeat(12), "", "", "", "58e2fccefa7e3061367f1d57a4e7455a");
        check(&"00".repeat(16), &"00".repeat(12), "", &"00".repeat(16), "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf");
        check(K, IV, "", P, CT, "4d5c2af327cd64a62cf35abd2ba6fab4");
        check(K, IV, AAD, &P[..120], &CT[..120], "5bc94fbc3221a5db94fae95ae7121a47");
    }

    #[test]
    fn gcm_nist_test_case_13() {
        check(&"00".repeat(32), &"00".repeat(12), "", "", "", "530f8afbc74536b9a963b4f1c4cb738b");
    }

    #[test]
    fn gcm_nist_test_case_14() {
        check(&"00".repeat(32), &"00".repeat(12), "", &"00".repeat(16), "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919");
    }

    #[test]
    fn gcm_nist_test_case_15() {
        check(K, IV, "", P, C, "b094dac5d93471bdec1a502270e3cc6c");
    }

    #[test]
    fn gcm_nist_test_case_16() {
        check(K, IV, AAD, &P[..120], &C[..120], "76fc6ece0f4e1768cddf8853bb2d551b");
    }

    #[test]
    fn gcm_ghash_blocks_layout() {
        let aad = unhex(AAD);
        let ct = unhex(&C[..120]);
        let blocks = ghash_blocks(&aad, &ct);
        assert_eq!(blocks.len(), 2 + 4 + 1);
        assert_eq!(hex(&blocks[1]), "abaddad2000000000000000000000000");
        assert_eq!(hex(&blocks[5]), "c5f61e6393ba7a0abcc9f66200000000");
        assert_eq!(hex(&blocks[6]), "00000000000000a000000000000001e0");
        assert_eq!(ghash_blocks(&[], &[]), vec![[0u8; 16]]);
        assert_eq!(hex(&counter_block(&unhex(IV).try_into().unwrap(), 2)), "cafebabefacedbaddecaf88800000002");
    }

    #[test]
    fn gcm_tamper() {
        let key = unhex(K);
        let iv: [u8; 12] = unhex(IV).try_into().unwrap();
        let aad = unhex(AAD);
        let pt = unhex(&P[..120]);
        let sealed = AesGcm::new(&key).seal(&iv, &aad, &pt);
        let n = sealed.len();
        for flip in [0, 17, n - TAG_LEN - 1, n - TAG_LEN, n - 1] {
            let mut bad = sealed.clone();
            bad[flip] ^= 0x04;
            assert_eq!(AesGcm::new(&key).open(&iv, &aad, &bad), None, "byte {flip}");
        }
        let mut bad_aad = aad.clone();
        bad_aad[3] ^= 0x80;
        assert_eq!(AesGcm::new(&key).open(&iv, &bad_aad, &sealed), None);
        assert_eq!(AesGcm::new(&key).open(&iv, &aad[..19], &sealed), None);
        let mut bad_iv = iv;
        bad_iv[11] ^= 1;
        assert_eq!(AesGcm::new(&key).open(&bad_iv, &aad, &sealed), None);
        assert_eq!(AesGcm::new(&key).open(&iv, &aad, &sealed[..n - 1]), None);
        assert_eq!(AesGcm::new(&key).open(&iv, &aad, &sealed[..TAG_LEN - 1]), None);
        assert_eq!(AesGcm::new(&key).open(&iv, &aad, &sealed), Some(pt));
    }

    /// The hand-written GHASH and GCM the crates replaced (over the crate AES), kept only until the
    /// differential test below has run.
    #[allow(dead_code)]
    mod hand {
        use super::super::counter_block;
        use crate::aes::Aes;
        use crate::ct::ct_eq;
        use crate::gf128::mul_gcm;
        use zeroize::Zeroize;
        const TAG_LEN: usize = 16;

        /// `GHASH_H` over `ghash_blocks(aad, ciphertext)` (Horner: `y = (y ^ block) * H`).
        #[must_use]
        pub fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
            ghash_u128(u128::from_be_bytes(*h), aad, ciphertext).to_be_bytes()
        }

        /// [`ghash`] folding the blocks as it reads them: no copy of the input is made.
        fn ghash_u128(h: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
            let mut y = 0u128;
            for part in [aad, ciphertext] {
                for chunk in part.chunks(16) {
                    let mut b = [0u8; 16];
                    b[..chunk.len()].copy_from_slice(chunk);
                    y = mul_gcm(y ^ u128::from_be_bytes(b), h);
                }
            }
            let lens = (u128::from(8 * aad.len() as u64) << 64) | u128::from(8 * ciphertext.len() as u64);
            mul_gcm(y ^ lens, h)
        }

        /// XOR the CTR keystream (counter blocks 2..) into `data`.
        fn ctr_xor(aes: &Aes, nonce: &[u8; 12], data: &mut [u8]) {
            let mut counter = 2u32;
            for chunk in data.chunks_mut(16) {
                let mut ks = aes.encrypt_block(&counter_block(nonce, counter));
                for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                    *d ^= k;
                }
                ks.zeroize();
                counter = counter.wrapping_add(1);
            }
        }

        /// AES-GCM under one key: the expanded key and `H = AES_K(0)` made once, for every message sealed
        /// or opened under it (a TLS connection's records), both wiped on drop.
        pub struct AesGcm {
            aes: Aes,
            h: u128,
        }

        impl Drop for AesGcm {
            fn drop(&mut self) {
                self.h.zeroize();
            }
        }

        impl AesGcm {
            /// # Panics
            ///
            /// On a key that is not 16 or 32 bytes.
            #[must_use]
            pub fn new(key: &[u8]) -> Self {
                let aes = Aes::new(key);
                let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
                Self { aes, h }
            }

            /// `GHASH_H(aad, ciphertext) ^ AES_K(nonce || 1)`.
            fn tag(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
                let mut mask = self.aes.encrypt_block(&counter_block(nonce, 1));
                let t = (ghash_u128(self.h, aad, ciphertext) ^ u128::from_be_bytes(mask)).to_be_bytes();
                mask.zeroize();
                t
            }

            /// `ciphertext || 16-byte tag`.
            #[must_use]
            pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
                let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
                out.extend_from_slice(plaintext);
                ctr_xor(&self.aes, nonce, &mut out);
                let t = self.tag(nonce, aad, &out);
                out.extend_from_slice(&t);
                out
            }

            /// `None` on a bad tag (constant-time compare) or input shorter than a tag.
            #[must_use]
            pub fn open(&self, nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
                let ct_len = ciphertext_and_tag.len().checked_sub(TAG_LEN)?;
                let (ct, received) = ciphertext_and_tag.split_at(ct_len);
                if !ct_eq(&self.tag(nonce, aad, ct), received) {
                    return None;
                }
                let mut out = ct.to_vec();
                ctr_xor(&self.aes, nonce, &mut out);
                Some(out)
            }
        }
    }

    /// The crates against the replaced GCM: both key sizes, every length 0 ..= 70 and some longer,
    /// random AAD; seal equal, each opens the other's, a flipped byte refused by both; GHASH on
    /// random `H`.
    #[test]
    fn differential_against_the_replaced_implementation() {
        let mut prg = crate::rng::Prg::new(&[0x6c; 32], 31);
        for i in 0..400usize {
            let key = prg.bytes(if i % 2 == 0 { 16 } else { 32 });
            let (new, old) = (AesGcm::new(&key), hand::AesGcm::new(&key));
            let nonce: [u8; 12] = prg.bytes(12).try_into().unwrap();
            let aad = {
                let n = prg.below(40) as usize;
                prg.bytes(n)
            };
            let pt = {
                let n = if i < 280 { i / 4 } else { prg.below(3000) as usize };
                prg.bytes(n)
            };
            let sealed = new.seal(&nonce, &aad, &pt);
            assert_eq!(sealed, old.seal(&nonce, &aad, &pt), "{i}");
            assert_eq!(old.open(&nonce, &aad, &sealed).as_deref(), Some(&pt[..]));
            assert_eq!(new.open(&nonce, &aad, &sealed).as_deref(), Some(&pt[..]));
            let mut bad = sealed.clone();
            let (at, bit) = (prg.below(bad.len() as u64) as usize, prg.below(8));
            bad[at] ^= 1 << bit;
            assert_eq!(new.open(&nonce, &aad, &bad), None);
            assert_eq!(old.open(&nonce, &aad, &bad), None);
            let h: [u8; 16] = prg.bytes(16).try_into().unwrap();
            assert_eq!(ghash(&h, &aad, &pt), hand::ghash(&h, &aad, &pt));
        }
    }
}
