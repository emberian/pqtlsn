//! AES-GCM (NIST SP 800-38D) with 128- and 256-bit keys and 96-bit nonces, and the counter-block and GHASH-input
//! helpers the MPC engine evaluates on shares.

use crate::aes::Aes;
use crate::ct::ct_eq;
use crate::gf128::mul_gcm;
use zeroize::Zeroize;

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

/// `GHASH_H` over `ghash_blocks(aad, ciphertext)` (Horner: `y = (y ^ block) * H`).
#[must_use]
pub fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let h = u128::from_be_bytes(*h);
    let mut y = 0u128;
    for block in ghash_blocks(aad, ciphertext) {
        y = mul_gcm(y ^ u128::from_be_bytes(block), h);
    }
    y.to_be_bytes()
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

/// `GHASH_H(aad, ciphertext) ^ AES_K(nonce || 1)` with `H = AES_K(0)`.
fn tag(aes: &Aes, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut h = aes.encrypt_block(&[0u8; 16]);
    let mut t = ghash(&h, aad, ciphertext);
    h.zeroize();
    let mut mask = aes.encrypt_block(&counter_block(nonce, 1));
    for (a, b) in t.iter_mut().zip(mask.iter()) {
        *a ^= b;
    }
    mask.zeroize();
    t
}

/// Returns `ciphertext || 16-byte tag` under a 16- or 32-byte key.
///
/// # Panics
///
/// On any other key length.
#[must_use]
pub fn aes_gcm_seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aes = Aes::new(key);
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    ctr_xor(&aes, nonce, &mut out);
    let t = tag(&aes, nonce, aad, &out);
    out.extend_from_slice(&t);
    out
}

/// `None` on a bad tag (constant-time compare) or input shorter than a tag.
///
/// # Panics
///
/// On a key that is not 16 or 32 bytes.
#[must_use]
pub fn aes_gcm_open(key: &[u8], nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
    let ct_len = ciphertext_and_tag.len().checked_sub(TAG_LEN)?;
    let (ct, received) = ciphertext_and_tag.split_at(ct_len);
    let aes = Aes::new(key);
    if !ct_eq(&tag(&aes, nonce, aad, ct), received) {
        return None;
    }
    let mut out = ct.to_vec();
    ctr_xor(&aes, nonce, &mut out);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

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
        let sealed = aes_gcm_seal(&key, &iv, &aad, &pt);
        assert_eq!(hex(&sealed), format!("{}{}", hex(&unhex(ct)), tag));
        assert_eq!(aes_gcm_open(&key, &iv, &aad, &sealed), Some(pt));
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
        let sealed = aes_gcm_seal(&key, &iv, &aad, &pt);
        let n = sealed.len();
        for flip in [0, 17, n - TAG_LEN - 1, n - TAG_LEN, n - 1] {
            let mut bad = sealed.clone();
            bad[flip] ^= 0x04;
            assert_eq!(aes_gcm_open(&key, &iv, &aad, &bad), None, "byte {flip}");
        }
        let mut bad_aad = aad.clone();
        bad_aad[3] ^= 0x80;
        assert_eq!(aes_gcm_open(&key, &iv, &bad_aad, &sealed), None);
        assert_eq!(aes_gcm_open(&key, &iv, &aad[..19], &sealed), None);
        let mut bad_iv = iv;
        bad_iv[11] ^= 1;
        assert_eq!(aes_gcm_open(&key, &bad_iv, &aad, &sealed), None);
        assert_eq!(aes_gcm_open(&key, &iv, &aad, &sealed[..n - 1]), None);
        assert_eq!(aes_gcm_open(&key, &iv, &aad, &sealed[..TAG_LEN - 1]), None);
        assert_eq!(aes_gcm_open(&key, &iv, &aad, &sealed), Some(pt));
    }
}
