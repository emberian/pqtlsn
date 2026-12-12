//! The TLS 1.3 AEADs behind one interface: AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 (RFC 8439).

use crate::chacha20;
use crate::ct::ct_eq;
use crate::gcm;
use crate::poly1305::poly1305_padded;
use zeroize::Zeroize;

/// An AEAD algorithm with a 12-byte nonce and 16-byte tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AeadAlg {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadAlg {
    /// The key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// RFC 8439 section 2.8 MAC input: `aad || pad16 || ct || pad16 || le64(aad_len) || le64(ct_len)`.
#[must_use]
pub fn chacha20_poly1305_mac_data(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(aad.len().next_multiple_of(16) + ciphertext.len().next_multiple_of(16) + 16);
    for part in [aad, ciphertext] {
        m.extend_from_slice(part);
        m.resize(m.len().next_multiple_of(16), 0);
    }
    m.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    m.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    m
}

/// The tag over `(aad, ciphertext)` under the one-time key from keystream block 0.
fn chacha20_poly1305_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut block0 = chacha20::block(key, 0, nonce);
    let mut otk: [u8; 32] = block0[..32].try_into().unwrap();
    block0.zeroize();
    let lens = [(aad.len() as u64).to_le_bytes(), (ciphertext.len() as u64).to_le_bytes()].concat();
    let tag = poly1305_padded(&otk, &[aad, ciphertext, &lens]);
    otk.zeroize();
    tag
}

/// Returns `ciphertext || 16-byte tag`.
#[must_use]
pub fn chacha20_poly1305_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    xor_keystream_split(key, nonce, &mut out);
    let tag = chacha20_poly1305_tag(key, nonce, aad, &out);
    out.extend_from_slice(&tag);
    out
}

/// `None` on a bad tag (constant-time compare) or input shorter than a tag.
#[must_use]
pub fn chacha20_poly1305_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
    let ct_len = ciphertext_and_tag.len().checked_sub(TAG_LEN)?;
    let (ct, received) = ciphertext_and_tag.split_at(ct_len);
    if !ct_eq(&chacha20_poly1305_tag(key, nonce, aad, ct), received) {
        return None;
    }
    let mut out = ct.to_vec();
    xor_keystream_split(key, nonce, &mut out);
    Some(out)
}

/// [`chacha20_poly1305_open`] in the buffer it was received in: on a good tag `buf` becomes the
/// plaintext (no second copy of a large frame exists at any point); on a bad tag, or input
/// shorter than a tag, `false` and `buf` is left as it was.
#[must_use]
pub fn chacha20_poly1305_open_in_place(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) -> bool {
    let Some(ct_len) = buf.len().checked_sub(TAG_LEN) else { return false };
    let (ct, received) = buf.split_at(ct_len);
    if !ct_eq(&chacha20_poly1305_tag(key, nonce, aad, ct), received) {
        return false;
    }
    buf.truncate(ct_len);
    xor_keystream_split(key, nonce, buf);
    true
}

/// The RFC 8439 encryption keystream (from block 1) XORed into `data`, a large frame split over
/// worker threads: part `i` starts at its own block counter, so the bytes are exactly those of one
/// sequential pass. The engine's links carry frames of tens of megabytes (the leaky-AND blocks, the
/// garbled tables), sealed and opened on the protocol thread, at 0.66 GB/s for one core.
fn xor_keystream_split(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    const PART: usize = 1 << 20;
    let threads = crate::platform::parallelism().min(data.len() / PART).max(1);
    if threads == 1 {
        chacha20::xor_keystream(key, 1, nonce, data);
        return;
    }
    let span = data.len().div_ceil(threads).next_multiple_of(64);
    crate::platform::each(data.chunks_mut(span).enumerate(), |(i, part)| {
        chacha20::xor_keystream(key, 1u32.wrapping_add((i * span / 64) as u32), nonce, part);
    });
}

/// Returns `ciphertext || 16-byte tag` under `alg`.
///
/// # Panics
///
/// If `key` is not `alg.key_len()` bytes.
#[must_use]
pub fn seal(alg: AeadAlg, key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    Key::new(alg, key).seal(nonce, aad, plaintext)
}

/// The plaintext, or `None` on a bad tag or input shorter than a tag.
///
/// # Panics
///
/// If `key` is not `alg.key_len()` bytes.
#[must_use]
pub fn open(alg: AeadAlg, key: &[u8], nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
    Key::new(alg, key).open(nonce, aad, ciphertext_and_tag)
}

/// An AEAD key ready for many messages: AES-GCM's expanded key and `H` are made once
/// ([`gcm::AesGcm`]); ChaCha20-Poly1305 keeps its 32 bytes. Wiped on drop.
pub enum Key {
    AesGcm(Box<gcm::AesGcm>),
    ChaCha20Poly1305(zeroize::Zeroizing<[u8; 32]>),
}

impl Key {
    /// # Panics
    ///
    /// If `key` is not `alg.key_len()` bytes.
    #[must_use]
    pub fn new(alg: AeadAlg, key: &[u8]) -> Self {
        assert_eq!(key.len(), alg.key_len(), "{alg:?} key length");
        match alg {
            AeadAlg::Aes128Gcm | AeadAlg::Aes256Gcm => Self::AesGcm(Box::new(gcm::AesGcm::new(key))),
            AeadAlg::ChaCha20Poly1305 => Self::ChaCha20Poly1305(zeroize::Zeroizing::new(key.try_into().expect("32 bytes"))),
        }
    }

    #[must_use]
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        match self {
            Self::AesGcm(k) => k.seal(nonce, aad, plaintext),
            Self::ChaCha20Poly1305(k) => chacha20_poly1305_seal(k, nonce, aad, plaintext),
        }
    }

    /// The plaintext, or `None` on a bad tag or input shorter than a tag.
    #[must_use]
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::AesGcm(k) => k.open(nonce, aad, ciphertext_and_tag),
            Self::ChaCha20Poly1305(k) => chacha20_poly1305_open(k, nonce, aad, ciphertext_and_tag),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poly1305::poly1305;
    use crate::{hex, unhex};

    // RFC 8439 section 2.8.2.
    const PT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const NONCE: &str = "070000004041424344454647";
    const AAD: &str = "50515253c0c1c2c3c4c5c6c7";
    const CT: &str = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
                      3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
                      92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
                      3ff4def08e4b7a9de576d26586cec64b6116";
    const TAG: &str = "1ae10b594f09e26a7e902ecbd0600691";

    fn key() -> [u8; 32] {
        core::array::from_fn(|i| 0x80 + i as u8)
    }

    fn nonce() -> [u8; 12] {
        unhex(NONCE).try_into().unwrap()
    }

    #[test]
    fn a_split_keystream_is_the_sequential_one() {
        let (k, n) = (key(), nonce());
        for len in [(1 << 20) - 1, 3 << 20, (5 << 20) + 77] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let mut want = pt.clone();
            chacha20::xor_keystream(&k, 1, &n, &mut want);
            let mut got = pt.clone();
            xor_keystream_split(&k, &n, &mut got);
            assert_eq!(got, want, "{len}");
            let sealed = chacha20_poly1305_seal(&k, &n, b"aad", &pt);
            assert_eq!(&sealed[..len], &want[..]);
            assert_eq!(chacha20_poly1305_open(&k, &n, b"aad", &sealed).as_deref(), Some(&pt[..]));
        }
    }

    /// Opening in place gives the RFC vector's plaintext in the received buffer, and on a forged
    /// tag or a short input refuses and leaves the buffer as it was.
    #[test]
    fn opening_in_place_is_opening() {
        let aad = unhex(AAD);
        let mut buf = [unhex(CT), unhex(TAG)].concat();
        assert!(chacha20_poly1305_open_in_place(&key(), &nonce(), &aad, &mut buf));
        assert_eq!(buf, PT);
        let mut forged = [unhex(CT), unhex(TAG)].concat();
        *forged.last_mut().unwrap() ^= 1;
        let before = forged.clone();
        assert!(!chacha20_poly1305_open_in_place(&key(), &nonce(), &aad, &mut forged));
        assert_eq!(forged, before);
        let mut short = vec![0u8; TAG_LEN - 1];
        assert!(!chacha20_poly1305_open_in_place(&key(), &nonce(), &aad, &mut short));
    }

    #[test]
    fn aead_chacha20_poly1305_rfc8439_2_8_2() {
        let aad = unhex(AAD);
        let sealed = chacha20_poly1305_seal(&key(), &nonce(), &aad, PT);
        assert_eq!(hex(&sealed), format!("{}{}", hex(&unhex(CT)), TAG));
        assert_eq!(chacha20_poly1305_open(&key(), &nonce(), &aad, &sealed).as_deref(), Some(PT));
    }

    #[test]
    fn aead_poly1305_key_and_mac_data() {
        // RFC 8439 section 2.8.2: the one-time key and the MAC input.
        let block0 = chacha20::block(&key(), 0, &nonce());
        assert_eq!(hex(&block0[..32]), "7bac2b252db447af09b67a55a4e955840ae1d6731075d9eb2a9375783ed553ff");
        let (aad, ct) = (unhex(AAD), unhex(CT));
        let m = chacha20_poly1305_mac_data(&aad, &ct);
        assert_eq!(m.len(), 16 + 128 + 16);
        assert_eq!(hex(&m[..16]), "50515253c0c1c2c3c4c5c6c700000000");
        assert_eq!(m[16..16 + ct.len()], ct[..]);
        assert_eq!(hex(&m[16 + ct.len()..]), "00000000000000000000000000000c000000000000007200000000000000");
        assert_eq!(hex(&poly1305(block0[..32].try_into().unwrap(), &m)), TAG);
        // Block-aligned parts get no padding.
        assert_eq!(chacha20_poly1305_mac_data(&[1; 16], &[2; 32]).len(), 16 + 32 + 16);
        assert_eq!(chacha20_poly1305_mac_data(&[], &[]), vec![0u8; 16]);
    }

    #[test]
    fn aead_tamper() {
        let aad = unhex(AAD);
        for alg in [AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305] {
            let sealed = seal(alg, &key(), &nonce(), &aad, PT);
            let n = sealed.len();
            assert_eq!(n, PT.len() + TAG_LEN);
            assert_eq!(open(alg, &key(), &nonce(), &aad, &sealed).as_deref(), Some(PT));
            for flip in [0, 70, n - TAG_LEN - 1, n - TAG_LEN, n - 1] {
                let mut bad = sealed.clone();
                bad[flip] ^= 0x20;
                assert_eq!(open(alg, &key(), &nonce(), &aad, &bad), None, "{alg:?} byte {flip}");
            }
            let mut bad_aad = aad.clone();
            bad_aad[0] ^= 1;
            assert_eq!(open(alg, &key(), &nonce(), &bad_aad, &sealed), None);
            assert_eq!(open(alg, &key(), &nonce(), &[], &sealed), None);
            let mut bad_key = key();
            bad_key[31] ^= 0x80;
            assert_eq!(open(alg, &bad_key, &nonce(), &aad, &sealed), None);
            assert_eq!(open(alg, &key(), &nonce(), &aad, &sealed[..n - 1]), None);
            assert_eq!(open(alg, &key(), &nonce(), &aad, &sealed[..TAG_LEN - 1]), None);
        }
    }

    #[test]
    fn aead_dispatch_and_empty() {
        let aad = unhex(AAD);
        let g = seal(AeadAlg::Aes256Gcm, &key(), &nonce(), &aad, PT);
        let c = seal(AeadAlg::ChaCha20Poly1305, &key(), &nonce(), &aad, PT);
        assert_eq!(g, gcm::AesGcm::new(&key()).seal(&nonce(), &aad, PT));
        assert_eq!(c, chacha20_poly1305_seal(&key(), &nonce(), &aad, PT));
        assert_ne!(g, c);
        assert_eq!(open(AeadAlg::ChaCha20Poly1305, &key(), &nonce(), &aad, &g), None);
        for alg in [AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305] {
            let sealed = seal(alg, &key(), &nonce(), &[], &[]);
            assert_eq!(sealed.len(), TAG_LEN);
            assert_eq!(open(alg, &key(), &nonce(), &[], &sealed), Some(Vec::new()));
        }
        assert_eq!((AeadAlg::Aes128Gcm.key_len(), AeadAlg::Aes256Gcm.key_len(), NONCE_LEN, TAG_LEN), (16, 32, 12, 16));
    }
}
