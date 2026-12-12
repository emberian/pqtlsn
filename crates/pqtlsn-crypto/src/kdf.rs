//! HMAC (RFC 2104), HKDF (RFC 5869) and the TLS 1.3 `HKDF-Expand-Label` (RFC 8446 section 7.1),
//! over SHA-256 and SHA-384.

use crate::sha2::{Sha256, Sha384};
use hkdf::Hkdf;
use hmac::{KeyInit, Mac};

/// The hash of a TLS 1.3 cipher suite.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    /// Digest length in bytes.
    #[must_use]
    pub const fn out_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Compression-function block length in bytes.
    #[must_use]
    pub const fn block_len(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha384 => 128,
        }
    }

    /// Hash of the concatenation of `parts`.
    #[must_use]
    pub fn hash_parts(self, parts: &[&[u8]]) -> Vec<u8> {
        let mut t = Transcript::new(self);
        for p in parts {
            t.update(p);
        }
        t.finalize()
    }

    #[must_use]
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        self.hash_parts(&[data])
    }
}

/// A running hash for either algorithm (the TLS transcript hash).
#[derive(Clone)]
pub enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    #[must_use]
    pub fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Self::Sha256(Sha256::new()),
            HashAlg::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    /// The digest so far, leaving the transcript open.
    #[must_use]
    pub fn current(&self) -> Vec<u8> {
        self.clone().finalize()
    }

    #[must_use]
    pub fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha384(h) => h.finalize().to_vec(),
        }
    }
}

/// `HMAC(key, parts[0] || parts[1] || ...)` (RustCrypto `hmac`).
#[must_use]
pub fn hmac(alg: HashAlg, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    fn run<D: hmac::digest::block_api::EagerHash>(key: &[u8], parts: &[&[u8]]) -> Vec<u8>
    where
        hmac::Hmac<D>: KeyInit + Mac,
    {
        let mut m = <hmac::Hmac<D> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().to_vec()
    }
    match alg {
        HashAlg::Sha256 => run::<sha2::Sha256>(key, parts),
        HashAlg::Sha384 => run::<sha2::Sha384>(key, parts),
    }
}

/// `HKDF-Extract(salt, ikm)` (RustCrypto `hkdf`).
#[must_use]
pub fn hkdf_extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha256 => Hkdf::<sha2::Sha256>::extract(Some(salt), ikm).0.to_vec(),
        HashAlg::Sha384 => Hkdf::<sha2::Sha384>::extract(Some(salt), ikm).0.to_vec(),
    }
}

/// `HKDF-Expand(prk, info, len)` (RustCrypto `hkdf`). Panics when `prk` is shorter than the hash
/// (RFC 5869 section 2.3 requires at least one hash length; every PRK here is an extract output or
/// a TLS 1.3 secret) or `len` exceeds `255` hash lengths.
#[must_use]
pub fn hkdf_expand(alg: HashAlg, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    const SHORT: &str = "an HKDF PRK is at least one hash long";
    const LONG: &str = "HKDF-Expand gives at most 255 hash lengths";
    let mut out = vec![0u8; len];
    match alg {
        HashAlg::Sha256 => Hkdf::<sha2::Sha256>::from_prk(prk).expect(SHORT).expand(info, &mut out).expect(LONG),
        HashAlg::Sha384 => Hkdf::<sha2::Sha384>::from_prk(prk).expect(SHORT).expand(info, &mut out).expect(LONG),
    }
    out
}

/// The serialised `HkdfLabel { length, "tls13 " + label, context }`.
#[must_use]
pub fn hkdf_label(len: usize, label: &str, context: &[u8]) -> Vec<u8> {
    assert!(len <= usize::from(u16::MAX) && label.len() + 6 <= 255 && context.len() <= 255);
    let mut v = Vec::with_capacity(4 + 6 + label.len() + context.len());
    v.extend_from_slice(&(len as u16).to_be_bytes());
    v.push((6 + label.len()) as u8);
    v.extend_from_slice(b"tls13 ");
    v.extend_from_slice(label.as_bytes());
    v.push(context.len() as u8);
    v.extend_from_slice(context);
    v
}

/// `HKDF-Expand-Label(secret, label, context, len)`.
#[must_use]
pub fn hkdf_expand_label(alg: HashAlg, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    hkdf_expand(alg, secret, &hkdf_label(len, label, context), len)
}

/// `Derive-Secret(secret, label, messages)` given `transcript_hash = Hash(messages)`.
#[must_use]
pub fn derive_secret(alg: HashAlg, secret: &[u8], label: &str, transcript_hash: &[u8]) -> Vec<u8> {
    hkdf_expand_label(alg, secret, label, transcript_hash, alg.out_len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

    #[test]
    fn rfc4231_hmac() {
        // Test case 2.
        let (k, d) = (b"Jefe", b"what do ya want for nothing?");
        assert_eq!(hex(&hmac(HashAlg::Sha256, k, &[d])), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(
            hex(&hmac(HashAlg::Sha384, k, &[d])),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
        // Test case 6: a key longer than the block.
        let k = [0xaau8; 131];
        let d = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(hex(&hmac(HashAlg::Sha256, &k, &[d])), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
        assert_eq!(
            hex(&hmac(HashAlg::Sha384, &k, &[d])),
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
        );
    }

    #[test]
    fn rfc5869_hkdf() {
        // Test case 1.
        let ikm = [0x0bu8; 22];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(HashAlg::Sha256, &salt, &ikm);
        assert_eq!(hex(&prk), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        assert_eq!(
            hex(&hkdf_expand(HashAlg::Sha256, &prk, &info, 42)),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    /// The hand-written HMAC and HKDF this module replaced, kept only until the differential test
    /// below has run.
    mod hand {
        use super::super::{HashAlg, Transcript};
        use zeroize::Zeroize;

        /// `HMAC(key, parts[0] || parts[1] || ...)`.
        #[must_use]
        pub fn hmac(alg: HashAlg, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let bl = alg.block_len();
            let mut k = vec![0u8; bl];
            if key.len() > bl {
                let d = alg.hash(key);
                k[..d.len()].copy_from_slice(&d);
            } else {
                k[..key.len()].copy_from_slice(key);
            }
            let mut ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
            let mut opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
            let mut inner = Transcript::new(alg);
            inner.update(&ipad);
            for p in parts {
                inner.update(p);
            }
            let mut ih = inner.finalize();
            let out = alg.hash_parts(&[&opad, &ih]);
            k.zeroize();
            ipad.zeroize();
            opad.zeroize();
            ih.zeroize();
            out
        }

        /// `HKDF-Extract(salt, ikm)`.
        #[must_use]
        pub fn hkdf_extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
            hmac(alg, salt, &[ikm])
        }

        /// `HKDF-Expand(prk, info, len)`.
        #[must_use]
        pub fn hkdf_expand(alg: HashAlg, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
            assert!(len <= 255 * alg.out_len());
            let mut out = Vec::with_capacity(len);
            let mut t: Vec<u8> = Vec::new();
            let mut counter = 1u8;
            while out.len() < len {
                t = hmac(alg, prk, &[&t, info, &[counter]]);
                let n = (len - out.len()).min(t.len());
                out.extend_from_slice(&t[..n]);
                counter = counter.wrapping_add(1);
            }
            t.zeroize();
            out
        }
    }

    /// The crates against the hand-written HMAC / HKDF they replaced: keys of every length around
    /// both block sizes, random messages split into random parts, extract with empty and random
    /// salts, expand to every length up to 3 hash outputs.
    #[test]
    fn differential_against_the_replaced_implementation() {
        let mut prg = crate::rng::Prg::new(&[0x6b; 32], 9);
        for alg in [HashAlg::Sha256, HashAlg::Sha384] {
            for klen in 0..=200usize {
                let key = prg.bytes(klen);
                let msg = {
                    let n = prg.below(300) as usize;
                    prg.bytes(n)
                };
                let cut = prg.below(msg.len() as u64 + 1) as usize;
                let parts: [&[u8]; 3] = [&msg[..cut], b"", &msg[cut..]];
                assert_eq!(hmac(alg, &key, &parts), hand::hmac(alg, &key, &parts), "{alg:?} {klen}");
                assert_eq!(hkdf_extract(alg, &key, &msg), hand::hkdf_extract(alg, &key, &msg));
            }
            let prk = hkdf_extract(alg, b"", &prg.bytes(32));
            for len in 0..=3 * alg.out_len() {
                let info = {
                    let n = prg.below(80) as usize;
                    prg.bytes(n)
                };
                assert_eq!(hkdf_expand(alg, &prk, &info, len), hand::hkdf_expand(alg, &prk, &info, len), "{alg:?} {len}");
            }
        }
    }
}
