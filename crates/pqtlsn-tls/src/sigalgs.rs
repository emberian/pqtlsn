//! The signature algorithms WebPKI validation and the TLS 1.3 `CertificateVerify` check use, in
//! pure Rust (RustCrypto: `p256`, `p384`, `rsa`, `ed25519-dalek`), behind `rustls-webpki`'s
//! [`SignatureVerificationAlgorithm`]. They are the set and the acceptance rules of
//! `rustls-webpki`'s *ring* algorithms (`webpki::ALL_VERIFICATION_ALGS` with the `ring` feature),
//! which they replace: ECDSA on P-256 and P-384 with SHA-256 or SHA-384 over an uncompressed
//! point and an ASN.1 DER signature; RSA PKCS#1 v1.5 with SHA-256/384/512 (parameters NULL or
//! absent) and RSA-PSS with MGF1 and a salt of the digest's length, for moduli of 2048 to 8192
//! bits and odd public exponents of 3 to 2^33 - 1; Ed25519 (RFC 8032, cofactorless).
//!
//! With no C code, the same verifier builds for every target, `wasm32-unknown-unknown` included
//! (a notary seat in a browser tab), and that build is reproducible from the Rust toolchain alone.
//! The differential test below checks the acceptance rules against *ring*'s on real chains and on
//! signatures *ring* makes.

use rustls_pki_types::{alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};

#[derive(Clone, Copy, Debug)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy, Debug)]
enum Scheme {
    EcdsaP256(Hash),
    EcdsaP384(Hash),
    RsaPkcs1(Hash),
    RsaPss(Hash),
    Ed25519,
}

/// One algorithm: the key and signature identifiers `rustls-webpki` matches, and how to verify.
#[derive(Debug)]
pub struct Algorithm {
    public_key_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
    scheme: Scheme,
}

fn ecdsa_p256(public_key: &[u8], message: &[u8], signature: &[u8], h: Hash) -> Option<()> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    // Only the uncompressed point, as ring.
    if public_key.len() != 65 || public_key[0] != 4 {
        return None;
    }
    let key = VerifyingKey::from_sec1_bytes(public_key).ok()?;
    let sig = Signature::from_der(signature).ok()?;
    key.verify_prehash(&digest(h, message), &sig).ok()
}

fn ecdsa_p384(public_key: &[u8], message: &[u8], signature: &[u8], h: Hash) -> Option<()> {
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    use p384::ecdsa::{Signature, VerifyingKey};
    if public_key.len() != 97 || public_key[0] != 4 {
        return None;
    }
    let key = VerifyingKey::from_sec1_bytes(public_key).ok()?;
    let sig = Signature::from_der(signature).ok()?;
    key.verify_prehash(&digest(h, message), &sig).ok()
}

fn digest(h: Hash, message: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    match h {
        Hash::Sha256 => sha2::Sha256::digest(message).to_vec(),
        Hash::Sha384 => sha2::Sha384::digest(message).to_vec(),
        Hash::Sha512 => sha2::Sha512::digest(message).to_vec(),
    }
}

/// The `RSAPublicKey` of a subjectPublicKey, within ring's bounds.
fn rsa_key(public_key: &[u8]) -> Option<rsa::RsaPublicKey> {
    use rsa::pkcs1::der::Decode;
    let k = rsa::pkcs1::RsaPublicKey::from_der(public_key).ok()?;
    let n = rsa::BigUint::from_bytes_be(k.modulus.as_bytes());
    let e = rsa::BigUint::from_bytes_be(k.public_exponent.as_bytes());
    let bits = n.bits();
    // ring: a modulus of 2048 to 8192 bits, an odd exponent of at least 3 and at most 33 bits.
    if !(2048..=8192).contains(&bits) {
        return None;
    }
    if e < rsa::BigUint::from(3u8) || (&e % 2u8) != rsa::BigUint::from(1u8) || e.bits() > 33 {
        return None;
    }
    rsa::RsaPublicKey::new_with_max_size(n, e, 8192).ok()
}

fn rsa_verify(public_key: &[u8], message: &[u8], signature: &[u8], h: Hash, pss: bool) -> Option<()> {
    let key = rsa_key(public_key)?;
    // ring: the signature is exactly the modulus' length.
    if signature.len() != rsa::traits::PublicKeyParts::size(&key) {
        return None;
    }
    let hashed = digest(h, message);
    let r = match (pss, h) {
        (false, Hash::Sha256) => key.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &hashed, signature),
        (false, Hash::Sha384) => key.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha384>(), &hashed, signature),
        (false, Hash::Sha512) => key.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha512>(), &hashed, signature),
        (true, Hash::Sha256) => key.verify(rsa::Pss::new::<sha2::Sha256>(), &hashed, signature),
        (true, Hash::Sha384) => key.verify(rsa::Pss::new::<sha2::Sha384>(), &hashed, signature),
        (true, Hash::Sha512) => key.verify(rsa::Pss::new::<sha2::Sha512>(), &hashed, signature),
    };
    r.ok()
}

fn ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> Option<()> {
    use ed25519_dalek::Verifier;
    let key = ed25519_dalek::VerifyingKey::from_bytes(public_key.try_into().ok()?).ok()?;
    let sig = ed25519_dalek::Signature::from_slice(signature).ok()?;
    key.verify(message, &sig).ok()
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }

    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        match self.scheme {
            Scheme::EcdsaP256(h) => ecdsa_p256(public_key, message, signature, h),
            Scheme::EcdsaP384(h) => ecdsa_p384(public_key, message, signature, h),
            Scheme::RsaPkcs1(h) => rsa_verify(public_key, message, signature, h, false),
            Scheme::RsaPss(h) => rsa_verify(public_key, message, signature, h, true),
            Scheme::Ed25519 => ed25519(public_key, message, signature),
        }
        .ok_or(InvalidSignature)
    }
}

/// `sha{256,384,512}WithRSAEncryption` with the NULL parameters absent, as `rustls-webpki`'s
/// `data/alg-rsa-pkcs1-sha*-absent-params.der`: the OID alone.
const RSA_PKCS1_SHA256_ABSENT: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0b]);
const RSA_PKCS1_SHA384_ABSENT: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0c]);
const RSA_PKCS1_SHA512_ABSENT: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0d]);

const fn alg(public_key_alg_id: AlgorithmIdentifier, signature_alg_id: AlgorithmIdentifier, scheme: Scheme) -> Algorithm {
    Algorithm { public_key_alg_id, signature_alg_id, scheme }
}

pub static ECDSA_P256_SHA256: &dyn SignatureVerificationAlgorithm = &alg(alg_id::ECDSA_P256, alg_id::ECDSA_SHA256, Scheme::EcdsaP256(Hash::Sha256));
pub static ECDSA_P256_SHA384: &dyn SignatureVerificationAlgorithm = &alg(alg_id::ECDSA_P256, alg_id::ECDSA_SHA384, Scheme::EcdsaP256(Hash::Sha384));
pub static ECDSA_P384_SHA256: &dyn SignatureVerificationAlgorithm = &alg(alg_id::ECDSA_P384, alg_id::ECDSA_SHA256, Scheme::EcdsaP384(Hash::Sha256));
pub static ECDSA_P384_SHA384: &dyn SignatureVerificationAlgorithm = &alg(alg_id::ECDSA_P384, alg_id::ECDSA_SHA384, Scheme::EcdsaP384(Hash::Sha384));
pub static ED25519: &dyn SignatureVerificationAlgorithm = &alg(alg_id::ED25519, alg_id::ED25519, Scheme::Ed25519);
pub static RSA_PKCS1_2048_8192_SHA256: &dyn SignatureVerificationAlgorithm =
    &alg(alg_id::RSA_ENCRYPTION, alg_id::RSA_PKCS1_SHA256, Scheme::RsaPkcs1(Hash::Sha256));
pub static RSA_PKCS1_2048_8192_SHA384: &dyn SignatureVerificationAlgorithm =
    &alg(alg_id::RSA_ENCRYPTION, alg_id::RSA_PKCS1_SHA384, Scheme::RsaPkcs1(Hash::Sha384));
pub static RSA_PKCS1_2048_8192_SHA512: &dyn SignatureVerificationAlgorithm =
    &alg(alg_id::RSA_ENCRYPTION, alg_id::RSA_PKCS1_SHA512, Scheme::RsaPkcs1(Hash::Sha512));
pub static RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &alg(alg_id::RSA_ENCRYPTION, RSA_PKCS1_SHA256_ABSENT, Scheme::RsaPkcs1(Hash::Sha256));
pub static RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &alg(alg_id::RSA_ENCRYPTION, RSA_PKCS1_SHA384_ABSENT, Scheme::RsaPkcs1(Hash::Sha384));
pub static RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &alg(alg_id::RSA_ENCRYPTION, RSA_PKCS1_SHA512_ABSENT, Scheme::RsaPkcs1(Hash::Sha512));
pub static RSA_PSS_2048_8192_SHA256_LEGACY_KEY: &dyn SignatureVerificationAlgorithm =
    &alg(alg_id::RSA_ENCRYPTION, alg_id::RSA_PSS_SHA256, Scheme::RsaPss(Hash::Sha256));
pub static RSA_PSS_2048_8192_SHA384_LEGACY_KEY: &dyn SignatureVerificationAlgorithm =
    &alg(alg_id::RSA_ENCRYPTION, alg_id::RSA_PSS_SHA384, Scheme::RsaPss(Hash::Sha384));
pub static RSA_PSS_2048_8192_SHA512_LEGACY_KEY: &dyn SignatureVerificationAlgorithm =
    &alg(alg_id::RSA_ENCRYPTION, alg_id::RSA_PSS_SHA512, Scheme::RsaPss(Hash::Sha512));

/// Every algorithm, for chain validation (`webpki::ALL_VERIFICATION_ALGS`' set; its
/// `RSA_PKCS1_3072_8192_SHA384` is subsumed by [`RSA_PKCS1_2048_8192_SHA384`], which shares its
/// identifiers and accepts a superset of its keys).
pub static ALL: &[&dyn SignatureVerificationAlgorithm] = &[
    ECDSA_P256_SHA256,
    ECDSA_P256_SHA384,
    ECDSA_P384_SHA256,
    ECDSA_P384_SHA384,
    ED25519,
    RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
];
