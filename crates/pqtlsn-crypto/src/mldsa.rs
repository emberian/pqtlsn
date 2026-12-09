//! FIPS 204 ML-DSA-87 (NIST category 5, CNSA 2.0) signatures for notary attestations.
//!
//! A thin wrapper over the pure-Rust `fips204` crate that fixes the parameter set, keeps keys as
//! byte strings, zeroizes the signing key, and signs hedged (fresh randomness mixed into the
//! deterministic nonce derivation).

use crate::rng::Prg;
use fips204::ml_dsa_87 as dsa;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use zeroize::Zeroize;

/// Public key length.
pub const PK_LEN: usize = dsa::PK_LEN;
/// Private key length.
pub const SK_LEN: usize = dsa::SK_LEN;
/// Signature length.
pub const SIG_LEN: usize = dsa::SIG_LEN;

/// An ML-DSA-87 signing key. Zeroized on drop.
pub struct SigningKey {
    sk: Box<[u8; SK_LEN]>,
    pk: Box<[u8; PK_LEN]>,
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

impl SigningKey {
    /// `ML-DSA.KeyGen_internal(xi)`.
    #[must_use]
    pub fn from_seed(xi: &[u8; 32]) -> Self {
        let (pk, sk) = dsa::KG::keygen_from_seed(xi);
        Self { sk: Box::new(sk.into_bytes()), pk: Box::new(pk.into_bytes()) }
    }

    /// A fresh key from `prg`.
    #[must_use]
    pub fn generate(prg: &mut Prg) -> Self {
        let mut xi = prg.seed();
        let k = Self::from_seed(&xi);
        xi.zeroize();
        k
    }

    /// The verification key.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.pk.to_vec()
    }

    /// Sign `message` under the context string `ctx` (at most 255 bytes), hedged with 32 bytes
    /// from `prg`.
    #[must_use]
    pub fn sign(&self, message: &[u8], ctx: &[u8], prg: &mut Prg) -> Vec<u8> {
        assert!(ctx.len() <= 255, "ML-DSA context is at most 255 bytes");
        let mut sk_bytes = *self.sk;
        let sk = dsa::PrivateKey::try_from_bytes(sk_bytes).expect("a key this type generated");
        sk_bytes.zeroize();
        let mut rnd = prg.seed();
        let sig = sk.try_sign_with_seed(&rnd, message, ctx).expect("context length checked");
        rnd.zeroize();
        sig.to_vec()
    }
}

/// Verify an ML-DSA-87 signature. `false` for any malformed input.
#[must_use]
pub fn verify(public_key: &[u8], message: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; PK_LEN]>::try_from(public_key), <[u8; SIG_LEN]>::try_from(signature)) else {
        return false;
    };
    let Ok(pk) = dsa::PublicKey::try_from_bytes(pk) else {
        return false;
    };
    ctx.len() <= 255 && pk.verify(message, &sig, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject() {
        assert_eq!((PK_LEN, SK_LEN, SIG_LEN), (2592, 4896, 4627));
        let mut prg = Prg::new(&[5u8; 32], 0);
        let key = SigningKey::from_seed(&[7u8; 32]);
        let again = SigningKey::from_seed(&[7u8; 32]);
        assert_eq!(key.public_key(), again.public_key());
        let pk = key.public_key();
        let sig = key.sign(b"statement", b"pqtlsn/test", &mut prg);
        assert_eq!(sig.len(), SIG_LEN);
        assert!(verify(&pk, b"statement", b"pqtlsn/test", &sig));
        assert!(!verify(&pk, b"statemenu", b"pqtlsn/test", &sig));
        assert!(!verify(&pk, b"statement", b"pqtlsn/other", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify(&pk, b"statement", b"pqtlsn/test", &bad));
        assert!(!verify(&pk[1..], b"statement", b"pqtlsn/test", &sig));
        let other = SigningKey::generate(&mut prg);
        assert!(!verify(&other.public_key(), b"statement", b"pqtlsn/test", &sig));
        // Hedged: two signatures of the same message differ and both verify.
        let sig2 = key.sign(b"statement", b"pqtlsn/test", &mut prg);
        assert_ne!(sig, sig2);
        assert!(verify(&pk, b"statement", b"pqtlsn/test", &sig2));
    }
}
