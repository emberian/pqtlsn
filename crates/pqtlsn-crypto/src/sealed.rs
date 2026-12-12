//! A sealed box to a Solana address: what a sealed answer's prover posts so that only the
//! request's recipient learns the pad on the released secret.
//!
//! The box is HPKE (RFC 9180, the `hpke` crate) in base mode, single shot, with `DHKEM(X25519, HKDF-SHA256)`,
//! `HKDF-SHA256` and `ChaCha20Poly1305` (suite `0x0020, 0x0001, 0x0003`): an ephemeral X25519 key,
//! a key and nonce derived by HKDF over the shared secret and both public keys
//! (`kem_context = enc ‖ pkR`) and the caller's `info`, then one AEAD seal under the caller's
//! `aad`. The box is `enc (32) ‖ ciphertext ‖ tag (16)`: [`SEALED_PAD_LEN`] bytes for a 32-byte pad.
//!
//! The recipient is an ordinary Solana (Ed25519) public key. It is sealed to by its Curve25519
//! form ([`ed25519_public_to_x25519`], the birational map `u = (1 + y) / (1 - y)` that libsodium's
//! `crypto_sign_ed25519_pk_to_curve25519` computes, here by `curve25519-dalek`), and opens with the X25519 scalar its Ed25519
//! seed gives ([`ed25519_seed_to_x25519`], libsodium's `crypto_sign_ed25519_sk_to_curve25519`).
//!
//! This is the one classical step of a sealed answer: a box recorded today is opened by whoever
//! later solves the discrete logarithm on Curve25519.

use curve25519_dalek::edwards::CompressedEdwardsY;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use zeroize::Zeroize;

/// The encapsulated key: the ephemeral X25519 public key.
pub const ENC_LEN: usize = 32;
/// The AEAD tag.
pub const TAG_LEN: usize = 16;
/// A box of a 32-byte pad.
pub const SEALED_PAD_LEN: usize = ENC_LEN + 32 + TAG_LEN;

type Kem = X25519HkdfSha256;

/// `DeriveKeyPair(ikm)` of `DHKEM(X25519, HKDF-SHA256)` (RFC 9180 section 7.1.3): the secret key
/// and its public key.
#[must_use]
pub fn derive_key_pair(ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let (sk, pk) = Kem::derive_keypair(ikm);
    (sk.to_bytes().into(), pk.to_bytes().into())
}

/// The randomness `hpke` draws for one seal: exactly the 32 bytes of the ephemeral key's `ikm`,
/// which its key generation hands to `DeriveKeyPair`.
struct EphemeralIkm<'a>(Option<&'a [u8; 32]>);

impl hpke::rand_core::TryRng for EphemeralIkm<'_> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("an HPKE seal draws only its ephemeral key's IKM")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("an HPKE seal draws only its ephemeral key's IKM")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let ikm = self.0.take().expect("an HPKE seal draws one IKM");
        dst.copy_from_slice(ikm);
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for EphemeralIkm<'_> {}

/// Seal `plaintext` to the X25519 public key `pk_r` with the ephemeral key `DeriveKeyPair(ikm_e)`:
/// `enc ‖ ciphertext ‖ tag`. `ikm_e` is 32 fresh random bytes ([`seal`] draws them); a fixed one is
/// for test vectors only. `None` if `pk_r` has small order (the DH is zero, RFC 9180 section 7.1.4).
#[must_use]
pub fn seal_with(ikm_e: &[u8; 32], pk_r: &[u8; 32], info: &[u8], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(pk_r).ok()?;
    let mut ikm = EphemeralIkm(Some(ikm_e));
    let (enc, ct) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(&OpModeS::Base, &pk, info, plaintext, aad, &mut ikm).ok()?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Some(out)
}

/// [`seal_with`] a fresh ephemeral key.
#[must_use]
pub fn seal(pk_r: &[u8; 32], info: &[u8], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let mut ikm = crate::rng::os_seed();
    let out = seal_with(&ikm, pk_r, info, aad, plaintext);
    ikm.zeroize();
    out
}

/// Open a box [`seal`] made to the public key of the X25519 secret `sk_r`, under the same `info`
/// and `aad`; `None` if it is not one (another recipient, other bytes, another `info` or `aad`).
#[must_use]
pub fn open(sk_r: &[u8; 32], info: &[u8], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < ENC_LEN + TAG_LEN {
        return None;
    }
    let (enc, ct) = sealed.split_at(ENC_LEN);
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(sk_r).ok()?;
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).ok()?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(&OpModeR::Base, &sk, &enc, info, ct, aad).ok()
}

/// The Curve25519 (X25519) public key of the Ed25519 public key `pk`: `u = (1 + y) / (1 - y)`.
/// `None`, as libsodium refuses it, when `pk` is not a point: `y` not below `p`, or no `x` with
/// `-x^2 + y^2 = 1 + d x^2 y^2`; when it has small order (`[8] P` is the identity, which takes in
/// the identity, `y = 1`, whose `u` would be infinite); or when it is not in the subgroup of prime
/// order `l` (no Ed25519 secret key has it). The sign bit of `x` does not enter `u`.
#[must_use]
pub fn ed25519_public_to_x25519(pk: &[u8; 32]) -> Option<[u8; 32]> {
    // The sign bit chooses between x and -x, which share u; clearing it keeps RFC 8032's canonical
    // decoding from refusing a set sign bit on x = 0 (y = 1 or y = -1, both of small order anyway).
    let mut y = *pk;
    y[31] &= 0x7f;
    // Canonical y, not the identity, in the prime-order subgroup (NIST SP 800-186 D.1.3.2); with
    // the identity excluded, torsion-freeness also excludes the other seven points of small order.
    let p = CompressedEdwardsY(y).decompress_nist_full()?;
    Some(p.to_montgomery().to_bytes())
}

/// The X25519 secret of the Ed25519 secret key whose seed (its first 32 bytes) is `seed`: the
/// clamped first half of `SHA-512(seed)`, the scalar the Ed25519 public key is a multiple of, so
/// that `x25519_base` of it is [`ed25519_public_to_x25519`] of that public key.
#[must_use]
pub fn ed25519_seed_to_x25519(seed: &[u8; 32]) -> [u8; 32] {
    let mut h = crate::sha2::sha512(seed);
    let mut k: [u8; 32] = h[..32].try_into().expect("32 bytes");
    h.zeroize();
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x25519::x25519_base;
    use crate::{hex, unhex};

    fn a32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    /// The RFC 7748 clamping of an X25519 scalar: `hpke` keeps secret keys clamped, the RFC's
    /// vectors print them as `DeriveKeyPair` outputs them.
    fn clamped(s: &str) -> String {
        let mut k = a32(s);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        hex(&k)
    }

    /// RFC 9180 appendix A.2.1: `DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305`, base
    /// mode: both derived key pairs and the first encryption.
    #[test]
    fn rfc9180_a2_base_vectors() {
        let info = unhex("4f6465206f6e2061204772656369616e2055726e");
        let (sk_e, pk_e) = derive_key_pair(&unhex("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b"));
        assert_eq!(hex(&sk_e), clamped("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600"));
        assert_eq!(hex(&pk_e), "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
        let (sk_r, pk_r) = derive_key_pair(&unhex("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df"));
        assert_eq!(hex(&sk_r), clamped("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb"));
        assert_eq!(hex(&pk_r), "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
        let pt = unhex("4265617574792069732074727574682c20747275746820626561757479");
        let aad = unhex("436f756e742d30");
        let boxed = seal_with(&a32("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b"), &pk_r, &info, &aad, &pt).unwrap();
        assert_eq!(hex(&boxed[..32]), hex(&pk_e), "enc");
        assert_eq!(hex(&boxed[32..]), "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28");
        assert_eq!(open(&sk_r, &info, &aad, &boxed), Some(pt));
    }

    /// libsodium `test/default/ed25519_convert.{c,exp}`: the seed's Ed25519 key pair converted, and
    /// the three public keys it refuses. The Ed25519 public key of the seed is RFC 8032 key
    /// generation's (computed with an independent implementation).
    #[test]
    fn libsodium_ed25519_convert_vectors() {
        let seed = a32("421151a459faeade3d247115f94aedae42318124095afabe4d1451a559faedee");
        let ed_pk = a32("b5076a8474a832daee4dd5b4040983b6623b5f344aca57d4d6ee4baf3f259e6e");
        assert_eq!(hex(&ed25519_public_to_x25519(&ed_pk).unwrap()), "f1814f0e8ff1043d8a44d25babff3cedcae6c22c3edaa48f857ae70de2baae50");
        assert_eq!(hex(&ed25519_seed_to_x25519(&seed)), "8052030376d47112be7f73ed7a019293dd12ad910b654455798b4667d73de166");
        assert_eq!(x25519_base(&ed25519_seed_to_x25519(&seed)), ed25519_public_to_x25519(&ed_pk).unwrap());
        for refused in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0200000000000000000000000000000000000000000000000000000000000000",
            "0500000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert_eq!(ed25519_public_to_x25519(&a32(refused)), None, "{refused}");
        }
        // The identity (y = 1), the point of order two (y = -1), and a y at or above p.
        let mut p_minus_1 = [0xffu8; 32];
        p_minus_1[0] = 0xec;
        p_minus_1[31] = 0x7f;
        let mut p = p_minus_1;
        p[0] = 0xed;
        let mut one = [0u8; 32];
        one[0] = 1;
        for refused in [one, p_minus_1, p] {
            assert_eq!(ed25519_public_to_x25519(&refused), None);
        }
        // RFC 8032 section 7.1, test 1: its key pair converts consistently too.
        let seed = a32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let ed_pk = a32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert_eq!(x25519_base(&ed25519_seed_to_x25519(&seed)), ed25519_public_to_x25519(&ed_pk).unwrap());
    }

    #[test]
    fn a_box_opens_for_its_recipient_only_and_under_its_own_info_and_aad() {
        let seed = a32("421151a459faeade3d247115f94aedae42318124095afabe4d1451a559faedee");
        let ed_pk = a32("b5076a8474a832daee4dd5b4040983b6623b5f344aca57d4d6ee4baf3f259e6e");
        let pk = ed25519_public_to_x25519(&ed_pk).unwrap();
        let pad = [0x5au8; 32];
        let boxed = seal(&pk, b"info", b"aad", &pad).unwrap();
        assert_eq!(boxed.len(), SEALED_PAD_LEN);
        let sk = ed25519_seed_to_x25519(&seed);
        assert_eq!(open(&sk, b"info", b"aad", &boxed).as_deref(), Some(&pad[..]));
        let other = ed25519_seed_to_x25519(&[7; 32]);
        assert_eq!(open(&other, b"info", b"aad", &boxed), None);
        assert_eq!(open(&sk, b"other", b"aad", &boxed), None);
        assert_eq!(open(&sk, b"info", b"other", &boxed), None);
        for i in 0..boxed.len() {
            let mut b = boxed.clone();
            b[i] ^= 1;
            assert_eq!(open(&sk, b"info", b"aad", &b), None, "byte {i}");
        }
        // A recipient of small order is refused rather than sealed to (the DH would be zero).
        assert_eq!(seal(&[0u8; 32], b"info", b"aad", &pad), None);
    }
}
