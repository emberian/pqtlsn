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

    /// The hand-written X25519 the replaced box used (the `x25519` module keeps only its ladder).
    fn x25519_hand(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
        let mut k = *scalar;
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        let mut ub = *u;
        ub[31] &= 127;
        let ((x2, z2), _) = crate::x25519::ladder(&k, &crate::field::Fe25519::from_bytes_le(&ub));
        x2.mul(&z2.invert()).to_bytes_le()
    }

    /// The hand-written HPKE and Ed25519 maps that `hpke` and `curve25519-dalek` replaced, kept only
    /// until the differential test below has run.
    #[allow(dead_code)]
    mod hand {
        use super::x25519_hand as x25519;
        use crate::aead::{chacha20_poly1305_open, chacha20_poly1305_seal};
        use crate::field::Fe25519;
        use crate::kdf::{hkdf_expand, hkdf_extract, HashAlg};
        use crate::x25519::{ladder, x25519_base};
        use zeroize::Zeroize;

        /// The encapsulated key: the ephemeral X25519 public key.
        pub const ENC_LEN: usize = 32;
        /// The AEAD tag.
        pub const TAG_LEN: usize = 16;
        /// A box of a 32-byte pad.
        pub const SEALED_PAD_LEN: usize = ENC_LEN + 32 + TAG_LEN;

        const KEM_ID: u16 = 0x0020;
        const KDF_ID: u16 = 0x0001;
        const AEAD_ID: u16 = 0x0003;
        const MODE_BASE: u8 = 0;

        fn kem_suite() -> [u8; 5] {
            let k = KEM_ID.to_be_bytes();
            [b'K', b'E', b'M', k[0], k[1]]
        }

        fn hpke_suite() -> [u8; 10] {
            let (k, f, a) = (KEM_ID.to_be_bytes(), KDF_ID.to_be_bytes(), AEAD_ID.to_be_bytes());
            [b'H', b'P', b'K', b'E', k[0], k[1], f[0], f[1], a[0], a[1]]
        }

        /// `LabeledExtract(salt, label, ikm)` of RFC 9180 section 4.
        fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
            let mut m = Vec::with_capacity(7 + suite.len() + label.len() + ikm.len());
            m.extend_from_slice(b"HPKE-v1");
            m.extend_from_slice(suite);
            m.extend_from_slice(label);
            m.extend_from_slice(ikm);
            let out = hkdf_extract(HashAlg::Sha256, salt, &m);
            m.zeroize();
            out
        }

        /// `LabeledExpand(prk, label, info, len)` of RFC 9180 section 4.
        fn labeled_expand(suite: &[u8], prk: &[u8], label: &[u8], info: &[u8], len: usize) -> Vec<u8> {
            let mut m = Vec::with_capacity(9 + suite.len() + label.len() + info.len());
            m.extend_from_slice(&u16::try_from(len).expect("an HPKE output is short").to_be_bytes());
            m.extend_from_slice(b"HPKE-v1");
            m.extend_from_slice(suite);
            m.extend_from_slice(label);
            m.extend_from_slice(info);
            hkdf_expand(HashAlg::Sha256, prk, &m, len)
        }

        fn arr32(v: &[u8]) -> [u8; 32] {
            v.try_into().expect("32 bytes")
        }

        /// `DeriveKeyPair(ikm)` of `DHKEM(X25519, HKDF-SHA256)` (RFC 9180 section 7.1.3): the secret key
        /// and its public key.
        #[must_use]
        pub fn derive_key_pair(ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
            let suite = kem_suite();
            let mut prk = labeled_extract(&suite, b"", b"dkp_prk", ikm);
            let sk = arr32(&labeled_expand(&suite, &prk, b"sk", b"", 32));
            prk.zeroize();
            let pk = x25519_base(&sk);
            (sk, pk)
        }

        /// The DH of `sk` and `pk`, refused when it is all zero (a public key of small order: RFC 9180
        /// section 7.1.4).
        fn dh(sk: &[u8; 32], pk: &[u8; 32]) -> Option<[u8; 32]> {
            let z = x25519(sk, pk);
            (z.iter().fold(0u8, |a, b| a | b) != 0).then_some(z)
        }

        /// `ExtractAndExpand(dh, kem_context)`: the KEM's shared secret.
        fn shared_secret(z: &[u8; 32], enc: &[u8; 32], pk_r: &[u8; 32]) -> [u8; 32] {
            let suite = kem_suite();
            let mut prk = labeled_extract(&suite, b"", b"eae_prk", z);
            let mut ctx = [0u8; 64];
            ctx[..32].copy_from_slice(enc);
            ctx[32..].copy_from_slice(pk_r);
            let ss = arr32(&labeled_expand(&suite, &prk, b"shared_secret", &ctx, 32));
            prk.zeroize();
            ss
        }

        /// `KeySchedule(mode_base, shared_secret, info, "", "")`: the AEAD key and base nonce.
        fn key_schedule(ss: &[u8; 32], info: &[u8]) -> ([u8; 32], [u8; 12]) {
            let suite = hpke_suite();
            let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
            let info_hash = labeled_extract(&suite, b"", b"info_hash", info);
            let mut ctx = Vec::with_capacity(65);
            ctx.push(MODE_BASE);
            ctx.extend_from_slice(&psk_id_hash);
            ctx.extend_from_slice(&info_hash);
            let mut secret = labeled_extract(&suite, ss, b"secret", b"");
            let key = arr32(&labeled_expand(&suite, &secret, b"key", &ctx, 32));
            let nonce: [u8; 12] = labeled_expand(&suite, &secret, b"base_nonce", &ctx, 12).try_into().expect("12 bytes");
            secret.zeroize();
            (key, nonce)
        }

        /// Seal `plaintext` to the X25519 public key `pk_r` with the ephemeral key `DeriveKeyPair(ikm_e)`:
        /// `enc ‖ ciphertext ‖ tag`. `ikm_e` is 32 fresh random bytes ([`seal`] draws them); a fixed one is
        /// for test vectors only. `None` if `pk_r` has small order.
        #[must_use]
        pub fn seal_with(ikm_e: &[u8; 32], pk_r: &[u8; 32], info: &[u8], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
            let (mut sk_e, enc) = derive_key_pair(ikm_e);
            let z = dh(&sk_e, pk_r);
            sk_e.zeroize();
            let mut z = z?;
            let mut ss = shared_secret(&z, &enc, pk_r);
            z.zeroize();
            let (mut key, nonce) = key_schedule(&ss, info);
            ss.zeroize();
            let mut out = enc.to_vec();
            out.extend_from_slice(&chacha20_poly1305_seal(&key, &nonce, aad, plaintext));
            key.zeroize();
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
            let enc = arr32(enc);
            let pk_r = x25519_base(sk_r);
            let mut z = dh(sk_r, &enc)?;
            let mut ss = shared_secret(&z, &enc, &pk_r);
            z.zeroize();
            let (mut key, nonce) = key_schedule(&ss, info);
            ss.zeroize();
            let pt = chacha20_poly1305_open(&key, &nonce, aad, ct);
            key.zeroize();
            pt
        }

        /// `-121665 / 121666`, the Edwards curve's `d`.
        fn edwards_d() -> Fe25519 {
            Fe25519::from_u64(121_665).neg().mul(&Fe25519::from_u64(121_666).invert())
        }

        /// `(p - 1) / 2 = 2^254 - 10`, the exponent of Euler's criterion.
        const HALF_P_MINUS_1: [u64; 4] = [0xffff_ffff_ffff_fff6, u64::MAX, u64::MAX, 0x3fff_ffff_ffff_ffff];

        /// `l = 2^252 + 27742317777372353535851937790883648493`, little-endian: the order of the base point.
        const GROUP_ORDER: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        ];

        /// The Curve25519 (X25519) public key of the Ed25519 public key `pk`: `u = (1 + y) / (1 - y)`.
        /// `None`, as libsodium refuses it, when `pk` is not a point: `y` not below `p`, or no `x` with
        /// `-x^2 + y^2 = 1 + d x^2 y^2`; when it has small order (`[8] P` is the identity, which takes in
        /// the identity, `y = 1`, whose `u` would be infinite); or when it is not in the subgroup of prime
        /// order `l` (no Ed25519 secret key has it). The sign bit of `x` does not enter `u`.
        #[must_use]
        pub fn ed25519_public_to_x25519(pk: &[u8; 32]) -> Option<[u8; 32]> {
            let mut yb = *pk;
            yb[31] &= 0x7f;
            let y = Fe25519::from_bytes_le(&yb);
            if y.to_bytes_le() != yb {
                return None;
            }
            // x^2 = (y^2 - 1) / (d y^2 + 1); the denominator is never zero (d is not a square).
            let yy = y.square();
            let xx = yy.sub(&Fe25519::ONE).mul(&edwards_d().mul(&yy).add(&Fe25519::ONE).invert());
            let euler = xx.pow(&HALF_P_MINUS_1);
            if !(xx.is_zero() || euler == Fe25519::ONE) {
                return None;
            }
            let one_minus_y = Fe25519::ONE.sub(&y);
            if one_minus_y.is_zero() {
                return None;
            }
            let u = Fe25519::ONE.add(&y).mul(&one_minus_y.invert());
            // [8] P on the Montgomery curve: infinity exactly for the eight points of small order.
            let mut eight = [0u8; 32];
            eight[0] = 8;
            let ((_, z8), _) = ladder(&eight, &u);
            if z8.is_zero() {
                return None;
            }
            // [l] P: infinity exactly for the points of the prime-order subgroup, the only ones an Ed25519
            // secret key has (libsodium's `ge25519_is_on_main_subgroup`).
            let ((_, zl), _) = ladder(&GROUP_ORDER, &u);
            if !zl.is_zero() {
                return None;
            }
            Some(u.to_bytes_le())
        }

        /// The X25519 secret of the Ed25519 secret key whose seed (its first 32 bytes) is `seed`: the
        /// clamped first half of `SHA-512(seed)`, the scalar the Ed25519 public key is a multiple of, so
        /// that `x25519_base` of it is [`ed25519_public_to_x25519`] of that public key.
        #[must_use]
        pub fn ed25519_seed_to_x25519(seed: &[u8; 32]) -> [u8; 32] {
            let mut h = crate::sha2::sha512(seed);
            let mut k = arr32(&h[..32]);
            h.zeroize();
            k[0] &= 248;
            k[31] &= 127;
            k[31] |= 64;
            k
        }
    }

    /// The crates against the replaced box: the same bytes sealed from the same ephemeral IKM to
    /// random recipients under random `info` / `aad` / plaintexts, each side opening the other's
    /// boxes; the Ed25519 map on random bytes, random subgroup points, the same points plus each
    /// small-order point, and the small-order points themselves; the seed map.
    #[test]
    fn differential_against_the_replaced_implementation() {
        use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
        use curve25519_dalek::scalar::Scalar;
        let mut prg = crate::rng::Prg::new(&[0x48; 32], 23);
        for i in 0..300 {
            let ikm_e = prg.seed();
            let (sk_r, pk_r) = derive_key_pair(&prg.seed());
            let info = {
                let n = prg.below(40) as usize;
                prg.bytes(n)
            };
            let aad = {
                let n = prg.below(40) as usize;
                prg.bytes(n)
            };
            let pt = {
                let n = prg.below(100) as usize;
                prg.bytes(n)
            };
            let new = seal_with(&ikm_e, &pk_r, &info, &aad, &pt).unwrap();
            let old = hand::seal_with(&ikm_e, &pk_r, &info, &aad, &pt).unwrap();
            assert_eq!(new, old, "{i}");
            assert_eq!(hand::open(&sk_r, &info, &aad, &new).as_deref(), Some(&pt[..]));
            assert_eq!(open(&sk_r, &info, &aad, &old).as_deref(), Some(&pt[..]));
            let mut bad = new.clone();
            let at = prg.below(bad.len() as u64) as usize;
            bad[at] ^= 1;
            assert_eq!(open(&sk_r, &info, &aad, &bad), hand::open(&sk_r, &info, &aad, &bad));
            let seed = prg.seed();
            assert_eq!(ed25519_seed_to_x25519(&seed), hand::ed25519_seed_to_x25519(&seed));
        }
        let mut inputs: Vec<[u8; 32]> = (0..3000).map(|_| prg.bytes(32).try_into().unwrap()).collect();
        for t in EIGHT_TORSION {
            inputs.push(t.compress().to_bytes());
            for _ in 0..20 {
                let s = Scalar::from_bytes_mod_order(prg.seed());
                let p = ED25519_BASEPOINT_POINT * s;
                inputs.push(p.compress().to_bytes());
                inputs.push((p + t).compress().to_bytes());
                let mut flipped = p.compress().to_bytes();
                flipped[31] ^= 0x80;
                inputs.push(flipped);
            }
        }
        let mut accepted = 0;
        for pk in &inputs {
            let (new, old) = (ed25519_public_to_x25519(pk), hand::ed25519_public_to_x25519(pk));
            assert_eq!(new, old, "{}", hex(pk));
            accepted += usize::from(new.is_some());
        }
        assert!(accepted > 300, "the corpus reaches the accepting path ({accepted})");
    }
}
