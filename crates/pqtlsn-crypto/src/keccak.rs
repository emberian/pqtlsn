//! SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202), Keccak-256 with the original `0x01`
//! padding (the submission's, which Ethereum also uses: the hash of the notary's statement and record
//! commitments), and the `Keccak-f[1600]` permutation, from RustCrypto `sha3`, `shake` and `keccak`
//! (ARMv8 SHA3 / AVX2 where the CPU has them).

use sha3::Digest;
use shake::{ExtendableOutput, Update, XofReader};

/// The `Keccak-f[1600]` permutation on 25 lanes indexed `x + 5 y` (the reference the Keccak circuit
/// artifact is checked against).
pub fn keccak_f1600(a: &mut [u64; 25]) {
    struct F1600<'a>(&'a mut [u64; 25]);
    impl keccak::BackendClosure for F1600<'_> {
        fn call_once<B: keccak::Backend>(self) {
            B::get_f1600()(self.0);
        }
    }
    keccak::Keccak::new().with_backend(F1600(a));
}

/// SHA-3 and SHAKE rates and suffixes.
pub const SHA3_256_RATE: usize = 136;
pub const SHA3_512_RATE: usize = 72;
pub const SHAKE128_RATE: usize = 168;
pub const SHAKE256_RATE: usize = 136;
pub const SHA3_SUFFIX: u8 = 0x06;
pub const SHAKE_SUFFIX: u8 = 0x1f;
/// Padding suffix of the original Keccak submission (`0x01`).
pub const KECCAK_SUFFIX: u8 = 0x01;

#[derive(Clone)]
enum Absorbing {
    Sha3_256(sha3::Sha3_256),
    Sha3_512(sha3::Sha3_512),
    Keccak256(sha3::Keccak256),
    Shake128(shake::Shake128),
    Shake256(shake::Shake256),
}

#[derive(Clone)]
enum Squeezing {
    /// A fixed-output hash's digest and how much of it has been read.
    Digest([u8; 64], usize, usize),
    Shake128(shake::Shake128Reader),
    Shake256(shake::Shake256Reader),
}

#[derive(Clone)]
enum Phase {
    Absorbing(Absorbing),
    Squeezing(Squeezing),
}

/// A Keccak sponge named by its byte rate and domain-separation suffix: SHA3-256 `(136, 0x06)`,
/// SHA3-512 `(72, 0x06)`, Keccak-256 `(136, 0x01)`, SHAKE128 `(168, 0x1f)`, SHAKE256 `(136, 0x1f)`.
/// Absorb, then squeeze: a SHAKE without bound, a fixed-output hash at most its digest length.
#[derive(Clone)]
pub struct Sponge(Phase);

impl Sponge {
    /// Panics for a `(rate, suffix)` that is none of the five functions above.
    #[must_use]
    pub fn new(rate: usize, suffix: u8) -> Self {
        Self(Phase::Absorbing(match (rate, suffix) {
            (SHA3_256_RATE, SHA3_SUFFIX) => Absorbing::Sha3_256(sha3::Sha3_256::new()),
            (SHA3_512_RATE, SHA3_SUFFIX) => Absorbing::Sha3_512(sha3::Sha3_512::new()),
            (SHA3_256_RATE, KECCAK_SUFFIX) => Absorbing::Keccak256(sha3::Keccak256::new()),
            (SHAKE128_RATE, SHAKE_SUFFIX) => Absorbing::Shake128(shake::Shake128::default()),
            (SHAKE256_RATE, SHAKE_SUFFIX) => Absorbing::Shake256(shake::Shake256::default()),
            _ => panic!("no Keccak function with rate {rate} and suffix {suffix:#04x}"),
        }))
    }

    pub fn absorb(&mut self, data: &[u8]) {
        let Phase::Absorbing(a) = &mut self.0 else { panic!("absorb after squeeze") };
        match a {
            Absorbing::Sha3_256(h) => Digest::update(h, data),
            Absorbing::Sha3_512(h) => Digest::update(h, data),
            Absorbing::Keccak256(h) => Digest::update(h, data),
            Absorbing::Shake128(h) => Update::update(h, data),
            Absorbing::Shake256(h) => Update::update(h, data),
        }
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if let Phase::Absorbing(a) = &self.0 {
            let fixed = |d: &[u8]| {
                let mut buf = [0u8; 64];
                buf[..d.len()].copy_from_slice(d);
                Squeezing::Digest(buf, d.len(), 0)
            };
            self.0 = Phase::Squeezing(match a.clone() {
                Absorbing::Sha3_256(h) => fixed(&h.finalize()),
                Absorbing::Sha3_512(h) => fixed(&h.finalize()),
                Absorbing::Keccak256(h) => fixed(&h.finalize()),
                Absorbing::Shake128(h) => Squeezing::Shake128(h.finalize_xof()),
                Absorbing::Shake256(h) => Squeezing::Shake256(h.finalize_xof()),
            });
        }
        let Phase::Squeezing(s) = &mut self.0 else { unreachable!() };
        match s {
            Squeezing::Digest(buf, len, pos) => {
                assert!(out.len() <= *len - *pos, "squeezing past a fixed-output hash's digest");
                out.copy_from_slice(&buf[*pos..*pos + out.len()]);
                *pos += out.len();
            }
            Squeezing::Shake128(r) => r.read(out),
            Squeezing::Shake256(r) => r.read(out),
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        if let Phase::Squeezing(Squeezing::Digest(buf, _, _)) = &mut self.0 {
            zeroize::Zeroize::zeroize(buf);
        }
    }
}

#[must_use]
pub fn shake128() -> Sponge {
    Sponge::new(SHAKE128_RATE, SHAKE_SUFFIX)
}

#[must_use]
pub fn shake256() -> Sponge {
    Sponge::new(SHAKE256_RATE, SHAKE_SUFFIX)
}

fn digest_parts<D: Digest>(parts: &[&[u8]]) -> sha3::digest::Output<D> {
    let mut h = D::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// SHA3-256 of the concatenation of `parts`.
#[must_use]
pub fn sha3_256_parts(parts: &[&[u8]]) -> [u8; 32] {
    digest_parts::<sha3::Sha3_256>(parts).into()
}

#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    sha3::Sha3_256::digest(data).into()
}

/// Keccak-256 of the concatenation of `parts`: rate 136, suffix `0x01`. Not SHA3-256 (suffix
/// `0x06`): the hash the statement's commitments use.
#[must_use]
pub fn keccak256_parts(parts: &[&[u8]]) -> [u8; 32] {
    digest_parts::<sha3::Keccak256>(parts).into()
}

/// [`keccak256_parts`] behind `pqtlsn_wire`'s hash trait (the statement's and records' bytes).
#[derive(Clone, Copy, Debug, Default)]
pub struct Keccak256;

impl pqtlsn_wire::Keccak for Keccak256 {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        keccak256_parts(parts)
    }
}

/// SHA3-512 of the concatenation of `parts`.
#[must_use]
pub fn sha3_512_parts(parts: &[&[u8]]) -> [u8; 64] {
    digest_parts::<sha3::Sha3_512>(parts).into()
}

#[must_use]
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    sha3::Sha3_512::digest(data).into()
}

/// SHAKE256 of the concatenation of `parts` into `out`.
pub fn shake256_parts(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = shake::Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn fips202_known_answers() {
        assert_eq!(hex(&sha3_256(b"")), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(hex(&sha3_256(b"abc")), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        assert_eq!(
            hex(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        let mut out = [0u8; 32];
        shake256_parts(&[b""], &mut out);
        assert_eq!(hex(&out), "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
        let mut s = shake128();
        s.absorb(b"");
        s.squeeze(&mut out);
        assert_eq!(hex(&out), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    }

    #[test]
    fn keccak256_is_the_legacy_padded_hash() {
        // Keccak-256 with the original padding (Ethereum's too); SHA3-256 of the same input differs.
        assert_eq!(hex(&keccak256_parts(&[b""])), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
        assert_eq!(hex(&keccak256_parts(&[b"a", b"bc"])), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
        assert_ne!(keccak256_parts(&[b"abc"]), sha3_256(b"abc"));
    }

    #[test]
    fn absorb_and_squeeze_are_chunking_independent() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut a = shake128();
        a.absorb(&data);
        let mut whole = [0u8; 500];
        a.squeeze(&mut whole);
        let mut b = shake128();
        for c in data.chunks(13) {
            b.absorb(c);
        }
        let mut parts = [0u8; 500];
        for c in parts.chunks_mut(37) {
            b.squeeze(c);
        }
        assert_eq!(whole, parts);
    }
}
