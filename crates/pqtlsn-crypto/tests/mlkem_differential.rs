//! `mlkem` against RustCrypto `ml-kem` (an independent FIPS 203 implementation): the same seeds give
//! the same encapsulation key and expanded decapsulation key, the same message gives the same
//! ciphertext and shared secret, and decapsulation agrees on valid ciphertexts and on altered ones
//! (implicit rejection), for ML-KEM-768 and ML-KEM-1024. Our module stays (the MPC needs its share
//! helpers, K-PKE and FO-less decapsulation, which `ml-kem` does not expose); this keeps its standard
//! path tied to a second implementation.

use ml_kem::{Decapsulate, DecapsulationKey1024, DecapsulationKey768, KeyExport, Seed, B32};
use pqtlsn_crypto::mlkem::{encapsulate_deterministic, DecapsKey, Params, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::rng::Prg;

/// What the test reads off the crate for one seed: `ek`, expanded `dk`, `(ct, ss)` for `m`, and a
/// decapsulation function.
struct Crate {
    ek: Vec<u8>,
    dk: Vec<u8>,
    enc: (Vec<u8>, [u8; 32]),
    decaps: Box<dyn Fn(&[u8]) -> [u8; 32]>,
}

#[allow(deprecated)]
fn crate_side(params: &Params, d: &[u8; 32], z: &[u8; 32], m: &[u8; 32]) -> Crate {
    use ml_kem::ExpandedKeyEncoding;
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(d);
    seed[32..].copy_from_slice(z);
    let seed = Seed::from(seed);
    let m = B32::from(*m);
    macro_rules! side {
        ($dk:ty) => {{
            let dk = <$dk>::from_seed(seed);
            let ek = dk.encapsulation_key().clone();
            let (ct, ss) = ek.encapsulate_deterministic(&m);
            Crate {
                ek: ek.to_bytes().to_vec(),
                dk: dk.to_expanded_bytes().to_vec(),
                enc: (ct.to_vec(), ss.into()),
                decaps: Box::new(move |c: &[u8]| dk.decapsulate_slice(c).expect("ciphertext length").into()),
            }
        }};
    }
    match params.k {
        3 => side!(DecapsulationKey768),
        4 => side!(DecapsulationKey1024),
        k => panic!("k = {k}"),
    }
}

#[test]
fn agrees_with_rustcrypto_ml_kem() {
    let mut prg = Prg::new(&[0x4b; 32], 37);
    for params in [&ML_KEM_768, &ML_KEM_1024] {
        for i in 0..150 {
            let (d, z, m) = (prg.seed(), prg.seed(), prg.seed());
            let ours = DecapsKey::from_seed(params, &d, &z);
            let theirs = crate_side(params, &d, &z, &m);
            assert_eq!(ours.encapsulation_key(), &theirs.ek[..], "{} {i} ek", params.name);
            assert_eq!(ours.as_bytes(), &theirs.dk[..], "{} {i} dk", params.name);
            let (ct, ss) = encapsulate_deterministic(params, ours.encapsulation_key(), &m).unwrap();
            assert_eq!((ct.clone(), ss), theirs.enc, "{} {i} encaps", params.name);
            assert_eq!(ours.decapsulate(&ct).unwrap(), (theirs.decaps)(&ct));
            // An altered ciphertext: both reject implicitly to the same J(z || c).
            let mut bad = ct.clone();
            let at = prg.below(bad.len() as u64) as usize;
            bad[at] ^= 1 << prg.below(8);
            let rejected = ours.decapsulate(&bad).unwrap();
            assert_ne!(rejected, ss);
            assert_eq!(rejected, (theirs.decaps)(&bad), "{} {i} implicit rejection", params.name);
        }
    }
}
