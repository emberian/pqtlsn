//! FIPS 203 ML-KEM-768 and ML-KEM-1024 against the NIST ACVP vectors in `kat/mlkem.kat.txt`
//! (key generation, encapsulation, decapsulation including implicit rejection, and the key
//! checks), plus the full-length FO comparison: a flipped bit in every ciphertext byte must give
//! the implicit-rejection key.

use pqtlsn_crypto::keccak::{sha3_256, shake256_parts};
use pqtlsn_crypto::mlkem::{self, DecapsKey, MlKemError, Params, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::{hex, unhex};

const KAT: &str = include_str!("kat/mlkem.kat.txt");

fn lines(kind: &str, set: &str) -> Vec<Vec<&'static str>> {
    let v: Vec<Vec<&str>> = KAT
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| f[0] == kind && f[1] == set)
        .collect();
    assert!(!v.is_empty(), "no {kind} vectors for ML-KEM-{set}");
    v
}

fn arr32(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

fn sets() -> [(&'static str, Params); 2] {
    [("768", ML_KEM_768), ("1024", ML_KEM_1024)]
}

#[test]
fn sizes() {
    assert_eq!((ML_KEM_768.ek_len(), ML_KEM_768.dk_len(), ML_KEM_768.ct_len()), (1184, 2400, 1088));
    assert_eq!((ML_KEM_1024.ek_len(), ML_KEM_1024.dk_len(), ML_KEM_1024.ct_len()), (1568, 3168, 1568));
}

#[test]
fn acvp_keygen() {
    for (set, p) in sets() {
        let v = lines("keygen", set);
        assert_eq!(v.len(), 25);
        for f in v {
            let (d, z) = (arr32(f[3]), arr32(f[4]));
            let dk = DecapsKey::from_seed(&p, &d, &z);
            assert_eq!(hex(&sha3_256(dk.encapsulation_key())), f[5], "ek, set {set} tcId {}", f[2]);
            assert_eq!(hex(&sha3_256(dk.as_bytes())), f[6], "dk, set {set} tcId {}", f[2]);
            let back = DecapsKey::from_bytes(&p, dk.as_bytes()).unwrap();
            assert_eq!(back.encapsulation_key(), dk.encapsulation_key());
        }
    }
}

#[test]
fn acvp_encapsulation() {
    for (set, p) in sets() {
        for f in lines("encap", set) {
            let (ct, k) = mlkem::encapsulate_deterministic(&p, &unhex(f[3]), &arr32(f[4])).unwrap();
            assert_eq!(hex(&sha3_256(&ct)), f[5], "c, set {set} tcId {}", f[2]);
            assert_eq!(hex(&k), f[6], "k, set {set} tcId {}", f[2]);
        }
    }
}

#[test]
fn acvp_decapsulation_including_implicit_rejection() {
    for (set, p) in sets() {
        let (mut valid, mut rejected) = (0, 0);
        for f in lines("decap", set) {
            let dk_bytes = unhex(f[4]);
            let ct = unhex(f[5]);
            let dk = DecapsKey::from_bytes(&p, &dk_bytes).expect("ACVP dk is well formed");
            let k = dk.decapsulate(&ct).unwrap();
            assert_eq!(hex(&k), f[6], "set {set} tcId {}", f[2]);
            if f[3] == "0" {
                let mut j = [0u8; 32];
                shake256_parts(&[&dk_bytes[p.dk_len() - 32..], &ct], &mut j);
                assert_eq!(k, j, "implicit rejection, tcId {}", f[2]);
                rejected += 1;
            } else {
                valid += 1;
            }
        }
        assert!(valid > 0 && rejected > 0, "set {set}: {valid} valid, {rejected} rejected");
    }
}

#[test]
fn acvp_key_checks() {
    for (set, p) in sets() {
        let (mut pass, mut fail) = (0, 0);
        for f in lines("dkcheck", set) {
            let r = DecapsKey::from_bytes(&p, &unhex(f[4]));
            assert_eq!(r.is_ok(), f[3] == "1", "dkcheck set {set} tcId {}", f[2]);
            if r.is_ok() {
                pass += 1
            } else {
                fail += 1
            }
        }
        for f in lines("ekcheck", set) {
            let r = mlkem::validate_ek(&p, &unhex(f[4]));
            assert_eq!(r.is_ok(), f[3] == "1", "ekcheck set {set} tcId {}", f[2]);
            if r.is_ok() {
                pass += 1
            } else {
                fail += 1
            }
        }
        assert!(pass > 0 && fail > 0);
    }
}

#[test]
fn every_ciphertext_byte_is_compared() {
    for (_, p) in sets() {
        let mut prg = Prg::new(&[9u8; 32], p.k as u64);
        let dk = DecapsKey::generate(&p, &mut prg);
        let (ct, k) = mlkem::encapsulate(&p, dk.encapsulation_key(), &mut prg).unwrap();
        assert_eq!(dk.decapsulate(&ct).unwrap(), k);
        let z = &dk.as_bytes()[p.dk_len() - 32..];
        for pos in 0..ct.len() {
            let mut bad = ct.clone();
            bad[pos] ^= 1 << (pos % 8);
            let mut j = [0u8; 32];
            shake256_parts(&[z, &bad], &mut j);
            assert_eq!(dk.decapsulate(&bad).unwrap(), j, "{} byte {pos}", p.name);
        }
        assert_eq!(dk.decapsulate(&ct[1..]), Err(MlKemError::Length));
        assert_eq!(mlkem::encapsulate(&p, &ct[..7], &mut prg).unwrap_err(), MlKemError::Length);
    }
}
