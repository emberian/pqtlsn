//! Differential test of the pure-Rust signature algorithms (`pqtlsn_tls::sigalgs`) against
//! `rustls-webpki`'s *ring* algorithms they replace: for real WebPKI chains (captured
//! 2026-12-09 from six sites: ECDSA P-256/P-384 with SHA-256/384, RSA 2048/4096 PKCS#1) and for
//! signatures *ring* makes (ECDSA, Ed25519, RSA PKCS#1 and PSS with SHA-256/384/512), every
//! algorithm of each list gives the same verdict on every (key, message, signature), and on the
//! same with one bit of the signature, of the message or of the key flipped.

use pqtlsn_tls::sigalgs;
use ring::rand::SystemRandom;
use ring::signature::{self as rs, KeyPair};
use rustls_pki_types::SignatureVerificationAlgorithm as Alg;
use x509_parser::prelude::{FromDer, X509Certificate};

/// *ring*'s list, in `sigalgs::ALL`'s order.
fn ring_algs() -> Vec<&'static dyn Alg> {
    use webpki::ring::*;
    vec![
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
    ]
}

fn unbase64(s: &str) -> Vec<u8> {
    let v = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("base64"),
    };
    let d: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=').map(v).collect();
    let mut out = Vec::new();
    for c in d.chunks(4) {
        let n = c.iter().enumerate().fold(0u32, |a, (i, x)| a | (u32::from(*x) << (18 - 6 * i)));
        out.extend_from_slice(&n.to_be_bytes()[1..c.len()]);
    }
    out
}

fn pem_certs(text: &str) -> Vec<Vec<u8>> {
    text.split("-----BEGIN CERTIFICATE-----").skip(1).map(|b| unbase64(b.split("-----END CERTIFICATE-----").next().unwrap())).collect()
}

const SITES: &[&str] = &["www.google.com", "github.com", "en.wikipedia.org", "api.anthropic.com", "www.cloudflare.com", "www.microsoft.com"];

fn chain(site: &str) -> Vec<Vec<u8>> {
    let p = format!("{}/tests/data/chain-{site}.pem", env!("CARGO_MANIFEST_DIR"));
    pem_certs(&std::fs::read_to_string(p).unwrap())
}

/// Every pairing of the two lists agrees on `(key, msg, sig)` and on one-bit flips of each; the
/// number of algorithms that accepted the unmodified triple.
fn agree(key: &[u8], msg: &[u8], sig: &[u8], what: &str) -> usize {
    let ours = sigalgs::ALL;
    let theirs = ring_algs();
    assert_eq!(ours.len(), theirs.len());
    let mut accepted = 0;
    let flip = |v: &[u8], i: usize| {
        let mut v = v.to_vec();
        if !v.is_empty() {
            let i = i % v.len();
            v[i] ^= 1;
        }
        v
    };
    let cases: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = vec![
        (key.to_vec(), msg.to_vec(), sig.to_vec()),
        (key.to_vec(), msg.to_vec(), flip(sig, sig.len() / 2)),
        (key.to_vec(), msg.to_vec(), flip(sig, sig.len() - 1)),
        (key.to_vec(), flip(msg, 7), sig.to_vec()),
        (flip(key, key.len() - 1), msg.to_vec(), sig.to_vec()),
    ];
    for (n, (k, m, s)) in cases.iter().enumerate() {
        for (a, b) in ours.iter().zip(&theirs) {
            assert_eq!(a.signature_alg_id(), b.signature_alg_id());
            assert_eq!(a.public_key_alg_id(), b.public_key_alg_id());
            let (x, y) = (a.verify_signature(k, m, s).is_ok(), b.verify_signature(k, m, s).is_ok());
            assert_eq!(x, y, "{what}, case {n}, {:?}: ours {x}, ring {y}", b);
            if n == 0 && x {
                accepted += 1;
            }
        }
    }
    accepted
}

#[test]
fn real_chains_get_ring_verdicts() {
    let mut checked = 0;
    for site in SITES {
        let ders = chain(site);
        for w in ders.windows(2) {
            let (_, cert) = X509Certificate::from_der(&w[0]).unwrap();
            let (_, issuer) = X509Certificate::from_der(&w[1]).unwrap();
            let key = issuer.tbs_certificate.subject_pki.subject_public_key.data.to_vec();
            let accepted = agree(&key, cert.tbs_certificate.as_ref(), &cert.signature_value.data, site);
            // An RSA PKCS#1 link is accepted under the NULL-parameters and the absent-parameters
            // identifier alike (ring too); any other under exactly one.
            let rsa = issuer.tbs_certificate.subject_pki.algorithm.algorithm.to_id_string() == "1.2.840.113549.1.1.1";
            assert_eq!(accepted, if rsa { 2 } else { 1 }, "{site}: the algorithms accepting a link of its chain");
            checked += 1;
        }
    }
    assert!(checked >= 12);
}

/// The chains validate with the pure-Rust algorithms at their capture time, as with ring.
#[test]
fn real_chains_validate_at_capture_time() {
    let t: u64 =
        std::fs::read_to_string(format!("{}/tests/data/chains-captured-unix.txt", env!("CARGO_MANIFEST_DIR"))).unwrap().trim().parse().unwrap();
    for site in SITES {
        let r = pqtlsn_tls::webpki::verify_chain(site, &chain(site), t, pqtlsn_tls::webpki::P256CaPolicy::ReportOnly, &Default::default());
        assert!(r.is_ok(), "{site}: {r:?}");
        let mut bad = chain(site);
        let last = bad[0].len() - 1;
        bad[0][last] ^= 1; // the leaf's signature
        assert!(pqtlsn_tls::webpki::verify_chain(site, &bad, t, pqtlsn_tls::webpki::P256CaPolicy::ReportOnly, &Default::default()).is_err());
    }
}

#[test]
fn signatures_ring_makes_get_ring_verdicts() {
    let rng = SystemRandom::new();
    let msg = b"pqtlsn sigalgs differential test: TLS 1.3, server CertificateVerify".to_vec();
    for (alg, name) in [(&rs::ECDSA_P256_SHA256_ASN1_SIGNING, "p256"), (&rs::ECDSA_P384_SHA384_ASN1_SIGNING, "p384")] {
        let pk8 = rs::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let kp = rs::EcdsaKeyPair::from_pkcs8(alg, pk8.as_ref(), &rng).unwrap();
        for _ in 0..8 {
            let sig = kp.sign(&rng, &msg).unwrap();
            assert_eq!(agree(kp.public_key().as_ref(), &msg, sig.as_ref(), name), 1);
        }
    }
    let pk8 = rs::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = rs::Ed25519KeyPair::from_pkcs8(pk8.as_ref()).unwrap();
    assert_eq!(agree(kp.public_key().as_ref(), &msg, kp.sign(&msg).as_ref(), "ed25519"), 1);
    for key in ["rsa2048-test-key.pk8", "rsa4096-test-key.pk8"] {
        let der = std::fs::read(format!("{}/tests/data/{key}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let kp = rs::RsaKeyPair::from_pkcs8(&der).unwrap();
        let pk = kp.public_key().as_ref().to_vec();
        let encodings: [(&dyn rs::RsaEncoding, usize); 6] = [
            (&rs::RSA_PKCS1_SHA256, 2),
            (&rs::RSA_PKCS1_SHA384, 2),
            (&rs::RSA_PKCS1_SHA512, 2),
            (&rs::RSA_PSS_SHA256, 1),
            (&rs::RSA_PSS_SHA384, 1),
            (&rs::RSA_PSS_SHA512, 1),
        ];
        for (enc, accepting) in encodings {
            let mut sig = vec![0u8; kp.public().modulus_len()];
            kp.sign(enc, &rng, &msg, &mut sig).unwrap();
            // PKCS#1 v1.5: the NULL-parameters and absent-parameters identifiers both accept.
            assert_eq!(agree(&pk, &msg, &sig, key), accepting, "{key} {enc:?}");
        }
    }
}
