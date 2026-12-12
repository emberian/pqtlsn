//! AES-GCM record encryption inside the computation: `TLS_AES_128_GCM_SHA256` and
//! `TLS_AES_256_GCM_SHA384`.
//!
//! Every gate comes from a Lean-emitted circuit with a theorem about what its rows compute:
//!
//! * the key schedule, [`Artifact::Aes128Expand`] / [`Artifact::Aes256Expand`]
//!   (`PqTlsn.Circuit.Aes.expand_circuit_eval`, FIPS 197 Algorithm 2);
//! * one block, [`Artifact::Aes128Cipher`] / [`Artifact::Aes256Cipher`]
//!   (`PqTlsn.Circuit.Aes.cipher_circuit_eval`, FIPS 197 Algorithm 1, the 32-AND S-box of Boyar
//!   and Peralta, ePrint 2009/191);
//! * the tag from `H`, `E_K(J0)` and the GHASH blocks, [`Program::gcm_tag`]
//!   (`gcm_tag_k{K}_g{G}`, theorem `PqTlsn.Circuit.GcmCheck.gcm_tag_eval` with
//!   `gcm_tag_is_sp800_38d`: SP 800-38D's tag when its slots hold `GHASH`'s blocks reversed),
//!   whose products in `GF(2^128)` are [`Artifact::Gf128Mul`]
//!   (`PqTlsn.Circuit.Gf128.gf128_circuit_eval`, NIST SP 800-38D §6.3).
//!
//! What is composed here, in Rust, and checked by the tests below against NIST SP 800-38D test
//! vectors and against `pqtlsn_crypto` rather than proved: the counter blocks of
//! [`request_stage`] and the XOR of the keystream with the plaintext.
//!
//! # One record in two stages
//!
//! [`request_stage`]: the key schedule once, `H = E_K(0^128)`, `E_K(J0)`, and the keystream
//! `E_K(inc32^i(J0))` for `i = 1, 2, ..` XORed with the plaintext; the ciphertext is opened to every
//! party, `H` and `E_K(J0)` stay secret as kept wires. [`tag_stage`]: the GHASH input blocks (the
//! record header as AAD, the ciphertext, the lengths) are public by then, so each product of a
//! public block with a secret power of `H` is linear and the replay folds it to XORs; only the odd
//! powers of `H` and the Horner steps cost AND gates (Paterson and Stockmeyer, [`tag_class`]).
//!
//! Nothing here uses a passively secure multiplication: unlike the ChaCha20-Poly1305 path, whose
//! Poly1305 runs on Gilboa-multiplied additive shares of the powers of `r` and is trusted only
//! after the commitments and check of [`crate::reqtag`], every wire is
//! MAC-authenticated in the authenticated engine and covered by the QuickSilver proof in the
//! asymmetric one.
//!
//! # Nonce and counter (RFC 8446 §5.3, NIST SP 800-38D §7.1)
//!
//! The per-record nonce is `client_write_iv XOR (0^32 || seq as 64-bit big-endian)`, 96 bits, so
//! `J0 = nonce || 0^31 || 1` and the data blocks use counters `2, 3, ..` in the low 32 bits
//! (`inc32`). A record carries at most `2^14 + 256` bytes, so the counter never wraps. The
//! sequence number is public; the IV is a kept secret, and the counter blocks are XOR forms of it.

use crate::circuit::{const_bytes, Bit, Builder};
use crate::gadgets::Bits;
use crate::garble::{Handle, Output, Stage};
use crate::session::{request_plaintext, stage_id, Config};
use crate::xorand::{Artifact, Program};
use pqtlsn_crypto::tls13::CipherSuite;
use pqtlsn_tls::request::ByteClass;

/// The AES key length in bits for an AES suite.
#[must_use]
pub fn key_bits(suite: CipherSuite) -> Option<usize> {
    match suite {
        CipherSuite::Aes128GcmSha256 => Some(128),
        CipherSuite::Aes256GcmSha384 => Some(256),
        CipherSuite::ChaCha20Poly1305Sha256 => None,
    }
}

fn artifacts(key_bits: usize) -> (Artifact, Artifact) {
    match key_bits {
        128 => (Artifact::Aes128Expand, Artifact::Aes128Cipher),
        256 => (Artifact::Aes256Expand, Artifact::Aes256Cipher),
        _ => panic!("AES keys are 128 or 256 bits"),
    }
}

/// FIPS 197 `KeyExpansion` of a 128- or 256-bit key (bits least significant first within each
/// byte): the round keys in the order [`aes_block`] takes them.
pub fn aes_key_schedule(b: &mut Builder, key: &[Bit]) -> Bits {
    artifacts(key.len()).0.circuit().instantiate(b, key)
}

/// FIPS 197 `Cipher` of one block under the round keys from [`aes_key_schedule`].
pub fn aes_block(b: &mut Builder, round_keys: &[Bit], block: &[Bit]) -> Bits {
    assert_eq!(block.len(), 128);
    let key_bits = match round_keys.len() {
        1408 => 128,
        1920 => 256,
        n => panic!("{n} round-key bits"),
    };
    let mut x = round_keys.to_vec();
    x.extend_from_slice(block);
    artifacts(key_bits).1.circuit().instantiate(b, &x)
}

/// The tag program for a record of `m` GHASH blocks: of the emitted `(K, G)`, the `K` that spends
/// the fewest secret products in `GF(2^128)` (`floor((K - 1) / 2)` odd powers and
/// `ceil(m / K) - 1` Horner steps, [`crate::respcheck::gcm_products`]; 8 on a tie), then the
/// smallest `G` with `K G >= m`: `(K, G, program)`. `None` past 1,056 blocks (no TLS 1.3 record).
#[must_use]
pub fn tag_class(m: usize) -> Option<(usize, usize, Program)> {
    let k = crate::respcheck::gcm_powers(&[m]).ok()?;
    let (g, _) = crate::respcheck::gcm_class(k, m).ok()?;
    Some((k, g, Program::gcm_tag(k, g)?))
}

/// `nonce || be32(counter)` with a secret nonce and a public counter.
fn counter_block(nonce: &[Bit], counter: u32) -> Bits {
    let mut x = nonce.to_vec();
    x.extend(const_bytes(&counter.to_be_bytes()));
    x
}

/// One AES-GCM record body: the ciphertext of `inner` (the TLS inner plaintext) opened to every
/// party, and kept `H || E_K(J0)` for [`tag_stage`]. `key_iv` are the kept client write key
/// (128 or 256 bits) and IV (96 bits); bytes flagged private in `classes` are the prover's inputs.
#[must_use]
pub fn request_stage(cfg: &Config, key_iv: &[Handle], seq: u64, inner: &[u8], classes: &[ByteClass]) -> Stage {
    let n = cfg.computing();
    let key_len = key_bits(cfg.suite).expect("an AES suite");
    assert_eq!(key_iv.len(), key_len + 96);
    let mut b = Builder::new();
    let key = b.carried(key_len);
    let iv = b.carried(96);
    let mut seq_pad = [0u8; 12];
    seq_pad[4..].copy_from_slice(&seq.to_be_bytes());
    let nonce = b.xor_many(&iv, &const_bytes(&seq_pad));
    let rk = aes_key_schedule(&mut b, &key);
    let h = aes_block(&mut b, &rk, &const_bytes(&[0u8; 16]));
    let ej0 = aes_block(&mut b, &rk, &counter_block(&nonce, 1));
    let mut ks = Vec::with_capacity(8 * inner.len().next_multiple_of(16));
    for i in 0..inner.len().div_ceil(16) {
        let counter = 2 + u32::try_from(i).expect("a record has fewer than 2^32 blocks");
        ks.extend(aes_block(&mut b, &rk, &counter_block(&nonce, counter)));
    }
    let (pt, valid) = request_plaintext(&mut b, inner, classes);
    let ct = b.xor_many(&ks[..pt.len()], &pt);
    let public: Vec<u8> = inner.iter().zip(classes).map(|(v, c)| if c.is_private() { 0 } else { *v }).collect();
    let flags: Vec<u8> = classes.iter().map(|c| c.code()).collect();
    let mut outputs = vec![Output { bits: ct, to: (0..n).collect() }];
    if let Some(v) = valid {
        outputs.push(Output { bits: vec![v], to: (0..n).collect() });
    }
    let mut keep = h;
    keep.extend(ej0);
    Stage {
        id: stage_id("request-aes-gcm", &[&cfg.suite.id().to_be_bytes(), &[n as u8], &seq.to_be_bytes(), &public, &flags]),
        circuit: b.finish(),
        carried: key_iv.to_vec(),
        outputs,
        keep,
    }
}

/// The tag `GHASH_H(aad, ciphertext) xor E_K(J0)` (SP 800-38D Algorithm 4, steps 5-6) from the
/// kept `H || E_K(J0)` of [`request_stage`] (byte order), opened to every party: the emitted
/// `gcm_tag_k{K}_g{G}` of [`tag_class`] on them and the GHASH blocks reversed in its slots.
#[must_use]
pub fn tag_stage(cfg: &Config, kept: &[Handle], seq: u64, aad: &[u8], ciphertext: &[u8]) -> Stage {
    let n = cfg.computing();
    assert_eq!(kept.len(), 256);
    let blocks = pqtlsn_crypto::gcm::ghash_blocks(aad, ciphertext);
    let (k, g, program) = tag_class(blocks.len()).expect("a TLS 1.3 record has at most 1,041 GHASH blocks");
    let mut b = Builder::new();
    let mut x = b.carried(256);
    for blk in blocks.iter().rev() {
        x.extend(const_bytes(blk));
    }
    x.resize(256 + 128 * k * g, Bit::ZERO);
    let tag = program.prog().instantiate(&mut b, &x);
    Stage {
        id: stage_id("tag-aes-gcm", &[&cfg.suite.id().to_be_bytes(), &[n as u8], &seq.to_be_bytes(), aad, ciphertext]),
        circuit: b.finish(),
        carried: kept.to_vec(),
        outputs: vec![Output { bits: tag, to: (0..n).collect() }],
        keep: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, bytes_to_bits, Circuit};
    use pqtlsn_crypto::{hex, unhex};

    /// Build with one party's secret input bytes and evaluate in the clear.
    fn run(secret: &[u8], f: impl FnOnce(&mut Builder, &[Bit]) -> Bits) -> (Vec<u8>, Circuit) {
        let mut b = Builder::new();
        let inp = b.inputs(0, 8 * secret.len());
        let out = f(&mut b, &inp);
        let c = b.finish();
        let w = c.eval(&bytes_to_bits(secret));
        let bits: Vec<bool> = out.iter().map(|o| Circuit::read(&w, *o)).collect();
        (bits_to_bytes(&bits), c)
    }

    /// AES through the two circuits: FIPS 197 Appendix B and the 2001 edition's C.1 and C.3.
    #[test]
    fn aes_circuits_match_fips_197() {
        for (key, pt, ct) in [
            ("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32"),
            ("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "00112233445566778899aabbccddeeff",
                "8ea2b7ca516745bfeafc49904b496089",
            ),
        ] {
            let mut secret = unhex(key);
            secret.extend(unhex(pt));
            let kl = 8 * unhex(key).len();
            let (out, c) = run(&secret, |b, x| {
                let rk = aes_key_schedule(b, &x[..kl]);
                aes_block(b, &rk, &x[kl..])
            });
            assert_eq!(hex(&out), ct);
            let per_block = if kl == 128 { 1280 + 5120 } else { 1664 + 7168 };
            assert_eq!(c.ands, per_block, "AND gates, key schedule and one block");
        }
    }

    /// A public block folds the first round's key addition; the counter-block form (secret nonce,
    /// public counter) costs the same as an all-secret block.
    #[test]
    fn aes_block_matches_native_on_random_keys() {
        let mut prg = pqtlsn_crypto::rng::Prg::new(&[9u8; 32], 0);
        for _ in 0..4 {
            let key: [u8; 32] = prg.bytes(32).try_into().unwrap();
            let block: [u8; 16] = prg.bytes(16).try_into().unwrap();
            let mut secret = key.to_vec();
            secret.extend(block);
            let (out, _) = run(&secret, |b, x| {
                let rk = aes_key_schedule(b, &x[..256]);
                aes_block(b, &rk, &x[256..])
            });
            assert_eq!(out, pqtlsn_crypto::aes::Aes::new(&key).encrypt_block(&block));
            let (out, _) = run(&secret[..16], |b, x| {
                let rk = aes_key_schedule(b, x);
                aes_block(b, &rk, &const_bytes(&block))
            });
            assert_eq!(out, pqtlsn_crypto::aes::Aes::new(&key[..16]).encrypt_block(&block));
        }
    }

    /// A GCM block's bits in byte order to its coefficients (`x^c` at `c`: bit `7 - c % 8` of byte
    /// `c / 8`), and back.
    fn block_coeffs(bits: &[Bit]) -> Bits {
        (0..128).map(|c| bits[8 * (c / 8) + 7 - c % 8]).collect()
    }

    fn gf128_mul(b: &mut Builder, x: &[Bit], y: &[Bit]) -> Bits {
        let mut inp = x.to_vec();
        inp.extend_from_slice(y);
        Artifact::Gf128Mul.circuit().instantiate(b, &inp)
    }

    #[test]
    fn gf128_circuit_matches_native_and_folds_a_public_operand() {
        let mut prg = pqtlsn_crypto::rng::Prg::new(&[3u8; 32], 0);
        for _ in 0..8 {
            let x: [u8; 16] = prg.bytes(16).try_into().unwrap();
            let y: [u8; 16] = prg.bytes(16).try_into().unwrap();
            let mut secret = x.to_vec();
            secret.extend(y);
            let (out, c) = run(&secret, |b, i| block_coeffs(&gf128_mul(b, &block_coeffs(&i[..128]), &block_coeffs(&i[128..]))));
            let want = pqtlsn_crypto::gf128::mul_gcm(u128::from_be_bytes(x), u128::from_be_bytes(y)).to_be_bytes();
            assert_eq!(out, want);
            assert_eq!(c.ands, 2187);
            let (out, c) = run(&x, |b, i| block_coeffs(&gf128_mul(b, &block_coeffs(i), &block_coeffs(&const_bytes(&y)))));
            assert_eq!(out, want);
            assert_eq!(c.ands, 0, "a product with a public operand is linear");
        }
    }

    /// The tag stage (`gcm_tag_k{K}_g{G}` of [`tag_class`]) against `pqtlsn_crypto::gcm::ghash`
    /// xor `E_K(J0)` for random `H`, `E_K(J0)`, AADs and ciphertexts from 0 bytes to a TLS 1.3
    /// record's largest, and its AND gates against the products [`tag_class`] chose; one changed
    /// ciphertext byte changes the tag.
    #[test]
    fn the_tag_stage_is_ghash_xor_ej0() {
        let mut prg = pqtlsn_crypto::rng::Prg::new(&[5u8; 32], 0);
        let cfg = Config::new(pqtlsn_crypto::tls13::NamedGroup::MlKem768, CipherSuite::Aes128GcmSha256, crate::session::Mode::TwoParty);
        for (alen, len) in
            [(0usize, 0usize), (5, 1), (5, 15), (5, 16), (5, 17), (20, 100), (5, 300), (5, 600), (5, 1009), (5, 4096), (5, 16384), (5, 16624)]
        {
            let (h, e): ([u8; 16], [u8; 16]) = (prg.bytes(16).try_into().unwrap(), prg.bytes(16).try_into().unwrap());
            let aad = prg.bytes(alen);
            let ct = prg.bytes(len);
            let st = tag_stage(&cfg, &(0..256).collect::<Vec<Handle>>(), 0, &aad, &ct);
            let mut carried = bytes_to_bits(&h);
            carried.extend(bytes_to_bits(&e));
            let w = st.circuit.eval(&carried);
            let tag = bits_to_bytes(&st.outputs[0].bits.iter().map(|o| Circuit::read(&w, *o)).collect::<Vec<_>>());
            let want: Vec<u8> = pqtlsn_crypto::gcm::ghash(&h, &aad, &ct).iter().zip(&e).map(|(a, b)| a ^ b).collect();
            assert_eq!(tag, want, "{alen} + {len} bytes");
            let m = pqtlsn_crypto::gcm::ghash_blocks(&aad, &ct).len();
            let (k, _, _) = tag_class(m).unwrap();
            assert_eq!(st.circuit.ands, 2187 * crate::respcheck::gcm_products(&[m], k).unwrap(), "{alen} + {len} bytes");
            if len > 0 {
                let mut other = ct.clone();
                other[len / 2] ^= 1;
                let st = tag_stage(&cfg, &(0..256).collect::<Vec<Handle>>(), 0, &aad, &other);
                let w = st.circuit.eval(&carried);
                assert_ne!(bits_to_bytes(&st.outputs[0].bits.iter().map(|o| Circuit::read(&w, *o)).collect::<Vec<_>>()), want);
            }
        }
    }

    /// GCM test cases 2-4 and 14-16 of the GCM specification (McGrew and Viega), one record per
    /// case, through both stages with every input as the prover's in the clear: the ciphertext
    /// and tag of each case.
    #[test]
    fn stages_reproduce_the_gcm_test_vectors() {
        const K: &str = "feffe9928665731c6d6a8f9467308308";
        const IV: &str = "cafebabefacedbaddecaf888";
        const P: &str =
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
        const AAD: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
        let cases: [(String, &str, &str, &str, &str, &str); 6] = [
            ("00".repeat(16), &"00".repeat(12), "", &"00".repeat(16), "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
            (
                K.into(),
                IV,
                "",
                P,
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
                "4d5c2af327cd64a62cf35abd2ba6fab4",
            ),
            (
                K.into(),
                IV,
                AAD,
                &P[..120],
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
                "5bc94fbc3221a5db94fae95ae7121a47",
            ),
            ("00".repeat(32), &"00".repeat(12), "", &"00".repeat(16), "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"),
            (
                K.repeat(2),
                IV,
                "",
                P,
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
                "b094dac5d93471bdec1a502270e3cc6c",
            ),
            (
                K.repeat(2),
                IV,
                AAD,
                &P[..120],
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                "76fc6ece0f4e1768cddf8853bb2d551b",
            ),
        ];
        for (key, iv, aad, pt, ct, tag) in cases {
            let (key, iv, aad, pt) = (unhex(&key), unhex(iv), unhex(aad), unhex(pt));
            let (got_ct, got_tag) = clear_record(&key, &iv, &aad, &pt);
            assert_eq!(hex(&got_ct), ct);
            assert_eq!(hex(&got_tag), tag);
        }
    }

    /// Both stages evaluated in the clear with the key and IV as carried inputs (the record
    /// sequence number 0 makes the nonce the IV).
    fn clear_record(key: &[u8], iv: &[u8], aad: &[u8], pt: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let suite = if key.len() == 16 { CipherSuite::Aes128GcmSha256 } else { CipherSuite::Aes256GcmSha384 };
        let cfg = Config::new(pqtlsn_crypto::tls13::NamedGroup::MlKem768, suite, crate::session::Mode::TwoParty);
        let handles: Vec<Handle> = (0..(8 * key.len() + 96) as u32).collect();
        let st = request_stage(&cfg, &handles, 0, pt, &vec![ByteClass::Public; pt.len()]);
        let mut carried = bytes_to_bits(key);
        carried.extend(bytes_to_bits(iv));
        let w = st.circuit.eval(&carried);
        let ct: Vec<bool> = st.outputs[0].bits.iter().map(|o| Circuit::read(&w, *o)).collect();
        let kept: Vec<bool> = st.keep.iter().map(|o| Circuit::read(&w, *o)).collect();
        let ct = bits_to_bytes(&ct);
        let tg = tag_stage(&cfg, &(0..256).collect::<Vec<Handle>>(), 0, aad, &ct);
        let w = tg.circuit.eval(&kept);
        let tag: Vec<bool> = tg.outputs[0].bits.iter().map(|o| Circuit::read(&w, *o)).collect();
        (ct, bits_to_bytes(&tag))
    }

    /// Differential against `pqtlsn_crypto::aead::seal` on random keys, IVs, sequence numbers and
    /// lengths, with private bytes as the prover's inputs: the record the stages produce opens
    /// natively, and a flipped bit anywhere in the ciphertext, the tag or the header is refused.
    #[test]
    fn stage_records_match_native_seal_and_refuse_tampering() {
        let mut prg = pqtlsn_crypto::rng::Prg::new(&[11u8; 32], 0);
        for (suite, len, seq) in [
            (CipherSuite::Aes128GcmSha256, 37usize, 0u64),
            (CipherSuite::Aes256GcmSha384, 50, 1),
            (CipherSuite::Aes128GcmSha256, 16, 7),
            (CipherSuite::Aes256GcmSha384, 1, 1 << 40),
        ] {
            let cfg = Config::new(pqtlsn_crypto::tls13::NamedGroup::MlKem768, suite, crate::session::Mode::TwoParty);
            let kl = key_bits(suite).unwrap() / 8;
            let (key, iv) = (prg.bytes(kl), prg.bytes(12));
            let mut inner: Vec<u8> = (0..len).map(|i| 0x41 + (i % 26) as u8).collect();
            inner.push(0x17);
            let mut classes = vec![ByteClass::Public; inner.len()];
            for c in classes.iter_mut().take(len.min(10)).skip(len.min(3)) {
                *c = ByteClass::Printable;
            }
            let handles: Vec<Handle> = (0..(8 * kl + 96) as u32).collect();
            let st = request_stage(&cfg, &handles, seq, &inner, &classes);
            // Declaration order: carried key and IV, then the prover's private bytes.
            let mut x = bytes_to_bits(&key);
            x.extend(bytes_to_bits(&iv));
            for (b, c) in inner.iter().zip(&classes) {
                if c.is_private() {
                    x.extend(bytes_to_bits(&[*b]));
                }
            }
            let w = st.circuit.eval(&x);
            let read = |bits: &[Bit]| bits_to_bytes(&bits.iter().map(|o| Circuit::read(&w, *o)).collect::<Vec<_>>());
            let ct = read(&st.outputs[0].bits);
            if classes.contains(&ByteClass::Printable) {
                assert_eq!(read(&st.outputs[1].bits.iter().copied().chain([Bit::ZERO; 7]).collect::<Vec<_>>()), vec![1]);
            }
            let kept: Vec<bool> = st.keep.iter().map(|o| Circuit::read(&w, *o)).collect();
            let aad = pqtlsn_crypto::tls13::record_aad(ct.len() + 16);
            let tg = tag_stage(&cfg, &(0..256).collect::<Vec<Handle>>(), seq, &aad, &ct);
            let tw = tg.circuit.eval(&kept);
            let tag = bits_to_bytes(&tg.outputs[0].bits.iter().map(|o| Circuit::read(&tw, *o)).collect::<Vec<_>>());
            let nonce = pqtlsn_crypto::tls13::record_nonce(&iv.clone().try_into().unwrap(), seq);
            let mut sealed = ct.clone();
            sealed.extend(&tag);
            assert_eq!(sealed, pqtlsn_crypto::aead::seal(suite.aead(), &key, &nonce, &aad, &inner), "{suite:?} {len} B seq {seq}");
            assert_eq!(pqtlsn_crypto::aead::open(suite.aead(), &key, &nonce, &aad, &sealed).as_deref(), Some(&inner[..]));
            for i in [0, ct.len() - 1, ct.len(), sealed.len() - 1] {
                let mut bad = sealed.clone();
                bad[i] ^= 0x10;
                assert_eq!(pqtlsn_crypto::aead::open(suite.aead(), &key, &nonce, &aad, &bad), None, "byte {i}");
            }
            let mut bad_aad = aad;
            bad_aad[4] ^= 1;
            assert_eq!(pqtlsn_crypto::aead::open(suite.aead(), &key, &nonce, &bad_aad, &sealed), None);
            let other = pqtlsn_crypto::tls13::record_nonce(&iv.clone().try_into().unwrap(), seq + 1);
            assert_eq!(pqtlsn_crypto::aead::open(suite.aead(), &key, &other, &aad, &sealed), None);
        }
    }

    /// A flipped row in either emitted AES circuit or in the multiplier changes a GCM output:
    /// the vectors above can fail.
    #[test]
    fn a_mutated_artifact_breaks_the_vectors() {
        for a in [Artifact::Aes128Cipher, Artifact::Aes128Expand, Artifact::Gf128Mul] {
            let mut c = a.circuit().clone();
            let k = c.rows.len() / 2;
            c.rows[k].c.c ^= true;
            let x: Vec<bool> = (0..c.inputs).map(|i| i % 3 == 0).collect();
            assert_ne!(c.eval(&x), a.circuit().eval(&x), "{}", a.name());
        }
    }

    /// Gates per suite for a request of `len` bytes, beside ChaCha20's (printed; asserted only
    /// for the formula). ChaCha20's tag is the checked one of [`crate::reqtag`] (its AND count is an
    /// upper bound, the challenges at all ones); the Poly1305 powers and their commitments run on
    /// Gilboa products outside the garbled stages.
    #[test]
    fn gates_per_request_byte() {
        for len in [134usize, 1024, 10 * 1024] {
            let cfg = Config::new(pqtlsn_crypto::tls13::NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, crate::session::Mode::TwoParty);
            let rq = crate::session::request_stage(&cfg, &[0; 352], 0, &vec![0x41u8; len + 1], &vec![ByteClass::Public; len + 1]);
            let tg = &crate::reqtag::sizing_stages(2)[1];
            println!(
                "ChaCha20Poly1305Sha256 {len} B: request {} AND, tag {} AND, {:.1} AND/byte",
                rq.circuit.ands,
                tg.circuit.ands,
                (rq.circuit.ands + tg.circuit.ands) as f64 / len as f64
            );
            for suite in [CipherSuite::Aes128GcmSha256, CipherSuite::Aes256GcmSha384] {
                let cfg = Config::new(pqtlsn_crypto::tls13::NamedGroup::MlKem768, suite, crate::session::Mode::TwoParty);
                let kl = key_bits(suite).unwrap();
                let handles: Vec<Handle> = (0..(kl + 96) as u32).collect();
                let inner = vec![0x41u8; len + 1];
                let rq = request_stage(&cfg, &handles, 0, &inner, &vec![ByteClass::Public; len + 1]);
                let ct = vec![0u8; len + 1];
                let tg = tag_stage(&cfg, &(0..256).collect::<Vec<Handle>>(), 0, &[0x17, 3, 3, 0, 0], &ct);
                let (sched, block) = if kl == 128 { (1280, 5120) } else { (1664, 7168) };
                assert_eq!(rq.circuit.ands, sched + block * (2 + (len + 1).div_ceil(16)));
                let m = 2 + (len + 1).div_ceil(16);
                let (k, g, _) = tag_class(m).unwrap();
                let products = crate::respcheck::gcm_products(&[m], k).unwrap();
                assert_eq!(tg.circuit.ands, 2187 * products);
                // Before the emitted tag program: the Rust-composed GHASH took any baby-step count.
                let before = (1..=m).map(|k| (k - 1) / 2 + m.div_ceil(k) - 1).min().unwrap();
                println!(
                    "{:?} {len} B: request {} AND, tag {} AND (K {k}, G {g}, {products} products; any K: {before}), {:.1} AND/byte (any K: {:.1})",
                    suite,
                    rq.circuit.ands,
                    tg.circuit.ands,
                    (rq.circuit.ands + tg.circuit.ands) as f64 / len as f64,
                    (rq.circuit.ands + 2187 * before) as f64 / len as f64
                );
            }
        }
    }
}
