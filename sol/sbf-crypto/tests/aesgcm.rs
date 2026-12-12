//! AES-128, GHASH and the AES-GCM record opener against FIPS 197, the NIST GCM test cases
//! (McGrew and Viega, the vectors SP 800-38D's validation uses), RFC 8448 and differentially
//! against `pqtlsn-crypto` (the host reference the off-chain verifier uses).

use pqtlsn_crypto::{aes as ref_aes, gcm as ref_gcm, gf128, kdf, sha2, tls13, unhex};
use pqtlsn_sbf_crypto::aead::{Record, RecordKey};
use pqtlsn_sbf_crypto::aes::{self, Ctr, RoundKeys};
use pqtlsn_sbf_crypto::gcm::{GcmKey, GcmRecordOpen};
use pqtlsn_sbf_crypto::ghash::Ghash;
use pqtlsn_sbf_crypto::hkdf;

struct HostSha;
impl hkdf::Sha256 for HostSha {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut s = sha2::Sha256::new();
        for p in parts {
            s.update(p);
        }
        s.finalize()
    }
}

/// xorshift64*, enough for test inputs.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| self.next() as u8)
    }
    fn vec(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn arr<const N: usize>(h: &str) -> [u8; N] {
    unhex(h).try_into().unwrap()
}

#[test]
fn aes128_fips197_vectors() {
    // FIPS 197 appendix C.1, and appendix A.1's key expansion (its last round key).
    let rk = RoundKeys::new(&arr("000102030405060708090a0b0c0d0e0f"));
    assert_eq!(aes::encrypt_block(&rk, &arr("00112233445566778899aabbccddeeff")), arr::<16>("69c4e0d86a7b0430d8cdb78070b4c55a"));
    let rk = RoundKeys::new(&arr("2b7e151628aed2a6abf7158809cf4f3c"));
    let mut last = [0u8; 16];
    last[..8].copy_from_slice(&rk.rk[20].to_le_bytes());
    last[8..].copy_from_slice(&rk.rk[21].to_le_bytes());
    assert_eq!(last, arr::<16>("d014f9a8c9ee2589e13f0cc8b6630ca6"));
}

#[test]
fn aes128_blocks_round_keys_and_counter_blocks_match_the_reference() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for i in 0..300 {
        let key = rng.bytes::<16>();
        let rk = RoundKeys::new(&key);
        let host = ref_aes::Aes::new(&key);
        for (r, want) in host.round_keys().iter().enumerate() {
            let mut got = [0u8; 16];
            got[..8].copy_from_slice(&rk.rk[2 * r].to_le_bytes());
            got[8..].copy_from_slice(&rk.rk[2 * r + 1].to_le_bytes());
            assert_eq!(&got, want, "key {i} round {r}");
        }
        let block = rng.bytes::<16>();
        assert_eq!(aes::encrypt_block(&rk, &block), host.encrypt_block(&block), "block {i}");
        let n = rng.bytes::<12>();
        let c = Ctr::new(&rk, u64::from_le_bytes(n[..8].try_into().unwrap()), u32::from_le_bytes(n[8..].try_into().unwrap()));
        for counter in [0u32, 1, 2, 255, 256, 0x0102_0304, rng.next() as u32, u32::MAX] {
            let (x, y) = c.block(&rk, counter);
            let mut got = [0u8; 16];
            got[..8].copy_from_slice(&x.to_le_bytes());
            got[8..].copy_from_slice(&y.to_le_bytes());
            assert_eq!(got, host.encrypt_block(&ref_gcm::counter_block(&n, counter)), "ctr {i} {counter}");
        }
    }
}

#[test]
fn ghash_products_match_the_reference() {
    let mut rng = Rng(0xfeed_f00d_dead_beef);
    for i in 0..300 {
        let h = u128::from_be_bytes(rng.bytes::<16>());
        let g = Ghash::new((h >> 64) as u64, h as u64);
        for j in 0..10 {
            let x = match j {
                0 => 0,
                1 => 1,
                2 => 1 << 127,
                3 => u128::MAX,
                _ => u128::from_be_bytes(rng.bytes::<16>()),
            };
            let (hi, lo) = g.mul((x >> 64) as u64, x as u64);
            assert_eq!((u128::from(hi) << 64) | u128::from(lo), gf128::mul_gcm(x, h), "{i} {j}");
        }
    }
}

/// Opens `ct` under nonce `n` and additional data `aad` in pieces of `split` bytes; the plaintext
/// and whether `tag` holds.
fn open_nonce(key: &[u8; 16], n: &[u8; 12], aad: &[u8], ct: &[u8], tag: &[u8; 16], split: usize) -> (Vec<u8>, bool) {
    let k = GcmKey::new(key);
    let mut r = GcmRecordOpen::begin_nonce(&k, n, aad);
    let mut pt = vec![0u8; ct.len()];
    let mut at = 0;
    while at < ct.len() {
        let take = split.min(ct.len() - at);
        assert!(r.update(&k, &ct[at..at + take], &mut pt[at..at + take]));
        at += take;
    }
    assert_eq!(r.ct_len(), ct.len() as u64);
    (pt, r.finish(&k, tag))
}

#[test]
fn gcm_nist_test_cases_1_to_4() {
    const K: &str = "feffe9928665731c6d6a8f9467308308";
    const IV: &str = "cafebabefacedbaddecaf888";
    const P: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                     1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
    const C: &str = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                     21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985";
    const AAD: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
    let z16 = "00".repeat(16);
    let z12 = "00".repeat(12);
    let cases: [(&str, &str, &str, &str, &str, &str); 4] = [
        (&z16, &z12, "", "", "", "58e2fccefa7e3061367f1d57a4e7455a"),
        (&z16, &z12, "", &z16, "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
        (K, IV, "", P, C, "4d5c2af327cd64a62cf35abd2ba6fab4"),
        (K, IV, AAD, &P[..120], &C[..120], "5bc94fbc3221a5db94fae95ae7121a47"),
    ];
    for (i, (k, iv, aad, p, c, t)) in cases.into_iter().enumerate() {
        for split in [1usize, 5, 16, 17, usize::MAX] {
            let (pt, ok) = open_nonce(&arr(k), &arr(iv), &unhex(aad), &unhex(c), &arr(t), split);
            assert_eq!(pt, unhex(p), "case {} split {split}", i + 1);
            assert!(ok, "case {} split {split}", i + 1);
        }
        let mut bad = arr::<16>(t);
        bad[15] ^= 0x80;
        assert!(!open_nonce(&arr(k), &arr(iv), &unhex(aad), &unhex(c), &bad, 16).1, "case {}", i + 1);
    }
}

#[test]
fn rfc8448_aes128_gcm_traffic_key_and_iv() {
    // RFC 8448 section 3 runs TLS_AES_128_GCM_SHA256: the server application traffic secret's
    // record key and IV.
    let sats: [u8; 32] = arr("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643");
    let (key, iv) = hkdf::traffic_key_iv::<_, 16>(&HostSha, &sats);
    assert_eq!((key, iv), (arr("9f02283b6c9c07efc26bb9f2ac92e356"), arr("cf782b88dd83549aadf1e984")));
    let mut rng = Rng(5);
    for _ in 0..50 {
        let secret = rng.bytes::<32>();
        let (k, iv) = hkdf::traffic_key_iv::<_, 16>(&HostSha, &secret);
        assert_eq!((k.to_vec(), iv), tls13::traffic_keys(kdf::HashAlg::Sha256, &secret, 16));
    }
}

/// A TLS 1.3 record under AES-128-GCM sealed by the reference: header, ciphertext, tag.
fn seal_record(key: &[u8; 16], iv: &[u8; 12], seq: u64, inner: &[u8]) -> ([u8; 5], Vec<u8>, [u8; 16]) {
    let header = tls13::record_aad(inner.len() + 16);
    let sealed = ref_gcm::AesGcm::new(key).seal(&tls13::record_nonce(iv, seq), &header, inner);
    let (ct, tag) = sealed.split_at(inner.len());
    (header, ct.to_vec(), tag.try_into().unwrap())
}

#[test]
fn record_open_matches_reference_any_split_and_rejects_tamper() {
    let mut rng = Rng(11);
    for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 200, 1000, 1024, 4000, 16_384, 16_385] {
        let key = rng.bytes::<16>();
        let iv = rng.bytes::<12>();
        let seq = rng.next() % 1000;
        let inner = rng.vec(len);
        let (header, ct, tag) = seal_record(&key, &iv, seq, &inner);
        let k = GcmKey::new(&key);
        let mut splits = vec![1usize, 7, 16, 64, 900, usize::MAX];
        splits.push(1 + (rng.next() % 100) as usize);
        for split in splits {
            let mut r = GcmRecordOpen::begin(&k, &iv, seq, &header);
            let mut pt = vec![0u8; ct.len()];
            let mut at = 0;
            while at < ct.len() {
                let take = split.min(ct.len() - at);
                assert!(r.update(&k, &ct[at..at + take], &mut pt[at..at + take]));
                at += take;
            }
            assert_eq!(pt, inner, "len {len} split {split}");
            assert!(r.finish(&k, &tag), "len {len} split {split}");
        }
        // Random piece sizes, as the program's transactions cut a record.
        let mut r = GcmRecordOpen::begin(&k, &iv, seq, &header);
        let mut pt = vec![0u8; ct.len()];
        let mut at = 0;
        while at < ct.len() {
            let take = (1 + (rng.next() % 97) as usize).min(ct.len() - at);
            assert!(r.update(&k, &ct[at..at + take], &mut pt[at..at + take]));
            at += take;
        }
        assert_eq!(pt, inner);
        assert!(r.finish(&k, &tag));
        // Tampering: a flipped ciphertext bit, a flipped tag bit, a wrong sequence number, a wrong
        // header, a truncation, another key.
        let open = |key: &[u8; 16], seq: u64, header: &[u8; 5], ct: &[u8], tag: &[u8; 16]| {
            let k = GcmKey::new(key);
            let mut r = GcmRecordOpen::begin(&k, &iv, seq, header);
            let mut pt = vec![0u8; ct.len()];
            assert!(r.update(&k, ct, &mut pt));
            r.finish(&k, tag)
        };
        assert!(open(&key, seq, &header, &ct, &tag));
        if len > 0 {
            let mut bad = ct.clone();
            bad[len / 2] ^= 0x10;
            assert!(!open(&key, seq, &header, &bad, &tag));
            assert!(!open(&key, seq, &header, &ct[..len - 1], &tag));
        }
        for bit in [0usize, 63, 64, 127] {
            let mut bt = tag;
            bt[bit / 8] ^= 1 << (bit % 8);
            assert!(!open(&key, seq, &header, &ct, &bt));
        }
        assert!(!open(&key, seq + 1, &header, &ct, &tag));
        let mut bh = header;
        bh[4] ^= 1;
        assert!(!open(&key, seq, &bh, &ct, &tag));
        let mut other = key;
        other[0] ^= 1;
        assert!(!open(&other, seq, &header, &ct, &tag));
    }
}

#[test]
fn record_update_refuses_short_output() {
    let k = GcmKey::new(&[0; 16]);
    let mut r = GcmRecordOpen::begin(&k, &[0; 12], 0, &[23, 3, 3, 0, 16]);
    let mut out = [0u8; 3];
    assert!(!r.update(&k, &[0u8; 4], &mut out));
    assert_eq!(r.ct_len(), 0);
}

#[test]
fn either_suite_through_the_aead_interface() {
    let mut rng = Rng(23);
    for len in [0usize, 1, 64, 300, 5000] {
        let inner = rng.vec(len);
        let iv = rng.bytes::<12>();
        let seq = rng.next() % 9;
        // AES-128-GCM.
        let key16 = rng.bytes::<16>();
        let (header, ct, tag) = seal_record(&key16, &iv, seq, &inner);
        let k = RecordKey::aes128_gcm(&key16);
        let mut r = Record::begin(&k, &iv, seq, &header);
        let mut pt = vec![0u8; ct.len()];
        for (c, o) in ct.chunks(64).zip(pt.chunks_mut(64)) {
            assert!(r.update(&k, c, o));
        }
        assert_eq!(pt, inner);
        assert!(r.finish(&k, &tag));
        // ChaCha20-Poly1305: the same bytes sealed under the other suite.
        let key32 = rng.bytes::<32>();
        let header = tls13::record_aad(len + 16);
        let sealed = pqtlsn_crypto::aead::chacha20_poly1305_seal(&key32, &tls13::record_nonce(&iv, seq), &header, &inner);
        let (ct, tag) = sealed.split_at(len);
        let k = RecordKey::chacha20_poly1305(&key32);
        let mut r = Record::begin(&k, &iv, seq, &header);
        let mut pt = vec![0u8; len];
        for (c, o) in ct.chunks(64).zip(pt.chunks_mut(64)) {
            assert!(r.update(&k, c, o));
        }
        assert_eq!(pt, inner);
        assert!(r.finish(&k, tag.try_into().unwrap()));
        // A record sealed under one suite does not open under the other with the same key bytes.
        let kg = RecordKey::aes128_gcm(key32[..16].try_into().unwrap());
        let mut r = Record::begin(&kg, &iv, seq, &header);
        let mut pt = vec![0u8; len];
        assert!(r.update(&kg, ct, &mut pt));
        assert!(!r.finish(&kg, tag.try_into().unwrap()));
    }
}

/// `absorb` (authenticate without decrypting) and `peek` (decrypt anywhere, the state untouched),
/// under either suite: a record taken in random pieces, each piece decrypted or only absorbed, then
/// finished, decrypts every decrypted piece as the reference sealed it and agrees with the reference
/// on the tag, a flipped bit in an absorbed piece included; `peek` of any range is the reference's
/// plaintext there, from any state.
#[test]
fn absorbed_pieces_count_toward_the_tag_and_peeks_read_any_range() {
    let mut rng = Rng(41);
    for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 129, 1000, 4097, 16_384] {
        let inner = rng.vec(len);
        let iv = rng.bytes::<12>();
        let seq = rng.next() % 9;
        let key16 = rng.bytes::<16>();
        let key32 = rng.bytes::<32>();
        let (header, gct, gtag) = seal_record(&key16, &iv, seq, &inner);
        let sealed = pqtlsn_crypto::aead::chacha20_poly1305_seal(&key32, &tls13::record_nonce(&iv, seq), &tls13::record_aad(len + 16), &inner);
        let (cct, ctag) = sealed.split_at(len);
        let cases =
            [(RecordKey::aes128_gcm(&key16), gct.clone(), gtag), (RecordKey::chacha20_poly1305(&key32), cct.to_vec(), ctag.try_into().unwrap())];
        for (k, ct, tag) in cases {
            for round in 0..6 {
                let flip = round == 5 && len > 0;
                let mut ct = ct.clone();
                let mut r = Record::begin(&k, &iv, seq, &header);
                let mut at = 0;
                let mut flipped = false;
                while at < ct.len() {
                    let take = (1 + (rng.next() % 150) as usize).min(ct.len() - at);
                    // A peek of a random range, before the piece, changes nothing.
                    let (a, b) = (rng.next() as usize % ct.len(), rng.next() as usize % ct.len());
                    let (a, b) = (a.min(b), a.max(b) + 1);
                    let mut seen = vec![0u8; b - a];
                    assert!(r.peek(&k, a as u64, &ct[a..b], &mut seen));
                    if !flipped {
                        assert_eq!(seen, inner[a..b], "len {len} peek {a}..{b}");
                    }
                    if rng.next() % 2 == 0 {
                        if flip && !flipped {
                            ct[at] ^= 0x40;
                            flipped = true;
                        }
                        r.absorb(&k, &ct[at..at + take]);
                    } else {
                        let mut pt = vec![0u8; take];
                        assert!(r.update(&k, &ct[at..at + take], &mut pt));
                        if !flipped {
                            assert_eq!(pt, inner[at..at + take], "len {len} piece at {at}");
                        }
                    }
                    at += take;
                }
                assert_eq!(r.finish(&k, &tag), !flipped, "len {len} round {round}: the tag covers the absorbed bytes");
            }
        }
    }
}
