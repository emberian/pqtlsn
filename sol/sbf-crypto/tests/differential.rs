//! Differential tests against `pqtlsn-crypto` (the host reference the off-chain verifier uses) and
//! the RFC 8439 / RFC 8448 vectors.

use pqtlsn_crypto::{aead, chacha20 as ref_chacha, kdf, poly1305 as ref_poly, sha2, tls13, unhex};
use pqtlsn_sbf_crypto::{chacha20, hkdf, poly1305::Poly1305, record};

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

#[test]
fn chacha20_rfc8439_block_vector() {
    // RFC 8439 section 2.3.2.
    let key: [u8; 32] = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").try_into().unwrap();
    let nonce: [u8; 12] = unhex("000000090000004a00000000").try_into().unwrap();
    let mut out = [0u8; 64];
    chacha20::block(&chacha20::Key::new(&key, &nonce), 1, &mut out);
    let want = unhex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
         d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
    );
    assert_eq!(out.to_vec(), want);
}

#[test]
fn chacha20_matches_reference_random() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..500 {
        let key = rng.bytes::<32>();
        let nonce = rng.bytes::<12>();
        let ctr = rng.next() as u32;
        let mut out = [0u8; 64];
        chacha20::block(&chacha20::Key::new(&key, &nonce), ctr, &mut out);
        assert_eq!(out, ref_chacha::block(&key, ctr, &nonce));
    }
}

#[test]
fn poly1305_rfc8439_vector() {
    // RFC 8439 section 2.5.2.
    let key: [u8; 32] = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").try_into().unwrap();
    let mut p = Poly1305::new(&key);
    p.update(b"Cryptographic Forum Research Group");
    assert_eq!(p.finish().to_vec(), unhex("a8061dc1305136c6c22b8baf0c0127a9"));
}

#[test]
fn poly1305_matches_reference_any_split() {
    let mut rng = Rng(7);
    for len in (0..200).chain([255, 256, 257, 1000, 4096]) {
        let key = rng.bytes::<32>();
        let msg = rng.vec(len);
        let want = ref_poly::poly1305(&key, &msg);
        let mut whole = Poly1305::new(&key);
        whole.update(&msg);
        assert_eq!(whole.finish(), want, "len {len}");
        // Random splits, including empty pieces.
        for _ in 0..8 {
            let mut p = Poly1305::new(&key);
            let mut at = 0;
            while at < msg.len() {
                let take = (rng.next() as usize % 40).min(msg.len() - at);
                p.update(&msg[at..at + take]);
                at += take;
            }
            assert_eq!(p.finish(), want, "len {len} split");
        }
    }
}

#[test]
fn poly1305_edge_values_near_p() {
    // Accumulators at and around 2^130 - 5 exercise the final reduction.
    let mut key = [0u8; 32];
    key[0] = 1; // r = 1
    for fill in [0xffu8, 0xfe, 0x00] {
        let mut msg = [fill; 16];
        msg[15] = 0x03;
        for s in [[0u8; 16], [0xff; 16]] {
            key[16..].copy_from_slice(&s);
            let mut p = Poly1305::new(&key);
            p.update(&msg);
            assert_eq!(p.finish(), ref_poly::poly1305(&key, &msg));
        }
    }
    let mut rng = Rng(99);
    for _ in 0..2000 {
        let mut key = rng.bytes::<32>();
        if rng.next() & 1 == 0 {
            key[..16].fill(0xff);
        }
        let n = (rng.next() % 70) as usize;
        let mut msg = rng.vec(n);
        if rng.next() & 1 == 0 {
            msg.iter_mut().for_each(|b| *b = 0xff);
        }
        let mut p = Poly1305::new(&key);
        p.update(&msg);
        assert_eq!(p.finish(), ref_poly::poly1305(&key, &msg));
    }
}

#[test]
fn hmac_matches_reference_up_to_six_parts() {
    let key = [7u8; 32];
    let msg: [&[u8]; 6] = [b"a", b"", b"bc", b"def", b"g", b"hijk"];
    for n in 0..=6 {
        let want = kdf::hmac(kdf::HashAlg::Sha256, &key, &msg[..n]);
        assert_eq!(hkdf::hmac(&HostSha, &key, &msg[..n]).to_vec(), want, "{n} parts");
    }
}

#[test]
#[should_panic(expected = "at most 6 message parts")]
fn hmac_refuses_a_seventh_part() {
    let msg: [&[u8]; 7] = [b"a"; 7];
    let _ = hkdf::hmac(&HostSha, &[7u8; 32], &msg);
}

#[test]
fn hkdf_expand_label_matches_reference() {
    let mut rng = Rng(3);
    for _ in 0..100 {
        let secret = rng.bytes::<32>();
        let n = (rng.next() % 64) as usize;
        let ctx = rng.vec(n);
        for (label, len) in [("key", 32usize), ("iv", 12), ("traffic upd", 32), ("finished", 32), ("c hs traffic", 7)] {
            let mut out = vec![0u8; len];
            assert!(hkdf::expand_label(&HostSha, &secret, label.as_bytes(), &ctx, &mut out));
            assert_eq!(out, kdf::hkdf_expand_label(kdf::HashAlg::Sha256, &secret, label, &ctx, len));
        }
        let (k, iv) = hkdf::traffic_key_iv::<_, 32>(&HostSha, &secret);
        let (rk, riv) = tls13::traffic_keys(kdf::HashAlg::Sha256, &secret, 32);
        assert_eq!((k.to_vec(), iv), (rk, riv));
        assert_eq!(
            hkdf::next_traffic_secret(&HostSha, &secret).to_vec(),
            kdf::hkdf_expand_label(kdf::HashAlg::Sha256, &secret, "traffic upd", &[], 32)
        );
    }
    let mut big = [0u8; 33];
    assert!(!hkdf::expand_label(&HostSha, &[0; 32], b"key", &[], &mut big));
}

#[test]
fn rfc8448_server_application_key_iv() {
    // RFC 8448 section 3 is AES-128-GCM-SHA256; its key schedule uses SHA-256, so the
    // `s ap traffic` secret's 32-byte "key" label output is checked through the reference and the
    // 12-byte IV against the RFC value.
    let sats: [u8; 32] = unhex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643").try_into().unwrap();
    let mut iv = [0u8; 12];
    assert!(hkdf::expand_label(&HostSha, &sats, b"iv", &[], &mut iv));
    assert_eq!(iv.to_vec(), unhex("cf782b88dd83549aadf1e984"));
    let mut key16 = [0u8; 16];
    assert!(hkdf::expand_label(&HostSha, &sats, b"key", &[], &mut key16));
    assert_eq!(key16.to_vec(), unhex("9f02283b6c9c07efc26bb9f2ac92e356"));
}

fn seal_record(key: &[u8; 32], iv: &[u8; 12], seq: u64, inner: &[u8]) -> ([u8; 5], Vec<u8>, [u8; 16]) {
    let ct_len = inner.len() + 16;
    let header = tls13::record_aad(ct_len);
    let sealed = aead::chacha20_poly1305_seal(key, &tls13::record_nonce(iv, seq), &header, inner);
    let (ct, tag) = sealed.split_at(inner.len());
    (header, ct.to_vec(), tag.try_into().unwrap())
}

#[test]
fn record_open_matches_reference_any_split_and_rejects_tamper() {
    let mut rng = Rng(11);
    for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 200, 1000, 1024, 4000, 16385] {
        let key = rng.bytes::<32>();
        let iv = rng.bytes::<12>();
        let seq = rng.next() % 5;
        let inner = rng.vec(len);
        let (header, ct, tag) = seal_record(&key, &iv, seq, &inner);
        for split in [1usize, 7, 64, 900, usize::MAX] {
            let mut r = record::RecordOpen::begin(&key, &iv, seq, &header);
            let mut pt = vec![0u8; ct.len()];
            let mut at = 0;
            while at < ct.len() {
                let take = split.min(ct.len() - at);
                assert!(r.update(&ct[at..at + take], &mut pt[at..at + take]));
                at += take;
            }
            assert_eq!(pt, inner, "len {len} split {split}");
            assert!(r.finish(&tag), "len {len} split {split}");
        }
        // Tampering: a flipped ciphertext bit, a flipped tag bit, a wrong sequence number, a wrong header.
        let open = |seq: u64, header: &[u8; 5], ct: &[u8], tag: &[u8; 16]| {
            let mut r = record::RecordOpen::begin(&key, &iv, seq, header);
            let mut pt = vec![0u8; ct.len()];
            assert!(r.update(ct, &mut pt));
            r.finish(tag)
        };
        assert!(open(seq, &header, &ct, &tag));
        if len > 0 {
            let mut bad = ct.clone();
            bad[len / 2] ^= 0x10;
            assert!(!open(seq, &header, &bad, &tag));
        }
        let mut bt = tag;
        bt[0] ^= 1;
        assert!(!open(seq, &header, &ct, &bt));
        assert!(!open(seq + 1, &header, &ct, &tag));
        let mut bh = header;
        bh[0] ^= 1;
        assert!(!open(seq, &bh, &ct, &tag));
    }
}

#[test]
fn record_update_refuses_short_output() {
    let mut r = record::RecordOpen::begin(&[0; 32], &[0; 12], 0, &[23, 3, 3, 0, 16]);
    let mut out = [0u8; 3];
    assert!(!r.update(&[0u8; 4], &mut out));
    assert_eq!(r.ct_len(), 0);
}
