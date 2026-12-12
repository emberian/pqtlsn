//! Poly1305 (RFC 8439) on [`Fe1305`], with the clamp and block decomposition exposed for the MPC
//! engine, which evaluates the same polynomial on additive shares.

use crate::field::Fe1305;
use zeroize::Zeroize;

/// `r` with the RFC 8439 clamp applied.
#[must_use]
pub fn clamp_r(r: &[u8; 16]) -> [u8; 16] {
    let mut c = *r;
    for i in [3, 7, 11, 15] {
        c[i] &= 0x0f;
    }
    for i in [4, 8, 12] {
        c[i] &= 0xfc;
    }
    c
}

/// The message as field elements: each 16-byte chunk (the last possibly shorter) read
/// little-endian, plus `2^(8 * chunk_len)`. With `n` blocks `c_1..c_n`,
/// `tag = (sum_i c_i * r^(n + 1 - i) mod p + s) mod 2^128`.
#[must_use]
pub fn blocks(msg: &[u8]) -> Vec<Fe1305> {
    msg.chunks(16).map(|chunk| Fe1305::from_bytes_le(chunk).add(&Fe1305::pow2(8 * chunk.len()))).collect()
}

/// RFC 8439 Poly1305 one-time MAC; `key = r (16, clamped inside) || s (16)`.
#[must_use]
pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    mac(key, &[msg], false)
}

/// [`poly1305`] of the concatenation of `parts`, each zero-padded to a multiple of 16 bytes,
/// without building it: the RFC 8439 section 2.8 AEAD MAC input
/// ([`crate::aead::chacha20_poly1305_mac_data`]) of a whole record or link frame, which would
/// otherwise be copied once more just to be read.
#[must_use]
pub fn poly1305_padded(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 16] {
    mac(key, parts, true)
}

/// The MAC of `parts` in order; a part's last partial block is zero-padded when `pad`, else (one
/// part only) closed by the `0x01` byte of RFC 8439 section 2.5.
fn mac(key: &[u8; 32], parts: &[&[u8]], pad: bool) -> [u8; 16] {
    debug_assert!(pad || parts.len() == 1);
    // Radix-2^64 arithmetic: h = h0 + h1 2^64 + h2 2^128 with h2 small, r = r0 + r1 2^64.
    // Since 2^130 = 5 (mod p) and the clamp makes r1 a multiple of 4, r1 2^128 = 5 r1 / 4, so
    // the high partial products fold with s1 = r1 + r1 / 4.
    let mut rb = clamp_r(key[..16].try_into().unwrap());
    let mut r0 = u64::from_le_bytes(rb[..8].try_into().unwrap());
    let mut r1 = u64::from_le_bytes(rb[8..].try_into().unwrap());
    rb.zeroize();
    let mut s1 = r1 + (r1 >> 2);
    let (mut h0, mut h1, mut h2) = (0u64, 0u64, 0u64);
    let mut block = |m: &[u8; 16], hibit: u64| {
        let d0 = u128::from(h0) + u128::from(u64::from_le_bytes(m[..8].try_into().unwrap()));
        let d1 = u128::from(h1) + (d0 >> 64) + u128::from(u64::from_le_bytes(m[8..].try_into().unwrap()));
        h0 = d0 as u64;
        h1 = d1 as u64;
        h2 += (d1 >> 64) as u64 + hibit;
        let d0 = u128::from(h0) * u128::from(r0) + u128::from(h1) * u128::from(s1);
        let d1 = u128::from(h0) * u128::from(r1) + u128::from(h1) * u128::from(r0) + u128::from(h2) * u128::from(s1) + (d0 >> 64);
        h0 = d0 as u64;
        h1 = d1 as u64;
        h2 = h2 * r0 + (d1 >> 64) as u64;
        // Fold everything above bit 130 back in, times 5.
        let c = (h2 >> 2) + (h2 & !3);
        h2 &= 3;
        let t = u128::from(h0) + u128::from(c);
        h0 = t as u64;
        let t = u128::from(h1) + (t >> 64);
        h1 = t as u64;
        h2 += (t >> 64) as u64;
    };
    for msg in parts {
        let mut chunks = msg.chunks_exact(16);
        for c in &mut chunks {
            block(c.try_into().unwrap(), 1);
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut last = [0u8; 16];
            last[..rest.len()].copy_from_slice(rest);
            if pad {
                block(&last, 1);
            } else {
                last[rest.len()] = 1;
                block(&last, 0);
            }
            last.zeroize();
        }
    }
    // Freeze: subtract p if h >= p, by computing h + 5 and looking at bit 130.
    let t = u128::from(h0) + 5;
    let g0 = t as u64;
    let t = u128::from(h1) + (t >> 64);
    let g1 = t as u64;
    let g2 = h2 + (t >> 64) as u64;
    let mask = 0u64.wrapping_sub(g2 >> 2);
    h0 = (h0 & !mask) | (g0 & mask);
    h1 = (h1 & !mask) | (g1 & mask);
    let tag = ((u128::from(h1) << 64) | u128::from(h0)).wrapping_add(u128::from_le_bytes(key[16..].try_into().unwrap()));
    r0.zeroize();
    r1.zeroize();
    s1.zeroize();
    h0.zeroize();
    h1.zeroize();
    h2.zeroize();
    tag.to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

    const KEY: &str = "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b";
    const MSG: &[u8] = b"Cryptographic Forum Research Group";

    #[test]
    fn padded_parts_are_the_padded_concatenation() {
        let key: [u8; 32] = unhex(KEY).try_into().unwrap();
        for (a, c) in [(0usize, 0usize), (13, 0), (0, 31), (12, 114), (16, 32), (5, 1000)] {
            let (aad, ct) = (vec![0xa5u8; a], (0..c).map(|i| i as u8).collect::<Vec<u8>>());
            let lens = [(a as u64).to_le_bytes(), (c as u64).to_le_bytes()].concat();
            let whole = crate::aead::chacha20_poly1305_mac_data(&aad, &ct);
            assert_eq!(poly1305_padded(&key, &[&aad, &ct, &lens]), poly1305(&key, &whole), "{a} {c}");
        }
    }

    #[test]
    fn poly1305_rfc8439_2_5_2() {
        let key: [u8; 32] = unhex(KEY).try_into().unwrap();
        assert_eq!(hex(&poly1305(&key, MSG)), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    #[test]
    fn poly1305_clamp() {
        // RFC 8439 section 2.5.2: r = 806d5400e52447c036d555408bed685 after clamping.
        let key = unhex(KEY);
        let r = clamp_r(key[..16].try_into().unwrap());
        assert_eq!(hex(&r), "85d6be0854556d037c44520e40d50608");
        assert_eq!(clamp_r(&[0xff; 16]), unhex("ffffff0ffcffff0ffcffff0ffcffff0f")[..]);
    }

    #[test]
    fn poly1305_blocks_formula() {
        let key: [u8; 32] = unhex(KEY).try_into().unwrap();
        let cs = blocks(MSG);
        assert_eq!(cs.len(), 3);
        // RFC 8439 section 2.5.2, third block: 0x017075 (the two bytes "up" plus 2^16).
        assert_eq!(hex(&cs[2].to_bytes_le()[..4]), "75700100");
        assert_eq!(hex(&cs[0].to_bytes_le()[..17]), format!("{}01", hex(&MSG[..16])));

        // sum_i c_i * r^(n + 1 - i), with the powers of r built up from the last block.
        let r = Fe1305::from_bytes_le(&clamp_r(key[..16].try_into().unwrap()));
        let (mut sum, mut rp) = (Fe1305::ZERO, r);
        for c in cs.iter().rev() {
            sum = sum.add(&c.mul(&rp));
            rp = rp.mul(&r);
        }
        let lo = u128::from_le_bytes(sum.to_bytes_le()[..16].try_into().unwrap());
        let s = u128::from_le_bytes(key[16..].try_into().unwrap());
        assert_eq!(lo.wrapping_add(s).to_le_bytes(), poly1305(&key, MSG));
    }

    #[test]
    fn poly1305_edge_lengths() {
        let key: [u8; 32] = unhex(KEY).try_into().unwrap();
        assert!(blocks(&[]).is_empty());
        // No blocks: the tag is s.
        assert_eq!(poly1305(&key, &[])[..], key[16..]);
        assert_eq!(blocks(&[0u8; 32]), vec![Fe1305::pow2(128); 2]);
        // RFC 8439 appendix A.3 vector 1: an all-zero key gives an all-zero tag.
        assert_eq!(poly1305(&[0u8; 32], &[0u8; 64]), [0u8; 16]);
    }

    /// The radix-2^64 implementation against the field-arithmetic definition, on random inputs
    /// and on inputs chosen to exercise every carry and the final conditional subtraction.
    #[test]
    fn poly1305_matches_the_field_definition() {
        fn reference(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
            let r = Fe1305::from_bytes_le(&clamp_r(key[..16].try_into().unwrap()));
            let mut acc = Fe1305::ZERO;
            for c in blocks(msg) {
                acc = acc.add(&c).mul(&r);
            }
            let lo = u128::from_le_bytes(acc.to_bytes_le()[..16].try_into().unwrap());
            lo.wrapping_add(u128::from_le_bytes(key[16..].try_into().unwrap())).to_le_bytes()
        }
        let mut prg = crate::rng::Prg::new(&[0x13; 32], 5);
        for len in 0..200 {
            let key = prg.seed();
            let msg = prg.bytes(len);
            assert_eq!(poly1305(&key, &msg), reference(&key, &msg), "len {len}");
        }
        let extremes: [[u8; 32]; 4] = [
            [0xff; 32],
            [0; 32],
            {
                let mut k = [0xff; 32];
                k[16..].fill(0);
                k
            },
            {
                let mut k = [0u8; 32];
                k[0] = 2;
                k
            },
        ];
        for key in extremes {
            for fill in [0xffu8, 0x00, 0xfb, 0x01] {
                for len in [1usize, 15, 16, 17, 32, 48, 63, 64, 256] {
                    let msg = vec![fill; len];
                    assert_eq!(poly1305(&key, &msg), reference(&key, &msg), "fill {fill:#x} len {len}");
                }
            }
        }
        // RFC 8439 appendix A.3, vector 5: 2^130 - 5 worth of carries.
        let mut key = [0u8; 32];
        key[0] = 2;
        let mut want = [0u8; 16];
        want[0] = 3;
        assert_eq!(poly1305(&key, &[0xff; 16]), want);
    }
}
