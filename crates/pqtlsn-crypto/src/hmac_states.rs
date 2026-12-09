//! HMAC-SHA-256 split at its keyed chaining values, for a key schedule that opens the inner state.
//!
//! `HMAC(k, m) = f*(IV2(k), f*(IV1(k), m))`, where `IV1(k) = f(H0, kpad(k) xor ipad)` and
//! `IV2(k) = f(H0, kpad(k) xor opad)` are the chaining values after the first block (RFC 2104;
//! `f` the SHA-256 compression function, `f*` Merkle-Damgard continuation with the padding of a
//! message whose first 64 bytes were the key block). The MPC engines open `IV1` of each secret key
//! to every party and keep `IV2` inside the computation; every party then computes the inner hash
//! [`inner`] locally, and the computation does only [`outer`]. Why that is safe, and what is
//! assumed of SHA-256, is in `pqtlsn_mpc::session`'s key-schedule notes (random-oracle model for
//! `f`, as Garble-then-Prove, ePrint 2023/964, §5 and App. E).

use crate::sha2::{compress256, sha256};
use zeroize::Zeroize;

const H0: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/// `(IV1(k), IV2(k))` for a key of at most 64 bytes (longer keys are hashed first, RFC 2104).
#[must_use]
pub fn key_states(key: &[u8]) -> ([u32; 8], [u32; 8]) {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut states = [H0, H0];
    for (s, pad) in states.iter_mut().zip([0x36u8, 0x5c]) {
        let mut block = k.map(|b| b ^ pad);
        compress256(s, &block);
        block.zeroize();
    }
    k.zeroize();
    (states[0], states[1])
}

/// SHA-256 of `first_block || m` given `state = f(H0, first_block)`.
#[must_use]
pub fn finish(state: &[u32; 8], m: &[u8]) -> [u8; 32] {
    let mut s = *state;
    let total = 64 + m.len();
    let mut tail = m.to_vec();
    tail.push(0x80);
    while tail.len() % 64 != 56 {
        tail.push(0);
    }
    tail.extend_from_slice(&(8 * total as u64).to_be_bytes());
    for block in tail.chunks_exact(64) {
        compress256(&mut s, block.try_into().unwrap());
    }
    tail.zeroize();
    let mut out = [0u8; 32];
    for (o, w) in out.chunks_exact_mut(4).zip(s) {
        o.copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// The inner hash `SHA-256(kpad(k) xor ipad || m)` from the opened `IV1(k)`.
#[must_use]
pub fn inner(iv1: &[u32; 8], m: &[u8]) -> [u8; 32] {
    finish(iv1, m)
}

/// `HMAC(k, m)` from `IV2(k)` and the inner hash: the one compression left in the computation.
#[must_use]
pub fn outer(iv2: &[u32; 8], inner_digest: &[u8; 32]) -> [u8; 32] {
    finish(iv2, inner_digest)
}

/// A chaining value as the 32 big-endian bytes of its words.
#[must_use]
pub fn state_bytes(s: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (o, w) in out.chunks_exact_mut(4).zip(s) {
        o.copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// The inverse of [`state_bytes`].
#[must_use]
pub fn state_from_bytes(b: &[u8; 32]) -> [u32; 8] {
    core::array::from_fn(|i| u32::from_be_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{hkdf_expand_label, hkdf_label, hmac, HashAlg};

    /// The split equals HMAC for key and message lengths across block boundaries, and RFC 4231
    /// test case 2 is reproduced through it.
    #[test]
    fn split_hmac_equals_hmac() {
        for kl in [0usize, 1, 20, 32, 63, 64, 65, 131] {
            let key: Vec<u8> = (0..kl).map(|i| (i * 7 + 3) as u8).collect();
            let (i1, i2) = key_states(&key);
            for ml in [0usize, 1, 32, 54, 55, 56, 63, 64, 65, 119, 200] {
                let m: Vec<u8> = (0..ml).map(|i| (i * 13 + kl) as u8).collect();
                assert_eq!(outer(&i2, &inner(&i1, &m)).to_vec(), hmac(HashAlg::Sha256, &key, &[&m]), "key {kl} msg {ml}");
            }
        }
        let (i1, i2) = key_states(b"Jefe");
        let tag = outer(&i2, &inner(&i1, b"what do ya want for nothing?"));
        assert_eq!(tag[..4], [0x5b, 0xdc, 0xc1, 0x46]);
        assert_eq!(tag[28..], [0x64, 0xec, 0x38, 0x43]);
        assert_eq!(state_from_bytes(&state_bytes(&i1)), i1);
    }

    /// An Expand-Label through the split, as the key schedule computes it.
    #[test]
    fn expand_label_through_the_split() {
        let secret = [0x5au8; 32];
        let th = [0x11u8; 32];
        let (i1, i2) = key_states(&secret);
        let mut info = hkdf_label(32, "c hs traffic", &th);
        info.push(1);
        let got = outer(&i2, &inner(&i1, &info));
        assert_eq!(got.to_vec(), hkdf_expand_label(HashAlg::Sha256, &secret, "c hs traffic", &th, 32));
    }
}
