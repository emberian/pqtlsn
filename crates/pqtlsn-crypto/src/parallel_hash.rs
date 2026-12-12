//! ParallelHash256 (NIST SP 800-185, section 6): a tree hash whose leaves are independent SHAKE256
//! calls, so a long input is hashed on every core. The MPC engine digests its vectors of MACs with
//! it ([`digest_u128s`]): the same 128-bit collision and 256-bit preimage strength as SHA3-256,
//! but no longer one sequential sponge over hundreds of megabytes per session.
//!
//! `ParallelHash256(X, B, L, S) = cSHAKE256(z, L, "ParallelHash", S)` with
//! `z = left_encode(B) || SHAKE256(X_0, 512) || .. || SHAKE256(X_(k-1), 512) || right_encode(k) ||
//! right_encode(L)`, `X_i` the `i`-th `B`-byte block of `X` (the last may be shorter) and `k =
//! ceil(|X| / B)`. Every leaf is a complete SHAKE256 input and `B` and `k` are in `z`, so the map from
//! `X` to `z` is injective: two inputs share a digest only through a SHAKE256 or cSHAKE256 collision.

use crate::platform;
use cshake::CShake256;
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// SP 800-185 `left_encode`: the byte count of `x`'s minimal big-endian encoding, then the bytes.
fn left_encode(x: u64, out: &mut Vec<u8>) {
    let b = x.to_be_bytes();
    let skip = b.iter().take(7).take_while(|v| **v == 0).count();
    out.push((8 - skip) as u8);
    out.extend_from_slice(&b[skip..]);
}

/// SP 800-185 `right_encode`: the bytes, then their count.
fn right_encode(x: u64, out: &mut Vec<u8>) {
    let b = x.to_be_bytes();
    let skip = b.iter().take(7).take_while(|v| **v == 0).count();
    out.extend_from_slice(&b[skip..]);
    out.push((8 - skip) as u8);
}

/// A leaf's chaining value, `SHAKE256(block, 512)`.
fn leaf(block: &[u8]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(block);
    let mut cv = [0u8; 64];
    h.finalize_xof().read(&mut cv);
    cv
}

/// The root over the chaining values `cvs` (each 64 bytes, in order) of `B`-byte leaves.
fn root(block: usize, cvs: &[[u8; 64]], s: &[u8], out: &mut [u8]) {
    let mut z = Vec::with_capacity(10 + 64 * cvs.len() + 20);
    left_encode(block as u64, &mut z);
    for cv in cvs {
        z.extend_from_slice(cv);
    }
    right_encode(cvs.len() as u64, &mut z);
    right_encode(8 * out.len() as u64, &mut z);
    let mut h = CShake256::new_with_function_name(b"ParallelHash", s);
    h.update(&z);
    h.finalize_xof().read(out);
}

/// `ParallelHash256(x, block, 8 * out.len(), s)`, one leaf after another.
///
/// # Panics
///
/// If `block` is zero.
pub fn parallel_hash256(x: &[u8], block: usize, s: &[u8], out: &mut [u8]) {
    assert!(block > 0, "ParallelHash block size");
    let cvs: Vec<[u8; 64]> = x.chunks(block).map(leaf).collect();
    root(block, &cvs, s, out);
}

/// Values per leaf of [`digest_u128s`]: `B` = 8192 bytes.
pub const DIGEST_LEAF_VALUES: usize = 512;

/// Leaves one worker thread hashes at least (1 MiB), so a short vector stays on one thread.
const LEAVES_PER_WORKER: usize = 128;

/// `ParallelHash256(le128(v(0)) || .. || le128(v(n - 1)), 8192, 256, s)`: the digest of a vector
/// of `n` 128-bit values (MACs, or keys plus the opened bits times `Delta`), produced leaf by leaf
/// from `v` on worker threads, without materializing the vector.
pub fn digest_u128s(s: &[u8], n: usize, v: impl Fn(usize) -> u128 + Sync) -> [u8; 32] {
    let leaves = n.div_ceil(DIGEST_LEAF_VALUES);
    let workers = platform::parallelism().min(leaves / LEAVES_PER_WORKER).max(1);
    let span = leaves.div_ceil(workers).max(1);
    let v = &v;
    let parts = platform::each((0..leaves).step_by(span), |first| {
        let mut buf = [0u8; 16 * DIGEST_LEAF_VALUES];
        (first..(first + span).min(leaves))
            .map(|l| {
                let (lo, hi) = (l * DIGEST_LEAF_VALUES, ((l + 1) * DIGEST_LEAF_VALUES).min(n));
                for (i, slot) in (lo..hi).zip(buf.chunks_exact_mut(16)) {
                    slot.copy_from_slice(&v(i).to_le_bytes());
                }
                let cv = leaf(&buf[..16 * (hi - lo)]);
                zeroize::Zeroize::zeroize(&mut buf);
                cv
            })
            .collect::<Vec<_>>()
    });
    let cvs: Vec<[u8; 64]> = parts.into_iter().flatten().collect();
    let mut out = [0u8; 32];
    root(16 * DIGEST_LEAF_VALUES, &cvs, s, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    /// NIST SP 800-185 ParallelHash256 samples 4 to 6 (`L = 512`, `B = 8`).
    #[test]
    fn sp800_185_samples() {
        let x: Vec<u8> = (0..3u8).flat_map(|i| (0..8u8).map(move |j| 16 * i + j)).collect();
        let mut out = [0u8; 64];
        parallel_hash256(&x, 8, b"", &mut out);
        assert_eq!(
            hex(&out),
            "bc1ef124da34495e948ead207dd9842235da432d2bbc54b4c110e64c451105531b7f2a3e0ce055c02805e7c2de1fb746af97a1dd01f43b824e31b87612410429"
        );
        parallel_hash256(&x, 8, b"Parallel Data", &mut out);
        assert_eq!(
            hex(&out),
            "cdf15289b54f6212b4bc270528b49526006dd9b54e2b6add1ef6900dda3963bb33a72491f236969ca8afaea29c682d47a393c065b38e29fae651a2091c833110"
        );
        let x: Vec<u8> = (0..6u8).flat_map(|i| (0..12u8).map(move |j| 16 * i + j)).collect();
        parallel_hash256(&x, 12, b"Parallel Data", &mut out);
        assert_eq!(
            hex(&out),
            "69d0fcb764ea055dd09334bc6021cb7e4b61348dff375da262671cdec3effa8d1b4568a6cce16b1cad946ddde27f6ce2b8dee4cd1b24851ebf00eb90d43813e9"
        );
    }

    /// [`digest_u128s`] is [`parallel_hash256`] of the values' bytes, on one worker and many, for
    /// lengths around the leaf and the per-worker boundaries.
    #[test]
    fn vector_digest_is_parallel_hash_of_the_bytes() {
        let v = |i: usize| (i as u128).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835) ^ 0x5a;
        for n in [0usize, 1, 511, 512, 513, 128 * 512, 128 * 512 + 1, 300 * 512 + 7] {
            let bytes: Vec<u8> = (0..n).flat_map(|i| v(i).to_le_bytes()).collect();
            let mut want = [0u8; 32];
            parallel_hash256(&bytes, 8192, b"pqtlsn/test", &mut want);
            assert_eq!(digest_u128s(b"pqtlsn/test", n, v), want, "{n} values");
        }
    }

    /// One flipped bit in any value changes the digest, wherever it sits (first, last, either side
    /// of a leaf boundary, every position of a short vector); so do the length and the
    /// customization.
    #[test]
    fn any_flipped_value_bit_changes_the_digest() {
        let v = |i: usize| (i as u128).wrapping_mul(0x2545_f491_4f6c_dd1d) ^ (1 << 100);
        for n in [1usize, 511, 512, 513, 1025] {
            let base = digest_u128s(b"t", n, v);
            let positions: Vec<usize> = if n < 1025 { (0..n).collect() } else { vec![0, 511, 512, 513, 1023, 1024] };
            for p in positions {
                for bit in [0u32, 63, 64, 127] {
                    let flipped = digest_u128s(b"t", n, |i| v(i) ^ (u128::from(i == p) << bit));
                    assert_ne!(flipped, base, "n = {n}, value {p}, bit {bit}");
                }
            }
            assert_ne!(digest_u128s(b"t", n + 1, v), base);
            assert_ne!(digest_u128s(b"u", n, v), base);
        }
        // A zero value appended is a different vector.
        assert_ne!(digest_u128s(b"t", 2, |i| u128::from(i == 0)), digest_u128s(b"t", 1, |_| 1));
    }
}
