//! The `JortsKeccak256` Everyday80 signer: one key of `2^h` one-time leaves, each leaf signing
//! one 32-byte digest. The verifier and the hash inputs are [`pqtlsn_sol_wire::jorts`], which a
//! Solana program runs as is.
//!
//! Taken from `qsag-core/src/jorts_keccak.rs` in `dregg-winter-workshop/qsag` at commit
//! `f76ab7226645fce9c2880fd01f734784ea7246bc` (Apache-2.0 OR MIT): the single-party reference
//! key generation (`ref_wots_base`, `keccak_chain_steps`, `compress_wots_leaf`,
//! `build_merkle_material` with every leaf assigned) and the digest grinder
//! (`KeccakDigestGrinder`, here one hash per counter instead of four-way SIMD). The threshold
//! signers of that file are not taken: each notary seat signs with its own key. The height is the
//! key's (qsag's is 10; [`pqtlsn_sol_wire::jorts`] says what it does to the bound).
//!
//! Key generation is about `1,026 · 2^h` Keccak-256 calls (the leaves; the tree above them is
//! `2^h` more), spread over the machine's threads. The public tree is the key's only state besides
//! the seed: [`JortsKey::leaf_digests`] gives its leaves and [`JortsKey::from_leaves`] takes them
//! back, rebuilding the levels above (`2^h` calls), so a process that keeps them need not make the
//! key again (`crate::release_key::cached_key`). Leaves from anywhere else cannot make a key sign
//! wrongly: every signature is checked against the key's root before it is returned, and that root
//! is the one the seat account pins.
//!
//! Which leaf signs is the caller's decision, and reusing one breaks the scheme: a seat records
//! every leaf it used before the signature leaves it ([`crate::release_key::JortsSeat`]).

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_wire::jorts::{self, Role, MAX_GRIND, N, PK_LEN, V, W_STEPS};
use pqtlsn_wire::Keccak;
use zeroize::Zeroize;

/// An Everyday80 key: the secret seed and the whole public tree (`2^(h+1) - 1` nodes of 20 bytes:
/// 2.6 MB at height 16).
pub struct JortsKey {
    sk_seed: [u8; 32],
    pk_seed: [u8; N],
    height: usize,
    /// `tree[level]` holds the `2^(h - level)` nodes of that level; `tree[h][0]` is the root.
    tree: Vec<Vec<[u8; N]>>,
}

impl Drop for JortsKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
    }
}

impl JortsKey {
    /// The key of `sk_seed` (secret) and `pk_seed` (public, distinct per key) with `2^height`
    /// leaves; `height` from 1 to [`jorts::MAX_HEIGHT`] (panics otherwise). About `1,026 · 2^h`
    /// Keccak-256 calls, on every thread the machine has (one in a browser tab).
    #[must_use]
    pub fn generate(sk_seed: [u8; 32], pk_seed: [u8; N], height: usize) -> Self {
        Self::generate_on(sk_seed, pk_seed, height, threads())
    }

    /// [`Self::generate`] on at most `threads` threads.
    #[must_use]
    pub fn generate_on(sk_seed: [u8; 32], pk_seed: [u8; N], height: usize, threads: usize) -> Self {
        assert!(jorts::valid_height(height), "a Jorts key's height is 1 to {}", jorts::MAX_HEIGHT);
        let n = jorts::leaves(height);
        let mut leaves = vec![[0u8; N]; n];
        let fill = |from: usize, out: &mut [[u8; N]]| {
            for (i, l) in out.iter_mut().enumerate() {
                *l = leaf_of(&sk_seed, &pk_seed, (from + i) as u32);
            }
        };
        let threads = threads.clamp(1, n);
        if threads <= 1 {
            fill(0, &mut leaves);
        } else {
            let per = n.div_ceil(threads);
            std::thread::scope(|s| {
                for (k, part) in leaves.chunks_mut(per).enumerate() {
                    s.spawn(move || fill(k * per, part));
                }
            });
        }
        Self::over(sk_seed, pk_seed, height, leaves)
    }

    /// The key of `sk_seed` and `pk_seed` from its `2^height` leaf digests ([`Self::leaf_digests`]
    /// of the same key), the levels above rebuilt; `None` for a height out of range or another
    /// number of leaves. Nothing checks the leaves against the seed here: a key made from leaves
    /// that are not its own has another root, which no seat account of the seed's key pins, and
    /// signs nothing that verifies under the right one ([`Self::sign`] checks every signature).
    #[must_use]
    pub fn from_leaves(sk_seed: [u8; 32], pk_seed: [u8; N], height: usize, leaves: Vec<[u8; N]>) -> Option<Self> {
        (jorts::valid_height(height) && leaves.len() == jorts::leaves(height)).then(|| Self::over(sk_seed, pk_seed, height, leaves))
    }

    fn over(sk_seed: [u8; 32], pk_seed: [u8; N], height: usize, leaves: Vec<[u8; N]>) -> Self {
        let h = Keccak256;
        let mut tree = vec![leaves];
        for level in 0..height {
            let prev = &tree[level];
            let next = (0..prev.len() / 2).map(|p| jorts::tree_node(&h, &pk_seed, level as u32, p as u32, &prev[2 * p], &prev[2 * p + 1])).collect();
            tree.push(next);
        }
        Self { sk_seed, pk_seed, height, tree }
    }

    /// The tree's height: `2^height` leaves.
    #[must_use]
    pub fn height(&self) -> usize {
        self.height
    }

    /// The `2^height` leaf digests, in order: the public tree's bottom level.
    #[must_use]
    pub fn leaf_digests(&self) -> &[[u8; N]] {
        &self.tree[0]
    }

    /// `pk_seed || pk_root`.
    #[must_use]
    pub fn public_key(&self) -> [u8; PK_LEN] {
        let mut pk = [0u8; PK_LEN];
        pk[..N].copy_from_slice(&self.pk_seed);
        pk[N..].copy_from_slice(&self.tree[self.height][0]);
        pk
    }

    /// Sign `digest` with `leaf` under the per-signature `salt`: [`jorts::sig_len`] of the key's
    /// height. `None` if the leaf is out of range or no counter below the grinding bound reaches
    /// the target sum (probability about `exp(-2^24 / 6003)`). The signature is checked against the
    /// public key before it is returned.
    #[must_use]
    pub fn sign(&self, leaf: u32, digest: &[u8; 32], salt: &[u8; N]) -> Option<Vec<u8>> {
        if leaf as usize >= jorts::leaves(self.height) {
            return None;
        }
        let h = Keccak256;
        let pk = self.public_key();
        let binding = jorts::message_binding(&h, &pk, leaf, salt, digest);
        let mut d = [0u8; V];
        let ctr = (0..MAX_GRIND).find(|ctr| jorts::digits(&jorts::codeword(&h, &self.pk_seed, leaf, *ctr, &binding), &mut d))?;
        let mut sig = vec![0u8; jorts::sig_len(self.height)];
        sig[0..4].copy_from_slice(&leaf.to_le_bytes());
        sig[4..8].copy_from_slice(&ctr.to_le_bytes());
        sig[8..8 + N].copy_from_slice(salt);
        for c in 0..V {
            let mut base = chain_base(&self.sk_seed, &self.pk_seed, leaf, c as u32);
            let node = jorts::chain(&h, &self.pk_seed, leaf, c as u32, 0, usize::from(d[c]), &base);
            base.zeroize();
            sig[8 + N + c * N..8 + N + (c + 1) * N].copy_from_slice(&node);
        }
        let auth = 8 + N + V * N;
        for level in 0..self.height {
            let sib = self.tree[level][((leaf as usize) >> level) ^ 1];
            sig[auth + level * N..auth + (level + 1) * N].copy_from_slice(&sib);
        }
        (jorts::verify(&h, &pk, self.height, digest, &sig) == Some(leaf)).then_some(sig)
    }
}

/// The threads key generation spreads over: the machine's, one where there are none (a browser
/// tab's wasm).
fn threads() -> usize {
    if cfg!(target_arch = "wasm32") {
        1
    } else {
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
    }
}

/// Leaf `leaf`'s digest: its 32 chains walked from their secret starts to their ends, compressed.
fn leaf_of(sk_seed: &[u8; 32], pk_seed: &[u8; N], leaf: u32) -> [u8; N] {
    let h = Keccak256;
    let mut endpoints = [0u8; V * N];
    for c in 0..V {
        let mut base = chain_base(sk_seed, pk_seed, leaf, c as u32);
        let ep = jorts::chain(&h, pk_seed, leaf, c as u32, 0, W_STEPS, &base);
        base.zeroize();
        endpoints[c * N..(c + 1) * N].copy_from_slice(&ep);
    }
    jorts::leaf_digest(&h, pk_seed, leaf, &endpoints)
}

/// The secret start of chain `c` of `leaf`: `Trunc_20(Keccak-256(A(WotsPrf, leaf, c) || pk_seed ||
/// sk_seed))`.
fn chain_base(sk_seed: &[u8; 32], pk_seed: &[u8; N], leaf: u32, c: u32) -> [u8; N] {
    let mut o = Keccak256.hashv(&[&jorts::adrs(Role::WotsPrf, leaf, c, 0), pk_seed, sk_seed]);
    let mut b = [0u8; N];
    b.copy_from_slice(&o[..N]);
    o.zeroize();
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    /// A key of a seat process's height ([`jorts::SEAT_HEIGHT`], 65,536 leaves), made once.
    fn key() -> &'static JortsKey {
        static K: OnceLock<JortsKey> = OnceLock::new();
        K.get_or_init(|| JortsKey::generate([7; 32], [9; N], jorts::SEAT_HEIGHT))
    }

    /// Cross-implementation known answer, against the workshop's `qsag-core` at f76ab722 (the
    /// code this was copied from): `jorts_keccak_reference_keygen(Ev80_1TX, [0x11; 32], [0x22; 20],
    /// 1024)` gives this public key, and `verify_jorts_ev80_wire` there accepts this signature at
    /// leaf 7 and refuses it with one bit flipped (checked 2026-12-09 by a scratch program depending
    /// on qsag-core; pqtlsn keeps no path dependency on it). Pinned here: the key and the SHA3-256
    /// of the signature, which is deterministic in key, leaf, digest and salt. qsag's height is 10.
    #[test]
    fn matches_the_workshop_reference_implementation() {
        let k = JortsKey::generate([0x11; 32], [0x22; N], 10);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&k.public_key()), "222222222222222222222222222222222222222249906a82f430c653f65e01ab80f180a66090479e");
        let sig = k.sign(7, &[0x33; 32], &[0x44; N]).unwrap();
        assert_eq!(hex(&pqtlsn_crypto::keccak::sha3_256(&sig)), "69838cebaf09b0eb355a8ccb7ecd7c773ce2fcb720e4f86bda5ddcf65d70c976");
        assert_eq!(jorts::verify(&Keccak256, &k.public_key(), 10, &[0x33; 32], &sig), Some(7));
    }

    /// The leaves spread over threads are the leaves made one by one, in order (no chunk shifted).
    #[test]
    fn threaded_key_generation_is_the_sequential_one() {
        let (sk, pk) = ([3; 32], [4; N]);
        let k = JortsKey::generate(sk, pk, 9);
        let one_by_one: Vec<[u8; N]> = (0..jorts::leaves(9) as u32).map(|l| leaf_of(&sk, &pk, l)).collect();
        assert_eq!(k.leaf_digests(), &one_by_one[..]);
    }

    /// At the seat's height: the first, a middle and the last leaf sign and verify, with
    /// signatures of `sig_len(16)` = 988 bytes; another digest, another key, another height or
    /// any flipped byte is refused; a leaf past the tree signs nothing.
    #[test]
    fn sign_verify_and_tamper() {
        let (k, h) = (key(), Keccak256);
        let height = jorts::SEAT_HEIGHT;
        let pk = k.public_key();
        let d = [0x42; 32];
        let last = jorts::leaves(height) as u32 - 1;
        let other = JortsKey::generate([8; 32], [9; N], height).public_key();
        for leaf in [0, 1, last / 2 + 1, last] {
            let sig = k.sign(leaf, &d, &[leaf as u8; N]).unwrap();
            assert_eq!(sig.len(), 988);
            assert_eq!(jorts::verify(&h, &pk, height, &d, &sig), Some(leaf));
            assert_eq!(jorts::verify(&h, &pk, height, &[0x43; 32], &sig), None);
            assert_eq!(jorts::verify(&h, &other, height, &d, &sig), None);
            assert_eq!(jorts::verify(&h, &pk, height - 1, &d, &sig[..jorts::sig_len(height - 1)]), None, "read as a shorter tree");
            assert_eq!(jorts::verify(&h, &pk, height, &d, &sig[..sig.len() - 1]), None, "short");
            for i in (0..sig.len()).step_by(37).chain([0, 4, 8, sig.len() - 1]) {
                let mut s = sig.clone();
                s[i] ^= 0x10;
                assert_eq!(jorts::verify(&h, &pk, height, &d, &s), None, "leaf {leaf} byte {i}");
            }
        }
        assert!(k.sign(last + 1, &d, &[0; N]).is_none());
    }

    /// A key rebuilt from its leaf digests is the key: the same root, the same signatures.
    #[test]
    fn a_key_from_its_leaves_is_the_key() {
        let k = JortsKey::generate([5; 32], [6; N], 8);
        let again = JortsKey::from_leaves([5; 32], [6; N], 8, k.leaf_digests().to_vec()).unwrap();
        assert_eq!(again.public_key(), k.public_key());
        assert_eq!(again.sign(200, &[1; 32], &[2; N]), k.sign(200, &[1; 32], &[2; N]));
        assert!(JortsKey::from_leaves([5; 32], [6; N], 9, k.leaf_digests().to_vec()).is_none(), "another count");
        // Another key's leaves: another root, and the seed's leaves sign nothing under it.
        let mut wrong = k.leaf_digests().to_vec();
        wrong[3][0] ^= 1;
        let bad = JortsKey::from_leaves([5; 32], [6; N], 8, wrong).unwrap();
        assert_ne!(bad.public_key(), k.public_key());
        assert!(bad.sign(3, &[1; 32], &[2; N]).is_none(), "its own leaf no longer opens its root");
    }

    /// Key generation's time at heights 10 and 16 on one thread, two (a 2-vCPU TD's shape) and
    /// every thread here; a signature's. Printed (run with `--ignored --nocapture`, release).
    #[test]
    #[ignore = "a measurement"]
    fn measure_key_generation() {
        let all = threads();
        for height in [10, jorts::SEAT_HEIGHT] {
            for t in [1, 2, all] {
                let start = std::time::Instant::now();
                let k = JortsKey::generate_on([1; 32], [2; N], height, t);
                let made = start.elapsed();
                let start = std::time::Instant::now();
                let sig = k.sign(3, &[4; 32], &[5; N]).unwrap();
                eprintln!("height {height}, {t} threads: keygen {made:?}; one signature {:?}, {} B", start.elapsed(), sig.len());
            }
        }
    }

    #[test]
    fn a_signature_moved_to_another_leaf_fails() {
        let (k, h) = (key(), Keccak256);
        let pk = k.public_key();
        let d = [1; 32];
        let mut s = k.sign(5, &d, &[3; N]).unwrap();
        s[0..4].copy_from_slice(&6u32.to_le_bytes());
        assert_eq!(jorts::verify(&h, &pk, jorts::SEAT_HEIGHT, &d, &s), None);
    }
}
