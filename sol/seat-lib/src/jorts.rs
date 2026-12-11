//! The `JortsKeccak256` Everyday80 signer: one key of `2^10` one-time leaves, each leaf signing
//! one 32-byte digest. The verifier and the hash inputs are [`pqtlsn_sol_wire::jorts`], which a
//! Solana program runs as is.
//!
//! Taken from `qsag-core/src/jorts_keccak.rs` in `dregg-winter-workshop/qsag` at commit
//! `f76ab7226645fce9c2880fd01f734784ea7246bc` (Apache-2.0 OR MIT): the single-party reference
//! key generation (`ref_wots_base`, `keccak_chain_steps`, `compress_wots_leaf`,
//! `build_merkle_material` with every leaf assigned) and the digest grinder
//! (`KeccakDigestGrinder`, here one hash per counter instead of four-way SIMD). The threshold
//! signers of that file are not taken: each notary seat signs with its own key.
//!
//! Which leaf signs is the caller's decision, and reusing one breaks the scheme: a seat records
//! every leaf it used before the signature leaves it ([`crate::release_key::JortsSeat`]).

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_wire::jorts::{self, Role, HEIGHT, LEAVES, MAX_GRIND, N, PK_LEN, SIG_LEN, V, W_STEPS};
use pqtlsn_wire::Keccak;
use zeroize::Zeroize;

/// An Everyday80 key: the secret seed and the whole public tree (`2^11 - 1` nodes of 20 bytes).
pub struct JortsKey {
    sk_seed: [u8; 32],
    pk_seed: [u8; N],
    /// `tree[level]` holds the `2^(10 - level)` nodes of that level; `tree[10][0]` is the root.
    tree: Vec<Vec<[u8; N]>>,
}

impl Drop for JortsKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
    }
}

impl JortsKey {
    /// The key of `sk_seed` (secret) and `pk_seed` (public, distinct per key). About a million
    /// Keccak-256 calls.
    #[must_use]
    pub fn generate(sk_seed: [u8; 32], pk_seed: [u8; N]) -> Self {
        let h = Keccak256;
        let leaves: Vec<[u8; N]> = (0..LEAVES as u32)
            .map(|leaf| {
                let mut endpoints = [0u8; V * N];
                for c in 0..V {
                    let base = chain_base(&sk_seed, &pk_seed, leaf, c as u32);
                    let ep = jorts::chain(&h, &pk_seed, leaf, c as u32, 0, W_STEPS, &base);
                    endpoints[c * N..(c + 1) * N].copy_from_slice(&ep);
                }
                jorts::leaf_digest(&h, &pk_seed, leaf, &endpoints)
            })
            .collect();
        let mut tree = vec![leaves];
        for level in 0..HEIGHT {
            let prev = &tree[level];
            let next = (0..prev.len() / 2).map(|p| jorts::tree_node(&h, &pk_seed, level as u32, p as u32, &prev[2 * p], &prev[2 * p + 1])).collect();
            tree.push(next);
        }
        Self { sk_seed, pk_seed, tree }
    }

    /// `pk_seed || pk_root`.
    #[must_use]
    pub fn public_key(&self) -> [u8; PK_LEN] {
        let mut pk = [0u8; PK_LEN];
        pk[..N].copy_from_slice(&self.pk_seed);
        pk[N..].copy_from_slice(&self.tree[HEIGHT][0]);
        pk
    }

    /// Sign `digest` with `leaf` under the per-signature `salt`. `None` if the leaf is out of
    /// range or no counter below the grinding bound reaches the target sum (probability about
    /// `exp(-2^24 / 6003)`). The signature is checked against the public key before it is returned.
    #[must_use]
    pub fn sign(&self, leaf: u32, digest: &[u8; 32], salt: &[u8; N]) -> Option<[u8; SIG_LEN]> {
        if leaf as usize >= LEAVES {
            return None;
        }
        let h = Keccak256;
        let pk = self.public_key();
        let binding = jorts::message_binding(&h, &pk, leaf, salt, digest);
        let mut d = [0u8; V];
        let ctr = (0..MAX_GRIND).find(|ctr| jorts::digits(&jorts::codeword(&h, &self.pk_seed, leaf, *ctr, &binding), &mut d))?;
        let mut sig = [0u8; SIG_LEN];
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
        for level in 0..HEIGHT {
            let sib = self.tree[level][((leaf as usize) >> level) ^ 1];
            sig[auth + level * N..auth + (level + 1) * N].copy_from_slice(&sib);
        }
        (jorts::verify(&h, &pk, digest, &sig) == Some(leaf)).then_some(sig)
    }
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

    fn key() -> &'static JortsKey {
        static K: OnceLock<JortsKey> = OnceLock::new();
        K.get_or_init(|| JortsKey::generate([7; 32], [9; N]))
    }

    /// Cross-implementation known answer, against the workshop's `qsag-core` at f76ab722 (the
    /// code this was copied from): `jorts_keccak_reference_keygen(Ev80_1TX, [0x11; 32], [0x22; 20],
    /// 1024)` gives this public key, and `verify_jorts_ev80_wire` there accepts this signature at
    /// leaf 7 and refuses it with one bit flipped (checked 2026-12-09 by a scratch program depending
    /// on qsag-core; pqtlsn keeps no path dependency on it). Pinned here: the key and the SHA3-256
    /// of the signature, which is deterministic in key, leaf, digest and salt.
    #[test]
    fn matches_the_workshop_reference_implementation() {
        let k = JortsKey::generate([0x11; 32], [0x22; N]);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&k.public_key()), "222222222222222222222222222222222222222249906a82f430c653f65e01ab80f180a66090479e");
        let sig = k.sign(7, &[0x33; 32], &[0x44; N]).unwrap();
        assert_eq!(hex(&pqtlsn_crypto::keccak::sha3_256(&sig)), "69838cebaf09b0eb355a8ccb7ecd7c773ce2fcb720e4f86bda5ddcf65d70c976");
        assert_eq!(pqtlsn_sol_wire::jorts::verify(&Keccak256, &k.public_key(), &[0x33; 32], &sig), Some(7));
    }

    #[test]
    fn sign_verify_and_tamper() {
        let (k, h) = (key(), Keccak256);
        let pk = k.public_key();
        let d = [0x42; 32];
        for leaf in [0, 1, 513, 1023] {
            let sig = k.sign(leaf, &d, &[leaf as u8; N]).unwrap();
            assert_eq!(jorts::verify(&h, &pk, &d, &sig), Some(leaf));
            // Another digest, another key, any flipped byte: refused.
            assert_eq!(jorts::verify(&h, &pk, &[0x43; 32], &sig), None);
            let other = JortsKey::generate([8; 32], [9; N]).public_key();
            assert_eq!(jorts::verify(&h, &other, &d, &sig), None);
            for i in (0..SIG_LEN).step_by(37).chain([0, 4, 8, SIG_LEN - 1]) {
                let mut s = sig;
                s[i] ^= 0x10;
                assert_eq!(jorts::verify(&h, &pk, &d, &s), None, "leaf {leaf} byte {i}");
            }
        }
        assert!(k.sign(1024, &d, &[0; N]).is_none());
    }

    #[test]
    fn a_signature_moved_to_another_leaf_fails() {
        let (k, h) = (key(), Keccak256);
        let pk = k.public_key();
        let d = [1; 32];
        let mut s = k.sign(5, &d, &[3; N]).unwrap();
        s[0..4].copy_from_slice(&6u32.to_le_bytes());
        assert_eq!(jorts::verify(&h, &pk, &d, &s), None);
    }
}
