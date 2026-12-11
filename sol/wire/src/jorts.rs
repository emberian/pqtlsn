//! `JortsKeccak256` Everyday80: a WOTS+C one-time signature under a Merkle tree of `2^10` leaves,
//! every hash a single Keccak-256 (`sol_keccak256`), 868-byte signatures that fit one Solana
//! transaction, about 70-85k compute units to verify on-chain.
//!
//! Taken from `qsag-core/src/jorts_keccak.rs` in `dregg-winter-workshop/qsag` at commit
//! `f76ab7226645fce9c2880fd01f734784ea7246bc` (2026-12-08; Apache-2.0 OR MIT): the profile
//! constants, the address encoding (`encode_keccak_adrs`), the digit extraction
//! (`extract_digits_ev80`) and the verifier (`verify_jorts_ev80_wire`), with the Keccak oracle
//! replaced by [`pqtlsn_wire::Keccak`] and the ping-pong chain buffers by a plain loop over the same
//! hash inputs. The Lean security analysis of the profile (`>= 159`-bit classical, `>= 80`-bit
//! quantum) is qsag's (`lean/Qsag/Protocol/Signing/JortsKeccakProfiles.lean`), not repeated here.
//! WOTS+C is Hülsing, Kudinov, Ronen and Yogev's (SPHINCS+C, IEEE S&P 2023, ePrint 2022/778). With
//! 160-bit hashes and an 80-bit quantum rating the profile is below the 192- and 256-bit parameter
//! sets NIST SP 800-208 approves for stateful hash-based signatures.
//! The signer is `pqtlsn_crypto::jorts`.
//!
//! Every hash is `Trunc_20(Keccak-256(A || pk_seed || M))` with the 16-byte address
//! `A = [profile | role | 0 0 | key_pair (4, LE) | idx1 (4, LE) | idx2 (4, LE)]`.
//! A signature is `leaf (4, LE) || ctr (4, LE) || salt (20) || 32 chain nodes (20 each) ||
//! 10 authentication siblings (20 each)`, bottom-up.
//!
//! Each leaf signs once. A notary seat keeps a journal of the leaves it used; the program keeps a
//! bitmap per seat key, so two signatures under one leaf are a fault it can check itself.

use pqtlsn_wire::{ct_eq, Keccak};

/// Profile byte of Everyday80 in every address.
pub const PROFILE_EV80: u8 = 1;
/// Tree height: `2^10` one-time leaves per key.
pub const HEIGHT: usize = 10;
/// Leaves per key.
pub const LEAVES: usize = 1 << HEIGHT;
/// Hash output length `n`.
pub const N: usize = 20;
/// Winternitz parameter `w`.
pub const W: usize = 32;
/// Chain steps from secret to public endpoint.
pub const W_STEPS: usize = W - 1;
/// Chains `v`.
pub const V: usize = 32;
/// The codeword's digits must sum to this.
pub const TARGET_SUM: usize = 640;
/// Signer's grinding bound on the counter.
pub const MAX_GRIND: u32 = 1 << 24;
/// Public key: `pk_seed (20) || pk_root (20)`.
pub const PK_LEN: usize = 2 * N;
/// Signature length.
pub const SIG_LEN: usize = 4 + 4 + N + V * N + HEIGHT * N;

/// Role byte at offset 1 of an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    WotsPrf = 0,
    WotsChainF = 1,
    WotsLeafPk = 2,
    MerkleTree = 3,
    DigestGrind = 4,
    MsgBind = 5,
}

/// The 16-byte address of an Everyday80 hash call.
#[must_use]
pub const fn adrs(role: Role, key_pair: u32, idx1: u32, idx2: u32) -> [u8; 16] {
    let kp = key_pair.to_le_bytes();
    let a = idx1.to_le_bytes();
    let b = idx2.to_le_bytes();
    [PROFILE_EV80, role as u8, 0, 0, kp[0], kp[1], kp[2], kp[3], a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]
}

/// The 32 base-32 digits of a 20-byte codeword; `true` iff they sum to [`TARGET_SUM`].
#[must_use]
pub fn digits(codeword: &[u8; N], out: &mut [u8; V]) -> bool {
    let mut sum = 0usize;
    for g in 0..4 {
        let mut b = [0u8; 8];
        b[..5].copy_from_slice(&codeword[5 * g..5 * g + 5]);
        let bits = u64::from_le_bytes(b);
        for k in 0..8 {
            let d = ((bits >> (5 * k)) & 0x1f) as u8;
            out[8 * g + k] = d;
            sum += usize::from(d);
        }
    }
    sum == TARGET_SUM
}

/// `Keccak-256(A(MsgBind, leaf) || pk_seed || pk_root || salt || digest)`.
#[must_use]
pub fn message_binding<H: Keccak>(h: &H, pk: &[u8; PK_LEN], leaf: u32, salt: &[u8; N], digest: &[u8; 32]) -> [u8; 32] {
    h.hashv(&[&adrs(Role::MsgBind, leaf, 0, 0), pk, salt, digest])
}

/// The codeword for counter `ctr`: `Trunc_20(Keccak-256(A(DigestGrind, leaf, 0, ctr) || pk_seed ||
/// binding))`.
#[must_use]
pub fn codeword<H: Keccak>(h: &H, pk_seed: &[u8; N], leaf: u32, ctr: u32, binding: &[u8; 32]) -> [u8; N] {
    trunc(&h.hashv(&[&adrs(Role::DigestGrind, leaf, 0, ctr), pk_seed, binding]))
}

/// Advance chain `c` of `leaf` from step `from` to step `to`.
#[must_use]
pub fn chain<H: Keccak>(h: &H, pk_seed: &[u8; N], leaf: u32, c: u32, from: usize, to: usize, node: &[u8; N]) -> [u8; N] {
    let mut buf = [0u8; 16 + 2 * N];
    buf[..16].copy_from_slice(&adrs(Role::WotsChainF, leaf, c, 0));
    buf[16..16 + N].copy_from_slice(pk_seed);
    buf[16 + N..].copy_from_slice(node);
    for step in from..to {
        buf[12..16].copy_from_slice(&(step as u32).to_le_bytes());
        let o = h.hash(&buf);
        buf[16 + N..].copy_from_slice(&o[..N]);
    }
    trunc(&buf[16 + N..])
}

/// A leaf from its 32 chain endpoints: `Trunc_20(Keccak-256(A(WotsLeafPk, leaf) || pk_seed ||
/// endpoints))`.
#[must_use]
pub fn leaf_digest<H: Keccak>(h: &H, pk_seed: &[u8; N], leaf: u32, endpoints: &[u8; V * N]) -> [u8; N] {
    trunc(&h.hashv(&[&adrs(Role::WotsLeafPk, leaf, 0, 0), pk_seed, endpoints]))
}

/// The parent at `level + 1`, index `parent`, of two nodes at `level`.
#[must_use]
pub fn tree_node<H: Keccak>(h: &H, pk_seed: &[u8; N], level: u32, parent: u32, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    trunc(&h.hashv(&[&adrs(Role::MerkleTree, 0, level, parent), pk_seed, left, right]))
}

fn trunc(b: &[u8]) -> [u8; N] {
    let mut o = [0u8; N];
    o.copy_from_slice(&b[..N]);
    o
}

/// Verify an Everyday80 signature on a 32-byte digest under `pk = pk_seed || pk_root`. Returns the
/// leaf it used, which the caller must record as spent.
#[must_use]
pub fn verify<H: Keccak>(h: &H, pk: &[u8; PK_LEN], digest: &[u8; 32], sig: &[u8; SIG_LEN]) -> Option<u32> {
    let pk_seed: &[u8; N] = pk[..N].try_into().ok()?;
    let leaf = u32::from_le_bytes(sig[0..4].try_into().ok()?);
    let ctr = u32::from_le_bytes(sig[4..8].try_into().ok()?);
    if leaf as usize >= LEAVES || ctr >= MAX_GRIND {
        return None;
    }
    let salt: &[u8; N] = sig[8..8 + N].try_into().ok()?;
    let cw = codeword(h, pk_seed, leaf, ctr, &message_binding(h, pk, leaf, salt, digest));
    let mut d = [0u8; V];
    if !digits(&cw, &mut d) {
        return None;
    }
    let mut endpoints = [0u8; V * N];
    let nodes = &sig[8 + N..8 + N + V * N];
    for c in 0..V {
        let node: &[u8; N] = nodes[c * N..(c + 1) * N].try_into().ok()?;
        let ep = chain(h, pk_seed, leaf, c as u32, usize::from(d[c]), W_STEPS, node);
        endpoints[c * N..(c + 1) * N].copy_from_slice(&ep);
    }
    let mut cur = leaf_digest(h, pk_seed, leaf, &endpoints);
    let auth = &sig[8 + N + V * N..];
    for level in 0..HEIGHT {
        let sib: &[u8; N] = auth[level * N..(level + 1) * N].try_into().ok()?;
        let parent = leaf >> (level + 1);
        cur = if (leaf >> level) & 1 == 0 {
            tree_node(h, pk_seed, level as u32, parent, &cur, sib)
        } else {
            tree_node(h, pk_seed, level as u32, parent, sib, &cur)
        };
    }
    ct_eq(&cur, &pk[N..]).then_some(leaf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_qsag() {
        assert_eq!(SIG_LEN, 868);
        assert_eq!(PK_LEN, 40);
        assert_eq!(V * W_STEPS - TARGET_SUM, 352);
    }

    #[test]
    fn digit_extraction() {
        // All-ones codeword: every digit 31, sum 992.
        let mut d = [0u8; V];
        assert!(!digits(&[0xff; N], &mut d));
        assert!(d.iter().all(|x| *x == 31));
        // 20 digits of 31 and one of 20 and eleven of 0 sum to 640.
        let mut want = [0u8; V];
        want[..20].fill(31);
        want[20] = 20;
        let mut cw = [0u8; N];
        for (i, x) in want.iter().enumerate() {
            for b in 0..5 {
                if (x >> b) & 1 == 1 {
                    cw[(5 * i + b) / 8] |= 1 << ((5 * i + b) % 8);
                }
            }
        }
        assert!(digits(&cw, &mut d));
        assert_eq!(d, want);
    }
}
