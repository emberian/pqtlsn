//! `JortsKeccak256` Everyday80: a WOTS+C one-time signature under a Merkle tree of `2^h` leaves,
//! every hash a single Keccak-256 (`sol_keccak256`), `868 + 20 (h - 10)` bytes a signature, about
//! 60k compute units plus about 165 a level to verify on-chain.
//!
//! Taken from `qsag-core/src/jorts_keccak.rs` in `dregg-winter-workshop/qsag` at commit
//! `f76ab7226645fce9c2880fd01f734784ea7246bc` (2026-12-08; Apache-2.0 OR MIT): the profile
//! constants, the address encoding (`encode_keccak_adrs`), the digit extraction
//! (`extract_digits_ev80`) and the verifier (`verify_jorts_ev80_wire`), with the Keccak oracle
//! replaced by [`pqtlsn_wire::Keccak`] and the ping-pong chain buffers by a plain loop over the same
//! hash inputs. WOTS+C is Hülsing, Kudinov, Ronen and Yogev's (SPHINCS+C, IEEE S&P 2023, ePrint
//! 2022/778). The signer is `pqtlsn_sol_seat::jorts`.
//!
//! **The height.** qsag fixes `h = 10`; here the height is the key's, from 1 to [`MAX_HEIGHT`], and
//! the rest of the profile (`n`, `w`, `v`, `T`, the addresses) is qsag's unchanged. A seat account
//! records its key's height (`account::seat::HEIGHT`) and the program verifies with it.
//!
//! **What is proved, at every height.** qsag's Lean analysis
//! (`lean/Qsag/Protocol/Signing/JortsKeccakProfiles.lean`, §6) covers every height up to 32: the
//! classical rating is at least 159 bits, and the key-level QROM forgery advantage is below `2^-80`
//! at `2^37` queries of each kind when each query is charged to the leaf its address names
//! (`ev80_height_classical_159bit_and_qrom_80bit_bounds`, by `keyClassicalAdv_le_total` and
//! `keyQromAdv_le_padded`). Every hash input carries its address (the leaf in the key-pair field of
//! the chain, leaf, digest and binding calls; level and index in the tree's), which is what the
//! charging rests on. That charging is an argument about classical queries; for superposition
//! queries the 80-bit figure rests on the standard multi-target argument for addressed hashes, which
//! is not mechanized. The plain union over the `2^h` leaves gives more than `81 - h` bits at `2^37`
//! queries, more than 65 at [`SEAT_HEIGHT`] (`ev80_height_qrom_plain_union_bounds`). A key's
//! `pk_seed` is its own, so keys never share targets. With 160-bit hashes the profile is below the
//! 192- and 256-bit parameter sets NIST SP 800-208 approves for stateful hash-based signatures.
//!
//! **What it is for today.** The seat's endorsement is post-quantum; the seat's owner, the
//! submitter and the program's upgrade authority are Solana Ed25519 keys.
//!
//! Every hash is `Trunc_20(Keccak-256(A || pk_seed || M))` with the 16-byte address
//! `A = [profile | role | 0 0 | key_pair (4, LE) | idx1 (4, LE) | idx2 (4, LE)]`.
//! A signature is `leaf (4, LE) || ctr (4, LE) || salt (20) || 32 chain nodes (20 each) ||
//! h authentication siblings (20 each)`, bottom-up.
//!
//! Each leaf signs once. A notary seat keeps a journal of the leaves it used; the program keeps a
//! bitmap per seat key, so two signatures under one leaf are a fault it can check itself.

use pqtlsn_wire::{ct_eq, Keccak};

/// Profile byte of Everyday80 in every address.
pub const PROFILE_EV80: u8 = 1;
/// The tallest tree a key may have: `2^16` one-time leaves, a used-leaf bitmap of 8,192 bytes
/// (what one instruction may allocate with the rest of a seat account).
pub const MAX_HEIGHT: usize = 16;
/// The height of a seat process's key, plain or attested: 65,535 endorsements a key, so an
/// attested seat is not replaced for want of leaves, and a plain seat rotates for its expiry.
/// (A seat in a browser tab keeps a shorter tree: its key is made at each start and dies with
/// the tab, `seat/wasm`.)
pub const SEAT_HEIGHT: usize = 16;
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

/// Leaves of a key of `height`.
#[must_use]
pub const fn leaves(height: usize) -> usize {
    1 << height
}

/// Whether a key may have `height`: 1 to [`MAX_HEIGHT`].
#[must_use]
pub const fn valid_height(height: usize) -> bool {
    height >= 1 && height <= MAX_HEIGHT
}

/// Signature length under a key of `height`.
#[must_use]
pub const fn sig_len(height: usize) -> usize {
    4 + 4 + N + V * N + height * N
}

/// The longest signature: a key of [`MAX_HEIGHT`].
pub const MAX_SIG_LEN: usize = sig_len(MAX_HEIGHT);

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

/// Verify an Everyday80 signature on a 32-byte digest under `pk = pk_seed || pk_root`, a key of
/// `height`. Returns the leaf it used, which the caller must record as spent. `None` for a height
/// out of range or a signature of another length than [`sig_len`]`(height)`.
#[must_use]
pub fn verify<H: Keccak>(h: &H, pk: &[u8; PK_LEN], height: usize, digest: &[u8; 32], sig: &[u8]) -> Option<u32> {
    if !valid_height(height) || sig.len() != sig_len(height) {
        return None;
    }
    let pk_seed: &[u8; N] = pk[..N].try_into().ok()?;
    let leaf = u32::from_le_bytes(sig[0..4].try_into().ok()?);
    let ctr = u32::from_le_bytes(sig[4..8].try_into().ok()?);
    if leaf as usize >= leaves(height) || ctr >= MAX_GRIND {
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
    for level in 0..height {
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
        assert_eq!(sig_len(10), 868, "qsag's h = 10");
        assert_eq!(sig_len(SEAT_HEIGHT), 988);
        assert_eq!(MAX_SIG_LEN, 988);
        assert_eq!(leaves(MAX_HEIGHT) / 8, 8_192, "the bitmap of the tallest key");
        assert!(!valid_height(0) && valid_height(1) && valid_height(MAX_HEIGHT) && !valid_height(MAX_HEIGHT + 1));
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
