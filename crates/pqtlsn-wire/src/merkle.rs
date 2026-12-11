//! A Merkle tree of the RFC 6962 shape (`MTH`: the left subtree holds the largest power of two
//! strictly below the leaf count), built leaf by leaf with a frontier of at most `D` hashes, so
//! the program can stream leaves across transactions and keep only the frontier in an account.
//!
//! Inner node: `Keccak-256("pqtlsn/node" || left || right)`. Leaves are domain-separated by their
//! own encoders ([`crate::records`]), never with this prefix. The root of the empty tree is all
//! zero.

use crate::Keccak;

/// Domain of an inner node.
pub const NODE_DOMAIN: &[u8] = b"pqtlsn/node";

#[must_use]
pub fn node<H: Keccak>(h: &H, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    h.hashv(&[NODE_DOMAIN, left, right])
}

/// The frontier of a tree of up to `2^D - 1` leaves: `slot[b]` is the root of a perfect subtree
/// of `2^b` leaves when bit `b` of `count` is set. Its byte form ([`Frontier::to_bytes`]) is what
/// an account stores: `count (4, LE) || D x 32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Frontier<const D: usize> {
    count: u32,
    slot: [[u8; 32]; D],
}

impl<const D: usize> Default for Frontier<D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const D: usize> Frontier<D> {
    /// Length of [`Frontier::to_bytes`].
    pub const BYTES: usize = 4 + 32 * D;

    #[must_use]
    pub const fn new() -> Self {
        Self { count: 0, slot: [[0; 32]; D] }
    }

    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Append a leaf hash. `false` (and nothing changes) when the tree is full.
    #[must_use]
    pub fn push<H: Keccak>(&mut self, h: &H, leaf: [u8; 32]) -> bool {
        if D < 32 && u64::from(self.count) + 1 >= 1u64 << D {
            return false;
        }
        let Some(next) = self.count.checked_add(1) else { return false };
        let mut carry = leaf;
        let mut b = 0;
        while (self.count >> b) & 1 == 1 {
            carry = node(h, &self.slot[b], &carry);
            b += 1;
        }
        self.slot[b] = carry;
        self.count = next;
        true
    }

    /// `MTH` of the leaves pushed so far: the perfect subtrees folded from the right, the
    /// largest (leftmost) last.
    #[must_use]
    pub fn root<H: Keccak>(&self, h: &H) -> [u8; 32] {
        let mut acc: Option<[u8; 32]> = None;
        for b in 0..D {
            if (self.count >> b) & 1 == 1 {
                acc = Some(match acc {
                    None => self.slot[b],
                    Some(right) => node(h, &self.slot[b], &right),
                });
            }
        }
        acc.unwrap_or([0; 32])
    }

    pub fn write(&self, out: &mut [u8]) {
        out[..4].copy_from_slice(&self.count.to_le_bytes());
        for (o, s) in out[4..Self::BYTES].chunks_exact_mut(32).zip(&self.slot) {
            o.copy_from_slice(s);
        }
    }

    /// The frontier from [`Frontier::write`]; `None` for the wrong length or a count too large
    /// for `D`. Slots of unset bits are not checked: they are never read.
    #[must_use]
    pub fn read(b: &[u8]) -> Option<Self> {
        if b.len() != Self::BYTES {
            return None;
        }
        let count = u32::from_le_bytes(b[..4].try_into().ok()?);
        if D < 32 && u64::from(count) >= 1u64 << D {
            return None;
        }
        let mut slot = [[0u8; 32]; D];
        for (s, c) in slot.iter_mut().zip(b[4..].chunks_exact(32)) {
            s.copy_from_slice(c);
        }
        Some(Self { count, slot })
    }
}

/// The largest power of two strictly below `n` (`n >= 2`): where `MTH` splits `n` leaves.
#[must_use]
const fn split(n: u32) -> u32 {
    1 << (31 - (n - 1).leading_zeros())
}

impl<const D: usize> Frontier<D> {
    /// `MTH` of `total` leaves of which the first [`Frontier::count`] are the ones pushed here and
    /// the rest are given by `proof`: the roots of the subtrees right of the pushed leaves, left to
    /// right, as [`right_proof`] lists them. Taken from the front of `proof`, which is left holding
    /// what was not needed. `None` for more pushed leaves than `total`, an empty tree, or a short
    /// proof.
    ///
    /// Streaming a tree leaf by leaf, this checks every leaf as it arrives against a root fixed
    /// beforehand: whatever leaves are pushed, only the right ones give that root (the hash being
    /// collision resistant), whatever right-hand roots come with them. The root does not bind
    /// `total` (three leaves, and four whose last subtree is the third leaf, have one root): the
    /// caller takes it from bytes the root commits to otherwise.
    #[must_use]
    pub fn root_with<H: Keccak>(&self, h: &H, total: u32, proof: &mut &[[u8; 32]]) -> Option<[u8; 32]> {
        if total == 0 || self.count > total {
            return None;
        }
        if self.count == total {
            return Some(self.root(h));
        }
        self.sub(h, total, self.count, proof)
    }

    /// `MTH` of the `n` leaves from some aligned offset, of which the first `c < n` are pushed
    /// here: the subtree split by `MTH` either has its left half wholly pushed (a frontier slot:
    /// `c`'s highest bit is that half's size, since `c < n <= 2k`) or its right half wholly
    /// unpushed (a proof element).
    fn sub<H: Keccak>(&self, h: &H, n: u32, c: u32, proof: &mut &[[u8; 32]]) -> Option<[u8; 32]> {
        if c == 0 {
            let (first, rest) = proof.split_first()?;
            *proof = rest;
            return Some(*first);
        }
        let k = split(n);
        let (left, right) = if c >= k {
            let left = *self.slot.get(k.trailing_zeros() as usize)?;
            (left, self.sub(h, n - k, c - k, proof)?)
        } else {
            let left = self.sub(h, k, c, proof)?;
            let (first, rest) = proof.split_first()?;
            *proof = rest;
            (left, *first)
        };
        Some(node(h, &left, &right))
    }
}

/// The proof [`Frontier::root_with`] takes for a tree of `total` leaves of which `count` were
/// pushed: `emit` is called with `mth(lo, hi)`, the `MTH` of leaves `lo..hi`, for each subtree
/// right of the pushed leaves, left to right. Nothing is emitted when `count >= total`.
pub fn right_proof(count: u32, total: u32, mut mth: impl FnMut(u32, u32) -> [u8; 32], mut emit: impl FnMut([u8; 32])) {
    fn go(lo: u32, n: u32, c: u32, mth: &mut impl FnMut(u32, u32) -> [u8; 32], emit: &mut impl FnMut([u8; 32])) {
        if c == 0 {
            emit(mth(lo, lo + n));
            return;
        }
        let k = split(n);
        if c >= k {
            go(lo + k, n - k, c - k, mth, emit);
        } else {
            go(lo, k, c, mth, emit);
            emit(mth(lo + k, lo + n));
        }
    }
    if count < total {
        go(0, total, count, &mut mth, &mut emit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    /// RFC 6962 `MTH` by its recursive definition.
    fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            0 => [0; 32],
            1 => leaves[0],
            n => {
                let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
                node(&H, &mth(&leaves[..k]), &mth(&leaves[k..]))
            }
        }
    }

    #[test]
    fn frontier_is_mth() {
        let leaves: [[u8; 32]; 37] = core::array::from_fn(|i| [i as u8; 32]);
        let mut f = Frontier::<8>::new();
        assert_eq!(f.root(&H), [0; 32]);
        for n in 1..=leaves.len() {
            assert!(f.push(&H, leaves[n - 1]));
            assert_eq!(f.root(&H), mth(&leaves[..n]), "{n} leaves");
            let mut b = [0u8; Frontier::<8>::BYTES];
            f.write(&mut b);
            assert_eq!(Frontier::<8>::read(&b), Some(f));
        }
        // Order matters.
        let mut g = Frontier::<8>::new();
        for l in [leaves[1], leaves[0]] {
            assert!(g.push(&H, l));
        }
        assert_ne!(g.root(&H), mth(&leaves[..2]));
    }

    #[test]
    fn a_frontier_with_its_right_proof_is_mth_and_nothing_else_is() {
        let leaves: [[u8; 32]; 21] = core::array::from_fn(|i| [i as u8 + 1; 32]);
        for total in 1..=leaves.len() as u32 {
            let want = mth(&leaves[..total as usize]);
            let mut f = Frontier::<8>::new();
            for count in 1..=total {
                assert!(f.push(&H, leaves[count as usize - 1]));
                let mut proof = [[0u8; 32]; 8];
                let mut len = 0;
                right_proof(
                    count,
                    total,
                    |lo, hi| mth(&leaves[lo as usize..hi as usize]),
                    |x| {
                        proof[len] = x;
                        len += 1;
                    },
                );
                let mut p = &proof[..len];
                assert_eq!(f.root_with(&H, total, &mut p), Some(want), "{count} of {total}");
                assert!(p.is_empty(), "the whole proof is used");
                // A short proof, a wrong element, a wrong pushed leaf: never `want`.
                if len > 0 {
                    let mut short = &proof[..len - 1];
                    assert_ne!(f.root_with(&H, total, &mut short), Some(want));
                    let mut bad = proof;
                    bad[len - 1][0] ^= 1;
                    let mut b = &bad[..len];
                    assert_ne!(f.root_with(&H, total, &mut b), Some(want));
                }
                // (The root does not bind `total`: three leaves and four whose last subtree is the
                // third leaf have one root. Callers fix the total by other committed bytes.)
                let mut g = f;
                g.slot[count.trailing_zeros() as usize][0] ^= 1;
                let mut p = &proof[..len];
                assert_ne!(g.root_with(&H, total, &mut p), Some(want));
            }
            let mut p: &[[u8; 32]] = &[];
            assert_eq!(f.root_with(&H, total - 1, &mut p), None, "more pushed than the total");
        }
    }

    #[test]
    fn frontier_refuses_overflow() {
        let mut f = Frontier::<2>::new();
        for i in 0..3 {
            assert!(f.push(&H, [i; 32]));
        }
        assert!(!f.push(&H, [9; 32]));
        assert_eq!(f.count(), 3);
    }
}
