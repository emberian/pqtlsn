//! Constant-time comparison and selection.

use core::hint::black_box;

/// `true` iff `a == b`, in time that depends only on the lengths.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    black_box(acc) == 0
}

/// All-ones if `a == b`, else zero, without a branch on the data.
#[must_use]
pub fn eq_mask(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    let nz = ((u16::from(black_box(acc)) + 0xff) >> 8) as u8; // 1 if acc != 0
    nz.wrapping_sub(1)
}

/// `out[i] = if mask == 0xff { a[i] } else { b[i] }`.
pub fn select(mask: u8, a: &[u8], b: &[u8], out: &mut [u8]) {
    for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
        *o = (x & mask) | (y & !mask);
    }
}

/// All-ones if `bit` is set.
#[inline]
#[must_use]
pub fn mask64(bit: bool) -> u64 {
    0u64.wrapping_sub(u64::from(black_box(bit)))
}

/// All-ones if `bit` is set.
#[inline]
#[must_use]
pub fn mask128(bit: bool) -> u128 {
    0u128.wrapping_sub(u128::from(bit))
}
