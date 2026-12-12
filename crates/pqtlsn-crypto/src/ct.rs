//! Constant-time comparison (`subtle`) and selection masks.

use core::hint::black_box;
use subtle::ConstantTimeEq;

/// `true` iff `a == b`, in time that depends only on the lengths (`subtle`).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// All-ones if `a == b` (of equal lengths), else zero, without a branch on the data (`subtle`).
#[must_use]
pub fn eq_mask(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());
    0u8.wrapping_sub(a.ct_eq(b).unwrap_u8())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equality_and_masks() {
        let a = [1u8, 2, 3, 4];
        assert!(ct_eq(&a, &a));
        assert!(!ct_eq(&a, &a[..3]));
        for i in 0..4 {
            let mut b = a;
            b[i] ^= 0x80;
            assert!(!ct_eq(&a, &b));
            assert_eq!(eq_mask(&a, &b), 0);
        }
        assert_eq!(eq_mask(&a, &a), 0xff);
        assert_eq!(eq_mask(&[], &[]), 0xff);
    }
}
