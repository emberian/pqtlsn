//! `GF(2^128) = GF(2)[x] / (x^128 + x^7 + x^2 + x + 1)`, constant time, no tables.
//!
//! Bit `i` of a `u128` is the coefficient of `x^i`. This is the field of the MPC engine's
//! information-theoretic MACs and of the OT-extension consistency check; GHASH is the same field
//! with bits reflected ([`mul_gcm`]).

/// Low 64 bits of the carry-less product, by integer multiplication with three-bit holes: in the
/// low word every bit position collects at most 16 partial products, and the sixteenth can only
/// carry out of the word.
#[inline(always)]
fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = 0x2222_2222_2222_2222;
    const M2: u64 = 0x4444_4444_4444_4444;
    const M3: u64 = 0x8888_8888_8888_8888;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

/// Full 64 x 64 -> 128 carry-less product.
#[inline(always)]
fn clmul64(x: u64, y: u64) -> u128 {
    let lo = bmul64(x, y);
    let hi = bmul64(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
    (u128::from(hi) << 64) | u128::from(lo)
}

/// Carry-less 128 x 128 -> 256 product as `(low, high)`.
#[inline]
#[must_use]
pub fn clmul(a: u128, b: u128) -> (u128, u128) {
    let (a0, a1) = (a as u64, (a >> 64) as u64);
    let (b0, b1) = (b as u64, (b >> 64) as u64);
    let lo = clmul64(a0, b0);
    let hi = clmul64(a1, b1);
    let mid = clmul64(a0 ^ a1, b0 ^ b1) ^ lo ^ hi;
    (lo ^ (mid << 64), hi ^ (mid >> 64))
}

/// Reduce a 256-bit polynomial modulo `x^128 + x^7 + x^2 + x + 1`.
#[inline]
#[must_use]
pub fn reduce(lo: u128, hi: u128) -> u128 {
    let t = (hi >> 127) ^ (hi >> 126) ^ (hi >> 121);
    lo ^ hi ^ (hi << 1) ^ (hi << 2) ^ (hi << 7) ^ t ^ (t << 1) ^ (t << 2) ^ (t << 7)
}

/// Field multiplication.
#[inline]
#[must_use]
pub fn mul(a: u128, b: u128) -> u128 {
    let (lo, hi) = clmul(a, b);
    reduce(lo, hi)
}

/// `sum_i a_i * b_i`, reducing once.
#[must_use]
pub fn inner_product(a: &[u128], b: &[u128]) -> u128 {
    let (mut lo, mut hi) = (0u128, 0u128);
    for (x, y) in a.iter().zip(b) {
        let (l, h) = clmul(*x, *y);
        lo ^= l;
        hi ^= h;
    }
    reduce(lo, hi)
}

/// GHASH multiplication: the operands are big-endian blocks whose most significant bit is the
/// coefficient of `x^0` (NIST SP 800-38D).
#[inline]
#[must_use]
pub fn mul_gcm(x: u128, y: u128) -> u128 {
    mul(x.reverse_bits(), y.reverse_bits()).reverse_bits()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow(a: u128, b: u128) -> u128 {
        let (mut r, mut a) = (0u128, a);
        for i in 0..128 {
            if (b >> i) & 1 == 1 {
                r ^= a;
            }
            let top = a >> 127;
            a = (a << 1) ^ (top * 0x87);
        }
        r
    }

    #[test]
    fn matches_shift_and_add() {
        let mut x: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
        let mut y: u128 = 0xdead_beef_cafe_f00d_0bad_c0de_1234_5678;
        for _ in 0..500 {
            assert_eq!(mul(x, y), slow(x, y));
            x = slow(x, 0x1_0000_0000_0000_0003) ^ y.rotate_left(17);
            y = slow(y, x | 1) ^ 0x9e37_79b9;
        }
        assert_eq!(mul(u128::MAX, u128::MAX), slow(u128::MAX, u128::MAX));
        assert_eq!(mul(1, y), y);
        assert_eq!(inner_product(&[x, y, 7], &[y, x, 9]), slow(7, 9));
    }

    #[test]
    fn gcm_convention() {
        // NIST GCM test case 2: H = AES_0(0), C = 0388dace60b6a392f328c2b971b2fe78, GHASH = f38cbb1ad69223dcc3457ae5b6b0f885.
        let h = 0x66e94bd4ef8a2c3b884cfa59ca342b2eu128;
        let c = 0x0388dace60b6a392f328c2b971b2fe78u128;
        let len = 0x00000000000000000000000000000080u128;
        let y = mul_gcm(mul_gcm(c, h) ^ len, h);
        assert_eq!(y, 0xf38cbb1ad69223dcc3457ae5b6b0f885u128);
    }
}
