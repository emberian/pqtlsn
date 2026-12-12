//! Incremental Poly1305 (RFC 8439 section 2.5) in five 26-bit limbs, after poly1305-donna-32.

/// The whole MAC state. All-integer and `repr(C)`: every bit pattern is a value, and a state
/// read back from an account continues exactly where it stopped.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Poly1305 {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
    buf: [u8; 16],
    /// Bytes waiting in `buf`, `0..16`.
    buf_len: u32,
}

#[inline(always)]
fn le32(b: &[u8; 16], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

impl Poly1305 {
    /// Every field zero.
    pub const ZERO: Self = Self { r: [0; 5], h: [0; 5], pad: [0; 4], buf: [0; 16], buf_len: 0 };

    /// The state for one-time key `r || s` (`r` is clamped here).
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        let mut r16 = [0u8; 16];
        r16.copy_from_slice(&key[..16]);
        let mut s16 = [0u8; 16];
        s16.copy_from_slice(&key[16..]);
        Self {
            r: [
                le32(&r16, 0) & 0x03ff_ffff,
                (le32(&r16, 3) >> 2) & 0x03ff_ff03,
                (le32(&r16, 6) >> 4) & 0x03ff_c0ff,
                (le32(&r16, 9) >> 6) & 0x03f0_3fff,
                (le32(&r16, 12) >> 8) & 0x000f_ffff,
            ],
            h: [0; 5],
            pad: [le32(&s16, 0), le32(&s16, 4), le32(&s16, 8), le32(&s16, 12)],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    /// One 16-byte block; `hibit` is `1 << 24` for a full block, `0` for the padded final one.
    ///
    /// Arithmetic is `wrapping_*` because no step can overflow, which the build's overflow checks
    /// would otherwise test at every operation: limbs enter below `2^26 + 2^26`, `r` limbs are
    /// below `2^26` and `5 r` below `2^29`, so each product is below `2^56` and each sum of five
    /// below `2^59`; the carries are below `2^33`.
    #[inline(always)]
    fn block(&mut self, m: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r;
        let (r0, r1, r2, r3, r4) = (r0 as u64, r1 as u64, r2 as u64, r3 as u64, r4 as u64);
        let (s1, s2, s3, s4) = (r1.wrapping_mul(5), r2.wrapping_mul(5), r3.wrapping_mul(5), r4.wrapping_mul(5));
        let h0 = self.h[0].wrapping_add(le32(m, 0) & 0x03ff_ffff) as u64;
        let h1 = self.h[1].wrapping_add((le32(m, 3) >> 2) & 0x03ff_ffff) as u64;
        let h2 = self.h[2].wrapping_add((le32(m, 6) >> 4) & 0x03ff_ffff) as u64;
        let h3 = self.h[3].wrapping_add((le32(m, 9) >> 6) & 0x03ff_ffff) as u64;
        let h4 = self.h[4].wrapping_add((le32(m, 12) >> 8) | hibit) as u64;

        let mul = |a: u64, b: u64| a.wrapping_mul(b);
        let d0 = mul(h0, r0).wrapping_add(mul(h1, s4)).wrapping_add(mul(h2, s3)).wrapping_add(mul(h3, s2)).wrapping_add(mul(h4, s1));
        let d1 = mul(h0, r1).wrapping_add(mul(h1, r0)).wrapping_add(mul(h2, s4)).wrapping_add(mul(h3, s3)).wrapping_add(mul(h4, s2));
        let d2 = mul(h0, r2).wrapping_add(mul(h1, r1)).wrapping_add(mul(h2, r0)).wrapping_add(mul(h3, s4)).wrapping_add(mul(h4, s3));
        let d3 = mul(h0, r3).wrapping_add(mul(h1, r2)).wrapping_add(mul(h2, r1)).wrapping_add(mul(h3, r0)).wrapping_add(mul(h4, s4));
        let d4 = mul(h0, r4).wrapping_add(mul(h1, r3)).wrapping_add(mul(h2, r2)).wrapping_add(mul(h3, r1)).wrapping_add(mul(h4, r0));

        let n0 = (d0 as u32) & 0x03ff_ffff;
        let d1 = d1.wrapping_add(d0 >> 26);
        let n1 = (d1 as u32) & 0x03ff_ffff;
        let d2 = d2.wrapping_add(d1 >> 26);
        let n2 = (d2 as u32) & 0x03ff_ffff;
        let d3 = d3.wrapping_add(d2 >> 26);
        let n3 = (d3 as u32) & 0x03ff_ffff;
        let d4 = d4.wrapping_add(d3 >> 26);
        let n4 = (d4 as u32) & 0x03ff_ffff;
        let t = (n0 as u64).wrapping_add((d4 >> 26).wrapping_mul(5));
        let n0 = (t as u32) & 0x03ff_ffff;
        let n1 = n1.wrapping_add((t >> 26) as u32);
        self.h = [n0, n1, n2, n3, n4];
    }

    /// Absorb `data` (any length, any split).
    pub fn update(&mut self, mut data: &[u8]) {
        let have = (self.buf_len & 15) as usize;
        if have != 0 {
            let take = core::cmp::min(16 - have, data.len());
            let (head, rest) = data.split_at(take);
            self.buf[have..have + take].copy_from_slice(head);
            data = rest;
            if have + take < 16 {
                self.buf_len = (have + take) as u32;
                return;
            }
            let b = self.buf;
            self.block(&b, 1 << 24);
            self.buf_len = 0;
        }
        let mut blocks = data.chunks_exact(16);
        for m in &mut blocks {
            let mut b = [0u8; 16];
            b.copy_from_slice(m);
            self.block(&b, 1 << 24);
        }
        let rest = blocks.remainder();
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len() as u32;
    }

    /// Absorb zeros up to the next multiple of 16 (the RFC 8439 AEAD `pad16`).
    pub fn pad16(&mut self) {
        let have = (self.buf_len & 15) as usize;
        if have != 0 {
            let mut b = self.buf;
            b[have..].fill(0);
            self.block(&b, 1 << 24);
            self.buf_len = 0;
        }
    }

    /// The 16-byte tag.
    #[must_use]
    pub fn finish(mut self) -> [u8; 16] {
        let have = (self.buf_len & 15) as usize;
        if have != 0 {
            let mut b = [0u8; 16];
            b[..have].copy_from_slice(&self.buf[..have]);
            b[have] = 1;
            self.block(&b, 0);
        }
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 = h2.wrapping_add(c);
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 = h3.wrapping_add(c);
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 = h4.wrapping_add(c);
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 = h0.wrapping_add(c.wrapping_mul(5));
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 = h1.wrapping_add(c);

        // g = h + 5 - 2^130; take g when it does not borrow.
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
        let mask = (g4 >> 31).wrapping_sub(1);
        let (g0, g1, g2, g3, g4) = (g0 & mask, g1 & mask, g2 & mask, g3 & mask, g4 & mask);
        let nm = !mask;
        h0 = (h0 & nm) | g0;
        h1 = (h1 & nm) | g1;
        h2 = (h2 & nm) | g2;
        h3 = (h3 & nm) | g3;
        h4 = (h4 & nm) | g4;

        let w0 = h0 | (h1 << 26);
        let w1 = (h1 >> 6) | (h2 << 20);
        let w2 = (h2 >> 12) | (h3 << 14);
        let w3 = (h3 >> 18) | (h4 << 8);
        let mut f = (w0 as u64).wrapping_add(self.pad[0] as u64);
        let t0 = f as u32;
        f = (w1 as u64).wrapping_add(self.pad[1] as u64).wrapping_add(f >> 32);
        let t1 = f as u32;
        f = (w2 as u64).wrapping_add(self.pad[2] as u64).wrapping_add(f >> 32);
        let t2 = f as u32;
        f = (w3 as u64).wrapping_add(self.pad[3] as u64).wrapping_add(f >> 32);
        let t3 = f as u32;
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&t0.to_le_bytes());
        out[4..8].copy_from_slice(&t1.to_le_bytes());
        out[8..12].copy_from_slice(&t2.to_le_bytes());
        out[12..16].copy_from_slice(&t3.to_le_bytes());
        out
    }
}
