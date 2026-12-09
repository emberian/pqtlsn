//! ChaCha20 (RFC 8439 section 2.3).

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// The key and nonce as words: the part of the initial state that a record keeps.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Key {
    pub key: [u32; 8],
    pub nonce: [u32; 3],
}

impl Key {
    #[must_use]
    pub fn new(key: &[u8; 32], nonce: &[u8; 12]) -> Self {
        let mut k = Self::default();
        let mut i = 0;
        while i < 8 {
            k.key[i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
            i += 1;
        }
        let mut i = 0;
        while i < 3 {
            k.nonce[i] = u32::from_le_bytes([nonce[4 * i], nonce[4 * i + 1], nonce[4 * i + 2], nonce[4 * i + 3]]);
            i += 1;
        }
        k
    }
}

macro_rules! qr {
    ($a:ident, $b:ident, $c:ident, $d:ident) => {
        $a = $a.wrapping_add($b);
        $d = ($d ^ $a).rotate_left(16);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_left(12);
        $a = $a.wrapping_add($b);
        $d = ($d ^ $a).rotate_left(8);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_left(7);
    };
}

/// Keystream block `counter` under `k` as sixteen words (before serialisation).
#[inline(always)]
pub fn block_words(k: &Key, counter: u32) -> [u32; 16] {
    let [k0, k1, k2, k3, k4, k5, k6, k7] = k.key;
    let [n0, n1, n2] = k.nonce;
    let (mut x0, mut x1, mut x2, mut x3) = (SIGMA[0], SIGMA[1], SIGMA[2], SIGMA[3]);
    let (mut x4, mut x5, mut x6, mut x7) = (k0, k1, k2, k3);
    let (mut x8, mut x9, mut x10, mut x11) = (k4, k5, k6, k7);
    let (mut x12, mut x13, mut x14, mut x15) = (counter, n0, n1, n2);
    let mut r = 0;
    while r < 10 {
        qr!(x0, x4, x8, x12);
        qr!(x1, x5, x9, x13);
        qr!(x2, x6, x10, x14);
        qr!(x3, x7, x11, x15);
        qr!(x0, x5, x10, x15);
        qr!(x1, x6, x11, x12);
        qr!(x2, x7, x8, x13);
        qr!(x3, x4, x9, x14);
        r += 1;
    }
    [
        x0.wrapping_add(SIGMA[0]),
        x1.wrapping_add(SIGMA[1]),
        x2.wrapping_add(SIGMA[2]),
        x3.wrapping_add(SIGMA[3]),
        x4.wrapping_add(k0),
        x5.wrapping_add(k1),
        x6.wrapping_add(k2),
        x7.wrapping_add(k3),
        x8.wrapping_add(k4),
        x9.wrapping_add(k5),
        x10.wrapping_add(k6),
        x11.wrapping_add(k7),
        x12.wrapping_add(counter),
        x13.wrapping_add(n0),
        x14.wrapping_add(n1),
        x15.wrapping_add(n2),
    ]
}

/// Keystream block `counter` under `k`, serialised little-endian into `out`.
#[inline(never)]
pub fn block(k: &Key, counter: u32, out: &mut [u8; 64]) {
    let w = block_words(k, counter);
    let mut i = 0;
    while i < 16 {
        let b = w[i].to_le_bytes();
        out[4 * i] = b[0];
        out[4 * i + 1] = b[1];
        out[4 * i + 2] = b[2];
        out[4 * i + 3] = b[3];
        i += 1;
    }
}

/// `out = data XOR keystream block counter`, for exactly one 64-byte block, eight bytes at a time.
#[inline(never)]
pub fn xor_block(k: &Key, counter: u32, data: &[u8; 64], out: &mut [u8; 64]) {
    let w = block_words(k, counter);
    let mut i = 0;
    while i < 8 {
        let ks = (w[2 * i] as u64) | ((w[2 * i + 1] as u64) << 32);
        let mut d = [0u8; 8];
        d.copy_from_slice(&data[8 * i..8 * i + 8]);
        let x = u64::from_le_bytes(d) ^ ks;
        out[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
        i += 1;
    }
}
