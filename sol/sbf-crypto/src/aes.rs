//! AES-128 encryption (FIPS 197), the one direction GCM runs, with four interleaved T-tables
//! (4 KiB of read-only data).
//!
//! Table lookups are indexed by state bytes, so this is not constant time. On-chain it need not
//! be: the program decrypts records whose key every observer can compute once the secret is
//! released. Measured in SBF (`REACH_STUDIES_2026-12-12.md` section 2.2) this form is the fastest
//! that needs no per-key table: 1,060 CU a counter block against 1,828 for a byte S-box.
//!
//! The state is two `u64`: `s0` holds block bytes `0..8` little-endian (columns 0 and 1), `s1`
//! bytes `8..16` (columns 2 and 3). Round keys are stored the same way, two words a round.

const fn xt(x: u8) -> u8 {
    (x << 1) ^ (if x & 0x80 != 0 { 0x1b } else { 0 })
}

const fn gen_sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let (mut p, mut q) = (1u8, 1u8);
    loop {
        // `p` runs over the multiplicative group (times 3), `q` over the inverses (divided by 3).
        p ^= xt(p);
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let x = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        s[p as usize] = x ^ 0x63;
        if p == 1 {
            break;
        }
    }
    s[0] = 0x63;
    s
}

/// The S-box: key expansion and the last round.
static SBOX: [u8; 256] = gen_sbox();

/// `T0[x]`: the MixColumns column of `S[x]` in row 0, bytes `[2s, s, s, 3s]` little-endian.
const fn t0(s: u8) -> u32 {
    let s2 = xt(s);
    let s3 = s2 ^ s;
    (s2 as u32) | (s as u32) << 8 | (s as u32) << 16 | (s3 as u32) << 24
}

/// The four T-tables interleaved: entry `x` is `[T0[x], T1[x], T2[x], T3[x]]`, `Tk = T0 <<< 8k`.
static TI: [[u32; 4]; 256] = {
    let sbox = gen_sbox();
    let mut t = [[0u32; 4]; 256];
    let mut i = 0;
    while i < 256 {
        let w = t0(sbox[i]);
        t[i] = [w, w.rotate_left(8), w.rotate_left(16), w.rotate_left(24)];
        i += 1;
    }
    t
};

const M32: u64 = 0xffff_ffff;

/// An AES-128 expanded key: `rk[2r], rk[2r + 1]` is round key `r`. All-integer `repr(C)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoundKeys {
    pub rk: [u64; 22],
}

#[inline(always)]
fn le32(b: &[u8; 16], i: usize) -> u64 {
    u32::from_le_bytes([b[i & 15], b[(i + 1) & 15], b[(i + 2) & 15], b[(i + 3) & 15]]) as u64
}

#[inline(always)]
fn sb(x: u64) -> u64 {
    SBOX[(x & 0xff) as usize] as u64
}

impl RoundKeys {
    pub const ZERO: Self = Self { rk: [0; 22] };

    /// FIPS 197 key expansion.
    #[inline(never)]
    #[must_use]
    pub fn new(key: &[u8; 16]) -> Self {
        let mut out = Self::ZERO;
        let (mut w0, mut w1, mut w2, mut w3) = (le32(key, 0), le32(key, 4), le32(key, 8), le32(key, 12));
        out.rk[0] = w0 | (w1 << 32);
        out.rk[1] = w2 | (w3 << 32);
        let mut rcon = 1u64;
        for k in out.rk[2..].chunks_exact_mut(2) {
            // `SubWord(RotWord(w3))` on a little-endian word.
            w0 ^= sb(w3 >> 8) | sb(w3 >> 16) << 8 | sb(w3 >> 24) << 16 | sb(w3) << 24;
            w0 ^= rcon;
            w1 ^= w0;
            w2 ^= w1;
            w3 ^= w2;
            rcon = (rcon << 1) ^ ((rcon >> 7).wrapping_mul(0x11b));
            k[0] = w0 | (w1 << 32);
            k[1] = w2 | (w3 << 32);
        }
        out
    }
}

/// What a counter-mode stream keeps per nonce so that each block skips the work that does not
/// depend on the counter: round 1's output without the four lookups of the counter column
/// (`p0, p1`), and round key 0's word over the counter (`k3`). All-integer `repr(C)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ctr {
    pub p0: u64,
    pub p1: u64,
    pub k3: u64,
}

#[inline(always)]
fn lo(k: usize, x: usize) -> u64 {
    TI[x & 255][k & 3] as u64
}

/// The sixteen state bytes, spilled once behind `black_box` and read back with byte loads: in SBF
/// a byte load is one instruction where a shift and a mask are three. The hint changes no value,
/// only the code the backend chooses (measured: 95.6 CU a GCM byte with it, 102.0 without).
struct Bytes([[u8; 8]; 2]);

impl Bytes {
    #[inline(always)]
    fn new(s0: u64, s1: u64) -> Self {
        Self(core::hint::black_box([s0.to_le_bytes(), s1.to_le_bytes()]))
    }
    #[inline(always)]
    fn b(&self, k: usize) -> usize {
        self.0[(k >> 3) & 1][k & 7] as usize
    }
}

/// Two output columns in one word: the low one from state bytes `a` (rows 0..4), the high from `b`.
#[inline(always)]
fn pair(s: &Bytes, a: [usize; 4], b: [usize; 4]) -> u64 {
    let l = lo(0, s.b(a[0])) ^ lo(1, s.b(a[1])) ^ lo(2, s.b(a[2])) ^ lo(3, s.b(a[3]));
    let h = lo(0, s.b(b[0])) ^ lo(1, s.b(b[1])) ^ lo(2, s.b(b[2])) ^ lo(3, s.b(b[3]));
    (l & M32) | (h << 32)
}

/// SubBytes, ShiftRows, MixColumns and the round key.
#[inline(always)]
fn round(s0: u64, s1: u64, k0: u64, k1: u64) -> (u64, u64) {
    let s = Bytes::new(s0, s1);
    // After ShiftRows, column c takes rows 0..4 from columns c, c+1, c+2, c+3.
    (pair(&s, [0, 5, 10, 15], [4, 9, 14, 3]) ^ k0, pair(&s, [8, 13, 2, 7], [12, 1, 6, 11]) ^ k1)
}

/// The last round: SubBytes, ShiftRows and the round key.
#[inline(always)]
fn last_round(s0: u64, s1: u64, k0: u64, k1: u64) -> (u64, u64) {
    let s = Bytes::new(s0, s1);
    let f = |k: usize| SBOX[s.b(k) & 255] as u64;
    (
        (f(0) | f(5) << 8 | f(10) << 16 | f(15) << 24 | f(4) << 32 | f(9) << 40 | f(14) << 48 | f(3) << 56) ^ k0,
        (f(8) | f(13) << 8 | f(2) << 16 | f(7) << 24 | f(12) << 32 | f(1) << 40 | f(6) << 48 | f(11) << 56) ^ k1,
    )
}

/// Rounds `from..=10` on a state that has rounds `0..from` applied.
#[inline(always)]
fn tail(rk: &RoundKeys, mut s0: u64, mut s1: u64, from: usize) -> (u64, u64) {
    let (Some(mid), [.., k0, k1]) = (rk.rk.get(2 * from..20), &rk.rk) else {
        return (0, 0);
    };
    for k in mid.chunks_exact(2) {
        (s0, s1) = round(s0, s1, k[0], k[1]);
    }
    last_round(s0, s1, *k0, *k1)
}

/// AES-128 of the block `(s0, s1)` (see the module documentation for the packing).
#[inline(never)]
#[must_use]
pub fn encrypt(rk: &RoundKeys, s0: u64, s1: u64) -> (u64, u64) {
    tail(rk, s0 ^ rk.rk[0], s1 ^ rk.rk[1], 1)
}

/// AES-128 of a 16-byte block.
#[must_use]
pub fn encrypt_block(rk: &RoundKeys, block: &[u8; 16]) -> [u8; 16] {
    let (a, b) = block.split_at(8);
    let w = |x: &[u8]| {
        let mut t = [0u8; 8];
        t.copy_from_slice(x);
        u64::from_le_bytes(t)
    };
    let (x, y) = encrypt(rk, w(a), w(b));
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&x.to_le_bytes());
    out[8..].copy_from_slice(&y.to_le_bytes());
    out
}

impl Ctr {
    /// The stream of blocks `n0 (8 bytes, little-endian) || n2 (4 bytes) || be32(counter)`.
    #[inline(never)]
    #[must_use]
    pub fn new(rk: &RoundKeys, n0: u64, n2: u32) -> Self {
        let s0 = n0 ^ rk.rk[0];
        let s1 = (n2 as u64) ^ (rk.rk[1] & M32);
        let b = |s: u64, k: u32| ((s >> (8 * k)) & 0xff) as usize;
        // `round` without the terms of bytes 12..16.
        let c0 = lo(0, b(s0, 0)) ^ lo(1, b(s0, 5)) ^ lo(2, b(s1, 2));
        let c1 = lo(0, b(s0, 4)) ^ lo(1, b(s1, 1)) ^ lo(3, b(s0, 3));
        let c2 = lo(0, b(s1, 0)) ^ lo(2, b(s0, 2)) ^ lo(3, b(s0, 7));
        let c3 = lo(1, b(s0, 1)) ^ lo(2, b(s0, 6)) ^ lo(3, b(s1, 3));
        Self { p0: ((c0 & M32) | (c1 << 32)) ^ rk.rk[2], p1: ((c2 & M32) | (c3 << 32)) ^ rk.rk[3], k3: rk.rk[1] >> 32 }
    }

    /// AES-128 of the stream's block `counter`.
    #[inline(never)]
    #[must_use]
    pub fn block(&self, rk: &RoundKeys, counter: u32) -> (u64, u64) {
        // Bytes 12..16 of the state after round key 0.
        let x = (counter.swap_bytes() as u64) ^ self.k3;
        let b = |k: u32| ((x >> (8 * k)) & 0xff) as usize;
        let s0 = self.p0 ^ (lo(3, b(3)) & M32) ^ (lo(2, b(2)) << 32);
        let s1 = self.p1 ^ (lo(1, b(1)) & M32) ^ (lo(0, b(0)) << 32);
        tail(rk, s0, s1, 2)
    }
}
