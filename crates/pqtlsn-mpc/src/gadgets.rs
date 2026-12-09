//! Circuit gadgets for the TLS 1.3 client: SHA-256 / SHA-384, HMAC, `HKDF-Expand-Label`,
//! `Keccak-f[1600]`, ChaCha20, the ML-KEM message decoding, modular adders for additive shares,
//! and Shamir sharing over `GF(2^8)`.
//!
//! Byte strings are bit vectors with the least significant bit of each byte first. Every gadget
//! is tested against the native implementation in `pqtlsn-crypto`.

use crate::circuit::{const_bytes, Bit, Builder};
use crate::shamir;
use pqtlsn_crypto::kdf::{hkdf_label, HashAlg};
use pqtlsn_crypto::keccak;
use pqtlsn_crypto::mlkem::{DECODE_ONE_RANGE, Q};
use crate::xorand::Artifact;
use pqtlsn_crypto::sha2::{IV256, IV384, K512};

pub type Bits = Vec<Bit>;

// ---------------------------------------------------------------------------------------------
// Integers, least significant bit first.
// ---------------------------------------------------------------------------------------------

/// The `width` low bits of `v` as constants.
#[must_use]
pub fn const_word(v: u128, width: usize) -> Bits {
    (0..width).map(|i| Bit::Const(i < 128 && (v >> i) & 1 == 1)).collect()
}

/// Little-endian limbs as `width` constant bits.
#[must_use]
pub fn const_limbs(limbs: &[u64], width: usize) -> Bits {
    (0..width).map(|i| Bit::Const(i / 64 < limbs.len() && (limbs[i / 64] >> (i % 64)) & 1 == 1)).collect()
}

/// `x + y + cin` over `x.len()` bits: `(sum, carry_out)`. One AND per bit.
pub fn add_carry(b: &mut Builder, x: &[Bit], y: &[Bit], cin: Bit) -> (Bits, Bit) {
    assert_eq!(x.len(), y.len());
    let mut c = cin;
    let mut sum = Vec::with_capacity(x.len());
    for (xi, yi) in x.iter().zip(y) {
        let xc = b.xor(*xi, c);
        let yc = b.xor(*yi, c);
        sum.push(b.xor(xc, *yi));
        let t = b.and(xc, yc);
        c = b.xor(c, t);
    }
    (sum, c)
}

/// `x + y` modulo `2^width`.
pub fn add(b: &mut Builder, x: &[Bit], y: &[Bit]) -> Bits {
    assert_eq!(x.len(), y.len());
    let mut c = Bit::ZERO;
    let n = x.len();
    let mut sum = Vec::with_capacity(n);
    for i in 0..n {
        let xc = b.xor(x[i], c);
        sum.push(b.xor(xc, y[i]));
        if i + 1 < n {
            let yc = b.xor(y[i], c);
            let t = b.and(xc, yc);
            c = b.xor(c, t);
        }
    }
    sum
}

/// `x >= c` for the unsigned value `x` and a public constant given as little-endian limbs.
pub fn ge_const(b: &mut Builder, x: &[Bit], c: &[u64]) -> Bit {
    // Carry out of x + !c + 1.
    let not_c: Bits = (0..x.len())
        .map(|i| Bit::Const(!(i / 64 < c.len() && (c[i / 64] >> (i % 64)) & 1 == 1)))
        .collect();
    for (i, limb) in c.iter().enumerate() {
        for bit in 0..64 {
            if 64 * i + bit >= x.len() && (limb >> bit) & 1 == 1 {
                return Bit::ZERO; // c does not fit in x's width
            }
        }
    }
    add_carry(b, x, &not_c, Bit::ONE).1
}

/// `(a + b) mod p` for `a, b < p`, with `p` given as little-endian limbs and `a.len()` its bit
/// length. Also correct whenever `a + b < 2p`.
pub fn add_mod(b: &mut Builder, x: &[Bit], y: &[Bit], p: &[u64]) -> Bits {
    let k = x.len();
    let (mut s, carry) = add_carry(b, x, y, Bit::ZERO);
    s.push(carry);
    // t = s - p over k + 1 bits; the carry out says s >= p.
    let not_p: Bits = (0..=k).map(|i| Bit::Const(!(i / 64 < p.len() && (p[i / 64] >> (i % 64)) & 1 == 1))).collect();
    let (t, ge) = add_carry(b, &s, &not_p, Bit::ONE);
    (0..k).map(|i| b.mux(ge, t[i], s[i])).collect()
}

/// `(x - y) mod p` for `x, y < p`.
pub fn sub_mod(b: &mut Builder, x: &[Bit], y: &[Bit], p: &[u64]) -> Bits {
    let k = x.len();
    // p - y over k bits (y < p, so no borrow): p + !y + 1.
    let not_y: Bits = y.iter().map(|v| b.not(*v)).collect();
    let (neg, _) = add_carry(b, &const_limbs(p, k), &not_y, Bit::ONE);
    // neg may equal p (when y = 0); x + neg < 2p still holds.
    add_mod(b, x, &neg, p)
}

// ---------------------------------------------------------------------------------------------
// SHA-256 and SHA-384.
// ---------------------------------------------------------------------------------------------

fn word_bits(alg: HashAlg) -> usize {
    match alg {
        HashAlg::Sha256 => 32,
        HashAlg::Sha384 => 64,
    }
}

fn rotr(x: &[Bit], r: usize) -> Bits {
    let w = x.len();
    (0..w).map(|i| x[(i + r) % w]).collect()
}

fn shr(x: &[Bit], r: usize) -> Bits {
    let w = x.len();
    (0..w).map(|i| if i + r < w { x[i + r] } else { Bit::ZERO }).collect()
}

fn xor3(b: &mut Builder, x: &[Bit], y: &[Bit], z: &[Bit]) -> Bits {
    (0..x.len())
        .map(|i| {
            let t = b.xor(x[i], y[i]);
            b.xor(t, z[i])
        })
        .collect()
}

/// The initial chaining value.
#[must_use]
pub fn sha2_iv(alg: HashAlg) -> Vec<Bits> {
    match alg {
        HashAlg::Sha256 => IV256.iter().map(|v| const_word(u128::from(*v), 32)).collect(),
        HashAlg::Sha384 => IV384.iter().map(|v| const_word(u128::from(*v), 64)).collect(),
    }
}

/// One compression: `state` is eight words (least significant bit first), `block` one block of
/// message bytes.
///
/// SHA-256 is the Lean-emitted circuit [`Artifact::Sha256Compress`], whose rows are proved to
/// compute FIPS 180-4 §6.2.2 (`PqTlsn.Circuit.Sha256.sha256_circuit_eval`). SHA-384 is still
/// the hand-written circuit below.
pub fn sha2_compress(b: &mut Builder, alg: HashAlg, state: &[Bits], block: &[Bit]) -> Vec<Bits> {
    let w = word_bits(alg);
    let wb = w / 8;
    assert_eq!(block.len(), 16 * w);
    assert_eq!(state.len(), 8);
    // Big-endian words from the block's bytes.
    let words: Vec<Bits> = (0..16)
        .map(|i| (0..w).map(|j| block[8 * (wb * i + (wb - 1 - j / 8)) + j % 8]).collect())
        .collect();
    if alg == HashAlg::Sha256 {
        let mut x: Bits = state.concat();
        x.extend(words.concat());
        let out = Artifact::Sha256Compress.circuit().instantiate(b, &x);
        return out.chunks(32).map(<[Bit]>::to_vec).collect();
    }
    let (rounds, big0, big1, small0, small1) = (80, [28, 34, 39], [14, 18, 41], [1, 8, 7], [19, 61, 6]);
    let k = |i: usize| u128::from(K512[i]);
    let mut ws = words;
    for i in 16..rounds {
        let s0 = xor3(b, &rotr(&ws[i - 15], small0[0]), &rotr(&ws[i - 15], small0[1]), &shr(&ws[i - 15], small0[2]));
        let s1 = xor3(b, &rotr(&ws[i - 2], small1[0]), &rotr(&ws[i - 2], small1[1]), &shr(&ws[i - 2], small1[2]));
        let t = add(b, &ws[i - 16], &s0);
        let t = add(b, &t, &ws[i - 7]);
        ws.push(add(b, &t, &s1));
    }
    let mut v: Vec<Bits> = state.to_vec();
    for i in 0..rounds {
        let (a, bb, c, d, e, f, g, h) = (&v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
        let s1 = xor3(b, &rotr(e, big1[0]), &rotr(e, big1[1]), &rotr(e, big1[2]));
        // Ch(e, f, g) = g ^ (e & (f ^ g))
        let ch: Bits = (0..w)
            .map(|j| {
                let fg = b.xor(f[j], g[j]);
                let m = b.and(e[j], fg);
                b.xor(g[j], m)
            })
            .collect();
        let kw = add(b, &ws[i], &const_word(k(i), w));
        let t = add(b, h, &s1);
        let t = add(b, &t, &ch);
        let t1 = add(b, &t, &kw);
        let s0 = xor3(b, &rotr(a, big0[0]), &rotr(a, big0[1]), &rotr(a, big0[2]));
        // Maj(a, b, c) = a ^ ((a ^ b) & (a ^ c))
        let maj: Bits = (0..w)
            .map(|j| {
                let ab = b.xor(a[j], bb[j]);
                let ac = b.xor(a[j], c[j]);
                let m = b.and(ab, ac);
                b.xor(a[j], m)
            })
            .collect();
        let t2 = add(b, &s0, &maj);
        let new_e = add(b, d, &t1);
        let new_a = add(b, &t1, &t2);
        v = vec![new_a, v[0].clone(), v[1].clone(), v[2].clone(), new_e, v[4].clone(), v[5].clone(), v[6].clone()];
    }
    (0..8).map(|i| add(b, &state[i], &v[i])).collect()
}

/// Finish a hash whose first `absorbed` bytes (a multiple of the block length) are already in
/// `state`: pad `tail`, compress, and return the digest bytes.
pub fn sha2_finish(b: &mut Builder, alg: HashAlg, state: &[Bits], absorbed: usize, tail: &[Bit]) -> Bits {
    let (bl, w) = (alg.block_len(), word_bits(alg));
    assert!(absorbed % bl == 0 && tail.len() % 8 == 0);
    let total_bits = ((absorbed + tail.len() / 8) as u128) * 8;
    let len_bytes = bl / 8;
    let mut msg: Bits = tail.to_vec();
    msg.extend(const_bytes(&[0x80]));
    while (msg.len() / 8 + len_bytes) % bl != 0 {
        msg.extend(const_bytes(&[0]));
    }
    msg.extend(const_bytes(&total_bits.to_be_bytes()[16 - len_bytes..]));
    let mut st: Vec<Bits> = state.to_vec();
    for block in msg.chunks(8 * bl) {
        st = sha2_compress(b, alg, &st, block);
    }
    // Words to big-endian bytes, truncated to the digest length.
    let wb = w / 8;
    let mut out = Vec::with_capacity(8 * alg.out_len());
    for word in &st {
        for k in 0..wb {
            out.extend_from_slice(&word[8 * (wb - 1 - k)..8 * (wb - k)]);
        }
    }
    out.truncate(8 * alg.out_len());
    out
}

/// The digest of `msg`.
pub fn sha2(b: &mut Builder, alg: HashAlg, msg: &[Bit]) -> Bits {
    sha2_finish(b, alg, &sha2_iv(alg), 0, msg)
}

/// The two keyed chaining values of HMAC, computed once per key.
#[derive(Clone)]
pub struct HmacKey {
    pub alg: HashAlg,
    inner: Vec<Bits>,
    outer: Vec<Bits>,
}

/// Key an HMAC with `key` (at most one block long).
pub fn hmac_key(b: &mut Builder, alg: HashAlg, key: &[Bit]) -> HmacKey {
    let bl = alg.block_len();
    assert!(key.len() <= 8 * bl && key.len() % 8 == 0);
    let mut padded = key.to_vec();
    padded.resize(8 * bl, Bit::ZERO);
    let ipad = b.xor_many(&padded, &const_bytes(&vec![0x36; bl]));
    let opad = b.xor_many(&padded, &const_bytes(&vec![0x5c; bl]));
    let iv = sha2_iv(alg);
    HmacKey { alg, inner: sha2_compress(b, alg, &iv, &ipad), outer: sha2_compress(b, alg, &iv, &opad) }
}

/// `HMAC(key, msg)`.
pub fn hmac(b: &mut Builder, key: &HmacKey, msg: &[Bit]) -> Bits {
    let bl = key.alg.block_len();
    let inner = sha2_finish(b, key.alg, &key.inner, bl, msg);
    sha2_finish(b, key.alg, &key.outer, bl, &inner)
}

/// `HKDF-Expand-Label(secret, label, context, len)` for `len` up to one digest, where `key` is
/// [`hmac_key`] of the secret.
pub fn hkdf_expand_label(b: &mut Builder, key: &HmacKey, label: &str, context: &[u8], len: usize) -> Bits {
    assert!(len <= key.alg.out_len());
    let mut info = hkdf_label(len, label, context);
    info.push(1);
    let mut out = hmac(b, key, &const_bytes(&info));
    out.truncate(8 * len);
    out
}

// ---------------------------------------------------------------------------------------------
// Keccak.
// ---------------------------------------------------------------------------------------------

/// `Keccak-f[1600]` on 25 lanes of 64 bits (lane `x + 5y`, least significant bit first).
/// 1,600 AND gates per round, all in the `chi` step.
pub fn keccak_f(b: &mut Builder, a: &mut [Bits]) {
    assert_eq!(a.len(), 25);
    let rotl = |x: &[Bit], r: usize| -> Bits { (0..64).map(|i| x[(i + 64 - r % 64) % 64]).collect() };
    for rc in keccak::RC {
        let mut c: Vec<Bits> = Vec::with_capacity(5);
        for x in 0..5 {
            let mut acc = a[x].clone();
            for y in 1..5 {
                acc = b.xor_many(&acc, &a[x + 5 * y]);
            }
            c.push(acc);
        }
        for x in 0..5 {
            let d = b.xor_many(&c[(x + 4) % 5], &rotl(&c[(x + 1) % 5], 1));
            for y in 0..5 {
                a[x + 5 * y] = b.xor_many(&a[x + 5 * y], &d);
            }
        }
        let mut bb: Vec<Bits> = vec![Vec::new(); 25];
        for x in 0..5 {
            for y in 0..5 {
                bb[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(&a[x + 5 * y], keccak::RHO[x + 5 * y] as usize);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                let lane: Bits = (0..64)
                    .map(|i| {
                        let n = b.not(bb[(x + 1) % 5 + 5 * y][i]);
                        let m = b.and(n, bb[(x + 2) % 5 + 5 * y][i]);
                        b.xor(bb[x + 5 * y][i], m)
                    })
                    .collect();
                a[x + 5 * y] = lane;
            }
        }
        a[0] = b.xor_many(&a[0], &const_word(u128::from(rc), 64));
    }
}

/// SHA3-512 of a message of at most 71 bytes: one permutation.
pub fn sha3_512_short(b: &mut Builder, msg: &[Bit]) -> Bits {
    assert!(msg.len() % 8 == 0 && msg.len() / 8 < keccak::SHA3_512_RATE);
    let mut bits = msg.to_vec();
    bits.extend(const_bytes(&[keccak::SHA3_SUFFIX]));
    bits.resize(8 * keccak::SHA3_512_RATE, Bit::ZERO);
    let last = bits.len() - 1;
    bits[last] = b.xor(bits[last], Bit::ONE); // 0x80 in the last rate byte
    bits.resize(1600, Bit::ZERO);
    let mut state: Vec<Bits> = bits.chunks(64).map(<[Bit]>::to_vec).collect();
    keccak_f(b, &mut state);
    state.concat()[..512].to_vec()
}

// ---------------------------------------------------------------------------------------------
// ChaCha20.
// ---------------------------------------------------------------------------------------------

/// The ChaCha20 block function: 64 keystream bytes for `(key, counter, nonce)`.
pub fn chacha20_block(b: &mut Builder, key: &[Bit], counter: u32, nonce: &[Bit]) -> Bits {
    assert_eq!((key.len(), nonce.len()), (256, 96));
    let rotl = |x: &[Bit], r: usize| -> Bits { (0..32).map(|i| x[(i + 32 - r) % 32]).collect() };
    let mut init: Vec<Bits> = pqtlsn_crypto::chacha20::SIGMA.iter().map(|c| const_word(u128::from(*c), 32)).collect();
    init.extend(key.chunks(32).map(<[Bit]>::to_vec));
    init.push(const_word(u128::from(counter), 32));
    init.extend(nonce.chunks(32).map(<[Bit]>::to_vec));
    let mut s = init.clone();
    let qr = |b: &mut Builder, s: &mut Vec<Bits>, a: usize, bi: usize, c: usize, d: usize| {
        s[a] = add(b, &s[a], &s[bi]);
        let t = b.xor_many(&s[d], &s[a]);
        s[d] = rotl(&t, 16);
        s[c] = add(b, &s[c], &s[d]);
        let t = b.xor_many(&s[bi], &s[c]);
        s[bi] = rotl(&t, 12);
        s[a] = add(b, &s[a], &s[bi]);
        let t = b.xor_many(&s[d], &s[a]);
        s[d] = rotl(&t, 8);
        s[c] = add(b, &s[c], &s[d]);
        let t = b.xor_many(&s[bi], &s[c]);
        s[bi] = rotl(&t, 7);
    };
    for _ in 0..10 {
        qr(b, &mut s, 0, 4, 8, 12);
        qr(b, &mut s, 1, 5, 9, 13);
        qr(b, &mut s, 2, 6, 10, 14);
        qr(b, &mut s, 3, 7, 11, 15);
        qr(b, &mut s, 0, 5, 10, 15);
        qr(b, &mut s, 1, 6, 11, 12);
        qr(b, &mut s, 2, 7, 8, 13);
        qr(b, &mut s, 3, 4, 9, 14);
    }
    let mut out = Vec::with_capacity(512);
    for i in 0..16 {
        out.extend(add(b, &s[i], &init[i]));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// ML-KEM decoding.
// ---------------------------------------------------------------------------------------------

/// `Decode`: from every party's additive share of the 256 coefficients of
/// `w = v - s^T u (mod q)` (12 bits each) to the 256 message bits, `m_i = 1` iff
/// `w_i mod q` lies in `[833, 2496]`.
///
/// The integer sum `S` of `n` shares is `w + k q` for some `0 <= k < n`, so the bit is the parity
/// of the number of thresholds `833 + k q` and `2497 + k q` that `S` reaches.
pub fn mlkem_decode(b: &mut Builder, shares: &[Vec<Bits>]) -> Bits {
    let n = shares.len();
    assert!(n >= 1 && shares.iter().all(|s| s.len() == 256 && s.iter().all(|c| c.len() == 12)));
    let width = 12 + (usize::BITS - (n - 1).leading_zeros()) as usize;
    let q = u64::from(Q);
    (0..256)
        .map(|i| {
            let mut sum: Bits = shares[0][i].clone();
            sum.resize(width, Bit::ZERO);
            for s in &shares[1..] {
                let mut next = s[i].clone();
                next.resize(width, Bit::ZERO);
                sum = add(b, &sum, &next);
            }
            let mut m = Bit::ZERO;
            for k in 0..n as u64 {
                for t in [u64::from(DECODE_ONE_RANGE.0), u64::from(DECODE_ONE_RANGE.1) + 1] {
                    let ge = ge_const(b, &sum, &[t + k * q]);
                    m = b.xor(m, ge);
                }
            }
            m
        })
        .collect()
}

/// The rounding width of [`mlkem_decode_rounded`] for `parties` shares, or `None` where the
/// exact decode is used. Chosen in `analysis/decode_failure.py` so that a decapsulation fails with
/// probability at most `2^-128` for ML-KEM-768 and ML-KEM-1024; the correctness margin for each
/// width is proved in `lean/PqTlsn/LocalRounding.lean` (`rounded_six`, `rounded3_k6`,
/// `rounded4_k7`, `rounded5_k7`).
#[must_use]
pub const fn decode_rounding_bits(parties: usize) -> Option<usize> {
    match parties {
        2 | 3 => Some(6),
        4 | 5 => Some(7),
        _ => None,
    }
}

/// One party's local rounding of its share `w < q`: `round(2^k w / q) mod 2^k`, half up.
#[must_use]
pub const fn round_share(k: usize, w: u16) -> u16 {
    let q = Q as u32;
    ((((w as u32) << (k + 1)) + q) / (2 * q) % (1 << k)) as u16
}

/// `Decode` from locally rounded shares (Coron, Gérard, Montoya, Zeitoun, ePrint 2021/1314,
/// Algorithm 13): each party inputs [`round_share`] of its 256 coefficient shares (`k` bits each);
/// the circuit adds them modulo `2^k` and reads the message bit as the XOR of the top two bits.
/// `(n - 1)(k - 1)` AND gates per coefficient. Equal to the FIPS 203 decode whenever the
/// coefficient lies farther than `n q / 2^(k+1)` from both decision boundaries.
pub fn mlkem_decode_rounded(b: &mut Builder, shares: &[Vec<Bits>], k: usize) -> Bits {
    assert!(!shares.is_empty() && k >= 2);
    assert!(shares.iter().all(|s| s.len() == 256 && s.iter().all(|c| c.len() == k)));
    (0..256)
        .map(|i| {
            let mut acc = shares[0][i].clone();
            for s in &shares[1..] {
                acc = add(b, &acc, &s[i]);
            }
            b.xor(acc[k - 1], acc[k - 2])
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Centered binomial noise from XOR-shared bits (keygen B2A).
// ---------------------------------------------------------------------------------------------

/// One `CBD_2` coefficient from XOR-shared bits, converted to additive shares modulo `q`.
///
/// `bits[p]` are party `p`'s shares of the four uniform bits `(a1, a2, b1, b2)`; `masks[j]` is
/// party `j + 1`'s uniform `r_(j+1)` in `0..q` (12 bits). The output, for party 0 only, is
/// `(a1 + a2 + !b1 + !b2 + sum_j r_j) mod q`. With party 1 holding `-r_1 - 2` and every other
/// party `-r_j`, the shares sum to `a1 + a2 - b1 - b2`, which is `CBD_2` exactly when one
/// party's bits are uniform. Three AND gates for the bit count and one modular adder per mask.
pub fn cbd2_to_additive(b: &mut Builder, bits: &[[Bit; 4]], masks: &[Bits]) -> Bits {
    assert!(!bits.is_empty() && masks.len() + 1 == bits.len());
    let mut x = [Bit::ZERO; 4];
    for share in bits {
        for i in 0..4 {
            x[i] = b.xor(x[i], share[i]);
        }
    }
    let (nb1, nb2) = (b.not(x[2]), b.not(x[3]));
    // Full adder a1 + a2 + !b1, then add !b2: t in 0..=4 as three bits.
    let p = b.xor(x[0], x[1]);
    let s1 = b.xor(p, nb1);
    let g = b.and(x[0], x[1]);
    let pc = b.and(p, nb1);
    let c1 = b.xor(g, pc);
    let bit0 = b.xor(s1, nb2);
    let c2 = b.and(s1, nb2);
    let bit1 = b.xor(c1, c2);
    let bit2 = b.and(c1, c2);
    let mut acc: Bits = vec![bit0, bit1, bit2];
    acc.resize(12, Bit::ZERO);
    let q = [u64::from(Q)];
    for m in masks {
        assert_eq!(m.len(), 12);
        acc = add_mod(b, &acc, m, &q);
    }
    acc
}

// ---------------------------------------------------------------------------------------------
// Shamir sharing over GF(2^8): XOR gates only.
// ---------------------------------------------------------------------------------------------

/// Multiply the byte `v` by the public constant `c` in `GF(2^8)`.
pub fn gf256_mul_const(b: &mut Builder, v: &[Bit], c: u8) -> Bits {
    assert_eq!(v.len(), 8);
    let cols = shamir::mul_const_columns(c);
    (0..8)
        .map(|r| {
            let mut acc = Bit::ZERO;
            for (i, col) in cols.iter().enumerate() {
                if (col >> r) & 1 == 1 {
                    acc = b.xor(acc, v[i]);
                }
            }
            acc
        })
        .collect()
}

/// Shamir shares of the byte string `secret` for `seats` seats: `coeffs` are the `t - 1` random
/// coefficient strings. Share `j` is `secret + sum_k coeffs[k-1] * x_j^k` bytewise. No AND gates.
pub fn shamir_shares(b: &mut Builder, secret: &[Bit], coeffs: &[Bits], seats: usize) -> Vec<Bits> {
    assert!(secret.len() % 8 == 0 && coeffs.iter().all(|c| c.len() == secret.len()));
    (0..seats)
        .map(|j| {
            let x = shamir::eval_point(j);
            let mut share = secret.to_vec();
            let mut xp = 1u8;
            for c in coeffs {
                xp = shamir::gf256_mul(xp, x);
                for (byte, cb) in c.chunks(8).enumerate() {
                    let prod = gf256_mul_const(b, cb, xp);
                    for r in 0..8 {
                        share[8 * byte + r] = b.xor(share[8 * byte + r], prod[r]);
                    }
                }
            }
            share
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, bytes_to_bits, Circuit};
    use pqtlsn_crypto::field::{Fe1305, Fe25519};
    use pqtlsn_crypto::kdf;
    use pqtlsn_crypto::rng::Prg;

    /// Build with `f` over `secret.len()` secret input bytes, evaluate, return the output bytes.
    fn run(secret: &[u8], f: impl FnOnce(&mut Builder, &[Bit]) -> Bits) -> (Vec<u8>, Circuit) {
        let mut b = Builder::new();
        let inp = b.inputs(0, 8 * secret.len());
        let out = f(&mut b, &inp);
        let c = b.finish();
        let w = c.eval(&bytes_to_bits(secret));
        let bits: Vec<bool> = out.iter().map(|o| Circuit::read(&w, *o)).collect();
        (bits_to_bytes(&bits), c)
    }

    #[test]
    fn adders_and_comparisons() {
        let mut prg = Prg::new(&[1u8; 32], 0);
        for _ in 0..50 {
            let (x, y, c) = (prg.next_u64() as u32, prg.next_u64() as u32, prg.next_u64() as u32);
            let mut inp = x.to_le_bytes().to_vec();
            inp.extend_from_slice(&y.to_le_bytes());
            let (out, _) = run(&inp, |b, i| {
                let mut o = add(b, &i[..32], &i[32..]);
                let ge = ge_const(b, &i[..32], &[u64::from(c)]);
                let (s2, carry) = add_carry(b, &i[..32], &i[32..], Bit::ONE);
                o.push(ge);
                o.push(carry);
                o.extend(vec![Bit::ZERO; 6]);
                o.extend(s2);
                o
            });
            assert_eq!(out[..4], x.wrapping_add(y).to_le_bytes());
            assert_eq!(out[4] & 1, u8::from(x >= c));
            assert_eq!((out[4] >> 1) & 1, u8::from(u64::from(x) + u64::from(y) + 1 > u64::from(u32::MAX)));
            assert_eq!(out[5..9], x.wrapping_add(y).wrapping_add(1).to_le_bytes());
        }
        // ge_const with a constant wider than the value.
        let (out, _) = run(&[0xff], |b, i| {
            let mut o = vec![ge_const(b, i, &[256]), ge_const(b, i, &[255]), ge_const(b, i, &[0])];
            o.resize(8, Bit::ZERO);
            o
        });
        assert_eq!(out[0], 0b110);
    }

    #[test]
    fn modular_adders_match_the_fields() {
        let mut prg = Prg::new(&[2u8; 32], 0);
        for _ in 0..20 {
            let (x, y) = (Fe25519::random(&mut prg), Fe25519::random(&mut prg));
            let mut inp = x.to_bytes_le().to_vec();
            inp.extend_from_slice(&y.to_bytes_le());
            let p = Fe25519::modulus();
            let (out, c) = run(&inp, |b, i| {
                let mut s = add_mod(b, &i[..255], &i[256..511], &p);
                s.push(Bit::ZERO);
                let mut d = sub_mod(b, &i[..255], &i[256..511], &p);
                d.push(Bit::ZERO);
                s.extend(d);
                s
            });
            assert_eq!(out[..32], x.add(&y).to_bytes_le());
            assert_eq!(out[32..], x.sub(&y).to_bytes_le());
            assert!(c.ands < 255 * 8);

            let (x, y) = (Fe1305::random(&mut prg), Fe1305::random(&mut prg));
            let mut inp = x.to_bytes_le()[..17].to_vec();
            inp.extend_from_slice(&y.to_bytes_le()[..17]);
            let p = Fe1305::modulus();
            let (out, _) = run(&inp, |b, i| {
                let mut s = add_mod(b, &i[..130], &i[136..266], &p);
                s.resize(136, Bit::ZERO);
                let mut d = sub_mod(b, &i[..130], &i[136..266], &p);
                d.resize(136, Bit::ZERO);
                s.extend(d);
                s
            });
            assert_eq!(out[..17], x.add(&y).to_bytes_le()[..17]);
            assert_eq!(out[17..], x.sub(&y).to_bytes_le()[..17]);
        }
        // x - 0 and 0 - x.
        let x = Fe25519::from_u64(5);
        let mut inp = x.to_bytes_le().to_vec();
        inp.extend_from_slice(&[0u8; 32]);
        let p = Fe25519::modulus();
        let (out, _) = run(&inp, |b, i| {
            let mut s = sub_mod(b, &i[..255], &i[256..511], &p);
            s.push(Bit::ZERO);
            let mut d = sub_mod(b, &i[256..511], &i[..255], &p);
            d.push(Bit::ZERO);
            s.extend(d);
            s
        });
        assert_eq!(out[..32], x.to_bytes_le());
        assert_eq!(out[32..], x.neg().to_bytes_le());
    }

    #[test]
    fn sha2_matches_native_and_folds_public_prefixes() {
        let mut prg = Prg::new(&[3u8; 32], 0);
        for alg in [HashAlg::Sha256, HashAlg::Sha384] {
            for len in [0usize, 1, 55, 56, 64, 111, 112, 130, 200] {
                let msg = prg.bytes(len);
                let (out, _) = run(&msg, |b, i| sha2(b, alg, i));
                assert_eq!(out, alg.hash(&msg), "{alg:?} len {len}");
            }
            // A fully public message costs no gates; a public first block costs none either.
            let mut b = Builder::new();
            let d = sha2(&mut b, alg, &const_bytes(b"public"));
            assert_eq!(b.and_count(), 0);
            let bits: Vec<bool> = d.iter().map(|x| matches!(x, Bit::Const(true))).collect();
            assert_eq!(bits_to_bytes(&bits), alg.hash(b"public"));
        }
        let (_, c) = run(&[7u8; 32], |b, i| sha2(b, HashAlg::Sha256, i));
        assert!((20_000..23_500).contains(&c.ands), "SHA-256 compression: {} ANDs", c.ands);
        let (_, c) = run(&[7u8; 32], |b, i| sha2(b, HashAlg::Sha384, i));
        assert!((50_000..60_000).contains(&c.ands), "SHA-512 compression: {} ANDs", c.ands);
    }

    #[test]
    fn hmac_and_expand_label_match_native() {
        let mut prg = Prg::new(&[4u8; 32], 0);
        for alg in [HashAlg::Sha256, HashAlg::Sha384] {
            let key = prg.bytes(alg.out_len());
            let msg = prg.bytes(77);
            let (out, _) = run(&key, |b, i| {
                let k = hmac_key(b, alg, i);
                let mut o = hmac(b, &k, &const_bytes(&msg));
                o.extend(hkdf_expand_label(b, &k, "c hs traffic", &msg[..alg.out_len()], alg.out_len()));
                o.extend(hkdf_expand_label(b, &k, "iv", b"", 12));
                o
            });
            let hl = alg.out_len();
            assert_eq!(out[..hl], kdf::hmac(alg, &key, &[&msg]));
            assert_eq!(out[hl..2 * hl], kdf::hkdf_expand_label(alg, &key, "c hs traffic", &msg[..hl], hl));
            assert_eq!(out[2 * hl..], kdf::hkdf_expand_label(alg, &key, "iv", b"", 12));
            // Secret message under a public key (HKDF-Extract with a public salt).
            let (out, _) = run(&msg, |b, i| {
                let k = hmac_key(b, alg, &const_bytes(&key));
                hmac(b, &k, i)
            });
            assert_eq!(out, kdf::hmac(alg, &key, &[&msg]));
        }
    }

    #[test]
    fn keccak_matches_native() {
        let mut prg = Prg::new(&[5u8; 32], 0);
        let msg = prg.bytes(64);
        let (out, c) = run(&msg, |b, i| sha3_512_short(b, i));
        assert_eq!(out, pqtlsn_crypto::keccak::sha3_512(&msg));
        assert!(c.ands <= 38_400 && c.ands > 36_000, "{}", c.ands);
        assert_eq!(c.and_depth(), 24);
        // G(m || h) with a public h: the ML-KEM shared secret.
        let (m, h) = (prg.seed(), prg.seed());
        let (out, _) = run(&m, |b, i| {
            let mut msg = i.to_vec();
            msg.extend(const_bytes(&h));
            sha3_512_short(b, &msg)[..256].to_vec()
        });
        assert_eq!(out, pqtlsn_crypto::mlkem::shared_secret_from_message(&m, &h));
    }

    #[test]
    fn chacha20_matches_native() {
        let mut prg = Prg::new(&[6u8; 32], 0);
        let (key, nonce) = (prg.seed(), prg.bytes(12));
        let mut inp = key.to_vec();
        inp.extend_from_slice(&nonce);
        let (out, c) = run(&inp, |b, i| chacha20_block(b, &i[..256], 7, &i[256..]));
        assert_eq!(out, pqtlsn_crypto::chacha20::block(&key, 7, &nonce.clone().try_into().unwrap()));
        assert!(c.ands < 10_500, "{}", c.ands);
    }

    #[test]
    fn mlkem_decode_matches_native_for_every_boundary() {
        use pqtlsn_crypto::mlkem::decode_bit;
        let mut prg = Prg::new(&[7u8; 32], 0);
        for n in [2usize, 3, 5] {
            // Coefficient i targets w = boundary values and random values, split into n shares.
            let targets: Vec<u16> = (0..256)
                .map(|i| match i {
                    0 => 0,
                    1 => 832,
                    2 => 833,
                    3 => 2496,
                    4 => 2497,
                    5 => 3328,
                    _ => prg.below(3329) as u16,
                })
                .collect();
            let mut shares = vec![vec![0u16; 256]; n];
            for i in 0..256 {
                let mut acc = 0u32;
                for s in shares.iter_mut().take(n - 1) {
                    s[i] = prg.below(3329) as u16;
                    acc += u32::from(s[i]);
                }
                shares[n - 1][i] = ((u32::from(targets[i]) + 3329 * n as u32 - acc) % 3329) as u16;
            }
            let mut b = Builder::new();
            let ins: Vec<Vec<Bits>> = (0..n).map(|p| (0..256).map(|_| b.inputs(p, 12)).collect()).collect();
            let out = mlkem_decode(&mut b, &ins);
            let c = b.finish();
            let mut vals = Vec::new();
            for s in &shares {
                for coeff in s {
                    vals.extend((0..12).map(|k| (coeff >> k) & 1 == 1));
                }
            }
            let w = c.eval(&vals);
            for i in 0..256 {
                assert_eq!(Circuit::read(&w, out[i]), decode_bit(targets[i]) == 1, "n = {n}, w = {}", targets[i]);
            }
            if n == 2 {
                assert!(c.ands < 17_000, "{}", c.ands);
            }
        }
    }

    /// Every boundary case the Lean theorems name, including the tightness witnesses: the
    /// circuit equals the Lean definition of the rounded decode on the witnesses (which disagree
    /// with FIPS 203) and equals FIPS 203 on every share split of the coefficients at the proved
    /// margin.
    #[test]
    fn rounded_decode_matches_the_lean_statements() {
        use pqtlsn_crypto::mlkem::decode_bit;
        let q = u32::from(Q);
        let eval = |shares: &[Vec<u16>], k: usize| -> Vec<bool> {
            let n = shares.len();
            let mut b = Builder::new();
            let ins: Vec<Vec<Bits>> = (0..n).map(|p| (0..256).map(|_| b.inputs(p, k)).collect()).collect();
            let out = mlkem_decode_rounded(&mut b, &ins, k);
            let c = b.finish();
            let mut vals = Vec::new();
            for s in shares {
                for w in s {
                    let r = round_share(k, *w);
                    vals.extend((0..k).map(|j| (r >> j) & 1 == 1));
                }
            }
            let w = c.eval(&vals);
            out.iter().map(|o| Circuit::read(&w, *o)).collect()
        };
        // Tightness witnesses from LocalRounding.lean: FIPS 203 says one, the rounded decode zero.
        let witnesses: [(usize, &[u16]); 5] = [
            (7, &[2484, 3316]),
            (6, &[2679, 3095]),
            (6, &[2679, 2679, 407]),
            (7, &[3004, 3004, 3108, 3316]),
            (7, &[3004, 3004, 3004, 3004, 407]),
        ];
        for (k, ws) in witnesses {
            let shares: Vec<Vec<u16>> = ws.iter().map(|w| vec![*w; 256]).collect();
            let w = ws.iter().map(|x| u32::from(*x)).sum::<u32>() % q;
            assert_eq!(decode_bit(w as u16), 1);
            assert!(eval(&shares, k).iter().all(|b| !b), "witness {ws:?}");
        }
        // At the proved margins (n, k, margin): every coefficient whose distance from a boundary
        // is at least margin/4, split into n shares in 256 different ways, decodes as FIPS 203.
        let mut prg = Prg::new(&[11u8; 32], 0);
        for (n, k, margin) in [(2usize, 6usize, 208u32), (2, 7, 104), (3, 6, 313), (4, 7, 209), (5, 7, 261)] {
            let clear = |w: u32| 4 * w + margin <= q || (q + margin <= 4 * w && 4 * w + margin <= 3 * q) || 3 * q + margin <= 4 * w;
            // The extreme coefficients that are still clear, on both sides of both boundaries.
            let edge: Vec<u32> = (0..q).filter(|w| clear(*w) && (!clear(w + 1) || *w == 0 || !clear(w - 1))).collect();
            assert!(edge.len() >= 4);
            for &w in &edge {
                let mut shares = vec![vec![0u16; 256]; n];
                for i in 0..256 {
                    let mut acc = 0u32;
                    for s in shares.iter_mut().take(n - 1) {
                        s[i] = prg.below(3329) as u16;
                        acc += u32::from(s[i]);
                    }
                    shares[n - 1][i] = ((w + q * n as u32 - acc) % q) as u16;
                }
                let want = decode_bit(w as u16) == 1;
                assert!(eval(&shares, k).iter().all(|b| *b == want), "n = {n} k = {k} w = {w}");
            }
        }
        // Cost: (n - 1)(k - 1) AND gates per coefficient.
        let mut b = Builder::new();
        let ins: Vec<Vec<Bits>> = (0..2).map(|p| (0..256).map(|_| b.inputs(p, 6)).collect()).collect();
        let _ = mlkem_decode_rounded(&mut b, &ins, 6);
        assert_eq!(b.and_count(), 256 * 5);
    }

    #[test]
    fn cbd_gadget_gives_additive_shares_of_the_binomial_value() {
        let mut prg = Prg::new(&[9u8; 32], 0);
        for n in [2usize, 3] {
            for trial in 0..64 {
                let mut b = Builder::new();
                let bits: Vec<[Bit; 4]> = (0..n).map(|p| b.inputs(p, 4).try_into().unwrap()).collect();
                let masks: Vec<Bits> = (1..n).map(|p| b.inputs(p, 12)).collect();
                let out = cbd2_to_additive(&mut b, &bits, &masks);
                let c = b.finish();
                let shares: Vec<[bool; 4]> = (0..n).map(|_| core::array::from_fn(|_| prg.next_bool())).collect();
                let r: Vec<u16> = (1..n).map(|_| prg.below(3329) as u16).collect();
                let mut vals = Vec::new();
                for sh in &shares {
                    vals.extend_from_slice(sh);
                }
                for m in &r {
                    vals.extend((0..12).map(|k| (m >> k) & 1 == 1));
                }
                let w = c.eval(&vals);
                let got: u32 = (0..12).map(|k| u32::from(Circuit::read(&w, out[k])) << k).sum();
                let x: Vec<i32> = (0..4).map(|i| shares.iter().fold(0, |a, s| a ^ i32::from(s[i]))).collect();
                let want = x[0] + x[1] - x[2] - x[3];
                // Recombine: party 0 holds `got`, party 1 holds -r_1 - 2, others -r_j.
                let mut sum = i64::from(got) - 2;
                for m in &r {
                    sum -= i64::from(*m);
                }
                assert!(got < 3329, "n = {n} trial {trial}");
                assert_eq!(sum.rem_euclid(3329), i64::from(want).rem_euclid(3329), "n = {n} trial {trial}");
            }
        }
        let mut b = Builder::new();
        let bits: Vec<[Bit; 4]> = (0..2).map(|p| b.inputs(p, 4).try_into().unwrap()).collect();
        let masks = vec![b.inputs(1, 12)];
        let _ = cbd2_to_additive(&mut b, &bits, &masks);
        assert!(b.and_count() <= 40, "{}", b.and_count());
    }

    #[test]
    fn shamir_gadget_matches_native_and_is_linear() {
        let mut prg = Prg::new(&[8u8; 32], 0);
        let secret = prg.bytes(32);
        let coeffs = vec![prg.bytes(32), prg.bytes(32)];
        let mut inp = secret.clone();
        inp.extend(coeffs.concat());
        let (out, c) = run(&inp, |b, i| {
            let cs: Vec<Bits> = vec![i[256..512].to_vec(), i[512..768].to_vec()];
            shamir_shares(b, &i[..256], &cs, 5).concat()
        });
        assert_eq!(c.ands, 0);
        let want = shamir::share_with_coeffs(&secret, &coeffs, 5);
        assert_eq!(out, want.concat());
    }
}
