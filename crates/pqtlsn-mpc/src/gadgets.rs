//! Circuit gadgets for the TLS 1.3 client: SHA-256 / SHA-384, HMAC, `HKDF-Expand-Label`,
//! `Keccak-f[1600]`, ChaCha20, the ML-KEM message decoding, modular adders for additive shares,
//! and Shamir sharing over `GF(2^8)`.
//!
//! Byte strings are bit vectors with the least significant bit of each byte first. Every gadget
//! is tested against the native implementation in `pqtlsn-crypto`.

use crate::circuit::{const_bytes, Bit, Builder};
use crate::shamir;
use crate::xorand::Artifact;
use pqtlsn_crypto::field::{Fe1305, Fe25519};
use pqtlsn_crypto::kdf::{hkdf_label, HashAlg};
use pqtlsn_crypto::keccak;
use pqtlsn_crypto::mlkem::{DECODE_ONE_RANGE, Q};
use pqtlsn_crypto::sha2::{IV256, IV384};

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
    let not_c: Bits = (0..x.len()).map(|i| Bit::Const(!(i / 64 < c.len() && (c[i / 64] >> (i % 64)) & 1 == 1))).collect();
    for (i, limb) in c.iter().enumerate() {
        for bit in 0..64 {
            if 64 * i + bit >= x.len() && (limb >> bit) & 1 == 1 {
                return Bit::ZERO; // c does not fit in x's width
            }
        }
    }
    add_carry(b, x, &not_c, Bit::ONE).1
}

/// The Lean-emitted circuit for `x ± y mod p` at `x`'s width: Poly1305's `2^130 - 5`, Curve25519's
/// `2^255 - 19` and (addition only) ML-KEM's `q`. Any other modulus has no proved circuit.
fn modular(width: usize, p: &[u64], sub: bool) -> Artifact {
    let trim = |l: &[u64]| {
        let mut v = l.to_vec();
        while v.last() == Some(&0) {
            v.pop();
        }
        v
    };
    let p = trim(p);
    match width {
        130 if p == trim(&Fe1305::modulus()) => {
            if sub {
                Artifact::SubModP1305
            } else {
                Artifact::AddModP1305
            }
        }
        255 if p == trim(&Fe25519::modulus()) => {
            if sub {
                Artifact::SubModP25519
            } else {
                Artifact::AddModP25519
            }
        }
        12 if !sub && p == [u64::from(Q)] => Artifact::AddModQ,
        w => panic!("no Lean-emitted modular {} on {w} bits for {p:?}", if sub { "subtractor" } else { "adder" }),
    }
}

/// `(x + y) mod p` for `x + y < 2 p` (in particular `x, y < p`), `p` given as little-endian limbs
/// and `x.len()` its bit length: the Lean-emitted circuit with theorem
/// `PqTlsn.Circuit.Arith.addMod_circuit_eval`, for the moduli [`modular`] lists.
pub fn add_mod(b: &mut Builder, x: &[Bit], y: &[Bit], p: &[u64]) -> Bits {
    assert_eq!(x.len(), y.len());
    let mut i = x.to_vec();
    i.extend_from_slice(y);
    modular(x.len(), p, false).circuit().instantiate(b, &i)
}

/// `(x - y) mod p` for `x < p`, `y <= p`: the Lean-emitted circuit with theorem
/// `PqTlsn.Circuit.Arith.subMod_circuit_eval`.
pub fn sub_mod(b: &mut Builder, x: &[Bit], y: &[Bit], p: &[u64]) -> Bits {
    assert_eq!(x.len(), y.len());
    let mut i = x.to_vec();
    i.extend_from_slice(y);
    modular(x.len(), p, true).circuit().instantiate(b, &i)
}

/// `(x + y) mod 2^128`: the Lean-emitted circuit with theorem
/// `PqTlsn.Circuit.Arith.add_circuit_eval` (Poly1305's final `acc + s`).
pub fn add_2e128(b: &mut Builder, x: &[Bit], y: &[Bit]) -> Bits {
    assert!(x.len() == 128 && y.len() == 128);
    let mut i = x.to_vec();
    i.extend_from_slice(y);
    Artifact::Add2e128.circuit().instantiate(b, &i)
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
/// Both are Lean-emitted circuits whose rows are proved to compute FIPS 180-4: SHA-256
/// [`Artifact::Sha256Compress`] (`PqTlsn.Circuit.Sha256.sha256_circuit_eval`, §6.2.2) and,
/// for SHA-384, the SHA-512 compression [`Artifact::Sha512Compress`]
/// (`PqTlsn.Circuit.Sha512.sha512_circuit_eval`, §6.4.2).
pub fn sha2_compress(b: &mut Builder, alg: HashAlg, state: &[Bits], block: &[Bit]) -> Vec<Bits> {
    let w = word_bits(alg);
    let wb = w / 8;
    assert_eq!(block.len(), 16 * w);
    assert!(state.len() == 8 && state.iter().all(|s| s.len() == w));
    let artifact = match alg {
        HashAlg::Sha256 => Artifact::Sha256Compress,
        HashAlg::Sha384 => Artifact::Sha512Compress,
    };
    // `H_in`, then the block's big-endian words, least significant bit first.
    let mut x: Bits = state.concat();
    for i in 0..16 {
        x.extend((0..w).map(|j| block[8 * (wb * i + (wb - 1 - j / 8)) + j % 8]));
    }
    let out = artifact.circuit().instantiate(b, &x);
    out.chunks(w).map(<[Bit]>::to_vec).collect()
}

/// Finish a hash whose first `absorbed` bytes (a multiple of the block length) are already in
/// `state`: pad `tail`, compress, and return the digest bytes.
pub fn sha2_finish(b: &mut Builder, alg: HashAlg, state: &[Bits], absorbed: usize, tail: &[Bit]) -> Bits {
    let (bl, w) = (alg.block_len(), word_bits(alg));
    assert!(absorbed.is_multiple_of(bl) && tail.len().is_multiple_of(8));
    let total_bits = ((absorbed + tail.len() / 8) as u128) * 8;
    let len_bytes = bl / 8;
    let mut msg: Bits = tail.to_vec();
    msg.extend(const_bytes(&[0x80]));
    while !(msg.len() / 8 + len_bytes).is_multiple_of(bl) {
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
    assert!(key.len() <= 8 * bl && key.len().is_multiple_of(8));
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
    hkdf_expand_label_bits(b, key, label, &const_bytes(context), len)
}

/// [`hkdf_expand_label`] with the context as bits (byte `i` bit `j` at `8 i + j`), so that a
/// transcript hash can be a circuit input instead of a constant folded into the gates.
pub fn hkdf_expand_label_bits(b: &mut Builder, key: &HmacKey, label: &str, context: &[Bit], len: usize) -> Bits {
    assert!(len <= key.alg.out_len() && context.len().is_multiple_of(8));
    let ctx_len = context.len() / 8;
    let mut info = const_bytes(&hkdf_label(len, label, &vec![0; ctx_len]));
    let at = info.len() - context.len();
    info[at..].copy_from_slice(context);
    info.extend(const_bytes(&[1]));
    let mut out = hmac(b, key, &info);
    out.truncate(8 * len);
    out
}

// ---------------------------------------------------------------------------------------------
// Keccak.
// ---------------------------------------------------------------------------------------------

/// `Keccak-f[1600]` on 25 lanes of 64 bits (lane `x + 5y`, least significant bit first).
/// The Lean-emitted circuit [`Artifact::KeccakF1600`], proved to compute FIPS 202 `Keccak-f`
/// (`PqTlsn.Circuit.Keccak.keccak_circuit_eval`): 1,600 AND gates per round, all in `chi`.
pub fn keccak_f(b: &mut Builder, a: &mut [Bits]) {
    assert!(a.len() == 25 && a.iter().all(|l| l.len() == 64));
    let out = Artifact::KeccakF1600.circuit().instantiate(b, &a.concat());
    for (lane, bits) in a.iter_mut().zip(out.chunks(64)) {
        *lane = bits.to_vec();
    }
}

/// SHA3-512 of a message of at most 71 bytes: one permutation.
pub fn sha3_512_short(b: &mut Builder, msg: &[Bit]) -> Bits {
    assert!(msg.len().is_multiple_of(8) && msg.len() / 8 < keccak::SHA3_512_RATE);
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
///
/// The Lean-emitted circuit [`Artifact::ChaCha20Block`], proved to compute RFC 8439 §2.3
/// (`PqTlsn.Circuit.ChaCha20.chacha_circuit_eval`); the public counter is folded in the replay.
pub fn chacha20_block(b: &mut Builder, key: &[Bit], counter: u32, nonce: &[Bit]) -> Bits {
    assert_eq!((key.len(), nonce.len()), (256, 96));
    let mut x: Bits = key.to_vec();
    x.extend(const_word(u128::from(counter), 32));
    x.extend_from_slice(nonce);
    Artifact::ChaCha20Block.circuit().instantiate(b, &x)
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
///
/// Each coefficient is the Lean-emitted circuit [`Artifact::decode`]`(n, k)`, whose theorem
/// (`PqTlsn.Circuit.Decode.decode_n2_k6` .. `decode_n5_k7`) states exactly that: on rounded
/// shares of `w_1 .. w_n < q` with `(Σ w_p) mod q` clear of the proved margin, its output is the
/// FIPS 203 bit. Only the `(n, k)` pairs with a proved margin exist; others panic.
pub fn mlkem_decode_rounded(b: &mut Builder, shares: &[Vec<Bits>], k: usize) -> Bits {
    assert!(shares.iter().all(|s| s.len() == 256 && s.iter().all(|c| c.len() == k)));
    let n = shares.len();
    let c = Artifact::decode(n, k).unwrap_or_else(|| panic!("no proved rounded decode for {n} shares of {k} bits")).circuit();
    (0..256)
        .map(|i| {
            let x: Bits = shares.iter().flat_map(|s| s[i].iter().copied()).collect();
            c.instantiate(b, &x)[0]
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
/// party's bits are uniform (`PqTlsn.Circuit.Arith.cbd_shares`). Three AND gates for the count and
/// one modular adder per mask, both Lean-emitted circuits.
pub fn cbd2_to_additive(b: &mut Builder, bits: &[[Bit; 4]], masks: &[Bits]) -> Bits {
    assert!(!bits.is_empty() && masks.len() + 1 == bits.len());
    let mut x = vec![Bit::ZERO; 4];
    for share in bits {
        for i in 0..4 {
            x[i] = b.xor(x[i], share[i]);
        }
    }
    // a1 + a2 + !b1 + !b2 in 0..=4 (`PqTlsn.Circuit.Arith.cbdCount_circuit_eval`).
    let mut acc = Artifact::Cbd2Count.circuit().instantiate(b, &x);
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
    assert!(secret.len().is_multiple_of(8) && coeffs.iter().all(|c| c.len() == secret.len()));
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
            // The context (a transcript hash) as input wires instead of constants.
            let ctx = &msg[..hl];
            let (out, _) = run(&[key.as_slice(), ctx].concat(), |b, i| {
                let k = hmac_key(b, alg, &i[..8 * hl]);
                hkdf_expand_label_bits(b, &k, "s hs traffic", &i[8 * hl..], hl)
            });
            assert_eq!(out, kdf::hkdf_expand_label(alg, &key, "s hs traffic", ctx, hl));
        }
    }

    #[test]
    fn keccak_matches_native() {
        let mut prg = Prg::new(&[5u8; 32], 0);
        let msg = prg.bytes(64);
        let (out, c) = run(&msg, sha3_512_short);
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
        let witnesses: [(usize, &[u16]); 5] =
            [(7, &[2484, 3316]), (6, &[2679, 3095]), (6, &[2471, 3303, 3303]), (7, &[3004, 3004, 3108, 3316]), (7, &[3316, 3316, 3316, 2484, 3316])];
        for (k, ws) in witnesses {
            let shares: Vec<Vec<u16>> = ws.iter().map(|w| vec![*w; 256]).collect();
            let w = ws.iter().map(|x| u32::from(*x)).sum::<u32>() % q;
            assert_eq!(decode_bit(w as u16), 1);
            assert!(eval(&shares, k).iter().all(|b| !b), "witness {ws:?}");
        }
        // At the proved margins (n, k, margin): every coefficient whose distance from a boundary
        // is at least margin/4, split into n shares in 256 different ways, decodes as FIPS 203.
        let mut prg = Prg::new(&[11u8; 32], 0);
        for (n, k, margin) in [(2usize, 6usize, 208u32), (2, 7, 104), (3, 6, 312), (4, 7, 208), (5, 7, 260)] {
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

/// Whether one byte (eight bits, least significant first) is printable ASCII, `0x20..=0x7E`:
/// `!b7 & (b6 | b5) & !(b0 & .. & b6)`, nine AND gates: the Lean-emitted circuit with theorem
/// `PqTlsn.Circuit.Arith.printable_circuit_eval`. The class of private header-value bytes (`pqtlsn_tls::request::ByteClass`):
/// such a byte cannot be CR, LF, NUL or DEL, so it cannot end a header line.
pub fn printable_ascii(b: &mut Builder, byte: &[Bit]) -> Bit {
    assert_eq!(byte.len(), 8);
    Artifact::PrintableAscii.circuit().instantiate(b, byte)[0]
}

#[cfg(test)]
mod printable_tests {
    use super::*;

    /// Exhaustive against the clear class, all 256 bytes.
    #[test]
    fn printable_ascii_matches_the_byte_class() {
        let mut b = Builder::new();
        let x = b.inputs(0, 8);
        let ok = printable_ascii(&mut b, &x);
        let c = b.finish();
        assert!(c.ands <= 9);
        for v in 0..=255u8 {
            let bits: Vec<bool> = (0..8).map(|i| (v >> i) & 1 == 1).collect();
            let w = c.eval(&bits);
            assert_eq!(crate::circuit::Circuit::read(&w, ok), pqtlsn_tls::request::ByteClass::Printable.admits(v), "{v:#04x}");
        }
    }
}
