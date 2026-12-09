//! FIPS 203 ML-KEM-768 and ML-KEM-1024, and the linear share arithmetic for a distributed client.
//!
//! The first half is the standard KEM: key generation, encapsulation, and decapsulation with the
//! full-ciphertext constant-time Fujisaki-Okamoto comparison and implicit rejection.
//!
//! The second half is what a TLS 1.3 *client* split across several parties needs. Everything that
//! touches the secret vector `s` in ML-KEM is linear over `R_q = Z_3329[X]/(X^256 + 1)`:
//!
//! * key generation, `t_hat = A_hat * s_hat + e_hat`: each party adds a share
//!   ([`keygen_share`], [`combine_public_shares`]);
//! * decapsulation, `w = v - NTT^-1(s_hat^T * NTT(u))`: each party computes an additive share of
//!   `w` with no interaction ([`ntt_dot_sub_3329`], [`decaps_share`]).
//!
//! Only the rounding `w -> m` and the hash `G(m || H(ek))` are non-linear, and those run inside
//! the MPC engine. The party-side secret is [`SecretShare`], which is neither `Clone` nor `Copy`.

use crate::ct;
use crate::keccak::{sha3_256, sha3_512_parts, shake128, shake256, shake256_parts};
use crate::rng::Prg;
use zeroize::Zeroize;

/// The modulus `q`.
pub const Q: u16 = 3329;
/// Coefficients per polynomial.
pub const N: usize = 256;
/// A polynomial of `R_q` (or its NTT image), coefficients in `0..q`.
pub type Poly = [u16; N];

/// An ML-KEM parameter set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Params {
    pub name: &'static str,
    /// Module rank.
    pub k: usize,
    pub eta1: usize,
    pub eta2: usize,
    pub du: usize,
    pub dv: usize,
}

/// ML-KEM-768 (NIST category 3).
pub const ML_KEM_768: Params = Params { name: "ML-KEM-768", k: 3, eta1: 2, eta2: 2, du: 10, dv: 4 };
/// ML-KEM-1024 (NIST category 5, CNSA 2.0).
pub const ML_KEM_1024: Params = Params { name: "ML-KEM-1024", k: 4, eta1: 2, eta2: 2, du: 11, dv: 5 };

impl Params {
    /// Encapsulation key length.
    #[must_use]
    pub const fn ek_len(&self) -> usize {
        384 * self.k + 32
    }
    /// Decapsulation key length.
    #[must_use]
    pub const fn dk_len(&self) -> usize {
        768 * self.k + 96
    }
    /// Ciphertext length.
    #[must_use]
    pub const fn ct_len(&self) -> usize {
        32 * (self.du * self.k + self.dv)
    }
    /// Length of the `u` part of a ciphertext.
    #[must_use]
    pub const fn ct_u_len(&self) -> usize {
        32 * self.du * self.k
    }
}

/// Why an ML-KEM operation refused its input.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MlKemError {
    /// Wrong length for the parameter set.
    Length,
    /// An encapsulation key coefficient is not reduced modulo `q` (FIPS 203 section 7.2).
    EkModulus,
    /// The decapsulation key's stored `H(ek)` does not match its `ek` (FIPS 203 section 7.3).
    DkHash,
}

impl core::fmt::Display for MlKemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Length => "wrong length for the ML-KEM parameter set",
            Self::EkModulus => "encapsulation key is not reduced modulo q",
            Self::DkHash => "decapsulation key hash check failed",
        })
    }
}

impl std::error::Error for MlKemError {}

// ---------------------------------------------------------------------------------------------
// Arithmetic modulo q, without division instructions on secret data.
// ---------------------------------------------------------------------------------------------

const QQ: u32 = Q as u32;
/// `ceil(2^36 / q)`: `(n * DIV_M) >> 36 == n / q` exactly for all `n < 2^24`.
const DIV_M: u64 = ((1u64 << 36) + (Q as u64 - 1)) / Q as u64;

#[inline(always)]
const fn div_q(n: u32) -> u32 {
    ((n as u64 * DIV_M) >> 36) as u32
}

#[inline(always)]
const fn reduce(n: u32) -> u16 {
    (n - div_q(n) * QQ) as u16
}

#[inline(always)]
const fn fq_add(a: u16, b: u16) -> u16 {
    let s = a as u32 + b as u32;
    let m = ((s >= QQ) as u32).wrapping_neg();
    (s - (QQ & m)) as u16
}

#[inline(always)]
const fn fq_sub(a: u16, b: u16) -> u16 {
    fq_add(a, Q - b - (((b == 0) as u16) * Q))
}

#[inline(always)]
const fn fq_mul(a: u16, b: u16) -> u16 {
    reduce(a as u32 * b as u32)
}

const fn bitrev7(i: usize) -> usize {
    let mut r = 0;
    let mut b = 0;
    while b < 7 {
        r |= ((i >> b) & 1) << (6 - b);
        b += 1;
    }
    r
}

const fn pow17(e: usize) -> u16 {
    let mut r = 1u16;
    let mut i = 0;
    while i < e {
        r = fq_mul(r, 17);
        i += 1;
    }
    r
}

/// `zeta^BitRev7(i)` for the NTT layers.
const ZETAS: [u16; 128] = {
    let mut z = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        z[i] = pow17(bitrev7(i));
        i += 1;
    }
    z
};

/// `zeta^(2 BitRev7(i) + 1)` for the base-case multiplication.
const GAMMAS: [u16; 128] = {
    let mut z = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        z[i] = pow17(2 * bitrev7(i) + 1);
        i += 1;
    }
    z
};

/// Forward NTT (FIPS 203 Algorithm 9).
pub fn ntt(f: &mut Poly) {
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = fq_mul(zeta, f[j + len]);
                f[j + len] = fq_sub(f[j], t);
                f[j] = fq_add(f[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// Inverse NTT (FIPS 203 Algorithm 10).
pub fn inv_ntt(f: &mut Poly) {
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = fq_add(t, f[j + len]);
                f[j + len] = fq_mul(zeta, fq_sub(f[j + len], t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = fq_mul(*c, 3303);
    }
}

/// `acc += a * b` in the NTT domain (FIPS 203 Algorithm 11).
pub fn ntt_mul_acc(acc: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..128 {
        let (a0, a1, b0, b1) = (a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]);
        let c0 = fq_add(fq_mul(a0, b0), fq_mul(fq_mul(a1, b1), GAMMAS[i]));
        let c1 = fq_add(fq_mul(a0, b1), fq_mul(a1, b0));
        acc[2 * i] = fq_add(acc[2 * i], c0);
        acc[2 * i + 1] = fq_add(acc[2 * i + 1], c1);
    }
}

fn poly_add(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = fq_add(*x, *y);
    }
}

#[inline(always)]
fn compress(x: u16, d: usize) -> u16 {
    (div_q((u32::from(x) << d) + 1664) & ((1 << d) - 1)) as u16
}

#[inline(always)]
fn decompress(y: u16, d: usize) -> u16 {
    ((u32::from(y) * QQ + (1 << (d - 1))) >> d) as u16
}

/// `ByteEncode_d`: 256 values of `d` bits, little-endian bit order.
fn byte_encode(f: &Poly, d: usize, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 32 * d);
    out.fill(0);
    let (mut acc, mut bits, mut pos) = (0u32, 0usize, 0usize);
    for c in f {
        acc |= u32::from(*c) << bits;
        bits += d;
        while bits >= 8 {
            out[pos] = acc as u8;
            pos += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
}

/// `ByteDecode_d` (no reduction: for `d = 12` the caller decides what to do with values `>= q`).
fn byte_decode(input: &[u8], d: usize) -> Poly {
    debug_assert_eq!(input.len(), 32 * d);
    let mut f = [0u16; N];
    let (mut acc, mut bits, mut pos) = (0u32, 0usize, 0usize);
    for c in f.iter_mut() {
        while bits < d {
            acc |= u32::from(input[pos]) << bits;
            pos += 1;
            bits += 8;
        }
        *c = (acc & ((1 << d) - 1)) as u16;
        acc >>= d;
        bits -= d;
    }
    f
}

/// `SampleNTT(rho || j || i)`: entry `A_hat[i][j]` (FIPS 203 Algorithm 7).
fn sample_ntt(rho: &[u8; 32], i: usize, j: usize) -> Poly {
    let mut xof = shake128();
    xof.absorb(rho);
    xof.absorb(&[j as u8, i as u8]);
    let mut a = [0u16; N];
    let mut n = 0;
    let mut buf = [0u8; 168];
    while n < N {
        xof.squeeze(&mut buf);
        for c in buf.chunks_exact(3) {
            let d1 = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
            let d2 = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
            if d1 < Q && n < N {
                a[n] = d1;
                n += 1;
            }
            if d2 < Q && n < N {
                a[n] = d2;
                n += 1;
            }
        }
    }
    a
}

/// The public matrix `A_hat` (NTT domain), `a[i][j]`.
#[must_use]
pub fn expand_matrix(params: &Params, rho: &[u8; 32]) -> Vec<Vec<Poly>> {
    (0..params.k).map(|i| (0..params.k).map(|j| sample_ntt(rho, i, j)).collect()).collect()
}

/// `SamplePolyCBD_eta(PRF_eta(seed, nonce))` (FIPS 203 Algorithm 8).
fn sample_cbd(seed: &[u8; 32], nonce: u8, eta: usize) -> Poly {
    let mut buf = [0u8; 192];
    let buf = &mut buf[..64 * eta];
    shake256_parts(&[seed, &[nonce]], buf);
    let bit = |i: usize| u16::from((buf[i / 8] >> (i % 8)) & 1);
    let mut f = [0u16; N];
    for (i, c) in f.iter_mut().enumerate() {
        let (mut x, mut y) = (0u16, 0u16);
        for j in 0..eta {
            x += bit(2 * i * eta + j);
            y += bit(2 * i * eta + eta + j);
        }
        *c = fq_sub(x, y);
    }
    buf.zeroize();
    f
}

fn zeroize_polys(v: &mut [Poly]) {
    for p in v {
        p.zeroize();
    }
}

// ---------------------------------------------------------------------------------------------
// K-PKE (FIPS 203 section 5).
// ---------------------------------------------------------------------------------------------

/// `K-PKE.KeyGen(d)`: writes `ek` and `dk_pke`.
fn kpke_keygen(params: &Params, d: &[u8; 32], ek: &mut [u8], dk_pke: &mut [u8]) {
    let k = params.k;
    let mut g = sha3_512_parts(&[d, &[k as u8]]);
    let rho: [u8; 32] = g[..32].try_into().unwrap();
    let mut sigma: [u8; 32] = g[32..].try_into().unwrap();
    g.zeroize();
    let a = expand_matrix(params, &rho);
    let mut s: Vec<Poly> = (0..k).map(|i| sample_cbd(&sigma, i as u8, params.eta1)).collect();
    let mut e: Vec<Poly> = (0..k).map(|i| sample_cbd(&sigma, (k + i) as u8, params.eta1)).collect();
    sigma.zeroize();
    s.iter_mut().for_each(ntt);
    e.iter_mut().for_each(ntt);
    for i in 0..k {
        let mut t = e[i];
        for j in 0..k {
            ntt_mul_acc(&mut t, &a[i][j], &s[j]);
        }
        byte_encode(&t, 12, &mut ek[384 * i..384 * (i + 1)]);
        byte_encode(&s[i], 12, &mut dk_pke[384 * i..384 * (i + 1)]);
    }
    ek[384 * k..].copy_from_slice(&rho);
    zeroize_polys(&mut s);
    zeroize_polys(&mut e);
}

/// `K-PKE.Encrypt(ek, m, r)` for an `ek` that passed [`validate_ek`].
fn kpke_encrypt(params: &Params, ek: &[u8], m: &[u8; 32], r: &[u8; 32], ct: &mut [u8]) {
    let k = params.k;
    let rho: [u8; 32] = ek[384 * k..].try_into().unwrap();
    let a = expand_matrix(params, &rho);
    let mut y: Vec<Poly> = (0..k).map(|i| sample_cbd(r, i as u8, params.eta1)).collect();
    let mut e1: Vec<Poly> = (0..k).map(|i| sample_cbd(r, (k + i) as u8, params.eta2)).collect();
    let mut e2 = sample_cbd(r, (2 * k) as u8, params.eta2);
    y.iter_mut().for_each(ntt);
    let du_bytes = 32 * params.du;
    for i in 0..k {
        let mut u = [0u16; N];
        for j in 0..k {
            ntt_mul_acc(&mut u, &a[j][i], &y[j]);
        }
        inv_ntt(&mut u);
        poly_add(&mut u, &e1[i]);
        for c in u.iter_mut() {
            *c = compress(*c, params.du);
        }
        byte_encode(&u, params.du, &mut ct[du_bytes * i..du_bytes * (i + 1)]);
        u.zeroize();
    }
    let mut v = [0u16; N];
    for i in 0..k {
        let t = byte_decode(&ek[384 * i..384 * (i + 1)], 12);
        ntt_mul_acc(&mut v, &t, &y[i]);
    }
    inv_ntt(&mut v);
    poly_add(&mut v, &e2);
    let mut mu = byte_decode(m, 1);
    for c in mu.iter_mut() {
        *c = decompress(*c, 1);
    }
    poly_add(&mut v, &mu);
    for c in v.iter_mut() {
        *c = compress(*c, params.dv);
    }
    byte_encode(&v, params.dv, &mut ct[du_bytes * k..]);
    zeroize_polys(&mut y);
    zeroize_polys(&mut e1);
    e2.zeroize();
    mu.zeroize();
    v.zeroize();
}

/// The decompressed ciphertext `(NTT(u), v)`.
#[must_use]
pub fn parse_ciphertext(params: &Params, ct: &[u8]) -> Result<(Vec<Poly>, Poly), MlKemError> {
    if ct.len() != params.ct_len() {
        return Err(MlKemError::Length);
    }
    let du_bytes = 32 * params.du;
    let u_hat = (0..params.k)
        .map(|i| {
            let mut u = byte_decode(&ct[du_bytes * i..du_bytes * (i + 1)], params.du);
            for c in u.iter_mut() {
                *c = decompress(*c, params.du);
            }
            ntt(&mut u);
            u
        })
        .collect();
    let mut v = byte_decode(&ct[du_bytes * params.k..], params.dv);
    for c in v.iter_mut() {
        *c = decompress(*c, params.dv);
    }
    Ok((u_hat, v))
}

/// `[w]_q = v - NTT^-1(s_hat^T * NTT(u))` on one additive share: zero rounds of interaction.
///
/// `s_hat` is a share of the secret vector in the NTT domain, `u_hat = NTT(u)`. Exactly one party
/// passes `Some(v)`; the others pass `None` and contribute `-NTT^-1(s_hat^T * u_hat)`. The shares
/// sum to the `w` of `K-PKE.Decrypt` modulo `q`.
#[must_use]
pub fn ntt_dot_sub_3329(s_hat: &[Poly], u_hat: &[Poly], v: Option<&Poly>) -> Poly {
    assert_eq!(s_hat.len(), u_hat.len());
    let mut acc = [0u16; N];
    for (s, u) in s_hat.iter().zip(u_hat) {
        ntt_mul_acc(&mut acc, s, u);
    }
    inv_ntt(&mut acc);
    let mut w = [0u16; N];
    for i in 0..N {
        w[i] = fq_sub(v.map_or(0, |v| v[i]), acc[i]);
    }
    acc.zeroize();
    w
}

/// `Compress_1`: the message bit of a noisy coefficient, `1` iff `833 <= w <= 2496`.
#[inline]
#[must_use]
pub fn decode_bit(w: u16) -> u8 {
    compress(w, 1) as u8
}

/// The smallest and largest `w` in `0..q` that decode to `1`.
pub const DECODE_ONE_RANGE: (u16, u16) = (833, 2496);

/// `K-PKE.Decrypt`: the 32-byte message.
fn kpke_decrypt(params: &Params, dk_pke: &[u8], ct: &[u8]) -> [u8; 32] {
    let (u_hat, v) = parse_ciphertext(params, ct).expect("length checked by the caller");
    let mut s: Vec<Poly> = (0..params.k).map(|i| byte_decode(&dk_pke[384 * i..384 * (i + 1)], 12)).collect();
    // A decapsulation key is trusted input, but reduce anyway so arithmetic stays in range.
    for p in s.iter_mut() {
        for c in p.iter_mut() {
            *c = reduce(u32::from(*c));
        }
    }
    let mut w = ntt_dot_sub_3329(&s, &u_hat, Some(&v));
    let mut m = [0u8; 32];
    for (i, c) in w.iter().enumerate() {
        m[i / 8] |= decode_bit(*c) << (i % 8);
    }
    zeroize_polys(&mut s);
    w.zeroize();
    m
}

// ---------------------------------------------------------------------------------------------
// ML-KEM (FIPS 203 sections 6 and 7).
// ---------------------------------------------------------------------------------------------

/// The encapsulation-key check of FIPS 203 section 7.2: length, and every coefficient below `q`.
pub fn validate_ek(params: &Params, ek: &[u8]) -> Result<(), MlKemError> {
    if ek.len() != params.ek_len() {
        return Err(MlKemError::Length);
    }
    for i in 0..params.k {
        if byte_decode(&ek[384 * i..384 * (i + 1)], 12).iter().any(|c| *c >= Q) {
            return Err(MlKemError::EkModulus);
        }
    }
    Ok(())
}

/// An ML-KEM decapsulation key. Zeroized on drop; not `Clone`.
pub struct DecapsKey {
    params: Params,
    dk: Vec<u8>,
}

impl Drop for DecapsKey {
    fn drop(&mut self) {
        self.dk.zeroize();
    }
}

impl DecapsKey {
    /// `ML-KEM.KeyGen_internal(d, z)`.
    #[must_use]
    pub fn from_seed(params: &Params, d: &[u8; 32], z: &[u8; 32]) -> Self {
        let k = params.k;
        let mut dk = vec![0u8; params.dk_len()];
        let (dk_pke, rest) = dk.split_at_mut(384 * k);
        let (ek, tail) = rest.split_at_mut(384 * k + 32);
        kpke_keygen(params, d, ek, dk_pke);
        let h = sha3_256(ek);
        tail[..32].copy_from_slice(&h);
        tail[32..].copy_from_slice(z);
        Self { params: *params, dk }
    }

    /// A fresh key from `prg`.
    #[must_use]
    pub fn generate(params: &Params, prg: &mut Prg) -> Self {
        let (mut d, mut z) = (prg.seed(), prg.seed());
        let key = Self::from_seed(params, &d, &z);
        d.zeroize();
        z.zeroize();
        key
    }

    /// Parse a serialised key, applying the FIPS 203 section 7.3 checks.
    pub fn from_bytes(params: &Params, dk: &[u8]) -> Result<Self, MlKemError> {
        if dk.len() != params.dk_len() {
            return Err(MlKemError::Length);
        }
        let k = params.k;
        let ek = &dk[384 * k..768 * k + 32];
        if !ct::ct_eq(&sha3_256(ek), &dk[768 * k + 32..768 * k + 64]) {
            return Err(MlKemError::DkHash);
        }
        Ok(Self { params: *params, dk: dk.to_vec() })
    }

    #[must_use]
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The serialised decapsulation key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.dk
    }

    /// The matching encapsulation key.
    #[must_use]
    pub fn encapsulation_key(&self) -> &[u8] {
        let k = self.params.k;
        &self.dk[384 * k..768 * k + 32]
    }

    /// `K-PKE.Decrypt(dk_PKE, c)` (FIPS 203 Algorithm 15): the message, with no re-encryption
    /// check. See [`cpa_encrypt`].
    pub fn cpa_decrypt(&self, ct: &[u8]) -> Result<[u8; 32], MlKemError> {
        if ct.len() != self.params.ct_len() {
            return Err(MlKemError::Length);
        }
        Ok(kpke_decrypt(&self.params, &self.dk[..384 * self.params.k], ct))
    }

    /// `ML-KEM.Decaps_internal`: the shared secret, or the implicit-rejection secret `J(z || c)`
    /// if the re-encryption of the decrypted message differs from `ct` in any byte.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32], MlKemError> {
        let p = &self.params;
        if ct.len() != p.ct_len() {
            return Err(MlKemError::Length);
        }
        let k = p.k;
        let (dk_pke, rest) = self.dk.split_at(384 * k);
        let (ek, tail) = rest.split_at(384 * k + 32);
        let (h, z) = tail.split_at(32);
        let mut m = kpke_decrypt(p, dk_pke, ct);
        let mut g = sha3_512_parts(&[&m, h]);
        let mut k_bar = [0u8; 32];
        shake256_parts(&[z, ct], &mut k_bar);
        let r: [u8; 32] = g[32..].try_into().unwrap();
        let mut ct2 = vec![0u8; p.ct_len()];
        kpke_encrypt(p, ek, &m, &r, &mut ct2);
        let ok = ct::eq_mask(ct, &ct2);
        let mut out = [0u8; 32];
        ct::select(ok, &g[..32], &k_bar, &mut out);
        m.zeroize();
        g.zeroize();
        k_bar.zeroize();
        ct2.zeroize();
        Ok(out)
    }
}

/// `K-PKE.Encrypt(ek, m, r)` (FIPS 203 Algorithm 14) after the encapsulation-key check: the
/// CPA-secure public-key encryption under ML-KEM, without the Fujisaki-Okamoto transform. FIPS 203
/// does not offer it as an interface; it is here for the Masny-Rindal base OT, which is specified
/// over exactly this scheme.
pub fn cpa_encrypt(params: &Params, ek: &[u8], m: &[u8; 32], r: &[u8; 32]) -> Result<Vec<u8>, MlKemError> {
    validate_ek(params, ek)?;
    let mut ct = vec![0u8; params.ct_len()];
    kpke_encrypt(params, ek, m, r, &mut ct);
    Ok(ct)
}

/// `ML-KEM.Encaps_internal(ek, m)`: `(ciphertext, shared secret)`, after validating `ek`.
pub fn encapsulate_deterministic(params: &Params, ek: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), MlKemError> {
    validate_ek(params, ek)?;
    let mut g = sha3_512_parts(&[m, &sha3_256(ek)]);
    let r: [u8; 32] = g[32..].try_into().unwrap();
    let mut ct = vec![0u8; params.ct_len()];
    kpke_encrypt(params, ek, m, &r, &mut ct);
    let key: [u8; 32] = g[..32].try_into().unwrap();
    g.zeroize();
    Ok((ct, key))
}

/// `ML-KEM.Encaps(ek)` with randomness from `prg`.
pub fn encapsulate(params: &Params, ek: &[u8], prg: &mut Prg) -> Result<(Vec<u8>, [u8; 32]), MlKemError> {
    let mut m = prg.seed();
    let r = encapsulate_deterministic(params, ek, &m);
    m.zeroize();
    r
}

/// `K = G(m || H(ek))[0..32]`: the shared secret of a correctly formed ciphertext, from the
/// decrypted message. This is what the MPC engine computes on shares; it is the FO-free
/// decapsulation and is only sound for a key that decapsulates once.
#[must_use]
pub fn shared_secret_from_message(m: &[u8; 32], ek_hash: &[u8; 32]) -> [u8; 32] {
    let mut g = sha3_512_parts(&[m, ek_hash]);
    let k: [u8; 32] = g[..32].try_into().unwrap();
    g.zeroize();
    k
}

// ---------------------------------------------------------------------------------------------
// Additive shares of the decapsulation key.
// ---------------------------------------------------------------------------------------------

/// One party's additive share `s_hat_i` of an ML-KEM secret vector (NTT domain).
///
/// Deliberately not `Clone`: the single-use rule of the FO-free decapsulation is enforced by
/// moving this value into the one decapsulation it is allowed to perform. Zeroized on drop.
pub struct SecretShare {
    params: Params,
    s_hat: Vec<Poly>,
}

impl Drop for SecretShare {
    fn drop(&mut self) {
        zeroize_polys(&mut self.s_hat);
    }
}

impl SecretShare {
    #[must_use]
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The share itself, for a caller that implements its own linear step.
    #[must_use]
    pub fn s_hat(&self) -> &[Poly] {
        &self.s_hat
    }
}

/// One party's share of a distributed key from its additive shares (modulo `q`, coefficient
/// domain) of the secret vector `s` and the error vector `e`: returns the secret share and the
/// public share `t_hat_i = A_hat * NTT(s_i) + NTT(e_i)`. The shares are consumed and wiped.
#[must_use]
pub fn keygen_from_shares(params: &Params, rho: &[u8; 32], mut s: Vec<Poly>, mut e: Vec<Poly>) -> (SecretShare, Vec<Poly>) {
    let k = params.k;
    assert!(s.len() == k && e.len() == k);
    assert!(s.iter().chain(e.iter()).all(|p| p.iter().all(|c| *c < Q)));
    let a = expand_matrix(params, rho);
    s.iter_mut().for_each(ntt);
    e.iter_mut().for_each(ntt);
    let t: Vec<Poly> = (0..k)
        .map(|i| {
            let mut t = e[i];
            for j in 0..k {
                ntt_mul_acc(&mut t, &a[i][j], &s[j]);
            }
            t
        })
        .collect();
    zeroize_polys(&mut e);
    (SecretShare { params: *params, s_hat: s }, t)
}

/// One party's contribution when every party samples its own noise: `s_i, e_i` from
/// `CBD_eta`. The joint secret is the sum of the parties' samples, so with `n` parties its
/// coefficients follow `CBD_(n * eta)`. Two parties with `eta = 1` give exactly the FIPS 203
/// distribution `CBD_2` of ML-KEM-768 and ML-KEM-1024; any other choice changes it.
#[must_use]
pub fn keygen_share_eta(params: &Params, rho: &[u8; 32], eta: usize, prg: &mut Prg) -> (SecretShare, Vec<Poly>) {
    let k = params.k;
    let mut sigma = prg.seed();
    let s: Vec<Poly> = (0..k).map(|i| sample_cbd(&sigma, i as u8, eta)).collect();
    let e: Vec<Poly> = (0..k).map(|i| sample_cbd(&sigma, (k + i) as u8, eta)).collect();
    sigma.zeroize();
    keygen_from_shares(params, rho, s, e)
}

/// [`keygen_share_eta`] with the parameter set's own `eta1`.
#[must_use]
pub fn keygen_share(params: &Params, rho: &[u8; 32], prg: &mut Prg) -> (SecretShare, Vec<Poly>) {
    keygen_share_eta(params, rho, params.eta1, prg)
}

/// Serialise a public share `t_hat_i` (`ByteEncode_12` per polynomial).
#[must_use]
pub fn encode_public_share(t: &[Poly]) -> Vec<u8> {
    let mut out = vec![0u8; 384 * t.len()];
    for (i, p) in t.iter().enumerate() {
        byte_encode(p, 12, &mut out[384 * i..384 * (i + 1)]);
    }
    out
}

/// Parse a public share, refusing unreduced coefficients.
pub fn decode_public_share(params: &Params, bytes: &[u8]) -> Result<Vec<Poly>, MlKemError> {
    if bytes.len() != 384 * params.k {
        return Err(MlKemError::Length);
    }
    let t: Vec<Poly> = (0..params.k).map(|i| byte_decode(&bytes[384 * i..384 * (i + 1)], 12)).collect();
    if t.iter().any(|p| p.iter().any(|c| *c >= Q)) {
        return Err(MlKemError::EkModulus);
    }
    Ok(t)
}

/// The joint encapsulation key `ByteEncode_12(sum_i t_hat_i) || rho`.
#[must_use]
pub fn combine_public_shares(params: &Params, rho: &[u8; 32], shares: &[Vec<Poly>]) -> Vec<u8> {
    let k = params.k;
    let mut ek = vec![0u8; params.ek_len()];
    for i in 0..k {
        let mut t = [0u16; N];
        for s in shares {
            poly_add(&mut t, &s[i]);
        }
        byte_encode(&t, 12, &mut ek[384 * i..384 * (i + 1)]);
    }
    ek[384 * k..].copy_from_slice(rho);
    ek
}

/// One party's additive share of `w = v - NTT^-1(s_hat^T NTT(u))` for the ciphertext `ct`.
/// Consumes the secret share: it cannot decapsulate a second ciphertext. Exactly one party sets
/// `holds_v`.
pub fn decaps_share(share: SecretShare, ct: &[u8], holds_v: bool) -> Result<Poly, MlKemError> {
    let (u_hat, v) = parse_ciphertext(&share.params, ct)?;
    Ok(ntt_dot_sub_3329(&share.s_hat, &u_hat, holds_v.then_some(&v)))
}

/// The message decoded from the sum of all parties' `w` shares (reference for the MPC decode).
#[must_use]
pub fn decode_message(w_shares: &[Poly]) -> [u8; 32] {
    let mut m = [0u8; 32];
    for i in 0..N {
        let mut w = 0u16;
        for s in w_shares {
            w = fq_add(w, s[i]);
        }
        m[i / 8] |= decode_bit(w) << (i % 8);
    }
    m
}

/// A uniformly random element of `R_q^k` in the NTT domain, expanded from `seed` with a domain
/// byte: the random-oracle output used to mask encapsulation keys in the endemic OT.
#[must_use]
pub fn hash_to_module(params: &Params, seed: &[u8], domain: u8) -> Vec<Poly> {
    (0..params.k)
        .map(|i| {
            let mut xof = shake128();
            xof.absorb(b"pqtlsn/endemic-ot/hash-to-Rq^k");
            xof.absorb(&[domain, i as u8]);
            xof.absorb(seed);
            let mut a = [0u16; N];
            let mut n = 0;
            let mut buf = [0u8; 168];
            while n < N {
                xof.squeeze(&mut buf);
                for c in buf.chunks_exact(3) {
                    let d1 = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
                    let d2 = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
                    if d1 < Q && n < N {
                        a[n] = d1;
                        n += 1;
                    }
                    if d2 < Q && n < N {
                        a[n] = d2;
                        n += 1;
                    }
                }
            }
            a
        })
        .collect()
}

/// `a + b` (or `a - b`) on module elements, coefficient-wise modulo `q`.
#[must_use]
pub fn module_add(a: &[Poly], b: &[Poly], subtract: bool) -> Vec<Poly> {
    a.iter()
        .zip(b)
        .map(|(x, y)| {
            let mut r = [0u16; N];
            for i in 0..N {
                r[i] = if subtract { fq_sub(x[i], y[i]) } else { fq_add(x[i], y[i]) };
            }
            r
        })
        .collect()
}

/// A SHAKE256-based helper for callers that need a domain-separated 32-byte digest.
#[must_use]
pub fn xof32(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = shake256();
    for p in parts {
        s.absorb(p);
    }
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_helpers() {
        for n in (0..(1u32 << 24)).step_by(97) {
            assert_eq!(div_q(n), n / QQ);
        }
        for n in ((1u32 << 24) - 5000)..(1u32 << 24) {
            assert_eq!(div_q(n), n / QQ);
        }
        assert_eq!(ZETAS[1], 1729);
        assert_eq!(GAMMAS[0], 17);
        for x in 0..Q {
            assert_eq!(fq_sub(x, x), 0);
            assert_eq!(fq_add(x, fq_sub(0, x)), 0);
            let want = u8::from((833..=2496).contains(&x));
            assert_eq!(decode_bit(x), want, "w = {x}");
            for d in [1usize, 4, 5, 10, 11] {
                let c = compress(x, d);
                assert!(c < (1 << d));
                let back = i32::from(decompress(c, d));
                let diff = (i32::from(x) - back).rem_euclid(3329).min((back - i32::from(x)).rem_euclid(3329));
                assert!(diff <= (3329 + (1 << (d + 1)) - 1) / (1 << (d + 1)), "d = {d}, x = {x}");
            }
        }
    }

    #[test]
    fn ntt_round_trip_and_convolution() {
        let mut prg = Prg::new(&[1u8; 32], 0);
        let rand_poly = |prg: &mut Prg| -> Poly { core::array::from_fn(|_| (prg.below(3329)) as u16) };
        let (a, b) = (rand_poly(&mut prg), rand_poly(&mut prg));
        let mut c = a;
        ntt(&mut c);
        inv_ntt(&mut c);
        assert_eq!(c, a);
        // Schoolbook negacyclic product.
        let mut want = [0u16; N];
        for i in 0..N {
            for j in 0..N {
                let p = fq_mul(a[i], b[j]);
                if i + j < N {
                    want[i + j] = fq_add(want[i + j], p);
                } else {
                    want[i + j - N] = fq_sub(want[i + j - N], p);
                }
            }
        }
        let (mut ah, mut bh) = (a, b);
        ntt(&mut ah);
        ntt(&mut bh);
        let mut got = [0u16; N];
        ntt_mul_acc(&mut got, &ah, &bh);
        inv_ntt(&mut got);
        assert_eq!(got, want);
    }

    #[test]
    fn encode_decode_round_trip() {
        let mut prg = Prg::new(&[2u8; 32], 0);
        for d in [1usize, 4, 5, 10, 11, 12] {
            let f: Poly = core::array::from_fn(|_| (prg.next_u64() & ((1 << d) - 1)) as u16);
            let mut bytes = vec![0u8; 32 * d];
            byte_encode(&f, d, &mut bytes);
            assert_eq!(byte_decode(&bytes, d), f);
        }
    }

    #[test]
    fn distributed_keygen_and_decaps_agree_with_the_standard_kem() {
        for params in [ML_KEM_768, ML_KEM_1024] {
            for parties in [2usize, 3, 5] {
                let mut prg = Prg::new(&[parties as u8; 32], params.k as u64);
                let rho = prg.seed();
                let (secrets, publics): (Vec<_>, Vec<_>) =
                    (0..parties).map(|_| keygen_share(&params, &rho, &mut prg)).unzip();
                let publics: Vec<Vec<Poly>> = publics
                    .iter()
                    .map(|t| decode_public_share(&params, &encode_public_share(t)).unwrap())
                    .collect();
                let ek = combine_public_shares(&params, &rho, &publics);
                validate_ek(&params, &ek).unwrap();
                // A stock encapsulator.
                let (ct, key) = encapsulate(&params, &ek, &mut prg).unwrap();
                let shares: Vec<Poly> = secrets
                    .into_iter()
                    .enumerate()
                    .map(|(i, s)| decaps_share(s, &ct, i == 0).unwrap())
                    .collect();
                let m = decode_message(&shares);
                assert_eq!(shared_secret_from_message(&m, &sha3_256(&ek)), key, "{} n = {parties}", params.name);
            }
        }
    }

    #[test]
    fn hash_to_module_is_reduced_and_separated() {
        let a = hash_to_module(&ML_KEM_1024, b"seed", 0);
        let b = hash_to_module(&ML_KEM_1024, b"seed", 1);
        assert_eq!(a.len(), 4);
        assert!(a.iter().all(|p| p.iter().all(|c| *c < Q)));
        assert_ne!(a, b);
        let s = module_add(&a, &b, false);
        assert_eq!(module_add(&s, &b, true), a);
    }
}
