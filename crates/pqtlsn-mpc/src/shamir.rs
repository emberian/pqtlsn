//! Shamir secret sharing over GF(2^8), applied bytewise, and Gao's Reed-Solomon decoder for
//! reconstruction in the presence of wrong shares.

use pqtlsn_crypto::rng::Prg;
use zeroize::Zeroize;

/// Multiplication in GF(2^8) with the AES polynomial `x^8 + x^4 + x^3 + x + 1`, in constant time.
#[inline]
#[must_use]
pub fn gf256_mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut acc = 0u8;
    for i in 0..8 {
        acc ^= a & 0u8.wrapping_sub((b >> i) & 1);
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
    }
    acc
}

/// The inverse `a^254` (`0` maps to `0`).
#[must_use]
pub fn gf256_inv(a: u8) -> u8 {
    // 254 = 0b1111_1110
    let mut acc = a;
    for _ in 0..6 {
        acc = gf256_mul(gf256_mul(acc, acc), a);
    }
    gf256_mul(acc, acc)
}

/// Evaluation point of seat `j` (0-based): `j + 1`. Panics if `j >= 255`.
#[must_use]
pub fn eval_point(seat: usize) -> u8 {
    assert!(seat < 255, "GF(2^8) has 255 nonzero evaluation points");
    (seat + 1) as u8
}

/// Multiplication by the constant `c` as a GF(2)-linear map: `result[i]` is the byte `c * x^i`, so
/// `c * v` is the XOR of `result[i]` over the set bits `i` of `v`.
#[must_use]
pub fn mul_const_columns(c: u8) -> [u8; 8] {
    core::array::from_fn(|i| gf256_mul(c, 1 << i))
}

/// Shares of `secret` for seats `0..n` with threshold `t` (polynomial degree `t - 1`, any `t`
/// shares reconstruct): `share_j[b] = secret[b] + sum_{k=1}^{t-1} coeffs[k-1][b] * x_j^k`.
/// `coeffs` has `t - 1` rows of `secret.len()` bytes.
#[must_use]
pub fn share_with_coeffs(secret: &[u8], coeffs: &[Vec<u8>], n: usize) -> Vec<Vec<u8>> {
    assert!(coeffs.iter().all(|row| row.len() == secret.len()), "coefficient rows must match the secret");
    (0..n)
        .map(|seat| {
            let x = eval_point(seat);
            // Horner, from the leading coefficient down to the secret.
            let mut acc = vec![0u8; secret.len()];
            for row in coeffs.iter().rev().map(Vec::as_slice).chain(core::iter::once(secret)) {
                for (a, c) in acc.iter_mut().zip(row) {
                    *a = gf256_mul(*a, x) ^ c;
                }
            }
            acc
        })
        .collect()
}

/// Shares of `secret` for seats `0..n` with threshold `t` and fresh random coefficients.
#[must_use]
pub fn share(secret: &[u8], t: usize, n: usize, prg: &mut Prg) -> Vec<Vec<u8>> {
    assert!(t >= 1 && t <= n, "threshold must satisfy 1 <= t <= n");
    let mut coeffs: Vec<Vec<u8>> = (1..t).map(|_| prg.bytes(secret.len())).collect();
    let shares = share_with_coeffs(secret, &coeffs, n);
    coeffs.zeroize();
    shares
}

/// Whether the evaluation points are nonzero and distinct and the shares have equal lengths.
fn well_formed(shares: &[(u8, Vec<u8>)]) -> bool {
    let mut seen = [false; 256];
    for (x, s) in shares {
        if *x == 0 || seen[usize::from(*x)] || s.len() != shares[0].1.len() {
            return false;
        }
        seen[usize::from(*x)] = true;
    }
    true
}

/// Lagrange interpolation at 0 from exactly-correct shares `(x, share)`; uses the first `t`.
/// `None` if there are fewer than `t` shares, a duplicate `x`, `x = 0`, or unequal lengths.
#[must_use]
pub fn reconstruct(shares: &[(u8, Vec<u8>)], t: usize) -> Option<Vec<u8>> {
    if t == 0 || shares.len() < t || !well_formed(shares) {
        return None;
    }
    let used = &shares[..t];
    let mut secret = vec![0u8; used[0].1.len()];
    for (i, (xi, si)) in used.iter().enumerate() {
        // prod_{j != i} x_j / (x_j - x_i)
        let (mut num, mut den) = (1u8, 1u8);
        for (j, (xj, _)) in used.iter().enumerate() {
            if j != i {
                num = gf256_mul(num, *xj);
                den = gf256_mul(den, xj ^ xi);
            }
        }
        let weight = gf256_mul(num, gf256_inv(den));
        for (out, s) in secret.iter_mut().zip(si) {
            *out ^= gf256_mul(weight, *s);
        }
    }
    Some(secret)
}

#[derive(Debug, PartialEq, Eq)]
pub enum ShamirError {
    /// Fewer than `t` shares.
    TooFewShares,
    /// A zero or repeated evaluation point, unequal share lengths, or `t = 0`.
    Malformed,
    /// No polynomial of degree below `t` lies within the decoding radius.
    TooManyErrors,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Decoded {
    pub secret: Vec<u8>,
    /// Evaluation points whose share disagreed with the decoded polynomial in at least one byte,
    /// in the order the shares were given.
    pub corrupt: Vec<u8>,
}

/// Polynomials over GF(2^8): coefficients from the constant term up, no trailing zeros (the zero
/// polynomial is empty).
type Poly = Vec<u8>;

fn trim(p: &mut Poly) {
    while p.last() == Some(&0) {
        p.pop();
    }
}

fn poly_eval(p: &[u8], x: u8) -> u8 {
    p.iter().rev().fold(0, |acc, c| gf256_mul(acc, x) ^ c)
}

/// `a + q * b`.
fn poly_add_mul(a: &[u8], q: &[u8], b: &[u8]) -> Poly {
    let len = if q.is_empty() || b.is_empty() { a.len() } else { a.len().max(q.len() + b.len() - 1) };
    let mut out = vec![0u8; len];
    out[..a.len()].copy_from_slice(a);
    for (i, qi) in q.iter().enumerate() {
        for (j, bj) in b.iter().enumerate() {
            out[i + j] ^= gf256_mul(*qi, *bj);
        }
    }
    trim(&mut out);
    out
}

/// Quotient and remainder of `a` by the nonzero polynomial `b`.
fn poly_divmod(a: &[u8], b: &[u8]) -> (Poly, Poly) {
    let lead_inv = gf256_inv(*b.last().expect("division by the zero polynomial"));
    let mut rem = a.to_vec();
    if a.len() < b.len() {
        return (Vec::new(), rem);
    }
    let mut quo = vec![0u8; a.len() - b.len() + 1];
    for i in (0..quo.len()).rev() {
        let q = gf256_mul(rem[i + b.len() - 1], lead_inv);
        quo[i] = q;
        for (j, bj) in b.iter().enumerate() {
            rem[i + j] ^= gf256_mul(q, *bj);
        }
    }
    trim(&mut rem);
    (quo, rem)
}

/// Gao's decoder (S. Gao, "A new algorithm for decoding Reed-Solomon codes", 2003), per byte
/// position: with `m` shares of a polynomial of degree below `t` it corrects up to
/// `floor((m - t) / 2)` wrong shares.
///
/// Interpolate `g1` through the `m` points, let `g0 = prod (x - x_i)`, and run the extended
/// Euclidean algorithm on `(g0, g1)` until the remainder `g` has degree below `(m + t) / 2`. With
/// `v` the cofactor of `g1` in `g = u g0 + v g1`, the polynomial is `g / v`; a nonzero division
/// remainder or a quotient of degree `>= t` is [`ShamirError::TooManyErrors`]. `O(m^2)` field
/// operations per byte.
///
/// Each byte position is decoded on its own, so `corrupt` is the union over positions and may
/// hold more than `floor((m - t) / 2)` points if different shares are wrong in different bytes.
pub fn gao_decode(shares: &[(u8, Vec<u8>)], t: usize) -> Result<Decoded, ShamirError> {
    let m = shares.len();
    if t == 0 || !well_formed(shares) {
        return Err(ShamirError::Malformed);
    }
    if m < t {
        return Err(ShamirError::TooFewShares);
    }
    let len = shares[0].1.len();
    let xs: Vec<u8> = shares.iter().map(|(x, _)| *x).collect();

    // g0 and the Lagrange basis L_i = (g0 / (x - x_i)) / prod_{j != i} (x_i - x_j).
    let mut g0: Poly = vec![1];
    for x in &xs {
        let mut next = vec![0u8; g0.len() + 1];
        for (k, c) in g0.iter().enumerate() {
            next[k + 1] ^= c;
            next[k] ^= gf256_mul(*c, *x);
        }
        g0 = next;
    }
    let basis: Vec<Poly> = xs
        .iter()
        .map(|xi| {
            let (mut quo, rem) = poly_divmod(&g0, &[*xi, 1]);
            debug_assert!(rem.is_empty());
            let scale = gf256_inv(poly_eval(&quo, *xi));
            for c in &mut quo {
                *c = gf256_mul(*c, scale);
            }
            quo
        })
        .collect();

    let mut secret = vec![0u8; len];
    let mut is_corrupt = vec![false; m];
    let mut failed = false;
    for b in 0..len {
        let mut g1 = vec![0u8; m];
        for (li, (_, s)) in basis.iter().zip(shares) {
            for (g, c) in g1.iter_mut().zip(li) {
                *g ^= gf256_mul(*c, s[b]);
            }
        }
        trim(&mut g1);

        // Remainders (r0, r1) and the cofactors (v0, v1) of g1; stop once 2 deg(r1) < m + t.
        let (mut r0, mut r1) = (g0.clone(), g1);
        let (mut v0, mut v1): (Poly, Poly) = (Vec::new(), vec![1]);
        while !r1.is_empty() && 2 * (r1.len() - 1) >= m + t {
            let (mut q, r2) = poly_divmod(&r0, &r1);
            let v2 = poly_add_mul(&v0, &q, &v1);
            q.zeroize();
            r0.zeroize();
            v0.zeroize();
            (r0, r1) = (r1, r2);
            (v0, v1) = (v1, v2);
        }
        let (mut f, mut rem) = poly_divmod(&r1, &v1);
        if !rem.is_empty() || f.len() > t {
            failed = true;
        } else {
            secret[b] = f.first().copied().unwrap_or(0);
            for (flag, (x, s)) in is_corrupt.iter_mut().zip(shares) {
                *flag |= poly_eval(&f, *x) != s[b];
            }
        }
        for p in [&mut r0, &mut r1, &mut v0, &mut v1, &mut f, &mut rem] {
            p.zeroize();
        }
        if failed {
            break;
        }
    }
    if failed {
        secret.zeroize();
        return Err(ShamirError::TooManyErrors);
    }
    let corrupt = xs.iter().zip(&is_corrupt).filter(|(_, c)| **c).map(|(x, _)| *x).collect();
    Ok(Decoded { secret, corrupt })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prg(stream: u64) -> Prg {
        Prg::new(&[0x5a; 32], stream)
    }

    fn with_points(shares: &[Vec<u8>]) -> Vec<(u8, Vec<u8>)> {
        shares.iter().enumerate().map(|(j, s)| (eval_point(j), s.clone())).collect()
    }

    /// `count` distinct indices below `n`.
    fn pick(prg: &mut Prg, n: usize, count: usize) -> Vec<usize> {
        let mut idx: Vec<usize> = (0..n).collect();
        for i in 0..count {
            let j = i + prg.below((n - i) as u64) as usize;
            idx.swap(i, j);
        }
        idx.truncate(count);
        idx
    }

    /// Bitwise reference multiplication: carry-less product, then reduction by 0x11b.
    fn mul_ref(a: u8, b: u8) -> u8 {
        let mut wide = 0u16;
        for i in 0..8 {
            if (b >> i) & 1 == 1 {
                wide ^= u16::from(a) << i;
            }
        }
        for i in (8..16).rev() {
            if (wide >> i) & 1 == 1 {
                wide ^= 0x11b << (i - 8);
            }
        }
        wide as u8
    }

    #[test]
    fn field_axioms_exhaustive() {
        // FIPS 197 section 4.2: {57} * {83} = {c1}.
        assert_eq!(gf256_mul(0x57, 0x83), 0xc1);
        assert_eq!(gf256_inv(0), 0);
        for a in 0..=255u8 {
            assert_eq!(gf256_mul(a, 1), a);
            assert_eq!(gf256_mul(a, 0), 0);
            if a != 0 {
                assert_eq!(gf256_mul(a, gf256_inv(a)), 1);
                assert_eq!(gf256_inv(gf256_inv(a)), a);
            }
            for b in 0..=255u8 {
                let ab = gf256_mul(a, b);
                assert_eq!(ab, mul_ref(a, b));
                assert_eq!(ab, gf256_mul(b, a));
                assert_eq!(ab == 0, a == 0 || b == 0);
            }
        }
        // Associativity and distributivity over all triples with c on a coarse grid, plus all c
        // for a random sample of (a, b).
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                for c in (0..=255u8).step_by(17).chain([1, 2, 0x1b, 0x80]) {
                    assert_eq!(gf256_mul(gf256_mul(a, b), c), gf256_mul(a, gf256_mul(b, c)));
                    assert_eq!(gf256_mul(a, b ^ c), gf256_mul(a, b) ^ gf256_mul(a, c));
                }
            }
        }
    }

    #[test]
    fn const_columns_agree_with_mul() {
        for c in 0..=255u8 {
            let cols = mul_const_columns(c);
            for v in 0..=255u8 {
                let lin = (0..8).filter(|i| (v >> i) & 1 == 1).fold(0u8, |acc, i| acc ^ cols[i]);
                assert_eq!(lin, gf256_mul(c, v));
            }
        }
    }

    #[test]
    fn eval_points() {
        assert_eq!(eval_point(0), 1);
        assert_eq!(eval_point(254), 255);
        assert!(std::panic::catch_unwind(|| eval_point(255)).is_err());
    }

    #[test]
    fn share_reconstruct_round_trip() {
        let mut prg = prg(1);
        for (t, n) in [(1, 1), (1, 3), (2, 2), (2, 3), (3, 5), (5, 5), (4, 9), (11, 31), (85, 255)] {
            let secret = prg.bytes(37);
            let shares = with_points(&share(&secret, t, n, &mut prg));
            assert_eq!(shares.len(), n);
            assert_eq!(reconstruct(&shares, t), Some(secret.clone()));
            // Any t of them, in any order.
            for _ in 0..5 {
                let subset: Vec<_> = pick(&mut prg, n, t).into_iter().map(|i| shares[i].clone()).collect();
                assert_eq!(reconstruct(&subset, t), Some(secret.clone()));
            }
            assert_eq!(reconstruct(&shares[..t - 1], t), None);
            if t > 1 {
                // t - 1 shares interpolated as if the threshold were t - 1 give something else.
                assert_ne!(reconstruct(&shares[..t - 1], t - 1), Some(secret.clone()));
            }
        }
    }

    #[test]
    fn reconstruct_rejects_malformed_input() {
        let mut prg = prg(2);
        let secret = prg.bytes(8);
        let shares = with_points(&share(&secret, 2, 4, &mut prg));
        assert_eq!(reconstruct(&shares, 0), None);
        let mut dup = shares.clone();
        dup[3].0 = dup[0].0;
        assert_eq!(reconstruct(&dup, 2), None);
        assert_eq!(gao_decode(&dup, 2), Err(ShamirError::Malformed));
        let mut zero = shares.clone();
        zero[1].0 = 0;
        assert_eq!(reconstruct(&zero, 2), None);
        assert_eq!(gao_decode(&zero, 2), Err(ShamirError::Malformed));
        let mut short = shares.clone();
        short[2].1.pop();
        assert_eq!(reconstruct(&short, 2), None);
        assert_eq!(gao_decode(&short, 2), Err(ShamirError::Malformed));
        assert_eq!(gao_decode(&shares, 0), Err(ShamirError::Malformed));
        assert_eq!(gao_decode(&shares[..1], 2), Err(ShamirError::TooFewShares));
        assert_eq!(gao_decode(&[], 1), Err(ShamirError::TooFewShares));
    }

    #[test]
    fn share_with_coeffs_matches_definition() {
        let mut prg = prg(3);
        let (t, n) = (4, 7);
        let secret = prg.bytes(19);
        let coeffs: Vec<Vec<u8>> = (1..t).map(|_| prg.bytes(secret.len())).collect();
        let shares = share_with_coeffs(&secret, &coeffs, n);
        for (j, sh) in shares.iter().enumerate() {
            let x = eval_point(j);
            for b in 0..secret.len() {
                let mut expect = secret[b];
                let mut xk = 1u8;
                for row in &coeffs {
                    xk = gf256_mul(xk, x);
                    expect ^= gf256_mul(row[b], xk);
                }
                assert_eq!(sh[b], expect);
            }
        }
        // `share` draws its t - 1 rows from the generator in order.
        let seed = [9u8; 32];
        let from_share = share(&secret, t, n, &mut Prg::new(&seed, 0));
        let mut replay = Prg::new(&seed, 0);
        let rows: Vec<Vec<u8>> = (1..t).map(|_| replay.bytes(secret.len())).collect();
        assert_eq!(from_share, share_with_coeffs(&secret, &rows, n));
        // Threshold 1: every share is the secret.
        assert!(share_with_coeffs(&secret, &[], 3).iter().all(|s| *s == secret));
    }

    #[test]
    fn fewer_than_t_shares_fit_every_secret() {
        // t = 2: one share s at x. For each secret value exactly one coefficient c gives
        // secret + c x = s.
        for x in [eval_point(0), eval_point(1), eval_point(254)] {
            for s in [0u8, 1, 0x53, 0xff] {
                for secret in 0..=255u8 {
                    let fits = (0..=255u8).filter(|c| secret ^ gf256_mul(*c, x) == s).count();
                    assert_eq!(fits, 1);
                }
            }
        }
        // t = 3: two shares (s1 at x1, s2 at x2). For each secret value exactly one coefficient
        // pair fits both.
        let (x1, x2) = (eval_point(1), eval_point(4));
        let (s1, s2) = (0xa7u8, 0x3cu8);
        let mut fits = [0u32; 256];
        for c1 in 0..=255u8 {
            for c2 in 0..=255u8 {
                // secret determined by the first share; count it if the second share agrees.
                let secret = s1 ^ gf256_mul(c1, x1) ^ gf256_mul(c2, gf256_mul(x1, x1));
                if secret ^ gf256_mul(c1, x2) ^ gf256_mul(c2, gf256_mul(x2, x2)) == s2 {
                    fits[usize::from(secret)] += 1;
                }
            }
        }
        assert!(fits.iter().all(|f| *f == 1));
    }

    #[test]
    fn gao_without_corruption() {
        let mut prg = prg(4);
        for (t, n) in [(1, 1), (1, 4), (2, 2), (2, 3), (3, 7), (6, 6), (11, 31), (85, 255)] {
            let secret = prg.bytes(9);
            let shares = with_points(&share(&secret, t, n, &mut prg));
            assert_eq!(gao_decode(&shares, t), Ok(Decoded { secret, corrupt: vec![] }));
        }
        // The all-zero word and an empty secret.
        let zeros: Vec<(u8, Vec<u8>)> = (0..5).map(|j| (eval_point(j), vec![0u8; 3])).collect();
        assert_eq!(gao_decode(&zeros, 2), Ok(Decoded { secret: vec![0; 3], corrupt: vec![] }));
        let empty: Vec<(u8, Vec<u8>)> = (0..5).map(|j| (eval_point(j), vec![])).collect();
        assert_eq!(gao_decode(&empty, 2), Ok(Decoded { secret: vec![], corrupt: vec![] }));
    }

    #[test]
    fn gao_corrects_up_to_the_radius() {
        let mut prg = prg(5);
        let cases: [(usize, usize); 11] = [(1, 3), (2, 4), (2, 5), (2, 6), (3, 7), (3, 8), (4, 13), (5, 9), (11, 31), (7, 40), (85, 255)];
        for (t, m) in cases {
            let radius = (m - t) / 2;
            for e in [radius, radius.saturating_sub(1), radius.min(1)] {
                for _ in 0..4 {
                    let secret = prg.bytes(6);
                    let mut shares = with_points(&share(&secret, t, m, &mut prg));
                    let mut bad = pick(&mut prg, m, e);
                    for &i in &bad {
                        // Wrong in a random nonempty set of bytes.
                        let forced = prg.below(6) as usize;
                        for b in 0..6 {
                            if b == forced || prg.next_bool() {
                                shares[i].1[b] ^= 1 + prg.below(255) as u8;
                            }
                        }
                    }
                    bad.sort_unstable();
                    let expect: Vec<u8> = bad.iter().map(|i| eval_point(*i)).collect();
                    assert_eq!(
                        gao_decode(&shares, t),
                        Ok(Decoded { secret, corrupt: expect }),
                        "t = {t}, m = {m}, e = {e}"
                    );
                }
            }
        }
    }

    #[test]
    fn gao_names_points_in_input_order() {
        let mut prg = prg(6);
        let secret = prg.bytes(4);
        let mut shares = with_points(&share(&secret, 3, 9, &mut prg));
        shares.reverse();
        shares.swap(0, 4);
        shares[1].1[2] ^= 0x40;
        shares[6].1[0] ^= 0x01;
        // Different shares wrong in different bytes still decode, one byte at a time.
        let d = gao_decode(&shares, 3).unwrap();
        assert_eq!(d.secret, secret);
        assert_eq!(d.corrupt, vec![shares[1].0, shares[6].0]);
    }

    #[test]
    fn gao_beyond_the_radius_never_blames_too_few() {
        // m = t + 2e with e + 1 wrong shares: the sent codeword is at distance e + 1 from the
        // received word, outside the radius e. The decoder either reports TooManyErrors or finds
        // a different codeword within distance e; that codeword differs from the sent one in at
        // least m - t + 1 = 2e + 1 places, so it disagrees with the received word on at least one
        // honest share.
        let mut prg = prg(7);
        let (mut rejected, mut miscorrected) = (0, 0);
        for (t, e) in [(1, 1), (2, 1), (2, 2), (3, 2), (4, 3), (6, 5), (11, 10)] {
            let m = t + 2 * e;
            for _ in 0..200 {
                let secret = prg.bytes(1);
                let honest = with_points(&share(&secret, t, m, &mut prg));
                let mut shares = honest.clone();
                let bad = pick(&mut prg, m, e + 1);
                for &i in &bad {
                    shares[i].1[0] ^= 1 + prg.below(255) as u8;
                }
                match gao_decode(&shares, t) {
                    Err(ShamirError::TooManyErrors) => rejected += 1,
                    Err(other) => panic!("unexpected {other:?}"),
                    Ok(d) => {
                        miscorrected += 1;
                        assert!(d.corrupt.len() <= e, "t = {t}, e = {e}");
                        let blames_honest =
                            d.corrupt.iter().any(|x| !bad.iter().any(|i| eval_point(*i) == *x));
                        assert!(blames_honest, "t = {t}, e = {e}");
                        // The decoded word is a codeword: correcting the named shares cannot give
                        // back the sent one.
                        let named_all_bad = bad.iter().all(|i| d.corrupt.contains(&eval_point(*i)));
                        assert!(!named_all_bad);
                    }
                }
            }
        }
        assert!(rejected > miscorrected, "rejected {rejected}, miscorrected {miscorrected}");
        assert!(rejected > 0);
    }
}
