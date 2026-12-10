//! Additive sharing over a prime field and OT-based multiplication, for the two places the TLS
//! client needs field arithmetic on shares: the X25519 leg of `X25519MLKEM768` (elliptic-curve
//! point shares to x-coordinate shares, "ECtF", on Wei25519) and the Poly1305 tag.
//!
//! Multiplication is Gilboa's: for each ordered pair of parties the receiver's share is
//! bit-decomposed and each bit selects, through a correlated OT derived from an authenticated
//! bit, whether the sender's share times a power of two is added. Two rounds per multiplication
//! depth, any batch size.
//!
//! **Security level.** These sub-protocols are secure against passive corruption only. A receiver's
//! choice bits are tied to authenticated bits; a sender's messages are tied to nothing. A cheating
//! OT sender that adds `d * 2^t` to its message for bit `t` moves the receiver's output by `d` times
//! the receiver's share of the factor, and by adding `d` times its own share to its own output it
//! makes the product's error exactly `d * y`, without knowing `y`
//! (`tests::a_skewing_sender_turns_an_altered_ciphertext_into_the_honest_tag`). The error is chosen,
//! not merely caused. So no output of these products is trusted as it stands:
//!
//! * Poly1305: every party commits its shares of the powers of `r` with IT-MACs over `F_p`, and a
//!   garbled stage checks the ladder's recurrence and the MACs before the request's tag
//!   ([`crate::reqtag`]) or a response verdict ([`crate::respcheck`]) leaves the computation. Before
//!   the request check, a skewed product absorbed a chosen change to the ciphertext: the computation
//!   output the valid tag of a request other than the one the seats attested.
//! * X25519 leg (ECtF): a skew on the masked opening shifts the inverted denominator by a chosen
//!   amount, and one on `λ²` makes the error `e (λ - g)` for a guess `g`, so the cheater tests a
//!   predicate of its choosing about the ephemeral slope. It cannot complete a handshake with another
//!   secret: both key shares are fixed by then, the server computes the X25519 secret itself, and any
//!   other x-coordinate changes the handshake secret, so the server's `Finished` fails. One such
//!   outcome per single-use key share; the handshake stays confidential on the ML-KEM leg alone,
//!   whose computation is fully authenticated.

use crate::abit::{pack_bits, unpack_bits};
use crate::error::{MpcError, Result};
use crate::party::Party;
use pqtlsn_crypto::field::Fe25519;
use pqtlsn_crypto::field::Fp;
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::ot::aes_hash::GarbleHash;
use pqtlsn_crypto::wei25519::WeiPoint;

/// The OT pad hash from the sender `from` to `to` for the batch at `base`: [`GarbleHash`] (GKWY20
/// `H_S`, fixed-key AES) keyed per direction and batch. OT `t` hashes its key pair `K`,
/// `K xor Delta_from` at indices `4t..4t + 4`, used with no other key, so the pad the receiver
/// cannot select is pseudorandom to it (correlation robustness, GKWY20 Thm. 3).
fn mta_hash(sid: &[u8; 32], from: usize, to: usize, base: u64) -> GarbleHash {
    let k = sha3_256_parts(&[b"pqtlsn/mta/hash", sid, &(from as u32).to_le_bytes(), &(to as u32).to_le_bytes(), &base.to_le_bytes()]);
    GarbleHash::new(u128::from_le_bytes(k[..16].try_into().unwrap()))
}

/// A field element from 512 hash bits (negligible bias for the 255- and 130-bit fields).
#[inline]
fn hash_to_field<const K: u32, const C: u64>(h: &GarbleHash, block: u128, t: usize) -> Fp<K, C> {
    let i = 4 * t as u64;
    let h = h.hash_n([block; 4], [i, i + 1, i + 2, i + 3]);
    let mut wide = [0u8; 64];
    for (i, v) in h.iter().enumerate() {
        wide[16 * i..16 * i + 16].copy_from_slice(&v.to_le_bytes());
    }
    Fp::from_wide_bytes_le(&wide)
}

fn elem_len<const K: u32, const C: u64>() -> usize {
    (K as usize).div_ceil(8)
}

impl Party {
    /// Shares of the products `x[i] * y[i]` of additively shared values. Two rounds.
    pub fn arith_mul<const K: u32, const C: u64>(&mut self, x: &[Fp<K, C>], y: &[Fp<K, C>]) -> Result<Vec<Fp<K, C>>> {
        self.mul_skewed(x, y, &[])
    }

    /// [`Party::arith_mul`], with this party as OT sender adding `skew[i] * 2^j` to the message
    /// for bit `j` of product `i` (an empty `skew` is the honest protocol). The receiver's output
    /// then moves by `skew[i]` times its share of `y[i]`: a deviation no check here detects.
    pub(crate) fn mul_skewed<const K: u32, const C: u64>(&mut self, x: &[Fp<K, C>], y: &[Fp<K, C>], skew: &[Fp<K, C>]) -> Result<Vec<Fp<K, C>>> {
        assert_eq!(x.len(), y.len());
        let (me, k) = (self.me(), K as usize);
        let m = x.len();
        let total = m * k;
        let peers: Vec<usize> = self.net.peers().collect();
        self.ensure_abits(total)?;
        let ots = self.pre.pool.take(total);
        let base = self.pre.counter;
        self.pre.counter += total as u64;
        let delta = self.pre.delta;
        // Receiver role: derandomise the OT choice bits to the bits of y.
        let bits: Vec<u8> = (0..total).map(|t| u8::from(y[t / k].bit(t % k))).collect();
        let d: Vec<u8> = bits.iter().zip(&ots.bits).map(|(b, r)| b ^ r).collect();
        self.net.broadcast(&pack_bits(&d))?;
        let ds = self.net.recv_broadcasts()?;
        let mut out: Vec<Fp<K, C>> = x.iter().zip(y).map(|(a, b)| a.mul(b)).collect();
        // Sender role towards each peer.
        let el = elem_len::<K, C>();
        for &p in &peers {
            let dp = unpack_bits(&ds[p], total)?;
            let h = mta_hash(&self.sid, me, p, base);
            let mut msg = Vec::with_capacity(total * el);
            for t in 0..total {
                let key = ots.key(t, p);
                let p0: Fp<K, C> = hash_to_field(&h, key, t);
                let p1: Fp<K, C> = hash_to_field(&h, key ^ delta, t);
                let mut c1 = p0.add(&p1).add(&x[t / k].mul(&Fp::pow2(t % k)));
                if let Some(d) = skew.get(t / k) {
                    c1 = c1.add(&d.mul(&Fp::pow2(t % k)));
                }
                msg.extend_from_slice(&c1.to_bytes_le()[..el]);
                let m0 = Fp::select(dp[t] == 1, &p1, &p0);
                out[t / k] = out[t / k].sub(&m0);
            }
            self.net.send(p, msg)?;
        }
        for &p in &peers {
            let msg = self.net.recv(p)?;
            if msg.len() != total * el {
                return Err(MpcError::Malformed("multiplication message"));
            }
            let h = mta_hash(&self.sid, p, me, base);
            for t in 0..total {
                let px: Fp<K, C> = hash_to_field(&h, ots.mac(t, p), t);
                let c1 = Fp::from_bytes_le(&msg[t * el..(t + 1) * el]);
                let term = Fp::select(bits[t] == 1, &c1.sub(&px), &px);
                out[t / k] = out[t / k].add(&term);
            }
        }
        Ok(out)
    }

    /// Open additively shared values to everyone. One round.
    pub fn arith_open<const K: u32, const C: u64>(&mut self, x: &[Fp<K, C>]) -> Result<Vec<Fp<K, C>>> {
        let el = elem_len::<K, C>();
        let mut msg = Vec::with_capacity(x.len() * el);
        for v in x {
            msg.extend_from_slice(&v.to_bytes_le()[..el]);
        }
        self.net.broadcast(&msg)?;
        let got = self.net.recv_broadcasts()?;
        let mut out = x.to_vec();
        for p in self.net.peers() {
            if got[p].len() != x.len() * el {
                return Err(MpcError::Malformed("field opening"));
            }
            for (i, o) in out.iter_mut().enumerate() {
                *o = o.add(&Fp::from_bytes_le(&got[p][i * el..(i + 1) * el]));
            }
        }
        Ok(out)
    }

    /// ECtF: every party holds a point `P_i` of Wei25519; returns this party's additive share of
    /// the x-coordinate of `sum_i P_i`. The points are folded in one at a time with the affine
    /// chord law on shared coordinates: seven rounds for two parties, nine more per extra party.
    pub fn ectf(&mut self, point: &WeiPoint) -> Result<Fe25519> {
        let (me, n) = (self.me(), self.n());
        let zero = Fe25519::ZERO;
        let (mut xs, mut ys) = if me == 0 { (point.x, point.y) } else { (zero, zero) };
        for i in 1..n {
            let (xi, yi) = if me == i { (point.x, point.y) } else { (zero, zero) };
            let dx = xi.sub(&xs);
            let dy = yi.sub(&ys);
            // 1 / dx through a random mask: open dx * rho, invert in the clear.
            let rho = Fe25519::random(&mut self.prg);
            let masked = self.arith_mul(&[dx], &[rho])?;
            let opened = self.arith_open(&masked)?[0];
            if opened.is_zero() {
                // The two points share an x-coordinate (or the mask is zero): negligible for
                // honest parties.
                return Err(MpcError::Protocol("exceptional point addition"));
            }
            let inv = rho.mul(&opened.invert());
            let lam = self.arith_mul(&[dy], &[inv])?[0];
            let lam2 = self.arith_mul(&[lam], &[lam])?[0];
            let x3 = lam2.sub(&xs).sub(&xi);
            if i + 1 < n {
                let t = self.arith_mul(&[lam], &[xs.sub(&x3)])?[0];
                ys = t.sub(&ys);
            }
            xs = x3;
        }
        Ok(xs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::party::{all_ok, local_parties, run_all};
    use pqtlsn_crypto::field::Fe1305;
    use pqtlsn_crypto::rng::Prg;
    use pqtlsn_crypto::wei25519::random_cofactor_scalar;

    #[test]
    fn products_of_shared_values() {
        for n in [2usize, 3] {
            let (mut parties, stats) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let mut prg = Prg::new(&[n as u8; 32], 0);
            let xs: Vec<Vec<Fe1305>> = (0..n).map(|_| (0..3).map(|_| Fe1305::random(&mut prg)).collect()).collect();
            let ys: Vec<Vec<Fe1305>> = (0..n).map(|_| (0..3).map(|_| Fe1305::random(&mut prg)).collect()).collect();
            all_ok(run_all(&mut parties, |p| p.ensure_abits(3 * 130))).unwrap();
            let before = stats.snapshot();
            let zs = all_ok(run_all(&mut parties, |p| p.arith_mul(&xs[p.me()], &ys[p.me()]))).unwrap();
            assert_eq!(stats.snapshot().since(&before).rounds, 2);
            for i in 0..3 {
                let sum = |v: &Vec<Vec<Fe1305>>| v.iter().fold(Fe1305::ZERO, |a, s| a.add(&s[i]));
                assert_eq!(sum(&zs), sum(&xs).mul(&sum(&ys)), "n = {n}");
            }
            let opened = all_ok(run_all(&mut parties, |p| p.arith_open(&zs[p.me()]))).unwrap();
            assert!(opened.iter().all(|o| *o == opened[0]));
        }
    }

    /// A Gilboa sender that adds `d * 2^j` on every bit of one product moves the receiver's output
    /// by `d` times the receiver's share, so the pair's product by `d * y`, less a value the sender
    /// knows. On `mpc_record`'s ladder of Poly1305 powers that is an error `d * r^m` of the
    /// sender's choosing: it absorbs a change `Delta` to the block that multiplies `r^m`, and the
    /// tag of the altered ciphertext comes out equal to the tag on the wire. This is what an
    /// in-MPC response check built on these multiplications would have to exclude.
    #[test]
    fn a_skewing_sender_turns_an_altered_ciphertext_into_the_honest_tag() {
        let (mut parties, _) = local_parties(2);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let mut prg = Prg::new(&[77; 32], 0);
        let r = Fe1305::random(&mut prg);
        let r1 = Fe1305::random(&mut prg);
        let shares = [r.sub(&r1), r1];
        // Seven Poly1305 blocks, each a 16-byte block with the 2^128 bit set; block `i` is
        // multiplied by `r^(k - i)`, as `mpc_record` accumulates.
        let k = 7;
        let c: Vec<Fe1305> = (0..k)
            .map(|_| {
                let mut b = [0u8; 17];
                b[..16].copy_from_slice(&prg.bytes(16));
                b[16] = 1;
                Fe1305::from_bytes_le(&b)
            })
            .collect();
        let acc = |c: &[Fe1305], powers: &[Fe1305]| c.iter().enumerate().fold(Fe1305::ZERO, |a, (i, ci)| a.add(&ci.mul(&powers[k - 1 - i])));
        let honest: Vec<Fe1305> = (1..=k)
            .scan(Fe1305::ONE, |p, _| {
                *p = p.mul(&r);
                Some(*p)
            })
            .collect();
        // The path flips a bit of block k - 4 (multiplied by r^4).
        let mut altered = c.clone();
        let delta = Fe1305::pow2(5);
        altered[k - 4] = altered[k - 4].add(&delta);
        // The seat's skew: on the last doubling, whose receiver factor is r^4 (m = 4), product 0
        // makes r^5, the power of block k - 5 and an input to no later product;
        // d * c'[k - 5] = -delta cancels the change.
        let m_skew = 4;
        let d = delta.neg().mul(&altered[k - 5].invert());
        all_ok(run_all(&mut parties, |p| p.ensure_abits(64 * 130))).unwrap();
        let powers = all_ok(run_all(&mut parties, |p| {
            let me = p.me();
            let mut powers = vec![shares[me]];
            while powers.len() < k {
                let m = powers.len();
                let cnt = m.min(k - m);
                let top = vec![powers[m - 1]; cnt];
                let skew: Vec<Fe1305> = if me == 1 && m == m_skew { vec![d] } else { Vec::new() };
                let mut more = p.mul_skewed(&powers[..cnt], &top, &skew)?;
                if me == 1 && m == m_skew {
                    // The sender knows its own share of the receiver factor and takes it back out.
                    more[0] = more[0].add(&d.mul(&powers[m - 1]));
                }
                powers.extend(more);
            }
            Ok(powers)
        }))
        .unwrap();
        let summed: Vec<Fe1305> = (0..k).map(|i| powers[0][i].add(&powers[1][i])).collect();
        assert_ne!(acc(&altered, &honest), acc(&c, &honest), "the change is visible to an honest computation");
        // The accumulator the tag stage would get for the altered blocks is the honest one for
        // the original blocks: tag(c') = tag on the wire, a pass.
        assert_eq!(acc(&altered, &summed), acc(&c, &honest));
    }

    /// What a skewing sender gains in ECtF (two parties): on `λ² = λ · λ` it adds `e * 2^t` to its
    /// messages, `e` times its own share of `λ` to its own output (so the error is `e λ`), and
    /// `-e g` for a guess `g`. The x-coordinate comes out right exactly when `g = λ`: the server's
    /// `Finished` then answers a predicate of the cheater's choosing about the ephemeral slope. It
    /// never yields another valid secret: any other outcome is a different x-coordinate, which the
    /// server, computing its X25519 secret itself, does not share.
    #[test]
    fn a_skewing_sender_in_ectf_tests_a_guess_of_the_slope() {
        let mut prg = Prg::new(&[61; 32], 0);
        let base = WeiPoint::basepoint();
        let points: Vec<WeiPoint> = (0..2).map(|_| base.mul(&random_cofactor_scalar(&mut prg)).unwrap()).collect();
        let sum = points[0].add(&points[1]).unwrap();
        let slope = points[1].y.sub(&points[0].y).mul(&points[1].x.sub(&points[0].x).invert());
        let e = Fe25519::random(&mut prg);
        let other = slope.add(&Fe25519::ONE);
        for (guess, right) in [(slope, true), (other, false)] {
            let (mut parties, _) = local_parties(2);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            all_ok(run_all(&mut parties, |p| p.ensure_abits(4 * 255))).unwrap();
            let xs = all_ok(run_all(&mut parties, |p| {
                // `ectf` for two parties, with party 1 deviating on lam2.
                let me = p.me();
                let zero = Fe25519::ZERO;
                let (xs, ys) = if me == 0 { (points[0].x, points[0].y) } else { (zero, zero) };
                let (xi, yi) = if me == 1 { (points[1].x, points[1].y) } else { (zero, zero) };
                let (dx, dy) = (xi.sub(&xs), yi.sub(&ys));
                let rho = Fe25519::random(&mut p.prg);
                let masked = p.arith_mul(&[dx], &[rho])?;
                let opened = p.arith_open(&masked)?[0];
                let inv = rho.mul(&opened.invert());
                let lam = p.arith_mul(&[dy], &[inv])?[0];
                let skew = if me == 1 { vec![e] } else { Vec::new() };
                let mut lam2 = p.mul_skewed(&[lam], &[lam], &skew)?[0];
                if me == 1 {
                    lam2 = lam2.add(&e.mul(&lam)).sub(&e.mul(&guess));
                }
                Ok(lam2.sub(&xs).sub(&xi))
            }))
            .unwrap();
            let x = xs[0].add(&xs[1]);
            assert_eq!(x == sum.x, right, "guess right: {right}");
        }
    }

    #[test]
    fn ectf_shares_the_x_coordinate_of_the_sum() {
        for n in [2usize, 3, 4] {
            let (mut parties, stats) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let mut prg = Prg::new(&[40 + n as u8; 32], 0);
            let base = WeiPoint::basepoint();
            let points: Vec<WeiPoint> = (0..n).map(|_| base.mul(&random_cofactor_scalar(&mut prg)).unwrap()).collect();
            all_ok(run_all(&mut parties, |p| p.ensure_abits(4 * 255 * (n - 1)))).unwrap();
            let before = stats.snapshot();
            let shares = all_ok(run_all(&mut parties, |p| p.ectf(&points[p.me()]))).unwrap();
            let rounds = stats.snapshot().since(&before).rounds;
            assert_eq!(rounds as usize, 7 + 9 * (n - 2), "n = {n}");
            let x = shares.iter().fold(Fe25519::ZERO, |a, s| a.add(s));
            let mut sum = points[0];
            for p in &points[1..] {
                sum = sum.add(p).unwrap();
            }
            assert_eq!(x, sum.x, "n = {n}");
        }
    }
}
