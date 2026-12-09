//! Authenticated AND triples for any number of parties, with active security.
//!
//! A triple is three authenticated bits `(x, y, z)` with `z = x & y`. Following the structure of
//! Wang, Ranellucci and Katz ("Global-Scale Secure Multiparty Computation", CCS 2017):
//!
//! 1. **Half-authenticated AND.** The cross terms `x^i & y^j` are computed with one bit of
//!    communication per ordered pair, using the authenticated bit `x^i` as a correlated OT: the
//!    key holder `j` masks `y^j` under `H(K)` and `H(K xor Delta_j)`, and `i` can strip exactly
//!    the mask its MAC selects.
//! 2. **Authenticate the product.** Each party announces `d^i = z^i xor r^i` for a fresh random
//!    authenticated bit `r^i`.
//! 3. **Check under the sum of all keys.** With `Delta = XOR_i Delta_i`, the parties hold XOR
//!    shares of `y * Delta` and `z * Delta` locally, obtain shares of `x * (y * Delta)` by one
//!    string OT per ordered pair (again keyed by the authenticated `x`), and verify that
//!    `(x & y xor z) * Delta` is zero by opening a random linear combination over all triples
//!    behind commitments. An incorrect triple passes only by guessing `Delta`.
//!    A cheating sender in step 1 or 3 can make the check outcome depend on one honest `x` share:
//!    the triple is *leaky* in `x` (a guess that is wrong aborts the protocol).
//! 4. **Bucketing.** Leaky triples are randomly permuted and combined in buckets of
//!    `B = ceil(40 / log2 N) + 1` so that the result's `x` is the XOR of `B` independent ones;
//!    learning it requires all `B` guesses to land in one bucket, probability below `2^-40`.
//!
//! Eight rounds per batch including the three of the authenticated-bit extension, independent
//! of the batch size.

use crate::abit::{bytes_to_u128s, pack_bits, u128s_to_bytes, unpack_bits, AuthBits};
use crate::error::{Check, MpcError, Result};
use crate::party::{Fault, Party};
use pqtlsn_crypto::ct::mask128;
use pqtlsn_crypto::gf128;
use pqtlsn_crypto::ot::hash::{hash4, tweak};
use pqtlsn_crypto::rng::Prg;

/// Statistical security parameter of the bucketing.
pub const RHO: u32 = 40;
const DOMAIN_LEAKY_AND: u32 = 0x4c41_4e44; // "LAND"

/// Bucket size for a batch of `triples` output triples.
#[must_use]
pub fn bucket_size(triples: usize) -> usize {
    let log_n = (usize::BITS - 1 - triples.max(2).leading_zeros()) as usize; // floor(log2 N)
    (RHO as usize).div_ceil(log_n) + 1
}

impl Party {
    /// `phi[t]`: this party's XOR share of `v_t * Delta` for the authenticated bits `v`.
    fn global_mac_shares(&self, v: &AuthBits) -> Vec<u128> {
        let peers: Vec<usize> = self.net.peers().collect();
        (0..v.len())
            .map(|t| {
                let mut acc = self.pre.delta & mask128(v.bits[t] == 1);
                for &k in &peers {
                    acc ^= v.key(t, k) ^ v.mac(t, k);
                }
                acc
            })
            .collect()
    }

    /// `count` leaky triples (steps 1 and 2, and step 3 up to the opening). Returns the triples,
    /// the coin opened after all leak-carrying messages were fixed, and this party's share of the
    /// check value, which must XOR to zero across parties.
    fn gen_leaky(&mut self, count: usize) -> Result<([AuthBits; 3], [u8; 32], u128)> {
        let me = self.me();
        let peers: Vec<usize> = self.net.peers().collect();
        let l = count;
        let mut all = self.gen_abits(3 * l)?;
        let r = all.slice(2 * l..3 * l);
        let y = all.slice(l..2 * l);
        all.bits.truncate(l);
        all.macs.truncate(l * peers.len());
        all.keys.truncate(l * peers.len());
        let x = all;
        let delta = self.pre.delta;
        let base = self.pre.counter;
        self.pre.counter += l as u64;

        let phi = self.global_mac_shares(&y);
        let mut bit_acc = vec![0u8; l];
        let mut str_acc = vec![0u128; l];
        // As sender towards each peer: keyed by this party's key on the peer's x.
        for &p in &peers {
            let sub = ((me as u32) << 16) | p as u32;
            let mut c = vec![0u8; l];
            let mut u = vec![0u128; l];
            for t in 0..l {
                let k = x.key(t, p);
                let tw = tweak(DOMAIN_LEAKY_AND, sub, base + t as u64);
                let h0 = hash4(k, 0, tw);
                let h1 = hash4(k ^ delta, 0, tw);
                let s = (h0[1] & 1) as u8;
                c[t] = (h1[1] & 1) as u8 ^ s ^ y.bits[t];
                u[t] = h1[0] ^ h0[0] ^ phi[t];
                bit_acc[t] ^= s;
                str_acc[t] ^= h0[0];
            }
            let mut msg = pack_bits(&c);
            msg.extend_from_slice(&u128s_to_bytes(&u));
            self.net.send(p, msg)?;
        }
        // As receiver from each peer: keyed by this party's MAC on its own x.
        for &p in &peers {
            let msg = self.net.recv(p)?;
            let nb = l.div_ceil(8);
            if msg.len() != nb + 16 * l {
                return Err(MpcError::Malformed("leaky AND message"));
            }
            let c = unpack_bits(&msg[..nb], l)?;
            let u = bytes_to_u128s(&msg[nb..])?;
            let sub = ((p as u32) << 16) | me as u32;
            for t in 0..l {
                let g = hash4(x.mac(t, p), 0, tweak(DOMAIN_LEAKY_AND, sub, base + t as u64));
                let xb = x.bits[t];
                bit_acc[t] ^= (c[t] & xb) ^ (g[1] & 1) as u8;
                str_acc[t] ^= g[0] ^ (u[t] & mask128(xb == 1));
            }
        }
        // Announce d = z xor r and turn r into the authenticated share of z.
        let mut d: Vec<u8> = (0..l).map(|t| (x.bits[t] & y.bits[t]) ^ bit_acc[t] ^ r.bits[t]).collect();
        if self.fault == Fault::TripleShare {
            d[0] ^= 1;
        }
        self.net.broadcast(&pack_bits(&d))?;
        let coin = self.coin_commit()?;
        let ds = self.net.recv_broadcasts()?;
        let mut z = r;
        for t in 0..l {
            z.bits[t] ^= d[t];
        }
        let w = peers.len();
        for &p in &peers {
            let dp = unpack_bits(&ds[p], l)?;
            let s = z.slot(p);
            for t in 0..l {
                z.keys[t * w + s] ^= delta & mask128(dp[t] == 1);
            }
        }
        let zsh = self.global_mac_shares(&z);
        let wv: Vec<u128> = (0..l).map(|t| (phi[t] & mask128(x.bits[t] == 1)) ^ str_acc[t] ^ zsh[t]).collect();
        // Only now is the challenge fixed.
        let seed = self.coin_open(coin)?;
        let mut chi_prg = Prg::new(&seed, 0x7472_6970_6c65_6368); // "triplech"
        let chi: Vec<u128> = (0..l).map(|_| chi_prg.next_u128()).collect();
        let mut v = gf128::inner_product(&wv, &chi);
        if self.fault == Fault::TripleCheckValue {
            v ^= 1;
        }
        Ok(([x, y, z], seed, v))
    }

    /// Produce `count` authenticated AND triples into the pool.
    fn gen_triple_batch(&mut self, count: usize) -> Result<()> {
        let b = bucket_size(count);
        let l = count * b;
        let ([x, y, z], seed, v) = self.gen_leaky(l)?;
        let com = self.commit(b"triple-check", v.to_le_bytes().to_vec())?;
        // Public random permutation, fixed after every message that could carry a guess.
        let mut perm: Vec<u32> = (0..l as u32).collect();
        let mut prg = Prg::new(&seed, 0x6275_636b_6574_7321); // "buckets!"
        for i in (1..l).rev() {
            let j = prg.below(i as u64 + 1) as usize;
            perm.swap(i, j);
        }
        // d_k = y_0 xor y_k for every non-leading member of every bucket.
        let (n, me) = (self.n(), self.me());
        let mut dvals = AuthBits::zeros(n, me, count * (b - 1));
        for g in 0..count {
            let lead = perm[g * b] as usize;
            for k in 1..b {
                let idx = g * (b - 1) + k - 1;
                dvals.set_row(idx, &y, lead);
                dvals.xor_row(idx, &y, perm[g * b + k] as usize);
            }
        }
        // The bucket openings travel with the check commitment; nothing is used before the
        // check value has been opened and found to be zero.
        self.open_send(&dvals)?;
        let coms = self.net.recv_broadcasts()?;
        let d = self.open_recv(&dvals)?;
        let opened = self.reveal_after(com, coms)?;
        let mut sum = 0u128;
        for o in &opened {
            sum ^= u128::from_le_bytes(o.as_slice().try_into().map_err(|_| MpcError::Malformed("triple check"))?);
        }
        if sum != 0 {
            return Err(MpcError::Cheat { check: Check::Triple, peer: None });
        }
        let start = self.pre.triples[0].len();
        for g in 0..count {
            let lead = perm[g * b] as usize;
            self.pre.triples[0].push_row(&x, lead);
            self.pre.triples[1].push_row(&y, lead);
            self.pre.triples[2].push_row(&z, lead);
            for k in 1..b {
                let m = perm[g * b + k] as usize;
                self.pre.triples[0].xor_row(start + g, &x, m);
                self.pre.triples[2].xor_row(start + g, &z, m);
                if d[g * (b - 1) + k - 1] == 1 {
                    self.pre.triples[2].xor_row(start + g, &x, m);
                }
            }
        }
        self.pre.made_triples += count as u64;
        Ok(())
    }

    /// Top the triple pool up to at least `count`, in batches of at most `batch` triples.
    pub fn ensure_triples(&mut self, count: usize, batch: usize) -> Result<()> {
        let batch = batch.max(64);
        while self.pre.triples[0].len() < count {
            let need = (count - self.pre.triples[0].len()).clamp(64, batch);
            self.gen_triple_batch(need)?;
        }
        Ok(())
    }

    /// Remove `count` triples from the pool.
    pub(crate) fn take_triples(&mut self, count: usize) -> [AuthBits; 3] {
        let [x, y, z] = &mut self.pre.triples;
        [x.take(count), y.take(count), z.take(count)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abit::tests::check_shares;
    use crate::party::{all_ok, local_parties, run_all};

    #[test]
    fn bucket_sizes() {
        assert_eq!(bucket_size(1 << 10), 5);
        assert_eq!(bucket_size(1 << 14), 4);
        assert_eq!(bucket_size(1 << 16), 4);
        assert_eq!(bucket_size(1 << 20), 3);
        assert_eq!(bucket_size(100), 8);
    }

    #[test]
    fn triples_are_authenticated_and_multiplicative() {
        for n in [2usize, 3, 4] {
            let (mut parties, stats) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let before = stats.snapshot();
            all_ok(run_all(&mut parties, |p| p.ensure_triples(300, 1 << 16))).unwrap();
            let traffic = stats.snapshot().since(&before);
            assert_eq!(traffic.rounds, 8, "n = {n}");
            let deltas: Vec<u128> = parties.iter().map(|p| p.pre.delta).collect();
            let vals: Vec<Vec<u8>> = (0..3)
                .map(|c| {
                    let shares: Vec<AuthBits> = parties.iter().map(|p| p.pre.triples[c].clone()).collect();
                    check_shares(&shares, &deltas)
                })
                .collect();
            assert_eq!(vals[0].len(), 300);
            for t in 0..300 {
                assert_eq!(vals[0][t] & vals[1][t], vals[2][t], "n = {n} triple {t}");
            }
            assert!(vals[2].iter().any(|b| *b == 1));
        }
    }

    #[test]
    fn a_wrong_product_share_or_check_value_aborts_everyone() {
        for fault in [Fault::TripleShare, Fault::TripleCheckValue] {
            let (mut parties, _) = local_parties(3);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            parties[1].fault = fault;
            let r = run_all(&mut parties, |p| p.ensure_triples(64, 1 << 16));
            for honest in [0, 2] {
                assert_eq!(r[honest], Err(MpcError::Cheat { check: Check::Triple, peer: None }), "{fault:?}");
            }
            assert!(parties.iter().all(|p| p.pre.triples[0].is_empty()));
        }
    }
}

#[cfg(test)]
mod bench {
    use crate::party::{all_ok, local_parties, run_all, Party};

    /// `cargo test -p pqtlsn-mpc --lib -- --ignored triple_throughput --nocapture`
    #[test]
    #[ignore = "measurement"]
    fn triple_throughput() {
        for n in [2usize, 3, 5] {
            let (mut parties, stats) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let setup = stats.snapshot();
            let t = std::time::Instant::now();
            let count = 200_000;
            all_ok(run_all(&mut parties, |p| p.ensure_triples(count, 1 << 16))).unwrap();
            let tr = stats.snapshot().since(&setup);
            println!(
                "n = {n}: {count} triples in {:?}; {:.0} bytes/triple; base OT {} bytes; {} rounds",
                t.elapsed(),
                tr.bytes as f64 / count as f64,
                setup.bytes,
                tr.rounds
            );
        }
    }
}
