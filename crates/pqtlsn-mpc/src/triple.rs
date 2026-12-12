//! Authenticated AND triples with active security.
//!
//! A triple is three authenticated bits `(x, y, z)` with `z = x & y`. Both paths below first make
//! *leaky* triples, whose `x` a cheating party can guess at the price of an abort on a wrong
//! guess, then remove the leakage by bucketing (WRK17 Sec. 3.2, KRRW18 Sec. 5.1):
//!
//! **Two parties: the leaky AND of Katz, Ranellucci, Rosulek, Wang** ("Optimizing Authenticated
//! Garbling for Faster Secure Two-Party Computation", CRYPTO 2018, ePrint 2018/578, Fig. 5).
//! From random authenticated shares `<x1|x2>, <y1|y2>, <z1|r>` each party `P` with key `Delta_P`
//! sends one block `G_P = H(K_P[x_Q] xor Delta_P) xor H(K_P[x_Q]) xor C_P`, the half-gate
//! "selection on a shared value" by its peer's `x`. The parties then hold shares `S_P` of
//! `((x1 xor x2)(y1 xor y2) xor z1 xor r)(Delta_A xor Delta_B)`; with `lsb(Delta_A xor Delta_B) =
//! 1` the low bits open `d`, and `L_P = S_P xor d Delta_P` must agree (`F_eq`, here a hash of all
//! `L` committed and revealed). A wrong `d` passes only by guessing a `Delta`; a corrupted `G`
//! passes only if it guessed the peer's `x` (KRRW18 Thm. 2: `F_Land` with the query
//! `(P1, p2, P3)`). Cost per leaky triple: 3 random authenticated bits per party, one block and one
//! bit each way. Requires `lsb(Delta_0) != lsb(Delta_1)` ([`crate::abit::Pre::set_delta_lsb`]).
//!
//! **More parties: Wang, Ranellucci, Katz** ("Global-Scale Secure Multiparty Computation", CCS
//! 2017):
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
//!    behind commitments. An incorrect triple passes only by guessing `Delta`. The shares of
//!    `y * Delta` and the opened check values carry a fresh zero sharing, the countermeasure of
//!    Cui, Guo, Guo, Wang, Yang, Yu (ePrint 2025/1818, Sect. 6.2) for a gap they found in the
//!    simulation proofs of WRK17-style leaky ANDs (sums and costs unchanged).
//!
//! **Bucketing.** Leaky triples are randomly permuted and combined in buckets of
//! `B = ceil(40 / log2 N) + 1` so that the result's `x` is the XOR of `B` independent ones;
//! learning it requires all `B` guesses to land in one bucket, probability below `2^-40`.
//!
//! Rounds per batch, after the authenticated bits: five with two parties (G; low bits; commit to
//! the equality hash and the bucketing coin; reveal; bucket openings), five with more.

use crate::abit::{bytes_to_u128s, pack_bits, u128s_to_bytes, unpack_bits, AuthBits};
use crate::error::{Check, MpcError, Result};
use crate::party::{Fault, Party};
use pqtlsn_crypto::ct::ct_eq;
use pqtlsn_crypto::ct::mask128;
use pqtlsn_crypto::gf128;
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::keccak::Sponge;
use pqtlsn_crypto::ot::aes_hash::GarbleHash;
use pqtlsn_crypto::platform;
use pqtlsn_crypto::rng::Prg;

/// Items per worker for a loop over `len` independent items in a party of `n`: the machine's
/// cores shared among the parties of this process, as the Ferret iterations share them, and no
/// split below a few thousand items, where a thread costs more than it saves. A multiple of 8
/// (the hash batches). Results never depend on it.
fn worker_span(len: usize, n: usize) -> usize {
    const MIN: usize = 1 << 13;
    let threads = (platform::parallelism() / n).max(1);
    len.div_ceil(threads).max(MIN).next_multiple_of(8)
}

/// Rows `from..` of `dst` (shares of a party of `n`), each set by `f(row, bit, macs, keys)` from
/// zero, split over workers ([`worker_span`]).
fn par_rows(dst: &mut AuthBits, from: usize, n: usize, f: impl Fn(usize, &mut u8, &mut [u128], &mut [u128]) + Sync) {
    let w = n - 1;
    let span = worker_span(dst.len() - from, n);
    let (bits, macs, keys) = (&mut dst.bits[from..], &mut dst.macs[from * w..], &mut dst.keys[from * w..]);
    let f = &f;
    platform::each(bits.chunks_mut(span).zip(macs.chunks_mut(span * w)).zip(keys.chunks_mut(span * w)).enumerate(), |(ci, ((b, m), k))| {
        for (j, ((bit, mm), kk)) in b.iter_mut().zip(m.chunks_mut(w)).zip(k.chunks_mut(w)).enumerate() {
            f(from + ci * span + j, bit, mm, kk);
        }
    });
}

/// Default statistical security parameter of the bucketing ([`crate::session::Config::rho`]).
pub const RHO: u32 = 40;

/// `log2` of the probability that a cheater who leaked `k` of the `n * b` leaky triples (each leak
/// costing a factor 1/2) owns a whole bucket after the random partition into `n` buckets of `b`:
/// `2^-k * n * C(k, b) / C(n b, b)` (union bound over the buckets).
fn bucket_failure_log2(n: usize, b: usize, k: usize) -> f64 {
    let log2_binom = |top: f64, r: usize| -> f64 { (0..r).map(|i| ((top - i as f64) / (i as f64 + 1.0)).log2()).sum() };
    -(k as f64) + (n as f64).log2() + log2_binom(k as f64, b) - log2_binom((n * b) as f64, b)
}

/// Bucket size for a batch of `triples` output triples: the least `B` for which no number of
/// leaks gives the cheater a fully leaked bucket with probability above `2^-rho`. This is the
/// "exact formula" behind Table 4 of Wang, Ranellucci, Katz, ePrint 2017/030 (`RHO = 40`: `B = 3`
/// from about 280K triples, `B = 4` from 3.1K, `B = 5` from 320), which the bound reproduces
/// (276,325, 3,044, 320).
#[must_use]
pub fn bucket_size(triples: usize, rho: u32) -> usize {
    let n = triples.max(2);
    (2usize..).find(|&b| (b..b + 256).all(|k| bucket_failure_log2(n, b, k) <= -f64::from(rho))).expect("some bucket size suffices")
}

/// The multi-party half-AND hash from the key holder `from` to `to` for the batch at `base`:
/// [`GarbleHash`] (GKWY20 `H_S`, fixed-key AES), keyed per direction and batch like the two-party
/// leaky AND. Triple `t` uses indices `2t` (the string) and `2t + 1` (the bit), each with the one
/// key pair `K`, `K xor Delta_from`: naturally derived keys (GKWY20 Thm. 3), so `H(K xor Delta)`
/// stays pseudorandom to the MAC holder.
fn half_and_hash(sid: &[u8; 32], from: usize, to: usize, base: u64) -> GarbleHash {
    let k = sha3_256_parts(&[b"pqtlsn/wrk-land/hash", sid, &(from as u32).to_le_bytes(), &(to as u32).to_le_bytes(), &base.to_le_bytes()]);
    GarbleHash::new(u128::from_le_bytes(k[..16].try_into().unwrap()))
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

    /// This party's share of a fresh zero sharing (`F_Zero`): `count` blocks and one more, from
    /// the PRG streams it shares with each peer, keyed by the batch's tweak counter.
    fn zero_sharing(&self, stream: u64, count: usize) -> (Vec<u128>, u128) {
        let mut z = vec![0u128; count];
        let mut pad = 0u128;
        for p in self.net.peers() {
            let mut prg = Prg::new(&self.pre.zero_seeds[p], stream);
            for v in &mut z {
                *v ^= prg.next_u128();
            }
            pad ^= prg.next_u128();
        }
        (z, pad)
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

        // A fresh zero sharing on the shares of y * Delta and on the opened check value (Cui, Guo,
        // Guo, Wang, Yang, Yu, ePrint 2025/1818, Fig. 5 steps 3-4 and 9): the sums are unchanged,
        // and each honest party's messages no longer carry its share of y * Delta in the clear,
        // which is what their corrected UC proof of the multi-party leaky AND needs.
        let (zero, check_pad) = self.zero_sharing(base, l);
        let phi: Vec<u128> = self.global_mac_shares(&y).iter().zip(&zero).map(|(a, b)| a ^ b).collect();
        let mut bit_acc = vec![0u8; l];
        let mut str_acc = vec![0u128; l];
        // As sender towards each peer: keyed by this party's key on the peer's x.
        for &p in &peers {
            let h = half_and_hash(&self.sid, me, p, base);
            let mut c = vec![0u8; l];
            let mut u = vec![0u128; l];
            for t in 0..l {
                let k = x.key(t, p);
                let i = 2 * t as u64;
                let [h0, h0_bit, h1, h1_bit] = h.hash_n([k, k, k ^ delta, k ^ delta], [i, i + 1, i, i + 1]);
                let s = (h0_bit & 1) as u8;
                c[t] = (h1_bit & 1) as u8 ^ s ^ y.bits[t];
                u[t] = h1 ^ h0 ^ phi[t];
                bit_acc[t] ^= s;
                str_acc[t] ^= h0;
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
            let h = half_and_hash(&self.sid, p, me, base);
            for t in 0..l {
                let m = x.mac(t, p);
                let i = 2 * t as u64;
                let [g, g_bit] = h.hash_n([m, m], [i, i + 1]);
                let xb = x.bits[t];
                bit_acc[t] ^= (c[t] & xb) ^ (g_bit & 1) as u8;
                str_acc[t] ^= g ^ (u[t] & mask128(xb == 1));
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
        let mut v = gf128::inner_product(&wv, &chi) ^ check_pad;
        if self.fault == Fault::TripleCheckValue {
            v ^= 1;
        }
        Ok(([x, y, z], seed, v))
    }

    /// `count` leaky triples between two parties (KRRW18 Fig. 5), checked; returns them with the
    /// bucketing coin, opened only after every leak-carrying message was fixed. Four rounds.
    fn gen_leaky_2pc(&mut self, count: usize) -> Result<([AuthBits; 3], [u8; 32])> {
        let me = self.me();
        let o = 1 - me;
        let l = count;
        let delta = self.pre.delta;
        // The convention that gives lsb(Delta_0 xor Delta_1) = 1: the garbler (party 1) has
        // lsb 1, as point-and-permute needs, the evaluator lsb 0.
        if delta & 1 != me as u128 {
            return Err(MpcError::Protocol("two-party triples need lsb(Delta) = 0 for party 0 and 1 for party 1"));
        }
        let mut all = self.gen_abits(3 * l)?;
        let z = all.slice(2 * l..3 * l);
        let y = all.slice(l..2 * l);
        all.bits.truncate(l);
        all.macs.truncate(l);
        all.keys.truncate(l);
        let x = all;
        let base = self.pre.counter;
        self.pre.counter += l as u64;

        // G_P = H(K_P[x_Q] xor Delta_P) xor H(K_P[x_Q]) xor C_P,  C_P = y_P Delta_P xor K_P[y_Q] xor M_P[y_P].
        // H is the fixed-key-AES hash of GKWY20 (tweakable circular correlation robust in the
        // ideal-permutation model), keyed per direction and batch.
        let hs = |dir: usize| {
            let k = sha3_256_parts(&[b"pqtlsn/krrw-land/hash", &self.sid, &[dir as u8], &base.to_le_bytes()]);
            GarbleHash::new(u128::from_le_bytes(k[..16].try_into().unwrap()))
        };
        let (h_me, h_peer) = (hs(me), hs(o));
        let span = worker_span(l, self.n());
        let mut c_mine = vec![0u128; l];
        let mut h_key = vec![0u128; l];
        let mut msg = vec![0u8; 16 * l];
        let (xr, yr, hm) = (&x, &y, &h_me);
        platform::each(c_mine.chunks_mut(span).zip(h_key.chunks_mut(span)).zip(msg.chunks_mut(16 * span)).enumerate(), |(ci, ((cm, hk), m))| {
            // Four triples (eight blocks) per pass through the cipher's pipeline.
            for (bi, ((cm, hk), m)) in cm.chunks_mut(4).zip(hk.chunks_mut(4)).zip(m.chunks_mut(64)).enumerate() {
                let t0 = ci * span + 4 * bi;
                let w = cm.len();
                let mut ks = [0u128; 8];
                let mut ix = [0u64; 8];
                for j in 0..w {
                    let t = t0 + j;
                    cm[j] = (delta & mask128(yr.bits[t] == 1)) ^ yr.key(t, o) ^ yr.mac(t, o);
                    let k = xr.key(t, o);
                    (ks[2 * j], ks[2 * j + 1]) = (k, k ^ delta);
                    (ix[2 * j], ix[2 * j + 1]) = (t as u64, t as u64);
                }
                let h = hm.hash_n(ks, ix);
                for j in 0..w {
                    hk[j] = h[2 * j];
                    m[16 * j..16 * j + 16].copy_from_slice(&(h[2 * j] ^ h[2 * j + 1] ^ cm[j]).to_le_bytes());
                }
            }
        });
        if self.fault == Fault::LeakyAndG && l > 0 {
            msg[8] ^= 1; // g_0 ^= 1 << 64
        }
        self.net.send(o, msg)?;
        let theirs = bytes_to_u128s(&self.net.recv(o)?)?;
        if theirs.len() != l {
            return Err(MpcError::Malformed("leaky AND message"));
        }
        // E_P = x_P G_Q xor H(M_P[x_P]) xor x_P C_P;  S_P = H(K_P[x_Q]) xor E_P xor (z_P Delta_P xor K_P[z_Q] xor M_P[z_P]).
        let mut s_val = vec![0u128; l];
        let mut low = vec![0u8; l];
        let (zr, hp, theirs, c_mine, h_key) = (&z, &h_peer, &theirs, &c_mine, &h_key);
        platform::each(s_val.chunks_mut(span).zip(low.chunks_mut(span)).enumerate(), |(ci, (sv, lo))| {
            for (bi, (sv, lo)) in sv.chunks_mut(8).zip(lo.chunks_mut(8)).enumerate() {
                let t0 = ci * span + 8 * bi;
                let w = sv.len();
                let mut ms = [0u128; 8];
                let mut ix = [0u64; 8];
                for j in 0..w {
                    (ms[j], ix[j]) = (xr.mac(t0 + j, o), (t0 + j) as u64);
                }
                let h = hp.hash_n(ms, ix);
                for j in 0..w {
                    let t = t0 + j;
                    let xm = mask128(xr.bits[t] == 1);
                    let e = (xm & (theirs[t] ^ c_mine[t])) ^ h[j];
                    sv[j] = h_key[t] ^ e ^ (delta & mask128(zr.bits[t] == 1)) ^ zr.key(t, o) ^ zr.mac(t, o);
                    lo[j] = (sv[j] & 1) as u8;
                }
            }
        });
        if self.fault == Fault::TripleShare {
            low[0] ^= 1;
        }
        self.net.send(o, pack_bits(&low))?;
        let other_low = unpack_bits(&self.net.recv(o)?, l)?;
        let d: Vec<u8> = low.iter().zip(&other_low).map(|(a, b)| a ^ b).collect();
        // F_eq on L_P = S_P xor d Delta_P, together with this party's share of the bucketing coin.
        let mut h = Sponge::new(136, 0x06);
        h.absorb(b"pqtlsn/krrw-land/eq");
        for t in 0..l {
            let mut lv = s_val[t] ^ (delta & mask128(d[t] == 1));
            if self.fault == Fault::TripleCheckValue && t == 0 {
                lv ^= 1;
            }
            h.absorb(&lv.to_le_bytes());
        }
        let mut eq = [0u8; 32];
        h.squeeze(&mut eq);
        zeroize::Zeroize::zeroize(&mut s_val);
        let coin = self.prg.seed();
        let mut data = eq.to_vec();
        data.extend_from_slice(&coin);
        let com = self.commit(b"krrw-land", data)?;
        let opened = self.reveal(com)?;
        if opened[o].len() != 64 {
            return Err(MpcError::Malformed("triple check"));
        }
        if !ct_eq(&opened[o][..32], &eq) {
            return Err(MpcError::Cheat { check: Check::Triple, peer: None });
        }
        let parts: Vec<&[u8]> = [&b"pqtlsn/coin"[..]].into_iter().chain(opened.iter().map(|v| &v[32..])).collect();
        let seed = sha3_256_parts(&parts);
        // [z_1]_1 := [r]_1 xor d: party 1 flips its share, party 0 shifts its key.
        let mut z = z;
        for t in 0..l {
            if me == 1 {
                z.bits[t] ^= d[t];
            } else {
                z.keys[t] ^= delta & mask128(d[t] == 1);
            }
        }
        Ok(([x, y, z], seed))
    }

    /// Produce `count` authenticated AND triples into the pool.
    fn gen_triple_batch(&mut self, count: usize) -> Result<()> {
        let b = bucket_size(count, self.rho);
        let l = count * b;
        let two_party = self.n() == 2;
        let ([x, y, z], seed, com) = if two_party {
            let (t, seed) = self.gen_leaky_2pc(l)?;
            (t, seed, None)
        } else {
            let (t, seed, v) = self.gen_leaky(l)?;
            (t, seed, Some(self.commit(b"triple-check", v.to_le_bytes().to_vec())?))
        };
        // Public random permutation, fixed after every message that could carry a guess.
        let mut perm: Vec<u32> = (0..l as u32).collect();
        let mut prg = Prg::new(&seed, 0x6275_636b_6574_7321); // "buckets!"
        for i in (1..l).rev() {
            let j = prg.below(i as u64 + 1) as usize;
            perm.swap(i, j);
        }
        // d_k = y_0 xor y_k for every non-leading member of every bucket.
        let (n, me) = (self.n(), self.me());
        let w = n - 1;
        let mut dvals = AuthBits::zeros(n, me, count * (b - 1));
        let (perm, yr) = (&perm, &y);
        par_rows(&mut dvals, 0, n, |idx, bit, macs, keys| {
            let (g, k) = (idx / (b - 1), idx % (b - 1) + 1);
            let (lead, other) = (perm[g * b] as usize, perm[g * b + k] as usize);
            *bit = yr.bits[lead] ^ yr.bits[other];
            for s in 0..w {
                macs[s] = yr.macs[lead * w + s] ^ yr.macs[other * w + s];
                keys[s] = yr.keys[lead * w + s] ^ yr.keys[other * w + s];
            }
        });
        // The bucket openings travel with the check commitment; nothing is used before the
        // check value has been opened and found to be zero.
        self.open_send(&dvals)?;
        let d = if let Some(com) = com {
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
            d
        } else {
            self.open_recv(&dvals)?
        };
        // Bucket g: x = x[lead] xor the members' x, y = y[lead], z = z[lead] xor the members' z
        // and, where the opened d_k is set, their x.
        let start = self.pre.triples[0].len();
        for t in &mut self.pre.triples {
            t.bits.resize(start + count, 0);
            t.macs.resize((start + count) * w, 0);
            t.keys.resize((start + count) * w, 0);
        }
        let [tx, ty, tz] = &mut self.pre.triples;
        let (xr, zr, d) = (&x, &z, &d);
        par_rows(ty, start, n, |row, bit, macs, keys| {
            let lead = perm[(row - start) * b] as usize;
            *bit = yr.bits[lead];
            macs.copy_from_slice(&yr.macs[lead * w..(lead + 1) * w]);
            keys.copy_from_slice(&yr.keys[lead * w..(lead + 1) * w]);
        });
        par_rows(tx, start, n, |row, bit, macs, keys| {
            let g = row - start;
            for k in 0..b {
                let m = perm[g * b + k] as usize;
                *bit ^= xr.bits[m];
                for s in 0..w {
                    macs[s] ^= xr.macs[m * w + s];
                    keys[s] ^= xr.keys[m * w + s];
                }
            }
        });
        par_rows(tz, start, n, |row, bit, macs, keys| {
            let g = row - start;
            for k in 0..b {
                let m = perm[g * b + k] as usize;
                *bit ^= zr.bits[m];
                for s in 0..w {
                    macs[s] ^= zr.macs[m * w + s];
                    keys[s] ^= zr.keys[m * w + s];
                }
                if k > 0 && d[g * (b - 1) + k - 1] == 1 {
                    *bit ^= xr.bits[m];
                    for s in 0..w {
                        macs[s] ^= xr.macs[m * w + s];
                        keys[s] ^= xr.keys[m * w + s];
                    }
                }
            }
        });
        self.pre.made_triples += count as u64;
        Ok(())
    }

    /// COTs per peer that [`Self::ensure_triples`]`(count, batch)` would consume.
    #[must_use]
    pub fn cots_for_triples(&self, count: usize, batch: usize) -> usize {
        let batch = batch.max(64);
        let (mut have, mut need) = (self.pre.triples[0].len(), 0);
        while have < count {
            let b = (count - have).clamp(64, batch);
            need += self.cots_for_abits(3 * b * bucket_size(b, self.rho));
            have += b;
        }
        need
    }

    /// All preprocessing of a session. With two parties the Ferret iterations for every triple
    /// batch and for the pool of authenticated bits run first, pipelined in `2c + 1` rounds (the
    /// unused COTs cost 33 bytes each per peer). With more parties the pools would grow with the
    /// number of peers, so iterations run as each batch needs them.
    pub fn preprocess(&mut self, triples: usize, abits: usize, batch: usize) -> Result<()> {
        if self.n() == 2 {
            let need = self.cots_for_triples(triples, batch) + self.cots_for_pool(abits);
            self.refill_cots(need)?;
        }
        self.ensure_triples(triples, batch)?;
        self.ensure_abits(abits)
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

    /// The thresholds of WRK17a Table 4 (rho = 40): 320 triples for B = 5, 3.1K for 4, 280K for 3.
    #[test]
    fn bucket_sizes() {
        assert_eq!(bucket_size(319, RHO), 6);
        assert_eq!(bucket_size(320, RHO), 5);
        assert_eq!(bucket_size(3_043, RHO), 5);
        assert_eq!(bucket_size(3_044, RHO), 4);
        assert_eq!(bucket_size(276_324, RHO), 4);
        assert_eq!(bucket_size(276_325, RHO), 3);
        assert_eq!(bucket_size(1 << 16, RHO), 4);
        assert_eq!(bucket_size(1 << 20, RHO), 3);
        assert!(bucket_size(64, RHO) >= 7);
        // rho = 64 at the session's batch sizes (`--nocapture` prints the table).
        for n in [320usize, 3_044, 1 << 16, 1 << 18, 1 << 19, 1 << 20] {
            println!("batch {n:>8}: B = {} at rho 40, {} at rho 64", bucket_size(n, 40), bucket_size(n, 64));
            assert!(bucket_size(n, 64) >= bucket_size(n, 40));
        }
        assert_eq!(bucket_size(1 << 20, 64), 4);
    }

    #[test]
    fn triples_are_authenticated_and_multiplicative() {
        for n in [2usize, 3, 4] {
            let (mut parties, stats) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let before = stats.snapshot();
            all_ok(run_all(&mut parties, |p| p.ensure_triples(300, 1 << 16))).unwrap();
            let traffic = stats.snapshot().since(&before);
            // Five rounds with two parties (their authenticated bits come straight from the
            // Ferret pool), eight with more (three for the fix and its check).
            assert_eq!(traffic.rounds, if n == 2 { 5 } else { 8 }, "n = {n}");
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
            assert!(vals[2].contains(&1));
        }
    }

    #[test]
    fn a_wrong_product_share_or_check_value_aborts_everyone() {
        for (n, fault) in [(3, Fault::TripleShare), (3, Fault::TripleCheckValue), (2, Fault::TripleShare), (2, Fault::TripleCheckValue)] {
            let (mut parties, _) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            parties[1].fault = fault;
            let r = run_all(&mut parties, |p| p.ensure_triples(64, 1 << 16));
            // The check is over opened values every party holds alike, so every party, the
            // deviating one included, reaches the same verdict in the same round, and which of
            // them reports it first is scheduling. The first to abort names the check (it saw no
            // abort before its own); every other party, honest or not, fails with the check or
            // with `PeerAborted` (it was still waiting for a message when the abort came), and
            // nobody holds a triple. That some honest party names it is not a guarantee: a
            // deviating party may abort whenever it likes.
            let cheat = MpcError::Cheat { check: Check::Triple, peer: None };
            assert!(r.iter().any(|x| x.as_ref().err() == Some(&cheat)), "n = {n}, {fault:?}: {r:?}");
            for x in &r {
                assert!(matches!(x, Err(e) if *e == cheat || *e == MpcError::PeerAborted), "n = {n}, {fault:?}: {r:?}");
            }
            assert!(parties.iter().all(|p| p.pre.triples[0].is_empty()));
        }
    }

    /// KRRW18's leaky AND leaks by design: a corrupted `G` is the query of `F_Land` on the peer's
    /// `x`. It aborts when the guess is wrong (`x = 1` selects the corrupted block) and passes
    /// unnoticed otherwise; the triples that pass are still correct, and bucketing hides the bit.
    #[test]
    fn a_corrupted_leaky_and_block_aborts_exactly_on_a_wrong_guess() {
        let (mut aborted, mut passed) = (0, 0);
        for _ in 0..12 {
            let (mut parties, _) = local_parties(2);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            parties[1].fault = Fault::LeakyAndG;
            match all_ok(run_all(&mut parties, |p| p.ensure_triples(64, 1 << 16))) {
                Err(e) => {
                    assert_eq!(e, MpcError::Cheat { check: Check::Triple, peer: None });
                    aborted += 1;
                }
                Ok(_) => {
                    let deltas: Vec<u128> = parties.iter().map(|p| p.pre.delta).collect();
                    let v: Vec<Vec<u8>> =
                        (0..3).map(|c| check_shares(&parties.iter().map(|p| p.pre.triples[c].clone()).collect::<Vec<_>>(), &deltas)).collect();
                    assert!((0..64).all(|t| v[0][t] & v[1][t] == v[2][t]));
                    passed += 1;
                }
            }
        }
        assert!(aborted > 0 && passed > 0, "aborted {aborted}, passed {passed}");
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
