//! Authenticated bits: XOR shares of bits carrying pairwise information-theoretic MACs.
//!
//! Every party `i` holds a global key `Delta_i`. A secret bit `x = XOR_i x^i` is held as shares
//! `x^i`, and for every ordered pair `(i, j)` party `i` holds a MAC `M_j[x^i]` and party `j` the
//! key `K_j[x^i]` with
//!
//! ```text
//! M_j[x^i] = K_j[x^i] xor x^i * Delta_j        over GF(2^128)
//! ```
//!
//! Shares are linear: XOR of shares (bits, MACs and keys alike) is a share of the XOR. To lie about
//! `x^i` towards `j`, party `i` must produce `M xor Delta_j`, i.e. guess `Delta_j`.
//!
//! Random authenticated bits come from correlated OT between every ordered pair:
//!
//! * **Setup** ([`Party::setup_ot`]): 128 ML-KEM-1024 base OTs per ordered pair
//!   ([`pqtlsn_crypto::ot::base`]), one IKNP extension of [`ferret::SETUP`]`.base()` COTs with
//!   SoftSpokenOT's consistency check ([`pqtlsn_crypto::ot::ext`], the only use of IKNP left),
//!   and one Ferret setup iteration.
//! * **Bulk** ([`Party::refill_cots`]): Ferret main iterations ([`pqtlsn_crypto::ot::ferret`],
//!   malicious, regular-noise primal LPN), about 0.13 bytes per COT instead of IKNP's 16.
//!
//! A Ferret COT gives each party *random* bits, a different vector towards each peer. With two
//! parties that is already a random authenticated bit. With more, a party keeps the bits it
//! received towards its first peer, sends every other peer the difference (one bit per bit and
//! peer, the "Fix" of Ferret Sec. 6.1 and CWYY23 Sec. 2.4), and proves it used the same bits
//! everywhere with the combination `x~` broadcast to all peers and the matching MAC
//! combination sent to each ([`pqtlsn_crypto::ot::ext::combine_bits`]): a party that fixed
//! different bits towards two peers can match both only by guessing one peer's `Delta`.

use crate::error::{cheat, Check, MpcError, Result};
use crate::party::{Fault, Party};
use pqtlsn_crypto::ct::{ct_eq, mask128};
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::ot::base::{sender_respond, BaseOtReceiver};
use pqtlsn_crypto::ot::ext::{self, CotReceiver, CotSender, CHECK_BITS, KAPPA};
#[cfg(any(test, feature = "fault-injection"))]
use pqtlsn_crypto::ot::ferret::SenderFault;
use pqtlsn_crypto::ot::ferret::{self, FerretReceiver, FerretSender};
use pqtlsn_crypto::parallel_hash::digest_u128s;
use pqtlsn_crypto::rng::Prg;

/// One party's shares of a vector of authenticated bits.
#[derive(Clone)]
pub struct AuthBits {
    w: usize,
    me: usize,
    /// This party's share bits, one per byte (0 or 1).
    pub bits: Vec<u8>,
    /// `macs[i * (n - 1) + slot(p)]`: this party's MAC on its bit `i` under party `p`'s key.
    pub macs: Vec<u128>,
    /// `keys[i * (n - 1) + slot(p)]`: this party's key for party `p`'s bit `i`.
    pub keys: Vec<u128>,
}

/// Customization of the digest of an opening's MACs ([`Party::open`]).
pub(crate) const OPEN_DIGEST: &[u8] = b"pqtlsn/open/mac/v2";

/// Shares, MACs and keys authenticate this party's session bits (and the pools of them: the
/// preprocessed mask pool, the triples, a garbling's masks): wiped wherever they are dropped.
impl Drop for AuthBits {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bits);
        zeroize::Zeroize::zeroize(&mut self.macs);
        zeroize::Zeroize::zeroize(&mut self.keys);
    }
}

impl AuthBits {
    #[must_use]
    pub fn new(n: usize, me: usize) -> Self {
        Self { w: n - 1, me, bits: Vec::new(), macs: Vec::new(), keys: Vec::new() }
    }

    /// `len` shares of the public constant zero.
    #[must_use]
    pub fn zeros(n: usize, me: usize, len: usize) -> Self {
        Self { w: n - 1, me, bits: vec![0; len], macs: vec![0; len * (n - 1)], keys: vec![0; len * (n - 1)] }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bits.len()
    }

    /// The party holding these shares.
    #[must_use]
    pub fn me(&self) -> usize {
        self.me
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bits.is_empty()
    }

    #[inline(always)]
    #[must_use]
    pub fn slot(&self, p: usize) -> usize {
        debug_assert!(p != self.me);
        if p < self.me {
            p
        } else {
            p - 1
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn mac(&self, i: usize, p: usize) -> u128 {
        self.macs[i * self.w + self.slot(p)]
    }

    #[inline(always)]
    #[must_use]
    pub fn key(&self, i: usize, p: usize) -> u128 {
        self.keys[i * self.w + self.slot(p)]
    }

    /// Append row `i` of `src`.
    pub fn push_row(&mut self, src: &Self, i: usize) {
        self.bits.push(src.bits[i]);
        self.macs.extend_from_slice(&src.macs[i * self.w..(i + 1) * self.w]);
        self.keys.extend_from_slice(&src.keys[i * self.w..(i + 1) * self.w]);
    }

    /// Append a share of the public constant zero.
    pub fn push_zero(&mut self) {
        self.bits.push(0);
        self.macs.resize(self.macs.len() + self.w, 0);
        self.keys.resize(self.keys.len() + self.w, 0);
    }

    /// `self[i] ^= src[j]`.
    #[inline]
    pub fn xor_row(&mut self, i: usize, src: &Self, j: usize) {
        self.bits[i] ^= src.bits[j];
        for s in 0..self.w {
            self.macs[i * self.w + s] ^= src.macs[j * self.w + s];
            self.keys[i * self.w + s] ^= src.keys[j * self.w + s];
        }
    }

    /// `self[dst] = self[a] ^ self[b]`.
    #[inline]
    pub fn set_xor(&mut self, dst: usize, a: usize, b: usize) {
        self.bits[dst] = self.bits[a] ^ self.bits[b];
        for s in 0..self.w {
            self.macs[dst * self.w + s] = self.macs[a * self.w + s] ^ self.macs[b * self.w + s];
            self.keys[dst * self.w + s] = self.keys[a * self.w + s] ^ self.keys[b * self.w + s];
        }
    }

    /// `self[dst] = self[src]`.
    #[inline]
    pub fn set_copy(&mut self, dst: usize, src: usize) {
        self.bits[dst] = self.bits[src];
        for s in 0..self.w {
            self.macs[dst * self.w + s] = self.macs[src * self.w + s];
            self.keys[dst * self.w + s] = self.keys[src * self.w + s];
        }
    }

    /// `self[dst] = src[j]`.
    #[inline]
    pub fn set_row(&mut self, dst: usize, src: &Self, j: usize) {
        self.bits[dst] = src.bits[j];
        self.macs[dst * self.w..(dst + 1) * self.w].copy_from_slice(&src.macs[j * self.w..(j + 1) * self.w]);
        self.keys[dst * self.w..(dst + 1) * self.w].copy_from_slice(&src.keys[j * self.w..(j + 1) * self.w]);
    }

    /// XOR the public constant `c` into shared bit `i`: party 0 flips its share, every other
    /// party offsets its key for party 0's share by its `delta`.
    #[inline]
    pub fn add_const(&mut self, i: usize, c: bool, delta: u128) {
        if self.me == 0 {
            self.bits[i] ^= u8::from(c);
        } else {
            let s = self.slot(0);
            self.keys[i * self.w + s] ^= delta & mask128(c);
        }
    }

    /// Remove and return the last `count` rows. The shorter part is the one copied: when most of
    /// the rows go (the proof's rows from a pool made for it), the buffers move out with them, and
    /// the pool is left with a copy of what stays rather than its whole capacity.
    pub fn take(&mut self, count: usize) -> Self {
        assert!(count <= self.len(), "authenticated-bit pool exhausted");
        let (at, w) = (self.len() - count, self.w);
        if at >= count {
            return Self { w, me: self.me, bits: self.bits.split_off(at), macs: self.macs.split_off(at * w), keys: self.keys.split_off(at * w) };
        }
        let mut out = Self {
            w,
            me: self.me,
            bits: core::mem::take(&mut self.bits),
            macs: core::mem::take(&mut self.macs),
            keys: core::mem::take(&mut self.keys),
        };
        self.bits = out.bits[..at].to_vec();
        self.macs = out.macs[..at * w].to_vec();
        self.keys = out.keys[..at * w].to_vec();
        out.bits.drain(..at);
        out.macs.drain(..at * w);
        out.keys.drain(..at * w);
        out
    }

    /// Room for `more` rows past the current ones, in one allocation (appends that grow a vector
    /// by doubling hold the old and the new buffer at once, and free the old one unwiped).
    pub fn reserve(&mut self, more: usize) {
        self.bits.reserve(more);
        self.macs.reserve(more * self.w);
        self.keys.reserve(more * self.w);
    }

    pub fn append(&mut self, mut other: Self) {
        self.bits.append(&mut other.bits);
        self.macs.append(&mut other.macs);
        self.keys.append(&mut other.keys);
    }

    /// Rows `range` as a new vector.
    #[must_use]
    pub fn slice(&self, range: core::ops::Range<usize>) -> Self {
        Self {
            w: self.w,
            me: self.me,
            bits: self.bits[range.clone()].to_vec(),
            macs: self.macs[range.start * self.w..range.end * self.w].to_vec(),
            keys: self.keys[range.start * self.w..range.end * self.w].to_vec(),
        }
    }
}

/// A party's preprocessing state: its global key, its silent-OT endpoints and unused COTs, and
/// its pools of unused authenticated bits and AND triples.
pub struct Pre {
    /// This party's global MAC key; its least significant bit is 1 unless an engine asks
    /// otherwise before [`Party::setup_ot`] (see [`Pre::set_delta_lsb`]).
    pub delta: u128,
    /// Towards peer `p`: this party holds `Delta` and the keys of `p`'s bits.
    cot_send: Vec<Option<FerretSender>>,
    /// Towards peer `p`: this party holds random bits and their MACs under `Delta_p`.
    cot_recv: Vec<Option<FerretReceiver>>,
    /// Unused Ferret outputs, per peer: keys of `p`'s bits ...
    cot_keys: Vec<Vec<u128>>,
    /// ... and this party's bits and MACs towards `p`.
    cot_bits: Vec<Vec<u8>>,
    cot_macs: Vec<Vec<u128>>,
    /// Unused random authenticated bits.
    pub pool: AuthBits,
    /// Unused authenticated AND triples `(x, y, z = x & y)`.
    pub triples: [AuthBits; 3],
    /// Tweak counter, advanced identically by all parties.
    pub counter: u64,
    /// Totals produced so far.
    pub made_abits: u64,
    pub made_triples: u64,
    /// Ferret main iterations run so far (per ordered pair).
    pub ferret_iterations: u64,
    /// Seeds shared with each peer for zero sharings (`F_Zero`): the PRG streams of a pair cancel
    /// in the XOR over all parties.
    pub(crate) zero_seeds: Vec<[u8; 32]>,
    /// AND gates evaluated in garbled stages so far.
    pub evaluated_ands: u64,
}

impl Pre {
    #[must_use]
    pub fn new(n: usize, me: usize, prg: &mut Prg) -> Self {
        Self {
            delta: prg.next_u128() | 1,
            cot_send: (0..n).map(|_| None).collect(),
            cot_recv: (0..n).map(|_| None).collect(),
            cot_keys: vec![Vec::new(); n],
            cot_bits: vec![Vec::new(); n],
            cot_macs: vec![Vec::new(); n],
            pool: AuthBits::new(n, me),
            triples: [AuthBits::new(n, me), AuthBits::new(n, me), AuthBits::new(n, me)],
            counter: 0,
            made_abits: 0,
            made_triples: 0,
            ferret_iterations: 0,
            zero_seeds: vec![[0; 32]; n],
            evaluated_ands: 0,
        }
    }

    /// Fix the least significant bit of `Delta` (point-and-permute and the KRRW18 leaky AND
    /// need `lsb(Delta_garbler) = 1`, `lsb(Delta_evaluator) = 0`). Only before `setup_ot`.
    pub fn set_delta_lsb(&mut self, lsb: bool) {
        assert!(self.cot_send.iter().all(Option::is_none), "Delta is fixed once the OTs are set up");
        self.delta = (self.delta & !1) | u128::from(lsb);
    }

    /// COTs available towards every peer without another Ferret iteration.
    fn cots_ready(&self, peers: &[usize]) -> usize {
        peers.iter().map(|&p| self.cot_bits[p].len().min(self.cot_keys[p].len())).min().unwrap_or(0)
    }
}

impl Drop for Pre {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.delta);
        zeroize::Zeroize::zeroize(&mut self.zero_seeds);
        for v in &mut self.cot_keys {
            zeroize::Zeroize::zeroize(v);
        }
        for v in &mut self.cot_macs {
            zeroize::Zeroize::zeroize(v);
        }
        for v in &mut self.cot_bits {
            zeroize::Zeroize::zeroize(v);
        }
    }
}

pub(crate) fn pack_bits(bits: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        out[i / 8] |= (b & 1) << (i % 8);
    }
    out
}

pub(crate) fn unpack_bits(bytes: &[u8], count: usize) -> Result<Vec<u8>> {
    if bytes.len() != count.div_ceil(8) {
        return Err(MpcError::Malformed("bit vector length"));
    }
    Ok((0..count).map(|i| (bytes[i / 8] >> (i % 8)) & 1).collect())
}

pub(crate) fn u128s_to_bytes(v: &[u128]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 16);
    for x in v {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

pub(crate) fn bytes_to_u128s(b: &[u8]) -> Result<Vec<u128>> {
    if !b.len().is_multiple_of(16) {
        return Err(MpcError::Malformed("block vector length"));
    }
    Ok(b.chunks_exact(16).map(|c| u128::from_le_bytes(c.try_into().unwrap())).collect())
}

fn pair_sid(sid: &[u8; 32], sender: usize, receiver: usize) -> Vec<u8> {
    let mut v = sid.to_vec();
    v.extend_from_slice(&[sender as u8, receiver as u8]);
    v
}

/// Session identifier of the Ferret instance in which `sender` holds `Delta`.
fn ferret_sid(sid: &[u8; 32], sender: usize, receiver: usize) -> [u8; 32] {
    sha3_256_parts(&[b"pqtlsn/ferret/pair", &pair_sid(sid, sender, receiver)])
}

/// Worker threads per Ferret instance: the machine's cores shared among the parties of this
/// process (each party runs one instance at a time).
fn ferret_threads(n: usize) -> usize {
    (pqtlsn_crypto::platform::parallelism() / n).max(1)
}

/// Bits (one per byte) of a byte-packed vector.
fn unpack_all(bytes: &[u8]) -> Vec<u8> {
    (0..8 * bytes.len()).map(|i| (bytes[i / 8] >> (i % 8)) & 1).collect()
}

impl Party {
    /// Base OTs, the IKNP bootstrap and the Ferret setup iteration for every ordered pair. Six
    /// rounds: two of base OT, then (IKNP matrix) (check challenge + Ferret trees) (check answer +
    /// Ferret challenge) (Ferret answer).
    pub fn setup_ot(&mut self) -> Result<()> {
        let (me, delta) = (self.me(), self.pre.delta);
        let peers: Vec<usize> = self.net.peers().collect();
        // ---- Zero-sharing seeds: the lower index of each pair picks it (one 32-byte message in
        // the first flight, confidential under the sealed links).
        for &p in peers.iter().filter(|p| **p > me) {
            let seed = self.prg.seed();
            self.pre.zero_seeds[p] = seed;
            self.net.send(p, seed.to_vec())?;
        }
        // ---- Base OTs: as the future COT sender (key holder) this party is the base-OT receiver.
        let mut states = Vec::new();
        for &p in &peers {
            let (st, msg) = BaseOtReceiver::start(&CotSender::base_choices(delta), &pair_sid(&self.sid, me, p), &mut self.prg);
            self.net.send(p, msg)?;
            states.push(st);
        }
        let mut iknp_recv: Vec<Option<CotReceiver>> = (0..self.n()).map(|_| None).collect();
        for &p in peers.iter().filter(|p| **p < me) {
            let seed = self.net.recv(p)?;
            self.pre.zero_seeds[p] = seed.try_into().map_err(|_| MpcError::Malformed("zero-sharing seed"))?;
        }
        for &p in &peers {
            let msg = self.net.recv(p)?;
            let (pairs, reply) =
                sender_respond(&msg, KAPPA, &pair_sid(&self.sid, p, me), &mut self.prg).map_err(|_| MpcError::Malformed("base OT"))?;
            iknp_recv[p] = Some(CotReceiver::new(&pairs));
            self.net.send(p, reply)?;
        }
        let mut iknp_send: Vec<Option<CotSender>> = (0..self.n()).map(|_| None).collect();
        for (&p, st) in peers.iter().zip(states) {
            let reply = self.net.recv(p)?;
            let seeds = st.finish(&reply).map_err(|_| MpcError::Malformed("base OT"))?;
            iknp_send[p] = Some(CotSender::new(delta, &seeds));
        }

        // ---- IKNP: SETUP.base() random COTs plus the 128 the check sacrifices.
        let m = ferret::SETUP.base();
        let keep = ferret::MAIN.base();
        let mut iknp_bits: Vec<Vec<u8>> = vec![Vec::new(); self.n()];
        let mut iknp_macs: Vec<Vec<u128>> = vec![Vec::new(); self.n()];
        for (k, &p) in peers.iter().enumerate() {
            let bits = self.prg.bytes((m + CHECK_BITS) / 8);
            let (mut u, t) = iknp_recv[p].as_mut().expect("set above").extend(&bits);
            if self.fault == Fault::CotMatrix && k == 0 {
                // Row 0 gets a different choice bit in a random half of the columns.
                let flips = self.prg.bytes(KAPPA);
                for (j, f) in flips.iter().enumerate() {
                    u[j * bits.len()] ^= f & 1;
                }
            }
            self.net.send(p, u)?;
            iknp_bits[p] = bits;
            iknp_macs[p] = t;
        }
        // As IKNP sender: keys, a challenge chosen after the matrix, and the Ferret trees on the
        // (not yet checked) keys; the receiver's check below covers them before any use.
        let mut iknp_keys: Vec<Vec<u128>> = vec![Vec::new(); self.n()];
        let mut chi_seeds: Vec<[u8; 32]> = vec![[0; 32]; self.n()];
        for &p in &peers {
            let u = self.net.recv(p)?;
            let keys =
                iknp_send[p].as_mut().expect("set above").extend((m + CHECK_BITS) / 8, &u).map_err(|_| MpcError::Malformed("OT extension matrix"))?;
            chi_seeds[p] = self.prg.seed();
            let mut sender = FerretSender::new(delta, ferret_sid(&self.sid, me, p), keys[..m].to_vec());
            sender.threads = ferret_threads(self.n());
            #[cfg(any(test, feature = "fault-injection"))]
            if self.fault == Fault::SilentOtTree {
                sender.inject_fault(SenderFault::BothLevelMessages { level: 0 });
            }
            let mut msg = chi_seeds[p].to_vec();
            msg.extend_from_slice(&sender.round1(&ferret::SETUP, keep, &mut self.prg));
            self.net.send(p, msg)?;
            iknp_keys[p] = keys;
            self.pre.cot_send[p] = Some(sender);
        }
        // As IKNP receiver: the SoftSpokenOT check answer and the Ferret challenge.
        for &p in &peers {
            let msg = self.net.recv(p)?;
            if msg.len() != 32 + ferret::SETUP.msg1_len() {
                return Err(MpcError::Malformed("OT setup"));
            }
            let (x, digest) = ext::consistency_proof(&msg[..32].try_into().unwrap(), &iknp_bits[p], &iknp_macs[p]);
            let bits = unpack_all(&iknp_bits[p])[..m].to_vec();
            let mut receiver = FerretReceiver::new(ferret_sid(&self.sid, p, me), bits, iknp_macs[p][..m].to_vec());
            receiver.threads = ferret_threads(self.n());
            let challenge = receiver.round2(&ferret::SETUP, keep, &msg[32..], &mut self.prg).map_err(|_| MpcError::Malformed("Ferret trees"))?;
            let mut out = x.to_le_bytes().to_vec();
            out.extend_from_slice(&digest);
            out.extend_from_slice(&challenge);
            self.net.send(p, out)?;
            self.pre.cot_recv[p] = Some(receiver);
        }
        // As sender: verify the extension, answer the Ferret challenge.
        for &p in &peers {
            let msg = self.net.recv(p)?;
            if msg.len() < 48 {
                return Err(MpcError::Malformed("OT setup"));
            }
            let x = u128::from_le_bytes(msg[..16].try_into().unwrap());
            if ext::verify_consistency(&chi_seeds[p], delta, &iknp_keys[p], x, &msg[16..48].try_into().unwrap()).is_err() {
                return cheat(Check::OtConsistency, p);
            }
            let sender = self.pre.cot_send[p].as_mut().expect("set above");
            let (answer, keys) = sender.round3(&msg[48..]).map_err(|_| MpcError::Malformed("Ferret challenge"))?;
            self.pre.cot_keys[p] = keys;
            self.net.send(p, answer)?;
        }
        // As receiver: verify the Ferret answer.
        for &p in &peers {
            let msg = self.net.recv(p)?;
            let receiver = self.pre.cot_recv[p].as_mut().expect("set above");
            let Ok((bits, macs)) = receiver.finish(&msg) else {
                return cheat(Check::OtConsistency, p);
            };
            self.pre.cot_bits[p] = bits;
            self.pre.cot_macs[p] = macs;
        }
        zeroize::Zeroize::zeroize(&mut iknp_macs);
        zeroize::Zeroize::zeroize(&mut iknp_keys);
        Ok(())
    }

    /// Run Ferret main iterations with every peer, in both directions at once, until at least
    /// `need` unused COTs are available towards each. The iterations are pipelined: a sender's
    /// answer to iteration `i` travels with its trees for `i + 1` (its new base is known as soon
    /// as it answers), and a receiver verifies `i` before it expands `i + 1`. `c` iterations take
    /// `2c + 1` rounds.
    pub fn refill_cots(&mut self, need: usize) -> Result<()> {
        let peers: Vec<usize> = self.net.peers().collect();
        let ready = self.pre.cots_ready(&peers);
        if ready >= need {
            return Ok(());
        }
        let (p_main, keep) = (ferret::MAIN, ferret::MAIN.base());
        let iterations = (need - ready).div_ceil(p_main.output());
        // The public code stays in memory for this run of iterations and is freed after it.
        let _code = ferret::main_code(ferret_threads(self.n()));
        // As sender: the first trees.
        for &p in &peers {
            let sender = self.pre.cot_send[p].as_mut().ok_or(MpcError::Protocol("setup_ot first"))?;
            #[cfg(any(test, feature = "fault-injection"))]
            if self.fault == Fault::SilentOtTree {
                sender.inject_fault(SenderFault::BothLevelMessages { level: 3 });
            }
            let msg = sender.round1(&p_main, keep, &mut self.prg);
            self.net.send(p, msg)?;
        }
        for i in 0..iterations {
            // As receiver: verify the previous answer (if any), expand, challenge.
            for &p in &peers {
                let msg = self.net.recv(p)?;
                let (answer, trees) = if i == 0 { (&msg[..0], &msg[..]) } else { msg.split_at(32.min(msg.len())) };
                if i > 0 {
                    self.finish_iteration(p, answer)?;
                }
                let receiver = self.pre.cot_recv[p].as_mut().ok_or(MpcError::Protocol("setup_ot first"))?;
                let challenge = receiver.round2(&p_main, keep, trees, &mut self.prg).map_err(|_| MpcError::Malformed("Ferret trees"))?;
                self.net.send(p, challenge)?;
            }
            // As sender: answer, and send the next trees with it.
            for &p in &peers {
                let msg = self.net.recv(p)?;
                let sender = self.pre.cot_send[p].as_mut().expect("checked above");
                let (mut out, mut keys) = sender.round3(&msg).map_err(|_| MpcError::Malformed("Ferret challenge"))?;
                keys.append(&mut self.pre.cot_keys[p]);
                self.pre.cot_keys[p] = keys;
                if i + 1 < iterations {
                    out.extend_from_slice(&sender.round1(&p_main, keep, &mut self.prg));
                }
                self.net.send(p, out)?;
            }
            self.pre.ferret_iterations += 1;
        }
        for &p in &peers {
            let msg = self.net.recv(p)?;
            self.finish_iteration(p, &msg)?;
        }
        Ok(())
    }

    /// Verify the sender's answer for the receiver towards `p` and pool the fresh COTs.
    fn finish_iteration(&mut self, p: usize, answer: &[u8]) -> Result<()> {
        let receiver = self.pre.cot_recv[p].as_mut().expect("set up");
        let Ok((mut bits, mut macs)) = receiver.finish(answer) else {
            return cheat(Check::OtConsistency, p);
        };
        bits.append(&mut self.pre.cot_bits[p]);
        macs.append(&mut self.pre.cot_macs[p]);
        self.pre.cot_bits[p] = bits;
        self.pre.cot_macs[p] = macs;
        Ok(())
    }

    /// `count` fresh random authenticated bits (rounded up to a multiple of 8). With two parties
    /// no communication beyond the Ferret iterations; with more, three rounds for the fix and
    /// the consistency check.
    pub fn gen_abits(&mut self, count: usize) -> Result<AuthBits> {
        let (me, n) = (self.me(), self.n());
        let m = count.div_ceil(8) * 8;
        let peers: Vec<usize> = self.net.peers().collect();
        let total = if n == 2 { m } else { m + CHECK_BITS };
        self.refill_cots(total)?;
        // Take from the end and give the pool's memory back: with several peers the pools are
        // the largest preprocessing buffers.
        let take = |v: &mut Vec<u8>| {
            let t = v.split_off(v.len() - total);
            v.shrink_to_fit();
            t
        };
        let take_u = |v: &mut Vec<u128>| {
            let t = v.split_off(v.len() - total);
            v.shrink_to_fit();
            t
        };
        let mut macs: Vec<Vec<u128>> = vec![Vec::new(); n];
        let mut keys: Vec<Vec<u128>> = vec![Vec::new(); n];
        let mut raw: Vec<Vec<u8>> = vec![Vec::new(); n];
        for &p in &peers {
            raw[p] = take(&mut self.pre.cot_bits[p]);
            macs[p] = take_u(&mut self.pre.cot_macs[p]);
            keys[p] = take_u(&mut self.pre.cot_keys[p]);
        }
        if n == 2 {
            // One peer: its pools already are the rows (one MAC and one key per bit), moved
            // rather than copied into fresh vectors (and the copies wiped), which with a
            // triple batch's millions of bits was a quarter of a gigabyte of writes.
            let p = peers[0];
            let (mut bits, mut macs, mut keys) = (std::mem::take(&mut raw[p]), std::mem::take(&mut macs[p]), std::mem::take(&mut keys[p]));
            bits.truncate(m);
            macs.truncate(m);
            keys.truncate(m);
            self.pre.made_abits += m as u64;
            return Ok(AuthBits { w: 1, me, bits, macs, keys });
        }
        let bits: Vec<u8> = raw[peers[0]].clone();
        if n > 2 {
            // Fix: tell every peer how this party's bits differ from the ones it holds MACs on.
            for (k, &p) in peers.iter().enumerate() {
                let mut d: Vec<u8> = bits.iter().zip(&raw[p]).map(|(a, b)| a ^ b).collect();
                if self.fault == Fault::AbitFix && k == 1 {
                    d[0] ^= 1;
                }
                self.net.send(p, pack_bits(&d))?;
            }
            let coin = self.coin_commit()?;
            for &p in &peers {
                let d = unpack_bits(&self.net.recv(p)?, total)?;
                for (key, di) in keys[p].iter_mut().zip(&d) {
                    *key ^= self.pre.delta & mask128(*di == 1);
                }
            }
            let seed = self.coin_open(coin)?;
            let chi = ext::check_coefficients(&seed, m);
            let packed = pack_bits(&bits);
            let x_tilde = ext::combine_bits(&packed, &chi);
            self.net.broadcast(&x_tilde.to_le_bytes())?;
            for &p in &peers {
                self.net.send(p, ext::combine_macs(&macs[p], &chi).to_le_bytes().to_vec())?;
            }
            let xs = self.net.recv_broadcasts()?;
            for &p in &peers {
                let t = self.net.recv(p)?;
                let (Ok(x), Ok(t)) = (<[u8; 16]>::try_from(xs[p].as_slice()), <[u8; 16]>::try_from(t.as_slice())) else {
                    return Err(MpcError::Malformed("OT check"));
                };
                if ext::verify_combination(self.pre.delta, &keys[p], &chi, u128::from_le_bytes(x), u128::from_le_bytes(t)).is_err() {
                    return cheat(Check::OtConsistency, p);
                }
            }
        }
        let mut out = AuthBits::zeros(n, me, m);
        out.bits.copy_from_slice(&bits[..m]);
        for &p in &peers {
            let s = out.slot(p);
            for i in 0..m {
                out.macs[i * (n - 1) + s] = macs[p][i];
                out.keys[i * (n - 1) + s] = keys[p][i];
            }
        }
        zeroize::Zeroize::zeroize(&mut macs);
        zeroize::Zeroize::zeroize(&mut keys);
        self.pre.made_abits += m as u64;
        Ok(out)
    }

    /// COTs per peer that [`Self::gen_abits`]`(count)` consumes.
    #[must_use]
    pub fn cots_for_abits(&self, count: usize) -> usize {
        count.div_ceil(8) * 8 + if self.n() == 2 { 0 } else { CHECK_BITS }
    }

    /// COTs per peer that [`Self::ensure_abits`]`(count)` would consume.
    #[must_use]
    pub fn cots_for_pool(&self, count: usize) -> usize {
        const BATCH: usize = 1 << 20;
        let (mut have, mut need) = (self.pre.pool.len(), 0);
        while have < count {
            let m = (count - have).min(BATCH);
            need += self.cots_for_abits(m);
            have += m.div_ceil(8) * 8;
        }
        need
    }

    /// Top the pool of random authenticated bits up to at least `count`.
    pub fn ensure_abits(&mut self, count: usize) -> Result<()> {
        const BATCH: usize = 1 << 20;
        // Each batch rounds up to eight rows.
        let more = count.saturating_sub(self.pre.pool.len());
        self.pre.pool.reserve(more + 8 * more.div_ceil(BATCH));
        while self.pre.pool.len() < count {
            let need = (count - self.pre.pool.len()).min(BATCH);
            let fresh = self.gen_abits(need)?;
            self.pre.pool.append(fresh);
        }
        Ok(())
    }

    /// Send this party's shares of `vals` to every peer with a digest of the MACs
    /// ([`digest_u128s`] under [`OPEN_DIGEST`]: ParallelHash256, leaves on every core).
    pub(crate) fn open_send(&mut self, vals: &AuthBits) -> Result<()> {
        let mut packed = pack_bits(&vals.bits);
        if self.fault == Fault::OpenShare && !packed.is_empty() {
            packed[0] ^= 1;
        }
        for p in self.net.peers().collect::<Vec<_>>() {
            let d = digest_u128s(OPEN_DIGEST, vals.len(), |i| vals.mac(i, p));
            let mut msg = packed.clone();
            msg.extend_from_slice(&d);
            self.net.send(p, msg)?;
        }
        Ok(())
    }

    /// Receive every peer's shares of `vals`, verify their MACs, and return the opened bits.
    pub(crate) fn open_recv(&mut self, vals: &AuthBits) -> Result<Vec<u8>> {
        let len = vals.len();
        let mut out = vals.bits.clone();
        for p in self.net.peers().collect::<Vec<_>>() {
            let msg = self.net.recv(p)?;
            if msg.len() != len.div_ceil(8) + 32 {
                return Err(MpcError::Malformed("opening"));
            }
            let theirs = unpack_bits(&msg[..msg.len() - 32], len)?;
            let delta = self.pre.delta;
            let d = digest_u128s(OPEN_DIGEST, len, |i| vals.key(i, p) ^ (delta & mask128(theirs[i] == 1)));
            for i in 0..len {
                out[i] ^= theirs[i];
            }
            if !ct_eq(&d, &msg[msg.len() - 32..]) {
                return cheat(Check::Mac, p);
            }
        }
        Ok(out)
    }

    /// Open authenticated bits to everyone. One round.
    pub fn open(&mut self, vals: &AuthBits) -> Result<Vec<u8>> {
        self.open_send(vals)?;
        self.open_recv(vals)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::party::{all_ok, local_parties, run_all};

    /// `take` returns the last rows and leaves the others, whichever part it copies.
    #[test]
    fn take_returns_the_last_rows_either_way() {
        let rows = |n: usize| {
            let mut a = AuthBits::zeros(3, 1, n);
            for i in 0..n {
                a.bits[i] = (i % 2) as u8;
                for s in 0..2 {
                    a.macs[2 * i + s] = (i * 10 + s) as u128;
                    a.keys[2 * i + s] = (i * 100 + s) as u128;
                }
            }
            a
        };
        for (len, count) in [(10, 3), (10, 7), (10, 10), (10, 0), (10, 5)] {
            let mut a = rows(len);
            let t = a.take(count);
            let (whole, at) = (rows(len), len - count);
            assert_eq!((a.len(), t.len()), (at, count));
            assert_eq!(a.bits, whole.bits[..at]);
            assert_eq!(a.macs, whole.macs[..2 * at]);
            assert_eq!(t.bits, whole.bits[at..]);
            assert_eq!(t.keys, whole.keys[2 * at..]);
        }
    }

    /// The MAC relation between every ordered pair, and the reconstructed bits.
    pub(crate) fn check_shares(shares: &[AuthBits], deltas: &[u128]) -> Vec<u8> {
        let n = shares.len();
        let len = shares[0].len();
        let mut value = vec![0u8; len];
        for i in 0..n {
            assert_eq!(shares[i].len(), len);
            for t in 0..len {
                value[t] ^= shares[i].bits[t];
                for j in 0..n {
                    if i != j {
                        let want = shares[j].key(t, i) ^ if shares[i].bits[t] == 1 { deltas[j] } else { 0 };
                        assert_eq!(shares[i].mac(t, j), want, "party {i} bit {t} under party {j}");
                    }
                }
            }
        }
        value
    }

    #[test]
    fn authenticated_bits_satisfy_the_mac_relation_and_open() {
        for n in [2usize, 3] {
            let (mut parties, _) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let shares = all_ok(run_all(&mut parties, |p| p.gen_abits(1000))).unwrap();
            let deltas: Vec<u128> = parties.iter().map(|p| p.pre.delta).collect();
            let value = check_shares(&shares, &deltas);
            assert!(value.contains(&1) && value.contains(&0));
            let opened = all_ok(run_all(&mut parties, |p| {
                let mine = shares[p.me()].clone();
                p.open(&mine)
            }))
            .unwrap();
            assert!(opened.iter().all(|o| *o == value));
            // Linear combinations keep the relation, including public constants.
            let mut combo: Vec<AuthBits> = shares.iter().map(|s| s.slice(0..3)).collect();
            for (c, p) in combo.iter_mut().zip(&parties) {
                c.set_xor(2, 0, 1);
                c.add_const(0, true, p.pre.delta);
            }
            let v = check_shares(&combo, &deltas);
            assert_eq!(v, vec![value[0] ^ 1, value[1], value[0] ^ value[1]]);
        }
    }

    /// Pipelined Ferret iterations: `c` iterations in `2c + 1` rounds, and every pooled COT
    /// satisfies the MAC relation in both directions.
    #[test]
    fn pipelined_iterations_keep_the_relation() {
        let (mut parties, stats) = local_parties(2);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let ready = parties[0].pre.cot_bits[1].len();
        let before = stats.snapshot();
        let need = ready + 2 * ferret::MAIN.output() + 1;
        all_ok(run_all(&mut parties, |p| p.refill_cots(need))).unwrap();
        assert_eq!(stats.snapshot().since(&before).rounds, 7);
        assert_eq!(parties[0].pre.ferret_iterations, 3);
        for (me, peer) in [(0usize, 1usize), (1, 0)] {
            let (bits, macs) = (&parties[me].pre.cot_bits[peer], &parties[me].pre.cot_macs[peer]);
            let keys = &parties[peer].pre.cot_keys[me];
            assert_eq!(bits.len(), ready + 3 * ferret::MAIN.output());
            assert_eq!(keys.len(), bits.len());
            let delta = parties[peer].pre.delta;
            for i in (0..bits.len()).step_by(997) {
                assert_eq!(macs[i], keys[i] ^ (delta & mask128(bits[i] == 1)), "{me} -> {peer} at {i}");
            }
        }
    }

    #[test]
    fn a_flipped_opening_and_a_bad_ot_matrix_abort() {
        let (mut parties, _) = local_parties(3);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let shares = all_ok(run_all(&mut parties, |p| p.gen_abits(64))).unwrap();
        parties[2].fault = Fault::OpenShare;
        let r = run_all(&mut parties, |p| {
            let mine = shares[p.me()].clone();
            p.open(&mine)
        });
        // Some honest party names the cheater; every honest party fails (one that reaches its next
        // receive after the other has already aborted sees `PeerAborted`).
        let cheat = MpcError::Cheat { check: Check::Mac, peer: Some(2) };
        assert!(r[..2].iter().any(|x| x.as_ref().err() == Some(&cheat)), "{r:?}");
        for honest in &r[..2] {
            assert!(matches!(honest, Err(e) if *e == cheat || *e == MpcError::PeerAborted), "{r:?}");
        }

        // A bad IKNP matrix in the bootstrap, a corrupted Ferret tree in the setup iteration or in
        // a main iteration, and (with three parties) a party that fixes different bits towards
        // different peers: each is caught by the peer it cheated.
        for (n, fault, phase) in [(2usize, Fault::CotMatrix, 0), (2, Fault::SilentOtTree, 0), (3, Fault::AbitFix, 1)] {
            let (mut parties, _) = local_parties(n);
            parties[1].fault = fault;
            let r = if phase == 0 {
                run_all(&mut parties, Party::setup_ot)
            } else {
                all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
                run_all(&mut parties, |p| p.gen_abits(64).map(|_| ()))
            };
            let cheat = MpcError::Cheat { check: Check::OtConsistency, peer: Some(1) };
            assert!(r.iter().enumerate().any(|(p, x)| p != 1 && x.as_ref().err() == Some(&cheat)), "{fault:?}: {r:?}");
            // The peer that was cheated always aborts (with three parties the third may finish
            // its own check first; the session is dead either way).
            let victim = if fault == Fault::AbitFix { 2 } else { 0 };
            assert_eq!(r[victim].as_ref().err(), Some(&cheat), "{fault:?}");
        }
        // A corrupted tree in a main iteration (setup was honest).
        let (mut parties, _) = local_parties(2);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        parties[0].fault = Fault::SilentOtTree;
        let r = run_all(&mut parties, |p| p.refill_cots(ferret::MAIN.n).map(|_| ()));
        assert_eq!(r[1], Err(MpcError::Cheat { check: Check::OtConsistency, peer: Some(0) }));
    }
}
