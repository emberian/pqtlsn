//! Silent correlated OT: Ferret (Yang, Weng, Lan, Zhang, Wang, CCS 2020, ePrint 2020/924) with
//! malicious security, primal LPN with regular noise, and bootstrapped iterations.
//!
//! One iteration turns `M = k + t * h + 128` correlated OTs under the sender's `Delta` into `n`
//! fresh ones, of which `M` are kept as the base of the next iteration. The output relation is
//! the one of [`super::ext`]: `M = K xor x * Delta` (the receiver holds the bit `x` and the MAC
//! `M`, the sender the key `K`).
//!
//! Per iteration (Ferret Fig. 6, 7, 9 and App. C):
//!
//! 1. **Regular multi-point COT.** The noise vector `e` has exactly one 1 in each of the `t`
//!    blocks of `2^h` positions. Each block is a single-point COT from a GGM tree: the sender
//!    expands a fresh seed into `2^h` leaves `v`; for every level it sends the XOR of all left
//!    children and of all right children, each masked by a hash of one end of a base COT. The
//!    receiver can unmask exactly the side its random choice bit `r` selects, which is the
//!    sibling of its path, so the punctured leaf is `alpha = not r` read MSB first. The sender
//!    also sends `c = Delta xor sum v`, from which the receiver completes `w[alpha] = v[alpha] xor
//!    Delta`. Deriving `alpha` from the base-COT choice bits (instead of a chosen `alpha` and a
//!    derandomisation bit per level) is the random-input variant of Ferret's protocol: it saves
//!    the receiver's first flight and gives the uniform regular noise LPN asks for. It is a
//!    deviation from Ferret Fig. 6, which sends `b_i = r_i xor alpha_i xor 1`; the price is that a
//!    selective-failure guess on `alpha` is also a guess on those base choice bits. They are
//!    retained outputs of the previous iteration that are never handed out, pseudorandom and
//!    independent of the handed-out COTs under the same LPN assumption, so the leakage is the
//!    one Ferret's `F_MPCOT` already grants (one guess per noise position, abort if wrong).
//! 2. **Batched consistency check (Ferret App. C).** After the trees are fixed the receiver picks
//!    `chi` and opens, under the one-time pad of 128 base COTs, the bits of
//!    `phi = sum_l chi^(alpha_l + 1)`; the sender returns `H'(V)` with
//!    `V = sum_g chi^(g + 1) v[g] + Y` and the receiver compares with its `W`. The polynomial
//!    coefficients are the `n / 2^128`-almost-universal hash of Ferret Sec. 4.2. A sender that
//!    deviates passes only for the noise positions it guessed: each guess that is wrong aborts
//!    (Ferret's selective-failure leakage on `e`, covered by the "LPN with static leakage"
//!    assumption of Ferret App. E). A sender that is inconsistent in `Delta` fails the check.
//! 3. **LPN expansion.** With `A` a public `k x n` `D`-local binary matrix,
//!    `x = u A + e`, `z = w A + r` (receiver) and `y = v A + s` (sender).
//!
//! # Assumption
//!
//! Besides the hashes (the GGM PRG is MMO over fixed-key AES-128, [`super::aes_hash`], a PRG in
//! the ideal-permutation model; the OT masks are AES keyed by the tweak, S-mTCCRL in the
//! ideal-cipher model, see `TweakHash`) this adds **binary LPN with
//! regular noise** (equivalently regular syndrome decoding) for a `D`-local code, with the
//! selective-failure leakage above. It is a code-based assumption; no quantum algorithm is known
//! to beat it beyond Grover-type speedups of the guessing in information-set decoding and in the
//! algebraic attacks: about `2^105` (setup) and `2^143` (main iterations) under those speedups.
//! The estimates under each cost model and the commands that reproduce them are in [`SETUP`] and
//! [`MAIN`].

use super::aes_hash::GarbleHash;
use super::OtError;
use crate::gf128;
use crate::keccak::sha3_256_parts;
use crate::platform;
use crate::rng::Prg;

/// Nonzero entries per column of the public LPN matrix (Ferret Sec. 7.1, after BCGI18).
pub const D: usize = 10;
/// Base COTs per iteration spent on the consistency check.
pub const CHECK: usize = 128;

const DOMAIN_SPCOT: u32 = 0x5350_4f54; // "SPOT"

/// LPN parameters of one iteration: `n` outputs (`t` blocks of `2^log_block`), secret length `k`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Params {
    pub n: usize,
    pub k: usize,
    pub t: usize,
    pub log_block: u32,
}

impl Params {
    /// Base COTs an iteration consumes.
    #[must_use]
    pub const fn base(&self) -> usize {
        self.k + self.t * self.log_block as usize + CHECK
    }

    /// Fresh COTs an iteration yields beyond the next iteration's base.
    #[must_use]
    pub const fn output(&self) -> usize {
        self.n - self.base()
    }

    const fn block(&self) -> usize {
        1 << self.log_block
    }

    fn valid(&self) -> bool {
        self.t * self.block() == self.n && self.k.is_multiple_of(8) && self.n.is_multiple_of(8) && self.k >= D && self.n > self.base()
    }

    /// Bytes of the sender's first flight.
    #[must_use]
    pub const fn msg1_len(&self) -> usize {
        self.t * (32 * self.log_block as usize + 16)
    }

    fn code_seed(&self) -> [u8; 32] {
        sha3_256_parts(&[b"pqtlsn/ferret/local-code/v1", &(self.n as u64).to_le_bytes(), &(self.k as u64).to_le_bytes(), &(D as u64).to_le_bytes()])
    }
}

/// The one-time setup iteration, fed by an IKNP extension ([`super::ext`]) of `SETUP.base()` =
/// 84,096 COTs.
///
/// Binary LPN with regular noise, `n = 2^20`, `k = 2^16` (rate 1/16), `t = 2048` (blocks of 512).
/// It hands out `2^20 - 530,560 - 84,096 = 433,920` COTs, and its retained outputs are all of
/// [`MAIN`]'s base. Attack costs in `log2` operations, binary field, under three cost models
/// (defined, with the row these parameters rely on, under [`MAIN`]):
///
/// | attack | (i) classical | (ii) Grover on the guessing | (iii) square root of (i) |
/// |---|---|---|---|
/// | refined hybrid algebraic attack on regular syndrome decoding (Kim, Kim, Lee, Lee, ePrint 2026/2563) | 163.5 | **105.5** | 81.7 |
/// | Pooled Gauss (Prange) on `(n - t, k - t, t)` | 229.8 | 137.2 | 114.9 |
/// | Stern ISD on `(n - t, k - t, t)` | 204.8 | | 102.4 |
///
/// Reproduce (from the repository root; the Python needs `numpy`):
/// `python3 analysis/rsd_algebraic.py 1048576 65536 2048` for the first row ((i) also by the paper's
/// own `./rsd 1048576 65536 2048 1 0.5`, 163.45), `python3 analysis/ferret_lpn_estimates.py` for the
/// others (Gauss is the formula of Liu, Wang, Yang, Yu, ePrint 2022/712, whose Sec. 5.1 is the
/// regular-to-exact reduction); (iii) is (i) halved. The same tools give Ferret's own setup set
/// `(609,728, 36,288, 1,269)` 98.4 in (i), as the 2026 paper reports, and 78.1 in (ii).
pub const SETUP: Params = Params { n: 1 << 20, k: 1 << 16, t: 2048, log_block: 9 };

/// The main iteration: `n = 2^21`, `k = 2^19` (rate 1/4), `t = 512` (blocks of 4096); 1,566,592
/// fresh COTs per iteration for 512 * (12 * 32 + 16) = 204,800 bytes from the sender, 48 bytes
/// from the receiver and a 32-byte check answer.
///
/// | attack | (i) classical | (ii) Grover on the guessing | (iii) square root of (i) |
/// |---|---|---|---|
/// | refined hybrid algebraic attack (ePrint 2026/2563) | 230.5 | **142.8** | 115.3 |
/// | Pooled Gauss (Prange) | 265.5 | 159.4 | 132.8 |
/// | Stern ISD | 237.0 | | 118.5 |
///
/// Reproduce: `python3 analysis/rsd_algebraic.py 2097152 524288 512`, `python3 analysis/ferret_lpn_estimates.py`.
/// MAIN has no slack to give back under (ii): halving `k` gives 92.7 (`2097152 262144 512`) and
/// halving `t` 98.4 (`2097152 524288 256`), with Grover-Prange 99.6 and 106.3.
///
/// # Quantum cost models
///
/// The algebraic attack guesses noise-free positions (two nested guesses, success probabilities
/// `p1` and `p`), then solves the remaining quadratic system by linearisation and Gaussian
/// elimination: classically `(T1 + T2) / p1 + (T31 + T32) / p`.
///
/// * **(ii), which these parameters rely on**: Grover search over each guessing loop, with the
///   per-guess linear algebra run as the oracle at its classical cost: `(T1 + T2) / sqrt(p1) +
///   (T31 + T32) / sqrt(p)` (nested search, `sqrt(N1) C1 + sqrt(N1 N2) C2`). This is how
///   guess-then-linearise algebraic attacks are costed quantumly (Bernstein, Yang, "Asymptotically
///   faster quantum algorithms to solve multivariate quadratic equations", PQCrypto 2018, ePrint
///   2017/1201: GroverXL, Grover over the guessed variables, linear algebra per guess) and how
///   Prange is (Bernstein, "Grover vs. McEliece", PQCrypto 2010: square root of the iteration
///   count, a Gaussian elimination per iteration). Only the guessing is an unstructured search;
///   Gaussian elimination over `F_2` has no known quadratic quantum speed-up (quantum
///   linear-system algorithms neither work over `F_2` nor output the solution vector). It is
///   still generous to the attacker: it charges nothing for running an elimination on a system of
///   about `2^28` equations as a reversible circuit (qubits and depth), nor for a depth limit on
///   Grover iterations, so the true quantum cost is above (ii). Quantum-walk ISD (Kachigar,
///   Tillich, PQCrypto 2017; Kirshanova, PQCrypto 2018) improves on Grover-Prange only in the
///   lower-order terms of the exponent; it is not computed here.
/// * **(iii)**: the square root of the whole classical cost. No algorithm achieves it (it would
///   need a quadratic speed-up of the linear algebra too); it is listed as the floor no reading
///   of Grover goes below.
///
/// So the setup set stands at about `2^105` against a quantum adversary and the main set at
/// about `2^143`, by the minimum over attacks under (ii), and at `2^163` and `2^230` classically.
pub const MAIN: Params = Params { n: 1 << 21, k: 1 << 19, t: 512, log_block: 12 };

/// Columns of the public code per independent generator stream (so that threads can expand
/// disjoint ranges; the code does not depend on the thread count).
const CODE_CHUNK: usize = 1 << 14;

/// The `D` distinct row indices of each column of the public code, chunk by chunk: column
/// `j` is the `(j mod CODE_CHUNK)`-th draw of the stream `j / CODE_CHUNK` keyed by
/// [`Params::code_seed`].
struct Code {
    prg: Prg,
    mask: u32,
}

impl Code {
    fn chunk(p: &Params, seed: &[u8; 32], index: usize) -> Self {
        assert!(p.k.is_power_of_two() && p.k <= 1 << 31);
        Self { prg: Prg::new(seed, index as u64), mask: (p.k - 1) as u32 }
    }

    #[inline]
    fn column(&mut self, out: &mut [u32; D]) {
        let mut buf = [0u8; 4 * D];
        self.prg.fill(&mut buf);
        let mut have = 0;
        for c in buf.chunks_exact(4) {
            let r = u32::from_le_bytes(c.try_into().unwrap()) & self.mask;
            if !out[..have].contains(&r) {
                out[have] = r;
                have += 1;
            }
        }
        // Rare duplicates: draw more until the column has D distinct rows.
        while have < D {
            let mut b = [0u8; 4];
            self.prg.fill(&mut b);
            let r = u32::from_le_bytes(b) & self.mask;
            if !out[..have].contains(&r) {
                out[have] = r;
                have += 1;
            }
        }
    }
}

/// Length of each thread's share of `len` items in whole `unit`s.
fn per_thread(len: usize, unit: usize, threads: usize) -> usize {
    (len.div_ceil(unit)).div_ceil(threads.max(1)).max(1) * unit
}

/// The rows of every column of the public code of `p`, `D` per column, generated with `threads`
/// workers. The code is public and fixed per parameter set, and the same matrix may serve every
/// iteration (Ferret Sec. 6.2); [`code_rows`] keeps the one of [`MAIN`] for the process.
fn generate_rows(p: &Params, threads: usize) -> Vec<u32> {
    let seed = p.code_seed();
    let mut rows = vec![0u32; p.n * D];
    let span = per_thread(p.n, CODE_CHUNK, threads) * D;
    let seed = &seed;
    platform::each(rows.chunks_mut(span).enumerate(), |(ti, part)| {
        let mut col = [0u32; D];
        for (ci, chunk) in part.chunks_mut(CODE_CHUNK * D).enumerate() {
            let mut code = Code::chunk(p, seed, ti * span / (CODE_CHUNK * D) + ci);
            for c in chunk.chunks_mut(D) {
                code.column(&mut col);
                c.copy_from_slice(&col);
            }
        }
    });
    rows
}

/// The code of [`MAIN`] (84 MB), shared while anyone holds it and freed when nobody does: a
/// caller that runs several iterations keeps the handle for their duration ([`main_code`]).
static MAIN_ROWS: std::sync::Mutex<std::sync::Weak<Vec<u32>>> = std::sync::Mutex::new(std::sync::Weak::new());

/// A handle on [`MAIN`]'s code, generated if nobody holds it. Holding it across a run of
/// iterations avoids regenerating the code for each; dropping it after the last frees it.
#[must_use]
pub fn main_code(threads: usize) -> std::sync::Arc<Vec<u32>> {
    let mut cache = MAIN_ROWS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(rows) = cache.upgrade() {
        return rows;
    }
    let rows = std::sync::Arc::new(generate_rows(&MAIN, threads));
    *cache = std::sync::Arc::downgrade(&rows);
    rows
}

/// The code of `p`: [`main_code`] for [`MAIN`], fresh otherwise.
fn code_rows(p: &Params, threads: usize) -> std::sync::Arc<Vec<u32>> {
    if *p == MAIN {
        main_code(threads)
    } else {
        std::sync::Arc::new(generate_rows(p, threads))
    }
}

/// `out[j] ^= sum_{r in column j} base[r]` for every column (the sender's `v A`).
fn encode_keys(p: &Params, base: &[u128], out: &mut [u128], threads: usize) {
    let rows = code_rows(p, threads);
    let span = per_thread(out.len(), CODE_CHUNK, threads);
    platform::each(out.chunks_mut(span).zip(rows.chunks(span * D)), |(part, rws)| {
        for (o, col) in part.iter_mut().zip(rws.chunks_exact(D)) {
            for r in col {
                *o ^= base[*r as usize];
            }
        }
    });
}

/// The receiver's `u A` and `w A`, added into `bits` and `macs`.
fn encode_bits(p: &Params, base_bits: &[u8], base_macs: &[u128], bits: &mut [u8], macs: &mut [u128], threads: usize) {
    let rows = code_rows(p, threads);
    let span = per_thread(bits.len(), CODE_CHUNK, threads);
    platform::each(bits.chunks_mut(span).zip(macs.chunks_mut(span)).zip(rows.chunks(span * D)), |((pb, pm), rws)| {
        for ((x, z), col) in pb.iter_mut().zip(pm.iter_mut()).zip(rws.chunks_exact(D)) {
            for r in col {
                *x ^= base_bits[*r as usize];
                *z ^= base_macs[*r as usize];
            }
        }
    });
}

/// The GGM length-doubling PRG `G(s) = (H(s, 2l), H(s, 2l + 1))` at level `l`, with `H` the
/// fixed-key-AES MMO hash of [`super::aes_hash`] under a Ferret-only public key. In the
/// ideal-permutation model `MMO_sigma` is a PRG on a uniform secret seed (Guo, Katz, Wang, Yu,
/// S&P 2020); one AES call per child.
#[inline(always)]
fn ggm(h: &GarbleHash, seed: u128, level: u64) -> (u128, u128) {
    let [l, r] = h.hash_n([seed, seed], [2 * level, 2 * level + 1]);
    (l, r)
}

/// Nodes per batch of [`expand_level`]: their `2 * GGM_BATCH` children are one call of the hash,
/// which a bitsliced AES (the software fallback, and a browser seat's only AES) computes four
/// blocks per pass and hardware AES pipelines.
const GGM_BATCH: usize = 4;

/// The children of every node of a GGM level at once: `children[2j], children[2j + 1] =
/// ggm(parents[j])`, the same values as one [`ggm`] call per node, computed `GGM_BATCH` nodes per
/// hash call.
fn expand_level(h: &GarbleHash, parents: &[u128], level: u64, children: &mut [u128]) {
    debug_assert_eq!(children.len(), 2 * parents.len());
    let mut ps = parents.chunks_exact(GGM_BATCH);
    let mut cs = children.chunks_exact_mut(2 * GGM_BATCH);
    for (p, c) in (&mut ps).zip(&mut cs) {
        let x: [u128; 2 * GGM_BATCH] = core::array::from_fn(|k| p[k / 2]);
        let i: [u64; 2 * GGM_BATCH] = core::array::from_fn(|k| 2 * level + (k as u64 & 1));
        c.copy_from_slice(&h.hash_n(x, i));
    }
    for (p, c) in ps.remainder().iter().zip(cs.into_remainder().chunks_exact_mut(2)) {
        let (l, r) = ggm(h, *p, level);
        c[0] = l;
        c[1] = r;
    }
}

/// A 128-bit tweak from a 32-bit domain tag, a 32-bit sub-index and a 64-bit counter.
const fn tweak(domain: u32, sub: u32, counter: u64) -> u128 {
    ((domain as u128) << 96) | ((sub as u128) << 64) | counter as u128
}

/// The SPCOT mask hash `MMO^(x, i) = E(i, sigma(x)) xor sigma(x)`: AES-128 keyed by the tweak
/// `i`, with the linear orthomorphism `sigma(hi || lo) = (hi xor lo) || hi`. It is the hash for
/// which Cui, Guo, Guo, Wang, Yang, Yu (ePrint 2025/1818) prove the simulation-based notion
/// S-mTCCRL in the ideal-cipher model (Sect. 5.3), the notion their corrected UC proof of
/// Ferret's malicious SPCOT needs (App. G, Thm. 4; the original proof's simulation of the
/// corrections against a corrupted receiver fails once the distinguisher holds `Delta`).
struct TweakHash(aes::Aes128);

impl TweakHash {
    fn new(tweak: u128) -> Self {
        use aes::cipher::KeyInit;
        Self(aes::Aes128::new(&aes::cipher::Array::from(tweak.to_le_bytes())))
    }

    #[inline]
    fn hash2(&self, x: [u128; 2]) -> [u128; 2] {
        use aes::cipher::BlockCipherEncrypt;
        let sig = x.map(|v| {
            let (hi, lo) = (v >> 64, v as u64 as u128);
            ((hi ^ lo) << 64) | hi
        });
        let mut blocks = sig.map(|v| aes::cipher::Array::from(v.to_le_bytes()));
        self.0.encrypt_blocks(&mut blocks);
        [u128::from_le_bytes(blocks[0].0) ^ sig[0], u128::from_le_bytes(blocks[1].0) ^ sig[1]]
    }
}

/// The public key of the GGM hash for iteration `iter` (distinct per iteration).
fn ggm_hash(iter: u64) -> GarbleHash {
    let k = sha3_256_parts(&[b"pqtlsn/ferret/ggm-aes", &iter.to_le_bytes()]);
    GarbleHash::new(u128::from_le_bytes(k[..16].try_into().unwrap()))
}

/// `x^e` in `GF(2^128)`.
fn pow(x: u128, mut e: u64) -> u128 {
    let (mut acc, mut b) = (1u128, x);
    while e > 0 {
        if e & 1 == 1 {
            acc = gf128::mul(acc, b);
        }
        b = gf128::mul(b, b);
        e >>= 1;
    }
    acc
}

/// `sum_g chi^(g + 1) v[g]` by Horner's rule.
fn poly_hash(v: &[u128], chi: u128) -> u128 {
    let mut acc = 0u128;
    for x in v.iter().rev() {
        acc = gf128::mul(acc ^ x, chi);
    }
    acc
}

/// [`poly_hash`] split over threads: chunk `[s, e)` contributes `chi^s * poly_hash(v[s..e])`.
fn poly_hash_par(v: &[u128], chi: u128, threads: usize) -> u128 {
    let span = per_thread(v.len(), 1 << 12, threads);
    platform::each(v.chunks(span).enumerate(), |(i, c)| gf128::mul(pow(chi, (i * span) as u64), poly_hash(c, chi)))
        .into_iter()
        .fold(0u128, |a, h| a ^ h)
}

/// `sum_i v[i] * X^i` for the 128 check COTs.
fn b2f(v: &[u128]) -> u128 {
    debug_assert_eq!(v.len(), CHECK);
    let mut acc = 0u128;
    for x in v.iter().rev() {
        acc = gf128::mul(acc, 2) ^ x;
    }
    acc
}

fn challenge(seed: &[u8; 32]) -> u128 {
    Prg::new(seed, 0x6665_7272_6574_6368).next_u128() // "ferretch"
}

fn check_digest(sid: &[u8; 32], iter: u64, v: u128) -> [u8; 32] {
    sha3_256_parts(&[b"pqtlsn/ferret/check", sid, &iter.to_le_bytes(), &v.to_le_bytes()])
}

fn get_u128(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[..16].try_into().unwrap())
}

/// Deliberate deviations of a corrupted sender, for tests. Injected only with
/// `FerretSender::inject_fault`, which exists under `cfg(test)` or the `fault-injection` feature.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SenderFault {
    #[default]
    None,
    /// XOR `1` into both level messages of level `level` of tree 0.
    BothLevelMessages { level: u32 },
    /// XOR `1` into the level message of side `side` of level `level` of tree 0 only: a
    /// selective-failure guess on one bit of the noise position.
    OneLevelMessage { level: u32, side: u8 },
    /// XOR `1` into the correction `c` of tree 0.
    Correction,
    /// Use `Delta xor 2` in the correction of every tree (an inconsistent global key).
    OtherDelta,
    /// XOR `1` into the check value before hashing.
    CheckValue,
}

/// One GGM tree of the sender: expands `seed` into the leaves `nodes` and writes the level
/// messages and the correction into `msg`.
#[allow(clippy::too_many_arguments)]
fn garble_tree(nodes: &mut [u128], msg: &mut [u8], seed: u128, lvl: &[u128], delta: u128, iter: u64, t: u64, tree: usize, fault: SenderFault) {
    let h = lvl.len();
    let g = ggm_hash(iter);
    nodes[0] = seed;
    let mut parents = Vec::with_capacity(nodes.len() / 2);
    for level in 1..=h {
        let width = 1usize << (level - 1);
        parents.clear();
        parents.extend_from_slice(&nodes[..width]);
        expand_level(&g, &parents, level as u64, &mut nodes[..2 * width]);
        let (k0, k1) = nodes[..2 * width].chunks_exact(2).fold((0u128, 0u128), |(a, b), c| (a ^ c[0], b ^ c[1]));
        let i = level - 1;
        let q = lvl[i];
        let [h0, h1] = TweakHash::new(tweak(DOMAIN_SPCOT, i as u32, iter * t + tree as u64)).hash2([q, q ^ delta]);
        let mut m0 = k0 ^ h0;
        let mut m1 = k1 ^ h1;
        if tree == 0 {
            match fault {
                SenderFault::BothLevelMessages { level } if level as usize == i => {
                    m0 ^= 1;
                    m1 ^= 1;
                }
                SenderFault::OneLevelMessage { level, side } if level as usize == i => {
                    if side == 0 {
                        m0 ^= 1;
                    } else {
                        m1 ^= 1;
                    }
                }
                _ => {}
            }
        }
        msg[32 * i..32 * i + 16].copy_from_slice(&m0.to_le_bytes());
        msg[32 * i + 16..32 * i + 32].copy_from_slice(&m1.to_le_bytes());
    }
    let mut c = nodes.iter().fold(delta, |a, x| a ^ x);
    if fault == SenderFault::OtherDelta {
        c ^= 2;
    }
    if fault == SenderFault::Correction && tree == 0 {
        c ^= 1;
    }
    msg[32 * h..].copy_from_slice(&c.to_le_bytes());
}

/// One GGM tree of the receiver: rebuilds every leaf but the punctured one from the level
/// messages it can unmask, completes that leaf from the correction, and returns its index.
fn eval_tree(nodes: &mut [u128], m: &[u8], bits: &[u8], macs: &[u128], iter: u64, t: u64, tree: usize) -> u32 {
    let h = bits.len();
    let g = ggm_hash(iter);
    // The root is unknown here and stays 0, but write it before the first read: a read is this
    // fresh buffer's first touch otherwise, which maps the kernel's huge zero page over the whole
    // 2 MiB region, and then every 4 KiB page the trees write costs a TLB shootdown on every core
    // running a worker (measured: 15% of a session's cycles).
    nodes[0] = 0;
    let mut path = 0usize; // index of the punctured node at the current level
    let mut parents = Vec::with_capacity(nodes.len() / 2);
    for level in 1..=h {
        let i = level - 1;
        let r = bits[i] & 1;
        let [h, _] = TweakHash::new(tweak(DOMAIN_SPCOT, i as u32, iter * t + tree as u64)).hash2([macs[i], 0]);
        let k_r = get_u128(&m[32 * i + 16 * usize::from(r)..]) ^ h;
        let width = 1usize << (level - 1);
        parents.clear();
        parents.extend_from_slice(&nodes[..width]);
        // The punctured node's children come out of the batch too, from its placeholder value, and
        // are overwritten below; the sum leaves them out.
        expand_level(&g, &parents, level as u64, &mut nodes[..2 * width]);
        let side = usize::from(r);
        let sum = (0..width).filter(|j| *j != path).fold(0u128, |acc, j| acc ^ nodes[2 * j + side]); // the known children on side r
        let a = 1 - usize::from(r);
        nodes[2 * path + usize::from(r)] = k_r ^ sum;
        nodes[2 * path + a] = 0;
        path = 2 * path + a;
    }
    let c = get_u128(&m[32 * h..]);
    nodes[path] = nodes.iter().fold(c, |acc, x| acc ^ x); // nodes[path] is 0 here
    path as u32
}

struct SenderPending {
    params: Params,
    keep: usize,
    leaves: Vec<u128>,
}

/// The party holding `Delta` and the keys.
pub struct FerretSender {
    delta: u128,
    sid: [u8; 32],
    base: Vec<u128>,
    iter: u64,
    pending: Option<SenderPending>,
    /// Worker threads for the trees, the check and the expansion.
    pub threads: usize,
    /// Test hook: a deviation to commit in the next iteration (`FerretSender::inject_fault`).
    fault: SenderFault,
}

impl Drop for FerretSender {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.base);
        zeroize::Zeroize::zeroize(&mut self.delta);
        if let Some(p) = self.pending.as_mut() {
            zeroize::Zeroize::zeroize(&mut p.leaves);
        }
    }
}

impl FerretSender {
    /// Commit `fault` in the next iteration. For tests that show the receiver aborting.
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn inject_fault(&mut self, fault: SenderFault) {
        self.fault = fault;
    }

    /// From `base` keys of COTs under `delta` (the receiver holds the matching bits and MACs).
    #[must_use]
    pub fn new(delta: u128, sid: [u8; 32], base: Vec<u128>) -> Self {
        Self { delta, sid, base, iter: 0, pending: None, threads: 1, fault: SenderFault::None }
    }

    #[must_use]
    pub fn delta(&self) -> u128 {
        self.delta
    }

    /// Base COTs available for the next iteration.
    #[must_use]
    pub fn base_len(&self) -> usize {
        self.base.len()
    }

    /// First flight of an iteration: the GGM level messages and the per-tree corrections. The
    /// first `keep` outputs (at least the next iteration's [`Params::base`]) are retained as the
    /// next base and not returned.
    pub fn round1(&mut self, p: &Params, keep: usize, prg: &mut Prg) -> Vec<u8> {
        assert!(p.valid() && keep <= p.n && self.base.len() >= p.base() && self.pending.is_none(), "ferret sender state");
        let (h, b) = (p.log_block as usize, p.block());
        let tree_bytes = 32 * h + 16;
        let seeds: Vec<u128> = (0..p.t).map(|_| prg.next_u128()).collect();
        let mut leaves = vec![0u128; p.n];
        let mut msg = vec![0u8; p.msg1_len()];
        let trees_per = p.t.div_ceil(self.threads.max(1));
        let (delta, iter, fault) = (self.delta, self.iter, self.fault);
        let lvl = &self.base[p.k..p.k + p.t * h];
        let seeds = &seeds;
        platform::each(leaves.chunks_mut(trees_per * b).zip(msg.chunks_mut(trees_per * tree_bytes)).enumerate(), |(ti, (lv, mg))| {
            for (k, (nodes, m)) in lv.chunks_mut(b).zip(mg.chunks_mut(tree_bytes)).enumerate() {
                let tree = ti * trees_per + k;
                garble_tree(nodes, m, seeds[tree], &lvl[tree * h..(tree + 1) * h], delta, iter, p.t as u64, tree, fault);
            }
        });
        self.pending = Some(SenderPending { params: *p, keep, leaves });
        msg
    }

    /// Third flight: the answer to the receiver's challenge. Returns it with the iteration's
    /// fresh keys; the next iteration's base is retained.
    pub fn round3(&mut self, msg2: &[u8]) -> Result<(Vec<u8>, Vec<u128>), OtError> {
        let SenderPending { params: p, keep, mut leaves } = self.pending.take().ok_or(OtError::Malformed)?;
        if msg2.len() != 48 {
            zeroize::Zeroize::zeroize(&mut leaves);
            return Err(OtError::Malformed);
        }
        let chi = challenge(&msg2[..32].try_into().unwrap());
        let x_prime = get_u128(&msg2[32..]);
        let chk = &self.base[p.k + p.t * p.log_block as usize..p.base()];
        let y: Vec<u128> = (0..CHECK).map(|i| chk[i] ^ (self.delta & crate::ct::mask128((x_prime >> i) & 1 == 1))).collect();
        let mut v = poly_hash_par(&leaves, chi, self.threads) ^ b2f(&y);
        if self.fault == SenderFault::CheckValue {
            v ^= 1;
        }
        let answer = check_digest(&self.sid, self.iter, v).to_vec();
        // y = v_base * A + s
        encode_keys(&p, &self.base, &mut leaves, self.threads);
        let fresh = leaves.split_off(keep);
        zeroize::Zeroize::zeroize(&mut self.base);
        self.base = leaves;
        self.iter += 1;
        self.fault = SenderFault::None;
        Ok((answer, fresh))
    }
}

struct ReceiverPending {
    params: Params,
    keep: usize,
    /// MACs of the multi-point COT (`w`), punctured positions filled.
    macs: Vec<u128>,
    /// The noise positions, one per block.
    alpha: Vec<u32>,
    chi_seed: [u8; 32],
}

/// The party holding the bits and MACs.
pub struct FerretReceiver {
    sid: [u8; 32],
    bits: Vec<u8>,
    macs: Vec<u128>,
    iter: u64,
    pending: Option<ReceiverPending>,
    /// Worker threads for the trees, the check and the expansion.
    pub threads: usize,
}

impl Drop for FerretReceiver {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bits);
        zeroize::Zeroize::zeroize(&mut self.macs);
        if let Some(p) = self.pending.as_mut() {
            zeroize::Zeroize::zeroize(&mut p.macs);
        }
    }
}

impl FerretReceiver {
    /// From base COTs: choice bits (one per byte) and their MACs.
    #[must_use]
    pub fn new(sid: [u8; 32], bits: Vec<u8>, macs: Vec<u128>) -> Self {
        assert_eq!(bits.len(), macs.len());
        Self { sid, bits, macs, iter: 0, pending: None, threads: 1 }
    }

    #[must_use]
    pub fn base_len(&self) -> usize {
        self.bits.len()
    }

    /// Second flight: reconstruct the punctured trees from the sender's first flight, pick the
    /// challenge, and open `phi` under the check pad. `keep` as in [`FerretSender::round1`].
    pub fn round2(&mut self, p: &Params, keep: usize, msg1: &[u8], prg: &mut Prg) -> Result<Vec<u8>, OtError> {
        assert!(p.valid() && keep <= p.n && self.bits.len() >= p.base() && self.pending.is_none(), "ferret receiver state");
        if msg1.len() != p.msg1_len() {
            return Err(OtError::Malformed);
        }
        let (h, b) = (p.log_block as usize, p.block());
        let tree_bytes = 32 * h + 16;
        let mut macs = vec![0u128; p.n];
        let mut alpha = vec![0u32; p.t];
        let trees_per = p.t.div_ceil(self.threads.max(1));
        let iter = self.iter;
        let (lbits, lmacs) = (&self.bits[p.k..p.k + p.t * h], &self.macs[p.k..p.k + p.t * h]);
        platform::each(
            macs.chunks_mut(trees_per * b).zip(alpha.chunks_mut(trees_per)).zip(msg1.chunks(trees_per * tree_bytes)).enumerate(),
            |(ti, ((mv, al), mg))| {
                for (k, ((nodes, a), m)) in mv.chunks_mut(b).zip(al.iter_mut()).zip(mg.chunks(tree_bytes)).enumerate() {
                    let tree = ti * trees_per + k;
                    *a = eval_tree(nodes, m, &lbits[tree * h..(tree + 1) * h], &lmacs[tree * h..(tree + 1) * h], iter, p.t as u64, tree);
                }
            },
        );
        let chi_seed = prg.seed();
        let chi = challenge(&chi_seed);
        let phi = alpha.iter().enumerate().fold(0u128, |acc, (tree, a)| acc ^ pow(chi, (tree * b) as u64 + u64::from(*a) + 1));
        let chk = p.k + p.t * h;
        let x_star = (0..CHECK).fold(0u128, |acc, i| acc | (u128::from(self.bits[chk + i] & 1) << i));
        let mut out = chi_seed.to_vec();
        out.extend_from_slice(&(phi ^ x_star).to_le_bytes());
        self.pending = Some(ReceiverPending { params: *p, keep, macs, alpha, chi_seed });
        Ok(out)
    }

    /// Verify the sender's answer and expand. Returns the fresh bits (one per byte) and MACs;
    /// the next iteration's base is retained.
    pub fn finish(&mut self, msg3: &[u8]) -> Result<(Vec<u8>, Vec<u128>), OtError> {
        let ReceiverPending { params: p, keep, mut macs, alpha, chi_seed } = self.pending.take().ok_or(OtError::Malformed)?;
        let chi = challenge(&chi_seed);
        let chk = p.k + p.t * p.log_block as usize;
        let w = poly_hash_par(&macs, chi, self.threads) ^ b2f(&self.macs[chk..chk + CHECK]);
        if msg3.len() != 32 || !crate::ct::ct_eq(&check_digest(&self.sid, self.iter, w), msg3) {
            zeroize::Zeroize::zeroize(&mut macs);
            return Err(OtError::ConsistencyCheck);
        }
        // x = u A + e, z = w_base A + r
        let mut bits = vec![0u8; p.n];
        for (tree, a) in alpha.iter().enumerate() {
            bits[tree * p.block() + *a as usize] = 1;
        }
        encode_bits(&p, &self.bits, &self.macs, &mut bits, &mut macs, self.threads);
        let fresh_bits = bits.split_off(keep);
        let fresh_macs = macs.split_off(keep);
        zeroize::Zeroize::zeroize(&mut self.bits);
        zeroize::Zeroize::zeroize(&mut self.macs);
        self.bits = bits;
        self.macs = macs;
        self.iter += 1;
        Ok((fresh_bits, fresh_macs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A level expanded in batches is the level expanded one [`ggm`] call per node, for every
    /// width around the batch size.
    #[test]
    fn a_batched_level_is_the_per_node_level() {
        let g = ggm_hash(3);
        let mut prg = Prg::new(&[9u8; 32], 1);
        for width in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 33] {
            let parents: Vec<u128> = (0..width).map(|_| prg.next_u128()).collect();
            let mut batched = vec![0u128; 2 * width];
            expand_level(&g, &parents, 5, &mut batched);
            let single: Vec<u128> = parents.iter().flat_map(|p| <[u128; 2]>::from(ggm(&g, *p, 5))).collect();
            assert_eq!(batched, single, "width {width}");
        }
    }

    /// Small, insecure parameters for fast tests.
    const TINY: Params = Params { n: 1 << 12, k: 1 << 9, t: 16, log_block: 8 };
    const TINY2: Params = Params { n: 1 << 13, k: 1 << 10, t: 64, log_block: 7 };

    /// Ideal base COTs.
    fn base(p: &Params, delta: u128, prg: &mut Prg) -> (Vec<u128>, Vec<u8>, Vec<u128>) {
        let keys: Vec<u128> = (0..p.base()).map(|_| prg.next_u128()).collect();
        let bits: Vec<u8> = (0..p.base()).map(|_| u8::from(prg.next_bool())).collect();
        let macs = keys.iter().zip(&bits).map(|(k, b)| k ^ (delta & crate::ct::mask128(*b == 1))).collect();
        (keys, bits, macs)
    }

    fn pair(p: &Params, prg: &mut Prg) -> (FerretSender, FerretReceiver) {
        let delta = prg.next_u128() | 1;
        let (keys, bits, macs) = base(p, delta, prg);
        let sid = [7u8; 32];
        (FerretSender::new(delta, sid, keys), FerretReceiver::new(sid, bits, macs))
    }

    fn iterate(
        s: &mut FerretSender,
        r: &mut FerretReceiver,
        p: &Params,
        keep: usize,
        prg: &mut Prg,
    ) -> Result<(Vec<u128>, Vec<u8>, Vec<u128>), OtError> {
        let m1 = s.round1(p, keep, prg);
        let m2 = r.round2(p, keep, &m1, prg)?;
        let (m3, keys) = s.round3(&m2)?;
        let (bits, macs) = r.finish(&m3)?;
        Ok((keys, bits, macs))
    }

    #[test]
    fn parameter_sets_are_consistent() {
        for p in [SETUP, MAIN, TINY, TINY2] {
            assert!(p.valid(), "{p:?}");
        }
        assert_eq!(SETUP.base(), 84_096);
        assert_eq!(MAIN.base(), 530_560);
        assert_eq!(MAIN.output(), 1_566_592);
        assert_eq!(MAIN.msg1_len(), 204_800);
        // The setup iteration feeds the main one, and the main one feeds itself.
        assert!(SETUP.n >= MAIN.base() + SETUP.base());
        assert!(MAIN.n >= MAIN.base());
    }

    /// The MAC relation holds over bootstrapped iterations with changing parameters, and the
    /// noise each iteration adds is regular: `x xor u A` has exactly one 1 per block.
    #[test]
    fn relation_holds_and_noise_is_regular() {
        let mut prg = Prg::new(&[1u8; 32], 0);
        let (mut s, mut r) = pair(&TINY, &mut prg);
        let seq = [TINY, TINY, TINY2, TINY2, TINY2];
        for round in 0..4 {
            let (p, keep) = (&seq[round], seq[round + 1].base());
            let (base_bits, base_macs) = (r.bits.clone(), r.macs.clone());
            let base_keys = s.base.clone();
            let (keys, bits, macs) = iterate(&mut s, &mut r, p, keep, &mut prg).unwrap();
            assert_eq!(keys.len(), p.n - keep);
            for i in 0..keys.len() {
                assert_eq!(macs[i], keys[i] ^ (s.delta() & crate::ct::mask128(bits[i] == 1)), "round {round} cot {i}");
            }
            for i in 0..r.bits.len() {
                assert_eq!(r.macs[i], s.base[i] ^ (s.delta() & crate::ct::mask128(r.bits[i] == 1)));
            }
            // Recompute u A from a dense copy of the code and recover e.
            let all_bits: Vec<u8> = r.bits.iter().chain(&bits).copied().collect();
            let seed = p.code_seed();
            let mut col = [0u32; D];
            let mut e = vec![0u8; p.n];
            let mut code = Code::chunk(p, &seed, 0);
            for j in 0..p.n {
                if j % CODE_CHUNK == 0 {
                    code = Code::chunk(p, &seed, j / CODE_CHUNK);
                }
                code.column(&mut col);
                let mut distinct = col.to_vec();
                distinct.sort_unstable();
                distinct.dedup();
                assert_eq!(distinct.len(), D);
                e[j] = all_bits[j] ^ col.iter().fold(0, |a, r| a ^ base_bits[*r as usize]);
            }
            for blk in e.chunks(p.block()) {
                assert_eq!(blk.iter().map(|b| u32::from(*b)).sum::<u32>(), 1, "round {round}");
            }
            let _ = (base_macs, base_keys);
            // Bits are balanced.
            let ones = bits.iter().filter(|b| **b == 1).count();
            assert!(ones > bits.len() * 2 / 5 && ones < bits.len() * 3 / 5);
        }
    }

    /// Regression vector (produced by this implementation, not an external one): fixed
    /// randomness gives a fixed transcript and output, which pins the hash, the GGM layout, the
    /// code and the check encoding against accidental change. Correctness itself is shown by
    /// `relation_holds_and_noise_is_regular`, which recomputes the code densely.
    #[test]
    fn known_answer() {
        let mut prg = Prg::new(&[9u8; 32], 0);
        let (mut s, mut r) = pair(&TINY, &mut prg);
        let m1 = s.round1(&TINY, TINY.base(), &mut prg);
        let m2 = r.round2(&TINY, TINY.base(), &m1, &mut prg).unwrap();
        let (m3, keys) = s.round3(&m2).unwrap();
        let (bits, macs) = r.finish(&m3).unwrap();
        let u128s = |v: &[u128]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
        let digest = sha3_256_parts(&[&m1, &m2, &m3, &u128s(&keys), &bits, &u128s(&macs)]);
        assert_eq!(digest[..8], KAT_DIGEST_PREFIX, "{:02x?}", &digest[..8]);
    }
    const KAT_DIGEST_PREFIX: [u8; 8] = [59, 198, 60, 45, 38, 87, 160, 2];

    fn faulty(fault: SenderFault, seed: u8) -> Result<(Vec<u128>, Vec<u8>, Vec<u128>), OtError> {
        let mut prg = Prg::new(&[seed; 32], 0);
        let (mut s, mut r) = pair(&TINY, &mut prg);
        s.inject_fault(fault);
        iterate(&mut s, &mut r, &TINY, TINY.base(), &mut prg)
    }

    #[test]
    fn every_sender_deviation_is_caught() {
        for (i, fault) in [
            SenderFault::BothLevelMessages { level: 0 },
            SenderFault::BothLevelMessages { level: 5 },
            SenderFault::BothLevelMessages { level: 7 },
            SenderFault::Correction,
            SenderFault::OtherDelta,
            SenderFault::CheckValue,
        ]
        .into_iter()
        .enumerate()
        {
            for seed in 0..4u8 {
                assert_eq!(faulty(fault, 10 * i as u8 + seed).unwrap_err(), OtError::ConsistencyCheck, "{fault:?}");
            }
        }
    }

    /// Corrupting one side of one level is the selective-failure guess Ferret's functionality
    /// allows: it aborts exactly when the receiver's path needs that side, i.e. it reveals one
    /// bit of the noise position, at the price of aborting when the guess is wrong.
    #[test]
    fn a_one_sided_corruption_aborts_exactly_on_a_wrong_guess() {
        let (mut aborted, mut passed) = (0, 0);
        for seed in 0..24u8 {
            let mut prg = Prg::new(&[100 + seed; 32], 0);
            let (mut s, mut r) = pair(&TINY, &mut prg);
            let r_bit = r.bits[TINY.k + 3] & 1; // tree 0, level index 3
            s.inject_fault(SenderFault::OneLevelMessage { level: 3, side: 0 });
            let res = iterate(&mut s, &mut r, &TINY, TINY.base(), &mut prg);
            // The receiver unmasks side r: the corrupted side 0 is used iff r = 0.
            if r_bit == 0 {
                assert_eq!(res.unwrap_err(), OtError::ConsistencyCheck);
                aborted += 1;
            } else {
                res.unwrap();
                passed += 1;
            }
        }
        assert!(aborted > 0 && passed > 0);
    }

    /// Thread count changes nothing: the same randomness gives the same transcript and output
    /// with one worker and with several (trees, check and code split differently).
    #[test]
    fn output_does_not_depend_on_the_thread_count() {
        let p = Params { n: 1 << 16, k: 1 << 12, t: 64, log_block: 10 };
        let run = |threads: usize| {
            let mut prg = Prg::new(&[42u8; 32], 0);
            let (mut s, mut r) = pair(&p, &mut prg);
            s.threads = threads;
            r.threads = threads;
            let m1 = s.round1(&p, p.base(), &mut prg);
            let m2 = r.round2(&p, p.base(), &m1, &mut prg).unwrap();
            let (m3, keys) = s.round3(&m2).unwrap();
            let (bits, macs) = r.finish(&m3).unwrap();
            (m1, m2, m3, keys, bits, macs)
        };
        let one = run(1);
        assert_eq!(one, run(3));
        assert_eq!(one, run(8));
        let v: Vec<u128> = one.3.iter().take(10_000).copied().collect();
        assert_eq!(poly_hash(&v, 12345), poly_hash_par(&v, 12345, 5));
    }

    #[test]
    fn malformed_flights_are_refused() {
        let mut prg = Prg::new(&[3u8; 32], 0);
        let (mut s, mut r) = pair(&TINY, &mut prg);
        let m1 = s.round1(&TINY, TINY.base(), &mut prg);
        assert_eq!(r.round2(&TINY, TINY.base(), &m1[1..], &mut prg).unwrap_err(), OtError::Malformed);
        let m2 = r.round2(&TINY, TINY.base(), &m1, &mut prg).unwrap();
        assert_eq!(s.round3(&m2[1..]).unwrap_err(), OtError::Malformed);
    }

    /// The SPCOT mask hash against the FIPS 197 Appendix C.1 AES-128 vector: with the tweak as
    /// the key and `x = sigma^-1(plaintext)`, the hash is `ciphertext xor plaintext`.
    #[test]
    fn tweak_hash_known_answer() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        let ct: [u8; 16] = [0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a];
        let p = u128::from_le_bytes(pt);
        // sigma(hi || lo) = (hi xor lo) || hi, so hi = low half of p, lo = high half xor hi.
        let hi = p & u128::from(u64::MAX);
        let x = (hi << 64) | ((p >> 64) ^ hi);
        let [h, _] = TweakHash::new(u128::from_le_bytes(key)).hash2([x, 0]);
        assert_eq!(h, u128::from_le_bytes(ct) ^ p);
    }

    #[test]
    fn check_helpers_match_their_definitions() {
        let mut prg = Prg::new(&[5u8; 32], 0);
        let v: Vec<u128> = (0..37).map(|_| prg.next_u128()).collect();
        let chi = prg.next_u128();
        let direct = v.iter().enumerate().fold(0u128, |a, (g, x)| a ^ gf128::mul(*x, pow(chi, g as u64 + 1)));
        assert_eq!(poly_hash(&v, chi), direct);
        let w: Vec<u128> = (0..CHECK).map(|_| prg.next_u128()).collect();
        let direct = w.iter().enumerate().fold(0u128, |a, (i, x)| a ^ gf128::mul(*x, 1u128 << i));
        assert_eq!(b2f(&w), direct);
        assert_eq!(pow(chi, 0), 1);
        assert_eq!(pow(chi, 3), gf128::mul(chi, gf128::mul(chi, chi)));
    }

    /// `cargo test -p pqtlsn-crypto --lib -- --ignored ferret_throughput --nocapture`
    #[test]
    #[ignore = "measurement"]
    fn ferret_throughput() {
        let mut prg = Prg::from_os();
        let (mut s, mut r) = pair(&SETUP, &mut prg);
        let threads = std::env::var("FERRET_THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or(4);
        s.threads = threads;
        r.threads = threads;
        for (p, keep) in [(SETUP, MAIN.base()), (MAIN, MAIN.base()), (MAIN, MAIN.base())] {
            let t = std::time::Instant::now();
            let m1 = s.round1(&p, keep, &mut prg);
            let t1 = t.elapsed();
            let m2 = r.round2(&p, keep, &m1, &mut prg).unwrap();
            let t2 = t.elapsed();
            let (m3, keys) = s.round3(&m2).unwrap();
            let t3 = t.elapsed();
            let (bits, _) = r.finish(&m3).unwrap();
            println!(
                "n = {}: {} fresh COTs, {} + {} + {} bytes; sender trees {:?}, receiver trees {:?}, sender check+code {:?}, receiver check+code {:?}",
                p.n,
                keys.len(),
                m1.len(),
                m2.len(),
                m3.len(),
                t1,
                t2 - t1,
                t3 - t2,
                t.elapsed() - t3
            );
            assert_eq!(bits.len(), keys.len());
        }
    }
}
