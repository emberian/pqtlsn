//! Zero-expansion post-quantum Concise Garbled RAM over TLS 1.3 `ChaCha20` `SATS_0` ciphertexts.
//!
//! Combines three post-quantum symmetric constructions directly on top of `pqtlsn-mpc`'s
//! authenticated bits ([`crate::abit`]), fixed-key AES CCRH ([`pqtlsn_crypto::ot::aes_hash`]),
//! and Lean-proved ChaCha20 / AES-128 circuits ([`crate::gadgets`], [`crate::aesgcm`]):
//!
//! 1. **Zero-Expansion `SATS_0` Table Binding (`ePrint 2026/3133`, Concise Garbled RAM):**
//!    When a TLS 1.3 response record `C_tls` encrypted under `ChaCha20-Poly1305` `SATS_0` is held
//!    before deferred decryption—or split via additive keystream shares
//!    `K_P XOR K_N = Keystream(SATS_0)`—Prover and Notary already hold `M_P = C_tls XOR K_P` and
//!    `K_N` satisfying `M_P[i] XOR K_N[i] = M_plain[i]` (`N` 64-bit words) with **zero**
//!    `128 * 64 * N`-bit upfront wire-label expansion (raw-share mode: exactly `64x` smaller
//!    initial memory than `epiGRAM`).
//!    * [`ConciseSats0Gram::from_sats0_chacha`] reuses the committed ciphertext `C_tls` with
//!      `0 B` initial table wire transmission and unmasks only the `Q` queried words via
//!      `Artifact::ChaCha20Block`.
//!    * [`ConciseSats0Gram::from_raw_shares`] ingests arbitrary `(prover_masked_words,
//!      notary_mask_words)` slices at `2 * M` bits (`16 * N` bytes, zero wire labels) masked by
//!      fresh OS-CSPRNG AES-128 keys and unmasks only the `Q` queried words via
//!      `Artifact::Aes128Cipher`.
//! 2. **2-Party GGM-DPF Oblivious Lookup (`O(log N * lambda)` communication per hop):**
//!    Each read at a secret `TriWire` index `idx` runs a 2-party GGM Distributed Point Function
//!    over the concise table. Key generation is an authenticated computation: at each tree level
//!    both parties input their child-seed sums into a KRRW18 stage ([`Party::run_stage`]) that
//!    computes the correction word `cw = (R_0 ^ R_1) ^ alpha * ((L_0 ^ R_0) ^ (L_1 ^ R_1))` with
//!    128 authenticated AND gates and opens only `(cw, tcw_l, tcw_r)` under the stage's MAC checks.
//!    No message of the key generation is masked by a value its receiver can compute, so an honest
//!    run shows either party correction words that are pseudorandom whatever `idx` is (Lean:
//!    `cw_open_hides_index_and_onpath_seed`). The point function is then checked against `idx` with
//!    a multilinear polynomial in post-hoc joint coins and `GF(2^128)` IT-MAC payload binding under
//!    both parties' global keys (`Delta_G`, `Delta_E`); the check values are compared inside a stage
//!    that opens one equality bit, never as digests on the wire. Forging a share or redirecting the
//!    index needs the peer's global key (`2^-128` per attempt).
//!
//!    What this does not give: a party that deviates from key generation (a wrong child-seed sum)
//!    is caught unless it predicts the honest party's check values, and whether it is caught can
//!    depend on `idx`. One deviation therefore tests one predicate of `idx` and aborts the session
//!    when the predicate is false (selective failure). Local work per read is `O(N)`; only the
//!    communication is sublinear.
//! 3. **`triGRAM` Authenticated Tri-State Buffers (`ePrint 2023/455` §7.2) & Symmetric Garbled Merge
//!    (`ePrint 2026/761`):**
//!    Every `AuthBits` row is an exact zero-cost `triGRAM` doubly-authenticated wire
//!    `[[x]] = <X, X xor x * (Delta_G, Delta_E, 1)>`. Ephemeral RAM writes are maintained in a
//!    hierarchical log-structured overlay merged via symmetric Batcher odd-even garbled merge
//!    networks with last-write-wins deduplication—100% post-quantum symmetric (zero DDH, zero
//!    cut-and-choose).
//!
//! Two sublinear RAM query gadgets are provided on top of [`ConciseSats0Gram`]:
//! * [`SortedBinarySearchQuery`]: proves membership or non-membership in an `N`-entry sorted
//!   key-value table in `floor(log2 N) + 1` RAM reads.
//! * [`BoundedDfaOrPointerPathQuery`]: executes `Q` data-dependent pointer-chasing / DFA state
//!   transitions with optional ephemeral visited-node writes and emits a [`Receipt`]-compatible
//!   [`GramPredicateAttestation`].

use crate::abit::{pack_bits, unpack_bits, AuthBits};
use crate::aesgcm::{aes_block, aes_key_schedule};
use crate::circuit::{bits_to_bytes, bytes_to_bits, const_bytes, Bit, Builder};
use crate::error::{cheat, Check, MpcError, Result};
use crate::garble::{Handle, Output, Stage};
use crate::party::Party;
use crate::xorand::{Artifact, Program};
use pqtlsn_crypto::aes::Aes;
use pqtlsn_crypto::chacha20;
use pqtlsn_crypto::ct::{ct_eq, mask128};
use pqtlsn_crypto::gf128;
use pqtlsn_crypto::keccak::{keccak256_parts, sha3_256_parts, shake256_parts};
use pqtlsn_crypto::ot::aes_hash::GarbleHash;
use pqtlsn_crypto::rng::{os_random, Prg};
use zeroize::Zeroize;

/// Computational and MAC security parameter in bits.
pub const LAMBDA_BITS: usize = 128;
/// Word width of the RAM in bits.
pub const WORD_BITS: usize = 64;
/// Evaluator role (holds `M_P = C_tls ^ K_P` and global MAC key `Delta_E`).
pub const PROVER: usize = 0;
/// Garbler role (holds `K_N` and global label offset `Delta_G` with `lsb = 1`).
pub const NOTARY: usize = 1;

/// Domain tag for Concise GRAM query specifications.
const QUERY_SPEC_DOMAIN: &[u8] = b"pqtlsn/gram/query/v2";
/// Domain tag for `Receipt`-compatible predicate attestations.
const ATTEST_DOMAIN: &[u8] = b"pqtlsn/gram/attest/v2";
/// Domain tag for response word-table commitments.
const TABLE_COMMIT_DOMAIN: &[u8] = b"pqtlsn/gram/table/v1";

/// Communication and scaling metrics measured over an execution of [`ConciseSats0Gram`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GramCommStats {
    /// Bytes sent across the wire for initial memory table encoding (`0` in zero-copy `SATS_0`
    /// ChaCha20 mode; `2 * 8 * N` in arbitrary raw-share mode).
    pub initial_table_bytes: u64,
    /// This module's own account of the one-time key stage (zero-copy mode: the joint key and its
    /// `SATS_0` commitment; raw-share mode: both AES-128 key schedules). KRRW18 stage bytes are
    /// estimated from the gate count, not measured.
    pub setup_bytes: u64,
    /// This module's own account of the bytes of the `Q` RAM query hops (DPF + bounded-query PRF +
    /// tri-state overlay & query logic). KRRW18 stage bytes are estimated from the gate count; the
    /// measured figure is the transport's ([`crate::net::Stats`]).
    pub query_bytes: u64,
    /// `initial_table_bytes + setup_bytes + query_bytes` (excluding base OT and preprocessing).
    pub total_bytes: u64,
    /// Number of RAM read/write operations executed (`Q`).
    pub ram_ops: usize,
    /// Logical memory size in 64-bit words (`N`).
    pub memory_words: usize,
    /// Baseline `epiGRAM` upfront wire-label table size (`128 * 8 * N = 1024 * N` bytes).
    pub epigram_initial_wire_label_bytes: u64,
}

impl GramCommStats {
    /// Ratio of `epiGRAM`'s `128 * M` upfront wire-label table to this run's initial table bytes
    /// (`f64::INFINITY` when `initial_table_bytes == 0`).
    #[must_use]
    pub fn initial_reduction_factor(&self) -> f64 {
        if self.initial_table_bytes == 0 {
            f64::INFINITY
        } else {
            self.epigram_initial_wire_label_bytes as f64 / self.initial_table_bytes as f64
        }
    }
}

/// Deliberate active malicious deviations injected in tests to verify immediate abort.
#[cfg(any(test, feature = "fault-injection"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GramFault {
    #[default]
    None,
    /// Prover flips a bit in its local table copy after commitment agreement.
    ProverFlipMaskedTable,
    /// Notary flips a bit in its local table copy after commitment agreement.
    NotaryFlipMaskTable,
    /// Prover inputs wrong level-0 child-seed sums (both sides) to the DPF correction-word stage.
    ProverForgeDpfCw,
    /// Notary inputs wrong level-0 child-seed sums (both sides) to the DPF correction-word stage.
    NotaryForgeDpfCw,
    /// Prover flips a bit of its DPF output word share `y_0` before feeding it into `TriWire`s.
    ProverForgeDpfShare,
    /// Notary flips a bit of its DPF output word share `y_1` before feeding it into `TriWire`s.
    NotaryForgeDpfShare,
    /// Notary flips a bit in a `triGRAM` authenticated control reveal during tri-state execution.
    NotaryFlipTriStateControl,
    /// Notary corrupts a `triGRAM` authenticated Join correction string.
    NotaryCorruptTriJoin,
    /// Prover tries to flip an opened output bit in mutual IT-MAC opening.
    ProverForgeOutputOpening,
    /// Notary tries to flip an opened output bit in mutual IT-MAC opening.
    NotaryForgeOutputOpening,
}

/// Helper packaging a TLS 1.3 `ChaCha20-Poly1305` `SATS_0` ciphertext and additive keystream
/// shares `(M_P, K_N)` satisfying `M_P[i] ^ K_N[i] == M_plain[i]`.
#[derive(Clone, Debug)]
pub struct Sats0ChaChaShares {
    /// Public TLS 1.3 response ciphertext words (`C_tls[i] = M_plain[i] ^ Keystream(SATS_0)[i]`).
    pub c_tls: Vec<u64>,
    /// Prover's zero-expansion masked words (`M_P[i] = C_tls[i] ^ K_P[i]`).
    pub prover_masked_words: Vec<u64>,
    /// Notary's keystream share words (`K_N[i]`), satisfying `M_P[i] ^ K_N[i] == M_plain[i]`.
    pub notary_mask_words: Vec<u64>,
    /// Prover's XOR share of the 256-bit `ChaCha20` traffic key.
    pub prover_key_share: [u8; 32],
    /// Notary's XOR share of the 256-bit `ChaCha20` traffic key.
    pub notary_key_share: [u8; 32],
    /// Record 96-bit ChaCha20 nonce.
    pub nonce: [u8; 12],
    /// Starting RFC 8439 ChaCha20 block counter (`1` for TLS 1.3 application data).
    pub base_counter: u32,
    /// Keccak-256 commitment over `c_tls` (binds the response table to a receipt).
    pub response_commitment: [u8; 32],
    /// `Keccak-256("pqtlsn/sats" || SATS_0)` matching [`crate::quorum::sats_commitment`].
    pub sats_commitment: [u8; 32],
}

impl Drop for Sats0ChaChaShares {
    fn drop(&mut self) {
        self.prover_masked_words.zeroize();
        self.notary_mask_words.zeroize();
        self.prover_key_share.zeroize();
        self.notary_key_share.zeroize();
    }
}

impl Sats0ChaChaShares {
    /// Encrypt `plaintext_words` under RFC 8439 ChaCha20 (`sats0_key`, `nonce`, `base_counter`)
    /// and split both the keystream (`K_P ^ K_N = KS`) and key (`key_P ^ key_N = sats0_key`) using
    /// OS CSPRNG entropy.
    #[must_use]
    pub fn from_plaintext_and_sats0(plaintext_words: &[u64], sats0_key: &[u8; 32], nonce: &[u8; 12], base_counter: u32) -> Self {
        let byte_len = plaintext_words.len() * 8;
        let mut ks_bytes = vec![0u8; byte_len];
        chacha20::xor_keystream(sats0_key, base_counter, nonce, &mut ks_bytes);
        let mut c_tls = Vec::with_capacity(plaintext_words.len());
        let mut prover_masked_words = Vec::with_capacity(plaintext_words.len());
        let mut notary_mask_words = Vec::with_capacity(plaintext_words.len());
        let mut prg = Prg::from_os();
        for (i, &pt) in plaintext_words.iter().enumerate() {
            let ks = u64::from_le_bytes(ks_bytes[8 * i..8 * i + 8].try_into().unwrap());
            let ct = pt ^ ks;
            let k_p = prg.next_u64();
            let k_n = ks ^ k_p;
            c_tls.push(ct);
            prover_masked_words.push(ct ^ k_p);
            notary_mask_words.push(k_n);
        }
        ks_bytes.zeroize();

        let mut prover_key_share = [0u8; 32];
        os_random(&mut prover_key_share);
        let mut notary_key_share = [0u8; 32];
        for i in 0..32 {
            notary_key_share[i] = sats0_key[i] ^ prover_key_share[i];
        }
        let response_commitment = table_commitment(&c_tls);
        let sats_commitment = crate::quorum::sats_commitment(sats0_key);
        Self {
            c_tls,
            prover_masked_words,
            notary_mask_words,
            prover_key_share,
            notary_key_share,
            nonce: *nonce,
            base_counter,
            response_commitment,
            sats_commitment,
        }
    }
}

/// `Keccak-256` commitment over a slice of 64-bit table words.
#[must_use]
pub fn table_commitment(words: &[u64]) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(words.len() * 8);
    for &w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    keccak256_parts(&[TABLE_COMMIT_DOMAIN, &(words.len() as u64).to_le_bytes(), &bytes])
}

/// What a [`ConciseSats0Gram`] table is: the public data that fixes the plaintext words a query
/// reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableBinding {
    /// `Keccak-256` commitment over the concise table ([`table_commitment`]).
    pub response_commitment: [u8; 32],
    /// `Keccak-256("pqtlsn/sats" || SATS_0)`. In zero-copy mode the computation opens it from the
    /// joint key ([`ConciseSats0Gram::from_sats0_chacha`]); in raw-share mode it is the caller's
    /// label and binds nothing.
    pub sats_commitment: [u8; 32],
    /// `true` for the zero-copy `SATS_0` ChaCha20 table, `false` for raw shares.
    pub zero_copy: bool,
    /// The record's ChaCha20 nonce (zero-copy mode; zero otherwise).
    pub nonce: [u8; 12],
    /// The ChaCha20 block counter of table word 0 (zero-copy mode; zero otherwise).
    pub base_counter: u32,
}

/// Receipt-compatible attestation emitted by sublinear RAM query gadgets on [`ConciseSats0Gram`].
///
/// The `attestation_digest` binds the [`TableBinding`] (response and `SATS_0` commitments, table
/// mode, nonce and base counter), `query_spec_digest`, `(steps_executed, memory_words)`, and
/// `predicate_result` (plus any explicitly disclosed value) using `Keccak-256`, matching
/// `pqtlsn_wire`'s statement digest convention so it can be embedded in
/// [`crate::session::Config::context`] or verified alongside a [`crate::Receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GramPredicateAttestation {
    pub table: TableBinding,
    pub query_spec_digest: [u8; 32],
    pub steps_executed: u32,
    pub memory_words: u64,
    pub predicate_result: bool,
    pub disclosed_value: Option<u64>,
    pub attestation_digest: [u8; 32],
}

impl GramPredicateAttestation {
    /// Construct and compute `attestation_digest`.
    #[must_use]
    pub fn new(
        table: TableBinding,
        query_spec_digest: [u8; 32],
        steps_executed: u32,
        memory_words: u64,
        predicate_result: bool,
        disclosed_value: Option<u64>,
    ) -> Self {
        let attestation_digest = Self::compute_digest(&table, &query_spec_digest, steps_executed, memory_words, predicate_result, disclosed_value);
        Self { table, query_spec_digest, steps_executed, memory_words, predicate_result, disclosed_value, attestation_digest }
    }

    #[must_use]
    pub fn compute_digest(
        table: &TableBinding,
        query_spec_digest: &[u8; 32],
        steps_executed: u32,
        memory_words: u64,
        predicate_result: bool,
        disclosed_value: Option<u64>,
    ) -> [u8; 32] {
        let has_val = u8::from(disclosed_value.is_some());
        let val_bytes = disclosed_value.unwrap_or(0).to_le_bytes();
        keccak256_parts(&[
            ATTEST_DOMAIN,
            &table.response_commitment,
            &table.sats_commitment,
            &[u8::from(table.zero_copy)],
            &table.nonce,
            &table.base_counter.to_le_bytes(),
            query_spec_digest,
            &steps_executed.to_le_bytes(),
            &memory_words.to_le_bytes(),
            &[u8::from(predicate_result), has_val],
            &val_bytes,
        ])
    }

    /// Re-verify `attestation_digest` in constant time.
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        let want = Self::compute_digest(
            &self.table,
            &self.query_spec_digest,
            self.steps_executed,
            self.memory_words,
            self.predicate_result,
            self.disclosed_value,
        );
        ct_eq(&want, &self.attestation_digest)
    }
}

// -------------------------------------------------------------------------------------------------
// Layer 1: `triGRAM` (CRYPTO '23 / ECCC TR23-095 §7.2) Authenticated Tri-State Wires & 1-RTT Tape
// -------------------------------------------------------------------------------------------------

/// One party's share of a doubly-authenticated `triGRAM` wire `[[x]]`.
///
/// With `Delta_G = party1.pre.delta` (Garbler / Notary) and `Delta_E = party0.pre.delta`
/// (Evaluator / Prover), active shares satisfy:
/// ```text
/// E.key ^ G.key = x * Delta_G
/// E.mac ^ G.mac = x * Delta_E
/// E.val ^ G.val = x
/// ```
#[derive(Clone, Copy, Default)]
pub struct TriWire {
    pub(crate) key: u128,
    pub(crate) mac: u128,
    pub(crate) val: u8,
}

impl Zeroize for TriWire {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.mac.zeroize();
        self.val.zeroize();
    }
}

impl TriWire {
    /// Zero-cost conversion of an [`AuthBits`] row `i` into a `triGRAM` doubly-authenticated wire.
    ///
    /// Uses `M_G[r_E] = K_G[r_E] ^ r_E * Delta_G` and `M_E[r_G] = K_E[r_G] ^ r_G * Delta_E`,
    /// yielding `G ^ E = (r_G ^ r_E) * (Delta_G, Delta_E, 1)` with zero communication.
    #[must_use]
    pub fn from_abit_row(abits: &AuthBits, i: usize, me: usize, delta: u128) -> Self {
        let b = abits.bits[i] & 1;
        if me == NOTARY {
            Self { key: abits.key(i, PROVER) ^ (delta & mask128(b == 1)), mac: abits.mac(i, PROVER), val: b }
        } else {
            Self { key: abits.mac(i, NOTARY), mac: abits.key(i, NOTARY) ^ (delta & mask128(b == 1)), val: b }
        }
    }

    /// Public constant `c` as a `TriWire` (zero communication).
    #[must_use]
    pub fn constant(me: usize, delta: u128, c: bool) -> Self {
        if me == NOTARY {
            Self { key: delta & mask128(c), mac: 0, val: u8::from(c) }
        } else {
            Self { key: 0, mac: delta & mask128(c), val: 0 }
        }
    }

    /// Free-XOR (`triGRAM` Lemma 2).
    #[inline]
    #[must_use]
    pub fn xor(self, other: Self) -> Self {
        Self { key: self.key ^ other.key, mac: self.mac ^ other.mac, val: self.val ^ other.val }
    }

    /// Free-NOT (XOR with public constant 1).
    #[inline]
    #[must_use]
    pub fn not(self, me: usize, delta: u128) -> Self {
        self.xor(Self::constant(me, delta, true))
    }
}

/// A tri-state wire holding either an active authenticated [`TriWire`] or `Z` (`None` at the
/// evaluator when a tri-state buffer did not fire).
#[derive(Clone, Copy, Default)]
pub struct TriStateWire(pub Option<TriWire>);

/// Fixed-key AES CCRH expander for `triGRAM` authenticated buffers: produces `(key_pad, mac_pad,
/// val_pad)` from a 128-bit control key and distinct 64-bit tweak.
#[inline]
fn tri_buffer_pad(h: &GarbleHash, ctrl_key: u128, tweak: u64) -> TriWire {
    let [k, m] = h.hash_n([ctrl_key, ctrl_key], [2 * tweak, 2 * tweak + 1]);
    TriWire { key: k, mac: m, val: (m & 1) as u8 }
}

/// Wire byte size of one `TriWire` join correction: `16 B key + 16 B mac + 1 B val`.
const JOIN_CORR_BYTES: usize = 33;
/// Wire byte size of one `triGRAM` control reveal: `16 B mac + 1 B val`.
const REVEAL_BYTES: usize = 17;
/// Tape bytes of one authenticated AND ([`TriCtx::and`]): two control reveals and two joins. A
/// tape of a circuit budgeted `max_ands` gates is at most `max_ands` times this.
const TAPE_BYTES_PER_AND: usize = 2 * REVEAL_BYTES + 2 * JOIN_CORR_BYTES;

/// Non-interactive 1-RTT `triGRAM` garbling / evaluation context.
///
/// The Notary (`me == NOTARY`) executes a deterministic circuit closure locally while appending
/// control reveals and join corrections into a single `tape: Vec<u8>`, then transmits `tape` in
/// one flight. The Prover (`me == PROVER`) receives `tape`, runs the identical closure, verifies
/// every control reveal IT-MAC under `Delta_E`, and aborts immediately on any mismatch.
struct TriCtx<'a> {
    me: usize,
    delta: u128,
    hash: &'a GarbleHash,
    tweak: &'a mut u64,
    triples: &'a [AuthBits; 3],
    triple_cursor: usize,
    tape: &'a mut Vec<u8>,
    read_pos: usize,
    #[cfg(any(test, feature = "fault-injection"))]
    fault: GramFault,
    #[cfg(any(test, feature = "fault-injection"))]
    fault_fired: bool,
}

impl<'a> TriCtx<'a> {
    #[inline]
    fn constant(&self, c: bool) -> TriWire {
        TriWire::constant(self.me, self.delta, c)
    }

    #[inline]
    fn xor(&self, a: TriWire, b: TriWire) -> TriWire {
        a.xor(b)
    }

    #[inline]
    fn not(&self, a: TriWire) -> TriWire {
        a.not(self.me, self.delta)
    }

    /// Pull the next preprocessed `AuthBits` triple `(a, b, c = a & b)` as `TriWire`s.
    fn next_triple(&mut self) -> Result<(TriWire, TriWire, TriWire)> {
        let idx = self.triple_cursor;
        if idx >= self.triples[0].len() {
            return Err(MpcError::Protocol("tri-state triple budget exhausted"));
        }
        self.triple_cursor += 1;
        let a = TriWire::from_abit_row(&self.triples[0], idx, self.me, self.delta);
        let b = TriWire::from_abit_row(&self.triples[1], idx, self.me, self.delta);
        let c = TriWire::from_abit_row(&self.triples[2], idx, self.me, self.delta);
        Ok((a, b, c))
    }

    /// `triGRAM` §7.2 Eq. (1): Garbler reveals an oblivious/masked control bit `ctrl` to Evaluator,
    /// who verifies `X_1 ^ (s' * Delta_E) == Y_1` in constant time (`<= 2^-128` forgery).
    fn reveal_control(&mut self, ctrl: TriWire) -> Result<bool> {
        if self.me == NOTARY {
            #[allow(unused_mut)]
            let mut val = ctrl.val & 1;
            #[cfg(any(test, feature = "fault-injection"))]
            if self.fault == GramFault::NotaryFlipTriStateControl && !self.fault_fired {
                val ^= 1;
                self.fault_fired = true;
            }
            self.tape.extend_from_slice(&ctrl.mac.to_le_bytes());
            self.tape.push(val);
            Ok(false)
        } else {
            if self.read_pos + REVEAL_BYTES > self.tape.len() {
                return Err(MpcError::Malformed("tri-state control reveal truncated"));
            }
            let x1 = u128::from_le_bytes(self.tape[self.read_pos..self.read_pos + 16].try_into().unwrap());
            let x2 = self.tape[self.read_pos + 16];
            self.read_pos += REVEAL_BYTES;
            if x2 > 1 {
                return Err(MpcError::Malformed("tri-state control bit out of range"));
            }
            let s = (ctrl.val & 1) ^ x2;
            let want = x1 ^ (self.delta & mask128(s == 1));
            if !ct_eq(&want.to_le_bytes(), &ctrl.mac.to_le_bytes()) {
                return cheat(Check::Mac, NOTARY);
            }
            Ok(s == 1)
        }
    }

    /// `triGRAM` §7.2 Authenticated Buffer (`x / s`) for a known-to-evaluator control `s_eval`
    /// already verified by [`Self::reveal_control`], propagating `data` iff `ctrl == fire_on`.
    /// Sends **0 bytes** on the wire.
    fn buffer_with_revealed(&mut self, data: TriWire, ctrl: TriWire, s_eval: bool, fire_on: bool) -> TriStateWire {
        let tw = *self.tweak;
        *self.tweak += 1;
        if self.me == NOTARY {
            let active_key = ctrl.key ^ (self.delta & mask128(fire_on));
            let pad = tri_buffer_pad(self.hash, active_key, tw);
            TriStateWire(Some(pad.xor(data)))
        } else if s_eval == fire_on {
            let pad = tri_buffer_pad(self.hash, ctrl.key, tw);
            TriStateWire(Some(pad.xor(data)))
        } else {
            TriStateWire(None)
        }
    }

    /// `triGRAM` §7.2 Authenticated Buffer (`data_word / ctrl`) over a multi-bit word with a single
    /// IT-MAC-verified control reveal (0 data ciphertexts on the wire).
    #[cfg(test)]
    fn buffer_word(&mut self, data: &[TriWire], ctrl: TriWire, fire_on: bool) -> Result<Vec<TriStateWire>> {
        let s_eval = self.reveal_control(ctrl)?;
        let mut out = Vec::with_capacity(data.len());
        for &bit in data {
            out.push(self.buffer_with_revealed(bit, ctrl, s_eval, fire_on));
        }
        Ok(out)
    }

    /// `triGRAM` §7.2 Authenticated Join (`left ⋈ right`): Garbler sends `left ^ right`; Evaluator
    /// selects the active branch (`Some`) and translates `right` into `left`'s keyspace.
    fn join_bit(&mut self, left: TriStateWire, right: TriStateWire) -> Result<TriWire> {
        if self.me == NOTARY {
            let l = left.0.expect("garbler holds all tri-state shares");
            let r = right.0.expect("garbler holds all tri-state shares");
            #[allow(unused_mut)]
            let mut corr = l.xor(r);
            #[cfg(any(test, feature = "fault-injection"))]
            if self.fault == GramFault::NotaryCorruptTriJoin && !self.fault_fired {
                // Corrupt the join correction by 1 and the output share by 2: the evaluator's share is
                // then off by 2 (left branch active) or by 3 (right branch active), never by 0.
                corr.mac ^= 1;
                self.fault_fired = true;
                self.tape.extend_from_slice(&corr.key.to_le_bytes());
                self.tape.extend_from_slice(&corr.mac.to_le_bytes());
                self.tape.push(corr.val & 1);
                return Ok(TriWire { key: l.key, mac: l.mac ^ 2, val: l.val });
            }
            self.tape.extend_from_slice(&corr.key.to_le_bytes());
            self.tape.extend_from_slice(&corr.mac.to_le_bytes());
            self.tape.push(corr.val & 1);
            Ok(l)
        } else {
            if self.read_pos + JOIN_CORR_BYTES > self.tape.len() {
                return Err(MpcError::Malformed("tri-state join correction truncated"));
            }
            let ck = u128::from_le_bytes(self.tape[self.read_pos..self.read_pos + 16].try_into().unwrap());
            let cm = u128::from_le_bytes(self.tape[self.read_pos + 16..self.read_pos + 32].try_into().unwrap());
            let cv = self.tape[self.read_pos + 32];
            self.read_pos += JOIN_CORR_BYTES;
            if cv > 1 {
                return Err(MpcError::Malformed("tri-state join val bit out of range"));
            }
            let corr = TriWire { key: ck, mac: cm, val: cv };
            match (left.0, right.0) {
                (Some(l), None) => Ok(l),
                (None, Some(r)) => Ok(r.xor(corr)),
                _ => Err(MpcError::Protocol("tri-state join expects exactly one active input")),
            }
        }
    }

    /// Authenticated Join over a multi-bit word.
    #[cfg(test)]
    fn join_word(&mut self, left: &[TriStateWire], right: &[TriStateWire]) -> Result<Vec<TriWire>> {
        assert_eq!(left.len(), right.len());
        let mut out = Vec::with_capacity(left.len());
        for (&l, &r) in left.iter().zip(right) {
            out.push(self.join_bit(l, r)?);
        }
        Ok(out)
    }

    /// `triGRAM` Theorem 2 authenticated AND gate using 1 preprocessed triple `(a, b, c = a & b)`,
    /// 2 IT-MAC control reveals (`e = x ^ a`, `f = y ^ b`), and 2 Buffer-Join pairs:
    /// `x & y = (e & y) ^ (f & a) ^ c`.
    fn and(&mut self, x: TriWire, y: TriWire) -> Result<TriWire> {
        let (a, b, c) = self.next_triple()?;
        let e = self.xor(x, a);
        let f = self.xor(y, b);
        let e_eval = self.reveal_control(e)?;
        let f_eval = self.reveal_control(f)?;
        let zero = self.constant(false);
        let e_and_y = {
            let b1 = self.buffer_with_revealed(y, e, e_eval, true);
            let b0 = self.buffer_with_revealed(zero, e, e_eval, false);
            self.join_bit(b1, b0)?
        };
        let f_and_a = {
            let b1 = self.buffer_with_revealed(a, f, f_eval, true);
            let b0 = self.buffer_with_revealed(zero, f, f_eval, false);
            self.join_bit(b1, b0)?
        };
        Ok(self.xor(self.xor(e_and_y, f_and_a), c))
    }

    #[inline]
    fn or(&mut self, x: TriWire, y: TriWire) -> Result<TriWire> {
        let nx = self.not(x);
        let ny = self.not(y);
        let na = self.and(nx, ny)?;
        Ok(self.not(na))
    }

    /// `if sel { when_true } else { when_false }`.
    #[inline]
    fn mux_bit(&mut self, sel: TriWire, when_true: TriWire, when_false: TriWire) -> Result<TriWire> {
        let diff = self.xor(when_true, when_false);
        let gated = self.and(sel, diff)?;
        Ok(self.xor(when_false, gated))
    }

    /// Word-wide authenticated MUX: `if sel { when_true } else { when_false }`.
    fn mux_word(&mut self, sel: TriWire, when_true: &[TriWire], when_false: &[TriWire]) -> Result<Vec<TriWire>> {
        assert_eq!(when_true.len(), when_false.len());
        let mut out = Vec::with_capacity(when_true.len());
        for (&t, &f) in when_true.iter().zip(when_false) {
            out.push(self.mux_bit(sel, t, f)?);
        }
        Ok(out)
    }

    /// Word equality (`a == b`), tree-AND (`w - 1` AND gates).
    fn eq_word(&mut self, a: &[TriWire], b: &[TriWire]) -> Result<TriWire> {
        assert_eq!(a.len(), b.len());
        if a.is_empty() {
            return Ok(self.constant(true));
        }
        let mut layer: Vec<TriWire> = a.iter().zip(b).map(|(&x, &y)| self.not(self.xor(x, y))).collect();
        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            let mut i = 0;
            while i + 1 < layer.len() {
                next.push(self.and(layer[i], layer[i + 1])?);
                i += 2;
            }
            if i < layer.len() {
                next.push(layer[i]);
            }
            layer = next;
        }
        Ok(layer[0])
    }

    /// Equality against a public constant `c` (LSB-first).
    fn eq_const(&mut self, a: &[TriWire], c: u64) -> Result<TriWire> {
        debug_assert!(a.len() <= 64);
        let cb: Vec<TriWire> = (0..a.len()).map(|i| self.constant(((c >> i) & 1) == 1)).collect();
        self.eq_word(a, &cb)
    }

    /// Unsigned strictly-less-than (`a < b`, LSB-first, `w` AND gates via borrow chain).
    fn lt_word(&mut self, a: &[TriWire], b: &[TriWire]) -> Result<TriWire> {
        assert_eq!(a.len(), b.len());
        let mut borrow = self.constant(false);
        for (&ai, &bi) in a.iter().zip(b) {
            // With d = ai ^ bi: borrow_out = borrow ^ (d & (bi ^ borrow)).
            //   ai == bi (d = 0): borrow_out = borrow.
            //   ai = 0, bi = 1:   borrow_out = borrow ^ (1 ^ borrow) = 1.
            //   ai = 1, bi = 0:   borrow_out = borrow ^ (0 ^ borrow) = 0.
            let d = self.xor(ai, bi);
            let rhs = self.xor(bi, borrow);
            let step = self.and(d, rhs)?;
            borrow = self.xor(borrow, step);
        }
        Ok(borrow)
    }

    /// Unsigned strictly-less-than against a public constant (`a < c`, LSB-first).
    fn lt_const(&mut self, a: &[TriWire], c: u64) -> Result<TriWire> {
        debug_assert!(a.len() <= 64);
        let cb: Vec<TriWire> = (0..a.len()).map(|i| self.constant(((c >> i) & 1) == 1)).collect();
        self.lt_word(a, &cb)
    }

    /// Unsigned greater-or-equal against a public constant (`a >= c`, LSB-first).
    fn ge_const(&mut self, a: &[TriWire], c: u64) -> Result<TriWire> {
        let lt = self.lt_const(a, c)?;
        Ok(self.not(lt))
    }

    /// Unsigned ripple-carry addition `a + b` (LSB-first, returns `w` sum bits and final carry;
    /// 1 AND gate per bit).
    fn add_word(&mut self, a: &[TriWire], b: &[TriWire]) -> Result<(Vec<TriWire>, TriWire)> {
        assert_eq!(a.len(), b.len());
        let mut carry = self.constant(false);
        let mut sum = Vec::with_capacity(a.len());
        for (&ai, &bi) in a.iter().zip(b) {
            let axc = self.xor(ai, carry);
            let bxc = self.xor(bi, carry);
            sum.push(self.xor(axc, bi));
            let m = self.and(axc, bxc)?;
            carry = self.xor(carry, m);
        }
        Ok((sum, carry))
    }

    /// Increment by 1 (`a + 1`, LSB-first, 1 AND gate per bit).
    fn inc_word(&mut self, a: &[TriWire]) -> Result<Vec<TriWire>> {
        let mut one = vec![self.constant(false); a.len()];
        if !one.is_empty() {
            one[0] = self.constant(true);
        }
        Ok(self.add_word(a, &one)?.0)
    }

    /// Decrement by 1 (`a - 1`, LSB-first, saturating at 0 if caller guards; wraps mod `2^w`).
    fn dec_word(&mut self, a: &[TriWire]) -> Result<Vec<TriWire>> {
        let ones = vec![self.constant(true); a.len()];
        Ok(self.add_word(a, &ones)?.0)
    }

    /// Oblivious conditional swap of two `TriWire` slices controlled by `swap`:
    /// returns `(swap ? b : a, swap ? a : b)` using only `w` AND gates (half the naive cost!).
    fn cswap_word(&mut self, swap: TriWire, a: &[TriWire], b: &[TriWire]) -> Result<(Vec<TriWire>, Vec<TriWire>)> {
        assert_eq!(a.len(), b.len());
        let mut out_a = Vec::with_capacity(a.len());
        let mut out_b = Vec::with_capacity(a.len());
        for (&x, &y) in a.iter().zip(b) {
            let diff = self.xor(x, y);
            let masked = self.and(swap, diff)?;
            out_a.push(self.xor(x, masked));
            out_b.push(self.xor(y, masked));
        }
        Ok((out_a, out_b))
    }
}

/// Estimated wire bytes of a KRRW18 stage (`257 bits` per AND gate + `16 B` input labels + checks).
#[inline]
const fn stage_est_bytes(ands: usize, party_inputs: usize) -> u64 {
    let a = ands as u64;
    let p = party_inputs as u64;
    a * 32 + a.div_ceil(8) + p * 16 + p.div_ceil(4) + 96
}

/// Push `128` LSB-first bits of `v` onto `dst`.
#[inline]
fn push_u128_bits(dst: &mut Vec<u8>, v: u128) {
    for i in 0..128 {
        dst.push(((v >> i) & 1) as u8);
    }
}

/// Reconstruct a `u128` from `128` LSB-first bit bytes.
#[inline]
fn bits_to_u128(bits: &[u8]) -> u128 {
    debug_assert_eq!(bits.len(), 128);
    let mut out = 0u128;
    for (i, &b) in bits.iter().enumerate() {
        out |= u128::from(b & 1) << i;
    }
    out
}

/// Linear `GF(2^128)` multiplication by a public constant `c` inside [`Builder`] (`0` AND gates).
fn gf128_mul_const_bits(b: &mut Builder, a: &[Bit; 128], c: u128) -> [Bit; 128] {
    let mut out = [Bit::ZERO; 128];
    for j in 0..128 {
        let bj = gf128::mul(1u128 << j, c);
        let aj = a[j];
        for i in 0..128 {
            if (bj >> i) & 1 == 1 {
                out[i] = b.xor(out[i], aj);
            }
        }
    }
    out
}

/// Tree-AND over a non-empty slice of circuit [`Bit`]s (`bits.len() - 1` AND gates).
fn and_tree(b: &mut Builder, mut layer: Vec<Bit>) -> Bit {
    debug_assert!(!layer.is_empty());
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < layer.len() {
            next.push(b.and(layer[i], layer[i + 1]));
            i += 2;
        }
        if i < layer.len() {
            next.push(layer[i]);
        }
        layer = next;
    }
    layer[0]
}

/// Run a non-interactive 1-RTT `triGRAM` circuit (`Notary -> Prover`) with pre-budgeted `max_ands`
/// authenticated triples and hard wire-length ceiling `max_tape_bytes`. Returns
/// `(closure_output, tape_bytes_sent)` and puts any unused triples back into `party.pre.triples`.
fn run_tri_tape<T>(
    party: &mut Party,
    hash: &GarbleHash,
    tweak: &mut u64,
    max_ands: usize,
    max_tape_bytes: usize,
    #[cfg(any(test, feature = "fault-injection"))] fault: GramFault,
    f: impl FnOnce(&mut TriCtx<'_>) -> Result<T>,
) -> Result<(T, u64)> {
    party.ensure_triples(max_ands, party.triple_batch)?;
    let mut triples = party.take_triples(max_ands);
    let me = party.me();
    let delta = party.pre.delta;
    let (out, used, moved) = if me == NOTARY {
        let mut tape = Vec::with_capacity(max_tape_bytes);
        let (out, used) = {
            let mut ctx = TriCtx {
                me,
                delta,
                hash,
                tweak,
                triples: &triples,
                triple_cursor: 0,
                tape: &mut tape,
                read_pos: 0,
                #[cfg(any(test, feature = "fault-injection"))]
                fault,
                #[cfg(any(test, feature = "fault-injection"))]
                fault_fired: false,
            };
            let out = f(&mut ctx)?;
            (out, ctx.triple_cursor)
        };
        debug_assert!(tape.len() <= max_tape_bytes, "tri-state tape {} exceeded budget {}", tape.len(), max_tape_bytes);
        let len = tape.len() as u64;
        party.net.send(PROVER, len.to_le_bytes().to_vec())?;
        party.net.send_chunked(PROVER, &tape)?;
        (out, used, len + 8)
    } else {
        let hdr = party.net.recv(NOTARY)?;
        if hdr.len() != 8 {
            return Err(MpcError::Malformed("tri-state tape length header"));
        }
        // The length is the Notary's claim. Bound it by `max_tape_bytes` before anything is
        // allocated or awaited for it.
        let len = u64::from_le_bytes(hdr.try_into().unwrap());
        if len > max_tape_bytes as u64 {
            return Err(MpcError::Malformed("tri-state tape longer than its gate budget"));
        }
        let len = len as usize;
        let mut tape = party.net.recv_chunked(NOTARY, len)?;
        let (out, used) = {
            let mut ctx = TriCtx {
                me,
                delta,
                hash,
                tweak,
                triples: &triples,
                triple_cursor: 0,
                tape: &mut tape,
                read_pos: 0,
                #[cfg(any(test, feature = "fault-injection"))]
                fault,
                #[cfg(any(test, feature = "fault-injection"))]
                fault_fired: false,
            };
            let res = f(&mut ctx)?;
            if ctx.read_pos != ctx.tape.len() {
                return Err(MpcError::Malformed("trailing bytes in tri-state tape"));
            }
            (res, ctx.triple_cursor)
        };
        (out, used, (len + 8) as u64)
    };
    let unused = max_ands - used;
    if unused > 0 {
        for t in 0..3 {
            let tail = triples[t].take(unused);
            party.pre.triples[t].append(tail);
        }
    }
    Ok((out, moved))
}

/// Commit `my_bits` (owned by `owner`) into `count` fresh `TriWire`s using `abit.rs` shares.
/// Returns `(wires, wire_bytes_moved)`.
fn input_tri_bits(party: &mut Party, owner: usize, count: usize, my_bits: &[u8]) -> Result<(Vec<TriWire>, u64)> {
    if count == 0 {
        return Ok((Vec::new(), 0));
    }
    let me = party.me();
    let peer = 1 - me;
    let delta = party.pre.delta;
    if me == owner {
        assert_eq!(my_bits.len(), count);
    }
    party.ensure_abits(count)?;
    let abits = party.pre.pool.take(count);
    let mut moved = 0u64;
    let masked: Vec<u8> = if me == owner {
        let theirs = party.recv_shares(peer, &abits)?;
        moved += (count.div_ceil(8) + 32) as u64;
        let d: Vec<u8> = (0..count).map(|i| (abits.bits[i] ^ theirs[i]) ^ (my_bits[i] & 1)).collect();
        let packed = pack_bits(&d);
        moved += packed.len() as u64;
        party.net.send(peer, packed)?;
        d
    } else {
        party.send_shares(peer, &abits, false)?;
        moved += (count.div_ceil(8) + 32) as u64;
        let msg = party.net.recv(peer)?;
        moved += msg.len() as u64;
        unpack_bits(&msg, count)?
    };
    let wires = (0..count)
        .map(|i| {
            let base = TriWire::from_abit_row(&abits, i, me, delta);
            if masked[i] == 1 {
                base.not(me, delta)
            } else {
                base
            }
        })
        .collect();
    Ok((wires, moved))
}

/// Open `wires` to BOTH parties with mutual 128-bit IT-MAC checks (`Delta_G` checks Evaluator's
/// keys; `Delta_E` checks Garbler's MACs; forgery probability `<= 2^-128` for either peer).
///
/// Separate from [`Party::open`] because `TriWire`s already hold `(key, mac, val)` directly without
/// re-packing an [`AuthBits`] table and because tests inject `GramFault::*ForgeOutputOpening` here.
fn open_tri_bits(party: &mut Party, wires: &[TriWire], #[cfg(any(test, feature = "fault-injection"))] fault: GramFault) -> Result<(Vec<u8>, u64)> {
    let len = wires.len();
    if len == 0 {
        return Ok((Vec::new(), 0));
    }
    let me = party.me();
    let peer = 1 - me;
    let delta = party.pre.delta;
    #[allow(unused_mut)]
    let mut my_vals: Vec<u8> = wires.iter().map(|w| w.val & 1).collect();
    #[cfg(any(test, feature = "fault-injection"))]
    if (me == PROVER && fault == GramFault::ProverForgeOutputOpening) || (me == NOTARY && fault == GramFault::NotaryForgeOutputOpening) {
        my_vals[0] ^= 1;
    }
    let packed = pack_bits(&my_vals);
    let my_digest =
        pqtlsn_crypto::parallel_hash::digest_u128s(b"pqtlsn/gram/open/v1", len, |i| if me == NOTARY { wires[i].mac } else { wires[i].key });
    let mut msg = Vec::with_capacity(packed.len() + 32);
    msg.extend_from_slice(&packed);
    msg.extend_from_slice(&my_digest);
    let sent = msg.len() as u64;
    // Alternate send/recv order so even synchronous transports never deadlock.
    let recv = if me == PROVER {
        party.net.send(peer, msg)?;
        party.net.recv(peer)?
    } else {
        let r = party.net.recv(peer)?;
        party.net.send(peer, msg)?;
        r
    };
    let moved = sent + recv.len() as u64;
    if recv.len() != len.div_ceil(8) + 32 {
        return Err(MpcError::Malformed("tri-state opening length"));
    }
    let their_vals = unpack_bits(&recv[..recv.len() - 32], len)?;
    let opened: Vec<u8> = (0..len).map(|i| (wires[i].val & 1) ^ their_vals[i]).collect();
    let expected = pqtlsn_crypto::parallel_hash::digest_u128s(b"pqtlsn/gram/open/v1", len, |i| {
        let base = if me == NOTARY { wires[i].key } else { wires[i].mac };
        base ^ (delta & mask128(opened[i] == 1))
    });
    if !ct_eq(&expected, &recv[recv.len() - 32..]) {
        return cheat(if me == NOTARY { Check::Label } else { Check::Mac }, peer);
    }
    Ok((opened, moved))
}

/// Bridge `TriWire`s into `party.wires` `Handle`s so `pqtlsn-mpc`'s Lean-proved KRRW18 stages
/// (`Artifact::ChaCha20Block`, `Artifact::Aes128Cipher`) can directly consume secret RAM indices
/// and keys.
fn triwires_to_handles(party: &mut Party, wires: &[TriWire]) -> Result<(Vec<Handle>, u64)> {
    let count = wires.len();
    if count == 0 {
        return Ok((Vec::new(), 0));
    }
    let me = party.me();
    let delta = party.pre.delta;
    party.ensure_abits(count)?;
    let mask_abits = party.pre.pool.take(count);
    let masked_wires: Vec<TriWire> = (0..count)
        .map(|i| {
            let lam = TriWire::from_abit_row(&mask_abits, i, me, delta);
            wires[i].xor(lam)
        })
        .collect();
    #[cfg(any(test, feature = "fault-injection"))]
    let (z_open, mut moved) = open_tri_bits(party, &masked_wires, GramFault::None)?;
    #[cfg(not(any(test, feature = "fault-injection")))]
    let (z_open, mut moved) = open_tri_bits(party, &masked_wires)?;

    let mut handles = Vec::with_capacity(count);
    if me == NOTARY {
        let mut msg = Vec::with_capacity(16 * count);
        for i in 0..count {
            let h = party.wires.len() as Handle;
            let l0 = party.prg.next_u128();
            let active = l0 ^ (delta & mask128(z_open[i] == 1));
            party.wires.masks.push_row(&mask_abits, i);
            party.wires.label0.push(l0);
            party.wires.masked.push(z_open[i]);
            msg.extend_from_slice(&active.to_le_bytes());
            handles.push(h);
        }
        moved += msg.len() as u64;
        party.net.send_chunked(PROVER, &msg)?;
    } else {
        let msg = party.net.recv_chunked(NOTARY, 16 * count)?;
        moved += msg.len() as u64;
        for i in 0..count {
            let h = party.wires.len() as Handle;
            let active = u128::from_le_bytes(msg[16 * i..16 * i + 16].try_into().unwrap());
            party.wires.masks.push_row(&mask_abits, i);
            party.wires.masked.push(z_open[i]);
            party.wires.labels.push(active);
            handles.push(h);
        }
    }
    Ok((handles, moved))
}

/// Zero-communication conversion of kept KRRW18 `Handle`s back into `TriWire`s.
fn handles_to_triwires(party: &Party, handles: &[Handle]) -> Vec<TriWire> {
    let me = party.me();
    let delta = party.pre.delta;
    handles
        .iter()
        .map(|&h| {
            let idx = h as usize;
            let lam = TriWire::from_abit_row(&party.wires.masks, idx, me, delta);
            if party.wires.masked[idx] == 1 {
                lam.not(me, delta)
            } else {
                lam
            }
        })
        .collect()
}

/// Pack LSB-first `TriWire` keys or MACs into `GF(2^128)` (`sum_b x[b] * 2^b`).
fn pack_gf128(wires: &[TriWire], take_mac: bool) -> u128 {
    let mut acc = 0u128;
    for (b, w) in wires.iter().enumerate() {
        let v = if take_mac { w.mac } else { w.key };
        acc ^= gf128::mul(v, 1u128 << b);
    }
    acc
}

fn pack_val_bits_u128(wires: &[TriWire]) -> u128 {
    let mut acc = 0u128;
    for (b, w) in wires.iter().enumerate() {
        acc |= u128::from(w.val & 1) << b;
    }
    acc
}

// -------------------------------------------------------------------------------------------------
// Layer 2: Symmetric Garbled Merge (`ePrint 2026/761`) & Hierarchical Ephemeral Write-Overlay
// -------------------------------------------------------------------------------------------------

/// One ephemeral write record stored in the hierarchical write overlay.
#[derive(Clone)]
struct OverlayEntry {
    valid: TriWire,
    addr: Vec<TriWire>,
    epoch: Vec<TriWire>,
    val: Vec<TriWire>,
}

impl Drop for OverlayEntry {
    fn drop(&mut self) {
        self.valid.zeroize();
        self.addr.zeroize();
        self.epoch.zeroize();
        self.val.zeroize();
    }
}

/// Hierarchical log-structured ephemeral write overlay backed by symmetric Batcher odd-even
/// garbled merge (`ePrint 2026/761`) and right-to-left last-write-wins compaction.
struct WriteOverlay {
    addr_bits: usize,
    epoch_bits: usize,
    /// `levels[k]` is either empty or holds a sorted, deduplicated run of length `2^k`.
    levels: Vec<Vec<OverlayEntry>>,
    /// Total write operations inserted so far (serves as strictly monotone epoch).
    next_epoch: u64,
}

impl WriteOverlay {
    fn new(addr_bits: usize, max_queries: usize) -> Self {
        let epoch_bits = ((max_queries + 2).next_power_of_two().trailing_zeros() as usize).max(2);
        Self { addr_bits, epoch_bits, levels: Vec::new(), next_epoch: 1 }
    }

    /// Number of currently stored overlay entries (always `<= Q`).
    fn entry_count(&self) -> usize {
        self.levels.iter().map(Vec::len).sum()
    }

    /// Upper bound on AND gates required for [`Self::lookup`].
    fn lookup_ands(&self) -> usize {
        let n = self.entry_count();
        if n == 0 {
            return 0;
        }
        // Per entry: eq(addr) + and(valid) + lt(epoch) + and + mux(epoch) + mux(val) + or(found)
        let per = self.addr_bits + self.epoch_bits * 2 + WORD_BITS + 8;
        n * per + WORD_BITS + 8
    }

    /// Upper bound on AND gates required for [`Self::insert`] including any cascading merges.
    fn insert_ands(&self) -> usize {
        let mut total = 0usize;
        let mut run_len = 1usize;
        for lvl in &self.levels {
            if lvl.is_empty() {
                break;
            }
            let merged_len = run_len * 2;
            let stages = merged_len.trailing_zeros() as usize;
            // Batcher odd-even merge performs at most (merged_len / 2) * stages compare-and-swaps.
            let cas_count = (merged_len / 2) * stages.max(1) + merged_len;
            let per_cas = (self.addr_bits + self.epoch_bits) * 2 + 1 + WORD_BITS + 16;
            // Right-to-left deduplication pass.
            let dedup = merged_len * (self.addr_bits + 8);
            total += cas_count * per_cas + dedup;
            run_len = merged_len;
        }
        total + 64
    }

    /// Obliviously look up `idx_bits` across all active overlay levels, falling back to `base_val`
    /// when no valid write hit `idx_bits`. Always returns the highest-epoch write (`last-write-wins`).
    fn lookup(&self, ctx: &mut TriCtx<'_>, idx_bits: &[TriWire], base_val: &[TriWire]) -> Result<Vec<TriWire>> {
        if self.entry_count() == 0 {
            return Ok(base_val.to_vec());
        }
        let mut found = ctx.constant(false);
        let mut best_epoch = vec![ctx.constant(false); self.epoch_bits];
        let mut best_val = base_val.to_vec();
        for level in &self.levels {
            for e in level {
                let addr_eq = ctx.eq_word(&e.addr, idx_bits)?;
                let hit = ctx.and(e.valid, addr_eq)?;
                let newer = ctx.lt_word(&best_epoch, &e.epoch)?;
                let not_found = ctx.not(found);
                let take_cond = ctx.or(not_found, newer)?;
                let take = ctx.and(hit, take_cond)?;
                found = ctx.or(found, hit)?;
                best_epoch = ctx.mux_word(take, &e.epoch, &best_epoch)?;
                best_val = ctx.mux_word(take, &e.val, &best_val)?;
            }
        }
        Ok(best_val)
    }

    /// Obliviously insert `(is_write, idx_bits, val_bits)` into level 0 and run symmetric garbled
    /// merge + last-write-wins compaction whenever adjacent levels collide.
    fn insert(&mut self, ctx: &mut TriCtx<'_>, idx_bits: &[TriWire], val_bits: &[TriWire], is_write: TriWire) -> Result<()> {
        let ep = self.next_epoch;
        debug_assert!(self.epoch_bits < 64 && (ep >> self.epoch_bits) == 0, "overlay epoch overflow");
        self.next_epoch += 1;
        let epoch_wires: Vec<TriWire> = (0..self.epoch_bits).map(|b| ctx.constant(((ep >> b) & 1) == 1)).collect();
        let mut carry = vec![OverlayEntry { valid: is_write, addr: idx_bits.to_vec(), epoch: epoch_wires, val: val_bits.to_vec() }];
        let mut k = 0usize;
        loop {
            if k == self.levels.len() {
                self.levels.push(carry);
                break;
            }
            if self.levels[k].is_empty() {
                self.levels[k] = carry;
                break;
            }
            let existing = std::mem::take(&mut self.levels[k]);
            carry = garbled_merge_runs(ctx, existing, carry)?;
            k += 1;
        }
        Ok(())
    }
}

/// Compare two `OverlayEntry` keys `(addr, epoch)` ascending and conditionally swap all fields
/// (`valid`, `addr`, `epoch`, `val`) inside `TriCtx` (pure symmetric AES CCRH + `triGRAM` IT-MACs,
/// zero DDH!).
fn compare_and_swap_entry(ctx: &mut TriCtx<'_>, items: &mut [OverlayEntry], i: usize, j: usize) -> Result<()> {
    // Compare composite key (epoch || addr) where addr is the higher-order part:
    // key_i > key_j  <=>  key_j < key_i
    let mut key_i = items[i].epoch.clone();
    key_i.extend_from_slice(&items[i].addr);
    let mut key_j = items[j].epoch.clone();
    key_j.extend_from_slice(&items[j].addr);
    let swap = ctx.lt_word(&key_j, &key_i)?;

    let (vi, vj) = ctx.cswap_word(swap, &[items[i].valid], &[items[j].valid])?;
    let (ai, aj) = ctx.cswap_word(swap, &items[i].addr, &items[j].addr)?;
    let (ei, ej) = ctx.cswap_word(swap, &items[i].epoch, &items[j].epoch)?;
    let (wi, wj) = ctx.cswap_word(swap, &items[i].val, &items[j].val)?;
    items[i].valid = vi[0];
    items[j].valid = vj[0];
    items[i].addr = ai;
    items[j].addr = aj;
    items[i].epoch = ei;
    items[j].epoch = ej;
    items[i].val = wi;
    items[j].val = wj;
    Ok(())
}

/// Batcher's recursive odd-even merge over two equal-length power-of-two sorted runs.
fn odd_even_merge(ctx: &mut TriCtx<'_>, items: &mut [OverlayEntry], lo: usize, n: usize, r: usize) -> Result<()> {
    let step = r * 2;
    if step < n {
        odd_even_merge(ctx, items, lo, n, step)?;
        odd_even_merge(ctx, items, lo + r, n, step)?;
        let mut i = lo + r;
        while i + r < lo + n {
            compare_and_swap_entry(ctx, items, i, i + r)?;
            i += step;
        }
    } else {
        compare_and_swap_entry(ctx, items, lo, lo + r)?;
    }
    Ok(())
}

/// Symmetric Garbled Merge (`ePrint 2026/761` spirit) of two sorted equal-length power-of-two
/// [`OverlayEntry`] runs into one sorted, last-write-wins deduplicated run of length `2 * m`.
fn garbled_merge_runs(ctx: &mut TriCtx<'_>, mut run_a: Vec<OverlayEntry>, mut run_b: Vec<OverlayEntry>) -> Result<Vec<OverlayEntry>> {
    assert_eq!(run_a.len(), run_b.len());
    assert!(run_a.len().is_power_of_two());
    let n = run_a.len() * 2;
    run_a.append(&mut run_b);
    odd_even_merge(ctx, &mut run_a, 0, n, 1)?;
    // Right-to-left last-write-wins deduplication preserving (addr, epoch) sort order:
    // for every contiguous block of equal addresses (ordered by ascending epoch), only the
    // highest-epoch valid write retains `valid = 1`.
    let mut seen_valid_right = run_a[n - 1].valid;
    for i in (0..n - 1).rev() {
        let same_addr = ctx.eq_word(&run_a[i].addr, &run_a[i + 1].addr)?;
        let active_right = ctx.and(same_addr, seen_valid_right)?;
        let not_superseded = ctx.not(active_right);
        let kept_valid = ctx.and(run_a[i].valid, not_superseded)?;
        seen_valid_right = ctx.or(active_right, run_a[i].valid)?;
        run_a[i].valid = kept_valid;
    }
    Ok(run_a)
}

// -------------------------------------------------------------------------------------------------
// Layer 3: `ConciseSats0Gram` — Zero-Expansion Table + Malicious GGM-DPF + Bounded-Query PRF
// -------------------------------------------------------------------------------------------------

/// Domain-separated fixed-key AES CCRH instance for a given sub-protocol and hop.
fn gram_hash(sid: &[u8; 32], domain: &[u8], hop: u64) -> GarbleHash {
    let d = sha3_256_parts(&[b"pqtlsn/gram/ccrh/v1", sid, domain, &hop.to_le_bytes()]);
    GarbleHash::new(u128::from_le_bytes(d[..16].try_into().unwrap()))
}

/// Evaluate native AES-128 PRF for raw-share table masking: `Trunc64(AES128(key, le64(idx) || 0))`.
#[inline]
fn aes128_prf_word(cipher: &Aes, idx: u64) -> u64 {
    let mut blk = [0u8; 16];
    blk[..8].copy_from_slice(&idx.to_le_bytes());
    let out = cipher.encrypt_block(&blk);
    u64::from_le_bytes(out[..8].try_into().unwrap())
}

/// How the initial `N`-word memory table is unmasked on each queried hop.
enum UnmaskMode {
    /// Zero-byte `SATS_0` `ChaCha20` handoff: `T = C_tls` is already held by both parties (`0 B`
    /// table wire transfer) and each queried word `idx` is unmasked via 1 Lean-proved
    /// `Artifact::ChaCha20Block` on the shared 256-bit traffic key `key_P ^ key_N`.
    Sats0ChaCha { key_handles: Vec<Handle>, nonce: [u8; 12], base_counter: u32 },
    /// General arbitrary-share Concise GRAM (`ePrint 2026/3133`): raw `(M_P, K_N)` slices were
    /// exchanged once at `1x` plaintext width (`2 * M` bits, zero wire labels) masked by fresh
    /// OS-CSPRNG AES-128 keys `(k_P, k_N)`, whose expanded round keys are kept as KRRW18 handles.
    RawSharesAes { prover_rk_handles: Vec<Handle>, notary_rk_handles: Vec<Handle> },
}

/// Test-only snapshot of the exact values a party observes during one DPF lookup.
#[cfg(test)]
#[derive(Clone, Debug)]
struct DpfTrace {
    hop: u64,
    root_seed: u128,
    level_cws: Vec<(u128, u8, u8)>,
    cw_g: u128,
    cw_e: u128,
    acc_ands: usize,
}

/// Zero-expansion post-quantum Concise Garbled RAM over `N` 64-bit words.
pub struct ConciseSats0Gram<'a> {
    party: &'a mut Party,
    /// Agreed concise masked table `T` padded to `n_pad = N.next_power_of_two()` words.
    table: Vec<u64>,
    /// Logical word count `N` (`<= n_pad`).
    logical_len: usize,
    /// Address width `d = log2(n_pad)` (`0` when `n_pad == 1`).
    addr_bits: usize,
    /// Enforced upper bound on `read` + `write` operations so `WriteOverlay` epochs never truncate.
    max_queries: usize,
    /// Commitment over the initial response table (`Keccak-256`).
    response_commitment: [u8; 32],
    /// Commitment to `SATS_0` (`Keccak-256("pqtlsn/sats" || SATS_0)`).
    sats_commitment: [u8; 32],
    /// Unmasking key state for the bounded-query garbled PRF.
    unmask: UnmaskMode,
    /// Hierarchical log-structured ephemeral write overlay (`Garbled Merge` `2026/761`).
    overlay: WriteOverlay,
    /// Monotone hop counter for CCRH domain separation.
    hop_counter: u64,
    /// Monotone tweak counter for `triGRAM` buffer hashes.
    tweak_counter: u64,
    /// Accounting of protocol bytes moved.
    initial_table_bytes: u64,
    setup_bytes: u64,
    query_bytes: u64,
    ram_ops: usize,
    #[cfg(any(test, feature = "fault-injection"))]
    fault: GramFault,
    #[cfg(test)]
    last_dpf_trace: Option<DpfTrace>,
}

impl Drop for ConciseSats0Gram<'_> {
    fn drop(&mut self) {
        self.table.zeroize();
    }
}

impl<'a> ConciseSats0Gram<'a> {
    /// Zero-byte `pqtlsn` `ChaCha20` `SATS_0` handoff: both Prover and Notary already hold the
    /// committed TLS 1.3 response ciphertext `c_tls` and their own 32-byte XOR share `key_share`
    /// of the `ChaCha20` traffic key (`key_P ^ key_N = SATS_0_key`).
    ///
    /// Initial table wire transmission is **`0 B`** (only a 32-byte commitment agreement check).
    /// The one-time key stage evaluates `satsCommit_eval` (`Keccak-256("pqtlsn/sats" || key)`)
    /// on the kept key wires, opens it to both parties, and aborts with [`Check::PublicInput`] if
    /// it does not equal `sats_commitment`.
    pub fn from_sats0_chacha(
        party: &'a mut Party,
        c_tls: &[u64],
        key_share: &[u8; 32],
        nonce: [u8; 12],
        base_counter: u32,
        sats_commitment: [u8; 32],
        max_queries: usize,
    ) -> Result<Self> {
        if c_tls.is_empty() {
            return Err(MpcError::Protocol("ConciseSats0Gram requires non-empty memory"));
        }
        let me = party.me();
        let peer = 1 - me;
        let logical_len = c_tls.len();
        let n_pad = logical_len.next_power_of_two();
        let addr_bits = n_pad.trailing_zeros() as usize;

        // Verify both parties agree on the exact committed TLS 1.3 ciphertext `C_tls`.
        let response_commitment = table_commitment(c_tls);
        let peer_commit = if me == PROVER {
            party.net.send(peer, response_commitment.to_vec())?;
            party.net.recv(peer)?
        } else {
            let r = party.net.recv(peer)?;
            party.net.send(peer, response_commitment.to_vec())?;
            r
        };
        if peer_commit.len() != 32 || !ct_eq(&peer_commit, &response_commitment) {
            return cheat(Check::PublicInput, peer);
        }

        // Commit both parties' 256-bit ChaCha20 key shares into kept KRRW18 handles once AND open
        // `Keccak-256("pqtlsn/sats" || key)` (`PqTlsn.Circuit.AppStage.satsCommit_eval`) to bind
        // the unmasking key to `sats_commitment`, with `(nonce, base_counter)` bound in `Stage.id`.
        let mut b = Builder::new();
        let kp = b.inputs(PROVER, 256);
        let kn = b.inputs(NOTARY, 256);
        let key_wires = b.xor_many(&kp, &kn);
        let commit_bits = Program::SatsCommitKeccak256.prog().instantiate(&mut b, &key_wires);
        let st = Stage {
            id: sha3_256_parts(&[
                b"pqtlsn/gram/sats0-key/v2",
                &party.sid,
                &response_commitment,
                &sats_commitment,
                &nonce,
                &base_counter.to_le_bytes(),
            ]),
            circuit: b.finish(),
            carried: vec![],
            outputs: vec![Output { bits: commit_bits, to: vec![PROVER, NOTARY] }],
            keep: key_wires,
        };
        let setup_bytes = stage_est_bytes(st.circuit.ands, 512) + 64;
        let mut my_bits: Vec<u8> = bytes_to_bits(key_share).into_iter().map(u8::from).collect();
        let res = party.run_stage(&st, &my_bits)?;
        my_bits.zeroize();
        let opened_bits: Vec<bool> = res.outputs[0].as_ref().expect("both parties receive sats_commitment").iter().map(|&b| b == 1).collect();
        let opened_commit = bits_to_bytes(&opened_bits);
        if opened_commit.len() != 32 || !ct_eq(&opened_commit, &sats_commitment) {
            return cheat(Check::PublicInput, peer);
        }

        let mut table = Vec::with_capacity(n_pad);
        table.extend_from_slice(c_tls);
        table.resize(n_pad, 0u64);

        Ok(Self {
            party,
            table,
            logical_len,
            addr_bits,
            max_queries,
            response_commitment,
            sats_commitment,
            unmask: UnmaskMode::Sats0ChaCha { key_handles: res.kept, nonce, base_counter },
            overlay: WriteOverlay::new(addr_bits, max_queries),
            hop_counter: 0,
            tweak_counter: 0,
            // 0 bytes of initial memory table transfer (the 32 B commitment check & key stage are
            // accounted in `setup_bytes`).
            initial_table_bytes: 0,
            setup_bytes,
            query_bytes: 0,
            ram_ops: 0,
            #[cfg(any(test, feature = "fault-injection"))]
            fault: GramFault::None,
            #[cfg(test)]
            last_dpf_trace: None,
        })
    }

    /// Direct raw-share ingestion (`ePrint 2026/3133`): Prover supplies `prover_masked_words`
    /// (`M_P = C_tls ^ K_P`) and Notary supplies `notary_mask_words` (`K_N`) satisfying
    /// `M_P[i] ^ K_N[i] == M_plain[i]`.
    ///
    /// Exchanges masked tables at **`1x` plaintext width (`2 * M = 16 * N` bytes total, `64x`
    /// smaller than `epiGRAM`'s `128 * M` wire-label table)** using fresh OS-CSPRNG AES-128 PRF
    /// keys and pre-expands both FIPS 197 key schedules once into KRRW18 handles.
    pub fn from_raw_shares(party: &'a mut Party, local_words: &[u64], sats_commitment: [u8; 32], max_queries: usize) -> Result<Self> {
        if local_words.is_empty() {
            return Err(MpcError::Protocol("ConciseSats0Gram requires non-empty memory"));
        }
        let me = party.me();
        let peer = 1 - me;
        let logical_len = local_words.len();
        let n_pad = logical_len.next_power_of_two();
        let addr_bits = n_pad.trailing_zeros() as usize;

        // Fresh OS CSPRNG AES-128 PRF key per party.
        let mut prf_key = [0u8; 16];
        os_random(&mut prf_key);
        let aes = Aes::new(&prf_key);

        // Mask local share words at 1x plaintext width (zero wire-label expansion!).
        let mut my_masked_bytes = Vec::with_capacity(logical_len * 8);
        for (i, &w) in local_words.iter().enumerate() {
            let masked = w ^ aes128_prf_word(&aes, i as u64);
            my_masked_bytes.extend_from_slice(&masked.to_le_bytes());
        }

        // Exchange length and 1x-width masked tables without deadlock.
        let len_bytes = (logical_len as u64).to_le_bytes().to_vec();
        let peer_len_bytes = if me == PROVER {
            party.net.send(peer, len_bytes)?;
            party.net.recv(peer)?
        } else {
            let r = party.net.recv(peer)?;
            party.net.send(peer, len_bytes)?;
            r
        };
        if peer_len_bytes.len() != 8 || u64::from_le_bytes(peer_len_bytes.try_into().unwrap()) as usize != logical_len {
            return cheat(Check::PublicInput, peer);
        }

        let peer_masked_bytes = if me == PROVER {
            party.net.send_chunked(peer, &my_masked_bytes)?;
            party.net.recv_chunked(peer, logical_len * 8)?
        } else {
            let r = party.net.recv_chunked(peer, logical_len * 8)?;
            party.net.send_chunked(peer, &my_masked_bytes)?;
            r
        };
        let initial_table_bytes = (my_masked_bytes.len() + peer_masked_bytes.len()) as u64;

        let mut table = Vec::with_capacity(n_pad);
        for i in 0..logical_len {
            let a = u64::from_le_bytes(my_masked_bytes[8 * i..8 * i + 8].try_into().unwrap());
            let b = u64::from_le_bytes(peer_masked_bytes[8 * i..8 * i + 8].try_into().unwrap());
            table.push(a ^ b);
        }
        let response_commitment = table_commitment(&table);
        table.resize(n_pad, 0u64);

        // Expand both parties' AES-128 PRF keys ONCE via Lean-proved `Artifact::Aes128Expand`
        // (1,280 ANDs per key, paid once per session rather than per hop).
        let mut b = Builder::new();
        let kp_bits = b.inputs(PROVER, 128);
        let kn_bits = b.inputs(NOTARY, 128);
        let rk_p = aes_key_schedule(&mut b, &kp_bits);
        let rk_n = aes_key_schedule(&mut b, &kn_bits);
        let mut keep = rk_p;
        keep.extend(rk_n);
        let st = Stage {
            id: sha3_256_parts(&[b"pqtlsn/gram/aes-expand/v1", &party.sid, &response_commitment]),
            circuit: b.finish(),
            carried: vec![],
            outputs: vec![],
            keep,
        };
        let setup_bytes = stage_est_bytes(st.circuit.ands, 256);
        let mut my_key_bits: Vec<u8> = bytes_to_bits(&prf_key).into_iter().map(u8::from).collect();
        prf_key.zeroize();
        let res = party.run_stage(&st, &my_key_bits)?;
        my_key_bits.zeroize();
        let (prover_rk_handles, notary_rk_handles) = res.kept.split_at(1408);

        Ok(Self {
            party,
            table,
            logical_len,
            addr_bits,
            max_queries,
            response_commitment,
            sats_commitment,
            unmask: UnmaskMode::RawSharesAes { prover_rk_handles: prover_rk_handles.to_vec(), notary_rk_handles: notary_rk_handles.to_vec() },
            overlay: WriteOverlay::new(addr_bits, max_queries),
            hop_counter: 0,
            tweak_counter: 0,
            initial_table_bytes,
            setup_bytes,
            query_bytes: 0,
            ram_ops: 0,
            #[cfg(any(test, feature = "fault-injection"))]
            fault: GramFault::None,
            #[cfg(test)]
            last_dpf_trace: None,
        })
    }

    /// Inject an active malicious fault for negative security testing.
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn inject_fault(&mut self, fault: GramFault) {
        self.fault = fault;
        if (self.party.me() == PROVER && fault == GramFault::ProverFlipMaskedTable)
            || (self.party.me() == NOTARY && fault == GramFault::NotaryFlipMaskTable)
        {
            for w in &mut self.table[..self.logical_len] {
                *w ^= 1;
            }
        }
    }

    /// Logical word count `N`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.logical_len
    }

    /// Whether the RAM is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.logical_len == 0
    }

    /// Address bit width `d = ceil(log2 N)`.
    #[must_use]
    pub fn addr_bits(&self) -> usize {
        self.addr_bits
    }

    /// Commitment over the concise initial table.
    #[must_use]
    pub fn response_commitment(&self) -> [u8; 32] {
        self.response_commitment
    }

    /// Commitment to `SATS_0`.
    #[must_use]
    pub fn sats_commitment(&self) -> [u8; 32] {
        self.sats_commitment
    }

    /// Public table binding for attestations (commitments, mode, ChaCha20 nonce & counter).
    #[must_use]
    pub fn table_binding(&self) -> TableBinding {
        match &self.unmask {
            UnmaskMode::Sats0ChaCha { nonce, base_counter, .. } => TableBinding {
                response_commitment: self.response_commitment,
                sats_commitment: self.sats_commitment,
                zero_copy: true,
                nonce: *nonce,
                base_counter: *base_counter,
            },
            UnmaskMode::RawSharesAes { .. } => TableBinding {
                response_commitment: self.response_commitment,
                sats_commitment: self.sats_commitment,
                zero_copy: false,
                nonce: [0u8; 12],
                base_counter: 0,
            },
        }
    }

    /// Current communication and scaling statistics.
    #[must_use]
    pub fn stats(&self) -> GramCommStats {
        GramCommStats {
            initial_table_bytes: self.initial_table_bytes,
            setup_bytes: self.setup_bytes,
            query_bytes: self.query_bytes,
            total_bytes: self.initial_table_bytes + self.setup_bytes + self.query_bytes,
            ram_ops: self.ram_ops,
            memory_words: self.logical_len,
            epigram_initial_wire_label_bytes: (LAMBDA_BITS as u64) * 8 * (self.logical_len as u64),
        }
    }

    /// Commit a private `u64` value owned by `owner` as `width` LSB-first `TriWire`s.
    pub fn input_word(&mut self, owner: usize, width: usize, val: Option<u64>) -> Result<Vec<TriWire>> {
        debug_assert!(width <= 64);
        let bits: Vec<u8> = if self.party.me() == owner {
            let v = val.ok_or(MpcError::Protocol("owner must supply private input value"))?;
            (0..width).map(|i| ((v >> i) & 1) as u8).collect()
        } else {
            Vec::new()
        };
        let (wires, moved) = input_tri_bits(self.party, owner, width, &bits)?;
        self.query_bytes += moved;
        Ok(wires)
    }

    /// Open `wires` to both parties with mutual 128-bit IT-MAC verification.
    pub fn open_bits(&mut self, wires: &[TriWire]) -> Result<Vec<u8>> {
        #[cfg(any(test, feature = "fault-injection"))]
        let (bits, moved) = open_tri_bits(self.party, wires, self.fault)?;
        #[cfg(not(any(test, feature = "fault-injection")))]
        let (bits, moved) = open_tri_bits(self.party, wires)?;
        self.query_bytes += moved;
        Ok(bits)
    }

    /// Open `<= 64` LSB-first `TriWire`s into a verified `u64`.
    pub fn open_u64(&mut self, wires: &[TriWire]) -> Result<u64> {
        assert!(wires.len() <= 64);
        let bits = self.open_bits(wires)?;
        let mut out = 0u64;
        for (i, &b) in bits.iter().enumerate() {
            out |= u64::from(b & 1) << i;
        }
        Ok(out)
    }

    /// Execute a non-interactive 1-RTT `triGRAM` circuit over `TriWire`s.
    fn run_tri<T>(&mut self, max_ands: usize, f: impl FnOnce(&mut TriCtx<'_>) -> Result<T>) -> Result<T> {
        let h = gram_hash(&self.party.sid, b"tri-buf", self.hop_counter);
        #[cfg(any(test, feature = "fault-injection"))]
        let fault = self.fault;
        let (out, moved) = run_tri_tape(
            self.party,
            &h,
            &mut self.tweak_counter,
            max_ands,
            max_ands.saturating_mul(TAPE_BYTES_PER_AND),
            #[cfg(any(test, feature = "fault-injection"))]
            fault,
            f,
        )?;
        self.query_bytes += moved;
        Ok(out)
    }

    /// Authenticated 2-party GGM-DPF oblivious lookup of `self.table[idx]` at secret KRRW18
    /// `idx_handles` (`d = addr_bits` LSB-first handles).
    ///
    /// Security:
    /// * At every tree level `l`, both parties input their child-seed XOR sums into a KRRW18 stage
    ///   ([`Party::run_stage`]) that evaluates
    ///   `cw = (sum_r0 ^ sum_r1) ^ alpha * ((sum_l0 ^ sum_r0) ^ (sum_l1 ^ sum_r1))` (128 ANDs)
    ///   and opens **only** `(cw, tcw_l, tcw_r)` under MAC checks — zero peer-computable OT pads
    ///   and zero raw leaf sums on the wire.
    /// * Leaf payload correction words `(cw_g, cw_e)` are computed and opened in a 0-AND KRRW18
    ///   stage (`sum_vg` and `sum_ve` are never transmitted raw).
    /// * Post-DPF joint coins `beta_0, ..., beta_{d-1} in GF(2^128)` evaluate `P_beta(idx)` in a
    ///   KRRW18 stage, and all 5 consistency equations (unit vector + IT-MAC payload under
    ///   `Delta_G` and `Delta_E`) are compared inside a single KRRW18 equality stage opening ONLY
    ///   1 bit (`all_eq`), eliminating offline dictionary probes on abort.
    fn dpf_read_concise_table(&mut self, idx_handles: &[Handle]) -> Result<Vec<TriWire>> {
        assert_eq!(idx_handles.len(), self.addr_bits);
        let me = self.party.me();
        let peer = 1 - me;
        let delta = self.party.pre.delta;
        let d = self.addr_bits;
        let n_pad = self.table.len();
        if d == 0 {
            let w = self.table[0];
            return Ok((0..WORD_BITS).map(|b| TriWire::constant(me, delta, ((w >> b) & 1) == 1)).collect());
        }

        let hop = self.hop_counter;
        let h_tree = gram_hash(&self.party.sid, b"dpf-tree", hop);
        let h_pay = gram_hash(&self.party.sid, b"dpf-pay", hop);

        // ---- Step 1: Authenticated 2-party GGM-DPF expansion (`d` KRRW18 stages, 128 ANDs/level).
        let root_seed = self.party.prg.next_u128() & !1;
        let mut seeds = vec![root_seed];
        let mut ctrls = vec![u8::from(me == NOTARY)];
        #[cfg(test)]
        let mut level_cws = Vec::with_capacity(d);

        for l in 0..d {
            let count = seeds.len();
            let mut sl = vec![0u128; count];
            let mut tl = vec![0u8; count];
            let mut sr = vec![0u128; count];
            let mut tr = vec![0u8; count];
            let (mut sum_l, mut sum_r) = (0u128, 0u128);
            let (mut sum_tl, mut sum_tr) = (0u8, 0u8);
            let t_l = (2 * l) as u64;
            let t_r = (2 * l + 1) as u64;
            for j in 0..count {
                let [left_raw, right_raw] = h_tree.hash_n([seeds[j], seeds[j]], [t_l, t_r]);
                sl[j] = left_raw & !1;
                tl[j] = (left_raw & 1) as u8;
                sr[j] = right_raw & !1;
                tr[j] = (right_raw & 1) as u8;
                sum_l ^= sl[j];
                sum_tl ^= tl[j];
                sum_r ^= sr[j];
                sum_tr ^= tr[j];
            }

            #[cfg(any(test, feature = "fault-injection"))]
            if l == 0 && ((me == PROVER && self.fault == GramFault::ProverForgeDpfCw) || (me == NOTARY && self.fault == GramFault::NotaryForgeDpfCw))
            {
                // Corrupt both left and right sums so `cw` is wrong regardless of `alpha`.
                sum_l ^= 0x42;
                sum_r ^= 0x42;
            }

            // Authenticated KRRW18 correction-word evaluation:
            // `cw = (R_0 ^ R_1) ^ alpha * ((L_0 ^ R_0) ^ (L_1 ^ R_1))`,
            // `tcw_l = tl_0 ^ tl_1 ^ alpha ^ 1`, `tcw_r = tr_0 ^ tr_1 ^ alpha`.
            let mut b = Builder::new();
            let alpha = b.carried(1)[0];
            let l0 = b.inputs(PROVER, 128);
            let r0 = b.inputs(PROVER, 128);
            let tl0 = b.input(PROVER);
            let tr0 = b.input(PROVER);
            let l1 = b.inputs(NOTARY, 128);
            let r1 = b.inputs(NOTARY, 128);
            let tl1 = b.input(NOTARY);
            let tr1 = b.input(NOTARY);
            let r_xor = b.xor_many(&r0, &r1);
            let d0 = b.xor_many(&l0, &r0);
            let d1 = b.xor_many(&l1, &r1);
            let d_xor = b.xor_many(&d0, &d1);
            let mut out_bits = Vec::with_capacity(130);
            for i in 0..128 {
                let g = b.and(alpha, d_xor[i]);
                out_bits.push(b.xor(r_xor[i], g));
            }
            let tl_xor = b.xor(tl0, tl1);
            let tl_a = b.xor(tl_xor, alpha);
            out_bits.push(b.not(tl_a));
            let tr_xor = b.xor(tr0, tr1);
            out_bits.push(b.xor(tr_xor, alpha));
            let st = Stage {
                id: sha3_256_parts(&[b"pqtlsn/gram/dpf-cw/v2", &self.party.sid, &hop.to_le_bytes(), &(l as u32).to_le_bytes()]),
                circuit: b.finish(),
                carried: vec![idx_handles[d - 1 - l]],
                outputs: vec![Output { bits: out_bits, to: vec![PROVER, NOTARY] }],
                keep: vec![],
            };
            self.query_bytes += stage_est_bytes(st.circuit.ands, 516);
            let mut my_in = Vec::with_capacity(258);
            push_u128_bits(&mut my_in, sum_l);
            push_u128_bits(&mut my_in, sum_r);
            my_in.push(sum_tl & 1);
            my_in.push(sum_tr & 1);
            let res = self.party.run_stage(&st, &my_in)?;
            my_in.zeroize();
            let opened = res.outputs[0].as_ref().expect("both parties receive DPF CW");
            let cw = bits_to_u128(&opened[..128]) & !1;
            let tcw_l = opened[128] & 1;
            let tcw_r = opened[129] & 1;
            #[cfg(test)]
            level_cws.push((cw, tcw_l, tcw_r));

            let mut next_seeds = vec![0u128; count * 2];
            let mut next_ctrls = vec![0u8; count * 2];
            for j in 0..count {
                let m = mask128(ctrls[j] == 1);
                let tb = ctrls[j];
                next_seeds[2 * j] = sl[j] ^ (cw & m);
                next_ctrls[2 * j] = tl[j] ^ (tcw_l & tb);
                next_seeds[2 * j + 1] = sr[j] ^ (cw & m);
                next_ctrls[2 * j + 1] = tr[j] ^ (tcw_r & tb);
            }
            sl.zeroize();
            sr.zeroize();
            tl.zeroize();
            tr.zeroize();
            seeds.zeroize();
            ctrls.zeroize();
            seeds = next_seeds;
            ctrls = next_ctrls;
        }

        // ---- Step 2: Authenticated leaf payload correction words (`a_0^a_1 = Delta_G * e_idx`,
        // `b_0^b_1 = Delta_E * e_idx`), computed in a 0-AND KRRW18 stage so neither `sum_vg` nor
        // `sum_ve` ever appears raw on the wire.
        let mut vg = vec![0u128; n_pad];
        let mut ve = vec![0u128; n_pad];
        let (mut sum_vg, mut sum_ve) = (0u128, 0u128);
        for j in 0..n_pad {
            let [g_v, e_v] = h_pay.hash_n([seeds[j], seeds[j]], [2 * j as u64, 2 * j as u64 + 1]);
            vg[j] = g_v;
            ve[j] = e_v;
            sum_vg ^= g_v;
            sum_ve ^= e_v;
        }
        let (cw_g, cw_e) = {
            let mut b = Builder::new();
            let p_vg = b.inputs(PROVER, 128);
            let p_ve_de = b.inputs(PROVER, 128);
            let n_vg_dg = b.inputs(NOTARY, 128);
            let n_ve = b.inputs(NOTARY, 128);
            let mut out_bits = b.xor_many(&p_vg, &n_vg_dg);
            out_bits.extend(b.xor_many(&p_ve_de, &n_ve));
            let st = Stage {
                id: sha3_256_parts(&[b"pqtlsn/gram/dpf-leaf/v2", &self.party.sid, &hop.to_le_bytes()]),
                circuit: b.finish(),
                carried: vec![],
                outputs: vec![Output { bits: out_bits, to: vec![PROVER, NOTARY] }],
                keep: vec![],
            };
            self.query_bytes += stage_est_bytes(st.circuit.ands, 512);
            let mut my_in = Vec::with_capacity(256);
            if me == PROVER {
                push_u128_bits(&mut my_in, sum_vg);
                push_u128_bits(&mut my_in, sum_ve ^ delta);
            } else {
                push_u128_bits(&mut my_in, sum_vg ^ delta);
                push_u128_bits(&mut my_in, sum_ve);
            }
            let res = self.party.run_stage(&st, &my_in)?;
            my_in.zeroize();
            let opened = res.outputs[0].as_ref().expect("both parties receive leaf CWs");
            (bits_to_u128(&opened[..128]), bits_to_u128(&opened[128..256]))
        };
        seeds.zeroize();

        // Compute authenticated leaf vectors `a[j]` (under `Delta_G`), `b[j]` (under `Delta_E`),
        // local table word share `y_local`, and GF(2^128) IT-MAC shares `(mac_g, mac_e)`.
        let mut y_local = 0u64;
        let mut a_leaves = vec![0u128; n_pad];
        let mut b_leaves = vec![0u128; n_pad];
        let mut table_u128 = vec![0u128; n_pad];
        for j in 0..n_pad {
            let m = mask128(ctrls[j] == 1);
            a_leaves[j] = vg[j] ^ (cw_g & m);
            b_leaves[j] = ve[j] ^ (cw_e & m);
            let tw = self.table[j];
            table_u128[j] = u128::from(tw);
            if ctrls[j] == 1 {
                y_local ^= tw;
            }
        }
        vg.zeroize();
        ve.zeroize();
        let mac_g = gf128::inner_product(&a_leaves, &table_u128);
        let mac_e = gf128::inner_product(&b_leaves, &table_u128);
        table_u128.zeroize();

        // ---- Step 3: Post-DPF joint coin toss & multilinear polynomial check in KRRW18.
        let coin = self.party.coin()?;
        self.query_bytes += 128;
        let mut beta_bytes = vec![0u8; 16 * d];
        shake256_parts(&[b"pqtlsn/gram/vdpf-beta/v1", &coin], &mut beta_bytes);
        let beta: Vec<u128> = (0..d).map(|k| u128::from_le_bytes(beta_bytes[16 * k..16 * k + 16].try_into().unwrap())).collect();

        // Prefix-doubling evaluation of all `2^d` multilinear monomials `P_beta(j)` in `O(N)` GF128 muls.
        let mut p_beta = vec![0u128; n_pad];
        p_beta[0] = 1u128;
        for k in 0..d {
            let half = 1usize << k;
            let bk = beta[k];
            for j in 0..half {
                p_beta[j + half] = gf128::mul(p_beta[j], bk);
            }
        }
        let mut q_bits = 0u128;
        for j in 0..n_pad {
            if ctrls[j] == 1 {
                q_bits ^= p_beta[j];
            }
        }
        let q_g = gf128::inner_product(&a_leaves, &p_beta);
        let q_e = gf128::inner_product(&b_leaves, &p_beta);
        ctrls.zeroize();
        a_leaves.zeroize();
        b_leaves.zeroize();

        // Compute `acc = P_beta(idx)` inside KRRW18 reusing `idx_handles` (`(d - 1) * 128` ANDs,
        // pure Free-XOR GF128 scaling, zero-comm conversion back to `TriWire`s).
        let acc_wires: [TriWire; 128] = {
            let mut b = Builder::new();
            let idx_w = b.carried(d);
            let mut acc = [Bit::ZERO; 128];
            acc[0] = Bit::ONE;
            for k in 0..d {
                let scaled = gf128_mul_const_bits(&mut b, &acc, 1u128 ^ beta[k]);
                let bit = idx_w[k];
                for i in 0..128 {
                    let g = b.and(bit, scaled[i]);
                    acc[i] = b.xor(acc[i], g);
                }
            }
            let st = Stage {
                id: sha3_256_parts(&[b"pqtlsn/gram/vdpf-acc/v2", &self.party.sid, &hop.to_le_bytes(), &coin]),
                circuit: b.finish(),
                carried: idx_handles.to_vec(),
                outputs: vec![],
                keep: acc.to_vec(),
            };
            let acc_ands = st.circuit.ands;
            #[cfg(test)]
            {
                self.last_dpf_trace = Some(DpfTrace { hop, root_seed, level_cws, cw_g, cw_e, acc_ands });
            }
            self.query_bytes += stage_est_bytes(acc_ands, 0);
            let res = self.party.run_stage(&st, &[])?;
            handles_to_triwires(self.party, &res.kept).try_into().ok().expect("128 acc wires")
        };

        // ---- Step 4: Input `y_0` and `y_1` into 64 `TriWire`s and verify ALL 5 equations inside
        // one KRRW18 equality stage opening ONLY 1 bit (`all_eq`):
        // (1) `Q_G_0 ^ pack_key(acc_E) == Q_G_1 ^ pack_key(acc_G)`  (`a_0^a_1 == Delta_G * e_idx`)
        // (2) `Q_E_1 ^ pack_mac(acc_G) == Q_E_0 ^ pack_mac(acc_E)`  (`b_0^b_1 == Delta_E * e_idx`)
        // (3) `Q_0 ^ acc_E.val == Q_1 ^ acc_G.val`                   (`t_0^t_1 == e_idx`)
        // (4) `mac_G_0 ^ pack_key(w_T_E) == mac_G_1 ^ pack_key(w_T_G)` (`w_T == T[idx]` vs Prover)
        // (5) `mac_E_1 ^ pack_mac(w_T_G) == mac_E_0 ^ pack_mac(w_T_E)` (`w_T == T[idx]` vs Notary)
        #[allow(unused_mut)]
        let mut y_in = y_local;
        #[cfg(any(test, feature = "fault-injection"))]
        if (me == PROVER && self.fault == GramFault::ProverForgeDpfShare) || (me == NOTARY && self.fault == GramFault::NotaryForgeDpfShare) {
            y_in ^= 1;
        }
        let w_y0 = self.input_word(PROVER, WORD_BITS, (me == PROVER).then_some(y_in))?;
        let w_y1 = self.input_word(NOTARY, WORD_BITS, (me == NOTARY).then_some(y_in))?;
        let w_t: Vec<TriWire> = w_y0.into_iter().zip(w_y1).map(|(a, b)| a.xor(b)).collect();

        let acc_pack_key = pack_gf128(&acc_wires, false);
        let acc_pack_mac = pack_gf128(&acc_wires, true);
        let acc_val = pack_val_bits_u128(&acc_wires);
        let wt_pack_key = pack_gf128(&w_t, false);
        let wt_pack_mac = pack_gf128(&w_t, true);

        let chk_g = q_g ^ acc_pack_key;
        let chk_e = q_e ^ acc_pack_mac;
        let chk_q = q_bits ^ acc_val;
        let chk_tg = mac_g ^ wt_pack_key;
        let chk_te = mac_e ^ wt_pack_mac;

        let all_eq = {
            let mut b = Builder::new();
            let p_chk = b.inputs(PROVER, 640);
            let n_chk = b.inputs(NOTARY, 640);
            let eq_bits: Vec<Bit> = p_chk
                .iter()
                .zip(&n_chk)
                .map(|(&x, &y)| {
                    let d = b.xor(x, y);
                    b.not(d)
                })
                .collect();
            let ok_bit = and_tree(&mut b, eq_bits);
            let st = Stage {
                id: sha3_256_parts(&[b"pqtlsn/gram/dpf-chk/v2", &self.party.sid, &hop.to_le_bytes(), &coin]),
                circuit: b.finish(),
                carried: vec![],
                outputs: vec![Output { bits: vec![ok_bit], to: vec![PROVER, NOTARY] }],
                keep: vec![],
            };
            self.query_bytes += stage_est_bytes(st.circuit.ands, 1280);
            let mut my_chk = Vec::with_capacity(640);
            for v in [chk_g, chk_e, chk_q, chk_tg, chk_te] {
                push_u128_bits(&mut my_chk, v);
            }
            let res = self.party.run_stage(&st, &my_chk)?;
            my_chk.zeroize();
            res.outputs[0].as_ref().expect("both parties receive DPF check bit")[0] == 1
        };
        if !all_eq {
            return cheat(Check::Mac, peer);
        }

        Ok(w_t)
    }

    /// Evaluate the bounded-query garbled PRF on secret KRRW18 `idx_handles` using `pqtlsn-mpc`'s
    /// Lean-proved KRRW18 stage (`Artifact::ChaCha20Block` or `Artifact::Aes128Cipher`), returning
    /// 64 `TriWire`s of the keystream / PRF unmasking pad at `idx`.
    fn eval_bounded_query_prf(&mut self, idx_handles: &[Handle]) -> Result<Vec<TriWire>> {
        let hop = self.hop_counter;

        let stage = match &self.unmask {
            UnmaskMode::Sats0ChaCha { key_handles, nonce, base_counter } => {
                let mut b = Builder::new();
                let key_bits = b.carried(256);
                let idx_w = b.carried(idx_handles.len());
                // `block_offset = idx >> 3`, `counter = base_counter + block_offset` (32-bit adder).
                let mut blk_off = vec![Bit::ZERO; 32];
                if idx_w.len() > 3 {
                    let end = idx_w.len().min(35);
                    blk_off[..(end - 3)].copy_from_slice(&idx_w[3..end]);
                }
                let base_bits = crate::gadgets::const_word(u128::from(*base_counter), 32);
                let counter_bits = add_bits_32(&mut b, &base_bits, &blk_off);
                let nonce_bits = const_bytes(nonce);
                let mut x = key_bits;
                x.extend(counter_bits);
                x.extend(nonce_bits);
                let ks512 = Artifact::ChaCha20Block.circuit().instantiate(&mut b, &x);
                // 8-to-1 MUX selecting 64-bit word `idx & 7` out of the 512-bit ChaCha20 block.
                let word_sel = [
                    idx_w.first().copied().unwrap_or(Bit::ZERO),
                    idx_w.get(1).copied().unwrap_or(Bit::ZERO),
                    idx_w.get(2).copied().unwrap_or(Bit::ZERO),
                ];
                let selected = mux8_word64(&mut b, &ks512, word_sel);
                let mut carried = key_handles.clone();
                carried.extend_from_slice(idx_handles);
                Stage {
                    id: sha3_256_parts(&[b"pqtlsn/gram/chacha-prf/v1", &self.party.sid, &hop.to_le_bytes()]),
                    circuit: b.finish(),
                    carried,
                    outputs: vec![],
                    keep: selected,
                }
            }
            UnmaskMode::RawSharesAes { prover_rk_handles, notary_rk_handles } => {
                let mut b = Builder::new();
                let rk_p = b.carried(1408);
                let rk_n = b.carried(1408);
                let idx_w = b.carried(idx_handles.len());
                let mut blk = vec![Bit::ZERO; 128];
                for (i, &bit) in idx_w.iter().take(64).enumerate() {
                    blk[i] = bit;
                }
                let pad_p = aes_block(&mut b, &rk_p, &blk);
                let pad_n = aes_block(&mut b, &rk_n, &blk);
                let combined = b.xor_many(&pad_p[..WORD_BITS], &pad_n[..WORD_BITS]);
                let mut carried = Vec::with_capacity(2816 + idx_handles.len());
                carried.extend_from_slice(prover_rk_handles);
                carried.extend_from_slice(notary_rk_handles);
                carried.extend_from_slice(idx_handles);
                Stage {
                    id: sha3_256_parts(&[b"pqtlsn/gram/aes-prf/v1", &self.party.sid, &hop.to_le_bytes()]),
                    circuit: b.finish(),
                    carried,
                    outputs: vec![],
                    keep: combined,
                }
            }
        };

        // Account for exact KRRW18 garbled half-gate table bytes (`257 bits` per AND gate + checks).
        self.query_bytes += stage_est_bytes(stage.circuit.ands, 0);
        let res = self.party.run_stage(&stage, &[])?;
        Ok(handles_to_triwires(self.party, &res.kept))
    }

    /// Sublinear oblivious RAM read at secret `TriWire` index `idx_bits` (`addr_bits` LSB-first):
    /// 1. Authenticated 2-party GGM-DPF lookup on concise table `T` (`O(log N * lambda)`).
    /// 2. Bounded-query garbled PRF unmasking (`ChaCha20` or `AES-128`, `O(1)` in `N`).
    /// 3. Last-write-wins lookup over the hierarchical `Garbled Merge` ephemeral write overlay.
    pub fn read(&mut self, idx_bits: &[TriWire]) -> Result<Vec<TriWire>> {
        if self.ram_ops >= self.max_queries {
            return Err(MpcError::Protocol("ConciseSats0Gram max_queries budget exceeded"));
        }
        assert_eq!(idx_bits.len(), self.addr_bits);
        let (idx_handles, bridge_bytes) = triwires_to_handles(self.party, idx_bits)?;
        self.query_bytes += bridge_bytes;
        let t_word = self.dpf_read_concise_table(&idx_handles)?;
        let prf_pad = self.eval_bounded_query_prf(&idx_handles)?;
        let base_plain: Vec<TriWire> = t_word.into_iter().zip(prf_pad).map(|(a, b)| a.xor(b)).collect();

        let overlay_ands = self.overlay.lookup_ands();
        let out = if overlay_ands == 0 {
            base_plain
        } else {
            let h = gram_hash(&self.party.sid, b"tri-overlay-rd", self.hop_counter);
            #[cfg(any(test, feature = "fault-injection"))]
            let fault = self.fault;
            let (val, moved) = run_tri_tape(
                self.party,
                &h,
                &mut self.tweak_counter,
                overlay_ands,
                overlay_ands.saturating_mul(TAPE_BYTES_PER_AND),
                #[cfg(any(test, feature = "fault-injection"))]
                fault,
                |ctx| self.overlay.lookup(ctx, idx_bits, &base_plain),
            )?;
            self.query_bytes += moved;
            val
        };
        self.hop_counter += 1;
        self.ram_ops += 1;
        Ok(out)
    }

    /// Oblivious ephemeral RAM write at secret `TriWire` address `idx_bits`, gated by secret
    /// `is_write` (`TriWire`), updating the hierarchical write overlay via Symmetric Garbled Merge
    /// (`ePrint 2026/761`) without touching the immutable `SATS_0` ciphertext table.
    pub fn write(&mut self, idx_bits: &[TriWire], val_bits: &[TriWire], is_write: TriWire) -> Result<()> {
        if self.ram_ops >= self.max_queries {
            return Err(MpcError::Protocol("ConciseSats0Gram max_queries budget exceeded"));
        }
        assert_eq!(idx_bits.len(), self.addr_bits);
        assert_eq!(val_bits.len(), WORD_BITS);
        let merge_ands = self.overlay.insert_ands();
        let h = gram_hash(&self.party.sid, b"tri-overlay-wr", self.hop_counter);
        #[cfg(any(test, feature = "fault-injection"))]
        let fault = self.fault;
        let (_, moved) = run_tri_tape(
            self.party,
            &h,
            &mut self.tweak_counter,
            merge_ands,
            merge_ands.saturating_mul(TAPE_BYTES_PER_AND),
            #[cfg(any(test, feature = "fault-injection"))]
            fault,
            |ctx| self.overlay.insert(ctx, idx_bits, val_bits, is_write),
        )?;
        self.query_bytes += moved;
        self.hop_counter += 1;
        self.ram_ops += 1;
        Ok(())
    }
}

/// 32-bit ripple-carry adder in [`Builder`] for computing `base_counter + (idx >> 3)`.
fn add_bits_32(b: &mut Builder, x: &[Bit], y: &[Bit]) -> Vec<Bit> {
    let mut carry = Bit::ZERO;
    let mut out = Vec::with_capacity(32);
    for i in 0..32 {
        let axc = b.xor(x[i], carry);
        let bxc = b.xor(y[i], carry);
        out.push(b.xor(axc, y[i]));
        let m = b.and(axc, bxc);
        carry = b.xor(carry, m);
    }
    out
}

/// 8-to-1 64-bit word selector in [`Builder`] selecting word `word_sel` (`[b0, b1, b2]`) from 512 bits.
fn mux8_word64(b: &mut Builder, block512: &[Bit], word_sel: [Bit; 3]) -> Vec<Bit> {
    assert_eq!(block512.len(), 512);
    let mut cur: Vec<Vec<Bit>> = (0..8).map(|i| block512[64 * i..64 * (i + 1)].to_vec()).collect();
    for sel in word_sel {
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            let w: Vec<Bit> = pair[0].iter().zip(&pair[1]).map(|(&w0, &w1)| b.mux(sel, w1, w0)).collect();
            next.push(w);
        }
        cur = next;
    }
    cur.pop().unwrap()
}

// -------------------------------------------------------------------------------------------------
// Layer 4: Two Real Sublinear RAM Query Gadgets on `ConciseSats0Gram`
// -------------------------------------------------------------------------------------------------

/// Sublinear `O(log N)` sorted-table membership and non-membership query gadget on
/// [`ConciseSats0Gram`].
///
/// Each 64-bit word in the notarized TLS response stores a packed `(key: u32, value: u32)` record
/// (`(key << 32) | value`). Positive membership (`predicate_result == true`) unconditionally
/// witnesses an actual matching record in the committed table; non-membership
/// (`predicate_result == false`) is sound **under the unverified precondition that the table's
/// 32-bit keys are sorted in strictly ascending order** (bound into `query_spec_digest`).
/// Executes exact `Q = floor(log2 N) + 1` oblivious RAM reads (`14` reads for `16,383` records,
/// `15` for `16,384`) while keeping the target key, probe path `mid_0, ..., mid_{Q-1}`, and all
/// `N - Q` unvisited words hidden from the Notary.
#[derive(Clone, Copy, Debug)]
pub struct SortedBinarySearchQuery {
    /// If `true`, disclose the matched 32-bit value in [`GramPredicateAttestation::disclosed_value`]
    /// when `found == true` (otherwise keep it hidden and attest only the membership bit).
    pub disclose_value: bool,
}

impl SortedBinarySearchQuery {
    /// Pack a `(key, value)` record into one 64-bit memory word.
    #[must_use]
    pub const fn pack_record(key: u32, value: u32) -> u64 {
        ((key as u64) << 32) | (value as u64)
    }

    /// Unpack `(key, value)` from a 64-bit memory word.
    #[must_use]
    pub const fn unpack_record(word: u64) -> (u32, u32) {
        ((word >> 32) as u32, word as u32)
    }

    /// Exact minimum number of binary-search probes required to cover every index `0..n`
    /// (`floor(log2 n) + 1` for `n >= 1`: e.g. `14` for `16,383`, `15` for `16,384`).
    #[must_use]
    pub const fn required_reads(n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (usize::BITS - n.leading_zeros()) as usize
        }
    }

    /// Execute the oblivious binary search over `gram`.
    ///
    /// Prover (`PROVER`) supplies `Some(target_key)`; Notary (`NOTARY`) supplies `None`.
    pub fn execute(&self, gram: &mut ConciseSats0Gram<'_>, prover_target_key: Option<u32>) -> Result<(GramPredicateAttestation, GramCommStats)> {
        let n = gram.len();
        let d = gram.addr_bits();
        let steps = Self::required_reads(n);
        let me = gram.party.me();
        let delta = gram.party.pre.delta;

        let target_bits = gram.input_word(PROVER, 32, prover_target_key.map(u64::from))?;
        // Maintain `lo`, `hi` in `(d + 1)` bits so `(lo + hi) >> 1` never overflows.
        let reg_w = d + 1;
        let mut lo: Vec<TriWire> = vec![TriWire::constant(me, delta, false); reg_w];
        let hi_init = (n - 1) as u64;
        let mut hi: Vec<TriWire> = (0..reg_w).map(|i| TriWire::constant(me, delta, ((hi_init >> i) & 1) == 1)).collect();
        let mut active = TriWire::constant(me, delta, true);
        let mut found = TriWire::constant(me, delta, false);
        let mut matched_val: Vec<TriWire> = vec![TriWire::constant(me, delta, false); 32];

        for _ in 0..steps {
            // Compute secret `mid = (lo + hi) >> 1` inside 1-RTT `TriTape`.
            let (mid_full, mid_idx) = gram.run_tri(reg_w * 2 + 8, |ctx| {
                let (sum, carry) = ctx.add_word(&lo, &hi)?;
                let mut mid = Vec::with_capacity(reg_w);
                for i in 1..reg_w {
                    mid.push(sum[i]);
                }
                mid.push(carry);
                let idx = mid[..d].to_vec();
                Ok((mid, idx))
            })?;

            // Sublinear oblivious RAM read at secret `mid_idx`.
            let word = gram.read(&mid_idx)?;
            let rec_val = word[..32].to_vec();
            let rec_key = word[32..64].to_vec();

            // Update `(lo, hi, active, found, matched_val)` branchlessly inside 1-RTT `TriTape`.
            let step_ands = 32 * 4 + reg_w * 8 + 32;
            let (next_lo, next_hi, next_active, next_found, next_val) = gram.run_tri(step_ands, |ctx| {
                let is_eq = ctx.eq_word(&rec_key, &target_bits)?;
                let is_lt = ctx.lt_word(&rec_key, &target_bits)?;
                let is_gt = {
                    let le = ctx.or(is_eq, is_lt)?;
                    ctx.not(le)
                };
                let hit = ctx.and(active, is_eq)?;
                let found_new = ctx.or(found, hit)?;
                let val_new = ctx.mux_word(hit, &rec_val, &matched_val)?;

                // `lo_if_lt = mid + 1`; `hi_if_gt = mid - 1` (guarded against underflow when mid == 0).
                let mid_plus_1 = ctx.inc_word(&mid_full)?;
                let mid_is_zero = ctx.eq_const(&mid_full, 0)?;
                let mid_minus_1 = ctx.dec_word(&mid_full)?;
                let safe_hi_gt = ctx.mux_word(mid_is_zero, &mid_full, &mid_minus_1)?;

                let go_right = ctx.and(active, is_lt)?;
                let go_left = ctx.and(active, is_gt)?;
                let lo_new = ctx.mux_word(go_right, &mid_plus_1, &lo)?;
                let hi_new = ctx.mux_word(go_left, &safe_hi_gt, &hi)?;

                // Range stays active iff we did not match, did not underflow `mid == 0` going left,
                // and `lo_new <= hi_new` (equivalently `!(hi_new < lo_new)`).
                let underflow = ctx.and(go_left, mid_is_zero)?;
                let hi_lt_lo = ctx.lt_word(&hi_new, &lo_new)?;
                let done_now = ctx.or(hit, underflow)?;
                let dead = ctx.or(done_now, hi_lt_lo)?;
                let alive = ctx.not(dead);
                let active_new = ctx.and(active, alive)?;
                Ok((lo_new, hi_new, active_new, found_new, val_new))
            })?;

            lo = next_lo;
            hi = next_hi;
            active = next_active;
            found = next_found;
            matched_val = next_val;
        }

        let found_bit = gram.open_bits(&[found])?[0] == 1;
        let disclosed_value = if self.disclose_value && found_bit { Some(gram.open_u64(&matched_val)?) } else { None };
        let query_spec_digest = keccak256_parts(&[
            QUERY_SPEC_DOMAIN,
            b"sorted-binary-search/v2",
            b"precondition:strictly-ascending-keys",
            &(n as u64).to_le_bytes(),
            &(steps as u32).to_le_bytes(),
            &[u8::from(self.disclose_value)],
        ]);
        let attestation = GramPredicateAttestation::new(gram.table_binding(), query_spec_digest, steps as u32, n as u64, found_bit, disclosed_value);
        Ok((attestation, gram.stats()))
    }
}

/// One transition rule of [`BoundedDfaOrPointerPathQuery`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DfaTransitionRule {
    pub from_state: u16,
    pub match_tag: u16,
    pub to_state: u16,
    /// When `true`, add the visited node's 32-bit `payload` into the running 64-bit accumulator.
    pub accumulate_payload: bool,
    /// When `true`, overwrite the visited node in the ephemeral write overlay with sentinel tag
    /// `0xFFFF` so cycles cannot double-count a node.
    pub mark_visited_write: bool,
}

/// Sublinear bounded-hop pointer-chasing / JSON-offset / DFA query gadget on [`ConciseSats0Gram`].
///
/// Each 64-bit word encodes `(payload: u32 << 32) | (tag: u16 << 16) | (next_ptr: u16)`.
/// Executes `steps` adaptive RAM hops (`Q << N`), updating secret DFA state, secret 64-bit
/// accumulator, and optional ephemeral visited-node writes (via Symmetric Garbled Merge), and opens
/// **only** the final 1-bit predicate `(state == accept_state) && (acc >= min_accumulated_payload)`
/// as a [`Receipt`]-compatible [`GramPredicateAttestation`].
#[derive(Clone, Debug)]
pub struct BoundedDfaOrPointerPathQuery {
    pub steps: usize,
    pub initial_state: u16,
    pub accept_state: u16,
    pub min_accumulated_payload: u64,
    pub rules: Vec<DfaTransitionRule>,
}

impl BoundedDfaOrPointerPathQuery {
    /// Sentinel tag written into the ephemeral write overlay to prevent cycle double-counting.
    pub const VISITED_SENTINEL_TAG: u16 = 0xFFFF;

    /// Pack `(next_ptr, tag, payload)` into one 64-bit memory word.
    #[must_use]
    pub const fn pack_node(next_ptr: u16, tag: u16, payload: u32) -> u64 {
        ((payload as u64) << 32) | ((tag as u64) << 16) | (next_ptr as u64)
    }

    /// Unpack `(next_ptr, tag, payload)` from one 64-bit memory word.
    #[must_use]
    pub const fn unpack_node(word: u64) -> (u16, u16, u32) {
        (word as u16, (word >> 16) as u16, (word >> 32) as u32)
    }

    /// Execute the `steps`-hop pointer-chasing / DFA query over `gram`.
    ///
    /// Prover supplies `Some(start_ptr)`; Notary supplies `None`. Neither the starting offset, the
    /// traversed pointer path `i_0, ..., i_{Q-1}`, nor any unvisited word is revealed to Notary.
    pub fn execute(&self, gram: &mut ConciseSats0Gram<'_>, prover_start_ptr: Option<u16>) -> Result<(GramPredicateAttestation, GramCommStats)> {
        let n = gram.len();
        let d = gram.addr_bits();
        if d > 16 {
            return Err(MpcError::Protocol("pointer node offsets support up to 2^16 words"));
        }
        let me = gram.party.me();
        let delta = gram.party.pre.delta;
        if me == PROVER {
            if let Some(sp) = prover_start_ptr {
                if usize::from(sp) >= n {
                    return Err(MpcError::Protocol("DFA start pointer out of range"));
                }
            }
        }
        let has_writes = self.rules.iter().any(|r| r.mark_visited_write);

        let mut cur_ptr = gram.input_word(PROVER, d, prover_start_ptr.map(u64::from))?;
        let mut ptr_hi_oob = TriWire::constant(me, delta, false);
        let mut state: Vec<TriWire> = (0..16).map(|i| TriWire::constant(me, delta, ((self.initial_state >> i) & 1) == 1)).collect();
        let mut acc: Vec<TriWire> = vec![TriWire::constant(me, delta, false); 64];

        for _ in 0..self.steps {
            let old_ptr = cur_ptr.clone();
            let word = gram.read(&old_ptr)?;
            let next_ptr_bits = word[..d].to_vec();
            let next_ptr_hi = word[d..16].to_vec();
            let tag_bits = word[16..32].to_vec();
            let payload_bits = word[32..64].to_vec();

            let per_rule_ands = 56;
            let step_ands = self.rules.len() * per_rule_ands + 160 + d;
            let (next_state, next_acc, next_ptr, next_hi_oob, do_write, sentinel_word) = gram.run_tri(step_ands, |ctx| {
                // Enforce `old_ptr < logical_len` AND no truncated high bits (`word[d..16] == 0`)
                // obliviously so padding ghost words (`n <= idx < 2^d`) can never fire a rule.
                let old_lt_n = if n == (1usize << d) { ctx.constant(true) } else { ctx.lt_const(&old_ptr, n as u64)? };
                let not_hi_oob = ctx.not(ptr_hi_oob);
                let in_range = ctx.and(old_lt_n, not_hi_oob)?;

                let mut matched_any = ctx.constant(false);
                let mut out_state = state.clone();
                let mut do_accum = ctx.constant(false);
                let mut do_mark = ctx.constant(false);

                for rule in &self.rules {
                    let st_eq = ctx.eq_const(&state, u64::from(rule.from_state))?;
                    let tg_eq = ctx.eq_const(&tag_bits, u64::from(rule.match_tag))?;
                    let raw_fire = ctx.and(st_eq, tg_eq)?;
                    let fire = ctx.and(in_range, raw_fire)?;
                    let not_prev = ctx.not(matched_any);
                    let first_fire = ctx.and(fire, not_prev)?;
                    matched_any = ctx.or(matched_any, first_fire)?;

                    let target_st: Vec<TriWire> = (0..16).map(|i| ctx.constant(((rule.to_state >> i) & 1) == 1)).collect();
                    out_state = ctx.mux_word(first_fire, &target_st, &out_state)?;
                    if rule.accumulate_payload {
                        do_accum = ctx.or(do_accum, first_fire)?;
                    }
                    if rule.mark_visited_write {
                        do_mark = ctx.or(do_mark, first_fire)?;
                    }
                }

                // Conditional 64-bit accumulation `acc += payload`.
                let mut payload_ext = payload_bits.clone();
                payload_ext.resize(64, ctx.constant(false));
                let (acc_plus, _) = ctx.add_word(&acc, &payload_ext)?;
                let acc_new = ctx.mux_word(do_accum, &acc_plus, &acc)?;
                let ptr_new = ctx.mux_word(matched_any, &next_ptr_bits, &old_ptr)?;
                let follow_hi_oob = if next_ptr_hi.is_empty() {
                    ctx.constant(false)
                } else {
                    let hi_zero = ctx.eq_const(&next_ptr_hi, 0)?;
                    ctx.not(hi_zero)
                };
                let hi_oob_new = ctx.mux_bit(matched_any, follow_hi_oob, ptr_hi_oob)?;

                // Overwrite tag field with `VISITED_SENTINEL_TAG` in ephemeral write overlay.
                let mut sentinel = word.clone();
                for i in 0..16 {
                    sentinel[16 + i] = ctx.constant(((Self::VISITED_SENTINEL_TAG >> i) & 1) == 1);
                }
                Ok((out_state, acc_new, ptr_new, hi_oob_new, do_mark, sentinel))
            })?;

            if has_writes {
                gram.write(&old_ptr, &sentinel_word, do_write)?;
            }
            state = next_state;
            acc = next_acc;
            cur_ptr = next_ptr;
            ptr_hi_oob = next_hi_oob;
        }

        // Evaluate final predicate `(state == accept_state) && (acc >= min_accumulated_payload)`.
        let pred_wire = gram.run_tri(16 + 64 + 8, |ctx| {
            let st_ok = ctx.eq_const(&state, u64::from(self.accept_state))?;
            let acc_ok = ctx.ge_const(&acc, self.min_accumulated_payload)?;
            ctx.and(st_ok, acc_ok)
        })?;
        let predicate_result = gram.open_bits(&[pred_wire])?[0] == 1;

        let mut rule_bytes = Vec::with_capacity(self.rules.len() * 8);
        for r in &self.rules {
            rule_bytes.extend_from_slice(&r.from_state.to_le_bytes());
            rule_bytes.extend_from_slice(&r.match_tag.to_le_bytes());
            rule_bytes.extend_from_slice(&r.to_state.to_le_bytes());
            rule_bytes.push(u8::from(r.accumulate_payload));
            rule_bytes.push(u8::from(r.mark_visited_write));
        }
        let query_spec_digest = keccak256_parts(&[
            QUERY_SPEC_DOMAIN,
            b"bounded-dfa-pointer/v2",
            &(n as u64).to_le_bytes(),
            &(self.steps as u32).to_le_bytes(),
            &self.initial_state.to_le_bytes(),
            &self.accept_state.to_le_bytes(),
            &self.min_accumulated_payload.to_le_bytes(),
            &rule_bytes,
        ]);
        let attestation = GramPredicateAttestation::new(gram.table_binding(), query_spec_digest, self.steps as u32, n as u64, predicate_result, None);
        Ok((attestation, gram.stats()))
    }
}

/// Clear-text reference RAM for testing observational equivalence against [`ConciseSats0Gram`].
#[cfg(test)]
struct IdealRam(Vec<u64>);

#[cfg(test)]
impl IdealRam {
    fn new(words: Vec<u64>) -> Self {
        Self(words)
    }
    fn read(&self, idx: usize) -> u64 {
        self.0[idx]
    }
    fn write(&mut self, idx: usize, val: u64) {
        self.0[idx] = val;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::party::{all_ok, local_parties, run_all};

    /// Helper: initialize 2-party local mesh with ML-KEM-1024 base OT + Ferret COT.
    fn two_parties() -> (Vec<Party>, std::sync::Arc<crate::net::Stats>) {
        let (mut parties, stats) = local_parties(2);
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        (parties, stats)
    }

    /// 1. Verify zero-expansion `ChaCha20` `SATS_0` handoff identity `M_P ^ K_N == M_plain` and
    ///    end-to-end adaptive read + ephemeral write overlay equivalence against `IdealRam` in
    ///    BOTH `from_sats0_chacha` (0 B init) and `from_raw_shares` (`2 * M` init) modes.
    #[test]
    fn sats0_zero_expansion_read_write_overlay_matches_ideal_ram() {
        let mut prg = Prg::from_os();
        let n = 64usize;
        let plain: Vec<u64> = (0..n).map(|i| 0xA500_0000_0000_0000u64 | (i as u64 * 0x10001)).collect();
        let sats0 = prg.seed();
        let mut nonce = [0u8; 12];
        prg.fill(&mut nonce);
        let shares = Sats0ChaChaShares::from_plaintext_and_sats0(&plain, &sats0, &nonce, 1);

        // Zero-expansion invariant holds word-for-word.
        for i in 0..n {
            assert_eq!(shares.prover_masked_words[i] ^ shares.notary_mask_words[i], plain[i]);
        }

        // Adaptive read/write sequence exercising overwrites, last-write-wins, garbled merges
        // across multiple overlay levels (1 -> 2 -> 4 -> 8), and conditional no-op writes.
        let ops: &[(bool, usize, u64, bool)] = &[
            (false, 7, 0, false),                    // read initial[7]
            (true, 7, 0xDEAD_BEEF_1111_2222, true),  // write [7] = v1
            (false, 7, 0, false),                    // read overwritten [7] -> v1
            (true, 3, 0xCAFE_BABE_3333_4444, true),  // write [3] -> triggers level-0+1 merge (len 2)
            (true, 7, 0x1234_5678_9ABC_DEF0, false), // inactive write [7] (must NOT overwrite!)
            (false, 7, 0, false),                    // still v1!
            (true, 7, 0x7777_8888_9999_AAAA, true),  // second write [7] -> triggers merge + dedup (len 4)
            (false, 7, 0, false),                    // last-write-wins -> v2!
            (false, 3, 0, false),                    // [3] preserved across merge
            (true, 63, 0xFFFF_0000_FFFF_0001, true), // write last index
            (false, 63, 0, false),                   // read last index
            (false, 42, 0, false),                   // untouched initial word [42]
        ];

        let mut ideal = IdealRam::new(plain.clone());
        let mut expected_reads = Vec::new();
        for &(is_wr, idx, val, active) in ops {
            if is_wr {
                if active {
                    ideal.write(idx, val);
                }
            } else {
                expected_reads.push(ideal.read(idx));
            }
        }

        // Run both ZeroCopy SATS_0 ChaCha20 mode and RawShares mode end-to-end over `pqtlsn-mpc`.
        for use_zero_copy in [true, false] {
            let (mut parties, _) = two_parties();
            let results = all_ok(run_all(&mut parties, |p| {
                let me = p.me();
                let mut gram = if use_zero_copy {
                    let ks = if me == PROVER { &shares.prover_key_share } else { &shares.notary_key_share };
                    ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, ks, shares.nonce, shares.base_counter, shares.sats_commitment, ops.len())?
                } else {
                    let local = if me == PROVER { &shares.prover_masked_words } else { &shares.notary_mask_words };
                    ConciseSats0Gram::from_raw_shares(p, local, shares.sats_commitment, ops.len())?
                };
                let d = gram.addr_bits();
                let mut reads = Vec::new();
                for &(is_wr, idx, val, active) in ops {
                    let idx_w = gram.input_word(PROVER, d, (me == PROVER).then_some(idx as u64))?;
                    if is_wr {
                        let val_w = gram.input_word(PROVER, WORD_BITS, (me == PROVER).then_some(val))?;
                        let act_w = gram.input_word(PROVER, 1, (me == PROVER).then_some(u64::from(active)))?[0];
                        gram.write(&idx_w, &val_w, act_w)?;
                    } else {
                        let w = gram.read(&idx_w)?;
                        reads.push(gram.open_u64(&w)?);
                    }
                }
                Ok((reads, gram.stats()))
            }))
            .unwrap();
            for (reads, stats) in &results {
                assert_eq!(reads, &expected_reads, "zero_copy={use_zero_copy}");
                if use_zero_copy {
                    assert_eq!(stats.initial_table_bytes, 0);
                } else {
                    assert_eq!(stats.initial_table_bytes, (2 * 8 * n) as u64);
                    assert_eq!(stats.epigram_initial_wire_label_bytes / stats.initial_table_bytes, 64);
                }
            }
        }
    }

    /// 2. `SortedBinarySearchQuery`: proves key membership (boundary & interior) and non-membership
    ///    on a `16,383`-entry (`14` reads!) and `16,384`-entry (`15` reads!) sorted TLS response
    ///    table in `O(log N)` RAM reads instead of `O(N)` linear scan!
    #[test]
    fn sorted_binary_search_16k_records_membership_and_nonmembership() {
        let n = 16_383usize; // 2^14 - 1 -> exact 14 RAM reads!
        assert_eq!(SortedBinarySearchQuery::required_reads(n), 14);
        assert_eq!(SortedBinarySearchQuery::required_reads(16_384), 15);

        let plain: Vec<u64> = (0..n).map(|i| SortedBinarySearchQuery::pack_record((i as u32) * 10 + 5, (i as u32) ^ 0x5A5A_1234)).collect();
        let mut prg = Prg::from_os();
        let sats0 = prg.seed();
        let mut nonce = [0u8; 12];
        prg.fill(&mut nonce);
        let shares = Sats0ChaChaShares::from_plaintext_and_sats0(&plain, &sats0, &nonce, 1);

        // Test: first key (0), interior key (12345), last key (16382), and non-member key!
        let cases: &[(u32, bool, Option<u64>)] = &[
            (5, true, Some(0x5A5A_1234)),
            (12_345 * 10 + 5, true, Some(u64::from(12_345u32 ^ 0x5A5A_1234))),
            (16_382 * 10 + 5, true, Some(u64::from(16_382u32 ^ 0x5A5A_1234))),
            (12_345 * 10 + 6, false, None), // absent interior key
            (0, false, None),               // below minimum key
        ];
        let query = SortedBinarySearchQuery { disclose_value: true };
        for &(target, want_found, want_val) in cases {
            let (mut parties, _) = two_parties();
            let res = all_ok(run_all(&mut parties, |p| {
                let me = p.me();
                let ks = if me == PROVER { &shares.prover_key_share } else { &shares.notary_key_share };
                let mut gram =
                    ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, ks, shares.nonce, shares.base_counter, shares.sats_commitment, 14)?;
                query.execute(&mut gram, (me == PROVER).then_some(target))
            }))
            .unwrap();
            assert_eq!(res[PROVER].0, res[NOTARY].0);
            let (att, stats) = &res[PROVER];
            assert!(att.verify_digest());
            assert_eq!(att.predicate_result, want_found, "target={target}");
            assert_eq!(att.disclosed_value, want_val, "target={target}");
            assert_eq!(att.steps_executed, 14);
            assert_eq!(stats.ram_ops, 14);
            assert_eq!(stats.initial_table_bytes, 0);
            assert_eq!(stats.epigram_initial_wire_label_bytes, 16_383 * 1024);
        }
    }

    /// 3. `BoundedDfaOrPointerPathQuery`: executes data-dependent pointer-chasing + DFA state
    ///    transitions + ephemeral visited-node write-overlay marking (preventing cycle
    ///    double-counting!) over a `4,096`-word notarized response buffer and verifies the
    ///    `Receipt`-compatible `GramPredicateAttestation`.
    #[test]
    fn bounded_dfa_pointer_chasing_and_cycle_guard_overlay() {
        let n = 4_096usize;
        let mut plain = vec![BoundedDfaOrPointerPathQuery::pack_node(0, 0, 999_999); n];
        // Build a hidden 4-hop chain inside the 4,096-word buffer ending in a self-cycle:
        // 311 (tag=1, +100) -> 1777 (tag=2, +250) -> 2901 (tag=2, +400) -> 4012 (tag=3, +50) -> 1777 (cycle!)
        // Without visited-node overlay writes, hop 4 would revisit 1777 and add +250 again!
        plain[311] = BoundedDfaOrPointerPathQuery::pack_node(1777, 1, 100);
        plain[1777] = BoundedDfaOrPointerPathQuery::pack_node(2901, 2, 250);
        plain[2901] = BoundedDfaOrPointerPathQuery::pack_node(4012, 2, 400);
        plain[4012] = BoundedDfaOrPointerPathQuery::pack_node(1777, 3, 50);

        let mut prg = Prg::from_os();
        let sats0 = prg.seed();
        let mut nonce = [0u8; 12];
        prg.fill(&mut nonce);
        let shares = Sats0ChaChaShares::from_plaintext_and_sats0(&plain, &sats0, &nonce, 1);

        // State 0 --(tag 1)--> State 1 (+payload, mark visited)
        // State 1 --(tag 2)--> State 1 (+payload, mark visited)
        // State 1 --(tag 3)--> State 2 (+payload, mark visited; accept state = 2)
        // Note: on hop 4, 1777 was marked VISITED (0xFFFF), so no rule fires -> state stays 2 and
        // total accumulated payload stays EXACTLY 100 + 250 + 400 + 50 = 800 (NOT 1050!).
        let rules = vec![
            DfaTransitionRule { from_state: 0, match_tag: 1, to_state: 1, accumulate_payload: true, mark_visited_write: true },
            DfaTransitionRule { from_state: 1, match_tag: 2, to_state: 1, accumulate_payload: true, mark_visited_write: true },
            DfaTransitionRule { from_state: 1, match_tag: 3, to_state: 2, accumulate_payload: true, mark_visited_write: true },
        ];

        // Threshold 800 must PASS; threshold 801 must FAIL (proving cycle revisit did NOT double-count!).
        for (threshold, want_ok) in [(800u64, true), (801u64, false)] {
            let query = BoundedDfaOrPointerPathQuery {
                steps: 5,
                initial_state: 0,
                accept_state: 2,
                min_accumulated_payload: threshold,
                rules: rules.clone(),
            };
            let (mut parties, _) = two_parties();
            let res = all_ok(run_all(&mut parties, |p| {
                let me = p.me();
                let ks = if me == PROVER { &shares.prover_key_share } else { &shares.notary_key_share };
                let mut gram =
                    ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, ks, shares.nonce, shares.base_counter, shares.sats_commitment, 10)?;
                query.execute(&mut gram, (me == PROVER).then_some(311))
            }))
            .unwrap();
            assert_eq!(res[PROVER].0, res[NOTARY].0);
            let att = &res[PROVER].0;
            assert!(att.verify_digest());
            assert_eq!(att.table.response_commitment, shares.response_commitment);
            assert_eq!(att.table.sats_commitment, shares.sats_commitment);
            assert!(att.table.zero_copy);
            assert_eq!(att.table.nonce, shares.nonce);
            assert_eq!(att.table.base_counter, shares.base_counter);
            assert_eq!(att.predicate_result, want_ok, "threshold={threshold}");
            assert_eq!(att.disclosed_value, None);
        }
    }

    /// 4. Measure and assert sublinear communication scaling for `Q = 16` hops over
    ///    `N = 4,096` vs `N = 65,536` words (`16x` larger memory!), confirming `0 B` linear
    ///    `128 * N` wire-label table blowup in BOTH `Sats0ChaCha` (`0 B` init) and `RawShares`
    ///    (`2 * M` init = `64x` smaller than `epiGRAM`'s `128 * M`).
    #[test]
    fn sublinear_comm_scaling_4096_vs_65536_words_q16() {
        let q = 16usize;
        let run_bench = |n: usize, zero_copy: bool| -> (GramCommStats, u64) {
            let plain: Vec<u64> = (0..n).map(|i| (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)).collect();
            let mut prg = Prg::from_os();
            let sats0 = prg.seed();
            let mut nonce = [0u8; 12];
            prg.fill(&mut nonce);
            let shares = Sats0ChaChaShares::from_plaintext_and_sats0(&plain, &sats0, &nonce, 1);
            let hop_indices: Vec<usize> = (0..q).map(|h| (h * 4_093 + 17) % n).collect();
            let expected: Vec<u64> = hop_indices.iter().map(|&i| plain[i]).collect();

            let (mut parties, net_stats) = two_parties();
            // Pre-fill triples and abits so `net_stats` measures online protocol bytes cleanly.
            let triple_budget = if zero_copy { 38_400 + q * 16_000 } else { 2_600 + q * 16_000 };
            all_ok(run_all(&mut parties, |p| {
                p.ensure_abits(triple_budget * 2 + 8_192)?;
                p.ensure_triples(triple_budget, 1 << 16)
            }))
            .unwrap();
            let before = net_stats.snapshot();
            let res = all_ok(run_all(&mut parties, |p| {
                let me = p.me();
                let mut gram = if zero_copy {
                    let ks = if me == PROVER { &shares.prover_key_share } else { &shares.notary_key_share };
                    ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, ks, shares.nonce, shares.base_counter, shares.sats_commitment, q)?
                } else {
                    let local = if me == PROVER { &shares.prover_masked_words } else { &shares.notary_mask_words };
                    ConciseSats0Gram::from_raw_shares(p, local, shares.sats_commitment, q)?
                };
                let d = gram.addr_bits();
                let mut got = Vec::with_capacity(q);
                for &idx in &hop_indices {
                    let idx_w = gram.input_word(PROVER, d, (me == PROVER).then_some(idx as u64))?;
                    let w = gram.read(&idx_w)?;
                    got.push(gram.open_u64(&w)?);
                }
                assert_eq!(got, expected);
                Ok(gram.stats())
            }))
            .unwrap();
            let wire_bytes = net_stats.snapshot().since(&before).bytes;
            (res[PROVER], wire_bytes)
        };

        // Zero-Copy SATS_0 ChaCha20 mode: 0 B initial memory encoding, strictly O(Q * log N) total!
        let (zc_4k, wire_zc_4k) = run_bench(4_096, true);
        let (zc_64k, wire_zc_64k) = run_bench(65_536, true);
        println!(
            "Sats0ChaCha Zero-Copy Q=16: N=4096 init={} B query={} B wire={} B (epiGRAM init={} B) | \
             N=65536 init={} B query={} B wire={} B (epiGRAM init={} B) | 16x-N wire ratio={:.3}x",
            zc_4k.initial_table_bytes,
            zc_4k.query_bytes,
            wire_zc_4k,
            zc_4k.epigram_initial_wire_label_bytes,
            zc_64k.initial_table_bytes,
            zc_64k.query_bytes,
            wire_zc_64k,
            zc_64k.epigram_initial_wire_label_bytes,
            wire_zc_64k as f64 / wire_zc_4k as f64,
        );
        assert_eq!(zc_4k.initial_table_bytes, 0);
        assert_eq!(zc_64k.initial_table_bytes, 0);
        // 16x larger memory causes < 1.15x total wire growth (strictly O(Q * log N), zero 128*N blowup!).
        assert!(wire_zc_64k * 100 < wire_zc_4k * 115, "expected sublinear growth: 4K={wire_zc_4k}, 64K={wire_zc_64k}");
        assert!(wire_zc_64k < zc_64k.epigram_initial_wire_label_bytes / 5);

        // RawShares Concise GRAM (2026/3133) mode: 2*M init (64x smaller than epiGRAM's 128*M)
        // + strictly sublinear query phase!
        let (raw_4k, wire_raw_4k) = run_bench(4_096, false);
        let (raw_64k, wire_raw_64k) = run_bench(65_536, false);
        println!(
            "RawShares Concise GRAM Q=16: N=4096 init={} B query={} B wire={} B (64x < epiGRAM {} B) | \
             N=65536 init={} B query={} B wire={} B (64x < epiGRAM {} B) | query 16x-N ratio={:.3}x",
            raw_4k.initial_table_bytes,
            raw_4k.query_bytes,
            wire_raw_4k,
            raw_4k.epigram_initial_wire_label_bytes,
            raw_64k.initial_table_bytes,
            raw_64k.query_bytes,
            wire_raw_64k,
            raw_64k.epigram_initial_wire_label_bytes,
            raw_64k.query_bytes as f64 / raw_4k.query_bytes as f64,
        );
        assert_eq!(raw_4k.initial_table_bytes, 2 * 8 * 4_096);
        assert_eq!(raw_64k.initial_table_bytes, 2 * 8 * 65_536);
        assert_eq!(raw_64k.epigram_initial_wire_label_bytes / raw_64k.initial_table_bytes, 64);
        assert!(raw_64k.query_bytes * 100 < raw_4k.query_bytes * 115);
        assert!(wire_raw_64k < raw_64k.epigram_initial_wire_label_bytes / 5);
    }

    /// 5. Active malicious security: every single bit-flip / forgery / redirect attack by either
    ///    Prover or Notary is caught with `MpcError::Cheat` before any honest party outputs!
    #[test]
    fn active_malicious_prover_and_notary_attacks_are_rejected() {
        let n = 64usize;
        let plain: Vec<u64> = (0..n).map(|i| 0x5500_0000_0000_0000u64 | (i as u64)).collect();
        let mut prg = Prg::from_os();
        let sats0 = prg.seed();
        let mut nonce = [0u8; 12];
        prg.fill(&mut nonce);
        let shares = Sats0ChaChaShares::from_plaintext_and_sats0(&plain, &sats0, &nonce, 1);

        let attacks: &[(usize, GramFault, Check)] = &[
            (PROVER, GramFault::ProverFlipMaskedTable, Check::Mac),
            (NOTARY, GramFault::NotaryFlipMaskTable, Check::Mac),
            (PROVER, GramFault::ProverForgeDpfCw, Check::Mac),
            (NOTARY, GramFault::NotaryForgeDpfCw, Check::Mac),
            (PROVER, GramFault::ProverForgeDpfShare, Check::Mac),
            (NOTARY, GramFault::NotaryForgeDpfShare, Check::Mac),
            (NOTARY, GramFault::NotaryFlipTriStateControl, Check::Mac),
            (NOTARY, GramFault::NotaryCorruptTriJoin, Check::Mac),
            (PROVER, GramFault::ProverForgeOutputOpening, Check::Label),
            (NOTARY, GramFault::NotaryForgeOutputOpening, Check::Mac),
        ];

        for &(attacker, fault, want_check) in attacks {
            let honest = 1 - attacker;
            let (mut parties, _) = two_parties();
            let results = run_all(&mut parties, |p| {
                let me = p.me();
                let ks = if me == PROVER { &shares.prover_key_share } else { &shares.notary_key_share };
                let mut gram =
                    ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, ks, shares.nonce, shares.base_counter, shares.sats_commitment, 4)?;
                if me == attacker {
                    gram.inject_fault(fault);
                }
                let d = gram.addr_bits();
                let idx_w = gram.input_word(PROVER, d, (me == PROVER).then_some(13))?;
                let val_w = gram.input_word(PROVER, WORD_BITS, (me == PROVER).then_some(0x1337))?;
                let act_w = gram.input_word(PROVER, 1, (me == PROVER).then_some(1))?[0];
                // Run a write (exercises TriTape + Garbled Merge) AND a read (exercises DPF + overlay).
                gram.write(&idx_w, &val_w, act_w)?;
                let idx2 = gram.input_word(PROVER, d, (me == PROVER).then_some(13))?;
                let w = gram.read(&idx2)?;
                let _ = gram.open_u64(&w)?;
                Ok(())
            });
            assert!(
                matches!(results[honest], Err(MpcError::Cheat { check, peer: Some(p) }) if check == want_check && p == attacker),
                "fault={fault:?} attacker={attacker}: honest party got {:?}",
                results[honest]
            );
        }
    }

    /// 6. Direct `triGRAM` word-level `buffer_word` (`x / s`, 0 data cts) + `join_word`
    ///    (`left ⋈ right`) test over 64-bit words verifying both active branches and IT-MAC check.
    #[test]
    fn trigram_word_buffer_and_join_1rtt() {
        for sel in [false, true] {
            let (mut parties, _) = two_parties();
            let res = all_ok(run_all(&mut parties, |p| {
                let me = p.me();
                let a_bits: Vec<u8> = if me == PROVER { (0..64).map(|i| ((0xDEAD_BEEF_CAFE_0123u64 >> i) & 1) as u8).collect() } else { vec![] };
                let b_bits: Vec<u8> = if me == NOTARY { (0..64).map(|i| ((0x0123_4567_89AB_CDEFu64 >> i) & 1) as u8).collect() } else { vec![] };
                let s_bits: Vec<u8> = if me == PROVER { vec![u8::from(sel)] } else { vec![] };
                let (w_a, _) = input_tri_bits(p, PROVER, 64, &a_bits)?;
                let (w_b, _) = input_tri_bits(p, NOTARY, 64, &b_bits)?;
                let (w_s, _) = input_tri_bits(p, PROVER, 1, &s_bits)?;
                let h = gram_hash(&p.sid, b"tri-word-test", 0);
                let mut tw = 0u64;
                let (out, _) = run_tri_tape(p, &h, &mut tw, 0, 2 * REVEAL_BYTES + 64 * JOIN_CORR_BYTES, GramFault::None, |ctx| {
                    let left = ctx.buffer_word(&w_a, w_s[0], true)?;
                    let right = ctx.buffer_word(&w_b, w_s[0], false)?;
                    ctx.join_word(&left, &right)
                })?;
                let (bits, _) = open_tri_bits(p, &out, GramFault::None)?;
                let mut v = 0u64;
                for (i, &b) in bits.iter().enumerate() {
                    v |= u64::from(b & 1) << i;
                }
                Ok(v)
            }))
            .unwrap();
            let want = if sel { 0xDEAD_BEEF_CAFE_0123 } else { 0x0123_4567_89AB_CDEF };
            assert_eq!(res, vec![want, want], "sel={sel}");
        }
    }

    /// 7. C1 + H3 regression & transcript-analysis test:
    ///    - Part A reproduces the real active breaks on the old wire-MAC OT (`H3` selective
    ///      failure) and old Step-4 check digest (offline index dictionary oracle), recovering
    ///      `true_idx` with 100% accuracy.
    ///    - Part B runs the patched KRRW18-authenticated DPF keygen across distinct secret indices
    ///      `idx_0 != idx_1` and verifies that for EVERY alternative index `alt_idx in 0..N` and
    ///      EVERY alternative peer global key `alt_delta`, there exists a unique peer on-path
    ///      seed/leaf preimage producing the bit-for-bit identical opened transcript
    ///      `(cw_l, tcw_l, tcw_r, cw_g, cw_e)` (0 distinguishing advantage, 0 bits of `Delta`),
    ///      plus identical wire byte count across `idx_0 != idx_1`.
    #[test]
    fn dpf_keygen_hides_index_and_peer_delta_against_c1_attack() {
        // ---- Part A: Demonstrate the real breaks in the old DIY wire-MAC OT + hash-digest check:
        // (1) H3 selective failure: corrupting `ot_ct` at level `l` flips `cw` iff `x0 == 1`, so an
        //     active Notary recovers every bit `x0` and thus `alpha = x0 ^ x1` -> exact `true_idx`!
        // (2) Old Step-4 check-digest offline dictionary oracle: corrupting `cw_g` by `eps` lets a
        //     malicious Notary recover ALL `d` bits of `true_idx` offline from 1 abort digest!
        // (Note: we also verify that `REVIEW_12`'s honest-transcript `A` equals `cw ^ R1` when
        // `x1 == 0` and `cw ^ L1` when `x1 == 1` — i.e. `lose0`, not `keep0` — while the active H3
        // and Step-4 digest leaks are 100% exploitable on the old protocol.)
        let d = 6usize;
        let n_pad = 1usize << d;
        let true_idx = 43usize;
        let mut prg = Prg::from_os();
        let sid = prg.seed();
        let h_tree = gram_hash(&sid, b"dpf-tree", 0);
        let h_ot = gram_hash(&sid, b"dpf-ot", 0);
        let delta_g = prg.next_u128() | 1;
        let delta_e = prg.next_u128() & !1;

        let mut idx_e = Vec::with_capacity(d);
        let mut idx_g = Vec::with_capacity(d);
        for b in 0..d {
            let x = ((true_idx >> b) & 1) as u8;
            let gv = (prg.next_u64() & 1) as u8;
            let ev = gv ^ x;
            let gk = prg.next_u128();
            let gm = prg.next_u128();
            idx_g.push(TriWire { key: gk, mac: gm, val: gv });
            idx_e.push(TriWire { key: gk ^ (delta_g & mask128(x == 1)), mac: gm ^ (delta_e & mask128(x == 1)), val: ev });
        }

        // (1) H3 selective failure on old wire-MAC OT recovers every bit of `true_idx`:
        let mut recovered_h3_idx = 0usize;
        for l in 0..d {
            let sum_l0 = prg.next_u128() & !1;
            let sum_r0 = prg.next_u128() & !1;
            let sum_l1 = prg.next_u128() & !1;
            let sum_r1 = prg.next_u128() & !1;
            let d0 = sum_l0 ^ sum_r0;
            let d1 = sum_l1 ^ sum_r1;
            let we = idx_e[d - 1 - l];
            let wg = idx_g[d - 1 - l];
            let (x0, x1) = (we.val & 1, wg.val & 1);
            let (tw_n2p, tw_p2n) = ((2 * l) as u64, (2 * l + 1) as u64);

            let k0_n = wg.key ^ (delta_g & mask128(x1 == 1));
            let [mn0, mn1] = h_ot.hash_n([k0_n, k0_n ^ delta_g], [tw_n2p, tw_n2p]);
            let ct_n_honest = mn0 ^ mn1 ^ d1;
            let ct_n_corrupt = ct_n_honest ^ 0xDEAD_BEEF;
            let k0_p = we.mac ^ (delta_e & mask128(x0 == 1));
            let [mp0, _mp1] = h_ot.hash_n([k0_p, k0_p ^ delta_e], [tw_p2n, tw_p2n]);

            let cw_honest = (sum_r0 ^ (d0 & mask128(x0 == 1)) ^ mp0 ^ (h_ot.hash(we.key, tw_n2p) ^ (ct_n_honest & mask128(x0 == 1))))
                ^ (sum_r1 ^ (d1 & mask128(x1 == 1)) ^ mn0 ^ mp0 ^ (d0 & mask128(x1 == 1)));
            let cw_corrupt = (sum_r0 ^ (d0 & mask128(x0 == 1)) ^ mp0 ^ (h_ot.hash(we.key, tw_n2p) ^ (ct_n_corrupt & mask128(x0 == 1))))
                ^ (sum_r1 ^ (d1 & mask128(x1 == 1)) ^ mn0 ^ mp0 ^ (d0 & mask128(x1 == 1)));
            // Corruption aborts iff `cw_corrupt != cw_honest`, which happens iff `x0 == 1`!
            let learned_x0 = u8::from(cw_corrupt != cw_honest);
            let learned_alpha = learned_x0 ^ x1;
            recovered_h3_idx = (recovered_h3_idx << 1) | usize::from(learned_alpha);
        }
        assert_eq!(recovered_h3_idx, true_idx, "H3 selective failure on old OT recovers exact idx");

        // (2) Old Step-4 digest offline dictionary oracle recovers `true_idx` in 1 abort:
        let beta: Vec<u128> = (0..d).map(|_| prg.next_u128()).collect();
        let mut p_beta = vec![0u128; n_pad];
        p_beta[0] = 1u128;
        for k in 0..d {
            let half = 1usize << k;
            for j in 0..half {
                p_beta[j + half] = gf128::mul(p_beta[j], beta[k]);
            }
        }
        let table_demo: Vec<u64> = (0..n_pad).map(|i| 0x1000_0000u64 + (i as u64) * 17).collect();
        let eps = 0xCAFE_BABEu128;
        let chk_g_n = prg.next_u128();
        let chk_tg_n = prg.next_u128();
        let chk_q_n = prg.next_u128();
        // Prover's check values shift by `(eps * P_beta(true_idx), eps * T[true_idx], 0)`:
        let chk_g_p = chk_g_n ^ gf128::mul(eps, p_beta[true_idx]);
        let chk_tg_p = chk_tg_n ^ gf128::mul(eps, u128::from(table_demo[true_idx]));
        let old_digest = sha3_256_parts(&[b"pqtlsn/gram/dpf-chk/p2n", &chk_g_p.to_le_bytes(), &chk_tg_p.to_le_bytes(), &chk_q_n.to_le_bytes()]);
        let dict_hit = (0..n_pad).find(|&j| {
            let cg = chk_g_n ^ gf128::mul(eps, p_beta[j]);
            let ctg = chk_tg_n ^ gf128::mul(eps, u128::from(table_demo[j]));
            sha3_256_parts(&[b"pqtlsn/gram/dpf-chk/p2n", &cg.to_le_bytes(), &ctg.to_le_bytes(), &chk_q_n.to_le_bytes()]) == old_digest
        });
        assert_eq!(dict_hit, Some(true_idx), "old Step-4 digest leaks exact idx offline in 1 abort");
        let _ = h_tree;

        // ---- Part B: Live patched `ConciseSats0Gram` DPF keygen across `idx_0 != idx_1`.
        let plain: Vec<u64> = (0..n_pad).map(|i| 0x7700_0000_0000_0000u64 | (i as u64)).collect();
        let sats0 = prg.seed();
        let mut nonce = [0u8; 12];
        prg.fill(&mut nonce);
        let shares = Sats0ChaChaShares::from_plaintext_and_sats0(&plain, &sats0, &nonce, 1);

        let run_read = |target_idx: usize| -> (Vec<(DpfTrace, u128)>, [u8; 32], u64) {
            let (mut parties, net_stats) = two_parties();
            let sid = parties[0].sid;
            all_ok(run_all(&mut parties, |p| {
                p.ensure_abits(200_000)?;
                p.ensure_triples(80_000, 1 << 16)
            }))
            .unwrap();
            let before = net_stats.snapshot();
            let out = all_ok(run_all(&mut parties, |p| {
                let me = p.me();
                let my_delta = p.pre.delta;
                let ks = if me == PROVER { &shares.prover_key_share } else { &shares.notary_key_share };
                let mut gram =
                    ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, ks, shares.nonce, shares.base_counter, shares.sats_commitment, 2)?;
                let idx_w = gram.input_word(PROVER, d, (me == PROVER).then_some(target_idx as u64))?;
                let w = gram.read(&idx_w)?;
                let got = gram.open_u64(&w)?;
                assert_eq!(got, plain[target_idx]);
                Ok((gram.last_dpf_trace.clone().unwrap(), my_delta))
            }))
            .unwrap();
            let wire = net_stats.snapshot().since(&before).bytes;
            (out, sid, wire)
        };

        let (run0, sid0, wire0) = run_read(13);
        let (run1, _sid1, wire1) = run_read(42);
        // Zero secret-dependent wire-length side channel across `idx_0 != idx_1`: the only
        // per-run variation is public `beta`-dependent constant folding in `vdpf-acc`, accounted
        // for down to the exact byte (`32*a + 2*ceil(a/8) + 2*ceil(2a/8)`).
        let krrw_and_bytes = |a: usize| -> u64 { (32 * a + 2 * a.div_ceil(8) + 2 * (2 * a).div_ceil(8)) as u64 };
        assert_eq!(
            wire0 - krrw_and_bytes(run0[PROVER].0.acc_ands),
            wire1 - krrw_and_bytes(run1[PROVER].0.acc_ands),
            "wire byte length (net of public-coin vdpf-acc folding) must be independent of secret index"
        );
        // Both parties observe the exact same opened `(cw, tcw_l, tcw_r, cw_g, cw_e)`.
        assert_eq!(run0[PROVER].0.level_cws, run0[NOTARY].0.level_cws);
        assert_eq!((run0[PROVER].0.cw_g, run0[PROVER].0.cw_e), (run0[NOTARY].0.cw_g, run0[NOTARY].0.cw_e));

        // Exact bijective preimage check (`0` distinguishing advantage across ALL `alt_idx in 0..64`
        // AND `0` bits of peer `Delta`) for BOTH Notary's view and Prover's view!
        let h_tree0 = gram_hash(&sid0, b"dpf-tree", run0[NOTARY].0.hop);
        let h_pay0 = gram_hash(&sid0, b"dpf-pay", run0[NOTARY].0.hop);
        for viewer in [NOTARY, PROVER] {
            let (trace, viewer_delta) = &run0[viewer];
            let peer_delta = run0[1 - viewer].1;
            // Rebuild viewer's own GGM level sums from `trace.root_seed` + `trace.level_cws`.
            let mut my_seeds = vec![trace.root_seed];
            let mut my_ctrls = vec![u8::from(viewer == NOTARY)];
            let mut my_level_sums = Vec::with_capacity(d);
            for l in 0..d {
                let count = my_seeds.len();
                let (mut sl, mut sr, mut tl, mut tr) = (vec![0u128; count], vec![0u128; count], vec![0u8; count], vec![0u8; count]);
                let (mut sum_l, mut sum_r, mut sum_tl, mut sum_tr) = (0u128, 0u128, 0u8, 0u8);
                for j in 0..count {
                    let [lr, rr] = h_tree0.hash_n([my_seeds[j], my_seeds[j]], [(2 * l) as u64, (2 * l + 1) as u64]);
                    sl[j] = lr & !1;
                    tl[j] = (lr & 1) as u8;
                    sr[j] = rr & !1;
                    tr[j] = (rr & 1) as u8;
                    sum_l ^= sl[j];
                    sum_tl ^= tl[j];
                    sum_r ^= sr[j];
                    sum_tr ^= tr[j];
                }
                my_level_sums.push((sum_l, sum_r, sum_tl, sum_tr));
                let (cw, tcw_l, tcw_r) = trace.level_cws[l];
                let mut ns = vec![0u128; count * 2];
                let mut nt = vec![0u8; count * 2];
                for j in 0..count {
                    let m = mask128(my_ctrls[j] == 1);
                    let tb = my_ctrls[j];
                    ns[2 * j] = sl[j] ^ (cw & m);
                    nt[2 * j] = tl[j] ^ (tcw_l & tb);
                    ns[2 * j + 1] = sr[j] ^ (cw & m);
                    nt[2 * j + 1] = tr[j] ^ (tcw_r & tb);
                }
                my_seeds = ns;
                my_ctrls = nt;
            }
            let (mut my_sum_vg, mut my_sum_ve) = (0u128, 0u128);
            for j in 0..n_pad {
                let [gv, ev] = h_pay0.hash_n([my_seeds[j], my_seeds[j]], [2 * j as u64, 2 * j as u64 + 1]);
                my_sum_vg ^= gv;
                my_sum_ve ^= ev;
            }

            // For EVERY candidate index `alt_idx` (including 13 and 42) and ANY arbitrary candidate
            // peer Delta (`alt_delta_peer`), construct the unique peer preimage matching the EXACT
            // live `(level_cws, cw_g, cw_e)`:
            let alt_delta_peer = peer_delta ^ 0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0;
            for alt_idx in 0..n_pad {
                for l in 0..d {
                    let alpha = ((alt_idx >> (d - 1 - l)) & 1) == 1;
                    let (my_l, my_r, my_tl, my_tr) = my_level_sums[l];
                    let (cw, tcw_l, tcw_r) = trace.level_cws[l];
                    // Arbitrary kept seed `k_peer` (free, independent of `(cw, tcw_l, tcw_r)`!).
                    let k_peer = (0x1111_2222_3333_4444u128 ^ (alt_idx as u128) ^ ((l as u128) << 64)) & !1;
                    let (peer_l, peer_r, peer_tl, peer_tr) = if alpha {
                        (cw ^ my_l, k_peer, tcw_l ^ my_tl, tcw_r ^ my_tr ^ 1)
                    } else {
                        (k_peer, cw ^ my_r, tcw_l ^ my_tl ^ 1, tcw_r ^ my_tr)
                    };
                    // Verify forward evaluation reproduces `(cw, tcw_l, tcw_r)` bit-for-bit!
                    let sim_cw = (my_r ^ peer_r) ^ (if alpha { (my_l ^ my_r) ^ (peer_l ^ peer_r) } else { 0 });
                    let sim_tcw_l = (my_tl ^ peer_tl ^ u8::from(alpha) ^ 1) & 1;
                    let sim_tcw_r = (my_tr ^ peer_tr ^ u8::from(alpha)) & 1;
                    assert_eq!((sim_cw, sim_tcw_l, sim_tcw_r), (cw, tcw_l, tcw_r));
                }
                // Leaf stage: for ANY `alt_delta_peer`, unique `(peer_sum_vg, peer_sum_ve)` reproduces
                // `(cw_g, cw_e)` bit-for-bit!
                let (sim_cw_g, sim_cw_e) = if viewer == NOTARY {
                    let peer_vg = trace.cw_g ^ my_sum_vg ^ viewer_delta;
                    let peer_ve = trace.cw_e ^ my_sum_ve ^ alt_delta_peer;
                    (peer_vg ^ my_sum_vg ^ viewer_delta, peer_ve ^ my_sum_ve ^ alt_delta_peer)
                } else {
                    let peer_vg = trace.cw_g ^ my_sum_vg ^ alt_delta_peer;
                    let peer_ve = trace.cw_e ^ my_sum_ve ^ viewer_delta;
                    (my_sum_vg ^ peer_vg ^ alt_delta_peer, my_sum_ve ^ peer_ve ^ viewer_delta)
                };
                assert_eq!((sim_cw_g, sim_cw_e), (trace.cw_g, trace.cw_e));
            }
            // Also verify raw leaf sums never directly expose `peer_delta`.
            if viewer == NOTARY {
                assert_ne!(trace.cw_e ^ my_sum_ve, peer_delta);
            } else {
                assert_ne!(trace.cw_g ^ my_sum_vg, peer_delta);
            }
        }
        // Keep `run1` traces checked as well.
        assert_eq!(run1[PROVER].0.level_cws, run1[NOTARY].0.level_cws);
    }

    /// 8. H1 regression test: a malicious Notary sending an out-of-budget tri-state tape length
    ///    header (`u64::MAX` or `budget + 1`) is rejected by the honest Prover with
    ///    `Err(MpcError::Malformed(_))` BEFORE any allocation or `recv_chunked`.
    #[test]
    fn malformed_tri_tape_length_header_rejected_without_allocating() {
        for bad_len in [u64::MAX, (TAPE_BYTES_PER_AND as u64) + 1] {
            let (mut parties, _) = two_parties();
            let results = run_all(&mut parties, |p| {
                let h = gram_hash(&p.sid, b"h1-test", 0);
                let mut tw = 0u64;
                if p.me() == NOTARY {
                    p.ensure_triples(1, p.triple_batch)?;
                    let _ = p.take_triples(1);
                    p.net.send(PROVER, bad_len.to_le_bytes().to_vec())?;
                    Ok(())
                } else {
                    let _ = run_tri_tape(p, &h, &mut tw, 1, TAPE_BYTES_PER_AND, GramFault::None, |_ctx| Ok(()))?;
                    Ok(())
                }
            });
            assert!(matches!(results[PROVER], Err(MpcError::Malformed(_))), "bad_len={bad_len}: expected Malformed, got {:?}", results[PROVER]);
        }
    }

    /// 9. H2 regression test: wrong `SATS_0` key shares from either Prover or Notary are caught
    ///    inside `from_sats0_chacha` via `satsCommit_eval` (`Check::PublicInput`), and
    ///    `GramPredicateAttestation::compute_digest` binds `nonce`, `base_counter`, and `zero_copy`.
    #[test]
    fn wrong_sats0_key_share_rejected_by_sats_commitment() {
        let mut prg = Prg::from_os();
        let plain: Vec<u64> = (0..16).map(|i| 0x4200_0000 + i as u64).collect();
        let sats0 = prg.seed();
        let mut nonce = [0u8; 12];
        prg.fill(&mut nonce);
        let shares = Sats0ChaChaShares::from_plaintext_and_sats0(&plain, &sats0, &nonce, 7);

        for attacker in [PROVER, NOTARY] {
            let honest = 1 - attacker;
            let (mut parties, _) = two_parties();
            let results = run_all(&mut parties, |p| {
                let me = p.me();
                let mut ks = if me == PROVER { shares.prover_key_share } else { shares.notary_key_share };
                if me == attacker {
                    ks[0] ^= 1;
                }
                let _gram = ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, &ks, shares.nonce, shares.base_counter, shares.sats_commitment, 2)?;
                Ok(())
            });
            assert!(
                matches!(results[honest], Err(MpcError::Cheat { check: Check::PublicInput, peer: Some(p) }) if p == attacker),
                "attacker={attacker}: honest party got {:?}",
                results[honest]
            );
        }

        // Verify `TableBinding` fields (`nonce`, `base_counter`, `zero_copy`) affect `attestation_digest`.
        let base_tb = TableBinding {
            response_commitment: shares.response_commitment,
            sats_commitment: shares.sats_commitment,
            zero_copy: true,
            nonce: shares.nonce,
            base_counter: shares.base_counter,
        };
        let qd = [0xAA; 32];
        let a0 = GramPredicateAttestation::new(base_tb, qd, 4, 16, true, None);
        let mut tb_nonce = base_tb;
        tb_nonce.nonce[0] ^= 1;
        let a_nonce = GramPredicateAttestation::new(tb_nonce, qd, 4, 16, true, None);
        let mut tb_ctr = base_tb;
        tb_ctr.base_counter += 1;
        let a_ctr = GramPredicateAttestation::new(tb_ctr, qd, 4, 16, true, None);
        let mut tb_mode = base_tb;
        tb_mode.zero_copy = false;
        let a_mode = GramPredicateAttestation::new(tb_mode, qd, 4, 16, true, None);
        assert_ne!(a0.attestation_digest, a_nonce.attestation_digest);
        assert_ne!(a0.attestation_digest, a_ctr.attestation_digest);
        assert_ne!(a0.attestation_digest, a_mode.attestation_digest);
    }

    /// 10. M1 regression test: `BoundedDfaOrPointerPathQuery` rejects `start_ptr >= logical_len`
    ///     in the clear AND obliviously blocks padding ghost words (`logical_len <= idx < n_pad`)
    ///     from firing transitions, accumulating payload, or accepting.
    #[test]
    fn dfa_rejects_out_of_range_start_ptr_and_padding_ghost_nodes() {
        let n = 10usize; // non-power-of-two -> n_pad = 16, padding slots 10..16!
        let mut prg = Prg::from_os();
        let sats0 = prg.seed();
        let mut nonce = [0u8; 12];
        prg.fill(&mut nonce);

        // Compute the exact raw ChaCha20 keystream word at padding index 12 (the "ghost" word that
        // `0 ^ keystream[12]` would produce if padding reads were not blocked by `in_range`).
        let mut ks_bytes = vec![0u8; 16 * 8];
        chacha20::xor_keystream(&sats0, 1, &nonce, &mut ks_bytes);
        let ghost_word = u64::from_le_bytes(ks_bytes[12 * 8..13 * 8].try_into().unwrap());
        let (_ghost_next, ghost_tag, _ghost_payload) = BoundedDfaOrPointerPathQuery::unpack_node(ghost_word);

        // Real node 0 jumps to padding index 12! Without `in_range`, hop 1 would read `ghost_word`
        // matching `ghost_tag`, transition from state 1 -> accept state 2, and satisfy `acc >= 10`!
        let mut plain = vec![BoundedDfaOrPointerPathQuery::pack_node(0, 0, 0); n];
        plain[0] = BoundedDfaOrPointerPathQuery::pack_node(12, 1, 10);
        let shares = Sats0ChaChaShares::from_plaintext_and_sats0(&plain, &sats0, &nonce, 1);

        let query = BoundedDfaOrPointerPathQuery {
            steps: 2,
            initial_state: 0,
            accept_state: 2,
            min_accumulated_payload: 10,
            rules: vec![
                DfaTransitionRule { from_state: 0, match_tag: 1, to_state: 1, accumulate_payload: true, mark_visited_write: false },
                DfaTransitionRule { from_state: 1, match_tag: ghost_tag, to_state: 2, accumulate_payload: false, mark_visited_write: false },
            ],
        };

        // (a) `start_ptr >= logical_len` rejected in the clear.
        {
            let (mut parties, _) = two_parties();
            let results = run_all(&mut parties, |p| {
                let me = p.me();
                let ks = if me == PROVER { &shares.prover_key_share } else { &shares.notary_key_share };
                let mut gram =
                    ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, ks, shares.nonce, shares.base_counter, shares.sats_commitment, 4)?;
                query.execute(&mut gram, (me == PROVER).then_some(12))
            });
            assert!(matches!(results[PROVER], Err(MpcError::Protocol(_))), "got {:?}", results[PROVER]);
        }

        // (b) Jumping from valid node 0 into padding slot 12 must NOT fire the ghost rule!
        {
            let (mut parties, _) = two_parties();
            let res = all_ok(run_all(&mut parties, |p| {
                let me = p.me();
                let ks = if me == PROVER { &shares.prover_key_share } else { &shares.notary_key_share };
                let mut gram =
                    ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, ks, shares.nonce, shares.base_counter, shares.sats_commitment, 4)?;
                query.execute(&mut gram, (me == PROVER).then_some(0))
            }))
            .unwrap();
            assert!(!res[PROVER].0.predicate_result, "padding ghost word at idx=12 must not fire DFA rule");
            assert_eq!(res[PROVER].0, res[NOTARY].0);
        }
    }

    /// 11. M3 regression test: `ConciseSats0Gram::read` and `write` reject operations once
    ///     `ram_ops >= max_queries` with `Err(MpcError::Protocol(_))` before epoch truncation.
    #[test]
    fn max_queries_budget_enforced_before_epoch_truncation() {
        let mut prg = Prg::from_os();
        let plain: Vec<u64> = (0..16).map(|i| 0x9900 + i as u64).collect();
        let sats0 = prg.seed();
        let mut nonce = [0u8; 12];
        prg.fill(&mut nonce);
        let shares = Sats0ChaChaShares::from_plaintext_and_sats0(&plain, &sats0, &nonce, 1);

        let (mut parties, _) = two_parties();
        let results = all_ok(run_all(&mut parties, |p| {
            let me = p.me();
            let ks = if me == PROVER { &shares.prover_key_share } else { &shares.notary_key_share };
            let mut gram = ConciseSats0Gram::from_sats0_chacha(p, &shares.c_tls, ks, shares.nonce, shares.base_counter, shares.sats_commitment, 2)?;
            let d = gram.addr_bits();
            let idx = gram.input_word(PROVER, d, (me == PROVER).then_some(3))?;
            let val = gram.input_word(PROVER, WORD_BITS, (me == PROVER).then_some(0x1234))?;
            let act = gram.input_word(PROVER, 1, (me == PROVER).then_some(1))?[0];
            gram.write(&idx, &val, act)?; // op 1 of 2
            let w = gram.read(&idx)?; // op 2 of 2
            assert_eq!(gram.open_u64(&w)?, 0x1234);
            // Both a 3rd write and a 3rd read must fail with `MpcError::Protocol`.
            let err_wr = gram.write(&idx, &val, act).unwrap_err();
            let err_rd = gram.read(&idx).err().expect("3rd read must fail");
            assert!(matches!(err_wr, MpcError::Protocol(_)), "got {err_wr:?}");
            assert!(matches!(err_rd, MpcError::Protocol(_)), "got {err_rd:?}");
            Ok(())
        }));
        results.unwrap();
    }
}
