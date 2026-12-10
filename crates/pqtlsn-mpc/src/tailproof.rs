//! The proved tail ([`crate::keyupdate::RequestSplit::ProvedTail`]): the notary seals the request
//! after a client `KeyUpdate` under `CATS_1`, and before the prover sends one byte of it, proves to
//! the prover in zero knowledge that the keystream it used is the one `CATS_1` gives.
//!
//! # Why the prover needs a proof
//!
//! After the split only the notary holds `CATS_1` (so the prover cannot write the tail, which is
//! what makes the tail attested: review F2's (K) against the prover). But the prover then sends
//! records it cannot open, and a notary that sealed another body of the same length would have it
//! executed under the prover's credential (`Fault::SubstituteTail`; the split as built, refused
//! in the two-party mode until now). The tail is public, so `ct xor template[split..]` is the
//! keystream the records must carry; what the prover lacks is a way to know that keystream is
//! ChaCha20 under the key `CATS_1` gives. This module proves exactly that.
//!
//! # The commitment
//!
//! The key-update stage keeps `CATS_1` and decodes it to the notary. The notary then inputs the
//! `CATS_1` it decoded into one more stage, [`crate::keyupdate::cats1_equality_stage`], which shows
//! both parties `kept xor input`, all zero. In the asymmetric engine ([`crate::gtp`]) the notary's
//! active label of an input wire with value `z` is its abit-layer MAC `W^0 xor z Delta_0`, and the
//! prover (the garbler) holds the zero-label `W^0` and `Delta_0`: an IT-MAC on `z` under the
//! prover's global key, the relation [`crate::quicksilver`] proves over, with the roles of the
//! session reversed. The notary is the QuickSilver prover, the session's prover the verifier; the
//! random authenticated bits are rows of the same two-party pool (the notary's bit with its MAC
//! under `Delta_0`, the prover's key).
//!
//! * The notary cannot use another `CATS_1`: its input is bound to the true one by the zero output
//!   (garbling authenticity: it cannot produce the labels of a nonzero output as zero), and an input
//!   bit other than the one it entered needs `W^0 xor (1 - z) Delta_0`; `Delta_0` is never sent
//!   (`Fault::WrongTailKey` is refused).
//! * It cannot lie about a gate: QuickSilver soundness, `(t + 3) / 2^127` for `t` AND gates
//!   (`Delta_0` has its low bit fixed to 1 for point-and-permute, so it has 127 uniform bits).
//! * The prover learns nothing about `CATS_1` from the proof: the input MACs are never sent, every
//!   `d_i` is masked by a uniform pool bit the prover holds only a key for, `(U, V)` by the VOPE
//!   mask, and the opened wires are the keystream, which the prover computes itself as
//!   `ct xor template`.
//! * Why the input labels and not the kept output labels: a garbler can skew the labels on the
//!   terminal rows of the key-update stage (an offset other than `Delta_0`) without changing any
//!   decoded value, which the forward proof (over values) does not see; proving from skewed labels
//!   leaks the skewed bits through `U xor V Delta_0` (review F2, `PQTLSN_OPUS_GTP_LABEL_REVIEW.md`;
//!   `tests::skewed_labels_leak_the_skewed_bits_to_the_garbler` shows the algebra). Input labels
//!   come from the malicious-secure abit layer. Garbled ahead, the garbler's translation can still
//!   move each by a constant of its choosing (a function of its own view, in which `z` is padded),
//!   and a skew independent of `z` moves the check by a value the garbler computes itself: nothing
//!   about `z` (`tests::a_constant_skew_on_the_input_labels_tells_the_garbler_nothing`). A skewed
//!   kept label can still show in the equality stage's output to the prover; with the engine
//!   comparing output labels by commit-then-compare (review F1) that is one predicate the garbler
//!   chose, answered by whether the session goes on (an abort ends it), as for every stage's test
//!   (`gtp::tests::a_skewed_kept_label_shows_only_at_the_equality_stage_and_the_input_labels_stay_macs`).
//!
//! # The circuit
//!
//! Two Lean programs with evaluation theorems, composed by linear wiring only:
//! `traffic_keys_sha256` (`PqTlsn.Circuit.Resumption.trafficKeys_eval`:
//! `HKDF-Expand-Label(s, "key", "", 32) ‖ HKDF-Expand-Label(s, "iv", "", 12)`, RFC 8446 §7.3) once,
//! then `chacha20_block` (`PqTlsn.Circuit.ChaCha20.chacha_circuit_eval`, RFC 8439 §2.3) for block
//! `1 + j` of record `seq`, under the nonce `iv xor (0^32 ‖ be64(seq))` (RFC 8446 §5.3; the XOR
//! with a public constant is free on IT-MACs) and the counter as public input bits. Block 0, the
//! Poly1305 key, is not in it: the tag needs no proof (a wrong tag makes the server refuse the
//! record, a denial; a right tag over the right ciphertext is the honest record).
//! [`keystream_matches_record_layer`] checks the composition against the record layer.
//!
//! # Rounds and memory
//!
//! One QuickSilver instance per tail record (at most 257 blocks, about 2.7M AND, its pool rows
//! about 90 MB at 33 bytes each), three messages each: `d` (seat), `chi` (prover), `(U, V,
//! digest)` (seat). The wires of `CATS_1`'s key and IV, authenticated by the first instance's
//! check, are inputs of the later ones.
//!
//! # What it does not give
//!
//! The notary still holds `CATS_1`. A notary that is also on the network path between the prover
//! and the server can drop the proved records and put another tail of its own (same length, the
//! head fixed) in their place, once, under the prover's credential, and the prover does not
//! learn of it. With one joint record a seat on the path can only deny service. That is the
//! policy's weakening, signed in the statement's split byte ([`crate::keyupdate`]).

use crate::abit::{pack_bits, unpack_bits};
use crate::circuit::{Bit, Builder, Circuit};
use crate::error::{cheat, Check, MpcError, Result};
use crate::gtp::{NOTARY, PROVER};
use crate::party::Party;
use crate::quicksilver::{commit_ands, PBit, Prover, Verifier, MASK_BITS};
use crate::xorand::{Artifact, Program};
use pqtlsn_crypto::ct::mask128;
use pqtlsn_tls::wire::CONTENT_APPLICATION_DATA;
use std::sync::OnceLock;

/// Bits of `CATS_1` (SHA-256 suites).
pub const SECRET_BITS: usize = 256;

struct Circuits {
    /// `CATS_1` (inputs 0..256) to `key ‖ iv` (352 output bits).
    keys: Circuit,
    keys_out: Vec<Bit>,
    /// Key (256), counter (32, little-endian), nonce (96) to 512 keystream bits.
    block: Circuit,
    block_out: Vec<Bit>,
}

fn circuits() -> &'static Circuits {
    static C: OnceLock<Circuits> = OnceLock::new();
    C.get_or_init(|| {
        let mut b = Builder::new();
        let s = b.inputs(NOTARY, SECRET_BITS);
        let keys_out = Program::TrafficKeysSha256.prog().instantiate(&mut b, &s);
        let keys = b.finish();
        let mut b = Builder::new();
        let x = b.inputs(NOTARY, 256 + 32 + 96);
        let block_out = Artifact::ChaCha20Block.circuit().instantiate(&mut b, &x);
        let block = b.finish();
        assert_eq!((keys_out.len(), block_out.len()), (352, 512));
        Circuits { keys, keys_out, block, block_out }
    })
}

/// The content of a record and its inner content type: the bytes the keystream covers.
fn inner_len(content: usize) -> usize {
    content + 1
}

/// The pool rows of the instance for one record of `content` bytes; `first` includes the key
/// derivation.
#[must_use]
pub fn rows_for(first: bool, content: usize) -> usize {
    let c = circuits();
    let blocks = inner_len(content).div_ceil(64);
    usize::from(first) * c.keys.ands + blocks * c.block.ands + MASK_BITS
}

/// AND gates proved for a tail of `contents` record contents.
#[must_use]
pub fn proved_ands(contents: &[usize]) -> usize {
    contents.iter().enumerate().map(|(i, c)| rows_for(i == 0, *c) - MASK_BITS).sum()
}

/// `iv xor (0^32 ‖ be64(seq))` as bits (byte `i` bit `b` at `8 i + b`).
fn seq_bits(seq: u64) -> Vec<u8> {
    let mut pad = [0u8; 12];
    pad[4..].copy_from_slice(&seq.to_be_bytes());
    (0..96).map(|i| (pad[i / 8] >> (i % 8)) & 1).collect()
}

fn counter_bits(counter: u32) -> impl Iterator<Item = u8> {
    (0..32).map(move |i| ((counter >> i) & 1) as u8)
}

fn read<T: Copy>(w: &[T], out: &[Bit], constant: impl Fn(bool) -> T) -> Vec<T> {
    out.iter()
        .map(|b| match *b {
            Bit::Wire(x) => w[x as usize],
            Bit::Const(v) => constant(v),
        })
        .collect()
}

/// The notary's side: `CATS_1` as authenticated bits (its value and active label per wire).
pub struct Seat {
    secret: Vec<PBit>,
    /// `key ‖ iv`, after the first record's instance.
    key_iv: Option<Vec<PBit>>,
}

impl Seat {
    #[must_use]
    pub fn new(secret: Vec<PBit>) -> Self {
        assert_eq!(secret.len(), SECRET_BITS);
        Self { secret, key_iv: None }
    }

    fn block_inputs<T: Copy>(key_iv: &[T], counter: u32, seq: u64, cst: impl Fn(u8) -> T, xor: impl Fn(T, u8) -> T) -> Vec<T> {
        let mut x: Vec<T> = key_iv[..256].to_vec();
        x.extend(counter_bits(counter).map(&cst));
        x.extend(key_iv[256..352].iter().zip(seq_bits(seq)).map(|(v, s)| xor(*v, s)));
        x
    }

    /// Pass 1 for record `seq` of `content` bytes: the `d_i` of every AND gate. `vole` are the
    /// bits of this instance's rows.
    pub fn commit(&self, seq: u64, content: usize, vole: &[u8]) -> Vec<u8> {
        let c = circuits();
        let mut d = Vec::new();
        let mut at = 0;
        let key_iv: Vec<u8> = match &self.key_iv {
            Some(k) => k.iter().map(|p| p.bit).collect(),
            None => {
                let bits: Vec<u8> = self.secret.iter().map(|p| p.bit).collect();
                let w = commit_ands(&c.keys, &bits, &vole[..c.keys.ands], &mut d);
                at = c.keys.ands;
                read(&w, &c.keys_out, u8::from)
            }
        };
        for j in 0..inner_len(content).div_ceil(64) {
            let x = Self::block_inputs(&key_iv, 1 + j as u32, seq, |b| b, |v, s| v ^ s);
            commit_ands(&c.block, &x, &vole[at..at + c.block.ands], &mut d);
            at += c.block.ands;
        }
        d
    }

    /// Pass 2 after the challenge: `(U, V, digest of the opened keystream MACs)`.
    pub fn answer(&mut self, seq: u64, content: usize, vole: &[PBit], chi: u128) -> (u128, u128, [u8; 32]) {
        let c = circuits();
        let mut p = Prover::new(chi);
        let mut at = 0;
        if self.key_iv.is_none() {
            let w = p.circuit(&c.keys, &self.secret, &vole[..c.keys.ands]);
            at = c.keys.ands;
            self.key_iv = Some(read(&w, &c.keys_out, PBit::constant));
        }
        let key_iv = self.key_iv.clone().expect("set above");
        let bits = 8 * inner_len(content);
        for j in 0..inner_len(content).div_ceil(64) {
            let x = Self::block_inputs(&key_iv, 1 + j as u32, seq, |b| PBit::constant(b == 1), |v, s| PBit { bit: v.bit ^ s, mac: v.mac });
            let w = p.circuit(&c.block, &x, &vole[at..at + c.block.ands]);
            at += c.block.ands;
            for (i, o) in read(&w, &c.block_out, PBit::constant).into_iter().enumerate() {
                if 512 * j + i < bits {
                    p.open(o);
                }
            }
        }
        p.finish(&vole[at..at + MASK_BITS])
    }
}

/// The prover's side: its keys for the notary's `CATS_1` wires (the zero-labels) under its
/// `Delta_0`.
pub struct Checker {
    delta: u128,
    secret: Vec<u128>,
    key_iv: Option<Vec<u128>>,
}

impl Checker {
    #[must_use]
    pub fn new(delta: u128, secret: Vec<u128>) -> Self {
        assert_eq!(secret.len(), SECRET_BITS);
        Self { delta, secret, key_iv: None }
    }

    /// Whether record `seq` carries the keystream `CATS_1` gives over `inner` (its content and
    /// content type), given the record's ciphertext `ct`, the seat's `d` and answer, and this
    /// instance's row keys.
    #[allow(clippy::too_many_arguments)]
    pub fn check(&mut self, seq: u64, inner: &[u8], ct: &[u8], vole: &[u128], d: &[u8], chi: u128, u: u128, v: u128, opened: &[u8; 32]) -> bool {
        let c = circuits();
        if ct.len() != inner.len() {
            return false;
        }
        let delta = self.delta;
        let mut ver = Verifier::new(delta, chi);
        let (mut at, mut dk) = (0, 0);
        if self.key_iv.is_none() {
            let w = ver.circuit(&c.keys, &self.secret, &vole[..c.keys.ands], &d[..c.keys.ands]);
            (at, dk) = (c.keys.ands, c.keys.ands);
            self.key_iv = Some(read(&w, &c.keys_out, |b| delta & mask128(b)));
        }
        let key_iv = self.key_iv.clone().expect("set above");
        for j in 0..inner.len().div_ceil(64) {
            let x = Seat::block_inputs(&key_iv, 1 + j as u32, seq, |b| delta & mask128(b == 1), |k, s| k ^ (delta & mask128(s == 1)));
            let w = ver.circuit(&c.block, &x, &vole[at..at + c.block.ands], &d[dk..dk + c.block.ands]);
            at += c.block.ands;
            dk += c.block.ands;
            for (i, k) in read(&w, &c.block_out, |b| delta & mask128(b)).into_iter().enumerate() {
                let byte = 64 * j + i / 8;
                if byte < inner.len() {
                    ver.open(k, (ct[byte] ^ inner[byte]) >> (i % 8) & 1 == 1);
                }
            }
        }
        if dk != d.len() {
            return false;
        }
        // The keys of `key ‖ iv` stay for the later records whatever this check says: they are this
        // side's keys, fixed by its own inputs, and a refused tail is refused as a whole.
        ver.check(&vole[at..at + MASK_BITS], u, v, opened)
    }
}

/// The notary: prove every tail record of `contents` (the content length of each, in order) to
/// the prover.
pub fn prove(party: &mut Party, seat: &mut Seat, contents: &[usize]) -> Result<()> {
    for (seq, content) in contents.iter().enumerate() {
        let need = rows_for(seq == 0, *content);
        party.ensure_abits(need)?;
        let rows = party.pre.pool.take(need);
        let d = seat.commit(seq as u64, *content, &rows.bits);
        party.net.send(PROVER, pack_bits(&d))?;
        let chi = u128::from_le_bytes(party.net.recv(PROVER)?.as_slice().try_into().map_err(|_| MpcError::Malformed("challenge"))?);
        let vole: Vec<PBit> = (0..need).map(|i| PBit { bit: rows.bits[i], mac: rows.mac(i, PROVER) }).collect();
        let (u, v, opened) = seat.answer(seq as u64, *content, &vole, chi);
        let mut ans = u.to_le_bytes().to_vec();
        ans.extend_from_slice(&v.to_le_bytes());
        ans.extend_from_slice(&opened);
        party.net.send(PROVER, ans)?;
    }
    Ok(())
}

/// The prover: check that `records` (generation one, numbered from 0) are `tail` under the
/// keystream `CATS_1` gives, before any of them is sent. `Err(Cheat { Proof, notary })` otherwise.
pub fn check(party: &mut Party, checker: &mut Checker, records: &[Vec<u8>], tail: &[u8]) -> Result<()> {
    let chunks: Vec<&[u8]> = tail.chunks(crate::keyupdate::MAX_RECORD_CONTENT).collect();
    if records.len() != chunks.len() {
        return cheat(Check::Proof, NOTARY);
    }
    let mut refused = false;
    for (seq, (raw, chunk)) in records.iter().zip(&chunks).enumerate() {
        let mut inner = chunk.to_vec();
        inner.push(CONTENT_APPLICATION_DATA);
        let len = inner.len() + 16;
        let header = [CONTENT_APPLICATION_DATA, 3, 3, (len >> 8) as u8, len as u8];
        let need = rows_for(seq == 0, chunk.len());
        party.ensure_abits(need)?;
        let rows = party.pre.pool.take(need);
        let ands = need - MASK_BITS;
        let d = unpack_bits(&party.net.recv(NOTARY)?, ands)?;
        let chi = party.prg.next_u128();
        party.net.send(NOTARY, chi.to_le_bytes().to_vec())?;
        let ans = party.net.recv(NOTARY)?;
        if ans.len() != 64 {
            return Err(MpcError::Malformed("tail proof answer"));
        }
        let u = u128::from_le_bytes(ans[..16].try_into().expect("16"));
        let v = u128::from_le_bytes(ans[16..32].try_into().expect("16"));
        let opened: [u8; 32] = ans[32..].try_into().expect("32");
        let keys: Vec<u128> = (0..need).map(|i| rows.key(i, NOTARY)).collect();
        let well_formed = raw.len() == 5 + len && raw[..5] == header;
        let ct = if well_formed { &raw[5..5 + inner.len()] } else { &[][..] };
        // Every record's exchange runs to the end, so a refusal leaves no message unread.
        refused |= !well_formed || !checker.check(seq as u64, &inner, ct, &keys, &d, chi, u, v, &opened);
    }
    if refused {
        return cheat(Check::Proof, NOTARY);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::bytes_to_bits;
    use pqtlsn_crypto::rng::Prg;
    use pqtlsn_crypto::tls13::CipherSuite;

    /// Ideal VOLE: `n` random authenticated bits under `delta`.
    fn vole(prg: &mut Prg, delta: u128, n: usize) -> (Vec<PBit>, Vec<u128>) {
        (0..n)
            .map(|_| {
                let bit = u8::from(prg.next_bool());
                let key = prg.next_u128();
                (PBit { bit, mac: key ^ (delta & mask128(bit == 1)) }, key)
            })
            .unzip()
    }

    /// `secret` committed under `delta`.
    fn commit(prg: &mut Prg, delta: u128, secret: &[u8]) -> (Vec<PBit>, Vec<u128>) {
        bytes_to_bits(secret)
            .into_iter()
            .map(|b| {
                let key = prg.next_u128();
                (PBit { bit: u8::from(b), mac: key ^ (delta & mask128(b)) }, key)
            })
            .unzip()
    }

    enum Lie {
        None,
        /// The seat proves about another secret, with MACs it cannot have.
        OtherSecret,
        /// The seat's records are another tail under the right secret.
        OtherTail,
        D,
    }

    fn run(lie: Lie, content: &[u8]) -> bool {
        let suite = CipherSuite::ChaCha20Poly1305Sha256;
        let mut prg = Prg::new(&[3; 32], 0);
        let delta = prg.next_u128() | 1;
        let cats1: Vec<u8> = (0..32).map(|i| i as u8 ^ 0xa5).collect();
        let (mut sbits, keys) = commit(&mut prg, delta, &cats1);
        if matches!(lie, Lie::OtherSecret) {
            sbits[3].bit ^= 1;
        }
        let sealed = if matches!(lie, Lie::OtherTail) {
            let mut other = content.to_vec();
            other[0] ^= 1;
            other
        } else {
            content.to_vec()
        };
        let records = crate::keyupdate::seal_tail(suite, &cats1, &sealed).unwrap();
        let mut seat = Seat::new(sbits);
        let mut checker = Checker::new(delta, keys);
        for (seq, (raw, chunk)) in records.iter().zip(content.chunks(crate::keyupdate::MAX_RECORD_CONTENT)).enumerate() {
            let need = rows_for(seq == 0, chunk.len());
            let (p, k) = vole(&mut prg, delta, need);
            let bits: Vec<u8> = p.iter().map(|x| x.bit).collect();
            let mut d = seat.commit(seq as u64, chunk.len(), &bits);
            if matches!(lie, Lie::D) {
                d[100] ^= 1;
            }
            let chi = prg.next_u128();
            let (u, v, o) = seat.answer(seq as u64, chunk.len(), &p, chi);
            let mut inner = chunk.to_vec();
            inner.push(CONTENT_APPLICATION_DATA);
            if !checker.check(seq as u64, &inner, &raw[5..5 + inner.len()], &k, &d, chi, u, v, &o) {
                return false;
            }
        }
        true
    }

    /// The composition (Lean `traffic_keys_sha256`, then `chacha20_block` at counter `1 + j` under
    /// `iv xor seq`) evaluated in the clear is the keystream the record layer puts on record `seq`.
    #[test]
    fn keystream_matches_record_layer() {
        let suite = CipherSuite::ChaCha20Poly1305Sha256;
        let cats1: Vec<u8> = (0..32).map(|i| (i * 7) as u8).collect();
        let tail: Vec<u8> = (0..crate::keyupdate::MAX_RECORD_CONTENT + 100).map(|i| (i % 251) as u8).collect();
        let records = crate::keyupdate::seal_tail(suite, &cats1, &tail).unwrap();
        let c = circuits();
        let w = c.keys.eval(&bytes_to_bits(&cats1));
        let key_iv: Vec<u8> = c.keys_out.iter().map(|b| u8::from(Circuit::read(&w, *b))).collect();
        for (seq, (raw, chunk)) in records.iter().zip(tail.chunks(crate::keyupdate::MAX_RECORD_CONTENT)).enumerate() {
            let mut inner = chunk.to_vec();
            inner.push(CONTENT_APPLICATION_DATA);
            for j in 0..inner.len().div_ceil(64) {
                let x = Seat::block_inputs(&key_iv, 1 + j as u32, seq as u64, |b| b, |v, s| v ^ s);
                let x: Vec<bool> = x.iter().map(|b| *b == 1).collect();
                let w = c.block.eval(&x);
                let ks: Vec<bool> = c.block_out.iter().map(|b| Circuit::read(&w, *b)).collect();
                let ks = crate::circuit::bits_to_bytes(&ks);
                for (i, k) in ks.iter().enumerate() {
                    let at = 64 * j + i;
                    if at < inner.len() {
                        assert_eq!(raw[5 + at] ^ inner[at], *k, "record {seq} byte {at}");
                    }
                }
            }
        }
        println!("traffic keys {} AND, one block {} AND", c.keys.ands, c.block.ands);
    }

    /// Why the proof does not start from the kept output labels (module documentation): if the
    /// notary's input MACs carried a skew `E` the garbler chose (`W^0 xor z Delta'` in place of
    /// `W^0 xor z Delta_0`, which no decoded value shows), the garbler would recover the skewed bits
    /// from one honest reverse proof by testing hypotheses against its own check: exactly the true
    /// one passes. The session now proves from the abit-layer input labels of
    /// `keyupdate::cats1_equality_stage`, which the garbler cannot skew.
    #[test]
    fn skewed_labels_leak_the_skewed_bits_to_the_garbler() {
        let mut prg = Prg::new(&[5; 32], 0);
        let delta = prg.next_u128() | 1;
        let e = prg.next_u128() & !1;
        let cats1: Vec<u8> = (0..32).map(|i| (i as u8).wrapping_mul(29) ^ 0x3c).collect();
        let (mut sbits, keys) = commit(&mut prg, delta, &cats1);
        const K: usize = 8;
        for p in &mut sbits[..K] {
            p.mac ^= e & mask128(p.bit == 1);
        }
        let tail = b"{\"q\":\"a body\"}".to_vec();
        let records = crate::keyupdate::seal_tail(CipherSuite::ChaCha20Poly1305Sha256, &cats1, &tail).unwrap();
        let mut seat = Seat::new(sbits);
        let need = rows_for(true, tail.len());
        let (p, k) = vole(&mut prg, delta, need);
        let bits: Vec<u8> = p.iter().map(|x| x.bit).collect();
        let d = seat.commit(0, tail.len(), &bits);
        let chi = prg.next_u128();
        let (u, v, o) = seat.answer(0, tail.len(), &p, chi);
        let mut inner = tail.clone();
        inner.push(CONTENT_APPLICATION_DATA);
        let ct = &records[0][5..5 + inner.len()];
        let passing: Vec<u32> = (0..1u32 << K)
            .filter(|h| {
                let mut guess = keys.clone();
                for (j, g) in guess[..K].iter_mut().enumerate() {
                    *g ^= e & mask128((h >> j) & 1 == 1);
                }
                Checker::new(delta, guess).check(0, &inner, ct, &k, &d, chi, u, v, &o)
            })
            .collect();
        let truth: u32 = (0..K).map(|j| u32::from(bytes_to_bits(&cats1)[j]) << j).sum();
        assert_eq!(passing, vec![truth], "the garbler learns the skewed bits");
    }

    /// What the garbler can do to the input labels the proof starts from: garbled ahead, the
    /// notary's label of an input wire is its abit MAC moved by the garbler's translation, so the
    /// garbler can move it by a `D_j` of its choosing, a function of what it holds and of `e`
    /// (which pads `z`), never of `z` itself. Such a skew is the same as the garbler holding the
    /// keys `K_j xor D_j`: the check moves by a value it computes (`eps_a K_b xor eps_b K_a xor
    /// eps_a eps_b` per AND gate, no `z` in it). Of the hypotheses "skew `D_j` reached wire `j`",
    /// exactly "all of them" passes, for every `CATS_1`.
    /// Contrast [`skewed_labels_leak_the_skewed_bits_to_the_garbler`], where the skew is `z E`.
    #[test]
    fn a_constant_skew_on_the_input_labels_tells_the_garbler_nothing() {
        const K: usize = 8;
        let tail = b"{\"q\":\"a body\"}".to_vec();
        let mut inner = tail.clone();
        inner.push(CONTENT_APPLICATION_DATA);
        let passing = |cats1: &[u8]| -> Vec<u32> {
            let mut prg = Prg::new(&[6; 32], 0);
            let delta = prg.next_u128() | 1;
            let d: Vec<u128> = (0..K).map(|_| prg.next_u128()).collect();
            let (mut sbits, keys) = commit(&mut prg, delta, cats1);
            for (p, dj) in sbits.iter_mut().zip(&d) {
                p.mac ^= dj;
            }
            let records = crate::keyupdate::seal_tail(CipherSuite::ChaCha20Poly1305Sha256, cats1, &tail).unwrap();
            let mut seat = Seat::new(sbits);
            let need = rows_for(true, tail.len());
            let (p, k) = vole(&mut prg, delta, need);
            let bits: Vec<u8> = p.iter().map(|x| x.bit).collect();
            let dd = seat.commit(0, tail.len(), &bits);
            let chi = prg.next_u128();
            let (u, v, o) = seat.answer(0, tail.len(), &p, chi);
            let ct = &records[0][5..5 + inner.len()];
            (0..1u32 << K)
                .filter(|h| {
                    let mut guess = keys.clone();
                    for (j, g) in guess[..K].iter_mut().enumerate() {
                        *g ^= d[j] & mask128((h >> j) & 1 == 1);
                    }
                    Checker::new(delta, guess).check(0, &inner, ct, &k, &dd, chi, u, v, &o)
                })
                .collect()
        };
        let one: Vec<u8> = (0..32).map(|i| (i as u8).wrapping_mul(29) ^ 0x3c).collect();
        let mut other = one.clone();
        other[0] ^= 0xff; // every skewed wire's bit flipped
        assert_eq!(passing(&one), vec![(1 << K) - 1]);
        assert_eq!(passing(&other), vec![(1 << K) - 1]);
    }

    #[test]
    fn an_honest_seat_passes_and_each_lie_is_refused() {
        let tail: Vec<u8> = (0..crate::keyupdate::MAX_RECORD_CONTENT + 300).map(|i| b'a' + (i % 26) as u8).collect();
        assert!(run(Lie::None, &tail));
        assert!(!run(Lie::OtherSecret, &tail));
        assert!(!run(Lie::OtherTail, &tail));
        assert!(!run(Lie::D, &tail));
    }
}
