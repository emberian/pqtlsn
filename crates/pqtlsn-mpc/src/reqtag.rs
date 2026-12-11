//! The request record's Poly1305 tag under ChaCha20-Poly1305, released only when every party's
//! shares of the powers of `r` are bound and correct. `n` computing parties (two to five), any
//! engine; `p = 2^130 - 5`, `k` Poly1305 blocks of the public ciphertext `c`.
//!
//! **Why.** The shares of `P_j = r^j` come from Gilboa products ([`Party::arith_mul`]), whose OT
//! sender can add `d * 2^t` to every message and move the receiver's output by `d` times its share
//! of the factor (`arith::tests::a_skewing_sender_turns_an_altered_ciphertext_into_the_honest_tag`).
//! A party that does so on the ladder's last doubling, and accumulates another ciphertext `c'` in
//! its own share, makes the tag stage output the valid tag of `c'` while every other party holds
//! `c`: the party holding the server connection sends `c' ‖ tag` and the seats attest `c`. The
//! garbled stages cannot see it: the ladder and the accumulator inputs are outside them.
//!
//! **The check.** After the request stage (which keeps `r ‖ s`):
//! 1. **Ladder** as before: party `i` holds `P_(i,1..k)`, its share of `r` first.
//! 2. **Commitments** ([`commit`]): every party commits its `k` shares under every other party's
//!    `Δ_j` (IT-MACs over `F_p`, `M = K + Δ_j x`): one Gilboa product `Δ_j u` per value and pair,
//!    then `x - u` in the clear. Opening another value needs `Δ_j`.
//! 3. **Challenge `ρ`** (commit-then-open coin toss, bound to the record). Each party forms
//!    `A_i = Σ_(q<k) ρ^q P_(i,q+1)`, `B_i = Σ_(q<k) ρ^q P_(i,q)` (`P_0 = 1` at party 0) and
//!    `C_i = Σ_t c_t P_(i,k-t)`, and the matching MAC and key combinations.
//! 4. **Inputs fixed**: a stage with no gates keeps every party's `A_i, B_i, C_i`.
//! 5. **Challenge `λ1, λ2`**, a second coin toss.
//! 6. **Tag** (the Lean program `req_tag_n<n>`, theorem
//!    `PqTlsn.Circuit.RequestTag.reqTag_eval`): `pass = (A = r B) ∧ ∀ v, Δ_v Z + K_v = Σ_i M_(i,v)`
//!    with `Z = A + λ1 B + λ2 C`, and the output is `pass` and `pass · ((C + s) mod 2^128)`.
//!    Verifier `v` inputs `Δ_v`, its key combination `K_v` on the others' commitments (with the
//!    public `P_0 = 1` of party 0 as the constant `-Δ_v λ1`), and `M_(v,v) = Δ_v Z_v` for itself.
//!
//! **Against any coalition that leaves one party `v` honest.** The argument is the response
//! check's ([`crate::respcheck`], "Why a seat cannot force a pass"), with the coalition in the
//! seat's place and `v` verifying:
//! - *Fixed before each coin.* Before `ρ`: every party's committed values (its OT choice bits and
//!   the offsets it sent), hence the summed `P̃_j`. Before `λ`: every party's wires `A_i, B_i, C_i`
//!   (step 4), hence the coalition's total differences `(α, β, γ)` from the same combinations of
//!   its committed values.
//! - *Wires are the committed values.* `v`'s equation reduces to the coalition's total `Z` equal to
//!   its committed total (`v`'s own `Δ_v Z_v` is on both sides). If `(α, β, γ) ≠ 0` then
//!   `α + λ1 β + λ2 γ ≠ 0` except with probability `2^-128`, and passing then needs `Δ_v`: `1/p`.
//!   Offsets that coalition members cancel among themselves leave the totals, which are all the
//!   program uses, unchanged.
//! - *The committed values are the powers.* `A = r B` on them is
//!   `Σ_q ρ^q (P̃_(q+1) - r P̃_q) = 0`, coefficients fixed before `ρ`: `P̃_q = r^q` for every `q`
//!   except with probability `(k - 1)/2^128`. So `C` is the accumulator of the public `c` and the
//!   tag is its tag.
//!
//! A party that knew a coin in time gets a tag the others did not compute, and each is a test with
//! its control (the coin known, the forgery out): `ρ` before the ladder gives the valid tag of
//! another ciphertext
//! (`tests::a_party_gets_an_altered_record_its_tag_only_if_it_knew_rho_before_committing`); `ρ`
//! before the commitment or `λ` before it pass a shifted accumulator
//! (`tests::a_party_that_would_use_rho_at_its_commitment_does_not_have_it`,
//! `tests::a_party_passes_a_shifted_tag_only_if_it_knew_lambda_before_its_inputs_were_fixed`). The
//! coins are the response check's toss, labelled with the record (`n`, sequence number,
//! ciphertext), fresh at every toss (`tests::no_challenge_repeats_within_a_record_or_in_the_next_session`);
//! a record's check is never run twice over one key: a failed check ends the session.
//!
//! A deviation can only make `pass` false: an abort before any tag exists, which any party could
//! cause by stopping. Under the asymmetric engine the two stages are proved with the others, so a
//! garbler that releases the tag anyway is refused the signature.

use crate::circuit::{Bit, Builder};
use crate::error::{Check, MpcError, Result};
use crate::garble::{Handle, Output, Stage};
use crate::party::Party;
use crate::respcheck::{challenge, coin_toss, Engine, Rig};
use crate::xorand::Program;
use pqtlsn_crypto::aead::chacha20_poly1305_mac_data;
use pqtlsn_crypto::field::Fe1305;
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::{poly1305, tls13};

fn fe_bits(v: &Fe1305) -> Vec<u8> {
    (0..130).map(|i| u8::from(v.bit(i))).collect()
}

fn fe_const(v: &Fe1305) -> Vec<Bit> {
    (0..130).map(|i| if v.bit(i) { Bit::ONE } else { Bit::ZERO }).collect()
}

fn from_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

fn dot(c: &[Fe1305], v: &[Fe1305]) -> Fe1305 {
    c.iter().zip(v).fold(Fe1305::ZERO, |a, (x, y)| a.add(&x.mul(y)))
}

/// The Poly1305 blocks of a request record's MAC input.
#[must_use]
pub fn mac_blocks(ct: &[u8]) -> Vec<Fe1305> {
    poly1305::blocks(&chacha20_poly1305_mac_data(&tls13::record_aad(ct.len() + 16), ct))
}

/// The emitted program for `n` parties.
pub fn program(n: usize) -> Result<Program> {
    match n {
        2 => Ok(Program::ReqTagN2),
        3 => Ok(Program::ReqTagN3),
        4 => Ok(Program::ReqTagN4),
        5 => Ok(Program::ReqTagN5),
        _ => Err(MpcError::Protocol("two to five parties compute")),
    }
}

/// One party's deviation, for the tests that show it gains nothing. Empty in a session.
#[derive(Clone, Default)]
pub(crate) struct Deviation {
    /// The deviating party.
    pub who: usize,
    /// `(m, i, d)`: on the ladder's doubling `m` (receiver factor `P_m`), add `d * 2^t` to its OT
    /// messages for product `i`.
    pub skew: Vec<(usize, usize, Fe1305)>,
    /// Accumulate these blocks (another ciphertext's) in its own share of `C`.
    pub local_blocks: Option<Vec<Fe1305>>,
    /// Added to its share of `C`.
    pub acc_offset: Option<Fe1305>,
    /// It commits to its share of `P_(j+1)` plus `commit_lies[j]`, and goes on computing with the share.
    pub commit_lies: Vec<Fe1305>,
    /// When it commits, if it already holds `ρ` it commits to powers off by `a_1 = −ρ a_2`,
    /// `a_2 (c_(k−2) − ρ c_(k−1)) = t`, `t` being what its `C` has beyond the public combination of
    /// its shares (`local_blocks`, `acc_offset`): its MAC combination then moves by `λ2 t` for every
    /// `λ` and covers it. If `ρ` is not out yet it commits to its shares.
    pub cover_if_rho_is_out: bool,
    /// Not a deviation: challenges every party uses in place of the tossed ones ([`Rig`]; `mu` unused).
    pub rig: Rig,
    /// Not a deviation: party 0 records the challenges it used (`ρ, λ1, λ2`).
    pub used: Option<std::sync::Arc<std::sync::Mutex<Vec<Fe1305>>>>,
}

impl Deviation {
    fn active(&self, me: usize) -> bool {
        me == self.who
            && (!self.skew.is_empty()
                || self.local_blocks.is_some()
                || self.acc_offset.is_some()
                || !self.commit_lies.is_empty()
                || self.cover_if_rho_is_out)
    }

    /// What this party commits to: its shares `powers`, unless it deviates. `rho_tag` labels the
    /// record's `ρ` toss.
    #[cfg_attr(not(test), allow(unused_variables))]
    fn committed(&self, me: usize, powers: &[Fe1305], blocks: &[Fe1305], rho_tag: &[u8]) -> Vec<Fe1305> {
        let mut out = powers.to_vec();
        if !self.active(me) {
            return out;
        }
        for (x, a) in out.iter_mut().zip(&self.commit_lies) {
            *x = x.add(a);
        }
        #[cfg(test)]
        if self.cover_if_rho_is_out {
            let out_rho = crate::respcheck::OPENED.with(|o| o.borrow().iter().rev().find(|(t, _)| t == rho_tag).map(|(_, c)| challenge(c, 0)));
            if let Some(rho) = self.rig.rho.or(out_rho) {
                let k = blocks.len();
                let mut t = self.acc_offset.unwrap_or(Fe1305::ZERO);
                if let Some(mine) = &self.local_blocks {
                    for q in 1..=k {
                        t = t.add(&mine[k - q].sub(&blocks[k - q]).mul(&powers[q - 1]));
                    }
                }
                let a2 = t.mul(&blocks[k - 2].sub(&rho.mul(&blocks[k - 1])).invert());
                out[0] = out[0].sub(&rho.mul(&a2));
                out[1] = out[1].add(&a2);
            }
        }
        out
    }
}

/// This party's shares of `r^1 .. r^k` from its share of `r`, the ladder `mpc_record` has always run.
fn ladder(p: &mut Party, r: Fe1305, k: usize, dev: &Deviation) -> Result<Vec<Fe1305>> {
    let me = p.me();
    let mut powers = vec![r];
    while powers.len() < k {
        let m = powers.len();
        let cnt = m.min(k - m);
        let top = vec![powers[m - 1]; cnt];
        let mut skew = Vec::new();
        if dev.active(me) {
            for &(at, i, d) in &dev.skew {
                if at == m && i < cnt {
                    skew.resize(cnt, Fe1305::ZERO);
                    skew[i] = skew[i].add(&d);
                }
            }
        }
        powers.extend(p.mul_skewed(&powers[..cnt], &top, &skew)?);
    }
    Ok(powers)
}

/// Every party commits its values `xs` (`k` each) under every other party's `delta`. Returns, for
/// every party `i` (`None` for itself), this party's keys `K` on `i`'s values, and, for every
/// party `j`, its own MACs `M` under `Δ_j`, with `M = K + Δ_j x`.
///
/// For each ordered pair (committer `i`, verifier `j`) and value: a Gilboa product of `Δ_j` (only
/// `j` inputs it) and a fresh uniform `u` (only `i`); `i` sends `j` the offset `x - u`, every third
/// party sends `j` its share of the product. `i`'s share is its MAC, and `j`'s key is minus the
/// other shares minus `Δ_j (x - u)`. The third parties' shares tell `j` nothing about `u`, which
/// `i`'s share masks.
#[allow(clippy::type_complexity)]
pub(crate) fn commit(p: &mut Party, delta: &Fe1305, xs: &[Fe1305]) -> Result<(Vec<Option<Vec<Fe1305>>>, Vec<Option<Vec<Fe1305>>>)> {
    let (me, n, k) = (p.me(), p.n(), xs.len());
    let pairs: Vec<(usize, usize)> = (0..n).flat_map(|i| (0..n).filter(move |&j| j != i).map(move |j| (i, j))).collect();
    let at = |i: usize, j: usize| pairs.iter().position(|&q| q == (i, j)).expect("an ordered pair");
    let u: Vec<Fe1305> = (0..k).map(|_| Fe1305::random(&mut p.prg)).collect();
    let mut xv = Vec::with_capacity(pairs.len() * k);
    let mut yv = Vec::with_capacity(pairs.len() * k);
    for &(i, j) in &pairs {
        for t in 0..k {
            xv.push(if me == j { *delta } else { Fe1305::ZERO });
            yv.push(if me == i { u[t] } else { Fe1305::ZERO });
        }
    }
    let prod = p.arith_mul(&xv, &yv)?;
    let peers: Vec<usize> = p.net.peers().collect();
    for &j in &peers {
        let mut msg = Vec::with_capacity((n - 1) * k * 17);
        for i in (0..n).filter(|&i| i != j) {
            for t in 0..k {
                let v = if i == me { xs[t].sub(&u[t]) } else { prod[at(i, j) * k + t] };
                msg.extend_from_slice(&v.to_bytes_le()[..17]);
            }
        }
        p.net.send(j, msg)?;
    }
    let mut got = vec![Vec::new(); n];
    for &q in &peers {
        let m = p.net.recv(q)?;
        if m.len() != (n - 1) * k * 17 {
            return Err(MpcError::Malformed("commitment offsets"));
        }
        got[q] = m;
    }
    // From peer q, the entry for committer i (i != me) is its (i')-th block, i' counting the
    // committers other than me in order.
    let entry = |q: usize, i: usize, t: usize| {
        let pos = (0..n).filter(|&c| c != me).position(|c| c == i).expect("a committer");
        let o = 17 * (pos * k + t);
        Fe1305::from_bytes_le(&got[q][o..o + 17])
    };
    let mut keys = vec![None; n];
    let mut macs = vec![None; n];
    for i in (0..n).filter(|&i| i != me) {
        let ks = (0..k)
            .map(|t| {
                let mut others = prod[at(i, me) * k + t];
                for q in (0..n).filter(|&q| q != i && q != me) {
                    others = others.add(&entry(q, i, t));
                }
                others.neg().sub(&delta.mul(&entry(i, i, t)))
            })
            .collect();
        keys[i] = Some(ks);
        macs[i] = Some((0..k).map(|t| prod[at(me, i) * k + t]).collect());
    }
    Ok((keys, macs))
}

/// What the tag stage gave: `pass`, and the tag (zero unless `pass`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub pass: bool,
    pub tag: [u8; 16],
}

/// The tag of request record `seq` with public ciphertext `ct`, from the request stage's kept
/// `r ‖ s` (258 handles) and this party's additive share of `r`. A failed check is
/// [`Check::Mac`]: no tag exists, and the record is not sent.
pub fn checked_tag<E: Engine>(e: &mut E, rs: &[Handle], seq: u64, ct: &[u8], r_share: Fe1305) -> Result<[u8; 16]> {
    tag_or_abort(e, rs, seq, ct, r_share, &Deviation::default())
}

/// [`checked_tag`] with this party's deviation (none in a session): the tag only when the check
/// passed, else the session aborts with [`Check::Mac`].
fn tag_or_abort<E: Engine>(e: &mut E, rs: &[Handle], seq: u64, ct: &[u8], r_share: Fe1305, dev: &Deviation) -> Result<[u8; 16]> {
    let o = checked_tag_with(e, rs, seq, ct, r_share, dev)?;
    if !o.pass {
        return Err(MpcError::Cheat { check: Check::Mac, peer: None });
    }
    Ok(o.tag)
}

pub(crate) fn checked_tag_with<E: Engine>(e: &mut E, rs: &[Handle], seq: u64, ct: &[u8], r_share: Fe1305, dev: &Deviation) -> Result<Outcome> {
    if rs.len() != 258 {
        return Err(MpcError::Protocol("the tag stage carries r and s"));
    }
    let (me, n) = (e.party().me(), e.party().n());
    let prog = program(n)?;
    let blocks = mac_blocks(ct);
    let k = blocks.len();
    // 1-2. The ladder, then the commitments.
    let powers = ladder(e.party(), r_share, k, dev)?;
    let delta = Fe1305::random(&mut e.party().prg);
    let bind = sha3_256_parts(&[b"pqtlsn/reqtag/record", &(n as u32).to_le_bytes(), &seq.to_be_bytes(), ct]);
    let rho_tag = [b"reqtag/rho".as_slice(), &bind].concat();
    let (keys, macs) = commit(e.party(), &delta, &dev.committed(me, &powers, &blocks, &rho_tag))?;
    // 3. rho, bound to the record.
    let rho = challenge(&coin_toss(e.party(), &rho_tag)?, 0);
    let rho = dev.rig.rho.unwrap_or(rho);
    // Coefficients on P_1 .. P_k (index q - 1): A has rho^(q-1), B rho^q (q < k), C c_(k-q).
    let mut ca = Vec::with_capacity(k);
    let mut cb = Vec::with_capacity(k);
    let mut rp = Fe1305::ONE;
    for q in 1..=k {
        ca.push(rp);
        rp = rp.mul(&rho);
        cb.push(if q < k { rp } else { Fe1305::ZERO });
    }
    let cc: Vec<Fe1305> = (1..=k).map(|q| blocks[k - q]).collect();
    let deviating = dev.active(me);
    let my_cc: Vec<Fe1305> = match (&dev.local_blocks, deviating) {
        (Some(b), true) => (1..=k).map(|q| b[k - q]).collect(),
        _ => cc.clone(),
    };
    let a = dot(&ca, &powers);
    let b = dot(&cb, &powers).add(if me == 0 { &Fe1305::ONE } else { &Fe1305::ZERO });
    let mut c = dot(&my_cc, &powers);
    if let (Some(d), true) = (dev.acc_offset, deviating) {
        c = c.add(&d);
    }
    // 4. Every party's A, B, C become kept input wires, fixed before lambda.
    let mut b1 = Builder::new();
    let mut fixed = Vec::new();
    for party in 0..n {
        fixed.extend(b1.inputs(party, 390));
    }
    let stage = Stage { id: sha3_256_parts(&[b"pqtlsn/reqtag/fixed", &bind]), circuit: b1.finish(), carried: vec![], outputs: vec![], keep: fixed };
    let mine: Vec<u8> = [a, b, c].iter().flat_map(fe_bits).collect();
    let fixed = e.run(&stage, &mine)?.kept;
    // 5. lambda.
    let coins = coin_toss(e.party(), &[b"reqtag/lambda".as_slice(), &bind].concat())?;
    let (l1, l2) = dev.rig.lambda.unwrap_or((challenge(&coins, 1), challenge(&coins, 2)));
    if let (0, Some(used)) = (me, &dev.used) {
        used.lock().map_err(|_| MpcError::Protocol("the challenge record"))?.extend([rho, l1, l2]);
    }
    let comb = |v: &[Fe1305]| dot(&ca, v).add(&l1.mul(&dot(&cb, v))).add(&l2.mul(&dot(&cc, v)));
    // This party's inputs: Δ, its key combination on the others' commitments (party 0's public
    // P_0 = 1 enters every other verifier's key as -Δ λ1), its MAC combination towards each
    // verifier (towards itself Δ Z with its own Z).
    let z = a.add(&l1.mul(&b)).add(&l2.mul(&c));
    let mut kk = Fe1305::ZERO;
    for ks in keys.iter().flatten() {
        kk = kk.add(&comb(ks));
    }
    if me != 0 {
        kk = kk.sub(&delta.mul(&l1));
    }
    let mut my_inputs = fe_bits(&delta);
    my_inputs.extend(fe_bits(&kk));
    for (v, ms) in macs.iter().enumerate() {
        let m = match ms {
            Some(ms) => comb(ms),
            None => {
                debug_assert_eq!(v, me);
                delta.mul(&z)
            }
        };
        my_inputs.extend(fe_bits(&m));
    }
    // 6. The program.
    let mut b2 = Builder::new();
    let carried_rs = b2.carried(258);
    let carried_fixed = b2.carried(390 * n);
    let mut x: Vec<Bit> = carried_rs.clone();
    x.extend(fe_const(&l1));
    x.extend(fe_const(&l2));
    for party in 0..n {
        x.extend_from_slice(&carried_fixed[390 * party..390 * (party + 1)]);
        x.extend(b2.inputs(party, 130 * (2 + n)));
    }
    let out = prog.prog().instantiate(&mut b2, &x);
    let mut carried = rs.to_vec();
    carried.extend_from_slice(&fixed);
    let stage = Stage {
        id: sha3_256_parts(&[b"pqtlsn/reqtag/tag", &bind, &coins]),
        circuit: b2.finish(),
        carried,
        outputs: vec![Output { bits: out, to: (0..n).collect() }],
        keep: vec![],
    };
    let res = e.run(&stage, &my_inputs)?;
    let v = res.outputs[0].as_ref().ok_or(MpcError::Protocol("the tag output"))?;
    if v.len() != 129 {
        return Err(MpcError::Malformed("the tag output"));
    }
    let tag: [u8; 16] = from_bits(&v[1..]).try_into().map_err(|_| MpcError::Malformed("the tag output"))?;
    Ok(Outcome { pass: v[0] == 1, tag })
}

/// The two stages for sizing the preprocessing of `n` parties (placeholder handles; `λ` all ones,
/// the most AND gates a challenge can leave after constant folding).
#[must_use]
pub fn sizing_stages(n: usize) -> Vec<Stage> {
    let Ok(prog) = program(n) else { return Vec::new() };
    let mut b1 = Builder::new();
    let mut keep = Vec::new();
    for party in 0..n {
        keep.extend(b1.inputs(party, 390));
    }
    let fixed = Stage { id: [0; 32], circuit: b1.finish(), carried: vec![], outputs: vec![], keep };
    let mut b2 = Builder::new();
    let mut x = b2.carried(258);
    let carried_fixed = b2.carried(390 * n);
    x.extend(vec![Bit::ONE; 260]);
    for party in 0..n {
        x.extend_from_slice(&carried_fixed[390 * party..390 * (party + 1)]);
        x.extend(b2.inputs(party, 130 * (2 + n)));
    }
    let out = prog.prog().instantiate(&mut b2, &x);
    let tag = Stage {
        id: [0; 32],
        circuit: b2.finish(),
        carried: vec![0; 258 + 390 * n],
        outputs: vec![Output { bits: out, to: (0..n).collect() }],
        keep: vec![],
    };
    vec![fixed, tag]
}

/// Authenticated bits the arithmetic of one record of `k` Poly1305 blocks takes at each party,
/// beyond the ladder's: the commitments' Gilboa products (130 per product).
#[must_use]
pub fn commit_abits(n: usize, k: usize) -> usize {
    130 * n * (n - 1) * k
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::garble::StageResult;
    use crate::party::{all_ok, local_parties, run_all};
    use pqtlsn_crypto::rng::Prg;

    struct Auth<'a>(&'a mut Party);
    impl Engine for Auth<'_> {
        fn party(&mut self) -> &mut Party {
            self.0
        }
        fn run(&mut self, stage: &Stage, inputs: &[u8]) -> Result<StageResult> {
            self.0.run_stage(stage, inputs)
        }
    }

    struct Asym<'a>(&'a mut Party, crate::gtp::Gtp);
    impl Engine for Asym<'_> {
        fn party(&mut self) -> &mut Party {
            self.0
        }
        fn run(&mut self, stage: &Stage, inputs: &[u8]) -> Result<StageResult> {
            self.1.run_stage(self.0, stage, inputs)
        }
    }

    fn bits(bytes: &[u8]) -> Vec<u8> {
        bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)).collect()
    }

    /// A Poly1305 key `r ‖ s`, a ciphertext of `len` bytes, and `r` as a field element.
    fn record(seed: u8, len: usize) -> ([u8; 32], Vec<u8>, Fe1305) {
        let mut prg = Prg::new(&[seed; 32], 0);
        let key: [u8; 32] = prg.bytes(32).try_into().unwrap();
        let ct = prg.bytes(len);
        let mut r = poly1305::clamp_r(&key[..16].try_into().unwrap()).to_vec();
        r.push(0);
        (key, ct, Fe1305::from_bytes_le(&r))
    }

    /// `n` parties: party 0 inputs `r ‖ s` into a kept stage (in a session the request stage keeps
    /// them), the prover's share of `r` is `r` less the others' random shares; then the tag stage.
    fn run(n: usize, asym: bool, key: [u8; 32], ct: &[u8], r: Fe1305, dev: &Deviation) -> (Vec<Outcome>, u64) {
        let (res, bytes) = run_as(n, asym, key, ct, r, dev, false);
        (all_ok(res).unwrap(), bytes)
    }

    /// Every party's result: the check's outcome, or with `abort` what [`checked_tag`] makes of it
    /// (a passing outcome carries the tag; a failed check is the party's error).
    #[allow(clippy::too_many_arguments)]
    fn run_as(n: usize, asym: bool, key: [u8; 32], ct: &[u8], r: Fe1305, dev: &Deviation, abort: bool) -> (Vec<Result<Outcome>>, u64) {
        fn go<E: Engine>(e: &mut E, kept: &[Handle], ct: &[u8], share: Fe1305, dev: &Deviation, abort: bool) -> Result<Outcome> {
            if abort {
                tag_or_abort(e, kept, 0, ct, share, dev).map(|tag| Outcome { pass: true, tag })
            } else {
                checked_tag_with(e, kept, 0, ct, share, dev)
            }
        }
        let (mut parties, stats) = local_parties(n);
        if asym {
            for p in &mut parties {
                p.pre.delta |= u128::from(p.me() == 0);
            }
        }
        all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
        let mut prg = Prg::new(&[n as u8 + 90; 32], 0);
        let mut shares: Vec<Fe1305> = (0..n).map(|_| Fe1305::random(&mut prg)).collect();
        shares[0] = shares[1..].iter().fold(r, |a, s| a.sub(s));
        let before = stats.snapshot();
        let res = run_all(&mut parties, |p| {
            let mut b = Builder::new();
            let k = b.inputs(0, 258);
            let st = Stage { id: [7; 32], circuit: b.finish(), carried: vec![], outputs: vec![], keep: k };
            let mut rs: Vec<u8> = (0..130).map(|i| u8::from(r.bit(i))).collect();
            rs.extend(bits(&key[16..]));
            let mine = if p.me() == 0 { rs } else { Vec::new() };
            let share = shares[p.me()];
            if asym {
                let mut e = Asym(p, crate::gtp::Gtp::new());
                let kept = e.run(&st, &mine)?.kept;
                go(&mut e, &kept, ct, share, dev, abort)
            } else {
                let mut e = Auth(p);
                let kept = e.run(&st, &mine)?.kept;
                go(&mut e, &kept, ct, share, dev, abort)
            }
        });
        let bytes = stats.snapshot().since(&before).bytes;
        (res, bytes)
    }

    fn native(key: &[u8; 32], ct: &[u8]) -> [u8; 16] {
        poly1305::poly1305(key, &chacha20_poly1305_mac_data(&tls13::record_aad(ct.len() + 16), ct))
    }

    #[test]
    fn honest_parties_get_the_record_tag() {
        for (n, asym) in [(2, false), (2, true), (3, false)] {
            let (key, ct, r) = record(1, 131);
            let (out, bytes) = run(n, asym, key, &ct, r, &Deviation::default());
            let ands = sizing_stages(n)[1].circuit.ands;
            eprintln!("n={n} asymmetric={asym}: 131-byte record, {bytes} bytes moved; tag stage at most {ands} AND");
            for o in &out {
                assert_eq!(*o, Outcome { pass: true, tag: native(&key, &ct) }, "n={n} asymmetric={asym}");
            }
        }
    }

    /// The prover's deviation of review §1.2 (`PQTLSN_KIMI_REVIEW_POLY1305.md`): on the last
    /// doubling, whose receiver factor is `P_m`, it skews product 0 (making `P_(m+1)`, the power of
    /// block `b = k - m - 1`) by `d = Δ / c_b` and accumulates the altered ciphertext, whose block
    /// `a = k - m` (multiplied by `P_m`) differs by `Δ`. Control: the summed accumulator is then the
    /// honest accumulator of the altered ciphertext, so the old tag stage would have output its valid
    /// tag. With the check, no party gets a tag.
    #[test]
    fn a_skewing_party_gets_no_tag_for_an_altered_record() {
        for (n, asym) in [(2, false), (2, true), (3, false)] {
            let (key, ct, r) = record(2, 131);
            let blocks = mac_blocks(&ct);
            let k = blocks.len();
            let m = 8; // the last doubling's receiver factor: powers 9 .. k come from r^8 (k = 11)
            assert!(m < k && 2 * m >= k);
            let a = k - m;
            let mut altered = ct.clone();
            altered[16 * (a - 1)] ^= 0x01; // block 0 is the aad block
            let alt_blocks = mac_blocks(&altered);
            let delta = alt_blocks[a].sub(&blocks[a]);
            let d = delta.mul(&blocks[k - m - 1].invert());
            let dev = Deviation { who: 0, skew: vec![(m, 0, d)], local_blocks: Some(alt_blocks.clone()), ..Deviation::default() };
            // Control: the ladder and accumulators exactly as the tag stage used to receive them.
            let (mut parties, _) = local_parties(n);
            all_ok(run_all(&mut parties, Party::setup_ot)).unwrap();
            let mut prg = Prg::new(&[44; 32], 0);
            let mut shares: Vec<Fe1305> = (0..n).map(|_| Fe1305::random(&mut prg)).collect();
            shares[0] = shares[1..].iter().fold(r, |acc, s| acc.sub(s));
            let accs = all_ok(run_all(&mut parties, |p| {
                let pw = ladder(p, shares[p.me()], k, &dev)?;
                let bl = if p.me() == 0 { &alt_blocks } else { &blocks };
                Ok(bl.iter().enumerate().fold(Fe1305::ZERO, |acc, (i, c)| acc.add(&c.mul(&pw[k - 1 - i]))))
            }))
            .unwrap();
            let summed = accs.iter().fold(Fe1305::ZERO, |acc, x| acc.add(x));
            let honest_alt = alt_blocks.iter().enumerate().fold(Fe1305::ZERO, |acc, (i, c)| {
                let mut pw = Fe1305::ONE;
                for _ in 0..k - i {
                    pw = pw.mul(&r);
                }
                acc.add(&c.mul(&pw))
            });
            assert_eq!(summed, honest_alt, "control: without the check the altered record's tag comes out (n={n})");
            let (out, _) = run(n, asym, key, &ct, r, &dev);
            for o in &out {
                assert_eq!(*o, Outcome { pass: false, tag: [0; 16] }, "n={n} asymmetric={asym}");
            }
        }
    }

    /// What a session does with the check (`checked_tag`, which `mpc_record` calls): the honest tag
    /// when it passes; when a party deviated, some party aborts with `Check::Mac` and every party
    /// holds no tag, so no request record is sent. A party still waiting for a message when another
    /// has aborted sees `PeerAborted` (`run_all` closes the mesh at the first error).
    #[test]
    fn a_failed_check_aborts_every_party_with_no_tag() {
        for (n, asym) in [(2, false), (2, true), (3, false)] {
            let (key, ct, r) = record(4, 60);
            let (honest, _) = run_as(n, asym, key, &ct, r, &Deviation::default(), true);
            for o in honest {
                assert_eq!(o.unwrap(), Outcome { pass: true, tag: native(&key, &ct) }, "n={n} asymmetric={asym}");
            }
            let dev = Deviation { who: n - 1, acc_offset: Some(Fe1305::ONE), ..Deviation::default() };
            let (out, _) = run_as(n, asym, key, &ct, r, &dev, true);
            let mac = |o: &Result<Outcome>| matches!(o, Err(MpcError::Cheat { check: Check::Mac, .. }));
            assert!(out.iter().any(mac), "n={n} asymmetric={asym}: {out:?}");
            for o in &out {
                assert!(mac(o) || matches!(o, Err(MpcError::PeerAborted)), "n={n} asymmetric={asym}: {o:?}");
            }
        }
    }

    /// A party that moves its share of the accumulator (the constant offset of review F-B) gets no tag.
    #[test]
    fn a_party_shifting_its_accumulator_gets_no_tag() {
        for (n, asym, who) in [(2, false, 1), (2, true, 0), (3, false, 2)] {
            let (key, ct, r) = record(3, 40);
            let dev = Deviation { who, acc_offset: Some(Fe1305::ONE), ..Deviation::default() };
            let (out, _) = run(n, asym, key, &ct, r, &dev);
            for o in &out {
                assert_eq!(*o, Outcome { pass: false, tag: [0; 16] }, "n={n} asymmetric={asym} who={who}");
            }
        }
    }

    /// Step `ρ` of the argument (see [`crate::respcheck`]: the same three steps, every party in the
    /// seat's place): the commitments come before `ρ`. A party that knew `ρ` when it ran the ladder
    /// gets the valid tag of another ciphertext: two skews of the last doubling, `d0 = −ρ d1`,
    /// cancel in `A − r B` at that `ρ` and make the summed accumulator the altered record's, and
    /// its commitments cover its own accumulator of the altered blocks. Control: with `ρ` known the
    /// altered record's tag comes out at every party; with `ρ` tossed after the commitments, no tag.
    #[test]
    fn a_party_gets_an_altered_record_its_tag_only_if_it_knew_rho_before_committing() {
        for (n, asym) in [(2, false), (2, true), (3, false)] {
            let (key, ct, r) = record(5, 131);
            let blocks = mac_blocks(&ct);
            let k = blocks.len();
            let m = 8; // the last doubling: r^9, r^10, r^11 from the receiver factor r^8
            assert!(2 * m >= k && m + 3 <= k);
            let mut altered = ct.clone();
            altered[16 * (k - m - 1)] ^= 0x01;
            let alt_blocks = mac_blocks(&altered);
            let change = alt_blocks[k - m].sub(&blocks[k - m]);
            let guess = Fe1305::random(&mut Prg::new(&[71; 32], 0));
            // The others accumulate the public blocks on the skewed powers:
            // c[k-m-1] d0 + c[k-m-2] d1 = change with d0 = -guess d1.
            let d1 = change.mul(&blocks[k - m - 2].sub(&guess.mul(&blocks[k - m - 1])).invert());
            let d0 = guess.mul(&d1).neg();
            let dev = Deviation {
                who: 0,
                skew: vec![(m, 0, d0), (m, 1, d1)],
                local_blocks: Some(alt_blocks),
                cover_if_rho_is_out: true,
                ..Deviation::default()
            };
            let known = Deviation { rig: Rig { rho: Some(guess), ..Rig::default() }, ..dev.clone() };
            let (out, _) = run(n, asym, key, &ct, r, &known);
            for o in &out {
                assert_eq!(
                    *o,
                    Outcome { pass: true, tag: native(&key, &altered) },
                    "control, n={n} asymmetric={asym}: a known rho gives the altered record's tag"
                );
            }
            let (out, _) = run(n, asym, key, &ct, r, &dev);
            for o in &out {
                assert_eq!(*o, Outcome { pass: false, tag: [0; 16] }, "n={n} asymmetric={asym}");
            }
        }
    }

    /// The order of the commitments and `ρ`, against a party that uses whatever coin is already
    /// open: it moves its accumulator share and, if it holds `ρ` when it commits, commits to the
    /// powers that cover the move. Control: holding `ρ`, a tag that is not the record's comes out
    /// as passed. In the protocol it commits before `ρ` is tossed, and gets none.
    #[test]
    fn a_party_that_would_use_rho_at_its_commitment_does_not_have_it() {
        for (n, asym, who) in [(2, false, 1), (2, true, 0), (3, false, 1)] {
            let (key, ct, r) = record(6, 40);
            let dev = Deviation { who, acc_offset: Some(Fe1305::ONE), cover_if_rho_is_out: true, ..Deviation::default() };
            let guess = Fe1305::random(&mut Prg::new(&[72; 32], 0));
            let known = Deviation { rig: Rig { rho: Some(guess), ..Rig::default() }, ..dev.clone() };
            let (out, _) = run(n, asym, key, &ct, r, &known);
            for o in &out {
                assert!(o.pass && o.tag != native(&key, &ct), "control, n={n} asymmetric={asym} who={who}: holding rho passes a shifted tag");
            }
            let (out, _) = run(n, asym, key, &ct, r, &dev);
            for o in &out {
                assert_eq!(*o, Outcome { pass: false, tag: [0; 16] }, "n={n} asymmetric={asym} who={who}");
            }
        }
    }

    /// Step `λ`: every party's `A, B, C` are kept wires before `λ`. A party that knew `λ1, λ2` when
    /// it committed moves its accumulator share by `t` and commits to powers off by
    /// `a_(j+1) = −λ1 a_j`, `a_1 (1 + λ2 Σ_j c_(k−j) (−λ1)^(j−1)) = λ2 t`: its `Z` then equals the
    /// combination it holds MACs on for every `ρ`. Control: with `λ` known a tag that is not the
    /// record's comes out as passed; with `λ` tossed after the inputs are fixed, no tag.
    #[test]
    fn a_party_passes_a_shifted_tag_only_if_it_knew_lambda_before_its_inputs_were_fixed() {
        for (n, asym, who) in [(2, false, 1), (2, true, 0), (3, false, 2)] {
            let (key, ct, r) = record(7, 40);
            let blocks = mac_blocks(&ct);
            let k = blocks.len();
            let mut prg = Prg::new(&[73; 32], 0);
            let (l1, l2) = (Fe1305::random(&mut prg), Fe1305::random(&mut prg));
            let pw: Vec<Fe1305> = (0..k)
                .scan(Fe1305::ONE, |x, _| {
                    let v = *x;
                    *x = x.mul(&l1).neg();
                    Some(v)
                })
                .collect();
            let sum = (1..=k).fold(Fe1305::ZERO, |a, j| a.add(&blocks[k - j].mul(&pw[j - 1])));
            let a1 = l2.mul(&Fe1305::ONE.add(&l2.mul(&sum)).invert());
            let dev = Deviation { who, acc_offset: Some(Fe1305::ONE), commit_lies: pw.iter().map(|x| x.mul(&a1)).collect(), ..Deviation::default() };
            let known = Deviation { rig: Rig { lambda: Some((l1, l2)), ..Rig::default() }, ..dev.clone() };
            let (out, _) = run(n, asym, key, &ct, r, &known);
            for o in &out {
                assert!(o.pass && o.tag != native(&key, &ct), "control, n={n} asymmetric={asym} who={who}: a known lambda passes a shifted tag");
            }
            let (out, _) = run(n, asym, key, &ct, r, &dev);
            for o in &out {
                assert_eq!(*o, Outcome { pass: false, tag: [0; 16] }, "n={n} asymmetric={asym} who={who}");
            }
        }
    }

    /// No challenge serves twice: `ρ, λ1, λ2` differ, and a second session over the same record and
    /// key uses none of the first one's.
    #[test]
    fn no_challenge_repeats_within_a_record_or_in_the_next_session() {
        let used = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (key, ct, r) = record(8, 40);
        for _ in 0..2 {
            run(2, false, key, &ct, r, &Deviation { who: usize::MAX, used: Some(used.clone()), ..Deviation::default() });
        }
        let used = used.lock().unwrap();
        assert_eq!(used.len(), 6);
        let mut seen = std::collections::HashSet::new();
        for c in used.iter() {
            assert!(*c != Fe1305::ZERO && *c != Fe1305::ONE && seen.insert(c.to_bytes_le().to_vec()), "a challenge is constant or repeats");
        }
    }
}

#[cfg(test)]
mod cost {
    use super::*;
    use pqtlsn_crypto::rng::Prg;

    /// `cargo test -p pqtlsn-mpc --lib -- reqtag::cost --ignored --nocapture`: the tag stage's AND
    /// count for random challenges (constant folding depends on them), against the bound.
    #[test]
    #[ignore = "measurement"]
    fn tag_stage_and_count() {
        let mut prg = Prg::new(&[5; 32], 0);
        for n in 2..=5 {
            let bound = sizing_stages(n)[1].circuit.ands;
            let mut counts = Vec::new();
            for _ in 0..8 {
                let (l1, l2) = (Fe1305::random(&mut prg), Fe1305::random(&mut prg));
                let mut b2 = Builder::new();
                let mut x = b2.carried(258);
                let fixed = b2.carried(390 * n);
                x.extend(fe_const(&l1));
                x.extend(fe_const(&l2));
                for party in 0..n {
                    x.extend_from_slice(&fixed[390 * party..390 * (party + 1)]);
                    x.extend(b2.inputs(party, 130 * (2 + n)));
                }
                program(n).unwrap().prog().instantiate(&mut b2, &x);
                counts.push(b2.finish().ands);
            }
            let mean = counts.iter().sum::<usize>() / counts.len();
            eprintln!("n={n}: tag stage {mean} AND on average over 8 challenges (bound {bound})");
        }
    }
}
