//! QuickSilver: zero-knowledge for boolean circuits from VOLE (Yang, Sarkar, Weng, Wang, CCS 2021,
//! ePrint 2021/076, Fig. 5 with `p = 2`, `r = 128`). Transport-free: the caller moves the
//! messages.
//!
//! The prover `P` holds bits `w` with MACs `m`, the verifier `V` holds the global key `Delta` and
//! keys `k`, and `m = k xor w * Delta` over `GF(2^128)` ([`pqtlsn_crypto::gf128`]). This is the
//! relation of [`crate::abit::AuthBits`] between two parties: the prover's share bits with its MACs
//! under the verifier's `Delta`, and the verifier's keys for them.
//!
//! * Input wires are committed bits `[w]`. A public constant `c` is `(c, 0)` at `P` and `c * Delta`
//!   at `V`. XOR is local; NOT adds the constant 1.
//! * AND gate `i` with inputs `[w_a], [w_b]` consumes a random authenticated bit `[nu_i]`; `P` sends
//!   `d_i = w_a w_b xor nu_i` and both set `[w_c] = [nu_i] xor d_i`. `P` keeps
//!   `A_{0,i} = m_a m_b` and `A_{1,i} = w_a m_b xor w_b m_a xor m_c`; `V` keeps
//!   `B_i = k_a k_b xor k_c Delta`. If `w_c = w_a w_b` then `B_i = A_{0,i} xor A_{1,i} Delta`.
//! * After all `d_i` are sent, `V` draws `chi`. Both then run the MAC pass, folding each gate's
//!   term into the sums as they go, so nothing is stored per gate: `P` evaluates twice (clear bits
//!   for the `d_i` before `chi`, MACs after), `V` once. `P` answers `U = sum A_{0,i} chi^i xor A0*` and
//!   `V = sum A_{1,i} chi^i xor A1*` with a degree-1 VOPE mask `B* = A0* xor A1* Delta` built from
//!   128 random authenticated bits (Fig. 4, `d = 1`); `V` accepts iff
//!   `sum B_i chi^i xor B* = U xor V Delta`.
//! * Opening `[w]` to a value `V` already holds: `P` sends `m`, `V` checks `m = k xor w Delta`. All
//!   openings of a proof are batched into one SHA3-256 digest of the MACs.
//!
//! Soundness (Thm. 2): a false statement is accepted with probability at most `(t + 3) / 2^128`
//! for `t` AND gates, given that `P` never learns `Delta` (the abit layer's assumption), plus the
//! digest's collision resistance for the batched openings. Zero knowledge is perfect given ideal
//! VOLE: `V` sees `d_i` masked by uniform `nu_i`, and `U, V` masked by the VOPE.

use crate::circuit::{Gate, Gates};
use pqtlsn_crypto::ct::mask128;
use pqtlsn_crypto::gf128;
use pqtlsn_crypto::keccak::Sponge;

/// Number of random authenticated bits the VOPE mask consumes.
pub const MASK_BITS: usize = 128;

/// A prover-side authenticated bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PBit {
    pub bit: u8,
    pub mac: u128,
}

impl PBit {
    /// The public constant `c`.
    #[must_use]
    pub const fn constant(c: bool) -> Self {
        Self { bit: c as u8, mac: 0 }
    }
}

/// Width of the precomputed power table of [`Fold`].
const BLOCK: usize = 64;

/// `sum_i x_i chi^i` (`i` from 1) over a stream of terms. Powers `chi^1 .. chi^64` are
/// precomputed; each term costs one carry-less product into an unreduced block accumulator, and
/// each block of 64 terms one reduction and one multiplication by `chi^(64 j)`.
struct Fold {
    powers: [u128; BLOCK],
    /// `chi^(64 j)` for the current block `j`.
    block_power: u128,
    chi64: u128,
    k: usize,
    lo: u128,
    hi: u128,
    total: u128,
}

impl Fold {
    fn new(chi: u128) -> Self {
        let mut powers = [0u128; BLOCK];
        let mut p = chi;
        for x in &mut powers {
            *x = p;
            p = gf128::mul(p, chi);
        }
        Self { chi64: powers[BLOCK - 1], powers, block_power: 1, k: 0, lo: 0, hi: 0, total: 0 }
    }

    /// The power of the next term, `chi^(64 j + k + 1)` up to the block factor.
    #[inline(always)]
    fn add(&mut self, x: u128) {
        let (l, h) = gf128::clmul(x, self.powers[self.k]);
        self.lo ^= l;
        self.hi ^= h;
    }

    /// Advance to the next term.
    #[inline(always)]
    fn next(&mut self) {
        self.k += 1;
        if self.k == BLOCK {
            self.flush();
            self.block_power = gf128::mul(self.block_power, self.chi64);
            self.k = 0;
        }
    }

    fn flush(&mut self) {
        self.total ^= gf128::mul(gf128::reduce(self.lo, self.hi), self.block_power);
        self.lo = 0;
        self.hi = 0;
    }

    fn value(mut self) -> u128 {
        self.flush();
        self.total
    }
}

fn digest(mut s: Sponge) -> [u8; 32] {
    let mut d = [0u8; 32];
    s.squeeze(&mut d);
    d
}

/// Pass 1, the prover alone, before the challenge: evaluate `c` in the clear and append
/// `d_i = w_a w_b xor nu_i` for every AND gate. `inputs` follow `c.inputs`; `vole` holds the bits
/// of the random authenticated bits, one per AND gate. Returns every wire's value.
pub fn commit_ands(c: &impl Gates, inputs: &[u8], vole: &[u8], d: &mut Vec<u8>) -> Vec<u8> {
    assert_eq!(inputs.len(), c.inputs().len());
    assert_eq!(vole.len(), c.ands());
    let mut w = vec![0u8; c.wires() as usize];
    for ((wire, _), v) in c.inputs().iter().zip(inputs) {
        w[*wire as usize] = *v;
    }
    let mut k = 0usize;
    for i in 0..c.len() {
        match c.gate(i) {
            Gate::Xor { a, b, out } => w[out as usize] = w[a as usize] ^ w[b as usize],
            Gate::Inv { a, out } => w[out as usize] = w[a as usize] ^ 1,
            Gate::And { a, b, out } => {
                let z = w[a as usize] & w[b as usize];
                d.push(z ^ vole[k]);
                w[out as usize] = z;
                k += 1;
            }
        }
    }
    w
}

/// Pass 2 at the prover, after the challenge `chi`: the IT-MACs of every wire, folding
/// `A_{0,i} chi^i` and `A_{1,i} chi^i` gate by gate.
pub struct Prover {
    a0: Fold,
    a1: Fold,
    ands: usize,
    opened: Sponge,
}

impl Prover {
    #[must_use]
    pub fn new(chi: u128) -> Self {
        Self { a0: Fold::new(chi), a1: Fold::new(chi), ands: 0, opened: Sponge::new(136, 0x06) }
    }

    /// AND gates proved so far.
    #[must_use]
    pub fn ands(&self) -> usize {
        self.ands
    }

    /// One circuit: `inputs` follow `c.inputs`, `vole` gives one random authenticated bit per AND
    /// gate (the same as in [`commit_ands`]). Returns every wire.
    pub fn circuit(&mut self, c: &impl Gates, inputs: &[PBit], vole: &[PBit]) -> Vec<PBit> {
        assert_eq!(inputs.len(), c.inputs().len());
        assert_eq!(vole.len(), c.ands());
        let mut w = vec![PBit::constant(false); c.wires() as usize];
        for ((wire, _), v) in c.inputs().iter().zip(inputs) {
            w[*wire as usize] = *v;
        }
        let mut k = 0usize;
        for g in 0..c.len() {
            match c.gate(g) {
                Gate::Xor { a, b, out } => {
                    let (x, y) = (w[a as usize], w[b as usize]);
                    w[out as usize] = PBit { bit: x.bit ^ y.bit, mac: x.mac ^ y.mac };
                }
                Gate::Inv { a, out } => {
                    let x = w[a as usize];
                    w[out as usize] = PBit { bit: x.bit ^ 1, mac: x.mac };
                }
                Gate::And { a, b, out } => {
                    let (x, y) = (w[a as usize], w[b as usize]);
                    let z = PBit { bit: x.bit & y.bit, mac: vole[k].mac };
                    self.a0.add(gf128::mul(x.mac, y.mac));
                    self.a1.add((y.mac & mask128(x.bit == 1)) ^ (x.mac & mask128(y.bit == 1)) ^ z.mac);
                    self.a0.next();
                    self.a1.next();
                    w[out as usize] = z;
                    k += 1;
                }
            }
        }
        self.ands += c.ands();
        w
    }

    /// Open `w` to a verifier that holds its value.
    pub fn open(&mut self, w: PBit) {
        self.opened.absorb(&w.mac.to_le_bytes());
    }

    /// `(U, V, digest of the opened MACs)` with the VOPE mask from 128 random authenticated bits.
    #[must_use]
    pub fn finish(self, mask: &[PBit]) -> (u128, u128, [u8; 32]) {
        assert_eq!(mask.len(), MASK_BITS);
        let (mut a0_star, mut a1_star) = (0u128, 0u128);
        for (h, m) in mask.iter().enumerate() {
            a0_star ^= gf128::mul(m.mac, 1u128 << h);
            a1_star |= u128::from(m.bit) << h;
        }
        let opened = digest(self.opened);
        (self.a0.value() ^ a0_star, self.a1.value() ^ a1_star, opened)
    }
}

/// The verifier, after it has received every `d_i` and sent `chi`.
pub struct Verifier {
    delta: u128,
    /// `sum chi^i k_a k_b`.
    b: Fold,
    /// `sum chi^i k_c`, multiplied by `Delta` once at the end.
    c: Fold,
    opened: Sponge,
}

impl Verifier {
    #[must_use]
    pub fn new(delta: u128, chi: u128) -> Self {
        Self { delta, b: Fold::new(chi), c: Fold::new(chi), opened: Sponge::new(136, 0x06) }
    }

    /// The key of the public constant `c`.
    #[must_use]
    pub fn constant(&self, c: bool) -> u128 {
        self.delta & mask128(c)
    }

    /// The mirror of [`Prover::circuit`]; `d` holds this circuit's `d_i`. Returns every wire's key.
    pub fn circuit(&mut self, c: &impl Gates, inputs: &[u128], vole: &[u128], d: &[u8]) -> Vec<u128> {
        assert_eq!(inputs.len(), c.inputs().len());
        assert_eq!(vole.len(), c.ands());
        assert_eq!(d.len(), c.ands());
        let delta = self.delta;
        let mut k = vec![0u128; c.wires() as usize];
        for ((wire, _), v) in c.inputs().iter().zip(inputs) {
            k[*wire as usize] = *v;
        }
        let mut i = 0usize;
        for g in 0..c.len() {
            match c.gate(g) {
                Gate::Xor { a, b, out } => k[out as usize] = k[a as usize] ^ k[b as usize],
                Gate::Inv { a, out } => k[out as usize] = k[a as usize] ^ delta,
                Gate::And { a, b, out } => {
                    let kc = vole[i] ^ (delta & mask128(d[i] == 1));
                    self.b.add(gf128::mul(k[a as usize], k[b as usize]));
                    self.c.add(kc);
                    self.b.next();
                    self.c.next();
                    k[out as usize] = kc;
                    i += 1;
                }
            }
        }
        k
    }

    /// The prover claims the wire with key `key` has value `value`.
    pub fn open(&mut self, key: u128, value: bool) {
        self.opened.absorb(&(key ^ (self.delta & mask128(value))).to_le_bytes());
    }

    /// Check the answer; `mask` are the verifier's keys of the 128 mask bits.
    #[must_use]
    pub fn check(self, mask: &[u128], u: u128, v: u128, opened: &[u8; 32]) -> bool {
        assert_eq!(mask.len(), MASK_BITS);
        let mut b_star = 0u128;
        for (h, k) in mask.iter().enumerate() {
            b_star ^= gf128::mul(*k, 1u128 << h);
        }
        let w = self.b.value() ^ gf128::mul(self.c.value(), self.delta);
        let mult_ok = w ^ b_star == u ^ gf128::mul(v, self.delta);
        let open_ok = pqtlsn_crypto::ct::ct_eq(&digest(self.opened), opened);
        mult_ok & open_ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{Bit, Builder};
    use pqtlsn_crypto::rng::Prg;

    /// Ideal VOLE: `n` random authenticated bits under `delta`.
    fn vole(prg: &mut Prg, delta: u128, n: usize) -> (Vec<PBit>, Vec<u128>) {
        let mut p = Vec::with_capacity(n);
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            let bit = u8::from(prg.next_bool());
            let key = prg.next_u128();
            p.push(PBit { bit, mac: key ^ (delta & mask128(bit == 1)) });
            v.push(key);
        }
        (p, v)
    }

    enum Lie {
        None,
        D,
        U,
        Opening,
        MaskBit,
    }

    /// `out = (x0 & x1) ^ !(x1 & x2)`, the prover claims `out` and proves.
    fn run(x: [bool; 3], claim: bool, lie: Lie) -> bool {
        let mut b = Builder::new();
        let i = b.inputs(0, 3);
        let a = b.and(i[0], i[1]);
        let c = b.and(i[1], i[2]);
        let nc = b.not(c);
        let out = b.xor(a, nc);
        let circ = b.finish();
        let Bit::Wire(o) = out else { panic!() };
        let mut prg = Prg::from_os();
        let delta = prg.next_u128();
        let (pin, vin) = vole(&mut prg, delta, 3);
        // Commit the witness: derandomise the random bits to x.
        let e: Vec<u8> = pin.iter().zip(&x).map(|(r, x)| r.bit ^ u8::from(*x)).collect();
        let p_inputs: Vec<PBit> = pin.iter().zip(&x).map(|(r, x)| PBit { bit: u8::from(*x), mac: r.mac }).collect();
        let v_inputs: Vec<u128> = vin.iter().zip(&e).map(|(k, e)| k ^ (delta & mask128(*e == 1))).collect();
        let (pv, vv) = vole(&mut prg, delta, circ.ands);
        let (pm, vm) = vole(&mut prg, delta, MASK_BITS);
        let mut d = Vec::new();
        let bits: Vec<u8> = p_inputs.iter().map(|p| p.bit).collect();
        let vbits: Vec<u8> = pv.iter().map(|p| p.bit).collect();
        let _ = commit_ands(&circ, &bits, &vbits, &mut d);
        if matches!(lie, Lie::D) {
            d[0] ^= 1;
        }
        // The verifier draws chi only after it holds every d_i.
        let chi = prg.next_u128();
        let mut prover = Prover::new(chi);
        let pw = prover.circuit(&circ, &p_inputs, &pv);
        prover.open(pw[o as usize]);
        let mut verifier = Verifier::new(delta, chi);
        let vw = verifier.circuit(&circ, &v_inputs, &vv, &d);
        verifier.open(vw[o as usize], claim);
        let mut pm = pm;
        if matches!(lie, Lie::MaskBit) {
            pm[3].bit ^= 1;
        }
        let (mut u, v, mut opened) = prover.finish(&pm);
        match lie {
            Lie::U => u ^= 1,
            Lie::Opening => opened[0] ^= 1,
            _ => {}
        }
        verifier.check(&vm, u, v, &opened)
    }

    #[test]
    fn honest_proofs_verify_and_every_lie_is_caught() {
        for v in 0..8u8 {
            let x = [v & 1 == 1, v & 2 == 2, v & 4 == 4];
            let truth = (x[0] & x[1]) ^ !(x[1] & x[2]);
            assert!(run(x, truth, Lie::None), "{x:?}");
            // A false claim about the output.
            assert!(!run(x, !truth, Lie::None), "{x:?}");
            // A wrong d_i (the AND output committed as the wrong bit, whatever it then implies).
            assert!(!run(x, truth, Lie::D), "{x:?}");
            assert!(!run(x, truth, Lie::U), "{x:?}");
            assert!(!run(x, truth, Lie::Opening), "{x:?}");
            assert!(!run(x, truth, Lie::MaskBit), "{x:?}");
        }
    }

    /// The blocked fold equals `sum x_i chi^i` computed one power at a time.
    #[test]
    fn fold_equals_naive_powers() {
        let mut prg = Prg::from_os();
        let chi = prg.next_u128();
        for n in [0usize, 1, 63, 64, 65, 200] {
            let xs: Vec<u128> = (0..n).map(|_| prg.next_u128()).collect();
            let mut f = Fold::new(chi);
            let (mut want, mut p) = (0u128, chi);
            for x in &xs {
                f.add(*x);
                f.next();
                want ^= gf128::mul(*x, p);
                p = gf128::mul(p, chi);
            }
            assert_eq!(f.value(), want, "{n} terms");
        }
    }

    /// A wrong `d_i` paired with the claim the wrong bit implies is still caught: the
    /// multiplication check, not the opening, rejects it.
    #[test]
    fn a_consistent_lie_fails_the_multiplication_check() {
        for v in 0..8u8 {
            let x = [v & 1 == 1, v & 2 == 2, v & 4 == 4];
            let truth = (x[0] & x[1]) ^ !(x[1] & x[2]);
            // Flipping the first AND's output flips `out`.
            assert!(!run(x, !truth, Lie::D), "{x:?}");
        }
    }
}
