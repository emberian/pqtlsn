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
//! * After all `d_i` are sent, `V` draws `chi`; `P` answers `U = sum A_{0,i} chi^i xor A0*` and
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

use crate::circuit::{Circuit, Gate};
use pqtlsn_crypto::ct::mask128;
use pqtlsn_crypto::gf128;
use pqtlsn_crypto::keccak::Sponge;

/// Number of random authenticated bits the VOPE mask consumes.
pub const MASK_BITS: usize = 128;

fn digest(s: Sponge) -> [u8; 32] {
    let mut s = s;
    let mut d = [0u8; 32];
    s.squeeze(&mut d);
    d
}

/// The prover's state across every circuit of one proof.
pub struct Prover {
    a0: Vec<u128>,
    a1: Vec<u128>,
    opened: Sponge,
}

impl Default for Prover {
    fn default() -> Self {
        Self::new()
    }
}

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

impl Prover {
    #[must_use]
    pub fn new() -> Self {
        Self { a0: Vec::new(), a1: Vec::new(), opened: Sponge::new(136, 0x06) }
    }

    /// AND gates proved so far.
    #[must_use]
    pub fn ands(&self) -> usize {
        self.a0.len()
    }

    /// Prove one circuit. `inputs` follow `c.inputs`; `vole` supplies one random authenticated bit
    /// per AND gate, in gate order. Appends one `d_i` per AND gate to `d` and returns every wire.
    pub fn circuit(&mut self, c: &Circuit, inputs: &[PBit], vole: &[PBit], d: &mut Vec<u8>) -> Vec<PBit> {
        assert_eq!(inputs.len(), c.inputs.len());
        assert_eq!(vole.len(), c.ands);
        let mut w = vec![PBit::constant(false); c.wires as usize];
        for ((wire, _), v) in c.inputs.iter().zip(inputs) {
            w[*wire as usize] = *v;
        }
        let mut k = 0usize;
        for gate in &c.gates {
            match *gate {
                Gate::Xor { a, b, out } => {
                    let (x, y) = (w[a as usize], w[b as usize]);
                    w[out as usize] = PBit { bit: x.bit ^ y.bit, mac: x.mac ^ y.mac };
                }
                Gate::Inv { a, out } => {
                    let x = w[a as usize];
                    w[out as usize] = PBit { bit: x.bit ^ 1, mac: x.mac };
                }
                Gate::And { a, b, out } => {
                    let (x, y, nu) = (w[a as usize], w[b as usize], vole[k]);
                    let bit = x.bit & y.bit;
                    d.push(bit ^ nu.bit);
                    let z = PBit { bit, mac: nu.mac };
                    self.a0.push(gf128::mul(x.mac, y.mac));
                    self.a1.push((y.mac & mask128(x.bit == 1)) ^ (x.mac & mask128(y.bit == 1)) ^ z.mac);
                    w[out as usize] = z;
                    k += 1;
                }
            }
        }
        w
    }

    /// Open `w` to a verifier that holds its value.
    pub fn open(&mut self, w: PBit) {
        self.opened.absorb(&w.mac.to_le_bytes());
    }

    /// The answer to the challenge `chi`, with the VOPE mask from `mask` (128 random authenticated
    /// bits): `(U, V, digest of the opened MACs)`.
    #[must_use]
    pub fn finish(self, chi: u128, mask: &[PBit]) -> (u128, u128, [u8; 32]) {
        assert_eq!(mask.len(), MASK_BITS);
        let (mut a0_star, mut a1_star) = (0u128, 0u128);
        for (h, m) in mask.iter().enumerate() {
            a0_star ^= gf128::mul(m.mac, 1u128 << h);
            a1_star |= u128::from(m.bit) << h;
        }
        let (u, v) = combine(&self.a0, &self.a1, chi);
        (u ^ a0_star, v ^ a1_star, digest(self.opened))
    }
}

/// `(sum x_i chi^(i+1), sum y_i chi^(i+1))`, one reduction per sum.
fn combine(x: &[u128], y: &[u128], chi: u128) -> (u128, u128) {
    let (mut xl, mut xh, mut yl, mut yh) = (0u128, 0u128, 0u128, 0u128);
    let mut p = chi;
    for (a, b) in x.iter().zip(y) {
        let (l, h) = gf128::clmul(*a, p);
        xl ^= l;
        xh ^= h;
        let (l, h) = gf128::clmul(*b, p);
        yl ^= l;
        yh ^= h;
        p = gf128::mul(p, chi);
    }
    (gf128::reduce(xl, xh), gf128::reduce(yl, yh))
}

/// `sum x_i chi^(i+1)`.
fn combine_one(x: &[u128], chi: u128) -> u128 {
    let (mut lo, mut hi) = (0u128, 0u128);
    let mut p = chi;
    for a in x {
        let (l, h) = gf128::clmul(*a, p);
        lo ^= l;
        hi ^= h;
        p = gf128::mul(p, chi);
    }
    gf128::reduce(lo, hi)
}

/// The verifier's state across every circuit of one proof.
pub struct Verifier {
    delta: u128,
    b: Vec<u128>,
    opened: Sponge,
}

impl Verifier {
    #[must_use]
    pub fn new(delta: u128) -> Self {
        Self { delta, b: Vec::new(), opened: Sponge::new(136, 0x06) }
    }

    /// The key of the public constant `c`.
    #[must_use]
    pub fn constant(&self, c: bool) -> u128 {
        self.delta & mask128(c)
    }

    /// Verify one circuit's commitments: the mirror of [`Prover::circuit`]. `d` holds this
    /// circuit's `d_i`, one per AND gate. Returns every wire's key.
    pub fn circuit(&mut self, c: &Circuit, inputs: &[u128], vole: &[u128], d: &[u8]) -> Vec<u128> {
        assert_eq!(inputs.len(), c.inputs.len());
        assert_eq!(vole.len(), c.ands);
        assert_eq!(d.len(), c.ands);
        let delta = self.delta;
        let mut k = vec![0u128; c.wires as usize];
        for ((wire, _), v) in c.inputs.iter().zip(inputs) {
            k[*wire as usize] = *v;
        }
        let mut i = 0usize;
        for gate in &c.gates {
            match *gate {
                Gate::Xor { a, b, out } => k[out as usize] = k[a as usize] ^ k[b as usize],
                Gate::Inv { a, out } => k[out as usize] = k[a as usize] ^ delta,
                Gate::And { a, b, out } => {
                    let kc = vole[i] ^ (delta & mask128(d[i] == 1));
                    self.b.push(gf128::mul(k[a as usize], k[b as usize]) ^ gf128::mul(kc, delta));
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

    /// Check the prover's answer to `chi`; `mask` are the verifier's keys of the 128 mask bits.
    #[must_use]
    pub fn check(self, chi: u128, mask: &[u128], u: u128, v: u128, opened: &[u8; 32]) -> bool {
        assert_eq!(mask.len(), MASK_BITS);
        let mut b_star = 0u128;
        for (h, k) in mask.iter().enumerate() {
            b_star ^= gf128::mul(*k, 1u128 << h);
        }
        let w = combine_one(&self.b, chi);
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
        let mut prover = Prover::new();
        let mut d = Vec::new();
        let pw = prover.circuit(&circ, &p_inputs, &pv, &mut d);
        prover.open(pw[o as usize]);
        if matches!(lie, Lie::D) {
            d[0] ^= 1;
        }
        let mut verifier = Verifier::new(delta);
        let vw = verifier.circuit(&circ, &v_inputs, &vv, &d);
        verifier.open(vw[o as usize], claim);
        let chi = prg.next_u128();
        let mut pm = pm;
        if matches!(lie, Lie::MaskBit) {
            pm[3].bit ^= 1;
        }
        let (mut u, v, mut opened) = prover.finish(chi, &pm);
        match lie {
            Lie::U => u ^= 1,
            Lie::Opening => opened[0] ^= 1,
            _ => {}
        }
        verifier.check(chi, &vm, u, v, &opened)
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
