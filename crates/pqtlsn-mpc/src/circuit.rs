//! Boolean circuits over XOR, AND and NOT, with a builder that folds public constants.
//!
//! Public data never becomes a wire: a [`Bit`] is either a constant or a wire, and every gate
//! with a constant operand is simplified while the circuit is built. Hashing a public prefix or
//! XORing a public pad therefore costs nothing in the protocol.

/// A bit of a circuit under construction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bit {
    Const(bool),
    Wire(u32),
}

impl Bit {
    pub const ZERO: Self = Self::Const(false);
    pub const ONE: Self = Self::Const(true);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Gate {
    Xor { a: u32, b: u32, out: u32 },
    And { a: u32, b: u32, out: u32 },
    Inv { a: u32, out: u32 },
}

/// Where an input wire's value comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    /// A private input of this party.
    Party(usize),
    /// A secret already held by the session from an earlier stage.
    Carried,
}

#[derive(Clone, Debug)]
pub struct Circuit {
    pub wires: u32,
    pub gates: Vec<Gate>,
    /// Input wires in declaration order.
    pub inputs: Vec<(u32, Source)>,
    pub ands: usize,
}

impl Circuit {
    /// Evaluate in the clear. `inputs` are in declaration order. Returns every wire's value.
    #[must_use]
    pub fn eval(&self, inputs: &[bool]) -> Vec<bool> {
        assert_eq!(inputs.len(), self.inputs.len());
        let mut w = vec![false; self.wires as usize];
        for ((wire, _), v) in self.inputs.iter().zip(inputs) {
            w[*wire as usize] = *v;
        }
        for g in &self.gates {
            match *g {
                Gate::Xor { a, b, out } => w[out as usize] = w[a as usize] ^ w[b as usize],
                Gate::And { a, b, out } => w[out as usize] = w[a as usize] & w[b as usize],
                Gate::Inv { a, out } => w[out as usize] = !w[a as usize],
            }
        }
        w
    }

    /// The value of `bit` given all wire values.
    #[must_use]
    pub fn read(wires: &[bool], bit: Bit) -> bool {
        match bit {
            Bit::Const(c) => c,
            Bit::Wire(w) => wires[w as usize],
        }
    }

    /// The longest chain of AND gates (the round count of a GMW-style evaluation; a garbled
    /// evaluation is constant-round regardless).
    #[must_use]
    pub fn and_depth(&self) -> u32 {
        let mut d = vec![0u32; self.wires as usize];
        let mut max = 0;
        for g in &self.gates {
            match *g {
                Gate::Xor { a, b, out } => d[out as usize] = d[a as usize].max(d[b as usize]),
                Gate::And { a, b, out } => {
                    d[out as usize] = d[a as usize].max(d[b as usize]) + 1;
                    max = max.max(d[out as usize]);
                }
                Gate::Inv { a, out } => d[out as usize] = d[a as usize],
            }
        }
        max
    }

    /// Number of private input wires of `party`.
    #[must_use]
    pub fn inputs_of(&self, party: usize) -> usize {
        self.inputs.iter().filter(|(_, s)| *s == Source::Party(party)).count()
    }

    /// Number of carried input wires.
    #[must_use]
    pub fn carried(&self) -> usize {
        self.inputs.iter().filter(|(_, s)| *s == Source::Carried).count()
    }
}

/// Builds a [`Circuit`].
#[derive(Default)]
pub struct Builder {
    gates: Vec<Gate>,
    next: u32,
    inputs: Vec<(u32, Source)>,
    ands: usize,
}

impl Builder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn fresh(&mut self) -> u32 {
        let w = self.next;
        self.next = self.next.checked_add(1).expect("circuit too large");
        w
    }

    /// A private input bit of `party`.
    pub fn input(&mut self, party: usize) -> Bit {
        let w = self.fresh();
        self.inputs.push((w, Source::Party(party)));
        Bit::Wire(w)
    }

    /// `count` private input bits of `party`.
    pub fn inputs(&mut self, party: usize, count: usize) -> Vec<Bit> {
        (0..count).map(|_| self.input(party)).collect()
    }

    /// `count` bits of a secret carried over from an earlier stage.
    pub fn carried(&mut self, count: usize) -> Vec<Bit> {
        (0..count)
            .map(|_| {
                let w = self.fresh();
                self.inputs.push((w, Source::Carried));
                Bit::Wire(w)
            })
            .collect()
    }

    pub fn not(&mut self, a: Bit) -> Bit {
        match a {
            Bit::Const(c) => Bit::Const(!c),
            Bit::Wire(a) => {
                let out = self.fresh();
                self.gates.push(Gate::Inv { a, out });
                Bit::Wire(out)
            }
        }
    }

    pub fn xor(&mut self, a: Bit, b: Bit) -> Bit {
        match (a, b) {
            (Bit::Const(x), Bit::Const(y)) => Bit::Const(x ^ y),
            (Bit::Const(false), w) | (w, Bit::Const(false)) => w,
            (Bit::Const(true), w) | (w, Bit::Const(true)) => self.not(w),
            (Bit::Wire(a), Bit::Wire(b)) => {
                if a == b {
                    return Bit::ZERO;
                }
                let out = self.fresh();
                self.gates.push(Gate::Xor { a, b, out });
                Bit::Wire(out)
            }
        }
    }

    pub fn and(&mut self, a: Bit, b: Bit) -> Bit {
        match (a, b) {
            (Bit::Const(false), _) | (_, Bit::Const(false)) => Bit::ZERO,
            (Bit::Const(true), w) | (w, Bit::Const(true)) => w,
            (Bit::Wire(a), Bit::Wire(b)) => {
                if a == b {
                    return Bit::Wire(a);
                }
                let out = self.fresh();
                self.gates.push(Gate::And { a, b, out });
                self.ands += 1;
                Bit::Wire(out)
            }
        }
    }

    pub fn or(&mut self, a: Bit, b: Bit) -> Bit {
        let t = self.and(a, b);
        let u = self.xor(a, b);
        self.xor(t, u)
    }

    /// `if sel { t } else { f }`.
    pub fn mux(&mut self, sel: Bit, t: Bit, f: Bit) -> Bit {
        let d = self.xor(t, f);
        let m = self.and(sel, d);
        self.xor(f, m)
    }

    pub fn xor_many(&mut self, a: &[Bit], b: &[Bit]) -> Vec<Bit> {
        assert_eq!(a.len(), b.len());
        a.iter().zip(b).map(|(x, y)| self.xor(*x, *y)).collect()
    }

    /// AND gates so far.
    #[must_use]
    pub fn and_count(&self) -> usize {
        self.ands
    }

    #[must_use]
    pub fn finish(self) -> Circuit {
        Circuit { wires: self.next, gates: self.gates, inputs: self.inputs, ands: self.ands }
    }
}

/// The bits of `bytes`, least significant bit of each byte first, as constants.
#[must_use]
pub fn const_bytes(bytes: &[u8]) -> Vec<Bit> {
    bytes.iter().flat_map(|b| (0..8).map(move |i| Bit::Const((b >> i) & 1 == 1))).collect()
}

/// Pack bit values (least significant bit of each byte first) into bytes.
#[must_use]
pub fn bits_to_bytes(bits: &[bool]) -> Vec<u8> {
    assert!(bits.len() % 8 == 0);
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |acc, (i, b)| acc | (u8::from(*b) << i))).collect()
}

/// The bits of `bytes`, least significant bit of each byte first.
#[must_use]
pub fn bytes_to_bits(bytes: &[u8]) -> Vec<bool> {
    bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1 == 1)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_fold_and_gates_evaluate() {
        let mut b = Builder::new();
        let x = b.input(0);
        let y = b.input(1);
        assert_eq!(b.xor(x, Bit::ZERO), x);
        assert_eq!(b.and(x, Bit::ONE), x);
        assert_eq!(b.and(x, Bit::ZERO), Bit::ZERO);
        assert_eq!(b.xor(x, x), Bit::ZERO);
        assert_eq!(b.and(Bit::ONE, Bit::ONE), Bit::ONE);
        assert_eq!(b.and_count(), 0);
        let a = b.and(x, y);
        let o = b.or(x, y);
        let nx = b.not(x);
        let m = b.mux(x, y, nx);
        let c = b.finish();
        assert_eq!(c.ands, 3);
        assert_eq!(c.and_depth(), 1);
        for (xv, yv) in [(false, false), (false, true), (true, false), (true, true)] {
            let w = c.eval(&[xv, yv]);
            assert_eq!(Circuit::read(&w, a), xv & yv);
            assert_eq!(Circuit::read(&w, o), xv | yv);
            assert_eq!(Circuit::read(&w, m), if xv { yv } else { !xv });
        }
        assert_eq!(bits_to_bytes(&bytes_to_bits(&[0xa5, 0x01])), vec![0xa5, 0x01]);
        assert_eq!(const_bytes(&[1])[0], Bit::ONE);
    }
}
