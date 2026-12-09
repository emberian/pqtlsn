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

    /// The same circuit over reused storage slots: a wire's slot is freed after the last gate
    /// that reads it, unless the wire is in `live_out` (read after the circuit, e.g. outputs and
    /// kept secrets). Every evaluation in gate order (clear, garbled, IT-MAC) gives the same values
    /// on `live_out`, with arrays of `wires` = the circuit's maximum number of simultaneously live
    /// values instead of one entry per wire. Inputs are live from the start, in declaration
    /// order. Returns the compiled circuit and the slot of each `live_out` wire.
    #[must_use]
    pub fn compile_slots(&self, live_out: &[u32]) -> (Self, Vec<u32>) {
        const NONE: u32 = u32::MAX;
        const PINNED: u32 = u32::MAX - 1;
        let n = self.wires as usize;
        // The index of the last gate reading each wire; PINNED for wires read after the circuit.
        let mut last = vec![NONE; n];
        for (i, g) in self.gates.iter().enumerate() {
            match *g {
                Gate::Xor { a, b, .. } | Gate::And { a, b, .. } => {
                    last[a as usize] = i as u32;
                    last[b as usize] = i as u32;
                }
                Gate::Inv { a, .. } => last[a as usize] = i as u32,
            }
        }
        for w in live_out {
            last[*w as usize] = PINNED;
        }
        let mut slot = vec![NONE; n];
        let mut free: Vec<u32> = Vec::new();
        let mut next = 0u32;
        let mut alloc = |free: &mut Vec<u32>| {
            free.pop().unwrap_or_else(|| {
                next += 1;
                next - 1
            })
        };
        let mut inputs = Vec::with_capacity(self.inputs.len());
        for (w, src) in &self.inputs {
            let s = alloc(&mut free);
            slot[*w as usize] = s;
            inputs.push((s, *src));
        }
        // Inputs nobody reads give their slot back at once.
        for (w, _) in &self.inputs {
            if last[*w as usize] == NONE {
                free.push(slot[*w as usize]);
            }
        }
        let mut gates = Vec::with_capacity(self.gates.len());
        for (i, g) in self.gates.iter().enumerate() {
            let i = i as u32;
            let (ins, out): ([u32; 2], u32) = match *g {
                Gate::Xor { a, b, out } | Gate::And { a, b, out } => ([a, b], out),
                Gate::Inv { a, out } => ([a, a], out),
            };
            let sa = slot[ins[0] as usize];
            let sb = slot[ins[1] as usize];
            // Free inputs read for the last time here (once each), then place the output: it may
            // take an input's slot, since every evaluation reads the inputs before writing.
            if last[ins[0] as usize] == i {
                free.push(sa);
            }
            if ins[1] != ins[0] && last[ins[1] as usize] == i {
                free.push(sb);
            }
            let so = alloc(&mut free);
            slot[out as usize] = so;
            gates.push(match *g {
                Gate::Xor { .. } => Gate::Xor { a: sa, b: sb, out: so },
                Gate::And { .. } => Gate::And { a: sa, b: sb, out: so },
                Gate::Inv { .. } => Gate::Inv { a: sa, out: so },
            });
            if last[out as usize] == NONE {
                free.push(so);
            }
        }
        let out_slots = live_out.iter().map(|w| slot[*w as usize]).collect();
        (Self { wires: next, gates, inputs, ands: self.ands }, out_slots)
    }
}

/// A gate list in order, however it is stored: what garbling, evaluation and IT-MAC passes read.
pub trait Gates {
    fn wires(&self) -> u32;
    fn inputs(&self) -> &[(u32, Source)];
    fn ands(&self) -> usize;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn gate(&self, i: usize) -> Gate;
}

impl Gates for Circuit {
    fn wires(&self) -> u32 {
        self.wires
    }
    fn inputs(&self) -> &[(u32, Source)] {
        &self.inputs
    }
    fn ands(&self) -> usize {
        self.ands
    }
    fn len(&self) -> usize {
        self.gates.len()
    }
    #[inline(always)]
    fn gate(&self, i: usize) -> Gate {
        self.gates[i]
    }
}

/// A slot-compiled circuit stored at 8 bytes per gate (kind and three 20-bit slot numbers),
/// half of [`Circuit`]'s 16: for keeping circuits between their evaluation and a later proof.
#[derive(Clone, Debug)]
pub struct Packed {
    wires: u32,
    inputs: Vec<(u32, Source)>,
    ands: usize,
    gates: Vec<u64>,
}

const SLOT: u64 = (1 << 20) - 1;

impl Packed {
    /// Pack `c`, whose wires (slots) must number below 2^20.
    #[must_use]
    pub fn new(c: &Circuit) -> Option<Self> {
        if u64::from(c.wires) > SLOT {
            return None;
        }
        let gates = c
            .gates
            .iter()
            .map(|g| match *g {
                Gate::Xor { a, b, out } => u64::from(a) | (u64::from(b) << 20) | (u64::from(out) << 40),
                Gate::And { a, b, out } => u64::from(a) | (u64::from(b) << 20) | (u64::from(out) << 40) | (1 << 60),
                Gate::Inv { a, out } => u64::from(a) | (u64::from(out) << 40) | (2 << 60),
            })
            .collect();
        Some(Self { wires: c.wires, inputs: c.inputs.clone(), ands: c.ands, gates })
    }
}

impl Gates for Packed {
    fn wires(&self) -> u32 {
        self.wires
    }
    fn inputs(&self) -> &[(u32, Source)] {
        &self.inputs
    }
    fn ands(&self) -> usize {
        self.ands
    }
    fn len(&self) -> usize {
        self.gates.len()
    }
    #[inline(always)]
    fn gate(&self, i: usize) -> Gate {
        let g = self.gates[i];
        let (a, b, out) = ((g & SLOT) as u32, ((g >> 20) & SLOT) as u32, ((g >> 40) & SLOT) as u32);
        match g >> 60 {
            0 => Gate::Xor { a, b, out },
            1 => Gate::And { a, b, out },
            _ => Gate::Inv { a, out },
        }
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
    assert!(bits.len().is_multiple_of(8));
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

    /// Slot compilation preserves every live-out value and shrinks storage to the live set.
    #[test]
    fn slot_compilation_preserves_outputs() {
        let mut b = Builder::new();
        let x = b.inputs(0, 64);
        let y = b.inputs(1, 64);
        let _unused = b.input(0);
        let m = b.xor_many(&x, &y);
        let d = crate::gadgets::sha2(&mut b, pqtlsn_crypto::kdf::HashAlg::Sha256, &m);
        let mut outs: Vec<u32> = d.iter().filter_map(|w| if let Bit::Wire(w) = w { Some(*w) } else { None }).collect();
        // An input and an intermediate value also read after the circuit.
        outs.push(match x[3] {
            Bit::Wire(w) => w,
            Bit::Const(_) => unreachable!(),
        });
        outs.push(match m[9] {
            Bit::Wire(w) => w,
            Bit::Const(_) => unreachable!(),
        });
        let c = b.finish();
        let (cc, slots) = c.compile_slots(&outs);
        assert_eq!((cc.gates.len(), cc.ands, cc.inputs.len()), (c.gates.len(), c.ands, c.inputs.len()));
        assert!(cc.wires * 20 < c.wires, "{} slots for {} wires", cc.wires, c.wires);
        let packed = Packed::new(&cc).unwrap();
        assert_eq!((packed.len(), packed.ands(), packed.wires(), packed.inputs()), (cc.gates.len(), cc.ands, cc.wires, &cc.inputs[..]));
        assert!((0..cc.gates.len()).all(|i| packed.gate(i) == cc.gates[i]));
        let mut prg = pqtlsn_crypto::rng::Prg::from_os();
        for _ in 0..4 {
            let inputs: Vec<bool> = (0..c.inputs.len()).map(|_| prg.next_bool()).collect();
            let full = c.eval(&inputs);
            let small = cc.eval(&inputs);
            for (w, s) in outs.iter().zip(&slots) {
                assert_eq!(full[*w as usize], small[*s as usize]);
            }
        }
    }
}
