//! Circuits authored in Lean and loaded from their emitted row lists.
//!
//! A circuit here is the artifact `pqtlsn-circuit-emit` writes from `lean/PqTlsn/Circuit/*`: rows
//! `w(out) = A(w) · B(w) + C(w)` over `GF(2)`, where `A`, `B`, `C` are XOR forms (a constant bit
//! plus a list of wires). The Lean side proves, for each artifact, that evaluating its rows in
//! order from the input bits gives output forms equal to a specification function (FIPS 180-4,
//! ...); the theorem is named in [`Artifact`]. This module only parses the text, checks that it is
//! the pinned file and well-formed, and replays the rows through a [`Builder`]: each row becomes one
//! `AND` of two XOR forms plus a third form, so XOR is free and the builder's constant folding still
//! removes every row whose operands are public.
//!
//! Text format (`PqTlsn.Circuit.XorAnd.renderCircuit`):
//!
//! ```text
//! xorand inputs I rows R outputs O
//! OUT | C W... | C W... | C W...     (R rows)
//! C W...                             (O output forms)
//! ```

use std::sync::OnceLock;

use crate::circuit::{Bit, Builder};

/// An XOR form: `c` plus the wires `ws` (a wire listed twice cancels).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lin {
    pub c: bool,
    pub ws: Vec<u32>,
}

/// `w(out) = a(w) · b(w) + c(w)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub out: u32,
    pub a: Lin,
    pub b: Lin,
    pub c: Lin,
}

/// A loaded circuit. Construction through [`XorAnd::parse`] guarantees `Circuit.Wf` of the Lean
/// side: row `k` defines wire `inputs + k` and its forms read only wires below it, so evaluating
/// the rows in order satisfies all of them (`PqTlsn.Circuit.XorAnd.Circuit.eval_sat`).
#[derive(Clone, Debug)]
pub struct XorAnd {
    pub inputs: u32,
    pub rows: Vec<Row>,
    pub outputs: Vec<Lin>,
}

fn parse_lin(s: &str, below: u32, what: &str) -> Result<Lin, String> {
    let mut it = s.split_ascii_whitespace();
    let c = match it.next() {
        Some("0") => false,
        Some("1") => true,
        other => return Err(format!("{what}: bad constant {other:?}")),
    };
    let ws = it
        .map(|t| {
            let w: u32 = t.parse().map_err(|_| format!("{what}: bad wire {t:?}"))?;
            if w >= below {
                return Err(format!("{what}: wire {w} is not below {below}"));
            }
            Ok(w)
        })
        .collect::<Result<Vec<u32>, String>>()?;
    Ok(Lin { c, ws })
}

impl XorAnd {
    /// Parse and check well-formedness: the header counts, rows defining `inputs, inputs + 1, ..`
    /// in order from earlier wires only, and output forms over defined wires.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        let header: Vec<&str> = lines.next().ok_or("empty")?.split_ascii_whitespace().collect();
        let (inputs, nrows, nout) = match header.as_slice() {
            ["xorand", "inputs", i, "rows", r, "outputs", o] => (
                i.parse::<u32>().map_err(|e| e.to_string())?,
                r.parse::<u32>().map_err(|e| e.to_string())?,
                o.parse::<usize>().map_err(|e| e.to_string())?,
            ),
            _ => return Err(format!("bad header {header:?}")),
        };
        let total = inputs.checked_add(nrows).ok_or("too many wires")?;
        let mut rows = Vec::with_capacity(nrows as usize);
        for k in 0..nrows {
            let line = lines.next().ok_or_else(|| format!("row {k} missing"))?;
            let parts: Vec<&str> = line.split('|').collect();
            let [out, a, b, c] = parts.as_slice() else { return Err(format!("row {k}: {line:?}")) };
            let out: u32 = out.trim().parse().map_err(|_| format!("row {k}: bad out"))?;
            let expect = inputs + k;
            if out != expect {
                return Err(format!("row {k} defines wire {out}, not {expect}"));
            }
            let what = format!("row {k}");
            rows.push(Row {
                out,
                a: parse_lin(a, out, &what)?,
                b: parse_lin(b, out, &what)?,
                c: parse_lin(c, out, &what)?,
            });
        }
        let outputs = (0..nout)
            .map(|k| parse_lin(lines.next().ok_or_else(|| format!("output {k} missing"))?, total, "output"))
            .collect::<Result<Vec<Lin>, String>>()?;
        if lines.next().is_some() {
            return Err("trailing lines".into());
        }
        Ok(Self { inputs, rows, outputs })
    }

    /// Evaluate in the clear: the output bits for the input bits `x`.
    #[must_use]
    pub fn eval(&self, x: &[bool]) -> Vec<bool> {
        assert_eq!(x.len(), self.inputs as usize);
        let mut w = x.to_vec();
        w.reserve(self.rows.len());
        let val = |w: &[bool], l: &Lin| l.ws.iter().fold(l.c, |acc, i| acc ^ w[*i as usize]);
        for r in &self.rows {
            let v = (val(&w, &r.a) & val(&w, &r.b)) ^ val(&w, &r.c);
            w.push(v);
        }
        self.outputs.iter().map(|l| val(&w, l)).collect()
    }

    /// Rows whose `A` and `B` both read a wire: the AND gates the circuit costs when every input is
    /// secret.
    #[must_use]
    pub fn and_rows(&self) -> usize {
        self.rows.iter().filter(|r| !r.a.ws.is_empty() && !r.b.ws.is_empty()).count()
    }

    /// Replay the rows in `b` on the input bits `x` (wires or constants) and return the outputs.
    ///
    /// Each loaded wire is held as a builder bit plus a constant to XOR onto it, and every form is
    /// evaluated by cancelling builder wires that occur twice. So a form that is constant for the
    /// given public inputs (for example a carry below the lowest set bit of a public addend) is
    /// a constant here and its row's AND folds away, which a gate-by-gate replay would miss.
    pub fn instantiate(&self, b: &mut Builder, x: &[Bit]) -> Vec<Bit> {
        assert_eq!(x.len(), self.inputs as usize);
        let mut w: Vec<Val> = x.iter().map(|bit| Val { bit: *bit, neg: false }).collect();
        w.reserve(self.rows.len());
        let mut scratch = Vec::new();
        for r in &self.rows {
            let av = form(b, &w, &r.a, &mut scratch);
            let bv = form(b, &w, &r.b, &mut scratch);
            let t = and(b, av, bv);
            // `t ⊕ C` in one pass, so wires of `t` and `C` cancel against each other.
            let mut vals: Vec<Val> = r.c.ws.iter().map(|i| w[*i as usize]).collect();
            vals.push(t);
            let o = xor_vals(b, &vals, r.c.c, &mut scratch);
            w.push(o);
        }
        self.outputs.iter().map(|l| form(b, &w, l, &mut scratch).materialize(b)).collect()
    }
}

/// A loaded wire during [`XorAnd::instantiate`]: the value `bit ⊕ neg`.
#[derive(Clone, Copy, Debug)]
struct Val {
    bit: Bit,
    neg: bool,
}

impl Val {
    fn constant(c: bool) -> Self {
        Self { bit: Bit::Const(c), neg: false }
    }

    fn as_const(self) -> Option<bool> {
        match self.bit {
            Bit::Const(c) => Some(c ^ self.neg),
            Bit::Wire(_) => None,
        }
    }

    fn materialize(self, b: &mut Builder) -> Bit {
        if self.neg { b.not(self.bit) } else { self.bit }
    }
}

/// `c ⊕ vals[0] ⊕ vals[1] ⊕ ..`, cancelling builder wires that occur an even number of times.
fn xor_vals(b: &mut Builder, vals: &[Val], c: bool, scratch: &mut Vec<u32>) -> Val {
    let mut c = c;
    scratch.clear();
    for v in vals {
        c ^= v.neg;
        match v.bit {
            Bit::Const(k) => c ^= k,
            Bit::Wire(id) => scratch.push(id),
        }
    }
    scratch.sort_unstable();
    let mut acc: Option<Bit> = None;
    let mut i = 0;
    while i < scratch.len() {
        if i + 1 < scratch.len() && scratch[i] == scratch[i + 1] {
            i += 2;
            continue;
        }
        let wire = Bit::Wire(scratch[i]);
        acc = Some(match acc {
            None => wire,
            Some(a) => b.xor(a, wire),
        });
        i += 1;
    }
    match acc {
        None => Val::constant(c),
        Some(bit) => Val { bit, neg: c },
    }
}

fn form(b: &mut Builder, w: &[Val], l: &Lin, scratch: &mut Vec<u32>) -> Val {
    let vals: Vec<Val> = l.ws.iter().map(|i| w[*i as usize]).collect();
    xor_vals(b, &vals, l.c, scratch)
}

fn and(b: &mut Builder, x: Val, y: Val) -> Val {
    match (x.as_const(), y.as_const()) {
        (Some(false), _) | (_, Some(false)) => Val::constant(false),
        (Some(true), _) => y,
        (_, Some(true)) => x,
        (None, None) => {
            if x.bit == y.bit {
                // v & v = v, v & !v = 0.
                return if x.neg == y.neg { x } else { Val::constant(false) };
            }
            let (xb, yb) = (x.materialize(b), y.materialize(b));
            Val { bit: b.and(xb, yb), neg: false }
        }
    }
}

/// The emitted circuits, their pinned files and the Lean theorem each one carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Artifact {
    /// FIPS 180-4 §6.2.2 SHA-256 compression. Inputs: `H_in` word `i` bit `j` (least significant
    /// first) at `32 i + j`, message word `i` bit `j` at `256 + 32 i + j`; output `32 i + j` is
    /// bit `j` of `H_out` word `i`. Theorem `PqTlsn.Circuit.Sha256.sha256_circuit_eval`.
    Sha256Compress,
    /// FIPS 180-4 §6.4.2 SHA-512 compression (SHA-384 is it from another IV). Inputs: `H_in`
    /// word `i` bit `j` at `64 i + j`, message word `i` bit `j` at `512 + 64 i + j`; output
    /// `64 i + j` is bit `j` of `H_out` word `i`. Theorem
    /// `PqTlsn.Circuit.Sha512.sha512_circuit_eval`.
    Sha512Compress,
    /// FIPS 202 `Keccak-f[1600]`. Input `64 i + j` is bit `j` of lane `i` (lane `x + 5 y`), and
    /// so is output `64 i + j` of the permuted state. Theorem
    /// `PqTlsn.Circuit.Keccak.keccak_circuit_eval`.
    KeccakF1600,
    /// The rounded ML-KEM decode of one coefficient from 2 shares of 6 bits: input `6 p + j` is
    /// bit `j` of party `p`'s rounded share, the output the message bit. Theorem
    /// `PqTlsn.Circuit.Decode.decode_n2_k6` (FIPS 203 decode under `Clear 208`).
    DecodeN2K6,
    /// As [`Artifact::DecodeN2K6`] for 2 shares of 7 bits (`decode_n2_k7`, `Clear 104`).
    DecodeN2K7,
    /// 3 shares of 6 bits (`decode_n3_k6`, `Clear 313`).
    DecodeN3K6,
    /// 4 shares of 7 bits (`decode_n4_k7`, `Clear 209`).
    DecodeN4K7,
    /// 5 shares of 7 bits (`decode_n5_k7`, `Clear 261`).
    DecodeN5K7,
}

impl Artifact {
    pub const ALL: [Self; 8] = [
        Self::Sha256Compress,
        Self::Sha512Compress,
        Self::KeccakF1600,
        Self::DecodeN2K6,
        Self::DecodeN2K7,
        Self::DecodeN3K6,
        Self::DecodeN4K7,
        Self::DecodeN5K7,
    ];

    /// The decode circuit for `parties` shares rounded to `bits` bits, if one is emitted.
    #[must_use]
    pub fn decode(parties: usize, bits: usize) -> Option<Self> {
        match (parties, bits) {
            (2, 6) => Some(Self::DecodeN2K6),
            (2, 7) => Some(Self::DecodeN2K7),
            (3, 6) => Some(Self::DecodeN3K6),
            (4, 7) => Some(Self::DecodeN4K7),
            (5, 7) => Some(Self::DecodeN5K7),
            _ => None,
        }
    }

    /// The file stem under `crates/pqtlsn-mpc/artifacts/`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256Compress => "sha256_compress",
            Self::Sha512Compress => "sha512_compress",
            Self::KeccakF1600 => "keccak_f1600",
            Self::DecodeN2K6 => "decode_rounded_n2_k6",
            Self::DecodeN2K7 => "decode_rounded_n2_k7",
            Self::DecodeN3K6 => "decode_rounded_n3_k6",
            Self::DecodeN4K7 => "decode_rounded_n4_k7",
            Self::DecodeN5K7 => "decode_rounded_n5_k7",
        }
    }

    /// The emitted text, embedded at build time.
    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            Self::Sha256Compress => include_str!("../artifacts/sha256_compress.xorand"),
            Self::Sha512Compress => include_str!("../artifacts/sha512_compress.xorand"),
            Self::KeccakF1600 => include_str!("../artifacts/keccak_f1600.xorand"),
            Self::DecodeN2K6 => include_str!("../artifacts/decode_rounded_n2_k6.xorand"),
            Self::DecodeN2K7 => include_str!("../artifacts/decode_rounded_n2_k7.xorand"),
            Self::DecodeN3K6 => include_str!("../artifacts/decode_rounded_n3_k6.xorand"),
            Self::DecodeN4K7 => include_str!("../artifacts/decode_rounded_n4_k7.xorand"),
            Self::DecodeN5K7 => include_str!("../artifacts/decode_rounded_n5_k7.xorand"),
        }
    }

    /// The parsed circuit (parsed once per process).
    #[must_use]
    pub fn circuit(self) -> &'static XorAnd {
        static CELLS: [OnceLock<XorAnd>; 8] = [const { OnceLock::new() }; 8];
        CELLS[self as usize].get_or_init(|| XorAnd::parse(self.text()).unwrap_or_else(|e| panic!("{}: {e}", self.name())))
    }
}

/// `artifacts/SHA256SUMS`, the pins of the emitted files.
pub const PINS: &str = include_str!("../artifacts/SHA256SUMS");

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_crypto::sha2::sha256;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn every_artifact_matches_its_pin() {
        for a in Artifact::ALL {
            let file = format!("{}.xorand", a.name());
            let pin = PINS
                .lines()
                .find_map(|l| l.strip_suffix(&file).map(|h| h.trim().to_string()))
                .unwrap_or_else(|| panic!("{file} is not pinned"));
            assert_eq!(hex(&sha256(a.text().as_bytes())), pin, "{file}");
        }
        // A changed byte is caught.
        let mut t = Artifact::Sha256Compress.text().as_bytes().to_vec();
        t[100] ^= 1;
        assert_ne!(hex(&sha256(&t)), hex(&sha256(Artifact::Sha256Compress.text().as_bytes())));
    }

    /// The input bits of the SHA-256 artifact for `(state, block)`.
    fn sha256_input(state: &[u32; 8], block: &[u8; 64]) -> Vec<bool> {
        let mut x: Vec<bool> = state.iter().flat_map(|v| (0..32).map(move |j| (v >> j) & 1 == 1)).collect();
        for i in 0..16 {
            let v = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
            x.extend((0..32).map(|j| (v >> j) & 1 == 1));
        }
        x
    }

    fn words(bits: &[bool]) -> Vec<u32> {
        bits.chunks(32).map(|c| c.iter().enumerate().fold(0u32, |a, (j, b)| a | (u32::from(*b) << j))).collect()
    }

    /// FIPS 180-4 Appendix B.1 / B.2 blocks and random `(state, block)` pairs, bit for bit against
    /// `pqtlsn_crypto::sha2::compress256`, by direct evaluation and through the builder.
    #[test]
    fn sha256_artifact_matches_compress256() {
        use pqtlsn_crypto::rng::Prg;
        use pqtlsn_crypto::sha2::{compress256, IV256};
        let c = Artifact::Sha256Compress.circuit();
        let mut cases: Vec<([u32; 8], [u8; 64])> = Vec::new();
        // B.1: "abc", one block.
        let mut abc = [0u8; 64];
        abc[..4].copy_from_slice(b"abc\x80");
        abc[63] = 0x18;
        cases.push((IV256, abc));
        // B.2: "abcdbcdecdef...nopq" (448 bits), two blocks.
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let mut b2 = [[0u8; 64]; 2];
        b2[0][..56].copy_from_slice(msg);
        b2[0][56] = 0x80;
        b2[1][62] = 0x01;
        b2[1][63] = 0xc0;
        let mut mid = IV256;
        compress256(&mut mid, &b2[0]);
        cases.push((IV256, b2[0]));
        cases.push((mid, b2[1]));
        let mut prg = Prg::new(&[0x5a; 32], 0);
        for _ in 0..64 {
            let st: [u32; 8] = core::array::from_fn(|_| prg.next_u64() as u32);
            cases.push((st, prg.bytes(64).try_into().unwrap()));
        }
        cases.push(([u32::MAX; 8], [0xff; 64]));
        cases.push(([0; 8], [0; 64]));
        // The published digests close the loop on the native side too.
        let mut d1 = IV256;
        compress256(&mut d1, &abc);
        assert_eq!(d1[0], 0xba78_16bf);
        let mut d2 = mid;
        compress256(&mut d2, &b2[1]);
        assert_eq!(d2[0], 0x248d_6a61);

        let mut builder = Builder::new();
        let ins = builder.inputs(0, 768);
        let outs = c.instantiate(&mut builder, &ins);
        let built = builder.finish();
        for (st, block) in &cases {
            let mut want = *st;
            compress256(&mut want, block);
            let x = sha256_input(st, block);
            assert_eq!(words(&c.eval(&x)), want);
            let w = built.eval(&x);
            let got: Vec<bool> = outs.iter().map(|o| crate::circuit::Circuit::read(&w, *o)).collect();
            assert_eq!(words(&got), want);
        }
        // AND rows of the artifact, and what the builder keeps with every input secret: the
        // hand-written circuit this replaced also paid 22,573.
        assert_eq!(c.and_rows(), 22_632);
        assert_eq!(built.ands, 22_573);

        // The test can fail: one flipped constant in one row changes the output.
        let mut bad = c.clone();
        bad.rows[5000].c.c ^= true;
        let (st, block) = &cases[0];
        let mut want = *st;
        compress256(&mut want, block);
        assert_ne!(words(&bad.eval(&sha256_input(st, block))), want);
    }

    /// The replay with some inputs public: random masks of constant input bits, the replayed
    /// circuit against direct evaluation, so every folding path of `instantiate` is exercised.
    #[test]
    fn instantiate_with_public_inputs_matches_eval() {
        use crate::circuit::Circuit;
        use pqtlsn_crypto::rng::Prg;
        let c = Artifact::Sha256Compress.circuit();
        let mut prg = Prg::new(&[0xa5; 32], 0);
        for density in [0u64, 1, 8, 32, 56, 63] {
            for _ in 0..4 {
                let x: Vec<bool> = (0..768).map(|_| prg.next_bool()).collect();
                let public: Vec<bool> = (0..768).map(|_| prg.below(64) < density).collect();
                let mut b = Builder::new();
                let mut secret_vals = Vec::new();
                let ins: Vec<Bit> = (0..768)
                    .map(|i| {
                        if public[i] {
                            Bit::Const(x[i])
                        } else {
                            secret_vals.push(x[i]);
                            b.input(0)
                        }
                    })
                    .collect();
                let outs = c.instantiate(&mut b, &ins);
                let built = b.finish();
                let w = built.eval(&secret_vals);
                let got: Vec<bool> = outs.iter().map(|o| Circuit::read(&w, *o)).collect();
                assert_eq!(got, c.eval(&x), "density {density}/64");
            }
        }
    }

    /// `Keccak-f[1600]` on the zero state (the Keccak team's intermediate values) and on random
    /// states, lane for lane against `pqtlsn_crypto::keccak::f1600`, by evaluation and through the
    /// builder; then one flipped row constant is caught.
    #[test]
    fn keccak_artifact_matches_native() {
        use crate::circuit::Circuit;
        use pqtlsn_crypto::keccak::keccak_f1600 as f1600;
        use pqtlsn_crypto::rng::Prg;
        let c = Artifact::KeccakF1600.circuit();
        let bits = |s: &[u64; 25]| -> Vec<bool> { s.iter().flat_map(|v| (0..64).map(move |j| (v >> j) & 1 == 1)).collect() };
        let lanes = |b: &[bool]| -> Vec<u64> {
            b.chunks(64).map(|l| l.iter().enumerate().fold(0u64, |a, (j, x)| a | (u64::from(*x) << j))).collect()
        };
        let zero = [0u64; 25];
        let out = lanes(&c.eval(&bits(&zero)));
        assert_eq!((out[0], out[1], out[24]), (0xF125_8F79_40E1_DDE7, 0x84D5_CCF9_33C0_478A, 0xEAF1_FF7B_5CEC_A249));
        let mut builder = Builder::new();
        let ins = builder.inputs(0, 1600);
        let outs = c.instantiate(&mut builder, &ins);
        let built = builder.finish();
        assert_eq!((c.and_rows(), built.ands), (38_400, 38_400));
        let mut prg = Prg::new(&[0x3c; 32], 0);
        for _ in 0..16 {
            let mut st = [0u64; 25];
            for l in &mut st {
                *l = prg.next_u64();
            }
            let x = bits(&st);
            let mut want = st;
            f1600(&mut want);
            assert_eq!(lanes(&c.eval(&x)), want.to_vec());
            let w = built.eval(&x);
            let got: Vec<bool> = outs.iter().map(|o| Circuit::read(&w, *o)).collect();
            assert_eq!(lanes(&got), want.to_vec());
        }
        let mut bad = c.clone();
        let k = bad.rows.iter().position(|r| !r.a.ws.is_empty()).unwrap() + 100;
        bad.rows[k].c.c ^= true;
        let mut want = zero;
        f1600(&mut want);
        assert_ne!(lanes(&bad.eval(&bits(&zero))), want.to_vec());
    }

    /// Every decode artifact against the sum of its rounded shares: exhaustive for two shares,
    /// random otherwise; the AND count is `(n - 1)(k - 1)`; a flipped row is caught.
    #[test]
    fn decode_artifacts_compute_the_top_two_bits() {
        use pqtlsn_crypto::rng::Prg;
        let mut prg = Prg::new(&[0x77; 32], 0);
        for (n, k) in [(2usize, 6usize), (2, 7), (3, 6), (4, 7), (5, 7)] {
            let c = Artifact::decode(n, k).unwrap().circuit();
            assert_eq!(c.inputs as usize, n * k);
            assert_eq!(c.and_rows(), (n - 1) * (k - 1));
            let want = |rs: &[u64]| {
                let s = rs.iter().sum::<u64>() % (1 << k);
                ((s >> (k - 1)) ^ (s >> (k - 2))) & 1 == 1
            };
            let bits = |rs: &[u64]| -> Vec<bool> { rs.iter().flat_map(|r| (0..k).map(move |j| (r >> j) & 1 == 1)).collect() };
            let cases: Vec<Vec<u64>> = if n == 2 {
                (0..1u64 << k).flat_map(|a| (0..1u64 << k).map(move |b| vec![a, b])).collect()
            } else {
                (0..4096).map(|_| (0..n).map(|_| prg.below(1 << k)).collect()).collect()
            };
            for rs in &cases {
                assert_eq!(c.eval(&bits(rs)), vec![want(rs)], "n {n} k {k} {rs:?}");
            }
            let mut bad = c.clone();
            bad.rows[1].c.c ^= true;
            assert!(cases.iter().any(|rs| bad.eval(&bits(rs)) != vec![want(rs)]));
        }
        assert!(Artifact::decode(6, 7).is_none());
    }

    /// FIPS 180-4 Appendix C.1 ("abc") and random `(state, block)` pairs, bit for bit against
    /// `pqtlsn_crypto::sha2::compress512`, by evaluation and through the builder.
    #[test]
    fn sha512_artifact_matches_compress512() {
        use crate::circuit::Circuit;
        use pqtlsn_crypto::rng::Prg;
        use pqtlsn_crypto::sha2::{compress512, IV512};
        let c = Artifact::Sha512Compress.circuit();
        let input = |st: &[u64; 8], block: &[u8; 128]| -> Vec<bool> {
            let mut x: Vec<bool> = st.iter().flat_map(|v| (0..64).map(move |j| (v >> j) & 1 == 1)).collect();
            for i in 0..16 {
                let v = u64::from_be_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
                x.extend((0..64).map(|j| (v >> j) & 1 == 1));
            }
            x
        };
        let words = |b: &[bool]| -> Vec<u64> {
            b.chunks(64).map(|l| l.iter().enumerate().fold(0u64, |a, (j, x)| a | (u64::from(*x) << j))).collect()
        };
        let mut abc = [0u8; 128];
        abc[..4].copy_from_slice(b"abc\x80");
        abc[127] = 0x18;
        let mut cases = vec![(IV512, abc)];
        let mut prg = Prg::new(&[0x51; 32], 0);
        for _ in 0..24 {
            let st: [u64; 8] = core::array::from_fn(|_| prg.next_u64());
            cases.push((st, prg.bytes(128).try_into().unwrap()));
        }
        let mut builder = Builder::new();
        let ins = builder.inputs(0, 1536);
        let outs = c.instantiate(&mut builder, &ins);
        let built = builder.finish();
        for (k, (st, block)) in cases.iter().enumerate() {
            let mut want = *st;
            compress512(&mut want, block);
            if k == 0 {
                assert_eq!(want[0], 0xddaf_35a1_9361_7aba);
            }
            let x = input(st, block);
            assert_eq!(words(&c.eval(&x)), want.to_vec());
            let w = built.eval(&x);
            let got: Vec<bool> = outs.iter().map(|o| Circuit::read(&w, *o)).collect();
            assert_eq!(words(&got), want.to_vec());
        }
        // The hand-written SHA-512 compression this replaced also paid 57,947 with every input secret.
        assert_eq!((c.and_rows(), built.ands), (58_040, 57_947));
        let mut bad = c.clone();
        bad.rows[9000].c.c ^= true;
        let mut want = IV512;
        compress512(&mut want, &abc);
        assert_ne!(words(&bad.eval(&input(&IV512, &abc))), want.to_vec());
    }

    #[test]
    fn parse_refuses_ill_formed_rows() {
        let ok = "xorand inputs 2 rows 1 outputs 1\n2 | 0 0 | 0 1 | 0\n0 2\n";
        let c = XorAnd::parse(ok).unwrap();
        assert_eq!(c.eval(&[true, true]), vec![true]);
        assert_eq!(c.eval(&[true, false]), vec![false]);
        // A row reading its own output (not topologically ordered).
        assert!(XorAnd::parse("xorand inputs 2 rows 1 outputs 1\n2 | 0 2 | 0 1 | 0\n0 2\n").is_err());
        // A row defining the wrong wire.
        assert!(XorAnd::parse("xorand inputs 2 rows 1 outputs 1\n3 | 0 0 | 0 1 | 0\n0 2\n").is_err());
        // An output over an undefined wire, a missing row, a trailing line.
        assert!(XorAnd::parse("xorand inputs 2 rows 1 outputs 1\n2 | 0 0 | 0 1 | 0\n0 3\n").is_err());
        assert!(XorAnd::parse("xorand inputs 2 rows 2 outputs 1\n2 | 0 0 | 0 1 | 0\n0 2\n").is_err());
        assert!(XorAnd::parse(&format!("{ok}0 1\n")).is_err());
    }
}
