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
            rows.push(Row { out, a: parse_lin(a, out, &what)?, b: parse_lin(b, out, &what)?, c: parse_lin(c, out, &what)? });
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
    /// Each loaded wire is held as a constant plus a small set of builder wires (its value is
    /// their XOR), and every form is evaluated by cancelling builder wires that occur twice. So a
    /// form that is constant for the given public inputs (for example a carry below the lowest
    /// set bit of a public addend) is a constant here and its row's AND folds away, which a
    /// gate-by-gate replay would miss. A set is turned into one XOR wire only when an AND needs
    /// it or it grows past [`MAX_SET`], and each set is turned into a wire once.
    pub fn instantiate(&self, b: &mut Builder, x: &[Bit]) -> Vec<Bit> {
        assert_eq!(x.len(), self.inputs as usize);
        let mut r = Replay::new(x);
        for row in &self.rows {
            let av = r.form(b, &row.a, None);
            let bv = r.form(b, &row.b, None);
            let t = r.and(b, &av, &bv);
            // `t ⊕ C` in one pass, so wires of `t` and `C` cancel against each other.
            let o = r.form(b, &row.c, Some(&t));
            r.push(b, o);
        }
        self.outputs.iter().map(|l| r.output(b, l)).collect()
    }
}

/// Wires of a loaded value are held as at most this many builder wires before they are XORed
/// into one.
pub const MAX_SET: usize = 4;

/// A loaded wire during a replay: the XOR of `c` and the builder wires `ws` (sorted, distinct).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Val {
    c: bool,
    ws: Vec<u32>,
}

impl Val {
    fn of_bit(bit: Bit) -> Self {
        match bit {
            Bit::Const(c) => Self { c, ws: Vec::new() },
            Bit::Wire(w) => Self { c: false, ws: vec![w] },
        }
    }
}

/// The state of one replay: the loaded wires and the builder wires already made for XOR sets.
struct Replay {
    w: Vec<Val>,
    made: std::collections::HashMap<Vec<u32>, u32>,
    scratch: Vec<u32>,
}

impl Replay {
    fn new(x: &[Bit]) -> Self {
        Self { w: x.iter().map(|b| Val::of_bit(*b)).collect(), made: std::collections::HashMap::new(), scratch: Vec::new() }
    }

    /// `l` evaluated on the loaded wires, XORed with `extra`.
    fn form(&mut self, b: &mut Builder, l: &Lin, extra: Option<&Val>) -> Val {
        let mut c = l.c;
        self.scratch.clear();
        for i in &l.ws {
            let v = &self.w[*i as usize];
            c ^= v.c;
            self.scratch.extend_from_slice(&v.ws);
        }
        if let Some(e) = extra {
            c ^= e.c;
            self.scratch.extend_from_slice(&e.ws);
        }
        self.scratch.sort_unstable();
        let mut ws = Vec::new();
        let mut i = 0;
        while i < self.scratch.len() {
            if i + 1 < self.scratch.len() && self.scratch[i] == self.scratch[i + 1] {
                i += 2;
            } else {
                ws.push(self.scratch[i]);
                i += 1;
            }
        }
        let v = Val { c, ws };
        if v.ws.len() > MAX_SET {
            let bit = self.wire_of(b, &v.ws);
            Val { c: v.c, ws: vec![bit] }
        } else {
            v
        }
    }

    /// One builder wire for the XOR of `ws` (at least one wire), made once per set.
    fn wire_of(&mut self, b: &mut Builder, ws: &[u32]) -> u32 {
        if ws.len() == 1 {
            return ws[0];
        }
        if let Some(w) = self.made.get(ws) {
            return *w;
        }
        let mut acc = Bit::Wire(ws[0]);
        for w in &ws[1..] {
            acc = b.xor(acc, Bit::Wire(*w));
        }
        let Bit::Wire(out) = acc else { unreachable!("distinct wires XOR to a wire") };
        self.made.insert(ws.to_vec(), out);
        out
    }

    fn bit(&mut self, b: &mut Builder, v: &Val) -> Bit {
        if v.ws.is_empty() {
            return Bit::Const(v.c);
        }
        let w = Bit::Wire(self.wire_of(b, &v.ws));
        if v.c {
            b.not(w)
        } else {
            w
        }
    }

    fn and(&mut self, b: &mut Builder, x: &Val, y: &Val) -> Val {
        match (x.ws.is_empty(), y.ws.is_empty()) {
            (true, _) => return if x.c { y.clone() } else { Val::of_bit(Bit::ZERO) },
            (_, true) => return if y.c { x.clone() } else { Val::of_bit(Bit::ZERO) },
            _ => {}
        }
        if x.ws == y.ws {
            // v & v = v, v & !v = 0.
            return if x.c == y.c { x.clone() } else { Val::of_bit(Bit::ZERO) };
        }
        let (xb, yb) = (self.bit(b, x), self.bit(b, y));
        Val::of_bit(b.and(xb, yb))
    }

    fn push(&mut self, _b: &mut Builder, v: Val) {
        self.w.push(v);
    }

    fn output(&mut self, b: &mut Builder, l: &Lin) -> Bit {
        let v = self.form(b, l, None);
        self.bit(b, &v)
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
    /// RFC 8439 §2.3 ChaCha20 block function. Inputs: key word `i` (little-endian) bit `j` at
    /// `32 i + j`, the block counter at `256 + j`, nonce word `i` at `288 + 32 i + j`; output
    /// `32 i + j` is bit `j` of keystream word `i`. Theorem
    /// `PqTlsn.Circuit.ChaCha20.chacha_circuit_eval`.
    ChaCha20Block,
    /// The rounded ML-KEM decode of one coefficient from 2 shares of 6 bits: input `6 p + j` is
    /// bit `j` of party `p`'s rounded share, the output the message bit. Theorem
    /// `PqTlsn.Circuit.Decode.decode_n2_k6` (FIPS 203 decode under `Clear 208`).
    DecodeN2K6,
    /// As [`Artifact::DecodeN2K6`] for 2 shares of 7 bits (`decode_n2_k7`, `Clear 104`).
    DecodeN2K7,
    /// 3 shares of 6 bits (`decode_n3_k6`, `Clear 312`, tight).
    DecodeN3K6,
    /// 4 shares of 7 bits (`decode_n4_k7`, `Clear 208`, tight).
    DecodeN4K7,
    /// 5 shares of 7 bits (`decode_n5_k7`, `Clear 260`, tight).
    DecodeN5K7,
    /// `(x + y) mod (2^130 - 5)` for `x + y < 2 p` (in particular `x, y < p`): `x` at `0 .. 129`,
    /// `y` at `130 .. 259`, the result at `0 .. 129`. Theorem
    /// `PqTlsn.Circuit.Arith.addMod_circuit_eval`.
    AddModP1305,
    /// `(x - y) mod (2^130 - 5)` for `x < p`, `y <= p`, layout as [`Artifact::AddModP1305`].
    /// Theorem `PqTlsn.Circuit.Arith.subMod_circuit_eval`.
    SubModP1305,
    /// `(x + y) mod (2^255 - 19)` on 255-bit operands. `addMod_circuit_eval`.
    AddModP25519,
    /// `(x - y) mod (2^255 - 19)` on 255-bit operands. `subMod_circuit_eval`.
    SubModP25519,
    /// `(x + y) mod 3329` on 12-bit operands. `addMod_circuit_eval`.
    AddModQ,
    /// `(x + y) mod 2^128`. Theorem `PqTlsn.Circuit.Arith.add_circuit_eval`.
    Add2e128,
    /// `(x * y) mod (2^130 - 5)` for any 130-bit `x`, `y` (unreduced operands allowed), layout as
    /// [`Artifact::AddModP1305`]. Theorem `PqTlsn.Circuit.MulMod.mulMod_circuit_eval`.
    /// 34,594 rows.
    MulModP1305,
    /// The response check's per-record stage: `ok = (A = r B) ∧ ((acc + s) mod 2^128 = T)` and
    /// `Zs = As + λ1 Bs + λ2 accs` mod `2^130 - 5` (`crate::respcheck`). Theorem
    /// `PqTlsn.Circuit.RespCheck.respRecord_eval`. 110,064 rows.
    RespRecord,
    /// One term of the response check's MAC batch, `(Z + Zi μ) mod (2^130 - 5)` (`μ` the multiplier
    /// a public challenge folds). Theorem `PqTlsn.Circuit.RespCheck.respFold_eval`. 35,773 rows.
    RespFold,
    /// The response check's MAC check `Δ Z + K = M` mod `2^130 - 5`, once per session. Theorem
    /// `PqTlsn.Circuit.RespCheck.respMac_eval`. 36,296 rows.
    RespMac,
    /// A checked record's outputs: `pass = ok ∧ mac`, `pass · last`, `pass · alert`. Theorem
    /// `PqTlsn.Circuit.RespCheck.respGate_eval`. 25 rows.
    RespGate,
    /// `X = Y` on 130 bits (`x` at 0, `y` at 130), one output. Theorem
    /// `PqTlsn.Circuit.RequestTag.eq_circuit_eval`. 130 AND.
    EqP1305,
    /// `x_0 ∧ x_1`. Theorem `PqTlsn.Circuit.RequestTag.and2_circuit_eval`.
    And2,
    /// `g ∧ t_i` for `g` at input 0 and `t` at `1 .. 128`. Theorem
    /// `PqTlsn.Circuit.RequestTag.gate_circuit_eval`. 128 AND.
    Gate128,
    /// One byte (bit `j` at input `j`) to `0x20 <= v <= 0x7e`. Theorem
    /// `PqTlsn.Circuit.Arith.printable_circuit_eval` (all 256 bytes).
    PrintableAscii,
    /// `(a1, a2, b1, b2)` at inputs `0 .. 3` to `a1 + a2 + !b1 + !b2` on three bits. Theorem
    /// `PqTlsn.Circuit.Arith.cbdCount_circuit_eval` (all 16 inputs); `cbd_shares` is the
    /// key-generation consequence.
    Cbd2Count,
    /// FIPS 197 Algorithm 2 (`KeyExpansion`) for AES-128: input `8 q + b` is bit `b` of key byte
    /// `q`; output `32 i + 8 r + b` is bit `b` of byte `r` of word `w[i]`, `i < 44`. Theorem
    /// `PqTlsn.Circuit.Aes.expand_circuit_eval` (`nk = 4`, `nr = 10`). 1,280 AND.
    Aes128Expand,
    /// As [`Artifact::Aes128Expand`] for AES-256 (`nk = 8`, `nr = 14`, 60 words). 1,664 AND.
    Aes256Expand,
    /// FIPS 197 Algorithm 1 (`Cipher`) with `Nr = 10` and the round keys as inputs: input
    /// `128 j + 8 i + b` is bit `b` of byte `i` of round key `j` (the expansion's outputs in their
    /// order), input `1408 + 8 i + b` bit `b` of input byte `i`; output `8 i + b` is bit `b` of
    /// output byte `i`. Theorem `PqTlsn.Circuit.Aes.cipher_circuit_eval`; the S-box is the 32-AND
    /// circuit of Boyar and Peralta (ePrint 2009/191). 5,120 AND.
    Aes128Cipher,
    /// As [`Artifact::Aes128Cipher`] with `Nr = 14` (round keys on inputs `0 .. 1919`, the block
    /// at `1920`). 7,168 AND.
    Aes256Cipher,
    /// Multiplication in `GF(2^128)` with the GCM field polynomial (NIST SP 800-38D §6.3):
    /// input `i` is the coefficient of `x^i` of `a`, input `128 + i` that of `b`; output `i` that
    /// of `a • b`. In a GCM block the coefficient of `x^i` is bit `7 - i % 8` of byte `i / 8`.
    /// Theorem `PqTlsn.Circuit.Gf128.gf128_circuit_eval` (Karatsuba to single bits). 2,187 AND,
    /// none when one operand is public.
    Gf128Mul,
    /// The gate of a key-schedule stage gated on agreement (`gate_lL_mM`): inputs `L` difference
    /// bits, then `M` values; outputs each value AND "no difference bit set", then the flag "some
    /// difference bit set". Theorem `PqTlsn.Circuit.KeyScheduleGated.gate_circuit_eval`. `L + M` AND.
    GateL768M1024,
    GateL256M1024,
    GateL512M1280,
    GateL512M352,
    GateL1536M1024,
    GateL512M1024,
    GateL1024M1280,
    GateL1024M352,
    GateL2304M1024,
    GateL1536M1280,
    GateL1536M352,
    GateL3072M1024,
    GateL1024M1024,
    GateL2048M1280,
    GateL2048M352,
    /// The decimal-digit class of a byte: input `j` is bit `j` of `v`, the output
    /// `0x30 <= v <= 0x39`. Theorem `PqTlsn.Circuit.Fact.digit_circuit_eval` (all 256 bytes). 5 AND.
    DigitClass,
    /// The JSON string-content class of a byte: input `j` is bit `j` of `v`, the output
    /// `0x20 <= v <= 0x7e`, `v != '"'`, `v != '\'`. Theorem
    /// `PqTlsn.Circuit.Fact.strClass_circuit_eval` (all 256 bytes). 25 AND.
    JsonStrClass,
    /// One most-significant-first step of comparing two 4-bit digits: inputs `a` (bits 0..3), `b`
    /// (4..7), `gt` (8), `eq` (9); outputs `gt xor (eq and a > b)`, `eq and a = b`. Theorem
    /// `PqTlsn.Circuit.Fact.step_circuit_eval` (all 1024 inputs). 12 AND.
    DecStep,
}

impl Artifact {
    pub const ALL: [Self; 48] = [
        Self::Sha256Compress,
        Self::Sha512Compress,
        Self::KeccakF1600,
        Self::ChaCha20Block,
        Self::DecodeN2K6,
        Self::DecodeN2K7,
        Self::DecodeN3K6,
        Self::DecodeN4K7,
        Self::DecodeN5K7,
        Self::AddModP1305,
        Self::SubModP1305,
        Self::AddModP25519,
        Self::SubModP25519,
        Self::AddModQ,
        Self::Add2e128,
        Self::MulModP1305,
        Self::RespRecord,
        Self::RespFold,
        Self::RespMac,
        Self::RespGate,
        Self::EqP1305,
        Self::And2,
        Self::Gate128,
        Self::PrintableAscii,
        Self::Cbd2Count,
        Self::Aes128Expand,
        Self::Aes256Expand,
        Self::Aes128Cipher,
        Self::Aes256Cipher,
        Self::Gf128Mul,
        Self::GateL768M1024,
        Self::GateL256M1024,
        Self::GateL512M1280,
        Self::GateL512M352,
        Self::GateL1536M1024,
        Self::GateL512M1024,
        Self::GateL1024M1280,
        Self::GateL1024M352,
        Self::GateL2304M1024,
        Self::GateL1536M1280,
        Self::GateL1536M352,
        Self::GateL3072M1024,
        Self::GateL1024M1024,
        Self::GateL2048M1280,
        Self::GateL2048M352,
        Self::DigitClass,
        Self::JsonStrClass,
        Self::DecStep,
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
            Self::ChaCha20Block => "chacha20_block",
            Self::DecodeN2K6 => "decode_rounded_n2_k6",
            Self::DecodeN2K7 => "decode_rounded_n2_k7",
            Self::DecodeN3K6 => "decode_rounded_n3_k6",
            Self::DecodeN4K7 => "decode_rounded_n4_k7",
            Self::DecodeN5K7 => "decode_rounded_n5_k7",
            Self::AddModP1305 => "add_mod_p1305",
            Self::SubModP1305 => "sub_mod_p1305",
            Self::AddModP25519 => "add_mod_p25519",
            Self::SubModP25519 => "sub_mod_p25519",
            Self::AddModQ => "add_mod_q",
            Self::Add2e128 => "add_2e128",
            Self::MulModP1305 => "mul_mod_p1305",
            Self::RespRecord => "resp_record",
            Self::RespFold => "resp_fold",
            Self::RespMac => "resp_mac",
            Self::RespGate => "resp_gate",
            Self::EqP1305 => "eq_p1305",
            Self::And2 => "and2",
            Self::Gate128 => "gate_128",
            Self::PrintableAscii => "printable_ascii",
            Self::Cbd2Count => "cbd2_count",
            Self::Aes128Expand => "aes128_expand",
            Self::Aes256Expand => "aes256_expand",
            Self::Aes128Cipher => "aes128_cipher",
            Self::Aes256Cipher => "aes256_cipher",
            Self::Gf128Mul => "gf128_mul",
            Self::GateL768M1024 => "gate_l768_m1024",
            Self::GateL256M1024 => "gate_l256_m1024",
            Self::GateL512M1280 => "gate_l512_m1280",
            Self::GateL512M352 => "gate_l512_m352",
            Self::GateL1536M1024 => "gate_l1536_m1024",
            Self::GateL512M1024 => "gate_l512_m1024",
            Self::GateL1024M1280 => "gate_l1024_m1280",
            Self::GateL1024M352 => "gate_l1024_m352",
            Self::GateL2304M1024 => "gate_l2304_m1024",
            Self::GateL1536M1280 => "gate_l1536_m1280",
            Self::GateL1536M352 => "gate_l1536_m352",
            Self::GateL3072M1024 => "gate_l3072_m1024",
            Self::GateL1024M1024 => "gate_l1024_m1024",
            Self::GateL2048M1280 => "gate_l2048_m1280",
            Self::GateL2048M352 => "gate_l2048_m352",
            Self::DigitClass => "digit_class",
            Self::JsonStrClass => "json_str_class",
            Self::DecStep => "dec_step",
        }
    }

    /// The emitted text, embedded at build time.
    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            Self::Sha256Compress => include_str!("../artifacts/sha256_compress.xorand"),
            Self::Sha512Compress => include_str!("../artifacts/sha512_compress.xorand"),
            Self::KeccakF1600 => include_str!("../artifacts/keccak_f1600.xorand"),
            Self::ChaCha20Block => include_str!("../artifacts/chacha20_block.xorand"),
            Self::DecodeN2K6 => include_str!("../artifacts/decode_rounded_n2_k6.xorand"),
            Self::DecodeN2K7 => include_str!("../artifacts/decode_rounded_n2_k7.xorand"),
            Self::DecodeN3K6 => include_str!("../artifacts/decode_rounded_n3_k6.xorand"),
            Self::DecodeN4K7 => include_str!("../artifacts/decode_rounded_n4_k7.xorand"),
            Self::DecodeN5K7 => include_str!("../artifacts/decode_rounded_n5_k7.xorand"),
            Self::AddModP1305 => include_str!("../artifacts/add_mod_p1305.xorand"),
            Self::SubModP1305 => include_str!("../artifacts/sub_mod_p1305.xorand"),
            Self::AddModP25519 => include_str!("../artifacts/add_mod_p25519.xorand"),
            Self::SubModP25519 => include_str!("../artifacts/sub_mod_p25519.xorand"),
            Self::AddModQ => include_str!("../artifacts/add_mod_q.xorand"),
            Self::Add2e128 => include_str!("../artifacts/add_2e128.xorand"),
            Self::MulModP1305 => include_str!("../artifacts/mul_mod_p1305.xorand"),
            Self::RespRecord => include_str!("../artifacts/resp_record.xorand"),
            Self::RespFold => include_str!("../artifacts/resp_fold.xorand"),
            Self::RespMac => include_str!("../artifacts/resp_mac.xorand"),
            Self::RespGate => include_str!("../artifacts/resp_gate.xorand"),
            Self::EqP1305 => include_str!("../artifacts/eq_p1305.xorand"),
            Self::And2 => include_str!("../artifacts/and2.xorand"),
            Self::Gate128 => include_str!("../artifacts/gate_128.xorand"),
            Self::PrintableAscii => include_str!("../artifacts/printable_ascii.xorand"),
            Self::Cbd2Count => include_str!("../artifacts/cbd2_count.xorand"),
            Self::Aes128Expand => include_str!("../artifacts/aes128_expand.xorand"),
            Self::Aes256Expand => include_str!("../artifacts/aes256_expand.xorand"),
            Self::Aes128Cipher => include_str!("../artifacts/aes128_cipher.xorand"),
            Self::Aes256Cipher => include_str!("../artifacts/aes256_cipher.xorand"),
            Self::Gf128Mul => include_str!("../artifacts/gf128_mul.xorand"),
            Self::GateL768M1024 => include_str!("../artifacts/gate_l768_m1024.xorand"),
            Self::GateL256M1024 => include_str!("../artifacts/gate_l256_m1024.xorand"),
            Self::GateL512M1280 => include_str!("../artifacts/gate_l512_m1280.xorand"),
            Self::GateL512M352 => include_str!("../artifacts/gate_l512_m352.xorand"),
            Self::GateL1536M1024 => include_str!("../artifacts/gate_l1536_m1024.xorand"),
            Self::GateL512M1024 => include_str!("../artifacts/gate_l512_m1024.xorand"),
            Self::GateL1024M1280 => include_str!("../artifacts/gate_l1024_m1280.xorand"),
            Self::GateL1024M352 => include_str!("../artifacts/gate_l1024_m352.xorand"),
            Self::GateL2304M1024 => include_str!("../artifacts/gate_l2304_m1024.xorand"),
            Self::GateL1536M1280 => include_str!("../artifacts/gate_l1536_m1280.xorand"),
            Self::GateL1536M352 => include_str!("../artifacts/gate_l1536_m352.xorand"),
            Self::GateL3072M1024 => include_str!("../artifacts/gate_l3072_m1024.xorand"),
            Self::GateL1024M1024 => include_str!("../artifacts/gate_l1024_m1024.xorand"),
            Self::GateL2048M1280 => include_str!("../artifacts/gate_l2048_m1280.xorand"),
            Self::GateL2048M352 => include_str!("../artifacts/gate_l2048_m352.xorand"),
            Self::DigitClass => include_str!("../artifacts/digit_class.xorand"),
            Self::JsonStrClass => include_str!("../artifacts/json_str_class.xorand"),
            Self::DecStep => include_str!("../artifacts/dec_step.xorand"),
        }
    }

    /// The parsed circuit (parsed once per process).
    #[must_use]
    pub fn circuit(self) -> &'static XorAnd {
        static CELLS: [OnceLock<XorAnd>; Artifact::ALL.len()] = [const { OnceLock::new() }; Artifact::ALL.len()];
        CELLS[self as usize].get_or_init(|| XorAnd::parse(self.text()).unwrap_or_else(|e| panic!("{}: {e}", self.name())))
    }
}

/// A program of calls to emitted circuits (`PqTlsn.Circuit.Prog`): call `k` applies an
/// [`Artifact`] to XOR forms of earlier wires and defines its outputs as the next wires. Parsing
/// checks that every call reads only earlier wires (`Prog.Wf`), so replaying the calls in order
/// is the evaluation `PqTlsn.Circuit.Prog.Prog.eval` that the Lean theorems are about.
#[derive(Clone, Debug)]
pub struct Prog {
    pub inputs: u32,
    pub calls: Vec<(Artifact, Vec<Lin>)>,
    pub outputs: Vec<Lin>,
}

impl Prog {
    /// Parse `prog inputs I calls K outputs O`, the call lines `NAME | form | form ..`, and the
    /// output forms.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        let header: Vec<&str> = lines.next().ok_or("empty")?.split_ascii_whitespace().collect();
        let (inputs, ncalls, nout) = match header.as_slice() {
            ["prog", "inputs", i, "calls", k, "outputs", o] => (
                i.parse::<u32>().map_err(|e| e.to_string())?,
                k.parse::<usize>().map_err(|e| e.to_string())?,
                o.parse::<usize>().map_err(|e| e.to_string())?,
            ),
            _ => return Err(format!("bad header {header:?}")),
        };
        let mut next = inputs;
        let mut calls = Vec::with_capacity(ncalls);
        for k in 0..ncalls {
            let line = lines.next().ok_or_else(|| format!("call {k} missing"))?;
            let mut parts = line.split(" | ");
            let name = parts.next().ok_or_else(|| format!("call {k}: empty"))?;
            let a = Artifact::ALL.into_iter().find(|a| a.name() == name).ok_or_else(|| format!("call {k}: unknown circuit {name:?}"))?;
            let ins = parts.map(|f| parse_lin(f, next, &format!("call {k}"))).collect::<Result<Vec<Lin>, String>>()?;
            let c = a.circuit();
            if ins.len() != c.inputs as usize {
                return Err(format!("call {k}: {} inputs for {name}, which takes {}", ins.len(), c.inputs));
            }
            next = next.checked_add(c.outputs.len() as u32).ok_or("too many wires")?;
            calls.push((a, ins));
        }
        let outputs = (0..nout)
            .map(|k| parse_lin(lines.next().ok_or_else(|| format!("output {k} missing"))?, next, "output"))
            .collect::<Result<Vec<Lin>, String>>()?;
        if lines.next().is_some() {
            return Err("trailing lines".into());
        }
        Ok(Self { inputs, calls, outputs })
    }

    /// Evaluate in the clear.
    #[must_use]
    pub fn eval(&self, x: &[bool]) -> Vec<bool> {
        assert_eq!(x.len(), self.inputs as usize);
        let mut w = x.to_vec();
        let val = |w: &[bool], l: &Lin| l.ws.iter().fold(l.c, |acc, i| acc ^ w[*i as usize]);
        for (a, ins) in &self.calls {
            let xin: Vec<bool> = ins.iter().map(|l| val(&w, l)).collect();
            let out = a.circuit().eval(&xin);
            w.extend(out);
        }
        self.outputs.iter().map(|l| val(&w, l)).collect()
    }

    /// Replay the calls in `b` on the input bits `x` and return the outputs.
    pub fn instantiate(&self, b: &mut Builder, x: &[Bit]) -> Vec<Bit> {
        assert_eq!(x.len(), self.inputs as usize);
        let mut r = Replay::new(x);
        for (a, ins) in &self.calls {
            let xin: Vec<Bit> = ins.iter().map(|l| r.output(b, l)).collect();
            let out = a.circuit().instantiate(b, &xin);
            for bit in out {
                r.push(b, Val::of_bit(bit));
            }
        }
        self.outputs.iter().map(|l| r.output(b, l)).collect()
    }
}

/// The emitted programs, their pinned files and the Lean theorem each one carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    /// The handshake stage for ML-KEM groups and SHA-256 suites, 2 parties with 6-bit rounded
    /// shares: inputs party `p`'s bit `j` of coefficient `i` at `(256 p + i) k + j`, then `H(ek)`
    /// and the transcript hash through `ServerHello` (32 bytes each); outputs
    /// `CHTS ‖ SHTS ‖ MS`. Theorem `PqTlsn.Circuit.Handshake.handshake_eval`.
    HandshakeN2K6,
    /// As [`Program::HandshakeN2K6`], 2 parties, 7-bit shares.
    HandshakeN2K7,
    /// 3 parties, 6-bit shares.
    HandshakeN3K6,
    /// 4 parties, 7-bit shares.
    HandshakeN4K7,
    /// 5 parties, 7-bit shares.
    HandshakeN5K7,
    /// RFC 8446 §7.1/§7.3 from the master secret (input bytes 0..32) and the transcript hash
    /// through the server `Finished` (bytes 32..64), SHA-256: `CATS_0 ‖ SATS_0 ‖ key(32) ‖
    /// iv(12)` (byte `i` bit `b` at `8 i + b`), then `Keccak-256("pqtlsn/sats" ‖ SATS_0)` ([`crate::quorum::sats_commitment`]).
    /// Theorem `PqTlsn.Circuit.AppStage.appStage_eval`.
    AppStageSha256,
    /// RFC 8446 §7.2 for SHA-256: input a traffic secret (32 bytes), output
    /// `HKDF-Expand-Label(secret, "traffic upd", "", 32)`. Theorem
    /// `PqTlsn.Circuit.KeyUpdate.keyUpdate_eval`.
    KeyUpdateSha256,
    /// The split-hybrid handshake for SHA-256: inputs `K` (32 bytes), `ss` (32 bytes) and the
    /// transcript hash through `ServerHello`; outputs `CHTS ‖ SHTS ‖ MS` with
    /// `HS = HKDF-Extract(Derive-Secret(Early, "derived", ""), K ‖ ss)`. Theorem
    /// `PqTlsn.Circuit.HandshakeSplit.handshake_split_eval`.
    HandshakeSplitSha256,
    /// Key schedule with opened inner states, stage H1 (2 parties, 6-bit shares): inputs as
    /// [`Program::HandshakeN2K6`] without the transcript hash; outputs `IV1(HS) ‖ IV2(HS)`, the
    /// SHA-256 chaining values after `kpad(HS) ^ 0x36` and `^ 0x5c` (word `i` bit `j` at
    /// `32 i + j`). Theorem `PqTlsn.Circuit.KeySchedule.h1_eval`.
    KsH1N2K6,
    /// Stage H1, 2 parties, 7-bit shares.
    KsH1N2K7,
    /// Stage H1, 3 parties, 6-bit shares.
    KsH1N3K6,
    /// Stage H1, 4 parties, 7-bit shares.
    KsH1N4K7,
    /// Stage H1, 5 parties, 7-bit shares.
    KsH1N5K7,
    /// Stage H2: inputs `IV2(HS)` (256 bits) and the inner digests of `HS` for `c hs traffic`,
    /// `s hs traffic` (transcript hash) and `derived` (32 bytes each); outputs
    /// `CHTS ‖ SHTS ‖ IV1(D) ‖ IV2(D)`. Theorem `PqTlsn.Circuit.KeySchedule.h2_eval`.
    KsH2Sha256,
    /// Stage Open: inputs `IV2(D)` and `inner(D, 0^32)`; outputs `IV1(MS) ‖ IV2(MS)`. Theorem
    /// `PqTlsn.Circuit.KeySchedule.ms_eval`.
    KsMsSha256,
    /// Stage A1: inputs `IV2(MS)` and the inner digests for `c ap traffic`, `s ap traffic`;
    /// outputs `CATS_0 ‖ SATS_0 ‖ IV1(CATS_0) ‖ IV2(CATS_0) ‖ Keccak-256("pqtlsn/sats" ‖ SATS_0)`.
    /// Theorem `PqTlsn.Circuit.KeySchedule.a1_eval`.
    KsA1Sha256,
    /// Stage A2: inputs `IV2(CATS_0)` and the inner digests for `key` (length 32) and `iv`
    /// (length 12); outputs `key ‖ iv`. Theorem `PqTlsn.Circuit.KeySchedule.a2_eval`.
    KsA2Sha256,
    /// The X25519MLKEM768 handshake stage, SHA-256, 2 parties with 6-bit rounded shares: inputs the
    /// shares (as [`Program::HandshakeN2K6`]), `H(ek)`, the transcript hash, then party `p`'s 255
    /// bits of its X25519 share `u_p < 2^255 - 19` at `uBase + 255 p + j`; outputs
    /// `CHTS ‖ SHTS ‖ MS` on `IKM = K ‖ le32(Σ u_p mod p)`. Theorem
    /// `PqTlsn.Circuit.Hybrid.hybrid_eval`.
    HybridN2K6,
    /// As [`Program::HybridN2K6`], 3 parties, 6-bit shares.
    HybridN3K6,
    /// 4 parties, 7-bit shares.
    HybridN4K7,
    /// 5 parties, 7-bit shares.
    HybridN5K7,
    /// The SHA-384 application stage's computed outputs: from the master secret and the transcript
    /// hash (48 bytes each), `CATS_0 ‖ SATS_0 (48 each) ‖ key(32) ‖ iv(12) ‖
    /// Keccak-256("pqtlsn/sats" ‖ SATS_0)`. Theorem `PqTlsn.Circuit.Stages384.app384_eval`.
    AppStageSha384,
    /// The ML-KEM handshake stage for SHA-384 suites, 2 parties with 6-bit shares: inputs as
    /// [`Program::HandshakeN2K6`] with a 48-byte transcript hash; outputs `CHTS ‖ SHTS ‖ MS`
    /// (48 bytes each). Theorem `PqTlsn.Circuit.Stages384.hs384_eval`.
    Sha384N2K6,
    /// As [`Program::Sha384N2K6`], 3 parties, 6-bit shares.
    Sha384N3K6,
    /// 4 parties, 7-bit shares.
    Sha384N4K7,
    /// 5 parties, 7-bit shares.
    Sha384N5K7,
    /// The resumption engine's joint step (Ticket to Hide, ePrint 2026/540, section 5.5): inputs
    /// `S` (32 bytes, the HMAC opad chaining value `Sb(k)` as big-endian bytes), `d1`, `d2` (32
    /// bytes each, inner digests); outputs `T1 ‖ T2`, the SHA-256 continuation from `S` over `di`.
    /// When `S = Sb(k)` and `di = SHA-256((k ⊕ ipad) ‖ mi)`, `Ti = HMAC(k, mi)`. Theorem
    /// `PqTlsn.Circuit.Resumption.outer_eval`.
    TthOuterSha256,
    /// The resumption engine's attested relation for `CHTS`, `SHTS`: inputs `S` (32 bytes, the ipad
    /// chaining value `Sa(k)`) and the transcript hash `h`; outputs the inner digests
    /// `SHA-256((k ⊕ ipad) ‖ HkdfLabel(32, "c hs traffic" | "s hs traffic", h) ‖ 1)`. Theorem
    /// `PqTlsn.Circuit.Resumption.inner_eval`.
    TthInnerHsSha256,
    /// As [`Program::TthInnerHsSha256`] for `CATS`, `SATS` (`"c ap traffic"`, `"s ap traffic"`).
    TthInnerApSha256,
    /// As [`Program::AppStageSha256`] with a 16-byte client write key (`TLS_AES_128_GCM_SHA256`):
    /// `CATS_0 ‖ SATS_0 ‖ key(16) ‖ iv(12) ‖ commitment`. Theorem
    /// `PqTlsn.Circuit.AppStage.appStage_eval` at `kl = 16`.
    AppStageSha256K16,
    /// From `SATS_0` (32 bytes): `Keccak-256("pqtlsn/sats" ‖ SATS_0)` (`0x01` padding, as
    /// `sol_keccak256` computes it; [`crate::quorum::sats_commitment`]), for the resumption engine,
    /// whose application stage is composed in [`crate::resumption`]. Theorem
    /// `PqTlsn.Circuit.AppStage.satsCommit_eval`.
    SatsCommitKeccak256,
    /// From a traffic secret (32 bytes): `HKDF-Expand-Label(s, "key", "", 32) ‖
    /// HKDF-Expand-Label(s, "iv", "", 12)` (RFC 8446 section 7.3), the resumption engine's client write
    /// key and IV from `CATS`. Theorem `PqTlsn.Circuit.Resumption.trafficKeys_eval`.
    TrafficKeysSha256,
    /// Stage H1 of the opened-inner-state key schedule for X25519MLKEM768, 2 parties, 6-bit shares:
    /// inputs the shares, `H(ek)`, then party `p`'s X25519 share at `shareBits + 256 + 255 p + j`;
    /// outputs `IV1(HS) ‖ IV2(HS)` with `HS` extracted from `K ‖ le32(Σ u_p mod p)`. Theorem
    /// `PqTlsn.Circuit.HybridH1.hybridH1_eval`.
    KsH1HybN2K6,
    /// As [`Program::KsH1HybN2K6`], 3 parties, 6-bit shares.
    KsH1HybN3K6,
    /// 4 parties, 7-bit shares.
    KsH1HybN4K7,
    /// 5 parties, 7-bit shares.
    KsH1HybN5K7,
    /// RFC 8446 §7.2 for SHA-384: input a 48-byte traffic secret, output
    /// `HKDF-Expand-Label(secret, "traffic upd", "", 48)`. Theorem
    /// `PqTlsn.Circuit.Stages384.keyUpdate384_eval`.
    KeyUpdateSha384,
    /// The release of a SHA-256 suite's server traffic secret: inputs `S = SATS_0`, the prover's
    /// pad `P` (32 bytes each), then fifteen 32-byte coefficient strings `C_1 .. C_15`; outputs
    /// sixteen 32-byte shares, share `j` (byte `m`) the polynomial
    /// `(S_m ⊕ P_m) + Σ_k C_{k,m} x^k` at `x = j + 1` in `GF(2^8)` ([`crate::shamir`]). A threshold
    /// `t` feeds zero for `C_t .. C_15`. Theorem `PqTlsn.Circuit.Release.release_eval`.
    ReleaseSharesH32,
    /// As [`Program::ReleaseSharesH32`] for SHA-384 suites (48-byte strings).
    ReleaseSharesH48,
    /// The release of a session with one seat: inputs `S = SATS_0` and the prover's pad `P` (32
    /// bytes each); output `S ⊕ P`, the masked secret the seat signs and posts. Theorem
    /// `PqTlsn.Circuit.Release.mask_eval`.
    ReleaseMaskedH32,
    /// As [`Program::ReleaseMaskedH32`] for SHA-384 suites (48-byte strings).
    ReleaseMaskedH48,
    /// The pad commitment: inputs the pad `P` (32 bytes) and the prover's salt (32 bytes); outputs
    /// `Keccak-256("pqtlsn/pad" ‖ P ‖ salt)` ([`crate::quorum::pad_commitment`]). Theorem
    /// `PqTlsn.Circuit.Release.padCommit_eval`.
    PadCommitH32,
    /// As [`Program::PadCommitH32`] with a 48-byte pad.
    PadCommitH48,
    /// The key-schedule stages gated on agreement (`ks_S_gated_sha256_nN`, `N` parties): stage
    /// `S` of [`Program::KsH2Sha256`] .. [`Program::KsA2Sha256`] with every party's copy of the
    /// digests as an input, and every output (opened or kept) ANDed with "every seat's copy equals
    /// the prover's"; the flag is the last output. Theorems
    /// `PqTlsn.Circuit.KeyScheduleGated.{h2G,msG,a1G,a2G}_refuses` (any disagreeing bit: every
    /// output 0, flag 1), `..._eval` and `schedule_rfc8446` (the five stages chained are RFC 8446).
    KsH2GatedN2,
    KsMsGatedN2,
    KsA1GatedN2,
    KsA2GatedN2,
    KsH2GatedN3,
    KsMsGatedN3,
    KsA1GatedN3,
    KsA2GatedN3,
    KsH2GatedN4,
    KsMsGatedN4,
    KsA1GatedN4,
    KsA2GatedN4,
    KsH2GatedN5,
    KsMsGatedN5,
    KsA1GatedN5,
    KsA2GatedN5,
    /// Twenty digit bytes `A` (input `8 j + b`) against twenty constant nibbles `B` (input
    /// `160 + 4 j + b`), most significant first: output `j < 20` is the digit class of `A_j`,
    /// output 20 is `value(A) > value(B)`, output 21 is `value(A) = value(B)` (on digits; the shorter
    /// operand is padded with leading zeros by the caller). Theorems
    /// `PqTlsn.Circuit.Fact.decCmp_eval`, `decCmp_numeric`. 340 AND.
    DecCmp20,
    /// Keccak-256 of a message of at most 134 bytes from its padded 136-byte block
    /// (`m ‖ 0x01 ‖ 0 … ‖ 0x80`, input `8 i + b` bit `b` of block byte `i`); output `8 i + b` is
    /// bit `b` of digest byte `i`. Theorem `PqTlsn.Circuit.Fact.fieldKeccak_eval`.
    FieldKeccak256,
    /// The request record's Poly1305 tag for `n` computing parties (`crate::reqtag`), released only
    /// when the ladder checks: inputs `r` (0, 130 bits), `s` (130, 128), `λ1` (258), `λ2` (388),
    /// then party `i`'s block at `518 + (650 + 130 n) i`: `A_i, B_i, C_i, Δ_i, K_i` and its MAC
    /// `M_(i,v)` towards each verifier `v` (130 bits each). Outputs `pass` and `pass ∧ tag_i`
    /// (128), `pass = (A = r B) ∧ ∀ v, Δ_v Z + K_v = Σ_i M_(i,v)` mod `2^130 - 5` with
    /// `Z = A + λ1 B + λ2 C` and `tag = (C + s) mod 2^128` over the parties' sums. Theorem
    /// `PqTlsn.Circuit.RequestTag.reqTag_eval`.
    ReqTagN2,
    /// As [`Program::ReqTagN2`], 3 parties.
    ReqTagN3,
    /// 4 parties.
    ReqTagN4,
    /// 5 parties.
    ReqTagN5,
}

impl Program {
    pub const ALL: [Self; 65] = [
        Self::HandshakeN2K6,
        Self::HandshakeN2K7,
        Self::HandshakeN3K6,
        Self::HandshakeN4K7,
        Self::HandshakeN5K7,
        Self::AppStageSha256,
        Self::KeyUpdateSha256,
        Self::HandshakeSplitSha256,
        Self::KsH1N2K6,
        Self::KsH1N2K7,
        Self::KsH1N3K6,
        Self::KsH1N4K7,
        Self::KsH1N5K7,
        Self::KsH2Sha256,
        Self::KsMsSha256,
        Self::KsA1Sha256,
        Self::KsA2Sha256,
        Self::HybridN2K6,
        Self::HybridN3K6,
        Self::HybridN4K7,
        Self::HybridN5K7,
        Self::AppStageSha384,
        Self::Sha384N2K6,
        Self::Sha384N3K6,
        Self::Sha384N4K7,
        Self::Sha384N5K7,
        Self::TthOuterSha256,
        Self::TthInnerHsSha256,
        Self::TthInnerApSha256,
        Self::AppStageSha256K16,
        Self::SatsCommitKeccak256,
        Self::TrafficKeysSha256,
        Self::KsH1HybN2K6,
        Self::KsH1HybN3K6,
        Self::KsH1HybN4K7,
        Self::KsH1HybN5K7,
        Self::KeyUpdateSha384,
        Self::ReleaseSharesH32,
        Self::ReleaseSharesH48,
        Self::ReleaseMaskedH32,
        Self::ReleaseMaskedH48,
        Self::PadCommitH32,
        Self::PadCommitH48,
        Self::KsH2GatedN2,
        Self::KsMsGatedN2,
        Self::KsA1GatedN2,
        Self::KsA2GatedN2,
        Self::KsH2GatedN3,
        Self::KsMsGatedN3,
        Self::KsA1GatedN3,
        Self::KsA2GatedN3,
        Self::KsH2GatedN4,
        Self::KsMsGatedN4,
        Self::KsA1GatedN4,
        Self::KsA2GatedN4,
        Self::KsH2GatedN5,
        Self::KsMsGatedN5,
        Self::KsA1GatedN5,
        Self::KsA2GatedN5,
        Self::DecCmp20,
        Self::FieldKeccak256,
        Self::ReqTagN2,
        Self::ReqTagN3,
        Self::ReqTagN4,
        Self::ReqTagN5,
    ];

    /// Stage H1 of the key schedule with opened inner states for `parties` shares rounded to
    /// `bits` bits, if one is emitted.
    #[must_use]
    pub fn ks_h1(parties: usize, bits: usize) -> Option<Self> {
        match (parties, bits) {
            (2, 6) => Some(Self::KsH1N2K6),
            (2, 7) => Some(Self::KsH1N2K7),
            (3, 6) => Some(Self::KsH1N3K6),
            (4, 7) => Some(Self::KsH1N4K7),
            (5, 7) => Some(Self::KsH1N5K7),
            _ => None,
        }
    }

    /// The gated key-schedule stages H2, Ms, A1, A2 for `parties` parties (two to five).
    #[must_use]
    pub fn ks_gated(parties: usize) -> Option<[Self; 4]> {
        match parties {
            2 => Some([Self::KsH2GatedN2, Self::KsMsGatedN2, Self::KsA1GatedN2, Self::KsA2GatedN2]),
            3 => Some([Self::KsH2GatedN3, Self::KsMsGatedN3, Self::KsA1GatedN3, Self::KsA2GatedN3]),
            4 => Some([Self::KsH2GatedN4, Self::KsMsGatedN4, Self::KsA1GatedN4, Self::KsA2GatedN4]),
            5 => Some([Self::KsH2GatedN5, Self::KsMsGatedN5, Self::KsA1GatedN5, Self::KsA2GatedN5]),
            _ => None,
        }
    }

    /// Stage H1 of the opened-inner-state key schedule for X25519MLKEM768.
    #[must_use]
    pub fn ks_h1_hybrid(parties: usize, bits: usize) -> Option<Self> {
        match (parties, bits) {
            (2, 6) => Some(Self::KsH1HybN2K6),
            (3, 6) => Some(Self::KsH1HybN3K6),
            (4, 7) => Some(Self::KsH1HybN4K7),
            (5, 7) => Some(Self::KsH1HybN5K7),
            _ => None,
        }
    }

    /// The ML-KEM handshake program for SHA-384 suites, `parties` shares rounded to `bits` bits.
    #[must_use]
    pub fn handshake384(parties: usize, bits: usize) -> Option<Self> {
        match (parties, bits) {
            (2, 6) => Some(Self::Sha384N2K6),
            (3, 6) => Some(Self::Sha384N3K6),
            (4, 7) => Some(Self::Sha384N4K7),
            (5, 7) => Some(Self::Sha384N5K7),
            _ => None,
        }
    }

    /// The X25519MLKEM768 handshake program for `parties` shares rounded to `bits` bits.
    #[must_use]
    pub fn hybrid(parties: usize, bits: usize) -> Option<Self> {
        match (parties, bits) {
            (2, 6) => Some(Self::HybridN2K6),
            (3, 6) => Some(Self::HybridN3K6),
            (4, 7) => Some(Self::HybridN4K7),
            (5, 7) => Some(Self::HybridN5K7),
            _ => None,
        }
    }

    /// The handshake program for `parties` shares rounded to `bits` bits, if one is emitted.
    #[must_use]
    pub fn handshake(parties: usize, bits: usize) -> Option<Self> {
        match (parties, bits) {
            (2, 6) => Some(Self::HandshakeN2K6),
            (2, 7) => Some(Self::HandshakeN2K7),
            (3, 6) => Some(Self::HandshakeN3K6),
            (4, 7) => Some(Self::HandshakeN4K7),
            (5, 7) => Some(Self::HandshakeN5K7),
            _ => None,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::HandshakeN2K6 => "handshake_mlkem_sha256_n2_k6",
            Self::HandshakeN2K7 => "handshake_mlkem_sha256_n2_k7",
            Self::HandshakeN3K6 => "handshake_mlkem_sha256_n3_k6",
            Self::HandshakeN4K7 => "handshake_mlkem_sha256_n4_k7",
            Self::HandshakeN5K7 => "handshake_mlkem_sha256_n5_k7",
            Self::AppStageSha256 => "app_stage_sha256",
            Self::KeyUpdateSha256 => "key_update_sha256",
            Self::KeyUpdateSha384 => "key_update_sha384",
            Self::KsH1HybN2K6 => "ks_h1_x25519mlkem_sha256_n2_k6",
            Self::KsH1HybN3K6 => "ks_h1_x25519mlkem_sha256_n3_k6",
            Self::KsH1HybN4K7 => "ks_h1_x25519mlkem_sha256_n4_k7",
            Self::KsH1HybN5K7 => "ks_h1_x25519mlkem_sha256_n5_k7",
            Self::AppStageSha256K16 => "app_stage_sha256_k16",
            Self::SatsCommitKeccak256 => "sats_commit_keccak256",
            Self::AppStageSha384 => "app_stage_sha384",
            Self::Sha384N2K6 => "handshake_mlkem_sha384_n2_k6",
            Self::Sha384N3K6 => "handshake_mlkem_sha384_n3_k6",
            Self::Sha384N4K7 => "handshake_mlkem_sha384_n4_k7",
            Self::Sha384N5K7 => "handshake_mlkem_sha384_n5_k7",
            Self::HybridN2K6 => "handshake_x25519mlkem_sha256_n2_k6",
            Self::HybridN3K6 => "handshake_x25519mlkem_sha256_n3_k6",
            Self::HybridN4K7 => "handshake_x25519mlkem_sha256_n4_k7",
            Self::HybridN5K7 => "handshake_x25519mlkem_sha256_n5_k7",
            Self::HandshakeSplitSha256 => "handshake_split_sha256",
            Self::KsH1N2K6 => "ks_h1_mlkem_sha256_n2_k6",
            Self::KsH1N2K7 => "ks_h1_mlkem_sha256_n2_k7",
            Self::KsH1N3K6 => "ks_h1_mlkem_sha256_n3_k6",
            Self::KsH1N4K7 => "ks_h1_mlkem_sha256_n4_k7",
            Self::KsH1N5K7 => "ks_h1_mlkem_sha256_n5_k7",
            Self::KsH2Sha256 => "ks_h2_sha256",
            Self::KsMsSha256 => "ks_ms_sha256",
            Self::KsA1Sha256 => "ks_a1_sha256",
            Self::KsA2Sha256 => "ks_a2_sha256",
            Self::TthOuterSha256 => "tth_outer_sha256",
            Self::TthInnerHsSha256 => "tth_inner_hs_sha256",
            Self::TthInnerApSha256 => "tth_inner_ap_sha256",
            Self::TrafficKeysSha256 => "traffic_keys_sha256",
            Self::ReleaseSharesH32 => "release_shares_h32",
            Self::ReleaseSharesH48 => "release_shares_h48",
            Self::ReleaseMaskedH32 => "release_masked_h32",
            Self::ReleaseMaskedH48 => "release_masked_h48",
            Self::PadCommitH32 => "pad_commit_h32",
            Self::PadCommitH48 => "pad_commit_h48",
            Self::KsH2GatedN2 => "ks_h2_gated_sha256_n2",
            Self::KsMsGatedN2 => "ks_ms_gated_sha256_n2",
            Self::KsA1GatedN2 => "ks_a1_gated_sha256_n2",
            Self::KsA2GatedN2 => "ks_a2_gated_sha256_n2",
            Self::KsH2GatedN3 => "ks_h2_gated_sha256_n3",
            Self::KsMsGatedN3 => "ks_ms_gated_sha256_n3",
            Self::KsA1GatedN3 => "ks_a1_gated_sha256_n3",
            Self::KsA2GatedN3 => "ks_a2_gated_sha256_n3",
            Self::KsH2GatedN4 => "ks_h2_gated_sha256_n4",
            Self::KsMsGatedN4 => "ks_ms_gated_sha256_n4",
            Self::KsA1GatedN4 => "ks_a1_gated_sha256_n4",
            Self::KsA2GatedN4 => "ks_a2_gated_sha256_n4",
            Self::KsH2GatedN5 => "ks_h2_gated_sha256_n5",
            Self::KsMsGatedN5 => "ks_ms_gated_sha256_n5",
            Self::KsA1GatedN5 => "ks_a1_gated_sha256_n5",
            Self::KsA2GatedN5 => "ks_a2_gated_sha256_n5",
            Self::DecCmp20 => "dec_cmp20",
            Self::FieldKeccak256 => "field_keccak256",
            Self::ReqTagN2 => "req_tag_n2",
            Self::ReqTagN3 => "req_tag_n3",
            Self::ReqTagN4 => "req_tag_n4",
            Self::ReqTagN5 => "req_tag_n5",
        }
    }

    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            Self::HandshakeN2K6 => include_str!("../artifacts/handshake_mlkem_sha256_n2_k6.prog"),
            Self::HandshakeN2K7 => include_str!("../artifacts/handshake_mlkem_sha256_n2_k7.prog"),
            Self::HandshakeN3K6 => include_str!("../artifacts/handshake_mlkem_sha256_n3_k6.prog"),
            Self::HandshakeN4K7 => include_str!("../artifacts/handshake_mlkem_sha256_n4_k7.prog"),
            Self::HandshakeN5K7 => include_str!("../artifacts/handshake_mlkem_sha256_n5_k7.prog"),
            Self::AppStageSha256 => include_str!("../artifacts/app_stage_sha256.prog"),
            Self::KeyUpdateSha256 => include_str!("../artifacts/key_update_sha256.prog"),
            Self::KeyUpdateSha384 => include_str!("../artifacts/key_update_sha384.prog"),
            Self::KsH1HybN2K6 => include_str!("../artifacts/ks_h1_x25519mlkem_sha256_n2_k6.prog"),
            Self::KsH1HybN3K6 => include_str!("../artifacts/ks_h1_x25519mlkem_sha256_n3_k6.prog"),
            Self::KsH1HybN4K7 => include_str!("../artifacts/ks_h1_x25519mlkem_sha256_n4_k7.prog"),
            Self::KsH1HybN5K7 => include_str!("../artifacts/ks_h1_x25519mlkem_sha256_n5_k7.prog"),
            Self::AppStageSha256K16 => include_str!("../artifacts/app_stage_sha256_k16.prog"),
            Self::SatsCommitKeccak256 => include_str!("../artifacts/sats_commit_keccak256.prog"),
            Self::AppStageSha384 => include_str!("../artifacts/app_stage_sha384.prog"),
            Self::Sha384N2K6 => include_str!("../artifacts/handshake_mlkem_sha384_n2_k6.prog"),
            Self::Sha384N3K6 => include_str!("../artifacts/handshake_mlkem_sha384_n3_k6.prog"),
            Self::Sha384N4K7 => include_str!("../artifacts/handshake_mlkem_sha384_n4_k7.prog"),
            Self::Sha384N5K7 => include_str!("../artifacts/handshake_mlkem_sha384_n5_k7.prog"),
            Self::HybridN2K6 => include_str!("../artifacts/handshake_x25519mlkem_sha256_n2_k6.prog"),
            Self::HybridN3K6 => include_str!("../artifacts/handshake_x25519mlkem_sha256_n3_k6.prog"),
            Self::HybridN4K7 => include_str!("../artifacts/handshake_x25519mlkem_sha256_n4_k7.prog"),
            Self::HybridN5K7 => include_str!("../artifacts/handshake_x25519mlkem_sha256_n5_k7.prog"),
            Self::HandshakeSplitSha256 => include_str!("../artifacts/handshake_split_sha256.prog"),
            Self::KsH1N2K6 => include_str!("../artifacts/ks_h1_mlkem_sha256_n2_k6.prog"),
            Self::KsH1N2K7 => include_str!("../artifacts/ks_h1_mlkem_sha256_n2_k7.prog"),
            Self::KsH1N3K6 => include_str!("../artifacts/ks_h1_mlkem_sha256_n3_k6.prog"),
            Self::KsH1N4K7 => include_str!("../artifacts/ks_h1_mlkem_sha256_n4_k7.prog"),
            Self::KsH1N5K7 => include_str!("../artifacts/ks_h1_mlkem_sha256_n5_k7.prog"),
            Self::KsH2Sha256 => include_str!("../artifacts/ks_h2_sha256.prog"),
            Self::KsMsSha256 => include_str!("../artifacts/ks_ms_sha256.prog"),
            Self::KsA1Sha256 => include_str!("../artifacts/ks_a1_sha256.prog"),
            Self::KsA2Sha256 => include_str!("../artifacts/ks_a2_sha256.prog"),
            Self::TthOuterSha256 => include_str!("../artifacts/tth_outer_sha256.prog"),
            Self::TthInnerHsSha256 => include_str!("../artifacts/tth_inner_hs_sha256.prog"),
            Self::TthInnerApSha256 => include_str!("../artifacts/tth_inner_ap_sha256.prog"),
            Self::TrafficKeysSha256 => include_str!("../artifacts/traffic_keys_sha256.prog"),
            Self::ReleaseSharesH32 => include_str!("../artifacts/release_shares_h32.prog"),
            Self::ReleaseSharesH48 => include_str!("../artifacts/release_shares_h48.prog"),
            Self::ReleaseMaskedH32 => include_str!("../artifacts/release_masked_h32.prog"),
            Self::ReleaseMaskedH48 => include_str!("../artifacts/release_masked_h48.prog"),
            Self::PadCommitH32 => include_str!("../artifacts/pad_commit_h32.prog"),
            Self::PadCommitH48 => include_str!("../artifacts/pad_commit_h48.prog"),
            Self::KsH2GatedN2 => include_str!("../artifacts/ks_h2_gated_sha256_n2.prog"),
            Self::KsMsGatedN2 => include_str!("../artifacts/ks_ms_gated_sha256_n2.prog"),
            Self::KsA1GatedN2 => include_str!("../artifacts/ks_a1_gated_sha256_n2.prog"),
            Self::KsA2GatedN2 => include_str!("../artifacts/ks_a2_gated_sha256_n2.prog"),
            Self::KsH2GatedN3 => include_str!("../artifacts/ks_h2_gated_sha256_n3.prog"),
            Self::KsMsGatedN3 => include_str!("../artifacts/ks_ms_gated_sha256_n3.prog"),
            Self::KsA1GatedN3 => include_str!("../artifacts/ks_a1_gated_sha256_n3.prog"),
            Self::KsA2GatedN3 => include_str!("../artifacts/ks_a2_gated_sha256_n3.prog"),
            Self::KsH2GatedN4 => include_str!("../artifacts/ks_h2_gated_sha256_n4.prog"),
            Self::KsMsGatedN4 => include_str!("../artifacts/ks_ms_gated_sha256_n4.prog"),
            Self::KsA1GatedN4 => include_str!("../artifacts/ks_a1_gated_sha256_n4.prog"),
            Self::KsA2GatedN4 => include_str!("../artifacts/ks_a2_gated_sha256_n4.prog"),
            Self::KsH2GatedN5 => include_str!("../artifacts/ks_h2_gated_sha256_n5.prog"),
            Self::KsMsGatedN5 => include_str!("../artifacts/ks_ms_gated_sha256_n5.prog"),
            Self::KsA1GatedN5 => include_str!("../artifacts/ks_a1_gated_sha256_n5.prog"),
            Self::KsA2GatedN5 => include_str!("../artifacts/ks_a2_gated_sha256_n5.prog"),
            Self::DecCmp20 => include_str!("../artifacts/dec_cmp20.prog"),
            Self::FieldKeccak256 => include_str!("../artifacts/field_keccak256.prog"),
            Self::ReqTagN2 => include_str!("../artifacts/req_tag_n2.prog"),
            Self::ReqTagN3 => include_str!("../artifacts/req_tag_n3.prog"),
            Self::ReqTagN4 => include_str!("../artifacts/req_tag_n4.prog"),
            Self::ReqTagN5 => include_str!("../artifacts/req_tag_n5.prog"),
        }
    }

    /// The parsed program (parsed once per process).
    #[must_use]
    pub fn prog(self) -> &'static Prog {
        static CELLS: [OnceLock<Prog>; Program::ALL.len()] = [const { OnceLock::new() }; Program::ALL.len()];
        CELLS[self as usize].get_or_init(|| Prog::parse(self.text()).unwrap_or_else(|e| panic!("{}: {e}", self.name())))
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
        let files = Artifact::ALL
            .iter()
            .map(|a| (format!("{}.xorand", a.name()), a.text()))
            .chain(Program::ALL.iter().map(|p| (format!("{}.prog", p.name()), p.text())));
        for (file, text) in files {
            let pin =
                PINS.lines().find_map(|l| l.strip_suffix(&file).map(|h| h.trim().to_string())).unwrap_or_else(|| panic!("{file} is not pinned"));
            assert_eq!(hex(&sha256(text.as_bytes())), pin, "{file}");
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
        // AND rows of the artifact, and what the builder keeps with every input secret.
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
        let lanes =
            |b: &[bool]| -> Vec<u64> { b.chunks(64).map(|l| l.iter().enumerate().fold(0u64, |a, (j, x)| a | (u64::from(*x) << j))).collect() };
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
        let words =
            |b: &[bool]| -> Vec<u64> { b.chunks(64).map(|l| l.iter().enumerate().fold(0u64, |a, (j, x)| a | (u64::from(*x) << j))).collect() };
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
        // AND rows of the artifact, and what the builder keeps with every input secret.
        assert_eq!((c.and_rows(), built.ands), (58_040, 57_947));
        let mut bad = c.clone();
        bad.rows[9000].c.c ^= true;
        let mut want = IV512;
        compress512(&mut want, &abc);
        assert_ne!(words(&bad.eval(&input(&IV512, &abc))), want.to_vec());
    }

    /// RFC 8439 §2.3.2 and random `(key, counter, nonce)`, word for word against
    /// `pqtlsn_crypto::chacha20::block`, by evaluation and through the builder with the counter
    /// public; then a flipped row is caught.
    #[test]
    fn chacha20_artifact_matches_native() {
        use crate::circuit::{bits_to_bytes, bytes_to_bits, Circuit};
        use pqtlsn_crypto::chacha20::block;
        use pqtlsn_crypto::rng::Prg;
        let c = Artifact::ChaCha20Block.circuit();
        let input = |key: &[u8; 32], ctr: u32, nonce: &[u8; 12]| -> Vec<bool> {
            let mut x = bytes_to_bits(key);
            x.extend(bytes_to_bits(&ctr.to_le_bytes()));
            x.extend(bytes_to_bits(nonce));
            x
        };
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let out = bits_to_bytes(&c.eval(&input(&key, 1, &nonce)));
        assert_eq!(out, block(&key, 1, &nonce).to_vec());
        assert_eq!(out[..4], [0x10, 0xf1, 0xe7, 0xe4]);
        let mut prg = Prg::new(&[0xcc; 32], 0);
        for _ in 0..16 {
            let key: [u8; 32] = prg.seed();
            let nonce: [u8; 12] = prg.bytes(12).try_into().unwrap();
            let ctr = prg.next_u64() as u32;
            assert_eq!(bits_to_bytes(&c.eval(&input(&key, ctr, &nonce))), block(&key, ctr, &nonce).to_vec());
            let mut b = Builder::new();
            let mut ins = b.inputs(0, 256);
            ins.extend((0..32).map(|j| Bit::Const((ctr >> j) & 1 == 1)));
            ins.extend(b.inputs(0, 96));
            let outs = c.instantiate(&mut b, &ins);
            let built = b.finish();
            let mut secret = bytes_to_bits(&key);
            secret.extend(bytes_to_bits(&nonce));
            let w = built.eval(&secret);
            let got: Vec<bool> = outs.iter().map(|o| Circuit::read(&w, *o)).collect();
            assert_eq!(bits_to_bytes(&got), block(&key, ctr, &nonce).to_vec());
        }
        let mut bad = c.clone();
        bad.rows[3000].c.c ^= true;
        assert_ne!(bits_to_bytes(&bad.eval(&input(&key, 1, &nonce))), block(&key, 1, &nonce).to_vec());
    }

    /// Every handshake program against the native RFC 8446 schedule on the message the rounded
    /// shares decode to (`K = SHA3-512(m ‖ H(ek))[..32]`), by evaluation; the 2-party one also
    /// through the builder with `H(ek)` and the transcript hash public.
    #[test]
    fn handshake_programs_match_the_key_schedule() {
        use crate::circuit::{bits_to_bytes, bytes_to_bits, const_bytes, Circuit};
        use pqtlsn_crypto::kdf::{hkdf_expand_label, hkdf_extract, HashAlg};
        use pqtlsn_crypto::rng::Prg;
        use pqtlsn_crypto::tls13::early_derived;
        let alg = HashAlg::Sha256;
        let mut prg = Prg::new(&[0x4b; 32], 0);
        for (n, k) in [(2usize, 6usize), (2, 7), (3, 6), (4, 7), (5, 7)] {
            let p = Program::handshake(n, k).unwrap().prog();
            assert_eq!(p.calls.len(), 273);
            let rs: Vec<Vec<u64>> = (0..n).map(|_| (0..256).map(|_| prg.below(1 << k)).collect()).collect();
            let (ekh, hh) = (prg.seed(), prg.seed());
            let mut m = [0u8; 32];
            for i in 0..256 {
                let s = rs.iter().map(|r| r[i]).sum::<u64>() % (1 << k);
                if ((s >> (k - 1)) ^ (s >> (k - 2))) & 1 == 1 {
                    m[i / 8] |= 1 << (i % 8);
                }
            }
            let mut g_in = m.to_vec();
            g_in.extend_from_slice(&ekh);
            let ss = &pqtlsn_crypto::keccak::sha3_512(&g_in)[..32];
            let hs = hkdf_extract(alg, &early_derived(alg), ss);
            let mut want = hkdf_expand_label(alg, &hs, "c hs traffic", &hh, 32);
            want.extend(hkdf_expand_label(alg, &hs, "s hs traffic", &hh, 32));
            let derived = hkdf_expand_label(alg, &hs, "derived", &alg.hash(b""), 32);
            want.extend(hkdf_extract(alg, &derived, &[0u8; 32]));
            let mut x: Vec<bool> = rs.iter().flat_map(|r| r.iter().flat_map(move |v| (0..k).map(move |j| (v >> j) & 1 == 1))).collect();
            let shares = x.clone();
            x.extend(bytes_to_bits(&ekh));
            x.extend(bytes_to_bits(&hh));
            assert_eq!(bits_to_bytes(&p.eval(&x)), want, "n {n} k {k}");
            if n == 2 {
                let mut b = Builder::new();
                let mut ins = b.inputs(0, shares.len());
                ins.extend(const_bytes(&ekh));
                ins.extend(const_bytes(&hh));
                let outs = p.instantiate(&mut b, &ins);
                let built = b.finish();
                let w = built.eval(&shares);
                let got: Vec<bool> = outs.iter().map(|o| Circuit::read(&w, *o)).collect();
                assert_eq!(bits_to_bytes(&got), want);
                eprintln!("handshake program n {n} k {k}: {} AND", built.ands);
            }
        }
    }

    /// The Lean-emitted multiplier modulo `2^130 - 5` against `Fe1305`, on random operands and on
    /// unreduced ones (`p .. 2^130 - 1`), which the theorem covers.
    #[test]
    fn mul_mod_p1305_matches_the_field() {
        use crate::circuit::bytes_to_bits;
        use pqtlsn_crypto::field::Fe1305;
        use pqtlsn_crypto::rng::Prg;
        let raw = |v: u128, top: u8| -> Vec<bool> {
            let mut b = v.to_le_bytes().to_vec();
            b.push(top);
            bytes_to_bits(&b)[..130].to_vec()
        };
        let fe = |v: u128, top: u8| {
            let mut b = v.to_le_bytes().to_vec();
            b.push(top);
            Fe1305::from_bytes_le(&b)
        };
        let mut prg = Prg::new(&[0x3b; 32], 0);
        let mut cases: Vec<(u128, u8, u128, u8)> = (0..24)
            .map(|_| {
                let x = prg.bytes(17);
                let y = prg.bytes(17);
                (u128::from_le_bytes(x[..16].try_into().unwrap()), x[16] & 3, u128::from_le_bytes(y[..16].try_into().unwrap()), y[16] & 3)
            })
            .collect();
        // 2^130 - 1 (unreduced), p - 1, p (unreduced, = 0), 0, 1.
        cases.extend([(u128::MAX, 3, u128::MAX, 3), (u128::MAX - 5, 3, u128::MAX - 4, 3), (0, 0, u128::MAX, 3), (1, 0, u128::MAX - 6, 3)]);
        for (x, xt, y, yt) in cases {
            let mut i = raw(x, xt);
            i.extend(raw(y, yt));
            let mut got = Artifact::MulModP1305.circuit().eval(&i);
            got.resize(136, false);
            let want = fe(x, xt).mul(&fe(y, yt)).to_bytes_le();
            assert_eq!(crate::circuit::bits_to_bytes(&got), want[..17], "{x:x}/{xt} * {y:x}/{yt}");
        }
    }

    /// The arithmetic artifacts against `u128`/field arithmetic on random operands and the edges
    /// of their hypotheses (`0`, `p - 1`, `p` for the subtrahend), bit for bit.
    #[test]
    fn arithmetic_artifacts_match_the_fields() {
        use crate::circuit::bytes_to_bits;
        use pqtlsn_crypto::field::{Fe1305, Fe25519};
        use pqtlsn_crypto::rng::Prg;
        fn bits_of(limbs: &[u64], w: usize) -> Vec<bool> {
            (0..w).map(|i| i / 64 < limbs.len() && (limbs[i / 64] >> (i % 64)) & 1 == 1).collect()
        }
        let mut prg = Prg::new(&[0x3a; 32], 0);
        // GF(2^255 - 19) and GF(2^130 - 5) through the field types.
        for _ in 0..40 {
            let (x, y) = (Fe25519::random(&mut prg), Fe25519::random(&mut prg));
            let mut i = bytes_to_bits(&x.to_bytes_le())[..255].to_vec();
            i.extend_from_slice(&bytes_to_bits(&y.to_bytes_le())[..255]);
            let mut s = Artifact::AddModP25519.circuit().eval(&i);
            s.push(false);
            assert_eq!(crate::circuit::bits_to_bytes(&s), x.add(&y).to_bytes_le());
            let mut d = Artifact::SubModP25519.circuit().eval(&i);
            d.push(false);
            assert_eq!(crate::circuit::bits_to_bytes(&d), x.sub(&y).to_bytes_le());
            let (x, y) = (Fe1305::random(&mut prg), Fe1305::random(&mut prg));
            let mut i = bytes_to_bits(&x.to_bytes_le())[..130].to_vec();
            i.extend_from_slice(&bytes_to_bits(&y.to_bytes_le())[..130]);
            let mut s = Artifact::AddModP1305.circuit().eval(&i);
            s.resize(136, false);
            assert_eq!(crate::circuit::bits_to_bytes(&s), x.add(&y).to_bytes_le()[..17]);
            let mut d = Artifact::SubModP1305.circuit().eval(&i);
            d.resize(136, false);
            assert_eq!(crate::circuit::bits_to_bytes(&d), x.sub(&y).to_bytes_le()[..17]);
        }
        // The edges: p - 1 + p - 1, 0 - (p - 1), x - p (the subtrahend may equal p).
        for (w, p, add, sub) in [
            (130usize, Fe1305::modulus(), Artifact::AddModP1305, Artifact::SubModP1305),
            (255, Fe25519::modulus(), Artifact::AddModP25519, Artifact::SubModP25519),
        ] {
            let pm1: Vec<u64> = {
                let mut v = p.to_vec();
                v[0] -= 1;
                v
            };
            let mut i = bits_of(&pm1, w);
            i.extend(bits_of(&pm1, w));
            let mut want = p.to_vec();
            want[0] -= 2;
            assert_eq!(add.circuit().eval(&i), bits_of(&want, w), "{w}: (p-1)+(p-1)");
            let mut i = bits_of(&[0], w);
            i.extend(bits_of(&pm1, w));
            assert_eq!(sub.circuit().eval(&i), bits_of(&[1], w), "{w}: 0-(p-1)");
            let mut i = bits_of(&[7], w);
            i.extend(bits_of(&p, w));
            assert_eq!(sub.circuit().eval(&i), bits_of(&[7], w), "{w}: 7-p");
        }
        // q = 3329 exhaustively on a grid, and 2^128.
        for x in (0..3329u64).step_by(37).chain([3328]) {
            for y in (0..3329u64).step_by(41).chain([3328]) {
                let mut i = bits_of(&[x], 12);
                i.extend(bits_of(&[y], 12));
                assert_eq!(Artifact::AddModQ.circuit().eval(&i), bits_of(&[(x + y) % 3329], 12));
            }
        }
        for _ in 0..40 {
            let (x, y) = (prg.next_u128(), prg.next_u128());
            let mut i = bits_of(&[x as u64, (x >> 64) as u64], 128);
            i.extend(bits_of(&[y as u64, (y >> 64) as u64], 128));
            let s = x.wrapping_add(y);
            assert_eq!(Artifact::Add2e128.circuit().eval(&i), bits_of(&[s as u64, (s >> 64) as u64], 128));
        }
        // The byte class and the CBD_2 count on every input.
        for v in 0..=255u8 {
            let i: Vec<bool> = (0..8).map(|j| (v >> j) & 1 == 1).collect();
            assert_eq!(Artifact::PrintableAscii.circuit().eval(&i), vec![(0x20..=0x7e).contains(&v)], "{v:#04x}");
        }
        for v in 0..16u8 {
            let i: Vec<bool> = (0..4).map(|j| (v >> j) & 1 == 1).collect();
            let c = (v & 1) + ((v >> 1) & 1) + (1 - ((v >> 2) & 1)) + (1 - ((v >> 3) & 1));
            assert_eq!(Artifact::Cbd2Count.circuit().eval(&i), (0..3).map(|j| (c >> j) & 1 == 1).collect::<Vec<_>>());
        }
    }

    /// The application-stage program against `pqtlsn_crypto::kdf` and
    /// [`crate::quorum::sats_commitment`] on random master secrets and transcript hashes.
    #[test]
    fn app_stage_program_matches_the_key_schedule_and_commitment() {
        use crate::circuit::{bits_to_bytes, bytes_to_bits};
        use pqtlsn_crypto::kdf::{derive_secret, hkdf_expand_label, HashAlg};
        use pqtlsn_crypto::rng::Prg;
        let alg = HashAlg::Sha256;
        let p = Program::AppStageSha256.prog();
        assert_eq!(p.calls.len(), 13);
        let mut prg = Prg::new(&[0x6a; 32], 0);
        for _ in 0..3 {
            let (ms, hh) = (prg.seed(), prg.seed());
            let cats = derive_secret(alg, &ms, "c ap traffic", &hh);
            let sats = derive_secret(alg, &ms, "s ap traffic", &hh);
            let mut want = cats.clone();
            want.extend_from_slice(&sats);
            want.extend(hkdf_expand_label(alg, &cats, "key", b"", 32));
            want.extend(hkdf_expand_label(alg, &cats, "iv", b"", 12));
            want.extend_from_slice(&crate::quorum::sats_commitment(&sats));
            let mut x = bytes_to_bits(&ms);
            x.extend(bytes_to_bits(&hh));
            assert_eq!(bits_to_bytes(&p.eval(&x)), want);
            // Through the builder, the transcript hash public.
            let mut b = Builder::new();
            let mut ins = b.inputs(0, 256);
            ins.extend(crate::circuit::const_bytes(&hh));
            let outs = p.instantiate(&mut b, &ins);
            let built = b.finish();
            let w = built.eval(&bytes_to_bits(&ms));
            let got: Vec<bool> = outs.iter().map(|o| crate::circuit::Circuit::read(&w, *o)).collect();
            assert_eq!(bits_to_bytes(&got), want);
        }
        // The 16-byte-key variant (TLS_AES_128_GCM_SHA256).
        let p16 = Program::AppStageSha256K16.prog();
        for _ in 0..2 {
            let (ms, hh) = (prg.seed(), prg.seed());
            let cats = derive_secret(alg, &ms, "c ap traffic", &hh);
            let sats = derive_secret(alg, &ms, "s ap traffic", &hh);
            let mut want = cats.clone();
            want.extend_from_slice(&sats);
            want.extend(hkdf_expand_label(alg, &cats, "key", b"", 16));
            want.extend(hkdf_expand_label(alg, &cats, "iv", b"", 12));
            want.extend_from_slice(&crate::quorum::sats_commitment(&sats));
            let mut x = bytes_to_bits(&ms);
            x.extend(bytes_to_bits(&hh));
            assert_eq!(bits_to_bytes(&p16.eval(&x)), want);
        }
        // The commitment alone (the resumption engine's), and the negative control: it is not the
        // SHA3 of the same bytes.
        let pc = Program::SatsCommitKeccak256.prog();
        for _ in 0..3 {
            let sats = prg.seed();
            let got = bits_to_bytes(&pc.eval(&bytes_to_bits(&sats)));
            assert_eq!(got, crate::quorum::sats_commitment(&sats));
            assert_eq!(got, pqtlsn_crypto::keccak::keccak256_parts(&[b"pqtlsn/sats", &sats]));
            assert_ne!(got[..], pqtlsn_crypto::keccak::sha3_512_parts(&[b"pqtlsn/sats", &sats])[..32]);
            assert_ne!(got, pqtlsn_crypto::keccak::sha3_256_parts(&[b"pqtlsn/sats", &sats]));
        }
        // A program reading a wire it has not defined is refused.
        let bad = Program::AppStageSha256.text().replacen("| 0 24 |", "| 0 600 |", 1);
        assert_ne!(bad, Program::AppStageSha256.text());
        assert!(Prog::parse(&bad).is_err());
    }

    /// The release programs against [`crate::shamir::share_with_coeffs`] (zero coefficients above
    /// the threshold), the one-seat release against `SATS_0 xor pad`, and the pad commitment
    /// against Keccak-256, with a negative control each.
    #[test]
    fn release_programs_match_shamir_and_keccak() {
        use crate::circuit::bytes_to_bits;
        use pqtlsn_crypto::rng::Prg;
        let bits_to_bytes =
            |b: &[bool]| -> Vec<u8> { b.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, x)| a | (u8::from(*x) << i))).collect() };
        let mut prg = Prg::new(&[0x52; 32], 0);
        for (prog, pc, hl) in [(Program::ReleaseSharesH32, Program::PadCommitH32, 32), (Program::ReleaseSharesH48, Program::PadCommitH48, 48)] {
            for t in [1usize, 2, 3, 16] {
                let (s, p) = (prg.bytes(hl), prg.bytes(hl));
                let coeffs: Vec<Vec<u8>> = (1..t).map(|_| prg.bytes(hl)).collect();
                let mut x = bytes_to_bits(&s);
                x.extend(bytes_to_bits(&p));
                for k in 0..15 {
                    x.extend(bytes_to_bits(&coeffs.get(k).cloned().unwrap_or_else(|| vec![0; hl])));
                }
                let got = bits_to_bytes(&prog.prog().eval(&x));
                let q: Vec<u8> = s.iter().zip(&p).map(|(a, b)| a ^ b).collect();
                let want = crate::shamir::share_with_coeffs(&q, &coeffs, 16).concat();
                assert_eq!(got, want, "{} t = {t}", prog.name());
                // The last t of them give S xor P back; not S.
                let pts: Vec<(u8, Vec<u8>)> = (16 - t..16).map(|k| (crate::shamir::eval_point(k), got[k * hl..(k + 1) * hl].to_vec())).collect();
                assert_eq!(crate::shamir::reconstruct(&pts, t).unwrap(), q);
                assert_ne!(q, s);
            }
            let masked = if hl == 32 { Program::ReleaseMaskedH32 } else { Program::ReleaseMaskedH48 };
            let (s, p) = (prg.bytes(hl), prg.bytes(hl));
            let mut x = bytes_to_bits(&s);
            x.extend(bytes_to_bits(&p));
            let got = bits_to_bytes(&masked.prog().eval(&x));
            assert_eq!(got, s.iter().zip(&p).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), "{}", masked.name());
            assert_ne!(got, s);
            let (p, salt) = (prg.bytes(hl), prg.bytes(32));
            let mut x = bytes_to_bits(&p);
            x.extend(bytes_to_bits(&salt));
            let got = bits_to_bytes(&pc.prog().eval(&x));
            assert_eq!(got, pqtlsn_crypto::keccak::keccak256_parts(&[b"pqtlsn/pad", &p, &salt]).to_vec());
            assert_ne!(got, pqtlsn_crypto::keccak::sha3_256_parts(&[b"pqtlsn/pad", &p, &salt]).to_vec());
        }
    }

    /// Hybrid H1 against the native IV1/IV2 of `HS = HKDF-Extract(early, K ‖ le32(Σ u mod p))`.
    #[test]
    fn hybrid_h1_programs_match_the_key_schedule() {
        use crate::circuit::bytes_to_bits;
        use pqtlsn_crypto::field::Fe25519;
        use pqtlsn_crypto::kdf::{hkdf_extract, HashAlg};
        use pqtlsn_crypto::rng::Prg;
        use pqtlsn_crypto::sha2::{compress256, IV256};
        let alg = HashAlg::Sha256;
        let iv = |key: &[u8], c: u8| {
            let mut b = [0u8; 64];
            b[..key.len()].copy_from_slice(key);
            let mut h = IV256;
            compress256(&mut h, &b.map(|x| x ^ c));
            h.iter().flat_map(|v| (0..32).map(move |j| (v >> j) & 1 == 1)).collect::<Vec<bool>>()
        };
        let mut prg = Prg::new(&[0x4a; 32], 0);
        for (n, k) in [(2usize, 6usize), (3, 6), (4, 7), (5, 7)] {
            let p = Program::ks_h1_hybrid(n, k).unwrap().prog();
            let rs: Vec<Vec<u64>> = (0..n).map(|_| (0..256).map(|_| prg.below(1 << k)).collect()).collect();
            let us: Vec<Fe25519> = (0..n).map(|_| Fe25519::random(&mut prg)).collect();
            let ekh = prg.seed();
            let mut m = [0u8; 32];
            for i in 0..256 {
                let s = rs.iter().map(|r| r[i]).sum::<u64>() % (1 << k);
                if ((s >> (k - 1)) ^ (s >> (k - 2))) & 1 == 1 {
                    m[i / 8] |= 1 << (i % 8);
                }
            }
            let kk = pqtlsn_crypto::keccak::sha3_512(&[&m[..], &ekh[..]].concat());
            let ss = us[1..].iter().fold(us[0], |a, u| a.add(u)).to_bytes_le();
            let hs = hkdf_extract(alg, &pqtlsn_crypto::tls13::early_derived(alg), &[&kk[..32], &ss[..]].concat());
            let mut x: Vec<bool> = rs.iter().flat_map(|r| r.iter().flat_map(move |v| (0..k).map(move |j| (v >> j) & 1 == 1))).collect();
            x.extend(bytes_to_bits(&ekh));
            for u in &us {
                x.extend_from_slice(&bytes_to_bits(&u.to_bytes_le())[..255]);
            }
            let mut want = iv(&hs, 0x36);
            want.extend(iv(&hs, 0x5c));
            assert_eq!(p.eval(&x), want, "n {n}");
        }
    }

    /// The SHA-384 handshake and application-stage programs against `pqtlsn_crypto`'s schedule.
    #[test]
    fn sha384_programs_match_the_key_schedule() {
        use crate::circuit::{bits_to_bytes, bytes_to_bits};
        use pqtlsn_crypto::kdf::{derive_secret, hkdf_expand_label, hkdf_extract, HashAlg};
        use pqtlsn_crypto::rng::Prg;
        let alg = HashAlg::Sha384;
        let mut prg = Prg::new(&[0x38; 32], 0);
        for (n, k) in [(2usize, 6usize), (3, 6), (4, 7), (5, 7)] {
            let p = Program::handshake384(n, k).unwrap().prog();
            let rs: Vec<Vec<u64>> = (0..n).map(|_| (0..256).map(|_| prg.below(1 << k)).collect()).collect();
            let ekh = prg.seed();
            let hh = alg.hash(&prg.seed());
            let mut m = [0u8; 32];
            for i in 0..256 {
                let s = rs.iter().map(|r| r[i]).sum::<u64>() % (1 << k);
                if ((s >> (k - 1)) ^ (s >> (k - 2))) & 1 == 1 {
                    m[i / 8] |= 1 << (i % 8);
                }
            }
            let kk = &pqtlsn_crypto::keccak::sha3_512(&[&m[..], &ekh[..]].concat())[..32];
            let hs = hkdf_extract(alg, &pqtlsn_crypto::tls13::early_derived(alg), kk);
            let mut want = derive_secret(alg, &hs, "c hs traffic", &hh);
            want.extend(derive_secret(alg, &hs, "s hs traffic", &hh));
            want.extend(hkdf_extract(alg, &derive_secret(alg, &hs, "derived", &alg.hash(b"")), &[0u8; 48]));
            let mut x: Vec<bool> = rs.iter().flat_map(|r| r.iter().flat_map(move |v| (0..k).map(move |j| (v >> j) & 1 == 1))).collect();
            x.extend(bytes_to_bits(&ekh));
            x.extend(bytes_to_bits(&hh));
            assert_eq!(bits_to_bytes(&p.eval(&x)), want, "n {n}");
        }
        let p = Program::AppStageSha384.prog();
        for _ in 0..2 {
            let ms = alg.hash(&prg.seed());
            let hh = alg.hash(&prg.seed());
            let cats = derive_secret(alg, &ms, "c ap traffic", &hh);
            let sats = derive_secret(alg, &ms, "s ap traffic", &hh);
            let mut want = cats.clone();
            want.extend_from_slice(&sats);
            want.extend(hkdf_expand_label(alg, &cats, "key", b"", 32));
            want.extend(hkdf_expand_label(alg, &cats, "iv", b"", 12));
            want.extend_from_slice(&crate::quorum::sats_commitment(&sats));
            let mut x = bytes_to_bits(&ms);
            x.extend(bytes_to_bits(&hh));
            assert_eq!(bits_to_bytes(&p.eval(&x)), want);
        }
    }

    /// Every X25519MLKEM768 handshake program against the native schedule on
    /// `K ‖ le32(Σ u_p mod p)`, `K` from the message the rounded shares decode to.
    #[test]
    fn hybrid_programs_match_the_key_schedule() {
        use crate::circuit::{bits_to_bytes, bytes_to_bits};
        use pqtlsn_crypto::field::Fe25519;
        use pqtlsn_crypto::kdf::{derive_secret, hkdf_extract, HashAlg};
        use pqtlsn_crypto::rng::Prg;
        let alg = HashAlg::Sha256;
        let mut prg = Prg::new(&[0x77; 32], 0);
        for (n, k) in [(2usize, 6usize), (3, 6), (4, 7), (5, 7)] {
            let p = Program::hybrid(n, k).unwrap().prog();
            let rs: Vec<Vec<u64>> = (0..n).map(|_| (0..256).map(|_| prg.below(1 << k)).collect()).collect();
            let us: Vec<Fe25519> = (0..n).map(|_| Fe25519::random(&mut prg)).collect();
            let (ekh, hh) = (prg.seed(), prg.seed());
            let mut m = [0u8; 32];
            for i in 0..256 {
                let s = rs.iter().map(|r| r[i]).sum::<u64>() % (1 << k);
                if ((s >> (k - 1)) ^ (s >> (k - 2))) & 1 == 1 {
                    m[i / 8] |= 1 << (i % 8);
                }
            }
            let kk = pqtlsn_crypto::keccak::sha3_512(&[&m[..], &ekh[..]].concat());
            let ss = us[1..].iter().fold(us[0], |a, u| a.add(u)).to_bytes_le();
            let hs = hkdf_extract(alg, &pqtlsn_crypto::tls13::early_derived(alg), &[&kk[..32], &ss[..]].concat());
            let mut want = derive_secret(alg, &hs, "c hs traffic", &hh);
            want.extend(derive_secret(alg, &hs, "s hs traffic", &hh));
            want.extend(hkdf_extract(alg, &derive_secret(alg, &hs, "derived", &alg.hash(b"")), &[0u8; 32]));
            let mut x: Vec<bool> = rs.iter().flat_map(|r| r.iter().flat_map(move |v| (0..k).map(move |j| (v >> j) & 1 == 1))).collect();
            x.extend(bytes_to_bits(&ekh));
            x.extend(bytes_to_bits(&hh));
            for u in &us {
                x.extend_from_slice(&bytes_to_bits(&u.to_bytes_le())[..255]);
            }
            assert_eq!(bits_to_bytes(&p.eval(&x)), want, "n {n}");
        }
    }

    /// The split-hybrid handshake program against the native schedule on IKM `K ‖ ss`.
    #[test]
    fn handshake_split_program_matches_the_key_schedule() {
        use crate::circuit::{bits_to_bytes, bytes_to_bits};
        use pqtlsn_crypto::kdf::{derive_secret, hkdf_extract, HashAlg};
        use pqtlsn_crypto::rng::Prg;
        let alg = HashAlg::Sha256;
        let mut prg = Prg::new(&[0x51; 32], 0);
        let p = Program::HandshakeSplitSha256.prog();
        for _ in 0..2 {
            let (k, ss, hh) = (prg.seed(), prg.seed(), prg.seed());
            let hs = hkdf_extract(alg, &pqtlsn_crypto::tls13::early_derived(alg), &[&k[..], &ss[..]].concat());
            let mut want = derive_secret(alg, &hs, "c hs traffic", &hh);
            want.extend(derive_secret(alg, &hs, "s hs traffic", &hh));
            want.extend(hkdf_extract(alg, &derive_secret(alg, &hs, "derived", &alg.hash(b"")), &[0u8; 32]));
            let x: Vec<bool> = [&k[..], &ss[..], &hh[..]].concat().iter().flat_map(|b| bytes_to_bits(&[*b])).collect();
            assert_eq!(bits_to_bytes(&p.eval(&x)), want);
        }
    }

    /// The key schedule with opened inner states, stage by stage, chained as the session runs it:
    /// each stage's opened `IV1` is used to compute the next inner digests natively, and every
    /// output equals `pqtlsn_crypto`'s RFC 8446 schedule (2 and 3 parties).
    #[test]
    fn key_schedule_stages_match_the_native_schedule() {
        use crate::circuit::{bits_to_bytes, bytes_to_bits};
        use pqtlsn_crypto::kdf::{derive_secret, hkdf_expand_label, hkdf_extract, hkdf_label, HashAlg};
        use pqtlsn_crypto::rng::Prg;
        use pqtlsn_crypto::sha2::{compress256, sha256, IV256};
        let alg = HashAlg::Sha256;
        fn state_bits(h: &[u32; 8]) -> Vec<bool> {
            h.iter().flat_map(|v| (0..32).map(move |j| (v >> j) & 1 == 1)).collect()
        }
        fn state_of(bits: &[bool]) -> [u32; 8] {
            std::array::from_fn(|i| (0..32).fold(0u32, |a, j| a | (u32::from(bits[32 * i + j]) << j)))
        }
        fn pad(key: &[u8], c: u8) -> [u8; 64] {
            let mut b = [0u8; 64];
            b[..key.len()].copy_from_slice(key);
            b.map(|x| x ^ c)
        }
        fn iv(key: &[u8], c: u8) -> [u32; 8] {
            let mut h = IV256;
            compress256(&mut h, &pad(key, c));
            h
        }
        fn inner(key: &[u8], m: &[u8]) -> [u8; 32] {
            sha256(&[&pad(key, 0x36)[..], m].concat())
        }
        fn info(len: usize, label: &str, ctx: &[u8]) -> Vec<u8> {
            let mut v = hkdf_label(len, label, ctx);
            v.push(1);
            v
        }
        let mut prg = Prg::new(&[0x9b; 32], 0);
        for (n, k) in [(2usize, 6usize), (3, 6)] {
            let (ekh, hh, hh2) = (prg.seed(), prg.seed(), prg.seed());
            let rs: Vec<Vec<u64>> = (0..n).map(|_| (0..256).map(|_| prg.below(1 << k)).collect()).collect();
            let mut m = [0u8; 32];
            for i in 0..256 {
                let s = rs.iter().map(|r| r[i]).sum::<u64>() % (1 << k);
                if ((s >> (k - 1)) ^ (s >> (k - 2))) & 1 == 1 {
                    m[i / 8] |= 1 << (i % 8);
                }
            }
            let kk = &pqtlsn_crypto::keccak::sha3_512(&[&m[..], &ekh[..]].concat())[..32];
            let hs = hkdf_extract(alg, &pqtlsn_crypto::tls13::early_derived(alg), kk);
            // H1.
            let mut x: Vec<bool> = rs.iter().flat_map(|r| r.iter().flat_map(move |v| (0..k).map(move |j| (v >> j) & 1 == 1))).collect();
            x.extend(bytes_to_bits(&ekh));
            let o = Program::ks_h1(n, k).unwrap().prog().eval(&x);
            assert_eq!(state_of(&o[..256]), iv(&hs, 0x36), "H1 IV1(HS) n {n}");
            assert_eq!(state_of(&o[256..]), iv(&hs, 0x5c), "H1 IV2(HS) n {n}");
            // H2, from the opened IV1(HS): the inner digests.
            let mut x = state_bits(&state_of(&o[256..]));
            for (l, c) in [("c hs traffic", &hh[..]), ("s hs traffic", &hh[..]), ("derived", &alg.hash(b"")[..])] {
                x.extend(bytes_to_bits(&inner(&hs, &info(32, l, c))));
            }
            let o = Program::KsH2Sha256.prog().eval(&x);
            let d = derive_secret(alg, &hs, "derived", &alg.hash(b""));
            assert_eq!(bits_to_bytes(&o[..256]), derive_secret(alg, &hs, "c hs traffic", &hh));
            assert_eq!(bits_to_bytes(&o[256..512]), derive_secret(alg, &hs, "s hs traffic", &hh));
            assert_eq!((state_of(&o[512..768]), state_of(&o[768..])), (iv(&d, 0x36), iv(&d, 0x5c)));
            // Open.
            let mut x = state_bits(&state_of(&o[768..]));
            x.extend(bytes_to_bits(&inner(&d, &[0u8; 32])));
            let o = Program::KsMsSha256.prog().eval(&x);
            let ms = hkdf_extract(alg, &d, &[0u8; 32]);
            assert_eq!((state_of(&o[..256]), state_of(&o[256..])), (iv(&ms, 0x36), iv(&ms, 0x5c)));
            // A1.
            let mut x = state_bits(&state_of(&o[256..]));
            x.extend(bytes_to_bits(&inner(&ms, &info(32, "c ap traffic", &hh2))));
            x.extend(bytes_to_bits(&inner(&ms, &info(32, "s ap traffic", &hh2))));
            let o = Program::KsA1Sha256.prog().eval(&x);
            let cats = derive_secret(alg, &ms, "c ap traffic", &hh2);
            let sats = derive_secret(alg, &ms, "s ap traffic", &hh2);
            assert_eq!(bits_to_bytes(&o[..256]), cats);
            assert_eq!(bits_to_bytes(&o[256..512]), sats);
            assert_eq!((state_of(&o[512..768]), state_of(&o[768..1024])), (iv(&cats, 0x36), iv(&cats, 0x5c)));
            assert_eq!(bits_to_bytes(&o[1024..]), crate::quorum::sats_commitment(&sats));
            // A2.
            let mut x = state_bits(&state_of(&o[768..1024]));
            x.extend(bytes_to_bits(&inner(&cats, &info(32, "key", b""))));
            x.extend(bytes_to_bits(&inner(&cats, &info(12, "iv", b""))));
            let o = Program::KsA2Sha256.prog().eval(&x);
            let mut want = hkdf_expand_label(alg, &cats, "key", b"", 32);
            want.extend(hkdf_expand_label(alg, &cats, "iv", b"", 12));
            assert_eq!(bits_to_bytes(&o), want);
        }
    }

    /// The KeyUpdate program against `pqtlsn_crypto::kdf` on random secrets and the RFC 8448
    /// client application traffic secret (§3, `c ap traffic`), by evaluation and through the
    /// builder with the secret as party inputs.
    #[test]
    fn key_update_program_matches_the_key_schedule() {
        use crate::circuit::{bits_to_bytes, bytes_to_bits, Circuit};
        use pqtlsn_crypto::kdf::{hkdf_expand_label, HashAlg};
        use pqtlsn_crypto::rng::Prg;
        let p = Program::KeyUpdateSha256.prog();
        assert_eq!(p.calls.len(), 4);
        let mut prg = Prg::new(&[0x5d; 32], 0);
        let rfc8448_cats0 = [
            0x9e, 0x40, 0x64, 0x6c, 0xe7, 0x9a, 0x7f, 0x9d, 0xc0, 0x5a, 0xf8, 0x88, 0x9b, 0xce, 0x65, 0x52, 0x87, 0x5a, 0xfa, 0x0b, 0x06, 0xdf, 0x00,
            0x87, 0xf7, 0x92, 0xeb, 0xb7, 0xc1, 0x75, 0x04, 0xa5,
        ];
        for s in [rfc8448_cats0, prg.seed(), prg.seed()] {
            let want = hkdf_expand_label(HashAlg::Sha256, &s, "traffic upd", b"", 32);
            assert_eq!(bits_to_bytes(&p.eval(&bytes_to_bits(&s))), want);
            let mut b = Builder::new();
            let ins = b.inputs(0, 256);
            let outs = p.instantiate(&mut b, &ins);
            let c = b.finish();
            let w = c.eval(&bytes_to_bits(&s));
            assert_eq!(bits_to_bytes(&outs.iter().map(|o| Circuit::read(&w, *o)).collect::<Vec<_>>()), want);
        }
        // SHA-384.
        let p = Program::KeyUpdateSha384.prog();
        assert_eq!(p.calls.len(), 4);
        for _ in 0..2 {
            let s = HashAlg::Sha384.hash(&prg.seed());
            let want = hkdf_expand_label(HashAlg::Sha384, &s, "traffic upd", b"", 48);
            assert_eq!(bits_to_bytes(&p.eval(&bytes_to_bits(&s))), want);
        }
    }

    /// An evaluator of the artifact text written from the format description alone (lines split
    /// on `" | "` and spaces; nothing shared with [`XorAnd::parse`] or [`Prog::parse`]); a
    /// program's call re-reads its callee's text by name.
    fn reference_eval(text: &str, x: &[bool]) -> Vec<bool> {
        fn form(w: &[bool], f: &str) -> bool {
            let mut t = f.split(' ');
            let mut v = t.next() == Some("1");
            for s in t {
                v ^= w[s.parse::<usize>().expect("wire")];
            }
            v
        }
        let mut lines = text.lines();
        let head: Vec<&str> = lines.next().expect("header").split(' ').collect();
        let count = |i: usize| head[i].parse::<usize>().expect("count");
        let (n_in, n_mid, n_out) = (count(2), count(4), count(6));
        assert_eq!(x.len(), n_in);
        let mut w = x.to_vec();
        for _ in 0..n_mid {
            let parts: Vec<&str> = lines.next().expect("line").split(" | ").collect();
            if head[0] == "xorand" {
                let out: usize = parts[0].parse().expect("out");
                let v = (form(&w, parts[1]) & form(&w, parts[2])) ^ form(&w, parts[3]);
                if w.len() <= out {
                    w.resize(out + 1, false);
                }
                w[out] = v;
            } else {
                let callee = Artifact::ALL.iter().find(|a| a.name() == parts[0]).expect("callee").text();
                let ins: Vec<bool> = parts[1..].iter().map(|f| form(&w, f)).collect();
                w.extend(reference_eval(callee, &ins));
            }
        }
        let outs: Vec<bool> = (0..n_out).map(|_| form(&w, lines.next().expect("output"))).collect();
        assert!(lines.next().is_none());
        outs
    }

    /// The loader's evaluation, the builder's instantiation (all inputs secret) and the
    /// reference evaluator agree on random inputs, for every artifact and every program.
    #[test]
    fn loader_agrees_with_a_reference_evaluator() {
        use crate::circuit::Circuit;
        use pqtlsn_crypto::rng::Prg;
        let mut prg = Prg::new(&[0x2e; 32], 0);
        let mut random = |n: usize| (0..n).map(|_| prg.next_u64() & 1 == 1).collect::<Vec<bool>>();
        let built = |n: usize, f: &dyn Fn(&mut Builder, &[Bit]) -> Vec<Bit>, x: &[bool]| {
            let mut b = Builder::new();
            let ins = b.inputs(0, n);
            let outs = f(&mut b, &ins);
            let c = b.finish();
            let w = c.eval(x);
            outs.iter().map(|o| Circuit::read(&w, *o)).collect::<Vec<bool>>()
        };
        for a in Artifact::ALL {
            let c = a.circuit();
            for _ in 0..3 {
                let x = random(c.inputs as usize);
                let want = reference_eval(a.text(), &x);
                assert_eq!(c.eval(&x), want, "{}", a.name());
                assert_eq!(built(c.inputs as usize, &|b, i| c.instantiate(b, i), &x), want, "{} built", a.name());
            }
        }
        for p in Program::ALL {
            let q = p.prog();
            let x = random(q.inputs as usize);
            let want = reference_eval(p.text(), &x);
            assert_eq!(q.eval(&x), want, "{}", p.name());
            assert_eq!(built(q.inputs as usize, &|b, i| q.instantiate(b, i), &x), want, "{} built", p.name());
        }
        // The reference evaluator itself notices a changed row.
        let t = Artifact::Cbd2Count.text().replacen("5 | 1 0 1 2", "5 | 1 0 1 3", 1);
        assert_ne!(t, Artifact::Cbd2Count.text());
        let differs = (0..16u8).any(|v| {
            let x: Vec<bool> = (0..4).map(|j| (v >> j) & 1 == 1).collect();
            reference_eval(&t, &x) != reference_eval(Artifact::Cbd2Count.text(), &x)
        });
        assert!(differs);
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
