import PqTlsn.Circuit.XorAnd
import PqTlsn.Spec.Aes

/-! # `PqTlsn.Circuit.Aes` — AES-128 and AES-256 as AND constraints over `GF(2)`

Two circuits per key size, so that the key schedule is computed once per key and the cipher once
per block:

* `expandCircuit nk nr`: FIPS 197 Algorithm 2 (`KeyExpansion`). Input `8 q + b` is bit `b` of key
  byte `q`; output `32 i + 8 r + b` is bit `b` of byte `r` of word `w[i]`.
* `cipherCircuit nr`: Algorithm 1 (`Cipher`) with the round keys as inputs. Input
  `128 j + 8 i + b` is bit `b` of byte `i` of round key `j` (`j ≤ nr`), input `128 (nr + 1) + 8 i + b`
  is bit `b` of input byte `i`; output `8 i + b` is bit `b` of output byte `i`. Round key `j` byte
  `4 c + r` is byte `r` of word `4 j + c`, so the expansion's outputs are the cipher's first
  inputs in the same order.

Bits are least significant first. The S-box is the 32-AND circuit of Boyar and Peralta (ePrint
2009/191, Appendix C, Figs. 2-4), given here as a straight-line program `bpOps` and checked against
`PqTlsn.Spec.Aes.sbox` on all 256 inputs in the kernel (through 256-bit truth tables, `bp_tt`).
Every other part of AES is linear (forms), and each round's state is committed to fresh wires
(linear rows, no AND). AND rows: 32 per S-box, so 5,120 (AES-128) and 7,168 (AES-256) per block,
1,280 and 1,664 for the key schedules. -/

namespace PqTlsn.Circuit.Aes

open PqTlsn.Circuit.XorAnd
open PqTlsn.Spec.Aes (sbox xtime gmul ginv rotl8 State subBytes shiftRows mixColumn mixColumns roundKey
  addRoundKey rcon subWord rotWord xorWord nextWord expandFrom keyWords keyExpansion middleRounds cipher)

set_option autoImplicit false

/-! ## Straight-line programs over `(XOR, XNOR, AND)`

Variables `0 .. 7` are the inputs; operation `k` defines variable `8 + k` from two earlier ones. -/

inductive Op where
  | xor (i j : Nat)
  | xnor (i j : Nat)
  | and (i j : Nat)

def Op.evalB (env : List Bool) : Op → Bool
  | .xor i j => env.getD i false ^^ env.getD j false
  | .xnor i j => !(env.getD i false ^^ env.getD j false)
  | .and i j => env.getD i false && env.getD j false

def slpEval : List Op → List Bool → List Bool
  | [], env => env
  | o :: os, env => slpEval os (env ++ [o.evalB env])

/-- The same program on truth tables: variable values are 256-bit integers whose bit `n` is the
value on input `n`. -/
def full : Nat := 2 ^ 256 - 1

def Op.evalT (env : List Nat) : Op → Nat
  | .xor i j => env.getD i 0 ^^^ env.getD j 0
  | .xnor i j => (env.getD i 0 ^^^ env.getD j 0) ^^^ full
  | .and i j => env.getD i 0 &&& env.getD j 0

def slpEvalT : List Op → List Nat → List Nat
  | [], env => env
  | o :: os, env => slpEvalT os (env ++ [o.evalT env])

theorem getD_map_testBit (env : List Nat) (i n : Nat) :
    (env.map (·.testBit n)).getD i false = (env.getD i 0).testBit n := by
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map]
  cases env[i]? <;> simp

theorem full_testBit (n : Nat) (hn : n < 256) : full.testBit n = true := by
  rw [full, Nat.testBit_two_pow_sub_one]; exact decide_eq_true hn

theorem Op.evalT_testBit (env : List Nat) (o : Op) (n : Nat) (hn : n < 256) :
    (o.evalT env).testBit n = o.evalB (env.map (·.testBit n)) := by
  cases o with
  | xor i j => rw [Op.evalT, Op.evalB, getD_map_testBit, getD_map_testBit, Nat.testBit_xor]
  | xnor i j =>
    rw [Op.evalT, Op.evalB, getD_map_testBit, getD_map_testBit, Nat.testBit_xor, Nat.testBit_xor, full_testBit n hn]
    simp
  | and i j => rw [Op.evalT, Op.evalB, getD_map_testBit, getD_map_testBit, Nat.testBit_and]

theorem slpEvalT_testBit : ∀ (ops : List Op) (env : List Nat) (n : Nat), n < 256 →
    (slpEvalT ops env).map (·.testBit n) = slpEval ops (env.map (·.testBit n))
  | [], _, _, _ => rfl
  | o :: os, env, n, hn => by
    simp only [slpEvalT, slpEval]
    rw [slpEvalT_testBit os _ n hn, List.map_append, List.map_cons, List.map_nil, Op.evalT_testBit env o n hn]

/-! ## The Boyar-Peralta S-box -/

/-- ePrint 2009/191 Appendix C in program order: Fig. 2 (`y1 .. y21`, `t0`, `t1`), Fig. 3
(`t2 .. t45`, `z0 .. z17`), Fig. 4 (`t46 .. t67`, `s0 .. s7`). Inputs `x0 .. x7` are variables
`0 .. 7` (`x0` the most significant bit). -/
def bpOps : List Op :=
  [.xor 3 5, .xor 0 6, .xor 0 3, .xor 0 5, .xor 1 2, .xor 12 7,
   .xor 13 3, .xor 9 8, .xor 13 0, .xor 13 6, .xor 17 11, .xor 4 15,
   .xor 19 5, .xor 19 1, .xor 20 7, .xor 20 12, .xor 21 10, .xor 7 24,
   .xor 23 24, .xor 23 11, .xor 12 24, .xor 9 28, .xor 0 28, .and 15 20,
   .and 18 22, .xor 32 31, .and 14 7, .xor 34 31, .and 9 28, .and 17 13,
   .xor 37 36, .and 16 25, .xor 39 36, .and 10 24, .and 8 26, .xor 42 41,
   .and 11 23, .xor 44 41, .xor 33 43, .xor 35 45, .xor 38 43, .xor 40 45,
   .xor 46 21, .xor 47 27, .xor 48 29, .xor 49 30, .xor 50 51, .and 50 52,
   .xor 53 55, .and 54 56, .xor 57 51, .xor 52 53, .xor 51 55, .and 60 59,
   .xor 61 53, .xor 52 62, .xor 56 62, .and 53 64, .xor 65 63, .xor 56 65,
   .and 58 67, .xor 54 68, .xor 69 66, .xor 58 62, .xor 58 69, .xor 62 66,
   .xor 71 70, .and 73 20, .and 66 22, .and 62 7, .and 72 28, .and 69 13,
   .and 58 25, .and 71 24, .and 74 26, .and 70 23, .and 73 15, .and 66 18,
   .and 62 14, .and 72 9, .and 69 17, .and 58 16, .and 71 10, .and 74 8,
   .and 70 11, .xor 90 91, .xor 85 86, .xor 80 88, .xor 84 85, .xor 77 87,
   .xor 77 80, .xor 82 83, .xor 75 78, .xor 81 82, .xor 91 92, .xor 87 95,
   .xor 97 100, .xor 79 93, .xor 78 101, .xor 93 104, .xor 89 104, .xor 99 105,
   .xor 96 105, .xor 79 106, .xor 108 109, .xor 76 110, .xor 106 110, .xnor 103 109,
   .xnor 95 107, .xor 111 112, .xor 100 113, .xor 98 113, .xor 94 112, .xnor 111 118,
   .xnor 102 117]

/-- The variables holding `s0 .. s7` (`s0` the most significant bit). -/
def outIdx : List Nat := [114, 121, 122, 118, 119, 120, 115, 116]

/-- The input variables `x0 .. x7` for a byte. -/
def bitsMsb (v : UInt8) : List Bool :=
  [v.toBitVec.getLsbD 7, v.toBitVec.getLsbD 6, v.toBitVec.getLsbD 5, v.toBitVec.getLsbD 4,
   v.toBitVec.getLsbD 3, v.toBitVec.getLsbD 2, v.toBitVec.getLsbD 1, v.toBitVec.getLsbD 0]

/-- FIPS 197 Table 4. -/
def sboxTable : List UInt8 :=
  [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
   0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
   0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
   0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
   0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
   0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
   0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
   0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
   0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
   0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
   0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
   0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
   0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
   0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
   0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
   0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16]

/-- Truth table of input variable `x_j` of the Boyar-Peralta circuit (`x0` is bit 7): bit `n` is bit `7 - j` of `n`. -/
def inTT : List Nat :=
  [0xffffffffffffffffffffffffffffffff00000000000000000000000000000000,
   0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000,
   0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000,
   0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000,
   0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00,
   0xf0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0,
   0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc,
   0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]

/-- Truth table of bit `i` of the S-box: bit `n` is bit `i` of `sboxTable[n]`. -/
def sboxTT : List Nat :=
  [0x4f1ead396f247a0410bdb210c006eab568ab4bfa8acb7a13b14ede67096c6eed,
   0xc870974094ead8a96a450b2ef33486b4e61a4c5e97816f7a7bae007d4c53fc7d,
   0xac39b6c0d6ce2efc577d64e03b0c3ffb23a869a2a428c424a16387fb3b48b4c6,
   0x4e9ddb76c892fb1be9da849cf6ac6c1b2568ea2effa8527d109020a2193d586a,
   0xf210a3aece472e532624b286bc48ecb4f7f17a494ce30f58c2b0f97752b8b11e,
   0x54b248130b4f256f7d8dcc4706319e086bc2aa4e0d787aa4f8045f7b6d98dd7f,
   0x21e0b833255917823f6bcb91b30db559e4851b3bf3ab2560980a3cc2c2fdb4ff,
   0x52379de7b844e3e14cb3770196ca0329e7bac28f866aac825caa2ec7bf977090]

theorem sbox_table4 : ∀ n, n < 256 → sbox (UInt8.ofNat n) = sboxTable.getD n 0 := by decide +kernel

theorem sboxTT_bits : ∀ n, n < 256 → ∀ i, i < 8 →
    (sboxTT.getD i 0).testBit n = (sboxTable.getD n 0).toBitVec.getLsbD i := by decide +kernel

theorem inTT_bits : ∀ n, n < 256 → inTT.map (·.testBit n) = bitsMsb (UInt8.ofNat n) := by decide +kernel

/-- The program evaluated once on truth tables gives the S-box's truth tables. -/
theorem bp_tt : [0, 1, 2, 3, 4, 5, 6, 7].map (fun i => (slpEvalT bpOps inTT).getD (outIdx.getD (7 - i) 0) 0) =
    sboxTT := by decide +kernel

/-- **The Boyar-Peralta program computes the FIPS 197 S-box**: on the bits of `v`, variable
`s_(7-i)` is bit `i` of `sbox v`. -/
theorem bp_sbox (v : UInt8) (i : Nat) (hi : i < 8) :
    (slpEval bpOps (bitsMsb v)).getD (outIdx.getD (7 - i) 0) false = (sbox v).toBitVec.getLsbD i := by
  have hn : v.toNat < 256 := v.toNat_lt
  have hv : UInt8.ofNat v.toNat = v := UInt8.ofNat_toNat
  rw [← hv, ← inTT_bits _ hn, ← slpEvalT_testBit _ _ _ hn, getD_map_testBit]
  have h : ([0, 1, 2, 3, 4, 5, 6, 7].map (fun i => (slpEvalT bpOps inTT).getD (outIdx.getD (7 - i) 0) 0)).getD i 0 =
      sboxTT.getD i 0 := congrArg (fun l => l.getD i 0) bp_tt
  have hm : ([0, 1, 2, 3, 4, 5, 6, 7].map (fun i => (slpEvalT bpOps inTT).getD (outIdx.getD (7 - i) 0) 0)).getD i 0 =
      (slpEvalT bpOps inTT).getD (outIdx.getD (7 - i) 0) 0 := by
    have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 := by omega
    rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp only [List.map_cons, List.getD_cons_succ, List.getD_cons_zero]
  rw [hm] at h
  rw [h, sboxTT_bits _ hn i hi, ← sbox_table4 _ hn]

/-! ## The program as rows -/

def Op.build (env : List Lin) : Op → B Lin
  | .xor i j => pure ((env.getD i (Lin.const false)).add (env.getD j (Lin.const false)))
  | .xnor i j => pure (((env.getD i (Lin.const false)).add (env.getD j (Lin.const false))).add (Lin.const true))
  | .and i j => emit (env.getD i (Lin.const false)) (env.getD j (Lin.const false)) (Lin.const false)

/-- XOR and XNOR are forms; each AND is one row. -/
def slpBuild : List Op → List Lin → B (List Lin)
  | [], env => pure env
  | o :: os, env => do
    let l ← o.build env
    slpBuild os (env ++ [l])

theorem getD_map_val (w : Nat → Bool) (env : List Lin) (i : Nat) :
    (env.map (·.val w)).getD i false = (env.getD i (Lin.const false)).val w := by
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map]
  cases env[i]? <;> simp

theorem Op.build_sound (env : List Lin) (o : Op) :
    Sound (o.build env) fun w l => l.val w = o.evalB (env.map (·.val w)) := by
  cases o with
  | xor i j =>
    refine Sound.pure _ fun w => ?_
    simp only [Op.build, Op.evalB, getD_map_val, Lin.val_add]
  | xnor i j =>
    refine Sound.pure _ fun w => ?_
    simp only [Op.build, Op.evalB, getD_map_val, Lin.val_add, Lin.val_const, Bool.xor_true]
  | and i j =>
    refine (Sound.emit _ _ _).mono fun w l h => ?_
    rw [h]; simp only [Op.evalB, getD_map_val, Lin.val_const, Bool.xor_false]

theorem slpBuild_sound : ∀ (ops : List Op) (env : List Lin),
    Sound (slpBuild ops env) fun w out => out.map (·.val w) = slpEval ops (env.map (·.val w))
  | [], _ => Sound.pure _ fun _ => rfl
  | o :: os, env => Sound.bind (Op.build_sound env o) fun l => (slpBuild_sound os _).mono fun w out h hl => by
      rw [h, slpEval, List.map_append, List.map_cons, List.map_nil, hl]

/-- Every form of the list reads wires below `k`. -/
def LBelow (k : Nat) (env : List Lin) : Prop := ∀ l ∈ env, l.below k = true

theorem LBelow.mono {k k' : Nat} {env : List Lin} (h : LBelow k env) (hk : k ≤ k') : LBelow k' env :=
  fun l hl => Lin.below_mono (h l hl) hk

theorem LBelow.getD {k : Nat} {env : List Lin} (h : LBelow k env) (i : Nat) :
    (env.getD i (Lin.const false)).below k = true := by
  simp only [List.getD_eq_getElem?_getD]
  cases hg : env[i]? with
  | none => rfl
  | some l => exact h l (List.mem_of_getElem? hg)

theorem fresh_op {k : Nat} {env : List Lin} (h : LBelow k env) (o : Op) :
    Fresh (o.build env) k fun n l => l.below n = true := by
  cases o with
  | xor i j => exact Fresh.pure _ fun n hn => Lin.below_add ((h.mono hn).getD i) ((h.mono hn).getD j)
  | xnor i j => exact Fresh.pure _ fun n hn =>
      Lin.below_add (Lin.below_add ((h.mono hn).getD i) ((h.mono hn).getD j)) (Lin.below_const _ _)
  | and i j => exact fresh_emit (h.getD i) (h.getD j) (Lin.below_const _ _)

theorem fresh_slpBuild : ∀ (ops : List Op) {env : List Lin} {k : Nat}, LBelow k env →
    Fresh (slpBuild ops env) k fun n out => LBelow n out
  | [], _, _, h => Fresh.pure _ fun _ hn => h.mono hn
  | o :: os, env, _, h => Fresh.bind (fresh_op h o) fun l n hn hl => fresh_slpBuild os fun x hx => by
      rcases List.mem_append.mp hx with hx | hx
      · exact (h.mono hn) x hx
      · rw [List.mem_singleton.mp hx]; exact hl

/-! ## Bytes -/

/-- A byte of forms; entry `i` is bit `i` (least significant first). -/
abbrev Byte := Vector Lin 8

/-- The forms of `x` evaluate to the bits of `v`. -/
def DenB (w : Nat → Bool) (x : Byte) (v : UInt8) : Prop :=
  ∀ (i : Nat) (h : i < 8), x[i].val w = v.toBitVec.getLsbD i

def ByteBelow (k : Nat) (x : Byte) : Prop := ∀ (i : Nat) (h : i < 8), x[i].below k = true

theorem ByteBelow.mono {k k' : Nat} {x : Byte} (h : ByteBelow k x) (hk : k ≤ k') : ByteBelow k' x :=
  fun i hi => Lin.below_mono (h i hi) hk

def xorB (x y : Byte) : Byte := Vector.ofFn fun i => x[i].add y[i]

theorem DenB.xor {w : Nat → Bool} {x y : Byte} {u v : UInt8} (hx : DenB w x u) (hy : DenB w y v) :
    DenB w (xorB x y) (u ^^^ v) := fun i h => by
  simp [xorB, hx i h, hy i h]

theorem ByteBelow.xor {k : Nat} {x y : Byte} (hx : ByteBelow k x) (hy : ByteBelow k y) : ByteBelow k (xorB x y) :=
  fun i h => by simp only [xorB, Vector.getElem_ofFn]; exact Lin.below_add (hx i h) (hy i h)

def constB (c : UInt8) : Byte := Vector.ofFn fun i => Lin.const (c.toBitVec.getLsbD i)

theorem DenB.const (w : Nat → Bool) (c : UInt8) : DenB w (constB c) c := fun i h => by
  simp [constB, BitVec.getLsbD_eq_getElem h]

theorem ByteBelow.const (k : Nat) (c : UInt8) : ByteBelow k (constB c) := fun i h => by
  simp [constB, Lin.below, Lin.const]

/-- `xtime` is linear: bit `i` is bit `i - 1`, plus bit 7 where `0x1b` has a one. -/
def xtimeB (x : Byte) : Byte := Vector.ofFn fun i : Fin 8 =>
  (if h : i.val = 0 then Lin.const false else x[i.val - 1]).add
    (if (0x1b : UInt8).toBitVec.getLsbD i.val then x[7] else Lin.const false)

theorem xtime_bits : ∀ n, n < 256 → ∀ i, i < 8 → (xtime (UInt8.ofNat n)).toBitVec.getLsbD i =
    ((if i = 0 then false else (UInt8.ofNat n).toBitVec.getLsbD (i - 1)) ^^
      ((0x1b : UInt8).toBitVec.getLsbD i && (UInt8.ofNat n).toBitVec.getLsbD 7)) := by decide +kernel

theorem DenB.xtime {w : Nat → Bool} {x : Byte} {v : UInt8} (hx : DenB w x v) : DenB w (xtimeB x) (xtime v) :=
  fun i h => by
    have hv : UInt8.ofNat v.toNat = v := UInt8.ofNat_toNat
    have hb := xtime_bits _ v.toNat_lt i h
    rw [hv] at hb
    rw [hb]
    simp only [xtimeB, Vector.getElem_ofFn, Lin.val_add]
    have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 := by omega
    rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp (config := { decide := true }) [hx 0 (by decide), hx 1 (by decide), hx 2 (by decide), hx 3 (by decide),
        hx 4 (by decide), hx 5 (by decide), hx 6 (by decide), hx 7 (by decide)]

theorem ByteBelow.xtime {k : Nat} {x : Byte} (hx : ByteBelow k x) : ByteBelow k (xtimeB x) := fun i h => by
  simp only [xtimeB, Vector.getElem_ofFn]
  refine Lin.below_add ?_ ?_
  · split
    · rfl
    · exact hx _ (by omega)
  · split
    · exact hx 7 (by decide)
    · rfl

/-! ## The S-box circuit -/

def sboxB (x : Byte) : B Byte := do
  let env ← slpBuild bpOps [x[7], x[6], x[5], x[4], x[3], x[2], x[1], x[0]]
  commitV (Vector.ofFn fun i : Fin 8 => env.getD (outIdx.getD (7 - i.val) 0) (Lin.const false))

theorem sboxB_sound (x : Byte) (v : UInt8) :
    Sound (sboxB x) fun w y => DenB w x v → DenB w y (sbox v) := by
  unfold sboxB
  refine Sound.bind (slpBuild_sound bpOps _) fun env => (commitV_sound _).mono ?_
  intro w y hy henv hx i hi
  rw [hy i hi]
  simp only [Vector.getElem_ofFn]
  rw [← getD_map_val, henv, ← bp_sbox v i hi]
  congr 2
  simp only [List.map_cons, List.map_nil, bitsMsb, hx 7 (by decide), hx 6 (by decide), hx 5 (by decide),
    hx 4 (by decide), hx 3 (by decide), hx 2 (by decide), hx 1 (by decide), hx 0 (by decide)]

theorem fresh_sboxB {x : Byte} {k : Nat} (hx : ByteBelow k x) :
    Fresh (sboxB x) k fun n y => ByteBelow n y := by
  unfold sboxB
  have h0 : LBelow k [x[7], x[6], x[5], x[4], x[3], x[2], x[1], x[0]] := fun l hl => by
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hl
    rcases hl with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> exact hx _ (by decide)
  refine Fresh.bind (fresh_slpBuild bpOps h0) fun env n _ henv => ?_
  exact fresh_commitV fun j hj => by simp only [Vector.getElem_ofFn]; exact henv.getD _

/-! ## Vectors of bytes -/

def zeroB : Byte := constB 0

/-- `f` on every byte of `v`, in order. -/
def mapB {n : Nat} (f : Byte → B Byte) (v : Vector Byte n) : B (Vector Byte n) := do
  let l ← forB (fun i : Fin n => f v[i]) (List.finRange n)
  pure (Vector.ofFn fun i => l.getD i.val zeroB)

theorem mapB_sound {n : Nat} (f : Byte → B Byte) (P : Byte → (Nat → Bool) → Byte → Prop)
    (hf : ∀ x, Sound (f x) (P x)) (v : Vector Byte n) :
    Sound (mapB f v) fun w y => ∀ (i : Nat) (h : i < n), P v[i] w y[i] := by
  unfold mapB
  refine Sound.bind (Sound.forB _ (fun (i : Fin n) => P v[i]) (fun i => hf _) _) fun l => Sound.pure _ ?_
  intro w hl i hi
  simp only [Vector.getElem_ofFn]
  have := hl.2 i (by simpa using hi) zeroB
  simpa using this

def VBytesBelow {n : Nat} (k : Nat) (v : Vector Byte n) : Prop := ∀ (i : Nat) (h : i < n), ByteBelow k v[i]

theorem VBytesBelow.mono {n k k' : Nat} {v : Vector Byte n} (h : VBytesBelow k v) (hk : k ≤ k') :
    VBytesBelow k' v := fun i hi => (h i hi).mono hk

theorem fresh_mapB {n : Nat} (f : Byte → B Byte)
    (hf : ∀ x k, ByteBelow k x → Fresh (f x) k fun m y => ByteBelow m y) {v : Vector Byte n} {k : Nat}
    (hv : VBytesBelow k v) : Fresh (mapB f v) k fun m y => VBytesBelow m y := by
  unfold mapB
  refine Fresh.bind (fresh_forB _ (fun m y => ByteBelow m y) (fun _ _ _ h hb => hb.mono h)
    (fun (i : Fin n) => hf _ _ (hv i i.2)) _) fun l m _ hl => Fresh.pure _ fun m' hm' i hi => ?_
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
  cases hg : l[i]? with
  | none => exact ByteBelow.const _ 0
  | some o => exact (hl o (List.mem_of_getElem? hg)).mono hm'

/-- Give every byte its own wires (linear rows). -/
def commitBytes {n : Nat} (v : Vector Byte n) : B (Vector Byte n) := mapB commitV v

theorem DenB.commit {x : Byte} {v : UInt8} :
    Sound (commitV x) fun w y => DenB w x v → DenB w y v :=
  (commitV_sound x).mono fun w y hy hx i hi => by rw [hy i hi]; exact hx i hi

theorem fresh_commitB (x : Byte) (k : Nat) (hx : ByteBelow k x) : Fresh (commitV x) k fun m y => ByteBelow m y :=
  fresh_commitV hx

/-! ## The state -/

abbrev SB := Vector Byte 16

def DenS (w : Nat → Bool) (s : SB) (S : State) : Prop := ∀ (i : Nat) (h : i < 16), DenB w s[i] S[i]

theorem commitBytes_sound (s : SB) (S : State) :
    Sound (commitBytes s) fun w t => DenS w s S → DenS w t S :=
  (mapB_sound commitV (fun x w y => ∀ v, DenB w x v → DenB w y v)
    (fun x => (commitV_sound x).mono fun w y hy v hx i hi => by rw [hy i hi]; exact hx i hi) s).mono
    fun w t h hs i hi => h i hi _ (hs i hi)

def subBytesB (s : SB) : B SB := mapB sboxB s

theorem subBytesB_sound (s : SB) (S : State) :
    Sound (subBytesB s) fun w t => DenS w s S → DenS w t (subBytes S) := by
  refine (mapB_sound sboxB (fun x w y => ∀ v, DenB w x v → DenB w y (sbox v))
    (fun x _ _ hall v => sboxB_sound x v _ _ hall) s).mono ?_
  intro w t h hs i hi
  simp only [subBytes, Vector.getElem_map]
  exact h i hi _ (hs i hi)

def shiftRowsB (s : SB) : SB :=
  Vector.ofFn fun i : Fin 16 => s[i.val % 4 + 4 * ((i.val / 4 + i.val % 4) % 4)]'(by omega)

theorem DenS.shiftRows {w : Nat → Bool} {s : SB} {S : State} (hs : DenS w s S) :
    DenS w (shiftRowsB s) (shiftRows S) := fun i hi => by
  simp only [shiftRowsB, PqTlsn.Spec.Aes.shiftRows, Vector.getElem_ofFn]
  exact hs _ _

def mixColumnB (a0 a1 a2 a3 : Byte) : Vector Byte 4 :=
  #v[xorB (xorB (xorB (xtimeB a0) (xorB (xtimeB a1) a1)) a2) a3,
     xorB (xorB (xorB a0 (xtimeB a1)) (xorB (xtimeB a2) a2)) a3,
     xorB (xorB (xorB a0 a1) (xtimeB a2)) (xorB (xtimeB a3) a3),
     xorB (xorB (xorB (xorB (xtimeB a0) a0) a1) a2) (xtimeB a3)]

theorem mixColumnB_den {w : Nat → Bool} {a0 a1 a2 a3 : Byte} {A0 A1 A2 A3 : UInt8} (h0 : DenB w a0 A0)
    (h1 : DenB w a1 A1) (h2 : DenB w a2 A2) (h3 : DenB w a3 A3) (r : Nat) (hr : r < 4) :
    DenB w (mixColumnB a0 a1 a2 a3)[r] (mixColumn A0 A1 A2 A3)[r] := by
  have : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases this with rfl | rfl | rfl | rfl
  · exact ((h0.xtime.xor (h1.xtime.xor h1)).xor h2).xor h3
  · exact ((h0.xor h1.xtime).xor (h2.xtime.xor h2)).xor h3
  · exact ((h0.xor h1).xor h2.xtime).xor (h3.xtime.xor h3)
  · exact (((h0.xtime.xor h0).xor h1).xor h2).xor h3.xtime

def mixColumnsB (s : SB) : SB :=
  Vector.ofFn fun i : Fin 16 =>
    let c := i.val / 4
    (mixColumnB (s[4 * c]'(by omega)) (s[4 * c + 1]'(by omega)) (s[4 * c + 2]'(by omega))
      (s[4 * c + 3]'(by omega)))[i.val % 4]'(by omega)

theorem DenS.mixColumns {w : Nat → Bool} {s : SB} {S : State} (hs : DenS w s S) :
    DenS w (mixColumnsB s) (mixColumns S) := fun i hi => by
  simp only [mixColumnsB, PqTlsn.Spec.Aes.mixColumns, Vector.getElem_ofFn]
  exact mixColumnB_den (hs _ _) (hs _ _) (hs _ _) (hs _ _) _ _

def addRoundKeyB (s k : SB) : SB := Vector.ofFn fun i => xorB s[i] k[i]

theorem DenS.addRoundKey {w : Nat → Bool} {s k : SB} {S K : State} (hs : DenS w s S) (hk : DenS w k K) :
    DenS w (addRoundKeyB s k) (addRoundKey S K) := fun i hi => by
  simp only [addRoundKeyB, PqTlsn.Spec.Aes.addRoundKey, Vector.getElem_ofFn]
  exact (hs i hi).xor (hk i hi)

/-! ## Rounds and the cipher -/

/-- One round: `SubBytes`, `ShiftRows`, `MixColumns` (if `mix`), `AddRoundKey`, committed. -/
def roundB (mix : Bool) (s k : SB) : B SB := do
  let t ← subBytesB s
  let u := shiftRowsB t
  commitBytes (addRoundKeyB (if mix then mixColumnsB u else u) k)

theorem roundB_sound (mix : Bool) (s k : SB) (S K : State) :
    Sound (roundB mix s k) fun w t => DenS w s S → DenS w k K →
      DenS w t (addRoundKey (if mix then mixColumns (shiftRows (subBytes S)) else shiftRows (subBytes S)) K) := by
  unfold roundB
  refine Sound.bind (subBytesB_sound s S) fun t => (commitBytes_sound _
    (addRoundKey (if mix then mixColumns (shiftRows (subBytes S)) else shiftRows (subBytes S)) K)).mono ?_
  intro w u hu ht hs hk
  refine hu (DenS.addRoundKey ?_ hk)
  cases mix
  · exact (ht hs).shiftRows
  · exact (ht hs).shiftRows.mixColumns

/-- Rounds `j, j + 1, ..` with `MixColumns`, round keys `rk`. -/
def middleRoundsB (rk : Nat → SB) : Nat → Nat → SB → B SB
  | 0, _, s => pure s
  | n + 1, j, s => do
    let t ← roundB true s (rk j)
    middleRoundsB rk n (j + 1) t

theorem middleRoundsB_sound (rk : Nat → SB) (W : List PqTlsn.Spec.Aes.Word) :
    ∀ (n j : Nat) (s : SB) (S : State),
      Sound (middleRoundsB rk n j s) fun w t => (∀ i, i < j + n → DenS w (rk i) (roundKey W i)) → DenS w s S →
        DenS w t (middleRounds W n j S)
  | 0, _, _, _ => Sound.pure _ fun _ _ hs => hs
  | n + 1, j, s, S => by
    refine Sound.bind (roundB_sound true s (rk j) S (roundKey W j)) fun t =>
      (middleRoundsB_sound rk W n (j + 1) t (addRoundKey (mixColumns (shiftRows (subBytes S))) (roundKey W j))).mono ?_
    intro w u hu ht hrk hs
    exact hu (fun i hi => hrk i (by omega)) (ht hs (hrk j (by omega)))

def cipherB (nr : Nat) (rk : Nat → SB) (input : SB) : B SB := do
  let s ← commitBytes (addRoundKeyB input (rk 0))
  let s ← middleRoundsB rk (nr - 1) 1 s
  roundB false s (rk nr)

theorem cipherB_sound (nr : Nat) (rk : Nat → SB) (input : SB) (W : List PqTlsn.Spec.Aes.Word) (I : State) :
    Sound (cipherB nr rk input) fun w t => (∀ i, i ≤ nr → DenS w (rk i) (roundKey W i)) → DenS w input I →
      DenS w t (cipher nr W I) := by
  unfold cipherB
  refine Sound.bind (commitBytes_sound _ (addRoundKey I (roundKey W 0))) fun s => ?_
  refine Sound.bind (middleRoundsB_sound rk W (nr - 1) 1 s (addRoundKey I (roundKey W 0))) fun s' => ?_
  refine (roundB_sound false s' (rk nr) (middleRounds W (nr - 1) 1 (addRoundKey I (roundKey W 0)))
    (roundKey W nr)).mono ?_
  intro w t ht hs' hs hrk hin
  exact ht (hs' (fun i hi => hrk i (by omega)) (hs ((hin.addRoundKey (hrk 0 (Nat.zero_le _)))))) (hrk nr (Nat.le_refl _))

/-! ### Well-formedness of the cipher -/

theorem fresh_commitBytes {n : Nat} {v : Vector Byte n} {k : Nat} (hv : VBytesBelow k v) :
    Fresh (commitBytes v) k fun m y => VBytesBelow m y :=
  fresh_mapB commitV (fun x k hx => fresh_commitB x k hx) hv

theorem VBytesBelow.shiftRows {k : Nat} {s : SB} (h : VBytesBelow k s) : VBytesBelow k (shiftRowsB s) :=
  fun i hi => by simp only [shiftRowsB, Vector.getElem_ofFn]; exact h _ _

theorem VBytesBelow.mixColumns {k : Nat} {s : SB} (h : VBytesBelow k s) : VBytesBelow k (mixColumnsB s) :=
  fun i hi => by
    simp only [mixColumnsB, Vector.getElem_ofFn]
    have h0 := h (4 * (i / 4)) (by omega)
    have h1 := h (4 * (i / 4) + 1) (by omega)
    have h2 := h (4 * (i / 4) + 2) (by omega)
    have h3 := h (4 * (i / 4) + 3) (by omega)
    have : i % 4 = 0 ∨ i % 4 = 1 ∨ i % 4 = 2 ∨ i % 4 = 3 := by omega
    rcases this with hr | hr | hr | hr <;> simp only [hr, mixColumnB]
    · exact (((h0.xtime.xor (h1.xtime.xor h1)).xor h2).xor h3)
    · exact ((h0.xor h1.xtime).xor (h2.xtime.xor h2)).xor h3
    · exact ((h0.xor h1).xor h2.xtime).xor (h3.xtime.xor h3)
    · exact (((h0.xtime.xor h0).xor h1).xor h2).xor h3.xtime

theorem VBytesBelow.addRoundKey {k : Nat} {s t : SB} (hs : VBytesBelow k s) (ht : VBytesBelow k t) :
    VBytesBelow k (addRoundKeyB s t) := fun i hi => by
  simp only [addRoundKeyB, Vector.getElem_ofFn]; exact (hs i hi).xor (ht i hi)

theorem fresh_roundB (mix : Bool) {s t : SB} {k : Nat} (hs : VBytesBelow k s) (ht : VBytesBelow k t) :
    Fresh (roundB mix s t) k fun m y => VBytesBelow m y := by
  unfold roundB
  refine Fresh.bind (fresh_mapB sboxB (fun _ _ hx => fresh_sboxB hx) hs) fun u n hn hu => ?_
  refine fresh_commitBytes (VBytesBelow.addRoundKey ?_ (ht.mono hn))
  cases mix
  · exact hu.shiftRows
  · exact hu.shiftRows.mixColumns

theorem fresh_middleRoundsB (rk : Nat → SB) {k : Nat} (hrk : ∀ i, VBytesBelow k (rk i)) :
    ∀ (n j : Nat) {s : SB}, VBytesBelow k s → Fresh (middleRoundsB rk n j s) k fun m y => VBytesBelow m y
  | 0, _, _, hs => Fresh.pure _ fun _ hn => hs.mono hn
  | n + 1, j, _, hs => Fresh.bind (fresh_roundB true hs (hrk j)) fun _ _ hm ht =>
      fresh_middleRoundsB rk (fun i => (hrk i).mono hm) n (j + 1) ht

theorem fresh_cipherB (nr : Nat) (rk : Nat → SB) {input : SB} {k : Nat} (hrk : ∀ i, VBytesBelow k (rk i))
    (hin : VBytesBelow k input) : Fresh (cipherB nr rk input) k fun m y => VBytesBelow m y := by
  unfold cipherB
  refine Fresh.bind (fresh_commitBytes (hin.addRoundKey (hrk 0))) fun s n hn hs => ?_
  refine Fresh.bind ((fresh_middleRoundsB rk (fun i => (hrk i).mono hn) (nr - 1) 1 hs)) fun s' _ hm hs' => ?_
  exact fresh_roundB false hs' ((hrk nr).mono (by omega))

/-! ## The key schedule -/

abbrev WB := Vector Byte 4

def DenW (w : Nat → Bool) (x : WB) (v : PqTlsn.Spec.Aes.Word) : Prop := ∀ (r : Nat) (h : r < 4), DenB w x[r] v[r]

def WBelow (k : Nat) (x : WB) : Prop := ∀ (r : Nat) (h : r < 4), ByteBelow k x[r]

def zeroW : WB := #v[zeroB, zeroB, zeroB, zeroB]

theorem DenW.zero (w : Nat → Bool) : DenW w zeroW #v[0, 0, 0, 0] := fun r hr => by
  have : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases this with rfl | rfl | rfl | rfl <;> exact DenB.const w 0

theorem WBelow.zero (k : Nat) : WBelow k zeroW := fun r hr => by
  have : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases this with rfl | rfl | rfl | rfl <;> exact ByteBelow.const k 0

def rotWordB (x : WB) : WB := #v[x[1], x[2], x[3], x[0]]
def xorWordB (a b : WB) : WB := Vector.ofFn fun i => xorB a[i] b[i]
def rconB (j : Nat) : WB := #v[constB (rcon j), zeroB, zeroB, zeroB]

theorem DenW.rot {w : Nat → Bool} {x : WB} {v : PqTlsn.Spec.Aes.Word} (h : DenW w x v) : DenW w (rotWordB x) (rotWord v) :=
  fun r hr => by
    have : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
    rcases this with rfl | rfl | rfl | rfl
    · exact h 1 (by decide)
    · exact h 2 (by decide)
    · exact h 3 (by decide)
    · exact h 0 (by decide)

theorem DenW.xor {w : Nat → Bool} {a b : WB} {u v : PqTlsn.Spec.Aes.Word} (ha : DenW w a u) (hb : DenW w b v) :
    DenW w (xorWordB a b) (xorWord u v) := fun r hr => by
  simp only [xorWordB, xorWord, Vector.getElem_ofFn]; exact (ha r hr).xor (hb r hr)

theorem DenW.rcon (w : Nat → Bool) (j : Nat) : DenW w (rconB j) #v[rcon j, 0, 0, 0] := fun r hr => by
  have : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases this with rfl | rfl | rfl | rfl
  · exact DenB.const w _
  all_goals exact DenB.const w 0

theorem WBelow.rot {k : Nat} {x : WB} (h : WBelow k x) : WBelow k (rotWordB x) := fun r hr => by
  have : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases this with rfl | rfl | rfl | rfl
  · exact h 1 (by decide)
  · exact h 2 (by decide)
  · exact h 3 (by decide)
  · exact h 0 (by decide)

theorem WBelow.xor {k : Nat} {a b : WB} (ha : WBelow k a) (hb : WBelow k b) : WBelow k (xorWordB a b) :=
  fun r hr => by simp only [xorWordB, Vector.getElem_ofFn]; exact (ha r hr).xor (hb r hr)

theorem WBelow.rcon (k j : Nat) : WBelow k (rconB j) := fun r hr => by
  have : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases this with rfl | rfl | rfl | rfl
  · exact ByteBelow.const k _
  all_goals exact ByteBelow.const k 0

theorem subWordB_sound (x : WB) (v : PqTlsn.Spec.Aes.Word) :
    Sound (mapB sboxB x) fun w y => DenW w x v → DenW w y (subWord v) :=
  (mapB_sound sboxB (fun x w y => ∀ u, DenB w x u → DenB w y (sbox u))
    (fun x _ _ hall u => sboxB_sound x u _ _ hall) x).mono fun w y h hx r hr => by
      simp only [subWord, Vector.getElem_map]; exact h r hr _ (hx r hr)

/-- `SubWord(RotWord(prev)) ⊕ Rcon[j]`. -/
def subRotRconB (prev : WB) (j : Nat) : B WB := do
  let t ← mapB sboxB (rotWordB prev)
  pure (xorWordB t (rconB j))

theorem fresh_subRotRconB {p : WB} {k : Nat} (j : Nat) (hp : WBelow k p) :
    Fresh (subRotRconB p j) k fun m y => WBelow m y := by
  unfold subRotRconB
  refine Fresh.bind ((fresh_mapB sboxB (fun _ _ h => fresh_sboxB h) (v := rotWordB p) (k := k)
    (fun r hr => hp.rot r hr))) fun t n _ ht => Fresh.pure _ fun n' hn' => ?_
  exact WBelow.xor (fun r hr => (ht r hr).mono hn') (WBelow.rcon _ _)

/-- Lines 8-14 of Algorithm 2, the new word committed. -/
def nextWordB (nk i : Nat) (prev back : WB) : B WB := do
  let temp ←
    if i % nk = 0 then subRotRconB prev (i / nk)
    else if 6 < nk ∧ i % nk = 4 then mapB sboxB prev
    else pure prev
  commitBytes (xorWordB back temp)

theorem commitWord_sound (x : WB) (v : PqTlsn.Spec.Aes.Word) :
    Sound (commitBytes x) fun w y => DenW w x v → DenW w y v :=
  (mapB_sound commitV (fun x w y => ∀ u, DenB w x u → DenB w y u)
    (fun x => (commitV_sound x).mono fun w y hy u hx i hi => by rw [hy i hi]; exact hx i hi) x).mono
    fun w y h hx r hr => h r hr _ (hx r hr)

theorem nextWordB_sound (nk i : Nat) (p b : WB) (P Bk : PqTlsn.Spec.Aes.Word) :
    Sound (nextWordB nk i p b) fun w y => DenW w p P → DenW w b Bk → DenW w y (nextWord nk i P Bk) := by
  unfold nextWordB nextWord
  by_cases h1 : i % nk = 0
  · simp only [h1, if_true]
    unfold subRotRconB
    refine Sound.bind (Sound.bind (subWordB_sound (rotWordB p) (rotWord P)) fun t =>
      Sound.pure (P := fun w t' => (DenW w (rotWordB p) (rotWord P) → DenW w t (subWord (rotWord P))) →
        DenW w p P → DenW w t' (xorWord (subWord (rotWord P)) #v[rcon (i / nk), 0, 0, 0])) _ ?_) fun t => ?_
    · intro w ht hp; exact (ht hp.rot).xor (DenW.rcon w _)
    · exact (commitWord_sound _ _).mono fun w y hy ht hp hb => hy (hb.xor (ht hp))
  · by_cases h2 : 6 < nk ∧ i % nk = 4
    · simp only [h1, h2, if_true, if_false]
      refine Sound.bind (subWordB_sound p P) fun t => ?_
      exact (commitWord_sound _ _).mono fun w y hy ht hp hb => hy (hb.xor (ht hp))
    · simp only [h1, h2, if_false]
      refine Sound.bind (Sound.pure (P := fun w t => DenW w p P → DenW w t P) p fun _ h => h) fun t => ?_
      exact (commitWord_sound _ _).mono fun w y hy ht hp hb => hy (hb.xor (ht hp))

theorem fresh_nextWordB (nk i : Nat) {p b : WB} {k : Nat} (hp : WBelow k p) (hb : WBelow k b) :
    Fresh (nextWordB nk i p b) k fun m y => WBelow m y := by
  unfold nextWordB
  have hs : ∀ (x : WB) (k : Nat), WBelow k x → Fresh (mapB sboxB x) k fun m y => WBelow m y :=
    fun x k hx => (fresh_mapB sboxB (fun _ _ h => fresh_sboxB h) (fun r hr => hx r hr)).mono fun _ _ h r hr => h r hr
  have hc : ∀ (x : WB) (k : Nat), WBelow k x → Fresh (commitBytes x) k fun m y => WBelow m y :=
    fun x k hx => (fresh_commitBytes (fun r hr => hx r hr)).mono fun _ _ h r hr => h r hr
  by_cases h1 : i % nk = 0
  · simp only [h1, if_true]
    exact Fresh.bind (fresh_subRotRconB _ hp) fun t n hn ht => hc _ _ (WBelow.xor (fun r hr => (hb r hr).mono hn) ht)
  · by_cases h2 : 6 < nk ∧ i % nk = 4
    · simp only [h1, h2, if_true, if_false]
      exact Fresh.bind (hs _ _ hp) fun t n hn ht => hc _ _ (WBelow.xor (fun r hr => (hb r hr).mono hn) ht)
    · simp only [h1, h2, if_false]
      exact Fresh.bind (Fresh.pure (V := fun n t => WBelow n t) p fun n hn r hr => (hp r hr).mono hn)
        fun t n hn ht => hc _ _ (WBelow.xor (fun r hr => (hb r hr).mono hn) ht)

/-- The words of the schedule, as forms, agree with the specification's word list. -/
def DenWL (w : Nat → Bool) (ws : List WB) (W : List PqTlsn.Spec.Aes.Word) : Prop :=
  ws.length = W.length ∧ ∀ (i : Nat) (h1 : i < ws.length) (h2 : i < W.length), DenW w ws[i] W[i]

theorem DenWL.getD {w : Nat → Bool} {ws : List WB} {W : List PqTlsn.Spec.Aes.Word} (h : DenWL w ws W) (i : Nat) :
    DenW w (ws.getD i zeroW) (W.getD i #v[0, 0, 0, 0]) := by
  simp only [List.getD_eq_getElem?_getD]
  by_cases hi : i < ws.length
  · rw [List.getElem?_eq_getElem hi, List.getElem?_eq_getElem (h.1 ▸ hi)]
    exact h.2 i hi (h.1 ▸ hi)
  · rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by rw [← h.1]; omega)]
    exact DenW.zero w

theorem DenWL.append {w : Nat → Bool} {ws : List WB} {W : List PqTlsn.Spec.Aes.Word} {x : WB}
    {X : PqTlsn.Spec.Aes.Word} (h : DenWL w ws W) (hx : DenW w x X) : DenWL w (ws ++ [x]) (W ++ [X]) := by
  refine ⟨by simp [h.1], fun i h1 h2 => ?_⟩
  by_cases hi : i < ws.length
  · rw [List.getElem_append_left hi, List.getElem_append_left (h.1 ▸ hi)]; exact h.2 i hi _
  · have e1 : i = ws.length := by simp at h1; omega
    subst e1
    simp only [List.getElem_append_right (Nat.le_refl _), Nat.sub_self, List.getElem_cons_zero]
    simpa [h.1] using hx

def expandFromB (nk : Nat) : Nat → Nat → List WB → B (List WB)
  | 0, _, ws => pure ws
  | count + 1, i, ws => do
    let nw ← nextWordB nk i (ws.getD (i - 1) zeroW) (ws.getD (i - nk) zeroW)
    expandFromB nk count (i + 1) (ws ++ [nw])

theorem expandFromB_sound (nk : Nat) : ∀ (count i : Nat) (ws : List WB) (W : List PqTlsn.Spec.Aes.Word),
    Sound (expandFromB nk count i ws) fun w out => DenWL w ws W → DenWL w out (expandFrom nk count i W)
  | 0, _, _, _ => Sound.pure _ fun _ h => h
  | count + 1, i, ws, W => by
    refine Sound.bind (nextWordB_sound nk i (ws.getD (i - 1) zeroW) (ws.getD (i - nk) zeroW)
      (W.getD (i - 1) #v[0, 0, 0, 0]) (W.getD (i - nk) #v[0, 0, 0, 0])) fun nw =>
      (expandFromB_sound nk count (i + 1) _ (W ++ [nextWord nk i (W.getD (i - 1) #v[0, 0, 0, 0])
        (W.getD (i - nk) #v[0, 0, 0, 0])])).mono ?_
    intro w out hout hnw hws
    exact hout (hws.append (hnw (hws.getD _) (hws.getD _)))

def WLBelow (k : Nat) (ws : List WB) : Prop := ∀ x ∈ ws, WBelow k x

theorem WLBelow.getD {k : Nat} {ws : List WB} (h : WLBelow k ws) (i : Nat) : WBelow k (ws.getD i zeroW) := by
  simp only [List.getD_eq_getElem?_getD]
  cases hg : ws[i]? with
  | none => exact WBelow.zero k
  | some x => exact h x (List.mem_of_getElem? hg)

theorem fresh_expandFromB (nk : Nat) : ∀ (count i : Nat) {ws : List WB} {k : Nat}, WLBelow k ws →
    Fresh (expandFromB nk count i ws) k fun m out => WLBelow m out
  | 0, _, _, _, h => Fresh.pure _ fun _ hn x hx r hr => ((h x hx) r hr).mono hn
  | count + 1, i, ws, _, h => Fresh.bind (fresh_nextWordB nk i (h.getD _) (h.getD _)) fun nw n hn hnw =>
      fresh_expandFromB nk count (i + 1) fun x hx => by
        rcases List.mem_append.mp hx with hx | hx
        · exact fun r hr => ((h x hx) r hr).mono hn
        · rw [List.mem_singleton.mp hx]; exact hnw

/-! ## The emitted circuits -/

/-- Key byte `q` on input wires `8 q .. 8 q + 7`. -/
def keyByteB (q : Nat) : Byte := Vector.ofFn fun b => Lin.wire (8 * q + b.val)

def keyWordsB (nk : Nat) : List WB :=
  (List.range nk).map fun i => #v[keyByteB (4 * i), keyByteB (4 * i + 1), keyByteB (4 * i + 2), keyByteB (4 * i + 3)]

def expandRaw (nk nr : Nat) : Circuit :=
  circuit (32 * nk) (expandFromB nk (4 * (nr + 1) - nk) nk (keyWordsB nk))
    fun ws => (ws.flatMap fun x => x.toList).flatMap fun y => y.toList

/-- FIPS 197 `KeyExpansion` for `Nk = nk`, `Nr = nr`. -/
def expandCircuit (nk nr : Nat) : Circuit := (expandRaw nk nr).norm

theorem keyWordsB_below (nk : Nat) : WLBelow (32 * nk) (keyWordsB nk) := by
  intro x hx r hr b hb
  simp only [keyWordsB, List.mem_map, List.mem_range] at hx
  obtain ⟨i, hi, rfl⟩ := hx
  have : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases this with rfl | rfl | rfl | rfl <;>
    simp only [keyByteB, Vector.getElem_ofFn, Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true,
      decide_eq_true_eq, Vector.getElem_mk, List.getElem_toArray, List.getElem_cons_zero, List.getElem_cons_succ] <;> omega

theorem expandRaw_wf (nk nr : Nat) : (expandRaw nk nr).Wf = true :=
  Fresh.wf (fresh_expandFromB nk _ nk (keyWordsB_below nk)) _

theorem expandCircuit_wf (nk nr : Nat) : (expandCircuit nk nr).Wf = true := Circuit.wf_norm (expandRaw_wf nk nr)

/-- The input bits for a key: bit `b` of byte `q` at `8 q + b`. -/
def keyInput (key : List UInt8) (t : Nat) : Bool := (key.getD (t / 8) 0).toBitVec.getLsbD (t % 8)

theorem keyWordsB_den (nk : Nat) (key : List UInt8) (w : Nat → Bool)
    (hw : ∀ t, t < 32 * nk → w t = keyInput key t) : DenWL w (keyWordsB nk) (keyWords key nk) := by
  refine ⟨by simp [keyWordsB, keyWords], fun i h1 h2 => ?_⟩
  simp only [keyWordsB, keyWords, List.getElem_map, List.getElem_range]
  simp only [keyWordsB, List.length_map, List.length_range] at h1
  have byte : ∀ q, q < 4 * nk → DenB w (keyByteB q) (key.getD q 0) := fun q hq b hb => by
    simp only [keyByteB, Vector.getElem_ofFn, Lin.val_wire]
    rw [hw _ (by omega), keyInput, show (8 * q + b) / 8 = q by omega, show (8 * q + b) % 8 = b by omega]
  intro r hr
  have : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases this with rfl | rfl | rfl | rfl
  · exact byte _ (by omega)
  · exact byte _ (by omega)
  · exact byte _ (by omega)
  · exact byte _ (by omega)

theorem flatMap_getD_vecG {α : Type} {n : Nat} (l : List (Vector α n)) (d : Vector α n) (e : α)
    (hd : ∀ (j : Nat) (h : j < n), d[j] = e) (i j : Nat) (hj : j < n) :
    (l.flatMap fun x => x.toList).getD (n * i + j) e = (l.getD i d)[j] := by
  induction l generalizing i with
  | nil => simp [hd j hj]
  | cons x l ih =>
    rw [List.flatMap_cons]
    cases i with
    | zero =>
      simp only [List.getD_eq_getElem?_getD, Nat.mul_zero, Nat.zero_add,
        List.getElem?_append_left (show j < x.toList.length by simpa using hj)]
      simp [hj]
    | succ i =>
      simp only [List.getD_eq_getElem?_getD, List.getElem?_append_right
        (show x.toList.length ≤ n * (i + 1) + j by simp; rw [Nat.mul_succ]; omega)]
      have := ih i
      simp only [List.getD_eq_getElem?_getD] at this
      rw [show n * (i + 1) + j - x.toList.length = n * i + j by simp; rw [Nat.mul_succ]; omega, this]
      simp

/-- **The emitted key-expansion circuit computes FIPS 197 `KeyExpansion`.** Evaluating the rows
of `expandCircuit nk nr` from the bits of `key`, output `32 i + 8 r + b` is bit `b` of byte `r` of
word `w[i]`. -/
theorem expand_circuit_eval (nk nr : Nat) (key : List UInt8) (i r b : Nat) (hr : r < 4) (hb : b < 8) :
    ((expandCircuit nk nr).outputs.getD (32 * i + 8 * r + b) (Lin.const false)).val
        ((expandCircuit nk nr).eval (keyInput key)) =
      (((keyExpansion key nk nr).getD i #v[0, 0, 0, 0])[r]'hr).toBitVec.getLsbD b := by
  rw [expandCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hsat := (expandRaw nk nr).eval_sat (expandRaw_wf nk nr) (keyInput key)
  have hin := keyWordsB_den nk key ((expandRaw nk nr).eval (keyInput key))
    fun t ht => (expandRaw nk nr).eval_input (expandRaw_wf nk nr) _ t ht
  have h := (expandFromB_sound nk (4 * (nr + 1) - nk) nk (keyWordsB nk) (keyWords key nk)).circuit
    (32 * nk) _ _ hsat hin
  show (((((expandFromB nk (4 * (nr + 1) - nk) nk (keyWordsB nk)).run (32 * nk)).val.flatMap
    fun x => x.toList).flatMap fun y => y.toList).getD (32 * i + 8 * r + b) (Lin.const false)).val _ = _
  rw [show 32 * i + 8 * r + b = 8 * (4 * i + r) + b by omega,
    flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB, constB]) _ b hb,
    flatMap_getD_vecG _ zeroW zeroB (fun j hj => by
      have : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 := by omega
      rcases this with rfl | rfl | rfl | rfl <;> rfl) i r hr]
  exact (h.getD i) r hr b hb

/-- Round key `j` on input wires `128 j + 8 i + b` for `j ≤ nr` (zero beyond). -/
def rkB (nr j : Nat) : SB :=
  if j ≤ nr then Vector.ofFn fun i : Fin 16 => Vector.ofFn fun b : Fin 8 => Lin.wire (128 * j + 8 * i.val + b.val)
  else Vector.ofFn fun _ => zeroB

/-- The input block on wires `128 (nr + 1) + 8 i + b`. -/
def inB (nr : Nat) : SB := Vector.ofFn fun i : Fin 16 => Vector.ofFn fun b : Fin 8 => Lin.wire (128 * (nr + 1) + 8 * i.val + b.val)

def cipherRaw (nr : Nat) : Circuit :=
  circuit (128 * (nr + 2)) (cipherB nr (rkB nr) (inB nr)) fun s => s.toList.flatMap fun x => x.toList

theorem circuit_outputs {α : Type} (inputs : Nat) (act : B α) (outs : α → List Lin) :
    (circuit inputs act outs).outputs = outs (act.run inputs).val := rfl

/-- FIPS 197 `Cipher` with `Nr = nr` and the round keys as inputs. -/
def cipherCircuit (nr : Nat) : Circuit := (cipherRaw nr).norm

theorem rkB_below (nr j : Nat) : VBytesBelow (128 * (nr + 2)) (rkB nr j) := fun i hi b hb => by
  unfold rkB
  split
  · simp only [Vector.getElem_ofFn, Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true,
      decide_eq_true_eq]; omega
  · simp only [Vector.getElem_ofFn]; exact ByteBelow.const _ 0 b hb

theorem inB_below (nr : Nat) : VBytesBelow (128 * (nr + 2)) (inB nr) := fun i hi b hb => by
  simp only [inB, Vector.getElem_ofFn, Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true,
    decide_eq_true_eq]; omega

theorem cipherRaw_wf (nr : Nat) : (cipherRaw nr).Wf = true :=
  Fresh.wf (fresh_cipherB nr (rkB nr) (rkB_below nr) (inB_below nr)) _

theorem cipherCircuit_wf (nr : Nat) : (cipherCircuit nr).Wf = true := Circuit.wf_norm (cipherRaw_wf nr)

/-- The input bits for round keys `roundKey W 0 .. roundKey W nr` and the input block `I`. -/
def cipherInput (nr : Nat) (W : List PqTlsn.Spec.Aes.Word) (I : State) (t : Nat) : Bool :=
  if t < 128 * (nr + 1) then ((roundKey W (t / 128))[(t % 128) / 8]'(by omega)).toBitVec.getLsbD (t % 8)
  else if h : t < 128 * (nr + 2) then (I[(t - 128 * (nr + 1)) / 8]'(by omega)).toBitVec.getLsbD (t % 8)
  else false

/-- The round-key part of `cipherInput` is the key schedule in the expansion circuit's output
order: input `t` is bit `t % 8` of byte `(t % 32) / 8` of word `t / 32`. -/
theorem cipherInput_schedule (nr : Nat) (W : List PqTlsn.Spec.Aes.Word) (I : State) (t : Nat)
    (ht : t < 128 * (nr + 1)) :
    cipherInput nr W I t = ((W.getD (t / 32) #v[0, 0, 0, 0])[(t % 32) / 8]'(by omega)).toBitVec.getLsbD (t % 8) := by
  simp only [cipherInput, ht, ite_true, roundKey, Vector.getElem_ofFn]
  simp only [show 4 * (t / 128) + t % 128 / 8 / 4 = t / 32 by omega, show t % 128 / 8 % 4 = t % 32 / 8 by omega]

theorem cipher_inputs_den (nr : Nat) (W : List PqTlsn.Spec.Aes.Word) (I : State) (w : Nat → Bool)
    (hw : ∀ t, t < 128 * (nr + 2) → w t = cipherInput nr W I t) :
    (∀ j, j ≤ nr → DenS w (rkB nr j) (roundKey W j)) ∧ DenS w (inB nr) I := by
  constructor
  · intro j hj i hi b hb
    simp only [rkB, hj, ite_true, Vector.getElem_ofFn, Lin.val_wire]
    rw [hw _ (by omega)]
    simp only [cipherInput, show 128 * j + 8 * i + b < 128 * (nr + 1) by omega, ite_true]
    have e1 : (128 * j + 8 * i + b) / 128 = j := by omega
    have e2 : (128 * j + 8 * i + b) % 128 / 8 = i := by omega
    have e3 : (128 * j + 8 * i + b) % 8 = b := by omega
    simp only [e1, e2, e3]
  · intro i hi b hb
    simp only [inB, Vector.getElem_ofFn, Lin.val_wire]
    rw [hw _ (by omega)]
    simp only [cipherInput, show ¬ 128 * (nr + 1) + 8 * i + b < 128 * (nr + 1) by omega, ite_false,
      show 128 * (nr + 1) + 8 * i + b < 128 * (nr + 2) by omega, dite_true]
    have e2 : (128 * (nr + 1) + 8 * i + b - 128 * (nr + 1)) / 8 = i := by omega
    have e3 : (128 * (nr + 1) + 8 * i + b) % 8 = b := by omega
    simp only [e2, e3]

/-- **The emitted cipher circuit computes FIPS 197 `Cipher`.** Evaluating the rows of
`cipherCircuit nr` from the bits of round keys `roundKey W 0 .. roundKey W nr` and the block `I`,
output `8 i + b` is bit `b` of byte `i` of `cipher nr W I`. With `W = keyExpansion key nk nr`
(`expand_circuit_eval`, `cipherInput_schedule`) this is `aes128` (`nk = 4`, `nr = 10`) and
`aes256` (`nk = 8`, `nr = 14`). -/
theorem cipher_circuit_eval (nr : Nat) (W : List PqTlsn.Spec.Aes.Word) (I : State) (i : Nat) (hi : i < 16)
    (b : Nat) (hb : b < 8) :
    ((cipherCircuit nr).outputs.getD (8 * i + b) (Lin.const false)).val ((cipherCircuit nr).eval (cipherInput nr W I)) =
      (cipher nr W I)[i].toBitVec.getLsbD b := by
  rw [cipherCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hsat := (cipherRaw nr).eval_sat (cipherRaw_wf nr) (cipherInput nr W I)
  have hin := cipher_inputs_den nr W I ((cipherRaw nr).eval (cipherInput nr W I))
    fun t ht => (cipherRaw nr).eval_input (cipherRaw_wf nr) _ t ht
  have h := (cipherB_sound nr (rkB nr) (inB nr) W I).circuit (128 * (nr + 2)) _ _ hsat hin.1 hin.2
  rw [cipherRaw, circuit_outputs]
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB, constB]) i b hb]
  have e : ((cipherB nr (rkB nr) (inB nr)).run (128 * (nr + 2))).val.toList.getD i zeroB =
      ((cipherB nr (rkB nr) (inB nr)).run (128 * (nr + 2))).val[i] := by
    simp [List.getD_eq_getElem?_getD, hi]
  rw [e]
  exact h i hi b hb

end PqTlsn.Circuit.Aes
