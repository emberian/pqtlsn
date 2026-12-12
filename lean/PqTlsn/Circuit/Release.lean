import PqTlsn.Circuit.AppStage
import PqTlsn.Circuit.Aes

/-! # `PqTlsn.Circuit.Release` — the release of the server traffic secret

The application stage (`session::application_stage`) ends with programs on `SATS_0`, the
prover's pad `P` and salt, and the seats' coefficient strings:

* `maskProg hl`: `SATS_0 ⊕ P`, the release of a session with one seat (every session on the
  Solana path). The seat signs and posts it; the program XORs it with the pad the prover posted
  and checks the result against the session's SATS commitment. `mask_eval`.
* `releaseProg hl`: the Shamir shares of `SATS_0 ⊕ P` over `GF(2^8)` (bytewise, the AES
  polynomial), for the sixteen points `1 .. 16`, of the polynomial whose constant term is
  `SATS_0 ⊕ P` and whose fifteen further coefficients are the coefficient strings. A session with
  threshold `t` feeds zero for the coefficients `t .. 15`, so its polynomial has degree `t - 1`,
  and takes the first `seats` shares. No AND: multiplication by a constant is linear over `GF(2)`
  (`gmul_bit`). `release_eval`.
* `padCommitProg hl`: `Keccak-256("pqtlsn/pad" ‖ P ‖ salt)` (`0x01` padding, as `sol_keccak256`
  computes it). Under chain-ordered release the prover posts `P` and the salt with its response
  commitment and the Solana program checks them against this output, which the seats sign;
  reconstruction is then the seats' shares combined, XOR `P`. `padCommit_eval`.
* `maskedCommitProg hl`: `Keccak-256("pqtlsn/masked" ‖ M)` of the one seat's release
  `M = SATS_0 ⊕ P`. Under sealed release it replaces the pad commitment: the prover never posts `P`
  (it seals it to a recipient), and the Solana program checks the seat's `M` against this output.
  `maskedCommit_eval`. -/

namespace PqTlsn.Circuit.Release

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf
open PqTlsn.Spec.Aes (xtime gmul)
open PqTlsn.Spec.Keccak
open PqTlsn.Circuit.AppStage (kP kP_sound pfresh_kP)

set_option autoImplicit false

/-! ## `GF(2^8)`: multiplication is linear in its first argument -/

theorem u8_ext {a b : UInt8} (h : ∀ i, i < 8 → a.toBitVec.getLsbD i = b.toBitVec.getLsbD i) : a = b :=
  UInt8.toBitVec_inj.mp (BitVec.eq_of_getLsbD_eq h)

theorem xtime_bit (z : UInt8) (i : Nat) (hi : i < 8) : (xtime z).toBitVec.getLsbD i =
    ((if i = 0 then false else z.toBitVec.getLsbD (i - 1)) ^^
      ((0x1b : UInt8).toBitVec.getLsbD i && z.toBitVec.getLsbD 7)) := by
  have h := PqTlsn.Circuit.Aes.xtime_bits _ z.toNat_lt i hi
  rwa [UInt8.ofNat_toNat] at h

theorem xtime_xor (u v : UInt8) : xtime (u ^^^ v) = xtime u ^^^ xtime v := by
  apply u8_ext
  intro i hi
  rw [UInt8.toBitVec_xor, BitVec.getLsbD_xor, xtime_bit _ _ hi, xtime_bit _ _ hi, xtime_bit _ _ hi]
  simp only [UInt8.toBitVec_xor, BitVec.getLsbD_xor]
  split <;> cases u.toBitVec.getLsbD (i - 1) <;> cases v.toBitVec.getLsbD (i - 1) <;>
    cases u.toBitVec.getLsbD 7 <;> cases v.toBitVec.getLsbD 7 <;> cases (0x1b : UInt8).toBitVec.getLsbD i <;> rfl

theorem xor4 (a b c d : UInt8) : (a ^^^ b) ^^^ (c ^^^ d) = (a ^^^ c) ^^^ (b ^^^ d) := by
  apply u8_ext
  intro i _
  simp only [UInt8.toBitVec_xor, BitVec.getLsbD_xor]
  cases a.toBitVec.getLsbD i <;> cases b.toBitVec.getLsbD i <;> cases c.toBitVec.getLsbD i <;>
    cases d.toBitVec.getLsbD i <;> rfl

/-- One step of `gmul`'s shift and add. -/
def gstep (b : UInt8) (acc : UInt8 × UInt8) (i : Nat) : UInt8 × UInt8 :=
  (if (b >>> i.toUInt8) &&& 1 = 0 then acc.1 else acc.1 ^^^ acc.2, xtime acc.2)

theorem gmul_fold (a b : UInt8) : gmul a b = ((List.range 8).foldl (gstep b) (0, a)).1 := rfl

theorem fold_xor (b : UInt8) : ∀ (l : List Nat) (p q : UInt8 × UInt8),
    l.foldl (gstep b) (p.1 ^^^ q.1, p.2 ^^^ q.2) =
      ((l.foldl (gstep b) p).1 ^^^ (l.foldl (gstep b) q).1, (l.foldl (gstep b) p).2 ^^^ (l.foldl (gstep b) q).2)
  | [], _, _ => rfl
  | i :: l, p, q => by
    have h : gstep b (p.1 ^^^ q.1, p.2 ^^^ q.2) i =
        ((gstep b p i).1 ^^^ (gstep b q i).1, (gstep b p i).2 ^^^ (gstep b q i).2) := by
      unfold gstep
      split <;> simp only [xtime_xor, xor4]
    simp only [List.foldl_cons, h]
    exact fold_xor b l _ _

theorem gmul_xor (a₁ a₂ b : UInt8) : gmul (a₁ ^^^ a₂) b = gmul a₁ b ^^^ gmul a₂ b := by
  have e : ((0 : UInt8), a₁ ^^^ a₂) =
      (((0 : UInt8), a₁).1 ^^^ ((0 : UInt8), a₂).1, ((0 : UInt8), a₁).2 ^^^ ((0 : UInt8), a₂).2) :=
    Prod.ext (by show (0 : UInt8) = 0 ^^^ 0; decide) rfl
  rw [gmul_fold, gmul_fold, gmul_fold, e, fold_xor]

theorem fold_zero (b : UInt8) : ∀ l : List Nat, l.foldl (gstep b) ((0 : UInt8), (0 : UInt8)) = (0, 0)
  | [] => rfl
  | i :: l => by
    have h : gstep b (0, 0) i = (0, 0) := by
      have hx : xtime 0 = 0 := by decide
      have h0 : (0 : UInt8) ^^^ 0 = 0 := by decide
      unfold gstep
      rw [hx, h0]
      simp
    simp only [List.foldl_cons, h]
    exact fold_zero b l

theorem gmul_zero (b : UInt8) : gmul 0 b = 0 := by
  rw [gmul_fold, fold_zero]

/-- `a` as the XOR of its bits `2^i` over the listed positions. -/
def bitsum (a : UInt8) : List (Fin 8) → UInt8
  | [] => 0
  | i :: l => (if a.toBitVec.getLsbD i.val then (1 : UInt8) <<< UInt8.ofNat i.val else 0) ^^^ bitsum a l

theorem bitsum_eq : ∀ n, n < 256 → bitsum (UInt8.ofNat n) (List.finRange 8) = UInt8.ofNat n := by
  decide +kernel

/-- XOR of a list of bits. -/
def xorL : List Bool → Bool
  | [] => false
  | x :: xs => x ^^ xorL xs

theorem gmul_bitsum_bit (a b : UInt8) (r : Nat) : ∀ l : List (Fin 8),
    (gmul (bitsum a l) b).toBitVec.getLsbD r =
      xorL (l.map fun i => a.toBitVec.getLsbD i.val && (gmul ((1 : UInt8) <<< UInt8.ofNat i.val) b).toBitVec.getLsbD r)
  | [] => by simp [bitsum, xorL, gmul_zero]
  | i :: l => by
    simp only [bitsum, gmul_xor, UInt8.toBitVec_xor, BitVec.getLsbD_xor, List.map_cons, xorL, gmul_bitsum_bit a b r l]
    cases hb : a.toBitVec.getLsbD i.val <;>
      simp only [Bool.false_eq_true, ↓reduceIte, Bool.true_and, Bool.false_and, gmul_zero] <;> simp

/-- Bit `r` of `a · b` is the XOR, over the bits `i` of `a`, of bit `r` of `2^i · b`. -/
theorem gmul_bit (a b : UInt8) (r : Nat) :
    (gmul a b).toBitVec.getLsbD r =
      xorL ((List.finRange 8).map fun i =>
        a.toBitVec.getLsbD i.val && (gmul ((1 : UInt8) <<< UInt8.ofNat i.val) b).toBitVec.getLsbD r) := by
  have h := bitsum_eq a.toNat a.toNat_lt
  rw [UInt8.ofNat_toNat] at h
  calc (gmul a b).toBitVec.getLsbD r = (gmul (bitsum a (List.finRange 8)) b).toBitVec.getLsbD r := by rw [h]
    _ = _ := gmul_bitsum_bit a b r _

/-! ## Forms -/

/-- XOR of a list of forms. -/
def sumL : List Lin → Lin
  | [] => Lin.const false
  | l :: ls => l.add (sumL ls)

theorem sumL_val (w : Nat → Bool) : ∀ ls : List Lin, (sumL ls).val w = xorL (ls.map (·.val w))
  | [] => by simp [sumL, xorL]
  | l :: ls => by simp [sumL, xorL, sumL_val w ls]

theorem sumL_below {k : Nat} : ∀ ls : List Lin, (∀ l ∈ ls, l.below k = true) → (sumL ls).below k = true
  | [] => fun _ => rfl
  | l :: ls => fun h => Lin.below_add (h l (List.mem_cons_self ..)) (sumL_below ls fun m hm => h m (List.mem_cons_of_mem _ hm))

/-- The byte of forms `x` times the constant `K` in `GF(2^8)`: bit `r` is the XOR of the bits `i`
of `x` for which `2^i · K` has bit `r`. No AND. -/
def mulKB (x : Byte) (K : UInt8) : Byte := Vector.ofFn fun r : Fin 8 =>
  sumL ((List.finRange 8).map fun i =>
    if (gmul ((1 : UInt8) <<< UInt8.ofNat i.val) K).toBitVec.getLsbD r.val then x[i] else Lin.const false)

theorem BDen.mulK {w : Nat → Bool} {x : Byte} {v : UInt8} (hx : BDen w x v) (K : UInt8) :
    BDen w (mulKB x K) (gmul v K) := by
  intro r hr
  rw [gmul_bit v K r]
  simp only [mulKB, Vector.getElem_ofFn, sumL_val, List.map_map]
  congr 1
  apply List.map_congr_left
  intro i _
  cases hc : (gmul ((1 : UInt8) <<< UInt8.ofNat i.val) K).toBitVec.getLsbD r <;>
    simp only [Function.comp_apply, hc, Bool.false_eq_true, ↓reduceIte, Bool.and_false, Bool.and_true, Lin.val_const]
  simpa using hx i.val i.isLt

/-- XOR of two bytes of forms. -/
def xorBB (x y : Byte) : Byte := Vector.ofFn fun i => x[i].add y[i]

theorem BDen.xorBB {w : Nat → Bool} {x y : Byte} {u v : UInt8} (hx : BDen w x u) (hy : BDen w y v) :
    BDen w (xorBB x y) (u ^^^ v) := fun i h => by
  simp [Release.xorBB, hx i h, hy i h]

def ByteBelow (k : Nat) (x : Byte) : Prop := ∀ (i : Nat) (h : i < 8), x[i].below k = true

theorem ByteBelow.mulK {k : Nat} {x : Byte} (hx : ByteBelow k x) (K : UInt8) : ByteBelow k (mulKB x K) := by
  intro r hr
  simp only [mulKB, Vector.getElem_ofFn]
  refine sumL_below _ fun l hl => ?_
  simp only [List.mem_map] at hl
  obtain ⟨i, _, rfl⟩ := hl
  split
  · exact hx i.val i.isLt
  · rfl

theorem ByteBelow.xorBB {k : Nat} {x y : Byte} (hx : ByteBelow k x) (hy : ByteBelow k y) : ByteBelow k (xorBB x y) :=
  fun i h => by simp only [Release.xorBB, Vector.getElem_ofFn]; exact Lin.below_add (hx i h) (hy i h)

/-! ## The polynomial -/

/-- `x^k` in `GF(2^8)`. -/
def gpow (x : UInt8) : Nat → UInt8
  | 0 => 1
  | k + 1 => gmul (gpow x k) x

/-- `Σ_j a_j · x^(k + j)` over `as = a_0, a_1, ...`: with `k = 0`, the polynomial with the
coefficients `as` (constant term first) at `x`. -/
def polyFrom (x : UInt8) : Nat → List UInt8 → UInt8
  | _, [] => 0
  | k, a :: as => gmul a (gpow x k) ^^^ polyFrom x (k + 1) as

/-- `polyFrom` on bytes of forms. -/
def polyB (x : UInt8) : Nat → List Byte → Byte
  | _, [] => zeroB
  | k, a :: as => xorBB (mulKB a (gpow x k)) (polyB x (k + 1) as)

theorem polyB_den {w : Nat → Bool} (x : UInt8) : ∀ (k : Nat) (as : List Byte) (vs : List UInt8),
    BsDen w as vs → BDen w (polyB x k as) (polyFrom x k vs)
  | _, [], [], _ => by simpa [polyB, polyFrom] using BDen.zero w
  | _, [], _ :: _, h => absurd h.1 (by simp)
  | _, _ :: _, [], h => absurd h.1 (by simp)
  | k, a :: as, v :: vs, h => by
    simp only [polyB, polyFrom]
    have h0 : BDen w a v := by simpa using h.2 0 (by simp)
    have ht : BsDen w as vs :=
      ⟨by simpa using h.1, fun i hi => by simpa using h.2 (i + 1) (by simp at hi ⊢; omega)⟩
    exact BDen.xorBB (BDen.mulK h0 _) (polyB_den x (k + 1) as vs ht)

theorem polyB_below {k : Nat} (x : UInt8) : ∀ (j : Nat) (as : List Byte), (∀ a ∈ as, ByteBelow k a) →
    ByteBelow k (polyB x j as)
  | _, [], _ => fun i h => by simp [polyB, zeroB]
  | j, a :: as, h => (ByteBelow.mulK (h a (List.mem_cons_self ..)) _).xorBB
      (polyB_below x (j + 1) as fun b hb => h b (List.mem_cons_of_mem _ hb))

/-! ## The release program -/

/-- Shares computed: one per point `1 .. 16` (the sol-pqtlsn seat set holds at most sixteen). -/
def points : Nat := 16

/-- Coefficient strings beyond the constant term: thresholds up to `16`. -/
def coeffs : Nat := 15

/-- Input byte `t`: bit `b` at wire `8 t + b`. -/
def inB (t : Nat) : Byte := Vector.ofFn fun b : Fin 8 => Lin.wire (8 * t + b.val)

/-- **What a release computes.** Byte `m` of seat `j`'s share (the point `j + 1`): the polynomial
with constant term `S_m ⊕ P_m` and coefficients `C_{k hl + m}` (`k < 15`, coefficient `k + 1`),
evaluated at `j + 1` in `GF(2^8)`. -/
def shareByte (hl : Nat) (S P C : List UInt8) (j m : Nat) : UInt8 :=
  polyFrom (UInt8.ofNat (j + 1)) 0
    ((S.getD m 0 ^^^ P.getD m 0) :: (List.range coeffs).map fun k => C.getD (k * hl + m) 0)

/-- The sixteen shares of `S ⊕ P`, seat `j`'s at bytes `j hl .. j hl + hl - 1`. -/
def releaseSpec (hl : Nat) (S P C : List UInt8) : List UInt8 :=
  (List.range (points * hl)).map fun i => shareByte hl S P C (i / hl) (i % hl)

/-- The input bytes of share byte `m` at the point `x`: `S` at bytes `0 .. hl`, `P` at
`hl .. 2 hl`, coefficient `k + 1` at `(2 + k) hl .. (3 + k) hl`. -/
def releaseByte (hl : Nat) (j m : Nat) : Byte :=
  polyB (UInt8.ofNat (j + 1)) 0
    (xorBB (inB m) (inB (hl + m)) :: (List.range coeffs).map fun k => inB ((2 + k) * hl + m))

def releaseBytes (hl : Nat) : List Byte :=
  (List.range (points * hl)).map fun i => releaseByte hl (i / hl) (i % hl)

/-- `8 (2 + coeffs) hl` inputs, `points · hl` output bytes, no calls. -/
def releaseProg (hl : Nat) : Prog :=
  program (8 * ((2 + coeffs) * hl)) (pure (releaseBytes hl) : PB (List Byte)) fun d => d.flatMap fun x => x.toList

theorem releaseProg_wf (hl : Nat) : (releaseProg hl).Wf = true := rfl

theorem inB_den {w : Nat → Bool} {bs : List UInt8} (t : Nat)
    (hw : ∀ b, b < 8 → w (8 * t + b) = (bs.getD t 0).toBitVec.getLsbD b) : BDen w (inB t) (bs.getD t 0) := by
  intro b hb
  simp [inB, hw b hb]

/-- **The emitted release program.** Evaluating `releaseProg hl` from the bits of `S ‖ P ‖ C`
(`S`, `P` of `hl` bytes, `C` the fifteen coefficient strings of `hl` bytes each), output
`8 i + b` is bit `b` of byte `i` of `releaseSpec hl S P C`: seat `j`'s Shamir share of `S ⊕ P`. -/
theorem release_eval (hl : Nat) (S P C : List UInt8) (hS : S.length = hl) (hP : P.length = hl)
    (hC : C.length = coeffs * hl) :
    ∀ (i : Nat) (_ : i < points * hl) (b : Nat) (_ : b < 8),
      ((releaseProg hl).outputs.getD (8 * i + b) (Lin.const false)).val
          ((releaseProg hl).eval (bytesInput (S ++ P ++ C))) =
        ((releaseSpec hl S P C).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let X := S ++ P ++ C
  let w := (releaseProg hl).eval (bytesInput X)
  have hin : ∀ t, t < 8 * ((2 + coeffs) * hl) → w t = bytesInput X t :=
    fun t ht => (releaseProg hl).eval_input (releaseProg_wf hl) _ t ht
  have hpos : 0 < hl := by
    rcases Nat.eq_zero_or_pos hl with h | h
    · simp [h, points] at hi
    · exact h
  have hm : i % hl < hl := Nat.mod_lt _ hpos
  -- Input byte `t < (2 + coeffs) hl` denotes byte `t` of `X`.
  have hX : ∀ t, t < (2 + coeffs) * hl → BDen w (inB t) (X.getD t 0) := fun t ht =>
    inB_den t fun c hc => by
      rw [hin _ (by omega)]
      simp only [bytesInput, show (8 * t + c) / 8 = t by omega, show (8 * t + c) % 8 = c by omega]
  have hXS : X.getD (i % hl) 0 = S.getD (i % hl) 0 := by
    simp only [X, List.getD_eq_getElem?_getD, List.append_assoc, List.getElem?_append_left (show i % hl < S.length by omega)]
  have hXP : X.getD (hl + i % hl) 0 = P.getD (i % hl) 0 := by
    simp only [X, List.getD_eq_getElem?_getD, List.append_assoc,
      List.getElem?_append_right (show S.length ≤ hl + i % hl by omega), hS, Nat.add_sub_cancel_left,
      List.getElem?_append_left (show i % hl < P.length by omega)]
  have hXC : ∀ k, k < coeffs → X.getD ((2 + k) * hl + i % hl) 0 = C.getD (k * hl + i % hl) 0 := fun k hk => by
    simp only [X, List.getD_eq_getElem?_getD]
    rw [List.getElem?_append_right (by simp [hS, hP]; rw [Nat.add_mul]; omega)]
    simp only [List.length_append, hS, hP]
    rw [show (2 + k) * hl + i % hl - (hl + hl) = k * hl + i % hl by rw [Nat.add_mul]; omega]
  have hden : BsDen w (xorBB (inB (i % hl)) (inB (hl + i % hl)) :: (List.range coeffs).map fun k => inB ((2 + k) * hl + i % hl))
      ((S.getD (i % hl) 0 ^^^ P.getD (i % hl) 0) :: (List.range coeffs).map fun k => C.getD (k * hl + i % hl) 0) := by
    refine ⟨by simp, fun t ht => ?_⟩
    cases t with
    | zero =>
      simp only [List.getD_cons_zero]
      have h1 := hX (i % hl) (by rw [Nat.add_mul]; omega)
      have h2 := hX (hl + i % hl) (by rw [Nat.add_mul]; omega)
      rw [hXS] at h1
      rw [hXP] at h2
      exact BDen.xorBB h1 h2
    | succ k =>
      have hk : k < coeffs := by simpa using ht
      simp only [List.getD_eq_getElem?_getD, List.getElem?_cons_succ, List.getElem?_map, List.getElem?_range hk,
        Option.map_some, Option.getD_some]
      have h3 : (2 + k + 1) * hl ≤ (2 + coeffs) * hl := Nat.mul_le_mul_right _ (by omega)
      have h4 : (2 + k + 1) * hl = (2 + k) * hl + hl := by rw [Nat.add_mul, Nat.one_mul]
      have := hX ((2 + k) * hl + i % hl) (by omega)
      rwa [hXC k hk] at this
  show ((((pure (releaseBytes hl) : PB (List Byte)).run _).val.flatMap fun x => x.toList).getD (8 * i + b)
      (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  have e1 : (((pure (releaseBytes hl) : PB (List Byte)).run (8 * ((2 + coeffs) * hl))).val.getD i zeroB) =
      releaseByte hl (i / hl) (i % hl) := by
    show (releaseBytes hl).getD i zeroB = _
    simp [releaseBytes, List.getD_eq_getElem?_getD, List.getElem?_range hi]
  have e2 : (releaseSpec hl S P C).getD i 0 = shareByte hl S P C (i / hl) (i % hl) := by
    simp [releaseSpec, List.getD_eq_getElem?_getD, List.getElem?_range hi]
  rw [e1, e2]
  exact polyB_den _ 0 _ _ hden b hb

/-! ## The one-seat release -/

/-- Byte `m` of the one seat's release: `S_m ⊕ P_m` (`S` at input bytes `0 .. hl`, `P` at
`hl .. 2 hl`). -/
def maskBytes (hl : Nat) : List Byte :=
  (List.range hl).map fun m => xorBB (inB m) (inB (hl + m))

/-- `8 · 2 hl` inputs (`S`, then the pad `P`), `hl` output bytes, no calls. -/
def maskProg (hl : Nat) : Prog :=
  program (8 * (2 * hl)) (pure (maskBytes hl) : PB (List Byte)) fun d => d.flatMap fun x => x.toList

theorem maskProg_wf (hl : Nat) : (maskProg hl).Wf = true := rfl

/-- **The emitted one-seat release.** Evaluating `maskProg hl` from the bits of `S ‖ P` (`hl`
bytes each), output `8 i + b` is bit `b` of `S_i ⊕ P_i`: the masked secret the one seat signs
and posts, which the Solana program XORs with the posted pad `P` to recover `S`. -/
theorem mask_eval (hl : Nat) (S P : List UInt8) (hS : S.length = hl) (hP : P.length = hl) :
    ∀ (i : Nat) (_ : i < hl) (b : Nat) (_ : b < 8),
      ((maskProg hl).outputs.getD (8 * i + b) (Lin.const false)).val
          ((maskProg hl).eval (bytesInput (S ++ P))) =
        (S.getD i 0 ^^^ P.getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let X := S ++ P
  let w := (maskProg hl).eval (bytesInput X)
  have hin : ∀ t, t < 8 * (2 * hl) → w t = bytesInput X t :=
    fun t ht => (maskProg hl).eval_input (maskProg_wf hl) _ t ht
  have hX : ∀ t, t < 2 * hl → BDen w (inB t) (X.getD t 0) := fun t ht =>
    inB_den t fun c hc => by
      rw [hin _ (by omega)]
      simp only [bytesInput, show (8 * t + c) / 8 = t by omega, show (8 * t + c) % 8 = c by omega]
  have hXS : X.getD i 0 = S.getD i 0 := by
    simp only [X, List.getD_eq_getElem?_getD, List.getElem?_append_left (show i < S.length by omega)]
  have hXP : X.getD (hl + i) 0 = P.getD i 0 := by
    simp only [X, List.getD_eq_getElem?_getD, List.getElem?_append_right (show S.length ≤ hl + i by omega), hS,
      Nat.add_sub_cancel_left]
  have h1 := hX i (by omega)
  have h2 := hX (hl + i) (by omega)
  rw [hXS] at h1
  rw [hXP] at h2
  show ((((pure (maskBytes hl) : PB (List Byte)).run _).val.flatMap fun x => x.toList).getD (8 * i + b)
      (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  have e1 : (((pure (maskBytes hl) : PB (List Byte)).run (8 * (2 * hl))).val.getD i zeroB) =
      xorBB (inB i) (inB (hl + i)) := by
    show (maskBytes hl).getD i zeroB = _
    simp [maskBytes, List.getD_eq_getElem?_getD, List.getElem?_range hi]
  rw [e1]
  exact BDen.xorBB h1 h2 b hb

/-! ## The pad commitment -/

/-- `"pqtlsn/pad"`. -/
def padDomain : List UInt8 := [0x70, 0x71, 0x74, 0x6c, 0x73, 0x6e, 0x2f, 0x70, 0x61, 0x64]

/-- The Keccak-256 padding after `"pqtlsn/pad" ‖ P ‖ salt` (`10 + hl + 32` bytes). -/
def padPad (hl : Nat) : List UInt8 := [0x01] ++ List.replicate (134 - (10 + (hl + 32))) 0 ++ [0x80]

def padCommitP (hl : Nat) : PB (List Byte) := kP (constBytes padDomain ++ inBytes 0 (hl + 32) ++ constBytes (padPad hl))

theorem padCommitP_sound (hl : Nat) (hhl : hl ≤ 92) (Q : List UInt8) (hQ : Q.length = hl + 32) :
    PSound (padCommitP hl) fun w d => BsDen w (inBytes 0 (hl + 32)) Q → BsDen w d (keccak256 (padDomain ++ Q)) := by
  unfold padCommitP
  have hlen : (padDomain ++ Q).length = 10 + (hl + 32) := by simp [padDomain, hQ]; omega
  refine PSound.mono (kP_sound _ (padDomain ++ Q) (by omega)) fun w d h hs => h ?_
  have hblk := ((BsDen.const w padDomain).append hs).append (BsDen.const w (padPad hl))
  have e : keccak256Block (padDomain ++ Q) = padDomain ++ Q ++ padPad hl := by
    simp [keccak256Block, hlen, padPad, List.append_assoc]
  rw [e]
  exact hblk

theorem pfresh_padCommitP (hl : Nat) : PFresh (padCommitP hl) (8 * (hl + 32)) fun n d => BytesBelow n d :=
  pfresh_kP (((BytesBelow.const _ _).append (inBytes_below 0 (hl + 32) _ (by omega))).append (BytesBelow.const _ _))

/-- `8 (hl + 32)` inputs (`P`, then the salt), 32 output bytes. -/
def padCommitProg (hl : Nat) : Prog := program (8 * (hl + 32)) (padCommitP hl) fun d => d.flatMap fun x => x.toList

theorem padCommitProg_wf (hl : Nat) : (padCommitProg hl).Wf = true := PFresh.wf (pfresh_padCommitP hl) _

/-- **The emitted pad commitment.** For `hl ≤ 92`, evaluating `padCommitProg hl` from the bits of
`P ‖ salt` (`hl` and 32 bytes), output `8 i + b` is bit `b` of byte `i` of
`Keccak-256("pqtlsn/pad" ‖ P ‖ salt)`. -/
theorem padCommit_eval (hl : Nat) (hhl : hl ≤ 92) (P salt : List UInt8) (hP : P.length = hl) (hs : salt.length = 32) :
    ∀ (i : Nat) (_ : i < 32) (b : Nat) (_ : b < 8),
      ((padCommitProg hl).outputs.getD (8 * i + b) (Lin.const false)).val
          ((padCommitProg hl).eval (bytesInput (P ++ salt))) =
        ((keccak256 (padDomain ++ P ++ salt)).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let Q := P ++ salt
  have hQ : Q.length = hl + 32 := by simp [Q, hP, hs]
  let w := (padCommitProg hl).eval (bytesInput Q)
  have hin : ∀ t, t < 8 * (hl + 32) → w t = bytesInput Q t :=
    fun t ht => (padCommitProg hl).eval_input (padCommitProg_wf hl) _ t ht
  have hm := inBytes_den w 0 Q fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega]
  rw [hQ] at hm
  have h := (padCommitP_sound hl hhl Q hQ).program _ _ w ((padCommitProg hl).eval_sat (padCommitProg_wf hl) _) hm
  show ((((padCommitP hl).run _).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb, List.append_assoc]
  have hl : (keccak256 (padDomain ++ Q)).length = 32 := by simp [keccak256]
  exact h.2 i (by rw [h.1, hl]; exact hi) b hb

/-! ## The masked-secret commitment (a sealed answer)

Under sealed release the prover never posts its pad: the Solana program cannot open the seat's
`SATS_0 ⊕ P` against the SATS commitment, and checks it against this commitment instead. With the
masked secret fixed by it, a pad `P'` makes `masked ⊕ P'` open the SATS commitment only if
`P' = P`, so the recipient who decrypts the pad needs no pad commitment either. -/

/-- `"pqtlsn/masked"`. -/
def maskedDomain : List UInt8 := [0x70, 0x71, 0x74, 0x6c, 0x73, 0x6e, 0x2f, 0x6d, 0x61, 0x73, 0x6b, 0x65, 0x64]

/-- The Keccak-256 padding after `"pqtlsn/masked" ‖ M` (`13 + hl` bytes). -/
def maskedPad (hl : Nat) : List UInt8 := [0x01] ++ List.replicate (134 - (13 + hl)) 0 ++ [0x80]

def maskedCommitP (hl : Nat) : PB (List Byte) := kP (constBytes maskedDomain ++ inBytes 0 hl ++ constBytes (maskedPad hl))

theorem maskedCommitP_sound (hl : Nat) (hhl : hl ≤ 121) (M : List UInt8) (hM : M.length = hl) :
    PSound (maskedCommitP hl) fun w d => BsDen w (inBytes 0 hl) M → BsDen w d (keccak256 (maskedDomain ++ M)) := by
  unfold maskedCommitP
  have hlen : (maskedDomain ++ M).length = 13 + hl := by simp [maskedDomain, hM]; omega
  refine PSound.mono (kP_sound _ (maskedDomain ++ M) (by omega)) fun w d h hs => h ?_
  have hblk := ((BsDen.const w maskedDomain).append hs).append (BsDen.const w (maskedPad hl))
  have e : keccak256Block (maskedDomain ++ M) = maskedDomain ++ M ++ maskedPad hl := by
    simp [keccak256Block, hlen, maskedPad, List.append_assoc]
  rw [e]
  exact hblk

theorem pfresh_maskedCommitP (hl : Nat) : PFresh (maskedCommitP hl) (8 * hl) fun n d => BytesBelow n d :=
  pfresh_kP (((BytesBelow.const _ _).append (inBytes_below 0 hl _ (by omega))).append (BytesBelow.const _ _))

/-- `8 hl` inputs (the masked secret), 32 output bytes. -/
def maskedCommitProg (hl : Nat) : Prog := program (8 * hl) (maskedCommitP hl) fun d => d.flatMap fun x => x.toList

theorem maskedCommitProg_wf (hl : Nat) : (maskedCommitProg hl).Wf = true := PFresh.wf (pfresh_maskedCommitP hl) _

/-- **The emitted masked-secret commitment.** For `hl ≤ 121`, evaluating `maskedCommitProg hl` from
the bits of an `hl`-byte `M` (the one seat's release `SATS_0 ⊕ P`, the output of `maskProg hl` on
the same wires), output `8 i + b` is bit `b` of byte `i` of `Keccak-256("pqtlsn/masked" ‖ M)`. -/
theorem maskedCommit_eval (hl : Nat) (hhl : hl ≤ 121) (M : List UInt8) (hM : M.length = hl) :
    ∀ (i : Nat) (_ : i < 32) (b : Nat) (_ : b < 8),
      ((maskedCommitProg hl).outputs.getD (8 * i + b) (Lin.const false)).val
          ((maskedCommitProg hl).eval (bytesInput M)) =
        ((keccak256 (maskedDomain ++ M)).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := (maskedCommitProg hl).eval (bytesInput M)
  have hin : ∀ t, t < 8 * hl → w t = bytesInput M t :=
    fun t ht => (maskedCommitProg hl).eval_input (maskedCommitProg_wf hl) _ t ht
  have hm := inBytes_den w 0 M fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega]
  rw [hM] at hm
  have h := (maskedCommitP_sound hl hhl M hM).program _ _ w ((maskedCommitProg hl).eval_sat (maskedCommitProg_wf hl) _) hm
  show ((((maskedCommitP hl).run _).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  have hl : (keccak256 (maskedDomain ++ M)).length = 32 := by simp [keccak256]
  exact h.2 i (by rw [h.1, hl]; exact hi) b hb

end PqTlsn.Circuit.Release
