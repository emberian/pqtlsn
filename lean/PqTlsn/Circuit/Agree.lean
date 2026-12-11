import PqTlsn.Circuit.RequestTag

/-! # `PqTlsn.Circuit.Agree` — whether two transcript hashes differ

`session::transcript_input` takes the transcript hash from the prover and from every seat. Each
pair it compares (the prover with seat 1, seat 1 with each further seat) goes through
`differProg hl`: inputs `X ‖ Y`, `hl` bytes each, one output bit, the OR over every bit of
`X ⊕ Y`, by `8 hl - 1` calls of `and2` (`a ∨ b = ¬(¬a ∧ ¬b)`; the negations and the XORs are
forms). `differ_eval`: the bit is `true` exactly when `X ≠ Y`. Every party receives it, and a set
bit ends the session before any key of the stage is used. -/

namespace PqTlsn.Circuit.Agree

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog
open PqTlsn.Circuit.RequestTag (and2Circuit and2_circuit_eval)
open PqTlsn.Circuit.Kdf (bytesInput)

set_option autoImplicit false

/-- Bit `i` of the first input XOR bit `i` of the second (`m` bits each). -/
def dLin (m i : Nat) : Lin := (Lin.wire i).add (Lin.wire (m + i))

/-- `¬ l`, a form. -/
def notL (l : Lin) : Lin := l.add (Lin.const true)

/-- `a ∨ b`: one call of `and2` on `¬a, ¬b`, negated. -/
def orP (a b : Lin) : PB Lin := do
  let o ← callP "and2" and2Circuit [notL a, notL b]
  pure (notL (o.getD 0 (Lin.const false)))

/-- The OR of `dLin m 0 .. dLin m k`: `k` calls. -/
def anyP (m : Nat) : Nat → PB Lin
  | 0 => pure (dLin m 0)
  | k + 1 => do
    let acc ← anyP m k
    orP acc (dLin m (k + 1))

/-- `8 · 2 hl` inputs (`X`, then `Y`), one output: whether any bit of `X ⊕ Y` is set. -/
def differProg (hl : Nat) : Prog := program (2 * (8 * hl)) (anyP (8 * hl) (8 * hl - 1)) fun o => [o]

/-! ## What the calls compute -/

theorem orP_sound (a b : Lin) : PSound (orP a b) fun w o => o.val w = (a.val w || b.val w) := by
  unfold orP
  refine PSound.bind (PSound.call _ _ _) fun o => PSound.pure _ ?_
  intro w ho
  show ((o.getD 0 (Lin.const false)).add (Lin.const true)).val w = _
  rw [Lin.val_add, ho 0, callValue, and2_circuit_eval]
  show ((((notL a).val w && (notL b).val w)) ^^ (Lin.const true).val w) = _
  simp only [notL, Lin.val_add, Lin.val_const]
  cases a.val w <;> cases b.val w <;> rfl

theorem anyP_sound (m : Nat) : ∀ k, PSound (anyP m k) fun w o =>
    o.val w = (List.range (k + 1)).any fun i => (w i ^^ w (m + i))
  | 0 => PSound.pure _ fun w => by simp [dLin]
  | k + 1 => by
    refine PSound.bind (anyP_sound m k) fun acc => (orP_sound acc (dLin m (k + 1))).mono ?_
    intro w o ho hacc
    rw [ho, hacc, List.range_succ (n := k + 1), List.any_append]
    simp [dLin]

/-! ## Well-formedness -/

theorem dLin_below (m i : Nat) (hi : i < m) : (dLin m i).below (2 * m) = true := by
  simp only [dLin, Lin.below, Lin.add, Lin.wire, List.cons_append, List.nil_append, List.all_cons, List.all_nil,
    Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨by omega, by omega⟩

theorem notL_below {l : Lin} {k : Nat} (h : l.below k = true) : (notL l).below k = true :=
  Lin.below_add h rfl

theorem getD_below {o : List Lin} {n : Nat} (h : ∀ x ∈ o, x.below n = true) (i : Nat) :
    (o.getD i (Lin.const false)).below n = true := by
  rw [List.getD_eq_getElem?_getD]
  cases hg : o[i]? with
  | none => rfl
  | some x => exact h x (List.mem_of_getElem? hg)

theorem pfresh_orP {a b : Lin} {k : Nat} (ha : a.below k = true) (hb : b.below k = true) :
    PFresh (orP a b) k fun n o => o.below n = true := by
  unfold orP
  refine PFresh.bind (PFresh.call _ _ ?_) fun o n _ ho => PFresh.pure _ fun n' hn' => ?_
  · intro l hl
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hl
    rcases hl with rfl | rfl
    · exact notL_below ha
    · exact notL_below hb
  · exact Lin.below_mono (notL_below (getD_below ho 0)) hn'

theorem pfresh_anyP (m : Nat) : ∀ k, k < m → PFresh (anyP m k) (2 * m) fun n o => o.below n = true
  | 0, hk => PFresh.pure _ fun _ hn => Lin.below_mono (dLin_below m 0 hk) hn
  | k + 1, hk => PFresh.bind (pfresh_anyP m k (by omega)) fun _ _ hn hacc =>
      pfresh_orP hacc (Lin.below_mono (dLin_below m (k + 1) hk) hn)

theorem differProg_wf (hl : Nat) (h : 0 < hl) : (differProg hl).Wf = true :=
  PFresh.wf (pfresh_anyP (8 * hl) (8 * hl - 1) (by omega)) _

theorem differ_inputs (hl : Nat) : (differProg hl).inputs = 2 * (8 * hl) := rfl
theorem differ_outputs (hl : Nat) : (differProg hl).outputs.length = 1 := rfl

/-! ## The bit is `X ≠ Y` -/

theorem u8_ext {a b : UInt8} (h : ∀ i, i < 8 → a.toBitVec.getLsbD i = b.toBitVec.getLsbD i) : a = b :=
  UInt8.toBitVec_inj.mp (BitVec.eq_of_getLsbD_eq h)

/-- Two byte strings of length `hl` differ exactly when one of their `8 hl` bits does. -/
theorem bytes_ne_iff (hl : Nat) (X Y : List UInt8) (hX : X.length = hl) (hY : Y.length = hl) :
    X ≠ Y ↔ ∃ i, i < 8 * hl ∧
      (X.getD (i / 8) 0).toBitVec.getLsbD (i % 8) ≠ (Y.getD (i / 8) 0).toBitVec.getLsbD (i % 8) := by
  constructor
  · intro hne
    refine Classical.byContradiction fun hall => hne ?_
    have hbit : ∀ i, i < 8 * hl →
        (X.getD (i / 8) 0).toBitVec.getLsbD (i % 8) = (Y.getD (i / 8) 0).toBitVec.getLsbD (i % 8) :=
      fun i hi => Classical.byContradiction fun h => hall ⟨i, hi, h⟩
    refine List.ext_getElem (hX.trans hY.symm) fun j h1 h2 => ?_
    have hj : X.getD j 0 = Y.getD j 0 := u8_ext fun b hb => by
      have := hbit (8 * j + b) (by omega)
      rwa [show (8 * j + b) / 8 = j by omega, show (8 * j + b) % 8 = b by omega] at this
    simpa [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h1, List.getElem?_eq_getElem h2] using hj
  · rintro ⟨i, _, hi⟩ rfl
    exact hi rfl

/-- **The emitted transcript agreement** (`transcript_differ_h32`, `transcript_differ_h48`).
Evaluating `differProg hl` from the bits of `X ‖ Y` (`hl` bytes each), its one output is `true`
exactly when `X ≠ Y`. -/
theorem differ_eval (hl : Nat) (hhl : 0 < hl) (X Y : List UInt8) (hX : X.length = hl) (hY : Y.length = hl) :
    ((differProg hl).outputs.getD 0 (Lin.const false)).val ((differProg hl).eval (bytesInput (X ++ Y))) =
      decide (X ≠ Y) := by
  have hwf := differProg_wf hl hhl
  let w := (differProg hl).eval (bytesInput (X ++ Y))
  have hin : ∀ t, t < 2 * (8 * hl) → w t = bytesInput (X ++ Y) t :=
    fun t ht => (differProg hl).eval_input hwf _ t ht
  have h := (anyP_sound (8 * hl) (8 * hl - 1)).program (2 * (8 * hl)) (fun o => [o]) w
    ((differProg hl).eval_sat hwf _)
  show ((anyP (8 * hl) (8 * hl - 1)).run (2 * (8 * hl))).val.val w = _
  rw [h, show 8 * hl - 1 + 1 = 8 * hl by omega]
  have hbits : ∀ i, i < 8 * hl → (w i ^^ w (8 * hl + i)) =
      ((X.getD (i / 8) 0).toBitVec.getLsbD (i % 8) ^^ (Y.getD (i / 8) 0).toBitVec.getLsbD (i % 8)) := by
    intro i hi
    rw [hin i (by omega), hin (8 * hl + i) (by omega)]
    simp only [bytesInput, List.getD_eq_getElem?_getD]
    rw [List.getElem?_append_left (show i / 8 < X.length by omega),
      show (8 * hl + i) / 8 = hl + i / 8 by omega, show (8 * hl + i) % 8 = i % 8 by omega,
      List.getElem?_append_right (show X.length ≤ hl + i / 8 by omega), hX, Nat.add_sub_cancel_left]
  apply Bool.eq_iff_iff.mpr
  rw [List.any_eq_true, decide_eq_true_iff, bytes_ne_iff hl X Y hX hY]
  constructor
  · rintro ⟨i, hi, hx⟩
    rw [List.mem_range] at hi
    rw [hbits i hi] at hx
    exact ⟨i, hi, fun he => by rw [he, Bool.xor_self] at hx; exact Bool.false_ne_true hx⟩
  · rintro ⟨i, hi, hne⟩
    refine ⟨i, List.mem_range.mpr hi, ?_⟩
    rw [hbits i hi]
    revert hne
    cases (X.getD (i / 8) 0).toBitVec.getLsbD (i % 8) <;> cases (Y.getD (i / 8) 0).toBitVec.getLsbD (i % 8) <;> simp

end PqTlsn.Circuit.Agree
