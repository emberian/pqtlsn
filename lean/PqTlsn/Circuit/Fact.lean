import PqTlsn.Circuit.Arith
import PqTlsn.Circuit.AppStage

/-! # `PqTlsn.Circuit.Fact` — the predicates a fact proof applies to a hidden field

A fact proof (`pqtlsn-mpc`, `fact.rs`) opens a response's plaintext to the seat except for one
hidden field, the value at the request's JSON pointer, and proves a predicate of that field. The
circuits here are the predicates:

* `digitCircuit`: 8 bits to `0x30 ≤ v ≤ 0x39` (a decimal digit). Checked on all 256 bytes.
* `strClassCircuit`: 8 bits to `0x20 ≤ v ≤ 0x7E ∧ v ≠ '"' ∧ v ≠ '\'` (a byte of a JSON string's
  content that cannot end the string or start an escape). Checked on all 256 bytes.
* `stepCircuit`: one most-significant-first step of the comparison of two 4-bit digits,
  `(gt, eq) ↦ (gt ⊕ (eq ∧ a > b), eq ∧ a = b)`. Checked on all 1024 inputs.
* `decCmpProg n`: `n` digit bytes against `n` public digits. Output `j < n` is the digit class
  of byte `j`; outputs `n` and `n + 1` are `A > B` and `A = B` for the decimal values
  (`decCmp_eval`, `decCmp_numeric`). Emitted for `n = 20` (`dec_cmp20`), with the shorter
  operand padded with leading `'0'` by the caller, which changes neither value.
* `fieldKeccakProg`: Keccak-256 of a message of at most 134 bytes, given its padded 136-byte
  block (`fieldKeccak_eval`, from `AppStage.kP_sound`). -/

namespace PqTlsn.Circuit.Fact

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Arith PqTlsn.Circuit.Kdf

set_option autoImplicit false

/-- `¬ l`. -/
def lnot (l : Lin) : Lin := l.add (Lin.const true)

/-! ## Byte classes -/

/-- `¬b7 · ¬b6 · b5 · b4 · ¬(b3 · ¬(¬b2 · ¬b1))`: five AND rows. -/
def digitAct : B Lin := do
  let b := Lin.wire
  let hi ← andChain (lnot (b 7)) [lnot (b 6), b 5, b 4]
  let lo12 ← emit (lnot (b 2)) (lnot (b 1)) (Lin.const false)
  let low ← emit (b 3) (lnot lo12) (Lin.const true)
  emit hi low (Lin.const false)

def digitCircuit : Circuit := (circuit 8 digitAct fun o => [o]).norm

/-- **The emitted digit class.** On the bits of a byte `v`, the output is `0x30 ≤ v ≤ 0x39`. -/
theorem digit_circuit_eval :
    ∀ v, v < 256 → (digitCircuit.outputs.getD 0 (Lin.const false)).val (digitCircuit.eval v.testBit) =
      decide (0x30 ≤ v ∧ v ≤ 0x39) := by decide +kernel

/-- The byte equals the constant `c`: the AND of eight XNORs (seven AND rows). -/
def isByte (c : Nat) : B Lin :=
  let lit := fun i : Nat => if c.testBit i then Lin.wire i else lnot (Lin.wire i)
  andChain (lit 0) ((List.range 7).map fun i => lit (i + 1))

/-- `printable · ¬(v = 0x22) · ¬(v = 0x5C)`: 9 + 7 + 7 + 2 = 25 AND rows. -/
def strClassAct : B Lin := do
  let p ← printableAct
  let q ← isByte 0x22
  let r ← isByte 0x5C
  let nqr ← emit (lnot q) (lnot r) (Lin.const false)
  emit p nqr (Lin.const false)

def strClassCircuit : Circuit := (circuit 8 strClassAct fun o => [o]).norm

/-- **The emitted string-content class.** On the bits of a byte `v`, the output is
`0x20 ≤ v ≤ 0x7E ∧ v ≠ 0x22 ∧ v ≠ 0x5C`. -/
theorem strClass_circuit_eval :
    ∀ v, v < 256 → (strClassCircuit.outputs.getD 0 (Lin.const false)).val (strClassCircuit.eval v.testBit) =
      decide (0x20 ≤ v ∧ v ≤ 0x7E ∧ v ≠ 0x22 ∧ v ≠ 0x5C) := by decide +kernel

/-! ## One comparison step -/

/-- One bit, most significant first, of the comparison of `a` with `b` under the running
`(g, e)`: `g ⊕ (e · a · ¬b)` and `e · (a = b)`. Three AND rows. -/
def bitStep (g e a b : Lin) : B (Lin × Lin) := do
  let t ← emit e a (Lin.const false)
  let u ← emit t (lnot b) (Lin.const false)
  let e' ← emit e (lnot (a.add b)) (Lin.const false)
  pure (g.add u, e')

/-- Inputs: the digit's low nibble `a` (wires `0 .. 3`), the constant nibble `b` (`4 .. 7`), the
incoming `gt` (8) and `eq` (9). Twelve AND rows. Within the nibble the running `g` starts at zero
and becomes one only where `e` becomes zero, so `g ⊕ u` is their disjunction. -/
def stepAct : B (List Lin) := do
  let (g, e) ← bitStep (Lin.const false) (Lin.wire 9) (Lin.wire 3) (Lin.wire 7)
  let (g, e) ← bitStep g e (Lin.wire 2) (Lin.wire 6)
  let (g, e) ← bitStep g e (Lin.wire 1) (Lin.wire 5)
  let (g, e) ← bitStep g e (Lin.wire 0) (Lin.wire 4)
  pure [(Lin.wire 8).add g, e]

def stepCircuit : Circuit := (circuit 10 stepAct id).norm

/-- The step's input bits for nibbles `a`, `b` and the running `(g, e)`. -/
def stepX (a b : Nat) (g e : Bool) (t : Nat) : Bool :=
  if t < 4 then a.testBit t else if t < 8 then b.testBit (t - 4) else if t = 8 then g else if t = 9 then e else false

/-- The comparison step on values. -/
def lexStep (s : Bool × Bool) (a b : Nat) : Bool × Bool := (s.1 ^^ (s.2 && decide (b < a)), s.2 && decide (a = b))

/-- **The emitted step.** Outputs `0, 1` are `lexStep (g, e) a b` for nibbles `a`, `b`. Checked on
all 1024 inputs. -/
theorem step_circuit_eval :
    ∀ a, a < 16 → ∀ b, b < 16 → ∀ g e : Bool,
      (stepCircuit.outputs.getD 0 (Lin.const false)).val (stepCircuit.eval (stepX a b g e)) = (lexStep (g, e) a b).1 ∧
      (stepCircuit.outputs.getD 1 (Lin.const false)).val (stepCircuit.eval (stepX a b g e)) = (lexStep (g, e) a b).2 := by
  decide +kernel


/-! ## The comparison of `n` digits -/

/-- `lexStep` over positions `i .. i + k - 1`, most significant first, on the low nibbles of `A`. -/
def lexFrom (A B : Nat → Nat) : Nat → Nat → Bool × Bool → Bool × Bool
  | _, 0, s => s
  | i, k + 1, s => lexFrom A B (i + 1) k (lexStep s (A i % 16) (B i))

/-- The decimal value of the digits `D i .. D (i + k - 1)`, most significant first. -/
def decVal (D : Nat → Nat) : Nat → Nat → Nat
  | _, 0 => 0
  | i, k + 1 => D i * 10 ^ k + decVal D (i + 1) k

theorem lexFrom_ne (A B : Nat → Nat) (g : Bool) : ∀ i k, lexFrom A B i k (g, false) = (g, false)
  | _, 0 => rfl
  | i, k + 1 => by simp only [lexFrom, lexStep, Bool.false_and, Bool.xor_false]; exact lexFrom_ne A B g (i + 1) k

theorem decVal_lt (D : Nat → Nat) : ∀ i k, (∀ j, i ≤ j → j < i + k → D j < 10) → decVal D i k < 10 ^ k
  | _, 0, _ => by simp [decVal]
  | i, k + 1, h => by
    have h1 := decVal_lt D (i + 1) k fun j hj hj' => h j (by omega) (by omega)
    have h0 := h i (Nat.le_refl _) (by omega)
    simp only [decVal, Nat.pow_succ]
    have : D i * 10 ^ k ≤ 9 * 10 ^ k := Nat.mul_le_mul_right _ (by omega)
    omega

/-- **On digits, the comparison is the numeric one.** -/
theorem lexFrom_digits (A B : Nat → Nat) : ∀ i k, (∀ j, i ≤ j → j < i + k → A j % 16 < 10 ∧ B j < 10) →
    lexFrom A B i k (false, true) =
      (decide (decVal B i k < decVal (fun j => A j % 16) i k), decide (decVal (fun j => A j % 16) i k = decVal B i k))
  | _, 0, _ => by simp [lexFrom, decVal]
  | i, k + 1, h => by
    have hA := decVal_lt (fun j => A j % 16) (i + 1) k fun j hj hj' => (h j (by omega) (by omega)).1
    have hB := decVal_lt B (i + 1) k fun j hj hj' => (h j (by omega) (by omega)).2
    have hp : 0 < 10 ^ k := Nat.pow_pos (by decide)
    simp only [lexFrom, lexStep, decVal]
    rcases Nat.lt_trichotomy (A i % 16) (B i) with hlt | heq | hgt
    · have : (A i % 16 + 1) * 10 ^ k ≤ B i * 10 ^ k := Nat.mul_le_mul_right _ hlt
      rw [Nat.add_mul, Nat.one_mul] at this
      rw [decide_eq_false (show ¬ B i < A i % 16 by omega), decide_eq_false (show ¬ A i % 16 = B i by omega)]
      simp only [Bool.and_false, Bool.xor_false]
      rw [lexFrom_ne]
      exact Prod.ext (decide_eq_false (by omega)).symm (decide_eq_false (by omega)).symm
    · rw [decide_eq_false (show ¬ B i < A i % 16 by omega), decide_eq_true heq]
      simp only [Bool.and_false, Bool.xor_false, Bool.and_true]
      rw [lexFrom_digits A B (i + 1) k fun j hj hj' => h j (by omega) (by omega)]
      exact Prod.ext (decide_eq_decide.mpr (by rw [heq]; omega)) (decide_eq_decide.mpr (by rw [heq]; omega))
    · have : (B i + 1) * 10 ^ k ≤ A i % 16 * 10 ^ k := Nat.mul_le_mul_right _ hgt
      rw [Nat.add_mul, Nat.one_mul] at this
      rw [decide_eq_true hgt, decide_eq_false (show ¬ A i % 16 = B i by omega)]
      simp only [Bool.and_false, Bool.and_true, Bool.false_xor]
      rw [lexFrom_ne]
      exact Prod.ext (decide_eq_true (by omega)).symm (decide_eq_false (by omega)).symm

/-- The input forms of digit byte `i`. -/
def aIns (i : Nat) : List Lin := (List.range 8).map fun b => Lin.wire (8 * i + b)

/-- The step's input forms for digit `i` of `n`, with the running `(g, e)`. -/
def stepIns (n i : Nat) (g e : Lin) : List Lin :=
  (List.range 4).map (fun b => Lin.wire (8 * i + b)) ++ (List.range 4).map (fun b => Lin.wire (8 * n + 4 * i + b)) ++ [g, e]

/-- Digits `i .. i + k - 1` of `n`: each byte's class, then the running comparison. -/
def chainP (n : Nat) : Nat → Nat → Lin → Lin → PB (List Lin × Lin × Lin)
  | 0, _, g, e => pure ([], g, e)
  | k + 1, i, g, e => do
    let c ← callP "digit_class" digitCircuit (aIns i)
    let s ← callP "dec_step" stepCircuit (stepIns n i g e)
    let r ← chainP n k (i + 1) (s.getD 0 (Lin.const false)) (s.getD 1 (Lin.const false))
    pure (c.getD 0 (Lin.const false) :: r.1, r.2)

/-- The digit bytes `A` and the constant nibbles `B` on the wires. -/
def Holds (n : Nat) (A B : Nat → Nat) (w : Nat → Bool) (i k : Nat) : Prop :=
  ∀ j, i ≤ j → j < i + k → A j < 256 ∧ B j < 16 ∧ (∀ b, b < 8 → w (8 * j + b) = (A j).testBit b) ∧
    (∀ b, b < 4 → w (8 * n + 4 * j + b) = (B j).testBit b)

theorem digitCircuit_inputs : digitCircuit.inputs = 8 := rfl
theorem stepCircuit_inputs : stepCircuit.inputs = 10 := rfl

theorem digit_call (n : Nat) (A B : Nat → Nat) (w : Nat → Bool) (i : Nat) (h : Holds n A B w i 1) :
    callValue digitCircuit (aIns i) w 0 = decide (0x30 ≤ A i ∧ A i ≤ 0x39) := by
  obtain ⟨hA, -, hw, -⟩ := h i (Nat.le_refl _) (by omega)
  unfold callValue
  rw [eval_congr digitCircuit (y := (A i).testBit) fun t ht => ?_]
  · exact digit_circuit_eval _ hA
  · rw [digitCircuit_inputs] at ht
    simp only [aIns, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range ht, Option.map_some,
      Option.getD_some, Lin.val_wire]
    exact hw t ht

theorem step_call (n : Nat) (A B : Nat → Nat) (w : Nat → Bool) (i : Nat) (g e : Lin) (h : Holds n A B w i 1) :
    callValue stepCircuit (stepIns n i g e) w 0 = (lexStep (g.val w, e.val w) (A i % 16) (B i)).1 ∧
    callValue stepCircuit (stepIns n i g e) w 1 = (lexStep (g.val w, e.val w) (A i % 16) (B i)).2 := by
  obtain ⟨hA, hB, hw, hwb⟩ := h i (Nat.le_refl _) (by omega)
  unfold callValue
  rw [eval_congr stepCircuit (y := stepX (A i % 16) (B i) (g.val w) (e.val w)) fun t ht => ?_]
  · exact step_circuit_eval _ (Nat.mod_lt _ (by decide)) _ hB _ _
  · rw [stepCircuit_inputs] at ht
    simp only [stepIns, stepX]
    rcases (by omega : t < 4 ∨ (4 ≤ t ∧ t < 8) ∨ t = 8 ∨ t = 9) with h4 | h8 | rfl | rfl
    · simp only [List.getD_eq_getElem?_getD]
      rw [List.getElem?_append_left (by simp; omega), List.getElem?_append_left (by simp; omega)]
      simp only [List.getElem?_map, List.getElem?_range h4, Option.map_some,
        Option.getD_some, Lin.val_wire, h4, ↓reduceIte]
      rw [hw t (by omega), show (16 : Nat) = 2 ^ 4 by rfl, Nat.testBit_mod_two_pow]
      simp [h4]
    · simp only [List.getD_eq_getElem?_getD]
      rw [List.getElem?_append_left (by simp; omega), List.getElem?_append_right (by simp; omega)]
      simp only [List.length_map, List.length_range, List.getElem?_map,
        List.getElem?_range (show t - 4 < 4 by omega), Option.map_some, Option.getD_some, Lin.val_wire,
        show ¬ t < 4 by omega, h8.2, ↓reduceIte]
      rw [show 8 * n + 4 * i + (t - 4) = 8 * n + 4 * i + (t - 4) from rfl, hwb (t - 4) (by omega)]
    · simp only [List.getD_eq_getElem?_getD]
      rw [List.getElem?_append_right (by simp)]
      simp
    · simp only [List.getD_eq_getElem?_getD]
      rw [List.getElem?_append_right (by simp)]
      simp

theorem chainP_sound (n : Nat) (A B : Nat → Nat) : ∀ k i (g e : Lin),
    PSound (chainP n k i g e) fun w r => Holds n A B w i k →
      r.1.length = k ∧ (∀ j, j < k → (r.1.getD j (Lin.const false)).val w = decide (0x30 ≤ A (i + j) ∧ A (i + j) ≤ 0x39)) ∧
      (r.2.1.val w, r.2.2.val w) = lexFrom A B i k (g.val w, e.val w)
  | 0, i, g, e => PSound.pure _ fun w _ => ⟨rfl, fun j hj => absurd hj (Nat.not_lt_zero _), rfl⟩
  | k + 1, i, g, e => by
    refine PSound.bind (PSound.call _ _ _) fun c => PSound.bind (PSound.call _ _ _) fun s =>
      PSound.bind (chainP_sound n A B k (i + 1) _ _) fun r => PSound.pure _ fun w hr hs hc h => ?_
    have h1 : Holds n A B w i 1 := fun j hj hj' => h j hj (by omega)
    obtain ⟨hlen, hcls, hcmp⟩ := hr fun j hj hj' => h j (by omega) (by omega)
    obtain ⟨s0, s1⟩ := step_call n A B w i g e h1
    refine ⟨by simp [hlen], fun j hj => ?_, ?_⟩
    · cases j with
      | zero => simp only [List.getD_cons_zero, Nat.add_zero]; rw [hc 0, digit_call n A B w i h1]
      | succ j =>
        simp only [List.getD_cons_succ]
        rw [hcls j (by omega), Nat.add_assoc, Nat.add_comm 1 j]
    · rw [hcmp, hs 0, hs 1, s0, s1]
      rfl

/-- `12 n` inputs: the `n` digit bytes (`8 n` bits), then the `n` constant nibbles (`4 n` bits);
`n + 2` outputs: the digit class of each byte, then `gt` and `eq`. -/
def decCmpP (n : Nat) : PB (List Lin × Lin × Lin) := chainP n n 0 (Lin.const false) (Lin.const true)

def decCmpProg (n : Nat) : Prog := program (12 * n) (decCmpP n) fun r => r.1 ++ [r.2.1, r.2.2]

theorem pfresh_chainP (n : Nat) : ∀ k i (g e : Lin) (m : Nat), 12 * n ≤ m → i + k ≤ n → g.below m = true → e.below m = true →
    PFresh (chainP n k i g e) m fun m' r => (∀ l ∈ r.1, l.below m' = true) ∧ r.2.1.below m' = true ∧ r.2.2.below m' = true
  | 0, i, g, e, m, _, _, hg, he => PFresh.pure _ fun m' hm' =>
      ⟨fun l hl => absurd hl List.not_mem_nil, Lin.below_mono hg hm', Lin.below_mono he hm'⟩
  | k + 1, i, g, e, m, hn, hik, hg, he => by
    have hA : ∀ l ∈ aIns i, l.below m = true := fun l hl => by
      simp only [aIns, List.mem_map, List.mem_range] at hl
      obtain ⟨b, hb, rfl⟩ := hl
      simp [Lin.below, Lin.wire]; omega
    refine PFresh.bind (PFresh.call _ _ hA) fun c m1 hm1 hc => ?_
    have hS : ∀ l ∈ stepIns n i g e, l.below m1 = true := fun l hl => by
      simp only [stepIns, List.mem_append, List.mem_map, List.mem_range, List.mem_cons, List.not_mem_nil, or_false] at hl
      rcases hl with ((⟨b, hb, rfl⟩ | ⟨b, hb, rfl⟩) | rfl | rfl)
      · simp [Lin.below, Lin.wire]; omega
      · simp [Lin.below, Lin.wire]; omega
      · exact Lin.below_mono hg hm1
      · exact Lin.below_mono he hm1
    refine PFresh.bind (PFresh.call _ _ hS) fun st m2 hm2 hst => ?_
    have hgd : ∀ (j : Nat) (xs : List Lin) (k' : Nat), (∀ o ∈ xs, o.below k' = true) →
        (xs.getD j (Lin.const false)).below k' = true := fun j xs k' h => by
      rw [List.getD_eq_getElem?_getD]
      cases hx : xs[j]? with
      | none => rfl
      | some o => exact h o (List.mem_of_getElem? hx)
    refine PFresh.bind (pfresh_chainP n k (i + 1) _ _ m2 (by omega) (by omega) (hgd 0 st m2 hst) (hgd 1 st m2 hst))
      fun r m3 hm3 hr => PFresh.pure _ fun m4 hm4 => ⟨fun l hl => ?_, Lin.below_mono hr.2.1 hm4, Lin.below_mono hr.2.2 hm4⟩
    rcases List.mem_cons.mp hl with rfl | hl
    · exact Lin.below_mono (hgd 0 c m1 hc) (by omega)
    · exact Lin.below_mono (hr.1 l hl) hm4

theorem decCmpProg_wf (n : Nat) : (decCmpProg n).Wf = true :=
  PFresh.wf (pfresh_chainP n n 0 _ _ (12 * n) (Nat.le_refl _) (by omega) rfl rfl) _

/-- The input bits: digit byte `j` at `8 j .. 8 j + 7`, constant nibble `j` at `8 n + 4 j ..`. -/
def decX (n : Nat) (A B : Nat → Nat) (t : Nat) : Bool :=
  if t < 8 * n then (A (t / 8)).testBit (t % 8) else (B ((t - 8 * n) / 4)).testBit ((t - 8 * n) % 4)

/-- **The emitted comparison program.** Evaluating `decCmpProg n` from the bits of the bytes
`A 0 .. A (n - 1)` and the nibbles `B 0 .. B (n - 1)`: output `j < n` is `0x30 ≤ A j ≤ 0x39`, and
outputs `n`, `n + 1` are the most-significant-first comparison of the low nibbles of `A` with `B`. -/
theorem decCmp_eval (n : Nat) (A B : Nat → Nat) (hAB : ∀ j, j < n → A j < 256 ∧ B j < 16) :
    (∀ j, j < n → ((decCmpProg n).outputs.getD j (Lin.const false)).val ((decCmpProg n).eval (decX n A B)) =
        decide (0x30 ≤ A j ∧ A j ≤ 0x39)) ∧
      (((decCmpProg n).outputs.getD n (Lin.const false)).val ((decCmpProg n).eval (decX n A B)),
        ((decCmpProg n).outputs.getD (n + 1) (Lin.const false)).val ((decCmpProg n).eval (decX n A B))) =
        lexFrom A B 0 n (false, true) := by
  let w := (decCmpProg n).eval (decX n A B)
  have hin : ∀ t, t < 12 * n → w t = decX n A B t := fun t ht => (decCmpProg n).eval_input (decCmpProg_wf n) _ t ht
  have hh : Holds n A B w 0 n := fun j _ hj => by
    refine ⟨(hAB j (by omega)).1, (hAB j (by omega)).2, fun b hb => ?_, fun b hb => ?_⟩
    · rw [hin _ (by omega)]
      simp only [decX, show 8 * j + b < 8 * n by omega, ↓reduceIte, show (8 * j + b) / 8 = j by omega,
        show (8 * j + b) % 8 = b by omega]
    · rw [hin _ (by omega)]
      simp only [decX, show ¬ 8 * n + 4 * j + b < 8 * n by omega, ↓reduceIte,
        show (8 * n + 4 * j + b - 8 * n) / 4 = j by omega, show (8 * n + 4 * j + b - 8 * n) % 4 = b by omega]
  have h := (chainP_sound n A B n 0 (Lin.const false) (Lin.const true)).program (12 * n) _ w
    ((decCmpProg n).eval_sat (decCmpProg_wf n) _) hh
  obtain ⟨hlen, hcls, hcmp⟩ := h
  have ho : (decCmpProg n).outputs = ((decCmpP n).run (12 * n)).val.1 ++
      [((decCmpP n).run (12 * n)).val.2.1, ((decCmpP n).run (12 * n)).val.2.2] := rfl
  rw [ho]
  refine ⟨fun j hj => ?_, ?_⟩
  · simp only [List.getD_eq_getElem?_getD]
    rw [List.getElem?_append_left (by simp only [decCmpP] at hlen ⊢; omega)]
    have := hcls j hj
    simp only [List.getD_eq_getElem?_getD, Nat.zero_add] at this
    exact this
  · simp only [List.getD_eq_getElem?_getD]
    rw [List.getElem?_append_right (by simp only [decCmpP] at hlen ⊢; omega),
      List.getElem?_append_right (by simp only [decCmpP] at hlen ⊢; omega)]
    simp only [decCmpP] at hlen hcmp ⊢
    rw [hlen, Nat.sub_self, show n + 1 - n = 1 by omega]
    simpa [Lin.val_const] using hcmp

/-- **On decimal digits, the comparison is numeric.** If every byte of `A` is a digit and every
`B j < 10`, outputs `n` and `n + 1` are `value(B) < value(A)` and `value(A) = value(B)`, the
values read most significant first (`decVal`, digits `A j - 0x30`). -/
theorem decCmp_numeric (n : Nat) (A B : Nat → Nat) (hA : ∀ j, j < n → 0x30 ≤ A j ∧ A j ≤ 0x39) (hB : ∀ j, j < n → B j < 10) :
    (((decCmpProg n).outputs.getD n (Lin.const false)).val ((decCmpProg n).eval (decX n A B)),
      ((decCmpProg n).outputs.getD (n + 1) (Lin.const false)).val ((decCmpProg n).eval (decX n A B))) =
      (decide (decVal B 0 n < decVal (fun j => A j - 0x30) 0 n), decide (decVal (fun j => A j - 0x30) 0 n = decVal B 0 n)) := by
  rw [(decCmp_eval n A B fun j hj => ⟨by have := hA j hj; omega, by have := hB j hj; omega⟩).2,
    lexFrom_digits A B 0 n fun j _ hj => ⟨by have := hA j (by omega); omega, hB j (by omega)⟩]
  have e : (fun j => A j % 16) = fun j => if j < n then A j - 0x30 else A j % 16 := funext fun j => by
    split
    · have := hA j (by omega); omega
    · rfl
  have hv : ∀ (D D' : Nat → Nat) i k, (∀ j, i ≤ j → j < i + k → D j = D' j) → decVal D i k = decVal D' i k := by
    intro D D' i k
    induction k generalizing i with
    | zero => intro _; rfl
    | succ k ih =>
      intro h
      simp only [decVal]
      rw [h i (Nat.le_refl _) (by omega), ih (i + 1) fun j hj hj' => h j (by omega) (by omega)]
  have e2 : decVal (fun j => A j % 16) 0 n = decVal (fun j => A j - 0x30) 0 n :=
    hv _ _ 0 n fun j _ hj => by have := hA j (by omega); omega
  rw [e2]

/-! ## Keccak-256 of a hidden field -/

open PqTlsn.Spec.Keccak PqTlsn.Circuit.AppStage in
def fieldKeccakP : PB (List Byte) := kP (inBytes 0 136)

open PqTlsn.Spec.Keccak PqTlsn.Circuit.AppStage in
/-- 1088 inputs (the padded block), 32 output bytes. -/
def fieldKeccakProg : Prog := program 1088 fieldKeccakP fun d => d.flatMap fun x => x.toList

open PqTlsn.Circuit.AppStage in
theorem fieldKeccakProg_wf : fieldKeccakProg.Wf = true :=
  PFresh.wf (pfresh_kP (inBytes_below 0 136 1088 (by decide))) _

open PqTlsn.Spec.Keccak PqTlsn.Circuit.AppStage in
/-- **The emitted field digest.** Evaluating `fieldKeccakProg` from the bits of the Keccak-256
block of a message `m` of at most 134 bytes (`m ‖ 0x01 ‖ 0 … ‖ 0x80`, which the caller lays out
from the field's public length), output `8 i + b` is bit `b` of byte `i` of `Keccak-256(m)`. -/
theorem fieldKeccak_eval (m : List UInt8) (hm : m.length ≤ 134) :
    ∀ (i : Nat) (_ : i < 32) (b : Nat) (_ : b < 8),
      (fieldKeccakProg.outputs.getD (8 * i + b) (Lin.const false)).val (fieldKeccakProg.eval (bytesInput (keccak256Block m))) =
        ((keccak256 m).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := fieldKeccakProg.eval (bytesInput (keccak256Block m))
  have hin : ∀ t, t < 1088 → w t = bytesInput (keccak256Block m) t :=
    fun t ht => fieldKeccakProg.eval_input fieldKeccakProg_wf _ t ht
  have hblen : (keccak256Block m).length = 136 := by simp [keccak256Block]; omega
  have hk := inBytes_den w 0 (keccak256Block m) fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega]
  rw [hblen] at hk
  have h := (kP_sound (inBytes 0 136) m hm).program 1088 _ w (fieldKeccakProg.eval_sat fieldKeccakProg_wf _) hk
  show (((fieldKeccakP.run 1088).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  have hl : (keccak256 m).length = 32 := by simp [keccak256]
  exact h.2 i (by rw [h.1, hl]; exact hi) b hb

end PqTlsn.Circuit.Fact
