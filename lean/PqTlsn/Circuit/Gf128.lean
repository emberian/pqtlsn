import PqTlsn.Circuit.XorAnd
import PqTlsn.Spec.Gf128

/-! # `PqTlsn.Circuit.Gf128` — multiplication in `GF(2^128)` as AND constraints over `GF(2)`

`mulCircuit`: inputs `0 .. 127` are the coefficients of `a` (input `i` is the coefficient of
`x^i`, which in a GCM block is bit `7 - i % 8` of byte `i / 8`), inputs `128 .. 255` those of `b`;
output `i` is the coefficient of `x^i` of `PqTlsn.Spec.Gf128.gmul a b`. The carry-less product is
Karatsuba recursed down to single bits (`kara`, `3^7 = 2187` AND rows), each level's result
committed to fresh wires (linear rows); the reduction modulo `x^128 + x^7 + x^2 + x + 1` is
linear (forms). A product with one public operand costs no AND in the engines: the replay folds
every row with a constant operand. `gf128_circuit_eval` says that evaluating the emitted rows in
order computes `gmul`. -/

namespace PqTlsn.Circuit.Gf128

open PqTlsn.Circuit.XorAnd
open PqTlsn.Spec.Gf128

set_option autoImplicit false

def c0 : Lin := Lin.const false

@[simp] theorem c0_val (w : Nat → Bool) : c0.val w = false := rfl
theorem c0_below (k : Nat) : c0.below k = true := rfl

/-- Entry `i` of a list of forms, `0` past its end. -/
def gd (x : List Lin) (i : Nat) : Lin := x.getD i c0

theorem gd_len {x : List Lin} {i : Nat} (h : x.length ≤ i) : gd x i = c0 := by
  simp [gd, List.getD_eq_getElem?_getD, List.getElem?_eq_none h]

theorem gd_cons_zero (l : Lin) (x : List Lin) : gd (l :: x) 0 = l := rfl

theorem gd_map_range (n : Nat) (F : Nat → Lin) (i : Nat) :
    gd ((List.range n).map F) i = if i < n then F i else c0 := by
  by_cases hi : i < n
  · simp [gd, hi, List.getD_eq_getElem?_getD, List.getElem?_range]
  · rw [gd_len (by simp; omega)]; simp [hi]

theorem gd_take (x : List Lin) (h i : Nat) : gd (x.take h) i = if i < h then gd x i else c0 := by
  by_cases hi : i < h
  · simp [gd, hi, List.getD_eq_getElem?_getD, List.getElem?_take]
  · rw [if_neg hi, gd_len (by simp; omega)]

theorem gd_drop (x : List Lin) (h i : Nat) : gd (x.drop h) i = gd x (h + i) := by
  simp [gd, List.getD_eq_getElem?_getD, List.getElem?_drop]

/-- The forms of `x` evaluate to the coefficients `f` (and `f` is zero past the end of `x`). -/
def DenL (w : Nat → Bool) (x : List Lin) (f : Nat → Bool) : Prop := ∀ i, (gd x i).val w = f i

theorem DenL.support {w : Nat → Bool} {x : List Lin} {f : Nat → Bool} (h : DenL w x f) (i : Nat) (hi : x.length ≤ i) :
    f i = false := by rw [← h i, gd_len hi]; rfl

def xorL (a b : List Lin) : List Lin := List.zipWith Lin.add a b

theorem gd_xorL (w : Nat → Bool) (a b : List Lin) (hab : a.length = b.length) (i : Nat) :
    (gd (xorL a b) i).val w = ((gd a i).val w ^^ (gd b i).val w) := by
  by_cases hi : i < a.length
  · simp [gd, xorL, List.getD_eq_getElem?_getD, List.getElem?_zipWith, List.getElem?_eq_getElem hi,
      List.getElem?_eq_getElem (hab ▸ hi)]
  · rw [gd_len (by simp [xorL]; omega), gd_len (by omega), gd_len (by omega)]; rfl

/-- Give every form its own wire (a linear row each). -/
def commitL (x : List Lin) : B (List Lin) := forB (fun l => emit c0 c0 l) x

theorem commitL_sound (x : List Lin) :
    Sound (commitL x) fun w y => ∀ i, (gd y i).val w = (gd x i).val w := by
  refine (Sound.forB (fun l => emit c0 c0 l) (fun l w o => o.val w = l.val w)
    (fun l => (Sound.emit _ _ _).mono fun w o h => by simpa [c0] using h) x).mono ?_
  intro w y ⟨hlen, hy⟩ i
  by_cases hi : i < x.length
  · have := hy i hi c0
    simp only [gd, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hi, Option.getD_some] at this ⊢
    rw [this]
  · rw [gd_len (by omega), gd_len (by omega)]

/-- `r_i = p0_i + (pm + p0 + p2)_(i - h) + p2_(i - 2h)` for `i < 4 h - 1`. -/
def combine (h : Nat) (p0 p2 pm : List Lin) : List Lin :=
  (List.range (4 * h - 1)).map fun i =>
    ((gd p0 i).add (if h ≤ i then ((gd pm (i - h)).add (gd p0 (i - h))).add (gd p2 (i - h)) else c0)).add
      (if 2 * h ≤ i then gd p2 (i - 2 * h) else c0)

/-- The carry-less product of two lists of `2^k` forms, as `2^(k+1) - 1` forms. -/
def kara : Nat → List Lin → List Lin → B (List Lin)
  | 0, a, b => do
    let p ← emit (gd a 0) (gd b 0) c0
    pure [p]
  | k + 1, a, b => do
    let p0 ← kara k (a.take (2 ^ k)) (b.take (2 ^ k))
    let p2 ← kara k (a.drop (2 ^ k)) (b.drop (2 ^ k))
    let pm ← kara k (xorL (a.take (2 ^ k)) (a.drop (2 ^ k))) (xorL (b.take (2 ^ k)) (b.drop (2 ^ k)))
    commitL (combine (2 ^ k) p0 p2 pm)

theorem pmul_one (f g : Nat → Bool) (k : Nat) : pmul 1 f g k = (f 0 && g k) := by
  simp [pmul, xs]

theorem kara_sound : ∀ (k : Nat) (a b : List Lin) (f g : Nat → Bool), a.length = 2 ^ k → b.length = 2 ^ k →
    Sound (kara k a b) fun w r => DenL w a f → DenL w b g → DenL w r (pmul (2 ^ k) f g)
  | 0, a, b, f, g, ha, hb => by
    refine Sound.bind (Sound.emit _ _ _) fun p => Sound.pure _ fun w hp hfa hgb i => ?_
    rw [Nat.pow_zero, pmul_one]
    cases i with
    | zero => rw [gd_cons_zero, hp, hfa 0, hgb 0, c0_val, Bool.xor_false]
    | succ i => rw [gd_len (by simp), c0_val, hgb.support (i + 1) (by rw [hb]; simp), Bool.and_false]
  | k + 1, a, b, f, g, ha, hb => by
    have hk : 2 ^ (k + 1) = 2 * 2 ^ k := by rw [Nat.pow_succ]; omega
    have lt : (a.take (2 ^ k)).length = 2 ^ k := by simp [ha, hk]; omega
    have ld : (a.drop (2 ^ k)).length = 2 ^ k := by simp [ha, hk]; omega
    have lt' : (b.take (2 ^ k)).length = 2 ^ k := by simp [hb, hk]; omega
    have ld' : (b.drop (2 ^ k)).length = 2 ^ k := by simp [hb, hk]; omega
    have lx : (xorL (a.take (2 ^ k)) (a.drop (2 ^ k))).length = 2 ^ k := by simp [xorL, lt, ld]
    have lx' : (xorL (b.take (2 ^ k)) (b.drop (2 ^ k))).length = 2 ^ k := by simp [xorL, lt', ld']
    refine Sound.bind (kara_sound k _ _ (lo (2 ^ k) f) (lo (2 ^ k) g) lt lt') fun p0 => ?_
    refine Sound.bind (kara_sound k _ _ (hi (2 ^ k) f) (hi (2 ^ k) g) ld ld') fun p2 => ?_
    refine Sound.bind (kara_sound k _ _ (fun i => lo (2 ^ k) f i ^^ hi (2 ^ k) f i)
      (fun i => lo (2 ^ k) g i ^^ hi (2 ^ k) g i) lx lx') fun pm => ?_
    refine (commitL_sound _).mono ?_
    intro w r hr hpm hp2 hp0 hfa hgb
    have dlo : ∀ (x : List Lin) (u : Nat → Bool), DenL w x u → DenL w (x.take (2 ^ k)) (lo (2 ^ k) u) :=
      fun x u hx i => by
        rw [gd_take]; unfold lo
        by_cases hi : i < 2 ^ k
        · rw [if_pos hi, hx i]; simp [hi]
        · rw [if_neg hi]; simp [hi]
    have dhi : ∀ (x : List Lin) (u : Nat → Bool), DenL w x u → DenL w (x.drop (2 ^ k)) (hi (2 ^ k) u) :=
      fun x u hx i => by rw [gd_drop, hx]; rfl
    have dxor : ∀ (x : List Lin) (u : Nat → Bool), (x.take (2 ^ k)).length = (x.drop (2 ^ k)).length →
        DenL w x u → DenL w (xorL (x.take (2 ^ k)) (x.drop (2 ^ k))) (fun i => lo (2 ^ k) u i ^^ hi (2 ^ k) u i) :=
      fun x u hl hx i => by rw [gd_xorL w _ _ hl, dlo x u hx i, dhi x u hx i]
    have h0 := hp0 (dlo a f hfa) (dlo b g hgb)
    have h2 := hp2 (dhi a f hfa) (dhi b g hgb)
    have hm := hpm (dxor a f (by rw [lt, ld]) hfa) (dxor b g (by rw [lt', ld']) hgb)
    have sf : ∀ j, 2 * 2 ^ k ≤ j → f j = false := fun j hj => hfa.support j (by omega)
    have sg : ∀ j, 2 * 2 ^ k ≤ j → g j = false := fun j hj => hgb.support j (by omega)
    have slo : ∀ (u : Nat → Bool) j, 2 ^ k ≤ j → lo (2 ^ k) u j = false := fun u j hj => lo_support _ u j hj
    have shi : ∀ (u : Nat → Bool), (∀ j, 2 * 2 ^ k ≤ j → u j = false) → ∀ j, 2 ^ k ≤ j → hi (2 ^ k) u j = false :=
      fun u hu j hj => hu _ (by omega)
    have sxor : ∀ (u : Nat → Bool), (∀ j, 2 * 2 ^ k ≤ j → u j = false) → ∀ j, 2 ^ k ≤ j →
        (lo (2 ^ k) u j ^^ hi (2 ^ k) u j) = false :=
      fun u hu j hj => by rw [slo u j hj, shi u hu j hj]; rfl
    intro i
    rw [hr i, hk, karatsuba, combine, gd_map_range]
    by_cases hi4 : i < 4 * 2 ^ k - 1
    · rw [if_pos hi4, Lin.val_add, Lin.val_add, h0 i]
      by_cases c1 : 2 ^ k ≤ i
      · rw [if_pos c1, Lin.val_add, Lin.val_add, hm, h0, h2]
        by_cases c2 : 2 * 2 ^ k ≤ i
        · rw [if_pos c2, h2]; simp [c1, c2]
        · rw [if_neg c2]; simp [c1, c2]
      · rw [if_neg c1, if_neg (by omega : ¬ 2 * 2 ^ k ≤ i)]; simp [c1, show ¬ 2 * 2 ^ k ≤ i by omega]
    · rw [if_neg hi4]
      have z0 := pmul_support (2 ^ k) _ _ i (slo f) (slo g) (by omega)
      have zm := pmul_support (2 ^ k) _ _ (i - 2 ^ k) (sxor f sf) (sxor g sg) (by omega)
      have zm0 := pmul_support (2 ^ k) _ _ (i - 2 ^ k) (slo f) (slo g) (by omega)
      have zm2 := pmul_support (2 ^ k) _ _ (i - 2 ^ k) (shi f sf) (shi g sg) (by omega)
      have z2 := pmul_support (2 ^ k) _ _ (i - 2 * 2 ^ k) (shi f sf) (shi g sg) (by omega)
      simp [z0, zm, zm0, zm2, z2]

/-! ### Well-formedness of `kara` -/

def LBelow (k : Nat) (x : List Lin) : Prop := ∀ l ∈ x, l.below k = true

theorem LBelow.mono {k k' : Nat} {x : List Lin} (h : LBelow k x) (hk : k ≤ k') : LBelow k' x :=
  fun l hl => Lin.below_mono (h l hl) hk

theorem LBelow.gd {k : Nat} {x : List Lin} (h : LBelow k x) (i : Nat) : (gd x i).below k = true := by
  simp only [PqTlsn.Circuit.Gf128.gd, List.getD_eq_getElem?_getD]
  cases hg : x[i]? with
  | none => rfl
  | some l => exact h l (List.mem_of_getElem? hg)

theorem LBelow.take {k : Nat} {x : List Lin} (h : LBelow k x) (n : Nat) : LBelow k (x.take n) :=
  fun l hl => h l (List.mem_of_mem_take hl)

theorem LBelow.drop {k : Nat} {x : List Lin} (h : LBelow k x) (n : Nat) : LBelow k (x.drop n) :=
  fun l hl => h l (List.mem_of_mem_drop hl)

theorem LBelow.xor {k : Nat} {x y : List Lin} (hx : LBelow k x) (hy : LBelow k y) : LBelow k (xorL x y) := by
  intro l hl
  simp only [xorL, List.mem_iff_getElem, List.getElem_zipWith, List.length_zipWith] at hl
  obtain ⟨i, hi, rfl⟩ := hl
  exact Lin.below_add (hx _ (List.getElem_mem _)) (hy _ (List.getElem_mem _))

theorem commitL_cons (l : Lin) (x : List Lin) :
    commitL (l :: x) = (do let b ← emit c0 c0 l; let bs ← commitL x; pure (b :: bs)) := rfl

theorem fresh_commitL : ∀ {x : List Lin} {k : Nat}, LBelow k x → Fresh (commitL x) k fun m y => LBelow m y
  | [], _, _ => Fresh.pure _ fun _ _ _ hl => absurd hl List.not_mem_nil
  | l :: x, _, h => by
    rw [commitL_cons]
    have ht : LBelow _ x := fun l' hl' => h l' (List.mem_cons_of_mem _ hl')
    refine Fresh.bind (fresh_emit rfl rfl (h l List.mem_cons_self)) fun b n hn hb => ?_
    refine Fresh.bind (fresh_commitL (ht.mono hn)) fun bs n' hn' hbs => Fresh.pure _ fun n'' hn'' l' hl' => ?_
    rcases List.mem_cons.mp hl' with rfl | hm
    · exact Lin.below_mono hb (by omega)
    · exact Lin.below_mono (hbs l' hm) hn''

theorem LBelow.combine {k : Nat} (h : Nat) {p0 p2 pm : List Lin} (h0 : LBelow k p0) (h2 : LBelow k p2)
    (hm : LBelow k pm) : LBelow k (combine h p0 p2 pm) := by
  intro l hl
  simp only [PqTlsn.Circuit.Gf128.combine, List.mem_map, List.mem_range] at hl
  obtain ⟨i, _, rfl⟩ := hl
  refine Lin.below_add (Lin.below_add (h0.gd i) ?_) ?_
  · split
    · exact Lin.below_add (Lin.below_add (hm.gd _) (h0.gd _)) (h2.gd _)
    · rfl
  · split
    · exact h2.gd _
    · rfl

theorem fresh_kara : ∀ (k : Nat) {a b : List Lin} {n : Nat}, LBelow n a → LBelow n b →
    Fresh (kara k a b) n fun m r => LBelow m r
  | 0, a, b, _, ha, hb => Fresh.bind (fresh_emit (ha.gd 0) (hb.gd 0) rfl) fun p m _ hp =>
      Fresh.pure _ fun m' hm' l hl => by
        rw [List.mem_singleton.mp hl]; exact Lin.below_mono hp hm'
  | k + 1, a, b, _, ha, hb => by
    unfold kara
    refine Fresh.bind (fresh_kara k (ha.take _) (hb.take _)) fun p0 n1 h1 hp0 => ?_
    refine Fresh.bind (fresh_kara k ((ha.mono h1).drop _) ((hb.mono h1).drop _)) fun p2 n2 h2 hp2 => ?_
    refine Fresh.bind (fresh_kara k ((((ha.mono h1).mono h2).take _).xor (((ha.mono h1).mono h2).drop _))
      ((((hb.mono h1).mono h2).take _).xor (((hb.mono h1).mono h2).drop _))) fun pm n3 h3 hpm => ?_
    exact fresh_commitL (LBelow.combine _ ((hp0.mono h2).mono h3) (hp2.mono h3) hpm)

/-! ## Reduction -/

/-- Add `x^k · poly` times the coefficient of `x^(128 + k)`, on 255 forms. -/
def redStep (k : Nat) (x : List Lin) : List Lin :=
  (List.range 255).map fun j => (gd x j).add (if (poly <<< k).testBit j then gd x (128 + k) else c0)

def redAll : Nat → List Lin → List Lin
  | 0, x => x
  | k + 1, x => redAll k (redStep k x)

theorem poly_lt : poly < 2 ^ 129 := by decide

theorem testBit_big (p j : Nat) (hp : p < 2 ^ 255) (hj : 255 ≤ j) : p.testBit j = false :=
  Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hp (Nat.pow_le_pow_right (by decide) hj))

theorem step_lt (k p : Nat) (hk : k < 127) (hp : p < 2 ^ 255) :
    (if p.testBit (128 + k) then p ^^^ (poly <<< k) else p) < 2 ^ 255 := by
  split
  · refine Nat.xor_lt_two_pow hp ?_
    rw [Nat.shiftLeft_eq]
    calc poly * 2 ^ k < 2 ^ 129 * 2 ^ k := Nat.mul_lt_mul_of_pos_right poly_lt (Nat.two_pow_pos k)
      _ = 2 ^ (129 + k) := (Nat.pow_add 2 129 k).symm
      _ ≤ 2 ^ 255 := Nat.pow_le_pow_right (by decide) (by omega)
  · exact hp

theorem redStep_den (w : Nat → Bool) (k : Nat) (hk : k < 127) (x : List Lin) (p : Nat) (hp : p < 2 ^ 255)
    (hx : DenL w x p.testBit) :
    DenL w (redStep k x) (if p.testBit (128 + k) then p ^^^ (poly <<< k) else p).testBit := by
  intro j
  rw [redStep, gd_map_range]
  by_cases hj : j < 255
  · rw [if_pos hj, Lin.val_add, hx j]
    rcases Bool.eq_false_or_eq_true ((poly <<< k).testBit j) with hb | hb <;>
      rcases Bool.eq_false_or_eq_true (p.testBit (128 + k)) with ht | ht
    · rw [if_pos hb, if_pos ht, hx, ht, Nat.testBit_xor, hb]
    · rw [if_pos hb, if_neg (by simp [ht]), hx, ht]; simp
    · rw [if_neg (by simp [hb]), if_pos ht, Nat.testBit_xor, hb]; simp
    · rw [if_neg (by simp [hb]), if_neg (by simp [ht])]; simp
  · rw [if_neg hj, testBit_big _ j (step_lt k p hk hp) (by omega)]; rfl

theorem redAll_den (w : Nat → Bool) : ∀ (k : Nat), k ≤ 127 → ∀ (x : List Lin) (p : Nat), p < 2 ^ 255 →
    DenL w x p.testBit → DenL w (redAll k x) (reduceFrom k p).testBit
  | 0, _, _, _, _, hx => hx
  | k + 1, hk, x, p, hp, hx =>
    redAll_den w k (by omega) _ _ (step_lt k p (by omega) hp) (redStep_den w k (by omega) x p hp hx)

theorem LBelow.redStep {n : Nat} (k : Nat) {x : List Lin} (h : LBelow n x) : LBelow n (redStep k x) := by
  intro l hl
  simp only [PqTlsn.Circuit.Gf128.redStep, List.mem_map, List.mem_range] at hl
  obtain ⟨j, _, rfl⟩ := hl
  refine Lin.below_add (h.gd j) ?_
  split
  · exact h.gd _
  · rfl

theorem LBelow.redAll {n : Nat} : ∀ (k : Nat) {x : List Lin}, LBelow n x → LBelow n (redAll k x)
  | 0, _, h => h
  | k + 1, _, h => LBelow.redAll k (h.redStep k)

/-! ## The emitted circuit -/

def aIn : List Lin := (List.range 128).map Lin.wire
def bIn : List Lin := (List.range 128).map fun i => Lin.wire (128 + i)

def mulB : B (List Lin) := do
  let p ← kara 7 aIn bIn
  commitL ((redAll 127 p).take 128)

def mulRaw : Circuit := circuit 256 mulB id

/-- Multiplication in `GF(2^128)` (SP 800-38D §6.3). -/
def mulCircuit : Circuit := mulRaw.norm

theorem aIn_below : LBelow 256 aIn := by
  intro l hl
  simp only [aIn, List.mem_map, List.mem_range] at hl
  obtain ⟨i, hi, rfl⟩ := hl
  simp [Lin.below, Lin.wire]; omega

theorem bIn_below : LBelow 256 bIn := by
  intro l hl
  simp only [bIn, List.mem_map, List.mem_range] at hl
  obtain ⟨i, hi, rfl⟩ := hl
  simp [Lin.below, Lin.wire]; omega

theorem mulRaw_wf : mulRaw.Wf = true :=
  Fresh.wf (Fresh.bind (fresh_kara 7 aIn_below bIn_below) fun _ _ _ hp =>
    fresh_commitL ((hp.redAll 127).take 128)) _

theorem mulCircuit_wf : mulCircuit.Wf = true := Circuit.wf_norm mulRaw_wf

/-- The input bits for `(a, b)`. -/
def mulInput (a b : Nat) (t : Nat) : Bool := if t < 128 then a.testBit t else b.testBit (t - 128)

theorem clmul_lt (n a b : Nat) (hb : b < 2 ^ 128) (hn : n ≤ 128) : clmul n a b < 2 ^ 255 := by
  induction n with
  | zero => simp [clmul]
  | succ n ih =>
    simp only [clmul]
    refine Nat.xor_lt_two_pow (ih (by omega)) ?_
    split
    · rw [Nat.shiftLeft_eq]
      calc b * 2 ^ n < 2 ^ 128 * 2 ^ n := Nat.mul_lt_mul_of_pos_right hb (Nat.two_pow_pos n)
        _ = 2 ^ (128 + n) := (Nat.pow_add 2 128 n).symm
        _ ≤ 2 ^ 255 := Nat.pow_le_pow_right (by decide) (by omega)
    · exact Nat.two_pow_pos 255

theorem testBit_high (a t : Nat) (ha : a < 2 ^ 128) (ht : 128 ≤ t) : a.testBit t = false :=
  Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le ha (Nat.pow_le_pow_right (by decide) ht))

/-- **The emitted circuit multiplies in `GF(2^128)`.** For `a, b < 2^128`, evaluating the rows of
`mulCircuit` from the bits of `(a, b)` (what `pqtlsn-mpc` does with `gf128_mul.xorand`), output
`i < 128` is the coefficient of `x^i` in `gmul a b`. -/
theorem gf128_circuit_eval (a b : Nat) (ha : a < 2 ^ 128) (hb : b < 2 ^ 128) (i : Nat) (hi : i < 128) :
    (mulCircuit.outputs.getD i (Lin.const false)).val (mulCircuit.eval (mulInput a b)) = (gmul a b).testBit i := by
  rw [mulCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hsat := mulRaw.eval_sat mulRaw_wf (mulInput a b)
  have hin : ∀ t, t < 256 → mulRaw.eval (mulInput a b) t = mulInput a b t :=
    fun t ht => mulRaw.eval_input mulRaw_wf _ t ht
  have da : DenL (mulRaw.eval (mulInput a b)) aIn a.testBit := fun t => by
    rw [aIn, gd_map_range]
    by_cases ht : t < 128
    · rw [if_pos ht, Lin.val_wire, hin t (by omega), mulInput, if_pos ht]
    · rw [if_neg ht, testBit_high a t ha (by omega)]; rfl
  have db : DenL (mulRaw.eval (mulInput a b)) bIn b.testBit := fun t => by
    rw [bIn, gd_map_range]
    by_cases ht : t < 128
    · rw [if_pos ht, Lin.val_wire, hin (128 + t) (by omega), mulInput, if_neg (by omega),
        show 128 + t - 128 = t by omega]
    · rw [if_neg ht, testBit_high b t hb (by omega)]; rfl
  have hp : Sound mulB fun w y => DenL w aIn a.testBit → DenL w bIn b.testBit →
      ∀ j, j < 128 → (gd y j).val w = (gmul a b).testBit j := by
    refine Sound.bind (kara_sound 7 aIn bIn a.testBit b.testBit (by simp [aIn]) (by simp [bIn])) fun p =>
      (commitL_sound ((redAll 127 p).take 128)).mono ?_
    intro w y hy hpd hda hdb j hj
    have hc : DenL w p (clmul 128 a b).testBit := fun t => by
      rw [clmul_testBit]; exact hpd hda hdb t
    rw [hy j, gd_take, if_pos hj, gmul]
    exact redAll_den w 127 (Nat.le_refl _) p _ (clmul_lt 128 a b hb (Nat.le_refl _)) hc j
  exact hp.circuit 256 id _ hsat da db i hi

end PqTlsn.Circuit.Gf128
