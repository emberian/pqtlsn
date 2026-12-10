import PqTlsn.Circuit.Arith

/-! # `PqTlsn.Circuit.MulMod` — multiplication modulo `2^130 - 5`

`mulMod x y` computes `(X · Y) mod p` for `p = 2^130 - 5` (Poly1305's prime) on any two 130-bit
operands, least significant bit first, in three parts:

* **the product** (`mulLoop`), by shift-and-add from the low bit of `Y`, keeping only a 130-bit
  window. Step `i` adds `y_i · X` to the window on 131 bits (`muxN` against zero, then `addN`), emits
  the sum's low bit as product bit `i` and keeps the rest as the next window. After 130 steps the
  emitted bits are the low half `lo` of `X · Y` and the window is the high half `hi`. Each step costs
  130 AND rows for the mask and 131 for the adder;
* **two folds** by `2^130 ≡ 5`: `lo + 5 hi` on 133 bits, whose bits from 130 up are a value
  `h2 < 6`, then `l2 + 5 h2` with `l2` its low 130 bits;
* **the last reduction** by the proved `addMod`, since `l2 + 5 h2 < 2^130 + 30 < 2 p`.

`mulMod_circuit_eval` states the emitted circuit's outputs for every pair of 130-bit inputs: no
precondition, the operands need not be reduced. -/

namespace PqTlsn.Circuit.MulMod

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.ModArith PqTlsn.Circuit.Arith

set_option autoImplicit false

/-! ## Values that depend on the assignment -/

theorem addN_at {n : Nat} {x y : Vector Lin (n + 2)} (X Y : Nat) :
    Sound (addN x y) fun w z => DenV w x X → DenV w y Y → DenV w z (X + Y) := addN_val

/-! ## One step -/

/-- `h + g · x` on `n + 3` bits; the low bit leaves, bits `1 ..` are the next window. -/
def mulStep {n : Nat} (x : Vector Lin (n + 2)) (g : Lin) (h : Vector Lin (n + 2)) :
    B (Vector Lin (n + 2) × Lin) := do
  let mx ← muxN g x (constN (n + 2) 0)
  let s ← addN (n := n + 1) (ext h) (ext mx)
  pure (Vector.ofFn fun i => s[i.val + 1]'(by have := i.isLt; omega), s[0])

theorem mulStep_sound {n : Nat} (x : Vector Lin (n + 2)) (g : Lin) (h : Vector Lin (n + 2)) (X H : Nat)
    (G : Bool) (hX : X < 2 ^ (n + 2)) (hH : H < 2 ^ (n + 2)) :
    Sound (mulStep x g h) fun w o => DenV w x X → DenV w h H → g.val w = G →
      DenV w o.1 ((H + (if G then X else 0)) / 2) ∧ o.2.val w = (H + (if G then X else 0)).testBit 0 := by
  refine Sound.bind (muxN_sound g x (constN (n + 2) 0) X 0) fun mx =>
    Sound.bind (addN_at (n := n + 1) (x := ext h) (y := ext mx) H (if G then X else 0)) fun s => Sound.pure _ ?_
  intro w hs hmx hx hh hg
  have hm := hmx (fun _ => hx) (fun _ => DenV.constN w _ 0)
  rw [hg] at hm
  have hm' : DenV w mx (if G then X else 0) := by cases G <;> simpa using hm
  have hc : (if G then X else 0) < 2 ^ (n + 2) := by cases G <;> simp [hX, Nat.two_pow_pos]
  have hS := hs (hh.ext hH) (hm'.ext hc)
  refine ⟨fun i hi => ?_, hS 0 (by omega)⟩
  simp only [Vector.getElem_ofFn]
  rw [hS (i + 1) (by omega), Nat.testBit_div_two]

/-! ## The product -/

/-- The bits `lo` denote the low `lo.length` bits of `V`. -/
def LoDen (w : Nat → Bool) (lo : List Lin) (V : Nat) : Prop :=
  ∀ (j : Nat) (hj : j < lo.length), lo[j].val w = V.testBit j

/-- The forms `gs` denote the bits of `G`. -/
def BitsDen (w : Nat → Bool) (gs : List Lin) (G : Nat) : Prop :=
  ∀ (j : Nat) (hj : j < gs.length), gs[j].val w = G.testBit j

/-- Shift-and-add over the multiplier bits `gs`, from window `h` and emitted bits `lo`. -/
def mulLoop {n : Nat} (x : Vector Lin (n + 2)) : List Lin → Vector Lin (n + 2) → List Lin →
    B (Vector Lin (n + 2) × List Lin)
  | [], h, lo => pure (h, lo)
  | g :: gs, h, lo => do
    let o ← mulStep x g h
    mulLoop x gs o.1 (lo ++ [o.2])

theorem add_two_pow_mul_div (r S i : Nat) (hr : r < 2 ^ i) : (r + 2 ^ i * S) / 2 ^ i = S := by
  rw [Nat.add_mul_div_left _ _ (Nat.two_pow_pos i), Nat.div_eq_of_lt hr, Nat.zero_add]

theorem mulLoop_sound {n : Nat} (x : Vector Lin (n + 2)) (X : Nat) (hX : X < 2 ^ (n + 2)) :
    ∀ (gs : List Lin) (h : Vector Lin (n + 2)) (lo : List Lin) (V G : Nat),
      V < 2 ^ (n + 2) * 2 ^ lo.length →
      Sound (mulLoop x gs h lo) fun w o => DenV w x X → DenV w h (V / 2 ^ lo.length) → LoDen w lo V →
        BitsDen w gs G →
        DenV w o.1 ((V + X * (G % 2 ^ gs.length) * 2 ^ lo.length) / 2 ^ (lo.length + gs.length)) ∧
          o.2.length = lo.length + gs.length ∧ LoDen w o.2 (V + X * (G % 2 ^ gs.length) * 2 ^ lo.length)
  | [], h, lo, V, G, _ => Sound.pure _ fun w hx hh hlo _ => by
      simp only [List.length_nil, Nat.pow_zero, Nat.mod_one, Nat.mul_zero, Nat.zero_mul, Nat.add_zero]
      exact ⟨hh, trivial, hlo⟩
  | g :: gs, h, lo, V, G, hV => by
    obtain ⟨i, hi⟩ : ∃ i, i = lo.length := ⟨_, rfl⟩
    rw [← hi] at hV ⊢
    have hi2 : 0 < 2 ^ i := Nat.two_pow_pos i
    obtain ⟨H, hHd⟩ : ∃ H, H = V / 2 ^ i := ⟨_, rfl⟩
    have hH : H < 2 ^ (n + 2) := by
      rw [hHd]; exact Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm]; exact hV)
    obtain ⟨c, hcd⟩ : ∃ c, c = if G.testBit 0 then X else 0 := ⟨_, rfl⟩
    have hc : c < 2 ^ (n + 2) := by rw [hcd]; split <;> omega
    have hcX : c = X * (G % 2) := by
      rw [hcd, Nat.testBit_zero]
      rcases Nat.mod_two_eq_zero_or_one G with h0 | h1
      · simp [h0]
      · simp [h1]
    obtain ⟨V', hV'd⟩ : ∃ V', V' = V % 2 ^ i + 2 ^ i * (H + c) := ⟨_, rfl⟩
    have hmod : V % 2 ^ i < 2 ^ i := Nat.mod_lt _ hi2
    have hV'S : V' / 2 ^ i = H + c := by rw [hV'd]; exact add_two_pow_mul_div _ _ _ hmod
    have hVeq : V' = V + c * 2 ^ i := by
      have := Nat.mod_add_div V (2 ^ i)
      rw [hV'd, Nat.mul_add, hHd, Nat.mul_comm c]; omega
    have hV'mod : V' % 2 ^ i = V % 2 ^ i := by
      rw [hV'd, Nat.add_mul_mod_self_left, Nat.mod_mod]
    have hV'lt : V' < 2 ^ (n + 2) * 2 ^ (i + 1) := by
      have h2 : H + c + 1 ≤ 2 ^ (n + 3) := by rw [Nat.pow_succ]; omega
      have h3 : 2 ^ i * (H + c) + 2 ^ i ≤ 2 ^ i * 2 ^ (n + 3) := by
        rw [← Nat.mul_succ]; exact Nat.mul_le_mul_left _ h2
      have e : 2 ^ i * 2 ^ (n + 3) = 2 ^ (n + 2) * 2 ^ (i + 1) := by
        rw [← Nat.pow_add, ← Nat.pow_add]; congr 1; omega
      rw [hV'd]; omega
    refine Sound.bind (mulStep_sound x g h X H (G.testBit 0) hX hH) fun o => ?_
    have hlen : (lo ++ [o.2]).length = i + 1 := by simp [hi]
    refine (mulLoop_sound x X hX gs o.1 (lo ++ [o.2]) V' (G / 2) (by rw [hlen]; exact hV'lt)).mono ?_
    intro w r hr hstep hx hh hlo hbits
    have hg : g.val w = G.testBit 0 := hbits 0 (by simp)
    rw [← hHd] at hh
    obtain ⟨ho1, ho2⟩ := hstep hx hh hg
    rw [← hcd] at ho1 ho2
    have hbits' : BitsDen w gs (G / 2) := fun j hj => by
      have := hbits (j + 1) (by simp; omega)
      simpa [Nat.testBit_div_two] using this
    have hlo' : LoDen w (lo ++ [o.2]) V' := fun j hj => by
      rw [hlen] at hj
      by_cases hji : j < i
      · rw [List.getElem_append_left (by omega), hlo j (by omega)]
        have e1 : V'.testBit j = (V' % 2 ^ i).testBit j := by
          rw [Nat.testBit_mod_two_pow]; simp [hji]
        have e2 : V.testBit j = (V % 2 ^ i).testBit j := by
          rw [Nat.testBit_mod_two_pow]; simp [hji]
        rw [e1, e2, hV'mod]
      · have hj' : j = i := by omega
        subst hj'
        rw [List.getElem_append_right (by omega)]
        simp only [← hi, Nat.sub_self, List.getElem_cons_zero]
        rw [ho2, ← hV'S, Nat.testBit_div_two_pow, Nat.zero_add]
    have hh' : DenV w o.1 (V' / 2 ^ (lo ++ [o.2]).length) := by
      rw [hlen, Nat.pow_succ, ← Nat.div_div_eq_div_mul, hV'S]; exact ho1
    obtain ⟨r1, r2, r3⟩ := hr hx hh' hlo' hbits'
    have hsum : V' + X * (G / 2 % 2 ^ gs.length) * 2 ^ (lo ++ [o.2]).length =
        V + X * (G % 2 ^ (g :: gs).length) * 2 ^ i := by
      have hG : G % 2 ^ (gs.length + 1) = G % 2 + 2 * (G / 2 % 2 ^ gs.length) := by
        rw [Nat.pow_succ, Nat.mul_comm (2 ^ gs.length) 2, Nat.mod_mul, Nat.add_comm]
      rw [hlen, List.length_cons, hG, hVeq, hcX, Nat.pow_succ]
      generalize G % 2 = a
      generalize G / 2 % 2 ^ gs.length = b
      generalize 2 ^ i = P
      rw [Nat.mul_add X a (2 * b), Nat.add_mul, Nat.add_assoc]
      congr 2
      simp only [Nat.mul_comm, Nat.mul_assoc, Nat.mul_left_comm]
    refine ⟨?_, ?_, ?_⟩
    · rw [← hsum, show i + (g :: gs).length = (lo ++ [o.2]).length + gs.length by simp; omega]
      exact r1
    · rw [r2]; simp; omega
    · rw [← hsum]; exact r3

/-! ## Reduction modulo `2^130 - 5` -/

/-- `x` with three zero bits on top. -/
def ext3 {m : Nat} (x : Vector Lin m) : Vector Lin (m + 3) := ext (ext (ext x))

theorem DenV.ext3 {m : Nat} {w : Nat → Bool} {x : Vector Lin m} {X : Nat} (h : DenV w x X) (hX : X < 2 ^ m) :
    DenV w (ext3 x) X :=
  ((h.ext hX).ext (by rw [Nat.pow_succ]; omega)).ext (by rw [Nat.pow_succ, Nat.pow_succ]; omega)

/-- `x · 4` on `m + 3` bits. -/
def shl2 {m : Nat} (x : Vector Lin m) : Vector Lin (m + 3) :=
  Vector.ofFn fun i => if h : 2 ≤ i.val ∧ i.val - 2 < m then x[i.val - 2] else Lin.const false

theorem DenV.shl2 {m : Nat} {w : Nat → Bool} {x : Vector Lin m} {X : Nat} (h : DenV w x X) (hX : X < 2 ^ m) :
    DenV w (shl2 x) (4 * X) := fun i hi => by
  simp only [MulMod.shl2, Vector.getElem_ofFn]
  have e4 : 4 * X = 2 ^ 2 * X := rfl
  rw [e4, Nat.testBit_two_pow_mul]
  split
  · rename_i hc; rw [h _ hc.2]; simp [show 2 ≤ i from hc.1]
  · rename_i hc
    simp only [Lin.val_const]
    by_cases h2 : 2 ≤ i
    · have : m ≤ i - 2 := by omega
      simp [h2, Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hX (Nat.pow_le_pow_right (by omega) this))]
    · simp [h2]

/-- Bits `base .. base + k - 1` of `x`, then zeros up to width `m`. -/
def window {m' : Nat} (x : Vector Lin m') (m base k : Nat) : Vector Lin m :=
  Vector.ofFn fun i => if h : i.val < k ∧ base + i.val < m' then x[base + i.val] else Lin.const false

theorem DenV.window {m' : Nat} {w : Nat → Bool} {x : Vector Lin m'} {X : Nat} (h : DenV w x X)
    (hX : X < 2 ^ m') (m base k : Nat) : DenV w (window x m base k) (X / 2 ^ base % 2 ^ k) := fun i hi => by
  simp only [MulMod.window, Vector.getElem_ofFn, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
  split
  · rename_i hc; rw [h _ hc.2, Nat.add_comm]; simp [hc.1]
  · rename_i hc
    simp only [Lin.val_const]
    by_cases hik : i < k
    · have : m' ≤ i + base := by omega
      simp [hik, Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hX (Nat.pow_le_pow_right (by omega) this))]
    · simp [hik]

/-- `2^130 ≡ 5` modulo `p1305`. -/
theorem fold_mod (a b : Nat) : (a + 2 ^ 130 * b) % p1305 = (a + 5 * b) % p1305 := by
  have : a + 2 ^ 130 * b = a + 5 * b + b * p1305 := by simp only [p1305]; omega
  rw [this, Nat.add_mul_mod_self_right]

/-- `(X · Y) mod (2^130 - 5)` on 130-bit operands. -/
def mulMod (x y : Vector Lin 130) : B (Vector Lin 130) := do
  let o ← mulLoop (n := 128) x y.toList (constN 130 0) []
  let loV : Vector Lin 130 := Vector.ofFn fun i => o.2.getD i.val (Lin.const false)
  let f ← addN (n := 131) (ext3 o.1) (shl2 o.1)
  let s ← addN (n := 131) (ext3 loV) f
  let h2 := window s 3 130 3
  let t ← addN (n := 3) (window h2 5 0 3) (window (shl2 h2) 5 0 5)
  addMod 128 p1305 (window s 130 0 130) (window t 130 0 5)

theorem lo_den {w : Nat → Bool} {l : List Lin} {P : Nat} (hl : l.length = 130) (h : LoDen w l P) :
    DenV w (Vector.ofFn (n := 130) fun i => l.getD i.val (Lin.const false)) (P % 2 ^ 130) := fun i hi => by
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD, Nat.testBit_mod_two_pow, hi, decide_true,
    Bool.true_and]
  rw [List.getElem?_eq_getElem (by omega), Option.getD_some]; exact h i (by omega)

theorem mulMod_sound (x y : Vector Lin 130) (X Y : Nat) (hX : X < 2 ^ 130) (hY : Y < 2 ^ 130) :
    Sound (mulMod x y) fun w o => DenV w x X → DenV w y Y → DenV w o ((X * Y) % p1305) := by
  have hprod : X * Y < 2 ^ 130 * 2 ^ 130 := Nat.mul_lt_mul'' hX hY
  obtain ⟨hi, hhid⟩ : ∃ hi, hi = X * Y / 2 ^ 130 := ⟨_, rfl⟩
  obtain ⟨lo, hlod⟩ : ∃ lo, lo = X * Y % 2 ^ 130 := ⟨_, rfl⟩
  have hhi : hi < 2 ^ 130 := by rw [hhid]; exact Nat.div_lt_of_lt_mul hprod
  have hlo : lo < 2 ^ 130 := by rw [hlod]; exact Nat.mod_lt _ (Nat.two_pow_pos _)
  have hP : X * Y = lo + 2 ^ 130 * hi := by have := Nat.mod_add_div (X * Y) (2 ^ 130); omega
  obtain ⟨s, hsd⟩ : ∃ s, s = lo + 5 * hi := ⟨_, rfl⟩
  have hs : s < 2 ^ 133 := by
    have : 2 ^ 133 = 8 * 2 ^ 130 := by rw [show 133 = 3 + 130 from rfl, Nat.pow_add]
    omega
  obtain ⟨l2, hl2d⟩ : ∃ l2, l2 = s % 2 ^ 130 := ⟨_, rfl⟩
  obtain ⟨h2, hh2d⟩ : ∃ h2, h2 = s / 2 ^ 130 := ⟨_, rfl⟩
  have hl2 : l2 < 2 ^ 130 := by rw [hl2d]; exact Nat.mod_lt _ (Nat.two_pow_pos _)
  have hh2 : h2 < 6 := by
    rw [hh2d]; apply Nat.div_lt_of_lt_mul
    have : 6 * 2 ^ 130 = 2 ^ 130 * 6 := Nat.mul_comm _ _
    omega
  have hsplit : s = l2 + 2 ^ 130 * h2 := by have := Nat.mod_add_div s (2 ^ 130); omega
  have hp : p1305 = 2 ^ 130 - 5 := rfl
  refine Sound.bind (mulLoop_sound (n := 128) x X hX y.toList (constN 130 0) [] 0 Y (by simp)) fun o => ?_
  refine Sound.bind (addN_at (n := 131) (x := ext3 o.1) (y := shl2 o.1) hi (4 * hi)) fun f => ?_
  refine Sound.bind (addN_at (n := 131) (x := ext3 (Vector.ofFn fun i => o.2.getD i.val (Lin.const false)))
    (y := f) lo (5 * hi)) fun sv => ?_
  refine Sound.bind (addN_at (n := 3) (x := window (window sv 3 130 3) 5 0 3)
    (y := window (shl2 (window sv 3 130 3)) 5 0 5) h2 (4 * h2)) fun t => ?_
  refine (addMod_sound 128 p1305 (window sv 130 0 130) (window t 130 0 5) l2 (5 * h2) hl2 (by omega)
    (by rw [hp]; omega) (by rw [hp]; omega) (by rw [hp]; omega)).mono ?_
  intro w r hr ht hsv hf hloop hx hy
  have hY' : Y % 2 ^ 130 = Y := Nat.mod_eq_of_lt hY
  obtain ⟨r1, r2, r3⟩ := hloop hx (by simpa using DenV.constN w 130 0) (fun j hj => by simp at hj)
    (fun j hj => by simpa using hy j (by simpa using hj))
  simp only [Vector.length_toList, List.length_nil, Nat.zero_add, Nat.pow_zero, Nat.mul_one, hY',
    List.length_nil] at r1 r2 r3
  rw [← hhid] at r1
  have hf' := hf (DenV.ext3 r1 hhi) (DenV.shl2 r1 hhi)
  rw [show hi + 4 * hi = 5 * hi by omega] at hf'
  have hlo' : DenV w (Vector.ofFn fun i : Fin 130 => o.2.getD i.val (Lin.const false)) lo := by
    rw [hlod]; exact lo_den r2 r3
  have hs' := hsv (DenV.ext3 hlo' hlo) hf'
  rw [← hsd] at hs'
  have hw : DenV w (window sv 3 130 3) h2 := by
    have := DenV.window hs' hs 3 130 3
    rwa [← hh2d, Nat.mod_eq_of_lt (by omega : h2 < 2 ^ 3)] at this
  have ha : DenV w (window (window sv 3 130 3) 5 0 3) h2 := by
    have := DenV.window hw (by omega : h2 < 2 ^ 3) 5 0 3
    rwa [Nat.pow_zero, Nat.div_one, Nat.mod_eq_of_lt (by omega : h2 < 2 ^ 3)] at this
  have hb : DenV w (window (shl2 (window sv 3 130 3)) 5 0 5) (4 * h2) := by
    have := DenV.window (DenV.shl2 hw (by omega : h2 < 2 ^ 3)) (by omega : 4 * h2 < 2 ^ (3 + 3)) 5 0 5
    rwa [Nat.pow_zero, Nat.div_one, Nat.mod_eq_of_lt (by omega : 4 * h2 < 2 ^ 5)] at this
  have ht' := ht ha hb
  rw [show h2 + 4 * h2 = 5 * h2 by omega] at ht'
  have hl : DenV w (window sv 130 0 130) l2 := by
    have := DenV.window hs' hs 130 0 130
    rwa [Nat.pow_zero, Nat.div_one, ← hl2d] at this
  have h5 : DenV w (window t 130 0 5) (5 * h2) := by
    have := DenV.window ht' (by omega : 5 * h2 < 2 ^ 5) 130 0 5
    rwa [Nat.pow_zero, Nat.div_one, Nat.mod_eq_of_lt (by omega : 5 * h2 < 2 ^ 5)] at this
  have hres := hr hl h5
  have hcong : (l2 + 5 * h2) % p1305 = X * Y % p1305 := by
    rw [← fold_mod, ← hsplit, hsd, ← fold_mod, ← hP]
  rwa [hcong] at hres

/-! ## Well-formedness -/

theorem fresh_mulStep {n k : Nat} {x h : Vector Lin (n + 2)} {g : Lin} (hx : VBelow k x) (hg : g.below k = true)
    (hh : VBelow k h) : Fresh (mulStep x g h) k fun m o => VBelow m o.1 ∧ o.2.below m = true :=
  Fresh.bind (fresh_muxN hg hx (vbelow_constN _ _ _)) fun _ n1 h1 hmx =>
  Fresh.bind (fresh_addN (vbelow_ext (hh.mono h1)) (vbelow_ext hmx)) fun _ _ _ hs =>
  Fresh.pure _ fun _ h3 => ⟨fun i hi => by
    simp only [Vector.getElem_ofFn]; exact Lin.below_mono (hs _ (by omega)) h3,
    Lin.below_mono (hs 0 (by omega)) h3⟩

theorem fresh_mulLoop {n : Nat} (x : Vector Lin (n + 2)) :
    ∀ (gs : List Lin) (h : Vector Lin (n + 2)) (lo : List Lin) (k : Nat), VBelow k x → (∀ g ∈ gs, g.below k = true) →
      VBelow k h → (∀ l ∈ lo, l.below k = true) →
      Fresh (mulLoop x gs h lo) k fun m o => VBelow m o.1 ∧ ∀ l ∈ o.2, l.below m = true
  | [], h, lo, k, _, _, hh, hlo => Fresh.pure _ fun m hm => ⟨hh.mono hm, fun l hl => Lin.below_mono (hlo l hl) hm⟩
  | g :: gs, h, lo, k, hx, hgs, hh, hlo =>
    Fresh.bind (fresh_mulStep hx (hgs g (List.mem_cons_self ..)) hh) fun o m hkm ho =>
      fresh_mulLoop x gs o.1 (lo ++ [o.2]) m (hx.mono hkm)
        (fun g' hg' => Lin.below_mono (hgs g' (List.mem_cons_of_mem _ hg')) hkm) ho.1
        (fun l hl => by
          rcases List.mem_append.mp hl with hl | hl
          · exact Lin.below_mono (hlo l hl) hkm
          · rw [List.mem_singleton.mp hl]; exact ho.2)

theorem vbelow_ext3 {m k : Nat} {x : Vector Lin m} (h : VBelow k x) : VBelow k (ext3 x) :=
  vbelow_ext (vbelow_ext (vbelow_ext h))

theorem vbelow_shl2 {m k : Nat} {x : Vector Lin m} (h : VBelow k x) : VBelow k (shl2 x) := fun i hi => by
  simp only [MulMod.shl2, Vector.getElem_ofFn]; split
  · exact h _ _
  · rfl

theorem vbelow_window {m' k : Nat} {x : Vector Lin m'} (h : VBelow k x) (m base j : Nat) :
    VBelow k (window x m base j) := fun i hi => by
  simp only [MulMod.window, Vector.getElem_ofFn]; split
  · exact h _ _
  · rfl

theorem vbelow_ofList {k : Nat} {l : List Lin} (h : ∀ o ∈ l, o.below k = true) (m : Nat) :
    VBelow k (Vector.ofFn (n := m) fun i => l.getD i.val (Lin.const false)) := fun i hi => by
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
  cases hg : l[i]? with
  | none => rfl
  | some o => exact h o (List.mem_of_getElem? hg)

theorem fresh_mulMod {k : Nat} {x y : Vector Lin 130} (hx : VBelow k x) (hy : VBelow k y) :
    Fresh (mulMod x y) k fun m o => VBelow m o :=
  Fresh.bind (fresh_mulLoop (n := 128) x y.toList (constN 130 0) [] k hx
      (fun g hg => by
        obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hg
        simpa using hy i (by simpa using hi))
      (vbelow_constN _ _ _) (fun _ h => absurd h List.not_mem_nil)) fun o n1 _ ho =>
  Fresh.bind (fresh_addN (vbelow_ext3 ho.1) (vbelow_shl2 ho.1)) fun _ n2 h2 hf =>
  Fresh.bind (fresh_addN (vbelow_ext3 ((vbelow_ofList ho.2 130).mono h2)) hf) fun _ n3 h3 hs =>
  Fresh.bind (fresh_addN (vbelow_window (vbelow_window hs _ _ _) _ _ _)
      (vbelow_window (vbelow_shl2 (vbelow_window hs _ _ _)) _ _ _)) fun _ n4 h4 ht =>
  fresh_addMod (vbelow_window (hs.mono h4) _ _ _) (vbelow_window ht _ _ _)

/-! ## The emitted circuit -/

def mulModCircuit : Circuit := binCircuit 130 mulMod

/-- **The emitted multiplier modulo `2^130 - 5`.** For any `X, Y < 2^130` (`X` at wires `0 .. 129`,
`Y` at `130 .. 259`, least significant bit first), output bit `i` is bit `i` of
`(X · Y) mod (2^130 - 5)`. -/
theorem mulMod_circuit_eval (X Y : Nat) (hX : X < 2 ^ 130) (hY : Y < 2 ^ 130) :
    ∀ (i : Nat) (_ : i < 130),
      (mulModCircuit.outputs.getD i (Lin.const false)).val (mulModCircuit.eval (binInput 130 X Y)) =
        ((X * Y) % p1305).testBit i :=
  binCircuit_eval 130 mulMod (fresh_mulMod (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))) X Y _
    (mulMod_sound _ _ X Y hX hY)

/-- The hypotheses hold at the top of the range, where both operands exceed `p`: the theorem is not
vacuous, and covers unreduced operands. -/
example : (2 ^ 130 - 1 : Nat) < 2 ^ 130 ∧ p1305 < 2 ^ 130 - 1 := by simp [p1305]

end PqTlsn.Circuit.MulMod
