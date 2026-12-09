import PqTlsn.Circuit.XorAnd

/-! # `PqTlsn.Circuit.ModArith` — addition and subtraction modulo a public `p`

On `m = n + 2` bit vectors (least significant bit first), with `0 < p < 2^m`:

* `addMod n p x y` computes `(X + Y) mod p` whenever `X + Y < 2 p`: the sum `S = X + Y` on `m + 1`
  bits (`addN`), then `S + (2^(m+1) - p)` on `m + 2` bits, whose top bit is `p ≤ S` and whose low
  bits are then `S - p`; a multiplexer picks. `3 m + 1` AND rows before constant folding.
* `subMod n p x y` computes `(X + p - Y) mod p` for `X < p`, `Y ≤ p`: `p - Y` as
  `(p + 1) + ¬Y mod 2^m`, then `addMod`.

`DenV w x X` says the forms of `x` evaluate to the low `m` bits of `X`. -/

namespace PqTlsn.Circuit.ModArith

open PqTlsn.Circuit.XorAnd

set_option autoImplicit false

/-- The forms of `x` evaluate to the low `m` bits of `X`. -/
def DenV {m : Nat} (w : Nat → Bool) (x : Vector Lin m) (X : Nat) : Prop :=
  ∀ (i : Nat) (h : i < m), x[i].val w = X.testBit i

theorem DenV.congr {m : Nat} {w : Nat → Bool} {x : Vector Lin m} {X Y : Nat} (h : DenV w x X)
    (hXY : X % 2 ^ m = Y % 2 ^ m) : DenV w x Y := fun i hi => by
  have h1 := Nat.testBit_mod_two_pow X m i
  have h2 := Nat.testBit_mod_two_pow Y m i
  simp only [hi, decide_true, Bool.true_and] at h1 h2
  rw [h i hi, ← h1, hXY, h2]

theorem addN_val {n : Nat} {x y : Vector Lin (n + 2)} {X Y : Nat} :
    Sound (addN x y) fun w z => DenV w x X → DenV w y Y → DenV w z (X + Y) :=
  (addN_sound (X := BitVec.ofNat (n + 2) X) (Y := BitVec.ofNat (n + 2) Y)).mono fun w z h hx hy i hi => by
    have := h (fun k hk => by rw [hx k hk, BitVec.getLsbD_ofNat]; simp [hk])
      (fun k hk => by rw [hy k hk, BitVec.getLsbD_ofNat]; simp [hk]) i hi
    rw [this, BitVec.ofNat_add_ofNat, BitVec.getLsbD_ofNat]; simp [hi]

/-! ## Plumbing -/

/-- `x` with a zero bit on top. -/
def ext {m : Nat} (x : Vector Lin m) : Vector Lin (m + 1) :=
  Vector.ofFn fun i => if h : i.val < m then x[i.val] else Lin.const false

theorem DenV.ext {m : Nat} {w : Nat → Bool} {x : Vector Lin m} {X : Nat} (h : DenV w x X) (hX : X < 2 ^ m) :
    DenV w (ext x) X := fun i hi => by
  simp only [ModArith.ext, Vector.getElem_ofFn]
  split
  · exact h i ‹_›
  · have : i = m := by omega
    subst this; simp [Nat.testBit_lt_two_pow hX]

/-- The low `m` bits of `x`. -/
def low {m k : Nat} (x : Vector Lin (m + k)) : Vector Lin m :=
  Vector.ofFn fun i => x[i.val]'(by have := i.isLt; omega)

theorem DenV.low {m k : Nat} {w : Nat → Bool} {x : Vector Lin (m + k)} {X : Nat} (h : DenV w x X) :
    DenV w (ModArith.low (m := m) x) X := fun i hi => by
  simp only [ModArith.low, Vector.getElem_ofFn]; exact h i (by omega)

/-- The constant `v`. -/
def constN (m v : Nat) : Vector Lin m := Vector.ofFn fun i => Lin.const (v.testBit i.val)

theorem DenV.constN (w : Nat → Bool) (m v : Nat) : DenV w (ModArith.constN m v) v := fun i hi => by
  simp [ModArith.constN]

/-- Bitwise complement (XOR with the constant one; no rows). -/
def notN {m : Nat} (x : Vector Lin m) : Vector Lin m := Vector.ofFn fun i => x[i].add (Lin.const true)

theorem DenV.not {m : Nat} {w : Nat → Bool} {x : Vector Lin m} {X : Nat} (h : DenV w x X) (hX : X < 2 ^ m) :
    DenV w (notN x) (2 ^ m - 1 - X) := fun i hi => by
  have e : 2 ^ m - 1 - X = (~~~(BitVec.ofNat m X)).toNat := by
    rw [BitVec.toNat_not, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hX]
  simp only [notN, Vector.getElem_ofFn, Lin.val_add, Lin.val_const, e, BitVec.testBit_toNat,
    BitVec.getLsbD_not, BitVec.getLsbD_ofNat, hi, decide_true, Bool.true_and, Bool.xor_true]
  exact congrArg (fun b => !b) (h i hi)

/-- `if g then t else s`: one AND row. -/
def mux (g t s : Lin) : B Lin := emit g (t.add s) s

theorem mux_sound (g t s : Lin) :
    Sound (mux g t s) fun w o => o.val w = if g.val w then t.val w else s.val w :=
  (Sound.emit _ _ _).mono fun w o h => by
    rw [h]; simp only [Lin.val_add]; cases g.val w <;> cases t.val w <;> cases s.val w <;> rfl

/-- `if g then t else s`, bitwise: `m` AND rows. -/
def muxN {m : Nat} (g : Lin) (t s : Vector Lin m) : B (Vector Lin m) := do
  let l ← forB (fun i => mux g (t.toList.getD i (Lin.const false)) (s.toList.getD i (Lin.const false))) (List.range m)
  pure (Vector.ofFn fun i => l.getD i.val (Lin.const false))

theorem muxN_sound {m : Nat} (g : Lin) (t s : Vector Lin m) (T S : Nat) :
    Sound (muxN g t s) fun w o => (g.val w = true → DenV w t T) → (g.val w = false → DenV w s S) →
      DenV w o (if g.val w then T else S) := by
  refine Sound.bind (Sound.forB _ (fun i w o => o.val w = if g.val w then
      (t.toList.getD i (Lin.const false)).val w else (s.toList.getD i (Lin.const false)).val w)
    (fun i => mux_sound _ _ _) _) fun l => Sound.pure _ ?_
  intro w hl ht hs i hi
  have := hl.2 i (by simpa using hi) (Lin.const false)
  have ti : t.toList.getD i (Lin.const false) = t[i] := by simp [List.getD_eq_getElem?_getD, hi]
  have si : s.toList.getD i (Lin.const false) = s[i] := by simp [List.getD_eq_getElem?_getD, hi]
  rw [List.getElem_range, ti, si] at this
  rw [Vector.getElem_ofFn]
  show (l.getD i (Lin.const false)).val w = _
  rw [this]
  cases hgv : g.val w
  · exact hs hgv i hi
  · exact ht hgv i hi

/-! ## Addition modulo `p` -/

/-- `(X + Y) mod p` on `n + 2` bits, given `X + Y < 2 p`. -/
def addMod (n p : Nat) (x y : Vector Lin (n + 2)) : B (Vector Lin (n + 2)) := do
  let s ← addN (n := n + 1) (ext x) (ext y)
  let t ← addN (n := n + 2) (ext s) (constN (n + 4) (2 ^ (n + 3) - p))
  muxN t[n + 3] (low (k := 2) t) (low (k := 1) s)

theorem top_bit (S p k : Nat) (hS : S < 2 ^ k) (hp : 0 < p) (hpk : p ≤ 2 ^ k) :
    (S + (2 ^ k - p)).testBit k = decide (p ≤ S) := by
  by_cases h : p ≤ S
  · have e : S + (2 ^ k - p) = 2 ^ k + (S - p) := by omega
    rw [e, Nat.testBit_two_pow_add_eq, Nat.testBit_lt_two_pow (by omega)]; simp [h]
  · rw [Nat.testBit_lt_two_pow (by omega)]; simp [h]

theorem low_bits (S p k : Nat) (hpS : p ≤ S) (hpk : p ≤ 2 ^ k) (i : Nat) (hi : i < k) :
    (S + (2 ^ k - p)).testBit i = (S - p).testBit i := by
  have e : S + (2 ^ k - p) = 2 ^ k + (S - p) := by omega
  rw [e, Nat.testBit_two_pow_add_gt hi]

theorem addMod_sound (n p : Nat) (x y : Vector Lin (n + 2)) (X Y : Nat) (hX : X < 2 ^ (n + 2))
    (hY : Y < 2 ^ (n + 2)) (hp : 0 < p) (hpm : p ≤ 2 ^ (n + 2)) (hXY : X + Y < 2 * p) :
    Sound (addMod n p x y) fun w o => DenV w x X → DenV w y Y → DenV w o ((X + Y) % p) := by
  have h2 : 2 ^ (n + 3) = 2 * 2 ^ (n + 2) := by rw [Nat.pow_succ]; omega
  have h3 : 2 ^ (n + 4) = 2 * 2 ^ (n + 3) := by rw [Nat.pow_succ]; omega
  refine Sound.bind (addN_val (X := X) (Y := Y)) fun s =>
    Sound.bind (addN_val (X := X + Y) (Y := 2 ^ (n + 3) - p)) fun t =>
    (muxN_sound _ _ _ (X + Y - p) (X + Y)).mono ?_
  intro w o ho ht hs hx hy
  have e3 : 2 ^ (n + 1 + 2) = 2 * 2 ^ (n + 2) := by rw [show n + 1 + 2 = n + 2 + 1 by omega, Nat.pow_succ]; omega
  have hs' := hs (hx.ext hX) (hy.ext hY)
  have ht' := ht (hs'.ext (by omega)) (DenV.constN w _ _)
  have hg : t[n + 3].val w = decide (p ≤ X + Y) := by
    rw [ht' (n + 3) (by omega)]; exact top_bit _ _ _ (by omega) hp (by omega)
  have := ho (fun hgt => by
      have hpS : p ≤ X + Y := by simpa [hg] using hgt
      intro i hi
      simp only [ModArith.low, Vector.getElem_ofFn]
      rw [ht' i (by omega)]; exact low_bits _ _ _ hpS (by omega) i (by omega))
    (fun _ => DenV.low (m := n + 2) (k := 1) hs')
  rw [hg] at this
  by_cases hpS : p ≤ X + Y
  · simp only [hpS, decide_true, ite_true] at this
    exact this.congr (by rw [Nat.mod_eq_sub_mod hpS, Nat.mod_eq_of_lt (show X + Y - p < p by omega)])
  · simp only [hpS, decide_false, Bool.false_eq_true, ite_false] at this
    exact this.congr (by rw [Nat.mod_eq_of_lt (show X + Y < p by omega)])

/-! ## Subtraction modulo `p` -/

/-- `(X + p - Y) mod p` on `n + 2` bits, given `X < p`, `Y ≤ p`, `p < 2^(n+2)`. -/
def subMod (n p : Nat) (x y : Vector Lin (n + 2)) : B (Vector Lin (n + 2)) := do
  let neg ← addN (constN (n + 2) (p + 1)) (notN y)
  addMod n p x neg

theorem subMod_sound (n p : Nat) (x y : Vector Lin (n + 2)) (X Y : Nat) (hX : X < p) (hY : Y ≤ p)
    (hpm : p < 2 ^ (n + 2)) :
    Sound (subMod n p x y) fun w o => DenV w x X → DenV w y Y → DenV w o ((X + p - Y) % p) := by
  refine Sound.bind (addN_val (X := p + 1) (Y := 2 ^ (n + 2) - 1 - Y)) fun neg =>
    (addMod_sound n p x neg X (p - Y) (by omega) (by omega) (by omega) (by omega) (by omega)).mono ?_
  intro w o ho hneg hx hy
  have hn := hneg (DenV.constN w _ _) (hy.not (by omega))
  have := ho hx (hn.congr (by
    rw [show p + 1 + (2 ^ (n + 2) - 1 - Y) = (p - Y) + 2 ^ (n + 2) by omega, Nat.add_mod_right]))
  rwa [show X + (p - Y) = X + p - Y by omega] at this

/-! ## Well-formedness -/

theorem vbelow_ext {m k : Nat} {x : Vector Lin m} (h : VBelow k x) : VBelow k (ext x) := fun i hi => by
  simp only [ModArith.ext, Vector.getElem_ofFn]; split
  · exact h i ‹_›
  · rfl

theorem vbelow_low {m j k : Nat} {x : Vector Lin (m + j)} (h : VBelow k x) : VBelow k (low (m := m) x) :=
  fun i hi => by simp only [ModArith.low, Vector.getElem_ofFn]; exact h i (by omega)

theorem vbelow_constN (k m v : Nat) : VBelow k (constN m v) := fun i hi => by
  simp [ModArith.constN, Lin.below, Lin.const]

theorem vbelow_not {m k : Nat} {x : Vector Lin m} (h : VBelow k x) : VBelow k (notN x) := fun i hi => by
  simp only [notN, Vector.getElem_ofFn]; exact Lin.below_add (h i hi) rfl

theorem fresh_muxN {m k : Nat} {g : Lin} {t s : Vector Lin m} (hg : g.below k = true) (ht : VBelow k t)
    (hs : VBelow k s) : Fresh (muxN g t s) k fun n o => VBelow n o := by
  have hgetD : ∀ (v : Vector Lin m), VBelow k v → ∀ i, (v.toList.getD i (Lin.const false)).below k = true := by
    intro v hv i
    simp only [List.getD_eq_getElem?_getD, Vector.getElem?_toList]
    by_cases hi : i < m
    · simp only [Vector.getElem?_eq_getElem hi, Option.getD_some]; exact hv i hi
    · simp [hi, Lin.below, Lin.const]
  refine Fresh.bind (fresh_forB _ (fun n (o : Lin) => o.below n = true) (fun _ _ _ h hb => Lin.below_mono hb h)
    (fun i => fresh_emit hg (Lin.below_add (hgetD t ht i) (hgetD s hs i)) (hgetD s hs i)) _) fun l n hkn hl =>
    Fresh.pure _ fun n' hn' i hi => ?_
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
  cases hg' : l[i]? with
  | none => rfl
  | some o => exact Lin.below_mono (hl o (List.mem_of_getElem? hg')) hn'

theorem fresh_addMod {n p k : Nat} {x y : Vector Lin (n + 2)} (hx : VBelow k x) (hy : VBelow k y) :
    Fresh (addMod n p x y) k fun m o => VBelow m o :=
  Fresh.bind (fresh_addN (vbelow_ext hx) (vbelow_ext hy)) fun s n1 h1 hs =>
  Fresh.bind (fresh_addN (vbelow_ext hs) (vbelow_constN _ _ _)) fun t n2 h2 ht =>
  (fresh_muxN (ht (n + 3) (by omega)) (vbelow_low ht) (vbelow_low (hs.mono h2)))

theorem fresh_subMod {n p k : Nat} {x y : Vector Lin (n + 2)} (hx : VBelow k x) (hy : VBelow k y) :
    Fresh (subMod n p x y) k fun m o => VBelow m o :=
  Fresh.bind (fresh_addN (vbelow_constN _ _ _) (vbelow_not hy)) fun _ n1 h1 hneg =>
  fresh_addMod (hx.mono h1) hneg

end PqTlsn.Circuit.ModArith
