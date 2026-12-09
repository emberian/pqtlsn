import PqTlsn.Circuit.KeySchedule

/-! # `PqTlsn.Circuit.KeyScheduleGated` — the opened-inner-state key schedule, gated on agreement

The stages of `PqTlsn.Circuit.KeySchedule` take each inner HMAC digest as an input. Whoever supplies
a digest chooses the label it was computed for, so the digest is an input of **every** party
here: the prover's copy (the last `len` bits of the stage's own inputs) and one copy per seat after
them. A gate circuit (`gateCircuit`) ORs the differences of every seat's copy from the prover's
into a flag and ANDs each output of the stage with "no difference". So:

* `gated_refuses`: on **any** input in which some party's copy differs from the prover's in any
  bit, every output of the stage is `0` and the flag is `1`. Nothing a stage computes, opened or
  kept, leaves it.
* `gated_agrees`: when every copy equals the prover's, the outputs are the stage's own (its
  theorem in `KeySchedule`) and the flag is `0`.

The stages: `h2G`, `msG` (which also gates the carried `CHTS ‖ SHTS` it opens), `a1G`, `a2G`, for
`copies + 1` parties. `inner_from_iv` is what each party computes locally from an opened `IV1`, and
`schedule_rfc8446` chains the five stages on the honest digests to RFC 8446 §7.1. -/

namespace PqTlsn.Circuit.KeyScheduleGated

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Circuit.KeySchedule
open PqTlsn.Spec.Kdf PqTlsn.Spec.Sha256 PqTlsn.Spec.Keccak PqTlsn.Circuit.AppStage

set_option autoImplicit false

/-! ## The gate circuit -/

/-- `acc ∨ d₁ ∨ … ∨ dₖ`, one AND row each (`a ∨ b = a b ⊕ a ⊕ b`). -/
def orChain : Lin → List Lin → B Lin
  | acc, [] => pure acc
  | acc, d :: ds => do
    let o ← emit acc d (acc.add d)
    orChain o ds

/-- `v₁ g, …, vₘ g`, one AND row each. -/
def andEach (g : Lin) : List Lin → B (List Lin)
  | [] => pure []
  | v :: vs => do
    let o ← emit v g (Lin.const false)
    let os ← andEach g vs
    pure (o :: os)

/-- Inputs: `len` difference bits, then `m` values. Outputs: each value AND "no difference bit is
set", then the flag "some difference bit is set". `len + m` AND rows. -/
def gateAct (len m : Nat) : B (List Lin) := do
  let flag ← orChain (Lin.const false) ((List.range len).map Lin.wire)
  let vs ← andEach (flag.add (Lin.const true)) ((List.range m).map fun j => Lin.wire (len + j))
  pure (vs ++ [flag])

def gateCircuit (len m : Nat) : Circuit := circuit (len + m) (gateAct len m) id

theorem orChain_sound : ∀ (acc : Lin) (ds : List Lin),
    Sound (orChain acc ds) fun w o => o.val w = (acc.val w || ds.any fun d => d.val w)
  | acc, [] => Sound.pure _ fun w => by simp
  | acc, d :: ds => by
    unfold orChain
    refine Sound.bind (Sound.emit acc d (acc.add d)) fun o => (orChain_sound o ds).mono fun w r h ho => ?_
    rw [h, ho, List.any_cons, Lin.val_add]
    cases acc.val w <;> cases d.val w <;> simp

theorem andEach_sound (g : Lin) : ∀ vs : List Lin,
    Sound (andEach g vs) fun w os => os.map (·.val w) = vs.map fun v => v.val w && g.val w
  | [] => Sound.pure _ fun _ => rfl
  | v :: vs => by
    unfold andEach
    refine Sound.bind (Sound.emit v g (Lin.const false)) fun o => ?_
    refine Sound.bind (andEach_sound g vs) fun os => Sound.pure _ fun w hos ho => ?_
    simp [ho, hos]

theorem gateAct_sound (len m : Nat) :
    Sound (gateAct len m) fun w o =>
      o.map (·.val w) = (List.range m).map (fun j => w (len + j) && !((List.range len).any w)) ++
        [(List.range len).any w] := by
  unfold gateAct
  refine Sound.bind (orChain_sound _ _) fun flag => ?_
  refine Sound.bind (andEach_sound _ _) fun vs => Sound.pure _ fun w hvs hflag => ?_
  rw [List.map_append, hvs, List.map_map]
  simp [hflag, List.any_map, Function.comp_def]

theorem fresh_orChain {k : Nat} : ∀ (acc : Lin) (ds : List Lin), acc.below k = true →
    (∀ d ∈ ds, d.below k = true) → Fresh (orChain acc ds) k fun n o => o.below n = true
  | acc, [], ha, _ => Fresh.pure _ fun _ hn => Lin.below_mono ha hn
  | acc, d :: ds, ha, hd => by
    unfold orChain
    have hd0 := hd d (List.mem_cons_self ..)
    refine Fresh.bind (fresh_emit ha hd0 (Lin.below_add ha hd0)) fun o n hn ho => ?_
    exact fresh_orChain o ds ho fun d' hd' => Lin.below_mono (hd d' (List.mem_cons_of_mem _ hd')) hn

theorem fresh_andEach {k : Nat} {g : Lin} (hg : g.below k = true) : ∀ vs : List Lin,
    (∀ v ∈ vs, v.below k = true) → Fresh (andEach g vs) k fun n os => ∀ o ∈ os, o.below n = true
  | [], _ => Fresh.pure _ fun _ _ o ho => absurd ho List.not_mem_nil
  | v :: vs, hv => by
    unfold andEach
    refine Fresh.bind (fresh_emit (hv v (List.mem_cons_self ..)) hg rfl) fun o n hkn ho => ?_
    refine Fresh.bind (fresh_andEach (Lin.below_mono hg hkn) vs fun v' hv' =>
      Lin.below_mono (hv v' (List.mem_cons_of_mem _ hv')) hkn) fun os n' hnn' hos => ?_
    refine Fresh.pure _ fun n'' hn'' o' ho' => ?_
    rcases List.mem_cons.mp ho' with rfl | h
    · exact Lin.below_mono ho (by omega)
    · exact Lin.below_mono (hos o' h) hn''

theorem fresh_gateAct (len m : Nat) : Fresh (gateAct len m) (len + m) fun n o => ∀ l ∈ o, l.below n = true := by
  unfold gateAct
  refine Fresh.bind (fresh_orChain (k := len + m) _ _ rfl fun d hd => ?_) fun flag n hn hflag => ?_
  · simp only [List.mem_map, List.mem_range] at hd
    obtain ⟨i, hi, rfl⟩ := hd
    simp [Lin.below, Lin.wire]; omega
  · refine Fresh.bind (fresh_andEach (Lin.below_add hflag rfl) _ fun v hv => ?_) fun vs n' hn' hvs => ?_
    · simp only [List.mem_map, List.mem_range] at hv
      obtain ⟨j, hj, rfl⟩ := hv
      simp [Lin.below, Lin.wire]; omega
    · refine Fresh.pure _ fun n'' hn'' l hl => ?_
      rcases List.mem_append.mp hl with h | h
      · exact Lin.below_mono (hvs l h) hn''
      · rw [List.mem_singleton.mp h]; exact Lin.below_mono hflag (by omega)

theorem gateCircuit_wf (len m : Nat) : (gateCircuit len m).Wf = true := Fresh.wf (fresh_gateAct len m) id

theorem any_range_congr {f g : Nat → Bool} : ∀ n, (∀ i, i < n → f i = g i) → (List.range n).any f = (List.range n).any g
  | 0, _ => rfl
  | n + 1, h => by
    rw [List.range_succ, List.any_append, List.any_append, any_range_congr n fun i hi => h i (by omega)]
    simp [h n (by omega)]

/-- **The gate.** On any inputs `x` (`len` difference bits, then `m` values), output `j < m` is
value `j` if no difference bit is set and `0` otherwise, and output `m` is "some difference bit is
set". -/
theorem gate_circuit_eval (len m : Nat) (x : Nat → Bool) :
    (gateCircuit len m).outputs.map (fun o => o.val ((gateCircuit len m).eval x)) =
      (List.range m).map (fun j => x (len + j) && !((List.range len).any x)) ++ [(List.range len).any x] := by
  have hwf := gateCircuit_wf len m
  have hin := (gateCircuit len m).eval_input hwf x
  have h := (gateAct_sound len m).circuit (len + m) id _ ((gateCircuit len m).eval_sat hwf x)
  show ((gateAct len m).run (len + m)).val.map _ = _
  rw [h, any_range_congr len fun i hi => hin i (by show i < len + m; omega)]
  congr 1
  exact List.map_congr_left fun j hj => by
    rw [hin (len + j) (by have := List.mem_range.mp hj; show len + j < len + m; omega)]

/-- Output `k ≤ m` of the gate, one at a time. -/
theorem gate_getD (len m : Nat) (x : Nat → Bool) (k : Nat) (hk : k ≤ m) :
    ((gateCircuit len m).outputs.getD k (Lin.const false)).val ((gateCircuit len m).eval x) =
      if k < m then x (len + k) && !((List.range len).any x) else (List.range len).any x := by
  have h := congrArg (fun l => l.getD k false) (gate_circuit_eval len m x)
  have hmap : ∀ (v : Nat → Bool) (l : List Lin), (l.map fun o => o.val v).getD k false = (l.getD k (Lin.const false)).val v :=
    fun v l => by
      simp only [List.getD_eq_getElem?_getD, List.getElem?_map]
      cases l[k]? <;> rfl
  simp only [hmap] at h
  rw [h]
  by_cases hkm : k < m
  · simp only [hkm, ↓reduceIte]
    rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by simpa using hkm)]
    simp [hkm]
  · simp only [hkm, ↓reduceIte]
    rw [show k = m by omega, List.getD_eq_getElem?_getD, List.getElem?_append_right (by simp)]
    simp

/-! ## A stage gated on agreement

Wire layout of a gated stage with `copies` seats: the stage's own inputs `0 .. cin - 1`, the
prover's digest being their last `len` bits; then `p` bits passed through (`msG`'s carried
`CHTS ‖ SHTS`); then each seat's copy of the digest, `len` bits each. -/

/-- Difference bit `q`: bit `q % len` of the prover's digest XOR that bit of seat copy `q / len`. -/
def diffs (cin p len copies : Nat) : List Lin :=
  (List.range (copies * len)).map fun q =>
    (Lin.wire (cin - len + q % len)).add (Lin.wire (cin + p + len * (q / len) + q % len))

def passLins (cin p : Nat) : List Lin := (List.range p).map fun j => Lin.wire (cin + j)

/-- The stage `core`, then the gate on its outputs and the passed-through bits. -/
def gatedP (name : String) (core : PB (List Lin)) (cin p len copies m : Nat) : PB (List Lin) := do
  let o ← core
  callP name (gateCircuit (copies * len) m) (diffs cin p len copies ++ o ++ passLins cin p)

def gatedProg (name : String) (core : PB (List Lin)) (cin p len copies m : Nat) : Prog :=
  program (cin + p + copies * len) (gatedP name core cin p len copies m) id

theorem gatedP_sound (name : String) (core : PB (List Lin)) (cin p len copies m : Nat)
    {Pc : (Nat → Bool) → List Lin → Prop} (hcore : PSound core Pc) :
    PSound (gatedP name core cin p len copies m) fun w outs => ∃ o, Pc w o ∧
      ∀ k, (outs.getD k (Lin.const false)).val w =
        callValue (gateCircuit (copies * len) m) (diffs cin p len copies ++ o ++ passLins cin p) w k := by
  unfold gatedP
  exact PSound.bind hcore fun o => (PSound.call name _ _).mono fun w outs h hp => ⟨o, hp, h⟩

theorem fresh_gatedP (name : String) (core : PB (List Lin)) (cin p len copies m : Nat)
    (hfresh : PFresh core (cin + p + copies * len) fun n o => ∀ l ∈ o, l.below n = true) (hlen : len ≤ cin) :
    PFresh (gatedP name core cin p len copies m) (cin + p + copies * len) fun n o => ∀ l ∈ o, l.below n = true := by
  unfold gatedP
  refine PFresh.bind hfresh fun o n hn ho => PFresh.call name _ fun l hl => ?_
  rcases List.mem_append.mp hl with hl | hl
  · rcases List.mem_append.mp hl with hl | hl
    · simp only [diffs, List.mem_map, List.mem_range] at hl
      obtain ⟨q, hq, rfl⟩ := hl
      have hpos : 0 < len := Nat.pos_of_ne_zero fun h => by simp [h] at hq
      have hmod := Nat.mod_lt q hpos
      have hdm := Nat.div_add_mod q len
      refine Lin.below_add ?_ ?_ <;> simp only [Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true,
        decide_eq_true_eq] <;> omega
    · exact ho l hl
  · simp only [passLins, List.mem_map, List.mem_range] at hl
    obtain ⟨j, hj, rfl⟩ := hl
    simp only [Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true, decide_eq_true_eq]; omega

theorem getD_diffs (cin p len copies : Nat) (o pass : List Lin) (q : Nat) (hq : q < copies * len) :
    (diffs cin p len copies ++ o ++ pass).getD q (Lin.const false) =
      (Lin.wire (cin - len + q % len)).add (Lin.wire (cin + p + len * (q / len) + q % len)) := by
  have hl : (diffs cin p len copies).length = copies * len := by simp [diffs]
  rw [List.getD_eq_getElem?_getD, List.append_assoc, List.getElem?_append_left (by rw [hl]; exact hq)]
  simp [diffs, hq]

theorem getD_vals (cin p len copies : Nat) (o pass : List Lin) (k : Nat) :
    (diffs cin p len copies ++ o ++ pass).getD (copies * len + k) (Lin.const false) = (o ++ pass).getD k (Lin.const false) := by
  have hl : (diffs cin p len copies).length = copies * len := by simp [diffs]
  rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.append_assoc,
    List.getElem?_append_right (by omega), hl, Nat.add_sub_cancel_left]

/-- What the gated program's outputs are on input `x`, from the gate: output `k < m` is value `k`
(the stage's outputs, then the passed-through bits) unless some difference bit is set, output
`m` is that flag. -/
theorem gated_outputs (name : String) (core : PB (List Lin)) (cin p len copies m : Nat)
    (hfresh : PFresh core (cin + p + copies * len) fun n o => ∀ l ∈ o, l.below n = true) (hlen : len ≤ cin)
    {Pc : (Nat → Bool) → List Lin → Prop} (hcore : PSound core Pc) (x : List Bool) :
    let P := gatedProg name core cin p len copies m
    let w := P.eval (listInput x)
    (∀ i, i < cin + p + copies * len → w i = x.getD i false) ∧
    ∃ o, Pc w o ∧ ∀ k, k ≤ m → (P.outputs.getD k (Lin.const false)).val w =
      let bad := (List.range (copies * len)).any fun q =>
        w (cin - len + q % len) ^^ w (cin + p + len * (q / len) + q % len)
      if k < m then ((o ++ passLins cin p).getD k (Lin.const false)).val w && !bad else bad := by
  intro P w
  have hwf := PFresh.wf (fresh_gatedP name core cin p len copies m hfresh hlen) id
  have hin : ∀ i, i < cin + p + copies * len → w i = x.getD i false := fun i hi => by
    show P.eval (listInput x) i = _
    rw [Prog.eval_input P hwf _ i hi]; rfl
  refine ⟨hin, ?_⟩
  obtain ⟨o, ho, hk⟩ := (gatedP_sound name core cin p len copies m hcore).program _ id w (P.eval_sat hwf _)
  refine ⟨o, ho, fun k hkm => ?_⟩
  show ((((gatedP name core cin p len copies m).run (cin + p + copies * len)).val).getD k (Lin.const false)).val w = _
  rw [hk k, callValue, gate_getD _ _ _ k hkm]
  have hany : ((List.range (copies * len)).any fun i => ((diffs cin p len copies ++ o ++ passLins cin p).getD i
      (Lin.const false)).val w) = (List.range (copies * len)).any fun q =>
        w (cin - len + q % len) ^^ w (cin + p + len * (q / len) + q % len) :=
    any_range_congr _ fun q hq => by rw [getD_diffs _ _ _ _ _ _ q hq, Lin.val_add, Lin.val_wire, Lin.val_wire]
  rw [hany, getD_vals]

theorem lt_copies (len copies i t : Nat) (hi : i < copies) (ht : t < len) : t + len * i < copies * len := by
  have : len * (i + 1) ≤ len * copies := Nat.mul_le_mul_left _ hi
  rw [Nat.mul_comm copies len]; rw [Nat.mul_succ] at this; omega

/-- **A disagreeing digest opens nothing.** On any input in which some seat's copy of the
digest differs from the prover's in some bit, every output of the gated stage is `0` and its flag
is `1`, whatever the stage computes. -/
theorem gated_refuses (name : String) (core : PB (List Lin)) (cin p len copies m : Nat)
    (hfresh : PFresh core (cin + p + copies * len) fun n o => ∀ l ∈ o, l.below n = true) (hlen : len ≤ cin)
    (x : List Bool) (i t : Nat) (hi : i < copies) (ht : t < len)
    (hne : x.getD (cin - len + t) false ≠ x.getD (cin + p + len * i + t) false) :
    (∀ k, k < m → ((gatedProg name core cin p len copies m).outputs.getD k (Lin.const false)).val
        ((gatedProg name core cin p len copies m).eval (listInput x)) = false) ∧
      ((gatedProg name core cin p len copies m).outputs.getD m (Lin.const false)).val
        ((gatedProg name core cin p len copies m).eval (listInput x)) = true := by
  obtain ⟨hin, o, -, hk⟩ := gated_outputs name core cin p len copies m hfresh hlen
    (Pc := fun _ _ => True) (fun _ _ _ => trivial) x
  have hbad : ((List.range (copies * len)).any fun q =>
      (gatedProg name core cin p len copies m).eval (listInput x) (cin - len + q % len) ^^
        (gatedProg name core cin p len copies m).eval (listInput x) (cin + p + len * (q / len) + q % len)) = true := by
    rw [List.any_eq_true]
    have hq := lt_copies len copies i t hi ht
    refine ⟨t + len * i, List.mem_range.mpr hq, ?_⟩
    have hpos : 0 < len := by omega
    rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt ht, Nat.add_mul_div_left _ _ hpos, Nat.div_eq_of_lt ht,
      Nat.zero_add, hin _ (by omega), hin _ (by have := lt_copies len copies i t hi ht; omega)]
    cases ha : x.getD (cin - len + t) false <;> cases hb : x.getD (cin + p + len * i + t) false <;> simp_all
  refine ⟨fun k hkm => ?_, ?_⟩
  · rw [hk k (by omega)]; simp [hkm, hbad]
  · rw [hk m (Nat.le_refl _)]; simp [hbad]

/-- **Agreeing digests: the stage's own outputs.** If every seat's copy equals the prover's
digest and the stage `core` outputs `spec` on inputs `x`, the gated stage outputs `spec`, then
the passed-through bits of `x`, and its flag is `0`. -/
theorem gated_agrees (name : String) (core : PB (List Lin)) (cin p len copies m : Nat)
    (hfresh : PFresh core (cin + p + copies * len) fun n o => ∀ l ∈ o, l.below n = true) (hlen : len ≤ cin)
    (x spec : List Bool) (hsound : PSound core fun w o => (∀ t, t < cin → w t = x.getD t false) → BitsDen w o spec)
    (hm : m = spec.length + p)
    (heq : ∀ i, i < copies → ∀ t, t < len → x.getD (cin - len + t) false = x.getD (cin + p + len * i + t) false) :
    (∀ k, k < m → ((gatedProg name core cin p len copies m).outputs.getD k (Lin.const false)).val
        ((gatedProg name core cin p len copies m).eval (listInput x)) =
          (spec ++ (List.range p).map fun j => x.getD (cin + j) false).getD k false) ∧
      ((gatedProg name core cin p len copies m).outputs.getD m (Lin.const false)).val
        ((gatedProg name core cin p len copies m).eval (listInput x)) = false := by
  obtain ⟨hin, o, ho, hk⟩ := gated_outputs name core cin p len copies m hfresh hlen hsound x
  have hden := ho fun t ht => hin t (by omega)
  have hgood : ((List.range (copies * len)).any fun q =>
      (gatedProg name core cin p len copies m).eval (listInput x) (cin - len + q % len) ^^
        (gatedProg name core cin p len copies m).eval (listInput x) (cin + p + len * (q / len) + q % len)) = false := by
    rw [Bool.eq_false_iff, Ne, List.any_eq_true]
    rintro ⟨q, hq, hx⟩
    have hq := List.mem_range.mp hq
    have hpos : 0 < len := Nat.pos_of_ne_zero fun h => by simp [h] at hq
    have hmod := Nat.mod_lt q hpos
    have hdm := Nat.div_add_mod q len
    have hdiv : q / len < copies := by
      rcases Nat.lt_or_ge (q / len) copies with h | h
      · exact h
      · have := Nat.mul_le_mul_left len h; rw [Nat.mul_comm len copies] at this; omega
    have hlt : len * (q / len) + q % len < copies * len := by omega
    rw [hin _ (by omega), hin _ (by omega), heq _ hdiv _ hmod] at hx
    simp at hx
  refine ⟨fun k hkm => ?_, ?_⟩
  · rw [hk k (by omega)]
    simp only [hkm, ↓reduceIte, hgood, Bool.not_false, Bool.and_true]
    rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD]
    by_cases hks : k < spec.length
    · rw [List.getElem?_append_left (by rw [hden.1]; exact hks), List.getElem?_append_left hks]
      have := hden.2 k (by rw [hden.1]; exact hks)
      rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD] at this
      exact this
    · rw [List.getElem?_append_right (by rw [hden.1]; omega), List.getElem?_append_right (by omega), hden.1]
      simp only [passLins, List.getElem?_map, List.getElem?_range (show k - spec.length < p by omega),
        Option.map_some, Option.getD_some, Lin.val_wire]
      rw [hin _ (by omega)]
  · rw [hk m (Nat.le_refl _)]; simp [hgood]

/-! ## Honest inputs -/

/-- `copies` seat copies of the digest bits `d`, one after another. -/
def seatCopies (copies : Nat) (d : List Bool) : List Bool := (List.replicate copies d).flatten

theorem getD_append_left' (a b : List Bool) (t : Nat) (ht : t < a.length) : (a ++ b).getD t false = a.getD t false := by
  rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_append_left ht]

theorem getD_append_right' (a b : List Bool) (t : Nat) : (a ++ b).getD (a.length + t) false = b.getD t false := by
  rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_append_right (by omega), Nat.add_sub_cancel_left]

theorem getD_seatCopies (d : List Bool) : ∀ (c i t : Nat), i < c → t < d.length →
    (seatCopies c d).getD (d.length * i + t) false = d.getD t false
  | 0, _, _, hi, _ => absurd hi (Nat.not_lt_zero _)
  | c + 1, 0, t, _, ht => by
    rw [seatCopies, List.replicate_succ, List.flatten_cons, Nat.mul_zero, Nat.zero_add]
    exact getD_append_left' _ _ t ht
  | c + 1, i + 1, t, hi, ht => by
    rw [seatCopies, List.replicate_succ, List.flatten_cons, show d.length * (i + 1) + t = d.length + (d.length * i + t) by
      rw [Nat.mul_succ]; omega, getD_append_right']
    exact getD_seatCopies d c i t (by omega) ht

theorem length_seatCopies (d : List Bool) : ∀ c, (seatCopies c d).length = c * d.length
  | 0 => by simp [seatCopies]
  | c + 1 => by
    rw [seatCopies, List.replicate_succ, List.flatten_cons, List.length_append, ← seatCopies, length_seatCopies d c,
      Nat.succ_mul, Nat.add_comm]

/-- **A gated stage on honest inputs.** Every party inputs the stage's honest input `input`
(the prover's digest being its last `len` bits) and every seat a copy of that digest: the
outputs are `spec` and the passed-through `pass`, and the flag is `0`. -/
theorem gated_honest (name : String) (core : PB (List Lin)) (cin p len copies m : Nat)
    (hfresh : PFresh core cin fun n o => ∀ l ∈ o, l.below n = true) (hlen : len ≤ cin)
    (input pass spec : List Bool) (hin : input.length = cin) (hpass : pass.length = p)
    (hsound : PSound core fun w o => (∀ t, t < cin → w t = input.getD t false) → BitsDen w o spec)
    (hm : m = spec.length + p) :
    let x := input ++ pass ++ seatCopies copies (input.drop (cin - len))
    (∀ k, k < m → ((gatedProg name core cin p len copies m).outputs.getD k (Lin.const false)).val
        ((gatedProg name core cin p len copies m).eval (listInput x)) = (spec ++ pass).getD k false) ∧
      ((gatedProg name core cin p len copies m).outputs.getD m (Lin.const false)).val
        ((gatedProg name core cin p len copies m).eval (listInput x)) = false := by
  intro x
  have hdl : (input.drop (cin - len)).length = len := by rw [List.length_drop]; omega
  have hxl : ∀ t, t < cin → x.getD t false = input.getD t false := fun t ht => by
    show (input ++ pass ++ _).getD t false = _
    rw [List.append_assoc, getD_append_left' _ _ t (by omega)]
  have hpassx : ((List.range p).map fun j => x.getD (cin + j) false) = pass := by
    apply List.ext_getElem (by simp [hpass])
    intro j hj _
    simp only [List.getElem_map, List.getElem_range]
    show (input ++ pass ++ _).getD (cin + j) false = _
    rw [List.append_assoc, ← hin, getD_append_right', getD_append_left' _ _ j (by simp at hj; omega)]
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simp at hj; omega), Option.getD_some]
  have h := gated_agrees name core cin p len copies m (hfresh.weaken (by omega)) hlen x spec
    (hsound.mono fun w o h hw => h fun t ht => (hw t ht).trans (hxl t ht)) hm
    (fun i hi t ht => by
      rw [hxl _ (by omega)]
      show _ = (input ++ pass ++ _).getD (cin + p + len * i + t) false
      rw [show cin + p + len * i + t = (input ++ pass).length + ((input.drop (cin - len)).length * i + t) by
        simp [hin, hpass, hdl]; omega, getD_append_right', getD_seatCopies _ _ _ _ hi (by rw [hdl]; exact ht)]
      rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_drop])
  rw [hpassx] at h
  exact h

/-! ## The four gated stages, for `copies` seats -/

/-- The emitted name of the gate circuit of `len` difference bits and `m` values. -/
def gateName (len m : Nat) : String := s!"gate_l{len}_m{m}"

/-- **H2**, gated: inputs `IV2(HS)`, the prover's three digests, then each seat's three digests;
outputs `CHTS ‖ SHTS ‖ IV1(D) ‖ IV2(D)` (each bit gated) and the flag. -/
def h2G (copies : Nat) : Prog := gatedProg (gateName (copies * 768) 1024) h2P 1024 0 768 copies 1024
/-- **Ms**, gated: inputs `IV2(D)`, the prover's digest `inner D 0^32`, the carried
`CHTS ‖ SHTS`, then each seat's digest; outputs `IV1(MS) ‖ IV2(MS) ‖ CHTS ‖ SHTS` and the flag. -/
def msG (copies : Nat) : Prog := gatedProg (gateName (copies * 256) 1024) msP 512 512 256 copies 1024
/-- **A1**, gated: inputs `IV2(MS)`, the prover's two digests, then each seat's two digests;
outputs `CATS_0 ‖ SATS_0 ‖ IV1(CATS_0) ‖ IV2(CATS_0) ‖ commitment` and the flag. -/
def a1G (copies : Nat) : Prog := gatedProg (gateName (copies * 512) 1280) a1P 768 0 512 copies 1280
/-- **A2**, gated: inputs `IV2(CATS_0)`, the prover's two digests, then each seat's; outputs
`key ‖ iv` and the flag. -/
def a2G (copies : Nat) : Prog := gatedProg (gateName (copies * 512) 352) a2P 768 0 512 copies 352

theorem h2Spec_length (HS hh : List UInt8) : (h2Spec HS hh).length = 1024 := by
  simp [h2Spec, bytesBits_length, keyBits, stateBits_length, PqTlsn.Circuit.Handshake.deriveSecret_length]

theorem msSpec_length (D : List UInt8) : (msSpec D).length = 512 := by simp [msSpec, keyBits, stateBits_length]

theorem a1Spec_length (MS hh : List UInt8) : (a1Spec MS hh).length = 1280 := by
  simp [a1Spec, bytesBits_length, keyBits, stateBits_length, PqTlsn.Circuit.Handshake.deriveSecret_length,
    PqTlsn.Spec.Keccak.keccak256]

theorem a2Spec_length (C : List UInt8) : (a2Spec C).length = 352 := by
  simp [a2Spec, bytesBits_length, expandLabel, hkdfExpand1, hmac_length]

/-- **H2 refuses a disagreeing digest**: on any input where bit `t` of seat `i`'s copy differs from
the prover's, every output is `0` and the flag `1`. -/
theorem h2G_refuses (copies : Nat) (x : List Bool) (i t : Nat) (hi : i < copies) (ht : t < 768)
    (hne : x.getD (256 + t) false ≠ x.getD (1024 + 768 * i + t) false) :
    (∀ k, k < 1024 → ((h2G copies).outputs.getD k (Lin.const false)).val ((h2G copies).eval (listInput x)) = false) ∧
      ((h2G copies).outputs.getD 1024 (Lin.const false)).val ((h2G copies).eval (listInput x)) = true :=
  gated_refuses _ h2P 1024 0 768 copies 1024 (pfresh_h2P.weaken (by omega)) (by decide) x i t hi ht (by simpa using hne)

theorem msG_refuses (copies : Nat) (x : List Bool) (i t : Nat) (hi : i < copies) (ht : t < 256)
    (hne : x.getD (256 + t) false ≠ x.getD (1024 + 256 * i + t) false) :
    (∀ k, k < 1024 → ((msG copies).outputs.getD k (Lin.const false)).val ((msG copies).eval (listInput x)) = false) ∧
      ((msG copies).outputs.getD 1024 (Lin.const false)).val ((msG copies).eval (listInput x)) = true :=
  gated_refuses _ msP 512 512 256 copies 1024 (pfresh_msP.weaken (by omega)) (by decide) x i t hi ht (by simpa using hne)

theorem a1G_refuses (copies : Nat) (x : List Bool) (i t : Nat) (hi : i < copies) (ht : t < 512)
    (hne : x.getD (256 + t) false ≠ x.getD (768 + 512 * i + t) false) :
    (∀ k, k < 1280 → ((a1G copies).outputs.getD k (Lin.const false)).val ((a1G copies).eval (listInput x)) = false) ∧
      ((a1G copies).outputs.getD 1280 (Lin.const false)).val ((a1G copies).eval (listInput x)) = true :=
  gated_refuses _ a1P 768 0 512 copies 1280 (pfresh_a1P.weaken (by omega)) (by decide) x i t hi ht (by simpa using hne)

theorem a2G_refuses (copies : Nat) (x : List Bool) (i t : Nat) (hi : i < copies) (ht : t < 512)
    (hne : x.getD (256 + t) false ≠ x.getD (768 + 512 * i + t) false) :
    (∀ k, k < 352 → ((a2G copies).outputs.getD k (Lin.const false)).val ((a2G copies).eval (listInput x)) = false) ∧
      ((a2G copies).outputs.getD 352 (Lin.const false)).val ((a2G copies).eval (listInput x)) = true :=
  gated_refuses _ a2P 768 0 512 copies 352 (pfresh_a2P.weaken (by omega)) (by decide) x i t hi ht (by simpa using hne)

/-! ## What every party computes locally, and the chained stages -/

/-- The inner hash of HMAC finished from an opened `IV1`: SHA-256 of a message whose first block
is already compressed into `iv` (what `pqtlsn_crypto::hmac_states::inner` computes). -/
def innerFrom (iv : Vector UInt32 8) (m : List UInt8) : List UInt8 :=
  digestBytes (compressBlocks iv (padRest m (64 + m.length)) ((padRest m (64 + m.length)).length / 64))

/-- **The opened `IV1(k)` suffices for the inner hash**: finishing SHA-256 from it gives the inner
hash of `HMAC(k, m)`. -/
theorem inner_from_iv (key m : List UInt8) (hk : key.length ≤ 64) : innerFrom (ivIn key) m = inner key m := by
  rw [inner, sha256_after_block _ _ (kpad_xor_length key 0x36 hk)]; rfl

/-- Each party's digests for H2, from the opened `IV1(HS)` and the transcript hash through the
`ServerHello`. -/
def h2Digests (iv1 : Vector UInt32 8) (hh : List UInt8) : List Bool :=
  bytesBits (innerFrom iv1 (labelInfo 32 "c hs traffic" hh)) ++ bytesBits (innerFrom iv1 (labelInfo 32 "s hs traffic" hh)) ++
    bytesBits (innerFrom iv1 (labelInfo 32 "derived" (sha256 [])))
/-- Each party's digest for Ms, from the opened `IV1(D)`. -/
def msDigest (iv1 : Vector UInt32 8) : List Bool := bytesBits (innerFrom iv1 (List.replicate 32 0))
/-- Each party's digests for A1, from the opened `IV1(MS)` and the transcript hash through the
server `Finished`. -/
def a1Digests (iv1 : Vector UInt32 8) (hh : List UInt8) : List Bool :=
  bytesBits (innerFrom iv1 (labelInfo 32 "c ap traffic" hh)) ++ bytesBits (innerFrom iv1 (labelInfo 32 "s ap traffic" hh))
/-- Each party's digests for A2, from the opened `IV1(CATS_0)`. -/
def a2Digests (iv1 : Vector UInt32 8) : List Bool :=
  bytesBits (innerFrom iv1 (labelInfo 32 "key" [])) ++ bytesBits (innerFrom iv1 (labelInfo 12 "iv" []))

/-- Every output of a program on the input bits `x`. -/
def outs (P : Prog) (x : List Bool) : List Bool := P.outputs.map fun o => o.val (P.eval (listInput x))

theorem gatedProg_outputs_length (name : String) (core : PB (List Lin)) (cin p len copies m : Nat) :
    (gatedProg name core cin p len copies m).outputs.length = m + 1 := by
  have h := congrArg List.length (gate_circuit_eval (copies * len) m fun _ => false)
  simp only [List.length_map, List.length_append, List.length_range, List.length_singleton] at h
  simp only [gatedProg, program, gatedP, pbind_run, callP, List.length_map, List.length_range, id]
  exact h

theorem outs_gated (name : String) (core : PB (List Lin)) (cin p len copies m : Nat)
    (hfresh : PFresh core cin fun n o => ∀ l ∈ o, l.below n = true) (hlen : len ≤ cin)
    (input pass spec : List Bool) (hin : input.length = cin) (hpass : pass.length = p)
    (hsound : PSound core fun w o => (∀ t, t < cin → w t = input.getD t false) → BitsDen w o spec)
    (hm : m = spec.length + p) :
    outs (gatedProg name core cin p len copies m) (input ++ pass ++ seatCopies copies (input.drop (cin - len))) =
      spec ++ pass ++ [false] := by
  obtain ⟨hk, hflag⟩ := gated_honest name core cin p len copies m hfresh hlen input pass spec hin hpass hsound hm
  have hl := gatedProg_outputs_length name core cin p len copies m
  apply List.ext_getElem (by simp only [outs, List.length_map, hl, List.length_append, hpass, List.length_singleton]; omega)
  intro k h1 h2
  simp only [outs, List.getElem_map]
  have hk' : k < m + 1 := by simpa [outs, hl] using h1
  have e : ∀ (l : List Lin) (v : Nat → Bool) (hk : k < l.length), (l[k]'hk).val v = (l.getD k (Lin.const false)).val v :=
    fun l v hk => by rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hk, Option.getD_some]
  rw [e _ _ (by rw [hl]; exact hk')]
  rcases Nat.lt_or_ge k m with hkm | hkm
  · rw [hk k hkm, List.getElem_append_left (by simp [hpass]; omega)]
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simp [hpass]; omega), Option.getD_some]
  · obtain rfl : k = m := by omega
    rw [hflag]
    simp only [List.append_assoc, List.getElem_append_right (show spec.length ≤ k by omega)]
    simp only [List.getElem_append_right (show pass.length ≤ k - spec.length by omega)]
    simp [hpass, hm]

theorem drop_stateBits (H : Vector UInt32 8) (r : List Bool) : (stateBits H ++ r).drop 256 = r := by
  rw [show 256 = (stateBits H).length from (stateBits_length H).symm]
  exact List.drop_left

theorem h2G_eval (copies : Nat) (HS hh : List UInt8) (hHS : HS.length = 32) :
    outs (h2G copies) (stateBits (ivOut HS) ++ h2Digests (ivIn HS) hh ++ seatCopies copies (h2Digests (ivIn HS) hh)) =
      h2Spec HS hh ++ [false] := by
  have hi : stateBits (ivOut HS) ++ h2Digests (ivIn HS) hh = h2Input HS hh := by
    simp only [h2Digests, h2Input, inner_from_iv _ _ (show HS.length ≤ 64 by omega), List.append_assoc]
  have := outs_gated (gateName (copies * 768) 1024) h2P 1024 0 768 copies 1024 pfresh_h2P (by decide) (h2Input HS hh) [] (h2Spec HS hh)
    (h2Input_length HS hh) rfl (h2P_sound HS hh hHS) (by rw [h2Spec_length])
  rw [List.append_nil, List.append_nil, ← hi, show 1024 - 768 = 256 from rfl, drop_stateBits] at this
  exact this

theorem msG_eval (copies : Nat) (D : List UInt8) (hD : D.length = 32) (pass : List Bool) (hpass : pass.length = 512) :
    outs (msG copies) (stateBits (ivOut D) ++ msDigest (ivIn D) ++ pass ++ seatCopies copies (msDigest (ivIn D))) =
      msSpec D ++ pass ++ [false] := by
  have hi : stateBits (ivOut D) ++ msDigest (ivIn D) = msInput D := by
    simp only [msDigest, msInput, inner_from_iv _ _ (show D.length ≤ 64 by omega)]
  have := outs_gated (gateName (copies * 256) 1024) msP 512 512 256 copies 1024 pfresh_msP (by decide) (msInput D) pass (msSpec D)
    (msInput_length D) hpass ((msP_sound D hD).mono fun w o h hw => h fun t ht => hw t (by rw [msInput_length] at ht; exact ht))
    (by rw [msSpec_length])
  rw [← hi, show 512 - 256 = 256 from rfl, drop_stateBits] at this
  exact this

theorem a1G_eval (copies : Nat) (MS hh : List UInt8) (hMS : MS.length = 32) :
    outs (a1G copies) (stateBits (ivOut MS) ++ a1Digests (ivIn MS) hh ++ seatCopies copies (a1Digests (ivIn MS) hh)) =
      a1Spec MS hh ++ [false] := by
  have hi : stateBits (ivOut MS) ++ a1Digests (ivIn MS) hh = a1Input MS hh := by
    simp only [a1Digests, a1Input, inner_from_iv _ _ (show MS.length ≤ 64 by omega), List.append_assoc]
  have := outs_gated (gateName (copies * 512) 1280) a1P 768 0 512 copies 1280 pfresh_a1P (by decide) (a1Input MS hh) [] (a1Spec MS hh)
    (a1Input_length MS hh) rfl ((a1P_sound MS hh hMS).mono fun w o h hw => h fun t ht => hw t (by
      rw [a1Input_length] at ht; exact ht)) (by rw [a1Spec_length])
  rw [List.append_nil, List.append_nil, ← hi, show 768 - 512 = 256 from rfl, drop_stateBits] at this
  exact this

theorem a2G_eval (copies : Nat) (C : List UInt8) (hC : C.length = 32) :
    outs (a2G copies) (stateBits (ivOut C) ++ a2Digests (ivIn C) ++ seatCopies copies (a2Digests (ivIn C))) =
      a2Spec C ++ [false] := by
  have hi : stateBits (ivOut C) ++ a2Digests (ivIn C) = a2Input C := by
    simp only [a2Digests, a2Input, inner_from_iv _ _ (show C.length ≤ 64 by omega), List.append_assoc]
  have := outs_gated (gateName (copies * 512) 352) a2P 768 0 512 copies 352 pfresh_a2P (by decide) (a2Input C) [] (a2Spec C)
    (a2Input_length C) rfl ((a2P_sound C hC).mono fun w o h hw => h fun t ht => hw t (by
      rw [a2Input_length] at ht; exact ht)) (by rw [a2Spec_length])
  rw [List.append_nil, List.append_nil, ← hi, show 768 - 512 = 256 from rfl, drop_stateBits] at this
  exact this

/-- **The five stages chained are RFC 8446's key schedule.** From the handshake secret `HS`
(H1 opens `IV1(HS)` and keeps `IV2(HS)`, `h1_eval`), with every party inputting the digests it
computes from the `IV1` the previous stage opened (`innerFrom`) and each stage carrying the `IV2`
the previous one kept: H2 outputs `CHTS ‖ SHTS` (RFC 8446 §7.1, transcript hash `hh1`) and
`D`'s key states; Ms outputs `MS = HKDF-Extract(D, 0)`'s key states and passes `CHTS ‖ SHTS`; A1
outputs `CATS_0`, `SATS_0` (transcript hash `hh2`), `CATS_0`'s key states and the `SATS_0`
commitment; A2 outputs the client write key and IV (§7.3). Every flag is `0`. -/
theorem schedule_rfc8446 (copies : Nat) (HS hh1 hh2 : List UInt8) (hHS : HS.length = 32) :
    let D := deriveSecret HS "derived" (sha256 [])
    let MS := hkdfExtract D (List.replicate 32 0)
    let CATS := deriveSecret MS "c ap traffic" hh2
    let SATS := deriveSecret MS "s ap traffic" hh2
    let hsTraffic := bytesBits (deriveSecret HS "c hs traffic" hh1) ++ bytesBits (deriveSecret HS "s hs traffic" hh1)
    outs (h2G copies) (stateBits (ivOut HS) ++ h2Digests (ivIn HS) hh1 ++ seatCopies copies (h2Digests (ivIn HS) hh1)) =
        hsTraffic ++ stateBits (ivIn D) ++ stateBits (ivOut D) ++ [false] ∧
      outs (msG copies) (stateBits (ivOut D) ++ msDigest (ivIn D) ++ hsTraffic ++ seatCopies copies (msDigest (ivIn D))) =
        stateBits (ivIn MS) ++ stateBits (ivOut MS) ++ hsTraffic ++ [false] ∧
      outs (a1G copies) (stateBits (ivOut MS) ++ a1Digests (ivIn MS) hh2 ++ seatCopies copies (a1Digests (ivIn MS) hh2)) =
        bytesBits CATS ++ bytesBits SATS ++ stateBits (ivIn CATS) ++ stateBits (ivOut CATS) ++
          bytesBits (keccak256 (satsDomain ++ SATS)) ++ [false] ∧
      outs (a2G copies) (stateBits (ivOut CATS) ++ a2Digests (ivIn CATS) ++ seatCopies copies (a2Digests (ivIn CATS))) =
        bytesBits (expandLabel CATS "key" [] 32) ++ bytesBits (expandLabel CATS "iv" [] 12) ++ [false] := by
  intro D MS CATS SATS hsTraffic
  have hD : D.length = 32 := PqTlsn.Circuit.Handshake.deriveSecret_length _ _ _
  have hMS : MS.length = 32 := PqTlsn.Circuit.Handshake.hkdfExtract_length _ _
  have hC : CATS.length = 32 := PqTlsn.Circuit.Handshake.deriveSecret_length _ _ _
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [h2G_eval copies HS hh1 hHS]; simp [h2Spec, keyBits, hsTraffic, D]
  · rw [msG_eval copies D hD hsTraffic (by simp [hsTraffic, bytesBits_length, PqTlsn.Circuit.Handshake.deriveSecret_length])]
    simp [msSpec, keyBits, MS]
  · rw [a1G_eval copies MS hh2 hMS]; simp [a1Spec, keyBits, CATS, SATS]
  · rw [a2G_eval copies CATS hC]; simp [a2Spec]

/-- The refusal theorems' hypothesis is satisfiable: a seat whose first digest bit differs. -/
theorem h2G_refuses_applies : ∃ x : List Bool, x.getD (256 + 0) false ≠ x.getD (1024 + 768 * 0 + 0) false :=
  ⟨List.replicate 256 false ++ [true], by decide⟩

end PqTlsn.Circuit.KeyScheduleGated
