import PqTlsn.Circuit.XorAnd
import PqTlsn.Spec.Keccak

/-! # `PqTlsn.Circuit.Keccak` — `Keccak-f[1600]` as AND constraints over `GF(2)`

Lanes are 64 forms (bit `j` least significant first). `ρ`, `π` and `ι` are forms only. `θ`
commits its column parities `C[x]` and `D[x]` as linear rows (`0 · 0 + form`: 640 rows, no AND,
so that later forms read one wire instead of eleven). `χ` is one row per bit,

    A'[x + 5y]_j = (A[x+1 + 5y]_j + 1) · A[x+2 + 5y]_j + A[x + 5y]_j,

so a round has 1,600 AND rows and the permutation 38,400. Input wire `64 i + j` is bit `j` of lane
`i`; output `64 i + j` is bit `j` of lane `i` of `keccakF`. `keccak_circuit_eval` says that
evaluating the emitted rows in order computes `PqTlsn.Spec.Keccak.keccakF`. -/

namespace PqTlsn.Circuit.Keccak

open PqTlsn.Circuit.XorAnd
open PqTlsn.Spec.Keccak (State rotl piSrc rhoAt roundConstants column theta rhoPi chi iota round keccakF)

set_option autoImplicit false

abbrev Lane := Vector Lin 64

/-- The forms of `x` evaluate to the bits of `v`. -/
def LDen (w : Nat → Bool) (x : Lane) (v : UInt64) : Prop :=
  ∀ (i : Nat) (h : i < 64), x[i].val w = v.toBitVec.getLsbD i

/-- Every lane of `s` denotes the matching lane of `S`. -/
def SDen (w : Nat → Bool) (s : Vector Lane 25) (S : State) : Prop :=
  ∀ (i : Nat) (h : i < 25), LDen w s[i] S[i]

def xorL (x y : Lane) : Lane := Vector.ofFn fun i => x[i].add y[i]
def constL (k : UInt64) : Lane := Vector.ofFn fun i => Lin.const (k.toBitVec.getLsbD i)
def zeroL : Lane := constL 0

/-- `x` rotated left by `r`: bit `i` is bit `(i + 64 - r mod 64) mod 64` of `x`. -/
def rotlL (x : Lane) (r : Nat) : Lane :=
  Vector.ofFn fun i => x[(i.val + (64 - r % 64)) % 64]'(Nat.mod_lt _ (by decide))

section Den
variable {w : Nat → Bool}

theorem LDen.xor {x y : Lane} {u v : UInt64} (hx : LDen w x u) (hy : LDen w y v) :
    LDen w (xorL x y) (u ^^^ v) := fun i h => by simp [xorL, hx i h, hy i h]

theorem LDen.const (w : Nat → Bool) (k : UInt64) : LDen w (constL k) k := fun i h => by
  simp [constL, BitVec.getLsbD_eq_getElem h]

theorem rotl_bit (u : UInt64) (r i : Nat) (hi : i < 64) :
    (rotl u r).toBitVec.getLsbD i = u.toBitVec.getLsbD ((i + (64 - r % 64)) % 64) := by
  simp only [rotl, UInt64.toBitVec_ofBitVec, BitVec.getLsbD_rotateLeft]
  split
  · congr 1; omega
  · simp only [hi, decide_true, Bool.true_and]; congr 1; omega

theorem LDen.rotl {x : Lane} {u : UInt64} (hx : LDen w x u) (r : Nat) :
    LDen w (rotlL x r) (PqTlsn.Spec.Keccak.rotl u r) := fun i h => by
  simp only [rotlL, Vector.getElem_ofFn]
  rw [hx _ (Nat.mod_lt _ (by decide)), rotl_bit u r i h]

end Den

/-! ## The round on forms -/

def columnL (s : Vector Lane 25) (x : Nat) (h : x < 5) : Lane :=
  xorL (xorL (xorL (xorL s[x] s[x + 5]) s[x + 10]) s[x + 15]) s[x + 20]

/-- Give each of five lanes its own wires (linear rows, no AND). -/
def commit5 (xs : Vector Lane 5) : B (Vector Lane 5) := do
  let l ← forB (fun x : Fin 5 => commitV xs[x]) (List.finRange 5)
  pure (Vector.ofFn fun x => l.getD x.val zeroL)

/-- `θ`, with the column parities `C[x]` and `D[x] = C[x-1] ⊕ rotl(C[x+1], 1)` committed, so the
`χ` rows read two wires per operand. -/
def thetaB (s : Vector Lane 25) : B (Vector Lane 25) := do
  let c ← commit5 (Vector.ofFn fun x => columnL s x.val x.2)
  let d ← commit5 (Vector.ofFn fun x => xorL c[(x.val + 4) % 5] (rotlL c[(x.val + 1) % 5] 1))
  pure (Vector.ofFn fun i => xorL s[i] d[i.val % 5])

def rhoPiL (s : Vector Lane 25) : Vector Lane 25 := Vector.ofFn fun i => rotlL s[piSrc[i]] rhoAt[i]

/-- The `χ` row of bit `j` of lane `i`. -/
def chiRow (s : Vector Lane 25) (i : Fin 25) (j : Fin 64) : B Lin :=
  emit ((s[5 * (i.val / 5) + (i.val % 5 + 1) % 5]'(by omega))[j].add (Lin.const true))
    (s[5 * (i.val / 5) + (i.val % 5 + 2) % 5]'(by omega))[j] s[i][j]

/-- The `χ` rows of lane `i`: one row per bit. -/
def chiLane (s : Vector Lane 25) (i : Fin 25) : B Lane := do
  let l ← forB (chiRow s i) (List.finRange 64)
  pure (Vector.ofFn fun j => l.getD j.val (Lin.const false))

def chiL (s : Vector Lane 25) : B (Vector Lane 25) := do
  let l ← forB (chiLane s) (List.finRange 25)
  pure (Vector.ofFn fun i => l.getD i.val zeroL)

def iotaL (s : Vector Lane 25) (rc : UInt64) : Vector Lane 25 := s.set 0 (xorL s[0] (constL rc))

def roundL (s : Vector Lane 25) (rc : UInt64) : B (Vector Lane 25) := do
  let t ← thetaB s
  let u ← chiL (rhoPiL t)
  pure (iotaL u rc)

/-- The rounds with constants `rcs`, as `List.foldl round`. -/
def roundsL : Vector Lane 25 → List UInt64 → B (Vector Lane 25)
  | s, [] => pure s
  | s, rc :: rcs => do
    let t ← roundL s rc
    roundsL t rcs

/-! ## Soundness -/

section Sound
variable {w : Nat → Bool}

theorem sden_column {s : Vector Lane 25} {S : State} (hs : SDen w s S) (x : Nat) (h : x < 5) :
    LDen w (columnL s x h) (column S x h) :=
  ((((hs x (by omega)).xor (hs (x + 5) (by omega))).xor (hs (x + 10) (by omega))).xor
    (hs (x + 15) (by omega))).xor (hs (x + 20) (by omega))


theorem sden_rhoPi {s : Vector Lane 25} {S : State} (hs : SDen w s S) : SDen w (rhoPiL s) (rhoPi S) :=
  fun i h => by
    show LDen w (rhoPiL s)[i] (rhoPi S)[i]
    simp only [rhoPiL, rhoPi, Vector.getElem_ofFn]
    exact (hs _ (piSrc[i]).2).rotl _

theorem sden_iota {s : Vector Lane 25} {S : State} (hs : SDen w s S) (rc : UInt64) :
    SDen w (iotaL s rc) (iota S rc) := fun i h => by
  show LDen w (iotaL s rc)[i] (iota S rc)[i]
  simp only [iotaL, iota]
  by_cases h0 : i = 0
  · subst h0
    simp only [Vector.getElem_set_self]
    exact (hs 0 (by decide)).xor (LDen.const w rc)
  · rw [Vector.getElem_set_ne _ _ (Ne.symm h0), Vector.getElem_set_ne _ _ (Ne.symm h0)]
    exact hs i h

end Sound

theorem chi_bit (S : State) (i : Nat) (hi : i < 25) (j : Nat) (hj : j < 64) :
    (chi S)[i].toBitVec.getLsbD j =
      (((S[5 * (i / 5) + (i % 5 + 1) % 5]'(by omega)).toBitVec.getLsbD j ^^ true) &&
        (S[5 * (i / 5) + (i % 5 + 2) % 5]'(by omega)).toBitVec.getLsbD j ^^ S[i].toBitVec.getLsbD j) := by
  simp only [chi, Vector.getElem_ofFn, UInt64.toBitVec_xor, UInt64.toBitVec_and, UInt64.toBitVec_not,
    BitVec.getLsbD_xor, BitVec.getLsbD_and, BitVec.getLsbD_not, hj, decide_true, Bool.true_and]
  cases S[i].toBitVec.getLsbD j <;> simp

theorem chiRow_sound (s : Vector Lane 25) (S : State) (i : Fin 25) (j : Fin 64) :
    Sound (chiRow s i j) fun w o => SDen w s S → o.val w = (chi S)[i].toBitVec.getLsbD j := by
  refine (Sound.emit _ _ _).mono ?_
  intro w o ho hs
  have hc := chi_bit S i i.2 j j.2
  simp only [Fin.getElem_fin] at ho hc ⊢
  rw [ho, hc, Lin.val_add, Lin.val_const,
    hs _ (by omega) j j.2, hs _ (by omega) j j.2, hs i i.2 j j.2]

theorem chiLane_sound (s : Vector Lane 25) (S : State) (i : Fin 25) :
    Sound (chiLane s i) fun w z => SDen w s S → LDen w z (chi S)[i] := by
  unfold chiLane
  refine Sound.bind (Sound.forB _ _ (chiRow_sound s S i) (List.finRange 64)) fun l => Sound.pure _ ?_
  intro w hl hs j hj
  simp only [Vector.getElem_ofFn]
  have := hl.2 j (by simpa using hj) (Lin.const false) hs
  simpa using this

theorem chiL_sound (s : Vector Lane 25) (S : State) :
    Sound (chiL s) fun w z => SDen w s S → SDen w z (chi S) := by
  unfold chiL
  refine Sound.bind (Sound.forB _ (fun i w z => SDen w s S → LDen w z (chi S)[i])
    (fun i => chiLane_sound s S i) (List.finRange 25)) fun l => Sound.pure _ ?_
  intro w hl hs i hi
  simp only [Vector.getElem_ofFn]
  have := hl.2 i (by simpa using hi) zeroL hs
  simpa using this

theorem commit5_sound (xs : Vector Lane 5) (V : Vector UInt64 5) :
    Sound (commit5 xs) fun w ys => (∀ (x : Nat) (h : x < 5), LDen w xs[x] V[x]) →
      ∀ (x : Nat) (h : x < 5), LDen w ys[x] V[x] := by
  unfold commit5
  refine Sound.bind (Sound.forB _ (fun (x : Fin 5) w y => LDen w xs[x] V[x] → LDen w y V[x])
    (fun x => (commitV_sound xs[x]).mono fun w y hy hx j hj => by rw [hy j hj, hx j hj]) _)
    fun l => Sound.pure _ ?_
  intro w hl hx x h
  simp only [Vector.getElem_ofFn]
  have := hl.2 x (by simpa using h) zeroL
  simp only [List.getElem_finRange, Fin.getElem_fin, Fin.val_cast] at this
  exact this (hx x h)

/-- The column parities of `S`. -/
def colV (S : State) : Vector UInt64 5 := Vector.ofFn fun x => column S x.val x.2

theorem thetaB_sound (s : Vector Lane 25) (S : State) :
    Sound (thetaB s) fun w z => SDen w s S → SDen w z (theta S) := by
  unfold thetaB
  refine Sound.bind (commit5_sound _ (colV S)) fun c => ?_
  refine Sound.bind (commit5_sound _ (Vector.ofFn fun x : Fin 5 =>
    (colV S)[(x.val + 4) % 5] ^^^ rotl (colV S)[(x.val + 1) % 5] 1)) fun d => Sound.pure _ ?_
  intro w hd hc hs i h
  have hc' := hc fun x hx => by
    simp only [Vector.getElem_ofFn, colV]; exact sden_column hs x hx
  have hd' := hd fun x hx => by
    simp only [Vector.getElem_ofFn]
    exact (hc' _ (by omega)).xor ((hc' _ (by omega)).rotl 1)
  show LDen w (Vector.ofFn fun i : Fin 25 => xorL s[i] d[i.val % 5])[i] (theta S)[i]
  simp only [theta, Vector.getElem_ofFn]
  have := (hs i h).xor (hd' (i % 5) (by omega))
  simpa [colV, Nat.mod_mod_of_dvd] using this

theorem roundL_sound (s : Vector Lane 25) (S : State) (rc : UInt64) :
    Sound (roundL s rc) fun w z => SDen w s S → SDen w z (round S rc) := by
  unfold roundL
  refine Sound.bind (thetaB_sound s S) fun t => ?_
  refine Sound.bind (chiL_sound _ (rhoPi (theta S))) fun u => Sound.pure _ ?_
  intro w hu ht hs
  exact sden_iota (hu (sden_rhoPi (ht hs))) rc

theorem roundsL_sound : ∀ (rcs : List UInt64) (s : Vector Lane 25) (S : State),
    Sound (roundsL s rcs) fun w z => SDen w s S → SDen w z (rcs.foldl round S)
  | [], s, S => Sound.pure _ fun _ hs => hs
  | rc :: rcs, s, S => by
    refine Sound.bind (roundL_sound s S rc) fun t => ?_
    refine (roundsL_sound rcs t (round S rc)).mono ?_
    intro w z hz ht hs
    rw [List.foldl_cons]
    exact hz (ht hs)

/-! ## Well-formedness -/

section Wf

/-- Every bit of `x` reads wires below `k`. -/
def LaneBelow (k : Nat) (x : Lane) : Prop := ∀ (i : Nat) (h : i < 64), x[i].below k = true
def StateBelow (k : Nat) (s : Vector Lane 25) : Prop := ∀ (i : Nat) (h : i < 25), LaneBelow k s[i]

theorem LaneBelow.mono {k k' : Nat} {x : Lane} (h : LaneBelow k x) (hk : k ≤ k') : LaneBelow k' x :=
  fun i hi => Lin.below_mono (h i hi) hk
theorem StateBelow.mono {k k' : Nat} {s : Vector Lane 25} (h : StateBelow k s) (hk : k ≤ k') :
    StateBelow k' s := fun i hi => (h i hi).mono hk

theorem LaneBelow.xor {k : Nat} {x y : Lane} (hx : LaneBelow k x) (hy : LaneBelow k y) :
    LaneBelow k (xorL x y) := fun i hi => by
  simp only [xorL, Vector.getElem_ofFn]; exact Lin.below_add (hx i hi) (hy i hi)
theorem LaneBelow.const (k : Nat) (c : UInt64) : LaneBelow k (constL c) := fun i hi => by simp [constL]
theorem LaneBelow.rotl {k : Nat} {x : Lane} (hx : LaneBelow k x) (r : Nat) : LaneBelow k (rotlL x r) :=
  fun i hi => by simp only [rotlL, Vector.getElem_ofFn]; exact hx _ _

theorem fresh_commit5 {xs : Vector Lane 5} {k : Nat} (hx : ∀ (x : Nat) (h : x < 5), LaneBelow k xs[x]) :
    Fresh (commit5 xs) k fun n ys => ∀ (x : Nat) (h : x < 5), LaneBelow n ys[x] := by
  unfold commit5
  refine Fresh.bind (fresh_forB _ (fun n y => LaneBelow n y) (fun _ _ _ h hb => hb.mono h)
    (fun (x : Fin 5) => fresh_commitV (hx x x.2)) _) fun l n _ hl => Fresh.pure _ fun n' hn' x hx => ?_
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
  cases hg : l[x]? with
  | none => exact LaneBelow.const _ 0
  | some o => exact (hl o (List.mem_of_getElem? hg)).mono hn'

theorem fresh_thetaB {k : Nat} {s : Vector Lane 25} (hs : StateBelow k s) :
    Fresh (thetaB s) k fun n z => StateBelow n z := by
  unfold thetaB
  refine Fresh.bind (fresh_commit5 fun x h => by
    simp only [Vector.getElem_ofFn]
    exact ((((hs x (by omega)).xor (hs (x + 5) (by omega))).xor (hs (x + 10) (by omega))).xor
      (hs (x + 15) (by omega))).xor (hs (x + 20) (by omega))) fun c n hkn hc => ?_
  refine Fresh.bind (fresh_commit5 fun x h => by
    simp only [Vector.getElem_ofFn]
    exact (hc _ (by omega)).xor ((hc _ (by omega)).rotl 1)) fun d n' hnn' hd => ?_
  refine Fresh.pure _ fun n'' hn'' i hi => ?_
  simp only [Vector.getElem_ofFn]
  exact ((hs i hi).mono (by omega)).xor ((hd _ (by omega)).mono hn'')

theorem StateBelow.rhoPi {k : Nat} {s : Vector Lane 25} (hs : StateBelow k s) : StateBelow k (rhoPiL s) :=
  fun i hi => by simp only [rhoPiL, Vector.getElem_ofFn]; exact (hs _ (piSrc[i]).2).rotl _

theorem StateBelow.iota {k : Nat} {s : Vector Lane 25} (hs : StateBelow k s) (rc : UInt64) :
    StateBelow k (iotaL s rc) := fun i hi => by
  simp only [iotaL]
  by_cases h0 : i = 0
  · subst h0; simp only [Vector.getElem_set_self]; exact (hs 0 (by decide)).xor (LaneBelow.const k rc)
  · rw [Vector.getElem_set_ne _ _ (Ne.symm h0)]; exact hs i hi

theorem fresh_chiLane {s : Vector Lane 25} {k : Nat} (hs : StateBelow k s) (i : Fin 25) :
    Fresh (chiLane s i) k fun n z => LaneBelow n z := by
  unfold chiLane
  refine Fresh.bind (fresh_forB _ (fun n o => o.below n = true) (fun _ _ _ h hb => Lin.below_mono hb h)
    (fun (j : Fin 64) => fresh_emit (Lin.below_add (hs _ (by omega) j j.2) rfl) (hs _ (by omega) j j.2)
      (hs i i.2 j j.2)) _) fun l n _ hl => Fresh.pure _ fun n' hn' j hj => ?_
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
  cases hg : l[j]? with
  | none => rfl
  | some o => exact Lin.below_mono (hl o (List.mem_of_getElem? hg)) hn'

theorem fresh_chiL {s : Vector Lane 25} {k : Nat} (hs : StateBelow k s) :
    Fresh (chiL s) k fun n z => StateBelow n z := by
  unfold chiL
  refine Fresh.bind (fresh_forB _ (fun n z => LaneBelow n z) (fun _ _ _ h hb => hb.mono h)
    (fun i => fresh_chiLane hs i) _) fun l n hkn hl => Fresh.pure _ fun n' hn' i hi => ?_
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
  cases hg : l[i]? with
  | none => exact LaneBelow.const _ 0
  | some o => exact (hl o (List.mem_of_getElem? hg)).mono hn'

theorem fresh_roundsL : ∀ (rcs : List UInt64) {s : Vector Lane 25} {k : Nat}, StateBelow k s →
    Fresh (roundsL s rcs) k fun n z => StateBelow n z
  | [], _, _, hs => Fresh.pure _ fun _ hn => hs.mono hn
  | rc :: rcs, s, k, hs => by
    refine Fresh.bind (?_ : Fresh (roundL s rc) k fun n z => StateBelow n z) fun t n _ ht =>
      fresh_roundsL rcs ht
    unfold roundL
    exact Fresh.bind (fresh_thetaB hs) fun t n _ ht => Fresh.bind (fresh_chiL ht.rhoPi) fun u n' _ hu =>
      Fresh.pure _ fun n'' hn'' => (hu.mono hn'').iota rc

end Wf

/-! ## The circuit -/

def inputS : Vector Lane 25 := Vector.ofFn fun i => Vector.ofFn fun j => Lin.wire (64 * i.val + j.val)

/-- The builder's circuit: 1,600 inputs, the rows of the 24 rounds, the 1,600 output forms. -/
def keccakRaw : Circuit :=
  circuit 1600 (roundsL inputS roundConstants) fun s => s.toList.flatMap fun x => x.toList

/-- The emitted circuit. -/
def keccakCircuit : Circuit := keccakRaw.norm

theorem keccakRaw_wf : keccakRaw.Wf = true :=
  Fresh.wf (fresh_roundsL roundConstants (k := 1600) fun i hi j hj => by
    simp [inputS, Lin.below, Lin.wire]; omega) _

theorem keccakCircuit_wf : keccakCircuit.Wf = true := Circuit.wf_norm keccakRaw_wf

/-- The input bits of `keccakCircuit` for the state `s`: wire `64 i + j` is bit `j` of lane `i`. -/
def keccakInput (s : State) (k : Nat) : Bool :=
  if h : k < 1600 then s[k / 64].toBitVec.getLsbD (k % 64) else false

theorem SDen.input (w : Nat → Bool) (s : State)
    (hw : ∀ (i : Nat) (_ : i < 25) (j : Nat) (_ : j < 64), w (64 * i + j) = s[i].toBitVec.getLsbD j) :
    SDen w inputS s := fun i hi j hj => by
  simp only [inputS, Vector.getElem_ofFn, Lin.val_wire]; exact hw i hi j hj

/-- **Soundness.** An assignment that satisfies `keccakCircuit` and whose input wires hold the
lanes of `s` has output `64 i + j` equal to bit `j` of lane `i` of `keccakF s`. -/
theorem keccak_xorand_sound (w : Nat → Bool) (hsat : Sat keccakCircuit w) (s : State)
    (hw : ∀ (i : Nat) (_ : i < 25) (j : Nat) (_ : j < 64), w (64 * i + j) = s[i].toBitVec.getLsbD j) :
    ∀ (i : Nat) (_ : i < 25) (j : Nat) (_ : j < 64),
      (keccakCircuit.outputs.getD (64 * i + j) (Lin.const false)).val w = (keccakF s)[i].toBitVec.getLsbD j := by
  intro i hi j hj
  have h := (roundsL_sound roundConstants inputS s).circuit 1600 _ w ((Circuit.sat_norm keccakRaw w).mp hsat)
    (SDen.input w s hw)
  rw [keccakCircuit, Circuit.output_norm]
  show ((((roundsL inputS roundConstants).run 1600).val.toList.flatMap fun x => x.toList).getD
    (64 * i + j) (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroL (fun j hj => by simp [zeroL, constL]) i j hj]
  have e : ((roundsL inputS roundConstants).run 1600).val.toList.getD i zeroL =
      ((roundsL inputS roundConstants).run 1600).val[i] := by
    simp [List.getD_eq_getElem?_getD, hi]
  rw [e]
  exact h i hi j hj

/-- **The emitted circuit computes `Keccak-f[1600]`.** Evaluating the rows of `keccakCircuit` in
order from the bits of `s` (what `pqtlsn-mpc` does with `keccak_f1600.xorand`), output
`64 i + j` is bit `j` of lane `i` of `keccakF s`. -/
theorem keccak_circuit_eval (s : State) :
    ∀ (i : Nat) (_ : i < 25) (j : Nat) (_ : j < 64),
      (keccakCircuit.outputs.getD (64 * i + j) (Lin.const false)).val (keccakCircuit.eval (keccakInput s)) =
        (keccakF s)[i].toBitVec.getLsbD j :=
  keccak_xorand_sound _ (keccakCircuit.eval_sat keccakCircuit_wf _) s fun i hi j hj => by
    rw [keccakCircuit.eval_input keccakCircuit_wf _ _ (show 64 * i + j < 1600 by omega)]
    have e1 : (64 * i + j) / 64 = i := by omega
    have e2 : (64 * i + j) % 64 = j := by omega
    simp [keccakInput, show 64 * i + j < 1600 by omega, e1, e2]

end PqTlsn.Circuit.Keccak
