import PqTlsn.Circuit.MulMod

/-! # `PqTlsn.Circuit.RespCheck` — the verdict on one response record

The last garbled stage of the in-MPC response check (`crates/pqtlsn-mpc/src/respcheck.rs`). For one
TLS record under ChaCha20-Poly1305, with `p = 2^130 - 5`, it takes:

* each party's share of three linear combinations of the parties' shares of the powers `P_j` of
  the record's Poly1305 key `r`, for the public challenge `ρ`:
  - `A = Σ_(j<k) ρ^j P_(j+1)` (`Ap`, `As`);
  - `B = Σ_(j<k) ρ^j P_j` with `P_0 = 1` (`Bp`, `Bs`);
  - `acc = Σ_i c_i P_(k-i)`, the Poly1305 accumulator of the ciphertext blocks `c_i` (`accp`, `accs`);
* `r` and `s` (kept wires of the key block), the received tag `T`;
* the seat's IT-MAC on its shares: the public `λ1, λ2`, and the prover's `Δ`, `K` and the seat's `M`,
  for `Zs = As + λ1 Bs + λ2 accs`;
* the record's last plaintext byte and its first two (kept wires of the key block).

It outputs `pass = (A = r B) ∧ (tag = T) ∧ (Δ Zs + K = M)`, where `tag = (acc + s) mod 2^128`. Then
`pass · last` (8 bits) and `pass · alert` (16 bits). It never outputs `r`, `s`, the tag or a share.
Every operand is reduced on entry (`addMod v 0`), so `respVerdict_eval` holds for any 130-bit inputs:
a party that inputs an unreduced share has chosen another share. -/

namespace PqTlsn.Circuit.RespCheck

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.ModArith PqTlsn.Circuit.Arith PqTlsn.Circuit.MulMod

set_option autoImplicit false

/-! ## Equality -/

/-- `acc · Π_i ¬(x_i ⊕ y_i)` over the indices `is`: one AND row each. -/
def eqFrom {m : Nat} (x y : Vector Lin m) (acc : Lin) : List (Fin m) → B Lin
  | [] => pure acc
  | i :: is => do
    let a ← emit acc ((x[i].add y[i]).add (Lin.const true)) (Lin.const false)
    eqFrom x y a is

theorem eqFrom_sound {m : Nat} (x y : Vector Lin m) :
    ∀ (is : List (Fin m)) (acc : Lin), Sound (eqFrom x y acc is) fun w o =>
      o.val w = (acc.val w && is.all fun i => x[i].val w == y[i].val w)
  | [], acc => Sound.pure _ fun w => by simp
  | i :: is, acc => by
    refine Sound.bind (Sound.emit _ _ _) fun a => (eqFrom_sound x y is a).mono ?_
    intro w o ho ha
    rw [ho, ha]
    simp only [Lin.val_add, Lin.val_const, Bool.xor_false, List.all_cons]
    cases acc.val w <;> cases x[i].val w <;> cases y[i].val w <;> simp

/-- `X = Y` on `m + 1` bits: `m + 1` AND rows (the first, against the constant one, folds). -/
def eqV {m : Nat} (x y : Vector Lin (m + 1)) : B Lin := eqFrom x y (Lin.const true) (List.finRange (m + 1))

theorem eqV_sound {m : Nat} (x y : Vector Lin (m + 1)) (X Y : Nat) (hX : X < 2 ^ (m + 1)) (hY : Y < 2 ^ (m + 1)) :
    Sound (eqV x y) fun w o => DenV w x X → DenV w y Y → o.val w = decide (X = Y) := by
  refine (eqFrom_sound x y _ _).mono ?_
  intro w o ho hx hy
  rw [ho, Lin.val_const, Bool.true_and]
  have hall : ((List.finRange (m + 1)).all fun i => x[i].val w == y[i].val w) = true ↔ X = Y := by
    constructor
    · intro hrest
      apply Nat.eq_of_testBit_eq
      intro i
      by_cases hi : i < m + 1
      · rw [← hx i hi, ← hy i hi]
        have := List.all_eq_true.mp hrest ⟨i, hi⟩ (List.mem_finRange _)
        simpa using this
      · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hX (Nat.pow_le_pow_right (by omega) (by omega))),
          Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hY (Nat.pow_le_pow_right (by omega) (by omega)))]
    · rintro rfl
      refine List.all_eq_true.mpr fun i _ => ?_
      simp only [Fin.getElem_fin]
      rw [hx i.val i.isLt, hy i.val i.isLt]; simp
  by_cases h : X = Y
  · rw [decide_eq_true h]; exact hall.mpr h
  · rw [decide_eq_false h]; cases hb : List.all _ _
    · rfl
    · exact absurd (hall.mp hb) h

/-! ## The stage -/

/-- `v mod p` for any 130-bit `v` (`v + 0 < 2 p`). -/
def canon (v : Vector Lin 130) : B (Vector Lin 130) := addMod 128 p1305 v (constN 130 0)

theorem canon_sound (v : Vector Lin 130) (V : Nat) (hV : V < 2 ^ 130) :
    Sound (canon v) fun w o => DenV w v V → DenV w o (V % p1305) :=
  (addMod_sound 128 p1305 v (constN 130 0) V 0 hV (by simp) (by simp [p1305]) (by simp [p1305])
    (by simp only [p1305]; omega)).mono fun w o h hv => by simpa using h hv (DenV.constN w 130 0)

/-- `(X + Y) mod p` of two shares, each reduced first. -/
def addShares (x y : Vector Lin 130) : B (Vector Lin 130) := do
  let a ← canon x
  let b ← canon y
  addMod 128 p1305 a b

theorem addShares_sound (x y : Vector Lin 130) (X Y : Nat) (hX : X < 2 ^ 130) (hY : Y < 2 ^ 130) :
    Sound (addShares x y) fun w o => DenV w x X → DenV w y Y → DenV w o ((X + Y) % p1305) := by
  have hp : 0 < p1305 := by simp [p1305]
  refine Sound.bind (canon_sound x X hX) fun a => Sound.bind (canon_sound y Y hY) fun b =>
    (addMod_sound 128 p1305 a b (X % p1305) (Y % p1305) (by have := Nat.mod_lt X hp; simp only [p1305] at this ⊢; omega)
      (by have := Nat.mod_lt Y hp; simp only [p1305] at this ⊢; omega) hp (by simp [p1305])
      (by have := Nat.mod_lt X hp; have := Nat.mod_lt Y hp; omega)).mono ?_
  intro w o ho hb ha hx hy
  have := ho (ha hx) (hb hy)
  rwa [← Nat.add_mod] at this

/-- The low 128 bits. -/
def low128 (v : Vector Lin 130) : Vector Lin 128 := Vector.ofFn fun i => v[i.val]'(by omega)

theorem DenV.low128 {w : Nat → Bool} {v : Vector Lin 130} {V : Nat} (h : DenV w v V) :
    DenV w (low128 v) (V % 2 ^ 128) := fun i hi => by
  simp only [RespCheck.low128, Vector.getElem_ofFn, Nat.testBit_mod_two_pow, hi, decide_true, Bool.true_and]
  exact h i (by omega)

/-- The record's verdict (the module docstring). -/
def respVerdict (Ap As Bp Bs accp accs r : Vector Lin 130) (s T : Vector Lin 128)
    (l1 l2 dl k mm : Vector Lin 130) (last : Vector Lin 8) (alert : Vector Lin 16) :
    B (Lin × Vector Lin 8 × Vector Lin 16) := do
  let a ← addShares Ap As
  let b ← addShares Bp Bs
  let acc ← addShares accp accs
  let rb ← mulMod r b
  let rec ← eqV (m := 129) a rb
  let tag ← addN (n := 126) (low128 acc) s
  let teq ← eqV (m := 127) tag T
  let x1 ← mulMod l1 Bs
  let x2 ← mulMod l2 accs
  let z1 ← addShares As x1
  let z ← addShares z1 x2
  let dz ← mulMod dl z
  let lhs ← addShares dz k
  let rhs ← canon mm
  let mac ← eqV (m := 129) lhs rhs
  let p1 ← emit rec teq (Lin.const false)
  let pass ← emit p1 mac (Lin.const false)
  let gl ← muxN pass last (constN 8 0)
  let ga ← muxN pass alert (constN 16 0)
  pure (pass, gl, ga)

/-- What the stage computes, on the values of its inputs. -/
def verdictSpec (Ap As Bp Bs accp accs r s T l1 l2 dl k mm : Nat) : Bool :=
  let a := (Ap + As) % p1305
  let b := (Bp + Bs) % p1305
  let acc := (accp + accs) % p1305
  let z := (As + (l1 * Bs) % p1305 % p1305) % p1305
  let z := (z + (l2 * accs) % p1305 % p1305) % p1305
  decide (a = (r * b) % p1305) && decide ((acc % 2 ^ 128 + s) % 2 ^ 128 = T) &&
    decide (((dl * z) % p1305 + k) % p1305 = mm % p1305)

theorem respVerdict_sound (Ap As Bp Bs accp accs r : Vector Lin 130) (s T : Vector Lin 128)
    (l1 l2 dl k mm : Vector Lin 130) (last : Vector Lin 8) (alert : Vector Lin 16)
    (VAp VAs VBp VBs Vaccp Vaccs Vr VL1 VL2 VD VK VM : Nat) (Vs VT Vlast Valert : Nat)
    (h1 : VAp < 2 ^ 130) (h2 : VAs < 2 ^ 130) (h3 : VBp < 2 ^ 130) (h4 : VBs < 2 ^ 130) (h5 : Vaccp < 2 ^ 130)
    (h6 : Vaccs < 2 ^ 130) (h7 : Vr < 2 ^ 130) (h8 : VL1 < 2 ^ 130) (h9 : VL2 < 2 ^ 130) (h10 : VD < 2 ^ 130)
    (h11 : VK < 2 ^ 130) (h12 : VM < 2 ^ 130) (hT : VT < 2 ^ 128) :
    Sound (respVerdict Ap As Bp Bs accp accs r s T l1 l2 dl k mm last alert) fun w o =>
      DenV w Ap VAp → DenV w As VAs → DenV w Bp VBp → DenV w Bs VBs → DenV w accp Vaccp → DenV w accs Vaccs →
      DenV w r Vr → DenV w s Vs → DenV w T VT → DenV w l1 VL1 → DenV w l2 VL2 → DenV w dl VD → DenV w k VK →
      DenV w mm VM → DenV w last Vlast → DenV w alert Valert →
      let pass := verdictSpec VAp VAs VBp VBs Vaccp Vaccs Vr Vs VT VL1 VL2 VD VK VM
      o.1.val w = pass ∧ DenV w o.2.1 (if pass then Vlast else 0) ∧ DenV w o.2.2 (if pass then Valert else 0) := by
  have hp : 0 < p1305 := by simp [p1305]
  have hlt : ∀ n, n % p1305 < 2 ^ 130 := fun n => by have := Nat.mod_lt n hp; simp only [p1305] at this ⊢; omega
  have hlt128 : ∀ n, n % 2 ^ 128 < 2 ^ 128 := fun n => Nat.mod_lt _ (Nat.two_pow_pos _)
  refine Sound.bind (addShares_sound Ap As VAp VAs h1 h2) fun a => ?_
  refine Sound.bind (addShares_sound Bp Bs VBp VBs h3 h4) fun b => ?_
  refine Sound.bind (addShares_sound accp accs Vaccp Vaccs h5 h6) fun acc => ?_
  refine Sound.bind (mulMod_sound r b Vr ((VBp + VBs) % p1305) h7 (hlt _)) fun rb => ?_
  refine Sound.bind (eqV_sound (m := 129) a rb ((VAp + VAs) % p1305) (Vr * ((VBp + VBs) % p1305) % p1305)
    (hlt _) (hlt _)) fun rec => ?_
  refine Sound.bind (addN_at (n := 126) (x := low128 acc) (y := s) ((Vaccp + Vaccs) % p1305 % 2 ^ 128) Vs)
    fun tag => ?_
  refine Sound.bind (eqV_sound (m := 127) tag T (((Vaccp + Vaccs) % p1305 % 2 ^ 128 + Vs) % 2 ^ 128) VT
    (hlt128 _) hT) fun teq => ?_
  refine Sound.bind (mulMod_sound l1 Bs VL1 VBs h8 h4) fun x1 => ?_
  refine Sound.bind (mulMod_sound l2 accs VL2 Vaccs h9 h6) fun x2 => ?_
  refine Sound.bind (addShares_sound As x1 VAs (VL1 * VBs % p1305) h2 (hlt _)) fun z1 => ?_
  refine Sound.bind (addShares_sound z1 x2 ((VAs + VL1 * VBs % p1305) % p1305) (VL2 * Vaccs % p1305)
    (hlt _) (hlt _)) fun z => ?_
  refine Sound.bind (mulMod_sound dl z VD (((VAs + VL1 * VBs % p1305) % p1305 + VL2 * Vaccs % p1305) % p1305)
    h10 (hlt _)) fun dz => ?_
  refine Sound.bind (addShares_sound dz k (VD * (((VAs + VL1 * VBs % p1305) % p1305 + VL2 * Vaccs % p1305) % p1305) % p1305)
    VK (hlt _) h11) fun lhs => ?_
  refine Sound.bind (canon_sound mm VM h12) fun rhs => ?_
  refine Sound.bind (eqV_sound (m := 129) lhs rhs
    ((VD * (((VAs + VL1 * VBs % p1305) % p1305 + VL2 * Vaccs % p1305) % p1305) % p1305 + VK) % p1305)
    (VM % p1305) (hlt _) (hlt _)) fun mac => ?_
  refine Sound.bind (Sound.emit _ _ _) fun p1 => Sound.bind (Sound.emit _ _ _) fun pass => ?_
  refine Sound.bind (muxN_sound pass last (constN 8 0) Vlast 0) fun gl => ?_
  refine Sound.bind (muxN_sound pass alert (constN 16 0) Valert 0) fun ga => Sound.pure _ ?_
  intro w hga hgl hpass hp1 hmac hrhs hlhs hdz hz hz1 hx2 hx1 hteq htag hrec hrb hacc hb ha
    hAp hAs hBp hBs haccp haccs hr hs' hT' hl1 hl2 hdl hk hmm hlast halert
  have va := ha hAp hAs
  have vb := hb hBp hBs
  have vacc := hacc haccp haccs
  have vrec := hrec va (hrb hr vb)
  have vteq := hteq ((htag (DenV.low128 vacc) hs').congr (by rw [Nat.mod_mod])) hT'
  have vz := hz (hz1 hAs (hx1 hl1 hBs)) (hx2 hl2 haccs)
  have vmac := hmac (hlhs (hdz hdl vz) hk) (hrhs hmm)
  have vpass : pass.val w = verdictSpec VAp VAs VBp VBs Vaccp Vaccs Vr Vs VT VL1 VL2 VD VK VM := by
    rw [hpass, hp1, vrec, vteq, vmac]
    simp only [Lin.val_const, Bool.xor_false, verdictSpec, Nat.mod_mod]
  refine ⟨vpass, ?_, ?_⟩
  · have := hgl (fun _ => hlast) (fun _ => DenV.constN w 8 0)
    rwa [vpass] at this
  · have := hga (fun _ => halert) (fun _ => DenV.constN w 16 0)
    rwa [vpass] at this

/-! ## Well-formedness -/

theorem fresh_eqFrom {m k : Nat} {x y : Vector Lin m} (hx : VBelow k x) (hy : VBelow k y) :
    ∀ (is : List (Fin m)) (acc : Lin), acc.below k = true → Fresh (eqFrom x y acc is) k fun n o => o.below n = true
  | [], _, ha => Fresh.pure _ fun _ hn => Lin.below_mono ha hn
  | i :: is, _, ha =>
    Fresh.bind (fresh_emit ha (Lin.below_add (Lin.below_add (hx i i.isLt) (hy i i.isLt)) rfl) rfl) fun a _ hkn hn =>
      fresh_eqFrom (hx.mono hkn) (hy.mono hkn) is a hn

theorem fresh_eqV {m k : Nat} {x y : Vector Lin (m + 1)} (hx : VBelow k x) (hy : VBelow k y) :
    Fresh (eqV x y) k fun n o => o.below n = true := fresh_eqFrom hx hy _ _ rfl

theorem fresh_canon {k : Nat} {v : Vector Lin 130} (hv : VBelow k v) : Fresh (canon v) k fun n o => VBelow n o :=
  fresh_addMod hv (vbelow_constN _ _ _)

theorem fresh_addShares {k : Nat} {x y : Vector Lin 130} (hx : VBelow k x) (hy : VBelow k y) :
    Fresh (addShares x y) k fun n o => VBelow n o :=
  Fresh.bind (fresh_canon hx) fun _ _ h1 ha => Fresh.bind (fresh_canon (hy.mono h1)) fun _ _ h2 hb =>
    fresh_addMod (ha.mono h2) hb

theorem vbelow_low128 {k : Nat} {v : Vector Lin 130} (h : VBelow k v) : VBelow k (low128 v) := fun i hi => by
  simp only [RespCheck.low128, Vector.getElem_ofFn]; exact h _ _

theorem fresh_respVerdict {k : Nat} {Ap As Bp Bs accp accs r : Vector Lin 130} {s T : Vector Lin 128}
    {l1 l2 dl kk mm : Vector Lin 130} {last : Vector Lin 8} {alert : Vector Lin 16}
    (hAp : VBelow k Ap) (hAs : VBelow k As) (hBp : VBelow k Bp) (hBs : VBelow k Bs) (haccp : VBelow k accp)
    (haccs : VBelow k accs) (hr : VBelow k r) (hs : VBelow k s) (hT : VBelow k T) (hl1 : VBelow k l1)
    (hl2 : VBelow k l2) (hdl : VBelow k dl) (hk : VBelow k kk) (hmm : VBelow k mm) (hlast : VBelow k last)
    (halert : VBelow k alert) :
    Fresh (respVerdict Ap As Bp Bs accp accs r s T l1 l2 dl kk mm last alert) k fun n o =>
      o.1.below n = true ∧ VBelow n o.2.1 ∧ VBelow n o.2.2 := by
  refine Fresh.bind (fresh_addShares hAp hAs) fun a n1 h1 ha => ?_
  refine Fresh.bind (fresh_addShares (hBp.mono h1) (hBs.mono h1)) fun b n2 h2 hb => ?_
  have m2 : k ≤ n2 := Nat.le_trans h1 h2
  refine Fresh.bind (fresh_addShares (haccp.mono m2) (haccs.mono m2)) fun acc n3 h3 hacc => ?_
  have m3 : k ≤ n3 := Nat.le_trans m2 h3
  refine Fresh.bind (fresh_mulMod (hr.mono m3) (hb.mono h3)) fun rb n4 h4 hrb => ?_
  have m4 : k ≤ n4 := Nat.le_trans m3 h4
  refine Fresh.bind (fresh_eqV ((ha.mono (Nat.le_trans h2 h3)).mono h4) hrb) fun rec n5 h5 hrec => ?_
  have m5 : k ≤ n5 := Nat.le_trans m4 h5
  refine Fresh.bind (fresh_addN (vbelow_low128 ((hacc.mono h4).mono h5)) (hs.mono m5)) fun tag n6 h6 htag => ?_
  have m6 : k ≤ n6 := Nat.le_trans m5 h6
  refine Fresh.bind (fresh_eqV htag (hT.mono m6)) fun teq n7 h7 hteq => ?_
  have m7 : k ≤ n7 := Nat.le_trans m6 h7
  refine Fresh.bind (fresh_mulMod (hl1.mono m7) (hBs.mono m7)) fun x1 n8 h8 hx1 => ?_
  have m8 : k ≤ n8 := Nat.le_trans m7 h8
  refine Fresh.bind (fresh_mulMod (hl2.mono m8) (haccs.mono m8)) fun x2 n9 h9 hx2 => ?_
  have m9 : k ≤ n9 := Nat.le_trans m8 h9
  refine Fresh.bind (fresh_addShares (hAs.mono m9) (hx1.mono h9)) fun z1 n10 h10 hz1 => ?_
  have m10 : k ≤ n10 := Nat.le_trans m9 h10
  refine Fresh.bind (fresh_addShares hz1 (hx2.mono h10)) fun z n11 h11 hz => ?_
  have m11 : k ≤ n11 := Nat.le_trans m10 h11
  refine Fresh.bind (fresh_mulMod (hdl.mono m11) hz) fun dz n12 h12 hdz => ?_
  have m12 : k ≤ n12 := Nat.le_trans m11 h12
  refine Fresh.bind (fresh_addShares hdz (hk.mono m12)) fun lhs n13 h13 hlhs => ?_
  have m13 : k ≤ n13 := Nat.le_trans m12 h13
  refine Fresh.bind (fresh_canon (hmm.mono m13)) fun rhs n14 h14 hrhs => ?_
  refine Fresh.bind (fresh_eqV (hlhs.mono h14) hrhs) fun mac n15 h15 hmac => ?_
  have e1 : n5 ≤ n15 := by omega
  refine Fresh.bind (fresh_emit (Lin.below_mono hrec e1) (Lin.below_mono hteq (by omega)) rfl) fun p1 n16 h16 hp1 => ?_
  refine Fresh.bind (fresh_emit hp1 (Lin.below_mono hmac h16) rfl) fun pass n17 h17 hpass => ?_
  have m17 : k ≤ n17 := by omega
  refine Fresh.bind (fresh_muxN hpass (hlast.mono m17) (vbelow_constN _ _ _)) fun gl n18 h18 hgl => ?_
  refine Fresh.bind (fresh_muxN (Lin.below_mono hpass h18) (halert.mono (by omega)) (vbelow_constN _ _ _))
    fun ga n19 h19 hga => Fresh.pure _ fun n hn => ⟨Lin.below_mono hpass (by omega), (hgl.mono h19).mono hn, hga.mono hn⟩

/-! ## The emitted circuit

Inputs, least significant bit first: `Ap` at 0, `As` 130, `Bp` 260, `Bs` 390, `accp` 520, `accs` 650,
`r` 780, `s` 910 (128 bits), `T` 1038 (128), `λ1` 1166, `λ2` 1296, `Δ` 1426, `K` 1556, `M` 1686,
`last` 1816 (8), `alert` 1824 (16). Outputs: `pass`, then `pass · last` (8), then `pass · alert` (16). -/

def verdictAct : B (Lin × Vector Lin 8 × Vector Lin 16) :=
  respVerdict (inV 130 0) (inV 130 130) (inV 130 260) (inV 130 390) (inV 130 520) (inV 130 650) (inV 130 780)
    (inV 128 910) (inV 128 1038) (inV 130 1166) (inV 130 1296) (inV 130 1426) (inV 130 1556) (inV 130 1686)
    (inV 8 1816) (inV 16 1824)

def verdictCircuit : Circuit :=
  (circuit 1840 verdictAct fun o => o.1 :: (o.2.1.toList ++ o.2.2.toList)).norm

/-- Input bits `base .. base + m - 1` of `x` are the bits of `V < 2^m`. -/
def Holds (x : Nat → Bool) (base m V : Nat) : Prop := V < 2 ^ m ∧ ∀ i, i < m → x (base + i) = V.testBit i

theorem verdictAct_fresh : Fresh verdictAct 1840 fun n o => o.1.below n = true ∧ VBelow n o.2.1 ∧ VBelow n o.2.2 :=
  fresh_respVerdict (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))
    (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))
    (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))
    (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))
    (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))
    (vbelow_inV _ _ _ (by omega))

/-- **The emitted verdict stage.** On any input whose sixteen fields hold the values named (any
130-bit shares, `λ`, `Δ`, `K`, `M`; any 128-bit `s` and `T`), output 0 is
`verdictSpec` of them, outputs `1 + i` (`i < 8`) are the bits of `last` if it passed and 0
otherwise, and outputs `9 + i` (`i < 16`) likewise of `alert`. -/
theorem respVerdict_eval (x : Nat → Bool) (VAp VAs VBp VBs Vaccp Vaccs Vr Vs VT VL1 VL2 VD VK VM Vlast Valert : Nat)
    (hAp : Holds x 0 130 VAp) (hAs : Holds x 130 130 VAs) (hBp : Holds x 260 130 VBp) (hBs : Holds x 390 130 VBs)
    (haccp : Holds x 520 130 Vaccp) (haccs : Holds x 650 130 Vaccs) (hr : Holds x 780 130 Vr)
    (hs : Holds x 910 128 Vs) (hT : Holds x 1038 128 VT) (hl1 : Holds x 1166 130 VL1) (hl2 : Holds x 1296 130 VL2)
    (hdl : Holds x 1426 130 VD) (hk : Holds x 1556 130 VK) (hmm : Holds x 1686 130 VM)
    (hlast : Holds x 1816 8 Vlast) (halert : Holds x 1824 16 Valert) :
    let pass := verdictSpec VAp VAs VBp VBs Vaccp Vaccs Vr Vs VT VL1 VL2 VD VK VM
    (verdictCircuit.outputs.getD 0 (Lin.const false)).val (verdictCircuit.eval x) = pass ∧
      (∀ i, i < 8 → (verdictCircuit.outputs.getD (1 + i) (Lin.const false)).val (verdictCircuit.eval x) =
        (if pass then Vlast else 0).testBit i) ∧
      (∀ i, i < 16 → (verdictCircuit.outputs.getD (9 + i) (Lin.const false)).val (verdictCircuit.eval x) =
        (if pass then Valert else 0).testBit i) := by
  intro pass
  have hwf := Fresh.wf verdictAct_fresh fun o => o.1 :: (o.2.1.toList ++ o.2.2.toList)
  let C0 := circuit 1840 verdictAct fun o => o.1 :: (o.2.1.toList ++ o.2.2.toList)
  have hin := C0.eval_input hwf x
  have den : ∀ (m base V : Nat), Holds x base m V → base + m ≤ 1840 → DenV (C0.eval x) (inV m base) V :=
    fun m base V h hb j hj => by
      rw [show (inV m base)[j] = Lin.wire (base + j) by simp [inV], Lin.val_wire, hin (base + j) (by show _ < 1840; omega)]
      exact h.2 j hj
  have hsound := (respVerdict_sound (inV 130 0) (inV 130 130) (inV 130 260) (inV 130 390) (inV 130 520) (inV 130 650)
    (inV 130 780) (inV 128 910) (inV 128 1038) (inV 130 1166) (inV 130 1296) (inV 130 1426) (inV 130 1556)
    (inV 130 1686) (inV 8 1816) (inV 16 1824) VAp VAs VBp VBs Vaccp Vaccs Vr VL1 VL2 VD VK VM Vs VT Vlast Valert
    hAp.1 hAs.1 hBp.1 hBs.1 haccp.1 haccs.1 hr.1 hl1.1 hl2.1 hdl.1 hk.1 hmm.1 hT.1).circuit 1840
    (fun o => o.1 :: (o.2.1.toList ++ o.2.2.toList)) (C0.eval x) (C0.eval_sat hwf x)
  obtain ⟨o1, o2, o3⟩ := hsound (den _ _ _ hAp (by omega)) (den _ _ _ hAs (by omega)) (den _ _ _ hBp (by omega))
    (den _ _ _ hBs (by omega)) (den _ _ _ haccp (by omega)) (den _ _ _ haccs (by omega)) (den _ _ _ hr (by omega))
    (den _ _ _ hs (by omega)) (den _ _ _ hT (by omega)) (den _ _ _ hl1 (by omega)) (den _ _ _ hl2 (by omega))
    (den _ _ _ hdl (by omega)) (den _ _ _ hk (by omega)) (den _ _ _ hmm (by omega)) (den _ _ _ hlast (by omega))
    (den _ _ _ halert (by omega))
  simp only [verdictCircuit, Circuit.output_norm, Circuit.eval_norm]
  refine ⟨o1, fun i hi => ?_, fun i hi => ?_⟩
  · change Lin.val _ (List.getD ((verdictAct.run 1840).val.1 :: ((verdictAct.run 1840).val.2.1.toList ++ (verdictAct.run 1840).val.2.2.toList)) (1 + i) (Lin.const false)) = _
    rw [List.getD_eq_getElem?_getD, Nat.add_comm, List.getElem?_cons_succ, List.getElem?_append_left (by simpa using hi),
      Vector.getElem?_toList, Vector.getElem?_eq_getElem hi, Option.getD_some]
    exact o2 i hi
  · change Lin.val _ (List.getD ((verdictAct.run 1840).val.1 :: ((verdictAct.run 1840).val.2.1.toList ++ (verdictAct.run 1840).val.2.2.toList)) (9 + i) (Lin.const false)) = _
    rw [List.getD_eq_getElem?_getD, show 9 + i = (8 + i) + 1 by omega, List.getElem?_cons_succ,
      List.getElem?_append_right (by simp), Vector.length_toList, show 8 + i - 8 = i by omega,
      Vector.getElem?_toList, Vector.getElem?_eq_getElem hi, Option.getD_some]
    exact o3 i hi

/-- The hypotheses are satisfiable, and `verdictSpec` takes both values: with all shares and keys 0,
`r = 0` and `T = s`, it passes; with `T = s + 1` it fails. -/
example : verdictSpec 0 0 0 0 0 0 0 7 7 0 0 0 0 0 = true ∧ verdictSpec 0 0 0 0 0 0 0 7 8 0 0 0 0 0 = false := by
  decide

end PqTlsn.Circuit.RespCheck
