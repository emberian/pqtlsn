import PqTlsn.Circuit.MulMod

/-! # `PqTlsn.Circuit.RespCheck` — the verdicts on the response records

The last garbled stages of the in-MPC response check (`crates/pqtlsn-mpc/src/respcheck.rs`). For
each TLS record under ChaCha20-Poly1305, with `p = 2^130 - 5`, the per-record stage (`resp_record`)
takes:

* each party's share of three linear combinations of the parties' shares of the powers `P_j` of
  the record's Poly1305 key `r`, for the public challenge `ρ`:
  - `A = Σ_(j<k) ρ^j P_(j+1)` (`Ap`, `As`);
  - `B = Σ_(j<k) ρ^j P_j` with `P_0 = 1` (`Bp`, `Bs`);
  - `acc = Σ_i c_i P_(k-i)`, the Poly1305 accumulator of the ciphertext blocks `c_i` (`accp`, `accs`);
* `r` and `s` (kept wires of the key block), the received tag `T`, the public `λ1, λ2`;

and keeps `ok = (A = r B) ∧ (tag = T)`, where `tag = (acc + s) mod 2^128`, and the seat's
combination `Zs = As + λ1 Bs + λ2 accs`, which its IT-MAC authenticates. After a coin toss of dense
public `μ_i` (`μ_0 = 1`), the session's stage forms `Z = Σ μ_i Zs_i` from the kept `Zs_i`
(`resp_fold`, once per record after the first), checks the seat's combined MAC once,
`Δ Z + K = M` with the prover's `Δ`, `K = Σ μ_i K_i` and the seat's `M = Σ μ_i M_i` (`resp_mac`),
and outputs per record `pass = ok ∧ mac`, `pass · last` (8 bits) and `pass · alert` (16 bits)
(`resp_gate`). Nothing outputs `r`, `s`, the tag or a share. Every operand is reduced on entry
(`addMod v 0`), so each `_eval` holds for any 130-bit inputs: a party that inputs an unreduced share
has chosen another share. -/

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

/-! ## The per-record stage -/

/-- The record's check and the seat's MAC combination (the module docstring): `ok` and `Zs`. -/
def respRecord (Ap As Bp Bs accp accs r : Vector Lin 130) (s T : Vector Lin 128) (l1 l2 : Vector Lin 130) :
    B (Lin × Vector Lin 130) := do
  let a ← addShares Ap As
  let b ← addShares Bp Bs
  let acc ← addShares accp accs
  let rb ← mulMod r b
  let rec ← eqV (m := 129) a rb
  let tag ← addN (n := 126) (low128 acc) s
  let teq ← eqV (m := 127) tag T
  let ok ← emit rec teq (Lin.const false)
  let x1 ← mulMod Bs l1
  let x2 ← mulMod accs l2
  let z1 ← addShares As x1
  let z ← addShares z1 x2
  pure (ok, z)

/-- The record's check on the values of its inputs: `A = r B` and `(acc + s) mod 2^128 = T`. -/
def recordOk (Ap As Bp Bs accp accs r s T : Nat) : Bool :=
  decide ((Ap + As) % p1305 = r * ((Bp + Bs) % p1305) % p1305) &&
    decide (((accp + accs) % p1305 % 2 ^ 128 + s) % 2 ^ 128 = T)

/-- `Zs = As + λ1 Bs + λ2 accs mod p` on the values of its inputs. -/
def zSpec (As Bs accs l1 l2 : Nat) : Nat := ((As + Bs * l1 % p1305) % p1305 + accs * l2 % p1305) % p1305

theorem respRecord_sound (Ap As Bp Bs accp accs r : Vector Lin 130) (s T : Vector Lin 128) (l1 l2 : Vector Lin 130)
    (VAp VAs VBp VBs Vaccp Vaccs Vr VL1 VL2 Vs VT : Nat)
    (h1 : VAp < 2 ^ 130) (h2 : VAs < 2 ^ 130) (h3 : VBp < 2 ^ 130) (h4 : VBs < 2 ^ 130) (h5 : Vaccp < 2 ^ 130)
    (h6 : Vaccs < 2 ^ 130) (h7 : Vr < 2 ^ 130) (h8 : VL1 < 2 ^ 130) (h9 : VL2 < 2 ^ 130) (hT : VT < 2 ^ 128) :
    Sound (respRecord Ap As Bp Bs accp accs r s T l1 l2) fun w o =>
      DenV w Ap VAp → DenV w As VAs → DenV w Bp VBp → DenV w Bs VBs → DenV w accp Vaccp → DenV w accs Vaccs →
      DenV w r Vr → DenV w s Vs → DenV w T VT → DenV w l1 VL1 → DenV w l2 VL2 →
      o.1.val w = recordOk VAp VAs VBp VBs Vaccp Vaccs Vr Vs VT ∧ DenV w o.2 (zSpec VAs VBs Vaccs VL1 VL2) := by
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
  refine Sound.bind (Sound.emit _ _ _) fun ok => ?_
  refine Sound.bind (mulMod_sound Bs l1 VBs VL1 h4 h8) fun x1 => ?_
  refine Sound.bind (mulMod_sound accs l2 Vaccs VL2 h6 h9) fun x2 => ?_
  refine Sound.bind (addShares_sound As x1 VAs (VBs * VL1 % p1305) h2 (hlt _)) fun z1 => ?_
  refine Sound.bind (addShares_sound z1 x2 ((VAs + VBs * VL1 % p1305) % p1305) (Vaccs * VL2 % p1305)
    (hlt _) (hlt _)) fun z => Sound.pure _ ?_
  intro w hz hz1 hx2 hx1 hok hteq htag hrec hrb hacc hb ha hAp hAs hBp hBs haccp haccs hr hs' hT' hl1 hl2
  have vrec := hrec (ha hAp hAs) (hrb hr (hb hBp hBs))
  have vteq := hteq ((htag (DenV.low128 (hacc haccp haccs)) hs').congr (by rw [Nat.mod_mod])) hT'
  refine ⟨?_, hz (hz1 hAs (hx1 hBs hl1)) (hx2 haccs hl2)⟩
  rw [hok, vrec, vteq]
  simp only [Lin.val_const, Bool.xor_false, recordOk]

/-! ## The session's MAC check -/

/-- One term of the session's batch, `(Z + Zi μ) mod p`: `μ` is the multiplier `mulMod` iterates
over, so a public `μ` folds. -/
def respFold (z zi mu : Vector Lin 130) : B (Vector Lin 130) := do
  let x ← mulMod zi mu
  addShares z x

theorem respFold_sound (z zi mu : Vector Lin 130) (Z Zi Mu : Nat) (hZ : Z < 2 ^ 130) (hZi : Zi < 2 ^ 130)
    (hMu : Mu < 2 ^ 130) :
    Sound (respFold z zi mu) fun w o =>
      DenV w z Z → DenV w zi Zi → DenV w mu Mu → DenV w o ((Z + Zi * Mu % p1305) % p1305) := by
  have hp : 0 < p1305 := by simp [p1305]
  have hlt : ∀ n, n % p1305 < 2 ^ 130 := fun n => by have := Nat.mod_lt n hp; simp only [p1305] at this ⊢; omega
  refine Sound.bind (mulMod_sound zi mu Zi Mu hZi hMu) fun x =>
    (addShares_sound z x Z (Zi * Mu % p1305) hZ (hlt _)).mono ?_
  intro w o ho hx hz hzi hmu
  exact ho hz (hx hzi hmu)

/-- The IT-MAC check `Δ Z + K = M (mod p)`. -/
def respMac (dl z k mm : Vector Lin 130) : B Lin := do
  let dz ← mulMod dl z
  let lhs ← addShares dz k
  let rhs ← canon mm
  eqV (m := 129) lhs rhs

theorem respMac_sound (dl z k mm : Vector Lin 130) (D Z K M : Nat) (hD : D < 2 ^ 130) (hZ : Z < 2 ^ 130)
    (hK : K < 2 ^ 130) (hM : M < 2 ^ 130) :
    Sound (respMac dl z k mm) fun w o =>
      DenV w dl D → DenV w z Z → DenV w k K → DenV w mm M → o.val w = decide ((D * Z % p1305 + K) % p1305 = M % p1305) := by
  have hp : 0 < p1305 := by simp [p1305]
  have hlt : ∀ n, n % p1305 < 2 ^ 130 := fun n => by have := Nat.mod_lt n hp; simp only [p1305] at this ⊢; omega
  refine Sound.bind (mulMod_sound dl z D Z hD hZ) fun dz => ?_
  refine Sound.bind (addShares_sound dz k (D * Z % p1305) K (hlt _) hK) fun lhs => ?_
  refine Sound.bind (canon_sound mm M hM) fun rhs => ?_
  refine (eqV_sound (m := 129) lhs rhs ((D * Z % p1305 + K) % p1305) (M % p1305) (hlt _) (hlt _)).mono ?_
  intro w o ho hrhs hlhs hdz hdl hz hk hmm
  exact ho (hlhs (hdz hdl hz) hk) (hrhs hmm)

/-- A record's outputs: `pass = ok ∧ mac`, then `pass · last` and `pass · alert`. -/
def respGate (ok mac : Lin) (last : Vector Lin 8) (alert : Vector Lin 16) : B (Lin × Vector Lin 8 × Vector Lin 16) := do
  let pass ← emit ok mac (Lin.const false)
  let gl ← muxN pass last (constN 8 0)
  let ga ← muxN pass alert (constN 16 0)
  pure (pass, gl, ga)

theorem respGate_sound (ok mac : Lin) (last : Vector Lin 8) (alert : Vector Lin 16) (Vlast Valert : Nat) :
    Sound (respGate ok mac last alert) fun w o => DenV w last Vlast → DenV w alert Valert →
      o.1.val w = (ok.val w && mac.val w) ∧ DenV w o.2.1 (if ok.val w && mac.val w then Vlast else 0) ∧
        DenV w o.2.2 (if ok.val w && mac.val w then Valert else 0) := by
  refine Sound.bind (Sound.emit _ _ _) fun pass => ?_
  refine Sound.bind (muxN_sound pass last (constN 8 0) Vlast 0) fun gl => ?_
  refine Sound.bind (muxN_sound pass alert (constN 16 0) Valert 0) fun ga => Sound.pure _ ?_
  intro w hga hgl hpass hlast halert
  have vpass : pass.val w = (ok.val w && mac.val w) := by rw [hpass]; simp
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

theorem fresh_respRecord {k : Nat} {Ap As Bp Bs accp accs r : Vector Lin 130} {s T : Vector Lin 128}
    {l1 l2 : Vector Lin 130} (hAp : VBelow k Ap) (hAs : VBelow k As) (hBp : VBelow k Bp) (hBs : VBelow k Bs)
    (haccp : VBelow k accp) (haccs : VBelow k accs) (hr : VBelow k r) (hs : VBelow k s) (hT : VBelow k T)
    (hl1 : VBelow k l1) (hl2 : VBelow k l2) :
    Fresh (respRecord Ap As Bp Bs accp accs r s T l1 l2) k fun n o => o.1.below n = true ∧ VBelow n o.2 := by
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
  refine Fresh.bind (fresh_emit (Lin.below_mono hrec (by omega)) hteq rfl) fun ok n8 h8 hok => ?_
  have m8 : k ≤ n8 := Nat.le_trans m7 h8
  refine Fresh.bind (fresh_mulMod (hBs.mono m8) (hl1.mono m8)) fun x1 n9 h9 hx1 => ?_
  have m9 : k ≤ n9 := Nat.le_trans m8 h9
  refine Fresh.bind (fresh_mulMod (haccs.mono m9) (hl2.mono m9)) fun x2 n10 h10 hx2 => ?_
  have m10 : k ≤ n10 := Nat.le_trans m9 h10
  refine Fresh.bind (fresh_addShares (hAs.mono m10) (hx1.mono h10)) fun z1 n11 h11 hz1 => ?_
  refine Fresh.bind (fresh_addShares hz1 (hx2.mono h11)) fun z n12 h12 hz =>
    Fresh.pure _ fun n hn => ⟨Lin.below_mono hok (by omega), hz.mono hn⟩

theorem fresh_respFold {k : Nat} {z zi mu : Vector Lin 130} (hz : VBelow k z) (hzi : VBelow k zi)
    (hmu : VBelow k mu) : Fresh (respFold z zi mu) k fun n o => VBelow n o :=
  Fresh.bind (fresh_mulMod hzi hmu) fun _ _ h1 hx => fresh_addShares (hz.mono h1) hx

theorem fresh_respMac {k : Nat} {dl z kk mm : Vector Lin 130} (hdl : VBelow k dl) (hz : VBelow k z)
    (hk : VBelow k kk) (hmm : VBelow k mm) : Fresh (respMac dl z kk mm) k fun n o => o.below n = true := by
  refine Fresh.bind (fresh_mulMod hdl hz) fun dz n1 h1 hdz => ?_
  refine Fresh.bind (fresh_addShares hdz (hk.mono h1)) fun lhs n2 h2 hlhs => ?_
  refine Fresh.bind (fresh_canon (hmm.mono (Nat.le_trans h1 h2))) fun rhs n3 h3 hrhs => ?_
  exact fresh_eqV (hlhs.mono h3) hrhs

theorem fresh_respGate {k : Nat} {ok mac : Lin} {last : Vector Lin 8} {alert : Vector Lin 16}
    (hok : ok.below k = true) (hmac : mac.below k = true) (hlast : VBelow k last) (halert : VBelow k alert) :
    Fresh (respGate ok mac last alert) k fun n o => o.1.below n = true ∧ VBelow n o.2.1 ∧ VBelow n o.2.2 := by
  refine Fresh.bind (fresh_emit hok hmac rfl) fun pass n1 h1 hpass => ?_
  refine Fresh.bind (fresh_muxN hpass (hlast.mono h1) (vbelow_constN _ _ _)) fun gl n2 h2 hgl => ?_
  refine Fresh.bind (fresh_muxN (Lin.below_mono hpass h2) (halert.mono (by omega)) (vbelow_constN _ _ _))
    fun ga n3 h3 hga => Fresh.pure _ fun n hn => ⟨Lin.below_mono hpass (by omega), (hgl.mono h3).mono hn, hga.mono hn⟩

/-! ## Evaluating an emitted circuit -/

/-- Input bits `base .. base + m - 1` of `x` are the bits of `V < 2^m`. -/
def Holds (x : Nat → Bool) (base m V : Nat) : Prop := V < 2 ^ m ∧ ∀ i, i < m → x (base + i) = V.testBit i

/-- The input forms `inV m base` denote `V` under any assignment that keeps the inputs of `x`. -/
theorem Holds.den {x w : Nat → Bool} {n base m V : Nat} (h : Holds x base m V) (hb : base + m ≤ n)
    (hin : ∀ i, i < n → w i = x i) : DenV w (inV m base) V := fun j hj => by
  rw [show (inV m base)[j] = Lin.wire (base + j) by simp [inV], Lin.val_wire, hin (base + j) (by omega)]
  exact h.2 j hj

/-- The circuit of a fresh `act` on `n` inputs, evaluated on `x`: what `act` is sound for holds of
the evaluation at its result, and the evaluation keeps the inputs. -/
theorem circuit_eval_sound {α : Type} {n : Nat} {act : B α} {V : Nat → α → Prop} (hf : Fresh act n V)
    {P : (Nat → Bool) → α → Prop} (hs : Sound act P) (outs : α → List Lin) (x : Nat → Bool) :
    P ((circuit n act outs).eval x) (act.run n).val ∧ ∀ i, i < n → (circuit n act outs).eval x i = x i :=
  ⟨hs.circuit n outs _ ((circuit n act outs).eval_sat (Fresh.wf hf outs) x),
    fun i hi => (circuit n act outs).eval_input (Fresh.wf hf outs) x i hi⟩

/-- Entry `1 + i` of `a :: (v ++ rest)` is `v[i]`. -/
theorem getD_cons_append {m : Nat} (a : Lin) (v : Vector Lin m) (rest : List Lin) (i : Nat) (hi : i < m) :
    (a :: (v.toList ++ rest)).getD (1 + i) (Lin.const false) = v[i] := by
  rw [List.getD_eq_getElem?_getD, Nat.add_comm, List.getElem?_cons_succ, List.getElem?_append_left (by simpa using hi),
    Vector.getElem?_toList, Vector.getElem?_eq_getElem hi, Option.getD_some]

/-- Entry `1 + m + i` of `a :: (u ++ v)` (`u` of length `m`) is `v[i]`. -/
theorem getD_cons_append_right {m l : Nat} (a : Lin) (u : Vector Lin m) (v : Vector Lin l) (i : Nat) (hi : i < l) :
    (a :: (u.toList ++ v.toList)).getD (1 + m + i) (Lin.const false) = v[i] := by
  rw [List.getD_eq_getElem?_getD, show 1 + m + i = (m + i) + 1 by omega, List.getElem?_cons_succ,
    List.getElem?_append_right (by simp), Vector.length_toList, show m + i - m = i by omega,
    Vector.getElem?_toList, Vector.getElem?_eq_getElem hi, Option.getD_some]

/-! ## The emitted circuits

Inputs and outputs least significant bit first.

* `resp_record`: `Ap` at 0, `As` 130, `Bp` 260, `Bs` 390, `accp` 520, `accs` 650, `r` 780, `s` 910
  (128 bits), `T` 1038 (128), `λ1` 1166, `λ2` 1296. Outputs: `ok`, then `Zs` (130).
* `resp_fold`: `Z` at 0, `Zi` 130, `μ` 260. Outputs: `(Z + Zi μ) mod p` (130).
* `resp_mac`: `Δ` at 0, `Z` 130, `K` 260, `M` 390. Output: `Δ Z + K = M (mod p)`.
* `resp_gate`: `ok` at 0, `mac` 1, `last` 2 (8), `alert` 10 (16). Outputs: `pass = ok ∧ mac`, then
  `pass · last` (8), then `pass · alert` (16). -/

def recordAct : B (Lin × Vector Lin 130) :=
  respRecord (inV 130 0) (inV 130 130) (inV 130 260) (inV 130 390) (inV 130 520) (inV 130 650) (inV 130 780)
    (inV 128 910) (inV 128 1038) (inV 130 1166) (inV 130 1296)

def recordCircuit : Circuit := (circuit 1426 recordAct fun o => o.1 :: (o.2.toList ++ [])).norm

theorem recordAct_fresh : Fresh recordAct 1426 fun n o => o.1.below n = true ∧ VBelow n o.2 :=
  fresh_respRecord (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))
    (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))
    (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))
    (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))

/-- **The emitted per-record stage.** On any input whose fields hold the values named (any 130-bit
shares and `λ`; any 128-bit `s` and `T`), output 0 is `recordOk` of them and outputs `1 + i`
(`i < 130`) are the bits of `zSpec`. -/
theorem respRecord_eval (x : Nat → Bool) (VAp VAs VBp VBs Vaccp Vaccs Vr Vs VT VL1 VL2 : Nat)
    (hAp : Holds x 0 130 VAp) (hAs : Holds x 130 130 VAs) (hBp : Holds x 260 130 VBp) (hBs : Holds x 390 130 VBs)
    (haccp : Holds x 520 130 Vaccp) (haccs : Holds x 650 130 Vaccs) (hr : Holds x 780 130 Vr)
    (hs : Holds x 910 128 Vs) (hT : Holds x 1038 128 VT) (hl1 : Holds x 1166 130 VL1) (hl2 : Holds x 1296 130 VL2) :
    (recordCircuit.outputs.getD 0 (Lin.const false)).val (recordCircuit.eval x) =
        recordOk VAp VAs VBp VBs Vaccp Vaccs Vr Vs VT ∧
      ∀ i, i < 130 → (recordCircuit.outputs.getD (1 + i) (Lin.const false)).val (recordCircuit.eval x) =
        (zSpec VAs VBs Vaccs VL1 VL2).testBit i := by
  obtain ⟨hP, hin⟩ := circuit_eval_sound recordAct_fresh
    (respRecord_sound (inV 130 0) (inV 130 130) (inV 130 260) (inV 130 390) (inV 130 520) (inV 130 650)
      (inV 130 780) (inV 128 910) (inV 128 1038) (inV 130 1166) (inV 130 1296) VAp VAs VBp VBs Vaccp Vaccs Vr
      VL1 VL2 Vs VT hAp.1 hAs.1 hBp.1 hBs.1 haccp.1 haccs.1 hr.1 hl1.1 hl2.1 hT.1)
    (fun o => o.1 :: (o.2.toList ++ [])) x
  obtain ⟨o1, o2⟩ := hP (hAp.den (by omega) hin) (hAs.den (by omega) hin) (hBp.den (by omega) hin)
    (hBs.den (by omega) hin) (haccp.den (by omega) hin) (haccs.den (by omega) hin) (hr.den (by omega) hin)
    (hs.den (by omega) hin) (hT.den (by omega) hin) (hl1.den (by omega) hin) (hl2.den (by omega) hin)
  simp only [recordCircuit, Circuit.output_norm, Circuit.eval_norm]
  refine ⟨o1, fun i hi => ?_⟩
  change Lin.val _ (List.getD ((recordAct.run 1426).val.1 :: ((recordAct.run 1426).val.2.toList ++ [])) (1 + i)
    (Lin.const false)) = _
  rw [getD_cons_append _ _ _ i hi]
  exact o2 i hi

def foldAct : B (Vector Lin 130) := respFold (inV 130 0) (inV 130 130) (inV 130 260)

def foldCircuit : Circuit := (circuit 390 foldAct fun o => o.toList).norm

/-- **The emitted batch term.** On any 130-bit `Z`, `Zi`, `μ`, output `i` (`i < 130`) is bit `i` of
`(Z + Zi μ mod p) mod p`. -/
theorem respFold_eval (x : Nat → Bool) (Z Zi Mu : Nat) (hz : Holds x 0 130 Z) (hzi : Holds x 130 130 Zi)
    (hmu : Holds x 260 130 Mu) :
    ∀ i, i < 130 → (foldCircuit.outputs.getD i (Lin.const false)).val (foldCircuit.eval x) =
      ((Z + Zi * Mu % p1305) % p1305).testBit i := by
  obtain ⟨hP, hin⟩ := circuit_eval_sound
    (fresh_respFold (k := 390) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)))
    (respFold_sound (inV 130 0) (inV 130 130) (inV 130 260) Z Zi Mu hz.1 hzi.1 hmu.1) (fun o => o.toList) x
  have o := hP (hz.den (by omega) hin) (hzi.den (by omega) hin) (hmu.den (by omega) hin)
  intro i hi
  simp only [foldCircuit, Circuit.output_norm, Circuit.eval_norm]
  change Lin.val _ (List.getD (foldAct.run 390).val.toList i (Lin.const false)) = _
  rw [List.getD_eq_getElem?_getD, Vector.getElem?_toList, Vector.getElem?_eq_getElem hi, Option.getD_some]
  exact o i hi

def macAct : B Lin := respMac (inV 130 0) (inV 130 130) (inV 130 260) (inV 130 390)

def macCircuit : Circuit := (circuit 520 macAct fun o => [o]).norm

/-- **The emitted MAC check.** On any 130-bit `Δ`, `Z`, `K`, `M`, output 0 is `Δ Z + K = M (mod p)`. -/
theorem respMac_eval (x : Nat → Bool) (D Z K M : Nat) (hdl : Holds x 0 130 D) (hz : Holds x 130 130 Z)
    (hk : Holds x 260 130 K) (hmm : Holds x 390 130 M) :
    (macCircuit.outputs.getD 0 (Lin.const false)).val (macCircuit.eval x) =
      decide ((D * Z % p1305 + K) % p1305 = M % p1305) := by
  obtain ⟨hP, hin⟩ := circuit_eval_sound
    (fresh_respMac (k := 520) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))
      (vbelow_inV _ _ _ (by omega)))
    (respMac_sound (inV 130 0) (inV 130 130) (inV 130 260) (inV 130 390) D Z K M hdl.1 hz.1 hk.1 hmm.1)
    (fun o => [o]) x
  simp only [macCircuit, Circuit.output_norm, Circuit.eval_norm]
  exact hP (hdl.den (by omega) hin) (hz.den (by omega) hin) (hk.den (by omega) hin) (hmm.den (by omega) hin)

def gateAct : B (Lin × Vector Lin 8 × Vector Lin 16) := respGate (Lin.wire 0) (Lin.wire 1) (inV 8 2) (inV 16 10)

def gateCircuit : Circuit := (circuit 26 gateAct fun o => o.1 :: (o.2.1.toList ++ o.2.2.toList)).norm

/-- **The emitted record gate.** On any input with `ok` at 0, `mac` at 1 and the fields holding the
values named, output 0 is `pass = ok ∧ mac`, outputs `1 + i` (`i < 8`) the bits of `last` if `pass`
and 0 otherwise, outputs `9 + i` (`i < 16`) likewise of `alert`. -/
theorem respGate_eval (x : Nat → Bool) (Vlast Valert : Nat) (hlast : Holds x 2 8 Vlast) (halert : Holds x 10 16 Valert) :
    let pass := x 0 && x 1
    (gateCircuit.outputs.getD 0 (Lin.const false)).val (gateCircuit.eval x) = pass ∧
      (∀ i, i < 8 → (gateCircuit.outputs.getD (1 + i) (Lin.const false)).val (gateCircuit.eval x) =
        (if pass then Vlast else 0).testBit i) ∧
      (∀ i, i < 16 → (gateCircuit.outputs.getD (9 + i) (Lin.const false)).val (gateCircuit.eval x) =
        (if pass then Valert else 0).testBit i) := by
  intro pass
  have hw : ∀ i, i < 26 → (Lin.wire i).below 26 = true := fun i hi => by
    simp only [Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true, decide_eq_true_eq]; omega
  obtain ⟨hP, hin⟩ := circuit_eval_sound
    (fresh_respGate (k := 26) (hw 0 (by omega)) (hw 1 (by omega)) (vbelow_inV _ _ _ (by omega))
      (vbelow_inV _ _ _ (by omega)))
    (respGate_sound (Lin.wire 0) (Lin.wire 1) (inV 8 2) (inV 16 10) Vlast Valert)
    (fun o => o.1 :: (o.2.1.toList ++ o.2.2.toList)) x
  obtain ⟨o1, o2, o3⟩ := hP (hlast.den (by omega) hin) (halert.den (by omega) hin)
  simp only [Lin.val_wire, hin 0 (by omega), hin 1 (by omega)] at o1 o2 o3
  simp only [gateCircuit, Circuit.output_norm, Circuit.eval_norm]
  refine ⟨o1, fun i hi => ?_, fun i hi => ?_⟩
  · change Lin.val _ (List.getD ((gateAct.run 26).val.1 :: ((gateAct.run 26).val.2.1.toList ++
      (gateAct.run 26).val.2.2.toList)) (1 + i) (Lin.const false)) = _
    rw [getD_cons_append _ _ _ i hi]
    exact o2 i hi
  · change Lin.val _ (List.getD ((gateAct.run 26).val.1 :: ((gateAct.run 26).val.2.1.toList ++
      (gateAct.run 26).val.2.2.toList)) (1 + 8 + i) (Lin.const false)) = _
    rw [getD_cons_append_right _ _ _ i hi]
    exact o3 i hi

/-- The hypotheses are satisfiable, and each check takes both values: with all shares 0, `r = 0`
and `T = s` the record passes, with `T = s + 1` it fails; `Δ Z + K = M` with all 0, not with
`M = 1`. -/
example : recordOk 0 0 0 0 0 0 0 7 7 = true ∧ recordOk 0 0 0 0 0 0 0 7 8 = false ∧
    decide ((0 * 0 % p1305 + 0) % p1305 = 0 % p1305) = true ∧ decide ((0 * 0 % p1305 + 0) % p1305 = 1 % p1305) = false := by
  decide

end PqTlsn.Circuit.RespCheck
