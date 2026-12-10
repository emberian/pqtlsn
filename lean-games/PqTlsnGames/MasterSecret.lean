import PqTlsnGames.KeyScheduleOpen

/-!
# The master-secret stage

Below the handshake secret, TLS 1.3 computes (RFC 8446 section 7.1)

* `dHS = Derive-Secret(HS, "derived", "") = HMAC(HS, td)`, the target of `KeyScheduleOpen.lean`;
* `MS = HKDF-Extract(dHS, 0^L) = HMAC(dHS, 0^L)`;
* the application traffic secrets `Derive-Secret(MS, label, TH) = HMAC(MS, ·)`, and every later
  secret, by further HMAC calls under `MS`.

`zm` is the message `0^L` in HMAC's message space `(K0 × Zx) ⊕ T` (its encoding depends on the
group: for `MLKEM768`/`MLKEM1024` the 32-byte zero string is Extract input keying material, `inl`;
for `X25519MLKEM768` the input keying material is 64 bytes, so `0^32` lies in the other summand). The
proof below holds for any `zm`.

**The game (`msWin`).** That of `KeyScheduleOpen.oWin` (every Derive-Secret of `HS*` but `dHS*` opened,
one decapsulation query answered with the openings of its session), except that the challenge is the
master secret: `MS* = HMAC(HMAC(HS*, td), zm)` when `b = false`, a uniform key when `b = true`. The
adversary has HMAC, so it can compute every application secret from the key it is given: a game that
hands out the application secrets instead is a special case.

**The theorem (`ms_le`).** For every adversary `A`,

  `Adv^{MS}(A) ≤ Adv^{open}_{qH+1}(msRed A) + (qH + 3) / |Key|`,

where `msRed A` makes one more HMAC query (`HMAC(kch, zm)`) and runs `A` on its answer. With
`tls_open_le` at `qH + 1` queries this is a bound in IND-CPA of K-PKE (`ms_le_cpa`, and at the real
K-PKE `MlKem.ms_real_bound`).

The hop: when `b = true`, `msRed A` gives `A` the value `HMAC(k, zm)` of a uniform key `k` that
nothing else depends on. Swapping that value with an independent uniform one changes nothing unless
`k` is the salt, `HS*`, the decapsulated handshake secret, or the key of an HMAC query at `zm`: at most
`qH + 3` values fixed before `k` is drawn (`Pr_lens_le`).
-/

namespace PqTlsnGames

/-- A run with a history-blind hash oracle from history `x :: h` with one more query of budget is the
run from `h`, with `x` in front of its history. -/
theorem run_cons {X C K α : Type} [Inhabited K] (q : ℕ) (ha : X → K) (da : C → K)
    (P : Prog X C K α) (x : X) (h : List X) (d : Option C) :
    run (q + 1) (fun _ y => ha y) da P (x :: h) d =
      ⟨(run q (fun _ y => ha y) da P h d).val, x :: (run q (fun _ y => ha y) da P h d).hist,
        (run q (fun _ y => ha y) da P h d).dec⟩ := by
  induction P generalizing h d with
  | ret a => rfl
  | hash y k ih =>
    simp only [run, List.length_cons, Nat.add_lt_add_iff_right, List.cons_append]
    split
    · exact ih _ _ _
    · exact ih _ _ _
  | decap c k ih =>
    cases d with
    | none => exact ih _ _ _
    | some c' => exact ih _ _ _

variable {Rk Re PK SK M C T K0 Zx Aux Key Ω : Type}
  [DecidableEq M] [DecidableEq C] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx]
  [DecidableEq Aux] [DecidableEq Key] [Inhabited Key]

variable (P : Pke Rk Re PK SK M C) (π : OParams Aux Zx T Key) (zm : (K0 × Zx) ⊕ T) (qH : ℕ)

/-- The challenge master secret `MS* = HMAC(HMAC(HS*, td), zm)`. -/
def oms (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) (c : C) : Key :=
  s.R (s.R (ohs P π A s c, .inr π.td), zm)

/-- **The game**: the real master secret when `b = false`, a uniform key when `b = true`; every
Derive-Secret of `HS*` but `dHS*` opened in both cases. -/
def msWin (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) : Prop :=
  (oRun P π qH A s (s.ctD P) (if s.b then s.k else oms P π zm A s (s.ctD P))
    (orow π.td s.R (ohs P π A s (s.ctD P))) s.R).val = s.b

noncomputable def advMS [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx]
    [Fintype T] [Fintype Key] [Fintype Ω] (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) : ℝ :=
  |Pr (msWin P π zm qH A) - 1 / 2|

omit [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] in
/-- The key carried by an answer. -/
def ansKey : OAns K0 Re T Key → Key
  | .inl (.inr v) => v
  | _ => default

omit [DecidableEq M] [DecidableEq C] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx]
  [DecidableEq Aux] [DecidableEq Key] in
/-- **The reduction to the opened game**: compute `HMAC(kch, zm)` with one query and run `A` on it. -/
def msRed (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) : KOAdv PK C Aux M K0 Zx T Re Key Ω where
  aux := A.aux
  prog pk c kch op ω := .hash (.inr (kch, zm)) (fun a => A.prog pk c (ansKey a) op ω)

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] in
theorem msRed_run (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω)
    (c : C) (kch : Key) (op : T → Key) (Rd : RDom K0 Zx T Key → Key) :
    (oRun P π (qH + 1) (msRed zm A) s c kch op Rd).val =
      (oRun P π qH A s c (s.R (kch, zm)) op Rd).val := by
  unfold oRun
  show (run (qH + 1) (fun _ x => .inl (orc s.G s.R x)) _
    (Prog.hash (Sum.inr (kch, zm)) (fun a => A.prog (s.pk P) c (ansKey a) op s.ω.2.2)) [] none).val = _
  simp only [run, List.length_nil, Nat.zero_lt_succ, ↓reduceIte, List.nil_append]
  rw [run_cons]
  rfl

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] in
theorem msWin_false (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω)
    (hb : s.b = false) : msWin P π zm qH A s ↔ oWin P π (qH + 1) (msRed zm A) s := by
  unfold msWin oWin
  rw [hb]
  simp only [Bool.false_eq_true, ↓reduceIte]
  rw [msRed_run]
  rfl

/-- The run with key `v`. -/
def msRunV (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) (v : Key) :
    Out (KX M K0 Zx T Key) (C × Aux) Bool :=
  oRun P π qH A s (s.ctD P) v (orow π.td s.R (ohs P π A s (s.ctD P))) s.R

/-- The key of an HMAC query at `zm`. -/
def zmKey (x : KX M K0 Zx T Key) : Option Key :=
  match x with
  | .inr (h, q) => if q = zm then some h else none
  | .inl _ => none

/-- The values `k` must avoid: the salt, `HS*`, the decapsulated handshake secret, and the keys of
the HMAC queries at `zm`, in the run with key `u`. -/
def msL (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) (u : Key) :
    Finset Key :=
  ((msRunV P π qH A s u).hist.filterMap (zmKey zm)).toFinset ∪
    ({π.salt, ohs P π A s (s.ctD P)} ∪
      (match (msRunV P π qH A s u).dec with
       | some c => {ohsDec P π s c}
       | none => ∅))

omit [DecidableEq M] in
theorem msL_card (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω)
    (u : Key) : (msL P π zm qH A s u).card ≤ qH + 3 := by
  unfold msL
  have h1 : ((msRunV P π qH A s u).hist.filterMap (zmKey zm)).toFinset.card ≤ qH :=
    (card_filterMap_toFinset_le _ _).trans (run_hist_length qH _ _ _ [] none (Nat.zero_le _))
  have h2 : ({π.salt, ohs P π A s (s.ctD P)} : Finset Key).card ≤ 2 := Finset.card_le_two
  have h3 : (match (msRunV P π qH A s u).dec with
      | some c => ({ohsDec P π s c} : Finset Key)
      | none => ∅).card ≤ 1 := by
    split
    · simp
    · simp
  calc _ ≤ _ + _ := Finset.card_union_le _ _
    _ ≤ qH + (2 + 1) := Nat.add_le_add h1 ((Finset.card_union_le _ _).trans (Nat.add_le_add h2 h3))
    _ = qH + 3 := by omega

/-- Swap `HMAC(k, zm)` with the extra uniform coordinate. -/
def msφ (p : KOSample Rk M Re K0 Zx T Key Ω × Key) : KOSample Rk M Re K0 Zx T Key Ω × Key :=
  ({ p.1 with R := Function.update p.1.R (p.1.k, zm) p.2 }, p.1.R (p.1.k, zm))

omit [DecidableEq M] [DecidableEq C] [DecidableEq Aux] [Inhabited Key] in
theorem msφ_involutive : Function.Involutive (msφ (Rk := Rk) (M := M) (Re := Re) (T := T)
    (Key := Key) (Ω := Ω) zm) := by
  intro p
  obtain ⟨⟨rk, m, re, G, R, k, b, ω⟩, u⟩ := p
  simp only [msφ, Function.update_self, Function.update_idem, Function.update_eq_self]

omit [DecidableEq M] in
/-- **The coupling**: unless `k ∈ msL`, the run on the swapped sample with key `u` is the run with
key `u`. -/
theorem msRunV_φ (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (p : KOSample Rk M Re K0 Zx T Key Ω × Key)
    (h : p.1.k ∉ msL P π zm qH A p.1 p.2) :
    msRunV P π qH A (msφ zm p).1 p.2 = msRunV P π qH A p.1 p.2 := by
  obtain ⟨s, u⟩ := p
  simp only [msL, Finset.mem_union, Finset.mem_insert, Finset.mem_singleton, not_or] at h
  obtain ⟨hq, ⟨hsalt, hhs⟩, hdec⟩ := h
  -- the swap does not touch the Extract outputs under the salt
  have hR : ∀ q, Function.update s.R (s.k, zm) u (π.salt, .inl q) = s.R (π.salt, .inl q) := by
    intro q
    exact Function.update_of_ne (fun he => hsalt (congrArg Prod.fst he).symm) _ _
  have hhsE : ohs P π A (msφ zm (s, u)).1 ((msφ zm (s, u)).1.ctD P) = ohs P π A s (s.ctD P) := by
    unfold ohs; exact hsOf_congr π.salt s.R _ hR _ _
  have hrow : ∀ h', h' ≠ s.k → orow π.td (Function.update s.R (s.k, zm) u) h' = orow π.td s.R h' := by
    intro h' hne
    funext t
    unfold orow opensAt
    split
    · rfl
    · exact Function.update_of_ne (fun he => hne (congrArg Prod.fst he)) _ _
  show msRunV P π qH A (msφ zm (s, u)).1 u = msRunV P π qH A s u
  unfold msRunV
  rw [hhsE]
  show oRun P π qH A (msφ zm (s, u)).1 (s.ctD P) u
      (orow π.td (Function.update s.R (s.k, zm) u) (ohs P π A s (s.ctD P)))
      (Function.update s.R (s.k, zm) u) = _
  rw [hrow _ (Ne.symm hhs)]
  unfold oRun
  apply run_congr
  · intro h' x hx
    have hxm := hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
    rcases x with m | ⟨h'', q⟩
    · rfl
    · have hne : (h'', q) ≠ (s.k, zm) := by
        rintro ⟨rfl, rfl⟩
        apply hq
        rw [List.mem_toFinset, List.mem_filterMap]
        exact ⟨_, hxm, by simp [zmKey]⟩
      show Sum.inl (Sum.inr (s.R (h'', q))) =
        Sum.inl (Sum.inr (Function.update s.R (s.k, zm) u (h'', q)))
      rw [Function.update_of_ne hne]
  · intro c _ hc
    show odec P π s.G s.R (s.sk P) (ochal P A s (s.ctD P)) c =
      odec P π s.G (Function.update s.R (s.k, zm) u) (s.sk P) (ochal P A s (s.ctD P)) c
    unfold odec
    split
    · rfl
    · rw [hsOf_congr π.salt s.R _ hR]
      have hd : ohsDec P π s c ≠ s.k := by
        intro he
        apply hdec
        show s.k ∈ (match (msRunV P π qH A s u).dec with
          | some c => ({ohsDec P π s c} : Finset Key)
          | none => ∅)
        rw [show (msRunV P π qH A s u).dec = some c from hc]
        simp [he]
      exact congrArg Sum.inr (hrow _ hd).symm

section Probabilities
variable [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx] [Fintype T]
  [Fintype Key] [Fintype Ω]
  [Nonempty Rk] [Nonempty M] [Nonempty Re] [Nonempty K0] [Nonempty Ω]

omit [Nonempty Rk] [Nonempty M] [Nonempty Re] [Nonempty K0] [Nonempty Ω] in
theorem msBad_le (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    Pr (fun p : KOSample Rk M Re K0 Zx T Key Ω × Key => p.1.k ∈ msL P π zm qH A p.1 p.2) ≤
      (qH + 3) / Fintype.card Key := by
  have h := Pr_lens_le (fun p : KOSample Rk M Re K0 Zx T Key Ω × Key => p.1.k)
    (fun p v => ({ p.1 with k := v }, p.2)) (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ => rfl)
    default (fun p => msL P π zm qH A p.1 p.2) (qH + 3) (fun p => msL_card P π zm qH A p.1 p.2)
    (fun p => p.1.k ∈ msL P π zm qH A p.1 p.2) (fun p hp => hp)
  push_cast at h
  exact h

omit [Nonempty Rk] [Nonempty M] [Nonempty Re] [Nonempty K0] [Nonempty Ω] in
/-- **The master secret is pseudorandom** given every Derive-Secret of `HS*` but `dHS*`: for every
adversary, `Adv^{MS}(A) ≤ Adv^{open}_{qH+1}(msRed A) + (qH + 3)/|Key|`. -/
theorem ms_le (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    advMS P π zm qH A ≤ advOpen P π (qH + 1) (msRed zm A) + (qH + 3) / Fintype.card Key := by
  let S := KOSample Rk M Re K0 Zx T Key Ω
  let E1 : S × Key → Prop := fun p => p.1.b = true ∧
    (msRunV P π qH A p.1 (p.1.R (p.1.k, zm))).val = true
  let E2 : S × Key → Prop := fun p => p.1.b = true ∧ (msRunV P π qH A p.1 p.2).val = true
  let E3 : S → Prop := fun s => s.b = true ∧ (msRunV P π qH A s s.k).val = true
  -- the halves with `b = false` agree
  have hf : Pr (fun s => msWin P π zm qH A s ∧ ¬s.b = true) =
      Pr (fun s => oWin P π (qH + 1) (msRed zm A) s ∧ ¬s.b = true) :=
    Pr_congr fun s => by
      constructor
      · rintro ⟨h1, h2⟩
        exact ⟨(msWin_false P π zm qH A s (by simpa using h2)).1 h1, h2⟩
      · rintro ⟨h1, h2⟩
        exact ⟨(msWin_false P π zm qH A s (by simpa using h2)).2 h1, h2⟩
  -- the halves with `b = true`
  have ht1 : Pr (fun s => msWin P π zm qH A s ∧ s.b = true) = Pr E3 :=
    Pr_congr fun s => by
      constructor
      · rintro ⟨h1, h2⟩
        refine ⟨h2, ?_⟩
        unfold msWin at h1
        rw [h2] at h1
        simpa [msRunV] using h1
      · rintro ⟨h2, h1⟩
        refine ⟨?_, h2⟩
        unfold msWin
        rw [h2]
        simpa [msRunV] using h1
  have ht2 : Pr (fun s => oWin P π (qH + 1) (msRed zm A) s ∧ s.b = true) =
      Pr (fun p : S × Key => E1 p) := by
    rw [show Pr (fun p : S × Key => E1 p) = Pr (fun s : S => E1 (s, default)) from
      Pr_fst (T := Key) (fun s : S => E1 (s, default))]
    · apply Pr_congr
      intro s
      constructor
      · rintro ⟨h1, h2⟩
        refine ⟨h2, ?_⟩
        unfold oWin at h1
        rw [h2] at h1
        simp only [↓reduceIte] at h1
        rw [msRed_run] at h1
        exact h1
      · rintro ⟨h2, h1⟩
        refine ⟨?_, h2⟩
        unfold oWin
        rw [h2]
        simp only [↓reduceIte]
        rw [msRed_run]
        exact h1
  have he23 : Pr E2 = Pr E3 := by
    let ψ : S × Key ≃ S × Key :=
      { toFun := fun p => ({ p.1 with k := p.2 }, p.1.k)
        invFun := fun p => ({ p.1 with k := p.2 }, p.1.k)
        left_inv := fun _ => rfl
        right_inv := fun _ => rfl }
    rw [← Pr_equiv ψ E2, ← Pr_fst (T := Key) E3]
    rfl
  have he12 : |Pr E1 - Pr E2| ≤ (qH + 3) / Fintype.card Key := by
    rw [← Pr_equiv (msφ_involutive zm).toPerm E1]
    refine le_trans (abs_Pr_sub_le ?_) (msBad_le P π zm qH A)
    intro p hp
    simp only [Function.Involutive.coe_toPerm]
    show (msφ zm p).1.b = true ∧ (msRunV P π qH A (msφ zm p).1 ((msφ zm p).1.R
        ((msφ zm p).1.k, zm))).val = true ↔ E2 p
    have hk : (msφ zm p).1.R ((msφ zm p).1.k, zm) = p.2 := Function.update_self _ _ _
    rw [hk, msRunV_φ P π zm qH A p hp]
    exact Iff.rfl
  have hs1 := Pr_split (msWin P π zm qH A) (fun s => s.b = true)
  have hs2 := Pr_split (oWin P π (qH + 1) (msRed zm A)) (fun s => s.b = true)
  have hd : |Pr (msWin P π zm qH A) - Pr (oWin P π (qH + 1) (msRed zm A))| ≤
      (qH + 3) / Fintype.card Key := by
    rw [← hs1, ← hs2, hf, ht1, ht2, ← he23]
    have : Pr (fun s => msWin P π zm qH A s ∧ ¬s.b = true) +
        Pr E2 - (Pr (fun p : S × Key => E1 p) +
          Pr (fun s => oWin P π (qH + 1) (msRed zm A) s ∧ ¬s.b = true)) = Pr E2 - Pr E1 := by
      rw [hf]; ring
    rw [show Pr E2 + Pr (fun s => oWin P π (qH + 1) (msRed zm A) s ∧ ¬s.b = true) -
        (Pr (fun p : S × Key => E1 p) +
          Pr (fun s => oWin P π (qH + 1) (msRed zm A) s ∧ ¬s.b = true)) = Pr E2 - Pr E1 by ring]
    rw [abs_sub_comm]
    exact he12
  unfold advMS advOpen
  have := abs_sub_le (Pr (msWin P π zm qH A)) (Pr (oWin P π (qH + 1) (msRed zm A))) (1 / 2)
  linarith

/-- **The master-secret stage in IND-CPA of K-PKE**, with `tls_open_le` at `qH + 1` queries. -/
theorem ms_le_cpa (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    advMS P π zm qH A ≤ 4 * (qH + 3) * advCpa P (kredO π (qH + 1) (msRed zm A)) +
      2 * (qH + 1) * (qH + 3) * (1 / Fintype.card M + 1 / Fintype.card K0 + 1 / Fintype.card Key) +
      (qH + 3) / Fintype.card Key := by
  have h1 := ms_le P π zm qH A
  have h2 := tls_open_le P π (qH + 1) (msRed zm A)
  push_cast at h2
  have e1 : (4 : ℝ) * ((qH : ℝ) + 1 + 2) = 4 * (qH + 3) := by ring
  have e2 : (2 : ℝ) * ((qH : ℝ) + 1) * ((qH : ℝ) + 1 + 2) = 2 * (qH + 1) * (qH + 3) := by ring
  rw [e1, e2] at h2
  linarith

end Probabilities

/-! ## At the real K-PKE -/

namespace MlKem

open PqTlsn.Spec.MlKem

/-- **The master secret of the ML-KEM handshake, at the real K-PKE** of FIPS 203, with the handshake
secrets opened. -/
theorem ms_real_bound (p : Params) {Aux Zx T Key Ω : Type} [DecidableEq Aux] [Fintype Zx]
    [DecidableEq Zx] [Fintype T] [DecidableEq T] [Fintype Key] [DecidableEq Key] [Inhabited Key]
    [Fintype Ω] [Nonempty Ω] (π : OParams Aux Zx T Key) (zm : (B32 × Zx) ⊕ T) (qH : ℕ)
    (A : KOAdv Bytes Bytes Aux B32 B32 Zx T B32 Key Ω) :
    advMS (realPke p) π zm qH A ≤
      4 * (qH + 3) * advCpa (realPke p) (kredO π (qH + 1) (msRed zm A)) +
      2 * (qH + 1) * (qH + 3) * (1 / 2 ^ 256 + 1 / 2 ^ 256 + 1 / Fintype.card Key) +
      (qH + 3) / Fintype.card Key := by
  have h := ms_le_cpa (realPke p) π zm qH A
  rw [card_B32] at h
  exact_mod_cast h

/-- The SHA-256 suites: `4 (qH+3) Adv^{IND-CPA} + (6 (qH+1)(qH+3) + qH + 3) / 2^256`. -/
theorem ms_real_bound_sha256 (p : Params) {Aux Zx T Ω : Type} [DecidableEq Aux] [Fintype Zx]
    [DecidableEq Zx] [Fintype T] [DecidableEq T] [Fintype Ω] [Nonempty Ω]
    (π : OParams Aux Zx T B32) (zm : (B32 × Zx) ⊕ T) (qH : ℕ)
    (A : KOAdv Bytes Bytes Aux B32 B32 Zx T B32 B32 Ω) :
    advMS (realPke p) π zm qH A ≤
      4 * (qH + 3) * advCpa (realPke p) (kredO π (qH + 1) (msRed zm A)) +
      (6 * (qH + 1) * (qH + 3) + qH + 3) / 2 ^ 256 := by
  have h := ms_real_bound p π zm qH A
  rw [card_B32] at h
  have e : (2 : ℝ) * (qH + 1) * (qH + 3) * (1 / 2 ^ 256 + 1 / 2 ^ 256 + 1 / ((2 ^ 256 : ℕ) : ℝ)) +
      (qH + 3) / ((2 ^ 256 : ℕ) : ℝ) = (6 * (qH + 1) * (qH + 3) + qH + 3) / 2 ^ 256 := by
    push_cast; ring
  linarith

end MlKem

end PqTlsnGames
