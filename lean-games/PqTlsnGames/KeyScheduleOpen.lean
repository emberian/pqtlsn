import PqTlsnGames.Hybrid

/-!
# IND-1CCA under the TLS 1.3 key derivation with the handshake secrets opened

pqtlsn opens the handshake traffic secrets (`CHTS`, `SHTS`) of every session to every party: they are
Derive-Secrets of the handshake secret `HS`. What has to stay secret is the Derive-Secret under the
label `"derived"`, `dHS = Derive-Secret(HS, "derived", "")`, from which the master secret and the
application traffic secrets are computed (`MS = HKDF-Extract(dHS, 0)`). This file proves the
IND-1CCA bound of `KeySchedule.lean` for that situation.

**The game (`oWin`).** As in `KeySchedule.lean`: `(K, r) = G(m ‖ H(ek))`, `c* = Enc(ek, m*; r)`,
`HS* = HMAC(salt, (K, ss*))` with `ss* = xs aux*` for an `aux*` the adversary picks after seeing
`(ek, c*)`. `T` is the set of Derive-Secret infos (`HkdfLabel(label, TH) ‖ 0x01`) and `td` the info of
`"derived"` (`HkdfLabel("derived", Hash(""))`, no transcript in it). The adversary gets

* the target `R(HS*, td)`, or a uniform key;
* **every other Derive-Secret of `HS*`**, `R(HS*, t)` for all `t ≠ td` (`orow`), so `CHTS` and `SHTS`
  at every transcript, opened;
* `qH` queries to `G` and HMAC;
* one decapsulation query `(c, aux) ≠ (c*, aux*)`, answered with the **openings of that session**:
  every Derive-Secret of `HS(c, aux) = HMAC(salt, (G(Dec(sk, c)).1, xs aux))` but its `"derived"`
  one (no re-encryption check). This is what the notary's one-shot key share gives a party that
  substitutes a ciphertext: its handshake secrets are opened, its application secrets stay inside
  the computation.

A decapsulation query that lands on the challenge's handshake secret (a mauled ciphertext that
decrypts to `m*` under the same `aux*`) is answered with openings the adversary already holds, so
there is no transcript-collision term: the transcript hash does not appear at all.

**The theorem (`tls_open_le`).** For every adversary,

  `Adv ≤ 4 (qH + 2) Adv^{IND-CPA}(kredO A) + 2 qH (qH + 2) (1/|M| + 1/|K0| + 1/|Key|)`.

The hops:
1. `oRun_σD`: ML-KEM's coins `G(m*).2` swapped with independent coins (bad: a query `G(m*)`).
2. `oiRun_E`: the row `R(HS*, ·)` swapped with an independent row `F`, and when `b = false` the key
   with `F(td)` (as `Hybrid.skE`). The game then agrees with `og2`, where the target is uniform and
   the openings come from `F`, unless the adversary queries HMAC under `HS*`. A decapsulation on the
   challenge row is answered from `F` in both, and its `"derived"` entry is never handed out.
3. `osim_eq`: the reduction guesses one of `qH + 2` cases: the decapsulation query is refused or
   absent, falls on the challenge row (answered with its own `F`), or falls on another handshake secret
   `h`, which the reduction learns from the first HMAC query under `h` (its index is the guess) and
   whose row it answers from an independent row `F̄` from then on.
4. `g2_cpao`: the reduction answers with the message the adversary used (`other_hit_gen`, the
   resampling argument of `KeySchedule.other_hit_le` for any run that does not read the other
   message's coordinates).
-/

namespace PqTlsnGames

/-- The answers to the adversary: an oracle answer, or the openings of a session (a row). -/
abbrev OAns (K0 Re T Key : Type) := KAns K0 Re Key ⊕ (T → Key)

instance (priority := high) {K0 Re T Key : Type} [Inhabited Key] : Inhabited (OAns K0 Re T Key) :=
  ⟨.inl default⟩

/-- The sample's extra coins: the row `F` that replaces the challenge row, the row `F̄` the reduction
uses for the decapsulated session, and the adversary's coins. -/
abbrev OCoins (T Key Ω : Type) := (T → Key) × (T → Key) × Ω

/-- The parameters: the Extract salt, the X25519 secret as a function of `aux`, and the info of the
target Derive-Secret (`"derived"`). -/
structure OParams (Aux Zx T Key : Type) where
  salt : Key
  xs : Aux → Zx
  td : T

/-- An adversary: its `aux*` from the public key, the challenge ciphertext and its coins; then an
oracle program given the target (real or uniform) and the openings of the challenge session. -/
structure KOAdv (PK C Aux M K0 Zx T Re Key Ω : Type) where
  aux : PK → C → Ω → Aux
  prog : PK → C → Key → (T → Key) → Ω →
    Prog (KX M K0 Zx T Key) (C × Aux) (OAns K0 Re T Key) Bool

/-- Where the decapsulation query falls: refused or absent, on the challenge's handshake secret, or
on another handshake secret. -/
inductive DecCase (κ : Type) where
  | idle : DecCase κ
  | row : DecCase κ
  | off : κ → DecCase κ

/-- The sample: `KeySchedule`'s, with the two rows in the coins. -/
abbrev KOSample (Rk M Re K0 Zx T Key Ω : Type) := KSample Rk M Re K0 Zx T Key (OCoins T Key Ω)

variable {Rk Re PK SK M C T K0 Zx Aux Key Ω : Type}
  [DecidableEq M] [DecidableEq C] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx]
  [DecidableEq Aux] [DecidableEq Key] [Inhabited Key]

/-! ## Rows -/

section Rows
variable {K0 Zx T Key : Type} [DecidableEq T] [DecidableEq Key]

omit [DecidableEq Key] in
/-- The openings of handshake secret `h`: every Derive-Secret but the target. -/
def orow [Inhabited Key] (td : T) (R : RDom K0 Zx T Key → Key) (h : Key) : T → Key :=
  opensAt (fun t => R (h, .inr t)) td

omit [DecidableEq T] in
theorem rowSwap_on (R : RDom K0 Zx T Key → Key) (F : T → Key) (h : Key) (t : T) :
    rowSwap R F h (h, .inr t) = F t := by
  simp [rowSwap]

omit [DecidableEq T] in
theorem rowSwap_off (R : RDom K0 Zx T Key → Key) (F : T → Key) (h h' : Key) (hne : h' ≠ h)
    (x : (K0 × Zx) ⊕ T) : rowSwap R F h (h', x) = R (h', x) := by
  simp [rowSwap, hne]

omit [DecidableEq T] in
theorem rowSwap_ne (R : RDom K0 Zx T Key → Key) (F : T → Key) (h : Key) (q : RDom K0 Zx T Key)
    (hq : ∀ t, q ≠ (h, .inr t)) : rowSwap R F h q = R q := by
  obtain ⟨h', x⟩ := q
  by_cases hh : h' = h
  · subst hh
    rcases x with z | t
    · exact rowSwap_inl R F h' h' z
    · exact absurd rfl (hq t)
  · exact rowSwap_off R F h h' hh x

end Rows

/-- The key of an Expand query. -/
def expKeyO : KX M K0 Zx T Key → Option Key
  | .inr (h, .inr _) => some h
  | _ => none

variable (P : Pke Rk Re PK SK M C) (π : OParams Aux Zx T Key) (qH : ℕ)

/-- The decapsulation oracle: the openings of the session's handshake secret; the challenge is
refused. -/
def odec (G : M → K0 × Re) (R : RDom K0 Zx T Key → Key) (sk : SK) (cs c : C × Aux) :
    OAns K0 Re T Key :=
  if c = cs then default
  else .inr (orow π.td R (hsOf π.salt R (G (P.dec sk c.1)).1 (π.xs c.2)))

/-- The challenge `(c*, aux*)`. -/
def ochal (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) (c : C) :
    C × Aux :=
  (c, A.aux (s.pk P) c s.ω.2.2)

/-- The challenge handshake secret `HS*`. -/
def ohs (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) (c : C) : Key :=
  hsOf π.salt s.R (s.G s.m).1 (π.xs (ochal P A s c).2)

/-- A run: challenge ciphertext `c`, key `kch`, openings `op`; HMAC is `s.R`, the decapsulation
oracle derives with `Rd`. -/
def oRun (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) (c : C)
    (kch : Key) (op : T → Key) (Rd : RDom K0 Zx T Key → Key) : Out (KX M K0 Zx T Key) (C × Aux) Bool :=
  run qH (fun _ x => .inl (orc s.G s.R x)) (odec P π s.G Rd (s.sk P) (ochal P A s c))
    (A.prog (s.pk P) c kch op s.ω.2.2) [] none

/-- **The game**: ML-KEM's coins; the real `"derived"` secret of `HS*` when `b = false`, a uniform
key when `b = true`; every other Derive-Secret of `HS*` in both cases. -/
def oWin (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) : Prop :=
  (oRun P π qH A s (s.ctD P) (if s.b then s.k else s.R (ohs P π A s (s.ctD P), .inr π.td))
    (orow π.td s.R (ohs P π A s (s.ctD P))) s.R).val = s.b

noncomputable def advOpen [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx]
    [Fintype T] [Fintype Key] [Fintype Ω] (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) : ℝ :=
  |Pr (oWin P π qH A) - 1 / 2|

/-- The game with independent coins. -/
def oiRun (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) :
    Out (KX M K0 Zx T Key) (C × Aux) Bool :=
  oRun P π qH A s (s.ctI P) (if s.b then s.k else s.R (ohs P π A s (s.ctI P), .inr π.td))
    (orow π.td s.R (ohs P π A s (s.ctI P))) s.R

/-- `G2`: independent coins, uniform key, openings from `F`, and the challenge row of the
decapsulation oracle is `F`. -/
def og2 (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) :
    Out (KX M K0 Zx T Key) (C × Aux) Bool :=
  oRun P π qH A s (s.ctI P) s.k (opensAt s.ω.1 π.td) (rowSwap s.R s.ω.1 (ohs P π A s (s.ctI P)))

/-- The bad event of `G2`: the adversary queried `G(m*)` or HMAC under `HS*` at an Expand point. -/
def oQ1 (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) : Prop :=
  hit (og2 P π qH A s).hist (ohs P π A s (s.ctI P)) s.m

/-- The adversary queries `G(m*)` in the independent-coins game. -/
def oQD (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) : Prop :=
  Sum.inl s.m ∈ (oiRun P π qH A s).hist

/-! ### Hop 1a: ML-KEM's coins -/

omit [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] in
theorem oRun_σD (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω)
    (h : ¬oQD P π qH A (σD s)) :
    oRun P π qH A s (s.ctD P) (if s.b then s.k else s.R (ohs P π A s (s.ctD P), .inr π.td))
      (orow π.td s.R (ohs P π A s (s.ctD P))) s.R = oiRun P π qH A (σD s) := by
  have hp : ohs P π A (σD s) (s.ctD P) = ohs P π A s (s.ctD P) := by
    unfold ohs hsOf; rw [σD_G_fst]; rfl
  have hiR : oiRun P π qH A (σD s) = oRun P π qH A (σD s) (s.ctD P)
      (if s.b then s.k else s.R (ohs P π A s (s.ctD P), .inr π.td))
      (orow π.td s.R (ohs P π A s (s.ctD P))) s.R := by
    unfold oiRun; rw [← hp]; rfl
  rw [hiR]
  unfold oQD at h
  rw [hiR] at h
  show run qH (fun _ x => .inl (orc s.G s.R x)) (odec P π s.G s.R (s.sk P) (ochal P A s (s.ctD P)))
      (A.prog (s.pk P) (s.ctD P) _ _ s.ω.2.2) [] none =
    run qH (fun _ x => .inl (orc (σD s).G s.R x))
      (odec P π (σD s).G s.R (s.sk P) (ochal P A s (s.ctD P)))
      (A.prog (s.pk P) (s.ctD P) _ _ s.ω.2.2) [] none
  apply run_congr
  · intro h' x hx
    have hxm := hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
    rcases x with m' | y
    · have hne : m' ≠ s.m := by rintro rfl; exact h hxm
      simp [orc, σD, Function.update_of_ne hne]
    · rfl
  · intro c _ _
    unfold odec
    simp only [σD_G_fst]

/-! ### Hop 1b: the challenge row -/

/-- When `b = false`, swap `F(td)` with the uniform key. -/
def oτ (s : KOSample Rk M Re K0 Zx T Key Ω) : KOSample Rk M Re K0 Zx T Key Ω :=
  { s with
    ω := (if s.b then s.ω.1 else Function.update s.ω.1 π.td s.k, s.ω.2)
    k := if s.b then s.k else s.ω.1 π.td }

/-- Swap the challenge row `R(HS*, ·)` with `F`. -/
def oσ (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) :
    KOSample Rk M Re K0 Zx T Key Ω :=
  { s with
    R := rowSwap s.R s.ω.1 (ohs P π A s (s.ctI P))
    ω := (fun t => s.R (ohs P π A s (s.ctI P), .inr t), s.ω.2) }

omit [DecidableEq M] [DecidableEq C] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx]
  [DecidableEq Aux] [Inhabited Key] in
theorem ohs_σ (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) :
    ohs P π A (oσ P π A s) ((oσ P π A s).ctI P) = ohs P π A s (s.ctI P) :=
  rowSwap_inl s.R s.ω.1 _ _ _

omit [DecidableEq M] [DecidableEq C] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Aux]
  [DecidableEq Key] [Inhabited Key] in
theorem oτ_involutive : Function.Involutive (oτ (Rk := Rk) (M := M) (Re := Re) (K0 := K0)
    (Zx := Zx) (Key := Key) (Ω := Ω) π) := by
  intro s
  obtain ⟨rk, m, re, G, R, k, b, F, Fb, ω⟩ := s
  cases b
  · simp only [oτ, Bool.false_eq_true, ↓reduceIte, Function.update_self, Function.update_idem,
      Function.update_eq_self]
  · rfl

omit [DecidableEq M] [DecidableEq C] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx]
  [DecidableEq Aux] [Inhabited Key] in
theorem oσ_involutive (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    Function.Involutive (oσ P π A) := by
  intro s
  have hh := ohs_σ P π A s
  have e1 : oσ P π A (oσ P π A s) =
      { oσ P π A s with
        R := rowSwap (oσ P π A s).R (oσ P π A s).ω.1 (ohs P π A s (s.ctI P))
        ω := (fun t => (oσ P π A s).R (ohs P π A s (s.ctI P), .inr t), (oσ P π A s).ω.2) } := by
    rw [← hh]; rfl
  rw [e1]
  generalize hH : ohs P π A s (s.ctI P) = H
  have e2 : oσ P π A s = { s with R := rowSwap s.R s.ω.1 H, ω := (fun t => s.R (H, .inr t), s.ω.2) } := by
    rw [← hH]; rfl
  rw [e2]
  obtain ⟨rk, m, re, G, R, k, b, F, Fb, ω⟩ := s
  simp only [KSample.mk.injEq, true_and, and_true, Prod.mk.injEq]
  constructor
  · funext q
    obtain ⟨h', x⟩ := q
    by_cases hq : h' = H
    · subst hq
      rcases x with z | t
      · simp [rowSwap]
      · simp [rowSwap]
    · simp [rowSwap, hq]
  · funext t
    simp [rowSwap]

/-- The bijection of hop 1b. -/
def oE (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    KOSample Rk M Re K0 Zx T Key Ω ≃ KOSample Rk M Re K0 Zx T Key Ω :=
  (oτ_involutive π).toPerm.trans (oσ_involutive P π A).toPerm

omit [DecidableEq M] [DecidableEq C] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Aux] in
/-- Rows that agree off the target have the same openings, whatever row is swapped in. -/
theorem orow_rowSwap (R : RDom K0 Zx T Key → Key) (F1 F2 : T → Key) (H h : Key)
    (hF : ∀ t, t ≠ π.td → F1 t = F2 t) :
    orow π.td (rowSwap R F1 H) h = orow π.td (rowSwap R F2 H) h := by
  funext t
  unfold orow opensAt
  by_cases ht : t = π.td
  · simp [ht]
  · simp only [ht, ↓reduceIte]
    by_cases hh : h = H
    · subst hh; rw [rowSwap_on, rowSwap_on]; exact hF t ht
    · rw [rowSwap_off _ _ _ _ hh, rowSwap_off _ _ _ _ hh]

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
/-- **The coupling of hop 1b**: unless the adversary queries `G(m*)` or HMAC under `HS*`, the
independent-coins game on `oE s` runs exactly as `G2` on `s`. -/
theorem oiRun_E (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω)
    (h : ¬oQ1 P π qH A s) :
    oiRun P π qH A (oE P π A s) = og2 P π qH A s := by
  have he : oE P π A s = oσ P π A (oτ π s) := rfl
  have hH : ohs P π A (oE P π A s) ((oE P π A s).ctI P) = ohs P π A s (s.ctI P) := by
    rw [he, ohs_σ]; rfl
  generalize hHd : ohs P π A s (s.ctI P) = H at hH
  let Fτ : T → Key := if s.b then s.ω.1 else Function.update s.ω.1 π.td s.k
  have hR : (oE P π A s).R = rowSwap s.R Fτ H := by
    rw [he, ← hHd]; rfl
  have hFτ : ∀ t, t ≠ π.td → Fτ t = s.ω.1 t := by
    intro t ht
    show (if s.b then s.ω.1 else Function.update s.ω.1 π.td s.k) t = s.ω.1 t
    cases s.b
    · simp [Function.update_of_ne ht]
    · rfl
  have hkey : (if (oE P π A s).b then (oE P π A s).k
      else (oE P π A s).R (H, .inr π.td)) = s.k := by
    rw [hR, rowSwap_on]
    show (if s.b then (if s.b then s.k else s.ω.1 π.td) else Fτ π.td) = s.k
    show (if s.b then (if s.b then s.k else s.ω.1 π.td)
      else (if s.b then s.ω.1 else Function.update s.ω.1 π.td s.k) π.td) = s.k
    cases s.b <;> simp
  have hop : orow π.td (oE P π A s).R H = opensAt s.ω.1 π.td := by
    rw [hR]
    funext t
    unfold orow opensAt
    by_cases ht : t = π.td
    · simp [ht]
    · simp only [ht, ↓reduceIte, rowSwap_on]; exact hFτ t ht
  unfold oiRun og2
  rw [hH, hkey, hop, hHd]
  show run qH (fun _ x => .inl (orc s.G (oE P π A s).R x))
      (odec P π s.G (oE P π A s).R (s.sk P) (ochal P A s (s.ctI P)))
      (A.prog (s.pk P) (s.ctI P) s.k (opensAt s.ω.1 π.td) s.ω.2.2) [] none =
    run qH (fun _ x => .inl (orc s.G s.R x))
      (odec P π s.G (rowSwap s.R s.ω.1 H) (s.sk P) (ochal P A s (s.ctI P)))
      (A.prog (s.pk P) (s.ctI P) s.k (opensAt s.ω.1 π.td) s.ω.2.2) [] none
  rw [hR]
  apply run_congr
  · intro h' x hx
    have hxm := hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
    rcases x with m' | y
    · rfl
    · have hy : ∀ t, y ≠ (H, .inr t) := by
        rintro t rfl
        exact h (Or.inr ⟨t, by unfold og2; rw [hHd]; exact hxm⟩)
      simp only [orc, Sum.elim_inr, rowSwap_ne _ _ _ _ hy]
  · intro c _ _
    unfold odec
    split
    · rfl
    · rw [hsOf_congr π.salt (rowSwap s.R s.ω.1 H) (rowSwap s.R Fτ H)
          (fun q => by rw [rowSwap_inl, rowSwap_inl])]
      rw [orow_rowSwap π s.R Fτ s.ω.1 H _ hFτ]

section Probabilities
variable [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx] [Fintype T]
  [Fintype Key] [Fintype Ω]
  [Nonempty Rk] [Nonempty M] [Nonempty Re] [Nonempty K0] [Nonempty Ω]

theorem og2_half (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    Pr (fun s => (og2 P π qH A s).val = s.b) = 1 / 2 := by
  let σ : KOSample Rk M Re K0 Zx T Key Ω → KOSample Rk M Re K0 Zx T Key Ω :=
    fun s => { s with b := !s.b }
  have hσ : Function.Involutive σ := fun s => by simp [σ]
  have h := Pr_half_of_involution σ hσ (fun _ => True) (fun s => (og2 P π qH A s).val = s.b)
    (fun _ => Iff.rfl) (fun s => by
      change (og2 P π qH A s).val = !s.b ↔ ¬(og2 P π qH A s).val = s.b
      cases (og2 P π qH A s).val <;> cases s.b <;> simp)
  simp only [true_and] at h
  rw [h, Pr_true]

/-- Hops 1a and 1b: the advantage is at most twice the bad event of `G2`. -/
theorem open_le_Q1 (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    advOpen P π qH A ≤ 2 * Pr (oQ1 P π qH A) := by
  let iWin : KOSample Rk M Re K0 Zx T Key Ω → Prop := fun s => (oiRun P π qH A s).val = s.b
  have h1 : |Pr (oWin P π qH A) - Pr iWin| ≤ Pr (oQD P π qH A) := by
    rw [← Pr_equiv σD_involutive.toPerm iWin, ← Pr_equiv σD_involutive.toPerm (oQD P π qH A)]
    apply abs_Pr_sub_le
    intro s hs
    simp only [Function.Involutive.coe_toPerm] at hs ⊢
    show (oRun P π qH A s (s.ctD P) _ _ _).val = s.b ↔ (oiRun P π qH A (σD s)).val = (σD s).b
    rw [oRun_σD P π qH A s hs]
    rfl
  have h2 : Pr (oQD P π qH A) ≤ Pr (oQ1 P π qH A) := by
    rw [← Pr_equiv (oE P π A) (oQD P π qH A)]
    refine Pr_mono fun s hs => ?_
    by_contra hn
    unfold oQD at hs
    rw [oiRun_E P π qH A s hn] at hs
    exact hn (Or.inl hs)
  have h3 : |Pr iWin - 1 / 2| ≤ Pr (oQ1 P π qH A) := by
    rw [← og2_half P π qH A, ← Pr_equiv (oE P π A) iWin]
    apply abs_Pr_sub_le
    intro s hs
    show (oiRun P π qH A (oE P π A s)).val = (oE P π A s).b ↔ (og2 P π qH A s).val = s.b
    rw [oiRun_E P π qH A s hs]
    rfl
  unfold advOpen
  have h4 : |Pr (oWin P π qH A) - 1 / 2| ≤
      |Pr (oWin P π qH A) - Pr iWin| + |Pr iWin - 1 / 2| := abs_sub_le _ _ _
  linarith

end Probabilities

/-! ### Hop 2: the reduction's simulation, with a guessed case -/

/-- The reduction's HMAC: once the `i`-th query is an Expand query under some key `h`, that query and
every later Expand query under `h` are answered from the row `F̄`; every other query by `ha`. -/
def progRow (ha : KX M K0 Zx T Key → KAns K0 Re Key) (Fb : T → Key) (i : ℕ)
    (h : List (KX M K0 Zx T Key)) (x : KX M K0 Zx T Key) : KAns K0 Re Key :=
  match x with
  | .inr (h', .inr t) => if (h ++ [x])[i]?.bind expKeyO = some h' then .inr (Fb t) else ha x
  | _ => ha x

/-- The run inside the reduction: no secret key. The decapsulation query is answered with the
openings of `F` when `i = qH + 1` (the guess "on the challenge row"), and of `F̄` otherwise. -/
def simO (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (pk : PK) (c : C) (k : Key) (ω : OCoins T Key Ω)
    (G : M → K0 × Re) (R : RDom K0 Zx T Key → Key) (i : ℕ) :
    Out (KX M K0 Zx T Key) (C × Aux) Bool :=
  run qH (fun h x => .inl (progRow (orc G R) ω.2.1 i h x))
    (fun c' => if c' = (c, A.aux pk c ω.2.2) then default
      else .inr (opensAt (if i = qH + 1 then ω.1 else ω.2.1) π.td))
    (A.prog pk c k (opensAt ω.1 π.td) ω.2.2) [] none

/-- The handshake secret of a decapsulation query. -/
def ohsDec (s : KOSample Rk M Re K0 Zx T Key Ω) (c : C × Aux) : Key :=
  hsOf π.salt s.R (s.G (P.dec (s.sk P) c.1)).1 (π.xs c.2)

/-- Where the decapsulation query `d` falls. -/
def oCase (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω)
    (d : Option (C × Aux)) : DecCase Key :=
  match d with
  | none => .idle
  | some c =>
    if c = ochal P A s (s.ctI P) then .idle
    else if ohsDec P π s c = ohs P π A s (s.ctI P) then .row
    else .off (ohsDec P π s c)

/-- An Expand query under `h`. -/
def expUnder (h : Key) (x : KX M K0 Zx T Key) : Bool := decide (expKeyO x = some h)

/-- The guess `i` is right: `qH` for no (or the refused) query, `qH + 1` for the challenge row, and
the index of the first Expand query under the decapsulated handshake secret otherwise (the history's
length if there is none). -/
def oGood (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (i : Fin (qH + 1 + 1))
    (s : KOSample Rk M Re K0 Zx T Key Ω) : Prop :=
  match oCase P π A s (og2 P π qH A s).dec with
  | .idle => i.val = qH
  | .row => i.val = qH + 1
  | .off h => i.val = (og2 P π qH A s).hist.findIdx (expUnder h)

/-- From `G2` samples to the reduction's: the Expand row of the decapsulated handshake secret moves
to `F̄`, and `F̄` into that row. -/
def ophi (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) :
    KOSample Rk M Re K0 Zx T Key Ω :=
  match oCase P π A s (og2 P π qH A s).dec with
  | .off h => { s with R := rowSwap s.R s.ω.2.1 h, ω := (s.ω.1, fun t => s.R (h, .inr t), s.ω.2.2) }
  | _ => s

/-- The bad event in the reduction's run (the uniform `Key` coordinate is not read). -/
def oQ2 (A : KOAdv PK C Aux M K0 Zx T Re Key Ω)
    (x : (KOSample Rk M Re K0 Zx T Key Ω × Key) × Fin (qH + 1 + 1)) : Prop :=
  hit (simO π qH A (x.1.1.pk P) (x.1.1.ctI P) x.1.1.k x.1.1.ω x.1.1.G x.1.1.R x.2).hist
    (ohs P π A x.1.1 (x.1.1.ctI P)) x.1.1.m

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
theorem og2_hist_length (A : KOAdv PK C Aux M K0 Zx T Re Key Ω)
    (s : KOSample Rk M Re K0 Zx T Key Ω) : (og2 P π qH A s).hist.length ≤ qH :=
  run_hist_length qH _ _ _ [] none (Nat.zero_le _)

omit [DecidableEq M] [DecidableEq C] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx]
  [DecidableEq Aux] [Inhabited Key] in
theorem hsOf_rowSwap (salt : Key) (R : RDom K0 Zx T Key → Key) (F : T → Key) (h : Key) (κ : K0)
    (x : Zx) : hsOf salt (rowSwap R F h) κ x = hsOf salt R κ x :=
  rowSwap_inl R F h salt (κ, x)

omit [DecidableEq M] [DecidableEq C] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Aux] in
theorem orow_rowSwap_on (R : RDom K0 Zx T Key → Key) (F : T → Key) (h : Key) :
    orow π.td (rowSwap R F h) h = opensAt F π.td := by
  funext t; unfold orow opensAt; simp only [rowSwap_on]

omit [DecidableEq M] [DecidableEq C] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Aux] in
theorem orow_rowSwap_off (R : RDom K0 Zx T Key → Key) (F : T → Key) (h h' : Key) (hne : h' ≠ h) :
    orow π.td (rowSwap R F h) h' = orow π.td R h' := by
  funext t; unfold orow opensAt; simp only [rowSwap_off _ _ _ _ hne]

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
/-- **A correct guess reproduces `G2`.** -/
theorem osim_eq (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (i : Fin (qH + 1 + 1))
    (s : KOSample Rk M Re K0 Zx T Key Ω) (hg : oGood P π qH A i s) :
    simO π qH A (s.pk P) (s.ctI P) s.k (ophi P π qH A s).ω (ophi P π qH A s).G
      (ophi P π qH A s).R i = og2 P π qH A s := by
  have hlen := og2_hist_length P π qH A s
  generalize hH : ohs P π A s (s.ctI P) = H
  have hdef : og2 P π qH A s = run qH (fun _ x => .inl (orc s.G s.R x))
      (odec P π s.G (rowSwap s.R s.ω.1 H) (s.sk P) (ochal P A s (s.ctI P)))
      (A.prog (s.pk P) (s.ctI P) s.k (opensAt s.ω.1 π.td) s.ω.2.2) [] none := by
    rw [← hH]; rfl
  -- the decapsulation answer of `G2`, by case
  have hdecans : ∀ c, c ≠ ochal P A s (s.ctI P) →
      odec P π s.G (rowSwap s.R s.ω.1 H) (s.sk P) (ochal P A s (s.ctI P)) c =
        .inr (orow π.td (rowSwap s.R s.ω.1 H) (ohsDec P π s c)) := by
    intro c hc
    unfold odec
    simp only [hc, ↓reduceIte]
    rw [hsOf_rowSwap]
    rfl
  unfold oGood at hg
  unfold ophi
  rcases hcs : oCase P π A s (og2 P π qH A s).dec with _ | _ | h
  · -- refused or absent: nothing is programmed
    simp only [hcs] at hg
    rw [hdef]
    unfold simO
    apply run_congr
    · intro h' x hx
      rw [← hdef] at hx
      have hl : (h' ++ [x]).length ≤ qH := hx.length_le.trans hlen
      have hnone : (h' ++ [x])[(i : ℕ)]? = none := List.getElem?_eq_none (by omega)
      rcases x with m | ⟨h'', z | t⟩ <;> simp [progRow, hnone]
    · intro c _ hc
      rw [← hdef] at hc
      rw [hc] at hcs
      unfold oCase at hcs
      by_cases h1 : c = ochal P A s (s.ctI P)
      · subst h1
        simp [odec, ochal]
      · simp only [h1, ↓reduceIte] at hcs
        split at hcs <;> cases hcs
  · -- the challenge row: answered from `F`
    simp only [hcs] at hg
    rw [hdef]
    unfold simO
    apply run_congr
    · intro h' x hx
      rw [← hdef] at hx
      have hl : (h' ++ [x]).length ≤ qH := hx.length_le.trans hlen
      have hnone : (h' ++ [x])[(i : ℕ)]? = none := List.getElem?_eq_none (by omega)
      rcases x with m | ⟨h'', z | t⟩ <;> simp [progRow, hnone]
    · intro c _ hc
      rw [← hdef] at hc
      rw [hc] at hcs
      unfold oCase at hcs
      have h1 : c ≠ ochal P A s (s.ctI P) := by
        intro he; simp only [he, ↓reduceIte] at hcs; cases hcs
      simp only [h1, ↓reduceIte] at hcs
      have h2 : ohsDec P π s c = H := by
        rw [← hH]; split at hcs
        · assumption
        · cases hcs
      rw [hdecans c h1, h2, orow_rowSwap_on]
      have h1' : ¬c = (s.ctI P, A.aux (s.pk P) (s.ctI P) s.ω.2.2) := h1
      simp only [h1', ↓reduceIte, hg]
  · -- another handshake secret `h`: its row is `F̄`
    simp only [hcs] at hg ⊢
    rw [hdef]
    unfold simO
    apply run_congr
    · intro h' x hx
      rw [← hdef] at hx
      have hxm : x ∈ (og2 P π qH A s).hist :=
        hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
      rcases x with m | ⟨h'', z | t⟩
      · simp [progRow, orc]
      · simp [progRow, orc, rowSwap_inl]
      · show Sum.inl (orc s.G s.R (Sum.inr (h'', Sum.inr t))) =
          Sum.inl (progRow (orc s.G (rowSwap s.R s.ω.2.1 h)) (fun t => s.R (h, .inr t)) i h'
            (Sum.inr (h'', Sum.inr t)))
        simp only [progRow]
        by_cases hh : h'' = h
        · subst hh
          -- the first Expand query under `h` is at or before this one
          have hex : ∃ y ∈ (og2 P π qH A s).hist, expUnder h'' y = true :=
            ⟨_, hxm, by simp [expUnder, expKeyO]⟩
          have hlt := List.findIdx_lt_length_of_exists hex
          obtain ⟨u, hu⟩ := hx
          have hle : (og2 P π qH A s).hist.findIdx (expUnder h'') ≤ h'.length := by
            by_contra hc
            have hc' := Nat.lt_of_not_le hc
            have hlh : h'.length < (og2 P π qH A s).hist.length := by
              rw [← hu]; simp
            have := List.not_of_lt_findIdx hc'
            have hget : (og2 P π qH A s).hist[h'.length] = Sum.inr (h'', Sum.inr t) := by
              simp only [← hu]; simp
            rw [hget] at this
            simp [expUnder, expKeyO] at this
          have hfind := List.findIdx_getElem (w := hlt)
          have hl2 : (og2 P π qH A s).hist.findIdx (expUnder h'') <
              (h' ++ [Sum.inr (h'', Sum.inr t)]).length := by simp; omega
          have hsome : (h' ++ [Sum.inr (h'', Sum.inr t)])[(i : ℕ)]? =
              some ((h' ++ [Sum.inr (h'', Sum.inr t)])[(og2 P π qH A s).hist.findIdx
                (expUnder h'')]) := by
            rw [hg]; exact List.getElem?_eq_getElem hl2
          have hy3 := prefix_getElem?_some ⟨u, hu⟩ hsome
          rw [hg, List.getElem?_eq_getElem hlt, Option.some.injEq] at hy3
          rw [hy3] at hfind
          generalize (h' ++ [Sum.inr (h'', Sum.inr t)])[(og2 P π qH A s).hist.findIdx
            (expUnder h'')] = y at hfind hsome
          have hy : expKeyO y = some h'' := by simpa [expUnder] using hfind
          rw [hsome]
          simp [hy, orc]
        · have hnf : ¬((h' ++ [Sum.inr (h'', Sum.inr t)])[(i : ℕ)]?.bind expKeyO = some h'') := by
            intro hb
            obtain ⟨y, hy1, hy2⟩ := Option.bind_eq_some_iff.1 hb
            have hy3 := prefix_getElem?_some hx hy1
            rw [hg] at hy3
            have hlt : (og2 P π qH A s).hist.findIdx (expUnder h) <
                (og2 P π qH A s).hist.length := by
              by_contra hc
              rw [List.getElem?_eq_none (by omega)] at hy3
              cases hy3
            have hfind := List.findIdx_getElem (w := hlt)
            rw [List.getElem?_eq_getElem hlt] at hy3
            cases hy3
            simp only [expUnder, decide_eq_true_eq] at hfind
            rw [hfind] at hy2
            exact hh (Option.some.inj hy2).symm
          simp only [hnf, ↓reduceIte]
          simp [orc, rowSwap_off _ _ _ _ hh]
    · intro c _ hc
      rw [← hdef] at hc
      rw [hc] at hcs
      unfold oCase at hcs
      have h1 : c ≠ ochal P A s (s.ctI P) := by
        intro he; simp only [he, ↓reduceIte] at hcs; cases hcs
      simp only [h1, ↓reduceIte] at hcs
      have h2 : ohsDec P π s c ≠ H ∧ ohsDec P π s c = h := by
        rw [← hH]; split at hcs
        · cases hcs
        · next hne => exact ⟨hne, DecCase.off.inj hcs⟩
      rw [hdecans c h1, h2.2, orow_rowSwap_off _ _ _ _ _ (h2.2 ▸ h2.1)]
      have h1' : ¬c = (s.ctI P, A.aux (s.pk P) (s.ctI P) s.ω.2.2) := h1
      have hi : ¬(i : ℕ) = qH + 1 := by
        have := List.findIdx_le_length (p := expUnder h) (xs := (og2 P π qH A s).hist)
        omega
      simp only [h1', ↓reduceIte, hi]
      rfl

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
theorem ophi_fields (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) :
    (ophi P π qH A s).rk = s.rk ∧ (ophi P π qH A s).m = s.m ∧ (ophi P π qH A s).re = s.re ∧
      (ophi P π qH A s).G = s.G ∧ (ophi P π qH A s).k = s.k ∧ (ophi P π qH A s).b = s.b ∧
      (ophi P π qH A s).ω.1 = s.ω.1 ∧ (ophi P π qH A s).ω.2.2 = s.ω.2.2 := by
  unfold ophi
  split <;> simp

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
theorem ophi_R_inl (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω)
    (h' : Key) (z : K0 × Zx) : (ophi P π qH A s).R (h', .inl z) = s.R (h', .inl z) := by
  unfold ophi
  split
  · exact rowSwap_inl _ _ _ _ _
  · rfl

omit [DecidableEq M] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx] [Inhabited Key] in
/-- Where the decapsulation query falls depends only on the Extract outputs and the public fields. -/
theorem oCase_congr (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s s' : KOSample Rk M Re K0 Zx T Key Ω)
    (d : Option (C × Aux)) (hrk : s'.rk = s.rk) (hm : s'.m = s.m) (hre : s'.re = s.re)
    (hG : s'.G = s.G) (hω : s'.ω.2.2 = s.ω.2.2) (hR : ∀ h' z, s'.R (h', .inl z) = s.R (h', .inl z)) :
    oCase P π A s' d = oCase P π A s d := by
  have hpk : s'.pk P = s.pk P := by unfold KSample.pk; rw [hrk]
  have hsk : s'.sk P = s.sk P := by unfold KSample.sk; rw [hrk]
  have hct : s'.ctI P = s.ctI P := by unfold KSample.ctI; rw [hpk, hm, hre]
  have hch : ochal P A s' (s'.ctI P) = ochal P A s (s.ctI P) := by unfold ochal; rw [hct, hpk, hω]
  have hhs : ohs P π A s' (s'.ctI P) = ohs P π A s (s.ctI P) := by
    unfold ohs hsOf; rw [hch, hG, hm, hR]
  have hd : ∀ c, ohsDec P π s' c = ohsDec P π s c := by
    intro c; unfold ohsDec hsOf; rw [hsk, hG, hR]
  unfold oCase
  rcases d with _ | c
  · rfl
  · simp only [hch, hhs, hd]

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
theorem ohs_ophi (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) :
    ohs P π A (ophi P π qH A s) ((ophi P π qH A s).ctI P) = ohs P π A s (s.ctI P) := by
  obtain ⟨hrk, hm, hre, hG, -, -, -, hω⟩ := ophi_fields P π qH A s
  unfold ohs ochal KSample.ctI KSample.pk hsOf
  rw [hrk, hm, hre, hG, hω, ophi_R_inl]

/-- The reduction's run, read back to the `G2` sample. -/
def ounphi (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (i : ℕ) (z : KOSample Rk M Re K0 Zx T Key Ω) :
    KOSample Rk M Re K0 Zx T Key Ω :=
  match oCase P π A z (simO π qH A (z.pk P) (z.ctI P) z.k z.ω z.G z.R i).dec with
  | .off h => { z with R := rowSwap z.R z.ω.2.1 h, ω := (z.ω.1, fun t => z.R (h, .inr t), z.ω.2.2) }
  | _ => z

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
theorem ounphi_ophi (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (i : Fin (qH + 1 + 1))
    (s : KOSample Rk M Re K0 Zx T Key Ω) (hg : oGood P π qH A i s) :
    ounphi P π qH A i (ophi P π qH A s) = s := by
  obtain ⟨hrk, hm, hre, hG, hk, hb, hω1, hω⟩ := ophi_fields P π qH A s
  have hpk : (ophi P π qH A s).pk P = s.pk P := by unfold KSample.pk; rw [hrk]
  have hct : (ophi P π qH A s).ctI P = s.ctI P := by unfold KSample.ctI; rw [hpk, hm, hre]
  have hrun : simO π qH A ((ophi P π qH A s).pk P) ((ophi P π qH A s).ctI P) (ophi P π qH A s).k
      (ophi P π qH A s).ω (ophi P π qH A s).G (ophi P π qH A s).R i = og2 P π qH A s := by
    rw [hpk, hct, hk]; exact osim_eq P π qH A i s hg
  have hcase := oCase_congr P π A s (ophi P π qH A s) (og2 P π qH A s).dec hrk hm hre hG hω
    (ophi_R_inl P π qH A s)
  unfold ounphi
  rw [hrun, hcase]
  unfold ophi
  rcases hcs : oCase P π A s (og2 P π qH A s).dec with _ | _ | h
  · rfl
  · rfl
  · obtain ⟨rk, m, re, G, R, k, b, F, Fb, ω⟩ := s
    simp only [KSample.mk.injEq, true_and, Prod.mk.injEq, and_true]
    refine ⟨?_, ?_⟩
    · funext q
      obtain ⟨h', x⟩ := q
      by_cases hq : h' = h
      · subst hq
        rcases x with z | t
        · simp [rowSwap]
        · simp [rowSwap]
      · simp [rowSwap, hq]
    · funext t
      simp [rowSwap]

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
theorem ophi_injOn (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (i : Fin (qH + 1 + 1))
    (x y : KOSample Rk M Re K0 Zx T Key Ω) (hx : oGood P π qH A i x) (hy : oGood P π qH A i y)
    (hxy : ophi P π qH A x = ophi P π qH A y) : x = y := by
  rw [← ounphi_ophi P π qH A i x hx, ← ounphi_ophi P π qH A i y hy, hxy]

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
theorem ogood_cover (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (s : KOSample Rk M Re K0 Zx T Key Ω) :
    ∃ i, oGood P π qH A i s := by
  unfold oGood
  rcases oCase P π A s (og2 P π qH A s).dec with _ | _ | h
  · exact ⟨⟨qH, by omega⟩, rfl⟩
  · exact ⟨Fin.last (qH + 1), rfl⟩
  · have h1 := List.findIdx_le_length (p := expUnder h) (xs := (og2 P π qH A s).hist)
    have h2 := og2_hist_length P π qH A s
    exact ⟨⟨(og2 P π qH A s).hist.findIdx (expUnder h), by omega⟩, rfl⟩

section Probabilities2
variable [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx] [Fintype T]
  [Fintype Key] [Fintype Ω]

/-- **Hop 2**: guessing the case of the decapsulation query costs `qH + 2`. -/
theorem g1_g2o (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    Pr (oQ1 P π qH A) ≤ (qH + 2) * Pr (oQ2 P π qH A) := by
  rw [← Pr_fst (T := Key) (oQ1 P π qH A)]
  calc Pr (fun x : KOSample Rk M Re K0 Zx T Key Ω × Key => oQ1 P π qH A x.1)
      ≤ ∑ i, Pr (fun x : KOSample Rk M Re K0 Zx T Key Ω × Key =>
          oQ1 P π qH A x.1 ∧ oGood P π qH A i x.1) :=
        Pr_le_sum_cover _ _ (fun x _ => ogood_cover P π qH A x.1)
    _ ≤ ∑ i, Pr (fun x : KOSample Rk M Re K0 Zx T Key Ω × Key => oQ2 P π qH A (x, i)) := by
        refine Finset.sum_le_sum fun i _ => ?_
        refine Pr_le_of_injective (fun x => ⟨(ophi P π qH A x.1.1, x.1.2), ?_⟩) ?_
        · obtain ⟨hq, hg⟩ := x.2
          obtain ⟨hrk, hm, hre, hG, hk, hb, hω1, hω⟩ := ophi_fields P π qH A x.1.1
          have hpk : (ophi P π qH A x.1.1).pk P = x.1.1.pk P := by unfold KSample.pk; rw [hrk]
          have hct : (ophi P π qH A x.1.1).ctI P = x.1.1.ctI P := by
            unfold KSample.ctI; rw [hpk, hm, hre]
          unfold oQ2
          dsimp only
          rw [ohs_ophi, hm, hpk, hct, hk, osim_eq P π qH A i x.1.1 hg]
          exact hq
        · intro x y hxy
          have h1 := congrArg (fun p => p.1.1) hxy
          have h2 := congrArg (fun p => p.1.2) hxy
          simp only at h1 h2
          exact Subtype.ext (Prod.ext (ophi_injOn P π qH A i x.1.1 y.1.1 x.2.2 y.2.2 h1) h2)
    _ = (qH + 2) * Pr (oQ2 P π qH A) := by
        rw [Pr_index (n := qH + 1 + 1) (fun (x : KOSample Rk M Re K0 Zx T Key Ω × Key)
          (i : Fin (qH + 1 + 1)) => oQ2 P π qH A (x, i))]
        push_cast
        have : ((qH : ℝ) + 1 + 1) ≠ 0 := by positivity
        field_simp
        ring

end Probabilities2

/-! ### The IND-CPA reduction -/

/-- **The reduction.** It draws two messages, runs the adversary on the challenge with its own `G`,
HMAC, rows `F` and `F̄` and a guessed case, and answers with the message the adversary used (queried
`G` at, or HMAC under its handshake secret), or a coin. -/
def kredO (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    CpaAdv PK M C (KRed M K0 Re Zx T Key (OCoins T Key Ω) (qH + 1)) where
  choose _ ρ := (ρ.m0, ρ.m1)
  guess pk c ρ :=
    let h := (simO π qH A pk c ρ.k ρ.ω ρ.G ρ.R ρ.i).hist
    let x := π.xs (A.aux pk c ρ.ω.2.2)
    let q0 := hitB h (hsOf π.salt ρ.R (ρ.G ρ.m0).1 x) ρ.m0
    let q1 := hitB h (hsOf π.salt ρ.R (ρ.G ρ.m1).1 x) ρ.m1
    if q0 = true ∧ ¬q1 = true then false else if q1 = true ∧ ¬q0 = true then true else ρ.coin

omit [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] in
/-- The simulation's history does not change when the oracles change off it. -/
theorem simO_congr (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) (pk : PK) (c : C)
    (k : Key) (ω : OCoins T Key Ω) (G G' : M → K0 × Re) (R R' : RDom K0 Zx T Key → Key) (i : ℕ)
    (h : ∀ x ∈ (simO π qH A pk c k ω G R i).hist, orc G' R' x = orc G R x) :
    simO π qH A pk c k ω G' R' i = simO π qH A pk c k ω G R i := by
  unfold simO
  apply run_congr
  · intro h' x hx
    have he := h x (hx.subset (List.mem_append_right _ (List.mem_singleton_self x)))
    rcases x with m | ⟨h'', z | t⟩
    · simp only [progRow, he]
    · simp only [progRow, he]
    · simp only [progRow, he]
  · intro _ _ _; rfl

section Probabilities3
variable [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx] [Fintype T]
  [Fintype Key] [Fintype Ω]

omit [DecidableEq C] [DecidableEq Aux] in
/-- A run that reads neither the other message nor `G` and HMAC off its own queries uses the other
message (queries `G` at it, or HMAC under its handshake secret) with probability at most
`qH/|M| + qH/|K0| + qH/|Key|`: `KeySchedule.other_hit_le` for any such run. -/
theorem other_hit_gen [Nonempty M] [Nonempty K0] [Nonempty Key] {Ω' : Type} [Fintype Ω'] {n : ℕ}
    (salt : Key) (hZ : KZ Rk M Re K0 Zx T Key Ω' n → List (KX M K0 Zx T Key))
    (xZ : KZ Rk M Re K0 Zx T Key Ω' n → Zx)
    (hlen : ∀ z, (hZ z).length ≤ qH)
    (hM : ∀ z (v : M), hZ (z.1, (v, z.2.2)) = hZ z)
    (hG : ∀ z (G' : M → K0 × Re), (∀ m, Sum.inl m ∈ hZ z → G' m = z.1.1.1.G m) →
      hZ ((({ z.1.1.1 with G := G' }, z.1.1.2), z.1.2), z.2) = hZ z)
    (hR : ∀ z (R' : RDom K0 Zx T Key → Key), (∀ y, Sum.inr y ∈ hZ z → R' y = z.1.1.1.R y) →
      hZ ((({ z.1.1.1 with R := R' }, z.1.1.2), z.1.2), z.2) = hZ z)
    (hxG : ∀ z (G' : M → K0 × Re), xZ ((({ z.1.1.1 with G := G' }, z.1.1.2), z.1.2), z.2) = xZ z)
    (hxR : ∀ z (R' : RDom K0 Zx T Key → Key),
      xZ ((({ z.1.1.1 with R := R' }, z.1.1.2), z.1.2), z.2) = xZ z) :
    Pr (fun z : KZ Rk M Re K0 Zx T Key Ω' n =>
      hit (hZ z) (hsOf salt z.1.1.1.R (z.1.1.1.G z.2.1).1 (xZ z)) z.2.1) ≤
      qH / Fintype.card M + qH / Fintype.card K0 + qH / Fintype.card Key := by
  let B1 : KZ Rk M Re K0 Zx T Key Ω' n → Prop := fun z => Sum.inl z.2.1 ∈ hZ z
  let B2 : KZ Rk M Re K0 Zx T Key Ω' n → Prop := fun z => Sum.inl z.2.1 ∉ hZ z ∧
    Sum.inr (salt, Sum.inl ((z.1.1.1.G z.2.1).1, xZ z)) ∈ hZ z
  let B3 : KZ Rk M Re K0 Zx T Key Ω' n → Prop := fun z =>
    Sum.inr (salt, Sum.inl ((z.1.1.1.G z.2.1).1, xZ z)) ∉ hZ z ∧
      ∃ t, Sum.inr (hsOf salt z.1.1.1.R (z.1.1.1.G z.2.1).1 (xZ z), Sum.inr t) ∈ hZ z
  have hcov : ∀ z : KZ Rk M Re K0 Zx T Key Ω' n,
      hit (hZ z) (hsOf salt z.1.1.1.R (z.1.1.1.G z.2.1).1 (xZ z)) z.2.1 →
      (B1 z ∨ B2 z) ∨ B3 z := by
    intro z hz
    rcases hz with h1 | h3
    · exact Or.inl (Or.inl h1)
    · by_cases h1 : B1 z
      · exact Or.inl (Or.inl h1)
      · by_cases h2 : Sum.inr (salt, Sum.inl ((z.1.1.1.G z.2.1).1, xZ z)) ∈ hZ z
        · exact Or.inl (Or.inr ⟨h1, h2⟩)
        · exact Or.inr ⟨h2, h3⟩
  have hB1 : Pr B1 ≤ qH / Fintype.card M := by
    refine Pr_lens_le (fun z : KZ Rk M Re K0 Zx T Key Ω' n => z.2.1)
      (fun z v => (z.1, (v, z.2.2))) (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ => rfl)
      (Classical.arbitrary M) (fun z => Finset.univ.filter (fun m => Sum.inl m ∈ hZ z)) qH
      (fun z => (card_filter_mem_le Sum.inl Sum.inl_injective (hZ z)).trans (hlen z)) B1 ?_
    intro z hz
    rw [Finset.mem_filter, hM]
    exact ⟨Finset.mem_univ _, hz⟩
  have hB2 : Pr B2 ≤ qH / Fintype.card K0 := by
    let set : KZ Rk M Re K0 Zx T Key Ω' n → K0 → KZ Rk M Re K0 Zx T Key Ω' n := fun z v =>
      ((({ z.1.1.1 with G := Function.update z.1.1.1.G z.2.1 (v, (z.1.1.1.G z.2.1).2) },
        z.1.1.2), z.1.2), z.2)
    refine Pr_lens_le (fun z : KZ Rk M Re K0 Zx T Key Ω' n => (z.1.1.1.G z.2.1).1) set
      (fun z v => by
        show (Function.update z.1.1.1.G z.2.1 (v, (z.1.1.1.G z.2.1).2) z.2.1).1 = v
        simp)
      (fun z v w => congrArg (fun G' => ((({ z.1.1.1 with G := G' }, z.1.1.2), z.1.2), z.2))
        (show Function.update (Function.update z.1.1.1.G z.2.1 (v, (z.1.1.1.G z.2.1).2)) z.2.1
              (w, (Function.update z.1.1.1.G z.2.1 (v, (z.1.1.1.G z.2.1).2) z.2.1).2) =
            Function.update z.1.1.1.G z.2.1 (w, (z.1.1.1.G z.2.1).2) by
          rw [Function.update_self, Function.update_idem]))
      (fun z => (congrArg (fun G' => ((({ z.1.1.1 with G := G' }, z.1.1.2), z.1.2), z.2))
        (show Function.update z.1.1.1.G z.2.1 ((z.1.1.1.G z.2.1).1, (z.1.1.1.G z.2.1).2) =
          z.1.1.1.G by rw [Prod.mk.eta, Function.update_eq_self])).trans rfl)
      (Classical.arbitrary K0)
      (fun z => Finset.univ.filter (fun κ => Sum.inr (salt, Sum.inl (κ, xZ z)) ∈ hZ z)) qH
      (fun z => (card_filter_mem_le (fun κ : K0 => (Sum.inr (salt, Sum.inl (κ, xZ z)) :
          KX M K0 Zx T Key))
        (fun a b h => by simpa using h) (hZ z)).trans (hlen z)) B2 ?_
    intro z hz
    obtain ⟨hn, hm⟩ := hz
    have hh : hZ (set z (Classical.arbitrary K0)) = hZ z := hG z _ (fun m hm' => by
      have hne : m ≠ z.2.1 := by rintro rfl; exact hn hm'
      exact Function.update_of_ne hne _ _)
    have hx : xZ (set z (Classical.arbitrary K0)) = xZ z := hxG z _
    show (z.1.1.1.G z.2.1).1 ∈ Finset.univ.filter (fun κ =>
      Sum.inr (salt, Sum.inl (κ, xZ (set z (Classical.arbitrary K0)))) ∈
        hZ (set z (Classical.arbitrary K0)))
    rw [Finset.mem_filter, hh, hx]
    exact ⟨Finset.mem_univ _, hm⟩
  have hB3 : Pr B3 ≤ qH / Fintype.card Key := by
    let pt : KZ Rk M Re K0 Zx T Key Ω' n → RDom K0 Zx T Key := fun z =>
      (salt, Sum.inl ((z.1.1.1.G z.2.1).1, xZ z))
    let set : KZ Rk M Re K0 Zx T Key Ω' n → Key → KZ Rk M Re K0 Zx T Key Ω' n := fun z v =>
      ((({ z.1.1.1 with R := Function.update z.1.1.1.R (pt z) v }, z.1.1.2), z.1.2), z.2)
    have hpt : ∀ z v, pt (set z v) = pt z := fun z v => by
      show (salt, Sum.inl ((z.1.1.1.G z.2.1).1, xZ (set z v))) = pt z
      rw [show xZ (set z v) = xZ z from hxR z _]
    let expKey : KX M K0 Zx T Key → Option Key := fun y => match y with
      | .inr (h', .inr _) => some h'
      | _ => none
    refine Pr_lens_le (fun z : KZ Rk M Re K0 Zx T Key Ω' n => z.1.1.1.R (pt z)) set
      (fun z v => by
        show Function.update z.1.1.1.R (pt z) v (pt (set z v)) = v
        rw [hpt]; exact Function.update_self _ _ _)
      (fun z v w => by
        show ((({ z.1.1.1 with
          R := Function.update (Function.update z.1.1.1.R (pt z) v) (pt (set z v)) w },
            z.1.1.2), z.1.2), z.2) = set z w
        rw [hpt, Function.update_idem])
      (fun z => (congrArg (fun R' => ((({ z.1.1.1 with R := R' }, z.1.1.2), z.1.2), z.2))
        (Function.update_eq_self (pt z) z.1.1.1.R)).trans rfl)
      default (fun z => ((hZ z).filterMap expKey).toFinset) qH
      (fun z => (card_filterMap_toFinset_le expKey (hZ z)).trans (hlen z)) B3 ?_
    intro z hz
    obtain ⟨hn, t, ht⟩ := hz
    have hh : hZ (set z default) = hZ z := hR z _ (fun y hy => by
      have hne : y ≠ pt z := fun he => hn (by subst he; exact hy)
      exact Function.update_of_ne hne _ _)
    show z.1.1.1.R (pt z) ∈ ((hZ (set z default)).filterMap expKey).toFinset
    rw [hh, List.mem_toFinset, List.mem_filterMap]
    exact ⟨_, ht, rfl⟩
  have e1 : Pr (fun z : KZ Rk M Re K0 Zx T Key Ω' n => (B1 z ∨ B2 z) ∨ B3 z) ≤
      Pr (fun z : KZ Rk M Re K0 Zx T Key Ω' n => B1 z ∨ B2 z) + Pr B3 := Pr_or_le _ _
  have e2 : Pr (fun z : KZ Rk M Re K0 Zx T Key Ω' n => B1 z ∨ B2 z) ≤ Pr B1 + Pr B2 :=
    Pr_or_le _ _
  calc _ ≤ Pr (fun z : KZ Rk M Re K0 Zx T Key Ω' n => (B1 z ∨ B2 z) ∨ B3 z) := Pr_mono hcov
    _ ≤ _ := by linarith

variable [Nonempty Rk] [Nonempty M] [Nonempty Re] [Nonempty K0] [Nonempty Ω]

/-- The simulation's history inside the reduction. -/
def kcpaHistO (A : KOAdv PK C Aux M K0 Zx T Re Key Ω)
    (x : CpaSample Rk Re (KRed M K0 Re Zx T Key (OCoins T Key Ω) (qH + 1))) :
    List (KX M K0 Zx T Key) :=
  (simO π qH A (P.keygen x.rk).1 (P.enc (P.keygen x.rk).1 (if x.b then x.ω.m1 else x.ω.m0) x.re)
    x.ω.k x.ω.ω x.ω.G x.ω.R x.ω.i).hist

/-- **Hop 3** (`G2` to IND-CPA). -/
theorem g2_cpao (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    Pr (oQ2 P π qH A) ≤ 2 * advCpa P (kredO π qH A) +
      (qH / Fintype.card M + qH / Fintype.card K0 + qH / Fintype.card Key) := by
  let xOf : CpaSample Rk Re (KRed M K0 Re Zx T Key (OCoins T Key Ω) (qH + 1)) → Zx := fun x =>
    π.xs (A.aux (P.keygen x.rk).1 (P.enc (P.keygen x.rk).1 (if x.b then x.ω.m1 else x.ω.m0) x.re)
      x.ω.ω.2.2)
  let Q : CpaSample Rk Re (KRed M K0 Re Zx T Key (OCoins T Key Ω) (qH + 1)) → Prop := fun x =>
    hit (kcpaHistO P π qH A x)
      (hsOf π.salt x.ω.R (x.ω.G (if x.b then x.ω.m1 else x.ω.m0)).1 (xOf x))
      (if x.b then x.ω.m1 else x.ω.m0)
  let B : CpaSample Rk Re (KRed M K0 Re Zx T Key (OCoins T Key Ω) (qH + 1)) → Prop := fun x =>
    hit (kcpaHistO P π qH A x)
      (hsOf π.salt x.ω.R (x.ω.G (if x.b then x.ω.m0 else x.ω.m1)).1 (xOf x))
      (if x.b then x.ω.m0 else x.ω.m1)
  have hQ : Pr Q = Pr (oQ2 P π qH A) := by
    rw [← Pr_fst (T := M × Bool) (oQ2 P π qH A), ← Pr_equiv (kcpaEquiv (qH + 1))]
    rfl
  have hB : Pr B ≤ qH / Fintype.card M + qH / Fintype.card K0 + qH / Fintype.card Key := by
    refine le_trans (le_of_eq ?_) (other_hit_gen qH π.salt
      (fun z : KZ Rk M Re K0 Zx T Key (OCoins T Key Ω) (qH + 1) =>
        (simO π qH A (z.1.1.1.pk P) (z.1.1.1.ctI P) z.1.1.1.k z.1.1.1.ω z.1.1.1.G z.1.1.1.R
          z.1.2).hist)
      (fun z => π.xs (A.aux (z.1.1.1.pk P) (z.1.1.1.ctI P) z.1.1.1.ω.2.2))
      (fun z => run_hist_length qH _ _ _ [] none (Nat.zero_le _))
      (fun _ _ => rfl)
      (fun z G' hG' => congrArg Out.hist (simO_congr π qH A _ _ _ _ _ G' _ _ _ (fun x hx => by
        rcases x with m | y
        · simp [orc, hG' m hx]
        · rfl)))
      (fun z R' hR' => congrArg Out.hist (simO_congr π qH A _ _ _ _ _ _ _ R' _ (fun x hx => by
        rcases x with m | y
        · rfl
        · simp [orc, hR' y hx])))
      (fun _ _ => rfl) (fun _ _ => rfl))
    rw [← Pr_equiv (kcpaEquiv (qH + 1))]
    rfl
  have hwin : ∀ x, cpaWin P (kredO π qH A) x ↔
      (Q x ∧ ¬B x) ∨ ((Q x ↔ B x) ∧ x.ω.coin = x.b) := by
    intro x
    unfold cpaWin kredO
    dsimp only [Q, B, xOf, kcpaHistO]
    cases x.b <;> simp only [Bool.false_eq_true, ↓reduceIte]
    · rw [decision_false, hitB_iff, hitB_iff]
    · rw [decision_true, hitB_iff, hitB_iff]
  let σ : CpaSample Rk Re (KRed M K0 Re Zx T Key (OCoins T Key Ω) (qH + 1)) →
      CpaSample Rk Re (KRed M K0 Re Zx T Key (OCoins T Key Ω) (qH + 1)) :=
    fun x => { x with ω := { x.ω with coin := !x.ω.coin } }
  have hσ : Function.Involutive σ := fun x => by simp [σ]
  have hcoin := Pr_half_of_involution σ hσ (fun x => Q x ↔ B x) (fun x => x.ω.coin = x.b)
    (fun _ => Iff.rfl) (fun x => by
      change (!x.ω.coin) = x.b ↔ ¬x.ω.coin = x.b
      cases x.ω.coin <;> cases x.b <;> simp)
  clear_value Q B
  have hsplit : Pr (cpaWin P (kredO π qH A)) =
      Pr (fun x => Q x ∧ ¬B x) + Pr (fun x => (Q x ↔ B x) ∧ x.ω.coin = x.b) := by
    rw [← Pr_split (cpaWin P (kredO π qH A)) (fun x => ¬(Q x ↔ B x))]
    congr 1
    · apply Pr_congr; intro x; rw [hwin]; tauto
    · apply Pr_congr; intro x; rw [hwin]; tauto
  have e1 := Pr_split Q B
  have e2 := Pr_split (fun x => Q x ↔ B x) Q
  have e3 := Pr_split B Q
  have e4 : Pr (fun x => (Q x ↔ B x) ∧ Q x) = Pr (fun x => Q x ∧ B x) :=
    Pr_congr fun x => by tauto
  have e5 : Pr (fun x => (Q x ↔ B x) ∧ ¬Q x) = Pr (fun x => ¬Q x ∧ ¬B x) :=
    Pr_congr fun x => by tauto
  have e6 : Pr (fun x => B x ∧ Q x) = Pr (fun x => Q x ∧ B x) := Pr_congr fun x => by tauto
  have e7 := Pr_compl B
  have e8 := Pr_split (fun x => ¬B x) Q
  have e9 : Pr (fun x => ¬B x ∧ Q x) = Pr (fun x => Q x ∧ ¬B x) := Pr_congr fun x => by tauto
  have e10 : Pr (fun x => ¬B x ∧ ¬Q x) = Pr (fun x => ¬Q x ∧ ¬B x) := Pr_congr fun x => by tauto
  have hadv : Pr (cpaWin P (kredO π qH A)) - 1 / 2 ≤ advCpa P (kredO π qH A) := le_abs_self _
  have hnn := Pr_nonneg (fun x => B x ∧ ¬Q x)
  rw [← hQ]
  linarith

/-- **IND-1CCA of the transcript-bound KEM under the TLS 1.3 key derivation, with every
handshake secret but the target opened**, in the random-oracle model for `G` and HMAC: for every
adversary, `Adv ≤ 4 (qH+2) Adv^{IND-CPA}(kredO A) + 2 qH (qH+2) (1/|M| + 1/|K0| + 1/|Key|)`. -/
theorem tls_open_le (A : KOAdv PK C Aux M K0 Zx T Re Key Ω) :
    advOpen P π qH A ≤ 4 * (qH + 2) * advCpa P (kredO π qH A) +
      2 * qH * (qH + 2) * (1 / Fintype.card M + 1 / Fintype.card K0 + 1 / Fintype.card Key) := by
  have h1 := open_le_Q1 P π qH A
  have h2 := g1_g2o P π qH A
  have h3 := g2_cpao P π qH A
  have hq : (0 : ℝ) ≤ qH + 2 := by positivity
  have h4 := mul_le_mul_of_nonneg_left h3 hq
  have h5 : ((qH : ℝ) + 2) * (2 * advCpa P (kredO π qH A) +
      (qH / Fintype.card M + qH / Fintype.card K0 + qH / Fintype.card Key)) =
      2 * (qH + 2) * advCpa P (kredO π qH A) +
        qH * (qH + 2) * (1 / Fintype.card M + 1 / Fintype.card K0 + 1 / Fintype.card Key) := by
    ring
  linarith

end Probabilities3

/-! ## At the real K-PKE -/

namespace MlKem

open PqTlsn.Spec.MlKem

/-- **The ML-KEM handshake under the TLS 1.3 key derivation with the handshake secrets opened, at
the real K-PKE** of FIPS 203 (`p = mlkem768` or `mlkem1024`). -/
theorem tls_open_real_bound (p : Params) {Aux Zx T Key Ω : Type} [DecidableEq Aux] [Fintype Zx]
    [DecidableEq Zx] [Fintype T] [DecidableEq T] [Fintype Key] [DecidableEq Key] [Inhabited Key]
    [Fintype Ω] [Nonempty Ω] (π : OParams Aux Zx T Key) (qH : ℕ)
    (A : KOAdv Bytes Bytes Aux B32 B32 Zx T B32 Key Ω) :
    advOpen (realPke p) π qH A ≤ 4 * (qH + 2) * advCpa (realPke p) (kredO π qH A) +
      2 * qH * (qH + 2) * (1 / 2 ^ 256 + 1 / 2 ^ 256 + 1 / Fintype.card Key) := by
  have h := tls_open_le (realPke p) π qH A
  rw [card_B32] at h
  exact_mod_cast h

/-- The SHA-256 suites: the HMAC output is 32 bytes, and the last term is `6 qH (qH + 2) / 2^256`. -/
theorem tls_open_real_bound_sha256 (p : Params) {Aux Zx T Ω : Type} [DecidableEq Aux] [Fintype Zx]
    [DecidableEq Zx] [Fintype T] [DecidableEq T] [Fintype Ω] [Nonempty Ω]
    (π : OParams Aux Zx T B32) (qH : ℕ) (A : KOAdv Bytes Bytes Aux B32 B32 Zx T B32 B32 Ω) :
    advOpen (realPke p) π qH A ≤ 4 * (qH + 2) * advCpa (realPke p) (kredO π qH A) +
      6 * qH * (qH + 2) / 2 ^ 256 := by
  have h := tls_open_real_bound p π qH A
  rw [card_B32] at h
  have e : (2 : ℝ) * qH * (qH + 2) * (1 / 2 ^ 256 + 1 / 2 ^ 256 + 1 / ((2 ^ 256 : ℕ) : ℝ)) =
      6 * qH * (qH + 2) / 2 ^ 256 := by push_cast; ring
  linarith

end MlKem

end PqTlsnGames
