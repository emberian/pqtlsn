import PqTlsnGames.KeySchedule

/-!
# The hybrid group: HKDF-Extract of `K ‖ ss` when the ML-KEM half is the adversary's

For `X25519MLKEM768` the handshake secret is `HS = HKDF-Extract(salt, K ‖ ss)`, `K` the ML-KEM shared
secret and `ss` the X25519 one (RFC 10024 section 4.3; RFC 8446 section 7.1). Two statements cover
the two ways one half can fail:

* **X25519 half known to or chosen by the adversary, ML-KEM half secret.** This is
  `KeySchedule.tls_le` / `MlKem.tls_real_bound` with `Zx` the X25519 secret: the adversary picks
  `aux*` and `ss* = π.xs aux*`, and every decapsulation query carries its own `aux`. Nothing more to
  prove here.
* **ML-KEM half known to or chosen by the adversary, X25519 half secret** (`sk_le`, this file).
  This is what `crates/pqtlsn-mpc/src/split_hybrid.rs` relies on for integrity against the prover,
  who holds the ML-KEM key and so knows `K`. It is the split-key pseudorandomness of
  concatenate-then-HMAC (Giacon, Heuer, Poettering, *KEM Combiners*, PKC 2018, section 3.3) in the
  random-oracle model for HMAC.

**The game (`skWin`).** A secret source: secret coins `x : Xs` drawn uniformly, a public view
`pub x` and a shared secret `ss x` (for X25519: `x` the notary's and the server's scalars, `pub x`
the two public shares, `ss x` the X25519 output; X25519 itself is not formalised here, so the
theorem is stated for every source). The adversary sees `pub x`, chooses the ML-KEM half `K` and
the target transcript `t*` as it likes, and gets the target secret `R(HS*, t*)` (real, or uniform)
together with **every other** Derive-Secret of the same handshake secret, `R(HS*, t)` for all
`t ≠ t*` (in pqtlsn CHTS and SHTS are opened to every party; the target is any other Derive-Secret
of `HS*`, for instance the one under the label `"derived"` from which the master secret and the
application secrets are computed). It may query HMAC `qH` times. No decapsulation query: the
X25519 scalar is single-use and a session whose server share the prover replaced is never signed
(the notary checks the server's `CertificateVerify` over its own transcript hash first).

**The theorem (`sk_le`).** For every adversary,

  `Adv ≤ qH · Pr[skPred A outputs ss x] + qH / |Key|`,

where `skPred A` is an explicit predictor: it runs the adversary with its own HMAC, its own
openings and key, and outputs the X25519 half of a uniformly chosen HMAC query. For X25519 its
success is the advantage of a computational Diffie-Hellman solver; for any source it is the
probability of computing `ss x` from `pub x`.

The hops: a bijection of the sample space (swap the challenge row `R(HS*, ·)` with an independent
row `F`, and the uniform key with `F(t*)`) makes the game agree, unless the adversary queries
HMAC under `HS*`, with a game whose bit is independent (`skRun_e`, `sk2_half`). Querying under
`HS*` needs either the Extract input `(·, ss x)` (the predictor) or guessing `HS*` without it
(`Pr_lens_le`, `qH / |Key|`).
-/

namespace PqTlsnGames

/-- The split-key adversary: from the public view of the X25519 exchange and its coins, the ML-KEM
half `K` and the target transcript; then an HMAC program given the target secret (real or
uniform) and all other Derive-Secrets of the same handshake secret. -/
structure SkAdv (Pub K0 Zx T Key Ω : Type) where
  choose : Pub → Ω → K0 × T
  prog : Pub → Key → (T → Key) → Ω → Prog (RDom K0 Zx T Key) Empty Key Bool

/-- The secret source and the Extract salt. -/
structure SkParams (Xs Pub Zx Key : Type) where
  salt : Key
  pub : Xs → Pub
  ss : Xs → Zx

/-- The sample: the secret coins, HMAC, an independent row `F`, the uniform key, the bit, the
adversary's coins. -/
structure SkSample (Xs K0 Zx T Key Ω : Type) where
  x : Xs
  R : RDom K0 Zx T Key → Key
  F : T → Key
  k : Key
  b : Bool
  ω : Ω

/-- The predictor's coins. -/
structure SkCoins (K0 Zx T Key Ω : Type) where
  R : RDom K0 Zx T Key → Key
  F : T → Key
  k : Key
  ω : Ω

section Instances
variable {Xs K0 Zx T Key Ω : Type}

def SkSample.equiv : SkSample Xs K0 Zx T Key Ω ≃
    Xs × (RDom K0 Zx T Key → Key) × (T → Key) × Key × Bool × Ω where
  toFun s := (s.x, s.R, s.F, s.k, s.b, s.ω)
  invFun y := ⟨y.1, y.2.1, y.2.2.1, y.2.2.2.1, y.2.2.2.2.1, y.2.2.2.2.2⟩
  left_inv _ := rfl
  right_inv _ := rfl

def SkCoins.equiv : SkCoins K0 Zx T Key Ω ≃ (RDom K0 Zx T Key → Key) × (T → Key) × Key × Ω where
  toFun s := (s.R, s.F, s.k, s.ω)
  invFun y := ⟨y.1, y.2.1, y.2.2.1, y.2.2.2⟩
  left_inv _ := rfl
  right_inv _ := rfl

variable [Fintype Xs] [Fintype K0] [Fintype Zx] [Fintype T] [Fintype Key] [Fintype Ω]
  [DecidableEq K0] [DecidableEq Zx] [DecidableEq T] [DecidableEq Key]

noncomputable instance : Fintype (SkSample Xs K0 Zx T Key Ω) :=
  Fintype.ofEquiv _ SkSample.equiv.symm
noncomputable instance : Fintype (SkCoins K0 Zx T Key Ω) := Fintype.ofEquiv _ SkCoins.equiv.symm

variable [Nonempty Xs] [Nonempty Key] [Nonempty Ω]

instance : Nonempty (SkSample Xs K0 Zx T Key Ω) := SkSample.equiv.nonempty

end Instances

variable {Xs Pub K0 Zx T Key Ω : Type} [DecidableEq K0] [DecidableEq Zx] [DecidableEq T]
  [DecidableEq Key] [Inhabited Key]
variable (sp : SkParams Xs Pub Zx Key) (qH : ℕ)

/-- Every Derive-Secret of `HS` but the target `t`. -/
def opensAt (f : T → Key) (t : T) : T → Key := fun t' => if t' = t then default else f t'

/-- The adversary's ML-KEM half and target transcript. -/
def skChoice (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) : K0 × T :=
  A.choose (sp.pub s.x) s.ω

/-- The challenge handshake secret `HS* = R(salt, (K, ss x))`. -/
def skHS (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) : Key :=
  hsOf sp.salt s.R (skChoice sp A s).1 (sp.ss s.x)

/-- A run with key `kch` and openings `op`. -/
def skRun (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) (kch : Key)
    (op : T → Key) : Out (RDom K0 Zx T Key) Empty Bool :=
  run qH (fun _ q => s.R q) (fun e => e.elim) (A.prog (sp.pub s.x) kch op s.ω) [] none

/-- **The game**: the real target `R(HS*, t*)` when `b = false`, a uniform one when `b = true`,
and the real openings `R(HS*, t)`, `t ≠ t*`, in both cases. -/
def skWin (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) : Prop :=
  (skRun sp qH A s (if s.b then s.k else s.R (skHS sp A s, .inr (skChoice sp A s).2))
    (opensAt (fun t => s.R (skHS sp A s, .inr t)) (skChoice sp A s).2)).val = s.b

noncomputable def advSk [Fintype Xs] [Fintype K0] [Fintype Zx] [Fintype T] [Fintype Key]
    [Fintype Ω] (A : SkAdv Pub K0 Zx T Key Ω) : ℝ :=
  |Pr (skWin sp qH A) - 1 / 2|

/-- The game after the bijection: uniform key, openings from the independent row. -/
def sk2 (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) :
    Out (RDom K0 Zx T Key) Empty Bool :=
  skRun sp qH A s s.k (opensAt s.F (skChoice sp A s).2)

/-- The adversary queries HMAC under the challenge handshake secret. -/
def skBad (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) : Prop :=
  ∃ t, (skHS sp A s, Sum.inr t) ∈ (sk2 sp qH A s).hist

/-- Replace the Expand row of `h` by `F`. -/
def rowSwap (R : RDom K0 Zx T Key → Key) (F : T → Key) (h : Key) : RDom K0 Zx T Key → Key :=
  fun q => if q.1 = h then Sum.elim (fun _ => R q) F q.2 else R q

omit [DecidableEq K0] [DecidableEq Zx] [DecidableEq T] [Inhabited Key] in
theorem rowSwap_inl (R : RDom K0 Zx T Key → Key) (F : T → Key) (h k' : Key) (z : K0 × Zx) :
    rowSwap R F h (k', .inl z) = R (k', .inl z) := by
  unfold rowSwap; split <;> rfl

/-- When `b = false`, swap `F(t*)` with the uniform key. -/
def skτ (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) : SkSample Xs K0 Zx T Key Ω :=
  if s.b then s
  else { s with F := Function.update s.F (skChoice sp A s).2 s.k, k := s.F (skChoice sp A s).2 }

/-- Swap the challenge row `R(HS*, ·)` with `F`. -/
def skσ (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) : SkSample Xs K0 Zx T Key Ω :=
  { s with R := rowSwap s.R s.F (skHS sp A s), F := fun t => s.R (skHS sp A s, .inr t) }

omit [DecidableEq K0] [DecidableEq Zx] [DecidableEq T] [Inhabited Key] in
theorem skHS_σ (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) :
    skHS sp A (skσ sp A s) = skHS sp A s :=
  rowSwap_inl s.R s.F _ _ _

omit [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] [Inhabited Key] in
theorem skτ_fields (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω) :
    (skτ sp A s).x = s.x ∧ (skτ sp A s).R = s.R ∧ (skτ sp A s).b = s.b ∧ (skτ sp A s).ω = s.ω := by
  unfold skτ; split <;> exact ⟨rfl, rfl, rfl, rfl⟩

omit [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] [Inhabited Key] in
theorem skτ_involutive (A : SkAdv Pub K0 Zx T Key Ω) :
    Function.Involutive (skτ sp A) := by
  intro s
  obtain ⟨x, R, F, k, b, ω⟩ := s
  cases b
  · simp only [skτ, skChoice, Bool.false_eq_true, ↓reduceIte, Function.update_self,
      Function.update_idem, Function.update_eq_self]
  · rfl

omit [DecidableEq K0] [DecidableEq Zx] [DecidableEq T] [Inhabited Key] in
theorem skσ_involutive (A : SkAdv Pub K0 Zx T Key Ω) :
    Function.Involutive (skσ sp A) := by
  intro s
  have hh := skHS_σ sp A s
  obtain ⟨x, R, F, k, b, ω⟩ := s
  show { skσ sp A ⟨x, R, F, k, b, ω⟩ with
      R := rowSwap (skσ sp A ⟨x, R, F, k, b, ω⟩).R (skσ sp A ⟨x, R, F, k, b, ω⟩).F
        (skHS sp A (skσ sp A ⟨x, R, F, k, b, ω⟩)),
      F := fun t => (skσ sp A ⟨x, R, F, k, b, ω⟩).R (skHS sp A (skσ sp A ⟨x, R, F, k, b, ω⟩), .inr t) } =
    ⟨x, R, F, k, b, ω⟩
  rw [hh]
  generalize hH : skHS sp A ⟨x, R, F, k, b, ω⟩ = H
  simp only [skσ, hH, SkSample.mk.injEq, true_and, and_true]
  constructor
  · funext q
    obtain ⟨h', m⟩ := q
    unfold rowSwap
    by_cases hq : h' = H
    · subst hq
      rcases m with z | t
      · simp
      · simp
    · simp [hq]
  · funext t
    simp [rowSwap]

/-- The bijection of the sample space used by the hop. -/
def skE (A : SkAdv Pub K0 Zx T Key Ω) : SkSample Xs K0 Zx T Key Ω ≃ SkSample Xs K0 Zx T Key Ω :=
  (skτ_involutive sp A).toPerm.trans (skσ_involutive sp A).toPerm

omit [DecidableEq K0] [DecidableEq Zx] in
/-- **The coupling**: unless the adversary queries HMAC under `HS*`, the game on the transformed
sample runs exactly as `sk2`. -/
theorem skRun_e (A : SkAdv Pub K0 Zx T Key Ω) (s : SkSample Xs K0 Zx T Key Ω)
    (h : ¬skBad sp qH A s) :
    skRun sp qH A (skE sp A s)
        (if (skE sp A s).b then (skE sp A s).k
          else (skE sp A s).R (skHS sp A (skE sp A s), .inr (skChoice sp A (skE sp A s)).2))
        (opensAt (fun t => (skE sp A s).R (skHS sp A (skE sp A s), .inr t))
          (skChoice sp A (skE sp A s)).2) =
      sk2 sp qH A s := by
  obtain ⟨hx, hR, hb, hω⟩ := skτ_fields sp A s
  have he : skE sp A s = skσ sp A (skτ sp A s) := rfl
  have hc : skChoice sp A (skτ sp A s) = skChoice sp A s := by
    unfold skChoice; rw [hx, hω]
  have hH : skHS sp A (skτ sp A s) = skHS sp A s := by
    unfold skHS; rw [hc, hR, hx]
  have hHe : skHS sp A (skE sp A s) = skHS sp A s := by rw [he, skHS_σ, hH]
  have hce : skChoice sp A (skE sp A s) = skChoice sp A s := hc
  rw [hHe, hce]
  -- the row of `HS*` in the transformed sample is `F` with the key at `t*`
  have hrow : ∀ t, (skE sp A s).R (skHS sp A s, .inr t) =
      if s.b then s.F t else Function.update s.F (skChoice sp A s).2 s.k t := by
    intro t
    rw [he]
    show rowSwap (skτ sp A s).R (skτ sp A s).F (skHS sp A (skτ sp A s)) (skHS sp A s, .inr t) = _
    rw [hH, show rowSwap (skτ sp A s).R (skτ sp A s).F (skHS sp A s) (skHS sp A s, .inr t) =
      (skτ sp A s).F t by simp [rowSwap]]
    unfold skτ
    cases s.b <;> rfl
  have hkey : (if (skE sp A s).b then (skE sp A s).k
      else (skE sp A s).R (skHS sp A s, .inr (skChoice sp A s).2)) = s.k := by
    rw [hrow]
    have hb' : (skE sp A s).b = s.b := by rw [he]; exact hb
    rw [hb']
    cases hsb : s.b
    · simp
    · show (skσ sp A (skτ sp A s)).k = s.k
      show (skτ sp A s).k = s.k
      unfold skτ; rw [hsb]; rfl
  have hop : opensAt (fun t => (skE sp A s).R (skHS sp A s, .inr t)) (skChoice sp A s).2 =
      opensAt s.F (skChoice sp A s).2 := by
    funext t
    unfold opensAt
    by_cases ht : t = (skChoice sp A s).2
    · simp [ht]
    · simp only [ht, ↓reduceIte, hrow]
      cases s.b
      · simp [Function.update_of_ne ht]
      · rfl
  rw [hkey, hop]
  show run qH (fun _ q => (skE sp A s).R q) (fun e => e.elim)
      (A.prog (sp.pub (skE sp A s).x) s.k (opensAt s.F (skChoice sp A s).2) (skE sp A s).ω) [] none =
    run qH (fun _ q => s.R q) (fun e => e.elim)
      (A.prog (sp.pub s.x) s.k (opensAt s.F (skChoice sp A s).2) s.ω) [] none
  have hxe : (skE sp A s).x = s.x := hx
  have hωe : (skE sp A s).ω = s.ω := hω
  rw [hxe, hωe]
  apply run_congr
  · intro h' q hq
    have hqm : q ∈ (sk2 sp qH A s).hist :=
      hq.subset (List.mem_append_right _ (List.mem_singleton_self q))
    show s.R q = (skσ sp A (skτ sp A s)).R q
    show s.R q = rowSwap (skτ sp A s).R (skτ sp A s).F (skHS sp A (skτ sp A s)) q
    rw [hH, hR]
    obtain ⟨h'', m⟩ := q
    unfold rowSwap
    by_cases hq' : h'' = skHS sp A s
    · subst hq'
      rcases m with z | t
      · simp
      · exact absurd ⟨t, hqm⟩ h
    · simp [hq']
  · intro c _ _; exact c.elim

section Probabilities
variable [Fintype Xs] [Fintype K0] [Fintype Zx] [Fintype T] [Fintype Key] [Fintype Ω]
  [Nonempty Xs] [Nonempty Ω]

theorem sk2_half (A : SkAdv Pub K0 Zx T Key Ω) :
    Pr (fun s => (sk2 sp qH A s).val = s.b) = 1 / 2 := by
  let σ : SkSample Xs K0 Zx T Key Ω → SkSample Xs K0 Zx T Key Ω := fun s => { s with b := !s.b }
  have hσ : Function.Involutive σ := fun s => by simp [σ]
  have h := Pr_half_of_involution σ hσ (fun _ => True) (fun s => (sk2 sp qH A s).val = s.b)
    (fun _ => Iff.rfl) (fun s => by
      change (sk2 sp qH A s).val = !s.b ↔ ¬(sk2 sp qH A s).val = s.b
      cases (sk2 sp qH A s).val <;> cases s.b <;> simp)
  simp only [true_and] at h
  rw [h, Pr_true]

/-- The advantage is at most the probability of querying HMAC under `HS*` in `sk2`. -/
theorem sk_le_bad (A : SkAdv Pub K0 Zx T Key Ω) : advSk sp qH A ≤ Pr (skBad sp qH A) := by
  have h : |Pr (skWin sp qH A) - Pr (fun s => (sk2 sp qH A s).val = s.b)| ≤ Pr (skBad sp qH A) := by
    rw [← Pr_equiv (skE sp A) (skWin sp qH A)]
    apply abs_Pr_sub_le
    intro s hs
    show (skRun sp qH A (skE sp A s) _ _).val = (skE sp A s).b ↔ (sk2 sp qH A s).val = s.b
    rw [skRun_e sp qH A s hs]
    have hb : (skE sp A s).b = s.b := (skτ_fields sp A s).2.2.1
    rw [hb]
  rw [sk2_half] at h
  exact h

end Probabilities

/-! ### The predictor -/

/-- The X25519 half of an Extract query under the salt. -/
def extractSS (salt : Key) (q : RDom K0 Zx T Key) : Option Zx :=
  if q.1 = salt then Sum.elim (fun z => some z.2) (fun _ => none) q.2 else none

/-- **The predictor**: run the adversary with its own HMAC, openings and key, and output the
X25519 half of its `i`-th HMAC query (`default` if that is not an Extract query under the salt). -/
def skPred [Inhabited Zx] (A : SkAdv Pub K0 Zx T Key Ω) (pb : Pub) (c : SkCoins K0 Zx T Key Ω)
    (i : ℕ) : Zx :=
  match (run qH (fun _ q => c.R q) (fun e => e.elim)
      (A.prog pb c.k (opensAt c.F (A.choose pb c.ω).2) c.ω) [] none).hist[i]? with
  | some q => (extractSS sp.salt q).getD default
  | none => default

/-- The predictor's success: the probability, over the secret coins, its own coins and a uniform
query index, that it outputs `ss x` from `pub x`. For X25519, a CDH advantage. -/
noncomputable def advPred [Inhabited Zx] [Fintype Xs] [Fintype K0] [Fintype Zx] [Fintype T]
    [Fintype Key] [Fintype Ω] (A : SkAdv Pub K0 Zx T Key Ω) : ℝ :=
  Pr (fun y : Xs × SkCoins K0 Zx T Key Ω × Fin qH => skPred sp qH A (sp.pub y.1) y.2.1 y.2.2 = sp.ss y.1)

section Probabilities2
variable [Fintype Xs] [Fintype K0] [Fintype Zx] [Fintype T] [Fintype Key] [Fintype Ω]
  [Nonempty Xs] [Nonempty Ω] [Inhabited Zx]

omit [Nonempty Xs] [Nonempty Ω] in
/-- Querying an Extract point with `ss x` is at most `qH` times the predictor's success. -/
theorem extract_le (A : SkAdv Pub K0 Zx T Key Ω) :
    Pr (fun s : SkSample Xs K0 Zx T Key Ω =>
      ∃ q ∈ (sk2 sp qH A s).hist, extractSS sp.salt q = some (sp.ss s.x)) ≤
      qH * advPred sp qH A := by
  rcases Nat.eq_zero_or_pos qH with h0 | hpos
  · have hno : ∀ s : SkSample Xs K0 Zx T Key Ω,
        ¬∃ q ∈ (sk2 sp qH A s).hist, extractSS sp.salt q = some (sp.ss s.x) := by
      rintro s ⟨q, hq, -⟩
      have hl : (sk2 sp qH A s).hist.length ≤ qH := run_hist_length qH _ _ _ [] none (Nat.zero_le _)
      have := List.length_pos_of_mem hq
      omega
    calc _ ≤ Pr (fun _ : SkSample Xs K0 Zx T Key Ω => False) := Pr_mono fun s hs => hno s hs
      _ = 0 := by simp [Pr]
      _ ≤ qH * advPred sp qH A := by rw [h0]; simp
  · have : NeZero qH := ⟨hpos.ne'⟩
    let coins : SkSample Xs K0 Zx T Key Ω → SkCoins K0 Zx T Key Ω := fun s => ⟨s.R, s.F, s.k, s.ω⟩
    let Pi : Fin qH → SkSample Xs K0 Zx T Key Ω → Prop := fun i s =>
      skPred sp qH A (sp.pub s.x) (coins s) i = sp.ss s.x
    have hcov : ∀ s : SkSample Xs K0 Zx T Key Ω,
        (∃ q ∈ (sk2 sp qH A s).hist, extractSS sp.salt q = some (sp.ss s.x)) → ∃ i, Pi i s := by
      rintro s ⟨q, hq, he⟩
      obtain ⟨n, hn⟩ := List.mem_iff_getElem?.1 hq
      have hlt : n < (sk2 sp qH A s).hist.length := by
        by_contra hc
        rw [List.getElem?_eq_none (by omega)] at hn
        cases hn
      have hl : (sk2 sp qH A s).hist.length ≤ qH := run_hist_length qH _ _ _ [] none (Nat.zero_le _)
      refine ⟨⟨n, by omega⟩, ?_⟩
      show (match (sk2 sp qH A s).hist[n]? with
        | some q => (extractSS sp.salt q).getD default
        | none => default) = sp.ss s.x
      rw [hn]
      simp [he]
    calc Pr (fun s : SkSample Xs K0 Zx T Key Ω =>
          ∃ q ∈ (sk2 sp qH A s).hist, extractSS sp.salt q = some (sp.ss s.x))
        ≤ ∑ i, Pr (fun s => (∃ q ∈ (sk2 sp qH A s).hist, extractSS sp.salt q = some (sp.ss s.x)) ∧
            Pi i s) := Pr_le_sum_cover _ _ hcov
      _ ≤ ∑ i, Pr (Pi i) := Finset.sum_le_sum fun i _ => Pr_mono fun s hs => hs.2
      _ = qH * Pr (fun p : SkSample Xs K0 Zx T Key Ω × Fin qH => Pi p.2 p.1) := by
          rw [Pr_index (n := qH) (fun s i => Pi i s)]
          have : (qH : ℝ) ≠ 0 := by exact_mod_cast hpos.ne'
          field_simp
      _ = qH * advPred sp qH A := by
          congr 1
          let e : SkSample Xs K0 Zx T Key Ω × Fin qH ≃
              (Xs × SkCoins K0 Zx T Key Ω × Fin qH) × Bool :=
            { toFun := fun p => ((p.1.x, coins p.1, p.2), p.1.b)
              invFun := fun y => (⟨y.1.1, y.1.2.1.R, y.1.2.1.F, y.1.2.1.k, y.2, y.1.2.1.ω⟩, y.1.2.2)
              left_inv := fun _ => rfl
              right_inv := fun _ => rfl }
          unfold advPred
          rw [← Pr_fst (T := Bool) (fun y : Xs × SkCoins K0 Zx T Key Ω × Fin qH =>
            skPred sp qH A (sp.pub y.1) y.2.1 y.2.2 = sp.ss y.1), ← Pr_equiv e]
          rfl

omit [Nonempty Xs] [Nonempty Ω] [Inhabited Zx] in
/-- Querying under `HS*` without its Extract point is guessing a random value. -/
theorem guess_le (A : SkAdv Pub K0 Zx T Key Ω) :
    Pr (fun s : SkSample Xs K0 Zx T Key Ω =>
      (sp.salt, Sum.inl ((skChoice sp A s).1, sp.ss s.x)) ∉ (sk2 sp qH A s).hist ∧
        ∃ t, (skHS sp A s, Sum.inr t) ∈ (sk2 sp qH A s).hist) ≤ qH / Fintype.card Key := by
  let pt : SkSample Xs K0 Zx T Key Ω → RDom K0 Zx T Key := fun s =>
    (sp.salt, Sum.inl ((skChoice sp A s).1, sp.ss s.x))
  let set : SkSample Xs K0 Zx T Key Ω → Key → SkSample Xs K0 Zx T Key Ω := fun s v =>
    { s with R := Function.update s.R (pt s) v }
  let expKey : RDom K0 Zx T Key → Option Key := fun q => Sum.elim (fun _ => none) (fun _ => some q.1) q.2
  refine Pr_lens_le (fun s => s.R (pt s)) set
    (fun s v => by
      show Function.update s.R (pt s) v (pt s) = v
      exact Function.update_self _ _ _)
    (fun s v w => congrArg (fun R' => { s with R := R' })
      (show Function.update (Function.update s.R (pt s) v) (pt s) w =
          Function.update s.R (pt s) w by rw [Function.update_idem]))
    (fun s => (congrArg (fun R' => { s with R := R' })
      (Function.update_eq_self (pt s) s.R)).trans rfl)
    default (fun s => ((sk2 sp qH A s).hist.filterMap expKey).toFinset) qH
    (fun s => (card_filterMap_toFinset_le expKey _).trans
      (run_hist_length qH _ _ _ [] none (Nat.zero_le _))) _ ?_
  rintro s ⟨hn, t, ht⟩
  have hh : (sk2 sp qH A (set s default)).hist = (sk2 sp qH A s).hist :=
    congrArg Out.hist (run_congr qH (fun _ q => s.R q) (fun e : Empty => e.elim)
      (fun _ q => Function.update s.R (pt s) default q) (fun e : Empty => e.elim)
      (A.prog (sp.pub s.x) s.k (opensAt s.F (skChoice sp A s).2) s.ω) [] none
      (fun h' q hq => by
        have hqm : q ∈ (sk2 sp qH A s).hist :=
          hq.subset (List.mem_append_right _ (List.mem_singleton_self q))
        have hne : q ≠ pt s := fun he => hn (by subst he; exact hqm)
        exact (Function.update_of_ne hne _ _).symm)
      (fun c _ _ => c.elim))
  show s.R (pt s) ∈ ((sk2 sp qH A (set s default)).hist.filterMap expKey).toFinset
  rw [hh, List.mem_toFinset, List.mem_filterMap]
  exact ⟨_, ht, rfl⟩

/-- **Split-key pseudorandomness of HKDF-Extract(salt, K ‖ ss) with the ML-KEM half chosen by the
adversary**, in the random-oracle model for HMAC: for every adversary, every other Derive-Secret
of the same handshake secret opened,
`Adv ≤ qH · Pr[skPred A computes ss x from pub x] + qH / |Key|`. -/
theorem sk_le (A : SkAdv Pub K0 Zx T Key Ω) :
    advSk sp qH A ≤ qH * advPred sp qH A + qH / Fintype.card Key := by
  have h1 := sk_le_bad sp qH A
  have h2 : Pr (skBad sp qH A) ≤
      Pr (fun s : SkSample Xs K0 Zx T Key Ω =>
        ∃ q ∈ (sk2 sp qH A s).hist, extractSS sp.salt q = some (sp.ss s.x)) +
      Pr (fun s : SkSample Xs K0 Zx T Key Ω =>
        (sp.salt, Sum.inl ((skChoice sp A s).1, sp.ss s.x)) ∉ (sk2 sp qH A s).hist ∧
          ∃ t, (skHS sp A s, Sum.inr t) ∈ (sk2 sp qH A s).hist) := by
    refine (Pr_mono fun s hs => ?_).trans (Pr_or_le _ _)
    by_cases hm : (sp.salt, Sum.inl ((skChoice sp A s).1, sp.ss s.x)) ∈ (sk2 sp qH A s).hist
    · exact Or.inl ⟨_, hm, by simp [extractSS]⟩
    · exact Or.inr ⟨hm, hs⟩
  have h3 := extract_le sp qH A
  have h4 := guess_le sp qH A
  linarith

end Probabilities2

end PqTlsnGames
