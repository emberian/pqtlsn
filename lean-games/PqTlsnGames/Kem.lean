import PqTlsnGames.Oracle

/-!
# IND-1CCA of the transcript-bound KEM from IND-CPA of the PKE, in the random-oracle model

The KEM is the `T_RH` transform of Jiang, Ma and Zhang (Asiacrypt 2023, ePrint 2023/007, Fig. 2)
with the ciphertext entering the key derivation through a transcript map `tr`: encapsulation
draws `m`, encrypts it to `c`, and the key is `H(m, tr c)`; decapsulation of `c` returns
`H(Dec(sk, c), tr c)` with no re-encryption check. In TLS 1.3 `tr c` is
`ClientHello ‖ ServerHello(c)` and `H` is the key schedule over the shared secret and the
transcript hash. The decryption is total (K-PKE never rejects), so `T_H` and `T_RH` coincide.

`ind1cca_le` proves, for every adversary program making one decapsulation query and at most `qH`
random-oracle queries,

  `Adv^{IND-1CCA}(A) ≤ 2 (qH + 1) · Adv^{IND-CPA}(reduction A) + qH (qH + 1) / |M|`

when `tr` is injective. This is JMZ23 Theorem 4.1's IND-CPA bound with the second term halved
(the reduction's success is computed exactly instead of bounded through `|Pr[b'=b | BAD] − 1/2|
≤ 1/2`); `ind1cca_le_jmz23` restates the published form. The hops:

1. `g0_g1`: replacing the real challenge key `H(m*, tr c*)` by a uniform key changes the winning
   probability by at most the probability that the adversary queries `H` at `(m*, tr c*)`. The
   decapsulation oracle never evaluates `H` there (`decap_binding`, which uses injectivity of `tr`
   and nothing else); this is the step that fails for the unbound KEM.
2. `g1_g2`: the reduction answers the decapsulation query with a fresh `k̄` and guesses which
   hash query (or none) hits the decapsulated point, answering that query and its repeats with
   `k̄`. A correct guess reproduces the real run exactly (`sim_eq_g1`), and the map between the
   two sample spaces is injective, which costs the factor `qH + 1`.
3. `g2_cpa`: the reduction draws `m₀, m₁`, gets `c* = Enc(pk, m_b)`, runs the simulation and
   decides by which of `(m₀, tr c*)`, `(m₁, tr c*)` the adversary queried; the other message is
   independent of the adversary's view, so it is queried with probability at most `qH / |M|`.

The random oracle is a uniformly drawn function on the finite domain `M × T`, drawn by the
game; the reduction's oracle is a stateful implementation (`progHash`). The QROM version (JMZ23
Theorem 4.2) is not proved here.
-/

namespace PqTlsnGames

/-- A public-key encryption scheme whose key generation and encryption coins are drawn
uniformly (FIPS 203 K-PKE takes 32-byte seeds `d` and `r`). Decryption is total. -/
structure Pke (Rk Re PK SK M C : Type) where
  keygen : Rk → PK × SK
  enc : PK → M → Re → C
  dec : SK → C → M

/-- An IND-CPA adversary with coins `Ω`: it chooses two messages from the public key and
guesses which one the challenge encrypts. -/
structure CpaAdv (PK M C Ω : Type) where
  choose : PK → Ω → M × M
  guess : PK → C → Ω → Bool

/-- The IND-CPA sample: key-generation coins, encryption coins, challenge bit, adversary coins. -/
structure CpaSample (Rk Re Ω : Type) where
  rk : Rk
  re : Re
  b : Bool
  ω : Ω

/-- The IND-1CCA sample: key-generation coins, challenge message, encryption coins, the random
oracle, the uniform key, the challenge bit and the adversary's coins. -/
structure Sample (Rk M Re T K Ω : Type) where
  rk : Rk
  m : M
  re : Re
  H : M × T → K
  k : K
  b : Bool
  ω : Ω

/-- The reduction's coins. -/
structure RedCoins (M T K Ω : Type) (n : ℕ) where
  m0 : M
  m1 : M
  i : Fin (n + 1)
  kbar : K
  k : K
  H : M × T → K
  ω : Ω
  coin : Bool

section Instances
variable {Rk Re M T K Ω : Type} {n : ℕ}

def CpaSample.equiv : CpaSample Rk Re Ω ≃ Rk × Re × Bool × Ω where
  toFun x := (x.rk, x.re, x.b, x.ω)
  invFun y := ⟨y.1, y.2.1, y.2.2.1, y.2.2.2⟩
  left_inv _ := rfl
  right_inv _ := rfl

def Sample.equiv : Sample Rk M Re T K Ω ≃ Rk × M × Re × (M × T → K) × K × Bool × Ω where
  toFun s := (s.rk, s.m, s.re, s.H, s.k, s.b, s.ω)
  invFun y := ⟨y.1, y.2.1, y.2.2.1, y.2.2.2.1, y.2.2.2.2.1, y.2.2.2.2.2.1, y.2.2.2.2.2.2⟩
  left_inv _ := rfl
  right_inv _ := rfl

def RedCoins.equiv : RedCoins M T K Ω n ≃ M × M × Fin (n + 1) × K × K × (M × T → K) × Ω × Bool where
  toFun x := (x.m0, x.m1, x.i, x.kbar, x.k, x.H, x.ω, x.coin)
  invFun y := ⟨y.1, y.2.1, y.2.2.1, y.2.2.2.1, y.2.2.2.2.1, y.2.2.2.2.2.1, y.2.2.2.2.2.2.1,
    y.2.2.2.2.2.2.2⟩
  left_inv _ := rfl
  right_inv _ := rfl

variable [Fintype Rk] [Fintype Re] [Fintype M] [Fintype T] [Fintype K] [Fintype Ω]
  [DecidableEq M] [DecidableEq T]

noncomputable instance : Fintype (CpaSample Rk Re Ω) := Fintype.ofEquiv _ CpaSample.equiv.symm
noncomputable instance : Fintype (Sample Rk M Re T K Ω) := Fintype.ofEquiv _ Sample.equiv.symm
noncomputable instance : Fintype (RedCoins M T K Ω n) := Fintype.ofEquiv _ RedCoins.equiv.symm

variable [Nonempty Rk] [Nonempty Re] [Nonempty M] [Nonempty K] [Nonempty Ω]

instance : Nonempty (CpaSample Rk Re Ω) := CpaSample.equiv.nonempty
instance : Nonempty (Sample Rk M Re T K Ω) := Sample.equiv.nonempty
instance : Nonempty (RedCoins M T K Ω n) := RedCoins.equiv.nonempty

end Instances

variable {Rk Re PK SK M C T K Ω : Type}

section Cpa
variable [Fintype Rk] [Fintype Re]

/-- The IND-CPA game is won when the guess equals the challenge bit (`b = true` encrypts the
second message). -/
def cpaWin {Ωd : Type} (P : Pke Rk Re PK SK M C) (D : CpaAdv PK M C Ωd) (x : CpaSample Rk Re Ωd) :
    Prop :=
  D.guess (P.keygen x.rk).1
    (P.enc (P.keygen x.rk).1
      (if x.b then (D.choose (P.keygen x.rk).1 x.ω).2 else (D.choose (P.keygen x.rk).1 x.ω).1)
      x.re) x.ω = x.b

/-- IND-CPA advantage `|Pr[b' = b] − 1/2|`. -/
noncomputable def advCpa {Ωd : Type} [Fintype Ωd] (P : Pke Rk Re PK SK M C) (D : CpaAdv PK M C Ωd) :
    ℝ :=
  |Pr (cpaWin P D) - 1 / 2|

end Cpa

section Kem
variable [DecidableEq M] [DecidableEq C] [DecidableEq T] [Inhabited K]
variable (P : Pke Rk Re PK SK M C) (tr : C → T) (qH : ℕ)

/-- An IND-1CCA adversary: from the public key, the challenge ciphertext, a key and its coins,
an oracle program with random-oracle domain `M × T` returning its guess. -/
abbrev CcaAdv (PK C M T K Ω : Type) := PK → C → K → Ω → Prog (M × T) C K Bool

namespace Sample
variable (s : Sample Rk M Re T K Ω)
def pk : PK := (P.keygen s.rk).1
def sk : SK := (P.keygen s.rk).2
def ct : C := P.enc (s.pk P) s.m s.re
/-- The challenge point `(m*, tr c*)` of the random oracle. -/
def pstar : M × T := (s.m, tr (s.ct P))
end Sample

/-- The decapsulation oracle of the transcript-bound KEM: `H(Dec(sk, c), tr c)`, no
re-encryption; the challenge ciphertext itself is refused (answered `default`). -/
def decapOracle (H : M × T → K) (sk : SK) (cstar c : C) : K :=
  if c = cstar then default else H (P.dec sk c, tr c)

/-- **The binding hop.** Reprogramming the random oracle at the challenge point does not change
any answer of the decapsulation oracle, for any ciphertext, when `tr` is injective. -/
theorem decap_binding (htr : Function.Injective tr) (H : M × T → K) (rk : Rk) (m : M) (re : Re)
    (v : K) (c : C) :
    decapOracle P tr (Function.update H (m, tr (P.enc (P.keygen rk).1 m re)) v) (P.keygen rk).2
        (P.enc (P.keygen rk).1 m re) c =
      decapOracle P tr H (P.keygen rk).2 (P.enc (P.keygen rk).1 m re) c := by
  unfold decapOracle
  split
  · rfl
  · next hc =>
    rw [Function.update_of_ne]
    intro h
    exact hc (htr (Prod.mk.inj h).2)

/-- The binding hop at one ciphertext, without injectivity: the reprogrammed point is never
evaluated unless `c` is a different ciphertext with the same transcript. -/
theorem decap_binding_at (H : M × T → K) (sk : SK) (m : M) (cstar c : C) (v : K)
    (hc : ¬(c ≠ cstar ∧ tr c = tr cstar)) :
    decapOracle P tr (Function.update H (m, tr cstar) v) sk cstar c = decapOracle P tr H sk cstar c := by
  unfold decapOracle
  split
  · rfl
  · next hne =>
    rw [Function.update_of_ne]
    intro h
    exact hc ⟨hne, (Prod.mk.inj h).2⟩

variable {qH}

/-- The run of the adversary with the real oracles, given the key it is handed. -/
def realRun (A : CcaAdv PK C M T K Ω) (kch : K) (s : Sample Rk M Re T K Ω) : Out (M × T) C Bool :=
  run qH (fun _ x => s.H x) (decapOracle P tr s.H (s.sk P) (s.ct P)) (A (s.pk P) (s.ct P) kch s.ω)
    [] none

variable (qH)

/-- The IND-1CCA game `G0`: the adversary gets the real key `H(m*, tr c*)` when `b = false` and
a uniform key when `b = true`, and wins by guessing `b`. -/
def cca1Win (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω) : Prop :=
  (realRun P tr (qH := qH) A (if s.b then s.k else s.H (s.pstar P tr)) s).val = s.b

/-- IND-1CCA advantage `|Pr[b' = b] − 1/2|`. -/
noncomputable def advCca1 [Fintype Rk] [Fintype Re] [Fintype M] [Fintype T] [Fintype K]
    [Fintype Ω] (A : CcaAdv PK C M T K Ω) : ℝ :=
  |Pr (cca1Win P tr qH A) - 1 / 2|

/-! ### Game `G1`: the challenge key is uniform whatever `b` is -/

/-- The run in `G1`. -/
def g1Run (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω) : Out (M × T) C Bool :=
  realRun P tr (qH := qH) A s.k s

/-- The adversary queries the random oracle at some point `(m*, ·)` in `G1` (this contains the
query at the challenge point `(m*, tr c*)`). -/
def Q1 (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω) : Prop :=
  s.m ∈ (g1Run P tr qH A s).hist.map Prod.fst

/-- The decapsulation query of `G1` is a different ciphertext with the challenge transcript: a
collision of `tr`, found by running the adversary. Impossible when `tr` is injective. -/
def Col (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω) : Prop :=
  ∃ c, (g1Run P tr qH A s).dec = some c ∧ c ≠ s.ct P ∧ tr c = tr (s.ct P)

theorem pstar_mem_Q1 (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω)
    (h : s.pstar P tr ∈ (g1Run P tr qH A s).hist) : Q1 P tr qH A s :=
  List.mem_map.2 ⟨_, h, rfl⟩

/-- The reprogramming involution of hop 1: when `b = false`, swap `H(m*, tr c*)` and the uniform
key. -/
def swap1 (s : Sample Rk M Re T K Ω) : Sample Rk M Re T K Ω :=
  if s.b then s else { s with H := Function.update s.H (s.pstar P tr) s.k, k := s.H (s.pstar P tr) }

omit [DecidableEq C] [Inhabited K] in
theorem swap1_involutive :
    Function.Involutive (swap1 P tr (Rk := Rk) (Re := Re) (K := K) (Ω := Ω)) := by
  intro s
  obtain ⟨rk, m, re, H, k, b, ω⟩ := s
  cases b
  · simp only [swap1, Bool.false_eq_true, ↓reduceIte, Sample.pstar, Sample.ct, Sample.pk,
      Function.update_self, Function.update_idem, Function.update_eq_self]
  · rfl

/-- Reprogramming the random oracle at the challenge point does not change a run that never
queries it (the decapsulation oracle never does, by `decap_binding`). -/
theorem realRun_reprogram (A : CcaAdv PK C M T K Ω)
    (s : Sample Rk M Re T K Ω) (v kch k' : K)
    (hq : s.pstar P tr ∉ (realRun P tr (qH := qH) A kch s).hist)
    (hcol : ∀ c, (realRun P tr (qH := qH) A kch s).dec = some c → ¬(c ≠ s.ct P ∧ tr c = tr (s.ct P))) :
    realRun P tr (qH := qH) A kch { s with H := Function.update s.H (s.pstar P tr) v, k := k' } =
      realRun P tr (qH := qH) A kch s := by
  show run qH (fun _ x => Function.update s.H (s.pstar P tr) v x)
      (decapOracle P tr (Function.update s.H (s.pstar P tr) v) (s.sk P) (s.ct P))
      (A (s.pk P) (s.ct P) kch s.ω) [] none = realRun P tr (qH := qH) A kch s
  apply run_congr
  · intro h' x hx
    have hxm : x ∈ (realRun P tr (qH := qH) A kch s).hist :=
      hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
    have hne : x ≠ s.pstar P tr := fun he => hq (he ▸ hxm)
    simp only [Function.update_of_ne hne]
  · intro c _ hc
    exact (decap_binding_at P tr s.H (s.sk P) s.m (s.ct P) c v (hcol c hc)).symm

section Probabilities
variable [Fintype Rk] [Fintype Re] [Fintype M] [Fintype T] [Fintype K] [Fintype Ω]
  [Nonempty Rk] [Nonempty Re] [Nonempty M] [Nonempty Ω]

/-- In `G1` the bit is independent of the adversary's view. -/
theorem g1_half (A : CcaAdv PK C M T K Ω) :
    Pr (fun s => (g1Run P tr qH A s).val = s.b) = 1 / 2 := by
  let σ : Sample Rk M Re T K Ω → Sample Rk M Re T K Ω := fun s => { s with b := !s.b }
  have hσ : Function.Involutive σ := fun s => by simp [σ]
  have h := Pr_half_of_involution σ hσ (fun _ => True) (fun s => (g1Run P tr qH A s).val = s.b)
    (fun _ => Iff.rfl) (fun s => by
      change (g1Run P tr qH A s).val = !s.b ↔ ¬(g1Run P tr qH A s).val = s.b
      cases (g1Run P tr qH A s).val <;> cases s.b <;> simp)
  simp only [true_and] at h
  rw [h, Pr_true]

omit [Nonempty Rk] [Nonempty Re] [Nonempty M] [Nonempty Ω] in
/-- **Hop 1** (`G0` to `G1`): the games differ only when the adversary queries the challenge
point. -/
theorem g0_g1 (A : CcaAdv PK C M T K Ω) :
    |Pr (cca1Win P tr qH A) - Pr (fun s => (g1Run P tr qH A s).val = s.b)| ≤
      Pr (fun s => Q1 P tr qH A s ∨ Col P tr qH A s) := by
  rw [← Pr_equiv (swap1_involutive P tr).toPerm (cca1Win P tr qH A)]
  apply abs_Pr_sub_le
  intro s hq
  simp only [Function.Involutive.coe_toPerm]
  obtain ⟨rk, m, re, H, k, b, ω⟩ := s
  cases b
  · let s : Sample Rk M Re T K Ω := ⟨rk, m, re, H, k, false, ω⟩
    show (realRun P tr (qH := qH) A (Function.update H (s.pstar P tr) k (s.pstar P tr))
        { s with H := Function.update s.H (s.pstar P tr) k, k := H (s.pstar P tr) }).val = false ↔
      (realRun P tr (qH := qH) A k s).val = false
    rw [Function.update_self, realRun_reprogram P tr qH A s k k _
      (fun h => hq (Or.inl (pstar_mem_Q1 P tr qH A s h)))
      (fun c hc hcc => hq (Or.inr ⟨c, hc, hcc⟩))]
  · exact Iff.rfl

omit [Nonempty Rk] [Nonempty Re] [Nonempty M] [Nonempty Ω] in
/-- The coupling of hop 1 as an equality of runs: unless the adversary queries `(m*, ·)` or
finds a transcript collision, `G0` on the swapped sample runs exactly as `G1`. -/
theorem g0_run_eq (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω)
    (h : ¬(Q1 P tr qH A s ∨ Col P tr qH A s)) :
    realRun P tr (qH := qH) A
      (if (swap1 P tr s).b then (swap1 P tr s).k else (swap1 P tr s).H ((swap1 P tr s).pstar P tr))
      (swap1 P tr s) = g1Run P tr qH A s := by
  obtain ⟨rk, m, re, H, k, b, ω⟩ := s
  cases b
  · let s : Sample Rk M Re T K Ω := ⟨rk, m, re, H, k, false, ω⟩
    show realRun P tr (qH := qH) A (Function.update H (s.pstar P tr) k (s.pstar P tr))
        { s with H := Function.update s.H (s.pstar P tr) k, k := H (s.pstar P tr) } =
      realRun P tr (qH := qH) A k s
    rw [Function.update_self, realRun_reprogram P tr qH A s k k _
      (fun h' => h (Or.inl (pstar_mem_Q1 P tr qH A s h')))
      (fun c hc hcc => h (Or.inr ⟨c, hc, hcc⟩))]
  · rfl

/-- Hops 0 and 1 together: the IND-1CCA advantage is at most the probability that the adversary
queries the challenge point in `G1`. -/
theorem adv_le_Q1 (A : CcaAdv PK C M T K Ω) :
    advCca1 P tr qH A ≤ Pr (Q1 P tr qH A) + Pr (Col P tr qH A) := by
  have h := g0_g1 P tr qH A
  rw [g1_half] at h
  exact h.trans (Pr_or_le _ _)

theorem Col_zero (htr : Function.Injective tr) (A : CcaAdv PK C M T K Ω) :
    Pr (Col P tr qH A) = 0 := by
  rw [Pr_congr (E := Col P tr qH A) (F := fun _ => False) (fun s => by
    simp only [iff_false]; rintro ⟨c, _, hne, heq⟩; exact hne (htr heq))]
  simp [Pr]

end Probabilities

/-! ### Game `G2`: the reduction's simulation, with a guessed index -/

/-- The reduction's random oracle: the `i`-th hash query and every later query at the same point
are answered `k̄`, every other query `H x`. -/
def progHash {X : Type} [DecidableEq X] (H : X → K) (kbar : K) (i : ℕ) (h : List X) (x : X) : K :=
  if (h ++ [x])[i]? = some x then kbar else H x

/-- The run of the adversary inside the reduction: no secret key; the decapsulation query is
answered `k̄`. -/
def simRun (A : CcaAdv PK C M T K Ω) (pk : PK) (c : C) (k : K) (ω : Ω) (H : M × T → K) (kbar : K)
    (i : ℕ) : Out (M × T) C Bool :=
  run qH (progHash H kbar i) (fun c' => if c' = c then default else kbar) (A pk c k ω) [] none

/-- The adversary queries the challenge point in `G2`. -/
def Q2 (A : CcaAdv PK C M T K Ω) (x : (Sample Rk M Re T K Ω × K) × Fin (qH + 1)) : Prop :=
  x.1.1.m ∈ List.map Prod.fst
    (simRun qH A (x.1.1.pk P) (x.1.1.ct P) x.1.1.k x.1.1.ω x.1.1.H x.1.2 x.2).hist

/-- The point the decapsulation query evaluates the random oracle at in `G1`, if any. -/
def decPoint (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω) : Option (M × T) :=
  match (g1Run P tr qH A s).dec with
  | none => none
  | some c => if c = s.ct P then none else some (P.dec (s.sk P) c, tr c)

/-- The guess `i` is right: `i` is the index of the first hash query at the decapsulated point,
or `qH` if there is none. -/
def Good (A : CcaAdv PK C M T K Ω) (i : Fin (qH + 1)) (s : Sample Rk M Re T K Ω) : Prop :=
  match decPoint P tr qH A s with
  | none => i.val = qH
  | some p =>
    if p ∈ (g1Run P tr qH A s).hist then (g1Run P tr qH A s).hist.idxOf p = i.val
    else i.val = qH

/-- The map from `G1` samples to `G2` samples: move `H(p)` to `k̄` and put the old `k̄` at `p`. -/
def phi (A : CcaAdv PK C M T K Ω) (x : Sample Rk M Re T K Ω × K) : Sample Rk M Re T K Ω × K :=
  match decPoint P tr qH A x.1 with
  | none => x
  | some p => ({ x.1 with H := Function.update x.1.H p x.2 }, x.1.H p)

omit [DecidableEq M] [DecidableEq T] in
theorem hist_length (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω) :
    (g1Run P tr qH A s).hist.length ≤ qH :=
  run_hist_length qH _ _ _ [] none (Nat.zero_le _)

theorem prefix_getElem?_some {X : Type} {l₁ l₂ : List X} (hp : l₁ <+: l₂) {i : ℕ} {y : X}
    (h : l₁[i]? = some y) : l₂[i]? = some y := by
  obtain ⟨t, rfl⟩ := hp
  have hi : i < l₁.length := by
    by_contra hc
    rw [List.getElem?_eq_none (by omega)] at h
    cases h
  rw [List.getElem?_append_left hi]
  exact h

theorem idxOf_le_of_prefix {X : Type} [DecidableEq X] {l h' : List X} {p : X}
    (hp : h' ++ [p] <+: l) : l.idxOf p ≤ h'.length := by
  obtain ⟨t, rfl⟩ := hp
  rw [List.append_assoc]
  by_cases hm : p ∈ h'
  · rw [List.idxOf_append_of_mem hm]
    exact List.idxOf_le_length
  · rw [List.idxOf_append_of_notMem hm]
    simp

/-- **A correct guess reproduces the real run.** -/
theorem sim_eq_g1 (A : CcaAdv PK C M T K Ω) (i : Fin (qH + 1)) (x : Sample Rk M Re T K Ω × K)
    (hg : Good P tr qH A i x.1) :
    simRun qH A (x.1.pk P) (x.1.ct P) x.1.k x.1.ω (phi P tr qH A x).1.H (phi P tr qH A x).2 i =
      g1Run P tr qH A x.1 := by
  obtain ⟨s, kbar⟩ := x
  have hlen := hist_length P tr qH A s
  have hRdef : g1Run P tr qH A s = run qH (fun _ x => s.H x)
      (decapOracle P tr s.H (s.sk P) (s.ct P)) (A (s.pk P) (s.ct P) s.k s.ω) [] none := rfl
  unfold Good decPoint at hg
  unfold phi decPoint simRun
  dsimp only
  rcases hdec : (g1Run P tr qH A s).dec with _ | cbar
  · -- no decapsulation query: the guess is `qH`, and no query reaches index `qH`
    simp only [hdec] at hg ⊢
    rw [hRdef]
    apply run_congr
    · intro h' x hx
      rw [← hRdef] at hx
      have hl : (h' ++ [x]).length ≤ qH := (hx.length_le).trans hlen
      unfold progHash
      rw [List.getElem?_eq_none (by omega)]
      simp
    · intro c _ hc
      rw [← hRdef, hdec] at hc
      cases hc
  · simp only [hdec] at hg ⊢
    by_cases hcs : cbar = s.ct P
    · -- the challenge ciphertext was queried: refused in both runs
      simp only [hcs, ↓reduceIte] at hg ⊢
      rw [hRdef]
      apply run_congr
      · intro h' x hx
        rw [← hRdef] at hx
        have hl : (h' ++ [x]).length ≤ qH := (hx.length_le).trans hlen
        unfold progHash
        rw [List.getElem?_eq_none (by omega)]
        simp
      · intro c _ hc
        rw [← hRdef, hdec] at hc
        cases hc
        simp [decapOracle, hcs]
    · simp only [hcs, ↓reduceIte] at hg ⊢
      generalize hp : (P.dec (s.sk P) cbar, tr cbar) = p at hg ⊢
      rw [hRdef]
      apply run_congr
      · intro h' x hx
        rw [← hRdef] at hx
        have hxm : x ∈ (g1Run P tr qH A s).hist :=
          hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
        unfold progHash
        by_cases hpm : p ∈ (g1Run P tr qH A s).hist
        · simp only [hpm, ↓reduceIte] at hg
          by_cases hxp : x = p
          · subst hxp
            have hle := idxOf_le_of_prefix hx
            have hget : (g1Run P tr qH A s).hist[(g1Run P tr qH A s).hist.idxOf x]? = some x :=
              List.getElem?_idxOf hpm
            obtain ⟨t, ht⟩ := hx
            have hlt : (g1Run P tr qH A s).hist.idxOf x < (h' ++ [x]).length := by
              rw [List.length_append, List.length_singleton]; omega
            have : (h' ++ [x])[(i : ℕ)]? = some x := by
              rw [← hg, ← hget]
              generalize (g1Run P tr qH A s).hist.idxOf x = j at hlt ⊢
              rw [← ht, List.getElem?_append_left hlt]
            simp only [this, ↓reduceIte]
          · have hns : (h' ++ [x])[(i : ℕ)]? ≠ some x := by
              intro hsome
              have h2 := prefix_getElem?_some hx hsome
              rw [← hg, List.getElem?_idxOf hpm] at h2
              exact hxp (Option.some.inj h2).symm
            simp only [hns, ↓reduceIte, Function.update_of_ne hxp]
        · simp only [hpm, ↓reduceIte] at hg
          have hl : (h' ++ [x]).length ≤ qH := (hx.length_le).trans hlen
          have hxp : x ≠ p := fun he => hpm (he ▸ hxm)
          rw [List.getElem?_eq_none (by omega)]
          simp [Function.update_of_ne hxp]
      · intro c _ hc
        rw [← hRdef, hdec] at hc
        cases hc
        simp [decapOracle, hcs, hp]

theorem phi_fst_fields (A : CcaAdv PK C M T K Ω) (x : Sample Rk M Re T K Ω × K) :
    (phi P tr qH A x).1.rk = x.1.rk ∧ (phi P tr qH A x).1.m = x.1.m ∧
      (phi P tr qH A x).1.re = x.1.re ∧ (phi P tr qH A x).1.k = x.1.k ∧
      (phi P tr qH A x).1.b = x.1.b ∧ (phi P tr qH A x).1.ω = x.1.ω := by
  unfold phi
  split <;> simp

/-- `phi` is injective on samples where the guess `i` is right. -/
theorem phi_injOn (A : CcaAdv PK C M T K Ω) (i : Fin (qH + 1)) (x y : Sample Rk M Re T K Ω × K)
    (hx : Good P tr qH A i x.1) (hy : Good P tr qH A i y.1) (hxy : phi P tr qH A x = phi P tr qH A y) :
    x = y := by
  obtain ⟨hrk, hm, hre, hk, hb, hω⟩ := phi_fst_fields P tr qH A x
  obtain ⟨hrk', hm', hre', hk', hb', hω'⟩ := phi_fst_fields P tr qH A y
  have hpk : x.1.pk P = y.1.pk P := by
    unfold Sample.pk; rw [← hrk, ← hrk', hxy]
  have hsk : x.1.sk P = y.1.sk P := by
    unfold Sample.sk; rw [← hrk, ← hrk', hxy]
  have hct : x.1.ct P = y.1.ct P := by
    unfold Sample.ct; rw [hpk, ← hm, ← hm', ← hre, ← hre', hxy]
  have hkk : x.1.k = y.1.k := by rw [← hk, ← hk', hxy]
  have hωω : x.1.ω = y.1.ω := by rw [← hω, ← hω', hxy]
  have hrun : g1Run P tr qH A x.1 = g1Run P tr qH A y.1 := by
    rw [← sim_eq_g1 P tr qH A i x hx, ← sim_eq_g1 P tr qH A i y hy, hxy, hpk, hct, hkk, hωω]
  have hdp : decPoint P tr qH A x.1 = decPoint P tr qH A y.1 := by
    unfold decPoint; rw [hrun, hct, hsk]
  obtain ⟨s, kb⟩ := x
  obtain ⟨s', kb'⟩ := y
  unfold phi at hxy
  dsimp only at hxy hdp
  rw [hdp] at hxy
  rcases hd : decPoint P tr qH A s' with _ | p
  · rw [hd] at hxy; exact hxy
  · rw [hd] at hxy
    simp only [Prod.mk.injEq] at hxy
    obtain ⟨h1, h2⟩ := hxy
    have hH := congrArg Sample.H h1
    simp only at hH
    have hkb : kb = kb' := by
      have := congrFun hH p
      simpa using this
    have hHH : s.H = s'.H := by
      funext z
      by_cases hz : z = p
      · subst hz; exact h2
      · have := congrFun hH z
        simpa [Function.update_of_ne hz] using this
    have hs : s = s' := by
      cases s; cases s'
      simp only [Sample.mk.injEq] at h1 ⊢
      simp only at hHH
      exact ⟨h1.1, h1.2.1, h1.2.2.1, hHH, h1.2.2.2.2⟩
    rw [hs, hkb]

theorem good_cover (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω) :
    ∃ i, Good P tr qH A i s := by
  unfold Good
  rcases decPoint P tr qH A s with _ | p
  · exact ⟨Fin.last qH, rfl⟩
  · by_cases hp : p ∈ (g1Run P tr qH A s).hist
    · have hlt := List.idxOf_lt_length_of_mem hp
      have := hist_length P tr qH A s
      refine ⟨⟨(g1Run P tr qH A s).hist.idxOf p, by omega⟩, ?_⟩
      simp [hp]
    · exact ⟨Fin.last qH, by simp [hp]⟩

section Probabilities2
variable [Fintype Rk] [Fintype Re] [Fintype M] [Fintype T] [Fintype K] [Fintype Ω]

/-- **Hop 2** (`G1` to `G2`): guessing the index of the first hash query at the decapsulated
point costs a factor `qH + 1`. -/
theorem g1_g2 (A : CcaAdv PK C M T K Ω) :
    Pr (Q1 P tr qH A) ≤ (qH + 1) * Pr (Q2 P qH A) := by
  rw [← Pr_fst (T := K) (Q1 P tr qH A)]
  calc Pr (fun x : Sample Rk M Re T K Ω × K => Q1 P tr qH A x.1)
      ≤ ∑ i, Pr (fun x : Sample Rk M Re T K Ω × K => Q1 P tr qH A x.1 ∧ Good P tr qH A i x.1) :=
        Pr_le_sum_cover _ _ (fun x _ => good_cover P tr qH A x.1)
    _ ≤ ∑ i, Pr (fun x : Sample Rk M Re T K Ω × K => Q2 P qH A (x, i)) := by
        refine Finset.sum_le_sum fun i _ => ?_
        refine Pr_le_of_injective
          (fun x => ⟨phi P tr qH A x.1, ?_⟩) ?_
        · obtain ⟨hq, hg⟩ := x.2
          have hfields := phi_fst_fields P tr qH A x.1
          have hpk : (phi P tr qH A x.1).1.pk P = x.1.1.pk P := by
            unfold Sample.pk; rw [hfields.1]
          have hct : (phi P tr qH A x.1).1.ct P = x.1.1.ct P := by
            unfold Sample.ct; rw [hpk, hfields.2.1, hfields.2.2.1]
          unfold Q2
          dsimp only
          rw [hfields.2.1, hpk, hct, hfields.2.2.2.1, hfields.2.2.2.2.2, sim_eq_g1 P tr qH A i x.1 hg]
          exact hq
        · intro x y hxy
          have := phi_injOn P tr qH A i x.1 y.1 x.2.2 y.2.2 (congrArg Subtype.val hxy)
          exact Subtype.ext this
    _ = (qH + 1) * Pr (Q2 P qH A) := by
        rw [Pr_index (n := qH + 1) (fun (x : Sample Rk M Re T K Ω × K) (i : Fin (qH + 1)) =>
          Q2 P qH A (x, i))]
        push_cast
        have : ((qH : ℝ) + 1) ≠ 0 := by positivity
        field_simp

end Probabilities2

/-! ### The IND-CPA reduction -/

/-- **The reduction.** It chooses two uniform messages, runs the adversary on the challenge
ciphertext with the simulated oracles and its guessed index, and answers with the message whose
point `(m, tr c*)` the adversary queried, or a coin when that does not decide. -/
def reduction (A : CcaAdv PK C M T K Ω) : CpaAdv PK M C (RedCoins M T K Ω qH) where
  choose _ ρ := (ρ.m0, ρ.m1)
  guess pk c ρ :=
    let hist := (simRun qH A pk c ρ.k ρ.ω ρ.H ρ.kbar ρ.i).hist
    if ρ.m0 ∈ hist.map Prod.fst ∧ ρ.m1 ∉ hist.map Prod.fst then false
    else if ρ.m1 ∈ hist.map Prod.fst ∧ ρ.m0 ∉ hist.map Prod.fst then true
    else ρ.coin

/-- The reduction's sample space is `G2`'s sample space times the unused message and the coin. -/
def cpaEquiv : CpaSample Rk Re (RedCoins M T K Ω qH) ≃
    ((Sample Rk M Re T K Ω × K) × Fin (qH + 1)) × (M × Bool) where
  toFun x := (((⟨x.rk, if x.b then x.ω.m1 else x.ω.m0, x.re, x.ω.H, x.ω.k, x.b, x.ω.ω⟩, x.ω.kbar),
    x.ω.i), (if x.b then x.ω.m0 else x.ω.m1, x.ω.coin))
  invFun y := ⟨y.1.1.1.rk, y.1.1.1.re, y.1.1.1.b,
    ⟨if y.1.1.1.b then y.2.1 else y.1.1.1.m, if y.1.1.1.b then y.1.1.1.m else y.2.1, y.1.2, y.1.1.2,
      y.1.1.1.k, y.1.1.1.H, y.1.1.1.ω, y.2.2⟩⟩
  left_inv x := by
    obtain ⟨rk, re, b, ⟨m0, m1, i, kbar, k, H, ω, coin⟩⟩ := x
    cases b <;> rfl
  right_inv y := by
    obtain ⟨⟨⟨⟨rk, m, re, H, k, b, ω⟩, kbar⟩, i⟩, m', coin⟩ := y
    cases b <;> rfl

theorem decision_false (q0 q1 : Prop) [Decidable q0] [Decidable q1] (coin : Bool) :
    ((if q0 ∧ ¬q1 then false else if q1 ∧ ¬q0 then true else coin) = false) ↔
      (q0 ∧ ¬q1) ∨ ((q0 ↔ q1) ∧ coin = false) := by
  by_cases h0 : q0 <;> by_cases h1 : q1 <;> simp [h0, h1]

theorem decision_true (q0 q1 : Prop) [Decidable q0] [Decidable q1] (coin : Bool) :
    ((if q0 ∧ ¬q1 then false else if q1 ∧ ¬q0 then true else coin) = true) ↔
      (q1 ∧ ¬q0) ∨ ((q1 ↔ q0) ∧ coin = true) := by
  by_cases h0 : q0 <;> by_cases h1 : q1 <;> simp [h0, h1]

section Probabilities3
variable [Fintype Rk] [Fintype Re] [Fintype M] [Fintype T] [Fintype K] [Fintype Ω]
  [Nonempty Rk] [Nonempty Re] [Nonempty M] [Nonempty Ω]

/-- The hash history of the simulation inside the reduction. -/
def cpaHist (A : CcaAdv PK C M T K Ω) (x : CpaSample Rk Re (RedCoins M T K Ω qH)) :
    List (M × T) :=
  (simRun qH A (P.keygen x.rk).1 (P.enc (P.keygen x.rk).1 (if x.b then x.ω.m1 else x.ω.m0) x.re)
    x.ω.k x.ω.ω x.ω.H x.ω.kbar x.ω.i).hist

/-- **Hop 3** (`G2` to IND-CPA). -/
theorem g2_cpa (A : CcaAdv PK C M T K Ω) :
    Pr (Q2 P qH A) ≤ 2 * advCpa P (reduction qH A) + qH / Fintype.card M := by
  -- the challenge-message and other-message events of the reduction
  let cOf : CpaSample Rk Re (RedCoins M T K Ω qH) → C := fun x =>
    P.enc (P.keygen x.rk).1 (if x.b then x.ω.m1 else x.ω.m0) x.re
  let Q : CpaSample Rk Re (RedCoins M T K Ω qH) → Prop := fun x =>
    (if x.b then x.ω.m1 else x.ω.m0) ∈ (cpaHist P qH A x).map Prod.fst
  let B : CpaSample Rk Re (RedCoins M T K Ω qH) → Prop := fun x =>
    (if x.b then x.ω.m0 else x.ω.m1) ∈ (cpaHist P qH A x).map Prod.fst
  have hQ : Pr Q = Pr (Q2 P qH A) := by
    rw [← Pr_fst (T := M × Bool) (Q2 P qH A), ← Pr_equiv (cpaEquiv qH)]
    rfl
  have hB : Pr B ≤ qH / Fintype.card M := by
    let L : (Sample Rk M Re T K Ω × K) × Fin (qH + 1) → Finset M := fun y =>
      ((simRun qH A (y.1.1.pk P) (y.1.1.ct P) y.1.1.k y.1.1.ω y.1.1.H y.1.2 y.2).hist.map
        Prod.fst).toFinset
    have hL : ∀ y, (L y).card ≤ qH := fun y =>
      (List.toFinset_card_le _).trans (by
        rw [List.length_map]; exact run_hist_length qH _ _ _ [] none (Nat.zero_le _))
    have h1 : Pr B ≤ Pr (fun z : ((Sample Rk M Re T K Ω × K) × Fin (qH + 1)) × (M × Bool) =>
        z.2.1 ∈ L z.1) := by
      rw [← Pr_equiv (cpaEquiv qH)]
      refine Pr_mono fun x hx => ?_
      simp only [L, List.mem_toFinset]
      exact hx
    have h2 : Pr (fun z : ((Sample Rk M Re T K Ω × K) × Fin (qH + 1)) × (M × Bool) =>
        z.2.1 ∈ L z.1) = Pr (fun z : ((Sample Rk M Re T K Ω × K) × Fin (qH + 1)) × M =>
        z.2 ∈ L z.1) := by
      rw [← Pr_fst (T := Bool) (fun z : ((Sample Rk M Re T K Ω × K) × Fin (qH + 1)) × M =>
        z.2 ∈ L z.1),
        ← Pr_equiv (Equiv.prodAssoc ((Sample Rk M Re T K Ω × K) × Fin (qH + 1)) M Bool).symm]
      rfl
    rw [h2] at h1
    exact h1.trans (Pr_mem_le L qH hL)
  -- the reduction wins exactly when the queried message decides, or the coin is right
  have hwin : ∀ x, cpaWin P (reduction qH A) x ↔
      (Q x ∧ ¬B x) ∨ ((Q x ↔ B x) ∧ x.ω.coin = x.b) := by
    intro x
    unfold cpaWin reduction
    dsimp only [Q, B, cOf, cpaHist]
    cases x.b <;> simp only [Bool.false_eq_true, ↓reduceIte]
    · exact decision_false _ _ _
    · exact decision_true _ _ _
  -- the coin is independent of everything else
  let σ : CpaSample Rk Re (RedCoins M T K Ω qH) → CpaSample Rk Re (RedCoins M T K Ω qH) :=
    fun x => { x with ω := { x.ω with coin := !x.ω.coin } }
  have hσ : Function.Involutive σ := fun x => by simp [σ]
  have hcoin := Pr_half_of_involution σ hσ (fun x => Q x ↔ B x) (fun x => x.ω.coin = x.b)
    (fun _ => Iff.rfl) (fun x => by
      change (!x.ω.coin) = x.b ↔ ¬x.ω.coin = x.b
      cases x.ω.coin <;> cases x.b <;> simp)
  have hsplit : Pr (cpaWin P (reduction qH A)) =
      Pr (fun x => Q x ∧ ¬B x) + Pr (fun x => (Q x ↔ B x) ∧ x.ω.coin = x.b) := by
    rw [← Pr_split (cpaWin P (reduction qH A)) (fun x => ¬(Q x ↔ B x))]
    congr 1
    · apply Pr_congr; intro x; rw [hwin]; tauto
    · apply Pr_congr; intro x; rw [hwin]; tauto
  -- bookkeeping of the four cells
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
  have hadv : Pr (cpaWin P (reduction qH A)) - 1 / 2 ≤ advCpa P (reduction qH A) :=
    le_abs_self _
  have hnn := Pr_nonneg (fun x => B x ∧ ¬Q x)
  rw [← hQ]
  linarith

/-- **IND-1CCA of the transcript-bound KEM in the ROM, any transcript map**: the bound plus the
probability that the adversary's decapsulation query is a collision of `tr` with the challenge
(`Col`, the success of the collision finder that runs the adversary in `G1`). -/
theorem ind1cca_le_col (A : CcaAdv PK C M T K Ω) :
    advCca1 P tr qH A ≤ Pr (Col P tr qH A) +
      (2 * (qH + 1) * advCpa P (reduction qH A) + qH * (qH + 1) / Fintype.card M) := by
  have h1 := adv_le_Q1 P tr qH A
  have h2 := g1_g2 P tr qH A
  have h3 := g2_cpa P qH A
  have hq : (0 : ℝ) ≤ qH + 1 := by positivity
  have h4 : (qH + 1) * Pr (Q2 P qH A) ≤
      (qH + 1) * (2 * advCpa P (reduction qH A) + qH / Fintype.card M) :=
    mul_le_mul_of_nonneg_left h3 hq
  have h5 : ((qH : ℝ) + 1) * (2 * advCpa P (reduction qH A) + qH / Fintype.card M) =
      2 * (qH + 1) * advCpa P (reduction qH A) + qH * (qH + 1) / Fintype.card M := by ring
  linarith

/-- **IND-1CCA of the transcript-bound KEM in the ROM** (JMZ23 Theorem 4.1, IND-CPA form, with
the second term halved). For every adversary program, `tr` injective. -/
theorem ind1cca_le (htr : Function.Injective tr) (A : CcaAdv PK C M T K Ω) :
    advCca1 P tr qH A ≤
      2 * (qH + 1) * advCpa P (reduction qH A) + qH * (qH + 1) / Fintype.card M := by
  have := ind1cca_le_col P tr qH A
  rw [Col_zero P tr qH htr A, zero_add] at this
  exact this

/-- The bound as published (JMZ23 Theorem 4.1, second inequality):
`Adv^{IND-1CCA} ≤ 2 (qH + 1) Adv^{IND-CPA} + 2 qH (qH + 1) / |M|`. -/
theorem ind1cca_le_jmz23 (htr : Function.Injective tr) (A : CcaAdv PK C M T K Ω) :
    advCca1 P tr qH A ≤
      2 * (qH + 1) * advCpa P (reduction qH A) + 2 * qH * (qH + 1) / Fintype.card M := by
  refine (ind1cca_le P tr qH htr A).trans ?_
  have : (0 : ℝ) ≤ qH * (qH + 1) / Fintype.card M := by positivity
  have h2 : 2 * (qH : ℝ) * (qH + 1) / Fintype.card M = 2 * (qH * (qH + 1) / Fintype.card M) := by
    ring
  rw [h2]
  linarith

end Probabilities3

end Kem

end PqTlsnGames
