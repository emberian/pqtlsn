import PqTlsnGames.KPke

/-!
# The TLS 1.3 key derivation with two random oracles

ML-KEM encapsulation and the TLS 1.3 key schedule derive the traffic secret in two stages
(FIPS 203 Algorithm 17; RFC 8446 section 7.1):

* `(K, r) = G(m ‖ H(ek))`, `K` the 32-byte shared secret, `r` the encryption coins, `c = Enc(ek, m; r)`;
* `HS = HKDF-Extract(salt, K ‖ ss) = HMAC(salt, K ‖ ss)`, where `ss` is the X25519 shared secret
  for `X25519MLKEM768` and empty for the pure groups, and `salt = Derive-Secret(ES, "derived", "")`
  is a public constant;
* the traffic secret `Derive-Secret(HS, label, TH) = HKDF-Expand-Label(HS, label, TH, Hash.length)`, one
  HMAC call `HMAC(HS, HkdfLabel(label, TH) ‖ 0x01)`, where `TH = tr(c, aux)` is the transcript hash
  of `ClientHello ‖ ServerHello` (the ServerHello carries `c` and, for the hybrid, the server's
  X25519 share: `aux`).

**The random oracles, exactly.** `G(· ‖ H(ek))` for the session's `ek` (SHA3-512), a uniformly drawn
function `M → K0 × Re`; and HMAC (HMAC-SHA-256 or -384), one uniformly drawn function `R` on
`Key × ((K0 × Zx) ⊕ T)`: key, then a message that is either Extract's input keying material
`(K, ss)` or Expand's info for a transcript hash. The two message kinds have different lengths
(32 or 64 bytes against `2 + 1 + |label| + 1 + |TH| + 1`), so they are disjoint, and the sum type is
the injective encoding. Extract and Expand are the same oracle. Nothing else is a random
oracle: the transcript hash `tr` is any function, and its collision resistance enters only as
`Pr[Col]`, the probability that the adversary's decapsulation query is a different
`(ciphertext, aux)` with the challenge's transcript hash.

**The game (`tlsWin`).** The adversary gets `ek` and the challenge ciphertext `c*` (coins
`G(m*).2`), chooses `aux*` (for the hybrid, any X25519 share whose secret `ss* = xs aux*` it may
know: the X25519 half is known to or chosen by the adversary), and gets either the real traffic
secret `R(R(salt, (G(m*).1, ss*)), TH*)` or a uniform one. It may make `qH` queries to `G` and to
`HMAC` (as an oracle program over `M ⊕ Key × ((K0 × Zx) ⊕ T)`) and one decapsulation query
`(c, aux) ≠ (c*, aux*)`, answered with the traffic secret the same derivation gives for
`Dec(sk, c)` (no re-encryption check: the transcript-bound KEM).

**The theorem (`tls_le`).** For every adversary,

  `Adv ≤ 2 Pr[Col] + 4 (qH + 1) Adv^{IND-CPA}(kred A) + 2 qH (qH + 1) (1/|M| + 1/|K0| + 1/|Key|)`,

with `kred` an explicit IND-CPA adversary. No term for collisions of `G(·).1`: the proof keeps
both oracles real throughout and pays only where the adversary must find `K*` without querying
`G(m*)` (the `1/|K0|` term) or `HS*` without querying `HMAC(salt, (K*, ss*))` (the `1/|Key|` term).

The hops:
1. `tls_run_eq`: swapping `G(m*).2` with independent coins changes nothing unless the adversary
   queries `G(m*)`.
2. `iRun_σ1`: swapping `R(HS*, TH*)` with the uniform key changes nothing unless the adversary
   queries `R(HS*, ·)` or the decapsulation query is a transcript collision; then the bit is
   independent (`g1_half`).
3. `g1_g2`: the reduction answers the decapsulation query with a fresh key and guesses which
   query (or none) is `R(HS_dec, TH_dec)`, factor `qH + 1` (`sim_eq_g1k`, `phi_injOnk`).
4. `g2_cpak`: the reduction says `m_b` was used when the adversary queried `G(m_b)` or
   `R(HS(m_b), ·)`; for the other message that happens with probability at most
   `qH/|M| + qH/|K0| + qH/|Key|` (`Pr_lens_le`: resampling one coordinate of a random function).
-/

namespace PqTlsnGames

/-! ## Resampling one coordinate -/

section Lens
variable {S V : Type*} [Fintype S] [Fintype V] [Nonempty V]

/-- A lens `get`/`set` cuts the sample space into classes of size `|V|`. An event that forces
`get s` into a set of at most `n` values computed from the class has probability at most
`n / |V|`. -/
theorem Pr_lens_le (get : S → V) (set : S → V → S)
    (hgs : ∀ s v, get (set s v) = v) (hss : ∀ s v w, set (set s v) w = set s w)
    (hsg : ∀ s, set s (get s) = s) (v0 : V)
    (L : S → Finset V) (n : ℕ) (hL : ∀ s, (L s).card ≤ n) (E : S → Prop)
    (hE : ∀ s, E s → get s ∈ L (set s v0)) :
    Pr E ≤ n / Fintype.card V := by
  classical
  let e : S ≃ {r : S // get r = v0} × V :=
    { toFun := fun s => (⟨set s v0, hgs s v0⟩, get s)
      invFun := fun p => set p.1.1 p.2
      left_inv := fun s => by simp only [hss, hsg]
      right_inv := fun p => by
        obtain ⟨⟨r, hr⟩, v⟩ := p
        refine Prod.ext (Subtype.ext ?_) (hgs r v)
        show set (set r v) v0 = r
        rw [hss, ← hr, hsg] }
  calc Pr E ≤ Pr (fun s => (e s).2 ∈ L (e s).1.1) := Pr_mono fun s hs => hE s hs
    _ = Pr (fun p : {r : S // get r = v0} × V => p.2 ∈ L p.1.1) :=
        Pr_equiv e (fun p : {r : S // get r = v0} × V => p.2 ∈ L p.1.1)
    _ ≤ n / Fintype.card V := Pr_mem_le (fun a : {r : S // get r = v0} => L a.1) n (fun a => hL a.1)

end Lens

theorem card_filter_mem_le {α β : Type*} [Fintype α] [DecidableEq β] (f : α → β)
    (hf : Function.Injective f) (l : List β) [DecidablePred (fun a => f a ∈ l)] :
    (Finset.univ.filter (fun a => f a ∈ l)).card ≤ l.length :=
  calc (Finset.univ.filter (fun a => f a ∈ l)).card ≤ l.toFinset.card :=
        Finset.card_le_card_of_injOn f (by intro a ha; simpa using ha) (fun a _ b _ h => hf h)
    _ ≤ l.length := List.toFinset_card_le l

theorem idxOf_le_of_prefix' {X : Type} [BEq X] [LawfulBEq X] {l h' : List X} {p : X}
    (hp : h' ++ [p] <+: l) : l.idxOf p ≤ h'.length := by
  obtain ⟨t, rfl⟩ := hp
  rw [List.append_assoc]
  by_cases hm : p ∈ h'
  · rw [List.idxOf_append_of_mem hm]
    exact List.idxOf_le_length
  · rw [List.idxOf_append_of_notMem hm]
    simp

theorem card_filterMap_toFinset_le {α β : Type*} [DecidableEq β] (f : α → Option β) (l : List α) :
    (l.filterMap f).toFinset.card ≤ l.length :=
  (List.toFinset_card_le _).trans (List.length_filterMap_le f l)

/-! ## The game -/

/-- HMAC's domain: a key and a message, Extract's `(K, ss)` or Expand's info for a transcript hash. -/
abbrev RDom (K0 Zx T Key : Type) := Key × ((K0 × Zx) ⊕ T)

/-- The adversary's oracle queries: `G` at a message, or HMAC. -/
abbrev KX (M K0 Zx T Key : Type) := M ⊕ RDom K0 Zx T Key

/-- Oracle answers: `G`'s `(K, r)`, or an HMAC output. -/
abbrev KAns (K0 Re Key : Type) := (K0 × Re) ⊕ Key

instance (priority := high) {K0 Re Key : Type} [Inhabited Key] : Inhabited (KAns K0 Re Key) :=
  ⟨.inr default⟩

/-- The public parameters of the derivation: the Extract salt, the X25519 shared secret as a
function of the adversary's `aux` (constant for the pure groups), and the transcript hash. -/
structure KdfParams (C Aux Zx T Key : Type) where
  salt : Key
  xs : Aux → Zx
  tr : C × Aux → T

/-- An adversary: its choice of `aux*` from the public key, the challenge ciphertext and its
coins, and its oracle program. -/
structure KAdv (PK C Aux M K0 Zx T Re Key Ω : Type) where
  aux : PK → C → Ω → Aux
  prog : PK → C → Key → Ω → Prog (KX M K0 Zx T Key) (C × Aux) (KAns K0 Re Key) Bool

/-- The sample: key-generation coins, challenge message, independent coins (used by the hops),
the two random oracles, the uniform key, the bit and the adversary's coins. -/
structure KSample (Rk M Re K0 Zx T Key Ω : Type) where
  rk : Rk
  m : M
  re : Re
  G : M → K0 × Re
  R : RDom K0 Zx T Key → Key
  k : Key
  b : Bool
  ω : Ω

/-- The reduction's coins. -/
structure KRed (M K0 Re Zx T Key Ω : Type) (n : ℕ) where
  m0 : M
  m1 : M
  i : Fin (n + 1)
  kbar : Key
  k : Key
  G : M → K0 × Re
  R : RDom K0 Zx T Key → Key
  ω : Ω
  coin : Bool

/-- The reduction's sample space, rearranged: `G2`'s sample, the unused message, the coin. -/
abbrev KZ (Rk M Re K0 Zx T Key Ω : Type) (n : ℕ) :=
  ((KSample Rk M Re K0 Zx T Key Ω × Key) × Fin (n + 1)) × (M × Bool)

section Instances
variable {Rk M Re K0 Zx T Key Ω : Type} {n : ℕ}

def KSample.equiv : KSample Rk M Re K0 Zx T Key Ω ≃
    Rk × M × Re × (M → K0 × Re) × (RDom K0 Zx T Key → Key) × Key × Bool × Ω where
  toFun s := (s.rk, s.m, s.re, s.G, s.R, s.k, s.b, s.ω)
  invFun y := ⟨y.1, y.2.1, y.2.2.1, y.2.2.2.1, y.2.2.2.2.1, y.2.2.2.2.2.1, y.2.2.2.2.2.2.1,
    y.2.2.2.2.2.2.2⟩
  left_inv _ := rfl
  right_inv _ := rfl

def KRed.equiv : KRed M K0 Re Zx T Key Ω n ≃
    M × M × Fin (n + 1) × Key × Key × (M → K0 × Re) × (RDom K0 Zx T Key → Key) × Ω × Bool where
  toFun x := (x.m0, x.m1, x.i, x.kbar, x.k, x.G, x.R, x.ω, x.coin)
  invFun y := ⟨y.1, y.2.1, y.2.2.1, y.2.2.2.1, y.2.2.2.2.1, y.2.2.2.2.2.1, y.2.2.2.2.2.2.1,
    y.2.2.2.2.2.2.2.1, y.2.2.2.2.2.2.2.2⟩
  left_inv _ := rfl
  right_inv _ := rfl

variable [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx] [Fintype T] [Fintype Key]
  [Fintype Ω] [DecidableEq M] [DecidableEq K0] [DecidableEq Zx] [DecidableEq T] [DecidableEq Key]

noncomputable instance : Fintype (KSample Rk M Re K0 Zx T Key Ω) :=
  Fintype.ofEquiv _ KSample.equiv.symm
noncomputable instance : Fintype (KRed M K0 Re Zx T Key Ω n) := Fintype.ofEquiv _ KRed.equiv.symm

variable [Nonempty Rk] [Nonempty M] [Nonempty Re] [Nonempty K0] [Nonempty Key] [Nonempty Ω]

instance : Nonempty (KSample Rk M Re K0 Zx T Key Ω) := KSample.equiv.nonempty
instance : Nonempty (KRed M K0 Re Zx T Key Ω n) := KRed.equiv.nonempty

end Instances

variable {Rk Re PK SK M C T K0 Zx Aux Key Ω : Type}
  [DecidableEq M] [DecidableEq C] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx]
  [DecidableEq Aux] [DecidableEq Key] [Inhabited Key]

/-- Both random oracles as one query interface. -/
def orc (G : M → K0 × Re) (R : RDom K0 Zx T Key → Key) : KX M K0 Zx T Key → KAns K0 Re Key :=
  Sum.elim (fun m => .inl (G m)) (fun y => .inr (R y))

/-- `HS = HKDF-Extract(salt, K ‖ ss)`. -/
def hsOf (salt : Key) (R : RDom K0 Zx T Key → Key) (κ : K0) (x : Zx) : Key := R (salt, .inl (κ, x))

omit [DecidableEq M] [Inhabited Key] in
theorem orc_update_ne (G : M → K0 × Re) (R : RDom K0 Zx T Key → Key) (p : RDom K0 Zx T Key)
    (v : Key) (x : KX M K0 Zx T Key) (hx : x ≠ .inr p) :
    orc G (Function.update R p v) x = orc G R x := by
  rcases x with m | y
  · rfl
  · have hy : y ≠ p := fun h => hx (by rw [h])
    simp [orc, Function.update_of_ne hy]

omit [DecidableEq T] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] [Inhabited Key] in
/-- Changing HMAC at Expand points leaves every Extract output alone. -/
theorem hsOf_congr (salt : Key) (R R' : RDom K0 Zx T Key → Key)
    (h : ∀ q, R' (salt, .inl q) = R (salt, .inl q)) (κ : K0) (x : Zx) :
    hsOf salt R' κ x = hsOf salt R κ x := h (κ, x)

omit [Inhabited Key] in
theorem update_inr_inl (R : RDom K0 Zx T Key → Key) (h : Key) (t : T) (v : Key) (salt : Key)
    (q : K0 × Zx) : Function.update R (h, .inr t) v (salt, .inl q) = R (salt, .inl q) :=
  Function.update_of_ne (by simp) _ _

variable (P : Pke Rk Re PK SK M C) (π : KdfParams C Aux Zx T Key) (qH : ℕ)

/-- The decapsulation oracle of the transcript-bound KEM under the TLS derivation:
`R(R(salt, (G(Dec c).1, xs aux)), tr (c, aux))`, no re-encryption; the challenge is refused. -/
def kdec (G : M → K0 × Re) (R : RDom K0 Zx T Key → Key) (sk : SK) (cs c : C × Aux) :
    KAns K0 Re Key :=
  if c = cs then default
  else .inr (R (hsOf π.salt R (G (P.dec sk c.1)).1 (π.xs c.2), .inr (π.tr c)))

namespace KSample
variable (s : KSample Rk M Re K0 Zx T Key Ω)
def pk : PK := (P.keygen s.rk).1
def sk : SK := (P.keygen s.rk).2
/-- The challenge ciphertext with ML-KEM's coins `G(m*).2`. -/
def ctD : C := P.enc (s.pk P) s.m (s.G s.m).2
/-- The challenge ciphertext with the independent coins. -/
def ctI : C := P.enc (s.pk P) s.m s.re
end KSample

/-- The challenge `(c*, aux*)`. -/
def chal (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) (c : C) :
    C × Aux :=
  (c, A.aux (s.pk P) c s.ω)

/-- The challenge point of HMAC: `(HS*, TH*)`. -/
def pstar (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) (c : C) :
    RDom K0 Zx T Key :=
  (hsOf π.salt s.R (s.G s.m).1 (π.xs (chal P A s c).2), .inr (π.tr (chal P A s c)))

/-- A run of the adversary with the real oracles on challenge ciphertext `c` and key `kch`. -/
def kRun (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) (c : C)
    (kch : Key) : Out (KX M K0 Zx T Key) (C × Aux) Bool :=
  run qH (fun _ x => orc s.G s.R x) (kdec P π s.G s.R (s.sk P) (chal P A s c))
    (A.prog (s.pk P) c kch s.ω) [] none

/-- **The game**: ML-KEM's coins, the real traffic secret when `b = false`, a uniform one when
`b = true`. -/
def tlsWin (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) : Prop :=
  (kRun P π qH A s (s.ctD P) (if s.b then s.k else s.R (pstar P π A s (s.ctD P)))).val = s.b

noncomputable def advTls [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx]
    [Fintype T] [Fintype Key] [Fintype Ω] (A : KAdv PK C Aux M K0 Zx T Re Key Ω) : ℝ :=
  |Pr (tlsWin P π qH A) - 1 / 2|

/-- The game with independent coins. -/
def iRun (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) :
    Out (KX M K0 Zx T Key) (C × Aux) Bool :=
  kRun P π qH A s (s.ctI P) (if s.b then s.k else s.R (pstar P π A s (s.ctI P)))

/-- `G1`: independent coins, uniform key whatever `b` is. -/
def g1k (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) :
    Out (KX M K0 Zx T Key) (C × Aux) Bool :=
  kRun P π qH A s (s.ctI P) s.k

/-- The adversary has used message `m` with handshake secret `hs`: it queried `G(m)` or
`HMAC(hs, ·)` at an Expand point. -/
def hit (h : List (KX M K0 Zx T Key)) (hs : Key) (m : M) : Prop :=
  Sum.inl m ∈ h ∨ ∃ t, Sum.inr (hs, Sum.inr t) ∈ h

/-- The bad event of `G1`. -/
def Q1k (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) : Prop :=
  hit (g1k P π qH A s).hist (pstar P π A s (s.ctI P)).1 s.m

/-- The decapsulation query is a transcript-hash collision with the challenge. -/
def Colk (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) : Prop :=
  ∃ c, (g1k P π qH A s).dec = some c ∧ c ≠ chal P A s (s.ctI P) ∧
    π.tr c = π.tr (chal P A s (s.ctI P))

/-! ### Hop 1a: ML-KEM's coins -/

/-- Swap `G(m*).2` with the independent coins. -/
def σD (s : KSample Rk M Re K0 Zx T Key Ω) : KSample Rk M Re K0 Zx T Key Ω :=
  { s with G := Function.update s.G s.m ((s.G s.m).1, s.re), re := (s.G s.m).2 }

omit [DecidableEq T] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] [Inhabited Key] in
theorem σD_involutive : Function.Involutive (σD (Rk := Rk) (M := M) (Re := Re) (K0 := K0)
    (Zx := Zx) (T := T) (Key := Key) (Ω := Ω)) := by
  intro s
  obtain ⟨rk, m, re, G, R, k, b, ω⟩ := s
  simp only [σD, Function.update_self, Function.update_idem, Prod.mk.eta, Function.update_eq_self]

omit [DecidableEq T] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] [Inhabited Key] in
theorem σD_G_fst (s : KSample Rk M Re K0 Zx T Key Ω) (m' : M) : ((σD s).G m').1 = (s.G m').1 := by
  unfold σD
  by_cases h : m' = s.m
  · subst h; simp
  · simp [Function.update_of_ne h]

/-- The adversary queries `G(m*)` in the independent-coins game. -/
def QD (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) : Prop :=
  Sum.inl s.m ∈ (iRun P π qH A s).hist

omit [DecidableEq T] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] in
theorem tls_run_eq (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω)
    (h : ¬QD P π qH A (σD s)) :
    kRun P π qH A s (s.ctD P) (if s.b then s.k else s.R (pstar P π A s (s.ctD P))) =
      iRun P π qH A (σD s) := by
  have hp : pstar P π A (σD s) (s.ctD P) = pstar P π A s (s.ctD P) := by
    unfold pstar hsOf; rw [σD_G_fst]; rfl
  have hiR : iRun P π qH A (σD s) =
      kRun P π qH A (σD s) (s.ctD P) (if s.b then s.k else s.R (pstar P π A s (s.ctD P))) := by
    unfold iRun; rw [← hp]; rfl
  rw [hiR]
  unfold QD at h
  rw [hiR] at h
  show run qH (fun _ x => orc s.G s.R x) (kdec P π s.G s.R (s.sk P) (chal P A s (s.ctD P)))
      (A.prog (s.pk P) (s.ctD P) _ s.ω) [] none =
    run qH (fun _ x => orc (σD s).G s.R x) (kdec P π (σD s).G s.R (s.sk P) (chal P A s (s.ctD P)))
      (A.prog (s.pk P) (s.ctD P) _ s.ω) [] none
  apply run_congr
  · intro h' x hx
    have hxm := hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
    rcases x with m' | y
    · have hne : m' ≠ s.m := by rintro rfl; exact h hxm
      simp [orc, σD, Function.update_of_ne hne]
    · rfl
  · intro c _ _
    unfold kdec
    simp only [σD_G_fst]

/-! ### Hop 1b: the challenge traffic secret -/

/-- When `b = false`, swap `R(HS*, TH*)` and the uniform key. -/
def σ1 (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) :
    KSample Rk M Re K0 Zx T Key Ω :=
  if s.b then s
  else { s with R := Function.update s.R (pstar P π A s (s.ctI P)) s.k,
                k := s.R (pstar P π A s (s.ctI P)) }

omit [DecidableEq M] [DecidableEq C] [DecidableEq Aux] [Inhabited Key] in
theorem pstar_updR (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω)
    (c : C) (h : Key) (t : T) (v k' : Key) :
    pstar P π A { s with R := Function.update s.R (h, .inr t) v, k := k' } c = pstar P π A s c := by
  unfold pstar
  dsimp only
  rw [hsOf_congr π.salt s.R _ (fun q => update_inr_inl s.R h t v π.salt q)]
  rfl

omit [DecidableEq M] [DecidableEq C] [DecidableEq Aux] [Inhabited Key] in
theorem σ1_involutive (A : KAdv PK C Aux M K0 Zx T Re Key Ω) :
    Function.Involutive (σ1 P π A) := by
  intro s
  obtain ⟨rk, m, re, G, R, k, b, ω⟩ := s
  cases b
  · let s : KSample Rk M Re K0 Zx T Key Ω := ⟨rk, m, re, G, R, k, false, ω⟩
    let p := pstar P π A s (s.ctI P)
    have h1 : σ1 P π A s = { s with R := Function.update R p k, k := R p } := rfl
    have hp : pstar P π A (σ1 P π A s) ((σ1 P π A s).ctI P) = p := by
      rw [h1]; exact pstar_updR P π A s (s.ctI P) p.1 (π.tr (chal P A s (s.ctI P))) k (R p)
    have h2 : σ1 P π A (σ1 P π A s) =
        { σ1 P π A s with
          R := Function.update (σ1 P π A s).R (pstar P π A (σ1 P π A s) ((σ1 P π A s).ctI P))
            (σ1 P π A s).k,
          k := (σ1 P π A s).R (pstar P π A (σ1 P π A s) ((σ1 P π A s).ctI P)) } := by
      rw [h1]; rfl
    show σ1 P π A (σ1 P π A s) = s
    rw [h2, hp, h1]
    simp only [Function.update_idem, Function.update_self, Function.update_eq_self]
    rfl
  · rfl

omit [DecidableEq M] [DecidableEq C] [DecidableEq Aux] [Inhabited Key] in
theorem update_pstar_inl (A : KAdv PK C Aux M K0 Zx T Re Key Ω)
    (s : KSample Rk M Re K0 Zx T Key Ω) (c : C) (R : RDom K0 Zx T Key → Key) (v : Key)
    (q : K0 × Zx) :
    Function.update R (pstar P π A s c) v (π.salt, .inl q) = R (π.salt, .inl q) :=
  Function.update_of_ne (by simp [pstar]) _ _

omit [DecidableEq M] in
/-- Reprogramming HMAC at the challenge point does not change a run that never queries it and
whose decapsulation query is not a transcript collision. -/
theorem kRun_updR (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω)
    (c : C) (kch v k' : Key)
    (hq : Sum.inr (pstar P π A s c) ∉ (kRun P π qH A s c kch).hist)
    (hcol : ∀ c', (kRun P π qH A s c kch).dec = some c' →
      ¬(c' ≠ chal P A s c ∧ π.tr c' = π.tr (chal P A s c))) :
    kRun P π qH A { s with R := Function.update s.R (pstar P π A s c) v, k := k' } c kch =
      kRun P π qH A s c kch := by
  show run qH (fun _ x => orc s.G (Function.update s.R (pstar P π A s c) v) x)
      (kdec P π s.G (Function.update s.R (pstar P π A s c) v) (s.sk P) (chal P A s c))
      (A.prog (s.pk P) c kch s.ω) [] none = kRun P π qH A s c kch
  apply run_congr
  · intro h' x hx
    have hxm : x ∈ (kRun P π qH A s c kch).hist :=
      hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
    exact (orc_update_ne s.G s.R _ v x (fun he => hq (by rw [← he]; exact hxm))).symm
  · intro c' _ hc
    unfold kdec
    split
    · rfl
    · next hne =>
      rw [hsOf_congr π.salt s.R _ (fun q => update_pstar_inl P π A s c s.R v q)]
      rw [Function.update_of_ne]
      intro he
      exact hcol c' hc ⟨hne, (Sum.inr.inj (Prod.mk.inj he).2)⟩

omit [DecidableEq M] in
/-- The coupling of hop 1b: unless `Q1k ∨ Colk`, the independent-coins game on `σ1 s` runs
exactly as `G1` on `s`. -/
theorem iRun_σ1 (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω)
    (h : ¬(Q1k P π qH A s ∨ Colk P π qH A s)) :
    iRun P π qH A (σ1 P π A s) = g1k P π qH A s := by
  obtain ⟨rk, m, re, G, R, k, b, ω⟩ := s
  cases b
  · let s : KSample Rk M Re K0 Zx T Key Ω := ⟨rk, m, re, G, R, k, false, ω⟩
    let p := pstar P π A s (s.ctI P)
    have h1 : σ1 P π A s = { s with R := Function.update R p k, k := R p } := rfl
    have hp : pstar P π A (σ1 P π A s) ((σ1 P π A s).ctI P) = p := by
      rw [h1]; exact pstar_updR P π A s (s.ctI P) p.1 (π.tr (chal P A s (s.ctI P))) k (R p)
    show kRun P π qH A (σ1 P π A s) ((σ1 P π A s).ctI P)
        (if (σ1 P π A s).b then (σ1 P π A s).k
          else (σ1 P π A s).R (pstar P π A (σ1 P π A s) ((σ1 P π A s).ctI P))) =
      kRun P π qH A s (s.ctI P) s.k
    rw [hp, h1]
    show kRun P π qH A { s with R := Function.update R p k, k := R p } (s.ctI P)
        (Function.update R p k p) = kRun P π qH A s (s.ctI P) s.k
    rw [Function.update_self]
    exact kRun_updR P π qH A s (s.ctI P) k k (R p)
      (fun hm => h (Or.inl (Or.inr ⟨π.tr (chal P A s (s.ctI P)), hm⟩)))
      (fun c' hc hcc => h (Or.inr ⟨c', hc, hcc⟩))
  · rfl

section Probabilities
variable [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx] [Fintype T]
  [Fintype Key] [Fintype Ω]
  [Nonempty Rk] [Nonempty M] [Nonempty Re] [Nonempty K0] [Nonempty Ω]

theorem g1k_half (A : KAdv PK C Aux M K0 Zx T Re Key Ω) :
    Pr (fun s => (g1k P π qH A s).val = s.b) = 1 / 2 := by
  let σ : KSample Rk M Re K0 Zx T Key Ω → KSample Rk M Re K0 Zx T Key Ω :=
    fun s => { s with b := !s.b }
  have hσ : Function.Involutive σ := fun s => by simp [σ]
  have h := Pr_half_of_involution σ hσ (fun _ => True) (fun s => (g1k P π qH A s).val = s.b)
    (fun _ => Iff.rfl) (fun s => by
      change (g1k P π qH A s).val = !s.b ↔ ¬(g1k P π qH A s).val = s.b
      cases (g1k P π qH A s).val <;> cases s.b <;> simp)
  simp only [true_and] at h
  rw [h, Pr_true]

/-- Hops 1a and 1b: the advantage is at most twice the bad event of `G1` plus twice the
collision probability. -/
theorem tls_le_Q1 (A : KAdv PK C Aux M K0 Zx T Re Key Ω) :
    advTls P π qH A ≤ 2 * Pr (Q1k P π qH A) + 2 * Pr (Colk P π qH A) := by
  let iWin : KSample Rk M Re K0 Zx T Key Ω → Prop := fun s => (iRun P π qH A s).val = s.b
  have h1 : |Pr (tlsWin P π qH A) - Pr iWin| ≤ Pr (QD P π qH A) := by
    rw [← Pr_equiv σD_involutive.toPerm iWin, ← Pr_equiv σD_involutive.toPerm (QD P π qH A)]
    apply abs_Pr_sub_le
    intro s hs
    simp only [Function.Involutive.coe_toPerm] at hs ⊢
    show (kRun P π qH A s (s.ctD P) _).val = s.b ↔ (iRun P π qH A (σD s)).val = (σD s).b
    rw [tls_run_eq P π qH A s hs]
    rfl
  have h2 : Pr (QD P π qH A) ≤ Pr (Q1k P π qH A) + Pr (Colk P π qH A) := by
    rw [← Pr_equiv (σ1_involutive P π A).toPerm (QD P π qH A)]
    refine (Pr_mono fun s hs => ?_).trans (Pr_or_le _ _)
    by_contra hn
    simp only [Function.Involutive.coe_toPerm] at hs
    unfold QD at hs
    rw [iRun_σ1 P π qH A s hn] at hs
    have hm : (σ1 P π A s).m = s.m := by unfold σ1; split <;> rfl
    rw [hm] at hs
    exact hn (Or.inl (Or.inl hs))
  have h3 : |Pr iWin - 1 / 2| ≤ Pr (Q1k P π qH A) + Pr (Colk P π qH A) := by
    rw [← g1k_half P π qH A]
    refine le_trans ?_ (Pr_or_le _ _)
    rw [← Pr_equiv (σ1_involutive P π A).toPerm iWin]
    apply abs_Pr_sub_le
    intro s hs
    simp only [Function.Involutive.coe_toPerm]
    show (iRun P π qH A (σ1 P π A s)).val = (σ1 P π A s).b ↔ (g1k P π qH A s).val = s.b
    have hb : (σ1 P π A s).b = s.b := by unfold σ1; split <;> rfl
    rw [iRun_σ1 P π qH A s hs, hb]
  unfold advTls
  have h4 : |Pr (tlsWin P π qH A) - 1 / 2| ≤
      |Pr (tlsWin P π qH A) - Pr iWin| + |Pr iWin - 1 / 2| := abs_sub_le _ _ _
  linarith

omit [Nonempty Rk] [Nonempty M] [Nonempty Re] [Nonempty K0] [Nonempty Ω] in
theorem Colk_zero (htr : Function.Injective π.tr) (A : KAdv PK C Aux M K0 Zx T Re Key Ω) :
    Pr (Colk P π qH A) = 0 := by
  rw [Pr_congr (E := Colk P π qH A) (F := fun _ => False) (fun s => by
    simp only [iff_false]; rintro ⟨c, _, hne, heq⟩; exact hne (htr heq))]
  simp [Pr]

end Probabilities

/-! ### Hop 2: the reduction's simulation, with a guessed index -/

/-- The run inside the reduction: no secret key; the decapsulation query is answered with a
fresh `k̄`, and the `i`-th query and its repeats too. -/
def simRunK (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (pk : PK) (c : C) (k : Key) (ω : Ω)
    (G : M → K0 × Re) (R : RDom K0 Zx T Key → Key) (kbar : Key) (i : ℕ) :
    Out (KX M K0 Zx T Key) (C × Aux) Bool :=
  run qH (progHash (orc G R) (.inr kbar) i)
    (fun c' => if c' = (c, A.aux pk c ω) then default else .inr kbar) (A.prog pk c k ω) [] none

/-- The HMAC point the decapsulation query evaluates, given the query. -/
def decPointOf (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω)
    (d : Option (C × Aux)) : Option (RDom K0 Zx T Key) :=
  match d with
  | none => none
  | some c =>
    if c = chal P A s (s.ctI P) then none
    else some (hsOf π.salt s.R (s.G (P.dec (s.sk P) c.1)).1 (π.xs c.2), .inr (π.tr c))

def decPointK (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) :
    Option (RDom K0 Zx T Key) :=
  decPointOf P π A s (g1k P π qH A s).dec

/-- The guess `i` is right. -/
def GoodK (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (i : Fin (qH + 1))
    (s : KSample Rk M Re K0 Zx T Key Ω) : Prop :=
  match decPointK P π qH A s with
  | none => i.val = qH
  | some p =>
    if Sum.inr p ∈ (g1k P π qH A s).hist then (g1k P π qH A s).hist.idxOf (Sum.inr p) = i.val
    else i.val = qH

/-- From `G1` samples to `G2` samples: move `R(p)` to `k̄`, put the old `k̄` at `p`. -/
def phiK (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (x : KSample Rk M Re K0 Zx T Key Ω × Key) :
    KSample Rk M Re K0 Zx T Key Ω × Key :=
  match decPointK P π qH A x.1 with
  | none => x
  | some p => ({ x.1 with R := Function.update x.1.R p x.2 }, x.1.R p)

/-- The bad event of `G2`. -/
def Q2k (A : KAdv PK C Aux M K0 Zx T Re Key Ω)
    (x : (KSample Rk M Re K0 Zx T Key Ω × Key) × Fin (qH + 1)) : Prop :=
  hit (simRunK qH A (x.1.1.pk P) (x.1.1.ctI P) x.1.1.k x.1.1.ω x.1.1.G x.1.1.R x.1.2 x.2).hist
    (pstar P π A x.1.1 (x.1.1.ctI P)).1 x.1.1.m

omit [DecidableEq M] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key] in
theorem hist_lengthK (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) :
    (g1k P π qH A s).hist.length ≤ qH :=
  run_hist_length qH _ _ _ [] none (Nat.zero_le _)

omit [DecidableEq M] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key]
  [Inhabited Key] in
theorem decPointOf_inr (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω)
    (d : Option (C × Aux)) (p : RDom K0 Zx T Key) (h : decPointOf P π A s d = some p) :
    ∃ h' t, p = (h', .inr t) := by
  rcases d with _ | c
  · simp [decPointOf] at h
  · simp only [decPointOf] at h
    split at h
    · simp at h
    · exact ⟨_, _, (Option.some.inj h).symm⟩

/-- **A correct guess reproduces `G1`.** -/
theorem sim_eq_g1k (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (i : Fin (qH + 1))
    (x : KSample Rk M Re K0 Zx T Key Ω × Key) (hg : GoodK P π qH A i x.1) :
    simRunK qH A (x.1.pk P) (x.1.ctI P) x.1.k x.1.ω (phiK P π qH A x).1.G (phiK P π qH A x).1.R
      (phiK P π qH A x).2 i = g1k P π qH A x.1 := by
  obtain ⟨s, kbar⟩ := x
  have hlen := hist_lengthK P π qH A s
  have hRdef : g1k P π qH A s = run qH (fun _ x => orc s.G s.R x)
      (kdec P π s.G s.R (s.sk P) (chal P A s (s.ctI P))) (A.prog (s.pk P) (s.ctI P) s.k s.ω)
      [] none := rfl
  unfold GoodK decPointK decPointOf at hg
  unfold phiK decPointK decPointOf simRunK
  dsimp only
  rcases hdec : (g1k P π qH A s).dec with _ | cbar
  · simp only [hdec] at hg ⊢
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
    by_cases hcs : cbar = chal P A s (s.ctI P)
    · simp only [hcs, ↓reduceIte] at hg ⊢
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
        simp [kdec, hcs, chal]
    · simp only [hcs, ↓reduceIte] at hg ⊢
      generalize hp : ((hsOf π.salt s.R (s.G (P.dec (s.sk P) cbar.1)).1 (π.xs cbar.2),
        .inr (π.tr cbar)) : RDom K0 Zx T Key) = p at hg ⊢
      rw [hRdef]
      apply run_congr
      · intro h' x hx
        rw [← hRdef] at hx
        have hxm : x ∈ (g1k P π qH A s).hist :=
          hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
        unfold progHash
        by_cases hpm : Sum.inr p ∈ (g1k P π qH A s).hist
        · simp only [hpm, ↓reduceIte] at hg
          by_cases hxp : x = Sum.inr p
          · subst hxp
            have hle := idxOf_le_of_prefix' hx
            have hget : (g1k P π qH A s).hist[(g1k P π qH A s).hist.idxOf (Sum.inr p)]? =
                some (Sum.inr p) := List.getElem?_idxOf hpm
            obtain ⟨t, ht⟩ := hx
            have hlt : (g1k P π qH A s).hist.idxOf (Sum.inr p) < (h' ++ [Sum.inr p]).length := by
              rw [List.length_append, List.length_singleton]; omega
            have : (h' ++ [Sum.inr p])[(i : ℕ)]? = some (Sum.inr p) := by
              rw [← hg, ← hget]
              generalize (g1k P π qH A s).hist.idxOf (Sum.inr p) = j at hlt ⊢
              rw [← ht, List.getElem?_append_left hlt]
            simp only [this, ↓reduceIte, orc, Sum.elim_inr]
          · have hns : (h' ++ [x])[(i : ℕ)]? ≠ some x := by
              intro hsome
              have h2 := prefix_getElem?_some hx hsome
              rw [← hg, List.getElem?_idxOf hpm] at h2
              exact hxp (Option.some.inj h2).symm
            simp only [hns, ↓reduceIte]
            exact (orc_update_ne s.G s.R p kbar x hxp).symm
        · simp only [hpm, ↓reduceIte] at hg
          have hl : (h' ++ [x]).length ≤ qH := (hx.length_le).trans hlen
          have hxp : x ≠ Sum.inr p := fun he => hpm (he ▸ hxm)
          rw [List.getElem?_eq_none (by omega)]
          simp only [reduceCtorEq, ↓reduceIte]
          exact (orc_update_ne s.G s.R p kbar x hxp).symm
      · intro c _ hc
        rw [← hRdef, hdec] at hc
        cases hc
        have hcs' : ¬cbar = (s.ctI P, A.aux (s.pk P) (s.ctI P) s.ω) := hcs
        simp only [kdec, hcs', ↓reduceIte, chal]
        rw [← hp]

omit [DecidableEq M] in
theorem phiK_fst_fields (A : KAdv PK C Aux M K0 Zx T Re Key Ω)
    (x : KSample Rk M Re K0 Zx T Key Ω × Key) :
    (phiK P π qH A x).1.rk = x.1.rk ∧ (phiK P π qH A x).1.m = x.1.m ∧
      (phiK P π qH A x).1.re = x.1.re ∧ (phiK P π qH A x).1.G = x.1.G ∧
      (phiK P π qH A x).1.k = x.1.k ∧ (phiK P π qH A x).1.b = x.1.b ∧
      (phiK P π qH A x).1.ω = x.1.ω := by
  unfold phiK
  split <;> simp

omit [DecidableEq M] in
/-- `phiK` changes `R` only at Expand points, so the Extract outputs and the decapsulation point
it reads are unchanged. -/
theorem phiK_R_inl (A : KAdv PK C Aux M K0 Zx T Re Key Ω)
    (x : KSample Rk M Re K0 Zx T Key Ω × Key) (q : K0 × Zx) :
    (phiK P π qH A x).1.R (π.salt, .inl q) = x.1.R (π.salt, .inl q) := by
  unfold phiK
  split
  · rfl
  · next p hp =>
    obtain ⟨h', t, rfl⟩ := decPointOf_inr P π A x.1 _ p hp
    exact update_inr_inl x.1.R h' t x.2 π.salt q

omit [DecidableEq M] [DecidableEq T] [DecidableEq K0] [DecidableEq Zx] [DecidableEq Key]
  [Inhabited Key] in
theorem decPointOf_congr (A : KAdv PK C Aux M K0 Zx T Re Key Ω)
    (s s' : KSample Rk M Re K0 Zx T Key Ω) (d : Option (C × Aux))
    (hrk : s'.rk = s.rk) (hm : s'.m = s.m) (hre : s'.re = s.re) (hG : s'.G = s.G)
    (hω : s'.ω = s.ω) (hR : ∀ q, s'.R (π.salt, .inl q) = s.R (π.salt, .inl q)) :
    decPointOf P π A s' d = decPointOf P π A s d := by
  have hpk : s'.pk P = s.pk P := by unfold KSample.pk; rw [hrk]
  have hsk : s'.sk P = s.sk P := by unfold KSample.sk; rw [hrk]
  have hct : s'.ctI P = s.ctI P := by unfold KSample.ctI; rw [hpk, hm, hre]
  have hch : chal P A s' (s'.ctI P) = chal P A s (s.ctI P) := by unfold chal; rw [hct, hpk, hω]
  unfold decPointOf
  rcases d with _ | c
  · rfl
  · simp only [hch, hsk, hG, hsOf_congr π.salt s.R s'.R hR]

/-- `phiK` is injective on samples where the guess is right. -/
theorem phiK_injOn (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (i : Fin (qH + 1))
    (x y : KSample Rk M Re K0 Zx T Key Ω × Key)
    (hx : GoodK P π qH A i x.1) (hy : GoodK P π qH A i y.1)
    (hxy : phiK P π qH A x = phiK P π qH A y) : x = y := by
  obtain ⟨hrk, hm, hre, hG, hk, hb, hω⟩ := phiK_fst_fields P π qH A x
  obtain ⟨hrk', hm', hre', hG', hk', hb', hω'⟩ := phiK_fst_fields P π qH A y
  have hpk : x.1.pk P = y.1.pk P := by unfold KSample.pk; rw [← hrk, ← hrk', hxy]
  have hct : x.1.ctI P = y.1.ctI P := by
    unfold KSample.ctI; rw [hpk, ← hm, ← hm', ← hre, ← hre', hxy]
  have hkk : x.1.k = y.1.k := by rw [← hk, ← hk', hxy]
  have hωω : x.1.ω = y.1.ω := by rw [← hω, ← hω', hxy]
  have hrun : g1k P π qH A x.1 = g1k P π qH A y.1 := by
    rw [← sim_eq_g1k P π qH A i x hx, ← sim_eq_g1k P π qH A i y hy, hxy, hpk, hct, hkk, hωω]
  have hdp : decPointK P π qH A x.1 = decPointK P π qH A y.1 := by
    unfold decPointK
    rw [hrun]
    rw [← decPointOf_congr P π A x.1 (phiK P π qH A x).1 _ hrk hm hre hG hω
        (phiK_R_inl P π qH A x),
      ← decPointOf_congr P π A y.1 (phiK P π qH A y).1 _ hrk' hm' hre' hG' hω'
        (phiK_R_inl P π qH A y), hxy]
  obtain ⟨s, kb⟩ := x
  obtain ⟨s', kb'⟩ := y
  unfold phiK at hxy
  dsimp only at hxy hdp
  rw [hdp] at hxy
  rcases hd : decPointK P π qH A s' with _ | p
  · rw [hd] at hxy; exact hxy
  · rw [hd] at hxy
    simp only [Prod.mk.injEq] at hxy
    obtain ⟨h1, h2⟩ := hxy
    have hR := congrArg KSample.R h1
    simp only at hR
    have hkb : kb = kb' := by
      have := congrFun hR p
      simpa using this
    have hRR : s.R = s'.R := by
      funext z
      by_cases hz : z = p
      · subst hz; exact h2
      · have := congrFun hR z
        simpa [Function.update_of_ne hz] using this
    have hs : s = s' := by
      cases s; cases s'
      simp only [KSample.mk.injEq] at h1 ⊢
      simp only at hRR
      exact ⟨h1.1, h1.2.1, h1.2.2.1, h1.2.2.2.1, hRR, h1.2.2.2.2.2⟩
    rw [hs, hkb]

theorem goodK_cover (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (s : KSample Rk M Re K0 Zx T Key Ω) :
    ∃ i, GoodK P π qH A i s := by
  unfold GoodK
  rcases decPointK P π qH A s with _ | p
  · exact ⟨Fin.last qH, rfl⟩
  · by_cases hp : Sum.inr p ∈ (g1k P π qH A s).hist
    · have hlt := List.idxOf_lt_length_of_mem hp
      have := hist_lengthK P π qH A s
      refine ⟨⟨(g1k P π qH A s).hist.idxOf (Sum.inr p), by omega⟩, ?_⟩
      simp [hp]
    · exact ⟨Fin.last qH, by simp [hp]⟩

section Probabilities2
variable [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx] [Fintype T]
  [Fintype Key] [Fintype Ω]

/-- **Hop 2**: guessing the index of the first query at the decapsulated point costs `qH + 1`. -/
theorem g1_g2k (A : KAdv PK C Aux M K0 Zx T Re Key Ω) :
    Pr (Q1k P π qH A) ≤ (qH + 1) * Pr (Q2k P π qH A) := by
  rw [← Pr_fst (T := Key) (Q1k P π qH A)]
  calc Pr (fun x : KSample Rk M Re K0 Zx T Key Ω × Key => Q1k P π qH A x.1)
      ≤ ∑ i, Pr (fun x : KSample Rk M Re K0 Zx T Key Ω × Key =>
          Q1k P π qH A x.1 ∧ GoodK P π qH A i x.1) :=
        Pr_le_sum_cover _ _ (fun x _ => goodK_cover P π qH A x.1)
    _ ≤ ∑ i, Pr (fun x : KSample Rk M Re K0 Zx T Key Ω × Key => Q2k P π qH A (x, i)) := by
        refine Finset.sum_le_sum fun i _ => ?_
        refine Pr_le_of_injective (fun x => ⟨phiK P π qH A x.1, ?_⟩) ?_
        · obtain ⟨hq, hg⟩ := x.2
          obtain ⟨hrk, hm, hre, hG, hk, hb, hω⟩ := phiK_fst_fields P π qH A x.1
          have hpk : (phiK P π qH A x.1).1.pk P = x.1.1.pk P := by
            unfold KSample.pk; rw [hrk]
          have hct : (phiK P π qH A x.1).1.ctI P = x.1.1.ctI P := by
            unfold KSample.ctI; rw [hpk, hm, hre]
          have hps : (pstar P π A (phiK P π qH A x.1).1 ((phiK P π qH A x.1).1.ctI P)).1 =
              (pstar P π A x.1.1 (x.1.1.ctI P)).1 := by
            unfold pstar chal
            rw [hct, hpk, hω, hG, hm]
            exact hsOf_congr π.salt _ _ (phiK_R_inl P π qH A x.1) _ _
          unfold Q2k
          dsimp only
          rw [hps, hm, hpk, hct, hk, hω, sim_eq_g1k P π qH A i x.1 hg]
          exact hq
        · intro x y hxy
          exact Subtype.ext (phiK_injOn P π qH A i x.1 y.1 x.2.2 y.2.2 (congrArg Subtype.val hxy))
    _ = (qH + 1) * Pr (Q2k P π qH A) := by
        rw [Pr_index (n := qH + 1) (fun (x : KSample Rk M Re K0 Zx T Key Ω × Key)
          (i : Fin (qH + 1)) => Q2k P π qH A (x, i))]
        push_cast
        have : ((qH : ℝ) + 1) ≠ 0 := by positivity
        field_simp

end Probabilities2

/-! ### The IND-CPA reduction -/

/-- `hit` as a scan of the query list. -/
def hitB (h : List (KX M K0 Zx T Key)) (hs : Key) (m : M) : Bool :=
  h.any fun y => match y with
    | .inl m' => decide (m' = m)
    | .inr (h', .inr _) => decide (h' = hs)
    | .inr (_, .inl _) => false

omit [DecidableEq T] [DecidableEq K0] [DecidableEq Zx] [Inhabited Key] in
theorem hitB_iff (h : List (KX M K0 Zx T Key)) (hs : Key) (m : M) :
    hitB h hs m = true ↔ hit h hs m := by
  unfold hitB hit
  rw [List.any_eq_true]
  constructor
  · rintro ⟨y, hy, hf⟩
    rcases y with m' | ⟨h', q | t⟩
    · simp only [decide_eq_true_eq] at hf; subst hf; exact Or.inl hy
    · simp at hf
    · simp only [decide_eq_true_eq] at hf; subst hf; exact Or.inr ⟨t, hy⟩
  · rintro (hm | ⟨t, ht⟩)
    · exact ⟨_, hm, by simp⟩
    · exact ⟨_, ht, by simp⟩

/-- **The reduction.** It draws two messages, runs the adversary on the challenge with its own
`G` and `HMAC`, a fresh decapsulation answer and a guessed index, and answers with the message
the adversary used (queried `G` at, or `HMAC` under its handshake secret), or a coin. -/
def kred (A : KAdv PK C Aux M K0 Zx T Re Key Ω) : CpaAdv PK M C (KRed M K0 Re Zx T Key Ω qH) where
  choose _ ρ := (ρ.m0, ρ.m1)
  guess pk c ρ :=
    let h := (simRunK qH A pk c ρ.k ρ.ω ρ.G ρ.R ρ.kbar ρ.i).hist
    let x := π.xs (A.aux pk c ρ.ω)
    let q0 := hitB h (hsOf π.salt ρ.R (ρ.G ρ.m0).1 x) ρ.m0
    let q1 := hitB h (hsOf π.salt ρ.R (ρ.G ρ.m1).1 x) ρ.m1
    if q0 = true ∧ ¬q1 = true then false else if q1 = true ∧ ¬q0 = true then true else ρ.coin

/-- The reduction's sample space is `G2`'s times the unused message and the coin. -/
def kcpaEquiv : CpaSample Rk Re (KRed M K0 Re Zx T Key Ω qH) ≃ KZ Rk M Re K0 Zx T Key Ω qH where
  toFun x := (((⟨x.rk, if x.b then x.ω.m1 else x.ω.m0, x.re, x.ω.G, x.ω.R, x.ω.k, x.b, x.ω.ω⟩,
    x.ω.kbar), x.ω.i), (if x.b then x.ω.m0 else x.ω.m1, x.ω.coin))
  invFun y := ⟨y.1.1.1.rk, y.1.1.1.re, y.1.1.1.b,
    ⟨if y.1.1.1.b then y.2.1 else y.1.1.1.m, if y.1.1.1.b then y.1.1.1.m else y.2.1, y.1.2, y.1.1.2,
      y.1.1.1.k, y.1.1.1.G, y.1.1.1.R, y.1.1.1.ω, y.2.2⟩⟩
  left_inv x := by
    obtain ⟨rk, re, b, ⟨m0, m1, i, kbar, k, G, R, ω, coin⟩⟩ := x
    cases b <;> rfl
  right_inv y := by
    obtain ⟨⟨⟨⟨rk, m, re, G, R, k, b, ω⟩, kbar⟩, i⟩, m', coin⟩ := y
    cases b <;> rfl

/-- The simulation's history does not change when the oracles change off it. -/
theorem simRunK_congr (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (pk : PK) (c : C) (k : Key) (ω : Ω)
    (G G' : M → K0 × Re) (R R' : RDom K0 Zx T Key → Key) (kbar : Key) (i : ℕ)
    (h : ∀ x ∈ (simRunK qH A pk c k ω G R kbar i).hist, orc G' R' x = orc G R x) :
    simRunK qH A pk c k ω G' R' kbar i = simRunK qH A pk c k ω G R kbar i := by
  unfold simRunK
  apply run_congr
  · intro h' x hx
    have hxm := hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
    unfold progHash
    by_cases hc : (h' ++ [x])[i]? = some x
    · simp only [hc, ↓reduceIte]
    · simp only [hc, ↓reduceIte]
      exact (h x hxm).symm
  · intro _ _ _; rfl

section OtherHit
variable [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx] [Fintype T]
  [Fintype Key]

omit [DecidableEq C] [DecidableEq Aux] in
/-- A run that reads neither the other message nor `G` and HMAC off its own queries uses the other
message (queries `G` at it, or HMAC under its handshake secret) with probability at most
`qH/|M| + qH/|K0| + qH/|Key|`: the resampling argument of `other_hit_le`, for any such run. -/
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

end OtherHit

section Probabilities3
variable [Fintype Rk] [Fintype M] [Fintype Re] [Fintype K0] [Fintype Zx] [Fintype T]
  [Fintype Key] [Fintype Ω]
  [Nonempty Rk] [Nonempty M] [Nonempty Re] [Nonempty K0] [Nonempty Ω]

omit [Nonempty Rk] [Nonempty Re] [Nonempty Ω] in
/-- The message the challenge does not encrypt is used by the adversary with probability at most
`qH/|M| + qH/|K0| + qH/|Key|`. -/
theorem other_hit_le (A : KAdv PK C Aux M K0 Zx T Re Key Ω) :
    Pr (fun z : KZ Rk M Re K0 Zx T Key Ω qH =>
      hit (simRunK qH A (z.1.1.1.pk P) (z.1.1.1.ctI P) z.1.1.1.k z.1.1.1.ω z.1.1.1.G z.1.1.1.R
          z.1.1.2 z.1.2).hist
        (hsOf π.salt z.1.1.1.R (z.1.1.1.G z.2.1).1
          (π.xs (A.aux (z.1.1.1.pk P) (z.1.1.1.ctI P) z.1.1.1.ω))) z.2.1) ≤
      qH / Fintype.card M + qH / Fintype.card K0 + qH / Fintype.card Key := by
  exact other_hit_gen qH π.salt
    (fun z : KZ Rk M Re K0 Zx T Key Ω qH =>
      (simRunK qH A (z.1.1.1.pk P) (z.1.1.1.ctI P) z.1.1.1.k z.1.1.1.ω z.1.1.1.G z.1.1.1.R z.1.1.2 z.1.2).hist)
    (fun z => π.xs (A.aux (z.1.1.1.pk P) (z.1.1.1.ctI P) z.1.1.1.ω))
    (fun z => run_hist_length qH _ _ _ [] none (Nat.zero_le _))
    (fun _ _ => rfl)
    (fun z G' hG' => congrArg Out.hist (simRunK_congr qH A _ _ _ _ _ G' _ _ _ _ (fun x hx => by
      rcases x with m | y
      · simp [orc, hG' m hx]
      · rfl)))
    (fun z R' hR' => congrArg Out.hist (simRunK_congr qH A _ _ _ _ _ _ _ R' _ _ (fun x hx => by
      rcases x with m | y
      · rfl
      · simp [orc, hR' y hx])))
    (fun _ _ => rfl) (fun _ _ => rfl)

/-- The simulation's history inside the reduction. -/
def kcpaHist (A : KAdv PK C Aux M K0 Zx T Re Key Ω) (x : CpaSample Rk Re (KRed M K0 Re Zx T Key Ω qH)) :
    List (KX M K0 Zx T Key) :=
  (simRunK qH A (P.keygen x.rk).1 (P.enc (P.keygen x.rk).1 (if x.b then x.ω.m1 else x.ω.m0) x.re)
    x.ω.k x.ω.ω x.ω.G x.ω.R x.ω.kbar x.ω.i).hist

/-- **Hop 3** (`G2` to IND-CPA). -/
theorem g2_cpak (A : KAdv PK C Aux M K0 Zx T Re Key Ω) :
    Pr (Q2k P π qH A) ≤ 2 * advCpa P (kred π qH A) +
      (qH / Fintype.card M + qH / Fintype.card K0 + qH / Fintype.card Key) := by
  let xOf : CpaSample Rk Re (KRed M K0 Re Zx T Key Ω qH) → Zx := fun x =>
    π.xs (A.aux (P.keygen x.rk).1 (P.enc (P.keygen x.rk).1 (if x.b then x.ω.m1 else x.ω.m0) x.re)
      x.ω.ω)
  let Q : CpaSample Rk Re (KRed M K0 Re Zx T Key Ω qH) → Prop := fun x =>
    hit (kcpaHist P qH A x)
      (hsOf π.salt x.ω.R (x.ω.G (if x.b then x.ω.m1 else x.ω.m0)).1 (xOf x))
      (if x.b then x.ω.m1 else x.ω.m0)
  let B : CpaSample Rk Re (KRed M K0 Re Zx T Key Ω qH) → Prop := fun x =>
    hit (kcpaHist P qH A x)
      (hsOf π.salt x.ω.R (x.ω.G (if x.b then x.ω.m0 else x.ω.m1)).1 (xOf x))
      (if x.b then x.ω.m0 else x.ω.m1)
  have hQ : Pr Q = Pr (Q2k P π qH A) := by
    rw [← Pr_fst (T := M × Bool) (Q2k P π qH A), ← Pr_equiv (kcpaEquiv qH)]
    rfl
  have hB : Pr B ≤ qH / Fintype.card M + qH / Fintype.card K0 + qH / Fintype.card Key := by
    refine le_trans (le_of_eq ?_) (other_hit_le P π qH A)
    rw [← Pr_equiv (kcpaEquiv qH)]
    rfl
  have hwin : ∀ x, cpaWin P (kred π qH A) x ↔
      (Q x ∧ ¬B x) ∨ ((Q x ↔ B x) ∧ x.ω.coin = x.b) := by
    intro x
    unfold cpaWin kred
    dsimp only [Q, B, xOf, kcpaHist]
    cases x.b <;> simp only [Bool.false_eq_true, ↓reduceIte]
    · rw [decision_false, hitB_iff, hitB_iff]
    · rw [decision_true, hitB_iff, hitB_iff]
  let σ : CpaSample Rk Re (KRed M K0 Re Zx T Key Ω qH) →
      CpaSample Rk Re (KRed M K0 Re Zx T Key Ω qH) :=
    fun x => { x with ω := { x.ω with coin := !x.ω.coin } }
  have hσ : Function.Involutive σ := fun x => by simp [σ]
  have hcoin := Pr_half_of_involution σ hσ (fun x => Q x ↔ B x) (fun x => x.ω.coin = x.b)
    (fun _ => Iff.rfl) (fun x => by
      change (!x.ω.coin) = x.b ↔ ¬x.ω.coin = x.b
      cases x.ω.coin <;> cases x.b <;> simp)
  clear_value Q B
  have hsplit : Pr (cpaWin P (kred π qH A)) =
      Pr (fun x => Q x ∧ ¬B x) + Pr (fun x => (Q x ↔ B x) ∧ x.ω.coin = x.b) := by
    rw [← Pr_split (cpaWin P (kred π qH A)) (fun x => ¬(Q x ↔ B x))]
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
  have hadv : Pr (cpaWin P (kred π qH A)) - 1 / 2 ≤ advCpa P (kred π qH A) := le_abs_self _
  have hnn := Pr_nonneg (fun x => B x ∧ ¬Q x)
  rw [← hQ]
  linarith

/-- **IND-1CCA of the transcript-bound KEM under the TLS 1.3 key derivation**, in the random-
oracle model for `G` and HMAC: for every adversary,
`Adv ≤ 2 Pr[Col] + 4 (qH+1) Adv^{IND-CPA}(kred A) + 2 qH (qH+1) (1/|M| + 1/|K0| + 1/|Key|)`. -/
theorem tls_le (A : KAdv PK C Aux M K0 Zx T Re Key Ω) :
    advTls P π qH A ≤ 2 * Pr (Colk P π qH A) + 4 * (qH + 1) * advCpa P (kred π qH A) +
      2 * qH * (qH + 1) *
        (1 / Fintype.card M + 1 / Fintype.card K0 + 1 / Fintype.card Key) := by
  have h1 := tls_le_Q1 P π qH A
  have h2 := g1_g2k P π qH A
  have h3 := g2_cpak P π qH A
  have hq : (0 : ℝ) ≤ qH + 1 := by positivity
  have h4 := mul_le_mul_of_nonneg_left h3 hq
  have h5 : ((qH : ℝ) + 1) * (2 * advCpa P (kred π qH A) +
      (qH / Fintype.card M + qH / Fintype.card K0 + qH / Fintype.card Key)) =
      2 * (qH + 1) * advCpa P (kred π qH A) +
        qH * (qH + 1) * (1 / Fintype.card M + 1 / Fintype.card K0 + 1 / Fintype.card Key) := by
    ring
  linarith

/-- With a collision-free transcript hash the collision term vanishes. -/
theorem tls_le_inj (htr : Function.Injective π.tr) (A : KAdv PK C Aux M K0 Zx T Re Key Ω) :
    advTls P π qH A ≤ 4 * (qH + 1) * advCpa P (kred π qH A) +
      2 * qH * (qH + 1) *
        (1 / Fintype.card M + 1 / Fintype.card K0 + 1 / Fintype.card Key) := by
  have h := tls_le P π qH A
  rw [Colk_zero P π qH htr A] at h
  linarith

end Probabilities3

/-! ## At the real K-PKE -/

namespace MlKem

open PqTlsn.Spec.MlKem

/-- **The ML-KEM handshake under the TLS 1.3 key derivation, at the real K-PKE.** `realPke p` is
K-PKE of FIPS 203 (`p = mlkem768` or `mlkem1024`), the 32-byte message `m`, coins `r` and shared
secret `K` are `B32`, `G` and HMAC are the random oracles, `Key` is the HMAC output (32 bytes for
the SHA-256 suites, 48 for SHA-384), and `π` fixes the salt, the X25519 secret as a function of
the adversary's `aux` (`Zx = Unit` for `MLKEM768`/`MLKEM1024`) and the transcript hash. -/
theorem tls_real_bound (p : Params) {Aux Zx T Key Ω : Type} [DecidableEq Aux] [Fintype Zx]
    [DecidableEq Zx] [Fintype T] [DecidableEq T] [Fintype Key] [DecidableEq Key] [Inhabited Key]
    [Fintype Ω] [Nonempty Ω] (π : KdfParams Bytes Aux Zx T Key) (qH : ℕ)
    (A : KAdv Bytes Bytes Aux B32 B32 Zx T B32 Key Ω) :
    advTls (realPke p) π qH A ≤ 2 * Pr (Colk (realPke p) π qH A) +
      4 * (qH + 1) * advCpa (realPke p) (kred π qH A) +
      2 * qH * (qH + 1) * (1 / 2 ^ 256 + 1 / 2 ^ 256 + 1 / Fintype.card Key) := by
  have h := tls_le (realPke p) π qH A
  rw [card_B32] at h
  exact_mod_cast h

/-- The SHA-256 suites: the HMAC output is 32 bytes, and the last term is
`6 qH (qH + 1) / 2^256`. -/
theorem tls_real_bound_sha256 (p : Params) {Aux Zx T Ω : Type} [DecidableEq Aux] [Fintype Zx]
    [DecidableEq Zx] [Fintype T] [DecidableEq T] [Fintype Ω] [Nonempty Ω]
    (π : KdfParams Bytes Aux Zx T B32) (qH : ℕ) (A : KAdv Bytes Bytes Aux B32 B32 Zx T B32 B32 Ω) :
    advTls (realPke p) π qH A ≤ 2 * Pr (Colk (realPke p) π qH A) +
      4 * (qH + 1) * advCpa (realPke p) (kred π qH A) + 6 * qH * (qH + 1) / 2 ^ 256 := by
  have h := tls_real_bound p π qH A
  rw [card_B32] at h
  have e : (2 : ℝ) * qH * (qH + 1) * (1 / 2 ^ 256 + 1 / 2 ^ 256 + 1 / ((2 ^ 256 : ℕ) : ℝ)) =
      6 * qH * (qH + 1) / 2 ^ 256 := by push_cast; ring
  linarith

end MlKem

end PqTlsnGames
