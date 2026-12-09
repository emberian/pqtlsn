/-!
# Skipping the Fujisaki-Okamoto re-encryption for a single-use TLS 1.3 client key

The distributed client decapsulates with `K = G(m ‖ H(ek))` and no re-encryption check. That KEM
on its own is not IND-1CCA: Huguenin-Dumittan and Vaudenay (Eurocrypt 2022, ePrint 2021/844,
"Remark on IND-CPA vs IND-1CCA") break it with one decapsulation query, by asking for
`ct* + δ`, which decrypts to the same `m*`. Security comes from the TLS 1.3 key schedule hashing
the ciphertext through the transcript: the traffic secrets are `KDF(K, H(ClientHello ‖
ServerHello(ct)))`, the `T_H` transform of HDV22 and of Jiang, Ma and Zhang (Asiacrypt 2023,
ePrint 2023/007), and the MPC adds the requirement that every notary party computes that hash
itself over the ciphertext it decapsulates and answers at most one query per key.

This file contains what an eventual game-based proof is built from, and nothing that restates
its own hypothesis:

* `KPke`: one coefficient of ML-KEM's K-PKE over the real `ℤ_3329`, with noise, message encoding
  `m · ⌈q/2⌋` and the FIPS 203 decode `Compress_1`.
* `maul_keeps_message`: adding `δ` to `v` keeps the decrypted message whenever the decryption
  noise stays clear of the boundaries; `unbound_attack`: a concrete honest encryption where
  the mauled ciphertext is a different, legal one-time query whose answer under the unbound KEM
  is the challenge key, for every hash `G`.
* `bound_answer_independent`: under the transcript-bound key schedule, the one query's answer
  never evaluates the key-derivation oracle at the challenge point, so any two oracles that
  differ only there give the same answer (the step at which the random-oracle proof hands the
  challenge key a fresh uniform value). `unbound_answer_depends` shows the same statement is
  false without the binding.
* `OneShot`: the notary's key-share state; `at_most_one_answer` proves that any sequence of
  queries, failed or not, gets at most one decapsulation.
* `Jmz23`: the assumptions as named hypotheses, with the bounds of JMZ23 Theorems 4.1 and 4.2
  written out, and `session_bound`, which applies the ROM bound to a query sequence the
  notary admitted.
-/

namespace PqTlsn.EphemeralFo

/-! ## One coefficient of K-PKE over `ℤ_3329` -/

/-- The ML-KEM modulus. -/
abbrev q : Nat := 3329

/-- `⌈q/2⌋`, the encoding of a one bit. -/
abbrev half : Nat := 1665

/-- FIPS 203 `Compress_1` on a coefficient `w < q`: one iff `q/4 < w < 3q/4`. -/
def decode (w : Nat) : Bool := decide (q < 4 * w ∧ 4 * w < 3 * q)

/-- A K-PKE ciphertext of one coefficient. -/
structure Ct where
  u : Nat
  v : Nat
  deriving DecidableEq, Repr

/-- Reduce an integer modulo `q`. -/
def red (x : Int) : Nat := (x % 3329).toNat

/-- Key generation: `t = a s + e`. Secrets and noise are integers in `[-η, η]`. -/
def pk (a s e : Int) : Nat := red (a * s + e)

/-- Encryption of bit `m` under `(a, t)` with randomness `r, e₁, e₂`. -/
def enc (a t : Int) (m : Bool) (r e₁ e₂ : Int) : Ct :=
  { u := red (a * r + e₁), v := red (t * r + e₂ + (if m then (half : Int) else 0)) }

/-- Decryption: decode `v - s u`. -/
def dec (s : Int) (c : Ct) : Bool := decode (red ((c.v : Int) - s * (c.u : Int)))

/-- The mauled ciphertext of the HDV22 attack: `v + δ`. -/
def maul (δ : Nat) (c : Ct) : Ct := { c with v := (c.v + δ) % q }

/-- `w` is at distance at least `d` from both decision boundaries. -/
abbrev ClearBy (d w : Nat) : Prop :=
  4 * w + 4 * d ≤ q ∨ (q + 4 * d ≤ 4 * w ∧ 4 * w + 4 * d ≤ 3 * q) ∨ 3 * q + 4 * d ≤ 4 * w

theorem red_spec (x : Int) : (red x : Int) = x % 3329 ∧ red x < 3329 := by
  unfold red
  have h0 : 0 ≤ x % 3329 := Int.emod_nonneg x (by decide)
  have h1 : x % 3329 < 3329 := Int.emod_lt_of_pos x (by decide)
  have e : ((x % 3329).toNat : Int) = x % 3329 := Int.toNat_of_nonneg h0
  refine ⟨e, ?_⟩
  omega

/-- Mauling by `δ` keeps the decoded message whenever `w = v - s u` is at distance more than
`δ` from both boundaries. -/
theorem maul_keeps_message (s : Int) (c : Ct) (δ : Nat)
    (hclear : ClearBy (δ + 1) (red ((c.v : Int) - s * (c.u : Int)))) :
    dec s (maul δ c) = dec s c := by
  unfold dec maul decode
  simp only
  have h1 := red_spec ((c.v : Int) - s * (c.u : Int))
  have h2 := red_spec ((((c.v + δ) % q : Nat) : Int) - s * (c.u : Int))
  generalize red ((c.v : Int) - s * (c.u : Int)) = w at *
  generalize red ((((c.v + δ) % q : Nat) : Int) - s * (c.u : Int)) = w' at *
  generalize s * (c.u : Int) = su at *
  -- `w' = (w + δ) mod q`.
  have hw' : w' = (w + δ) % 3329 := by
    simp only [q] at *
    omega
  subst hw'
  unfold ClearBy at hclear
  simp only [q] at *
  by_cases a : 3329 < 4 * w ∧ 4 * w < 3 * 3329 <;>
    by_cases b : 3329 < 4 * ((w + δ) % 3329) ∧ 4 * ((w + δ) % 3329) < 3 * 3329 <;>
    simp only [a, b, decide_false] <;> omega

/-! ### The attack on the unbound KEM, on concrete numbers -/

/-- An honest key and encryption of `m = 1`, with every noise term at the CBD₂ extreme. -/
def a₀ : Int := 1234
def s₀ : Int := 2
def e₀ : Int := -2
def t₀ : Nat := pk a₀ s₀ e₀
def ctStar : Ct := enc a₀ t₀ true 2 2 (-2)

/-- The unbound KEM's key, `G(m)` (ML-KEM's `G(m ‖ H(ek))` with `ek` fixed). -/
def unboundKey {K : Type} (G : Bool → K) (s : Int) (c : Ct) : K := G (dec s c)

/-- One legal query (`maul 1 ctStar ≠ ctStar`) whose answer under the unbound KEM equals the
challenge key, for every `G`: the KEM is not IND-1CCA. -/
theorem unbound_attack {K : Type} (G : Bool → K) :
    maul 1 ctStar ≠ ctStar ∧ unboundKey G s₀ (maul 1 ctStar) = unboundKey G s₀ ctStar := by
  refine ⟨by decide, ?_⟩
  unfold unboundKey
  have : dec s₀ (maul 1 ctStar) = dec s₀ ctStar := by decide
  rw [this]

/-- The honest decryption is correct, and the decryption noise is far from the boundaries
(so `maul_keeps_message` applies with room to spare). -/
theorem ctStar_correct : dec s₀ ctStar = true ∧ ClearBy 100 (red ((ctStar.v : Int) - s₀ * (ctStar.u : Int))) := by
  decide

/-! ## The transcript-bound key schedule -/

/-- A ciphertext inside `ServerHello`: a fixed header, then both coordinates at fixed positions
(fixed length, so the encoding is injective). -/
def serverHello (c : Ct) : List Nat := [2, 0, 0, 4, c.u, c.v]

theorem serverHello_injective (c c' : Ct) (h : serverHello c = serverHello c') : c = c' := by
  cases c
  cases c'
  simp only [serverHello, List.cons.injEq] at h
  simp only [Ct.mk.injEq]
  exact ⟨h.2.2.2.2.1, h.2.2.2.2.2.1⟩

/-- The transcript the hash is taken over: `ClientHello ‖ ServerHello(ct)`. -/
def transcript (clientHello : List Nat) (c : Ct) : List Nat := clientHello ++ serverHello c

/-- The traffic secret: the key-derivation oracle at `(K, transcript)`. The transcript hash is
folded into the oracle's input (both are random oracles in the proofs). -/
def trafficSecret {K T : Type} (kdf : K × List Nat → T) (K₀ : K) (ch : List Nat) (c : Ct) : T :=
  kdf (K₀, transcript ch c)

/-- The one decapsulation query of the bound KEM: the party decrypts `c'` and derives the
secret over the transcript containing `c'`. -/
def boundAnswer {K T : Type} (G : Bool → K) (kdf : K × List Nat → T) (s : Int) (ch : List Nat) (c' : Ct) : T :=
  trafficSecret kdf (G (dec s c')) ch c'

/-- The answer to a query `c' ≠ c*` never evaluates the key-derivation oracle at the challenge
point: two oracles that differ only at `(K*, transcript(c*))` give the same answer, whatever `K*`
is, including when `c'` decrypts to the same message. -/
theorem bound_answer_independent {K T : Type} (G : Bool → K) (kdf kdf' : K × List Nat → T)
    (s : Int) (ch : List Nat) (cStar c' : Ct) (hne : c' ≠ cStar) (Kstar : K) (hagree : ∀ x, x ≠ (Kstar, transcript ch cStar) → kdf x = kdf' x) :
    boundAnswer G kdf s ch c' = boundAnswer G kdf' s ch c' := by
  unfold boundAnswer trafficSecret
  apply hagree
  intro h
  have ht : transcript ch c' = transcript ch cStar := (Prod.mk.inj h).2
  unfold transcript at ht
  exact hne (serverHello_injective c' cStar (List.append_cancel_left ht))

/-- Without the binding the same statement fails: for the mauled query, two hashes that differ
only at the challenge message give different answers, so the answer reveals the challenge key. -/
theorem unbound_answer_depends :
    ∃ G G' : Bool → Nat, (∀ b, b ≠ dec s₀ ctStar → G b = G' b) ∧
      unboundKey G s₀ (maul 1 ctStar) ≠ unboundKey G' s₀ (maul 1 ctStar) := by
  refine ⟨fun _ => 0, fun b => if b = dec s₀ ctStar then 1 else 0, ?_, ?_⟩
  · intro b hb; simp [hb]
  · unfold unboundKey; decide

/-! ## One query per key share -/

/-- A party's state: the key share, until its one decapsulation. -/
structure OneShot (Key : Type) where
  key : Option Key

/-- A decapsulation attempt consumes the key share first, whatever happens next: it answers
`some` only when the key share was still present and the checks (`ok`) pass. -/
def OneShot.attempt {Key A : Type} (st : OneShot Key) (ok : Bool) (answer : Key → A) : OneShot Key × Option A :=
  match st.key with
  | none => ({ key := none }, none)
  | some k => ({ key := none }, if ok then some (answer k) else none)

/-- Run a sequence of attempts (each with its own check outcome). -/
def OneShot.run {Key A : Type} (answer : Key → A) : OneShot Key → List Bool → List (Option A)
  | _, [] => []
  | st, ok :: rest => let (st', a) := st.attempt ok answer; a :: OneShot.run answer st' rest

/-- Number of answered attempts. -/
def answered {A : Type} (xs : List (Option A)) : Nat := (xs.filter Option.isSome).length

theorem run_consumed {Key A : Type} (answer : Key → A) (oks : List Bool) :
    answered (OneShot.run answer ({ key := none } : OneShot Key) oks) = 0 := by
  induction oks with
  | nil => rfl
  | cons ok rest ih =>
    simp only [OneShot.run, OneShot.attempt, answered, List.filter_cons, Option.isSome_none] at *
    exact ih

/-- Any sequence of attempts, failed or not, gets at most one decapsulation: a failed or
refused attempt does not leave a key share for a retry. -/
theorem at_most_one_answer {Key A : Type} (answer : Key → A) (st : OneShot Key) (oks : List Bool) :
    answered (OneShot.run answer st oks) ≤ 1 := by
  cases oks with
  | nil => simp [OneShot.run, answered]
  | cons ok rest =>
    have h := run_consumed (A := A) answer rest
    unfold answered at h
    cases hk : st.key <;> cases ok <;>
      simp only [OneShot.run, OneShot.attempt, hk, answered, List.filter_cons, Option.isSome_some,
        Option.isSome_none, Bool.false_eq_true, ↓reduceIte, List.length_cons] <;> omega

/-! ## The assumptions, as named hypotheses -/

/-- Advantages are stated as numerators over the common denominator `2^256 = |M|` (the ML-KEM
message space), so the bounds stay in natural numbers. -/
abbrev unit : Nat := 2 ^ 256

/-- JMZ23 Theorem 4.1 (ROM): `Adv^{IND-1CCA}_{T_H} ≤ 2(q_H + 1) · Adv^{IND-CPA}_{PKE} +
2 q_H (q_H + 1) / |M|`, with every advantage multiplied by `|M|`. -/
def jmz23Rom (qH advCpa : Nat) : Nat := 2 * (qH + 1) * advCpa + 2 * qH * (qH + 1)

/-- JMZ23 Theorem 4.2 (QROM), squared to stay in natural numbers:
`(Adv^{IND-1CCA} - 1/|K|)^2 ≤ 36 (q_H + 1)^2 (4 Adv^{IND-CPA} + 2 (q_H + 1)^2 / |M|)`, every
advantage again multiplied by `|M|` (so the right side carries one more factor `|M|`). -/
def Jmz23QromHolds (qH adv1cca advCpa invK : Nat) : Prop :=
  (adv1cca - invK) ^ 2 ≤ 36 * (qH + 1) ^ 2 * (4 * advCpa + 2 * (qH + 1) ^ 2) * unit

/-- The hypotheses the eventual proof rests on, by name: IND-CPA of K-PKE (an advantage bound),
the random-oracle model for the key derivation (stated as the JMZ23 bound for every adversary
that makes at most one decapsulation query), and the tightness lower bound of JMZ23 Theorem 5.1
(an IND-1CCA attack with advantage about `q / (e |M|)` exists for malleable PKEs such as
Kyber's), recorded so that nothing downstream claims a tight reduction. -/
structure Jmz23 (Adversary : Type) where
  /-- Random-oracle queries of an adversary. -/
  qH : Adversary → Nat
  /-- Decapsulation queries of an adversary. -/
  queries : Adversary → Nat
  /-- IND-1CCA advantage against `T_H[K-PKE, KDF]`, times `|M|`. -/
  adv1cca : Adversary → Nat
  /-- IND-CPA advantage of K-PKE against the reduction built from an adversary, times `|M|`. -/
  advCpa : Adversary → Nat
  /-- JMZ23 Theorem 4.1 for adversaries with at most one decapsulation query. -/
  rom : ∀ A, queries A ≤ 1 → adv1cca A ≤ jmz23Rom (qH A) (advCpa A)
  /-- JMZ23 Theorem 5.1: some adversary has advantage at least `q_H / 3` (times `|M|`, using
  `1/e > 1/3`); the reduction cannot be tight. -/
  not_tight : ∃ A, queries A ≤ 1 ∧ qH A / 3 ≤ adv1cca A

/-- The session bound: an adversary whose decapsulation queries reach a notary party only
through `OneShot.run` makes at most one, so the ROM bound applies to it. -/
theorem session_bound {Adversary Key Ans : Type} (H : Jmz23 Adversary) (A : Adversary)
    (answer : Key → Ans) (st : OneShot Key) (oks : List Bool)
    (hq : H.queries A = answered (OneShot.run answer st oks)) :
    H.adv1cca A ≤ jmz23Rom (H.qH A) (H.advCpa A) :=
  H.rom A (hq ▸ at_most_one_answer answer st oks)

end PqTlsn.EphemeralFo
