import PqTlsnGames.Derand
import PqTlsn.Spec.MlKem

/-!
# The game theorems at the real K-PKE

`realPke p` is K-PKE of `lean/PqTlsn/Spec/MlKem.lean` (Algorithms 13–15, the definitions checked
against the NIST ACVP vectors, with SHA-3 inside key generation and encryption as FIPS 203
specifies), for `p = mlkem768` or `mlkem1024`, with the 32-byte seed `d`, message `m` and coins
`r` drawn uniformly. Ciphertexts and keys are the byte strings the spec produces.

The IND-CPA term `advCpa (realPke p) (reduction qH A)` is the IND-CPA game over this real scheme
played by the explicit reduction; that K-PKE is IND-CPA (Module-LWE, and SHAKE as a PRF/XOF) is
assumed, not proved.

* `real_bound`: independent encryption coins (JMZ23's `T_RH[K-PKE, H]`), any transcript map, the
  transcript-collision term `Pr[Col]` explicit (zero when `tr` is injective).
* `real_derand_bound`: coins `r = G(m ‖ H(ek))` as in ML-KEM (Algorithm 17).
-/

namespace PqTlsnGames.MlKem

open PqTlsn.Spec.MlKem

/-- 32 bytes as a finite type. -/
abbrev B32 := Fin 32 → Fin 256

def toBytes (x : B32) : Bytes := List.ofFn fun i => UInt8.ofNat (x i)
def fromBytes (l : Bytes) : B32 := fun i => ⟨(l.getD i.val 0).toNat % 256, Nat.mod_lt _ (by norm_num)⟩

/-- The real K-PKE as a `Pke`. -/
def realPke (p : Params) : Pke B32 B32 Bytes Bytes B32 Bytes where
  keygen d := kpkeKeyGen p sha3 (toBytes d)
  enc ek m r := kpkeEncrypt p sha3 ek (toBytes m) (toBytes r)
  dec dk c := fromBytes (kpkeDecrypt p dk c)

theorem card_B32 : Fintype.card B32 = 2 ^ 256 := by
  simp only [Fintype.card_fun, Fintype.card_fin]
  norm_num

/-- **The transcript-bound FO-less key over the real K-PKE** (independent coins). -/
theorem real_bound (p : Params) {T K Ω : Type} [Fintype T] [DecidableEq T] [Fintype K] [Inhabited K]
    [Fintype Ω] [Nonempty Ω] (tr : Bytes → T) (qH : ℕ) (A : CcaAdv Bytes Bytes B32 T K Ω) :
    advCca1 (realPke p) tr qH A ≤ Pr (Col (realPke p) tr qH A) +
      (2 * (qH + 1) * advCpa (realPke p) (reduction qH A) + qH * (qH + 1) / 2 ^ 256) := by
  have h := ind1cca_le_col (realPke p) tr qH A
  rw [card_B32] at h
  exact_mod_cast h

/-- **ML-KEM's derandomised coins over the real K-PKE.** -/
theorem real_derand_bound (p : Params) {T K Ω : Type} [Fintype T] [DecidableEq T] [Fintype K]
    [Inhabited K] [Fintype Ω] [Nonempty Ω] (tr : Bytes → T) (qH : ℕ)
    (A : CcaAdv Bytes Bytes B32 (Option T) (K × B32) Ω) :
    advDerand (realPke p) tr qH A ≤ 2 * Pr (Col (realPke p) (trS tr) qH A) +
      2 * (2 * (qH + 1) * advCpa (realPke p) (reduction qH A) + qH * (qH + 1) / 2 ^ 256) := by
  have h := derand_le (realPke p) tr qH A
  rw [card_B32] at h
  exact_mod_cast h

/-- The correctness error of the real K-PKE: the probability, over uniform `d`, `m`, `r`, that
decryption of an honest encryption is not the message. The security theorems above do not use
it (they hold for any decryption function); it bounds only completeness, the probability that
an honest client and server derive different keys. -/
noncomputable def delta (p : Params) : ℝ :=
  Pr fun x : B32 × B32 × B32 =>
    (realPke p).dec ((realPke p).keygen x.1).2 ((realPke p).enc ((realPke p).keygen x.1).1 x.2.1 x.2.2)
      ≠ x.2.1

end PqTlsnGames.MlKem
