/-!
# One decapsulation per key share

The distributed client decapsulates with `K = G(m ‖ H(ek))` and no Fujisaki-Okamoto
re-encryption. That KEM is IND-1CCA once the ciphertext is hashed into the key schedule, against an
adversary with **one** decapsulation query: `PqTlsnGames.ind1cca_le` in `lean-games/`, whose
decapsulation oracle answers only its first query (`PqTlsnGames.run`). The one-query attack on the
unbound KEM is an adversary in that game (`PqTlsnGames.Toy.unbound_attack_advantage`).

This file proves the protocol side of the one-query assumption: a party's key share is consumed by
a decapsulation attempt whatever its outcome (`OneShot.attempt`, the model of
`pqtlsn_mpc::session::EphemeralKeyShare`), so any sequence of attempts, failed or not, gets at most
one answer (`at_most_one_answer`).
-/

namespace PqTlsn.OneShotKeyShare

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

end PqTlsn.OneShotKeyShare
