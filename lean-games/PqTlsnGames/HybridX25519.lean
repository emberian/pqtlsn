import PqTlsnGames.Hybrid
import PqTlsnGames.KPke
import PqTlsn.Spec.X25519

/-!
# `sk_le` with the X25519 exchange as the secret source

`Hybrid.sk_le` is stated for any secret source `(pub, ss)`. Here the source is RFC 7748 X25519 as
specified in `../lean/PqTlsn/Spec/X25519.lean` (checked in the kernel against the RFC's test vectors):
the notary's and the server's 32-byte scalars `a`, `b` are drawn uniformly, the public view is the two
public keys `X25519(a, 9)`, `X25519(b, 9)`, and the shared secret is `X25519(a, X25519(b, 9))`.

The predictor term of `sk_le` is then the success of an explicit computational Diffie-Hellman solver
for X25519 (`advCdh`, `advPred_x25519`): `sk_le_x25519` is the split-key bound of the hybrid group
`X25519MLKEM768` with the ML-KEM half chosen by the adversary, with the CDH term naming X25519. That
CDH is hard for X25519 is assumed, not proved.
-/

namespace PqTlsnGames.X25519

open PqTlsn.Spec.X25519 PqTlsnGames.MlKem

/-- A 32-byte string as the list of its bytes. -/
def bytesOf (x : B32) : List Nat := List.ofFn fun i => (x i).val

/-- The first 32 bytes of a list as a `B32`. -/
def ofBytes (l : List Nat) : B32 := fun i => ⟨l.getD i.val 0 % 256, Nat.mod_lt _ (by norm_num)⟩

/-- The public key `X25519(a, 9)`. -/
def pubKey (a : B32) : B32 := ofBytes (x25519 (bytesOf a) basePoint)

/-- The shared secret `X25519(a, X25519(b, 9))`. -/
def shared (x : B32 × B32) : B32 := ofBytes (x25519 (bytesOf x.1) (x25519 (bytesOf x.2) basePoint))

/-- The X25519 exchange as a secret source for `sk_le`. -/
def x25519Src {Key : Type} (salt : Key) : SkParams (B32 × B32) (B32 × B32) B32 Key where
  salt := salt
  pub x := (pubKey x.1, pubKey x.2)
  ss := shared

/-- **The CDH advantage of a solver for X25519**: the probability, over uniform scalars `a`, `b` and
the solver's coins, that it outputs `X25519(a, X25519(b, 9))` from `X25519(a, 9)` and `X25519(b, 9)`. -/
noncomputable def advCdh {Ω' : Type} [Fintype Ω'] (D : B32 × B32 → Ω' → B32) : ℝ :=
  Pr (fun y : (B32 × B32) × Ω' => D (pubKey y.1.1, pubKey y.1.2) y.2 = shared y.1)

variable {K0 T Key Ω : Type} [DecidableEq K0] [DecidableEq T] [DecidableEq Key] [Inhabited Key]
  [Fintype K0] [Fintype T] [Fintype Key] [Fintype Ω]

/-- The predictor of `sk_le` is a CDH solver for X25519. -/
theorem advPred_x25519 (salt : Key) (qH : ℕ) (A : SkAdv (B32 × B32) K0 B32 T Key Ω) :
    advPred (x25519Src salt) qH A =
      advCdh (fun pb (c : SkCoins K0 B32 T Key Ω × Fin qH) =>
        skPred (x25519Src salt) qH A pb c.1 c.2) :=
  rfl

/-- **Split-key pseudorandomness of `HKDF-Extract(salt, K ‖ ss)` for `X25519MLKEM768` with the
ML-KEM half `K` chosen by the adversary and the X25519 half the real RFC 7748 exchange**, in the
random-oracle model for HMAC, every other Derive-Secret of the same handshake secret opened:
`Adv ≤ qH · Adv^{CDH}_{X25519}(solver) + qH / |Key|`, the solver explicit. -/
theorem sk_le_x25519 [Nonempty Ω] (salt : Key) (qH : ℕ) (A : SkAdv (B32 × B32) K0 B32 T Key Ω) :
    advSk (x25519Src salt) qH A ≤
      qH * advCdh (fun pb (c : SkCoins K0 B32 T Key Ω × Fin qH) =>
        skPred (x25519Src salt) qH A pb c.1 c.2) + qH / Fintype.card Key := by
  rw [← advPred_x25519]
  exact sk_le (x25519Src salt) qH A

/-- The X25519 source agrees with RFC 7748 section 6.1 on its example scalars. -/
theorem x25519Src_rfc7748 :
    bytesOf (shared (ofBytes alicePriv, ofBytes bobPriv)) =
      unhex "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742" := by
  decide +kernel

end PqTlsnGames.X25519
