import PqTlsnGames.Kem

/-!
# Instantiation at FIPS 203 K-PKE's byte interface

`KPke k du dv` is K-PKE (FIPS 203 Algorithms 13–15) as functions on byte strings: key generation
from the 32-byte seed `d`, encryption of a 32-byte message with the 32-byte coins `r`, total
decryption. The message space is `Bytes 32`, so `|M| = 2^256` (`card_msg`). The theorem holds for
every such triple of functions; its IND-CPA term is the advantage of the explicit reduction
against K-PKE with uniform `d` and `r`, which is the Module-LWE assumption's business and is not
proved here.

What this instantiation does not model, stated so nothing downstream overclaims:

* In ML-KEM the server derives the encryption coins from the message, `(K, r) = G(m ‖ H(ek))`.
  The game here draws `r` uniformly and independently (JMZ23's `T_RH[PKE0, H]` over a
  probabilistic PKE0). Folding the derandomisation in is a further random-oracle hop: the
  adversary learns `r*` only by querying `G` at `m*`, an event of the same shape as `Q1`.
* The TLS key schedule `HKDF(K, Hash(ClientHello ‖ ServerHello(c)))` is modelled as one random
  oracle on `(m, tr c)`. `tr` is injective when the `ClientHello` is fixed and the ciphertext sits
  at a fixed position of a fixed-length `ServerHello` (`PqTlsn.EphemeralFo.serverHello_injective`
  in `lean/`).
* For `X25519MLKEM768` the X25519 secret enters the same key derivation; treating it as known to
  the adversary, the bound applies to the ML-KEM component alone.
-/

namespace PqTlsnGames.MlKem

/-- Byte strings of length `n`. -/
abbrev Bytes (n : ℕ) := Fin n → Fin 256

/-- FIPS 203 K-PKE with parameters `k`, `d_u`, `d_v`: `ek` is `384k + 32` bytes, `dk` is
`384k` bytes, the ciphertext `32 (d_u k + d_v)` bytes. -/
structure KPke (k du dv : ℕ) where
  keyGen : Bytes 32 → Bytes (384 * k + 32) × Bytes (384 * k)
  encrypt : Bytes (384 * k + 32) → Bytes 32 → Bytes 32 → Bytes (32 * (du * k + dv))
  decrypt : Bytes (384 * k) → Bytes (32 * (du * k + dv)) → Bytes 32

/-- ML-KEM-768's K-PKE: 1088-byte ciphertexts. -/
abbrev MlKem768 := KPke 3 10 4
/-- ML-KEM-1024's K-PKE: 1568-byte ciphertexts. -/
abbrev MlKem1024 := KPke 4 11 5

example : 32 * (10 * 3 + 4) = 1088 := rfl
example : 32 * (11 * 4 + 5) = 1568 := rfl

/-- K-PKE as a `Pke` with uniform 32-byte seeds. -/
def KPke.toPke {k du dv : ℕ} (P : KPke k du dv) :
    Pke (Bytes 32) (Bytes 32) (Bytes (384 * k + 32)) (Bytes (384 * k)) (Bytes 32)
      (Bytes (32 * (du * k + dv))) :=
  ⟨P.keyGen, P.encrypt, P.decrypt⟩

theorem card_msg : Fintype.card (Bytes 32) = 2 ^ 256 := by
  simp only [Fintype.card_fun, Fintype.card_fin]
  norm_num

/-- **The transcript-bound ML-KEM handshake key is IND-1CCA in the ROM**: for any K-PKE functions,
any injective transcript map, any key space and any adversary making one decapsulation query
and at most `qH` random-oracle queries,
`Adv^{IND-1CCA} ≤ 2 (qH + 1) · Adv^{IND-CPA}_{K-PKE}(reduction) + qH (qH + 1) / 2^256`. -/
theorem transcript_bound {k du dv : ℕ} (P : KPke k du dv) {T K Ω : Type} [Fintype T]
    [DecidableEq T] [Fintype K] [Inhabited K] [Fintype Ω] [Nonempty Ω]
    (tr : Bytes (32 * (du * k + dv)) → T) (htr : Function.Injective tr) (qH : ℕ)
    (A : CcaAdv (Bytes (384 * k + 32)) (Bytes (32 * (du * k + dv))) (Bytes 32) T K Ω) :
    advCca1 P.toPke tr qH A ≤
      2 * (qH + 1) * advCpa P.toPke (reduction tr qH A) + qH * (qH + 1) / 2 ^ 256 := by
  have h := ind1cca_le P.toPke tr qH htr A
  rw [card_msg] at h
  exact_mod_cast h

end PqTlsnGames.MlKem
