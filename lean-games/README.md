# lean-games: what is proved about ML-KEM without the Fujisaki-Okamoto check

A Lake package with Mathlib (v4.36.0), separate from `../lean` (which has no dependencies and which
this package requires as a path dependency, so the theorems here are about the definitions there).
Build: `lake exe cache get && lake build`; `PqTlsnGames/Axioms.lean` prints the axioms of every
headline theorem (`propext`, `Classical.choice`, `Quot.sound`; no `sorry`, no `native_decide`).

## The chain

1. **The scheme is FIPS 203.** `../lean/PqTlsn/Spec/MlKem.lean` is ML-KEM-768 and ML-KEM-1024
   (Algorithms 3–18) with SHA-3 from `../lean/PqTlsn/Spec/Sha3.lean`, a sponge over the repository's
   Keccak-f. Checked by running it (compiled, `lake build pqtlsn-mlkem-kat`), not in the kernel,
   against the 66 NIST ACVP lines of `crates/pqtlsn-crypto/tests/kat/mlkem.kat.txt`: 50 key
   generations, 8 encapsulations, 8 decapsulations (4 with implicit rejection). All pass.
2. **Its algebra is proved** (`MlKemAlgebra.lean`): Algorithm 9 computes `f mod (X² − γᵢ)` for every
   `i` (`ntt_spec`); Algorithm 10 is its two-sided inverse (`invNtt_ntt`, `ntt_invNtt`); arrays are in
   bijection with `R_q = ℤ_q[X]/(X²⁵⁶ + 1)` (`toRq_bijective`); and multiplication in the NTT domain
   is multiplication in `R_q` (`toRq_mul`, FIPS 203 eq. 4.9).
3. **Assumption: IND-CPA of K-PKE.** Not proved and not stated as an axiom: every bound below has the
   term `advCpa (realPke p) (reduction qH A)`, the advantage of an explicit adversary (`reduction`)
   in the IND-CPA game over the real K-PKE (`realPke p`, SHA-3 inside, uniform 32-byte `d`, `m`, `r`).
   That this is small is the Module-LWE assumption plus SHAKE as PRF/XOF; no reduction to Module-LWE
   is formalised.
4. **Assumption: random oracles.** The adversary is any oracle program (`Oracle.lean`) with one
   decapsulation query and at most `qH` random-oracle queries; the random oracle is a uniformly drawn
   function on a finite domain.
5. **The theorems.**
   - `ind1cca_le_col` (`Kem.lean`), for any PKE with uniform coins and any transcript map `tr`:
     `advCca1 ≤ Pr[Col] + 2 (qH+1) advCpa(reduction) + qH (qH+1) / |M|`, where `Col` is the event that
     the adversary's decapsulation query is a different ciphertext with the challenge's transcript (the
     success of the collision finder that runs the adversary). `ind1cca_le` drops `Pr[Col]` for
     injective `tr`; `ind1cca_le_jmz23` is JMZ23 Theorem 4.1's published form.
   - `derand_le` (`Derand.lean`): encryption coins derived from the message, `r = G(m ‖ H(ek))`, as
     ML-KEM does: `advDerand ≤ 2 Pr[Col] + 2 (2 (qH+1) advCpa(reduction) + qH (qH+1)/|M|)`.
   - `MlKem.real_bound`, `MlKem.real_derand_bound` (`KPke.lean`): both at the real K-PKE, `|M| = 2²⁵⁶`.
   - `zero_queries_no_advantage`, `Toy.unbound_attack_advantage`, `Toy.bound_attack_fails`
     (`Attack.lean`): the one-query mauling attack wins the game with advantage `1/2 − 1/(2|K|)` when
     the ciphertext is left out of the key derivation, and has advantage 0 when it is in.

## Modelling assumptions, exactly

- `derand_le` uses one random-oracle family `H'` on `M × Option T`: `H'(m, none)` plays
  `G(m ‖ H(ek))` (both `K` and `r`), `H'(m, some t)` plays the key schedule over the shared secret of
  `m` and the transcript hash `t`. So it assumes that `G(· ‖ H(ek))` and
  `(m, t) ↦ KDF(G(m ‖ H(ek))[0:32], t)` are jointly a random oracle. The TLS 1.3 derivation is two
  stages (HKDF-Extract and Derive-Secret over `K = G(m ‖ H(ek))[0:32]`); reducing that to the single
  family (both `G` and `KDF` random oracles, collisions of `G`'s first output among queried messages
  bounded by about `q²/2²⁵⁶`) is **not proved**.
- `tr` is the transcript hash of `ClientHello ‖ ServerHello(c)`; collision resistance enters only as
  `Pr[Col]`, an explicit probability in the game, not as an abstract advantage.
- The decapsulation oracle answers only its first query (the one-shot key share of
  `../lean/PqTlsn/EphemeralFoElimination.lean`) and refuses the challenge ciphertext.

## Not proved

- The quantum random-oracle bound (JMZ23 Theorem 4.2).
- Tightness: JMZ23 Theorem 5.1's lower bound is not formalised.
- The hybrid group `X25519MLKEM768`: the theorems cover the ML-KEM half with the X25519 secret known to
  the adversary (fold it into the transcript); the split-key PRF statement (Giacon, Heuer, Poettering)
  and the symmetric case (X25519 secure, ML-KEM broken) are not formalised.
- Correctness error: `MlKem.delta` is defined for the real scheme; no theorem above uses it (they hold
  for any decryption function; `δ` only bounds the probability that honest parties derive different
  keys), and no numerical bound on it is proved.
- That the multi-party computation computes ML-KEM on shares (key generation from shares,
  decapsulation on shares, local rounding and the decode circuit composed with Decrypt, and the
  probability of leaving the rounding margin) is **not yet** proved here.
- The computational soundness of the garbling and OT layers: a different proof, not in this package.
