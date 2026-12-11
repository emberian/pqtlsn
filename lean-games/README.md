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
3. **Computing on shares is ML-KEM** (`MlKemShares.lean`). The Rust functions are modelled one to one
   (`publicShare` is `keygen_from_shares`'s `t̂`, `decapsShare` is `decaps_share`). Key generation from
   additive shares of `(s, e)` gives the FIPS 203 encapsulation key of the summed secret
   (`keygen_shares`); the shares of `w` sum to K-PKE.Decrypt's `w` (`decaps_shares_sum`); the rounded
   decode of two to five shares is K-PKE.Decrypt whenever no coefficient leaves the rounding margin
   (`joint_message`), so the joint key is `Decaps` without the re-encryption check (`joint_key`, and for
   an honest ciphertext the encapsulated key, `joint_key_honest`; together `shares_are_mlkem`). The key
   noise generated inside the computation has exactly the CBD₂ distribution of FIPS 203 when one
   party's bits are uniform (`keygen_noise_exact`).
4. **Decryption failure on shares** (`DecodeFailure.lean`). For every `ρ` (so every public matrix
   `Â`), every hash family and every message, the probability over the CBD noise of key generation
   and encryption that an honest ciphertext's `w` leaves the rounding margin at some coefficient or
   decodes a wrong bit is at most (`honest_fail_numbers`):

   | parties | 2 | 3 | 4 | 5 |
   |---|---|---|---|---|
   | ML-KEM-768 | 2^-75 | 2^-68 | 2^-75 | 2^-72 |
   | ML-KEM-1024 | 2^-94 | 2^-86 | 2^-94 | 2^-90 |

   `analysis/decode_failure.py` gives 2^-143.4, 2^-133.0, 2^-143.4, 2^-138.1 and 2^-153.2, 2^-142.7,
   2^-153.2, 2^-147.9 for the same widths. The script, like FIPS 203's own failure figure, treats the
   compression errors of `u` and `v` as independent uniform noise and the 256·k products as independent
   terms; the proof makes no such assumption: it bounds the compression error of `u` by the worst case
   over the noise-free part of each coefficient and that of `v` deterministically, and pays about 68 bits
   (768) and 59 bits (1024) for it. Method: a Chernoff bound with base 6/5 (768) and 11/9 (1024) on the
   noise `eᵀy − sᵀc`, factored coordinate by coordinate over the sample space.
5. **Assumption: IND-CPA of K-PKE.** Not proved and not stated as an axiom: every bound below has the
   term `advCpa (realPke p) (reduction A)`, the advantage of an explicit adversary in the IND-CPA game
   over the real K-PKE (`realPke p`, SHA-3 inside, uniform 32-byte `d`, `m`, `r`). That this is small is
   the Module-LWE assumption plus SHAKE as PRF/XOF; no reduction to Module-LWE is formalised.
6. **Assumption: random oracles.** The adversary is any oracle program (`Oracle.lean`) with one
   decapsulation query and at most `qH` random-oracle queries; a random oracle is a uniformly drawn
   function on a finite domain.
7. **The KEM without the re-encryption check is IND-1CCA.**
   - `ind1cca_le_col` (`Kem.lean`), for any PKE with uniform coins and any transcript map `tr`, one
     random oracle on `(m, tr c)`: `advCca1 ≤ Pr[Col] + 2 (qH+1) advCpa(reduction) + qH (qH+1) / |M|`,
     `Col` the event that the decapsulation query is a different ciphertext with the challenge's
     transcript (the success of the collision finder that runs the adversary). `ind1cca_le` drops
     `Pr[Col]` for injective `tr`; `ind1cca_le_jmz23` is JMZ23 Theorem 4.1's published form.
   - `derand_le` (`Derand.lean`): coins `r = G(m ‖ H(ek))`, with `G` and the key schedule one
     random-oracle family.
   - **`tls_le` and `MlKem.tls_real_bound` (`KeySchedule.lean`): the derivation TLS 1.3 actually
     performs.** `(K, r) = G(m ‖ H(ek))` with `c = Enc(ek, m; r)`, `HS = HKDF-Extract(salt, K ‖ ss)`,
     and the traffic secret `Derive-Secret(HS, label, TH)` with `TH` the transcript hash of the hellos.
     The random oracles are exactly `G(· ‖ H(ek))` and HMAC (one oracle for both HKDF-Extract and the
     single HMAC call of Derive-Secret, their messages told apart by length). The transcript hash is any
     function; its collisions are the explicit `Pr[Colk]`. For every adversary,
     `Adv ≤ 2 Pr[Colk] + 4 (qH+1) advCpa(realPke p)(kred A) + 2 qH (qH+1) (2/2^256 + 1/|Key|)`, so
     `6 qH (qH+1) / 2^256` for the SHA-256 suites (`tls_real_bound_sha256`). There is no term for
     collisions of `G(·)[0..32]`: both oracles stay real in every game, and the proof pays only where the
     adversary must find `K*` without querying `G(m*)` or `HS*` without querying its Extract point
     (`Pr_lens_le`, resampling one coordinate of a random function).
   - **`tls_open_le` and `MlKem.tls_open_real_bound` (`KeyScheduleOpen.lean`): the same derivation with
     the handshake secrets opened.** pqtlsn opens `CHTS` and `SHTS` to every party. The game hands the
     adversary every Derive-Secret of the challenge's `HS*` except the one under `"derived"` (whose
     info `HkdfLabel("derived", Hash(""))` holds no transcript), and the target is that `"derived"`
     secret `dHS*`, real or uniform. The decapsulation query is answered with the openings of its own
     session (every Derive-Secret of its handshake secret but its `"derived"` one), which is what the
     one-shot key share gives a party that substitutes a ciphertext. A decapsulation query that lands
     on `HS*` (a mauled ciphertext) is answered with openings the adversary already holds, so the
     transcript hash plays no part and there is no collision term:
     `Adv ≤ 4 (qH+2) advCpa(realPke p)(kredO A) + 2 qH (qH+2) (2/2^256 + 1/|Key|)`
     (`6 qH (qH+2) / 2^256` for SHA-256, `tls_open_real_bound_sha256`). The reduction guesses one of
     `qH + 2` cases for the decapsulation query: refused or absent, on the challenge row (answered from
     its own row), or on another handshake secret, which it learns from the first HMAC query under it.
   - **`ms_le`, `ms_le_cpa`, `MlKem.ms_real_bound` (`MasterSecret.lean`): the master secret.**
     `MS* = HKDF-Extract(dHS*, 0^L) = HMAC(dHS*, zm)` in the same game (every Derive-Secret of `HS*`
     but `dHS*` opened) is indistinguishable from a uniform key:
     `Adv^{MS}(A) ≤ Adv^{open}_{qH+1}(msRed A) + (qH+3)/|Key|`, where `msRed A` computes the master
     secret from the challenge with one HMAC query. At the real K-PKE:
     `Adv ≤ 4 (qH+3) advCpa + (6 (qH+1)(qH+3) + qH + 3) / 2^256` for SHA-256
     (`ms_real_bound_sha256`). The adversary has HMAC, so the application traffic secrets and
     everything else below `MS*` are covered: they are computed from the key it is given.
   - `zero_queries_no_advantage`, `Toy.unbound_attack_advantage`, `Toy.bound_attack_fails`
     (`Attack.lean`): the one-query mauling attack wins with advantage `1/2 − 1/(2|K|)` when the
     ciphertext is left out of the key derivation, and has advantage 0 when it is in.
8. **The hybrid group `X25519MLKEM768`.**
   - X25519 half known to or chosen by the adversary: `tls_le` with `Zx` the X25519 secret. The adversary
     picks the X25519 input `aux*` after seeing the encapsulation key and the challenge ciphertext, and every
     decapsulation query carries its own. This is the case the shared-key engines rely on when X25519 is
     broken.
   - ML-KEM half known to or chosen by the adversary: `sk_le` (`Hybrid.lean`), split-key pseudorandomness
     of `HKDF-Extract(salt, K ‖ ss)` (Giacon, Heuer, Poettering, PKC 2018) in the random-oracle model for
     HMAC. The adversary chooses `K` and the target transcript, sees the public X25519 shares, gets the
     target Derive-Secret (real or uniform) and **every other Derive-Secret of the same handshake secret**,
     and queries HMAC `qH` times: `Adv ≤ qH · advPred + qH / |Key|`, with `advPred` the probability that
     an explicit predictor (it runs the adversary and outputs the X25519 half of a random query) computes
     the X25519 secret from the public shares. The theorem is stated for every secret source; this is the
     (KDF) assumption of `crates/pqtlsn-mpc/src/split_hybrid.rs` against the prover.
   - `X25519.sk_le_x25519` (`HybridX25519.lean`): `sk_le` with the source the RFC 7748 exchange of
     `../lean/PqTlsn/Spec/X25519.lean` (uniform 32-byte scalars `a`, `b`; public `X25519(a, 9)`,
     `X25519(b, 9)`; secret `X25519(a, X25519(b, 9))`). The predictor term is `advCdh` of an explicit solver:
     a CDH advantage against X25519 itself (`advPred_x25519` is `rfl`). The specification is checked in the
     kernel (`decide +kernel`) against RFC 7748's two section 5.2 vectors, the section 6.1 exchange, and the
     1000-iteration test (`lean/PqTlsn/Spec/X25519Iter.lean`, built by name: about 200 s and 5 GB).

## Modelling assumptions, exactly

- `G(· ‖ H(ek))` for the session's `ek` and HMAC are random oracles (uniformly drawn functions on
  finite domains). HMAC's message domain is `(K × ss) ⊕ TH`: Extract's input keying material (32 or 64
  bytes) and Derive-Secret's `HkdfLabel ‖ 0x01` (55 bytes or more for a 32-byte hash) never coincide.
- The decapsulation oracle answers only its first query (the one-shot key share of
  `../lean/PqTlsn/OneShotKeyShare.lean`) and refuses the challenge.
- The CBD sampler's input bits (PRF outputs) are uniform in the decryption-failure bound.

## Not proved

- The quantum random-oracle bound (JMZ23 Theorem 4.2), and tightness (JMZ23 Theorem 5.1).
- That CDH is hard for X25519 (the X25519 function itself is specified and checked against RFC 7748).
- A sharper decryption-failure bound. The script's figures need `u` and `v` to be close to uniform, which
  holds for a uniformly random matrix `Â` (a random-oracle XOF), not for every matrix as proved here. The direct
  route does not reach below what is proved. It replaces the noise-free part `Âᵀy` by a uniform vector, which
  is exact (a surjective linear map pushes the uniform distribution forward) only when every NTT slot of `y`
  is nonzero in some coordinate. It fails when all `k` coordinates vanish in one of the 128 slots, about
  `128 · q^(-2k)`: `2^-63` for ML-KEM-768 and `2^-87` for ML-KEM-1024. Those are above the proved `2^-75` and
  `2^-94`, and they are themselves unproved: they need anti-concentration of CBD sums under the NTT, a Fourier
  bound over `Z_q`. A sharper bound needs either a Chernoff bound conditioned on the degenerate slots or a
  statistical (not exact) uniformity argument, then the averaged compression error in `tail_bound`. Not
  within reach of a short lane.
- The computational soundness of the garbling and OT layers: a different proof, not in this package.
