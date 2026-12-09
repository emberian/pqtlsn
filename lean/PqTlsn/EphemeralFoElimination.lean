import PqTlsn.Tooth

/-!
# Ephemeral TLS-client elimination of in-MPC FO re-encryption

The generic definitions below model the control flow of FIPS 203 K-PKE and
ML-KEM decapsulation. Arithmetic/hash implementations are parameters of the
model. A concrete one-coordinate `Z_3329` instance supplies executable traces
and the key-reuse counterexample; it is deliberately not presented as a secure
ML-KEM implementation.
-/

namespace PqTlsn

/-- ML-KEM's prime field, `Z_3329`. -/
abbrev Zq := Fin 3329

/-- The exact FIPS 203 message-bit decoding interval `q/4 < w < 3q/4`.
Multiplying by four avoids rounded endpoints. -/
def decodeCoefficient (w : Zq) : Bool :=
  decide (3329 < 4 * w.val ∧ 4 * w.val < 3 * 3329)

/-- The K-PKE operations needed by both decapsulation paths. -/
structure CPAPKE where
  Ek : Type
  Dk : Type
  Ct : Type
  Msg : Type
  Coins : Type
  enc : Ek → Msg → Coins → Ct
  decLin : Dk → Ct → List Zq
  decode : List Zq → Msg

/-- Hash, shared-secret, and implicit-rejection operations around K-PKE. -/
structure MlKemParameters (pke : CPAPKE) where
  Hash : Type
  Secret : Type
  Rejection : Type
  H : pke.Ek → Hash
  G : pke.Msg → Hash → Secret × pke.Coins
  J : Rejection → pke.Ct → Secret

namespace MLKEM

/-- Full FO-CCA decapsulation: decode, derive `(K', r')`, re-encrypt, compare,
and implicitly reject to `J(z ‖ c)` on every ciphertext mismatch. -/
def Decaps {pke : CPAPKE} [DecidableEq pke.Ct]
    (kem : MlKemParameters pke) (dk : pke.Dk) (ek : pke.Ek)
    (z : kem.Rejection) (ct : pke.Ct) : kem.Secret :=
  let m' := pke.decode (pke.decLin dk ct)
  let kr := kem.G m' (kem.H ek)
  let c' := pke.enc ek m' kr.2
  if c' = ct then kr.1 else kem.J z ct

end MLKEM

/-- A TLS-client key slot. After one decapsulation `dk` is erased and `uses`
is one; incrementing `uses` alone is not treated as erasure. -/
structure EphemeralState (pke : CPAPKE) where
  ek : pke.Ek
  dk : Option pke.Dk
  uses : Nat

/-- A derived secret remains withheld until the TLS server `Finished` gate. -/
structure PendingFinished {pke : CPAPKE} (kem : MlKemParameters pke) where
  derived : kem.Secret
  next : EphemeralState pke

/-- Single-use ephemeral TLS-client decapsulation. This is exactly
`DecLin → Decode → G(m ‖ H(ek))`: there is no re-encryption, comparison,
implicit-rejection hash, or multiplexer. The only returned state erases `dk`. -/
def DecapsEphemeral {pke : CPAPKE} (kem : MlKemParameters pke)
    (state : EphemeralState pke) (ct : pke.Ct) :
    Option (PendingFinished kem) :=
  if state.uses = 0 then
    match state.dk with
    | some dk =>
        let m' := pke.decode (pke.decLin dk ct)
        some {
          derived := (kem.G m' (kem.H state.ek)).1
          next := { state with dk := none, uses := state.uses + 1 }
        }
    | none => none
  else none

/-- TLS 1.3 output release. The tag is verified with the newly derived secret;
an unverified decapsulation result is never released. -/
def ReleaseFinished {pke : CPAPKE} {kem : MlKemParameters pke}
    {Transcript Tag : Type}
    (verify : kem.Secret → Transcript → Tag → Bool)
    (pending : PendingFinished kem) (transcript : Transcript) (tag : Tag) :
    Option kem.Secret :=
  if verify pending.derived transcript tag then some pending.derived else none

/-- A released key mismatch is, by definition, a successful Finished-MAC
forgery for a key different from the server's. -/
def FinishedMacForgery {Secret Transcript Tag : Type}
    (verify : Secret → Transcript → Tag → Bool)
    (derived serverSecret : Secret) (transcript : Transcript) (tag : Tag) : Prop :=
  derived ≠ serverSecret ∧ verify derived transcript tag = true

/-- Online AND-round costs from the threshold ML-KEM construction. -/
def decodeCircuitRounds : Nat := 6
def keccakCircuitRounds : Nat := 24
def outputCircuitRounds : Nat := 1
def foCircuitCost : Nat := 217
def ephemeralCircuitCost : Nat :=
  decodeCircuitRounds + keccakCircuitRounds + outputCircuitRounds

/-- Corresponding online AND/triple counts (the FO count is the published
approximate Scheme-A-768 total, represented here by its stated integer). -/
def foCircuitAnds : Nat := 584700
def ephemeralCircuitAnds : Nat := 49920

/-- Honest encapsulation and correct K-PKE decoding make the FO-free ephemeral
path return the exact FIPS 203 `G(m ‖ H(ek))` secret. The same transition also
proves erasure and the exact 217-to-31 round reduction. -/
theorem ephemeral_fo_free_agrees_on_valid_ct
    {pke : CPAPKE} {kem : MlKemParameters pke}
    (state : EphemeralState pke) (dk : pke.Dk) (m : pke.Msg)
    (r : pke.Coins) (ct : pke.Ct)
    (hfresh : state.uses = 0) (hdk : state.dk = some dk)
    (hct : ct = pke.enc state.ek m r)
    (hdecode : pke.decode (pke.decLin dk ct) = m) :
    ∃ pending, DecapsEphemeral kem state ct = some pending ∧
      pending.derived = (kem.G m (kem.H state.ek)).1 ∧
      pending.next.dk = none ∧ pending.next.uses = 1 ∧
      foCircuitCost = 217 ∧ ephemeralCircuitCost = 31 ∧
      ephemeralCircuitCost < foCircuitCost := by
  subst ct
  simp [DecapsEphemeral, hfresh, hdk, hdecode, foCircuitCost,
    ephemeralCircuitCost, decodeCircuitRounds, keccakCircuitRounds,
    outputCircuitRounds]

/-- After the first decapsulation, every adaptive second ciphertext receives no
decapsulation response because the secret key is gone. If release nevertheless
returns a secret different from the server's, the same execution exhibits a
Finished-MAC forgery. Thus key-mismatch advantage is reduced to MAC forgery;
no numerical MAC-forgery bound is assumed here. -/
theorem single_use_blocks_decryption_failure_oracle
    {pke : CPAPKE} {kem : MlKemParameters pke}
    (state : EphemeralState pke) (dk : pke.Dk) (ct : pke.Ct)
    (pending : PendingFinished kem)
    (hfresh : state.uses = 0) (hdk : state.dk = some dk)
    (hfirst : DecapsEphemeral kem state ct = some pending) :
    pending.next.dk = none ∧ pending.next.uses = 1 ∧
      (∀ secondCt, DecapsEphemeral kem pending.next secondCt = none) ∧
      (∀ {Transcript Tag : Type}
        (verify : kem.Secret → Transcript → Tag → Bool)
        (transcript : Transcript) (tag : Tag)
        (serverSecret released : kem.Secret),
        ReleaseFinished verify pending transcript tag = some released →
        released ≠ serverSecret →
        FinishedMacForgery verify released serverSecret transcript tag) := by
  simp [DecapsEphemeral, hfresh, hdk] at hfirst
  subst pending
  constructor
  · rfl
  constructor
  · rfl
  constructor
  · intro secondCt
    simp [DecapsEphemeral]
  · intro Transcript Tag verify transcript tag serverSecret released hrelease hne
    simp [ReleaseFinished] at hrelease
    obtain ⟨hverify, rfl⟩ := hrelease
    exact ⟨hne, hverify⟩

/-- Full FO agrees with the direct path on an honestly generated ciphertext
whose decoded message and coins are recovered exactly. -/
theorem full_fo_agrees_on_valid_ct
    {pke : CPAPKE} [DecidableEq pke.Ct] {kem : MlKemParameters pke}
    (dk : pke.Dk) (ek : pke.Ek) (z : kem.Rejection)
    (m : pke.Msg) (ct : pke.Ct)
    (hdecode : pke.decode (pke.decLin dk ct) = m)
    (hct : pke.enc ek m (kem.G m (kem.H ek)).2 = ct) :
    MLKEM.Decaps kem dk ek z ct = (kem.G m (kem.H ek)).1 := by
  simp [MLKEM.Decaps, hdecode, hct]

/-- Dropping the single-use guard exposes this raw FO-free decode operation. -/
def DecapsReusedNoFO {pke : CPAPKE} (kem : MlKemParameters pke)
    (dk : pke.Dk) (ek : pke.Ek) (ct : pke.Ct) : kem.Secret :=
  (kem.G (pke.decode (pke.decLin dk ct)) (kem.H ek)).1

/-- Adversarial reused-key transition: the use counter advances, but `dk` is
retained and no FO check or Finished gate is applied. This definition is used
only to construct the key-reuse tooth. -/
def DecapsReusedNoFOStep {pke : CPAPKE} (kem : MlKemParameters pke)
    (state : EphemeralState pke) (ct : pke.Ct) : Option (PendingFinished kem) :=
  match state.dk with
  | some dk => some {
      derived := DecapsReusedNoFO kem dk state.ek ct
      next := { state with uses := state.uses + 1 }
    }
  | none => none

/-! ## Concrete `Z_3329` traces -/

namespace Toy

structure Ek where
  t : Zq
  deriving DecidableEq

structure Dk where
  s : Zq
  deriving DecidableEq

structure Ct where
  u : Zq
  v : Zq
  deriving DecidableEq

/-- A one-coordinate, noiseless K-PKE-shaped instance used only for execution
and adversarial boundary traces. `ek.t = dk.s` is its honest-key invariant. -/
def pke : CPAPKE where
  Ek := Ek
  Dk := Dk
  Ct := Ct
  Msg := Bool
  Coins := Zq
  enc := fun ek m r => {
    u := r
    v := ek.t * r + (if m then (1665 : Zq) else 0)
  }
  decLin := fun dk ct => [ct.v - dk.s * ct.u]
  decode := fun ws => match ws with
    | [w] => decodeCoefficient w
    | _ => false

/-- Executable hash/secret parameters for traces. These are arithmetic stand-ins
for SHA3/H and SHAKE/J, not implementations claimed to be cryptographic. -/
def kem : MlKemParameters pke where
  Hash := Nat
  Secret := Nat
  Rejection := Nat
  H := fun (ek : Ek) => ek.t.val
  G := fun (m : Bool) (h : Nat) =>
    ((if m then 1 else 0) + h, if m then (0 : Zq) else (1 : Zq))
  J := fun (z : Nat) (ct : Ct) => z + ct.u.val + ct.v.val

def fresh (s : Zq) : EphemeralState pke :=
  { ek := { t := s }, dk := some { s := s }, uses := 0 }

def honestCt : Ct := { u := 0, v := 1665 }
def invalidCt : Ct := { u := 1, v := 1665 }

def decapsToy (dk : Dk) (ek : Ek) (z : Nat) (ct : Ct) : Nat :=
  @MLKEM.Decaps pke (inferInstance : DecidableEq Ct) kem dk ek z ct

def firstPending : Option (PendingFinished kem) :=
  DecapsEphemeral kem (fresh 0) honestCt

def firstDerived : Option Nat := firstPending.map (·.derived)

def secondQuery : Option (PendingFinished kem) :=
  match firstPending with
  | some pending => DecapsEphemeral kem pending.next invalidCt
  | none => none

def verifyToyFinished (secret transcript tag : Nat) : Bool :=
  decide (tag = secret + transcript)

def firstRelease : Option Nat :=
  match firstPending with
  | some pending => ReleaseFinished verifyToyFinished pending 4 5
  | none => none

def badTagRelease : Option Nat :=
  match firstPending with
  | some pending => ReleaseFinished verifyToyFinished pending 4 6
  | none => none

/-- Two one-unit ciphertext perturbations straddle the lower decoding boundary. -/
def boundaryCtHigh : Ct := { u := 1, v := 833 }
def boundaryCtLow : Ct := { u := 1, v := 832 }

def messageUnder (s : Zq) (ct : Ct) : Bool :=
  pke.decode (pke.decLin { s := s } ct)

/-- Key reuse without FO exposes a two-query trace for a secret coordinate. -/
def reuseTrace (s : Zq) : List Bool :=
  [messageUnder s boundaryCtHigh, messageUnder s boundaryCtLow]

/-- The corresponding explicit two-call transition retains the decapsulation key. -/
def reusedSecondPending (s : Zq) : Option (PendingFinished kem) :=
  match DecapsReusedNoFOStep kem (fresh s) boundaryCtHigh with
  | some first => DecapsReusedNoFOStep kem first.next boundaryCtLow
  | none => none

def reusedUses (s : Zq) : Option Nat := reusedSecondPending s |>.map (·.next.uses)

def reusedDkRetained (s : Zq) : Bool :=
  match reusedSecondPending s with
  | some pending => pending.next.dk.isSome
  | none => false

#guard decodeCoefficient 832 = false
#guard decodeCoefficient 833 = true
#guard decodeCoefficient 2496 = true
#guard decodeCoefficient 2497 = false
#guard decapsToy { s := 0 } { t := 0 } 99 honestCt = 1
#guard decapsToy { s := 0 } { t := 0 } 99 invalidCt = 1765
#guard firstDerived = some 1
#guard secondQuery = none
#guard firstRelease = some 1
#guard badTagRelease = none
#guard reuseTrace 0 = [true, false]
#guard reuseTrace 1 = [false, false]
#guard reusedUses 0 = some 2
#guard reusedDkRetained 0 = true
#guard ephemeralCircuitCost = 31
#guard ephemeralCircuitAnds = 6 * 1920 + 24 * 1600
#guard foCircuitCost - ephemeralCircuitCost = 186

/-- Concrete key-reuse tooth. Candidate secrets `s₀ = 0` and `s₀' = 1` produce
different traces `[1,0]` and `[0,0]`. The first query moves `w = 833` across
the lower threshold to `832`; the second confirms the adjacent boundary. -/
def tooth_reused_dk_without_fo_leaks_secret_coordinate : Tooth where
  securityClaim := reuseTrace 0 = reuseTrace 1
  counterexample := by decide
  trace :=
    (reuseTrace 0 == [true, false]) &&
    (reuseTrace 1 == [false, false]) &&
    (messageUnder 0 boundaryCtHigh != messageUnder 1 boundaryCtHigh) &&
    (messageUnder 0 boundaryCtLow == messageUnder 1 boundaryCtLow) &&
    (reusedUses 0 == some 2) &&
    (reusedDkRetained 0 == true)
  trace_holds := by decide

#tooth tooth_reused_dk_without_fo_leaks_secret_coordinate

end Toy
end PqTlsn
