import PqTlsn.Tooth

/-!
# Security invariants for the two `pqtlsn` notary modes

The proofs here are deliberately explicit about their boundary. XOR privacy is
proved information-theoretically. ML-DSA-87 verification and AEAD/HKDF primitive
operations are parameters; the protocol theorems use only their stated
verification, collision-resistance, or conditional-uniformity premises.
-/

namespace PqTlsn

/-- Boolean XOR, kept explicit so every information-theoretic step reduces by
case analysis to the bit traces. -/
def bxor (a b : Bool) : Bool := if a then !b else b

/-- An `n`-bit block, indexed from the least significant bit in traces. -/
abbrev Block (n : Nat) := Fin n → Bool

def xorShare {n : Nat} (a b : Block n) : Block n :=
  fun i => bxor (a i) (b i)

/-- The notary's CATS₀-masked view of the secret header block. -/
def notaryView {n : Nat} (header proverShare notaryShare : Block n) : Block n :=
  xorShare header (xorShare proverShare notaryShare)

/-- The unique prover share producing a prescribed notary view. -/
def recoverProverShare {n : Nat} (header notaryShare view : Block n) : Block n :=
  xorShare (xorShare view header) notaryShare

/-- One-bit correctness of the CATS₀ preimage construction. -/
theorem recoverProverShare_bit (header notaryShare view : Bool) :
    bxor header (bxor (bxor (bxor view header) notaryShare) notaryShare) = view := by
  cases header <;> cases notaryShare <;> cases view <;> rfl

/-- One-bit uniqueness of the CATS₀ preimage construction. -/
theorem recoverProverShare_bit_unique (header notaryShare view candidate : Bool)
    (hview : bxor header (bxor candidate notaryShare) = view) :
    candidate = bxor (bxor view header) notaryShare := by
  cases header <;> cases notaryShare <;> cases view <;> cases candidate <;>
    simp [bxor] at hview ⊢

/-- Perfect CATS₀ privacy, expressed without a probabilistic placeholder: for
*every* bearer block, notary share, and observed view, exactly one prover share
can produce that view. Thus a uniform prover share induces exactly one preimage
per view, independently of `header`; this is the finite counting content of
uniformity and independence from the bearer token. -/
theorem notary_view_independent_of_bearer_token {n : Nat}
    (header notaryShare view : Block n) :
    ∃ proverShare, notaryView header proverShare notaryShare = view ∧
      ∀ candidate, notaryView header candidate notaryShare = view → candidate = proverShare := by
  refine ⟨recoverProverShare header notaryShare view, ?_, ?_⟩
  · funext i
    exact recoverProverShare_bit (header i) (notaryShare i) (view i)
  · intro candidate hcandidate
    funext i
    apply recoverProverShare_bit_unique (header i) (notaryShare i) (view i) (candidate i)
    exact congrFun hcandidate i

def blockOfNat (n value : Nat) : Block n :=
  fun i => Nat.testBit value i.val

def bearerZero : Block 4 := blockOfNat 4 10
def bearerOne : Block 4 := blockOfNat 4 5
def catsNotary : Block 4 := blockOfNat 4 12
def commonView : Block 4 := blockOfNat 4 3
def catsProverZero : Block 4 := recoverProverShare bearerZero catsNotary commonView
def catsProverOne : Block 4 := recoverProverShare bearerOne catsNotary commonView

/- Two different bearer tokens have different prover shares but exactly the
same notary view. -/
#guard List.ofFn (notaryView bearerZero catsProverZero catsNotary) == List.ofFn commonView
#guard List.ofFn (notaryView bearerOne catsProverOne catsNotary) == List.ofFn commonView
#guard List.ofFn bearerZero != List.ofFn bearerOne
#guard List.ofFn catsProverZero != List.ofFn catsProverOne

/-- The view if the prover's CATS₀ mask is omitted. -/
def unmaskedNotaryView {n : Nat} (header notaryShare : Block n) : Block n :=
  xorShare header notaryShare

def zeroBlock : Block 1 := fun _ => false
def secretZero : Block 1 := fun _ => false
def secretOne : Block 1 := fun _ => true

/-- Dropping the prover keystream share immediately reveals the secret bit. -/
def tooth_missing_cats_prover_share_reveals_bearer : Tooth where
  securityClaim := unmaskedNotaryView secretZero zeroBlock = unmaskedNotaryView secretOne zeroBlock
  counterexample := by
    intro h
    have hi : false = true := congrFun h ⟨0, by decide⟩
    cases hi
  trace := List.ofFn (unmaskedNotaryView secretZero zeroBlock) !=
    List.ofFn (unmaskedNotaryView secretOne zeroBlock)
  trace_holds := by decide

#tooth tooth_missing_cats_prover_share_reveals_bearer

/-! ## Key-committed private responses -/

/-- The operations used by response authentication. `commit` is the key
commitment established before the prover opens a response. -/
structure KeyCommittedAEAD where
  Key : Type
  Plaintext : Type
  Ciphertext : Type
  Tag : Type
  Commitment : Type
  decrypt : Key → Ciphertext → Plaintext
  mac : Key → Ciphertext → Tag
  commit : Key → Ciphertext → Commitment

structure ResponseClaim (aead : KeyCommittedAEAD) where
  key : aead.Key
  plaintext : aead.Plaintext

/-- Acceptance is against the exact server ciphertext/tag and the previously
established key commitment, not against a prover-selected transcript. -/
def acceptResponse (aead : KeyCommittedAEAD)
    [DecidableEq aead.Plaintext] [DecidableEq aead.Tag]
    [DecidableEq aead.Commitment]
    (expectedCommitment : aead.Commitment) (serverCiphertext : aead.Ciphertext)
    (serverTag : aead.Tag) (claim : ResponseClaim aead) : Bool :=
  decide (aead.decrypt claim.key serverCiphertext = claim.plaintext) &&
  decide (aead.mac claim.key serverCiphertext = serverTag) &&
  decide (aead.commit claim.key serverCiphertext = expectedCommitment)

/-- Boolean acceptance is precisely the conjunction of plaintext correctness,
server-tag authentication, and key commitment. -/
theorem acceptResponse_eq_true (aead : KeyCommittedAEAD)
    [DecidableEq aead.Plaintext] [DecidableEq aead.Tag]
    [DecidableEq aead.Commitment]
    (expectedCommitment : aead.Commitment) (serverCiphertext : aead.Ciphertext)
    (serverTag : aead.Tag) (claim : ResponseClaim aead) :
    acceptResponse aead expectedCommitment serverCiphertext serverTag claim = true ↔
      (aead.decrypt claim.key serverCiphertext = claim.plaintext ∧
        aead.mac claim.key serverCiphertext = serverTag) ∧
      aead.commit claim.key serverCiphertext = expectedCommitment := by
  simp only [acceptResponse, Bool.and_eq_true, decide_eq_true_eq]

/-- The legacy path with its key-commitment precondition removed. -/
def acceptWithoutCommitment (aead : KeyCommittedAEAD)
    [DecidableEq aead.Plaintext] [DecidableEq aead.Tag]
    (serverCiphertext : aead.Ciphertext) (serverTag : aead.Tag)
    (claim : ResponseClaim aead) : Bool :=
  decide (aead.decrypt claim.key serverCiphertext = claim.plaintext) &&
  decide (aead.mac claim.key serverCiphertext = serverTag)

/-- Two different accepted plaintexts under one server ciphertext and one
commitment yield an explicit key-commitment collision. -/
def KeyCommitmentCollision (aead : KeyCommittedAEAD)
    (serverCiphertext : aead.Ciphertext) (left right : aead.Key) : Prop :=
  left ≠ right ∧ aead.commit left serverCiphertext = aead.commit right serverCiphertext

theorem key_committed_aead_forgery_is_collision
    (aead : KeyCommittedAEAD)
    [DecidableEq aead.Plaintext] [DecidableEq aead.Tag]
    [DecidableEq aead.Commitment]
    (expectedCommitment : aead.Commitment) (serverCiphertext : aead.Ciphertext)
    (serverTag : aead.Tag) (left right : ResponseClaim aead)
    (hleft : acceptResponse aead expectedCommitment serverCiphertext serverTag left = true)
    (hright : acceptResponse aead expectedCommitment serverCiphertext serverTag right = true)
    (hdifferent : left.plaintext ≠ right.plaintext) :
    KeyCommitmentCollision aead serverCiphertext left.key right.key := by
  rw [acceptResponse_eq_true] at hleft hright
  have hkeys : left.key ≠ right.key := by
    intro hk
    apply hdifferent
    calc
      left.plaintext = aead.decrypt left.key serverCiphertext := hleft.1.1.symm
      _ = aead.decrypt right.key serverCiphertext := by rw [hk]
      _ = right.plaintext := hright.1.1
  exact ⟨hkeys, hleft.2.trans hright.2.symm⟩

/-- Under collision resistance of the key commitment, two accepted openings of
the same authenticated server response have the same plaintext. -/
theorem key_committed_aead_response_unique
    (aead : KeyCommittedAEAD)
    [DecidableEq aead.Plaintext] [DecidableEq aead.Tag]
    [DecidableEq aead.Commitment]
    (expectedCommitment : aead.Commitment) (serverCiphertext : aead.Ciphertext)
    (serverTag : aead.Tag)
    (collisionFree : ∀ left right : aead.Key,
      aead.commit left serverCiphertext = aead.commit right serverCiphertext → left = right)
    (left right : ResponseClaim aead)
    (hleft : acceptResponse aead expectedCommitment serverCiphertext serverTag left = true)
    (hright : acceptResponse aead expectedCommitment serverCiphertext serverTag right = true) :
    left.plaintext = right.plaintext := by
  by_cases hdifferent : left.plaintext = right.plaintext
  · exact hdifferent
  · exfalso
    have collision := key_committed_aead_forgery_is_collision aead expectedCommitment
      serverCiphertext serverTag left right hleft hright hdifferent
    exact collision.1 (collisionFree left.key right.key collision.2)

/-- A deliberately malleable toy AEAD used to make key substitution executable.
At ciphertext zero its toy MAC accepts every key, while the commitment `key`
still rejects a substituted key. -/
def malleableToyAEAD : KeyCommittedAEAD where
  Key := Nat
  Plaintext := Nat
  Ciphertext := Nat
  Tag := Nat
  Commitment := Nat
  decrypt := fun key _ => key
  mac := fun key ciphertext => key * ciphertext
  commit := fun key _ => key

abbrev ToyResponseClaim := ResponseClaim malleableToyAEAD

def toyClaimThree : ToyResponseClaim := { key := (3 : Nat), plaintext := (3 : Nat) }
def toyClaimFour : ToyResponseClaim := { key := (4 : Nat), plaintext := (4 : Nat) }

def toyAccept (claim : ToyResponseClaim) : Bool :=
  @acceptResponse malleableToyAEAD (inferInstance : DecidableEq Nat)
    (inferInstance : DecidableEq Nat) (inferInstance : DecidableEq Nat)
    (3 : Nat) (0 : Nat) (0 : Nat) claim

def toyAcceptWithoutCommitment (claim : ToyResponseClaim) : Bool :=
  @acceptWithoutCommitment malleableToyAEAD (inferInstance : DecidableEq Nat)
    (inferInstance : DecidableEq Nat) (0 : Nat) (0 : Nat) claim

def toyClaimPlaintext (claim : ToyResponseClaim) : Nat := claim.plaintext

#guard toyAccept toyClaimThree = true
#guard toyAccept toyClaimFour = false
#guard toyAcceptWithoutCommitment toyClaimThree = true
#guard toyAcceptWithoutCommitment toyClaimFour = true

/-- Removing only the key commitment admits a second key/plaintext opening for
the same server ciphertext and tag. -/
def tooth_uncommitted_aead_permits_key_substitution : Tooth where
  securityClaim := toyAcceptWithoutCommitment toyClaimFour = false
  counterexample := by decide
  trace :=
    (toyAcceptWithoutCommitment toyClaimThree == true) &&
    (toyAcceptWithoutCommitment toyClaimFour == true) &&
    (toyAccept toyClaimFour == false) &&
    (toyClaimPlaintext toyClaimThree != toyClaimPlaintext toyClaimFour)
  trace_holds := by decide

#tooth tooth_uncommitted_aead_permits_key_substitution

/-! ## `(t,N)` ML-DSA-87 commit-before-reveal quorum -/

structure CommitPair where
  reqCommit : Nat
  respCtCommit : Nat
  deriving DecidableEq

/-- The tag is a parameter of the ML-DSA-87 verification oracle; its signer and
signed commit pair are always explicit, so a signature cannot be replayed for a
different request/response commitment. -/
structure Mldsa87Signature (n : Nat) where
  signer : Fin n
  tag : Nat
  deriving DecidableEq

structure QuorumConfig (n : Nat) where
  threshold : Nat
  verifyMldsa87 : Fin n → CommitPair → Nat → Bool
  responseCommit : Nat → Nat
  reconstructSats : List Nat → Option Nat
  decryptResponse : Nat → Nat → Nat

structure QuorumState (n : Nat) where
  committed : Option CommitPair
  signatures : List (Mldsa87Signature n)
  releasedSats : List Nat

def initialQuorum {n : Nat} : QuorumState n :=
  { committed := none, signatures := [], releasedSats := [] }

/-- Valid signatures are counted by distinct keeper, not by list entries. -/
def distinctValidSigners {n : Nat} (cfg : QuorumConfig n)
    (pair : CommitPair) (signatures : List (Mldsa87Signature n)) : List (Fin n) :=
  (signatures.filter (fun signature =>
    cfg.verifyMldsa87 signature.signer pair signature.tag)).map (·.signer) |>.eraseDups

def validQuorum {n : Nat} (cfg : QuorumConfig n) (pair : CommitPair)
    (signatures : List (Mldsa87Signature n)) : Bool :=
  decide (cfg.threshold ≤ (distinctValidSigners cfg pair signatures).length)

def ValidQuorum {n : Nat} (cfg : QuorumConfig n) (pair : CommitPair)
    (signatures : List (Mldsa87Signature n)) : Prop :=
  cfg.threshold ≤ (distinctValidSigners cfg pair signatures).length

inductive QuorumEvent (n : Nat) where
  | commit : CommitPair → List (Mldsa87Signature n) → QuorumEvent n
  | reveal : Nat → QuorumEvent n

/-- Commit is one-shot. Reveal is impossible before a commit carrying at least
`t` distinct verified ML-DSA-87 signers for that exact pair. -/
def quorumStep {n : Nat} (cfg : QuorumConfig n)
    (state : QuorumState n) (event : QuorumEvent n) : Option (QuorumState n) :=
  match event with
  | .commit pair signatures =>
      if state.committed.isNone && validQuorum cfg pair signatures then
        some { state with committed := some pair, signatures := signatures }
      else none
  | .reveal share =>
      match state.committed with
      | none => none
      | some pair =>
          if validQuorum cfg pair state.signatures then
            some { state with releasedSats := share :: state.releasedSats }
          else none

def runQuorum {n : Nat} (cfg : QuorumConfig n) :
    QuorumState n → List (QuorumEvent n) → Option (QuorumState n)
  | state, [] => some state
  | state, event :: events =>
      match quorumStep cfg state event with
      | some next => runQuorum cfg next events
      | none => none

/-- Response opening checks the already committed response ciphertext as well
as the quorum and reconstruction threshold. -/
def peekResponse {n : Nat} (cfg : QuorumConfig n)
    (state : QuorumState n) (responseCiphertext : Nat) : Option Nat :=
  match state.committed with
  | none => none
  | some pair =>
      if validQuorum cfg pair state.signatures &&
          decide (cfg.responseCommit responseCiphertext = pair.respCtCommit) &&
          decide (cfg.threshold ≤ state.releasedSats.length) then
        match cfg.reconstructSats state.releasedSats with
        | some key => some (cfg.decryptResponse key responseCiphertext)
        | none => none
      else none

/-- Every successful reveal step has an earlier state containing the exact
commit pair and a valid quorum. This is the commit-before-reveal ordering. -/
theorem reveal_requires_prior_quorum_commit {n : Nat}
    (cfg : QuorumConfig n) (state next : QuorumState n) (share : Nat)
    (hstep : quorumStep cfg state (.reveal share) = some next) :
    ∃ pair, state.committed = some pair ∧ ValidQuorum cfg pair state.signatures := by
  cases hcommitted : state.committed with
  | none => simp [quorumStep, hcommitted] at hstep
  | some pair =>
      refine ⟨pair, rfl, ?_⟩
      by_cases hq : validQuorum cfg pair state.signatures = true
      · simpa [validQuorum, ValidQuorum] using hq
      · simp [quorumStep, hcommitted, hq] at hstep

/-- Anti-reroll blind commit: any response plaintext obtained through the real
opening path is tied to a previously committed request/response pair, at least
`t` distinct verified signers, and at least `t` released SATS₀ shares. -/
theorem anti_reroll_blind_commit {n : Nat}
    (cfg : QuorumConfig n) (state : QuorumState n)
    (responseCiphertext plaintext : Nat)
    (hpeek : peekResponse cfg state responseCiphertext = some plaintext) :
    ∃ pair, state.committed = some pair ∧
      ValidQuorum cfg pair state.signatures ∧
      cfg.responseCommit responseCiphertext = pair.respCtCommit ∧
      cfg.threshold ≤ state.releasedSats.length := by
  cases hcommitted : state.committed with
  | none => simp [peekResponse, hcommitted] at hpeek
  | some pair =>
      refine ⟨pair, rfl, ?_, ?_, ?_⟩
      · by_cases hq : validQuorum cfg pair state.signatures = true
        · simpa [validQuorum, ValidQuorum] using hq
        · simp [peekResponse, hcommitted, hq] at hpeek
      · by_cases hresponse : cfg.responseCommit responseCiphertext = pair.respCtCommit
        · exact hresponse
        · simp [peekResponse, hcommitted, hresponse] at hpeek
      · by_cases hlength : cfg.threshold ≤ state.releasedSats.length
        · exact hlength
        · simp [peekResponse, hcommitted, hlength] at hpeek

/-- Unsafe early release and opening used only by the adversarial tooth. -/
def unsafeReveal {n : Nat} (state : QuorumState n) (share : Nat) : QuorumState n :=
  { state with releasedSats := share :: state.releasedSats }

def unsafePeekResponse {n : Nat} (cfg : QuorumConfig n)
    (state : QuorumState n) (responseCiphertext : Nat) : Option Nat :=
  match cfg.reconstructSats state.releasedSats with
  | some key => some (cfg.decryptResponse key responseCiphertext)
  | none => none

/-! Executable `(2,3)` quorum trace. The signature equation is a toy verifier
for transition execution only; production ML-DSA-87 remains the `verifyMldsa87`
parameter in every theorem above. -/

def toyQuorum : QuorumConfig 3 where
  threshold := 2
  verifyMldsa87 := fun signer pair tag =>
    decide (tag = pair.reqCommit + 3 * pair.respCtCommit + signer.val)
  responseCommit := fun ciphertext => ciphertext + 1000
  reconstructSats := fun shares =>
    if shares.length = 2 then some (shares.foldl Nat.xor 0) else none
  decryptResponse := Nat.xor

def toyPair : CommitPair := { reqCommit := 11, respCtCommit := 1040 }
def toySignatureZero : Mldsa87Signature 3 := { signer := 0, tag := 3131 }
def toySignatureOne : Mldsa87Signature 3 := { signer := 1, tag := 3132 }

def authorizedQuorum : Option (QuorumState 3) :=
  runQuorum toyQuorum initialQuorum [
    .commit toyPair [toySignatureZero, toySignatureOne],
    .reveal 5,
    .reveal 7
  ]

def authorizedOpening : Option Nat :=
  match authorizedQuorum with
  | some state => peekResponse toyQuorum state 40
  | none => none

def earlyRevealRejected : Option (QuorumState 3) :=
  quorumStep toyQuorum initialQuorum (.reveal 5)

def rerollRejected : Option (QuorumState 3) :=
  runQuorum toyQuorum initialQuorum [
    .commit toyPair [toySignatureZero, toySignatureOne],
    .commit { reqCommit := 12, respCtCommit := 1040 } [toySignatureZero, toySignatureOne]
  ]

def earlyReleasedState : QuorumState 3 :=
  unsafeReveal (unsafeReveal initialQuorum 5) 7

def rerollPair : CommitPair := { reqCommit := 12, respCtCommit := 1040 }
def rerollSignatureZero : Mldsa87Signature 3 := { signer := 0, tag := 3132 }
def rerollSignatureOne : Mldsa87Signature 3 := { signer := 1, tag := 3133 }

/-- After the unsafe peek, the colluders can still commit a different request. -/
def earlyRerollCommit : Option (QuorumState 3) :=
  quorumStep toyQuorum earlyReleasedState
    (.commit rerollPair [rerollSignatureZero, rerollSignatureOne])

#guard earlyRevealRejected = none
#guard rerollRejected = none
#guard authorizedOpening = some 42
#guard authorizedQuorum.map (·.releasedSats.length) = some 2
#guard unsafePeekResponse toyQuorum earlyReleasedState 40 = some 42
#guard earlyRerollCommit.isSome = true

/-- If keepers release SATS₀ before the signed commit, response plaintext can be
inspected and a different request can then be selected: the anti-reroll gate is
gone. -/
def tooth_early_sats_release_enables_reroll : Tooth where
  securityClaim := unsafePeekResponse toyQuorum earlyReleasedState 40 = none
  counterexample := by decide
  trace :=
    (unsafePeekResponse toyQuorum earlyReleasedState 40 == some 42) &&
    (earlyReleasedState.committed.isNone == true) &&
    (earlyRevealRejected.isNone == true) &&
    (earlyRerollCommit.isSome == true)
  trace_holds := by decide

#tooth tooth_early_sats_release_enables_reroll

/-- The threshold is tight: two colluding keepers in this `(2,3)` trace possess
both reconstruction shares and can open the response after their joint commit. -/
def tooth_t_colluders_can_peek : Tooth where
  securityClaim := authorizedOpening = none
  counterexample := by decide
  trace :=
    (authorizedOpening == some 42) &&
    (authorizedQuorum.map (·.releasedSats.length) == some 2) &&
    (validQuorum toyQuorum toyPair [toySignatureZero, toySignatureOne] == true)
  trace_holds := by decide

#tooth tooth_t_colluders_can_peek

/-! ## Exact finite-distribution hybrid-combiner soundness

A conditional PRF premise says that, with either leg fixed arbitrarily, sampling
the other leg from its explicit uniform list gives the uniform output multiset
up to permutation. `List.Perm` is equality of finite sample multisets, so this
is exact indistinguishability in the model, not a claim that a concrete HKDF
implementation has been proved computationally secure. -/

/-- `HKDF-Extract(salt, K_mlkem ‖ ss_x25519)`, with the pair denoting the
concatenated IKM in the RFC 10024 order. -/
def hkdfExtractConcat {Salt Mlkem X25519 Output : Type}
    (hkdf : Salt → Mlkem × X25519 → Output) : Salt → Mlkem → X25519 → Output :=
  fun salt mlkem x25519 => hkdf salt (mlkem, x25519)

def MlkemConditionalPRF {Salt Mlkem X25519 Output : Type}
    (extract : Salt → Mlkem → X25519 → Output)
    (uniformMlkem : List Mlkem) (uniformOutput : List Output) : Prop :=
  ∀ salt x25519,
    List.Perm (uniformMlkem.map (fun mlkem => extract salt mlkem x25519)) uniformOutput

def X25519ConditionalPRF {Salt Mlkem X25519 Output : Type}
    (extract : Salt → Mlkem → X25519 → Output)
    (uniformX25519 : List X25519) (uniformOutput : List Output) : Prop :=
  ∀ salt mlkem,
    List.Perm (uniformX25519.map (fun x25519 => extract salt mlkem x25519)) uniformOutput

/-- Joint independent samples, enumerated with the classical leg outermost. -/
def combinedMlkemSamples {Salt Mlkem X25519 Output : Type}
    (salt : Salt) (uniformMlkem : List Mlkem) (uniformX25519 : List X25519)
    (extract : Salt → Mlkem → X25519 → Output) : List Output :=
  uniformX25519.flatMap (fun x25519 =>
    uniformMlkem.map (fun mlkem => extract salt mlkem x25519))

/-- The same joint experiment, enumerated with the ML-KEM leg outermost. -/
def combinedX25519Samples {Salt Mlkem X25519 Output : Type}
    (salt : Salt) (uniformMlkem : List Mlkem) (uniformX25519 : List X25519)
    (extract : Salt → Mlkem → X25519 → Output) : List Output :=
  uniformMlkem.flatMap (fun mlkem =>
    uniformX25519.map (fun x25519 => extract salt mlkem x25519))

/-- Canonical independent-uniform output samples: one uniform output block for
each sampled value of the other leg. -/
def uniformRepetitions {Output : Type} (uniformOutput : List Output) : Nat → List Output
  | 0 => []
  | n + 1 => uniformOutput ++ uniformRepetitions uniformOutput n

theorem mlkem_leg_preserves_uniform_combiner
    {Salt Mlkem X25519 Output : Type}
    (salt : Salt) (uniformMlkem : List Mlkem) (uniformX25519 : List X25519)
    (uniformOutput : List Output) (extract : Salt → Mlkem → X25519 → Output)
    (hsecure : MlkemConditionalPRF extract uniformMlkem uniformOutput) :
    List.Perm (combinedMlkemSamples salt uniformMlkem uniformX25519 extract)
      (uniformRepetitions uniformOutput uniformX25519.length) := by
  induction uniformX25519 with
  | nil => exact .nil
  | cons x25519 rest ih =>
      exact (hsecure salt x25519).append ih

theorem x25519_leg_preserves_uniform_combiner
    {Salt Mlkem X25519 Output : Type}
    (salt : Salt) (uniformMlkem : List Mlkem) (uniformX25519 : List X25519)
    (uniformOutput : List Output) (extract : Salt → Mlkem → X25519 → Output)
    (hsecure : X25519ConditionalPRF extract uniformX25519 uniformOutput) :
    List.Perm (combinedX25519Samples salt uniformMlkem uniformX25519 extract)
      (uniformRepetitions uniformOutput uniformMlkem.length) := by
  induction uniformMlkem with
  | nil => exact .nil
  | cons mlkem rest ih =>
      exact (hsecure salt mlkem).append ih

/-- Dual-PRF combiner soundness. Either premise independently gives an exactly
uniform joint output multiset. A complete classical break therefore removes
only the second implication; the ML-KEM implication and its proof are unchanged. -/
theorem hybrid_combiner_soundness
    {Salt Mlkem X25519 Output : Type}
    (salt : Salt) (uniformMlkem : List Mlkem) (uniformX25519 : List X25519)
    (uniformOutput : List Output) (extract : Salt → Mlkem → X25519 → Output) :
    (MlkemConditionalPRF extract uniformMlkem uniformOutput →
      List.Perm (combinedMlkemSamples salt uniformMlkem uniformX25519 extract)
        (uniformRepetitions uniformOutput uniformX25519.length)) ∧
    (X25519ConditionalPRF extract uniformX25519 uniformOutput →
      List.Perm (combinedX25519Samples salt uniformMlkem uniformX25519 extract)
        (uniformRepetitions uniformOutput uniformMlkem.length)) :=
  ⟨mlkem_leg_preserves_uniform_combiner salt uniformMlkem uniformX25519 uniformOutput extract,
   x25519_leg_preserves_uniform_combiner salt uniformMlkem uniformX25519 uniformOutput extract⟩

/-- Pure ML-KEM is the one-block case: there is no classical leg and the output
is a single uniform output multiset, not a repeated one. -/
theorem pure_mlkem1024_soundness
    {Salt Mlkem Output : Type}
    (salt : Salt) (uniformMlkem : List Mlkem) (uniformOutput : List Output)
    (extract : Salt → Mlkem → Unit → Output)
    (hsecure : ∀ salt, List.Perm
      (uniformMlkem.map (fun mlkem => extract salt mlkem ())) uniformOutput) :
    List.Perm (combinedMlkemSamples salt uniformMlkem [()] extract) uniformOutput := by
  have hconditional : MlkemConditionalPRF extract uniformMlkem uniformOutput := by
    intro salt x
    cases x
    exact hsecure salt
  simpa [combinedMlkemSamples] using hconditional salt ()

/-- TLS 1.3 named-group code points from RFC 10024 and draft-ietf-tls-mlkem. -/
def x25519mlkem768Group : Nat := 0x11EC
def mlkem1024Group : Nat := 0x0202

#guard x25519mlkem768Group = 4588
#guard mlkem1024Group = 514

/-- XOR is a tiny executable dual-PRF example over one-bit finite spaces. -/
def toyExtract : Nat → Bool → Bool → Bool :=
  hkdfExtractConcat (fun _salt ikm => bxor ikm.1 ikm.2)
def boolUniform : List Bool := [false, true]

/-- Pure-mode extraction drops the classical component rather than replacing it
with a public constant in the hybrid claim. -/
def toyPureExtract (_salt : Nat) (mlkem : Bool) (_x : Unit) : Bool := mlkem

theorem toy_pure_mlkem1024_soundness :
    List.Perm (combinedMlkemSamples 0 boolUniform [()] toyPureExtract) boolUniform := by
  apply pure_mlkem1024_soundness
  intro salt
  simp [toyPureExtract]

#guard combinedMlkemSamples 0 boolUniform [()] toyPureExtract = boolUniform

theorem toy_mlkem_conditional_prf :
    MlkemConditionalPRF toyExtract boolUniform boolUniform := by
  intro salt x25519
  cases x25519
  · simp [toyExtract, hkdfExtractConcat, bxor, boolUniform]
  · simpa [toyExtract, hkdfExtractConcat, bxor, boolUniform] using (List.Perm.swap false true [])

theorem toy_x25519_conditional_prf :
    X25519ConditionalPRF toyExtract boolUniform boolUniform := by
  intro salt mlkem
  cases mlkem
  · simp [toyExtract, hkdfExtractConcat, bxor, boolUniform]
  · simpa [toyExtract, hkdfExtractConcat, bxor, boolUniform] using (List.Perm.swap false true [])

theorem toy_combiner_uniform_from_mlkem :
    List.Perm (combinedMlkemSamples 0 boolUniform boolUniform toyExtract)
      (uniformRepetitions boolUniform boolUniform.length) :=
  mlkem_leg_preserves_uniform_combiner 0 boolUniform boolUniform boolUniform
    toyExtract toy_mlkem_conditional_prf

theorem toy_combiner_uniform_from_x25519 :
    List.Perm (combinedX25519Samples 0 boolUniform boolUniform toyExtract)
      (uniformRepetitions boolUniform boolUniform.length) :=
  x25519_leg_preserves_uniform_combiner 0 boolUniform boolUniform boolUniform
    toyExtract toy_x25519_conditional_prf

#guard combinedMlkemSamples 0 boolUniform boolUniform toyExtract = [false, true, true, false]
#guard (combinedMlkemSamples 0 boolUniform boolUniform toyExtract).count false = 2
#guard (combinedMlkemSamples 0 boolUniform boolUniform toyExtract).count true = 2

/-- With both PRF premises removed, a constant extractor maps every joint sample
to zero and is visibly non-uniform. -/
def brokenExtract (_salt : Nat) (_mlkem _x25519 : Bool) : Bool := false
def brokenCombined : List Bool :=
  combinedMlkemSamples 0 boolUniform boolUniform brokenExtract
def expectedCombinedUniform : List Bool :=
  uniformRepetitions boolUniform boolUniform.length

def tooth_both_legs_broken_combiner_is_not_uniform : Tooth where
  securityClaim := List.Perm brokenCombined expectedCombinedUniform
  counterexample := by
    intro h
    have hmembership := h.mem_iff (a := true)
    simp [brokenCombined, combinedMlkemSamples, brokenExtract,
      expectedCombinedUniform, uniformRepetitions, boolUniform] at hmembership
  trace :=
    (brokenCombined.count false == 4) &&
    (brokenCombined.count true == 0) &&
    (expectedCombinedUniform.count true == 2)
  trace_holds := by decide

#tooth tooth_both_legs_broken_combiner_is_not_uniform

end PqTlsn
