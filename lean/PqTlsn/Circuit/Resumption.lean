import PqTlsn.Circuit.Kdf

/-! # `PqTlsn.Circuit.Resumption` — the joint Expands of the resumption engine

Ticket to Hide (Little, Roche, Varia, ePrint 2026/540, §5.5, Fig. 3) computes each
`Derive-Secret(k, label, h)` whose key `k` one party knows and whose context `h` the other knows
from HMAC's two keyed chaining values `Sa(k) = f(IV, k ⊕ ipad)` and `Sb(k) = f(IV, k ⊕ opad)`
(`f` the SHA-256 compression): the party holding `h` finishes the inner hash from `Sa(k)`, and the
outer step from `Sb(k)` over that digest is one compression. `pqtlsn-mpc`'s resumption engine
garbles the outer step and proves (without garbling) that the inner digest is the one this module
specifies, which closes the gap of the paper's optimization (a free inner digest lets the prover
read `Derive-Secret(hs, "derived", "")`).

* `outerP`: inputs `S` (bytes `0 .. 31`), `d₁` (`32 .. 63`), `d₂` (`64 .. 95`); outputs
  `T₁ ‖ T₂`, each the SHA-256 continuation from the chaining value `S` over `dᵢ` with the padding
  of a 96-byte message. `outerP_sound`: when `S = Sb(k)` and `dᵢ = SHA-256((k ⊕ ipad) ‖ mᵢ)`,
  `Tᵢ = HMAC(k, mᵢ)`.
* `innerP l₁ l₂`: inputs `S` (bytes `0 .. 31`), `h` (`32 .. 63`); outputs
  `SHA-256((k ⊕ ipad) ‖ HkdfLabel(32, lᵢ, h) ‖ 0x01)` when `S = Sa(k)` (`innerP_sound`).
* `derive_split`: the two compose to `Derive-Secret(k, lᵢ, h)` (RFC 8446 §7.1), and
  `rfc8448_resumed` checks the four joint secrets of RFC 8448 §4 (the resumed handshake) through the
  split in the kernel.

A chaining value crosses between the parties as its 32 big-endian bytes (`digestBytes`);
`beWord_digestBytes` reads it back as words. -/

namespace PqTlsn.Circuit.Resumption

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Circuit.Sha256
open PqTlsn.Spec.Sha256 (sha256Compress shaH0)
open PqTlsn.Spec.Kdf (beWord blockOf digestBytes sha256 hmac hkdfLabel hkdfExpand1 expandLabel deriveSecret hex)

set_option autoImplicit false

/-- The key block XORed with `pad`, as `HMAC` uses it (keys of at most one block). -/
def padBlock (k : List UInt8) (pad : UInt8) : List UInt8 := (kpad k).map (· ^^^ pad)

/-- `Sa(k)`, `Sb(k)`: the keyed chaining values as their 32 big-endian bytes. -/
def chainBytes (k : List UInt8) (pad : UInt8) : List UInt8 := digestBytes (sha256Compress shaH0 (blockOf (padBlock k pad) 0))

/-- A chaining value read from the 32 input bytes at `base`. -/
def stateIn (base : Nat) : Vector Word 8 := Vector.ofFn fun i => beWordW (inBytes base 32) i.val

theorem beWord_digestBytes (H : Vector UInt32 8) (i : Nat) (hi : i < 8) : beWord (digestBytes H) i = H[i] := by
  apply UInt32.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq
  intro j hj
  rw [beWord_bit _ _ _ hj, digest_bit H _ (by omega) _ (Nat.mod_lt _ (by decide))]
  have e1 : (4 * i + (3 - j / 8)) / 4 = i := by omega
  have e2 : 8 * (3 - (4 * i + (3 - j / 8)) % 4) + j % 8 = j := by omega
  simp only [e1, e2]

theorem stateIn_den {w : Nat → Bool} {base : Nat} {H : Vector UInt32 8}
    (h : BsDen w (inBytes base 32) (digestBytes H)) : Denotes8 w (stateIn base) H := fun i hi => by
  have := BsDen.word h i
  rw [beWord_digestBytes H i hi] at this
  simpa [stateIn, Vector.getElem_ofFn] using this

theorem padBlock_length (k : List UInt8) (hk : k.length ≤ 64) (pad : UInt8) : (padBlock k pad).length = 64 := by
  simp [padBlock, kpad_length k hk]

/-! ## The outer step (garbled) -/

def outerP : PB (List Byte) := do
  let t₁ ← finishP (stateIn 0) (inBytes 32 32)
  let t₂ ← finishP (stateIn 0) (inBytes 64 32)
  pure (t₁ ++ t₂)

theorem outerP_sound (k m₁ m₂ : List UInt8) (hk : k.length ≤ 64) :
    PSound outerP fun w d => BsDen w (inBytes 0 32) (chainBytes k 0x5c) →
      BsDen w (inBytes 32 32) (sha256 (padBlock k 0x36 ++ m₁)) →
      BsDen w (inBytes 64 32) (sha256 (padBlock k 0x36 ++ m₂)) →
      BsDen w d (hmac k m₁ ++ hmac k m₂) := by
  unfold outerP
  refine PSound.bind (finishP_sound _ _ _ (sha256 (padBlock k 0x36 ++ m₁)) (padBlock_length k hk 0x5c)) fun t₁ => ?_
  refine PSound.bind (finishP_sound _ _ _ (sha256 (padBlock k 0x36 ++ m₂)) (padBlock_length k hk 0x5c)) fun t₂ => ?_
  refine PSound.pure _ ?_
  intro w h₂ h₁ hs hd₁ hd₂
  have s := stateIn_den hs
  exact (h₁ s hd₁).append (h₂ s hd₂)

/-! ## The inner digests (proved, not garbled) -/

def innerP (l₁ l₂ : String) : PB (List Byte) := do
  let d₁ ← finishP (stateIn 0) (constBytes (labelPrefix 32 l₁ 32) ++ inBytes 32 32 ++ constBytes [1])
  let d₂ ← finishP (stateIn 0) (constBytes (labelPrefix 32 l₂ 32) ++ inBytes 32 32 ++ constBytes [1])
  pure (d₁ ++ d₂)

theorem label_den {w : Nat → Bool} (l : String) {h : List UInt8} (hh : BsDen w (inBytes 32 32) h)
    (hl : h.length = 32) :
    BsDen w (constBytes (labelPrefix 32 l 32) ++ inBytes 32 32 ++ constBytes [1]) (hkdfLabel 32 l.toUTF8.toList h ++ [1]) := by
  rw [hkdfLabel_eq, hl]
  exact ((BsDen.const w _).append hh).append (BsDen.const w _)

theorem innerP_sound (k h : List UInt8) (l₁ l₂ : String) (hk : k.length ≤ 64) (hl : h.length = 32) :
    PSound (innerP l₁ l₂) fun w d => BsDen w (inBytes 0 32) (chainBytes k 0x36) → BsDen w (inBytes 32 32) h →
      BsDen w d (sha256 (padBlock k 0x36 ++ (hkdfLabel 32 l₁.toUTF8.toList h ++ [1])) ++
        sha256 (padBlock k 0x36 ++ (hkdfLabel 32 l₂.toUTF8.toList h ++ [1]))) := by
  unfold innerP
  refine PSound.bind (finishP_sound _ _ _ (hkdfLabel 32 l₁.toUTF8.toList h ++ [1]) (padBlock_length k hk 0x36)) fun d₁ => ?_
  refine PSound.bind (finishP_sound _ _ _ (hkdfLabel 32 l₂.toUTF8.toList h ++ [1]) (padBlock_length k hk 0x36)) fun d₂ => ?_
  refine PSound.pure _ ?_
  intro w h₂ h₁ hs hh
  have s := stateIn_den hs
  exact (h₁ s (label_den l₁ hh hl)).append (h₂ s (label_den l₂ hh hl))

/-! ## The composition, and RFC 8448 §4 -/

/-- **The split computes `Derive-Secret`.** The outer step from `Sb(k)` over the inner digest from
`Sa(k)` of `HkdfLabel(32, l, h) ‖ 0x01` is `Derive-Secret(k, l, h)` (RFC 8446 §7.1; HMAC as in
`PqTlsn.Spec.Kdf.hmac`, whose key block is `kpad k`). -/
theorem derive_split (k h : List UInt8) (l : String) :
    deriveSecret k l h = (hmac k (hkdfLabel 32 l.toUTF8.toList h ++ [1])).take 32 := rfl

/-- RFC 8448 §4's resumed handshake: the handshake secret and `Hash(ClientHello .. ServerHello)`
give `CHTS` and `SHTS`; the main secret and `Hash(ClientHello .. server Finished)` give `CATS` and
`SATS`, each through the split (the inner digest from `Sa`, then the outer step from `Sb`). -/
theorem rfc8448_resumed :
    let hs := hex "005cb112fd8eb4ccc623bb88a07c64b3ede1605363fc7d0df8c7ce4ff0fb4ae6"
    let h1 := hex "f736cb34fe25e701551bee6fd24c1cc7102a7daf9405cb15d97aafe16f757d03"
    let ms := hex "e2d32d4ed66dd37897a0e80c84107503ce58bf8aad4cb55a5002d77ecb890ece"
    let h2 := hex "b0aeffc46a2cfe33114e6fd7d51f9f04b1ca3c497dab08934a774a9d9ad7dbf3"
    let split := fun (k h : List UInt8) (l : String) =>
      sha256 (padBlock k 0x5c ++ sha256 (padBlock k 0x36 ++ (hkdfLabel 32 l.toUTF8.toList h ++ [1])))
    split hs h1 "c hs traffic" = hex "2faac08f851d35fea3604fcb4de82dc62c9b164a70974d0462e27f1ab278700f" ∧
    split hs h1 "s hs traffic" = hex "fe927ae271312e8bf0275b581c54eef020450dc4ecffaa05a1a35d27518e7803" ∧
    split ms h2 "c ap traffic" = hex "2abbf2b8e381d23dbebe1dd2a7d16a8bf484cb4950d23fb7fb7fa8547062d9a1" ∧
    split ms h2 "s ap traffic" = hex "cc21f1bf8feb7dd5fa505bd9c4b468a9984d554a993dc49e6d285598fb672691" := by
  decide +kernel

/-! ## The emitted programs -/

theorem stateIn_below (base k : Nat) (h : 8 * (base + 32) ≤ k) : StateBelow k (stateIn base) := fun i hi j hj => by
  simp only [stateIn, beWordW, Vector.getElem_ofFn]
  exact (inBytes_below base 32 k h).getD _ _ _

theorem pfresh_outerP : PFresh outerP 768 fun n d => BytesBelow n d := by
  unfold outerP
  have hs := stateIn_below 0 768 (by decide)
  refine PFresh.bind (pfresh_finishP hs (inBytes_below 32 32 768 (by decide))) fun t₁ n₁ h₁ ht₁ => ?_
  refine PFresh.bind (pfresh_finishP (hs.mono h₁) ((inBytes_below 64 32 768 (by decide)).mono h₁)) fun t₂ n₂ h₂ ht₂ => ?_
  exact PFresh.pure _ fun n₃ h₃ => (ht₁.mono (by omega)).append (ht₂.mono h₃)

theorem pfresh_innerP (l₁ l₂ : String) : PFresh (innerP l₁ l₂) 512 fun n d => BytesBelow n d := by
  unfold innerP
  have hs := stateIn_below 0 512 (by decide)
  have hm : ∀ l k, 512 ≤ k → BytesBelow k (constBytes (labelPrefix 32 l 32) ++ inBytes 32 32 ++ constBytes [1]) :=
    fun l k hk => ((BytesBelow.const k _).append (inBytes_below 32 32 k (by omega))).append (BytesBelow.const k _)
  refine PFresh.bind (pfresh_finishP hs (hm l₁ 512 (by decide))) fun d₁ n₁ h₁ hd₁ => ?_
  refine PFresh.bind (pfresh_finishP (hs.mono h₁) (hm l₂ n₁ h₁)) fun d₂ n₂ h₂ hd₂ => ?_
  exact PFresh.pure _ fun n₃ h₃ => (hd₁.mono (by omega)).append (hd₂.mono h₃)

/-- 768 inputs (`S`, `d₁`, `d₂`; byte `i` bit `b` at `8 i + b`), outputs `T₁ ‖ T₂`. -/
def outerProg : Prog := program 768 outerP fun d => d.flatMap fun x => x.toList

theorem outerProg_wf : outerProg.Wf = true := PFresh.wf pfresh_outerP _

/-- 512 inputs (`S`, `h`), outputs `d₁ ‖ d₂` for the labels `l₁`, `l₂`. -/
def innerProg (l₁ l₂ : String) : Prog := program 512 (innerP l₁ l₂) fun d => d.flatMap fun x => x.toList

theorem innerProg_wf (l₁ l₂ : String) : (innerProg l₁ l₂).Wf = true := PFresh.wf (pfresh_innerP l₁ l₂) _

/-- The handshake stage's relation: `CHTS`, `SHTS`. -/
def innerHsProg : Prog := innerProg "c hs traffic" "s hs traffic"
/-- The application stage's relation: `CATS`, `SATS`. -/
def innerApProg : Prog := innerProg "c ap traffic" "s ap traffic"

/-- Under an evaluation that agrees with the bytes of `bs` on its first `8 |bs|` wires, the input
bytes `base .. base + n - 1` denote `bs[base .. base + n - 1]`. -/
theorem slice_den (w : Nat → Bool) (bs : List UInt8) (base n : Nat) (hn : base + n ≤ bs.length)
    (hin : ∀ t, t < 8 * bs.length → w t = bytesInput bs t) :
    BsDen w (inBytes base n) ((bs.drop base).take n) := by
  have hl : ((bs.drop base).take n).length = n := by simp; omega
  have := inBytes_den w base ((bs.drop base).take n) fun j hj c hc => by
    rw [hin _ (by rw [hl] at hj; omega)]
    simp only [bytesInput, show (8 * (base + j) + c) / 8 = base + j by omega, show (8 * (base + j) + c) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_take, List.getElem?_drop]
    rw [hl] at hj
    simp [hj]
  rwa [hl] at this

/-- **The emitted outer program computes the two HMACs.** Evaluating `outerProg` (each call
replaying `sha256_compress`) on `Sb(k) ‖ d₁ ‖ d₂` with `dᵢ = SHA-256((k ⊕ ipad) ‖ mᵢ)`, output
`8 i + b` is bit `b` of byte `i` of `HMAC(k, m₁) ‖ HMAC(k, m₂)`. -/
theorem outer_eval (k m₁ m₂ : List UInt8) (hk : k.length ≤ 64) :
    let bs := chainBytes k 0x5c ++ sha256 (padBlock k 0x36 ++ m₁) ++ sha256 (padBlock k 0x36 ++ m₂)
    ∀ (i : Nat) (_ : i < 64) (b : Nat) (_ : b < 8),
      (outerProg.outputs.getD (8 * i + b) (Lin.const false)).val (outerProg.eval (bytesInput bs)) =
        ((hmac k m₁ ++ hmac k m₂).getD i 0).toBitVec.getLsbD b := by
  intro bs i hi b hb
  let w := outerProg.eval (bytesInput bs)
  have hc : (chainBytes k 0x5c).length = 32 := by simp [chainBytes, digestBytes]
  have hl : bs.length = 96 := by simp [bs, hc, sha256_length]
  have hI : outerProg.inputs = 768 := rfl
  have hin : ∀ t, t < 8 * bs.length → w t = bytesInput bs t := fun t ht =>
    outerProg.eval_input outerProg_wf _ t (by omega)
  have h0 := slice_den w bs 0 32 (by omega) hin
  have h1 := slice_den w bs 32 32 (by omega) hin
  have h2 := slice_den w bs 64 32 (by omega) hin
  have e0 : (bs.drop 0).take 32 = chainBytes k 0x5c := by
    rw [List.drop_zero, show bs = chainBytes k 0x5c ++ (sha256 (padBlock k 0x36 ++ m₁) ++ sha256 (padBlock k 0x36 ++ m₂)) by
      simp [bs]]
    exact List.take_left' hc
  have e1 : (bs.drop 32).take 32 = sha256 (padBlock k 0x36 ++ m₁) := by
    rw [show bs = chainBytes k 0x5c ++ (sha256 (padBlock k 0x36 ++ m₁) ++ sha256 (padBlock k 0x36 ++ m₂)) by simp [bs],
      List.drop_left' hc]
    exact List.take_left' (sha256_length _)
  have e2 : (bs.drop 64).take 32 = sha256 (padBlock k 0x36 ++ m₂) := by
    rw [List.drop_left' (by simp [hc, sha256_length])]
    exact List.take_of_length_le (by simp [sha256_length])
  rw [e0] at h0; rw [e1] at h1; rw [e2] at h2
  have h := (outerP_sound k m₁ m₂ hk).program 768 _ w (outerProg.eval_sat outerProg_wf _) h0 h1 h2
  show ((((outerP.run 768).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [hmac, sha256_length] using hi) b hb

/-- **The emitted inner program computes the inner digests.** Evaluating `innerProg l₁ l₂` on
`Sa(k) ‖ h` (`|h| = 32`), output `8 i + b` is bit `b` of byte `i` of
`SHA-256((k ⊕ ipad) ‖ HkdfLabel(32, l₁, h) ‖ 1) ‖ SHA-256((k ⊕ ipad) ‖ HkdfLabel(32, l₂, h) ‖ 1)`:
with `outer_eval`, `Derive-Secret(k, lᵢ, h)` (`derive_split`). -/
theorem inner_eval (k h : List UInt8) (l₁ l₂ : String) (hk : k.length ≤ 64) (hh : h.length = 32) :
    let bs := chainBytes k 0x36 ++ h
    ∀ (i : Nat) (_ : i < 64) (b : Nat) (_ : b < 8),
      ((innerProg l₁ l₂).outputs.getD (8 * i + b) (Lin.const false)).val ((innerProg l₁ l₂).eval (bytesInput bs)) =
        ((sha256 (padBlock k 0x36 ++ (hkdfLabel 32 l₁.toUTF8.toList h ++ [1])) ++
          sha256 (padBlock k 0x36 ++ (hkdfLabel 32 l₂.toUTF8.toList h ++ [1]))).getD i 0).toBitVec.getLsbD b := by
  intro bs i hi b hb
  let w := (innerProg l₁ l₂).eval (bytesInput bs)
  have hc : (chainBytes k 0x36).length = 32 := by simp [chainBytes, digestBytes]
  have hl : bs.length = 64 := by simp [bs, hc, hh]
  have hin : ∀ t, t < 8 * bs.length → w t = bytesInput bs t := fun t ht =>
    (innerProg l₁ l₂).eval_input (innerProg_wf l₁ l₂) _ t (by simp [innerProg, program]; omega)
  have h0 := slice_den w bs 0 32 (by omega) hin
  have h1 := slice_den w bs 32 32 (by omega) hin
  have e0 : (bs.drop 0).take 32 = chainBytes k 0x36 := by
    rw [List.drop_zero]
    exact List.take_left' hc
  have e1 : (bs.drop 32).take 32 = h := by
    rw [List.drop_left' hc]
    exact List.take_of_length_le (by omega)
  rw [e0] at h0; rw [e1] at h1
  have hs := (innerP_sound k h l₁ l₂ hk hh).program 512 _ w ((innerProg l₁ l₂).eval_sat (innerProg_wf l₁ l₂) _) h0 h1
  show (((((innerP l₁ l₂).run 512).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact hs.2 i (by rw [hs.1]; simpa [sha256_length] using hi) b hb

/-! ## The client write key and IV from a traffic secret -/

/-- From a traffic secret (input bytes `0 .. 31`): `HKDF-Expand-Label(s, "key", "", kl) ‖
HKDF-Expand-Label(s, "iv", "", 12)` (RFC 8446 §7.3; `kl = 32` for `TLS_CHACHA20_POLY1305_SHA256`,
16 for `TLS_AES_128_GCM_SHA256`). The resumption engine keeps `CATS` inside the computation and
derives the request's key and IV from it with this program; the response check derives the server's
from `SATS_n`. -/
def trafficKeysP (kl : Nat) : PB (List Byte) := do
  let k ← hmacKeyP (inBytes 0 32)
  let key ← expandLabelP k "key" [] kl
  let iv ← expandLabelP k "iv" [] 12
  pure (key ++ iv)

def trafficKeysSpec (kl : Nat) (s : List UInt8) : List UInt8 := expandLabel s "key" [] kl ++ expandLabel s "iv" [] 12

theorem trafficKeysP_sound (kl : Nat) (s : List UInt8) (hs : s.length = 32) :
    PSound (trafficKeysP kl) fun w d => BsDen w (inBytes 0 32) s → BsDen w d (trafficKeysSpec kl s) := by
  unfold trafficKeysP
  refine PSound.bind (hmacKeyP_sound _ s) fun k => ?_
  refine PSound.bind (expandLabelP_sound k "key" [] kl s [] (by omega)) fun key => ?_
  refine PSound.bind (expandLabelP_sound k "iv" [] 12 s [] (by omega)) fun iv => PSound.pure _ ?_
  intro w hiv hkey hk hs'
  have kk := hk hs'
  exact (hkey kk ⟨rfl, fun i hi => absurd hi (Nat.not_lt_zero _)⟩).append (hiv kk ⟨rfl, fun i hi => absurd hi (Nat.not_lt_zero _)⟩)

theorem pfresh_trafficKeysP (kl : Nat) : PFresh (trafficKeysP kl) 256 fun n d => BytesBelow n d := by
  unfold trafficKeysP
  refine PFresh.bind (pfresh_hmacKeyP (inBytes_below 0 32 256 (by decide))) fun k n₁ _ hk => ?_
  refine PFresh.bind (pfresh_expandLabelP hk (BytesBelow.nil _) _ _) fun key n₂ h₂ hkey => ?_
  refine PFresh.bind (pfresh_expandLabelP (hk.mono h₂) (BytesBelow.nil _) _ _) fun iv n₃ h₃ hiv => ?_
  exact PFresh.pure _ fun n₄ h₄ => (hkey.mono (by omega)).append (hiv.mono h₄)

/-- 256 inputs (the secret), `kl + 12` output bytes: `traffic_keys_sha256` (`kl = 32`,
`TLS_CHACHA20_POLY1305_SHA256`) and `traffic_keys_sha256_k16` (`kl = 16`, `TLS_AES_128_GCM_SHA256`). -/
def trafficKeysProg (kl : Nat) : Prog := program 256 (trafficKeysP kl) fun d => d.flatMap fun x => x.toList

theorem trafficKeysProg_wf (kl : Nat) : (trafficKeysProg kl).Wf = true := PFresh.wf (pfresh_trafficKeysP kl) _

/-- **The emitted program computes the write key and IV.** For a key length `kl ≤ 32`, evaluating
`trafficKeysProg kl` from the bits of a 32-byte traffic secret `s`, output `8 i + b` is bit `b` of
byte `i` of `HKDF-Expand-Label(s, "key", "", kl) ‖ HKDF-Expand-Label(s, "iv", "", 12)`. -/
theorem trafficKeys_eval (kl : Nat) (hkl : kl ≤ 32) (s : List UInt8) (hs : s.length = 32) :
    ∀ (i : Nat) (_ : i < kl + 12) (b : Nat) (_ : b < 8),
      ((trafficKeysProg kl).outputs.getD (8 * i + b) (Lin.const false)).val ((trafficKeysProg kl).eval (bytesInput s)) =
        ((trafficKeysSpec kl s).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := (trafficKeysProg kl).eval (bytesInput s)
  have hin : ∀ t, t < 256 → w t = bytesInput s t := fun t ht => (trafficKeysProg kl).eval_input (trafficKeysProg_wf kl) _ t ht
  have hm := inBytes_den w 0 s fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega]
  rw [hs] at hm
  have h := (trafficKeysP_sound kl s hs).program 256 _ w ((trafficKeysProg kl).eval_sat (trafficKeysProg_wf kl) _) hm
  show (((((trafficKeysP kl).run 256).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [trafficKeysSpec, expandLabel, hkdfExpand1, hmac, sha256_length, Nat.min_eq_left hkl] using hi) b hb

/-- RFC 8448 §4's resumed `CATS` gives the published client write IV and, at 16 bytes (the
trace's `TLS_AES_128_GCM_SHA256`), the published key: the Expand-Labels `trafficKeysSpec` uses,
the key there at length 32. -/
theorem rfc8448_resumed_client_keys :
    let cats := hex "2abbf2b8e381d23dbebe1dd2a7d16a8bf484cb4950d23fb7fb7fa8547062d9a1"
    expandLabel cats "iv" [] 12 = hex "ab1aec26aa78b8fc1176b9ac" ∧
    expandLabel cats "key" [] 16 = hex "3cf122f301c6358ca7989553250efd72" := by
  decide +kernel

end PqTlsn.Circuit.Resumption
