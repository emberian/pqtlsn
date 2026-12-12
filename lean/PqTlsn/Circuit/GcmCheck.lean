import PqTlsn.Circuit.Prog
import PqTlsn.Circuit.Gf128
import PqTlsn.Circuit.Gf128Pub
import PqTlsn.Circuit.Aes
import PqTlsn.Circuit.RespCheck
import PqTlsn.Spec.Gcm
import PqTlsn.Spec.Gf128Alg
import PqTlsn.Spec.GcmFacts

/-! # `PqTlsn.Circuit.GcmCheck` — the response check under `TLS_AES_128_GCM_SHA256`

The in-MPC response check for AES-128-GCM records (`crates/pqtlsn-mpc/src/respcheck.rs`, the GCM
path). The ciphertext and the received tag are public when the check runs, so the tag comparison
is computed whole inside the computation: no ladder, no commitment, no coin.

* `gcm_key_k{K}` (`keyProg K`), once per key generation: from the server write key (16 bytes) the
  AES-128 round keys and `H^1 .. H^K` with `H = CIPH_K(0^128)` (`gcm_key_eval`).
* `gcm_record_k{K}_g{G}` (`recordProg K G`), one per record whose GHASH input has at most `K G`
  blocks: from the round keys, the IV and the powers (carried), and the record's public bytes laid
  out by `recordInput`, the verdict: `pass` (the received tag is SP 800-38D's tag of the record
  under the RFC 8446 nonce), and gated by `pass` the last byte of the decrypted inner plaintext,
  for a 3-byte one its first two bytes, and whether a 6-byte one is one `KeyUpdate`
  (`gcm_record_eval`). GHASH runs by Paterson and Stockmeyer: products of public blocks with the
  carried powers (linear, no AND after the replay folds them) and Horner in `H^K` over `G` groups;
  slots past the record's blocks hold zero and fold away.
* `gcm_tail` (`tailCircuit`): the 128-bit tag comparison, the decrypted last block's byte at a
  public position and the bytes gated by public length flags (`gcm_tail_eval`); the verdict then
  goes through the ChaCha20 path's own `resp_gate` (with `mac = 1`) and `resp_key_update`. -/

namespace PqTlsn.Circuit.GcmCheck

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog

set_option autoImplicit false
-- The proofs step through `recordInput`'s chain of `if`s with `if_pos`/`if_neg`.
set_option linter.deprecated false

/-- Input wires `base .. base + m - 1`. -/
def wires (base m : Nat) : List Lin := (List.range m).map fun j => Lin.wire (base + j)

/-- A GCM block's bits in byte order (byte `j` bit `t` at `8 j + t`) to its coefficients (`x^c` at
`c`: bit `7 - c % 8` of byte `c / 8`, SP 800-38D §6.3), and back: the map is its own inverse. -/
def coeffs (x : List Lin) : List Lin := (List.range 128).map fun c => x.getD (8 * (c / 8) + 7 - c % 8) (Lin.const false)

/-- `a ⊕ b`, entry by entry. -/
def xorL (a b : List Lin) : List Lin := List.zipWith Lin.add a b

/-- The bits of bytes, least significant first. -/
def constBits (bs : List UInt8) : List Lin := bs.flatMap fun b => (List.range 8).map fun i => Lin.const (b.toNat.testBit i)

/-! ## `gcm_tail`

Inputs: `s` (the GHASH value, coefficients) at 0, `E_K(J0)` at 128, the received tag at 256, the
keystream block of the last ciphertext block at 384, the last ciphertext block (zero-padded) at
512 (these four in byte order), the one-hot `sel` at 640 (16 bits), `is3` at 656, `is6` at 657.
Outputs: `ok`, the selected byte (8), `is3 ·` bytes 0-1 (16), `is6 ·` bytes 0-4 (40) of the
decrypted block. -/

def tIn : Nat := 658

/-- Bit `i` of the decrypted last block: keystream XOR ciphertext. -/
def ptBit (i : Nat) : Lin := (Lin.wire (384 + i)).add (Lin.wire (512 + i))

/-- `toBlock s ⊕ E_K(J0)` (byte order) against the tag. -/
def tagX : Vector Lin 128 := Vector.ofFn fun i => (Lin.wire (8 * (i.val / 8) + 7 - i.val % 8)).add (Lin.wire (128 + i.val))
def tagY : Vector Lin 128 := Vector.ofFn fun i => Lin.wire (256 + i.val)

/-- `acc ⊕ Σ_(o < n) sel_o · pt_(8 o + b)`: one AND row per position (they fold: `sel` is public). -/
def selFrom (b : Nat) : Nat → Lin → B Lin
  | 0, acc => pure acc
  | o + 1, acc => do
    let a ← emit (Lin.wire (640 + o)) (ptBit (8 * o + b)) acc
    selFrom b o a

def tailAct : B (Lin × List Lin × List Lin × List Lin) := do
  let ok ← PqTlsn.Circuit.RespCheck.eqV tagX tagY
  let last ← forB (fun b => selFrom b 16 (Lin.const false)) (List.range 8)
  let alert ← forB (fun i => emit (Lin.wire 656) (ptBit i) (Lin.const false)) (List.range 16)
  let head ← forB (fun i => emit (Lin.wire 657) (ptBit i) (Lin.const false)) (List.range 40)
  pure (ok, last, alert, head)

def tailCircuit : Circuit := (circuit tIn tailAct fun o => o.1 :: (o.2.1 ++ o.2.2.1 ++ o.2.2.2)).norm

/-! ### What `gcm_tail` computes -/

/-- Bit `i` of the decrypted last block. -/
def tailPt (x : Nat → Bool) (i : Nat) : Bool := x (384 + i) ^^ x (512 + i)

/-- Every byte-order bit of `toBlock s ⊕ E_K(J0)` equals the tag's. -/
def tailOk (x : Nat → Bool) : Bool :=
  (List.range 128).all fun i => (x (8 * (i / 8) + 7 - i % 8) ^^ x (128 + i)) == x (256 + i)

/-- `Σ_(o < n) sel_o · pt_(8 o + b)`. -/
def selXor (x : Nat → Bool) (b : Nat) : Nat → Bool
  | 0 => false
  | o + 1 => selXor x b o ^^ (x (640 + o) && tailPt x (8 * o + b))

theorem selFrom_sound (b : Nat) : ∀ (n : Nat) (acc : Lin), Sound (selFrom b n acc) fun w o =>
    o.val w = (acc.val w ^^ selXor w b n)
  | 0, acc => Sound.pure _ fun w => by simp [selXor]
  | o + 1, acc => by
    refine Sound.bind (Sound.emit _ _ _) fun a => (selFrom_sound b o a).mono ?_
    intro w r hr ha
    rw [hr, ha, selXor]
    simp only [ptBit, Lin.val_add, Lin.val_wire, tailPt]
    cases acc.val w <;> cases selXor w b o <;> cases w (640 + o) && (w (384 + (8 * o + b)) ^^ w (512 + (8 * o + b))) <;> rfl

theorem ptBit_below (i : Nat) (hi : i < 128) (k : Nat) (hk : tIn ≤ k) : (ptBit i).below k = true := by
  simp only [ptBit, Lin.below, Lin.add, Lin.wire, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
    decide_eq_true_eq, List.cons_append, List.nil_append, tIn] at hk ⊢
  omega

theorem fresh_selFrom (b : Nat) (hb : b < 8) : ∀ (n : Nat), n ≤ 16 → ∀ (acc : Lin) (k : Nat), tIn ≤ k → acc.below k = true →
    Fresh (selFrom b n acc) k fun m o => o.below m = true
  | 0, _, acc, k, _, ha => Fresh.pure _ fun _ hm => Lin.below_mono ha hm
  | o + 1, hn, acc, k, hk, ha =>
    Fresh.bind (fresh_emit (by simp only [Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true,
        decide_eq_true_eq, tIn] at hk ⊢; omega) (ptBit_below _ (by omega) k hk) ha) fun a m hkm hm =>
      fresh_selFrom b hb o (by omega) a m (by omega) hm

/-- `fresh_forB` with the hypothesis on the list's elements only. -/
theorem fresh_forB_mem {α β : Type} (f : α → B β) {k : Nat} (V : Nat → β → Prop)
    (hV : ∀ n n' b, n ≤ n' → V n b → V n' b) :
    ∀ as : List α, (∀ a ∈ as, Fresh (f a) k V) → Fresh (forB f as) k fun n l => ∀ b ∈ l, V n b
  | [], _ => Fresh.pure _ fun _ _ _ hb => absurd hb List.not_mem_nil
  | a :: as, hf => by
    refine Fresh.bind (hf a (List.mem_cons_self ..)) fun b n hkn hb => ?_
    refine Fresh.bind ((fresh_forB_mem f V hV as fun a' ha' => hf a' (List.mem_cons_of_mem _ ha')).weaken hkn)
      fun bs n' hnn' hbs => ?_
    refine Fresh.pure _ fun n'' hn'' b' hb' => ?_
    rcases List.mem_cons.mp hb' with rfl | hm
    · exact hV _ _ _ (by omega) hb
    · exact hV _ _ _ hn'' (hbs b' hm)

theorem fresh_gated (g : Nat) (hg : g < tIn) (n : Nat) (hn : n ≤ 128) (k : Nat) (hk : tIn ≤ k) :
    Fresh (forB (fun i => emit (Lin.wire g) (ptBit i) (Lin.const false)) (List.range n)) k
      fun m l => ∀ o ∈ l, o.below m = true :=
  fresh_forB_mem _ (fun m (o : Lin) => o.below m = true) (fun _ _ _ h ho => Lin.below_mono ho h) _ fun i hi =>
    fresh_emit (by simp only [Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true, decide_eq_true_eq]; omega)
      (ptBit_below i (by simp at hi; omega) k hk) rfl

theorem all_range_congr (n : Nat) {f g : Nat → Bool} (h : ∀ i, i < n → f i = g i) :
    (List.range n).all f = (List.range n).all g := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [List.range_succ, List.all_append, List.all_append, ih fun i hi => h i (by omega)]
    simp [h n (by omega)]

theorem all_finRange_range (n : Nat) (f : Nat → Bool) :
    ((List.finRange n).all fun i => f i.val) = (List.range n).all f := by
  apply Bool.eq_iff_iff.mpr
  simp only [List.all_eq_true, List.mem_finRange, List.mem_range, true_implies]
  exact ⟨fun h i hi => h ⟨i, hi⟩, fun h i => h i.val i.isLt⟩

theorem tailAct_sound : Sound tailAct fun w o =>
    o.1.val w = tailOk w ∧
    o.2.1.length = 8 ∧ (∀ b, b < 8 → (o.2.1.getD b (Lin.const false)).val w = selXor w b 16) ∧
    o.2.2.1.length = 16 ∧ (∀ i, i < 16 → (o.2.2.1.getD i (Lin.const false)).val w = (w 656 && tailPt w i)) ∧
    o.2.2.2.length = 40 ∧ (∀ i, i < 40 → (o.2.2.2.getD i (Lin.const false)).val w = (w 657 && tailPt w i)) := by
  unfold tailAct
  refine Sound.bind (PqTlsn.Circuit.RespCheck.eqFrom_sound tagX tagY _ _) fun ok => ?_
  refine Sound.bind (Sound.forB _ (fun b w o => o.val w = ((Lin.const false).val w ^^ selXor w b 16))
    (fun b => selFrom_sound b 16 _) _) fun last => ?_
  refine Sound.bind (Sound.forB _ (fun i w (o : Lin) => o.val w = (((Lin.wire 656).val w && (ptBit i).val w) ^^ (Lin.const false).val w))
    (fun i => Sound.emit _ _ _) _) fun alert => ?_
  refine Sound.bind (Sound.forB _ (fun i w (o : Lin) => o.val w = (((Lin.wire 657).val w && (ptBit i).val w) ^^ (Lin.const false).val w))
    (fun i => Sound.emit _ _ _) _) fun head => Sound.pure _ ?_
  intro w hh ha hl hok
  simp only [List.length_range] at hh ha hl
  refine ⟨?_, hl.1, fun b hb => ?_, ha.1, fun i hi => ?_, hh.1, fun i hi => ?_⟩
  · rw [hok, Lin.val_const, Bool.true_and, tailOk, ← all_finRange_range]
    congr 1; funext i
    simp [tagX, tagY]
  · have := hl.2 b hb (Lin.const false); simpa using this
  · have := ha.2 i hi (Lin.const false); simpa [ptBit, tailPt] using this
  · have := hh.2 i hi (Lin.const false); simpa [ptBit, tailPt] using this

theorem fresh_tailAct : Fresh tailAct tIn fun n o =>
    o.1.below n = true ∧ (∀ l ∈ o.2.1, l.below n = true) ∧ (∀ l ∈ o.2.2.1, l.below n = true) ∧
      (∀ l ∈ o.2.2.2, l.below n = true) := by
  have hx : VBelow tIn tagX := fun i hi => by
    simp only [tagX, Vector.getElem_ofFn, Lin.below, Lin.add, Lin.wire, List.cons_append, List.nil_append,
      List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true, tIn]
    exact ⟨decide_eq_true (by omega), decide_eq_true (by omega)⟩
  have hy : VBelow tIn tagY := fun i hi => by
    simp only [tagY, Vector.getElem_ofFn, Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true, tIn]
    exact decide_eq_true (by omega)
  unfold tailAct
  refine Fresh.bind (PqTlsn.Circuit.RespCheck.fresh_eqV hx hy) fun ok n₁ h₁ hok => ?_
  refine Fresh.bind (fresh_forB_mem _ (fun m (o : Lin) => o.below m = true) (fun _ _ _ h ho => Lin.below_mono ho h) _
    fun b hb => fresh_selFrom b (by simp at hb; omega) 16 (Nat.le_refl _) _ n₁ h₁ rfl) fun last n₂ h₂ hlast => ?_
  refine Fresh.bind (fresh_gated 656 (by decide) 16 (by omega) n₂ (by omega)) fun alert n₃ h₃ halert => ?_
  refine Fresh.bind (fresh_gated 657 (by decide) 40 (by omega) n₃ (by omega)) fun head n₄ h₄ hhead => ?_
  exact Fresh.pure _ fun n₅ h₅ => ⟨Lin.below_mono hok (by omega), fun l hl => Lin.below_mono (hlast l hl) (by omega),
    fun l hl => Lin.below_mono (halert l hl) (by omega), fun l hl => Lin.below_mono (hhead l hl) h₅⟩

theorem getD_app_left {α : Type} (l l' : List α) (d : α) (i : Nat) (h : i < l.length) :
    (l ++ l').getD i d = l.getD i d := by
  simp only [List.getD_eq_getElem?_getD, List.getElem?_append_left h]

theorem getD_app_right {α : Type} (l l' : List α) (d : α) (i : Nat) :
    (l ++ l').getD (l.length + i) d = l'.getD i d := by
  simp only [List.getD_eq_getElem?_getD, List.getElem?_append_right (Nat.le_add_right _ _), Nat.add_sub_cancel_left]

theorem selXor_congr {x y : Nat → Bool} (h : ∀ i, i < tIn → x i = y i) (b : Nat) (hb : b < 8) :
    ∀ n, n ≤ 16 → selXor x b n = selXor y b n
  | 0, _ => rfl
  | o + 1, hn => by
    simp only [selXor, tailPt, selXor_congr h b hb o (by omega), h (640 + o) (by unfold tIn; omega),
      h (384 + (8 * o + b)) (by unfold tIn; omega), h (512 + (8 * o + b)) (by unfold tIn; omega)]

/-- **The emitted `gcm_tail`.** Evaluating `tailCircuit` on any input bits `x`: output 0 is
`tailOk x` (every bit of `toBlock s ⊕ E_K(J0)` equals the received tag's), outputs `1 + b` (`b < 8`)
are `Σ_o sel_o · pt_(8 o + b)` (the decrypted last block's byte at the one-hot position),
outputs `9 + i` (`i < 16`) are `is3 · pt_i` and outputs `25 + i` (`i < 40`) are `is6 · pt_i`, with
`pt = keystream ⊕ ciphertext` of the last block. -/
theorem gcm_tail_eval (x : Nat → Bool) :
    (tailCircuit.outputs.getD 0 (Lin.const false)).val (tailCircuit.eval x) = tailOk x ∧
    (∀ b, b < 8 → (tailCircuit.outputs.getD (1 + b) (Lin.const false)).val (tailCircuit.eval x) = selXor x b 16) ∧
    (∀ i, i < 16 → (tailCircuit.outputs.getD (9 + i) (Lin.const false)).val (tailCircuit.eval x) =
      (x 656 && tailPt x i)) ∧
    (∀ i, i < 40 → (tailCircuit.outputs.getD (25 + i) (Lin.const false)).val (tailCircuit.eval x) =
      (x 657 && tailPt x i)) := by
  obtain ⟨hP, hin⟩ := PqTlsn.Circuit.RespCheck.circuit_eval_sound fresh_tailAct tailAct_sound
    (fun o => o.1 :: (o.2.1 ++ o.2.2.1 ++ o.2.2.2)) x
  obtain ⟨h0, hl8, hl, ha16, ha, hh40, hh⟩ := hP
  simp only [tailCircuit, Circuit.output_norm, Circuit.eval_norm]
  generalize hw : (circuit tIn tailAct fun o => o.1 :: (o.2.1 ++ o.2.2.1 ++ o.2.2.2)).eval x = w at hin h0 hl ha hh
  have hpt : ∀ i, i < 128 → tailPt w i = tailPt x i := fun i hi => by
    simp only [tailPt, hin (384 + i) (by unfold tIn; omega), hin (512 + i) (by unfold tIn; omega)]
  have ho : (circuit tIn tailAct fun o => o.1 :: (o.2.1 ++ o.2.2.1 ++ o.2.2.2)).outputs =
      (tailAct.run tIn).val.1 :: ((tailAct.run tIn).val.2.1 ++ (tailAct.run tIn).val.2.2.1 ++ (tailAct.run tIn).val.2.2.2) := rfl
  rw [ho]
  generalize (tailAct.run tIn).val = o at h0 hl8 hl ha16 ha hh40 hh
  obtain ⟨o1, last, alert, head⟩ := o
  dsimp only at h0 hl8 hl ha16 ha hh40 hh ⊢
  refine ⟨?_, fun b hb => ?_, fun i hi => ?_, fun i hi => ?_⟩
  · rw [List.getD_cons_zero, h0, tailOk, tailOk]
    exact all_range_congr 128 fun i hi => by
      rw [hin _ (by unfold tIn; omega), hin _ (by unfold tIn; omega), hin _ (by unfold tIn; omega)]
  · rw [Nat.add_comm, List.getD_cons_succ, List.append_assoc, getD_app_left _ _ _ _ (by omega), hl b hb]
    exact selXor_congr hin b hb 16 (Nat.le_refl _)
  · rw [show 9 + i = (8 + i) + 1 by omega, List.getD_cons_succ, List.append_assoc, ← hl8, getD_app_right,
      getD_app_left _ _ _ _ (by omega), ha i hi, hin 656 (by unfold tIn; omega), hpt i (by omega)]
  · rw [show 25 + i = ((8 + 16) + i) + 1 by omega, List.getD_cons_succ, ← hl8, ← ha16, ← List.length_append,
      getD_app_right, hh i hi, hin 657 (by unfold tIn; omega), hpt i (by omega)]

/-! ## `gcm_key_k{K}` -/

def expandC : Circuit := PqTlsn.Circuit.Aes.expandCircuit 4 10
def cipherC : Circuit := PqTlsn.Circuit.Aes.cipherCircuit 10
def mulC : Circuit := PqTlsn.Circuit.Gf128.mulCircuit
/-- The product of a public block with a power of `H` (`gf128_mul_pub`). -/
def mulPubC : Circuit := PqTlsn.Circuit.Gf128Pub.mulPubCircuit

/-- `H^1 .. H^n` from `h` (coefficients): an even power the square of its half, an odd one the
previous power times `h`. -/
def powersP (h : List Lin) : Nat → PB (List (List Lin))
  | 0 => pure []
  | n + 1 => do
    let ps ← powersP h n
    if n = 0 then pure [h] else do
      let j := n + 1
      let nxt ← if j % 2 = 0 then callP "gf128_mul" mulC (ps.getD (j / 2 - 1) [] ++ ps.getD (j / 2 - 1) [])
        else callP "gf128_mul" mulC (ps.getD (j - 2) [] ++ h)
      pure (ps ++ [nxt])

def keyP (K : Nat) : PB (List Lin) := do
  let rk ← callP "aes128_expand" expandC (wires 0 128)
  let hb ← callP "aes128_cipher" cipherC (rk ++ List.replicate 128 (Lin.const false))
  let ps ← powersP (coeffs hb) K
  pure (rk ++ ps.flatten)

/-- 128 inputs (the key, byte order); outputs the round keys (1408, `aes128_expand`'s order), then
`H^j` (128 coefficients each) for `j = 1 .. K`. -/
def keyProg (K : Nat) : Prog := program 128 (keyP K) id

/-! ## `gcm_record_k{K}_g{G}` -/

/-- Where the public inputs start: after the round keys, the IV and `K` powers. -/
def pubBase (K : Nat) : Nat := 1504 + 128 * K

/-- Power `j` (`1 ≤ j ≤ K`), coefficients. -/
def pwIn (j : Nat) : List Lin := wires (1504 + 128 * (j - 1)) 128

/-- GHASH slot `j` (`1 ≤ j ≤ K G`), byte order: `c_j = X_(m + 1 - j)`. -/
def slotIn (K j : Nat) : List Lin := wires (pubBase K + 242 + 128 * (j - 1)) 128

/-- `acc ⊕ Σ_(r ≤ n) c_(K g + r) · H^r` for group `g`, power `j` the forms `pw j` (coefficients) and
slot `j` the forms `slot j` (byte order). -/
def innerP (K g : Nat) (pw slot : Nat → List Lin) : Nat → List Lin → PB (List Lin)
  | 0, acc => pure acc
  | r + 1, acc => do
    let t ← callP "gf128_mul_pub" mulPubC (coeffs (slot (K * g + r + 1)) ++ pw (r + 1))
    innerP K g pw slot r (xorL acc t)

def zero128 : List Lin := List.replicate 128 (Lin.const false)

/-- Horner in `H^K` over groups `g - 1, .., 0`, from `acc`. -/
def hornerP (K : Nat) (pw slot : Nat → List Lin) : Nat → List Lin → PB (List Lin)
  | 0, acc => pure acc
  | g + 1, acc => do
    let m ← callP "gf128_mul" mulC (acc ++ pw K)
    let inn ← innerP K g pw slot K zero128
    hornerP K pw slot g (xorL m inn)

/-- `Σ_(j ≤ K G) c_j H^j`. -/
def ghashP (K : Nat) (pw slot : Nat → List Lin) : Nat → PB (List Lin)
  | 0 => pure zero128
  | G + 1 => do
    let top ← innerP K G pw slot K zero128
    hornerP K pw slot G top

/-- The RFC 8446 nonce as forms: `iv ⊕ (0^32 ‖ [seq]64)`. -/
def nonceF (K : Nat) : List Lin := (List.range 96).map fun t => if t < 32 then (wires 1408 96).getD t (Lin.const false)
    else ((wires 1408 96).getD t (Lin.const false)).add ((wires (pubBase K) 64).getD (t - 32) (Lin.const false))

def recordP (K G : Nat) : PB (List Lin) := do
  let b := pubBase K
  let rk := wires 0 1408
  let nonce := nonceF K
  let ej0 ← callP "aes128_cipher" cipherC (rk ++ nonce ++ constBits [0, 0, 0, 1])
  let ks ← callP "aes128_cipher" cipherC (rk ++ nonce ++ wires (b + 64) 32)
  let s ← ghashP K pwIn (slotIn K) G
  let t ← callP "gcm_tail" tailCircuit (s ++ ej0 ++ wires (b + 114) 128 ++ ks ++ slotIn K 2 ++ wires (b + 96) 18)
  let v ← callP "resp_gate" PqTlsn.Circuit.RespCheck.gateCircuit
    (t.getD 0 (Lin.const false) :: Lin.const true :: (t.drop 1).take 24)
  let ku ← callP "resp_key_update" PqTlsn.Circuit.RespCheck.keyUpdateCircuit
    (v.getD 0 (Lin.const false) :: ((t.drop 25).take 40 ++ (t.drop 1).take 8))
  pure (v ++ ku)

/-- Inputs: round keys (1408), IV (96), `H^1 .. H^K` (128 each), then at `pubBase K`: `[seq]64`
(64), `[ctr]32` (32), `sel` (16), `is3`, `is6`, the tag (128), the `K G` slots (128 each).
Outputs: `pass`, `last` (8), `alert` (16), `key_update`. -/
def recordProg (K G : Nat) : Prog := program (pubBase K + 242 + 128 * K * G) (recordP K G) id

/-! ## `gcm_tag_k{K}_g{G}`: the request record's tag -/

/-- The request side's tag (`crate::aesgcm::tag_stage`): from `H` and `E_K(J0)` (byte order, kept by
the request stage) and the public GHASH input reversed in `K G` slots, `toBlock (GHASH_H) ⊕ E_K(J0)`. -/
def tagP (K G : Nat) : PB (List Lin) := do
  let ps ← powersP (coeffs (wires 0 128)) K
  let s ← ghashP K (fun j => ps.getD (j - 1) []) (fun j => wires (256 + 128 * (j - 1)) 128) G
  pure (xorL (coeffs s) (wires 128 128))

/-- Inputs: `H` (128, byte order), `E_K(J0)` (128), then `K G` slots (128 each, byte order). Outputs:
the tag (128 bits, byte order). -/
def tagProg (K G : Nat) : Prog := program (256 + 128 * K * G) (tagP K G) id

/-! ## The record's input layout -/

open PqTlsn.Spec.Gcm PqTlsn.Spec.Gf128

/-- Bit `i` of a byte string, byte `i / 8` least significant bit first. -/
def byteBit (bs : List UInt8) (i : Nat) : Bool := (bs.getD (i / 8) 0).toBitVec.getLsbD (i % 8)

/-- Bit `t` (`t < 1408`) of the AES-128 round keys of `key`, in `aes128_expand`'s output order:
bit `t % 8` of byte `(t % 32) / 8` of word `t / 32`. -/
def rkBit (key : List UInt8) (t : Nat) : Bool :=
  (((PqTlsn.Spec.Aes.keyExpansion key 4 10).getD (t / 32) #v[0, 0, 0, 0]).toList.getD ((t % 32) / 8) 0).toBitVec.getLsbD (t % 8)

/-- The key prog's input: the key's bits. -/
def keyInput (key : List UInt8) (t : Nat) : Bool := PqTlsn.Circuit.Aes.keyInput key t

/-- What `recordProg K G` reads for the record `hdr ‖ ct ‖ tg` at sequence number `seq` under
`key` and `iv`: the round keys of `key` (as `aes128_expand` outputs them), `iv`, the powers of
`H = CIPH_K(0^128)` (as `gcm_key_k{K}` outputs them), `[seq]64`, `[2 + (l - 1) / 16]32` (the
counter of the last ciphertext block), the one-hot of `(l - 1) mod 16`, `l = 3`, `l = 6`, the
received tag, and `ghashBlocks hdr ct` reversed, zero past its end, for `l = |ct|`. -/
def recordInput (K G : Nat) (key iv : List UInt8) (seq : Nat) (hdr ct tg : List UInt8) (t : Nat) : Bool :=
  let b := pubBase K
  let l := ct.length
  if t < 1408 then rkBit key t
  else if t < 1504 then byteBit iv (t - 1408)
  else if t < b then (gpow (ofBlock (hashKey key)) ((t - 1504) / 128 + 1)).testBit ((t - 1504) % 128)
  else if t < b + 64 then byteBit (PqTlsn.Spec.Kdf.be64 seq) (t - b)
  else if t < b + 96 then byteBit (be32 (2 + (l - 1) / 16)) (t - b - 64)
  else if t < b + 112 then decide (t - b - 96 = (l - 1) % 16)
  else if t = b + 112 then decide (l = 3)
  else if t = b + 113 then decide (l = 6)
  else if t < b + 242 then byteBit tg (t - b - 114)
  else if t < b + 242 + 128 * K * G then
    byteBit ((ghashBlocks hdr ct).reverse.getD ((t - b - 242) / 128) []) ((t - b - 242) % 128)
  else false

end PqTlsn.Circuit.GcmCheck

namespace PqTlsn.Circuit.GcmCheck

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Spec.Gf128

set_option linter.deprecated false

/-! ## Calls -/

theorem mulC_inputs : mulC.inputs = 256 := rfl
theorem cipherC_inputs : cipherC.inputs = 1536 := rfl
theorem expandC_inputs : expandC.inputs = 128 := rfl
theorem tail_inputs : tailCircuit.inputs = tIn := rfl
theorem gate_inputs : PqTlsn.Circuit.RespCheck.gateCircuit.inputs = 26 := rfl
theorem ku_inputs : PqTlsn.Circuit.RespCheck.keyUpdateCircuit.inputs = 49 := rfl

set_option maxRecDepth 100000 in
theorem mulC_outputs : mulC.outputs.length = 128 := by decide +kernel
set_option maxRecDepth 100000 in
theorem cipherC_outputs : cipherC.outputs.length = 128 := by decide +kernel
set_option maxRecDepth 100000 in
theorem expandC_outputs : expandC.outputs.length = 1408 := by decide +kernel
set_option maxRecDepth 100000 in
theorem tail_outputs : tailCircuit.outputs.length = 65 := by decide +kernel
set_option maxRecDepth 100000 in
theorem gate_outputs : PqTlsn.Circuit.RespCheck.gateCircuit.outputs.length = 25 := by decide +kernel

theorem eval_congr (C : Circuit) {x y : Nat → Bool} (h : ∀ i, i < C.inputs → x i = y i) :
    C.eval x = C.eval y := by
  unfold Circuit.eval
  congr 1
  funext i
  split
  · exact h i (by assumption)
  · rfl

/-- A call computes its callee on any input bits its input forms evaluate to. -/
theorem callP_spec (name : String) (C : Circuit) (ins : List Lin) :
    PSound (callP name C ins) fun w outs => outs.length = C.outputs.length ∧ ∀ (x : Nat → Bool),
      (∀ i, i < C.inputs → (ins.getD i (Lin.const false)).val w = x i) →
      ∀ k, (outs.getD k (Lin.const false)).val w = (C.outputs.getD k (Lin.const false)).val (C.eval x) := by
  intro n w hall
  refine ⟨by simp [callP], fun x hx k => ?_⟩
  rw [PSound.call name C ins n w hall k, callValue, eval_congr C hx]

@[simp] theorem wires_length (base m : Nat) : (wires base m).length = m := by simp [wires]

theorem wires_getD (base m i : Nat) (hi : i < m) : (wires base m).getD i (Lin.const false) = Lin.wire (base + i) := by
  simp [wires, List.getD_eq_getElem?_getD, hi]

theorem wires_getD_ge (base m i : Nat) (hi : m ≤ i) : (wires base m).getD i (Lin.const false) = Lin.const false := by
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by simp; omega)]; rfl

/-- Forms `a` denote the 128 coefficients of `A`. -/
def DenC (w : Nat → Bool) (a : List Lin) (A : Nat) : Prop := ∀ c, c < 128 → (a.getD c (Lin.const false)).val w = A.testBit c

/-- One call of a `GF(2^128)` multiplier on forms denoting `A` and `B` gives `A • B`. -/
theorem mulCallWith (name : String) (C : Circuit) (hci : C.inputs = 256) (hco : C.outputs.length = 128)
    (heval : ∀ a b, a < 2 ^ 128 → b < 2 ^ 128 → ∀ i, i < 128 →
      (C.outputs.getD i (Lin.const false)).val (C.eval (PqTlsn.Circuit.Gf128.mulInput a b)) = (gmul a b).testBit i)
    (a b : List Lin) (A B : Nat) (hA : A < 2 ^ 128) (hB : B < 2 ^ 128) :
    PSound (callP name C (a ++ b)) fun w outs => a.length = 128 → DenC w a A → DenC w b B →
      outs.length = 128 ∧ DenC w outs (gmul A B) := by
  refine (callP_spec _ _ _).mono fun w outs h ha hda hdb => ⟨h.1.trans hco, fun c hc => ?_⟩
  rw [h.2 (PqTlsn.Circuit.Gf128.mulInput A B) (fun i hi => ?_) c]
  · exact heval A B hA hB c hc
  · rw [hci] at hi
    simp only [PqTlsn.Circuit.Gf128.mulInput]
    by_cases h1 : i < 128
    · simp only [h1, ite_true]; rw [getD_app_left _ _ _ _ (by omega), hda i h1]
    · simp only [h1, ite_false]; rw [show i = a.length + (i - 128) by omega, getD_app_right, hdb _ (by omega)]
      simp [ha]

set_option maxRecDepth 100000 in
theorem mulPubC_outputs : mulPubC.outputs.length = 128 := by decide +kernel

/-- One `gf128_mul` call. -/
theorem mulCall (a b : List Lin) (A B : Nat) (hA : A < 2 ^ 128) (hB : B < 2 ^ 128) :
    PSound (callP "gf128_mul" mulC (a ++ b)) fun w outs => a.length = 128 → DenC w a A → DenC w b B →
      outs.length = 128 ∧ DenC w outs (gmul A B) :=
  mulCallWith _ mulC rfl mulC_outputs PqTlsn.Circuit.Gf128.gf128_circuit_eval a b A B hA hB

/-- One `gf128_mul_pub` call. -/
theorem mulPubCall (a b : List Lin) (A B : Nat) (hA : A < 2 ^ 128) (hB : B < 2 ^ 128) :
    PSound (callP "gf128_mul_pub" mulPubC (a ++ b)) fun w outs => a.length = 128 → DenC w a A → DenC w b B →
      outs.length = 128 ∧ DenC w outs (gmul A B) :=
  mulCallWith _ mulPubC rfl mulPubC_outputs PqTlsn.Circuit.Gf128Pub.gf128pub_circuit_eval a b A B hA hB

end PqTlsn.Circuit.GcmCheck

namespace PqTlsn.Circuit.GcmCheck

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Spec.Gf128

set_option linter.deprecated false

/-! ## `gcm_key_k{K}` -/

theorem powersP_sound (h : List Lin) (H : Nat) (hH : H < 2 ^ 128) (hl : h.length = 128) :
    ∀ n, PSound (powersP h n) fun w ps => DenC w h H →
      ps.length = n ∧ ∀ j, j < n → (ps.getD j []).length = 128 ∧ DenC w (ps.getD j []) (gpow H (j + 1))
  | 0 => PSound.pure _ fun _ _ => ⟨rfl, fun _ hj => absurd hj (Nat.not_lt_zero _)⟩
  | n + 1 => by
    unfold powersP
    refine PSound.bind (powersP_sound h H hH hl n) fun ps => ?_
    by_cases hn : n = 0
    · subst hn
      simp only [ite_true]
      refine PSound.pure _ fun w _ hd => ⟨rfl, fun j hj => ?_⟩
      have : j = 0 := by omega
      subst this
      exact ⟨hl, fun c hc => by rw [gpow_one H hH]; exact hd c hc⟩
    · simp only [hn, ite_false]
      have hsplit : ∀ (nxt : PB (List Lin)), PSound nxt (fun w o => DenC w h H → (∀ j, j < n →
            (ps.getD j []).length = 128 ∧ DenC w (ps.getD j []) (gpow H (j + 1))) → ps.length = n →
            o.length = 128 ∧ DenC w o (gpow H (n + 1))) →
          PSound (nxt >>= fun o => pure (ps ++ [o])) fun w r => (DenC w h H → ps.length = n ∧ ∀ j, j < n →
            (ps.getD j []).length = 128 ∧ DenC w (ps.getD j []) (gpow H (j + 1))) → DenC w h H →
            r.length = n + 1 ∧ ∀ j, j < n + 1 → (r.getD j []).length = 128 ∧ DenC w (r.getD j []) (gpow H (j + 1)) := by
        intro nxt hnxt
        refine PSound.bind hnxt fun o => PSound.pure _ fun w ho hprev hd => ?_
        obtain ⟨hlen, hps⟩ := hprev hd
        obtain ⟨hol, hod⟩ := ho hd hps hlen
        refine ⟨by simp [hlen], fun j hj => ?_⟩
        by_cases hjn : j < n
        · rw [getD_app_left _ _ _ _ (by omega)]; exact hps j hjn
        · have : j = ps.length + 0 := by omega
          rw [this, getD_app_right]; simp only [List.getD_cons_zero]
          rw [show ps.length + 0 = n by omega]; exact ⟨hol, hod⟩
      by_cases he : (n + 1) % 2 = 0
      · simp only [he, ite_true]
        refine hsplit _ ((mulCall (ps.getD ((n + 1) / 2 - 1) []) (ps.getD ((n + 1) / 2 - 1) []) _ _
          (gpow_lt H ((n + 1) / 2 - 1 + 1) hH) (gpow_lt H ((n + 1) / 2 - 1 + 1) hH)).mono fun w o h' hd hps hlen => ?_)
        · have hm := hps ((n + 1) / 2 - 1) (by omega)
          obtain ⟨hol, hod⟩ := h' hm.1 hm.2 hm.2
          refine ⟨hol, ?_⟩
          rw [← gpow_add H _ _ hH, show (n + 1) / 2 - 1 + 1 + ((n + 1) / 2 - 1 + 1) = n + 1 by omega] at hod
          exact hod
      · simp only [he, ite_false]
        refine hsplit _ ((mulCall (ps.getD (n + 1 - 2) []) h _ _ (gpow_lt H (n + 1 - 2 + 1) hH) hH).mono
          fun w o h' hd hps hlen => ?_)
        · have hm := hps (n + 1 - 2) (by omega)
          obtain ⟨hol, hod⟩ := h' hm.1 hm.2 hd
          refine ⟨hol, ?_⟩
          rw [show n + 1 - 2 + 1 = n by omega] at hod
          exact hod

theorem vec_toList_getD (v : Vector UInt8 4) (r : Nat) (hr : r < 4) : v.toList.getD r 0 = v[r] := by
  simp [List.getD_eq_getElem?_getD, hr]

/-- The `aes128_expand` call on the key's input wires gives the round keys. -/
theorem expandCall (key : List UInt8) :
    PSound (callP "aes128_expand" expandC (wires 0 128)) fun w rk => (∀ t, t < 128 → w t = keyInput key t) →
      rk.length = 1408 ∧ ∀ t, t < 1408 → (rk.getD t (Lin.const false)).val w = rkBit key t := by
  refine (callP_spec _ _ _).mono fun w rk h hin => ⟨h.1.trans expandC_outputs, fun t ht => ?_⟩
  rw [h.2 (PqTlsn.Circuit.Aes.keyInput key) (fun i hi => ?_) t]
  · have e := PqTlsn.Circuit.Aes.expand_circuit_eval 4 10 key (t / 32) ((t % 32) / 8) (t % 8) (by omega) (by omega)
    rw [show 32 * (t / 32) + 8 * ((t % 32) / 8) + t % 8 = t by omega] at e
    rw [expandC, e, rkBit, vec_toList_getD _ _ (by omega)]
  · rw [expandC_inputs] at hi
    rw [wires_getD _ _ _ hi, Lin.val_wire, Nat.zero_add, hin i hi]; rfl

/-- The 16-byte block `I` as a cipher state. -/
def stateOf (I : List UInt8) : PqTlsn.Spec.Aes.State := Vector.ofFn fun i => I.getD i.val 0

/-- Forms `x` denote the bytes `bs` (bit `i` is `byteBit bs i`) on `n` bits. -/
def DenBits (w : Nat → Bool) (x : List Lin) (bs : List UInt8) (n : Nat) : Prop :=
  ∀ i, i < n → (x.getD i (Lin.const false)).val w = byteBit bs i

/-- One `aes128_cipher` call on forms denoting the round keys of `key` and a block `I` gives
`CIPH_K(I)`. -/
theorem cipherCall (key : List UInt8) (rk blk : List Lin) (I : List UInt8) :
    PSound (callP "aes128_cipher" cipherC (rk ++ blk)) fun w o => rk.length = 1408 →
      (∀ t, t < 1408 → (rk.getD t (Lin.const false)).val w = rkBit key t) → DenBits w blk I 128 →
      o.length = 128 ∧ DenBits w o (PqTlsn.Spec.Gcm.ciph key I) 128 := by
  refine (callP_spec _ _ _).mono fun w o h hl hrk hblk => ⟨h.1.trans cipherC_outputs, fun t ht => ?_⟩
  rw [h.2 (PqTlsn.Circuit.Aes.cipherInput 10 (PqTlsn.Spec.Aes.keyExpansion key 4 10) (stateOf I)) (fun i hi => ?_) t]
  · have e := PqTlsn.Circuit.Aes.cipher_circuit_eval 10 (PqTlsn.Spec.Aes.keyExpansion key 4 10) (stateOf I) (t / 8)
      (by omega) (t % 8) (by omega)
    rw [show 8 * (t / 8) + t % 8 = t by omega] at e
    rw [cipherC, e, byteBit, PqTlsn.Spec.Gcm.ciph]
    simp [PqTlsn.Spec.Aes.aes128, stateOf, List.getD_eq_getElem?_getD, show t / 8 < 16 by omega]
  · rw [cipherC_inputs] at hi
    by_cases h1 : i < 1408
    · rw [getD_app_left _ _ _ _ (by omega), hrk i h1, PqTlsn.Circuit.Aes.cipherInput_schedule 10 _ _ i (by omega), rkBit,
        vec_toList_getD _ _ (by omega)]
    · rw [show i = rk.length + (i - 1408) by omega, getD_app_right, hblk _ (by omega), byteBit,
        PqTlsn.Circuit.Aes.cipherInput]
      simp only [show ¬ rk.length + (i - 1408) < 128 * (10 + 1) by omega, ite_false,
        show rk.length + (i - 1408) < 128 * (10 + 2) by omega, dite_true]
      simp [stateOf, hl, show (1408 + (i - 1408)) % 8 = (i - 1408) % 8 by omega]

/-! ## Well-formedness -/

/-- Every form of `l` reads wires below `k`. -/
def AllBelow (k : Nat) (l : List Lin) : Prop := ∀ x ∈ l, x.below k = true

theorem AllBelow.mono {k k' : Nat} {l : List Lin} (h : AllBelow k l) (hk : k ≤ k') : AllBelow k' l :=
  fun x hx => Lin.below_mono (h x hx) hk

theorem AllBelow.append {k : Nat} {l l' : List Lin} (h : AllBelow k l) (h' : AllBelow k l') : AllBelow k (l ++ l') :=
  fun x hx => (List.mem_append.mp hx).elim (h x) (h' x)

theorem AllBelow.getD {k : Nat} {l : List Lin} (h : AllBelow k l) (i : Nat) : (l.getD i (Lin.const false)).below k = true := by
  rw [List.getD_eq_getElem?_getD]
  cases hg : l[i]? with
  | none => rfl
  | some x => exact h x (List.mem_of_getElem? hg)

theorem allBelow_wires (base m k : Nat) (h : base + m ≤ k) : AllBelow k (wires base m) := fun x hx => by
  simp only [wires, List.mem_map, List.mem_range] at hx
  obtain ⟨j, hj, rfl⟩ := hx
  simp only [Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true]
  exact decide_eq_true (by omega)

theorem allBelow_const (k : Nat) (l : List Lin) (h : ∀ x ∈ l, x.ws = []) : AllBelow k l := fun x hx => by
  simp [Lin.below, h x hx]

theorem allBelow_coeffs {k : Nat} {x : List Lin} (h : AllBelow k x) : AllBelow k (coeffs x) := fun y hy => by
  simp only [coeffs, List.mem_map, List.mem_range] at hy
  obtain ⟨c, _, rfl⟩ := hy
  exact h.getD _

theorem allBelow_xorL {k : Nat} {a b : List Lin} (ha : AllBelow k a) (hb : AllBelow k b) : AllBelow k (xorL a b) :=
  fun y hy => by
    simp only [xorL, List.mem_iff_getElem, List.length_zipWith, List.getElem_zipWith] at hy
    obtain ⟨i, hi, rfl⟩ := hy
    exact Lin.below_add (ha _ (List.getElem_mem _)) (hb _ (List.getElem_mem _))

theorem allBelow_replicate (k n : Nat) : AllBelow k (List.replicate n (Lin.const false)) := fun x hx => by
  rw [List.eq_of_mem_replicate hx]; rfl

theorem allBelow_constBits (k : Nat) (bs : List UInt8) : AllBelow k (constBits bs) := fun x hx => by
  simp only [constBits, List.mem_flatMap, List.mem_map, List.mem_range] at hx
  obtain ⟨_, _, _, _, rfl⟩ := hx
  rfl

theorem pfresh_callP (name : String) (C : Circuit) {ins : List Lin} {k : Nat} (h : AllBelow k ins) :
    PFresh (callP name C ins) k fun n outs => AllBelow n outs := PFresh.call name C h

theorem pfresh_powersP {h : List Lin} {k : Nat} (hh : AllBelow k h) :
    ∀ n, PFresh (powersP h n) k fun m ps => ∀ p ∈ ps, AllBelow m p
  | 0 => PFresh.pure _ fun _ _ _ hp => absurd hp List.not_mem_nil
  | n + 1 => by
    unfold powersP
    refine PFresh.bind (pfresh_powersP hh n) fun ps m hkm hps => ?_
    by_cases hn : n = 0
    · simp only [hn, ite_true]
      exact PFresh.pure _ fun m' hm' p hp => by
        rw [List.mem_singleton.mp hp]; exact hh.mono (by omega)
    · simp only [hn, ite_false]
      have hget : ∀ j, AllBelow m (ps.getD j []) := fun j => by
        rw [List.getD_eq_getElem?_getD]
        cases hg : ps[j]? with
        | none => exact fun _ hx => absurd hx List.not_mem_nil
        | some x => exact hps x (List.mem_of_getElem? hg)
      have hend : ∀ (nxt : PB (List Lin)), PFresh nxt m (fun n' o => AllBelow n' o) →
          PFresh (nxt >>= fun o => pure (ps ++ [o])) m fun m' r => ∀ p ∈ r, AllBelow m' p := fun nxt hnxt =>
        PFresh.bind hnxt fun o m' hmm' ho => PFresh.pure _ fun m'' hm'' p hp => by
          rcases List.mem_append.mp hp with hp | hp
          · exact (hps p hp).mono (by omega)
          · rw [List.mem_singleton.mp hp]; exact ho.mono hm''
      by_cases he : (n + 1) % 2 = 0
      · simp only [he, ite_true]
        exact hend _ (pfresh_callP _ _ ((hget _).append (hget _)))
      · simp only [he, ite_false]
        exact hend _ (pfresh_callP _ _ ((hget _).append (hh.mono hkm)))

theorem pfresh_keyP (K : Nat) : PFresh (keyP K) 128 fun n o => AllBelow n o := by
  unfold keyP
  refine PFresh.bind (pfresh_callP _ _ (allBelow_wires 0 128 128 (by omega))) fun rk n₁ h₁ hrk => ?_
  refine PFresh.bind (pfresh_callP _ _ (hrk.append (allBelow_replicate _ _))) fun hb n₂ h₂ hhb => ?_
  refine PFresh.bind (pfresh_powersP (allBelow_coeffs hhb) K) fun ps n₃ h₃ hps => ?_
  refine PFresh.pure _ fun n₄ h₄ => (hrk.mono (by omega)).append fun x hx => ?_
  obtain ⟨p, hp, hxp⟩ := List.mem_flatten.mp hx
  exact (hps p hp).mono h₄ x hxp

theorem keyProg_wf (K : Nat) : (keyProg K).Wf = true := PFresh.wf (pfresh_keyP K) _

/-- The record program's input count. -/
def recIn (K G : Nat) : Nat := pubBase K + 242 + 128 * K * G

theorem allBelow_slot (K G j k : Nat) (hj1 : 1 ≤ j) (hj : j ≤ K * G) (hk : recIn K G ≤ k) : AllBelow k (slotIn K j) :=
  allBelow_wires _ _ _ (by
    unfold recIn at hk
    have : 128 * (j - 1) + 128 ≤ 128 * K * G := by
      rw [Nat.mul_assoc]; have := Nat.mul_le_mul_left 128 hj; rw [Nat.mul_sub, Nat.mul_one]; omega
    omega)

theorem allBelow_pw (K G j k : Nat) (hj1 : 1 ≤ j) (hj : j ≤ K) (hk : recIn K G ≤ k) : AllBelow k (pwIn j) :=
  allBelow_wires _ _ _ (by unfold recIn pubBase at hk; omega)

/-- The forms of every power and slot read wires below `k0`. -/
def GhashBelow (K G k0 : Nat) (pw slot : Nat → List Lin) : Prop :=
  (∀ j, 1 ≤ j → j ≤ K → AllBelow k0 (pw j)) ∧ (∀ j, 1 ≤ j → j ≤ K * G → AllBelow k0 (slot j))

theorem pfresh_innerP (K G g k0 : Nat) (pw slot : Nat → List Lin) (hb : GhashBelow K G k0 pw slot) (hg : g < G) :
    ∀ n, n ≤ K → ∀ (acc : List Lin) (k : Nat), k0 ≤ k → AllBelow k acc →
      PFresh (innerP K g pw slot n acc) k fun m o => AllBelow m o
  | 0, _, acc, k, _, ha => PFresh.pure _ fun _ hm => ha.mono hm
  | r + 1, hn, acc, k, hk, ha => by
    unfold innerP
    have hs : K * g + r + 1 ≤ K * G := by
      have := Nat.mul_le_mul_left K (show g + 1 ≤ G by omega); rw [Nat.mul_add, Nat.mul_one] at this; omega
    refine PFresh.bind (pfresh_callP _ _ (((allBelow_coeffs (hb.2 _ (by omega) hs)).append
      (hb.1 _ (by omega) hn)).mono hk)) fun t m hkm ht => ?_
    exact pfresh_innerP K G g k0 pw slot hb hg r (by omega) _ m (by omega) (allBelow_xorL (ha.mono hkm) ht)

theorem pfresh_hornerP (K G k0 : Nat) (pw slot : Nat → List Lin) (hb : GhashBelow K G k0 pw slot) (hK : 1 ≤ K) :
    ∀ g, g ≤ G → ∀ (acc : List Lin) (k : Nat), k0 ≤ k → AllBelow k acc →
      PFresh (hornerP K pw slot g acc) k fun m o => AllBelow m o
  | 0, _, acc, k, _, ha => PFresh.pure _ fun _ hm => ha.mono hm
  | g + 1, hg, acc, k, hk, ha => by
    unfold hornerP
    refine PFresh.bind (pfresh_callP _ _ (ha.append ((hb.1 K hK (Nat.le_refl _)).mono hk))) fun mm m hkm hmm => ?_
    refine PFresh.bind (pfresh_innerP K G g k0 pw slot hb (by omega) K (Nat.le_refl _) zero128 m (by omega)
      (allBelow_replicate _ _)) fun inn m' hmm' hinn => ?_
    exact pfresh_hornerP K G k0 pw slot hb hK g (by omega) _ m' (by omega) (allBelow_xorL (hmm.mono hmm') hinn)

theorem pfresh_ghashP (K G k0 k : Nat) (pw slot : Nat → List Lin) (hb : GhashBelow K G k0 pw slot) (hK : 1 ≤ K)
    (hk : k0 ≤ k) : PFresh (ghashP K pw slot G) k fun m o => AllBelow m o := by
  cases G with
  | zero => exact PFresh.pure _ fun _ _ => allBelow_replicate _ _
  | succ G =>
    unfold ghashP
    refine PFresh.bind (pfresh_innerP K (G + 1) G k0 pw slot hb (by omega) K (Nat.le_refl _) zero128 k hk
      (allBelow_replicate _ _)) fun top m hkm htop => ?_
    exact pfresh_hornerP K (G + 1) k0 pw slot hb hK G (by omega) top m (by omega) htop

theorem allBelow_getD_cons_take_drop {k : Nat} {t : List Lin} (ht : AllBelow k t) (a b : Nat) :
    AllBelow k ((t.drop a).take b) := fun x hx => ht x (List.mem_of_mem_drop (List.mem_of_mem_take hx))

theorem pfresh_recordP (K G : Nat) (hK : 2 ≤ K) (hG : 1 ≤ G) : PFresh (recordP K G) (recIn K G) fun n o => AllBelow n o := by
  have hN := Nat.le_refl (recIn K G)
  have hkg : 2 ≤ K * G := Nat.le_trans hK (Nat.le_mul_of_pos_right K hG)
  have hnonce : AllBelow (recIn K G) (nonceF K) := by
    intro x hx
    simp only [nonceF, List.mem_map, List.mem_range] at hx
    obtain ⟨t, _, rfl⟩ := hx
    have hiv := allBelow_wires 1408 96 (recIn K G) (by unfold recIn pubBase; omega)
    have hseq := allBelow_wires (pubBase K) 64 (recIn K G) (by unfold recIn; omega)
    split
    · exact hiv.getD _
    · exact Lin.below_add (hiv.getD _) (hseq.getD _)
  have hrk := allBelow_wires 0 1408 (recIn K G) (by unfold recIn pubBase; omega)
  unfold recordP
  refine PFresh.bind (pfresh_callP _ _ ((hrk.append hnonce).append (allBelow_constBits _ _))) fun ej0 n₁ h₁ hej0 => ?_
  refine PFresh.bind (pfresh_callP _ _ (((hrk.append hnonce).append
    (allBelow_wires (pubBase K + 64) 32 _ (by unfold recIn; omega))).mono h₁)) fun ks n₂ h₂ hks => ?_
  refine PFresh.bind (pfresh_ghashP K G (recIn K G) n₂ pwIn (slotIn K)
    ⟨fun j hj1 hj => allBelow_pw K G j _ hj1 hj (Nat.le_refl _), fun j hj1 hj => allBelow_slot K G j _ hj1 hj (Nat.le_refl _)⟩
    (by omega) (by omega)) fun s n₃ h₃ hs => ?_
  refine PFresh.bind (pfresh_callP _ _ (((((hs.append (hej0.mono (by omega))).append
    (allBelow_wires (pubBase K + 114) 128 _ (by have := h₁; have := h₂; have := h₃; unfold recIn at *; omega))).append (hks.mono h₃)).append
      (allBelow_slot K G 2 _ (by omega) hkg (by omega))).append
        (allBelow_wires (pubBase K + 96) 18 _ (by have := h₁; have := h₂; have := h₃; unfold recIn at *; omega)))) fun t n₄ h₄ ht => ?_
  refine PFresh.bind (pfresh_callP _ _ (fun x hx => ?_)) fun v n₅ h₅ hv => ?_
  · rcases List.mem_cons.mp hx with rfl | hx
    · exact ht.getD _
    rcases List.mem_cons.mp hx with rfl | hx
    · rfl
    · exact allBelow_getD_cons_take_drop ht _ _ x hx
  refine PFresh.bind (pfresh_callP _ _ (fun x hx => ?_)) fun ku n₆ h₆ hku => ?_
  · rcases List.mem_cons.mp hx with rfl | hx
    · exact hv.getD _
    rcases List.mem_append.mp hx with hx | hx
    · exact Lin.below_mono (allBelow_getD_cons_take_drop ht _ _ x hx) h₅
    · exact Lin.below_mono (allBelow_getD_cons_take_drop ht _ _ x hx) h₅
  exact PFresh.pure _ fun n₇ h₇ => (hv.mono (by omega)).append (hku.mono h₇)

theorem recordProg_wf (K G : Nat) (hK : 2 ≤ K) (hG : 1 ≤ G) : (recordProg K G).Wf = true :=
  PFresh.wf (pfresh_recordP K G hK hG) _

/-! ## GHASH by powers -/

theorem xorL_length (a b : List Lin) (ha : a.length = 128) (hb : b.length = 128) : (xorL a b).length = 128 := by
  simp [xorL, ha, hb]

theorem xorL_den {w : Nat → Bool} {a b : List Lin} {A B : Nat} (ha : a.length = 128) (hb : b.length = 128)
    (hA : DenC w a A) (hB : DenC w b B) : DenC w (xorL a b) (A ^^^ B) := fun c hc => by
  have e : (xorL a b).getD c (Lin.const false) = (a.getD c (Lin.const false)).add (b.getD c (Lin.const false)) := by
    rw [xorL, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD,
      List.getElem?_zipWith, List.getElem?_eq_getElem (show c < a.length by omega),
      List.getElem?_eq_getElem (show c < b.length by omega)]
    rfl
  rw [e, Lin.val_add, hA c hc, hB c hc, Nat.testBit_xor]

theorem zero128_den (w : Nat → Bool) : DenC w zero128 0 := fun c hc => by
  rw [zero128, List.getD_eq_getElem?_getD, List.getElem?_replicate, if_pos hc]; simp

theorem coeffs_length (x : List Lin) : (coeffs x).length = 128 := by simp [coeffs]

/-- What the GHASH part of a record program reads: slot `j` denotes `c j`, power `j` denotes `H^j`. -/
def GhashIns (K G : Nat) (H : Nat) (c : Nat → Nat) (pw slot : Nat → List Lin) (w : Nat → Bool) : Prop :=
  (∀ j, 1 ≤ j → j ≤ K * G → DenC w (coeffs (slot j)) (c j)) ∧
    (∀ j, 1 ≤ j → j ≤ K → DenC w (pw j) (gpow H j))

theorem innerP_sound (K G g H : Nat) (c : Nat → Nat) (pw slot : Nat → List Lin) (hH : H < 2 ^ 128)
    (hc : ∀ j, c j < 2 ^ 128) (hg : g < G) :
    ∀ n, n ≤ K → ∀ (acc : List Lin) (A : Nat), A < 2 ^ 128 → PSound (innerP K g pw slot n acc) fun w o =>
      GhashIns K G H c pw slot w → acc.length = 128 → DenC w acc A → o.length = 128 ∧ DenC w o (innerV H K g c n A)
  | 0, _, acc, A, _ => PSound.pure _ fun _ _ hl hd => ⟨hl, hd⟩
  | r + 1, hn, acc, A, hA => by
    unfold innerP
    have hs : K * g + r + 1 ≤ K * G := by
      have := Nat.mul_le_mul_left K (show g + 1 ≤ G by omega); rw [Nat.mul_add, Nat.mul_one] at this; omega
    refine PSound.bind (mulPubCall _ _ (c (K * g + r + 1)) (gpow H (r + 1)) (hc _) (gpow_lt H _ hH)) fun t => ?_
    refine (innerP_sound K G g H c pw slot hH hc hg r (by omega) (xorL acc t) (A ^^^ gmul (c (K * g + r + 1)) (gpow H (r + 1)))
      (Nat.xor_lt_two_pow hA (gmul_lt _ _ (gpow_lt H _ hH)))).mono fun w o h ht hins hl hd => ?_
    obtain ⟨htl, htd⟩ := ht (coeffs_length _) (hins.1 _ (by omega) hs) (hins.2 _ (by omega) hn)
    exact h hins (xorL_length _ _ hl htl) (xorL_den hl htl hd htd)

theorem innerV_lt (H K g : Nat) (c : Nat → Nat) (hH : H < 2 ^ 128) :
    ∀ n A, A < 2 ^ 128 → innerV H K g c n A < 2 ^ 128
  | 0, _, hA => hA
  | n + 1, _, hA => innerV_lt H K g c hH n _ (Nat.xor_lt_two_pow hA (gmul_lt _ _ (gpow_lt H _ hH)))

theorem hornerP_sound (K G H : Nat) (c : Nat → Nat) (pw slot : Nat → List Lin) (hH : H < 2 ^ 128)
    (hc : ∀ j, c j < 2 ^ 128) :
    ∀ g, g ≤ G → ∀ (acc : List Lin) (A : Nat), A < 2 ^ 128 → PSound (hornerP K pw slot g acc) fun w o =>
      GhashIns K G H c pw slot w → 1 ≤ K → acc.length = 128 → DenC w acc A → o.length = 128 ∧ DenC w o (hornerV H K c g A)
  | 0, _, acc, A, _ => PSound.pure _ fun _ _ _ hl hd => ⟨hl, hd⟩
  | g + 1, hg, acc, A, hA => by
    unfold hornerP
    refine PSound.bind (mulCall acc (pw K) A (gpow H K) hA (gpow_lt H K hH)) fun m => ?_
    refine PSound.bind (innerP_sound K G g H c pw slot hH hc (by omega) K (Nat.le_refl _) zero128 0 (by decide)) fun inn => ?_
    refine (hornerP_sound K G H c pw slot hH hc g (by omega) (xorL m inn) (gmul A (gpow H K) ^^^ innerV H K g c K 0)
      (Nat.xor_lt_two_pow (gmul_lt _ _ (gpow_lt H K hH)) (innerV_lt H K g c hH K 0 (by decide)))).mono
      fun w o h hinn hm hins hK hl hd => ?_
    obtain ⟨hml, hmd⟩ := hm hl hd (hins.2 K hK (Nat.le_refl _))
    obtain ⟨hil, hid⟩ := hinn hins (by simp [zero128]) (zero128_den w)
    exact h hins hK (xorL_length _ _ hml hil) (xorL_den hml hil hmd hid)

theorem ghashP_sound (K G H : Nat) (c : Nat → Nat) (pw slot : Nat → List Lin) (hH : H < 2 ^ 128)
    (hc : ∀ j, c j < 2 ^ 128) (hK : 1 ≤ K) :
    PSound (ghashP K pw slot G) fun w o => GhashIns K G H c pw slot w → o.length = 128 ∧ DenC w o (ghashV H K c G) := by
  cases G with
  | zero => exact PSound.pure _ fun w _ => ⟨by simp [zero128], zero128_den w⟩
  | succ G =>
    unfold ghashP
    refine PSound.bind (innerP_sound K (G + 1) G H c pw slot hH hc (by omega) K (Nat.le_refl _) zero128 0 (by decide)) fun top => ?_
    refine (hornerP_sound K (G + 1) H c pw slot hH hc G (by omega) top _ (innerV_lt H K G c hH K 0 (by decide))).mono
      fun w o h htop hins => ?_
    obtain ⟨htl, htd⟩ := htop hins (by simp [zero128]) (zero128_den w)
    exact h hins hK htl htd

/-! ## What `gcm_key_k{K}` computes -/

theorem flatten_getD (ps : List (List Lin)) (hps : ∀ j, j < ps.length → (ps.getD j []).length = 128) :
    ∀ j c, j < ps.length → c < 128 → ps.flatten.getD (128 * j + c) (Lin.const false) = (ps.getD j []).getD c (Lin.const false) := by
  induction ps with
  | nil => intro j c hj; simp at hj
  | cons p ps ih =>
    intro j c hj hc
    have hp : p.length = 128 := by simpa using hps 0 (by simp)
    rw [List.flatten_cons]
    cases j with
    | zero => simp only [Nat.mul_zero, Nat.zero_add, List.getD_cons_zero]; exact getD_app_left _ _ _ _ (by omega)
    | succ j =>
      rw [show 128 * (j + 1) + c = p.length + (128 * j + c) by rw [hp]; omega, getD_app_right,
        ih (fun j' hj' => by simpa using hps (j' + 1) (by simp; omega)) j c (by simp at hj; omega) hc]
      simp

theorem coeffs_den {w : Nat → Bool} {x : List Lin} {bs : List UInt8} (h : DenBits w x bs 128) :
    DenC w (coeffs x) (ofBlock bs) := fun c hc => by
  simp only [coeffs, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hc, Option.map_some,
    Option.getD_some]
  rw [← List.getD_eq_getElem?_getD, h _ (by omega), byteBit, PqTlsn.Spec.Gcm.ofBlock_testBit _ _ hc,
    show (8 * (c / 8) + 7 - c % 8) / 8 = c / 8 by omega, show (8 * (c / 8) + 7 - c % 8) % 8 = 7 - c % 8 by omega]

theorem keyP_sound (K : Nat) (key : List UInt8) :
    PSound (keyP K) fun w out => (∀ t, t < 128 → w t = keyInput key t) →
      (∀ t, t < 1408 → (out.getD t (Lin.const false)).val w = rkBit key t) ∧
      ∀ j c, j < K → c < 128 → (out.getD (1408 + 128 * j + c) (Lin.const false)).val w =
        (gpow (ofBlock (PqTlsn.Spec.Gcm.hashKey key)) (j + 1)).testBit c := by
  have hH := PqTlsn.Spec.Gcm.ofBlock_lt (PqTlsn.Spec.Gcm.hashKey key)
  unfold keyP
  refine PSound.bind (expandCall key) fun rk => ?_
  refine PSound.bind (cipherCall key rk (List.replicate 128 (Lin.const false)) (List.replicate 16 0)) fun hb => ?_
  refine PSound.bind (powersP_sound (coeffs hb) _ hH (coeffs_length _) K) fun ps => PSound.pure _ ?_
  intro w hps hhb hrk hin
  obtain ⟨hrl, hrv⟩ := hrk hin
  obtain ⟨hbl, hbv⟩ := hhb hrl hrv (fun i hi => by
    rw [List.getD_eq_getElem?_getD, List.getElem?_replicate, if_pos hi, byteBit, List.getD_eq_getElem?_getD,
      List.getElem?_replicate, if_pos (by omega)]
    simp)
  obtain ⟨hpl, hpv⟩ := hps (coeffs_den hbv)
  have hlens : ∀ j, j < ps.length → (ps.getD j []).length = 128 := fun j hj => (hpv j (by omega)).1
  refine ⟨fun t ht => by rw [getD_app_left _ _ _ _ (by omega), hrv t ht], fun j c hj hc => ?_⟩
  rw [show 1408 + 128 * j + c = rk.length + (128 * j + c) by omega, getD_app_right,
    flatten_getD ps hlens j c (by omega) hc]
  exact (hpv j hj).2 c hc

/-- **The emitted `gcm_key_k{K}` program.** Evaluating `keyProg K` on the bits of a key,
outputs `t < 1408` are the AES-128 round keys of `key` (FIPS 197 `KeyExpansion`, in the order
`aes128_cipher` reads them) and output `1408 + 128 j + c` (`j < K`, `c < 128`) is the coefficient of
`x^c` of `H^(j+1)`, where `H = CIPH_K(0^128)` (SP 800-38D §7.1 step 1) as a `GF(2^128)` element. -/
theorem gcm_key_eval (K : Nat) (key : List UInt8) :
    (∀ t, t < 1408 → ((keyProg K).outputs.getD t (Lin.const false)).val ((keyProg K).eval (keyInput key)) = rkBit key t) ∧
    ∀ j c, j < K → c < 128 →
      ((keyProg K).outputs.getD (1408 + 128 * j + c) (Lin.const false)).val ((keyProg K).eval (keyInput key)) =
        (gpow (ofBlock (PqTlsn.Spec.Gcm.hashKey key)) (j + 1)).testBit c := by
  have hin : ∀ t, t < 128 → (keyProg K).eval (keyInput key) t = keyInput key t :=
    fun t ht => (keyProg K).eval_input (keyProg_wf K) _ t ht
  exact (keyP_sound K key).program 128 id _ ((keyProg K).eval_sat (keyProg_wf K) _) hin

/-! ## Reading `recordInput` -/

section RecordInput
variable (K G : Nat) (key iv : List UInt8) (seq : Nat) (hdr ct tg : List UInt8)

theorem ri_rk (t : Nat) (ht : t < 1408) : recordInput K G key iv seq hdr ct tg t = rkBit key t := by
  unfold recordInput; simp only [ht, ite_true]

theorem ri_iv (t : Nat) (ht : t < 96) : recordInput K G key iv seq hdr ct tg (1408 + t) = byteBit iv t := by
  unfold recordInput
  rw [if_neg (by omega), if_pos (by omega), Nat.add_sub_cancel_left]

theorem ri_pw (j c : Nat) (hj : j < K) (hc : c < 128) : recordInput K G key iv seq hdr ct tg (1504 + 128 * j + c) =
    (gpow (ofBlock (PqTlsn.Spec.Gcm.hashKey key)) (j + 1)).testBit c := by
  unfold recordInput pubBase
  rw [if_neg (by omega), if_neg (by omega), if_pos (by have := Nat.mul_le_mul_left 128 (show j + 1 ≤ K by omega); omega),
    show (1504 + 128 * j + c - 1504) / 128 = j by omega, show (1504 + 128 * j + c - 1504) % 128 = c by omega]

theorem ri_seq (i : Nat) (hi : i < 64) : recordInput K G key iv seq hdr ct tg (pubBase K + i) =
    byteBit (PqTlsn.Spec.Kdf.be64 seq) i := by
  unfold recordInput pubBase
  rw [if_neg (by omega), if_neg (by omega), if_neg (by omega), if_pos (by omega), Nat.add_sub_cancel_left]

theorem ri_ctr (i : Nat) (hi : i < 32) : recordInput K G key iv seq hdr ct tg (pubBase K + 64 + i) =
    byteBit (PqTlsn.Spec.Gcm.be32 (2 + (ct.length - 1) / 16)) i := by
  unfold recordInput pubBase
  rw [if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_pos (by omega),
    show 1504 + 128 * K + 64 + i - (1504 + 128 * K) - 64 = i by omega]

theorem ri_sel (o : Nat) (ho : o < 16) : recordInput K G key iv seq hdr ct tg (pubBase K + 96 + o) =
    decide (o = (ct.length - 1) % 16) := by
  unfold recordInput pubBase
  rw [if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_pos (by omega),
    show 1504 + 128 * K + 96 + o - (1504 + 128 * K) - 96 = o by omega]

theorem ri_is3 : recordInput K G key iv seq hdr ct tg (pubBase K + 112) = decide (ct.length = 3) := by
  unfold recordInput pubBase
  rw [if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega),
    if_pos rfl]

theorem ri_is6 : recordInput K G key iv seq hdr ct tg (pubBase K + 113) = decide (ct.length = 6) := by
  unfold recordInput pubBase
  rw [if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega),
    if_neg (by omega), if_pos rfl]

theorem ri_tag (i : Nat) (hi : i < 128) : recordInput K G key iv seq hdr ct tg (pubBase K + 114 + i) = byteBit tg i := by
  unfold recordInput pubBase
  rw [if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega),
    if_neg (by omega), if_neg (by omega), if_pos (by omega), show 1504 + 128 * K + 114 + i - (1504 + 128 * K) - 114 = i by omega]

theorem ri_slot (j i : Nat) (hj : j < K * G) (hi : i < 128) :
    recordInput K G key iv seq hdr ct tg (pubBase K + 242 + 128 * j + i) =
      byteBit ((PqTlsn.Spec.Gcm.ghashBlocks hdr ct).reverse.getD j []) i := by
  have h1 : 128 * j + i < 128 * K * G := by
    rw [Nat.mul_assoc]; have := Nat.mul_le_mul_left 128 (show j + 1 ≤ K * G by omega); omega
  unfold recordInput pubBase
  rw [if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega), if_neg (by omega),
    if_neg (by omega), if_neg (by omega), if_neg (by omega), if_pos (by omega),
    show (1504 + 128 * K + 242 + 128 * j + i - (1504 + 128 * K) - 242) / 128 = j by omega,
    show (1504 + 128 * K + 242 + 128 * j + i - (1504 + 128 * K) - 242) % 128 = i by omega]

end RecordInput

/-! ## The counter blocks -/

theorem byteBit_xor_getD (a b : List UInt8) (j i : Nat) :
    ((a.getD j 0) ^^^ (b.getD j 0)).toBitVec.getLsbD i = ((a.getD j 0).toBitVec.getLsbD i ^^ (b.getD j 0).toBitVec.getLsbD i) := by
  rw [UInt8.toBitVec_xor, BitVec.getLsbD_xor]

/-- Bit `t` of `counterBlock (recordNonce iv seq) c`. -/
theorem counter_bit (iv : List UInt8) (hiv : iv.length = 12) (seq c t : Nat) (ht : t < 128) :
    byteBit (PqTlsn.Spec.Gcm.counterBlock (PqTlsn.Spec.Gcm.recordNonce iv seq) c) t =
      if t < 96 then (if t < 32 then byteBit iv t else (byteBit iv t ^^ byteBit (PqTlsn.Spec.Kdf.be64 seq) (t - 32)))
      else byteBit (PqTlsn.Spec.Gcm.be32 (c % 2 ^ 32)) (t - 96) := by
  unfold byteBit
  rw [PqTlsn.Spec.Gcm.counterBlock_getD _ (PqTlsn.Spec.Gcm.recordNonce_length iv hiv seq) c (t / 8) (by omega)]
  by_cases h96 : t < 96
  · rw [if_pos (by omega), if_pos h96, PqTlsn.Spec.Gcm.recordNonce_getD iv hiv seq (t / 8) (by omega)]
    by_cases h32 : t < 32
    · rw [if_pos (by omega), if_pos h32]
    · rw [if_neg (by omega), if_neg h32, UInt8.toBitVec_xor, BitVec.getLsbD_xor,
        show t / 8 - 4 = (t - 32) / 8 by omega, show t % 8 = (t - 32) % 8 by omega]
  · rw [if_neg (by omega), if_neg h96, show t / 8 - 12 = (t - 96) / 8 by omega, show t % 8 = (t - 96) % 8 by omega]

/-- What a record program's input wires hold: those of `recordInput`. -/
def RecIns (K G : Nat) (key iv : List UInt8) (seq : Nat) (hdr ct tg : List UInt8) (w : Nat → Bool) : Prop :=
  ∀ t, t < recIn K G → w t = recordInput K G key iv seq hdr ct tg t

theorem nonce_den (K G : Nat) (key iv : List UInt8) (hiv : iv.length = 12) (seq : Nat) (hdr ct tg : List UInt8)
    (w : Nat → Bool) (hw : RecIns K G key iv seq hdr ct tg w) (ctr : List Lin) (c : Nat)
    (hc : ∀ i, i < 32 → (ctr.getD i (Lin.const false)).val w = byteBit (PqTlsn.Spec.Gcm.be32 (c % 2 ^ 32)) i) :
    DenBits w (nonceF K ++ ctr) (PqTlsn.Spec.Gcm.counterBlock (PqTlsn.Spec.Gcm.recordNonce iv seq) c) 128 := by
  intro t ht
  rw [counter_bit iv hiv seq c t ht]
  have hlen : (nonceF K).length = 96 := by simp [nonceF]
  by_cases h96 : t < 96
  · rw [if_pos h96, getD_app_left _ _ _ _ (by omega)]
    simp only [nonceF, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range h96, Option.map_some,
      Option.getD_some]
    rw [← List.getD_eq_getElem?_getD, wires_getD _ _ _ h96]
    by_cases h32 : t < 32
    · rw [if_pos h32, if_pos h32, Lin.val_wire, hw _ (by unfold recIn pubBase; omega), ri_iv _ _ _ _ _ _ _ _ _ h96]
    · rw [if_neg h32, if_neg h32, Lin.val_add, Lin.val_wire, ← List.getD_eq_getElem?_getD,
        wires_getD _ _ _ (by omega), Lin.val_wire, hw _ (by unfold recIn pubBase; omega), hw _ (by unfold recIn pubBase; omega),
        ri_iv _ _ _ _ _ _ _ _ _ h96, ri_seq _ _ _ _ _ _ _ _ _ (by omega)]
  · rw [if_neg h96, show t = (nonceF K).length + (t - 96) by omega, getD_app_right, hc _ (by omega), hlen,
      Nat.add_sub_cancel_left]

/-! ## Byte facts for the record -/

theorem constBits_ctr1 (w : Nat → Bool) : ∀ i, i < 32 →
    ((constBits [0, 0, 0, 1]).getD i (Lin.const false)).val w = byteBit (PqTlsn.Spec.Gcm.be32 (1 % 2 ^ 32)) i := by
  have h : ∀ i, i < 32 → ((constBits [0, 0, 0, 1]).getD i (Lin.const false)) =
      Lin.const (byteBit (PqTlsn.Spec.Gcm.be32 (1 % 2 ^ 32)) i) := by decide
  intro i hi
  rw [h i hi, Lin.val_const]

theorem uint8_eq_of_bits {a b : UInt8} (h : ∀ i, i < 8 → a.toBitVec.getLsbD i = b.toBitVec.getLsbD i) : a = b := by
  apply UInt8.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  exact h i hi

/-- Two 16-byte strings are equal exactly when their 128 bits are. -/
theorem all_byteBit_eq (a b : List UInt8) (ha : a.length = 16) (hb : b.length = 16) :
    ((List.range 128).all fun i => byteBit a i == byteBit b i) = decide (a = b) := by
  apply Bool.eq_iff_iff.mpr
  simp only [List.all_eq_true, List.mem_range, beq_iff_eq, decide_eq_true_eq]
  constructor
  · intro h
    apply List.ext_getElem (by rw [ha, hb]) fun j hja hjb => ?_
    have e := uint8_eq_of_bits (a := a.getD j 0) (b := b.getD j 0) fun i hi => by
      have := h (8 * j + i) (by omega)
      simpa [byteBit, show (8 * j + i) / 8 = j by omega, show (8 * j + i) % 8 = i by omega] using this
    simpa [List.getD_eq_getElem?_getD, hja, hjb] using e
  · rintro rfl i _; rfl

theorem ofBlock_nil : ofBlock [] = 0 := by
  apply Nat.eq_of_testBit_eq
  intro c
  by_cases hc : c < 128
  · rw [PqTlsn.Spec.Gcm.ofBlock_testBit _ _ hc]; simp
  · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (PqTlsn.Spec.Gcm.ofBlock_lt _) (Nat.pow_le_pow_right (by decide) (by omega)))]
    simp

/-- The GHASH coefficients the record program reads: slot `j` of the reversed GHASH input. -/
def slotC (hdr ct : List UInt8) (j : Nat) : Nat := ofBlock ((PqTlsn.Spec.Gcm.ghashBlocks hdr ct).reverse.getD (j - 1) [])

theorem slotC_eq (hdr ct : List UInt8) :
    slotC hdr ct = fun j => ((PqTlsn.Spec.Gcm.ghashBlocks hdr ct).map ofBlock).reverse.getD (j - 1) 0 := by
  funext j
  rw [slotC, ← List.map_reverse, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_map]
  cases (PqTlsn.Spec.Gcm.ghashBlocks hdr ct).reverse[j - 1]? with
  | none => simp only [Option.getD_none, Option.map_none]; exact ofBlock_nil
  | some b => simp only [Option.getD_some, Option.map_some]

/-- With a one-hot `sel` at `o`, `selXor` is the selected term. -/
theorem selXor_onehot (x : Nat → Bool) (b o : Nat) (hsel : ∀ q, q < 16 → x (640 + q) = decide (q = o)) :
    ∀ n, n ≤ 16 → selXor x b n = (decide (o < n) && tailPt x (8 * o + b))
  | 0, _ => by simp [selXor]
  | n + 1, hn => by
    rw [selXor, selXor_onehot x b o hsel n (by omega), hsel n (by omega)]
    by_cases h : n = o
    · subst h; simp
    · by_cases h' : o < n
      · simp [h, h', show o < n + 1 by omega]
      · simp [h, h', show ¬ o < n + 1 by omega]

theorem byteBit_xor (a b : List UInt8) (i : Nat) :
    (byteBit a i ^^ byteBit b i) = ((a.getD (i / 8) 0 ^^^ b.getD (i / 8) 0)).toBitVec.getLsbD (i % 8) := by
  rw [byteBit, byteBit, UInt8.toBitVec_xor, BitVec.getLsbD_xor]

/-! ## What `gcm_record_k{K}_g{G}` computes -/

/-- The verdict's `pass`: the received tag is SP 800-38D's tag of the record under the RFC 8446 nonce. -/
def recPass (key iv : List UInt8) (seq : Nat) (hdr ct tg : List UInt8) : Bool :=
  decide (PqTlsn.Spec.Gcm.tag key (PqTlsn.Spec.Gcm.recordNonce iv seq) hdr ct = tg)

/-- The decrypted inner plaintext (SP 800-38D Algorithm 5 step 3). -/
def recPt (key iv : List UInt8) (seq : Nat) (ct : List UInt8) : List UInt8 :=
  PqTlsn.Spec.Gcm.decrypt key (PqTlsn.Spec.Gcm.recordNonce iv seq) ct

/-- An alert's two bytes as a 16-bit value, for a 3-byte inner plaintext; 0 otherwise. -/
def recAlert (pt : List UInt8) (l : Nat) : Nat :=
  if l = 3 then (pt.getD 0 0).toNat ||| (pt.getD 1 0).toNat <<< 8 else 0

/-- `in.getD (n + i)` of `a ++ rest` with `a` of length `n`. -/
theorem getD_skip {a rest : List Lin} {n : Nat} (ha : a.length = n) (i : Nat) :
    (a ++ rest).getD (n + i) (Lin.const false) = rest.getD i (Lin.const false) := by
  rw [← ha, getD_app_right]

/-- A byte of the decrypted last block: keystream of counter `2 + q` XOR ciphertext, `q` the last
block's index. -/
theorem pt_block_byte (key N ct : List UInt8) (j : Nat) (hj : j < 16)
    (hjl : 16 * ((ct.length - 1) / 16) + j < ct.length) :
    ((PqTlsn.Spec.Gcm.ciph key (PqTlsn.Spec.Gcm.counterBlock N (2 + (ct.length - 1) / 16))).getD j 0 ^^^
      ct.getD (16 * ((ct.length - 1) / 16) + j) 0) =
      (PqTlsn.Spec.Gcm.decrypt key N ct).getD (16 * ((ct.length - 1) / 16) + j) 0 := by
  rw [PqTlsn.Spec.Gcm.decrypt, PqTlsn.Spec.Gcm.gctr_getD _ _ _ _ _ hjl,
    show (16 * ((ct.length - 1) / 16) + j) / 16 = (ct.length - 1) / 16 by omega,
    show (16 * ((ct.length - 1) / 16) + j) % 16 = j by omega, UInt8.xor_comm]

theorem alert_bit (a b : UInt8) (i : Nat) (hi : i < 16) :
    (a.toNat ||| b.toNat <<< 8).testBit i = (if i < 8 then a.toBitVec.getLsbD i else b.toBitVec.getLsbD (i - 8)) := by
  rw [Nat.testBit_or, Nat.testBit_shiftLeft]
  by_cases h : i < 8
  · simp [h, show ¬ 8 ≤ i by omega]; rfl
  · have ha : a.toNat.testBit i = false := Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le a.toNat_lt (Nat.pow_le_pow_right (by decide) (by omega)))
    simp [h, ha, show 8 ≤ i by omega]; rfl

theorem alert_lt (a b : UInt8) : a.toNat ||| b.toNat <<< 8 < 2 ^ 16 :=
  Nat.or_lt_two_pow (Nat.lt_of_lt_of_le a.toNat_lt (by decide)) (shiftLeft_lt_two_pow _ 8 8 b.toNat_lt)

theorem recordP_sound (K G : Nat) (hK : 2 ≤ K) (key iv : List UInt8) (hiv : iv.length = 12) (seq : Nat)
    (hdr ct tg : List UInt8) (hh : hdr.length = 5) (hl : 0 < ct.length) (hl2 : ct.length < 2 ^ 20)
    (hcap : 2 + (ct.length + 15) / 16 ≤ K * G) (htg : tg.length = 16) :
    PSound (recordP K G) fun w out => RecIns K G key iv seq hdr ct tg w →
      (out.getD 0 (Lin.const false)).val w = recPass key iv seq hdr ct tg ∧
      (∀ b, b < 8 → (out.getD (1 + b) (Lin.const false)).val w =
        (if recPass key iv seq hdr ct tg then ((recPt key iv seq ct).getD (ct.length - 1) 0).toNat else 0).testBit b) ∧
      (∀ i, i < 16 → (out.getD (9 + i) (Lin.const false)).val w =
        (if recPass key iv seq hdr ct tg then recAlert (recPt key iv seq ct) ct.length else 0).testBit i) ∧
      (out.getD 25 (Lin.const false)).val w = (recPass key iv seq hdr ct tg && (decide (ct.length = 6) &&
        PqTlsn.Circuit.RespCheck.keyUpdateInner ((recPt key iv seq ct).getD 0 0).toNat ((recPt key iv seq ct).getD 1 0).toNat
          ((recPt key iv seq ct).getD 2 0).toNat ((recPt key iv seq ct).getD 3 0).toNat
          ((recPt key iv seq ct).getD 4 0).toNat ((recPt key iv seq ct).getD 5 0).toNat)) := by
  have hH := PqTlsn.Spec.Gcm.ofBlock_lt (PqTlsn.Spec.Gcm.hashKey key)
  have hm := PqTlsn.Spec.Gcm.ghashBlocks_length hdr ct hh
  unfold recordP
  simp only [List.append_assoc]
  refine PSound.bind (cipherCall key (wires 0 1408) (nonceF K ++ constBits [0, 0, 0, 1])
    (PqTlsn.Spec.Gcm.counterBlock (PqTlsn.Spec.Gcm.recordNonce iv seq) 1)) fun ej0 => ?_
  refine PSound.bind (cipherCall key (wires 0 1408) (nonceF K ++ wires (pubBase K + 64) 32)
    (PqTlsn.Spec.Gcm.counterBlock (PqTlsn.Spec.Gcm.recordNonce iv seq) (2 + (ct.length - 1) / 16))) fun ks => ?_
  refine PSound.bind (ghashP_sound K G (ofBlock (PqTlsn.Spec.Gcm.hashKey key)) (slotC hdr ct) pwIn (slotIn K) hH
    (fun j => PqTlsn.Spec.Gcm.ofBlock_lt _) (by omega)) fun s => ?_
  refine PSound.bind (callP_spec _ _ _) fun t => ?_
  refine PSound.bind (callP_spec _ _ _) fun v => ?_
  refine PSound.bind (callP_spec _ _ _) fun ku => PSound.pure _ ?_
  intro w hku hv ht hs hks hej0 hw
  -- The inputs.
  have hrk : ∀ t, t < 1408 → ((wires 0 1408).getD t (Lin.const false)).val w = rkBit key t := fun t ht => by
    rw [wires_getD _ _ _ ht, Lin.val_wire, Nat.zero_add, hw t (by unfold recIn pubBase; omega), ri_rk _ _ _ _ _ _ _ _ _ ht]
  have hctr : (2 + (ct.length - 1) / 16) % 2 ^ 32 = 2 + (ct.length - 1) / 16 := Nat.mod_eq_of_lt (by omega)
  obtain ⟨hel, hed⟩ := hej0 (by simp) hrk (nonce_den K G key iv hiv seq hdr ct tg w hw _ 1 (constBits_ctr1 w))
  obtain ⟨hkl, hkd⟩ := hks (by simp) hrk (nonce_den K G key iv hiv seq hdr ct tg w hw _ _ fun i hi => by
    rw [wires_getD _ _ _ hi, Lin.val_wire, hw _ (by unfold recIn pubBase; omega), hctr, ri_ctr _ _ _ _ _ _ _ _ _ hi])
  have hslot : ∀ j, 1 ≤ j → j ≤ K * G → DenBits w (slotIn K j) ((PqTlsn.Spec.Gcm.ghashBlocks hdr ct).reverse.getD (j - 1) []) 128 :=
    fun j hj1 hj i hi => by
      have h1 : 128 * (j - 1) + i < 128 * K * G := by
        rw [Nat.mul_assoc]; have := Nat.mul_le_mul_left 128 hj; rw [Nat.mul_sub, Nat.mul_one] at *; omega
      rw [slotIn, wires_getD _ _ _ hi, Lin.val_wire, hw _ (by unfold recIn; omega),
        ri_slot _ _ _ _ _ _ _ _ (j - 1) i (by omega) hi]
  have hins : GhashIns K G (ofBlock (PqTlsn.Spec.Gcm.hashKey key)) (slotC hdr ct) pwIn (slotIn K) w :=
    ⟨fun j hj1 hj => coeffs_den (hslot j hj1 hj), fun j hj1 hj c hc => by
      rw [pwIn, wires_getD _ _ _ hc, Lin.val_wire, hw _ (by unfold recIn pubBase; omega),
        show 1504 + 128 * (j - 1) + c = 1504 + 128 * (j - 1) + c from rfl, ri_pw _ _ _ _ _ _ _ _ (j - 1) c (by omega) hc,
        show j - 1 + 1 = j by omega]⟩
  obtain ⟨hsl, hsd⟩ := hs hins
  have hS : ghashV (ofBlock (PqTlsn.Spec.Gcm.hashKey key)) K (slotC hdr ct) G =
      ghash (ofBlock (PqTlsn.Spec.Gcm.hashKey key)) ((PqTlsn.Spec.Gcm.ghashBlocks hdr ct).map ofBlock) := by
    rw [slotC_eq]
    exact ghashV_eq_ghash _ _ _ _ hH (by omega) (fun x hx => by
      obtain ⟨b, _, rfl⟩ := List.mem_map.mp hx; exact PqTlsn.Spec.Gcm.ofBlock_lt _) (by simp [hm]; omega)
  -- The tail's inputs.
  obtain ⟨y, hy⟩ : ∃ y : Nat → Bool, y = fun i => ((s ++ (ej0 ++ (wires (pubBase K + 114) 128 ++ (ks ++ (slotIn K 2 ++
    wires (pubBase K + 96) 18))))).getD i (Lin.const false)).val w := ⟨_, rfl⟩
  have hts : ∀ k, (t.getD k (Lin.const false)).val w = (tailCircuit.outputs.getD k (Lin.const false)).val (tailCircuit.eval y) :=
    ht.2 y fun _ _ => by rw [hy]
  have htl : t.length = 65 := ht.1.trans tail_outputs
  obtain ⟨T0, T1, T2, T3⟩ := gcm_tail_eval y
  have hwl : ∀ m n, (wires m n).length = n := fun m n => wires_length m n
  have hsll : (slotIn K 2).length = 128 := by simp [slotIn]
  have ys : ∀ c, c < 128 → y c = (ghash (ofBlock (PqTlsn.Spec.Gcm.hashKey key))
      ((PqTlsn.Spec.Gcm.ghashBlocks hdr ct).map ofBlock)).testBit c := fun c hc => by
    rw [hy]; dsimp only; rw [getD_app_left _ _ _ _ (by omega), hsd c hc, hS]
  have ye : ∀ i, i < 128 → y (128 + i) = byteBit (PqTlsn.Spec.Gcm.ciph key
      (PqTlsn.Spec.Gcm.counterBlock (PqTlsn.Spec.Gcm.recordNonce iv seq) 1)) i := fun i hi => by
    rw [hy]; dsimp only; rw [getD_skip hsl, getD_app_left _ _ _ _ (by omega), hed i hi]
  have yt : ∀ i, i < 128 → y (256 + i) = byteBit tg i := fun i hi => by
    rw [hy]; dsimp only
    rw [show 256 + i = 128 + (128 + i) by omega, getD_skip hsl, getD_skip hel, getD_app_left _ _ _ _ (by simp; omega),
      wires_getD _ _ _ hi, Lin.val_wire, hw _ (by unfold recIn; omega), ri_tag _ _ _ _ _ _ _ _ _ hi]
  have yk : ∀ i, i < 128 → y (384 + i) = byteBit (PqTlsn.Spec.Gcm.ciph key
      (PqTlsn.Spec.Gcm.counterBlock (PqTlsn.Spec.Gcm.recordNonce iv seq) (2 + (ct.length - 1) / 16))) i := fun i hi => by
    rw [hy]; dsimp only
    rw [show 384 + i = 128 + (128 + (128 + i)) by omega, getD_skip hsl, getD_skip hel, getD_skip (hwl _ _),
      getD_app_left _ _ _ _ (by omega), hkd i hi]
  have yl : ∀ i, i < 128 → y (512 + i) = byteBit ((PqTlsn.Spec.Gcm.ghashBlocks hdr ct).reverse.getD 1 []) i := fun i hi => by
    rw [hy]; dsimp only
    rw [show 512 + i = 128 + (128 + (128 + (128 + i))) by omega, getD_skip hsl, getD_skip hel, getD_skip (hwl _ _),
      getD_skip hkl, getD_app_left _ _ _ _ (by omega)]
    exact hslot 2 (by omega) (by omega) i hi
  have yw : ∀ i, i < 18 → y (640 + i) = recordInput K G key iv seq hdr ct tg (pubBase K + 96 + i) := fun i hi => by
    rw [hy]; dsimp only
    rw [show 640 + i = 128 + (128 + (128 + (128 + (128 + i)))) by omega, getD_skip hsl, getD_skip hel, getD_skip (hwl _ _),
      getD_skip hkl, getD_skip hsll, wires_getD _ _ _ hi, Lin.val_wire, hw _ (by unfold recIn; omega)]
  have ysel : ∀ o, o < 16 → y (640 + o) = decide (o = (ct.length - 1) % 16) := fun o ho => by
    rw [yw o (by omega), ri_sel _ _ _ _ _ _ _ _ _ ho]
  have y3 : y 656 = decide (ct.length = 3) := by rw [yw 16 (by omega), ri_is3]
  have y6 : y 657 = decide (ct.length = 6) := by rw [yw 17 (by omega), ri_is6]
  -- A byte of the decrypted last block, read where the tail reads it.
  have ypt : ∀ j b, j < 16 → b < 8 → 16 * ((ct.length - 1) / 16) + j < ct.length →
      tailPt y (8 * j + b) = ((recPt key iv seq ct).getD (16 * ((ct.length - 1) / 16) + j) 0).toBitVec.getLsbD b := by
    intro j b hj hb hjl
    rw [tailPt, yk _ (by omega), yl _ (by omega), byteBit_xor, show (8 * j + b) / 8 = j by omega,
      show (8 * j + b) % 8 = b by omega, PqTlsn.Spec.Gcm.ghashBlocks_last_ct hdr ct hh hl j hj, recPt,
      pt_block_byte _ _ _ j hj hjl]
  -- The tag.
  have hok : tailOk y = recPass key iv seq hdr ct tg := by
    rw [tailOk, recPass, ← all_byteBit_eq _ _ (PqTlsn.Spec.Gcm.tag_length _ _ _ _) htg]
    refine all_range_congr 128 fun i hi => ?_
    rw [ys _ (by omega), ye i hi, yt i hi]
    have e : (ghash (ofBlock (PqTlsn.Spec.Gcm.hashKey key)) ((PqTlsn.Spec.Gcm.ghashBlocks hdr ct).map ofBlock)).testBit
        (8 * (i / 8) + 7 - i % 8) = byteBit (toBlock (ghash (ofBlock (PqTlsn.Spec.Gcm.hashKey key))
          ((PqTlsn.Spec.Gcm.ghashBlocks hdr ct).map ofBlock))) i := by
      rw [byteBit, PqTlsn.Spec.Gcm.toBlock_bit _ _ _ (by omega) (by omega)]
    rw [e, byteBit_xor, ← PqTlsn.Spec.Gcm.tag_getD _ _ _ _ _ (by omega)]
    rfl
  -- The last byte.
  have hlast : ∀ b, b < 8 → selXor y b 16 = ((recPt key iv seq ct).getD (ct.length - 1) 0).toBitVec.getLsbD b := by
    intro b hb
    rw [selXor_onehot y b ((ct.length - 1) % 16) ysel 16 (Nat.le_refl _), decide_eq_true (by omega), Bool.true_and,
      ypt _ b (by omega) hb (by omega), show 16 * ((ct.length - 1) / 16) + (ct.length - 1) % 16 = ct.length - 1 by omega]
  -- Bytes of a short record (an alert, a KeyUpdate).
  have hshort : ∀ i, i < 128 → i / 8 < ct.length → ct.length ≤ 16 →
      tailPt y i = byteBit (recPt key iv seq ct) i := fun i hi hil hl16 => by
    have := ypt (i / 8) (i % 8) (by omega) (by omega) (by rw [show (ct.length - 1) / 16 = 0 by omega]; omega)
    rw [show 8 * (i / 8) + i % 8 = i by omega, show (ct.length - 1) / 16 = 0 by omega, Nat.mul_zero, Nat.zero_add] at this
    rw [this, byteBit]
  -- The tail's outputs.
  have t0 : (t.getD 0 (Lin.const false)).val w = recPass key iv seq hdr ct tg := by rw [hts, T0, hok]
  have t1 : ∀ b, b < 8 → (t.getD (1 + b) (Lin.const false)).val w =
      ((recPt key iv seq ct).getD (ct.length - 1) 0).toBitVec.getLsbD b := fun b hb => by rw [hts, T1 b hb, hlast b hb]
  have t2 : ∀ i, i < 16 → (t.getD (9 + i) (Lin.const false)).val w = (recAlert (recPt key iv seq ct) ct.length).testBit i :=
    fun i hi => by
      rw [hts, T2 i hi, y3, recAlert]
      by_cases h3 : ct.length = 3
      · rw [if_pos h3, decide_eq_true h3, Bool.true_and, hshort i (by omega) (by omega) (by omega), alert_bit _ _ i hi, byteBit]
        by_cases h8 : i < 8
        · rw [if_pos h8, show i / 8 = 0 by omega, show i % 8 = i by omega]
        · rw [if_neg h8, show i / 8 = 1 by omega, show i % 8 = i - 8 by omega]
      · rw [if_neg h3, decide_eq_false h3, Bool.false_and, Nat.zero_testBit]
  have t3 : ∀ j b, j < 5 → b < 8 → (t.getD (25 + (8 * j + b)) (Lin.const false)).val w =
      (if ct.length = 6 then ((recPt key iv seq ct).getD j 0).toNat else 0).testBit b := fun j b hj hb => by
    rw [hts, T3 _ (by omega), y6]
    by_cases h6 : ct.length = 6
    · rw [if_pos h6, decide_eq_true h6, Bool.true_and, hshort _ (by omega) (by omega) (by omega), byteBit,
        show (8 * j + b) / 8 = j by omega, show (8 * j + b) % 8 = b by omega]; rfl
    · rw [if_neg h6, decide_eq_false h6, Bool.false_and, Nat.zero_testBit]
  -- The gate.
  have hgate := PqTlsn.Circuit.RespCheck.respGate_eval
    (fun i => ((t.getD 0 (Lin.const false) :: Lin.const true :: List.take 24 (List.drop 1 t)).getD i (Lin.const false)).val w)
    ((recPt key iv seq ct).getD (ct.length - 1) 0).toNat (recAlert (recPt key iv seq ct) ct.length)
    ⟨UInt8.toNat_lt _, fun i hi => by
      dsimp only
      rw [show 2 + i = (i + 1) + 1 by omega, List.getD_cons_succ, List.getD_cons_succ, List.getD_eq_getElem?_getD,
        List.getElem?_take, if_pos (by omega), List.getElem?_drop, ← List.getD_eq_getElem?_getD, t1 i hi]; rfl⟩
    ⟨by unfold recAlert; split; exact alert_lt _ _; decide, fun i hi => by
      dsimp only
      rw [show 10 + i = (8 + i + 1) + 1 by omega, List.getD_cons_succ, List.getD_cons_succ, List.getD_eq_getElem?_getD,
        List.getElem?_take, if_pos (by omega), List.getElem?_drop, ← List.getD_eq_getElem?_getD,
        show 1 + (8 + i) = 9 + i by omega, t2 i hi]⟩
  obtain ⟨G0, G1, G2⟩ := hgate
  have hvs : ∀ k, (v.getD k (Lin.const false)).val w = (PqTlsn.Circuit.RespCheck.gateCircuit.outputs.getD k (Lin.const false)).val
      (PqTlsn.Circuit.RespCheck.gateCircuit.eval (fun i => ((t.getD 0 (Lin.const false) :: Lin.const true ::
        List.take 24 (List.drop 1 t)).getD i (Lin.const false)).val w)) := hv.2 _ fun _ _ => rfl
  have hpass : (v.getD 0 (Lin.const false)).val w = recPass key iv seq hdr ct tg := by
    rw [hvs, G0]; simp only [List.getD_cons_zero, List.getD_cons_succ, Lin.val_const, Bool.and_true]; exact t0
  have hvl : v.length = 25 := hv.1.trans gate_outputs
  -- The KeyUpdate bit.
  have hu : ∀ k, k < 40 → (((v.getD 0 (Lin.const false) :: (List.take 40 (List.drop 25 t) ++ List.take 8 (List.drop 1 t))).getD
      (1 + k) (Lin.const false)).val w) = (t.getD (25 + k) (Lin.const false)).val w := fun k hk => by
    rw [Nat.add_comm, List.getD_cons_succ, getD_app_left _ _ _ _ (by simp [htl]; omega), List.getD_eq_getElem?_getD,
      List.getElem?_take, if_pos hk, List.getElem?_drop, ← List.getD_eq_getElem?_getD]
  have hu2 : ∀ k, k < 8 → (((v.getD 0 (Lin.const false) :: (List.take 40 (List.drop 25 t) ++ List.take 8 (List.drop 1 t))).getD
      (41 + k) (Lin.const false)).val w) = (t.getD (1 + k) (Lin.const false)).val w := fun k hk => by
    have h40 : (List.take 40 (List.drop 25 t)).length = 40 := by simp [htl]
    rw [show 41 + k = (40 + k) + 1 by omega, List.getD_cons_succ, getD_skip h40, List.getD_eq_getElem?_getD,
      List.getElem?_take, if_pos hk, List.getElem?_drop, ← List.getD_eq_getElem?_getD]
  have hV : ∀ j, j < 5 → PqTlsn.Circuit.RespCheck.Holds
      (fun i => ((v.getD 0 (Lin.const false) :: (List.take 40 (List.drop 25 t) ++ List.take 8 (List.drop 1 t))).getD i
        (Lin.const false)).val w) (1 + 8 * j) 8 (if ct.length = 6 then ((recPt key iv seq ct).getD j 0).toNat else 0) :=
    fun j hj => ⟨by split; exact UInt8.toNat_lt _; decide, fun b hb => by
      dsimp only
      rw [show 1 + 8 * j + b = 1 + (8 * j + b) by omega, hu _ (by omega), t3 j b hj hb]⟩
  have hkuv := PqTlsn.Circuit.RespCheck.respKeyUpdate_eval
    (fun i => ((v.getD 0 (Lin.const false) :: (List.take 40 (List.drop 25 t) ++ List.take 8 (List.drop 1 t))).getD i
      (Lin.const false)).val w)
    (if ct.length = 6 then ((recPt key iv seq ct).getD 0 0).toNat else 0)
    (if ct.length = 6 then ((recPt key iv seq ct).getD 1 0).toNat else 0)
    (if ct.length = 6 then ((recPt key iv seq ct).getD 2 0).toNat else 0)
    (if ct.length = 6 then ((recPt key iv seq ct).getD 3 0).toNat else 0)
    (if ct.length = 6 then ((recPt key iv seq ct).getD 4 0).toNat else 0)
    ((recPt key iv seq ct).getD (ct.length - 1) 0).toNat
    (hV 0 (by omega)) (hV 1 (by omega)) (hV 2 (by omega)) (hV 3 (by omega)) (hV 4 (by omega))
    ⟨UInt8.toNat_lt _, fun b hb => by dsimp only; rw [hu2 b hb, t1 b hb]; rfl⟩
  have hkus : ∀ k, (ku.getD k (Lin.const false)).val w = (PqTlsn.Circuit.RespCheck.keyUpdateCircuit.outputs.getD k
      (Lin.const false)).val (PqTlsn.Circuit.RespCheck.keyUpdateCircuit.eval (fun i => ((v.getD 0 (Lin.const false) ::
        (List.take 40 (List.drop 25 t) ++ List.take 8 (List.drop 1 t))).getD i (Lin.const false)).val w)) :=
    hku.2 _ fun _ _ => rfl
  -- The outputs.
  refine ⟨?_, fun b hb => ?_, fun i hi => ?_, ?_⟩
  · rw [getD_app_left _ _ _ _ (by omega), hpass]
  · rw [getD_app_left _ _ _ _ (by omega), hvs, G1 b hb]
    simp only [List.getD_cons_zero, List.getD_cons_succ, Lin.val_const, Bool.and_true, t0]
  · rw [getD_app_left _ _ _ _ (by omega), hvs, G2 i hi]
    simp only [List.getD_cons_zero, List.getD_cons_succ, Lin.val_const, Bool.and_true, t0]
  · rw [show 25 = v.length + 0 by omega, getD_app_right, hkus, hkuv, List.getD_cons_zero, hpass]
    by_cases h6 : ct.length = 6
    · simp only [h6, ite_true, decide_true, Bool.true_and, show 6 - 1 = 5 from rfl]
    · simp only [h6, ite_false, decide_false, Bool.false_and, PqTlsn.Circuit.RespCheck.keyUpdateInner]
      simp

/-- **The emitted `gcm_record_k{K}_g{G}` program.** Let a TLS 1.3 record under
`TLS_AES_128_GCM_SHA256` be the 5-byte header `hdr`, the ciphertext `ct` (`0 < l = |ct| < 2^20`, its
GHASH input of `2 + ⌈l/16⌉` blocks within the program's `K G` slots) and the received 16-byte tag
`tg`, at sequence number `seq` under the server write key `key` and IV `iv` (12 bytes). Evaluating
`recordProg K G` on the bits `recordInput` lays out (the round keys and powers of
`H = CIPH_K(0^128)` as `gcm_key_k{K}` outputs them, `iv`, and the record's public bytes):
* output 0 is `recPass`: `tg` equals `PqTlsn.Spec.Gcm.tag key (recordNonce iv seq) hdr ct`, SP 800-38D
  Algorithm 4's tag of the record with the header as AAD and the RFC 8446 §5.3 per-record nonce;
* outputs `1 + b` (`b < 8`) are the bits of the last byte of `decrypt key (recordNonce iv seq) ct`
  (Algorithm 5's plaintext) if `recPass`, and 0 otherwise;
* outputs `9 + i` (`i < 16`) are the bits of the first two plaintext bytes when `l = 3`, if
  `recPass`, and 0 otherwise;
* output 25 is `recPass ∧ l = 6 ∧ keyUpdateInner` of the six plaintext bytes (the `KeyUpdate`
  predicate `PqTlsn.Circuit.RespCheck.keyUpdateInner`, the check's and the chain's rule). -/
theorem gcm_record_eval (K G : Nat) (hK : 2 ≤ K) (key iv : List UInt8) (hiv : iv.length = 12) (seq : Nat)
    (hdr ct tg : List UInt8) (hh : hdr.length = 5) (hl : 0 < ct.length) (hl2 : ct.length < 2 ^ 20)
    (hcap : 2 + (ct.length + 15) / 16 ≤ K * G) (htg : tg.length = 16) :
    let out := fun k => ((recordProg K G).outputs.getD k (Lin.const false)).val
      ((recordProg K G).eval (recordInput K G key iv seq hdr ct tg))
    out 0 = recPass key iv seq hdr ct tg ∧
    (∀ b, b < 8 → out (1 + b) =
      (if recPass key iv seq hdr ct tg then ((recPt key iv seq ct).getD (ct.length - 1) 0).toNat else 0).testBit b) ∧
    (∀ i, i < 16 → out (9 + i) =
      (if recPass key iv seq hdr ct tg then recAlert (recPt key iv seq ct) ct.length else 0).testBit i) ∧
    out 25 = (recPass key iv seq hdr ct tg && (decide (ct.length = 6) &&
      PqTlsn.Circuit.RespCheck.keyUpdateInner ((recPt key iv seq ct).getD 0 0).toNat ((recPt key iv seq ct).getD 1 0).toNat
        ((recPt key iv seq ct).getD 2 0).toNat ((recPt key iv seq ct).getD 3 0).toNat
        ((recPt key iv seq ct).getD 4 0).toNat ((recPt key iv seq ct).getD 5 0).toNat)) := by
  have hG : 1 ≤ G := by
    rcases Nat.eq_zero_or_pos G with h | h
    · subst h; simp at hcap
    · exact h
  have hwf := recordProg_wf K G hK hG
  have hin : RecIns K G key iv seq hdr ct tg ((recordProg K G).eval (recordInput K G key iv seq hdr ct tg)) :=
    fun t ht => (recordProg K G).eval_input hwf _ t ht
  have hsat := (recordProg K G).eval_sat hwf (recordInput K G key iv seq hdr ct tg)
  have h := PSound.program (recordP_sound K G hK key iv hiv seq hdr ct tg hh hl hl2 hcap htg) (pubBase K + 242 + 128 * K * G) id
    ((recordProg K G).eval (recordInput K G key iv seq hdr ct tg)) hsat hin
  have ho : (recordProg K G).outputs = ((recordP K G).run (pubBase K + 242 + 128 * K * G)).val := rfl
  intro out
  simp only [out, ho]
  exact h

/-! ## What `gcm_tag_k{K}_g{G}` computes -/

theorem pfresh_tagP (K G : Nat) (hK : 1 ≤ K) : PFresh (tagP K G) (256 + 128 * K * G) fun n o => AllBelow n o := by
  have hk := Nat.le_refl (256 + 128 * K * G)
  unfold tagP
  refine PFresh.bind (pfresh_powersP (allBelow_coeffs (allBelow_wires 0 128 _ (by omega))) K) fun ps n₁ h₁ hps => ?_
  have hget : ∀ j, AllBelow n₁ (ps.getD j []) := fun j => by
    rw [List.getD_eq_getElem?_getD]
    cases hg : ps[j]? with
    | none => exact fun _ hx => absurd hx List.not_mem_nil
    | some x => exact hps x (List.mem_of_getElem? hg)
  refine PFresh.bind (pfresh_ghashP K G n₁ n₁ _ _ ⟨fun j _ _ => hget _, fun j hj1 hj => allBelow_wires _ _ _ (by
      have : 128 * (j - 1) + 128 ≤ 128 * K * G := by
        rw [Nat.mul_assoc]; have := Nat.mul_le_mul_left 128 hj; rw [Nat.mul_sub, Nat.mul_one]; omega
      omega)⟩ hK (Nat.le_refl _)) fun s n₂ h₂ hs => ?_
  exact PFresh.pure _ fun n₃ h₃ => allBelow_xorL (allBelow_coeffs (hs.mono h₃)) (allBelow_wires _ _ _ (by omega))

theorem tagProg_wf (K G : Nat) (hK : 1 ≤ K) : (tagProg K G).Wf = true := PFresh.wf (pfresh_tagP K G hK) _

/-- What `tagProg K G` reads: `H`, `E_K(J0)`, the blocks `xs` reversed, zero past their end. -/
def tagInput (K G : Nat) (hb e : List UInt8) (xs : List (List UInt8)) (t : Nat) : Bool :=
  if t < 128 then byteBit hb t
  else if t < 256 then byteBit e (t - 128)
  else if t < 256 + 128 * K * G then byteBit (xs.reverse.getD ((t - 256) / 128) []) ((t - 256) % 128)
  else false

theorem ofBlock_rev_getD (xs : List (List UInt8)) (j : Nat) :
    ofBlock (xs.reverse.getD j []) = (xs.map ofBlock).reverse.getD j 0 := by
  rw [← List.map_reverse, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_map]
  cases xs.reverse[j]? with
  | none => simp only [Option.getD_none, Option.map_none]; exact ofBlock_nil
  | some b => simp only [Option.getD_some, Option.map_some]

theorem tagP_sound (K G : Nat) (hK : 1 ≤ K) (hb e : List UInt8) (he : e.length = 16) (xs : List (List UInt8))
    (hlen : xs.length ≤ K * G) :
    PSound (tagP K G) fun w out => (∀ t, t < 256 + 128 * K * G → w t = tagInput K G hb e xs t) →
      ∀ i, i < 128 → (out.getD i (Lin.const false)).val w =
        byteBit (List.zipWith (· ^^^ ·) (toBlock (ghash (ofBlock hb) (xs.map ofBlock))) e) i := by
  have hH := PqTlsn.Spec.Gcm.ofBlock_lt hb
  unfold tagP
  refine PSound.bind (powersP_sound _ (ofBlock hb) hH (coeffs_length _) K) fun ps => ?_
  refine PSound.bind (ghashP_sound K G (ofBlock hb) (fun j => ofBlock (xs.reverse.getD (j - 1) []))
    (fun j => ps.getD (j - 1) []) (fun j => wires (256 + 128 * (j - 1)) 128) hH (fun _ => PqTlsn.Spec.Gcm.ofBlock_lt _) hK)
    fun s => PSound.pure _ ?_
  intro w hs hps hw i hi
  have hHd : DenC w (coeffs (wires 0 128)) (ofBlock hb) := coeffs_den fun t ht => by
    rw [wires_getD _ _ _ ht, Lin.val_wire, Nat.zero_add, hw t (by omega), tagInput, if_pos ht]
  obtain ⟨hpl, hpv⟩ := hps hHd
  obtain ⟨hsl, hsd⟩ := hs ⟨fun j hj1 hj => coeffs_den fun t ht => by
      have h1 : 128 * (j - 1) + t < 128 * K * G := by
        rw [Nat.mul_assoc]; have := Nat.mul_le_mul_left 128 hj; rw [Nat.mul_sub, Nat.mul_one] at *; omega
      rw [wires_getD _ _ _ ht, Lin.val_wire, hw _ (by omega), tagInput, if_neg (by omega), if_neg (by omega),
        if_pos (by omega), show (256 + 128 * (j - 1) + t - 256) / 128 = j - 1 by omega,
        show (256 + 128 * (j - 1) + t - 256) % 128 = t by omega],
    fun j hj1 hj => by
      have := (hpv (j - 1) (by omega)).2
      rw [show j - 1 + 1 = j by omega] at this
      exact this⟩
  have hS : ghashV (ofBlock hb) K (fun j => ofBlock (xs.reverse.getD (j - 1) [])) G = ghash (ofBlock hb) (xs.map ofBlock) := by
    have e1 : (fun j => ofBlock (xs.reverse.getD (j - 1) [])) = fun j => (xs.map ofBlock).reverse.getD (j - 1) 0 :=
      funext fun j => ofBlock_rev_getD xs (j - 1)
    rw [e1]
    exact ghashV_eq_ghash _ _ _ _ hH hK (fun x hx => by
      obtain ⟨b, _, rfl⟩ := List.mem_map.mp hx; exact PqTlsn.Spec.Gcm.ofBlock_lt _) (by simpa using hlen)
  have hcl : (coeffs s).length = 128 := coeffs_length s
  have hx : (xorL (coeffs s) (wires 128 128)).getD i (Lin.const false) =
      ((coeffs s).getD i (Lin.const false)).add ((wires 128 128).getD i (Lin.const false)) := by
    rw [xorL, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD,
      List.getElem?_zipWith, List.getElem?_eq_getElem (show i < (coeffs s).length by omega),
      List.getElem?_eq_getElem (show i < (wires 128 128).length by simp; omega)]
    rfl
  rw [hx, Lin.val_add, wires_getD _ _ _ hi, Lin.val_wire, hw _ (by omega), tagInput, if_neg (by omega), if_pos (by omega),
    Nat.add_sub_cancel_left]
  have hc : ((coeffs s).getD i (Lin.const false)).val w = byteBit (toBlock (ghash (ofBlock hb) (xs.map ofBlock))) i := by
    simp only [coeffs, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hi, Option.map_some,
      Option.getD_some]
    rw [← List.getD_eq_getElem?_getD, hsd _ (by omega), hS, byteBit, PqTlsn.Spec.Gcm.toBlock_bit _ _ _ (by omega) (by omega)]
  rw [hc, byteBit_xor, byteBit]
  congr 2
  rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_zipWith,
    List.getElem?_eq_getElem (show i / 8 < (toBlock _).length by rw [PqTlsn.Spec.Gcm.toBlock_length]; omega),
    List.getElem?_eq_getElem (show i / 8 < e.length by omega)]
  rfl

/-- **The emitted `gcm_tag_k{K}_g{G}` program.** Evaluating `tagProg K G` on `H` (`hb`), `E_K(J0)`
(`e`, 16 bytes) and `K G` slots holding the 16-byte blocks `xs` reversed, output `i < 128` is bit `i`
of `toBlock (GHASH_H(xs)) ⊕ E_K(J0)` (GHASH as SP 800-38D Algorithm 2's left fold). With
`hb = hashKey key`, `e = CIPH_K(counterBlock iv 1)` and `xs = ghashBlocks A C` this is
`PqTlsn.Spec.Gcm.tag key iv A C` (`gcm_tag_is_sp800_38d`). -/
theorem gcm_tag_eval (K G : Nat) (hK : 1 ≤ K) (hb e : List UInt8) (he : e.length = 16) (xs : List (List UInt8))
    (hlen : xs.length ≤ K * G) :
    ∀ i, i < 128 → ((tagProg K G).outputs.getD i (Lin.const false)).val ((tagProg K G).eval (tagInput K G hb e xs)) =
      byteBit (List.zipWith (· ^^^ ·) (toBlock (ghash (ofBlock hb) (xs.map ofBlock))) e) i := by
  have hwf := tagProg_wf K G hK
  have hin : ∀ t, t < 256 + 128 * K * G → (tagProg K G).eval (tagInput K G hb e xs) t = tagInput K G hb e xs t :=
    fun t ht => (tagProg K G).eval_input hwf _ t ht
  have h := PSound.program (tagP_sound K G hK hb e he xs hlen) (256 + 128 * K * G) id
    ((tagProg K G).eval (tagInput K G hb e xs)) ((tagProg K G).eval_sat hwf _) hin
  have ho : (tagProg K G).outputs = ((tagP K G).run (256 + 128 * K * G)).val := rfl
  rw [ho]
  exact h

/-- The bytes `gcm_tag_eval` names are SP 800-38D's tag when `H`, `E_K(J0)` and the blocks are the
record's. -/
theorem gcm_tag_is_sp800_38d (key iv a c : List UInt8) :
    List.zipWith (· ^^^ ·) (toBlock (ghash (ofBlock (PqTlsn.Spec.Gcm.hashKey key)) ((PqTlsn.Spec.Gcm.ghashBlocks a c).map ofBlock)))
      (PqTlsn.Spec.Gcm.ciph key (PqTlsn.Spec.Gcm.counterBlock iv 1)) = PqTlsn.Spec.Gcm.tag key iv a c := by
  apply List.ext_getElem (by simp [PqTlsn.Spec.Gcm.toBlock_length, PqTlsn.Spec.Gcm.ciph_length, PqTlsn.Spec.Gcm.tag_length])
  intro j h1 h2
  have hj : j < 16 := by simpa [PqTlsn.Spec.Gcm.tag_length] using h2
  have := PqTlsn.Spec.Gcm.tag_getD key iv a c j hj
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h2, Option.getD_some] at this
  rw [this, List.getElem_zipWith]
  simp [List.getD_eq_getElem?_getD, PqTlsn.Spec.Gcm.toBlock_length, PqTlsn.Spec.Gcm.ciph_length, hj]

end PqTlsn.Circuit.GcmCheck
