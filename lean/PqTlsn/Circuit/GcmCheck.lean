import PqTlsn.Circuit.Prog
import PqTlsn.Circuit.Gf128
import PqTlsn.Circuit.Aes
import PqTlsn.Circuit.RespCheck
import PqTlsn.Spec.Gcm
import PqTlsn.Spec.Gf128Alg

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

/-- `acc ⊕ Σ_(r ≤ n) c_(K g + r) · H^r` for group `g`. -/
def innerP (K g : Nat) : Nat → List Lin → PB (List Lin)
  | 0, acc => pure acc
  | r + 1, acc => do
    let t ← callP "gf128_mul" mulC (coeffs (slotIn K (K * g + r + 1)) ++ pwIn (r + 1))
    innerP K g r (xorL acc t)

def zero128 : List Lin := List.replicate 128 (Lin.const false)

/-- Horner in `H^K` over groups `g - 1, .., 0`, from `acc`. -/
def hornerP (K : Nat) : Nat → List Lin → PB (List Lin)
  | 0, acc => pure acc
  | g + 1, acc => do
    let m ← callP "gf128_mul" mulC (acc ++ pwIn K)
    let inn ← innerP K g K zero128
    hornerP K g (xorL m inn)

/-- `Σ_(j ≤ K G) c_j H^j`. -/
def ghashP (K : Nat) : Nat → PB (List Lin)
  | 0 => pure zero128
  | G + 1 => do
    let top ← innerP K G K zero128
    hornerP K G top

def recordP (K G : Nat) : PB (List Lin) := do
  let b := pubBase K
  let rk := wires 0 1408
  let iv := wires 1408 96
  let seq := wires b 64
  let nonce := (List.range 96).map fun t => if t < 32 then iv.getD t (Lin.const false)
    else (iv.getD t (Lin.const false)).add (seq.getD (t - 32) (Lin.const false))
  let ej0 ← callP "aes128_cipher" cipherC (rk ++ nonce ++ constBits [0, 0, 0, 1])
  let ks ← callP "aes128_cipher" cipherC (rk ++ nonce ++ wires (b + 64) 32)
  let s ← ghashP K G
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

/-- One `gf128_mul` call on forms denoting `A` and `B` gives `A • B`. -/
theorem mulCall (a b : List Lin) (A B : Nat) (hA : A < 2 ^ 128) (hB : B < 2 ^ 128) :
    PSound (callP "gf128_mul" mulC (a ++ b)) fun w outs => a.length = 128 → DenC w a A → DenC w b B →
      outs.length = 128 ∧ DenC w outs (gmul A B) := by
  refine (callP_spec _ _ _).mono fun w outs h ha hda hdb => ⟨h.1.trans mulC_outputs, fun c hc => ?_⟩
  rw [h.2 (PqTlsn.Circuit.Gf128.mulInput A B) (fun i hi => ?_) c]
  · exact PqTlsn.Circuit.Gf128.gf128_circuit_eval A B hA hB c hc
  · rw [mulC_inputs] at hi
    simp only [PqTlsn.Circuit.Gf128.mulInput]
    by_cases h1 : i < 128
    · simp only [h1, ite_true]; rw [getD_app_left _ _ _ _ (by omega), hda i h1]
    · simp only [h1, ite_false]; rw [show i = a.length + (i - 128) by omega, getD_app_right, hdb _ (by omega)]
      simp [ha]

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
      simp [stateOf, hl, show (i - 1408) / 8 < 16 by omega, show (1408 + (i - 1408)) % 8 = (i - 1408) % 8 by omega]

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

theorem pfresh_innerP (K G g : Nat) (hg : g < G) :
    ∀ n, n ≤ K → ∀ (acc : List Lin) (k : Nat), recIn K G ≤ k → AllBelow k acc →
      PFresh (innerP K g n acc) k fun m o => AllBelow m o
  | 0, _, acc, k, _, ha => PFresh.pure _ fun _ hm => ha.mono hm
  | r + 1, hn, acc, k, hk, ha => by
    unfold innerP
    have hs : K * g + r + 1 ≤ K * G := by
      have := Nat.mul_le_mul_left K (show g + 1 ≤ G by omega); rw [Nat.mul_add, Nat.mul_one] at this; omega
    refine PFresh.bind (pfresh_callP _ _ ((allBelow_coeffs (allBelow_slot K G _ k (by omega) hs hk)).append
      (allBelow_pw K G _ k (by omega) hn hk))) fun t m hkm ht => ?_
    exact pfresh_innerP K G g hg r (by omega) _ m (by omega) (allBelow_xorL (ha.mono hkm) ht)

theorem pfresh_hornerP (K G : Nat) (hK : 1 ≤ K) :
    ∀ g, g ≤ G → ∀ (acc : List Lin) (k : Nat), recIn K G ≤ k → AllBelow k acc →
      PFresh (hornerP K g acc) k fun m o => AllBelow m o
  | 0, _, acc, k, _, ha => PFresh.pure _ fun _ hm => ha.mono hm
  | g + 1, hg, acc, k, hk, ha => by
    unfold hornerP
    refine PFresh.bind (pfresh_callP _ _ (ha.append (allBelow_pw K G K k hK (Nat.le_refl _) hk))) fun mm m hkm hmm => ?_
    refine PFresh.bind (pfresh_innerP K G g (by omega) K (Nat.le_refl _) zero128 m (by omega) (allBelow_replicate _ _))
      fun inn m' hmm' hinn => ?_
    exact pfresh_hornerP K G hK g (by omega) _ m' (by omega) (allBelow_xorL (hmm.mono hmm') hinn)

theorem pfresh_ghashP (K G k : Nat) (hK : 1 ≤ K) (hk : recIn K G ≤ k) : PFresh (ghashP K G) k fun m o => AllBelow m o := by
  cases G with
  | zero => exact PFresh.pure _ fun _ _ => allBelow_replicate _ _
  | succ G =>
    unfold ghashP
    refine PFresh.bind (pfresh_innerP K (G + 1) G (by omega) K (Nat.le_refl _) zero128 k hk (allBelow_replicate _ _))
      fun top m hkm htop => ?_
    exact pfresh_hornerP K (G + 1) hK G (by omega) top m (by omega) htop

theorem allBelow_getD_cons_take_drop {k : Nat} {t : List Lin} (ht : AllBelow k t) (a b : Nat) :
    AllBelow k ((t.drop a).take b) := fun x hx => ht x (List.mem_of_mem_drop (List.mem_of_mem_take hx))

theorem pfresh_recordP (K G : Nat) (hK : 2 ≤ K) (hG : 1 ≤ G) : PFresh (recordP K G) (recIn K G) fun n o => AllBelow n o := by
  have hN := Nat.le_refl (recIn K G)
  have hkg : 2 ≤ K * G := Nat.le_trans hK (Nat.le_mul_of_pos_right K hG)
  have hnonce : AllBelow (recIn K G) ((List.range 96).map fun t => if t < 32 then (wires 1408 96).getD t (Lin.const false)
      else ((wires 1408 96).getD t (Lin.const false)).add ((wires (pubBase K) 64).getD (t - 32) (Lin.const false))) := by
    intro x hx
    simp only [List.mem_map, List.mem_range] at hx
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
  refine PFresh.bind (pfresh_ghashP K G n₂ (by omega) (by omega)) fun s n₃ h₃ hs => ?_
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

end PqTlsn.Circuit.GcmCheck
