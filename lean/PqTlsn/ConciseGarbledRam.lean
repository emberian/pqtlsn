/-!
# `PqTlsn.ConciseGarbledRam` — Zero-expansion Concise Garbled RAM over `ChaCha20` `SATS_0`

Formal mechanization of the core algebraic, semantic, soundness, and communication-complexity
invariants of `crates/pqtlsn-mpc/src/gram.rs`:

1. **Zero-Expansion `SATS_0` Encoding (`sats0_chacha_share_is_concise_gram_encoding`):**
   When `C_tls = M_plain ^^^ (K_P ^^^ K_N)` under `ChaCha20-Poly1305` `SATS_0` keystream shares,
   `(C_tls ^^^ K_P) ^^^ K_N = M_plain`, so Prover's masked words `M_P = C_tls ^^^ K_P` and Notary's
   mask words `K_N` already form a zero-expansion Concise Garbled RAM encoding (`0` upfront
   wire-label blowup). Also proves two-sided PRF unmasking (`concise_table_unmask_eq`) and 2-party
   DPF unit-vector inner product recovery (`dpf_inner_product_eq_table`).
2. **Adaptive RAM Observational Equivalence (`concise_gram_overlay_read_write_correct`):**
   Across any `Q`-step adaptive RAM program (reads, writes, and conditional writes whose future
   addresses and values depend arbitrarily on prior read outputs), the zero-expansion `SATS_0`
   initial table plus last-write-wins ephemeral write overlay is observationally identical to
   `IdealRam`. Also proves right-to-left deduplication of sorted `Garbled Merge` runs preserves
   every address lookup (`sorted_overlay_dedup_preserves_lookup`).
3. **`triGRAM` Active Label-MAC Soundness (`trigram_mac_forgery_bound`):**
   Proves the `triGRAM` doubly-authenticated wire invariant across Free-XOR, Authenticated Buffer,
   Authenticated Join, and the 2-Join AND gate identity, then proves that any fixed forgery
   attempting to flip a revealed control bit forces the unique hidden MAC key `mu = X1 ^^^ X1'`,
   passing for **exactly `1`** out of `2^lam` uniform keys (`2^-lambda` forgery probability).
4. **Sublinear Communication Bound (`sublinear_comm_bound`):**
   Proves `2 * M + c * Q * logN * lam < lam * M + Q * logN * logN * lam` (`Concise GRAM` vs
   `epiGRAM`) and `c * Q * logN * lam < 2 * M + c * Q * logN * lam` (zero-copy `SATS_0` handoff),
   including exact `64x` initial memory reduction at `lam = 128` and concrete instantiation for
   `N = 65536, Q = 16, logN = 16, lam = 128`.
-/

namespace PqTlsn.ConciseGarbledRam

set_option autoImplicit false

/-! ## 1. Zero-expansion `ChaCha20` `SATS_0` initial table encoding -/

/-- Single-word zero-expansion `SATS_0` `ChaCha20` share identity (`BitVec 64`):
if `cTls = mPlain ^^^ (kP ^^^ kN)`, then `(cTls ^^^ kP) ^^^ kN = mPlain`. -/
theorem sats0_chacha_share_is_concise_gram_encoding
    (mPlain cTls kP kN : BitVec 64)
    (hct : cTls = mPlain ^^^ (kP ^^^ kN)) :
    (cTls ^^^ kP) ^^^ kN = mPlain := by
  subst hct
  apply BitVec.eq_of_getLsbD_eq
  intro b _
  simp only [BitVec.getLsbD_xor]
  cases mPlain.getLsbD b <;> cases kP.getLsbD b <;> cases kN.getLsbD b <;> rfl

/-- Array-wide lift of `sats0_chacha_share_is_concise_gram_encoding` over `N` 64-bit words. -/
theorem sats0_chacha_array_is_concise_gram_encoding {N : Nat}
    (mPlain cTls kP kN : Fin N → BitVec 64)
    (hct : ∀ i : Fin N, cTls i = mPlain i ^^^ (kP i ^^^ kN i)) :
    ∀ i : Fin N, (cTls i ^^^ kP i) ^^^ kN i = mPlain i :=
  fun i => sats0_chacha_share_is_concise_gram_encoding (mPlain i) (cTls i) (kP i) (kN i) (hct i)

/-- Two-sided PRF-masked Concise GRAM table unmasking (`ePrint 2026/3133`):
exchanging `tP = mP ^^^ fP` and `tN = kN ^^^ fN` at 1x plaintext width (`2 * M` bits) and unmasking
only queried index `i` recovers `mPlain i` with zero `lambda * M` wire-label expansion. -/
theorem concise_table_unmask_eq {N : Nat}
    (mPlain mP kN fP fN : Fin N → BitVec 64)
    (hshare : ∀ i : Fin N, mP i ^^^ kN i = mPlain i)
    (i : Fin N) :
    (((mP i ^^^ fP i) ^^^ (kN i ^^^ fN i)) ^^^ fP i) ^^^ fN i = mPlain i := by
  have hre :
      (((mP i ^^^ fP i) ^^^ (kN i ^^^ fN i)) ^^^ fP i) ^^^ fN i = mP i ^^^ kN i := by
    apply BitVec.eq_of_getLsbD_eq
    intro b hb
    simp only [BitVec.getLsbD_xor]
    cases (mP i).getLsbD b <;> cases (fP i).getLsbD b <;>
      cases (kN i).getLsbD b <;> cases (fN i).getLsbD b <;> rfl
  rw [hre, hshare i]

/-- XOR fold over a list of 64-bit words. -/
def xorList : List (BitVec 64) → BitVec 64
  | [] => 0
  | x :: xs => x ^^^ xorList xs

theorem xorList_zip_xor : ∀ (xs ys : List (BitVec 64)), xs.length = ys.length →
    xorList xs ^^^ xorList ys = xorList (List.zipWith (· ^^^ ·) xs ys)
  | [], [], _ => by simp [xorList]
  | x :: xs, y :: ys, h => by
    simp only [List.length_cons, Nat.succ.injEq] at h
    simp only [xorList, List.zipWith_cons_cons]
    rw [← xorList_zip_xor xs ys h]
    apply BitVec.eq_of_getLsbD_eq
    intro b _
    simp only [BitVec.getLsbD_xor]
    cases x.getLsbD b <;> cases (xorList xs).getLsbD b <;>
      cases y.getLsbD b <;> cases (xorList ys).getLsbD b <;> rfl

theorem bv_getLsbD_zero {w : Nat} (b : Nat) : (0 : BitVec w).getLsbD b = false := by
  show (0#w).getLsbD b = false
  exact BitVec.getLsbD_zero

theorem bv_zero_xor {w : Nat} (x : BitVec w) : (0 : BitVec w) ^^^ x = x := by
  apply BitVec.eq_of_getLsbD_eq
  intro b _
  simp only [BitVec.getLsbD_xor, bv_getLsbD_zero, Bool.false_xor]

theorem bv_xor_zero {w : Nat} (x : BitVec w) : x ^^^ (0 : BitVec w) = x := by
  apply BitVec.eq_of_getLsbD_eq
  intro b _
  simp only [BitVec.getLsbD_xor, bv_getLsbD_zero, Bool.xor_false]

theorem xorList_map_if_eq {α : Type} [DecidableEq α] (table : α → BitVec 64) (idx : α) :
    ∀ (l : List α), l.Nodup → idx ∈ l →
      xorList (l.map fun j => if j = idx then table j else 0) = table idx
  | [], _, hmem => by cases hmem
  | x :: xs, hnd, hmem => by
    have ⟨hx_not_in, hnd_xs⟩ := List.nodup_cons.mp hnd
    simp only [List.map_cons, xorList]
    by_cases hxi : x = idx
    · subst hxi
      simp only [↓reduceIte]
      have hzero : ∀ l' : List α, x ∉ l' → xorList (l'.map fun j => if j = x then table j else 0) = 0 := by
        intro l' hnin
        induction l' with
        | nil => rfl
        | cons y ys ih =>
          have hne : y ≠ x := fun h => hnin (h ▸ List.mem_cons_self)
          have hnin' : x ∉ ys := fun h => hnin (List.mem_cons_of_mem y h)
          simp only [List.map_cons, xorList, hne, ↓reduceIte, bv_zero_xor]
          exact ih hnin'
      rw [hzero xs hx_not_in, bv_xor_zero]
    · simp only [hxi, ↓reduceIte, bv_zero_xor]
      have hmem_xs : idx ∈ xs := by
        cases hmem with
        | head => exact absurd rfl hxi
        | tail _ hm => exact hm
      exact xorList_map_if_eq table idx xs hnd_xs hmem_xs

/-- 2-party DPF unit-vector inner product recovery: if `t0 j ^^ t1 j = decide (j = idx)` for all
`j : Fin N`, then XORing the two parties' local inner products with `table` recovers `table idx`. -/
theorem dpf_inner_product_eq_table {N : Nat}
    (table : Fin N → BitVec 64) (t0 t1 : Fin N → Bool) (idx : Fin N)
    (hdpf : ∀ j : Fin N, (t0 j ^^ t1 j) = decide (j = idx)) :
    xorList ((List.finRange N).map fun j => if t0 j then table j else 0) ^^^
    xorList ((List.finRange N).map fun j => if t1 j then table j else 0) = table idx := by
  rw [xorList_zip_xor _ _ (by simp)]
  have hzip : ∀ (l : List (Fin N)),
      List.zipWith (· ^^^ ·)
        (l.map fun j => if t0 j then table j else 0)
        (l.map fun j => if t1 j then table j else 0) =
      l.map (fun j => if j = idx then table j else 0) := by
    intro l
    induction l with
    | nil => rfl
    | cons j js ih =>
      simp only [List.map_cons, List.zipWith_cons_cons, ih]
      congr 1
      have hj := hdpf j
      by_cases heq : j = idx
      · subst heq
        simp only [decide_true, ↓reduceIte] at hj ⊢
        cases h0 : t0 j <;> cases h1 : t1 j <;> simp [h0, h1] at hj ⊢
      · simp only [heq, decide_false, ↓reduceIte] at hj ⊢
        cases h0 : t0 j <;> cases h1 : t1 j <;> simp [h0, h1] at hj ⊢
  rw [hzip]
  exact xorList_map_if_eq table idx (List.finRange N) (List.nodup_finRange N) (List.mem_finRange idx)

/-! ## 2. Observational equivalence of zero-expansion `SATS_0` + overlay with `IdealRam` -/

/-- Ideal random-access memory holding `N` 64-bit words. -/
abbrev IdealRam (N : Nat) := Fin N → BitVec 64

def IdealRam.read {N : Nat} (mem : IdealRam N) (addr : Fin N) : BitVec 64 := mem addr

def IdealRam.write {N : Nat} (mem : IdealRam N) (addr : Fin N) (val : BitVec 64) : IdealRam N :=
  fun i => if i = addr then val else mem i

/-- A single RAM operation emitted by an adaptive program. -/
inductive RamOp (N : Nat) where
  | read (addr : Fin N)
  | write (addr : Fin N) (val : BitVec 64)
  | condWrite (addr : Fin N) (val : BitVec 64) (active : Bool)

/-- An adaptive RAM program over private state `S`: step `q` chooses the operation from `S`
and updates `S` using the word returned by the RAM (allowing pointer-chasing, binary search,
and arbitrary data-dependent control flow). -/
structure AdaptiveProgram (N : Nat) (S : Type) where
  chooseOp : S → RamOp N
  nextState : S → BitVec 64 → S

/-- Execute one step on `IdealRam`. -/
def IdealRam.step {N : Nat} {S : Type} (prog : AdaptiveProgram N S)
    (mem : IdealRam N) (st : S) : IdealRam N × S × BitVec 64 :=
  match prog.chooseOp st with
  | .read addr =>
    let w := mem.read addr
    (mem, prog.nextState st w, w)
  | .write addr val =>
    let mem' := mem.write addr val
    (mem', prog.nextState st val, val)
  | .condWrite addr val active =>
    let mem' := if active then mem.write addr val else mem
    let out := mem'.read addr
    (mem', prog.nextState st out, out)

/-- Run `Q` adaptive steps on `IdealRam`, returning final memory, final state, and read trace. -/
def IdealRam.run {N : Nat} {S : Type} (prog : AdaptiveProgram N S) :
    Nat → IdealRam N → S → IdealRam N × S × List (BitVec 64)
  | 0, mem, st => (mem, st, [])
  | q + 1, mem, st =>
    let (mem1, st1, w) := IdealRam.step prog mem st
    let (memF, stF, trace) := IdealRam.run prog q mem1 st1
    (memF, stF, w :: trace)

/-- Ephemeral write-overlay state paired with immutable zero-expansion `SATS_0` shares `(mP, kN)`. -/
structure ConciseGramState (N : Nat) where
  mP : Fin N → BitVec 64
  kN : Fin N → BitVec 64
  /-- Ephemeral write log (newest entries at the head, implementing last-write-wins). -/
  overlay : List (Bool × Fin N × BitVec 64)

/-- Last-write-wins lookup in the ephemeral write overlay. -/
def overlayLookup {N : Nat} (addr : Fin N) : List (Bool × Fin N × BitVec 64) → Option (BitVec 64)
  | [] => none
  | (active, a, v) :: rest =>
    if active && decide (a = addr) then some v else overlayLookup addr rest

/-- Concise GRAM read: check last-write-wins overlay first; fall back to `mP addr ^^^ kN addr`. -/
def ConciseGramState.read {N : Nat} (g : ConciseGramState N) (addr : Fin N) : BitVec 64 :=
  match overlayLookup addr g.overlay with
  | some v => v
  | none => g.mP addr ^^^ g.kN addr

/-- Concise GRAM conditional write: prepend to ephemeral overlay without mutating `(mP, kN)`. -/
def ConciseGramState.condWrite {N : Nat} (g : ConciseGramState N)
    (addr : Fin N) (val : BitVec 64) (active : Bool) : ConciseGramState N :=
  { g with overlay := (active, addr, val) :: g.overlay }

/-- Execute one step of `prog` on `ConciseGramState`. -/
def ConciseGramState.step {N : Nat} {S : Type} (prog : AdaptiveProgram N S)
    (g : ConciseGramState N) (st : S) : ConciseGramState N × S × BitVec 64 :=
  match prog.chooseOp st with
  | .read addr =>
    let w := g.read addr
    (g, prog.nextState st w, w)
  | .write addr val =>
    let g' := g.condWrite addr val true
    (g', prog.nextState st val, val)
  | .condWrite addr val active =>
    let g' := g.condWrite addr val active
    let out := g'.read addr
    (g', prog.nextState st out, out)

/-- Run `Q` adaptive steps on `ConciseGramState`. -/
def ConciseGramState.run {N : Nat} {S : Type} (prog : AdaptiveProgram N S) :
    Nat → ConciseGramState N → S → ConciseGramState N × S × List (BitVec 64)
  | 0, g, st => (g, st, [])
  | q + 1, g, st =>
    let (g1, st1, w) := ConciseGramState.step prog g st
    let (gF, stF, trace) := ConciseGramState.run prog q g1 st1
    (gF, stF, w :: trace)

/-- Pointwise observational invariant relating `ConciseGramState` to `IdealRam`. -/
def RamEquiv {N : Nat} (g : ConciseGramState N) (mem : IdealRam N) : Prop :=
  ∀ i : Fin N, g.read i = mem.read i

theorem concise_gram_condWrite_equiv {N : Nat} (g : ConciseGramState N) (mem : IdealRam N)
    (heq : RamEquiv g mem) (addr : Fin N) (val : BitVec 64) (active : Bool) :
    RamEquiv (g.condWrite addr val active) (if active then mem.write addr val else mem) := by
  intro i
  cases active
  · simp only [ConciseGramState.read, ConciseGramState.condWrite, overlayLookup, Bool.false_and,
      Bool.false_eq_true, ↓reduceIte]
    exact heq i
  · simp only [ConciseGramState.read, ConciseGramState.condWrite, overlayLookup, Bool.true_and,
      ↓reduceIte, IdealRam.read, IdealRam.write]
    by_cases h : addr = i
    · subst h; simp
    · have h' : i ≠ addr := Ne.symm h
      simp only [h, decide_false, Bool.false_eq_true, ↓reduceIte, h']
      exact heq i

theorem concise_gram_step_equiv {N : Nat} {S : Type} (prog : AdaptiveProgram N S)
    (g : ConciseGramState N) (mem : IdealRam N) (st : S) (heq : RamEquiv g mem) :
    let (g', stG, wG) := ConciseGramState.step prog g st
    let (mem', stI, wI) := IdealRam.step prog mem st
    RamEquiv g' mem' ∧ stG = stI ∧ wG = wI := by
  simp only [ConciseGramState.step, IdealRam.step]
  cases hop : prog.chooseOp st with
  | read addr =>
    simp only
    have hr : g.read addr = mem.read addr := heq addr
    exact ⟨heq, by rw [hr], hr⟩
  | write addr val =>
    have hw := concise_gram_condWrite_equiv g mem heq addr val true
    simp only [↓reduceIte] at hw
    exact ⟨hw, rfl, rfl⟩
  | condWrite addr val active =>
    simp only
    have hw := concise_gram_condWrite_equiv g mem heq addr val active
    have hr := hw addr
    exact ⟨hw, by rw [hr], hr⟩

/-- Main RAM correctness theorem: for ANY `Q`-step adaptive program `prog`, `ConciseGramState`
initialized from zero-expansion `SATS_0` `ChaCha20` shares `(cTls ^^^ kP, kN)` (with empty
overlay) is observationally identical to `IdealRam` initialized from `mPlain` — producing the
exact same final state, read trace, and memory contents at every index `i : Fin N`. -/
theorem concise_gram_overlay_read_write_correct {N : Nat} {S : Type}
    (prog : AdaptiveProgram N S) (Q : Nat) (st0 : S)
    (mPlain cTls kP kN : Fin N → BitVec 64)
    (hct : ∀ i : Fin N, cTls i = mPlain i ^^^ (kP i ^^^ kN i)) :
    let g0 : ConciseGramState N := { mP := fun i => cTls i ^^^ kP i, kN := kN, overlay := [] }
    let (gF, stG, trG) := ConciseGramState.run prog Q g0 st0
    let (memF, stI, trI) := IdealRam.run prog Q mPlain st0
    RamEquiv gF memF ∧ stG = stI ∧ trG = trI := by
  have hinit : RamEquiv ({ mP := fun i => cTls i ^^^ kP i, kN := kN, overlay := [] } : ConciseGramState N) mPlain := by
    intro i
    simp only [ConciseGramState.read, overlayLookup, IdealRam.read]
    exact sats0_chacha_share_is_concise_gram_encoding (mPlain i) (cTls i) (kP i) (kN i) (hct i)
  suffices hgen : ∀ (q : Nat) (g : ConciseGramState N) (mem : IdealRam N) (st : S),
      RamEquiv g mem →
      let (gF, stG, trG) := ConciseGramState.run prog q g st
      let (memF, stI, trI) := IdealRam.run prog q mem st
      RamEquiv gF memF ∧ stG = stI ∧ trG = trI by
    exact hgen Q _ mPlain st0 hinit
  intro q
  induction q with
  | zero =>
    intro g mem st heq
    exact ⟨heq, rfl, rfl⟩
  | succ k ih =>
    intro g mem st heq
    have hs := concise_gram_step_equiv prog g mem st heq
    dsimp only [ConciseGramState.run, IdealRam.run] at hs ⊢
    rcases hs with ⟨heq1, hst1, hw1⟩
    rw [hst1, hw1]
    have hrest := ih (ConciseGramState.step prog g st).1 (IdealRam.step prog mem st).1
      (IdealRam.step prog mem st).2.1 heq1
    rcases hrest with ⟨heqF, hstF, htrF⟩
    exact ⟨heqF, hstF, by rw [htrF]⟩

/-! ### Sorted `Garbled Merge` right-to-left last-write-wins deduplication correctness -/

/-- Entry in a sorted `(addr, epoch)` run inside `WriteOverlay` (highest epoch appears last within
any contiguous block of identical addresses). -/
structure SortedOverlayEntry (N : Nat) where
  valid : Bool
  addr : Fin N
  val : BitVec 64

/-- Lookup in a chronological ascending-epoch run: the rightmost valid match wins. -/
def runLookup {N : Nat} (target : Fin N) : List (SortedOverlayEntry N) → Option (BitVec 64)
  | [] => none
  | e :: rest =>
    match runLookup target rest with
    | some v => some v
    | none => if e.valid && decide (e.addr = target) then some e.val else none

/-- Right-to-left deduplication pass (exact model of `garbled_merge_runs` in `gram.rs`),
tracking `(seenValidRight, nextAddr)` from the suffix. -/
def dedupRunAux {N : Nat} : List (SortedOverlayEntry N) → List (SortedOverlayEntry N) × Bool × Option (Fin N)
  | [] => ([], false, none)
  | e :: rest =>
    let (rest', seenRight, nextAddr) := dedupRunAux rest
    let sameAddr := match nextAddr with | some a => decide (e.addr = a) | none => false
    let activeRight := sameAddr && seenRight
    let keptValid := e.valid && !activeRight
    let seenNow := activeRight || e.valid
    ({ e with valid := keptValid } :: rest', seenNow, some e.addr)

def dedupRun {N : Nat} (l : List (SortedOverlayEntry N)) : List (SortedOverlayEntry N) :=
  (dedupRunAux l).1

/-- Contiguity invariant of a sorted run: if `e.addr` differs from the immediate next element's
address, then `e.addr` does not occur anywhere later in the run. -/
def AddrContiguous {N : Nat} : List (SortedOverlayEntry N) → Prop
  | [] => True
  | [_] => True
  | e1 :: e2 :: rest =>
    (e1.addr ≠ e2.addr → ∀ x ∈ rest, x.addr ≠ e1.addr) ∧ AddrContiguous (e2 :: rest)

theorem dedupRunAux_head_addr {N : Nat} : ∀ l : List (SortedOverlayEntry N),
    (dedupRunAux l).2.2 = l.head?.map (·.addr)
  | [] => rfl
  | _ :: _ => rfl

theorem runLookup_none_of_not_mem {N : Nat} (target : Fin N) :
    ∀ l : List (SortedOverlayEntry N), (∀ x ∈ l, x.addr ≠ target) → runLookup target l = none
  | [], _ => rfl
  | e :: rest, h => by
    have he : e.addr ≠ target := h e List.mem_cons_self
    have hrest := runLookup_none_of_not_mem target rest (fun x hx => h x (List.mem_cons_of_mem e hx))
    simp [runLookup, hrest, he]

theorem runLookup_cons {N : Nat} (target : Fin N) (e : SortedOverlayEntry N) (rest : List (SortedOverlayEntry N)) :
    runLookup target (e :: rest) =
      match runLookup target rest with
      | some v => some v
      | none => if e.valid && decide (e.addr = target) then some e.val else none := rfl

theorem dedupRunAux_cons {N : Nat} (e : SortedOverlayEntry N) (rest : List (SortedOverlayEntry N)) :
    dedupRunAux (e :: rest) =
      let (rest', seenRight, nextAddr) := dedupRunAux rest
      let sameAddr := match nextAddr with | some a => decide (e.addr = a) | none => false
      let activeRight := sameAddr && seenRight
      let keptValid := e.valid && !activeRight
      let seenNow := activeRight || e.valid
      ({ e with valid := keptValid } :: rest', seenNow, some e.addr) := rfl

theorem dedupRunAux_seen_iff {N : Nat} : ∀ (l : List (SortedOverlayEntry N)), AddrContiguous l →
    match l with
    | [] => (dedupRunAux l).2.1 = false
    | e :: _ => (dedupRunAux l).2.1 = (runLookup e.addr l).isSome
  | [], _ => rfl
  | [e], _ => by
    cases h : e.valid <;> simp [dedupRunAux, runLookup, h]
  | e1 :: e2 :: rest, ⟨hsep, hcont⟩ => by
    have ih := dedupRunAux_seen_iff (e2 :: rest) hcont
    dsimp only at ih ⊢
    rw [dedupRunAux_cons e1 (e2 :: rest), runLookup_cons e1.addr e1 (e2 :: rest)]
    dsimp only
    rw [dedupRunAux_head_addr (e2 :: rest)]
    simp only [List.head?_cons, Option.map_some, decide_true, Bool.and_true]
    by_cases h12 : e1.addr = e2.addr
    · simp only [h12, ih]
      cases hrl : runLookup e2.addr (e2 :: rest) with
      | none => cases e1.valid <;> simp
      | some v => simp
    · have hnone : runLookup e1.addr (e2 :: rest) = none := by
        apply runLookup_none_of_not_mem
        intro x hx
        cases hx with
        | head => exact Ne.symm h12
        | tail _ hxr => exact hsep h12 x hxr
      rw [hnone]
      cases e1.valid <;> simp [h12]

/-- Merging and deduplicating a sorted `WriteOverlay` run preserves `runLookup` identically for
every address `target : Fin N`. -/
theorem sorted_overlay_dedup_preserves_lookup {N : Nat}
    (l : List (SortedOverlayEntry N)) (hcont : AddrContiguous l) (target : Fin N) :
    runLookup target (dedupRun l) = runLookup target l := by
  induction l with
  | nil => rfl
  | cons e rest ih =>
    cases rest with
    | nil =>
      simp [dedupRun, dedupRunAux, runLookup]
    | cons e2 rest2 =>
      rcases hcont with ⟨hsep, hcont2⟩
      have hih := ih hcont2
      have hseen := dedupRunAux_seen_iff (e2 :: rest2) hcont2
      dsimp only at hseen
      unfold dedupRun at hih ⊢
      rw [dedupRunAux_cons e (e2 :: rest2)]
      dsimp only
      rw [runLookup_cons target _ (dedupRunAux (e2 :: rest2)).1, runLookup_cons target e (e2 :: rest2)]
      rw [dedupRunAux_head_addr (e2 :: rest2)]
      simp only [List.head?_cons, Option.map_some]
      rw [hih]
      cases hrl : runLookup target (e2 :: rest2) with
      | some v => rfl
      | none =>
        by_cases hte : e.addr = target
        · subst hte
          by_cases h12 : e.addr = e2.addr
          · rw [h12] at hrl
            simp [h12, hseen, hrl]
          · simp [h12]
        · simp [hte]

/-! ## 3. `triGRAM` Doubly-Authenticated Wires & Active Label-MAC Forgery Bound (`2^-lambda`) -/

/-- `triGRAM` §7.2 doubly-authenticated wire shares (`lam`-bit key & MAC, 1-bit value share). -/
structure TriShare (lam : Nat) where
  key : BitVec lam
  mac : BitVec lam
  val : Bool

def TriShare.xor {lam : Nat} (a b : TriShare lam) : TriShare lam :=
  { key := a.key ^^^ b.key, mac := a.mac ^^^ b.mac, val := a.val ^^ b.val }

/-- `triGRAM` §7.2 wire invariant: `E = G ^^^ x * (deltaG, deltaE, true)`. -/
def TriInv {lam : Nat} (deltaG deltaE : BitVec lam) (g e : TriShare lam) (x : Bool) : Prop :=
  e.key = (g.key ^^^ if x then deltaG else 0) ∧
  e.mac = (g.mac ^^^ if x then deltaE else 0) ∧
  e.val = (g.val ^^ x)

/-- `triGRAM` Lemma 2: Free-XOR preserves the doubly-authenticated wire invariant. -/
theorem trigram_free_xor_invariant {lam : Nat} (deltaG deltaE : BitVec lam)
    (g1 e1 g2 e2 : TriShare lam) (x y : Bool)
    (h1 : TriInv deltaG deltaE g1 e1 x) (h2 : TriInv deltaG deltaE g2 e2 y) :
    TriInv deltaG deltaE (g1.xor g2) (e1.xor e2) (x ^^ y) := by
  rcases h1 with ⟨hk1, hm1, hv1⟩
  rcases h2 with ⟨hk2, hm2, hv2⟩
  refine ⟨?_, ?_, ?_⟩
  · simp only [TriShare.xor, hk1, hk2]
    cases x <;> cases y <;> apply BitVec.eq_of_getLsbD_eq <;> intro b _ <;>
      simp only [Bool.false_eq_true, Bool.xor_false, Bool.xor_true, Bool.not_true, Bool.not_false,
        ↓reduceIte, BitVec.getLsbD_xor, bv_getLsbD_zero] <;>
      cases g1.key.getLsbD b <;> cases g2.key.getLsbD b <;> cases deltaG.getLsbD b <;> rfl
  · simp only [TriShare.xor, hm1, hm2]
    cases x <;> cases y <;> apply BitVec.eq_of_getLsbD_eq <;> intro b _ <;>
      simp only [Bool.false_eq_true, Bool.xor_false, Bool.xor_true, Bool.not_true, Bool.not_false,
        ↓reduceIte, BitVec.getLsbD_xor, bv_getLsbD_zero] <;>
      cases g1.mac.getLsbD b <;> cases g2.mac.getLsbD b <;> cases deltaE.getLsbD b <;> rfl
  · simp only [TriShare.xor, hv1, hv2]
    cases g1.val <;> cases g2.val <;> cases x <;> cases y <;> rfl

/-- `triGRAM` §7.2 Authenticated Buffer + Join preserves the wire invariant on both active branches. -/
theorem trigram_buffer_join_invariant {lam : Nat} (deltaG deltaE : BitVec lam)
    (gL eL gR eR padL padR : TriShare lam) (xL xR : Bool) (sel : Bool)
    (hL : TriInv deltaG deltaE gL eL xL) (hR : TriInv deltaG deltaE gR eR xR) :
    let outG := padL.xor gL
    let corr := (padL.xor gL).xor (padR.xor gR)
    let outE := if sel then padL.xor eL else (padR.xor eR).xor corr
    TriInv deltaG deltaE outG outE (if sel then xL else xR) := by
  rcases hL with ⟨hkL, hmL, hvL⟩
  rcases hR with ⟨hkR, hmR, hvR⟩
  cases sel
  · simp only [Bool.false_eq_true, ↓reduceIte, TriInv, TriShare.xor, hkR, hmR, hvR]
    refine ⟨?_, ?_, ?_⟩
    · cases xR <;> apply BitVec.eq_of_getLsbD_eq <;> intro b _ <;>
        simp only [Bool.false_eq_true, ↓reduceIte, BitVec.getLsbD_xor, bv_getLsbD_zero] <;>
        cases padL.key.getLsbD b <;> cases gL.key.getLsbD b <;>
        cases padR.key.getLsbD b <;> cases gR.key.getLsbD b <;> cases deltaG.getLsbD b <;> rfl
    · cases xR <;> apply BitVec.eq_of_getLsbD_eq <;> intro b _ <;>
        simp only [Bool.false_eq_true, ↓reduceIte, BitVec.getLsbD_xor, bv_getLsbD_zero] <;>
        cases padL.mac.getLsbD b <;> cases gL.mac.getLsbD b <;>
        cases padR.mac.getLsbD b <;> cases gR.mac.getLsbD b <;> cases deltaE.getLsbD b <;> rfl
    · cases padL.val <;> cases gL.val <;> cases padR.val <;> cases gR.val <;> cases xR <;> rfl
  · simp only [↓reduceIte, TriInv, TriShare.xor, hkL, hmL, hvL]
    refine ⟨?_, ?_, ?_⟩
    · cases xL <;> apply BitVec.eq_of_getLsbD_eq <;> intro b _ <;>
        simp only [Bool.false_eq_true, ↓reduceIte, BitVec.getLsbD_xor, bv_getLsbD_zero] <;>
        cases padL.key.getLsbD b <;> cases gL.key.getLsbD b <;> cases deltaG.getLsbD b <;> rfl
    · cases xL <;> apply BitVec.eq_of_getLsbD_eq <;> intro b _ <;>
        simp only [Bool.false_eq_true, ↓reduceIte, BitVec.getLsbD_xor, bv_getLsbD_zero] <;>
        cases padL.mac.getLsbD b <;> cases gL.mac.getLsbD b <;> cases deltaE.getLsbD b <;> rfl
    · cases padL.val <;> cases gL.val <;> cases xL <;> rfl

/-- `triGRAM` Theorem 2 2-Join authenticated AND identity:
with `e = x ^^ a` and `f = y ^^ b`, `((e && y) ^^ (f && a)) ^^ (a && b) = x && y`. -/
theorem trigram_and_identity (x y a b : Bool) :
    (((x ^^ a) && y) ^^ ((y ^^ b) && a)) ^^ (a && b) = (x && y) := by
  cases x <;> cases y <;> cases a <;> cases b <;> rfl

/-- `triGRAM` §7.2 Eq. (1) control reveal MAC check: given Evaluator's hidden key `mu : BitVec lam`,
wire share `y1 = x1 ^^^ (if x then mu else 0)`, and Garbler's message `(x1', x2')` yielding
reconstructed control bit `x'`, Evaluator checks `x1' ^^^ (if x' then mu else 0) == y1`. -/
def trigramMacCheck {lam : Nat} (mu y1 x1' : BitVec lam) (x' : Bool) : Bool :=
  (x1' ^^^ if x' then mu else 0) == y1

/-- Honest control reveal always passes for every MAC key `mu`. -/
theorem trigram_honest_accepts {lam : Nat} (mu x1 : BitVec lam) (x : Bool) :
    trigramMacCheck mu (x1 ^^^ if x then mu else 0) x1 x = true := by
  simp [trigramMacCheck]

/-- Any active forgery attempting to flip `x` to `!x` passes `trigramMacCheck` if and only if
the hidden MAC key equals the exact value `mu = x1 ^^^ x1'`. -/
theorem trigram_forgery_forces_unique_mu {lam : Nat} (mu x1 x1' : BitVec lam) (x : Bool) :
    trigramMacCheck mu (x1 ^^^ if x then mu else 0) x1' (!x) = true ↔ mu = x1 ^^^ x1' := by
  unfold trigramMacCheck
  rw [beq_iff_eq]
  cases x
  · -- x = false, !x = true: `x1' ^^^ mu = x1 ^^^ 0  <->  mu = x1 ^^^ x1'`
    simp only [Bool.not_false, Bool.false_eq_true, ↓reduceIte, bv_xor_zero]
    constructor
    · intro h
      apply BitVec.eq_of_getLsbD_eq
      intro b hb
      have hbit := congrArg (fun v => v.getLsbD b) h
      simp only [BitVec.getLsbD_xor] at hbit ⊢
      cases hmu : mu.getLsbD b <;> cases hx1 : x1.getLsbD b <;> cases hx1' : x1'.getLsbD b <;>
        rw [hmu, hx1, hx1'] at hbit <;> simp_all
    · intro h
      subst h
      apply BitVec.eq_of_getLsbD_eq
      intro b _
      simp only [BitVec.getLsbD_xor]
      cases x1.getLsbD b <;> cases x1'.getLsbD b <;> rfl
  · -- x = true, !x = false: `x1' ^^^ 0 = x1 ^^^ mu  <->  mu = x1 ^^^ x1'`
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, bv_xor_zero]
    constructor
    · intro h
      apply BitVec.eq_of_getLsbD_eq
      intro b hb
      have hbit := congrArg (fun v => v.getLsbD b) h
      simp only [BitVec.getLsbD_xor] at hbit ⊢
      cases hmu : mu.getLsbD b <;> cases hx1 : x1.getLsbD b <;> cases hx1' : x1'.getLsbD b <;>
        rw [hmu, hx1, hx1'] at hbit <;> simp_all
    · intro h
      subst h
      apply BitVec.eq_of_getLsbD_eq
      intro b _
      simp only [BitVec.getLsbD_xor]
      cases x1.getLsbD b <;> cases x1'.getLsbD b <;> rfl

/-- Exact count of matching elements in a duplicate-free list with a unique satisfying key. -/
theorem filter_unique_length {α : Type} (p : α → Bool) (k : α) :
    ∀ (l : List α), l.Nodup → k ∈ l → (∀ a, p a = true ↔ a = k) →
      (l.filter p).length = 1
  | [], _, hmem, _ => by cases hmem
  | x :: xs, hnd, hmem, huniq => by
    have ⟨hx_not_in, hnd_xs⟩ := List.nodup_cons.mp hnd
    by_cases hxk : x = k
    · subst hxk
      have hp : p x = true := (huniq x).mpr rfl
      simp only [List.filter_cons, hp, ↓reduceIte, List.length_cons]
      have hempty : ∀ l' : List α, x ∉ l' → (l'.filter p).length = 0 := by
        intro l' hnin
        induction l' with
        | nil => rfl
        | cons y ys ih =>
          have hne : y ≠ x := fun h => hnin (h ▸ List.mem_cons_self)
          have hpf : p y = false := by
            cases hpy : p y with
            | false => rfl
            | true => exact absurd ((huniq y).mp hpy) hne
          simp only [List.filter_cons, hpf, Bool.false_eq_true, ↓reduceIte]
          exact ih (fun h => hnin (List.mem_cons_of_mem y h))
      rw [hempty xs hx_not_in]
    · have hpf : p x = false := by
        cases hpx : p x with
        | false => rfl
        | true => exact absurd ((huniq x).mp hpx) hxk
      simp only [List.filter_cons, hpf, Bool.false_eq_true, ↓reduceIte]
      have hmem_xs : k ∈ xs := by
        cases hmem with
        | head => exact absurd rfl hxk
        | tail _ hm => exact hm
      exact filter_unique_length p k xs hnd_xs hmem_xs huniq

/-- Number of keys `mu ∈ [0, 2^lam)` for which a fixed forgery `(x1', !x)` passes `trigramMacCheck`. -/
def trigramForgeryKeyCount (lam : Nat) (x1 : BitVec lam) (x : Bool) (x1' : BitVec lam) : Nat :=
  ((List.finRange (2 ^ lam)).filter fun muIdx =>
    let mu : BitVec lam := BitVec.ofNat lam muIdx.val
    trigramMacCheck mu (x1 ^^^ if x then mu else 0) x1' (!x)).length

/-- Active label-MAC soundness theorem (`2^-lambda` forgery bound):
over the uniform keyspace of `2^lam` MAC keys, **exactly 1** key accepts any fixed bit-flip
forgery `(x1', !x)`, yielding exact forgery probability `1 / 2^lam = 2^-lambda`. -/
theorem trigram_mac_forgery_bound (lam : Nat) (x1 : BitVec lam) (x : Bool) (x1' : BitVec lam) :
    trigramForgeryKeyCount lam x1 x x1' = 1 ∧
    trigramForgeryKeyCount lam x1 x x1' * (2 ^ lam) = 2 ^ lam := by
  let target : Fin (2 ^ lam) := ⟨(x1 ^^^ x1').toNat, (x1 ^^^ x1').isLt⟩
  have hcount : trigramForgeryKeyCount lam x1 x x1' = 1 := by
    unfold trigramForgeryKeyCount
    apply filter_unique_length _ target (List.finRange (2 ^ lam))
      (List.nodup_finRange _) (List.mem_finRange target)
    intro muIdx
    rw [trigram_forgery_forces_unique_mu]
    constructor
    · intro h
      apply Fin.ext
      have hnat := congrArg BitVec.toNat h
      rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt muIdx.isLt] at hnat
      exact hnat
    · intro h
      subst h
      apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (x1 ^^^ x1').isLt]
  exact ⟨hcount, by rw [hcount, Nat.one_mul]⟩

/-! ## 4. Sublinear communication bound vs `epiGRAM` (`2 * M + O(Q * log N * lam)` vs `lam * M`) -/

/-- `epiGRAM` communication in bits: upfront `lam * M` wire-label memory encoding plus
`O(Q * log^2 N * lam)` per-access switches. -/
def epigramCommBits (M Q logN lam : Nat) : Nat :=
  lam * M + Q * logN * logN * lam

/-- `Concise Garbled RAM` (`ePrint 2026/3133`) communication in bits for arbitrary raw shares:
`2 * M` masked table bits (zero `lam`-factor expansion) plus `c * Q * logN * lam` query bits. -/
def conciseGramCommBits (M Q logN lam c : Nat) : Nat :=
  2 * M + c * Q * logN * lam

/-- Zero-copy `pqtlsn` `ChaCha20` `SATS_0` handoff communication in bits:
`0` initial table bits (`C_tls` already held by both parties) plus `c * Q * logN * lam` query bits. -/
def sats0ZeroCopyCommBits (Q logN lam c : Nat) : Nat :=
  c * Q * logN * lam

/-- Exact `64x` initial memory encoding reduction at `lam = 128`: `2 * M` vs `128 * M`. -/
theorem concise_init_64x_smaller_than_epigram (M : Nat) :
    2 * M * 64 = 128 * M := by omega

/-- General asymptotic/concrete dominance theorem: whenever `lam >= 4` and the sparse query phase
satisfies `c * Q * logN * lam < (lam - 2) * M`, Concise GRAM strictly beats `epiGRAM`'s `lam * M`
communication, and zero-copy `SATS_0` handoff strictly beats both (`M > 0`). -/
theorem sublinear_comm_bound (M Q logN lam c : Nat)
    (hM : M > 0) (hlam : lam ≥ 4)
    (hsparse : c * Q * logN * lam < (lam - 2) * M) :
    sats0ZeroCopyCommBits Q logN lam c < conciseGramCommBits M Q logN lam c ∧
    conciseGramCommBits M Q logN lam c < epigramCommBits M Q logN lam := by
  unfold sats0ZeroCopyCommBits conciseGramCommBits epigramCommBits
  have h1 : c * Q * logN * lam < 2 * M + c * Q * logN * lam := by omega
  have hmul : (lam - 2) * M + 2 * M = lam * M := by
    have hsplit : lam - 2 + 2 = lam := by omega
    calc
      (lam - 2) * M + 2 * M = (lam - 2 + 2) * M := (Nat.add_mul (lam - 2) 2 M).symm
      _ = lam * M := by rw [hsplit]
  have h2 : 2 * M + c * Q * logN * lam < lam * M + Q * logN * logN * lam := by
    omega
  exact ⟨h1, h2⟩

/-- Concrete instantiation for `N = 65,536` 64-bit words (`M = 4,194,304` bits = `512 KiB`),
`Q = 16` hops, `logN = 16`, `lam = 128`, with constant overhead factor `c = 128` (`O(Q * log N * lam)`):
proves `sats0ZeroCopyCommBits < conciseGramCommBits < epigramCommBits`. -/
theorem sublinear_comm_bound_64k_q16 :
    sats0ZeroCopyCommBits 16 16 128 128 < conciseGramCommBits (64 * 65536) 16 16 128 128 ∧
    conciseGramCommBits (64 * 65536) 16 16 128 128 < epigramCommBits (64 * 65536) 16 16 128 := by
  apply sublinear_comm_bound (M := 64 * 65536) (Q := 16) (logN := 16) (lam := 128) (c := 128)
  · omega
  · omega
  · decide

end PqTlsn.ConciseGarbledRam

#print axioms PqTlsn.ConciseGarbledRam.sats0_chacha_share_is_concise_gram_encoding
#print axioms PqTlsn.ConciseGarbledRam.concise_table_unmask_eq
#print axioms PqTlsn.ConciseGarbledRam.dpf_inner_product_eq_table
#print axioms PqTlsn.ConciseGarbledRam.concise_gram_overlay_read_write_correct
#print axioms PqTlsn.ConciseGarbledRam.sorted_overlay_dedup_preserves_lookup
#print axioms PqTlsn.ConciseGarbledRam.trigram_free_xor_invariant
#print axioms PqTlsn.ConciseGarbledRam.trigram_buffer_join_invariant
#print axioms PqTlsn.ConciseGarbledRam.trigram_and_identity
#print axioms PqTlsn.ConciseGarbledRam.trigram_mac_forgery_bound
#print axioms PqTlsn.ConciseGarbledRam.sublinear_comm_bound
#print axioms PqTlsn.ConciseGarbledRam.sublinear_comm_bound_64k_q16
