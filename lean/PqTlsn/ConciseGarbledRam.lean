/-!
# `PqTlsn.ConciseGarbledRam` — Zero-expansion Concise Garbled RAM over `ChaCha20` `SATS_0`

Spec-level models of the algebra, semantics, MAC soundness and communication accounting behind
`crates/pqtlsn-mpc/src/gram.rs`. This file does **not** model `gram.rs` itself: no theorem here
quantifies over the Rust code, its wire formats, or its transcripts, and no refinement from the
Rust data structures to the models below is proved. What is modelled, precisely:

1. **Share algebra (`sats0_chacha_share_is_concise_gram_encoding`, `concise_table_unmask_eq`,
   `dpf_inner_product_eq_table`):** XOR identities over `BitVec 64` words. When
   `C_tls = M_plain ^^^ (K_P ^^^ K_N)`, the words `(C_tls ^^^ K_P, K_N)` are XOR shares of
   `M_plain`; two-sided masked unmasking recovers a queried word. `dpf_inner_product_eq_table`
   takes DPF correctness (`t0 j ^^ t1 j = decide (j = idx)` for all `j`) as a **hypothesis**: it
   is the XOR fold of the two local inner products, not a proof that the DPF construction is
   correct. The GGM tree is modelled only one level at a time, by item 5.
2. **Plaintext overlay semantics (`concise_gram_overlay_read_write_correct`,
   `sorted_overlay_dedup_preserves_lookup`, `epochOverlayLookup_eq_overlayLookup`):**
   "observational equivalence" here is functional equality of a *plaintext* model: a newest-first
   list overlay (no PRF masks) over the share table yields the same read trace and final state as
   `IdealRam` for every adaptive program. `epochOverlayLookup_eq_overlayLookup` refines a leveled
   max-epoch scan (as in Rust `WriteOverlay::lookup`) to the newest-first list lookup under any
   rearrangement/compaction that neither fabricates valid entries nor drops an address's highest-epoch
   valid write. The deduplication lemma speaks about a separate sorted-run model and takes run
   contiguity (`AddrContiguous`, i.e. the output of the Batcher sort) as a **hypothesis**; the
   Batcher sort itself is unproven.
3. **`triGRAM` wire invariant and bit-flip MAC bound (`trigram_mac_forgery_bound`):** the
   doubly-authenticated wire invariant is preserved by Free-XOR, an honest Buffer + Join (honest
   correction, identical pads) and the 2-Join AND identity; a fixed forgery that flips a revealed
   control bit passes for exactly one of the `2^lam` MAC keys.
4. **Communication accounting (`sublinear_comm_bound`, `concise_init_64x_smaller_than_epigram`):**
   closed-form bit counts `2 * M + c * Q * logN * lam` vs `lam * M + Q * logN * logN * lam`, with
   the exact `64x` initial-table ratio at `lam = 128`. The model has no per-hop PRF/unmasking term.
5. **One GGM level of the authenticated DPF key generation
   (`cw_open_hides_index_and_onpath_seed`):** the values a level opens, `(cw, tcw_l, tcw_r)`, are
   a bijective image (together with the peer's kept on-path seed) of the peer's on-path children,
   for either index bit; information-theoretic, one level, under the modelling assumptions stated
   on the theorem.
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
`j : Fin N`, then XORing the two parties' local inner products with `table` recovers `table idx`.
DPF correctness (`hdpf`) is a hypothesis; this is the XOR fold, not a model of key generation. -/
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

/-! ### Leveled max-epoch overlay lookup refinement (`WriteOverlay::lookup` ↔ `overlayLookup`) -/

/-- One epoch-stamped overlay entry mirroring `OverlayEntry` in `gram.rs`. -/
structure EpochEntry (N : Nat) where
  valid : Bool
  addr : Fin N
  epoch : Nat
  val : BitVec 64

/-- Stateful max-epoch scan mirroring Rust `WriteOverlay::lookup`: tracks the matching valid entry
with the strictly largest epoch (`best = some (ep, v)` or `none`). -/
def epochScan {N : Nat} (target : Fin N) :
    Option (Nat × BitVec 64) → List (EpochEntry N) → Option (Nat × BitVec 64)
  | best, [] => best
  | best, e :: rest =>
    let best' :=
      if e.valid && decide (e.addr = target) then
        match best with
        | none => some (e.epoch, e.val)
        | some (bep, _) => if bep < e.epoch then some (e.epoch, e.val) else best
      else best
    epochScan target best' rest

/-- Leveled max-epoch lookup over `levels` (mirrors `WriteOverlay::lookup` scanning all levels). -/
def epochOverlayLookup {N : Nat} (target : Fin N) (levels : List (List (EpochEntry N))) :
    Option (BitVec 64) :=
  (epochScan target none levels.flatten).map Prod.snd

/-- Chronological newest-first invariant: every entry has a strictly larger epoch than all
entries appearing later in the log. -/
def StrictlyDescEpochs {N : Nat} : List (EpochEntry N) → Prop
  | [] => True
  | e :: rest => (∀ x ∈ rest, x.epoch < e.epoch) ∧ StrictlyDescEpochs rest

theorem epochScan_none_of_no_hit {N : Nat} (target : Fin N) (best : Option (Nat × BitVec 64)) :
    ∀ l : List (EpochEntry N),
      (∀ e ∈ l, (e.valid && decide (e.addr = target)) = false) →
      epochScan target best l = best
  | [], _ => rfl
  | e :: rest, h => by
    have he := h e List.mem_cons_self
    simp only [epochScan, he, Bool.false_eq_true, ↓reduceIte]
    exact epochScan_none_of_no_hit target best rest (fun x hx => h x (List.mem_cons_of_mem e hx))

theorem epochScan_ge_bound {N : Nat} (target : Fin N) (bep : Nat) (bval : BitVec 64) :
    ∀ l : List (EpochEntry N),
      (∀ e ∈ l, e.valid = true → e.addr = target → e.epoch ≤ bep) →
      epochScan target (some (bep, bval)) l = some (bep, bval)
  | [], _ => rfl
  | e :: rest, h => by
    have hrest := fun x hx => h x (List.mem_cons_of_mem e hx)
    simp only [epochScan]
    by_cases hhit : (e.valid && decide (e.addr = target)) = true
    · simp only [hhit, ↓reduceIte]
      have ⟨hv, ha⟩ := Bool.and_eq_true_iff.mp hhit
      have hle : e.epoch ≤ bep := h e List.mem_cons_self hv (of_decide_eq_true ha)
      have hnotlt : ¬ (bep < e.epoch) := Nat.not_lt.mpr hle
      simp only [hnotlt, ↓reduceIte]
      exact epochScan_ge_bound target bep bval rest hrest
    · simp only [hhit]
      exact epochScan_ge_bound target bep bval rest hrest

theorem epochScan_hits_max {N : Nat} (target : Fin N) (emax : EpochEntry N)
    (hv : emax.valid = true) (ha : emax.addr = target) :
    ∀ (l : List (EpochEntry N)) (best : Option (Nat × BitVec 64)),
      emax ∈ l →
      (∀ b, best = some b → b.1 < emax.epoch) →
      (∀ x ∈ l, x.valid = true → x.addr = target → x.epoch ≤ emax.epoch) →
      (∀ x ∈ l, x.valid = true → x.addr = target → x.epoch = emax.epoch → x.val = emax.val) →
      epochScan target best l = some (emax.epoch, emax.val)
  | [], _, hmem, _, _, _ => by cases hmem
  | e :: rest, best, hmem, hbest, hle, huniq => by
    have hle_rest : ∀ x ∈ rest, x.valid = true → x.addr = target → x.epoch ≤ emax.epoch :=
      fun x hx => hle x (List.mem_cons_of_mem e hx)
    have huniq_rest : ∀ x ∈ rest, x.valid = true → x.addr = target → x.epoch = emax.epoch → x.val = emax.val :=
      fun x hx => huniq x (List.mem_cons_of_mem e hx)
    simp only [epochScan]
    by_cases hhit : (e.valid && decide (e.addr = target)) = true
    · simp only [hhit, ↓reduceIte]
      have ⟨hev, hea⟩ := Bool.and_eq_true_iff.mp hhit
      have hea' : e.addr = target := of_decide_eq_true hea
      have hele : e.epoch ≤ emax.epoch := hle e List.mem_cons_self hev hea'
      by_cases heq : e.epoch = emax.epoch
      · have hval : e.val = emax.val := huniq e List.mem_cons_self hev hea' heq
        cases best with
        | none =>
          rw [heq, hval]
          exact epochScan_ge_bound target emax.epoch emax.val rest hle_rest
        | some b =>
          have hlt : b.1 < emax.epoch := hbest b rfl
          rw [heq, hval]
          simp only [hlt, ↓reduceIte]
          exact epochScan_ge_bound target emax.epoch emax.val rest hle_rest
      · have helt : e.epoch < emax.epoch := Nat.lt_of_le_of_ne hele heq
        have hmem_rest : emax ∈ rest := by
          cases hmem with
          | head => exact absurd rfl heq
          | tail _ hm => exact hm
        have hbest' : ∀ b, (match best with
            | none => some (e.epoch, e.val)
            | some (bep, _) => if bep < e.epoch then some (e.epoch, e.val) else best) = some b →
            b.1 < emax.epoch := by
          intro b hb
          cases best with
          | none =>
            injection hb with hbe
            rw [← hbe]
            exact helt
          | some prev =>
            dsimp only at hb
            by_cases hcmp : prev.1 < e.epoch
            · simp only [hcmp, ↓reduceIte] at hb
              injection hb with hbe
              rw [← hbe]
              exact helt
            · simp only [hcmp, ↓reduceIte] at hb
              injection hb with hbe
              rw [← hbe]
              exact hbest prev rfl
        exact epochScan_hits_max target emax hv ha rest _ hmem_rest hbest' hle_rest huniq_rest
    · simp only [hhit]
      have hne : e ≠ emax := by
        intro heq
        subst heq
        simp [hv, ha] at hhit
      have hmem_rest : emax ∈ rest := by
        cases hmem with
        | head => exact absurd rfl hne
        | tail _ hm => exact hm
      exact epochScan_hits_max target emax hv ha rest best hmem_rest hbest hle_rest huniq_rest

theorem overlayLookup_none_of_no_hit {N : Nat} (target : Fin N) :
    ∀ log : List (EpochEntry N),
      (∀ e ∈ log, (e.valid && decide (e.addr = target)) = false) →
      overlayLookup target (log.map fun e => (e.valid, e.addr, e.val)) = none
  | [], _ => rfl
  | e :: rest, h => by
    have he := h e List.mem_cons_self
    simp only [List.map_cons, overlayLookup, he, Bool.false_eq_true, ↓reduceIte]
    exact overlayLookup_none_of_no_hit target rest (fun x hx => h x (List.mem_cons_of_mem e hx))

theorem overlayLookup_find_max {N : Nat} (target : Fin N) :
    ∀ log : List (EpochEntry N), StrictlyDescEpochs log →
      (overlayLookup target (log.map fun e => (e.valid, e.addr, e.val)) = none ∧
        ∀ e ∈ log, (e.valid && decide (e.addr = target)) = false) ∨
      ∃ emax ∈ log,
        emax.valid = true ∧ emax.addr = target ∧
        overlayLookup target (log.map fun e => (e.valid, e.addr, e.val)) = some emax.val ∧
        (∀ x ∈ log, x.valid = true → x.addr = target → x.epoch ≤ emax.epoch) ∧
        (∀ x ∈ log, x.valid = true → x.addr = target → x.epoch = emax.epoch → x.val = emax.val)
  | [], _ => Or.inl ⟨rfl, fun _ h => by cases h⟩
  | e :: rest, ⟨hgt, hdesc⟩ => by
    by_cases hhit : (e.valid && decide (e.addr = target)) = true
    · right
      have ⟨hev, hea⟩ := Bool.and_eq_true_iff.mp hhit
      have hea' : e.addr = target := of_decide_eq_true hea
      refine ⟨e, List.mem_cons_self, hev, hea', ?_, ?_, ?_⟩
      · simp only [List.map_cons, overlayLookup, hhit, ↓reduceIte]
      · intro x hx _ _
        cases hx with
        | head => exact Nat.le_refl _
        | tail _ hxr => exact Nat.le_of_lt (hgt x hxr)
      · intro x hx _ _ heq
        cases hx with
        | head => rfl
        | tail _ hxr => exact absurd heq (Nat.ne_of_lt (hgt x hxr))
    · have hih := overlayLookup_find_max target rest hdesc
      rcases hih with ⟨hnone, hnohit⟩ | ⟨emax, hmem, hv, ha, hlook, hle, huniq⟩
      · left
        refine ⟨?_, ?_⟩
        · simp only [List.map_cons, overlayLookup, hhit, Bool.false_eq_true, ↓reduceIte, hnone]
        · intro x hx
          cases hx with
          | head => exact Bool.eq_false_iff.mpr hhit
          | tail _ hxr => exact hnohit x hxr
      · right
        refine ⟨emax, List.mem_cons_of_mem e hmem, hv, ha, ?_, ?_, ?_⟩
        · simp only [List.map_cons, overlayLookup, hhit, Bool.false_eq_true, ↓reduceIte, hlook]
        · intro x hx hxv hxa
          cases hx with
          | head => simp [hxv, hxa] at hhit
          | tail _ hxr => exact hle x hxr hxv hxa
        · intro x hx hxv hxa heq
          cases hx with
          | head => simp [hxv, hxa] at hhit
          | tail _ hxr => exact huniq x hxr hxv hxa heq

/-- **Leveled max-epoch overlay lookup refinement (`WriteOverlay::lookup` ↔ `overlayLookup`).**
For any newest-first chronological write log `log` (`StrictlyDescEpochs log`) and any leveled
rearrangement/compaction `levels` that neither fabricates valid entries (`hsub`) nor drops any
address's maximum-epoch valid write (`hkeep`), scanning all levels for the maximum-epoch valid hit
(`epochOverlayLookup`, mirroring Rust `WriteOverlay::lookup`) returns the exact same `Option (BitVec 64)`
as the flat newest-first `overlayLookup` modelled in `concise_gram_overlay_read_write_correct`. -/
theorem epochOverlayLookup_eq_overlayLookup {N : Nat}
    (log : List (EpochEntry N)) (levels : List (List (EpochEntry N)))
    (hdesc : StrictlyDescEpochs log)
    (hsub : ∀ e ∈ levels.flatten, e.valid = true → e ∈ log)
    (hkeep : ∀ e ∈ log, e.valid = true →
      (∀ x ∈ log, x.valid = true → x.addr = e.addr → x.epoch ≤ e.epoch) →
      e ∈ levels.flatten)
    (target : Fin N) :
    epochOverlayLookup target levels =
      overlayLookup target (log.map fun e => (e.valid, e.addr, e.val)) := by
  unfold epochOverlayLookup
  rcases overlayLookup_find_max target log hdesc with ⟨hnone, hnohit⟩ | ⟨emax, hmem, hv, ha, hlook, hle, huniq⟩
  · rw [hnone]
    have hno : ∀ e ∈ levels.flatten, (e.valid && decide (e.addr = target)) = false := by
      intro e he
      cases hve : e.valid with
      | false => rfl
      | true => simpa [hve] using hnohit e (hsub e he hve)
    rw [epochScan_none_of_no_hit target none levels.flatten hno]
    rfl
  · rw [hlook]
    have hmem_flat : emax ∈ levels.flatten :=
      hkeep emax hmem hv (fun x hx hxv hxa => hle x hx hxv (ha ▸ hxa))
    have hscan := epochScan_hits_max target emax hv ha levels.flatten none hmem_flat
      (fun _ h => by cases h)
      (fun x hx hxv hxa => hle x (hsub x hx hxv) hxv hxa)
      (fun x hx hxv hxa heq => huniq x (hsub x hx hxv) hxv hxa heq)
    rw [hscan]
    rfl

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
    trigramForgeryKeyCount lam x1 x x1' = 1 := by
  let target : Fin (2 ^ lam) := ⟨(x1 ^^^ x1').toNat, (x1 ^^^ x1').isLt⟩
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

/-! ## 5. One GGM level of the authenticated DPF key generation: what the opened values reveal

At each level of the GGM tree in `dpf_read_concise_table`, party `b` holds the XOR over its level
of left/right child seeds `L_b, R_b` (`lam` bits) and child control bits `tl_b, tr_b`. Off-path
nodes are identical in both parties' trees, so these sums equal the on-path children. The parties
input the sums as authenticated wires, evaluate the correction word under authentication and open
**only** `(cw, tcw_l, tcw_r)`. The index bit `α` selects the kept child (`α = true`: lose = left,
keep = right). -/

/-- Seed correction word of one GGM level:
`cw = (R0 ^^^ R1) ^^^ α * ((L0 ^^^ R0) ^^^ (L1 ^^^ R1))`, i.e. the XOR of the two lose children. -/
def cwOpen {lam : Nat} (α : Bool) (L0 R0 L1 R1 : BitVec lam) : BitVec lam :=
  (R0 ^^^ R1) ^^^ (if α then (L0 ^^^ R0) ^^^ (L1 ^^^ R1) else 0)

/-- Left control-bit correction: `tcw_l = tl0 ^^ tl1 ^^ α ^^ 1`. -/
def tcwL (α tl0 tl1 : Bool) : Bool := tl0 ^^ tl1 ^^ α ^^ true

/-- Right control-bit correction: `tcw_r = tr0 ^^ tr1 ^^ α`. -/
def tcwR (α tr0 tr1 : Bool) : Bool := tr0 ^^ tr1 ^^ α

/-- The child seed a party keeps on the path (the next level's on-path seed). -/
def keepSeed {lam : Nat} (α : Bool) (L R : BitVec lam) : BitVec lam := if α then R else L

/-- The child seed off the path, which the correction word cancels. -/
def loseSeed {lam : Nat} (α : Bool) (L R : BitVec lam) : BitVec lam := if α then L else R

/-- One party's on-path children at one level: `(L, R, tl, tr)`. -/
abbrev GgmChildren (lam : Nat) := BitVec lam × BitVec lam × Bool × Bool

/-- `(cw, tcw_l, tcw_r, keep)`: the three opened values, paired with the peer's kept seed. -/
abbrev GgmLevelView (lam : Nat) := BitVec lam × Bool × Bool × BitVec lam

/-- Party 0's opened values `(cw, tcw_l, tcw_r)` at one level, as a function of party 1's on-path
children `(L1, R1, tl1, tr1)` with party 0's own children `(L0, R0, tl0, tr0)` fixed, paired with
party 1's kept seed. Party 0 does **not** see the fourth component; it is carried along so that
the theorem below also says what the opened values leave of party 1's next on-path seed. -/
def ggmLevelView {lam : Nat} (α : Bool) (L0 R0 : BitVec lam) (tl0 tr0 : Bool) :
    GgmChildren lam → GgmLevelView lam
  | (L1, R1, tl1, tr1) =>
    (cwOpen α L0 R0 L1 R1, tcwL α tl0 tl1, tcwR α tr0 tr1, keepSeed α L1 R1)

/-- Explicit inverse of `ggmLevelView α L0 R0 tl0 tr0`. -/
def ggmLevelPreimage {lam : Nat} (α : Bool) (L0 R0 : BitVec lam) (tl0 tr0 : Bool) :
    GgmLevelView lam → GgmChildren lam
  | (cw, a, b, k) =>
    if α then (cw ^^^ L0, k, a ^^ tl0, b ^^ tr0 ^^ true)
    else (k, cw ^^^ R0, a ^^ tl0 ^^ true, b ^^ tr0)

theorem bv_xor_cancel_left {w : Nat} (x y : BitVec w) : x ^^^ (x ^^^ y) = y := by
  rw [← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

theorem ggmLevelView_preimage {lam : Nat} (α : Bool) (L0 R0 : BitVec lam) (tl0 tr0 : Bool)
    (v : GgmLevelView lam) :
    ggmLevelView α L0 R0 tl0 tr0 (ggmLevelPreimage α L0 R0 tl0 tr0 v) = v := by
  obtain ⟨cw, a, b, k⟩ := v
  cases α
  · simp only [ggmLevelPreimage, ggmLevelView, cwOpen, tcwL, tcwR, keepSeed,
      Bool.false_eq_true, ↓reduceIte, bv_xor_zero]
    refine Prod.ext ?_ (Prod.ext ?_ (Prod.ext ?_ rfl)) <;> simp only
    · rw [BitVec.xor_comm cw R0, bv_xor_cancel_left]
    · cases a <;> cases tl0 <;> rfl
    · cases b <;> cases tr0 <;> rfl
  · simp only [ggmLevelPreimage, ggmLevelView, cwOpen, tcwL, tcwR, keepSeed, ↓reduceIte]
    refine Prod.ext ?_ (Prod.ext ?_ (Prod.ext ?_ rfl)) <;> simp only
    · apply BitVec.eq_of_getLsbD_eq
      intro i _
      simp only [BitVec.getLsbD_xor]
      cases cw.getLsbD i <;> cases L0.getLsbD i <;> cases R0.getLsbD i <;> cases k.getLsbD i <;> rfl
    · cases a <;> cases tl0 <;> rfl
    · cases b <;> cases tr0 <;> rfl

theorem ggmLevelPreimage_view {lam : Nat} (α : Bool) (L0 R0 : BitVec lam) (tl0 tr0 : Bool)
    (p : GgmChildren lam) :
    ggmLevelPreimage α L0 R0 tl0 tr0 (ggmLevelView α L0 R0 tl0 tr0 p) = p := by
  obtain ⟨L1, R1, tl1, tr1⟩ := p
  cases α
  · simp only [ggmLevelPreimage, ggmLevelView, cwOpen, tcwL, tcwR, keepSeed,
      Bool.false_eq_true, ↓reduceIte, bv_xor_zero]
    refine Prod.ext rfl (Prod.ext ?_ (Prod.ext ?_ ?_)) <;> simp only
    · rw [BitVec.xor_comm R0 R1, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]
    · cases tl1 <;> cases tl0 <;> rfl
    · cases tr1 <;> cases tr0 <;> rfl
  · simp only [ggmLevelPreimage, ggmLevelView, cwOpen, tcwL, tcwR, keepSeed, ↓reduceIte]
    refine Prod.ext ?_ (Prod.ext rfl (Prod.ext ?_ ?_)) <;> simp only
    · apply BitVec.eq_of_getLsbD_eq
      intro i _
      simp only [BitVec.getLsbD_xor]
      cases L0.getLsbD i <;> cases R0.getLsbD i <;> cases L1.getLsbD i <;> cases R1.getLsbD i <;> rfl
    · cases tl1 <;> cases tl0 <;> rfl
    · cases tr1 <;> cases tr0 <;> rfl

/-- **GGM correction-word hiding, one level (party 0's view).** For either index bit `α` and any
fixed own children `(L0, R0, tl0, tr0)`, every value `v` of
`(cw, tcw_l, tcw_r, keep1)` has exactly one preimage among party 1's on-path children
`(L1, R1, tl1, tr1)` (the core-Lean spelling of `∃!`): the map is a bijection of
`BitVec lam × BitVec lam × Bool × Bool` onto `BitVec lam × Bool × Bool × BitVec lam`.

Consequently, if party 1's children are uniform, the triple party 0 sees is uniform with the same
law for `α = false` and `α = true` (it carries no information on the index bit), and it is
independent of party 1's kept seed `keep1`, which stays uniform given everything opened at this
level. Measure-free form: `cw_open_index_hiding_bijection`.

Modelling assumptions (this is one level, information-theoretic, and about the opened values
only): (i) party 1's children are the PRG output on its on-path seed, modelled as uniform and
independent of party 0's state (PRG security is not proved here); (ii) authenticated evaluation
of the correction word is modelled as revealing exactly `(cw, tcw_l, tcw_r)` and nothing else
(the security of the authenticated-wire layer, its MAC checks and abort behaviour, and of the
other levels and the leaf stage are outside this statement); (iii) off-path nodes are identical in
the two trees, so the level sums are the on-path children. -/
theorem cw_open_hides_index_and_onpath_seed {lam : Nat} (α : Bool)
    (L0 R0 : BitVec lam) (tl0 tr0 : Bool) (v : GgmLevelView lam) :
    ∃ peer : GgmChildren lam, ggmLevelView α L0 R0 tl0 tr0 peer = v ∧
      ∀ peer' : GgmChildren lam, ggmLevelView α L0 R0 tl0 tr0 peer' = v → peer' = peer :=
  ⟨ggmLevelPreimage α L0 R0 tl0 tr0 v, ggmLevelView_preimage α L0 R0 tl0 tr0 v,
    fun p hp => by rw [← hp, ggmLevelPreimage_view]⟩

/-- Perfect index hiding at one level, measure-free: for any two index bits `α`, `α'` there is a
bijection `σ` (with inverse `τ`) of party 1's on-path children carrying party 0's view under `α`
to its view under `α'`. Hence any distribution on party 1's children invariant under `σ` (in
particular the uniform one) induces the same view law for both index bits. -/
theorem cw_open_index_hiding_bijection {lam : Nat} (α α' : Bool)
    (L0 R0 : BitVec lam) (tl0 tr0 : Bool) :
    ∃ σ τ : GgmChildren lam → GgmChildren lam,
      (∀ p, τ (σ p) = p) ∧ (∀ p, σ (τ p) = p) ∧
      ∀ p, ggmLevelView α' L0 R0 tl0 tr0 (σ p) = ggmLevelView α L0 R0 tl0 tr0 p :=
  ⟨fun p => ggmLevelPreimage α' L0 R0 tl0 tr0 (ggmLevelView α L0 R0 tl0 tr0 p),
   fun p => ggmLevelPreimage α L0 R0 tl0 tr0 (ggmLevelView α' L0 R0 tl0 tr0 p),
   fun p => by simp only [ggmLevelView_preimage, ggmLevelPreimage_view],
   fun p => by simp only [ggmLevelView_preimage, ggmLevelPreimage_view],
   fun p => ggmLevelView_preimage α' L0 R0 tl0 tr0 _⟩

/-- Party 1's opened values at one level as a function of party 0's on-path children, paired
with party 0's kept seed (the roles of `ggmLevelView` swapped). -/
def ggmLevelView1 {lam : Nat} (α : Bool) (L1 R1 : BitVec lam) (tl1 tr1 : Bool) :
    GgmChildren lam → GgmLevelView lam
  | (L0, R0, tl0, tr0) =>
    (cwOpen α L0 R0 L1 R1, tcwL α tl0 tl1, tcwR α tr0 tr1, keepSeed α L0 R0)

/-- The opened values are symmetric in the two parties. -/
theorem ggmLevelView1_eq {lam : Nat} (α : Bool) (L1 R1 : BitVec lam) (tl1 tr1 : Bool)
    (p : GgmChildren lam) :
    ggmLevelView1 α L1 R1 tl1 tr1 p = ggmLevelView α L1 R1 tl1 tr1 p := by
  obtain ⟨L0, R0, tl0, tr0⟩ := p
  simp only [ggmLevelView1, ggmLevelView, tcwL, tcwR]
  refine Prod.ext ?_ (Prod.ext ?_ (Prod.ext ?_ rfl)) <;> simp only
  · cases α <;> simp only [cwOpen, Bool.false_eq_true, ↓reduceIte] <;>
      apply BitVec.eq_of_getLsbD_eq <;> intro i _ <;>
      simp only [BitVec.getLsbD_xor, bv_getLsbD_zero] <;>
      cases L0.getLsbD i <;> cases R0.getLsbD i <;> cases L1.getLsbD i <;> cases R1.getLsbD i <;> rfl
  · cases tl0 <;> cases tl1 <;> rfl
  · cases tr0 <;> cases tr1 <;> rfl

/-- `cw_open_hides_index_and_onpath_seed` for party 1's view of party 0's on-path children, under
the same modelling assumptions. -/
theorem cw_open_hides_index_and_onpath_seed_party1 {lam : Nat} (α : Bool)
    (L1 R1 : BitVec lam) (tl1 tr1 : Bool) (v : GgmLevelView lam) :
    ∃ peer : GgmChildren lam, ggmLevelView1 α L1 R1 tl1 tr1 peer = v ∧
      ∀ peer' : GgmChildren lam, ggmLevelView1 α L1 R1 tl1 tr1 peer' = v → peer' = peer := by
  simp only [ggmLevelView1_eq]
  exact cw_open_hides_index_and_onpath_seed α L1 R1 tl1 tr1 v

/-- The opened values are the right correction: `cw` is the XOR of the two lose children, the
corrected control bits agree on the lose side and differ on the keep side (`α = true`: the left
child is lost, so the left bits agree and the right bits differ). -/
theorem cw_open_corrects_lose_child {lam : Nat} (α : Bool) (L0 R0 L1 R1 : BitVec lam)
    (tl0 tr0 tl1 tr1 : Bool) :
    loseSeed α L0 R0 ^^^ loseSeed α L1 R1 = cwOpen α L0 R0 L1 R1 ∧
    (tl0 ^^ tl1 ^^ tcwL α tl0 tl1) = !α ∧
    (tr0 ^^ tr1 ^^ tcwR α tr0 tr1) = α := by
  refine ⟨?_, ?_, ?_⟩
  · cases α <;> simp only [loseSeed, cwOpen, Bool.false_eq_true, ↓reduceIte] <;>
      apply BitVec.eq_of_getLsbD_eq <;> intro i _ <;>
      simp only [BitVec.getLsbD_xor, bv_getLsbD_zero] <;>
      cases L0.getLsbD i <;> cases R0.getLsbD i <;> cases L1.getLsbD i <;> cases R1.getLsbD i <;> rfl
  · cases α <;> cases tl0 <;> cases tl1 <;> rfl
  · cases α <;> cases tr0 <;> cases tr1 <;> rfl

end PqTlsn.ConciseGarbledRam

#print axioms PqTlsn.ConciseGarbledRam.sats0_chacha_share_is_concise_gram_encoding
#print axioms PqTlsn.ConciseGarbledRam.concise_table_unmask_eq
#print axioms PqTlsn.ConciseGarbledRam.dpf_inner_product_eq_table
#print axioms PqTlsn.ConciseGarbledRam.concise_gram_overlay_read_write_correct
#print axioms PqTlsn.ConciseGarbledRam.sorted_overlay_dedup_preserves_lookup
#print axioms PqTlsn.ConciseGarbledRam.epochOverlayLookup_eq_overlayLookup
#print axioms PqTlsn.ConciseGarbledRam.trigram_free_xor_invariant
#print axioms PqTlsn.ConciseGarbledRam.trigram_buffer_join_invariant
#print axioms PqTlsn.ConciseGarbledRam.trigram_and_identity
#print axioms PqTlsn.ConciseGarbledRam.trigram_mac_forgery_bound
#print axioms PqTlsn.ConciseGarbledRam.sublinear_comm_bound
#print axioms PqTlsn.ConciseGarbledRam.sublinear_comm_bound_64k_q16
#print axioms PqTlsn.ConciseGarbledRam.concise_init_64x_smaller_than_epigram
#print axioms PqTlsn.ConciseGarbledRam.cw_open_hides_index_and_onpath_seed
#print axioms PqTlsn.ConciseGarbledRam.cw_open_index_hiding_bijection
#print axioms PqTlsn.ConciseGarbledRam.cw_open_hides_index_and_onpath_seed_party1
#print axioms PqTlsn.ConciseGarbledRam.cw_open_corrects_lose_child
