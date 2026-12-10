/-! # `PqTlsn.FactHole` — the hidden field of a fact is the value at the pointer

A fact proof (`pqtlsn-mpc`, `fact.rs`) opens a response's plaintext to the seat except for one
hidden field, the hole: `n` bytes at a position the prover names. The seat must know that, whatever
bytes of their class the hole holds, the request's extractor (`pqtlsn-sol-extract`) reads the
response the same way and returns exactly the hole as the value at the pointer.

## The model, and how it is tied to the code

`Reader X` is a byte-at-a-time reader whose state is a control part `x : X` and an output buffer
`Buf` that the reader only writes: a byte `c` moves the control part to `step x c` and overwrites
the positions `write x c` names with the bytes it names (`overlay`); nothing in either depends on
the buffer's contents. The extractor is this, with

* `X` = the `Extractor` struct (`crates/pqtlsn-sol-extract/src/lib.rs`, 256 bytes of integers)
  without its field `out`, and `Buf` = `out` (the captured value's bytes);
* `step`, `write` = one call `Extractor::feed(q, &[c])` on a single byte.

That the extractor has this shape (`out` is written, never read, while feeding) is a property of
`lib.rs` read off the source: `out` occurs only as the target of `get_mut(..)` writes in
`body_run` and `json_run` and in the `Output` that `finish_inner` returns. It is also checked at
every hole position by the seat (below), not assumed there.

The seat (`fact.rs`, `hole_certificate`) computes the sets of control states `S 0, …, S n` the hole
can put the extractor in, starting from the state after the skeleton's prefix, by feeding **every
byte `c` of the hole's class at position `i`** (all 9 or 10 digits, all 93 string-content bytes) from
every state of `S i`, and checks each step:

* `h1`: the result is put in `S (i + 1)` (sets, not one state: a one-digit number's `0` and `1`
  leave the extractor in different number sub-states, which the suffix's `,` joins again);
* `h2`: the step writes exactly `c` at position `i` and nothing else (it feeds `c` with the buffer
  and with its bytewise complement: a written position agrees in both runs, an unwritten one
  differs, so this decides the write set; equal control parts in both runs is the
  buffer-independence of `step` at that state).

Then it runs the suffix from every state of `S n`, with the buffer and its complement: one control
state for all (`hq1`), and the hole's positions unwritten (`hq2`).

`hole_is_value` is the conclusion: under those checks **every** completion `w` of the hole in its
class ends the run in the same control state (so the same error or success, JSON type, length and
`Date`) with the value's first `n` bytes equal to `w`. The checks are `n · |C| · |S i|`
single-byte steps of the real extractor on the seat's own copy of the skeleton, so the seat decides
the hypotheses exactly; this file proves that deciding them suffices. -/

namespace PqTlsn.FactHole

set_option autoImplicit false

/-- The output buffer: position to byte. -/
abbrev Buf := Nat → Nat

/-- A reader that only writes its buffer (see the module doc for the extractor). -/
structure Reader (X : Type) where
  step : X → Nat → X
  write : X → Nat → Nat → Option Nat

/-- Overwrite the positions `w` names. -/
def overlay (w : Nat → Option Nat) (b : Buf) : Buf := fun j => (w j).getD (b j)

variable {X : Type}

def Reader.feed (m : Reader X) (st : X × Buf) (c : Nat) : X × Buf :=
  (m.step st.1 c, overlay (m.write st.1 c) st.2)

def Reader.run (m : Reader X) (st : X × Buf) (w : List Nat) : X × Buf :=
  w.foldl m.feed st

theorem run_append (m : Reader X) (st : X × Buf) (u v : List Nat) :
    m.run st (u ++ v) = m.run (m.run st u) v := by
  simp [Reader.run, List.foldl_append]

/-- A run's control part does not depend on the buffer, and its effect on the buffer is one
overlay. -/
theorem run_overlay (m : Reader X) :
    ∀ (q : List Nat) (x : X), ∃ W : Nat → Option Nat, ∀ b : Buf,
      m.run (x, b) q = ((m.run (x, fun _ => 0) q).1, overlay W b)
  | [], x => ⟨fun _ => none, fun _ => Prod.ext rfl (funext fun _ => rfl)⟩
  | c :: q, x => by
    obtain ⟨W, hW⟩ := run_overlay m q (m.step x c)
    refine ⟨fun j => (W j).or (m.write x c j), fun b => ?_⟩
    have h1 := hW (overlay (m.write x c) b)
    have h0 := hW (overlay (m.write x c) fun _ => 0)
    simp only [Reader.run, List.foldl, Reader.feed] at h1 h0 ⊢
    rw [h1, h0]
    refine Prod.ext rfl (funext fun j => ?_)
    simp only [overlay]
    cases W j <;> cases m.write x c j <;> rfl

/-- The hole's bytes, from position `k` of `n`: from any state of the set `S k`, each byte of its
class moves the control part into `S (k + 1)` and writes itself at its own position, only there. -/
theorem hole_run (m : Reader X) (C : Nat → Nat → Prop) (S : Nat → X → Prop) (n : Nat)
    (h1 : ∀ i x c, i < n → S i x → C i c → S (i + 1) (m.step x c))
    (h2 : ∀ i x c, i < n → S i x → C i c → m.write x c = fun j => if j = i then some c else none) :
    ∀ (u : List Nat) (k : Nat) (x : X) (b : Buf), S k x → k + u.length = n →
      (∀ i, i < u.length → C (k + i) (u.getD i 0)) →
      S n (m.run (x, b) u).1 ∧
        (m.run (x, b) u).2 = fun j => if k ≤ j ∧ j < n then u.getD (j - k) 0 else b j
  | [], k, x, b, hx, hl, _ => by
    simp only [List.length_nil, Nat.add_zero] at hl
    subst hl
    refine ⟨hx, funext fun j => ?_⟩
    simp only [Reader.run, List.foldl]
    split <;> omega
  | c :: u, k, x, b, hx, hl, hc => by
    simp only [List.length_cons] at hl
    have hk : k < n := by omega
    have c0 : C k c := by simpa using hc 0 (by simp)
    have hu : ∀ i, i < u.length → C (k + 1 + i) (u.getD i 0) := fun i hi => by
      have := hc (i + 1) (by simp; omega)
      simpa [Nat.add_assoc, Nat.add_comm 1 i] using this
    have step : m.run (x, b) (c :: u) =
        m.run (m.step x c, fun j => if j = k then c else b j) u := by
      simp only [Reader.run, List.foldl, Reader.feed, h2 k x c hk hx c0]
      congr 2
      funext j
      simp only [overlay]
      split <;> rfl
    obtain ⟨hS, hb⟩ := hole_run m C S n h1 h2 u (k + 1) _ _ (h1 k x c hk hx c0) (by omega) hu
    rw [step]
    refine ⟨hS, ?_⟩
    rw [hb]
    funext j
    by_cases hj : j = k
    · subst hj
      rw [if_neg (show ¬(j + 1 ≤ j ∧ j < n) by omega), if_pos rfl,
        if_pos (show j ≤ j ∧ j < n by omega)]
      simp
    · by_cases hr : k + 1 ≤ j ∧ j < n
      · have e : j - k = (j - (k + 1)) + 1 := by omega
        rw [if_pos hr, if_pos (show k ≤ j ∧ j < n by omega), e]
        simp
      · rw [if_neg hr, if_neg hj, if_neg (by omega)]

/-- **The hole is the value at the pointer.** The response is the skeleton's prefix `p`, the hole
`w` (`n` bytes) and the skeleton's suffix `q`; `x0` is the control state after `p`. Suppose:
* `h1`, `h2`: from every state of `S i`, every byte of the hole's class at `i` moves the control
  part into `S (i + 1)` and writes itself at position `i` and nowhere else;
* `hq1`: the suffix brings every state of `S n` to one control state;
* `hq2`: the suffix does not write the hole's positions.
Then **every** completion `w` in the class ends in that one control state (the same error or
success, type, length and `Date`) with `w` as the first `n` buffer bytes. The seat decides each
hypothesis on the real extractor (module doc). -/
theorem hole_is_value (m : Reader X) (C : Nat → Nat → Prop) (S : Nat → X → Prop) (n : Nat)
    (h1 : ∀ i x c, i < n → S i x → C i c → S (i + 1) (m.step x c))
    (h2 : ∀ i x c, i < n → S i x → C i c → m.write x c = fun j => if j = i then some c else none)
    (init : X × Buf) (p q : List Nat) (x0 : X) (b0 : Buf) (hp : m.run init p = (x0, b0))
    (hx0 : S 0 x0)
    (hq1 : ∀ x y, S n x → S n y → (m.run (x, fun _ => 0) q).1 = (m.run (y, fun _ => 0) q).1)
    (hq2 : ∀ x b j, S n x → j < n → (m.run (x, b) q).2 j = b j)
    (w w' : List Nat) (hw : w.length = n) (hw' : w'.length = n)
    (hwC : ∀ i, i < n → C i (w.getD i 0)) (hwC' : ∀ i, i < n → C i (w'.getD i 0)) :
    (m.run init (p ++ w ++ q)).1 = (m.run init (p ++ w' ++ q)).1 ∧
      ∀ j, j < n → (m.run init (p ++ w ++ q)).2 j = w.getD j 0 := by
  have ctl : ∀ (x : X) (b : Buf), (m.run (x, b) q).1 = (m.run (x, fun _ => 0) q).1 := fun x b => by
    obtain ⟨W, hW⟩ := run_overlay m q x
    rw [hW b]
  have split : ∀ v : List Nat, v.length = n → (∀ i, i < n → C i (v.getD i 0)) →
      m.run init (p ++ v ++ q) = m.run (m.run (x0, b0) v) q := by
    intro v _ _
    rw [run_append, run_append, hp]
  obtain ⟨hS, hb⟩ := hole_run m C S n h1 h2 w 0 x0 b0 hx0 (by omega)
    (fun i hi => by simpa using hwC i (by omega))
  obtain ⟨hS', _⟩ := hole_run m C S n h1 h2 w' 0 x0 b0 hx0 (by omega)
    (fun i hi => by simpa using hwC' i (by omega))
  rw [split w hw hwC, split w' hw' hwC']
  refine ⟨?_, fun j hj => ?_⟩
  · rw [ctl, ctl (m.run (x0, b0) w').1]
    exact hq1 _ _ hS hS'
  · have e : m.run (x0, b0) w = ((m.run (x0, b0) w).1, (m.run (x0, b0) w).2) := rfl
    rw [e, hq2 _ _ j hS hj, hb]
    simp [hj]

/-! ## The hypotheses are satisfiable

A reader of a decimal number: control `(phase, length)`, phase 0 before the value, 1 inside it, 2
after it. A digit starts or extends the number and writes itself at the current length. -/

def digitReader : Reader (Nat × Nat) where
  step := fun x c => if 0x30 ≤ c ∧ c ≤ 0x39 ∧ x.1 ≤ 1 then (1, x.2 + 1) else (2, x.2)
  write := fun x c j => if 0x30 ≤ c ∧ c ≤ 0x39 ∧ x.1 ≤ 1 ∧ j = x.2 then some c else none

/-- The digit class, with a nonzero first digit when there is more than one. -/
def digitClass (n i c : Nat) : Prop := 0x30 ≤ c ∧ c ≤ 0x39 ∧ (i = 0 → 1 < n → c ≠ 0x30)

/-- The states at each position: before the number, then inside it with its length. -/
def digitStates (i : Nat) (x : Nat × Nat) : Prop := x = if i = 0 then (0, 0) else (1, i)

theorem digitReader_h1 (n : Nat) :
    ∀ i x c, i < n → digitStates i x → digitClass n i c → digitStates (i + 1) (digitReader.step x c) := by
  intro i x c _ hx ⟨a, b, _⟩
  subst hx
  simp only [digitReader, digitStates, Nat.add_one_ne_zero, if_false]
  split <;> split <;> simp_all <;> omega

theorem digitReader_h2 (n : Nat) :
    ∀ i x c, i < n → digitStates i x → digitClass n i c →
      digitReader.write x c = fun j => if j = i then some c else none := by
  intro i x c _ hx ⟨a, b, _⟩
  subst hx
  funext j
  simp only [digitReader, digitStates]
  split <;> split <;> split <;> simp_all <;> omega

end PqTlsn.FactHole
