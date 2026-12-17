import PqTlsn.Spec.KeccakSponge

/-! # `PqTlsn.Spec.Wire` — the statement the seats sign, and the digests it carries

The byte layouts of `pqtlsn_wire` (Rust, `crates/pqtlsn-wire`), as definitions on `List UInt8`:

* the digests of `pqtlsn_wire::digest` (`satsCommitment`, `catsCommitment`, `padCommitment`,
  `maskedCommitment`, `seatKeys`, `serverId`, `templateDigest`, `requestsDigest`, `transcriptId`,
  `shareRoot`), every one Keccak-256 with the `0x01` padding (`keccak256Sponge`);
* `pqtlsn/statement` version 2 (`pqtlsn_wire::statement`): `Statement`, its `encode` and `parse`
  (which refuses exactly what `Statement::from_bytes` refuses), and `digest`;
* the signed message (`pqtlsn_wire::signed`): the statement followed by the preimages of its
  variable-length digests, `signedTail` and `parseSigned`;
* the request template's bytes (`pqtlsn_wire::template`): `templateEncode`, `templateDecodeList`.

`parse_encode` states that every statement with fields of their widths and a session shape that
could have run (`Statement.Valid`) parses back from its encoding; `encode_length` gives its length
(387 bytes for kinds 1, 2 and 4, 351 for kind 3). `crates/pqtlsn-wire/tests/lean_kat.rs` computes
the known answers checked here with `#guard` by the Rust crate's own functions. -/

namespace PqTlsn.Spec.Wire

open PqTlsn.Spec.Keccak (keccak256Sponge)

set_option autoImplicit false

abbrev Bytes := List UInt8

/-- The bytes of an ASCII string. -/
def ascii (s : String) : Bytes := s.toList.map fun c => UInt8.ofNat c.toNat

/-- `n` in `w` bytes, little-endian (`n mod 2^(8 w)`). -/
def le : Nat → Nat → Bytes
  | 0, _ => []
  | w + 1, n => UInt8.ofNat (n % 256) :: le w (n / 256)

/-- `n` in `w` bytes, big-endian. -/
def be (w n : Nat) : Bytes := (le w n).reverse

/-- The number a little-endian byte string denotes. -/
def unle : Bytes → Nat
  | [] => 0
  | x :: xs => x.toNat + 256 * unle xs

/-- The number a big-endian byte string denotes. -/
def unbe (b : Bytes) : Nat := unle b.reverse

theorem le_length (w n : Nat) : (le w n).length = w := by
  induction w generalizing n with
  | zero => rfl
  | succ w ih => simp [le, ih]

theorem unle_le (w n : Nat) (h : n < 256 ^ w) : unle (le w n) = n := by
  induction w generalizing n with
  | zero => simp [le, unle] at h ⊢; omega
  | succ w ih =>
    simp only [le, unle]
    rw [ih (n / 256) (by rw [Nat.pow_succ] at h; omega)]
    have : (UInt8.ofNat (n % 256)).toNat = n % 256 := by simp
    rw [this]; omega

/-- `n` bytes of `b` from `k` (fewer if `b` is shorter). -/
def slice (b : Bytes) (k n : Nat) : Bytes := (b.drop k).take n

/-! ## Digests (`pqtlsn_wire::digest`) -/

/-- `Keccak-256("pqtlsn/sats" ‖ SATS_0)`. -/
def satsCommitment (sats : Bytes) : Bytes := keccak256Sponge (ascii "pqtlsn/sats" ++ sats)

/-- `Keccak-256("pqtlsn/cats" ‖ CATS_0)`. -/
def catsCommitment (cats : Bytes) : Bytes := keccak256Sponge (ascii "pqtlsn/cats" ++ cats)

/-- `Keccak-256("pqtlsn/pad" ‖ pad ‖ salt)`. -/
def padCommitment (pad salt : Bytes) : Bytes := keccak256Sponge (ascii "pqtlsn/pad" ++ pad ++ salt)

/-- `Keccak-256("pqtlsn/masked" ‖ masked)`. -/
def maskedCommitment (masked : Bytes) : Bytes := keccak256Sponge (ascii "pqtlsn/masked" ++ masked)

/-- `Keccak-256("pqtlsn/seat-keys" ‖ d_1 ‖ .. ‖ d_N)` over the seats' key digests. -/
def seatKeys (digests : List Bytes) : Bytes := keccak256Sponge (ascii "pqtlsn/seat-keys" ++ digests.flatten)

/-- `Keccak-256("pqtlsn/server" ‖ len (1) ‖ name ‖ SHA-256(SPKI))`; `none` for a name of more than
255 bytes. -/
def serverId (name spkiSha256 : Bytes) : Option Bytes :=
  if name.length < 256 then some (keccak256Sponge (ascii "pqtlsn/server" ++ [UInt8.ofNat name.length] ++ name ++ spkiSha256))
  else none

/-- `Keccak-256("pqtlsn/request-template" ‖ encoded)`. -/
def templateDigest (encoded : Bytes) : Bytes := keccak256Sponge (ascii "pqtlsn/request-template" ++ encoded)

/-- The most requests a session sends. -/
def maxRequests : Nat := 32

/-- The statement's `template` of a list's template digests: one digest is itself; `N` from 2 to
32 are `Keccak-256("pqtlsn/request-list" ‖ u32 N (BE) ‖ d_1 ‖ .. ‖ d_N)`. -/
def requestsDigest : List Bytes → Option Bytes
  | [] => none
  | [d] => some d
  | ds => if ds.length ≤ maxRequests then some (keccak256Sponge (ascii "pqtlsn/request-list" ++ be 4 ds.length ++ ds.flatten)) else none

/-- `Keccak-256("pqtlsn/transcript" ‖ hello_hash ‖ handshake_hash ‖ SHTS)`, the three of one
length. -/
def transcriptId (helloHash handshakeHash shts : Bytes) : Option Bytes :=
  if helloHash.length = handshakeHash.length ∧ handshakeHash.length = shts.length then
    some (keccak256Sponge (ascii "pqtlsn/transcript" ++ helloHash ++ handshakeHash ++ shts))
  else none

/-- `Keccak-256("pqtlsn/shares" ‖ c_1 ‖ .. ‖ c_N)`. -/
def shareRoot (commitments : List Bytes) : Bytes := keccak256Sponge (ascii "pqtlsn/shares" ++ commitments.flatten)

/-! ## The statement (`pqtlsn_wire::statement`, version 2) -/

/-- `"pqtlsn/statement"`. -/
def tag : Bytes := ascii "pqtlsn/statement"

/-- The version byte. -/
def version : Nat := 2

/-- The ML-DSA-87 context the seats sign under. -/
def mldsaContext : Bytes := ascii "pqtlsn/statement/v2"

/-- The fields every kind has (offsets 18 to 318). -/
structure Core where
  sid : Bytes
  context : Bytes
  timeUnix : Nat
  group : Nat
  suite : Nat
  serverId : Bytes
  template : Bytes
  reqCommit : Bytes
  satsCommit : Bytes
  catsCommit : Bytes
  seatKeys : Bytes
  shareRoot : Bytes
  deriving DecidableEq, Repr

/-- When the seats of a shared handshake release, with the commitment the kind names. -/
inductive Release where
  /-- Kind 1: the response records' commitment. -/
  | relayed (respCommit : Bytes)
  /-- Kind 2: the commitment to the prover's pad. -/
  | deferred (padCommit : Bytes)
  /-- Kind 4: the commitment to the seat's masked secret. -/
  | sealed (maskedCommit : Bytes)
  deriving DecidableEq, Repr

/-- A shared-handshake statement (kinds 1, 2, 4). -/
structure Shared where
  core : Core
  engine : Nat
  binding : Nat
  split : Nat
  seats : Nat
  threshold : Nat
  transcriptId : Bytes
  release : Release
  deriving DecidableEq, Repr

/-- A partitioned-resumption statement (kind 3). -/
structure Resumed where
  core : Core
  position : Nat
  respCommit : Bytes
  deriving DecidableEq, Repr

inductive Statement where
  | shared (s : Shared)
  | resumed (r : Resumed)
  deriving DecidableEq, Repr

def Release.kind : Release → Nat
  | .relayed _ => 1
  | .deferred _ => 2
  | .sealed _ => 4

def Release.commit : Release → Bytes
  | .relayed c | .deferred c | .sealed c => c

def Statement.kind : Statement → Nat
  | .shared s => s.release.kind
  | .resumed _ => 3

def Statement.core : Statement → Core
  | .shared s => s.core
  | .resumed r => r.core

/-- Offsets 18 to 318. -/
def Core.encode (c : Core) : Bytes :=
  c.sid ++ (c.context ++ (le 8 c.timeUnix ++ (le 2 c.group ++ (le 2 c.suite ++ (c.serverId ++ (c.template ++
    (c.reqCommit ++ (c.satsCommit ++ (c.catsCommit ++ (c.seatKeys ++ c.shareRoot))))))))))

/-- The statement's bytes. -/
def encode : Statement → Bytes
  | .shared s => tag ++ ([UInt8.ofNat version, UInt8.ofNat s.release.kind] ++ (s.core.encode ++
      ([UInt8.ofNat s.engine, UInt8.ofNat s.binding, UInt8.ofNat s.split, UInt8.ofNat s.seats, UInt8.ofNat s.threshold] ++
        (s.transcriptId ++ s.release.commit))))
  | .resumed r => tag ++ ([UInt8.ofNat version, 3] ++ (r.core.encode ++ ([UInt8.ofNat r.position] ++ r.respCommit)))

/-- `Keccak-256` of the encoded statement. -/
def digest (s : Statement) : Bytes := keccak256Sponge (encode s)

/-- The split bytes a session can have. -/
def knownSplit (b : Nat) : Bool := b = 0 || b = 1 || b = 2 || b = 5 || b = 6

/-- A quorum that could have run: `0 < t ≤ N ≤ 4`, `2 t > N`, the binding naming none or one of
the `N` seats. -/
def quorumOk (seats threshold binding : Nat) : Bool :=
  0 < threshold && threshold ≤ seats && seats < 2 * threshold && seats ≤ 4 && binding ≤ seats

/-- The core read from a statement's bytes. -/
def Core.parse (b : Bytes) : Core :=
  { sid := slice b 18 32, context := slice b 50 32, timeUnix := unle (slice b 82 8), group := unle (slice b 90 2),
    suite := unle (slice b 92 2), serverId := slice b 94 32, template := slice b 126 32, reqCommit := slice b 158 32,
    satsCommit := slice b 190 32, catsCommit := slice b 222 32, seatKeys := slice b 254 32, shareRoot := slice b 286 32 }

/-- The inverse of `encode` (`Statement::from_bytes`): exactly the kind's length (387 for kinds 1,
2 and 4, 351 for kind 3), the tag, version 2, a known kind, engine (1 or 2), split and position
(1), and a quorum that could have run, one seat under kinds 2 and 4. -/
def parse (b : Bytes) : Option Statement :=
  let g := fun i => (b.getD i 0).toNat
  if b.length < 18 ∨ b.take 16 ≠ tag ∨ g 16 ≠ version then none
  else if g 17 = 3 then
    if b.length = 351 ∧ g 318 = 1 then some (.resumed ⟨Core.parse b, 1, slice b 319 32⟩) else none
  else if (g 17 = 1 ∨ g 17 = 2 ∨ g 17 = 4) ∧ b.length = 387 ∧ (g 318 = 1 ∨ g 318 = 2) ∧ knownSplit (g 320) ∧
      quorumOk (g 321) (g 322) (g 319) ∧ (g 17 = 1 ∨ g 321 = 1) then
    let x := slice b 355 32
    some (.shared ⟨Core.parse b, g 318, g 319, g 320, g 321, g 322, slice b 323 32,
      if g 17 = 1 then .relayed x else if g 17 = 2 then .deferred x else .sealed x⟩)
  else none

/-- Fields of their widths. -/
def Core.Valid (c : Core) : Prop :=
  c.sid.length = 32 ∧ c.context.length = 32 ∧ c.timeUnix < 2 ^ 64 ∧ c.group < 2 ^ 16 ∧ c.suite < 2 ^ 16 ∧
    c.serverId.length = 32 ∧ c.template.length = 32 ∧ c.reqCommit.length = 32 ∧ c.satsCommit.length = 32 ∧
    c.catsCommit.length = 32 ∧ c.seatKeys.length = 32 ∧ c.shareRoot.length = 32

/-- What `Statement::from_bytes` accepts of a statement's fields: widths, an engine of 1 or 2, a
known split, a quorum that could have run, one seat unless relayed; position 1 for kind 3. -/
def Statement.Valid : Statement → Prop
  | .shared s => s.core.Valid ∧ s.transcriptId.length = 32 ∧ s.release.commit.length = 32 ∧
      (s.engine = 1 ∨ s.engine = 2) ∧ knownSplit s.split = true ∧ quorumOk s.seats s.threshold s.binding = true ∧
      (s.release.kind = 1 ∨ s.seats = 1)
  | .resumed r => r.core.Valid ∧ r.position = 1 ∧ r.respCommit.length = 32

theorem Core.encode_length (c : Core) (h : c.Valid) : c.encode.length = 300 := by
  obtain ⟨h1, h2, -, -, -, h6, h7, h8, h9, h10, h11, h12⟩ := h
  simp [Core.encode, le_length, h1, h2, h6, h7, h8, h9, h10, h11, h12]

theorem tag_length : tag.length = 16 := rfl

/-- **Lengths.** A valid statement encodes to 387 bytes (kinds 1, 2, 4) or 351 (kind 3). -/
theorem encode_length (s : Statement) (h : s.Valid) :
    (encode s).length = if s.kind = 3 then 351 else 387 := by
  cases s with
  | shared s =>
    obtain ⟨hc, ht, hr, -, -, -, -⟩ := h
    have : s.release.kind ≠ 3 := by cases s.release <;> simp [Release.kind]
    simp [encode, Statement.kind, Core.encode_length _ hc, ht, hr, tag_length, this]
  | resumed r =>
    obtain ⟨hc, -, hr⟩ := h
    simp [encode, Statement.kind, Core.encode_length _ hc, hr, tag_length]

/-! ## `parse` inverts `encode` -/

theorem slice_append (a r : Bytes) (k n : Nat) (h : a.length ≤ k) : slice (a ++ r) k n = slice r (k - a.length) n := by
  simp [slice, List.drop_append, List.drop_eq_nil_of_le h]

theorem slice_zero_append (a r : Bytes) (n : Nat) (h : a.length = n) : slice (a ++ r) 0 n = a := by
  simp [slice, ← h]

theorem slice_whole (a : Bytes) (n : Nat) (h : a.length = n) : slice a 0 n = a := by
  simp [slice, ← h]

theorem getD_append_ge (a r : Bytes) (i : Nat) (h : a.length ≤ i) : (a ++ r).getD i 0 = r.getD (i - a.length) 0 := by
  simp [List.getD_eq_getElem?_getD, List.getElem?_append_right h]

theorem getD_append_lt (a r : Bytes) (i : Nat) (h : i < a.length) : (a ++ r).getD i 0 = a.getD i 0 := by
  simp [List.getD_eq_getElem?_getD, List.getElem?_append_left h]

theorem take_append_eq (a r : Bytes) (n : Nat) (h : a.length = n) : (a ++ r).take n = a := by
  simp [← h]

theorem toNat_ofNat_small (n : Nat) (h : n < 256) : (UInt8.ofNat n).toNat = n := by
  simp; omega

theorem Core.parse_encode (c : Core) (hc : c.Valid) (pre rest : Bytes) (hp : pre.length = 18) :
    Core.parse (pre ++ (c.encode ++ rest)) = c := by
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12⟩ := hc
  have l8 := le_length 8 c.timeUnix
  have l2g := le_length 2 c.group
  have l2s := le_length 2 c.suite
  simp only [Core.parse, Core.encode, List.append_assoc]
  simp only [hp, slice_append, h1, h2, h6, h7, h8, h9, h10, h11, l8, l2g, l2s,
    Nat.reduceSub, Nat.le_refl, Nat.reduceLeDiff, slice_zero_append, h12]
  rw [unle_le 8 _ (by simpa using h3), unle_le 2 _ (by simpa using h4), unle_le 2 _ (by simpa using h5)]

/-- **`parse` inverts `encode`.** Every statement whose fields have their widths and whose session
shape is one `Statement::from_bytes` accepts (`Statement.Valid`) parses back, field for field,
from its encoding. -/
theorem parse_encode (st : Statement) (h : st.Valid) : parse (encode st) = some st := by
  cases st with
  | shared s =>
    obtain ⟨hc, ht, hr, he, hsp, hq, hk⟩ := h
    have hcl := Core.encode_length _ hc
    have hkind : s.release.kind = 1 ∨ s.release.kind = 2 ∨ s.release.kind = 4 := by
      cases s.release <;> simp [Release.kind]
    simp only [quorumOk, Bool.and_eq_true, decide_eq_true_eq] at hq
    simp only [knownSplit, Bool.or_eq_true, decide_eq_true_eq] at hsp
    have hb : encode (.shared s) = (tag ++ [UInt8.ofNat version, UInt8.ofNat s.release.kind]) ++ (s.core.encode ++
        ([UInt8.ofNat s.engine, UInt8.ofNat s.binding, UInt8.ofNat s.split, UInt8.ofNat s.seats, UInt8.ofNat s.threshold] ++
          (s.transcriptId ++ s.release.commit))) := by
      simp [encode]
    have hpre : (tag ++ [UInt8.ofNat version, UInt8.ofNat s.release.kind]).length = 18 := by simp [tag_length]
    have hlen : (encode (.shared s)).length = 387 := by
      rw [hb]; simp [tag_length, hcl, ht, hr]
    have hcore : Core.parse (encode (.shared s)) = s.core := by
      rw [hb]; exact Core.parse_encode _ hc _ _ hpre
    have htake : (encode (.shared s)).take 16 = tag := by
      rw [hb, List.append_assoc]; exact take_append_eq _ _ _ tag_length
    have g : ∀ i, i < 5 → ((encode (.shared s)).getD (318 + i) 0) =
        [UInt8.ofNat s.engine, UInt8.ofNat s.binding, UInt8.ofNat s.split, UInt8.ofNat s.seats, UInt8.ofNat s.threshold].getD i 0 := by
      intro i hi
      rw [hb, getD_append_ge _ _ _ (by omega), hpre, getD_append_ge _ _ _ (by omega), hcl,
        show 318 + i - 18 - 300 = i by omega, getD_append_lt _ _ _ (by simpa using hi)]
    have g16 : (encode (.shared s)).getD 16 0 = UInt8.ofNat version := by
      rw [hb, getD_append_lt _ _ _ (by omega), getD_append_ge _ _ _ (by simp [tag_length])]; simp [tag_length]
    have g17 : (encode (.shared s)).getD 17 0 = UInt8.ofNat s.release.kind := by
      rw [hb, getD_append_lt _ _ _ (by omega), getD_append_ge _ _ _ (by simp [tag_length])]; simp [tag_length]
    have s323 : slice (encode (.shared s)) 323 32 = s.transcriptId := by
      rw [hb, slice_append _ _ _ _ (by omega), hpre, slice_append _ _ _ _ (by omega), hcl, slice_append _ _ _ _ (by simp),
        show 323 - 18 - 300 - [UInt8.ofNat s.engine, UInt8.ofNat s.binding, UInt8.ofNat s.split, UInt8.ofNat s.seats,
          UInt8.ofNat s.threshold].length = 0 by simp]
      exact slice_zero_append _ _ _ ht
    have s355 : slice (encode (.shared s)) 355 32 = s.release.commit := by
      rw [hb, slice_append _ _ _ _ (by omega), hpre, slice_append _ _ _ _ (by omega), hcl, slice_append _ _ _ _ (by simp),
        slice_append _ _ _ _ (by simp [ht]), ht]
      simp only [List.length_cons, List.length_nil, Nat.reduceAdd, Nat.reduceSub]
      exact slice_whole _ _ hr
    have b0 := g 0 (by omega)
    have b1 := g 1 (by omega)
    have b2 := g 2 (by omega)
    have b3 := g 3 (by omega)
    have b4 := g 4 (by omega)
    simp only [Nat.add_zero, List.getD_eq_getElem?_getD, List.getElem?_cons_zero, List.getElem?_cons_succ,
      Option.getD_some, Nat.reduceAdd] at b0 b1 b2 b3 b4 g16 g17
    have k17 : ((encode (.shared s)).getD 17 0).toNat = s.release.kind := by
      rw [List.getD_eq_getElem?_getD, g17]; exact toNat_ofNat_small _ (by omega)
    unfold parse
    simp only [List.getD_eq_getElem?_getD] at k17
    simp only [hlen, htake, hcore, s323, s355, version]
    have m1 : s.engine % 256 = s.engine := Nat.mod_eq_of_lt (by omega)
    have m2 : s.binding % 256 = s.binding := Nat.mod_eq_of_lt (by omega)
    have m3 : s.split % 256 = s.split := Nat.mod_eq_of_lt (by omega)
    have m4 : s.seats % 256 = s.seats := Nat.mod_eq_of_lt (by omega)
    have m5 : s.threshold % 256 = s.threshold := Nat.mod_eq_of_lt (by omega)
    obtain ⟨core, engine, binding, split, seats, threshold, tid, rel⟩ := s
    cases rel <;> simp_all [Release.kind, Release.commit, knownSplit, quorumOk, version] <;> omega
  | resumed r =>
    obtain ⟨hc, hp, hr⟩ := h
    have hcl := Core.encode_length _ hc
    have hb : encode (.resumed r) = (tag ++ [UInt8.ofNat version, 3]) ++ (r.core.encode ++ ([UInt8.ofNat r.position] ++ r.respCommit)) := by
      simp [encode]
    have hpre : (tag ++ [UInt8.ofNat version, (3 : UInt8)]).length = 18 := by simp [tag_length]
    have hlen : (encode (.resumed r)).length = 351 := by
      rw [hb]; simp [tag_length, hcl, hr]
    have hcore : Core.parse (encode (.resumed r)) = r.core := by
      rw [hb]; exact Core.parse_encode _ hc _ _ hpre
    have htake : (encode (.resumed r)).take 16 = tag := by
      rw [hb, List.append_assoc]; exact take_append_eq _ _ _ tag_length
    have g16 : (encode (.resumed r)).getD 16 0 = UInt8.ofNat version := by
      rw [hb, getD_append_lt _ _ _ (by omega), getD_append_ge _ _ _ (by simp [tag_length])]; simp [tag_length]
    have g17 : (encode (.resumed r)).getD 17 0 = 3 := by
      rw [hb, getD_append_lt _ _ _ (by omega), getD_append_ge _ _ _ (by simp [tag_length])]; simp [tag_length]
    have g318 : (encode (.resumed r)).getD 318 0 = UInt8.ofNat r.position := by
      rw [hb, getD_append_ge _ _ _ (by omega), hpre, getD_append_ge _ _ _ (by omega), hcl]; rfl
    have s319 : slice (encode (.resumed r)) 319 32 = r.respCommit := by
      rw [hb, slice_append _ _ _ _ (by omega), hpre, slice_append _ _ _ _ (by omega), hcl, slice_append _ _ _ _ (by simp)]
      exact slice_whole _ _ hr
    simp only [List.getD_eq_getElem?_getD] at g16 g17 g318
    unfold parse
    simp only [List.getD_eq_getElem?_getD, hlen, htake, g16, g17, g318, hcore, s319, hp, version]
    obtain ⟨core, position, resp⟩ := r
    simp_all

/-! ## The signed message (`pqtlsn_wire::signed`) -/

/-- The hash length of a TLS 1.3 suite by its id (`signed::hash_len`). -/
def hashLen (suite : Nat) : Option Nat :=
  if suite = 0x1301 ∨ suite = 0x1303 then some 32 else if suite = 0x1302 then some 48 else none

/-- A signed message, parsed: the statement and the values its digests are of. -/
structure Signed where
  statement : Statement
  serverName : Bytes
  serverKey : Bytes
  /-- `hello_hash`, `handshake_hash`, `SHTS`: present exactly for a shared statement. -/
  transcript : Option (Bytes × Bytes × Bytes)
  shareCommitments : List Bytes
  deriving DecidableEq, Repr

/-- The signed message: the statement, then `len (1) ‖ server_name ‖ [hello_hash ‖ handshake_hash
‖ SHTS] ‖ server_key (32) ‖ N × share commitment (32)` (`pqtlsn_wire::signed::encode`). -/
def signedMessage (x : Signed) : Bytes :=
  encode x.statement ++ [UInt8.ofNat x.serverName.length] ++ x.serverName ++
    (match x.transcript with | some (a, b, c) => a ++ b ++ c | none => []) ++ x.serverKey ++ x.shareCommitments.flatten

/-- The inverse of `signedMessage` (`Signed::parse`): a statement `parse` accepts at the head, a
tail of exactly the length its kind, suite and seats give, and the statement's `server_id`,
`share_root` and (shared kinds) `transcript_id` the digests of the values the tail carries. -/
def parseSigned (m : Bytes) : Option Signed := do
  let n := if (m.getD 17 0).toNat = 3 then 351 else 387
  let st ← parse (m.take n)
  let tail := m.drop n
  let (hl, seats) ← match st with
    | .shared s => (hashLen st.core.suite).map fun h => (h, s.seats)
    | .resumed _ => some (0, 1)
  let nl := (tail.getD 0 0).toNat
  if tail.length ≠ 1 + nl + 3 * hl + 32 + 32 * seats then none else
  let name := slice tail 1 nl
  let k := 1 + nl + 3 * hl
  let key := slice tail k 32
  let shares := (List.range seats).map fun i => slice tail (k + 32 + 32 * i) 32
  if serverId name key ≠ some st.core.serverId ∨ shareRoot shares ≠ st.core.shareRoot then none else
  match st with
  | .shared s =>
    let t := (slice tail (1 + nl) hl, slice tail (1 + nl + hl) hl, slice tail (1 + nl + 2 * hl) hl)
    if transcriptId t.1 t.2.1 t.2.2 = some s.transcriptId then some ⟨st, name, key, some t, shares⟩ else none
  | .resumed _ => some ⟨st, name, key, none, shares⟩

/-! ## The request template (`pqtlsn_wire::template`) -/

/-- One template: `u32 len (BE) ‖ text ‖ u32 count (BE) ‖ count × (u32 start, u32 end)`. -/
def templateEncode (text : Bytes) (priv : List (Nat × Nat)) : Bytes :=
  be 4 text.length ++ text ++ be 4 priv.length ++ (priv.map fun (a, e) => be 4 a ++ be 4 e).flatten

/-- One template at the start of `b`, and the bytes it took: `none` unless the ranges lie in the
text, run forwards, and cover only zero bytes, and there are no more ranges than bytes. -/
def templateDecodePrefix (b : Bytes) : Option ((Bytes × List (Nat × Nat)) × Nat) :=
  let len := unbe (slice b 0 4)
  if b.length < 8 + len then none else
  let text := slice b 4 len
  let count := unbe (slice b (4 + len) 4)
  if text.length < count ∨ b.length < 8 + len + 8 * count then none else
  let ranges := (List.range count).map fun i => (unbe (slice b (8 + len + 8 * i) 4), unbe (slice b (12 + len + 8 * i) 4))
  if ranges.all fun (a, e) => a ≤ e && e ≤ text.length && (slice text a (e - a)).all (· == 0) then
    some ((text, ranges), 8 + len + 8 * count)
  else none

/-- A session's list of templates (`decode_list`): 1 to 32 encodings and nothing after. -/
def templateDecodeList (b : Bytes) : Option (List (Bytes × List (Nat × Nat))) :=
  go (maxRequests + 1) b []
where
  go : Nat → Bytes → List (Bytes × List (Nat × Nat)) → Option (List (Bytes × List (Nat × Nat)))
    | 0, _, _ => none
    | fuel + 1, rest, acc =>
      if rest = [] then (if acc = [] then none else some acc.reverse)
      else if acc.length = maxRequests then none
      else match templateDecodePrefix rest with
        | some (t, used) => go fuel (rest.drop used) (t :: acc)
        | none => none

/-- The statement's `template` of an encoded list (`template::list_digest`). -/
def listDigest (b : Bytes) : Option Bytes := do
  let list ← templateDecodeList b
  requestsDigest (list.map fun (t, p) => templateDigest (templateEncode t p))

end PqTlsn.Spec.Wire
