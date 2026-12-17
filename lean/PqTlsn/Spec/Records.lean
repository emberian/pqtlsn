import PqTlsn.Spec.Wire

/-! # `PqTlsn.Spec.Records` — the commitment to one direction's TLS records

`pqtlsn_wire::merkle` and `pqtlsn_wire::records` (Rust) as definitions on `List UInt8`. A protected
record is `header (5) ‖ ciphertext ‖ tag (16)`. Record `i` contributes a tree over its
header-and-tag leaf `Keccak-256("pqtlsn/rhdr" ‖ i ‖ header ‖ tag)` and one leaf per 64-byte
ciphertext chunk `j` (the last may be shorter) `Keccak-256("pqtlsn/chunk" ‖ i ‖ j ‖ chunk)`
(`i`, `j` 4 bytes LE); the direction's root is the tree over the record roots, and the commitment
`Keccak-256(domain ‖ sid ‖ n (4, LE) ‖ root)`. Every tree is RFC 6962's `MTH` (the left subtree
holds the largest power of two strictly below the leaf count) with inner node
`Keccak-256("pqtlsn/node" ‖ l ‖ r)`; the empty tree's root is zero.

`crates/pqtlsn-wire/tests/lean_kat.rs` computes the known answers checked here with `#guard` by
the Rust crate's frontier (`RecordStream`), so the frontier that streams the commitment and this
recursive definition agree on them. -/

namespace PqTlsn.Spec.Records

open PqTlsn.Spec.Keccak (keccak256Sponge)
open PqTlsn.Spec.Wire (Bytes ascii le)

set_option autoImplicit false

/-- Domain of the response records' commitment. -/
def responseDomain : Bytes := ascii "pqtlsn/resp/v1"
/-- Domain of the request records' commitment. -/
def requestDomain : Bytes := ascii "pqtlsn/req/v1"

/-- `Keccak-256("pqtlsn/node" ‖ l ‖ r)`. -/
def node (l r : Bytes) : Bytes := keccak256Sponge (ascii "pqtlsn/node" ++ l ++ r)

/-- RFC 6962 `MTH` over 32-byte leaves; the empty tree's root is zero. -/
def mth : List Bytes → Bytes
  | [] => List.replicate 32 0
  | [x] => x
  | x :: y :: rest =>
    let k := 2 ^ Nat.log2 (rest.length + 1)
    have hk1 : 1 ≤ k := Nat.one_le_two_pow
    have hk2 : k ≤ rest.length + 1 := Nat.log2_self_le (by omega)
    node (mth ((x :: y :: rest).take k)) (mth ((x :: y :: rest).drop k))
termination_by xs => xs.length
decreasing_by
  all_goals (simp only [List.length_take, List.length_drop, List.length_cons]; omega)

/-- AEAD tag length. -/
def tagLen : Nat := 16
/-- Largest protected record payload (ciphertext and tag), RFC 8446 §5.2. -/
def maxPayload : Nat := 2 ^ 14 + 256

/-- A protected application-data record's header, ciphertext and tag: `none` unless the header is
`17 03 03`, its length field is the rest of the record, at most `maxPayload`, with at least one
ciphertext byte. -/
def split (rec : Bytes) : Option (Bytes × Bytes × Bytes) :=
  let header := rec.take 5
  let len := 256 * (rec.getD 3 0).toNat + (rec.getD 4 0).toNat
  if 5 ≤ rec.length ∧ header.take 3 = [0x17, 3, 3] ∧ len = rec.length - 5 ∧ len ≤ maxPayload ∧ tagLen < len then
    some (header, (rec.drop 5).take (len - tagLen), rec.drop (rec.length - tagLen))
  else none

/-- `Keccak-256("pqtlsn/rhdr" ‖ i ‖ header ‖ tag)`. -/
def headerLeaf (i : Nat) (header tag : Bytes) : Bytes :=
  keccak256Sponge (ascii "pqtlsn/rhdr" ++ le 4 i ++ header ++ tag)

/-- `Keccak-256("pqtlsn/chunk" ‖ i ‖ j ‖ chunk)`. -/
def chunkLeaf (i j : Nat) (chunk : Bytes) : Bytes :=
  keccak256Sponge (ascii "pqtlsn/chunk" ++ le 4 i ++ le 4 j ++ chunk)

/-- A byte string in 64-byte chunks, the last shorter. -/
def chunks64 (b : Bytes) : List Bytes :=
  if b.length ≤ 64 then (if b = [] then [] else [b]) else b.take 64 :: chunks64 (b.drop 64)
termination_by b.length
decreasing_by simp only [List.length_drop]; omega

/-- The root of record `i`'s tree (`pqtlsn_wire::records::record_root`); `none` if it is not a
protected application-data record. -/
def recordRoot (i : Nat) (rec : Bytes) : Option Bytes :=
  (split rec).map fun (header, ct, tag) =>
    let cs := chunks64 ct
    mth (headerLeaf i header tag :: (List.range cs.length).zipWith (fun j c => chunkLeaf i j c) cs)

/-- The commitment to a direction's records (`pqtlsn_wire::records::commitment`):
`Keccak-256(domain ‖ sid ‖ n (4, LE) ‖ MTH(record roots))`; `none` if a record is not a protected
application-data record or there are `2^16` records or more. -/
def commitment (domain sid : Bytes) (recs : List Bytes) : Option Bytes := do
  let roots ← ((List.range recs.length).zip recs).mapM fun (i, r) => recordRoot i r
  if recs.length < 2 ^ 16 then some (keccak256Sponge (domain ++ sid ++ le 4 recs.length ++ mth roots)) else none

/-- `Keccak-256` of the records as the wire carried them, concatenated: the response commitment a
deferred application fixes (`pqtlsn_wire::records::buffer_commitment`). -/
def bufferCommitment (recs : List Bytes) : Bytes := keccak256Sponge recs.flatten

end PqTlsn.Spec.Records
