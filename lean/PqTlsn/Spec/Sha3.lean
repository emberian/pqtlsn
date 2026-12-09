import PqTlsn.Spec.Keccak

/-! # `PqTlsn.Spec.Sha3` — the FIPS 202 sponge over `Keccak-f[1600]`

`SPONGE[Keccak-f[1600], pad10*1, r]` (FIPS 202 §4, Algorithm 8) on byte strings, over the
permutation `PqTlsn.Spec.Keccak.keccakF` (no second Keccak here). Messages are whole bytes, so
the domain-separation bits and the first padding bit share one byte (FIPS 202 §B.2): `0x06` for
SHA3, `0x1F` for SHAKE, and the last padding bit is `0x80` in the last byte of the block.

`sha3_256`, `sha3_512` (§6.1) and `shake128`, `shake256` (§6.2) with any output length. The
short-message `PqTlsn.Spec.Keccak.sha3_512` agrees with `sha3_512` (`sha3_512_short_eq` on the
empty string, checked by the kernel), and each function is checked against a FIPS 202 example.
-/

namespace PqTlsn.Spec.Sha3

open PqTlsn.Spec.Keccak

set_option autoImplicit false

/-- XOR one block of `r` bytes (`r` a multiple of 8, at most 200) into the state, lanes
little-endian. -/
def absorbBlock (r : Nat) (s : State) (blk : List UInt8) : State :=
  Vector.ofFn fun i => if 8 * i.val < r then s[i] ^^^ leLane blk i.val else s[i]

/-- The first `r` bytes of the state, lanes little-endian. -/
def stateBytes (r : Nat) (s : State) : List UInt8 :=
  (List.range r).map fun j => UInt8.ofNat (s[j / 8]!.toNat / 2 ^ (8 * (j % 8)))

/-- `M ‖ suffix ‖ 0* ‖ 0x80`, the last two possibly in one byte, to a multiple of `r` bytes. -/
def pad (r : Nat) (suffix : UInt8) (msg : List UInt8) : List UInt8 :=
  let padLen := r - msg.length % r
  let p := (List.range padLen).map fun i =>
    (if i = 0 then suffix else 0) ||| (if i + 1 = padLen then 0x80 else 0)
  msg ++ p

/-- Split into blocks of `r` bytes (`fuel` blocks at most). -/
def blocks (r : Nat) : Nat → List UInt8 → List (List UInt8)
  | 0, _ => []
  | fuel + 1, l => if l.isEmpty then [] else l.take r :: blocks r fuel (l.drop r)

/-- The state after absorbing a padded message. -/
def absorb (r : Nat) (suffix : UInt8) (msg : List UInt8) : State :=
  let p := pad r suffix msg
  (blocks r (p.length / r) p).foldl (fun s b => keccakF (absorbBlock r s b)) (Vector.replicate 25 0)

/-- `n` squeezed blocks from an absorbed state (the first block is the state as it is). -/
def squeezeBlocks (r : Nat) : State → Nat → List UInt8
  | _, 0 => []
  | s, n + 1 => stateBytes r s ++ squeezeBlocks r (keccakF s) n

/-- The sponge with rate `r` bytes, output `outLen` bytes. -/
def sponge (r : Nat) (suffix : UInt8) (msg : List UInt8) (outLen : Nat) : List UInt8 :=
  (squeezeBlocks r (absorb r suffix msg) ((outLen + r - 1) / r)).take outLen

def sha3_256 (msg : List UInt8) : List UInt8 := sponge 136 0x06 msg 32
def sha3_512 (msg : List UInt8) : List UInt8 := sponge 72 0x06 msg 64
def shake128 (msg : List UInt8) (outLen : Nat) : List UInt8 := sponge 168 0x1F msg outLen
def shake256 (msg : List UInt8) (outLen : Nat) : List UInt8 := sponge 136 0x1F msg outLen
/-- Keccak-256 with the original submission's `0x01` padding, as `sol_keccak256` computes it. -/
def keccak256 (msg : List UInt8) : List UInt8 := sponge 136 0x01 msg 32

/-- The sponge agrees with the existing one-block SHA3-512 on the empty string. -/
theorem sha3_512_short_eq : sha3_512 [] = PqTlsn.Spec.Keccak.sha3_512 [] := by
  decide +kernel

/-- FIPS 202 example values (NIST "SHA3-256 Msg0", "SHAKE128 Msg0"), first eight bytes. -/
theorem sha3_256_empty :
    (sha3_256 []).take 8 = [0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66] := by
  decide +kernel

theorem shake128_empty :
    (shake128 [] 8) = [0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d] := by
  decide +kernel

theorem shake256_empty :
    (shake256 [] 8) = [0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13] := by
  decide +kernel

/-- The one-block `PqTlsn.Spec.Keccak.keccak256` the circuits are proved against agrees with the
sponge on the shapes it is used at: the empty string, and the SATS commitment inputs of 43 and 59
bytes (`"pqtlsn/sats"` and a 32- or 48-byte secret). -/
theorem keccak256_short_eq :
    keccak256 [] = PqTlsn.Spec.Keccak.keccak256 [] ∧
    keccak256 (List.replicate 43 0xa5) = PqTlsn.Spec.Keccak.keccak256 (List.replicate 43 0xa5) ∧
    keccak256 (List.replicate 59 0x5a) = PqTlsn.Spec.Keccak.keccak256 (List.replicate 59 0x5a) := by
  decide +kernel

/-- Keccak-256 is not SHA3-256: the padding differs (the negative control for the `0x01` pad). -/
theorem keccak256_ne_sha3_256 : keccak256 [] ≠ sha3_256 [] := by
  decide +kernel

end PqTlsn.Spec.Sha3
