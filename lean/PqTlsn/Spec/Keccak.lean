/-! # `PqTlsn.Spec.Keccak` — FIPS 202 `Keccak-f[1600]`, the specification

The state is 25 lanes of 64 bits, lane `x + 5 y` (FIPS 202 §3.1.2 with `w = 64`; bit `z` of a lane
is bit `z` of the `UInt64`, so the byte order of §3.1.2 is little-endian). One round is
`ι ∘ χ ∘ π ∘ ρ ∘ θ` (§3.2.1–3.2.5, Algorithm 7). `ρ` and `π` are written together: position
`i` of `π (ρ A)` is lane `piSrc[i]` of `A` rotated left by `rhoAt[i]`. The tables and the round
constants are those of `Qsag.Oracle.Keccak` (dregg-winter-workshop `qsag/lean`), which checks them
against the FIPS 202 SHA3 test vectors; here `keccakF_zero` checks the permutation of the zero
state against the Keccak team's published intermediate values. -/

namespace PqTlsn.Spec.Keccak

set_option autoImplicit false

abbrev State := Vector UInt64 25

def rotl (x : UInt64) (r : Nat) : UInt64 := UInt64.ofBitVec (x.toBitVec.rotateLeft r)

/-- `π`: position `x + 5 y` of `π A` is lane `(x + 3 y) mod 5 + 5 x` of `A` (§3.2.3). -/
def piSrc : Vector (Fin 25) 25 :=
  #v[0, 6, 12, 18, 24, 3, 9, 10, 16, 22, 1, 7, 13, 19, 20, 4, 5, 11, 17, 23, 2, 8, 14, 15, 21]

/-- `ρ` offsets (§3.2.2, Table 2), indexed by the position after `π`. -/
def rhoAt : Vector Nat 25 :=
  #v[0, 44, 43, 21, 14, 28, 20, 3, 45, 61, 1, 6, 25, 8, 18, 27, 36, 10, 15, 56, 62, 55, 39, 41, 2]

/-- §3.2.5 round constants `RC[i_r]`. -/
def roundConstants : List UInt64 := [
  0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
  0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
  0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
  0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
  0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
  0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]

/-- `C[x] = A[x] ⊕ A[x+5] ⊕ A[x+10] ⊕ A[x+15] ⊕ A[x+20]`. -/
def column (s : State) (x : Nat) (h : x < 5) : UInt64 :=
  s[x] ^^^ s[x + 5] ^^^ s[x + 10] ^^^ s[x + 15] ^^^ s[x + 20]

/-- §3.2.1: `A'[x + 5y] = A[x + 5y] ⊕ C[x - 1] ⊕ rotl(C[x + 1], 1)`. -/
def theta (s : State) : State :=
  Vector.ofFn fun i =>
    s[i] ^^^ (column s ((i.val % 5 + 4) % 5) (by omega) ^^^
      rotl (column s ((i.val % 5 + 1) % 5) (by omega)) 1)

def rhoPi (s : State) : State :=
  Vector.ofFn fun i => rotl s[piSrc[i]] rhoAt[i]

/-- §3.2.4: `A'[x + 5y] = A[x + 5y] ⊕ (¬A[x+1 + 5y] ∧ A[x+2 + 5y])`. -/
def chi (s : State) : State :=
  Vector.ofFn fun i =>
    s[i] ^^^ (~~~ s[5 * (i.val / 5) + (i.val % 5 + 1) % 5]'(by omega) &&&
      s[5 * (i.val / 5) + (i.val % 5 + 2) % 5]'(by omega))

def iota (s : State) (rc : UInt64) : State := s.set 0 (s[0] ^^^ rc)

def round (s : State) (rc : UInt64) : State := iota (chi (rhoPi (theta s))) rc

/-- `Keccak-f[1600]`: the 24 rounds. -/
def keccakF (s : State) : State := roundConstants.foldl round s

/-- The permutation of the all-zero state, lanes 0, 1 and 24 (Keccak team, `KeccakF-1600`
intermediate values), checked by the kernel. -/
theorem keccakF_zero :
    (keccakF (Vector.replicate 25 0))[0] = 0xF1258F7940E1DDE7 ∧
    (keccakF (Vector.replicate 25 0))[1] = 0x84D5CCF933C0478A ∧
    (keccakF (Vector.replicate 25 0))[24] = 0xEAF1FF7B5CECA249 := by
  decide +kernel

end PqTlsn.Spec.Keccak

namespace PqTlsn.Spec.Keccak

/-! ## SHA3-512 of a message shorter than one block (FIPS 202 §6.1, B.2) -/

/-- Lane `i` of a byte string: bit `j` of the lane is bit `j mod 8` of byte `8 i + j / 8`
(FIPS 202 §B.1, little-endian lanes). -/
def leLane (b : List UInt8) (i : Nat) : UInt64 :=
  UInt64.ofBitVec ((BitVec.ofBoolListLE ((List.range 64).map fun j =>
    (b.getD (8 * i + j / 8) 0).toBitVec.getLsbD (j % 8))).setWidth 64)

/-- The SHA3-512 block of a message of at most 70 bytes: `M ‖ 0x06 ‖ 0* ‖ 0x80`, 72 bytes. -/
def sha3_512Block (msg : List UInt8) : List UInt8 :=
  msg ++ [0x06] ++ List.replicate (70 - msg.length) 0 ++ [0x80]

/-- SHA3-512 of a message of at most 70 bytes: one permutation of the block in the rate (nine
lanes), the digest the first 64 bytes of the state, lane by lane little-endian. -/
def sha3_512 (msg : List UInt8) : List UInt8 :=
  let s : State := Vector.ofFn fun i => if i.val < 9 then leLane (sha3_512Block msg) i.val else 0
  let o := keccakF s
  (List.range 64).map fun j => UInt8.ofNat (o[j / 8]!.toNat / 2 ^ (8 * (j % 8)))

/-- FIPS 202 SHA3-512 of the empty string, checked by the kernel. -/
theorem sha3_512_empty : (sha3_512 []).take 8 = [0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5] := by
  decide +kernel

end PqTlsn.Spec.Keccak
