import PqTlsn.Spec.Aes
import PqTlsn.Spec.Gf128
import PqTlsn.Spec.Kdf

/-! # `PqTlsn.Spec.Gcm` — AES-128-GCM as TLS 1.3 uses it (NIST SP 800-38D, RFC 8446 §5.3)

* `ciph key x`: `CIPH_K(X)`, AES-128 of a 16-byte block (FIPS 197, `PqTlsn.Spec.Aes.aes128`).
* `counterBlock iv i = IV ‖ [i]32`: for a 96-bit IV, `J0 = counterBlock iv 1` (SP 800-38D §7.1
  step 2) and `inc32^k(J0) = counterBlock iv (1 + k)` (§6.2, the counter never wraps for a TLS
  record).
* `gctr key iv c0 X`: `GCTR_K(counterBlock iv c0, X)` (§6.5): byte `j` of the output is `X[j]`
  XOR byte `j mod 16` of `CIPH_K(counterBlock iv (c0 + j / 16))`; a partial last block uses the
  leading bytes of its keystream block.
* `ghashBlocks A C = A ‖ 0^v ‖ C ‖ 0^u ‖ [len(A)]64 ‖ [len(C)]64` as 16-byte blocks (§7.1 step 5).
* `tag key iv A C`: Algorithm 4 (`GCM-AE_K(IV, P, A)`) step 6 with `t = 128`:
  `T = GCTR_K(J0, GHASH_H(ghashBlocks A C))` with `H = CIPH_K(0^128)`.
* `decrypt key iv C`: Algorithm 5 step 3, `P = GCTR_K(inc32(J0), C)`.
* `recordNonce iv seq`: RFC 8446 §5.3, the per-record nonce `iv XOR (0^32 ‖ [seq]64)`.

`tag_case2` checks the definitions against the GCM specification's test case 2 (McGrew and
Viega) in the kernel; the emitted circuits are checked against all of them in `pqtlsn-mpc`. -/

namespace PqTlsn.Spec.Gcm

open PqTlsn.Spec.Aes PqTlsn.Spec.Gf128

set_option autoImplicit false

/-- `CIPH_K(X)` for a 16-byte block (bytes past the list's end read as zero). -/
def ciph (key x : List UInt8) : List UInt8 := (aes128 key (Vector.ofFn fun i => x.getD i.val 0)).toList

/-- `[n]32`, big-endian. -/
def be32 (n : Nat) : List UInt8 := (List.range 4).map fun i => UInt8.ofNat (n / 2 ^ (8 * (3 - i)))

/-- `IV ‖ [i mod 2^32]32` for a 96-bit `IV`. -/
def counterBlock (iv : List UInt8) (i : Nat) : List UInt8 := iv ++ be32 (i % 2 ^ 32)

/-- `GCTR_K(counterBlock iv c0, X)`, block by block: block `i` of `X` (the last one possibly
partial) XOR the leading bytes of `CIPH_K(counterBlock iv (c0 + i))`. -/
def gctr (key iv : List UInt8) (c0 : Nat) (x : List UInt8) : List UInt8 :=
  (List.range ((x.length + 15) / 16)).flatMap fun i =>
    List.zipWith (· ^^^ ·) ((x.drop (16 * i)).take 16) (ciph key (counterBlock iv (c0 + i)))

/-- `X ‖ 0^v`, to a whole number of blocks. -/
def pad16 (x : List UInt8) : List UInt8 := x ++ List.replicate ((16 - x.length % 16) % 16) 0

/-- The 16-byte blocks of `x` (its length a multiple of 16). -/
def blocks (x : List UInt8) : List (List UInt8) :=
  (List.range (x.length / 16)).map fun i => (x.drop (16 * i)).take 16

/-- `[len(A)]64 ‖ [len(C)]64`, lengths in bits. -/
def lenBlock (a c : Nat) : List UInt8 := PqTlsn.Spec.Kdf.be64 (8 * a) ++ PqTlsn.Spec.Kdf.be64 (8 * c)

/-- `A ‖ 0^v ‖ C ‖ 0^u ‖ [len(A)]64 ‖ [len(C)]64`, as blocks. -/
def ghashBlocks (a c : List UInt8) : List (List UInt8) :=
  blocks (pad16 a) ++ blocks (pad16 c) ++ [lenBlock a.length c.length]

/-- `GHASH_H(X_1 .. X_m)` (Algorithm 2) of 16-byte blocks, as a block. -/
def ghashB (h : List UInt8) (xs : List (List UInt8)) : List UInt8 := toBlock (ghash (ofBlock h) (xs.map ofBlock))

/-- `H = CIPH_K(0^128)`. -/
def hashKey (key : List UInt8) : List UInt8 := ciph key (List.replicate 16 0)

/-- Algorithm 4 step 6 (`t = 128`): `T = GCTR_K(J0, GHASH_H(ghashBlocks A C))`, `J0 = counterBlock iv 1`. -/
def tag (key iv a c : List UInt8) : List UInt8 := gctr key iv 1 (ghashB (hashKey key) (ghashBlocks a c))

/-- Algorithm 5 step 3: `P = GCTR_K(inc32(J0), C)`. -/
def decrypt (key iv c : List UInt8) : List UInt8 := gctr key iv 2 c

/-- RFC 8446 §5.3: `iv XOR (0^32 ‖ [seq]64)`. -/
def recordNonce (iv : List UInt8) (seq : Nat) : List UInt8 :=
  List.zipWith (· ^^^ ·) iv ([0, 0, 0, 0] ++ PqTlsn.Spec.Kdf.be64 seq)

/-- GCM specification test case 2 (`K = 0^128`, `IV = 0^96`, one zero block, no AAD): the
ciphertext, its decryption and the tag. -/
theorem tag_case2 :
    gctr (List.replicate 16 0) (List.replicate 12 0) 2 (List.replicate 16 0) = [0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78] ∧
    decrypt (List.replicate 16 0) (List.replicate 12 0) [0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78] = List.replicate 16 0 ∧
    tag (List.replicate 16 0) (List.replicate 12 0) [] [0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78] = [0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf] := by
  decide +kernel

/-- RFC 8446 §5.3 on RFC 8448 §3's server application write IV: sequence numbers 0 and 1. -/
theorem record_nonce_example :
    recordNonce [0x5d, 0x31, 0x3e, 0xb2, 0x67, 0x12, 0x76, 0xee, 0x13, 0x00, 0x0b, 0x30] 0 = [0x5d, 0x31, 0x3e, 0xb2, 0x67, 0x12, 0x76, 0xee, 0x13, 0x00, 0x0b, 0x30] ∧ recordNonce [0x5d, 0x31, 0x3e, 0xb2, 0x67, 0x12, 0x76, 0xee, 0x13, 0x00, 0x0b, 0x30] 1 = [0x5d, 0x31, 0x3e, 0xb2, 0x67, 0x12, 0x76, 0xee, 0x13, 0x00, 0x0b, 0x31] := by
  decide +kernel

end PqTlsn.Spec.Gcm
