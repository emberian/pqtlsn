/-! # `PqTlsn.Spec.Aes` — AES (FIPS 197), the specification

FIPS 197 (2001, updated 2023), §5. Bytes are `UInt8` (bit `i` is the coefficient of `x^i` in
`GF(2^8) = GF(2)[x]/(x^8 + x^4 + x^3 + x + 1)`, §4). The state is sixteen bytes in the order of
§3.4: input byte `i` is `s[r, c]` with `i = r + 4 c`, and that is index `i` here. A word is four
bytes `[a0, a1, a2, a3]` (§3.5); the key schedule is the list of `4 (Nr + 1)` words, and round key
`j` is words `4 j .. 4 j + 3`, its byte `r + 4 c` being byte `r` of word `4 j + c`.

* `sbox`: §5.1.1, the multiplicative inverse in `GF(2^8)` (`0 ↦ 0`) followed by the affine map
  `b_i ⊕ b_{i+4} ⊕ b_{i+5} ⊕ b_{i+6} ⊕ b_{i+7} ⊕ c_i` with `c = 0x63`; the inverse is `b^254`.
* `keyExpansion`: Algorithm 2; `cipher`: Algorithm 1 (`SubBytes`, `ShiftRows`, `MixColumns`,
  `AddRoundKey`, the last round without `MixColumns`).

Kernel-checked vectors: the S-box at a few entries of Table 4, the AES-256 expansion of A.3
(`w[59]`), the AES-128 cipher example of Appendix B, and the 2001 edition's Appendix C.1 (AES-128)
and C.3 (AES-256) vectors. -/

namespace PqTlsn.Spec.Aes

set_option autoImplicit false

/-- §4.2: multiplication by `x`. -/
def xtime (b : UInt8) : UInt8 := (b <<< 1) ^^^ (if b &&& 0x80 = 0 then 0 else 0x1b)

/-- §4.2: multiplication in `GF(2^8)`, by shift and add over the eight bits of `b`. -/
def gmul (a b : UInt8) : UInt8 :=
  (List.range 8).foldl (fun (acc : UInt8 × UInt8) i =>
    (if (b >>> i.toUInt8) &&& 1 = 0 then acc.1 else acc.1 ^^^ acc.2, xtime acc.2)) (0, a) |>.1

/-- `b^254`, the inverse of `b ≠ 0` (and `0` for `0`), by square and multiply. -/
def ginv (b : UInt8) : UInt8 :=
  let b2 := gmul b b
  let b3 := gmul b2 b
  let b6 := gmul b3 b3
  let b12 := gmul b6 b6
  let b15 := gmul b12 b3
  let b30 := gmul b15 b15
  let b60 := gmul b30 b30
  let b120 := gmul b60 b60
  let b240 := gmul b120 b120
  let b252 := gmul b240 b12
  gmul b252 b2

def rotl8 (b : UInt8) (r : UInt8) : UInt8 := (b <<< r) ||| (b >>> (8 - r))

/-- §5.1.1, (5.2): the affine transformation over `GF(2)` applied to the inverse. -/
def sbox (b : UInt8) : UInt8 :=
  let v := ginv b
  v ^^^ rotl8 v 1 ^^^ rotl8 v 2 ^^^ rotl8 v 3 ^^^ rotl8 v 4 ^^^ 0x63

/-- Table 4 at `0x00, 0x01, 0x53, 0xff` (and `0x53` is the worked example of §5.1.1). -/
theorem sbox_table : sbox 0x00 = 0x63 ∧ sbox 0x01 = 0x7c ∧ sbox 0x53 = 0xed ∧ sbox 0xff = 0x16 := by
  decide +kernel

abbrev State := Vector UInt8 16
abbrev Word := Vector UInt8 4

def subBytes (s : State) : State := s.map sbox

/-- §5.1.2: row `r` is rotated left by `r`: `s'[r, c] = s[r, (c + r) mod 4]`. -/
def shiftRows (s : State) : State :=
  Vector.ofFn fun i : Fin 16 => s[i.val % 4 + 4 * ((i.val / 4 + i.val % 4) % 4)]'(by omega)

/-- §5.1.3 (5.6)–(5.9) on one column. -/
def mixColumn (a0 a1 a2 a3 : UInt8) : Word :=
  #v[xtime a0 ^^^ (xtime a1 ^^^ a1) ^^^ a2 ^^^ a3,
     a0 ^^^ xtime a1 ^^^ (xtime a2 ^^^ a2) ^^^ a3,
     a0 ^^^ a1 ^^^ xtime a2 ^^^ (xtime a3 ^^^ a3),
     (xtime a0 ^^^ a0) ^^^ a1 ^^^ a2 ^^^ xtime a3]

def mixColumns (s : State) : State :=
  Vector.ofFn fun i : Fin 16 =>
    let c := i.val / 4
    (mixColumn (s[4 * c]'(by omega)) (s[4 * c + 1]'(by omega)) (s[4 * c + 2]'(by omega))
      (s[4 * c + 3]'(by omega)))[i.val % 4]'(by omega)

/-- Round key `j` of the schedule `w` as sixteen bytes (zero past the end of `w`). -/
def roundKey (w : List Word) (j : Nat) : State :=
  Vector.ofFn fun i : Fin 16 => ((w.getD (4 * j + i.val / 4) #v[0, 0, 0, 0])[i.val % 4]'(by omega))

def addRoundKey (s k : State) : State := Vector.ofFn fun i => s[i] ^^^ k[i]

/-- §5.2 `Rcon[j]`: `[x^(j-1), 0, 0, 0]`. -/
def rcon (j : Nat) : UInt8 := (List.range (j - 1)).foldl (fun b _ => xtime b) 1

def subWord (w : Word) : Word := w.map sbox
def rotWord (w : Word) : Word := #v[w[1], w[2], w[3], w[0]]
def xorWord (a b : Word) : Word := Vector.ofFn fun i => a[i] ^^^ b[i]

/-- Lines 8-14 of Algorithm 2: word `i` from `w[i - 1]` and `w[i - Nk]`. -/
def nextWord (nk i : Nat) (prev back : Word) : Word :=
  let temp :=
    if i % nk = 0 then xorWord (subWord (rotWord prev)) #v[rcon (i / nk), 0, 0, 0]
    else if 6 < nk ∧ i % nk = 4 then subWord prev
    else prev
  xorWord back temp

/-- Words `i, i + 1, ..` for `count` more words, appended to the schedule `w` so far. -/
def expandFrom (nk : Nat) : Nat → Nat → List Word → List Word
  | 0, _, w => w
  | count + 1, i, w =>
    expandFrom nk count (i + 1) (w ++ [nextWord nk i (w.getD (i - 1) #v[0, 0, 0, 0]) (w.getD (i - nk) #v[0, 0, 0, 0])])

/-- The key as `nk` words. -/
def keyWords (key : List UInt8) (nk : Nat) : List Word :=
  (List.range nk).map fun i => #v[key.getD (4 * i) 0, key.getD (4 * i + 1) 0, key.getD (4 * i + 2) 0, key.getD (4 * i + 3) 0]

/-- Algorithm 2: `4 (nr + 1)` words. -/
def keyExpansion (key : List UInt8) (nk nr : Nat) : List Word :=
  expandFrom nk (4 * (nr + 1) - nk) nk (keyWords key nk)

/-- Rounds `j, j + 1, .., nr - 1` of Algorithm 1 (lines 5-10), each with `MixColumns`. -/
def middleRounds (w : List Word) : Nat → Nat → State → State
  | 0, _, s => s
  | n + 1, j, s => middleRounds w n (j + 1) (addRoundKey (mixColumns (shiftRows (subBytes s))) (roundKey w j))

/-- Algorithm 1, `CIPHER(in, Nr, w)`. -/
def cipher (nr : Nat) (w : List Word) (input : State) : State :=
  let s := addRoundKey input (roundKey w 0)
  let s := middleRounds w (nr - 1) 1 s
  addRoundKey (shiftRows (subBytes s)) (roundKey w nr)

def aes128 (key : List UInt8) (input : State) : State := cipher 10 (keyExpansion key 4 10) input
def aes256 (key : List UInt8) (input : State) : State := cipher 14 (keyExpansion key 8 14) input

/-- A.3: the last word of the AES-256 expansion of `603deb10 .. 0914dff4`. -/
theorem expansion_a3 :
    (keyExpansion [0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
      0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4] 8 14).getD 59
      #v[0, 0, 0, 0] = #v[0x70, 0x6c, 0x63, 0x1e] := by
  decide +kernel

/-- Appendix B: the cipher example. -/
theorem cipher_example_b :
    aes128 [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c]
      #v[0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34] =
      #v[0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32] := by
  decide +kernel

/-- FIPS 197 (2001) Appendix C.1, AES-128. -/
theorem aes128_c1 :
    aes128 [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]
      #v[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff] =
      #v[0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a] := by
  decide +kernel

/-- FIPS 197 (2001) Appendix C.3, AES-256. -/
theorem aes256_c3 :
    aes256 [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
      0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f]
      #v[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff] =
      #v[0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89] := by
  decide +kernel

end PqTlsn.Spec.Aes
