/-! # `PqTlsn.Spec.ChaCha20` — the RFC 8439 ChaCha20 block function, the specification

§2.3: the state is sixteen 32-bit words, `"expand 32-byte k"`, the key (eight little-endian
words), the block counter and the nonce (three little-endian words); twenty rounds as ten
double rounds of four column and four diagonal quarter rounds (§2.1, §2.3.1); the output is the
final state plus the initial one, word by word. `block_rfc8439` checks the §2.3.2 test vector in
the kernel. -/

namespace PqTlsn.Spec.ChaCha20

set_option autoImplicit false

abbrev State := Vector UInt32 16

def rotl (x : UInt32) (r : Nat) : UInt32 := UInt32.ofBitVec (x.toBitVec.rotateLeft r)

/-- §2.1 quarter round on words `a, b, c, d` of the state (§2.2). -/
def qr (s : State) (a b c d : Fin 16) : State :=
  let sa := s[a] + s[b]
  let sd := rotl (s[d] ^^^ sa) 16
  let sc := s[c] + sd
  let sb := rotl (s[b] ^^^ sc) 12
  let sa' := sa + sb
  let sd' := rotl (sd ^^^ sa') 8
  let sc' := sc + sd'
  let sb' := rotl (sb ^^^ sc') 7
  (((s.set a sa').set b sb').set c sc').set d sd'

/-- §2.3.1 `inner_block`: four column rounds, then four diagonal rounds. -/
def doubleRound (s : State) : State :=
  let s := qr s 0 4 8 12
  let s := qr s 1 5 9 13
  let s := qr s 2 6 10 14
  let s := qr s 3 7 11 15
  let s := qr s 0 5 10 15
  let s := qr s 1 6 11 12
  let s := qr s 2 7 8 13
  qr s 3 4 9 14

def rounds : Nat → State → State
  | 0, s => s
  | n + 1, s => rounds n (doubleRound s)

def initState (key : Vector UInt32 8) (ctr : UInt32) (nonce : Vector UInt32 3) : State :=
  #v[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, key[0], key[1], key[2], key[3], key[4], key[5],
     key[6], key[7], ctr, nonce[0], nonce[1], nonce[2]]

/-- §2.3 the ChaCha20 block function: the state after twenty rounds plus the initial state. -/
def block (key : Vector UInt32 8) (ctr : UInt32) (nonce : Vector UInt32 3) : State :=
  let s₀ := initState key ctr nonce
  let s := rounds 10 s₀
  Vector.ofFn fun i => s[i] + s₀[i]

/-- RFC 8439 §2.3.2: key `00 01 .. 1f`, counter 1, nonce `00 00 00 09 00 00 00 4a 00 00 00 00`;
the state at the end of the block function. Checked by the kernel. -/
theorem block_rfc8439 :
    block #v[0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, 0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c]
      1 #v[0x09000000, 0x4a000000, 0x00000000] =
    #v[0xe4e7f110, 0x15593bd1, 0x1fdd0f50, 0xc47120a3, 0xc7f4d1c7, 0x0368c033, 0x9aaa2204, 0x4e6cd4c3,
       0x466482d2, 0x09aa9f07, 0x05d7c214, 0xa2028bd9, 0xd19c12b5, 0xb94e16de, 0xe883d0cb, 0x4e3c50a2] := by
  decide +kernel

end PqTlsn.Spec.ChaCha20
