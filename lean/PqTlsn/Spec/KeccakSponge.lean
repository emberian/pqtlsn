import PqTlsn.Spec.Keccak

/-! # `PqTlsn.Spec.KeccakSponge` — Keccak-256 of a message of any length (`0x01` padding)

`PqTlsn.Spec.Keccak.keccak256` is the one-block function the emitted circuits are stated with
(messages of at most 134 bytes). `keccak256Sponge` is the whole sponge of the Keccak submission at
rate 136 (FIPS 202 §4 with the legacy multi-rate padding `0x01 ‖ 0* ‖ 0x80`, `0x81` when one byte
pads): the hash `pqtlsn_wire::Keccak` names, as `sol_keccak256` and Ethereum compute it. The two
agree on every message the one-block function takes (`keccak256Sponge_eq`), so a value specified
with the sponge meets the circuits' theorems. -/

namespace PqTlsn.Spec.Keccak

set_option autoImplicit false

/-- The padded message: `M ‖ 0x01 ‖ 0* ‖ 0x80` to the next multiple of 136 bytes (one byte
`0x81` when one byte is left). -/
def keccakPad (msg : List UInt8) : List UInt8 :=
  let r := 136 - msg.length % 136
  if r = 1 then msg ++ [0x81] else msg ++ [0x01] ++ List.replicate (r - 2) 0 ++ [0x80]

/-- A list cut into 136-byte blocks (the last one shorter if the length is not a multiple). -/
def blocks136 (l : List UInt8) : List (List UInt8) :=
  if l.length ≤ 136 then [l] else l.take 136 :: blocks136 (l.drop 136)
termination_by l.length
decreasing_by simp only [List.length_drop]; omega

/-- One absorption: the block xored into the seventeen rate lanes, then `Keccak-f[1600]`. -/
def absorb (s : State) (blk : List UInt8) : State :=
  keccakF (Vector.ofFn fun i => if i.val < 17 then s[i] ^^^ leLane blk i.val else s[i])

/-- The first 32 bytes of a state, lane by lane little-endian. -/
def squeeze32 (o : State) : List UInt8 :=
  (List.range 32).map fun j => UInt8.ofNat (o[j / 8]!.toNat / 2 ^ (8 * (j % 8)))

/-- Keccak-256 of any message: absorb the padded message block by block from the zero state,
squeeze 32 bytes. -/
def keccak256Sponge (msg : List UInt8) : List UInt8 :=
  squeeze32 ((blocks136 (keccakPad msg)).foldl absorb (Vector.replicate 25 0))

theorem keccakPad_short (msg : List UInt8) (h : msg.length ≤ 134) : keccakPad msg = keccak256Block msg := by
  have hm : msg.length % 136 = msg.length := Nat.mod_eq_of_lt (by omega)
  have h1 : ¬ (136 - msg.length = 1) := by omega
  unfold keccakPad keccak256Block
  simp only [hm, h1, ↓reduceIte, show 136 - msg.length - 2 = 134 - msg.length by omega]

/-- Absorbing one block into the zero state is filling the rate with it. -/
theorem absorb_zero (blk : List UInt8) :
    absorb (Vector.replicate 25 0) blk = keccakF (Vector.ofFn fun i => if i.val < 17 then leLane blk i.val else 0) := by
  have hs : (Vector.ofFn fun i : Fin 25 =>
      if i.val < 17 then (Vector.replicate 25 (0 : UInt64))[i] ^^^ leLane blk i.val else (Vector.replicate 25 (0 : UInt64))[i]) =
      Vector.ofFn fun i : Fin 25 => if i.val < 17 then leLane blk i.val else 0 := by
    apply Vector.ext
    intro i hi
    simp only [Vector.getElem_ofFn, Fin.getElem_fin, Vector.getElem_replicate]
    split <;> simp
  unfold absorb
  rw [hs]

/-- **The sponge is the one-block function on short messages.** For every message of at most 134
bytes, `keccak256Sponge` equals `PqTlsn.Spec.Keccak.keccak256`, the function the emitted circuits'
theorems are stated with. -/
theorem keccak256Sponge_eq (msg : List UInt8) (h : msg.length ≤ 134) : keccak256Sponge msg = keccak256 msg := by
  have hb : (keccak256Block msg).length ≤ 136 := by simp [keccak256Block]; omega
  have hblk : blocks136 (keccak256Block msg) = [keccak256Block msg] := by
    rw [blocks136]; simp only [hb, ↓reduceIte]
  unfold keccak256Sponge
  rw [keccakPad_short msg h, hblk, List.foldl_cons, List.foldl_nil, absorb_zero]
  rfl

/-- The 32-byte digest. -/
theorem keccak256Sponge_length (msg : List UInt8) : (keccak256Sponge msg).length = 32 := by
  simp [keccak256Sponge, squeeze32]

end PqTlsn.Spec.Keccak
