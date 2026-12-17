import PqTlsn.Spec.Records

/-! # `PqTlsn.Spec.WireKat` — known answers tying `PqTlsn.Spec.Wire` and `PqTlsn.Spec.Records` to the Rust

Each value below is computed here by the Lean definitions (`#guard`, evaluated when the module is
built) and in `crates/pqtlsn-wire/tests/lean_kat.rs` by the Rust crate's own functions
(`Statement::to_bytes` and `digest`, `records::commitment` through its frontier,
`records::record_root`, the digests, `signed::encode` and `Signed::parse`, `template::list_digest`),
against the same hex constants. A change to either side that moves a byte fails one of them. -/

namespace PqTlsn.Spec.WireKat

open PqTlsn.Spec.Wire PqTlsn.Spec.Records PqTlsn.Spec.Keccak

set_option autoImplicit false

def toHex (b : List UInt8) : String :=
  let d (k : Nat) : Char := if k < 10 then Char.ofNat (48 + k) else Char.ofNat (87 + k)
  String.join (b.map fun x => String.ofList [d (x.toNat / 16), d (x.toNat % 16)])

def rep (n x : Nat) : List UInt8 := List.replicate n (UInt8.ofNat x)

/-- A core with a distinct byte in every field. -/
def core : Core :=
  { sid := rep 32 3, context := rep 32 4, timeUnix := 1765000000, group := 0x11ec, suite := 0x1303,
    serverId := rep 32 5, template := rep 32 8, reqCommit := rep 32 9, satsCommit := rep 32 7, catsCommit := rep 32 16,
    seatKeys := rep 32 14, shareRoot := rep 32 10 }

def relayed : Statement := .shared ⟨core, 1, 2, 1, 3, 2, rep 32 6, .relayed (rep 32 11)⟩
def deferred : Statement := .shared ⟨core, 1, 0, 0, 1, 1, rep 32 6, .deferred (rep 32 13)⟩
def resumed : Statement := .resumed ⟨core, 1, rep 32 12⟩
def sealed : Statement := .shared ⟨{ core with suite := 0x1302 }, 2, 0, 5, 1, 1, rep 32 6, .sealed (rep 32 15)⟩

/-- Records of 10, 200 (four chunks) and 1 ciphertext bytes. -/
def recA : List UInt8 := [0x17, 3, 3, 0, 26] ++ (List.range 26).map UInt8.ofNat
def recB : List UInt8 := [0x17, 3, 3, 0, 216] ++ (List.range 216).map fun i => UInt8.ofNat (i * 7 + 1)
def recC : List UInt8 := [0x17, 3, 3, 0, 17] ++ rep 17 0xee

#guard toHex (digest relayed) = "f37f5f8da1e87c0bde85b8bc712bc13d470b449070611afa3900a402e3bc3b15"
#guard toHex (digest deferred) = "92ee91dcce3e2d1c350f963924aa2f5cb7d0be118317a65d729a44f30b4e007b"
#guard toHex (digest resumed) = "fe7c702863141b20a349b87af048ad202ee21b458fb6cca2ed279947c8b630a9"
#guard toHex (digest sealed) = "59fbb53b3458d054fef4171adc8a393447989ddd62c6ab30360d4949d54781fb"
#guard [relayed, deferred, resumed, sealed].all fun s => parse (encode s) == some s
#guard (encode relayed).length == 387 && (encode resumed).length == 351
#guard toHex (keccak256Sponge ((List.range 200).map UInt8.ofNat)) = "bfb0aa97863e797943cf7c33bb7e880bb4543f3d2703c0923c6901c2af57b890"
#guard (recordRoot 0 recB).map toHex = some "08d71942836303a43a5eb05e0421a65285a54593c5809bcf2d41c915f3e6dac6"
#guard (commitment requestDomain (rep 32 3) [recA, recB, recC]).map toHex = some "679c410c30932ac9330f8cf904e6efdf7cc4f6d19806ec5e7feae2a4daf2c4c6"
#guard (commitment responseDomain (rep 32 3) [recB, recA]).map toHex = some "e25e2999b3ca7e72ae3519a3edbbb9860bc7a05ee6290f325314837c4fbb29f3"
#guard (serverId (ascii "api.anthropic.com") (rep 32 5)).map toHex = some "b92fdc4e6039f0e6d87f22901f7f69cb4dae6b81841385ea61cb1796eb5adb9b"
#guard toHex (catsCommitment (rep 32 9)) = "78b752b8ec25e59058a56e3cd252a2bf52bc4973453e64f8765f71e7b9552c22"
#guard toHex (satsCommitment (rep 48 9)) = "c88d4e5fb231c21e4bce0c44945c36e13ad4bdf70f16ce8ad2bd591a6631dfe1"
#guard (listDigest (templateEncode (ascii "GET / HTTP/1.1\r\nx: \x00\x00\r\n\r\n") [(19, 21)] ++
    templateEncode (ascii "GET /b HTTP/1.1\r\n\r\n") [])).map toHex = some "750fe9a2cc2132db63deab8baa37dc72dbde4c850a68cac9bd09ba6776c79a0c"

/-- A signed message of a 2-of-2 relayed statement whose digests are those of its tail. -/
def signedX : Signed :=
  let t := (rep 32 1, rep 32 2, rep 32 33)
  let shares := [rep 32 21, rep 32 22]
  let c := { core with serverId := (serverId (ascii "example.com") (rep 32 5)).getD [], shareRoot := shareRoot shares }
  ⟨.shared ⟨c, 1, 0, 0, 2, 2, (transcriptId t.1 t.2.1 t.2.2).getD [], .relayed (rep 32 11)⟩, ascii "example.com", rep 32 5, some t, shares⟩

#guard parseSigned (signedMessage signedX) == some signedX
#guard toHex (keccak256Sponge (signedMessage signedX)) = "306358e1bb33f29dd1ff6faed83d9a256a553620413da0fe3318a95d2131e24f"

end PqTlsn.Spec.WireKat
