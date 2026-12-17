# pqtlsn

A notary for TLS 1.3 connections whose key exchange is post-quantum, where no single party ever holds the
client's keys.

A **prover** and one **notary**, or a prover and a **quorum of notary seats**, together act as the TLS client
towards an ordinary server (`X25519MLKEM768` 0x11EC, `MLKEM1024` 0x0202, `MLKEM768` 0x0201). Every seat checks
the server's certificate itself, the seats sign what crossed the wire, and the key that decrypts the server's
response is released only after the response ciphertext is committed. The result is a receipt, signed with
ML-DSA-87, that a third party can check: this server sent this response to this request.

**Status (2026-12-10): research code under active development. It has not been audited. Interfaces, wire
formats and numbers change daily. Do not rely on it for anything of value.**

What it does today, against live servers: notarize an HTTPS exchange with `api.anthropic.com`,
`api.openai.com`, `generativelanguage.googleapis.com`, `www.google.com` and `pq.cloudflareresearch.com`, with a
credential header hidden from the notary and a prompt of kilobytes (so far with placeholder credentials, so the
notarized responses are the servers' authentication errors).

Our claim, stated narrowly: ML-KEM decapsulation with a secret-shared key, against a stock TLS 1.3 server,
implemented and measured, for two parties and for a `(t, N)` quorum, with the circuits it evaluates emitted
from Lean together with proofs that they compute what the standards specify.

**pqtlsn and sol-pqtlsn are separate projects.** pqtlsn, the notary, has nothing to do with Solana: its
receipts are checked by anyone with `pqtlsn verify` and the seats' keys. sol-pqtlsn, a set of Solana programs
that ask an HTTPS API a question and decrypt the answer on-chain, is built on the notary and shares this
repository for convenience. It has its own section below and its own documents (`docs/`, `sol/`). The notary
knows it only through one seam, `pqtlsn_mpc::release` (the deferred release order,
`pqtlsn_wire::table::Release::Deferred`, in which the seat waits for an application's commitment to the
response before it releases); everything that reads or writes a chain lives under `sol/`, and no notary crate
depends on it (`ci/separation.sh -p pqtlsn-mpc`).

## What is here

The notary:

| Crate | Content |
|---|---|
| `pqtlsn-wire` | No dependencies (`no_std`; the receipt and template bytes with feature `alloc`): the statement the seats sign and the signed message, the digests, the record commitment and its Merkle tree, the receipt's and the request template's bytes, the table of sessions. Its Lean specification is `lean/PqTlsn/Spec/Wire.lean` and `Records.lean`, tied to it by known answers (`WireKat.lean`, `tests/lean_kat.rs`) |
| `pqtlsn-crypto` | ML-KEM-768/1024 (FIPS 203) with additive key-share helpers, ML-DSA-87 (via `fips204`), SHA-2, SHA-3, HKDF, the RFC 8446 key schedule, ChaCha20-Poly1305, AES-GCM, X25519 and Wei25519, Masny-Rindal base OT over ML-KEM-1024's K-PKE, OT extension |
| `pqtlsn-mpc` | The shared TLS client: key generation, decapsulation and key schedule on shares, request encryption with prover-private bytes, the request-tag check (`reqtag`), the opt-in response check (`respcheck`), deferred release. The evaluation engines behind one trait, `HandshakeEngine` (below), including the Ticket to Hide resumption engine (`resumption`), and a one-party `ClearEngine` behind the same trait; the driver that runs any of them against a server over TCP (`notarize`); the prover and notary in separate processes (`remote`); receipts and their verifier (`receipt`) |
| `pqtlsn-tls` | What every party checks about a TLS 1.3 handshake it helps complete: the hello binding, the encrypted server flight, WebPKI; records and handshake messages; the HTTP/1.1 request. It holds no key material |
| `pqtlsn-transport`, `pqtlsn-host`, `seat/` | A two-party notary seat in a browser tab: the notary compiled to `wasm32-unknown-unknown` (`seat/wasm`), the host functions a Web Worker supplies (`pqtlsn-host`), and the prover's end of the transports a tab can dial (WebTransport, and WebSocket over TLS where UDP is blocked), and a relay both dial for a prover without a public address: `pqtlsn-transport`) |
| `lean/` | Lean 4: circuits as XOR-AND rows with theorems that the emitted circuit computes its specification: SHA-256 and SHA-512 compression, Keccak-f[1600], the ChaCha20 block, AES, GF(2^128) multiplication, the rounded ML-KEM decode, the request-tag and response-check verdicts, and the handshake and application-key stages as whole programs that output what RFC 8446 specifies. The Rust side evaluates no gate outside the emitted, pinned artifacts; some stages are whole Lean programs, others are composed in Rust from the emitted circuits, with tests and no theorem about the composition (which are which: "Machine-checked", below) |
| `lean-games/` | Lean 4 with Mathlib, separate from `lean/`: proofs about the FIPS 203 definitions in `lean/`. Computing on shares is ML-KEM; the decryption-failure probability on shares is bounded; the KEM without the Fujisaki-Okamoto re-encryption, with keys derived as TLS 1.3 derives them, is IND-1CCA in the random-oracle model for `G` and HMAC (`MlKem.tls_real_bound_sha256`: advantage at most `4 (q + 1) · Adv^{IND-CPA}` of an explicit reduction `+ 6 q (q + 1) / 2^256 +` twice a transcript-hash collision); the same with every Derive-Secret of the handshake secret but `"derived"` opened, as the session opens `CHTS` and `SHTS` (`MlKem.tls_open_real_bound_sha256`), and the master secret below it (`MlKem.ms_real_bound_sha256`); HKDF-Extract of `K ‖ ss` is split-key pseudorandom when `K` is the adversary's and `ss` comes from an abstract secret source (`PqTlsnGames.sk_le`; X25519 is not formalised, so reading the source as X25519 rests on assuming its CDH problem hard); the one-query attack on the unbound KEM is an adversary in the same game (`lean-games/README.md`) |
| `pqtlsn-cli` | The `pqtlsn` binary and the library under it (`pqtlsn_cli`: the prover's session client, the notary daemon and its TOML configuration, the signer). Commands: `notarize` (the notary in this process, `--notary host:port`, a browser seat over `--notary-webtransport` or `--notary-relay`, or `--quorum T/N --roster FILE`), `verify`, `probe`, `template`, `notary serve` (`--config FILE` or `--ephemeral`), `notary signer`, `notary key`, `relay` (for provers without a public address: browser seats dial it and it splices each to its prover, carrying the sealed session unread) |

sol-pqtlsn (a separate project, below):

| Crate | Content |
|---|---|
| `pqtlsn-sol-wire` | `no_std`, no dependencies: the bytes the seat, the prover and the programs share (the statement, the record commitment, Jorts Everyday80 verification, account and instruction layouts, the attestation layouts) |
| `pqtlsn-sbf-crypto`, `pqtlsn-sol-extract` | ChaCha20-Poly1305, AES-128-GCM and HKDF without a heap for SBF; the streaming HTTP/JSON extractor |
| `pqtlsn-attest` | The Intel TDX quote check one attested seat's registration runs on-chain and every reader runs off-chain |
| `sol/` (its own cargo workspace) | The program, its client `pqtlsn-sol`, the example consumer, the registry sentry, the lockfile attestation, the escrow, the feeds, LiteSVM tests |
| `explorer/` | A read-only page that reads the cluster and checks every account in the browser |


## Choices a session makes

A session is configured along independent axes. Every receipt names its evaluation core and key-exchange
mode inside the signed bytes, and `pqtlsn verify` reports them, because they do not give the same guarantees.

### Evaluation core

| | Authenticated | Asymmetric |
|---|---|---|
| Construction | authenticated garbling over silent OT (Ferret): two parties after Katz, Ranellucci, Rosulek, Wang 2018, three to five after Yang, Wang, Zhang 2020 | garble-then-prove (Xie, Yang, Wang, Yu 2024) with three-halves garbling (Rosulek, Roy 2021) and a QuickSilver proof |
| Parties | prover + up to four seats, every one computing | prover + one notary |
| A forged receipt | prevented | prevented |
| The prover reading the response before committing to it | prevented | **not prevented** (a cheating prover gets no receipt, but can look and retry) |
| One session against a live server, two parties in one process (Live servers, below) | about 99 MB; 4.4 to 6.5 s; 1.39 GB peak | about 18.6 MB; 3.2 to 3.3 s; 0.65 GB peak |

The asymmetric core uses the fact that every secret the notary holds is single-use: the notary opens them to
the prover after the response is committed, and signs only after a proof that everything it decoded was correct.

The proof is over values, not garbled labels. A prover that garbles dishonestly but keeps every decoded value
right (it skews the ciphertexts of AND gates whose outputs no other AND gate reads) still passes it, and the
notary's labels of the outputs it returns to the prover then depend on those gates' operands. After each stage
that gives the prover outputs, the notary therefore commits to a digest of its labels, the prover sends the
digest it expects, and the notary opens its commitment only if the two are equal (Garble-then-Prove's
equality test, ePrint 2023/964 §4.2; sending the digest in the clear is the defect Huang, Katz and Evans
describe, IEEE S&P 2012 §III-C). Such a prover learns one bit per test and the first unequal one ends the
session without a receipt: at most `log2(k + 1)` bits over a session's `k` tests (five in a two-party session
with a joint ChaCha20 request), and only that every test passed if it keeps its receipt. Until 2026-12-09
(commits up to `736b447`) the notary sent that digest in the clear, and such a prover could hash candidates
against it: up to about `log2` of its work in bits per stage, with a receipt. That is at most about 40 to 48
bits of a 128-bit AES request key, about 48 of the 256 bits of the resumption secret `Sb(hs)`, fewer of the
ChaCha20 key and of the notary's ML-KEM share, nothing of the handshake secret, and nothing that carries over
to another session. The equality test costs one round trip and 64 bytes per test.

### Key exchange

The ML-KEM key is secret-shared: generated inside the computation with the exact FIPS 203 noise distribution,
and decapsulated on shares. Under `X25519MLKEM768` the X25519 scalar is shared too.

### Resumption: Ticket to Hide (`--engine resumption`)

This engine is the protocol of Ryan Little, Daniel S. Roche and Mayank Varia, *Ticket to Hide* (ePrint
2026/540), in its single-server form, on the garble-then-prove core and with post-quantum groups (their
section 5.7 notes the key exchange can be swapped; they did not build it). It partitions the TLS secrets
instead of sharing them:

- the notary first makes its own full TLS 1.3 connection to the server (relayed from the prover's address),
  checks the certificate itself, and keeps the resumption PSK of the `NewSessionTicket`;
- the notarized connection resumes that ticket (`psk_dhe_ke`): the notary alone generates the key share and
  decapsulates (unmodified FIPS 203), so it alone holds the handshake and main secrets; the prover alone holds
  the transcript (it chose the client random) and never shows the notary the hellos;
- only the four `Derive-Secret`s that need both run jointly, one garbled SHA-256 compression each (43,298 AND
  gates for the handshake stage; 200,843 for the application stage, which also derives the client key and IV
  and commits to `SATS` inside). No key exchange runs in the computation, so the group costs nothing there.

Their HMAC optimization (section 5.5), as published and in their code, lets the prover feed any inner HMAC
digest; the one built from the `"derived"` label opens `Derive-Secret(hs, "derived", "")`, and with it every
application key, before anything is committed and without a server. Here the proof also checks each inner
digest against its label and one committed transcript hash (proved, not garbled: 40,951 AND gates per stage at
one bit each); the unit test that runs the attack also shows it refused. The fix is proposed upstream at
https://github.com/ryanjlittle/ticket-to-hide/pull/1 .

What it needs and what it gives:

- A server that issues tickets and resumes them from the prover's address. Probed 2026-12-08:
  api.anthropic.com, api.openai.com, generativelanguage.googleapis.com (about half the time), www.google.com
  and pq.cloudflareresearch.com resume from another address in the same region; across regions none does.
  Pure `MLKEM1024` only on Google.
- Privacy against the notary rests on the notary not learning the client random. A notary that never sees the
  prover's connection learns nothing; one that records it reads everything unless the connection uses Encrypted
  Client Hello, and ECH is classical (X25519 HPKE in every deployed config seen), so against a recording notary
  privacy is not post-quantum. There is no ECH client here: do not run this engine behind a relaying or
  wire-tapping notary.
- Integrity against the prover rests on the PSK, which only the notary and the server hold. The receipt's
  certificate digest is the chain the notary checked in its own connection, its transcript fields are zero, and
  it carries no hellos (`pqtlsn_mpc::resumption` states exactly what it attests). Not peek resistant; two parties;
  the notary runs in another process off the prover's path (`pqtlsn notary serve --engine resumption`, then
  `pqtlsn notarize --engine resumption --notary <addr>`): `notarize` refuses it with the notary in its own process.

### How the request is encrypted

- **Inside the computation** (default). Bytes marked private are known to the prover only. Every seat checks a
  strict HTTP/1.1 request shape on the public part (request line, header names, `Host` equal to the attested
  name, exact `Content-Length`, one request). Hidden bytes in a header value are constrained inside the
  computation to printable ASCII, so nothing can be smuggled past the seats in a "hidden" header value; hidden
  bytes in a body may be any byte, and a body is allowed only with an exact public `Content-Length`, so
  nothing can follow it (`pqtlsn_tls::request`). This costs megabytes per kilobyte of request.
- **Key-update split, seats seal** (`RequestSplit::KeyUpdate`), for large requests, in a quorum only. The request line and
  the credential header are encrypted inside the computation; the client then sends a TLS 1.3 `KeyUpdate`;
  the next client key is derived inside the computation and goes to the seats, which encrypt the rest of the
  request (public anyway) in the clear. The cost does not grow with the request: about 4 MB for a 10 kB
  prompt against 44 to 58 MB (measured with two parties). With one notary it is refused: the notary alone
  would hold the next key and seal the rest, so it could send the server another body under the prover's
  credential, and the prover could tell only after the server had answered. In a quorum every seat holds the
  next key, so the one seat at the server's end of the connection could likewise replace the body by itself,
  against the prover as against a verifier: a quorum runs the split only if its configuration names that seat
  (`Config::wire_seat`), and the receipt carries the name, so a verifier can refuse to trust one seat for the
  request. A prover that runs the split trusts that seat with its credential for that request.
- **Prover-held tail** (`RequestSplit::ProverTail`, split byte 5 or 6), any mode and the two main engines: for a
  request that ends in one private body of class `Any`, the head is made by the computation and the body is
  sealed by the prover alone under the next client key, which no seat ever holds. The seats attest the head
  exactly and of the body only its length, which is what they attest of a private body encrypted jointly; the
  tail records in the receipt are the prover's report. The cost is the split's, at any length.
- A notary serves it only if its operator enables it (`NotaryLimits::prover_tail`).

### Where the notary sits

By default the prover holds the connection to the server and the seats see only what it relays; everything
they accept is authenticated cryptographically, but the prover can withhold the last request records, so the
server received a prefix of them. One seat can instead hold the connection to the server (`pqtlsn_mpc::relay`,
`Config::wire_seat`), log it, and check that exactly the agreed request records went up. That adds a physical
binding under one assumption, that the prover does not control that seat's own connection to the server. A
connection has one far end, so it rests on that one seat, whatever the quorum; the receipt names the seat.

The realistic case, a large request through a notary in another process that holds the server connection:

```
pqtlsn notary serve --ephemeral --listen 0.0.0.0:47900 --hold-connection   # on the notary's host; prints its pin
pqtlsn notarize https://api.anthropic.com/v1/messages \
  --header @key.header --redact-header x-api-key \
  --header "anthropic-version: 2023-06-01" --header "content-type: application/json" \
  --data prompt.json \
  --notary notary-host:47900 --pin <its pin> --notary-holds-connection
```

`key.header` holds the one line `x-api-key: <key>` (`--header @FILE`, read only by this user), so the key is in
no process's command line. The prover's whole configuration (engine, request split, the seat holding the
connection, and the rest) crosses the hello, and the notary runs what it reads there or refuses
with a reason the prover prints (`pqtlsn_mpc::remote::encode_config`).

Without `--pin <SHA3-256 of the notary's ML-DSA-87 key>` (`pqtlsn notary key` prints it as `pin`, and
`notary serve --ephemeral` on start), the session runs with whoever answers at the notary's address: whoever is on the path can answer
with a key of its own and is then the notary, holding its share of every key and seeing what the session
shows the notary. That is by design for a notary whose key the prover does not know yet, and the prover says
so on standard error every time; the receipt names the key that answered, and `pqtlsn verify --pin` checks
it afterwards. With `--pin`, the prover ends the hello at any other key, before it signs anything. A
sol-pqtlsn session (`pqtlsn-sol ask`) takes no `--pin`: it runs only with the key its request's seat account
names.

## What a receipt says

A receipt (`pqtlsn_wire::receipt::Receipt`, byte format `pqtlsn-receipt/6`, verified by
`pqtlsn_mpc::receipt::ReceiptExt`) carries the bytes the seats signed, a fixed-width statement
(`pqtlsn/statement` v2, `pqtlsn_wire::statement`, in one of four kinds: a shared handshake released
relayed, deferred or sealed, or a partitioned resumption) followed by the values it
digests: the session, the quorum shape, the evaluation core and key-exchange mode, the seat holding the server
connection (or none), an optional application context fixed before key generation, the server name, a time
each seat checked against its own clock, the hello and handshake transcript hashes, the server handshake
traffic secret, the SHA-256 of the server certificate's public key, a digest of the request as the seats saw
it (public bytes, and where the hidden bytes are and of what class), Keccak Merkle commitments to the request
and response records (each record's header and tag and its 64-byte chunks), and Keccak commitments to the
server and the client application traffic secrets, `SATS_0` and `CATS_0`, each computed inside the computation.
A seat signs only a statement equal to the one it computes itself. The
receipt also carries that request as the seats saw it, the hidden bytes as zeros: a verifier checks it against
the signed digest, shows it (`asked: GET /path HTTP/1.1`), and frames the response by its method (a `HEAD`
response ends with its headers).
`pqtlsn verify receipt.pqtlsn --pin <seat 0 key digest> --pin <seat 1 key digest> ..` (every seat, in seat
order) checks it against the keys you trust, and re-validates the certificate chain under the Mozilla roots or your
own (`--roots`). It fails closed: without `--pin` it refuses; `--unpinned` shows what a receipt claims, its
signatures checked against only the keys it carries (it prints `unpinned:`, never `valid:`); a chain the roots do
not validate fails unless `--waive-chain`. `--json` carries the verdict: `verdict.accepted`, `keys`
(`pinned`/`unpinned`), `pinned_by`, `chain` (`valid`/`waived`), `roots`, `engine`, `peek_resistant`,
`response_bound`. A deferred
receipt's statement names no response and no request account (it signs only a hash of its application
context): `pqtlsn verify` reports such a response unbound and does not open it. `pqtlsn-sol verify RECEIPT
--request <account>` (with its global `--rpc`/`--program`, or a profile) reads that request account, pins the seat
key to the serving seat's link key the request recorded at `Commit` (so a seat that has closed since leaves its
answers verifiable; a closed request is read from the `pqtlsn/request` event its conclusion or settlement logged),
checks that it committed this statement and was released, and that the carried records are the buffer it committed, and
then opens the response.

A self-proving request may instead be answered to one recipient (`pqtlsn-sol ask … --sealed-to <address>`, any
Solana address): the prover seals its pad to that key and never posts it, the seat's release is checked against a
commitment to its masked secret that the computation made, and the request concludes SEALED without the chain
reading the response. The recipient runs `pqtlsn-sol unseal <request> --keypair <file>`: the pad opens the statement's
secret commitment against the released masked secret, every record's tag verifies, and the queries run locally.
Sealing the pad is classical (X25519): a recorded sealed answer can be read by whoever later breaks Curve25519
(docs/DESIGN.md §2, "Sealed answers").

It attests that a server holding the certified key for that name completed this handshake; that the request
records are the only ones that can exist under the client key (or, with a key-update split, what the signed
split byte says of the rest: the seats sealed it, the notary sealed it and proved it to the prover, or the
prover sealed a private body that is attested only by length); of what the server received, a prefix of those records when the prover held the
connection, or exactly those records on the word of the one seat that held it (the receipt says which); and
that the response ciphertext was fixed before anyone on the prover's side could hold the server's key. No
proper prefix of a request in the grammar is a complete HTTP request, so a server that received only a prefix
answered an incomplete request, if at all. It attests ciphertext: what the response said is known only if the prover discloses the
released `SATS_0`, which the commitment then binds; what the request said, its hidden bytes included, only if it
discloses `CATS_0` (`pqtlsn notarize --disclose-request`), released to it with `SATS_0` once the response is
committed, which `pqtlsn verify` checks against its commitment and under which it opens every request record
(and, after a client `KeyUpdate`, under the next secret it determines) to the signed templates. The verifier reports whether the stream ended with the
server's encrypted `close_notify` and whether the response is one whole HTTP message; it does not assume
either. A receipt does not say the prover ran no other session; the context field and the values fixed
before the server speaks (the session id, the joint key share in the `ClientHello`) are there so that a layer
above can require a session to be registered in advance.

## Machine-checked

- `lean/` (no dependencies): each circuit the engines evaluate for SHA-256 and SHA-512 compression,
  Keccak-f[1600], the ChaCha20 block, AES-128 and AES-256 (key schedule and cipher, FIPS 197), multiplication in
  GF(2^128) (SP 800-38D; a Karatsuba circuit, and one shaped for a public operand that GHASH uses for its public
  blocks), the rounded ML-KEM decode, the modular adders and the byte-class check is
  a Lean term with a theorem that evaluating its emitted rows in order gives the specification. The
  specifications of the standard primitives (SHA-2, SHA-3 and Keccak-f, ChaCha20, AES, AES-GCM) are checked
  against published vectors by the kernel. The emitted artifacts are pinned, and CI fails if
  re-emission is not byte-identical. What is trusted: the emitter that prints the rows and the Rust loader
  that reads them (covered by differential tests, not by proof).
  - Whole stages that are Lean programs, with a theorem about the stage's outputs: the handshake for the
    ML-KEM groups under SHA-256 and SHA-384 (`handshake_eval`, `hs384_eval`) and for `X25519MLKEM768` under
    SHA-256 and SHA-384 (`hybrid_eval`, `hybrid384_eval`; the X25519 output enters these as additive shares the
    program sums mod `2^255 - 19`, and the multiplication that makes the shares is Rust); the application stage
    (`appStage_eval`, `app384_eval`) and its commitments to `SATS_0` and `CATS_0` (`satsCommit_eval`,
    `catsCommit_eval` for the resumption engine, whose stage is composed in Rust); the key update
    (`keyUpdate_eval`, `keyUpdate384_eval`); the transcript comparison (`differ_eval`); the release of
    `SATS_0 xor pad`, whole to one seat (`mask_eval`) and as Shamir shares to several (`release_eval`); the pad
    commitment and the sealed release's commitment to the masked secret (`padCommit_eval`, `maskedCommit_eval`); the request tag's verdict (`PqTlsn.Circuit.RequestTag.reqTag_eval`: the pass bit,
    and the tag gated by it, for two to five parties); the traffic keys of the response check
    (`trafficKeys_eval`); the Ticket to Hide stages (`outer_eval`, `inner_eval`).
  - The byte layouts of `pqtlsn-wire` as Lean definitions (`PqTlsn.Spec.Wire`, and `lean/PqTlsn/Spec/Records.lean`): the
    statement, its digests, the signed message, the record commitment, the template; `parse_encode` (every
    statement with fields of their widths and a session shape the Rust accepts parses back from its encoding),
    `encode_length`, and `keccak256Sponge_eq` (the Keccak-256 sponge equals the one-block function the circuits are
    stated with, on messages of at most 134 bytes). That the Rust computes these definitions is checked by known
    answers both sides compute (`lean/PqTlsn/Spec/WireKat.lean`, `crates/pqtlsn-wire/tests/lean_kat.rs`), not
    proved.
  - The response check under `TLS_CHACHA20_POLY1305_SHA256` (`PqTlsn.Circuit.RespCheck`): per record,
    `respRecord_eval` (the pass bit is `A = r B` and the Poly1305 tag equal to the received one; the other
    outputs are the seat's combination `Zs`); per segment, `respFold_eval` (one step `Z + μ_i Zs_i mod p` of
    the fold, once per record of the segment) and `respMac_eval` (one IT-MAC check of the fold); per record,
    `respGate_eval` (the record's bytes are released only if both bits pass) and, for a 27-byte record,
    `respKeyUpdate_eval` (the pass bit AND the six inner-plaintext bytes being one `KeyUpdate`). A segment
    ends after 16 records, after every 27-byte record and at the end of the response. The ladder of powers
    of `r` and the key block are Rust (below).
  - The response check under `TLS_AES_128_GCM_SHA256`: its per-record program `gcm_record_k<K>_g<G>` computes
    SP 800-38D's tag of the record under the RFC 8446 nonce, compares it with the received tag, and opens the
    record's facts only on a pass (`PqTlsn.Circuit.GcmCheck.gcm_record_eval`); its key stage gives the round
    keys and the powers of `H` (`gcm_key_eval`); GHASH by powers of `H` equals SP 800-38D's GHASH
    (`PqTlsn.Spec.Gf128.ghashV_eq_ghash`, in `lean/PqTlsn/Spec/Gf128Alg.lean`, on `GF(2^128)`'s field laws
    proved there). The record's public layout fed to the program is a Lean definition (`recordInput`); that
    the Rust builds that layout is tested against AES-GCM, not proved. The AES-GCM request record's tag
    (`gcm_tag_k<K>_g<G>`) is SP 800-38D's tag given `H` and `E_K(J0)` (`gcm_tag_eval`, `gcm_tag_is_sp800_38d`).
  - Stages composed in Rust from the emitted circuits, checked by tests and not by a theorem about the
    composition: key generation's noise into additive shares (`session/stages.rs`, `keygen_stage`); the ChaCha20 request record, that is its
    keystream, the XOR with the plaintext, the Poly1305 key and its split into shares, and the printable-byte
    check of private bytes (`request_stage`); the AES-GCM request record's keystream, that is its counter
    blocks and the XOR with the plaintext (`aesgcm::request_stage`; its tag is the Lean program above); the
    ChaCha20 response check's per-record key block
    (`respcheck::key_block_stage`). The request
    record stage is the one the seats attest the request through, so a mistake there would change what a
    receipt says about the request.
- `lean-games/` (Mathlib), about the scheme itself: `lean/PqTlsn/Spec/MlKem.lean` is FIPS 203 ML-KEM-768/1024,
  run against the 66 keygen, encapsulation and decapsulation lines of the NIST ACVP file the Rust tests use
  (`cd lean && lake build pqtlsn-mlkem-kat && .lake/build/bin/pqtlsn-mlkem-kat`; CI runs it; 66 cases, 0 failures on 2026-12-11 at `9152265` on a
  Mac, 45 s). Its NTT is invertible (`invNtt_ntt`, `ntt_invNtt`), and `MultiplyNTTs` in the NTT domain is
  multiplication in `R_q` (`toRq_mul`).
  - Computing on shares is ML-KEM: key generation from additive shares gives the FIPS 203 encapsulation key of
    the summed secret, and decapsulation on shares followed by the rounded decode gives Decaps without the
    re-encryption check whenever no coefficient leaves the rounding margin (`MlKemShares.shares_are_mlkem`,
    `joint_key_honest`). The key noise generated inside the computation has exactly the CBD distribution when
    one party's bits are uniform (`keygen_noise_exact`).
  - Decryption failure on shares: for every public matrix, an honest ciphertext leaves the margin or decodes a
    wrong bit with probability at most `2^-75`, `2^-68`, `2^-75`, `2^-72` (ML-KEM-768, two to five parties) and
    `2^-94`, `2^-86`, `2^-94`, `2^-90` (ML-KEM-1024) (`DecodeFailure.honest_fail_numbers`; see Known limits).
  - The key exchange as TLS 1.3 derives keys: `(K, r) = G(m ‖ H(ek))`, `HS = HKDF-Extract(salt, K ‖ ss)`, the
    traffic secret `Derive-Secret(HS, label, transcript hash)`. With `G` and HMAC as random oracles, the KEM
    without the Fujisaki-Okamoto re-encryption is IND-1CCA: advantage at most `4 (q + 1)` times the IND-CPA
    advantage of an explicit reduction against K-PKE, plus `6 q (q + 1) / 2^256`, plus twice the probability that
    the adversary's decapsulation query is a transcript-hash collision (`MlKem.tls_real_bound_sha256`; Jiang, Ma
    and Zhang's Theorem 4.1 carried through the two-stage derivation). The X25519 half `ss` may be known to or
    chosen by the adversary. For the hybrid group the other direction is proved for an abstract secret source
    (`PqTlsnGames.sk_le`): with `K` chosen by the adversary and every other Derive-Secret of the same handshake
    secret opened, the target secret is pseudorandom up to `q` times the probability of computing the
    source's secret `ss` from its public view, plus `q / 2^256`. With X25519 as the source that probability is
    a CDH solver's success; X25519 itself is not formalised (below). The one-query attack on a KEM that leaves
    the ciphertext out of the key derivation wins the same IND-1CCA game against a one-coefficient toy K-PKE
    with advantage `1/2 - 1/(2|K|)` (`Toy.unbound_attack_advantage`), and gets advantage 0 once the ciphertext
    is bound in (`Toy.bound_attack_fails`).
  - The handshake secrets opened, as the session opens them: the adversary gets every Derive-Secret of the
    challenge's handshake secret except `dHS = Derive-Secret(HS, "derived", "")`, and a decapsulation query is
    answered with the openings of its own session. `dHS` is pseudorandom: advantage at most `4 (q + 2)` times
    the IND-CPA advantage of an explicit reduction plus `6 q (q + 2) / 2^256`, with no transcript-hash term
    (`MlKem.tls_open_real_bound_sha256`), and so is the master secret `HKDF-Extract(dHS, 0)` and everything the
    key schedule computes from it (`MlKem.ms_real_bound_sha256`: `4 (q + 3) · Adv^{IND-CPA} + (6 (q + 1) (q + 3)
    + q + 3) / 2^256`).

### What the proofs assume, and what is not proved

Every gap in one place. A bound below "machine-checked" holds only under these.

- **IND-CPA of K-PKE is assumed.** Every ML-KEM bound has the term `advCpa (realPke p) (reduction A)`: the
  IND-CPA advantage of an explicit adversary against the real K-PKE of `lean/PqTlsn/Spec/MlKem.lean`, SHA-3
  inside. That it is small is the Module-LWE assumption plus SHAKE as a PRF and XOF. No reduction from
  Module-LWE to IND-CPA of K-PKE is formalised.
- **The random oracles are classical.** `G(· ‖ H(ek))` (SHA3-512) and HMAC are uniformly drawn functions, and
  the adversary is a classical oracle program with `q` queries. The quantum random-oracle bound (Jiang, Ma,
  Zhang, Theorem 4.2) is not proved, so an adversary that queries SHA-3 or HMAC in superposition is outside
  every theorem.
- **X25519 is not formalised, and its CDH problem is assumed hard.** `sk_le` is stated for an abstract secret
  source, and its predictor term is the probability of computing the source's secret from its public view.
  Reading that term as a CDH solver's success assumes the source is X25519. The Rust X25519 is tested against
  RFC 7748's vectors, not proved.
- **The decryption-failure figures are worst-case upper bounds.** `2^-75` (ML-KEM-768) and `2^-94`
  (ML-KEM-1024) bound the probability for every public matrix. The sharper `2^-143` and `2^-153` of `analysis/decode_failure.py`
  are estimates. A proof that uses a uniform matrix cannot simply replace `Âᵀy` by a uniform vector: that
  needs `y` to be nonzero in every NTT slot in some coordinate, which fails with probability about
  `128 · q^(-2k)` (`2^-63` for ML-KEM-768, `2^-87` for 1024, itself unproved). That is above the bounds
  already proved, so a sharper bound needs a different argument. The CBD sampler's input bits (SHAKE outputs)
  are taken as uniform.
- **The protocol is not composed in Lean.** The games model the session's oracles: one decapsulation query
  for the one-shot key share, the openings the session publishes. That the running session gives an adversary
  no more than these oracles is argued in `docs/DESIGN.md`, not proved.
- **Nothing about garbling, oblivious transfer, the triple checks or the proof system is machine-checked.**
  The authenticated and asymmetric engines, silent OT (learning parity with noise), the QuickSilver proof
  after the response commitment, the passively secure multiplications of the X25519 and Poly1305 shares, and
  the IT-MAC commitments that check the Poly1305 ones (whose tag stage is the Lean program `req_tag_n<n>`)
  rest on the cited papers and on tests that remove each check and watch a test fail. The digests those checks
  compare over vectors of MACs are ParallelHash256 (SP 800-185, `pqtlsn_crypto::parallel_hash`), tested against
  NIST's samples, not proved. The Rust that runs the Lean-emitted circuits, the stages it composes from them
  ("Machine-checked", above), the emitter that prints them and the loader that reads them are tested, not proved.
- **What the request-tag and response checks decide is argued, not proved.** Their stages are Lean programs;
  that a skewed share can then only abort is argued in `pqtlsn_mpc::reqtag` and `pqtlsn_mpc::respcheck`. For
  the ChaCha20-Poly1305 response check that argument bounds a pass on a record the server did not send by
  `(Σ_i (k_i - 1) + N + S) / 2^128 + S / p` for `N` records of `k_i` Poly1305 blocks read in `S` segments,
  `p = 2^130 - 5`. Under AES-128-GCM no coin is tossed: the verdict is what `gcm_record_eval` states whenever the engine
  computes the program faithfully.

## What is borrowed and what is ours

Almost every idea here is published by others. Ours is the composition, the implementation, the measurements
and the Lean.

- Skipping the Fujisaki-Okamoto re-encryption for a single-use key rests on the line of work showing that
  TLS 1.3 needs only security against one decapsulation query (Huguenin-Dumittan and Vaudenay 2022; Jiang,
  Ma, Zhang 2023; Zhou, Jiang, Zhao 2024; Chen et al. 2026). It is sound only because the ciphertext is
  hashed into the key schedule, so every party here hashes the raw `ClientHello` and `ServerHello`
  itself, and only once per key: an aborted attempt consumes the key share at every party. We apply it
  inside a multi-party computation, where it removes the re-encryption, comparison and fallback hash
  that dominate threshold ML-KEM decapsulation.
- Decoding ML-KEM message bits from locally rounded shares is Algorithm 13 of Coron, Gérard, Montoya,
  Zeitoun (ePrint 2021/1314).
- Opening the handshake traffic secrets so that certificates are verified outside the computation, and
  withholding the server application key until the ciphertext is committed, follow DECO, TLSNotary,
  DiStefano and Garble-then-Prove. Garble-then-prove itself, three-halves garbling, QuickSilver, Ferret and
  authenticated garbling are used as published.
- The key schedule runs whole inside the computation, every label fixed by the circuit (the handshake and
  application stages, Lean programs with evaluation theorems): the secrets the game proofs are about, and no
  inner HMAC state opened. Garble-then-Prove §5 opens each secret HMAC key's inner state to every party for
  TLS 1.2, which saves about 145,000 AND gates a session here; an earlier version of ours did that, needed a
  gate against a notary that relabels an inner digest (it could otherwise derive the client write key), and
  rested on a random-oracle argument for the SHA-256 compression function that is not proved. It was removed
  on 2026-12-11.
- The resumption engine is *Ticket to Hide* (Little, Roche, Varia, ePrint 2026/540): the verifier alone holds
  the key exchange and a resumption secret, the prover alone holds the transcript hash, and no key exchange
  happens inside the computation (263K AND gates in their measurements). Ours are the post-quantum groups, the
  integration, and the attested inner digests that close a gap in their HMAC optimization. The other engines
  share the ML-KEM key instead, which needs nothing of the server beyond stock TLS 1.3 and extends to a quorum.
- The equality test after each stage is Garble-then-Prove's (§4.2), where it protects the prover from a
  notary that corrupts its outputs. Sending the digest in the clear lets the garbler test candidate outputs,
  as Huang, Katz and Evans warned for dual execution (IEEE S&P 2012, §III-C); our version before 2026-12-09
  did that. The leak broke our own property (no leak while the cheat keeps its receipt), not
  Garble-then-Prove's theorem, under whose functionality a corrupted prover may learn `f'(x', y)` anyway (§4.1).
- A client `KeyUpdate` as the line between a key that is handed over and one that is not is in *Proxying is
  Enough* (ePrint 2024/733, fn. 2); DiStefano prices KeyUpdate in two-party computation (ePrint 2023/1063,
  Table 5).
- Combining independent one-notary sessions at the reader is TLSNotary's stated recommendation (2023, and its
  post of 2026-06-17), ACTS's (NDSS 2026) and Opacity's "proof by committee"; RedStone deploys
  consumer-chosen signer lists and thresholds.

## Measured

Measured 2026-12-10 at `66a785c` (which includes the request-tag check, `2ff9ed5`) by the integrator, one run each
(logs `integrator/logs/i9meas.md` and `i9meas-run.log` on persvati). The offline-server tables: persvati (24 cores,
shared with other work), all parties as threads of one process, against the offline test server of the end-to-end
tests (a 2-byte JSON request, one response record); each `Session::report` prints the per-phase table. Offline is
base OT and preprocessing; online is everything from the `ClientHello` to the release. Wall-clock times vary by tens
of percent between runs; bytes, rounds and gate counts do not. Numbers from different machines are not comparable.

Against the previous measurement (`b0a88b0`), every `TLS_CHACHA20_POLY1305_SHA256` row moved by the request-tag
stage (two-party `MLKEM1024`: 129,437 more AND gates online, 4.4 MB more online, 12 more rounds); the AES-GCM rows'
bytes, rounds and gates are identical. Every session now runs the key schedule inside the circuit, each label fixed
there; the `TLS_CHACHA20_POLY1305_SHA256` rows below are `66a785c`'s, which did not. The authenticated two-party
`MLKEM1024` row is re-measured on the current schedule (2026-12-11, `tests/two_party.rs`
`mlkem1024_pure_post_quantum_session`, on an Apple M-series laptop, both parties in one process: the times are that
machine's): 858,587 AND gates online, 29.0 MB online, 60 online rounds and 98.4 MB offline, against 713,199, 24.3 MB,
68 and 83.4 MB for the same test at `66a785c` on the same machine. The other `TLS_CHACHA20_POLY1305_SHA256` rows are
not re-measured: expect each to move by about as much.

Not re-measured: the cross-machine quorum (below, still `40616fe`), and the request-mode figures quoted in "How the
request is encrypted" (the key-update split, the joint 10 kB request), which are from before the
request-tag check.

### Two parties, `TLS_CHACHA20_POLY1305_SHA256`

| engine | group | key exchange | offline | online | online rounds | AND gates online |
|---|---|---|---|---|---|---|
| authenticated | `MLKEM768` | shared | 2.74 s, 77.1 MB | 1.14 s, 23.2 MB | 66 | 684,050 |
| authenticated | `MLKEM1024` | shared | 2.32 s, 98.4 MB | 1.12 s, 29.0 MB | 60 | 858,587 |
| authenticated | `X25519MLKEM768` | shared | 2.82 s, 83.2 MB | 1.14 s, 24.2 MB | 74 | 711,417 |
| asymmetric | `MLKEM1024` | shared | 0.87 s, 5.9 MB | 0.89 s, 18.1 MB | 72 | |
| asymmetric | `MLKEM1024`, notary over TCP | shared | 0.85 s, 3.0 MB | 0.79 s, 18.0 MB | 76 | |
| asymmetric | `X25519MLKEM768` | shared | 0.84 s, 5.9 MB | 0.84 s, 18.1 MB | 78 | |
| resumption | `MLKEM1024` | notary's | 0.65 s, 5.9 MB | 0.54 s, 10.2 MB | 63 | |
| resumption | `X25519MLKEM768` | notary's | 0.66 s, 5.9 MB | 0.59 s, 10.2 MB | 63 | |

### Two parties, AES-GCM

| engine | group | suite | offline | online | online rounds | AND gates online |
|---|---|---|---|---|---|---|
| authenticated | `MLKEM768` | `TLS_AES_128_GCM_SHA256` | 3.16 s, 81.5 MB | 1.45 s, 25.0 MB | 40 | 743,910 |
| authenticated | `X25519MLKEM768` | `TLS_AES_128_GCM_SHA256` | 3.10 s, 83.3 MB | 1.43 s, 25.6 MB | 46 | 761,716 |
| authenticated | `MLKEM1024` | `TLS_AES_256_GCM_SHA384` | 7.77 s, 172.4 MB | 3.70 s, 54.3 MB | 40 | 1,634,976 |
| authenticated | `X25519MLKEM768` | `TLS_AES_256_GCM_SHA384` | 7.75 s, 170.6 MB | 8.31 s, 53.6 MB | 46 | 1,617,034 |
| asymmetric | `MLKEM768` | `TLS_AES_128_GCM_SHA256` | 1.04 s, 5.9 MB | 1.08 s, 18.6 MB | 41 | |
| asymmetric | `MLKEM1024` | `TLS_AES_256_GCM_SHA384` | 2.17 s, 5.9 MB | 2.65 s, 40.7 MB | 41 | |
| asymmetric | `X25519MLKEM768` | `TLS_AES_256_GCM_SHA384` | 5.15 s, 5.9 MB | 4.57 s, 40.3 MB | 47 | |

The asymmetric engine garbles once, offline, and proves online; its gate counts are not in the per-phase
table. `TLS_AES_256_GCM_SHA384` costs about twice the SHA-256 suites, mostly in the key schedule: a SHA-512
compression is 57,947 AND gates against SHA-256's 22,573. AES-GCM requests carry no request-tag stage (GHASH is
inside the garbled circuit), which is why these rows did not move.

### Quorum, authenticated engine, every seat computing

| seats, threshold | group | suite | offline | online | online rounds | AND gates online |
|---|---|---|---|---|---|---|
| 2, 2 | `X25519MLKEM768` | `TLS_CHACHA20_POLY1305_SHA256` | 7.37 s, 278.7 MB | 2.28 s, 160.4 MB | 110 | 810,042 |
| 2, 2 | `X25519MLKEM768` | `TLS_AES_256_GCM_SHA384` | 15.34 s, 559.0 MB | 5.85 s, 326.9 MB | 74 | 1,673,494 |
| 3, 2 | `MLKEM1024` | `TLS_CHACHA20_POLY1305_SHA256` | 20.17 s, 873.6 MB | 4.70 s, 472.3 MB | 100 | 955,777 |
| 3, 2, seat 1 holds the connection | `MLKEM1024` | `TLS_AES_128_GCM_SHA256` | 16.35 s, 801.4 MB | 4.44 s, 446.3 MB | 58 | 910,966 |
| 4, 3 | `MLKEM768` | `TLS_CHACHA20_POLY1305_SHA256` | 27.04 s, 1,518 MB | 9.91 s, 923.6 MB | 96 | 1,003,154 |

Bytes per AND gate grow with the number of computing parties (about 34 for two, 198 for three, 494 for four,
921 for five). Every seat computes, so a quorum has at most four seats: seats that only checked, held a share
and signed (a committee smaller than the quorum) were removed, since all computing seats together hold every
share anyway and an outer seat added a signature and no security.

### Live servers

Two parties, prover and notary in one process on bb2 (32 cores), release build at `66a785c`, 2026-12-10,
`pqtlsn notarize-2pc` then `pqtlsn verify` (all six receipts valid, chain valid under the Mozilla roots),
`TLS_CHACHA20_POLY1305_SHA256`. Offline here is the preprocessing phase alone; peak RSS is the whole process.

| engine | server, group | offline | online | online rounds | wall | peak RSS |
|---|---|---|---|---|---|---|
| authenticated | www.google.com, `MLKEM1024` | 2.58 s, 74.6 MB | 1.26 s, 24.4 MB | 68 | 4.43 s | 1.39 GB |
| authenticated | pq.cloudflareresearch.com, `X25519MLKEM768` | 4.08 s, 74.5 MB | 1.76 s, 24.2 MB | 74 | 6.47 s | 1.39 GB |
| asymmetric | www.google.com, `MLKEM1024` | 1.20 s, 0.4 MB | 1.44 s, 18.2 MB | 72 | 3.26 s | 0.64 GB |
| asymmetric | pq.cloudflareresearch.com, `X25519MLKEM768` | 1.22 s, 0.4 MB | 1.37 s, 18.1 MB | 78 | 3.20 s | 0.66 GB |
| resumption | www.google.com, `MLKEM1024` | 0.85 s, 0.4 MB | 0.95 s, 10.3 MB | 61 | 2.39 s | 0.52 GB |
| resumption | pq.cloudflareresearch.com, `X25519MLKEM768` | 0.76 s, 0.4 MB | 0.82 s, 10.3 MB | 61 | 2.10 s | 0.54 GB |

A 2-of-3 quorum across machines, live against www.google.com (`MLKEM1024`, `TLS_CHACHA20_POLY1305_SHA256`):
the prover and seat 1 on persvati, seats 2 and 3 as two `pqtlsn notary-daemon` processes on bb2 across the
public internet, committee {1, 2} (seat 3 only checked and signed: a configuration since removed, every seat now
computes), the prover holding the server connection, tree `40616fe`, whose key schedule is not the one sessions run
now (the quorum is not measured on the current one). The receipt
verified with three signatures against the threshold of two. Bytes are those of the prover's own links; peak RSS is the prover's process.

| seats, threshold, committee | offline | online | online rounds | AND gates online | prover wall | peak RSS |
|---|---|---|---|---|---|---|
| 3, 2, {1, 2} | 20.0 s, 79.7 MB | 11.2 s, 0.89 MB | 83 | 654,262 | 33.2 s | 0.97 GB |

## Known limits

- The server is authenticated by its WebPKI certificate, which today is almost always a classical
  signature. A post-quantum key exchange does not change that.
- The X25519 half of the hybrid group (when it is shared) and the Poly1305 key shares use passively secure
  multiplication, in which an active party chooses its error. On the X25519 leg it cannot complete a handshake
  with another secret (the server computes that secret itself and its `Finished` fails), but it tests a
  predicate of its choosing about the single-use ephemeral value, once per key share. On the Poly1305 shares
  the error used to buy a forgery (until `2ff9ed5`, 2026-12-10, a prover on the default transport could send
  the server a request other than the template the seats attested, with a tag the server accepts; only the
  relay's wire log caught it; AES-GCM was not affected): now every party commits its shares under every other
  party's key (IT-MACs over `F_p`), and the request's tag leaves the computation only when a garbled stage
  has checked the power ladder's recurrence at a random point and every party's commitments
  (`pqtlsn_mpc::reqtag`; the stage is the Lean program `req_tag_n<n>`, theorem
  `PqTlsn.Circuit.RequestTag.reqTag_eval`). A cheater can then only abort. It costs every
  `TLS_CHACHA20_POLY1305_SHA256` request record about 129,000 AND gates with two parties (170,000 with three)
  and `130 n (n - 1) k` authenticated bits for `k` Poly1305 blocks; the tables above include it.
- Silent OT adds a learning-parity-with-noise assumption. The statistical parameter of the authenticated
  core's triple check is 40 bits by default and configurable.
- The quorum is heavy (see the tables) and any single computing seat can stop a session. Its seats run in
  the prover's process or as separate `pqtlsn notary serve` daemons (`pqtlsn notarize --quorum T/N --roster
  FILE`); the two-party notary as `pqtlsn notary serve` (`pqtlsn notarize --notary host:port`).
- The request is encrypted inside the computation under `TLS_CHACHA20_POLY1305_SHA256`,
  `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. AES-GCM costs more gates per byte (about 330
  and 460 AND per byte for a 10 kB request, ChaCha20 about 165) but its GHASH is in the garbled circuit, so
  it adds no passively secure leg. Its tag is a Lean program whose theorem is SP 800-38D's tag given `H` and
  `E_K(J0)` (`gcm_tag_eval`); the counter blocks and the XOR with the plaintext are composed in Rust and tested
  against NIST vectors, not proved.
- The response check runs under `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256` (not AES-256-GCM).
  Under AES-128-GCM it is a fraction of the ChaCha20 check's gates and traffic, but its GHASH costs about 8,900 XOR
  gates a ciphertext block, which a seat under the asymmetric engine holds until the session's proof: about 15 KiB a
  response byte (788 MiB against ChaCha20's 368 for a 32 kB answer), booked by the seat; under the authenticated
  engine a full record is one stage and the peak stays below ChaCha20's.
- A notarized exchange with a valid credential, and so a notarized successful API response, has not been
  run yet.
- For every public matrix, the probability that an honest ciphertext leaves a coefficient inside the rounding
  margin or decodes a wrong bit on shares is at most `2^-75` for ML-KEM-768 with two parties (`2^-68` with
  three) and `2^-94` for ML-KEM-1024 (`2^-86` with three) (`DecodeFailure.honest_fail_numbers`). That event
  also counts a coefficient inside the margin that still decodes correctly, so the bound is an upper bound on a
  wrong bit and not its probability. The rounding widths were chosen from `analysis/decode_failure.py`, which gives `2^-143` and `2^-153` for two
  parties because it treats the compression errors as independent uniform noise, as FIPS 203's own failure
  figure does; the proof bounds them in the worst case. A wrong bit makes the session's keys disagree with the
  server's and the session fails; the key share is single-use and the security bounds hold for any decryption
  function.

## sol-pqtlsn: a separate project built on the notary

A Solana program asks an HTTPS API a question. A prover answers it in a two-party pqtlsn session with **one
seat** (of the one to four the request lists); the seat endorses the session's statement; the prover uploads the
response's records and commits them with that endorsement in one instruction; the seat reads the commitment from
the cluster and only then releases its masked share of the server's key (`SATS_0 ⊕ pad`); the program
derives the keys, checks every record's tag (ChaCha20-Poly1305, or AES-128-GCM for a server that refuses
ChaCha20), parses the HTTP response and extracts the
value itself. Fees are in the DREGG token, with 5% to the builders on each fee that is paid.

- **What the seat signs.** Before the commitment, once per session: the statement, the records' commitment (as
  ciphertext, which it cannot read before the commitment), the request's instance and attempt, a release lock and a slot the
  commitment must land before. It releases with the token that lock opens; a request committed before that slot
  and not released in the window after it is logged against the seat under the authenticated engine, and the
  request reopens for another attempt without that seat. A pool request accepts only the authenticated engine by
  default.
- **Trust.** The serving seat is one trust root: a forged answer needs the submitter and the seat, and those can
  be one operator (`docs/DESIGN.md` §7 for several listed seats). A consumer that needs more combines sessions on
  seats it believes have different operators.
- **Status (2026-12-11).** Built on `main` with LiteSVM tests, with the example consumer, the registry sentry,
  the lockfile attestation, the escrow and the feeds. Devnet is redeployed for this build; its runs are in
  [`sol/DEVNET.md`](sol/DEVNET.md). Not on mainnet ([`sol/DEPLOY.md`](sol/DEPLOY.md)).

Documents: [`docs/DESIGN.md`](docs/DESIGN.md) (the design, top to bottom, with a trust statement per
configuration), [`docs/BUILDING.md`](docs/BUILDING.md) (building on it), [`docs/LAYOUTS.md`](docs/LAYOUTS.md)
(every byte layout, generated from `pqtlsn-sol-wire`), [`docs/RUNNING_A_SEAT.md`](docs/RUNNING_A_SEAT.md),
[`docs/RUNNING_A_PROVER.md`](docs/RUNNING_A_PROVER.md),
[`docs/RUNNING_AN_ATTESTED_SEAT.md`](docs/RUNNING_AN_ATTESTED_SEAT.md), and for the programs built on it
[`docs/REGISTRY_SENTRY.md`](docs/REGISTRY_SENTRY.md), [`docs/LOCKFILE_ATTESTATION.md`](docs/LOCKFILE_ATTESTATION.md),
[`docs/ESCROW.md`](docs/ESCROW.md) and [`docs/FEEDS.md`](docs/FEEDS.md).

What sol-pqtlsn borrows:

- Releasing a key only after a public ledger shows the commitment is the fair-exchange line of work: Bentov
  and Kumaresan's claim-or-refund (CRYPTO 2014), Goyal and Goyal (TCC 2017), Choudhuri, Green, Jain,
  Kaptchuk and Miers (CCS 2017), whose enclave releases on proof of posting as our seat does, and FairSwap
  (CCS 2018), whose contract decrypts after the key is revealed on-chain; Shutter and Ferveo deploy
  ledger-ordered decryption. Ours is that pattern applied to TLS 1.3, with the program checking every
  record's ChaCha20-Poly1305 tag and parsing the response.
- The seat's on-chain key, Jorts Everyday80, is WOTS+C (Hülsing, Kudinov, Ronen, Yogev, IEEE S&P 2023) with
  160-bit Keccak-256 truncations under a Merkle tree of `2^16` leaves (qsag's profile, its tree taller). qsag's
  Lean analysis (`lean/Qsag/Protocol/Signing/JortsKeccakProfiles.lean` in qsag) covers every height up to 32:
  the classical rating is at least 159 bits, and the key-level QROM forgery advantage is below `2^-80` at
  `2^37` queries of each kind when each query is charged to the leaf its address names
  (`ev80_height_classical_159bit_and_qrom_80bit_bounds`, by `keyClassicalAdv_le_total` and
  `keyQromAdv_le_padded`). That charging is an argument about classical queries; for superposition queries the
  80-bit figure rests on the standard multi-target argument for addressed hashes, which is not mechanized. The
  plain union over leaves gives more than `81 - h` bits at `2^37` queries, more than 65 at height 16
  (`ev80_height_qrom_plain_union_bounds`). The profile is below the 192- and 256-bit sets NIST SP 800-208
  approves. The seat persists the leaf index before an endorsement leaves, as SP 800-208 §8.1 asks; the program
  also refuses a spent leaf and a key it has seen before. What it protects today: the seat's endorsement is
  post-quantum, while the seat's owner, the submitter and the program's upgrade authority are Solana Ed25519
  keys.
- On-chain verification of Intel's attestation chain is Automata's (full DCAP on EVM; a Solana DCAP framework
  since 2025-02), and Flashbots' Flashtestations registers a TDX-attested key on EVM as our attested seat
  does. Ours registers a quote in one transaction (the secp256r1 precompile for the quote's own signatures),
  takes Intel's collateral documents in separate transactions, those too large for the precompile through a
  buffer and a software P-256 check (`docs/DESIGN.md` §8), and runs the same checker off-chain.
- The registry sentry's first-seen-checksum alarm was proposed for crates.io by kornelski (discussion
  #11161, 2025); the global guarantee is Go's checksum database, and package hashes anchored in a chain are
  Contour (2018). A feed bounty that rises with staleness is Tellor's (Autopay, TellorFlex).

## Build

The notary needs Rust and nothing of Solana: this workspace has no Solana dependency (sol-pqtlsn's programs
are the separate workspace `sol/`). It is developed and linted with the toolchain CI pins,
`nightly-2026-06-21`; there is no `rust-toolchain` file, so name it:

```
rustup toolchain install nightly-2026-06-21
cargo +nightly-2026-06-21 build --release -p pqtlsn-cli         # target/release/pqtlsn
target/release/pqtlsn probe www.google.com                       # which groups and suites a server completes
target/release/pqtlsn notarize https://api.kraken.com/0/public/Time --disclose -o r.pqtlsn   # the notary in this process
target/release/pqtlsn verify r.pqtlsn --unpinned --body -        # what it claims (the key is the session's own), then the body
```

With the notary in another process, as in "Where the notary sits": `pqtlsn notary serve --ephemeral --listen
<addr>` on its host, which makes a fresh key at start and prints its pin, and `pqtlsn notarize <URL> --notary
<host:port> --pin <pin>` on the prover's. A notary with a key that outlives the process is `pqtlsn notary
serve --config FILE`, from a TOML configuration (`pqtlsn_cli::daemon::Config`: `listen`, `[identity]`
`seed_file` or `signer_socket`, `engines`, `servers`, `roots`, `max_sessions`, `memory_budget_mb`,
`[deadlines_s]`, `[limits]`; every key it does not know is refused); `pqtlsn notary key --seed-file FILE --new`
makes its seed. Peak memory of a two-party session in
one process is in "Live servers".

The Lean side (elan picks the version in each `lean-toolchain`):

```
cd lean && lake build
cd ../lean-games && lake exe cache get && lake build   # Mathlib; several GB
```

sol-pqtlsn's toolchain (Agave, `cargo-build-sbf`) and its local run are in
[`docs/BUILDING.md`](docs/BUILDING.md).

### What CI checks

[`ci`](https://github.com/emberian/pqtlsn/actions/workflows/ci.yml) runs on every push to `main`, from a
clean runner: rustfmt and clippy on both workspaces; the unit tests and the fast integration tests, each
named in the workflow (ML-KEM against the NIST vectors, TLS wire and signature algorithms, the MPC engine's units, receipts
and masked release, the prepared sessions (`prepared`), one end-to-end session (`aes_gcm`'s
`aes256_gcm_request_hybrid_group_asymmetric`: an AES-256-GCM request on the `X25519MLKEM768` + SHA-384 handshake
program, asymmetric engine), the seat transports over loopback and a simulated network, the seat page's scripts
without a browser, the CLI's units, the on-chain crypto and extractor differentials); that the notary's crates
reach nothing of sol-pqtlsn (`ci/separation.sh`) and that `docs/COMBINATIONS.md` is what the table prints; a
two-party notarization against an offline server; the seat's chain side with fault injection; every
sol-pqtlsn program built for SBF and every LiteSVM test, including in-place upgrades from the previous
request layout's build; `lake build` of `lean/`, that re-emitted circuits are byte-identical to the
committed ones, that every Lean name this README, `docs/DESIGN.md` and `lean-games/README.md` cite is a
declaration an axioms file prints (`ci/lean_citations.py`), and the Lean FIPS 203 specification against the 66 NIST ACVP lines (`pqtlsn-mlkem-kat`); `lean-games/` with no `sorry` and only the standard axioms; that `docs/LAYOUTS.md` and the
explorer's layouts and fixtures are what the code prints; and, with the wasm built by `seat/build.sh` and
Playwright's Chromium (pinned by `ci/playwright`), the browser tests of the explorer and the demo pages
(replaying recorded devnet RPC) and `seat/prove.test.mjs`, with the explorer's wasm parity tests. There a
missing Playwright or wasm fails the run (`PQTLSN_NO_SKIP`) instead of skipping the tests.

Not run by CI, run by hand on our own machines before a commit lands (and so only as good as that):
the end-to-end MPC sessions (`pqtlsn-mpc`'s `two_party`, `quorum`, `asymmetric`, `suites`, `security`,
`malice`, `aes_gcm` but the one case above, `realistic` and `resumption`, 1 to 7 GB and
minutes each, some with `--features fault-injection`) and `pqtlsn-transport`'s whole-session test; the
seat in a browser tab against a prover; the live-server tests and the pages' live devnet reads and writes; the cross-machine quorum; the devnet runs (`sol/DEVNET.md`); and the release builds
(`release.yml`, started by hand).


## License

MIT or Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`).
