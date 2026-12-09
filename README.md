# pqtlsn

A notary for TLS 1.3 connections whose key exchange is post-quantum, where no single party ever holds the
client's keys.

A **prover** and one **notary**, or a prover and a **quorum of notary seats**, together act as the TLS client
towards an ordinary server (`X25519MLKEM768` 0x11EC, `MLKEM1024` 0x0202, `MLKEM768` 0x0201). Every seat checks
the server's certificate itself, the seats sign what crossed the wire, and the key that decrypts the server's
response is released only after the response ciphertext is committed. The result is a receipt, signed with
ML-DSA-87, that a third party can check: this server sent this response to this request.

**Status: research code under active development. It has not been audited. Interfaces, wire formats and
numbers change daily. Do not rely on it for anything of value.**

What it does today, against live servers: notarize an HTTPS exchange with `api.anthropic.com`,
`api.openai.com`, `generativelanguage.googleapis.com`, `www.google.com` and `pq.cloudflareresearch.com`, with a
credential header hidden from the notary and a prompt of kilobytes (so far with placeholder credentials, so the
notarized responses are the servers' authentication errors).

Our claim, stated narrowly: ML-KEM decapsulation with a secret-shared key, against a stock TLS 1.3 server,
implemented and measured, for two parties and for a `(t, N)` quorum, with the circuits it evaluates emitted
from Lean together with proofs that they compute what the standards specify.

## What is here

| Crate | Content |
|---|---|
| `pqtlsn-crypto` | ML-KEM-768/1024 (FIPS 203) with additive key-share helpers, ML-DSA-87 (via `fips204`), SHA-2, SHA-3, HKDF, the RFC 8446 key schedule, ChaCha20-Poly1305, AES-GCM, X25519 and Wei25519, Masny-Rindal base OT over ML-KEM-1024's K-PKE, OT extension |
| `pqtlsn-mpc` | The shared TLS client: key generation, decapsulation and key schedule on shares, request encryption with prover-private bytes, deferred release. The evaluation engines behind one trait, `HandshakeEngine` (below), including the Ticket to Hide resumption engine (`resumption`), and a one-party `ClearEngine` behind the same trait; the driver that runs any of them against a server over TCP (`notarize`); the prover and notary in separate processes (`remote`); receipts and their verifier (`receipt`) |
| `pqtlsn-tls` | What every party checks about a TLS 1.3 handshake it helps complete: the hello binding, the encrypted server flight, WebPKI; records and handshake messages; the HTTP/1.1 request. It holds no key material |
| `pqtlsn-cli` | `pqtlsn probe`, `notarize-2pc` (in-process or `--notary host:port`), `notary-serve`, `notarize-quorum`, `verify` |
| `lean/` | Lean 4: circuits as XOR-AND rows with theorems that the emitted circuit computes its specification: SHA-256 and SHA-512 compression, Keccak-f[1600], the ChaCha20 block, the rounded ML-KEM decode, and the handshake and application-key stages as whole programs that output what RFC 8446 specifies. The Rust side loads the emitted, pinned artifacts; no hand-written version of those circuits remains |
| `lean-games/` | Lean 4 with Mathlib, separate from `lean/`: proofs about the FIPS 203 definitions in `lean/`. Computing on shares is ML-KEM; the decryption-failure probability on shares is bounded; the KEM without the Fujisaki-Okamoto re-encryption, with keys derived as TLS 1.3 derives them, is IND-1CCA in the random-oracle model for `G` and HMAC (`MlKem.tls_real_bound_sha256`: advantage at most `4 (q + 1) · Adv^{IND-CPA}` of an explicit reduction `+ 6 q (q + 1) / 2^256 +` twice a transcript-hash collision); HKDF-Extract of `K ‖ ss` is split-key pseudorandom (`sk_le`); the one-query attack on the unbound KEM is an adversary in the same game (`lean-games/README.md`) |


## Choices a session makes

A session is configured along independent axes. Every receipt names its evaluation core and key-exchange
mode inside the signed bytes, and `pqtlsn verify` reports them, because they do not give the same guarantees.

### Evaluation core

| | Authenticated | Asymmetric |
|---|---|---|
| Construction | authenticated garbling (Wang, Ranellucci, Katz 2017; two-party form after Katz, Ranellucci, Rosulek, Wang 2018) over silent OT (Ferret) | garble-then-prove (Xie, Yang, Wang, Yu 2024) with three-halves garbling (Rosulek, Roy 2021) and a QuickSilver proof |
| Parties | prover + any number of seats | prover + one notary |
| A forged receipt | prevented | prevented |
| The prover reading the response before committing to it | prevented | **not prevented** (a cheating prover gets no receipt, but can look and retry) |
| Cost of one session against a live server (single runs, subject to change) | about 85 MB; about 2.4 s and 1.45 GB per party | about 21 MB; about 1.3 s and 0.45 GB per party |

The asymmetric core uses the fact that every secret the notary holds is single-use: the notary opens them to
the prover after the response is committed, and signs only after a proof that everything it decoded was correct.

### Key exchange: shared, or split (`--split-hybrid`)

By default the ML-KEM key is secret-shared: generated inside the computation with the exact FIPS 203 noise
distribution, and decapsulated on shares.


For `X25519MLKEM768` with two parties, either engine can also run with nothing of the key exchange shared
(`KeyExchange::SplitHybrid`, `pqtlsn_mpc::split_hybrid`): the prover alone generates the ML-KEM-768 key and
decapsulates with unmodified FIPS 203 (full Fujisaki-Okamoto check), the notary alone holds the X25519 scalar,
and the only joint computation is the key schedule from `HKDF-Extract` of `K_mlkem || ss_x25519`, each party
inputting its half. Privacy against the notary then rests on ML-KEM-768 alone; integrity against the prover
rests on X25519 not being broken during the session (and, as always, on the server's certificate signature),
not on ML-KEM. The receipt says which (engine bytes 3 and 4), and a notary serves it only if configured to
(`notary-serve --serve-split-hybrid`). Two parties and the hybrid group only.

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
one bit each); the unit test that runs the attack also shows it refused.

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
  the notary runs in the prover's process for now.

### How the request is encrypted

- **Inside the computation** (default). Bytes marked private are known to the prover only. Every seat checks a
  strict HTTP/1.1 request shape on the public part (request line, header names, `Host` equal to the attested
  name, exact `Content-Length`, one request), and the hidden bytes are constrained inside the computation to
  printable ASCII, so nothing can be smuggled past the seats in a "hidden" header value. This costs megabytes
  per kilobyte of request.
- **Key-update split** (`pqtlsn_mpc::keyupdate`), for large requests. The request line and the credential
  header are encrypted inside the computation; the client then sends a TLS 1.3 `KeyUpdate`; the next client
  key is derived inside the computation and goes to the notary, which encrypts the rest of the request (public
  anyway) in the clear. The cost no longer grows with the request: about 4 MB for a 10 kB prompt against 44 to
  58 MB. It is sound for two parties. In a quorum every seat holds the next key, so the one seat at the
  server's end of the connection could replace the body by itself: a quorum runs the split only if its
  configuration names that seat (`Config::wire_seat`), and the receipt carries the name, so a verifier can
  refuse to trust one seat for the request.

### Where the notary sits

By default the prover holds the connection to the server and the seats see only what it relays; everything
they accept is authenticated cryptographically, but the prover can withhold the last request records, so the
server received a prefix of them. One seat can instead hold the connection to the server (`pqtlsn_mpc::relay`,
`Config::wire_seat`), log it, and check that exactly the agreed request records went up. That adds a physical
binding under one assumption, that the prover does not control that seat's own connection to the server. A
connection has one far end, so it rests on that one seat, whatever the quorum; the receipt names the seat.

## What a receipt says

A receipt (`pqtlsn_mpc::receipt::Receipt`, byte format `pqtlsn-receipt/1`) carries the bytes the seats
signed: the session, the quorum shape, the evaluation core and key-exchange mode, the seat holding the server
connection (or none), an optional application context fixed before key generation, and a statement with
the server name, a time each seat checked against its own clock, the hello and handshake transcript hashes, the server handshake traffic secret, the
certificate digest, a digest of the request as the seats saw it (public bytes, and where the hidden bytes are
and of what class), hash chains over the request and response records by sequence number, and a commitment to
the server application traffic secret. A seat signs only a statement equal to the one it computes itself.
`pqtlsn verify receipt.pqtlsn --pin <seat key digest>` checks it, and can re-validate the certificate chain
under the verifier's own roots.

It attests that a server holding the certified key for that name completed this handshake; that the request
records are the only ones that can exist under the client key (or, with the key-update split, that the seats
produced the rest); of what the server received, a prefix of those records when the prover held the
connection, or exactly those records on the word of the one seat that held it (the receipt says which); and
that the response ciphertext was fixed before anyone on the prover's side could hold the server's key. No
proper prefix of a request in the grammar is a complete HTTP request, so a server that received only a prefix
answered an incomplete request, if at all. It attests ciphertext: what the response said is known only if the prover discloses the
released secret, which the commitment then binds. The verifier reports whether the stream ended with the
server's encrypted `close_notify` and whether the response is one whole HTTP message; it does not assume
either. A receipt does not say the prover ran no other session; the context field and the values fixed
before the server speaks (the session id, the joint key share in the `ClientHello`) are there so that a layer
above can require a session to be registered in advance.

## Machine-checked

- `lean/` (no dependencies): each circuit the engines evaluate for SHA-256 and SHA-512 compression,
  Keccak-f[1600], the ChaCha20 block, AES-128 and AES-256 (key schedule and cipher, FIPS 197), multiplication in
  GF(2^128) (SP 800-38D), the rounded ML-KEM decode, the modular adders and the byte-class check is
  a Lean term with a theorem that evaluating its emitted rows in order gives the specification, and each
  specification is checked against a published vector. The handshake and application-key stages are whole
  programs with theorems that they output what RFC 8446 specifies. The emitted artifacts are pinned, and CI
  fails if re-emission is not byte-identical. What is trusted: the emitter that prints the rows and the Rust
  loader that reads them (covered by differential tests, not by proof).
- `lean-games/` (Mathlib), about the scheme itself: `lean/PqTlsn/Spec/MlKem.lean` is FIPS 203 ML-KEM-768/1024,
  run against the 66 NIST ACVP lines the Rust tests use (all pass), and its NTT is proved a ring isomorphism
  `R_q ≅ T_q` (`toRq_mul`).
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
    chosen by the adversary. For the hybrid group the other direction also holds: with `K` known to the
    adversary and every other Derive-Secret of the same handshake secret opened, the target secret is
    pseudorandom up to `q` times the probability of computing the X25519 secret from the public shares, plus
    `q / 2^256` (`sk_le`), which is what the split key exchange needs against the prover. The one-query attack
    on the unbound KEM is an adversary in the same game.
  - Assumed: IND-CPA of K-PKE (Module-LWE), the computational Diffie-Hellman problem for X25519 (not specified
    in Lean here), `G` and HMAC as random oracles (no quantum random-oracle bound), and uniform PRF outputs as
    the CBD sampler's input. The IND-1CCA game hands the adversary one Derive-Secret per challenge; handing it
    the other Derive-Secrets of the same handshake secret as well, as the session does when it opens CHTS and
    SHTS, is proved for the split key exchange only (`lean-games/README.md`).
- Not machine-checked at all: the security of the garbling, OT and proof layers, which rest on the cited
  papers and on tests that remove each check and watch a test fail.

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
- The key schedule opens each secret HMAC key's inner state to every party and keeps the outer one, as
  Garble-then-Prove §5 does for TLS 1.2: every inner hash is computed locally, and the SHA-256 suites take 18
  compressions inside the computation instead of 26 (`pqtlsn_mpc::kschedule`).
- The resumption engine is *Ticket to Hide* (Little, Roche, Varia, ePrint 2026/540): the verifier alone holds
  the key exchange and a resumption secret, the prover alone holds the transcript hash, and no key exchange
  happens inside the computation (263K AND gates in their measurements). Ours are the post-quantum groups, the
  integration, and the attested inner digests that close a gap in their HMAC optimization. The other engines
  share the ML-KEM key instead, which needs nothing of the server beyond stock TLS 1.3 and extends to a quorum.

## Measured

Single runs against live servers, all parties as threads of one process unless stated; wall-clock times vary
by tens of percent between runs, bytes and rounds do not. Numbers from different machines are not comparable.

### Authenticated core, shared key, including the quorum

The authenticated engine, all parties as threads of one process on one laptop, sealed links, live
servers, single runs (`pqtlsn notarize-2pc` / `notarize-quorum`, ChaCha20-Poly1305; each command prints
its per-phase table):

| run | offline (preprocessing) | online | online rounds | total wall |
|---|---|---|---|---|
| 2PC, www.google.com, `MLKEM1024` (0x0202) | 3.6 s, 69 MB | 1.13 s, 23.0 MB | 50 | 5.8 s |
| 2PC, pq.cloudflareresearch.com, `X25519MLKEM768` (0x11EC), redacted `Authorization` | 3.9 s, 70 MB | 1.56 s, 23.1 MB | 58 | 6.6 s |
| 2-of-3 quorum, www.google.com, `MLKEM1024` | 31.0 s, 697 MB | 5.85 s, 648 MB | 52 | 38.9 s |

These include key generation with the exact FIPS 203 noise (a garbled stage: 0.14 s and 3.4 MB for two
parties, 1.5 s and 183 MB for four) and the rounded Decode (1,280 AND gates for two parties). Peak
memory with every party in one process: 3.0 GB (2PC), 6.5 GB (2-of-3).


### Split hybrid against shared

It removes key generation in the computation, the ML-KEM decode and `G`, and the X25519 share conversion; the
key schedule, which dominates, stays (handshake stage 309,894 AND gates against 350,336). Live, prover and notary
in one process on one workstation (persvati), single runs, `pqtlsn notarize-2pc --group hybrid`:

| server | engine | key exchange | preprocessing | online | online rounds | peak RSS |
|---|---|---|---|---|---|---|
| pq.cloudflareresearch.com | authenticated | shared | 2.83 s, 75.6 MB | 1.37 s, 25.0 MB | 54 | 1.46 GB |
| pq.cloudflareresearch.com | authenticated | split | 3.64 s, 65.4 MB | 1.67 s, 21.1 MB | 41 | 1.29 GB |
| pq.cloudflareresearch.com | asymmetric | shared | 1.01 s, 0.4 MB | 1.16 s, 24.1 MB | 45 | 0.76 GB |
| pq.cloudflareresearch.com | asymmetric | split | 0.98 s, 0.4 MB | 1.03 s, 20.7 MB | 34 | 0.71 GB |
| api.anthropic.com | authenticated | shared | 3.09 s, 75.6 MB | 1.35 s, 25.0 MB | 54 | 1.46 GB |
| api.anthropic.com | authenticated | split | 2.34 s, 65.4 MB | 1.12 s, 21.1 MB | 41 | 1.28 GB |
| api.anthropic.com | asymmetric | shared | 0.76 s, 0.4 MB | 0.88 s, 24.1 MB | 45 | 0.76 GB |
| api.anthropic.com | asymmetric | split | 0.75 s, 0.4 MB | 0.72 s, 20.7 MB | 34 | 0.69 GB |

Wall-clock times vary by tens of percent between runs; bytes and rounds do not.


## Known limits

- The server is authenticated by its WebPKI certificate, which today is almost always a classical
  signature. A post-quantum key exchange does not change that.
- The X25519 half of the hybrid group (when it is shared) and the Poly1305 key shares use passively secure
  multiplication; an active cheater can learn one yes-or-no fact per session about a single-use value.
- Silent OT adds a learning-parity-with-noise assumption. The statistical parameter of the authenticated
  core's triple check is 40 bits by default and configurable.
- The quorum is heavy (see the table), any single seat can stop a session, and its parties run in one
  process; only the two-party mode can put the notary on another machine (`pqtlsn notary-serve`,
  `pqtlsn notarize-2pc --notary host:port`).
- The request is encrypted inside the computation under `TLS_CHACHA20_POLY1305_SHA256`,
  `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. AES-GCM costs more gates per byte (about 330
  and 460 AND per byte for a 10 kB request, ChaCha20 about 165) but its GHASH is in the garbled circuit, so
  it adds no passively secure leg. The composition of the AES and GF(2^128) circuits into a record (counter
  blocks, the order of the GHASH products) is tested against NIST vectors, not proved.
- A notarized exchange with a valid credential, and so a notarized successful API response, has not been
  run yet.
- The proved probability that an honest ciphertext fails to decode on shares is `2^-75` for ML-KEM-768 with two
  parties (`2^-68` with three) and `2^-94` for ML-KEM-1024 (`2^-86` with three), for every public matrix. The
  rounding widths were chosen from `analysis/decode_failure.py`, which gives `2^-143` and `2^-153` for two
  parties because it treats the compression errors as independent uniform noise, as FIPS 203's own failure
  figure does; the proof bounds them in the worst case. A failure makes the session's keys disagree with the
  server's and the session fails; the key share is single-use and the security bounds hold for any decryption
  function.

## Build

```
cargo build --release
cargo run --release -p pqtlsn-cli -- probe www.google.com:443
cd lean && lake build
cd ../lean-games && lake exe cache get && lake build   # Mathlib; several GB
```


## License

MIT or Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`).
