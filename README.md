# pqtlsn

A TLS 1.3 notary whose client key exchange is post-quantum and is never held by one party.

The TLS client is split between a **prover** and one **notary**, or between a prover and a **quorum of
notary seats**. Together they complete a handshake with an ordinary server using `X25519MLKEM768`
(0x11EC), `MLKEM1024` (0x0202) or `MLKEM768` (0x0201). The notary signs what crossed the wire, and
the key that decrypts the server's response is released only after the response ciphertext is committed.
The result is a receipt (ML-DSA-87) that a third party can check.

**Status: research code under active development. It has not been audited. Interfaces, wire formats and
numbers change daily. Do not rely on it for anything of value.**

## What is here

| Crate | Content |
|---|---|
| `pqtlsn-crypto` | ML-KEM-768/1024 (FIPS 203) with additive key-share helpers, ML-DSA-87 (via `fips204`), SHA-2, SHA-3, HKDF, the RFC 8446 key schedule, ChaCha20-Poly1305, AES-GCM, X25519 and Wei25519, Masny-Rindal base OT over ML-KEM-1024's K-PKE, OT extension |
| `pqtlsn-mpc` | The shared TLS client: key generation, decapsulation and key schedule on shares, request encryption with prover-private bytes, deferred release. Two evaluation engines behind one trait, `HandshakeEngine` (below), and a one-party `ClearEngine` behind the same trait; the driver that runs any of them against a server over TCP (`notarize`); the prover and notary in separate processes (`remote`); receipts and their verifier (`receipt`) |
| `pqtlsn-tls` | What every party checks about a TLS 1.3 handshake it helps complete: the hello binding, the encrypted server flight, WebPKI; records and handshake messages; the HTTP/1.1 request. It holds no key material |
| `pqtlsn-cli` | `pqtlsn probe`, `notarize-2pc` (in-process or `--notary host:port`), `notary-serve`, `notarize-quorum`, `verify` |
| `lean/` | Lean 4: circuits as XOR-AND rows with theorems that the emitted circuit computes its specification: SHA-256 and SHA-512 compression, Keccak-f[1600], the ChaCha20 block, the rounded ML-KEM decode, and the handshake and application-key stages as whole programs that output what RFC 8446 specifies. The Rust side loads the emitted, pinned artifacts; no hand-written version of those circuits remains |
| `lean-games/` | Lean 4 with Mathlib, separate from `lean/`: a game-based proof in the random-oracle model that the KEM without the Fujisaki-Okamoto re-encryption is IND-1CCA once the ciphertext is in the key derivation (`PqTlsnGames.ind1cca_le`: advantage at most `2 (q_H + 1) · Adv^{IND-CPA}` of an explicit reduction `+ q_H (q_H + 1) / 2^256` at K-PKE's interface), and the one-query attack on the unbound KEM as an adversary in the same game |

## Two engines

| | Authenticated | Asymmetric |
|---|---|---|
| Construction | authenticated garbling (Wang, Ranellucci, Katz 2017; two-party form after Katz, Ranellucci, Rosulek, Wang 2018) | garble-then-prove (Xie, Yang, Wang, Yu 2024) with three-halves garbling (Rosulek, Roy 2021: 24.6 bytes per AND gate against 32) and a QuickSilver proof |
| Parties | prover + any number of seats | prover + one notary |
| A forged receipt | prevented | prevented |
| The prover reading the response before committing to it | prevented | **not prevented** (a cheating prover gets no receipt, but can look and retry) |
| Cost of one session against a live server (single runs, subject to change) | about 95 MB; about 4 s and 1.65 GB per party | about 26 MB; about 1.6 s and 0.6 GB per party |

Every receipt names its engine inside the signed bytes; `pqtlsn verify` reports it.

## The split hybrid (`--split-hybrid`)

For `X25519MLKEM768` with two parties, either engine can also run with nothing of the key exchange shared
(`KeyExchange::SplitHybrid`, `pqtlsn_mpc::split_hybrid`): the prover alone generates the ML-KEM-768 key and
decapsulates with unmodified FIPS 203 (full Fujisaki-Okamoto check), the notary alone holds the X25519 scalar,
and the only joint computation is the key schedule from `HKDF-Extract` of `K_mlkem || ss_x25519`, each party
inputting its half. Privacy against the notary then rests on ML-KEM-768 alone; integrity against the prover
rests on X25519 not being broken during the session (and, as always, on the server's certificate signature),
not on ML-KEM. The receipt says which (engine bytes 3 and 4), and a notary serves it only if configured to
(`notary-serve --serve-split-hybrid`). Two parties and the hybrid group only.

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

## What is borrowed and what is ours

Almost every idea here is published by others. Ours is the composition, the implementation and the
measurements.

- Skipping the Fujisaki-Okamoto re-encryption for a single-use key rests on the line of work showing that
  TLS 1.3 needs only security against one decapsulation query (Huguenin-Dumittan and Vaudenay 2022; Jiang,
  Ma, Zhang 2023; Zhou, Jiang, Zhao 2024; Chen et al. 2026). It is sound only because the ciphertext is
  hashed into the key schedule, so every party here hashes the raw `ClientHello` and `ServerHello`
  itself, and only once per key: an aborted attempt consumes the key share at every party. We apply it
  inside a multi-party computation, where it removes the re-encryption, comparison and fallback hash
  that dominate threshold ML-KEM decapsulation. The random-oracle bound of Jiang, Ma and Zhang
  (Theorem 4.1) is machine-checked in `lean-games/` for a PKE with independent encryption coins and a
  single random oracle on the message and transcript; ML-KEM's derivation of the coins from the
  message, and the quantum random-oracle bound, are not.
- The key is generated with the exact FIPS 203 noise distribution: the centered-binomial bits are
  sampled inside the sharing and converted in one garbled stage.
- Decoding ML-KEM message bits from locally rounded shares is Algorithm 13 of Coron, Gérard, Montoya,
  Zeitoun (ePrint 2021/1314).
- Opening the handshake traffic secrets so that certificates are verified outside the computation, and
  withholding the server application key until the ciphertext is committed, follow DECO, TLSNotary,
  DiStefano and Garble-then-Prove.
- *Ticket to Hide* (ePrint 2026/540) is a TLS oracle compatible with post-quantum key agreement that keeps
  key exchange out of the two-party computation; it needs session tickets and Encrypted Client Hello.
  This repository instead shares the ML-KEM decapsulation key and talks to a stock server.

## Measured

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

Our claim, stated narrowly: ML-KEM decapsulation with a secret-shared key, against a stock TLS 1.3
server, implemented and measured, for two parties and for a `(t, N)` quorum.

## Receipts

A receipt (`pqtlsn_mpc::receipt::Receipt`, byte format `pqtlsn-receipt/1`) carries the bytes the seats
signed: the session, the quorum shape, the engine, and a statement with the server name, a time each seat
checked against its own clock, the hello and handshake transcript hashes, the server handshake traffic
secret, the certificate digest, hash chains over the request and response records by sequence number,
and a commitment to the server application traffic secret. A seat signs only a statement equal to the
one it computes itself. `pqtlsn verify receipt.pqtlsn --pin <seat key digest>` checks it.

## Known limits

- The server is authenticated by its WebPKI certificate, which today is almost always a classical
  signature. A post-quantum key exchange does not change that.
- The X25519 half of the hybrid group (when it is shared) and the Poly1305 key shares use passively secure
  multiplication; an active cheater can learn one selective-failure bit per session about a single-use value.
- Silent OT adds a learning-parity-with-noise assumption.
- In the quorum mode every party runs in one process; only the two-party mode can put the notary in
  another process (`pqtlsn notary-serve`, `pqtlsn notarize-2pc --notary host:port`).
- A receipt attests ciphertext. It says what the response was only if the prover discloses the
  released secret, and that the response is complete only if its last record is the server's
  encrypted `close_notify` (see `pqtlsn_mpc::receipt` for exactly what is and is not attested).
- Request encryption inside the computation exists only for `TLS_CHACHA20_POLY1305_SHA256`.

## Build

```
cargo build --release
cargo run --release -p pqtlsn-cli -- probe www.google.com:443
cd lean && lake build
cd ../lean-games && lake exe cache get && lake build   # Mathlib; several GB
```

## License

MIT or Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`).
