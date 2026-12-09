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
| `pqtlsn-crypto` | ML-KEM-768/1024 (FIPS 203) with additive key-share helpers, ML-DSA-87 (via `fips204`), SHA-2, SHA-3, HKDF, the RFC 8446 key schedule, ChaCha20-Poly1305, AES-GCM, X25519 and Wei25519, base OT from ML-KEM-1024, OT extension |
| `pqtlsn-mpc` | The shared TLS client: key generation, decapsulation and key schedule on shares, request encryption with prover-private bytes, deferred release, receipts. Two evaluation engines behind one trait (below) |
| `pqtlsn-tls` | A TLS 1.3 client (records, handshake messages, WebPKI verification, HTTP/1.1) that drives an engine |
| `pqtlsn-cli` | `pqtlsn probe`, `notarize-2pc`, `notarize-quorum`, `verify` |
| `lean/` | Lean 4: circuits as XOR-AND rows with theorems that the emitted circuit computes its specification (SHA-256 compression so far), and the arithmetic of the rounded ML-KEM decode |

## Two engines

| | Authenticated | Asymmetric |
|---|---|---|
| Construction | authenticated garbling (Wang, Ranellucci, Katz 2017; two-party form after Katz, Ranellucci, Rosulek, Wang 2018) | garble-then-prove (Xie, Yang, Wang, Yu 2024) with half-gates and a QuickSilver proof |
| Parties | prover + any number of seats | prover + one notary |
| A forged receipt | prevented | prevented |
| The prover reading the response before committing to it | prevented | **not prevented** (a cheating prover gets no receipt, but can look and retry) |
| Cost of one handshake, measured in process against a live server, single runs, subject to change | about 108 MB | about 26 MB |

Every receipt names its engine inside the signed bytes; `pqtlsn verify` reports it.

## What is borrowed and what is ours

Almost every idea here is published by others. Ours is the composition, the implementation and the
measurements.

- Skipping the Fujisaki-Okamoto re-encryption for a single-use key rests on the line of work showing that
  TLS 1.3 needs only security against one decapsulation query (Huguenin-Dumittan and Vaudenay 2022; Jiang,
  Ma, Zhang 2023). It is sound only because the ciphertext is hashed into the key schedule, so every party
  here hashes the raw `ClientHello` and `ServerHello` itself. We apply it inside a multi-party computation.
- Decoding ML-KEM message bits from locally rounded shares is Algorithm 13 of Coron, Gérard, Montoya,
  Zeitoun (ePrint 2021/1314).
- Opening the handshake traffic secrets so that certificates are verified outside the computation, and
  withholding the server application key until the ciphertext is committed, follow DECO, TLSNotary,
  DiStefano and Garble-then-Prove.
- *Ticket to Hide* (ePrint 2026/540) is a TLS oracle compatible with post-quantum key agreement that keeps
  key exchange out of the two-party computation; it needs session tickets and Encrypted Client Hello.
  This repository instead shares the ML-KEM decapsulation key and talks to a stock server.

## Known limits

- The server is authenticated by its WebPKI certificate, which today is almost always a classical
  signature. A post-quantum key exchange does not change that.
- The X25519 half of the hybrid group and the Poly1305 key shares use passively secure multiplication; an
  active cheater can learn one selective-failure bit per session about a single-use value.
- Silent OT adds a learning-parity-with-noise assumption.
- Parties currently run as threads in one process; there is no network transport between them yet.
- Request encryption inside the computation exists only for `TLS_CHACHA20_POLY1305_SHA256`.

## Build

```
cargo build --release
cargo run --release -p pqtlsn-cli -- probe www.google.com:443
cd lean && lake build
```
