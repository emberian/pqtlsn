# `pqtlsn` — Post-Quantum MPC-KEM TLS 1.3 Notary (`2PC` & `(t, N)` Quorum)

Actively secure Post-Quantum TLS 1.3 notarization supporting both:
1. **Constant-round `2PC` (`Prover + Notary`)** via authenticated garbling over `ML-KEM-1024` Masny-Rindal endemic base OT (`0` elliptic curves in base OT, blinded `Authorization: Bearer` / cookie headers, private response proving);
2. **Multi-party `(t, N)` Threshold Notary Quorum** via MAC-authenticated MPC with deferred `SATS_0` decryption (`ML-DSA-87` commit-before-reveal anti-reroll receipts and `0` MPC on bulk response records).

### Supported Post-Quantum TLS 1.3 Key-Exchange Groups
- **`MLKEM1024` (`0x0202`, `draft-ietf-tls-mlkem-11` / CNSA 2.0 pure post-quantum — zero elliptic curves)**
- **`X25519MLKEM768` (`0x11EC`, RFC 10024 PQ/T hybrid)**
- **`MLKEM768` (`0x0201`)** & **`SecP384r1MLKEM1024` (`0x11ED`)**

### Key Cryptographic Idea: Ephemeral TLS-Client FO Elimination
In TLS 1.3, the client generates a single-use `(ek, dk)` pair and decapsulates at most once against the server (who is the encapsulator, while malformed ciphertexts fail the TLS `Finished` MAC). Dropping redundant in-MPC Fujisaki-Okamoto re-encryption shrinks `ML-KEM` MPC decapsulation from `217` rounds / `~585K` AND gates down to **`~31` AND-rounds / `~49.9K` AND gates** (`DecLin` `0` rounds + `Decode` `6` rounds + one `Keccak-f[1600]` `G`-hash `24` rounds), mechanized in `lean/PqTlsn/`.

## TLS 1.3 Wire / WebPKI / CLI Implementation Status

`crates/pqtlsn-tls` now contains a real blocking RFC 8446 client over `TcpStream` (not a rustls wrapper):
strict TLS record and handshake codecs, exactly one `supported_groups`/`key_share` pair to avoid
`HelloRetryRequest`, refusal of bare-classical group negotiation, the TLS 1.3 key schedule and record
AEAD for `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, and `TLS_AES_128_GCM_SHA256`, plus
post-handshake `NewSessionTicket` skipping. The key exchange is behind the object-safe
`TlsClientKeyExchange` seam so `pqtlsn-mpc` can replace the local software implementation without
changing wire, certificate, or record handling.

WebPKI verification uses Mozilla roots through `rustls-webpki` and independently validates the TLS 1.3
`CertificateVerify` context-string signature. `P256CaPolicy::RejectP256CaRoots` implements early
enforcement of Chrome's 2027-03-15 P-256 CA sunset; the default `ChromeSunset2027` enforces it at
Unix time `1805068800`.

### Usage

```console
cargo build -p pqtlsn-cli

# Probe both required groups.
target/debug/pqtlsn probe www.google.com:443
target/debug/pqtlsn probe pq.cloudflareresearch.com:443

# Two-party profile receipt (reference local execution; see caveats below).
target/debug/pqtlsn notarize-2pc \
  --url https://www.google.com/ --group pure \
  --redact-header Authorization > receipt-google.json
target/debug/pqtlsn verify receipt-google.json

# Threshold profile receipt.
target/debug/pqtlsn notarize-quorum -t 2 -n 3 \
  --url https://pq.cloudflareresearch.com/ --group hybrid > receipt-quorum.json
target/debug/pqtlsn verify receipt-quorum.json
```

`--group auto` tries pure `MLKEM1024` first and then `X25519MLKEM768`; use `pure` or `hybrid` when the
negotiated group itself is part of the measurement.

### Live results (2026-12-09, debug build, macOS)

Filtered live integration tests both pass:

- `www.google.com:443`: pure `MLKEM1024` (`0x0202`), `TLS_AES_256_GCM_SHA384` (`0x1302`), HTTP/1.1
  `200 OK`, Mozilla-chain verification successful; `live_google_pure_mlkem1024_http_get` completed in
  0.42 s.
- `pq.cloudflareresearch.com:443`: `X25519MLKEM768` (`0x11EC`), `TLS_AES_256_GCM_SHA384` (`0x1302`),
  HTTP/1.1 `200 OK`, Mozilla-chain verification successful;
  `live_cloudflare_hybrid_x25519mlkem768_http_get` completed in 0.35 s. As expected from the deployment
  survey, the same endpoint sends a handshake alert for pure `MLKEM1024`.

Representative local notarize runs of the reference CLI, including network, HTTP transfer, ML-DSA-87
signing, and JSON encoding:

| target | group | wall time | receipt size | verify |
|---|---:|---:|---:|---|
| `https://pq.cloudflareresearch.com/` | `X25519MLKEM768` | 0.27 s | 62,042 bytes | 2/2 ML-DSA-87 signatures valid |
| `https://www.google.com/` | `MLKEM1024` | 0.45 s | 272,891 bytes | 2/2 ML-DSA-87 signatures valid |

### Important notarization caveat

The TLS wire, WebPKI, ciphertext commitments, Merkle selective disclosures, and ML-DSA-87 receipt
verification are real and live-tested. The current CLI nevertheless emits `blinded_request_proof` type
`local-reference-v1`: it is a reference execution with locally generated ML-DSA-87 notary keys, and it
**does not yet claim** that request plaintext or TLS client key material was hidden by the constant-round
2PC/MPC protocols. The `TlsClientKeyExchange` trait is the integration point for that distributed client;
receipts reserve `mpc-in-process-v1` for it. Verifying embedded signatures proves threshold authorization
over the exact receipt statement, but deployment still needs an externally authenticated notary key set.
