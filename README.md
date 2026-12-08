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
