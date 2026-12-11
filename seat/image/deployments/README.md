# Deployments

One directory per seat image: `seat.json`, the daemon's configuration, and `rpc-roots/*.der`, the
root certificates its RPC provider's certificate must chain to. Both go into the measured initrd
(`/etc/pqtlsn-seat.json`, `/etc/pqtlsn/rpc-roots/`), so a deployment is part of what a measurement
names: the cluster (genesis hash), the program, the RPC provider's host, the roots, the servers the
seat notarizes, its least fee.

| Deployment | Cluster | RPC | Roots pinned |
|---|---|---|---|
| `mainnet` | Solana mainnet | one provider, `mainnet.helius-rpc.com` | ISRG Root X1, ISRG Root X2 (Let's Encrypt) |
| `devnet` | Solana devnet | one provider, `devnet.helius-rpc.com`: the mainnet shape, for rehearsal | the same |
| `devnet-public` | Solana devnet | `api.devnet.solana.com` and `api.devnet.sonic.game`, which must agree | Sectigo E46, USERTrust ECC, GTS Root R4 |

`mainnet`'s `chain.program` is empty until the program is deployed there; the build refuses it until
then (`sol/DEPLOY.md`, "Mainnet").

**No key is in here.** An endpoint that needs the provider's API key says `{rpc_key}` where it
goes; the host gives the key at boot (`docs/RUNNING_AN_ATTESTED_SEAT.md`, "What the host gives").
The daemon refuses a configuration with a key written into an endpoint, and `build.sh` runs that
check with the binary it puts into the image.

**The roots are the provider's CA today.** `*.helius-rpc.com` is issued by Let's Encrypt (read
2026-12-10: `YE1` under `Root YE`, cross-signed by ISRG Root X2, cross-signed by ISRG Root X1).
The files are those roots as shipped in the macOS system store; their SHA-256 fingerprints are
`96bcec06…bddf08c6` (X1) and `69729b8e…3ccb1470` (X2), which Let's Encrypt publishes at
<https://letsencrypt.org/certificates/>. If the provider moves to another CA the seat can no
longer read the chain and stops serving: that needs a new image, so a new measurement.
