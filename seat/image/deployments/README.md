# Deployments

One directory per seat image, all of it in the measured initrd (`/etc/pqtlsn-sol/`), so a deployment
directory is part of what an image hash names:

- `image.toml`: what the TD runs. Its deployments (profiles of `profiles.toml`, each with its seat entry
  `attested`), how many seat identities of each at once, and the session pool every identity shares
  (`sol/client/src/image.rs`; `docs/RUNNING_AN_ATTESTED_SEAT.md`, "Several identities in one TD");
- `profiles.toml`: for each deployment the cluster (genesis hash), the program, the RPC provider's host, the
  servers its seat notarizes, its least fee, its port and its own session caps;
- `rpc-roots/*.der`: the root certificates the RPC providers' certificates must chain to.

| Deployment | Runs | RPC | Roots pinned |
|---|---|---|---|
| `mainnet` | one mainnet identity (port 47910) | one provider, `mainnet.helius-rpc.com` | ISRG Root X1, ISRG Root X2 (Let's Encrypt) |
| `devnet` | one devnet identity (port 47910) | one provider, `devnet.helius-rpc.com`: the mainnet shape, for rehearsal | the same |
| `devnet-public` | one devnet identity (port 47910) | `api.devnet.solana.com` and `api.devnet.sonic.game`, which must agree | Sectigo E46, USERTrust ECC, GTS Root R4 |
| `devnet-mainnet` | one devnet identity (port 47910) and two mainnet identities (47920, 47921) in one TD | Helius for each cluster | ISRG Root X1, ISRG Root X2 |

Every image is sized for `c4-standard-2` (2 vCPUs, 7 GB): a pool of 4 sessions and 5,632 MiB, one of whose places
may hold a session prepared ahead for any prover key against a 22-bit puzzle (`max_prepared = 1`). A mainnet
consumer lists `mainnet`'s image; `devnet-mainnet` is another, and the guide says what serving both
clusters from one TD costs in isolation and in coupling.

The mainnet profile's `programs.base` is empty in `mainnet`, and the build refuses it until the program is deployed
there (`sol/DEPLOY.md`, "Mainnet"). `devnet-mainnet` names the id of the mainnet program's keypair (`8MbybwHz…`), not
yet deployed: its two mainnet identities run only when the host's input has a `mainnet` entry.

**No key is in here.** An endpoint that needs the provider's API key says `{rpc_key}` where it goes; the host
gives the key at boot, one per deployment (`docs/RUNNING_AN_ATTESTED_SEAT.md`, "What the host gives"). The seat
refuses a configuration with a key written into an endpoint, and `build.sh` runs that check with the binary it
puts into the image.

**The roots are the provider's CA today.** `*.helius-rpc.com` is issued by Let's Encrypt (read
2026-12-10: `YE1` under `Root YE`, cross-signed by ISRG Root X2, cross-signed by ISRG Root X1).
The files are those roots as shipped in the macOS system store; their SHA-256 fingerprints are
`96bcec06…bddf08c6` (X1) and `69729b8e…3ccb1470` (X2), which Let's Encrypt publishes at
<https://letsencrypt.org/certificates/>. If the provider moves to another CA the seat can no
longer read the chain and stops serving: that needs a new image, so a new image hash.
