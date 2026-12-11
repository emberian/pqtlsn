# sol-pqtlsn on devnet

**These program ids are not stable.** The programs are upgradeable by one devnet key and are redeployed,
recycled and closed whenever the code moves (ember's ruling, 2026-12-10). Do not pin them, and do not hold
anything on devnet you expect to keep. Nothing here touches mainnet-beta; the DREGG below is a look-alike
test mint, not the real one.

Deployed on 2026-12-11 by the `pqtlsn-deploy-2` lane with the deployer key `4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP`
(also the upgrade authority, and the builders' wallet of these builds). Cluster checked before the first
transaction: genesis hash `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG` (devnet).

## What is deployed

Every program is the build of `9846e74` (the notary and sol-pqtlsn split: statement v1, release v3, the request
layout `PQSLREQD`, seats `PQSLSEA2`, the registry sentry `PQRSNTR2`, the consumer `PQSLCON7`), deployed fresh at
these ids on 2026-12-11 between 16:57 and 16:59 UTC. `solana program dump` of each matched the file below.

| | address | built from | SHA-256 of the `.so` | size | rent held |
|---|---|---|---|---:|---:|
| sol-pqtlsn | [`GV2fcXGfYYjG7nfPVyQz5EHHRdMXstRqwWJTjTEkZjA3`](https://explorer.solana.com/address/GV2fcXGfYYjG7nfPVyQz5EHHRdMXstRqwWJTjTEkZjA3?cluster=devnet) | `9846e74` | `1a655f23b010f44e78ccf5d5589b85800158b2f2c8ed78d8ff2d8155e1725007` | 382,768 B | 0.986073075 SOL |
| example consumer | [`374e1gCyAinvbpPhpMGrumoSJvbbnxEDQjnoxK3ph7hp`](https://explorer.solana.com/address/374e1gCyAinvbpPhpMGrumoSJvbbnxEDQjnoxK3ph7hp?cluster=devnet) | `9846e74` | `38553c7ddbf6da265feb5c21a7ae1a2f037720e98bc6bdb12ff25491f2489c5c` | 48,832 B | 0.126187875 SOL |
| registry sentry | [`8czGNUzYQ53r2rsqxH7sAMrnjktgZwbLPrKPXvLAyV2s`](https://explorer.solana.com/address/8czGNUzYQ53r2rsqxH7sAMrnjktgZwbLPrKPXvLAyV2s?cluster=devnet) | `9846e74` | `4b255606941b6c3015255bd50462cba2097f6c1cf936927b77af158bd25428f5` | 59,728 B | 0.154245075 SOL |
| escrow | [`9CreYT4P5YfS8HXpJ8AdqL1ppJdRrY1gNtw7eMMWcSCn`](https://explorer.solana.com/address/9CreYT4P5YfS8HXpJ8AdqL1ppJdRrY1gNtw7eMMWcSCn?cluster=devnet) | `9846e74` | `df4002fcd0e6255e55b38dac28f85504ce07ca442428867ce7882c1163e07755` | 56,808 B | 0.146726075 SOL |
| lockfile attestation | [`EhMf6ETRKGwFQQaQGwjej6uYibcXzfhbHfkzuGTmSkuZ`](https://explorer.solana.com/address/EhMf6ETRKGwFQQaQGwjej6uYibcXzfhbHfkzuGTmSkuZ?cluster=devnet) | `9846e74` | `6df95b2d405e7b5bbb65425f9036056bfbedb3cf0bfc93f1f24a4bd64f524b0a` | 87,656 B | 0.226159675 SOL |
| feeds | [`8UdzXae5LMW5e8bcgFYCtCXhCVGDCpXCBW3XeEf2CQMz`](https://explorer.solana.com/address/8UdzXae5LMW5e8bcgFYCtCXhCVGDCpXCBW3XeEf2CQMz?cluster=devnet) | `9846e74` | `8b414654b987b6da7297473e577d0340a2522902d07259ca151eb1015be9c723` | 106,040 B | 0.273498475 SOL |
| DREGG (devnet test) mint | [`BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB`](https://explorer.solana.com/address/BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB?cluster=devnet) | | Token-2022, 6 decimals, 1,000,000 supply, no mint or freeze authority, metadata pointer disabled | | |

| program | deployed by | transaction |
|---|---|---|
| sol-pqtlsn | `solana program deploy`, 25 s | [3fcdD6pM…](https://explorer.solana.com/tx/3fcdD6pMDxRNCu1BPLfKk6ih2HVzyMaxfgpJ1JWiR586iZfVoU5sj4CDSXPTr1eC2w2P87oPPPXuVKipMAScZdbq?cluster=devnet) |
| example consumer | the same, 23 s | [2aRiGLRE…](https://explorer.solana.com/tx/2aRiGLREDVybN3VngRPHbznyzb4HdfwSF7wcrmz6yog5GUxLSNmEVvcWwEfiUYKAtrTSfR28WgDiDgf1qTxVnKNT?cluster=devnet) |
| registry sentry | the same, 22 s | [2sohGXCU…](https://explorer.solana.com/tx/2sohGXCUD9PAt8BpmBhA9KN3LXv4KHL7QpnxrycLyUPTZkLyTkCYbvokj2xfhy9sYfP1iycB4AJKUZZDi5ZpZVah?cluster=devnet) |
| escrow | the same, 22 s | [3TeC7ox9…](https://explorer.solana.com/tx/3TeC7ox9ALonTodGFw2RFLH4xBTERdYrRBFZuSDZS33VHhYdYQ83EbbcTL2kNmJXxpGh5RDS7yqjfbKBZWBnHYuF?cluster=devnet) |
| lockfile attestation | the same, 12 s | [2kYLeFZr…](https://explorer.solana.com/tx/2kYLeFZrnYLT1LKmw35oXRkYWku5RAsrX5CNHH317issZGvfcZ6qqBuayhKLkLVVn3o5FpPiLRH31CVErAVmuZ2q?cluster=devnet) |
| feeds | the same, 22 s | [3kJ5qK8H…](https://explorer.solana.com/tx/3kJ5qK8HhS8ViJ9sQ2d3GPSZaqyMLwu9k1HsJQZ7JMNJDx3SkLJ6UWzAmkDGa2q4cAFieEQVVTLVY3LEs6ky27Qx?cluster=devnet) |

Each `.so` was built on bb2 (Debian, x86_64) from a `git archive` export of the commit (`tar -x -m`), never from a
working tree, at one fixed path (`/home/build/pqtlsn-lanes/deploy2/src`) so builds of two commits compare byte for
byte, with Agave v4.0.2's `cargo-build-sbf` (the release and SHA-256 CI pins; platform-tools v1.53, rustc 1.89.0):

```sh
export SOL_PQTLSN_DREGG_MINT=BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB SOL_PQTLSN_BUILDER=4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP
export SOL_PQTLSN_BASE_PROGRAM=GV2fcXGfYYjG7nfPVyQz5EHHRdMXstRqwWJTjTEkZjA3   # the apps' base program; from the
                                                                            # commit that names it, its default
for d in program consumer sentry escrow lockfile feeds/program; do
  (cd sol/$d && cargo-build-sbf --arch v3 --sbf-out-dir OUT -- --ignore-rust-version --locked); done
```

The sol-pqtlsn `.so` holds Intel's root key and not the test PKI's (`DEPLOY.md`'s check). Every client takes the
mint, the builders' wallet and the programs from its profile: `pqtlsn-sol init --cluster devnet` writes these.

The deployment before this one (2026-12-10 to 12-11, upgraded in place from `2d81db5` to `c93de48`) ran at other ids;
its six programs were closed on 2026-12-11 (1.995764050 SOL of rent back to the deployer) and what they owned is
gone with them: sol-pqtlsn `6XuB9Bsd…`, the consumer `3NENL8B1…`, the registry sentry `6hQPZnJF…`, the escrow
`7kn99Z3T…`, the lockfile attestation `APbAFZgj…`, the feeds `48JNUzSm…`.

## What devnet does differently from the local validator

- **HTTP 429.** `api.devnet.solana.com` answers 429 to clients that poll (`getSignatureStatuses` while confirming, a
  seat or prover's chain view, a prover's listing). Every RPC client in the project asks again after `Retry-After`,
  or 0.5 s doubling to 8 s, for about 40 s. The limits are per IP: machines behind one home address share them.
- **TLS to the RPC.** Seats speak TLS to their RPC with pqtlsn's own client, which offers only X25519MLKEM768 and
  ChaCha20-Poly1305. Of the keyless public devnet endpoints, `api.devnet.solana.com` answers it
  (`solana-devnet.api.onfinality.io/public` refuses the handshake; ankr, drpc and helius want an API key).
- **Finality.** `getSlot` at `confirmed` and at `finalized` returned the same slot on api.devnet.solana.com
  (2026-12-10): a seat reading at `finalized` releases about 2 s after `Seal`.
- **The faucet.** `requestAirdrop` answers HTTP 410 on api.devnet.solana.com: SOL comes from
  https://faucet.solana.com or a transfer.
- **Program upgrades.** The loader refuses an `ExtendProgram` of less than 10,240 bytes, and `solana program deploy`
  asks for exactly the growth; an upgrade trims the program's data account to the new ELF and returns the excess, so
  extend by `max(10240, growth)` and deploy with `--no-auto-extend`. Send a deploy's writes the CLI's default way:
  with `--use-rpc` the writes of a 400 kB program go one by one through api.devnet.solana.com and meet its rate
  limit.
- **Sessions over a WAN.** Preprocessing (31.7 MB to the seat for the authenticated engine) takes 2 s between two
  processes on one machine and 35 to 50 s over a home uplink: a 60 s phase deadline is too short there.
- **Rent.** 2,575 lamports a byte with the 128-byte overhead, as mainnet-beta (a local `solana-test-validator`:
  5,080).

## What it cost

The `pqtlsn-deploy-2` lane began with the deployer at 84.794013771 SOL. Closing the six old programs returned
1.995764050 SOL (86.789747821); deploying the six new ones took 1.919229050 SOL (84.870518771), of which
1.912890250 SOL is their rent, held while they stay deployed.
