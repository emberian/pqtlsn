# sol-pqtlsn on devnet

**These program ids are not stable.** The programs are upgradeable by one devnet key and are redeployed,
recycled and closed whenever the code moves (ember's ruling, 2026-12-10). Do not pin them, and do not hold
anything on devnet you expect to keep. Nothing here touches mainnet-beta; the DREGG below is a look-alike
test mint, not the real one.

Deployed and run on 2026-12-10 by the `pqtlsn-opus-devnet` lane, from the Mac, with the deployer key
`4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP` (also the upgrade authority, and the builders' wallet of
these builds). Cluster checked before the first transaction: genesis hash
`EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG` (devnet), Agave 4.5.0-rc.1, `enable_tx_v1` active.

## What is deployed

| | address | built from | SHA-256 of the `.so` | size | rent held |
|---|---|---|---|---:|---:|
| sol-pqtlsn | [`6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u`](https://explorer.solana.com/address/6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u?cluster=devnet) | `ef21ac4` | `752ba902054d3b5692c32ea782e0fe1158a27b2b5de8ecfcdcc0bfadcd507af5` | 152,920 B | 0.394214475 SOL |
| example consumer | [`3NENL8B1EwVevvpdJGESUwJYZEfZytBRSSVK2XEcxFjD`](https://explorer.solana.com/address/3NENL8B1EwVevvpdJGESUwJYZEfZytBRSSVK2XEcxFjD?cluster=devnet) | `ef21ac4` | `5bd0a25a0bcca71c2e714fa75212060ad4fbead623082feef03b3202d278305c` | 32,632 B | 0.084472875 SOL |
| registry sentry | [`6hQPZnJFR1kEtsKP57nxz5eFpiqvJ19TA1JNANKz4rit`](https://explorer.solana.com/address/6hQPZnJFR1kEtsKP57nxz5eFpiqvJ19TA1JNANKz4rit?cluster=devnet) | `ef21ac4` | `35cbd08d72bad696078f2f454fc70fab1401c78a5071c041343382c40f588462` | 57,672 B | 0.148950875 SOL |
| DREGG (devnet test) mint | [`BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB`](https://explorer.solana.com/address/BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB?cluster=devnet) | | Token-2022, 6 decimals, 1,000,000 supply, no mint or freeze authority, metadata pointer disabled | | |

Each `.so` was built from a `git archive` export of the commit (`tar -x -m`), never from the shared tree:

```sh
SOL_PQTLSN_DREGG_MINT=BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB SOL_PQTLSN_BUILDER=4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP \
  cargo-build-sbf --arch v3 -- --ignore-rust-version        # in sol/program, sol/consumer, sol/sentry
```

`cargo-build-sbf` 4.0.0, platform-tools v1.53 (rustc 1.89.0). Building twice gave the same bytes, and
`solana program dump` of each program matched its file byte for byte after every deploy. Every client
that talks to these programs needs the same two variables in its environment (`pqtlsn-sol`, `pqtlsn`,
`pqtlsn-registry-sentry`, the daemons): a client without them uses mainnet's mint and builders' wallet and
is refused.

History (each a full deploy or an upgrade by the same key, at the same ids):

| commit | what | signature |
|---|---|---|
| `2d81db5` | sol-pqtlsn deployed (148,752 B, `087c0674…`), 384,659,175 lamports with fees, 24 s | [nWYaZbqP…](https://explorer.solana.com/tx/nWYaZbqPqc13gXbUPC9TDmbzsp2E3J4XkDhvZ2DMuNXzmMebKEvjmduqBuzvYGRTx3CPkyDCTqLPSZR4Kb5eusN?cluster=devnet) |
| `2d81db5` | consumer deployed (32,616 B, `b7837aa8…`), 85,038,975 lamports, 8.6 s | [36pHe4K9…](https://explorer.solana.com/tx/36pHe4K9efpjTt1KWCPAbbRfTnQUn1gQLwBcv7kZq5X3paLNGB3kc154hs8vuDqmikbqq3kQykdgKqShVJbG5XpN?cluster=devnet) |
| `f20126b` | sol-pqtlsn upgraded (148,880 B, `fbaf7a11…`) | [GT7wmXEZ…](https://explorer.solana.com/tx/GT7wmXEZcsyfcjywpnuMnwgVxmzXQ9v6BcuxU3Dk5e7fgkgwKdvdPenX8BLE7su9YmVBLG7Vuph7kyY3gKDGwBR?cluster=devnet) |
| `f20126b` | consumer upgraded (32,480 B, `ee341407…`) | [Myr2qi5J…](https://explorer.solana.com/tx/Myr2qi5JagN23fuC4UzZFB5Nuehbsvi2CxmeUbaUygD5Pyxn4PwbNGmyCtdMtLaAjAUw8AjJ2EbEm4Wq8eChT3U?cluster=devnet) |
| `f20126b` | sentry deployed (53,408 B, `a5294abf…`), 138,678,375 lamports, 16 s | [2unK369V…](https://explorer.solana.com/tx/2unK369VKtfV4SaDY1x9uHNjZ54aUkpovhb7sDHVubFKdra6EfJxt1iK7Thaq3oDBwftgfgppYRJoa9Spsbefkx4?cluster=devnet) |
| `0582ec2` | sol-pqtlsn upgraded (the builders' fee, request layout `PQSLREQA`) | [pdXEDCPk…](https://explorer.solana.com/tx/pdXEDCPkz1DHrmJmh1rKhuik6AdSby6PJAMCGYmZdsWvd14ST1P2xot3acaZzF1iseijXYbw7tcJ2VnGTDs1ggR?cluster=devnet) |
| `0582ec2` | consumer upgraded | [4LZTosd4…](https://explorer.solana.com/tx/4LZTosd4SAsHxYFSgNLgJu53ARYZWN25MeDPJjXLhebENeAEyyWyHoCtABoJUbrDjzBmbPFGcqoBAP4QSwzvkxWM?cluster=devnet) |
| `0582ec2` | sentry upgraded | [2rCvVkA4…](https://explorer.solana.com/tx/2rCvVkA4GSq1DRZXGCBRa47F3cdfjiJBJSZHD4yBAXkT8XodNcfARvHhKeLVm67NTt9HzDbPyZDqcicDd62EkyyE?cluster=devnet) |
| `ef21ac4` | sol-pqtlsn upgraded (the incentive fixes, request layout `PQSLREQB`) | [5msCjHXX…](https://explorer.solana.com/tx/5msCjHXXAaz22ZyPCxouq3HaZCeay8UK38kdaGeK1ZDyWkovxFsqwgZgQiVaqX5XhKjXaetak9rsPUNqRmj8JiE2?cluster=devnet) |
| `ef21ac4` | consumer upgraded | [3AM89Jjd…](https://explorer.solana.com/tx/3AM89JjdRv9D1VzvgQvRwYqH925KSbsLJFA76oTdWWwXgDEF8RGtw5upW5tD8M6hQ1HCCcggsqA5VaXjwv54Qts3?cluster=devnet) |
| `ef21ac4` | sentry upgraded | [24uEj9hq…](https://explorer.solana.com/tx/24uEj9hqYuDAj4bFhaPNXYMDj5mLGJ4M5nAHGmxroesu8xxoXBF9xwZzJ7o84AXaVDMYZ2Yjq14mV5WyLrzZTxbk?cluster=devnet) |

A request layout change (`PQSLREQ9` to `PQSLREQA` at `0582ec2`, to `PQSLREQB` at `ef21ac4`) makes the new program refuse every request the
old one created: settle and close every request on the program before such an upgrade, or its escrow and rent
stay locked. Seat accounts (`PQSLSEA1`) were unchanged and carried over.

**Upgrading a program that grows, on devnet.** The loader there refuses an `ExtendProgram` of less than
10,240 bytes, and `solana program deploy` 4.0.2 asks for exactly the difference (128 B, then 4,088 B: "ExtendProgram
requires a minimum of 10240 additional bytes"). An upgrade also trims the program's data account to the new
ELF and returns the excess rent, so an extension made before one upgrade is gone at the next. What works:

```sh
solana program extend -ud -k DEPLOYER.json PROGRAM_ID 10240
solana program deploy -ud -k DEPLOYER.json --upgrade-authority DEPLOYER.json --no-auto-extend --program-id PROGRAM.json NEW.so
```

## Seats and a prover that stay up

Ordinary user processes, each under `swarm-build`'s cgroup (an 8 GB memory cap), each with a PID file. Each
key was generated on its own machine and never left it (the Solana keys with Python's `cryptography`, the two
seat seeds with `openssl rand -hex 32`); each account was funded from the deployer with a small transfer.
They run the binaries of `ef21ac4`, built on bb2 from the same export (`pqtlsn` `588a5c89…`, `pqtlsn-sol`
`4b1c631b…`), and read the chain at `finalized` from `https://api.devnet.solana.com` only (below: why one
endpoint).

| | seat account / prover key | owner (pays its releases) | listens on | journal and keys | stop |
|---|---|---|---|---|---|
| bb2 seat | [`Gwsa2AeV6w6dp7HCH6MahKNZAFA9UeS36VXZWwMbg9S2`](https://explorer.solana.com/address/Gwsa2AeV6w6dp7HCH6MahKNZAFA9UeS36VXZWwMbg9S2?cluster=devnet) | `4L2m9w6m5QmNZv3XgRKiNKLBgNXPXQYv8pZfmeKBRwBo` | TCP `0.0.0.0:47910`, reached at `2.31.77.40:47910` | `/home/build/pqtlsn-devnet/seat/` (Jorts journal `jorts-cfbfc798….journal`, release dir `rel/`) | `ssh bb2 'kill $(cat /home/build/pqtlsn-devnet/seat/daemon.pid)'` |
| persvati seat | [`Q6HXpZTejSgqbdrdZH6paD3TiGpuBJtUJe35gkJxgkT`](https://explorer.solana.com/address/Q6HXpZTejSgqbdrdZH6paD3TiGpuBJtUJe35gkJxgkT?cluster=devnet) | `CKtGjWedZHfF2wbHYjog1eWTbWQsMwFqawmZqdnm4yRu` | TCP `192.168.50.120:47910` (home LAN only) | `/home/ember/mdpool/pqtlsn/devnet/seat/` | `ssh persvati-lan 'kill $(cat /home/ember/mdpool/pqtlsn/devnet/seat/daemon.pid)'` |
| bb2 prover daemon | prover `9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn` | itself | nothing (dials out only; its one seat is bb2's, by TCP) | `/home/build/pqtlsn-devnet/prover/` (`work/` per request) | `ssh bb2 'kill $(cat /home/build/pqtlsn-devnet/prover/daemon.pid)'` |

Before stopping one, check that the PID file still names it: `tr '\0' ' ' < /proc/$(cat …/daemon.pid)/cmdline`
must show `pqtlsn notary-daemon --config …/seat/daemon.json` (or `pqtlsn prover-daemon --config
…/prover/prover-daemon.json`). Each directory has `start-seat.sh` or `start-prover.sh`, which refuses to start a
second copy. Never start a second daemon on a seat's Jorts key or restore its journal (`docs/RUNNING_A_SEAT.md`).

The seats serve `api.kraken.com`, `api.npmjs.org`, `crates.io` and `pq.cloudflareresearch.com`, both engines,
`min_seat_fee` 0, at most 2 sessions at once on bb2 and 1 on persvati, with a 120 s phase deadline (60 s was
too short for a prover on a home uplink: one crates.io session missed it during preprocessing). The prover
daemon serves pool requests naming it or no prover, for those four servers, through the bb2 seat, polling every
20 s, `min_prover_fee` 0.

Seat accounts created ([bb2](https://explorer.solana.com/tx/vN1x5tcBHm8nqVtiWnQaJutJcXayksNkkD1Su5H9kZABwBNYJytTdhGagg38SZibEEmmn54GyYk1H6dWomhHsLp?cluster=devnet),
[persvati](https://explorer.solana.com/tx/4W2BdGiZWM8R8nMVDCZ2VJVgcHUJLCPEayRAdqwZNtJYWeRHMT6nAR9c6i4cNkg2EeF9wAV4iieNCR7TerdGtyJZ?cluster=devnet)):
`create_seat` 14,943 and 11,943 CU, 390 B, legacy, 1.2 to 1.3 s to confirmed; expiry 10,000,000 slots out
(slot about 541,660,000).

## Runs

### On the deployment in force (`ef21ac4`)

The two runs that check a deploy, made after the last upgrade. A stranger's self request, as BUILDING.md gives it
(a fresh key, an empty DREGG account, `--seat-fee 0`): request `sihEZtRCTMv6gTVsuVpQNyMhrTox19WfAsY9Fxd2eJ3`, FULFILLED,
settled and closed, 91.5 s wall (session 75.8 s), 40,000 lamports in fees: eight transactions of its own; the seat posts
the ninth, its release.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| 42 | 14,807 | 5,000 | v1 | [2RSSPMcPig…](https://explorer.solana.com/tx/2RSSPMcPigFidBRTnV1KmH2VBWj8LN3G6RPKJWzC89zr2BhT52MSvCPtfSj25tQQWpWGM5E4UfhsU8HjJgoiyow8?cluster=devnet) |
| commit | 12,365 | 5,000 | legacy | [4mCtMMwdeL…](https://explorer.solana.com/tx/4mCtMMwdeL746rbKQHdFvmzcBsZ5sfZA3mKENoaxFSr8oFKp81E8vfq5UFkJ1x53Up4Dj8ZNta3fihzhKYBCE96A?cluster=devnet) |
| write | 511 | 5,000 | v1 | [4SBbR5emv4…](https://explorer.solana.com/tx/4SBbR5emv458Uv3ReaSJnGGJMqbNKtEUjcRVRbBXTyAoMxCnwgqBueoQSV7jB5K6nFELZRT2y4XwqVuj1gMD4BUB?cluster=devnet) |
| seal | 2,160 | 5,000 | legacy | [5ZRVmkcTVc…](https://explorer.solana.com/tx/5ZRVmkcTVcosjx1ryf9QPnezLsLraACkCMRfLHGd8qF4zhyCXhx89xpuD8v5utXY1P2fR9GsqJjnJQrHjVmihQ6?cluster=devnet) |
| release | 70,250 | 5,000 | v1 | [5agb8yD4bA…](https://explorer.solana.com/tx/5agb8yD4bAZ6k8RSzya3CmuJdFoNG31RAVz1mo3W3sPEWESrmSK3pdJEUPhNYzTAvFoaGX6pTztzbFEbLKXCcf4P?cluster=devnet) |
| open | 181,075 | 5,000 | legacy | [2YgD2fmqvs…](https://explorer.solana.com/tx/2YgD2fmqvs6JGPWmz61PXXyUeuoeJgF8qWwEv4ACGjRnhiQHbqo3Q93wBSCyv7VgkEikMvZF29DFNE3iwRQ2HLR2?cluster=devnet) |
| settle | 4,205 | 5,000 | legacy | [5AB4XGLoyT…](https://explorer.solana.com/tx/5AB4XGLoyTNLvkmu9cjTcar6Uz5dCxyNk4efg4ykTvWGn8UhxcsGtGf8trqvgFScP9F11E2B4DhFWheEMGpG85Fg?cluster=devnet) |
| close_buffer | 948 | 5,000 | legacy | [Be7w7mroNK…](https://explorer.solana.com/tx/Be7w7mroNKWCpMDqBB2dWnqoMnqTjBPEukQouF4sRbGTt5PYN9gDxLaTeJsxiayxniBGCizkAe7fsQPyqCcdYTM?cluster=devnet) |
| close_request | 4,813 | 5,000 | legacy | [67XXQfP4XQ…](https://explorer.solana.com/tx/67XXQfP4XQ7p9ohQeZaRH5WQhmB4fLYnbDgReApXQzdKnyLXG1YpvKbnp72dHBWwLnXPufxmmkf2ifznREemcW76?cluster=devnet) |

A pool request naming the bb2 prover daemon (2,415 DREGG escrowed): request `AMiKYxYgsSqzpKxPZUpf4P4LnZMUaL77jiehC4mNkXKZ`,
claimed, answered (session 19.1 s), settled and its buffer closed by the daemon; FULFILLED. The daemon's own
`close-request` was refused as below (Custom 13) and the requester closed it.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| 42 | 24,918 | 5,000 | v1 | [4RaFNuAHLM…](https://explorer.solana.com/tx/4RaFNuAHLMwncFRuZxLBST7JMZbQkEjzXqkg2QWHrDq7WYcFPwH5Wye4VsYX274EnX1RrFGQv2w2oBkSGHV8R2pB?cluster=devnet) |
| claim | 620 | 5,000 | legacy | [5xo19UAxzT…](https://explorer.solana.com/tx/5xo19UAxzTUpGLiasqwSyGVNHg57tn6gHuS2N7A49fjBSLHpiWhrBMs2FQdSmUiDGPp7emZhFAT4J5zVkUFJibSU?cluster=devnet) |
| commit | 12,341 | 5,000 | legacy | [2mbric5rz9…](https://explorer.solana.com/tx/2mbric5rz9Yi6rbkuU6AqTY5M1y5ue2y1vhc2ibFNUnb8nkJxgP2aUBd4y5UAksr6Sy2Quce9o4L1w9NsDfamUW2?cluster=devnet) |
| write | 511 | 5,000 | v1 | [3vccgqfHHx…](https://explorer.solana.com/tx/3vccgqfHHxx5BgsxdcH5jmWNspJ5woMJy49FKhdXY9FvWJrxKQAaeVhJnrfBmLVdxQKKLrqwVzJZNa1SqftdYzsw?cluster=devnet) |
| seal | 2,158 | 5,000 | legacy | [5bKYSNsKnd…](https://explorer.solana.com/tx/5bKYSNsKndjtRkTxVo5FnEy8H7DoRgivoeQVNVLGgVyQL3w7rWob6QaWRWJqT9NbjftN369nxEhubgzTLJfpsSnC?cluster=devnet) |
| release | 70,249 | 5,000 | v1 | [yPoXVgiVeF…](https://explorer.solana.com/tx/yPoXVgiVeFbUgu5F5mbP7aVDd83E9gDhMfwqKtxUmsXEckwPpoFLfKpRGf4qGfcwaQoXLCttdqc9CZGMXPtLi4h?cluster=devnet) |
| open | 180,676 | 5,000 | legacy | [3NTYRvnJom…](https://explorer.solana.com/tx/3NTYRvnJomCjNuaRhy5kFwbHKkZXqwuWZwweguoFisjo1Kut2u4h4HTitgGhqzwD8vKHyvJAva572cgZXFDtEvLM?cluster=devnet) |
| settle | 16,440 | 5,000 | legacy | [2auvAxz2a8…](https://explorer.solana.com/tx/2auvAxz2a8wmCShUGpwSyJNJYeAQD21YdyHNmJdkkZHVKCZykkDjUB5BAVJV5Gkg1pRWi98E79842nFwcMTBpmYX?cluster=devnet) |
| close_buffer | 948 | 5,000 | legacy | [seg9jnbWnt…](https://explorer.solana.com/tx/seg9jnbWntmvPxU1nV1ECtsCSCfLExgdkv46LHFwKX4X43m7Ga3UktyL85fWyvwW8YyhX8JHwvhjBHu7yaqdhYV?cluster=devnet) |
| close_request | 4,813 | 5,000 | legacy | [Ru6cBGjTc5…](https://explorer.solana.com/tx/Ru6cBGjTc5STt9ohJxV1UirhWhUGmq46GgBQeYhxdGR9ToEvWcdEfVWJV8HhNQeS7PfmfZ8nX15B5SBe5G1sfcB?cluster=devnet) |

### Earlier, on `2d81db5`, `f20126b` and `0582ec2`

All requests were created by the deployer key on the Mac (except the consumer's, created by the consumer
program by CPI). Every transaction fee was 5,000 lamports (one signature, no priority fee). The session is the
two-party MPC TLS session (X25519MLKEM768, ChaCha20-Poly1305); the authenticated engine unless marked.
"Wall" is the whole command, from `create_request` to `close_request`.

### A self request from the Mac against the bb2 seat, over TCP

api.kraken.com `/0/public/Time`, `/result/unixtime`. On `0582ec2`: request
`JDDEVdZwAAsY2FTs8SxQhL82up4ZpQF1PUfaN1bLgLau`, FULFILLED (`"1796937878"`), settled and closed, wall 93 s
(session 74.1 s, of which preprocessing 50.4 s: 31.7 MB from the Mac's home uplink to bb2; the online part
18.5 s, 0.30 MB). An earlier run on `2d81db5` took 59.8 s for the session with preprocessing at 34.7 s.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 20,234 | 5,000 | v1 | [5HnY7tpU8L…](https://explorer.solana.com/tx/5HnY7tpU8LT89GosXjHkuMDWfY5VZGqu3VHHeWwYfJqzbjFifzQRGMHFdCnbDVN71Up6amVjsXrK8S3RdJMBzphT?cluster=devnet) |
| commit | 12,364 | 5,000 | legacy | [2MCyxxWYyz…](https://explorer.solana.com/tx/2MCyxxWYyzffQuEZtX1eb5U7pZVbLrY1fuwUME2KcHUvmd484hdXbQYjwoLxXDLRgaEH5C9TXhYKW5ief9icxSzy?cluster=devnet) |
| write | 509 | 5,000 | v1 | [4nSQjtBUgo…](https://explorer.solana.com/tx/4nSQjtBUgodiHqs3nbuWJbHD59pbBh7ntwFKSuei5DTst8AanHcFdpfQGmK8Ck9tsnGPjGdU2qjDnpyFHMpdBbcV?cluster=devnet) |
| seal | 2,160 | 5,000 | legacy | [4vUACpaMmB…](https://explorer.solana.com/tx/4vUACpaMmB5dDoYNAAL83JRXy3FkRBaDKvyRbi6W4Jz9vPR8TkLtFMPxqYds6CypxvccHm3TEjGPJce5WLaHVAC8?cluster=devnet) |
| release | 70,249 | 5,000 | v1 | [5K4iy2mofS…](https://explorer.solana.com/tx/5K4iy2mofS8A1UFhdMaqLchcU7xKPzTDGS2CVjzcaJiyVho7ECWcdXqthWFsTrx3sfKZKfMLBWUYwE7L3xxrSBsn?cluster=devnet) |
| open | 180,919 | 5,000 | legacy | [5ztkm7MRn7…](https://explorer.solana.com/tx/5ztkm7MRn7jYaGkvVMaYKdsotBoDbKgYAMiq9hNaruy3DUanzrBMWsFAtdZ2M1ax9psTTXDu6ptRrJad5x1VbBNM?cluster=devnet) |
| settle | 12,389 | 5,000 | legacy | [57d5rEAUsc…](https://explorer.solana.com/tx/57d5rEAUscZQVmq8fwinZo5UmJ4C5jAvCPQ8HGThfMbFRARhQRTSkBj6aH9yLs6ZqC1vU1YTGNZ4ZNy29o9YsAa8?cluster=devnet) |
| close_buffer | 949 | 5,000 | legacy | [3SyGR2zsc4…](https://explorer.solana.com/tx/3SyGR2zsc4FhVbva1W4dmo21oGzx9f9fMFtftRYHwTDGFuYTuzZBCkTiQihMErznD8QzmMZ5ZsjffUpN6Kd1w9un?cluster=devnet) |
| close_request | 4,809 | 5,000 | legacy | [rx5qm7ZmoE…](https://explorer.solana.com/tx/rx5qm7ZmoE2b6T5LehYBskc91zzw1BMnMV5wvYmcMNtKwr93K9BP73nynneMg7o55WQ64k26o9qtJf1et5wFNk1?cluster=devnet) |

From `seal` to the seat's `release`: 7 slots (about 2 s), at `finalized`; see "What devnet does differently".

### The same against a seat in a browser tab, over WebRTC Direct

A headless Chromium tab on the Mac served the page built from the same commit (`seat/site.mjs`, site
SHA256SUMS `79a168aa…`); the tab made its keys, its throwaway Solana key created its seat account
(`7ih17d9iCUrHtRHPpGhW8M31CzLpJHE8Kqdu6NfCmL6y`, [CreateSeat](https://explorer.solana.com/tx/2SF2UKGeGYCdpHax7JECc3fDVLMWwMYFpsJRpsPR9tGm2vaYGqB343in9DvekRNneAV4eeEBGMfnKo9jdKLU8iEn?cluster=devnet)),
read the chain itself from api.devnet.solana.com at `confirmed`, and posted its own release. The prover
(`pqtlsn notarize-2pc --notary-direct`) ran on the same Mac. The devnet faucet refused the tab's
`requestAirdrop` (HTTP 410), so the deployer sent the tab's key 0.05 SOL. Request
`AkMRFm4bo5uSr2k1pgobWFKTdyhHLZthk7NRyJo5xMge`, FULFILLED (`"1796937751"`), session 20.3 s, the receipt
valid pinned to the tab's ML-DSA-87 key, the tab's owner paid the 300 DREGG seat fee. The driver is
`seat/run-chain.mjs` with the validator replaced by devnet (the lane kept it outside the tree).

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 18,940 | 5,000 | v1 | [3EW4GYVEp4…](https://explorer.solana.com/tx/3EW4GYVEp4DC91njrqGPyA9tDWC1DsVTew82c29vD2C5ktQEx34fpfW3EiFXF9muJrD8UwXaKa4NNrs3JwPuaN56?cluster=devnet) |
| commit | 12,376 | 5,000 | legacy | [yrFQUPYSHn…](https://explorer.solana.com/tx/yrFQUPYSHnLxzeARrZ2k7XvTpmgLjYL4BPWchLYDVYbcYA4UEdWJxb6x5hR4iZ5NTRhTejXquaCHRmqfHLdEqPZ?cluster=devnet) |
| write | 509 | 5,000 | v1 | [2raMv26W7R…](https://explorer.solana.com/tx/2raMv26W7RdkRWF4TktEGvb3KoFyS3mEWvKgkVsEqLW1wfiWEf27nESkCMn5RPFPDKbMBPnWXMw3gWPJeUxXYoUM?cluster=devnet) |
| seal | 2,161 | 5,000 | legacy | [2qmp6XwK9a…](https://explorer.solana.com/tx/2qmp6XwK9aAvNReDqcKqhWUsozz86HDx1AKbGZnXxxVZrwVhFhkhT16PbGmWExfpagN5onkCLGNm7NvNKMu88kks?cluster=devnet) |
| release | 70,250 | 5,000 | legacy | [2vypeTWv99…](https://explorer.solana.com/tx/2vypeTWv99g6tNf4WYvWpFMeuef1vKiyPDqDmYZA9r8WE3qVGqFzjSV1rtZLVrGHQay2LRDHE6WcqdYqFFS37UTg?cluster=devnet) |
| open | 180,745 | 5,000 | legacy | [tjxAF122nt…](https://explorer.solana.com/tx/tjxAF122nt1tkTG4Zb1EdJcAWk84tuntoR2NcELmoaXxZXFEogFY4YaxCw25JoZfcCKrG1GFAFxG6sAmiB8idtL?cluster=devnet) |
| settle | 12,389 | 5,000 | legacy | [3wERvi7WcN…](https://explorer.solana.com/tx/3wERvi7WcNySC52kvxCxf8mPBncDD3C5zbTNYSkDwxnUB2FU8vXAHSGWv1zeAiyfUKjaVBjfWG9pWVxQVjjwNMNM?cluster=devnet) |
| close_buffer | 949 | 5,000 | legacy | [41wZmU3zSL…](https://explorer.solana.com/tx/41wZmU3zSLf6foCLWnf5sM3xDwCwmTivmjFpYLpavUcs2YrXGYozxdLAXv9VzpKNgXhGmyDJ8GXnR3KBL1x6PX6N?cluster=devnet) |
| close_request | 4,809 | 5,000 | legacy | [3TxyNmBFS9…](https://explorer.solana.com/tx/3TxyNmBFS9jnbfnusDHo1SEvPzJWhegfEWWUQ9fWhsJPpuQhkFv2Q6b2mMS5eUNJcNiA3G6cKHPWMYEnuPuUWKZ5?cluster=devnet) |

The tab's release is a legacy transaction (the page signs legacy only). On `f5051fe` the same run had failed
twice on HTTP 429 (below); the second attempt's request `HfZ3YKLvhAHcHF1HsbhqSMAGR4WGpGmrJQ5uuef18xgW` was
released by the tab before the prover died, and was opened by hand, FULFILLED.

### A fact

api.npmjs.org `/downloads/point/last-week/left-pad`, `--fact at-least:1000000 --subject-pointer /package`,
asymmetric engine, the bb2 seat; on program `2d81db5`, binaries `f5051fe`. Request
`5t7jVv3mz5EFSvQo6gkVbEAGZa5dnCcm78gRHtRLZCpM`, FULFILLED: true, subject `"left-pad"`, wall 37 s (session
32.2 s: garble-ahead 9.7 s and 13.1 MB, release phase 10.5 s). `fact_consumer` took it: `TAKEN: left-pad
at-least:1000000 is true (Date 1796934240, 33 s old)`.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 18,625 | 5,000 | v1 | [3GCYm5Y6GU…](https://explorer.solana.com/tx/3GCYm5Y6GURAgvANyY8B6yyefweqgpoELNNrWVDzhvrbr7CVuQuqGwcfQCgoQRqjfV6r5yHi9TWpiTL8bFaTGpFb?cluster=devnet) |
| commit | 13,156 | 5,000 | legacy | [33DEGTYeiU…](https://explorer.solana.com/tx/33DEGTYeiU4HJVbDgKv4WVnhkhfnQABPTYq45LfTfm3oDpNMXP7s3UheDqnuLVWFUrHdZ6UwxxEYArioFNHdU2KR?cluster=devnet) |
| write | 510 | 5,000 | v1 | [4cK5N3QW5A…](https://explorer.solana.com/tx/4cK5N3QW5ATjr4KtbNVvjf5Vk3ZzbRCHqxAmsD7fAzF1MUKGCZ5RqUKgXb9j61jnaJpm1SV2sszaUseo7CUKNYfC?cluster=devnet) |
| seal | 2,004 | 5,000 | legacy | [2NRnQAJy9s…](https://explorer.solana.com/tx/2NRnQAJy9sUi2PgXoBEWGcXFpF2suhE1mVZYGLpRQ3FQNdQAdY8WswvA4Xid1Z6w2TB1g3uvuR4hFvaGtMNzWQPV?cluster=devnet) |
| post_fact | 1,270 | 5,000 | legacy | [2xFNkFxmsV…](https://explorer.solana.com/tx/2xFNkFxmsVmAUs34iqaur5hukTJk2DuE82q7WxapY4YjjkJg1d32t7Q4qem5KnCxVDrsg8WG9qUSZKvCEGDD8oNv?cluster=devnet) |
| fact_release | 63,532 | 5,000 | v1 | [5sACVjBE5e…](https://explorer.solana.com/tx/5sACVjBE5eGMgZyNNAdVaY1t3qRtTpbAdXTDvUi3dvnRzYe6ArYTAhGvtvnqETM14eryx8uDnqYWHRX1YhkyffuW?cluster=devnet) |
| settle | 6,668 | 5,000 | legacy | [4NfZjkw8bc…](https://explorer.solana.com/tx/4NfZjkw8bc49JQQpK2Ch4vcppmez7HMKz73oyseVGnJQ3p6FWdwy3ymwyTAU5KKhaX2uL6djRcqwT6oYAXNvQEPv?cluster=devnet) |
| close_buffer | 948 | 5,000 | legacy | [2m6qPSBSLZ…](https://explorer.solana.com/tx/2m6qPSBSLZbUyUknbA7mMAsSiJ3Ws1wmDNcGLQzdvqp1ZpQas2uTnUoy93mm5QioqQp342KemVMgNm2PspuF7gxB?cluster=devnet) |
| close_request | 4,813 | 5,000 | legacy | [ioRdwJ3kVf…](https://explorer.solana.com/tx/ioRdwJ3kVfr5RjnZfptiiAcPzTVdnccuVQbMtSMTocyAyKnd3BAehQgRTRz2kEfY45Fei17X3ZyUDCvyaDCCCKy?cluster=devnet) |

### A pool request served by the prover daemon on bb2, naming its prover

Created on the Mac with `--prover 9jCYhUZS…`, prover fee 2,000 DREGG, seat fee 300, builders' fee 115 (5% of
each): 2,415 DREGG escrowed. The daemon claimed it 15 s after creation (its 20 s poll), ran the session with
the bb2 seat on the same machine (20.3 s, preprocessing 2.3 s), committed, opened, settled and closed the
buffer; FULFILLED 37 s after creation. Request `GESTkKAGYwZxBjE4qmY5ujQ4ZwQmGMtUuWpQLzhREGYm`.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 23,419 | 5,000 | v1 | [5QDdr2e8tB…](https://explorer.solana.com/tx/5QDdr2e8tBuJmCTUZqmSJK3eJ7D5veHKTjshqo6zTEawihkeDqu4RCHd92nrEJU9VsMk2jmWq4SsP4Rk5x5V3UV?cluster=devnet) |
| claim | 594 | 5,000 | legacy | [3WmgT8oSBD…](https://explorer.solana.com/tx/3WmgT8oSBD2aAsi55NqDeGco6Qk6sXrvXTKvryH5hp327UpcMf2a8jptrFzW13SDHFwAhP5MfoPSyLKH6ve2Gt7u?cluster=devnet) |
| commit | 12,346 | 5,000 | legacy | [3hLP9YjqRC…](https://explorer.solana.com/tx/3hLP9YjqRCWCUzCNqyqd9bSZStt1j7kMnmiBBbFJGqkQqW8e6KCB2xKF7vz9ubZPPRrpE1S1PtW3tQ2v9viMwLDT?cluster=devnet) |
| write | 509 | 5,000 | v1 | [66M6meuHDx…](https://explorer.solana.com/tx/66M6meuHDxZGCQLDY8S5xf9q1mqrXzghTvend9m3QNvWuLUAz8H6F4QqVGTw7RFpDp1t8y7shXLK6DRvu6grdsWe?cluster=devnet) |
| seal | 2,158 | 5,000 | legacy | [4QJkmrXwjs…](https://explorer.solana.com/tx/4QJkmrXwjsEsJWkaxVKzb1sVE5BohmSRWiV15zvEEiaC65jz5H1R1zrqWGDQpT5tU2Nzg4KvdukG5amccrhbudJR?cluster=devnet) |
| release | 70,248 | 5,000 | v1 | [etTEbbRNaS…](https://explorer.solana.com/tx/etTEbbRNaSnZ4UHnYuCFtxb81SPUSZpLksv7Z2AUfuXZVaDG4YU8sKJmvEWUG4hnzAdqKBBnDq3mGB8WctmTe52?cluster=devnet) |
| open | 180,925 | 5,000 | legacy | [ZzjR1X5nMP…](https://explorer.solana.com/tx/ZzjR1X5nMPLZ83LJVvTJKvSM7FpH7wZd9DLaCzPJY2HnExXj2MZCex6iBTyc98vnxKhJn18mdvjUQARcsUnBiEP?cluster=devnet) |
| settle | 16,454 | 5,000 | legacy | [32TRzcVRY3…](https://explorer.solana.com/tx/32TRzcVRY3Vph8trqpB6E4ZsveogEef13HvXRY1nNKHNuRAkAAsuZn8smQkZRPFd6nS7bvPuvWJu63fgyaa5Y9up?cluster=devnet) |
| close_buffer | 949 | 5,000 | legacy | [5BiGkqF68w…](https://explorer.solana.com/tx/5BiGkqF68w8ska47bE6tphDsGuSArPfSMoU4cb7Jd2tUJzoxp6NNpHVoDuWX7WtWTz1JrTCfdKvEtaC4JQ6ugzdY?cluster=devnet) |
| close_request | 4,809 | 5,000 | legacy | [4thh2kb9i6…](https://explorer.solana.com/tx/4thh2kb9i6PU1kSS88581fRMZSBQjnCbqhAQLkywGnvxh9dfccoxawreKHPeJrAEDAL757JfTKYytAM5eGjtxjpj?cluster=devnet) |

The daemon then tried `close-request`, which only the requester may post before `CLOSE_GRACE` (Custom 13,
TOO_EARLY), and logged the request as failed; the requester closed it (the last row). A fix that leaves a pool
request to its requester landed in `ae878e6` (`pqtlsn prove` closes a request only as its requester).

### The example consumer asking and using an answer

`consumer-init` on the consumer program pinned the program, api.kraken.com and its key, the template, the
query (with a required `Date`), the bb2 seat and the fees; its state is `2GrRK7vrSBLycYmj5tK6MJGMUqYzh7B68dCAKBE8xiEb`.
Its own DREGG account (`GG8pm3Cf…`, owned by that address) was funded with 10,000 test DREGG; an `Ask` from
the deployer's token account is refused by Token-2022 ("owner does not match"): the escrow comes from the
requester, which is the consumer. `consumer-ask` created pool request `8UhuPyfbM5VkZXodQLWee9bhJyDphh9FPV8znUKvJ4f1`
by CPI; the bb2 prover daemon served it (session 19.2 s); `consumer-use` took the answer (`price
1796937547000000 micro, date 1796937547`), a second `use` was refused (Custom 5: no newer answer), and
`consumer-close` closed the request.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| consumer | 24,711 | 5,000 | legacy | [34N8gTG75n…](https://explorer.solana.com/tx/34N8gTG75nteQHvqxj75WgJuzqkB2D5pLPF5TG76bWhhXKyYFKR3dy7n5RnKx9vdZQ6jFBPX3hXPGbaakSMYadML?cluster=devnet) |
| claim | 584 | 5,000 | legacy | [5GdEBMhsPQ…](https://explorer.solana.com/tx/5GdEBMhsPQN559aLXXUWaYRCBfG8XJrsREnvhywBUiX4ZpvontsMKDeNpwZ8DicFApG1XcyVE22eRt4KdDZhdmWb?cluster=devnet) |
| commit | 12,382 | 5,000 | legacy | [4HMgSdjQqz…](https://explorer.solana.com/tx/4HMgSdjQqznLjtmEKtrhsihkTFq57QTnniVSahrLxDzptGMh6kwVsNv7YRHCgB55sUW3XENrEjsU7w1Lt5U3h5pJ?cluster=devnet) |
| write | 509 | 5,000 | v1 | [2bpq32kVGB…](https://explorer.solana.com/tx/2bpq32kVGB6gHub1TVni8sytAvpy8xgc3aGsbuqgfHyv9fmEVmZYPE3HU41HM3fmfQRKYwy4eHJxy4uXXqAK3ACo?cluster=devnet) |
| seal | 2,161 | 5,000 | legacy | [25r2w12BNc…](https://explorer.solana.com/tx/25r2w12BNcJW9x1ZwBRRbDSPUKtWivsUJsr2EPfersD3BZrrZ6mYdo7z9BwU8Xwbbt8MsZwR7PdeBvg3ZeVSRr1J?cluster=devnet) |
| release | 70,248 | 5,000 | v1 | [5Xp43nwHUM…](https://explorer.solana.com/tx/5Xp43nwHUMxgLQdJxUanpdsLjPznbViFD4ABV6gbCH3amamxx1ZKvWWUBEwqBAKrdJqbtRPqihMAJD8a75C8vWwZ?cluster=devnet) |
| open | 180,699 | 5,000 | legacy | [4KfgWfEvZ9…](https://explorer.solana.com/tx/4KfgWfEvZ91NRto7ex8eAYTxVmjt3ttEi6rCjbMXariAm38jVqH4Q9W2PY3WxN4kx7T7QR5wvxeZVWVDr4Y4wHM2?cluster=devnet) |
| settle | 16,460 | 5,000 | legacy | [4TyCJoeGL4…](https://explorer.solana.com/tx/4TyCJoeGL43XExWNNKYLBzBZoveZN77dzypmjgvHqQCEYXwgdLUXu3ntZCJsKvWSGR7uMxga7M9WiGoFEv6cwc84?cluster=devnet) |
| close_buffer | 949 | 5,000 | legacy | [5R2boJ48gK…](https://explorer.solana.com/tx/5R2boJ48gKANfDrfUY3BdKUXHUYcSvsrcN8Ybj2AgbPD3bx63sQuHxdUTgH4oijysQoZCMhKfELGmegEL1hA9UgP?cluster=devnet) |
| consumer | 3,643 | 5,000 | legacy | [3QqwLmsAk1…](https://explorer.solana.com/tx/3QqwLmsAk1rqFkfirqHfmsTtektctds3Dm6W816iLnKsFbXjtnzGx5kPMXYJ5NEhPwZGbaS7KNCkRNGiDGE1VrNV?cluster=devnet) |
| consumer | 6,514 | 5,000 | legacy | [4y8fexUoBj…](https://explorer.solana.com/tx/4y8fexUoBjEJGkigtrviq21ZStQLPRY8Vz3Fs2bH6eUAug9eMoi7fX6DtUdLc3VfDNUpimnkZ7b2SwRxvXEFCK8v?cluster=devnet) |

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| consumer | 9,879 | 5,000 | legacy | [5fvA37LCn6…](https://explorer.solana.com/tx/5fvA37LCn6Qnjk1bNzyLh3KkK8mUsX9rAoXz8Y7uENiBoV5b2KMfyKXyNYoGJ5fYgV1UsipFRFMotP7jN5zJqFsJ?cluster=devnet) |
| token transfer | 21,267 | 5,000 | legacy | [3HBUnhxe1m…](https://explorer.solana.com/tx/3HBUnhxe1mB6xKQgwRNUHweQH5CT9cQrxbtwXDsRP6EJBP3mo8WxeLYWHTBoSEkyzdMzdzi55ww1rxNmwML1A9ag?cluster=devnet) |
| consumer | 24,711 | 5,000 | legacy | [34N8gTG75n…](https://explorer.solana.com/tx/34N8gTG75nteQHvqxj75WgJuzqkB2D5pLPF5TG76bWhhXKyYFKR3dy7n5RnKx9vdZQ6jFBPX3hXPGbaakSMYadML?cluster=devnet) |
| consumer | 3,643 | 5,000 | legacy | [3QqwLmsAk1…](https://explorer.solana.com/tx/3QqwLmsAk1rqFkfirqHfmsTtektctds3Dm6W816iLnKsFbXjtnzGx5kPMXYJ5NEhPwZGbaS7KNCkRNGiDGE1VrNV?cluster=devnet) |
| consumer | 6,514 | 5,000 | legacy | [4y8fexUoBj…](https://explorer.solana.com/tx/4y8fexUoBjEJGkigtrviq21ZStQLPRY8Vz3Fs2bH6eUAug9eMoi7fX6DtUdLc3VfDNUpimnkZ7b2SwRxvXEFCK8v?cluster=devnet) |

(The consumer's own transactions: init, the funding transfer, ask, use, close.)

### Three registry-sentry readings of crates.io

Sentry `DzcYWzm6CnUyEhG1aXPGB2h4ju3UM7GT2XtMuUSAF7jE` (admin the deployer), crates.io pinned under SPKI SHA-256
`3a5b815e6fb9e56becc5a41c6fd3820c92dc9f1667e5cc07d9847f60c2871030` (checked with `openssl s_client` the same
hour), one seat (bb2's). Each reading is one `GET /api/v1/crates/<crate>/<version>` from the Mac with the
template's `User-Agent: pqtlsn/0.1` (the client header with a contact had not landed), at least 5 s apart
(`keep --gap-s 5`; minutes apart in fact).

| crate version | request | recorded | checksum | created_at | yanked |
|---|---|---|---|---|---|
| anyhow 1.0.93 | `B8Ln2qzH7udkWJgGpv8F21hobo5RoKpaFuWTW3yPKvxx` | yes, 16,058 CU | `4c95c10b…d85775` | 2024-11-06 (1730869722707203000 ns) | false |
| log 0.4.10 | `CPVn8ibPFuStppozsHDF2AYyJyuq3PHFHULuxZ2jevV1` | yes, 16,091 CU | `1b9ad466…80c9c` | 2019-12-16 (1576474364535384000 ns) | true (the yank event set) |
| serde 1.0.215 | `GCZgNSsZY9Gg6ERAAzW1R3WWbtB3RsJnYqJ2sewffN6E` | yes, 16,097 CU | `6513c1ad…fb88f` | 2024-11-11T21:04:04.377510Z | false |

No alarm. `open` of a whole crates.io response took 713,213 to 863,298 CU in one transaction. The first
serde attempt (`G5kx1L5V…`) missed the seat's 60 s phase deadline in preprocessing (the seat's log shows
no phase after base-ot), before any connection to crates.io, and expired. The keeper's settles of the first two failed (`InvalidAccountData`): it passed its
own token account as the seat's, which is right only when the keeper owns the seat; settled by hand, and fixed
in `pqtlsn-registry-sentry keep` (`e2aff7f`). The serde reading passed `--seat-token`.

The sentry's own transactions (init, three `Track`, three `Record`):

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| sentry | 3,769 | 5,000 | legacy | [2seixZ1W4m…](https://explorer.solana.com/tx/2seixZ1W4mPn6oppJeKsrW8EG9kBNGeAvyxMHS9WNQPC8aP1ZTMrQqv93A615Nij99miEgPK27cqXCCPpcM7WjZt?cluster=devnet) |
| sentry | 4,394 | 5,000 | legacy | [d1kHJv4VTE…](https://explorer.solana.com/tx/d1kHJv4VTEKPYQn8gVjhnTKFRWCSWyPJoervkaMoiLo5uMutbRZV7z8TNLJ5kqZVA3t8YGds3CJogURDJBpnBrM?cluster=devnet) |
| sentry | 7,398 | 5,000 | legacy | [5u3oNP1Jo3…](https://explorer.solana.com/tx/5u3oNP1Jo3rP9w2SnjEpq2uBskeH6jCTs428aMNhXxnhNWWvVytTXa7Sczvjrz947ftU3VvRxayYgCytVTA4yjmR?cluster=devnet) |
| sentry | 7,354 | 5,000 | legacy | [3UWbMULwG3…](https://explorer.solana.com/tx/3UWbMULwG3aizB5rdHWCBiBtCnMNMAzjWDpFHJMuy76HfmuZ4i4ddGAGd3CegJW3QTnAs53x9mUK6YAHC7ktBgc6?cluster=devnet) |
| sentry | 16,058 | 5,000 | legacy | [5Riau7cjxj…](https://explorer.solana.com/tx/5Riau7cjxjCXcK4Linkrh8wC1qZ6SkRWJbYVk9SbQNMw2oCf8sEwkbEpojnrCHveMxL9aJxHm5XxfyAc7HdRsYke?cluster=devnet) |
| sentry | 16,091 | 5,000 | legacy | [yhjEsMH1uW…](https://explorer.solana.com/tx/yhjEsMH1uWbifYjVP58eHscg3kXTbvQ94wUm1ob32BGUtowriuSTbEBSV1Bh58FKzCpqGmDWjVoL9AL4szFPDeA?cluster=devnet) |
| sentry | 16,097 | 5,000 | legacy | [4pyfYVewDW…](https://explorer.solana.com/tx/4pyfYVewDWSH1hMVC26j16Bji4z7aZyZFAimEJnKYoDLhN7yLSJysszH76nR6mW61SJdEsg4iS5PYNQiJ2cz1WSM?cluster=devnet) |

serde's reading, in full:

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 26,191 | 5,000 | v1 | [VcxTtHvaYE…](https://explorer.solana.com/tx/VcxTtHvaYErp3Tuy8affkBSjh9AWCiCGoee7Vycc2j45FBvzCYJ47gMoCRLu54BGUfLC6GgUf6Ws54WR1c8EoYs?cluster=devnet) |
| commit | 20,506 | 5,000 | legacy | [3EL1SWPYQg…](https://explorer.solana.com/tx/3EL1SWPYQgVL5UBW8aTPzWpz8UXovsYywLuFozbZ7As2GeBrudZzgucvmtGEZUJxcHynmkSoLpMZJr3e33cokFmb?cluster=devnet) |
| write | 510 | 5,000 | v1 | [4NKNq5p9xy…](https://explorer.solana.com/tx/4NKNq5p9xyr5DfUaWmQnrT4ZZWj2rHHR3qaSFWmpipmmmRV1BSNqr75zGdxrzvah2pjCeHxwF9Xk3xMrJVF9ASBT?cluster=devnet) |
| seal | 2,893 | 5,000 | legacy | [3B34MWaG4p…](https://explorer.solana.com/tx/3B34MWaG4pvEWZwnLxdvGS64PE5VhmnXAjZWKtu66G8hZKDWzij8rafpZ4zDnaJf67utHw5iPiAojtQCTSr4gC2Y?cluster=devnet) |
| release | 70,783 | 5,000 | v1 | [2ZGAxMi6m6…](https://explorer.solana.com/tx/2ZGAxMi6m6Emu2NvGb9RZLCRSz2kB5hTBU5f6DUvjCZAhpQ5Az2ojzoqmMTp7uFEojtdtxMVYYAwbhK4jbL1fLcb?cluster=devnet) |
| open | 736,865 | 5,000 | legacy | [2FuFDej5uv…](https://explorer.solana.com/tx/2FuFDej5uvgGe2Kns8EuhpsP9uN9iwcEYrUrb1HHRrrzysUP8dShbDKBdhi2zNwVXYqXN55jqqDRh6XkrBWNUXYT?cluster=devnet) |
| sentry | 16,097 | 5,000 | legacy | [4pyfYVewDW…](https://explorer.solana.com/tx/4pyfYVewDWSH1hMVC26j16Bji4z7aZyZFAimEJnKYoDLhN7yLSJysszH76nR6mW61SJdEsg4iS5PYNQiJ2cz1WSM?cluster=devnet) |
| settle | 12,415 | 5,000 | legacy | [6sxa1PRS9g…](https://explorer.solana.com/tx/6sxa1PRS9ge8GBmLNuRLJDBGogUC1yV2qz84kCviwAXXEngKNe2oMviyK4FWDSWBAztnYZoxsRs5HjPSh1XQZxa?cluster=devnet) |
| close_buffer | 949 | 5,000 | legacy | [49DNRhURc1…](https://explorer.solana.com/tx/49DNRhURc1dsBNxBcqqkkAEuMrhPZiuBzirhqbf1LB8gjaJHFT6j3fcrmPAg8XrhQBhFNrCVeYkiF5x88xSQWys3?cluster=devnet) |
| close_request | 4,822 | 5,000 | legacy | [3RSDMZBdjF…](https://explorer.solana.com/tx/3RSDMZBdjFu9AHRSogqbwJVDJ3E2vMTtqSLBFoH7YR4zrfQFSJgLoK4YY1ea2stAfFqxfWuUe7uzHVSe15RTNLBn?cluster=devnet) |

anyhow's and log's (program `f20126b`):

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 27,455 | 5,000 | v1 | [49tpac8Kyg…](https://explorer.solana.com/tx/49tpac8Kyg6Da8MMByZch2FqkkxSAEtDHR5UbjUbMrWe9934xdotRwM1Suv33pYPMGqdWg8C5bunTL6qp51nuFCd?cluster=devnet) |
| commit | 20,102 | 5,000 | legacy | [vfdxcZUZGL…](https://explorer.solana.com/tx/vfdxcZUZGLKdYmK5JYdawGTqii4W8AEUd2GtqZTgXFTZ1oZjVSWKuS8XmChdPPEV7wihZAiKVEW1XDRbbVEFB83?cluster=devnet) |
| write | 511 | 5,000 | v1 | [4RzHTDg33Y…](https://explorer.solana.com/tx/4RzHTDg33YjGYERrcZ2AUetU3kip3VxYSVKTPdwJUbxV5EBnoZoVKfZVAyJYkbEYnAxkTvCjVAadJHXoqydmFiSc?cluster=devnet) |
| seal | 2,859 | 5,000 | legacy | [5NzJdAAE88…](https://explorer.solana.com/tx/5NzJdAAE88kNvV4PF37p38og9Usgk16N6dV9re2qgrDjDaZQzA6TBGnzoer8PZWhtX2Edxi48emeXD2cNBx1Qqnd?cluster=devnet) |
| release | 70,784 | 5,000 | v1 | [1XFDRqdGDy…](https://explorer.solana.com/tx/1XFDRqdGDyP6XiDVqLqzW9BdwEbfaqCfFCMzYdiJUBoW7sjMo7dttjnngNiFGjcDvKZjtXJ8BFrJuUbi2NbnX4R?cluster=devnet) |
| open | 713,213 | 5,000 | legacy | [4KS8VM8eyK…](https://explorer.solana.com/tx/4KS8VM8eyKmSNJ57ZD3rwRCNnVFqvqtTg9gczRMvBSgSjdMREUKmgFYwHR1F1dbBr9tCV5qKaaBQ42Y3bY6h4vtu?cluster=devnet) |
| sentry | 16,058 | 5,000 | legacy | [5Riau7cjxj…](https://explorer.solana.com/tx/5Riau7cjxjCXcK4Linkrh8wC1qZ6SkRWJbYVk9SbQNMw2oCf8sEwkbEpojnrCHveMxL9aJxHm5XxfyAc7HdRsYke?cluster=devnet) |
| settle | 6,678 | 5,000 | legacy | [43si48VVu6…](https://explorer.solana.com/tx/43si48VVu6NLy9eSxpmf2psf6tf6doQcnYixWTAaDfxFogtESD8A3mXF3N9wd8TSJUHGLVZq8XUH2ZhqD2qFxGrL?cluster=devnet) |
| close_buffer | 948 | 5,000 | legacy | [2fTbN8wgPC…](https://explorer.solana.com/tx/2fTbN8wgPCgMj3GYppmXbkw3jFXpmXRieTrPEPpQwx2pRMBtRVPF4A2Zb7AZfmsN6ibL9nZYYJ96DnaqxdX8D4h4?cluster=devnet) |
| close_request | 4,823 | 5,000 | legacy | [uwyovhJ5ko…](https://explorer.solana.com/tx/uwyovhJ5koL2PJHS3E5aRr2WMWEGoNhfaAZbLgLjDXmebaeLx9VPambL9m3LE4Ff1y3M1c83Kf1sd6kkm7gP8gQ?cluster=devnet) |

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 22,955 | 5,000 | v1 | [5fXRR1Y6ZL…](https://explorer.solana.com/tx/5fXRR1Y6ZLr2EnJhAGCN9KrXduG5NqBGncy5uFdaf9SRv2DmRqdTB6a8xkiuZJV1f1JVP3eepsBa3ymWHqwbJKgW?cluster=devnet) |
| commit | 23,516 | 5,000 | legacy | [WG8ZmELPmX…](https://explorer.solana.com/tx/WG8ZmELPmX71458rB9MEqZHmj5qwhkmrRZvkMKmD2MYPzUgE48sFMNyHjDHcYg7bTSCNGj9JAm3SU9VAhqpPcUX?cluster=devnet) |
| write | 513 | 5,000 | v1 | [62d5Bg8nX4…](https://explorer.solana.com/tx/62d5Bg8nX4gCpVGkE6mqiK2eP7Xw3ePNKfiTvQHfjiiFuMC9AfwLqZDofVhJ9dv1jAKTHKLScFLvRFXpENpbW72g?cluster=devnet) |
| seal | 3,144 | 5,000 | legacy | [3xpubthKM4…](https://explorer.solana.com/tx/3xpubthKM4HY2xqsS6r2nn4Ct1uEaAp5sdGYLJWarEcrrGQhFeksCr8WzVGqpBUE72uQ7dvMXxYFJ4VR46HcYj73?cluster=devnet) |
| release | 70,785 | 5,000 | v1 | [5DPWsmUpCJ…](https://explorer.solana.com/tx/5DPWsmUpCJquBVpV2tkfscAhq9arC18JqV9qXGjzu2ebERvdHUVVHx45H2EURAXV1siAnLZ9ez5Byh12HLtwTvLw?cluster=devnet) |
| open | 863,298 | 5,000 | legacy | [4GpXmCMuQn…](https://explorer.solana.com/tx/4GpXmCMuQne62ZDLak4rir7X8YaPsXQrU4tzGmpZSsKCjR7toKF3SNVZgUAXXKmLN4etMkg2AN4uQMVq8SZsyGFY?cluster=devnet) |
| sentry | 16,091 | 5,000 | legacy | [yhjEsMH1uW…](https://explorer.solana.com/tx/yhjEsMH1uWbifYjVP58eHscg3kXTbvQ94wUm1ob32BGUtowriuSTbEBSV1Bh58FKzCpqGmDWjVoL9AL4szFPDeA?cluster=devnet) |
| settle | 6,678 | 5,000 | legacy | [nVGWrb9os4…](https://explorer.solana.com/tx/nVGWrb9os4Tz3jvxRryPEZoZipiSe1GksRvyzCUB8ujdmKwFnfsNJTVpaPS1uYjqZ7U2wECGFcAnhv2JYmD9w46?cluster=devnet) |
| close_buffer | 948 | 5,000 | legacy | [4NMcbxECM7…](https://explorer.solana.com/tx/4NMcbxECM7QukZpo3CGrtqSZkFcVccEVaovr1AE6ZXNZNN6GKqfozDcZwtjKznvS8TupB8Y8c3jMNFYPonF9cLnp?cluster=devnet) |
| close_request | 4,823 | 5,000 | legacy | [2a7mNhcEci…](https://explorer.solana.com/tx/2a7mNhcEci1MRFh76tYdGuwq4166QjeeC7MYWEjdpCcxX9GTNiLWQEeQXqeQW6snfFrTEvJWsLkv7o81W9FnFNHs?cluster=devnet) |

### A stranger's request, as `docs/BUILDING.md` gives it

A fresh key made for the purpose, sent 0.05 SOL and holding an empty DREGG account, ran the command of BUILDING.md's
"On devnet" against the bb2 seat with `--seat-fee 0`: escrow 0, request `6g1JdfzHpFS1EFPCdA6htM4sV52ubVBkMX7HCTWWahx7`
FULFILLED, settled and closed, 88 s wall, about 0.0008 SOL spent including the token account's rent.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,304 | 5,000 | v1 | [4kPAo2JNqW…](https://explorer.solana.com/tx/4kPAo2JNqWAkAHFR1jhWJ3PnqTTj47pd8E7nqEmJNpfdGugzm6YyarAmiHA7TGfWMiGp5qMNGtvGXykv48LhwD2L?cluster=devnet) |
| commit | 12,346 | 5,000 | legacy | [4viS7xgJhV…](https://explorer.solana.com/tx/4viS7xgJhV7AgfLusnX8MZikrHVHXPDJtEwA8a732LNzMwGULmYwPZUoehdBUym6j1SWLPr1fH738hEVzLAiTTSx?cluster=devnet) |
| write | 509 | 5,000 | v1 | [4PBakKM96N…](https://explorer.solana.com/tx/4PBakKM96NXPE9gQ1cwzmFEcepdJBNANkbNHVGhoLDNeNYuLjVTVkDvPVLWP9mQa71JAUVrFCj9SpCHKehay41c5?cluster=devnet) |
| seal | 2,158 | 5,000 | legacy | [59rReHJ32q…](https://explorer.solana.com/tx/59rReHJ32qXwEhoiqYPb88Ya1CSYTmXAuVSQr8JMhKZPXcY5AdL7P8g6UGZE1qfvoHcPq3hV5rxjR28Jke9QuQ7T?cluster=devnet) |
| release | 70,248 | 5,000 | v1 | [3wrgaShnnD…](https://explorer.solana.com/tx/3wrgaShnnDzHSjUCt1VjoQitQRKqMs4LSD6d3F6zdzmrmFDDUGS1p2iz7VNonvqGenSWEsmhHL3rCWSuqfnN9UTb?cluster=devnet) |
| open | 180,927 | 5,000 | legacy | [H9PfabUsTB…](https://explorer.solana.com/tx/H9PfabUsTBizto9suJiCyBsc1yx1UHC64dVV6e61mq7t96dVq7AgZQD1n8Ku8xb6a45up1RQ9YFvgKGrPghUwLA?cluster=devnet) |
| settle | 4,223 | 5,000 | legacy | [5anAjtCvxv…](https://explorer.solana.com/tx/5anAjtCvxv5xwyQhovncyAT2Pquou9H6sYgeSQrEoFNMyaqoX5vFXucKzagPqJCFmbyYTR4h8fAxyyeCNVKcHfUh?cluster=devnet) |
| close_buffer | 949 | 5,000 | legacy | [4qEzd6gP5p…](https://explorer.solana.com/tx/4qEzd6gP5pZzpMRSCviVjxmJtSNYL4SS6RwMQWXMoCGnL7ai4QGvuqRnvCkc1MJEyVY5fxGeFJykXozYwnvePUU2?cluster=devnet) |
| close_request | 4,809 | 5,000 | legacy | [adi6h5uc76…](https://explorer.solana.com/tx/adi6h5uc76fKrTsX9NPQwtDfkP2enTdMhKMKwuhFGrzMe8rdyUsjCmikUnqhDac7B9dx9vh3bcuzmo5hfMpHT5A?cluster=devnet) |

### Failure paths

**A seat that does not release.** A seat daemon on the Mac whose `release_cmd` posts nothing (its own seat,
`4Pi49S5G…`, closed afterwards), a self request with a 300-slot deadline. `prove` committed and sealed, the
seat signed no receipt either (`fewer than t seats signed the statement`), and after the deadline `settle`
concluded EXPIRED, code 2 (seat silent); the 300 DREGG escrow came back. Request
`2r5vzFTYqVmidhG7aJ2QZBMp6iYNyc4ipLqndsZjz5Pu` (program `2d81db5`).

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,992 | 5,000 | v1 | [kv3xdv4gKa…](https://explorer.solana.com/tx/kv3xdv4gKaDqyuvrtPr4dcWZpgDA7SS7Vhd2sCZPSTFNDtEcKncD5WTwpgzi57qJUgsgvaUAzfwAoQRZerx5kA9?cluster=devnet) |
| commit | 12,388 | 5,000 | legacy | [3Dj3oPteMo…](https://explorer.solana.com/tx/3Dj3oPteMoPoFEUTWC6h64TvvEHv2R54ZEsaDAvn6cQ6nDW7yVTvE16nRTM2Mh7KQxHxxwgfQcUinB4QjQxTMUs2?cluster=devnet) |
| write | 510 | 5,000 | v1 | [5nu6csSygg…](https://explorer.solana.com/tx/5nu6csSygg2FgEM8QA2Jci7kJe5U8YeXWAbN8pc7STrDuS7UfiD2VeY7BuCheMmNDcjLdNW5yEZH11aQ9hxtVaZp?cluster=devnet) |
| seal | 2,161 | 5,000 | legacy | [3uYC3U9w8X…](https://explorer.solana.com/tx/3uYC3U9w8XbSjV5LVvAKEWzRCxQ64vgi4ECXWhksPJvjbvR6Vtduk7tWwoor9wBjNYbBTZm4UK2RMD1r4zu34G1G?cluster=devnet) |
| settle | 7,094 | 5,000 | legacy | [43Wx2tPxm8…](https://explorer.solana.com/tx/43Wx2tPxm8DiaF3wYS9PpVzRiux6LYsLU2gb9CYR5zb8ssZSH4f8AP5XGTbspCxLCvj45MKQ9GpNPnA2Chu2kvNB?cluster=devnet) |
| close_buffer | 948 | 5,000 | legacy | [5zYoK7o3jr…](https://explorer.solana.com/tx/5zYoK7o3jrurf5jBMaupZJHCKJj2vZxKmkKmpJ3afGuDMCL46yDF7gYs5PcgHKeyps2TDrHfSaUGKDVP1p2H2z7a?cluster=devnet) |
| close_request | 4,810 | 5,000 | legacy | [5eARrMNvv3…](https://explorer.solana.com/tx/5eARrMNvv3sBRS6WJk86pKcaS1uyqSU1o8Hri3x6cjooSQayRLf6R1nmpuWsj1RKY6xWJuiEawLH4JyhUUyo14x7?cluster=devnet) |

**A query that does not match.** `--pointer /result/nothere` against the bb2 seat: the seat released, `open`
concluded UNANSWERED, code 0x30, the seat was paid. Request `GrioWmdhzGSyAERJKsqBKH168VpgobSkyNquiMuAhsZ8`,
wall 69 s.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 18,495 | 5,000 | v1 | [4JQhCk27bH…](https://explorer.solana.com/tx/4JQhCk27bHqXFZvEeCDvpwhwhrARgQGDJLtT7LKd3CAkCGuFfH4UEYJRtfAqc4RM3CEMn2tPM88brsTTAqZFpZN9?cluster=devnet) |
| commit | 12,352 | 5,000 | legacy | [48xF3PXib9…](https://explorer.solana.com/tx/48xF3PXib9UnxptFMUjoBVHKKFUEeFBkFH6vyEJ9Suy2jzFDJiTHPVW2WkCdb39frrGoG5ik4ufVg1kUtoZKs8PV?cluster=devnet) |
| write | 510 | 5,000 | v1 | [2rSsG1KZzr…](https://explorer.solana.com/tx/2rSsG1KZzru9efg2x74ZkEaJ1F8h2fUDuueSLbeTnjg62kzvH7dLFriUVKNvrij21AkgYnTdL9SL5fiU8nT4KekP?cluster=devnet) |
| seal | 2,158 | 5,000 | legacy | [3ehCgzAf2J…](https://explorer.solana.com/tx/3ehCgzAf2Jkas41EoYjQinP9nfDZXdKXsnvhqciBoQQvA44fAfYEUaxkgfpHCXuqx2kczDjT3G89A1WELUV9vQZC?cluster=devnet) |
| release | 70,249 | 5,000 | v1 | [4Yv4hvLqhP…](https://explorer.solana.com/tx/4Yv4hvLqhPQVrA1Tjm5XorjvVp8epUPMVKruhedDSh8uvWvRpsL9fAhA5AXW3rwCxc3TQWycqHG1pPw5gWFX1XeB?cluster=devnet) |
| open | 180,668 | 5,000 | legacy | [dSKngguoQz…](https://explorer.solana.com/tx/dSKngguoQzL22MUdsu9CcvykKbvh19mrJwoGvVhTRBmTH1xeETJkgiZ2XD2FoeXnqstMvYxJySnf6dg12A3iLga?cluster=devnet) |
| settle | 6,665 | 5,000 | legacy | [4ANEXRb53F…](https://explorer.solana.com/tx/4ANEXRb53FHjM9u3Lj6h4xCBQjeohUYcxTVGkB8qxSAonBEiEVC2j1UiRhdMxJYyfWGMJ6NmJ4x6EyDbKATeepXF?cluster=devnet) |
| close_buffer | 948 | 5,000 | legacy | [48iB6jjUTx…](https://explorer.solana.com/tx/48iB6jjUTxG7iPcgzWGSXDyAPcYwfakxHzCouoZNpEMTHCKNVRQZkA25mCRGMLCC1bcyWwhXJ8VhfJVaDxZmjwLQ?cluster=devnet) |
| close_request | 4,810 | 5,000 | legacy | [Eix8Pes8pm…](https://explorer.solana.com/tx/Eix8Pes8pmuM31oBFmkf3uc5jopZgySyfgiTaWRxdCrHQZ9To2qkrMRxwjss9MxUL53bre2upZMRDKLpTisxxc8?cluster=devnet) |

**A claimed pool request nobody seals** (unplanned: the first pool attempt, whose prover died on HTTP 429
at `write`, `f5051fe`): after the deadline (3,000 slots, about 20 minutes) `settle` concluded EXPIRED, code 1,
every amount back. Request `99GVM3xNqu8dXf7z76CYnMNkrdkNa4QmsG2ZKhGoHaat`.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 20,175 | 5,000 | v1 | [KmjcGEd9Wq…](https://explorer.solana.com/tx/KmjcGEd9WqotnZayUftACjF5As8Q8FzpYdPEyHkCxh2gbyWh33CobSPCB5BadtugoCLY96qRp2ZrHffVyxN7YEU?cluster=devnet) |
| claim | 594 | 5,000 | legacy | [NjUB2ViZVx…](https://explorer.solana.com/tx/NjUB2ViZVxFrjBh1T5mKAHeG1RhN8U3dxL7mqgjCKE1gsxpdSdepCoaDDAzVzTf89U9pR69FuqmhNCGcYPvCP58?cluster=devnet) |
| commit | 12,352 | 5,000 | legacy | [UkpCnCt45g…](https://explorer.solana.com/tx/UkpCnCt45g9QU9Eoybb6Z2kirJ6wA9UvxRRY6aqaPbEkD8VM8486nq2MLR3xy3Kv6NxK7Rj5GYjbCK1s5NKH7Bi?cluster=devnet) |
| settle | 6,605 | 5,000 | legacy | [s9QNHJoryK…](https://explorer.solana.com/tx/s9QNHJoryKWhooZwqdEyPsU9pAxfRww18QFxx2v3HAuZcZeEjjjmGDPQ5FKAtRiGeH41eFQy16RRs3BQidMJHW7?cluster=devnet) |
| close_buffer | 948 | 5,000 | legacy | [3HUWqSxSfC…](https://explorer.solana.com/tx/3HUWqSxSfCosJr5KTU14UeQy4Gcc15BNzPUDtp4kUtTFnW9AUxYHRh62Fr72aisGHhE6tHrXFq9T8jWQQXePvDM4?cluster=devnet) |
| close_request | 4,810 | 5,000 | legacy | [2unbZJqgju…](https://explorer.solana.com/tx/2unbZJqgjuLmxQ3dCKKRAVRRJ8VSaEDkmQ5b59XfLmaNC59x3Fj9pMZBxRSUgEpNX37kS62SHwXWvEDcgVcqB3g2?cluster=devnet) |

**The persvati seat** served a self request from the Mac over the LAN (`6UBz8JCBfpmy4NgzNWrCxkfVNbd2TDid1SKxYKvmY8WA`,
FULFILLED), but its `release_cmd` died on HTTP 429 before the 429 fix; the signed release file stayed in its
release directory and was posted by hand on persvati with the same command. Without a landed release the seat
signs no receipt.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 25,992 | 5,000 | v1 | [2sxdPHQCTp…](https://explorer.solana.com/tx/2sxdPHQCTpfCPsMF7ot7TBwwPY9TpbPPXQYji5neGVN6n85eMwhJRgAyme1yhbf6dAhgbynnSZaoFxvseRGbHAFH?cluster=devnet) |
| commit | 12,340 | 5,000 | legacy | [5ZoPDWehWA…](https://explorer.solana.com/tx/5ZoPDWehWA73HAsnFAvKy9FWWugpp6CCcaWCxEB8emaaeL2rPpPNTsRxH5rUfPeJDNxiNtUupAG5WA3dgxRSbVqR?cluster=devnet) |
| write | 510 | 5,000 | v1 | [4K8DBHEC1V…](https://explorer.solana.com/tx/4K8DBHEC1Vun6h83p3cRwFJUtvb7GfQCC726EsoJ47jsGtVmogYsTaNSEr25B44fnPsucML3Acto2fRf76bPK8ZM?cluster=devnet) |
| seal | 2,157 | 5,000 | legacy | [6zMMzVpvDg…](https://explorer.solana.com/tx/6zMMzVpvDgyJoJYKQUK7ktkjhCSj6sXCBjocNVThxBQ6AjhvWijvgJbrm5z246653nDT82sk3vSKRPbxJBBpAHt?cluster=devnet) |
| release | 70,250 | 5,000 | v1 | [5yZymR3NEs…](https://explorer.solana.com/tx/5yZymR3NEs3VusbVM55HZbmzhNomJAnEuzZbjyFnA5hXrSZt1CnaQfr75VnRTqzzVsp3Qw4C8Au1cMUodRVgmCay?cluster=devnet) |
| open | 180,589 | 5,000 | legacy | [2EQqPRJfrD…](https://explorer.solana.com/tx/2EQqPRJfrDMXzx7pTjcZj2d5LAwVaMp6acFPVXQY3UMH2cmWvt9HNGBg2w2r4ijhcDyanZwm9D7GHLA3EtAZ7dms?cluster=devnet) |
| settle | 6,665 | 5,000 | legacy | [5iaVc7YJYv…](https://explorer.solana.com/tx/5iaVc7YJYv6EAmbEMZViYc4n1mWtCKjiGXGSnFoN8Wja941szdA2qksJBi377nQLHz86KxgDPjGrW5kpFnx52hsE?cluster=devnet) |
| close_buffer | 948 | 5,000 | legacy | [4deR3PhANV…](https://explorer.solana.com/tx/4deR3PhANVUx2Xr9UQWaDNQXtMhoE6gzx8YKLnLPfMsh6SZNdZjDXW5wkZB9bBmu1h5don84QcE6QWTeGBzbhADB?cluster=devnet) |
| close_request | 4,810 | 5,000 | legacy | [5bCohPqAFp…](https://explorer.solana.com/tx/5bCohPqAFpRQAxcqofEWN64t1GV8pyvZZtySMbZi4P7br9bvbgpxoK697thoATPC7fHrufwP2ohyi9QjeCX2egy1?cluster=devnet) |

## What devnet does differently from the local validator

- **HTTP 429.** `api.devnet.solana.com` answers 429 to clients that poll: `getSignatureStatuses` every 400 ms
  while confirming, a seat or prover's chain view, a prover daemon's listing. Before `df4dae1` every RPC client
  in the project failed on the first 429: `pqtlsn-sol` (an `open` that had landed reported failure; a `write`
  never sent; a seat's release never posted), the native chain view (a prover died mid-session), the page's
  `rpc()` (a tab's `CreateSeat` reported failure though it landed) and the tab seat's `http_post`. Since
  `df4dae1` each asks again after `Retry-After`, or 0.5 s doubling to 8 s, for about 40 s. After it, no run
  failed on a 429. The limits are per IP: the Mac, the tab and persvati share one home address.
- **One endpoint.** The seats speak TLS to their RPC with pqtlsn's own client, which offers only
  X25519MLKEM768 and ChaCha20-Poly1305. Of the keyless public devnet endpoints tried, only
  `api.devnet.solana.com` answers it (`solana-devnet.api.onfinality.io/public` refuses the handshake; ankr,
  drpc and helius want an API key). So the seats read one endpoint; the two-endpoint default of
  `RUNNING_A_SEAT.md` needs a second operator-chosen endpoint (a keyed RPC, or a validator of one's own).
- **Finality.** On 2026-12-10, `getSlot` at `confirmed` and at `finalized` returned the same slot on
  api.devnet.solana.com (and on api.mainnet-beta.solana.com). A seat reading at `finalized` released 7 slots
  (about 2 s) after `seal`, as fast as at `confirmed`. Every transaction landed at `confirmed` in 0.8 to 3.7 s, but
  one `settle` that took 21.8 s (the local validator: 0.40 to 0.44 s).
- **Landing.** Every transaction that was sent landed; none expired unconfirmed. The failures were all on the
  client side (429s, a wrong token account, a deadline).
- **The faucet.** `requestAirdrop` answers HTTP 410 on api.devnet.solana.com: a page or test that airdrops
  needs another source of SOL (here a transfer from the deployer).
- **Program upgrades.** The 10,240-byte minimum `ExtendProgram` and the trimming on upgrade (above).
- **Sessions over a WAN.** Preprocessing (31.7 MB to the seat for the authenticated engine) took 2.2 to 2.4 s
  between two processes on bb2, 34.7 to 50.4 s from the Mac's home uplink to bb2, and 40.1 s to persvati over the
  LAN with the Mac on Wi-Fi. A 60 s phase deadline was too short for the last two.
- **Rent.** 2,575 lamports a byte with the 128-byte overhead, as mainnet-beta (the local validator here:
  5,080).

## What it cost

The deployer went from 90.864080521 SOL to 88.602639146 SOL: 2.261 SOL, of which the three programs' rent
(0.628 SOL, held), the funding of the two seat owners (0.2 SOL each), two prover keys (0.5 SOL each), three
tab keys and the stranger's key (0.05 SOL each), and about 0.03 SOL for the two test mints, the token accounts and the transaction fees. Lost by this lane's
mistakes: the first prover key, `HaGZP4DaG58k4AJb3nhBcfVTdWgRZGpnwULFhPBdzV2V` (0.5 SOL; its key file was
overwritten by a configuration file of the same name), and a first test mint `DZYnY6qK…` (supply 0, its mint
authority disabled after a failed mint). Stranded, their keys gone with their tabs: the three tab seats (one per tab run) and their
owners (`6Z9YQqzR…`, `BKyV7v8o…`, `HJQFFhdZ…`, about 0.05 SOL each).

Test DREGG at the end: the deployer 984,815 (it is also the builders' wallet), the bb2 seat owner 2,700 (nine
seat fees), the persvati owner 300, the prover 4,000 (two prover fees), the consumer 7,585.
