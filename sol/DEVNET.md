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
these ids on 2026-12-11 between 16:57 and 16:59 UTC. `solana program dump` of each matched the file below. The
builds of `210d2ed`, `13b23d5` and `31013b6` are byte for byte these, but the example consumer's: `31013b6`'s
(48,440 B, `175360e4e27051272d747bafd98b9c4895b563b8934f24cf7ca30e643efa8ecf`) was upgraded in place at 18:33 UTC
([7s7NPmxm…](https://explorer.solana.com/tx/7s7NPmxmLvKid783QnTCkmKDwYPzYU6AwWP2iEPXxFz2Ve3oAMbrFUjzzkAujDk7os258CmS6UfrEQ766hKXnEz?cluster=devnet)), its dump the file.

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

## Seats, a prover, a keeper and a relay that stay up

Each was set up as `docs/RUNNING_A_SEAT.md` and `docs/RUNNING_A_PROVER.md` give it: `pqtlsn-sol init --cluster devnet
--keypair <its key>` (the profile names every program of the table above), then `seat create` / `seat run` or
`prover run`, now with the binaries of `31013b6` (the commit the site is published from), built on bb2 from an export
(`pqtlsn` `30148390…`, `pqtlsn-sol` `d2324866…`) and copied to persvati; the runs below used `210d2ed`'s and `13b23d5`'s. Each runs detached under `swarm-build`'s cgroup with a
PID file; each directory's `start.sh` refuses to start a second copy. The Solana keys are the previous deployment's
(made on their own machines, funded from the deployer); the seat seeds are new, made by `seat create`.

| | account | key (pays, is paid) | reached at | directory | stop |
|---|---|---|---|---|---|
| bb2 seat | [`HvosLijbBrwdefgDkuRjt6cMLjzRKEEyNHBaSG1tzbaX`](https://explorer.solana.com/address/HvosLijbBrwdefgDkuRjt6cMLjzRKEEyNHBaSG1tzbaX?cluster=devnet) (link key pin `b8844c10…`) | `4L2m9w6m5QmNZv3XgRKiNKLBgNXPXQYv8pZfmeKBRwBo` | TCP `2.31.77.40:47910` | `/home/build/pqtlsn-devnet2/seat/` (profile in `home/`, seeds in `home/devnet/seat-bb2/`) | `ssh bb2 'kill $(cat /home/build/pqtlsn-devnet2/seat/seat.pid)'` |
| persvati seat | [`BSd6EHqcXTm5EnXg9bbukdExbNbdbCvypQGxwmwkGM4w`](https://explorer.solana.com/address/BSd6EHqcXTm5EnXg9bbukdExbNbdbCvypQGxwmwkGM4w?cluster=devnet) (link key pin `041005a4…`) | `CKtGjWedZHfF2wbHYjog1eWTbWQsMwFqawmZqdnm4yRu` | TCP `192.168.50.120:47910` (home LAN only) | `/home/ember/mdpool/pqtlsn/devnet2/seat/` | `ssh persvati-lan 'kill $(cat /home/ember/mdpool/pqtlsn/devnet2/seat/seat.pid)'` |
| bb2 prover (`prover run`) | prover `9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn` (ML-DSA pin `b699e1f5…`) | itself | dials out only; its one seat is bb2's at `127.0.0.1:47910` | `/home/build/pqtlsn-devnet2/prover/` | `ssh bb2 'kill $(cat /home/build/pqtlsn-devnet2/prover/prover.pid)'` |
| bb2 keeper | `8quHEZ44AvCGT3dHB1uYHt9reFyEBbnM5z9xsKpxxuxU` | itself | dials the bb2 seat at `127.0.0.1:47910` | `/home/build/pqtlsn-devnet2/keeper/` (`keeper-loop.sh`, `keeper.out`) | `ssh bb2 'kill -- -$(cat /home/build/pqtlsn-devnet2/keeper/keeper.pid)'` (the loop and a pass in flight) |
| bb2 relay (`pqtlsn relay`) | | | WebTransport UDP `2.31.77.40:47971`, provers TCP `2.31.77.40:47972` | `/home/build/pqtlsn-devnet2/relay/` (`registration.hex`, `provers`) | `ssh bb2 'kill $(cat /home/build/pqtlsn-devnet2/relay/relay.pid)'` |

Before stopping one, check that its PID file still names it: `tr '\0' ' ' < /proc/$(cat <pid file>)/cmdline` shows
`pqtlsn-sol seat run bb2` (or `seat run persvati`, `prover run`, `sh …/keeper-loop.sh`, `pqtlsn relay …`). Never start
a second `seat run` on a seat's keys or restore its journal (`docs/RUNNING_A_SEAT.md`).

- The seats serve `api.kraken.com`, `api.npmjs.org`, `crates.io`, `pq.cloudflareresearch.com` (bb2's also
  `api.osv.dev`, `api.moonshot.ai` and `api.kimi.com`), both engines, `min_fee` 0, at most 2 sessions at once on bb2 and 1 on persvati, a 120 s phase
  deadline, and read the chain at `confirmed` from api.devnet.solana.com. `seat run` posts each release and settles
  what the seat is owed itself. Created by `seat create` ([SWm1s1vy…](https://explorer.solana.com/tx/SWm1s1vyDoFJMKK3W8i6i77dVWaZyhzenuZQGhC8CNSMD9ZKTsGosXqtu9NH1e9wChaYk5hAxhkj6sW5X9ZnHrb?cluster=devnet), 16,529 CU;
  [3vsxLDKJ…](https://explorer.solana.com/tx/3vsxLDKJkRwGXn7BB7GUrYoxUHZD5k6PmiwhYDQ8VXEHUyHErkZckqnQS5z1oZ4ENHi2dFV6SXujiGVDZ65s5V8A?cluster=devnet), 15,029 CU), release keys good for 10,000,000 slots.
- The prover's profile section: `min_fee` 0, `max_bond` 400 DREGG, servers `api.kraken.com`, `api.npmjs.org`,
  `crates.io`, seats `["bb2"]`, `poll_s` 20: it claims pool requests naming it or no prover, those under the response
  check included (their bond is the seat fee and its builders' share).
- The keeper is a shell loop (`keeper-loop.sh`, 6 GB cap): each pass `pqtlsn-sol lockfile keep --rounds 1` (every
  OPEN attestation that accepts the bb2 seat: a notarized crates.io reading per entry, counted, the bounty to the
  keeper) and every tenth `pqtlsn-sol lockfile watch --rounds 1` (crates.io's index and OSV polled with ordinary
  HTTP; a yank or advisory an attestation lacks gets one notarized reading, then `Flag`), then 60 s of sleep. The
  demo pages name it (`sol/apps/lib/chain.js`, `SERVICES.devnet`).
- The relay lists one prover key, the Mac's (pin `94f66c71…`), and carries a browser seat's sealed session to it
  unread.

The two registry sentries (`pqtlsn-sol sentry init`): crates.io's `3fRxDawEeE2YCiXByp4CSDaeCSVoHa6us1GhADNySFCj`
(admin the deployer; seats bb2 and persvati; key `3a5b815e…`) and OSV's `DfMuQqXhZccoqQsKhe5bTpS4C4ZSRp72pM9SDwPCjkvz`
(admin `GjjDQQBwbvF2DRgD4Zz7MuWG9GY5oWTBuAbX1hyH7J3z`; seat bb2; key `876bcc26…`).

## Runs

From the Mac (binaries of `210d2ed`, a profile made by `init --cluster devnet` for a fresh key,
`Fs5knj6EZLoAUjMnsywPVb8jXedBgwJf9MArHY9MJ1pS`, funded from the deployer with 0.5 SOL and 20,000 test DREGG), api.kraken.com
`/0/public/Time`, `/result/unixtime`, the authenticated engine unless said. Since the split a response's buffer
creation, `Commit`, its one `Write` and `Seal` go in one v1 transaction and the seat's `Release` carries the first
`Open`.

### A stranger's self request, as `docs/BUILDING.md` gives it

`init`, the demo seat appended to the profile, then `pqtlsn-sol ask … --seat demo --seat-fee 0` (with `--yes` for the
script): request [`GBZvKRC6Mpn12GoRapJQ7x4yAAPqybpvQrDnYTnfiqnS`](https://explorer.solana.com/address/GBZvKRC6Mpn12GoRapJQ7x4yAAPqybpvQrDnYTnfiqnS?cluster=devnet), FULFILLED `1797009570`, session 58.0 s from the home
uplink to bb2, 64 s in all; settled and closed in one transaction.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 16,591 | 5,000 | legacy | [nEdoBh79…](https://explorer.solana.com/tx/nEdoBh79kyJwjhc8F3XqbSTYMe71D8mw6Pa7f2e7uYYPgAG7FR29xDvCscEfxWFm121TVaSGR6RTveupnNR2L4h?cluster=devnet) |
| system + system + commit + write + seal | 15,036 | 5,000 | v1 | [2Yk2dfSK…](https://explorer.solana.com/tx/2Yk2dfSKdga4L1hJ3irdWYLMdKBZKGSXty8ktHwnrMHoheSYEnyKyUKnfQATtdWPtUyB93eRbY2AL5nRboh1HKLx?cluster=devnet) |
| release + open | 251,453 | 5,000 | legacy | [388SJZBk…](https://explorer.solana.com/tx/388SJZBkbVMah8fJmCrbVeCf3gXKw2xn7HXTTEB7xqwczYDttAgAhodH8PwKyY9mAjPjne49RwgQBT5ehZjAbnt3?cluster=devnet) |
| settle + close_buffer + close_request | 9,841 | 5,000 | legacy | [PT8g3C2m…](https://explorer.solana.com/tx/PT8g3C2mE7JwuGVhc4gNXe86veJBWArvWHrLLxCj2XcyosahbdorTzZfDmKPhKRakjB9D6mH7AYvStTUWErxHhm?cluster=devnet) |

### A fulfilled request left unclosed, for the explorer

`ask … --seat demo --seat-fee 300 --keep`: [`AnNiipBUkMAtTAVVzCbVRSMrgEcmQ6RzRyXRnhdd6gbu`](https://explorer.solana.com/address/AnNiipBUkMAtTAVVzCbVRSMrgEcmQ6RzRyXRnhdd6gbu?cluster=devnet), FULFILLED `1797010982`,
session 39.7 s, settled (the seat's owner +300 DREGG) and **deliberately not closed**; anyone may close it after
`CLOSE_GRACE`.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,027 | 5,000 | legacy | [4Qkyz7PK…](https://explorer.solana.com/tx/4Qkyz7PKaMFCKrx5WTCVrfVz2KjNZw7C9kGdv3TPdF6cEegBTAK8EysMSKorLFPuSyUS3Fr4rToJcmznZ67NniDm?cluster=devnet) |
| system + system + commit + write + seal | 15,023 | 5,000 | v1 | [RGsbznRw…](https://explorer.solana.com/tx/RGsbznRwSXYAZWd9QG9ErnEssygvDg3KXpmdR4dcUMN8v3aDR3x1X6hTJR691rTeUX3fkB3nYKJDScfWJuQBWWX?cluster=devnet) |
| release + open | 251,391 | 5,000 | legacy | [5yhZNW9m…](https://explorer.solana.com/tx/5yhZNW9mYd9VLLeEe9f3JKXKjBsf85E5Msy995acK43iYAotnifwk7ipj7hHTRjNjaASUX5hm1RLLDXntLvdCMys?cluster=devnet) |
| settle | 12,537 | 5,000 | legacy | [3sG9uksD…](https://explorer.solana.com/tx/3sG9uksDoPmULVfKmAdjNeG58LYkiQz8LKBmqo91LxX2agTT6DbfhRZi2pJYYsd82zrydncrMMyoGjxf8KhGXwyS?cluster=devnet) |

### A pool request served by the prover

`pqtlsn-sol request create … --pool --prover-fee 2000 --seat-fee 300 --seat demo --prover 9jCYhUZS…`: request
[`4n9j9iPJWoY37QdwyGUJPp5MavrmSDeFBRSXXrLADgXN`](https://explorer.solana.com/address/4n9j9iPJWoY37QdwyGUJPp5MavrmSDeFBRSXXrLADgXN?cluster=devnet), 2,415 DREGG escrowed (2,000 + 300 + the builders' 115). The prover
claimed it on its next poll, ran the session with the bb2 seat over loopback (18.0 s), FULFILLED `1797009682`, settled
(prover +2,000, the seat's owner +300, builders +115) and closed its buffer, 21.7 s from claim to settlement; the
requester closed the request.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 28,209 | 5,000 | legacy | [5UxM7D4Q…](https://explorer.solana.com/tx/5UxM7D4QWuvx2ShKtpFgcvoKH8HLLCidqotp7dEHDfeHP82Fn7Qxu9WUzvGyr955WSgWFHJhxG3r857pRze3qAWq?cluster=devnet) |
| claim | 723 | 5,000 | legacy | [2m74ms91…](https://explorer.solana.com/tx/2m74ms91dmz7GSfDn2vpYbV65JoNjTP2fgUd5WtBiyRKSpd11ACnfAD3VYH42we5RnwTfYoRd65prVJ5Pg7zLoVr?cluster=devnet) |
| system + system + commit + write + seal | 15,046 | 5,000 | v1 | [5WQ8LfxR…](https://explorer.solana.com/tx/5WQ8LfxRnsYpuMn1n2WdgEWgxHv9Ca3PRsjXxkzCpKLzRdFBCN256zs5siFrEkGkEZABdCAE8XbZoZfKAoTPDP7G?cluster=devnet) |
| release + open | 251,432 | 5,000 | legacy | [2MJaiFuT…](https://explorer.solana.com/tx/2MJaiFuTcGfmMTJjuhnfDPHrcLPqYQxkxibGPQwqVU4Ca8yNCvJZrK1bfnWBBUZ1q4uowWCZ5RwSMtixgg8AqCSh?cluster=devnet) |
| settle | 16,609 | 5,000 | legacy | [3X8pdTwm…](https://explorer.solana.com/tx/3X8pdTwmULmKJWWeKj6ZCv2kNxLHEb3syXz2SGcgFMJHkMGTNqvQ85F6fN7UfRJwFQgkhiqx42tXnoGTVuqEwcyj?cluster=devnet) |
| close_buffer | 968 | 5,000 | legacy | [3iy2pQg6…](https://explorer.solana.com/tx/3iy2pQg6CbrKLV4rdbYyhZA7iTzSe28uSWH7QZKDeQ9o6noQ8mcc3663TQLh2dkMhbJYJtJmWb1mac9MLRAHjki2?cluster=devnet) |
| close_request | 4,814 | 5,000 | legacy | [4jtN8LmE…](https://explorer.solana.com/tx/4jtN8LmE69RNNHKchUFoWJxkpeJfE5v4ej4p4a6zAQiaaDF5a8wsxsbfrgJgrCmtwke6M51FN39A6FCYzRCbALZu?cluster=devnet) |

### A pool request under the response check, with its bond

The same with `--check tags-close`: request [`Hz68rHkzBKXEw2cuQENDQ4oRNaELvtXoE9nrz71UT9Na`](https://explorer.solana.com/address/Hz68rHkzBKXEw2cuQENDQ4oRNaELvtXoE9nrz71UT9Na?cluster=devnet). The prover's `Claim` posted the
315 DREGG bond (the seat fee and its builders' share; 6,433 CU against 723 without a bond), the session ran the check,
FULFILLED `1797009764`, settled with the bond back to the prover, buffer and request closed. The second `settle` is the
bb2 seat's own, sent after the prover's had landed: refused (`Custom(1)`, WRONG_STATE), its 5,000 lamports paid by
the seat's owner.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 22,208 | 5,000 | legacy | [64Bom2rU…](https://explorer.solana.com/tx/64Bom2rUM8N52ZJqn1h2Pk9FFFdfE3ZHGAKiGgNwX5AVi2a6Eq4XwTFbkMyM4zDvFWZ2v64jwJyqAEwJGfjz4YiW?cluster=devnet) |
| claim | 6,433 | 5,000 | legacy | [39pjxWtH…](https://explorer.solana.com/tx/39pjxWtHWhYLxmfL8MNtaVzZBQm1gWBf4QxQifDwX2JiQAJ3JTH5MiC9uNstviqoy9paFLptnrFMrCDBTR4n36L4?cluster=devnet) |
| system + system + commit + write + seal | 15,055 | 5,000 | v1 | [2TgfzVmh…](https://explorer.solana.com/tx/2TgfzVmhKBhtyU4tAmHozSQAdaJeezdwtei9SPnhZWsSS3Ki5vkSiTyAr5CGW5a3m8fZSswj7Y5hqoGPqDVNyP2k?cluster=devnet) |
| release + open | 251,436 | 5,000 | legacy | [3rsC7J7e…](https://explorer.solana.com/tx/3rsC7J7ePweiwLWFsHuodKyPMbp9UFyb7URHXxE8HmdGnYXbDomcnSAfk944HG5FQHo8bMTBvFyJpZF6hMcwysn?cluster=devnet) |
| settle | 16,653 | 5,000 | legacy | [4ortQ5zv…](https://explorer.solana.com/tx/4ortQ5zvqnP4pfKkFcrtxgKu9m7TEabLDuXvjEtFEhWCMgWaKAVaCrZWGwyRVwMr6vhE1cnq9MP1TV8VSrp7QNzG?cluster=devnet) |
| settle (failed: {"InstructionError": [1, {"Custom": 1}]}) | 2,493 | 5,000 | legacy | [4mJeFTKa…](https://explorer.solana.com/tx/4mJeFTKa2C9Lmmq7PPACpmV36DpGbviK4FZ8QRQkamayWueCL8s7xeVttiAEc4FvAtoqkULLCaPU7pncHmmn5Zxi?cluster=devnet) |
| close_buffer | 968 | 5,000 | legacy | [462kKLCT…](https://explorer.solana.com/tx/462kKLCT5oQmjRtSUwqqsUDX2gaaEtkgLuroMtLy91h3WDqWVkcPmMCEBPvLKJ4hTM3ETWuVaGPyk9UhBrjWsQ3y?cluster=devnet) |
| close_request | 4,814 | 5,000 | legacy | [BEEPU3vP…](https://explorer.solana.com/tx/BEEPU3vPh43MoWqLSgs1UG6xYY1VANz4bZsrbqoSkSkv5SEzktQuB5qNyfbqdiuEZygSygc2MkTpx4c883yQbS3?cluster=devnet) |

### A seat in a browser tab, through the relay on bb2

The seat page of `210d2ed`, served from a local build of the site (`seat/site.mjs`) in headless Chromium on the Mac,
`?chain=1&cluster=devnet`, a key of its own as the tab's wallet; the prover is the Mac's `pqtlsn-sol`, which has no
public address: both dial the relay on bb2, the tab over WebTransport. The page fragment is the one `ask` writes beside
the profile (`docs/RUNNING_A_PROVER.md`, "The relay").

- Under the **asymmetric** engine (`ask --engine asymmetric`): request `FetSAmyFt2QEtmWtZwQJEWiK3h1AGQYxKkzRDHHQyYdL`,
  FULFILLED `1797010679`, session 32.0 s; the tab sent its own `CreateSeat`, `Release` and `CloseSeat`.
- Under the **authenticated** engine (`ask`'s default, and the only one `escrow ask` ran at `210d2ed`): requests
  `4Rfs72VRew9JpYrEPHgbwYSDQoBdCiGzjbLMGKXNaspw` and `HsAX435VreqBk5UGg5DjU2p3hYbXAVYf4NU5hR4pnKHc` concluded
  **NO_ANSWER**. The tab's uplink is a home connection, and it sent 11.4 MB in the handshake phase (9.0 s),
  10.6 MB deriving the application keys (7.0 s) and 5.2 MB encrypting the request (6.5 s): api.kraken.com had sent
  its NewSessionTicket and `close_notify` before the request arrived, and the prover committed those two records,
  which carry no HTTP response (the explorer shows them). Both requests settled with the seat fee back to the
  requester. Those seats ran an authenticated engine that garbled its stages only once their inputs existed. It now
  garbles the handshake, application-key and first request stages before the `ClientHello`: through the same relay
  a tab then sends 4.4 MB in 10.2 s and 11.4 s after the ServerHello, and api.kraken.com answers (two off-chain runs,
  2026-12-11; the same tab and relay without that change: 26.1 MB in 19.1 s and 26.6 s, closed by the server).

### The escrow: a bet between two keys, one party's seat in a browser tab

`node ~/jobs/pqtlsn-devnet/scripts/escrow-devnet2.mjs`, derived from `seat/run-escrow.mjs`: party A is the Mac's key,
party B a second key (`HM8CD5KYq5KnrPz3jRA4nY3UubAWMpjWyKyfbV7rTHS1`, 0.2 SOL and 3,000 test DREGG from the deployer).
B's own seat is the seat page in a headless tab with B's key as its wallet ([`hZKKBoA7beKa3JzEu2n4GSoRk66jtQXaGrGGYiFS8kU`](https://explorer.solana.com/address/hZKKBoA7beKa3JzEu2n4GSoRk66jtQXaGrGGYiFS8kU?cluster=devnet)),
A's own seat `66ZvZKBVn3uBGWq6PoisSAtabSkwhSaimyGyWaVvGNY1` (made with `seat create`, never run), the neutral seat
bb2's. A proposed "Kraken's server clock, read after `not_before`, is at least `not_before`" (GE), 40 against 60
DREGG; B read the bet with `escrow show --url` and accepted by its terms hash. A asked through B's tab seat, through
the relay (`ask --engine asymmetric --keep`, session 35.1 s, request [`6Xb6k898BbXemACBrJ9sexwQEE8iv18WfiCso8BbnebP`](https://explorer.solana.com/address/6Xb6k898BbXemACBrJ9sexwQEE8iv18WfiCso8BbnebP?cluster=devnet),
FULFILLED) and submitted it (`escrow submit`): B's own seat said A. After the 25-slot window B settled: row 1, A paid
both stakes; B's seat earned its 300 DREGG seat fee; the bet and the request closed, the tab closed its seat. Bet
[`YtU9QMC5Zxq4BeNWzN3HQjUf9Y5GgFYxmETGqWBGyiD`](https://explorer.solana.com/address/YtU9QMC5Zxq4BeNWzN3HQjUf9Y5GgFYxmETGqWBGyiD?cluster=devnet):

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| escrow propose | 32,730 | 5,000 | legacy | [RBjaCgkm…](https://explorer.solana.com/tx/RBjaCgkmENqQ1AicwaCJLGe77PkVtQ2fUWGYn3CSv3UkySoRYuhAMU6JE686AJQpj3kcExqHL2K5Q5VXLx272Hb?cluster=devnet) |
| escrow accept | 6,751 | 5,000 | legacy | [5sUhrAzy…](https://explorer.solana.com/tx/5sUhrAzyrT6vcyPGcCv4okJ9kCJBohAVAxqaUGeYwgosgw9uK8BYb5NPBXgtDpq6NQdoeRhMWiQrdsY5jVKhErZW?cluster=devnet) |
| escrow submit | 19,291 | 5,000 | legacy | [83mzEQk9…](https://explorer.solana.com/tx/83mzEQk9jdxEBg7nVZ97CRmrGfvm58Jtw1z1ywDVxGz6Md95mWSgRPyPsk6tAYnoTVXBiAViFAnXUwaJndFBVLR?cluster=devnet) |
| escrow settle | 7,338 | 5,000 | legacy | [2sqwruwD…](https://explorer.solana.com/tx/2sqwruwDkEMPyK1Rj7W7M4QzKheeyFB9utUeMrkCQqou6g5UTPvKW4wS5j6yg7GC77q5up6Vf25jd89NFfJbMfiD?cluster=devnet) |
| escrow close | 5,907 | 5,000 | legacy | [uoVHK65x…](https://explorer.solana.com/tx/uoVHK65xgii76unBE2TdVQroVtNifvPqxgPPZqcvSSZjAHe7AD9jc5oCnYyJw6HNSuYW2SxiqEpqCVLt6FenWAR?cluster=devnet) |

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,027 | 5,000 | legacy | [29kB1Xrs…](https://explorer.solana.com/tx/29kB1XrsrjubCTHrN34hWgSqTmELuB3BGFQUU1yA7qkao1iWVDbrfSFkWTXgMVE5UqNc92MNaCxmH7CVAF5LDbMi?cluster=devnet) |
| system + system + commit + write + seal | 15,049 | 5,000 | v1 | [edqMJjmX…](https://explorer.solana.com/tx/edqMJjmXCkVGmsUqSQXD5SaPXBGU2vM8K42hUe3FhvdKvcxgQ5jyzUsTt9V4LAaiQ21a2feNMcn8UXQ9LiPmN36?cluster=devnet) |
| release + open | 251,419 | 5,000 | legacy | [3FSjsBLF…](https://explorer.solana.com/tx/3FSjsBLFfTPJcFXuVGdNBsLR3U8j9nu85qcKokCZb87p8LowVErnG9ykG3EJBMN3nZfF9o92mTBLxFLTqNakGNPw?cluster=devnet) |
| settle | 12,537 | 5,000 | legacy | [Wc8ig6Tm…](https://explorer.solana.com/tx/Wc8ig6TmHxTmYfYb6bZJPJeY4Xsn6Vj6D61DHoisQX6dYicYAy4mXiJsQDj7fSzCVegX1uY3u4HFJ4VYeDxCjpD?cluster=devnet) |
| escrow submit | 19,291 | 5,000 | legacy | [83mzEQk9…](https://explorer.solana.com/tx/83mzEQk9jdxEBg7nVZ97CRmrGfvm58Jtw1z1ywDVxGz6Md95mWSgRPyPsk6tAYnoTVXBiAViFAnXUwaJndFBVLR?cluster=devnet) |
| close_buffer + close_request | 5,632 | 5,000 | legacy | [5pHeLieT…](https://explorer.solana.com/tx/5pHeLieTgmxn14Z3dHthKug32EqYZTWEYEhP3YPeAuNNar7BaB8CWpgGmsxuTYBsJWCmZDnj7fwB8MM9go2m5YH5?cluster=devnet) |

An earlier bet, `FJz7AKU6m1WD7KvanKJ95wW4qAWfMhGBn4UwjHMhDWGp`, was accepted but its question asked under the
authenticated engine (NO_ANSWER, above), and its tab seat went with its browser: it refunds both stakes at its
expiry.

### The registry sentry and a lockfile attestation, filled and flagged by the keeper

The subject is `9JNNrMfsoYrPS7sKfH1zHfbXfm57BKiP6gqvYH5gxXWz`, a tiny program the deployer deployed on 2026-12-10
whose `Cargo.lock` pins a yanked crate (`log 0.4.10`) and one with OSV advisories (`time 0.3.36`). The deployer, its
upgrade authority, attested it: `pqtlsn-sol --keypair <deployer> lockfile attest --subject 9JNNrMfs… --lockfile
Cargo.lock --seat <bb2> --admin <deployer> --osv-sentry DfMuQqXh… --as-authority --watch-pool 2000 --watch-slots 432000`,
12 crates.io entries, 6,800 DREGG deposited (12 readings at 400, the watch pool 2,000): attestation
[`78rmrWkRuoRi5m7sbnna6BFWAjVFRUUJbzdcLHMiUrrV`](https://explorer.solana.com/address/78rmrWkRuoRi5m7sbnna6BFWAjVFRUUJbzdcLHMiUrrV?cluster=devnet). The keeper read all twelve through the bb2 seat (20 to 40 s each) and
filled them: COMPLETE. Its first `watch` round flagged `log 0.4.10` YANKED (a notarized crates.io reading, then
`Flag`).

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| system + lockfile create | 15,888 | 10,000 | legacy | [2kkJkT4i…](https://explorer.solana.com/tx/2kkJkT4im6don4wXajzi9VUR1ekamXcS1K7Y1faHTSpWSaXFEEE2dWGkJGaKvWjdWXaV1nzndkRrofuvqQL2JdCa?cluster=devnet) |
| lockfile post | 8,897 | 5,000 | legacy | [2dXRYJ2V…](https://explorer.solana.com/tx/2dXRYJ2VonpmiJDp8PyiUfz7Cv5i3r4Hj4JLYmBA45JzafeSmSFV8J9XnmbyVDxzkb7HQqUo2EmopKbRaCUudjEo?cluster=devnet) |
| lockfile seal | 6,970 | 5,000 | legacy | [3cBpGKRq…](https://explorer.solana.com/tx/3cBpGKRqzT4Uo5qPd26tbD2bMFSaaV7rADXHW9joBAfxuAt1c1qVRfSSwdB5w7h8Gyf6DrDsX6HtfSTJTViArkhJ?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [5cZcMdog…](https://explorer.solana.com/tx/5cZcMdog1WbNEUg868nbhdDKzsVsibCWbNkp5PjrFR1ubi1rM9VqXVoyfkJo2eJCWZAFqkL6AzxwFuGyVjp5NEHr?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [5UpGtL1G…](https://explorer.solana.com/tx/5UpGtL1GJQupeb2EtJLKYmu48MS43sXiCbxAA5seShGzfJrerJYQJkuaTfXeKnmYujA4gVnvvFaYdPTQor7VhnWi?cluster=devnet) |
| lockfile fill | 6,822 | 5,000 | legacy | [5w83NXQP…](https://explorer.solana.com/tx/5w83NXQPJzmbYHwd2Mk7HqPZa8rjzWExTPzmxCxsmFsf1hi95GmFBd7QpReizBm4kj6AgKVDcqrGP4MzFoftoceS?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [sRUWYBd6…](https://explorer.solana.com/tx/sRUWYBd6YoM84gPH3AXsHw99NtCY3m464G5QDb4Hi3VKvgsXsWkfdn5EfgPsTu7mB81SpbEHxcVi8LpxuzP89FW?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [uq7Je94v…](https://explorer.solana.com/tx/uq7Je94vNY4GFmDNugENpNkkgRsHyWB4YiT32PtHH19Awuq1wrYdcmJn1sNnEGyQ6Vc2r3G7GE5HqHpwne3ZCuu?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [5dBcHCKi…](https://explorer.solana.com/tx/5dBcHCKiLy2WfcjBPvEJZAp42GaVoduLz4gnsCRmhfQYJH1Dg9tMd5nTGRkkGT65FSDVz1w5pWMHN4kBARv2iHb1?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [2y7kadHz…](https://explorer.solana.com/tx/2y7kadHzzCcLMuXNtM3uZYp1Sbk4FMRLB6fvrKJa8HdoP7fRfDUrr68BNYGJKC5mdSeBJBSMAMBDt4zy2wNTUnjq?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [5Vgpwzyy…](https://explorer.solana.com/tx/5VgpwzyytFsMUpGiy4BuPkMk27vWHEpmrPYhnD5NYVoSaAQtPWnhNJcGTVdNGD4teDxzPpPmJhumPwCa1C8fc489?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [5qwKtsfN…](https://explorer.solana.com/tx/5qwKtsfNaxScr1YcKSQdzLcf1ZrSEcSrWCj8YmEXQ78cnK9SKttC76G8MR9jHN8EggxEDLMmVY5xw7bTHHvANADD?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [2svFpThz…](https://explorer.solana.com/tx/2svFpThzZNxbgwaB2wdJa6wayc3Cq9rG3D954Hai9vsYBz5N24s46HH4s1majG1PBQaWWtcWLACmuoJsXPwEcVM3?cluster=devnet) |
| lockfile fill | 6,823 | 5,000 | legacy | [4RabV96S…](https://explorer.solana.com/tx/4RabV96STndYxWL6oYkGRjbtM3c1RPHwj9K8oLR5bVTciSgFtZPWMJ59Y4HYmEUa8aDvHgMxierT4wEMAYqsxEQ8?cluster=devnet) |
| lockfile fill | 6,825 | 5,000 | legacy | [26WDzVhq…](https://explorer.solana.com/tx/26WDzVhqYiPZiJX6K6tHK3JBywPAKrWAtGK3Ayiv8M52AiusAL7UAHwgC4Hy53JcfY18Fukyf2sirojHS5dDycCa?cluster=devnet) |
| lockfile flag | 31,487 | 5,000 | legacy | [4xEx7bm9…](https://explorer.solana.com/tx/4xEx7bm9coeLF98Yen9W4WpZ1YvFPxGnpsELo7FXz5SgubJfcr8oPUaUgjStVjS3scbHp87GdaC3PVd1QmuHvs44?cluster=devnet) |
| lockfile flag | 21,600 | 5,000 | legacy | [3S9BDncZ…](https://explorer.solana.com/tx/3S9BDncZwBMrtKXCVqimL5EkQUN4hvBeTRwfYhJBkXK1uh1Bkx2TZTr1yr73G9YGu6VDed5J8hijkabfALfvbR9u?cluster=devnet) |

The advisory flag came from the keeper's first `watch` round on `13b23d5`'s binaries: before it, `lockfile watch` asked the OSV sentry to `Track` the version, which the registry sentry refuses on an OSV sentry by design (`TERMS`), so no advisory could be flagged. Then a notarized OSV reading of `time 0.3.36` (request `EmRfwcALFipamriqDSJvktJwQKrxmJysSNseDKg44eAV`, FULFILLED) and `Flag` ([3S9BDncZ…](https://explorer.solana.com/tx/3S9BDncZwBMrtKXCVqimL5EkQUN4hvBeTRwfYhJBkXK1uh1Bkx2TZTr1yr73G9YGu6VDed5J8hijkabfALfvbR9u?cluster=devnet), 21,600 CU): `lockfile status` reads YANKED `log 0.4.10` and ADVISORY `time 0.3.36` GHSA-r6v5-fh4h-64xc, both confirmed.

A crates.io reading kept for the explorer: `anyhow 1.0.93` (`sentry request`, from the keeper's profile), request
`EBedZHYvjTmXiwf5gVLRoDjHeXP73ugWJjrGRdmGGGqY`, FULFILLED, recorded under the crates.io sentry, closed.

### A feeds topic, a sponsorship, and a read with k = 2

Topic [`qXDEXwApqc94CgwXRv5HLUDhaLTDAtLU9tUfmaSq5Tx`](https://explorer.solana.com/address/qXDEXwApqc94CgwXRv5HLUDhaLTDAtLU9tUfmaSq5Tx?cluster=devnet) (`feeds topic create https://api.kraken.com/0/public/Time --pointer
/result/unixtime`), sponsorship [`5NPQTjfZeGxw3uHcjiEcJGyiJPGuAzngJF19FFbKLeJr`](https://explorer.solana.com/address/5NPQTjfZeGxw3uHcjiEcJGyiJPGuAzngJF19FFbKLeJr?cluster=devnet) of the two seats (1 DREGG a second,
at most 100 a refresh, 1,000 deposited). One `feeds keep --rounds 1` from the Mac through each seat: persvati's over
the LAN (session 31.0 s, `1797009978`, bounty 43 DREGG) and bb2's (65.2 s, `1797010054`, bounty 100). Then

```sh
pqtlsn-sol feeds read --topic qXDEXwAp… --seat HvosLijb… --seat BSd6EHqc… --k 2 --median 0 --max-spread 600 --spki 934f7519…
1797009978  (the median of 2 readings, the oldest dated 2026-12-11T17:26:18Z)
```

and the same without `--median` is refused, the two readings being 76 s apart.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| feeds sponsor | 16,627 | 5,000 | legacy | [2PMGWgkT…](https://explorer.solana.com/tx/2PMGWgkT6AupzamRGcFCDG5uZqiT92ugdeZ4ZdHReMSzkfqZtMhjNHLGs5h9AaSEr4CUcQiKAEcXtouXZouxV3JP?cluster=devnet) |
| feeds record | 14,786 | 5,000 | legacy | [5WcVAgdt…](https://explorer.solana.com/tx/5WcVAgdtyecTRx8NWhkhKuQzxPUWNoXV1cxcW3txPAJEppK6B5D7ZUm6ufRfYg61nBTjYu3uRXbVrprvthvKxtVg?cluster=devnet) |
| feeds record | 11,764 | 5,000 | legacy | [5pPCsw8i…](https://explorer.solana.com/tx/5pPCsw8iQGKwNYwoQs2u9gwNrARfSs1bX9GTXFUM5D1NuNdJVxSTH1uYq4DsRSTdKhNq8nktpexBMC6pvVeYWbAV?cluster=devnet) |

### A seat that stays silent

A seat whose owner cannot pay for its release: `seat create` from a fresh key, then all of that key's SOL sent
away, then `seat run` on the Mac. `ask --seat silent` ran its session, committed and sealed
(request `7m6CuGFzDtuBv2d2aAKchVz2gXfifrBAsCkB6CPPaheS`); every release the seat signed was refused by the cluster
(`InvalidAccountForFee`) and the prover gave up after 300 s. After the deadline `request settle` concluded it EXPIRED,
code 2 (the seat silent), and the request closed; the seat was then funded and closed by its owner, leaving the
tombstone at [`Aa4wigmJRvGZFSyyhJGQfqBNSXqSgVrEPdNtuZJ2ds7y`](https://explorer.solana.com/address/Aa4wigmJRvGZFSyyhJGQfqBNSXqSgVrEPdNtuZJ2ds7y?cluster=devnet). The explorer tells this silence from a request never
sealed by reading the request's own transactions.

### The explorer's recordings

`explorer/test/devnet-*.json` were recorded from these accounts (`EXPLORER_RECORD=1 node --test
explorer/test/page.test.mjs`, 7 passing live, 2026-12-11): the overview, the closed request `GBZvKRC6…`, the anyhow
reading `EBedZHYv…`, the crates.io sentry's artifacts (`anyhow 1.0.93`, the twelve entries, `log 0.4.10` yanked), the
pool request `4n9j9iPJ…` and the silent seat `Aa4wigmJ…`; replayed offline, 8 pass.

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

The `pqtlsn-deploy-2` lane began with the deployer at 84.794013771 SOL and 930,000 test DREGG. Closing the six old
programs returned 1.995764050 SOL (86.789747821); deploying the six new ones took 1.919229050 SOL (84.870518771), of
which 1.912890250 SOL is their rent, held while they stay deployed. At the end of these runs the deployer holds
84.157252671 SOL and 900,715 test DREGG: 0.637 SOL net, of which the funding of the Mac's requester (0.5 SOL, 20,000
DREGG), party B (0.2 SOL, 3,000 DREGG) and the silent seat's owner (0.013 SOL, 0.0096 of it sent back), and the rest the
two sentries', the attestation's and the token accounts' rent and transaction fees; the attestation took 6,800 DREGG
(4,800 paid to the keeper for its readings, 2,000 the watch pool). The keys the daemons run with are the previous
deployment's, already funded: the bb2 seat's owner holds 0.195 SOL, persvati's 0.196, the prover 0.500, the keeper 0.357.
