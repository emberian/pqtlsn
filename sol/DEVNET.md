# sol-pqtlsn on devnet

**These program ids are not stable.** The programs are upgradeable by one devnet key and are redeployed,
recycled and closed whenever the code moves (ember's ruling, 2026-12-10). Do not pin them, and do not hold
anything on devnet you expect to keep. Nothing here touches mainnet-beta; the DREGG below is a look-alike
test mint, not the real one.

Deployed and run on 2026-12-10 and 2026-12-11 by the `pqtlsn-opus-devnet`, `pqtlsn-opus-devnet-2` and `pqtlsn-deploy`
lanes, from the Mac, with the deployer key `4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP` (also the upgrade authority,
and the builders' wallet of these builds). Cluster checked before the first transaction of each session: genesis hash
`EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG` (devnet), Agave 4.5.0-rc.1, `enable_tx_v1` active.

## What is deployed

Every program runs the build of `c93de48` (the last head gated on every gate when this was written; the seat layout
`PQSLSEA2`, the table of combinations deciding at `CreateRequest`, `Seal` naming the buffer's commitment, the `CHECK`
policy with `FAULTED` and the pool prover's bond, attestation records `PQSLATT2`). Five were upgraded in place on
2026-12-11 between 06:53 and 06:55 UTC; the registry sentry's build of `c93de48` is byte for byte the one it already
ran (`66a785c`'s), so it was not upgraded. `solana program dump` of each matched the file below.

| | address | built from | SHA-256 of the `.so` | size | rent held |
|---|---|---|---|---:|---:|
| sol-pqtlsn | [`6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u`](https://explorer.solana.com/address/6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u?cluster=devnet) | `c93de48` | `6458ac4bf559d4f123a32cf5108556a2df6f066b710aad11f7dcac53db92d3a2` | 405,928 B | 1.045710075 SOL |
| example consumer | [`3NENL8B1EwVevvpdJGESUwJYZEfZytBRSSVK2XEcxFjD`](https://explorer.solana.com/address/3NENL8B1EwVevvpdJGESUwJYZEfZytBRSSVK2XEcxFjD?cluster=devnet) | `c93de48` | `c0c2fa679e71edc7f2ce9e064e6f13bfbcd1d109b0627565e99604ebd899872c` | 52,640 B | 0.135993475 SOL |
| registry sentry | [`6hQPZnJFR1kEtsKP57nxz5eFpiqvJ19TA1JNANKz4rit`](https://explorer.solana.com/address/6hQPZnJFR1kEtsKP57nxz5eFpiqvJ19TA1JNANKz4rit?cluster=devnet) | `c93de48` (= `66a785c`) | `41ed03f20f3a2b4f777701d00fe8ce370de975726a0590f1080069bdae5f532f` | 62,104 B | 0.160363275 SOL |
| escrow | [`7kn99Z3T6fQPWWtHrc764MpGcQ8Frce3HHa2VMDVXmwg`](https://explorer.solana.com/address/7kn99Z3T6fQPWWtHrc764MpGcQ8Frce3HHa2VMDVXmwg?cluster=devnet) | `c93de48` | `827024406af46b72e5e6ec28dd97e3dfebbe7d501fc1e675757d062d72737545` | 57,360 B | 0.148147475 SOL |
| lockfile attestation | [`APbAFZgjaBEi3phcrotKVZKiztaJUziCK1BqxGih6XtQ`](https://explorer.solana.com/address/APbAFZgjaBEi3phcrotKVZKiztaJUziCK1BqxGih6XtQ?cluster=devnet) | `c93de48` | `826fd761c935d6909ad915422f6c5d6ab5d372d3bda68785c8bc9c0cee61e9c4` | 90,088 B | 0.232422075 SOL |
| feeds | [`48JNUzSmeY94QRw5Sm8eXCjJfUiToLcXTRG1XNCwZ8gL`](https://explorer.solana.com/address/48JNUzSmeY94QRw5Sm8eXCjJfUiToLcXTRG1XNCwZ8gL?cluster=devnet) | `c93de48` | `6b45df9472fff1d4873f872818b5679a229e6c194d990b69cbfcbc2dd60a6f7c` | 105,896 B | 0.273127675 SOL |
| DREGG (devnet test) mint | [`BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB`](https://explorer.solana.com/address/BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB?cluster=devnet) | | Token-2022, 6 decimals, 1,000,000 supply, no mint or freeze authority, metadata pointer disabled | | |

Each `.so` was built on the Mac from a `git archive` export of the commit (`tar -x -m`), never from the shared tree:

```sh
SOL_PQTLSN_DREGG_MINT=BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB SOL_PQTLSN_BUILDER=4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP \
  cargo-build-sbf --arch v3 -- --ignore-rust-version        # in sol/program, consumer, sentry, escrow, lockfile
# and, with the same two variables, in sol/feeds/program:
PQTLSN_FEEDS_BASE_PROGRAM=6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u PQTLSN_FEEDS_GENESIS=EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG \
  cargo-build-sbf --arch v3 -- --ignore-rust-version
```

The sol-pqtlsn `.so` holds Intel's root key and not the test PKI's (`DEPLOY.md`'s check). The mainnet build of the same
commit (`DEPLOY.md`, "Mainnet", step 1, no build variables) is the same size, 405,928 B (`bcd6228a…`), and
`sol/mainnet.py so` passes it. Over this deployment's history the program went from 148,752 B (`2d81db5`) to
162,704 B at `66a785c` and to 405,928 B at `c93de48`, almost all of it the attested seat's on-chain check of Intel's
DCAP collateral.

**The feeds program is upgradeable here.** It is written to be immutable on mainnet (no admin; deployed `--final`
there, a fix is a new program id, `docs/FEEDS.md`); on devnet it is upgradeable by the deployer like the others,
because devnet ids are recycled and closed when the code moves (ember's ruling, 2026-12-10). It pins the base
program id and devnet's genesis at build time, and reads only requests of the request magic it was built with.

`cargo-build-sbf` 4.0.0, platform-tools v1.53 (rustc 1.89.0). Building twice gave the same bytes. Every client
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
| `e7836b6` | sol-pqtlsn upgraded (request layout v12 `PQSLREQC`, which settles requests of the retired layouts; the hello proves its submitter, `bc1b9da`) | [L7Egqoby…](https://explorer.solana.com/tx/L7Egqobyrcf2zJB4mrkkNq5JdTScVvx3GhybcKjJvQzkzxwEXhQEwjFMXZPmnJ3FRJwfBKj6guShpQJvJ1fhFy4?cluster=devnet) |
| `e7836b6` | consumer upgraded | [5odijQBx…](https://explorer.solana.com/tx/5odijQBxstrwynQ6mbisMoVcZBe26MyZSzMQJH8wxEd2y6grxrdMwnJciWn83NrqJ5FnU94t8a4bKH1vPgTL8sCv?cluster=devnet) |
| `e7836b6` | sentry upgraded (per-seat readings, the OSV source, retired request layouts) | [3MHjdTdW…](https://explorer.solana.com/tx/3MHjdTdWBtpr4vGzTjc9hZttwfbdGKXrP8Ye1Beqo4oFu1aRon8RJZrxDTaXrjLomQyfyW4zCyubZvHLjLUVoJJz?cluster=devnet) |
| `3adde9d` | escrow deployed (56,760 B), 147,329,775 lamports with fees, 16 s | [NHpu6466…](https://explorer.solana.com/tx/NHpu6466Y5dVAhMGSCZwDaHNwc5dmExtiJpckv4gYkWHGFhoqrb53eF67jh8L9FGRfuf3CGM8LRDSiRLJ3JjXrL?cluster=devnet) |
| `3adde9d` | lockfile attestation deployed (89,632 B), 232,135,175 lamports, 17 s | [b2MBzNz6…](https://explorer.solana.com/tx/b2MBzNz6Ky1SFGPxWfxovkHsbW3eTRgb7hEFY9T56ESecj2GJ62co8kbqRHQ1ipqjcXiPJQ92RvjzAsfKheQyHV?cluster=devnet) |
| `3adde9d` | feeds deployed (105,896 B), 274,094,975 lamports, 18 s | [5UHL14Vg…](https://explorer.solana.com/tx/5UHL14VgtLPtYkRd52FDQtauCUkUSzQ1ib84AmNkomU7dDUnk67PDG8mp1LUbj3oY76p1ouzgX7ZQeCphqJxiCY4?cluster=devnet) |
| `66a785c` | sol-pqtlsn upgraded (`CHECK`, `FAULTED`, the pool bond; `CreateRequest` tag 47) | [4p87fVmK…](https://explorer.solana.com/tx/4p87fVmKUyn9SuWnW5qYZzbneTP4Ge3QZk34br6dt3vT8sZb4SoBkgc96RvUTkcFN4z9xcpgAux8GX5aDe4LJinR?cluster=devnet) |
| `66a785c` | consumer upgraded | [3MP4ZU1q…](https://explorer.solana.com/tx/3MP4ZU1qncaMmYr32iNZnUdg6f8DgfLdAEf8WCTCCzPuTqXKuXjYmaUD6PdfxxebSzpu8VDzFxitzae4eziNX7yW?cluster=devnet) |
| `66a785c` | sentry upgraded | [2THr1RWu…](https://explorer.solana.com/tx/2THr1RWueRKNzGoBPi8y2Z3U1dfMX2eiP9sJPTGkt931eJD9gVZCKv3w1NNP3eFJ9hAYAgCA6yZKWWRs7qemnx7E?cluster=devnet) |
| `66a785c` | escrow upgraded | [4okMZ1bw…](https://explorer.solana.com/tx/4okMZ1bwRgdkAT8DmJLo5ZjvkHSVmC2WfEA1sPtdc1oohL8XxN7WqLadmXVvMX9F8N9BRtLbbfyj6uxmwkRgVJh6?cluster=devnet) |
| `66a785c` | lockfile attestation upgraded | [XD7tfwjE…](https://explorer.solana.com/tx/XD7tfwjEK851dc2nVnNyQ91Bpngxpe3ENqufbZsEKiYyHj1dWdFEAsLYPHX7xRaoE4YfGFDvtfjxSQSPRgAKreA?cluster=devnet) |
| `66a785c` | feeds upgraded (same size) | [b8meBWXS…](https://explorer.solana.com/tx/b8meBWXSLNay7XSkk1q5VJ93gVbskSwuPFXXweMGRs3XKu9dHGiPUx97KvhaoNLPK56CCpJGobMVWH4nRWEXiva?cluster=devnet) |
| `c93de48` | sol-pqtlsn upgraded (405,928 B; extended by 243,224 B first) | [2scYADZz…](https://explorer.solana.com/tx/2scYADZzGgXbcnmxBtLdWUv4tspNBGocYDrVFfgg4GzyA5dDGAdjNKhU4v1LvQA6N6v1TsMRYZEt7HDfUuUmyBD6?cluster=devnet) |
| `c93de48` | consumer upgraded (52,640 B; extended by 18,520 B) | [5MReeKoT…](https://explorer.solana.com/tx/5MReeKoTtEoEPWXyXUPNCPaA4u6AiC5yBujbrTTA4eCMbDX22fgcWL2TtAW9rtaQ33p39WFTY6aYxCr2Xj3McTgQ?cluster=devnet) |
| `c93de48` | escrow upgraded (57,360 B; extended by the minimum 10,240 B for 88 B of growth) | [5ESFLGsa…](https://explorer.solana.com/tx/5ESFLGsaeRmpktSrHmiVR4XzE8sxjMSsyzeTx5Qh1UKuTxpwJsZXFHz3FMB92SNjmtoE2yVJr3CqtZU8vL2UGi6u?cluster=devnet) |
| `c93de48` | lockfile attestation upgraded (90,088 B, 40 B smaller) | [hS6TSkGX…](https://explorer.solana.com/tx/hS6TSkGX9ieggBn1fDkuMUuRcno5HHkePi3Qz35aRhcGbiEAVyykfiySmXgZepDLSuYgBJybEshY7tJVS2qUdbm?cluster=devnet) |
| `c93de48` | feeds upgraded (same size) | [3i5o4Hq4…](https://explorer.solana.com/tx/3i5o4Hq41rjorZLmFvysvqkrxrF41YdZJcjdYei5k1B64YQj1g245MToQwQBVHKLVJSn8zPBq4yRprZF98koKsCx?cluster=devnet) |

Up to `ef21ac4`, a request layout change (`PQSLREQ9` to `PQSLREQA` at `0582ec2`, to `PQSLREQB` at `ef21ac4`) made
the new program refuse every request the old one created, so every request was settled and closed before each
upgrade. From layout v12 (`PQSLREQC`, `223bffe`) on, the program settles and closes requests of the retired layouts
(`sol/DEPLOY.md`, "Upgrading in place"): an upgrade strands no escrow, and a drain only keeps work in flight. Checked
on devnet at the `e7836b6` upgrade. Before it, `getProgramAccounts` by magic found no request of any layout on the
program, only seats (`PQSLSEA1`, one tombstone `PQSLSEAX`) and Jorts key records (`PQSLKEY1`), which carried over. One
request was then funded on purpose under `ef21ac4` (v11): [`2UXP96ptVijh1gPt3XYxT5LZfCSLpWrhSBZdpUsD76fv`](https://explorer.solana.com/address/2UXP96ptVijh1gPt3XYxT5LZfCSLpWrhSBZdpUsD76fv?cluster=devnet), a pool
request naming a prover that never claimed it, 2,415 DREGG escrowed. After the upgrade, `settle` concluded it EXPIRED
with code 5 (`EXPIRED_RETIRED_LAYOUT`) and returned all 2,415 DREGG to the requester (its account went from 980,100 to
982,515), and `close-request` closed it (`close-buffer` was refused, as it should be: an open request has no buffer).

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 24,918 | 5,000 | v1 | [hFFqqqz6dw…](https://explorer.solana.com/tx/hFFqqqz6dwinBBaz8J7tHxCapWdsBTHbYVUDwHT4YW1216mB8aomwpTbEzVtFx6NJxQk36ahjJiA3AHaVzRKo1c?cluster=devnet) |
| settle | 8,684 | 5,000 | legacy | [2RCxZcecZm…](https://explorer.solana.com/tx/2RCxZcecZmmxHeYkq86h6Hs1pkRCCxuXF2wT1wDnmb2T8JVTbakCpddBsoN3HC37YTB9qB4qoMLmNhxLCHbeDkJp?cluster=devnet) |
| close_request | 4,878 | 5,000 | legacy | [2UjzngYaYU…](https://explorer.solana.com/tx/2UjzngYaYUvYDUkhDR6hyWq5cHBGVnbHrwp77wZQTXrysV3DsAGT6Kns8fJL1rQ6xf1cjt6EySLvw1PpwGyR5NKW?cluster=devnet) |

**The upgrade to `c93de48`, and what it retired.** The request layout did not change (`PQSLREQC`); the seat layout
did: `PQSLSEA1` (289 bytes) is retired by this build and `PQSLSEA2` (369 bytes) names the seat's link key and keeps
its first Jorts key and expiry, so the account opens its own address (`DEPLOY.md`, "Upgrading in place"). Before the
upgrade the keeper and the prover daemon were stopped by their PID files (the drain: nothing more was created or
claimed), `sol/mainnet.py requests` showed one request, settled, and two were funded on purpose with `66a785c`'s
binaries, both naming the bb2 seat of that time, `Gwsa2AeV…` (`PQSLSEA1`):

- [`Ezc5BHmkUPGeLaTLUvd2CppPgsBqWrnh6ASZYDseddhY`](https://explorer.solana.com/address/Ezc5BHmkUPGeLaTLUvd2CppPgsBqWrnh6ASZYDseddhY?cluster=devnet), a self request served by that seat and left FULFILLED and
  unsettled (`pqtlsn prove --no-settle`). After the upgrade `settle` read the retired seat's owner and paid it its
  fee: its DREGG account went from 9,600 to 9,900; the buffer and the request closed.
- [`AirtRgqQjxQzRHQB88BQ8WbJLSYmLfWLyc4P7g1ccEBP`](https://explorer.solana.com/address/AirtRgqQjxQzRHQB88BQ8WbJLSYmLfWLyc4P7g1ccEBP?cluster=devnet), a pool request nobody claimed (900-slot deadline). After the
  upgrade and its deadline, `settle` concluded it EXPIRED, code 1 (uncommitted), and returned all 2,415 DREGG to the
  requester (949,470 after, from 947,055); it closed.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 23,265 | 5,000 | v1 | [5jZY6mFcKV…](https://explorer.solana.com/tx/5jZY6mFcKV2zhRJxoi7cTuUr6M4nPJQf328mGGue2qTg4eKuEESh5V89HSR74HxrNvFFxGSdyWckgJZRBXjyyxwM?cluster=devnet) |
| system + commit | 12,436 | 5,000 | legacy | [5GEAgJTiJe…](https://explorer.solana.com/tx/5GEAgJTiJeGXCgW7TyDrNBEC8q4g7nKggrfiZGZ5hKywa58UCWfFBx56pG4vHbqKf14BfpMu7eHJjxkZEoceUZYM?cluster=devnet) |
| write | 581 | 5,000 | v1 | [5NjuwiaZhu…](https://explorer.solana.com/tx/5NjuwiaZhui8wEfAuAtJEYykMiBL4ikbYBRutYsmEPzeQYohtJg8EUj4pCQZ3G3wK9QKiadMJabk5rHNsqfmpVrX?cluster=devnet) |
| seal | 2,229 | 5,000 | legacy | [3eaSDGq1s5…](https://explorer.solana.com/tx/3eaSDGq1s5nn7gwvJNcrFhVwvzMA1kYEx28rop1uQbGXGzertt5oAv5VwR4PKegg4kjGaRT6yneZfbPxS6ptCcAC?cluster=devnet) |
| release | 70,318 | 5,000 | v1 | [5UhMznRYyE…](https://explorer.solana.com/tx/5UhMznRYyE9yisTGs9Fq2PB7v7YZctqAREDZVtgLVypBtgMthAVVNHN5AfG67CgMUn81tbSHZM8XGRtSV6ebmSmm?cluster=devnet) |
| open | 181,158 | 5,000 | legacy | [3pDk1FPD9Q…](https://explorer.solana.com/tx/3pDk1FPD9QcvqFMY1wRBVcueCoYg7d5UrDYouz25ZDYqw7zPdBmuokKBhsfB6iDdGLuQzJU58ZWYHgcEDKeUPyo4?cluster=devnet) |
| settle | 12,875 | 5,000 | legacy | [66RxcNh5Re…](https://explorer.solana.com/tx/66RxcNh5ReABWKa2MPpt8S2iPpWswUiV9KAPpYD9MyX3qZ9diDocSkFvVY34mdf8zHr4PvR2vhCz7UUKoNW4QKLF?cluster=devnet) |
| close_buffer | 1,025 | 5,000 | legacy | [2QPrYfYPNL…](https://explorer.solana.com/tx/2QPrYfYPNLNLTJfR9nwkFhp443DoaGWuMFcQabb7Z9qv3ZSyAJHpxSu8tQ92wMo2w25zRhTnyn35xhqUPAFM3Z9d?cluster=devnet) |
| close_request | 4,871 | 5,000 | legacy | [giX2tXdhnw…](https://explorer.solana.com/tx/giX2tXdhnwy9djvNu4EAjYyNCoPiBQa5fSBydxpviUXZa1EdJamWUuuJ551WxBVHxT8wnwghD7HD6Ncrs5yshxg?cluster=devnet) |

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 24,947 | 5,000 | v1 | [2sNVaqX8yY…](https://explorer.solana.com/tx/2sNVaqX8yYdyaHAk2L3F6M6KfvpWxpxzuxe4m9YL3cYNGgbapWSDohAdmiondSqoFdoLLJzhgy9ApVhPxCNtzQ2W?cluster=devnet) |
| settle | 8,866 | 5,000 | legacy | [yCjjwCeRzX…](https://explorer.solana.com/tx/yCjjwCeRzXEemfoTr1n9c84RF5KYRYPCUG5fKixhGuonRifY31ae9ZD27n3EjhLcfBymmqXw8xAN2cSArDTvPDB?cluster=devnet) |
| close_request | 4,872 | 5,000 | legacy | [5x1psWpwdE…](https://explorer.solana.com/tx/5x1psWpwdELoNtafnZ31CqhsdWf3uNTnFEaAAm9CX6fwDVy7boXZzdJA6Ef5TfbD7Aaj1Ki2t7rhMiiLWfGAEyvg?cluster=devnet) |

Then both retired seats were closed by their owners ([`Gwsa2AeV…`](https://explorer.solana.com/tx/338MKUDu5Zh7GB4wzUWdR85DQF7m8RnFhDwj2rfsgssREKmhsVXM2N9j9CcxMWqnewWnDBq9ZgSRx7MHftpm2Xft?cluster=devnet),
[`Q6HXpZTe…`](https://explorer.solana.com/tx/oH6ZnTcXV4Un3shbXLQZwTZQsPk1VdiBaaTq3Gg67Dyiu99JXeccRKH9ydUamLM9o4TNLH4c9Y13WxfoUWb9qY1?cluster=devnet),
548 CU each), leaving 40-byte tombstones, and new `PQSLSEA2` seats were made at new addresses (below). Three older
`PQSLSEA1` seats of keys made for earlier runs stay on the program as they are; they can only be closed.

**Upgrading a program that grows, on devnet.** The loader there refuses an `ExtendProgram` of less than
10,240 bytes, and `solana program deploy` 4.0.2 asks for exactly the difference (128 B, then 4,088 B: "ExtendProgram
requires a minimum of 10240 additional bytes"). An upgrade also trims the program's data account to the new
ELF and returns the excess rent, so an extension made before one upgrade is gone at the next. What works:

```sh
solana program extend -ud -k DEPLOYER.json PROGRAM_ID 10240
solana program deploy -ud -k DEPLOYER.json --upgrade-authority DEPLOYER.json --no-auto-extend --program-id PROGRAM.json NEW.so
```

Send the deploy's writes the CLI's default way. With `--use-rpc` the 412 writes of the 405,928-byte program went
through api.devnet.solana.com one by one, met its rate limit and had not finished after 20 minutes (stopped; its
write buffer closed with `solana program close`, the 1.0457 SOL back); without it the same upgrade took 25 s.

## Seats and a prover that stay up

Ordinary user processes, each under `swarm-build`'s cgroup, each with a PID file. Each key was generated on its own
machine and never left it (the Solana keys with Python's `cryptography`, the seat seeds with `openssl rand -hex 32`);
each account was funded from the deployer with a small transfer. They run the binaries of `c93de48`, built on bb2
from an export (`pqtlsn` `4485b9cf…`, `pqtlsn-sol` `385f73f0…`) and copied to persvati, started after the upgrade,
and read the chain at `finalized` from `https://api.devnet.solana.com`.

| | seat account / key | owner (pays its releases) | listens on | journal and keys | stop |
|---|---|---|---|---|---|
| bb2 seat | [`DKvRkbZz5sXGv9ofkndQGs6NyywznuBZnATbmzesA7NT`](https://explorer.solana.com/address/DKvRkbZz5sXGv9ofkndQGs6NyywznuBZnATbmzesA7NT?cluster=devnet) (`PQSLSEA2`, link key `0d929f36…`) | `4L2m9w6m5QmNZv3XgRKiNKLBgNXPXQYv8pZfmeKBRwBo` | TCP `0.0.0.0:47910`, reached at `2.31.77.40:47910` | `/home/build/pqtlsn-devnet/seat/` (`mldsa2.seed`, `jorts2.seed`, release dir `rel/`) | `ssh bb2 'kill $(cat /home/build/pqtlsn-devnet/seat/daemon.pid)'` |
| persvati seat | [`CBCPd79RSkSqZyGewnEFAuUy4PaXiLqRL4qGyq9YwV1M`](https://explorer.solana.com/address/CBCPd79RSkSqZyGewnEFAuUy4PaXiLqRL4qGyq9YwV1M?cluster=devnet) (`PQSLSEA2`, link key `2eed772c…`) | `CKtGjWedZHfF2wbHYjog1eWTbWQsMwFqawmZqdnm4yRu` | TCP `192.168.50.120:47910` (home LAN only) | `/home/ember/mdpool/pqtlsn/devnet/seat/` (same names) | `ssh persvati 'kill $(cat /home/ember/mdpool/pqtlsn/devnet/seat/daemon.pid)'` |
| bb2 prover daemon | prover `9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn` | itself | nothing (dials out only; its one seat is bb2's, by TCP) | `/home/build/pqtlsn-devnet/prover/` (`work/` per request) | `ssh bb2 'kill $(cat /home/build/pqtlsn-devnet/prover/daemon.pid)'` |
| bb2 lockfile keeper | keeper [`8quHEZ44AvCGT3dHB1uYHt9reFyEBbnM5z9xsKpxxuxU`](https://explorer.solana.com/address/8quHEZ44AvCGT3dHB1uYHt9reFyEBbnM5z9xsKpxxuxU?cluster=devnet) (DREGG account `4PU3UWUY5eQp8Z3MQ1LhvMtpUdsYHrpczDE11NPyeYiK`) | itself | nothing (dials the bb2 seat at `127.0.0.1:47910`) | `/home/build/pqtlsn-devnet/keeper/` (`keeper.log`, `work/`) | `ssh bb2 'kill -- -$(cat /home/build/pqtlsn-devnet/keeper/daemon.pid)'` (the process group: the loop and a reading in flight) |

Both seats were created with `pqtlsn-sol create-seat --link-key "$(pqtlsn notary-key --seed-file mldsa2.seed)"`
from their owners' keys on their own machines (`create_seat` 13,526 CU each, legacy; expiry 10,000,000 slots out,
slot about 541,820,000). The seeds are new: a new link key is a new seat. A prover reads the link key from the
account before it dials and refuses a seat account that does not open its own address.

The keeper is a shell loop, `keeper-loop.sh`, under `swarm-build` (4 GB): `pqtlsn-registry-sentry keep-wanted` with no
`--subject`, so it reads what every OPEN attestation on the lockfile attestation program that accepts the bb2 seat
(and uses the deployer's crates.io sentry) still wants of it, with `--seat-fee 0`, one crates.io request a second at
most; then it sleeps 60 s; on its first pass and every 60th after it also runs one `watch` round against the OSV
sentry `GnGDuSViAptRGtp8PMm2W6tx6utDdur1QZ85faiBHfWW`. Its key was made on bb2 and funded from the deployer (0.5 SOL,
5,000 test DREGG). The demo pages that post attestations from a visitor's wallet name it. The two sentries' terms
name the new seats (`set-terms`, 749 CU each): the crates.io sentry (admin: the deployer) both seats, the OSV sentry
the bb2 seat, which alone serves `api.osv.dev`.

Before stopping one, check that the PID file still names it: `tr '\0' ' ' < /proc/$(cat …/daemon.pid)/cmdline`
must show `pqtlsn notary-daemon --config …/seat/daemon.json` (or `pqtlsn prover-daemon --config
…/prover/prover-daemon.json`, or `sh …/keeper/keeper-loop.sh`). Each directory has `start-seat.sh`,
`start-prover.sh` or `start-keeper.sh`, which refuses to start a second copy. Never start a second daemon on a
seat's Jorts key or restore its journal (`docs/RUNNING_A_SEAT.md`).

The seats serve `api.kraken.com`, `api.npmjs.org`, `crates.io` and `pq.cloudflareresearch.com` (bb2's also
`api.osv.dev`, for the lockfile watch), both engines, `min_seat_fee` 0, at most 2 sessions at once on bb2 and 1 on
persvati, with a 120 s phase deadline. They do not settle what they are owed themselves (no `settle_cmd`): with it,
a seat that settled a request first made the client that settles it next fail on `WRONG_STATE` (below). The prover
daemon serves pool requests naming it or no prover, for `api.kraken.com`, `api.npmjs.org` and `crates.io`, through
the bb2 seat, polling every 20 s, `min_prover_fee` 0, `max_bond` 315 DREGG (so it claims requests that demand the
response check, posting the seat's pay and its builders' share as its bond).

## Runs

### After the `c93de48` upgrade

From the Mac with `c93de48`'s binaries against the bb2 seat over TCP, api.kraken.com `/0/public/Time`, asymmetric engine
unless said. Since `c93de48` the client sends a response's buffer creation, `Commit`, its one `Write` and `Seal` in one
v1 transaction, the seat's `Release` carries the first `Open`, and `prove` settles and closes in one.

**A self request, left FULFILLED and unclosed for the explorer.** [`9ZByERGsZNUxUh2vjMGk18pvduM8JwK62ZJ3zoULqQCq`](https://explorer.solana.com/address/9ZByERGsZNUxUh2vjMGk18pvduM8JwK62ZJ3zoULqQCq?cluster=devnet):
FULFILLED (`"1796972451"`), 20.9 s wall; settled (here by the seat's own `settle`, before it was turned off) and
**deliberately not closed**; anyone may close it after `CLOSE_GRACE`.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 20,476 | 5,000 | v1 | [4iwfoMLRKb…](https://explorer.solana.com/tx/4iwfoMLRKbtUBks5yJurYfUNtKdaX5Cy3xY2EWUa8WnC23qGwL3RNJ4bgYeKu8yiijPR4pH4AHbm7yAXpJPVHZX4?cluster=devnet) |
| system + system + commit + write + seal | 15,419 | 5,000 | v1 | [4uZfwUYbqf…](https://explorer.solana.com/tx/4uZfwUYbqf8txwUcr3ugHjc8wvy8LFTUMWpDnr5eTKAu47N571jMTAQPJXYSS9gBNzVVkBvAAtbujE7GaQ4bppX6?cluster=devnet) |
| release + open | 251,014 | 5,000 | v1 | [F4MfisjXAf…](https://explorer.solana.com/tx/F4MfisjXAfRJHmEgi99cDcCCBRnkAY3EUtV3G3fyLgakZqLmxv5i3dmVHYtXgmgJsRPBnbg51q55jbq4hetRTpr?cluster=devnet) |
| settle | 12,847 | 5,000 | legacy | [2xSA3Ye5JS…](https://explorer.solana.com/tx/2xSA3Ye5JSPpE589XS2fhDxFh32h4gBedbYSQKpmBc2yf3RJ57igva3CyX832uDa3VihhPew5uXuG91X8xGwWtBQ?cluster=devnet) |

**A pool request served by the prover daemon.** [`CdJjzJSSPAVZ2PfBe6xceKjgbNeyKtxqZaajD6fdYQDX`](https://explorer.solana.com/address/CdJjzJSSPAVZ2PfBe6xceKjgbNeyKtxqZaajD6fdYQDX?cluster=devnet), naming the daemon, prover
fee 2,000 DREGG: claimed (834 CU), answered, settled and its buffer closed by the daemon; FULFILLED.

**A pool request under the response check, with the bond.** [`7Rnt8R6evuUgKhpEMPF9pgQR88UsxFcHhXPkrCbk4BFY`](https://explorer.solana.com/address/7Rnt8R6evuUgKhpEMPF9pgQR88UsxFcHhXPkrCbk4BFY?cluster=devnet),
`--check tags-close` (every response record's tag and content type checked in the computation before the commit,
and the response ending in `close_notify`): the daemon claimed it posting a 315 DREGG bond (the seat fee and its
builders' share; `Claim` 6,577 CU against 834 unchecked), answered under the check, settled (the bond back) and
closed its buffer; FULFILLED.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 20,657 | 5,000 | v1 | [3vEZa8ugCg…](https://explorer.solana.com/tx/3vEZa8ugCgDPrXTwpBSC1wnHX5JRa5S46wjaXE6iMX1B4zRjXwoD5GDH8BpqNq5yfSHAgzLsgLGDyWRgEvmNMx3i?cluster=devnet) |
| claim | 6,577 | 5,000 | legacy | [LtZVRZ4maY…](https://explorer.solana.com/tx/LtZVRZ4maYRHY5UQRxonbL13aZqbGWCzouUcCrvLPsode73McF7dFePwTcnWXJ3JE7YLVWrTedDiYxDm46aP7yW?cluster=devnet) |
| system + system + commit + write + seal | 15,475 | 5,000 | v1 | [2dE8J4WSMz…](https://explorer.solana.com/tx/2dE8J4WSMzV2CZWPAVn4Vd8Rx4RuQHdUMfV54HxCeVqyjjbJXhwMf6ymaqFmqyf7Ef4dDHUtp1g5DXdi2b3KXqvr?cluster=devnet) |
| release + open | 251,122 | 5,000 | v1 | [2eaARkgZ9H…](https://explorer.solana.com/tx/2eaARkgZ9HP29PdJntCewWRXjpyNM6KvLWLfbQsx6K5qAgVMhWLv14Sm9Ao7xhLkscGL63zqsQKeGpzsKWT7fwtR?cluster=devnet) |
| settle | 17,053 | 5,000 | legacy | [2V4wksDU3p…](https://explorer.solana.com/tx/2V4wksDU3prYZZz6hcmrCwDNhZSH5vKNwxoKxrb1vkJSXb37uSz2cUGadnSqzCSLivY5RQ1GdYum9KgCqeKugU79?cluster=devnet) |
| close_buffer | 1,025 | 5,000 | legacy | [5mG77wudQA…](https://explorer.solana.com/tx/5mG77wudQAvRnwuZgjiQbYhmW5QgMqtPPEKR1oJwPJi77PoE7z7oMsWPg6hoUbXGKW9JYbigLucYSJA1ZLNXTtYC?cluster=devnet) |

**Lamports sent to a response buffer's address before it exists.** A self request
[`9vP6aVumj9sttmKmrAygMX12GHPEMq1JFDgQWB2CEdg2`](https://explorer.solana.com/address/9vP6aVumj9sttmKmrAygMX12GHPEMq1JFDgQWB2CEdg2?cluster=devnet) was created; its buffer's address
(`create_with_seed(submitter, the request's first 16 bytes in hex, program)`) is [`7wrvgKMoiCeDG58pYTRv9Zc3Zz6mnJx2MYPMcoftY1zA`](https://explorer.solana.com/address/7wrvgKMoiCeDG58pYTRv9Zc3Zz6mnJx2MYPMcoftY1zA?cluster=devnet).
Another key (`3bDr82MYj3ftkz9dZ1L8562uoqp62hqreafG4A3qAmTR`, funded for it) sent that address the rent-exempt minimum of
an empty account, 329,600 lamports, making it an existing system account. Then `pqtlsn prove --request` committed as
usual: the client funds the buffer by a transfer and `AllocateWithSeed`s it, which an account holding lamports and no
data does not stop, and the commit, write and seal landed in one transaction; FULFILLED, settled and closed, the
buffer's lamports (the stranger's 329,600 among them) back to the submitter at `CloseBuffer`.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| system | 150 | 5,000 | legacy | [5Y1TdgX2We…](https://explorer.solana.com/tx/5Y1TdgX2We4pSVDvArfijhbTCdF4jEtnPxqKuZRcE14E4BMwDz76mVBmm6eSanZ1qoWrfpfHd1yQKG5QUZwM8rCC?cluster=devnet) |
| system + system + commit + write + seal | 15,458 | 5,000 | v1 | [511QPrSELC…](https://explorer.solana.com/tx/511QPrSELCyzPBf2o4rgrU4UQ29KBHjE4yA37uEJLX6UXiZ53i1sUdwneNeHFDJqseFhBDaT8kYXPmqdCVC7zxf6?cluster=devnet) |
| release + open | 251,401 | 5,000 | v1 | [4x2tzLDWAW…](https://explorer.solana.com/tx/4x2tzLDWAWURxLEnKSXAXz2awWkMvoFWpUNDRU58bFBueijcw7xtKeFDAoRqBrAZHGb49RyZSkADDuP7z29F5gBD?cluster=devnet) |
| settle + close_buffer + close_request | 18,446 | 5,000 | legacy | [47Dsy5peCS…](https://explorer.solana.com/tx/47Dsy5peCSgmPv29ZQHZ72F1tsMzfCHspQWXPRLFZwniKDVy4sk4UFd88gydm8nUrJh6YxVffx5LePycB9LD3Bjd?cluster=devnet) |

**The lockfile attestation, filled and flagged by the keeper.** [`HLtUfTYNSH73TBL4Uih3AiQNabALCcmDUjoTyLZhzvU5`](https://explorer.solana.com/address/HLtUfTYNSH73TBL4Uih3AiQNabALCcmDUjoTyLZhzvU5?cluster=devnet):
the devnet subject program `9JNNrMfsoYrPS7sKfH1zHfbXfm57BKiP6gqvYH5gxXWz` (568 B; pinocchio 0.12 with `log 0.4.10` and
`time 0.3.36` pinned), its 12-entry `Cargo.lock`, the bb2 seat alone (quorum 1), bounty 400 DREGG a reading, flag bounty
400, a 2,000 DREGG watch pool until slot 532,821,700, the deployer's crates.io sentry and the OSV sentry. The readings
of the retired seat did not count for it (a reading is per seat), so the keeper read all 12 again through the new seat
(`lockfile_fill` 14,179 CU each), COMPLETE in about 21 minutes, 4,800 DREGG paid; its first `watch` round then flagged
`log 0.4.10` YANKED (crates.io, 39,223 CU) and `time 0.3.36` ADVISORY `GHSA-r6v5-fh4h-64xc` (OSV, 36,736 CU).

**A feed with a sponsorship of the new seats.** The topic `9oTqKdChvBHWfU9iDUeyKqfWJgG5BXnW8ekjBeJ5Ca3r` (Kraken's
time) is unchanged; sponsorship [`QcQYqb1tDaaZrHfVknHWG55Zz15DFWh1sbtNhHbnmQv`](https://explorer.solana.com/address/QcQYqb1tDaaZrHfVknHWG55Zz15DFWh1sbtNhHbnmQv?cluster=devnet) (id 2, the bb2 and persvati seats,
rate 0.1 DREGG/s, cap 50, 1,000 DREGG). The feeds keeper (`5pr4kBcaCcUY57Qv6o3ny8RC9FiYhPE18ejM4vbZ1F5u`, from the Mac)
ran one round on each seat (`feeds_record` 13,348 and 11,873 CU, a bounty of 10.2 DREGG each); `pqtlsn-sol feeds read
--k 2 --median 0` then read both Latests: count 2, median `1796972640`. The bb2 round's `settle` failed with
`WRONG_STATE` because the seat (then running a `settle_cmd`) had settled the request a moment before; its buffer and
request were closed by hand, and the seats run without `settle_cmd` since.

**The seat page against this deployment, not yet published.** The seat page built from `161f293` (the head that
names the new bb2 seat in the demo pages; served from the Mac by `seat/bridge.mjs`, which sends the cross-origin
isolation headers) in headless Chromium, its throwaway key funded 0.02 SOL from the deployer: seven chain-ordered
sessions, each a self request of `pqtlsn prove --cluster devnet --seat <the tab's seat> --seat-direct` from the Mac
(asymmetric engine, api.kraken.com), every one FULFILLED, settled, its seat paid 300 DREGG and closed, and its receipt
valid pinned to the tab's ML-DSA-87 key: the worker in `mode=jspi` over WebRTC Direct, WebTransport and `wss://`;
`mode=sab` over WebRTC Direct and `wss://`; the default mode over WebRTC Direct; and a fact (`--fact at-least:1`) over
WebRTC Direct (sessions 26 to 92 s). The explorer read the unclosed request above in 9 RPC calls (its budget is 5 plus
one per transaction: 4), with no HTTP 429. The published site is still `66a785c`'s, whose seat page does not read
`PQSLSEA2` seats; it is republished once a head that builds only what is ready is gated.

**A stranger's request, from a fresh clone.** `docs/BUILDING.md`, "On devnet", walked from a clone of `main` at
`161f293` with a fresh key holding 0.05 SOL: as written before this deployment it failed twice: the seat it named
(`Gwsa2AeV…`) is a tombstone now ("the request's seat is not a seat"), and `pqtlsn prove` found no `pqtlsn-sol`
beside the `pqtlsn` of step 2 (they build into two target directories). With the new seat, `--cluster devnet` and
`--sol-client $S` (as the document now says): [`HDugxWT4Zzez3gg2uZkLhRYK8iM8BQdT7pSrQj1KRPqc`](https://explorer.solana.com/address/HDugxWT4Zzez3gg2uZkLhRYK8iM8BQdT7pSrQj1KRPqc?cluster=devnet) FULFILLED,
settled and closed, 73.7 s, three transactions of its own (create, commit with its write and seal, settle with both
closes), 15,000 lamports of fees, plus 767,350 lamports once for its token account. Binaries of `main` at `161f293`
against programs and a seat of `c93de48`: the hello and the wire are the same.

### After the `66a785c` upgrade

Smoke runs from the Mac with `66a785c`'s binaries against the bb2 seat, api.kraken.com `/0/public/Time`, asymmetric
engine. A self request without the response check, [`BgUUsLWyWyqVP1Y1DvbCgDHweCiXAcP1Msv7PZzBwbS6`](https://explorer.solana.com/address/BgUUsLWyWyqVP1Y1DvbCgDHweCiXAcP1Msv7PZzBwbS6?cluster=devnet): FULFILLED, 44 s
wall, online 17.0 s and 18.9 MB. The same with `--check tags-close` (every response record's tag and content type
checked in the computation before the commit, and the response ending in `close_notify`),
[`JCFrNTHUSNTnWNmyEjh8Mou1AAXCTkUTbPzTc2Hragdj`](https://explorer.solana.com/address/JCFrNTHUSNTnWNmyEjh8Mou1AAXCTkUTbPzTc2Hragdj?cluster=devnet): FULFILLED, 66.6 s wall, online 46.7 s and 33.8 MB. A pool request
naming the bb2 prover daemon with `--check tags-close`, [`4Khj8Zgs2Q7vb9qd7RQA4VkQyJjH4cf2pyjAdyZthkNq`](https://explorer.solana.com/address/4Khj8Zgs2Q7vb9qd7RQA4VkQyJjH4cf2pyjAdyZthkNq?cluster=devnet): the
daemon claimed it posting a 315 DREGG bond (`Claim` 6,580 CU, against 620 for an unchecked claim), answered, settled
(the bond back) and closed the buffer; FULFILLED. The requester closed it.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 26,451 | 5,000 | v1 | [3TmdiBC8eh…](https://explorer.solana.com/tx/3TmdiBC8eh6FJ3Kk1HiqmuAochJ6RbLbjpj3pKxEowq6pkWxbyYsJQvgehaZGYZS9XMoYgj3PU5pms3pABbC7mNq?cluster=devnet) |
| claim | 6,580 | 5,000 | legacy | [3oCyRLPL3y…](https://explorer.solana.com/tx/3oCyRLPL3yXRuHgxgGJRB4dgTqcCCiMVZ8jfhW3aFiNzydBpCVrxMxmYvdXzB3ktvHZuqEzEGR8sV7kf76tZDTFz?cluster=devnet) |
| system + commit | 12,452 | 5,000 | legacy | [2SEAGJAfxm…](https://explorer.solana.com/tx/2SEAGJAfxmaUJEeiXB6GpaKQ7q6VYQTkKpUS7y7mHofL5EDgJLD3D3MyFVFJfV7WLUkvHydApRrEAQ5Dr8P37wBW?cluster=devnet) |
| write | 581 | 5,000 | v1 | [4BAJyro6VN…](https://explorer.solana.com/tx/4BAJyro6VNYLQuTgh1baT5eFhvGSoskvSa1J3v7APN8TJfoPtZhKrgEqd3KyjHZWSd8EH5Gi9MPAmUxnSTRW4FWx?cluster=devnet) |
| seal | 2,231 | 5,000 | legacy | [JAru9SjnFk…](https://explorer.solana.com/tx/JAru9SjnFks47AgNd4zLiFA28eh3CEEVKYML2oiNSuc5oc3rd6ZCKsEt1VosqJzTmpP7tERWtgx8DT1U95tBNrw?cluster=devnet) |
| release | 70,319 | 5,000 | v1 | [2JC8ueKyUU…](https://explorer.solana.com/tx/2JC8ueKyUUNMfEvYYSiwqoxKY7TjZ63bMBphXoQSokKirMNwyBbkUevGv6ZKvm4r21MfjqWJ1QwpD9AG3a5zYVua?cluster=devnet) |
| open | 181,042 | 5,000 | legacy | [2EenaWYwbW…](https://explorer.solana.com/tx/2EenaWYwbWA5aJsS3zp5BPJbY9dVFBwZRW2BUxWjhe4XAnW2qTw36AHp9cNJT2KnijQcsRoFChJ5bVyx2Chp9qyc?cluster=devnet) |
| settle | 17,000 | 5,000 | legacy | [3eZRLQ4FfK…](https://explorer.solana.com/tx/3eZRLQ4FfK872PcquCpXH7r33CJTNueeyPrKHgR9VVMq1u37jki6hBSaxANspfMRCkSjFhHMXHx9JeJAQfYyRCyd?cluster=devnet) |
| close_buffer | 1,012 | 5,000 | legacy | [4G3qtWM8mc…](https://explorer.solana.com/tx/4G3qtWM8mcpVRHcmDvzxmYrUqLMhGZS8oWESK9nVZVLPyMzbWZbMaZSwNthEQiNdAE2WLfBtcKvGa6K8zfGa3Deo?cluster=devnet) |
| close_request | 4,876 | 5,000 | legacy | [27EJtHw4tJ…](https://explorer.solana.com/tx/27EJtHw4tJrpvXJHivyKeM7oYP5cF7KGWWJiM3ezqASBJHaeyi5fPDGPWZmbKvG48aNd9uNrzhTKHfgcWk9jfZbB?cluster=devnet) |

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 18,769 | 5,000 | v1 | [qCEWM8CCPA…](https://explorer.solana.com/tx/qCEWM8CCPAx8tkiK5wHD7BkqkxxHYgNtCkCCqtGZpGss6i1h8KUtZkhNGjrWTi15NH2U8E7DSrvWnWz2dchxpgX?cluster=devnet) |
| system + commit | 12,448 | 5,000 | legacy | [bSLM4roRud…](https://explorer.solana.com/tx/bSLM4roRudGqBZbQTEacdXJHHDW1pAPiPu8yiCwMftG9kj81bz3tAhSgUr9uDZ2KQveW1U3pVomMgykUr1FGFzj?cluster=devnet) |
| write | 581 | 5,000 | v1 | [3hpfks6WWz…](https://explorer.solana.com/tx/3hpfks6WWzxewukeGGKpqJCznqXgoo2gdxxAEYYGDpsA8gUiN98PE3EkyqLBmhaRUVBoanYMmFY87CCkjbNvTGuX?cluster=devnet) |
| seal | 2,230 | 5,000 | legacy | [64MFW7ouuc…](https://explorer.solana.com/tx/64MFW7ouucohmaznkWVLW4CwaNGGFCzqCYEE6bmRxRAiLj5zoo1yCNb51ZgNk5H6wu8Z3rsQQbPk9dSSBPQ2aA8V?cluster=devnet) |
| release | 70,320 | 5,000 | v1 | [3DmxLdXi9s…](https://explorer.solana.com/tx/3DmxLdXi9sPqyEhspavu8C7uYUJxw5YP8Dfw34zinao6ZMSiCKdk4DPKEWXbqvCyDr33h161GxcQRQGn8ZDdP1iK?cluster=devnet) |
| open | 181,127 | 5,000 | legacy | [3HcnJmAtoF…](https://explorer.solana.com/tx/3HcnJmAtoFd9dF2a9jtAYfPtAgPeDgcSgtfhyngW4Lic9JQBr4c7kNxzmT9umzWT8tZDEDEGhKZDqJgbDwdXknU1?cluster=devnet) |
| settle | 12,793 | 5,000 | legacy | [4WgYbbeGkD…](https://explorer.solana.com/tx/4WgYbbeGkD45Jdd9VRPP2fmQpqJppomA6PaMGZ6CRJsY4c9NSmWjB11mwkbGuUw8CAov7JTxHtWCzTdPMHqvaLke?cluster=devnet) |
| close_buffer | 1,012 | 5,000 | legacy | [5mdcZSje7N…](https://explorer.solana.com/tx/5mdcZSje7NFw7Fn1Cri4QDh7kXpkLRVCdRsPUSzDYP1y4P7bs4QfGGnq17kmaSaWTv2fnvtq1K5AXdC7TQJdw47m?cluster=devnet) |
| close_request | 4,875 | 5,000 | legacy | [2LK16rNVYs…](https://explorer.solana.com/tx/2LK16rNVYsAque4sTTupMXfvRQCDQE95DHULpFsUFtPDcA7k7yp71fg6QQr8sytdLfK5M4tUeEQ7Nmnct3jC3txa?cluster=devnet) |

The seat page as republished from `66a785c` (`https://emberian.github.io/pqtlsn/sol/`, the page reported
`66a785c32358207b5757d88edb3765b9d1830e88`), in headless Chromium on the Mac, the same driver as at `3adde9d` below: its
throwaway key `SAgaonDeFGcK6prsvrEyJHvNkFBeFsLPT6ggXaZovWG` (0.05 SOL from the deployer) created seat
[`4JSEms3kPfxg57RvfVniz6MXUWy482eyT9u5ZSH825Ej`](https://explorer.solana.com/address/4JSEms3kPfxg57RvfVniz6MXUWy482eyT9u5ZSH825Ej?cluster=devnet) ([61jptdYj…](https://explorer.solana.com/tx/61jptdYjusbxZjUWa1DS5QQ98uG6Zgw6bZLYsPnKKfebwi7Ee4AufwVrgimTJEtg77wp5Txa1reV6nbvsD6e5yAG?cluster=devnet),
19,298 CU), served the deployer's self request [`2G4QFMCUNwkyu4qmB9vNpPDD3Thc9WFi42bzJst5DyYR`](https://explorer.solana.com/address/2G4QFMCUNwkyu4qmB9vNpPDD3Thc9WFi42bzJst5DyYR?cluster=devnet) (FULFILLED,
`"1796947572"`, session 24.0 s), posted its release ([41ootG1c…](https://explorer.solana.com/tx/41ootG1c1tNWsos1AjVhUDnPsakgmppZBKvzG3okHHUAZDDPB6oyb8BS3nasNGZ4F37FWYyHEwsGrGs1Q3k3FEza?cluster=devnet)),
was paid 300 DREGG and closed its seat ([2Qut6gmL…](https://explorer.solana.com/tx/2Qut6gmLHPgr6YuBctP8LbRGjQJcJp6xyLD9LgVmNTTbP4Uip6UewjrWmYWx7e91X8PiZEyk14Hkb72nYUvyFKLa?cluster=devnet)); the
receipt verified pinned to the tab's ML-DSA-87 key.

### On the deployment at `3adde9d`

Run from the Mac with the binaries of `3adde9d` (`pqtlsn-sol`, `pqtlsn`, `pqtlsn-registry-sentry`), against the seats
and the prover daemon above. Every new key here was made on the Mac for its run and funded from the deployer.

**A self request on the new hello, left open for the explorer.** api.kraken.com `/0/public/Time` against the bb2 seat
over TCP: request [`JBfaGYR12t5tZHr4DCMqAgg5KjnUHFSFRUuCa9bAvTzV`](https://explorer.solana.com/address/JBfaGYR12t5tZHr4DCMqAgg5KjnUHFSFRUuCa9bAvTzV?cluster=devnet), FULFILLED (`"1796942307"`), 45.5 s wall
(preprocessing 11.0 s, online 15.0 s). It is settled and **deliberately not closed**, so the explorer can compare the
value the program stored with the one it extracts from the ledger; anyone may close it after `CLOSE_GRACE`.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 23,241 | 5,000 | v1 | [PmuXSLLToD…](https://explorer.solana.com/tx/PmuXSLLToDof5Qk46ogoRuF6k9XaLcg3XoqcaNq5kaswv37NyhxgUVySm851DxJ5CubDTP6Mbsr28SmwdQyAgZ6?cluster=devnet) |
| system + commit | 12,428 | 5,000 | legacy | [2Rrru5zHBa…](https://explorer.solana.com/tx/2Rrru5zHBaxyLKuKquCMxCghkKZueC9PmREK5tFZSwytEwPSHCs5ZNVHGk7ZL1kfy9KHBSQ513QkUYLJKM5CTXxV?cluster=devnet) |
| write | 581 | 5,000 | v1 | [2KXHevdHMd…](https://explorer.solana.com/tx/2KXHevdHMd1ewKSUZP9FPEDH9GasJPUVCUVEm8fuP3h4VLYHENsyWQuF1mRaLjUEGKq89zeGJKC76wcvATrRcSgF?cluster=devnet) |
| seal | 2,229 | 5,000 | legacy | [2toHhe3TBY…](https://explorer.solana.com/tx/2toHhe3TBYwvNbcmks8LRhSF9EghWZvHqw8ezuU4z53KjUh69jVhXpGJLfnquWufevwUbzqADHB7BLF2c4QYZtFb?cluster=devnet) |
| release | 70,319 | 5,000 | v1 | [5VNLXyYJvA…](https://explorer.solana.com/tx/5VNLXyYJvATXdpf8o7qr1FyeU742d251msf3NFdE91YnEHWaDjjhLABWzhfLMfULdLgH2NuTHbGsHuTztpKqe1tu?cluster=devnet) |
| open | 181,031 | 5,000 | legacy | [4i6kubtyhT…](https://explorer.solana.com/tx/4i6kubtyhT7a9pKSPM1KaTpw9CmhFBAjAt5tM9tP66fht91Hd7TQL4vUURxDnc4z9wJ8a32NHSx26gDHCRPxKXs2?cluster=devnet) |
| settle | 12,752 | 5,000 | legacy | [43yz3JzjUu…](https://explorer.solana.com/tx/43yz3JzjUuzW9UUd3x1RPiTwXLhNfQVoKhYGgjqM6cwonhD3wJctKJFzXZkmcAXk2DzWS7vDWKZFDPcRWJafDNsR?cluster=devnet) |

**A pool request served by the prover daemon** (the run that had failed on HTTP 429 at `f5051fe`), naming the bb2
daemon's prover, 2,415 DREGG escrowed: request [`44sUbm7Pv3oqvUCe34JdHZKtUuMk8behatYDADdHijNL`](https://explorer.solana.com/address/44sUbm7Pv3oqvUCe34JdHZKtUuMk8behatYDADdHijNL?cluster=devnet), claimed, answered,
settled and its buffer closed by the daemon, no failure logged (the daemon no longer tries `close-request`);
FULFILLED. The requester closed it.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 20,422 | 5,000 | v1 | [3wKKm9LEsX…](https://explorer.solana.com/tx/3wKKm9LEsX3jsRTv3DFZDyztY4YwyBuYauWutU27DxPJk6MeeQuwSfsko4jDoigBwg8XfTRAti5D2vEqBxm2WWAE?cluster=devnet) |
| claim | 689 | 5,000 | legacy | [5pbkNdPoSY…](https://explorer.solana.com/tx/5pbkNdPoSY2ezvGJyCa88QdnxFywGJjUfa8yyLGiadW5z21hgurtofprfHsgnKzEP171JPhojT3UCyzoSPy5hCcA?cluster=devnet) |
| system + commit | 12,434 | 5,000 | legacy | [5Zw3LgSPQ7…](https://explorer.solana.com/tx/5Zw3LgSPQ7vEWnhnLY2ap6tLyLt4vm6PCm52Muq7YpeH3oS9Pz1P5DFVsiBhR34E81G6t7FBLprzCtJH7mtrk4zD?cluster=devnet) |
| write | 581 | 5,000 | v1 | [2BsyL7VJYT…](https://explorer.solana.com/tx/2BsyL7VJYTurLaZ1ttzJddPQkvaAWL7Y6DPfVwf9ytNMf3sNuUL7DHpqzcLBSfrcsEffZQizXXyoEdwfm7GdBit7?cluster=devnet) |
| seal | 2,229 | 5,000 | legacy | [3SwALaRMY7…](https://explorer.solana.com/tx/3SwALaRMY71wNgn3Yxe9EwVFjJQsLUf4JsxePRWtUYMdYyvhnMmoVLV8aoo2ecKiMKHXtWBDURFH7LikmotkAwP3?cluster=devnet) |
| release | 70,318 | 5,000 | v1 | [42v8BTkizx…](https://explorer.solana.com/tx/42v8BTkizxtqPNyVH576Dkp6KEVSzTBXs3d1SWQCG79c5UB2wmiLw99DYHEKEAyEbdwaGkzj6ibdZzJ1HCryduha?cluster=devnet) |
| open | 181,066 | 5,000 | legacy | [o1VTVX9oEz…](https://explorer.solana.com/tx/o1VTVX9oEzT17NuYJGpKuS3KegxD5njcsuNYiszV7Q3aQwBL9eurrKervD6M6fQ5jmMQzJY2jcwiRnNXdUw7oQn?cluster=devnet) |
| settle | 16,818 | 5,000 | legacy | [H6WMkGpzgE…](https://explorer.solana.com/tx/H6WMkGpzgEDBmShdqNLxC6MyJ1tyJdmKTn4wNyLtovHb7fy9p9g56eqyHTTCYTkBmswXHmaq2ST1BMHo2Csv8eZ?cluster=devnet) |
| close_buffer | 1,012 | 5,000 | legacy | [5BfPQV7j5q…](https://explorer.solana.com/tx/5BfPQV7j5qmmGJPMCqEvS9hTVfeXdCCqSmXL9u8yWwwyRYXinnmpd3UwSqGT54Tww3ZSt8g2jZ3VfkBSiaMLJEhA?cluster=devnet) |
| close_request | 4,876 | 5,000 | legacy | [5i5vqgzSdm…](https://explorer.solana.com/tx/5i5vqgzSdm32PsYqayQHATpeRXPLGPZu1Jzs7uiooR8N4HGU7xELQBkdjX18MtmyDGiuqVZWm8UhrAWC75DJNtqX?cluster=devnet) |

**A seat in a tab of the published page.** Headless Chromium on the Mac loaded
`https://emberian.github.io/pqtlsn/sol/?chain=1&signer=throwaway&engine=asymmetric&server=api.kraken.com` (the page
reported commit `3adde9d0826c12e800c515803b1115205bf43597`; it defaults to devnet and checked the genesis). The driver
clicked "Use this signer", the deployer sent the throwaway key 0.05 SOL (no airdrop on devnet), and the tab created its
seat [`CWgukS5eAUzES9xTXVHxiyS7sgqmVwPyiiih1zPC1m2E`](https://explorer.solana.com/address/CWgukS5eAUzES9xTXVHxiyS7sgqmVwPyiiih1zPC1m2E?cluster=devnet) (owner `iv6WjNN4QmRobXDszvJZNMPSMtBQwAzArANx4AtYW1v`). The deployer's
self request [`2483k7HjTfBgHHZ3hACofczWdw5qXPw27CcHzaz9Fx7i`](https://explorer.solana.com/address/2483k7HjTfBgHHZ3hACofczWdw5qXPw27CcHzaz9Fx7i?cluster=devnet), proved by `pqtlsn notarize-2pc --notary-direct
--sol-keypair` on the Mac (asymmetric engine), was FULFILLED (`"1796943662"`), session 71.7 s; the tab posted its own
release; the receipt verified pinned to the tab's ML-DSA-87 key (`valid: true`, the chain valid under Mozilla's
roots); the seat owner was paid 300 DREGG and the tab closed its seat. The driver is the previous tab driver without
the bridge, kept outside the tree like it.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 18,946 | 5,000 | v1 | [56PEa8LNyp…](https://explorer.solana.com/tx/56PEa8LNypNVXabfdZzTLpzQKGJAteAsaGCSgQ1baTdo3eLDrhi3Z8FB96K5ya9ovtp6D8Pgi12brwRzKfqGAsUF?cluster=devnet) |
| system + commit | 12,436 | 5,000 | legacy | [ULxN16Ge8F…](https://explorer.solana.com/tx/ULxN16Ge8FnNXBo86EQ6NpNUn6avELY4pLXb3y4GRni6sPazSY1Whm3d9sYj7Rqyj3xYenNPhaTQSFZYVRTuNNB?cluster=devnet) |
| write | 581 | 5,000 | v1 | [3FBJBfz4JS…](https://explorer.solana.com/tx/3FBJBfz4JSuXa542MYUE88B8buFgGyAk6vc7pXEZTB1BerV6KhdKKDHeFfi4rqekaeP13ChSAu6cYmn3z3U3v5d7?cluster=devnet) |
| seal | 2,229 | 5,000 | legacy | [2wkJS1d3uf…](https://explorer.solana.com/tx/2wkJS1d3ufcojYgp2zykpNJpxyNpGjroqCYQGrCGUqRyzhEYNnGwH1xmnYt33iLsEqRVZmfCxkTWUGUrcGbUL3Rf?cluster=devnet) |
| release | 70,321 | 5,000 | legacy | [2CZXVfD58j…](https://explorer.solana.com/tx/2CZXVfD58j1DAMUFTN1tpgspVb2MYJFkVfsJH99b3bwPwqogJqPJLv8KLDsp6hkmG7UMjV3UG6iMXQVLMvLET6QR?cluster=devnet) |
| open | 180,930 | 5,000 | legacy | [YrHhZRRLtE…](https://explorer.solana.com/tx/YrHhZRRLtEd7beQk4utiGzMHNC2qAJBrRv2Rfo4zCzp3LQ8qAJqaw4aapcVsuiwLzW5eQHPun6eUbAsbASttbnA?cluster=devnet) |
| settle | 12,754 | 5,000 | legacy | [274kMXiyQd…](https://explorer.solana.com/tx/274kMXiyQdwZq5wtm9HvdL58BdhBx1VgcmfmLJiGiu5K9Fp6GP9L9TyU2hXRyYFdoyW3sNeWX6Ps2qdUAAjFrPZj?cluster=devnet) |
| close_buffer | 1,012 | 5,000 | legacy | [jM7WbwveJ5…](https://explorer.solana.com/tx/jM7WbwveJ5gJU8zm5ppzRyUMrVGXQfSKaBTzk44hWjT5VsAXExkAjdayr3n31GcWgCF1QKxQXijc6LnUgCx6h1G?cluster=devnet) |
| close_request | 4,876 | 5,000 | legacy | [fKAqYjhm4d…](https://explorer.solana.com/tx/fKAqYjhm4dkc1pSwLWUxhPFqet8uHmuautLC5EPWiyaQxadPKiapHyfbxGexUCexS9wmaGq7Qp7wdXtq95FtL5U?cluster=devnet) |

The tab seat's own transactions:

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_seat | 14,798 | 5,000 | legacy | [4RJ59YrXdU…](https://explorer.solana.com/tx/4RJ59YrXdU9Bgu8b6gbBuYFzXu7MHAgocHdWE9YRAoSE8SaKpznPeSbiMQD8MJn1YSoxoZNvFsSJmtETYT7J9LQQ?cluster=devnet) |
| create_request | 18,946 | 5,000 | v1 | [56PEa8LNyp…](https://explorer.solana.com/tx/56PEa8LNypNVXabfdZzTLpzQKGJAteAsaGCSgQ1baTdo3eLDrhi3Z8FB96K5ya9ovtp6D8Pgi12brwRzKfqGAsUF?cluster=devnet) |
| system + commit | 12,436 | 5,000 | legacy | [ULxN16Ge8F…](https://explorer.solana.com/tx/ULxN16Ge8FnNXBo86EQ6NpNUn6avELY4pLXb3y4GRni6sPazSY1Whm3d9sYj7Rqyj3xYenNPhaTQSFZYVRTuNNB?cluster=devnet) |
| release | 70,321 | 5,000 | legacy | [2CZXVfD58j…](https://explorer.solana.com/tx/2CZXVfD58j1DAMUFTN1tpgspVb2MYJFkVfsJH99b3bwPwqogJqPJLv8KLDsp6hkmG7UMjV3UG6iMXQVLMvLET6QR?cluster=devnet) |
| settle | 12,754 | 5,000 | legacy | [274kMXiyQd…](https://explorer.solana.com/tx/274kMXiyQdwZq5wtm9HvdL58BdhBx1VgcmfmLJiGiu5K9Fp6GP9L9TyU2hXRyYFdoyW3sNeWX6Ps2qdUAAjFrPZj?cluster=devnet) |
| close_seat | 400 | 5,000 | legacy | [2UjhrdcDkA…](https://explorer.solana.com/tx/2UjhrdcDkASLxBUDDy9NfXBSM3bLrzP25feWQNr16XZjBZN68ZQq6kwHosFZMqmfGZURJPRVNNEXCHvZKGWDwtu3?cluster=devnet) |

**The two-sided escrow, with one party's seat in a browser tab.** `seat/run-escrow.mjs`'s procedure on devnet: three
fresh keys, A (`W1FpwZjbZW5iFfvfwbo5vovmfPkQEK4tJbLZNom8AtW`, 400 DREGG), B (`2onHiVvtUxKVXWWNTpYXVhhFdbMqPWqYTGY87pf2cmGj`,
100 DREGG) and N (the neutral seat's owner). B's seat [`62kNRv4LE3DKgN77zyRfhcdd55uQ8pV3Qw4L1zCYrzYE`](https://explorer.solana.com/address/62kNRv4LE3DKgN77zyRfhcdd55uQ8pV3Qw4L1zCYrzYE?cluster=devnet) was a headless
Chromium tab of the seat page built from `3adde9d`, with B's key injected as its Wallet Standard wallet (chain
`solana:devnet`); A's and N's seats were plain accounts. A proposed bet [`6MggXhBthwcJMJDbb8dDdRHzpa3Bf8ThgERZ3wvGfqr2`](https://explorer.solana.com/address/6MggXhBthwcJMJDbb8dDdRHzpa3Bf8ThgERZ3wvGfqr2?cluster=devnet):
"Kraken's server clock, read after `not_before`, is at least `not_before`", stakes 40 (A) and 60 (B) DREGG, B's tab
as B's own seat. B accepted by the terms hash it read; A asked the question through B's seat (request
[`H6gbEtSLahkRAhWcS7wsHicZQBBc2WYmWjaLYZBtLAhj`](https://explorer.solana.com/address/H6gbEtSLahkRAhWcS7wsHicZQBBc2WYmWjaLYZBtLAhj?cluster=devnet), FULFILLED, session 28.5 s), and `escrow submit` recorded the
reading of B's own seat for A; after the 25-slot window N settled: `row 1 -> A`, A +100 DREGG. Then the bet, the
request (seat fee 300 DREGG to B) and the three seats were closed. (The driver's payout check failed though the payout
was right: on devnet A's winnings and its request escrow are one token account, unlike the local run's; the closing
steps were run by hand, and the check was fixed to measure after the request's escrow.)

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| escrow propose | 34,250 | 5,000 | legacy | [4X64FsL9Fs…](https://explorer.solana.com/tx/4X64FsL9FsQhzuDFGmcvmH11xNGQbUiLnGZoqcK4EnKxcRo7UvSabLK9y7G6gy9xEgA8FrpEbus8pWbQJStgGdMB?cluster=devnet) |
| escrow accept | 6,752 | 5,000 | legacy | [5ZZuWhPYnt…](https://explorer.solana.com/tx/5ZZuWhPYnteEpk8wtePh2fPp2hB3S8kCgeArBXvMCZKJWpLVb25x9ZbsSCw42AzGu9bqeTjNJC2RVXXEHnP9Bjgv?cluster=devnet) |
| escrow submit | 19,491 | 5,000 | legacy | [mSiNc6iPHT…](https://explorer.solana.com/tx/mSiNc6iPHT6BEdccwEXGPeNkxenUBY7ia2hG3q77DPGELjMk2ZuicDGfyAbacUkG2kkgmwp4hGVC1UMw9BkE5sp?cluster=devnet) |
| escrow settle | 7,337 | 5,000 | legacy | [4LNGRfRUnd…](https://explorer.solana.com/tx/4LNGRfRUndEs2TaeV4ApkujxaBPDGmAc9G95gVFdED3SWexQEgn1JSiZuvQRqERA3fWNA3qaCcmvbuVY2zLws8nG?cluster=devnet) |
| escrow close | 5,907 | 5,000 | legacy | [4CZUyUGEdG…](https://explorer.solana.com/tx/4CZUyUGEdGwDNszYnszmtETaAQnRbmCJxWok5nkiKtzrN7vY64wzyEU5W5KsZDsJ8MY9MuY2grma9z2Chfsf1CLH?cluster=devnet) |

The question's request:

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 24,897 | 5,000 | legacy | [5hS9DAyag8…](https://explorer.solana.com/tx/5hS9DAyag8j1F2Mm5yVyhcG1LN2b3SsrcHgzdvZQ6xdLUhCGnJN27i2H724NmDQNmKDSXTCB9Lnr2uFfFea26cLL?cluster=devnet) |
| system + commit | 12,424 | 5,000 | legacy | [3UdbAszadQ…](https://explorer.solana.com/tx/3UdbAszadQfWVvdf99pMXtoHDUzDs69YwHgfmkSUMP5ArbtGh1co9bKTNaV7KcfQHD8FaLKGRgH52eEk5Td7Vk6Q?cluster=devnet) |
| write | 581 | 5,000 | v1 | [28XZtPK9yT…](https://explorer.solana.com/tx/28XZtPK9yTH3kTWA4NWuuRs1MJURshgWvGaFaGDWaDobJhvUUQ4K5cnb6Rg5mV7bVzajWfxM7adDXHZSybE8CzKm?cluster=devnet) |
| seal | 2,228 | 5,000 | legacy | [jcw1nX4N3K…](https://explorer.solana.com/tx/jcw1nX4N3KhQTw9nenykRSP2eaFKWJq5rJxUxw3fbHAyzxBKQPqmqiHtK7iGocELcPeamuo7qJisPMTzmg9CUd3?cluster=devnet) |
| release | 70,321 | 5,000 | legacy | [3bGxQHYXS2…](https://explorer.solana.com/tx/3bGxQHYXS2N59WqgvcPapa8g4aqj52REyivqFcmtv5awtZE5ymzJ6x9FRAq3jspFWf7sT9PMNYpXVoHNxJLdMjme?cluster=devnet) |
| open | 181,006 | 5,000 | legacy | [2kZezLMDwt…](https://explorer.solana.com/tx/2kZezLMDwtm9MPWfznMirigUeExrLVYwZ4gMkN9FVNQv1E51dzHindMj1N87TQjbgKoQgqx677S22psgvBTPrLYH?cluster=devnet) |
| escrow submit | 19,491 | 5,000 | legacy | [mSiNc6iPHT…](https://explorer.solana.com/tx/mSiNc6iPHT6BEdccwEXGPeNkxenUBY7ia2hG3q77DPGELjMk2ZuicDGfyAbacUkG2kkgmwp4hGVC1UMw9BkE5sp?cluster=devnet) |
| settle | 12,758 | 5,000 | legacy | [3vWh61tNK6…](https://explorer.solana.com/tx/3vWh61tNK6qWh4xdfpeqMpB76MADpvHLYMps47Votwcx3FenkV4KjAcRZCKwH4cVsbcLNfxyegBvJ1jcKEymt1qs?cluster=devnet) |
| close_buffer | 1,012 | 5,000 | legacy | [2o7UBHNZsu…](https://explorer.solana.com/tx/2o7UBHNZsuc1gD7vHwg8dYSo2NC8LWH26D4ACRJa4Ge3Ze9dPa6r3E3DBXsvYUrufMZrg8o5etZWtggr8g7JQYgj?cluster=devnet) |
| close_request | 4,875 | 5,000 | legacy | [4MZSJrTq92…](https://explorer.solana.com/tx/4MZSJrTq92SfAayNAMxDq615Q4EUscryX7kPRkKjWE9t3WEtsomUJjrc3u3k8F4C6yP4waEEt5sJvpmvKkm4rPNH?cluster=devnet) |

**A lockfile attestation, filled by a keeper and then flagged.** The subject is a program deployed for it,
[`9JNNrMfsoYrPS7sKfH1zHfbXfm57BKiP6gqvYH5gxXWz`](https://explorer.solana.com/address/9JNNrMfsoYrPS7sKfH1zHfbXfm57BKiP6gqvYH5gxXWz?cluster=devnet) (568 B, upgrade authority the deployer, sig
[38NCynY3…](https://explorer.solana.com/tx/38NCynY3pNFbuebRxXmaEJ8ufoP9JbTpLhVHAoumxXiDSycuiiZi6CGAYDbKPFqEyLLzgCrMwpdGWXzXvEtRyvWf?cluster=devnet)): a pinocchio 0.12 entrypoint
that names `log` and `time`, so its real `Cargo.lock` holds `log 0.4.10` (yanked; pinned with `cargo update --precise`,
as a lockfile written before the yank holds it) and `time 0.3.36` (OSV lists GHSA-r6v5-fh4h-64xc): 12 crates.io
entries, one path crate. Its source is kept outside the tree. The deployer attested it `--as-authority` with the bb2
seat, quorum 1, bounty 400 DREGG, flag bounty 400 and a 2,000 DREGG watch pool for 1,000,000 slots: attestation
[`CRk2UZDbkkhuLZHokJKq9oE5Na3cLqA34UusopZYVSzW`](https://explorer.solana.com/address/CRk2UZDbkkhuLZHokJKq9oE5Na3cLqA34UusopZYVSzW?cluster=devnet) (1,682 B), 6,800 DREGG deposited. A keeper key of its own
(`GJPMHi6TNN2Kr7iTLeFFz14UbrKvp15LmpfpVStVdFM`, 8,000 DREGG) ran `keep-wanted` through the bb2 seat, one crates.io API
request per reading with the template's `User-Agent: pqtlsn/0.1`, at least 1 s apart: 12 readings FULFILLED, recorded
with their seat readings and filled, 42 to 132 s each (sessions 24 to 94 s; `open` of a crates.io document 711,367 to
976,514 CU); COMPLETE, and `verify --require-authority` verified. The keeper was paid 12 × 400 DREGG and paid 12 × 315.

The first keeper run stopped after three readings: devnet answered `getTransaction` with HTTP 429 for longer than the
clients' 40 s of retries (the Mac was also running the tab session above on the same address). One `prove`
reported a failed `seal` (request [`DYqLeySMJjzY5Jcaex7NMpHNRGDmiCgru7c3qZXhRvqi`](https://explorer.solana.com/address/DYqLeySMJjzY5Jcaex7NMpHNRGDmiCgru7c3qZXhRvqi?cluster=devnet)): the Seal had landed
(`3sk8S3dB…`), but its confirmation got 429 past the retries, so `prove` aborted the session (the
seat logged `PeerAborted` before the release), the seat never released, and after the deadline `settle` concluded
EXPIRED with code 2, the seat silent: the bb2 seat is on record as silent for a failure of the prover's RPC client.
The 315 DREGG came back and the request and its buffer were closed. The next entry's `Track` failed too, which ended
`keep-wanted` itself. A failed `Track` now costs
that entry its reading for the round, as a failed `prove` does (`sol/client/src/bin/sentry/attest.rs`). The second run,
with nothing else running, read the other nine.

Then one `watch` round (the same keeper; an OSV sentry [`GnGDuSViAptRGtp8PMm2W6tx6utDdur1QZ85faiBHfWW`](https://explorer.solana.com/address/GnGDuSViAptRGtp8PMm2W6tx6utDdur1QZ85faiBHfWW?cluster=devnet) under its own
admin key, `api.osv.dev` pinned at SPKI `876bcc26…`): 12 ordinary GETs to crates.io's sparse index and one OSV
`querybatch`; it found `log 0.4.10` yanked and `time 0.3.36` with advisories, made one notarized reading of each
(crates.io's document, request [`A9HT3sEBYv8frEmZXjYzJBfujKwD8jLNhj1rdS5KXEGK`](https://explorer.solana.com/address/A9HT3sEBYv8frEmZXjYzJBfujKwD8jLNhj1rdS5KXEGK?cluster=devnet), `open` 864,875 CU; OSV's
`POST /v1/query`, request [`8fT9H1Y32wkaa11S7M6ucZfKkuuPf3nJDMQ3S67y1yVV`](https://explorer.solana.com/address/8fT9H1Y32wkaa11S7M6ucZfKkuuPf3nJDMQ3S67y1yVV?cluster=devnet), `open` 557,437 CU, first id
GHSA-r6v5-fh4h-64xc), and flagged both: YANKED (40,674 CU) and ADVISORY (32,187 CU), each confirmed at quorum 1 and paying
400 DREGG to the keeper, the readings' requester. The attestation stayed COMPLETE; `verify` lists the two flags and
`verify --refuse-flagged` refuses: `flagged "YANKED" "log" "0.4.10"; flagged "ADVISORY" "time" "0.3.36"
"GHSA-r6v5-fh4h-64xc"`. The keeper's account: 8,000 to 8,875 DREGG.

The attestation's transactions (Create, Post, Seal, twelve Fills, two Flags):

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| system + lockfile create | 14,388 | 10,000 | legacy | [4UkUmndmUG…](https://explorer.solana.com/tx/4UkUmndmUGY2GaBB6cBsVNR2T3aoxQMoNkwpDsxLJPDiqC7PSBtByAfg6sgpjkT4HuYPUVKkbmfnDK8Ejsu8g5JR?cluster=devnet) |
| lockfile post | 8,680 | 5,000 | legacy | [3zMCqAzcCz…](https://explorer.solana.com/tx/3zMCqAzcCzCTaA9SmRCgAZtPPh2MowJtmirqcdhBrUsQ9x1QgcxwuJzXMTj2WvuqT58voLYm5naVZN784NZ5irMo?cluster=devnet) |
| lockfile seal | 6,970 | 5,000 | legacy | [3vTstg2rom…](https://explorer.solana.com/tx/3vTstg2romCJibWnJ1cUFb8JWt8RcCzwzTos4awVXDf5pBc4q2BSiuS4y3GvEuESAiLrPEKiVgdLDpARXdjT52e2?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [451tA4973s…](https://explorer.solana.com/tx/451tA4973sSZvsED9iRb6txQXE9SQHtq91HjQK4MwZjBiWELU9ZWaNT4CcgCNDRTKie2Vzmu6WERrq6DgZpPbJY8?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [tEvBaLZbs8…](https://explorer.solana.com/tx/tEvBaLZbs8rj2xV4jqH6xgxbT5K1Rmc7RL5aoNBtcUhqoroJCmJjL39BGfH57Kr21Vq56PFhZrwvAJJHo24wwHD?cluster=devnet) |
| ata + lockfile fill | 15,664 | 5,000 | legacy | [2ycaRM7Xm1…](https://explorer.solana.com/tx/2ycaRM7Xm1TPWcZZupGx2icMW4jqvDoutroFuRHmTeiqTuTnBnGZaPoKwaXKerxgAYKAZM3oorYSyW8qc2joFV1A?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [57NTA3h1hN…](https://explorer.solana.com/tx/57NTA3h1hN2pcF6dvHUywUoiX2gRv338uk53yg3jwRrtUovVL63ta6LGf2jRSYvxV1TjpAEnaPKC5moz2GGkKgG9?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [6481fTyHd8…](https://explorer.solana.com/tx/6481fTyHd8XtZ7TSEUTkUgdTnhxWgYGzfXKfD3AGXDLNVrwu1SMLww9uMLv6gANtLVJ9zohB1BWn5pWTM8HrarKY?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [2Pj4qkSW7D…](https://explorer.solana.com/tx/2Pj4qkSW7DKCwJQPvgzTph33RAkhkq5REigrPDFpoz3noBYvMF1vratcwfm1TJt36LHowth2R45VYe3tH7nt5cS3?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [om16UVneQd…](https://explorer.solana.com/tx/om16UVneQdMbi8yGMJ9vUpgNcSN2FwcLdhux5Vujy7hVtnJ4U2L3GWk6SgfTiNCv8vkPJFd5QdQbEGzQbnu9zBd?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [49WDU2sEWD…](https://explorer.solana.com/tx/49WDU2sEWDJkqUAsme8KAc2JCzP6s8Qg3mMGnvuffrKWKtz7N6CVxrbckPnM5Y6zXSC8FJQUenQc9VzVun95JnCC?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [21nbGne4mc…](https://explorer.solana.com/tx/21nbGne4mcTXLK2rpnLo8V7STsq1a72z42YmHvGDvgPn2TfVxwo7LGZVyNFED2Wuio1nsyczEPAoKFHzrzmwqQMi?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [HrUoaYhNH7…](https://explorer.solana.com/tx/HrUoaYhNH7eEvfLZHtcWLc9Xgm8LcvWEV8Ta1Pbmgi5PJBwVD1sAYBzX25PJHYgVT7hKXkfmeuL4VbCer7aveqS?cluster=devnet) |
| ata + lockfile fill | 15,665 | 5,000 | legacy | [413bYo6c3A…](https://explorer.solana.com/tx/413bYo6c3ABQqY28aXSHbQDeoMv8V3ZRh3grfxLHoSHr9E6GG4DKjkNazyE5R5UNwnv5yBkszyUZ68WHbPEzkuSf?cluster=devnet) |
| ata + lockfile fill | 15,667 | 5,000 | legacy | [62eDf5jkaH…](https://explorer.solana.com/tx/62eDf5jkaHj9S7GwqwQvLB5BtJEcQbKvz5yznjbfkFFQ8brPK47EAtiJqvfPPh2Un2nbgE3EKzAEDRmb1Efbz7mp?cluster=devnet) |
| ata + lockfile flag | 40,674 | 5,000 | legacy | [4zmkFemH6T…](https://explorer.solana.com/tx/4zmkFemH6T7rjTCLzyuLTP2aShECveCdEWtz7Jc75MvSQWzPupmF3WYuBrwVWGuRuYXK66zBqqVSvaQdnpi4DMUo?cluster=devnet) |
| ata + lockfile flag | 32,187 | 5,000 | legacy | [4xvQHh6pMs…](https://explorer.solana.com/tx/4xvQHh6pMsgNgo5naPA5Ao2prkW4w8NrJz2natMy9mubDWSFchDig2xFd8UQDbtmFhJW5FaSb9959qSUGnWMEsDV?cluster=devnet) |

The yank's reading:

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 29,196 | 5,000 | v1 | [67ZWpRzBTS…](https://explorer.solana.com/tx/67ZWpRzBTS4oiPwubL9dpkwi17gcPectp4ox3xmFXLMn8NkjKxNXAM4BvBURCzbJhWceGBMTUpYJKpe92i7kpSgi?cluster=devnet) |
| system + commit | 23,614 | 5,000 | legacy | [3nxVHMLRcq…](https://explorer.solana.com/tx/3nxVHMLRcqbwBetRLrQsfuwHvR4eohNTvHMoNu6fFzQtrT1CsbU4sNHj14rwbDEptuGcEGVwx2LMGb3eEgDnV2JZ?cluster=devnet) |
| write | 584 | 5,000 | v1 | [3FH5E5buSV…](https://explorer.solana.com/tx/3FH5E5buSVMCgSGqRf8JDG9u5gmPRJYZXsNaHrLPruWB3M517tqY1JUDMRdqZV8mygdDGZbekGMYV9FujLt3yAZA?cluster=devnet) |
| seal | 3,216 | 5,000 | legacy | [35mLqhVXye…](https://explorer.solana.com/tx/35mLqhVXye54hcK1eevPb3PieVq6uNRCWuYAHjAQB4qFh1Z87ivR67JkU2sWfUFtPJX9zgmX8FMq44fWyjnW6RLc?cluster=devnet) |
| release | 70,854 | 5,000 | v1 | [3SsuAnSTfj…](https://explorer.solana.com/tx/3SsuAnSTfjDnhs3GFTPCrtJUXLMsfwp2khwrNBkdX99uZn9ifiqVd7czsreZKAKHxMMvQHvv7nQGeoG9JRkP2iV7?cluster=devnet) |
| open | 864,875 | 5,000 | legacy | [61GNbTQYc5…](https://explorer.solana.com/tx/61GNbTQYc5Qr6k2AyjXKVGNJMHt8hYj5m9DBg5dj6r45ZrAeZC9htVghA2smHeB5uMyoQxbAtu7fsEm9ZKyKeLJV?cluster=devnet) |
| sentry record | 18,112 | 5,000 | legacy | [FknzG45Kcg…](https://explorer.solana.com/tx/FknzG45KcgGXGFDKk2dNv2X6yqBw43YpPetEWyEZ4JPCnUqwXVbM3ShnvmJbd9fWJUAVNdg3qd37nhQxbxLo6tA?cluster=devnet) |
| ata + lockfile flag | 40,674 | 5,000 | legacy | [4zmkFemH6T…](https://explorer.solana.com/tx/4zmkFemH6T7rjTCLzyuLTP2aShECveCdEWtz7Jc75MvSQWzPupmF3WYuBrwVWGuRuYXK66zBqqVSvaQdnpi4DMUo?cluster=devnet) |
| settle | 12,786 | 5,000 | legacy | [48GZN2wQSz…](https://explorer.solana.com/tx/48GZN2wQSzuwyfqyRh6cCEkZAvHKDwi5XbqQ6UEQpPAP9o8vnoDc6m73ST1cCV64XVR8CL7oJyHfx86nMUHjw48w?cluster=devnet) |
| close_buffer | 1,012 | 5,000 | legacy | [5yjSNXyMaX…](https://explorer.solana.com/tx/5yjSNXyMaXrzcRErULttCob55xLNT5rhV9W3dfTRm67cZiMsj3UeEeyoigXV4SmE9uJCTLe9YKcdqihHi9SxcEd6?cluster=devnet) |
| close_request | 4,889 | 5,000 | legacy | [5tE7LRReFZ…](https://explorer.solana.com/tx/5tE7LRReFZ3iC1AmYjyk9AR4KHYYcmgJyX1ttNm5Lf8TkbfH6K6AXMT1iXrR9j7oJPttmjmigGheZYfm5RnWTUrc?cluster=devnet) |

The advisory's reading:

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 23,423 | 5,000 | legacy | [2s3ij5KuA5…](https://explorer.solana.com/tx/2s3ij5KuA5S3BiUcvF4YA6vv9BNhCYHYPh5MRzdK4r1eUgF1zsim5TsXsVv77L6chjoSAuyQDTQM1v3UHEsocpGi?cluster=devnet) |
| system + commit | 33,622 | 5,000 | legacy | [3L7pErckPX…](https://explorer.solana.com/tx/3L7pErckPXFRfVmLm1TkfW8UuF7FhZAv9Tc3LAnFv9jTR9zCD8UABVrS9qCfSb9x4xExHpucp12EHuCxMPLT2T1q?cluster=devnet) |
| write | 586 | 5,000 | v1 | [5zm9ffL85F…](https://explorer.solana.com/tx/5zm9ffL85F7ppUqFRLbEaMBmTh2z93ZXmcSUVAsTDpGzZ1DFYhX2h1a7CZsUifew81iEi48DEEYkLzyiF3VeH2mZ?cluster=devnet) |
| write | 581 | 5,000 | v1 | [37JExmkuWy…](https://explorer.solana.com/tx/37JExmkuWySXCgCph4cw5Kqr6cZSmSgxe3iqoSpY5wmcPo2JPs4AEXNQRySYjcPVgmRk17VCUzPUbS38YgzcEs9L?cluster=devnet) |
| seal | 4,050 | 5,000 | legacy | [5Dow7EZ5n5…](https://explorer.solana.com/tx/5Dow7EZ5n5vixfpvgZUmGDrXm1oxAa1KmadSWAfY2xW3wJmgs6uinFx9k2Boj3cyXccQsCA4tek4j5WBnfx8UHHc?cluster=devnet) |
| release | 70,317 | 5,000 | v1 | [iQ4AMgDJ5E…](https://explorer.solana.com/tx/iQ4AMgDJ5EhmV6U4pxsGASHKKWDg37xnMvp8SNafXaqPrx9ousJSUzND2Ky6a5vE6sSETSTLVU5iarUHJK3mvci?cluster=devnet) |
| open | 557,437 | 5,000 | legacy | [PLeY9p6mqh…](https://explorer.solana.com/tx/PLeY9p6mqhcBSohrc3jQjtNJfb6hmwxSMPENjTt41NY6cewFECNRAE8XZ37LN2uA2wy4E7bkXxDuEtRcR1x2G9C?cluster=devnet) |
| ata + lockfile flag | 32,187 | 5,000 | legacy | [4xvQHh6pMs…](https://explorer.solana.com/tx/4xvQHh6pMsgNgo5naPA5Ao2prkW4w8NrJz2natMy9mubDWSFchDig2xFd8UQDbtmFhJW5FaSb9959qSUGnWMEsDV?cluster=devnet) |
| settle | 12,758 | 5,000 | legacy | [4o4qJj2zKi…](https://explorer.solana.com/tx/4o4qJj2zKieaWo95nqgMAECTgR5GuzxYHgYi5P99G7GYvQU89AoroE8wHRD4P8tDfyjhvHNaaJH87fEGUaZ9gHVU?cluster=devnet) |
| close_buffer | 1,012 | 5,000 | legacy | [d6jqicLgnC…](https://explorer.solana.com/tx/d6jqicLgnCbGMruFafpxKZDV5GuXHTmSGfgdDhc8ysPUqTei4TfW3abs4zPFebuJc8UndtBvUbjkPRvEdwevEiN?cluster=devnet) |
| close_request | 4,875 | 5,000 | legacy | [5xt2dYhEQH…](https://explorer.solana.com/tx/5xt2dYhEQHWhjdMty3eH1vW5iXQkhtuNBtsxiBK3haZgv9doF2cvN2QEMmn4ZR5CnGRU54dzE4TyHkuWF1Pe2dSV?cluster=devnet) |

**A feeds topic, a sponsorship, a keeper and a read with k = 2.** The deployer created topic
[`9oTqKdChvBHWfU9iDUeyKqfWJgG5BXnW8ekjBeJ5Ca3r`](https://explorer.solana.com/address/9oTqKdChvBHWfU9iDUeyKqfWJgG5BXnW8ekjBeJ5Ca3r?cluster=devnet) (api.kraken.com `/0/public/Time`, `/result/unixtime`, number) and
sponsorship [`9jPYdgZdjZChomM4KXjDGvzhj7iz64DbgoC4iXqqNoce`](https://explorer.solana.com/address/9jPYdgZdjZChomM4KXjDGvzhj7iz64DbgoC4iXqqNoce?cluster=devnet) (seats bb2 and persvati, 0.1 DREGG a second up to 50 a
reading, 1,000 DREGG). A keeper key of its own (`5pr4kBcaCcUY57Qv6o3ny8RC9FiYhPE18ejM4vbZ1F5u`, 2,000 DREGG) ran one
`feeds keep` round through each seat: requests [`5mUskG1QBo9g7dh4RUMSKCU51Y3Sveh1sYVQfWMjtK6K`](https://explorer.solana.com/address/5mUskG1QBo9g7dh4RUMSKCU51Y3Sveh1sYVQfWMjtK6K?cluster=devnet) (bb2, value
`1796944826`, session 26.5 s) and [`6GZUrRXaSfamSStP9hqJXPQeaTbdCLBrDnnhPVuuChwH`](https://explorer.solana.com/address/6GZUrRXaSfamSStP9hqJXPQeaTbdCLBrDnnhPVuuChwH?cluster=devnet) (persvati over the LAN, `1796944868`,
33.5 s), each FULFILLED, recorded as that seat's Latest (`Record` 11,851 and 11,876 CU) with a 50 DREGG bounty to the
keeper (2,000 to 1,470 DREGG: 2 × 315 paid, 2 × 50 earned). `feeds read --k 2 --median 0` through two endpoints on
distinct hosts, `api.devnet.solana.com` and `solana-devnet.gateway.tatum.io`: both Latests found, count 2, median
`1796944826`.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| feeds create_topic | 5,479 | 5,000 | legacy | [3wef8FrhzY…](https://explorer.solana.com/tx/3wef8FrhzYKeCpVjhZWbZ9xYnB3ekbiyUipXwm6FE7Xn8DsEytfEAAY2Mbeshv3nBRxdst3kQHDQQ98nVqsRn7BW?cluster=devnet) |
| feeds sponsor | 18,125 | 5,000 | legacy | [3N9n6b5cxX…](https://explorer.solana.com/tx/3N9n6b5cxXWWQUfYFJwBbwbZD9ZZYJqQAa2JT8DbjsQS2n4x9G9kgDN1rGb8eAbf8nfEN2MtdJNH1Dy8S2Xx7584?cluster=devnet) |
| feeds record | 11,851 | 5,000 | legacy | [2TQehSoZ1B…](https://explorer.solana.com/tx/2TQehSoZ1BnkASDWRaejmXDvhQpbG3xyqm9WYgdCtS5uBb53eBDqvQRZXWmBaLWxCRjwRzUxfuMhFDSqy3MhjnWQ?cluster=devnet) |
| feeds record | 11,876 | 5,000 | legacy | [3jccFgukud…](https://explorer.solana.com/tx/3jccFgukuddiHoQwTS3NHzr68cEHo5iejXALSzxTGVeTejEFH2iqhPvvZAUwjjsD7n1Xqf9cBQ58grsP9TtKbGAP?cluster=devnet) |

### On `ef21ac4`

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
- **TLS to the RPC.** The seats speak TLS to their RPC with pqtlsn's own client, which offers only
  X25519MLKEM768 and ChaCha20-Poly1305. Of the keyless public devnet endpoints tried, `api.devnet.solana.com` answers
  it (`solana-devnet.api.onfinality.io/public` refuses the handshake; ankr, drpc and helius want an API key), so the
  seats and daemons here read that one endpoint.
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

The second lane (`pqtlsn-opus-devnet-2`) took the deployer from 88.602639146 to 87.008199046 SOL: the
three new programs' rent (0.651 SOL, held), the three upgrades' growth (0.022 SOL), the lockfile subject program
(0.005 SOL), funding of the escrow's three keys (0.11 SOL), the tab key (0.05), the lockfile keeper (0.4), the OSV
sentry's admin (0.03) and the feeds keeper (0.3), and the rest in rent of accounts still open (the attestation, the
topic, the sponsorship, the explorer's request, token accounts) and transaction fees. The deployer's test DREGG went from
984,815 to 961,570: it funded the escrow's keys (500), the two keepers (10,000), the attestation (6,800) and
the sponsorship (1,000), and paid its own requests' fees.

The `pqtlsn-deploy` lane (the upgrade to `c93de48`, 2026-12-11) took the deployer from 85.830928646 to 84.794013771
SOL: 1.037 SOL, of which the programs' growth (0.680 SOL, held: sol-pqtlsn 243,224 B, the consumer 18,520 B, the escrow's
10,240-byte minimum), the seven tab keys (0.02 SOL each) and the stranger's key (0.05), the griefing key (0.01), the
requests' rent still open and transaction fees. Its test DREGG went from 949,770 to 930,000: the attestation (6,800
deposited, 4,800 of it paid to the keeper), the sponsorship (1,000) and the seat fees of its requests (300 each to the
seats that served them).
