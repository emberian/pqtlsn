# sol-pqtlsn on devnet

**These program ids are not stable.** The programs are upgradeable by one devnet key and are redeployed,
recycled and closed whenever the code moves (ember's ruling, 2026-12-10). Do not pin them, and do not hold
anything on devnet you expect to keep. Nothing here touches mainnet-beta; the DREGG below is a look-alike
test mint, not the real one.

Deployed on 2026-12-13 with the deployer key `4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP`
(also the upgrade authority, and the builders' wallet of these builds). Cluster checked before the first
transaction: genesis hash `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG` (devnet).

## What is deployed

Every program is the build of `4b7a520` (`CONFIG_VERSION = 16`, requests `PQSLREQF` with a declared suite, seats `PQSLSEA3` with Jorts keys
of height 16, attestation records `PQSLATT4`, the consumer `PQSLCONA`, the registry sentry `PQRSNTR4`, lockfile
attestations `PQLKATT6`, feeds sponsorships `PQFSPN04`, conditional payments `PQESPAY1`), deployed fresh at these ids
on 2026-12-13 between 03:01 and 03:04 UTC. `solana program dump` of each matched the file below.

| | address | built from | SHA-256 of the `.so` | size | rent held |
|---|---|---|---|---:|---:|
| sol-pqtlsn | [`FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb`](https://explorer.solana.com/address/FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb?cluster=devnet) | `4b7a520` | `6b4de30e24670af4beb17c1c5aaac8af03513c521d6970f8336ad2e51ac76cc3` | 425,152 B | 1.095211875 SOL |
| example consumer | [`F2CWb17RGdiMa4DTZxk7LbbNwBh9Zjhza6fMWzXcCsib`](https://explorer.solana.com/address/F2CWb17RGdiMa4DTZxk7LbbNwBh9Zjhza6fMWzXcCsib?cluster=devnet) | `4b7a520` | `e6e692b3ce43e93aa58aa7323f778f65609f8729afe7349a9d2814217a6995c3` | 56,328 B | 0.145490075 SOL |
| registry sentry | [`9Lr7roZLtrFMox8ryiiAb8Zm9VQdgejm9E76hBgGQq1P`](https://explorer.solana.com/address/9Lr7roZLtrFMox8ryiiAb8Zm9VQdgejm9E76hBgGQq1P?cluster=devnet) | `4b7a520` | `c202b879a2d32d338ecef9cdb604b4e40a47be3efe70c4fbc01626aa036adac4` | 75,752 B | 0.195506875 SOL |
| conditional payments (escrow) | [`33xxZQhFCBv5EnBXLndKUkwqqBp2dHAtTcQK7nt3wTgT`](https://explorer.solana.com/address/33xxZQhFCBv5EnBXLndKUkwqqBp2dHAtTcQK7nt3wTgT?cluster=devnet) | `4b7a520` | `2d1f9a466044b99ac56b4c74692a2cf82d29ddaf1ae6ceff21e9fd48e5abb6bd` | 67,264 B | 0.173650275 SOL |
| lockfile attestation | [`3APsKsVfativarp96qeeGXC9GBB9A72pJfcVNQgXSnYX`](https://explorer.solana.com/address/3APsKsVfativarp96qeeGXC9GBB9A72pJfcVNQgXSnYX?cluster=devnet) | `4b7a520` | `58ccd8573ac98e6bf4e2e448f5e6441ace480a2eb372f6e273d9c6a5c1a1f4b9` | 134,936 B | 0.347905675 SOL |
| feeds | [`EcXhGRQNn24QzLj7tNti3jnps5S1x3pqB7bAeDTQY9zV`](https://explorer.solana.com/address/EcXhGRQNn24QzLj7tNti3jnps5S1x3pqB7bAeDTQY9zV?cluster=devnet) | `4b7a520` | `aeb728046adb79e27f58d33e71aab6cd68ec72c2cae56164ebbb1a21c291b0bd` | 124,784 B | 0.321764275 SOL |
| DREGG (devnet test) mint | [`3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca`](https://explorer.solana.com/address/3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca?cluster=devnet) | | Token-2022, 6 decimals, mint authority held by the drip `FZ48JBFSQAnvpnmsinS2AHbDd8VjEZT4rDrpMsqVzexG`, no freeze authority, metadata pointer and update authority disabled | | |

| program | deployed by | transaction |
|---|---|---|
| sol-pqtlsn | `solana program deploy` | [4GeGbhYz…](https://explorer.solana.com/tx/4GeGbhYzPt3E8pPHdN8gurfbBYtoxsmS9kMcbnfEyQJkWRVtBjC72WDEk3gAJjioinyJh2PV89Z3D4T9yMzMWzRh?cluster=devnet) |
| example consumer | the same | [3QQ6vmAU…](https://explorer.solana.com/tx/3QQ6vmAUbNkCRkGDfzYy8JU41iNEMCh2kqV7q4WB361NnxE33tqa9bMjVNVGMm7hwDMeHpbjFevKSbmiGPVQoexz?cluster=devnet) |
| registry sentry | the same | [4qi7M6Wv…](https://explorer.solana.com/tx/4qi7M6WvPvCfZMmgEaF8Xqrq7qzmVKmeEaFSYdJLr4HgG4xpwwsqpWGywnbt512xcZcTLQJ9mWbwYTt46n7RrH5y?cluster=devnet) |
| conditional payments (escrow) | the same | [5RzdpoUp…](https://explorer.solana.com/tx/5RzdpoUpMnrJLQCJS6xfPjiZDEfVVywLP87a1iYf2iagQeLf9NCWfon2bbbsFnyHr2A2mg7kGWncWtbYviAHMpkq?cluster=devnet) |
| lockfile attestation | the same | [2YxX6ZpP…](https://explorer.solana.com/tx/2YxX6ZpPtEY94Rm2xFb2HicjswJnAPdPhtwnrA8LASmHBgM1HGM5puJoDt7b75TzXDq2ziPPDgU51rV8at36GsNF?cluster=devnet) |
| feeds | the same | [5Q61BK5v…](https://explorer.solana.com/tx/5Q61BK5vAmPEE7rPXGZvEHkUw72dP8eUXMKpXZnh2Dd1FY9WA7bnKDmwCEfVAWEhG5iuyK7kt3kKMdmcy2t36CLe?cluster=devnet) |

Each `.so` was built on bb2 (Debian, x86_64) from a `git archive` export of the commit, never from a working tree,
at one fixed path (`/home/build/pqtlsn-lanes/deploy2/src`) so builds of two commits compare byte for byte, with
Agave v4.0.2's `cargo-build-sbf` (the release and SHA-256 CI pins; platform-tools v1.53, rustc 1.89.0):

```sh
export SOL_PQTLSN_DREGG_MINT=3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca SOL_PQTLSN_BUILDER=4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP
export SOL_PQTLSN_BASE_PROGRAM=FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb   # the apps' base program; from the
                                                                           # commit that names it, its default
for d in program consumer sentry escrow lockfile feeds/program; do
  (cd sol/$d && cargo-build-sbf --arch v3 --sbf-out-dir OUT -- --ignore-rust-version --locked); done
```

The sol-pqtlsn `.so` holds Intel's root key and not the test PKI's (`DEPLOY.md`'s check). Every client takes the
mint, the builders' wallet and the programs from its profile: `pqtlsn-sol init --cluster devnet` writes these.

The deployment before this one (2026-12-12, built from `1b44a7f` / `2e16c1d`) ran at other ids; its seats were retired
and its six programs were closed on 2026-12-13 at 02:55 UTC (2.279529050 SOL of rent back to the deployer) and what they
owned is gone with them: sol-pqtlsn `aQTLjz5u…`, the consumer `2X7qsd4i…`, the registry sentry `BNuR1tR3…`, the escrow
`FGJnZE8L…`, the lockfile attestation `sqGC5NFS…`, the feeds `Ci2pzq77…`.

## Seats, a prover, a keeper and a relay that stay up

Each was set up as `docs/RUNNING_A_SEAT.md` and `docs/RUNNING_A_PROVER.md` give it: `pqtlsn-sol init --cluster devnet
--keypair <its key>`, then `seat create` / `seat run`, `prover run` or `relay`, with the binaries of `4b7a520` (built
from an export, `pqtlsn` `741eec76…`, `pqtlsn-sol` `93391efa…`, static musl `pqtlsn-sol` `4d6fcec1…`, copied to `hbox`
and `persvati`). Each local daemon runs detached with a PID file; each directory's `start.sh` refuses to start a second
copy, and reads the binary directory from the file `bin` beside it. The Solana keys are the previous deployment's; the
non-TEE seat seeds are new, made by `seat create` (a height-16 Jorts key).

The earlier `bb2` seat [`2YTP2FDVgDVo3pigKxkcu7KUjda1WqkrioXL1N8apwCs`](https://explorer.solana.com/address/2YTP2FDVgDVo3pigKxkcu7KUjda1WqkrioXL1N8apwCs?cluster=devnet) (`2.31.77.40:47910`) was stopped and retired on-chain on 2026-12-13 ([`gUozvw45…`](https://explorer.solana.com/tx/gUozvw45yWgWhSoE3hYhXucWh1N6tYsEZ8vUuP6gLwSnJh9rUDoQnU3BzYq6a5RNrNzc55dQApzTToxhV12P277?cluster=devnet)) when the prover, keeper, and drip daemons were evacuated off `bb2` onto `hbox` (`/tank/pqtlsn/devnet5/`).

| | account | key (pays, is paid) | reached at | directory | stop |
|---|---|---|---|---|---|
| GCP attested seat (TDX, `pqtlsn-seat`) | [`H5NAcYMNaEGNAsjjM5TMKVfrkZwreSu4tcSnuDf6bE5o`](https://explorer.solana.com/address/H5NAcYMNaEGNAsjjM5TMKVfrkZwreSu4tcSnuDf6bE5o?cluster=devnet) (link key Keccak `9a09af43…`, image `09be30c9…`) | owner `5Kiu1Zv6KgLQ1jJn6cvAb292h23tz2WX3GZ4VyX67K8B`, payer `FJiPwk7h7W2jvucjHaGQXg69Gus3N7G6yZeCPohJAja9` | TCP `35.208.78.86:47910` (public reserved IP) | Google Cloud, us-central1-b (below) | `gcloud compute instances delete pqtlsn-seat --zone us-central1-b` |
| persvati seat | [`DHqPouMbvRGCRBxnqp6yAJTqrz4hoWbxZGpbkvvQSzMn`](https://explorer.solana.com/address/DHqPouMbvRGCRBxnqp6yAJTqrz4hoWbxZGpbkvvQSzMn?cluster=devnet) (link key pin `a4ee1d87…`) | `CKtGjWedZHfF2wbHYjog1eWTbWQsMwFqawmZqdnm4yRu` | TCP `192.168.50.120:47920` (home LAN only) | `/home/ember/mdpool/pqtlsn/devnet5/seat/` | `ssh persvati-lan 'kill $(cat /home/ember/mdpool/pqtlsn/devnet5/seat/seat.pid)'` |
| hbox pool prover (`prover run`) | prover `9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn` (ML-DSA pin `b699e1f5…`) | itself | dials its seats (`tdx` `35.208.78.86:47910`, `persvati` `192.168.50.120:47920`); no public direct UDP port (`proverDirect: null`) | `/tank/pqtlsn/devnet5/prover/` | `ssh hbox 'kill $(cat /tank/pqtlsn/devnet5/prover/prover.pid)'` |
| hbox keeper | `8quHEZ44AvCGT3dHB1uYHt9reFyEBbnM5z9xsKpxxuxU` | itself | dials `tdx` (`35.208.78.86:47910`) and `persvati` (`192.168.50.120:47920`) | `/tank/pqtlsn/devnet5/keeper/` (`keeper-loop.sh`, `keeper.out`) | `ssh hbox 'kill -- -$(cat /tank/pqtlsn/devnet5/keeper/keeper.pid)'` (the loop and a pass in flight) |
| hbox test-DREGG drip (`sol/apps/drip.mjs`) | `FZ48JBFSQAnvpnmsinS2AHbDd8VjEZT4rDrpMsqVzexG` (mint authority of `3UMgqvvb…`) | itself | on-chain (0.001 SOL sent mints 1,000 test DREGG on demand, once per wallet) | `/tank/pqtlsn/devnet5/drip/` (`run.sh`, `run.pid`) | `ssh hbox 'kill -- -$(cat /tank/pqtlsn/devnet5/drip/run.pid)'` |
| hbox soak monitor (`status --watch`) | read-only (no keypair) | none | polls `persvati`, TDX owner `5Kiu1Zv6…`, FMSPC `20a06d080000`, and 5 active wallets every 300 s | `/tank/pqtlsn/soak/` (`devnet-soak.toml`, `watch.pid`) | `ssh hbox 'kill $(cat /tank/pqtlsn/soak/watch.pid)'` |
| GCP relay (`pqtlsn-sol relay`, open admission, `pqtlsn-relay`) | | | WebTransport UDP and provers TCP, both `35.209.111.99:47970` | Google Cloud, us-central1-b (below); registration `/var/lib/pqtlsn-relay/home/devnet/relay/registration.hex` | `sudo systemctl stop pqtlsn-relay` on the instance |

Before stopping one, check that its PID file still names it: `tr '\0' ' ' < /proc/$(cat <pid file>)/cmdline` shows
`pqtlsn-sol seat run persvati` (or `prover run`, `sh …/keeper-loop.sh`, `sh …/drip/run.sh`, `status --watch`, `pqtlsn-sol … relay …`).
Never start a second `seat run` on a seat's keys or restore its journal (`docs/RUNNING_A_SEAT.md`).

- The seats serve any host (`serve.servers` unset), both engines, at the stock fees `seat create` writes (67 DREGG;
  under the response check 108 declaring ChaCha20-Poly1305, 86 declaring AES-128-GCM, plus the per-KiB, per-request,
  per-response-record and per-response-KiB terms), with the stock 4,096 MiB budget on `persvati` and 5,376 MiB on the
  TDX VM, an 18-bit hello puzzle, and 8 failures per hour per prover key. Both `tdx` and `persvati` hold one session a
  prover prepared ahead against a 22-bit puzzle (`limits.prepared.puzzle_bits`).
- The prover's profile section on `hbox`: the stock prover fees (69 DREGG; under the check 110 declaring ChaCha20-Poly1305,
  88 declaring AES-128-GCM, 4.2 a started KiB of template), `max_bond` the stock 395.64 DREGG, any server, seats
  `["tdx", "persvati"]` (`tdx` `H5NAcYMN…` at `35.208.78.86:47910` and `persvati` `DHqPouMb…` at `192.168.50.120:47920`),
  `poll_s` 10; `[prover.warm]` one session prepared ahead with `tdx` and `persvati` for one request of up to 768 B
  (authenticated, X25519MLKEM768, TLS_AES_128_GCM_SHA256, held up to the seat's limit less 30 s and prepared again).
  Because `hbox` sits behind home NAT, `[prover.direct]` is omitted and `SERVICES.devnet.proverDirect` in
  `sol/apps/lib/chain.js` is `null`.
- The keeper on `hbox` is a shell loop (`keeper-loop.sh`, 6 GB cap): each pass `pqtlsn-sol lockfile keep --rounds 1` and
  every tenth `pqtlsn-sol lockfile watch --seat tdx --rounds 1` and `--seat persvati --rounds 1`, then 60 s of sleep.
  The live crates.io sentry is `GsKRoFUFV2rvFy84gyi8yKQs3Uitz1fLxhbLRu1WTeut` (`admin = 4zrxtw5c…`, terms updated in
  [`DoswAEcW…`](https://explorer.solana.com/tx/DoswAEcWMcy5pM42E4XcENrDSDfYj4H7xn5czQWEhRRU5ZmgCtKiXM24XCsPtsJ51eq5HVd8jKEm6cqjrqEG3wX?cluster=devnet))
  and the live OSV sentry is `AM6Fr41eRJCmZdSw9ygWxmhFZjTUSLZdxb53QNG8tv6C` (`admin = GjjDQQBw…`, terms updated in
  [`3cUEPHXY…`](https://explorer.solana.com/tx/3cUEPHXYWip2Ep27bZQ4NFUqosU6kNGedbyVG3EXkkYCPnmiFCcgksMvVwqJQSYu6jtMLvw7tpxzxY9jWpmBApRz?cluster=devnet));
  both accept `tdx`, `persvati`, and any attested seat running image `09be30c9…` on GCP `c4-standard-2` platforms
  (`4b2fa09f…`, `4b804665…`).
- The relay (Google Cloud's `pqtlsn-relay` at `35.209.111.99:47970`) admits any prover that proves its key may commit an
  OPEN request of the program (no list), with the default bounds (32 sessions, 256 MiB a session, 4 GiB of egress a UTC day).
- Health checks for this deployment run read-only via `pqtlsn-sol --profiles sol/ops/devnet-soak.toml status`
  (`docs/OPERATING.md`).

## The attested seat and the relay on Google Cloud

Two instances, made on 2026-12-12 by the `pqtlsn-vms` lane (the seat made again at 21:19:33 UTC from the image of `2e16c1d`, after devnet's redeploy), labelled `pqtlsn`, in the cheapest zone the attested
seat guide lists as working (`us-central1-b`). Both use the Standard network tier (200 GiB a month of internet egress
from the region free, then $0.085/GiB) and a reserved static address, so a restart keeps the seat's endpoint hint and
the relay's address.

| instance | machine | zone | address | created (UTC) | hourly price as created (list, us-central1, 2026-12-12) |
|---|---|---|---|---|---|
| `pqtlsn-seat` | `c4-standard-2`, Intel TDX, on demand, `--maintenance-policy TERMINATE`, 4 GB `hyperdisk-balanced` boot disk from the image `pqtlsn-seat-devnet-mainnet-333d296c` | `us-central1-b` | `35.208.78.86` (`pqtlsn-seat-ip`), TCP 47910 open (firewall `pqtlsn-seat-devnet`, tag `pqtlsn-seat`) | 2026-12-13 03:11:30 UTC (after five STOCKOUT retries while us-central1-b recycled the previous slot; old `019eaf0c` image deleted) | **$0.096866/h** (2 vCPU × $0.03465 + 7 GiB × $0.003938; the catalogue lists no TDX surcharge for C4) ≈ $70.71 a month, plus the disk ($0.08/GiB-month: $0.32 a month) |
| `pqtlsn-relay` | `e2-micro`, 10 GB `pd-standard` boot disk, Debian 12 | `us-central1-b` | `35.209.111.99` (`pqtlsn-relay-ip`), UDP and TCP 47970 open (firewall `pqtlsn-relay`, tag `pqtlsn-relay`) | 18:22:40 | **$0.008376/h** list (0.25 vCPU × $0.02181159 + 1 GiB × $0.00292353, ≈ $6.11 a month); inside the free tier (one `e2-micro` in us-central1 and 30 GB-months of standard disk: the account ran no other instance), so $0 while that holds |

The two external addresses are billed $0.005/h each past the first 744 address-hours of the month, which the
account gets free: with both instances up, about $3.58 a month. Prices are the Cloud Billing catalogue's
(`services/6F81-5844-456A/skus`), read when the instances were made. Expected total: about $74.7 a month, plus
egress beyond the free 200 GiB.

How they were made (from the Mac, `~/jobs/pqtlsn-vms`; the rerun script is `~/jobs/pqtlsn-vms/rerun.sh`):

```sh
# the image: seat/image/build.sh (SEAT_DEPLOYMENT=devnet-mainnet) on persvati, then mkdisk.py, then
tar --format=gnutar -czf disk.tar.gz disk.raw
gcloud storage buckets create gs://<throwaway> --location us-central1 && gcloud storage cp disk.tar.gz gs://<throwaway>/
gcloud compute images create pqtlsn-seat-devnet-mainnet-333d296c --source-uri gs://<throwaway>/disk.tar.gz \
  --guest-os-features UEFI_COMPATIBLE,TDX_CAPABLE,GVNIC --labels pqtlsn=devnet-seat
gcloud storage rm -r gs://<throwaway>
gcloud compute addresses create pqtlsn-seat-ip pqtlsn-relay-ip --region us-central1 --network-tier STANDARD
gcloud compute firewall-rules create pqtlsn-seat-devnet --allow tcp:47910 --target-tags pqtlsn-seat
gcloud compute firewall-rules create pqtlsn-relay --allow tcp:47970,udp:47970 --target-tags pqtlsn-relay
gcloud compute instances create pqtlsn-seat --zone us-central1-b --machine-type c4-standard-2 \
  --confidential-compute-type TDX --maintenance-policy TERMINATE --image pqtlsn-seat-devnet-mainnet-333d296c \
  --boot-disk-type hyperdisk-balanced --boot-disk-size 4GB \
  --network-interface nic-type=GVNIC,network-tier=STANDARD,address=pqtlsn-seat-ip --tags pqtlsn-seat --labels pqtlsn=seat \
  --metadata-from-file pqtlsn-host=host.json        # {"devnet": {owner, payer, rpc_key, endpoint}}: no mainnet entry
gcloud compute instances create pqtlsn-relay --zone us-central1-b --machine-type e2-micro \
  --image-family debian-12 --image-project debian-cloud --boot-disk-type pd-standard --boot-disk-size 10GB \
  --network-interface network-tier=STANDARD,address=pqtlsn-relay-ip --tags pqtlsn-relay --labels pqtlsn=relay \
  --metadata block-project-ssh-keys=true
```

How to take them down (retire the seat first: `pqtlsn-sol seat close <seat>` with the owner key, "Retiring a seat" in
`docs/RUNNING_AN_ATTESTED_SEAT.md`; the relay needs nothing):

```sh
gcloud compute instances delete pqtlsn-seat pqtlsn-relay --zone us-central1-b
gcloud compute addresses delete pqtlsn-seat-ip pqtlsn-relay-ip --region us-central1
gcloud compute firewall-rules delete pqtlsn-seat-devnet pqtlsn-relay
gcloud compute images delete pqtlsn-seat-devnet-mainnet-333d296c
```

**The seat.** The `devnet-mainnet` image of `4b7a520` (`seat/image/RELEASES.json`; one devnet identity on 47910 and two
mainnet identities on 47920/47921 in one TD): its host input has a `devnet` entry only, so both mainnet identities
print `not_run` at boot and stay down; nothing in it touches mainnet, and no mainnet key or funds exist for it. The
devnet identity's owner `5Kiu1Zv6KgLQ1jJn6cvAb292h23tz2WX3GZ4VyX67K8B` and payer
`FJiPwk7h7W2jvucjHaGQXg69Gus3N7G6yZeCPohJAja9` are keys made for it (the owner keypair is in the instance metadata, as
the guide says; it holds this seat's fees and nothing else); the RPC key is a Helius key. It serves any host, both
engines, at the stock seat floors (86 DREGG for a checked AES-128-GCM session), at most 3 sessions of its own in a pool
of 4 and 5,376 MiB (`pool_fits: yes` on its `image` line).

| | |
|---|---|
| seat | [`H5NAcYMNaEGNAsjjM5TMKVfrkZwreSu4tcSnuDf6bE5o`](https://explorer.solana.com/address/H5NAcYMNaEGNAsjjM5TMKVfrkZwreSu4tcSnuDf6bE5o?cluster=devnet), attestation record `9kApJXMx3ftEWnwxZtzTfA8VgEfHfM4GSvdvoZMhU5Mr` |
| endpoint | TCP `35.208.78.86:47910`, link key Keccak-256 `9a09af43183f846850954ac791b07db564b2dbf076a30fc66a83c2fa5a99da39` |
| image | `09be30c9a47e9c6de1b8473c06d44a831c5fc244b1ab52d58fcbae56d0aed726` (predicted from the build before the boot, and quoted; `seat.efi` `333d296c…`) |
| platform | `4b2fa09feed8ea84e87361155ad7aebff43024d1fb1c169f6716ff5b813ff22e` (`c4-standard-2/8fd75eca`: us-central1-b serves this TDVF build) |
| Intel's appraisal | UpToDate, TCB date 2026-08-12, evaluation 22, FMSPC `20a06d080000`, no advisory |
| registered | 2026-12-13 03:13:25 UTC, [5oiErXvo…](https://explorer.solana.com/tx/5oiErXvoTpbMPxioG7xCQ4mzfXMq1geZEwvohnJFkymb99PQQPi6vRg7CkixC299mAkz92WTG6T7U4hxmrTEnTPL?cluster=devnet) (`CreateSeat` + secp256r1 + `RegisterAttestedSeat`, 105,394 CU, 3,752 B v1, slot 532,483,860), attested until 2026-12-15 03:13:25 UTC |
| collateral | Intel's for FMSPC `20A06D080000`, fetched and posted autonomously by the seat's own supervisor from inside the TD as soon as its first quote named the platform (6 items in 19 transactions paid by the payer), ~30 s after boot; the second registration try took |
| stop | none from outside but deleting the instance (no shell in the image); its seat is closed by the next boot's supervisor or `pqtlsn-sol seat close` |

**Is it alive.** Three things to look at, none needing access to the instance's insides:

- the console: `gcloud compute instances get-serial-port-output pqtlsn-seat --zone us-central1-b | grep -E
  '"ev":"(registered|attestation_valid_until|collateral_kept|register_refused|identity_exited|clock)"' | tail`. Every
  12 hours the devnet identity registers a fresh quote (a `registered` line, then `attestation_valid_until` two days
  on); `collateral_kept` names the next collateral round (`next_round_unix`, every 12 hours; it posts a document only
  when the chain's copy is three days old or Intel's says something new); `register_refused` repeating every 20 s is
  the failure to look for. `clock … serving: yes` every 30 s means its clock guard admits sessions.
- the chain: `pqtlsn-sol show H5NAcYMNaEGNAsjjM5TMKVfrkZwreSu4tcSnuDf6bE5o` prints the seat account's `attested until`
  (its `ATTESTED_UNTIL`, two days after the last registration: 2026-12-15T03:13:25Z after the first; it moves forward
  12 hours at each renewal), and `pqtlsn-sol seat attest show H5NAcYMN…` says "counts now, for N s more" and the
  collateral's issue date. A seat whose `attested until` is less than 36 hours ahead has missed a renewal.
- the port: `nc -z 35.208.78.86 47910`.

The first renewals fall at about 2026-12-13 15:13 UTC (registration and collateral round). The image's Jorts key lasts
65,535 endorsements or 17,280,000 slots; then the supervisor starts a successor, a new seat address, on the same port.

**The relay.** `pqtlsn-sol relay --listen 0.0.0.0:47970 --public 35.209.111.99:47970` (the static musl `pqtlsn-sol`
of the seat image of `4b7a520`, `4d6fcec1…`, since 2026-12-13 03:05 UTC), open admission, the default bounds (32 sessions, 256 MiB a session, 4 GiB of egress
a UTC day: within the free 200 GiB a month), as the systemd unit `pqtlsn-relay` (`MemoryMax=700M`, restarted by
systemd; stop with `sudo systemctl stop pqtlsn-relay` over `gcloud compute ssh pqtlsn-relay --zone us-central1-b`).
Its registration, rewritten when its WebTransport certificate turns every six days, is in
`/var/lib/pqtlsn-relay/home/devnet/relay/registration.hex` on the instance; on 2026-12-12 it was
`23d16f63bb6262f60b1057f4464a9588b9af0c7c0f76be695751f0c66db30d0a61a3784c2e04a7879dcac314cb14436969625acf3e7e1daf1b25c36aada586cc6447a97b440fb6534f478fe056b41ca876e0ff4eaf84`.
It replaces bb2's relay as devnet's relay. Idle it holds 9.6 MB resident.

## Runs

The self request, pool requests, lockfile watchtower attestation, sentry readings, and attested TDX seat pool run below
were executed on 2026-12-13 with the binaries of `4b7a520` (`pqtlsn-sol` `11d2036f…` on Mac, `93391efa…` on bb2) from
requester `Fs5knj6EZLoAUjMnsywPVb8jXedBgwJf9MArHY9MJ1pS` (and deployer `4zrxtw5c…` for `lockfile attest`) against the
live seats above. Additional multi-query, feeds, and escrow runs retained below show earlier `16cd32e` shapes for
reference. CU and fees are the transactions' own (`getTransaction`).

### A self request through the bb2 seat, at the stock fee

`ask https://api.kraken.com/0/public/Time --pointer /result/unixtime --type number --seat bb2`: request
[`4pwjoHAwtqCt2J1cNhDP5srBiU79uqLy1q3eHbyFfHkc`](https://explorer.solana.com/address/4pwjoHAwtqCt2J1cNhDP5srBiU79uqLy1q3eHbyFfHkc?cluster=devnet), seat fee 67 DREGG, FULFILLED (`1797131325`), session 18.8 s
(authenticated, over the WAN under TLS_CHACHA20_POLY1305_SHA256), settled and closed.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,503 | 5,000 | legacy | [567TSH9w…](https://explorer.solana.com/tx/567TSH9w1QzyTJNYQoVYsLpKdi4MuLijs5aLgsAEUnT1fyn2q5ZfR3cTcnXnipyZyRsB4omd19kktJRAeDLbCRVT?cluster=devnet) |
| system + system + write + commit | 71,489 | 5,000 | v1 | [4aKwnHUB…](https://explorer.solana.com/tx/4aKwnHUB9kYJjSiV5Bd3nxBXLov7FU9q6hUhSDSxDdUZMfDkPg3ogNJquVVGF9F9RR35LFSJidBvHhQY7qDzSmkd?cluster=devnet) |
| release + open | 210,546 | 7,326 | legacy | [4WRDrLuH…](https://explorer.solana.com/tx/4WRDrLuH5hddCFoLJi8rKjxStxJXunnVdwQrhzwqVySdEbNrMjj6qkof1AQHbrPWAQsWFwLb5bL9WAi6YiD7nr7f?cluster=devnet) |
| open + settle + close_buffer + close_request | 34,725 | 5,000 | legacy | [5XiHeZ2E…](https://explorer.solana.com/tx/5XiHeZ2E5UrmEA6EEDmg4XdtJ2fLpmrrZeihPqxX2L6Rcir17NTuBKryJqbFLzzms7gLkniN2JRaPKpTupSgaBMZ?cluster=devnet) |

### A pool request under the response check, served by the prover from a session prepared ahead

`request create https://api.kraken.com/0/public/Time --pointer /result/unixtime --type number --pool --seat bb2
--prover 9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn` with every other term its default: `TLS_AES_128_GCM_SHA256`, the response check
`tags+close`, the response limit from the probe (6 records, 3,072 B), the stock fees (prover 92.2 DREGG, seat
90.2 DREGG, builders 9.12: 191.52 escrowed), the template in its template buffer (`GAbdfScGWgqTNYL9qDNj9eKcs8qj67Je4LgewAMbC1SW`). Request
[`CBDX1fJWex2UEQFbqcn1jXwnc4MZvrXgbtfAJRLyE5ae`](https://explorer.solana.com/address/CBDX1fJWex2UEQFbqcn1jXwnc4MZvrXgbtfAJRLyE5ae?cluster=devnet): the prover posted its bond (94.71 DREGG), and the request was FULFILLED (`1797131478`), settled and closed.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| system + system + write + create_request | 23,137 | 5,000 | legacy | [23TyPfvg…](https://explorer.solana.com/tx/23TyPfvghVs6GTB9v5S43nmBiDCfKcrEghd1wQJzpybQCBSggQeJjQet7YVFfHEH4KFbi1HpsdmDepGyDkNiJWSr?cluster=devnet) |
| system + system + write + commit | 77,200 | 5,000 | v1 | [4Tjt3Etb…](https://explorer.solana.com/tx/4Tjt3EtbaHRsgTYGbmeT16h4zjZTiG9kRz5p9CB3G9phhdByQfeWQetgbrxPvEBTVNxVUYwhkHgZTdLkCbCybXmj?cluster=devnet) |
| release + open | 235,387 | 7,600 | legacy | [35XqYQ7b…](https://explorer.solana.com/tx/35XqYQ7bexFiVgRjZUNckSsk3NXmNynAotFY2cVyJezAaxrUVizX5S4eEKVvFoEtPhVdoeTyToWiYb4mjBsjkKia?cluster=devnet) |
| open + settle + close_buffer | 28,719 | 5,000 | legacy | [38X5CoKG…](https://explorer.solana.com/tx/38X5CoKGrGFaJc6aZwnW18MpR3obo6MNWvkD51SHuSWVi3xCcmV1YncoqvaqucunP4qLRNbasTzu9CCsXVY5Pp2a?cluster=devnet) |
| close_request | 5,753 | 5,000 | legacy | [2obSxTit…](https://explorer.solana.com/tx/2obSxTitefAmLJ8reAwNkKHLMz1Ny2RxHHXrQhnup2kcnhUjPEDZhLTwXivqNW4VNV2AAqZp973MNEH5fgjyk6hH?cluster=devnet) |

### Four requests in one session

`ask https://api.npmjs.org/downloads/point/last-day/{react,vue,svelte,lodash} --pointer /downloads --type number
--seat bb2`: request [`2p68mqhThg2ELYCYGZNjLWXLNMhDKhSoh5hBBdKaBr4k`](https://explorer.solana.com/address/2p68mqhThg2ELYCYGZNjLWXLNMhDKhSoh5hBBdKaBr4k?cluster=devnet), its results account (responses 2 to 4)
beside it; seat fee 79.18 DREGG (67 + 3 × 3.9 for the further requests + 4 KiB × 0.12 of response); session 138.7 s;
FULFILLED with the four counts (44,444,129, 4,355,111, 1,737,669, 33,782,835), settled and closed.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| system + system + create_request | 20,896 | 5,000 | legacy | [2P1TCPrx…](https://explorer.solana.com/tx/2P1TCPrx1aJZ2jjVcVPUKqUSsbFg2DRWJQcNLwXayo45g6xm2AN4uT8CFYDgMQWuyKRdHuxq1GHYc6ZjQpi9nfdf?cluster=devnet) |
| system + system + write | 1,357 | 5,000 | v1 | [2cRYCncp…](https://explorer.solana.com/tx/2cRYCncpEAz4WggRoVNWSXReRCynivMk5hZY4e3UNq7SHTXaJnJESZ6gwmCX3DY4JJoojEVh6sknGiPN6PEHtJCF?cluster=devnet) |
| write + commit | 73,428 | 5,000 | v1 | [4umUgih7…](https://explorer.solana.com/tx/4umUgih736uQ3HDDC6gqn2BjkLNKkTcc8srUy2wxkP8Hn3XCoaR9sSP6rP8iyHz3ACB2CL33inH5XduxU9hVmrgt?cluster=devnet) |
| release + open | 719,807 | 12,928 | legacy | [5AWg8ggA…](https://explorer.solana.com/tx/5AWg8ggAgJGiU2fjqcM1NvY7acidJwNWsZ2mUbAoNASwYCgvgpJbkfipqm6zpj3dw2Wg3EkyUEvspqbnVpagedLP?cluster=devnet) |
| settle + close_buffer + close_request | 20,815 | 5,000 | legacy | [utmb7Tmf…](https://explorer.solana.com/tx/utmb7TmfdwJiZR6QJaSjMztkWMSLfqGMLsDhTmmqAmj4KKyGYoDFSd6CKVpkhcxVUL8nusPMmSzJkm4JZ5D39X9?cluster=devnet) |

The same with four crates.io version documents (`/version/checksum`, 14 records, 12,129 B) committed and was
released, and then no `Open` could land: request [`gmrZeiyCMbg1EB6LCM791bqvJWdUnQA1CD7NpsuzUnc`](https://explorer.solana.com/address/gmrZeiyCMbg1EB6LCM791bqvJWdUnQA1CD7NpsuzUnc?cluster=devnet). The client
asks `open_budget` (14,336 B for ChaCha20 and one query, budgeted at 89 CU a byte), and on those bytes the program
spends about 98 to 100 CU a byte (simulated: 4,096 B 371,528 CU, 8,192 B 797,449 CU, 12,288 B 1,228,269 CU), so the
first `Open` runs out of its 1.4M CU. The client of the next build sizes each `Open` by simulation; the request
expires with its escrow back to the requester.

### A sealed answer

`ask … --seat bb2 --sealed-to HM8CD5KYq5KnrPz3jRA4nY3UubAWMpjWyKyfbV7rTHS1` created a sealed request
([`GYbHBRMuckWBoLH3h1L9GNxzzRAYfaTrBXT1EF3f58cZ`](https://explorer.solana.com/address/GYbHBRMuckWBoLH3h1L9GNxzzRAYfaTrBXT1EF3f58cZ?cluster=devnet)), and the seat refused the session at its hello
(`AnswerRelease`: the prover offered a deferred release, not a sealed one): the client of `16cd32e` never runs a
sealed release. The next build's does; the request expired unanswered, its escrow back to the requester.

### AES-128-GCM

`ask https://api.census.gov/data/2020/dec/pl/variables/NAME.json --pointer /label --type string --seat bb2`:
api.census.gov answered under `TLS_AES_128_GCM_SHA256` (4 records, 2,263 B); request
[`FDq3vzhGxmmxGfQnV7t3BfqPEp43gxFyHuMdLf887vDY`](https://explorer.solana.com/address/FDq3vzhGxmmxGfQnV7t3BfqPEp43gxFyHuMdLf887vDY?cluster=devnet), session 85.6 s, FULFILLED (`Geographic Area Name`), opened
on-chain with AES-128-GCM in the transaction of the seat's release, settled and closed.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,500 | 5,000 | legacy | [2i88krTN…](https://explorer.solana.com/tx/2i88krTNsxqVd1GZdPGxxXxnnH5R1nLMiqqyV9rLMjF54cadupSsoov7idKvLeVJJ6rdqpyX8zwYofYxWQudXeEs?cluster=devnet) |
| system + system + write | 1,356 | 5,000 | v1 | [avy9uF8k…](https://explorer.solana.com/tx/avy9uF8k52KxJMC6tZQZQLTyGyrwWighdcyjyFpb2pWLXYMfWfzw68Pwd5uCZvryjr9vZqAcuJ3gWFQXB2cBHz3?cluster=devnet) |
| commit | 70,486 | 5,000 | v1 | [2r25zTKM…](https://explorer.solana.com/tx/2r25zTKMtEMpZZccTF69hoJwCzi7YkwbLbSnzz79fqSeF2vPshpZ92TV1E95a7Q3wq3WrLASPZi2Ws1P3vTfBdxS?cluster=devnet) |
| release + open | 312,785 | 8,451 | legacy | [5EMnyvQT…](https://explorer.solana.com/tx/5EMnyvQT17bVuvbxnfmqK8p67ZkjpzvdTp5LiZ19nNiYYhrekCmNx481H4f2yqs9zQ6pTMzvGMgbFi72mEC8zJEs?cluster=devnet) |
| settle + close_buffer + close_request | 19,935 | 5,000 | legacy | [4KdHTjPp…](https://explorer.solana.com/tx/4KdHTjPpp7zLwU3ti7JUYihVavWhPWQajBtEhQ5R28TAo8XTxqWBgXHgZaWZYyKH6F8uDnnmPuoe1PjqrjUuPW9?cluster=devnet) |

### A silent seat, and the reopen that went around it

A seat whose owner held no SOL (`41jAqfgC7a82qBRpZG8WJCdfmizSKTx91FYM2nyMtgNZ`, owner
`3k4N6B2kV9v1FmQtzoiydsiRpgf5CsJY12Kr8zjQTdNW`, on the Mac): it endorsed and could not post its release
(`InvalidAccountForFee`). `ask … --seat silent --seat bb2` committed through it, waited for the release end, reopened
the request (the silent seat struck from it under the authenticated engine; the `Reopen` logs `pqtlsn/silent` with the
seat's key), closed the first upload's buffer, and answered through bb2: request
[`26Mz4Y5Boor2EPRLkcCPM5wCV8sGsyrymanTKCKUXYht`](https://explorer.solana.com/address/26Mz4Y5Boor2EPRLkcCPM5wCV8sGsyrymanTKCKUXYht?cluster=devnet), FULFILLED, settled and closed. The silent seat was closed after.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,698 | 5,000 | legacy | [66xL3js7…](https://explorer.solana.com/tx/66xL3js7AvEiyLijpEoAia3etVPCiyNdoC9YnN9PKyEkHr7y5JU8PTjFTNopiykupshctvYZKHFvkDvJBotm9Kzs?cluster=devnet) |
| system + system + write + commit | 71,508 | 5,000 | v1 | [4r7Dmjnj…](https://explorer.solana.com/tx/4r7DmjnjoT8cRBHGBo5aRaaLitPTXUWrQCzxitbk2FFEBVTmKeqvNQ6u7bxZHngbTGFNX6a9jsrj992KFQYBebpR?cluster=devnet) |
| reopen | 1,448 | 5,000 | legacy | [22tzbqMY…](https://explorer.solana.com/tx/22tzbqMYZMpKr4uEnHuCoqeoXtJpruhFy8SxPshd1yaNFLR2FwQNfZVyjL8wFHMCGbjeMzEv5Xna2scwb3my7C16?cluster=devnet) |
| close_buffer | 2,171 | 5,000 | legacy | [44vK69em…](https://explorer.solana.com/tx/44vK69emMjGUZMYmR3kJso7dExm22wipZTCebX5q4JJXEPAo7MFvFU4tmFdDDRQWDvd7FHFZY1Fkb9dFRKYwAHKF?cluster=devnet) |
| system + system + write + commit | 71,521 | 5,000 | v1 | [33B8kVJL…](https://explorer.solana.com/tx/33B8kVJLMM2uuZHXeqnoxfZpTbtr1xJMQNDcJ4D5eF79XNhH27SXrx2BQw4Lqafcxyjn2qYiA4CePtmkBAn8KpDS?cluster=devnet) |
| release + open | 212,240 | 7,345 | legacy | [4daR6GWN…](https://explorer.solana.com/tx/4daR6GWNX7Za4FWz8D8W2ovWs4Zoa1wj1zPwwY9diiMJACfBkyBwKVu4AAXNj6MHYqCUkuuQbuYniRjRQnnajZY7?cluster=devnet) |
| settle + close_buffer + close_request | 19,925 | 5,000 | legacy | [5HcijLGZ…](https://explorer.solana.com/tx/5HcijLGZiUjiASoMKs9G6L5LytykRW2NFkaZPjMG4wT52MQFsXHDbyNJwHyNZtgqw1xoHgxsYMa3fNrVTiRKokG2?cluster=devnet) |

A second silent seat (`CkeQGbjeKxsfYDvZ2rHs37hRwtrEdKj1sfvA4T3fWRCh`) with a request of a short deadline
(`request create … --deadline-slots 2600`, then `ask --request`, stopped after its `Commit`) shows the other ending:
nobody reopened, and the `Settle` after the deadline concluded [`U7BkGvHsSxyH43WR3Cgx2QS98jrd76APDHDL97PS69C`](https://explorer.solana.com/address/U7BkGvHsSxyH43WR3Cgx2QS98jrd76APDHDL97PS69C?cluster=devnet)
EXPIRED (code 2), the silence logged against the seat (the explorer's seat page reads it from that transaction).

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,484 | 5,000 | legacy | [4oqSmyUM…](https://explorer.solana.com/tx/4oqSmyUM1J87wWCpT4XFPs7AR7scDF5wBvz23MY4bCcMFCpgs1K8JVmmdkmy7nzFe5JVBWLWKfj4g1X2kZYZNUTo?cluster=devnet) |
| system + system + write + commit | 71,508 | 5,000 | v1 | [4ps8pigX…](https://explorer.solana.com/tx/4ps8pigXkt6vd6Qiy1K34bTUtRMSGgir5EdzpEnLgNXrXQERrs5AUd4ULUtWLGsJCUHXrzDHaMhZNg1mHnfxHy6M?cluster=devnet) |
| settle | 9,608 | 5,000 | legacy | [67NxGFT2…](https://explorer.solana.com/tx/67NxGFT2mC7XDKpBXv8nDG1pYBJrHUbXJr8RcyHD8n2xZA9CbCstM3SsHXAW2d1Xa7BBmLvitr8rQZLSgDjjnmeK?cluster=devnet) |
| close_buffer + close_request | 6,902 | 5,000 | legacy | [671dVQK5…](https://explorer.solana.com/tx/671dVQK5jC98CvzPWymWR9aNQbFzR5DVSFoq4cTNi9PhrNFbd1nLUo636WKwAojVT6v64gGsJQzj3w8ecPsRVmD5?cluster=devnet) |

### A seat expiring

`seat create --name short … --expiry-slots 400` (party B's key, `HM8CD5KYq5KnrPz3jRA4nY3UubAWMpjWyKyfbV7rTHS1`):
seat [`Giz2gMHVhtNsRkJpsvGa3CVWycWL9xeHhPTWAicee2gR`](https://explorer.solana.com/address/Giz2gMHVhtNsRkJpsvGa3CVWycWL9xeHhPTWAicee2gR?cluster=devnet), its key good until slot 532,333,561. After that slot `show`
said EXPIRED and `ask … --seat short` was refused at `CreateRequest` (`SEAT_EXPIRED`, in simulation: nothing
landed). The owner closed it.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_seat | 9,106 | 5,000 | legacy | [247mRw8u…](https://explorer.solana.com/tx/247mRw8u31q8mnUrTcWKTHZU4mw9L2smVqMmFDNMcFEcvKtwwHwnWPBVBUDkAs1uvUb9bf8btf69PXfvNQRPLS9V?cluster=devnet) |
| close_seat | 376 | 5,000 | legacy | [25Hcwmxb…](https://explorer.solana.com/tx/25HcwmxbcyQeJc8NAGQjs5ucVUCVfKQjiYV8eXEMZMidT9PzrqS9ZiiPAXFLWDy8n8ddeu5bfA1L4jTnLmrdRqYT?cluster=devnet) |

### A fulfilled request left unclosed, for the explorer

`ask … --seat bb2 --keep`: [`2rttuTgio8SGByYUcuTeymjDRNQaESahvamT6LgjvDxh`](https://explorer.solana.com/address/2rttuTgio8SGByYUcuTeymjDRNQaESahvamT6LgjvDxh?cluster=devnet), FULFILLED (`1797096010`) and settled,
left open (its rent stays the requester's until it is closed).

### The escrow: a bet between two keys, one party's seat in a browser tab through the relay

Party A the Mac's key, party B `HM8CD5KYq5KnrPz3jRA4nY3UubAWMpjWyKyfbV7rTHS1`; B's own seat was the seat page of
the site built from `18f6548`, in headless Chromium on the Mac, B's key its Wallet Standard wallet (the tab signed its
`CreateSeat`, `Release` and `CloseSeat`): seat [`ZWtjtSZUJP27MNbcLBVnib661FHvxh91duCJKxChqub`](https://explorer.solana.com/address/ZWtjtSZUJP27MNbcLBVnib661FHvxh91duCJKxChqub?cluster=devnet). A's own seat was
made and never ran; the neutral seat was bb2's. The question: api.kraken.com `/0/public/Time`, A wins if
`/result/unixtime` ≥ the strike (30 s before the proposal), stakes 40 and 60 DREGG. A proposed, B accepted by the terms
hash, and A's `escrow ask --seat <B's tab seat>` (the authenticated engine, the response check `tags+close`) reached the
tab through the bb2 relay: the tab was handed the fragment the prover wrote and dialed the relay; session 276.6 s;
request [`2oEgn8uihGKYaBaiPbJ2coHKMrdBb6P2SXP9nhwM35nJ`](https://explorer.solana.com/address/2oEgn8uihGKYaBaiPbJ2coHKMrdBb6P2SXP9nhwM35nJ?cluster=devnet) FULFILLED and submitted as evidence in the transaction
that settled and closed it. After the 25-slot window the bet [`89xfoSGuQ78AQZWkT3c6TSz8TYTncbdWUVzmuoYC8sFH`](https://explorer.solana.com/address/89xfoSGuQ78AQZWkT3c6TSz8TYTncbdWUVzmuoYC8sFH?cluster=devnet)
settled by row 1 (B's own seat said A) and closed in one transaction.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| escrow propose | 35,063 | 5,000 | legacy | [2zNKSTPQ…](https://explorer.solana.com/tx/2zNKSTPQK9dNTCDxTnmYQEtvNudfUoFZibLgqpSANexrDapUK1k235QtFxhKbYU7dRMa7xNVcEnekYafZwth2vj1?cluster=devnet) |
| escrow accept | 6,865 | 5,000 | legacy | [492B1E4e…](https://explorer.solana.com/tx/492B1E4eRFXP1otNWnqjMzcQgSw39wqbWjXVjmd9Ms42c3ZNqwNPnSrWMW7mBgQSQQDPj4ZpCk1HbMK5t46ELYVr?cluster=devnet) |
| escrow submit + settle + close_buffer + close_request | 39,246 | 5,000 | legacy | [5aU9RnuE…](https://explorer.solana.com/tx/5aU9RnuErBQ1EVZ4CstKznqPHftA3aF6S1tXuaoVqb6mPW2ZkMq7cBE4zQPcMSNNCo7uHavcqeJD6f3KTzNTMty7?cluster=devnet) |
| escrow settle + escrow close | 13,286 | 5,000 | legacy | [5n7W9CDm…](https://explorer.solana.com/tx/5n7W9CDmjHuuMBwbZtYh8KFVaiorbYtHJMZu5jn7PEB4XgMbfpTuvTKFcdFjjbvaHRdvZW5Q68s3o4JEv8jF6j59?cluster=devnet) |

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,484 | 5,000 | legacy | [sh9QHEpo…](https://explorer.solana.com/tx/sh9QHEpoE1cBT8Qjpsg6A7yfUW8HGtELkpSmHWjkWkSUpYNPJyXNDegWezw51RzjHtb6adrp8JLX1Kt8fZBk4nE?cluster=devnet) |
| system + system + write + commit | 70,801 | 5,000 | v1 | [3PKXt7ps…](https://explorer.solana.com/tx/3PKXt7psBTguvaeGruQjb2Phdo3ANSGEsKuoFxcxskiUkeBwphvM6LHXh5JxYm5tkxSySaXCGRVyBpWm3uTRLWht?cluster=devnet) |
| release + open | 212,303 | 7,346 | legacy | [5A4buuDa…](https://explorer.solana.com/tx/5A4buuDa1siG1zpCESXuCD3YqybNGsfqg1fj31MXPCUuLpgws8RVkbNCyUqXxuAGctjZgVHmKsvHnBF8LXoZC41k?cluster=devnet) |
| escrow submit + settle + close_buffer + close_request | 39,246 | 5,000 | legacy | [5aU9RnuE…](https://explorer.solana.com/tx/5aU9RnuErBQ1EVZ4CstKznqPHftA3aF6S1tXuaoVqb6mPW2ZkMq7cBE4zQPcMSNNCo7uHavcqeJD6f3KTzNTMty7?cluster=devnet) |

### The registry sentry and a lockfile attestation, filled in batch and flagged by the keeper

- Sentries: crates.io [`GsKRoFUFV2rvFy84gyi8yKQs3Uitz1fLxhbLRu1WTeut`](https://explorer.solana.com/address/GsKRoFUFV2rvFy84gyi8yKQs3Uitz1fLxhbLRu1WTeut?cluster=devnet) (admin the deployer, the bb2 seat,
  crates.io's key `3a5b815e…`) and OSV [`AM6Fr41eRJCmZdSw9ygWxmhFZjTUSLZdxb53QNG8tv6C`](https://explorer.solana.com/address/AM6Fr41eRJCmZdSw9ygWxmhFZjTUSLZdxb53QNG8tv6C?cluster=devnet) (admin
  `GjjDQQBwbvF2DRgD4Zz7MuWG9GY5oWTBuAbX1hyH7J3z`, api.osv.dev's key `876bcc26…`). `anyhow 1.0.93` was also read into the
  crates.io sentry ([`HtMCoXaME78Hbje5Wu8BSce4ZbthKwSbqHxNuvVVy53r`](https://explorer.solana.com/address/HtMCoXaME78Hbje5Wu8BSce4ZbthKwSbqHxNuvVVy53r?cluster=devnet)).
- The subject: `9JNNrMfsoYrPS7sKfH1zHfbXfm57BKiP6gqvYH5gxXWz`, a tiny program the deployer upgrades, whose
  Cargo.lock pins `log 0.4.10` (yanked) and `time 0.3.36` (OSV: GHSA-r6v5-fh4h-64xc): 12 crates.io entries in the
  closure of its package.
- `lockfile attest --as-authority --seat bb2 --quorum 1 --flag-bounty 400 --watch-pool 2000 --watch-slots 1000000
  --osv-sentry AM6Fr41eRJCmZdSw9ygWxmhFZjTUSLZdxb53QNG8tv6C` made [`Dce1qwyP2UPvPmhzdzbAmyo5BAqJPKhcNLwyTuFLeBTC`](https://explorer.solana.com/address/Dce1qwyP2UPvPmhzdzbAmyo5BAqJPKhcNLwyTuFLeBTC?cluster=devnet) (bounty 48.3175 DREGG a reading, 2,579.81 DREGG deposited).
  The `4b7a520` keeper on bb2 filled all 12 crates.io entries via batch `TLS_AES_128_GCM_SHA256` sessions (`7U5YSN7H…`, `CVJ3LNuH…`),
  flagged YANKED `log 0.4.10` ([`5m4qamF1r5CrwvJsVSfAQdcaRAxXAkApQkorsiC2rk2M`](https://explorer.solana.com/address/5m4qamF1r5CrwvJsVSfAQdcaRAxXAkApQkorsiC2rk2M?cluster=devnet)),
  and swept all 12 entries against OSV to flag ADVISORY `time 0.3.36` (`GHSA-r6v5-fh4h-64xc`, [`9XMUzUbfqqT1oydcAucgaGPvVsMHpmFkY1FG2bphQJLm`](https://explorer.solana.com/address/9XMUzUbfqqT1oydcAucgaGPvVsMHpmFkY1FG2bphQJLm?cluster=devnet)).
  This is the watchtower page's attestation (`sol/apps/test/tape-watchtower.json`).

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| system + lockfile create | 15,908 | 10,000 | legacy | [NNQn7cdT…](https://explorer.solana.com/tx/NNQn7cdTPcmvw7pboexy6Uan7CnzuJe1TRK2WyZmgEfuqQio1hcHVhr1qubq8pUcgxEv3Bnu9MPipE5amcUgfaD?cluster=devnet) |
| lockfile post | 10,938 | 5,000 | legacy | [5AbN6cGV…](https://explorer.solana.com/tx/5AbN6cGVNzuuiV4vw6icz5GyJeu64HoG813a3B37Xz69NTzNk8bq2EVS3noV5cmrt9ZoKR4siLnzrkZJMncLUs7c?cluster=devnet) |
| lockfile seal | 7,716 | 5,000 | legacy | [67B8JGw7…](https://explorer.solana.com/tx/67B8JGw7ZUtEX2ScxJoT6awL7wJz5kkRTvbocnXvsGHYmn2xQ2YVKwd9fUk1zgLiHed7VGt52aX78YDtPhi5WWVn?cluster=devnet) |
| lockfile flag (YANKED `log 0.4.10`) | 32,352 | 5,000 | legacy | [3nJgmYMf…](https://explorer.solana.com/tx/3nJgmYMf7uX3f2q1uZnuK4y5syahW14yvzDinLRsB4KxqHz2VmjQKfX38kLHozhRXpYizri9u8DaKH6n6Pb8Mok1?cluster=devnet) |
| lockfile sweep (OSV `0..12`) | 24,020 | 5,000 | legacy | [66vwU9cA…](https://explorer.solana.com/tx/66vwU9cARjtkSfFkx56BqTPB1dR3P6Mvfa8ACUd8XHizjWq4Xxk4S2bPAvuABaWXcf1KC2hKGUTodxNKVuGcvEs9?cluster=devnet) |
| lockfile flag (ADVISORY `time 0.3.36`) | 35,928 | 5,000 | legacy | [3bY68HDL…](https://explorer.solana.com/tx/3bY68HDLwZf4pnVgruTvP4ShoXXT2jMLePF9pEheBWFdoaqY1oDuLXEdYWC86ZQ9etbiujQdvGrcr5AFMKSAYHQJ?cluster=devnet) |
| 6 × sentry record + 6 × lockfile fill + settle + close | 311,465 | 5,000 | v1 | [2d5v2kVb…](https://explorer.solana.com/tx/2d5v2kVbwccvRxmUmp3gVUNBcbJdQCPmdQ3f8URNjzZ8jHwDTHwFLxVdFRzgL2bXBVtQGxLMoRwvtuviJmSWLGJh?cluster=devnet) |

### A feeds topic, a sponsorship of two slots, and a read with k = 2

Topic [`4YvAq7GKXw8cCP876hQAc2ydgLdPpBBxRdgTGRkc6L8H`](https://explorer.solana.com/address/4YvAq7GKXw8cCP876hQAc2ydgLdPpBBxRdgTGRkc6L8H?cluster=devnet) (api.kraken.com `/result/unixtime`); sponsorship
[`BnypRRcWRr1oDfEg8YyyBxt3q3TvapmfknQzTuwUbgdK`](https://explorer.solana.com/address/BnypRRcWRr1oDfEg8YyyBxt3q3TvapmfknQzTuwUbgdK?cluster=devnet): `--seat bb2 --seat persvati --slots 2 --rate 1 --cap 100
--amount 1000`. `feeds keep <topic> --sponsorship … --seat persvati` and then `--seat bb2` each recorded a reading and
were paid the 100-DREGG cap: requests [`DKMP3yxgJMNnsFAks7aEo7mp1BtCKzYVGHZ5jeSyzJx9`](https://explorer.solana.com/address/DKMP3yxgJMNnsFAks7aEo7mp1BtCKzYVGHZ5jeSyzJx9?cluster=devnet) (persvati, `1797095625`,
112.2 s over the LAN) and [`DTsJNm2SkmLRrnqEh388fS2sWEWiFyDrhMK8opQTDfyv`](https://explorer.solana.com/address/DTsJNm2SkmLRrnqEh388fS2sWEWiFyDrhMK8opQTDfyv?cluster=devnet) (bb2, `1797095787`). `feeds read --topic
… --k 2 --median 0 --spki 934f7519… --seat bb2 --seat persvati` gave `1797095625` (the lower median of the two).

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| feeds sponsor | 17,648 | 5,000 | legacy | [4jY63Qhp…](https://explorer.solana.com/tx/4jY63QhpxbGtbyrHNuwxTVv2yZqM4WApxSex4mRedo4on6SF7cpNp7JLpjwmCm6e8v6jox1uuz3Q9FADeUnae3Vv?cluster=devnet) |
| feeds record | 13,811 | 5,000 | legacy | [3QE4uY1Q…](https://explorer.solana.com/tx/3QE4uY1Q54NY7MM3X4th8joCDJr3Mokg7ffMZ1MSSfSRTkF3ykdpgEZNa1W7TP8e2nokboPoK41NTs19m3NcWBwC?cluster=devnet) |
| feeds record | 13,761 | 5,000 | legacy | [4onv5Shz…](https://explorer.solana.com/tx/4onv5ShzPrSbuPXY6oiQU1YDsya4gtkoS4bt96sqhJK3sPfBjGxhVfyRbvRMDH4yAmjmruau2i9hn42AMDCZtQJL?cluster=devnet) |

### The attested seat on Google Cloud: a pool request, the consumer, the sentry

The seat is the TDX seat above (`H5NAcYMN…`, image `09be30c9…`, platform `4b2fa09f…`, the image of `4b7a520`).
Requests from the Mac with the binaries of `4b7a520` (requester `Fs5knj6E…`), all at the stock fees: the seat's profile
entry names its account and address and no fee.

**A checked pool request, served by the listed bb2 prover through the attested seat.** `request create … --pool --seat
tdx --prover 9jCYhUZS…` (api.kraken.com `/0/public/Time`, `TLS_AES_128_GCM_SHA256`, check tags+close, the stock floors: seat 90.2 DREGG =
`min_fee_checked_aes128` 86 + 4.2 for the template's KiB, prover 92.2): request
[`79boSm6Unqsks8ZUUSvQC23tEVDWHij8r1sy5Gx5VUiT`](https://explorer.solana.com/address/79boSm6Unqsks8ZUUSvQC23tEVDWHij8r1sy5Gx5VUiT?cluster=devnet), FULFILLED `1797131686`, its
commitment carrying the seat's appraisal (image `09be30c9…`, platform `4b2fa09f…`, TCB UpToDate); settled (prover 92.2, the seat's
owner 90.2, builders 9.12 DREGG); closed by the requester.

| step | CU | transaction |
|---|---:|---|
| system + system + write + create_request | 23,139 | [KNNsQcua…](https://explorer.solana.com/tx/KNNsQcuaSSAT6swHF8eHg6Nc7rrEUCsHJDRY2LNGN7FEsTVvzXRrAopN3NT1SBn1vXuw2SznUMJ2HiNwQgZwXhp?cluster=devnet) |
| system + system + write + commit (the prover) | 78,942 | [5pHdvKkj…](https://explorer.solana.com/tx/5pHdvKkj7G83mAFTcViMYqbcRz8texqo2VVzmm7zKCG1JxbR9QqVnW8bnRRRVVhsL5Z3X7AyPHYmkY37PRkarqtX?cluster=devnet) |
| release + open (posted by the seat from inside the TD) | 235,139 | [2me4X4md…](https://explorer.solana.com/tx/2me4X4mduFnegKmGettQnDdRsVyqRAK9kcG5oKtgrN5BH49R5anCFbBKqNiCyjkBExv8d13AXN74gh6mpwXJSvJ8?cluster=devnet) |
| open + settle + close_buffer (the prover) | 28,719 | [M6sXcP3q…](https://explorer.solana.com/tx/M6sXcP3qMDKeBecLDWEVLDBkb3sSEhhtZHA4SCdBWb8jQjtdrGtu3maFAFbndAMmfi9ugBmTvHrJj9GTycd9pqq?cluster=devnet) |
| close_request | 5,753 | [2WZfQ2wX…](https://explorer.solana.com/tx/2WZfQ2wXsjmTJpbdRV9TPyFgh6J7bCvky6kAm7f7L8XGRxqCZ3j8mTYgu8MvnPqhnNW2ZCXd4mv3PBGhkVT7Pyeu?cluster=devnet) |

**Post-evacuation verification (`hbox` pool prover + GCP TDX seat, zero `bb2` dependency).** After stopping all `bb2`
daemons, closing `2YTP2FDV…`, and moving `prover`, `keeper`, and `drip` onto `hbox`, a checked `TLS_AES_128_GCM_SHA256`
pool request [`4iUFsntaZoKt3PCPSTe6LhKNUWWewTQrwCMknetiLndo`](https://explorer.solana.com/address/4iUFsntaZoKt3PCPSTe6LhKNUWWewTQrwCMknetiLndo?cluster=devnet)
(`request create … --pool --seat tdx --prover 9jCYhUZS… --suite aes128`) was fulfilled by the `hbox` prover from its
warm prepared TDX session in 17.2 s (`1797133482`, slot `532491724`, settled and closed:
[38MPgmTt…](https://explorer.solana.com/tx/38MPgmTteQKLTqEqGKoAUUrw6XMi3eDk6n6WSaAWzJYqjpNq4kfFCW1x9WqnwsdYVvwHp29H7uMqq6cZg1fEs9TY?cluster=devnet),
[4tPjxZgc…](https://explorer.solana.com/tx/4tPjxZgcRzc4BEyt7JfotcNstLNJPZoYwt1YpuHXAXdexNX6TPM8ieCaQ6rb4deqRbeycPbNDi9gLFhe3bXEApNs?cluster=devnet),
[SkoPiKLS…](https://explorer.solana.com/tx/SkoPiKLSizJ2AZHunW7frmgWihdmgJWQHhkcypdPWkdKU5UM8XkNtNQqwagPQLjXyu19D49YYeQhpzGL52Hj6Ca?cluster=devnet),
[5Zu2ngop…](https://explorer.solana.com/tx/5Zu2ngopWKf2ZwQkZLtxk8d42aEkmGo2yRyqqLtXrYWLzbuq5bZwsEycRh8skQRH2uJGoGPBKbZGE7YFDkXpgHUX?cluster=devnet),
[PGNfXXbW…](https://explorer.solana.com/tx/PGNfXXbWvgA8EYXgbHcoX4gCw7sM1WbKZ4xEJ4xds7RNkhwWGC5mWRCee6j5eUZsCoCi9WPqpqPX8WWk2pmNL1w?cluster=devnet)).

Earlier runs of the example consumer and watchtower sentry against the previous TDX image (`e94dfaba…` of `2e16c1d`) are kept below for reference:

**The example consumer accepting by image and platform, and refusing otherwise.** The consumer
`GkTEJQVs1Q8wdjPbKNgQmGUc6AfRt7f7KrbFm99wgH2V` (`consumer init --any-seat`, the stock fees, then `init-attested --root
intel --image e94dfaba… --platform 4b2fa09f… --platform 4b804665…`, the two published `c4-standard-2` firmware
builds; policy `9z7xC7aZFH4HXp6KhUxKGXmtkHj6PoxGLjKY9DFiuLQh`) asked twice by CPI naming the attested seat (`consumer
ask --nonce 1|2 --seat tdx`); the bb2 prover answered both.

| | request | consumer ask | commit | release + open (the seat) | open + settle + close_buffer | consumer's take |
|---|---|---|---|---|---|---|
| nonce 1 | `GdeVT8opFQyKMVVjrozZGgERR3ErnJ2BmHL35G44cyC8` | [4kh1KGif…](https://explorer.solana.com/tx/4kh1KGifqi9MbksWM2az7LX4qt6rdHG9tFLN4dEiNWo2WsR8hRZVCdvBGZtCPeypu4DjJw5zA2YvC6dRjAFuKWgB?cluster=devnet) | [4dfRd4S7…](https://explorer.solana.com/tx/4dfRd4S76g4kR3QPwSZZwpamirF5nmXfVg32mm51vGMa1mvsfSDo5JnGhXjVqrvtwYBrcXbEeE247FyBDK9ErQpr?cluster=devnet) | [KYJFqpXi…](https://explorer.solana.com/tx/KYJFqpXiBi6BF45GwuV6nr7QQy9UL4DaR3QT7RJ7mfUe7yhERpFUXnBY15yzhiVBZjEEGQFdAtuSaudmiJ1H9CH?cluster=devnet) | [2UZtctiJ…](https://explorer.solana.com/tx/2UZtctiJ98c38Zj5uP6areeXZTTDB6HqymjVPhJeMcqwViQkgrCsQ6VULUmSLJ6jcvkPQxV1VN9ngK7fdgEZETeF?cluster=devnet) | `use-attested` + close, answer `1797111470`: [3KGixHVM…](https://explorer.solana.com/tx/3KGixHVMdEoQooyNDXa58K5JbvcVHzpGA84LbartWJE3STYpW2kzychXJxoqpTxupCaE4MNgg2shCHWCe4khqe4E?cluster=devnet) |
| nonce 2 | `AbDg27mkpWMPEfr2QqqJHkmbjX1FJSRFhbvddb6y8Lu` | [3iAMXzAi…](https://explorer.solana.com/tx/3iAMXzAivz1KQZsWtat1kBsckGkmnMeXi92QWZWcjcZPT1E7et84MgV1jXrkVYoP2TG3jbxZhuYd5TTq4zGHFhmc?cluster=devnet) | [5X57DWLK…](https://explorer.solana.com/tx/5X57DWLKGcmy4MuxGetTCT3Tv4238mjYHqeztw9S7LhowVKkgYYAsQtVjNi8szpEEYPb7gpJrXRhBQtRn8XPKDvb?cluster=devnet) | [34pPo35g…](https://explorer.solana.com/tx/34pPo35g1XbSKcMb7uHNcR4sJcU14JPpzvR3HHruw4rdJiYbyVA2ZSWFCFqZTQkMrxinwR2nvmWSeQ6jWChaAngm?cluster=devnet) | [5cNrzQ1x…](https://explorer.solana.com/tx/5cNrzQ1xGZDYazUHZFp7xJskVzYFpvg1N9Nyjmcpq6VucE5vvFTaU8rbVdLRd5bWaSYrxpUP3ghGaVZKNSUsambw?cluster=devnet) | refused, then taken, answer `1797111517`: [35nt91Zm…](https://explorer.solana.com/tx/35nt91ZmDgRGfse8243qNnPFaGcJiQuLfBrhUTpiHJPaEKFoBCzNDzvw4d7SAjebbY3PxVpZTQqbkDbap3dVSfRV?cluster=devnet) |

Before nonce 2 was taken, `consumer set-attested` replaced the policy twice and `use-attested --nonce 2` was refused
under each: with only another image listed (`49fea211…`, the first boot's) the program said `IMAGE: an image the
consumer does not list`; with the image on `4b804665…` alone, `PLATFORM: a listed image on a platform the consumer does
not list`. Back to the image on both platforms, the consumer took it. (Policy transactions:
[HTd6SPLY…](https://explorer.solana.com/tx/HTd6SPLY5BdQCBZebhAmuCTW4BGHABCqsRbLd5A6J7Uf3igXmQ1GU8XjewYho43JZqPPvRT9By9VLawHe6QpHtK?cluster=devnet),
[4nppotZu…](https://explorer.solana.com/tx/4nppotZu6ys9HDpMXr44rrGw18YQv5dCewJYVCaGQpELxB3fnsC3qxC93XLSsHfFcoXrPzXMku5saTodDQtWUUM5?cluster=devnet),
[25G7eSaf…](https://explorer.solana.com/tx/25G7eSafHKLkf2V1yjpTRmjpMY6fQWkp9SMXLd1xXj1gCtJ8c53hZX4njWWwtcifjq6jZggGNzBThS1QzsyvApHR?cluster=devnet).)

**The watchtower sentry accepting a reading through it, at the stock fee.** A crates.io sentry whose admin is the
seat's owner, [`9PPGmuHtskNzWRFxNLTuT8xJa5DNwzeNVmkiyn2d5SdK`](https://explorer.solana.com/address/9PPGmuHtskNzWRFxNLTuT8xJa5DNwzeNVmkiyn2d5SdK?cluster=devnet), lists no seat
by address and takes any attested seat running image `e94dfaba…` on `4b2fa09f…` or `4b804665…`. `sentry track anyhow
1.0.100` (artifact `9mRiP1ULBFNedWHBKLisxgksdeVv1PG6RXbvgQevcQYE`), then `sentry request anyhow 1.0.100 --seat tdx`
(self-proving from the Mac; crates.io under TLS_AES_128_GCM_SHA256; seat fee 86 DREGG, the stock
`min_fee_checked_aes128`; a 47.9 s session): request `GJLCd6JStUh2W4D8vhNnhwr184qMonjxiGPAzZinsJpd` FULFILLED, recorded
1/1, settled and closed:

| step | CU | transaction |
|---|---:|---|
| create_request | 25,900 | [3scCtiWL…](https://explorer.solana.com/tx/3scCtiWLtVj7cJqKDoE2EHUUAKvXZwUSmL4jcsbKMdzpLcUEV27FY8UYE3MU64QHSsjAWFpwLNwXpdTNWDZcsR1k?cluster=devnet) |
| system + system + write | 1,357 | [4SD1uytN…](https://explorer.solana.com/tx/4SD1uytNoZDbNm3fsv9EXG9QETLwZvUsx7cUtU4PXPVAcNT4whVdCvdAG4BuYBFAWN81CxdtEvXg2dqVWB2zUYdS?cluster=devnet) |
| write + commit | 73,707 | [4peqYxk6…](https://explorer.solana.com/tx/4peqYxk6Qsn9SBobtuZFkhQHN9BfKkNb6TpgZyPHXa5DqGUiGDHgSQYbS8FGt5YXNKWKb79ptoHQsiX2ZjtUSCj5?cluster=devnet) |
| release + open (the seat) | 585,539 | [5RZcaV57…](https://explorer.solana.com/tx/5RZcaV57KrosKKYiDREXMbyrHYKVpktceA461dvizutB9mS4dH8ayehoBPyqhHNwAPAddQvebay2SWiBEXiteNBv?cluster=devnet) |
| sentry record + settle + close_buffer + close | 38,711 | [2YJDXhrN…](https://explorer.solana.com/tx/2YJDXhrNWNMXFLDoJLCvTDoMaEZBeHuTv2HNsN5sPazn9HC1j992dWzYH7xt4k8t7emSUQu1ybwbMkQwE9FGkCGo?cluster=devnet) |

The same three flows, and a tab seat through the GCP relay, ran on 2026-12-12 between 18:30 and 18:40 UTC against the
first boot's seat on the deployment before (image `49fea211…`; its requests are closed and its program is gone).

### The explorer's and the watchtower's recordings

`EXPLORER_RECORD=1 node --test explorer/test/page.test.mjs` recorded `explorer/test/devnet-{overview,sentry,
4pwjoHAw,HtMCoXaM,CBDX1fJW}.json` from the runs above (the closed self request, crates.io's document for
anyhow 1.0.93 read for the sentry, the pool request). `APPS_RECORD=1 node --test sol/apps/test/pages.test.mjs`
recorded `tape-watchtower.json` from `Dce1qwyP…`; the offline replay passes 19 (2 need live writes).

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
- **Sessions over a WAN.** A cold authenticated session from the Mac took 77 to 166 s here (90.9 s for a plain
  self request, 276.6 s through the relay to a tab), against 20 to 60 s for the keeper on bb2 itself; a session
  prepared ahead ran 24.4 s from its bind.
- **Rent.** 2,575 lamports a byte with the 128-byte overhead, as mainnet-beta (a local `solana-test-validator`:
  5,080).

## What it cost

The `pqtlsn-deploy-2` lane began this deployment with the deployer at 84.108002071 SOL and 900,830 test DREGG.
Closing the six programs of the deployment before returned 1.911850850 SOL (86.019852921); deploying the six new ones
took 2.262209850 SOL (83.757643071), of which 2.255221050 SOL is their rent, held while they stay deployed. The
deployer then funded the role keys (2.006 SOL in all: 0.3 each to the two seat owners and the prover, 0.15 to the
keeper, 0.5 to the requester, 0.2 to party B, 0.05 to the OSV sentry's admin and 0.206 to the silent seats' owner, of
which 0.105 came back) and paid the two attestations' deposits, ending at 81.921248746 SOL and 896,765.2555 DREGG.

Over every key this deployment used (the deployer, the seat owners, the prover, the keeper, the requester, party B,
the OSV admin, the silent seats' owner), SOL went from 86.053868 to 85.518241: 0.535627 SOL, of which 0.343370 is the
programs' rent beyond what the old ones returned and the rest the rent still held by the seats, sentries, artifacts,
attestations, topic, sponsorship and the kept request, and the transaction fees. Test DREGG only moved between these
keys and the builders' wallet (the deployer), but for what the two attestations, the topic's sponsorship and the open
requests still hold.
