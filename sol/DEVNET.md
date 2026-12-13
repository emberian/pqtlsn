# sol-pqtlsn on devnet

**These program ids are not stable.** The programs are upgradeable by one devnet key and are redeployed,
recycled and closed whenever the code moves (ember's ruling, 2026-12-10). Do not pin them, and do not hold
anything on devnet you expect to keep. Nothing here touches mainnet-beta; the DREGG below is a look-alike
test mint, not the real one.

Deployed on 2026-12-12 by the `pqtlsn-deploy-2` lane with the deployer key `4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP`
(also the upgrade authority, and the builders' wallet of these builds). Cluster checked before the first
transaction: genesis hash `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG` (devnet).

## What is deployed

Every program is the build of `1b44a7f` (requests `PQSLREQF` with a declared suite, seats `PQSLSEA3` with Jorts keys
of height 16, attestation records `PQSLATT4`, the consumer `PQSLCONA`, the registry sentry `PQRSNTR4`, lockfile
attestations `PQLKATT6`, feeds sponsorships `PQFSPN04`, conditional payments `PQESPAY1`), deployed fresh at these ids
on 2026-12-12 between 21:01 and 21:03 UTC. `solana program dump` of each matched the file below.

| | address | built from | SHA-256 of the `.so` | size | rent held |
|---|---|---|---|---:|---:|
| sol-pqtlsn | [`FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb`](https://explorer.solana.com/address/FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb?cluster=devnet) | `1b44a7f` | `7f3e1e3f570d930c81007e6289d80dee0c7547471c31b6d148c5bac9b89a6b06` | 425,152 B | 1.095211875 SOL |
| example consumer | [`F2CWb17RGdiMa4DTZxk7LbbNwBh9Zjhza6fMWzXcCsib`](https://explorer.solana.com/address/F2CWb17RGdiMa4DTZxk7LbbNwBh9Zjhza6fMWzXcCsib?cluster=devnet) | `1b44a7f` | `1baf29bc385e4420b81e89095cfc30a22e92035f339ec36a9425db40af546f62` | 56,328 B | 0.145490075 SOL |
| registry sentry | [`9Lr7roZLtrFMox8ryiiAb8Zm9VQdgejm9E76hBgGQq1P`](https://explorer.solana.com/address/9Lr7roZLtrFMox8ryiiAb8Zm9VQdgejm9E76hBgGQq1P?cluster=devnet) | `1b44a7f` | `51dd05387c429e5ea761ffa386ea5dfe5bf1a294e4ac86a9eb6ffe5899cc14dc` | 75,752 B | 0.195506875 SOL |
| conditional payments (escrow) | [`33xxZQhFCBv5EnBXLndKUkwqqBp2dHAtTcQK7nt3wTgT`](https://explorer.solana.com/address/33xxZQhFCBv5EnBXLndKUkwqqBp2dHAtTcQK7nt3wTgT?cluster=devnet) | `1b44a7f` | `e13d68448bf67c6c3e7799ceb958faec024d68649ee569e2847b617d4297ec0b` | 67,264 B | 0.173650275 SOL |
| lockfile attestation | [`3APsKsVfativarp96qeeGXC9GBB9A72pJfcVNQgXSnYX`](https://explorer.solana.com/address/3APsKsVfativarp96qeeGXC9GBB9A72pJfcVNQgXSnYX?cluster=devnet) | `1b44a7f` | `990c9cd44b6e4de221b55f2e093b93bcfec82803b646e0a714fcc9c1dad4d272` | 134,936 B | 0.347905675 SOL |
| feeds | [`EcXhGRQNn24QzLj7tNti3jnps5S1x3pqB7bAeDTQY9zV`](https://explorer.solana.com/address/EcXhGRQNn24QzLj7tNti3jnps5S1x3pqB7bAeDTQY9zV?cluster=devnet) | `1b44a7f` | `698981623cbb015f25c8b58c49833a51c87fe4a0b5605c99f1859e5c1e4b8ffd` | 124,784 B | 0.321764275 SOL |
| DREGG (devnet test) mint | [`3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca`](https://explorer.solana.com/address/3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca?cluster=devnet) | | Token-2022, 6 decimals, mint authority held by the drip `FZ48JBFSQAnvpnmsinS2AHbDd8VjEZT4rDrpMsqVzexG`, no freeze authority, metadata pointer and update authority disabled | | |

| program | deployed by | transaction |
|---|---|---|
| sol-pqtlsn | `solana program deploy` | [c689MFGK…](https://explorer.solana.com/tx/c689MFGKGY1EqTYqsvywTAwwBkepagAbNWWwif6koh6oA8cLNYnW47D7FHS54cP1VAHgGrehiXGjYqrdQ7mQ1Pm?cluster=devnet) |
| example consumer | the same | [3ZHFHY5z…](https://explorer.solana.com/tx/3ZHFHY5zJg17WEkYKkCEwMH6Ec1QauzQU1HeHR4A59w5zPanwVp5RxPTjVLjKVe7D7vCyMeZFpofTdXDngGQoYBf?cluster=devnet) |
| registry sentry | the same | [aX1jrVtW…](https://explorer.solana.com/tx/aX1jrVtWUzzzvBGQx8KT21gvjwzxyodNr3huQ7DBncSPD3ki84HNbNvrqS3akR8MwXojziAY4cDZWnY4K46vQdq?cluster=devnet) |
| conditional payments (escrow) | the same | [2x6hRQdm…](https://explorer.solana.com/tx/2x6hRQdmN9jbKe19dqZe82iqxEURYte9asarchpdbtRH6EzhCm5M4FPEzctYhV67UxLhEUgUQaAQeU5cC327AKi?cluster=devnet) |
| lockfile attestation | the same | [4wGhKMPW…](https://explorer.solana.com/tx/4wGhKMPWMYViVbMpcknq9VN5gicBancMjyWJHQojcEn8xjJtr7WGsiDgp19uPdHGLFoXQJtMJusRNkejtfWtpTWX?cluster=devnet) |
| feeds | the same | [4YshQ7W1…](https://explorer.solana.com/tx/4YshQ7W17UCrobkttLb6oGFGSsDAFogWum7JPNEEBKm7wvRWmwDJStZy77Y5R2EPnq1LH3hXPragmwaV8PhHEB3e?cluster=devnet) |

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

The deployment before this one (2026-12-12, built from `16cd32e`) ran at other ids; its six programs were closed on
2026-12-12 at 21:00 UTC (2.255191050 SOL of rent back to the deployer) and what they owned is gone with them:
sol-pqtlsn `4K4rD8YT…`, the consumer `E167DTtt…`, the registry sentry `7zpU9d9r…`, the escrow `BpYwJ6CL…`, the lockfile
attestation `5vxpm1W2…`, the feeds `4HRAKNEJ…`. **The "Seats" and "Google Cloud" sections below reflect the live
`2e16c1d` deployment (`sol/ops/devnet-soak.toml` and `sol/apps/lib/chain.js`); the "Runs" section further down still
documents the earlier `16cd32e` runs until redone.**

## Seats, a prover, a keeper and a relay that stay up

Each was set up as `docs/RUNNING_A_SEAT.md` and `docs/RUNNING_A_PROVER.md` give it: `pqtlsn-sol init --cluster devnet
--keypair <its key>`, then `seat create` / `seat run`, `prover run` or `relay`, with the binaries of `2e16c1d` (`1b44a7f`
with the cluster table naming these ids; built on bb2 from an export, `pqtlsn` `92b7750a…`, `pqtlsn-sol` `f5bcd819…`,
and copied to persvati). Each runs detached under `swarm-build`'s cgroup with a PID file; each directory's `start.sh`
refuses to start a second copy, and reads the binary directory from the file `bin` beside it. The Solana keys are the
previous deployment's (made on their own machines, funded from the deployer); the seat seeds are new, made by
`seat create` (a height-16 Jorts key: 3.2 s on bb2's 32 threads).

| | account | key (pays, is paid) | reached at | directory | stop |
|---|---|---|---|---|---|
| bb2 seat | [`4v8NQk8sTnjFBDBncGNHsPL9TaWpNFaXR9e6fRbeZCnY`](https://explorer.solana.com/address/4v8NQk8sTnjFBDBncGNHsPL9TaWpNFaXR9e6fRbeZCnY?cluster=devnet) (link key pin `04f6fe68…`) | `4L2m9w6m5QmNZv3XgRKiNKLBgNXPXQYv8pZfmeKBRwBo` | TCP `2.31.77.40:47910` | `/home/build/pqtlsn-devnet4/seat/` (profile in `home/`, seeds in `home/devnet/seat-bb2/`) | `ssh bb2 'kill $(cat /home/build/pqtlsn-devnet4/seat/seat.pid)'` |
| persvati seat | [`CSaxBwJ4TQWAuqUk4fZ4PgUGCoTTdmNcdtzr8Uw9RNND`](https://explorer.solana.com/address/CSaxBwJ4TQWAuqUk4fZ4PgUGCoTTdmNcdtzr8Uw9RNND?cluster=devnet) (link key pin `723d5df5…`) | `CKtGjWedZHfF2wbHYjog1eWTbWQsMwFqawmZqdnm4yRu` | TCP `192.168.50.120:47920` (home LAN only) | `/home/ember/mdpool/pqtlsn/devnet4/seat/` | `ssh persvati-lan 'kill $(cat /home/ember/mdpool/pqtlsn/devnet4/seat/seat.pid)'` |
| bb2 pool prover (`prover run`) | prover `9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn` (ML-DSA pin `b699e1f5…`) | itself | dials its seats (`bb2` `127.0.0.1:47910`, `tdx` `35.208.78.86:47910`); tabs dial its direct endpoint, WebTransport UDP `2.31.77.40:47930` | `/home/build/pqtlsn-devnet4/prover/` (registration in `home/devnet/prover-direct/registration.hex`) | `ssh bb2 'kill $(cat /home/build/pqtlsn-devnet4/prover/prover.pid)'` |
| bb2 keeper | `8quHEZ44AvCGT3dHB1uYHt9reFyEBbnM5z9xsKpxxuxU` | itself | dials the bb2 seat at `127.0.0.1:47910` | `/home/build/pqtlsn-devnet4/keeper/` (`keeper-loop.sh`, `keeper.out`) | `ssh bb2 'kill -- -$(cat /home/build/pqtlsn-devnet4/keeper/keeper.pid)'` (the loop and a pass in flight) |
| bb2 test-DREGG drip (`sol/apps/drip.mjs`) | `FZ48JBFSQAnvpnmsinS2AHbDd8VjEZT4rDrpMsqVzexG` | itself | on-chain (0.001 SOL sent pays 1,000 test DREGG, once per wallet) | `/home/build/pqtlsn-devnet4/drip/` (`run.sh`, `run.pid`) | `ssh bb2 'kill -- -$(cat /home/build/pqtlsn-devnet4/drip/run.pid)'` |
| GCP attested seat (TDX, `pqtlsn-seat`) | [`CdJm1cQYozaWYznb3wyxHhR3qj9hr47vThg3isbo722M`](https://explorer.solana.com/address/CdJm1cQYozaWYznb3wyxHhR3qj9hr47vThg3isbo722M?cluster=devnet) (link key Keccak `b8a8e128…`, image `e94dfaba…`) | owner `5Kiu1Zv6KgLQ1jJn6cvAb292h23tz2WX3GZ4VyX67K8B`, payer `FJiPwk7h7W2jvucjHaGQXg69Gus3N7G6yZeCPohJAja9` | TCP `35.208.78.86:47910` | Google Cloud, us-central1-b (below) | `gcloud compute instances delete pqtlsn-seat --zone us-central1-b` |
| GCP relay (`pqtlsn-sol relay`, open admission, `pqtlsn-relay`) | | | WebTransport UDP and provers TCP, both `35.209.111.99:47970` | Google Cloud, us-central1-b (below); registration `/var/lib/pqtlsn-relay/home/devnet/relay/registration.hex` | `sudo systemctl stop pqtlsn-relay` on the instance |

Before stopping one, check that its PID file still names it: `tr '\0' ' ' < /proc/$(cat <pid file>)/cmdline` shows
`pqtlsn-sol seat run bb2` (or `seat run persvati`, `prover run`, `sh …/keeper-loop.sh`, `pqtlsn-sol … relay …`).
Never start a second `seat run` on a seat's keys or restore its journal (`docs/RUNNING_A_SEAT.md`).

- The seats serve any host (`serve.servers` unset), both engines, at the stock fees `seat create` writes (67 DREGG;
  under the response check 108 declaring ChaCha20-Poly1305, 86 declaring AES-128-GCM, plus the per-KiB, per-request,
  per-response-record and per-response-KiB terms), with an 8,192 MiB budget on bb2 and the stock 4,096 MiB budget on
  persvati, an 18-bit hello puzzle, and 8 failures per hour per prover key. bb2's seat holds one session a prover
  prepared ahead, for any key against a 22-bit puzzle (`limits.prepared.puzzle_bits`).
- The prover's profile section: the stock prover fees (69 DREGG; under the check 110 declaring ChaCha20-Poly1305, 88
  declaring AES-128-GCM, 4.2 a started KiB of template), `max_bond` the stock 395.64 DREGG, any server, seats
  `["bb2", "tdx"]` (`bb2` `4v8NQk8s…` at `127.0.0.1:47910` and `tdx` `CdJm1cQY…` at `35.208.78.86:47910`), `poll_s` 10;
  `[prover.warm]` one session prepared ahead with `bb2` for one request of up to 768 B (authenticated, X25519MLKEM768,
  TLS_AES_128_GCM_SHA256, held up to 566 s and prepared again); `[prover.direct]` bound on `0.0.0.0:47930`, published
  as `2.31.77.40:47930` (`wait_s` 90). Its registrations for the coming fifteen epochs are in `sol/apps/lib/chain.js`
  (`SERVICES.devnet.proverDirect`).
- The keeper is a shell loop (`keeper-loop.sh`, 6 GB cap): each pass `pqtlsn-sol lockfile keep --rounds 1` and every
  tenth `pqtlsn-sol lockfile watch --rounds 1`, then 60 s of sleep. The live OSV sentry address is
  `FhSXcwV3XZGG6FQDpSkvNXu7n7KAB5EpEyyAfiCv3vrm` (`sol/apps/lib/chain.js`).
- The relay (Google Cloud's since 2026-12-12; bb2's relay at `2.31.77.40:47970` is no longer devnet's) admits any
  prover that proves its key may commit an OPEN request of the program (no list), with the default bounds (32 sessions, 256 MiB a session, 4 GiB of egress a UTC day).
- Health checks for this deployment run read-only via `pqtlsn-sol --profiles sol/ops/devnet-soak.toml status`
  (`docs/OPERATING.md`).

## The attested seat and the relay on Google Cloud

Two instances, made on 2026-12-12 by the `pqtlsn-vms` lane (the seat made again at 21:19:33 UTC from the image of `2e16c1d`, after devnet's redeploy), labelled `pqtlsn`, in the cheapest zone the attested
seat guide lists as working (`us-central1-b`). Both use the Standard network tier (200 GiB a month of internet egress
from the region free, then $0.085/GiB) and a reserved static address, so a restart keeps the seat's endpoint hint and
the relay's address.

| instance | machine | zone | address | created (UTC) | hourly price as created (list, us-central1, 2026-12-12) |
|---|---|---|---|---|---|
| `pqtlsn-seat` | `c4-standard-2`, Intel TDX, on demand, `--maintenance-policy TERMINATE`, 4 GB `hyperdisk-balanced` boot disk from the image `pqtlsn-seat-devnet-mainnet-019eaf0c` | `us-central1-b` | `35.208.78.86` (`pqtlsn-seat-ip`), TCP 47910 open (firewall `pqtlsn-seat-devnet`, tag `pqtlsn-seat`) | 18:25:11, again 21:19:33 (the first two tries at 21:14 and 21:16 met STOCKOUT in us-central1-b) | **$0.096866/h** (2 vCPU × $0.03465 + 7 GiB × $0.003938; the catalogue lists no TDX surcharge for C4) ≈ $70.71 a month, plus the disk ($0.08/GiB-month: $0.32 a month) |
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
gcloud compute images create pqtlsn-seat-devnet-mainnet-019eaf0c --source-uri gs://<throwaway>/disk.tar.gz \
  --guest-os-features UEFI_COMPATIBLE,TDX_CAPABLE,GVNIC --labels pqtlsn=devnet-seat
gcloud storage rm -r gs://<throwaway>
gcloud compute addresses create pqtlsn-seat-ip pqtlsn-relay-ip --region us-central1 --network-tier STANDARD
gcloud compute firewall-rules create pqtlsn-seat-devnet --allow tcp:47910 --target-tags pqtlsn-seat
gcloud compute firewall-rules create pqtlsn-relay --allow tcp:47970,udp:47970 --target-tags pqtlsn-relay
gcloud compute instances create pqtlsn-seat --zone us-central1-b --machine-type c4-standard-2 \
  --confidential-compute-type TDX --maintenance-policy TERMINATE --image pqtlsn-seat-devnet-mainnet-019eaf0c \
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
gcloud compute images delete pqtlsn-seat-devnet-mainnet-019eaf0c
```

**The seat.** The `devnet-mainnet` image of `2e16c1d` (`seat/image/RELEASES.json`; one devnet identity on 47910 and two
mainnet identities on 47920/47921 in one TD): its host input has a `devnet` entry only, so both mainnet identities
print `not_run` at boot and stay down; nothing in it touches mainnet, and no mainnet key or funds exist for it. The
devnet identity's owner `5Kiu1Zv6KgLQ1jJn6cvAb292h23tz2WX3GZ4VyX67K8B` and payer
`FJiPwk7h7W2jvucjHaGQXg69Gus3N7G6yZeCPohJAja9` are keys made for it (the owner keypair is in the instance metadata, as
the guide says; it holds this seat's fees and nothing else); the RPC key is a Helius key. It serves any host, both
engines, at the stock seat floors (86 DREGG for a checked AES-128-GCM session), at most 3 sessions of its own in a pool
of 4 and 5,376 MiB (`pool_fits: yes` on its `image` line).

| | |
|---|---|
| seat | [`CdJm1cQYozaWYznb3wyxHhR3qj9hr47vThg3isbo722M`](https://explorer.solana.com/address/CdJm1cQYozaWYznb3wyxHhR3qj9hr47vThg3isbo722M?cluster=devnet), attestation record `396MKRntmxx8Dtis72attozc56zbGQknBo1GM6KYFN7q` |
| endpoint | TCP `35.208.78.86:47910`, link key Keccak-256 `b8a8e12890c0648babbeb1761c4bfb57ec5bfdcb99747b1daac71f387eaeba23` |
| image | `e94dfabae4cec8512b3b95d9ab280f98d9160819d4091e6679bb503ddfd0ad11` (predicted from the build before the boot, and quoted) |
| platform | `4b2fa09feed8ea84e87361155ad7aebff43024d1fb1c169f6716ff5b813ff22e` (`c4-standard-2/8fd75eca`: us-central1-b serves this TDVF build) |
| Intel's appraisal | UpToDate, TCB date 2026-08-12, evaluation 22, FMSPC `20a06d080000`, no advisory |
| registered | 2026-12-12 21:21:02 UTC, [3qCdoct5…](https://explorer.solana.com/tx/3qCdoct5PmQ6abGZGUj5NSSTVKx3P4KAEWPVPCXoQrc4cQGaKPDkP8du62GdoUyz4TpEbhQfrdoGHygX6VRReE7Q?cluster=devnet) (`CreateSeat` + secp256r1 + `RegisterAttestedSeat`, 107,824 CU, 3,752 B v1), attested until 2026-12-14 21:21:02 UTC |
| collateral | Intel's for FMSPC `20A06D080000`, fetched and posted by the seat's own supervisor from inside the TD as soon as its first quote named the platform: 6 items in 19 transactions paid by the payer ([23szM8pp…](https://explorer.solana.com/tx/23szM8ppsMBiRjgUUPnVAATnYuqgrDfQW4HL7h6HJsr7ppd8Mkobvm1ABDAXATTVcgKHoehDtvaztuKpMiHamG8a?cluster=devnet) to [3Na1euSw…](https://explorer.solana.com/tx/3Na1euSwXQMUW8DCD7mnkaJQLfRBBggmmw4Af5w6DMtqxsmEkYGuZ5MXgTK7YhySgoTZdGAKmitymEUWuvUN8rjX?cluster=devnet), 10.55M CU), 30 s after boot; the second registration try took. A `collateral post` from the Mac afterwards found every item as new as Intel's and sent nothing |
| stop | none from outside but deleting the instance (no shell in the image); its seat is closed by the next boot's supervisor or `pqtlsn-sol seat close` |

**Is it alive.** Three things to look at, none needing access to the instance's insides:

- the console: `gcloud compute instances get-serial-port-output pqtlsn-seat --zone us-central1-b | grep -E
  '"ev":"(registered|attestation_valid_until|collateral_kept|register_refused|identity_exited|clock)"' | tail`. Every
  12 hours the devnet identity registers a fresh quote (a `registered` line, then `attestation_valid_until` two days
  on); `collateral_kept` names the next collateral round (`next_round_unix`, every 12 hours; it posts a document only
  when the chain's copy is three days old or Intel's says something new); `register_refused` repeating every 20 s is
  the failure to look for. `clock … serving: yes` every 30 s means its clock guard admits sessions.
- the chain: `pqtlsn-sol show CdJm1cQYozaWYznb3wyxHhR3qj9hr47vThg3isbo722M` prints the seat account's `attested until`
  (its `ATTESTED_UNTIL`, two days after the last registration: 2026-12-14T21:21:02Z after the first; it moves forward
  12 hours at each renewal), and `pqtlsn-sol seat attest show CdJm1cQY…` says "counts now, for N s more" and the
  collateral's issue date. A seat whose `attested until` is less than 36 hours ahead has missed a renewal.
- the port: `nc -z 35.208.78.86 47910`.

The first renewals fall at about 2026-12-13 09:21 UTC (registration) and 2026-12-13 09:20 UTC (the collateral round,
`next_round_unix` 1797153621). The image's Jorts key lasts 65,535 endorsements or 17,280,000 slots (to slot
549,675,564); then the supervisor starts a successor, a new seat address, on the same port.

The seat of the first boot (`BgHvYXM8…`, image `49fea211…`, built from `2375947` plus the mainnet id, never a
commit's) was on the deployment closed at 20:59 UTC: its accounts went with that program, so there was nothing to
close, and the new boot's supervisor, which closes only seats registered with its endpoint on its own program, found
none.

**The relay.** `pqtlsn-sol relay --listen 0.0.0.0:47970 --public 35.209.111.99:47970` (the static musl `pqtlsn-sol`
of the seat image of `2e16c1d`, `cbb825e2…`, since 21:22 UTC; `da884a18…` of the first image before), open admission, the default bounds (32 sessions, 256 MiB a session, 4 GiB of egress
a UTC day: within the free 200 GiB a month), as the systemd unit `pqtlsn-relay` (`MemoryMax=700M`, restarted by
systemd; stop with `sudo systemctl stop pqtlsn-relay` over `gcloud compute ssh pqtlsn-relay --zone us-central1-b`).
Its registration, rewritten when its WebTransport certificate turns every six days, is in
`/var/lib/pqtlsn-relay/home/devnet/relay/registration.hex` on the instance; on 2026-12-12 it was
`23d16f63bb6262f60b1057f4464a9588b9af0c7c0f76be695751f0c66db30d0a61a3784c2e04a7879dcac314cb14436969625acf3e7e1daf1b25c36aada586cc6447a97b440fb6534f478fe056b41ca876e0ff4eaf84`.
It replaces bb2's relay as devnet's relay. Idle it holds 9.6 MB resident.

## Runs

Every run below used the binaries of `16cd32e` or `18f6548` (the same but for the cluster table), from a Mac on a
home uplink (requester `Fs5knj6EZLoAUjMnsywPVb8jXedBgwJf9MArHY9MJ1pS`) unless it says otherwise, against the seats
above. CU and fees are the transactions' own (`getTransaction`).

### A self request through the bb2 seat, at the stock fee

`ask https://api.kraken.com/0/public/Time --pointer /result/unixtime --type number --seat bb2`: request
[`7YbdQ6nV8CcWacV2heAK4VW92bJcMqgEamPCt4y7r1nA`](https://explorer.solana.com/address/7YbdQ6nV8CcWacV2heAK4VW92bJcMqgEamPCt4y7r1nA?cluster=devnet), seat fee 67 DREGG, FULFILLED (`1797094418`), session 90.9 s
(authenticated, cold, over the WAN), settled and closed.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| create_request | 19,484 | 5,000 | legacy | [2JJTYJxX…](https://explorer.solana.com/tx/2JJTYJxXcc1BmvXrYhB1QQ2RtE6bLpixYqp3hBV2GxrWa7o5WbiJuW9KSZvSzaurghbx19Z3EaPya422r983q4ch?cluster=devnet) |
| system + system + write + commit | 71,508 | 5,000 | v1 | [4HRpX73h…](https://explorer.solana.com/tx/4HRpX73hWvuph6qyhzy4gQFtaDsG1D9ncUL39jPdjwZoHwb7dR9Xo563wcURoCiyXHkessj7scx27sBkutivBCrc?cluster=devnet) |
| release + open | 212,287 | 7,346 | legacy | [59C72xWn…](https://explorer.solana.com/tx/59C72xWnfsZGgW2fMQcEnPQFFd4es3PimiFXFhHx5fGGHwF12MrH4WNg9sGpCfqUvuPQpeEcH7xrfRYDhXGVRfFd?cluster=devnet) |
| settle + close_buffer + close_request | 19,925 | 5,000 | legacy | [4LFJMbCd…](https://explorer.solana.com/tx/4LFJMbCdwC82h8WpuwUjyggxB7xLXuQc5zi2LsidYUvfmzHCFYgMixEDwwU73SV1wP3iXw9YTKGVELkMoQJuKJ6B?cluster=devnet) |

### A pool request under the response check, served by the prover from a session prepared ahead

`request create https://api.kraken.com/0/public/Time --pointer /result/unixtime --type number --pool --seat bb2
--prover 9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn` with every other term its default: the response check
`tags+close`, the response limit from the probe (6 records, 3,072 B), the stock fees (prover 104.55 DREGG, seat
102.1 DREGG, builders 10.3325: 216.9825 escrowed), the template in its template buffer. Request
[`GQXbEW5idd1paZeB3Bv9AH5P4fRoPujQhxXX3PRofrZj`](https://explorer.solana.com/address/GQXbEW5idd1paZeB3Bv9AH5P4fRoPujQhxXX3PRofrZj?cluster=devnet): the prover bound a session it had prepared 505 s earlier, ran
24.4 s from the bind, posted its bond (107.205 DREGG), and the request was FULFILLED (`1797094501`) 33 s after its
creation landed; the prover settled (its fee and its bond back) and closed its buffer, the requester closed the
request.

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| system + system + write + create_request | 23,117 | 5,000 | legacy | [4GpPkdPP…](https://explorer.solana.com/tx/4GpPkdPPpUp1cYUCokF5HWJugFBhRcfV8EV5P8J2yBZopisUpfZRdBJuAmN2TsqMcXgQ4eQJNMNn67QfEhSD3vFy?cluster=devnet) |
| system + system + write + commit | 77,221 | 5,000 | v1 | [4caCaAZ3…](https://explorer.solana.com/tx/4caCaAZ3ZjLEwPpiSmeS8eMwnLEJUkBqoFdj1nYToSzSn13NhgBww5Fu2yspNmBnzZLnq6ehqhiJneSAjotW35TM?cluster=devnet) |
| release + open | 212,066 | 7,343 | legacy | [R5Lff2Ha…](https://explorer.solana.com/tx/R5Lff2Haxu9r8k8BJGFWzb6gi1dihoFf91PYyxyGXicThcWuvpXgWUTDp4iWbp4VtQocJzotFh591zFhM57chqr?cluster=devnet) |
| settle | 17,255 | 5,000 | legacy | [3BfXfRtC…](https://explorer.solana.com/tx/3BfXfRtCso562cj4T2A8zyxV9Zuu3kqAu8fAKmHH4EYC8GfScDD3FjuNrU674mGazhv7NRpMGTBZLJfdtJ6LamtS?cluster=devnet) |
| close_buffer | 2,183 | 5,000 | legacy | [2hENyjda…](https://explorer.solana.com/tx/2hENyjdaGKsPHCSSJSrf8aMWHY7vsEz6LFhgHLNuQmN8NAzGJZoHfhnHrvUyPSFCwRxavDz15BEAA7THdrAu9aT?cluster=devnet) |
| close_request | 5,756 | 5,000 | legacy | [3tjcdj7j…](https://explorer.solana.com/tx/3tjcdj7jecELnqCwP1XVdhTKuUECHVG9XhDTNuQ55TUDRSwWm6VEyJpDrZnA8NTAEhRd3QemmSC6gi4habJGwY8Q?cluster=devnet) |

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

### The registry sentry and a lockfile attestation, flagged by the keeper

- Sentries: crates.io [`4EVNeDf4CqprHncB3vzhg64Mo3zwmRJEE3vFeuTVsTwE`](https://explorer.solana.com/address/4EVNeDf4CqprHncB3vzhg64Mo3zwmRJEE3vFeuTVsTwE?cluster=devnet) (admin the deployer, the bb2 seat,
  crates.io's key `3a5b815e…`) and OSV [`3CBkpgD2NKXEob7Yd5GGQZ7gJPhRKUmY2kNUsV9XQnMU`](https://explorer.solana.com/address/3CBkpgD2NKXEob7Yd5GGQZ7gJPhRKUmY2kNUsV9XQnMU?cluster=devnet) (admin
  `GjjDQQBwbvF2DRgD4Zz7MuWG9GY5oWTBuAbX1hyH7J3z`, api.osv.dev's key `876bcc26…`).
- The subject: `9JNNrMfsoYrPS7sKfH1zHfbXfm57BKiP6gqvYH5gxXWz`, a tiny program the deployer upgrades, whose
  Cargo.lock pins `log 0.4.10` (yanked) and `time 0.3.36` (OSV: GHSA-r6v5-fh4h-64xc): 12 crates.io entries in the
  closure of its package.
- `lockfile attest --as-authority --seat bb2 --quorum 1 --flag-bounty 400 --watch-pool 2000 --watch-slots 1000000
  --osv-sentry …` made [`F5v7BnoTAMYU9y85S2DXrxPvueyEa4tiBiMKH8EyyyVz`](https://explorer.solana.com/address/F5v7BnoTAMYU9y85S2DXrxPvueyEa4tiBiMKH8EyyyVz?cluster=devnet) (bounty 15.94 DREGG a reading, the
  stock default). The keeper's `lockfile watch` flagged it at once: YANKED `log 0.4.10` (request
  [`HdQUeXQocgv5c6EhPHRVz2nN3dYbFZf4ABGkeQ8vXTqW`](https://explorer.solana.com/address/HdQUeXQocgv5c6EhPHRVz2nN3dYbFZf4ABGkeQ8vXTqW?cluster=devnet), crates.io) and, from one OSV batch session over its 12
  entries, `Sweep` and ADVISORY `time 0.3.36` (request [`AnE4nTqCmBsQbch89Qb8h9zoSfiZGBD1P16cf7GTt9Zr`](https://explorer.solana.com/address/AnE4nTqCmBsQbch89Qb8h9zoSfiZGBD1P16cf7GTt9Zr?cluster=devnet)).
- Its `lockfile keep` could not read a batch with the client of `16cd32e`: before any request it found the list's
  template digest other than the one it expected and stopped ("its headers or body differ from the ones the account
  was made with"); the next build's keeper reads it. The attestation stays OPEN until its deadline, when its bounty
  can be reclaimed.
- The entries were then read one by one (`sentry request <crate> <version> --seat bb2`, the keeper's key, 11
  readings and the yank's), and a second `lockfile attest` of the same lockfile counted all 12 readings while posting:
  [`BYDMR2owjHQtiJepexptHHbhEC8UeU8wjzzW7cTUzvj6`](https://explorer.solana.com/address/BYDMR2owjHQtiJepexptHHbhEC8UeU8wjzzW7cTUzvj6?cluster=devnet) COMPLETE at its `Seal`, its deposit only the watch pool. The
  keeper's next watch swept it with OSV and flagged ADVISORY `time 0.3.36` (request
  [`6smEd2f7faRfqj9KdLgRhD6jQVt23vPoNjt7cWaBmcqx`](https://explorer.solana.com/address/6smEd2f7faRfqj9KdLgRhD6jQVt23vPoNjt7cWaBmcqx?cluster=devnet)); its YANKED flag came with the sentry's reading. This is the
  watchtower page's attestation (`sol/apps/test/tape-watchtower.json`).

| step | CU | fee (lamports) | tx | transaction |
|---|---:|---:|---|---|
| system + lockfile create | 15,908 | 10,000 | legacy | [EHs3pzcH…](https://explorer.solana.com/tx/EHs3pzcH6tTwP8mcfNCpZ242v9CMvsA42Qci1bBoPAAm71wscArrCt7rAx2ke1NmmqM2tMRUw8moDbkVvkZL7Jz?cluster=devnet) |
| lockfile post | 10,938 | 5,000 | legacy | [3q3AHYRG…](https://explorer.solana.com/tx/3q3AHYRGwAzRMPwUTfA3gg6QR5nefCQFUC9yRvomxDg7SLLKeQRWpzJhEAH5a8qZnSLkB698Rc9s1nTJdZckzABA?cluster=devnet) |
| lockfile 8 + lockfile 8 + lockfile 8 + lockfile 8 + lockfile 8 + lockfile 8 + lockfile 8 + lockfile 8 | 12,229 | 5,000 | legacy | [f5pGNYX8…](https://explorer.solana.com/tx/f5pGNYX8EWoQkvQpXcWAQEnvKsL5sf2oYzgS2udrSqjyeU3XQvSs779rp3d3B51szgq5F27tMaESGNYqdedQbZF?cluster=devnet) |
| lockfile 8 + lockfile 8 + lockfile 8 + lockfile 8 | 6,190 | 5,000 | legacy | [5RtC3gBL…](https://explorer.solana.com/tx/5RtC3gBLW4AytjrH5ifznzBpxn5jg7UGnzu3t2KnTegAwbBL8z8KpTRisKZanAfsSXoWhzFFHCd4xxkih6cknjFM?cluster=devnet) |
| lockfile seal | 7,478 | 5,000 | legacy | [4QHvnCve…](https://explorer.solana.com/tx/4QHvnCveKpJB7r8fk2eScAKhRhvpbfnZHbsWzFR8SmsddGs9EKjieuXadWbK9iuhXFx8SFfc6GaUVj8SQJiYx5jH?cluster=devnet) |
| lockfile flag | 31,564 | 5,000 | legacy | [BJcYZn9A…](https://explorer.solana.com/tx/BJcYZn9AsqMGqKgyYkLet7CmSxhnSQa9TBMnWciWnsrvgUCrgBPr6zy8Jriwtp29t7ZfbGPniE35dgmJWyKasJR?cluster=devnet) |
| lockfile 7 | 23,987 | 5,000 | legacy | [61UJteQz…](https://explorer.solana.com/tx/61UJteQzpA8GtP94Z1KWCR6vtpdQkShYDmMVNr75nxVLUeP1BJwXq55SMsfDXuSVeu6GWikto4NTupRwfSpHhdU1?cluster=devnet) |
| lockfile flag | 34,374 | 5,000 | legacy | [jABfNhKm…](https://explorer.solana.com/tx/jABfNhKm6PdH5nks6iCA2gZA8TpwfTo1pvMG5aywdAL9kXD1y8LswHtyCmCNfQrYZJ8ZktHABU8we3X5inmK3fp?cluster=devnet) |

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

The seat is the TDX seat above (`CdJm1cQY…`, image `e94dfaba…`, platform `4b2fa09f…`, the image of `2e16c1d`).
Requests from the Mac with the binaries of `2e16c1d` (requester the seat's owner `5Kiu1Zv6…`, the consumer's admin the
deployer), all at the stock fees: the seat's profile entry names its account and address and no fee.

**A checked pool request, served by the listed bb2 prover through the attested seat.** `request create … --pool --seat
tdx --prover 9jCYhUZS…` (api.kraken.com `/0/public/Time`, check tags+close, the stock floors: seat 90.2 DREGG =
`min_fee_checked_aes128` 86 + 4.2 for the template's KiB, prover 92.2): request
[`AjJ721ssSGkRunaczP1vYzGjyrdSuXGzNn7vhUsU2Q1K`](https://explorer.solana.com/address/AjJ721ssSGkRunaczP1vYzGjyrdSuXGzNn7vhUsU2Q1K?cluster=devnet), FULFILLED `1797111397`, its
commitment carrying the seat's appraisal (image `e94dfaba…`, platform `4b2fa09f…`); settled (prover 92.2, the seat's
owner 90.2, builders 9.12 DREGG); closed by the requester.

| step | CU | transaction |
|---|---:|---|
| system + system + write + create_request | 23,139 | [4RhNCGm6…](https://explorer.solana.com/tx/4RhNCGm66amQKtKcnkLjnAG6pS33cjMEw1Gx2QS26EueUjcJsyw4UPp1cUctcw7vYqTAsVoBGu8zcRWH539FmoQK?cluster=devnet) |
| system + system + write + commit (the prover) | 78,946 | [5sggLs3y…](https://explorer.solana.com/tx/5sggLs3ySvFpN4AGTEvTFXHoTU1Lio73PE8VwcNULaA3uW8RGUMCsDKfSsaKAH5y3csL7zzD6vvWEFSnPJ8AKdkv?cluster=devnet) |
| release + open (posted by the seat from inside the TD) | 234,756 | [2AxpKN1H…](https://explorer.solana.com/tx/2AxpKN1H3HEeCnFYn9GXGupP1hQpRxqHuYsfZJeEazCDPR8Q6skfF1XGdBucwi7peTNv9xVaqGvp2cbi1mtUt2LK?cluster=devnet) |
| open + settle + close_buffer (the prover) | 28,711 | [5YxTcLaB…](https://explorer.solana.com/tx/5YxTcLaBQvMPEXLiA3UfVaXL9YdLQFNgxYKR7ABMdqwTDF38PnVfdnNrAL2bHDnhaxSr53Q5UpJxJnGgX5Fp7NGK?cluster=devnet) |
| close_request | 5,753 | [CURZgmbE…](https://explorer.solana.com/tx/CURZgmbEiqQTRmEzDD9N7ykuZFvVdS1Gi2aSju1zZVxmsKPUZSte7Qhw5hpLJQmbftSUMnZDYfhj37USA4HtQn3?cluster=devnet) |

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
7YbdQ6nV,8KrRydcJ,GQXbEW5i,CkeQGbje}.json` from the runs above (the closed self request, crates.io's document for
anyhow 1.0.93 read for the sentry, the pool request, the expired request's silent seat); the replay passes 8 of 8 and
the live run 9 of 9. `APPS_RECORD=1 node --test sol/apps/test/pages.test.mjs` recorded `tape-watchtower.json` from
`BYDMR2ow…`; the replay passes 18 (2 need live writes).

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
