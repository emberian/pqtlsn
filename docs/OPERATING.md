# Operating a deployment

## Is it healthy?

Run `status` against the deployment's profile.

```sh
pqtlsn-sol --profiles sol/ops/devnet-soak.toml status          # prose
pqtlsn-sol --profiles sol/ops/devnet-soak.toml status --json   # one JSON object
```

**Exit status.** 0 healthy, 1 a warning, 2 failing.
**Read-only.** It sends no transaction and needs no keypair.
**What it reads.** The profile's seats, its keypair and prover, and its `[status]` table: owners whose every seat
counts, more seats, Intel platforms (`fmspc`), wallets with floors, and daemons on this machine (PID file, log).
An attested seat makes a new account at each boot and each new key, so watch it by its owner.

The devnet soak profile is `sol/ops/devnet-soak.toml`. A run on 2026-12-12:

```text
devnet  2026-12-12T21:31:49Z  slot 532398483  (240 ms a slot)  OK
seat 4v8NQk8sTnjFBDBncGNHsPL9TaWpNFaXR9e6fRbeZCnY (bb2, current)  key expires in 9994736 slots (~27 d 18 h)  leaves 8 of 65536 used  last transaction 2026-12-12T21:30:39Z  last release 2026-12-12T21:29:00Z  reachable
seat CSaxBwJ4TQWAuqUk4fZ4PgUGCoTTdmNcdtzr8Uw9RNND (persvati, current)  key expires in 9994960 slots (~27 d 18 h)  leaves 2 of 65536 used  last transaction 2026-12-12T21:31:30Z  last release 2026-12-12T21:31:30Z  reachable
seat CdJm1cQYozaWYznb3wyxHhR3qj9hr47vThg3isbo722M (owner 5Kiu1Zv6, current)  key expires in 17277081 slots (~47 d 23 h)  leaves 1 of 65536 used  attested until 2026-12-14T21:21:02Z  last transaction 2026-12-12T21:24:04Z  last release 2026-12-12T21:23:54Z  reachable
collateral TCB info 20a06d080000  issued 2026-12-12T21:03:17Z (28 min old)  refused from 2026-12-19T21:03:17Z
collateral QE identity  issued 2026-12-12T21:03:20Z (28 min old)  refused from 2026-12-19T21:03:20Z
collateral PCK CRL (platform)  issued 2026-12-12T20:28:11Z (1 h 3 min old)  refused from 2026-12-19T20:28:11Z
collateral root CRL  issued 2026-02-26T13:04:00Z (289 d 8 h old)
collateral next post due 2026-12-15T20:28:11Z (a keeper posts once a document is 3 days old)
wallet 4L2m9w6m5QmNZv3XgRKiNKLBgNXPXQYv8pZfmeKBRwBo (bb2 seat owner)  0.4723 SOL  20,635.86 DREGG
wallet CKtGjWedZHfF2wbHYjog1eWTbWQsMwFqawmZqdnm4yRu (persvati seat owner)  0.4731 SOL  1,383.9 DREGG
wallet 9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn (pool prover)  0.7995 SOL  24,784.35 DREGG
wallet 8quHEZ44AvCGT3dHB1uYHt9reFyEBbnM5z9xsKpxxuxU (keeper)  0.3563 SOL  10,175.78095 DREGG
wallet 5Kiu1Zv6KgLQ1jJn6cvAb292h23tz2WX3GZ4VyX67K8B (TDX seat owner)  0.1465 SOL  20,488.74 DREGG
wallet FJiPwk7h7W2jvucjHaGQXg69Gus3N7G6yZeCPohJAja9 (TDX seat fee payer)  0.9353 SOL
requests  6 read, 0 stuck
healthy
```

## Findings

Each finding has a stable code. W is a warning (exit 1), F a failure (exit 2).

| code | level | what it means | what to do |
|---|---|---|---|
| `chain_unread` | F | No RPC endpoint of the profile answered. | Check the endpoints and the network. Daemons are still read. |
| `seat_missing` | F | No seat account at a watched address. | It was closed, never made, or is on another cluster. Fix the profile. |
| `seat_expired` | F | The seat's key is past its expiry slot. | Make a new seat (`seat create`). An attested seat's supervisor starts a successor. |
| `seat_expiring` | W | A plain seat's key expires within 7 days, counted at the fastest slot. | Make its successor now. |
| `seat_key_spent` | F, W attested | Every leaf of the seat's key is taken. | Make a new seat. An attested seat's supervisor starts a successor (W). |
| `seat_leaves_low` | W | A plain seat has under a tenth of its leaves left. | Make its successor soon. |
| `seat_attestation_lapsed` | F | The attested seat's registration has run out. No `Commit` takes its endorsement. | Read the supervisor's log for `register_refused`. Check `collateral_*`. |
| `seat_attestation_short` | W | The registration counts for under 24 hours. Renewals every 12 hours leave about 36. | A renewal has not landed. Read the supervisor's log. |
| `seat_unreachable` | F | The seat's endpoint refused or timed out a TCP connection. | Check the process, the firewall and the address. |
| `seat_unclosed` | W | A later identity serves this endpoint and nothing this seat endorsed can still be released. | The supervisor's closer closes it within 5 minutes. Else `pqtlsn-sol seat close` with the owner's keypair. |
| `seat_struck` | W | The seat was struck from a request in the last day: it endorsed and did not release in time. | Read the seat's log around that request. |
| `owner_no_live_seat` | F | No seat of a watched owner can serve: none, all expired, or every attestation lapsed. | Boot the attested seat, or read why it does not register. |
| `request_unreleased` | F ours, W requester | A request is COMMITTED past its release end. F when the seat is ours. | Read the seat's log. Anyone may reopen the request. |
| `request_unopened` | W, then F | A request is RELEASED and not opened `stuck_slots` (default 900) after its release end. F past half of `OPEN_GRACE`. | `pqtlsn-sol request open <request>`. Unopened at `OPEN_GRACE` (576,000 slots), it settles and pays nobody. |
| `collateral_missing` | F | The program holds no TCB info, QE identity or CRL for a watched platform. Registrations there are refused. | Post it: the TD's upkeep does, or `pqtlsn-sol seat attest collateral keep`. |
| `collateral_stale` | F | A document is past its nextUpdate, or older than the program's 7 days. Registrations are refused. | Same as `collateral_missing`. |
| `collateral_due` | W | A document is older than 3.5 days: no keeper round has posted Intel's reissue. Or the root CRL's nextUpdate is within 7 days. | Check the supervisor's log for `collateral_unfetched` and `collateral_refused`. |
| `wallet_empty` | F | A wallet holds under a fifth of its SOL floor. | Fund it now. |
| `wallet_low` | W | A wallet holds under its SOL floor (default 0.05 SOL). | Fund it. |
| `wallet_low_dregg` | W | A wallet holds under its DREGG floor. A prover's floor is its `max_bond`. | Fund it. |
| `daemon_down` | F | The PID file is missing, names no process, or names another program (a PID reused). | Start the daemon. |
| `daemon_quiet` | W | The daemon's log is unreadable, or unwritten for longer than its `stale_s`. | Look at the process. |
| `daemon_errors` | W | Error lines in the log's last hour (`register_refused`, `chain_unread`, `collateral_unfetched`, …). | Read the last one; the finding names it. |
| `relay_budget_low` | W | The relay has sent 80% of its daily egress budget. | Raise `egress_per_day` or expect refusals. |
| `relay_budget_spent` | F | The relay refuses new sessions until 00:00 UTC. | Raise `egress_per_day`, or wait. |
| `floors_one_suite` | W | A seat entry or prover section sets a ChaCha20-Poly1305 floor key (`min_fee_checked`, `min_fee_per_response_record`, `min_fee_per_response_kb`) and leaves its `_aes128` twin at stock. Requests declaring AES-128-GCM get the stock floor. | Set the `_aes128` key too. `seat run` and `prover run` print the same line at start. |

## Being told

`--watch` looks every `--every-s` seconds and runs `--on-change` when the verdict changes.
`sol/ops/notify.sh` turns that into one line and sends it to your ntfy topic or webhook.

```sh
PQTLSN_NOTIFY_URL=https://ntfy.sh/<your topic> pqtlsn-sol status --watch --every-s 300 --on-change 'sh sol/ops/notify.sh'
```

`PQTLSN_NOTIFY_JSON=1` posts `{"text": …}` for Slack-style webhooks. `PQTLSN_NOTIFY_LOG=<file>` appends the line to a file.

The devnet soak runs this way on hbox, writing to a file only:

```sh
cd /tank/pqtlsn/soak && ./start.sh          # bin/pqtlsn-sol status --watch --every-s 300 --on-change '… notify.sh', PID in watch.pid
tail -f status.log                          # verdict changes; watch.out has one line a look
tr '\0' ' ' < /proc/$(cat watch.pid)/cmdline; echo   # check it is the watch
kill $(cat watch.pid)                       # stop it
```

## What the TD keeps up by itself

`seat supervise` runs an upkeep thread for each deployment in the image. Nobody needs to be at the keyboard.

- **Registrations.** Each identity registers a fresh quote at boot and every 12 hours. A registration counts for 2 days.
- **Collateral.** The thread posts its own platform's collateral from Intel's PCS once a document is 3 days old, in rounds 12 hours apart. A failed fetch is retried after 60 s, doubling to 1 hour.
- **Closing.** A replaced identity's seat and attestation record are closed once nothing they endorsed can still be released. Their rent returns.

A clock-advanced run checks this over 21 days (`sol/client/tests/upkeep.rs`, LiteSVM, the test-root program):

- The attestation never lapsed while the seat ran.
- A steady 72 hours took 6 renewals (217,020 compute units asked) and one collateral round: 16 transactions, 11,989,462 units asked, 10,884,972 used.
- Registrations were refused twice: at the first boot, before any collateral, and after 8 days stopped. Both registered within the hour.
- Through an 84-hour PCS outage the fetch backed off 60 s, 120 s, … to 1 hour. `status` said `collateral_due` before anything was refused.

## What the demo costs a month

Two Google Cloud VMs in us-central1 (prices from `sol/DEVNET.md`, read from the billing catalogue on 2026-12-12).
Chain costs use the fee model's prices (`sol/wire/src/fees.rs`, `cost::`): 5,000 lamports a signature, a priority fee of 10,000 micro-lamports a compute unit asked, and SOL at $150 (an assumption).
Devnet SOL is free; the chain rows are what mainnet would charge.

| item | count a month | each | a month | refundable |
|---|---|---|---|---|
| Attested seat VM, `c4-standard-2` TDX | 730 h | $0.096866/h | $70.71 | no |
| its 4 GB boot disk | | $0.08/GiB | $0.32 | no |
| Relay VM, `e2-micro` | 730 h | $0 in the free tier ($0.008376/h list) | $0 ($6.11 list) | no |
| Two static addresses | 1,460 h, 744 free | $0.005/h | $3.58 | no |
| **VMs** | | | **$74.61** ($80.72 without the free tier) | |
| Internet egress | past 200 GiB free | $0.085/GiB | $0 below ~3,250 seat sessions | no |
| Collateral rounds | 10 (every 3 to 3.5 days) | 16 tx, 11,989,462 CU: 199,895 lamports | 0.0020 SOL ($0.30) | no |
| Registration renewals | 60 (every 12 h) | 1 tx, 36,170 CU: 5,362 lamports | 0.00032 SOL ($0.05) | no |
| Seat rent, per identity | 1 a boot or key | seat at height 16 22,047,150 + attestation record 1,689,200 lamports | 0.0237 SOL held ($3.56) | yes, at close |
| Key record, per identity | 1 a boot or key | 350,200 lamports | 0.00035 SOL ($0.05) | no |
| Release, per request | per 1,000 requests | 1 tx, 200,000 CU: 7,000 lamports, plus 342 of key record | 0.0073 SOL ($1.10) | no |

- **Egress.** A seat sends about 66 MB a session: half the baseline session's 132 MB (`SESSION_KB`, `EGRESS_SHARE_PCT`). The seat and the relay share the free 200 GiB. It covers about 3,250 seat sessions with the relay idle. The relay sends at most its budget, 4 GiB a UTC day by default.
- **Identities.** A key lasts 17,280,000 slots (48 days at today's 240 ms) or 65,536 leaves. Each boot also makes a new identity. With no reboots that is under one a month.
- **Releases.** A seat that opens a response nobody else opens pays 14,090 lamports a further KiB (`OPEN_LAMPORTS_PER_KIB`).
- **Collateral rounds.** Measured with a TCB info of 250 advisories, which goes through the buffer as Intel's does. The collateral accounts are made once, at the first post.
