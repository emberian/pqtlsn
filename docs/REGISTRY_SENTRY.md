# A registry sentry: what crates.io said, checked on-chain

**Status (2026-12-10): an example program of sol-pqtlsn. On `main`, with LiteSVM tests; run end to end on a
local validator; deployed on devnet (upgradeable, program id not stable, built from `c93de48`, `sol/DEVNET.md`),
where the lockfile attestation's keeper records crates.io readings through it. Not on mainnet.**

The sentry is a Solana program built on sol-pqtlsn, which is itself a separate project built on the pqtlsn
notary; the notary has no part in anything below.

`sol/sentry` (crate `pqtlsn-registry-sentry`) keeps, per (crate, version), what crates.io itself said about that
version: its `.crate` file's SHA-256 (`checksum`), when it was published (`created_at`), and whether it is
yanked. Each value comes from a **reading**, a sol-pqtlsn request whose response the chain decrypted and parsed
itself. The program raises an alarm when two readings cannot both be true. Anyone can record a reading or raise
an alarm.

The source is a parameter of the sentry. Two are built:
- `crates.io` (`SOURCE_CRATES_IO`): the per-version API document,
  `GET https://crates.io/api/v1/crates/<crate>/<version>`. Everything below is about this source.
- `osv` (`SOURCE_OSV`): OSV's advisories for one crates.io version (`POST /v1/query`). A sentry of this source
  only holds OSV's pinned keys and seats, for the lockfile attestation's advisory flags
  ([`LOCKFILE_ATTESTATION.md`](LOCKFILE_ATTESTATION.md)); it tracks and records nothing itself.

## What it claims, and what it does not

**A reading** means: "a seat the sentry's creator listed, together with whoever proved the request, says
crates.io sent these bytes for this GET at this `Date`."
- crates.io is identified by its name and one of the server keys the creator pinned.
- One reading is only as good as that one seat: its operator can run the prover too, and then forges alone. One
  seat is one trust root.
- A consumer that wants k independent seats asks for readings from k listed seats whose operators it believes are
  different; the chain cannot tell.

**Alarms.** Each alarm comes from two readings that both passed every check:

| alarm | condition | what it means |
|---|---|---|
| `CHANGED` | same `created_at`, different `checksum` | outside deletion and republication crates.io does not replace a published file, so either one reading is false or crates.io served two files for one publication |
| `REPUBLISHED` | different `created_at` | the version was published twice, or one reading is false. See below for how a version is published twice. Either way, a checksum pinned from the first reading no longer names what crates.io serves |
| yank (an event) | `yanked` true | recorded with the first yanked reading; un-yanking is allowed and the latest value is kept |

**How a version is published twice.** In crates.io's `src/controllers/krate/delete.rs` (at commit
[`b7a0ecd4`](https://github.com/rust-lang/crates.io/blob/b7a0ecd4b370c6a4704f7074293ea8f91cd477e9/src/controllers/krate/delete.rs),
2026-10-11):
- an owner may delete a crate within 72 hours of its publication, and later only if it has a single owner and
  fewer than 1,000 downloads a month (the threshold has moved: RFC 3660 says 100);
- a crate with reverse dependencies cannot be deleted by its owner at any age;
- anyone may register the name again 24 hours after a deletion, and publish the same version numbers with other
  contents.

crates.io's administrators can also delete crates and single versions (`src/bin/crates-io/admin/delete_version.rs`).
That path produced the real republished versions listed in kornelski's crates.io discussion
[#11161](https://github.com/rust-lang/crates.io/discussions/11161) (2025). So `REPUBLISHED` happens legitimately, and an
alarm by itself is not evidence of an attack.

An alarm proves "one of these two readings is false, or crates.io's record of this version changed". It never
says which. So no money moves on an alarm.

**An alarm is fail-closed, and one listed seat can raise it.** A listed seat whose operator also proves can record
one reading that contradicts the first (another checksum, or another `created_at`), and the alarm stays on the
artifact for good: nothing clears it, since nothing can say which reading lied. CI that refuses on any alarm is
then halted on that artifact by one seat. That is the price of failing closed. A consumer that needs availability
as well should:
- treat an alarm as blocking only when readings from k listed seats it believes have different operators agree on
  the changed value (count the seats behind each side of the alarm, not the alarms);
- review an alarm raised by one seat by hand, and delist a seat whose reading no other seat backs;
- pin seats it trusts for the first reading too, since the first reading is what every later one is compared with.

**What it cannot say:**
- **That a version disappeared.** A deleted crate's version answers `404`. sol-pqtlsn counts only a `200` whose
  queried field is absent as evidence that a value is absent (`account::negative`). A prover at a bad vantage
  point can produce a `404` too (an edge error page, a block), so it is `UNANSWERED` and evidence of nothing.
  No field of the per-version document means "deleted". The per-crate document lists versions by position in
  an array, which a JSON pointer cannot search. What you get instead:
  - while the version is gone, readings stop succeeding, which shows as the latest reading growing old;
  - if the version comes back, `REPUBLISHED`.
- **A rollback.** crates.io's per-version document has no monotonic serial. Two readings can contradict each
  other only on fields that never change.
- **That nothing happened.** No alarm says nothing beyond the readings recorded.
- **More than its terms.** The creator (admin) pins the server keys and seats and may replace them; a sentry is
  as good as those pins. A reading under an unpinned key is refused, not alarmed.

## What a reading is

A self request (the requester proves it, MODE_SELF). It is joint, fully disclosed, and its template is exactly
the GET the CLI builds:

```
GET /api/v1/crates/<crate>/<version> HTTP/1.1\r\nHost: crates.io\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n
```

It carries five queries, all over `application/json`, each requiring a `Date`, body limit 16,384:

| # | query | type |
|---|---|---|
| 0 | `/version/crate` | string |
| 1 | `/version/num` | string |
| 2 | `/version/checksum` | string |
| 3 | `/version/created_at` | string |
| 4 | `/version/yanked` | bool |

**What `Record` checks.** The program rebuilds the template and the queries from (crate, version) itself. It
refuses, each with its own code:

| code | check |
|---|---|
| 1 `ACCOUNT` | the sentry or artifact account is not what it should be |
| 2 `NOT_REQUEST` | the account is not a request of the pinned sol-pqtlsn program at its own address (the PDA of its requester, nonce and bump) |
| 3 `NOT_FULFILLED` | the request is not FULFILLED |
| 4 `POLICY` | the request is not joint with full disclosure |
| 5 `SERVER` | the name and server key are not the sentry's name under a pinned key |
| 6 `TEMPLATE` | the template is not this (crate, version)'s |
| 7 `QUERIES` | the queries are not these five, byte for byte |
| 8 `SEAT` | the seat is not listed |
| 9 `DATE` | no `Date`, or a `Date` more than 60 s ahead of the chain clock |
| 10 `STALE` | at `Record`, a `Date` older than `max_age_s` (default 3,600) |
| 11 `VALUE` | `checksum` is not 64 lowercase hex, or `created_at` is not an RFC 3339 UTC time |
| 12 `SUBJECT` | `crate` or `num` is not the tracked one |
| 14 `NO_CONTRADICTION` | `Contradict` was given two readings that agree |
| 15 `TERMS` | malformed instruction data |

`created_at` is compared as nanoseconds, so a change in the number of fraction digits is not a change of time.

**Accounts and instructions.**
- **Sentry**, at `["sentry", creator]`:
  - holds the sol-pqtlsn program, the source, the server name, up to 8 pinned keys, up to 8 seats and `max_age_s`;
  - `Init` creates it (the creator becomes admin); `SetTerms` (admin only) replaces the keys, seats and limit.
- **Artifact**, at `["artifact", sentry, Keccak(crate 0 version)]`:
  - `Track` creates it, anyone, who pays its rent;
  - it keeps the first reading, the latest reading and the first yanked reading, the counts, and the first alarm:
    both readings copied, the slot, and who raised it.
- **`Record`** (anyone) compares a fresh reading with the first one.
- **Seat reading**, at `["reading", artifact, seat]`:
  - `Record` creates it when given three more accounts, `[payer s w, seat_reading w, system]`; the payer pays its
    rent (312 B);
  - it keeps the first reading that seat gave, and the requester of the request it came from, unchanged after that;
  - the lockfile attestation ([`LOCKFILE_ATTESTATION.md`](LOCKFILE_ATTESTATION.md)) counts it and pays that
    requester;
  - `keep` always passes the accounts, and `record --seat` does too.
- **`Contradict`** (anyone) takes any two readings of any age that still exist.

Request accounts can be closed after settlement, so an alarm copies the values it compared.

## Being a polite client of crates.io

crates.io's data access policy (https://crates.io/data-access#api) asks API clients for two things:
- "A maximum of 1 request per second";
- "A `user-agent` header that identifies your application". It also strongly suggests a way to contact you.

What the sentry does:
- **User-Agent.** The template's `User-Agent: pqtlsn/0.1` names the application and nothing else. A deployment
  that wants to give crates.io a contact needs a request builder that takes its own User-Agent; that header
  then becomes part of every reading's template.
- **One request per reading.** `pqtlsn-registry-sentry keep` sends exactly one API request per reading. It runs
  `pqtlsn prove --group hybrid`, because with `--group auto` the prover would first probe the server with plain
  `GET /` handshakes.
- **Pacing.** It waits `--gap-s` (default 5 s, never less than 1) between sessions, and a session takes seconds
  anyway.

Measured at crates.io, 2026-12-10:
- The application answers every request: `X-Cache: MISS`, no `Cache-Control`.
- Headers are about 1.0 kB and bodies 1.5 to 1.7 kB.
- The server negotiates TLS 1.3 with X25519MLKEM768 and ChaCha20-Poly1305.
- One leaf key, SPKI SHA-256 `3a5b815e6fb9e56becc5a41c6fd3820c92dc9f1667e5cc07d9847f60c2871030`, in 20
  handshakes spaced 15 s apart across all four addresses.

## Run it

Follow [`BUILDING.md`](BUILDING.md) steps 1 to 4 (toolchains, build, validator, a seat whose daemon lists
`"servers": ["crates.io"]`, `"roots": "mozilla"`). Add the sentry to the build and to the validator:

```sh
(cd sol && cargo build --release -p pqtlsn-sol-client --bins)       # also builds pqtlsn-registry-sentry
(cd sol/sentry && cargo-build-sbf --arch v3 -- --ignore-rust-version)
solana-keygen new --no-bip39-passphrase -so sentry-program.json; SP=$(solana-keygen pubkey sentry-program.json)
# add to the solana-test-validator line of step 3:
#   --upgradeable-program "$SP" "$R/sol/target/deploy/pqtlsn_registry_sentry.so" "$PAYER"
RS=$R/sol/target/release/pqtlsn-registry-sentry

# The sentry: crates.io under the key it presents now, your seat. Then the versions to watch.
$RS init --rpc $RPC --program $PROG --sentry-program $SP --keypair payer.json --name crates.io \
  --spki 3a5b815e6fb9e56becc5a41c6fd3820c92dc9f1667e5cc07d9847f60c2871030 --seat $SEAT
printf 'serde 1.0.215\nanyhow 1.0.93\nlog 0.4.10\n' > watch.list
for c in serde:1.0.215 anyhow:1.0.93 log:0.4.10; do
  $RS track --rpc $RPC --sentry-program $SP --keypair payer.json --crate ${c%%:*} --version ${c#*:}
done

# The keeper: per line, create a request, run `pqtlsn prove` with the seat, Record, settle, close.
# One JSON line per reading.
$RS keep --rpc $RPC --program $PROG --sentry-program $SP --keypair payer.json --list watch.list \
  --seat $SEAT --seat-tcp 127.0.0.1:47910 --token $TOK --pqtlsn $P --sol-client $S --work sentry-work
$RS show --rpc $RPC --sentry-program $SP --keypair payer.json --crate log --version 0.4.10
#   "yanked": true, "alarm": "none", "first": {"checksum": "1b9ad466...", "created_ns": ..., "seat": ...}
```

Make sure the key is still current before `init` with
`openssl s_client -connect crates.io:443 -servername crates.io </dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256`.

### The alarm paths, against a stand-in

The real crates.io will not contradict itself on request. For the alarm paths, use a local stand-in instead:
- the stand-in is `cargo run --release -p pqtlsn-mpc --example standin_registry -- DIR 8443 localhost`, a
  TLS 1.3 server whose certificate chains to a root of its own;
- it answers every connection with `200`, the current `Date` and the JSON in `DIR/body.json`, read when the
  connection arrives;
- a second sentry names `localhost` and the stand-in's key;
- a second seat lists `"servers": ["localhost"]` and `"roots": ["DIR/root.der"]`;
- the prover trusts that root with `pqtlsn prove --roots DIR/root.der`. Only the prover's own check changes:
  the seat verifies the server under its own roots;
- `pqtlsn-registry-sentry request` takes `--base https://localhost:8443`.

Rewriting `body.json` between two readings gives:

| body of the second reading | outcome |
|---|---|
| serde 1.0.215's real document with one checksum digit changed | `CHANGED`; both readings and their checksums stored |
| itoa 1.0.14's with another `created_at` and checksum | `REPUBLISHED`; both `created_ns` stored |
| anyhow 1.0.93's with `"yanked":true` | yank event: `yanked` true, `first_yanked` set, no alarm |

Forgeries, each refused by the check named:

| attempt | refused with |
|---|---|
| the stand-in's reading recorded into the crates.io sentry | 5 `SERVER` |
| anyhow's reading recorded as serde's | 6 `TEMPLATE` |
| a FULFILLED request for serde asking only `/version/checksum` | 7 `QUERIES` |
| the artifact account passed as the request | 2 `NOT_REQUEST` |
| `Contradict` with two readings that agree | 14 `NO_CONTRADICTION` |

`Contradict` with two readings that disagree lands (30,203 CU) and adds to the alarm count.

## Costs

Measured 2026-12-10 on a Mac, against a local `solana-test-validator` 4.5.0-rc.1. One reading each of serde
1.0.215, anyhow 1.0.93 and log 0.4.10 from crates.io:
- the session ran two-party with a `notary-daemon` seat in its own process, under the authenticated engine,
  with X25519MLKEM768 and ChaCha20;
- the response was 5 TLS records of 2,908 to 3,477 bytes: two tickets, the response and `close_notify`.

| step | who signs | CU | bytes | tx |
|---|---|---|---|---|
| create_request (5 queries, template digest only) | keeper | 24,255 to 31,755 | 1,625 to 1,628 | v1 |
| session | keeper + seat | 5.2 to 5.7 s wall | | |
| commit / write / seal | keeper | 20,158 to 23,548 / 511 to 513 / 2,864 to 3,146 | 958 / 3,162 to 3,731 / 341 | legacy / v1 / legacy |
| release | seat | (about 70k, BUILDING.md) | | v1 |
| open (whole response) | keeper | 714,485 to 865,069 | 281 | legacy, one transaction |
| sentry `Record` | keeper | 16,058 to 16,097 | 310 | legacy |
| settle / close_buffer / close_request | keeper | 6,047 / 948 / 4,727 | 410 / 277 / 377 | legacy |

| | amount |
|---|---|
| keeper's transactions per reading | 9 (45,000 lamports in fees); the seat sends one more, its release |
| wall time per reading | 7.2 to 7.8 s |
| DREGG per reading | the seat fee, 300 DREGG at the default, to the seat's owner (nothing if you are the seat's owner), and the builders' fee on it, 15 DREGG (5%; `docs/DESIGN.md` §4), escrowed with it and paid only if the seat is paid |
| rent the keeper fronts per reading | the request, its escrow and the buffer (about 3 kB); all returned at `close-request` and `close-buffer` |
| artifact | 1,056 B: 8,240,640 lamports on this validator (6,960 a byte with the 128-byte overhead), the tracker's, kept |
| sentry | 920 B: 7,294,080 lamports, the creator's |
| alarm paths | `Record` 16,048 to 16,237 CU, `Contradict` 30,203 CU, `Track` 5,873 to 7,398 CU |
| program | 53,408 B (SBF v3) at the build measured; 61,608 B at `3adde9d`, which adds per-seat readings and the OSV source; 62,104 B at `66a785c` and `c93de48` |

The lamport amounts are this local validator's rent, not mainnet's. The table predates the builders' fee: `create_request`
and `settle` now also derive the builders' account and `settle` makes one more transfer (a fulfilled pool request's
`settle` measured 20,930 CU in LiteSVM, 2026-12-10), and a cluster's first request pays the builders' account's rent
once (`sol/DEPLOY.md`).

## What to do with it

**CI.** Before a build fetches `crate-version.crate`, read the artifact. Its owner must be the sentry program,
at the PDA of the sentry you trust and the crate and version. Then refuse:
- on any alarm;
- on a first reading from a seat you do not trust;
- if `first.checksum` differs from the checksum in `Cargo.lock`.

Cargo already checks the download against the index. What the sentry adds is a record of what crates.io's API
said when the version was first read, checked by the chain, that no later change to the index, a mirror or the
registry can rewrite. That record is as good as the one seat and one prover behind the first reading. Go's
checksum database, which gives the global form of this guarantee, is one operator's Merkle log whose
inconsistencies are provable from its signed tree heads; here a contradiction between two readings proves only that
one of them is false.

**A program** can pay on "crate X version Y was published at T with checksum C and is not yanked" by reading
the same account.

**No bounty for alarms.** A reward for landing an alarm pays for a state that one listed seat and its own prover
can manufacture at the cost of a session (the seat fee is paid to itself), and rewards timing an old contradiction
for the most disruption. A sponsor who wants coverage pays for readings (a defined set of artifacts read at a
defined rate), not for alarms, and expects an alarm to be manufactured whenever that pays. Nothing here can slash a
seat, since the chain cannot say which reading was false.

## Prior work

- kornelski proposed the sentry's core rule for crates.io (a first-seen checksum per version, and an alarm when it
  changes) in crates.io discussion [#11161](https://github.com/rust-lang/crates.io/discussions/11161) (2025-05-10),
  with real republished versions.
- Go's checksum database ([design](https://go.googlesource.com/proposal/+/master/design/25530-sumdb.md), 2019) gives
  "the bits of a version never change" for every module, from one operator's transparent log with gossip.
- Contour (Al-Bassam and Meiklejohn, [arXiv 1712.08427](https://arxiv.org/abs/1712.08427), 2018) anchors Debian
  package hashes in Bitcoin; there the archive commits its own hashes. CHAINIAC (USENIX Security 2017) has witnesses
  cosign a release before it is published.

What is ours: the record is made by third parties without the registry's cooperation, from the registry's own API
response, which the chain decrypts and checks under a pinned server key; and typed alarms that move no money.
