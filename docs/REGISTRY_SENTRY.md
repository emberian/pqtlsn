# A registry sentry: what crates.io said, checked on-chain

**Status (2026-12-12): an example program of sol-pqtlsn. On `main`, with LiteSVM tests; run end to end on a
local validator (2026-12-10, before the layouts below). Its 2026-12-12 layouts (`PQRSNTR4`, `PQRSART5`, no seat readings,
OSV batches) are not on devnet yet: the devnet deployment (`sol/DEVNET.md`) predates them and must be redeployed. Not on
mainnet.**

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
- `osv` (`SOURCE_OSV`): OSV's advisories for a run of a lockfile attestation's entries in one session
  (`POST /v1/querybatch`, read by list queries: "OSV's advisories", below). A sentry of this source only holds OSV's
  pinned keys and seats, for the lockfile attestation's advisory readings
  ([`LOCKFILE_ATTESTATION.md`](LOCKFILE_ATTESTATION.md)); it tracks and records nothing itself.

## What it claims, and what it does not

**A reading** means: "a seat the sentry's terms accept, together with the prover that committed the request,
says crates.io sent these bytes for this GET at this `Date`."
- crates.io is identified by its name and one of the server keys the creator pinned.
- **Seats** are accepted by address, or by what they run: any attested seat (an Intel TDX seat whose quote the base
  program checked, `docs/DESIGN.md`, "Attested seats") running an image the terms list on a platform the terms list,
  appraised at least as well as the terms' floors (Intel TCB status, evaluation number and TCB date). A TD seat is a
  new address at every boot; it is accepted by its image and platform with no list edited. A reading keeps the
  appraisal its answer was committed under, its machine (the PPID hash) included, and whoever counts readings counts what `pqtlsn_sol_wire::accept` makes of each seat: a listed
  seat its address, an attested one its machine (several seat identities on one TDX host are one machine).
  Listing an image trusts every machine running it on a listed platform: it tolerates a fault of one machine, not a
  break of the TEE, of the image or of a listed platform's firmware, and one operator may run several such seats.
- **Provers** are accepted by the request's submitter, if the terms list any. With none listed, anyone proves, the
  seat's operator included, and a reading is as good as its seat alone. Who must act together to forge, for each
  choice, is `docs/DESIGN.md`'s trust table.
- A consumer that wants k independent seats asks for readings from k seats whose operators it believes are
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
  the changed value (count the seats behind each side of the alarm, not the alarms; an attested seat by its
  platform);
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
- **More than its terms.** The creator (admin) pins the server keys, seats, images, platforms and provers and may
  replace them; a sentry is as good as those pins. A reading under an unpinned key is refused, not alarmed.
  Removing an image or a platform or raising a floor (`SetTerms`, which `pqtlsn-sol measurements follow` sends from
  the published releases) is the brake: new readings from those seats are refused,
  and what was recorded stays.

## What a reading is

A self request (the requester proves it, MODE_SELF). It is joint, and its template is exactly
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

**What `Record` checks.** The program rebuilds the template and the queries from (crate, version) itself. A
reading is one response of a request: `Record` names it (`at`: the response's index and the list's per-request
template digests, one for a single request); the program checks that the digests hash to the request's list digest
and that the artifact's template is the one at that index, and reads that response's own values and `Date`. It
refuses, each with its own code:

| code | check |
|---|---|
| 1 `ACCOUNT` | the sentry or artifact account is not what it should be |
| 2 `NOT_REQUEST` | the account is not a request of the pinned sol-pqtlsn program at its own address (the PDA of its requester, nonce and bump) |
| 19 `NO_RESPONSE` | the request has no whole response at that index in which every query matched (`account::response`: FULFILLED, UNANSWERED or NO_ANSWER, read to its end), or the results account is not the request's |
| 4 `POLICY` | the request is not joint |
| 5 `SERVER` | the name and server key are not the sentry's name under a pinned key |
| 6 `TEMPLATE` | the template is not this (crate, version)'s |
| 7 `QUERIES` | the queries are not these five, byte for byte |
| 8 `SEAT` | the seat is neither listed nor attested |
| 9 `DATE` | no `Date`, or a `Date` more than 60 s ahead of the chain clock |
| 10 `STALE` | at `Record`, a `Date` older than `max_age_s` (default 3,600) |
| 11 `VALUE` | `checksum` is not 64 lowercase hex, or `created_at` is not an RFC 3339 UTC time |
| 12 `SUBJECT` | `crate` or `num` is not the tracked one |
| 14 `NO_CONTRADICTION` | `Contradict` was given two readings that agree |
| 15 `TERMS` | malformed instruction data |
| 16 `IMAGE` | an attested seat running an image the terms do not list |
| 20 `PLATFORM` | an attested seat of a listed image on a platform the terms do not list |
| 17 `FLOOR` | an attested seat of a listed image on a listed platform, appraised below the floors |
| 18 `PROVER` | the request's submitter is not a listed prover |

`created_at` is compared as nanoseconds, so a change in the number of fraction digits is not a change of time.

**Accounts and instructions.**
- **Sentry**, at `["sentry", creator]` (`PQRSNTR4`):
  - holds the source, `max_age_s`, and, each exactly its length: the server name, up to 8 pinned keys (with each
    key's server id), the accepted seats, images and platforms (with floors) and provers (at most 8 seats and 18 entries together, in
    `pqtlsn_sol_wire::accept`'s wire form, the account's last bytes); the base program is fixed at build. A head of
    48 B, then the rest: 234 B for crates.io with one key, one seat, one image and one platform (932,150 lamports at
    mainnet's rent, 2,575 a byte with the 128-byte overhead);
  - `Init` creates it (the creator becomes admin); `SetTerms` (admin only, `[admin s w, sentry w, system]`)
    replaces the keys, lists and limit and resizes the account to them: the admin pays the rent of what it adds
    and takes back the rent of what it drops.
- **Artifact**, at `["artifact", sentry, Keccak(crate 0 version)]` (`PQRSART5`):
  - `Track` creates it, anyone, who pays its rent;
  - it keeps the first reading (297 B: the request, the seat, the server id, the checksum, the prover,
    `created_at`, `Date`, the slot, `yanked`, and for an attested seat its appraisal and platform), the counts, and
    the crate and version names at their exact lengths: 353 B and the names, 365 B for serde 1.0.215 (1,269,475
    lamports at mainnet's rent);
  - it grows only when it must, by slots in this order: the latest reading (297 B), once a reading other than the
    first is the latest; the first yanked reading (297 B), only when it is neither the first nor the latest (a
    yanked first or latest reading is marked where it is, not copied; when a newer reading replaces a yanked
    latest, the yanked one moves to its own slot); the first alarm, both readings copied, the slot and who raised
    it (634 B). The instruction's caller pays the growth's rent. Its head says which slots it has
    (`LATEST_KEPT`, `FIRST_YANKED`, `ALARM`), and its length is exactly theirs.
- **`Record {at}`** (anyone) `[caller s w, sentry, artifact w, request, results, system]` compares a fresh reading
  with the first one, and keeps, with the reading, its seat, its prover and, for an attested seat, the appraisal
  `Commit` copied into the request (its image, platform, TCB appraisal and machine): the one the answer was committed
  under, which stays when the request and the seat's record are closed.
- **`Contradict {at_a, at_b}`** (anyone) `[caller s w, sentry, artifact w, request_a, request_b, results_a,
  results_b, system]` takes any two readings of any age that still exist.

Nothing is kept per seat. An application that counts seats' readings (the lockfile attestation's `Fill`) reads
each request itself while it is open, before its requester closes it, or takes the artifact's first or latest
reading. Request accounts can be closed after settlement, so an alarm copies the values it compared.

## OSV's advisories, many versions a session

An OSV sentry's reading is a batch: `POST /v1/querybatch` with the public body
`{"queries":[{"package":{"purl":"pkg:cargo/<crate>@<version>"}},...]}` (no whitespace; a `+` in a version is `%2B`),
the versions a run of a lockfile attestation's entries in their order, so the program rebuilds the template from the
entries (`osv_batch_body`, `osv_batch_head`, `osv_batch_template`). One request record holds it: 16,383 B with the
headers, about 280 entries (283 of this workspace's closure took 14,500 B).

OSV answers one result per query, in the queries' order (`{"results":[{"vulns":[{"id":..,"modified":..}]},{},...]}`).
The request reads it with **list queries** (`pqtlsn_sol_extract::EXTRACT_EACH`): `/results/*/vulns/0/id` over the
results `lo .. lo + n`. Each list query's output (128 B) is the number of results, then `index, len, id` for each
result in its range that names an advisory; a result with none adds nothing. The program refuses a list whose array
is shorter than its range, a target of another type, and an answer that does not fit. So a FULFILLED batch says, at
its one `Date`, for every version in it, "OSV listed this advisory first" or "OSV listed none": the negatives are
authenticated as well. A batch asks up to 8 list queries tiling its results (about 5 advisories each, 40 a session);
the keeper chooses the ranges from its ordinary poll of the same endpoint (`osv_batch_ranges`).

`batch_of` checks a batch reading as `Record` checks a crates.io one (FULFILLED, joint, pinned key, the template,
the seat and prover, the `Date`), and that its queries are list queries tiling the batch and every answer counts
exactly the batch's results; `batch_hit` and `batch_hits` read each result.

## Being a polite client of crates.io

crates.io's data access policy (https://crates.io/data-access#api) asks API clients for two things:
- "A maximum of 1 request per second";
- "A `user-agent` header that identifies your application". It also strongly suggests a way to contact you.

What the sentry does:
- **User-Agent.** The template's `User-Agent: pqtlsn/0.1` names the application and nothing else. A deployment
  that wants to give crates.io a contact needs a request builder that takes its own User-Agent; that header
  then becomes part of every reading's template.
- **One request per reading, batched.** `pqtlsn-sol sentry keep` sends one API request per reading, and reads
  its list in batches, one request a second on one connection: as many readings in one session as the largest
  response limit holds (`MAX_BUFFER`; 21 at the 3,028 bytes a version document took on 2026-12-12), and of those as
  many as the seats it asks admit. A seat admits a session by the memory it books for it
  (`pqtlsn_mpc::daemon::session_memory` of the batch's count, request length, check and declared limits), and the
  keeper computes the same number (`pqtlsn_sol_client::cli::sentry::batch_size`) against the seat's budget: its
  `serve.memory_budget_mb` for a seat the profile runs, else `--seat-memory-mib` (default 4,096, the stock seat's),
  the least of the seats a batch lists. Of crates.io's version documents that is 12 at 4,096 MiB (a 13th would
  book 4,122 MiB, which a stock seat refuses at its hello as never fitting) and 21 at 6 GiB (5,950 to 5,981 MiB). A
  seat that refuses a batch as never fitting its budget (the seat's named refusal, not "busy") is asked batches
  below that booking from then on. Its probe of the registry (two requests in the clear, once per process) sets the
  check and the declared limits; a reading pins the sentry's own server key. In a batch every request but the last
  is sent without its `Connection: close` line (a seat takes a list only so), and a response is named by the
  template of its place: the last's as for a reading alone, an earlier one's without that line
  (`template_digest_at`); `Record`, `Fill` and `Flag` check the digest at the response's index against the form for
  that place, and the list's digest against the request's. A response not read whole (a cut stream, an over-limit one) records
  nothing, and that version is read again next round.
- **Pacing.** One request a second inside a session, at least 1 s between one batch's end and the next one's start;
  `--every-s` is the time between the starts of two rounds over the list (default an hour).

Measured at crates.io, 2026-12-10:
- The application answers every request: `X-Cache: MISS`, no `Cache-Control`.
- Headers are about 1.0 kB and bodies 1.5 to 1.7 kB.
- The server negotiates TLS 1.3 with X25519MLKEM768 and ChaCha20-Poly1305.
- One leaf key, SPKI SHA-256 `3a5b815e6fb9e56becc5a41c6fd3820c92dc9f1667e5cc07d9847f60c2871030`, in 20
  handshakes spaced 15 s apart across all four addresses.

## Run it

Follow [`BUILDING.md`](BUILDING.md) steps 1 to 3 (toolchains, build, `pqtlsn-sol local up`): `local up` deploys the
sentry beside the base program, and its seat `mine` serves `crates.io` (`--server`, default api.kraken.com,
api.npmjs.org and crates.io) under the Mozilla roots.

```sh
# The sentry: crates.io under the key it presents now, your seat, and any attested seat running the published
# image (seat/image/RELEASES.json). Then the versions to watch.
pqtlsn-sol sentry init --spki 3a5b815e6fb9e56becc5a41c6fd3820c92dc9f1667e5cc07d9847f60c2871030 --seat mine \
  --image <a published image> --platform <a published platform>
printf 'serde 1.0.215\nanyhow 1.0.93\nlog 0.4.10\n' > watch.list
for c in serde:1.0.215 anyhow:1.0.93 log:0.4.10; do pqtlsn-sol sentry track ${c%%:*} ${c#*:}; done

# The keeper: per line, create a request listing up to four seats the sentry accepts, at random (your listed
# seats, and every live attested seat running a listed image on a listed platform, found by its record and reached at the
# endpoint it names), run the session, Record, settle, close. --seat asks only that one.
pqtlsn-sol sentry keep --list watch.list --rounds 1
pqtlsn-sol sentry show log 0.4.10      # yanked, no alarm, the first reading's checksum, date and seat
```

Make sure the key is still current before `init` with
`openssl s_client -connect crates.io:443 -servername crates.io </dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256`.

### The alarm paths, against a stand-in

The real crates.io will not contradict itself on request. For the alarm paths, use a local stand-in instead:
- the stand-in is `cargo run --release -p pqtlsn-mpc --example standin_registry -- DIR 443 registry.test 0.0.0.0`, a
  TLS 1.3 server whose certificate chains to a root of its own. A reading's URL is
  `https://<the sentry's name>/api/v1/crates/<crate>/<version>`, so the stand-in answers as that name on port 443
  (an `/etc/hosts` line sends `registry.test` to it);
- it answers every connection with `200`, the current `Date` and the JSON in `DIR/body.json`, read when the
  connection arrives;
- a second sentry, under another admin key, names it: `pqtlsn-sol --keypair standin-admin.json sentry init --name
  registry.test --spki <the stand-in's key>`;
- a second seat serves `registry.test` under that root (its `serve` table: `servers = ["registry.test"]`, `roots =
  ["DIR/root.der"]`);
- the prover trusts that root through the profile's `server_roots = ["DIR/root.der"]`. Only the prover's own
  check changes: the seat verifies the server under its own roots;
- `pqtlsn-sol sentry request <crate> <version> --admin <the stand-in admin> --seat <that seat>` makes a reading.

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
- the session ran two-party with a seat daemon in its own process, under the authenticated engine,
  with X25519MLKEM768 and ChaCha20;
- the response was 5 TLS records of 2,908 to 3,477 bytes: two tickets, the response and `close_notify`.

| step | who signs | CU | bytes | tx |
|---|---|---|---|---|
| create_request (5 queries, template digest only) | keeper | 24,255 to 31,755 | 1,625 to 1,628 | v1 |
| session | keeper + seat | 5.2 to 5.7 s wall | | |
| open (whole response) | keeper | 714,485 to 865,069 | 281 | legacy, one transaction |
| sentry `Record` | keeper | 16,058 to 16,097 | 310 | legacy |
| settle / close_buffer / close_request | keeper | 6,047 / 948 / 4,727 | 410 / 277 / 377 | legacy |

| | amount |
|---|---|
| keeper's transactions per reading | 9 (45,000 lamports in fees); the seat sends one more, its release |
| wall time per reading | 7.2 to 7.8 s |
| DREGG per reading | the seat fee, by default the seat's floor (a stock seat's for a checked request: 86 DREGG declaring AES-128-GCM, which crates.io completes, 108 declaring ChaCha20-Poly1305), to the seat's owner (nothing if you are the seat's owner), and the builders' fee on it, 5% (`docs/DESIGN.md` §4), escrowed with it and paid only if the seat is paid |
| rent the keeper fronts per reading | the request, its escrow and the buffer (about 3 kB); all returned at `close-request` and `close-buffer` |
| artifact | 1,056 B then. Now (`PQRSART5`) 353 B and the names: 365 B for serde 1.0.215, 1,269,475 lamports at mainnet's rent (2,575 a byte with the 128-byte overhead), the tracker's, kept; a second reading that becomes the latest adds 297 B (764,775 lamports), a yank neither the first nor the latest another 297 B, a first alarm 634 B, each the caller's |
| sentry | 920 B then; now its name, keys and lists exactly: 234 B for crates.io, one key, a seat, an image and a platform (932,150 lamports), the creator's |
| alarm paths | `Record` 16,048 to 16,237 CU, `Contradict` 30,203 CU, `Track` 5,873 to 7,398 CU then; `Record` 19,087 to 28,123 CU in LiteSVM now (the larger ones grow the artifact) |
| program | 53,408 B (SBF v3) at the build measured; 59,728 B at `9846e74`; 68,424 B on 2026-12-12 (the OSV batch builders, the growth) |

The lamport amounts in the first rows are this local validator's rent, not mainnet's. The table predates the builders' fee: `create_request`
and `settle` now also derive the builders' account and `settle` makes one more transfer (a fulfilled pool request's
`settle` measured 20,930 CU in LiteSVM, 2026-12-10), and a cluster's first request pays the builders' account's rent
once (`sol/DEPLOY.md`).

A keeper's reading of a new version now takes four transactions of its own and the seat's release: the
`CreateRequest` carrying the artifact's `Track` (`answer::create_with`), the upload with the commitment (two for
a 3-kB response), and one settlement carrying `Record` (and, for a lockfile attestation, `Fill` and a yank's
flag) before `Settle` and the closes (`cli::sentry::settle`). A refused part refuses the transaction it rides in
and nothing of it lands; the parts then go alone and the settlement after them.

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
