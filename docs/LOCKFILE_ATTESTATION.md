# A lockfile attestation: a program's crates.io dependencies, checked against the registry

**Status (2026-12-10): an example program of sol-pqtlsn. On `main`, with LiteSVM tests; run end to end on a local
validator; deployed on devnet (upgradeable, program id not stable, built from `9846e74`, `sol/DEVNET.md`), where an
attestation of a 12-entry lockfile was filled by a keeper and then flagged (a yank and an advisory). Not on
mainnet.**

The program is built on the registry sentry and sol-pqtlsn, a separate project built on the pqtlsn notary; the
notary has no part in anything below.

`sol/lockfile` (crate `pqtlsn-lockfile-attestation`) is a Solana program that attests, for a deployed program,
that the crates.io entries of a `Cargo.lock` are what crates.io serves. It builds on the registry sentry
([`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md)), whose readings say what crates.io's API reported for a (crate,
version), checked by the chain.

A payer, usually the program's deployer, lists the entries (crate, version, checksum), names the program, the
sentry, the seats and provers it accepts and how many seats must agree per entry (`quorum`), and deposits a
bounty in DREGG for every reading still missing. Seats are accepted by address, or by what they run: any attested
seat whose record names a listed measurement over the floors, each such seat counting as one, whoever runs it
(`REGISTRY_SENTRY.md`, "What it claims", for what that trusts). Provers are accepted by the request's submitter;
none listed accepts anyone, and a reading is then as good as its seat alone. All of it is fixed at `Create`. Keepers fill the missing readings and are paid by the program. When every entry has
`quorum` agreeing readings from accepted seats, the attestation is `COMPLETE`.

## What it says, and what it does not

A `COMPLETE` attestation says:

> For program P, payer X listed these (crate, version, checksum) entries, whose entries digest is D. For each
> entry, `quorum` distinct seats X accepted (by address, or attested and running a measurement X listed), each
> with a prover X accepted, read crates.io's per-version document through sentry S, and the document named that
> checksum.

It says **these are the registry's files**. It does not say P was built from this lockfile. That is the claim of
verified-build tooling (solana-verify and OtterSec's registry: "the deployed executable hash was built from repo R
at commit C"). The two join through the lockfile:
- the verified build names commit C;
- `Cargo.lock` at C has entries digest D;
- `verify --lockfile` recomputes D from the file the reader holds and finds an attestation carrying it.

Each reading is only as good as its seat and the prover it worked with ([`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md)
"What it claims"). With `quorum` k, a false entry needs k corrupt accepted seats, and no honest accepted seat's
reading counted for that entry first (one would make the attestation FAILED). One corrupt accepted seat can make it
FAILED.

`COMPLETE` inherits the sentry's blind spot. A version deleted and republished before its first reading is read
with the new checksum; a lockfile written before the republication then disagrees and the attestation is FAILED,
which is correct but does not say why (`REPUBLISHED` in [`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md)).

### Which dependencies are attested

`Cargo.lock` has three kinds of `[[package]]`. Only one of them becomes an entry:

| kind | how `Cargo.lock` marks it | what happens |
|---|---|---|
| crates.io | `source = "registry+https://github.com/rust-lang/crates.io-index"` (or `sparse+https://index.crates.io/`) and a `checksum` | an entry |
| path (the workspace's own crates) | no `source` | not an entry: it is the source tree, which a verified build covers |
| git, other registries | any other `source` | not an entry: there is no crates.io document to read. Counted (`others`), listed by `attest` |

`verify` refuses a lockfile with any "other" dependency unless given `--allow-others`. A lockfile of version 1
keeps checksums under `[metadata]` instead, which is not read: its crates.io packages are refused.

## The sentry's per-seat reading

An attestation needs a reading from a given seat to stay on-chain after the sol-pqtlsn request is closed. It
also needs the request's **requester**, whom a bounty pays. So the sentry keeps one more account:
- **SeatReading**, at `["reading", artifact, seat, prover]` (`prover` the request's submitter), owned by the
  sentry program;
- it holds the artifact key `Keccak(crate 0 version)`, the sentry, the artifact, the first reading that seat gave
  through that prover (with, for an attested seat, the measurement and appraisal its record named), the
  request's requester, its payer and the slot it was recorded. It never changes while it exists.
- `Record` takes three optional accounts `[payer s w, seat_reading w, system]`. Given them, it creates the seat's
  reading through that prover the first time, the payer paying its rent, and leaves it alone after that.
- It is keyed by the seat's address, so a seat nobody listed, or a TD seat booted again under a new address,
  needs no list edited anywhere. Its payer takes the rent back with `CloseReading` (`pqtlsn-sol sentry
  reclaim`); an entry that counted it keeps the seat's address.
- It is keyed by the prover too. A sentry that takes any prover may hold a seat's first reading through a prover
  an attestation does not list; that reading never takes the place of the same seat's reading through a prover
  the attestation lists, which is its own account and counts. The attestation still counts the seat once.
- A later reading from the same seat is compared with the artifact's first reading as before.
- `pqtlsn-sol sentry keep` and `sentry record` pass the three accounts.

## The attestation

The account's address is a keypair's. The payer's client creates it at the size the lockfile needs, and `Create`
initializes it in the same transaction, which needs its signature. It holds:

| field | |
|---|---|
| subject | the program attested about |
| payer | who created it and paid. The remainder of the deposit and the rent go back to the payer |
| sentry, sentry program | whose seat readings count |
| seats, measurements and floors, provers (at most 8 together) | who counts: seats by address, any attested seat running a listed measurement over the floors, the provers (none: anyone) |
| quorum (1 to the listed seats, or to 8 with a measurement) | how many distinct accepted seats must agree per entry |
| bounty | DREGG base units per reading counted while OPEN |
| upgrade authority, `authority_signed` | the subject's upgrade authority at `Create` (from its ProgramData), and whether it signed `Create` |
| deploy slot | the ProgramData's `slot` at `Create` (0 for a non-upgradeable program) |
| entries digest D | `Keccak(prev ‖ crate_len ‖ crate ‖ version_len ‖ version ‖ checksum)` over the entries in order, from 32 zero bytes |
| lockfile SHA-256, others | the payer's statement about the whole file. Not checked on-chain |
| state, counts, owed, paid, deadline, failure evidence | |
| OSV sentry, flag bounty, watch pool, watch slots, watch until, flag paid, flags, flags confirmed | the watch ([below](#the-watch-yanks-and-advisories)) |

Then come the entries, `40 + 32 × quorum` bytes each (checksum, state, how many seats counted, the offset into a
name heap, then the addresses of the seats counted, in order), then the heap. Entries are carried in `Post` batches into the account, not under a Merkle root: keepers must read
the names to know what to read, and a reader must see the list without having the lockfile. `Post` takes entries
in strictly increasing (crate, version) order, so a duplicate cannot be posted. The CLI sorts them that way.

### States

```
POSTING --Seal--> OPEN --every entry present--> COMPLETE
   |                |---an accepted seat names another checksum--> FAILED
   |                '---deadline passed, Reclaim--> LAPSED
   |--Seal with nothing missing--> COMPLETE
   '--a recorded reading names another checksum--> FAILED
```

- **POSTING**: the payer posts entries. A `Fill` counts a reading already recorded, for free.
- **Seal** (payer, every entry posted): the payer deposits `bounty × readings missing`, exactly, and the watch
  pool. Readings missing means `quorum` less the seats counted, summed over the wanted entries.
- **OPEN**: every `Fill` pays `bounty` from the escrow to the requester of the reading's request, up to the
  deadline. Past it a `Fill` is refused (`LATE`), so the deadline ends payments, not only the wait for `Reclaim`.
- **COMPLETE**: every entry has `quorum` accepted seats naming its checksum. The escrow is then empty.
- **FAILED**: one accepted seat's reading names another checksum. The entry's checksum stays, and that seat
  reading is copied into the attestation with its address. No `Fill` counts after this.
- **LAPSED**: OPEN past `deadline_slots` after `Seal`, then `Reclaim` was sent.

### Instructions

| # | instruction | who | accounts |
|---|---|---|---|
| 0 | `Create {subject, quorum, accept (seats, measurements, floors, provers: pqtlsn_sol_wire::accept's wire form), bounty, deadline_slots, n_entries, heap_len, others, lockfile_sha256, flag_bounty, watch_pool, watch_slots, osv_sentry}` | payer | `[payer s w, attestation s w, sentry, subject, program_data, escrow w, mint, token, system]`, optionally `[authority s]` |
| 1 | `Post {n, entries}` | payer, POSTING | `[payer s, attestation w]` |
| 2 | `Fill {index}` | anyone | `[attestation w, seat_reading, escrow w, requester_token w, mint, token]` |
| 3 | `Seal {}` | payer | `[payer s, attestation w, payer_token w, escrow w, mint, token]` |
| 4 | `Reclaim {}` | anyone; FAILED, COMPLETE, or OPEN past the deadline (it lapses) | `[attestation w, escrow w, payer_token w, mint, token]` |
| 5 | `Close {}` | payer; not OPEN, and no watch pool left before the watch ends | `[payer s w, attestation w, escrow w, payer_token w, mint, token]` |
| 6 | `Flag {index, kind}` | anyone | `[payer s w, attestation w, flag w, source_sentry, request, seat_record, escrow w, mint, token, system]` (`seat_record`: the base program's `["attest", seat]` of the request's seat, existing or not), and on a paying confirmation one `requester_token w` per counted seat, in the order counted |

The escrow is a DREGG (Token-2022) account at `["escrow", attestation]` and is its own authority. `Reclaim` and
`Close` pay the escrow's balance, anything sent to it included, to the payer's DREGG account, except the watch
pool's unpaid rest, which stays until the watch ends.

**What `Fill` checks**, each refusal with its own code:

| code | check |
|---|---|
| 8 `SENTRY` | the seat reading is owned by the attestation's sentry program, under its magic, and names the attestation's sentry |
| 9 `SUBJECT` | its key is `Keccak(crate 0 version)` of entry `index` |
| 10 `SEAT`, 21 `MEASUREMENT`, 22 `FLOOR` | its seat is listed, or attested (by the appraisal the sentry kept with the reading) running a listed measurement over the floors |
| 23 `PROVER` | if the attestation lists provers, the reading's request's submitter is one |
| 11 `COUNTED` | that seat has not counted for this entry |
| 12 `NOT_WANTED` | the entry is still wanted |
| 7 `INDEX` | the entry exists |
| 3 `STATE` | the attestation is POSTING or OPEN |
| 17 `LATE` | not OPEN past its deadline |
| 15 `TOKEN` | while OPEN, the paid account is a DREGG account of the reading's requester |

The other codes: 1 `ACCOUNT`, 2 `TERMS`, 4 `NOT_PAYER`, 5 `FULL`, 6 `ORDER` (an entry that is not a crates.io
name and version, or not after the one before it), 13 `INCOMPLETE` (`Seal` before every entry is posted),
14 `NOT_YET` (`Reclaim` of an OPEN attestation before its deadline), 16 `PROGRAM` (the subject is not
executable, or the ProgramData is not its own).

## Who may attest, and who is paid

**Anyone may attest about any program.** The attestation names who paid. Whether the program's upgrade authority
signed `Create` is a field, `authority_signed`, alongside the authority it was checked against. A reader that
wants the owner's own statement requires it, and requires that authority to still be the program's.

**A bounty pays the reading's requester, never the sender of `Fill`.** The requester is read from the sol-pqtlsn
request when the reading is recorded. So front-running a `Fill`, or a `Record`, gains the sender nothing.

### Who proves

An attestation that lists provers counts only readings whose request a listed prover committed (forging one then
takes that prover and the seat, or a break of the TEE and that prover: `docs/DESIGN.md`'s trust table). The keeper
needs no prover of its own for that:
- **Its own key, when the lists take it.** No prover listed (the attestation's or its sentry's), or the keeper's
  key is one: it proves the reading itself in a self-proving request, as before.
- **Otherwise a pool request naming a listed prover.** It names one prover both the attestation and its sentry
  take, chosen at random, lists the seats, and follows the request while that prover's `pqtlsn-sol prover run`
  answers it (a session with one of the seats, its commitment, the seat's release). The request names one key:
  an open pool request would let an unlisted prover take its fee for a reading the attestation then refuses. The
  request is a pool request in every other way: authenticated engine only and the response check by default, its
  fees the stock pool fees, the template in its template buffer.
- **Who is paid.** The prover its prover fee and the seat its seat fee (the base program's `Settle`), the keeper
  its bounty (`Fill`, to the request's requester).
- **A prover that is not running.** Nothing on-chain says which provers are up. A named prover that commits
  nothing within about two minutes (`PROVER_PATIENCE_SLOTS`, two sessions' worth of slots) is passed over by that
  keeper process for an hour, and the request waits for its deadline, when the keeper settles it (everything
  back to the keeper) and closes it. One offline prover costs a request held to its deadline, nothing more.
- **Reaching the seats.** A prover reaches a listed attested seat its profile has no entry for where the seat's
  attestation record says it answers, its link key pinned by the seat account, as the keeper does.

## Alarms, cheating and griefing

- **A sentry alarm.** `CHANGED` or `REPUBLISHED` on an artifact is about two readings, from any of the sentry's
  seats. It is not imported into the attestation, which states its own accepted seats' readings and nothing else.
  `verify` reads every entry's artifact and refuses on an alarm unless given `--allow-alarm`.
- **A corrupt accepted seat**, working with a prover of its choice (itself as keeper, say), can forge a reading:
  - it can make any attestation that accepts it FAILED;
  - with quorum 1 it can make a false entry present.

  **FAILED is final, and more seats cannot clear it.** k seats agreeing do not prove that the one that disagreed
  lied, and the chain cannot say which side is false. So no money moves on blame, and the evidence stays. The
  payer's remedy is a new attestation without that seat. The old one stays as the record of which seat disagreed
  with which.
- **A seat that is its own keeper** is allowed, and is paid like any keeper. It is one trust unit, whichever key
  asks.
- **What a payer can do:**
  - omit readings already recorded while POSTING: it only pays more bounties;
  - accept seats it controls: a reader checks the seats against those it trusts;
  - post a lockfile that is not the program's: the reader checks D against the lockfile at the verified commit,
    and `authority_signed` says whether the program's owner made the statement.

  Its deposit is fixed at `Seal`, and it cannot take it back from an OPEN attestation before the deadline.
- **Keepers racing for one item.** The first reading recorded per seat and prover is the one that counts, so a
  second keeper's reading from the same seat through the same prover earns nothing. This is a race, not front-running: the reading is theirs or
  it is not. The CLI keepers (`pqtlsn-sol lockfile keep` and `lockfile watch`) look before they pay: a sol-pqtlsn request with the same
  template (one crate version), still in flight, is another keeper's reading under way, and they skip it. That
  check needs no program change and cannot be had for free: the other reading is a paid request, and if it
  concludes, it pays its own requester. An abandoned one blocks only until its deadline.
- **A requester with no DREGG account** cannot hold up a `Fill`. Anyone can create its associated account without
  its signature, and the CLI's `Fill` does.
- **Nobody loses escrowed money on blame.** Bounties pay for readings delivered by seats the payer chose,
  agreeing or not. The rest returns to the payer.

## What a reader checks

A wallet, an explorer, CI, or a program reading the bytes checks:
1. the owner is the attestation program it trusts, and `subject` is the program;
2. sentry and sentry program are the ones it trusts, and the sentry program reads the sol-pqtlsn deployment it trusts
   (fixed when the sentry program is built, `SOL_PQTLSN_BASE_PROGRAM`). The attestation program checks none of this: an
   attestation may name any sentry, and its readings are then that program's. A sentry trusted by address alone is
   enough when the address is the sentry program's `["sentry", admin]` of an admin the reader trusts, since only that
   program writes there and only at that admin's `Init`; the watchtower page checks all three;
3. every seat accepted by address is one it trusts, every measurement accepted is an image it trusts (with the
   floors it wants), the provers are ones it accepts (none listed: a reading is as good as its seat), and
   `quorum` is at least its minimum. Seats accepted by measurement count as distinct machines, not distinct
   operators;
4. the state is `COMPLETE`;
5. if it wants the owner's statement: `authority_signed`, with `upgrade authority` equal to the program's current
   one;
6. `deploy slot` equals the ProgramData's current `slot`, so the program was not deployed again since;
7. D equals the entries digest of the lockfile it holds, and that file has no other-source dependency it cares
   about;
8. optionally, no alarm on any entry's artifact;
9. the flags, if it cares: each one names a kind, an entry, the advisory id, the seats' evidence and the latest
   reading. A flag never changes the state; what a flag means for the reader's decision is the reader's.

`pqtlsn-sol lockfile verify` does all of this and lists the flags (`--refuse-flagged` refuses a confirmed one). It finds the attestations of `--subject` with
`getProgramAccounts` (magic, subject) and prints the first that passes, or each one's objections.

## The watch: yanks and advisories

**What it is for.** An authenticated on-chain record that a dependency of an attested program was **yanked** on
crates.io, or that **OSV** lists an **advisory** for it. Explorers, wallets and upgrade governance can show it
next to the program, and act on it, without trusting whoever reported it: the record is a reading the chain
checked, from a seat the attestation's payer accepted.

**What it is not.** It is not a security monitor. It is sound but not complete:
- a flag is the source's word, authenticated by the source's TLS key: "crates.io said yanked", "OSV said so";
- **no flag proves nothing**. Nobody may have looked, or nobody was paid to;
- an advisory for a crate is **not a vulnerability in the program**. The program may not use the affected code,
  and the advisory may be about a feature it does not enable;
- a flag never makes an attestation FAILED, and never changes its state. COMPLETE stays COMPLETE: the files are
  still the registry's files.

### The two sources

| kind | reading | what makes it a flag |
|---|---|---|
| `YANKED` (1) | the sentry's crates.io reading (`GET /api/v1/crates/<crate>/<version>`), through the attestation's sentry | `/version/yanked` is `true` |
| `ADVISORY` (2) | an OSV reading (below), through the attestation's **OSV sentry** | `/vulns/0/id` is there: the first advisory's id is kept |

The OSV reading is `POST https://api.osv.dev/v1/query` with the public body
`{"package":{"name":"<crate>","ecosystem":"crates.io"},"version":"<version>"}`. Its request is exactly what
`pqtlsn-sol ask https://api.osv.dev/v1/query --data <body>` sends (no other header):

```
POST /v1/query HTTP/1.1\r\nHost: api.osv.dev\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nContent-Length: <n>\r\nConnection: close\r\n\r\n<body>
```

with one query, `/vulns/0/id` (a string, `application/json`, `Date` required, a body of at most 60,000 bytes).
OSV answers a version with advisories with `{"vulns":[{"id":...},...]}` (4.6 kB for `time` 0.3.36), and a clean one
with `{}`. A clean answer is an UNANSWERED request whose query is absent from a dated 200: the narrow, authenticated
negative of `pqtlsn_sol_wire::account::negative`. Probed 2026-12-10: api.osv.dev answers HTTP/1.1 without a
`Content-Type` on the request, negotiates X25519MLKEM768 with ChaCha20-Poly1305, and presents one leaf key
(SPKI SHA-256 `876bcc26…7f9a`).

**How the reading is tied to the entry.** The body, and so the crate and version, is part of the request
template. `Flag` recomputes the template from the entry's crate and version and the source sentry's host name,
and compares its digest with the request's. It never takes a caller's word for what was asked.

**The OSV sentry** is a sentry account of source OSV (`init --source osv --name api.osv.dev --spki ..`): it holds
OSV's pinned keys and its admin rotates them with `SetTerms`, as for crates.io. It tracks and records nothing. One
admin has one sentry (`["sentry", admin]`), so the OSV sentry has its own admin key. The attestation names it at
`Create` (`osv_sentry`; zero means advisories are not flagged).

### Flags

A flag is an account `["flag", attestation, index u16, kind u8]` of the attestation program, created by the
first `Flag` of that entry and kind (the sender pays its 856 bytes of rent). It keeps:
- per seat that showed it, in the order they came, that seat's first reading showing it: the seat, the request,
  its requester, the server's `Date`, the slot. These are never overwritten;
- the first advisory id (ADVISORY);
- `CONFIRMED` once `quorum` accepted seats have shown it, and when;
- the **latest** reading of that kind from an accepted seat, positive or negative, by server date.

A yank undone, or an advisory OSV no longer lists, is recorded as the latest reading, with `listed` 0. The
evidence stays, so the history is never erased. A later yank again sets `listed` back.

**What `Flag` checks:**

| code | check |
|---|---|
| 19 `KIND` | the kind is YANKED or ADVISORY; for ADVISORY the attestation names an OSV sentry |
| 8 `SENTRY` | `source_sentry` is the attestation's sentry (YANKED) or OSV sentry (ADVISORY): owned by its sentry program, under its magic, of that source |
| 20 `EVIDENCE` | the request is a sol-pqtlsn request of that sentry's program at its own address, joint, under one of the sentry's pinned keys, with the template recomputed for this entry and the source's queries, from an **accepted seat and prover** (listed, or attested by the seat's record, `seat_record`), dated no later than 60 s past the chain clock; FULFILLED (yanked true or false; an advisory id), or for OSV the absent-id negative |
| 7 `INDEX` | the entry exists |
| 18 `NOTHING_NEW` | the reading adds a seat's evidence or is newer than the latest; a negative needs a flag to note |
| 15 `TOKEN` | a paid account is a DREGG account of that reading's requester |

A reading's age does not matter: a flag records a date, not a freshness.

### The bounty

The first confirmation of each (entry, kind) pays `flag_bounty` to the requester of each counted reading (one at
quorum 1, `quorum` of them otherwise), never to the sender of `Flag`. It is paid from the **watch pool**, which the
payer deposits at `Seal`, while the attestation is sealed, the watch has not ended (`watch_until`, `watch_slots`
after `Seal`), and the pool still holds `quorum × flag_bounty`. Otherwise the flag is recorded and confirmed,
unpaid. The pool's unpaid rest stays in the escrow until `watch_until`; then `Reclaim` returns it and `Close` is
allowed.

**How large.** A false flag needs a corrupt accepted seat, as a false entry does. It leaves a permanent record in
that seat's name that anyone can check against the source (ask crates.io, ask OSV), so it costs the seat its
standing. Its most it can earn is the watch pool. So the payer sizes the pool, not only the bounty, below what an
accepted seat's standing is worth to it. The bounty has to cover what an honest keeper fronts for one reading:
the seat fee, the builders' 5%, the flag account's rent and the transactions. `attest` defaults to no pool
(`--watch-pool 0`): flags are then recorded, never paid.

### The keeper's watch

`pqtlsn-sol lockfile watch` keeps the flags of the attestations that accept its seat (by address, or by its
record's measurement). Each round it:
1. collects every (crate, version) the attestations list;
2. reads, with **ordinary HTTP**, crates.io's sparse index (`https://index.crates.io/<prefix>/<crate>`, one request
   per crate, every version's `yanked`) and OSV's batch endpoint (`POST /v1/querybatch`, up to 1,000 versions a
   request), at most one request a second per service, with `User-Agent: pqtlsn/0.1` (`--user-agent`);
3. only where that shows a yank or an advisory that a flag lacks (or a flag whose source no longer shows it) does
   it run **one** notarized reading, and flag every attestation listing that version with it.

So its cost grows with incidents, not with dependencies. Before a reading it looks for a claim (above); a
concluded, unclosed request for the same reading is used as it is.

## Run it

Follow [`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md) "Run it" for the validator, a seat for crates.io and a sentry.
`local up` also deploys the attestation program and the subject: the example consumer, upgradeable by the
profile's payer (its address is the `consumer` program `local up` prints).

```sh
SUBJECT=<the consumer program local up printed>
# The payer (the subject's upgrade authority, so --as-authority) attests; it deposits for what is missing. With no
# --seat, --measurement or --prover, it accepts what the sentry accepts now; --measurement accepts any attested
# seat running that image (seat/image/RELEASES.json lists the published ones).
# The bounty per reading defaults to what a keeper pays out for it at the stock fees (lockfile::default_bounty:
# 451.5 DREGG for a checked self-proved reading; with --prover listed, the named prover's fee and the seat's for a
# pool request, 3,895.5 DREGG), so a keeper never loses by default. --bounty sets another.
pqtlsn-sol lockfile attest --subject $SUBJECT --lockfile consumer.lock --seat mine --quorum 1 --as-authority
# A keeper with its own key and DREGG reads each wanted entry, asking up to four seats the attestation and its
# sentry accept, at random: the listed seats it reaches, and every live attested seat running a listed
# measurement, found by its attestation record and reached at the endpoint the record names (nobody lists it).
# Where both lists take its key (no prover listed, or it is one) it proves the reading itself; otherwise its
# request is a pool request naming one prover both lists take, at random, whose `prover run` answers it for the
# prover fee (below, "Who proves"). It is paid at its associated account. --seat asks only that seat.
pqtlsn-sol --keypair keeper.json lockfile keep --subject $SUBJECT
pqtlsn-sol lockfile status --subject $SUBJECT --wanted
pqtlsn-sol lockfile verify --subject $SUBJECT --lockfile consumer.lock --seat mine --require-authority
# A reader that trusts an image names its measurement; an attestation accepting another one is refused.
pqtlsn-sol lockfile verify --subject $SUBJECT --lockfile consumer.lock --seat mine --measurement <hex>
```

`lockfile keep` follows the same crates.io etiquette as `sentry keep`: one API request per reading, with the
template's `User-Agent: pqtlsn/0.1`.

### The watch

Add a sentry for OSV, under its own admin key, served by the same seat (`local up --server api.osv.dev --server
crates.io`, or the seat's `serve.servers`), and give the attestation a watch pool:

```sh
pqtlsn-sol --keypair osv-admin.json sentry init --source osv \
  --spki 876bcc2682fef01e4ebd2c7965c4151a35941cb611245b0e0f464ed9a3347f9a --seat mine
pqtlsn-sol lockfile attest ... --flag-bounty 400 --watch-pool 2000 --watch-slots 1000000 --osv-sentry $OSVS
# The keeper: ordinary polling, a notarized reading per incident, then Flag.
pqtlsn-sol --keypair keeper.json lockfile watch --subject $SUBJECT --seat mine --rounds 1
pqtlsn-sol lockfile status --subject $SUBJECT          # the flags
pqtlsn-sol lockfile verify ... --refuse-flagged
```

## Measured

**Local run, 2026-12-10** (with the commands of that date; the steps are the ones above), on a Mac against `solana-test-validator` 4.5.0-rc.1, with one daemon seat for
crates.io. The subject was this repository's example consumer, `sol/consumer`. Its lockfile is its dependency
closure as resolved in `sol/Cargo.lock`: 10 crates.io crates and 3 path crates.

| step | outcome |
|---|---|
| `attest` (payer, `--as-authority`) | Create 14,283 CU, one Post 7,809 CU, Seal 6,225 CU. OPEN with 10 readings wanted; deposit 4,000 DREGG (bounty 400) |
| `keep` (a separate keeper key) | 10 readings from crates.io, each FULFILLED, recorded with its seat reading, and counted, 6.5 to 9.4 s each. COMPLETE |
| where the bounties went | 4,000 DREGG to the keeper's associated account, the requester of every reading. The keeper's own account paid 10 × 315 DREGG (seat fee and builders' fee) |
| `verify --require-authority` | verified |
| `verify` of the lockfile with one checksum digit changed | refused: "entries digest differs from this lockfile's" |
| `verify` trusting only another seat | refused: "accepts seats you do not trust" |
| a second `attest` of the same lockfile | the 10 readings already recorded were counted while POSTING; deposit 0; COMPLETE at Seal |
| `attest` of the lockfile with five8's checksum changed | FAILED at once (Fill 2,863 CU): the lockfile's checksum `…f773`, the registry's `…f772`, the seat, its reading's address, request and requester |
| `close` of those two | rent back to the payer (21,510 and 9,018 CU) |

**The watch, local run, 2026-12-10** (same setup, the tree after the request layout v12). The lockfile was a
small project's, pinning `time = "=0.3.36"` (OSV lists GHSA-r6v5-fh4h-64xc and RUSTSEC-2026-0009) with
`log 0.4.10` (yanked) added as a lockfile written before the yank would have it: 14 crates.io entries.

| step | outcome |
|---|---|
| `attest` with `--watch-pool 2000 DREGG --flag-bounty 400 DREGG` | Create 13,325 CU, Post 9,524, Seal 6,451; deposit 7,600 DREGG (14 × 400 and the pool) |
| `keep` | 14 readings, 6.5 to 8.1 s each; COMPLETE |
| `watch`, round 1 | ordinary requests: 14 to crates.io's sparse index (one per crate), 1 to OSV's `querybatch`. Found 1 yanked (log 0.4.10), 1 with advisories (time 0.3.36). Two notarized readings: crates.io for log (open 864,831 CU, 9 transactions, 7.0 s), OSV's POST for time (open 557,582 CU, 9 transactions, 7.3 s, first id GHSA-r6v5-fh4h-64xc) |
| `Flag` | YANKED 38,684 CU, ADVISORY 28,697 CU, each creating its flag and paying 400 DREGG to the keeper, the readings' requester |
| after | state COMPLETE; 2 flags, both confirmed; flag paid 800 DREGG; the keeper's associated account 6,400 DREGG (14 fills, 2 flags) |
| `verify --require-authority` | verified, the 2 flags listed |
| `verify --refuse-flagged` | refused: `flagged "YANKED" "log" "0.4.10"`; `flagged "ADVISORY" "time" "0.3.36" "GHSA-r6v5-fh4h-64xc"` |
| `watch`, round 2 | the same 15 ordinary requests, no notarized reading, no transaction |

A withdrawn advisory and an undone yank (the latest reading recorded, the evidence kept), the pool
kept until the watch ends, and every refusal of `Flag` are LiteSVM tests (`sol/client/tests/lockfile.rs`). The keepers' in-flight check has not met a rival keeper yet: no run has had two.

The keeper's transactions per reading (CU):

| tx | CU |
|---|---|
| create_request | 29,047 to 41,047 |
| open | 619,588 to 954,998 |
| sentry `Record` with the seat reading | 19,612 to 22,575 (first reading per seat; 377 B) |
| settle / close_buffer / close_request | 17,287 / 950 / 4,728 |
| `Fill` (with the requester's associated-account creation, idempotent) | 10,671; 23,163 when it creates the account |

The keeper also sends a `Track` for an artifact nobody tracked yet.

**LiteSVM** (`sol/client/tests/lockfile.rs`). `sol/Cargo.lock`'s own 415 crates.io entries make an attestation of
24,892 B, posted in 25 transactions: Create 12,935 CU, Post at most 12,860 CU, Seal 27,358 CU, Fill 6,254 CU.

### A 200-entry lockfile

Mainnet rent, 2026-12-09 to 10 (`solana rent`):

| account | bytes | rent | whose | returned |
|---|---|---|---|---|
| attestation, 200 entries (about 3.5 kB of names) | about 12,478 | 0.0325 SOL | payer | at `Close` |
| escrow | 165 | 0.00075 SOL | payer | at `Close` |
| artifact, per crate version never tracked | 1,056 | 0.00305 SOL | the first tracker | no: shared by every later reader |
| seat reading, per (crate version, seat) | 312 | 0.00113 SOL | the keeper that recorded it | no: shared by every later attestation |

**The payer**, all 200 entries missing, quorum 1:
- about 14 transactions: Create, about 12 Posts, Seal;
- 200 × bounty, deposited at Seal;
- the rent of the attestation and the escrow, 0.033 SOL, returned at `Close`.

**The keepers**, per reading:
- 11 transactions (the 9 of a sentry reading, `Track` and `Fill`): 55,000 lamports;
- the seat's own release transaction;
- the seat fee, by default the seat's floor (a stock seat's for a checked request: 430 DREGG), and the builders' 5%;
- up to 0.0042 SOL of permanent rent;
- about 7 s.

So 200 new readings cost:
- 63,000 DREGG in seat and builders' fees;
- about 0.84 SOL of permanent rent;
- 0.011 SOL in transaction fees;
- about 25 minutes for one keeper at two seconds between readings.

The bounty is the payer's to set, and it has to cover what the keeper fronts. A keeper that owns its seat gets the
seat fee back.

Every later attestation of a program that shares those crate versions is free for the readings already recorded.
They are counted while POSTING, and only the readings still missing are deposited for. A lockfile whose versions
were all read before (the second run above) costs the payer only its own transactions and the rent it gets back.

## Prior work

- Solana verified builds ([`solana-verifiable-build`](https://github.com/solana-foundation/solana-verifiable-build))
  make the build claim this attestation defers to: the deployed executable was built from a repository at a commit.
- SLSA provenance's `resolvedDependencies` ([v1.0](https://slsa.dev/spec/v1.0/provenance)) is the established form of
  a dependency list with digests; there the builder signs it.
- cargo-vet keys its audits by version without a checksum, so a republished version inherits an old audit; an
  attestation keys each entry by (crate, version, checksum).

What is ours: each entry backed by a quorum of chain-checked registry readings, keyed to a deployed program, with a
bounty per missing reading paid to the reading's requester.
