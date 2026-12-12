# A lockfile attestation: a program's crates.io dependencies, checked against the registry

**Status (2026-12-12): an example program of sol-pqtlsn. On `main`, with LiteSVM tests; run end to end on a local
validator (2026-12-10, before the changes of 2026-12-12 below: the dependency closure, OSV batches, `Fill` from the
request, the compact artifact). The devnet deployment (`sol/DEVNET.md`) predates them and must be redeployed. Not on
mainnet.**

The program is built on the registry sentry and sol-pqtlsn, a separate project built on the pqtlsn notary; the
notary has no part in anything below.

`sol/lockfile` (crate `pqtlsn-lockfile-attestation`) is a Solana program that attests, for a deployed program,
that the crates.io packages of its dependency closure in `Cargo.lock` are what crates.io serves. It builds on the
registry sentry ([`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md)), whose readings say what crates.io's API reported for a
(crate, version), checked by the chain.

A payer, usually the program's deployer, lists the entries (crate, version, checksum) and the program's package
name (the root), names the program, the
sentry, the seats and provers it accepts and how many seats must agree per entry (`quorum`), and deposits a
bounty in DREGG for every reading still missing. Seats are accepted by address, or by what they run: any attested
seat running a listed image on a listed platform over the floors, each such machine counting once, whoever runs it
(`REGISTRY_SENTRY.md`, "What it claims", for what that trusts). Provers are accepted by the request's submitter;
none listed accepts anyone, and a reading is then as good as its seat alone. All of it is fixed at `Create`. Keepers fill the missing readings and are paid by the program. When every entry has
`quorum` agreeing readings from accepted seats, the attestation is `COMPLETE`.

## What it says, and what it does not

A `COMPLETE` attestation says:

> For program P, payer X listed these (crate, version, checksum) entries, the crates.io packages of package R's
> dependency closure, whose entries digest is D. For each
> entry, `quorum` distinct seats X accepted (by address, or attested and running an image X listed on a platform X listed; an
> attested seat counted as its machine, so seat identities on one TDX host count once), each
> with a prover X accepted, read crates.io's per-version document through sentry S, and the document named that
> checksum.

It says **these are the registry's files**. It does not say P was built from this lockfile. That is the claim of
verified-build tooling (solana-verify and OtterSec's registry: "the deployed executable hash was built from repo R
at commit C"). The two join through the lockfile:
- the verified build names commit C;
- the closure of R in `Cargo.lock` at C (with its members' manifests) has entries digest D;
- `verify --lockfile` recomputes the closure of the R each attestation names from the files the reader holds, and
  finds an attestation carrying its D.

Each reading is only as good as its seat and the prover it worked with ([`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md)
"What it claims"). With `quorum` k, a false entry needs k corrupt accepted seats, and no honest accepted seat's
reading counted for that entry first (one would make the attestation FAILED). One corrupt accepted seat can make it
FAILED.

`COMPLETE` inherits the sentry's blind spot. A version deleted and republished before its first reading is read
with the new checksum; a lockfile written before the republication then disagrees and the attestation is FAILED,
which is correct but does not say why (`REPUBLISHED` in [`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md)).

### Which dependencies are attested: the closure

An attestation covers the root package's **dependency closure**, not the whole lockfile: every package the root
reaches by normal and build edges. A workspace's lockfile also holds its other members (CLIs, tests, clients), none
of which is in the deployed program, and their dependencies (Pyth's `publisher-caps` reaches 224 of its lockfile's
579 crates.io entries; SPL Token-2022's program 224 of 1,026). Build-time code stays in: a build script or a proc
macro runs on the build machine and can write anything into the binary.

How it is computed (`sol/client/src/closure.rs`), from text, never by running cargo on the program's repository:
- the lockfile's `dependencies` arrays are its edges (`"name"`, `"name version"`, `"name version (source)"`, each
  resolved to exactly one package or refused);
- a registry package's edges all count: a lockfile records only a registry crate's normal and build edges (for every
  target, with every optional dependency some build of the workspace turned on);
- a **path package** (a workspace member) also has its dev-dependencies in the lockfile, which a lockfile does not
  mark: its edges lose the names its `Cargo.toml` lists only under `[dev-dependencies]` (and
  `[target.*.dev-dependencies]`; a renamed dependency by its `package`). The manifests are found by scanning the
  lockfile's directory (the workspace root) for `Cargo.toml` files by `[package] name`.

**When the lockfile alone is enough.** Exactly when no workspace member the root reaches lists a dev-dependency that
only it pulls in: then the closure from the lockfile's edges alone is the closure. For Squads v3 and Pyth
publisher-caps it is; for Token-2022 it is not (its interface and confidential-transfer crates' dev-dependencies add
195 entries). A reached path package whose manifest is not under the lockfile's directory is outside the workspace,
so none of its dev-dependencies is in the lockfile either. When `verify` finds the digest differs and some manifest
was not found, it says which.

Within the closure:

| kind | how `Cargo.lock` marks it | what happens |
|---|---|---|
| crates.io | `source = "registry+https://github.com/rust-lang/crates.io-index"` (or `sparse+https://index.crates.io/`) and a `checksum` | an entry |
| path (the workspace's own crates) | no `source` | not an entry: it is the source tree, which a verified build covers |
| git, other registries | any other `source` | not an entry: there is no crates.io document to read. Counted (`others`), listed by `attest` |

`verify` refuses a closure with any "other" dependency unless given `--allow-others` (Pyth's three wormhole git
dependencies are outside its closure). A lockfile of version 1 keeps checksums under `[metadata]` instead, which is
not read: its crates.io packages are refused. The closure is not what `cargo build-sbf` compiles (that set is about
half of it: target-gated dependencies like `solana-program`'s host-only table are in the closure); computing that
would need the registry's metadata and an agreed reimplementation of cargo's resolver.

## Counting a reading: from its request, or from the artifact

Nothing is kept per seat. A reading counts toward an entry in one of two ways:
- **`Fill` reads the request itself**, a crates.io reading, while it is open: the keeper sends it before it
  settles and closes its request (`lockfile keep` does). A keeper's request reads a batch of entries, one request a
  second in one session; `Fill` names the response it reads (`at`: its index and the list's per-request template
  digests) and takes the request's results account. The program rebuilds the template from the entry's crate and
  version and the sentry's host, checks that it is the digest at that index and that the digests hash to the
  request's list digest, reads that response (whole, every query matched: `account::response`, so a batch that
  ended UNANSWERED or INCOMPLETE still counts the responses it read whole), checks the request under the attestation's sentry's pinned keys and age limit
  and the attestation's own seats, images, platforms and provers (`pqtlsn_registry_sentry::reading_of`), and reads its
  requester, who is paid. An attested seat counts by the appraisal `Commit` copied into the request.
- **`Reuse` counts the sentry's artifact's first or latest reading**, while POSTING only, unpaid: an attestation of
  versions already read costs its payer nothing for them. It keeps reuse across attestations for quorum up to 2.
  After `Seal` it is refused, so it never takes a keeper's bounty from it.

Each counted seat's address is kept in the entry, so what was counted stays counted whatever happens to the request.

## The attestation

The account's address is a keypair's. The payer's client creates it at the size the lockfile needs, and `Create`
initializes it in the same transaction, which needs its signature. It holds:

| field | |
|---|---|
| subject | the program attested about |
| payer | who created it and paid. The remainder of the deposit and the rent go back to the payer |
| root | the program's package (a crate name, 64 B at most), whose closure the entries are |
| sentry, sentry program | whose readings count |
| seats, images, platforms and floors, provers (at most 8 seats and 18 entries together) | who counts: seats by address, any attested seat running a listed image on a listed platform over the floors, the provers (none: anyone); in `pqtlsn_sol_wire::accept`'s wire form, exactly their length, the account's last bytes |
| quorum (1 to the listed seats, or to 8 with an image) | how many distinct accepted seats must agree per entry |
| bounty | DREGG base units per reading counted while OPEN |
| upgrade authority, `authority_signed` | the subject's upgrade authority at `Create` (from its ProgramData), and whether it signed `Create` |
| deploy slot | the ProgramData's `slot` at `Create` (0 for a non-upgradeable program) |
| entries digest D | `Keccak(prev ‖ crate_len ‖ crate ‖ version_len ‖ version ‖ checksum)` over the entries in order, from 32 zero bytes |
| lockfile SHA-256, others | the payer's statement about the whole file. Not checked on-chain |
| state, counts, owed, paid, deadline, failure evidence (the reading that disagreed, and its requester) | |
| OSV sentry, flag bounty, watch pool, watch slots, watch until, flag paid, flags, flags confirmed | the watch ([below](#the-watch-yanks-and-advisories)) |

The head (`PQLKATT6`) is 808 B (`layout::HEAD_LEN`). Then come the entries, `49 + 32 × quorum` bytes each (checksum, state, how many
seats counted, the offset into a name heap, the `Date` of the latest OSV batch reading that covered it and what it
said, then what each counted seat counted as, in order: a seat listed by address its address, a seat accepted by
its image and platform its machine's PPID hash), then the heap, then the lists: `17 + 32 × listed` B (49 B
for one seat). Entries are carried in `Post` batches into the account, not under a Merkle root: keepers must read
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

- **POSTING**: the payer posts entries. A `Reuse` counts a reading the sentry already holds, for free; a `Fill`
  counts an open request, unpaid.
- **Seal** (payer, every entry posted): the payer deposits `bounty × readings missing`, exactly, and the watch
  pool. Readings missing means `quorum` less the seats counted, summed over the wanted entries.
- **OPEN**: every `Fill` pays `bounty` from the escrow to the requester of the reading's request, up to the
  deadline. Past it a `Fill` is refused (`LATE`), so the deadline ends payments, not only the wait for `Reclaim`.
- **COMPLETE**: every entry has `quorum` accepted seats naming its checksum. The escrow is then empty.
- **FAILED**: one accepted seat's reading names another checksum. The entry's checksum stays, and that reading is
  copied into the attestation with its request's requester. No `Fill` counts after this.
- **LAPSED**: OPEN past `deadline_slots` after `Seal`, then `Reclaim` was sent.

### Instructions

| # | instruction | who | accounts |
|---|---|---|---|
| 0 | `Create {subject, quorum, accept (seats, images, platforms, floors, provers: pqtlsn_sol_wire::accept's wire form), bounty, deadline_slots, n_entries, heap_len, others, lockfile_sha256, flag_bounty, watch_pool, watch_slots, osv_sentry, root_len, root}` | payer | `[payer s w, attestation s w, sentry, subject, program_data, escrow w, mint, token, system]`, optionally `[authority s]` |
| 1 | `Post {n, entries}` | payer, POSTING | `[payer s, attestation w]` |
| 2 | `Fill {index, at}` (`at`: `index u8, n u8, n` digests of 32 bytes) | anyone | `[attestation w, sentry, request, results, escrow w, requester_token w, mint, token]` |
| 3 | `Seal {}` | payer | `[payer s, attestation w, payer_token w, escrow w, mint, token]` |
| 4 | `Reclaim {}` | anyone; FAILED, COMPLETE, or OPEN past the deadline (it lapses) | `[attestation w, escrow w, payer_token w, mint, token]` |
| 5 | `Close {}` | payer; not OPEN, no watch pool left before the watch ends, not in the slot it was created in | `[payer s w, attestation w, escrow w, payer_token w, mint, token]` |
| 6 | `Flag {index, kind}`, and for YANKED `{at}` (as `Fill`'s), for ADVISORY `{first, n}` (the batch reading covers entries `first .. first + n`) | anyone | `[payer s w, attestation w, flag w, source_sentry, request, results, escrow w, mint, token, system]`, and on a paying confirmation one `requester_token w` per counted seat, in the order counted |
| 7 | `Sweep {first, n}` | anyone | `[caller s, attestation w, osv_sentry, request]` |
| 8 | `Reuse {index, which}` (0 first, 1 latest) | anyone, POSTING | `[attestation w, artifact]` |

The escrow is a DREGG (Token-2022) account at `["escrow", attestation]` and is its own authority. `Reclaim` and
`Close` pay the escrow's balance, anything sent to it included, to the payer's DREGG account, except the watch
pool's unpaid rest, which stays until the watch ends.

**What `Fill` checks**, each refusal with its own code:

| code | check |
|---|---|
| 8 `SENTRY` | the sentry account is the attestation's, owned by its sentry program, of source crates.io (`Reuse`: the artifact is that sentry's) |
| 20 `EVIDENCE` | the request is a FULFILLED request of the base program at its own address, joint, under one of the sentry's pinned keys, with the template recomputed for entry `index` and the sentry's five queries, dated within the sentry's age limit (default an hour) and no more than 60 s ahead; the sentry's own refusal is in the transaction log |
| 9 `SUBJECT` | `Reuse`: the artifact is of entry `index`'s crate and version and holds a reading |
| 10 `SEAT`, 21 `IMAGE`, 24 `PLATFORM`, 22 `FLOOR` | its seat is listed, or attested (by the appraisal `Commit` copied into the request for `Fill`; by the appraisal the sentry kept with the reading for `Reuse`) running a listed image on a listed platform over the floors |
| 23 `PROVER` | if the attestation lists provers, the reading's request's submitter is one |
| 11 `COUNTED` | that seat has not counted for this entry |
| 12 `NOT_WANTED` | the entry is still wanted |
| 7 `INDEX` | the entry exists |
| 3 `STATE` | the attestation is POSTING or OPEN (`Reuse`: POSTING) |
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
request at `Fill`. So front-running a `Fill` gains the sender nothing.

### Who proves

An attestation that lists provers counts only readings whose request a listed prover committed (forging one then
takes that prover and the seat, or a break of the TEE and that prover: `docs/DESIGN.md`'s trust table). The keeper
needs no prover of its own for that:
- **Its own key, when the lists take it.** No prover listed (the attestation's or its sentry's), or the keeper's
  key is one: it proves the reading itself in a self-proving request, as before.
- **Otherwise a pool request naming listed provers.** It names up to four provers both the attestation and its
  sentry take, the one whose last `Commit` is the latest first and the others as its fallbacks after the first's
  window (`sentry::proving`), lists the seats, and follows the request while their `pqtlsn-sol prover run`
  answers it (a session with one of the seats, its commitment, the seat's release). The request names its keys:
  an open pool request would let an unlisted prover take its fee for a reading the attestation then refuses. The
  request is a pool request in every other way: authenticated engine only and the response check by default, its
  fees the stock pool fees, the template in its template buffer.
- **Who is paid.** The prover its prover fee and the seat its seat fee (the base program's `Settle`), the keeper
  its bounty (`Fill`, to the request's requester).
- **A prover that is not running.** The keeper's pool request lists up to four provers the attestation and its
  sentry accept, the one whose last `Commit` is the most recent first (a prover's `Commit`s carry seats'
  endorsements of real sessions; `getSignaturesForAddress` reads them for free). The first may commit at once; the
  others once its window (`PROVER_WINDOW_SLOTS`, 619 slots, at least 92 s) has passed, so an offline first prover
  costs the request its window, and a listed fallback answers it. A first prover that let its window pass is passed
  over by that keeper process for an hour. A request listing one prover that never commits waits for its deadline,
  when the keeper settles it (everything back to the keeper) and closes it.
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
- **Keepers racing for one item.** A seat counts once per entry, so a second keeper's reading from a seat already
  counted earns nothing. This is a race, not front-running: the reading is theirs or it is not. The CLI keepers (`pqtlsn-sol lockfile keep` and `lockfile watch`) look before they pay: a sol-pqtlsn request with the same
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
3. every seat accepted by address is one it trusts, every image and platform accepted is one it trusts (with the
   floors it wants), the provers are ones it accepts (none listed: a reading is as good as its seat), and
   `quorum` is at least its minimum. Seats accepted by image count as distinct machines (one per PPID: the
   several seat identities one TDX host runs count once), not distinct operators; independence of operators
   comes from the prover list;
4. the state is `COMPLETE`;
5. if it wants the owner's statement: `authority_signed`, with `upgrade authority` equal to the program's current
   one;
6. `deploy slot` equals the ProgramData's current `slot`, so the program was not deployed again since;
7. `root` is the program's package, and D equals the entries digest of that package's closure in the lockfile it
   holds (with the members' manifests: "Which dependencies are attested"), which has no other-source dependency it
   cares about (`lockfile::closure_objection`);
8. optionally, no alarm on any entry's artifact;
9. the flags and the advisory sweep, if it cares: each flag names a kind, an entry, the advisory id, the seats'
   evidence and the latest reading; each entry, whether OSV listed an advisory at the latest batch reading's date.
   Neither changes the state; what they mean for the reader's decision is the reader's.

`pqtlsn-sol lockfile verify` does all of this and lists the flags (`--refuse-flagged` refuses a confirmed one). It finds the attestations of `--subject` with
`getProgramAccounts` (magic, subject) and prints the first that passes, or each one's objections.

## The watch: yanks and advisories

**What it is for.** An authenticated on-chain record that a dependency of an attested program was **yanked** on
crates.io, or that **OSV** lists an **advisory** for it. Explorers, wallets and upgrade governance can show it
next to the program, and act on it, without trusting whoever reported it: the record is a reading the chain
checked, from a seat the attestation's payer accepted.

**What it is not.** It is not a security monitor. It is sound but not complete:
- a flag is the source's word, authenticated by the source's TLS key: "crates.io said yanked", "OSV said so";
- **no yank flag proves nothing**: nobody may have looked. For advisories there is more: an entry an OSV batch
  reading covered records the reading's `Date` and whether OSV listed an advisory, so "OSV listed none for this
  version on that date" is on-chain too (`Sweep`); an entry never covered says nothing;
- an advisory for a crate is **not a vulnerability in the program**. The program may not use the affected code,
  and the advisory may be about a feature it does not enable;
- a flag never makes an attestation FAILED, and never changes its state. COMPLETE stays COMPLETE: the files are
  still the registry's files.

### The two sources

| kind | reading | what makes it a flag |
|---|---|---|
| `YANKED` (1) | the sentry's crates.io reading (`GET /api/v1/crates/<crate>/<version>`), through the attestation's sentry | `/version/yanked` is `true` |
| `ADVISORY` (2) | an OSV batch reading (below) of a run of the attestation's entries, through the attestation's **OSV sentry** | the entry's result names an advisory: its first id is kept |

The OSV reading is one session for many entries: `POST https://api.osv.dev/v1/querybatch` with the public body
`{"queries":[{"package":{"purl":"pkg:cargo/<crate>@<version>"}},...]}`, the entries `first .. first + n` in their
order (a `+` in a version written `%2B`), exactly what the CLI's request builder sends (no other header):

```
POST /v1/querybatch HTTP/1.1\r\nHost: api.osv.dev\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nContent-Length: <n>\r\nConnection: close\r\n\r\n<body>
```

It is read by up to 8 **list queries** `/results/*/vulns/0/id` tiling the results (`application/json`, `Date`
required, a body of at most 60,000 bytes; [`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md), "OSV's advisories"): each
names the results in its range that list an advisory, with the first id, and the count of results; a result with
none (OSV answers `{}`) is an authenticated negative at the reading's `Date`. One request record (16,383 B) holds
about 280 entries; a closure of up to that is one session. Probed 2026-12-10/12: api.osv.dev answers HTTP/1.1,
negotiates X25519MLKEM768 with ChaCha20-Poly1305, presents one leaf key (SPKI SHA-256 `876bcc26…7f9a`), and answers
a 163-entry `querybatch` in 2.1 kB, in the queries' order.

**How the reading is tied to the entries.** The body, and so every crate and version, is part of the request
template. `Sweep` and `Flag` rebuild the template from the attestation's entries `first .. first + n` and the
source sentry's host name (the piece list held in the program's heap region, one `sol_keccak256`), compare its
digest with the request's, check that the queries tile exactly `n` results and that each answer counts `n`. They
never take a caller's word for what was asked.

**Sweep** records, for every entry the reading covers, its `Date` and whether OSV listed an advisory
(`ADVISORY_DATE`, `ADVISORY`), when the reading is newer than the one recorded; a reading that changes no entry is
refused (`NOTHING_NEW`). It is unpaid. A sweep of 283 entries took 291,020 CU in LiteSVM, a `Flag` from it 256,844
(both dominated by the template rebuilt from the entries); 3 entries, 20,815 and 27,935.

**The OSV sentry** is a sentry account of source OSV (`init --source osv --name api.osv.dev --spki ..`): it holds
OSV's pinned keys and its admin rotates them with `SetTerms`, as for crates.io. It tracks and records nothing. One
admin has one sentry (`["sentry", admin]`), so the OSV sentry has its own admin key. The attestation names it at
`Create` (`osv_sentry`; zero means advisories are not flagged).

### Flags

A flag is an account `["flag", attestation, attestation's created slot u64, index u16, kind u8]` of the attestation
program: the flag of the attestation as created, which it records (`ATTESTATION_SLOT`). An attestation is a key pair
its payer signs for, so after `Close` the payer can make another at the same address; that one has a later created
slot (`Close` is refused in the slot of creation), so none of the first one's flags is at its flag addresses, and
a reader that lists flags by attestation filters on the created slot too (review F4). It is created by the
first `Flag` of that entry and kind (the sender pays its rent: `224 + 144 × quorum` bytes, 368 at quorum 1), at the
canonical bump, which the program searches for once and stores; every later `Flag` checks the flag's address with
that stored bump (one `create_program_address`). It keeps:
- per seat that showed it, in the order they came, up to `quorum` of them, that seat's first reading showing it:
  the seat, the request, its requester, the server's `Date`, the slot, and what the seat counted as (its address
  if listed, its platform if attested: one machine's identities show it once). These are never overwritten;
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
| 20 `EVIDENCE` | the request is a sol-pqtlsn request of that sentry's program at its own address, joint, FULFILLED, under one of the sentry's pinned keys, with the template recomputed for this entry (YANKED: its crates.io reading, `yanked` true or false) or for the batch `first .. first + n` (ADVISORY: the list queries tiling it, each answer counting `n` results), from an **accepted seat and prover** (listed, or attested by the seat's record, `seat_record`), dated no later than 60 s past the chain clock |
| 7 `INDEX` | the entry exists (ADVISORY: and is in the batch) |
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
record's image and platform). Each round it:
1. collects every (crate, version) the attestations list;
2. reads, with **ordinary HTTP**, crates.io's sparse index (`https://index.crates.io/<prefix>/<crate>`, one request
   per crate, every version's `yanked`) and OSV's batch endpoint (`POST /v1/querybatch`, up to 1,000 versions a
   request), at most one request a second per service, with `User-Agent: pqtlsn/0.1` (`--user-agent`);
3. for yanks: only where that shows a yank a flag lacks (or a flag whose source no longer shows it) does it run
   **one** notarized crates.io reading, and flag every attestation listing that version with it;
4. for advisories: per attestation, its entries in runs that one request record holds (each read by at most 8 list
   queries, the ranges chosen from the poll so each list fits), and for each run that has an entry never read, an
   entry whose recorded answer differs from the poll, or a flag lacking this seat's evidence: **one** notarized OSV
   batch reading, then `Sweep` and the `Flag`s it supports, before the request is closed.

So its cost grows with incidents, not with dependencies, besides one batch session per attestation for its first
complete statement. Before a crates.io reading it looks for a claim (above); a concluded, unclosed request for the
same reading is used as it is.

A yank the keeper sees while filling an entry (`lockfile keep`: the reading says `yanked: true`) is flagged in the
same flow, from the same request (no second session), when the attestation has a watch pool: the flag rides in the
reading's settlement with `Record` and `Fill`. Without a pool `keep` does not flag it (a flag and the artifact's
yank slot are permanent rent no bounty repays); `lockfile watch` and `lockfile flag` still can.

## Run it

Follow [`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md) "Run it" for the validator, a seat for crates.io and a sentry.
`local up` also deploys the attestation program and the subject: the example consumer, upgradeable by the
profile's payer (its address is the `consumer` program `local up` prints).

```sh
SUBJECT=<the consumer program local up printed>
# The payer (the subject's upgrade authority, so --as-authority) attests; it deposits for what is missing. With no
# --seat, --image or --prover, it accepts what the sentry accepts now; --image with --platform accepts any attested
# seat running that image on that platform (seat/image/RELEASES.json lists the published ones). The lists are fixed
# at Create: `pqtlsn-sol measurements follow` reports an attestation that misses a new release, never changes it.
# The bounty per reading defaults to what a keeper pays out for it at the stock fees (lockfile::default_bounty:
# its share of the escrow of the batch its planner asks, the larger under either suite: self-proved, 12 readings a
# stock seat admits, 48.3175 DREGG; with --prover listed, the 7 a stock prover's bond leaves, the prover's fee and
# the template list priced too, 107.04 DREGG), so a keeper at stock settings never loses by default. --bounty and
# --flag-bounty set others.
# The closure of --package (default: the lockfile's only path package), its members' Cargo.toml read beside it.
pqtlsn-sol lockfile attest --subject $SUBJECT --lockfile Cargo.lock --package pqtlsn-sol-consumer --seat mine --quorum 1 --as-authority
# A keeper with its own key and DREGG reads each wanted entry, asking up to four seats the attestation and its
# sentry accept, at random: the listed seats it reaches, and every live attested seat running a listed
# image on a listed platform, found by its attestation record and reached at the endpoint the record names (nobody lists it).
# Where both lists take its key (no prover listed, or it is one) it proves the reading itself; otherwise its
# request is a pool request naming up to four provers both lists take, ranked, whose `prover run` answers it for the
# prover fee (below, "Who proves"). Each reading is counted (Fill) while its request is open, a yank it shows
# flagged with it, and it is paid at its associated account. --seat asks only that seat.
pqtlsn-sol --keypair keeper.json lockfile keep --subject $SUBJECT
pqtlsn-sol lockfile status --subject $SUBJECT --wanted
# verify recomputes the closure of the package the attestation names, from this lockfile and the manifests beside it.
pqtlsn-sol lockfile verify --subject $SUBJECT --lockfile Cargo.lock --seat mine --require-authority
# A reader that trusts an image names it and the platforms it trusts it on; an attestation accepting another
# image or platform is refused.
pqtlsn-sol lockfile verify --subject $SUBJECT --lockfile Cargo.lock --seat mine --image <hex> --platform <hex>
```

`lockfile keep` follows the same crates.io etiquette as `sentry keep`: one API request per reading, one a second,
with the template's `User-Agent: pqtlsn/0.1`. It reads the entries in batches: as many `(crate, version)` GETs in
one session as the largest response limit holds (`MAX_BUFFER`, about 21 version documents at the 3,028 bytes the
probe of 2026-12-12 measured), sized by its own probe of the registry (two requests, made once per process), and of
those as many as the seats the batch lists admit, by the seat's own booking rule against the seat's budget
(`--seat-memory-mib`, default 4,096, the stock seat's; a seat the profile runs by its `serve.memory_budget_mb`): 12
at a stock seat, 21 at 6 GiB (REGISTRY_SENTRY.md, "One request per reading, batched"). An
entry whose response was not read whole stays wanted and is read again next round.

### The watch

Add a sentry for OSV, under its own admin key, served by the same seat (`local up --server api.osv.dev --server
crates.io`, or the seat's `serve.servers`), and give the attestation a watch pool:

```sh
pqtlsn-sol --keypair osv-admin.json sentry init --source osv \
  --spki 876bcc2682fef01e4ebd2c7965c4151a35941cb611245b0e0f464ed9a3347f9a --seat mine
pqtlsn-sol lockfile attest ... --flag-bounty 400 --watch-pool 2000 --watch-slots 1000000 --osv-sentry $OSVS
# The keeper: ordinary polling; a notarized reading per yank; one OSV batch session per run of entries (Sweep, Flag).
pqtlsn-sol --keypair keeper.json lockfile watch --subject $SUBJECT --seat mine --rounds 1
pqtlsn-sol lockfile status --subject $SUBJECT          # the flags
pqtlsn-sol lockfile verify ... --refuse-flagged
```

## Measured

**Local run, 2026-12-10** (with the commands and layouts of that date: per-seat readings, one OSV session per
version; the steps are otherwise the ones above), on a Mac against `solana-test-validator` 4.5.0-rc.1, with one daemon seat for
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

The keeper's transactions per reading (CU), 2026-12-10, with the per-seat reading of then:

| tx | CU |
|---|---|
| create_request | 29,047 to 41,047 |
| open | 619,588 to 954,998 |
| sentry `Record` with the seat reading | 19,612 to 22,575 (first reading per seat; 377 B) |
| settle / close_buffer / close_request | 17,287 / 950 / 4,728 |
| `Fill` (with the requester's associated-account creation, idempotent) | 10,671; 23,163 when it creates the account |

The keeper also sends a `Track` for an artifact nobody tracked yet.

**LiteSVM, 2026-12-12** (`sol/client/tests/lockfile.rs`, the layouts of 2026-12-12):

| step | CU |
|---|---|
| sentry `Record` | 19,087 to 22,162; 26,658 to 28,123 when it grows the artifact (a first yank or alarm) |
| `Fill` from the open request | 24,415 to 31,943 (it now checks the request itself) |
| `Reuse` | 1,617 at most |
| `Sweep`, a batch of 3 / 283 entries | 20,815 / 291,020 |
| `Flag` ADVISORY from a batch of 3 / 283 entries, creating the flag and paying | 27,935 / 256,844 |

`sol/Cargo.lock`, the closure of `pqtlsn-sol-client` (283 of its 526 crates.io entries; 21 path crates, the ones
outside `sol/` outside its workspace), makes an attestation of 28,219 B, posted in 4 v1 transactions (as many
entries as a 4,096-B transaction holds, `lockfile::post_room`; 900-B batches took 17): Create 12,679 CU, Post at
most 67,652 CU, Seal 32,875 CU, Fill 24,929 CU. All 283 fit one OSV batch (14,500 B of request).

### What it costs

Per crate version no attestation has read before, quorum 1, mainnet rent (2,575 lamports a byte with the 128-byte
overhead, `getMinimumBalanceForRentExemption`, 2026-12-12):

| item | amount | whose | returned |
|---|---|---|---|
| a notarized crates.io session | 6.5 to 9.4 s; 4 keeper transactions for a 3-kB response (create_request carrying `Track` for a new artifact, the commitment and buffer writes in 2, and one settlement carrying `Record`, `Fill` and a yank's flag before settle, close_buffer and close_request) and the seat's release, which carries the first open; 0.71 to 1.07 M CU, the open most of it | | |
| seat fee and the builders' 5 % | at the stock checked floor (`fees::Floors::SEAT`), 113.4 DREGG declaring ChaCha20-Poly1305, 90.3 declaring AES-128-GCM | keeper, to the seat's owner and the builders | |
| bounty | by default the keeper's share of its stock batch's escrow, 48.3175 DREGG self-proved and 107.04 with provers listed (`lockfile::default_bounty`) | payer, to the reading's requester | |
| artifact | 353 B and the names: 365 B for serde 1.0.215, 1,269,475 lamports | the first tracker | no: shared by every later reading of the version |
| the latest reading's slot, once a second reading is the latest | 297 B, 764,775 lamports | `Record`'s caller | no |
| a yank's slot, only for a yanked reading neither the first nor the latest | 297 B, 764,775 lamports | `Record`'s caller | no |
| request, escrow, buffer | about 3 kB | keeper | at close_request and close_buffer |
| attestation entry | `49 + 32 × quorum` B and its names (about 18 B) | payer | at `Close` |

Nothing is per seat any more: the 415-B seat reading (1,398,225 lamports a reading, reclaimable only by giving up
reuse) is gone, and the artifact is 365 B instead of 1,411.

Per attestation, besides: one OSV batch session per run of about 280 entries (the advisories of every entry, dated,
negatives included), with a `Sweep`; per flag (a yank or an advisory one wants confirmed and paid), one `Flag`
transaction and a 368-B account at quorum 1 (1,277,200 lamports), the flag's sender's, kept. A yank seen while filling is flagged
from the same reading.

**The three candidates** of `pqtlsn-research/watchtower-candidates/` (their closures and in-closure hits from
`pqtlsn-research/WATCHTOWER_COST_2026-12-12.md`; computed from `explorer/layouts-sol.json` as it stands on
2026-12-12 by the method of `pqtlsn-research/watchtower-cost-2026-12-12/scripts/built.py`), quorum 1, nothing read
before, every in-closure hit flagged once:

| | Squads v3 (`squads-mpl`) | Pyth (`publisher-caps`) | Token-2022 (`spl-token-2022`) |
|---|---:|---:|---:|
| crates.io entries attested (of the lockfile's) | 163 (of 167) | 224 (of 579) | 224 (of 1,026) |
| permanent rent per new entry (its artifact) | 1,282,318 lamports | 1,283,327 lamports | 1,285,051 lamports |
| notarized sessions at stock seats, 4,096 MiB (checksum batches + OSV batches) | 15 (14 + 1) | 20 (19 + 1) | 20 (19 + 1) |
| notarized sessions at 6 GiB seats | 9 (8 + 1) | 12 (11 + 1) | 12 (11 + 1) |
| the OSV batch: request bytes, list queries | 8,621 B, 3 | 11,880 B, 4 | 12,030 B, 1 |
| DREGG to seats and builders, one session a reading (113.4 a session: the ChaCha20-Poly1305 checked floor and 5%) | 18,597.6 | 25,515 | 25,515 |
| flags (advisory + yank), 368 B each | 14 + 3 | 19 + 1 | 5 + 4 |
| SOL left permanently (artifacts, yank slots, flags) | 0.233 | 0.314 | 0.302 |
| SOL reclaimable by keepers | 0 | 0 | 0 |
| attestation bytes / SOL back to the payer at `Close` | 16,780 / 0.044 | 22,845 / 0.059 | 22,995 / 0.060 |

Before these changes (the study's "today": the whole lockfile, one OSV session per advisory, a 1,411-B artifact and
a 415-B seat reading per reading, 1,112-B flags): 184 / 636 / 1,088 sessions, 0.716 / 2.477 / 4.264 SOL left
permanently and 0.234 / 0.810 / 1.435 SOL more for keepers to reclaim.

The OSV batch session is priced as any self-proving reading (the stock floors price a pool request's template by
the KiB, not a self request's); its MPC work is about 2 to 2.5 times a baseline session's (a 9 to 12 kB request,
`docs/DESIGN.md` §10), an estimate. A version already read costs a later attestation nothing while it is POSTING
(`Reuse` of the artifact's first or latest reading, up to quorum 2). Checksum readings go at most 21 to a session
(`checksum_batch` at 3,028 bytes a response; the session of 22 crates.io readings measured on 2026-12-12 took 60,976
bytes of records, `BATCH_BUILD_2026-12-12.md` §3), and as many of those as the seat admits: 12 at a stock seat's
4,096 MiB, whose booking of a 21-reading batch (5,950 to 5,981 MiB) it refuses, 21 at 6 GiB. So Squads v3's 164
sessions become 15 against stock seats (13 batches of 12 and one of 7, then the OSV batch) and 9 against 6 GiB ones
(seven of 21 and one of 16); the counts are the keeper's rule (`cli::sentry::batch_size`) over the candidates'
attested entries in order, not a measured run. The DREGG and SOL rows above are still the one-session-per-reading figures; a batch's fees are
the one formula's for its count and limits, divided over its readings (`cli::sentry::batch_fees`, which the default
bounty `lockfile::default_bounty` divides).

## Prior work

- Solana verified builds ([`solana-verifiable-build`](https://github.com/solana-foundation/solana-verifiable-build))
  make the build claim this attestation defers to: the deployed executable was built from a repository at a commit.
- SLSA provenance's `resolvedDependencies` ([v1.0](https://slsa.dev/spec/v1.0/provenance)) is the established form of
  a dependency list with digests; there the builder signs it.
- cargo-vet keys its audits by version without a checksum, so a republished version inherits an old audit; an
  attestation keys each entry by (crate, version, checksum).

What is ours: each entry backed by a quorum of chain-checked registry readings, keyed to a deployed program, with a
bounty per missing reading paid to the reading's requester.
