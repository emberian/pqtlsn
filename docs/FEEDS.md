# pqtlsn-feeds

**Status (2026-12-10).** On `main`, with tests (§6); run on a local validator and on devnet, where it is deployed
upgradeable, built from `9846e74` (program id not stable, `sol/DEVNET.md`: a topic, a sponsorship of two seats, one keeper
round per seat paid its bounty, and a read with k = 2). Not on mainnet, where it is meant to be deployed
immutable (below).

pqtlsn-feeds is a Solana program built on sol-pqtlsn, a separate project built on the pqtlsn notary; the notary has no
part in anything below. What is built in `sol/feeds`:
- the program `pqtlsn-feeds` (`sol/feeds/program`): Topic, Latest, Sponsorship, Tally, SourceKey and SignedValue;
- the reader library `pqtlsn-feeds-read` (`sol/feeds/read`, `no_std`): the layouts, the reading rule (§0.1), the
  bounty (§3), `agree`, `median` and `signed` (§4), the signed-value key tree and message (§1.5). The program runs the
  same code, so a reader and the program cannot disagree on an offset or a check;
- the fetcher `pqtlsn-feeds-fetch` (`sol/feeds/fetch`, §4.1);
- the client: instruction builders `pqtlsn_sol_client::feeds`, and `pqtlsn-sol feeds ...` with the keeper
  `pqtlsn-sol feeds keep` (§3.1).

The escrow that was specified here is built separately, as conditional payments in `sol/escrow` ([`ESCROW.md`](ESCROW.md)).

The base is one seat per session: a reading is one seat's word, and k comes from the reader combining independent
readings (§4).

**Whose readings count.** A sponsorship, a Tally and a reader's pins each name whose readings they take, by the one
acceptance rule every application of sol-pqtlsn shares (`pqtlsn_sol_wire::accept`): seats listed by address, or any
attested seat running a listed **image** on a listed **platform** (the firmware and machine type it booted on),
appraised by Intel at least at the **floors** (TCB status, evaluation number, TCB date); and **provers** listed by
key (the request's submitter), or anyone if none is. At most 8 seats and 18 entries over the four lists. A TD seat is a
new address at every boot and is accepted by its image and platform with no list edited, and earns its own seat fee.
Listing an image trusts every machine running it on a listed platform; listing provers makes a forgery take a listed prover too (`docs/DESIGN.md`'s trust table).

**Each machine counts once.** One TDX VM can register any number of seat identities of one image (the
multi-identity image), so wherever feeds counts seats (a sponsorship's slots, a Tally's count, a reader's k, the
seats vouching for a signed value) it counts **machines**: what the counting account's own lists accept the seat as
(`Accept::seat`, the rule every application shares). A seat listed by address counts as its address (its lister
vouches for it); a seat accepted by its image counts as its machine, the PPID hash its appraisal carries, which every
seat identity of one TDX host carries alike. `PostSigned`, which has no lists, counts an attested seat as its machine
and any other as its address. Machines, not operators: one operator with n TEE machines is n machines, and
nothing on-chain tells operators apart. A prover list is what adds independence beyond the seats.

**What it is written against.** The base layouts in `sol/wire`, through its constants and functions
only (`account::request::MAGIC`, `HEAD_LEN`, `QUERY`, `account::result`, `account::seat::{MAGIC, LEN, OWNER}`):
- the request account: up to eight queries, the builders' fee
  fields (not read here) and whatever else the base adds to its head;
- the seat account `account::seat::MAGIC`: one seat, created by its own owner (`CreateSeat`), paid its seat fee
  directly at settlement (to the owner the request recorded at `Commit`), addressed by its contents, and gone when
  its owner closes it.

**Base layout changes.** The base never changes a magic in place. A feeds build reads the one request layout its wire
crate knows. When the base's request magic changes, a feeds program built before refuses the new layout (check R1), and a
new build is deployed beside it.

**No admin, deployed immutable.** The program has no admin, no configuration account and no instruction that changes
anything but the accounts it describes. Two things are fixed at build, as the base fixes its mint:
- `SOL_PQTLSN_BASE_PROGRAM`: the sol-pqtlsn program whose accounts it reads (`pqtlsn_sol_wire::deployment::BASE_PROGRAM`,
  the one setting every program built on sol-pqtlsn shares; by default the cluster table's program id);
- `SOL_PQTLSN_DREGG_MINT`: the mint, as the base's build sets it (mainnet DREGG by default).

The cluster is not fixed at build: the genesis hash the signed-value message (§1.5) carries is the one the seats behind
its Latests declared at `CreateSeat` (§2.8), whose addresses commit to it.

It is deployed final (`solana program deploy --final`). A reader pinning the program id pins its code.

## 0. Conventions

**Encoding.**
- Integers are little-endian.
- `Keccak` is Keccak-256 (`sol_keccak256`).
- "PDA(seeds)" is the program-derived address of the seeds plus a trailing bump byte, under the program named. Every
  account stores its bump at offset 8.

**Every account:**
- opens with an 8-byte magic whose last two characters are a version;
- is created at its PDA;
- is refused by every instruction unless the owner is this program, the length is exact (or at least the head, for a
  Topic, whose template follows it), and the magic matches.

**Account lists.** `s` marks a signer and `w` writable. Instruction data starts with a one-byte tag
(`pqtlsn_feeds_read::ix`). A retired tag is never reused.

**Closes.** Every close is **permissionless** once its condition holds. Rent always goes to the account's recorded
payer (or creator, funder), never to the signer.

**Tokens.** All token amounts are DREGG, in base units, through Token-2022 accounts of the pinned mint. Transfers use
`TransferChecked` with the mint's decimals.

**Constants** (`pqtlsn_feeds_read`):

| Name | Value | Meaning |
|---|---|---|
| `NOTICE_S` | 600 | notice on cuts and withdrawals |
| `FRESH_S` | 60 | an answer this young is paid in full |
| `FUTURE_S` | 60 | the most a reading's `Date`, or a source's timestamp, may be ahead of the chain clock |
| `MAX_SEATS` | 8 | entries over a Sponsorship's or a Tally's lists; machines a Tally counts; seats of a SignedValue |
| `MAX_SLOTS` | 16 | slots of a Sponsorship |
| `MAX_KEYS` | 4 | server keys (SPKI hashes) pinned in a Tally; keys tracked per Latest |
| `RUN_GAP_S` | 172,800 | a key unseen this long starts a new run |
| `MIN_WINDOW_SLOTS` | 9,000 | the shortest Tally window (about an hour) |
| `MIN_SKEW_S`, `MAX_SKEW_S` | 61, 86,400 | a topic's `max_skew_s` range |
| `QUERY_SIZE` | the base's (196) | |
| `MAX_TEMPLATE` | the base's (4,096) | |
| `MAX_VALUE` | 128 | the base's result field |
| `RETENTION_S` | 7,776,000 (90 days) | how long an unrefreshed Latest, a SignedValue or an unused SourceKey is kept |

**Errors** (`pqtlsn_feeds_read::ix::err`, as `Custom(n)`): 1 `NotOwner`, 2 `BadMagic`, 3 `BadAddress`, 4 `BadData`,
5 `NotNewer`, 6 `NotListed`, 7 `NotPinned`, 8 `TooEarly`, 9 `WrongState`, 10 `InUse`, 11 `NotSigner`, 12 `LeafUsed`,
13 `Signature`, 14 `Key`, 15 `Genesis`, and `100 + n` for `NotReading(Rn)`, check `n` of §0.1.

### 0.1 The reading rule: when a base request counts as a reading of a topic

`Record`, `Attest` and `PostSigned` (through the Latests it reads) share this check: `pqtlsn_feeds_read::reading(terms,
request, now)`. Here `terms` is the topic's `(name, template_digest, query_index, query, max_skew_s)`; an attested
seat's appraisal is the one `Commit` copied into the request (`APPRAISAL`), so nobody records an attested seat's
reading with its appraisal left out, and it stays when the seat's record closes. It returns `(seat, submitter, appraisal, kind, value, date, spki, commit_slot,
requester)`, or the number of the check that failed. The seat is the request's `SEAT` and the prover its `SUBMITTER`;
the appraisal is `Appraisal::of_answer` of the request's copy under the deployment's root (none for a seat that is not attested),
its platform's PPID hash included.
The rule says what a reading is and whose; whom to believe is each account's own lists. Any program may call it (the
escrow, `sol/escrow`, makes its own checks).

| # | Check | Read from |
|---|---|---|
| R1 | `request` is owned by `BASE_PROGRAM` and is a request of the layout this build knows (`request::is_request`) | request account |
| R2 | `STATE == FULFILLED` (every query matched) | `request::STATE` |
| R3 | `digest::server_id(terms.name, request.SPKI_SHA256) == request.SERVER_ID` | |
| R4 | `request.TEMPLATE == terms.template_digest` | |
| R5 | `request.N_QUERIES > terms.query_index`, and the request's query bytes at `layout.query() + query_index × QUERY_STRIDE` equal `terms.query`, byte for byte | |
| R6, R7 | retired: the seat is the request's, whether it is still live or not (below) | |
| R8 | retired: every request is joint (no request takes a tail) | |
| R9 | the value: `account::result(request, terms.query_index)` gives `kind` and `value`; `date = RESULT_DATE`, `date ≠ 0` | |
| R10 | `now − date ≤ terms.max_skew_s`, and `date ≤ now + FUTURE_S` | Clock sysvar |

`spki` is `request.SPKI_SHA256`: the key the session saw. The reading rule accepts any key. Key pins are applied by
whoever relies on the reading (§4, the Tally).

Why no seat account is read (R7 is gone): retiring a seat must not un-accept the answers it gave (ember, 2026-12-11).
A seat's releases were signed while it was live, and an attested seat's record never changes its TD, so a reading of a
seat closed since is as good as it was. A closed seat's address never names another key: its first key's record stays.

Why R10 bounds the future: a `Date` far ahead would block every honest reading on the same Latest until real time caught
up, and would be paid as perfectly fresh.

Either mode is accepted. Pool requests are joint by the base's rule.

**Seat fees.** A seat's software refuses a request below its operator's floor (`min_fee`, and under the response
check the greater of it and `min_fee_checked`, plus `min_fee_per_kb` a started KiB of a pool template; left out, the
stock floors). A seat listed in a sponsorship whose operator sets them to 0 can be drafted for a refresh that pays it
nothing.

### 0.2 Negatives, for consumers outside this program

This program takes FULFILLED readings only. A consumer that wants "the server had no such value at this time" may use
an UNANSWERED request only when `pqtlsn_sol_wire::account::negative` returns one:
- `RESULT_DATE ≠ 0`;
- `RESULT_CODE` is 48 (`TargetNotFound`), 46 (`TargetTypeMismatch`, which includes `null` where another type was asked)
  or 45 (`TargetNotScalar`);
- `RESULT_QUERY` is the query the consumer designates;
- every other query of the request matched.

Each of those codes arises only after the status line (200: any other status fails at code 5 with no `Date` read) and
after the content-type check (code 22). So a challenge page, a 403, a 429 or a 5xx is never a negative.

## 1. Accounts

Offsets are `pqtlsn_feeds_read::layout`'s, quoted here for orientation.

### 1.1 Topic: a question

The PDA is `["topic", topic_id]`, where (`layout::topic::id`)

```
topic_id = Keccak("pqtlsn-feeds/topic/v1" ‖ base_program (32) ‖ name_len u8 ‖ name ‖ template_digest (32)
                  ‖ query_index u8 ‖ query (QUERY_SIZE) ‖ max_skew_s u32)
```

Its length is `HEAD (612) + template_len`. The template's bytes are required, so every topic shows its question.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFTOP01` |
| 8 | 1 | bump |
| 9 | 1 | `name_len` (1..=255) |
| 10 | 1 | `query_index` (0..`MAX_QUERIES`) |
| 11 | 1 | reserved, 0 |
| 12 | 4 | `max_skew_s` (61..=86,400) |
| 16 | 4 | `latest_count`: Latest accounts of this topic |
| 20 | 4 | `ref_count`: Sponsorships, Tallies and SignedValues naming it |
| 24 | 2 | `query_len` (= `QUERY_SIZE`) |
| 26 | 2 | `template_len` (1..=4,096) |
| 28 | 4 | reserved |
| 32 | 32 | `base_program` |
| 64 | 32 | `template_digest` (`digest::template_digest` of the encoded template) |
| 96 | 32 | `topic_id` |
| 128 | 32 | `payer` (gets the rent back) |
| 160 | 255 | `name`, zero-padded |
| 415 | 1 | reserved |
| 416 | 196 | `query` |
| 612 | `template_len` | the encoded template (`pqtlsn_tls::request::encode_template`) |

A topic is pinned by name. Which server keys count is the reader's (or the Tally's) pin, not the topic's, so one topic
survives a key rotation.

`pqtlsn-sol feeds topic create URL --pointer P` takes the template from the URL as `pqtlsn template URL` prints
it: the bytes `pqtlsn-sol ask` sends for that URL, so a keeper's readings match the topic.

### 1.2 Latest: the newest reading of a topic from one seat, with its key history

The PDA is `["latest", topic, seat]`. Its length is 728. A TD seat is a new address at every boot, so a dead seat's
Latest is left behind: its payer closes it at any time (`CloseLatest`), anyone else after the retention.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFLAT03` |
| 8 | 1 | bump |
| 9 | 1 | `kind` (the extractor's type code; 0 for a byte range) |
| 10 | 1 | `len` (0..=128) |
| 11 | 1 | `n_keys` (0..=4) |
| 12 | 4 | `count`: readings recorded |
| 16 | 32 | `topic` |
| 48 | 32 | `seat` |
| 80 | 32 | `submitter`: the newest reading's prover |
| 112 | 8 | `date_unix`: the server's `Date` |
| 120 | 8 | `record_unix`: the chain clock at `Record` |
| 128 | 8 | `commit_slot` |
| 136 | 32 | `spki_sha256`: the key this reading's session saw |
| 168 | 32 | `request`: the request account the reading came from |
| 200 | 32 | `keeper`: that request's `REQUESTER` |
| 232 | 32 | `payer` (gets the rent back) |
| 264 | 128 | `value`, zero-padded past `len` |
| 392 | 4 × 56 | `keys[4]`, each laid out below |
| 616 | 112 | the appraisal the newest reading's answer was committed under (`Appraisal::keep`: `attested u8, status u8, 0 0, tcb_eval u32, tcb_date i64, image (32), platform (32), ppid_hash (32)`; zero for a seat with no attestation) |

A Latest keeps its newest reading only: a refresh by a prover a reader does not take replaces it, and that reader then
skips the Latest until a prover it takes refreshes it.

Each `keys` entry is 56 bytes. Every time in it is the **chain clock** at `Record`, never the server's `Date`.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 32 | `spki` |
| 32 | 8 | `first_unix`: the first `Record` of the current run of this key |
| 40 | 8 | `last_unix`: the latest `Record` under this key |
| 48 | 4 | `count` |
| 52 | 4 | reserved |

### 1.3 Sponsorship: money pointed at a topic

The PDA is `["sponsor", topic, funder, id u64]`. Its vault is the PDA `["svault", sponsorship]`, a Token-2022 account of
the mint whose authority is the sponsorship PDA. The length is `152 + 88 × n_slots` plus its lists' wire form: 289 for
one slot and one seat listed, 441 for two slots by one image on one platform with one prover, at most 2,153.

It pays for the readings its lists accept through **`n_slots` slots** (1 to `MAX_SLOTS` = 16), the sponsor's choice:
usually its readers' k plus a margin. Each slot has its own accrual (`last_paid`, `banked`, `paid_date`) and is held
by one machine at a time (§0), whichever's refresh it last paid; no machine holds two. A slot may be **pinned** to a
listed seat: only that seat refreshes it (one pinned slot is what a listed seat's own slot was). The sponsor's exposure
is fixed at `n_slots` slots, each under the accrual rule of §3, however many seats show up. The bounty goes to the
keeper; each seat is paid its own seat fee by the base program, and counts as itself for every reader and Tally.
Which slot pays a reading is §2.2's rule.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFSPN04` |
| 8 | 1 | bump |
| 9 | 1 | vault bump |
| 10 | 1 | `n_slots` (1..=16) |
| 11 | 1 | `n_pinned`: slots `0..n_pinned` are pinned |
| 12 | 4 | reserved |
| 16 | 32 | `topic` |
| 48 | 32 | `funder` |
| 80 | 8 | `id` |
| 88 | 8 | `rate`: base units per second, per slot, > 0 |
| 96 | 8 | `cap`: the most one refresh is paid, > 0 |
| 104 | 8 | `created_unix` |
| 112 | 8 | `pending_rate` |
| 120 | 8 | `pending_cap` |
| 128 | 8 | `pending_terms_at` (0 = none) |
| 136 | 8 | `pending_withdraw` (amount) |
| 144 | 8 | `pending_withdraw_at` (0 = none) |
| 152 | 88 × `n_slots` | the slots, each laid out below |
| 152 + 88 × `n_slots` | to the end | the lists in `pqtlsn_sol_wire::accept`'s wire form: `n_seats u8`, seats, `n_images u8`, images, `n_platforms u8`, platforms, floors (max status u8, min evaluation u32, min TCB date i64), `n_provers u8`, provers (none: anyone); at most 8 seats and 18 entries together |

Each slot is 88 bytes:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 32 | `machine`: what the seat holding it counts as (§0; zero: none yet; a pinned slot's: its seat's address) |
| 32 | 32 | `seat`: the seat whose reading it last paid (a pinned slot's seat, fixed) |
| 64 | 8 | `last_paid`: unix seconds, when its accrual was last settled |
| 72 | 8 | `banked`: accrued and unpaid, in base units |
| 80 | 8 | `paid_date`: the server `Date` of the reading it last paid |

### 1.4 Tally: a value settled by counting seats

The PDA is `["tally", terms_digest]`, where (`layout::tally::terms_digest`)

```
terms_digest = Keccak("pqtlsn-feeds/tally/v2" ‖ creator (32) ‖ topic (32) ‖ terms)
terms        = not_before i64 ‖ window_slots u64 ‖ expiry_slot u64 ‖ retain_slots u64 ‖ slots u8 ‖ k u8 ‖ q u8
               ‖ accept (the lists' wire form) ‖ name_only u8 ‖ n_keys u8 ‖ keys (n_keys × 32)
```

`terms` is `CreateTally`'s data exactly, and has one encoding (`name_only = 1` requires `n_keys = 0`). So a Tally's
address is its terms. A consumer derives the address from the terms it requires, and needs to check nothing else about
them. When closed, the account is closed outright and its whole rent goes to its creator. No Tally is ever made again
at that address: the terms the address is the digest of carry an `expiry_slot`, a Tally closes only after
`expiry_slot + retain_slots`, and `CreateTally` refuses terms whose expiry is not at least a window ahead (§2.7).

The length is 1,960 plus its lists' wire form (2,073 for three seats, at most 2,553). It counts each machine its lists
accept once (§0: a seat its lists name by its address; an attested seat they take by image by its machine, so a
second identity of one TDX host, or the same host after a reboot, is the machine already counted), at most `slots` of
them.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFTAL04` |
| 8 | 1 | bump |
| 9 | 1 | `state`: 0 OPEN, 1 PROPOSED, 2 CONTESTED, 3 FINAL, 4 VOID |
| 10 | 1 | reserved |
| 11 | 1 | `k` |
| 12 | 1 | `q` |
| 13 | 1 | `n_values` (0..=8) |
| 14 | 1 | `final_index` (valid in FINAL) |
| 15 | 1 | `n_counted`: machines counted so far |
| 16 | 32 | `topic` |
| 48 | 32 | `creator` (gets the rent back) |
| 80 | 32 | `terms_digest` |
| 112 | 8 | `not_before` (unix; the reading's `Date` must be at least this) |
| 120 | 8 | `window_slots` |
| 128 | 8 | `expiry_slot` |
| 136 | 8 | `proposed_slot` |
| 144 | 8 | `last_attest_slot` |
| 152 | 8 | `retain_slots`: how long after expiry it must stay readable |
| 160 | 1 | `name_only` (0: readings must be under a pinned key; 1: any key for the name, an explicit opt-in) |
| 161 | 1 | `n_keys` (1..=4 unless `name_only`, then 0) |
| 162 | 1 | `slots`: the most machines counted |
| 163 | 5 | reserved |
| 168 | 128 | `keys[4]`: SPKI hashes |
| 296 | 8 × 176 | `values[8]`, each laid out below |
| 1704 | 256 | `counted[8]`: the machines counted, in the order they attested |
| 1960 | to the end | the lists in `pqtlsn_sol_wire::accept`'s wire form (seats, images, platforms, floors, provers), at most 8 seats and 18 entries together |

Each entry of `values` is 176 bytes:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | `kind` |
| 1 | 1 | `len` |
| 2 | 1 | `seats`: bitmap over `counted` of the machines that attested this value |
| 3 | 5 | reserved |
| 8 | 8 | `earliest_date` |
| 16 | 32 | `first_request` |
| 48 | 128 | `value` |

Eight value slots are enough, because at most eight seats are counted, each once.

Constraints at creation:
- `1 ≤ k ≤ q ≤ slots ≤ 8`, and `2q > slots`; with no image listed, `slots ≤ n_seats`;
- `window_slots ≥ MIN_WINDOW_SLOTS`;
- `expiry_slot > now + window_slots`;
- `name_only ∈ {0, 1}`; if 0, then `1 ≤ n_keys ≤ 4`, distinct; if 1, `n_keys = 0`.

A Tally compares bytes. It is for a value that is fixed once published, such as a settled result. It is not for a
moving price: honest seats reading a moving value never agree.

**What a Tally's k and q mean.** `q` colluding accepted seats (each with a listed prover, or a prover of its choice if
none is listed) make any value FINAL at once, whatever the others attest. `k` colluding seats make it FINAL if no
accepted seat attests another value within `window_slots` of their last attestation: a watcher with one honest accepted
seat turns that into CONTESTED, which then needs `q`. Since at most `slots` seats count and `2q > slots`, two values
cannot both reach `q`. A consumer that runs no watcher should require `k = q`. With an image listed, `q` attested
seats running it are `q` machines running one image, not `q` operators: one operator may run several, and a break of
the image breaks them all.

### 1.5 SourceKey and SignedValue: values a source signs itself

One notarized fetch binds a source's keys to its domain. After that the source signs its own values, and the chain
checks a signature. The fetch carries the root of a Merkle tree over 64 Jorts Everyday80 keys,
so one fetch covers `64 × 1,024 = 65,536` signed values (`pqtlsn_feeds_read::k`).

**The key tree.** Over keys `pk_0 .. pk_63` (each `jorts::PK_LEN` = 40 bytes, seed then root):

```
leaf_i = Keccak("pqtlsn-feeds/k/key" ‖ i u8 ‖ pk_i)
node   = Keccak("pqtlsn-feeds/k/node" ‖ left ‖ right)       // six levels; the root is 32 bytes
```

A key's authentication path is its six siblings, bottom-up (`k::tree`, `k::root_of`).

**A key topic** is a Topic whose stored template and query satisfy all of these (`k::is_key_topic`):
- the template's plaintext starts with exactly `GET /.well-known/pqtlsn-key HTTP/1.1\r\n`;
- its private-range count is 0, and nothing follows it;
- its query extracts a JSON string (`EXTRACT_JSON`, `TYPE_STRING`).

The source serves at that path a JSON string of 64 lowercase hex characters: its root. The name must be one the source
alone controls. A path on shared hosting binds nothing, and the reader judges this; the program cannot.
`pqtlsn-sol feeds topic create-key HOST` makes one.

**SourceKey.** The PDA is `["skey", key_topic, root]`. It keeps the leaves the root's 64 keys used on-chain. The length
is 8,320.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFSKY01` |
| 8 | 1 | bump |
| 9 | 7 | reserved |
| 16 | 32 | `key_topic` |
| 48 | 32 | `root` |
| 80 | 8 | `last_unix`: the clock at the last `PostSigned` under this root |
| 88 | 32 | `payer` |
| 120 | 8 | reserved |
| 128 | 8,192 | `leaves`: bit `key_index × 1,024 + leaf`, set once that leaf signed on-chain |

**SignedValue.** The PDA is `["signed", key_topic, label (32)]`. The length is 624.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFSIG01` |
| 8 | 1 | bump |
| 9 | 1 | `len` (0..=128) |
| 10 | 1 | `n_seats` (1..=8): Latests that vouched for the root |
| 11 | 1 | `key_index` (0..64): the signing key's position in the tree |
| 12 | 4 | reserved |
| 16 | 32 | `key_topic` |
| 48 | 32 | `label`: the source's name for the series |
| 80 | 32 | `root`: the tree the vouching Latests carried |
| 112 | 40 | `pubkey`: the Jorts key that signed it |
| 152 | 8 | `timestamp`: the source's, unix seconds |
| 160 | 8 | `post_slot` |
| 168 | 8 | `post_unix` |
| 176 | 32 | `spki`: the server key every vouching Latest was read under |
| 208 | 32 | `payer` |
| 240 | 128 | `value` |
| 368 | 256 | `seats[8]`: the seats of the vouching Latests |

What the source signs, with one leaf of one of its keys, is (`k::message`)

```
Keccak("pqtlsn-feeds/k/v2" ‖ genesis (32) ‖ feeds_program (32) ‖ key_topic (32) ‖ label (32) ‖ timestamp i64 ‖ len u8 ‖ value (len))
```

Genesis and program are inside, so a signature made for one cluster or deployment is worthless on another. The genesis
`PostSigned` checks it under is the one the vouching seats declared (§2.8): a seat already vouches for the root, so a
seat that declared another cluster's genesis is inside any coalition that could forge the root anyway.

**A source, with `pqtlsn-sol feeds`:**
- `feeds signed key --seed F` (`--new` makes the seed first) derives the 64 keys from a 32-byte secret (`F`, hex; key `i` from
  `Keccak("pqtlsn-feeds/k/sk" ‖ secret ‖ i)` and the public seed `Keccak("pqtlsn-feeds/k/pk-seed" ‖ secret ‖ i)[..20]`),
  keeps their public keys in `F.keys`, and prints the root and the document to serve (29 s the first time on an M-series
  Mac, then instant);
- `feeds signed post T --seed F --seat A --seat B --label TEXT --value V` takes the next leaf from the journal
  beside the seed, writes the journal before it signs (a crash never signs twice with one leaf), and posts. It needs a cluster
  that takes v1 transactions;
- `feeds signed read T --seat A --seat B --label TEXT --k N --spki KEY` is the reader's `signed` through the
  fetcher, over the profile's endpoints.

## 2. Instructions of `pqtlsn-feeds`

The builders are `pqtlsn_sol_client::feeds::FeedsIx`; the data parsers `pqtlsn_feeds_read::ix`.

### 2.1 Tag 0, `CreateTopic`

Accounts: `[payer s w, topic w, system]`.

Data: `name_len u8, name, template_digest (32), query_index u8, query (QUERY_SIZE), max_skew_s u32, template_len u16,
template`.

Checks:
1. `name_len` is in 1..=255.
2. `max_skew_s` is in 61..=86,400.
3. `query_index < MAX_QUERIES`.
4. `query` passes `pqtlsn_sol_extract::Query::validate`.
5. `template_len` is in 1..=4,096, and `digest::template_digest(template) == template_digest`.
6. `topic` is the PDA of `topic_id`.
7. The account does not exist yet (`InUse`). Two creators of one question meet at one address, and the second fails
   harmlessly.

Effect: write every field; `payer` = payer.

### 2.2 Tag 1, `Record`

Accounts: `[payer s w, topic w, latest w, request, keeper_token w, mint, token_program, system,
(sponsorship w, vault w) × m]`, with `m` from 0 to 8.

Data: none.

Checks:
1. `topic` is a Topic.
2. `reading(topic, request)` succeeds (§0.1); `seat` below is the request's.
3. `latest` is the PDA `["latest", topic, seat]`.
   - If it does not exist: create it, paid by `payer`; set `topic`, `seat` and `payer`; increment
     `topic.latest_count`.
   - If it exists: `date > latest.date_unix`, strictly; or the same reading again, `date == latest.date_unix` and
     `request == latest.request`, with at least one sponsorship (to claim its bounty: the Latest is not changed).
     Else `NotNewer`.
4. `keeper_token` is a Token-2022 account of the mint whose owner is `request.REQUESTER`. It is checked only if
   `m > 0`.
5. For each pair: `sponsorship.topic == topic` (`BadAddress`); `vault` is the sponsorship's vault PDA; the pairs are
   distinct (`BadData`); the sponsorship's lists accept the reading (`NotListed` for a seat neither listed nor
   attested, `Image`, `Platform`, `Floor`, `Prover`).

Effect on `latest`, with `now` the clock's unix time:
- Key history.
  - Find the entry with `spki`.
  - If it is found and `now − last_unix ≤ RUN_GAP_S`: set `last_unix = now` and `count += 1`.
  - If it is found and the gap is exceeded: start a new run, `first_unix = last_unix = now`, `count = 1`.
  - If it is not found: insert `(spki, now, now, 1)`. With four entries already, replace the one with the smallest
    `last_unix`.
  - A reading under one key never changes another key's entry.
- Then set `spki_sha256 = spki`, `kind`, `len`, `value`, `date_unix = date`, `commit_slot`, `record_unix = now`,
  `request`, `keeper = request.REQUESTER`, `submitter`, the appraisal, and `count += 1`.

Effect per sponsorship: with `machine` what its lists accept the seat as (§0), the slot `i` that pays the reading
dated `date` (`layout::sponsorship::choose`, which the keeper runs too):
1. a pinned slot whose `seat` is the reading's seat;
2. else an unpinned slot whose `machine` is the reading's machine (the slot its machine holds, whichever of its seat
   identities refreshed it last);
3. else the unpinned slot with the most accrued at `now` (§3) among those with `paid_date < date`, taken over: among
   equals an empty one first, then the one with the oldest `paid_date`, then the lowest index.

The slot pays only a reading newer than the one it last paid: if `date ≤ paid_date[i]`, or no slot is found, this
sponsorship pays nothing and the `Record` still succeeds (a lost race is state, not a refusal; a list refusing the
reading is a wrong account, and fails it). Otherwise set `machine[i]` and `seat[i]` to the reading's,
`paid_date[i] = date`; apply matured pending terms (§2.4); then pay the bounty (§3) from `vault` to `keeper_token`. The bounty goes to the request's `REQUESTER`, whoever sends the transaction.

Why no slot is protected: a holder that could keep its slot until it went stale would refresh just before the threshold
and shut newcomers out for good. So any accepted machine holding no other slot of the sponsorship (the holder included)
may make a payable refresh, and whoever's `Record` lands first is paid. The runtime runs `Record`s that write one
sponsorship one after another, so a race has one winner; the loser's `Record` then finds that slot paid a reading as new
as its own, and takes the ripest other slot (paid its accrual since its own last paid refresh: seconds' worth), or
nothing. No reservation: a reserved slot can be sat on.

Why the most accrued: a newcomer replaces the slot the sponsor has gone longest without paying for (an empty one
first), which is the holder that refreshed least recently.

Why `date > paid_date` for every payment, takeovers included: it extends the rule that a reading is paid once per slot
to "a slot only ever pays newer readings". Two seats taking a slot back and forth by recording their same readings
again are refused: a retake needs a reading newer than the one that displaced it. A displaced seat may still take
another slot whose last paid reading is older than its own: it is fresher than that slot's holder.

Why a reading may be recorded again: anyone may `Record` a FULFILLED request, with no sponsorship accounts.
If that consumed the reading, a third party could record every keeper's reading first and leave its bounty unclaimable.
The requester's own `Record` of the same request still claims it, once per sponsorship.

### 2.3 Tag 2, `Sponsor`

Accounts: `[funder s w, sponsorship w, vault w, topic w, funder_token w, mint, token_program, system]`.

Data: `id u64, rate u64, cap u64, n_slots u8, pins u8, accept (the lists' wire form: seats, images, platforms, floors,
provers), amount u64`. `pins` is a bitmap over the listed seats: bit `j` pins a slot to seat `j`.

Checks:
1. `topic` is a Topic.
2. The lists parse (at most 8 seats and 18 entries, none twice, images and platforms together, at least one seat or
   image), else `BadData`. No seat account is
   read: a listed address that is no seat never refreshes.
3. `rate > 0` and `cap > 0`; `1 ≤ n_slots ≤ 16`; `pins` only over listed seats, at most `n_slots` of them; with no
   image listed, `n_slots` at most the seats listed (no other seat could hold a slot). Else `BadData`.
4. The PDAs are correct, and the accounts do not exist.

Effect:
- create the sponsorship and the vault, with vault authority = the sponsorship;
- the pinned seats, in the lists' order, are slots `0..n_pinned`'s `seat` and `machine`; every slot `last_paid = now`,
  the rest zero;
- transfer `amount` from `funder_token`;
- `topic.ref_count += 1`.

When fewer than `n_slots` machines refresh, the unfilled slots accrue as any slot does (§3, up to `cap`) and pay it to
the first machine that takes one: the sponsor's maximum is the same. A pinned seat that closes leaves its slot dead (its
accrual sits capped); a funder that wants another seat there withdraws (with notice) and sponsors anew. An unpinned
slot needs nothing: when its holder's seat closes or its attestation stops passing the floors, the slot is no longer
refreshed by it and the next accepted machine takes it.

### 2.4 Tag 3, `TopUp`; tag 4, `SetTerms`

`TopUp`, accounts `[from s, sponsorship, vault w, from_token w, mint, token_program]`, data `amount u64`. Anyone may top
up. It transfers to the vault.

`SetTerms`, accounts `[funder s, sponsorship w]`, data `rate u64, cap u64`, both > 0. The signer must be `funder`.
- If `rate ≥ current rate` and `cap ≥ current cap`: applied at once, at `t = now`, and any pending terms are cleared.
- Otherwise the new terms are pending: `pending_rate`, `pending_cap`, `pending_terms_at = now + NOTICE_S`. They replace
  any earlier pending terms.

Pending terms apply at `t = pending_terms_at`, in the first `Record` or `SetTerms` that touches the sponsorship once
`now ≥ pending_terms_at` (those are the instructions that read the terms; when they apply does not change what they
pay).

**Applying terms at time `t`** (both cases): first, for every slot `i`,
`banked[i] = min(old cap, banked[i] + old rate × max(0, t − last_paid[i]))` and `last_paid[i] = t`. Then the new
`rate` and `cap` take over.
- Accrual up to `t` is kept as an amount, at the terms it accrued under.
- A cut to `cap` trims it at the next accrual (`min(cap, …)` in §3).

A keeper whose session began before a notice has `NOTICE_S` to record under the old terms.

### 2.5 Tag 5, `RequestWithdraw`; tag 6, `Withdraw`; tag 7, `CloseSponsorship`

`RequestWithdraw`, accounts `[funder s, sponsorship w]`, data `amount u64` (`u64::MAX` = everything). Sets
`pending_withdraw = amount` and `pending_withdraw_at = now + NOTICE_S`, replacing any earlier request. The vault keeps
paying bounties meanwhile. A notice of everything is a notice of closing: once it has run it stands until
`CloseSponsorship` (or a new request replaces it).

`Withdraw`, accounts `[funder s, sponsorship w, vault w, funder_token w, mint, token_program]`:
- requires `pending_withdraw_at ≠ 0` and `now ≥ pending_withdraw_at` (`TooEarly`);
- transfers `min(pending_withdraw, vault balance)` to `funder_token`;
- clears a request of an amount; a request of everything stands (above).

`CloseSponsorship`, accounts `[payer s, funder w, sponsorship w, vault w, funder_token w, mint, token_program, topic w]`.
- Permissionless; `funder` must be the recorded funder.
- A vault holding anything is paid out whole to `funder_token` (a DREGG account of the funder's) if the funder's
  notice of everything has run (`TooEarly` while it runs, `InUse` without one). So a top-up anyone sends after the
  notice, between `Withdraw` and the close for instance, goes to the funder and holds nothing open (review F3), as the
  base program's `CloseRequest`, the escrow's and the lockfile's closes pay out what is there. The notice still means
  what it did: no unit the funder put in leaves before keepers could see it coming for `NOTICE_S`; what arrives after
  it is sent into a sponsorship already announced closing.
- It closes the vault, then the account, with the rent to `funder`, and `topic.ref_count −= 1`.

A funder that lost its key leaves its vault paying the bounties it was funded for. Nobody else has a claim on it.

### 2.6 Tag 8, `CloseLatest`; tag 9, `CloseTopic`

`CloseLatest`, accounts `[closer s, payer w, latest w, topic w]`.
- Requires `payer` = `latest.payer`, and either the payer signs as the closer (at any time: a dead TD seat's Latest is
  its payer's to reclaim), or `now − latest.record_unix ≥ RETENTION_S` (anyone).
- Closes the account, with the rent to the payer, and decrements `topic.latest_count`.

`CloseTopic`, accounts `[payer_signer s, payer w, topic w]`. Permissionless.
- Requires `latest_count == 0`, `ref_count == 0` and `payer` = `topic.payer`.
- Closes the account, with the rent to the payer.

### 2.7 Tag 10, `CreateTally`; tag 11, `Attest`; tag 12, `FinalizeTally`; tag 13, `CloseTally`

`CreateTally`, accounts `[creator s w, tally w, topic w, system]`.

Data: the `terms` of §1.4.

Checks:
- the constraints of §1.4 (the lists as in `Sponsor` check 2);
- the account at `["tally", terms_digest]` holds no Tally;
- `expiry_slot > slot + window_slots` and `window_slots >= MIN_WINDOW_SLOTS`.

Effect: `state = OPEN`; `topic.ref_count += 1`.

`Attest`, accounts `[payer s, tally w, topic, request]`.

Checks:
1. `tally.topic == topic`.
2. `reading(topic, request)` succeeds.
3. `date ≥ tally.not_before` (`TooEarly`).
4. Unless `name_only`: `spki ∈ tally.keys`, else `NotPinned`.
5. The tally's lists accept the reading's seat and prover (`NotListed`, `Image`, `Platform`, `Floor`, `Prover`); the
   reading's machine is not in `counted` yet (`NotNewer`); fewer than `slots` machines are counted (`Full`). The machine
   is `i = n_counted`.
6. `state ∈ {OPEN, PROPOSED, CONTESTED}`, and 7. `slot ≤ expiry_slot` (`WrongState`).

Effect:
1. Find the value slot with equal `(kind, len, value)`, or take the next free one (record `first_request` and
   `earliest_date = date`).
2. Set bit `i` in that slot's seats, `counted[i] = machine`, `n_counted += 1`. Set `earliest_date = min(earliest_date,
   date)`. `last_attest_slot = slot`.
3. Then, with `c(v)` the popcount of a slot's seats:
   - if some `c(v) ≥ q`: FINAL(v), whatever the state;
   - else if `n_values ≥ 2`: CONTESTED;
   - else if `state == OPEN` and `c(v) ≥ k`: PROPOSED, `proposed_slot = slot`.

`FinalizeTally`, accounts `[payer s, tally w]`. Anyone may call it.
- If PROPOSED, `n_values == 1`, and `slot > max(proposed_slot, last_attest_slot) + window_slots`: FINAL(that value).
  A late attestation, even of the same value, restarts the wait, so a watcher's contest is never raced by a
  finalizer within one window.
- Otherwise, if `state ∉ {FINAL, VOID}` and `slot > expiry_slot`: VOID.
- Otherwise `TooEarly`.

`CloseTally`, accounts `[payer s, creator w, tally w, topic w]`. Permissionless.
- Requires `state ∈ {FINAL, VOID}` and `slot > expiry_slot + retain_slots`.
- Closes the account, its whole rent to the creator, and `topic.ref_count −= 1`.

Nothing is left at the address, and nothing needs to be: no Tally is made there again. The address is the digest of
the creator, the topic and the exact terms (§1.4), so a Tally at it has those terms, `expiry_slot` included; a Tally
closes only after `expiry_slot + retain_slots`; and `CreateTally` refuses terms with `expiry_slot <= now +
window_slots`, which clocks that never run backwards make true of those terms from then on. So neither a careless
keeper nor an attacker can re-create a Tally at a closed one's address to start its counting over under a reader
that pinned it; a reader of a closed Tally finds no account (`final_value` returns `None`), as for one never made.

**What a consumer does:**
1. Derive the address from the terms it requires (topic, lists, slots, k, q, window, expiry, keys or `name_only`).
2. Check owner and magic `PQFTAL04`.
3. Require `state == FINAL` and read `values[final_index]` (`layout::tally::final_value`).

VOID means "no value", and each consumer must define what VOID does for it. A consumer that runs no watcher should
require `k = q`.

### 2.8 Tag 14, `PostSigned`

Accounts: `[payer s w, key_topic w, source_key w, signed w, system, (latest, seat) × m]`, with `m` from 1 to 8: each
Latest followed by the seat account it names.

Data: `label (32), timestamp i64, len u8, value (len), key_index u8, pubkey (40), path (6 × 32), signature
(k::SIG_LEN = 868: a source key keeps qsag's height 10)`: 1,142 bytes and the value. It needs a v1 transaction (up to 4,096 bytes); with eight Latests
it is under 2,000 bytes.

Checks:
1. `key_topic` is a key topic (§1.5), else `Key`.
2. `root = k::root_of(key_index, pubkey, path)`. Each `latest`:
   - is a Latest of `key_topic` at its PDA;
   - its `kind` is a JSON string, and its value is 64 lowercase hex characters decoding to exactly `root`;
   - `now − latest.date_unix ≤ key_topic.max_skew_s`;
   - all have distinct `seat`, and distinct machines (§0: the kept appraisal's platform for an attested seat, else the
     seat; two identities of one TDX host are one vouch), and all have the same `spki_sha256`;
   any failure so far is `Key`. Each Latest's seat account is at its `seat` (`BadAddress`) and is a live seat of the base
   program (`Genesis`: a seat closed since it vouched declares no cluster), and all of them declared the same genesis
   (`Genesis`), which is the message's.
3. `timestamp ≤ now + FUTURE_S` and `now − timestamp ≤ key_topic.max_skew_s` (`TooEarly`).
4. The Jorts Everyday80 signature verifies over the message of §1.5 under `pubkey` (`Signature`). Bit
   `key_index × 1,024 + leaf` is clear in `source_key.leaves`, else `LeafUsed`.
5. If `signed` exists: `timestamp > signed.timestamp` (`NotNewer`).

Effect:
- create `source_key` if needed, set the leaf's bit, and set `last_unix = now`;
- create `signed` if needed (with `key_topic.ref_count += 1`);
- write `root`, `key_index`, `pubkey`, `timestamp`, `post_slot`, `post_unix`, `len`, `value`, `spki`, `n_seats` and
  `seats`.

Measured in LiteSVM: 78,428 CU with one Latest, 77,094 with three (the signature is most of it).

The SignedValue records which seats vouched for the root and under which server key. A program reading it applies its
own k, lists and key pins to those fields (§4's `signed` counts a vouching seat when the reader takes that seat's fresh
key-topic Latest).

**Revocation.** The source publishes a new root at the path. Once keepers record it, any fresh Latest of a pinned seat
carries a root other than the old one, and a reader that follows §4's `signed` refuses the old root at once.

### 2.9 Tag 15, `CloseSignedValue`; tag 16, `CloseSourceKey`

`CloseSignedValue`, accounts `[payer_signer s, payer w, signed w, key_topic w]`. Permissionless.
- Requires `now − signed.post_unix ≥ RETENTION_S`.
- Rent to `signed.payer`; `key_topic.ref_count −= 1`.

`CloseSourceKey`, accounts `[payer_signer s, payer w, source_key w]`. Permissionless.
- Requires `now − source_key.last_unix ≥ RETENTION_S`.
- Rent to its payer.
- A SourceKey re-created for the same root starts with an empty bitmap. A source must not reuse a tree it has stopped
  using, and the source's own journal is the authority on its leaves. A replayed old signature fails the timestamp
  check (3) in any case.

## 3. The bounty

At `Record`, for sponsorship `S` and the slot `i` that pays the reading (§2.2), with `now` the clock's unix time and `date` the reading's
`Date` (at most `FUTURE_S` ahead, by R10). Arithmetic is in `u128` and saturates (`pqtlsn_feeds_read::bounty`, which the
program runs).

```
accrued  = min(S.cap, S.banked[i] + S.rate × max(0, now − S.last_paid[i]))
age      = max(0, now − date)
paid     = accrued                                        if age ≤ FRESH_S
         = 0                                              if age ≥ topic.max_skew_s
         = accrued × (topic.max_skew_s − age) / (topic.max_skew_s − FRESH_S)   otherwise (floor)
paid     = min(paid, vault balance)
S.banked[i]    = accrued − paid                           // the unpaid part stays accrued, as an amount
S.last_paid[i] = now
transfer paid from the vault to keeper_token               // skipped if 0
```

A funded bounty that grows with the time since the last value is Tellor's (Autopay's `rewardIncreasePerSecond`,
capped by the feed's balance; TellorFlex's time-based reward). What is particular here is the clock per slot, each
held by one machine at a time and open to any other, with a capped carried balance, and the decay keyed to the
server's own authenticated `Date`.

What this gives (each is a test, §6):
- **The cap.** Waiting past `cap / rate` earns nothing more.
- **Budget.** Over any interval of length `T` a sponsorship pays at most `n_slots × (rate × T + cap)`, because each
  slot pays at most `rate × T + cap` (`banked ≤ cap` always), whoever holds it and however many seats race for it.
- **Freshness.** A stale or late reading earns less and leaves the rest banked for the next keeper. It cannot reset a
  clock it did not use.
- **Terms changes** keep accrued amounts at the terms they accrued under (§2.4).
- **One-shot use.** `rate = cap` means the whole bounty accrues one second after creation.
- **Several sponsorships** of one `(topic, seat)` add up. The keeper lists them all in one `Record`.
- **A lost race pays little.** Two keepers refreshing one slot: the first `Record` is paid the accrual since the
  slot's last paid refresh, the second only what another slot accrued since its own (§2.2).

**Who the keeper is in practice.** The seat fee is paid to the seat's owner at settlement, and with it the builders'
fee of 5% of it (15 DREGG on a 300-DREGG seat fee; [`DESIGN.md`](DESIGN.md) §4) to the builders.
- A seat operator keeping its own seat pays itself 300 of the 322 DREGG a refresh costs. Its own cost is about 22 DREGG:
  the builders' 15, and SOL fees, `Record` and traffic.
- An independent keeper's cost is 322.
- At a cap of 400, the seat-keeper clears about 378 a refresh and the independent 78. The seat-keeper also profits
  after about three minutes of accrual at an hourly rate, where the independent needs 48 minutes.
- Where a seat keeps itself, independent keepers do not survive, and two independents racing a ripe pot each lose about
  122.

So **the bounty is captured by seats that keep themselves**: it pays machines for refreshing a slot. Holding a slot
gives no protection: any accepted machine with no slot may refresh it next and be paid, so slots go to whoever
refreshes, at the cadence the rate pays for. **Race window.** A keeper commits to a refresh when it creates the request
and is paid when its `Record` lands: one session, 8.5 to 9.2 s from request to FULFILLED as run (§3.1), plus the
`Record`; a pool request waits for its prover, up to about two minutes. A keeper should read the slots just before it
commits (the keeper does, §3.1) and again just before `Record`; a refresh racing another lands with at most the accrual
of that window. The bounty buys readings, not truth: a seat that keeps itself can forge at the budgeted rate, together
with its own prover. The defences are outside the bounty:
- contradictions between seats are public;
- sponsors read the explorer and delist;
- readers combine seats of different operators and sources on different servers.

Sponsors should take at least two machines of different operators. One operator with `n` TEE machines running a listed
image can hold all `n` slots: slots count machines, not operators. A prover list is what adds independence.

**Runway.** A consumer that relies on a sponsored topic may require a runway (vault balance over the sum of rates). A
sponsor's notice is 600 s. Notice is not liveness: a feed nobody funds fails closed, and a consumer that needs a value
brings its own reading.

### 3.1 The keeper `pqtlsn-sol feeds keep`

One process refreshes Latests of one topic, `--rounds` times, `--every-s` apart. Its sponsorships are the topic's,
found each round (one `getProgramAccounts`: the sponsorship magic and the topic), or with `--sponsorship` only those
named; `--seat` narrows whom it asks, not who pays. Per round:
1. the seats: `--seat`, or up to four seats the sponsorships (and the tally) accept: of the listed seats the profile
   reaches and every live attested seat running a listed image on a listed platform, found by its attestation record and reached at
   the endpoint the record names (`pqtlsn_sol_client::sentry::candidates`), those a sponsorship would pay now (a slot
   their machine holds or may take over, by `layout::sponsorship::choose` for a reading dated now), those paid by more
   sponsorships first, else at random. With every slot paid a reading of this second by machines it cannot ask, the
   round asks nothing and says so (`NO_SLOT`), unless `--tally` wants the reading anyway. With neither `--seat` nor a
   sponsorship, the profile's only seat;
2. whether another keeper's refresh already takes its slot: it lists the topic's base requests in flight (one
   `getProgramAccounts`, memcmp on the request magic and the topic's template digest; the state is read from what it
   returns: memcmp takes one value, and OPEN and COMMITTED are two) and stands down (`IN_FLIGHT`, nothing asked) when
   every slot the seats it would ask could be paid from is one those requests' `Record`s take first. Each request in
   flight is played on a copy of each sponsorship as its `Record` would land now (`choose` for a reading dated now);
   one that lists seats that would take different slots takes none (which seat serves it is not known yet), so a
   keeper stands down only for slots surely taken. It counts a request only when its conclusion would be a reading of
   the topic a seat would serve: it asks the topic's question (`reading::asks`: server, template, query, joint; a
   topic of the same URL and another query is another question), is not the keeper's own, is OPEN and younger than one
   session from its opening (`answer::session_slots`, plus the first prover's window for a pool request) or COMMITTED
   before its release end, is before its deadline, and escrows a seat fee at least the lowest floor among its listed
   seats (and, pooled, a prover fee at least the stock prover floor). A request it stood down for that is still open
   past its session is overdue: its requester's requests are not stood down for for an hour. It re-reads the slots
   just before `Record` (step 4) as before; nothing of this is on-chain. `--tally` (the reading is wanted anyway)
   and a round with no sponsorship never stand down;
3. who proves: the keeper's own key where every list takes it (no prover listed, or it is one), a self-proving
   request; otherwise a pool request listing up to four provers every list takes, the one whose last `Commit` is the
   most recent first, whose `prover run` answers it for the prover fee while the keeper follows the request
   (`pqtlsn_sol_client::answer::awaited`). The first may commit at once, the others once its window
   (`PROVER_WINDOW_SLOTS`) has passed; a first prover that let it pass is passed over by the process for an hour. A
   request listing one prover that commits nothing expires at its deadline (settled and closed then by the keeper). The request is made from the Topic account itself: its name,
   template digest and query, the server key `--spki`. The reading then matches the topic byte for byte;
4. if the request is FULFILLED, it reads the sponsorships again and `Record`s it with those whose lists take the reading
   and that have a slot for it now (at most `MAX_SEATS`, eight, a `Record`) (each bounty to the keeper's own DREGG account, the profile's: the keeper is the
   request's requester);
5. it settles and closes the request (the seat fee to the seat's owner, the prover fee to the prover, the rent back).

It prints one line per round (with `--json`, one JSON object a line per round, then a closing object): the request,
the state, the value and its date, whether it was recorded, the bounty paid, the Latest after it (`latest`: its
address, value, date and count, read back), and the `Record` and `Attest` transactions with their compute units.

With `--tally ADDR` it also `Attest`s each FULFILLED reading to that Tally before the request is closed.

**What a hostile keeper can do with step 2.** It can open decoys: requests of the topic it never answers, to make
honest keepers stand down while the feed goes stale. What a decoy costs, against what it buys:
- it must look like a refresh a seat would take: the topic's exact question, and an escrow of at least a listed seat's
  floor (with the stock floors about 67 to 110 DREGG and the builders' 5 %, more for a pool request's prover fee). The
  escrow comes back at its deadline, so this is capital held, not spent; the request's rent (about 0.009 SOL for a
  self request, more with a pool request's template buffer) also comes back at its close. Spent: its transaction fees,
  5,000 lamports a signature and the priority fee, for the create and later the settlement and close;
- it buys at most one session of silence (400 slots, 86 to 160 s; a pool decoy the first prover's window more), then
  counts no more. To keep a topic silent the decoys must be renewed every session: about 540 to 1,000 a day, about
  0.005 to 0.01 SOL of fees a day, with about one escrow held at a time;
- and from the second decoy on, from fresh keys: a keeper that stood down for a request that then sat open past its
  session ignores that requester for an hour. A fresh key needs its own SOL and DREGG accounts funded (two more
  transactions and their rent, returned only if the attacker closes them) each time;
- a pool decoy at the prover's floor is answered by any pool prover: it becomes a real refresh the attacker pays for,
  seat and prover, and its `Record` pays the slot's accrual to the attacker's key as requester: that is not an attack
  on the feed, it is a keeper;
- honest keepers lose no bounty by standing down: the slot keeps accruing (to its cap) and the first refresh after
  the decoys stop is paid it. What the attacker buys is staleness, at the price above; a reader that needs freshness
  checks the Latest's date (§4) whatever keeps it.

Without step 2, two honest keepers racing one slot each spend a session and the loser is paid a few seconds'
accrual (§3, "A lost race pays little"); with it, the loser's session is not spent. The bound on the hostile side is
the one above: renewal every session, real escrow, a fresh funded key per decoy after the first.

**As run** on a local validator (Agave 4.0.2, 2026-12-10, with the commands of that date): the base program and `pqtlsn-feeds`, deployed `--final`
(authority none); two seat daemons (seats A and B); api.kraken.com under its key of the day.
- The topic `https://api.kraken.com/0/public/Time`, `/result/unixtime`, `max_skew_s` 600, created with
  `pqtlsn-sol feeds topic create` (8,478 CU). A sponsorship of both seats: 0.1 DREGG a second, cap 50 DREGG,
  1,000 DREGG in the vault (16,439 CU).
- Three keeper rounds (one with seat A, two with seat B), each FULFILLED and recorded: the session 6.1 to 6.8 s, 8.5 to
  9.2 s in all, 10 transactions and 257k to 260k CU a round (the base's `Open` is 180k of it); `Record` with one
  sponsorship 11,100 CU. Bounties 1.7, 3.4 and 2.9 DREGG: 17, 34 and 29 seconds of accrual, paid in full (fresh).
- A reader, `pqtlsn-sol feeds read --topic T --seat A --seat B --k 2 --spki KEY --median 0` over a profile naming
  the validator twice (`rpc = ["http://127.0.0.1:28899", "http://localhost:28899"]`), returned the median of the two seats' readings with the older date. `agree` on the same
  accounts refused `TooFew` (the value moves); an unpinned key gave `TooFew`. The two URLs name one validator.
- A Tally of seats A and B, k = q = 2, the server's key pinned, on `https://api.kraken.com/0/public/Assets?asset=XBT`,
  `/result/XXBT/decimals` (4,252 CU to create): the two seats' readings of `10`, attested (2,505 and 2,512 CU), made it
  FINAL on `10`.

## 4. The reader library `pqtlsn-feeds-read`

`no_std`, no allocation. It depends only on `pqtlsn-sol-wire` and `pqtlsn-sol-extract`. Program addresses come from the
caller through the trait `Pda` (`create_program_address`: the syscall on-chain,
`pqtlsn_sol_client::feeds::HostPda` off-chain).

**What it trusts, stated:**
1. **The account bytes it is handed.** It checks owner, magic, PDA and pins on those bytes, and cannot know they are
   the chain's. An off-chain caller must obtain them through `pqtlsn-feeds-fetch` (§4.1) or an equivalent. On-chain,
   the runtime supplies them.
2. Its own pins: the feeds program id, the topics, whose readings it takes (seats, images and platforms with floors, provers:
   `pqtlsn_sol_wire::accept`), the server keys, k and the ages. Seats by address should be one per operator the reader
   believes independent; nothing on-chain can tell two operators apart. An image takes every attested seat running it
   on a listed platform, each machine once (§0): machines, not operators.
3. The base program's code, and the feeds program's immutability.

```rust
pub struct Account<'a> { pub owner: [u8; 32], pub address: [u8; 32], pub data: &'a [u8] }

pub struct Pins<'a> {
    pub feeds_program: [u8; 32],
    pub topics: &'a [[u8; 32]],             // Topic account addresses the reader accepts
    pub accept: Accept<'a>,                 // seats, images, platforms and floors, provers (pqtlsn_sol_wire::accept)
    pub keys: &'a [([u8; 32], [u8; 32])],   // (topic, spki_sha256) pairs the reader accepts (the default)
    pub name_only: bool,                    // explicit opt-in: accept any key for a topic's name, aged per key
    pub min_key_age_s: u64,                 // with name_only: record_unix - first_unix of the reading's key
    pub refuse_concurrent_keys: bool,       // with name_only: refuse when another key of the same Latest was seen within max_age_s
    pub k: u8,                              // readings required, >= 1
    pub max_age_s: u64,                     // now - date_unix must not exceed this
    pub distinct_seats: bool,               // across several topics, count one reading per machine
}

pub struct Agreed<'a> { pub kind: u8, pub value: &'a [u8], pub date_unix: u64, pub count: u8 }
pub struct Median { pub value: i128, pub scale: u8, pub date_unix: u64, pub count: u8 }
pub struct Signed<'a> { pub value: &'a [u8], pub timestamp: i64, pub root: [u8; 32] }

pub enum Refusal { Owner, Magic, Address, Pin, Duplicate, TooFew, Ambiguous, Spread, ConcurrentKeys, Bad, KeyDisagree, Signed }

pub fn agree<'a, P: Pda>(pda: &P, pins: &Pins, accounts: &[Account<'a>], now_unix: i64) -> Result<Agreed<'a>, Refusal>;
pub fn median<P: Pda>(pda: &P, pins: &Pins, accounts: &[Account], now_unix: i64, scale: u8, max_spread: Option<u128>)
    -> Result<Median, Refusal>;
pub fn signed<'a, P: Pda>(pda: &P, pins: &Pins, key_topic: &[u8; 32], key_latests: &[Account], value: &Account<'a>,
    now_unix: i64, max_age_s: u64) -> Result<Signed<'a>, Refusal>;
```

A call takes at most 32 accounts (`MAX_READINGS`; more, or `k = 0`, is `Bad`).

Per account, all three check, in this order:
1. owner = `feeds_program`, else `Owner`;
2. magic `PQFLAT03` and length 728, else `Magic`;
3. `address` = PDA `["latest", topic, seat]` under `feeds_program`, else `Address`;
4. `topic ∈ pins.topics`, else `Pin`;
5. no address twice, else `Duplicate`.

Then each account is either **fresh**, or skipped (skipping is not an error):
- skipped unless `pins.accept` takes its seat (listed, or by the appraisal the Latest kept) and its `submitter` (a
  reader that takes seats by image may be handed every Latest of its topics, and counts those it takes);
- skipped if `now − date_unix > max_age_s`, or if `date_unix > now + FUTURE_S`;
- **key, by default:** skipped unless `(topic, spki_sha256) ∈ pins.keys`;
- **key, with `name_only`:**
  - the entry of `keys[]` whose `spki` is `spki_sha256` must exist, and must satisfy
    `record_unix − first_unix ≥ min_key_age_s`, else the account is skipped;
  - with `refuse_concurrent_keys`, if another entry has `last_unix ≥ now − max_age_s`, refuse the call with
    `ConcurrentKeys`.

Only the newest fresh reading per machine (what `pins.accept` takes the Latest's seat as, its kept appraisal's machine
for a seat taken by image) of each topic is kept: two seat identities of one TDX host are one reading, not two
toward k. With `distinct_seats`, only the newest per machine across all the topics.

**`agree`.**
1. Group the fresh readings by equal `(kind, len, value)`.
2. If exactly one group has `count ≥ k`, return it, with `date_unix` the *oldest* date in the group.
3. If two groups reach `k`, refuse with `Ambiguous`. If none does, `TooFew`.

**`median`.**
1. A fresh reading counts only if it is of kind NUMBER (`pqtlsn_sol_extract::TYPE_NUMBER`), its bytes match
   `-?[0-9]+(\.[0-9]+)?`, and it fits an `i128` at `scale` decimals (`read::parse_decimal`). Others are skipped, not
   refused: one malformed reading must not stop k good ones.
2. Extra fraction digits are truncated toward zero.
3. Need `count ≥ k` among those that count, else `TooFew`.
4. Sort, and return the lower median (index `(count − 1) / 2`), with `date_unix` the oldest date of the readings
   used.
5. If `max_spread` is set and `max − min > max_spread` over the counted readings, refuse with `Spread`. One outlier can
   cause this by design: a reader that sets `max_spread` asks to be told about disagreement.

Neither call returns a value without its date. **Source plurality** is the same calls with several topics in `pins`.
The reader makes the topics commensurable (same unit, same field meaning).

**What k means.** Each forging seat works with a prover of its choice; "fresh" readings are those the reader passes and
does not skip.
- `agree`: k colluding pinned seats make the call return their value if the honest fresh readings do not also reach k
  on one value; if they do, the call refuses `Ambiguous`. So k forge where fewer than k honest seats have a fresh
  reading, and otherwise can only make the read refuse.
- `median`: the lower median of all counted readings. A forger moves it anywhere with a majority of them: two of
  three, three of four to raise it, two of four to lower it. `max_spread` turns any spread into a refusal.
- A stolen server key forges with no seat, under either call.
- With `name_only`, add one WebPKI-valid key for the name, held and recorded under for `min_key_age_s`. Per-key age
  stops a new key, not a patient one.

A value that changes between fetches makes honest seats disagree: `agree` and a Tally are for values fixed once
published; `median` is for numbers that move.

**`signed`: reading a SignedValue.**
1. `agree` over the key topic's Latests, under the reader's k, seat pins and key pins, gives the root. **Any fresh
   Latest carrying another root refuses (`KeyDisagree`).** A disagreement fails closed, which is how a revocation
   lands.
2. The SignedValue's owner, magic and PDA must check. Its `root` must equal that root. At least k of its `seats` must
   be pinned, and its `spki` must be a pinned key of the key topic (any, with `name_only`); else `Signed`.
3. `now − timestamp ≤ max_age_s`, and `timestamp ≤ now + FUTURE_S`; else `Signed`.

### 4.1 The fetcher `pqtlsn-feeds-fetch`

`std`. It gives the reader accounts as the chain holds them.
- It is configured with one JSON-RPC endpoint, or several on distinct hosts, and the cluster's genesis hash. It refuses
  no endpoint and two on one host. The RPC provider is outside the threat model (DESIGN §7): the reader trusts the
  endpoints it names for its view of the chain, and several are for availability, as for a seat's `RpcChain`.
- Per account it reads `getAccountInfo` at the commitment it is made with (`pqtlsn-sol feeds read`: the profile's,
  as every command reads) from the endpoints that answer. An endpoint that is down, slow or failing is skipped and any
  one that answers suffices; those that answer must give the same owner and the same bytes (or all say it does not
  exist). Endpoints a few slots apart can disagree on an account written in between, and none may answer for a
  moment: it retries (three rounds by default), then refuses.
- Before it takes an endpoint's first answer, the endpoint must show (`getGenesisHash`) that it serves the configured
  cluster. One that serves another fails the read at once, beside endpoints that answer: the reader's configuration
  is wrong, and that is never skipped as an outage is.
- It returns `Fetched { owner, address, data }`, whose `account()` is the reader's `Account`.

`pqtlsn-sol feeds read` is a reader built on it.

## 5. The escrow

Specified here first and built as `sol/escrow`: [`ESCROW.md`](ESCROW.md).

## 6. Tests

The program is built for LiteSVM against the base id `[0x9d; 32]` (the header of `sol/client/tests/feeds.rs` has the
command; the `.so` goes to `sol/target/deploy/litesvm`); its seats declare the genesis `[7; 32]`. The base's request and
seat accounts are written byte for byte as `pqtlsn_sol_wire::account` lays them out, owned by the base id. `e2e.rs`
records a request the base program itself fulfilled.

```sh
cd sol
cargo test -p pqtlsn-feeds-read --lib          # reading rule, bounty, slot rule, agree/median, key tree (17)
cargo test -p pqtlsn-feeds-fetch --lib         # the fetcher (3)
cargo test -p pqtlsn-sol-client --test feeds   # the program (27)
cargo test -p pqtlsn-sol-client --lib cli::feeds   # the keeper's choice of seats, the source's journal (3)
cargo test -p pqtlsn-sol-client --test e2e a_fulfilled_request_is_a_feeds_reading
```

What they cover, by test name in `sol/client/tests/feeds.rs` unless noted:
- the reading rule, each check of §0.1 refused alone (`feeds_record_takes_a_reading_and_refuses_each_check_alone`);
- the key history's runs on the chain clock (`feeds_the_key_history_keeps_runs_on_the_chain_clock`);
- the acceptance rule: two attested seats nobody listed read at k = 2 by a reader taking their image and platform,
  each counted as its machine, and a seat closed since still counting (its Latest, and a reading it gave before the close
  recorded), a Latest closed by its payer at once
  (`feeds_attested_seats_nobody_listed_read_k2_and_a_closed_seats_readings_still_count`; the library's
  `a_reader_counts_attested_seats_by_image_and_platform_each_as_its_machine` for floors, another image, another
  platform and provers); a
  sponsorship paying attested seats through a listed prover only
  (`feeds_a_sponsorship_pays_attested_seats_from_their_measurements_slot_through_a_listed_prover`); a Tally counting
  attested machines once each (a second identity of a counted host refused), up to its slots
  (`feeds_a_tally_counts_attested_seats_each_once_up_to_its_slots`); a reader counting two identities of one host
  once (the library's `two_seats_of_one_machine_are_one_reading`); two Latests of one machine refused as two vouches
  for a signed value (`feeds_post_signed_refuses_*`);
- the slots: two attested seats nobody listed each holding a slot of a two-slot sponsorship, each refresh paid
  (`feeds_two_attested_seats_nobody_listed_each_hold_a_slot_and_each_refresh_is_paid`); a third machine taking the
  slot paid longest ago, the seat it displaced paid only seconds' accrual, a reading no newer than any slot's paying
  nothing and still recorded (`feeds_a_newcomer_takes_the_slot_paid_longest_ago_and_a_lost_race_pays_little`); one
  machine holding one slot through any number of seat identities, the empty slot paid its capped accrual to another
  (`feeds_one_machine_holds_one_slot_however_many_seat_identities_it_runs`); a pinned slot refreshed only by its seat
  (`feeds_a_pinned_slot_is_refreshed_only_by_its_seat`); six identities on five machines racing for three slots, every
  payment equal to the library's rule and the total within `n × (rate × T + cap)`
  (`feeds_a_sponsorships_payout_never_exceeds_its_slots_worth`); every slot term `Sponsor` refuses
  (`feeds_several_sponsorships_*`); the slot rule itself (the library's `layout::tests`); the keeper asking only
  seats a sponsorship would pay (`the_keeper_asks_seats_it_can_be_paid_for` in `cli/feeds.rs`);
- the bounty: the cap, partial pay for a stale reading with the rest banked, the program equal to the model over a
  random run and never above `rate × T + cap` (also the library's `total_paid_never_exceeds_rate_times_time_plus_cap`),
  the requester paid whoever sends `Record`, a reading recorded without sponsorships still paying its requester once,
  terms changes, several sponsorships (`feeds_the_bounty_*`, `feeds_a_stale_reading_*`,
  `feeds_the_program_pays_what_the_bounty_model_pays_over_a_random_run`, `feeds_a_front_runner_*`,
  `feeds_a_reading_recorded_without_sponsorships_*`, `feeds_terms_changes_*`, `feeds_several_sponsorships_*`);
- notice on cuts and withdrawals, and closes (`feeds_withdrawal_waits_for_notice_and_the_sponsorship_closes_empty`,
  `feeds_latests_and_topics_close_only_when_unused_and_pay_their_payer`);
- the Tally: FINAL a full window after the last attestation at k and at once at q, CONTESTED until q, every creation
  and attestation refusal, VOID, the close (all its rent back, its terms never made again) (`feeds_a_tally_*`, `feeds_a_contradiction_contests_and_q_settles_it`,
  `feeds_tally_refusals_void_and_eight_values`, `feeds_a_closed_tally_*`);
- `PostSigned` and every refusal of it (`feeds_a_source_signs_its_own_values_under_keys_the_seats_notarized`,
  `feeds_post_signed_refuses_latests_that_do_not_vouch_alike_and_non_key_topics`);
- the reader library (`sol/feeds/read/src/read.rs`): `agree`'s `Ambiguous` and `TooFew`, pins, ages, `name_only`,
  `distinct_seats`, `median` with `max_spread` and malformed readings;
- the fetcher (`sol/feeds/fetch`): no endpoint, endpoints that answer and disagree, an endpoint that is down skipped
  (first or last) and none answering, one host twice, another cluster alone or beside one that answers.

## 7. Costs at 2026-12-09 prices

SOL $61.13, DREGG $0.0007032. Rent is mainnet-beta's as read on 2026-12-09: 2,575 lamports a byte with 128 bytes of
overhead (`solana rent 165` = 754,475 lamports).

| Account | Bytes | Rent |
|---|---|---|
| Topic, 200-byte template | 812 | 0.00242 SOL ($0.15) |
| Latest | 728 | 0.00220 SOL ($0.13) |
| Sponsorship of one slot and one seat, plus its vault | 289 + 165 | 0.00183 SOL ($0.11) |
| each further slot | 88 | 0.00023 SOL ($0.014) |
| Tally of three seats | 2,073 | 0.00567 SOL ($0.35), all of it back at its close |
| SourceKey (one per key tree) | 8,320 | 0.02175 SOL ($1.33) |
| SignedValue | 624 | 0.00194 SOL ($0.12) |

**Per refresh of one seat.** One base request, about $0.226 in all. That is mostly the 300-DREGG seat fee and the
builders' 15 DREGG on it; `Record` ($0.0003) is included.

**Per signed value.**
- the first value of a label pays the SignedValue's rent once ($0.12), and the first value under a key tree pays the
  SourceKey's ($1.33);
- each later value is one transaction ($0.0003 plus fees), about 78k CU, mostly the Jorts check;
- each tree gives 65,536 values (64 keys of 1,024 leaves), after which the source publishes a new root and keepers
  notarize it (one refresh per seat, $0.226 each). A source posting every minute refreshes its root about every 45
  days.

## 8. Prior work

- Readers combining independent one-notary sessions: TLSNotary recommends requiring attestations from several
  notaries (2023, and its post of 2026-06-17); ACTS (NDSS 2026, ePrint 2026/755) uses several notaries with separate
  signatures; Opacity's "proof by committee" collects proofs from several nodes; RedStone's consumers choose their
  signers and threshold (`RedstoneConsumerBase`).
- The time-rising, funded update bounty: Tellor Autopay and TellorFlex (§3).
- The consumer-pulled latest value: Pyth's pull updates.

What is ours: the per-seat accrual clock, the decay on the server's `Date`, and the reader's own choice of seats,
server keys and k over readings the chain decrypted and checked itself.
