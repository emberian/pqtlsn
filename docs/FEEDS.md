# pqtlsn-feeds

**Built** in `sol/feeds` (this section's escrow, §5, is `sol/escrow`, its own lane's):
- the program `pqtlsn-feeds` (`sol/feeds/program`): Topic, Latest, Sponsorship, Tally, SourceKey and SignedValue;
- the reader library `pqtlsn-feeds-read` (`sol/feeds/read`, `no_std`): the layouts, the reading rule (§0.1), the
  bounty (§3), `agree`, `median` and `signed` (§4), idea K's key tree and message (§1.5). The program runs the same
  code, so a reader and the program cannot disagree on an offset or a check;
- the fetcher `pqtlsn-feeds-fetch` (`sol/feeds/fetch`, §4.1);
- the client: instruction builders `pqtlsn_sol_client::feeds`, and `pqtlsn-sol feeds ...` with the keeper
  `pqtlsn-sol feeds keep` (§3.1);
- the tests of §6: `sol/client/tests/feeds.rs` (LiteSVM), `e2e.rs`'s
  `a_fulfilled_request_is_a_feeds_reading_and_earns_its_bounty` (a request the base program fulfilled, recorded and
  paid), the library's and the fetcher's unit tests.

The design and its reasons are in `pqtlsn-research/SOL_PQTLSN_DESIGN_v4_2026-12-09.md` §5, with every outside critique
point decided in its §9. Where this document and that one differ, this one is what is built. The base is one seat per
session (design R1): a reading is one seat's word, and k comes from the reader combining independent readings.

**What it is written against.** The base layouts in `crates/pqtlsn-sol-wire`, through its constants and functions
only (`account::request::MAGIC`, `HEAD_LEN`, `QUERY`, `account::result`, `account::seat::{MAGIC, LEN, OWNER}`):
- the request account: the policy fields `REQUEST_SHAPE` and `DISCLOSURE`, up to eight queries, the builders' fee
  fields (not read here) and whatever else the base adds to its head;
- the seat account `account::seat::MAGIC`: one seat, created by its own owner (`CreateSeat`), paid its seat fee
  directly at settlement, addressed by its contents, and a tombstone (`seat::CLOSED_MAGIC`) when closed.

**Base layout changes.** The base never changes a magic in place. A feeds build reads the request layouts its wire crate
knows: the current one and those the base retired (`request::RETIRED`). When the base's request magic changes, a feeds
program built before refuses the new layout (R1), and a new build is deployed beside it; the new build still reads the
old requests.

**No admin, deployed immutable.** The program has no admin, no configuration account and no instruction that changes
anything but the accounts it describes. Three things are fixed at build, as the base fixes its mint:
- `PQTLSN_FEEDS_BASE_PROGRAM`: the sol-pqtlsn program whose accounts it reads (an SBF build without it fails);
- `PQTLSN_FEEDS_GENESIS`: the cluster's genesis hash, which idea K's message carries (the program has no other source
  for it);
- `SOL_PQTLSN_DREGG_MINT`: the mint, as the base's build sets it (mainnet DREGG by default).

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
| `MAX_SEATS` | 8 | seats per Sponsorship, Tally or SignedValue |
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
13 `Signature`, 14 `Key`, and `100 + n` for `NotReading(Rn)`, check `n` of §0.1.

### 0.1 The reading rule: when a base request counts as a reading of a topic

`Record`, `Attest` and `PostSigned` (through the Latests it reads) share this check: `pqtlsn_feeds_read::reading(terms,
request, seat, now)`. Here `terms` is the topic's `(name, template_digest, query_index, query, max_skew_s)`. It returns
`(seat_owner, kind, value, date, spki, commit_slot, requester)`, or the number of the check that failed. Any program
may call it (the escrow, §5, makes its own checks).

| # | Check | Read from |
|---|---|---|
| R1 | `request` is owned by `BASE_PROGRAM` and is of a layout this build knows: `request::layout` (the current one, or one the base retired, so an answer from before a base upgrade stays a reading after it); its queries follow that layout's head | request account |
| R2 | `STATE == FULFILLED` (every query matched, design R12) | `request::STATE` |
| R3 | `digest::server_id(terms.name, request.SPKI_SHA256) == request.SERVER_ID` | |
| R4 | `request.TEMPLATE == terms.template_digest` | |
| R5 | `request.N_QUERIES > terms.query_index`, and the request's query bytes at `layout.query() + query_index × QUERY_STRIDE` equal `terms.query`, byte for byte | |
| R6 | `request.SEAT == seat.address` | |
| R7 | `seat` is owned by `BASE_PROGRAM`, of length `seat::LEN`, with `seat::MAGIC` (not the tombstone); `seat_owner = seat.OWNER` | seat account |
| R8 | `request.REQUEST_SHAPE == SHAPE_JOINT` and `request.DISCLOSURE == DISCLOSE_FULL`. Topics refuse both tail shapes and facts (design R5). | request policy |
| R9 | the value: `account::result(request, terms.query_index)` gives `kind` and `value`; `date = RESULT_DATE`, `date ≠ 0` | |
| R10 | `now − date ≤ terms.max_skew_s`, and `date ≤ now + FUTURE_S` | Clock sysvar |

`spki` is `request.SPKI_SHA256`: the key the session saw. The reading rule accepts any key. Key pins are applied by
whoever relies on the reading (§4, the Tally).

Why the seat account is enough for R7: only its owner can create or close it, so no third party can list a seat in
something it later closes (design R10). A closed seat leaves a tombstone, so a pinned address never names another key.

Why R10 bounds the future: a `Date` far ahead would block every honest reading on the same Latest until real time caught
up, and would be paid as perfectly fresh.

Either mode is accepted. Pool requests are joint by the base's rule (design §2.3).

**Seat fees.** A seat's software refuses a request below its operator's `min_seat_fee` (`pqtlsn_mpc::chain::
check_seat_fee`; 0, the default, serves any). A seat listed in a sponsorship whose operator leaves it at 0 can be drafted
for a refresh that pays it nothing.

### 0.2 Negatives, for consumers outside this program

This program takes FULFILLED readings only. A consumer that wants "the server had no such value at this time" may use
an UNANSWERED request only when `pqtlsn_sol_wire::account::negative` returns one (design R4):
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

`pqtlsn-sol feeds create-topic --url URL` takes the template from `pqtlsn template --url URL`: the bytes `pqtlsn prove`
sends for that URL, so a keeper's readings match the topic.

### 1.2 Latest: the newest reading of a topic from one seat, with its key history

The PDA is `["latest", topic, seat]`. Its length is 616.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFLAT01` |
| 8 | 1 | bump |
| 9 | 1 | `kind` (the extractor's type code; 0 for a byte range) |
| 10 | 1 | `len` (0..=128) |
| 11 | 1 | `n_keys` (0..=4) |
| 12 | 4 | `count`: readings recorded |
| 16 | 32 | `topic` |
| 48 | 32 | `seat` |
| 80 | 32 | `seat_owner` |
| 112 | 8 | `date_unix`: the server's `Date` |
| 120 | 8 | `record_unix`: the chain clock at `Record` |
| 128 | 8 | `commit_slot` |
| 136 | 32 | `spki_sha256`: the key this reading's session saw |
| 168 | 32 | `request`: the request account the reading came from |
| 200 | 32 | `keeper`: that request's `REQUESTER` |
| 232 | 32 | `payer` (gets the rent back) |
| 264 | 128 | `value`, zero-padded past `len` |
| 392 | 4 × 56 | `keys[4]`, each laid out below |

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
the mint whose authority is the sponsorship PDA. The length is 608.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFSPN01` |
| 8 | 1 | bump |
| 9 | 1 | vault bump |
| 10 | 1 | `n_seats` (1..=8) |
| 11 | 5 | reserved |
| 16 | 32 | `topic` |
| 48 | 32 | `funder` |
| 80 | 8 | `id` |
| 88 | 8 | `rate`: base units per second, > 0 |
| 96 | 8 | `cap`: the most one refresh is paid, > 0 |
| 104 | 8 | `created_unix` |
| 112 | 8 | `pending_rate` |
| 120 | 8 | `pending_cap` |
| 128 | 8 | `pending_terms_at` (0 = none) |
| 136 | 8 | `pending_withdraw` (amount) |
| 144 | 8 | `pending_withdraw_at` (0 = none) |
| 152 | 256 | `seats[8]`: seat addresses, distinct, unused slots zero |
| 408 | 64 | `last_paid[8]`: unix seconds, one clock per listed seat |
| 472 | 64 | `banked[8]`: accrued and unpaid, in base units, per listed seat |
| 536 | 64 | `paid_date[8]`: the server `Date` of the reading last paid, per listed seat |

### 1.4 Tally: a value settled by counting seats

The PDA is `["tally", terms_digest]`, where (`layout::tally::terms_digest`)

```
terms_digest = Keccak("pqtlsn-feeds/tally/v1" ‖ creator (32) ‖ topic (32) ‖ terms)
terms        = not_before i64 ‖ window_slots u64 ‖ expiry_slot u64 ‖ retain_slots u64 ‖ n u8 ‖ k u8 ‖ q u8
               ‖ seats (n × 32) ‖ name_only u8 ‖ n_keys u8 ‖ keys (n_keys × 32)
```

`terms` is `CreateTally`'s data exactly, and has one encoding (`name_only = 1` requires `n_keys = 0`). So a Tally's
address is its terms. A consumer derives the address from the terms it requires, and needs to check nothing else about
them. When closed, the account shrinks to the 8-byte tombstone `PQFTALXX` and keeps that rent for good. No Tally is
ever made again at that address.

The length is 1,960.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFTAL01` |
| 8 | 1 | bump |
| 9 | 1 | `state`: 0 OPEN, 1 PROPOSED, 2 CONTESTED, 3 FINAL, 4 VOID |
| 10 | 1 | `n_seats` (1..=8) |
| 11 | 1 | `k` |
| 12 | 1 | `q` |
| 13 | 1 | `n_values` (0..=8) |
| 14 | 1 | `final_index` (valid in FINAL) |
| 15 | 1 | `counted`: bit `i` set once seat `i` attested |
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
| 162 | 6 | reserved |
| 168 | 256 | `seats[8]` |
| 424 | 128 | `keys[4]`: SPKI hashes |
| 552 | 8 × 176 | `values[8]`, each laid out below |

Each entry of `values` is 176 bytes:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | `kind` |
| 1 | 1 | `len` |
| 2 | 1 | `seats`: bitmap of the seats that attested this value |
| 3 | 5 | reserved |
| 8 | 8 | `earliest_date` |
| 16 | 32 | `first_request` |
| 48 | 128 | `value` |

Eight value slots are enough, because each listed seat attests once.

Constraints at creation:
- `1 ≤ k ≤ q ≤ n_seats`, and `2q > n_seats`;
- `window_slots ≥ MIN_WINDOW_SLOTS`;
- `expiry_slot > now + window_slots`;
- `name_only ∈ {0, 1}`; if 0, then `1 ≤ n_keys ≤ 4`, distinct; if 1, `n_keys = 0`.

A Tally compares bytes. It is for a value that is fixed once published, such as a settled result. It is not for a
moving price: honest seats reading a moving value never agree.

### 1.5 SourceKey and SignedValue: values a source signs itself (idea K)

One notarized fetch binds a source's keys to its domain. After that the source signs its own values, and the chain
checks a signature. The fetch carries the root of a Merkle tree over 64 Jorts Everyday80 keys (design v4 §10 item 4),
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
`pqtlsn-sol feeds create-topic --key-topic --url https://HOST/.well-known/pqtlsn-key` makes one.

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

Genesis and program are inside, so a signature made for one cluster or deployment is worthless on another.

**A source, with `pqtlsn-sol feeds`:**
- `source-key --seed-file F` derives the 64 keys from a 32-byte secret (`F`, hex; key `i` from
  `Keccak("pqtlsn-feeds/k/sk" ‖ secret ‖ i)` and the public seed `Keccak("pqtlsn-feeds/k/pk-seed" ‖ secret ‖ i)[..20]`),
  keeps their public keys in `F.keys`, and prints the root and the document to serve (29 s the first time on an M-series
  Mac, then instant);
- `post-signed --seed-file F --journal J --key-topic T --seat A,B --label TEXT --value V` takes the next leaf from the
  journal, writes the journal before it signs (a crash never signs twice with one leaf), and posts. It needs a cluster
  that takes v1 transactions;
- `read-signed --rpc URL,URL --key-topic T --seat A,B --label TEXT --k N --spki KEY` is the reader's `signed` through
  the fetcher.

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

Accounts: `[payer s w, topic w, latest w, request, seat, keeper_token w, mint, token_program, system, (sponsorship w,
vault w) × m]`, with `m` from 0 to 8.

Data: none.

Checks:
1. `topic` is a Topic.
2. `reading(topic, request, seat)` succeeds (§0.1).
3. `latest` is the PDA `["latest", topic, seat]`.
   - If it does not exist: create it, paid by `payer`; set `topic`, `seat` and `payer`; increment
     `topic.latest_count`.
   - If it exists: `date > latest.date_unix`, strictly; or the same reading again, `date == latest.date_unix` and
     `request == latest.request`, with at least one sponsorship (to claim its bounty: the Latest is not changed).
     Else `NotNewer`.
4. `keeper_token` is a Token-2022 account of the mint whose owner is `request.REQUESTER`. It is checked only if
   `m > 0`.
5. For each pair: `sponsorship.topic == topic` (`BadAddress`); `vault` is the sponsorship's vault PDA; the pairs are
   distinct (`BadData`); `seat` is listed in the sponsorship (index `i`), else `NotListed`.

Effect on `latest`, with `now` the clock's unix time:
- Key history.
  - Find the entry with `spki`.
  - If it is found and `now − last_unix ≤ RUN_GAP_S`: set `last_unix = now` and `count += 1`.
  - If it is found and the gap is exceeded: start a new run, `first_unix = last_unix = now`, `count = 1`.
  - If it is not found: insert `(spki, now, now, 1)`. With four entries already, replace the one with the smallest
    `last_unix`.
  - A reading under one key never changes another key's entry.
- Then set `spki_sha256 = spki`, `kind`, `len`, `value`, `date_unix = date`, `commit_slot`, `record_unix = now`,
  `request`, `keeper = request.REQUESTER`, `seat_owner`, and `count += 1`.

Effect per sponsorship: if `date ≤ paid_date[i]` this reading was paid already, and nothing changes. Otherwise set
`paid_date[i] = date`, apply matured pending terms (§2.4), then pay the bounty (§3) from `vault` to `keeper_token`.
The bounty goes to the request's `REQUESTER`, whoever sends the transaction.

Why a reading may be recorded again (review F1): anyone may `Record` a FULFILLED request, with no sponsorship accounts.
If that consumed the reading, a third party could record every keeper's reading first and leave its bounty unclaimable.
The requester's own `Record` of the same request still claims it, once per sponsorship.

### 2.3 Tag 2, `Sponsor`

Accounts: `[funder s w, sponsorship w, vault w, topic w, funder_token w, mint, token_program, system, seat × n]`: the
listed seats' accounts last, in the order of the data.

Data: `id u64, rate u64, cap u64, n u8, seats (n × 32), amount u64`.

Checks:
1. `topic` is a Topic.
2. `n` is in 1..=8.
3. `seats` are distinct and nonzero. Each is a seat of `BASE_PROGRAM` that passes R7 (`NotReading(R7)`).
4. `rate > 0` and `cap > 0`.
5. The PDAs are correct, and the accounts do not exist.

Effect:
- create the sponsorship and the vault, with vault authority = the sponsorship;
- `last_paid[i] = now` and `banked[i] = 0` for every listed seat;
- transfer `amount` from `funder_token`;
- `topic.ref_count += 1`.

A listed seat that expires is dead (design R9). Its slot then never records again. A funder that wants other seats
withdraws (with notice) and sponsors anew.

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

**Applying terms at time `t`** (both cases): first, for every listed seat `i`,
`banked[i] = min(old cap, banked[i] + old rate × max(0, t − last_paid[i]))` and `last_paid[i] = t`. Then the new
`rate` and `cap` take over.
- Accrual up to `t` is kept as an amount, at the terms it accrued under.
- A cut to `cap` trims it at the next accrual (`min(cap, …)` in §3).

A keeper whose session began before a notice has `NOTICE_S` to record under the old terms.

### 2.5 Tag 5, `RequestWithdraw`; tag 6, `Withdraw`; tag 7, `CloseSponsorship`

`RequestWithdraw`, accounts `[funder s, sponsorship w]`, data `amount u64` (`u64::MAX` = everything). Sets
`pending_withdraw = amount` and `pending_withdraw_at = now + NOTICE_S`, replacing any earlier request. The vault keeps
paying bounties meanwhile.

`Withdraw`, accounts `[funder s, sponsorship w, vault w, funder_token w, mint, token_program]`:
- requires `pending_withdraw_at ≠ 0` and `now ≥ pending_withdraw_at` (`TooEarly`);
- transfers `min(pending_withdraw, vault balance)` to `funder_token`;
- clears the request.

`CloseSponsorship`, accounts `[payer s, funder w, sponsorship w, vault w, mint, token_program, topic w]`.
- Permissionless. It requires a vault balance of 0 (`InUse`) and `funder` equal to the recorded funder.
- It closes the vault, then the account, with the rent to `funder`, and `topic.ref_count −= 1`.

A funder that lost its key leaves its vault paying the bounties it was funded for. Nobody else has a claim on it.

### 2.6 Tag 8, `CloseLatest`; tag 9, `CloseTopic`

`CloseLatest`, accounts `[payer_signer s, payer w, latest w, topic w]`. Permissionless.
- Requires `now − latest.record_unix ≥ RETENTION_S` and `payer` = `latest.payer`.
- Closes the account, with the rent to the payer, and decrements `topic.latest_count`.

`CloseTopic`, accounts `[payer_signer s, payer w, topic w]`. Permissionless.
- Requires `latest_count == 0`, `ref_count == 0` and `payer` = `topic.payer`.
- Closes the account, with the rent to the payer.

### 2.7 Tag 10, `CreateTally`; tag 11, `Attest`; tag 12, `FinalizeTally`; tag 13, `CloseTally`

`CreateTally`, accounts `[creator s w, tally w, topic w, system, seat × n]`: the listed seats last, in order.

Data: the `terms` of §1.4.

Checks:
- the constraints of §1.4;
- the seats as in `Sponsor` check 3;
- the account at `["tally", terms_digest]` holds neither a Tally nor a tombstone.

Effect: `state = OPEN`; `topic.ref_count += 1`.

`Attest`, accounts `[payer s, tally w, topic, request, seat]`.

Checks:
1. `tally.topic == topic`.
2. `reading(topic, request, seat)` succeeds.
3. `date ≥ tally.not_before` (`TooEarly`).
4. Unless `name_only`: `spki ∈ tally.keys`, else `NotPinned`.
5. `seat` is `tally.seats[i]` (`NotListed`), and bit `i` of `counted` is clear (`NotNewer`).
6. `state ∈ {OPEN, PROPOSED, CONTESTED}`, and 7. `slot ≤ expiry_slot` (`WrongState`).

Effect:
1. Find the value slot with equal `(kind, len, value)`, or take the next free one (record `first_request` and
   `earliest_date = date`).
2. Set seat bit `i` in that slot and in `counted`. Set `earliest_date = min(earliest_date, date)`.
   `last_attest_slot = slot`.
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
- The account shrinks to the tombstone `PQFTALXX` (8 bytes, its rent kept). The rest of the rent goes to the creator,
  and `topic.ref_count −= 1`.

The same terms cannot be created again in any case once they expired (`expiry_slot > now + window_slots` fails). The
tombstone keeps the address from ever holding another account.

**What a consumer does:**
1. Derive the address from the terms it requires (topic, seats, k, q, window, expiry, keys or `name_only`).
2. Check owner and magic `PQFTAL01`.
3. Require `state == FINAL` and read `values[final_index]` (`layout::tally::final_value`).

VOID means "no value", and each consumer must define what VOID does for it. A consumer that runs no watcher should
require `k = q`.

### 2.8 Tag 14, `PostSigned` (idea K)

Accounts: `[payer s w, key_topic w, source_key w, signed w, system, latest × m]`, with `m` from 1 to 8.

Data: `label (32), timestamp i64, len u8, value (len), key_index u8, pubkey (40), path (6 × 32), signature
(jorts::SIG_LEN = 868)`: 1,142 bytes and the value. It needs a v1 transaction (up to 4,096 bytes); with eight Latests
it is under 2,000 bytes.

Checks:
1. `key_topic` is a key topic (§1.5), else `Key`.
2. `root = k::root_of(key_index, pubkey, path)`. Each `latest`:
   - is a Latest of `key_topic` at its PDA;
   - its `kind` is a JSON string, and its value is 64 lowercase hex characters decoding to exactly `root`;
   - `now − latest.date_unix ≤ key_topic.max_skew_s`;
   - all have distinct `seat`, and all have the same `spki_sha256`.
   Any failure here is `Key`.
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
own k, seat pins and key pins to those fields.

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

At `Record`, for sponsorship `S` and listed seat index `i`, with `now` the clock's unix time and `date` the reading's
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

What this gives (each is a test, §6):
- **The cap.** Waiting past `cap / rate` earns nothing more.
- **Budget.** Over any interval of length `T` a sponsorship pays at most `rate × T + cap`, because `banked ≤ cap`
  always.
- **Freshness.** A stale or late reading earns less and leaves the rest banked for the next keeper. It cannot reset a
  clock it did not use.
- **Terms changes** keep accrued amounts at the terms they accrued under (§2.4).
- **One-shot use.** `rate = cap` means the whole bounty accrues one second after creation.
- **Several sponsorships** of one `(topic, seat)` add up. The keeper lists them all in one `Record`.

**Who the keeper is in practice.** The seat fee is paid to the seat's owner at settlement, and with it the builders'
fee of 5% of it (15 DREGG on a 300-DREGG seat fee; README "Fees") to the builders.
- A seat operator keeping its own seat pays itself 300 of the 322 DREGG a refresh costs. Its own cost is about 22 DREGG:
  the builders' 15, and SOL fees, `Record` and traffic.
- An independent keeper's cost is 322.
- At a cap of 400, the seat-keeper clears about 378 a refresh and the independent 78. The seat-keeper also profits
  after about three minutes of accrual at an hourly rate, where the independent needs 48 minutes.
- Where a listed seat keeps itself, independent keepers do not survive, and two independents racing a ripe pot each
  lose about 122.

So **the bounty is captured by a seat that keeps its own slot**: it pays seats for refreshing their own slot. It buys
readings, not truth: a listed seat that keeps itself can forge at the budgeted rate, together with its own prover. The
defences are outside the bounty:
- contradictions between seats are public;
- sponsors read the explorer and delist;
- readers combine seats of different operators and sources on different servers.

Sponsors should list at least two seats of different operators.

**Runway.** A consumer that relies on a sponsored topic may require a runway (vault balance over the sum of rates). A
sponsor's notice is 600 s. Notice is not liveness: a feed nobody funds fails closed, and a consumer that needs a value
brings its own reading.

### 3.1 The keeper `pqtlsn-sol feeds keep`

One process refreshes one seat's Latest of one topic, `--rounds` times, `--gap-s` apart. Per round:
1. it creates a request in mode A (the keeper is its own prover) from the Topic account itself: its name, template
   digest and query, the server key `--spki`, the seat, `--seat-fee`. The reading then matches the topic byte for byte;
2. it runs `pqtlsn prove --request R --url URL --seat-tcp ... --no-settle`, the URL being `https://NAME` and the
   template's request target;
3. if the request is FULFILLED, it `Record`s it with `--sponsorship` (each sponsorship's bounty to `--token`, the
   keeper's own DREGG account: the keeper is the request's requester);
4. it settles and closes through `pqtlsn-sol` (the seat fee to the seat's owner, the rent back).

It prints one JSON line per round: the request, the state, the value and its date, whether it was recorded, the bounty
paid, the Latest after it, the transactions and their compute units.

With `--tally ADDR` it also `Attest`s each FULFILLED reading to that Tally before the request is closed.

**As run** on a local validator (Agave 4.0.2, 2026-12-10): the base program and `pqtlsn-feeds`, deployed `--final`
(authority none); two seat daemons (seats A and B); api.kraken.com under its key of the day.
- The topic `https://api.kraken.com/0/public/Time`, `/result/unixtime`, `max_skew_s` 600, created with
  `pqtlsn-sol feeds create-topic` (8,478 CU). A sponsorship of both seats: 0.1 DREGG a second, cap 50 DREGG,
  1,000 DREGG in the vault (16,439 CU).
- Three keeper rounds (one with seat A, two with seat B), each FULFILLED and recorded: the session 6.1 to 6.8 s, 8.5 to
  9.2 s in all, 10 transactions and 257k to 260k CU a round (the base's `Open` is 180k of it); `Record` with one
  sponsorship 11,100 CU. Bounties 1.7, 3.4 and 2.9 DREGG: 17, 34 and 29 seconds of accrual, paid in full (fresh).
- A reader, `pqtlsn-sol feeds read --rpc http://127.0.0.1:28899,http://localhost:28899 --topic T --seat A,B --k 2
  --spki KEY --median 0`, returned the median of the two seats' readings with the older date. `agree` on the same
  accounts refused `TooFew` (the value moves); an unpinned key gave `TooFew`; one endpoint was refused. The two URLs
  are distinct hosts by the fetcher's rule and one validator in fact.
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
2. Its own pins: the feeds program id, the topics, the seats, the server keys, k and the ages. Seat sets should be
   one per operator the reader believes independent. Nothing on-chain can tell two operators apart.
3. The base program's code, and the feeds program's immutability.

```rust
pub struct Account<'a> { pub owner: [u8; 32], pub address: [u8; 32], pub data: &'a [u8] }

pub struct Pins<'a> {
    pub feeds_program: [u8; 32],
    pub topics: &'a [[u8; 32]],             // Topic account addresses the reader accepts
    pub seats: &'a [[u8; 32]],              // seats the reader trusts
    pub keys: &'a [([u8; 32], [u8; 32])],   // (topic, spki_sha256) pairs the reader accepts (the default)
    pub name_only: bool,                    // explicit opt-in: accept any key for a topic's name, aged per key
    pub min_key_age_s: u64,                 // with name_only: record_unix - first_unix of the reading's key
    pub refuse_concurrent_keys: bool,       // with name_only: refuse when another key of the same Latest was seen within max_age_s
    pub k: u8,                              // readings required, >= 1
    pub max_age_s: u64,                     // now - date_unix must not exceed this
    pub distinct_seats: bool,               // across several topics, count one reading per seat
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
2. magic `PQFLAT01` and length 616, else `Magic`;
3. `address` = PDA `["latest", topic, seat]` under `feeds_program`, else `Address`;
4. `topic ∈ pins.topics` and `seat ∈ pins.seats`, else `Pin`;
5. no address twice, else `Duplicate`.

Then each account is either **fresh**, or skipped (skipping is not an error):
- skipped if `now − date_unix > max_age_s`, or if `date_unix > now + FUTURE_S`;
- **key, by default:** skipped unless `(topic, spki_sha256) ∈ pins.keys`;
- **key, with `name_only`:**
  - the entry of `keys[]` whose `spki` is `spki_sha256` must exist, and must satisfy
    `record_unix − first_unix ≥ min_key_age_s`, else the account is skipped;
  - with `refuse_concurrent_keys`, if another entry has `last_unix ≥ now − max_age_s`, refuse the call with
    `ConcurrentKeys`.

With `distinct_seats`, only the newest fresh reading per seat is kept.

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

**What k means.** With key pins, a forged value needs k listed seats, each with any prover, or a stolen server key.
With `name_only`, add: or one WebPKI-valid key for the name, held and recorded under for `min_key_age_s`. Per-key age
stops a new key, not a patient one.

**`signed`: reading a SignedValue (idea K).**
1. `agree` over the key topic's Latests, under the reader's k, seat pins and key pins, gives the root. **Any fresh
   Latest carrying another root refuses (`KeyDisagree`).** A disagreement fails closed, which is how a revocation
   lands.
2. The SignedValue's owner, magic and PDA must check. Its `root` must equal that root. At least k of its `seats` must
   be pinned, and its `spki` must be a pinned key of the key topic (any, with `name_only`); else `Signed`.
3. `now − timestamp ≤ max_age_s`, and `timestamp ≤ now + FUTURE_S`; else `Signed`.

### 4.1 The fetcher `pqtlsn-feeds-fetch`

`std`. It gives the reader accounts as the chain holds them.
- It is configured with at least two JSON-RPC endpoints on distinct hosts and the cluster's genesis hash. It refuses
  fewer endpoints, two on one host, and any endpoint whose `getGenesisHash` is another.
- Per account it reads `getAccountInfo` at `finalized` from every endpoint, and returns the account only if every
  endpoint gives the same owner and the same bytes (or all say it does not exist). Endpoints a few slots apart can
  disagree on an account written in between: it retries (three attempts by default), then refuses.
- It returns `Fetched { owner, address, data }`, whose `account()` is the reader's `Account`.

"Distinct hosts" is URL-host distinctness. Two front ends of one provider are one failure domain, and the operator's
choice of endpoints is part of what it trusts. `pqtlsn-sol feeds read --rpc URL,URL ...` is a reader built on it.

## 5. The example escrow `pqtlsn-escrow-example`

A separate, immutable program. It holds two parties' stakes, in DREGG only, and settles them on readings of a topic. It
is an example of the evidence ladder, not a product. Its documentation says that:
- it is for a value fixed once, read after `not_before`;
- it is unsuitable where a stake exceeds what the DREGG pool absorbs;
- its client refuses topics whose value is the DREGG price.

A party's seat must be software that party runs, from its own origin. A browser-tab seat whose page the opponent serves
is the opponent's seat.

### 5.1 Account `Bet`

The PDA is `["bet", party_a, party_b, id u64]`. The vault is the PDA `["bvault", bet]` (Token-2022, the mint, authority =
the bet). The length is 800.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQXBET01` |
| 8 | 1 | bump |
| 9 | 1 | vault bump |
| 10 | 1 | `state`: 0 PROPOSED, 1 ACTIVE, 2 WINDOW, 3 SETTLED, 4 REFUNDED |
| 11 | 1 | `rule`: 1 GE, 2 GT, 3 LE, 4 LT (decimal compare with the strike); 5 EQ (bytes equal the strike). True favours A. |
| 12 | 1 | `q` (1..=`n_neutral`) |
| 13 | 1 | `n_neutral` (1..=8) |
| 14 | 1 | `n_keys` (0..=4; ≥ 1 unless `name_only`) |
| 15 | 1 | `name_only` |
| 16 | 1 | `strike_kind` |
| 17 | 1 | `strike_len` |
| 18 | 2 | `for_a`: bitmap over seat indices of evidence favouring A |
| 20 | 2 | `for_b`: the same for B |
| 22 | 2 | reserved |
| 24 | 32 | `topic` (the Topic's address, for display) |
| 56 | 32 | `party_a` |
| 88 | 32 | `party_b` |
| 120 | 8 | `id` |
| 128 | 8 | `stake_a` |
| 136 | 8 | `stake_b` |
| 144 | 8 | `not_before` (unix; the reading's `Date` must be at least this) |
| 152 | 8 | `accept_deadline_slot` |
| 160 | 8 | `window_slots` |
| 168 | 8 | `expiry_slot` |
| 176 | 8 | `window_end_slot` |
| 184 | 128 | `strike` |
| 312 | 32 | `topic_id`: the topic's terms, as in §1.1 |
| 344 | 32 | `seat_a`: A's own seat (index 0) |
| 376 | 32 | `seat_b`: B's own seat (index 1) |
| 408 | 256 | `neutral[8]` (indices 2..9) |
| 664 | 128 | `keys[4]`: SPKI hashes |
| 792 | 8 | reserved |

**Seat indices.** 0 is `seat_a`, 1 is `seat_b`, and 2 to 9 are the neutral seats. Evidence is one bit per (seat, side).
At most 20 bits can ever be set, and no evidence can crowd out another.

### 5.2 Instructions

- **Tag 0, `Propose`.**
  - Accounts: `[party_a s w, bet w, vault w, seat_a, seat_b, neutral × n, a_token w, mint, token_program, system]`.
  - Data: every term above, plus the topic's terms `(name, template_digest, query_index, query, max_skew_s)` and the
    topic's address.
  - Checks:
    - the topic address is the feeds PDA of `topic_id` computed from those terms;
    - `rule` is valid for `strike_kind`;
    - `seat_a` passes R7 with owner `party_a`, and `seat_b` passes R7 with owner `party_b`;
    - the neutral seats pass R7, are distinct, and are distinct from `seat_a` and `seat_b`;
    - `1 ≤ q ≤ n_neutral` (design R3: at least one neutral seat);
    - the key terms as for a Tally;
    - `expiry_slot > accept_deadline_slot + window_slots`.
  - Effect: deposit `stake_a`; PROPOSED.
- **Tag 1, `Accept`.**
  - Accounts: `[party_b s, bet w, vault w, b_token w, mint, token_program]`.
  - Checks: PROPOSED, `slot ≤ accept_deadline_slot`.
  - Effect: deposit `stake_b`; ACTIVE.
  - B's signature here is its signature on every term, including its own seat, the neutral list, `q` and the keys.
- **Tag 2, `CancelUnaccepted`.**
  - Accounts: `[payer s, bet w, vault w, a_token w, mint, token_program, party_a w]`. Permissionless.
  - Checks: PROPOSED, `slot > accept_deadline_slot`.
  - Effect: refund A; close, rent to `party_a`.
- **Tag 3, `Submit`.**
  - Accounts: `[payer s, bet w, request, seat]`. Anyone may submit.
  - Data: the topic's terms. The escrow recomputes `topic_id` and requires it to equal `bet.topic_id`. **The Bet keeps
    its topic:** closing the Topic account cannot stop evidence.
  - Checks:
    1. ACTIVE or WINDOW.
    2. `slot + window_slots ≤ expiry_slot`, so every window closes by expiry.
    3. `reading(terms, request, seat)` succeeds (feeds §0.1, the library function).
    4. `date ≥ not_before`.
    5. Unless `name_only`: `spki ∈ keys`.
    6. `seat` is one of the Bet's seats, at index `j`.
  - Side: the value's side under `rule`. Decimal values compare exactly: both are parsed as in `median` at scale 18,
    and anything that does not parse is refused.
  - Refused: evidence for A from `seat_a` (index 0), and evidence for B from `seat_b` (index 1). A party's own seat
    vouching for it is worth nothing.
  - Effect:
    - if the bit `j` of the side's bitmap is already set, refuse (nothing new);
    - else set it;
    - on the first bit: WINDOW, `window_end_slot = slot + window_slots`;
    - on a later bit: `window_end_slot = max(window_end_slot, slot + window_slots)`;
    - log the request address.
- **Tag 4, `Concede`.**
  - Accounts: `[loser s, bet w, vault w, winner_token w, mint, token_program]`.
  - Checks: ACTIVE or WINDOW; the signer is A or B.
  - Effect: pay both stakes to the other party; SETTLED.
- **Tag 5, `Settle`.**
  - Accounts: `[payer s, bet w, vault w, a_token w, b_token w, mint, token_program]`.
  - Checks: WINDOW and `slot > window_end_slot`, or ACTIVE and `slot > expiry_slot`.
  - Effect: apply the table below.
- **Tag 6, `Close`.**
  - Accounts: `[payer s, bet w, vault w, party_a w, mint, token_program]`. Permissionless.
  - Checks: SETTLED or REFUNDED, and the vault empty.
  - Effect: rent to `party_a`.

### 5.3 Settlement table

`O(A)` means `seat_b` (B's own seat) favours A: bit 1 of `for_a`. `O(B)` means `seat_a` favours B: bit 0 of `for_b`.
`N(X)` is the number of neutral bits (indices 2..9) in X's bitmap.

| # | Evidence when `Settle` runs | Outcome |
|---|---|---|
| 0 | `Concede` came first | the winner has both stakes |
| 1 | `O(X)` and not `O(Y)` | X gets both stakes, whatever the neutral bits (the opponent's own seat outranks the neutral seats) |
| 2 | `O(A)` and `O(B)` | refund each its stake (contested) |
| 3 | neither `O`; `N(X) ≥ q` and `N(Y) = 0` | X gets both stakes |
| 4 | neither `O`; `N(A) > 0` and `N(B) > 0` | refund (contested) |
| 5 | neither `O`; `0 < N(X) < q`, `N(Y) = 0` | refund |
| 6 | no evidence, `slot > expiry_slot` | refund |

No row takes anything from a seat, or from anyone but the two parties, and only under terms both signed.

A loser that refuses to run its own seat leaves no `O` evidence against itself, and the bet is then decided by the
neutral seats.

## 6. Tests

The program is built for LiteSVM against the base id `[0x9d; 32]` and genesis `[7; 32]` (the header of
`sol/client/tests/feeds.rs` has the command; the `.so` goes to `sol/target/deploy/litesvm`). The base's request and
seat accounts are written byte for byte as `pqtlsn_sol_wire::account` lays them out, owned by the base id: the feeds
program only reads them. `e2e.rs` records a request the base program itself fulfilled.

```sh
cd sol
cargo test -p pqtlsn-feeds-read --lib          # reading rule, bounty, agree/median, key tree (14)
cargo test -p pqtlsn-feeds-fetch --lib         # the fetcher (2)
cargo test -p pqtlsn-sol-client --test feeds   # the program (18)
cargo test -p pqtlsn-sol-client --test e2e a_fulfilled_request_is_a_feeds_reading
```

1. `Record` accepts a FULFILLED one-seat joint request and refuses each check of §0.1 alone
   (`feeds_record_takes_a_reading_and_refuses_each_check_alone`):
   another program and a request magic no build knows (R1; a retired layout is still read:
   `a_request_of_a_retired_layout_is_still_a_reading`); UNANSWERED and RELEASED (R2); another server name (R3); another
   template (R4); another query, and the query at another index (R5); another seat's request (R6); a closed seat's
   tombstone and a seat of another program (R7); a proved tail, a prover-held tail and a fact (R8); `Date = 0` (R9);
   `Date` older than `max_skew_s` and more than `FUTURE_S` ahead (R10); an equal or older `Date` (`NotNewer`). A query
   at index 1 of a two-query request records for a topic of index 1.
2. Key history (`feeds_the_key_history_keeps_runs_on_the_chain_clock`): readings alternating between two keys leave
   each key's `first_unix` unchanged; a key unseen for `RUN_GAP_S` starts a new run; a fifth key replaces the least
   recently seen; a reading whose server `Date` is back-dated by `max_skew_s` does not age its key.
3. The bounty:
   - (a) a lone keeper at `cap / rate` and at twice that is paid exactly `cap`
     (`feeds_the_bounty_is_the_cap_after_cap_over_rate_and_never_more`);
   - (b) a reading of age `(max_skew + 60) / 2` is paid half, and the next fresh reading one second later the other
     half and that second's accrual (`feeds_a_stale_reading_is_paid_less_and_the_rest_stays_banked`);
   - (c) over a long run of random record times, ages and terms changes the program pays exactly what the model
     pays, and in total at most `rate × T + cap` at the highest terms in force
     (`feeds_the_program_pays_what_the_bounty_model_pays_over_a_random_run`, and the library's
     `total_paid_never_exceeds_rate_times_time_plus_cap`);
   - (d) a front-runner who sends another keeper's request cannot name its own account; the requester is paid
     (`feeds_a_front_runner_who_sends_anothers_request_pays_the_requester`);
   - (d') a third party who records the keeper's reading first with no sponsorships does not consume its bounty: the
     keeper's Record of the same request is paid, once; the same reading again pays nothing; another request of the same
     `Date` is refused (`feeds_a_reading_recorded_without_sponsorships_still_pays_its_requester_once`);
   - (e) with banked accrual 1,000 at rate 10, a noticed cut keeps it as an amount (trimmed by a lower cap), and a
     raise does not multiply it (`feeds_terms_changes_keep_the_accrual_and_cuts_wait_for_notice`);
   - several sponsorships add up; the same sponsorship twice, an unlisted seat and another topic's sponsorship are
     refused; `Sponsor` refuses duplicate seats, zero terms and an account that is not a live seat
     (`feeds_several_sponsorships_add_up_and_only_listed_seats_are_paid`).
4. `SetTerms`: a cut does not apply before `NOTICE_S`, a raise applies at once, only the funder sets terms. `Withdraw`
   before `NOTICE_S` is refused; the vault pays meanwhile; a sponsorship with a balance does not close; anyone closes
   an empty one, the rent to the funder (`feeds_withdrawal_waits_for_notice_and_the_sponsorship_closes_empty`).
5. Tally:
   - k readings and no contradiction give FINAL only a full window after the last attestation; at q, FINAL at once
     (`feeds_a_tally_proposes_at_k_and_finalizes_a_full_window_after_the_last_attestation`);
   - one contradiction gives CONTESTED, which waiting never finalizes, then FINAL at q
     (`feeds_a_contradiction_contests_and_q_settles_it`);
   - a window below `MIN_WINDOW_SLOTS`, `2q ≤ n`, `k > q` and no key without `name_only` are refused at creation; the
     same seat twice, an unpinned key and an unlisted seat are refused; eight distinct values are all recorded; VOID
     at expiry; `name_only` takes any key; a reading before `not_before` is refused
     (`feeds_tally_refusals_void_and_eight_values`);
   - after `CloseTally` the address holds the tombstone, the same terms are refused and other terms land at another
     address (`feeds_a_closed_tally_leaves_a_tombstone_and_its_terms_are_never_reused`).
6. `PostSigned` (`feeds_a_source_signs_its_own_values_under_keys_the_seats_notarized`,
   `feeds_post_signed_refuses_latests_that_do_not_vouch_alike_and_non_key_topics`):
   - a correct Jorts signature with one Latest passes; with three Latests from distinct seats, all three are recorded;
     the reader's `signed` accepts the value under its pins;
   - refused: a reused leaf; an equal or older timestamp; a timestamp more than `FUTURE_S` ahead; a signature made
     with another genesis in the message; a key at another position than the Latests' root; Latests under two server
     keys; a Latest carrying another root; the same Latest twice; a topic whose template is not at
     `/.well-known/pqtlsn-key`; a stale Latest.
7. The reader library (`sol/feeds/read`):
   - `agree` with k = 2 over three accounts (two equal, one different) returns the pair and the older date; with two
     pairs it refuses `Ambiguous`;
   - an account at a non-PDA address, of another owner, twice, or of an unpinned seat is refused;
   - by default a reading under an unpinned key is skipped; so is a reading older than `max_age_s` or more than
     `FUTURE_S` ahead;
   - with `name_only`, a young key is skipped, an old one counts, and `refuse_concurrent_keys` refuses two recent
     keys but not a key last seen before `max_age_s`;
   - `distinct_seats` counts a seat's newest reading only.

   `median`:
   - `0.0421`, `0.0423` and `0.05` at scale 6 give 42,300 (the middle one); a `max_spread` of 7,000 refuses `Spread` (they span 7,900), 7,900 does not;
   - two valid numbers and one malformed reading at k = 2 return the lower of the two (42,100);
   - `1e3` alone at k = 1 is `TooFew`.
8. The fetcher: two endpoints that disagree on one byte give no account; one endpoint, two on one host, or one of
   another cluster are refused.
9. `Topic`: created once at its terms, showing its question; a skew of 60 or above 86,400, an invalid query, a query
   index past `MAX_QUERIES`, and a template not under its digest are refused. `CloseLatest` waits `RETENTION_S` and
   pays only the recorded payer; `CloseTopic` waits for both counts to reach 0
   (`feeds_latests_and_topics_close_only_when_unused_and_pay_their_payer`).
10. The escrow: §5 and `docs/ESCROW.md`.

## 7. Costs at 2026-12-09 prices

SOL $61.13, DREGG $0.0007032. Rent is mainnet-beta's as read on 2026-12-09: 2,575 lamports a byte with 128 bytes of
overhead (`solana rent 165` = 754,475 lamports).

| Account | Bytes | Rent |
|---|---|---|
| Topic, 200-byte template | 812 | 0.00242 SOL ($0.15) |
| Latest | 616 | 0.00192 SOL ($0.12) |
| Sponsorship, plus its vault | 608 + 165 | 0.00265 SOL ($0.16) |
| Tally | 1,960 | 0.00538 SOL ($0.33); its tombstone keeps 0.00035 SOL |
| SourceKey (one per key tree) | 8,320 | 0.02175 SOL ($1.33) |
| SignedValue | 624 | 0.00194 SOL ($0.12) |

**Per refresh of one seat.** One base request, about $0.226 in all. That is mostly the 300-DREGG seat fee and the
builders' 15 DREGG on it; `Record` ($0.0003) is included.

**Per signed value (idea K).**
- the first value of a label pays the SignedValue's rent once ($0.12), and the first value under a key tree pays the
  SourceKey's ($1.33);
- each later value is one transaction ($0.0003 plus fees), about 78k CU, mostly the Jorts check;
- each tree gives 65,536 values (64 keys of 1,024 leaves), after which the source publishes a new root and keepers
  notarize it (one refresh per seat, $0.226 each). A source posting every minute refreshes its root about every 45
  days.
