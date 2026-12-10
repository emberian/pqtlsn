# pqtlsn-feeds: specification

**This is a specification. Nothing in it is built.**

It is meant for an outside developer to implement and for us to review. It specifies four things that read the
sol-pqtlsn program's accounts and hold no authority over that program:
- a feeds program, `pqtlsn-feeds`, with Topic, Latest, Sponsorship, Tally, SignedValue and SourceKey;
- a reader library, `pqtlsn-feeds-read`;
- a fetcher, `pqtlsn-feeds-fetch`;
- an example escrow program, `pqtlsn-escrow-example`.

The design and its reasons are in `pqtlsn-research/SOL_PQTLSN_DESIGN_v4_2026-12-09.md` §5, with every outside
critique point decided in its §9. The base is one seat per session (design R1): a reading is one seat's word, and k
comes from the reader combining independent readings.

**What it is written against.** The base layouts in `crates/pqtlsn-sol-wire`:
- the request magic `account::request::MAGIC` (`PQSLREQ7` when this was written), with the policy fields
  `REQUEST_SHAPE` and `DISCLOSURE` and up to eight queries;
- the seat account `account::seat::MAGIC`: one seat, created by its own owner (`CreateSeat`), paid its seat fees
  directly at settlement, addressed by its contents, and tombstoned when closed.

The request magic was `PQSLREQ8` and the seat magic `PQSLSEA1` in the shared tree when this was written (the one-seat
lane, not yet on `main`; `main` had `PQSLREQ7` and the multi-seat `PQSLSTS5`). Follow whatever the crate says when
you build.

Use the crate's constants and functions, never copied numbers. Offsets quoted here are for orientation;
`docs/LAYOUTS.md` is generated from the crate.

**Base layout changes.** The base never changes a magic in place. When the base's request magic changes, this program
refuses the new layout (R1), and a new version of this program is deployed beside the old one. Requests under the old
magic stay readable by the old program.

**Upgrade authority.** `pqtlsn-feeds` and `pqtlsn-escrow-example` are deployed **immutable** (final, no upgrade
authority). A reader pinning the program id pins its code.

## 0. Conventions

**Encoding.**
- Integers are little-endian.
- `Keccak` is Keccak-256 (`sol_keccak256`).
- "PDA(seeds)" is the program-derived address of the seeds plus a trailing bump byte, under the program named.

**Every account:**
- opens with an 8-byte magic whose last two characters are a version;
- is created at its PDA;
- is refused by every instruction unless the owner is this program, the length is exact (or at least the header,
  where the account has a variable tail), and the magic matches.

**Account lists.** `s` marks a signer and `w` writable. A list is fixed per instruction. Instruction data starts with a
one-byte tag. A retired tag is never reused.

**Closes.** Every close is **permissionless** once its condition holds. Rent always goes to the account's recorded
payer (or creator, funder, party), never to the signer.

**Tokens.** All token amounts are DREGG, in base units, through Token-2022 accounts of the same pinned mint the base
program uses (`chain::dregg_decimals`). Transfers use `TransferChecked` with the mint's decimals.

**Constants:**

| Name | Value | Meaning |
|---|---|---|
| `BASE_PROGRAM` | the sol-pqtlsn program id, fixed at build | |
| `NOTICE_S` | 600 | notice on cuts and withdrawals |
| `FRESH_S` | 60 | an answer this young is paid in full |
| `FUTURE_S` | 60 | the most a reading's `Date`, or a source's timestamp, may be ahead of the chain clock |
| `MAX_SEATS` | 8 | seats per Sponsorship, Tally, Bet's neutral list, or SignedValue |
| `MAX_KEYS` | 4 | server keys (SPKI hashes) pinned in a Tally or Bet; keys tracked per Latest |
| `RUN_GAP_S` | 172,800 | a key unseen this long starts a new run |
| `MIN_WINDOW_SLOTS` | 9,000 | the shortest Tally window (about an hour) |
| `QUERY_SIZE` | `pqtlsn_sol_wire::account::request::QUERY_SIZE` (196) | |
| `MAX_TEMPLATE` | 4,096 | |
| `RETENTION_S` | 7,776,000 (90 days) | how long an unrefreshed Latest, a SignedValue or an unused SourceKey is kept |

### 0.1 The reading rule: when a base request counts as a reading of a topic

`Record`, `Attest`, `PostSigned` and the escrow's `Submit` share this check, written `reading(terms, request,
seat)`. Here `terms` is the topic's `(name, template_digest, query_index, query, max_skew_s)`, read from a Topic
account or (in the escrow) from instruction data checked against a stored `topic_id`. It returns
`(seat_owner, kind, value, date, spki, commit_slot, requester)`, or refuses with the number of the check that failed.

| # | Check | Read from |
|---|---|---|
| R1 | `request` is owned by `BASE_PROGRAM`, its magic is exactly `request::MAGIC`, and its length is at least the layout's | request account |
| R2 | `STATE == FULFILLED` (every query matched, design R12) | `request::STATE` |
| R3 | `digest::server_id(terms.name, request.SPKI_SHA256) == request.SERVER_ID` | |
| R4 | `request.TEMPLATE == terms.template_digest` | |
| R5 | `request.N_QUERIES > terms.query_index`, and the request's query bytes at `QUERY + query_index × QUERY_STRIDE` equal `terms.query`, byte for byte | |
| R6 | `request.SEAT == seat.address` | |
| R7 | `seat` is owned by `BASE_PROGRAM` with `seat::MAGIC` (not the tombstone); `seat_owner = seat.OWNER` | seat account |
| R8 | `request.REQUEST_SHAPE == SHAPE_JOINT` and `request.DISCLOSURE == DISCLOSE_FULL`. Topics refuse both tail shapes and facts (design R5). | request policy |
| R9 | the value: `account::result(request, terms.query_index)` gives `kind` and `value`; `date = RESULT_DATE`, `date ≠ 0` | |
| R10 | `clock.unix_timestamp − date ≤ terms.max_skew_s`, and `date ≤ clock.unix_timestamp + FUTURE_S` | Clock sysvar |

`spki` is `request.SPKI_SHA256`: the key the session saw. The reading rule accepts any key. Key pins are applied by
whoever relies on the reading (§4, the Tally, the Bet).

Why the seat account is enough for R7: only its owner can create or close it, so no third party can list a seat in
something it later closes (design R10). A closed seat leaves a tombstone, so a pinned address never names another
key.

Why R10 bounds the future: a `Date` far ahead would block every honest reading on the same Latest until real time caught
up, and would be paid as perfectly fresh.

Any mode is accepted. Pool requests are joint by the base's rule (design §2.3).

**What a seat does not yet check.** Seats are to refuse requests below their own minimum seat fee (design R6). That
check is not built in the base. Until it is, a listed seat can be drafted for nothing by a zero-fee request.

### 0.2 Negatives, for consumers outside this program

This program takes FULFILLED readings only. A consumer that wants "the server had no such value at this time" may use
an UNANSWERED request only when all of these hold (design R4):
- `RESULT_DATE ≠ 0`;
- `RESULT_CODE` is 48 (`TargetNotFound`), 46 (`TargetTypeMismatch`, which includes `null` where another type was asked)
  or 45 (`TargetNotScalar`);
- `RESULT_QUERY` is the query the consumer designates;
- every other query of the request matched (code 0 in its result row).

Each of those codes arises only after the status line (200: any other status fails at code 5 with no `Date` read) and
after the content-type check (code 22). So a challenge page, a 403, a 429 or a 5xx is never a negative.

## 1. Accounts

### 1.1 Topic: a question

The PDA is `["topic", topic_id]`, where:

```
topic_id = Keccak("pqtlsn-feeds/topic/v1" ‖ base_program (32) ‖ name_len u8 ‖ name ‖ template_digest (32)
                  ‖ query_index u8 ‖ query (QUERY_SIZE) ‖ max_skew_s u32)
```

Its length is `HEAD (668) + template_len`. The template's bytes are required, so every topic shows its question.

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
| 416 | 252 | `query`, zero-padded past `query_len` |
| 668 | `template_len` | the encoded template (`pqtlsn_tls::request::encode_template`) |

A topic is pinned by name. Which server keys count is the reader's (or the Tally's, or the Bet's) pin, not the topic's,
so one topic survives a key rotation.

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
the mint whose authority is the sponsorship PDA. The length is 544.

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
| 536 | 8 | reserved |

### 1.4 Tally: a value settled by counting seats

The PDA is `["tally", terms_digest]`, where

```
terms_digest = Keccak("pqtlsn-feeds/tally/v1" ‖ creator (32) ‖ topic (32) ‖ not_before i64 ‖ window_slots u64
                      ‖ expiry_slot u64 ‖ retain_slots u64 ‖ n u8 ‖ k u8 ‖ q u8 ‖ seats (n × 32)
                      ‖ name_only u8 ‖ n_keys u8 ‖ keys (n_keys × 32))
```

So a Tally's address is its terms. A consumer derives the address from the terms it requires, and needs to check
nothing else about them. When closed, the account shrinks to the 8-byte tombstone `PQFTALXX` and keeps that rent for
good. No Tally is ever made again at that address.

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
| 161 | 1 | `n_keys` (0..=4; ≥ 1 unless `name_only`) |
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
- `name_only ∈ {0, 1}`; if 0, then `1 ≤ n_keys ≤ 4`, distinct.

A Tally compares bytes. It is for a value that is fixed once published, such as a settled result. It is not for a
moving price: honest seats reading a moving value never agree.

### 1.5 SourceKey and SignedValue: values a source signs itself (idea K)

**A key topic** is a Topic whose stored template satisfies all of these:
- its decoded plaintext starts with exactly `GET /.well-known/pqtlsn-key HTTP/1.1\r\n`;
- its private-range count is 0;
- its query extracts a JSON string of exactly 80 lowercase hex characters: a Jorts Everyday80 public key
  (`jorts::PK_LEN` = 40 bytes, seed then root), as the base uses for seats.

The name must be one the source alone controls. A path on shared hosting binds nothing, and the reader judges this; the
program cannot.

**SourceKey.** The PDA is `["skey", key_topic, pubkey (40)]`. It keeps the key's used leaves. The length is 256.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFSKY01` |
| 8 | 1 | bump |
| 9 | 7 | reserved |
| 16 | 32 | `key_topic` |
| 48 | 40 | `pubkey` |
| 88 | 128 | `leaves`: bitmap of the 1,024 leaves used on-chain |
| 216 | 8 | `last_unix`: the clock at the last `PostSigned` under this key |
| 224 | 32 | `payer` |

**SignedValue.** The PDA is `["signed", key_topic, label (32)]`. The length is 600.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFSIG01` |
| 8 | 1 | bump |
| 9 | 1 | `len` (0..=128) |
| 10 | 1 | `n_seats` (1..=8): Latests that vouched for the key |
| 11 | 5 | reserved |
| 16 | 32 | `key_topic` |
| 48 | 32 | `label`: the source's name for the series |
| 80 | 40 | `pubkey`: the Jorts key that signed it |
| 120 | 8 | `timestamp`: the source's, unix seconds |
| 128 | 8 | `post_slot` |
| 136 | 32 | `spki`: the server key every vouching Latest was read under |
| 168 | 128 | `value` |
| 296 | 32 | `payer` |
| 328 | 256 | `seats[8]`: the seats of the vouching Latests |
| 584 | 8 | `post_unix` |
| 592 | 8 | reserved |

What the source signs, with a leaf of its Jorts key, is `Keccak` of:

```
"pqtlsn-feeds/k/v2" ‖ genesis (32) ‖ feeds_program (32) ‖ key_topic (32) ‖ label (32) ‖ timestamp i64 ‖ len u8 ‖ value (len)
```

Genesis and program are inside, so a signature made for one cluster or deployment is worthless on another.

## 2. Instructions of `pqtlsn-feeds`

The common errors are: `NotOwner`, `BadMagic`, `BadAddress`, `BadData`, `NotReading(Rn)` (which check of §0.1 failed),
`NotNewer`, `NotListed`, `NotPinned`, `TooEarly`, `WrongState`, `InUse`, `NotSigner`, `LeafUsed`.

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
7. The account does not exist yet. Two creators of one question meet at one address, and the second fails harmlessly.

Effect: write every field; `payer` = payer.

### 2.2 Tag 1, `Record`

Accounts: `[payer s w, topic, latest w, request, seat, keeper_token w, mint, token_program, system, (sponsorship w,
vault w) × m]`, with `m` from 0 to 8.

Data: none.

Checks:
1. `topic` is a Topic.
2. `reading(topic, request, seat)` succeeds (§0.1).
3. `latest` is the PDA `["latest", topic, seat]`.
   - If it does not exist: create it, paid by `payer`; set `topic`, `seat` and `payer`; increment
     `topic.latest_count`.
   - If it exists: `date > latest.date_unix`, strictly, else `NotNewer`.
4. `keeper_token` is a Token-2022 account of the mint whose owner is `request.REQUESTER`. It is checked only if
   `m > 0`.
5. For each pair: `sponsorship.topic == topic`; `vault` is the sponsorship's vault PDA; the pairs are distinct;
   `seat` is listed in the sponsorship (index `i`), else `NotListed`.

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

Effect per sponsorship: first apply matured pending terms (§2.4), then pay the bounty (§3) from `vault` to
`keeper_token`. The bounty goes to the request's `REQUESTER`, whoever sends the transaction.

### 2.3 Tag 2, `Sponsor`

Accounts: `[funder s w, sponsorship w, vault w, topic w, funder_token w, mint, token_program, system]`.

Data: `id u64, rate u64, cap u64, n u8, seats (n × 32), amount u64`.

Checks:
1. `topic` is a Topic.
2. `n` is in 1..=8.
3. `seats` are distinct and nonzero. Each is a seat of `BASE_PROGRAM` that passes R7.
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

Pending terms apply in any instruction that touches the sponsorship, once `now ≥ pending_terms_at`, at
`t = pending_terms_at`.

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
- requires `pending_withdraw_at ≠ 0` and `now ≥ pending_withdraw_at`;
- transfers `min(pending_withdraw, vault balance)` to `funder_token`;
- clears the request.

`CloseSponsorship`, accounts `[payer s, funder w, sponsorship w, vault w, mint, token_program, topic w]`.
- Permissionless. It requires a vault balance of 0 and `funder` equal to the recorded funder.
- It closes the vault, then the account, with the rent to `funder`, and `topic.ref_count −= 1`.

A funder that lost its key leaves its vault paying the bounties it was funded for. Nobody else has a claim on it.

### 2.6 Tag 8, `CloseLatest`; tag 9, `CloseTopic`

`CloseLatest`, accounts `[payer_signer s, payer w, latest w, topic w]`. Permissionless.
- Requires `now − latest.record_unix ≥ RETENTION_S` and `payer` = `latest.payer`.
- Closes the account, with the rent to the payer, and decrements `topic.latest_count`.

`CloseTopic`, accounts `[payer_signer s, payer w, topic w]`. Permissionless.
- Requires `latest_count == 0`, `ref_count == 0` and `payer` = `topic.payer`.
- Closes the account, with the rent to the payer.

Closing a Topic never stops evidence for a Bet, because the Bet keeps its topic's terms (§5).

### 2.7 Tag 10, `CreateTally`; tag 11, `Attest`; tag 12, `FinalizeTally`; tag 13, `CloseTally`

`CreateTally`, accounts `[creator s w, tally w, topic w, system]`.

Data: `not_before i64, window_slots u64, expiry_slot u64, retain_slots u64, n u8, k u8, q u8, seats (n × 32), name_only
u8, n_keys u8, keys (n_keys × 32)`.

Checks:
- the constraints of §1.4;
- the seats as in `Sponsor` check 3;
- the account at `["tally", terms_digest]` holds neither a Tally nor a tombstone.

Effect: `state = OPEN`; `topic.ref_count += 1`.

`Attest`, accounts `[payer s, tally w, topic, request, seat]`.

Checks:
1. `tally.topic == topic`.
2. `reading(topic, request, seat)` succeeds.
3. `date ≥ tally.not_before`.
4. Unless `name_only`: `spki ∈ tally.keys`, else `NotPinned`.
5. `seat` is `tally.seats[i]`, and bit `i` of `counted` is clear.
6. `state ∈ {OPEN, PROPOSED, CONTESTED}`.
7. `slot ≤ expiry_slot`.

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

**What a consumer does:**
1. Derive the address from the terms it requires (topic, seats, k, q, window, expiry, keys or `name_only`).
2. Check owner and magic `PQFTAL01`.
3. Require `state == FINAL` and read `values[final_index]`.

VOID means "no value", and each consumer must define what VOID does for it. A consumer that runs no watcher should
require `k = q`.

### 2.8 Tag 14, `PostSigned` (idea K)

Accounts: `[payer s w, key_topic w, source_key w, signed w, clock, system, latest × m]`, with `m` from 1 to 8.

Data: `label (32), timestamp i64, len u8, value (len), pubkey (40), signature (jorts::SIG_LEN = 868)`. It fits a v1
transaction (4,096 bytes).

Checks:
1. `key_topic` is a key topic (§1.5).
2. Each `latest`:
   - is a Latest of `key_topic` at its PDA;
   - its `kind` is a JSON string, and its value is 80 lowercase hex characters decoding to exactly `pubkey`;
   - `now − latest.date_unix ≤ key_topic.max_skew_s`;
   - all have distinct `seat`, and all have the same `spki_sha256`.
3. The Jorts Everyday80 signature verifies over the message of §1.5 under `pubkey` (the base's `jorts` verifier, about
   73.5k CU). Its leaf index is clear in `source_key.leaves`, else `LeafUsed`.
4. `timestamp ≤ now + FUTURE_S` and `now − timestamp ≤ key_topic.max_skew_s`.
5. If `signed` exists: `timestamp > signed.timestamp`.

Effect:
- create `source_key` if needed, set the leaf's bit, and set `last_unix = now`;
- create `signed` if needed (with `key_topic.ref_count += 1`);
- write `pubkey`, `timestamp`, `post_slot`, `post_unix`, `len`, `value`, `spki`, `n_seats` and `seats`.

The SignedValue records which seats vouched for the key and under which server key. A program reading it applies its
own k, seat pins and key pins to those fields.

**Revocation.** The source publishes a new key at the path. Once keepers record it, any fresh Latest of a pinned seat
carries a key other than the old one, and a reader that follows §4's recipe refuses the old key at once.

### 2.9 Tag 15, `CloseSignedValue`; tag 16, `CloseSourceKey`

`CloseSignedValue`, accounts `[payer_signer s, payer w, signed w, key_topic w]`. Permissionless.
- Requires `now − signed.post_unix ≥ RETENTION_S`.
- Rent to `signed.payer`; `key_topic.ref_count −= 1`.

`CloseSourceKey`, accounts `[payer_signer s, payer w, source_key w]`. Permissionless.
- Requires `now − source_key.last_unix ≥ RETENTION_S`.
- Rent to its payer.
- A SourceKey re-created for the same key starts with an empty bitmap. A source must not reuse a key it has stopped
  using, and the source's own journal is the authority on its leaves.

## 3. The bounty

At `Record`, for sponsorship `S` and listed seat index `i`, with `now` the clock's unix time and `date` the reading's
`Date` (at most `FUTURE_S` ahead, by R10). Arithmetic is in `u128` and saturates.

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

What this gives, and what to test:
- **The cap.** Waiting past `cap / rate` earns nothing more.
- **Budget.** Over any interval of length `T` a sponsorship pays at most `rate × T + cap`, because `banked ≤ cap`
  always.
- **Freshness.** A stale or late reading earns less and leaves the rest banked for the next keeper. It cannot reset a
  clock it did not use.
- **Terms changes** keep accrued amounts at the terms they accrued under (§2.4).
- **One-shot use.** `rate = cap` means the whole bounty accrues one second after creation.
- **Several sponsorships** of one `(topic, seat)` add up. The keeper lists them all in one `Record`.

**Who the keeper is, honestly.** The seat fee is paid to the seat's owner at settlement, and with it the builders'
fee of 5% of it (15 DREGG on a 300-DREGG seat fee; README "Fees") to the builders.
- A seat operator keeping its own seat pays itself 300 of the 322 DREGG a refresh costs. Its own cost is about 22 DREGG:
  the builders' 15, and SOL fees, `Record` and traffic.
- An independent keeper's cost is 322.
- At a cap of 400, the seat-keeper clears about 378 a refresh and the independent 78. The seat-keeper also profits
  after about three minutes of accrual at an hourly rate, where the independent needs 48 minutes.
- Where a listed seat keeps itself, independent keepers do not survive, and two independents racing a ripe pot each
  lose about 122.

So **the bounty pays seats for refreshing their own slot.** It buys readings, not truth: a listed seat that keeps
itself can forge at the budgeted rate, together with its own prover. The defences are outside the bounty:
- contradictions between seats are public;
- sponsors read the explorer and delist;
- readers combine seats of different operators and sources on different servers.

Sponsors should list at least two seats of different operators.

**Runway.** A consumer that relies on a sponsored topic may require a runway (vault balance over the sum of rates). A
sponsor's notice is 600 s. Notice is not liveness: a feed nobody funds fails closed, and a consumer that needs a value
brings its own reading.

## 4. The reader library `pqtlsn-feeds-read`

`no_std`, no allocation. It depends only on `pqtlsn-sol-wire` and the extractor's type codes.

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

pub enum Refusal { Owner, Magic, Address, Pin, Duplicate, TooFew, Ambiguous, Spread, ConcurrentKeys }

pub fn agree<'a>(pins: &Pins, accounts: &[Account<'a>], now_unix: i64) -> Result<Agreed<'a>, Refusal>;
pub fn median(pins: &Pins, accounts: &[Account], now_unix: i64, scale: u8, max_spread: Option<u128>)
    -> Result<Median, Refusal>;
```

Per account, both calls check, in this order:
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
   `-?[0-9]+(\.[0-9]+)?`, and it fits an `i128` at `scale` decimals. Others are skipped, not refused: one malformed
   reading must not stop k good ones.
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

**Reading a SignedValue (idea K)**, a recipe, not a third call:
1. `agree` over the key topic's Latests, with the reader's k, seat pins and key pins, gives the key. **Also refuse if
   any fresh Latest of a pinned seat carries another key.** A disagreement fails closed, which is how a revocation
   lands.
2. The SignedValue's owner, magic and PDA must check. Its `pubkey` must equal that key. At least k of its `seats` must
   be pinned, and its `spki` must be a pinned key.
3. The reader checks `now − timestamp` against its own maximum age.

### 4.1 The fetcher `pqtlsn-feeds-fetch`

`std`. It gives the reader accounts as the chain holds them.
- It is configured with at least two JSON-RPC endpoints on distinct hosts (as the base seat's `RpcChain`, which refuses
  two endpoints on one host) and the cluster's genesis hash.
- Per account it reads `getAccountInfo` at `finalized` from every endpoint, and refuses unless owner, data and the
  context slot's genesis agree across all of them.
- It returns `Account { owner, address, data }`.

"Distinct hosts" is URL-host distinctness. Two front ends of one provider are one failure domain, and the operator's
choice of endpoints is part of what it trusts.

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

## 6. Tests the implementation must pass

Each test is filtered by name and runs against the base program's LiteSVM fixture.

1. `Record` accepts a FULFILLED one-seat joint request and refuses each of these, one check of §0.1 at a time:
   - another server name;
   - another template;
   - another query or query index;
   - a two-seat;
   - a set whose creator is not its seat's owner;
   - a proved-tail, prover-held-tail or fact request;
   - `Date = 0`;
   - `Date` older than `max_skew_s`;
   - `Date` more than `FUTURE_S` ahead;
   - an older or equal `Date`;
   - an UNANSWERED request;
   - a request of another program or under another request magic.
2. Key history:
   - readings alternating between two keys leave each key's `first_unix` unchanged;
   - a key unseen for `RUN_GAP_S` starts a new run;
   - a fifth key replaces the least recently seen;
   - a reading whose server `Date` is back-dated by `max_skew_s` does not age its key.
3. The bounty:
   - (a) a lone keeper at `cap / rate` and at twice that is paid exactly `cap`;
   - (b) a reading of age `(max_skew + 60) / 2` is paid half, and the next fresh reading one second later is paid the
     other half;
   - (c) over a long run of random record times, ages and terms changes, total paid ≤ `rate × T + cap` at the
     highest terms in force;
   - (d) a front-runner who sends another keeper's request gets nothing; the requester does;
   - (e) with banked accrual 1,000 at rate 10, a noticed cut to rate 1 keeps 1,000 banked (capped by the new cap), and
     a raise does not multiply it.
4. `SetTerms`: a cut does not apply before `NOTICE_S`, and a raise applies at once. `Withdraw` before `NOTICE_S` is
   refused.
5. Tally:
   - k readings and no contradiction give FINAL only after a full window from the last attestation;
   - a window below `MIN_WINDOW_SLOTS` is refused at creation;
   - one contradiction gives CONTESTED, then FINAL at q;
   - VOID at expiry;
   - the same seat twice is refused;
   - an unpinned key is refused unless `name_only`;
   - eight distinct values can all be recorded;
   - after `CloseTally`, `CreateTally` with the same terms is refused, and a Tally with other terms lands at another
     address.
6. `PostSigned`:
   - a correct Jorts signature with one Latest passes;
   - with three Latests from distinct seats, all three are recorded;
   - each of these is refused: Latests under two server keys; a Latest carrying another key; a reused leaf; an older
     timestamp; a timestamp more than `FUTURE_S` ahead; a template not at `/.well-known/pqtlsn-key`; a signature made
     with another genesis in the message.
7. The reader library:
   - `agree` with k = 2 over three accounts (two equal, one different) returns the pair and the older date;
   - with two pairs it refuses `Ambiguous`;
   - an account at a non-PDA address is refused;
   - by default, a reading under an unpinned key is skipped;
   - with `name_only`, a young key is skipped, and `refuse_concurrent_keys` refuses two recent keys;
   - a future-dated reading is skipped.

   `median`:
   - `0.0421`, `0.0423` and `0.05` at scale 6 give 42,100;
   - two valid numbers and one malformed reading at k = 2 return the lower of the two;
   - `1e3` alone at k = 1 is `TooFew`.
8. The fetcher: two endpoints that disagree on one byte give no account.
9. The escrow, one test per row of §5.3, plus:
   - evidence for a party from its own seat is refused;
   - evidence after `expiry_slot − window_slots` is refused;
   - the same (seat, side) twice is refused, and **eleven requests from one seat followed by an opposing request from
     another seat: the opposing request is still accepted**;
   - an opponent-created seat other than the pinned one is refused;
   - **active bet → favourable `Submit` → `CloseTopic` → opposing `Submit` succeeds → `Settle` refunds** (row 2 or 4);
   - `Propose` with no neutral seat is refused;
   - `CancelUnaccepted` and `Close` by a third party succeed and pay rent to party A.

## 7. Costs at 2026-12-09 prices

SOL $61.13, DREGG $0.0007032. Rent is mainnet-beta's as read on 2026-12-09: 2,575 lamports a byte with 128 bytes of
overhead (`solana rent 165` = 754,475 lamports).

| Account | Bytes | Rent |
|---|---|---|
| Topic, 200-byte template | 868 | 0.00256 SOL ($0.16) |
| Latest | 616 | 0.00192 SOL ($0.12) |
| Sponsorship, plus its vault | 544 + 165 | 0.00249 SOL ($0.15) |
| Tally | 1,960 | 0.00538 SOL ($0.33); its tombstone keeps 0.00035 SOL |
| SourceKey | 256 | 0.00099 SOL ($0.060) |
| SignedValue | 600 | 0.00187 SOL ($0.115) |
| Bet, plus its vault | 800 + 165 | 0.00314 SOL ($0.19) |

**Per refresh of one seat.** One base request, about $0.226 in all. That is mostly the 300-DREGG seat fee and the
builders' 15 DREGG on it; `Record` ($0.0003) is included.

**Per signed value (idea K).**
- the first value of a label pays the SignedValue's rent once ($0.115), and the first value under a key pays the
  SourceKey's ($0.060);
- each later value is one transaction ($0.0003 plus fees), about 73.5k CU for the Jorts check;
- each key gives 1,023 values, after which the source publishes a new key and keepers notarize it (one refresh per
  seat, $0.226 each).
