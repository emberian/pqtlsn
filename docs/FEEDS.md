# pqtlsn-feeds: specification

**This is a specification. Nothing in it is built.**

It is meant for an outside developer to implement and for us to review. It specifies three things that read the
sol-pqtlsn program's accounts and hold no authority over that program:
- a feeds program, `pqtlsn-feeds`, with Topic, Latest, Sponsorship, Fact and SignedValue;
- a reader library, `pqtlsn-feeds-read`;
- an example escrow program, `pqtlsn-escrow-example`.

The design and its reasons are in `pqtlsn-research/SOL_PQTLSN_DESIGN_v3_2026-12-09.md` §5. Its open questions apply
here, especially:
- Q1: name pinning against a mis-issued certificate;
- Q2: the default escrow can be refused by the losing side;
- Q4: proved tails;
- Q8: seats do not yet check the fee.

**What it is written against.** The base layouts in `crates/pqtlsn-sol-wire`:
- request `PQSLREQ6`;
- seat set `PQSLSTS5` (content-addressed, in flight);
- several queries per request (in flight).

Use the crate's constants and functions, never copied numbers. Offsets quoted here are for orientation only.
`docs/LAYOUTS.md` is generated from the crate. If the base changes a magic, this program refuses the new layout until
it is updated. That is intended.

## 0. Conventions

**Encoding.**
- Integers are little-endian.
- `Keccak` is Keccak-256 (`sol_keccak256`).
- "PDA(seeds)" is the program-derived address of the seeds plus a trailing bump byte, under the program named.

**Every account:**
- opens with an 8-byte magic whose last two characters are a version;
- is created at its PDA;
- is refused by every instruction unless all of these hold: the owner is this program, the length is exact (or at
  least the header, where the account has a variable tail), and the magic matches.

**Account lists.** `s` marks a signer and `w` writable. A list is fixed per instruction. Instruction data starts with a
one-byte tag. A retired tag is never reused.

**Tokens.** All token amounts are DREGG, in base units, through Token-2022 accounts of the same pinned mint the base
program uses (`chain::dregg_decimals`). Transfers use `TransferChecked` with the mint's decimals.

**Constants:**

| Name | Value | Meaning |
|---|---|---|
| `BASE_PROGRAM` | the sol-pqtlsn program id, fixed at build | |
| `NOTICE_S` | 600 | the notice on cuts and withdrawals (ember: no longer notice than this minimum) |
| `FRESH_S` | 60 | an answer this young is paid in full |
| `MAX_SEATS` | 8 | seats per Sponsorship or Fact |
| `QUERY_SIZE` | `pqtlsn_sol_wire::account::request::QUERY_SIZE` (196) | |
| `MAX_TEMPLATE` | 4,096 | |
| `RETENTION_S` | 7,776,000 (90 days) | how long an unrefreshed Latest is kept |

### 0.1 The reading rule: when a base request counts as a reading of a topic

`Record`, `Attest`, `PostSigned` and the escrow's `Submit` share this check, written `reading(topic, request,
seat_set)`. It returns `(seat_owner, kind, value, date, spki, commit_slot, requester)`, or refuses.

| # | Check | Read from |
|---|---|---|
| R1 | `request` is owned by `topic.base_program`, its magic is exactly the base's request magic, and its length is the layout's | request account |
| R2 | `STATE == FULFILLED` (every query matched) | `request::STATE` |
| R3 | `digest::server_id(topic.name, request.SPKI_SHA256) == request.SERVER_ID` | the base's `digest::server_id` |
| R4 | `request.TEMPLATE == topic.template_digest` | |
| R5 | `request.N_QUERIES > topic.query_index`, and the request's query bytes at `QUERY + query_index × QUERY_STRIDE` equal `topic.query`, byte for byte | |
| R6 | `request.SEAT_SET == seat_set.address` | |
| R7 | `seat_set` is owned by `BASE_PROGRAM` with the seat-set magic, `N == 1`, `T == 1`, and `CREATOR == seat 0's OWNER`. `request.THRESHOLD == 1`. | seat-set account |
| R8 | the value: `account::result(request, topic.query_index)` gives `kind` and `value`; `date = RESULT_DATE` with `date ≠ 0` | |
| R9 | `\|date − clock.unix_timestamp\| ≤ topic.max_skew_s` | Clock sysvar |
| R10 | **once the base stores a request policy**: request shape = joint record, disclosure = full response. Until then every FULFILLED request is joint, because the base's `Commit` refuses any split. When the base starts accepting splits without recording them, this program must refuse every request it cannot classify. | design Q4, Q5 |

Why R7 needs `CREATOR == OWNER`: a seat set's creator may close it when idle, cutting every pin to it. That creator
must be the seat's own operator.

Any mode is accepted, self-proving or pool.

## 1. Accounts

### 1.1 Topic: a question

The PDA is `["topic", topic_id]`, where:

```
topic_id = Keccak("pqtlsn-feeds/topic/v1" ‖ base_program (32) ‖ name_len u8 ‖ name ‖ template_digest (32)
                  ‖ query_index u8 ‖ query (QUERY_SIZE) ‖ max_skew_s u32)
```

Its length is `HEAD (668) + template_len`.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFTOP01` |
| 8 | 1 | bump |
| 9 | 1 | `name_len` (1..=255) |
| 10 | 1 | `query_index` (0..`MAX_QUERIES`) |
| 11 | 1 | reserved, 0 |
| 12 | 4 | `max_skew_s` (61..=86,400) |
| 16 | 4 | `latest_count`: Latest accounts of this topic |
| 20 | 4 | `ref_count`: Sponsorships, Facts and SignedValues naming it |
| 24 | 2 | `query_len` (= `QUERY_SIZE`) |
| 26 | 2 | `template_len` (0..=4,096) |
| 28 | 4 | reserved |
| 32 | 32 | `base_program` |
| 64 | 32 | `template_digest` (`digest::template_digest` of the encoded template) |
| 96 | 32 | `topic_id` |
| 128 | 32 | `payer` (gets the rent back) |
| 160 | 255 | `name`, zero-padded |
| 415 | 1 | reserved |
| 416 | 252 | `query`, zero-padded past `query_len` |
| 668 | `template_len` | the encoded template (`pqtlsn_tls::request::encode_template`) |

### 1.2 Latest: the newest reading of a topic from one seat

The PDA is `["latest", topic, seat_set]`. Its length is 400.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFLAT01` |
| 8 | 1 | bump |
| 9 | 1 | `kind` (the extractor's type code; 0 for a byte range) |
| 10 | 1 | `len` (0..=128) |
| 11 | 1 | reserved |
| 12 | 4 | `count`: readings recorded |
| 16 | 32 | `topic` |
| 48 | 32 | `seat_set` |
| 80 | 32 | `seat_owner` |
| 112 | 8 | `date_unix`: the server's `Date` |
| 120 | 8 | `spki_first_date`: the `Date` of the first reading in the current unbroken run of `spki_sha256` |
| 128 | 8 | `commit_slot` |
| 136 | 8 | `record_unix`: the clock at `Record` |
| 144 | 32 | `spki_sha256`: the key the session saw |
| 176 | 32 | `request`: the request account the reading came from |
| 208 | 32 | `keeper`: that request's `REQUESTER` |
| 240 | 32 | `payer` (gets the rent back) |
| 272 | 128 | `value`, zero-padded past `len` |

### 1.3 Sponsorship: money pointed at a topic

The PDA is `["sponsor", topic, funder, id u64]`. Its vault is the PDA `["svault", sponsorship]`, a Token-2022 account
of the mint whose authority is the sponsorship PDA. The length is 480.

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
| 152 | 256 | `seats[8]`: one-seat set addresses, distinct, unused slots zero |
| 408 | 64 | `last_paid[8]`: unix seconds, one clock per listed seat |
| 472 | 8 | reserved |

### 1.4 Fact: a value settled by counting seats

The PDA is `["fact", creator, id u64]`. The length is 1,800.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFFCT01` |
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
| 80 | 8 | `id` |
| 88 | 8 | `not_before` (unix; the answer's `Date` must be at least this) |
| 96 | 8 | `window_slots` |
| 104 | 8 | `expiry_slot` |
| 112 | 8 | `proposed_slot` |
| 120 | 8 | `retain_slots`: how long after expiry it must stay readable |
| 128 | 256 | `seats[8]` |
| 384 | 8 × 176 | `values[8]`, each laid out below |
| 1,792 | 8 | reserved |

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

Eight value slots are enough because each listed seat attests once. A forger cannot fill the slots ahead of the true
value.

Constraints at creation:
- `1 ≤ k ≤ q ≤ n_seats`, and `2q > n_seats`;
- `window_slots ≥ 1`;
- `expiry_slot > now + window_slots`.

### 1.5 SignedValue: a value the source signed itself (idea K)

The PDA is `["signed", key_topic, label (32)]`. The length is 288.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQFSIG01` |
| 8 | 1 | bump |
| 9 | 1 | `len` (0..=128) |
| 10 | 6 | reserved |
| 16 | 32 | `key_topic` |
| 48 | 32 | `label`: the source's name for the series |
| 80 | 32 | `pubkey`: the ed25519 key that signed it |
| 112 | 8 | `timestamp`: the source's, unix seconds |
| 120 | 8 | `post_slot` |
| 128 | 128 | `value` |
| 256 | 32 | `payer` |

**A key topic** is a Topic whose stored template satisfies all of these:
- `template_len > 0`;
- its decoded plaintext starts with exactly `GET /.well-known/pqtlsn-key HTTP/1.1\r\n`;
- its private-range count is 0;
- its query extracts a JSON string of exactly 64 lowercase hex characters: the ed25519 public key.

What the source signs:

```
msg = "pqtlsn-feeds/k/v1" ‖ key_topic (32) ‖ label (32) ‖ timestamp i64 ‖ len u8 ‖ value (len)
```

## 2. Instructions of `pqtlsn-feeds`

The common errors are: `NotOwner`, `BadMagic`, `BadAddress`, `BadData`, `NotReading(Rn)` (which check of §0.1
failed), `NotNewer`, `NotListed`, `TooEarly`, `WrongState`, `InUse`, `NotSigner`.

### 2.1 Tag 0, `CreateTopic`

Accounts: `[payer s w, topic w, system]`.

Data: `name_len u8, name, template_digest (32), query_index u8, query (QUERY_SIZE), max_skew_s u32, template_len u16,
template`.

Checks:
1. `name_len` is in 1..=255.
2. `max_skew_s` is in 61..=86,400.
3. `query_index < MAX_QUERIES`.
4. `query` passes `pqtlsn_sol_extract::Query::validate`.
5. If `template_len > 0`: `digest::template_digest(template) == template_digest`.
6. `topic` is the PDA of `topic_id`.
7. The account does not exist yet. Two creators of one question meet at one address; the second fails harmlessly.

Effect: write every field; `payer` = payer.

### 2.2 Tag 1, `Record`

Accounts: `[payer s w, topic, latest w, request, seat_set, keeper_token w, mint, token_program, system, (sponsorship w,
vault w) × m]`, with `m` from 0 to 8.

Data: none.

Checks:
1. `topic` is a Topic.
2. `reading(topic, request, seat_set)` succeeds (§0.1).
3. `latest` is the PDA `["latest", topic, seat_set]`. If it does not exist, create it, paid by `payer`, set
   `topic`, `seat_set` and `payer`, and increment `topic.latest_count`. If it exists: `date > latest.date_unix`,
   strictly; else `NotNewer`.
4. `keeper_token` is a Token-2022 account of the mint whose owner is `request.REQUESTER`. It is checked only if
   `m > 0`.
5. For each pair: `sponsorship.topic == topic`; `vault` is the sponsorship's vault PDA; the pairs are distinct;
   `seat_set` is listed in the sponsorship (index `i`), else `NotListed`.

Effect on `latest`:
- if `spki ≠ latest.spki_sha256` or `count == 0`: `spki_first_date = date`;
- then set `spki_sha256 = spki`, `kind`, `len`, `value`, `date_unix = date`, `commit_slot`, `record_unix = now`,
  `request`, `keeper = request.REQUESTER`, `seat_owner`;
- `count += 1`.

Effect per sponsorship: first apply matured pending terms (§2.4), then pay the bounty (§3) from `vault` to
`keeper_token`. The bounty goes to the request's `REQUESTER`, whoever sends the transaction.

### 2.3 Tag 2, `Sponsor`

Accounts: `[funder s w, sponsorship w, vault w, topic w, funder_token w, mint, token_program, system]`.

Data: `id u64, rate u64, cap u64, n u8, seats (n × 32), amount u64`.

Checks:
1. `topic` is a Topic.
2. `n` is in 1..=8.
3. `seats` are distinct and nonzero. Each is a seat set of `BASE_PROGRAM` with `N == T == 1` and
   `CREATOR == OWNER` (so money is not pointed at slots that can never record).
4. `rate > 0` and `cap > 0`.
5. The PDAs are correct, and the accounts do not exist.

Effect:
- create the sponsorship and the vault, with the vault authority = the sponsorship;
- `last_paid[i] = now` for every listed seat;
- transfer `amount` from `funder_token`;
- `topic.ref_count += 1`.

### 2.4 Tag 3, `TopUp`; tag 4, `SetTerms`

`TopUp`, accounts `[from s, sponsorship, vault w, from_token w, mint, token_program]`, data `amount u64`. Anyone may
top up. It transfers to the vault.

`SetTerms`, accounts `[funder s, sponsorship w]`, data `rate u64, cap u64`, both > 0. The signer must be `funder`.
- If `rate ≥ current rate` and `cap ≥ current cap`: applied at once, and any pending terms are cleared.
- Otherwise the new terms are pending: `pending_rate`, `pending_cap`, `pending_terms_at = now + NOTICE_S`. They
  replace any earlier pending terms.

Pending terms apply in any instruction that touches the sponsorship, once `now ≥ pending_terms_at`. They then govern
the whole unpaid accrual from that moment (§3). A keeper whose session began before the notice has `NOTICE_S` to
record under the old terms.

### 2.5 Tag 5, `RequestWithdraw`; tag 6, `Withdraw`; tag 7, `CloseSponsorship`

`RequestWithdraw`, accounts `[funder s, sponsorship w]`, data `amount u64` (`u64::MAX` = everything). Sets
`pending_withdraw = amount` and `pending_withdraw_at = now + NOTICE_S`, replacing any earlier request. The vault keeps
paying bounties meanwhile.

`Withdraw`, accounts `[funder s, sponsorship w, vault w, funder_token w, mint, token_program]`:
- requires `pending_withdraw_at ≠ 0` and `now ≥ pending_withdraw_at`;
- transfers `min(pending_withdraw, vault balance)` to `funder_token`;
- clears the request.

`CloseSponsorship`, accounts `[funder s w, sponsorship w, vault w, mint, token_program]`:
- requires a vault balance of 0;
- closes the vault, then the account, with the rent to `funder`;
- `topic.ref_count −= 1`. The topic is passed writable as an extra trailing account: `[..., topic w]`.

### 2.6 Tag 8, `CloseLatest`; tag 9, `CloseTopic`

`CloseLatest`, accounts `[payer s w, latest w, topic w]`. The signer must be `latest.payer`, and
`now − latest.record_unix ≥ RETENTION_S`. It closes the account, with the rent to the payer, and decrements
`topic.latest_count`.

`CloseTopic`, accounts `[payer s w, topic w]`. The signer must be `topic.payer`, with `latest_count == 0` and
`ref_count == 0`. It closes the account, with the rent to the payer.

### 2.7 Tag 10, `CreateFact`; tag 11, `Attest`; tag 12, `FinalizeFact`; tag 13, `CloseFact`

`CreateFact`, accounts `[creator s w, fact w, topic w, system]`.

Data: `id u64, not_before i64, window_slots u64, expiry_slot u64, retain_slots u64, n u8, k u8, q u8, seats (n × 32)`.

Checks: the constraints of §1.4; the seats as in `Sponsor` check 3; the PDA. Effect: `state = OPEN` and
`topic.ref_count += 1`.

`Attest`, accounts `[payer s, fact w, topic, request, seat_set]`.

Checks:
1. `fact.topic == topic`.
2. `reading(topic, request, seat_set)` succeeds.
3. `date ≥ fact.not_before`.
4. `seat_set` is `fact.seats[i]`, and bit `i` of `counted` is clear.
5. `state ∈ {OPEN, PROPOSED, CONTESTED}`.
6. `slot ≤ expiry_slot`.

Effect:
1. Find the value slot with equal `(kind, len, value)`, or take the next free one (record `first_request` and
   `earliest_date = date`).
2. Set seat bit `i` in that slot and in `counted`. Set `earliest_date = min(earliest_date, date)`.
3. Then, with `c(v)` the popcount of a slot's seats:
   - if some `c(v) ≥ q`: FINAL(v), whatever the state;
   - else if `n_values ≥ 2`: CONTESTED;
   - else if `state == OPEN` and `c(v) ≥ k`: PROPOSED, `proposed_slot = slot`.

`FinalizeFact`, accounts `[payer s, fact w]`. Anyone may call it.
- PROPOSED, `n_values == 1`, and `slot > proposed_slot + window_slots`: FINAL(that value).
- Otherwise, if `state ∉ {FINAL, VOID}` and `slot > expiry_slot`: VOID.
- Otherwise `TooEarly`.

`CloseFact`, accounts `[creator s w, fact w, topic w]`: `state ∈ {FINAL, VOID}` and
`slot > expiry_slot + retain_slots`. It closes the account, with the rent to the creator, and
`topic.ref_count −= 1`.

What a consumer reads: `state == FINAL` and `values[final_index]`. VOID means "no value". Each consumer must define
what VOID does for it.

### 2.8 Tag 14, `PostSigned` (idea K)

Accounts: `[payer s w, key_topic w, signed w, latest, instructions_sysvar, system]`.

Data: `label (32), timestamp i64, len u8, value (len), pubkey (32)`.

Checks:
1. `key_topic` is a key topic (§1.5).
2. `latest` is a Latest of `key_topic` at its PDA. Its `kind` is a JSON string and its value is 64 lowercase hex
   characters decoding to exactly `pubkey`.
3. The instruction immediately before this one in the transaction:
   - is the Ed25519 program's;
   - verifies exactly one signature;
   - has its signature, public key and message offsets all naming that instruction itself (each instruction index
     field `u16::MAX`);
   - holds `pubkey`, and a message equal to `msg` of §1.5 built from this instruction's data.

   This is the known pitfall of introspection: an offset into another instruction would let a signature over other
   bytes pass. Refuse it.
4. `|timestamp − clock| ≤ key_topic.max_skew_s`.
5. If `signed` exists: `timestamp > signed.timestamp`.

Effect: create `signed` if needed (with `key_topic.ref_count += 1`); write `pubkey`, `timestamp`, `post_slot`,
`len` and `value`.

Revocation: the source publishes a new key at the path. Once keepers record it, the readers' `agree` over the key
topic returns the new key, and values under the old key no longer match. Latency is the key topic's refresh cadence
(design Q15).

## 3. The bounty

At `Record`, for sponsorship `S` and listed seat index `i`, with `now` the clock's unix time and `date` the reading's
`Date`. Arithmetic is in `u128` and saturates.

```
elapsed  = now − S.last_paid[i]                          // 0 if negative
accrued  = min(S.cap, S.rate × elapsed)
age      = max(0, now − date)
paid     = accrued                                        if age ≤ FRESH_S
         = 0                                              if age ≥ topic.max_skew_s
         = accrued × (topic.max_skew_s − age) / (topic.max_skew_s − FRESH_S)   otherwise (floor)
paid     = min(paid, vault balance)
unpaid   = accrued − paid
S.last_paid[i] = now − floor(unpaid / S.rate)             // the unpaid part stays accrued
transfer paid from the vault to keeper_token               // skipped if 0
```

What this gives, and what to test:
- **The cap.** Waiting past `cap / rate` earns nothing more, so a lone keeper's best interval is `cap / rate`.
- **Budget.** Over any interval of length `T` a sponsorship pays at most `rate × T + cap`.
- **Freshness.** A stale or late reading earns less, and leaves the rest of the accrual for the next keeper. It
  cannot reset a clock it did not use.
- **One-shot use.** `rate = cap` means the whole bounty accrues one second after creation, so "I need this value
  now" needs no other instruction.
- **Several sponsorships** of one `(topic, seat)` add up. The keeper lists them all in one `Record`.

## 4. The reader library `pqtlsn-feeds-read`

`no_std`, no allocation. It depends only on `pqtlsn-sol-wire` and the extractor's type codes. Two calls.

```rust
pub struct Account<'a> { pub owner: [u8; 32], pub address: [u8; 32], pub data: &'a [u8] }

pub struct Pins<'a> {
    pub feeds_program: [u8; 32],
    pub topics: &'a [[u8; 32]],     // Topic account addresses the reader accepts
    pub seat_sets: &'a [[u8; 32]],  // one-seat sets the reader trusts
    pub k: u8,                      // readings required, >= 1
    pub max_age_s: u64,             // now - date_unix must not exceed this
    pub min_key_age_s: u64,         // date_unix - spki_first_date must reach this (0 = no continuity rule)
    pub distinct_seats: bool,       // across several topics, count one reading per seat set
}

pub struct Agreed<'a> { pub kind: u8, pub value: &'a [u8], pub date_unix: u64, pub count: u8 }
pub struct Median { pub value: i128, pub scale: u8, pub date_unix: u64, pub count: u8 }

pub enum Refusal { Owner, Magic, Address, Pin, Duplicate, TooFew, Ambiguous, NotANumber, Spread }

pub fn agree<'a>(pins: &Pins, accounts: &[Account<'a>], now_unix: i64) -> Result<Agreed<'a>, Refusal>;
pub fn median(pins: &Pins, accounts: &[Account], now_unix: i64, scale: u8, max_spread: Option<u128>)
    -> Result<Median, Refusal>;
```

Per account, both calls check, in this order:
1. owner = `feeds_program`, else `Owner`;
2. magic `PQFLAT01` and length 400, else `Magic`;
3. `address` = PDA `["latest", topic, seat_set]` under `feeds_program`, else `Address`;
4. `topic ∈ pins.topics` and `seat_set ∈ pins.seat_sets`, else `Pin`;
5. no address twice, else `Duplicate`.

Then each account is either **fresh**, or skipped (skipping is not an error):
- skipped if `now − date_unix > max_age_s`;
- skipped if `date_unix − spki_first_date < min_key_age_s`.

With `distinct_seats`, only the newest fresh reading per seat set is kept.

**`agree`.**
1. Group the fresh readings by equal `(kind, len, value)`.
2. If exactly one group has `count ≥ k`, return it, with `date_unix` the *oldest* date in the group.
3. If two groups reach `k`, refuse with `Ambiguous`. If none does, `TooFew`.

**`median`.**
1. Every fresh reading must be of kind NUMBER (`pqtlsn_sol_extract::TYPE_NUMBER`), and its bytes must match
   `-?[0-9]+(\.[0-9]+)?`. An exponent, any other kind, or an `i128` overflow at `scale` decimals gives `NotANumber`.
2. Extra fraction digits are truncated toward zero.
3. Need `count ≥ k`, else `TooFew`.
4. Sort, and return the lower median (index `(count − 1) / 2`), with `date_unix` the oldest date of the readings
   used.
5. If `max_spread` is set and `max − min > max_spread`, refuse with `Spread`.

Neither call returns a value without its date. **Source plurality** is the same calls with several topics in `pins`.
The reader makes the topics commensurable (same unit, same field meaning).

**Reading a SignedValue (idea K)**, a recipe, not a third call:
1. `agree` over the key topic's Latests, with the reader's k and `min_key_age_s`, gives the key.
2. The SignedValue's owner, magic and PDA must check, and its `pubkey` must equal that key.
3. The reader checks `now − timestamp` against its own maximum age.

## 5. The example escrow `pqtlsn-escrow-example`

A separate program. It holds two parties' stakes, in DREGG only, and settles them on readings of a topic. It is an
example of the evidence ladder, not a product.

### 5.1 Account `Bet`

The PDA is `["bet", party_a, party_b, id u64]`. The vault is the PDA `["bvault", bet]` (Token-2022, the mint,
authority = the bet). The length is 1,128.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic `PQXBET01` |
| 8 | 1 | bump |
| 9 | 1 | vault bump |
| 10 | 1 | `state`: 0 PROPOSED, 1 ACTIVE, 2 WINDOW, 3 SETTLED, 4 REFUNDED |
| 11 | 1 | `rule`: 1 GE, 2 GT, 3 LE, 4 LT (decimal compare with the strike); 5 EQ (bytes equal the strike). True favours A. |
| 12 | 1 | `q` (0 = no neutral count; the default) |
| 13 | 1 | `n_neutral` (0..=8; 0 is the default) |
| 14 | 1 | `inconsistency`: 0 REFUND (default), 1 SPLIT, 2 EARLIEST_DATE, 3 LATEST_DATE |
| 15 | 1 | `n_evidence` (0..=10) |
| 16 | 1 | `extensions` |
| 17 | 1 | `strike_kind` |
| 18 | 1 | `strike_len` |
| 19 | 5 | reserved |
| 24 | 32 | `topic` (a pqtlsn-feeds Topic) |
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
| 312 | 256 | `neutral[8]`: one-seat set addresses both parties accepted |
| 568 | 10 × 56 | `evidence[10]`, each laid out below |

Each entry of `evidence` is 56 bytes:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | `tier` |
| 1 | 1 | `side` (0 A, 1 B) |
| 2 | 1 | `neutral_index` (0xff for tier 1) |
| 3 | 5 | reserved |
| 8 | 8 | `date` |
| 16 | 32 | `request` |
| 48 | 8 | `slot` |

Evidence is copied in at `Submit`, because requests get closed.

### 5.2 Instructions

- **Tag 0, `Propose`.**
  - Accounts: `[party_a s w, bet w, vault w, topic, a_token w, mint, token_program, system]`.
  - Data: every term above.
  - Checks: `topic` is a feeds Topic; `rule` is valid for `strike_kind`; the neutral seats are distinct one-seat
    sets with `CREATOR == OWNER`; `q ≤ n_neutral`; `expiry_slot > accept_deadline_slot + window_slots`.
  - Effect: deposit `stake_a`; PROPOSED.
- **Tag 1, `Accept`.**
  - Accounts: `[party_b s, bet w, vault w, b_token w, mint, token_program]`.
  - Checks: PROPOSED, `slot ≤ accept_deadline_slot`.
  - Effect: deposit `stake_b`; ACTIVE.
  - B's signature here is its signature on the terms. Both parties have then signed every field, including any
    neutral list and `q`. That is the "opt-in both parties sign".
- **Tag 2, `CancelUnaccepted`.**
  - Accounts: `[party_a s w, bet w, vault w, a_token w, mint, token_program]`.
  - Checks: PROPOSED, `slot > accept_deadline_slot`.
  - Effect: refund A; close.
- **Tag 3, `Submit`.**
  - Accounts: `[payer s, bet w, topic, request, seat_set]`. Anyone may submit.
  - Checks:
    1. ACTIVE or WINDOW.
    2. `slot + window_slots ≤ expiry_slot`, so every window closes by expiry.
    3. `reading(topic, request, seat_set)` succeeds (feeds §0.1).
    4. `date ≥ not_before`.
    5. The request is not already in `evidence`.
    6. Fewer than 10 entries.
  - Side: the value's side under `rule`. Decimal values compare exactly: both parsed as in `median` at scale 18,
    and anything that does not parse is refused.
  - Tier:
    - **tier 1** if the seat set's `CREATOR` and seat 0's `OWNER` are both the party the evidence goes *against*;
    - **tier 2** if `seat_set ∈ neutral`;
    - otherwise refused (evidence for X against X's own seat is worth nothing).
  - A neutral seat counts at most once per side.
  - Effect: append the entry. On the first entry: WINDOW, `window_end_slot = slot + window_slots`. On a later
    entry: `window_end_slot = max(window_end_slot, slot + window_slots)`, at most 10 extensions.
- **Tag 4, `Concede`.**
  - Accounts: `[loser s, bet w, vault w, winner_token w, mint, token_program]`.
  - Checks: ACTIVE or WINDOW; the signer is A or B.
  - Effect: pay both stakes to the other party; SETTLED.
- **Tag 5, `Settle`.**
  - Accounts: `[payer s, bet w, vault w, a_token w, b_token w, mint, token_program]`.
  - Checks: WINDOW and `slot > window_end_slot`, or ACTIVE and `slot > expiry_slot`.
  - Effect: apply the table below.
- **Tag 6, `Close`.**
  - Accounts: `[party_a s w, bet w, vault w, mint, token_program]`.
  - Checks: SETTLED or REFUNDED, and the vault empty.
  - Effect: rent to A.

### 5.3 Settlement table

`T1(X)` means some tier-1 entry favours X. `N(X)` is the number of distinct neutral seats with an entry favouring X.

| # | Evidence when `Settle` runs | Default terms (`n_neutral = 0`, `q = 0`, REFUND) | Opt-in terms, as both signed |
|---|---|---|---|
| 0 | `Concede` came first | the winner has both stakes | the same |
| 1 | `T1(X)`, not `T1(Y)` | X gets both stakes | the same, whatever the neutral entries |
| 2 | `T1(A)` and `T1(B)`: the server is proved inconsistent | refund each its stake | `SPLIT`: each gets half of `stake_a + stake_b`; `EARLIEST_DATE` / `LATEST_DATE`: the side whose tier-1 entry has the earliest (latest) `date` wins; equal dates refund |
| 3 | no tier 1; `N(X) ≥ max(q, 1)` and `N(Y) = 0` | — (no neutral list) | X wins |
| 4 | no tier 1; `N(X) ≥ q` and `N(Y) < q`, with `q ≥ 1` | — | X wins |
| 5 | no tier 1; any other combination of neutral entries | — | refund |
| 6 | no evidence, `slot > expiry_slot` | refund | refund |

Rows 3 and 4 move stakes on a count of neutral seats. They exist only if both parties signed a neutral list and `q`.

No row takes anything from a seat, or from anyone but the two parties, and only under terms both signed.

Note: with default terms, a party whose own seat refuses to take part leaves no tier-1 evidence against itself, so the
bet refunds at expiry (design Q2).

## 6. Tests the implementation must pass

Each test is filtered by name and runs against the base program's LiteSVM fixture.

1. `Record` accepts a FULFILLED one-seat request and refuses each of these, one check of §0.1 at a time:
   - another server name;
   - another template;
   - another query or query index;
   - a two-seat set;
   - a set whose creator is not its seat's owner;
   - `Date = 0`;
   - `Date` outside `max_skew_s`;
   - an older or equal `Date`;
   - an UNANSWERED request;
   - a request of another program.
2. The bounty:
   - (a) a lone keeper at `cap / rate` and at twice that is paid exactly `cap`;
   - (b) a reading of age `(max_skew + 60) / 2` is paid half, and the next fresh reading one second later is paid
     the other half;
   - (c) over a long run of random record times and ages, total paid ≤ `rate × T + cap`;
   - (d) a front-runner who sends another keeper's request gets nothing; the requester does.
3. `SetTerms`: a cut does not apply before `NOTICE_S`, and a raise applies at once. `Withdraw` before `NOTICE_S` is
   refused.
4. `Fact`:
   - k readings and no contradiction give FINAL after the window;
   - one contradiction gives CONTESTED, then FINAL at q;
   - VOID at expiry;
   - the same seat twice is refused;
   - eight distinct values can all be recorded.
5. `PostSigned`:
   - a correct precompile instruction passes;
   - each of these is refused: an instruction whose message offset points into another instruction; a key not
     equal to the Latest's; an older timestamp; a template not at `/.well-known/pqtlsn-key`.
6. The reader library:
   - `agree` with k = 2 over three accounts (two equal, one different) returns the pair and the older date;
   - with two pairs it refuses `Ambiguous`;
   - an account at a non-PDA address is refused;
   - a young key is skipped.

   `median`:
   - `0.0421`, `0.0423` and `0.05` at scale 6 give 42,100;
   - `1e3` is `NotANumber`.
7. The escrow: one test per row of §5.3, plus the `Submit` refusals:
   - evidence against one's own seat;
   - after `expiry_slot − window_slots`;
   - the same request twice.

## 7. Costs at 2026-12-09 prices

SOL $61.13, DREGG $0.0007032, rent 5,080 lamports a byte with 128 bytes of overhead.

| Account | Bytes | Rent |
|---|---|---|
| Topic, 200-byte template | 868 | 0.00506 SOL ($0.31) |
| Latest | 400 | 0.00268 SOL ($0.16) |
| Sponsorship, plus its vault | 480 + 165 | 0.00458 SOL ($0.28) |
| Fact | 1,800 | 0.00979 SOL ($0.60) |
| SignedValue | 288 | 0.00211 SOL ($0.13) |
| Bet, plus its vault | 1,128 + 165 | 0.00787 SOL ($0.48) |

**Per refresh of one seat.** One base request (about $0.216, mostly the 300-DREGG seat fee) plus `Record`
($0.0003).

**Per signed value (idea K).** One transaction with two signatures ($0.0006).
