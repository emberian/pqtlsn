# sol-pqtlsn layouts

Generated from `crates/pqtlsn-sol-wire` by

```sh
cargo run -q -p pqtlsn-sol-wire --example layouts > docs/LAYOUTS.md
```

Do not edit by hand: CI regenerates this file and fails if it differs. Every offset is in bytes; integers are little-endian.

## Accounts

The seat set and the request are PDAs of the program and open with an 8-byte magic whose last character is the layout's version: a reader compares all eight bytes and refuses anything else. Integers are little-endian.

| account | magic | seeds |
|---|---|---|
| seat set | `PQSLSTS5` (closed: `PQSLSTSX`, 8 bytes, for good) | `["seats", seats::digest(creator, genesis, t, rows)]` |
| seat set vault (Token-2022 account) | — | `["vault", seat_set]` |
| request | `PQSLREQ7` | `["request", requester, nonce (u64)]` |
| request escrow (Token-2022 account) | — | `["escrow", request]` |
| response buffer: a 32-byte head (the request's address), then the response records as the wire carried them | — | an account the submitter creates at `Commit`, named in `request::BUFFER` |

### Seat set

`pqtlsn_sol_wire::account::seats`: a header, then 4 seat records of `SEAT_LEN` bytes.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 8 | `MAGIC` | 8 |
| 8 | 32 | `CREATOR` | 32 |
| 40 | 32 | `DIGEST` | 32 |
| 72 | 32 | `GENESIS` | 32 |
| 104 | 1 | `N` | u8 |
| 105 | 1 | `T` | u8 |
| 106 | 1 | `BUMP` | u8 |
| 107 | 1 | `VAULT_BUMP` | u8 |
| 108 | 4 | `OPEN_REQUESTS` | u32 |
| 112 | 880 | `SEAT0 (seat records)` | MAX x SEAT_LEN |

Length: 992 bytes.

### Seat record (at `SEAT0 + k * SEAT_LEN`)

One seat of a set: who withdraws its fees, its Jorts Everyday80 key, and which leaves of that key signed on-chain.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 32 | `OWNER` | 32 |
| 32 | 20 | `PK_SEED` | 20 |
| 52 | 20 | `PK_ROOT` | 20 |
| 72 | 4 | `EPOCH` | u32 |
| 76 | 8 | `EARNED` | u64 |
| 84 | 128 | `LEAVES` | bitmap |
| 212 | 8 | `EXPIRY` | u64 (slot) |

Length: 220 bytes.

### Request head

`pqtlsn_sol_wire::account::request`, up to `HEAD_LEN`. After it: the `N_QUERIES` queries (`pqtlsn_sol_extract::Query`, 196 bytes each, at most 8) at `QUERY` = 1032, then the program's own state (released shares, the open's progress and the queries' extractors, `pqtlsn_sol_program::tail`), the result rows of queries 1.. at `RESULTS` (136 bytes each: code u32, kind u8, length u8, value at 8), then the template's `TEMPLATE_LEN` bytes as the account's last bytes (`request::template_bytes`; at most 4096).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 8 | `MAGIC` | 8 |
| 8 | 1 | `STATE` | u8 |
| 9 | 1 | `BUMP` | u8 |
| 10 | 1 | `ESCROW_BUMP` | u8 |
| 11 | 1 | `MODE` | u8 |
| 12 | 4 | `RELEASED_SEATS` | u32 bitmap |
| 16 | 8 | `NONCE` | u64 |
| 24 | 32 | `REQUESTER` | 32 |
| 56 | 32 | `SEAT_SET` | 32 |
| 88 | 32 | `SPKI_SHA256` | 32 |
| 120 | 32 | `SERVER_ID` | 32 |
| 152 | 32 | `TEMPLATE` | 32 |
| 184 | 32 | `SUBMITTER` | 32 |
| 216 | 32 | `STATEMENT_DIGEST` | 32 |
| 248 | 32 | `RESP_COMMIT` | 32 |
| 280 | 32 | `SATS_COMMIT` | 32 |
| 312 | 32 | `SID` | 32 |
| 344 | 4 | `N_RECORDS` | u32 |
| 348 | 1 | `THRESHOLD` | u8 |
| 349 | 1 | `ENGINE` | u8 |
| 350 | 1 | `SETTLED` | u8 |
| 351 | 1 | *unused* | |
| 352 | 8 | `CREATED_SLOT` | u64 |
| 360 | 8 | `DEADLINE_SLOT` | u64 |
| 368 | 8 | `CLAIM_SLOT` | u64 |
| 376 | 8 | `COMMIT_SLOT` | u64 |
| 384 | 8 | `PROVER_FEE` | u64 |
| 392 | 8 | `BOND` | u64 |
| 400 | 2 | `URL_LEN` | u16 |
| 402 | 238 | `URL` | bytes |
| 640 | 4 | `RESULT_CODE` | u32 |
| 644 | 1 | `RESULT_KIND` | u8 |
| 645 | 1 | `RESULT_LEN` | u8 |
| 646 | 1 | `RESULT_QUERY` | u8 |
| 647 | 1 | *unused* | |
| 648 | 8 | `RESULT_DATE` | u64 (unix s) |
| 656 | 128 | `RESULT_VALUE` | bytes |
| 784 | 8 | `RESULT_SLOT` | u64 |
| 792 | 8 | `CLAIM_WINDOW` | u64 (slots) |
| 800 | 4 | `SILENT` | u32 bitmap |
| 804 | 8 | `SEAT_FEE` | u64 |
| 812 | 4 | `WRONG` | u32 bitmap |
| 816 | 2 | `TEMPLATE_LEN` | u16 |
| 818 | 1 | `N_QUERIES` | u8 |
| 819 | 1 | `REQUEST_SHAPE` | u8 |
| 820 | 1 | `DISCLOSURE` | u8 |
| 821 | 1 | `FACT_POSTED` | u8 |
| 822 | 2 | *unused* | |
| 824 | 4 | `BUFFER_LEN` | u32 |
| 828 | 1 | `SEALED` | u8 |
| 829 | 3 | *unused* | |
| 832 | 4 | `RECONSTRUCTED` | u32 bitmap |
| 836 | 4 | `RESULTS` | u32 (offset) |
| 840 | 24 | *unused* | |
| 864 | 32 | `PAYER` | 32 |
| 896 | 32 | `PAD` | 32 |
| 928 | 32 | `BUFFER` | 32 (address) |
| 960 | 34 | `FACT_POLICY` | fact::FactPolicy |
| 994 | 32 | `FACT_DIGEST` | 32 |
| 1026 | 6 | *unused* | |

Length: 1032 bytes.

### Request states and modes

| `STATE` | value |
|---|---:|
| OPEN | 0 |
| CLAIMED | 1 |
| COMMITTED | 2 |
| RELEASED | 3 |
| FULFILLED | 4 |
| UNANSWERED | 5 |
| NO_ANSWER | 6 |
| EXPIRED | 7 |

`RESULT_CODE` of an EXPIRED request: uncommitted 1, seats silent 2.

| `MODE` | value |
|---|---:|
| pool (a prover claims with a bond) | 0 |
| self (the requester is its own prover) | 1 |

### Seat set events

`sol_log_data` with `["pqtlsn/seat", kind, seat_set (32), seat u8, epoch (u32), pk_seed || pk_root (40), expiry (u64)]`; kind register 1, rotate 2, expire 3.

## Signed bytes

### Statement `H_C`

`pqtlsn_sol_wire::statement::Statement`, tag `sol-pqtlsn/C/v6`. The seats sign these bytes with ML-DSA-87 (receipts) and their Keccak-256 (`Statement::digest`) inside each Jorts release. At most 4 seats.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 16 | `tag` | 16 |
| 16 | 32 | `program_id` | 32 |
| 48 | 32 | `genesis` | 32 |
| 80 | 32 | `sid` | 32 |
| 112 | 32 | `request_account` | 32 |
| 144 | 2 | `group` | u16 (TLS NamedGroup) |
| 146 | 2 | `suite` | u16 (TLS CipherSuite) |
| 148 | 1 | `engine` | u8 |
| 149 | 1 | `binding` | u8 (0 prover held the connection, k seat k) |
| 150 | 1 | `split` | u8 (0 joint) |
| 151 | 1 | `seats` | u8 (N) |
| 152 | 1 | `threshold` | u8 (t) |
| 153 | 1 | `release` | u8 (0 relayed, 1 chain-ordered) |
| 154 | 8 | `time_unix` | u64 |
| 162 | 32 | `server_id` | 32 |
| 194 | 32 | `transcript_id` | 32 |
| 226 | 32 | `sats_commit` | 32 |
| 258 | 32 | `template` | 32 |
| 290 | 32 | `req_commit` | 32 |
| 322 | 32 | `resp_commit` | 32 (zero under chain order) |
| 354 | 32 | `share_root` | 32 |
| 386 | 32 | `submitter` | 32 |
| 418 | 32 | `pad_commit` | 32 |
| 450 | 32 | `seat_keys` | 32 |

Length: 482 bytes.

### Seat release message

`pqtlsn_sol_wire::release::SeatRelease`: the fields a seat signs to release its share, as it read them from the request account. The Jorts Everyday80 signature is over `Keccak-256("sol-pqtlsn/release/v1" || these bytes)`.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 32 | `program_id` | 32 |
| 32 | 32 | `request` | 32 |
| 64 | 32 | `statement_digest` | 32 |
| 96 | 32 | `resp_commit` | 32 |
| 128 | 4 | `n_records` | u32 |
| 132 | 1 | `seat` | u8 |
| 133 | 32 | `share` | 32 |

Length: 165 bytes.

## Instructions

The first data byte is the tag. Account lists are in the doc comment of each tag in `crates/pqtlsn-sol-wire/src/ix.rs`; build instructions with the encoders there (and the client's `Ix`), never by hand. A retired tag is never reused.

| instruction | tag |
|---|---:|
| `ROTATE_SEAT_ROOT` | 4 |
| `CLAIM` | 7 |
| `COMMIT` | 8 |
| `RELEASE` | 9 |
| `RECONSTRUCT` | 10 |
| `SETTLE` | 12 |
| `CLOSE_REQUEST` | 13 |
| `WITHDRAW_EARNED` | 16 |
| `EXPIRE_SEAT` | 17 |
| `CLOSE_SEAT_SET` | 19 |
| `WRITE` | 23 |
| `SEAL` | 24 |
| `OPEN` | 25 |
| `CLOSE_BUFFER` | 26 |
| `CREATE_SEAT_SET` | 27 |
| `CREATE_REQUEST` | 30 |

### `COMMIT` data

`ix::commit`.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 482 | `statement` | STATEMENT_LEN |
| 483 | 4 | `buffer_len` | u32 |
| 487 | 32 | `pad` | 32 |
| 519 | 32 | `salt` | 32 |

Length: 551 bytes.

### `WRITE` data

`ix::write`, shown with eight bytes; the bytes are the rest of the data.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 4 | `offset` | u32 |
| 5 | 8 | `bytes` | rest |

Length: 13 bytes.

### `RELEASE` data

`ix::release`. The signature is Jorts Everyday80 over the seat release message's digest.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 1 | `seat` | u8 |
| 2 | 32 | `share` | 32 |
| 34 | 868 | `sig` | jorts::SIG_LEN |

Length: 902 bytes.

### `RECONSTRUCT` data

`ix::reconstruct`.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 4 | `seats` | u32 bitmap |

Length: 5 bytes.

### Data with no encoder in the crate

| instruction | data after the tag |
|---|---|
| `OPEN` | `budget u32` |
| `SEAL`, `SETTLE`, `CLOSE_REQUEST`, `CLOSE_BUFFER`, `CLOSE_SEAT_SET` | none |
| `CREATE_SEAT_SET`, `ROTATE_SEAT_ROOT`, `WITHDRAW_EARNED`, `EXPIRE_SEAT` | in the doc comment of the tag (`ix.rs`) |

### `CREATE_REQUEST` data

`ix::CreateRequest::encode` / `parse`. Offsets after `name` move with the lengths before them.

| offset | bytes | field | type |
|---:|---|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 8 | `nonce` | u64 |
| 9 | 8 | `prover_fee` | u64 |
| 17 | 8 | `seat_fee` | u64 |
| 25 | 8 | `bond` | u64 |
| 33 | 8 | `deadline_slot` | u64 |
| 41 | 8 | `claim_window` | u64 |
| 49 | 1 | `mode` | u8 |
| 50 | 1 | `shape` | u8 |
| 51 | 1 | `disclosure` | u8 |
| 52 | 34 | `fact_policy` | 34 |
| 86 | 32 | `spki_sha256` | 32 |
| 118 | 1 | `name_len` | u8 |
| 119 | name_len | `name` | name_len |
| 119 + name_len | 32 | `template` | 32 |
| 151 + name_len | 2 | `template_len` | u16 |
| 153 + name_len | template_len | `template bytes` | template_len |
| 153 + name_len + template_len | 2 | `url_len` | u16 |
| 155 + name_len + template_len | url_len | `url` | url_len |
| 155 + name_len + template_len + url_len | rest | `queries` | rest (1 to 8 `pqtlsn_sol_extract::Query`, 196 bytes each) |

## Sizes, limits and hash domains

| constant | value |
|---|---:|
| `statement::STATEMENT_LEN` | 482 |
| `statement::MAX_SEATS` | 4 |
| `jorts::PK_LEN` | 40 |
| `jorts::SIG_LEN` | 868 |
| `jorts::LEAVES` (per key) | 1024 |
| `release::SHARE_LEN` | 32 |
| `ix::COMMIT_LEN` | 551 |
| `ix::RELEASE_LEN` | 902 |
| `request::MAX_TEMPLATE` | 4096 |
| `request::MAX_URL` | 238 |
| `request::MAX_SERVER_NAME` | 255 |
| `request::RELEASE_WINDOW_SLOTS` | 150 |
| `request::MAX_BUFFER` | 66580 |
| `records::CHUNK` | 64 |
| `records::MAX_PAYLOAD` | 16640 |

Every hash is Keccak-256 with the legacy padding (`sol_keccak256`), the domain string first.

| domain | used for |
|---|---|
| `pqtlsn/server` | `digest::server_id`: the server's name and key |
| `pqtlsn/request-template` | `digest::template_digest`: the request template |
| `pqtlsn/transcript` | `digest::transcript_id` |
| `pqtlsn/sats` | `digest::sats_commitment`: the server traffic secret |
| `pqtlsn/pad` | `digest::pad_commitment`: the prover's pad |
| `pqtlsn/seat-keys` | `digest::seat_keys`: the seats' ML-DSA-87 keys |
| `pqtlsn/shares` | `digest::share_root` |
| `pqtlsn/resp/v1` | response records commitment |
| `pqtlsn/req/v1` | request records commitment |
| `pqtlsn/rhdr` | a record's header-and-tag leaf |
| `pqtlsn/chunk` | a 64-byte ciphertext chunk leaf |
| `pqtlsn/node` | a Merkle node |
| `sol-pqtlsn/release/v1` | a seat's release |
| `sol-pqtlsn/rotate/v2` | a seat's key rotation |
