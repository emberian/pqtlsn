# sol-pqtlsn layouts

sol-pqtlsn is a separate project built on pqtlsn, the notary, and shares its repository for convenience; the notary has nothing to do with Solana.

Generated from `sol/wire` by

```sh
cargo run -q -p pqtlsn-sol-wire --example layouts > docs/LAYOUTS.md
```

Do not edit by hand: CI regenerates this file and fails if it differs. Every offset is in bytes; integers are little-endian.

## Accounts

The seat and the request are PDAs of the program and open with an 8-byte magic whose last character is the layout's version: a reader compares all eight bytes and refuses anything else. Integers are little-endian.

| account | magic | seeds |
|---|---|---|
| seat | `PQSLSEA2` (closed: `PQSLSEAX` and the owner, 40 bytes, for good) | `["seat", seat::digest(owner, genesis, pk_seed, pk_root, expiry, link_key)]` |
| request | `PQSLREQD` | `["request", requester, nonce (u64)]` |
| request escrow (Token-2022 account) | — | `["escrow", request]` |
| Jorts key record: the magic alone, made when a seat is created with the key or rotates to it, never closed; a key with one is refused | `PQSLKEY1` | `["jorts-key", pk_seed, pk_root]` |
| response buffer: a 32-byte head (the request's address), then the response records as the wire carried them | — | an account the submitter creates at `Commit`, named in `request::BUFFER` |

### Seat

`pqtlsn_sol_wire::account::seat`: who created it and is paid its fees, its Jorts Everyday80 key, which leaves of that key signed on-chain, and the Keccak-256 of its ML-DSA-87 link key (the one key a prover of a request naming the seat runs its session with; fixed at `CreateSeat`), and the Jorts key and expiry it was created with (`FIRST_*`): with the owner, genesis and link key, everything its address was derived from, so the account opens its own address after any rotation (`seat::opening`). `ATTESTED_UNTIL` is zero for a seat that was never attested; otherwise the time until which its last registered attestation counts: such a seat never rotates and releases only until then (`pqtlsn_sol_wire::attest::attested_answer`).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 8 | `MAGIC` | 8 |
| 8 | 32 | `OWNER` | 32 |
| 40 | 32 | `DIGEST` | 32 |
| 72 | 32 | `GENESIS` | 32 |
| 104 | 20 | `PK_SEED` | 20 |
| 124 | 20 | `PK_ROOT` | 20 |
| 144 | 4 | `EPOCH` | u32 |
| 148 | 4 | `ATTESTED_UNTIL` | u32 (Unix seconds; 0: never attested) |
| 152 | 8 | `EXPIRY` | u64 (slot) |
| 160 | 128 | `LEAVES` | bitmap |
| 288 | 1 | `BUMP` | u8 |
| 289 | 32 | `LINK_KEY` | 32 (Keccak-256) |
| 321 | 20 | `FIRST_PK_SEED` | 20 |
| 341 | 20 | `FIRST_PK_ROOT` | 20 |
| 361 | 8 | `FIRST_EXPIRY` | u64 (slot) |

Length: 369 bytes.

### Request head

`pqtlsn_sol_wire::account::request`, up to `HEAD_LEN`. After it: the `N_QUERIES` queries (`pqtlsn_sol_extract::Query`, 196 bytes each, at most 8) at `QUERY` = 968, then the program's own state (the open's progress and the queries' extractors, `pqtlsn_sol_program::tail`), the result rows of queries 1.. at `RESULTS` (136 bytes each: code u32, kind u8, length u8, value at 8), then the template's `TEMPLATE_LEN` bytes as the account's last bytes (`request::template_bytes`; at most 4096).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 8 | `MAGIC` | 8 |
| 8 | 1 | `STATE` | u8 |
| 9 | 1 | `BUMP` | u8 |
| 10 | 1 | `ESCROW_BUMP` | u8 |
| 11 | 1 | `MODE` | u8 |
| 12 | 1 | `ENGINE` | u8 |
| 13 | 1 | `SETTLED` | u8 |
| 14 | 1 | `SEALED` | u8 |
| 15 | 1 | `N_QUERIES` | u8 |
| 16 | 8 | `NONCE` | u64 |
| 24 | 32 | `REQUESTER` | 32 |
| 56 | 32 | `SEAT` | 32 |
| 88 | 32 | `SPKI_SHA256` | 32 |
| 120 | 32 | `SERVER_ID` | 32 |
| 152 | 32 | `TEMPLATE` | 32 |
| 184 | 32 | `SUBMITTER` | 32 |
| 216 | 32 | `STATEMENT_DIGEST` | 32 |
| 248 | 32 | `RESP_COMMIT` | 32 |
| 280 | 32 | `SATS_COMMIT` | 32 |
| 312 | 32 | `SID` | 32 |
| 344 | 32 | `PAYER` | 32 |
| 376 | 32 | `PAD` | 32 |
| 408 | 32 | `BUFFER` | 32 (address) |
| 440 | 8 | `CREATED_SLOT` | u64 |
| 448 | 8 | `DEADLINE_SLOT` | u64 |
| 456 | 8 | `CLAIM_SLOT` | u64 |
| 464 | 8 | `COMMIT_SLOT` | u64 |
| 472 | 8 | `CLAIM_WINDOW` | u64 (slots) |
| 480 | 8 | `PROVER_FEE` | u64 |
| 488 | 8 | `SEAT_FEE` | u64 |
| 496 | 8 | `SETTLE_SLOT` | u64 |
| 504 | 8 | `RESULT_SLOT` | u64 |
| 512 | 8 | `RESULT_DATE` | u64 (unix s) |
| 520 | 8 | `BUILDER_ON_PROVER` | u64 (paid with PROVER_FEE) |
| 528 | 8 | `BUILDER_ON_SEAT` | u64 (paid with SEAT_FEE) |
| 536 | 4 | `N_RECORDS` | u32 |
| 540 | 4 | `BUFFER_LEN` | u32 |
| 544 | 4 | `RESULT_CODE` | u32 |
| 548 | 4 | `RESULTS` | u32 (offset) |
| 552 | 2 | `TEMPLATE_LEN` | u16 |
| 554 | 2 | `URL_LEN` | u16 |
| 556 | 1 | `REQUEST_SHAPE` | u8 |
| 557 | 1 | `RESULT_KIND` | u8 |
| 558 | 1 | `RESULT_LEN` | u8 |
| 559 | 1 | `RESULT_QUERY` | u8 |
| 560 | 1 | `PROVER_PAY` | u8 (0 on any answer, 1 only when matched) |
| 561 | 1 | `CHECK` | u8 (bit 0 the response checked, bit 1 and a final close_notify) |
| 562 | 128 | `RESULT_VALUE` | bytes |
| 690 | 32 | `PROVER` | 32 (pool: the only claimant, or zero) |
| 722 | 32 | `PAD_COMMIT` | 32 |
| 754 | 32 | `BUILDER_WALLET` | 32 (the builders' wallet whose account the shares are paid to) |
| 786 | 180 | `URL` | bytes |
| 966 | 2 | *unused* | |

Length: 968 bytes.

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
| FAULTED | 8 |

`RESULT_CODE` of an EXPIRED request: uncommitted 1, seat silent 2. Of a FAULTED request: `record << 8 | kind`, kind bad tag 1, padded 2, content type 3, alert 4, after close_notify 5, no close_notify 6.

| `MODE` | value |
|---|---:|
| pool (a prover claims it) | 0 |
| self (the requester is its own prover) | 1 |

### Seat events

`sol_log_data` with `["pqtlsn/seat", kind, seat (32), epoch (u32), pk_seed || pk_root (40), expiry (u64)]`; kind register 1, rotate 2, expire 3.

## Signed bytes

### Statement `pqtlsn/statement` kinds 1 and 2

`pqtlsn_wire::statement::Statement`, the notary's statement, tag `pqtlsn/statement`, version 1. The seats sign these bytes with ML-DSA-87 under the context `pqtlsn/statement/v1`. Kind 1 (relayed release) and kind 2 (deferred release) share this layout; at most 4 seats, one under deferred release. The program takes kind 2 only (`Commit`), and names it by its Keccak-256 (`statement_digest`, inside the seat's release).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 16 | `tag` | 16 |
| 16 | 1 | `version` | u8 (1) |
| 17 | 1 | `kind` | u8 (1 relayed, 2 deferred) |
| 18 | 32 | `sid` | 32 |
| 50 | 32 | `context` | 32 (sol-pqtlsn: `context::context`, below) |
| 82 | 8 | `time_unix` | u64 |
| 90 | 2 | `group` | u16 (TLS NamedGroup) |
| 92 | 2 | `suite` | u16 (TLS CipherSuite) |
| 94 | 32 | `server_id` | 32 |
| 126 | 32 | `template` | 32 |
| 158 | 32 | `req_commit` | 32 |
| 190 | 32 | `sats_commit` | 32 |
| 222 | 32 | `seat_keys` | 32 |
| 254 | 32 | `share_root` | 32 |
| 286 | 1 | `engine` | u8 (1 authenticated, 2 asymmetric) |
| 287 | 1 | `binding` | u8 (0 prover held the connection, k seat k) |
| 288 | 1 | `split` | u8 (0 joint) |
| 289 | 1 | `seats` | u8 (N) |
| 290 | 1 | `threshold` | u8 (t) |
| 291 | 32 | `transcript_id` | 32 |
| 323 | 32 | `pad_commit` | 32 (kind 2; kind 1: `resp_commit`) |

Length: 355 bytes.

### Statement `pqtlsn/statement` kind 3

A partitioned resumption. Never the program's: `Commit` refuses it.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 16 | `tag` | 16 |
| 16 | 1 | `version` | u8 (1) |
| 17 | 1 | `kind` | u8 (3) |
| 18 | 32 | `sid` | 32 |
| 50 | 32 | `context` | 32 (sol-pqtlsn: `context::context`, below) |
| 82 | 8 | `time_unix` | u64 |
| 90 | 2 | `group` | u16 (TLS NamedGroup) |
| 92 | 2 | `suite` | u16 (TLS CipherSuite) |
| 94 | 32 | `server_id` | 32 |
| 126 | 32 | `template` | 32 |
| 158 | 32 | `req_commit` | 32 |
| 190 | 32 | `sats_commit` | 32 |
| 222 | 32 | `seat_keys` | 32 |
| 254 | 32 | `share_root` | 32 |
| 286 | 1 | `position` | u8 (1 off the connection's path) |
| 287 | 32 | `resp_commit` | 32 |

Length: 319 bytes.

### Session context

The 32 bytes at the statement's `context`: `Keccak-256("sol-pqtlsn/context/v1" || program_id (32) || genesis (32) || request (32) || submitter (32))` (`pqtlsn_sol_wire::context::context`): the program, the genesis its seat's owner declared (`seat::GENESIS`), the request account and the key allowed to commit for it. `Commit` refuses a statement whose context is not this hash of its own id, the seat's genesis, the request's address and `request::SUBMITTER`.

### Admission block

`pqtlsn_sol_wire::context::Admission`: the block a prover sends the seat at the hello, so the seat can read the request and recompute the context. The signature is the request's submitter's over `"pqtlsn/hello-submitter/v1" || sid` (the first byte is 0xff).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 32 | `request` | 32 |
| 32 | 64 | `submitter_sig` | 64 (Ed25519) |

Length: 96 bytes.

### Seat release message

`pqtlsn_sol_wire::release::SeatRelease`: the fields the seat signs to release its masked secret (`SATS_0 xor pad`), as it read them from the request account; `statement_digest` is the Keccak-256 of the statement's 355 bytes. The Jorts Everyday80 signature is over `Keccak-256("sol-pqtlsn/release/v3" || these bytes)`.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 32 | `program_id` | 32 |
| 32 | 32 | `request` | 32 |
| 64 | 32 | `statement_digest` | 32 |
| 96 | 32 | `resp_commit` | 32 |
| 128 | 4 | `n_records` | u32 |
| 132 | 32 | `masked` | 32 |

Length: 164 bytes.

## Instructions

The first data byte is the tag. Account lists are in the doc comment of each tag in `sol/wire/src/ix.rs`; build instructions with the encoders there (and the client's `Ix`), never by hand. A retired tag is never reused.

| instruction | tag |
|---|---:|
| `CLAIM` | 7 |
| `COMMIT` | 8 |
| `SETTLE` | 12 |
| `CLOSE_REQUEST` | 13 |
| `WRITE` | 23 |
| `SEAL` | 24 |
| `OPEN` | 25 |
| `CLOSE_BUFFER` | 26 |
| `CREATE_SEAT` | 31 |
| `ROTATE_SEAT_ROOT` | 32 |
| `RELEASE` | 33 |
| `EXPIRE_SEAT` | 34 |
| `CLOSE_SEAT` | 35 |
| `CREATE_REQUEST` | 47 |

### `COMMIT` data

`ix::commit`: a kind-2 statement (`pqtlsn/statement`, 355 bytes) and the buffer's length.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 355 | `statement` | 355 (`pqtlsn/statement` kind 2) |
| 356 | 4 | `buffer_len` | u32 |

Length: 360 bytes.

### `SEAL` data

`ix::seal`.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 32 | `pad` | 32 |
| 33 | 32 | `salt` | 32 |
| 65 | 32 | `resp_commit` | 32 (R: the buffer's Keccak-256) |

Length: 97 bytes.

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
| 1 | 32 | `masked` | 32 |
| 33 | 868 | `sig` | jorts::SIG_LEN |

Length: 901 bytes.

### Data with no encoder in the crate

| instruction | data after the tag |
|---|---|
| `OPEN` | `budget u32` |
| `CLAIM`, `SETTLE`, `CLOSE_REQUEST`, `CLOSE_BUFFER`, `EXPIRE_SEAT`, `CLOSE_SEAT` | none |
| `CREATE_SEAT`, `ROTATE_SEAT_ROOT` | in the doc comment of the tag (`ix.rs`) |

### `CREATE_REQUEST` data

`ix::CreateRequest::encode` / `parse`. Offsets after `name` move with the lengths before them.

| offset | bytes | field | type |
|---:|---|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 8 | `nonce` | u64 |
| 9 | 8 | `prover_fee` | u64 |
| 17 | 8 | `seat_fee` | u64 |
| 25 | 8 | `deadline_slot` | u64 |
| 33 | 8 | `claim_window` | u64 |
| 41 | 1 | `mode` | u8 |
| 42 | 1 | `shape` | u8 |
| 43 | 1 | `prover_pay` | u8 |
| 44 | 1 | `check` | u8 |
| 45 | 32 | `prover` | 32 |
| 77 | 32 | `spki_sha256` | 32 |
| 109 | 1 | `name_len` | u8 |
| 110 | name_len | `name` | name_len |
| 110 + name_len | 32 | `template` | 32 |
| 142 + name_len | 2 | `template_len` | u16 |
| 144 + name_len | template_len | `template bytes` | template_len |
| 144 + name_len + template_len | 2 | `url_len` | u16 |
| 146 + name_len + template_len | url_len | `url` | url_len |
| 146 + name_len + template_len + url_len | rest | `queries` | rest (1 to 8 `pqtlsn_sol_extract::Query`, 196 bytes each) |

## Sizes, limits and hash domains

| constant | value |
|---|---:|
| `statement::SHARED_LEN` (kinds 1 and 2) | 355 |
| `statement::RESUMED_LEN` (kind 3) | 319 |
| `statement::MAX_SEATS` | 4 |
| `context::ADMISSION_LEN` | 96 |
| `jorts::PK_LEN` | 40 |
| `jorts::SIG_LEN` | 868 |
| `jorts::LEAVES` (per key) | 1024 |
| `release::MASKED_LEN` | 32 |
| `ix::COMMIT_LEN` | 360 |
| `ix::RELEASE_LEN` | 901 |
| `request::MAX_TEMPLATE` | 4096 |
| `request::MAX_URL` | 180 |
| `request::MAX_SERVER_NAME` | 255 |
| `request::RELEASE_WINDOW_SLOTS` | 150 |
| `request::MAX_DEADLINE_SLOTS` | 78840000 |
| `request::MAX_BUFFER` | 66580 |
| `request::BUILDER_BPS` (the builders' share of each fee paid, basis points) | 500 |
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
| `sol-pqtlsn/context/v1` | `context::context`: a session's context |
| `sol-pqtlsn/release/v3` | a seat's release |
| `sol-pqtlsn/rotate/v3` | a seat's key rotation |
