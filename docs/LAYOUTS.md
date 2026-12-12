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
| seat | `PQSLSEA2` (closed by its owner: the account is gone, and its first key's record keeps the address from naming a seat again) | `["seat", seat::digest(owner, genesis, pk_seed, pk_root, expiry, link_key)]` |
| request | `PQSLREQE` | `["request", requester, nonce (u64)]` |
| request escrow (Token-2022 account) | — | `["escrow", request]` |
| Jorts key record: the magic alone, made when a seat is created with the key or rotates to it, never closed; a key with one is refused | `PQSLKEY1` | `["jorts-key", pk_seed, pk_root]` |
| response buffer: a 32-byte head (zero until `Commit` sets it to the request's address), the seat's endorsement (908 bytes, below), then the response records as the wire carried them, from offset 940 | — | `create_with_seed(submitter, buffer_seed(request), program)`, made and written by the submitter before `Commit`, named in `request::BUFFER` |
| template buffer (pool requests): the same head (zero until `CreateRequest` sets it to the request's address), then the template (`TEMPLATE_LEN` bytes, its `template_digest` the request's `TEMPLATE`; `request::request_template`) | — | `create_with_seed(requester, template_seed(request), program)`, made and written by the requester before `CreateRequest`, closed with the request |

### Seat

`pqtlsn_sol_wire::account::seat`: who created it and is paid its fees, its Jorts Everyday80 key, which leaves of that key a `Commit` took, and the Keccak-256 of its ML-DSA-87 link key (the one key a prover of a request naming the seat runs its session with; fixed at `CreateSeat`), and the Jorts key and expiry it was created with (`FIRST_*`): with the owner, genesis and link key, everything its address was derived from, so the account opens its own address after any rotation (`seat::opening`). `ATTESTED_UNTIL` is zero for a seat that was never attested; otherwise the time until which its last registered attestation counts: such a seat never rotates and is committed with only until then; a release of an endorsement `Commit` took in time lands after it (`pqtlsn_sol_wire::attest::attested_answer`).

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

`pqtlsn_sol_wire::account::request`, up to `HEAD_LEN`. After it: the `N_QUERIES` queries (`pqtlsn_sol_extract::Query`, 196 bytes each, at most 8) at `QUERY` = 1104, then the program's own state (the open's progress, the splitter and the queries' extractors, `pqtlsn_sol_program::tail`), the result rows of response 0's queries 1.. at `RESULTS` (136 bytes each: code u32, kind u8, length u8, value at 8), then `N_REQUESTS` entries of 16 bytes (code u32 at 0, query u8 at 4, flags u8 at 5 (bit 0: read whole), date u64 at 8). The rows of responses 1.. of a request of several are in its results account (`results_seed`: 32 bytes naming the request, then `N_QUERIES` rows per response). A pool request's template list is in its template buffer (`TEMPLATE_LEN` bytes, at most 65535).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 8 | `MAGIC` | 8 |
| 8 | 1 | `STATE` | u8 |
| 9 | 1 | `BUMP` | u8 |
| 10 | 1 | `ESCROW_BUMP` | u8 |
| 11 | 1 | `MODE` | u8 |
| 12 | 1 | `ENGINE` | u8 |
| 13 | 1 | `SETTLED` | u8 |
| 14 | 1 | `N_SEATS` | u8 (1 to MAX_SEATS) |
| 15 | 1 | `N_QUERIES` | u8 |
| 16 | 8 | `NONCE` | u64 |
| 24 | 32 | `REQUESTER` | 32 |
| 56 | 32 | `SEAT` | 32 (the serving seat; zero until `Commit`) |
| 88 | 32 | `SPKI_SHA256` | 32 |
| 120 | 32 | `SERVER_ID` | 32 |
| 152 | 32 | `TEMPLATE` | 32 |
| 184 | 32 | `SUBMITTER` | 32 |
| 216 | 32 | `STATEMENT_DIGEST` | 32 |
| 248 | 32 | `RESP_COMMIT` | 32 |
| 280 | 32 | `SATS_COMMIT` | 32 |
| 312 | 32 | `SEAT_OWNER` | 32 |
| 344 | 32 | `PAYER` | 32 |
| 376 | 32 | `PAD` | 32 |
| 408 | 32 | `BUFFER` | 32 (address) |
| 440 | 8 | `CREATED_SLOT` | u64 |
| 448 | 8 | `DEADLINE_SLOT` | u64 |
| 456 | 8 | `COMMIT_SLOT` | u64 |
| 464 | 8 | `PROVER_FEE` | u64 |
| 472 | 8 | `SEAT_FEE` | u64 |
| 480 | 8 | `SETTLE_SLOT` | u64 |
| 488 | 8 | `RESULT_SLOT` | u64 |
| 496 | 8 | `RESULT_DATE` | u64 (unix s) |
| 504 | 8 | `BUILDER_ON_PROVER` | u64 (paid with PROVER_FEE) |
| 512 | 8 | `BUILDER_ON_SEAT` | u64 (paid with SEAT_FEE) |
| 520 | 4 | `N_RECORDS` | u32 |
| 524 | 4 | `BUFFER_LEN` | u32 |
| 528 | 4 | `RESULT_CODE` | u32 |
| 532 | 4 | `RESULTS` | u32 (offset) |
| 536 | 2 | `TEMPLATE_LEN` | u16 (the template buffer's template; 0 in self mode) |
| 538 | 2 | `URL_LEN` | u16 |
| 540 | 1 | `REQUEST_SHAPE` | u8 |
| 541 | 1 | `RESULT_KIND` | u8 |
| 542 | 1 | `RESULT_LEN` | u8 |
| 543 | 1 | `RESULT_QUERY` | u8 |
| 544 | 1 | `PROVER_PAY` | u8 (0 on any answer, 1 only when matched) |
| 545 | 1 | `CHECK` | u8 (bit 0 the response checked, bit 1 and a final close_notify) |
| 546 | 128 | `RESULT_VALUE` | bytes |
| 674 | 32 | `PROVER` | 32 (pool: the only key that may commit, or zero) |
| 706 | 32 | `RELEASE_LOCK` | 32 (the serving seat's release lock) |
| 738 | 32 | `BUILDER_WALLET` | 32 (the builders' wallet whose account the shares are paid to) |
| 770 | 128 | `SEATS` | N_SEATS x 32, then zeros |
| 898 | 180 | `URL` | bytes |
| 1078 | 1 | `ENGINES` | u8 (0 any engine, 1 authenticated only) |
| 1079 | 1 | `STRUCK` | u8 (bit i: SEATS[i] struck) |
| 1080 | 8 | `COMMIT_BY` | u64 (slot: the serving seat's commit-by bound; the release end is this plus RELEASE_WINDOW_SLOTS) |
| 1088 | 4 | `ATTEMPT` | u32 (one more at each `Reopen`) |
| 1092 | 2 | `MAX_RESPONSE_RECORDS` | u16 (the response limit in records) |
| 1094 | 1 | `N_REQUESTS` | u8 (1 to MAX_REQUESTS) |
| 1095 | 1 | `OVER` | u8 (1: the committed records cross a limit) |
| 1096 | 4 | `MAX_RESPONSE_BYTES` | u32 (the response limit in bytes of records) |
| 1100 | 1 | `RESPONSES` | u8 (responses read whole) |
| 1101 | 1 | `RESULT_RESPONSE` | u8 (UNANSWERED: the response that did not match) |
| 1102 | 2 | *unused* | |

Length: 1104 bytes.

### Request states and modes

| `STATE` | value |
|---|---:|
| OPEN | 0 |
| COMMITTED | 2 |
| RELEASED | 3 |
| FULFILLED | 4 |
| UNANSWERED | 5 |
| NO_ANSWER | 6 |
| EXPIRED | 7 |
| FAULTED | 8 |

`RESULT_CODE` of an EXPIRED request: uncommitted (also at once when every listed seat is struck) 1, seat silent (committed under the authenticated engine before the commit-by slot the seat signed, no release by the release end that slot sets, and the deadline come; logged `pqtlsn/silent`) 2, unreleased (the same under the asymmetric engine; nobody logged) 6. Before the deadline such a commitment reopens instead (`REOPEN`). Of a FAULTED request: `record << 8 | kind`, kind bad tag 1, padded 2, content type 3, alert 4, after close_notify 5, no close_notify 6. Of an UNANSWERED request whose records crossed its response limit before its last response ended: 1024 (`OVER_LIMIT`). Of a NO_ANSWER request of several requests whose stream ended cleanly after fewer whole responses than requests: 265 (`INCOMPLETE`, which pays nobody).

| `MODE` | value |
|---|---:|
| pool (any prover the request allows commits it) | 0 |
| self (the requester is its own prover) | 1 |

### Seat events

`sol_log_data` with `["pqtlsn/seat", kind, seat (32), epoch (u32), pk_seed || pk_root (40), expiry (u64)]`; kind register 1, rotate 2, expire 3. A request committed under the authenticated engine and never released logs `["pqtlsn/silent", request (32), seat (32)]`, the serving seat: at `Reopen` (which strikes it) or at the `Settle` that expires it.

### Request event body

`sol_log_data` with `["pqtlsn/request", body]` when an `Open` concludes a request (kind concluded 1) and when `Settle` pays it out (kind settled 2): the request's state, result code and responses read whole as the instruction left them, its serving seat and submitter (zero for a request nothing committed), the slot, and response 0's query 0 (`RESULT_LEN` bytes of `VALUE`, at most 128). The body is `VALUE` plus `RESULT_LEN` bytes long (`pqtlsn_sol_wire::account::event::request_event`).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `KIND` | u8 |
| 1 | 1 | `STATE` | u8 |
| 2 | 4 | `CODE` | u32 |
| 6 | 1 | `RESPONSES` | u8 |
| 7 | 32 | `REQUEST` | address |
| 39 | 32 | `SEAT` | address |
| 71 | 32 | `SUBMITTER` | address |
| 103 | 8 | `SLOT` | u64 |
| 111 | 1 | `RESULT_KIND` | u8 |
| 112 | 1 | `RESULT_LEN` | u8 |
| 113 | 128 | `VALUE` | bytes |

Length: 241 bytes.

## Signed bytes

### Statement `pqtlsn/statement` kinds 1 and 2

`pqtlsn_wire::statement::Statement`, the notary's statement, tag `pqtlsn/statement`, version 1. The seats sign these bytes with ML-DSA-87 under the context `pqtlsn/statement/v1`. Kind 1 (relayed release) and kind 2 (deferred release) share this layout; at most 4 seats, one under deferred release. The program takes kind 2 only (`Commit`), and names it by its Keccak-256 (`statement_digest`, inside the seat's endorsement).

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

The 32 bytes at the statement's `context`: `Keccak-256("sol-pqtlsn/context/v2" || program_id (32) || genesis (32) || request (32) || submitter (32) || seat (32))` (`pqtlsn_sol_wire::context::context`): the program, the genesis the serving seat's owner declared (`seat::GENESIS`), the request account, the key that will commit it and the seat that serves it. `Commit` refuses a statement whose context is not this hash of its own id, the seat's genesis, the request's address, the signing submitter and the seat account it is given.

### Admission block

`pqtlsn_sol_wire::context::Admission`: the block a prover sends the seat at the hello, so the seat can read the request, check that it lists the seat and allows the submitter, and recompute the context. The signature is the submitter's over `"pqtlsn/hello-submitter/v1" || sid` (the first byte is 0xff).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 32 | `request` | 32 |
| 32 | 32 | `submitter` | 32 |
| 64 | 64 | `submitter_sig` | 64 (Ed25519) |

Length: 128 bytes.

### Seat endorsement message

`pqtlsn_sol_wire::release::Endorsement`: what the serving seat signs once per session, before the prover's commitment. These are `Endorsement::to_bytes` (how a serving process hands it to its signer). The Jorts Everyday80 signature (one leaf) is over `Keccak-256("sol-pqtlsn/endorse/v3" || program_id || request || instance || attempt || seat || statement_digest || resp_commit || lock || commit_by)`, integers little-endian: the request's instance and attempt, the statement (`statement_digest`, Keccak-256 of its 355 bytes), the records the seat saw (`resp_commit`, the `R` the `Commit` carries), the release lock and the seat's commit-by slot. The lock is `Keccak-256("sol-pqtlsn/release-lock/v1" || token)` of a 32-byte token the seat journals with its masked secret before the signature leaves, and reveals in its `Release`.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 32 | `program_id` | 32 |
| 32 | 32 | `request` | 32 |
| 64 | 32 | `seat` | 32 (the serving seat's account) |
| 96 | 32 | `statement_digest` | 32 |
| 128 | 32 | `resp_commit` | 32 (R: Keccak-256 of the records the seat saw) |
| 160 | 32 | `lock` | 32 (`release::lock` of the seat's release token) |
| 192 | 8 | `instance` | u64 (the request's `CREATED_SLOT`) |
| 200 | 4 | `attempt` | u32 (the request's `ATTEMPT`) |
| 204 | 8 | `commit_by` | u64 (slot: `Commit` lands strictly before it) |

Length: 212 bytes.

### Buffer endorsement

`Endorsement::in_buffer`: the 908 bytes the prover writes at the start of its buffer, after the 32-byte head (`WRITE` offset 0); its records follow at buffer offset 940. `Commit` rebuilds the digest from the request, its `CREATED_SLOT` and `ATTEMPT`, the seat account it is given, the statement and `R` it carries and these lock and commit-by bytes, and lands only strictly before that slot, which is at most the deadline (`LATE`).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 32 | `lock` | 32 |
| 32 | 8 | `commit_by` | u64 (slot) |
| 40 | 868 | `sig` | 868 (Jorts Everyday80, one leaf) |

Length: 908 bytes.

## Instructions

The first data byte is the tag. Account lists are in the doc comment of each tag in `sol/wire/src/ix.rs`; build instructions with the encoders there (and the client's `Ix`), never by hand. A retired tag is never reused.

| instruction | tag |
|---|---:|
| `SETTLE` | 12 |
| `CLOSE_REQUEST` | 13 |
| `WRITE` | 23 |
| `OPEN` | 25 |
| `CLOSE_BUFFER` | 26 |
| `CREATE_SEAT` | 31 |
| `ROTATE_SEAT_ROOT` | 32 |
| `EXPIRE_SEAT` | 34 |
| `CLOSE_SEAT` | 35 |
| `COMMIT` | 48 |
| `RELEASE` | 49 |
| `CREATE_REQUEST` | 50 |
| `REOPEN` | 51 |

### `COMMIT` data

`ix::commit`: a kind-2 statement (`pqtlsn/statement`, 355 bytes), the prover's pad and the salt that open its pad commitment, and `R`, the Keccak-256 of the buffer's records. The seat's endorsement is in the buffer.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 355 | `statement` | 355 (`pqtlsn/statement` kind 2) |
| 356 | 32 | `pad` | 32 |
| 388 | 32 | `salt` | 32 |
| 420 | 32 | `resp_commit` | 32 (R: Keccak-256 of the records) |

Length: 452 bytes.

### `WRITE` data

`ix::write`, shown with eight bytes; the bytes are the rest of the data. The offset counts from the end of the buffer's head: in a response buffer the seat's endorsement at 0, the records from `ix::WRITE_RECORDS`; in a template buffer the template at 0.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 4 | `offset` | u32 |
| 5 | 8 | `bytes` | rest |

Length: 13 bytes.

### `RELEASE` data

`ix::release`: the seat's masked secret and the token that opens the release lock its endorsement signed.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 32 | `masked` | 32 |
| 33 | 32 | `token` | 32 |

Length: 65 bytes.

### Data with no encoder in the crate

| instruction | data after the tag |
|---|---|
| `OPEN` | `budget u32` |
| `SETTLE`, `CLOSE_REQUEST`, `CLOSE_BUFFER`, `REOPEN`, `EXPIRE_SEAT`, `CLOSE_SEAT` | none |
| `CREATE_SEAT`, `ROTATE_SEAT_ROOT` | in the doc comment of the tag (`ix.rs`) |

### `CREATE_REQUEST` data

`ix::CreateRequest::encode` / `parse`. Offsets after `name` move with the lengths before them.

| offset | bytes | field | type |
|---:|---|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 1 | `request_bump` | u8 |
| 2 | 1 | `escrow_bump` | u8 |
| 3 | 8 | `nonce` | u64 |
| 11 | 8 | `prover_fee` | u64 |
| 19 | 8 | `seat_fee` | u64 |
| 27 | 8 | `deadline_slot` | u64 |
| 35 | 1 | `mode` | u8 |
| 36 | 1 | `shape` | u8 |
| 37 | 1 | `prover_pay` | u8 |
| 38 | 1 | `check` | u8 |
| 39 | 1 | `engines` | u8 |
| 40 | 1 | `n_requests` | u8 |
| 41 | 2 | `max_response_records` | u16 |
| 43 | 4 | `max_response_bytes` | u32 |
| 47 | 32 | `prover` | 32 |
| 79 | 32 | `spki_sha256` | 32 |
| 111 | 1 | `name_len` | u8 |
| 112 | name_len | `name` | name_len |
| 112 + name_len | 32 | `template` | 32 |
| 144 + name_len | 2 | `url_len` | u16 |
| 146 + name_len | url_len | `url` | url_len |
| 146 + name_len + url_len | rest | `queries` | rest (1 to 8 `pqtlsn_sol_extract::Query`, 196 bytes each) |

## Sizes, limits and hash domains

| constant | value |
|---|---:|
| `statement::SHARED_LEN` (kinds 1 and 2) | 355 |
| `statement::RESUMED_LEN` (kind 3) | 319 |
| `statement::MAX_SEATS` | 4 |
| `context::ADMISSION_LEN` | 128 |
| `jorts::PK_LEN` | 40 |
| `jorts::SIG_LEN` | 868 |
| `jorts::LEAVES` (per key) | 1024 |
| `release::MASKED_LEN` | 32 |
| `release::TOKEN_LEN` | 32 |
| `release::ENDORSEMENT_LEN` (lock, commit-by slot and signature, in the buffer) | 908 |
| `ix::COMMIT_LEN` | 452 |
| `ix::RELEASE_LEN` | 65 |
| `request::MAX_TEMPLATE` | 65535 |
| `request::MAX_URL` | 180 |
| `request::MAX_SERVER_NAME` | 255 |
| `request::RELEASE_WINDOW_SLOTS` | 600 |
| `request::MAX_COMMIT_WINDOW_SLOTS` (the largest buffer's commit window) | 1128 |
| `request::STATEMENT_SKEW` (seconds: a statement's time against the clock at `Commit`) | 797 |
| `request::MAX_DEADLINE_SLOTS` | 78840000 |
| `request::MAX_BUFFER` | 66580 |
| `request::MAX_SEATS` | 4 |
| `request::BUFFER_RECORDS` (where a buffer's records begin) | 940 |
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
| `sol-pqtlsn/context/v2` | `context::context`: a session's context |
| `sol-pqtlsn/endorse/v3` | a seat's endorsement of a session: its statement, records, instance, attempt, lock and commit-by slot |
| `sol-pqtlsn/release-lock/v1` | a seat's release lock |
| `sol-pqtlsn/rotate/v3` | a seat's key rotation |
