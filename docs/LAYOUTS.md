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
| seat | `PQSLSEA3` (closed by its owner: the account is gone, and its first key's record keeps the address from naming a seat again) | `["seat", seat::digest(owner, genesis, pk_seed, pk_root, expiry, link_key, height)]` |
| request | `PQSLREQF` | `["request", requester, nonce (u64)]` |
| request escrow (Token-2022 account) | — | `["escrow", request]` |
| Jorts key record: the magic alone, made when a seat is created with the key or rotates to it, never closed; a key with one is refused | `PQSLKEY1` | `["jorts-key", pk_seed, pk_root]` |
| response buffer: a 32-byte head (zero until `Commit` sets it to the request's address), the seat's endorsement (1028 bytes, below), then the response records as the wire carried them, from offset 1060 | — | `create_with_seed(submitter, buffer_seed(request), program)`, made and written by the submitter before `Commit`, named in `request::BUFFER` |
| template buffer (pool requests): the same head (zero until `CreateRequest` sets it to the request's address), then the template (`TEMPLATE_LEN` bytes, its `template_digest` the request's `TEMPLATE`; `request::request_template`) | — | `create_with_seed(requester, template_seed(request), program)`, made and written by the requester before `CreateRequest`, closed with the request |

### Seat

`pqtlsn_sol_wire::account::seat`: who created it and is paid its fees, its Jorts Everyday80 key, which leaves of that key a `Commit` took, and the Keccak-256 of its ML-DSA-87 link key (the one key a prover of a request naming the seat runs its session with; fixed at `CreateSeat`), and the Jorts key and expiry it was created with (`FIRST_*`): with the owner, genesis and link key, everything its address was derived from, so the account opens its own address after any rotation (`seat::opening`). `ATTESTED_UNTIL` is zero for a seat that was never attested; otherwise the time until which its last registered attestation counts: such a seat never rotates and is committed with only until then; a release of an endorsement `Commit` took in time lands after it (`pqtlsn_sol_wire::attest::attested_answer`). `HEIGHT` is its Jorts keys' (`2^HEIGHT` leaves, 1 to `jorts::MAX_HEIGHT`; a seat process's `jorts::SEAT_HEIGHT`, a browser tab's 10), fixed at `CreateSeat`. The table is the account's fixed part: from `LEAVES` (offset 242) to its end runs the leaf bitmap, one bit per leaf of the current key (leaf `i` at bit `i % 8` of byte `i / 8`), set when a `Commit` took that leaf's endorsement: `ceil(2^HEIGHT / 8)` bytes, so the account is `seat::len(HEIGHT)` bytes (370 at height 10, 8,434 at 16), and a reader checks that length against `HEIGHT` (`seat::height_of`).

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
| 160 | 1 | `BUMP` | u8 |
| 161 | 32 | `LINK_KEY` | 32 (Keccak-256) |
| 193 | 20 | `FIRST_PK_SEED` | 20 |
| 213 | 20 | `FIRST_PK_ROOT` | 20 |
| 233 | 8 | `FIRST_EXPIRY` | u64 (slot) |
| 241 | 1 | `HEIGHT` | u8 (the keys' height) |

Length: 242 bytes.

### Attestation record

`pqtlsn_sol_wire::attest::attestation`, magic `PQSLATT4`, at `["attest", seat]` (its canonical bump, `BUMP`): what the program found when it last checked a TDX quote of the seat, made at the seat's first registration (its rent paid by the owner, `PAYER`) and closed by `CloseAttestation` once the seat can never commit or release again (closed, or its expiry passed), its rent to `PAYER`. `APPRAISAL` is what a consumer decides on (table "Appraisal"): `Commit` copies it into the request (`APPRAISAL` of the request head), and consumers read that copy (`attest::attested_answer`).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 8 | `MAGIC` | 8 |
| 8 | 32 | `SEAT` | 32 |
| 40 | 40 | `PK` | 40 (the Jorts key the quote bound) |
| 80 | 32 | `PAYER` | 32 (who paid the rent; gets it back at `CloseAttestation`) |
| 112 | 32 | `LINK_KEY_HASH` | 32 (Keccak-256) |
| 144 | 8 | `SLOT` | u64 (the last registration) |
| 152 | 8 | `VALID_UNTIL` | i64 (Unix seconds) |
| 160 | 8 | `QUOTE_SLOT` | u64 (the slot whose hash the quote bound) |
| 168 | 8 | `COLLATERAL_ISSUED` | i64 (Unix seconds) |
| 176 | 32 | `QUOTE_DIGEST` | 32 (SHA-256 of the quote's signed bytes) |
| 208 | 64 | `ENDPOINT` | 64 (`host:port`, zero-padded; a hint, not attested) |
| 272 | 1 | `BUMP` | u8 |
| 273 | 7 | *unused* | |
| 280 | 248 | `APPRAISAL` | the appraisal (table "Appraisal") |

Length: 528 bytes.

### Appraisal

`pqtlsn_sol_wire::attest::appraisal`, at offsets from its start: in an attestation record at its `APPRAISAL`, and in a request at its `APPRAISAL`, where `Commit` copies the serving seat's (all zero for a seat that is not attested; `Reopen` zeroes it). A consumer takes it under the root it names, of the image and platform definitions `MEASUREMENT_VERSION`.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `TEE` | u8 (1 Intel TDX; 0 none) |
| 1 | 1 | `EVIDENCE` | u8 (1 TDX DCAP quote, ECDSA P-256) |
| 2 | 1 | `ALGORITHM` | u8 (1 ECDSA P-256 with SHA-256) |
| 3 | 1 | `STATUS` | u8 (0 UpToDate, 1 SWHardeningNeeded) |
| 4 | 1 | `MEASUREMENT_VERSION` | u8 |
| 5 | 1 | `PCK_CA` | u8 (1 Platform, 2 Processor) |
| 6 | 1 | `SGX_TYPE` | u8 |
| 7 | 1 | `PLATFORM_FLAGS` | u8 |
| 8 | 8 | `TCB_DATE` | i64 (Unix seconds) |
| 16 | 8 | `UNIX` | i64 (Unix seconds: the registration) |
| 24 | 4 | `TCB_EVAL` | u32 |
| 28 | 6 | `FMSPC` | 6 |
| 34 | 1 | `N_ADVISORIES` | u8 (count; 0x80: incomplete) |
| 35 | 5 | *unused* | |
| 40 | 32 | `IMAGE` | 32 (`binding::image`) |
| 72 | 32 | `PLATFORM` | 32 (`binding::platform`) |
| 104 | 32 | `ROOT` | 32 (SHA-256 of the root key) |
| 136 | 32 | `PPID_HASH` | 32 (the machine) |
| 168 | 48 | `MROWNER` | 48 (host-set) |
| 216 | 32 | `ADVISORIES` | 16 x u16 (`n` of `INTEL-SA-n`) |

Length: 248 bytes.

### Request head

`pqtlsn_sol_wire::account::request`, up to `HEAD_LEN`. After it: the `N_QUERIES` queries (`pqtlsn_sol_extract::Query`, 196 bytes each, at most 8) at `QUERY` = 1688, then the program's own state (the open's progress, the splitter and the queries' extractors, `pqtlsn_sol_program::tail`), the result rows of response 0's queries 1.. at `RESULTS` (136 bytes each: code u32, kind u8, length u8, value at 8), then `N_REQUESTS` entries of 16 bytes (code u32 at 0, query u8 at 4, flags u8 at 5 (bit 0: read whole; bit 1: a value taken at its first occurrence, the rest of the body not parsed), date u64 at 8). The rows of responses 1.. of a request of several are in its results account (`results_seed`: 32 bytes naming the request, then `N_QUERIES` rows per response). A pool request's template list is in its template buffer (`TEMPLATE_LEN` bytes, at most 65535).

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
| 376 | 32 | `PAD` | 32 (public: the prover's pad, posted at Commit; zero for a sealed request) |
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
| 540 | 1 | *unused* | |
| 541 | 1 | `RESULT_KIND` | u8 |
| 542 | 1 | `RESULT_LEN` | u8 |
| 543 | 1 | `RESULT_QUERY` | u8 |
| 544 | 1 | `PROVER_PAY` | u8 (0 on any answer, 1 only when matched) |
| 545 | 1 | `CHECK` | u8 (bit 0 the response checked, bit 1 and a final close_notify) |
| 546 | 128 | `RESULT_VALUE` | bytes |
| 674 | 8 | `OPENED_SLOT` | u64 (slot: the creation's, then each Reopen's; the first listed prover's window runs PROVER_WINDOW_SLOTS from it) |
| 682 | 1 | `N_PROVERS` | u8 (0 to MAX_PROVERS; 0: any prover) |
| 683 | 1 | `ANSWER` | u8 (0 public, 1 sealed to RECIPIENT) |
| 684 | 1 | `FIRST_MATCH` | u8 (1: the conclusion took a value at its first occurrence, the rest of its body not parsed) |
| 685 | 21 | *unused* | |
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
| 1102 | 1 | `SUITE` | u8 (the suite the request declares, its session runs and Open opens: 1 TLS_AES_128_GCM_SHA256, 3 TLS_CHACHA20_POLY1305_SHA256) |
| 1103 | 1 | *unused* | |
| 1104 | 32 | `SEAT_LINK_KEY` | 32 (the serving seat's link-key hash, recorded at Commit) |
| 1136 | 128 | `PROVERS` | N_PROVERS x 32, then zeros (the first commits at any slot, the others from OPENED_SLOT + PROVER_WINDOW_SLOTS) |
| 1264 | 248 | `APPRAISAL` | the serving seat's appraisal as `Commit` copied it from its record (table "Appraisal"; zero: not attested) |
| 1512 | 32 | `RECIPIENT` | 32 (a sealed request's recipient, an Ed25519 key; zero: public) |
| 1544 | 32 | `MASKED_COMMIT` | 32 (sealed: the statement's masked-secret commitment, set at Commit) |
| 1576 | 32 | `MASKED` | 32 (sealed: the seat's released masked secret, set at Release) |
| 1608 | 80 | `SEALED_PAD` | 80 (sealed: the pad sealed to RECIPIENT, HPKE enc || ciphertext || tag; not read by the program) |

Length: 1688 bytes.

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
| SEALED | 9 |

`RESULT_CODE` of an EXPIRED request: uncommitted (also at once when every listed seat is struck) 1, unreleased by the seat (committed under the authenticated engine before the commit-by slot the seat signed, no release by the release end that slot sets, and the deadline come; logged `pqtlsn/unreleased`) 2, unreleased (the same under the asymmetric engine; nobody logged) 6. Before the deadline such a commitment reopens instead (`REOPEN`). Of a FAULTED request: `record << 8 | kind`, kind bad tag 1, padded 2, content type 3, alert 4, after close_notify 5, no close_notify 6. Of an UNANSWERED request whose records crossed its response limit before its last response ended: 1024 (`OVER_LIMIT`). Of a NO_ANSWER request of several requests whose stream ended cleanly after fewer whole responses than requests: 265 (`INCOMPLETE`, which pays nobody). SEALED is a sealed request (`ANSWER` 1) concluded by its seat's release against `MASKED_COMMIT`: never opened, settled at once.

| `MODE` | value |
|---|---:|
| pool (any prover the request allows commits it) | 0 |
| self (the requester is its own prover) | 1 |

### Seat events

`sol_log_data` with `["pqtlsn/seat", kind, seat (32), epoch (u32), pk_seed || pk_root (40), expiry (u64)]`; kind register 1, rotate 2, expire 3. A request committed under the authenticated engine and not released by its release end logs `["pqtlsn/unreleased", request (32), seat (32)]`, the serving seat: at `Reopen` (which strikes it) or at the `Settle` that expires it.

### Request event body

`sol_log_data` with `["pqtlsn/request", body]` when an `Open` concludes a request (kind concluded 1) and when `Settle` pays it out (kind settled 2): the request's state, result code and responses read whole as the instruction left them, its serving seat and submitter, the slot, the statement digest, `R` and the seat's link-key hash its commitment recorded (all zero for a request nothing committed), the response check it demanded and whether the committed records cross its limit (its `OVER`, which waives `NO_CLOSE`), and response 0's query 0 (`RESULT_LEN` bytes of `VALUE`, at most 128). The body is `VALUE` plus `RESULT_LEN` bytes long (`pqtlsn_sol_wire::account::event::request_event`).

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
| 111 | 32 | `STATEMENT_DIGEST` | 32 |
| 143 | 32 | `RESP_COMMIT` | 32 |
| 175 | 32 | `SEAT_LINK_KEY` | 32 |
| 207 | 1 | `CHECK` | u8 |
| 208 | 1 | `OVER` | u8 (1: the committed records cross a limit) |
| 209 | 1 | `RESULT_KIND` | u8 |
| 210 | 1 | `RESULT_LEN` | u8 |
| 211 | 128 | `VALUE` | bytes |

Length: 339 bytes.

## Signed bytes

### Statement `pqtlsn/statement` kinds 1, 2 and 4

`pqtlsn_wire::statement::Statement`, the notary's statement, tag `pqtlsn/statement`, version 2. The seats sign these bytes with ML-DSA-87 under the context `pqtlsn/statement/v2`. Kind 1 (relayed release), kind 2 (deferred release) and kind 4 (sealed release: the last field is `Keccak-256("pqtlsn/masked" || masked)`, the seat's masked secret committed in the computation) share this layout; at most 4 seats, one under deferred and sealed release. The program takes kind 2 for a public request and kind 4 for a sealed one (`Commit`), and names it by its Keccak-256 (`statement_digest`, inside the seat's endorsement).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 16 | `tag` | 16 |
| 16 | 1 | `version` | u8 (2) |
| 17 | 1 | `kind` | u8 (1 relayed, 2 deferred, 4 sealed) |
| 18 | 32 | `sid` | 32 |
| 50 | 32 | `context` | 32 (sol-pqtlsn: `context::context`, below) |
| 82 | 8 | `time_unix` | u64 |
| 90 | 2 | `group` | u16 (TLS NamedGroup) |
| 92 | 2 | `suite` | u16 (TLS CipherSuite) |
| 94 | 32 | `server_id` | 32 |
| 126 | 32 | `template` | 32 |
| 158 | 32 | `req_commit` | 32 |
| 190 | 32 | `sats_commit` | 32 |
| 222 | 32 | `cats_commit` | 32 |
| 254 | 32 | `seat_keys` | 32 |
| 286 | 32 | `share_root` | 32 |
| 318 | 1 | `engine` | u8 (1 authenticated, 2 asymmetric) |
| 319 | 1 | `binding` | u8 (0 prover held the connection, k seat k) |
| 320 | 1 | `split` | u8 (0 joint) |
| 321 | 1 | `seats` | u8 (N) |
| 322 | 1 | `threshold` | u8 (t) |
| 323 | 32 | `transcript_id` | 32 |
| 355 | 32 | `pad_commit` | 32 (kind 2; kind 1: `resp_commit`; kind 4: `masked_commit`) |

Length: 387 bytes.

### Statement `pqtlsn/statement` kind 3

A partitioned resumption. Never the program's: `Commit` refuses it.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 16 | `tag` | 16 |
| 16 | 1 | `version` | u8 (2) |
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
| 222 | 32 | `cats_commit` | 32 |
| 254 | 32 | `seat_keys` | 32 |
| 286 | 32 | `share_root` | 32 |
| 318 | 1 | `position` | u8 (1 off the connection's path) |
| 319 | 32 | `resp_commit` | 32 |

Length: 351 bytes.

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

`pqtlsn_sol_wire::release::Endorsement`: what the serving seat signs once per session, before the prover's commitment. These are `Endorsement::to_bytes` (how a serving process hands it to its signer). The Jorts Everyday80 signature (one leaf) is over `Keccak-256("sol-pqtlsn/endorse/v3" || program_id || request || instance || attempt || seat || statement_digest || resp_commit || lock || commit_by)`, integers little-endian: the request's instance and attempt, the statement (`statement_digest`, Keccak-256 of its 387 bytes), the records the seat saw (`resp_commit`, the `R` the `Commit` carries), the release lock and the seat's commit-by slot. The lock is `Keccak-256("sol-pqtlsn/release-lock/v1" || token)` of a 32-byte token the seat journals with its masked secret before the signature leaves, and reveals in its `Release`.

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

`Endorsement::in_buffer`: the 1028 bytes the prover writes at the start of its buffer, after the 32-byte head (`WRITE` offset 0); its records follow at buffer offset 1060. `Commit` rebuilds the digest from the request, its `CREATED_SLOT` and `ATTEMPT`, the seat account it is given, the statement and `R` it carries and these lock and commit-by bytes, and lands only strictly before that slot, which is at most the deadline (`LATE`). The signature field is one width for every seat: a key of height `h` (the seat's `HEIGHT`) signs `jorts::sig_len(h)` = 668 + 20h bytes (988 at height 16, 868 at 10), and `Commit` reads those and refuses the field unless every byte after them is zero (`SIGNATURE`).

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 32 | `lock` | 32 |
| 32 | 8 | `commit_by` | u64 (slot) |
| 40 | 988 | `sig` | 988 (Jorts Everyday80, one leaf: the jorts::sig_len(HEIGHT) bytes of a signature under the seat's key, then zeros) |

Length: 1028 bytes.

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

`ix::commit`: a kind-2 statement (`pqtlsn/statement`, 387 bytes), the prover's pad and the salt that open its pad commitment. The seat's endorsement is in the buffer; `R`, the Keccak-256 of the buffer's records, is the program's own hash of them.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 387 | `statement` | 387 (`pqtlsn/statement` kind 2) |
| 388 | 32 | `pad` | 32 |
| 420 | 32 | `salt` | 32 |

Length: 452 bytes.

### `COMMIT` data of a sealed request

`ix::commit_sealed`: a kind-4 statement (387 bytes), the prover's pad sealed to the request's `RECIPIENT` (HPKE base mode, X25519, HKDF-SHA256, ChaCha20-Poly1305: `enc || ciphertext || tag`, under `release::sealed_pad_info` and the statement digest; the program stores it and never reads it). No pad is posted.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 387 | `statement` | 387 (`pqtlsn/statement` kind 4) |
| 388 | 80 | `sealed_pad` | 80 |

Length: 468 bytes.

### `WRITE` data

`ix::write`, shown with eight bytes; the bytes are the rest of the data. The offset counts from the end of the buffer's head: in a response buffer the seat's endorsement at 0, the records from `ix::WRITE_RECORDS`; in a template buffer the template at 0.

| offset | bytes | field | type |
|---:|---:|---|---|
| 0 | 1 | `tag` | u8 |
| 1 | 4 | `offset` | u32 |
| 5 | 8 | `bytes` | rest |

Length: 13 bytes.

### `RELEASE` data

`ix::release`: the seat's masked secret and the token that opens the release lock its endorsement signed. A public request takes it when `masked xor PAD` opens `SATS_COMMIT`; a sealed one when it opens `MASKED_COMMIT`.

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
| 36 | 1 | `prover_pay` | u8 |
| 37 | 1 | `check` | u8 |
| 38 | 1 | `engines` | u8 |
| 39 | 1 | `answer` | u8 |
| 40 | 1 | `suite` | u8 |
| 41 | 1 | `n_requests` | u8 |
| 42 | 2 | `max_response_records` | u16 |
| 44 | 4 | `max_response_bytes` | u32 |
| 48 | 1 | `n_provers` | u8 |
| 49 | 32 n_provers | `provers` | n_provers x 32 |
| 49 + 32 n_provers | 32 | `recipient` | 32 |
| 81 + 32 n_provers | 32 | `spki_sha256` | 32 |
| 113 + 32 n_provers | 1 | `name_len` | u8 |
| 114 + 32 n_provers | name_len | `name` | name_len |
| 114 + 32 n_provers + name_len | 32 | `template` | 32 |
| 146 + 32 n_provers + name_len | 2 | `url_len` | u16 |
| 148 + 32 n_provers + name_len | url_len | `url` | url_len |
| 148 + 32 n_provers + name_len + url_len | rest | `queries` | rest (1 to 8 `pqtlsn_sol_extract::Query`, 196 bytes each) |

## Sizes, limits and hash domains

| constant | value |
|---|---:|
| `statement::SHARED_LEN` (kinds 1 and 2) | 387 |
| `statement::RESUMED_LEN` (kind 3) | 351 |
| `statement::MAX_SEATS` | 4 |
| `context::ADMISSION_LEN` | 128 |
| `jorts::PK_LEN` | 40 |
| `jorts::MAX_HEIGHT` (a key's tree: `2^h` leaves, `h` from 1) | 16 |
| `jorts::SEAT_HEIGHT` (a seat process's key) | 16 |
| `jorts::MAX_SIG_LEN` (`jorts::sig_len(h)` = 668 + 20h) | 988 |
| `seat::MAX_LEN` (`seat::len(h)` = 242 + ceil(2^h / 8)) | 8434 |
| `release::MASKED_LEN` | 32 |
| `release::TOKEN_LEN` | 32 |
| `release::ENDORSEMENT_LEN` (lock, commit-by slot and signature, in the buffer) | 1028 |
| `ix::COMMIT_LEN` | 452 |
| `ix::COMMIT_SEALED_LEN` (a sealed request's: the pad sealed in the pad and salt's place) | 468 |
| `request::SEALED_PAD_LEN` | 80 |
| `ix::RELEASE_LEN` | 65 |
| `request::MAX_TEMPLATE` | 65535 |
| `request::MAX_URL` | 180 |
| `request::MAX_SERVER_NAME` | 255 |
| `request::RELEASE_WINDOW_SLOTS` | 1632 |
| `request::PROVER_WINDOW_SLOTS` (the first listed prover's window) | 619 |
| `request::MAX_COMMIT_WINDOW_SLOTS` (the largest buffer's commit window) | 1587 |
| `request::STATEMENT_SKEW` (seconds: a statement's time against the clock at `Commit`) | 1073 |
| `request::MAX_DEADLINE_SLOTS` | 52560000 |
| `request::MAX_BUFFER` | 66580 |
| `request::MAX_SEATS` | 4 |
| `request::MAX_PROVERS` | 4 |
| `request::BUFFER_RECORDS` (where a buffer's records begin) | 1060 |
| `request::BUILDER_BPS` (the builders' share of each fee paid, basis points) | 500 |
| `timing::FASTEST_SLOT_MS` (ms: every count of slots that must last a time is counted at it) | 150 |
| `timing::SLOWEST_SLOT_MS` (ms: every time computed from slots that must not be exceeded) | 600 |
| `timing::TYPICAL_SLOT_MS` (ms: the slot time pages show before they read the cluster's) | 230 |
| `timing::FINALITY_SLOTS` (how far finalized trails the newest slot, at most) | 32 |
| `timing::DAY_SLOTS` (slots that last at least a day) | 576000 |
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
| `pqtlsn/masked` | `digest::masked_commitment`: the seat's masked secret of a sealed answer |
| `sol-pqtlsn/sealed-pad/v1` | `release::sealed_pad_info`: the HPKE info of a sealed answer's pad (with program, request, instance) |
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
