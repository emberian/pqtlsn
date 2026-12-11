# A credentialed request on sol-pqtlsn

`run.sh` makes one request that needs a credential and then looks for that credential in every file the run
wrote. The API is a local HTTPS server (`bearer_server.py`, Python's OpenSSL TLS 1.3, not pqtlsn's) that
answers `GET /v1/account` with `200` and `{"owner": ..., "balance": 42}` only when the request carries
`Authorization: Bearer <token>`; otherwise it answers `401`.

```sh
PATH=/path/to/agave-4.5/bin:$PATH sol/demo/credentialed/run.sh [WORKDIR]
```

It needs the binaries and programs of [`docs/BUILDING.md`](../../../docs/BUILDING.md) step 2, Agave 4.5 (for v1
transactions), python3 built against OpenSSL 3.5 or later (for the ML-KEM groups), and openssl. The run takes
about two minutes on a laptop.

## What it runs

1. A root and a `localhost` leaf (Ed25519) for the API. The seat trusts that root through its `serve.roots`,
   and the prover through the profile's `server_roots`, the same mechanism as the registry sentry's stand-in. Nothing else is trusted, and verification is not weakened.
2. A validator with the programs (`pqtlsn-sol local up --no-seat`, its profile in the work directory), a seat
   (`seat create`, `seat run`) that serves `localhost`, and a mode A request (`pqtlsn-sol ask`). The requester
   is its own prover, and the request is made with
   `--header "Authorization: Bearer $TOKEN" --redact-header Authorization`. The URL (`?client=<marker>`) and
   an `X-Demo-Client: <marker>` header are public.
3. The session, the release, and the opening. The request is FULFILLED with
   the API's `owner`, and only a request carrying the token gets that answer.
4. Dumps over RPC of every transaction that touches the program, payer, seat, request or token account (its
   wire bytes and logs), and of every account. Dumps are taken while the request is open and again after
   settle and close.
5. A memory image of the seat daemon after the session (lldb `save-core --style modified-memory`, about
   2 GB, deleted after the scan unless `KEEP_CORE=1`).
6. A scan of every file under the work directory: the validator's ledger (rocksdb and accounts), the dumps,
   the seat's files (log, journal, release), the memory image, the prover's files under the profile's home (its receipt), and the logs. Each needle is searched raw and as lowercase hex. The script fails if the token is
   found anywhere, or if a control is missing.

## What it showed (2026-12-10, Mac, Agave 4.5.0-rc.1)

| artifact | files | token | answer `owner` | public URL/header marker |
|---|---|---|---|---|
| ledger (rocksdb, accounts) | 40 | 0 | 3 | 2 |
| chain dumps, request open | 22 | 0 | 3 (request account) | 2 (create_request transaction, request account) |
| chain dumps, after close | 26 | 0 | 0 | 1 |
| seat files (log, journal, release, config) | 9 | 0 | 0 | 0 |
| seat memory image (2.2 GB) and lldb log | 2 | 0 | 1 | 2 |
| prover work directory (receipt, pad, records) | 4 | 0 | 0 | 0 |
| prover output, show, settle logs | 4 | 0 | 5 | 0 |
| API server log, certificates | 9 | 0 | 0 | 4 |
| keys, local accounts, validator log, receipt check | 8 | 0 | 0 | 0 |
| total | 124 | **0** | 12 | 11 |

The controls show that the scan can see what it looks for. The public bytes of the request appear in the
create_request transaction, in the ledger and in the seat's memory. The seat's copy of the request is the
template, which has zeros where the token is (`encrypt_request` in `crates/pqtlsn-mpc/src/session/party.rs`).
The answer appears in the request account and the ledger. The token appears in none of them.

## What this does not show

- The requester's own processes hold the token: the prover, and the API that checks it. `run.sh` passes it
  to `pqtlsn-sol ask` on the command line, where another user of the same machine can read it with `ps`. A
  deployment reads it from a file only the requester can read: `--header @FILE`, the file holding the one line
  `Authorization: Bearer <token>`.
- The HTTP response becomes public on chain at release (`ask` says so before it creates the request). An API that echoes the
  credential in its response would publish it.
- The seat's network input is the encrypted ML-KEM-1024 link, so the memory image is the evidence for what
  the seat holds, not a capture of the link.

## A real API: Kimi, 2026-12-11

The same request shape against a real API with a real key: `GET https://api.kimi.com/coding/v1/models`, which
answers `401` without a valid `Authorization: Bearer <key>` and the account's model list with one. Built from
31013b6 plus the working tree (which adds `--header @FILE`); Mac, devnet. The key was in one file, mode 0600,
holding the line `Authorization: Bearer <key>` (`<header file>` below), deleted afterwards; it was on no
command line and in no environment.

Off-chain, the notary in another process:

```sh
pqtlsn notary serve --ephemeral --listen 127.0.0.1:47931 --sessions 1        # prints its pin
pqtlsn --json notarize https://api.kimi.com/coding/v1/models --header @<header file> --redact-header Authorization \
  --notary 127.0.0.1:47931 --pin <pin> --disclose --report -o kimi.pqtlsn
pqtlsn verify kimi.pqtlsn --pin <pin> --body body.json
```

`valid: api.kimi.com at 2026-12-11T18:30:41Z, 1 of 1 seats signed (pinned)`; X25519MLKEM768,
TLS_CHACHA20_POLY1305_SHA256, the authenticated engine (peek resistant), chain valid under the Mozilla roots,
`HTTP/1.1 200 OK`, a complete 4,368-byte response ending in `close_notify`, its body the account's six models
(`kimi-for-coding`, ..). The session took 6.2 s (7.2 s for the whole command), 45.8 MB of preprocessing and
0.48 MB online between prover and notary, 2.26 GB peak memory in the prover; the receipt is 18,118 bytes.

On devnet, the bb2 seat (`HvosLijbBrwdefgDkuRjt6cMLjzRKEEyNHBaSG1tzbaX`, key pin `b8844c10a9b6e4932fcb2fe76290763a905d5845ddc42bef443818a4fe250fc0`,
serving `api.kimi.com`), a fresh requester key (`GXGtzCv7BKH4NDSqyXjKy7Aavdh1i9dWFLYGZVkJ45hP`, 0.05 SOL), seat
fee 0:

```sh
pqtlsn-sol init --cluster devnet --keypair requester.json      # then [devnet.seats.bb2] account and tcp
pqtlsn-sol --yes --json ask https://api.kimi.com/coding/v1/models --pointer /data/0/id --type string \
  --seat bb2 --seat-fee 0 --header @<header file> --redact-header Authorization --keep
pqtlsn-sol verify <receipt> --request <request> --pin <seat pin> --body body.json
pqtlsn-sol request close <request>
```

Request `9jJbJJqiP5QBVZYMRNPrDNKsQQKjvMijxyYU5KVBxA68` was FULFILLED with `"kimi-for-coding"` (the first model's
id, extracted on-chain from the opened response), date 2026-12-11T18:36:10Z, slot 531994988; the session took
71.8 s (75.8 s for the command). `pqtlsn-sol verify`: valid, the seat pinned, `HTTP/1.1 200 OK`, the 4,368-byte
response bound by the request at confirmed commitment. The first attempt reached a seat still on 13b23d5,
which refused the prover's configuration version (13 against 12); the seat was restarted on 31013b6 and the
same request was answered with `ask --request <request>`.

| transaction | bytes | |
|---|---|---|
| [`4PAhBzVA…`](https://explorer.solana.com/tx/4PAhBzVAegbQTL8dDJ85pxqmcsGP5aYB41pd2L97goCwnzQ9MyMYWJdW9PmKeT5zBASGSNzCnKhSDK64y9ZDk97G?cluster=devnet) | 867 | create_request (the template: the hole where the key goes) |
| [`3i1ZU81e…`](https://explorer.solana.com/tx/3i1ZU81ebCZ6LT19sUf7ji9GitUM3R28TyuAGBTwUPVTGCh3Ls1DoQLQcJp5A7Uxg8Rfsk3FW5C5TSx2xhEULeaC?cluster=devnet), [`ztUn63c6…`](https://explorer.solana.com/tx/ztUn63c6HoZxnAKCZmpD3196uLDemgCpN7fGBQuzRbtRuSBs9sA5JjpxsXgVauJeZnRT1QLsLpET1zR3nqHXV6C?cluster=devnet) | 4,096, 2,056 | the prover's commit of the response records (v1 transactions, paid by the requester, slots 531994976 and 531994981) |
| [`4Nf6Fm2k…`](https://explorer.solana.com/tx/4Nf6Fm2kLfDNKZ4EseBjQqn3Du6kfiDdKdutjdxcZHSvCUXVA356Ladgv6YavLtTK9iaTiz4xSoysZVYa3RRdGNF?cluster=devnet) | 1,221 | the seat's release and the opening (671,406 CU) |
| [`53dNtvYi…`](https://explorer.solana.com/tx/53dNtvYiSk3HM2vYwXVdEkYp526q35w5sit8KL8D8ZGh8ZduKw6yJLg9YPFRt6BhtH1GwYbXFjp4j5svTH3MbBpr?cluster=devnet) | 475 | settle |
| [`3TCkbMG4…`](https://explorer.solana.com/tx/3TCkbMG4S6YK5E6qJUrSdvvXw1hv2bas3ygQQPbKTD5U1XLn4FqutpoUD3rEdGFMf8AdY3w6hfgbuwu83ReRr8DG?cluster=devnet) | 416 | close (rent back) |

Where the key is not: every transaction touching the request, the requester or its DREGG account (wire bytes
and logs, dumped while the request was open and again after close: 8 transactions), the request account
while open, the seat's files on bb2 (its session log, stdout, journal, profile), the prover's files (receipt,
key, profile), every command's output, and the off-chain run's receipt, notary log and outputs: 71 files, each
searched for the key raw, as hex and as base64, and for every 8-byte window of it: none found. The same search
finds all 65 windows in the header file. The public parts are found where they should be: the URL path in the
create_request transaction and the request account, the answer `kimi-for-coding` in the request account (3
times) and in no dump after close. The seat's process memory was not imaged (it is another operator's
daemon); by construction the seat holds the template, with zeros where the key is.

z.ai (GLM) was tried first and stopped at the probe: its API is served only at `api.z.ai` (and
`open.bigmodel.cn`), which answers every post-quantum ClientHello with a `handshake_failure` alert and
completes TLS 1.3 only in X25519. A Kimi key of this kind (`sk-kimi-…`) is likewise refused at
`api.moonshot.ai` (`401 Invalid Authentication`, notarized and plain alike); it belongs to `api.kimi.com`.
