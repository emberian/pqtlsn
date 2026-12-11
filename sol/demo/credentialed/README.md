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
  deployment should read it from a file only the requester can read.
- The HTTP response becomes public on chain at release (`ask` says so before it creates the request). An API that echoes the
  credential in its response would publish it.
- The seat's network input is the encrypted ML-KEM-1024 link, so the memory image is the evidence for what
  the seat holds, not a capture of the link.
