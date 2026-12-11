# Running a seat

A seat is a pqtlsn notary (`pqtlsn notary-daemon`) that also serves sol-pqtlsn, a separate project of Solana
programs built on the notary (the two share a repository for convenience; the notary has nothing to do with Solana). The notary part (its ML-DSA-87 key, the session, the certificate check, the receipt) needs no chain;
the daemon's `chain` block and the Jorts key below are sol-pqtlsn's, and a daemon without them notarizes
off-chain only and refuses chain-ordered sessions.

On-chain, a seat is the one party that runs a session with a prover and, once the prover has fixed the response's
ciphertext on-chain, releases its key share. Under a full disclosure it never sees the response, and it
signs nothing about its content. Under a fact (`DISCLOSE_FACT`, DESIGN.md) it does see the response: the
prover opens the committed records to it, and the seat checks the fact over every byte of them but the
value, then signs the fact (and the subject and date, when asked), not the response. This page is for whoever operates one with `pqtlsn notary-daemon`. A seat in a browser tab is the
page's (see the page's own notes); the rules on keys and the journal below hold for it too.

What a seat is on-chain, the release message and the fee table are in [`DESIGN.md`](DESIGN.md).

## What you hold

| Key or file | What it does | Where |
|---|---|---|
| ML-DSA-87 link key (32-byte seed) | authenticates the seat's MPC links and signs off-chain receipts | `identity.seed_file`, or in a separate `pqtlsn notary-signer` process (`identity.signer_socket`) |
| Jorts Everyday80 key (32-byte seed) | signs on-chain releases; 1,024 one-time leaves, the last kept for the key's rotation | `identity.jorts_seed_file`, or `notary-signer --jorts-seed-file` |
| The Jorts leaf journal | which leaves are spent, and which release each request account and statement got | `jorts-<first 16 bytes of the key, hex>.journal`, beside the Jorts seed |
| The signer's statement journal | the statements the signer signed (one per session id) | `notary-signer --journal` |
| The owner's Solana keypair | created the seat account, receives its fees, closes it | wherever `pqtlsn-sol` reads it; not needed by the daemon itself |
| A Solana keypair that pays for posting releases | pays the transaction fee of `Release` | in `chain.release_cmd` |

Keep the seeds on the machine that runs the daemon (or its signer) and nowhere else online. The signer
process is the way to keep both keys out of the process that talks to the network: it signs link
transcripts, statements and releases only, one statement per session id, and journals each before it
answers.

## Setting it up

1. Make the two seeds (`openssl rand -hex 32 > mldsa.seed`, likewise `jorts.seed`), readable by the daemon's
   user only.
2. Create the seat account with the owner's key: `pqtlsn-sol create-seat ... --pk "$(pqtlsn notary-key
   --seed-file jorts.seed --jorts)" --link-key "$(pqtlsn notary-key --seed-file mldsa.seed)"
   [--expiry-slots N]`. It prints the seat's address. `--link-key` is the daemon's ML-DSA-87 key (or its
   Keccak-256, which `notary-key` prints as `link key`): the account names it for the seat's life, a prover
   runs a session for a request naming the seat only with a far end that holds it, and the daemon refuses a
   request whose seat account names another. A wrong one makes a seat nobody can use; a new `mldsa.seed` is a
   new seat. The owner alone can
   close it, whenever it chooses (requests others created naming it hold nothing up); a closed seat leaves a
   tombstone with its owner, so its address never names another key and releases made before the close are
   still paid.
3. Write the daemon's configuration (all of it is yours: the prover cannot influence any of it). The fields
   are documented on `notary_daemon` in `crates/pqtlsn-cli/src/main.rs`; for an on-chain seat:

```json
{ "listen": "0.0.0.0:47910",
  "identity": { "seed_file": "/var/lib/pqtlsn-seat/mldsa.seed", "jorts_seed_file": "/var/lib/pqtlsn-seat/jorts.seed" },
  "engines": ["authenticated", "asymmetric"],
  "servers": ["api.kraken.com"], "roots": "mozilla",
  "max_sessions": 4, "memory_budget_mb": 6000,
  "deadlines_s": { "hello": 20, "phase": 60, "phase_rate": 250000, "idle": 60 },
  "limits": { "puzzle_bits": 18,
              "per_prover": { "sessions": 20, "failures": 3, "window_s": 3600 },
              "prover_accounts": null },
  "chain": { "rpc": ["https://rpc-a.example.org", "https://rpc-b.example.net"], "commitment": "finalized",
             "program": "<program id>", "owner": "<owner's address>", "min_seat_fee": 300000000,
             "release_dir": "/var/lib/pqtlsn-seat/releases",
             "release_cmd": "pqtlsn-sol release --rpc https://rpc-a.example.org --program <id> --keypair /var/lib/pqtlsn-seat/payer.json --request \"$PQTLSN_SOL_REQUEST\" --file \"$PQTLSN_SOL_RELEASE\"",
             "settle_cmd": "pqtlsn-sol settle --rpc https://rpc-a.example.org --program <id> --keypair /var/lib/pqtlsn-seat/payer.json --request \"$PQTLSN_SOL_REQUEST\"",
             "settle_poll_s": 60 },
  "log": "/var/log/pqtlsn-seat.log" }
```

   `chain.release_dir` is required: the daemon makes it owner-only if missing, refuses to start if it is
   another user's or writable by anyone, and writes each request's release there as its own file
   (`release-<request>.bin`, created exclusively, then renamed), so a stranger cannot plant a link it
   writes through and concurrent sessions never post each other's release.

4. Run it under a service manager with its own user: `pqtlsn notary-daemon --config /etc/pqtlsn-seat.json`.
   Tell the provers you serve where it listens (`host:47910`): nothing on-chain carries a network address.

## Which requests it serves

The seat refuses, at the prover's hello and before any work, every request that is not all of these:
- a request account of the configured program, CLAIMED, before its deadline, by the prover in this hello:
  after its ML-DSA signature and the puzzle, the prover signs the session id (which names the request account)
  with its Solana key, and the seat checks that signature under the request's `SUBMITTER` (the key that claimed
  it, or the requester of a self-proving request). Nobody else gets a session for that request;
- naming this seat (the seat account holds this daemon's Jorts key and `chain.owner` as its owner): a seat
  serves only seat accounts its owner created;
- a policy (request shape, disclosure, engine, queries) this daemon implements;
- a seat fee of at least `min_seat_fee` (DREGG base units; default 0). The fee is the requester's offer,
  fixed in the request; set the minimum to what a session costs you (CPU, memory, the release's
  transaction fee) plus what you want for it;
- a server in `servers` (`null` serves any name), whose certificate chains to `roots` and whose key matches
  the request's pin;
- under `limits.provers` (hex SHA3-256 digests of prover ML-DSA-87 keys), a listed prover key;
- under `limits.prover_accounts` (`{ "<hex digest of a prover's ML-DSA-87 key>": "<its Solana address>" }`), a
  listed prover key, for a request its listed Solana key claimed: a seat that serves only provers you know. The
  hello proves both keys; the list is your choice of whom to work for. The prover runs with a long-term key
  (`pqtlsn prove --prover-key FILE`, the prover daemon's `"prover_key"`) and gives you its digest
  (`pqtlsn notary-key --seed-file FILE`);
- under `limits.per_prover`, a prover that has started fewer than `sessions` sessions here in the last
  `window_s` seconds, and fewer than `failures` that ended without this seat's release. Under chain order the
  prover is its proven Solana key (the request's submitter), so a new key costs a claim on-chain first;
  otherwise its ML-DSA key.

**Prepared sessions** (`limits.prepared`, off unless set). Most of a session does not depend on its request:
links, base OTs, preprocessing, the joint key share and the garbled handshake stages (8.5 of 14.1 s under the
asymmetric engine, 16.9 of 24 s under the authenticated one, measured between two data centers). With
`"prepared": { "per_key": 1, "max": 2, "ttl_s": 600 }` your seat lets a prover make that part before its request
exists and bind the session to the request in one message (`bind`) just before the handshake. At the bind the
seat runs every check it runs at the hello of an ordinary session: the request is claimed and before its
deadline, the submitter's signature (over the bound session id), your listed prover account, the shape and
response check, your minimum fee, your seat account's key, owner and link key.
- Who may prepare: a prover key you list (`limits.provers` or `limits.prover_accounts`). For keys you do not
  list set `"puzzle_bits"` inside `prepared`; with neither, the configuration is refused.
- What it costs you: each unbound session holds the memory of a whole session (it is admitted against
  `memory_budget_mb` and `max_sessions` like any other) for a request that may never come. `per_key` bounds how
  many sessions one prover key holds unbound at once, `max` how many all keys hold, and a session not bound
  within `ttl_s` is dropped.
- These are caps on what is held at one time, not on how many sessions a key prepares over time: a bound or
  abandoned session frees its place at once. A listed prover can prepare, abandon and prepare again (drawing a
  fresh joint key share each time), or bind several sessions to one request, as fast as your other limits allow.
  If that rate matters to you, set `limits.per_prover`. It bounds a key's sessions per window (each prepare is
  one), and counts as a failure of the key that prepared it a session never bound, or bound and ended without
  a release. Under chain order a bound session counts against the request's submitter instead.
- Your seat sees the server name and the redacted request of a prepared session before its bind, even if the
  bind never comes (`docs/DESIGN.md` §7). Never the private bytes.
- Nothing of a prepared session is written to disk, by the seat or by the prover: its key share and
  correlations are used once. A restart drops every prepared session and the next request runs from the start.
- `pqtlsn prove --seat-tcp` prepares its session while its `create_request` confirms and falls back to an
  ordinary session if your seat refuses (`--cold` skips the attempt).

**What a seat fee buys.** The seat fee is paid for a release that lands, never for a session: a prover can run
a session with you and never seal, and the request then expires with both fees back to its requester. The chain
cannot say whose fault an unsealed session was, so the program attaches no fee to an attempt. Bound the cost of
attempts yourself: the failure budget above, the puzzle, an allowlist (`provers`, `prover_accounts`) for a seat
that serves known provers only. Under chain order the budget binds the request's Solana submitter, which must have
claimed the request; without chain order and without a list an ML-DSA key is free to make, and the budget bounds one
key while the puzzle bounds many.

## What it exposes to the network

One TCP port (`listen`). Before the prover has signed the session id with its key and solved the puzzle
(`limits.puzzle_bits`; 18 bits is about a quarter of a second of a prover's CPU), the daemon has allocated
nothing beyond the connection. At most 512 connections are open at once, at most 8 per source while still
inside their hello deadline; the whole hello must finish within `deadlines_s.hello`, counted from the
accept, however slowly the bytes arrive. Admitted sessions are capped by `max_sessions` and by
`memory_budget_mb` (each session's memory is estimated from its configuration before it starts). Each
phase runs under `deadlines_s.phase` plus a second for every `phase_rate` bytes it moves (bytes per second,
default 250000, 2 Mbit/s): a large phase over a slow path (a browser seat's 37 MB authenticated preprocessing)
is not cut while its bytes keep moving at that rate, and a stalled peer ends its session once the floor and
the credit its bytes earned are spent.

The daemon also connects out: to the RPC endpoints (reads, and `release_cmd` posts), and to each server
whose certificate it checks only through the prover (the server connection is the prover's, unless you
enable `hold_connection_port`).

## The chain view

The seat releases after it reads the request COMMITTED with its own statement digest, from the RPC endpoints
you configure (one, or several on distinct hosts whose answers must then agree), at `finalized` or `confirmed`. The
seat trusts its RPC provider for its view of the chain; a dishonest provider is outside what this design defends
against. The seat speaks TLS to an `https://` endpoint with pqtlsn's own client, which offers only
`X25519MLKEM768` and ChaCha20-Poly1305: on 2026-12-10 the only keyless public devnet endpoint that accepted it was
`api.devnet.solana.com` (`sol/DEVNET.md`). The release is posted until the configured
view shows it: at `finalized` that is final; at `confirmed` a release on a fork the cluster drops is not
posted again once the view has shown it. A separate signer (`notary-signer`) reads its own view, finalized,
and waits up to 40 s for it to show the commitment a `confirmed` daemon asks it to release for.

## The Jorts key: leaves, rotation, expiry

- Each release spends one leaf; a key has 1,023 for releases. The daemon refuses to sign once only the last
  leaf is left: that leaf signs the key's rotation.
- Rotate before you run out, or before the key's expiry slot, whichever comes first: `pqtlsn jorts-rotate
  --seed-file jorts.seed --new-seed-file jorts2.seed --program <id> --seat <seat> --epoch <current epoch>
  --expiry <slot>` prints the new key and its signature; `pqtlsn-sol rotate ...` posts it. Then point the
  daemon at the new seed. Rotation requires a live key: **an expired seat is dead**, and only closing it is
  left.
- The program keeps a bitmap of the leaves each key has used on-chain and refuses a used one.

## Backups, and what must never be restored

Back up, offline, encrypted:
- both seeds (`mldsa.seed`, `jorts.seed`, and each new seed at rotation);
- the owner's Solana keypair (it closes the seat and receives the fees).

**Never restore a Jorts journal from a backup, and never run two daemons on one Jorts key.** The journal
is the only record of which leaves have signed. A copy that is older than the live one has forgotten
leaves the key already used, so the seat would sign a second message with a leaf that has signed one. A
Jorts leaf is a one-time signature: two signatures under one leaf can let whoever holds both forge a third
message for it. If the first of them never landed on-chain (a release signed but not posted, or posted to a
request that then expired), the bitmap does not protect it, and the forged message can be posted under that
leaf.

The journal is append-only and synced before a signature leaves the process; the daemon takes an exclusive
lock on it, so a second process on the same key and journal refuses to start. Copying the journal for
inspection is harmless; putting a copy back is not.

If the journal is lost or you cannot be sure it is the latest:
1. stop the daemon;
2. do not sign any release with that key again;
3. rotate with the reserved last leaf to a fresh key (`jorts-rotate`, `pqtlsn-sol rotate`) and start the
   daemon on the new seed with a new, empty journal. If the rotation leaf may already have signed (a
   rotation you started and cannot account for), close the seat instead and create a new one.

The ML-DSA seed has no journal on-chain; the signer's statement journal keeps it from signing two different
statements for one session id. Restoring an old copy of that journal has the same shape of risk for
off-chain receipts; treat it the same way. Run one signer per ML-DSA key, always with its `--journal`: the
signer holds the journal locked while it runs (a second signer on it refuses to start), and the journal
names its key (a signer started on another key's journal refuses too); two signers on one key with two
journals would each sign a different statement for one session id, and nothing can see that from here.

## Fees and closing

The seat fee is paid to the owner's DREGG token account at `Settle`, when the seat's release landed in its
window, on every outcome but one: a NO_ANSWER of a request without the response check returns the seat fee to
the requester (without the check a bad tag cannot be told from a bad release; DESIGN.md §4 has the table). Anyone may settle, and nobody is paid to, so with
`chain.settle_cmd` the daemon settles what it is owed itself: every `settle_poll_s` it reads each request it
released (the files in `release_dir`) and, once the request concluded or its open grace passed, runs the command
with `PQTLSN_SOL_REQUEST` set; a settled request's file moves to `release_dir/settled/`. Without it, settle by
hand (`pqtlsn-sol settle --request`) or leave it to the prover or requester. To retire a seat: stop accepting
sessions and `pqtlsn-sol close-seat` with the owner's key, at any time; requests that name it are never released
after that and expire, and the ones it released before still settle to the owner.

## In a TEE: an attested seat (an option)

Anyone with an Intel TDX confidential VM can serve as a seat a consumer accepts by measurement, with no registry and
nobody's permission: the seat makes its keys inside the trust domain and registers a quote that binds them. The
recipe, what it costs, what the operator can and cannot do and what it does not prove are in
[`RUNNING_AN_ATTESTED_SEAT.md`](RUNNING_AN_ATTESTED_SEAT.md); the design in [`DESIGN.md`](DESIGN.md) §11.
