# Running a seat

A seat is a pqtlsn notary that also serves sol-pqtlsn, a separate project of Solana programs built on the notary
(the two share a repository for convenience; the notary has nothing to do with Solana). `pqtlsn-sol seat run`
runs the notary's own daemon (the loop and the configuration of `pqtlsn notary serve`) with sol-pqtlsn's policy
for deferred release plugged in: the notary part (its ML-DSA-87 key, the session, the certificate check, the
receipt) needs no chain; the Jorts key, the seat account and the chain reads below are sol-pqtlsn's.

On-chain, a seat is the one party that runs a session with a prover, endorses its statement and the response's
records (as ciphertext) before the prover commits them, and, once the commitment is on-chain, releases its key share.
It cannot read the response before the commitment.
This page is for whoever operates one with `pqtlsn-sol seat run`. A seat in a browser tab is the page's (see the
page's own notes); the rules on keys and the journal below hold for it too. A pool request accepts only the authenticated engine
by default (`DESIGN.md` §6), so a tab seat on the asymmetric engine, the light one for a home uplink, does not serve
pool requests by default.

What a seat is on-chain, the release message and the fee table are in [`DESIGN.md`](DESIGN.md).

## What you hold

| Key or file | What it does | Where |
|---|---|---|
| ML-DSA-87 link key (32-byte seed) | authenticates the seat's MPC links and signs off-chain receipts | `link.seed` in the seat's `keys` directory, or in a separate signer process (`pqtlsn-sol seat signer`, named by `serve.identity.signer_socket`) |
| Jorts Everyday80 release key (32-byte seed) | endorses, on-chain, the statement of each session it serves to the end (one leaf each); a key of height 16 has 65,536 one-time leaves, the last kept for the key's rotation | `release.seed` in the seat's `keys` directory, or in the signer |
| The Jorts leaf journal | which leaves are spent, and which endorsement each request account and statement got | beside the release seed, named by the key |
| The release journal | one line per endorsed session: what the endorsement names, its release token and the seat's masked secret. **Secret material**: the masked secrets open the responses of commitments not yet released, and the tokens release them. Owner-only (0600) | `releases-<first 16 bytes of the seat address, hex>.journal` in the seat's `keys` directory, or, for a seat whose keys are in its signer, in `$PQTLSN_SOL_HOME/<profile>/seat-<name>/`; a seat in a browser tab keeps it in the page's own storage (the origin-private file system) |
| The signer's statement journal | the statements the signer signed (one per session id) | the signer's `--journal` |
| The profile's Solana keypair | created the seat account, receives its fees, pays for posting its releases, closes it | the profile's `keypair` |

Keep the seeds on the machine that runs the seat (or its signer) and nowhere else online. The signer
process is the way to keep both keys out of the process that talks to the network: it signs link
transcripts, statements and endorsements only, one statement per session id, and journals each before it
answers.

## Setting it up

1. A profile for the cluster (`pqtlsn-sol init --cluster devnet`, or `local up` on your machine): its keypair is
   the seat's owner.
2. `pqtlsn-sol seat create --name mine --listen 0.0.0.0:47910 --tcp seat.example.org:47910 --server api.kraken.com`
   makes both seeds (owner-only, in
   `$PQTLSN_SOL_HOME/<profile>/seat-mine/`), creates the seat account naming the release key and the link
   key's Keccak-256, and adds the seat to the profile as `mine`, with a `serve` table to edit. It prints the
   seat's address and the link key's pin. The account names the link key for the seat's life: a prover runs a
   session for a request naming the seat only with a far end that holds it, and the seat refuses a request
   whose seat account names another. A new link seed is a new seat. The owner alone can close it, whenever it
   chooses (requests others created naming it hold nothing up). Closing returns the whole account's rent; the
   address never names a seat again (its first key's record stays), and releases made before the close are still
   paid: each request records its serving seat's owner at `Commit`.
3. Edit the seat's entry in `profiles.toml` (all of it is yours: the prover cannot influence any of it). The
   `serve` table is the notary daemon's own configuration (`pqtlsn_cli::daemon::Config`, the one `pqtlsn notary
   serve --config` reads); the chain (endpoints, program, commitment, owner) is the profile's:

```toml
[devnet.seats.mine]
account = "<the seat's address>"
tcp     = "seat.example.org:47910"            # where provers reach it
keys    = "~/.config/pqtlsn-sol/devnet/seat-mine"
# The nine fee floors, in DREGG base units (1 DREGG = 1,000,000). A key left out takes its stock floor.
min_fee = 300000000                           # a session
min_fee_per_kb = 50000000                     # added for each started KiB of the request's template
min_fee_per_request = 3900000                 # added for each request of a list after the first
# Under the response check, by the suite the request declares: the session (the greater of this and min_fee),
# each record its response limit allows beyond 7, and each started KiB beyond 25 KiB (8 KiB and the record that
# crosses them). The KiB term also carries opening the response on-chain: the seat may have to open it itself.
min_fee_checked = 430000000                   # TLS_CHACHA20_POLY1305_SHA256
min_fee_per_response_record = 3300000
min_fee_per_response_kb = 6500000
min_fee_checked_aes128 = 400000000            # TLS_AES_128_GCM_SHA256
min_fee_per_response_record_aes128 = 89000
min_fee_per_response_kb_aes128 = 6500000
# open_lamports = 1000000                     # the most SOL it spends opening one released request (default 0.001)

[devnet.seats.mine.serve]
listen = "0.0.0.0:47910"
engines = ["authenticated", "asymmetric"]
servers = ["api.kraken.com"]
roots = "mozilla"
max_sessions = 4
memory_budget_mb = 6000
log = "/var/log/pqtlsn-seat.log"
[devnet.seats.mine.serve.deadlines_s]
hello = 20
phase = 60
phase_rate = 250000
idle = 60
[devnet.seats.mine.serve.limits]
puzzle_bits = 18
[devnet.seats.mine.serve.limits.per_prover]
failures = 8
window_s = 3600
```

The `limits` above are what `seat create` writes (add `sessions = <n>` under `per_prover` for a rate cap per
key). An honest prover pays the puzzle once a session, about a quarter of a second of CPU beside a 14 to 24 s
session; eight failures an hour per submitter key is above what server faults, check refusals and late commitments
give an honest key.

4. Run it under a service manager with its own user: `pqtlsn-sol seat run mine`. It posts each release itself,
   from the profile's keypair, at a priority fee of the profile's `priority_fee` or 10,000 micro-lamports per
   compute unit, whichever is more, opens to its conclusion each response it released that nobody else opened
   (below, "Fees and closing"), and settles what it is owed. At start, and every 30 s after, it releases what
   its release journal still owes (below). Tell the provers you serve where it listens
   (`tcp`): nothing on-chain carries a network address.

## Which requests it serves

The seat refuses, at the prover's hello and before any work, every request that is not all of these:
- a request account of the configured program, OPEN, before its deadline, for the submitter this hello names:
  after its ML-DSA signature and the puzzle, the prover's admission block names the request and the Solana key
  that will commit, signed by that key over the session id, and the seat checks the signature and that the
  request allows the key at the seat's finalized slot (a self-proving request its requester; a pool request a
  prover it lists, one after the first only once the first's window, `PROVER_WINDOW_SLOTS`, has passed; any key if
  it lists none).
  The session's statement names that key and this seat, so no other key can commit it;
- listing this seat (the seat account holds this seat's release key, its link key, and the profile's keypair as
  its owner): a seat serves only seat accounts its owner created;
- a policy (request shape, engine, queries) this daemon implements, and an engine the request accepts: a request
  that accepts only the authenticated engine (every pool request, by default) is refused an asymmetric session
  here, before any work, leaf or admission slot, and without charging the key a failure;
- a request that has not struck this seat: a seat struck at a reopen (below) serves that request no more;
- a template, read from the requester's template buffer (its head naming the request, its Keccak-256 the request's
  template digest), each request no longer than the daemon's `max_request_len` (16,383 bytes by default), at most
  `serve.limits.max_requests` requests (32 by default) and a record limit at most
  `serve.limits.max_response_records` (none by default), refused at the hello;
- a session that runs the request's count of requests and its declared response limits, with the relay memory
  those need and no more (`max_response_len`): the session reads the server only through the record that crosses
  a limit, and the seat books memory for no more than that;
- a seat fee of at least `min_fee` (DREGG base units), under the response check at least the greater of it and
  `min_fee_checked`, plus `min_fee_per_kb` for each started kilobyte of the template
  (`fee ≥ floor + min_fee_per_kb × ceil(TEMPLATE_LEN / 1024)`), plus the list's and the response limits' terms
  (`min_fee_per_request`, `min_fee_per_response_record`, `min_fee_per_response_kb`; a client declares the limits
  its probe of the server saw, or 7 records and 8 KiB a request, which the session floor covers with the record that
  crosses them; the check's terms by the suite the request declares, the `_aes128` keys for AES-128-GCM). A key
  left out takes its stock floor: the owner's, above what the cost model of DESIGN.md §10, "Fees", gives; that
  section's table "Stock floors" lists all nine, and a client offers them to a seat it knows no floors of. Setting a
  ChaCha20-Poly1305 check term without its `_aes128` twin leaves AES-128-GCM requests at the stock floor, which
  `pqtlsn-sol status` reports (`floors_one_suite`). The fee is the requester's offer, fixed in the request; set
  the floors to what a session costs you (CPU, memory, the release's transaction fee, a leaf of your key) plus
  what you want for it. To serve any fee, 0 included, set all nine to zero:

  ```toml
  [devnet.seats.mine]
  min_fee = 0
  min_fee_per_kb = 0
  min_fee_per_request = 0
  min_fee_checked = 0
  min_fee_per_response_record = 0
  min_fee_per_response_kb = 0
  min_fee_checked_aes128 = 0
  min_fee_per_response_record_aes128 = 0
  min_fee_per_response_kb_aes128 = 0
  ```

- a server in `servers` (`null` serves any name), whose certificate chains to `roots` and whose key matches
  the request's pin;
- under `serve.limits.provers` (hex SHA3-256 digests of prover ML-DSA-87 keys), a listed prover key;
- under the seat entry's `prover_accounts` (`"<hex digest of a prover's ML-DSA-87 key>" = "<its Solana
  address>"`), a listed prover key, for a session whose submitter is its listed Solana key: a seat that serves only provers
  you know. The hello proves both keys; the list is your choice of whom to work for. The prover runs with a
  long-term key and gives you its digest (the pin `pqtlsn-sol prover run` prints);
- under `limits.per_prover`, a prover that has started fewer than `sessions` sessions here in the last
  `window_s` seconds, and fewer than `failures` that ended without this seat's release. Under chain order the
  prover is the submitter key its admission proves, which costs nothing to make: the puzzle is what meters
  fresh keys; otherwise its ML-DSA key. A prover that ran a whole session and lost the race to commit to another
  is not charged a failure;
- at most 2 sessions at once for one request in this seat process (`MAX_SESSIONS_PER_REQUEST`), so strangers
  cannot hold a request's sessions; a session holds its place until it endorses, not through the wait for the
  commitment. The
  requester's own key is outside that bound and never refused by it, and is charged against the failure budget
  like any key.

**Prepared sessions** (`limits.prepared`; `seat create` writes the table with its defaults: `per_key` 1, `max` 1,
`ttl_s` 600). Most of a session does not depend on its request: links, base OTs, preprocessing, the joint key share
and the garbled handshake stages (8.5 of 14.1 s under the asymmetric engine, 16.9 of 24 s under the authenticated one,
measured between two data centers). Your seat lets a prover make that part before its request exists and bind the
session to the request in one message (`bind`) just before the handshake: a prover's warm pool. At the bind the
seat runs every check it runs at the hello of an ordinary session: the request is open, before its deadline
and lists this seat, the submitter's signature (over the bound session id) and that the request allows it, your
listed prover account, the shape and
response check, your minimum fee, your seat account's key, owner and link key.
- Who may prepare: a prover key you list (`serve.limits.provers` or `prover_accounts`); with neither list, nobody.
  For keys you do not list, set `"puzzle_bits"` inside `prepared` (the seat images ask 22 bits, about 16 times the
  hello's 18, roughly what preparing one costs your seat). Off by default: a prepared session holds a session's
  memory for no request, and at 18 bits a stranger would pay a quarter of a second for each ten minutes of it.
- What it costs you: memory, booked like a running session's. A prepared session is admitted against
  `memory_budget_mb` and `max_sessions` at its hello for what it holds until its bind
  (`pqtlsn_mpc::daemon::prepared_memory`: its preprocessing, with the response check's material for the
  expected response; an authenticated one prepared for request records of 1 KiB and a 16 MiB response ceiling
  is booked 1,444 MiB, for 768 B and the largest ceiling a request's limits need 1,389 MiB, an asymmetric one for
  1 KiB 705 MiB), and only while a running session of its size would still be
  admitted beside it, a place and its memory: prepared sessions never take your last place. `max` must be
  below `max_sessions` and the budget must hold two of the least of them, or the configuration is refused. At
  the bind its booking moves, in place, to what the bound request needs (its count of requests and its response
  limit, as for a session bound at its hello); a bind your budget cannot take is refused "busy" and the session
  ends. `per_key` bounds how many sessions one prover key holds unbound at once, `max` how many all keys hold,
  and a session not bound within `ttl_s` is dropped, its booking with it. `ttl_s` counts from the hello, so it
  includes the preparation itself: lowering it toward a minute drops provers on slow links (preparing took about
  36 s from a home uplink).
- These are caps on what is held at one time, not on how many sessions a key prepares over time: a bound or
  abandoned session frees its place at once. A listed prover can prepare, abandon and prepare again (drawing a
  fresh joint key share each time), or bind several sessions to one request, as fast as your other limits allow.
  If that rate matters to you, set `limits.per_prover`. It bounds a key's sessions per window (each prepare is
  one). A session never bound counts as a failure only of a key you do not list (one admitted against the
  puzzle): a listed prover's warm pool lets sessions expire when no request comes, and you chose to hold them
  for it. A bound session that ends without a release is a failure; under chain order it counts against its
  submitter key instead.
- A seat in a browser tab holds none. It serves one session per link with no admission beside it, and a tab's
  WebAssembly memory peaks at about 1 GB per authenticated session and never shrinks: a session held for a
  request that may not come would take the tab's only place.
- Your seat sees the server name and the redacted request of a prepared session before its bind, even if the
  bind never comes (`docs/DESIGN.md` §7). Never the private bytes.
- Nothing of a prepared session is written to disk, by the seat or by the prover: its key share and
  correlations are used once. A restart drops every prepared session and the next request runs from the start.
- `pqtlsn-sol ask` prepares its session while its `create_request` confirms and falls back to an ordinary
  session if your seat refuses.

**What a seat fee buys.** The seat fee is paid for a release that lands, never for a session: a prover can run
a whole session with you and never commit, which costs you the session and the leaf your endorsement spent, and
the request then stays open for other provers or expires with both fees back to its requester. The chain cannot
say whose fault an uncommitted session was, so the program attaches no fee to an attempt. The puzzle and the
failure budget `seat create` writes bound the cost of attempts; an allowlist (`provers`, `prover_accounts`) makes a
seat that serves known provers only. The budget binds a submitter key, and a key is free to make: the budget bounds
one key while the puzzle bounds many.

## What it exposes to the network

One TCP port (`listen`). Before the prover has signed the session id with its key and solved the puzzle
(`limits.puzzle_bits`; 18 bits is about a quarter of a second of a prover's CPU), the daemon has allocated
nothing beyond the connection. At most 512 connections are open at once, at most 8 per source while still
inside their hello deadline; the whole hello must finish within `deadlines_s.hello`, counted from the
accept, however slowly the bytes arrive. Admitted sessions are capped by `max_sessions` and by
`memory_budget_mb`: each session is booked before it starts for what a seat was measured to hold for its shape
(`pqtlsn_mpc::daemon::session_memory`: its engine, count and length of requests and, under the response check,
the records its response limit lets the check read, of which either engine holds one segment of 16 at a time),
with 10% over the measurement and 128 MiB for what a prover can make the link hold ahead of the protocol
(`pqtlsn_mpc::net::LINK_HOLD`: a 64 MiB backlog and one frame of up to 64 MiB). An authenticated session for a short
request is booked 1,049 MiB, 1,400 MiB with the response check and the default response limit (7 records and 8
KiB), 14 MiB more for each record up to 19 and half a MiB for each past that: 1,689 MiB at the largest limit (256
records). A stock seat's 4,096 MiB holds two checked sessions of the default limit at once (three of the 3-record
limit it had before), a 5,632 MiB pool four. An asymmetric one is booked 584 and 931 MiB, 13 MiB more for each
record up to 19 and 3.3 MiB for each past that (the check's material is spent a segment at a time; what its closing
proof keeps of each record is the rest): 1,862 MiB at the largest limit, which a stock seat admits. Each
phase runs under `deadlines_s.phase` plus a second for every `phase_rate` bytes it moves (bytes per second,
default 250000, 2 Mbit/s): a large phase over a slow path (a browser seat's 37 MB authenticated preprocessing)
is not cut while its bytes keep moving at that rate, and a stalled peer ends its session once the floor and
the credit its bytes earned are spent.

The seat also connects out: to the profile's RPC endpoints (reads, and its releases and settlements), and to each server
whose certificate it checks only through the prover (the server connection is the prover's, unless you
enable `hold_connection_port`).

## The chain view

The seat releases after it reads the request COMMITTED with exactly the commitment it endorsed (this instance of
the request, itself as the serving seat, the statement digest, `R`, the lock and the commit-by slot), from the
profile's RPC endpoints (one, or several on distinct hosts: a read goes by the endpoints that answer it, any one of
them suffices, and those that answer must agree), at `finalized` commitment on every
cluster (local, devnet, mainnet, the browser seat, the attested image alike: 0 to 2 slots after the commitment
lands on the clusters measured in 2026-12, at most `FINALITY_SLOTS`, 32, as the windows budget it). The profile's `commitment` is only what the seat's own transactions wait for. The
seat trusts its RPC provider for its view of the chain; a dishonest provider is outside what this design defends
against. The seat speaks TLS to an `https://` endpoint with pqtlsn's own client, which offers only
`X25519MLKEM768` and ChaCha20-Poly1305: on 2026-12-10 the only keyless public devnet endpoint that accepted it was
`api.devnet.solana.com` (`sol/DEVNET.md`). It keeps its connections to an endpoint open between calls (HTTP/1.1 on
one TLS session each, up to four idle ones an endpoint, none used after 4 s idle), so a call after the first costs one
round trip (measured 2026-12-12 to devnet: 12 ms a call from a Hetzner host, 45 ms from a home line). The release is
posted until the view shows it finalized (again every 20 s until then: a post on a fork the cluster drops, or one the RPC lost, is posted again),
or until the release end passes.

**Two windows, both in slots.** When the seat endorses, it signs a commit-by slot: the finalized slot it reads plus
a commit window sized to the upload of the records it endorsed (`chain::commit_window`: 399 slots, at least 60 s, for
one small record; 1,587 for the largest, `MAX_COMMIT_WINDOW_SLOTS`; `DESIGN.md` §3), or the request's deadline if that comes first. The program takes the commitment only strictly before that slot. The seat waits for it, the token kept,
reading the finalized slot first and the account after it, and gives up only once a slot at or past the commit-by
slot was final before an account read that does not hold the commitment. A read that fails teaches it nothing: it
reads again. Its release can then land until the release end, the commit-by slot plus 1,632
(`RELEASE_WINDOW_SLOTS`), whenever in its bound the prover committed. A seat does not endorse when its key would
expire before that release end. A commitment the program takes is therefore one your seat was still waiting for;
under the authenticated engine, a commitment your seat does not release by the release end is logged against it,
and the `Reopen` that anyone may then send strikes your seat from that request: the program takes no commitment
naming it there again, another listed seat serves the next attempt, and you lose that request's fee and nothing
else.

A separate signer (`pqtlsn-sol seat signer`) signs endorsements only, and reads its own view, finalized, to check each
one first: its instance is the request's `CREATED_SLOT`, its commit-by slot is at most the deadline and more than 32
slots past the signer's finalized slot, and the key's expiry is at least the release end. It holds no token and no
masked secret, so it can endorse but never release.

## The Jorts key: leaves, rotation, expiry

- Each endorsement spends one leaf, whether or not the prover then commits; a key (height 16, 65,536 leaves) has
  65,535 for endorsements. The daemon refuses to endorse once only the last leaf is left: that leaf signs the key's
  rotation. In practice a key is rotated for its expiry, not its leaves.
- Making a key is about 67 million Keccak-256 calls: measured 22 s on one core of an Apple M2 Max, 8.5 s on two,
  2.5 s on its twelve (a 2-vCPU cloud VM, about 13 s at the rate measured on a build box): `seat create` and
  `seat rotate` do it once, and keep the key's public tree beside its seed (`jorts-<pk_seed>-h16.leaves`, 1.3 MB,
  nothing secret in it), so `seat run` and every other command start without it. The seat account carries the
  leaf bitmap (8,192 bytes): its rent, about 0.022 SOL at mainnet's rate, is the owner's and comes back at `seat
  close`.
- Rotate before you run out, or before the key's expiry slot, whichever comes first: `pqtlsn-sol seat rotate
  mine` makes the new release seed beside the old one, signs the rotation with the reserved leaf and posts it.
  Restart `seat run` afterwards. Rotation requires a live key: **an expired seat is dead**, and only closing it
  is left.
- The program keeps a bitmap of the leaves each key has used on-chain (each `Commit` marks its endorsement's) and
  refuses a used one.

## Backups, and what must never be restored

Back up, offline, encrypted:
- both seeds (`link.seed`, `release.seed`, and each new seed at rotation);
- the profile's Solana keypair (it closes the seat and receives the fees).

**Never restore a Jorts journal from a backup, and never run two seats on one Jorts key.** The journal
is the only record of which leaves have signed. A copy that is older than the live one has forgotten
leaves the key already used, so the seat would sign a second message with a leaf that has signed one. A
Jorts leaf is a one-time signature: two signatures under one leaf can let whoever holds both forge a third
message for it. If the first of them never landed on-chain (an endorsement no prover committed), the bitmap does
not protect it, and the forged message can be posted under that leaf.

The journal is append-only and synced before a signature leaves the process; the daemon takes an exclusive
lock on it, so a second process on the same key and journal refuses to start. Copying the journal for
inspection is harmless; putting a copy back is not.

**The release journal** is what a restart releases from: `seat run` reads it at start, and every 30 s while it
runs, and releases every authenticated-engine session it endorsed whose commitment is on-chain inside its window, or
still may be (its request open before the commit-by slot: it waits for that commitment as the session would have),
and that no session of the running seat is releasing itself; so a session whose wait ended while the chain could not
be read is still released once reads return inside its window. An asymmetric one it does not: its prover's proof is
checked inside the session, which the restart ended, so it goes unreleased: reopened, or expired at the deadline,
logged against nobody and striking nobody. A session's line is dropped from the journal (the file rewritten,
owner-only) once nothing can release it any more: released, committed by another session, reopened, settled, or its
window closed. A seat in a browser tab does the same when its page is opened again (its next "Serve", or "Release
earlier sessions"), from the journals earlier tabs left in the page's storage; it serves no chain-ordered session
when the browser gives the page no such storage, and the page says whether the browser granted it persistent
storage (without it the browser may clear the journal while no tab of the page is open: reopen the page within the
release window).
Keep it on the seat's machine, owner-only, and never copy it anywhere less trusted: its masked secrets and tokens
release, and open, every commitment not yet released. A seat that starts without it (lost, or a fresh machine)
cannot release what it endorsed before, and under the authenticated engine each such commitment is logged against
your seat after its release end, which strikes it from that request. To restart without that, stop admitting sessions and wait until the last
endorsement's release end (its commit-by slot plus `RELEASE_WINDOW_SLOTS`, 1,632 slots) has passed.

If the leaf journal is lost or you cannot be sure it is the latest:
1. stop the seat;
2. do not endorse anything with that key again;
3. rotate with the reserved last leaf to a fresh key (`pqtlsn-sol seat rotate`) and start the seat on the new
   seed with a new, empty journal. If the rotation leaf may already have signed (a
   rotation you started and cannot account for), close the seat instead and create a new one.

The ML-DSA seed has no journal on-chain; the signer's statement journal keeps it from signing two different
statements for one session id. Restoring an old copy of that journal has the same shape of risk for
off-chain receipts; treat it the same way. Run one signer per ML-DSA key, always with its `--journal`: the
signer holds the journal locked while it runs (a second signer on it refuses to start), and the journal
names its key (a signer started on another key's journal refuses too); two signers on one key with two
journals would each sign a different statement for one session id, and nothing can see that from here.

## Fees and closing

The seat fee is paid to the owner's DREGG token account at `Settle`, when the seat's release landed in its
window and the response was opened to its conclusion, on every outcome but two: a NO_ANSWER of a request without
the response check, and a list's INCOMPLETE, return the seat fee to the requester (without the check a bad tag cannot
be told from the prover's doing; DESIGN.md §4 has the table). A released request that nobody opens settles after its
open grace (576,000 slots, at least a day) paying nobody, the seat included: no outcome was computed.

So `seat run` opens what it released when nobody else has: every minute it reads the requests it released, and one
still RELEASED on two rounds running (the prover had its turn) it opens to its conclusion, its own SOL paying the
`Open`s, if what the rest costs at most (each `Open` a signature and a whole transaction's compute units at the
profile's `priority_fee`) is within the seat entry's `open_lamports` (default 1,000,000 lamports, 0.001 SOL: the
largest request the program admits, 28 `Open`s at eight queries, at 10,000 micro-lamports a unit; 0 never opens).
A request over that budget is logged (`open_over_budget`) and left. It opens without first computing the outcome
(the program decides it); an outcome that pays the seat nothing costs it at most that budget, and the floor's
KiB term prices opening what a request's limits let it commit. Anyone may settle, and nobody is paid to, so `seat run`
settles what it is owed itself, once the request concluded. To retire a seat: stop accepting
sessions and `pqtlsn-sol seat close mine`, at any time (`seat expire mine` first ends its key before its expiry slot); requests it serves are never released after that and
expire, and the ones it released before still settle to the owner.

## In a TEE: an attested seat (an option)

Anyone with an Intel TDX confidential VM can serve as a seat a consumer accepts by its image and platform, with no registry and
nobody's permission: the seat makes its keys inside the trust domain and registers a quote that binds them. The
recipe, what it costs, what the operator can and cannot do and what it does not prove are in
[`RUNNING_AN_ATTESTED_SEAT.md`](RUNNING_AN_ATTESTED_SEAT.md); the design in [`DESIGN.md`](DESIGN.md) §11.
