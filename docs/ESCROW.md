# The two-sided escrow (`sol/escrow`)

**Status (2026-12-10): an example program of sol-pqtlsn. On `main`, with LiteSVM tests; run end to end on a local
validator and on devnet (upgradeable, built from `9846e74`, program id not stable, `sol/DEVNET.md`: a bet settled
through a seat in a browser tab). Not on mainnet.** It is built on sol-pqtlsn, a separate project built on
the pqtlsn notary; the notary has no part in anything below.

Two named parties stake DREGG on a value a web server returns. One of them proves the value
(`pqtlsn-sol ask`); the other holds a notary seat
(a daemon, or a browser tab). Neither can fake the answer: a prover cannot forge a response its
opponent's seat helped open, and a party's own seat never counts for that party. The chain settles
on what it can attribute, and returns each stake where it cannot.

The program is `sol/escrow` (crate `pqtlsn-escrow`): its pure rules are `src/lib.rs`, its
entrypoint `src/program.rs`. It holds no authority over the base program; it reads the base
program's request accounts through `pqtlsn-sol-wire`. The client is `sol/client/src/escrow.rs`
(`pqtlsn-sol escrow ...`). The DREGG mint is fixed at build (`SOL_PQTLSN_DREGG_MINT`, as for the base
program), and so is the one sol-pqtlsn deployment the escrow reads (`SOL_PQTLSN_BASE_PROGRAM`, base58,
`pqtlsn_sol_wire::deployment::BASE_PROGRAM`, shared by every program built on sol-pqtlsn). A bet does not name a base program: no party can propose a bet whose
seats and requests are accounts of a program it deployed itself, which would write whatever answer it
liked.

## A bet

`Propose` (party A, who deposits `stake_a`) creates the bet `["bet", party_a, party_b, id]` and its
vault `["bvault", bet]` (a Token-2022 account of the pinned DREGG mint, the bet its authority). The
bet holds every term, and nothing changes them after `Propose`. It is sized to them (`PQESBET4`): 532 bytes of head and
fixed terms, then the keys, the strike, the server name and the neutral lists in `pqtlsn_sol_wire::accept`'s wire form,
which end the terms, then 512 bytes of attested evidence only when a measurement is listed. A bet of one key, a 4-byte
strike, a 15-byte name and one neutral seat is 631 bytes (1,954,425 lamports at mainnet's rent; the fixed layout it
replaces was 2,344 bytes, 6,365,400 lamports):

- **the question**: the server's name, its pinned keys (SHA-256 of the SubjectPublicKeyInfo, one to
  four, or `name_only`), the request template's digest, the query's bytes and which of a request's
  queries it is, and `max_skew_s`. Its `topic_id` is FEEDS.md §1.1's under the base program the escrow
  was built for, so a feeds topic of the same terms has the same identifier; no Topic account is
  needed or read;
- **`not_before`**: a reading's server `Date` must be at least this (unix seconds);
- **the rule and strike**: GE, GT, LE, LT (an exact decimal comparison at scale 18) or EQ (the value's
  bytes); true favours A;
- **the seats**: A's own seat (index 0), B's own seat (index 1), and the neutral side by
  `pqtlsn_sol_wire::accept`'s rule: neutral seats listed by address (2 to 9), and measurements, any
  attested seat whose record names one over the bet's floors (TCB status, evaluation, TCB date) being a
  neutral seat nobody had to name, each counting as its machine (its platform's PPID hash: several seat
  identities on one TDX host are one neutral seat); with `q`, the number of neutral seats a side
  needs; and the provers neutral evidence must come from (none: either party's own proving);
- **the time**: the accept deadline, the window, the expiry (all slots);
- **the stakes**, in DREGG base units.

`Propose` checks each seat against its account: a live seat of the base program, at the seat address
of the digest it stores. A's own seat must be owned by A, B's by B, and every neutral seat by neither.
No seat appears twice; at most 8 neutral seats, measurements and provers together, none twice, at least
one neutral seat or measurement; `1 <= q <=` the neutral seats listed (8 with a measurement listed:
attested seats are any number); A is not B, the strike is one the rule reads,
the query is one the base program's own validator takes in a request (`Query::decode`) and its result
is of the strike's kind, and the expiry leaves a full window after the accept deadline. A bet no request
can ever answer is refused before it takes A's stake.

`Accept` (party B, who deposits `stake_b`) names the bet's `terms_hash`
(`Keccak("pqtlsn-escrow/terms/v1" || every term)`). B's signature is therefore on every term,
including its own seat, the neutral seats, measurements, floors and provers, `q` and the keys, and on
no other bet that might later stand at the same address (the hash covers the terms, from `TERMS` to the end of the
lists; the head before them and the attested evidence after them change).

**Provers.** A party proving for itself through the opponent's own seat is the base case and needs no
list: that seat's operator is the one party with every reason not to help forge a reading for the other,
so a forgery takes both parties. A prover only changes what neutral evidence is worth, and there both sides
face the same question (a neutral seat with a colluding prover), so a bet holds one prover list, for neutral
evidence, which both sign. Empty, each party proves its own neutral evidence and the reading is as good as the
neutral seat; listed, a forgery through a neutral seat also takes a listed prover (through an attested
neutral seat, a break of the TEE and a listed prover: `docs/DESIGN.md`'s trust table). Lists per side would
add nothing: a party never proves for the other.

## Evidence

`Submit` (anyone) takes one sol-pqtlsn request account and the base program's attestation account of
its seat (`["attest", seat]`). The attestation account is read only for a seat the bet does not list, which counts
only by what its record says: it must be the base program's record at the seat's attestation address, checked with
one `create_program_address` by the bump the record stores (another address is `ACCOUNT`); without one that seat is
`NOT_PINNED`. A listed seat counts by its address, and any account stands in for its record. The reading counts as a
reading of the bet's question when (FEEDS.md §0.1, with the bet's own terms):

| Check | Refusal |
|---|---|
| owned by the base program the escrow was built for, its request magic, at the request address of the requester and nonce it records | `NOT_REQUEST` (10) |
| `FULFILLED` | `NOT_FULFILLED` (11) |
| a joint request | `POLICY` (12) |
| `server_id(name, the request's key)` is the request's, and the key is pinned (unless `name_only`) | `SERVER` (13) |
| the template digest | `TEMPLATE` (14) |
| the query bytes at the bet's query index | `QUERY` (15) |
| the request's serving seat is one of the bet's listed seats, or an attested seat whose record names a listed measurement | `NOT_PINNED` (16), `MEASUREMENT` (23) |
| an attested neutral seat appraised at least at the floors | `FLOOR` (24) |
| neutral evidence (listed or attested) proved by a listed prover, if any is listed | `PROVER` (25) |
| a server `Date`, at most `max_skew_s` old and at most 60 s ahead of the chain clock | `DATE` (17) |
| `Date >= not_before` | `PREMATURE` (18) |
| a value of the strike's kind that the rule reads | `VALUE` (19) |
| not A's own seat saying A, nor B's own seat saying B | `OWN_SEAT` (20) |
| this (seat, side) not already recorded (an attested neutral seat: this (platform, side)) | `DUPLICATE` (21) |
| an attested neutral seat: fewer than 8 counted for that side | `FULL` (26) |
| a full window still fits before the expiry | `LATE` (22) |

Evidence is one bit per (listed seat, side), and per side a list of up to 8 attested neutral seats by
platform (PPID hash): no number of readings from one seat, or from the seat identities of one TDX host, can crowd
out another machine's. The first bit opens the window; every later bit extends
it to a full window from itself, so no reading lands too late to be answered.

`Submit` identifies the seat by its address alone. The bet pinned the address after checking the seat
at `Propose`, and a seat's address never names another seat (it is derived from the digest of its owner,
the cluster's genesis, its first key and first expiry, and that first key's record outlives the seat, so a closed
seat's address is never a seat again). So a seat closed after it signed cannot void its
reading, and a request closed after `Submit` changes nothing: the bet keeps its bits. An attested neutral
seat is read by its record, which never changes its TD; a seat closed since still counts.

## Settlement

`Concede` (either party, while the bet is active) pays both stakes to the other party at once.
Otherwise `Settle` (anyone) runs once the window has closed, or after the expiry if no evidence came:

`O(A)` is B's own seat saying A, `O(B)` A's own seat saying B, `N(X)` the number of neutral seats
saying X (listed and attested, each seat once).

| Row | Evidence | Outcome |
|---|---|---|
| 0 | a concession | the other party has both stakes |
| 1 | `O(X)` and not `O(Y)` | X has both stakes, whatever the neutral seats say |
| 2 | `O(A)` and `O(B)` | each party its stake (contested) |
| 3 | neither `O`; `N(X) >= q`, `N(Y) = 0` | X has both stakes |
| 4 | neither `O`; `N(A) > 0` and `N(B) > 0` | each party its stake (contested) |
| 5 | neither `O`; `0 < N(X) < q`, `N(Y) = 0` | each party its stake |
| 6 | nothing by the expiry | each party its stake |

The bet records the row and the winner. Nothing moves but the two stakes, and only to the two
parties: settlement pays any DREGG account of the party (anyone can make one), so no party can hold
it up by closing its own. `CancelUnaccepted` (anyone, after an unaccepted bet's deadline; `pqtlsn-sol escrow cancel`) returns
A's stake; `Close` (anyone, once settled) closes the bet and the vault. Both return the rent to A,
who paid it, and anything sent to the vault that was nobody's stake goes to A's token account. The clients send
`Close` in the transaction that settles or concedes (`pqtlsn-sol escrow settle`, `escrow concede`, the escrow page), so
A's rent comes back at settlement; `escrow close` is for a bet settled by a client that left it open.

**Transactions.** A bet A proves for itself through B's seat is seven transactions: `Propose`; `Accept`; the request;
its upload and `Commit` (one transaction for a small response); B's seat's release carrying the first `Open`; `Submit`
riding in the transaction that settles and closes the request (`escrow ask`: simulated first, so a refused `Submit`
lands nothing, and the request is then finished alone); and `Settle` with `Close`
(`a_bet_runs_in_seven_transactions_and_its_rent_returns_at_settlement`).

The 5% builders' fee is the base program's, on each request's notary fees ([`DESIGN.md`](DESIGN.md) §4, "Outcomes and fees"). The
escrow charges nothing on the stakes.

## What each party runs and checks

**Party A (proposes, usually proves):**
1. Its own seat (`pqtlsn-sol seat create`; it need not serve), a DREGG account, SOL for rent.
2. Agrees with B, off-chain, on the question, the neutral seats, the stakes and the times. Reads the
   server's key with `pqtlsn probe <host>` and the template with `pqtlsn template <URL>`.
3. `pqtlsn-sol escrow propose ...`. The bet's rent (0.001954425 SOL for a 631-byte bet plus the vault's
   0.000754475 SOL at mainnet's rent of 2,575 lamports a byte) comes back to A when the bet is settled and closed.
4. After `not_before`: `pqtlsn-sol escrow ask --seat <B's seat> <bet>` asks exactly the bet's question
   as its own prover with B's seat serving, and submits the answer (`escrow submit --request` submits one
   answered elsewhere) within
   `max_skew_s` of the server's `Date`. If B's seat does not serve, the same with a neutral seat.
   When B's seat is a browser tab and A's prover has no public address (a laptop behind a home router), the
   reading is public, so A needs neither a prover nor a relay: A makes a pool request listing B's seat alone and
   naming a pool prover with a public address, paid the prover fee (`pqtlsn-sol request create <URL> --pool
   --seat <B's seat> --prover <it> --prover-fee <DREGG>`, then `escrow submit`; or the escrow page's "A seat in a
   browser tab, served by a pool prover", which on devnet names the project's prover and carries its
   registration). B pastes that prover's registration into the seat tab and presses Serve; the tab dials the
   prover whenever an open request lists the seat, and the prover runs only with the link key B's seat account
   names (docs/RUNNING_A_PROVER.md, "A seat in a browser tab"). The page offers no relay: a relay that both dial
   (B's seat entry in A's profile naming it, the tab handed the fragment written beside the profile, "The relay")
   is for a prover proving a private credential itself. A tab on a home uplink serves under either engine (a
   pool request allows the authenticated one only). The authenticated
   engine garbles the handshake, application-key and first request stages before the `ClientHello`, so between
   the server's handshake and the request the tab sends 4.4 MB (10.2 s and 11.4 s in two runs against
   api.kraken.com through the bb2 relay, both answered, 2026-12-11); before it did, the tab sent 27 MB there and
   api.kraken.com closed the connection first, which concluded the request NO_ANSWER (`sol/DEVNET.md`).
5. After the window: `pqtlsn-sol escrow settle` (or anyone does), which closes the bet in the same transaction.

**Party B (accepts, holds a seat):**
1. Its own seat, run by B from an origin B controls: `pqtlsn-sol seat run`, or the seat page in a
   tab B loaded from a copy of the page B checked (docs/PAGE.md). Its owner key is B's key.
2. `pqtlsn-sol escrow show <bet> --url <the URL it was told>` and reads every term: the question
   (is it the value agreed, at the server agreed, under the key `pqtlsn probe` shows?), the rule
   and strike, its own seat's address, the neutral seats (are they seats B trusts, run by someone
   who is neither party?), `q`, the stakes and the times. A bet stores only its request's template
   digest, so `--url` (with `--header`/`--data` for anything but a plain GET) is checked against
   it: B reads the request itself, not a hash. Then `pqtlsn-sol escrow accept <bet> --terms-hash
   <the hash it read> --url <the same URL>`.
3. Keeps its seat serving through the window, and answers any request that lists it: its seat
   refusing to serve is its right, but then the neutral seats decide.
4. If the value turns out against B, `pqtlsn-sol escrow concede` ends the bet at once (and closes it).

**Anyone** may submit a reading, settle, cancel an unaccepted bet after its deadline, and close.

## The honest limits

- **A loser can switch its own seat off.** That is what the neutral seat is for: A then proves with a
  neutral seat, and the bet is decided by row 3. A bet with no neutral seat is refused.
- **Whoever serves a party's seat page controls that seat.** A tab seat whose page the opponent serves
  is the opponent's seat: B's seat must be software B runs, from an origin B controls.
- **A neutral seat and a party together can forge for that party.** A neutral seat that colludes with
  one party's prover can make a reading say anything (rows 3 to 5). The opponent's own seat outranks
  the neutral seats (row 1), and contradicting neutral readings refund (row 4), so a party that runs
  its own seat and watches is protected; a party that does neither depends on the neutral seats'
  honesty. Choose neutral seats run by someone who gains nothing from either side.
- **A value that can change.** The escrow is for a value fixed once and read after `not_before`. Two
  honest readings of a value that changes may disagree, and the bet refunds.
- **The prover chooses which reading to bring.** From the release on, the prover decrypts the response
  itself (the request holds the released share and its pad), and only its `Open` makes the request
  FULFILLED, which `Submit` needs. So the side that proves reads each answer first and brings only the
  ones that favour it, paying a seat fee per attempt. On a value that moves inside the window that side holds a free option; the escrow
  reads no engine byte and does not limit it. The settlement table bounds the harm (a contrary reading
  from the other side refunds or decides against the prover), and a value fixed before `not_before`
  leaves nothing to choose.
- **A stake the DREGG market cannot absorb.** Stakes are DREGG only; a bet whose stake moves the DREGG
  price, or whose question is the DREGG price, is one the parties should not make.
- **Timeliness.** A reading counts only within `max_skew_s` of its server `Date`, and only before
  `expiry - window`. A party that waits too long loses its chance to submit.
- **The port is the prover's word.** A reading proves that a server holding a key the bet accepts for
  its name answered the bet's request, not which port it was reached at: TLS authenticates a key, not
  a port (docs/DESIGN.md, "What a server's answer proves, and the port"). A URL's port other than 443
  is in the request's Host header and so in the template both parties sign; the page shows it, and
  accepts no bet whose URL it cannot show. A prover that sends those bytes to another port of the same
  host, where another service answers under the same key, is not caught: bet only on a server whose
  key no other service on that host shares, or ask a question only one of them answers.
- **What the chain checks is the request's statement.** The trust in a reading is the base program's
  (README, sol-pqtlsn, "What the chain checks itself"): the seat's Jorts key, the server's WebPKI certificate, and the AEAD.

## Tests

- `cd sol && cargo test -p pqtlsn-escrow --lib`: the decimal reading, every rule, every row of the
  table, the bet sized to its terms and read back whole (`a_bet_is_sized_to_its_terms_and_read_back_whole`), the
  terms hash, the window, and every evidence check against request bytes.
- `cd sol && cargo test -p pqtlsn-sol-client --test escrow` (after `cargo-build-sbf --arch v3` in
  `sol/program`, and in `sol/escrow` with `SOL_PQTLSN_BASE_PROGRAM=BcGQUH7bqpdZuDGgUuDFgSAmKw2bjynjj4e29g34JJdz
  --sbf-out-dir ../target/deploy/litesvm`, the id the tests load the base program at): LiteSVM, both
  programs. Another program's copies of the real seats and its own FULFILLED request are refused
  (`a_bet_reads_only_the_base_program_it_was_built_for`), as is a query no request can carry. Every row of the table with payments; a
  party's own seat for itself; evidence after `expiry - window`; eleven readings from one seat then an
  opposing one; an old seat of the opponent (as evidence and as a "neutral" seat); a premature value;
  a seat neither party's nor neutral; a stonewalling loser decided by the neutral seat; contradictory
  neutral evidence; a reading of another question or account; `Propose` refusals; `Accept` by the terms
  hash, before the deadline, by B only; permissionless cancel and close; settlement to any account of
  the party. One test takes a request the base program fulfilled itself through B's seat (real
  ChaCha20-Poly1305 records, a real Jorts release, opened on-chain), then closes that request and B's
  seat: the evidence stands, and an opposing reading from A's seat makes it row 2.
  `a_bet_runs_in_seven_transactions_and_its_rent_returns_at_settlement`: the seven transactions above, A's rent back at
  settlement, and a refused part of a transaction landing nothing.
  `a_bet_with_an_attested_neutral_seat_settles`: a bet whose neutral side is a measurement; two TD seats
  nobody named, each read through its attestation record, count as two neutral seats and settle it to A
  (row 3); another measurement, a seat below the floors and the same seat twice are refused; with a prover
  list, neutral evidence from another prover is refused. The library's
  `an_attested_neutral_seat_counts_by_its_measurement_and_neutral_evidence_by_a_listed_prover` covers each
  refusal and the own-seat base case (no prover list).
- `node seat/run-escrow.mjs --dir <d> --site <site>`: a local validator, two keys, B's seat in a headless
  browser tab, A proving a live public API value with the native prover.

**Run on a local validator (2026-12-10, `seat/run-escrow.mjs`).** Two keys, A and B, 40 and 60 DREGG staked.
B's own seat was the seat page in headless Chromium, its owner B's key as the tab's wallet (the tab signed its
`CreateSeat`, `Release` and `CloseSeat`); A's own seat and one neutral seat (another key's) were pinned but did not
serve. The question: `api.kraken.com` `/0/public/Time`, `/result/unixtime >= not_before`, the server key pinned.
A's request through B's seat was proved live (X25519MLKEM768, ChaCha20-Poly1305, the asymmetric engine; 6.1 s of
session), released by the tab, opened on-chain (value `1796937137`, the server's `Date` the same second), and
submitted: B's own seat said A (`Submit` 19,317 CU). Anyone settled after the 25-slot window: row 1, A paid
100 DREGG; B's seat was paid its 300 DREGG seat fee for serving. The bet, the vault, the request and the tab's seat
were closed. About 19 s of commands in all.

Compute units (LiteSVM, 2026-12-12, the escrow test binary): `Propose` 27,714-39,714 (the spread is the search for
the bet's and vault's bumps); `Accept` 6,274; `Submit` 14,523-16,566; `Settle` 6,855-10,317; `Settle` with `Close`
12,635; `Submit` with the request's `Settle`, `CloseBuffer` and `CloseRequest` 38,584.
