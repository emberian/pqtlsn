# Conditional payments (`sol/escrow`)

**Status (2026-12-12): an example program of sol-pqtlsn, with LiteSVM tests, both worked examples run against
stand-ins for their hosts, and a run on a local validator (below). It replaces the two-sided layout the previous devnet
deployment ran; devnet is redeployed with it (`sol/DEVNET.md`). Not on mainnet.** It is built on sol-pqtlsn, a separate project built on the pqtlsn notary; the
notary has no part in anything below.

A payer locks DREGG for a payee. It is **released** to the payee if a web resource says what the condition asks
by a deadline, and **refunded** to the payer otherwise. Two parties who do not trust each other settle on a web
fact with no third party: the payee proves the fact through the payer's own seat, which the payer runs (or, when
the payer's seat stays silent, through a neutral seat both named, or any attested seat of an image both listed),
and the chain takes the reading only from a seat the terms accept.

The program is `sol/escrow` (crate `pqtlsn-escrow`): its pure rules are `src/lib.rs`, its entrypoint
`src/program.rs`. It holds no authority over the base program; it reads the base program's request accounts through
`pqtlsn-sol-wire`. The client is `sol/client/src/escrow.rs` (`pqtlsn-sol escrow ...`) and the page `sol/apps/escrow/`.
The DREGG mint is fixed at build (`SOL_PQTLSN_DREGG_MINT`, as for the base program), and so is the one sol-pqtlsn
deployment the escrow reads (`SOL_PQTLSN_BASE_PROGRAM`, base58, `pqtlsn_sol_wire::deployment::BASE_PROGRAM`, shared by
every program built on sol-pqtlsn). A payment does not name a base program: no party can propose terms whose seats
and requests are accounts of a program it deployed itself, which would write whatever answer it liked.

## Two examples

**Weather refund.** A seller sets aside a buyer's refund, released to the buyer if api.weather.gov reports rain at
the event: more than 2.5 mm of precipitation in the six hours before KSEA's (Seattle-Tacoma) 23:53Z observation of the
day. The seller is the payer, the buyer the payee.

```sh
pqtlsn-sol escrow propose https://api.weather.gov/stations/KSEA/observations/2026-12-10T23:53:00Z \
  --pointer /properties/precipitationLast6Hours/value --content-type application/geo+json \
  --condition gt --target 2.5 --payee <buyer> --amount 25 \
  --neutral <a seat neither of you owns> --not-before 2026-12-10T23:53:00Z --deadline +3d
```

- The endpoint is one fixed observation (`/stations/{station}/observations/{time}`): the 23:53Z METAR carries the
  six-hour precipitation group, in millimetres, as a JSON number. NWS writes `null` when the observation reported no
  precipitation group, and a `null` is not a number: such a reading is refused (`VALUE`), so only reported rain
  releases. NWS serves an observation for about seven days, so the deadline is within a week of it.
- `pqtlsn probe api.weather.gov` (2026-12-12): X25519MLKEM768 under all three suites, server key spki-sha256
  `2813ef6c0475e42c87418f56d46d4e34d3172c4596a5ecc4f6588353fa0acdbb` (`propose` pins the key the server presents).
- The response is `application/geo+json` (hence `--content-type`), its body 4.5 to 4.9 KB: with its headers 4
  records and 5,738 B on 2026-12-12, within the 7 records and 8 KiB a request declares by default
  (`request::default_limits`), which the page's pool request declares; `escrow ask` declares what its probe of the
  server measured (the records and two more, the bytes and half again: 6 records and 9 KiB).
- A seat serves the servers it is configured for (`pqtlsn-sol seat create --server`, `local up --server`; the stock
  list is api.kraken.com, api.npmjs.org and crates.io): a seat for this payment adds `api.weather.gov`.
- Refund by default: the buyer wants the money only if rain was reported, so the buyer proves it; on a dry day there
  is nothing to prove (0 mm does not meet `> 2.5`: `NOT_MET`), and the seller does nothing.

**Release bounty.** A funder pays a maintainer once crates.io shows version V of crate C published and not yanked.
The funder is the payer, the maintainer the payee; the maintainer may bond a deposit, back to it with the bounty.

```sh
pqtlsn-sol escrow propose https://crates.io/api/v1/crates/serde/1.0.219 \
  --pointer /version/yanked --type bool --condition eq --target false \
  --payee <maintainer> --amount 100 --payee-deposit 5 --my-seat <your seat> \
  --neutral <a seat neither of you owns> --deadline +30d
```

- `/api/v1/crates/{crate}/{version}` exists only for a published version (an unknown version answers 404 with an
  `errors` list and no `/version/yanked`); `/version/yanked` is `false` while it is not yanked. crates.io gives
  versions in no form a contract can compare (`max_stable_version` is a semver string, in a 440 KB response), so a
  bounty names the version it pays for: "1.0.219 is published", not ">= 1.0.219" (a skipped version does not pay).
  The body is 1.7 KB of `application/json`, inside the default limits.
- Refund by default: the maintainer wants the money only once V is out, so the maintainer proves it; with no reading
  by the deadline the funder has its money back and the maintainer's bond.

`sol/client/tests/answering.rs` runs both against stand-ins serving the bodies these hosts served on 2026-12-12
(`sol/client/tests/payments/`), through the commands above: `a_weather_refund_releases_on_reported_rain_and_refunds_otherwise`
(the seller runs no seat: the buyer proves through the neutral seat; 3.3 mm releases, 0 mm is refused and refunds after
the deadline) and `a_release_bounty_pays_the_maintainer_once_the_version_is_published` (one reading through the
funder's own seat releases, the bond comes back).

## A payment

`Propose` (the payer, who deposits `amount`) creates the payment `["payment", payer, payee, id]` and its vault
`["pvault", payment]` (a Token-2022 account of the pinned DREGG mint, the payment its authority). The payment holds
every term, and nothing changes them after `Propose`. It is sized to them (`PQESPAY1`): 484 bytes of head and fixed
terms, then the keys, the target, the server name and the neutral lists in `pqtlsn_sol_wire::accept`'s wire form,
which end the terms, then 256 bytes of attested evidence only when an image is listed. A payment of one key, a 4-byte
target, a 15-byte name and one neutral seat is 584 bytes.

- **the question**: the server's name, its pinned keys (SHA-256 of the SubjectPublicKeyInfo, one to four, or
  `name_only`), the request template's digest, the query's bytes and which of a request's queries it is, and
  `max_skew_s`. Its `topic_id` is FEEDS.md §1.1's under the base program the escrow was built for, so a feeds topic
  of the same terms has the same identifier;
- **the condition**: GE, GT, LE, LT (an exact decimal comparison at scale 18 of a JSON number, or of a JSON string
  holding one) or EQ (the value's bytes: a string, a bool, a number as written), against the **target**; met releases;
- **the seats**: the payer's own seat (optional), and the neutral side by `pqtlsn_sol_wire::accept`'s rule: neutral
  seats listed by address, and images and platforms (any attested seat running a listed image on a listed platform
  over the floors is a neutral seat nobody had to name, counted as its machine, its PPID hash: several seat identities
  on one TDX host are one neutral seat); `q`, the neutral seats whose readings release; the provers neutral readings
  must come from (none: anyone);
- **the times** (Unix seconds): `accept_by`; `not_before` and `deadline`, between which a reading's server `Date`
  must lie;
- **the money**, in DREGG base units: `amount` (the payer's) and `payee_deposit` (zero for a pure payment).

`Propose` checks each seat against its account: a live seat of the base program, at the seat address of the digest it
stores. The payer's own seat must be the payer's, and every neutral seat neither party's; no seat twice. At most 8
neutral seats and 18 entries over neutral seats, images, platforms and provers, none twice, images and platforms
together, **at least one neutral seat or image** (the payee's way to a release when the payer's seat stays silent);
`1 <= q <=` the neutral seats listed (8 with an image listed); the payer is not the payee; an amount above zero; a
target the condition reads; a query the base program's own validator takes in a request (`Query::decode`) whose
result is of the payment's kind; `not_before <= deadline`, `accept_by <= deadline`. Terms no request could ever
release are refused before they take the amount.

`Accept` (the payee) names the payment's `terms_hash` (`Keccak("pqtlsn-escrow/payment/v1" || every term)`) and
deposits `payee_deposit`; with no deposit nothing moves and the payee needs no DREGG account. Its signature is
therefore on every term, and on no other payment that might later stand at the same address.

## Whose readings release

A reading counts only if its value **meets the condition**. The payment says "released if the resource says X by the
deadline": one authentic reading of X settles it, and no reading of not-X refutes it (the resource may have said X at
another moment, as a version published later does), so a reading that does not meet the condition is evidence of
nothing (`NOT_MET`) and the refund is the absence of a release by the deadline. A payer cannot take a release away
with an honest earlier "not yet".

- **Row 1, the payer's own seat.** The payee proving through it is the base case and takes no prover list: that seat's
  operator is the one party with every reason not to help forge a release, so a forgery takes the payer itself. One
  such reading releases, whatever `q` says.
- **Row 2, q neutral seats.** A neutral seat is one both parties signed for; with a prover list, its reading counts
  only from a listed prover. A forgery through neutral seats takes `q` of them (and a listed prover), or for attested
  seats a break of the TEE (`docs/DESIGN.md`'s trust table). The payer writes the neutral terms, so they are its
  defence; the payee reads them before it accepts, and they are its way to a release when the payer's seat is silent.
  An attested seat of a listed image may be anyone's, the payee's included: the trust is the TEE.
- The payee's own seat is never in the terms, and Propose refuses it as a neutral seat.

## Evidence

`Submit` (anyone, while the payment is ACTIVE) takes one sol-pqtlsn request account. A seat the payment does not list
counts only by the appraisal `Commit` copied into the request from its record (`APPRAISAL`); with none that seat is
`NOT_PINNED`. A listed seat counts by its address.

| Check | Refusal |
|---|---|
| owned by the base program the escrow was built for, its request magic, at the request address of the requester and nonce it records | `NOT_REQUEST` (10) |
| `FULFILLED` | `NOT_FULFILLED` (11) |
| a joint request | `POLICY` (12) |
| `server_id(name, the request's key)` is the request's, and the key is pinned (unless `name_only`) | `SERVER` (13) |
| the template digest | `TEMPLATE` (14) |
| the query bytes at the payment's query index | `QUERY` (15) |
| the request's serving seat is the payer's own seat, a listed neutral seat, or an attested seat whose appraisal (the request's copy) names a listed image on a listed platform | `NOT_PINNED` (16), `IMAGE` (23), `PLATFORM` (27) |
| an attested neutral seat appraised at least at the floors | `FLOOR` (24) |
| neutral evidence (listed or attested) proved by a listed prover, if any is listed | `PROVER` (25) |
| a server `Date`, at most `max_skew_s` old and at most 60 s ahead of the chain clock | `DATE` (17) |
| `Date >= not_before` | `PREMATURE` (18) |
| `Date <= deadline` | `LATE` (22) |
| a value of the payment's kind that the condition reads | `VALUE` (19) |
| the value meets the condition | `NOT_MET` (20) |
| this seat not already recorded (an attested seat: this machine) | `DUPLICATE` (21) |
| an attested neutral seat: fewer than 8 counted | `FULL` (26) |

Evidence is one bit per listed seat and a list of up to 8 attested machines: no number of readings from one seat, or
from the seat identities of one TDX host, counts twice. `Submit` identifies a listed seat by its address alone (the
payment pinned it after checking it at `Propose`, and a seat's address never names another seat), so a seat closed
after it signed cannot void its reading, and a request closed after `Submit` changes nothing.

## Settlement and the lifecycle

`Settle` (anyone) releases as soon as row 1 or row 2 holds, and refunds once the chain clock is past
`deadline + max_skew_s` with neither. A reading dated by the deadline must be submitted within `max_skew_s` of its
`Date`, so by the time a refund is possible no reading can still land: a refund never races a release. Settlement
pays the whole vault to one party (any DREGG account of that party: anyone can make one, so neither can hold it up by
closing its own), and the clients send `Close` in the same transaction, which returns the payment's and the vault's
rent to the payer, who paid it.

| Row | | Outcome |
|---|---|---|
| 0 | a party concedes | the payer releases now (`escrow release`), or the payee refunds now (`escrow refund`) |
| 1 | the payer's own seat read the condition met | released: the amount and the payee's deposit to the payee |
| 2 | `q` neutral seats read it met | released |
| 3 | neither by `deadline + max_skew_s` | refunded: the amount and the payee's deposit to the payer |

The whole lifecycle, each step's honest path and refused deviations, and the test that shows it
(`sol/client/tests/escrow.rs` unless named; L-rows in that file's test docs):

| | Step | Honest path | Refused (code) | Tests |
|---|---|---|---|---|
| L1 | `Propose` (the payer) | the payment and vault made, the amount deposited | malformed or out-of-range terms (`TERMS`): no neutral seat or image, q out of range, amount 0, payer = payee, an unreadable target, a query no request can carry or of another kind, `not_before > deadline`, `accept_by > deadline`; a seat not a live seat of the base program, the payer's seat not the payer's, a neutral seat of either party, a seat twice (`SEAT`); a base program in the data | `propose_refuses_terms_without_a_neutral_seat_or_out_of_shape`, `the_payees_own_seat_and_unlisted_seats_count_for_nothing`, `a_payment_reads_only_the_base_program_it_was_built_for` |
| L2 | `Accept` (the payee, by `accept_by`) | the deposit taken (nothing when zero), ACTIVE | other terms (`TERMS_HASH`), the payer (`PARTY`), after `accept_by` (`STATE`) | `accept_names_the_terms_by_accept_by_and_only_the_payee_may`, `a_pure_payment_takes_nothing_from_the_payee` |
| L3 | `Cancel` (anyone, unaccepted after `accept_by`) | the amount and both rents to the payer | before `accept_by` or accepted (`STATE`), rent elsewhere (`PARTY`), another owner's token account | `cancel_and_close_are_anyones_and_return_rent_and_amount_to_the_payer` |
| L4 | `Submit` (anyone) | a reading meeting the condition recorded | the table above; not ACTIVE (`STATE`) | `a_reading_of_another_question_or_account_is_refused`, `a_reading_that_does_not_meet_the_condition_counts_for_nothing`, `a_reading_dated_outside_the_window_is_refused`, `one_seat_counts_once`, `a_payment_with_attested_neutral_seats_releases`, `the_payees_own_seat_and_unlisted_seats_count_for_nothing` |
| L5 | `Settle` (anyone) | rows 1 to 3 | neither yet (`STATE`), a token account not the recipient's | `every_row_releases_or_refunds_as_written`, `a_refund_never_races_a_release`, `settle_pays_only_the_recipients_accounts_and_any_of_theirs`, `a_payment_without_the_payers_seat_is_released_by_its_neutral_seat` |
| L6 | `Concede` (a party) | row 0 | a third party (`PARTY`), not ACTIVE (`STATE`), paid to the conceding party itself | `either_party_concedes_to_the_other` |
| L7 | `Close` (anyone, once settled) | both rents, and tokens sent to the vault after settlement, to the payer | before settlement (`STATE`), rent elsewhere (`PARTY`) | `cancel_and_close_are_anyones_and_return_rent_and_amount_to_the_payer` |

Who can grief whom, and what it costs them:

- **A payer whose seat stays silent** (or who names none) cannot starve the payee: the payee proves through a neutral
  seat or an attested one (row 2; `a_payment_without_the_payers_seat_is_released_by_its_neutral_seat`). A payer who
  lists neutral seats it secretly runs and keeps them silent is answered before acceptance: the payee reads the terms,
  and an image anyone can run (the project's attested seat image) is a neutral side the payer cannot switch off.
- **A payee who never accepts** keeps the amount in the vault until `accept_by`; then anyone cancels. It costs the
  payer time and a transaction fee.
- **A payee with a colluding neutral seat** can forge a release only within the neutral terms the payer wrote: raise
  `q`, list attested images, list provers.
- **A third party** can only do what is due: submit an authentic reading, settle, cancel, close; payments go only to
  the parties.

**Transactions.** A payment the payee proves through the payer's own seat is seven transactions: `Propose`; `Accept`;
the request; its upload and `Commit` (one transaction for a small response); the seat's release carrying the first
`Open`; `Submit` riding in the transaction that settles and closes the request (`escrow ask`: simulated first, so a
refused `Submit` lands nothing, and the request is then finished alone); and `Settle` with `Close`, at once
(`a_payment_runs_in_seven_transactions_and_its_rent_returns_at_settlement`).

The 5% builders' fee is the base program's, on each request's notary fees ([`DESIGN.md`](DESIGN.md) §4). The escrow
charges nothing on the payment.

## What each party runs

**The payer (proposes):**
1. A DREGG account and SOL for rent; optionally its own seat (`pqtlsn-sol seat create`, then `seat run` or the seat
   page in a tab), which lets the payee release with one reading.
2. Agrees with the payee, off-chain, on the question, the condition, the neutral seats, the amounts and the times.
   Reads the server's key with `pqtlsn probe <host> --json` (`server_key_spki_sha256`) and the template with
   `pqtlsn template <URL>`.
3. `pqtlsn-sol escrow propose ...` (above). The payment's and vault's rent come back when it is settled and closed.
4. Keeps its seat serving until the deadline, if it named one. It may release at once (`escrow release`).

**The payee (accepts, proves):**
1. `pqtlsn-sol escrow show <payment> --url <the URL it was told>`, and reads every term: the question (the value
   agreed, at the server agreed, under the key `pqtlsn probe` shows?), the condition and target, the payer's seat, the
   neutral side (seats run by someone who is neither party? an image it could run itself?), `q`, the amounts and the
   times. A payment stores only its request's template digest, so `--url` (with `--header`/`--data` for anything but
   a plain GET) is checked against it. Then `pqtlsn-sol escrow accept <payment> --terms-hash <the hash it read> --url
   <the same URL>`.
2. Once the resource says X (after `not_before`, by the deadline): `pqtlsn-sol escrow ask <payment> --seat <the
   payer's seat, else a neutral one> --url <URL>` asks exactly the payment's question as its own prover, submits the
   answer, and settles and closes the request; `escrow submit --request` submits one answered elsewhere. A seat in a
   browser tab with no public address on the prover's side is reached through a pool prover (`pqtlsn-sol request
   create <URL> --pool --seat <it> --prover <a pool prover> --prover-fee <DREGG>`, then `escrow submit`; or the
   page's "A seat in a browser tab, served by a pool prover"; docs/RUNNING_A_PROVER.md, "A seat in a browser tab").
3. `pqtlsn-sol escrow settle <payment>` (or anyone does) releases it and closes it in the same transaction. If X
   will not come, `escrow refund` returns the payment (and the payee's deposit) at once.

**Anyone** may submit a reading, settle, cancel an unaccepted payment after `accept_by`, and close.

## Limits

- **Whoever serves a party's seat page controls that seat.** A tab seat whose page the other party serves is that
  party's seat: the payer's seat must be software the payer runs, from an origin it controls (docs/PAGE.md).
- **The payee chooses which reading to bring**, among readings dated in the window: that is what "says X by the
  deadline" means. A payer who wants one moment fixes it in the question (the weather refund names one observation).
- **The port is the prover's word.** A reading proves that a server holding a key the payment accepts for its name
  answered the payment's request, not which port it was reached at (docs/DESIGN.md, "What a server's answer proves,
  and the port"). A URL's port other than 443 is in the request's Host header and so in the template both parties
  sign; the page shows it.
- **What the chain checks is the request's statement**: the seat's Jorts key, the server's WebPKI certificate and the
  AEAD (README, sol-pqtlsn, "What the chain checks itself").

## Tests

- `cd sol && cargo test -p pqtlsn-escrow --lib`: the decimal reading, every condition, which rows release, the payment
  sized to its terms and read back whole, the terms hash, settlement at and after the deadline, and every evidence check
  against request bytes (the payer's seat with no prover list, a payment naming no seat of the payer's).
- `cd sol && cargo test -p pqtlsn-sol-client --test escrow` (after `cargo-build-sbf --arch v3` in `sol/program`, and in
  `sol/escrow` with `SOL_PQTLSN_BASE_PROGRAM=BcGQUH7bqpdZuDGgUuDFgSAmKw2bjynjj4e29g34JJdz --sbf-out-dir
  ../target/deploy/litesvm`, the id the tests load the base program at): LiteSVM, both programs, the lifecycle table
  above. Two tests take a request the base program fulfilled itself through the payer's own seat (real
  ChaCha20-Poly1305 records, a real Jorts release, opened on-chain), one closing that request and the seat after
  `Submit`: the release stands.
- `cd sol && cargo test -p pqtlsn-sol-client --test answering -- a_weather_refund a_release_bounty`: the two examples.
- `node seat/run-escrow.mjs --dir <d> --site <site>`: a local validator, the payer's own seat in a headless browser
  tab, the payee proving crates.io's answer with the native prover through a relay.

**Run on a local validator (2026-12-12, `seat/run-escrow.mjs`, the release bounty against live crates.io).** Two keys:
B the payer (funder), A the payee (maintainer). B's own seat was the seat page in headless Chromium, B's key the tab's
wallet (the tab signed its `CreateSeat`, `Release` and `CloseSeat`); one neutral seat (a third key's) was named and never
served. B proposed 40 DREGG for `https://crates.io/api/v1/crates/serde/1.0.219`, `/version/yanked` equal to `false`,
A bonding 5 DREGG; A read the terms with `escrow show --url`, accepted by the terms hash (its 5 DREGG went into the
vault), and asked through B's tab seat (`escrow ask`: crates.io answered in 5 records, 2,980 B, X25519MLKEM768; the session
27.4 s through the relay, released by the tab, opened on-chain, `Submit` riding with the request's settlement). A third
key settled at once: row 1, 45 DREGG to A (the payment and its bond); B's seat was paid its 101.8 DREGG seat fee for
serving. The payment, the vault, the request and the tab's seat were closed.

**The weather query, live (2026-12-12).** `pqtlsn-sol ask https://api.weather.gov/stations/KSEA/observations/2026-12-10T23:53:00Z
--pointer /properties/precipitationLast6Hours/value --content-type application/geo+json` through a local seat serving
`api.weather.gov`: the probe saw 4 records and 5,738 B, the session took 13.7 s, and the request opened on-chain with the
answer `3.3`.

Compute units (LiteSVM, 2026-12-12, the escrow test binary): `Propose` 44,808 (a payment naming the payer's seat
and three neutral seats; most of it is the search for the payment's and vault's bumps); `Accept` 6,299; `Submit`
14,174; `Settle` 6,777.
