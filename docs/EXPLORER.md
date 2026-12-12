# The explorer

`explorer/` is a static, read-only page that shows what sol-pqtlsn and the programs built on it hold on a
cluster: requests, seats, responses, the registry sentry. It holds no key and signs nothing: it reads the
cluster through one RPC endpoint (devnet's by default; any other in the field at the top, or `rpc=` in the
address), and every check runs in the browser. It is sol-pqtlsn's (a separate project built on the pqtlsn notary; the notary has nothing to do with Solana),
so it is published with the seat page
under `/sol/`: <https://emberian.github.io/pqtlsn/sol/explorer/> (`seat/site.mjs`; `docs/PAGE.md`). Its
first address, `/explorer/`, sends a visitor on with the address's `#/route` kept.

## What it asks the endpoint

A public endpoint limits how fast one address may ask (api.devnet.solana.com answers HTTP 429), so the page
asks for little, one thing at a time (`explorer/rpc.js`):

- one queue for the page, one call in flight, a pause between calls that doubles after an HTTP 429 and
  narrows again slowly; the server's `Retry-After` is honoured and the wait is shown;
- every answer is kept in memory and in `sessionStorage` with the slot it was read at: a transaction or the
  genesis hash for the session, anything else until the chain is 150 slots (about a minute) past it, so a
  reload costs nothing;
- a list starts from one `getProgramAccounts` with a `dataSlice` of the 8-byte magic (no bodies); the
  bodies of what is on screen come by `getMultipleAccounts`, 100 to a call, a page of 25 at a time;
- transactions are read only where they are the subject: a request's when it is opened, a seat's and the
  program's a page at a time (20 and 10), and the contradictions page's ledger search only on its button.

The budgets, enforced by `explorer/test/page.test.mjs` at the wire: a cold load of the overview at most 5
calls (the genesis hash, the slot, the listing, the requests and the seats on screen) and a reload at most
1; opening a request at most 5 plus one `getTransaction` per transaction it has. Measured on
api.devnet.solana.com from a cold browser, 2026-12-10: the overview made 64 calls in its first minute, 34
of them refused with HTTP 429, before this; 5 calls and no 429 after, twice in a row.

## What it checks

For a released request, the page opens the response from the ledger alone, so it works after the request's
account is closed:

1. the statement, from the `Commit` instruction: the commitments to the server's traffic secret and to the
   prover's pad, and the suite; and the serving seat it names;
2. the buffer, rebuilt from the `Write` instructions into the `Commit`'s buffer after its last close: the
   seat's endorsement (the release lock, the commit-by slot and the seat's Jorts signature), then the records,
   whose Keccak-256 must be the `R` the `Commit` carries;
3. the pad and salt the `Commit` carries, which must open the pad commitment;
4. the masked secret and token released at `Release`: the token must open the lock
   (`Keccak-256("sol-pqtlsn/release-lock/v1" ‖ token)`), and masked ⊕ pad is `SATS_0`, which must open the
   secret commitment;
5. the seat's Jorts Everyday80 signature on its endorsement, verified under the seat's key over the
   endorsement digest in the order `layouts.json` gives (`endorsement_digest`; `docs/LAYOUTS.md`, "Seat
   endorsement message"): Keccak-256 of the domain, the program, the request, its instance (its creation slot:
   the account's `CREATED_SLOT`, or the slot of its `CreateRequest` once closed), its attempt (the account's
   `ATTEMPT`, or the number of `Reopen`s before the `Commit` once closed), the seat, the statement digest, the
   `Commit`'s `R`, the lock and the commit-by slot (`jorts.js` is the verifier of `sol/wire/src/jorts.rs`). An
   address whose request was closed and created again is read as its latest instance;
6. each record opened with TLS 1.3's key schedule and ChaCha20-Poly1305, every tag checked;
7. each query the request asked (from its account, or from its `CreateRequest` once closed) answered by
   the program's own extractor, `pqtlsn-sol-extract` built to wasm (`explorer/wasm`, built by
   `seat/build.sh`), on the decrypted response; while the account exists, compared with the result the
   program stored; and what the registry sentry stored from the response, found in the decrypted body;
8. a pool request's template, rebuilt from the `Write`s into the template buffer its `CreateRequest` names
   (written before it, frozen by it), whose Keccak-256 must be the request's template digest.

The program logs a `pqtlsn/request` event when an `Open` concludes a request and another when `Settle` pays it
out (`account::event::request_event`: kind, state, result code, responses read whole, request, serving seat,
submitter, slot, and response 0's query 0's value; `docs/LAYOUTS.md`, "Request event body"). The activity page
prints each beside its transaction's instructions, a transaction's page lists them, and a request's page shows
them as "Outcome, as the program logged it", so a request closed before the explorer looked still shows its
outcome without its response being opened again (`history.js` `requestEvents`).

A request's page shows the seats it lists, the struck ones marked, the engines it accepts, its attempt and, once
committed, the one that served, the commit-by slot its endorsement signed, the slot the `Commit` landed at and the
release end (`COMMIT_BY` plus `RELEASE_WINDOW_SLOTS`, the last slot a release lands). Each attempt a `Reopen`
ended is shown once, from the ledger: its `Commit` with the seat's endorsement checked for that attempt, the
release end that passed, and the `Reopen`, with the seat it struck (its `pqtlsn/silent` log) or none under the
asymmetric engine, and the bond it returned. A failed transaction's refusal is named in `pqtlsn-sol`'s words
(`words.js` `PROGRAM_ERRORS`, checked against `sol/client/src/errors.rs`). A seat's page counts the commitments it endorsed, its
releases and the silences settled against it (a `Reopen` names the request, not the seat, so a strike shows on the
request's page). A settled silence is `EXPIRED_SEAT_SILENT`: a commitment under the authenticated engine that
landed before the commit-by slot the seat signed, which the seat did not release by the release end that slot
sets and nobody reopened before the deadline, logged against it. An `EXPIRED_UNRELEASED`
request (the asymmetric engine) is shown beside it and counted against nobody: there the seat's silence and a
prover's failed proof look alike. A request that expired uncommitted asked the seat for nothing on-chain. The
contradictions page groups answers to the same server, template and query and shows those that differ, with
the serving seat behind each: open request accounts at once, and, on request, recent released requests opened
from the ledger.

Every value is shown with the seat that served it and the seats its request listed (what that is worth:
`docs/DESIGN.md` §7).

## Where the layouts come from

Nothing in the page knows an offset. `explorer/layouts.json` is printed by the wire crate:

```sh
cargo run -q -p pqtlsn-sol-wire --example layouts -- --json > explorer/layouts.json
```

It holds the account, statement and instruction tables of `docs/LAYOUTS.md`, each instruction's account list from its tag's
doc comment, and the query layout. `explorer/layouts-sol.json` holds the tables of the programs under `sol/`,
from their crates' constants:

```sh
cd sol && cargo run -q -p pqtlsn-sol-client --example explorer_layouts > ../explorer/layouts-sol.json
```

`explorer/combos.json` is the table of combinations (`docs/COMBINATIONS.md`), printed from the wire crate's
`combos`:

```sh
cargo run -q -p pqtlsn-sol-wire --example combos -- --json > explorer/combos.json
```

A request's page finds its policy's row there by the policy's bytes (`combination` in `codec.js`) and says what
serves it, or the rule that refuses it with the rule's message; the page has no rule of its own.

An account whose magic is in neither layout file is shown as an unknown layout, never decoded. CI diffs the three files, and
the decoder fixtures (`--example explorer_fixtures > explorer/test/fixtures.json`), against these commands.

## Tests

```sh
node --test explorer/test/*.test.mjs                              # offline: hashes, AEAD, Jorts, decoders, the page on recorded devnet RPC
EXPLORER_LIVE=1 node --test explorer/test/page.test.mjs           # the page against live devnet
EXPLORER_RECORD=1 node --test explorer/test/page.test.mjs         # live, and rewrite the recordings
```

The page tests run headless Chromium through Playwright (`PLAYWRIGHT=<path to playwright/index.mjs>`) and
are skipped where it is not installed. The recorded runs replay what the page asked devnet. One of them
changes a single ciphertext byte of a `Write`, and the page must then show the record's tag and `R` failing
while the seat's endorsement, which names the `R` the `Commit` carries, still verifies. The decoder tests
change each field of an endorsement alone (the lock, the commit-by slot, the instance, the attempt, `R`, the
token) and find that only the checks that read it fail.
