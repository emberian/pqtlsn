# The explorer

`explorer/` is a static, read-only page that shows what sol-pqtlsn and the programs built on it hold on a
cluster: requests, seats, responses, the registry sentry. It holds no key and signs nothing: it reads the
cluster through one RPC endpoint (devnet's by default; the visitor's own, entered in the field at the top and
kept in their browser, or `rpc=` in the address for one visit), and every check runs in the browser. It is sol-pqtlsn's (a separate project built on the pqtlsn notary; the notary has nothing to do with Solana),
so it is published with the seat page
under `/sol/`: <https://emberian.github.io/pqtlsn/sol/explorer/> (`seat/site.mjs`; `docs/PAGE.md`). Its
first address, `/explorer/`, sends a visitor on with the address's `#/route` kept.

## What the pages ask the endpoint

Every page of the site reads the chain from the visitor's browser: the explorer, the seat page (`/sol/`), the
watchtower and the payments page (`/sol/escrow/`). They share one read client (`explorer/rpc.js`); the seat
page and the sends of the other two go through `seat/web/solana.js` `rpc`.

**The endpoint is the visitor's.** Each page has an RPC field; what is entered there is saved in that browser
for that cluster (`explorer/clusters.js` `saveRpc`, local storage of the site's origin) and used by every page
of the site, and "forget my endpoint" goes back to the default. A link's `rpc=` is used for that visit only and
never saved. No link a page makes carries a saved endpoint, and a page shows an endpoint as its scheme and host
alone (a provider's key is in the path or query), so a visitor's own provider URL stays in their browser. The
default is the public endpoint on devnet and none on mainnet (below). The genesis hash a named cluster's
endpoint serves is checked as before.

**How a page asks.** One queue a page, one call in flight; on a public endpoint (`api.<cluster>.solana.com`)
each method is held under that endpoint's limit for one address (`PUBLIC_LIMITS`), so a page waits its turn
instead of being refused; an HTTP 429 doubles a wait that is jittered between half and all of it (the
endpoint's `Retry-After` honoured), spaces every later call further apart, and the page's status line says
"the RPC endpoint is rate-limiting this page (HTTP 429): retrying in N s". Answers are kept in memory and in
`sessionStorage` with the slot they were read at: a transaction or the genesis hash for the session, the rest
until the chain is 150 slots past them. An endpoint that refuses a method (HTTP 401/403/405/410, a disabled,
unknown or unindexed method) fails that call at once, marked refused; one still limiting after eight tries is
marked limited; either way the page draws what it can and says what it cannot (below).

**The public endpoints, measured 2026-12-12** (their `x-ratelimit-*` headers, which a page cannot read):

| | api.devnet.solana.com | api.mainnet-beta.solana.com |
|---|---|---|
| a request with a web page's `Origin` | answered (CORS for the page's origin) | **HTTP 403 `{"code":403,"message":"Access forbidden"}`** for any origin but its own explorer's; the same call without an `Origin` is answered |
| `getProgramAccounts`, `getSignaturesForAddress`, `getTransaction` | 10 per address per window | 10 (to a caller without an `Origin`) |
| `getMultipleAccounts` | 50 | 50 |
| any other method | 150 (250 a second in all) | 150 (250 a second in all) |

The window is per backend node (the endpoints are load-balanced), seconds long; a page counts 10 seconds.
Response sizes with the pages' call shapes, on mainnet's public endpoint without an `Origin` against the SPL
stake-pool program (507 accounts, about the count this project will have): the listing sliced to 8 bytes,
122 KB in 0.31 s; with a `memcmp` filter sliced to 64 bytes, 77 KB; a page of 100 signatures, 23 KB; one
transaction, 17 KB; 100 accounts in full, 2.2 MB (that program's accounts are large: a request is 1 to 2 KB).
On devnet, sol-pqtlsn's listing is 17 accounts, 4.2 KB.

So **on mainnet the public endpoint serves no page at all**, listing or not: a page there reads through the
visitor's own endpoint, or a project-run proxy (below).

**What each page asks** (✱: a listing; each gone from a page where an address can be derived or a known
account's history read instead, as marked):

| page | call | shape | when, how often |
|---|---|---|---|
| every page | `getRecentPerformanceSamples` | `[10]` | at load; kept 3,000 slots |
| | `getGenesisHash` | | at load (the cluster check); kept for the session |
| | `getSlot` | confirmed | at most once a minute (estimated from answers' context slots between) |
| explorer overview, requests, seats | ✱ `getProgramAccounts` | sol-pqtlsn, no filter, `dataSlice` 0..8 | once a view; kept 150 slots |
| | `getMultipleAccounts` | the 25 requests and 25 seats on screen | once a view |
| explorer request | `getMultipleAccounts` | the request (and its results account, derived) | once |
| | `getSignaturesForAddress` + `getTransaction` | the request's, pages of 100, one `getTransaction` each | once (transactions kept) |
| | `getMultipleAccounts` | its seats; the sentry artifacts its own Record transactions name | once each. **Was** a `getProgramAccounts` over the whole sentry program on every request view |
| explorer seat, activity, transaction | `getSignaturesForAddress` + `getTransaction` | the seat's (20), the program's (10), one transaction | a page at a time |
| explorer find | `getMultipleAccounts` | an address typed, or a request derived from its requester and nonce (`["request", requester, nonce]`) | on the button: **new**, so everything reachable from an address opens without a listing |
| explorer contradictions | ✱ `getProgramAccounts`, then `getMultipleAccounts` | every open request | once; the ledger search only on its button |
| explorer sentry | ✱ `getProgramAccounts` | the sentry program, no filter | once |
| explorer programs | `getMultipleAccounts` | the six program ids, sliced to nothing | once |
| seat page | `getGenesisHash`, `getBalance` | per endpoint; the signer | at load, on a signer's choice |
| | `getMinimumBalanceForRentExemption`, `getLatestBlockhash`, `simulateTransaction`, `sendTransaction`, `getSignatureStatuses` + `getBlockHeight` | a CreateSeat, a Release, a CloseSeat | per transaction; the status polled every 2 s until known |
| seat page serving | `getSignaturesForAddress` + `getTransaction` + `getMultipleAccounts` | the seat's transactions since the last look; the accounts they named, sliced to the request head | every 16 s while serving: one call when nothing is new, two while a request is held. **Was** a `getSlot` and up to four ✱ `getProgramAccounts` (`memcmp` magic, OPEN, the seat at each place) every 16 s |
| watchtower | ✱ `getProgramAccounts` | lockfile program, `memcmp` magic + SUBJECT | a program's attestations: the one listing left (an attestation's address is its creator's key) |
| | `getMultipleAccounts` | the subject, its ProgramData, the sentry, the seats; the entries' artifacts (100 a call) | per attestation |
| | `getMultipleAccounts` | the flags at their derived addresses (`["flag", attestation, created slot, index, kind]`), likely ones first, until N_FLAGS are found; none when N_FLAGS is 0 | per attestation. **Was** a ✱ `getProgramAccounts` (`memcmp` magic + ATTESTATION) |
| | `getMultipleAccounts` | the attestation | every 20 s while it is OPEN |
| payments | `getMultipleAccounts`, `getSignaturesForAddress` + `getTransaction` | the payment (`["payment", payer, payee, id]`), its seats, its sentry, its history | per view; the reading it waits for every 5 to 10 s |
| watchtower, payments | sends | as the seat page's | per transaction |

**What still lists, and what it says when it cannot.** The explorer's overview and its lists of requests and
seats, its contradictions page and its sentry page, and the watchtower's search by program: "all open
requests", "all seats", "every attestation of this program" have no address to derive and no one account
whose history holds them all. When the endpoint refuses or keeps limiting the listing, the page says so in one
line, keeps the cluster box, and points at what still opens: in the explorer the find box and the activity
view, in the watchtower an attestation's own link. Everything else (a request, a seat, a transaction, an
attestation by its link, a payment, a seat page serving) reads by address or by a known account's history.

**Mainnet's default.** Mainnet's public endpoint refuses every page, so the choice is between:

- *the visitor's endpoint only* (what the pages do now: no default on mainnet, the field says why): costs the
  project nothing; a visitor without a provider account cannot read mainnet on the site at all.
- *a read proxy on the relay's e2-micro* (`seat/rpc-proxy.mjs`, a prototype; nothing names it yet): holds a
  provider URL server-side (read from a file, never logged), answers only the reads above (a listing only of
  the site's programs, each argument within a page's bounds; with `--sends` also sends that invoke the site's
  programs), caches by slot and coalesces identical calls, a token bucket per client address (IPv6 by /64),
  an upstream rate, a daily egress budget (1 GiB by default), CORS for the site's origin, plain HTTP on
  loopback behind the relay host's TLS server. Its bounds beside the relay's (`docs/RUNNING_A_PROVER.md`): the
  relay's worst case is 318 MiB plus threads and itself; the proxy measured 85 MiB resident with its 32 MiB
  cache full (Node, 2026-12-12), plus at most 4 MiB an answer for the at most 10 upstream calls a second in
  flight: under 150 MiB, so the two stay under half the e2-micro's 1 GB; its egress adds at most 1 GiB a day to the relay's 4 GiB (at most about $0.09 to $0.12 a day at the
  list prices the relay's section quotes). Upstream: Helius's free plan (1M credits a month, 10 requests a
  second, `getProgramAccounts` 10 credits and 5 a second; its Developer plan $49 a month for 10M; helius.dev,
  2026-11-19) covers about 70,000 cold page views a month (an overview is about 15 credits, its listing 10 of
  them; a request view about 12), more with the cache; or
  mainnet's public endpoint without an `Origin` (no key, the limits above per the VM's one address).
  A proxy is a convenience, not a dependency: a visitor's own endpoint still overrides it on every page.

The budgets, enforced by `explorer/test/page.test.mjs` at the wire: a cold load of the overview at most 6
calls and a reload at most 1; opening a request at most 6 plus one `getTransaction` per transaction it has.
Measured on api.devnet.solana.com from a cold browser, 2026-12-10: the overview made 64 calls in its first
minute, 34 of them refused with HTTP 429, before the queue; 5 calls and no 429 after, twice in a row.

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
submitter, slot, what its commitment recorded (statement digest, `R`, seat link key, response check, limit
crossing), and response 0's query 0's value; `docs/LAYOUTS.md`, "Request event body"). Once the request's
account is closed, the response check and limit crossing its response is opened under come from those events. The activity page
prints each beside its transaction's instructions, a transaction's page lists them, and a request's page shows
them as "Outcome, as the program logged it", so a request closed before the explorer looked still shows its
outcome without its response being opened again (`history.js` `requestEvents`).

A request's page shows the seats it lists, the struck ones marked, the engines it accepts, its attempt and, once
committed, the one that served, the commit-by slot its endorsement signed, the slot the `Commit` landed at and the
release end (`COMMIT_BY` plus `RELEASE_WINDOW_SLOTS`, the last slot a release lands). Each attempt a `Reopen`
ended is shown once, from the ledger: its `Commit` with the seat's endorsement checked for that attempt, the
release end that passed, and the `Reopen`, with the seat it struck (its `pqtlsn/unreleased` log) or none under the
asymmetric engine, and the bond it returned. A failed transaction's refusal is named in `pqtlsn-sol`'s words
(`words.js` `PROGRAM_ERRORS`, checked against `sol/client/src/errors.rs`). A seat's page counts the commitments it endorsed, its
releases and the missing releases settled against it (a `Reopen` names the request, not the seat, so a strike shows
on the request's page). A settled missing release is `EXPIRED_UNRELEASED_BY_SEAT`: a commitment under the authenticated engine that
landed before the commit-by slot the seat signed, which the seat did not release by the release end that slot
sets and nobody reopened before the deadline, logged against it. An `EXPIRED_UNRELEASED`
request (the asymmetric engine) is shown beside it and counted against nobody: there a seat that did not release and a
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
node --test explorer/test/*.test.mjs                              # offline: hashes, AEAD, Jorts, decoders, the RPC client, the page on recorded devnet RPC
node --test seat/serve-loop.test.mjs seat/rpc-proxy.test.mjs      # the seat page's look for work; the read proxy
EXPLORER_LIVE=1 node --test explorer/test/page.test.mjs           # the page against live devnet
EXPLORER_RECORD=1 node --test explorer/test/page.test.mjs         # live, and rewrite the recordings
```

The page tests run headless Chromium through Playwright (`PLAYWRIGHT=<path to playwright/index.mjs>`) and
are skipped where it is not installed. The recorded runs replay what the page asked devnet. One of them
changes a single ciphertext byte of a `Write`, and the page must then show the record's tag and `R` failing
while the seat's endorsement, which names the `R` the `Commit` carries, still verifies. The decoder tests
change each field of an endorsement alone (the lock, the commit-by slot, the instance, the attempt, `R`, the
token) and find that only the checks that read it fail.
