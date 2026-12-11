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

For a request whose seat released its key, the page opens the response from the ledger alone, so it works
after the request's account is closed:

1. the statement the seat signed, from the `Commit` instruction: the commitments to the server's traffic
   secret and to the prover's pad, and the suite;
2. the response buffer, rebuilt from the `Write` instructions, and its Keccak-256 `R`;
3. the pad and salt posted at `Seal`, which must open the pad commitment;
4. the masked secret released at `Release`: masked ⊕ pad is `SATS_0`, which must open the secret commitment;
5. the seat's Jorts Everyday80 signature on its release, verified under the seat's key over the release
   message (`docs/LAYOUTS.md`, `SeatRelease`): Keccak-256 of the domain `sol-pqtlsn/release/v2`, the
   program, the request, the statement digest, `R`, the record count and the masked secret
   (`jorts.js` is the verifier of `crates/pqtlsn-sol-wire/src/jorts.rs`);
6. each record opened with TLS 1.3's key schedule and ChaCha20-Poly1305, every tag checked;
7. each query the request asked (from its account, or from its `CreateRequest` once closed) answered by
   the program's own extractor, `pqtlsn-sol-extract` built to wasm (`explorer/wasm`, built by
   `seat/build.sh`), on the decrypted response; while the account exists, compared with the result the
   program stored; and what the registry sentry stored from the response, found in the decrypted body;
8. the request template the seat checked (private ranges marked), whose Keccak-256 must be the request's
   template digest.

A seat's page counts its releases and its silences. A silence is a response that was sealed (`Seal`, or
`PostFact` under a fact) and that the seat never released; a request committed but never sealed did not
ask the seat for anything. The contradictions page groups answers to the same server, template and query
and shows those that differ, with the seat behind each: open request accounts at once, and, on request,
recent released requests opened from the ledger.

Every value is shown with the seat that vouched for it. An answer is exactly as trustworthy as that one seat.

## Where the layouts come from

Nothing in the page knows an offset. `explorer/layouts.json` is printed by the wire crate:

```sh
cargo run -q -p pqtlsn-sol-wire --example layouts -- --json > explorer/layouts.json
```

It holds the account, statement and instruction tables of `docs/LAYOUTS.md`, the request layouts a build
still reads (`request::CURRENT` and `request::RETIRED`), each instruction's account list from its tag's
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
changes a single ciphertext byte of a `Write`, and the page must then show the record's tag and the seat's
signature failing.
