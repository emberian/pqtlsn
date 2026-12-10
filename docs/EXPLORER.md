# The explorer

`explorer/` is a static, read-only page that shows what sol-pqtlsn and the programs built on it hold on a
cluster: requests, seats, responses, the registry sentry. It holds no key and signs nothing: it reads the
cluster through one RPC endpoint (devnet's by default; any other in the address bar), and every check runs in
the browser. It is published at `/explorer/` beside the seat page (`seat/site.mjs`; `docs/PAGE.md`).

## What it checks

For a request whose seat released its key, the page opens the response from the ledger alone, so it works
after the request's account is closed:

1. the statement the seat signed, from the `Commit` instruction: the commitments to the server's traffic
   secret and to the prover's pad, and the suite;
2. the response buffer, rebuilt from the `Write` instructions, and its Keccak-256 `R`;
3. the pad and salt posted at `Seal`, which must open the pad commitment;
4. the masked secret released at `Release`: masked ⊕ pad is `SATS_0`, which must open the secret commitment;
5. the seat's Jorts Everyday80 signature on its release, verified under the seat's key over `R`, the
   record count and the masked secret (`jorts.js` is the verifier of `crates/pqtlsn-sol-wire/src/jorts.rs`);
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

An account whose magic is in neither is shown as an unknown layout, never decoded. CI diffs both files, and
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
