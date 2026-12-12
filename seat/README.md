# The notary seat in a browser tab

The two-party notary of `pqtlsn-mpc` (`remote::serve_notary_link`) compiled to `wasm32-unknown-unknown` and run
in a Web Worker, so that whoever cares about an answer can hold the notary's key share in their own tab: the
tab checks the server's certificate itself, holds the only notary share, and signs only after its own checks of
the session pass (under the asymmetric engine, among them the prover's proof). Its ML-DSA-87 and Jorts keys are made in the worker and never stored; they live as long as the worker (the tab), each session endorsing with the next Jorts leaf (the tab's key has height 10, `TAB_HEIGHT`: 1,023 endorsements and a key made in about 0.3 s, where a seat process's height 16 would take about 20 s in a worker before the tab could serve), so a tab whose hello was refused (its prover busy with another seat) serves again on a new link. The notary releases a seat's share either relayed (after a certificate
naming the response) or deferred (after an application fixed the response, through a policy object the seat is
given). The files below that run a deferred release (`web/chain.js`, `web/solana.js`, `run-chain.mjs`) serve
sol-pqtlsn, a separate project built on the notary that shares this repository, whose policy is chain order: the
program fixes the response before the seat releases. The notary itself has nothing to do with Solana.

| file | what |
|---|---|
| `wasm/` | crate `pqtlsn-seat` (a member of the main workspace, empty on other targets): exports `seat_alloc`, `seat_free`, `seat_keygen`, `seat_create_seat`, `seat_serve`, `seat_report` |
| `web/index.html` | the page's template: `site.mjs` fills in its manifest (commit, SHA-256 of every file) and `page.js`'s integrity |
| `web/page.js` | checks every file against the manifest, starts the worker with exactly the checked wasm, owns the page-side transports |
| `web/worker.js` | the protocol worker: supplies the `pqtlsn_host` imports (`crates/pqtlsn-host`); blocks with JSPI (Chrome 137+, Firefox 153+) or, without it, on a SharedArrayBuffer ring the page fills (needs COOP/COEP) |
| `web/wt.js` | WebTransport to a prover from its registration (`pqtlsn notarize --notary-webtransport`, `pqtlsn-sol ask`) |
| `web/wss.js` | the `wss://` transport, dialed at the fragment's `wss=` URL (`pqtlsn notarize --notary-wss`: the prover's IP address, or a name behind its own proxy or tunnel), and the fragment's link rules (`fragmentLink`: `direct=`, `wss=`, `relay=`) |
| `web/relay.js` | the relay hello for a fragment's `relay=` (`pqtlsn relay`, `pqtlsn notarize --notary-relay`): after it the relay splices the stream to the prover behind it |
| `web/chain.js`, `web/solana.js` | a sol-pqtlsn session, deferred release in chain order (`?chain=1`): the tab's seat account, RPC reads, Release, a Wallet Standard wallet or a throwaway key |
| `site.mjs` | the reproducible page: `seat/build.sh`, then `site/` with the filled `index.html` and `SHA256SUMS` (`docs/PAGE.md`) |
| `bridge.mjs` | Node, no dependencies: serves `site/` (with COOP/COEP unless `--no-coi`) and copies bytes unchanged between the seat's WebSocket (`/link`) and the prover's TCP connection |
| `build.sh` | the reproducible wasm build; prints the hash the page shows |
| `rustc-canon.sh` | `build.sh`'s rustc wrapper: crate disambiguators that do not depend on the build host |
| `run.mjs` | one session driven by Playwright (`~/tools/playwright`) or a stock browser (`--stock firefox:<bin>`): bridge, page, native prover against a live server, `pqtlsn verify --pin <the tab's key>`; `--direct local\|bb2` over WebTransport, `--tcp-via bb2` the same path over TCP, `--relay bb2` through a relay to a prover without a public address (pinned to the tab's key) |
| `run-chain.mjs` | a sol-pqtlsn session (deferred release, chain order) with the seat in the tab on a local validator (`pqtlsn-sol local up`, its profile in a scratch `PQTLSN_SOL_HOME`), end to end: the prover is `pqtlsn-sol ask`, reaching the tab through a local `pqtlsn relay` over WebTransport or wss (`--other-seat`: a request naming another seat is refused at the hello). `--list` prints one run (`--check <c> --engine <e>`) for every request the table of combinations (`explorer/combos.json`) serves on a browser seat that the script can drive (a self-proving joint request): the browser subset of the matrix |
| `run-escrow.mjs` | the escrow end to end on a local validator: party B's seat in the tab, party A's `pqtlsn-sol escrow ask` through a local relay, settled by B's own seat's reading |
| `local-relay.mjs` | what those two share: the relay's arguments, the pairing `ask` reads, the seat entry reached through the relay (`node seat/local-relay.test.mjs` checks what it writes) |
| `prover-link.test.mjs` | Node, no dependencies: the chain page's registration box takes a registration or the fragment a relayed prover wrote (`node seat/prover-link.test.mjs`) |
| `serve-loop.test.mjs` | Node, no dependencies: the chain page's Serve with a registration alone (a pool prover's endpoint) dials only while an OPEN request lists the seat (not struck, an engine the tab runs) and dials again until a session released; a relay fragment is one session (`node seat/serve-loop.test.mjs`) |
| `node-seat.mjs` | the same wasm under Node, for profiling (`node --cpu-prof`) |
| `wss-close.test.mjs` | Node, no dependencies: `web/wss.js` sends every queued byte before it closes the socket (`node seat/wss-close.test.mjs`) |
| `solana-rpc-429.test.mjs` | Node, no dependencies: `web/solana.js`'s `rpc()` asks again after an HTTP 429, as api.devnet.solana.com sends under a confirmation poll (`node seat/solana-rpc-429.test.mjs`) |
| `summarize.py` | per-phase medians of `run.mjs` results |

```
node seat/site.mjs                             # seat/build.sh, then site/ and its SHA256SUMS
node seat/bridge.mjs                           # the site; the seat page at http://127.0.0.1:47951/sol/ ; prover port 47950
# open http://127.0.0.1:47951/sol/?link=ws://127.0.0.1:47951/link   (a relayed session through the bridge)
pqtlsn notarize https://www.google.com/ --engine asymmetric --notary 127.0.0.1:47950
node seat/run.mjs --browser chromium --mode jspi --engine asymmetric     # all of the above, measured
```

The page is the thing a user must trust: build it yourself from the commit you trust and compare the hash the
page prints with the one `build.sh` prints. The same sources give the same bytes on an aarch64 Mac and an
x86_64 Linux box: the toolchain is pinned, nothing in the build is C (`pqtlsn-tls` verifies signatures in pure
Rust), every path rustc could embed is remapped, and `rustc-canon.sh` keeps the host triple out of the crate
hashes that order the output.
