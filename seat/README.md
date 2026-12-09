# The notary seat in a browser tab

The two-party notary of `pqtlsn-mpc` (`remote::serve_notary_link`) compiled to `wasm32-unknown-unknown` and run
in a Web Worker, so that whoever cares about an answer can hold the notary's key share in their own tab: the
tab checks the server's certificate itself, holds the only notary share, and signs only after the prover's
proof checks. Its ML-DSA-87 and Jorts keys are made in the worker, used for one session and never stored.

| file | what |
|---|---|
| `wasm/` | crate `pqtlsn-seat` (a member of the main workspace, empty on other targets): exports `seat_alloc`, `seat_free`, `seat_serve`, `seat_report` |
| `web/index.html`, `web/page.js` | the page: shows the SHA-256 of the wasm it runs, starts the worker with exactly those bytes |
| `web/worker.js` | the protocol worker: supplies the `pqtlsn_host` imports (`crates/pqtlsn-host`); blocks with JSPI (Chrome 137+, Firefox 153+) or, without it, on a SharedArrayBuffer ring the page fills (needs COOP/COEP) |
| `bridge.mjs` | Node, no dependencies: serves `web/` with COOP/COEP and copies bytes unchanged between the seat's WebSocket (`/link`) and the prover's TCP connection |
| `build.sh` | the reproducible build; prints the hash the page shows |
| `rustc-canon.sh` | `build.sh`'s rustc wrapper: crate disambiguators that do not depend on the build host |
| `run.mjs` | one session driven by Playwright (`~/tools/playwright`) or a stock browser (`--stock firefox:<bin>`): bridge, page, native prover against a live server, `pqtlsn verify --pin <the tab's key>` |
| `node-seat.mjs` | the same wasm under Node, for profiling (`node --cpu-prof`) |
| `summarize.py` | per-phase medians of `run.mjs` results |

```
seat/build.sh                                  # -> seat/web/pqtlsn_seat.wasm and its SHA-256
node seat/bridge.mjs                           # http://127.0.0.1:47951/ ; prover port 47950
pqtlsn notarize-2pc --engine asymmetric --notary 127.0.0.1:47950 --url https://www.google.com/
node seat/run.mjs --browser chromium --mode jspi --engine asymmetric     # all of the above, measured
```

The page is the thing a user must trust: build it yourself from the commit you trust and compare the hash the
page prints with the one `build.sh` prints. The same sources give the same bytes on an aarch64 Mac and an
x86_64 Linux box: the toolchain is pinned, nothing in the build is C (`pqtlsn-tls` verifies signatures in pure
Rust), every path rustc could embed is remapped, and `rustc-canon.sh` keeps the host triple out of the crate
hashes that order the output.
