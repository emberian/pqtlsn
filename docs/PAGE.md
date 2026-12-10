# The seat page, and how to check it is this repository's

The page runs a pqtlsn notary seat in a browser tab: the seat's key share, its certificate checks
and (for a chain-ordered session) its on-chain release all happen in the tab, against a native
prover on another machine, peer to peer over WebRTC. It is static files only, meant to be served
from GitHub Pages (`https://emberian.github.io/sol-pqtlsn`); nothing on the path is operated by
the project. **It is not published.** `.github/workflows/pages.yml` builds it and would deploy it,
but runs only by hand and deploys only when the repository variable `PAGES_PUBLISH` is `yes`.

## What the page is made of

`node seat/site.mjs` writes `site/`:

| file | what | checked by |
|---|---|---|
| `index.html` | the page; its manifest (the commit, and the SHA-256 of every file below but `page.js`) and its Content-Security-Policy | you (below) |
| `page.js` | loads and checks everything else | subresource integrity (`sha384`) in `index.html` |
| `worker.js` | the seat's Web Worker: supplies the wasm's imports | `page.js`, against the manifest |
| `pqtlsn_seat.wasm` | the seat (`seat/wasm`: the notary of `pqtlsn-mpc`) | `page.js`, against the manifest; its hash is shown on the page |
| `rtc-direct.js` | WebRTC Direct to a prover from its 54- or 66-byte registration (address, certificate hash, ticket) | `page.js`, against the manifest |
| `chain.js`, `solana.js` | the chain-ordered session: seat account, RPC reads, transactions, wallet | `page.js`, against the manifest |
| `SHA256SUMS` | the SHA-256 of every file above | |

`page.js` fetches each file from the page's own origin, compares its SHA-256 with the manifest,
refuses on any difference, and runs exactly the bytes it checked (from `blob:` URLs). The
Content-Security-Policy allows scripts only from the page's origin and those `blob:` URLs, no
inline script, no style but the page's own (by hash), and network connections only to the page's
origin, `https:`/`wss:` and loopback (a validator or bridge on your own machine). So everything the
tab runs is pinned by `index.html`: check `index.html`, and you have checked the page.

## Checking a page you loaded

1. The page shows the commit it was built from and the wasm's SHA-256. Check out that commit.
2. Build the page: `node seat/site.mjs` (needs `rustup` with `nightly-2026-06-21` and the
   `wasm32-unknown-unknown` target, and Node 20 or later; `seat/build.sh` says what makes the wasm
   reproducible). It prints `site/SHA256SUMS`.
3. Fetch what is served and compare:
   ```sh
   base=https://emberian.github.io/sol-pqtlsn
   for f in index.html page.js worker.js rtc-direct.js chain.js solana.js pqtlsn_seat.wasm; do
     printf '%s  %s\n' "$(curl -fsS "$base/$f" | shasum -a 256 | cut -d' ' -f1)" "$f"
   done | sort -k2 | diff - <(grep -v -e SHA256SUMS -e .nojekyll site/SHA256SUMS | sort -k2)
   ```
   No output: the served page is the commit's. Since `index.html` pins every other file, the
   `index.html` line is the one that matters; the rest are checked by your browser and `page.js`.

What this does not show: that the copy your browser loaded is the copy `curl` fetched. A host
(GitHub, or whoever controls the domain or a TLS certificate for it) could serve one visitor a
different `index.html`. If that matters to you, serve the page yourself from the commit you
checked: `node seat/bridge.mjs --root site --no-coi` and open `http://127.0.0.1:47951/` (the same
files, on your machine, with GitHub Pages' headers). In the browser's developer tools the
Network panel shows each file and the Console any refusal.

The same commit gives the same bytes on any machine: measured 2026-12-10, `site/` built on an
aarch64 Mac and on an x86_64 Linux box from one source tree, every file identical (SHA256SUMS
`d765bc66…` for both, with the commit string fixed by `SEAT_COMMIT`). A build from a tree with
uncommitted changes names the commit with `-dirty`.

## Using it

- **A relayed session** (`?engine=asymmetric#direct=<registration hex>`): the tab dials the prover
  (`pqtlsn notarize-2pc --notary-direct <ip:port>` prints the registration) and serves one
  session; the prover's receipt names the tab's ML-DSA-87 key, which the page shows
  (`pqtlsn verify <receipt> --pin <it>`).
- **A chain-ordered session** (`?chain=1`): the form takes the RPC endpoints *you* choose (never
  the prover's: the seat reads the chain itself), the program id and the prover's registration.
  "Create seat" creates the tab's seat account, owned by your Solana key, with the tab's fresh
  Jorts key; a requester names that seat in its request; "Serve" serves only a request that names
  this seat (key and owner), waits for the submitter's commitment, and sends the seat's Release
  in a transaction your key signs. "Close seat" returns the rent once no unsettled request names
  it. The seat's keys live in the tab's memory and are gone when it closes.
- **Signing**: a wallet in the browser that speaks the Wallet Standard (`standard:connect`,
  `solana:signTransaction`), or a throwaway key the tab makes, labelled as for testing only (it
  can be airdropped on a test validator). The page never asks for a seed phrase and stores no key.
- **Browsers**: the seat blocks on its link with JavaScript Promise Integration (Chrome 137+,
  Firefox 153+), which needs no special headers, so it runs from GitHub Pages. Without JSPI
  (Safari) it needs a cross-origin-isolated page (`mode=sab`, COOP/COEP headers), which GitHub
  Pages cannot send: serve it yourself (`node seat/bridge.mjs --root site`).
- **RPC from an https page**: a validator on your own machine (`http://127.0.0.1:8899`) is allowed
  by the page's policy, but a browser may ask before a public page reaches a local address
  (Chrome's local network access prompt); an `https://` RPC needs no such permission. The RPC must
  answer cross-origin requests (Solana's JSON-RPC does).

`seat/README.md` lists the scripts that drive these sessions in a headless browser
(`seat/run.mjs`, `seat/run-chain.mjs`).
