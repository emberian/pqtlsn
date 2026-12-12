# The site, and how to check it is this repository's

<https://emberian.github.io/pqtlsn/> is about pqtlsn, the notary, which has nothing to do with Solana.
sol-pqtlsn, a separate project built on the notary, lives under `/sol/` (the two share a repository for
convenience, and the site keeps them apart): the seat page at `/sol/` and the explorer at `/sol/explorer/`
(`docs/EXPLORER.md`).

The seat page runs a pqtlsn notary seat in a browser tab: the seat's key share, its certificate checks
and (for a chain-ordered session) its on-chain release all happen in the tab, against a native
prover on another machine, which the tab dials over WebTransport (or `wss://`), directly or through a relay
(`pqtlsn relay`) that both dial. It is static files only, published by GitHub
Pages at **<https://emberian.github.io/pqtlsn/sol/>** (a plain index at
<https://emberian.github.io/pqtlsn/>); nothing on the path is operated by the project.
`.github/workflows/pages.yml` builds the site from a commit and deploys it; it runs only when
started by hand, and deploys only while the repository variable `PAGES_PUBLISH` is `yes`. A run
is started on `main` (the `github-pages` environment allows no other branch) and builds `main`'s
head, or the commit its input `ref` names (`gh workflow run pages.yml --ref main -f ref=<sha>`),
which it refuses unless that commit is an ancestor of `main` (`git merge-base --is-ancestor`): only
commits in `main`'s history are ever published, and the page's manifest names the one that was.

The published page is a demo on Solana devnet: it opens on devnet's program id and token
(`seat/web/chain.js`, `CLUSTERS`, the ids of `sol/DEVNET.md`), which change when the devnet
deployment moves. The page is rebuilt and republished from the commit that devnet runs: today (2026-12-11) the live
site is `31013b6`'s, and devnet's programs, seats, prover and keeper run that commit's builds (`sol/DEVNET.md`).

## What the page is made of

`node seat/site.mjs` writes `site/`: a plain `index.html` at the root (`seat/home.html`: no script,
the commit it was built from, links to the repository, the docs, and `sol/` as one application), the
explorer in `sol/explorer/` (the files `explorer/site-files.mjs` lists), a page at `explorer/` that sends a
visitor on to `sol/explorer/` (`seat/moved.html`, `seat/moved.js`), and the seat page in `sol/`:

| file | what | checked by |
|---|---|---|
| `sol/index.html` | the page; its manifest (the commit, and the SHA-256 of every file below but `page.js`) and its Content-Security-Policy | you (below) |
| `page.js` | loads and checks everything else | subresource integrity (`sha384`) in `index.html` |
| `worker.js` | the seat's Web Worker: supplies the wasm's imports | `page.js`, against the manifest |
| `pqtlsn_seat.wasm` | the seat (`seat/wasm`: the notary of `pqtlsn-mpc`) | `page.js`, against the manifest; its hash is shown on the page |
| `wt.js` | WebTransport to a prover from its 86- or 98-byte registration (address, ticket, the current and next certificate hashes) | `page.js`, against the manifest |
| `wss.js` | the `wss://` transport, at the URL the fragment's `wss=` names (`notarize --notary-wss`): the prover's IP address, or a name behind the prover's own web server or tunnel; and the fragment's link rules (`fragmentLink`) | `page.js`, against the manifest |
| `relay.js` | with `#direct=` or `#wss=` naming a relay and `&relay=` the session id and ticket of the prover behind it: the relay hello, after which the relay splices the stream to that prover (`notarize --notary-relay`, docs/RUNNING_A_PROVER.md "The relay") | `page.js`, against the manifest |
| `chain.js`, `solana.js` | the chain-ordered session: seat account, RPC reads, transactions, wallet | `page.js`, against the manifest |
| `sol/watchtower/index.html`, `sol/escrow/index.html` | the demo pages ([below](#the-demo-pages-the-watchtower-and-the-escrow)); each pins every module it loads (`sol/lib/`, the explorer's, `solana.js`) in an import map with `sha384` integrity, the import map itself by hash in its Content-Security-Policy, its entry script by `integrity`, and the layouts' SHA-256 in its manifest | you, as `sol/index.html`; the browser refuses a module whose hash differs |
| `SHA256SUMS` | the SHA-256 of every file served but itself, paths relative to the site's root (`index.html`, `sol/…`) | |

The seat page loads only paths relative to `sol/`; files are as named above under `sol/`.

`page.js` fetches each file from the page's own origin, compares its SHA-256 with the manifest,
refuses on any difference, and runs exactly the bytes it checked (from `blob:` URLs). The
Content-Security-Policy allows scripts only from the page's origin and those `blob:` URLs, no
inline script, no style but the page's own (by hash), and network connections only to the page's
origin, `https:`/`wss:` and loopback (a validator or bridge on your own machine). So everything the
tab runs is pinned by `sol/index.html`: check it, and you have checked the page.

## The demo pages: the watchtower and the escrow

Two more pages of sol-pqtlsn, built from `sol/apps/` into the same site (`seat/site.mjs`): the
**watchtower** (`/sol/watchtower/`) reads and creates lockfile attestations (`docs/LOCKFILE_ATTESTATION.md`),
and the **escrow** (`/sol/escrow/`) proposes, accepts, proves, submits and settles conditional payments (`docs/ESCROW.md`).
Their shared modules are `sol/lib/` (`sol/apps/lib/`); they import the explorer's modules (codec, crypto,
the gentle RPC client, the layouts) and the seat page's `solana.js` (transactions, Wallet Standard).

| file | what | checked by |
|---|---|---|
| `sol/watchtower/index.html`, `sol/escrow/index.html` | each page's root of trust: an import map pinning every module it loads by `sha384` integrity, its entry script's own integrity, the import map's hash in the Content-Security-Policy, and a manifest of the SHA-256 of the generated layouts | you (as `sol/index.html`) |
| `sol/lib/*.js`, the explorer's and `solana.js` | the modules | the import map (the browser refuses a module whose hash differs) |
| `sol/explorer/layouts.json`, `layouts-sol.json` | every offset the pages read or write (the wire crate's and the program crates' generators) | the page, against its manifest, before use |

Every instruction the pages build is checked byte for byte against the Rust clients
(`sol/apps/test/encode.test.mjs`, fixtures from `sol/client/examples/apps_fixtures.rs`). Reads go through
the explorer's queue (one call in flight, cached, HTTP 429 waited out): a watchtower lookup of a 12-entry
attestation makes at most 9 calls (`sol/apps/test/pages.test.mjs`, replaying recorded devnet RPC, enforces
it). Signing is a Wallet Standard wallet's (`standard:connect`, `solana:signTransaction`, several
transactions per prompt); the one local key is the attestation account's own, made with WebCrypto, used
once, never stored.

**On devnet** the pages use services this project runs (`sol/apps/lib/chain.js`, `SERVICES`, and
`sol/DEVNET.md`): the bb2 seat, the pool prover daemon, the keeper (`pqtlsn-sol lockfile keep` and `lockfile watch` for every
attestation that accepts the bb2 seat, any bounty), and a drip of test DREGG (`sol/apps/drip.mjs`; the escrow page offers it once its address is
in `SERVICES`). They run
on one machine of the project's author, so on devnet a reading is exactly as trustworthy as that machine;
the pages say so where it matters.

**Measured, 2026-12-11**, headless Chromium against api.devnet.solana.com with an injected Wallet Standard
wallet (`APPS_LIVE_WRITE=1 node --test sol/apps/test/pages.test.mjs`): the watchtower attested the devnet
subject `9JNNrMfs…` from a 13-entry `Cargo.lock` (its 12 entries, already read by the bb2 seat, and
`itoa 1.0.19`): attestation `H298nfecCzxtnAjqv57rya49Z2pYpqRoEB4eM6sBoADt`, six transactions (create, one
post, three counting the 12 recorded readings, seal), bounty 0, 0.00479 SOL of rent; the devnet keeper
read the 13th and it was COMPLETE 76 s after the page opened.

**By hand, with a real wallet** (Phantom, Solflare, Backpack: any that speaks the Wallet Standard): set it
to devnet; fund it from <https://faucet.solana.com>; on the watchtower, paste a `Cargo.lock`, name a
program deployed on devnet, connect, create; your wallet asks once per eight transactions. On the escrow,
each party makes an own seat, one proposes (the link it prints goes to the other), the other accepts, and
after the time either asks the devnet prover; anyone settles after the window.

## Checking a page you loaded

1. The page shows the commit it was built from and the wasm's SHA-256. Check out that commit.
   (The workflow run that deployed it prints the same `SHA256SUMS` in its summary.)
2. Build the page: `node seat/site.mjs` (needs `rustup` with `nightly-2026-06-21` and the
   `wasm32-unknown-unknown` target, and Node 20 or later; `seat/build.sh` says what makes the wasm
   reproducible). It prints `site/SHA256SUMS`.
3. Fetch what is served and compare:
   ```sh
   base=https://emberian.github.io/pqtlsn
   curl -fsS "$base/SHA256SUMS" | diff - site/SHA256SUMS
   while read -r _ f; do
     printf '%s  %s\n' "$(curl -fsS "$base/$f" | shasum -a 256 | cut -d' ' -f1)" "$f"
   done < site/SHA256SUMS | diff - site/SHA256SUMS
   ```
   No output: the served site is the commit's. Since `sol/index.html` pins every other file of
   the page, its line is the one that matters; the rest are checked by your browser and `page.js`.

What this does not show: that the copy your browser loaded is the copy `curl` fetched. A host
(GitHub, or whoever controls the domain or a TLS certificate for it) could serve one visitor a
different `index.html`. If that matters to you, serve the page yourself from the commit you
checked: `node seat/bridge.mjs --root site --no-coi` and open `http://127.0.0.1:47951/sol/` (the same
files, on your machine, with GitHub Pages' headers). In the browser's developer tools the
Network panel shows each file and the Console any refusal.

The same commit gives the same bytes on any machine: measured 2026-12-10, `site/` built on an
aarch64 Mac and on an x86_64 Linux box from one source tree, every file identical (SHA256SUMS
`d765bc66…` for both, with the commit string fixed by `SEAT_COMMIT`; that was the layout before the
seat page moved under `sol/`). A build from a tree with
uncommitted changes names the commit with `-dirty`.

## A session from the live address

2026-12-11, the site published from `31013b6` by the Pages workflow (run 48849826374): its `SHA256SUMS`
(`5b9513e8…`) is byte for byte that of a build of the same commit on the Mac, and each of its 40 files fetched from
<https://emberian.github.io/pqtlsn/> hashes to its line. Then, in a fresh headless Chromium (no cache, no storage):

- the seat page, <https://emberian.github.io/pqtlsn/sol/?chain=1&cluster=devnet&server=api.kraken.com>, with a key as
  its Wallet Standard wallet, created seat `DViuuaMh7GrdWiG2bVrzf6cseha1gqBuL6UUzXXTgTHo`
  ([66DhSpv2…](https://explorer.solana.com/tx/66DhSpv2Be5bgSHWsK6RTwdx8uV1S8Jfz4nUBprjB9v7gCJphUTY7PhX1z9668q1EAjzpkJyJN2o4az4VS6XYGSb?cluster=devnet), 19,379 CU); a native prover on the Mac, with no
  public address, served request `DnHx8dRCJUk74TTS7JE3Nst2Ptb2XYKXQ86N9ch2XbN4` with it through the relay on bb2
  (WebTransport, asymmetric engine, api.kraken.com `/0/public/Time`); the tab posted its `Release`
  ([4zHhfcex…](https://explorer.solana.com/tx/4zHhfcexb5uBe89sUnEdC3dwZNY1XdN8EoJj8rnRoanfPs4ccvC9KKbDPLo5k7h5wmjAjYvEXT8jCf5gMBqBBGnH?cluster=devnet), with the first `Open`, 251,390 CU): FULFILLED
  `1797014562`, session 29.2 s, settled and closed; the tab closed its seat
  ([5fEq5kj8…](https://explorer.solana.com/tx/5fEq5kj8VwnPgaVx3pYExZ9rmj8Qx8ueUr3wt24cBaRWypn5qa7uAaiKwR8ob7dYs7Y1pj4BmjWLeGk9PkBVoC3V?cluster=devnet)); the receipt verified;
- the explorer read devnet's genesis (`✓ is devnet's`) and opened the request left FULFILLED for it, `AnNiipBU…`,
  every check passing;
- the watchtower showed the attestation `78rmrWkR…` of `9JNNrMfs…` COMPLETE, each of its 12 entries read by the bb2
  seat, YANKED `log 0.4.10` and ADVISORY `time 0.3.36`;
- the escrow page read a proposal made on devnet a minute before (`3RDLsgKQ…`, PROPOSED; cancelled after) and checked
  its URL against its template.

No page error and no console error but devnet's HTTP 429s.

## Where a page names an attested seat

No page offers an attested seat yet: there is no mainnet deployment and no published mainnet image
(`seat/image/RELEASES.json` lists devnet images only). When one does (`docs/RUNNING_AN_ATTESTED_SEAT.md`), the page that offers it, or a consumer that accepts it, says these
beside the seat's address, in the page's own text and not behind a link:

- **What was checked, and by whom.** The program checked Intel's signatures over the seat's quote, Intel's
  revocation lists and TCB data as posted, that the TD is not a debug TD, and that the quote binds this
  program, this cluster and the seat's keys. It recorded the image and the platform and did not judge them: the page
  (or the consumer program it calls) accepts the images and platforms on its lists, each image shown with the commit
  it was built from (`seat/image/RELEASES.json`) and the command that rebuilds it (`seat/image/verify.sh`), each
  platform with its machine type and firmware build and the evidence that shows them (`pqtlsn-sol measurements check`).
- **What was not.** Where the machine is and who can touch it (physical access forges quotes: a platform
  names the cloud's firmware and machine type, and that still trusts the cloud); that the seat's one
  RPC provider tells it the truth about the chain; Intel's own keys and judgement.
- **Admission is classical.** It rests on Intel's ECDSA P-256 signatures, which are not post-quantum and which
  the NSA has retired for its own systems. What the seat signs afterwards (ML-DSA-87, Jorts) is post-quantum.
- **For this seat the TEE is the whole answer** to whether it leaks or withholds its share: nobody's name
  stands behind it but Intel's, the cloud's and the image's.
- **Its date.** The attestation's registration time and when it lapses (two days later), read from the chain
  when the page loads; a lapsed or missing attestation is shown as such and the seat is not offered.
- The program is upgradeable by its author.

The words "trustless", "permissionless" and "verified on-chain" do not appear without the list above.

## Using it

The page opens a chain-ordered session on devnet unless the address names a relayed one.

- **A relayed session** (`?engine=asymmetric#direct=<registration hex>`, or `?link=<ws url>` for a
  bridge on your machine): the tab dials the prover
  (`pqtlsn notarize <URL> --notary-webtransport <ip:port>` prints the registration) and serves one
  session; the prover's receipt names the tab's ML-DSA-87 key, which the page shows
  (`pqtlsn verify <receipt> --pin <it>`).
- **A chain-ordered session** (the default, or `?chain=1`): a cluster (devnet by default, a
  validator on this machine, or another), whose genesis hash the page asks the endpoints for and
  shows (for devnet it must be devnet's); the RPC endpoints *you* choose (never the prover's: the
  seat reads the chain itself; a public endpoint's HTTP 429 is waited out and asked again), the
  program id and the prover's registration. Query parameters (`cluster=`, `rpc=`, ...) prefill
  the form; `chain.js` lists them. A program id never comes from a link: devnet's and mainnet's
  are built into the page, and on a validator of your own or another cluster you type it, and the
  endpoints, and tick that it is not the project's program before anything is signed. Before a
  wallet signs, the page shows the program by full id, the account of yours it changes and the
  most that can leave it.
  "Create seat" creates the tab's seat account, owned by your Solana key, with the tab's fresh
  Jorts key; a requester lists that seat in its request; "Serve" serves only a request that lists
  this seat (key and owner), endorses the session's statement and records at its end (a leaf of the
  tab's Jorts key) with a commit-by slot, waits for the submitter's commitment, and sends the seat's
  Release (its masked secret and the release token) in a transaction your key signs. The token and
  the masked secret are journaled in the page's storage before the endorsement leaves
  (`RUNNING_A_SEAT.md`, "The release journal"): a tab closed before a session's release end (its
  commit-by slot plus `RELEASE_WINDOW_SLOTS`, 1,632 slots, at least four minutes) releases it when the page is opened again in time;
  a commitment it does not release by then is, under the authenticated engine, logged against the
  tab's seat, which is struck from that request when it reopens. "Close seat" closes it whenever its owner chooses: the account closes and its whole rent comes back (no seat is made at that address again: its first key's record stays); a request it serves afterwards is never released and expires, and releases made before still settle to the owner each request recorded at `Commit`
  (`sol/program/src/process.rs`, `close_seat`). The seat's keys live in the tab's memory and are gone when it closes.
- **Signing**: a wallet in the browser that speaks the Wallet Standard (`standard:connect`,
  `solana:signTransaction`; on devnet, set the wallet to devnet), or a throwaway key the tab makes,
  labelled as for testing only. A test validator airdrops it SOL; devnet refuses the RPC airdrop,
  so fund it from <https://faucet.solana.com> ("Use this signer" shows its address and balance).
  The page never asks for a seed phrase and stores no key.
- **What a browser alone can do**: hold a seat for someone else's request. Making a request and
  proving it needs the native `pqtlsn` and `pqtlsn-sol` (`docs/BUILDING.md`,
  `docs/RUNNING_A_PROVER.md`); `docs/RELEASES.md` builds release binaries, and none has been
  cut yet.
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
