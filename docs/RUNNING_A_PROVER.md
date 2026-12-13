# Running a prover

This page is about sol-pqtlsn, a separate project of Solana programs built on the pqtlsn notary (the two share a
repository for convenience; the notary has nothing to do with Solana): a prover here answers a
request account on-chain. Notarizing an exchange off-chain, with no chain involved, is `pqtlsn notarize`
(README).

A browser cannot be the prover: the prover holds the TCP connection to the server and the private bytes of
the request, and runs the heavy half of the computation. It is one program, `pqtlsn-sol`, built from source
([`BUILDING.md`](BUILDING.md); no release has been cut yet, [`RELEASES.md`](RELEASES.md)); its session is the
notary's own client (`pqtlsn_cli`), with sol-pqtlsn's deferred release plugged in.

There are three ways to run one:

| Who | Command | Mode |
|---|---|---|
| a person asking their own question | `pqtlsn-sol ask` | A (`MODE_SELF`): the requester is the prover |
| the same person, from the web page | `pqtlsn-sol prover bridge` | A, driven by the page |
| an operator serving pool requests | `pqtlsn-sol prover run` | B (`MODE_POOL`): public data, for a fee |

## Which cluster

Every command reads its cluster from a profile (`$PQTLSN_SOL_HOME/profiles.toml`, default
`~/.config/pqtlsn-sol/profiles.toml`; `--profile` chooses one). `pqtlsn-sol init --cluster devnet` writes devnet's:
its public endpoint, the genesis hash it checked, the programs, mint and builders' wallet of the demo deployment
(`sol/DEVNET.md`), your keypair (`--keypair FILE`, made if absent) and its DREGG account. `init --cluster mainnet`
does the same once sol-pqtlsn is deployed there (not yet), except the endpoint: name your own with `--rpc` (the
client picks no provider for you; Solana's public mainnet endpoint rate-limits). It prints the notice and records
that you acknowledged it: sol-pqtlsn there is experimental and upgradeable by its author
(`9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB`), and every response a request opens is public, on-chain, for good.
Every command checks the endpoints' genesis hash against the profile's before it sends anything. On a busy
mainnet, `init --priority-fee <micro-lamports per compute unit>` pays for every transaction to land; a transaction
whose answer was lost is resent and decided by the chain, not reported failed. Rent and fees on mainnet:
`sol/DEPLOY.md` ("Mainnet").

## `pqtlsn-sol ask`

```sh
pqtlsn-sol ask https://api.kraken.com/0/public/Time --pointer /result/unixtime --type number --seat bb2
```

It creates the request listing the seat (a name in the profile's `seats`, or an address; `--seat` up to four
times lists several, any of which may serve), runs the session with the seat, uploads the seat's endorsement and
the response's records and commits them in one instruction, waits for the seat's release, opens the
response on-chain, prints the answer, then settles (the seat is paid into its owner's DREGG account) and closes
the buffer and the request, which returns their rent. `--keep` settles but keeps the request account, to read it
or verify the receipt against it (`pqtlsn-sol verify <receipt> --request <it>`); `pqtlsn-sol request close`
closes it later. A request that may not settle yet (released but unopened) is left for `request settle` once it
may, by anyone: nobody is paid to settle. `--seat-fee` is what the request offers its seat, in DREGG (default the
seat's floor for this request: its entry's `min_fee`, under the response check the greater of it and
`min_fee_checked`, plus `min_fee_per_kb` for each started kilobyte of a pool request's template; an entry that names
none, or a seat with no entry, has the stock floors; with several seats, the highest). `ask` and `request create`
print the fees and how each floor is made. `--request <it>` answers a self request of the profile's key that an earlier `ask`
created and did not answer. `--check none|tags|tags-close` sets the response check (DESIGN.md §5); a self request
has none unless asked. `--spki` pins the server's key (default: the key it presents now). Progress, and every transaction it
lands, go to standard error; `--json` prints one object (request, state, value, receipt). The off-chain receipt is
kept in `$PQTLSN_SOL_HOME/<profile>/receipts/<request>.pqtlsn`.

**Prepared while the request is created.** For a new request under the response check (`--check tags` or
`tags-close`), `ask` prepares its session with the first listed seat, when that seat is a daemon the profile dials,
while the request's transaction lands: the links, base OTs, preprocessing and key share need no request. The session
is bound to the request once it exists. A seat that prepares no session for this prover's key (one that does not
list its pin and sets no puzzle for strangers) refuses it, and the session runs cold after the creation, as it would
have. An unchecked request is not prepared ahead: a prepared session makes the check's material whatever its request
turns out to ask, about 21 MB more each way than an unchecked session, which costs more than the creation it overlaps
(the table under "Sessions prepared ahead", below).

**The response becomes public.** When the seat releases, the key and every ciphertext byte are on-chain:
anyone can read the whole HTTP response. `ask` and `request create` say so and ask before they create the
request (`--yes` answers for a script; with no terminal and no `--yes` they refuse). What the server sends back is public; a private part of the request is not: the seat never sees
it and the request's template on-chain has a hole in its place.

**Reaching the seat.** Nothing on-chain carries a network address; the seat's operator tells you where it is,
and you write it into the seat's entry in your profile. What is on-chain is who the seat is: the seat account your
request names holds the hash of the seat's ML-DSA-87 link key. The prover reads it before it dials, says so on
standard error, and ends the session at the hello if the far end presents any other key, before it has signed or
sent anything of the session. So every way below of reaching the seat is only a carrier: whoever runs the network,
the relay, or the machine a seat lives on cannot answer in the seat's place. Your RPC endpoints are what you trust
for that account (several given to `init --rpc` are tried in order: a read comes from the first that answers).

```toml
[devnet.seats.tdx]
account = "H5NAcYMNaEGNAsjjM5TMKVfrkZwreSu4tcSnuDf6bE5o"
tcp     = "35.208.78.86:47910"                     # a seat daemon (`pqtlsn-sol seat run` or attested VM)

[devnet.seats.tab]
account = "<the tab's seat account>"
relay   = "relay.example.org:47972"                # a seat in a browser tab, through someone's relay
relay_registration = "relay.hex"                   # the relay's registration (`pqtlsn relay --registration-out`)
```

- `tcp = "host:port"`: a seat daemon. The prover dials it.
- `relay` with `relay_registration`: a seat in a browser tab reaches this prover through someone else's relay,
  and this prover needs no public address ([The relay](#the-relay), below). This is for proving a private
  credential yourself (a `--redact-header` request, mode A). Public data needs no relay: a pool request naming a
  pool prover with a public address, which the tab dials
  ([A seat in a browser tab](#a-seat-in-a-browser-tab-the-pool-provers-direct-endpoint), below); `ask` and
  `escrow ask` say so before anything is created when the profile has no way to reach the seat. `ask` writes the page fragment the
  tab needs to `$PQTLSN_SOL_HOME/<profile>/relay-<name>/fragment`. `relay_wait_s` (default 120) bounds how
  long the prover waits there for the seat to prove its key: a far end with another key is refused at its hello
  and the prover waits on for the named seat, so a request naming a seat that never comes ends after it.
  With `relay_map_ports = true` in the entry (off unless set), the prover first asks its router for a port of
  its own ([Your router's own mapping](#no-public-address-no-relay)); when one is mapped, the fragment names the prover's
  endpoint too (`prover_direct=<registration>`, before the relay's part), the tab dials it first and the relay
  only if that fails, and the prover waits at both.
- A seat in a browser tab that dials this prover over WebTransport: through `pqtlsn-sol prover bridge
  --direct-bind` (below), whose job prints the registration to give the tab.

A link that opens on any of these is not yet the seat. Each runs its hello and sealed link on its own; the
first whose far end proves the seat's link key is the session, and one that presents another key, refuses,
stays silent or fails the seal is logged (`a link was not the seat's ...; waiting on`) while the prover goes on
waiting. So whoever holds a ticket and is not the seat (another seat's operator, or
anyone a registration leaked to) cannot end an attempt by opening a link first; with the bounded admission all of these share, many such links from many sources can
still delay one.

**Ports.**

| transport | how | the prover needs, reachable from the tab |
|---|---|---|
| TCP seat daemon | the seat's `tcp` | nothing inbound (it dials out) |
| WebTransport | `prover bridge --direct-bind` | that UDP port; behind a home router, `--direct-map-ports` opens it there |
| WebTransport to a pool prover | `prover run`'s `[prover.direct]` | that UDP port (and the wss TCP port, if any); `map_ports = true` opens them on a home router |
| wss behind your own proxy or tunnel | `[prover.direct.wss]` with `behind_proxy`, `pqtlsn notarize --wss-behind-proxy` | nothing inbound: the proxy's name (a web server you run, or cloudflared, ngrok, a Tailscale Funnel) |
| relay (`pqtlsn-sol relay`, anyone's) | the seat's `relay` | nothing inbound: an outbound TCP connection to the relay |

A prover with no public address needs no relay when it can open its router's port or already has a host or a
tunnel: see [No public address, no relay](#no-public-address-no-relay).

Every prover also dials out: TCP 443 to the server it notarizes, the RPC endpoints.

**Costs:** the seat fee you offer, the request's transactions, and its rent, returned at close (recorded runs:
[`sol/DEVNET.md`](../sol/DEVNET.md); local ones: [`BUILDING.md`](BUILDING.md)). Memory: measured peaks: 1.39 GB for prover and notary together in one process under the authenticated engine (README, "Live servers"), 0.56 to 0.66 GB for the prover alone under the asymmetric engine (`docs/BUILDING.md`, "Tails").

## `pqtlsn-sol prover bridge`: the page drives this machine's prover

```sh
pqtlsn-sol prover bridge --max-seat-fee 300 --max-requests 5 [--direct-bind 0.0.0.0:47920]
```

It prints `open <page>#bridge=127.0.0.1:<port>&token=<hex>`: a link to the page,
<https://emberian.github.io/pqtlsn/sol/prove/> (`seat/prove/`; `--page` names another copy, such as one you serve
yourself from the commit you checked, `docs/PAGE.md`), with the bridge's address and a fresh token in its fragment
(a fragment is never sent to any server, and the page takes it off the address bar once read). Open that link; the
page shows what the bridge is fixed to, starts one job at a time on this machine and shows its log and result. A
job reaches its seat by TCP, through a relay (the job names the relay and its registration, and its result carries
the page fragment to hand the seat's tab), or, with `--direct-bind`, by a seat in a browser tab dialing this
prover over WebTransport (the job's registration is shown with a link to the seat page carrying it). The page
sends nothing to a bridge that is not at a loopback address. The full statement of what a page can and cannot make
the bridge do is at the top of `sol/client/src/cli/bridge.rs`. In short:

- It binds loopback only. Every request needs the token, a `Host` of `127.0.0.1:<port>` (which defeats DNS
  rebinding) and, from a browser, an `Origin` in the allowlist (default `https://emberian.github.io`;
  `--origin` adds one). Without the token a page learns only that the port is open.
- Fixed when you start it, out of any page's reach: the profile (the keypair that pays, the RPC endpoints, the
  program), the most a request may offer its seat (`--max-seat-fee`, DREGG), how many requests it creates before
  it stops, and the WebTransport bind address. The bridge adds no credential of its own to any request.
- A page that holds the token (it was given the link, or it is not the page you meant) can create up to
  `--max-requests` requests at up to `--max-seat-fee` each, for URLs on hosts that resolve to public
  addresses only, through a TCP seat address that does too (each name is resolved once and dialled at the
  addresses checked), with headers it supplies, and each response becomes public. It cannot read your files,
  use a credential it does not have, reach loopback, private or link-local addresses, change the keypair,
  program or RPC, or sign anything but the fixed steps of `ask`. Stopping the bridge ends the token.

**A seat in a browser tab, over WebTransport** (`--direct-bind ip:port`): the prover binds a UDP port there and
prints a registration (its address, a 16-byte ticket derived from the endpoint's secret, and the SHA-256 of the
endpoint's current and next certificate: 86 or 98 bytes, as hex); give it to the tab, and to nobody else. A
session must ask for the path `/pqtlsn/<the ticket, hex>`, so a stranger who finds the port gets no link; a
stranger who had the ticket would still not be the seat, whose link key the session's own ML-KEM-1024 / ML-DSA-87
link layer requires. The browser needs WebTransport with `serverCertificateHashes` (Chromium 100+, Firefox 125+,
Safari 26.4+). The certificates are self-signed ECDSA P-256, 13 days each, one per six-day epoch, derived from
the secret. If the prover is behind a NAT with a forwarded port, `--direct-public` is the address the tab reaches;
behind a home router that speaks PCP, NAT-PMP or UPnP, `--direct-map-ports` opens the port there while a job waits
for its tab and puts the router's public address in the registration.

## `pqtlsn-sol prover run`: serving pool requests

A pool request (mode B) is created by someone who cannot run a prover, such as a program asking by CPI. It
offers a prover fee, paid when the server's answer is opened (only when every query matched, if the requester
chose `PAY_ON_MATCH`). `prover run` first finishes the requests it committed (opens a released response, settles
once the program takes it, closes its buffers), then lists the program's open pool requests, keeps those it is
willing and able to serve, answers the one paying most as `ask` does, and commits it if no other prover committed
first, and repeats. Nothing reserves a request: a `Commit` that comes second fails with nothing moved, and the
prover closes that upload's buffer at once. What it owes survives a restart: at start it lists the program's
requests whose submitter is its key and finishes those as it does its own (a released response left unopened, a
buffer's rent, a bond awaiting settlement). A commitment its seat did not release by the release end it reopens
before the deadline (`Reopen`: its bond comes back, and under the authenticated engine the seat is struck from that
request), closes that attempt's buffer, and may answer the request again with another listed seat. It reads its own section of the profile:

```toml
[devnet.prover]
# The nine fee floors, in DREGG base units (1 DREGG = 1,000,000), here the stock ones; a key left out takes its
# stock floor (DESIGN.md §10, table "Stock floors").
min_fee = 69000000                            # a session
min_fee_per_kb = 4200000                      # added for each started KiB of the request's template
min_fee_per_request = 3900000                 # added for each request of a list after the first
min_fee_checked = 110000000                   # under the check, ChaCha20-Poly1305: the greater of this and min_fee
min_fee_per_response_record = 3300000         # under the check, each record the limit allows beyond 7
min_fee_per_response_kb = 7100000             # each started KiB beyond 25 KiB: traffic, upload and opening
min_fee_checked_aes128 = 88000000             # the same three for a request declaring AES-128-GCM
min_fee_per_response_record_aes128 = 89000
min_fee_per_response_kb_aes128 = 7100000
# max_bond: the largest bond it posts with a commitment (default: a stock seat's bond for the longest checked
# template, `profile::default_max_bond`)
servers  = ["api.kraken.com"]    # absent: any its seats serve
seats    = ["bb2"]               # names in [devnet.seats]; absent: every seat with a way to reach it
poll_s   = 10
```

`pqtlsn-sol prover run` loops until stopped (`--rounds N` stops after N, `--every-s` overrides `poll_s`) and exits
non-zero if any request it took failed. It does not wait out `poll_s` for new work: it subscribes to the program's
open pool requests on the RPC endpoint's websocket (`programSubscribe`, the same filters as its listing, at the
profile's commitment), and a request created or reopened starts its next round at once (at most one round a second,
however many open). The websocket is the one Solana's tools use: a validator on this host serves it on the port after
its RPC port (`--rpc-port 8899`, websockets on 8900), an `https://` endpoint at the same host, port and path
(`wss://`). The poll stays, for the chores and for whenever the websocket is not there: a websocket that is absent,
refuses the subscription or drops is said once (`no subscription to the program's open pool requests (...)`) and
tried again after 1 s, doubling to 60 s, while the rounds run every `poll_s`; when it is back, `subscribed to ...`.
So `poll_s` only bounds how soon a chore is done and how a websocket outage costs; the subscription carries what a
request waits for. A keeper waiting for the prover it named (`answer::awaited`) wakes the same way, on its request's
`accountSubscribe`, polling every 5 s while subscribed and every second while not. Receipts go to `$PQTLSN_SOL_HOME/<profile>/receipts/<request>.pqtlsn`.
Its ML-DSA-87 key is long-term, `$PQTLSN_SOL_HOME/<profile>/prover.seed`, and its pin is printed at start: give it
to seats that serve listed provers only (RUNNING_A_SEAT.md) and to a relay that serves a list (a relay otherwise
admits a prover by the request its Solana key may commit: "The relay", below).

**Sessions prepared ahead** (`[prover.warm]`). Most of a session does not depend on its request: the links, the base
OTs, the preprocessing (under the authenticated engine about 47 MB each way, about 36 s of a session from a home
uplink), the key share and the stages garbled ahead. `prover run` makes that part with each seat it dials over `tcp`
before any request exists and holds it, so a request it takes runs from its handshake. Its defaults:

```toml
[devnet.prover.warm]
sessions        = 1         # held per seat and per count of requests; 0: none
ttl_s           = 0         # the longest one is held; 0: the seat's own limit, less 30 s
max_mb          = 4096      # memory of the held and preparing sessions together (each its session's booking)
max_request_len = 768       # the longest request record a held session covers; a longer one runs cold
requests        = [1]       # the counts of requests it prepares for
group           = "hybrid"  # its key shares' group: hybrid (X25519MLKEM768), pure (MLKEM1024), mlkem768
suites          = ["aes128"]  # its sessions' suites, held in this order; add "chacha20" where seats hold two for you
```

With each seat the pool holds a later suite only while every earlier one is held, one preparation with a seat at a
time: a checked pool request declares AES-128-GCM wherever its server completes it, so that one comes first, and a
ChaCha20-Poly1305 request (a server without AES-128-GCM, or `--suite chacha20`) finds its session where the seat
holds two for this key. A held session books 1,389 MiB in either suite (768-byte records, `prepared_memory`), so
both together are 2,778 MiB of `max_mb`'s 4,096 here, and as much again at the seat. A stock seat holds one prepared
session per prover key (`per_key` 1): it refuses the second suite, which then rests (30 s doubling to ten minutes)
while the first is prepared again whenever a request takes it.

A seat prepares sessions only for prover keys it lists (`prover_accounts`, with this prover's pin) or against
its puzzle (RUNNING_A_SEAT.md, "Prepared sessions"). One that refuses is asked again after 30 s, doubled after each
refusal in a row up to ten minutes, and its requests run cold meanwhile; every change is a `warm:` line. A held
session is used only for a request that lists its seat (not struck from it), whose seat account names the link key
the session's far end proved at its hello, whose count of requests is its own, whose record fits its
`max_request_len`, and whose server completes a handshake in its group. Everything else its bind gives it: the
request account, the server, the template, the response check and the response limits. A session whose bind fails
(the seat refused it, or its link died while held) is over at both ends, and the request runs on a cold session
with the same seat. A held session keeps its whole session's memory, about 1.4 GiB under the authenticated engine
with the response check's material, which every prepared session holds since its request may demand the check.
Nothing of it is written to disk; a restart drops every one. The answer line says "a session prepared ahead" and its
JSON `"prepared": true`, with `session_s` counted from the bind.

Measured on 2026-12-12 (seconds; three runs each, in order). A local validator, the base program and one seat ran on
bb2 (Hetzner fsn1); the seat listed both provers' pins and held prepared sessions at its defaults (one per key, one
in all, 600 s). The WAN prover ran on a Mac on a home uplink, 113-157 ms from the seat, reaching the validator's RPC
through an SSH tunnel to bb2; the loopback prover ran on bb2. Requests ask `https://api.kraken.com/0/public/Time`;
a pool request is created on bb2 and timed from its creation landing to FULFILLED (the prover polls every second);
an `ask` is timed as a whole.

| | cold | prepared ahead |
|---|---|---|
| WAN pool request, `tags+close` | 70.5, 75.4, 92.8 | 17.1, 17.4, 18.8 |
| WAN pool request, unchecked | 46.1, 57.9, 71.1 | 10.2, 9.4, 9.9 |
| WAN `ask --check tags-close` | 97.7, 90.5, 102.1 | 82.4, 73.2, 82.6 |
| WAN `ask`, unchecked (prepared ahead before the rule above) | 50.7, 59.9, 44.7 | 63.7, 72.0, 61.5 |
| loopback pool request, `tags+close` | 6.8, 6.9, 6.6 | 2.4, 3.1, 1.9 |
| loopback `ask --check tags-close` | 9.5, 9.8, 8.8 | 8.9, 9.0, 9.7 |
| loopback `ask`, unchecked (as above) | 6.9, 6.8, 6.4 | 8.4, 8.5, 9.0 |

Over the WAN the preprocessing alone took 25-63 s of a cold session (45-59 s checked), and the response check 10-19 s
more; a warm checked pool session ran 15.0 s from its bind (bind 0.15, garble-request 1.0, handshake 1.3, application
keys 0.5, request 2.7, response check 7.1, release 2.1). A session took 43-110 s to prepare there, off the path; a seat
with one place for a prepared session refuses the next one ("busy") while the bound one runs, and the pool asks again
30 s later.

**What it serves.** An OPEN pool request before its deadline that names this prover or none, offers at least
`min_fee` (under the response check the greater of it and `min_fee_checked`) plus `min_fee_per_kb` for each started
kilobyte of its template and the terms for its requests and response limits beyond the default ones (7 records and
8 KiB) (`min_fee_per_request`, `min_fee_per_response_record`, `min_fee_per_response_kb`, and the check's terms
by the suite the request declares: `pqtlsn_sol_wire::fees`), accepts an engine one of its seats runs, asks a server in `servers` whose name resolves to public addresses
only (the requester chose it; the session then dials the addresses checked, never the name again), has a template
(read from its template buffer, DESIGN.md §2) that is exactly the plain GET of its URL, and lists a seat in `seats`. A request under the response check
(`CHECK`, DESIGN.md §5; the default for pool requests) is served only if its bond (its seat fee and the builders'
share on it) is at most `max_bond` (default: a stock seat's for the longest checked template). The session runs the check the request demands, the
prover commits only what its commit rule admits, and the `Commit` posts the bond from the keypair's associated
DREGG account; the bond comes back on every outcome but FAULTED, which only a commitment the check refused reaches.
The listing only says where to look: every request is read back (from the first RPC endpoint that answers, as every
read of `pqtlsn-sol` is) and checked against what the prover serves before it runs a session for it.

**What it exposes.** Without `[prover.direct]`, nothing: it dials out to the RPC endpoints, the seats (by TCP, or
to their relays) and the servers. With it, the endpoint below, whose admission bounds (`pqtlsn-transport`'s
`admission.rs`: handshakes, unclaimed links, four new connections a minute from one address) are what a
published registration costs.

### A seat in a browser tab: the pool prover's direct endpoint

A seat in a browser tab cannot be dialed; it dials its prover. A pool prover with a public address serves it with
nothing in the middle:

```toml
[devnet.prover.direct]
bind   = "0.0.0.0:47930"             # the UDP port tabs dial (WebTransport)
public = "203.0.113.7:47930"         # if tabs reach another address (a forwarded port)
wait_s = 90                          # how long it waits for the tab of a request it takes up
# secret = "~/.config/pqtlsn-sol/devnet/prover-direct.secret"   # the default; kept, the registration stays
# map_ports = true                  # behind a home router: open the ports there (instead of `public`)
# wss = { bind = "0.0.0.0:47931", fullchain = "...", privkey = "...", origins = [] }   # for tabs without UDP
# wss = { bind = "127.0.0.1:47931", behind_proxy = true, url = "wss://prover.example.org", client_header = "x-forwarded-for" }
```

With `wss`, what a tab is handed is a link, not the bare registration: `direct=<registration>&wss=<URL>` (the
URL ends with `/pqtlsn/<the ticket>`), in the order the tab tries them; the registration file, `prover
registration` and the escrow page carry it whole.

`prover run` binds it at start and keeps it open, prints its registration and writes it to
`$PQTLSN_SOL_HOME/<profile>/prover-direct/registration.hex`, rewritten when its certificate hashes turn (every six
days). `pqtlsn-sol prover registration --epochs 15 [--json]` prints the registrations of the coming epochs from the
kept secret without binding anything, for a page that carries them (the escrow page's `proverDirect`). Publish
it: its ticket admits a link, not a session, since the session runs only with the link whose far end proves the
seat account's link key.

It serves through the endpoint a pool request that **lists this prover** (`--prover`) and lists no seat the
profile has an entry for: the tab's holder was given this prover's registration, and the first seat the request
lists is the one it waits for. It waits `wait_s` for the link whose far end proves that seat's key; a link from
another tab, or from anyone holding the registration, is refused at its hello and it waits on. A request open to
any prover is not served through a tab (no tab dials a prover a request does not list).

The requester: `pqtlsn-sol request create <URL> --pool --seat <the tab's seat account> --prover <the pool
prover> --prover-fee <DREGG>` (or the escrow page's "A seat in a browser tab, served by a pool prover"). The tab's
holder pastes the link into the seat page (`?chain=1`: the registration box, or the fragment
`#direct=<registration>`, with `&wss=<URL>` when the prover has a wss listener) and presses Serve. Given a
prover's link alone the tab serves whenever an OPEN request lists its seat (not struck from it, under an engine the
tab runs), looking every 16 s from its own RPC endpoints and dialing again while the prover is busy with another
seat or not yet waiting, until a session released; a fragment with `relay=` is one session at once.

**Pricing.** A session costs the prover CPU and memory (see Costs, above), its
transactions, and the buffer's rent until it is closed (returned); the response check adds to a session what
DESIGN.md §5 measures, and each kilobyte of request about a sixth of a session. A session another prover beats to
the `Commit` is unpaid. The floors left out of `[prover]` are the stock ones (the example above; DESIGN.md §10, table "Stock floors": the
owner's session and template floors, above what the cost model there gives, and the model's other terms), which are
also the prover fee `request create --pool` offers by default. Setting a ChaCha20-Poly1305 check term without its
`_aes128` twin leaves AES-128-GCM requests at the stock floor (`pqtlsn-sol status`: `floors_one_suite`). Zero in all
nine serves any fee.
Settlement pays the prover fee into the keypair's associated DREGG token account.

**Keys and backups.** The prover holds two long-term keys: its Solana keypair (the profile's: it commits, pays
fees and rent, and is paid) and its ML-DSA-87 seed (`prover.seed`, which seats and relays may list). Back them
up offline. Nothing in the prover is a one-time key and it keeps no journal whose
rollback is dangerous: a session's pad, key share and records live in its working directory only until the
request is closed, and a lost working directory costs that one request (it expires; its escrow returns to the
requester). Keep the working directory on a disk that is not shared with other users: until `Commit` it holds
the pad, and in mode A the request's private bytes are only ever in the process.

## No public address, no relay

A tab dials its prover; it needs a way in. Before a relay, two need nobody in the middle.

**Your own proxy or tunnel** (a VPS with Caddy or nginx and a name, or cloudflared, ngrok, a Tailscale Funnel): the
prover's wss listener speaks plain WebSocket on a loopback port, the proxy terminates TLS for its name and forwards
WebSocket upgrades there with the path unchanged, and the tab dials `wss://<the name>[/prefix]/pqtlsn/<ticket>`.

```sh
pqtlsn notarize <URL> --notary-webtransport 127.0.0.1:47930 --notary-wss 127.0.0.1:47931 \
    --wss-behind-proxy --wss-url wss://prover.example.org --wss-client-header x-forwarded-for --pin <seat>
# Caddy:  prover.example.org { reverse_proxy /pqtlsn/* 127.0.0.1:47931 }
# cloudflared:  cloudflared tunnel --url http://127.0.0.1:47931   (its client header: cf-connecting-ip)
```

It prints the seat's page fragment, `#wss=<URL>&direct=<registration>` (wss first: a tunnel carries TCP only);
`--registration-out` writes the same. In a sol profile: `[<profile>.prover.direct.wss]` with `behind_proxy = true`,
`url` and `client_header`, `bind` on loopback. The listener refuses to bind anything but a loopback address.
Every connection then comes from the proxy, so the admission bounds count each browser by the address the proxy
reports in `--wss-client-header` (the last element of it: the one the proxy wrote, not one the browser sent), and
only after the request asked for the ticket's path from an allowed origin; a stranger without the ticket spends no
browser's rate. Name a header your proxy sets on every request: one it passes through untouched lets a browser
choose its own address, which spreads it over many sources' bounds but never past the bounds counted over all
sources (32 handshakes, 4 unclaimed links). Without a header, all browsers share one source's bounds: one
unclaimed link and four new ones a minute, enough for one seat. The proxy carries the sealed link and can delay or
cut it, as a relay can; it cannot read it or answer as the seat.

**Your router's own mapping** (`pqtlsn notarize --map-ports`, `prover bridge --direct-map-ports`,
`[prover.direct] map_ports = true`): the prover asks the default gateway for a mapping of its WebTransport UDP port
(and the wss TCP port, when the tab dials it at its IP address) by PCP, then NAT-PMP, then UPnP-IGD, puts the
router's public address in the registration, renews the mapping at half its lifetime and removes it at exit. A
router whose own public side is a carrier-grade or a second NAT's address (100.64.0.0/10, a private address) gives
a mapping no tab can reach: it is removed at once and the prover says so. A UPnP device is followed only at the
address that answered the search, on this host's own network. This fails behind carrier-grade NAT (most cellular
networks) and on managed networks; then use a tunnel, or a relay.

A seat entry with `relay` and `relay_map_ports = true` (off unless set: the router is opened only on its
operator's word) tries this first, every session: the prover binds a UDP port of its own (fixed by a secret kept beside the pairing, `relay-<name>/direct.secret`, so the
fragment stays the same while the router's address does), asks the router to map it, and if it can, writes the
fragment `#prover_direct=<its registration>&direct=<the relay's registration>&relay=<pairing>`. The tab tries the
prover's endpoint, then the relay; the prover takes whichever link proves the seat's key first and closes its
other way in. A router that maps nothing costs a few seconds and leaves the relay alone, and its fragment as
before.

## The relay

A relay is needed for one pairing only: a seat in a browser tab and a prover with no public address (behind a
home router, no forwarded port). Every other pairing runs with nothing in the middle, and for public data even
that pairing needs none: a pool prover with a public address serves the tab
([above](#a-seat-in-a-browser-tab-the-pool-provers-direct-endpoint)). The relay is for proving a private
credential yourself. The tab dials the relay
(WebTransport, or `wss://` where UDP is blocked), the prover dials the relay out over TCP, and the relay splices
the two, carrying the session's link unread: that link is sealed end to end between seat and prover (ML-KEM-1024,
then the prover's signed hello), and every seat refuses an unsealed one. The relay sees the fragment's ticket, so
it could open the tab's side itself; the prover runs only with the seat's link key (read from the seat account, or
`pqtlsn notarize --pin` off the chain path), so such a link is refused at its hello and the prover dials the relay
again for its seat. A relay can delay or drop a session, but not read it, alter it, or answer in the seat's place.
Under the asymmetric engine a cut after `Commit` leaves the request unreleased (EXPIRED_UNRELEASED, nobody logged);
under the authenticated engine the seat releases alone.

**Who a relay serves.** Anyone, with nobody enrolled: a prover is admitted by proving, over the relay's fresh
challenge, that its Solana key may commit an OPEN request of the program before the request's deadline (the
requester of a self request; for a pool request a prover it lists, one after the first once the first's window
has passed, or anyone if it lists none), with at least the relay's
`--min-fees` of prover and seat fee escrowed. The relay reads the request account from its own RPC endpoints, and
reads it again every 15 seconds while the session runs: the session is cut when the request closes or another key
commits it. An operator who wants a closed circle gives `--provers FILE` instead (the provers' ML-DSA-87 pins,
reading no chain); `pqtlsn relay`, the notary's own, has only that form.

**Running one.** Standalone, or as a flag on a daemon that already runs:

```sh
pqtlsn-sol relay --listen 0.0.0.0:47970                      # UDP 47970 for tabs, TCP 47970 for provers
pqtlsn-sol prover run --relay 0.0.0.0:47970                  # beside a pool prover
pqtlsn-sol seat run <name> --relay 0.0.0.0:47970             # beside a seat daemon
pqtlsn relay --webtransport 0.0.0.0:47970 --provers-listen 0.0.0.0:47972 --secret relay.secret --provers provers
```

The secret and the registration (`registration.hex`, rewritten when the WebTransport certificate hashes turn,
every six days) are kept in `$PQTLSN_SOL_HOME/<profile>/relay/`. Give provers the address and the registration
(`--public` / `--relay-public` if the relay is behind a forwarded or 1:1-NATed address). `pqtlsn-sol relay --wss
ip:port --wss-cert ... --wss-key ...` adds the `wss://` listener for tabs whose network blocks UDP (a WebPKI
certificate for the relay's IP address, re-read when its files change), or `--wss 127.0.0.1:port
--wss-behind-proxy --wss-url wss://<name>` behind a web server the relay's host already runs; the registration file
then holds the relay's link, `direct=<registration>&wss=<URL>`, and provers pass it on as they pass the
registration. The
relay logs one JSON line per splice: session, prover key, request, bytes each way, how it ended, egress spent today.

A relay beside a daemon does not carry what its host serves itself, and refuses it with its own code ("the relay's
operator also serves this request"): beside `seat run`, a request that also lists that seat (cutting the tab's
link would send the prover to the next listed seat, the daemon's own); beside `prover run`, a request that prover
could commit, for any other key (it would be stalling a rival). An attested seat runs in a seat image and starts
no relay.

**Bounds.** The relay is built to run for strangers on the smallest cloud machine (Google's e2-micro: 1 GB of
RAM, a shared core). Every way to make it hold memory, a socket, a thread, CPU or egress is bounded
(`pqtlsn_transport::relay::Limits`; the defaults below, and the flags `--relay-sessions`, `--relay-waiting`,
`--relay-session-cap-mib`, `--relay-egress-gib-per-day`), and each bound has a test with a hostile peer
(`crates/pqtlsn-transport/src/relay.rs` and `tests/relay.rs`; `sol/client/src/relay.rs` and
`sol/client/tests/relay_vouched.rs`):

| a peer that | is bounded by (default) | test |
|---|---|---|
| opens TCP connections and says nothing | prover side: 32 in their hello at once, 2 per address, closed at the 10 s hello deadline; one past the bound gets its refusal byte at once | `silent_prover_connections_are_bounded_and_dropped_at_the_hello_deadline` |
| reconnects fast | 12 new connections per address a minute on each side, refused before a thread is spent | `a_reconnect_storm_from_one_address_is_refused_by_rate` |
| drips its hello a byte at a time | one absolute hello deadline (10 s), not a timeout per read | `a_slow_drip_hello_ends_at_the_hello_deadline` |
| opens a QUIC or TLS handshake and stalls | the browser side's admission: 32 handshakes at once, 10 s each, a stateless Retry first for QUIC | the endpoints' own, `tests/webtransport.rs`, `tests/wss.rs` |
| is a half that never pairs | 30 s to pair; 32 waiting at once on each side, the next refused "full" | `unpaired_halves_are_bounded_and_dropped_at_the_pairing_timeout` |
| holds many halves from one address | 4 per address (an IPv4 address or an IPv6 /64) on each side, waiting or spliced | `one_address_holds_at_most_per_source_halves` |
| runs many sessions for one key or one request | 2 per prover key, 1 per request at a time | `one_key_and_one_voucher_hold_at_most_their_halves` |
| proves a key nothing vouches for, or forges the proof | refused before pairing, with its reason | `the_checks_refusal_reaches_the_prover`, `the_key_that_may_commit_an_open_funded_request_is_admitted`, `a_prover_whose_key_may_commit_an_open_request_is_spliced_and_others_are_not` |
| keeps a session after its request closed or another key committed it | the check asked again every 15 s; the splice cut | `a_voucher_that_closes_cuts_the_session_and_a_replayed_ticket_pairs_with_nothing`, `a_closed_voucher_or_a_wrong_proof_is_refused_and_a_closing_one_cuts`, `a_session_holds_while_its_request_is_open_or_committed_by_its_key` |
| replays a ticket | a second browser for a running session is refused "busy"; after it, the ticket pairs only with a prover the check admits now | `a_voucher_that_closes_cuts_the_session_and_a_replayed_ticket_pairs_with_nothing` |
| starts many sessions | 32 spliced at once | `at_most_sessions_splices_run_at_once` |
| moves a huge session | 256 MiB a session, both ways summed (the largest measured, an authenticated pool session with the response check through a relay, moved 167.8 MB on 2026-12-11) | `the_session_cap_ends_a_splice`, `the_session_cap_ends_a_splice_over_wss` |
| holds a session open, slowly or silently | 20 minutes from the splice; 15 minutes with no byte either way; 10 s for the other direction once one side has closed (a release phase can sit quiet while the seat waits for the commitment and its window, about 14 minutes at most) | `a_held_session_ends_at_its_deadline_and_a_quiet_one_at_idle` |
| sends faster than the other end reads | held, not buffered: each direction of a splice is one thread with one 64 KiB buffer; a browser link holds 256 KiB each way and QUIC windows of 2 MiB (wss: 256 KiB unsent), and a full one stops reading so QUIC's or TCP's flow control holds the sender; a prover socket's kernel buffers are asked at 256 KiB | `a_flood_is_held_by_flow_control_not_buffered_or_cut`, `a_flooding_browser_is_held_within_the_relays_buffers` (WebTransport and wss) |
| sends while the other end sends | the two directions never wait on each other | `a_splice_does_not_wedge_when_both_ends_send_at_once` |
| uses up the day's traffic | 4 GiB of egress a UTC day: each splice reserves its whole cap when it starts and returns what it did not use, so the day never passes the budget (and at most 16 sessions run at once while it lasts); past it, new sessions are refused "egress budget for today is spent" until midnight UTC | `the_egress_budget_reserves_each_cap_and_spends_what_moved` |
| relays for a tab seat while its host's seat is also listed, or for a rival pool prover | refused, "the relay's operator also serves this request" | `a_relay_does_not_carry_what_its_host_serves` |

**Worst case on an e2-micro.** Memory (`Limits::memory_bound`, checked by
`the_default_bounds_fit_a_one_gigabyte_machine`): 32 spliced sessions at 5.6 MiB each (a browser link's queues and
QUIC windows, 4.5 MiB; a prover socket's kernel buffers, 1 MiB as Linux doubles them; two splice buffers), 180 MiB;
32 browser links not yet spliced at 2.25 MiB each (what one can send before the relay reads past its hello), 72 MiB,
and 32 in their handshake at about 64 KiB, 2 MiB; 64 prover sockets in their hello or waiting at 1 MiB, 64 MiB:
**318 MiB**, plus about 300 threads' touched stacks (under 20 MiB) and the process itself (9.7 MB resident idle,
measured). That leaves the e2-micro's 1 GB room for the system. Egress: at most **4 GiB a day** by default, about
$0.37 to $0.52 a day at internet egress list prices of $0.085 to $0.12 a GB (prices not re-checked today); an
asymmetric session moves about 21 MB and an authenticated one 85 MB, so a day carries about 190 or 47 of them.
Ingress is not billed. CPU is bounded by the same rates: per connection a QUIC or TLS handshake (one ECDSA
signature), a prover's proof check (one Ed25519 verification and two RPC reads, or one ML-DSA-87 verification),
then AES-GCM or ChaCha20 both ways on what is carried.

What a relay still allows: someone with many addresses and many OPEN requests can fill its 32 sessions with quiet
ones and deny the relay to others until their deadlines; each such session costs them an OPEN request (its rent,
returned at close) and every four an address. A relay operator can refuse anyone, and sees both IP addresses, the
prover's key, the request, and the session's byte counts and timing.

**Proving through one.** A seat entry with `relay = "relay.example.org:47970"` and `relay_registration =
"registration.hex"` (above) is reached that way by `ask` and `prover run`: the prover draws a session id and a
ticket and writes the page fragment `#direct=<relay registration>[&wss=<relay URL>]&relay=<session id><ticket>` to
`$PQTLSN_SOL_HOME/<profile>/relay-<name>/fragment`, keeps the pairing beside it so the tab's fragment stays the
same for every session (until the relay's registration turns), and waits for the tab, proving to the relay that
its key may commit the request. The fragment is a secret for that tab: the relay pairs a browser with this prover
only when the browser's ticket hashes to the prover's tag, so a stranger who knows the relay cannot take the tab's
place. A refusal worth waiting on (no tab yet, busy, full, rate-limited) is dialed again after a pause; any other
ends the attempt with the relay's reason. Off the chain, `pqtlsn notarize --notary-relay ...
--notary-relay-registration ... --prover-key ... --pin <the seat's key>` does the same with an operator's relay and
reads no chain (`--notary-relay-pairing FILE` keeps the pairing, `--fragment-out` writes the fragment).

A relay is not paid by the protocol: the chain cannot see that relaying happened, and a session costs it cents.
