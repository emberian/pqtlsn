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
seat entry's `min_fee`, or under the response check the greater of it and `min_fee_checked`; with several seats,
the highest). `--request <it>` answers a self request of the profile's key that an earlier `ask`
created and did not answer. `--check none|tags|tags-close` sets the response check (DESIGN.md §5); a self request
has none unless asked. `--spki` pins the server's key (default: the key it presents now). Progress, and every transaction it
lands, go to standard error; `--json` prints one object (request, state, value, receipt). The off-chain receipt is
kept in `$PQTLSN_SOL_HOME/<profile>/receipts/<request>.pqtlsn`.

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
[devnet.seats.bb2]
account = "HvosLijbBrwdefgDkuRjt6cMLjzRKEEyNHBaSG1tzbaX"
tcp     = "2.31.77.40:47910"                       # a seat daemon (`pqtlsn-sol seat run`)

[devnet.seats.tab]
account = "<the tab's seat account>"
relay   = "relay.example.org:47972"                # a seat in a browser tab, through someone's relay
relay_registration = "relay.hex"                   # the relay's registration (`pqtlsn relay --registration-out`)
```

- `tcp = "host:port"`: a seat daemon. The prover dials it.
- `relay` with `relay_registration`: a seat in a browser tab reaches this prover through someone else's relay,
  and this prover needs no public address ([The relay](#the-relay), below). `ask` writes the page fragment the
  tab needs to `$PQTLSN_SOL_HOME/<profile>/relay-<name>/fragment`. `relay_wait_s` (default 120) bounds how
  long the prover waits there for the seat to prove its key: a far end with another key is refused at its hello
  and the prover waits on for the named seat, so a request naming a seat that never comes ends after it.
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
| WebTransport | `prover bridge --direct-bind` | that UDP port |
| relay (`pqtlsn relay`, someone else's) | the seat's `relay` | nothing inbound: an outbound TCP connection to the relay |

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
the secret. If the prover is behind a NAT with a forwarded port, `--direct-public` is the address the tab reaches.

## `pqtlsn-sol prover run`: serving pool requests

A pool request (mode B) is created by someone who cannot run a prover, such as a program asking by CPI. It
offers a prover fee, paid when the server's answer is opened (only when every query matched, if the requester
chose `PAY_ON_MATCH`). `prover run` first finishes the requests it committed (opens a released response, settles
once the program takes it, closes its buffers), then lists the program's open pool requests, keeps those it is
willing and able to serve, answers the one paying most as `ask` does, and commits it if no other prover committed
first, and repeats. Nothing reserves a request: a `Commit` that comes second fails with nothing moved, and the
prover closes that upload's buffer at once. What it owes survives a restart: at start it lists the program's
requests whose submitter is its key and finishes those as it does its own (a released response left unopened, a
buffer's rent, a bond awaiting settlement). It reads its own section of the profile:

```toml
[devnet.prover]
min_fee         = 1000000000     # DREGG base units: the least prover fee it serves for
min_fee_checked = 3000000000     # under the response check, the greater of this and min_fee
max_bond        = 1500000000     # the largest bond it posts with a commitment (default 1,500 DREGG)
servers  = ["api.kraken.com"]    # absent: any its seats serve
seats    = ["bb2"]               # names in [devnet.seats]; absent: every seat with a way to reach it
poll_s   = 10
```

`pqtlsn-sol prover run` loops until stopped (`--rounds N` stops after N, `--every-s` overrides `poll_s`) and exits
non-zero if any request it took failed. Receipts go to `$PQTLSN_SOL_HOME/<profile>/receipts/<request>.pqtlsn`.
Its ML-DSA-87 key is long-term, `$PQTLSN_SOL_HOME/<profile>/prover.seed`, and its pin is printed at start: give it
to seats that serve listed provers only (RUNNING_A_SEAT.md) and to the relays you use.

**What it serves.** An OPEN pool request before its deadline that names this prover or none, offers at least
`min_fee` (under the response check the greater of it and `min_fee_checked`), asks a server in `servers` whose name resolves to public addresses
only (the requester chose it; the session then dials the addresses checked, never the name again), has a template
that is exactly the plain GET of its URL, and lists a seat in `seats`. A request under the response check
(`CHECK`, DESIGN.md §5; the default for pool requests) is served only if its bond (its seat fee and the builders'
share on it) is at most `max_bond` (default 1,500 DREGG). The session runs the check the request demands, the
prover commits only what its commit rule admits, and the `Commit` posts the bond from the keypair's associated
DREGG account; the bond comes back on every outcome but FAULTED, which only a commitment the check refused reaches.
The listing only says where to look: every request is read back (from the first RPC endpoint that answers, as every
read of `pqtlsn-sol` is) and checked against what the prover serves before it runs a session for it.

**What it exposes.** Nothing: it dials out to the RPC endpoints, the seats (by TCP, or to their relays) and the
servers. Nothing listens, so strangers never see the pre-session pool of `pqtlsn-transport`.

**Pricing.** A session costs the prover CPU and memory (see Costs, above), its
transactions, and the buffer's rent until it is closed (returned); the response check adds to a session what
DESIGN.md §5 measures. A session another prover beats to the `Commit` is unpaid. Set `min_fee` and
`min_fee_checked` above that.
Settlement pays the prover fee into the keypair's associated DREGG token account.

**Keys and backups.** The prover holds two long-term keys: its Solana keypair (the profile's: it commits, pays
fees and rent, and is paid) and its ML-DSA-87 seed (`prover.seed`, which seats and relays may list). Back them
up offline. Nothing in the prover is a one-time key and it keeps no journal whose
rollback is dangerous: a session's pad, key share and records live in its working directory only until the
request is closed, and a lost working directory costs that one request (it expires; its escrow returns to the
requester). Keep the working directory on a disk that is not shared with other users: until `Commit` it holds
the pad, and in mode A the request's private bytes are only ever in the process.

## The relay

A prover without a public address (behind a home router, no forwarded port) reaches a browser seat through a
relay: `pqtlsn relay`, run by someone with a public address. The tab dials the relay (WebTransport, or `wss://`
where UDP is blocked), the prover dials the relay out over TCP, and the relay splices the two, carrying the
session's link unread: that link is sealed end to end between seat and prover (ML-KEM-1024, then the prover's
signed hello), and every seat refuses an unsealed one. The relay sees the fragment's ticket, so it could open
the tab's side itself; the prover runs only with the seat's link key (read from the seat account, or
`pqtlsn notarize --pin` off the chain path), so such a link is refused at its hello and the prover dials the relay again
for its seat. A relay can delay or drop a session, but not read it, alter it, or answer in the seat's place.
The relay reads no chain; it serves the provers its operator lists.

**Running a relay.**

```sh
pqtlsn relay --webtransport 0.0.0.0:47970 --secret /var/lib/pqtlsn-relay/relay.secret \
    --registration-out /var/lib/pqtlsn-relay/registration.hex \
    --provers-listen 0.0.0.0:47972 --provers /etc/pqtlsn-relay/provers
```

`--provers` lists one SHA3-256 (hex) of a prover's ML-DSA-87 public key per line: the pin `pqtlsn-sol prover run`
prints at start (or the `pin` of `pqtlsn notary key --seed-file FILE` for `pqtlsn notarize --prover-key FILE`). A prover proves its key over the relay's fresh
challenge and the session id before it is paired; any other connection is refused. The relay needs the UDP port
and the TCP port reachable (`--public` if it is behind a forwarded or 1:1-NATed address). The registration
(`--registration-out`, logged too) is public within the relay's circle: its provers pass it to their seats. Its
certificate hashes turn every six days and the relay rewrites the file when they do; `--secret` keeps the
ticket the same across restarts. `--wss ip:port` with `--wss-cert` and `--wss-key` adds the `wss://` listener
for tabs whose network blocks UDP (a WebPKI certificate for the relay's IP address,
re-read when its files change; the tab's page carries `?wss=<port>`). Bounds: 256 MiB per session (both ways;
`--session-cap-mib`), 30 s for a half to meet its counterpart, the admission bounds of a prover's own endpoint
on both sides. The relay logs one JSON line per splice (session, bytes each way, how it ended).

**Proving through one.** A seat entry with `relay = "relay.example.org:47972"` and `relay_registration =
"registration.hex"` (above) is reached that way by `ask` and `prover run`: the prover draws a session id and a
ticket and writes the page fragment `#direct=<relay registration>&relay=<session id><ticket>` to
`$PQTLSN_SOL_HOME/<profile>/relay-<name>/fragment`, keeps the pairing beside it so the tab's fragment stays the
same for every session (until the relay's registration turns), and waits for the tab. The fragment is a secret
for that tab: the relay pairs a browser with this prover only when the browser's ticket hashes to the prover's
tag, so a stranger who knows the relay cannot take the tab's place. Off the chain, `pqtlsn notarize --notary-relay
... --notary-relay-registration ... --prover-key ... --pin <the seat's key>` does the same and reads no chain
(`--notary-relay-pairing FILE` keeps the pairing, `--fragment-out` writes the fragment).

What a relay does not do: it is not paid (its operator serves the provers it lists for its own reasons), and
it does not check a sol-pqtlsn request (the request names no relay).
