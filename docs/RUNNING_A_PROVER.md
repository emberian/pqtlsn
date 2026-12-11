# Running a prover

This page is about sol-pqtlsn, a separate project of Solana programs built on the pqtlsn notary (the two share a
repository for convenience; the notary has nothing to do with Solana): a prover here answers a
request account on-chain. Notarizing an exchange off-chain, with no chain involved, is `pqtlsn notarize-2pc`
or `pqtlsn notarize-quorum` (README).

A browser cannot be the prover: the prover holds the TCP connection to the server and the private bytes of
the request, and runs the heavy half of the computation. It is two programs, `pqtlsn` and `pqtlsn-sol`
(the Solana client), built from source ([`BUILDING.md`](BUILDING.md); no release has been cut yet,
[`RELEASES.md`](RELEASES.md)); keep them in one directory, as
`pqtlsn` runs `pqtlsn-sol` from beside itself.

There are three ways to run one:

| Who | Command | Mode |
|---|---|---|
| a person asking their own question | `pqtlsn prove` | A (`MODE_SELF`): the requester is the prover |
| the same person, from the web page | `pqtlsn bridge` | A, driven by the page |
| an operator serving pool requests | `pqtlsn prover-daemon` | B (`MODE_POOL`): public data, for a fee |

## Which cluster

`--cluster devnet` fills in devnet's public endpoint, program, mint and builders' wallet (the demo deployment,
`sol/DEVNET.md`). `--cluster mainnet` does the same once sol-pqtlsn is deployed there (not yet: until then it asks
for `--program`), except the endpoint: name your own with `--rpc` (the client picks no provider for you; Solana's
public mainnet endpoint rate-limits). Every command, `pqtlsn-sol`'s too, asks its endpoint for the cluster's genesis
hash before it sends anything, and on mainnet refuses unless you pass `--mainnet-public-and-upgradeable`: sol-pqtlsn
there is experimental and upgradeable by its author (`9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB`), and every
response a request opens is public, on-chain, for good. (`pqtlsn bridge` takes the same flag; a prover daemon's
config, `"mainnet_public_and_upgradeable": true`.) On a busy mainnet, `--priority-fee <micro-lamports per
compute unit>` (`pqtlsn prove` passes it to every `pqtlsn-sol` it runs) pays for its transactions to land; a
transaction whose answer was lost is resent and decided by the chain, not reported failed. Rent and fees on
mainnet: `sol/DEPLOY.md` ("Mainnet").

## `pqtlsn prove`

```sh
pqtlsn prove --rpc https://rpc.example.org --program <program id> --keypair me.json \
  --url https://api.kraken.com/0/public/Time --pointer /result/unixtime --type number \
  --seat <seat account> --token <my DREGG token account> --seat-tcp seat.example.org:47910 \
  --response-is-public
```

It creates the request (`--request <address>` answers one already created), runs the session with the seat,
writes the response's records to the chain and seals them, waits for the seat's release, opens the response
on-chain, prints the answer as JSON on standard output, then settles (the seat is paid; with no `--seat-token`
the seat owner's associated token account) and closes the buffer and, for a request it created, the request,
which returns their rent. A request that may not settle yet (released but unopened, committed but unreleased)
is reported with `settles_after_slot`: settle it then with `pqtlsn-sol settle --request`, or leave it to a
prover daemon or the seat's daemon. Nobody else is paid to. `--no-settle` stops after the answer. Progress, and every transaction `pqtlsn-sol` lands, go to standard error.
The session's files and the off-chain receipt are kept in `--work` (default `pqtlsn-prove-<request>`).

**The response becomes public.** When the seat releases, the key and every ciphertext byte are on-chain:
anyone can read the whole HTTP response. `--response-is-public` is required to create a request for that
reason. Private request headers (`--header "Authorization: Bearer ..." --redact-header Authorization`) stay
private: the seat never sees them and the request's template on-chain has a hole in their place. What the
server sends back does not.

**Reaching the seat.** Nothing on-chain carries a network address; the seat's operator tells you where it is.
What is on-chain is who the seat is: the seat account your request names holds the hash of the seat's ML-DSA-87
link key. The prover reads it before it dials or listens, says so on standard error, and ends the session at
the hello if the far end presents any other key, before it has signed or sent anything of the session. So every
way below of reaching the seat is only a carrier: whoever runs the network, the relay, or the machine a seat
lives on cannot answer in the seat's place. Your RPC endpoints are what you trust for that account (give
several: they must agree).
- `--seat-tcp host:port`: a seat daemon (`pqtlsn notary-daemon`).
- `--seat-direct ip:port`: a seat in a browser tab dials this prover over WebRTC Direct. The prover binds a
  UDP port there and prints a registration (its address, its DTLS certificate's hash and a 16-byte ticket
  derived from the certificate's key: 54 or 66 bytes, as hex); give it to the tab, and to nobody else. The
  prover answers only a browser whose ICE ufrag carries the ticket, so a stranger who finds the port gets no
  data channel; a stranger who had the ticket would still not be the seat, whose link key the session's own
  ML-KEM-1024 / ML-DSA-87 link layer requires. `--seat-direct-cert FILE` keeps the certificate, so the registration (ticket
  included) stays the same across runs; without it each run has a fresh one. If the prover is behind a NAT
  with a forwarded port, `--seat-direct-public` is the address the tab reaches.
- `--seat-webtransport ip:port` (beside `--seat-direct`): a WebTransport (HTTP/3) endpoint on a second UDP
  port, with the same ticket. The registration grows to 120 or 132 bytes: it also names that port and the
  SHA-256 of the endpoint's current and next certificate. A browser with WebTransport and
  `serverCertificateHashes` (Chromium 100+, Firefox 125+, Safari 26.4+) dials it, any other WebRTC Direct.
  Use it for the authenticated engine: the seat uploads 30 to 50 MB, which a browser's WebRTC stack sends
  far slower than its QUIC stack (Chromium tab to a prover in Falkenstein, authenticated session: TCP 29 s,
  WebTransport 39 s, WebRTC Direct missed its phase deadline). The certificates are self-signed ECDSA P-256,
  13 days each, one per six-day epoch, derived from `--seat-direct-cert`'s key, so nothing is stored and a
  registration handed out at any moment stays good for at least six days; hand the seat a fresh one after
  that. Behind a NAT, forward the same port number (`--seat-direct-public`'s address is used with this
  port).
- `--seat-wss ip:port` with `--seat-wss-cert fullchain.pem --seat-wss-key privkey.pem` (beside
  `--seat-direct`): a `wss://` listener for a tab whose network blocks UDP. The tab opens the seat page with
  `?chain=1&wss=<port>` and is given the registration as always; it dials
  `wss://<the registration's address>:<port>/pqtlsn/<the ticket, hex>` (with `transport=wss`, only that;
  otherwise after WebRTC Direct fails). The listener opens a link only for that path, so the ticket admits here
  as it does at the UDP endpoints, and it travels inside TLS. Browsers accept only a WebPKI certificate here:
  one for the prover's IP address (Let's Encrypt's six-day `shortlived` profile,
  `crates/pqtlsn-transport/src/wss.rs` says how). `--seat-wss-origin` (repeatable) limits which pages may dial
  it; with it, a request that carries no `Origin` (no page's) is refused too.

A link that opens on any of these is not yet the seat. Each runs its hello and sealed link on its own; the
first whose far end proves the seat's link key is the session, and one that presents another key, refuses,
stays silent or fails the seal is logged (`a link was not the seat's ...; waiting on`) while the prover goes on
waiting until `--seat-direct-wait`. So whoever holds a ticket and is not the seat (another seat's operator, an
observer of a WebRTC Direct ticket, which crosses the network in the clear in STUN) cannot end an attempt by
opening a link first; with the bounded admission all of these share, many such links from many sources can
still delay one.

**Ports.**

| transport | flag | the prover needs, reachable from the tab |
|---|---|---|
| TCP seat daemon | `--seat-tcp` | nothing inbound (it dials out) |
| WebRTC Direct | `--seat-direct` | that UDP port |
| WebTransport | `--seat-webtransport` | that UDP port too (a second one) |
| `wss://` | `--seat-wss` | that TCP port (443 passes most filters), and TCP 80 or the same port for the certificate's ACME validation |
| relay (`pqtlsn relay`, someone else's) | `--seat-relay` | nothing inbound: an outbound TCP connection to the relay |

Every prover also dials out: TCP 443 to the server it notarizes, the RPC endpoints.

**Costs:** the seat fee you offer, the request's transactions, and its rent, returned at close (recorded runs:
[`sol/DEVNET.md`](../sol/DEVNET.md); local ones: [`BUILDING.md`](BUILDING.md)). Memory: measured peaks: 1.39 GB for prover and notary together in one process under the authenticated engine (README, "Live servers"), 0.56 to 0.66 GB for the prover alone under the asymmetric engine (`docs/BUILDING.md`, "Tails").

## `pqtlsn bridge`: the page drives this machine's prover

```sh
pqtlsn bridge --rpc https://rpc.example.org --program <id> --keypair me.json --token <DREGG account> \
  --max-seat-fee 300000000 --max-requests 5 [--direct-bind 0.0.0.0:47920]
```

It prints a link to the page, <https://emberian.github.io/pqtlsn/sol/prove/> (`seat/prove/`; `--page` names
another copy, such as one you serve yourself from the commit you checked, `docs/PAGE.md`), with the bridge's
address and a fresh token in its fragment (`#bridge=127.0.0.1:<port>&token=<hex>`; a fragment is never sent
to any server, and the page takes it off the address bar once read). Open that link; the page shows what the
bridge is fixed to, starts one job at a time on this machine and shows its log and result. For a seat in a
browser tab (`--direct-bind`), the job's registration is shown with a link to the seat page carrying it. The
page sends nothing to a bridge that is not at a loopback address. The full statement of what a page can and cannot
make the bridge do is at the top of `crates/pqtlsn-cli/src/bridge.rs`. In short:

- It binds loopback only. Every request needs the token, a `Host` of `127.0.0.1:<port>` (which defeats DNS
  rebinding) and, from a browser, an `Origin` in the allowlist (default `https://emberian.github.io`;
  `--origin` adds one). Without the token a page learns only that the port is open.
- Fixed when you start it, out of any page's reach: the keypair that pays, the RPC endpoints, the program,
  the most a request may offer its seat, how many requests it creates before it stops, the WebRTC bind
  address and the working directory. The bridge adds no credential of its own to any request.
- A page that holds the token (it was given the link, or it is not the page you meant) can create up to
  `--max-requests` requests at up to `--max-seat-fee` each, for URLs on hosts that resolve to public
  addresses only, through a TCP seat address that does too (each name is resolved once and dialled at the
  addresses checked), with headers it supplies, and each response becomes public. It cannot read your files,
  use a credential it does not have, reach loopback, private or link-local addresses, change the keypair,
  program or RPC, or sign anything but the fixed steps of `pqtlsn prove`. Stopping the bridge ends the
  token.

## `pqtlsn prover-daemon`: serving pool requests

A pool request (mode B) is created by someone who cannot run a prover, such as a program asking by CPI. It
offers a prover fee, paid when the server's answer is opened (only when every query matched, if the requester
chose `PAY_ON_MATCH`). The daemon first finishes the requests it claimed (opens a released response, settles
once the program takes it, closes its buffers, the orphan of a lapsed claim included), then lists the program's
pool requests that are open or whose claim lapsed with nothing sealed, keeps those it is willing and able to
serve, claims the one paying most with `pqtlsn-sol claim` (a claim on a lapsed request reopens it in the same
instruction), answers it with `pqtlsn prove --request`, and repeats. What it owes survives a restart: at start
it lists the program's requests whose submitter is its key and the request directories under `work`, and
finishes those as it does its own (a `prove` that failed after `Commit`, a released response left unopened, a
buffer's rent, a bond awaiting a reopening). Configuration (all fields: the top of
`crates/pqtlsn-cli/src/prover_daemon.rs`):

```json
{ "rpc": ["https://rpc-a.example.org", "https://rpc-b.example.net"], "program": "<program id>",
  "keypair": "/var/lib/pqtlsn-prover/prover.json",
  "min_prover_fee": 1000000000, "min_prover_fee_on_match": 1500000000, "max_bond": 0, "servers": ["api.kraken.com"],
  "seats": { "<seat account>": "seat.example.org:47910", "<another seat>": "direct" },
  "direct": { "bind": "0.0.0.0:47920", "public": null, "certs": "/var/lib/pqtlsn-prover/direct" },
  "poll_s": 10, "timeout_s": 300, "retry_s": 60, "max_attempts": 3, "forget_s": 3600,
  "prover_key": null, "work": "/var/lib/pqtlsn-prover", "log": "/var/log/pqtlsn-prover.log" }
```

**What it serves.** A pool request before its deadline, OPEN or with a claim that lapsed unsealed, that names
this prover or none, offers at least `min_prover_fee` (or `min_prover_fee_on_match` if it pays its prover only
when every query matched: the prover then carries the server's errors), asks a server in `servers` (`null` for any) whose name resolves to public addresses
only (the requester chose it; `prove --public-server` then dials the addresses checked, never the name
again), has a template that is exactly the
plain GET of its URL, and names a seat in `seats`. A request that demands the response check (`CHECK`,
DESIGN.md §6) is served only if its bond (its seat fee and the builders' share on it) is at most `max_bond`
(default 0: none is served). The claim posts the bond from the keypair's associated DREGG account, the session
runs the check the request demands, and the prover commits only what its commit rule admits; the bond comes back
on every outcome but FAULTED, which only a commitment the check refused reaches. The listing comes from the first RPC endpoint and only
says where to look; every request is read back through all the endpoints, which must agree, before the
daemon claims it. A request it failed on (its `prove` failed, or another prover won the claim) is tried again
after `retry_s`, at most `max_attempts` times for its own failures, and forgotten `forget_s` after the last
try or once its deadline passed. `prover_key` (a 32-byte hex seed file) makes its ML-DSA-87 key long-term, for
seats that serve listed provers only (RUNNING_A_SEAT.md); by default each session has a fresh one.

**What it exposes.** With TCP seats only, nothing: it dials out to the RPC endpoints, the seats and the
servers. With a seat reached `"direct"` (a browser tab), one UDP port while a session it has claimed runs,
which answers only the holder of its registration's ticket (as for `prove --seat-direct` above), and with
`"direct": {"webtransport": "ip:port"}` a second UDP port for WebTransport (`prove --seat-webtransport`); its
certificate hashes in the registration change every six days, and the daemon rewrites each seat's
registration file when they do. Each seat reached `"direct"` has its own certificate, kept in the directory
`direct.certs` as `<seat>.cert` (made on first use), so its registration is its own and the same for every
session; the daemon writes it at start to `<work>/direct-<seat>.hex` (mode 0600): give each seat its own file
and no other. While a request names seat B, only B's ticket opens a link, so the operator of another seat this
daemon serves cannot open one first. (The single `direct.cert` every seat shared is refused: a config that
still has it names the change.)
Before a claim nothing listens, so strangers never see the pre-claim pool of `pqtlsn-transport`.

**Pricing.** A session costs the prover CPU and memory (see Costs, above), its
transactions, and the buffer's rent until it is closed (returned). Set `min_prover_fee` above that.
Settlement pays the prover fee into the keypair's associated DREGG token account.

**Keys and backups.** The prover holds one long-term key: its Solana keypair (it claims, pays fees and rent,
and is paid). Back it up offline. Nothing in the prover is a one-time key and it keeps no journal whose
rollback is dangerous: a session's pad, key share and records live in its working directory only until the
request is closed, and a lost working directory costs that one request (it expires; its escrow returns to the
requester). Keep the working directory on a disk that is not shared with other users: until `Seal` it holds
the pad, and in mode A the request's private bytes are only ever in the process.

## The relay

A prover without a public address (behind a home router, no forwarded port) reaches a browser seat through a
relay: `pqtlsn relay`, run by someone with a public address. The tab dials the relay (WebRTC Direct, or
WebTransport beside it), the prover dials the relay out over TCP, and the relay splices the two, carrying
the session's link unread: that link is sealed end to end between seat and prover (ML-KEM-1024, then the
prover's signed hello), and every seat refuses an unsealed one, so a relay can delay or drop a session but
not read or alter it. The relay reads no chain; it serves the provers its operator lists.

**Running a relay.**

```sh
pqtlsn relay --direct 0.0.0.0:47970 --webtransport 0.0.0.0:47971 --cert /var/lib/pqtlsn-relay/relay.cert \
    --registration-out /var/lib/pqtlsn-relay/registration.hex \
    --provers-listen 0.0.0.0:47972 --provers /etc/pqtlsn-relay/provers
```

`--provers` lists one SHA3-256 (hex) of a prover's ML-DSA-87 public key per line: what `pqtlsn notary-key
--seed-file FILE` prints for that prover's `--prover-key`. A prover proves its key over the relay's fresh
challenge and the session id before it is paired; any other connection is refused. The relay needs the two
UDP ports and the TCP port reachable. The registration (`--registration-out`, logged too) is public within
the relay's circle: its provers pass it to their seats. Its WebTransport certificate hashes turn every six
days and the relay rewrites the file when they do; `--cert` keeps the rest the same across restarts. Bounds:
256 MiB per session (both ways; `--session-cap-mib`), 30 s for a half to meet its counterpart, the admission bounds of a prover's
own endpoint on both sides. The relay logs one JSON line per splice (session, bytes each way, how it ended).

**Proving through one.** `pqtlsn prove --seat-relay relay.example.org:47972 --seat-relay-registration
registration.hex --prover-key prover.seed` (or `notarize-2pc --notary-relay ... --notary-relay-registration
... --prover-key ...`, which reads no chain) draws a session id and a ticket, prints the page fragment
`#direct=<relay registration>&relay=<session id><ticket>` (and writes it to `--fragment-out`), and waits for
the tab. The fragment is a secret for that tab: the relay pairs a browser with this prover only when the
browser's ticket hashes to the prover's tag, so a stranger who knows the relay cannot take the tab's place.
`--seat-relay-pairing FILE` keeps the session id and ticket, so the tab's fragment stays the same for every
session (until the relay's registration turns).

**From the daemon.** A seat mapped to `"relay"` in `pqtlsn prover-daemon`'s `seats`, with `"relay": {"at":
"host:port", "registration": FILE}` and a `prover_key`, is reached that way: its pairing is kept in
`<work>/relay-<seat>.pairing` and its fragment written to `<work>/relay-<seat>.fragment` at start and
whenever the relay's registration changes.

What a relay does not do: it is not paid (its operator serves the provers it lists for its own reasons), and
it does not check a sol-pqtlsn claim (the claim names no relay).
