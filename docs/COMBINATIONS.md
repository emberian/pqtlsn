# Which sessions the notary runs

Generated from `crates/pqtlsn-wire/src/table.rs` by `cargo run -q -p pqtlsn-wire --example table`; CI fails if it is stale.
That module is the one place a session configuration is supported or refused: the session's own configuration check (both
parties), the seat at the hello before any work, and the prover before it dials. What a daemon's operator switches off
(`NotaryLimits`: tails, holding the connection, prepared sessions, deferred release, engines, servers) is not a combination
and is not here. An application that orders the release itself adds a table of its own over the sessions accepted here
(sol-pqtlsn's is `sol/COMBINATIONS.md`).

## The axes

| axis | values |
|---|---|
| `Engine` | authenticated, asymmetric, resumption |
| `Suite` | TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 |
| `Group` | MLKEM768, MLKEM1024, X25519MLKEM768 |
| `Parties` | one-seat, quorum |
| `Split` | joint, seat-tail, seat-tail+ask, prover-tail, prover-tail+ask |
| `Binding` | prover, seat |
| `Release` | relayed, deferred, sealed |
| `Check` | off, tags, tags+close |
| `BindAt` | hello, message |
| `Transport` | in-process, tcp, relay, webtransport, wss |

9720 session configurations; the hello admits 645 (204 of them deferred, 204 sealed, 3 resumption). Over TCP or in one process every
admitted session runs; over a relay, WebTransport or wss, 519.

## What each engine runs

| engine | seats | splits | binding | release | check | bound at |
|---|---|---|---|---|---|---|
| authenticated | one-seat, quorum | joint, seat-tail, seat-tail+ask, prover-tail, prover-tail+ask | prover, seat | relayed, deferred, sealed | off, tags, tags+close | hello, message |
| asymmetric | one-seat | joint, prover-tail, prover-tail+ask | prover, seat | relayed, deferred, sealed | off, tags, tags+close | hello, message |
| resumption | one-seat | joint | prover | relayed | off | hello |

## Every refusal

A session not admitted is refused by the first of these that applies.

| rule | refused by | message |
|---|---|---|
| `SeatTailOneSeat` | seat | a key-update split needs a quorum: with one notary, the notary alone seals the request after the split |
| `SeatTailUnnamedSeat` | seat | a key-update split in a quorum needs the seat holding the server connection named |
| `GarbleThenProveOneSeat` | seat | the garble-then-prove engines serve the two-party mode only |
| `ResumptionProfile` | seat | the resumption engine runs TLS_CHACHA20_POLY1305_SHA256 with a joint request |
| `ResumptionOffPath` | seat | the resumption engine keeps the notary off the connection's path: a seat never holds it |
| `DeferredOneSeat` | seat | deferred release has one seat: Mode::TwoParty |
| `DeferredEngine` | seat | deferred release needs the authenticated or the asymmetric engine |
| `DeferredBinding` | seat | deferred release needs the request made by the computation, or a prover-held tail, sent by the prover |
| `CheckProfile` | seat | the response check runs in a deferred TLS_CHACHA20_POLY1305_SHA256 or TLS_AES_128_GCM_SHA256 session, never TLS_AES_256_GCM_SHA384 |
| `CheckAsksServer` | seat | the response check reads under the first application secret: a split that asks the server to update its keys could never commit |
| `PreparedOneSeat` | seat | a session bound by a message has one seat: Mode::TwoParty |
| `PreparedResumption` | seat | the resumption engine fetches its ticket from the server before key generation: it binds at the hello |
| `PreparedSeatConnection` | seat | a seat holding the server connection opens it at the hello: it binds at the hello |
| `CarriedOneSeat` | prover | a seat reached over a relay, WebTransport or wss is a session's one seat |
| `CarriedConnection` | prover | a seat reached over a relay, WebTransport or wss cannot hold the server connection |

Refused by the seat means: at the hello, before any OT or preprocessing is spent on the session; the prover applies the same
rule to its own configuration before it dials. Refused by the prover means: the prover knows how it reaches the seat, and does
not dial.
