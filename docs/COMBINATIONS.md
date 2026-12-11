# Which combinations exist

sol-pqtlsn is a separate project built on pqtlsn, the notary, and shares its repository for convenience; the notary has nothing to do with Solana.

Generated from `crates/pqtlsn-sol-wire/src/combos.rs` by `cargo run -q -p pqtlsn-sol-wire --example combos`; CI fails if it is stale.
That module is the one place a combination is supported or refused. Its callers: the program at `CreateRequest` and at `Commit`;
a seat at the hello (the session's configuration, the request account it is asked to serve, and what a seat of its kind serves);
the prover before it dials; the requester's clients before they send a `CreateRequest`; the prover daemon before it claims. The
explorer shows a request's row of this table; the prove page asks for one policy, which a test of its bridge holds to the table.

`sol/client/tests/matrix.rs` runs every policy below end to end against the program with the seat in the prover's process: each on
every push, and in its slow lane under every session the table has for it (1512 of the 6552 supported combinations); for every
combination one axis away from those that the table refuses, it asserts the refusal where the table says. With the seat in a browser
tab, `seat/run-chain.mjs` drives the self-proving joint rows (one run per line of its `--list`) and names the rows it leaves; a seat
in its own process over TCP is the local run of `docs/BUILDING.md`.

## The axes

| group | axis | values |
|---|---|---|
| policy | `Mode` | pool, self |
| policy | `Disclosure` | full, fact, fact+subject |
| policy | `Shape` | joint, proved-tail, prover-tail |
| policy | `Check` | off, tags, tags+close |
| policy | `ProverPay` | on-answer, on-match |
| session | `Engine` | authenticated, asymmetric, resumption |
| session | `KeyExchange` | shared, split-hybrid |
| session | `Suite` | TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 |
| session | `Group` | MLKEM768, MLKEM1024, X25519MLKEM768 |
| session | `Parties` | one-seat, quorum |
| session | `Split` | joint, seat-tail, seat-tail+ask, proved-tail, proved-tail+ask, prover-tail, prover-tail+ask |
| session | `Binding` | prover, seat |
| session | `Keygen` | exact, split-cbd1 |
| session | `Release` | relayed, chain-ordered |
| session | `BindAt` | hello, message |
| deployment | `SeatKind` | daemon, attested, browser |
| deployment | `Transport` | in-process, tcp, relay, webrtc-direct, webtransport, wss |
| deployment | `TxFormat` | legacy, v1 |

108 policies, 36288 session configurations, 36 deployments. `CreateRequest` takes 17 policies; the hello admits 682 session
configurations (216 of them chain-ordered); 6552 combinations of a policy, a session and a deployment are supported.

## The policies `CreateRequest` takes, and what serves each

| mode | disclosure | shape | check | prover pay | engines | splits | groups | seats |
|---|---|---|---|---|---|---|---|---|
| pool | full | joint | off | on-answer | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | full | joint | off | on-answer | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | fact | joint | off | on-answer | asymmetric | joint | any | daemon, attested, browser |
| self | fact+subject | joint | off | on-answer | asymmetric | joint | any | daemon, attested, browser |
| self | full | proved-tail | off | on-answer | asymmetric | proved-tail, proved-tail+ask | any | daemon, attested |
| self | full | prover-tail | off | on-answer | authenticated, asymmetric | prover-tail, prover-tail+ask | any | daemon, attested |
| pool | full | joint | tags | on-answer | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | full | joint | tags | on-answer | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | full | proved-tail | tags | on-answer | asymmetric | proved-tail | any | daemon, attested |
| self | full | prover-tail | tags | on-answer | authenticated, asymmetric | prover-tail | any | daemon, attested |
| pool | full | joint | tags+close | on-answer | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | full | joint | tags+close | on-answer | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | full | proved-tail | tags+close | on-answer | asymmetric | proved-tail | any | daemon, attested |
| self | full | prover-tail | tags+close | on-answer | authenticated, asymmetric | prover-tail | any | daemon, attested |
| pool | full | joint | off | on-match | authenticated, asymmetric | joint | any | daemon, attested, browser |
| pool | full | joint | tags | on-match | authenticated, asymmetric | joint | any | daemon, attested, browser |
| pool | full | joint | tags+close | on-match | authenticated, asymmetric | joint | any | daemon, attested, browser |

Every session for a request is chain-ordered, one seat, `TLS_CHACHA20_POLY1305_SHA256`, the key exchange shared, the prover holding
the connection; it runs at least the request's check, is bound at the hello or by a message, and samples its key either way.
A daemon's operator may serve less (tails, prepared sessions, engines and servers are its switches); a browser seat serves what
its row says, bound at the hello.

## Every refusal

A combination not above is refused by the first of these that applies, at the earliest point where every axis the rule reads is known.

| rule | refused by | at | message |
|---|---|---|---|
| `CheckedFact` | program | CreateRequest | a response check needs the response disclosed: under a fact nothing is opened on-chain to judge |
| `SelfPaysNoProver` | program | CreateRequest | a self-proving request has no prover to pay: its prover-pay rule is on-answer |
| `PoolTail` | program | CreateRequest | a pool request is joint: a tail would let a stranger choose the request's body |
| `PoolFact` | program | CreateRequest | a pool request discloses the response: a fact is about the requester's own credential, so it is self-proving only |
| `FactTail` | program | CreateRequest | a fact is proved about a joint request |
| `SeatTailOneSeat` | seat | hello | a key-update split needs a quorum: with one notary, the notary alone seals the request after the split |
| `SeatTailUnnamedSeat` | seat | hello | a key-update split in a quorum needs the seat holding the server connection named |
| `ProvedTailProfile` | seat | hello | a proved tail is two-party, under the asymmetric engine, TLS_CHACHA20_POLY1305_SHA256, the prover holding the connection |
| `GarbleThenProveOneSeat` | seat | hello | the garble-then-prove engines serve the two-party mode only |
| `ResumptionProfile` | seat | hello | the resumption engine runs TLS_CHACHA20_POLY1305_SHA256 with a joint request |
| `ResumptionSplitHybrid` | seat | hello | the resumption engine has no shared key exchange to split |
| `SplitHybridOneSeat` | seat | hello | the split-hybrid key exchange is for two parties |
| `SplitHybridGroup` | seat | hello | the split-hybrid key exchange needs X25519MLKEM768 |
| `SplitHybridHash` | seat | hello | the split-hybrid key exchange is implemented for SHA-256 suites |
| `SplitCbd1Profile` | seat | hello | split CBD_1 key generation is for a key shared by two parties |
| `ChainOneSeat` | seat | hello | chain-ordered release has one seat: Mode::TwoParty |
| `ChainEngine` | seat | hello | chain-ordered release needs the authenticated or the asymmetric engine |
| `ChainKeyExchange` | seat | hello | chain-ordered release needs the key exchange shared |
| `ChainBinding` | seat | hello | chain-ordered release needs the request made by the computation, a proved tail, or a prover-held tail, sent by the prover |
| `ChainSuite` | seat | hello | chain-ordered release runs TLS_CHACHA20_POLY1305_SHA256: the program opens no other suite |
| `CheckProfile` | seat | hello | the response check runs in a chain-ordered TLS_CHACHA20_POLY1305_SHA256 session |
| `CheckAsksServer` | seat | hello | the response check reads under the first application secret: a split that asks the server to update its keys could never commit |
| `PreparedOneSeat` | seat | hello | a session bound by a message has one seat: Mode::TwoParty |
| `PreparedResumption` | seat | hello | the resumption engine fetches its ticket from the server before key generation: it binds at the hello |
| `PreparedSeatConnection` | seat | hello | a seat holding the server connection opens it at the hello: it binds at the hello |
| `RequestNeedsChainOrder` | seat | hello | a session for a request account is chain-ordered |
| `ChainOrderNeedsRequest` | seat | hello | a chain-ordered session is for a request account |
| `ShapeMismatch` | seat | hello | the request account's shape does not allow this request split |
| `FactEngine` | seat | hello | a fact is proved under the asymmetric engine |
| `CheckNotRun` | seat | hello | the request account demands a response check this session does not run |
| `BrowserTail` | seat | hello | a browser seat serves joint requests: tail not served |
| `BrowserSplitHybrid` | seat | hello | a browser seat serves the shared key exchange: key exchange not served |
| `BrowserConnection` | seat | hello | a browser seat cannot hold the server connection: connection not held |
| `BrowserPrepared` | seat | hello | a browser seat holds no prepared sessions: prepare not served |
| `BrowserOneSeat` | prover | hello | a browser seat is a session's one seat |
| `BrowserTransport` | prover | hello | a browser seat is reached over WebRTC Direct, WebTransport, wss or a relay |
| `NativeTransport` | prover | hello | a daemon seat is reached over TCP (or runs in the prover's process) |
| `AttestedOneSeat` | seat | hello | an attested seat is a session's one seat |
| `AttestedTransport` | prover | hello | an attested seat is reached over TCP |

Refused by the seat at the hello means: before any OT, preprocessing or Jorts leaf is spent on the session (a rule that reads the
request account runs once the prover has proved it is the request's submitter); the prover applies the same rule to its own configuration before it dials, and the program applies it to the statement at
`Commit` as the backstop. Refused by the program at `CreateRequest` means: before anything is funded; the requester's client and the
pages apply the same rule before they build the transaction.
