# Which combinations exist on sol-pqtlsn

sol-pqtlsn is a separate project built on pqtlsn, the notary, and shares its repository for convenience; the notary has nothing to do with Solana.

Generated from `sol/wire/src/policy.rs` by `cargo run -q -p pqtlsn-sol-wire --example combos` (from `sol/`); CI fails if it is stale.
That module decides, over the sessions the notary's table admits (`docs/COMBINATIONS.md`, `pqtlsn_wire::table`), which of them
serve which request, and is the one place a combination is supported or refused on sol-pqtlsn. Its callers: the program at `CreateRequest` and at `Commit`;
a seat at the hello (the session's configuration, the request account it is asked to serve, and what a seat of its kind serves);
the prover before it dials; the requester's clients before they send a `CreateRequest`; the prover daemon before it runs a session
for an open request. The
explorer shows a request's row of this table; the prove page asks for one policy, which a test of its bridge holds to the table.

`sol/client/tests/matrix.rs` runs every policy below end to end against the program with the seat in the prover's process: each on
every push, and in its slow lane under every session the table has for it (1152 of the 6912 supported combinations); for every
combination one axis away from those that the table refuses, it asserts the refusal where the table says. With the seat in a browser
tab, `seat/run-chain.mjs` drives the self-proving joint rows (one run per line of its `--list`) and names the rows it leaves; a seat
in its own process over TCP is the local run of `docs/BUILDING.md`.

## The axes

| group | axis | values |
|---|---|---|
| policy | `Mode` | pool, self |
| policy | `Check` | off, tags, tags+close |
| policy | `ProverPay` | on-answer, on-match |
| policy | `Engines` | any, authenticated-only |
| policy | `Answer` | public, sealed |
| session | `Engine` | authenticated, asymmetric, resumption |
| session | `Suite` | TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 |
| session | `Group` | MLKEM768, MLKEM1024, X25519MLKEM768 |
| session | `Parties` | one-seat, quorum |
| session | `Split` | joint, seat-tail, seat-tail+ask, prover-tail, prover-tail+ask |
| session | `Binding` | prover, seat |
| session | `Release` | relayed, deferred, sealed |
| session | `BindAt` | hello, message |
| deployment | `SeatKind` | daemon, attested, browser |
| deployment | `Transport` | in-process, tcp, relay, webtransport, wss |
| deployment | `TxFormat` | legacy, v1 |

144 policies, 9720 session configurations, 30 deployments. `CreateRequest` takes 36 policies; the notary's hello admits 645 session
configurations (204 of them deferred, 204 sealed); 6912 combinations of a policy, a session and a deployment are supported.

## The policies `CreateRequest` takes, and what serves each

| mode | check | prover pay | allows | answer | engines | splits | groups | seats |
|---|---|---|---|---|---|---|---|---|
| self | off | on-answer | any | public | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | tags | on-answer | any | public | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | tags+close | on-answer | any | public | authenticated, asymmetric | joint | any | daemon, attested, browser |
| pool | off | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| self | off | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | tags | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| self | tags | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | tags+close | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| self | tags+close | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | off | on-match | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | tags | on-match | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | tags+close | on-match | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| self | off | on-answer | any | sealed | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | tags | on-answer | any | sealed | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | tags+close | on-answer | any | sealed | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | off | on-answer | authenticated-only | sealed | authenticated | joint | any | daemon, attested, browser |
| self | tags | on-answer | authenticated-only | sealed | authenticated | joint | any | daemon, attested, browser |
| self | tags+close | on-answer | authenticated-only | sealed | authenticated | joint | any | daemon, attested, browser |
| self | off | on-answer | any | public | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | tags | on-answer | any | public | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | tags+close | on-answer | any | public | authenticated, asymmetric | joint | any | daemon, attested, browser |
| pool | off | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| self | off | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | tags | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| self | tags | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | tags+close | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| self | tags+close | on-answer | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | off | on-match | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | tags | on-match | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| pool | tags+close | on-match | authenticated-only | public | authenticated | joint | any | daemon, attested, browser |
| self | off | on-answer | any | sealed | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | tags | on-answer | any | sealed | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | tags+close | on-answer | any | sealed | authenticated, asymmetric | joint | any | daemon, attested, browser |
| self | off | on-answer | authenticated-only | sealed | authenticated | joint | any | daemon, attested, browser |
| self | tags | on-answer | authenticated-only | sealed | authenticated | joint | any | daemon, attested, browser |
| self | tags+close | on-answer | authenticated-only | sealed | authenticated | joint | any | daemon, attested, browser |

`allows` is the request's engines (`account::request::ENGINES`). The clients write authenticated-only for a pool request and any for a
self-proving one (`Engines::default_for`), and offer no other; the program takes only the first for a pool request (`PoolAnyEngine`).

Every session for a request is deferred (a sealed request's: sealed, `answer` above), one seat, `TLS_CHACHA20_POLY1305_SHA256`, the prover holding the connection;
it runs at least the request's check and is bound at the hello or by a message.
A daemon's operator may serve less (prepared sessions, engines and servers are its switches); a browser seat serves what
its row says, bound at the hello.

## Every refusal

A combination not above is refused by the first rule that applies, at the earliest point where every axis the rule reads is known:
the policy's rules below at `CreateRequest`, then the notary's (`docs/COMBINATIONS.md`) on the session, then the rest of these.

| rule | refused by | at | message |
|---|---|---|---|
| `SelfPaysNoProver` | program | CreateRequest | a self-proving request has no prover to pay: its prover-pay rule is on-answer |
| `PoolAnyEngine` | program | CreateRequest | a pool request is authenticated-only: under the asymmetric engine a stranger prover could fail its proof after its commitment, and nobody would be struck for the missing release |
| `PoolSealed` | program | CreateRequest | a sealed answer is self-proving: a pool prover is paid by an outcome the program reads, and it never reads a sealed response |
| `RequestNeedsDeferred` | seat | hello | a session for a request account releases deferred, after the program fixed the response |
| `AnswerRelease` | seat | hello | a public request takes a deferred release (the pad posted), a sealed one a sealed release (the pad kept, the masked secret committed) |
| `DeclaredSuite` | seat | hello | a session for a request runs the suite the request declares, which its fees are priced by |
| `ChainSuite` | program | CreateRequest | a request declares TLS_CHACHA20_POLY1305_SHA256 or TLS_AES_128_GCM_SHA256: the program opens no other suite |
| `ChainSplit` | seat | hello | a session for a request sends its request jointly, one record made inside the computation: the program takes no tail |
| `CheckNotRun` | seat | hello | the request account demands a response check this session does not run |
| `EngineNotAllowed` | seat | hello | the request account allows only the authenticated engine |
| `SeatKindTransport` | prover | hello | a daemon or attested seat is reached over TCP (or runs in the prover's process); a browser seat over a relay, WebTransport or wss |
| `AttestedOneSeat` | seat | hello | an attested seat is a session's one seat |

Refused by the seat at the hello means: before any OT, preprocessing or Jorts leaf is spent on the session (a rule that reads the
request account runs once the prover has proved it is the request's submitter); the prover applies the same rule to its own configuration before it dials, and the program applies it to the statement at
`Commit` as the backstop. Refused by the program at `CreateRequest` means: before anything is funded; the requester's client and the
pages apply the same rule before they build the transaction.
