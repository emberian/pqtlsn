# sol-pqtlsn: design

A Solana program asks an HTTPS API a question. A prover answers it in a pqtlsn session with **one seat**. The program
then decrypts the server's response and extracts the value itself.

sol-pqtlsn is a separate project from pqtlsn, the notary: it is built on the notary and shares its repository. The
notary's receipts need no chain; everything below is about the Solana programs and the parts of a session they add.

This document is written to be read top to bottom by someone looking for the hole. Byte layouts, instruction tags and
constants are in [`LAYOUTS.md`](LAYOUTS.md), generated from `crates/pqtlsn-sol-wire`. Where this document and the
code disagree, the code is right and the document is the bug.

## 0. Status (2026-12-10)

- **On `main`, with tests:** the program (`sol/program`), its client `pqtlsn-sol` (`sol/client`), the example
  consumer (`sol/consumer`), the seat and prover in `pqtlsn` (`notary-daemon`, `notarize-2pc --sol-*`, `prove`,
  `prover-daemon`), facts, the proved and prover-held tails, the registry sentry, the lockfile attestation, the
  escrow and the feeds (§9), the response check with FAULTED and the pool prover's bond (§5, `d0badc0`), the seat's
  link key in its account, which the prover checks before it runs a session (§2, "Who a prover runs with"), and
  attested TDX seats (§8).
- **On devnet:** every program above, upgradeable by one devnet key, built from `c93de48` (upgraded in place on 2026-12-11), with end-to-end runs
  recorded in [`sol/DEVNET.md`](../sol/DEVNET.md). Devnet program ids are not stable.
- **Not on mainnet.** The procedure is [`sol/DEPLOY.md`](../sol/DEPLOY.md). Open: who holds the upgrade authority.
- **Not built:** mode T (the seat releases the single-use ML-KEM decapsulation key and the chain re-derives the whole
  handshake) and several seats per session on-chain, both parked (§12); suites other than `TLS_CHACHA20_POLY1305_SHA256` on-chain; responses above `MAX_BUFFER`; `share_root` out of the
  statement; a warning, before a request is created, that the response will be public.

## 1. The base: what a session gives the chain

A sol-pqtlsn session is a two-party pqtlsn session (`notarize-2pc`) between a **prover** and one **seat**, with
the release order `ChainOrdered` (`pqtlsn_mpc::chain`). From the notary it takes:

- **The shared client.** The ML-KEM key is generated and decapsulated on shares; the handshake and key schedule run
  inside the computation. The seat checks the certificate chain, `CertificateVerify` and `Finished` itself.
- **The request inside the computation.** The one request record is encrypted jointly, after the seat checks the
  request against the template the request account names. Bytes marked private are the prover's alone: in a header
  value constrained to printable ASCII, in a body any byte under an exact public `Content-Length`. The record's Poly1305 tag leaves the computation only after the request-tag check (§5).
- **A masked secret.** The application stage (the Lean programs `release_masked` and `pad_commit`, theorems
  `mask_eval` and `padCommit_eval`) gives the seat `SATS_0 ⊕ pad`, where `SATS_0` is the server application traffic
  secret and the pad is the prover's, and gives both parties `sats_commit` (Keccak) and
  `pad_commit = Keccak-256("pqtlsn/pad" ‖ pad ‖ salt)`. Before the release nobody holds `SATS_0`.
- **The statement `H_C`.** 482 bytes, tag `sol-pqtlsn/C/v6` (`pqtlsn_sol_wire::statement`): the session, the
  server's name and key, the transcript, the request template and request-record commitment, `sats_commit`, the
  engine, the program, cluster, request account and submitter, `pad_commit`, and a digest of the seat's ML-DSA-87
  key. It names no response.
- **Two engines**, recorded in the statement:
  - *authenticated*: nobody on the prover's side can read the response before it is committed;
  - *asymmetric* (garble-then-prove): a deviating prover can learn the keys early. It cannot fabricate a response:
    the seat opens its inputs only after the commitment is final and releases only if the proof of the whole
    computation verifies (`tests/asymmetric.rs`:
    `asymmetric_prover_fabricating_records_gets_no_signature_under_chain_ordering`,
    `a_prover_that_learned_the_secret_early_commits_its_forgery_and_gets_no_release`). It can look and walk away,
    or commit anything and get no release. Resistance to rerolling is not a property of this protocol; the program
    accepts either engine and `account::answer` returns which ran.

**The chain as the witness of the order.** The seat releases only after it reads, from the chain, the response
commitment the prover sealed. That is the fair-exchange pattern (Bentov-Kumaresan claim-or-refund; Goyal-Goyal;
Choudhuri, Green, Jain, Kaptchuk, Miers, whose enclave releases on proof of posting; FairSwap, whose contract
decrypts after the key is revealed), applied to TLS 1.3: the program checks every record's tag and parses the
response itself. The seat never holds the secret it releases.

## 2. One seat

| Party | Holds |
|---|---|
| **Requester** | A Solana key and the fee escrow. In mode A it is also the prover. |
| **Prover** | Its share of the joint key, the TLS socket, the request's private bytes (mode A only), the pad, and the response ciphertext until it is uploaded. |
| **Seat** | An ML-DSA-87 link key (MPC links, off-chain receipts), which its seat account names. A Jorts Everyday80 key with a synced leaf journal (on-chain releases). Its share of the joint key, and after the session `SATS_0 ⊕ pad`. |
| **Program** | The request, then the statement digest, the response buffer, the release and the result. |
| **Server** | An ordinary TLS 1.3 server, unmodified. |

**One seat per session.** Sets of several seats were cut. Anything stronger than one seat is a reader combining
one-seat sessions whose seats it believes have different operators (§7, §9).

**The seat account.** Its owner creates it (`CreateSeat`, signed by the owner) and closes it whenever it chooses
(`CloseSeat`). A request naming a closed seat is never released and expires; one the seat released before the close
settles as usual. Its address is the PDA of the digest of the owner, the genesis, the first key, its first expiry and
the link key.
A closed seat leaves a 40-byte tombstone (its magic and owner), so a pinned address never names another key and the
owner is still paid for releases made before the close. Later keys come only from the seat's own signed rotation
(`RotateSeatRoot`, with a leaf that signed no release); a key expires at a slot fixed with it, and an expired seat is
dead. A Jorts key is accepted once in the program's life (a permanent record, `account::key`): a seat cannot rotate
back to a key it held, nor a second seat take a held key, so no leaf's bitmap bit is ever cleared under the key that
spent it. A seat serves only seat accounts its owner made, and refuses RPC endpoints of another cluster.

**Who a prover runs with.** The seat account holds the Keccak-256 of the seat's ML-DSA-87 link key
(`seat::LINK_KEY`), written by `CreateSeat` under the owner's signature and never changed: a rotation keeps it, and
another link key is another seat at another address.
- Before it dials or accepts anything, the prover reads the seat account its request names. The far end of its link
  must present that key in the hello, or the prover stops there: before it signs the session id (with its own key or
  the submitter's), before any phase (`remote::SeatKey::OnChain`; a chain-ordered session does not start without
  it). A far end that presents the key without holding it fails the sealed link, the first phase, which both keys
  sign over the session id.
- A seat serves only a request whose seat account names its own link key, beside its Jorts key and owner.
- The Jorts key cannot vouch for a link: every signature spends one of its 1,024 leaves, so it signs releases and
  its own rotation, nothing per session and nothing per link key. The owner's signature on `CreateSeat` names the
  link key instead, once.
- TCP, the relay, WebRTC Direct, WebTransport and `wss://`, and the registration strings that carry their
  addresses, certificate hashes and tickets, are carriers. None is trusted for who the far end is; each can still
  refuse or drop a link. A link that is not the seat does not end the attempt: the prover runs each opened link's
  hello on its own and waits on for its seat (`remote::connect_prover_first`). A pool daemon gives each seat its own
  registration, so one seat's ticket opens no link while another's request runs.
- A WebRTC Direct ticket crosses the network in the clear (STUN's `USERNAME`); WebTransport's and `wss://`'s travel
  inside QUIC and TLS. Someone who saw one session's STUN can open links to that prover from anywhere for as long
  as the registration lasts (a pool daemon keeps it). With the two points above, such links get no session and
  cost the seat's sessions only admission slots, a delay. A fresh ticket per attempt would remove that only by
  handing the seat a new registration before every attempt, the per-session signalling the registration exists to
  avoid, against an observer who, still on the path, could drop the attempt's packets anyway. It is not done.
- The prover keeps the seat account's link key only if the seat's address opens to it (`chain::opened_link_key`).
  The address is the program-derived address (under the program the prover is configured with) of
  `Keccak("sol-pqtlsn/seat/v2" ‖ owner ‖ genesis ‖ first Jorts key ‖ first expiry ‖ link-key hash)`, and the program
  creates a live seat only there. The first key and expiry are the account's own until the seat rotates its key or
  lowers its expiry; after that they come from the `CreateSeat` in the seat's oldest transaction.
- So a self-proving user's seat key rests on the address they typed: `pqtlsn prove --seat <address>` creates the
  request naming it, refuses a request read back naming any other, and runs only with the key that address opens
  to. A pool daemon dials only seats its operator configured.
- A seat in a browser tab makes its keys for one run and creates its seat account with them, so the same check
  holds: the tab's link key is in the account the request names.
- Off the chain path (`notarize-2pc` without `--sol-*`) nothing names the notary but the operator:
  `--notary-pin` gives the SHA3-256 of its key, and without it the prover says so and runs with whoever answers.

*Before this change* (2026-12-10; finding F1 of a read of the whole system) the prover took the link key from the
far end's hello, and nothing on its side read the chain's. Whoever answered was the seat for the whole
computation: a party on the network path, the relay, the host of an attested seat. It could not release (it holds
no Jorts key), but it held the seat's share of the session. Under a proved tail, if also on the server's path, it
could replace the tail under the requester's credential. Under a fact it received the response but one field.
Under full disclosure it held `SATS_0 ⊕ pad` and read the response once the pad was public at `Seal`, of a request
that then expired unreleased. And an attested seat's host could answer in place of its own TD. No session run
before the change had this guarantee, on any transport. Seat accounts made before it (`PQSLSEA1`, 289 bytes) name
no link key and are retired: a seat is created again, at a new address.

**Mode A (`MODE_SELF`): the requester is its own prover.** The request is created already claimed by its creator,
with no claim window and no prover fee. A credential stays in the requester's process, a private part of the one
request record.

**Mode B (`MODE_POOL`): a pool prover serves a requester that cannot run one**, such as a program asking by CPI.
- Public data only: the prover sees every request byte. The request stores the template's bytes and the program
  checks them against the digest.
- Joint request and full disclosure only (`CreateRequest` refuses another): a tail would let a stranger, or the
  seat on the path, choose the question's body, and a fact is about the credential that fetched it.
- Any prover may `Claim` it, or only the one it names. A claim posts nothing, except under the response check (§5).
- A claim that lapses with nothing sealed reopens the request: the next `Claim` takes it directly, or `Settle`
  reopens it. `pqtlsn prover-daemon` lists lapsed claims beside open requests.
- Claim-and-sit is bounded, not prevented: a key that claims and walks holds an unnamed request for one claim window
  per claim. A named prover trades that race for a single point of liveness. Keep claim windows short.

**Flow.**

| # | Who | What | State after |
|---|---|---|---|
| 1 | requester | `CreateRequest`: the server name and SHA-256 of its key (the program computes `server_id`); the template digest (bytes in pool mode); URL; one to eight queries; the policy (§6); prover fee; seat fee; deadline; claim window; the named prover (pool, optional); the seat. It escrows both fees and the builders' 5% of each (§4). | A: CLAIMED; B: OPEN |
| 2 | prover (B) | `Claim`, on an OPEN request or one whose claim lapsed unsealed | CLAIMED |
| 3 | prover ↔ seat | Links under ML-KEM-1024 and ML-DSA-87. The prover runs only with the link key the request's seat account names, read before it connects. The prover signs the session id (which names the request account) with its Solana key; the seat serves only the request's `SUBMITTER`. Before anything is allocated the seat checks that the request is claimed and before its deadline, its policy is one it implements, the request's seat account holds its key and owner and names its link key, and the seat fee is at least its minimum. | |
| 4 | prover + seat | The session (§1). | |
| 5 | prover | `Commit`: the statement and the buffer length; the program stores the pad commitment. In the same transaction the prover creates the buffer (a transfer of its rent, then `AllocateWithSeed`, base = submitter, seed = `request::buffer_seed`, owner = the program; not `CreateAccountWithSeed`, which refuses an address anyone has already sent lamports to) and pays its rent. | CLAIMED |
| 6 | prover | `Write` at offsets, in any order. Then `Seal` with the pad, the salt and `R`: every record header is `17 03 03` with a length a record can have, the records tile the buffer, the buffer must hash to `R = Keccak-256(buffer)`, `R` and the record count are fixed, and the pad and salt must open the pad commitment (zero under a fact). Strictly before the deadline slot. | COMMITTED |
| 7 | seat | Reads its statement digest `D` and `R` from the chain. Under the asymmetric engine it then reveals its inputs and checks the prover's proof. It journals, signs over the `(D, R, n)` it read, and posts `Release` until the account shows it. | RELEASED |
| 8 | anyone | `Open`: an opener sends only how far to go. ChaCha20-Poly1305 per record from record 0, HTTP/1.1 framing, extraction for every query; under the response check, the commit rule on every record. It always concludes. | FULFILLED / UNANSWERED / NO_ANSWER / FAULTED |
| 9 | anyone | `Settle`; `CloseBuffer` returns the buffer's rent to the submitter; `CloseRequest` returns the request's rent and anything the escrow still holds to the requester, at once by the requester, by anyone after `CLOSE_GRACE` (216,000 slots) past settlement. | settled |

The seat may release until `release_end = max(deadline, commit_slot + 150)`.

The pad goes on-chain only at `Seal`, once `R` is fixed: with it public earlier, the seat would hold the secret and
could seal records of its own for a party on the prover's path. A `Seal` that is included but fails publishes the
pad too; the buffer is then still the submitter's alone, holding the records it received before the pad left it.

| State | Meaning |
|---|---|
| OPEN | a pool request waiting for a prover |
| CLAIMED | the submitter is fixed; after `Commit` and before `Seal` the buffer is being written |
| COMMITTED | sealed; the seat releases |
| RELEASED | secret recovered; anyone opens. After `release_end + OPEN_GRACE` (216,000 slots, about a day) it settles unopened, paying the seat and returning the prover fee; nothing opens it after. |
| FULFILLED | a whole HTTP response, and every query matched |
| UNANSWERED | a whole HTTP response that some query does not match. The first failing query (`RESULT_QUERY`), its code and the response's `Date` (`RESULT_DATE`, or 0) are recorded. |
| NO_ANSWER | no HTTP response: a bad tag, truncation, a fatal alert, a malformed TLS layer; also a 408 under a tail shape. Under the response check, only what the server itself sent behind valid tags and, without `CHECK_CLOSE`, a truncation. |
| EXPIRED | `RESULT_CODE` 1: not sealed by the deadline. 2: no correct release by `release_end`. |
| FAULTED | under the response check: a committed record the prover's own commit rule refuses (§5) |

**Reading an answer.** `account::result` returns rows only for a FULFILLED request; several queries are all or
nothing. The only usable negative ("the server had no such value at this time", `account::negative`) is an
UNANSWERED request with `RESULT_DATE ≠ 0`, `RESULT_CODE` 48 (pointer absent), 46 (another type, including `null`) or
45 (not a scalar) at the query the consumer designates, and every other query matched. A non-200 status, a challenge
page or a wrong content type never qualifies. A consumer checks what `account::answer` returns besides the value
(the seat, the requester, the mode, the policy, the engine), since whoever creates a request chooses its seat. The
example consumer pins a seat, asks only joint, fully disclosed requests, and refuses an answer no newer than the last
one it used.

**The deadline.** `Seal` requires `slot < deadline`, and the seat refuses a commitment at `slot ≥ deadline`.
`CreateRequest` refuses a deadline more than `MAX_DEADLINE_SLOTS` (about a year) ahead, so every request becomes
eligible to settle and close. Eligible, not settled: `Settle`, `CloseBuffer` and `CloseRequest` are transactions
someone sends, and nobody is paid to send them (a reward would be farmed). Each party's own software sends what pays
it or returns its rent (`crates/pqtlsn-cli/src/finish.rs`):

| Party | Sends | Software |
|---|---|---|
| prover (pool) | `Open` of a released response; `Settle` once eligible; `CloseBuffer` of its buffers | `pqtlsn prove`, `pqtlsn prover-daemon` |
| seat | `Settle` of a request it released | `pqtlsn notary-daemon` with `chain.settle_cmd` |
| requester (mode A) | everything above, then `CloseRequest` | `pqtlsn prove` |
| requester (pool), payer | `CloseRequest` | `pqtlsn-sol close-request`, a consumer program's own close |

A request whose parties all walk away stays on-chain, its escrow and rent locked, until one of them or a stranger
sends the transaction.

## 3. What a seat signs

- **Off-chain receipts:** ML-DSA-87 over `H_C`, only a statement equal to the one it computed. `pqtlsn verify`
  refuses a receipt whose carried key does not hash to the digest in it.
- **On-chain releases:** Jorts Everyday80 (868 bytes) over
  `Keccak-256("sol-pqtlsn/release/v2" ‖ program ‖ request ‖ D ‖ R ‖ n_records ‖ masked)`
  (`pqtlsn_sol_wire::release::SeatRelease`). The program rebuilds the digest from the stored commitment, so a
  signature made for one commitment opens no other, and it takes the release only if `masked ⊕ pad` opens
  `sats_commit` (`release::open`); a release that does not lands nothing.
- **Facts:** `FactRelease`, over the fact digest the submitter posted, in place of a share (§6).

Under a share release the seat never sees, relays or vouches for the response and signs nothing about its content.
Under a fact it sees all of the response but one field and signs the fact.

The seat releases at most once per (request account, `D`), and journals each signature, synced, before it leaves,
so a crash neither reuses a leaf nor signs twice and a retry posts the same signature. The journal is named by the
public key, locked, and the seat refuses to start on one it cannot read. A key has 1,024 leaves; the last is kept to
sign its rotation, so 1,023 releases. The program keeps a used-leaf bitmap per key. The seat holds no stake and
nothing is slashed.

**The scheme.** Jorts Everyday80 is WOTS+C (Hülsing, Kudinov, Ronen, Yogev, IEEE S&P 2023) under a 2^10-leaf
Merkle tree with 160-bit Keccak-256 truncations, rated at least 80-bit quantum (qsag's analysis). That is below the
192- and 256-bit parameter sets NIST SP 800-208 approves. It was chosen because a signature fits one transaction and
verifies in about 70k CU; Solana has no post-quantum signature precompile.

**The chain view.** The seat reads `(D, R, n)`, then reveals, then releases over what it read, once per
`(request account, D)`. It may read at `confirmed` (`--sol-confirmed`, the daemon's `"commitment"`).

## 4. Outcomes and fees

Fees are in DREGG (Token-2022); SOL pays transaction fees and rent. The requester sets an absolute prover fee (zero
in mode A) and an absolute seat fee. There is no configuration account, admin, treasury or burn, and every account's
rent returns to whoever paid it.

**The builders' fee.** On top of the two fees the requester escrows the builders' share of each: `BUILDER_BPS` = 500
basis points (5%), floored per fee (a fee under 20 base units has none). `CreateRequest` stores both amounts
(`BUILDER_ON_PROVER`, `BUILDER_ON_SEAT`) and `Settle` pays what is stored, so a later program cannot change what a
funded request pays; `pqtlsn-sol create-request` prints the total before it sends. Each share goes to the builders
only with the fee it is a share of, when that fee goes to its worker; otherwise it goes back to the requester with
the fee. The receiving account is the associated Token-2022 account, for the pinned mint, of a wallet fixed at build
time (`SOL_PQTLSN_BUILDER`; mainnet default `J2pW9PQdkJTy2PTzdFUnYFHgbT8btCaY7ZqYHpMFJF5G`, ember's). `CreateRequest`
refuses to fund a request while that account does not exist or would refuse a transfer; if it is closed or changed
after funding, `Settle` returns the share to the requester, so it never holds a settlement up. The fee is the
builders' own, not a treasury. The rate is a program constant and the wallet a build setting; the program is
upgradeable where deployed, so the upgrade authority can change both for requests funded after an upgrade, never for
one already funded.

**The rule:** no escrowed amount moves from one party to another unless only that party's deviation reaches the
outcome.

`P` is the prover fee, `S` the seat fee, `Bp = floor(P/20)` and `Bs = floor(S/20)` the builders' shares, `E = P + S +
Bp + Bs` what the requester escrowed, and `X = S + Bs` the bond a pool claim under the response check posted (0
otherwise, and in mode A, where also `P = 0`). What `Settle` pays (`sol/program/src/process.rs` `settle`, checked
against it term by term on 2026-12-11; from the outside review of money across upgrades):

| Outcome | Prover | Seat's owner | Builders | Requester | Sum |
|---|---:|---:|---:|---:|---:|
| FULFILLED, a signed fact included | `P + X` | `S` | `Bp + Bs` | 0 | `E + X` |
| UNANSWERED, `PAY_ON_ANSWER` (default) | `P + X` | `S` | `Bp + Bs` | 0 | `E + X` |
| UNANSWERED, `PAY_ON_MATCH` | `X` | `S` | `Bs` | `P + Bp` | `E + X` |
| NO_ANSWER, under the response check | `X` | `S` | `Bs` | `P + Bp` | `E + X` |
| NO_ANSWER, without it | 0 (`X` is 0) | 0 | 0 | `E` | `E` |
| RELEASED, never opened, after `OPEN_GRACE` | `X` | `S` | `Bs` | `P + Bp` | `E + X` |
| FAULTED | 0 | `S` | `Bs` | `P + Bp + X` | `E + X` |
| EXPIRED (uncommitted, the seat silent, the fact unposted) | `X` | 0 | 0 | `E` | `E + X` |
| pool claim lapsed, nothing sealed | the lapsed claimant `X`; the request reopens, `E` stays escrowed | 0 | 0 | 0 | `X` |

A builders' term the builders' account cannot take (closed, frozen, memo-gated) goes to the requester instead; a
requester's term its account cannot take stays in the escrow for `CloseRequest`, which sweeps whatever the escrow
holds (donations included) to the requester. The seat is not paid for a NO_ANSWER without the check: without the
check a bad tag cannot be told from a seat's bad release. A request of a retired layout (`sol/DEPLOY.md`, "Upgrading
in place") pays its NO_ANSWER as its own build did, the seat included.

**When the prover is paid.** UNANSWERED is a whole, authentic HTTP response that does not match: a dated absence,
but also a 403, a 429, a 5xx or a challenge page, which a prover at a bad vantage point can produce. The chain sees
the response, not whose fault it was, so the requester chooses at creation (`PROVER_PAY`): `PAY_ON_ANSWER` pays the
prover for any authentic answer; `PAY_ON_MATCH` (`--pay-on-match`) only for FULFILLED, so the prover carries the
server's errors and prices them (`min_prover_fee_on_match` in the prover daemon). Records that carry no HTTP response
(NO_ANSWER) cannot be told on-chain from an on-path party's doing, so the prover fee goes back.

**When NO_ANSWER pays the seat.** Without the response check, NO_ANSWER is the bucket the chain cannot attribute
among the server, the path and the seat: a seat that inputs a wrong transcript hash makes every key wrong, the
server answers with an alert, and the honest prover, which cannot check, commits it. Paying the seat from it would
pay a seat for spoiling every session it is named for, so nobody is paid from it: both fees return to the
requester. Under the check a spoiled key never reaches a commitment (every record fails its tag in the computation
and the prover does not commit), and what still concludes NO_ANSWER is the server's own, behind valid tags, so the
seat is paid. A requester who wants seats paid for a server's own failures chooses the check. Requests of a retired
layout settle as their build did.

**The seat fee buys a release, not an attempt.** A prover can run a session and never seal; the request expires and
both fees return. The chain cannot say whose fault an unsealed session was, so there is no attempt fee. The hello's
Solana signature (flow step 3) keeps a stranger from spending a seat's work on someone else's request. A seat's
operator bounds attempts beyond that (`docs/RUNNING_A_SEAT.md`): a prover allowlist (`limits.provers`,
`limits.prover_accounts`), a session rate and failure budget per prover keyed on the proven Solana key
(`limits.per_prover`), the hello puzzle (`limits.puzzle_bits`), and a minimum seat fee (`"min_seat_fee"`,
`--sol-seat-min-fee`, default 0), checked at the hello.

**Refunds never hold payments up.** `Settle` reads the requester's token account only when the requester is owed
something; a refund its account cannot take stays in the escrow for `CloseRequest`.

**The token.** DREGG is what fees and escrow are counted in, and nothing else: no stake, collateral, vote or
slashing rests on it. The one bond is a pool prover's under the response check (§5). Fees are fixed amounts at
creation, so a price move changes what a request is worth to its workers (a seat may refuse at its hello, a prover
may walk before sealing), never what is escrowed. The program reads no price.

**What a request costs in transactions and SOL:** the recorded runs in [`sol/DEVNET.md`](../sol/DEVNET.md).

## 5. Request integrity and the response check

**The request-tag check (every session, every engine).** Under `TLS_CHACHA20_POLY1305_SHA256` the request record's
Poly1305 key `r` is shared, and its powers are computed with passively secure multiplication. Until `2ff9ed5`
(2026-12-10) a party could skew one product of that ladder and make the computation output the valid tag of a request
other than the template the seat checked; only a relay's wire log caught it. Now every party commits its shares of
the powers under every other party's key (IT-MACs over `F_p`), and the tag leaves the computation only after a
garbled stage checks the ladder's recurrence at a random point and every party's commitments (`pqtlsn_mpc::reqtag`;
the Lean program `req_tag_n<n>`, theorem `PqTlsn.Circuit.RequestTag.reqTag_eval`). A deviation can only abort the
session before a tag exists. It costs about 129,000 AND gates per request record with two parties.

**The response check (opt-in, `CHECK`).** Without it the chain cannot say who is at fault when a committed record
fails its tag: the prover, the seat, the network and the server look alike, so a bad tag is NO_ANSWER and nobody is
charged or paid. A requester may demand the check at creation (`CHECK` byte; `pqtlsn-sol create-request --check
tags|tags-close`, `pqtlsn prove --check`; returned by `account::answer`). The prover and the seat then check every
response record inside the computation before the prover commits (`pqtlsn_mpc::respcheck`: the tag under the first
application secret, the last plaintext byte, a 3-byte alert's description). Its stages are Lean programs
(`PqTlsn.Circuit.RespCheck`): per record `respRecord_eval` (`A = rB` and the tag equals the received one); once per
session `respFold_eval`, which folds the seat's per-record MAC values with coin-tossed coefficients, and
`respMac_eval`, one IT-MAC check of the fold; per record `respGate_eval`, which releases the gated bytes only if both
pass. A seat caught by the MAC fails every record of the session; the batching adds about `1/p` to the soundness
error. A seat can only make the check fail, never pass a record that fails. The prover commits only
what its commit rule admits: handshake and application-data records through the first `close_notify`, none padded,
none failing its tag, and under `CHECK_CLOSE` ending in that `close_notify`. `Open` applies the same rule under the
released secret (`account::request::rule_step`, one function on both sides), so a committed record the rule refuses
was committed knowingly: FAULTED, recorded against the submitter. A failed or aborted check leads to no commitment,
never to FAULTED. The chain does not follow a server's `KeyUpdate` under the check: it opens every committed record
under the first application secret at the sequence number of its position, as the check read it, so FAULTED is the
commit rule's verdict on what the prover was shown. A record after a real `KeyUpdate` fails its tag there as it failed
in the check, so an honest prover does not commit it (the request expires: a checked request cannot be served by a
server that updates its keys mid-response), and a prover that commits it anyway is FAULTED. Judging it under the next
secret would let a server the requester runs seal those records under the old key, which the check passes, and fail
them under the new one, since ChaCha20-Poly1305 does not bind a ciphertext to one key (`sol/program/src/open.rs`,
`sol/client/tests/open_concludes.rs`).

Its cost: 56.0 MB more for three response records (201, 331 and 3 bytes) under the authenticated engine and 8.72 MB
under the asymmetric one (in process, `37c6377`), plus a server-key stage of about 140k AND once per session. The
batched MAC check since then cuts the verdict stage from 284,265 to 231,350 AND gates for three records (559,932 to
430,823 for six).

Run on a local validator (Agave 4.5, 2026-12-10, a stand-in TLS server behind a bit-flipping proxy, pool requests
under `--check tags-close`): the honest request was FULFILLED with the bond returned; with a bit flipped on the path
the prover refused to commit and the request expired with every amount back; a prover forced to commit a record its
check refused was FAULTED at record 1, and the prover fee, its builders' share and the bond went to the requester.

**The bond.** A pool prover posts a bond at `Claim` of a checked request, from its DREGG account into the escrow:
`SEAT_FEE + BUILDER_ON_SEAT`, what a FAULTED costs the requester. Only FAULTED forfeits it, to the requester; every
other outcome returns it at `Settle`, and a lapsed claim's comes back when the request reopens. A self-proving
requester posts none, and its FAULTED pays as NO_ANSWER does. The prover daemon serves checked requests only up to
its `max_bond` (default 0). There is no other bond.

What is attributable:
- under `CHECK`, to the submitter: a committed record failing its tag, a padded record, a content type other than
  handshake and application data, an alert other than `close_notify`, a record after `close_notify`, and under
  `CHECK_CLOSE` a stream that does not end in `close_notify`;
- to the seat: silence (EXPIRED, logged);
- to nobody: an unsealed session, a path that only delays, a truncation without `CHECK_CLOSE` (www.google.com sends
  no `close_notify`), a malformed handshake message the server itself sent,
  and every outcome of a request without `CHECK`. An on-path party that flips a bit of a checked response makes the
  check fail: the honest prover does not commit, and the request expires with every amount back.

**What a server's answer proves, and the port.** TLS authenticates a key, not a TCP port. A fulfilled request says
that a server holding a key the request accepts for its name (a pinned SPKI, or one its WebPKI certificate names)
answered this request; it does not say which port the prover connected to, and nothing the seat or the chain sees
could. Two services on two ports of one host behind one key are one server to a seat. A URL's port other than 443 is
in the request (`Host: name:port`, RFC 9110 7.2: `pqtlsn notarize`, the escrow page's template), so the template the
seat checks and the statement binds names the port the requester meant (`pqtlsn_tls::request::check_request` accepts
the name with or without a port); a prover that dials another port with those bytes is not caught. A requester whose
server shares its key between services on several ports should ask a question only one of them answers.

## 6. Policy: request shapes and disclosure

A request names its policy at creation; the program refuses a value it does not know and `account::answer` returns
it. No statement version is added for it: `H_C` names the request account, whose policy cannot change.
- the request shape (`REQUEST_SHAPE`): one joint record, a proved tail, or a prover-held tail;
- disclosure (`DISCLOSURE`): the full response, or a fact proved to the seat with its predicate (`FACT_POLICY`);
- when the prover is paid (`PROVER_PAY`, §4);
- the response check (`CHECK`, §5). The seat and the prover each refuse a session that runs less than the request
  demands.

One table, `pqtlsn_sol_wire::combos`, says which combinations of a policy, the session that serves it and the
deployment that carries the session exist, and for every other who refuses it, where, and with which message. No
component keeps a rule of its own: the program at `CreateRequest` and `Commit`, the seat at its hello, the prover
before it dials and its daemon before it claims, and the pages decide by that table (`docs/COMBINATIONS.md` prints it
whole; `sol/client/tests/matrix.rs` runs every supported policy end to end and asserts each refusal on its boundary).
The policies it takes, printed from it (CI fails if this list is stale):

<!-- combos:policies -->
- pool, full, joint: engine authenticated or asymmetric; check off, tags, tags+close; prover paid on-answer or on-match; seat daemon, attested, browser.
- self, full, joint: engine authenticated or asymmetric; check off, tags, tags+close; prover paid on-answer; seat daemon, attested, browser.
- self, fact, joint: engine asymmetric; check off; prover paid on-answer; seat daemon, attested, browser.
- self, fact+subject, joint: engine asymmetric; check off; prover paid on-answer; seat daemon, attested, browser.
- self, full, proved-tail: engine asymmetric; check off, tags, tags+close; prover paid on-answer; seat daemon, attested.
- self, full, prover-tail: engine authenticated or asymmetric; check off, tags, tags+close; prover paid on-answer; seat daemon, attested.
<!-- /combos:policies -->

A fact asks one query, or two with the subject flag (query 1 the subject). A share release for a fact request is
refused.

**Shapes.** A joint request is one TLS record made inside the computation, at most 16,383 bytes, at about 163 AND
gates a byte. For larger requests, in mode A:
- the *proved tail*: a client `KeyUpdate` ends a joint head; the seat seals the public tail under the next key and
  proves its keystream to the prover in zero knowledge before the prover sends it (3.93 MB request phase at 10 kB,
  9.95 MB at 100 kB). The head ends with the line holding the last private byte, so the tail is every later header
  and the body, and nothing on the wire binds its length: a seat that is also on the network path can send another
  tail of any length (its own headers, `Content-Length` and body) under the requester's credential and request line,
  once per session, unseen; one always on the prover's path can do it every session. A proved tail with no private
  byte would put the request line in the tail too, and is refused. The seat reveals its inputs
  only after `Seal`, which keeps the tail key from the prover until then. A client KeyUpdate as a key boundary is in
  *Proxying is Enough* (ePrint 2024/733, fn. 2).
- the *prover-held tail*: a private body nobody attests but by its length.
Under a tail shape a 408 concludes NO_ANSWER, since the prover sends the last records itself and could provoke it.

**Facts proved to the seat.** Mode A, two parties, the asymmetric engine, one joint record.
1. The requester commits and uploads the ciphertext as usual, with no pad.
2. It posts the fact (`PostFact`): the predicate's output, the subject under the subject flag, and the response's
   `Date`.
3. The seat checks the records against `R`, every tag under the keys the session fixed, runs the extractor over the
   response with the one hidden field, and verifies the proof of the predicate.
4. The seat signs `FactRelease` over the digest the submitter posted.
5. The program concludes FULFILLED with `RESULT_KIND = KIND_FACT`, the output byte, `RESULT_DATE` = the response's
   `Date`, and under the subject flag the subject as result row 1.

No share is released, so the response is never public, but the chain checks nothing of it: the fact is the seat's
word. The seat learns the whole response but one field (headers, every other key and value, the hole's position and
length) and the output; the predicate and its constant are public. This is DECO's context integrity (§5.2) and
Chainlink's "skeleton with redacted scalars" (DECO Research Series #3, 2023), in the "skeleton revealed" category of
Malvai et al. (ePrint 2024/562): weaker in privacy than DECO's own.

*The hole is the value at the pointer.* The seat runs the extractor a byte at a time over the skeleton and, at each
hole position, feeds every byte of the hole's class from every state the hole can reach: each must move to a known
next state and write only itself at its position; the rest of the response must bring all final states to one
(`fact.rs` `hole_certificate`). `lean/PqTlsn/FactHole.lean` (`hole_is_value`) proves that these checks imply the
property for every completion of the hole, over a model of the extractor as a control state and a write-only value
buffer. That the real `Extractor::feed` writes `out` only while feeding is read off
`pqtlsn-sol-extract/src/lib.rs` and checked at each visited state, not proved.

*Binding a fact to the requester.* Without a subject, a fact is about whichever credential is in the template: anyone
holding a rich credential can prove "balance at least X". With the subject flag (bit 7 of `FACT_POLICY`'s first byte)
the request has a second query, a member of the same JSON object naming the account (`Query::same_object`). The seat
reads the subject and the `Date` from the skeleton and signs only if the posted fact carries the same
(`fact::fact_release`). A consumer checks the subject against the party it serves (`sol/consumer/src/fact.rs`
`check_fact`).

## 7. Trust, per configuration

Common to every configuration. The program checks itself: the release signature over the stored commitment;
`masked ⊕ pad` against `sats_commit` and the pad against `pad_commit`; every record's tag under keys it derives;
that the opened bytes are the sealed buffer; HTTP framing and extraction, with a full JSON tokenizer; the statement's
program, cluster (the genesis the seat's owner declared at `CreateSeat`), request, submitter, `server_id`, template,
engine, policy, and its time within 300 s of the chain's clock. When the session ran relative to the claim is not
bound. The assumptions: ChaCha20-Poly1305 tags, Keccak-256, Jorts Everyday80 one-time unforgeability (80-bit
quantum), the seat's WebPKI roots and the server certificate's signature (classical), a uniform pad, and the notary's
own (README, "What the proofs assume"). Classical parts: the server's certificate, every Solana signature, consensus,
the silent-OT setup. The response is public after RELEASED. Each party trusts the RPC provider it uses for its view of
the chain; a dishonest RPC provider is outside what this design defends against.

What each property of a configuration adds to that, printed from the table's trust statements
(`pqtlsn_sol_wire::combos::TRUST`; CI fails if this is stale): each row with the combinations the table has it in, so
no row describes a configuration the code refuses. A combination has its mode's row, its engine's, and every other
row that applies to it; "unchanged" means what its other rows say.

<!-- combos:trust -->
| Configuration | Exists with | A forged answer needs | Also |
|---|---|---|---|
| Self-proving (mode A) | mode self | the submitter (the requester) and the seat together | The requester is fooled by nobody but itself; consumers trust the pair. |
| Pool (mode B) | mode pool; disclosure full; shape joint | the claimant and the seat; a seat's operator can claim with a fresh key, so in effect the seat alone | A pool answer is as good as its seat. The prover sees every request byte. Extra prover keys add nothing. |
| Authenticated engine | disclosure full; shape joint, prover-tail; engine authenticated | unchanged | Nobody reads the response before it is committed. |
| Asymmetric engine | engine asymmetric | unchanged | A deviating prover can read the response early, walk away and retry: rerolling is not prevented. |
| Proved tail | mode self; disclosure full; shape proved-tail; engine asymmetric; seat daemon, attested | the same pair; the seat alone if it is on the prover's network path | That seat can send another tail (every header after the credential's line, and the body, at any length) under the requester's credential and request line, unseen: a proved-tail answer is as good as its seat. |
| Prover-held tail | mode self; disclosure full; shape prover-tail; seat daemon, attested | unchanged | The body is attested only by its length. |
| Fact | mode self; disclosure fact, fact+subject; shape joint; check off; engine asymmetric | the submitter and the seat, with no on-chain check of the response | The seat sees all of the response but one field; the response is never public. |
| Fact without a subject | mode self; disclosure fact; shape joint; check off; engine asymmetric | unchanged | The fact is about whoever's credential is in the template, not about the requester. |
| Response check | disclosure full; check tags, tags+close | unchanged | Adds attribution (FAULTED) and, for a pool request, the claimant's bond. |
| Attested seat (section 8) | seat attested | the submitter and a seat whose measured code misbehaves, or a broken TEE (Intel, the cloud's firmware, physical access, side channels) | Removes trust in the seat's operator, adds a vendor. |
<!-- /combos:trust -->

**A reader combining k one-seat sessions (§9)** needs as many seats as its rule to be fooled: k under `agree`, a
majority under `median`, q under a tally. Only if the seats have different operators; values that change between
fetches make honest seats disagree.

**Server keys.** A request pins the server's name and key. A reader of the feeds pins keys by default; name-only is an
explicit opt-in, exposed to anyone holding a WebPKI-valid key for the name.

**Not claimed:** that the prover cannot learn the response before committing (asymmetric engine); when a session ran,
beyond its time; that the response is private (share release); that a fact without the subject flag is about the
requester.

**What the seat sees of a session that never completes.** The prover garbles its request's first record with the seat
(the `garble-request` phase) as soon as its ClientHello is written, before the server's flight is read or checked,
and in a prepared session (`limits.prepared`, `docs/RUNNING_A_SEAT.md`) before the `bind` names the request. That
phase carries the server name and the redacted template: every public request byte and the position and length of
each private range. The seat the prover pinned (`remote::SeatKey`; the sealed link keeps it from the carrier)
learns these even if the server never answers, the bind is refused or never sent, or the request is never created.
It would learn the same from a session that completes; what is new is that it learns them for one that does not.
Private request bytes are never in it: they enter only as the prover's inputs when the stage runs.

## 8. Attested seats (an option, not the default)

A seat's promise not to share its key share cannot be proved cryptographically. A seat held inside attested
hardware lets anyone with a TEE serve with no registry and nobody's permission, and lets a consumer accept "any seat
whose attestation names this measured seat code" without naming seat keys. It adds a trusted vendor, so it is an
option a consumer chooses; §7's other rows do not depend on it.

Prior work: on-chain verification of Intel's DCAP chain is Automata's (EVM, deployed on many chains; a Solana DCAP
framework since 2025-02, using the same secp256r1 precompile with proofs for the certificate chain over several
transactions), and Flashbots' Flashtestations registers a TDX-attested key on EVM, the same design as this one.
Ours: registration in one transaction whose signatures the precompile checks (a collateral document too large for
one transaction is checked by the program in software, below), and the same `no_std` checker run on-chain and by
readers.

**What is attested.** The quote's `REPORTDATA` is
`SHA-256("pqtlsn/seat-attest/v2" ‖ program ‖ genesis ‖ Jorts pk (40) ‖ Keccak-256(ML-DSA-87 link pk)) ‖ slot hash`
(`pqtlsn_attest::binding`).
- The Jorts key names the seat, because a key the program holds a record of is never taken by another seat.
- The link key is what makes the far end of a prover's link the attested process and not its host: the quote
  binds the key's hash, `RegisterAttestedSeat` refuses a quote whose link key is not the seat account's, and a
  prover runs only with the seat account's (§2).
- The slot hash is a recent entry of the cluster's `SlotHashes` sysvar. Nobody knows it before its slot, and the
  program accepts the quote only while the sysvar still lists it (512 slots, about 3.4 minutes): a quote is
  registered within minutes of being made or not at all, and every registration shows a TD holding the key then.
- The measurement (version 2) is `SHA-256("pqtlsn/measurement/v2" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2 ‖ RTMR3 ‖
  MRCONFIGID ‖ MROWNERCONFIG ‖ TDATTRIBUTES ‖ XFAM)`: the TD firmware, the machine shape, the seat image, and every
  launch setting the host chooses, so one measurement is one configuration (version 1 left the last five out). The
  image carries the seat's configuration (RPC endpoints, roots), so a measurement pins those too. `MROWNER` is the one
  host-set field left out: Google Cloud sets a different value for every instance, so no published list could hold
  it. It is recorded beside the measurement as a label the host chose, not as proof of one instance: a host can
  launch another TD with the same value. The platform pin is the hash of the PPID (from Intel's PCK certificate).
- Keys are made inside at boot and nothing is sealed: a reboot is a new key and a new seat, so a host can never hand
  an old journal back to a live key. Nor can it copy a running seat: the checker refuses a TD whose `MIGRATABLE`
  attribute is set, and the TDX module exports a TD's state only for a migratable TD
  (`docs/RUNNING_AN_ATTESTED_SEAT.md`, "One running copy"). An attested seat does not rotate: the program refuses it
  (`RotateSeatRoot`), so its key is the one its attestation names, for good.

**Checked on-chain (Intel TDX)** (`sol/program/src/attest.rs`, the check in `crates/pqtlsn-attest`, the layouts in
`pqtlsn_sol_wire::attest`):
- The program pins the Intel SGX Root CA key. Anyone may post Intel's collateral (the PCK CA and TCB Signing
  certificates, the root and PCK CRLs, the TCB info per FMSPC, the TD QE identity); everything is checked under
  Intel's keys, and an item is replaced only by a strictly newer one. Of Intel's two TCB evaluation sets (`standard`,
  which lags a year, and `early`) the program keeps whichever posted one has the higher number, so the chain follows
  `early` once anyone posts it, and `pqtlsn-sol tdx-collateral` fetches `early`. The TCB Signing certificate a TCB
  info or QE identity was verified under is kept beside it and checked against the root CRL again at every
  registration; once it is revoked or expired its documents stop counting and any valid document may replace them.
  A document's validity may not exceed 35 days nor its evaluation number 4,096.
- A document too large for one transaction with the precompile goes through a buffer (`TDX_BUFFER_WRITE`, then
  repeated `TDX_BUFFER_POST`, each running 22 bits of a software P-256 verification, `pqtlsn_attest::ladder`). Intel's
  TDX TCB info for FMSPC B0C06F000000 was 5,524 bytes on 2026-12-10: 2 writes and 12 posts, 10.67M CU; one platform's whole collateral (two CA certificates, two CRLs, the TCB info, the QE identity) is 19 transactions and 10.75M CU in all, at most
  0.99M in one (LiteSVM, production build). `pqtlsn-sol tdx-collateral post` picks the path by size.
- A seat's owner registers its quote in one transaction: the precompile verifies the PCK leaf under its CA, the QE
  report under the PCK key and the TD report under the attestation key, and the program runs the rest of DCAP (CRLs,
  the QE identity, the TCB level as `dcap-qvl` 0.7.1 matches it, the TDX module identity, for a TD 1.5 report the
  current TCB `TEE_TCB_SVN2` as well as the launch TCB, a converged status of at most SWHardeningNeeded, no debug TD
  or QE, the binding). The collateral it is checked against must be at most 7 days old (Intel's own bound is 30).
  `crates/pqtlsn-attest/src/verify.rs` lists where the check is stricter than the library.
  Measured in LiteSVM (2026-12-11): a registration is one transaction of 3,124 bytes and 31,621 CU for a test-PKI
  quote (3,277 bytes and 52,370 CU with `CreateSeat`; a renewal 28,214 CU); Phala's real quote on the production
  build runs to its last check, the binding, in 39,367 CU and 3,501 bytes.
- The result is the seat's attestation account (`PQSLATT3`, 512 bytes): measurement and its version, status, TCB date
  and evaluation number, Intel's advisory IDs for the matched TCB levels, the slot the quote was made after, the
  collateral's issue date, the platform (FMSPC, a hash of its PPID, its PCK certificate's flags, `MROWNER`), the
  evidence format and signature algorithm that admitted it, the root, link-key hash and endpoint hint.
- A registration counts for 2 days (`VALID_UNTIL`; the seat account holds the same time, `ATTESTED_UNTIL`), and an
  attested seat lands a release only while one counts. The first registration is the owner's, and only of a seat
  that never rotated and never released; from then on the seat never rotates. It registers a fresh quote before
  the two days end, with a key that holds no authority: anyone may renew a record with fresh evidence of the same
  TD. Which TD a record names (key, measurement, link key, root, platform, PPID hash, `MROWNER`) is fixed at its
  creation for everyone, the owner included, and a renewal never makes its appraisal worse (status, TCB date,
  evaluation number); only the owner moves the endpoint hint. So a seat on a platform Intel no longer accepts stops
  releasing within 9 days at worst (7 for the collateral, 2 for the registration).
- A consumer reads the record with `attested_answer` beside the `Answer`, with no seat account and no clock: by the
  rules above every release of an attested seat is the recorded key's, landed while a registration counted, so
  whether an answer is attested is fixed when its release lands. The seat's owner expiring or closing the seat
  afterwards, or its registration lapsing, changes nothing, and an attested answer does not expire; what refuses a
  past answer is the consumer's own policy (a measurement dropped, a floor raised). `attested_seat` answers the
  other question, whether a seat is attested now, for whoever chooses one to ask. The consumer then
  decides: its measurements, a TCB date and evaluation number floor, advisories it refuses, the platforms it pins
  (FMSPC, PPID hash; `MROWNER` as a host-set label), and a date after which it no longer accepts a classically signed attestation (`sol/consumer/src/attested.rs`).
  A second evidence format (Intel has said TDX gets ML-DSA attestation on later hardware only) is a new format number
  in the registration and the record; nothing recorded about seats admitted under this one moves.

**Checked off-chain.** `pqtlsn_attest::host` runs the same checker with RustCrypto. AMD SEV-SNP and AWS Nitro sign
with P-384, which Solana cannot verify in a transaction's budget, so they are checked off-chain only
(`crates/pqtlsn-tee-offchain`); the owner records the document's SHA-256 and URI in a `PQSLDOC1` account that no
consumer check reads.

**What it does not give:**
- Intel is trusted, and on a cloud so is the cloud's TD firmware (MRTD). TCB statuses are Intel's judgement.
- Physical attacks break it: memory interposers (BadRAM, Battering RAM, TEE.fail, 2024–2025) broke SNP and TDX and
  extracted attestation keys. A cloud VM beats owner-held metal for that reason.
- Side channels against non-constant-time code (garbling, the share arithmetic, ML-KEM) remain open to the host.
- The host controls the network, the clock and scheduling: it can starve or cut the seat (liveness only). The seat
  bounds its clock by the chain's and reads the chain over TLS from inside, under the roots its image pins.
- The attestation signatures are ECDSA: the TEE part is classical.
- A measurement means only as much as the reproducible build behind it.
- Two attested seats under one cloud account are one operator.
- Freshness is bounded, not guaranteed: registration refuses collateral older than 7 days and a registration lapses
  after 2, so for up to 9 days after Intel downgrades a platform or revokes a certificate a seat may still release,
  and for as long as nobody posts the newer collateral a new registration is checked against the old. Someone has
  to post: the operator's keeper does daily, and anyone else may. An answer released before a platform was found
  bad stays attested: no clock withdraws it, and a consumer's policy is what refuses it.
- Attestation says what runs, not where: any genuine TDX platform, or one under a memory interposer, can register.
  The record carries the platform's FMSPC and PPID hash so a consumer can pin the machines it accepts; nothing in the
  program does.

**Built:** the checker (it accepts real Intel quotes with their collateral and refuses tampered, expired,
out-of-date, debug and unbound ones); the instructions, the consumer check and the client; the seat's in-TD key
generation, quote and registration (`crates/pqtlsn-cli/src/attested_seat.rs`); Intel PCS collateral fetch and
posting (`pqtlsn-sol tdx-collateral`); a local end-to-end run with our own keys and a hostile host
(`seat/image/e2e/`); the release list with real boots (`seat/image/RELEASES.json`,
`docs/RUNNING_AN_ATTESTED_SEAT.md`).

## 9. Programs built on it

Each reads answers of the base program and adds its own rule. Each is on devnet, not on mainnet.

- **Registry sentry** ([`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md), `sol/sentry`). Keeps, per (crate, version), what
  crates.io's API said (the `.crate` file's SHA-256, the publication time, the yank), each from an answer whose
  response the chain decrypted and parsed, made under a pinned server key by a listed seat. Two readings of one
  version with one publication time and two checksums raise `CHANGED`; two publication times raise `REPUBLISHED`. An
  alarm says one of two readings is false or the registry changed its record, never which, so no money moves.
- **Lockfile attestation** ([`LOCKFILE_ATTESTATION.md`](LOCKFILE_ATTESTATION.md), `sol/lockfile`). A payer lists a
  deployed program's crates.io dependencies from its `Cargo.lock`, names the seats it accepts and deposits a DREGG
  bounty per missing reading. Every entry matched gives COMPLETE; an accepted seat naming another checksum gives
  FAILED. It says "these are the registry's files" and joins a verified build through the lockfile's digest.
- **Escrow** ([`ESCROW.md`](ESCROW.md), `sol/escrow`). Two named parties stake DREGG on a web value; the bet pins the
  question, each party's own seat and one to eight neutral seats. A party's own seat never counts for that party;
  the opponent's own seat outranks the neutral seats; contradictions and silence refund.
- **Feeds** ([`FEEDS.md`](FEEDS.md), `sol/feeds`). Topics and their latest readings per seat, sponsorships with a
  bounty that rises with staleness, tallies, signed values, a `no_std` reader library and a fetcher. Each reader
  combines one-seat sessions under its own seat list, server-key pins and rule.

## 10. Limits and measurements

- **Responses:** at most `MAX_BUFFER` bytes of records (four 16 KiB records with overhead), in any record sizes. Only
  `TLS_CHACHA20_POLY1305_SHA256` opens on-chain.
- **v1 transactions** (4,096 bytes, SIMD-0385) carry release, write and open where the cluster has them; devnet has
  them.
- **With one seat**, a seat that posts a wrong share cannot be told from a silent one: the request expires and every
  amount returns.

**Measured** (LiteSVM, SBF v3, `sol/client/tests/e2e.rs`
`the_upload_is_the_commitment_measured_for_the_three_fixtures`, at `ab9da46` on 2026-12-10; compute units and
bytes do not depend on the machine; rent at the fixture's 5,080 lamports a byte
including the 128-byte overhead, about twice mainnet's):

| response | buffer | rent the prover fronts | legacy: commit + writes + seal | v1: commit + writes + seal | open | open CU |
|---|---|---|---|---|---|---|
| 330 B | 689 B | 4,150,360 lamports | 1 + 1 + 1 tx | 1 + 1 + 1 tx | 1 tx | 95k |
| 1.2 kB | 1,516 B | 8,351,520 | 1 + 2 + 1 | 1 + 1 + 1 | 1 | 168k |
| 16.5 kB | 16,897 B | 86,487,000 | 1 + 18 + 1 | 1 + 5 + 1 | 2 (max 1.23M CU each) | 1.53M |

The buffer is the records with their headers and tags (the fixtures carry two tickets and a `close_notify`) and a
32-byte head naming the request. `Commit` is 6k to 104k CU (it checks the buffer is fresh), a write 0.4k to 0.5k,
`Seal` 1.7k to 9.8k. Opening costs about 93 CU a byte and 23k a record; a response cut into one-byte records opens in
6 transactions. The release is 70k CU in a 1,178-byte transaction; settlement 9.6k CU. A seat account is 369 bytes.
The program's size, and what its deployment costs, are in [`sol/DEPLOY.md`](../sol/DEPLOY.md).

## 11. Attacks, and what stops each

Attacks on the base program and the sessions it orders, as of `9152265`. Each defence is described in the section
named, and the test named exercises it. The RPC provider is out of scope (§7), so attacks that need a dishonest one
are not listed. The programs built on the base state their own rules in their documents (§9).

| Attack | Defence | Where |
|---|---|---|
| The prover learns `SATS_0` early by deviating (asymmetric engine) and fabricates records | One commitment; the release signs over `R`; the seat reads `R`, then reveals, then checks the proof | §1, §3; `tests/asymmetric.rs` `asymmetric_prover_fabricating_records_gets_no_signature_under_chain_ordering`, `a_prover_that_learned_the_secret_early_commits_its_forgery_and_gets_no_release` |
| The prover reads the response before committing and walks away or retries (asymmetric engine) | Not prevented; the engine is in the statement and `account::answer` | §1, §7 |
| The seat, with a party on the prover's path, seals records of its own | The prover's pad, committed in the computation and published only at `Seal` | §1, §2 |
| A release reused for another commitment | The release digest names program, request, `D`, `R`, `n` and `masked` | §3; `sol/client/tests/e2e.rs` `a_release_signed_for_another_commitment_is_refused` |
| A Jorts leaf signs twice | The seat's synced journal; the program's used-leaf bitmap; a key is accepted once in the program's life | §2, §3; `a_reused_leaf_is_refused_and_stake_and_slashing_are_gone`, `a_key_is_accepted_once_so_a_leaf_never_signs_twice` |
| A quantum forger of releases | Jorts Everyday80, at least 80-bit quantum | §3 (a parameter) |
| Another request in place of the template | The template digest in `H_C` and in the account; one joint record; the request-tag check | §1, §5 |
| Truncated or prefixed request records | One joint record; no proper prefix of a request in the grammar is a complete request; a 408 under a tail is NO_ANSWER | §6 |
| A skewed Poly1305 share makes a valid tag for another request | IT-MAC commitments and the garbled recurrence check (`reqtag`) | §5 |
| A notary skews garbled labels to learn the prover's inputs | Garble-then-Prove's equality test after each stage | README, "Evaluation core" |
| A consumer reads an answer whose seat, requester, mode, engine or policy it did not want | `account::answer` returns them; the consumer checks | §2, "Reading an answer" |
| A consumer reads matched rows of an UNANSWERED request as values | `account::result` returns rows only for FULFILLED | §2 |
| A stale answer replayed to a consumer | The example consumer refuses an answer no newer than the last it used | `sol/consumer/src/lib.rs` |
| A seal at the deadline slot, after the seat stopped reading | `Seal` requires `slot < deadline` | §2; `a_seal_on_the_deadline_slot_is_refused` |
| A RELEASED request nobody opens; a settled request nobody closes | Settlement after `OPEN_GRACE`; anyone closes after `CLOSE_GRACE` | §2; `a_released_request_nobody_opens_settles_after_the_open_grace`, `anyone_closes_a_settled_request_after_the_close_grace` |
| Claim and sit on a pool request | The claim lapses after its window and the request reopens; a named prover | §2; `a_lapsed_claim_reopens_the_request_and_a_second_prover_fulfils_it`, `a_pool_request_is_joint_and_only_its_named_prover_claims_it` (bounded, not prevented) |
| A seat closed and re-created at its address with another key | Content address and tombstone | §2; `a_closed_seat_cannot_come_back_at_its_address` |
| A third party creates a seat account naming another's seat keys | A seat serves only seat accounts its owner made; a Jorts key is accepted once in the program's life | §2 |
| A seat that spoils sessions is paid from NO_ANSWER | Without the check NO_ANSWER pays nobody | §4 |
| A pool prover seals a private tail or a fact | The table takes a pool request only joint and fully disclosed (`PoolTail`, `PoolFact`) | §6, [`COMBINATIONS.md`](COMBINATIONS.md) |
| The seat is silent or posts a wrong release | EXPIRED, every amount back (one seat cannot be told from a silent one) | §4, §10; `committed_but_never_released_is_the_seats_silence_at_the_deadline` |
| A path party flips, alerts or resets the response | NO_ANSWER moves nothing; under the check the prover does not commit | §4, §5 |
| A fact accepted on the seat's word alone | The submitter posts the fact first and the release signs the posted digest; the chain checks nothing else of the response | §6; `a_fact_concludes_only_on_the_value_the_submitter_posted` |
| A hidden field changes how the response parses | `hole_certificate`; `hole_is_value` proved over a model of the extractor | §6 |
| A borrowed credential proves a fact about the requester | The subject flag binds the fact to a field naming the account; without it the fact is about the credential's holder | §6; `a_fact_with_a_subject_concludes_with_the_subject_as_row_1_and_the_date`, `tests/asymmetric.rs` `a_fact_posted_with_another_subject_gets_no_release` |
| A flash balance proves a fact | Not prevented | §6 |
| The seat learns the response but one field (fact) | Stated | §6, §7 |
| The seat seals another proved tail | The tail proof, checked before the prover sends a byte | §6; `tests/proved_tail.rs` `a_substituted_tail_is_refused_before_anything_is_sent` |
| A seat on the prover's network path replaces a proved tail | Not prevented: a proved-tail answer is as good as its seat; refused for pool requests | §6, §7 |
| A second request after a prover-held tail | `Connection: close` and an exact `Content-Length` in the grammar | §6; `pqtlsn_tls::request` |

## 12. Parked designs

**Several seats per session on-chain** (parked 2026-12-09). Sessions with `t`-of-`n` seat sets, Shamir shares of the
masked secret and on-chain reconstruction were built and run (the last commit with all of it is `736b447`). They were
cut because:
- every seat computes, so one seat that stops before the commitment spends the session, and a threshold helps only
  after it;
- a seat releases on its own reading of the chain, so with `t < n` seats that release over a commitment that never
  lands give the prover enough shares: chain order then holds only against fewer than `2t − n` corrupt seats;
- with `t = n` a wrong share cannot be located without per-seat share commitments in the statement, which were not
  built;
- the fee rule could not pay for computation the chain does not see without paying idle seats;
- one 2-of-3 session moved more than ten times the traffic of three independent one-seat asymmetric sessions.
What replaces it: a reader that combines independent one-seat sessions on seats it believes have different operators
(§7, §9). The off-chain quorum (README) is unaffected. A return needs a use that one-seat sessions cannot serve (a
request the server answers only once), an MPC that completes with seats gone, and a release that is safe when a seat's
reading is wrong.

**Mode T** (parked 2026-12-10). The seat would release its share of the single-use ML-KEM decapsulation key after the
commitment, and the program would re-derive the whole session: decapsulation, the key schedule, `CertificateVerify`,
`Finished`, request and response. Nothing was built. It was parked because it does not reduce who must be trusted (a
forged answer still needs the prover and the seat; only the check of the server's identity moves on-chain), it keeps
the MPC, its on-chain cost is large (ML-KEM decapsulation, the whole transcript with certificates, X25519), and many
certificates are RSA, which the chain could not verify when checked. A return needs a consumer that will not accept a
seat's word for the server's identity but will accept its share.
