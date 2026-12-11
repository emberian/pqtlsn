# sol-pqtlsn: design

A Solana program asks an HTTPS API a question. A prover answers it in a pqtlsn session with **one seat**. The program
then decrypts the server's response and extracts the value itself.

The seat never sees the response and signs nothing about its content. What it signs is the release of its key share,
and it releases only after the response's ciphertext is fixed on-chain.

This is the builder's reference. Each part carries one of these marks:

| Mark | Meaning |
|---|---|
| (none) | **built**: on `main`, with tests |
| **in flight** | in the shared tree, not yet on `main` |
| **ruled, not built** | decided by the owner; no code yet |
| **open** | an unanswered question |

Byte layouts are in [`LAYOUTS.md`](LAYOUTS.md), which is generated from `crates/pqtlsn-sol-wire`. The layer above (topics and
their latest readings per seat, sponsorships, tallies with k and q, signed values, a reader library and a fetcher) is
built in `sol/feeds` and described in [`FEEDS.md`](FEEDS.md); the escrow example is `sol/escrow`. The full
design, written for a hostile reviewer, is `pqtlsn-research/SOL_PQTLSN_DESIGN_v4_2026-12-09.md`. It carries the open
questions, trust statements, economics and attack table, and its §9 rules on every point of two outside critiques.

Where this document and the code disagree, the code is right and the document is the bug.

## 1. Parties

| Party | Holds |
|---|---|
| **Requester** | A Solana key and the fee escrow. In mode A it is also the prover. |
| **Prover** | Its share of the joint ML-KEM key, the TLS socket, the request's private bytes (mode A only), the pad on the released secret, and the response ciphertext until it is uploaded. |
| **Seat** | An ML-DSA-87 link key, which authenticates MPC links and signs receipts. A Jorts Everyday80 key with a synced leaf journal, which signs on-chain releases. Its share of the joint key, and after the session `SATS_0 ⊕ pad`. |
| **Program** | The request, then the statement digest, the response buffer, the release and the result. |
| **Server** | An ordinary TLS 1.3 server, unmodified. |

**One seat per session.**
- The on-chain path takes one seat. Sets of several seats (t-of-n) were cut. What they were, what worked and what a
  return would need is in `pqtlsn-research/MULTI_SEAT_ON_CHAIN_PARKED_2026-12-09.md`.
- The multi-party engines stay for off-chain receipts.
- A forged answer needs the submitter and the one seat, and those need not be two people (§5): one seat is one trust
  root. Anything stronger is a reader combining one-seat sessions whose seats it believes have different operators
  (FEEDS.md).
- **In flight** (the one-seat lane, in the shared tree, not yet on `main`): the multi-seat paths are being removed,
  and the request names a **seat account** instead of a seat set (request magic `PQSLREQ8`, seat `PQSLSEA1`). `main`
  still has the seat set `PQSLSTS5`. LAYOUTS.md follows whichever is on `main`.

**The seat account (in flight).**
- Its owner creates it (`CreateSeat`, signed by the owner) and closes it whenever it chooses (`CloseSeat`). Requests
  others create naming it hold nothing up (review 2.3): a request naming a closed seat is never released and expires as
  any unreleased request does, its escrow back to its requester; one the seat released before the close settles as
  usual. No third party can make a seat sign for something it did not choose, nor keep it from retiring.
- It is paid its seat fees directly at settlement.
- Its address is the PDA of the digest of the owner, the genesis, the first key and its first expiry.
- A closed seat leaves a 40-byte tombstone, its magic and its owner: a pinned address never names another key, and the
  owner is still paid for the releases the seat made. Later keys come only from the seat's own signed rotation.
- An expired seat is dead: rotation requires a live key.
- A Jorts key is accepted once in the program's life (a permanent record, `account::key`, made at creation or rotation):
  a seat cannot rotate back to a key it held, its current one included, nor a second seat take a held key, so no
  leaf's bitmap bit is ever cleared under the key that spent it.

`SATS_0` is the server application traffic secret. Before the release nobody holds it: the seat holds `SATS_0 ⊕ pad`
and the prover holds the pad.

## 2. Modes

**Mode A (`MODE_SELF`): the requester is its own prover.** The request is created already claimed by its creator, with
no claim window and no prover fee. The seat is the relying counterparty's, or a public seat. A credential stays in the
requester's process: it is a private part of the one request record, which is encrypted inside the computation.

**Mode B (`MODE_POOL`): a pool prover serves a requester that cannot run one**, such as a program asking by CPI.
- Public data only, since the prover sees every request byte. The request stores the template's bytes, and the program
  checks them against the digest.
- Any prover may `Claim` the request, or only the one it names (`PROVER`). A claim posts nothing, except under the
  response check (`CHECK`, §6): there FAULTED is an outcome the chain attributes to the submitter, and the claim posts a
  bond that only FAULTED forfeits.
- A claim that lapses with nothing sealed reopens it: the next `Claim` takes the request directly (it performs the
  reopening), or `Settle` reopens it. A prover that wants a lapsed request needs nobody else's transaction, and
  `pqtlsn prover-daemon` lists lapsed claims beside open requests and takes them.
- Claim-and-sit is not prevented, only bounded: a key that claims and walks holds an unnamed request for one claim
  window per claim, at the cost of a transaction each, and any prover may take it after. Free keys and no bond mean an
  open pool's liveness is a race among provers; a named prover trades that race for a single point of liveness (only
  it may claim, for the whole deadline). Keep claim windows short, and reissue a request whose prover sits.
- The request is joint: a pool prover is a stranger, and a tail shape would let it, or the seat on the path, choose
  the question's body.
- It discloses the response: a fact is about the credential that fetched it, which is the requester's own, so a fact
  is self-proving only (`CreateRequest` refuses a pool fact, `MODE`).

**Public data in the layer above** is read from independent one-seat sessions, which each reader combines under its own
seat list, its own server-key pins and its own k (FEEDS.md).

## 3. Flow

| # | Who | What | State after |
|---|---|---|---|
| 1 | requester | `CreateRequest` (tag 42) carries: the server name and the SHA-256 of its key (the program computes `server_id`); the template digest (bytes required in pool mode); URL; one to eight queries; the policy (§7), including when the prover is paid (`PROVER_PAY`); prover fee; seat fee; deadline; claim window; the named prover (pool, optional); the seat. The requester escrows `prover_fee + seat_fee` and the builders' 5% of each (§6); the builders' associated token account must exist. | A: CLAIMED; B: OPEN |
| 2 | prover (B) | `Claim` (tag 7), on an OPEN request or one whose claim lapsed unsealed | CLAIMED |
| 3 | prover ↔ seat | Links use ML-KEM-1024 and ML-DSA-87. The seat refuses unless the request is CLAIMED and before its deadline, its policy is one the seat implements, the request's seat holds this seat's key and owner, and the seat fee is at least the seat's own minimum. | |
| 4 | prover + seat | Joint key generation and decapsulation, then the handshake. The seat checks the certificate chain against the pin, plus CertificateVerify and Finished. The application stage gives the seat `SATS_0 ⊕ pad`, and both parties `sats_commit` and `pad_commit`. One request record is encrypted inside the computation, after the seat checks the request against the account's template. | |
| 5 | prover | `Commit` (tag 8): the statement and the buffer length; the program stores the statement's pad commitment. In the same transaction the prover creates the buffer with `CreateAccountWithSeed` (base = submitter, seed = `request::buffer_seed`). | CLAIMED |
| 6 | prover | `Write` (tag 23) at offsets, in any order. Then `Seal` (tag 24) checks that every record header is `17 03 03` and that the records tile the buffer, and fixes `R = Keccak-256(records)` and the record count, and takes the pad and salt that open the pad commitment (zero under a fact), strictly before the deadline slot. The pad comes only once `R` is fixed: with it, the seat's `SATS_0 ⊕ pad` is the secret. | COMMITTED |
| 7 | the seat | Reads its own statement digest and `R` in the account. Under the asymmetric engine it then reveals its inputs and checks the prover's proof. Then it journals, signs over the `(D, R, n)` it read, and posts `Release` until the account shows it. | RELEASED |
| 8 | anyone | `Open` (tag 25): ChaCha20-Poly1305 per record, HTTP/1.1 framing, extraction for every query; under `CHECK`, the prover's commit rule on every record. 330 bytes take one transaction; 16.5 kB take two. It always concludes. | FULFILLED / UNANSWERED / NO_ANSWER / FAULTED |
| 9 | anyone | `Settle` (tag 12). Then `CloseBuffer` (tag 26), which returns the buffer's rent to the submitter, and `CloseRequest` (tag 13), which returns the rent to the payer and delivers whatever the escrow still holds to the requester: the requester may close at once, anyone after `CLOSE_GRACE` (216,000 slots) past the settlement (`SETTLE_SLOT`). | settled |

The seat may release until `release_end = max(deadline, commit_slot + 150)`.

| State | Meaning |
|---|---|
| OPEN | a pool request waiting for a prover |
| CLAIMED | the submitter is fixed; after `Commit` and before `Seal` the buffer is being written |
| COMMITTED | sealed; the seat releases |
| RELEASED | secret recovered; anyone opens. After `release_end + OPEN_GRACE` (216,000 slots, about a day) it settles unopened, paying the seat and returning the prover fee; nothing opens it after. |
| FULFILLED | a whole HTTP response, and every query matched |
| UNANSWERED | a whole HTTP response that some query does not match. The first failing query (`RESULT_QUERY`), its code and the response's `Date` (`RESULT_DATE`, or 0) are recorded. |
| NO_ANSWER | no HTTP response: a bad tag, truncation, a fatal alert, or a malformed TLS layer; also a 408 under a tail shape. Under `CHECK` only what the server sent behind valid tags (a malformed handshake message, records after its `KeyUpdate`) and, without `CHECK_CLOSE`, a truncation |
| EXPIRED | `RESULT_CODE` 1: not sealed by the deadline. 2: no correct release by `release_end`. |
| FAULTED | under `CHECK`: a committed record the prover's own commit rule refuses (`RESULT_CODE` = `record << 8 | kind`: a bad tag, padding, a content type, an alert, a record after `close_notify`, or under `CHECK_CLOSE` no `close_notify` at the end) |

**Several queries are all or nothing.** A request is FULFILLED only when every query matched. Read results with
`account::result`, which returns rows only for a FULFILLED request; the matched rows of an UNANSWERED one are not
values.

**A negative.** The only usable "the server had no such value at this time" (`account::negative`) is all of these:
- an UNANSWERED request with `RESULT_DATE ≠ 0`;
- `RESULT_CODE` 48 (pointer absent), 46 (another type, including `null`) or 45 (not a scalar), at the query the
  consumer designates;
- every other query matched.

A non-200 status, a challenge page or a wrong content type never qualifies: each fails earlier, and a non-200 status
fails before any `Date` is read.

**The deadline slot.** `Seal` requires `slot < deadline`, and the seat refuses a commitment at `slot ≥ deadline`, so
no seal lands that the seat will not release on. `CreateRequest` refuses a deadline more than `MAX_DEADLINE_SLOTS`
(about a year) after its slot, so `release_end`, the open grace after it and the close grace after `Settle` are all
slots that come: every request becomes **eligible** to settle and close. Eligible, not settled: `Settle`,
`CloseBuffer` and `CloseRequest` are transactions someone sends, and nobody is paid to send them (a reward for them
would be farmed: anyone could create requests to collect it).

**Who finishes a request.** Each party's own software sends what pays it or returns its rent (`crates/pqtlsn-cli/src/finish.rs`):

| Party | Sends | Why it is in its interest | Software |
|---|---|---|---|
| prover (pool) | `Open` of a released response; `Settle` once eligible; `CloseBuffer` of its buffer, and of the orphan upload of a claim that lapsed | an opened FULFILLED (or UNANSWERED under `PAY_ON_ANSWER`) pays its fee; the buffer's rent is its own | `pqtlsn prove`, `pqtlsn prover-daemon` (every poll, for every request it claimed) |
| seat | `Settle` of a request it released, once concluded or past the open grace | it is paid at settlement | `pqtlsn notary-daemon` with `chain.settle_cmd` |
| requester (mode A) | everything above, then `CloseRequest` | its answer, its rent | `pqtlsn prove` |
| requester (pool), payer | `CloseRequest` | its rent, and any refund the escrow holds | `pqtlsn-sol close-request`, a consumer program's own close |

`pqtlsn prove` settles a request that concluded while it ran; one still waiting (released and unopened, committed and
unreleased) it reports with the slot after which it may settle (`settles_after_slot`). Nothing guarantees that any of
these parties acts: a request whose parties all walk away stays on-chain, its escrow and rent locked, until one of them
(or a stranger, at its own cost) sends the transaction. Only `Settle` and the stranger's `CloseRequest` after its grace
are open to anyone; neither pays its sender.

## 4. What the seat signs

- **Off-chain receipts:** ML-DSA-87 over the 482-byte statement `H_C` v6. The seat signs only a statement equal to the
  one it computed. Under chain order the statement names no response.
- **On-chain releases:** Jorts Everyday80 (868 bytes) over
  `Keccak("sol-pqtlsn/release/v1" ‖ program ‖ request ‖ D ‖ R ‖ n_records ‖ seat ‖ share)`. The program rebuilds the
  digest from the stored commitment and keeps a used-leaf bitmap per key.
- **Facts:** `FactRelease` (tag 29), over the fact digest the submitter posted, in place of the share (§9).

The seat:
- releases at most once per (request account, `D`);
- journals each signature, synced, before it leaves;
- has 1,023 releases per key, keeping the last leaf to sign its rotation;
- holds no stake, and nothing is slashed.

## 5. Trust

**One seat is one trust root.** The submitter and the seat need not be two people. A seat's operator can run its own
prover and claim the pool requests that name its seat (with a fresh key, which the chain cannot tell from a stranger's),
collect both fees, and forge. Naming an independent prover separates them only if the seat serves that prover and that
prover stays live. So a pool answer is as good as its seat and no better, and a consumer that needs more combines
sessions on seats whose operators it believes are different (FEEDS.md): extra prover keys add nothing.

**Forgery.** A forged answer needs the submitter together with the seat, or a broken assumption. The assumptions are:
- ChaCha20-Poly1305 tags;
- Keccak-256;
- Jorts Everyday80 one-time unforgeability (80 bits against Grover);
- the seat's WebPKI roots and the certificate signature;
- a uniform pad.

**What the chain checks itself:**
- the release signature over the stored commitment;
- `share ⊕ pad` against `sats_commit`, and the pad against `pad_commit`;
- every record's tag, under keys it derives;
- that the opened bytes are the sealed buffer;
- framing and extraction;
- the statement's program, cluster (the genesis its seat's owner declared at `CreateSeat`; the program has no other
  source, and the seat refuses RPC endpoints of another cluster), request, submitter, `server_id`, template, engine,
  policy and time (within 300 s of the chain clock).

**The chain view.** The seat reads `(D, R, n)`, then reveals, then releases over what it read, once per
`(request account, D)`. A view that lies makes it release early over an `R`; the prover, which learns the secret only
from the reveal, cannot then produce records hashing to that `R`. Commitment and endpoint count are the operator's
choice.

**Under test:** an outside critic argues that under the asymmetric engine the prover holds `SATS_0` early, so that a
lying view forges. The code's answer is that an honest garbler gets no `SATS_0` output, and a deviating one fails the
proof the seat checks before releasing. Both arguments are in design v4 §2.6, and a test is being written.

**Server keys.** A request pins the server's name and key. A consumer reading the layer above pins keys by default;
name-only is an explicit opt-in, and it is exposed to anyone holding a WebPKI-valid key for the name (FEEDS.md §4).

**Not claimed:**
- that the prover cannot learn the response before committing. A deviating asymmetric prover can, and it then gets no
  release; it may retry, and rerolling belongs to another layer.
- when a session ran, beyond its time;
- that the response is private;
- that a fact without the subject flag is about the requester: it is about the holder of the credential in the
  template (§9).

**Classical parts:**
- the server's certificate;
- every Solana signature;
- consensus;
- RPC;
- page delivery;
- the silent-OT setup.

## 6. Fees and outcomes

Fees are in DREGG (Token-2022); SOL pays transaction fees and rent. The requester sets an absolute prover fee (zero in
mode A) and an absolute seat fee. There is no configuration account, admin, treasury or burn, and every account's rent
returns to whoever paid it.

**The builders' fee.** On top of the two fees the requester escrows the builders' share of each: `BUILDER_BPS` = 500
basis points (5%), floored per fee (`request::builder_share`; a fee under 20 base units has none). `CreateRequest` stores
both amounts in the request (`BUILDER_ON_PROVER`, `BUILDER_ON_SEAT`) and `Settle` pays what is stored, so a later program
cannot change what a funded request pays. Each share goes to the builders only with the fee it is a share of, when that
fee goes to its worker; otherwise it goes back to the requester with the fee. Nothing is charged where nobody is paid, so
the rule below holds for the builders too. The receiving account is the associated Token-2022 account, for the pinned
mint, of a wallet fixed at build time (`SOL_PQTLSN_BUILDER`; mainnet default `J2pW9PQdkJTy2PTzdFUnYFHgbT8btCaY7ZqYHpMFJF5G`,
ember's); `CreateRequest` and `Settle` derive it and refuse any other account. `CreateRequest` refuses to fund a request
while that account does not exist or would refuse a plain transfer (clients create it with the associated token
program's `CreateIdempotent`: 170 bytes, 767,350 lamports at mainnet's rent of 2026-12-09, once per cluster); if it is closed or changed after funding, `Settle` returns
the share to the requester instead, so it can never hold a settlement up. Creating it in `Settle` instead was rejected:
`Settle` is permissionless and has no one to pay the rent, and a created account can still be changed to refuse a
transfer. The fee is the builders' own, not a treasury; the rate is a program constant and the wallet a build setting,
and the program is upgradeable on the clusters it is deployed to, so the upgrade authority can change both for requests
funded after an upgrade.

The seat refuses a request whose seat fee is below its own minimum (`"min_seat_fee"` in the daemon's `"chain"` block,
`--sol-seat-min-fee` in process; default 0), at its hello, before any work.

**When the prover is paid.** UNANSWERED is a whole, authentic HTTP response that does not match: a dated absence (a
usable negative), but also a 403, a 429, a 5xx or a challenge page, which say nothing about the value and which a
prover at a bad vantage point can produce. The chain sees the response, not whose fault it was, so the requester
chooses at creation, as part of its signed policy (`PROVER_PAY`, returned by `account::answer`): `PAY_ON_ANSWER` (0,
the default, for requests whose negative is meaningful) pays the prover for any authentic answer; `PAY_ON_MATCH` (1,
`pqtlsn-sol create-request --pay-on-match`; the consumer example uses it) pays it only for FULFILLED, so the prover
carries the server's errors and prices them (`min_prover_fee_on_match` in the prover daemon). The seat is paid for its
release either way: that is its work, and the chain sees it.

**The seat fee buys a release, not an attempt.** A prover can run a session with a seat and never seal; the request
then expires and both fees return to the requester. The chain cannot say whose fault an unsealed session was (the
prover's walk, the seat's silence, the network), so there is no attempt fee. A chain-ordered hello proves the
request's submitter: after its ML-DSA signature and the puzzle, the prover signs the session id (which names the request
account) with its Solana key, and the seat serves the session only if that key is the request's `SUBMITTER`, the key
that claimed it (the named prover, when the request names one) or the requester in self mode. A stranger therefore
cannot spend a seat's work on someone else's request. A seat's operator bounds attempts beyond that
(`docs/RUNNING_A_SEAT.md`): an allowlist of prover keys (`limits.provers`) or of prover keys bound to the Solana keys
they claim with (`limits.prover_accounts`), a session rate and failure budget per prover (`limits.per_prover`, keyed
on the proven Solana key under chain order: a new key must first claim a request on-chain), and the hello puzzle
(`limits.puzzle_bits`) against many keys.

**Refunds never hold payments up.** `Settle` reads the requester's token account only when the requester is owed
something, and pays it only if it is a plain DREGG account of the requester's that takes a transfer; otherwise the
refund stays in the escrow and `CloseRequest` delivers it. A requester that closes or changes its token account delays
its own refund, never the prover's or the seat's fee.

**What the token does and does not do.** DREGG is what fees and escrow are denominated in, and nothing else: no stake,
collateral, vote or slashing rests on it, and holding it earns nothing. The one bond (below) is a pool prover's under
the response check, the size of the seat fee it would waste, forfeited only for its own commitment. Security rests on the cryptography of §5
and on the seats a consumer chooses; the token secures nothing. A fixed supply is not a stable price: fees are fixed
amounts at creation, so a price move changes what a request is worth to its prover and seat (a seat may refuse at its
hello, a prover may walk before sealing), never what is escrowed. Operators set their minimums from off-chain quotes; the
program reads no price.

The rule: no escrowed amount moves from one party to another unless only that party's deviation reaches the outcome.

| Outcome | Prover fee | Seat fee | Builders' fee |
|---|---|---|---|
| FULFILLED | prover | the seat, if its release landed | 5% of each fee paid |
| UNANSWERED, `PROVER_PAY` = `PAY_ON_ANSWER` (the default) | prover | the seat, if its release landed | 5% of each fee paid |
| UNANSWERED, `PROVER_PAY` = `PAY_ON_MATCH` | requester | the seat, if its release landed | 5% of the seat fee; the rest to the requester |
| NO_ANSWER | requester | the seat, if its release landed | 5% of the seat fee; the rest to the requester |
| RELEASED, never opened, after `OPEN_GRACE` | requester | the seat | 5% of the seat fee; the rest to the requester |
| FAULTED | requester | the seat | 5% of the seat fee; the rest to the requester |
| pool claim lapsed, nothing sealed | — (the request reopens) | — | — |
| EXPIRED | requester | requester | none: all to the requester |

**The response check, and what is attributable.** A requester may demand the in-MPC response check (`CHECK`, byte 1001,
fixed at creation, returned by `account::answer`; `pqtlsn-sol create-request --check tags|tags-close`, `pqtlsn prove
--check`). It is opt-in because of its cost: 56.0 MB more for three response records (201, 331 and 3 bytes) under the
authenticated engine and 8.72 MB under the asymmetric one (in process, measured 2026-12-10), plus a server-key stage
of about 140k AND once per session. Under it the prover and the seat check every response record inside the
computation before the prover commits (`pqtlsn_mpc::respcheck`: the tag under the first application secret, the last
plaintext byte, a 3-byte alert's description; a seat can only make the check fail, never pass a record that fails), and
the prover commits only what its commit rule admits: records of handshake and application data through the first
`close_notify`, none padded, none failing its tag, and under `CHECK_CLOSE` ending in that `close_notify`. `Open` applies
the same rule to the committed records under the released secret (`account::request::rule_step`, one function on both
sides), so a committed record the rule refuses was committed knowingly: FAULTED, recorded against the submitter. Only
what the chain itself checks faults: a failed or aborted check leads to no commitment, never to FAULTED (review
POLY1305 §2.6). Records after a server's `KeyUpdate` are not judged, since the check ran under the first secret and a
requester choosing its own server could otherwise send a `KeyUpdate` and then a record under the old key, which the
check passes and the chain fails.

Payments on FAULTED: the prover fee and its builders' share back to the requester, the seat fee to the seat (its
release was honest work) with the builders' share on it, and in mode B the prover's **bond** to the requester. A pool
prover posts the bond at `Claim` of a checked request, into the escrow, from its DREGG account: `SEAT_FEE +
BUILDER_ON_SEAT`, what a FAULTED costs the requester, so the requester is made whole. Only FAULTED forfeits it; every
other outcome returns it with the prover fee's account (`Settle`), and a lapsed claim's comes back when the request
reopens (in the next `Claim`, or in `Settle`). A self-proving requester posts none and faults only against itself (its
FAULTED pays as NO_ANSWER does). The prover daemon serves checked requests only up to its `max_bond` (default 0).
Without `CHECK` nothing changes: a bad tag is NO_ANSWER.

What is attributable, then:
- under `CHECK`, to the submitter: a committed record failing its tag, a padded record, a content type other than
  handshake and application data, an alert other than `close_notify`, a record after `close_notify`, and under
  `CHECK_CLOSE` a stream that does not end in `close_notify`;
- to the seat: a silent seat (EXPIRED, logged), as before;
- to nobody: an unsealed session (the prover's walk, the seat's stall, the network), a path that only delays, a
  truncation without `CHECK_CLOSE` (a server such as www.google.com sends no `close_notify`), a malformed handshake
  message the server itself sent, records after the server's `KeyUpdate`, and every outcome of a request without
  `CHECK`. An on-path party that flips a bit of a checked request's response makes the check fail: the honest prover
  does not commit, and the request expires with every amount back to whoever posted it.

At 2026-12-09 prices (SOL $61.13, DREGG $0.0007032, mainnet rent 2,575 lamports a byte), a self-proving request at
330 bytes costs:
- the 300-DREGG seat fee ($0.21) and the builders' 15 DREGG on it ($0.011);
- 9 transactions ($0.003);
- a float of about 0.0091 SOL ($0.56), returned at close.

## 7. Policy

A request names its policy in `CreateRequest` (tag 47), signed by the requester as every field is. The program stores
it, refuses at creation a value it does not know, and `account::answer` returns it:
- the request shape (`REQUEST_SHAPE`): one joint record, a proved tail, or a prover-held tail;
- disclosure (`DISCLOSURE`): the full response, or a fact proved to the seat, with its predicate (`FACT_POLICY`, in
  clear);
- when the prover is paid (`PROVER_PAY`): for any authentic answer, or only when every query matched (§6);
- the response check (`CHECK`): none, the records checked in the computation, or that and a final `close_notify`
  (§6). The seat and the prover each refuse a session that runs less than the request demands
  (`chain::Registration::allows`).

The engine is the statement's, and `Answer` returns it with the request's `MODE`. One rule,
`request::policy_allows(shape, disclosure, engine, queries)`, says which combinations are implemented. The
program applies it at `Commit` and the seat at its hello, and both refuse any other:
- joint full disclosure under either engine;
- a proved tail under the asymmetric engine;
- a prover-held tail under either engine;
- a fact under the asymmetric engine with one query, or two with the subject flag (query 1 the subject).

The statement's `split` byte must be one the shape allows. A share release for a fact request is refused. Under a tail
shape a 408 concludes NO_ANSWER (`0x300 | 408`), since the prover sends the last records itself and could provoke it.

A pool request takes only the joint shape and full disclosure (`CreateRequest` refuses another): a pool prover is a
stranger, and a tail shape would let it, or the seat on the path, choose the question's body; a fact is about the
requester's own credential.

No statement version is added for the policy: `H_C` names the request account, whose policy cannot change after
creation. An off-chain receipt does not carry it.

## 8. Limits

- **The response is public.** After RELEASED the key and every ciphertext byte are on-chain.
- **A joint request is one TLS record made inside the computation, at most 16,383 bytes**, at about 163 AND gates per
  byte. For larger requests, in mode A, two parties, the asymmetric engine:
  - the *proved tail*. A client `KeyUpdate` ends a joint head. The seat seals the public tail and proves its keystream
    to the prover before the prover sends it (measured 3.93 MB at 10 kB, 9.95 MB at 100 kB, request phase).
    - A seat that is also on the network path could replace the tail once. This is the stated weakening, and the split
      byte names the shape.
    - The seat reveals its inputs only after `Seal`, which keeps the tail key from the prover until then.
  - the *prover-held tail*: a private body nobody attests.
  - Topics in the layer above refuse both shapes.
- **Responses:** at most `MAX_BUFFER` bytes of records (four 16 KiB records with overhead), in any record sizes. Only
  `TLS_CHACHA20_POLY1305_SHA256` opens on-chain.
- **v1 transactions** (4,096 bytes, SIMD-0385) carry release, write and open where the cluster has them.
- **Not deployed** to a public cluster. Every end-to-end run is on a local validator. **Open:** who holds the upgrade
  authority when it is.

## 9. Facts proved to the seat

Mode A only (`CreateRequest` refuses a pool fact), two parties, the asymmetric engine, one joint record.
1. The requester commits and uploads the ciphertext as usual, with no pad.
2. It posts the fact (`PostFact`, tag 28): the predicate's output, the subject under the subject flag, and the
   response's `Date`.
3. The seat checks the records against `R`, checks every tag under the keys the session fixed, runs the extractor over
   the response with the one hidden field, and verifies the proof of the predicate.
4. The seat signs `FactRelease` over the digest the submitter posted.
5. The program concludes FULFILLED with `RESULT_KIND = KIND_FACT`, the output byte, `RESULT_DATE` = the response's
   `Date`, and under the subject flag the subject as result row 1.

No share is released, so the response is never public.

What the seat learns is the whole response but one field: headers, every other key and value, and the hole's position
and length. It also learns the output. The predicate and its constant are public on-chain.

**The hole is the value at the pointer.** The seat runs the extractor a byte at a time over the skeleton and, at each
hole position, feeds every byte of the hole's class from every state the hole can reach: each must move to a known
next state and write only itself at its position; the rest of the response must bring all final states to one
(`fact.rs` `hole_certificate`). `lean/PqTlsn/FactHole.lean` (`hole_is_value`) proves that these checks imply the
property for every completion of the hole, over a model of the extractor as a control state and a write-only value
buffer. That `out` is only written while feeding is read off `pqtlsn-sol-extract/src/lib.rs` and checked at each
visited state.

**Binding a fact to the requester.** Without a subject, a fact is about whichever credential is inside the template:
anyone holding a rich credential can prove "balance at least X". With the subject flag (bit 7 of `FACT_POLICY`'s first
byte) the request has two queries: the value, and a member of the same JSON object naming the account
(`Query::same_object`). The seat reads the subject and the `Date` from the skeleton and signs only if the posted fact
carries the same (`fact::fact_release`). A consumer checks the subject against the party it serves: that party's own
address written in a field the account holder controls, or an id the consumer issued or linked
(`sol/consumer/src/fact.rs` `check_fact` makes every check of design v4 §3.4).

## 10. Decided and not built; deferred

- **Built** (ruled by the owner or decided, 2026-12-09): the pad at `Seal`; RELEASED settles after `OPEN_GRACE`;
  `CloseRequest` permissionless after `CLOSE_GRACE`; the seat's minimum fee; a seat serves only seats its owner
  created (the owner creates the seat account); the bond deleted; `Seal` before the deadline slot; pool requests
  joint only; `account::result` for FULFILLED only, and `account::negative`; `Answer` returns `MODE`; a named prover;
  the fact subject query and date.
- **Decided, not built:**
  - `share_root` out of the statement;
  - a warning, before a request is created, that the response will be public.
- **The layer above** (FEEDS.md): built in `sol/feeds` (the program `pqtlsn-feeds`, deployed immutable; the reader
  library, the fetcher, the keeper `pqtlsn-sol feeds keep`), and the escrow example in `sol/escrow`.
- **Deferred:** mode T, threshold signing, other suites on-chain.

## 11. Attested seats (an option, not the default)

A seat's promise not to share its key share cannot be proved cryptographically. A seat held inside attested hardware
is the one open-membership answer: anyone with a TEE may serve, with no registry and nobody's permission, and a
consumer may accept "any seat whose attestation names this measured seat code" without naming seat keys. It adds a
trusted vendor, so it is **an option a consumer chooses**. The trust story of §5 does not depend on it.

**What is attested.** The quote's `REPORTDATA` is
`SHA-256("pqtlsn/seat-attest/v1" ‖ program ‖ genesis ‖ Jorts pk (40) ‖ Keccak-256(ML-DSA-87 link pk)) ‖ 0^32`
(`pqtlsn_attest::binding`).
- The Jorts key names the seat, because a key the program holds a record of is never taken by another seat.
- The link key tells a prover it is running the session with the attested process.
- The measurement is `SHA-256(MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`: the TD firmware, the machine shape and the seat image
  together. MRTD must be in it, because the firmware writes RTMR1/2.
- The image carries the seat's configuration (RPC endpoints, roots), so a measurement pins those too.
- Keys are made inside at boot and nothing is sealed. A reboot is a new key and a new seat, so a host can never hand
  an old journal back to a live key. TEE seats do not rotate.
- A rotation ends a seat's attestation until a quote binding the new key is registered: `attested_seat` requires
  the attested key to be the seat's current one.

**Checked on-chain (Intel TDX).** Since September 2026 both clusters have the secp256r1 precompile and 4,096-byte
transactions. So the program verifies a DCAP quote itself (`sol/program/src/attest.rs`, the check in
`crates/pqtlsn-attest`, the layouts in `pqtlsn_sol_wire::attest`):
- It pins the Intel SGX Root CA key.
- Anyone may post Intel's collateral, and everything posted is checked under Intel's keys: the PCK CA and TCB
  Signing certificates, the root and PCK CRLs, the TCB info per FMSPC, and the TD QE identity. An item is replaced
  only by a strictly newer one.
- A document too large for one transaction with the precompile is posted through a buffer. The precompile must
  see its message inside its own transaction, and Intel's TDX TCB info for the Phala platform (FMSPC B0C06F000000)
  was 5,524 bytes on 2026-12-10, up from 2,934 in June 2025, because its advisory lists grow. The poster writes the
  document into a buffer account (`TDX_BUFFER_WRITE`), then sends `TDX_BUFFER_POST` again and again. Each call runs
  22 bits of a software P-256 verification (`pqtlsn_attest::ladder`: Shamir's ladder over `p256`'s field, complete
  formulas, the final `x(R) = r` compared projectively, `s⁻¹` supplied by the poster and checked). The call that
  finishes runs the same checks and writes the same held account as the precompile path, then closes the buffer.
  Measured in LiteSVM on the production build with that real TCB info at its fetch date: 2 writes and 12 posts, 14
  transactions, 10.64M CU in all, at most 0.99M CU in one. A one-byte change is refused at the last post. The
  precompile path stays for every item that fits; `pqtlsn-sol tdx-collateral post` picks the path by size. The PCK
  platform CRL (3,355 B) still fits, with its post at 3,820 B.
- A seat's owner registers its quote in one transaction: the precompile verifies three P-256 signatures (the PCK
  leaf under its CA, the QE report under the PCK key, the TD report under the attestation key), and the program runs
  the rest of DCAP. With `CreateSeat` in the same transaction it is 3,580 bytes for Phala's real quote with a
  64-byte endpoint hint, and 3,086 bytes and 37K CU for a test-PKI quote. That covers CRLs, the QE identity, the TCB level as `dcap-qvl` matches it, the TDX module
  identity, a merged status of at most SWHardeningNeeded, no debug TD, and the binding.
- The result is the seat's attestation account: measurement, status, TCB date, link key hash, and an endpoint hint.
- A consumer reads it with `attested_seat` beside the `Answer`, then checks the measurement against its list and the
  TCB date against its floor.

**Checked off-chain.** `pqtlsn_attest::host` runs the same checker with RustCrypto. AMD SEV-SNP and AWS Nitro sign
with P-384, which Solana cannot verify (one P-384 verification in a program is about 43M CU, measured from a 5,275 CU
field multiplication; a transaction may use 1.4M), so they are checked off-chain only, with
`crates/pqtlsn-tee-offchain` (vendored from `tee-verify-core`). The owner records the document's SHA-256 and URI in a
separate `PQSLDOC1` account that no consumer check reads (`docs/RUNNING_AN_ATTESTED_SEAT.md`).

**What it does not give:**
- Intel is trusted, and on a cloud so is the cloud's TD firmware (MRTD). TCB statuses are Intel's judgement.
- Physical attacks break it. Memory interposers (BadRAM, Battering RAM, TEE.fail, 2024–2025) broke SNP and TDX and
  extracted attestation keys. An operator with hands on the machine is not stopped. That is why a cloud VM beats
  owner-held metal.
- Side channels against non-constant-time code (garbling, the share arithmetic, ML-KEM) remain open to the host.
- The host controls the network, the clock and scheduling. It can starve or cut the seat, which costs liveness only.
- The host controls the seat's view of the chain unless the seat reads it from inside. The image pins TLS to several
  providers on distinct hosts at `finalized`, but those providers are trusted not to collude: Solana has no light
  client.
- The attestation signatures are ECDSA, which is classical, so the TEE part is classical.
- A measurement means only as much as the reproducible build behind it, and it pins the image's bugs as faithfully
  as its code.
- Two attested seats under one cloud account are one operator.
- Collateral freshness is bounded, not guaranteed. Registration refuses collateral past its nextUpdate (about 30
  days), but a downgrade nobody posts is missed until then. An existing attestation is not re-evaluated, so a
  consumer may require a recent registration (`attestation::UNIX`).

**Built:**
- The checker. It accepts real Intel quotes with their collateral and refuses tampered, expired, out-of-date, debug
  and unbound ones.
- The program's instructions, the consumer check and the client.

**Measured in LiteSVM** (`sol/client/tests/attest.rs`, v1 transactions), with Phala's real TDX quote and Intel's
collateral on the production build:
- `RegisterAttestedSeat` runs every check and refuses only the binding (Phala's REPORTDATA is not our seat's), at
  35,277 CU and 3,459 B.
- Posting the TCB info costs 106,930 CU and 3,502 B. The PCK CRL costs 15,853 CU and 3,128 B. The CAs and the QE
  identity each cost 12–27K CU and about 1.1 KB.
- On the test-root build, a bound quote registers at 26,508 CU and a consumer reads it.
**Built since:** the seat's in-TD key generation, quote and one-transaction registration
(`crates/pqtlsn-cli/src/attested_seat.rs`), Intel PCS collateral fetch and posting (`pqtlsn-sol tdx-collateral`), and
a local end-to-end run with our own keys, a hostile host included (`seat/image/e2e/`). **Not built:** the published
image's measurement list, which needs one real TDX boot (`docs/RUNNING_AN_ATTESTED_SEAT.md`, "What is not yet
tested").
