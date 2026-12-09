# sol-pqtlsn: design

A Solana program asks an HTTPS API a question. A prover answers it in a pqtlsn session with one to four seats. The
program then decrypts the server's response and extracts the value itself.

The seats never see the response and sign nothing about its content. What they sign is the release of their key
shares, and they release only after the response's ciphertext is fixed on-chain.

This is the builder's reference. Each part carries one of these marks:

| Mark | Meaning |
|---|---|
| (none) | **built**: on `main`, with tests |
| **in flight** | in the shared tree, not yet on `main` |
| **decided, not built** | approved; nobody has started |
| **open** | an unanswered question |

Byte layouts are in [`LAYOUTS.md`](LAYOUTS.md), which is generated from `crates/pqtlsn-sol-wire`. The layer above (feeds,
facts with k and q, an escrow example, signed values) is specified in [`FEEDS.md`](FEEDS.md) and not built. The full
design, written for a hostile reviewer, with its open questions, trust statements, economics and attack table, is
`pqtlsn-research/SOL_PQTLSN_DESIGN_v3_2026-12-09.md`.

Where this document and the code disagree, the code is right and the document is the bug.

## 1. Parties

| Party | Holds |
|---|---|
| **Requester** | A Solana key and the fee escrow. In mode A it is also the prover. |
| **Prover** | Its share of the joint ML-KEM key, the TLS socket, the request's private bytes (mode A only), the pad on the released secret, and the response ciphertext until it is uploaded. |
| **Seat** | An ML-DSA-87 link key, which authenticates MPC links and signs receipts. A Jorts Everyday80 key with a synced leaf journal, which signs on-chain releases. Its share of the joint key, and after the session a Shamir share of `SATS_0 ⊕ pad`. |
| **Program** | The request, then the statement digest, the response buffer, the releases and the result. |
| **Server** | An ordinary TLS 1.3 server, unmodified. |

**Seat sets.**
- A set has one to four seats, and every seat of a set computes in every session.
- Statements require `2t > N`, so the shapes are 1/1, 2/2, 2/3, 3/3, 3/4 and 4/4. The asymmetric engine is 1/1 only.
- **In flight:** a set's address is the PDA of the digest of its creator, its genesis, `t`, and every seat's owner,
  first key and expiry. A closed set leaves an 8-byte tombstone, so a pinned address never names another set. Later
  keys come only from the seat's own signed rotation.

`SATS_0` is the server application traffic secret. Before the release, nobody on the prover's side holds it, and the
seats hold only shares of `SATS_0 ⊕ pad`.

## 2. Modes

**Mode A (`MODE_SELF`): the requester is its own prover.** The request is created already claimed by its creator. It
has no bond, no claim and no claim window, and the prover fee is zero. The seat can be any of:
- the relying counterparty;
- a public seat;
- a set of public seats.

A credential stays in the requester's process: it is a private part of the one request record, which is encrypted
inside the computation.

**Mode B (`MODE_POOL`): a pool prover serves a requester that cannot run one**, such as a program asking by CPI.
- Public data only, since the prover sees every request byte. The request stores the template's bytes, and the
  program checks them against the digest.
- Any prover may `Claim` the request by posting the bond.
- A claim that lapses with nothing sealed reopens the request and returns the bond.
- **Decided, not built:** a request that names its one allowed prover.

**Public data in the layer above** is read from independent one-seat sessions, which each reader combines under its
own seat list and its own k (FEEDS.md). A single t-of-n session is for requests whose server may be hit only once.

## 3. Flow

| # | Who | What | State after |
|---|---|---|---|
| 1 | requester | `CreateRequest` (tag 30) carries: the server name and the SHA-256 of its key (the program computes `server_id`), the template digest (bytes required in pool mode), URL, one to eight queries, the policy (§7), prover fee, seat fee, bond, deadline, claim window and seat set. The requester escrows `prover_fee + n × seat_fee`. | A: CLAIMED; B: OPEN |
| 2 | prover (B) | `Claim` (tag 7), posting the bond | CLAIMED |
| 3 | prover ↔ seats | Links use ML-KEM-1024 and ML-DSA-87. Each seat refuses unless all of these hold: its chain reads suffice (§5); the request is CLAIMED and before its deadline; its set lists this seat's key and owner. | |
| 4 | prover + seats | Joint key generation and decapsulation, then the handshake. Every seat checks the certificate chain against the pin, plus CertificateVerify and Finished. The application stage gives the seats Shamir shares of `SATS_0 ⊕ pad`, and everyone `sats_commit` and `pad_commit`. One request record is encrypted inside the computation, and each seat first checks the request against the account's template. | |
| 5 | prover | `Commit` (tag 8): the statement, the buffer length, the pad and salt. In the same transaction the prover creates the buffer with `CreateAccountWithSeed` (base = submitter, seed = `request::buffer_seed`). | CLAIMED |
| 6 | prover | `Write` (tag 23) at offsets, in any order. Then `Seal` (tag 24) checks that every record header is `17 03 03` and that the records tile the buffer, and fixes `R = Keccak-256(records)` and the record count. | COMMITTED |
| 7 | each seat | Reads its own statement digest and `R` in the account. Under the asymmetric engine the notary first reveals its inputs and checks the prover's proof. Then it journals, signs and posts `Release` (tag 9), and posts again until the account shows the release. | |
| 8 | program | At `t` releases: reconstruct, xor the pad, check `sats_commit`, derive the key. A share off the polynomial is marked in `WRONG`. | RELEASED |
| 9 | anyone | `Open` (tag 25): ChaCha20-Poly1305 per record, HTTP/1.1 framing, extraction. 330 bytes take one transaction; 16.5 kB take two. | FULFILLED / UNANSWERED / NO_ANSWER |
| 10 | anyone | `Settle` (tag 12). Then `CloseBuffer` (tag 26), which returns the buffer's rent to the submitter, and `CloseRequest` (tag 13; the requester signs), which returns the rent to the payer. **Decided, not built:** a permissionless `CloseRequest`. | settled |

A seat may release until `release_end = max(deadline, commit_slot + 150)`. A release that lands after RELEASED is still
taken, checked against the polynomial, and paid if it is correct.

| State | Meaning |
|---|---|
| OPEN | a pool request waiting for a prover |
| CLAIMED | the submitter is fixed; after `Commit` and before `Seal` the buffer is being written |
| COMMITTED | sealed; seats release |
| RELEASED | secret reconstructed; anyone opens. There is no timeout: someone must open it before it settles. |
| FULFILLED | a whole HTTP response, and every query matched |
| UNANSWERED | a whole HTTP response that some query does not match. **In flight:** the first failing query is recorded, and so is the response's `Date` (an authenticated negative). |
| NO_ANSWER | no HTTP response: a bad tag, truncation, a fatal alert, or a malformed TLS layer |
| EXPIRED | `RESULT_CODE` 1: not sealed by the deadline. 2: fewer than `t` correct releases by `release_end` (`SILENT` is set and `pqtlsn/silent` logged). |

**In flight:** up to eight queries per request over one response, with results in rows (`account::result`).

## 4. What a seat signs

- **Off-chain receipts:** ML-DSA-87 over the 482-byte statement `H_C` v6. A seat signs only a statement equal to the
  one it computed. Under chain order the statement names no response.
- **On-chain releases:** Jorts Everyday80 (868 bytes) over
  `Keccak("sol-pqtlsn/release/v1" ‖ program ‖ request ‖ D ‖ R ‖ n_records ‖ seat ‖ share)`. The program rebuilds the
  digest from the stored commitment and keeps a used-leaf bitmap per key.

A seat:
- releases at most once per (request account, `D`);
- journals each signature, synced, before it leaves;
- has 1,023 releases per key, keeping the last leaf to sign its rotation;
- holds no stake, and nothing is slashed.

## 5. Trust

**Forgery.** A forged answer needs the submitter together with `t` seats (the one seat, in two-party), or a broken
assumption. The assumptions are:
- ChaCha20-Poly1305 tags;
- Keccak-256;
- Jorts Everyday80 one-time unforgeability (80 bits against Grover);
- the seats' WebPKI roots and the certificate signature;
- a uniform pad.

**What the chain checks itself:**
- every release signature over the stored commitment;
- the reconstruction against `sats_commit`, and the pad against `pad_commit`;
- every record's tag, under keys it derives;
- that the opened bytes are the sealed buffer;
- framing and extraction;
- the statement's program, cluster, request, submitter, `server_id`, template, engine, quorum shape and its time
  (within 300 s of the chain clock).

**The read rule** (`chain::reads_suffice`). In a two-party session or with `t = n`, a seat may read at `confirmed`
from one endpoint: a lying view only makes it release early over records that never land. With `t < n` it reads at
`finalized` from at least two agreeing endpoints on distinct hosts, on the configured genesis. Without the rule, chain
order holds only against fewer than `2t − n` corrupt seats.

**Not claimed:**
- that the prover cannot read the response before committing (the asymmetric engine allows it, and nothing rests on
  it);
- when a session ran, beyond its time;
- that a prover cannot run again and choose which session to commit (rerolling belongs to another layer);
- that the response is private.

**Classical parts:**
- the server's certificate;
- every Solana signature;
- consensus;
- RPC;
- page delivery;
- the silent-OT setup.

## 6. Fees and outcomes

Fees and bonds are in DREGG (Token-2022); SOL pays transaction fees and rent. The requester sets an absolute prover
fee (zero in mode A) and an absolute seat fee. There is no configuration account, admin, treasury or burn, and every
account's rent returns to whoever paid it.

**Open:** seats do not yet check the seat fee. A request with a fee of zero is served today.

The rule: no escrowed amount moves from one party to another unless only that party's deviation reaches the outcome.

| Outcome | Prover fee | Seat fee | Bond |
|---|---|---|---|
| FULFILLED, UNANSWERED | prover | each correct release by `release_end` | back |
| NO_ANSWER | requester | each correct release | back |
| pool claim lapsed, nothing sealed | — | — | back; the request reopens |
| EXPIRED, not sealed | requester | requester | back |
| EXPIRED, seats silent | requester | requester (a correct release is unpaid too) | back |

No outcome forfeits the bond. It is kept only for a future in-MPC response check, which would make a committed bad tag
attributable.

At 2026-12-09 prices a self-proving one-seat request at 330 bytes costs:
- the 300-DREGG seat fee ($0.21);
- 9 transactions ($0.003);
- a float of about 0.024 SOL, returned at close.

A 2-of-3 pool request costs 2,900 DREGG (about $2).

## 7. Policy

**In flight** (the request's half; who proves and a named prover are not part of it yet). A request names its
policy in `CreateRequest` (tag 30), signed by the requester as every field is; the program stores it, refuses at
creation a value it does not know, and `account::answer` returns it:
- the request shape (`REQUEST_SHAPE`): one joint record, a proved tail, or a prover-held tail;
- disclosure (`DISCLOSURE`): the full response, or a fact proved to the seat, with its predicate (`FACT_POLICY`).

The seat arrangement (`N`, `T`) is the seat set's, and the engine the statement's. One rule,
`request::policy_allows(shape, disclosure, engine, seats, queries)`, says which combinations are implemented; the
program applies it at `Commit` and a seat at its hello, and both refuse any other: joint full disclosure under either
engine with up to four seats; a proved tail in two parties under the asymmetric engine; a prover-held tail under
either engine; a fact in two parties under the asymmetric engine with one query. The statement's `split` byte must be
one the shape allows. A share release for a fact request is refused. Under a tail shape a 408 concludes NO_ANSWER
(`0x300 | 408`): the prover sends the last records itself and could provoke it.

No statement version is added for it: `H_C` names the request account, whose policy cannot change after creation,
so a seat's signature and the program's checks are bound to it. An off-chain receipt does not carry it.

## 8. Limits

- **The response is public.** After RELEASED the key and every ciphertext byte are on-chain.
- **Requests are one TLS record made inside the computation, at most 16,383 bytes.** Cost is about 163 AND gates per
  byte for the keystream.
  - **In flight**, for mode A in a two-party asymmetric session: the *proved tail*. A client `KeyUpdate` ends a
    joint head; the notary seals the public tail and proves its keystream to the prover before the prover sends it
    (about 4 MB at 10 kB, estimated). A seat that is also on the network path could replace the tail once. This is
    the stated weakening, and the split byte names the mode.
  - **In flight:** the *prover-held tail*, a private body nobody attests.
  - The program accepts each under the request shape that names it (§7).
- **Responses:** at most `MAX_BUFFER` bytes of records (four 16 KiB records with overhead), in any record sizes. Only
  `TLS_CHACHA20_POLY1305_SHA256` opens on-chain.
- **At most four seats** per set.
- **v1 transactions** (4,096 bytes, SIMD-0385) carry release, write and open where the cluster has them (Agave 4.5;
  active on mainnet-beta and devnet).
- **Not deployed** to a public cluster. Every end-to-end run is on a local validator.

## 9. In flight and under way

- **Facts proved to the seat** (mode A, two-party asymmetric): the requester proves in zero knowledge, to its seat,
  a predicate over the response; the seat signs a commitment the submitter posted first; the chain checks the
  signature and the opening, and decrypts nothing. Lean circuits and `Gtp::attest_open` are in the tree. The stage
  and the program path are not.
- **The layer above** (FEEDS.md): specified, not built. Offered to an outside builder to write; we review.
- **Decided, not built:**
  - a named prover;
  - a permissionless `CloseRequest`;
  - `share_root` out of the statement;
  - a warning, before a request is created, that the response will be public;
  - who proves, as part of the policy (§7).
- **Deferred:** mode T, threshold signing, other suites on-chain.
