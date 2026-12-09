# sol-pqtlsn: design

A Solana program asks an HTTPS API a question; a prover answers it in a pqtlsn session; the program decrypts
the server's response and extracts the value itself. The seats that help run the session never see the response
and sign nothing about its content. What they sign is when they released their key shares: only after the
response's ciphertext is fixed on-chain.

This is the builder's reference. Each part is marked:

- no mark: **built**, on `main`, with tests;
- **in flight**: being built now, in the shared tree, not yet on `main`;
- **decided, not built**: approved, nobody has started it;
- **under study**: a research direction with a written study, not a decision.

Byte layouts are in [`LAYOUTS.md`](LAYOUTS.md), generated from `crates/pqtlsn-sol-wire`. Where this document and
the code disagree, the code is right, and the document is the bug.

## 1. Parties and what they hold

| Party | Holds |
|---|---|
| **Requester** | a Solana key; the fee escrow. In mode A it is also the prover. |
| **Prover** | its share of the joint ML-KEM key; the TLS socket to the server; the request's private bytes (mode A only); the pad on the released secret; the response ciphertext until it is uploaded. |
| **Seat** (1 to 4 per set; a set's address is the digest of its creator, genesis, threshold and every seat's owner, first key and expiry, and a closed set leaves a tombstone, so an address a consumer pins never names another set) | an ML-DSA-87 link key (authenticates its MPC links and signs receipts); a Jorts Everyday80 key with a leaf journal (signs on-chain releases); its share of the joint key; after the session, a Shamir share of `SATS_0 ⊕ pad`. Every seat of a set computes in every session. |
| **Program** | the request: server pin, template digest (and in pool mode the template's bytes), query, fees, deadline, seat set; then the statement, the response ciphertext, the releases, the result. |
| **Server** | an ordinary TLS 1.3 server. It is not modified and does not know pqtlsn exists. |

`SATS_0` is the server application traffic secret: the key for the response. Nobody on the prover's side holds it
before the seats release, and the seats hold it only as shares of `SATS_0 ⊕ pad` (the pad is the prover's).

## 2. Two modes

### Mode A: the requester is its own prover (`MODE_SELF`)

For a requester that holds a credential, or that wants one party it trusts to vouch. The request is created
already claimed by its creator: no bond, no claim, no claim window. The credential never leaves the requester's
process: it is a private part of the request, encrypted inside the computation, and no seat ever holds the
client key.

The seat is the other side: the relying counterparty itself, a public seat, or a set of public seats. No TEE is
needed. Two parties (prover and one seat) run either engine; a quorum runs the authenticated engine. A seat may
take a seat fee of zero. A browser seat (the notary compiled to wasm, in `seat/`) exists for receipts; a
chain-ordered session from a tab is not wired yet.

### Mode B: a pool prover serves a requester that cannot run one (`MODE_POOL`)

For a requester with no off-chain presence: a program asking by CPI, a light client. Public data only, since the
prover sees every request byte. The request carries the template's bytes, so a prover can read what to send.
Any prover may `Claim` it by posting a bond; it then has the claim window to commit. A claim that lapses with
nothing sealed reopens the request and returns the bond (a buffer it began goes back to it). **Decided, not built:** a request naming its one
allowed prover.

## 3. The flow

| # | Who | What | State after |
|---|---|---|---|
| 1 | requester | `CreateRequest`: server name and SHA-256 of its key (the program computes the pin `server_id`), template digest (plus bytes in pool mode, which the program hashes and compares), URL, query (JSON pointer or byte range, type, size cap), prover fee, seat fee, bond, deadline, claim window, seat set. Escrows `prover_fee + n × seat_fee`. | mode A: CLAIMED; mode B: OPEN |
| 2 | prover (mode B) | `Claim`, posting the bond | CLAIMED |
| 3 | prover ↔ seats | MPC links (ML-KEM-1024 + ML-DSA-87); the hello carries the session's configuration. Each seat reads the request account and refuses unless it is claimed and open, its set lists the seat's key with the seat's owner, and the seat's chain reads suffice for the set's shape (§6). | |
| 4 | prover + seats | Joint key generation and decapsulation, the handshake. Every seat checks the certificate chain under its own roots against the pin, CertificateVerify and Finished. The application stage gives the seats Shamir shares of `SATS_0 ⊕ pad` and everyone `sats_commit` and `pad_commit`. One request record is encrypted inside the computation; every seat checks the request against the template the account names. | |
| 5 | server → prover | the response records | |
| 6 | prover | `Commit`: the statement, the pad and its salt (the program checks they open `pad_commit`). | |
| 6′ | prover | **In flight** (replaces the Merkle-proved stream): `Commit` also creates a response buffer of the declared length, rent paid by the prover; `Write` fills it at offsets, in any order, in parallel; `Seal` checks every record header and fixes `R = Keccak-256(buffer)`. On `main` today `Commit` carries `R` as a Merkle root over the records and the ciphertext is streamed after release. | COMMITTED |
| 7 | each seat | reads COMMITTED with its own statement's digest and `R`; under the asymmetric engine the notary first opens its inputs and checks the prover's proof of the whole computation. Then it journals, signs and posts `Release`: its share and a Jorts signature over the commitment it read. | |
| 8 | program | at `t` releases: reconstructs, xors the pad, checks `sats_commit`, derives the key and IV. A share off the polynomial is marked in `WRONG`. | RELEASED |
| 9 | anyone | **In flight:** `Open` decrypts the sealed buffer from record 0 (ChaCha20-Poly1305 per record), parses the HTTP/1.1 response and extracts the value. On `main`: `Stream`, by whoever holds the ciphertext, each transaction proved against the Merkle root. | FULFILLED, UNANSWERED or NO_ANSWER |
| 10 | anyone | `Settle` pays out (§5); `CloseBuffer` returns the buffer's rent to the prover; `CloseRequest` (signed by the requester, or by a consumer program by CPI) returns the request's rent to whoever paid it. **Decided, not built:** a permissionless `CloseRequest`. | settled, closed |

A seat may release until `release_end = max(deadline, commit_slot + 150)`. A release after RELEASED is still taken,
checked against the reconstructed polynomial, and paid.

### States

| State | Meaning |
|---|---|
| OPEN | pool request waiting for a prover |
| CLAIMED | the submitter is fixed (the claimant, or the requester in mode A); only it commits |
| COMMITTED | statement and response commitment on-chain; seats release |
| RELEASED | the secret is reconstructed; anyone opens |
| FULFILLED | a whole HTTP response, and the query matched: the value is in the account |
| UNANSWERED | a whole HTTP response the query does not match (status, framing, content type, size, no match) |
| NO_ANSWER | the records carry no HTTP response: a fatal alert, truncation, a record failing its tag, a malformed TLS layer |
| EXPIRED | `RESULT_CODE` 1: no commitment by the deadline; 2: fewer than `t` correct releases by `release_end` (the silent seats are recorded in `SILENT` and logged as `pqtlsn/silent`) |

## 4. What a seat signs

- **Off-chain, for receipts:** ML-DSA-87 over the 482-byte statement `H_C` (tag `sol-pqtlsn/C/v6`): session id,
  program, cluster genesis, request account, submitter, group and suite, engine, quorum shape, time, server pin,
  transcript, `sats_commit`, template digest, request record commitment, `pad_commit`, and a digest of every
  seat's ML-DSA key. Under chain order it names no response. A seat signs only a statement equal to the one it
  computed itself.
- **On-chain, to release:** Jorts Everyday80 (868-byte signatures, 1,024 leaves per key) over
  `Keccak-256("sol-pqtlsn/release/v1" ‖ program ‖ request ‖ statement digest ‖ R ‖ record count ‖ seat ‖ share)`.
  A signature made for one commitment opens no other.

A seat releases at most once per (request account, statement digest), and journals the signature, synced, before
it leaves; asked again, it returns the journaled signature. The program keeps a used-leaf bitmap per key. The
last leaf of a key is kept to sign its rotation; a key expires at a slot set at registration. Seats hold no stake
and nothing is slashed.

## 5. Fees and outcomes

Fees and bonds are in the DREGG token (Token-2022); SOL pays transaction fees and rent. The requester sets two
absolute amounts: a prover fee (zero in mode A) and a seat fee per seat. The CLI's defaults are 2,000 DREGG
and 300 DREGG, and a bond of the whole set's seat fees, which is about $2 for a 2-of-3 pool request at
2026-12-09 prices. There is no configuration account, admin, treasury or burn: fees go to the parties that do
the work. Every account's rent returns to whoever paid it.

The rule: no escrowed amount moves from one party to another unless only that party's deviation reaches the outcome.

| Outcome | Prover fee | Seat fee | Bond |
|---|---|---|---|
| FULFILLED | to the prover | to each correct release in the window | back |
| UNANSWERED | to the prover (the server answered the question as posed) | same | back |
| NO_ANSWER | back to the requester | same | back |
| pool claim lapsed, nothing sealed | — | — | back; the request reopens |
| EXPIRED, uncommitted | back | back | back |
| EXPIRED, seats silent | back | back (nobody is paid) | back |

On `main` one more outcome exists: a released request not streamed to its end in time costs the prover its bond
and fee, since only the prover held the ciphertext. The upload (in flight) removes it: once sealed, anyone opens.

## 6. Trust

A forged answer (FULFILLED or UNANSWERED with bytes the pinned server did not send in that session) needs the
prover together with `t` seats of the set (the one seat, in two-party), or a broken assumption: ChaCha20-Poly1305
tags, Keccak-256 collision resistance, Jorts Everyday80 one-time unforgeability, the seats' WebPKI roots and the
server's certificate signature, and a uniform pad from the prover's generator. The chain checks itself: every
record's tag under keys it derives from the reconstructed secret, checked against the commitment the seats
signed; that the opened ciphertext is the committed one; each release's signature under its seat's key, over the
stored commitment; the statement's program, cluster, request account, submitter, server pin, template, engine and
quorum shape; the statement's time within 300 s of the chain clock; HTTP/1.1 framing and the extraction, with a
full JSON tokenizer. What the chain cannot check is the order of events off-chain, so the seats' chain view
matters: in a two-party session and in a set with `t = n`, a seat shown a false commitment only releases early
over records that never land, so it may read at `confirmed` from one endpoint. In a set with `t < n`, views that
lie to enough honest seats would hand the prover `t` shares before it commits, so a seat there reads at
`finalized` from at least two agreeing endpoints on distinct hosts, on the cluster whose genesis it is configured
with, and refuses the session otherwise (`pqtlsn_mpc::chain::reads_suffice`). Without that rule chain order is
sound only against fewer than `2t − n` corrupt seats; with it, a forgery beyond that also needs every endpoint a
deceived seat reads to lie the same way.

Not claimed: that the prover cannot read the response before committing (the authenticated engine prevents it,
the asymmetric engine does not, and nothing rests on it); that a session began after the claim; that a prover
cannot run again and choose which session to commit. Resistance to rerolling belongs to another layer.

## 7. Limits

- **The response is public.** After RELEASED the key is on-chain and so is every ciphertext byte. A response that
  echoes a credential, sets a cookie or carries personal data publishes it, permanently. Choose templates with
  that in mind.
- **Requests are small:** one TLS record made inside the computation, at most 16,383 bytes, and cost grows with
  its length (about 310 AND gates per byte).
- **Responses:** at most `MAX_BUFFER` bytes of records (66,580: four 16 KiB records with overhead) once the upload
  lands; any record sizes and any fragmentation. Only `TLS_CHACHA20_POLY1305_SHA256` opens on-chain.
- **At most four seats** per set: every seat computes, and the MPC runs with at most five parties.
- **Classical edges:** the key exchange and the MPC links are post-quantum; the server's certificate, every
  Solana signature, consensus, RPC and page delivery over WebPKI, and the silent-OT setup (`2^105` against the
  Grover-accelerated algebraic attack) are classical. Jorts Everyday80 is 80 bits against Grover.
- **Larger transactions:** release and open use 4,096-byte v1 transactions (SIMD-0385) where the cluster has
  them (Agave 4.5 and later; active on mainnet-beta and devnet); `solana-test-validator` 4.0.2 gets legacy ones.
- **Not deployed** to any public cluster. Every end-to-end run so far is on a local validator.

## 8. Decided, not built

- The in-MPC response check: before the commit, the MPC checks every response record's Poly1305 tag and opens one
  bit per record, plus the record type and alert bytes, so an honest prover never commits a record that fails.
  It makes a bad tag attributable again, and is estimated at under 1 MB per record in two-party sessions.
- A named prover in mode B; a permissionless `CloseRequest`; `share_root` out of the statement.
- A warning in the CLI and the page, before a request is created, that the response will be public.

## 9. Under study

- **Large requests under chain order** (`pqtlsn-research/LARGE_REQUESTS_UNDER_CHAIN_ORDER_2026-12-09.md`). TLS 1.3
  ties no server record to the client records it accepted, so whoever holds the client key for the tail can write
  another tail. The direction for mode A: the key-update split with the seat sealing the tail and proving the
  keystream to the prover before it is sent (estimated 4 to 5 MB at 10 kB, against 44 to 58 MB online today),
  and a tail about which nothing is attested sealed by the prover alone. **In flight** for two parties. For a
  quorum in mode B there is no cheap design that keeps the threshold.
- **Selective disclosure** (`pqtlsn-research/SELECTIVE_DISCLOSURE_2026-12-09.md`): revealing a range of the
  response with the chain still checking it (sound only with an attested byte class for every hidden byte before
  the value); a predicate computed inside the MPC; a fact proved by the prover to its seat in the asymmetric
  engine (**in flight**); publicly verifiable proofs after the fact. Under every option the forging coalition
  stays the prover and `t` seats, provided whatever the seats attest is also fixed on-chain by the submitter.
- Deferred, with no study under way: mode T (the seats release the single-use decapsulation key and the chain
  re-derives the handshake), threshold signing of releases, suites other than ChaCha20-Poly1305 on-chain.
