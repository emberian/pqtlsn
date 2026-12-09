# sol-pqtlsn: the design to build next

Date: 2026-12-09. Code: `main` at `e16931c`. This replaces the document written at `375dc74`. Where a lane report,
a review or a critique disagrees with the code, the code is followed and the place is named.

What changed since the last version is ember's decisions of 2026-12-09 15:10 EST, which override earlier
coordinator rulings:

1. **Resistance to rerolling is not a property of this protocol**: it belongs to another layer (ember, Dec 8).
   Every mechanism that exists only to stop a prover choosing its moment or retrying goes: no engine
   restriction, no bond, claim window or slot binding kept for that reason. The asymmetric engine is allowed
   under chain order. Two things must hold: **no forged answer**, and **nobody loses money for something the
   chain cannot attribute**.
2. **Solo mode means the requester is its own prover.** The requester runs the prover, so a credential in the
   request never leaves it. The seat is the other party: the relying counterparty (for example a browser tab),
   a public seat or a TEE seat. A stranger's prover never serves a requester-held seat. A requester that is
   its own prover needs no prover bond, no claim and no claim window.
3. **A fee of a few dollars a request is acceptable.** Defaults are set so that every role covers its SOL.
4. **No builder fee.** The treasury share and the server-registration fee are removed. Fees go to the parties
   that do the work.

How this document reads rule 1's second half. No escrowed amount (fee or bond) moves from one party to
another unless the outcome can only be reached by that party deviating. Transaction fees and off-chain work
on a failed attempt stay with whoever spent them. Section 1 says where that still leaves a party out of
pocket.

Sources. The three GLM critiques of 2026-12-09: design (GD), economics and UX (GE), code (GC), in
`.../scratch/wave_layerless_bushel/PQTLSN_GLM_CRITIQUE_*.md`; the sol reviews (F, G, H/M/L) and the core
review; the lane reports `PQTLSN_OPUS_SOL_FIXES_2.md`, `_3.md`, `PQTLSN_OPUS_CORE_FIXES.md`,
`PQTLSN_OPUS_BROWSER_SEAT.md`, `PQTLSN_OPUS_PROVER_TRANSPORT.md`. Each critique claim used here was checked
against the tree. Section 10 lists the outside facts and when they were read.

---

## 0. Every old question and every critique finding of consequence

Dispositions: **decision** (resolved by one of ember's decisions above, cited by number); **code** (resolved
at a named commit); **open** (no answer yet); **dissolved** (not a question once rerolling is not a goal);
**proposed** (this document proposes an answer, §2 to §5, not yet decided).

### 0.1 The old Q1 to Q16

| Q | Question | Disposition |
|---|---|---|
| Q1 | Under the asymmetric engine a prover that peeked keeps its bond by committing anything | **Dissolved** (decision 1). Peeking is allowed. No forged answer survives: the notary checks the proof after R is fixed and releases nothing if it fails. "The proof failed" and "the seat was silent" cannot be told apart on-chain, so no stake moves on that outcome (fee back to the requester, bond back to the prover). That is now the intended rule, not a hole. |
| Q2 | A late commitment is a free abort | **Code** for the liveness half: M1, `release_end = max(deadline, commit + 150)` (`4a16f4e`). The "free reroll" half is **dissolved**. |
| Q3 | Bad tags and server alerts blame the prover for what an on-path party can cause | **Decision** 1: none of those outcomes may take the bond, since the chain cannot attribute them. Unbuilt: the program still marks a bad tag or truncation FAULTED (bond to the requester) and pays the prover in full for an alert. §2.4 gives the outcome table. §4 proposes an MPC check that makes a bad tag attributable again. |
| Q4 | The zero pad | **Code**, `4a16f4e`: the prover's pad, `pad_commit` as the output of a Lean program (`Release.lean`, `release_eval`, `padCommit_eval`) in H_C v3 (v4 since `eced0f8`), checked at Commit. What remains is the pad's entropy, which only the prover's generator provides (GD 3.1). That is **open** as a stated assumption (§6, P1). In mode A it is the requester's own generator. |
| Q5 | Mode T has the same hole as the zero pad | **Open**, deferred. Mode T is not in the next design. Whoever builds it needs the mask (the prover's own KEM share kept out of the seats' sharing) and a release spread over several transactions (GD Q5). |
| Q6 | Solo mode's stall rules conflict with its bond rules | **Dissolved** (decision 2). In mode A there is no claim, no bond and no claim window, so the requester cannot collect a bond and nobody can grief a claim. "Cannot re-claim", blocklists and per-key counters are dropped: they are statements about keys that cost nothing (GE S1). The conflict that nothing can be prepared before the claim (GD 1.4) goes with the slot binding (§3, deletion D7). |
| Q7 | Retry after a spoiled release does not exist | **Dissolved.** The premise (#9647(3), bond forfeiture timed to allow retries) was about reroll costs. Before a commit a prover may run as many sessions as it likes; nothing refuses it. After a commit, `t < n` routes around `n - t` silent or wrong seats, and `t = n` has no redundancy by construction. |
| Q8 | Share commitments do not let the chain blame a wrong share at `t = n` | **Dissolved** as a money question: no stake moves for silence or a wrong share (§2.4), so blame only decides who is paid. Proposed: pool seat sets use `t < n`; `share_root` is deleted from the statement (D8), since nothing on-chain reads it. A wrong share at `t = n` ends SEATS_SILENT with an empty SILENT bitmap and is paid to nobody (GD 3.4). |
| Q9 | SILENT is not evidence | **Decision** 1: SILENT moves no money and feeds nothing. Completion counters and reputation are dropped from the plan. The bitmap and the `pqtlsn/silent` event stay as information. |
| Q10 | The response is public, and nothing says so where a requester chooses an endpoint | **Proposed** as a stated property (§6, P3). In mode A the request's credential stays with the requester-prover, but the whole response, headers included, is public once released. Unbuilt: a warning in the page and the CLI before a request is created. |
| Q11 | A consumer reading others' answers trusts whoever asked | **Code**, `eced0f8`: `account::answer` returns the seat set, threshold, engine and requester; the example consumer checks the set, a minimum threshold and the requester. Its "authenticated engine required" check is **dissolved** (D5). |
| Q12 | No-reroll rests on the seats' RPCs | Its reroll half is **dissolved**. Its forgery half is answered here (**proposed**, §6 P1): a lying chain view cannot produce a forged answer, because a seat fixes R before it reveals anything and signs at most one release per session. L1's "at least two endpoints that agree" (built, `4a16f4e`) is then about liveness, not safety. D7 relaxes it. |
| Q13 | Who may choose the moment | **Dissolved** (decision 1). Freshness stays: the statement's time must lie within 300 s of the chain's clock at Commit, and the consumer checks the response's `Date`. |
| Q14 | Payment rules with unexamined incentives | L4 (opener reward front-run) is **code** (`eced0f8`: paid to the prover). The treasury share and the cap's credibility are **decision** 4 (removed). H2 (paid for a provoked alert) is **decision** 1: no fee to the prover for an alert (§2.4). The H3 race (the slowest honest seat is refused and its leaf spent) is **proposed**: a fixed fee per seat, paid for every correct release in the release window, before or after RELEASED (§2.4, item 4). |
| Q15 | The quorum's chain-ordered flow has no end-to-end run | **Code**, partly: three live 2-of-3 runs on a local validator, committee {1, 2}, seat 0 outer, every seat posting its own release, FULFILLED (`PQTLSN_OPUS_SOL_FIXES_2.md` item 4, `_3.md` item 4; the tree that became `eced0f8`). **Open**: a public cluster, more than three seats. |
| Q16 | A chain-ordered request is one record, at most 16 KB | **Open**. Recommendation: keep the cap. Lifting it puts a seat on the server socket, where it can alter or cut the bytes (GD Q16). |

### 0.2 Critique findings of consequence

| Finding | Claim (checked against `e16931c`) | Disposition |
|---|---|---|
| GD 4.1 | "Cannot see the answer" protects nothing for read-only endpoints | **Dissolved.** P4 is withdrawn (§6). |
| GD 1.4 | Solo "prepare before the claim" contradicts a session id that fixes a slot after the claim | **Dissolved**: mode A has no claim; D7 removes the slot from the session. |
| GD 5.2 | Solo mode hands the requester's credential to a stranger | **Decision** 2. |
| GD 1.1, 1.3, 1.5 | A finality gap leaves no trace on-chain; "two endpoints" is two spellings of one validator; a finality stall marks every seat SILENT and takes every bond | **Proposed** (§6 P1): finality is a liveness condition, not a safety one. With D7 seats read at `confirmed`, and an expiry moves no stake (§2.4), so a stall costs only time. |
| GD 1.2 | A seat never checks which cluster its endpoints are on | **Open**, and cheap: compare `getGenesisHash` with the configured genesis on every session (liveness only, by the same argument). |
| GD 6.1 | Five doors by which the socket path costs the prover its bond | **Decision** 1 plus §2.4 (no-fault outcomes) and §4 (the in-MPC check), and D11 for records the program cannot stream. |
| GD 4.5 | P7 is false before the commitment: any seat can stall a prover and its bond goes to the requester | **Decision** 1: no commitment means no stake moves, and in mode B the request returns to OPEN. Unbuilt. |
| GD 4.3 | Only the prover holds the ciphertext, so it reads first | **Proposed**: D11 (the upload is the commitment) puts the ciphertext on-chain before the key exists. |
| GD 8.1, §9 | "Post-quantum" without a parameter: Jorts Ev80 is 80-bit against Grover, and every edge is classically authenticated | **Open**; stated in §6. The 128-bit Jorts profile may fit one 4,096-byte transaction beside a share (unmeasured). |
| GD 7.1, 6.2 | The mandatory `Connection: close` invites close-delimited bodies; a pin on the leaf key breaks at the server's next key rotation | **Open** (operations). |
| GD 5.4 | A seat does not authenticate its peer as the submitter | **Open**, low (it costs only the seat's work). Mode A names its seat in the request. Mode B could have the submitter sign the session id. |
| GE E1, C1 | Nothing a user or consumer runs closes a request; the consumer's admin pays rent it never gets back | **Open** at `e16931c` (only `sol/client/tests/e2e.rs` calls `close_request`). **Proposed**: build item 2, a permissionless Close that pays the recorded payer. |
| GE E2 | At the defaults every role loses money in SOL | **Decision** 3; defaults in §5. |
| GE E3 | Streaming is sized for 1,232-byte transactions | **Open**. 4,096-byte v1 transactions are active on mainnet (§5.4); build item 8. |
| GE E4 | The prover's cost grows with a response it cannot see | **Proposed**: the request's `max_body` caps the upload (D11), and the prover fee defaults cover the largest one. |
| GE E5 | Rent that no instruction returns (seat sets, key logs, server pins) | **Proposed**: D2 (no server accounts), D9 (no key logs), a seat set sized by N (§3). |
| GE S1, S2, G4 | Per-key rules cannot hold; standing is bought at the protocol's cut; stake is optional, so slashing takes nothing | **Dissolved**: no per-key rules, no protocol cut, and stake and slashing are proposed for deletion (D9), since neither rule needs them. |
| GE M1 | `Claim` is a first-take-all race, a priority-fee auction | **Proposed**: an optional named prover in mode B (§2.3). Mode A has no claim. |
| GE 6.1 | A pool prover cannot learn a request's template: only its digest is on-chain | **Open** at `e16931c`. **Proposed**: build item 6, the template's bytes in the request under a digest the program recomputes. |
| GE G7 / GC 5.1 | Four idle links fill a prover's four unclaimed slots | **Open** at `e16931c`. Uncommitted work by another lane in `crates/pqtlsn-transport/src/admission.rs` and `wss.rs` addresses it. In mode A the prover can admit only the seat key its own request names. |
| GC 3.1 | A silent TCP connection holds a notary-daemon thread forever | **Open** at `e16931c`. Uncommitted work by another lane in `daemon.rs`, `mesh.rs` and `remote.rs` addresses it. |
| GC 6.1 | The browser seat runs without deadlines | **Open** at `e16931c`. Another lane has an uncommitted change in `seat/wasm/src/lib.rs`. |
| GC 2.1 | The program's hashes silently stopped at eight parts | **Code**, `e16931c`. |
| GC 3.3 | A seat posts its release once, at `confirmed`, through one RPC, and never looks again | **Open**, liveness: re-post until the account shows the bit. |
| GC 8 | No test equates the MPC's GF(2^8) sharing with the program's | **Open**; build item 1. |
| GC 5.2, 5.3 | The relay's browser half is unauthenticated, and a race can wedge a request | **Open** (the relay is not wired yet). |
| GC 9 | The design document is fifteen rows stale | This document. |
| GE T1 | DREGG's pool liquidity caps how many requests can be funded | A consequence of fees in the token (§5.3). |

---

## 1. What must hold, and what is no longer claimed

**No forged answer.** The program concludes FULFILLED or UNANSWERED only with bytes a server holding the
pinned name's certified key sent in that session. A forged answer needs the prover together with `t` seats (one
seat in two-party), or a broken assumption (§6, P1).

**No unattributable loss.** An escrowed amount (fee, bond) goes to another party only on an outcome that a
party reaches only by deviating from the protocol. Today two outcomes qualify:
- EXPIRED_UNOPENED: committed records never streamed. Only the prover holds the ciphertext. D11 removes the
  case.
- A bad tag, once the MPC check of §4 exists: an honest prover never commits a record the check failed.

Every other failure returns each escrow to the party that posted it.

What is still lost on an unattributable failure, and stays lost: the transaction fees of whoever posted, and
the off-chain work. In SEATS_SILENT a seat that did release correctly is unpaid, because the shortfall (other
seats' silence, or a failed asymmetric proof) cannot be attributed. With the defaults in §5 these amounts are
fractions of a cent, apart from MPC compute.

**No longer claimed:**
- that the prover cannot read the answer before committing (the old P4/P5);
- that a session began after the claim;
- that the requester controls when the request is sent.

The authenticated engine still prevents the prover from reading the key early. Nothing rests on that.

---

## 2. The two modes

### 2.1 Shared ground (built unless marked)

- **Server pin**: `server_id = Keccak("pqtlsn/server" ‖ len ‖ name ‖ SHA-256(SPKI))`. The seats verify the
  chain under their own roots and compare it with the pin. The server is the TLS peer: for a CDN-fronted API,
  the edge.
- **Session.** The prover and the seats jointly generate the ML-KEM key, decapsulate on shares, and run the
  label-fixing key schedule. The opened-inner-state schedule is off (`12a2467`); its gated replacement is
  built and switched off (`4a16f4e`). One request record is encrypted inside the MPC, with the prover's private
  bytes as its input. The application stage outputs:
  - Shamir shares of `SATS_0 ⊕ pad` to the seats;
  - `sats_commit` and `pad_commit` to all.
- **Statement** `H_C` v4, 538 bytes (`crates/pqtlsn-sol-wire/src/statement.rs`). The seats sign it with ML-DSA-87
  for receipts. On-chain, each seat's release is a Jorts Everyday80 signature over
  `Keccak(domain ‖ program ‖ request ‖ D ‖ R ‖ n ‖ seat ‖ share)` (`release.rs`).
- **Commit** (the submitter only, once per request): `H_C`, R (a Keccak Merkle root over the records),
  `n`, pad and salt. The program checks `check_statement`, `check_chain_profile` and the pad.
- **Release** (the seat signs, anyone pays): only in COMMITTED, until `release_end`. Once `t` releases are
  in, the program reconstructs, XORs the pad, checks `sats_commit`, and derives the key and IV (RELEASED).
  Shares off the polynomial are marked in WRONG.
- **Stream** (anyone, in practice the prover): ChaCha20-Poly1305 from record 0, HTTP/1.1 framing, extraction,
  each transaction checked against R. FULFILLED, UNANSWERED or FAULTED.
- **Settle** (anyone), then **Close**. Today Close needs the requester's signature (§3, D10).

### 2.2 Mode A: the requester is its own prover

For a requester that holds a credential (or wants one party it trusts to vouch), with a counterparty, public or
TEE seat. Two parties, either engine. A quorum of public seats also works, under the authenticated engine.

| Party | Holds |
|---|---|
| Requester-prover | its Solana key; the credential (private request bytes, never leaving its process); its ML-KEM share; the pad and salt; the server socket; the response ciphertext |
| Seat | its Jorts key with its journal, and its ML-DSA link key; its ML-KEM share; its share of `SATS_0 ⊕ pad`. A counterparty seat in a tab makes a fresh key per request (measured: 0.34 to 0.42 s). |
| Chain | the request (seat set, server, template digest, query, fees, deadline), the escrow (the seat fees) |

Message sequence:

| # | From → to | What | State after |
|---|---|---|---|
| 1 | requester → chain | `CreateRequest` naming itself as submitter, plus seat set, server, template digest, query, seat fee, deadline, `max_body` | CLAIMED (self). Unbuilt (item 5). Today: OPEN, then the requester claims its own request with a bond. |
| 2 | prover ↔ seat | link (ML-KEM-1024 + ML-DSA-87); hello carrying the configuration. The seat checks the request at `confirmed`: it exists, names the seat's key and owner, and accepts the engine and suite. | |
| 3 | prover ↔ seat | preprocessing, keygen, handshake. The seat checks the certificate chain, CertificateVerify and Finished. Application stage. The joint request record, checked against the template. | |
| 4 | server → prover | response records. With §4: the joint check on every record's tag and type, and the prover commits only on a pass. | |
| 5 | prover → chain | Commit | COMMITTED |
| 6 | seat | reads COMMITTED (D equal to its own statement, R, n). Today it waits for finality; after D7, `confirmed`. Then it journals, signs and posts Release. | RELEASED |
| 7 | prover → chain | Stream. After D11 the ciphertext is uploaded at step 5 and anyone opens it. | FULFILLED / UNANSWERED / NO_ANSWER |
| 8 | anyone | Settle; Close returns the rent to the payer (D10) | settled, closed |

- **Who pays whom.** The requester escrows `seat_fee × n`. Each seat with a correct release inside the release
  window is paid `seat_fee`, and the rest returns at settle. A counterparty seat may take `seat_fee = 0`.
- **Bonds.** None.
- **Deadlines.** Two:
  - `deadline`: the last slot for a Commit;
  - `release_end = max(deadline, commit + 150)`: so that seats are never short of time to release.

  Until D11, `open_end` too. No claim window.
- **Who is protected against what:**
  - The relying counterparty trusts nobody else for integrity: forgery needs its own seat. It does trust the
    page it runs, which today prints its own wasm hash and pins nothing (GE O1).
  - A public seat must not collude with the requester.
  - A third party reading the answer trusts the seat choice, which `Answer` exposes (Q11).

### 2.3 Mode B: a pool prover serves a requester that cannot run one

For a requester with no off-chain presence (a program asking by CPI, a light client). Public data only: the
prover sees every request byte. A quorum of public seats, authenticated engine. The asymmetric engine is
two-party by construction; that is not a restriction for rerolling.

| Party | Holds |
|---|---|
| Requester | its Solana key; the fee escrow |
| Pool prover | its Solana key and the bond; its ML-KEM share; the pad; the socket; the ciphertext. No credential: the template is public, and its bytes are in the request (item 6). |
| Seats (`t` of `n`, every seat computing: see D12) | as in mode A |

Message sequence:

| # | From → to | What | State after |
|---|---|---|---|
| 1 | requester → chain | `CreateRequest` with seat set, server, the template's bytes, query, prover fee, seat fee, bond, deadline, claim window, and optionally one named prover | OPEN |
| 2 | prover → chain | Claim, posting the bond. If the request names a prover, only that key may claim. | CLAIMED |
| 3-7 | | as in mode A, with `t` releases | |
| 8 | anyone | the claim window passes with no Commit: Settle reopens the request and returns the bond | OPEN again. Unbuilt: today EXPIRED_UNCOMMITTED, bond to the requester. |

Who pays whom (§2.4): `prover_fee` to the prover when the server's answer was opened (FULFILLED or
UNANSWERED); `seat_fee` to each correct release in the window.

Bond:
- needed only for the attributable post-commit faults of §1;
- default `bond = seat_fee × n`, so that the requester is whole when it has paid seats for a session the
  prover spoiled;
- needed by nothing at all once D11 and §4 are both built and a bad tag stays no-fault. Keep it only if §4
  is built.

Deadlines: `deadline`, `claim_window`, `release_end` (and `open_end` until D11).

The claim window exists only to hand exclusive commit rights to one prover for a bounded time. Griefing by
claiming and sitting costs the requester time only, up to `deadline`, and a named prover removes it. That
residual is accepted.

### 2.4 Outcomes, under both modes

| Outcome | When | Prover fee | Seat fees | Bond | Status at `e16931c` |
|---|---|---|---|---|---|
| FULFILLED | value extracted | to the prover | each correct release in the window | back | built. Today the seats' share is split equally among correct releases that came before RELEASED. |
| UNANSWERED | a whole HTTP response the query does not match: another status, framing, type, size, no match | to the prover (the server answered) | as above | back | built |
| NO_ANSWER | the stream carries no HTTP response: a fatal alert other than `close_notify`, records that stop before the message ends, a bad tag (until §4) | back to the requester | as above | back | **unbuilt**. Today alerts are UNANSWERED (paid, H2) and the others FAULTED (bond to the requester). |
| FAULTED | a committed record fails its tag, or carries an alert or truncation the joint check had shown to the prover (only once §4 is built) | back to the requester | as above | to the requester | today: bad tag or truncation |
| uncommitted | no Commit by the claim window (mode B) or the deadline | back (mode B reopens) | back | back | **unbuilt**. Today the bond goes to the requester. |
| SEATS_SILENT | COMMITTED and fewer than `t` correct shares by `release_end` | back | back | back | built (SILENT bitmap and event) |
| UNOPENED | RELEASED, not concluded by `open_end` (until D11) | back to the requester | as above | to the requester | built. Today seats are unpaid here. |

UNANSWERED stays paid because the requester chose the server and the template. A vantage the server
dislikes (a blocked network, a bot rule) is the one way a prover influences that answer. It is unattributable
and stays a residual (GD 4.4). A requester that minds names its prover (§2.3).

---

## 3. Deletions from the program, by name

Each row says what the deleted thing existed for and what deleting it loses.

| # | Delete | It existed for | Deleting it loses |
|---|---|---|---|
| D1 | `INIT_CONFIG`, `SET_CONFIG`, the config account (`ADMIN`, `SEATS_BPS`, `BURN_BPS`, `TREASURY_BPS`, `TREASURY`, `OPENER_REWARD`, `SERVER_FEE`). The request's copies `SEATS_BPS`, `BURN_BPS`, `TREASURY_BPS`, `TREASURY`, `OPENER_REWARD` are replaced by `PROVER_FEE` and `SEAT_FEE`, absolute amounts the requester sets. | a deployment-wide fee policy, a treasury, a burn | an admin and its policy (also F6's residual); the treasury and burn (decision 4; burn sent fees to nobody who works) |
| D2 | `REGISTER_SERVER` and server accounts; the request's `SERVER`. The program computes `server_id` from the name and SPKI hash in `CreateRequest`. | a shared pin and a registration fee | one shared, permanent 329-byte record per pin (0.0023 SOL that is never returned) |
| D3 | `CLOSE_REQUEST` requiring the requester's signature, replaced by a permissionless Close after settle that pays rent and residue to the recorded `PAYER` (D10) | — | nothing: today nothing shipped can close a consumer's request (GE E1, C1) |
| D4 | `Claim`, bond and claim window in mode A (the submitter is fixed at creation) | exclusivity against strangers | nothing: the requester is the only possible submitter |
| D5 | `REQUIRE_AUTHENTICATED` and the engine-floor check in `check_statement` (`process.rs:710-712`); the consumer's "authenticated required" check | the no-peek property | a requester's way to demand that property, which is no longer claimed |
| D6 | The bond's forfeiture on uncommitted, bad-tag and alert outcomes (`settle`, `process.rs:1152-1154`) | deterring the prover | an incentive the chain had no right to apply (§2.4). Fault remains for UNOPENED and, with §4, a checked bad tag. |
| D7 | `slot` and `slot_hash` in H_C (offsets 434 and 442); the SlotHashes account in Commit; `check_slot` and `session_slot`; `tail::CLAIM_UNIX` and the rule "not more than 300 s before the claim"; seats waiting for finality (read at `confirmed` instead); the requirement of two agreeing RPC endpoints (operator's choice) | binding a session to after its claim (moment choice); the cluster binding through SlotHashes; L1 | that binding, and the 13 to 17 s wait for finality before both the session and the release. No-forgery does not rest on them (§6 P1). Keep: the statement time within 300 s of the chain clock, `genesis` in H_C, and a per-session `getGenesisHash` check at the seat. |
| D8 | `share_root` in H_C (offset 370) | Q8's blame at `t = n` | nothing on-chain reads it |
| D9 | `DEPOSIT_STAKE`, `WITHDRAW_STAKE`, `SLASH_STAGE`, `SLASH_FINISH`, the slash and `seatkey` log accounts, `STAKE`, `STAKE_CHALLENGE_SLOTS` | a penalty for Jorts leaf reuse; a basis for pool sampling | the economic penalty for a seat that signs two digests on one leaf. Leaf safety remains the journal's (pk-named, flock, fail-closed) and the bitmap's. Neither rule of §1 uses stake, and stake is optional today anyway (GE G4). ember's call: slashing was a coordinator decision (#9797). |
| D10 | — (an addition): `PAYER` in the request, so that rent returns to whoever paid it | | |
| D11 | Stream's Merkle path (`records.rs` commitment, proofs in every stream transaction), `RESP_COMMIT` as a Merkle root, EXPIRED_UNOPENED, `OPEN_GRACE_SLOTS`, `OPEN_SLOTS_PER_RECORD`, `RELEASE_SLOT`. Replaced by: the commitment is an upload. Commit creates a ciphertext buffer of the declared length (at most `max_body` plus record overhead), paid by the prover. The submitter writes chunks at offsets, in parallel. `Seal` checks every record header (`17 03 03`, length) and fixes `R = Keccak(buffer)`. Seats release on the seal. After RELEASED anyone opens from the buffer, limited by compute rather than transaction size: about 20 KB per 1.4M-CU transaction at 4,395 CU per 64 bytes. | the prover's duty to stream; a front-run window (GD 4.3) | the property that a commitment is one transaction. Rent floats on the buffer until Close: 5,080 lamports a byte, so 0.0845 SOL ($5.17) for 16.5 kB, returned to the prover. |
| D12 | Outer seats (committee smaller than the set): `Config` committee, the masked share hand-off, the statement's committee field | more signers than computing parties | sets above five computing parties. All computing seats together hold every share anyway (GD 3.3), so outer seats add a signature and no security. |

Kept: `CREATE_REQUEST`, `CLAIM` (mode B), `COMMIT`, `RELEASE`, `RECONSTRUCT`, `STREAM` (or Open after D11),
`SETTLE`, Close, `CREATE_SEAT_SET`, `ROTATE_SEAT_ROOT`, `EXPIRE_SEAT`, `WITHDRAW_EARNED`, and the WRONG and
SILENT bitmaps.

A seat set should be sized by N (`88 + 232 N` bytes) instead of the 3,800 bytes of 16 slots: a one-seat set's
rent falls from 0.01995 SOL to 0.00228 SOL. One instruction should close a set whose seats have all expired.

---

## 4. Checking the response inside the MPC

The proposal (GD 6.1, option (e)). Before the commit, the MPC checks each response record's Poly1305 tag and
opens one bit per record, so that an on-path attacker cannot make an honest prover commit bytes that later fail.

**What computes it.** The request record already gets its tag this way (`session/party.rs:1083-1131`, `mpc_record`):
1. one ChaCha20 block under the client key in a garbled stage yields Poly1305's `r` (as additive shares mod
   `2^130 - 5`, the prover's share an output) and keeps `s`;
2. the powers of `r` come from Gilboa multiplications on shares (`arith.rs`), in two rounds per doubling of
   depth;
3. the accumulator over the public ciphertext is local;
4. the tag comes out of a second garbled stage.

For the response the same machinery runs under the server key and IV. Those must be kept as carried wires
from the application stage, as the client key is kept for the request.

**The ciphertext is shown to the seats.** It becomes public on-chain anyway (and under D11 before the key).
Keeping it as the prover's private input would need a mod-`p` multiplier inside the circuit for every 16-byte
block. The repo has none: a schoolbook 130 × 130 is about 17,000 AND, so about 1,060 AND per byte and about
590 MB for a 16 KB response in two-party authenticated garbling. Rejected.

**What it opens.** Per record: the equality bit `tag = received tag`, never the tag itself. An opened tag
for a tampered ciphertext together with the real one gives `r` and `s` for that record. It also opens the
record's last plaintext byte (the inner content type when unpadded), and for a three-byte alert record its two
alert bytes. One more ChaCha20 block covers both.

**Cost per record**, from the Lean-emitted circuits (`crates/pqtlsn-mpc/artifacts/*.xorand`, AND rows counted
2026-12-09): ChaCha20 block 10,408; add mod `2^130 - 5` 390; add mod `2^128` 127; equality of 128 bits about
127.

| Item | AND gates, two parties |
|---|---|
| Poly1305 key block | 10,408 |
| the prover's share of `r` (one subtraction per seat) | 390 |
| the tag stage: the sum of shares, plus `s`, compared | 2 × 390 + 127 + 127 = 1,034 |
| content-type and alert block | 10,408 |
| **per record** | **about 22,240** (three parties about 23,000; four about 23,800) |

Bytes per AND online, from the README's tables:

| Engine | Parties | Bytes per AND | Per record |
|---|---|---|---|
| authenticated | 2 | 34 | 0.76 MB |
| authenticated | 3 | 195 | 4.5 MB |
| authenticated | 4 | 490 | 11.7 MB |
| asymmetric | 2 | about 25 (derived from its online 18.4 MB against the matching circuit's 731k AND; not measured per gate) | about 0.56 MB |

Gilboa (`arith.rs:58-111`) costs one multiplication per 16-byte block of `aad ‖ ct ‖ pad ‖ lengths`. Each
party broadcasts 17 bytes and sends 2,210 bytes to each peer: about 4.4 KB per block for two parties, about
13 KB for three. That is 0.1 MB for a 330-byte response and about 4.5 MB for 16 KB (two parties). Rounds: two
garbled stages, plus two per doubling (about 22 for a 16 KB record).

Against the two-party authenticated session's 24.8 MB online, a one-record 330-byte response adds about 0.9 MB
(about 4 %), and a 16 KB one about 5.3 MB (about 21 %).

**Security of the check.** The Gilboa legs are passively secure up to additive errors and one
selective-failure bit (`arith.rs:9-19`):
- A malicious seat can force "fail". That is a denial it could cause anyway by stopping.
- It cannot force "pass" for an altered record: that needs an additive error equal to
  `T' - tag(c', r, s)`, a value of a polynomial in the honest party's random share.
- Under the asymmetric engine a cheating prover learns the key anyway. The check protects honest provers,
  which is its purpose.

**What it removes.** The prover's commit rule becomes: commit only if every record's tag passed, no record is
a fatal alert, and (if the target servers send it) the stream ends in an authenticated `close_notify`. Then:
- **Bad tag**: an honest prover never commits one, so a bad tag on-chain is a deviation, and FAULTED with the
  bond is justified again.
- **Server alert**: shown to the prover before the commit, so the honest prover does not commit, and a
  committed alert is likewise a deviation. That settles H2 without paying anyone for an alert.
- **Truncation**: removed only if the rule requires `close_notify`. RFC 8446 §6.1 says each party MUST send
  it before closing its write side, but whether the five live targets and api.kraken.com do is unmeasured.
  Where they do not, truncation stays NO_ANSWER.
- **Unstreamable records** (a header the program refuses): need no MPC. The prover's commit builder should
  apply the program's own header rule (`records.rs` `split` checks only the length; `begin` also requires
  `17 03 03`). D11's seal check makes it a program rule.

**What it does not remove.** Resets and drops before the commit: those are already no-fault (no commitment,
§2.4).

**Recommendation.** Build it (item 9), after the no-fault outcome table (item 4), because only the check makes
a bad tag attributable. Until it exists, a bad tag is NO_ANSWER. Its cost is under a megabyte a record in
two-party sessions.

---

## 5. Economics: fees in DREGG only, no builder fee

### 5.1 The split

The requester sets the amounts:
- `prover_fee` (mode B only);
- `seat_fee` per seat;
- `bond` (mode B).

The escrow holds `prover_fee + n × seat_fee`. At settle:
- each correct release inside the window gets `seat_fee`, whether it lands before or after RELEASED (late
  releases are checked against the reconstructed polynomial with `release::interpolate_at`, which exists);
- the prover gets `prover_fee` on FULFILLED or UNANSWERED;
- whatever is unpaid returns to the requester.

There are no basis points, no treasury, no burn and no opener reward. The live runs show the race this ends:
the third honest seat's release was refused and unpaid in every run, with its leaf spent.

### 5.2 Prices, rent and transaction counts (read 2026-12-09, 19:27 UTC)

- SOL $61.13 (CoinGecko simple price).
- DREGG $0.0007032 (pumpswap pool `2XHrhk…`, DexScreener; liquidity $83,134). The critique's figures of the
  same morning were $62.16 and $0.0007372.
- Fee per signature 5,000 lamports, i.e. $0.000306. Recent prioritization fees: median 0 over the last 150
  slots, globally and for the Token-2022 program (`getRecentPrioritizationFees`, mainnet).
- Rent is now 5,080 lamports a byte including the 128-byte overhead (SIMD-0437-2, active since epoch 1033).
  The critique used 6,960. `solana rent -um`:

| Account | Bytes | Rent-exempt minimum |
|---|---|---|
| request | 3,400 (`tail::LEN`, printed from the crate) | 17,922,240 lamports (0.01792 SOL, $1.10) |
| escrow | 165 | 1,488,440 lamports ($0.091) |
| seat set (16 slots) | 3,800 | 19,954,240 lamports ($1.22) |
| server pin | 329 | 2,321,560 lamports |

Two of those claims elsewhere are wrong: `sol/DEPLOY.md:70` says "about 2.8 KB, about 0.01 SOL", and GE says
0.0224 SOL per request.

Measured transaction counts, from the three live runs (Kraken, a 330-byte body, 2-of-3) and the README's stream
counts:

| Role | Transactions | SOL, 330 B | SOL, 16.5 kB |
|---|---|---|---|
| requester | create, close: 2 | 10,000 lamports ($0.0006), plus 0.0194 SOL rent returned at Close | same |
| prover (mode B) | claim, commit, stream × 5, settle: 8 | 40,000 lamports ($0.0024) | stream × 27: 33 tx, $0.010 |
| seat | release: 1 (plus `WithdrawEarned`, amortized) | 5,000 lamports ($0.0003) | same |
| mode A requester-prover | create, commit, stream × 5, settle, close: 9 | $0.0028 | $0.011 |

With 4,096-byte transactions (§5.4) the stream for 16.5 kB falls to about 5 transactions. With D11 the upload is
parallel and the open is 1 to 2 transactions.

Off-chain, per session and party: authenticated 105 MB of traffic, 2.4 s, 1.45 GB; asymmetric 24 MB, 1.3 s,
0.45 GB. At a cloud egress price of $0.05 to $0.09 a GB the traffic is $0.005 to $0.01 per session, more
than the SOL.

### 5.3 Defaults

| Amount | Default | USD today | Covers |
|---|---|---|---|
| `prover_fee` (mode B) | 2,000 DREGG | $1.41 | the prover's SOL at 16.5 kB ($0.010) 140 times, and its traffic |
| `seat_fee` | 300 DREGG each | $0.21 | a release ($0.0003) and the session's traffic about 20 times |
| `bond` (mode B) | `seat_fee × n`: 900 DREGG for 3 seats | $0.63 | the seat fees the requester pays when the prover's fault spoils a session |
| mode A seat fee | 300 DREGG (0 allowed for a counterparty seat) | $0.21 | as above |
| `claim_window` (mode B) | 300 slots (about 2 min) | | one session (24 to 39 s measured) plus a commit, at `confirmed` |
| `deadline` | 3,000 slots (about 20 min) | | |

A 2-of-3 mode-B request then costs 2,900 DREGG ($2.04), within "a few dollars". The requester also fronts
0.0194 SOL of rent, returned at Close, and with D11 the prover fronts the buffer's rent.

Consequence of fees in the token: 10,000 such requests need 29 million DREGG, half the main pool's 57.9
million (GE T1). The token's liquidity bounds usage. That is a fact to watch, not reopened here.

### 5.4 Are 4,096-byte transactions usable on mainnet today?

| | |
|---|---|
| **Confirmed** | The feature account `txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL` (`enable_tx_v1`, "SIMD-0385: Transaction V1") is activated on mainnet-beta at slot 447,120,000 (epoch 1035), and on devnet at slot 492,480,000. Read with `getAccountInfo` on both public RPCs, 2026-12-09. |
| **The format** (SIMD-0385, status Activated) | 4,096 bytes for v1 transactions only (version byte 129). No address lookup tables. At most 12 signatures, 64 accounts and 64 instructions. Compute-budget settings go in the header; ComputeBudget instructions are ignored. Legacy and v0 stay at 1,232 bytes. SIMD-0296, "Larger Transaction Size", is still in Review, but SIMD-0385 itself sets the limit. |
| **Not confirmed** | That RPC `sendTransaction`, the TPU and QUIC ingestion accept v1 packets over 1,232 bytes in practice; that `solana-sdk`, `@solana/kit` or wallets build them; that `solana-test-validator` 4.0.2 accepts them. The client builds a legacy `Transaction` and refuses anything over 1,232 bytes (`pqtlsn-sol.rs:124-128`). No v1 transaction was sent. |

The page `solana.com/upgrades/larger-transaction-sizes` returned a bot checkpoint and then HTTP 429.

Nothing in the program needs a lookup table except `SLASH_STAGE`'s fifth account, which D9 deletes. Item 8
begins with one v1 transaction on devnet.

---

## 6. Properties

**P1. No forged answer, unless the prover colludes with `t` seats (one in two-party).**

Assumptions:
- ChaCha20-Poly1305 tags are unforgeable without the key.
- Keccak-256 is collision resistant.
- Jorts Ev80 is one-time unforgeable (80 bits against Grover; the profile was chosen so that a signature and a
  share fit one 1,232-byte transaction).
- The seats' WebPKI roots are sound, and the server's certificate signature (classical) holds.
- The prover's pad is uniform. Its generator is the only source.

Argument:
1. A record's tag verifies only under `SATS_0`.
2. Before any seat reveals anything, nobody on the prover's side holds `SATS_0`. The seats hold shares of
   `SATS_0 ⊕ pad`, and the prover the pad. Under the asymmetric engine the prover may learn it by deviating,
   and then its proof fails.
3. A seat reads (D, R, n) and only then reveals. In the authenticated engine the reveal is its release. In the
   asymmetric engine it is the opening of its inputs (`quorum.rs:836-852`: `chain_committed`, then
   `notary_reveal_and_verify`, then `post_release` over the R read first). The out-of-process signer refuses
   any R but the one in the release it is handed (`signer.rs`, `decide_jorts`).
4. The journal holds at most one release per request account and claim. Asked again, it returns the journaled
   signature.
5. So every release names an R that was fixed before anyone on the prover's side could seal a record. The
   program opens only records under that R.

This holds **whatever the seat's chain view says**. A view that lies about the commitment makes the seat
release early: the prover then learns the answer (a peek, no longer a concern), or the seat's release names an
R that never lands (silence). Finality is therefore a liveness condition. D7 relaxes it to `confirmed`, and to
one endpoint if the operator likes.

To review before D7 is built:
- the journal key must become (request account, D) once the claim slot is gone;
- the refuting test is item 7's.

Not new, and stated: whoever can prove can also ask the server itself.

**P2. Nobody but the prover and the server learns the request's private bytes, unless every computing seat
and the prover's own inputs are compromised.**

Holds on the label-fixing schedule (`12a2467`), with one joint request record and the key-update split refused
in two-party mode (`4784f62`). The passively secure multiplications (Poly1305 key, X25519) leak at most one bit
of single-use values to an active cheater. In mode A the private bytes never leave the requester. In mode B
there are none.

**P3. The response is public.** After RELEASED the key and IV are in the account, and every committed
ciphertext byte is on-chain. A response that echoes a credential, sets a cookie or carries personal data
publishes it, permanently. Templates must be chosen with that in mind. The page and CLI should say so before
creating a request (unbuilt).

**P4. No escrow moves on an unattributable outcome** (§1, §2.4). Unbuilt in three places:
- NO_ANSWER;
- uncommitted → refund (and reopen in mode B);
- the per-seat fee.

**Withdrawn.** The old P4 (no peek under the authenticated engine) and P5 (the cost of walking away under the
asymmetric engine). P6 (release only after finality) is no longer needed for P1.

**Post-quantum, stated.** The key exchange is post-quantum, and so are the MPC links (ML-KEM-1024 + ML-DSA-87).
The on-chain attestation is Jorts at 80 quantum bits. Classical:
- the server's certificate;
- every Solana signature (requests, claims, commits, the upgrade authority);
- consensus;
- RPC and page delivery over WebPKI;
- the silent-OT setup set: `2^105` against the Grover-accelerated algebraic attack, by `ferret.rs`'s own table.

---

## 7. Attacks

Status at `e16931c`:
- **BR**: built and reviewed. Reviews F/G/H, the core review, and the GLM code critique, which read the
  batches of `4a16f4e` and `eced0f8`.
- **BU**: built, unreviewed.
- **D**: decided, unbuilt.
- **P**: proposed here.
- **O**: open.

| # | Attack | By | Defence | Status |
|---|---|---|---|---|
| A1 | fabricate records after learning `SATS_0` (asymmetric deviation) | prover | one Commit; releases bind R; the notary verifies the proof after reading R | BR (F1; GC 1: `gtp.rs`, `quicksilver.rs`, `threehalves.rs` read against the papers) |
| A2 | `t` seats plus an on-path injector seal records (zero pad, H1) | seats + network | the pad, with `pad_commit` output by Lean and checked at Commit | BR (`4a16f4e`; GD 3.2, GC 12) |
| A3 | a weak pad restores A2 | the prover's generator | assumption (P1). Mode A: the requester's own generator | O |
| A4 | a lying chain view makes seats release early | RPC or path | R fixed before any reveal; one release per session (P1) | journal and order BR; the sufficiency argument P |
| A5 | a release reused for another commitment, request or program | anyone | release digest binds program, request, D, R, n, seat, share | BR |
| A6 | one seat's key counted `t` times | one seat | duplicate keys refused, ordered pins, `seat_keys` in H_C v4 | BR (G2, `eced0f8`) |
| A7 | Jorts leaf reuse | seat operator | journal named by public key, flock, fail-closed; on-chain bitmap; slashing (D9 proposes deleting it) | BR (G3, L2) |
| A8 | a quantum forger of seats' attestations | | Jorts Ev80 | O (parameter) |
| A9 | substitute the request | prover | template digest in H_C, compared; one joint record | BR |
| A10 | truncate or withhold request records | prover | one joint request record | BR |
| A11 | hashing a prefix of what was named | implementation | asserts on more than 8 (or 6) parts | BR (`e16931c`) |
| A12 | a consumer reads a sock-puppet's answer | anyone | `Answer` exposes set, `t`, engine, requester; the example checks them | BR (Q11, `eced0f8`) |
| A13 | price rollback in the consumer | anyone | `Date` must be newer | BR (L3) |
| A14 | notary supplies another label's inner digest (core-1) | two-party notary | opened schedule off; gated version built and off | BR (`12a2467`); gate BU (`4a16f4e`) |
| A15 | notary writes the request tail (core-2) | notary | split refused in two-party mode | BR (`4784f62`) |
| U1 | on-path flip, alert or reset costs the prover its bond | path, requester | NO_ANSWER and uncommitted refund (§2.4); the MPC check (§4) | D / P |
| U2 | seat stalls before the commit, so the prover's bond goes to the requester | seat | uncommitted refunds both; mode A has no bond | D |
| U3 | seat silent after the commit, or a failed proof | seat, prover | SEATS_SILENT: everything back | BR |
| U4 | requester collects bonds through its own seat | requester | mode A has no bond; mode B seats are not the requester's | decision 2 |
| U5 | finality stall expires every request | chain | expiry moves no stake; seats read at `confirmed` | D / P |
| U6 | slowest honest seat refused and unpaid; leaf spent | timing | per-seat fee; correct late releases accepted | P |
| U7 | prover paid for a provoked alert (H2) | prover | NO_ANSWER: no prover fee | D |
| U8 | finisher reward front-run | leader | paid to the prover | BR (L4) |
| U9 | request rent never returned | — | permissionless Close to `PAYER` | P |
| G1 | claim and sit (mode B) | anyone | time only; reopen; named prover | P |
| G2 | silent connections hold notary threads | anyone | read timeout and connection cap | O (another lane's uncommitted diff) |
| G3 | four idle links fill the prover's unclaimed slots | anyone | admission by the request's named seat key (mode A) | O (another lane's uncommitted diff) |
| G4 | a prover parks a browser seat | prover | deadlines in the tab | O (another lane's uncommitted diff) |
| G5 | relay pre-emption and wedge | anyone | authenticate the browser half; clear `active` | O (unwired) |
| G6 | a seat drafted into cloned sets and flooded | requester | the seat's server and set policy | O (operations) |
| G7 | claim race by priority fee | provers | named prover | P |
| R1 | the response published with personal data | requester's choice | stated (P3); warning | D |
| R2 | active cheating on the passively secure multiplications | minority seat | one bit of a single-use value | accepted |
| O1 | server key rotation breaks pins; close-delimited bodies refused | operations | | O |

---

## 8. Status at `e16931c`

| Part | Built | Reviewed | Decided, unbuilt | Open |
|---|---|---|---|---|
| MPC session, both engines, chain-ordered release with the pad | yes | yes (core review, GC) | — | Q16 cap; the outer-seat deletion (D12, P) |
| Program: commit, release, reconstruct, stream, settle, WRONG, M1, L6, H3 (`t < n`), stake withdrawal, slashing after rotation | yes | yes (review-3, GC) | — | D1-D11 (P) |
| Fee split by basis points with treasury and burn; server fee | yes | yes | removal (decision 4) | — |
| Outcome table of §2.4 | partly | — | NO_ANSWER, uncommitted refund (decision 1) | per-seat fee (P) |
| Mode A (self-prover) | no | — | decision 2 | the program path (item 5) |
| Mode B: template bytes on-chain, reopen after the claim window, named prover | no | — | — | items 4, 6 (P) |
| Seat: two-endpoint RPC, pk-named journal, signer reads the account | yes | yes (GC 3.4) | — | D7 relaxes (P) |
| Browser seat (wasm notary in a tab) | yes (`4a16f4e`) | partly (GC 6) | — | deadlines (in progress); chain-ordered session from a tab; page integrity |
| Prover transports: WebRTC Direct, wss, ICE, relay | yes (`4a16f4e`, `cf9b074`, `74c9167`) | partly (GC 5) | — | admission (in progress); relay findings; wiring into a daemon |
| Close path | instruction only, requester-signed | yes | — | D3 and D10 (P) |
| v1 transactions | no | — | — | item 8 |
| In-MPC response check | no | — | — | item 9 (P) |
| Upload as commitment | no | — | — | item 10 (P) |
| Mode T, threshold signing, TEE seats | no | — | TEE acceptable (earlier) | deferred |
| Live runs | local validator, 2-of-3, FULFILLED, HTTPS chain view | — | — | a public cluster |

---

## 9. Build list, simplest first

Each item names the test that would refute it. "LiteSVM" means `sol/client/tests/e2e.rs`. Every test is run
filtered by name, never as a bare crate suite.

| # | Item | Refuting test |
|---|---|---|
| 1 | A test that equates `pqtlsn_mpc::shamir::share_with_coeffs` and `reconstruct` with `pqtlsn_sol_wire::release::share` and `reconstruct` (GC 8) | For `t` in 1..=3 and `n` in `t..=5`: equal shares from the same coefficients, and every `t`-subset reconstructs the same secret in both. Fails on any difference in points, field or Horner order. |
| 2 | Close (D3, D10): permissionless after settle; request rent, escrow rent and residue to `PAYER` | LiteSVM: a request asked by the example consumer settles; a third key closes it; the consumer admin gets back exactly the two accounts' rent (`17,922,240 + 1,488,440` lamports at today's rate). A Close before settle is refused. |
| 3 | Fees as amounts (D1, D2): `prover_fee` and `seat_fee` in `CreateRequest`; no config, treasury, burn, server accounts or opener reward | LiteSVM: FULFILLED pays exactly `prover_fee` to the prover and `seat_fee` to each correct seat, and returns the rest to the requester. No instruction's account list contains a treasury. A statement whose `server_id` differs from `Keccak(name, spki)` of the request is refused. |
| 4 | Outcomes (§2.4, D5, D6): NO_ANSWER; uncommitted refunds both and reopens (mode B); per-seat fee for every correct release until `release_end`, including after RELEASED; delete `REQUIRE_AUTHENTICATED` | LiteSVM: a record with a flipped tag bit, an alert record and a truncated body each settle with the bond returned and no prover fee. A claim that lapses reopens the request and a second prover fulfils it. A third correct release after RELEASED is paid; a wrong one is marked WRONG and unpaid. |
| 5 | Mode A: `CreateRequest` naming its creator as submitter (CLAIMED at creation, no bond, no claim window) | LiteSVM: a Commit by any other key is refused; the self-request commits with no Claim; settle pays only seats. A Claim on it is refused. |
| 6 | Template bytes in the request (mode B): stored, with a Keccak template digest the program recomputes and the seats compute too | LiteSVM: bytes that do not hash to the digest are refused at `CreateRequest`. A seat refuses a session whose request bytes differ from the stored ones by one byte. |
| 7 | D7 and D8: H_C v5 without `slot`, `slot_hash`, `share_root`; no SlotHashes at Commit; seat admission and release read at `confirmed`; the journal keyed by (request account, D); one endpoint allowed | `tests/asymmetric.rs` and a quorum test against a lying `FakeChain` that shows COMMITTED with an R of the prover's choice before anything is committed. The prover then learns `SATS_0` from the early releases (authenticated) or openings (asymmetric), seals other records and commits their R. Assert that no release under that R exists and the request never FULFILLs. Plus: a second release for the same (account, D) returns the journaled signature. |
| 8 | v1 transactions (4,096 bytes) in the client for stream (or upload) and release | First one v1 transaction to devnet carrying 3.9 kB of stream data, landed. Then LiteSVM, if it accepts v1: the 16.5 kB fixture opens in at most 6 stream transactions instead of 27. If either is refused, the item stops and the README's tables stand. |
| 9 | The in-MPC response check (§4): server key carried; per record a tag-equality bit, the last plaintext byte and alert bytes; the prover's commit rule; FAULTED for a committed failing record | An on-path fault that flips one response bit: the honest prover reports the record and does not commit (authenticated and asymmetric). A `Fault` that makes a seat shift its share cannot turn a flipped record into a pass. A prover forced to commit anyway ends FAULTED with its bond paid to the requester. Measured: bytes and rounds per record against §4's estimate. |
| 10 | Upload as commitment (D11): buffer, offset writes by the submitter, `Seal` with the record-header check and `R = Keccak(buffer)`, open from the buffer; delete the Merkle stream, UNOPENED and the grace period | LiteSVM: a buffer whose second record header is `17 03 01` cannot be sealed. Seats release only on a sealed buffer. A third party opens it after RELEASED in at most 2 transactions for 16.5 kB. A write after `Seal` is refused. Close returns the buffer's rent to the prover. |

Not in the ten, and owned elsewhere or later: the daemon, admission and tab deadlines (another lane's
uncommitted work); the genesis check at the seat; a seat set sized by N, with a close; D12 (outer seats); the
`close_notify` probe of the live targets (needed by item 9's commit rule); the P3 warning in the page and CLI;
re-posting a release until it is seen (GC 3.3).

---

## 10. Outside facts, and how they were obtained

All read 2026-12-09.

- Rent: `solana rent <bytes> -um` (solana-cli 4.0.2) for 3,400, 165, 3,800, 329 and 0 bytes.
- `solana feature status -um`: SIMD-0437-2 ("Set lamports per byte to 5080") active since epoch 1033.
  SIMD-0437-3 to 5 (2,575, 1,322, 696) inactive. SIMD-0326 (Alpenglow) inactive.
- Mainnet slot 479,514,495, epoch 1109.
- `getAccountInfo` of `txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL` on `api.mainnet-beta.solana.com` and
  `api.devnet.solana.com`: activated at slot 447,120,000 and 492,480,000.
- SIMD-0385 and SIMD-0296 texts at `raw.githubusercontent.com/solana-foundation/solana-improvement-documents`
  (read by a fetch agent, quoted in §5.4).
- `getRecentPrioritizationFees` on mainnet: 150 slots, all zero globally. For the Token-2022 program, zero
  to p90 with a maximum of 7,351,697.
- CoinGecko `simple/price` for SOL. DexScreener `latest/dex/tokens/XkeTXo…pump` for DREGG.
- AND gate counts: rows with two non-constant inputs in `crates/pqtlsn-mpc/artifacts/{chacha20_block,
  add_mod_p1305, add_2e128, gf128_mul, keccak_f1600}.xorand`.
- The request account's size: `pqtlsn_sol_program::tail::LEN`, printed by a scratch binary outside the repo.
