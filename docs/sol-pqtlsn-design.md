# sol-pqtlsn: the design as it stands

Date: 2026-12-09. Code: `main` at `375dc74` ("seats post their own releases; review fixes F1-F7, F8c-f, G1,
G2, G3"). Where a lane report and the code disagree, this document follows the code and says so (§9).

In flight, not on `main` when this was written:
- `12a2467` (gate green, #9986): the opened-inner-state key schedule switched off (core-1). The working tree already has
  `ENABLED = false`, so this document describes the fallback path.
- core-fixes F2b (READY #9956): `Config::check` refuses the KeyUpdate request split in two-party mode, both engines.
  F2c (agreed #9974, unbuilt): the split re-enabled with CATS_1 held by the prover and a key commitment (§2, Q16).
- core-fixes lows (READY #9973): the relayed response must be every logged record, not a prefix; a test that the
  asymmetric notary opens nothing before the commitment is finalized.
- `pqtlsn-opus-sol-fixes-2` owns the sol tree and is replacing the zero pad with a checkable pad (Q4).
- The browser seat was measured in a tab (`PQTLSN_OPUS_BROWSER_SEAT.md`; §4.5).

This is a statement of the design for a reviewer to attack. It covers what is built and what is decided but not
built, and it marks which is which. It replaces the attack table of the original plan
(`SOL_PQTLSN_PLAN_TRUSTLESS_DISCLOSURE.md` §8), which no longer describes the flow.

Status words used throughout:
- **built, reviewed**: in `375dc74` and read by at least one independent reviewer after its last change;
- **built, unreviewed**: in `375dc74`, never read by a reviewer in its current form;
- **decided, unbuilt**: a coordinator or ember decision that the code does not implement yet;
- **open**: no decision.

Sources of the decisions: coordinator messages on xbus #9635 to #9909; ember's decisions on the coordination board
(update 2026-12-09 04:45 onward); review reports F (first review), G (second), H/M/L (third), and the core review
(two findings, here "core-1" and "core-2").

---

## 0. Open questions and contradictions

These are the reason this document exists. Each states what cannot hold together, or where a rule or argument is
missing, and the options. None is resolved here.

**Q1. Under the asymmetric engine a peeking prover keeps its bond by committing anything.**
The asymmetric engine is admitted under chain order on the argument that "records fabricated after a peek get no
signature, and the bond deters a prover that peeks and walks away" (#9635). The settle rule says a request still
COMMITTED at the deadline is the seats' fault: fee to the requester, **bond back to the prover** (#9842(2)). A
prover that deviates in garbling to learn SATS early, and dislikes the answer, commits its records anyway. The
notary verifies the proof after the finalized commit, the proof fails, the notary does not release, and the request
expires EXPIRED_SEATS_SILENT. The prover gets its bond back. The chain cannot tell "the seat refused after a failed
proof" from "the seat was silent". So under the asymmetric engine the reroll costs nothing, and the stated
deterrent does not exist. Options:
(a) under the asymmetric engine, COMMITTED at the deadline forfeits the bond; an honest prover facing a silent
seat then loses its bond, and in solo mode the requester's own seat could collect it (see Q6);
(b) the notary posts a signed "proof failed" verdict and the program forfeits the bond on it; this trusts the
single seat's word against the prover, which nothing else in the design does;
(c) refuse the asymmetric engine under chain order. The browser-seat measurement makes this cheaper than it
looked: the authenticated notary ran in a desktop tab in 8.8 s with a 738 MB peak and 51.9 MB up, against 3.85 s,
398 MB and 3.0 MB for the asymmetric one (§4.5). The cost is upload and mobile memory, not feasibility;
(d) accept that asymmetric requests are rerollable and say so to requesters (then REQUIRE_AUTHENTICATED is the
only anti-reroll setting, and its default matters).

**Q2. A late commitment makes the seats "silent" and returns the bond (review M1), which is a second free abort.**
`commit` and `release` are both allowed up to the deadline, but a seat releases only after finality (about 32
slots) and, under the asymmetric engine, after the proof. A commit in the last ~32 slots always ends
EXPIRED_SEATS_SILENT with every seat marked silent and the bond returned. Under the asymmetric engine this is the
same free reroll as Q1 without even needing a failed proof. M1's two fixes (a release window after the commit, or
no commit in the last window) are accepted (#9909) and not built. Whichever is chosen fixes when settle may run
for a COMMITTED request, which also fixes L6 (the grace period runs from the deadline, not the release).

**Q3. Bad tags and server alerts blame the prover for things an on-path party can cause.**
Under chain order nobody on the prover's side can check a response tag before committing: the prover holds no key
and the seats never see the response. Today a record that fails its tag is FAULTED (bond to the requester). Review
H2's fix, accepted (#9909), makes every fatal alert except close_notify FAULTED too. An attacker on the network path
between prover and server can flip one bit of a response record (tag failure) or of the request record (the server
answers `bad_record_mac`). Either way the honest prover is FAULTED and the requester collects the bond. ember's rule
(board, solo-mode stalls) is "penalties only where the chain sees fault". A bad tag or a server alert is not
attributable on-chain to the prover rather than to the network. The requester has a motive and may be on-path (it
chose the server, and may run the prover's upstream). Options:
(a) keep FAULTED for both, and say that the bond insures against the path, not against the prover;
(b) make a bad tag or a fatal alert a no-fault outcome (fee and bond both refunded); under the asymmetric engine
this is again a free reroll (commit garbage after a peek), so the rule would differ by engine;
(c) under the authenticated engine, add a joint tag check before the commit (the seats see ciphertext again,
which chain order was designed to avoid) so that only records that passed are committed;
(d) H2's narrower variant: FAULTED only for the alerts a client's own bytes provoke, UNANSWERED for others. This
still blames the prover for an on-path bit flip of the request.

**Q4. The zero pad is still in the tree although it was reversed.**
#9842(1) adopted the zero pad (seats hold shares of SATS itself). Review H1 showed that then one seat (two-party)
or t seats (quorum) plus any on-path party forge any answer, without the prover. #9909 reverses it: a pad again,
with `pad_commit = H(pad ‖ salt)` an output of the circuit, carried in the signed statement, posted by the prover
in Commit and checked there; reconstruction is shares XOR pad. That message was sent after the fixes lane stopped
(#9903), and `375dc74` still has `prover_pad_len = 0` under chain order (`session/stages.rs:262`); the successor
lane `pqtlsn-opus-sol-fixes-2` is building the pad. Until it changes,
every authenticity statement in §5 for the tree is the weaker one. Open sub-questions:
- `pad_commit` needs a statement field (H_C v3, a new length and tag), a Keccak-f in the application circuit, and a
  Lean program with an evaluation theorem. None exists.
- The release stage (pad XOR, GF(2^8) Shamir sharing) was never a Lean program (`AppStage.lean:10-11`); it is Rust
  `gadgets::shamir_shares`. The pad change touches exactly that unverified part.
- After a padded Commit the pad is public. Nothing is lost by that, because R is fixed by then.

**Q5. Mode T as planned has the same hole as the zero pad.**
Mode T (decided direction, unbuilt) has the seats hold Shamir shares of the ML-KEM decapsulation key and release it
after the commitment. If the shares are of the key itself, t seats can reconstruct it before the commitment,
decapsulate the server's ciphertext, derive the traffic keys, and with an on-path position inject records the
honest prover commits: H1 again. Mode T needs the same masking (a prover pad posted at Commit, or the prover's own
KEM share kept out of the seats' sharing), and the plan does not have it.

**Q6. Solo mode: the stall rules conflict with the bond rules, and the program cannot tell the modes apart.**
ember's solo-mode rules (board, ~05:00): preprocess before the claim; a claim window of a few slots; a session with
no commitment refunds both sides in full; a prover that failed a claim cannot re-claim that request; local
blocklists and per-key completion counters; penalties only where the chain sees fault. "Pool-seat requests keep the
bond-to-requester rule." Conflicts:
- The program has one rule for CLAIMED past the window: bond to the requester. To apply "refund both" only to solo
  requests, the request needs a mode field. The requester sets it. A requester who controls a seat and declares
  *pool* mode collects the bond by stalling the session (the "requester collects bonds" attack). Seat keys are
  unlinkable to the requester on-chain, so the prover cannot verify the declaration. The prover's only defence is
  its own judgement of the seat set, which is unspecified.
- "Cannot re-claim that request" presumes a request returns to OPEN after a failed claim. Today a claimed request
  never returns to OPEN: CLAIMED past the window settles as EXPIRED, terminal. So either requests become re-claimable
  (a new state transition, and the slot-hash/claim-window binding must be per claim) or the rule is moot.
- With "refund both" and anyone allowed to claim, claim griefing is free: a stranger claims first, stalls, gets
  refunded, and a fresh key repeats it. Per-key blocklists and counters do not stop fresh keys. Rule (1) (the
  browser preprocesses with a chosen prover before the claim) implies the claim must be authorised by the seat or
  name the prover in the request; neither is in the decision.
- Q1 applies: the realistic browser seat is the asymmetric engine, where a deviating prover escapes with its bond.

**Q7. Retry after a spoiled release does not exist, though a decision relies on it.**
#9647(3) says the bond forfeits only at the deadline so that "the claiming prover may retry with a different
committee" and, under the authenticated engine, retry "release-only with other seats over the same committed
ciphertext". The F1 fix allows one Commit per request; each seat releases once per request account (journaled, the
same release re-posted); the request names one seat set; `t` is fixed. A seat that releases a wrong share is routed
around by `Reconstruct` only if `t` other correct shares exist (t < n). At t = n there is no retry at all. The
decision's premise is gone; nothing replaced it.

**Q8. The share commitments do not do what H3's t = n fix needs.**
H3's fix (accepted) says: bind the share commitments into the statement so that each release is checked on its
own. `H_C` already carries `share_root` (offset 370), the root of every seat's share commitment, and nothing
on-chain uses it. In the code a computing seat's commitment is made **by the seat itself**, after it receives its
share, with its own salt (`party.rs:882`, `commitment(b"sats-share", ...)`, with a `Fault::WrongShareCommitted`
test fault). It is SHA3-256, which the program cannot recompute. The plan says share commitments are MPC outputs;
for computing seats they are not (outer seats' commitments are of public masked outputs and are). Consequences:
- A release that differs from the seat's own commitment can be blamed on-chain only after switching to Keccak and
  carrying salt and path in the Release.
- A seat that commits to a wrong share from the start passes that check. At t = n the chain sees honest-looking
  releases that do not reconstruct, and cannot say whose share is wrong.
Options: make each computing seat's share commitment an output of the circuit (a Keccak-f per seat, in Lean); or
accept that blame at t = n is undecidable and treat it as SEATS_SILENT.

**Q9. SILENT is not evidence, yet the queued work will read it.**
EXPIRED_SEATS_SILENT records every seat that did not release. A seat ends in SILENT when: it was silent; the prover
committed too late (Q2); its RPC lied (L1) and it journaled a release for another commitment; the proof failed
(Q1); a wrong share among the lowest `t` stalled the automatic path and nobody called Reconstruct (M3); the request
account was revived (L5); or the out-of-process signer's 300 s skew refused (M2). The queued "per-key completion
counters" and any reputation built on SILENT would penalise these. ember's rule "no unverifiable slashing" is kept
(nothing is slashed for SILENT), but the counters are a penalty in effect. Decide what SILENT may feed.

**Q10. The response is public, and nothing says so where a requester chooses an endpoint.**
After RELEASED the secret and the derived key and IV are in the request account, and every committed ciphertext
byte is in a stream transaction. So every response under sol-pqtlsn becomes public in full: status line, headers,
NewSessionTickets, body. The README states this only for the zero-pad variant ("a quorum of seats can decrypt").
The request stays private (CATS never leaves the MPC). An endpoint whose response echoes a credential, sets a
cookie, or carries personal data beyond the extracted field publishes it. This needs to be a stated property and a
rule for templates.

**Q11. A consumer that reads answers it did not ask for trusts whoever asked.**
The plan says "a revealed fact may be read by many consumers". `account::answer` (the read path consumers copy)
returns server, template, query, date, type and value. It does not return the seat set, the threshold, the engine
or the requester. Anyone can create a request naming a seat set of its own keys with t = 1 (or, in solo mode, its
browser) and produce a FULFILLED account with any value. The example consumer avoids this only because it derives
the request PDA from itself (it asked). Either the read path returns the seat set, `t`, engine and requester and
consumers must check them, or the doc must say that an answer is worth only what its requester's seat choice is
worth to the reader.

**Q12. The no-reroll property of the authenticated engine rests on the seats' RPCs, and on plain HTTP to one
endpoint today.**
A seat releases when its RPC says the account is COMMITTED at finalized with digest D. If `t` seats are told
"COMMITTED with R" before anything is committed, they post releases; the transaction fails on-chain, but the
shares are in it and visible to the leader and anyone watching. The prover reconstructs the secret, reads the
answer, and commits only if it likes it, or walks away losing only its bond. That is a peek under the engine whose
point is "no peek by construction". L1's fix (at least two RPCs over TLS that must agree; never journal on an
unfinalized or single-source reading) is decided and unbuilt. Even built, it is "t seats' chosen RPC operators do
not collude". A TEE seat has the same exposure to its host (§8).

**Q13. Who may choose the moment.**
The slot hash binds the session to `[claim_slot, claim_slot + claim_window]`, and the commit must land in the same
window. When to claim is the prover's choice anywhere in `[created, deadline]`. So the prover picks the moment
within the requester's deadline, not within the claim window. The plan's A12 answer ("short registration-to-
deadline windows; the Date check") is the requester's and consumer's job; the example consumer checks only
`MAX_AGE` of the Date header. State it as a requester obligation, or bound claim time on-chain.

**Q14. Payment rules with unexamined incentives.**
- H3 fix (accepted, unbuilt): pay only seats whose share is right and landed by the release slot. Seats then race;
  a seat with a slower finality reading loses its share of the fee for honest work. Outer seats do far less work
  than computing seats and are paid equally.
- L4: the finisher's reward (up to 10% of the fee) goes to the payer of the concluding stream transaction, which
  needs no signature, so a leader can copy it. Fix options: pay the submitter by default, or bind the finisher in an
  earlier transaction. Undecided.
- H2 (unbuilt): a prover is paid the full fee for provoking an alert. Q3 is the other side of the same rule.
- Server fee and treasury share go to a treasury the upgrade authority names; while the program is upgradeable the
  20% cap is as credible as the upgrade key (F6 residual). "Remove the admin" is queued.

**Q15. The quorum's flow under chain order has no end-to-end run.**
`Config::check` admits a chain-ordered quorum with a committee and outer seats; the program admits sets up to 16
seats. The tests that exercise chain order are FakeChain unit tests and the two-party asymmetric session. No test
runs a chain-ordered quorum with outer seats, and nothing argues how an outer seat checks finality and posts its
own release with a share it received masked. The live run against a validator has not happened.

**Q16. Requests longer than one record cannot be chain-ordered, and the agreed split repair does not change that.**
Chain order requires one joint request record sent by the prover (binding 0, split 0; plan A3). The agreed F2c
design (#9959, #9974) re-enables the KeyUpdate split only when the notary (two-party) or a named wire seat
(quorum) holds the server connection, because the seats check the tail on the bytes the socket holder logged.
That is RequestBinding::Seat, which chain order refuses. So chain-ordered requests stay capped at one record
(16 KB) of request. Lifting the cap would put a seat on the server socket, where it sees the response ciphertext
as it arrives. Under the zero pad that seat holds SATS (two-party) and could rewrite records itself, which is H1
with no network attacker needed. Under the decided pad it cannot, but chain order's premise that seats never see
the response is gone. Options: keep the cap and say so; or admit a seat-held socket only with the pad, and re-argue
P1 with the seat as the on-path party.

---

## 1. Parties

| Party | Who it is | Holds keys | Trusted for |
|---|---|---|---|
| Requester | Creates the request account and pays the fee in DREGG. In the example, a consumer program's PDA asking by CPI. | Solana key (Ed25519) | Choosing the server pin, template, query, seat set, deadline, claim window, bond, engine floor. Its seat-set choice is the reader's trust root (Q11). |
| Prover | Claims the request (posts the bond), runs the TLS client with the seats, holds the TCP connection to the server, posts the commitment, streams the records. | Solana key; its ML-KEM key share; its MPC inputs; the pad (padded release); the response ciphertext. | Nothing. Every check against it is on-chain or by the seats. |
| Seat (computing) | Runs the MPC with the prover. Two-party: the single notary. Quorum: a committee member (at most 4 seats plus the prover compute). | Jorts Ev80 key (1,024 one-time leaves) with a journal; ML-DSA-87 key (off-chain receipts and link authentication); its ML-KEM key share; its Shamir share of SATS (or SATS XOR pad). | That the server is who the pin says (it verifies the chain under its own roots), the key schedule, the request template; that it releases only after a finalized commitment. `t` of them colluding with the prover can forge. |
| Seat (outer) | A quorum seat outside the committee. Computes nothing; receives the handshake values, request records and its share from the committee, accepts a value only if every committee seat sent the same. | Jorts and ML-DSA keys; its share (unmasked by pieces from each computing seat). | Signing and releasing. It adds a signature and nothing else against a fully corrupt committee. |
| Seat kinds | Pool seat (a stranger's); requester-held seat (solo mode: the requester's browser); TEE seat (a pool seat in an attested VM). | as above | Solo: protects only its holder. TEE: decided acceptable, attestation checked off-chain, unbuilt. |
| Relay | (Unbuilt, transport tier 3) another prover forwarding link bytes for a claim that names it. | Nothing of the session: links are sealed end to end with ML-KEM-1024 and ML-DSA-87. | Liveness only. |
| Opener / finisher | Anyone who streams committed records after release. The payer of the concluding transaction is FINISHER and gets the opener reward. | Nothing secret (the secret is public by then). | Nothing: each stream transaction is checked against R. |
| Bystander | Anyone else: may claim an OPEN request (with a bond), reconstruct, stream, settle. | — | Nothing. |
| Upgrade authority | Deployer key. Initialises the config (the only path), can change config (not live requests' snapshot) and can upgrade the program. | Solana key | Everything, while the program is upgradeable. |
| The chain | The sol-pqtlsn program and the Solana cluster. | Holds escrow (DREGG, Token-2022), seat sets, requests, the released shares and the derived key. | Ordering (finality), slot hashes, the clock (±300 s statement time), executing the program. |
| Consumer | A program reading a FULFILLED request (`account::answer`, no CPI). | — | Checking what the answer is an answer to (Q11). |

---

## 2. Secrets: who holds what, from when, until when

Phases: **K** keygen (before the ClientHello), **H** handshake, **A** application stage (key derivation and
release sharing), **Q** request record, **R** response arrives at the prover, **C** commit finalized, **L** t
releases on-chain (RELEASED), **S** stream concludes. Code paths: label-fixing stage programs; the opened-inner-state
key schedule is off (`kschedule.rs:83`, `ENABLED = false`, core-1).

| Secret | Who holds it | From | Until | Notes |
|---|---|---|---|---|
| ML-KEM decapsulation key | Nobody whole. Each computing party (prover and computing seats) holds a share. | K | consumed at H (decapsulation inside the MPC); an aborted session burns it | Split-hybrid (X25519 in the clear on one side) is refused under chain order. |
| HS, MS | Nobody: kept inside the MPC. | H | end of A | |
| CHTS, SHTS | Every party, opened once all hold the server flight. | H | forever (SHTS's digest is in `transcript_id`, the values are in the receipt) | Seats decrypt and check the flight: certificate chain, CertificateVerify, Finished. |
| CATS_0 (client traffic secret) | Nobody: the request record is encrypted inside the MPC. | A | never released | Holds only on the label-fixing path. Core-1 showed the opened schedule gave it to a two-party notary; that path is off. |
| CATS_1 (after a KeyUpdate split) | Today: the seats; seat 1 seals the tail (core-2: a two-party notary could write the tail). F2b refuses the split in two-party mode. F2c (agreed): the prover only, with `C = H(sid, CATS_1)` to all; handed to the seats after the response commitment, who check C and the logged tail. | — | — | Refused under chain order in every form (Q16). |
| SATS_0, **as in `375dc74` (zero pad)** | Shamir (t, N) shares of SATS_0 itself, one per seat. Two-party: the notary's share **is** SATS_0. | end of A (before Q and R) | public at L (on-chain, with key and IV) | H1: t seats (one in two-party) can seal records before R. Decision #9909 reverses this (Q4). |
| SATS_0, **as decided (#9909)** | Shares of `SATS_0 XOR pad` at the seats; `pad` at the prover; `pad_commit` in H_C. | end of A | pad public at C (posted in Commit), SATS_0 public at L | Before C, only the prover together with t seats holds SATS_0. |
| SATS_0 under the asymmetric engine | Also obtainable by the prover by deviating in garbling (peek). | A | | The proof, checked after C, catches the deviation; the seat then does not sign or release. Q1. |
| Response ciphertext | The prover only. | R | public as streamed after L | Seats never see it. |
| R (response commitment) | Public. | C | | Merkle root over records (header-and-tag leaf, then 64-byte chunks), bound with sid and n. |
| A seat's release (share + Jorts signature) | The seat; then public in its Release transaction. | after C, finalized, plus the proof under asymmetric | | Journaled before it leaves the process; once per request account. |
| The plaintext response | Everyone. | L | | Q10. |
| Request private bytes (hidden header values) | The prover (and the server). | always | | Seats see public template bytes, hidden ranges and byte classes, and the request ciphertext. |
| Jorts seat secret key | The seat (or its signer process). | seat registration | rotation | 1,024 leaves; last leaf reserved for rotation; leaf journal with flock; on-chain used-leaf bitmap. |

---

## 3. On-chain accounts and the request's state machine

Accounts: config (upgrade-authority-initialised; mint is a build-time constant; fee shares; opener reward;
treasury; server fee), server pin (`server_id = Keccak("pqtlsn/server" ‖ len ‖ name ‖ SHA-256(SPKI))`), seat set
(up to 16 seats; per seat: owner, Jorts pk seed and root, epoch, stake, earned, 1,024-bit used-leaf bitmap, expiry;
the set's genesis, N, t), request (head, query, 16 share slots, open state), escrow token account (PDA of the
request), seat vault.

Slots are about 0.4 s. Finality is about 32 slots (13 s). `OPEN_GRACE_SLOTS = 1,500` (about 10 min).
`STATEMENT_SKEW = 300 s`. SlotHashes holds the last 512 slots.

### 3.1 States and transitions (built, reviewed by review-3 except where noted)

| From | Instruction | Who | Condition | To |
|---|---|---|---|---|
| — | CreateRequest | requester (signs) | deadline > now; claim_window > 0; query valid; fee transferred to escrow; fee shares, opener reward (capped at 10% of fee) and treasury snapshotted | OPEN |
| OPEN | Claim | anyone (signs; becomes SUBMITTER) | slot ≤ deadline; bond transferred to escrow | CLAIMED |
| CLAIMED | Commit (statement 474 B, R, n) | SUBMITTER only | slot ≤ claim_slot + claim_window; slot ≤ deadline; statement passes `check_statement` (§4.1); statement slot in [claim, claim + window] and its hash in SlotHashes; n > 0 | COMMITTED (stores D = Keccak(H_C), R, n, sats_commit, sid, engine, commit slot) |
| COMMITTED or RELEASED | Release (seat k, share, Jorts sig) | anyone pays; the signature is seat k's | slot ≤ deadline; seat k live (expiry); sig verifies under the set's key k over the release digest of the **stored** D, R, n; leaf unused (then marked); k not already released | same state; share stored. In COMMITTED, when ≥ t released: try the lowest t; if they reconstruct to sats_commit, RELEASED (key and IV derived) |
| COMMITTED | Reconstruct (exactly t named released seats) | anyone | slot ≤ deadline; reconstruction equals sats_commit | RELEASED |
| RELEASED | Stream (chunks with Merkle proof) | anyone | slot ≤ deadline + 1,500; each transaction's chunks must match R or it fails | RELEASED (progress), or on conclusion FULFILLED / UNANSWERED / FAULTED; FINISHER = payer |
| any non-final | Settle | anyone | see 3.2 | EXPIRED (with a code) or payout of a concluded state; SETTLED = 1 |
| settled | CloseRequest | requester | escrow residue swept to the requester first (F8d) | closed |

There is no transition back to OPEN, no second Commit, and no release after the deadline.

### 3.2 Terminal outcomes and who is paid or blamed

| Outcome | When | Fee (after the finisher's reward, if concluded) | Bond | Blame recorded |
|---|---|---|---|---|
| FULFILLED | stream concluded, query extracted | seats_bps to the vault, credited equally to every seat in RELEASED_SEATS; burn_bps burned; treasury_bps to the treasury; rest to the prover | to the prover | — |
| UNANSWERED | stream concluded; every tag valid; but status, framing, type, size, extraction, any alert other than close_notify, or a malformed inner message | as FULFILLED | to the prover | RESULT_CODE |
| FAULTED | a committed record fails its tag on a stream matching R, or the records end before the HTTP message ends | to the requester | to the requester | RESULT_CODE |
| EXPIRED_UNCOMMITTED | OPEN or CLAIMED past the deadline, or CLAIMED past the claim window | to the requester | to the requester (if claimed) | the prover |
| EXPIRED_SEATS_SILENT | COMMITTED past the deadline | to the requester | **to the prover** | SILENT bitmap = seats not released; `pqtlsn/silent` event |
| EXPIRED_UNOPENED | RELEASED, not concluded by deadline + 1,500 | to the requester | to the requester | the prover (only it holds the ciphertext) |

Decided and unbuilt changes to this table: fatal alerts become FAULTED (H2, see Q3); seats are paid only if their
share is right and landed by the release slot, wrong shares marked in a WRONG bitmap (H3, see Q8, Q14); a release
window after the commit (M1, Q2); grace from `max(deadline, release slot)` (L6); solo-mode refund-both (Q6).

### 3.3 Seat-set and stake instructions

CreateSeatSet (permissionless, any keys, any owners, a genesis the creator states), RotateSeatRoot (signed by the
seat's current key over the rotation digest; refuses a spent leaf; marks it), ExpireSeat (the seat's owner only,
F8e), DepositStake, WithdrawEarned (owner), SlashStage / SlashFinish (two valid signatures on one leaf over
different digests; stake to the challenger). Not built: stake withdrawal (F8a, stake is locked forever today);
slashing under an earlier epoch and expiring a slashed seat (F8b).

---

## 4. The protocol

### 4.1 Common to every mode (built)

1. **Server pin.** RegisterServer(name, SPKI-SHA256) creates the server PDA by `server_id`; pays the server fee to
   the treasury.
2. **Seat set.** CreateSeatSet with each seat's owner and Jorts public key, N, t, genesis. Each seat registers its
   own key (`pqtlsn notary-key --jorts`). Each register/rotate/expire emits a `pqtlsn/seat` event.
3. **Request.** CreateRequest(nonce, fee, bond, deadline, REQUIRE_AUTHENTICATED, template digest, URL, claim
   window, query). The template digest is `pqtlsn template` of exactly the request the prover will build. Binds:
   server_id, set, t, fee split.
4. **Claim.** The prover posts the bond. Its key becomes SUBMITTER. A seat reads the claim at finalized before it
   accepts the session (`check_registered`).
5. **Session configuration.** The prover proposes `release = ChainOrdered`, `context = request account`, the
   submitter, and `(slot, slot_hash)` of a finalized slot at or after the claim. These enter the session id before
   any key exists. Each seat, at hello and before allocating anything, refuses unless: it watches a chain;
   the request is claimed, before its deadline, and accepts the engine; the slot is after the claim and within the
   window and its hash is the chain's (`check_slot`). (L7: the seat-set check happens only at release; decided to
   move it here.)
6. **Statement checks at Commit** (`check_statement` + `check_chain_profile`): tag and length; program id; genesis
   equal to the set's; release byte ChainOrdered; engine 1, or 2 only if the request allows; engine 2 only with
   (N, t) = (1, 1); binding 0 (prover held the connection); split 0 (one joint request record); slot hash nonzero;
   request account, submitter, server_id, template equal to the request's; resp_commit zero; suite 0x1303
   (ChaCha20-Poly1305-SHA256) only; N and t equal to the set's; time within 300 s of the chain clock and not more
   than 300 s before the claim.

### 4.2 Two-party, a stranger's seat, authenticated engine (built; zero pad in tree, Q4)

| # | Who → whom | Message / action | Binds |
|---|---|---|---|
| 1 | prover ↔ seat | link handshake (ML-KEM-1024 + ML-DSA-87), hello with configuration | session id over the configuration, incl. request account, submitter, slot, slot hash |
| 2 | seat → chain (read) | `check_registered`, `check_slot` at finalized | the request is claimed, open for this engine, slot valid |
| 3 | prover ↔ seat | preprocessing, joint ML-KEM keygen | key shares |
| 4 | prover → server | ClientHello with the joint `ek` (only suite 0x1303 offered) | |
| 5 | server → prover → seat | ServerHello and encrypted flight | hello hash, handshake hash |
| 6 | MPC | handshake stage; CHTS ‖ SHTS opened; seat checks certificate chain under its roots, CertificateVerify, Finished | server_id, transcript_id |
| 7 | MPC | application stage: CATS_0 kept, SATS_0 shared (zero pad today; padded as decided), `sats_commit = Keccak("pqtlsn/sats" ‖ SATS_0)` output to all | sats_commit; share commitments → share_root |
| 8 | MPC → prover → server | the one request record, encrypted jointly; seat checks it against the template (public bytes, hidden ranges' byte classes) | template, req_commit |
| 9 | server → prover | response records | — (nobody can check a tag; Q3) |
| 10 | prover → chain | Commit(H_C, R, n) by SUBMITTER; the prover's committer waits for finality | D, R, n on-chain |
| 11 | seat ← chain | `wait_committed`: finalized, digest equals its own statement, commit slot ≤ deadline; reads R, n | |
| 12 | seat | `check_seat`: the request's set lists its own key at index k with its own owner (F7) | |
| 13 | seat | journal, then Jorts-sign the release digest; ML-DSA-sign H_C for the off-chain receipt | §5.2 |
| 14 | seat → chain | Release(k, share, sig), posted by the seat itself | program verifies against stored D, R, n |
| 15 | chain | t = 1: reconstruct = the share (XOR the pad once padded); check sats_commit; derive key and IV | RELEASED |
| 16 | anyone → chain | Stream transactions (≈ 993 B of data each, chunks plus right siblings) | R |
| 17 | anyone → chain | Settle | §3.2 |

### 4.3 Two-party, asymmetric engine (garble-then-prove) (built; request must set REQUIRE_AUTHENTICATED = 0)

Roles: the prover garbles (three-halves) and proves (QuickSilver); the notary evaluates and verifies, and holds the
notary's ML-KEM key share. Differences from 4.2:
- Steps 3-8: the prover can learn SATS_0 before committing by garbling something other than the stage (peek).
- Step 11a: after the finalized commitment, the notary opens its inputs and verifies the proof of everything it
  decoded. If the proof fails: "cheat Proof", nothing signed, no Jorts leaf used, no release. On-chain this looks
  like silence: EXPIRED_SEATS_SILENT, bond back (Q1).
- Records fabricated after a peek get no signature (F1 residual closed: the release binds R, one Commit only).
- A peek followed by walking away before Commit costs the bond (EXPIRED_UNCOMMITTED). A peek followed by Commit of
  anything costs nothing (Q1), as does a late Commit (Q2).

### 4.4 Quorum (built in the MPC; chain-ordered quorum not run end to end, Q15)

N seats, threshold t; at most five computing parties (the prover and up to four seats, YWZ authenticated garbling
with the seats as garblers and the prover as evaluator); larger sets name a committee and the rest are outer seats.
Differences from 4.2:
- Step 7: each computing seat gets its share privately and broadcasts a commitment it makes itself (Q8); outer seats'
  shares are public outputs masked by one piece per computing seat, unmasked by the outer seat.
- Steps 11-14 run at every seat independently. Releases land in any order. When ≥ t are on-chain the program tries the
  lowest t; a wrong share among them leaves the request COMMITTED and anyone may call Reconstruct with another t
  (no client calls it today, M3).
- Releases after RELEASED are still accepted and paid (H3, dilution).
- Any t seats together hold SATS_0 before the response under the zero pad (H1); under the decided pad, t seats plus
  the prover.

### 4.5 Solo mode: the requester's browser is the seat (decided, unbuilt)

Decided by ember (board ~05:00) and coordinator #9809:
1. The page creates a request whose seat set holds the browser's key (Option A: a fresh 1,024-leaf key in a
   one-seat set, t = n = 1; Option B later: a one-time key in the request).
2. The browser dials the prover (WebRTC Direct to the prover's registered address, then wss on an IP certificate);
   the two complete links, base OT and preprocessing **before** the prover claims.
3. The prover claims; the claim window is a handful of slots (online phase ~1 s plus the commit).
4. Online phase as 4.2 or 4.3. Measured in a tab (Mac, live google.com, MLKEM1024; `PQTLSN_OPUS_BROWSER_SEAT.md`):
   asymmetric notary 3.85 s per session (stock Chrome 3.98 s, Firefox 4.30 s), 398 MB peak, 3.02 MB up and
   17.66 MB down, bytes and rounds identical to native; authenticated notary 8.8 s, 738 MB peak, 51.9 MB up and
   32.7 MB down. Prepare (links, base OT, preprocessing) 2.27 s asymmetric, 7.25 s authenticated; prepared state
   was held 300 s before keygen and the session still completed (no protocol clock on a link; background tabs
   untested). JSPI and SharedArrayBuffer performed alike. The prover's keygen opcode is the "run on claim" signal.
   Jorts keygen 0.34-0.42 s in a tab. The wasm build is reproducible across Mac and bb2 (same sha256), which is what
   page integrity will rest on.
5. The browser reads finality itself from RPCs the user configures, at least two agreeing (scope item 7).
6. A session with no commitment refunds both sides in full; a prover that failed a claim cannot re-claim that
   request; blocklists in page and prover; per-key completion counters on-chain; a request may name preferred
   provers. Penalties only where the chain sees fault: missed release after the commitment, wrong share, leaf reuse.

What solo mode gives: "trust nobody else" for the requester, because every release-sufficient set contains the
browser (t = n or two-party). It gives nothing to a third party reading the answer (Q11). Conflicts: Q1, Q6.

### 4.6 Mode T: transparent requests, the chain checks the handshake (decided direction, unbuilt)

Seats sign `H_T = (program, genesis, sid, group, suite, Keccak(ek ‖ x25519_pub), submitter, context,
deadline_slot)` before the ClientHello; after a finalized commitment of the whole wire transcript the seats release
the ML-KEM decapsulation key (plus the X25519 scalar if hybrid); the chain decapsulates, runs the key schedule,
checks CertificateVerify (secp256r1/ed25519 precompile) and the server Finished, the request bytes and the response.
Authenticated engine only (#9635: nothing gates on a proof). Ember: Mode T priority asked; coordinator suggests defer.
Q5 applies.

---

## 5. What a seat signs

A seat signs three kinds of message. Nothing it signs names the response bytes; the release names the commitment.

### 5.1 The statement H_C (474 bytes, tag `sol-pqtlsn/C/v2\0`): Keccak-256 of it is D

Signed off-chain with ML-DSA-87 under context `pqtlsn/statement/v6` (for `pqtlsn verify`, as `H_C ‖ preimage`).
On-chain, D is stored at Commit and named inside every release; nothing signs D alone any more.

| Offset | Bytes | Field | Why it is there |
|---|---|---|---|
| 0 | 16 | tag | domain and version |
| 16 | 32 | program_id | no replay to another program |
| 48 | 32 | genesis | no replay to another cluster; checked only against the set creator's stated value; real binding is the slot hash |
| 80 | 32 | sid | the session; sats_commit and share commitments are per sid |
| 112 | 32 | request_account | the session was registered under this request (A5) |
| 144 | 2 | group | key exchange (an ML-KEM group or the hybrid) |
| 146 | 2 | suite | the program opens only 0x1303 |
| 148 | 1 | engine | 1 authenticated, 2 asymmetric; the request's floor is checked (#9635) |
| 149 | 1 | binding | 0: the prover held the connection; required under chain order |
| 150 | 1 | split | 0: one joint request record (A3, core-2) |
| 151 | 1 | N | must equal the set's |
| 152 | 1 | t | must equal the set's |
| 153 | 1 | release | ChainOrdered required on-chain |
| 154 | 16 | committee | which seats computed |
| 170 | 8 | time_unix | the seat's clock check (±120 s seat-side, 300 s signer and program) |
| 178 | 32 | server_id | the server as verified under the seat's roots; compared with the pin |
| 210 | 32 | transcript_id | Keccak(hello_hash ‖ handshake_hash ‖ SHTS): fixes the handshake |
| 242 | 32 | sats_commit | the secret the releases must reconstruct; key-binding (neither TLS 1.3 AEAD commits to its key) |
| 274 | 32 | template | the request as every seat checked it; compared byte for byte (still SHA3-256 based, so the chain cannot recompute it from a template; it compares) |
| 306 | 32 | req_commit | the request record |
| 338 | 32 | resp_commit | zero under chain order; R lives in the account and in the release |
| 370 | 32 | share_root | root of the share commitments; **unused on-chain** (Q8) |
| 402 | 32 | submitter | only this key could post the commitment (A10) |
| 434 | 8 | slot | a slot at or after the claim, finalized when the session began |
| 442 | 32 | slot_hash | that slot's bank hash; no session run before the claim (#9699(1)); cluster binding |

Missing by decision: `pad_commit` (Q4); seat-key digests (G2 part 3, decided, unbuilt).

### 5.2 The release (Jorts Everyday80, 868-byte signature, one leaf)

`Keccak-256("sol-pqtlsn/release/v1" ‖ program_id ‖ request ‖ D ‖ R ‖ n_records (LE32) ‖ seat k ‖ share (32))`

| Field | Why |
|---|---|
| program_id | no replay to another deployment |
| request | no replay to another request (incl. a revived PDA: new claim → new slot hash → new D) |
| D | the statement this seat accepted, which carries everything in 5.1 |
| R | the response commitment the seat read at finalized; a signature for R1 opens nothing under R2 (F1) |
| n_records | so "the last record" is the committed one (A2) |
| seat k | one seat cannot post another's release (the program verifies under the set's key k) |
| share | the share is bound; a wrong share is the signer's (but see Q8 for whether the chain can tell it is wrong) |

Not bound directly: the seat set (the request binds it), the mint (a build constant), the seat's epoch (the key
binds it), the pad (Q4).

The seat's rules before signing: finalized commit with its own D, before the deadline; its own key and owner in the
request's set; under asymmetric, the proof verified; once per request account (the same release re-posted if asked
again); journal line `release <leaf> <account> <digest> <sig>` written and synced first; fail-closed journal read;
exclusive flock; last leaf reserved for rotation. The out-of-process signer reads the finalized account itself
(F8f) and applies a 300 s skew (M2).

### 5.3 Rotation

`Keccak-256("sol-pqtlsn/rotate/v2" ‖ program_id ‖ seat_set ‖ seat ‖ epoch ‖ new_pk_seed ‖ new_pk_root ‖ new_expiry)`,
signed by the current key's reserved last leaf. The epoch stops replay of an old rotation. TEE seats will need the
attestation digest written in the same instruction (decided, unbuilt).

---

## 6. Properties claimed

Each property is a sentence that could be false, its assumptions, the argument, the findings that tested it, and
its status in `375dc74`.

**P1. Nobody can make the program conclude FULFILLED with bytes the server did not send, unless the prover colludes
with t seats (one in two-party).**
- Assumptions: ChaCha20-Poly1305 tags are unforgeable without the key; Keccak-256 collision resistance (R, Merkle,
  D, release digest, sats_commit); Jorts Ev80 one-time unforgeability with no leaf reused; Solana finality; the
  t seats' views of finality are true (P6); the seats' WebPKI roots.
- Argument: R is fixed at finalized commitment. Each release signs R, and the program opens only records whose
  chunks match R, transaction by transaction. A record's tag verifies only under SATS. Before the commitment
  finalizes, SATS is held only by those listed in §2; under the decided pad that is the prover together with t
  seats; under the asymmetric engine the prover can learn it alone, but then the proof fails and no release happens.
- **False today** under the zero pad: t seats (one in two-party) plus any on-path party forge without the prover
  (H1). Q4.
- Findings: F1 (re-commit; fixed, built, reviewed), F3 (stream; fixed, reviewed), H1 (zero pad; decided, unbuilt),
  plan A1 and #9635 (asymmetric fabrication; test `asymmetric_prover_fabricating_records_gets_no_signature_under_
  chain_ordering`, which asserts the final state but not the order, core review).

**P2. Nobody but the prover and the server learns the request's private bytes, unless all computing seats and the
prover's own MPC inputs are compromised.**
- Assumptions: the label-fixing stage programs (opened schedule off); the passively secure Poly1305-key and X25519
  multiplications leak at most one bit under active cheating (A15); one joint request record.
- Argument: CATS_0 never leaves the MPC; the request record is encrypted in it; under the label-fixing circuits a
  wrong seat input only makes every secret wrong; all seats together still lack the prover's KEM share.
- Findings: core-1 (critical, the opened schedule; fixed by turning it off, `12a2467`, gate green); core-2
  (two-party KeyUpdate split; refused under chain order, and refused in two-party mode generally by F2b, READY;
  F2c agreed for re-enabling it); the seat-view test (#9873: nothing the notary holds opens a request record).
- Status: holds on the fallback path, built; the sound opened schedule (prover inputs its digests, compared) is a
  core-fixes item, unbuilt. Caveat: a response that echoes the credential publishes it (Q10).

**P3. The response is not confidential.** After RELEASED, anyone holds the key and every ciphertext byte. Before
release, the prover (asymmetric, by deviating) and t seats (zero pad) can read it once they have the ciphertext.
This is by design; it is not stated where requesters choose endpoints (Q10).

**P4. Under the authenticated engine a prover cannot see the answer before it is fixed on-chain, so it cannot
reroll or selectively disclose without losing its bond.**
- Assumptions: as P1; t seats' finality views true (Q12); the slot hash.
- Argument: SATS is unknown to the prover side until t releases, which follow a finalized commitment. After the
  commitment, withholding the stream forfeits the bond (EXPIRED_UNOPENED). A session before the claim cannot carry a
  valid slot hash. One commitment per request.
- Findings: F2 (fixed: RELEASED unopened is the prover's fault), F3 (fixed), A5, #9699(1), M1 (open, Q2), L1 (open,
  Q12).
- Status: built and reviewed except M1 and L1.

**P5. Under the asymmetric engine a prover cannot get a forged answer accepted; it can see the answer first and
its only cost for walking away is its bond.**
- The first half holds as P1. The second half is **false**: Q1 and Q2 give free exits.

**P6. A seat releases only after the commitment is finalized on the real chain.**
- Assumptions: the seat's RPC is honest; for a signer process, it reads the chain itself.
- Status: true for an honest RPC; one plain-HTTP endpoint today (L1, Q12); TEE hosts the same (§8).

**P7. Seats cannot withhold to harm the prover beyond its unpaid work; t < n tolerates n − t silent seats.**
- A silent COMMITTED request returns the bond to the prover and the fee to the requester.
- Wrong shares: routed around by Reconstruct if t correct shares exist (no client does it yet, M3); at t = n the
  request stalls to SEATS_SILENT with the wrong seat not marked (Q8).
- A requester-held seat can stall a session before commitment; in pool mode that forfeits the prover's bond (Q6).

**P8. Nobody can take escrowed funds except by the outcome rules of §3.2, and nothing is stranded except seat stake.**
- Built and reviewed: single settle; snapshotted shares (F6); prefunded PDAs (F5); escrow residue swept (F8d);
  token program and mint checked on every CPI; upgrade-authority-only InitConfig.
- Open: stake has no withdrawal (F8a); H2 pays a prover for nothing; H3 pays idle and wrong seats; L4 lets a leader
  take the opener reward; Q3 lets an on-path requester take the bond; the upgrade authority can change anything.

**P9. A seat's Jorts key never signs two digests on one leaf.**
- Argument: journal written and synced before signing; fail-closed read; flock; on-chain bitmap refuses a reused
  leaf on-chain; double signing is slashable.
- Open: journals are named by seed path, not by public key, so one key configured in two places has two journals
  (L2); the on-chain bitmap only knows posted leaves.

**P10. An off-chain verifier of a chain-ordered receipt learns: t distinct pinned seats signed this statement
(server, template, sats_commit, request, slot); and, only if it supplies the request account's RESP_COMMIT, that the
plaintext it decrypts is the committed response.**
- Findings: G1 (fixed: `verify_with`, `response_bound`), G2 parts 1-2 (fixed: duplicate keys refused, ordered pins).
- Open: G2 part 3 (seat-key digests not in the statement); the verifier trusts its own RPC for RESP_COMMIT.

### Engines compared

| | Authenticated (KRRW two-party, YWZ quorum) | Asymmetric (garble-then-prove, two-party only) |
|---|---|---|
| Forge by fabrication after a peek | no | no (proof fails, no release) |
| Peek before the commitment | no (given P6) | yes, by deviating |
| Cost of walking away after a peek | n/a | bond, but Q1/Q2 make it zero |
| Notary cost (measured natively) | ~0.8 GB heap, ~61 MB up | ~0.43 GB heap, ~3 MB up |
| Allowed by | default | request with REQUIRE_AUTHENTICATED = 0 |

---

## 7. Attack table

Status: **BR** built, reviewed; **BU** built, unreviewed; **DU** decided, unbuilt; **O** open.

| # | Attack | Who mounts it | Gains | Defence | Status |
|---|---|---|---|---|---|
| A1 | Peek, then forge (fabricate records after learning SATS) | prover (asymmetric) | any answer | releases bind R; one Commit; notary verifies the proof after the commitment | BR (F1 fixed, review-3); the order (nothing opened before finality) now has its own test, READY #9973, not on main |
| A2 | Tail truncation | prover | a prefix | n in R; complete HTTP message required; truncation FAULTED | BR |
| A3 | Withhold request records | prover | server answers a prefix | one joint request record; split and seat binding refused | BR |
| A4 | Context confusion from opening one record | prover | wrong field | stream from record 0, tags checked, chunk leaves carry (i, j) | BR |
| A5 | Selective disclosure across sessions | prover | the favourable answer | registered, bonded sessions; one statement per account per seat; slot hash after claim | BR for authenticated; O for asymmetric (Q1, Q2) |
| A6 | Prover chooses request bytes | prover | another question | template digest in H_C, compared; hidden ranges limited | BR |
| A7 | Shared CDN keys | prover | another origin | server_id = name + SPKI; template's Host | BR (SNI check is Mode T) |
| A8 | Reorg of the Commit | prover | re-commit forged records | seats release only at finalized | BR |
| A9 | Lying RPC | anyone on the seat's path / RPC operator | peek (early release) or a burned release | one RPC today; ≥ 2 over TLS decided | DU (L1, Q12) |
| A10 | Junk commitment | anyone | burn the session | only SUBMITTER commits | BR |
| A11 | Payout front-running; query substitution | relayer | fee | beneficiary fixed; query stored in the request and in the consumer | BR (F4); L4 open |
| A12 | Choosing the moment | prover | timing advantage | claim window + slot hash bound the session to the claim; claim time is free within the deadline | partly; Q13 |
| A13 | Wrong share | minority seat | stall | Reconstruct over another t | BR in program; M3 (no client calls it) O; H3 blame DU |
| A14 | Leaf reuse / out-of-order posting | seat or its operator | forgery under the leaf | journal, flock, bitmap not latch | BR; L2 O |
| A15 | Active cheating on passively secure multiplications | minority seat | one bit of a one-time value | accepted, documented | accepted |
| A16 | SHA3 vs Keccak confusion | implementation | wrong digest | Keccak everywhere on-chain; Lean `keccak256_ne_sha3_256`; KATs | BR |
| A17 | Mode T fake HS | prover | forged flight | release dk, not HS | Mode T unbuilt |
| F1 | Asymmetric re-commit after release | prover | any answer | one Commit; release binds R | BR |
| F2 | Read and never reveal | prover | free reroll | RELEASED unopened forfeits | BR |
| F3 | Opener lock held to the deadline | bystander/requester | the bond | no lock; per-transaction Merkle check | BR |
| F4 | Consumer: open ask, unpinned query, first-caller init | anyone | spend treasury, wrong field | upgrade-authority init; admin ask; query compared | BR; L3 O |
| F5 | Prefunded PDA blocks creation | anyone | denial | top-up + allocate + assign | BR |
| F6 | Admin changes fee shares of live requests | admin | fee | snapshot at create; reward cap | BR |
| F7 | Requester names honest seats with itself as owner | requester | seats' fee | seat checks its own key and owner | BR; runs only after the session (L7) DU |
| F8a | Stake locked forever | — | stranding | withdrawal after expiry + challenge period | DU |
| F8b | Escape slashing by rotating; slashed seat stays live | seat | keeps stake | evidence under any logged epoch; expire on slash | DU |
| F8c | Rotation ignores leaf bitmap | seat | leaf reuse | rotation marks its leaf | BR |
| F8d | 1 base unit blocks close | anyone | stranded rent | sweep residue | BR |
| F8e | Set creator expires seats mid-request | requester | missed quorum | only the owner expires | BR |
| F8f | Out-of-process signer signs without chain order | operator misconfig | early release | signer reads finalized account | BR; M2 O |
| G1 | Forged chain-ordered receipt verifies off-chain | anyone with SATS | forged off-chain answer | no plaintext without RESP_COMMIT | BR |
| G2 | One seat's key counted t times | one seat | notarize alone | duplicate keys refused, ordered pins; keys in statement | parts 1-2 BR; part 3 DU |
| G3 | Journal fail-open / no lock | operator error | leaf reuse | fail-closed read, flock | BR |
| G4 | Low: unverified jorts_signers, lax CLI flags, strict extractor, date 0, hmac parts, zero-length handshake | — | — | as listed in review-2 | mostly O, low |
| H1 | Zero pad: seat(s) + on-path injector forge | t seats + network | any answer | checkable pad (pad_commit) | DU (Q4) |
| H2 | Prover paid for a provoked alert | prover | fee + bond for nothing | fatal alerts FAULTED | DU; see Q3 for the cost |
| H3 | Seat dilution; wrong share paid | idle seats; a bad seat | fee share | WRONG bitmap; pay only right, timely shares; share commitments | DU; Q8, Q14 |
| M1 | Commit near the deadline | prover | free abort (asymmetric: free reroll) | release window after commit | DU (Q2) |
| M2 | Signer skew refuses late releases | — | seats silent | check time against the commit | DU |
| M3 | Wrong low-index share stalls; no client reconstructs | seat | stall, unblamed | try subsets; client Reconstruct | DU |
| L1 | One plain-HTTP RPC | path attacker | early release; silent seat | ≥ 2 RPCs over TLS that agree | DU |
| L2 | Journals not named by public key | operator | leaf reuse | name by pk | DU |
| L3 | Consumer price rollback | anyone | stale price | require newer date/slot | DU |
| L4 | Finisher reward front-run | leader/searcher | ≤ 10% of fee | pay submitter, or bind finisher | O |
| L5 | Revived request PDA refused only at release | — | seats silent | check journal at registration | DU |
| L6 | Grace from deadline, not release | seats' timing | prover loses bond | grace from max(deadline, release) | DU |
| L7 | Seat-set check after the MPC | requester | wasted seat work; SATS held for a foreign set | check at registration | DU |
| core-1 | Notary supplies an inner digest of another label | two-party notary | client key, private request bytes | opened schedule off (test `a_notary_digest_of_another_label_opens_the_client_key`); sound version (prover's digests input and compared, Lean) unbuilt | switched off, BU (`12a2467`, gate green) |
| core-2 | Two-party KeyUpdate split: notary writes the request tail | notary (and a quorum's wire seat) | prover's credential used for another request | F2b: split refused in two-party mode (READY); F2c: prover holds CATS_1, commitment C in-circuit (Lean), seats check every logged tail record, nothing after the template (agreed #9974, unbuilt, needs independent review before re-enabling) | BU / DU; always refused under chain order (Q16) |
| core-low | Relayed response checked as a prefix only | relaying seat | drop trailing records | all logged records required | BU (READY #9973) |
| C1 | Peek then forge (conversation) | prover | any answer | = A1 | BR |
| C2 | Selective disclosure | prover | favourable answer | = A5, F2 | BR (authenticated); O (asymmetric) |
| C3 | Opener lock | bystander | bond | = F3 | BR |
| C4 | Wrong pad posted in Commit | prover | read the answer, blame seats | zero pad (#9842) then pad_commit checked at Commit (#9909) | zero pad BR (but H1); pad_commit DU |
| C5 | Zero pad with an on-path injector | seat + network | any answer | = H1 | DU |
| C6 | Prover paid for an alert | prover | fee | = H2 | DU |
| C7 | Seat dilution | idle seats | fee share | = H3 | DU |
| C8 | Requester collects bonds in solo mode (its seat stalls) | requester | bonds | refund-both for no commitment; preprocess before claim | DU; Q6 (needs a mode the program can trust) |
| C9 | Claim griefing | anyone | lock the request | costs the bond in pool mode; free under refund-both with fresh keys | pool BR; solo O (Q6) |
| C10 | Relay drops or delays | relay | denial | links sealed end to end; liveness only; claim names the relay and its share | unbuilt; blame for a relay-caused stall is O |
| C11 | Lying RPC | RPC operator / path | early release → peek; silent seat | = A9, L1 | DU |
| C12 | TEE host fakes finality | TEE host | early release | in-TEE TLS to several RPCs at finalized | DU (TEE unbuilt) |
| C13 | Rollback of sealed state | TEE host | leaf reuse, second release for an account | no sealed state; fresh keys per boot with on-chain rotation; seat posts its own release (built) | DU |
| N1 | Asymmetric: peek, commit anything, notary refuses, bond back | prover | free reroll | none | O (Q1) |
| N2 | On-path bit flip → bad tag or alert → FAULTED | requester or path attacker | prover's bond | none | O (Q3) |
| N3 | Seat commits a wrong share from the start (t = n) | seat | stall, unblamed | none | O (Q8) |
| N4 | Sock-puppet seat set answers for a consumer that reads others' requests | anyone | any answer to that consumer | consumer derives the request from itself (example); read path should expose set, t, engine | O (Q11) |
| N5 | Mode T dk shares reconstructed before commit + on-path | t seats + network | any answer | a pad, as Q4 | O (Q5) |

---

## 8. What is not built, and what each depends on

| Item | State | Depends on |
|---|---|---|
| Checkable pad (pad_commit) | decided #9909 | H_C v3; a Keccak-f in the application circuit; Lean program and evaluation theorem for the release stage (pad XOR + GF(2^8) Shamir), which was never Lean; program check at Commit; reconstruction with the pad |
| H2, H3, M1-M3, L1-L7 | decided #9909 | Q3 (H2's cost), Q8 (H3 at t = n), Q2 (M1 shape) |
| G2 part 3 (seat keys in the statement) | decided #9842 | a statement change; best done with pad_commit in one version bump |
| F8a, F8b (stake withdrawal; slashing across epochs) | decided #9797 | per-seat key history in the set; a two-step slash for transaction size |
| Live run on a local validator | not done | all tools exist (fixes-lane report, Open 1) |
| Mode T | direction decided, priority asked of ember | Q5; SBF ML-KEM decapsulation (est. 150-200k CU); signature_algorithms restricted to P-256/ed25519; precompile introspection; whole-transcript commitment |
| Threshold signing (one signature for t seats) | not built; per-seat Jorts signatures instead | qsag's Shamir quorum is single-process with a dealer; no wire protocol for JortsKeccak |
| Browser seat | measured, READY to the integrator, unreviewed (`seat/`, `crates/pqtlsn-host`): both two-party notaries run in a desktop tab (§4.5) | WebRTC page side (waits on the prover transport's rtc-direct); page integrity (the page is the seat's TCB; the reproducible wasm hash exists, the published pin and loader do not); in-browser finality from ≥ 2 user-chosen RPCs; posting its own Release from the tab (no chain-ordered session run from a tab yet; the tab's Jorts key is unused so far); Option A or B key; solo-mode rules (Q6); Q1 if asymmetric |
| Transports and relays | in progress, unreviewed (`crates/pqtlsn-transport`: WebRTC Direct, wss, ICE, relay) | prover registration on-chain (38 B; no instruction exists); relay named in the claim with its share and settle paying it (no program support); blame for relay-caused stalls (C10) |
| Seat deposits and share commitments | queued | Q8 (share commitments must be circuit outputs to blame); deposits need F8a/b |
| Completion counters | queued | Q9 (what SILENT means) |
| One-time seat key in the request (Option B) | queued | program path for a height-0 key |
| Slot-hash sampling of seats from a pool | queued | a pool registry with deposits; sample from a slot after the claim (not prover-grindable) |
| TEE seats | ember: acceptable, attestation off-chain; one rented machine later | real SNP vector and measurement pin; reproducible seat image; seat attestation module; attestation digest written with every rotation; in-TEE finality check (C12); no sealed state (C13) |
| Removing the admin | queued | immutable program, mint and treasury fixed; F6 residual |
| Devnet deployment | ember's call, not yet | everything above marked DU that touches money |

---

## 9. Where the reports and the code disagree (the code is followed)

- Plan §2: "share commitments are MPC outputs". For computing seats the code has each seat commit to its own share
  after receiving it (`party.rs:882`); only outer seats' commitments are of circuit outputs (Q8).
- Fixes-lane report and README: zero pad under chain order. The coordinator reversed it (#9909) after the lane
  stopped; the code still has it (`stages.rs:262`). Q4.
- Browser-seat scope: Attest / Reveal instructions and "threshold 1 Attest". Replaced by seat-posted Release and
  on-chain reconstruction in `375dc74`.
- Program-lane report: OPENING state, opener lock, re-commit under asymmetric, ATTESTED bitmap. All replaced: no lock,
  one Commit, RELEASED_SEATS.
- Plan §6: "Reveal and open: anyone". Release is by seat signature (anyone may pay); Reconstruct, Stream and Settle
  are anyone's.
- Release-wiring report: the seat signs the statement once per account. The fixes lane made the journal record and
  re-post the same release; a seat still releases for at most one (D, R, n) per account.
