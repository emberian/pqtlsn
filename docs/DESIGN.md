# sol-pqtlsn: design

A Solana program asks an HTTPS API a question. A prover answers it in a pqtlsn session with **one seat**, of the one
to four the request lists. The program then decrypts the server's response and extracts the value itself.

sol-pqtlsn is a separate project from pqtlsn, the notary: it is built on the notary and shares its repository. The
notary's receipts need no chain; everything below is about the Solana programs and the parts of a session they add.

This document is written to be read top to bottom by someone looking for the hole. Byte layouts, instruction tags and
constants are in [`LAYOUTS.md`](LAYOUTS.md), generated from `sol/wire`. Where this document and the
code disagree, the code is right and the document is the bug.

## 0. Status (2026-12-11)

- **On `main`, with tests:** the program (`sol/program`), its client `pqtlsn-sol` (`sol/client`), the example
  consumer (`sol/consumer`), the seat and prover in `pqtlsn-sol` (`seat run`, `ask`, `prover run`,
  `prover bridge`, all on the notary's own client and daemon, `pqtlsn_cli`), the
  registry sentry, the lockfile attestation, the escrow and the feeds (§9), the response check with FAULTED and the
  pool prover's bond (§5), the seat's endorsement at `Commit` (§3), requests that list up to four seats (§2), the
  seat's link key in its account (§2, "Who a prover runs with"), attested TDX seats (§8), the engines a request
  accepts (§6), reopen of a commitment its seat did not release (§2, §5), and the pool template buffer (§2).
- **On devnet:** redeployed for this build; the end-to-end runs are recorded in [`sol/DEVNET.md`](../sol/DEVNET.md).
  Devnet program ids are not stable.
- **Not on mainnet.** The procedure is [`sol/DEPLOY.md`](../sol/DEPLOY.md). Open: who holds the upgrade authority.
- **Not built:** a seat bond; mode T (the seat releases the single-use ML-KEM decapsulation key and the chain
  re-derives the whole handshake) and several seats per session on-chain, both parked (§12);
  `TLS_AES_256_GCM_SHA384` on-chain (the program opens `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256`,
  for every request, checked or not); responses above `MAX_BUFFER`; `share_root` out of the statement; a
  warning, before a request is created, that the response will be public.

## 1. The base: what a session gives the chain

A sol-pqtlsn session is a two-party pqtlsn session (`pqtlsn_cli::notarize`) between a **prover** and one **seat**, with
the release order `Deferred` (`pqtlsn_wire::table::Release`, the seam `pqtlsn_mpc::release`). From the notary it takes:

- **The shared client.** The ML-KEM key is generated and decapsulated on shares; the handshake and key schedule run
  inside the computation. The seat checks the certificate chain, `CertificateVerify` and `Finished` itself.
- **The requests inside the computation.** A request lists 1 to 32 requests to one server
  (`pqtlsn_tls::request::MAX_REQUESTS`); each is one record, encrypted jointly, after the seat checks the list against
  the template digest the request account names (one request's template digest, or for a list the digest of its
  requests' digests, `requests_digest`). The prover sends them in order on one connection, one a second
  (`Timing::request_gap`), the last alone saying `Connection: close`. Bytes marked private are the prover's alone: in a header
  value constrained to printable ASCII, in a body any byte under an exact public `Content-Length`. The record's
  Poly1305 tag leaves the computation only after the request-tag check (§5).
- **Transcript agreement.** The prover and the seat each input the handshake transcript hash, and the application
  stage opens one bit to both: whether the two differ (the Lean program `transcript_differ_h32`, theorem `differ_eval`). A set
  bit aborts the session before any key is used, so a seat cannot spoil the keys by inputting another transcript.
- **A masked secret.** The application stage (the Lean programs `release_masked` and `pad_commit`, theorems
  `mask_eval` and `padCommit_eval`) gives the seat `SATS_0 ⊕ pad`, where `SATS_0` is the server application traffic
  secret and the pad is the prover's, and gives both parties `sats_commit` (Keccak, theorem `satsCommit_eval`) and
  `pad_commit = Keccak-256("pqtlsn/pad" ‖ pad ‖ salt)`. Before the release nobody holds `SATS_0`.
- **The statement `H_C`.** The notary's `pqtlsn/statement` v2, kind 2 (deferred release), 387 bytes
  (`pqtlsn_wire::statement`): the session, the server's name and key, the transcript, the request template and
  request-record commitment, `sats_commit`, `cats_commit` (the commitment to the client's `CATS_0`, which the seat
  hands the prover with its release so that the prover can open its request records), the engine, `pad_commit`, a digest of the seat's ML-DSA-87 key, and the
  32-byte context, which sol-pqtlsn sets to `Keccak-256("sol-pqtlsn/context/v2" ‖ program ‖ genesis ‖ request ‖
  submitter ‖ seat)` (`pqtlsn_sol_wire::context`). It names no response.
- **Two engines**, recorded in the statement:
  - *authenticated*: nobody on the prover's side can read the response before it is committed;
  - *asymmetric* (garble-then-prove): a deviating prover can learn the keys early. It cannot fabricate a response:
    the seat opens its inputs only after the commitment is final and releases only if the proof of the whole
    computation verifies (`sol/seat-lib/tests/chain_asymmetric.rs`:
    `asymmetric_prover_fabricating_records_gets_no_signature_under_chain_ordering`,
    `a_prover_that_learned_the_secret_early_commits_its_forgery_and_gets_no_release`). It can look and walk away,
    or commit anything and get no release. Resistance to rerolling is not a property of this engine. A request
    names the engines it accepts (`ENGINES`, §6); `account::answer` returns which ran.

**The chain as the witness of the order.** The seat endorses the statement before anything is committed and
releases only after it reads, from the chain, the response commitment the prover made with that endorsement. That is
the fair-exchange pattern (Bentov-Kumaresan claim-or-refund; Goyal-Goyal; Choudhuri, Green, Jain, Kaptchuk, Miers,
whose enclave releases on proof of posting; FairSwap, whose contract decrypts after the key is revealed), applied to
TLS 1.3: the program checks every record's tag and parses the response itself. The seat never holds the secret it
releases.

## 2. Seats, provers and the request's life

| Party | Holds |
|---|---|
| **Requester** | A Solana key and the fee escrow. In mode A it is also the prover. |
| **Prover** | Its share of the joint key, the TLS socket, the request's private bytes (mode A only), the pad, and the response ciphertext until it is uploaded. |
| **Seat** | An ML-DSA-87 link key (MPC links, off-chain receipts), which its seat account names. A Jorts Everyday80 key with a synced journal (on-chain endorsements; each line holds the session's release token and masked secret). Its share of the joint key, and after the session `SATS_0 ⊕ pad` and the release token. |
| **Program** | The request, then the statement digest, the serving seat, the response buffer, the release and the result. |
| **Server** | An ordinary TLS 1.3 server, unmodified. |

**One seat per session.** A request lists one to four seats (`SEATS`, fixed at creation); one is the default. Any
listed seat may serve it, and `Commit` records the one that did (`SEAT`). The serving seat is bound three ways: it
must be listed, its key signed the endorsement, and the statement's context hashes its address, so no other seat's
endorsement or release fits the commitment. Several listed seats buy liveness, not integrity: a seat that refuses or
stalls costs the prover one session attempt, and what an answer is worth is stated once, in §7's table. The seat fee is one fee, paid to the serving seat; a seat whose floor is
above it refuses at its hello, so the fee must meet the highest floor among the seats the requester wants usable.
Anything stronger than one seat's word is a reader combining one-seat sessions whose seats it believes have
different operators (§7, §9).

**The seat account.** Its owner creates it (`CreateSeat`, signed by the owner) and closes it whenever it chooses
(`CloseSeat`). A request served by a closed seat is never released and expires; one the seat released before the
close settles as usual. Its address is the PDA of the digest of the owner, the genesis, the first key, its first
expiry and the link key. Closing returns the account's whole rent. A pinned address never names another key: the same
contents again carry the first key, whose record stays (`KEY_USED`), and other contents give another address. A
request records its serving seat's owner at `Commit` (`request::SEAT_OWNER`), so the owner is still paid for
releases made before the close. Later keys come only from the
seat's own signed rotation (`RotateSeatRoot`, with a leaf no `Commit` took); a key expires at a slot fixed with it,
and an expired seat is dead. A Jorts key is accepted once in the program's life (a permanent record, `account::key`):
a seat cannot rotate back to a key it held, nor a second seat take a held key, so no leaf's bitmap bit is ever
cleared under the key that spent it. A seat serves only seat accounts its owner made, and refuses RPC endpoints of
another cluster.

**Who a prover runs with.** The seat account holds the Keccak-256 of the seat's ML-DSA-87 link key
(`seat::LINK_KEY`), written by `CreateSeat` under the owner's signature and never changed: a rotation keeps it, and
another link key is another seat at another address.
- Before it dials or accepts anything, the prover reads the account of the listed seat it runs with. The far end of
  its link must present that key in the hello, or the prover stops there: before it signs the session id (with its
  own key or the submitter's), before any phase (`remote::SeatKey::OnChain`; a chain-ordered session does not start
  without it). A far end that presents the key without holding it fails the sealed link, the first phase, which both
  keys sign over the session id.
- A seat serves only a request that lists its seat account, whose account names its own link key, beside its Jorts
  key and owner.
- The Jorts key cannot vouch for a link: every signature spends one of its leaves, so it signs endorsements
  and its own rotation, nothing per link key. The owner's signature on `CreateSeat` names the link key instead, once.
- TCP, WebTransport, `wss://` and the relay, and the registration strings and page fragments that carry their
  addresses, certificate hashes and tickets, are carriers. None is trusted for who the far end is; each can still
  refuse or drop a link. A link that is not the seat does not end the attempt: the prover runs each opened link's
  hello on its own and waits on for its seat (`remote::connect_prover_first`). A pool daemon gives each seat its own
  registration, so one seat's ticket opens no link while another's request runs.
- The ticket travels inside QUIC (WebTransport) or TLS (`wss://`), never in the clear. Whoever holds the
  registration (the seat it was handed to, or anyone it leaked to) can open links to that prover for as long as it
  lasts (a pool daemon keeps it). With the two points above, such links get no session and cost the seat's
  sessions only admission slots, a delay.
- The prover keeps the seat account's link key only if the seat's address opens to it (`chain::opened_link_key`).
  The address is the program-derived address (under the program the prover is configured with) of
  `Keccak("sol-pqtlsn/seat/v3" ‖ owner ‖ genesis ‖ first Jorts key ‖ first expiry ‖ link-key hash ‖ height)`
  (`account::seat::digest`), and the program creates a live seat only there. The account keeps its first key and
  expiry after the seat rotates its key or lowers its expiry (`FIRST_PK_SEED`, `FIRST_EXPIRY`), so it opens its own
  address (`account::seat::opening`).
- So a self-proving user's seat key rests on the address they typed: `pqtlsn-sol ask --seat <address>` creates the
  request listing it, refuses a request read back listing any other, and runs only with the key that address opens
  to. A pool daemon dials only seats its operator configured.
- A seat in a browser tab makes its keys for one run and creates its seat account with them, so the same check
  holds: the tab's link key is in the account the request lists.
- Off the chain path (`pqtlsn notarize`) nothing names the notary but the operator: `--pin` gives the SHA3-256
  of its key, and without it the prover says so and runs with whoever answers.

**Mode A (`MODE_SELF`): the requester is its own prover.** Only the requester commits it, and it has no prover fee. A
credential stays in the requester's process, a private part of its request records.

**Mode B (`MODE_POOL`): a pool prover serves a requester that cannot run one**, such as a program asking by CPI.
- Public data only: the prover sees every request byte. The template's bytes are in the requester's template
  buffer, an account at `create_with_seed(requester, template_seed(request), program)` that the requester writes
  with `Write` before it sends `CreateRequest` (for a list, the requests' templates one after another).
  `CreateRequest` checks that the bytes hash to the template digest and hold `N_REQUESTS` requests,
  and writes the request's address into the buffer's head, after which nobody can write it; `Commit` never takes it
  as a response buffer, and `CloseRequest` closes it with the request, its rent to the request's payer. The prover
  daemon and the explorer read the template there and check the head and the digest (`account::request_template`).
  The seat's admission reads only the request account: its template's length (`TEMPLATE_LEN`, for the fee and
  `max_request_len`) and digest (`TEMPLATE`), to which it pins the session's template. Each request is one joint record of at most 16,383 bytes
  (`pqtlsn_wire::records::MAX_REQUEST_RECORD`, a seat's default `max_request_len`); a list's encoding is at most
  `MAX_TEMPLATE` (65,535 bytes); its rent is returned (`sol/DEPLOY.md`, "Rent and what the owner funds"). A self request stores
  no template bytes.
- Joint requests only (a session that seals a tail is refused, `ChainSplit`): a tail would let a stranger, or the
  seat on the path, choose the question's body.
- **Who may commit it.** The request lists 0 to 4 provers (`PROVERS`, `N_PROVERS`; distinct and none zero, fixed at
  creation). None listed: any key, at any slot. Otherwise its first listed prover commits at any slot before the
  deadline, each other listed prover only from `OPENED_SLOT + PROVER_WINDOW_SLOTS` on (`OPENED_SLOT` is the
  creation's slot, then each `Reopen`'s), and a key it does not list never (`account::request::may_commit`). `Commit`
  applies the rule at its slot; a seat applies it at its finalized slot at the hello and again before it endorses, so
  no session runs for a later prover inside the window. Why the later provers are named in the request, and not
  "the first, then anyone": an application that accepts answers only from provers it lists (a consumer, a sentry's
  or a lockfile attestation's lists, an escrow payment's neutral provers: `accept::Accept`) checks the request's
  submitter against its own list when it takes the answer (`Record`, `Fill`, `Submit`). A request that fell open to
  any key after a window would let a stranger commit an answer the application refuses: the request spent, its
  requester paying for a reading nobody can use. With the later provers in the request, a keeper serving such an
  application lists only provers the application accepts, and every commitment the window lets through is one the
  application takes. So one listed prover holds the request to its deadline (an operator that wants only its own
  prover); a requester that wants anyone lists none; and a requester with an application's list gets liveness by
  listing up to four of its provers, the one whose last `Commit` is the most recent first (each `Commit` carries a
  seat's endorsement of a real session, `sentry::proving`; a keeper passes over, for an hour, a first prover that
  let its window pass). A first prover that never shows costs the request its window (619 slots, at least 92 s;
  133 s at the 215 ms measured on mainnet-beta), not its deadline. A `Reopen` opens the window again: the attempt
  ended on the seat's missing release, not the prover's.
- Nothing reserves a request but a whole valid commitment. Provers run sessions and upload in parallel, each to its
  own buffer; the first `Commit` the program takes is the request's only one. A second fails with nothing moved, and
  its buffer closes at once (`CloseBuffer`). Two honest provers that both finish cost the loser its session, unpaid,
  and the seat its second session and leaf.

**Flow.**

| # | Who | What | State after |
|---|---|---|---|
| 1 | requester | `CreateRequest`: the server name and SHA-256 of its key (the program computes `server_id`); the template digest (in pool mode the template buffer, written first); the count of requests (`N_REQUESTS`) and the response limits it declares (`MAX_RESPONSE_RECORDS`, `MAX_RESPONSE_BYTES`: from the client's probe of the server, else the default limits, 7 records and 8 KiB a request, `request::default_limits`; a larger limit is asked for and priced; 0, which no client of ours sends, is stored as the largest, 256 records and `MAX_BUFFER`); for a list, its results account (made zeroed by the requester first, `results_seed`); URL; one to eight queries, which read every response; the policy, with the engines it accepts (§6) and the suite it declares (`SUITE`: ChaCha20-Poly1305 or AES-128-GCM, the first of the client's order its probe completed, §5); prover fee; seat fee; deadline; the named prover (pool, optional); one to four seats. It escrows both fees and the builders' 5% of each (§4). | OPEN |
| 2 | prover ↔ seat | Links under ML-KEM-1024 and ML-DSA-87. The prover runs only with the link key the seat's account names, read before it connects. The hello carries the admission block `request ‖ submitter ‖ signature`: the submitter's Ed25519 signature over the session id, which names the request, the submitter and the seat through the context. Before anything is allocated the seat checks that the request is OPEN and before its deadline, lists this seat, allows the submitter (`account::request::may_commit`), has a policy it implements with an engine the request accepts, has not struck this seat (`STRUCK`), and pays at least its floor for its count and limits; that a session bound at its hello runs the request's count of requests and response limits, with the relay ceiling those need (`Registration::runs`; a prepared session is held to them at its binding, where the count of request records it will make must be the list's); and that its seat account holds its key and owner and names its link key. It admits the requester's own key first, bounds concurrent sessions per request, and charges failures to the submitter key (`docs/RUNNING_A_SEAT.md`). | OPEN |
| 3 | prover + seat | The session (§1), with the response check under `CHECK` (§5). | OPEN |
| 4 | seat | Endorses the statement and the records it holds (§3): draws a release token, sets its commit-by slot, journals the endorsement with the token and its masked secret, synced, then hands the prover the lock, the commit-by slot and its Jorts signature. | OPEN |
| 5 | prover | Creates its buffer (a transfer of its rent, then `AllocateWithSeed`, base = submitter, seed = `request::buffer_seed`, owner = the program; not `CreateAccountWithSeed`, which refuses an address anyone has already sent lamports to) and `Write`s the endorsement and the records at offsets, in any order. | OPEN |
| 6 | prover | `Commit`, strictly before the seat's commit-by slot (which is at most the deadline): the statement, the pad, the salt and `R` (a sealed request: the pad sealed to its recipient in the pad and salt's place, below). The program checks the statement is this request's (§7); the seat is listed, live, its key not expiring before the release end, and (attested) its registration counting; the pad and salt open the pad commitment; the buffer's records tile it with every header `17 03 03` and hash to `R = Keccak-256(records)`, and are within the request's limits or end at the record that crosses one (`pqtlsn_wire::records::over_limit`: `OVER` is set; a record past it is refused); the statement's engine is one the request accepts (`ENGINE`) and the seat is not struck from it (`STRUCK`); and the endorsement verifies under the seat's current key, over this instance and attempt of the request, the statement, `R`, the lock and the commit-by slot, on a leaf never used on-chain, which it marks. It records the submitter, the serving seat, the engine, `D`, `R`, the record count, the pad, the lock and the commit-by slot (`COMMIT_BY`), sets the buffer's head to the request, and takes the bond of a bonded request (§5). | COMMITTED |
| 7 | seat | Waits for the commitment, token kept, until its finalized view has passed the commit-by slot. On the commitment (its `D`, `R` and `SEAT`, read at finalized) it reveals its inputs and checks the prover's proof under the asymmetric engine, then posts `Release`, its masked secret and the token, until the account shows it or the release end passes. | RELEASED (a sealed request: SEALED) |
| 8 | anyone | `Open`: an opener sends only how far to go. The committed suite's AEAD (ChaCha20-Poly1305 or AES-128-GCM, `SUITE`) per record from record 0; a splitter finds where each HTTP/1.1 message ends, and every query reads each message; each response gets an entry (its code, whether it was whole, its `Date`), the rows of responses after the first in the results account; under the response check, the commit rule on every record. It always concludes. | FULFILLED / UNANSWERED / NO_ANSWER / FAULTED |
| 7′ | anyone | `Reopen`, when step 7 did not happen: a COMMITTED request with no release, at `release_end < slot < deadline` (below). | OPEN |
| 9 | anyone | `Settle`; `CloseBuffer` returns the buffer's rent to the submitter; `CloseRequest` returns the rent of the request, its escrow and its template buffer to the payer and anything the escrow still holds to the requester, at once by the requester, by anyone after `CLOSE_GRACE` (576,000 slots, at least a day) past settlement. | settled |

The seat may release until `release_end = COMMIT_BY + RELEASE_WINDOW_SLOTS` (1,632 slots: the finalized lag, then
four minutes at the fastest slot, "Time on the chain" below): counted from the bound the seat signed, so where in
that bound the prover commits does not shorten the window.

**Reopen.** A committed request its seat did not release returns to OPEN. A release lands through slot
`release_end`; after it, exactly one of `Reopen` and `Settle` acts on a COMMITTED, unreleased request at any slot:
`Reopen` before the deadline, `Settle` from the deadline on (expiring it), so nobody can race a `Settle` to turn a
reopen into an expiry. `Reopen` needs no signer and:
- returns the committing prover's bond from the escrow to its token account;
- clears `BUFFER`, so its maker closes that buffer (`CloseBuffer`) and makes a new one for another attempt (the old
  one's head still names the request, so `Write` refuses it);
- zeroes the committed fields (`SEAT`, `ENGINE`, the statement digest, `R`, the pad, `SATS_COMMIT`, `COMMIT_BY`,
  `RELEASE_LOCK`, the record count, the submitter), adds one to `ATTEMPT`, sets `OPENED_SLOT` to its slot (the first
  listed prover's window runs again) and sets the state OPEN;
- under the authenticated engine logs `pqtlsn/unreleased` as `Settle` does and sets the serving seat's bit in `STRUCK`;
  under the asymmetric engine logs nobody and strikes nobody (§5);
- leaves the seat's leaf marked.

The escrow is whole after it: nothing was paid. Every endorsement names its attempt (§3), so a session of an earlier
attempt never commits a later one, and `Commit` refuses a struck seat (`STRUCK`). A request whose listed seats are
all struck can never be committed, and anyone may settle it at once (`EXPIRED_UNCOMMITTED`, every amount back). A `release_end` past the deadline cannot be
reopened: that request expires at `Settle`. A reader that polls sees COMMITTED go back to OPEN; `account::answer`
reads only concluded states.

The pad goes on-chain in the same instruction as `R`: with it public earlier, the seat would hold the secret and
could seal records of its own for a party on the prover's path. A `Commit` that is included but fails publishes the
pad too; the buffer is then still the submitter's alone, holding the records it received before the pad left it.

| State | Meaning |
|---|---|
| OPEN | waiting for a commitment (`ATTEMPT` counts the reopens before it) |
| COMMITTED | statement, endorsement, records and pad fixed; the serving seat releases, or after `release_end` it reopens |
| RELEASED | secret recovered; anyone opens (the seat's release carries the first `Open`; the seat's daemon opens the rest of what pays it). After `release_end + OPEN_GRACE` (576,000 slots, at least a day) it settles unopened, paying nobody: both fees back to the requester, a bond to the prover; nothing opens it after. |
| FULFILLED | a whole HTTP response, and every query matched |
| UNANSWERED | a whole HTTP response that some query does not match. The first failing query (`RESULT_QUERY`), its code and the response's `Date` (`RESULT_DATE`, or 0) are recorded. |
| NO_ANSWER | no HTTP response: a bad tag, truncation, a fatal alert, a malformed TLS layer. Under the response check, only what the server itself sent behind valid tags and, without `CHECK_CLOSE`, a truncation. |
| EXPIRED | `RESULT_CODE` 1 (`EXPIRED_UNCOMMITTED`): no commitment by the deadline. 2 (`EXPIRED_UNRELEASED_BY_SEAT`): committed under the authenticated engine before the seat's commit-by slot, no release by `release_end`, and not reopened before the deadline; logged against the seat. 6 (`EXPIRED_UNRELEASED`): the same under the asymmetric engine; logged against nobody (§5). |
| FAULTED | under the response check: a committed record the prover's own commit rule refuses (§5) |
| SEALED | a sealed request (`ANSWER` 1) whose seat's masked secret opened the statement's masked-secret commitment at `Release`: concluded there, never opened; settles at once, paying the seat |

**Sealed answers.** A self-proving request may name a recipient (`ANSWER` 1, `RECIPIENT`: an ordinary Solana
address, an Ed25519 key) and be answered to it alone. The session runs the sealed release order (the notary's
`Release::Sealed`, statement kind 4): the application stage outputs `Keccak-256("pqtlsn/masked" ‖ SATS_0 ⊕ pad)` of
the seat's own release wires (`masked_commit`, the Lean-emitted `masked_commit_h32`, `maskedCommit_eval`) in the pad
commitment's place, and the prover inputs no salt. At `Commit` the prover posts no pad: it seals the pad to the
recipient's Curve25519 key (HPKE base mode: X25519 from an ephemeral key, HKDF-SHA256 over the shared secret and both
public keys, ChaCha20-Poly1305; 80 bytes, `SEALED_PAD`; info `sol-pqtlsn/sealed-pad/v1 ‖ program ‖ request ‖
instance`, the statement digest as associated data), and the program stores it unread with `MASKED_COMMIT`. The
seat releases as for any request; `Release` takes its masked secret only if it opens `MASKED_COMMIT`, keeps it
(`MASKED`) and concludes the request SEALED. The chain never reads the response: `Open` does not run on it and
`account::answer` returns nothing for it.

The recipient checks it off-chain (`pqtlsn-sol unseal REQUEST --keypair FILE`): it opens the box with the X25519
secret its Ed25519 seed gives; `MASKED ⊕ pad` must open `SATS_COMMIT`, which also proves the pad is the computation's
(the masked secret is fixed by the commitment the seat endorsed, so no other pad opens it, and no pad commitment is
needed); then every committed record's tag verifies under the derived key, and the request's queries run over the
plaintext with the program's own extractor. A wrong sealed pad fails there, against commitments that are on-chain.

The pad's box is the one classical step: a recorded sealed answer can be read by whoever later breaks Curve25519.
Everything else is unchanged.

Only self-proving requests may be sealed (`PoolSealed` at `CreateRequest`): a pool prover is paid by an outcome the
program reads from the response, and it reads none here. The seat is paid at release, as for any release the chain
verified; nobody but the recipient, the seat included, can read the response, so the seat's option to read before it
releases is gone for these requests.

**Reading an answer.** `account::result` returns rows only for a FULFILLED request; several queries are all or
nothing. The only usable negative ("the server had no such value at this time", `account::negative`) is an
UNANSWERED request with `RESULT_DATE ≠ 0`, `RESULT_CODE` 48 (pointer absent), 46 (another type, including `null`) or
45 (not a scalar) at the query the consumer designates, and every other query matched. A non-200 status, a challenge
page or a wrong content type never qualifies. A consumer checks what `account::answer` returns besides the value
(the serving seat, the requester, the mode, the policy, the engine), since whoever creates a request chooses its
seats. The example consumer pins a seat, asks only joint requests, and refuses an answer no newer than the last
one it used.

**The deadline.** `Commit` requires `slot < commit_by ≤ deadline`, and the seat refuses a session at
`slot ≥ deadline`. The client's default deadline holds three attempts at a full-record response,
`3 × (400 + commit_window(16,645) + 1,632 + 32)` slots: the session, the commit window, the release window and
finality (`answer::deadline_slots`). `CreateRequest` refuses a deadline more than `MAX_DEADLINE_SLOTS` (52,560,000:
a year at the slowest slot, so an escrow is locked a year at most) ahead, so every request becomes eligible to
settle and close. Eligible, not settled: `Settle`, `CloseBuffer` and `CloseRequest` are
transactions someone sends, and nobody is paid to send them (a reward would be farmed). Each party's own software
sends what pays it or returns its rent (`crates/pqtlsn-cli/src/finish.rs`):

| Party | Sends | Software |
|---|---|---|
| prover (pool), the key that committed | `Open` of a released response; `Settle` once eligible; `CloseBuffer` of its buffers, a losing upload's at once | `pqtlsn-sol ask`, `pqtlsn-sol prover run` |
| seat | `Settle` of a request it released | `pqtlsn-sol seat run` |
| requester (mode A) | everything above, then `CloseRequest` | `pqtlsn-sol ask` |
| requester (pool), payer | `CloseRequest` | `pqtlsn-sol request close`, a consumer program's own close |

A request whose parties all walk away stays on-chain, its escrow and rent locked, until one of them or a stranger
sends the transaction.

**Time on the chain.** Every count of slots the protocol fixes comes from a wall-clock need and the slot times of the
clusters it runs on (`pqtlsn_sol_wire::timing`), measured on 2026-12-12: mainnet-beta 211-217 ms a slot, devnet
238-243 ms, a local test validator 288 ms, and finalized trailing confirmed by 0 to 2 slots on each. Two rules:
- a count that must last **at least** a time is that time at `FASTEST_SLOT_MS`, 150 ms (29% below the fastest
  measured, room for the clusters to speed up again before any count falls short);
- a time computed from a count that must **not be exceeded** takes the count at `SLOWEST_SLOT_MS`, 600 ms (1.5 times
  the 400 ms slot the clusters ran at until they sped up; slower slots there refuse honest work).

`FINALITY_SLOTS`, 32, is how far a finalized read is budgeted to trail the newest slot: the vote-lockout rule's root
depth, 16 times the measured lag. A longer lag shortens what the windows leave for their work, so a commitment may
miss its commit-by slot or a release its release end: liveness, never safety. Commit-before-release rests on the
seat's finalized read of the commitment before it releases (§3, "One clock"), whatever the lag. Each count below is
written as a number where it is defined, and a test holds it to its derivation.

| Count | Slots | Derivation | At 215 ms | Who it binds |
|---|---:|---|---:|---|
| `PROVER_WINDOW_SLOTS` | 619 | finality + discovery 20 s (the slowest poll in use) + a cold session 60 s (measured over a home uplink) + `Commit` 8 s | 133 s | program (`Commit`), seats (admission), provers (a later listed prover starts after it), requesters and keepers (their patience) |
| `RELEASE_WINDOW_SLOTS` | 1,632 | finality + 240 s (two of the seat's 120 s sends) | 351 s | program (`Release`, `Reopen`, `Settle`), seats (the time a release has), requesters (a seat that does not release holds an attempt this long), the attested seat's retirement margin |
| `OPEN_GRACE`, `CLOSE_GRACE` | 576,000 | a day | 34.4 h | program; anyone who opens or closes for rent |
| `MAX_DEADLINE_SLOTS` | 52,560,000 | a year at the slowest slot (an escrow locked a year at most) | 131 days | program (`CreateRequest`); a requester's longest deadline |
| `COMMIT_BASE` | 75 | finality + 6.4 s of reads after the endorsement | 16 s | seats (the commit-by slot they sign), provers |
| `WAVE_SLOTS`, `LAND_SLOTS` | 54, 54 | finality + 3.2 s a wave; one 8 s resend to land `Commit` | 12 s | seats and provers: a small response's commit window 399 slots, the largest 1,587 (`MAX_COMMIT_WINDOW_SLOTS`) |
| `STATEMENT_SKEW` | 1,073 s | 120 s + the largest commit window at the slowest slot | | program (`Commit`'s `STALE`): a statement's time is the cluster's to within it |
| `SESSION_SLOTS`, `REQUEST_SLOTS` | 400, 7 | a cold session 60 s; one request a second | 86 s | provers start no session nearer the deadline; requesters' default deadline (a request of the default limits: 8,361 slots, 30 min at 215 ms) |
| `DAY_SLOTS` | 576,000 | a day | 34.4 h | an attested seat's shortest key lifetime, the applications' "a day" windows |
| attested seat key lifetime | 17,280,000 | 30 days | 43 days | operators: a seat identity's lifetime between successors |

The waits a seat and a prover hold a session's link open for (`chain::commit_wait`, `release_wait`, `hold_wait`) are
those counts at the slowest slot: at most 33 minutes for the largest response, and seconds in practice, since the
seat ends its wait at the commitment.

## 3. What a seat signs

- **Off-chain receipts:** ML-DSA-87 over `H_C`, only a statement equal to the one it computed. `pqtlsn verify`
  refuses a receipt whose carried key does not hash to the digest in it.
- **On-chain endorsements:** Jorts Everyday80 (988 bytes at a seat process's height 16; 868 at a browser tab's 10) over `Keccak-256("sol-pqtlsn/endorse/v3" ‖ program ‖
  request ‖ instance ‖ attempt ‖ seat ‖ D ‖ R ‖ lock ‖ commit_by)` (`pqtlsn_sol_wire::release::Endorsement`;
  integers little-endian):
  - `instance` is the request's `CREATED_SLOT`. A request closed and created again at its address has a later one,
    so an endorsement of the first never commits the second;
  - `attempt` is the request's `ATTEMPT` (a `u32`, one more at each `Reopen`), so an endorsement of an earlier
    attempt fails the signature at `Commit`;
  - `D` is the Keccak-256 of the statement's 387 bytes;
  - `R` is the Keccak-256 of the records the seat holds: under the response check exactly the prefix its commit
    rule admits of the records both parties checked; without it, the records the prover shows it before it endorses.
    A buffer of other records fails the signature at `Commit` and moves nothing;
  - `lock = Keccak-256("sol-pqtlsn/release-lock/v1" ‖ token)` for a 32-byte token the seat drew;
  - `commit_by` is the seat's bound on the commitment, a slot: `min(f + W_c(n), deadline)` for the finalized slot
    `f` it read when it endorsed and the commit window for the `n` bytes it endorsed,
    `W_c(n) = COMMIT_BASE + slots_for_upload(n)` (`pqtlsn_sol_seat::chain::commit_window`): 75 slots for finality and
    the endorsement's way to the prover, then twice the prover's upload plan, 54 slots for each wave of writes after
    the first (a finalized wait and a margin) and 54 to land the last ("Time on the chain", §2). That is 399 slots (at
    least 60 s; 86 s at 215 ms: three waves, as `upload` plans the 1,028-byte endorsement and the 452-byte `Commit`
    in legacy transactions) for one small record and 1,587 for the most a `Commit` takes (the largest limit and the
    record that crosses it). A small response's window is tight, so a failed attempt costs little time.

  The prover puts `lock ‖ commit_by ‖ signature` (1,028 bytes: the signature field is 988, a shorter key's
  signature zero-padded) in its buffer after the 32-byte head; the records follow at byte 1,060. `Commit` rebuilds the digest from the request, its `CREATED_SLOT` and `ATTEMPT`, the seat account it names
  and the statement and `R` it carries, and lands only strictly before `commit_by` (`LATE`), so an endorsement opens
  no other request, instance, attempt, seat, statement or records, and no later commitment.
- **The release is not a signature.** The seat posts `masked = SATS_0 ⊕ pad` and the token. `Release` takes them
  only if the token opens the stored lock and `masked ⊕ pad` opens `sats_commit` (`release::open`), or for a sealed
  request `masked` opens `masked_commit` (`release::opens_masked`); a release that does not lands nothing.

The seat signs the records' commitment, not their content: they are ciphertext under `SATS_0`, which it does not
hold. From `Commit` on the pad is public, and with its `SATS_0 ⊕ pad` the seat can read the response before it
decides to release (§5).

**One clock.** The seat waits for the commitment, token kept, until its finalized view has passed `commit_by`. It
reads the finalized slot first and the account after it, and gives up only when that slot was already at or past
`commit_by` and the account, read later, is not its commitment; a read that fails tells it nothing, and it reads
again (a view that answers nothing for the whole commit window ends the session's wait, the token still journaled
for a restart). So any commitment the program takes is one the seat is still waiting for. `Release`, `Settle` and the seat
all count the release window from the same `commit_by`. The statement's time has to be within `STATEMENT_SKEW`,
1,073 s, of the chain's clock at `Commit`: the seat's own skew at its endorsement (120 s), then the longest commit
window (1,587 slots) at the slowest slot, 600 ms. So an answer's time is the cluster's to within 1,073 s whatever the
seat's clock said. Every commitment an honest seat waits for meets it while slots average at most 600 ms; past that,
`Commit` can refuse it as `STALE`, the request still open and nobody logged. The check decides nothing about whose
release is missing.
The seat does not endorse when its own key would expire before `release_end(commit_by)`, and `Commit` refuses such a
seat (`SEAT_EXPIRED`); an owner that ends its key early (`ExpireSeat`) leaves its own seat unable to release.

**Why a token and not a second signature.** A request is committed once, atomically, and its commitment never
changes afterwards, and the endorsement already names the records, so a release needs the seat's consent and no new
statement from its key. A second signature would spend a second leaf per answered request and add a 988-byte
signature and about 61k CU to the release. The token and not the masked secret alone: under the asymmetric engine a
prover that garbles dishonestly can learn `SATS_0`, and so the masked secret; it never learns the token, which the
seat reveals only after it read the commitment at finalized and the proof verified. Anyone who sees a release in
flight can land it; that is the seat's release either way.

**Leaves and the journals.** One leaf per endorsed session: a leaf is spent when the seat endorses, at the end of a
whole session, whether or not the prover then commits. The seat endorses at most once per session. Before the
signature leaves, two journals are synced: the key's leaf journal (which leaves signed, kept by whichever process
holds the key), so a crash neither reuses a leaf nor signs twice; and the serving process's release journal (the
request and its instance, `D`, `R`, the lock, the commit-by slot and the engine, with the token and the masked
secret), so a seat that restarts releases what it endorsed: any authenticated-engine session whose request shows its
commitment inside the window. (An asymmetric one it does not: the prover's proof was never checked, and it expires
unreleased either way. A line of an attempt since reopened matches no commitment, its fields zeroed or a later
attempt's, and is dropped.) Each journal is locked, and the seat refuses to start on one it cannot read. The release
journal is the seat's secret material: its masked secrets open the responses of commitments not yet released. A
seat's keys have the height its account records (`HEIGHT`, fixed at `CreateSeat`): a seat process's 16, so 65,536
leaves; a plain seat keeps the last to sign its rotation, so 65,535 endorsed sessions per key, and in practice rotates
for its expiry. An attested seat cannot rotate: when its leaves run out, or its expiry nears, it registers as a new
seat. A seat in a browser tab keeps height 10 (1,023 sessions): its key is made at each start, in wasm, and lives as
long as the tab. The program keeps a used-leaf bitmap per key, the seat account's tail (8,192 bytes at height 16,
rent its owner pays at `CreateSeat` and has back at `CloseSeat`), and marks the leaf of every endorsement `Commit`
takes; a rotation clears it for the new key. A session that ends without a commitment therefore costs the seat a leaf as well as the session;
what bounds that is the seat's admission (§5). The seat holds no stake and nothing is slashed.

**The scheme.** Jorts Everyday80 is WOTS+C (Hülsing, Kudinov, Ronen, Yogev, IEEE S&P 2023) under a Merkle tree of
`2^h` leaves with 160-bit Keccak-256 truncations. It was chosen because it verifies in about 60k CU plus about 165 a
tree level; Solana has no post-quantum signature precompile. qsag fixes `h = 10` so a signature fits one
transaction; an endorsement rides in the response buffer instead, so a seat's height is 16. qsag's Lean analysis
(`lean/Qsag/Protocol/Signing/JortsKeccakProfiles.lean` in qsag) covers every height up to 32: the classical rating
is at least 159 bits, and the key-level QROM forgery advantage is below `2^-80` at `2^37` queries of each kind when
each query is charged to the leaf its address names (`ev80_height_classical_159bit_and_qrom_80bit_bounds`, by
`keyClassicalAdv_le_total` and `keyQromAdv_le_padded`; every hash input carries its leaf's or tree node's address).
That charging is an argument about classical queries; for superposition queries the 80-bit figure rests on the
standard multi-target argument for addressed hashes, which is not mechanized. The plain union over leaves gives more
than `81 - h` bits at `2^37` queries, more than 65 at height 16 (`ev80_height_qrom_plain_union_bounds`). The profile
is below the 192- and 256-bit parameter sets NIST SP 800-208 approves. What it protects today: the seat's
endorsement is post-quantum, while the seat's owner, the submitter and the program's upgrade authority are Solana
Ed25519 keys. A rotation's 988-byte signature needs a v1 transaction.

**The chain view.** The seat reads the slot and the request's `STATE`, `SEAT`, `D` and `R` at `finalized` on every
cluster (what is tested is what mainnet runs), then reveals (asymmetric engine), then releases, its transaction
carrying a priority fee (at least 10,000 micro-lamports per compute unit).

## 4. Outcomes and fees

Fees are in DREGG (Token-2022); SOL pays transaction fees and rent. The requester sets an absolute prover fee (zero
in mode A) and an absolute seat fee. There is no configuration account, admin, treasury or burn, and every account's
rent returns to whoever paid it, but a Jorts key record's (8 bytes: 350,200 lamports at mainnet's rate), which stays so
that no key is accepted twice. A retired attested seat leaves only that: its seat account closes at `CloseSeat`, its
attestation record at `CloseAttestation` (§8).

**The builders' fee.** On top of the two fees the requester escrows the builders' share of each: `BUILDER_BPS` = 500
basis points (5%), floored per fee (a fee under 20 base units has none). `CreateRequest` stores both amounts
(`BUILDER_ON_PROVER`, `BUILDER_ON_SEAT`) and `Settle` pays what is stored, so a later program cannot change what a
funded request pays; `pqtlsn-sol request create` prints the total before it sends. Each share goes to the builders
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
Bp + Bs` what the requester escrowed, and `X = S + Bs` the bond a pool prover posts with its `Commit` of a request
under the response check (0 otherwise, and in mode A, where also `P = 0`). What `Settle` pays
(`sol/program/src/process.rs` `settle`):

| Outcome | Prover | Seat's owner | Builders | Requester | Sum |
|---|---:|---:|---:|---:|---:|
| FULFILLED | `P + X` | `S` | `Bp + Bs` | 0 | `E + X` |
| UNANSWERED, `PAY_ON_ANSWER` (default) | `P + X` | `S` | `Bp + Bs` | 0 | `E + X` |
| UNANSWERED, `PAY_ON_MATCH` | `X` | `S` | `Bs` | `P + Bp` | `E + X` |
| UNANSWERED `OVER_LIMIT` (the server sent more than the declared limit) | as UNANSWERED above | | | | |
| NO_ANSWER, under the response check | `X` | `S` | `Bs` | `P + Bp` | `E + X` |
| NO_ANSWER `INCOMPLETE` (a list: fewer whole responses than requests, the stream ending cleanly) | `X` | 0 | 0 | `E` | `E + X` |
| NO_ANSWER, without it | 0 (`X` is 0) | 0 | 0 | `E` | `E` |
| RELEASED, never opened, after `OPEN_GRACE` | `X` | 0 | 0 | `E` | `E + X` |
| SEALED (self-proving: `P = 0`, `X = 0`) | 0 | `S` | `Bs` | 0 | `E` |
| FAULTED | 0 | `S` | `Bs` | `P + Bp + X` | `E + X` |
| EXPIRED, uncommitted | 0 (no bond was posted) | 0 | 0 | `E` | `E` |
| EXPIRED, unreleased (by the seat, or under the asymmetric engine) | `X` | 0 | 0 | `E` | `E + X` |

`Reopen` pays nobody: it returns the committing prover's `X` and leaves `E` in the escrow for the next attempt.

A builders' term the builders' account cannot take (closed, frozen, memo-gated) goes to the requester instead; a
requester's term its account cannot take stays in the escrow for `CloseRequest`, which sweeps whatever the escrow
holds (donations included) to the requester.

**An unopened release pays nobody.** A released request whose response nobody opens settles after `OPEN_GRACE` with
no outcome, and nobody is paid for an outcome the chain never computed: the same records, opened, could conclude
NO_ANSWER `INCOMPLETE` (or unchecked) and pay the seat nothing, so paying it for not opening would charge the requester for
a non-answer. The duty to open lands on whoever an outcome pays, and the seat always can: its release carries the
first `Open`, anyone sends the rest, and nothing closes the buffer or a batch's results account before settlement
(`CloseBuffer` and `CloseRequest` wait for it). The prover opens what pays it (FULFILLED, UNANSWERED under
`PAY_ON_ANSWER`); the stock seat opens the rest to the conclusion within its SOL budget (`open_lamports`,
[RUNNING_A_SEAT](RUNNING_A_SEAT.md)), the second time it finds the request still released (the prover had its turn),
and its floor carries the opening of what the request's limits allow. SEALED is concluded by the release itself.

**When the prover is paid.** UNANSWERED is a whole, authentic HTTP response that does not match: a dated absence,
but also a 403, a 429, a 5xx or a challenge page, which a prover at a bad vantage point can produce. The chain sees
the response, not whose fault it was, so the requester chooses at creation (`PROVER_PAY`): `PAY_ON_ANSWER` pays the
prover for any authentic answer; `PAY_ON_MATCH` (`--pay-on-match`) only for FULFILLED, so the prover carries the
server's errors. The prover daemon has one set of floors for both policies (`min_fee` and the rest of its profile
section); under `PAY_ON_MATCH` it names the policy when it refuses a fee, and a prover that wants more for carrying
the errors sets its floors higher. Records that carry no HTTP response
(NO_ANSWER) cannot be told on-chain from an on-path party's doing, so the prover fee goes back.

**When NO_ANSWER pays the seat.** Without the response check, NO_ANSWER is the bucket the chain cannot attribute
among the prover, the path and the server: a corrupted or cut record looks the same whoever made it. Paying the seat
from it would charge the requester the seat fee for a prover's deviation, so both fees return. Under the check a
committed record the commit rule refuses is the prover's (FAULTED), and what still concludes NO_ANSWER is the
server's own, behind valid tags, so the seat is paid. Except `INCOMPLETE`: a list whose stream ends cleanly after
fewer whole responses than requests is what a server that closed early leaves, and also what a prover that sent only
some of its request records leaves (it may send any prefix of them), so it pays nobody, checked or not; the responses
read whole still stand (`account::response`).

**Over the limit.** A request declares how many response records and bytes it pays for. The prover stops reading at
the first record that crosses either and commits through it; `Commit` computes the crossing from the record headers
(`OVER`), and a valid stream longer than the limit is something only the server can make. It concludes UNANSWERED
`OVER_LIMIT` when fewer whole responses than requests came before the crossing, pays as UNANSWERED does, and the
commit rule does not ask such a stream for `close_notify`, so no prover is FAULTED for it.

**The seat fee buys a release, not an attempt.** A prover can run a session and never commit; the seat has spent the
session and a leaf, and nothing is paid. The chain cannot say whose fault an uncommitted session was, so there is no
attempt fee. The hello's admission signature (flow step 2) keeps a stranger from spending a seat's work on someone
else's key. A seat's operator bounds attempts beyond that (`docs/RUNNING_A_SEAT.md`): a prover allowlist, a session
rate and failure budget per submitter key, a bound on concurrent sessions per request with the requester's own key
served first, the hello puzzle, and fee floors for unchecked and checked requests and per kilobyte of template,
checked at the hello.

**Refunds never hold payments up.** `Settle` reads the requester's token account only when the requester is owed
something; a refund its account cannot take stays in the escrow for `CloseRequest`.

**The token.** DREGG is what fees and escrow are counted in, and nothing else: no stake, collateral, vote or
slashing rests on it. The one bond is a pool prover's under the response check (§5). Fees are fixed amounts at
creation, so a price move changes what a request is worth to its workers (a seat may refuse at its hello, a prover
may walk before committing), never what is escrowed. The program reads no price.

**What a request costs in transactions and SOL:** the recorded runs in [`sol/DEVNET.md`](../sol/DEVNET.md).

## 5. Request integrity, the response check, and what is attributable

**The request-tag check (every session, every engine).** Under `TLS_CHACHA20_POLY1305_SHA256` the request record's
Poly1305 key `r` is shared, and its powers are computed with passively secure multiplication, so a party that skews
one product of that ladder could make the computation output the valid tag of a request other than the template the
seat checked. Every party therefore commits its shares of the powers under every other party's key (IT-MACs over
`F_p`), and the tag leaves the computation only after a garbled stage checks the ladder's recurrence at a random
point and every party's commitments (`pqtlsn_mpc::reqtag`; the Lean program `req_tag_n<n>`, theorem
`PqTlsn.Circuit.RequestTag.reqTag_eval`). A deviation can only abort the session before a tag exists. It costs about
129,000 AND gates per request record with two parties.

**The response check (`CHECK`).** Without it the chain cannot say who is at fault when a committed record fails its
tag: the prover, the network and the server look alike, so a bad tag is NO_ANSWER and nobody is charged or paid. The
requester sets it at creation (`CHECK` byte; `pqtlsn-sol request create --check`, `pqtlsn-sol ask --check`; returned
by `account::answer`). The prover and the seat then check every response record inside the computation before the
prover commits (`pqtlsn_mpc::respcheck`: the tag under the first application secret, the last plaintext byte, a
3-byte alert's description). It reads the response in segments: a segment ends after 16 records
(`respcheck::SEGMENT_RECORDS`), after every 27-byte record (the only size of a lone `KeyUpdate`) and at the end. Its
stages are Lean programs (`PqTlsn.Circuit.RespCheck`): per record `respRecord_eval` (`A = rB` and the tag equals the
received one); once per segment `respFold_eval`, one step of the fold of the seat's per-record MAC values with
coin-tossed coefficients, applied to every record of the segment, and `respMac_eval`, one IT-MAC check of the fold;
per record `respGate_eval`, which releases the gated bytes only if both pass, and for a 27-byte record
`respKeyUpdate_eval`, the pass bit AND the six bytes being one `KeyUpdate`. Each segment has its own commitment, `Δ`
and coin tosses. A seat caught by a segment's MAC fails every record of that segment, and the check ends there. The
argument in `pqtlsn_mpc::respcheck` (not proved in Lean) bounds a pass on a record the server did not send by
`(Σ_i (k_i - 1) + N + S) / 2^128 + S / p` for `N` records of `k_i` Poly1305 blocks in `S` segments. Beyond that
probability, a seat can only make the check fail. The prover commits only what its commit rule admits: handshake and application-data records
through the first `close_notify`, none padded, none failing its tag, and under `CHECK_CLOSE` ending in that
`close_notify`. `Open` applies the same rule under the released secret (`pqtlsn_wire::check::step`, one function on
both sides), so a committed record the rule refuses was committed knowingly: FAULTED, recorded against the submitter.
A failed or aborted check leads to no commitment, never to FAULTED. A server `KeyUpdate` alone in its record is
followed on both sides by that rule (`check::updates`): the check opens one bit for a 27-byte record, derives the next
secret and its keys in the computation, and reads on from sequence number 0, and `Open` moves at the same record, so
FAULTED is the commit rule's verdict on what the prover was shown. The rule follows at most two updates a response
(`check::MAX_FOLLOWED_KEY_UPDATES`; no server measured sends one, and each costs a checked session about 38 MB, which
the checked floor prices twice, §10). Past them, and for an update sharing its record, neither side moves: the records
a TLS server seals under its next key fail in the check, so an honest prover does not commit them, and a prover that
commits anyway is FAULTED; records a server keeps sealing under the old key are its `STALE_KEY`, NO_ANSWER, nobody's
fault. Moving by anything but the shared rule would let a server the requester runs seal records under the old key,
which the check passes, and fail them under the new one, since neither AEAD binds a ciphertext to one key
(`sol/program/src/open.rs`, `sol/client/tests/open_concludes.rs`).

**The check under `TLS_AES_128_GCM_SHA256`.** With the ciphertext public when the check runs, a GCM tag is a
polynomial in the secret `H = AES_K(0^128)` with public coefficients, so the whole comparison runs inside the
garbled computation and nothing of the ChaCha20 path's ladder, commitments or coin tosses is needed. Per key
generation the server key and IV come from the kept `SATS_n` (`traffic_keys_sha256_k16`), then `gcm_key_k{K}`
keeps the AES round keys and `H^1 .. H^K` (K = 8 or 32, whichever costs fewer AND gates for the segment's records);
per record one Lean program `gcm_record_k{K}_g{G}` (the class whose `K G` slots hold the record's GHASH input)
computes the SP 800-38D tag of the record under the RFC 8446 nonce, compares it with the received tag, and opens the
same four facts the ChaCha20 path opens (`pass`, the last byte, a 3-byte alert's bytes, the `KeyUpdate` bit) through
the same `resp_gate` and `resp_key_update` circuits. Theorem `PqTlsn.Circuit.GcmCheck.gcm_record_eval` states the
outputs as SP 800-38D's tag comparison and Algorithm 5's plaintext bytes (with `gcm_key_eval` for the kept keys and
`trafficKeys_eval` for the key and IV); the check's soundness against the seat is the engine's (every wire
authenticated, or covered by the QuickSilver proof), with no `1/p` or coin term. Segments, the commit rule and
`KeyUpdate` following are the ChaCha20 path's, unchanged; within a segment the record stages are split by ciphertext
bytes, which needs no argument here (no coin is tossed: each verdict is a function of the carried keys and the public
record). So a request may run either suite, and it declares which at `CreateRequest` (`SUITE`): its session runs that
suite and no other (`policy::Rule::DeclaredSuite`, at the seat's hello and at `Commit`), `Reopen` keeps it, and its fees
are priced by it (§10). The client's probe picks it (`answer::chain_suites`): for a checked request AES-128-GCM first,
whose check costs a fraction of ChaCha20-Poly1305's in traffic (below), and for an unchecked one ChaCha20-Poly1305
first, the cheaper to make the request in; the first the server completes is declared. A server that stops offering
the declared suite leaves the request unservable until it expires, as a server that goes away does.

**The check is the default for pool requests.** The client learns from the probe it runs before it creates a
request (its requests sent in the clear as the session will send them, one a second on one connection) whether the
server ended its answer with `close_notify`: then `tags+close`, otherwise `tags`. The same probe sets the limits the
request declares (the records it saw and two more, its bytes and half again, rounded up to a KiB), and the client
refuses to make a request of a list the server did not answer whole on one connection. The consumer's asks are pool requests and decided the same way: its `init` probes once and pins the check and the limits every ask declares (`Init` refuses a limit of 0).
The apps' keepers prove their own requests and probe once per server and keep the result. `pqtlsn-sol ask` and
a plain self request have no check unless asked; `--check none|tags|tags-close` overrides any default.

Under AES-128-GCM (bb2, 2026-12-12, `respcheck` `gcm_and_chacha_rounds_and_bytes`, `two_party.rs`
`checked_fee_terms_under_both_suites`) a record costs 10,391 AND gates for `close_notify`, 14,749 for 331 bytes, 27,871
for 4 KiB and 80,359 for 16 KiB (1.7, 2.4, 4.9 and 13.5 MB and 15 to 23 rounds under the authenticated engine) against
113,000 to 115,000 under ChaCha20-Poly1305 (18.7 to 28.0 MB, 53 to 73 rounds), plus once per key generation the server
keys (119,135 AND) and the key stage (12,961 or 39,205); a whole checked seven-record session is 147.9 MB against
235.8. Its GHASH multiplies each public block by a power of `H` with no AND gate but about 8,900 XOR gates, which a seat
holds while the stage runs: under the authenticated engine a 16 KiB record is a stage of its own and the seat's peak
stays below ChaCha20's (911 MiB against 1,012 for two 16,000-byte records), under the asymmetric engine, which keeps
every stage until its proof, about 15 KiB a response byte (788 MiB against 368), which `daemon::session_memory` books.

Its cost, measured in process (`pqtlsn_mpc` `tests/two_party.rs` `a_checked_session`, `respcheck::tests::rounds_and_bytes`):
the response phase of a whole session with three records under `tags+close` is 13.5 MB online in 36 rounds under the
authenticated engine and 10.2 MB in 26 rounds under the asymmetric one. The check's triples are made in
preprocessing, sized for an expected response of up to 3 records and 4,096 bytes (`pqtlsn_wire::records::EXPECTED_RESPONSE`).
The check reads at most 16 records in one run (`respcheck::SEGMENT_RECORDS`, one more run, with its own coins, MAC
check and rounds, for every 16 records past them), and a run's stages hold the material of every record they read
at once, so under the authenticated engine a seat holds one segment's material whatever the response limit: about
1.2 GiB at its peak from 17 to 256 records, against 6.1 GiB for 128 records read in one run.
The check's rounds grow with the record count under the authenticated engine (59, 73, 85 and 107 for 1, 3, 4 and
6 records) and stay at 30 under the asymmetric one for up to six small records (46 with two 16 KiB records). A prover and a seat price it with a separate floor for checked requests (`min_fee_checked`).

Run on a local validator (Agave 4.5, 2026-12-10, a stand-in TLS server behind a bit-flipping proxy, pool requests
under `--check tags-close`): the honest request was FULFILLED with the bond returned; with a bit flipped on the path
the prover refused to commit and the request expired with every amount back; a prover forced to commit a record its
check refused was FAULTED at record 1, and the prover fee, its builders' share and the bond went to the requester.

**The bond.** A pool prover posts a bond with its `Commit` of a checked request, from its DREGG account into the
escrow: `SEAT_FEE + BUILDER_ON_SEAT`, what a FAULTED costs the requester. Only FAULTED forfeits it, to the requester;
every other outcome returns it at `Settle`. A self-proving requester posts none, and its FAULTED pays as NO_ANSWER
does. The prover daemon serves checked requests up to its `max_bond`. There is no other bond.

**What is attributable.**
- **To the prover** (the submitter), under `CHECK`: every deviation it commits. A committed record failing its tag, a
  padded record, a content type other than handshake and application data, an alert other than `close_notify`, a
  record after `close_notify`, and under `CHECK_CLOSE` a stream that does not end in `close_notify`: FAULTED, and its
  bond to the requester. Under `tags` alone a truncated stream is NO_ANSWER, and the requester pays the seat for it.
- **To the seat:** no release after its own endorsement of a commitment, under the authenticated engine. The
  endorsement names the statement, the records, this instance of the request and the seat's own commit-by slot;
  `Commit` took it strictly before that slot, while the seat, by its own rule, was still waiting with its token
  journaled (§3, "One clock"); its key outlived the window and, if attested, its registration counted at `Commit`;
  and the window is counted from the slot the seat signed, not from when the prover committed. Nothing more is needed
  from the prover once it committed, so no release by `release_end` is the seat's. `Reopen` logs it against the
  serving seat (`pqtlsn/unreleased`, request and seat) and strikes that seat from the request: `Commit` refuses it
  there from then on, another listed seat serves the next attempt, and the prover's bond returns. A strike is not a
  slash: the seat loses this request and nothing else, on the chain's own fact that no release landed by
  `release_end`. The chain records an absence: an outage, a restart or congestion leaves the same history as a
  refusal, and the program strikes the seat from that one request without judging why. The strike moves no money; it
  routes the request to another listed seat, so that one seat cannot stall a request attempt after attempt.
  The strike covers a missing release after an endorsement only: a seat that refuses at its hello, or aborts or declines the
  statement before it endorses, leaves nothing on-chain and is never struck (below, "To nobody").
  A missing release nobody reopens before the deadline settles `EXPIRED_UNRELEASED_BY_SEAT`, logged the same way. That includes a
  seat that lost its journal (an attested seat's reboot, `docs/RUNNING_AN_ATTESTED_SEAT.md`) and one whose finalized
  view falls behind the chain by more than the window (a finality stall). There is no seat bond, so the prover is not
  compensated: its session and its transactions are lost.
- **To nobody:**
  - a session that never reaches a commitment: a prover that runs a whole session and walks, or a seat that refuses,
    aborts or forces the check to fail. It costs the seat a session and a leaf, and is bounded by the seat's
    admission, on by default: the hello puzzle (18 bits), a failure budget per submitter key (8 an hour, the
    requester's key included) and at most 2 sessions per request at once until they endorse, the requester's own
    key served outside that bound. With several listed seats another seat serves;
  - under the asymmetric engine, no release after a commitment: the seat endorses before the prover's proof
    (garble-then-prove reveals after the commitment), so a seat that did not release and a prover whose proof failed look alike.
    `Reopen` logs and strikes nobody, and past the deadline it is `EXPIRED_UNRELEASED`, logged against nobody. Only
    a self request accepts the asymmetric engine (§6), so the delay a failed proof buys (one attempt, at the price of
    one session, repeatable) exists only where the prover is the requester;
  - a seat and a prover forging together: bounded only by the choice of seats (an attested seat, §8);
  - a list whose stream ends cleanly after fewer whole responses than requests (`INCOMPLETE`): a server that closed
    early and a prover that sent only some of its request records look alike, so nobody is paid and the bond
    returns. The withholding prover gains nothing and loses its session; an honest seat loses one session, as it
    does to a prover that walks before committing;
  - a path that only delays, a truncation without `CHECK_CLOSE` (www.google.com sends no `close_notify`), a
    malformed handshake message the server itself sent, and every outcome of a request without `CHECK`. An on-path
    party that flips a bit of a checked response makes the check fail: the honest prover does not commit, and the
    request expires with every amount back.

| Deviation | Outcome |
|---|---|
| The prover commits a corrupted or foreign record (check on) | FAULTED, bond to the requester |
| The prover commits a truncated stream, or one without `close_notify` | `tags+close`: FAULTED; `tags`: NO_ANSWER |
| The prover sends only some of a list's request records and waits for the server's close | NO_ANSWER `INCOMPLETE`: nobody paid, bond back; the whole responses stand |
| The server sends more than the declared limit (or cuts its answer into many small records) | the prover commits through the crossing record; UNANSWERED `OVER_LIMIT`, paid as UNANSWERED, never FAULTED for the missing `close_notify` |
| The prover claims "over" for a response that fit (padding, a forged record) | it cannot cross the limit with valid records: checked, no endorsement or FAULTED; unchecked, NO_ANSWER |
| The prover commits records past the crossing one | refused at `Commit` |
| The prover runs a count of request records other than the list's, or another order | refused by the seat before it endorses; another order is another list digest |
| The prover runs a session and never commits | nothing on-chain; the seat spent a session and a leaf; its per-request slot is free again from the endorsement, the requester's own key is served outside that bound, and the per-key failure budget charges the key |
| A commitment no seat endorsed | refused at `Commit` |
| A commitment of other records than the seat endorsed | refused at `Commit` (the signature names `R`) |
| A commitment at or after the seat's commit-by slot | refused (`LATE`); the request stays OPEN and the leaf unmarked |
| An endorsement of a closed request, committed to the request created again at its address | refused at `Commit` (the signature names the instance) |
| An asymmetric session for a request that accepts only the authenticated engine | refused at the seat's hello, before any work or leaf; the backstop at `Commit` (`ENGINE`) |
| The asymmetric prover's proof fails after its commitment | reopened, nobody logged or struck; past the deadline `EXPIRED_UNRELEASED` |
| A claim that sits on a request | does not exist: nothing reserves a request |
| The seat does not release after its endorsement and a commitment before its commit-by slot | authenticated: reopened, the seat logged and struck, another listed seat serves; asymmetric: reopened, nobody logged; not reopened by the deadline: `EXPIRED_UNRELEASED_BY_SEAT` or `EXPIRED_UNRELEASED` |
| An endorsement of an earlier attempt, committed after a reopen | refused at `Commit` (the signature names the attempt) |
| A commitment naming a seat struck from the request | refused (`STRUCK`) |
| The seat posts a wrong release | refused (`sats_commit`), then as above |
| The seat inputs another transcript hash | the session aborts at the application stage, before any key is used |
| The seat aborts mid-session | nothing on-chain; with several listed seats another serves |
| Two provers both finish | the second `Commit` fails with nothing moved |

**What reopen lets a party do, and its bound.**
- *Time.* A failed attempt holds the request for at most its commit window and the release window after it. Under
  the authenticated engine each seat can do this once by not releasing after its endorsement, and is struck after it, so
  a request with `N` listed seats survives `N − 1` such delays; the client's default deadline holds three attempts
  (§2, "The deadline"). A seat that refuses before it endorses costs the prover a session and is not struck: it
  delays nothing past that session, since the prover goes to the next listed seat.
- *The asymmetric loop.* A prover whose proof fails costs an attempt and is not struck. Only a self request accepts
  the asymmetric engine, so the prover is the requester.
- *An honest seat struck.* A seat whose release was kept out of the chain for the whole release window is struck.
  It loses this request's fee and nothing else.
- *Leaves.* Each attempt costs its seat one leaf, as every endorsed session does; admission bounds it (above).

**What a server's answer proves, and the port.** TLS authenticates a key, not a TCP port. A fulfilled request says
that a server holding a key the request accepts for its name (a pinned SPKI, or one its WebPKI certificate names)
answered this request; it does not say which port the prover connected to, and nothing the seat or the chain sees
could. Two services on two ports of one host behind one key are one server to a seat. A URL's port other than 443 is
in the request (`Host: name:port`, RFC 9110 7.2: `pqtlsn notarize`, the escrow page's template), so the template the
seat checks and the statement binds names the port the requester meant (`pqtlsn_tls::request::check_request` accepts
the name with or without a port); a prover that dials another port with those bytes is not caught. A requester whose
server shares its key between services on several ports should ask a question only one of them answers.

## 6. Policy

A request names its policy at creation; the program refuses a value it does not know and `account::answer` returns
it. No statement version is added for it: `H_C` names the request account, whose policy cannot change.
- when the prover is paid (`PROVER_PAY`, §4);
- the response check (`CHECK`, §5). The seat and the prover each refuse a session that runs less than the request
  demands;
- the engines it accepts (`ENGINES`): any, or the authenticated engine only. A pool request accepts only the
  authenticated engine: `CreateRequest` refuses one that accepts any (`PoolAnyEngine`, `MODE`), because a pool
  request is open to strangers and under the asymmetric engine a stranger's failed proof is a delay nobody is struck
  for (§5); a tab seat on the asymmetric engine therefore serves no pool request. A self request's prover is its
  requester, so the asymmetric engine harms nobody else there. The client writes authenticated-only for a pool
  request and any for a self request, and has no flag for it. The seat refuses at its hello and the program at
  `Commit` (`ENGINE`). The fee floors carry no engine term: pool requests are authenticated-only, so the pool's
  floors are authenticated floors, and a seat that serves only the asymmetric engine prices self requests alone.

One table, `pqtlsn_sol_wire::combos`, says which combinations of a policy, the session that serves it and the
deployment that carries the session exist, and for every other who refuses it, where, and with which message. No
component keeps a rule of its own: the program at `CreateRequest` and `Commit`, the seat at its hello, the prover
before it dials and its daemon before it runs a session, and the pages decide by that table (`docs/COMBINATIONS.md`
prints it whole; `sol/client/tests/matrix.rs` runs every supported policy end to end and asserts each refusal on its
boundary). The policies it takes, printed from it (CI fails if this list is stale):

<!-- combos:policies -->
- self: engine authenticated or asymmetric (the request allows any or authenticated-only; the clients write any); check off, tags, tags+close; prover paid on-answer; answer public or sealed; seat daemon, attested, browser.
- pool: engine authenticated (the request allows authenticated-only; the clients write authenticated-only); check off, tags, tags+close; prover paid on-answer or on-match; answer public; seat daemon, attested, browser.
<!-- /combos:policies -->

**Requests.** Every request is joint: one TLS record made inside the computation, at most 16,383 bytes, at about 163
AND gates a byte. A list of requests is one record per request (`N_REQUESTS` of them, sent one a second); the
statement and its `split` byte do not change, and `req_commit` covers the records with their count. The notary's
prover-held tail (a client `KeyUpdate` ends a joint head and the prover seals a private body alone, attested by
nothing but its length; `pqtlsn notarize --prover-tail`) serves no request: the seat refuses it at its hello and the
program its statement at `Commit` (`ChainSplit`). A larger joint request costs every session in proportion to its size, a failed one too, so seats and provers price
it per kilobyte of template beside their floors (`RUNNING_A_SEAT.md`, "Which requests it serves").

## 7. Trust, per configuration

Common to every configuration. The program checks itself: the serving seat's endorsement of the statement at
`Commit`; the release token against the lock it signed; `masked ⊕ pad` against `sats_commit` and the pad against
`pad_commit`; every record's tag under keys it derives; that the opened bytes are the committed buffer; HTTP framing
and extraction, with a full JSON tokenizer; the statement's program, cluster (the genesis the seat's owner declared at
`CreateSeat`), request, submitter, serving seat, `server_id`, template, engine, policy, and its time within
`STATEMENT_SKEW` of the chain's clock (§3). The assumptions: ChaCha20-Poly1305 and AES-128-GCM tags, Keccak-256, Jorts Everyday80 one-time unforgeability
(80-bit quantum under the charging argument of §3), the seat's WebPKI roots and the server certificate's signature (classical), a uniform pad, and the
notary's own (README, "What the proofs assume"). Classical parts: the server's certificate, every Solana signature,
consensus, the silent-OT setup. The response is public after RELEASED. Each party trusts the RPC provider it uses for
its view of the chain; a dishonest RPC provider is outside what this design defends against.

What each property of a configuration adds to that, printed from the table's trust statements
(`pqtlsn_sol_wire::policy::TRUST`; CI fails if this is stale): each row with the combinations the table has it in, so
no row describes a configuration the code refuses. A combination has its mode's row, its engine's, and every other
row that applies to it; "unchanged" means what its other rows say.

<!-- combos:trust -->
| Configuration | Exists with | A forged answer needs | Also |
|---|---|---|---|
| Self-proving (mode A) | mode self | the submitter (the requester) and the seat together | The requester is fooled by nobody but itself; consumers trust the pair. |
| Pool (mode B) | mode pool; allows authenticated-only; answer public; engine authenticated | the submitter and the seat; a seat's operator can commit with a fresh key, so in effect the seat alone | A pool answer is as good as its seat. The prover sees every request byte. Extra prover keys add nothing. |
| Authenticated engine | engine authenticated | unchanged | Nobody reads the response before it is committed. |
| Asymmetric engine | mode self; allows any; engine asymmetric | unchanged | A deviating prover can read the response early, walk away and retry: rerolling is not prevented. A missing release is nobody's on-chain (a seat that did not release and a failed proof look the same), so only a self-proving request allows this engine. |
| Response check | check tags, tags+close | unchanged | Adds attribution (FAULTED) and, for a pool request, the submitter's bond, posted with its commitment. |
| Sealed answer | mode self; answer sealed | unchanged | The response is readable by the request's recipient alone, the seat included: the prover seals its pad to the recipient's Curve25519 key, and this one step is classical (a recorded box is opened by whoever later breaks Curve25519). The program checks the seat's release against the computation's commitment to its masked secret and never reads the response: no consumer reads an answer on-chain, and the recipient verifies it off-chain against the commitments. |
| Attested seat (section 8) | seat attested | the submitter and a seat whose listed image misbehaves, or a broken TEE (Intel, a listed platform's firmware, physical access, side channels) | Removes trust in the seat's operator, adds a vendor. |
| Several listed seats | any | any one listed seat in place of the seat: an answer is as good as the weakest seat the request lists | One seat is the default. With several, a seat that refuses or stalls costs one session attempt: another listed seat serves. |
<!-- /combos:trust -->

**A reader combining k one-seat sessions (§9)** needs as many seats as its rule to be fooled: k under `agree`, a
majority under `median`, q under a tally. Only if the seats have different operators; values that change between
fetches make honest seats disagree.

**Server keys.** A request pins the server's name and key. A reader of the feeds pins keys by default; name-only is an
explicit opt-in, exposed to anyone holding a WebPKI-valid key for the name.

**Not claimed:** that the prover cannot learn the response before committing (asymmetric engine); when a session ran,
beyond its time; that the response is private (it is public once opened).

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
running this seat image on these platforms" without naming seat keys. It adds a trusted vendor, so it is an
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
- The TD is measured by two hashes (version 3, `pqtlsn_attest::binding`). The **image**,
  `SHA-256("pqtlsn/image/v3" ‖ RTMR1 ‖ RTMR2 ‖ RTMR3 ‖ MRCONFIGID ‖ MROWNERCONFIG)`, is everything the seat image's
  build fixes (its disk and UKI, RTMR3 zero, the two launch config ids zero), the same on every platform and computed
  from the build alone; the image carries the seat's configuration (RPC endpoints, roots), so it pins those too. The
  **platform**, `SHA-256("pqtlsn/platform/v3" ‖ MRTD ‖ RTMR0 ‖ TDATTRIBUTES ‖ XFAM)`, is the TD firmware, the VM's
  configuration and ACPI tables and the host's TD settings, which only a boot shows. A consumer accepts a seat iff its
  image is listed, its platform is listed and Intel's appraisal meets its floors, so its lists grow as images +
  platforms: a release adds one image for every platform, a firmware roll one platform for every image. There is no
  "any platform": the firmware extends RTMR1 and RTMR2 while it boots, so with an unlisted MRTD a host's firmware
  writes the image's values while booting other code, and RTMR0 (the host's ACPI tables, run by the guest kernel)
  would be unpinned too; Intel's TCB floors judge the TDX module, the microcode and the quoting enclave, never the
  firmware. A platform entry of `seat/image/RELEASES.json` vouches that a genuine TDX module ran a TD of that firmware
  (Google's TDVF build, by its endorsement) with that configuration and ACPI tables (the cloud's ordinary ones for that
  machine type) and those TD settings, and its evidence (Intel's quote, the event log replaying to it, Intel's
  collateral, the endorsement) shows it to anyone (`pqtlsn-sol measurements check`). `MROWNER` is the one host-set
  field left out of both: Google Cloud sets a different value for every instance, so no published list could hold it.
  It is recorded beside them as a label the host chose, not as proof of one instance: a host can launch another TD
  with the same value. The machine pin is the hash of the PPID (from Intel's PCK certificate).
- Keys are made inside at boot and nothing is sealed: a reboot is a new key and a new seat, so a host can never hand
  an old journal back to a live key. Nor can it copy a running seat: the checker refuses a TD whose `MIGRATABLE`
  attribute is set, and the TDX module exports a TD's state only for a migratable TD
  (`docs/RUNNING_AN_ATTESTED_SEAT.md`, "One running copy"). An attested seat does not rotate: the program refuses it
  (`RotateSeatRoot`), so its key is the one its attestation names, for good.

**Checked on-chain (Intel TDX)** (`sol/program/src/attest.rs`, the check in `sol/attest`, the layouts in
`pqtlsn_sol_wire::attest`):
- The program pins the Intel SGX Root CA key. Anyone may post Intel's collateral (the PCK CA and TCB Signing
  certificates, the root and PCK CRLs, the TCB info per FMSPC, the TD QE identity); everything is checked under
  Intel's keys, and an item is replaced only by a strictly newer one. Of Intel's two TCB evaluation sets (`standard`,
  which lags a year, and `early`) the program keeps whichever posted one has the higher number, so the chain follows
  `early` once anyone posts it, and `pqtlsn-sol seat attest collateral fetch` fetches `early`. The TCB Signing certificate a TCB
  info or QE identity was verified under is kept beside it and checked against the root CRL again at every
  registration; once it is revoked or expired its documents stop counting and any valid document may replace them.
  A document's validity may not exceed 35 days nor its evaluation number 4,096.
- A document too large for one transaction with the precompile goes through a buffer (`TDX_BUFFER_WRITE`, then
  repeated `TDX_BUFFER_POST`, each running 22 bits of a software P-256 verification, `pqtlsn_attest::ladder`). Intel's
  TDX TCB info for FMSPC B0C06F000000 was 5,524 bytes on 2026-12-10: 2 writes and 12 posts, 10.67M CU; one platform's whole collateral (two CA certificates, two CRLs, the TCB info, the QE identity) is 19 transactions and 10.75M CU in all, at most
  0.99M in one (LiteSVM, production build). `pqtlsn-sol seat attest collateral post` picks the path by size.
- A seat's owner registers its quote in one transaction: the precompile verifies the PCK leaf under its CA, the QE
  report under the PCK key and the TD report under the attestation key, and the program runs the rest of DCAP (CRLs,
  the QE identity, the TCB level as `dcap-qvl` 0.7.1 matches it, the TDX module identity, for a TD 1.5 report the
  current TCB `TEE_TCB_SVN2` as well as the launch TCB, a converged status of at most SWHardeningNeeded, no debug TD
  or QE, the binding). The collateral it is checked against must be at most 7 days old (Intel's own bound is 30).
  `sol/attest/src/verify.rs` lists where the check is stricter than the library.
  Measured in LiteSVM (2026-12-11): a registration is one transaction of 3,124 bytes and 31,621 CU for a test-PKI
  quote (3,277 bytes and 52,370 CU with `CreateSeat`; a renewal 28,214 CU); Phala's real quote on the production
  build runs to its last check, the binding, in 39,367 CU and 3,501 bytes.
- The result is the seat's attestation account (`PQSLATT4`, 528 bytes): who paid its rent, the key, the link-key hash,
  the slot the quote was made after, the collateral's issue date, the registration's slot and validity, the quote's
  digest, the endpoint hint, and the appraisal: one 248-byte range of what a consumer decides on (the TEE, the evidence
  format and signature algorithm that admitted it, the image and the platform and their version, status, TCB date and
  evaluation number, Intel's advisory IDs for the matched TCB levels, the registration's time, the root, and where it
  runs: FMSPC, a hash of its PPID, its PCK certificate's flags, `MROWNER`).
- A registration counts for 2 days (`VALID_UNTIL`; the seat account holds the same time, `ATTESTED_UNTIL`), and an
  attested seat's endorsement is taken at `Commit` only while one counts. `Release` does not read the registration:
  it reveals a token under an endorsement taken in time and signs nothing, so a lapse inside the window (a host
  withholding renewals) does not leave the seat unable to release. The first
  registration is the owner's, and only of a seat that never rotated and whose key no `Commit` took a leaf of; from
  then on the seat never rotates. It registers a fresh quote before the two days end, with a key that holds no
  authority: anyone may renew a record with fresh evidence of the same TD. Which TD a record names (key, image,
  platform, link key, root, TEE, PPID hash, `MROWNER`) is fixed at its creation for everyone, the owner included; a
  renewal writes the fresh appraisal, worse than the record's or not (a platform whose status slipped renews
  honestly, and the consumers' floors decide its answers from then on); only the owner moves the endpoint hint. So a seat on a platform Intel no longer accepts stops serving within 9 days at worst (7 for the collateral, 2
  for the registration).
- `Commit` of an attested seat copies its record's appraisal into the request (`APPRAISAL`, 248 bytes; zero for a seat
  that is not attested; `Reopen` zeroes it with the rest of the commitment). A consumer reads that copy with
  `attested_answer` beside the `Answer`, with no record, no seat account and no clock: by the rules above every answer
  of an attested seat was endorsed by the recorded key, and committed while a registration counted, and the copy is
  the appraisal it was committed under (a renewal may change the record afterwards, never the copy), so whether an
  answer is attested is fixed at its `Commit`. The seat's owner expiring or closing the seat afterwards, its
  registration lapsing or its record closing changes nothing, and an attested answer does not expire; what refuses a
  past answer is the consumer's own policy (an image or a platform dropped, a floor raised). An application that keeps
  an answer's appraisal after its request is gone keeps it at its own reading (the sentry's `Reading`, the feeds'
  `Latest`).
- A record is useless once its seat can never commit or release again: its account closed, or its expiry passed
  (`Commit` and `Release` need a live seat, an expiry only moves earlier, and an attested seat never rotates). Then
  anyone closes it (`CloseAttestation`, no signature), its rent to the payer it names (the owner, who paid it at the
  first registration): 1,689,200 lamports a retired identity at mainnet's rate, where 1,998,200 stayed for good
  before; the 350,200 of the key record stay. The record is never made again (a first registration needs a live seat
  that was never attested). The request's copy holds 638,600 lamports of the request's rent until `CloseRequest`
  returns it. `attested_seat` answers the
  other question, whether a seat is attested now, for whoever chooses one to ask. The consumer then
  decides: its images and platforms, a TCB date and evaluation number floor, advisories it refuses, the machines it
  pins (FMSPC, PPID hash; `MROWNER` as a host-set label), and a date after which it no longer accepts a classically signed attestation (`sol/consumer/src/attested.rs`).
  A second evidence format (Intel has said TDX gets ML-DSA attestation on later hardware only) is a new format number
  in the registration and a new record layout.

**Checked off-chain.** `pqtlsn_attest::host` runs the same checker with RustCrypto. AMD SEV-SNP and AWS Nitro sign
with P-384, which Solana cannot verify in a transaction's budget; no seat of theirs is served.

**What it does not give:**
- Intel is trusted, and on a cloud so is the cloud's TD firmware (MRTD). TCB statuses are Intel's judgement.
- Physical attacks break it: memory interposers (BadRAM, Battering RAM, TEE.fail, 2024–2025) broke SNP and TDX and
  extracted attestation keys. A cloud VM beats owner-held metal for that reason.
- Side channels against non-constant-time code (garbling, the share arithmetic, ML-KEM) remain open to the host.
- The host controls the network, the clock and scheduling: it can starve or cut the seat (liveness only). The seat
  bounds its clock by the chain's and reads the chain over TLS from inside, under the roots its image pins.
- The attestation signatures are ECDSA: the TEE part is classical.
- An image means only as much as the reproducible build behind it, and a platform as much as the firmware its MRTD
  names.
- Two attested seats under one cloud account are one operator, and two seat identities on one TDX host (one VM runs
  several of one image) are one machine: wherever seats are counted (a lockfile entry's quorum, a feed's slots and
  k, an escrow's neutral seats) an attested seat counts as its machine's PPID hash, a listed seat as its
  address (`pqtlsn_sol_wire::accept::Accept::seat`). A quorum of attested seats counts machines; independence of
  operators comes from the prover list.
- Freshness is bounded, not guaranteed: registration refuses collateral older than 7 days and a registration lapses
  after 2, so for up to 9 days after Intel downgrades a platform or revokes a certificate a seat may still serve,
  and for as long as nobody posts the newer collateral a new registration is checked against the old. Someone has
  to post: the operator's keeper does daily, and anyone else may. An answer released before a platform was found
  bad stays attested: no clock withdraws it, and a consumer's policy is what refuses it.
- Attestation says what runs, not where: any genuine TDX platform, or one under a memory interposer, can register.
  The record carries the platform's FMSPC and PPID hash so a consumer can pin the machines it accepts; nothing in the
  program does.

**Built:** the checker (it accepts real Intel quotes with their collateral and refuses tampered, expired,
out-of-date, debug and unbound ones); the instructions, the consumer check and the client; the seat's in-TD key
generation, quote and registration (`pqtlsn-sol seat run` in the image, `seat attest register`); Intel PCS
collateral fetch and posting (`pqtlsn-sol seat attest collateral`); a local end-to-end run with our own keys and a hostile host
(`seat/image/e2e/`); the release list with real boots (`seat/image/RELEASES.json`,
`docs/RUNNING_AN_ATTESTED_SEAT.md`).

## 9. Programs built on it

Each reads answers of the base program and adds its own rule.

- **Registry sentry** ([`REGISTRY_SENTRY.md`](REGISTRY_SENTRY.md), `sol/sentry`). Keeps, per (crate, version), what
  crates.io's API said (the `.crate` file's SHA-256, the publication time, the yank), each from an answer whose
  response the chain decrypted and parsed, made under a pinned server key by a listed seat. Two readings of one
  version with one publication time and two checksums raise `CHANGED`; two publication times raise `REPUBLISHED`. An
  alarm says one of two readings is false or the registry changed its record, never which, so no money moves.
- **Lockfile attestation** ([`LOCKFILE_ATTESTATION.md`](LOCKFILE_ATTESTATION.md), `sol/lockfile`). A payer lists a
  deployed program's crates.io dependencies from its `Cargo.lock`, names the seats it accepts and deposits a DREGG
  bounty per missing reading. Every entry matched gives COMPLETE; an accepted seat naming another checksum gives
  FAILED. It says "these are the registry's files" and joins a verified build through the lockfile's digest.
- **Conditional payments** ([`ESCROW.md`](ESCROW.md), `sol/escrow`). A payer locks DREGG, released to a payee if a
  web value meets a condition by a deadline and refunded otherwise. Only readings that meet the condition count: one
  through the payer's own seat releases, or `q` of the neutral seats both named; the payee's own seat never counts.
- **Feeds** ([`FEEDS.md`](FEEDS.md), `sol/feeds`). Topics and their latest readings per seat, sponsorships with a
  bounty that rises with staleness, tallies, signed values, a `no_std` reader library and a fetcher. Each reader
  combines one-seat sessions under its own seat list, server-key pins and rule.

## 10. Limits and measurements

- **Responses:** at most the request's declared limits, in records and in bytes of records as the buffer holds them
  (at most 256 records and `MAX_BUFFER`, four 16 KiB records with overhead), and the one record that crosses them.
  A client declares what its probe of the server saw (the records and two more, the bytes and half again), or where
  nothing measured the server the default limits, 7 records and 8 KiB a request (`request::default_limits`: an 8 KiB
  answer from crates.io, which frames its answers in records of at most 1,400 bytes, is seven records and its
  `close_notify`, the record that crosses the limit; an api.weather.gov observation is four records and 5,738 bytes),
  which a single request's session floor covers; a stock seat books every limit, the largest included, under the authenticated engine (§5).
  A full buffer's rent is about 0.174 SOL at mainnet's 2,575 lamports a byte, returned at `CloseBuffer`. One session
  of 22 crates.io readings moved 1,495 MB in 33.8 s, 65 to 67 % less than 22 checked sessions
  (`BATCH_BUILD_2026-12-12.md` §3). Only
  `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256` open on-chain.
- **v1 transactions** (4,096 bytes, SIMD-0385) carry writes, the release and open where the cluster has them; devnet
  has them.
- **Requests:** 1 to 32 per session to one server, each one joint record of at most 16,383 bytes
  (`MAX_REQUEST_RECORD`), a pool request's in its template buffer; the same 1 to 8 queries read every response.
- **One serving seat:** a seat that posts a wrong release cannot be told from one that did not release: the release
  is refused, and the request reopens or expires as for a missing release (§2, §5).

**Measured:** the buffer is a 32-byte head naming the request, the seat's 1,028-byte endorsement, then the records with
their headers and tags. Opening costs about 93 CU a byte (116 under AES-128-GCM, 207 and 231 with eight queries) and
8.2k a record (3.7k under AES-128-GCM; `a_record_s_open_cost_is_measured`), budgeted as 256 bytes a record
(`ix::RECORD_COST`); a response cut into one-byte records opens in 6 transactions. Those are the costs of reading every
byte. **Early exit:** a query takes its value at its first occurrence unless it asks for the whole body
(`pqtlsn_sol_extract::WHOLE`, a byte of the query, so fixed at `CreateRequest` and seen by every consumer that compares
its queries); once every query of a response holds its value, the rest of that response's body is counted by its
framing and not parsed, and those bytes of an application-data record (its type read from its last 64 bytes) are only
authenticated: 14.0 CU a byte under ChaCha20-Poly1305, 27.5 under AES-128-GCM (`ix::absorb_cu`). A 16.5 kB response
with its value in its first kB opens in one `Open` of 0.27M CU (ChaCha20, one query; 0.38M with eight; 0.50M and 0.61M
under AES-128-GCM) against 2 to 4 `Open`s of 1.57M to 4.0M when the value is last
(`an_early_value_opens_in_fewer_transactions_and_is_measured`). The answer then means "the first occurrence; the rest
not parsed" (`request::FIRST_MATCH`, each entry's `ENTRY_FIRST_MATCH`); every other decision (the commit rule, the
framing, FAULTED, INCOMPLETE, OVER_LIMIT, each response of a list on its own) is the one full reading makes
(`sol/client/tests/open_early_exit.rs`). A repeated key after the value, or a body that is not one JSON value after it,
is where the two differ: the server authors every byte, so this matters only for a server that splices fragments a
user controls into its JSON (a key injected before the real one); a consumer that needs the duplicate refused asks
`WHOLE` queries. The applications and the example consumer accept the first match. **The budget is searched, not
assumed:** what a byte costs depends on its content (nesting, escapes, a response ending, an early value), so before
each `Open` the stock client, the seat's daemon and the pages pick the largest byte budget whose simulation fits under
95% of the compute cap (`pqtlsn_sol_seat::opening::pick`, mirrored in `seat/web/release.js`): from the program's
constant, or from the units a byte cost in the last `Open` of the same request, growing while there is headroom and
halving when the simulation runs out, at most three simulations an `Open`, 64 bytes when nothing fits (which always
advances). The constants (`ix::open_budget`, `RECORD_COST`, `opener_cu`) only seed the first guess: the fee prices opening
at one flat rate a KiB (§10, "Fees"), whatever budget the simulation picks. A
released request is never stuck on an optimistic one (the devnet red of 2026-12-12: a crates.io batch at ~99 CU a byte
against the 89 assumed, every `Open` out of units), and a cheap response opens in fewer transactions
(`the_client_s_simulated_budget_opens_any_response_under_the_cap`). (`sol_remaining_compute_units`, which would let
`Open` stop by itself, is not active on mainnet or devnet.) Settlement is 9.6k CU. The `Open` that concludes a request and every `Settle` each log one
`pqtlsn/request` event (state, result code, request, seat, submitter, slot, first value; `docs/LAYOUTS.md`): 640 CU
for a 115-byte event (a 2-byte value), of which the `sol_log_data` charge is 429 (100, plus 100 a field, plus a
CU a byte); a 128-byte value adds 126 bytes to log and to copy (LiteSVM, the same build with and without the
events, `a_conclusion_and_a_settlement_each_log_the_requests_outcome`); 2,032 bytes of program. `Commit` of a full 65,540-byte buffer (the endorsement verified, the records hashed, the bond moved) is about 104k CU; `Release` about 8k (7.6k for one query, 8.6k for eight), so the release and the first `Open` share one transaction (`ix::RELEASE_ROOM`, LiteSVM, `sol/program/tests/attribution.rs` `commit_and_release_compute_units`). `CreateRequest` of a pool request with a 12,296-byte template (its Keccak checked) is 33.7k CU; `Reopen` with a bond returned and a seat struck is 6.6k (`reopen_and_create_with_a_large_template_compute_units`). A seat account is `seat::len(HEIGHT)` bytes: 8,434 at a seat process's height 16, 370 at a tab's 10 ([LAYOUTS](LAYOUTS.md), "Seat"). The program's size, and what its deployment
costs, are in [`sol/DEPLOY.md`](../sol/DEPLOY.md).

**Fees.** A seat and a prover each take at least a session floor (the greater one under the response check) plus a
floor for each started KiB of a pool request's template, for each request of a batch after the first, and for what
the request's response limits allow beyond what a single request of the default limits can commit (seven records,
and 8 KiB with the record that crosses them: 25 KiB): a record under the check, and a KiB of what a prover can commit
(the byte limit and the crossing record, the bytes the seat books), which carries its traffic and its opening on-chain.
The check's terms (the checked session, a record, a KiB) are those of the suite the request declares (§5), each
measured (`pqtlsn_sol_wire::fees`: the seat's hello, the prover daemon, and the fees a client and the escrow page offer
by default all use that one rule). Opening is priced at one generous rate a KiB, the same whatever the suite, the
queries and the records: what a byte costs `Open` varies about tenfold with the JSON's shape, and the client finds
each `Open`'s budget by simulating it (`pqtlsn_sol_seat::opening`), so no constant decides whether a response opens.
The rate is both parties': the seat may have to open the whole response itself (an unopened release pays nobody, §4).
A floor is paid only for a release, so it prices honest work across requests; a failed session is paid by nobody,
whoever caused it (an expired request returns every fee to its requester), and admission bounds those (§5).

The stock floors, which a profile that names none gets, are the owner's: a session floor of 67 DREGG for a seat
and 69 for a prover, and 4.2 a started KiB of template for both (2026-12-12). They sit above what a cost model
gives (`pqtlsn_sol_wire::fees::cost`, below), which is their justification; the checked floors add the model's
check surcharge under the declared suite to them (the check, the four records the default limit allows past the
expected response and the one that crosses it, and the two server `KeyUpdate`s the check may follow: under
ChaCha20-Poly1305 41 DREGG for both, so 108 and 110; under AES-128-GCM 19, so 86 and 88), and the batch and response
terms are the model's. Opening what the session
floor covers is not in the model: an 8 KiB JSON answer with one query opens in one or two `Open`s (about 16,000
lamports), while the opening rate would price the allowance's 25 KiB at more than the session floor itself.
`Floors::SEAT` and `Floors::PROVER` are made by `cost::stock`, which refuses at compile time a choice below the
modeled cost. The model: each party's cost of a term in USD (the traffic it sends at an egress price, the share of its machine the session
occupies while it runs, and for a session term its Solana transactions and rent), plus a margin, in DREGG at an
assumed market cap. Every input is a named constant there; when a price moves, change it and the floors follow
(`the_stock_floors_are_the_cost_model_at_its_prices` pins them, and the owner's floors beside them). **Assumptions** are prices nobody here measured
or read:

| | seat | prover | basis |
|---|---|---|---|
| ***Inputs*** | | | |
| DREGG | $0.000500085 | $0.000500085 | a $500,000 market cap (**assumption**) over the supply, 999,829,731.65 (mainnet `getTokenSupply`, slot 480,457,016, 2026-12-11) |
| SOL | $150 | $150 | **assumption** |
| egress | $0.12 a GB, half the session's traffic sent | the same | **assumptions**: GCP premium-tier list price; the two parties send about the same; ingress is free |
| machine | `c4-standard-2` TDX, $0.0969 an hour, 3 sessions at once | `e2-medium`, $0.03351 an hour, 1 session | GCP on demand, us-central1 ([RUNNING_AN_ATTESTED_SEAT](RUNNING_AN_ATTESTED_SEAT.md)); the prover's machine is an **assumption** (any with 2 GB) |
| time | 10 s a baseline session, in proportion to traffic | the same | devnet readings 6.5 to 9.4 s (5.3 to 5.5 s in one process) |
| Solana, per request | 1 transaction (release and first `Open`), 200,000 CU; a key record's rent over 1,024 endorsements (a tab's whole key; a seat process's key of height 16 has 65,536 leaves, so this overstates its share): 7,341 lamports; and the `Open`s after its first when nobody else opens (an unopened release pays it nothing, §4) | 3 transactions (upload with `Commit`, `Settle`, `CloseBuffer`), 200,000 CU; a small response buffer's 4,441,875 lamports held an hour at 7% a year (**assumption**): 17,035 lamports; and the `Open`s after the seat's first; an upload of 5,000 lamports a 3.9 kB transaction (1,312 a KiB) | 5,000 lamports a signature, 10,000 micro-lamports a CU asked (the seat's least, §3) |
| opening | 1,000 CU a byte whatever the suite, queries and records, `Open`s of 1,330,000 CU a signature: 14,090 lamports a KiB | the same | 13% above the costliest body measured: arrays nested 30 deep, AES-128-GCM, eight queries, 884.1 CU a byte over whole `Open`s (the same body with one query 200.0, crates.io-shaped 131.8 and 530.3; LiteSVM, `attribution.rs`, `the_client_s_simulated_budget_opens_any_response_under_the_cap`); a record's own 8,443 CU over its least 22 bytes is 384 a byte |
| margin | 50% | 50% | **assumption** |
| ***Per-session cost, USD*** (the baseline and the traffic of the 20 KiB of allowance past the expected response) | | | |
| egress (72 MB sent) | 0.00864 | 0.00864 | |
| machine | 0.00010 | 0.00010 | |
| Solana | 0.00110 | 0.00256 | |
| total | 0.00984 | 0.01130 | |
| ***Check terms by declared suite*** (`two_party.rs` `checked_fee_terms_under_both_suites`, bb2, whole two-party sessions, `tags+close`; ChaCha20-Poly1305 / AES-128-GCM) | | | |
| a further response record of an answer | 18,070 / 486 kB | the same | 13 records against 5 of the same bytes (the 12,600 kB before came from batch sessions, records spread across answers) |
| a further KiB under the check | 604 / 419 kB | the same | a 32,000-byte answer against a short one, two records each |
| a followed server `KeyUpdate` | 37,079 / 30,487 kB | the same | two updates against none, the same seven records |
| the checked baseline (three records) | 191,000 / 173,436 kB | the same | ChaCha20-Poly1305's study §2.1; AES-128-GCM's that less what it saves on a whole seven-record session (235.8 against 147.9 MB) beyond its four records past three |
| ***Modeled floors, DREGG*** (cost × 1.5, rounded up to two significant figures) | | | |
| session (132 MB, study §2.1, and 20 KiB past the expected response at ChaCha20-Poly1305's KiB rate) | 30 | 34 | |
| under the check, ChaCha20-Poly1305 (its baseline; the same 20 KiB; five records past the expected three; two followed `KeyUpdate`s) | 71 | 75 | |
| under the check, AES-128-GCM (the same, at its rates) | 49 | 53 | |
| a started KiB of template (22 MB: 5.7 MB online and 16 MB offline a kB, LR §3) | 4.1 | 4.1 | |
| a further request of a batch (21.3 MB, measured) | 3.9 | 3.9 | |
| a further response record under the check, ChaCha20-Poly1305 / AES-128-GCM | 3.3 / 0.089 | 3.3 / 0.089 | |
| a further KiB a prover can commit (its traffic; its opening, 14,090 lamports, and for a prover also its upload: 15,402) | 6.5 | 7.1 | under either suite: the opening dominates |
| ***Stock floors, DREGG*** (the owner's session and template floors; the rest as modeled) | | | |
| session | **67** | **69** | the owner's choice, above 30 and 34 |
| under the check, ChaCha20-Poly1305 / AES-128-GCM | 108 / 86 | 110 / 88 | the session floor plus the model's surcharge under the suite |
| a started KiB of template | **4.2** | **4.2** | the owner's choice, above 4.1 |
| a further request, response record (ChaCha20-Poly1305 / AES-128-GCM), KiB | 3.9, 3.3 / 0.089, 6.5 | 3.9, 3.3 / 0.089, 7.1 | as modeled |

The session's traffic is the baseline: two parties, the authenticated engine, a plain GET and a three-record
response, with base OT and preprocessing (`RESPONSE_CHECK_STUDY_2026-12-11.md` §2.1). Egress is most of every
traffic term, so the floors move almost in proportion to the egress price and inversely to the cap; SOL matters to the
session terms and the KiB term. The engine has no term: only pool templates are priced per KiB, and a pool request allows only
the authenticated engine. A machine's idle hours are not in a floor: an operator whose machine waits for work most of
the day prices that in its own floors. The builders' share stays 5% on top (§4). The default `max_bond` is the bond
of a stock seat's floor for the longest checked template with the default limits declaring ChaCha20-Poly1305 (the
costlier), 395.64 DREGG. At the stock floors a single request of the default limits pays 67 / 69 DREGG unchecked;
checked, 108 / 110 declaring ChaCha20-Poly1305 and 86 / 88 declaring AES-128-GCM; the largest request (32 requests,
256 records, `MAX_BUFFER`, the longest template, checked) 1,689.90 to a seat and 1,726.10 to a prover under
ChaCha20-Poly1305, 868.361 and 904.561 under AES-128-GCM.

## 11. Attacks, and what stops each

Attacks on the base program and the sessions it orders. Each defence is described in the section named, and the test
named exercises it. The RPC provider is out of scope (§7), so attacks that need a dishonest one are not listed. The
programs built on the base state their own rules in their documents (§9).

| Attack | Defence | Where |
|---|---|---|
| The prover learns `SATS_0` early by deviating (asymmetric engine) and fabricates records | One commitment; the seat reads it, then reveals, then checks the proof; the release needs the seat's token | §1, §3; `sol/seat-lib/tests/chain_asymmetric.rs` `asymmetric_prover_fabricating_records_gets_no_signature_under_chain_ordering`, `a_prover_that_learned_the_secret_early_commits_its_forgery_and_gets_no_release` |
| The prover reads the response before committing and walks away or retries (asymmetric engine) | Not prevented under that engine; a request that accepts only the authenticated engine (every pool request) never runs it; the engine is in the statement and `account::answer` | §1, §6, §7 |
| A prover commits a statement with no session, to lock a request and frame its seat | `Commit` takes a statement only with the serving seat's endorsement | §3, §5 |
| An endorsement reused for another request, instance, attempt, seat, statement or records | The endorsement digest names program, request, its `CREATED_SLOT` and `ATTEMPT`, seat, `D`, `R`, the lock and the commit-by slot; the context names the seat and the submitter | §1, §3; `an_endorsement_of_a_closed_request_does_not_commit_its_successor_at_the_address`, `an_endorsement_of_an_earlier_attempt_does_not_commit_the_reopened_request`, `a_commit_of_other_records_than_the_endorsed_ones_is_refused` |
| A prover commits after the seat stopped waiting, to have an honest seat logged as unreleased | `Commit` lands only strictly before the commit-by slot the seat signed (`LATE`); the seat waits, token journaled, until its finalized view has passed it, reading the slot before the account; the window runs from that slot | §3, §5; `a_commit_at_or_after_the_seats_commit_by_slot_is_refused`, `the_release_window_runs_from_commit_by_whenever_the_prover_committed`, `the_hold_keeps_its_token_until_commit_by_has_passed`, `a_commit_in_the_last_slot_before_commit_by_is_released` |
| The seat crashes between its endorsement and its release | The token and masked secret are journaled, synced, before the signature leaves; a restarted seat releases | §3; `a_restarted_seat_releases_a_commitment_it_endorsed_before_the_restart` |
| A seat whose key expires inside the release window | `Commit` refuses it (`SEAT_EXPIRED`); the seat does not endorse then | §3; `a_seat_whose_key_expires_inside_the_window_is_not_committed_with` |
| A second commitment of a request, or a release for another one | A request is committed once; the release opens only the stored lock and `sats_commit` | §2, §3 |
| Claim and sit on a pool request | No claim exists: nothing reserves a request but a whole commitment | §2 |
| The seat, with a party on the prover's path, seals records of its own | The prover's pad, committed in the computation and published only with `R` at `Commit` | §1, §2 |
| The seat spoils the keys through the transcript hash | The prover inputs the hash too; a difference aborts the session before any key is used | §1 |
| A Jorts leaf signs twice | The seat's synced journal; the program's used-leaf bitmap; a key is accepted once in the program's life | §2, §3; `a_reused_leaf_is_refused_and_stake_and_slashing_are_gone`, `a_key_is_accepted_once_so_a_leaf_never_signs_twice` |
| A quantum forger of endorsements | Jorts Everyday80: key-level QROM advantage below `2^-80` at `2^37` queries, by the charging argument of §3 | §3 (a parameter) |
| Another request in place of the template | The template digest in `H_C` and in the account; one joint record per request; the request-tag check | §1, §5 |
| A request outside the list, reordered or repeated | The list digest binds each request's digest in order; the seat refuses another count of request records before it endorses | §1, §5 |
| A prover sends some of a list's requests and waits for the server's close | `INCOMPLETE` pays nobody and returns the bond | §4, §5 |
| A server, or a requester running one, answers in tiny records or without end | The declared limits stop the read at the crossing record; `OVER_LIMIT` pays as UNANSWERED and faults no prover | §4, §10 |
| A prover forges or pads an "over" | Only valid records cross a limit: the check, or `Open`'s tags | §4, §5 |
| Truncated or prefixed request records | One joint record; no proper prefix of a request in the grammar is a complete request | §6 |
| A skewed Poly1305 share makes a valid tag for another request | IT-MAC commitments and the garbled recurrence check (`reqtag`) | §5 |
| A notary skews garbled labels to learn the prover's inputs | Garble-then-Prove's equality test after each stage | README, "Evaluation core" |
| A consumer reads an answer whose seat, requester, mode, engine or policy it did not want | `account::answer` returns them; the consumer checks | §2, "Reading an answer" |
| A consumer reads matched rows of an UNANSWERED request as values | `account::result` returns rows only for FULFILLED | §2 |
| A stale answer replayed to a consumer | The example consumer refuses an answer no newer than the last it used | `sol/consumer/src/lib.rs` |
| A commitment at the deadline slot | `Commit` requires `slot < commit_by ≤ deadline` | §2 |
| A RELEASED request nobody opens; a settled request nobody closes | Settlement after `OPEN_GRACE`, paying nobody (the seat, which always can, opens what pays it); anyone closes after `CLOSE_GRACE` | §2; `a_released_request_nobody_opens_settles_after_the_open_grace`, `anyone_closes_a_settled_request_after_the_close_grace` |
| A seat closed and re-created at its address with another key, or with the same contents | Content address; the first key's record (`KEY_USED`) | §2; `a_closed_seat_cannot_come_back_at_its_address` |
| A third party creates a seat account naming another's seat keys | A seat serves only seat accounts its owner made; a Jorts key is accepted once in the program's life | §2 |
| A seat that refuses or stalls a request | With several listed seats another serves; with one the request expires and every amount returns | §2 |
| A prover seals a private tail | No request takes one: the seat refuses the session at its hello, the program its statement at `Commit` (`ChainSplit`) | §6, [`COMBINATIONS.md`](COMBINATIONS.md) |
| The seat does not release, or posts a wrong release, after its endorsement | Under the authenticated engine `Reopen` logs and strikes it and another listed seat serves; the bond returns, the escrow stays whole | §2, §5; `a_seat_that_does_not_release_is_struck_on_reopen_and_the_next_listed_seat_answers`, `reopen_returns_the_bond` |
| Race a `Settle` to turn a reopen into an expiry | `Reopen` acts only before the deadline, `Settle` of a committed unreleased request only from it | §2; `reopen_and_settle_partition_the_slots_after_release_end` |
| An asymmetric prover fails its proof to have an honest seat struck | Under the asymmetric engine `Reopen` strikes nobody; a pool request does not accept that engine | §5, §6; `reopen_under_the_asymmetric_engine_strikes_nobody`, `a_commit_under_an_engine_the_request_refuses_is_refused` |
| A template buffer written after its request was created, or committed as a response | `CreateRequest` freezes it (its head names the request); `Commit` takes only the response buffer | §2; `a_template_buffer_must_hash_to_the_template_and_is_frozen_at_creation` |
| A path party flips, alerts or resets the response | NO_ANSWER moves nothing; under the check the prover does not commit | §4, §5 |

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
What replaces it: a request that lists several seats, one of which serves (§2), and a reader that combines
independent one-seat sessions on seats it believes have different operators (§7, §9). The off-chain quorum (README) is
unaffected. A return needs a use that one-seat sessions cannot serve (a request the server answers only once), an MPC
that completes with seats gone, and a release that is safe when a seat's reading is wrong.

**Mode T** (parked 2026-12-10). The seat would release its share of the single-use ML-KEM decapsulation key after the
commitment, and the program would re-derive the whole session: decapsulation, the key schedule, `CertificateVerify`,
`Finished`, request and response. Nothing was built. It was parked because it does not reduce who must be trusted (a
forged answer still needs the prover and the seat; only the check of the server's identity moves on-chain), it keeps
the MPC, its on-chain cost is large (ML-KEM decapsulation, the whole transcript with certificates, X25519), and many
certificates are RSA, which the chain could not verify when checked. A return needs a consumer that will not accept a
seat's word for the server's identity but will accept its share.
