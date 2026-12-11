# pqtlsn

A notary for TLS 1.3 connections whose key exchange is post-quantum, where no single party ever holds the
client's keys.

A **prover** and one **notary**, or a prover and a **quorum of notary seats**, together act as the TLS client
towards an ordinary server (`X25519MLKEM768` 0x11EC, `MLKEM1024` 0x0202, `MLKEM768` 0x0201). Every seat checks
the server's certificate itself, the seats sign what crossed the wire, and the key that decrypts the server's
response is released only after the response ciphertext is committed. The result is a receipt, signed with
ML-DSA-87, that a third party can check: this server sent this response to this request.

**Status: research code under active development. It has not been audited. Interfaces, wire formats and
numbers change daily. Do not rely on it for anything of value.**

**A request-integrity hole, closed by the request-tag check (`pqtlsn_mpc::reqtag`).** Before that check,
under `TLS_CHACHA20_POLY1305_SHA256` a prover on the default (direct) transport could send the server a
request other than the template the seats attested, with a tag the server accepts: one skewed product of the
Poly1305 power ladder made the computation output the valid tag of an altered ciphertext. Only the relay's
wire log (`Config::wire_seat`) caught it. AES-GCM requests were not affected. See Known limits.

What it does today, against live servers: notarize an HTTPS exchange with `api.anthropic.com`,
`api.openai.com`, `generativelanguage.googleapis.com`, `www.google.com` and `pq.cloudflareresearch.com`, with a
credential header hidden from the notary and a prompt of kilobytes (so far with placeholder credentials, so the
notarized responses are the servers' authentication errors).

Our claim, stated narrowly: ML-KEM decapsulation with a secret-shared key, against a stock TLS 1.3 server,
implemented and measured, for two parties and for a `(t, N)` quorum, with the circuits it evaluates emitted
from Lean together with proofs that they compute what the standards specify.

## What is here

| Crate | Content |
|---|---|
| `pqtlsn-crypto` | ML-KEM-768/1024 (FIPS 203) with additive key-share helpers, ML-DSA-87 (via `fips204`), SHA-2, SHA-3, HKDF, the RFC 8446 key schedule, ChaCha20-Poly1305, AES-GCM, X25519 and Wei25519, Masny-Rindal base OT over ML-KEM-1024's K-PKE, OT extension |
| `pqtlsn-mpc` | The shared TLS client: key generation, decapsulation and key schedule on shares, request encryption with prover-private bytes, deferred release. The evaluation engines behind one trait, `HandshakeEngine` (below), including the Ticket to Hide resumption engine (`resumption`), and a one-party `ClearEngine` behind the same trait; the driver that runs any of them against a server over TCP (`notarize`); the prover and notary in separate processes (`remote`); receipts and their verifier (`receipt`) |
| `pqtlsn-tls` | What every party checks about a TLS 1.3 handshake it helps complete: the hello binding, the encrypted server flight, WebPKI; records and handshake messages; the HTTP/1.1 request. It holds no key material |
| `pqtlsn-cli` | `pqtlsn probe`, `notarize-2pc` (in-process or `--notary host:port`), `notary-serve`, `notarize-quorum`, `notary-daemon`, `notary-signer`, `verify`, `sol-session` |
| `pqtlsn-sol-wire` | `no_std`, no dependencies: the bytes the seats, the prover and the Solana program share (the statement, the record commitment, Jorts Everyday80 verification, account and instruction layouts) |
| `pqtlsn-sbf-crypto`, `pqtlsn-sol-extract`, `sol/` | sol-pqtlsn (below): ChaCha20-Poly1305 and HKDF without a heap for SBF, the streaming HTTP/JSON extractor, the program, its client (`pqtlsn-sol`) and LiteSVM tests (`sol/` is its own cargo workspace) |
| `lean/` | Lean 4: circuits as XOR-AND rows with theorems that the emitted circuit computes its specification: SHA-256 and SHA-512 compression, Keccak-f[1600], the ChaCha20 block, the rounded ML-KEM decode, and the handshake and application-key stages as whole programs that output what RFC 8446 specifies. The Rust side loads the emitted, pinned artifacts and evaluates no other circuit; one stage, the `X25519MLKEM768` handshake under SHA-384, is still composed in Rust from them |
| `lean-games/` | Lean 4 with Mathlib, separate from `lean/`: proofs about the FIPS 203 definitions in `lean/`. Computing on shares is ML-KEM; the decryption-failure probability on shares is bounded; the KEM without the Fujisaki-Okamoto re-encryption, with keys derived as TLS 1.3 derives them, is IND-1CCA in the random-oracle model for `G` and HMAC (`MlKem.tls_real_bound_sha256`: advantage at most `4 (q + 1) · Adv^{IND-CPA}` of an explicit reduction `+ 6 q (q + 1) / 2^256 +` twice a transcript-hash collision); HKDF-Extract of `K ‖ ss` is split-key pseudorandom (`sk_le`); the one-query attack on the unbound KEM is an adversary in the same game (`lean-games/README.md`) |


## Choices a session makes

A session is configured along independent axes. Every receipt names its evaluation core and key-exchange
mode inside the signed bytes, and `pqtlsn verify` reports them, because they do not give the same guarantees.

### Evaluation core

| | Authenticated | Asymmetric |
|---|---|---|
| Construction | authenticated garbling over silent OT (Ferret): two parties after Katz, Ranellucci, Rosulek, Wang 2018, three to five after Yang, Wang, Zhang 2020 | garble-then-prove (Xie, Yang, Wang, Yu 2024) with three-halves garbling (Rosulek, Roy 2021) and a QuickSilver proof |
| Parties | prover + up to four seats, every one computing | prover + one notary |
| A forged receipt | prevented | prevented |
| The prover reading the response before committing to it | prevented | **not prevented** (a cheating prover gets no receipt, but can look and retry) |
| Cost of one session against a live server (single runs, subject to change) | about 85 MB; about 2.4 s and 1.45 GB per party | about 21 MB; about 1.3 s and 0.45 GB per party |

The asymmetric core uses the fact that every secret the notary holds is single-use: the notary opens them to
the prover after the response is committed, and signs only after a proof that everything it decoded was correct.

The proof is over values, not garbled labels. A prover that garbles dishonestly but keeps every decoded value
right (it skews the ciphertexts of AND gates whose outputs no other AND gate reads) still passes it, and the
notary's labels of the outputs it returns to the prover then depend on those gates' operands. After each stage
that gives the prover outputs, the notary therefore commits to a digest of its labels, the prover sends the
digest it expects, and the notary opens its commitment only if the two are equal (Garble-then-Prove's
equality test, ePrint 2023/964 §4.2). Such a prover learns one bit per test and the first unequal one ends the
session without a receipt: at most `log2(k + 1)` bits over a session's `k` tests (five in a two-party session
with a joint ChaCha20 request), and only that every test passed if it keeps its receipt. Until 2026-12-09
(commits up to `736b447`) the notary sent that digest in the clear, and such a prover could hash candidates
against it: up to about `log2` of its work in bits per stage, with a receipt. That is at most about 40 to 48
bits of a 128-bit AES request key, about 48 of the 256 bits of the resumption secret `Sb(hs)`, fewer of the
ChaCha20 key and of the notary's ML-KEM share, nothing of the handshake secret, and nothing that carries over
to another session; proved-tail sessions also leaked up to about 56 bits of intermediate values behind
`CATS_1` per session through the notary's reverse proof (`pqtlsn_mpc::gtp`'s module documentation has the
details). The equality test costs one round trip and 64 bytes per test.

### Key exchange: shared, or split (`--split-hybrid`)

By default the ML-KEM key is secret-shared: generated inside the computation with the exact FIPS 203 noise
distribution, and decapsulated on shares.


For `X25519MLKEM768` with two parties, either engine can also run with nothing of the key exchange shared
(`KeyExchange::SplitHybrid`, `pqtlsn_mpc::split_hybrid`): the prover alone generates the ML-KEM-768 key and
decapsulates with unmodified FIPS 203 (full Fujisaki-Okamoto check), the notary alone holds the X25519 scalar,
and the only joint computation is the key schedule from `HKDF-Extract` of `K_mlkem || ss_x25519`, each party
inputting its half. Privacy against the notary then rests on ML-KEM-768 alone; integrity against the prover
rests on X25519 not being broken during the session (and, as always, on the server's certificate signature),
not on ML-KEM. The receipt says which (engine bytes 3 and 4), and a notary serves it only if configured to
(`notary-serve --serve-split-hybrid`). Two parties and the hybrid group only.

### Resumption: Ticket to Hide (`--engine resumption`)

This engine is the protocol of Ryan Little, Daniel S. Roche and Mayank Varia, *Ticket to Hide* (ePrint
2026/540), in its single-server form, on the garble-then-prove core and with post-quantum groups (their
section 5.7 notes the key exchange can be swapped; they did not build it). It partitions the TLS secrets
instead of sharing them:

- the notary first makes its own full TLS 1.3 connection to the server (relayed from the prover's address),
  checks the certificate itself, and keeps the resumption PSK of the `NewSessionTicket`;
- the notarized connection resumes that ticket (`psk_dhe_ke`): the notary alone generates the key share and
  decapsulates (unmodified FIPS 203), so it alone holds the handshake and main secrets; the prover alone holds
  the transcript (it chose the client random) and never shows the notary the hellos;
- only the four `Derive-Secret`s that need both run jointly, one garbled SHA-256 compression each (43,298 AND
  gates for the handshake stage; 200,843 for the application stage, which also derives the client key and IV
  and commits to `SATS` inside). No key exchange runs in the computation, so the group costs nothing there.

Their HMAC optimization (section 5.5), as published and in their code, lets the prover feed any inner HMAC
digest; the one built from the `"derived"` label opens `Derive-Secret(hs, "derived", "")`, and with it every
application key, before anything is committed and without a server. Here the proof also checks each inner
digest against its label and one committed transcript hash (proved, not garbled: 40,951 AND gates per stage at
one bit each); the unit test that runs the attack also shows it refused. The fix is proposed upstream at
https://github.com/ryanjlittle/ticket-to-hide/pull/1 .

What it needs and what it gives:

- A server that issues tickets and resumes them from the prover's address. Probed 2026-12-08:
  api.anthropic.com, api.openai.com, generativelanguage.googleapis.com (about half the time), www.google.com
  and pq.cloudflareresearch.com resume from another address in the same region; across regions none does.
  Pure `MLKEM1024` only on Google.
- Privacy against the notary rests on the notary not learning the client random. A notary that never sees the
  prover's connection learns nothing; one that records it reads everything unless the connection uses Encrypted
  Client Hello, and ECH is classical (X25519 HPKE in every deployed config seen), so against a recording notary
  privacy is not post-quantum. There is no ECH client here: do not run this engine behind a relaying or
  wire-tapping notary.
- Integrity against the prover rests on the PSK, which only the notary and the server hold. The receipt's
  certificate digest is the chain the notary checked in its own connection, its transcript fields are zero, and
  it carries no hellos (`pqtlsn_mpc::resumption` states exactly what it attests). Not peek resistant; two parties;
  the notary runs in the prover's process for now.

### How the request is encrypted

- **Inside the computation** (default). Bytes marked private are known to the prover only. Every seat checks a
  strict HTTP/1.1 request shape on the public part (request line, header names, `Host` equal to the attested
  name, exact `Content-Length`, one request), and the hidden bytes are constrained inside the computation to
  printable ASCII, so nothing can be smuggled past the seats in a "hidden" header value. This costs megabytes
  per kilobyte of request.
- **Key-update split, seats seal** (`RequestSplit::KeyUpdate`), for large requests, in a quorum only. The request line and
  the credential header are encrypted inside the computation; the client then sends a TLS 1.3 `KeyUpdate`;
  the next client key is derived inside the computation and goes to the seats, which encrypt the rest of the
  request (public anyway) in the clear. The cost does not grow with the request: about 4 MB for a 10 kB
  prompt against 44 to 58 MB (measured with two parties). With one notary it is refused: the notary alone
  would hold the next key and seal the rest, so it could send the server another body under the prover's
  credential, and the prover could tell only after the server had answered. In a quorum every seat holds the
  next key, so the one seat at the server's end of the connection could likewise replace the body by itself,
  against the prover as against a verifier: a quorum runs the split only if its configuration names that seat
  (`Config::wire_seat`), and the receipt carries the name, so a verifier can refuse to trust one seat for the
  request. A prover that runs the split trusts that seat with its credential for that request.
- **Proved tail** (`RequestSplit::ProvedTail`, `pqtlsn_mpc::tailproof`), two parties, asymmetric engine,
  `TLS_CHACHA20_POLY1305_SHA256`, opt-in per request and signed in the statement's split byte (3 or 4). The same
  split, with the one check the split lacked: the notary seals the rest of the request under the next client key
  and, before the prover sends a byte of it, proves to the prover in zero knowledge that the keystream of every
  record is the one that key gives (QuickSilver with the notary as prover, from its re-input of the key, whose
  labels are abit MACs under the prover's garbling offset and which a zero-output stage ties to the computed key;
  the circuits are the Lean programs
  `traffic_keys_sha256` and `chacha20_block`). A notary that seals another body is refused before anything is
  sent (`tests/proved_tail.rs`). Measured: 3.9 MB request phase at 10 kB, 10 MB at 100 kB (two parties, in
  process), against 44 MB for 10 kB joint; live, `pq.cloudflareresearch.com` answered `200` to both sizes.
  **What it weakens:** a notary that is also on the network path between the prover and the server can drop
  the proved records and put another body of the same length in their place (the head, with the request line
  and every header, stays the computation's), once, under the prover's credential, and the prover does not
  learn of it. With the request encrypted jointly a seat on the path can only deny service. As with any request
  in several records, the prover can withhold the last ones, so the server may answer an incomplete request.
- **Prover-held tail** (`RequestSplit::ProverTail`, split byte 5 or 6), any mode and the two main engines: for a
  request that ends in one private body of class `Any`, the head is made by the computation and the body is
  sealed by the prover alone under the next client key, which no seat ever holds. The seats attest the head
  exactly and of the body only its length, which is what they attest of a private body encrypted jointly; the
  tail records in the receipt are the prover's report. The cost is the split's, at any length.
- A notary serves either policy only if its operator enables it (`NotaryLimits::{proved_tail, prover_tail}`).

### Where the notary sits

By default the prover holds the connection to the server and the seats see only what it relays; everything
they accept is authenticated cryptographically, but the prover can withhold the last request records, so the
server received a prefix of them. One seat can instead hold the connection to the server (`pqtlsn_mpc::relay`,
`Config::wire_seat`), log it, and check that exactly the agreed request records went up. That adds a physical
binding under one assumption, that the prover does not control that seat's own connection to the server. A
connection has one far end, so it rests on that one seat, whatever the quorum; the receipt names the seat.

The realistic case, a large request through a notary in another process that holds the server connection:

```
pqtlsn notary-serve --listen 0.0.0.0:47900 --hold-connection        # on the notary's host
pqtlsn notarize-2pc --url https://api.anthropic.com/v1/messages \
  --header "x-api-key: $KEY" --redact-header x-api-key \
  --header "anthropic-version: 2023-06-01" --header "content-type: application/json" \
  --data prompt.json \
  --notary notary-host:47900 --notary-holds-connection
```

The prover's whole configuration (engine, key exchange, key generation, request split, the seat holding the
connection, and the rest) crosses the hello, and the notary runs what it reads there or refuses
with a reason the prover prints (`pqtlsn_mpc::remote::encode_config`).

## What a receipt says

A receipt (`pqtlsn_mpc::receipt::Receipt`, byte format `pqtlsn-receipt/2`) carries the bytes the seats
signed, a fixed-width statement (the same one a Solana program checks, below) followed by the values it
digests: the session, the quorum shape, the evaluation core and key-exchange mode, the seat holding the server
connection (or none), an optional application context fixed before key generation, the server name, a time
each seat checked against its own clock, the hello and handshake transcript hashes, the server handshake
traffic secret, the SHA-256 of the server certificate's public key, a digest of the request as the seats saw
it (public bytes, and where the hidden bytes are and of what class), Keccak Merkle commitments to the request
and response records (each record's header and tag and its 64-byte chunks), and a Keccak commitment to the
server application traffic secret. A seat signs only a statement equal to the one it computes itself.
`pqtlsn verify receipt.pqtlsn --pin <seat 0 key digest> --pin <seat 1 key digest> ..` (every seat, in seat
order) checks it, and can re-validate the certificate chain under the verifier's own roots. A chain-ordered
receipt's statement names no response: `--resp-commit` with the request account's commitment binds and opens
it, and without it the response is reported unbound and not opened.

It attests that a server holding the certified key for that name completed this handshake; that the request
records are the only ones that can exist under the client key (or, with a key-update split, what the signed
split byte says of the rest: the seats sealed it, the notary sealed it and proved it to the prover, or the
prover sealed a private body that is attested only by length); of what the server received, a prefix of those records when the prover held the
connection, or exactly those records on the word of the one seat that held it (the receipt says which); and
that the response ciphertext was fixed before anyone on the prover's side could hold the server's key. No
proper prefix of a request in the grammar is a complete HTTP request, so a server that received only a prefix
answered an incomplete request, if at all. It attests ciphertext: what the response said is known only if the prover discloses the
released secret, which the commitment then binds. The verifier reports whether the stream ended with the
server's encrypted `close_notify` and whether the response is one whole HTTP message; it does not assume
either. A receipt does not say the prover ran no other session; the context field and the values fixed
before the server speaks (the session id, the joint key share in the `ClientHello`) are there so that a layer
above can require a session to be registered in advance.

## sol-pqtlsn: answers for Solana programs

**Status:** built and run end to end on a local validator; not deployed to a public cluster; the review
fixes have not yet been re-read by the reviewers. [`docs/DESIGN.md`](docs/DESIGN.md) says what is built, what
is in flight and what is decided; [`docs/BUILDING.md`](docs/BUILDING.md) is for building on it (what to depend
on, a local run, where each kind of project starts); [`docs/LAYOUTS.md`](docs/LAYOUTS.md) is every byte layout,
generated from `pqtlsn-sol-wire`. With `t = n`, a seat that posts a wrong share cannot be told apart, and the
request ends with the seats silent.

A Solana program asks for a value from an HTTPS API, a prover fetches it in a pqtlsn session, and the
program decrypts the server's response and extracts the value itself. The seats attest as little as
possible: they never see, relay or vouch for the response, and they sign nothing about its content.

**The flow.** A requester creates a request account (`sol/program`): the server's name and the SHA-256 of
its key (the program pins their digest), the exact request as a template (its bytes, whose digest the program
recomputes, or only the digest when the requester is its own prover), a JSON pointer or byte range to extract,
a prover fee and a seat fee, the one seat whose release it takes, and a deadline. Either the requester is its
own prover (the request is claimed by it at creation: no claim window), or it is a pool request that a prover
claims within a claim window (a claim posts nothing; one that lapses with nothing sealed reopens the request).
A pool request may name the only key that may claim it, and is always joint (a tail would let a stranger choose
the question's body). The prover runs a two-party session with the seat whose context is the request account
(`pqtlsn notarize-2pc` with `--sol-request`, `--sol-rpc`, `--sol-program`, `--sol-session`, and `--sol-keypair`, the
claiming key, which signs the hello so the seat serves only the request's submitter). When the response
has arrived, the prover posts `Commit`: the statement the seat is about to sign, with a buffer account of the
response's length that it creates and pays the rent of. It writes the records into the buffer as the wire
carried them (writes at offsets, in any order, so they can go in parallel) and posts `Seal`: the program checks
that the buffer is whole records with application-data headers (`17 03 03` and a length a record can have),
fixes the response commitment `R = Keccak-256(buffer)`, and takes the prover's pad, which must open the pad
commitment in the statement; nothing can write to the buffer after that, and `Seal` lands strictly before the
deadline slot. The upload is the commitment. The seat waits until it reads that sealed commitment from the RPC
endpoints its own operator chose (a validator on its host, or HTTPS through pqtlsn's own TLS client), which must
agree (and, under the asymmetric engine, until the proof of the whole computation verifies), and only then posts
its `Release`: its masked secret `SATS_0 ⊕ pad` and its signature over it and the commitment it read. It
releases once per request account and statement, so a view that lies to it (shows a commitment that never
lands) makes it release early over nothing that will land, and never again for that session: the chain view is
a liveness input to the seat, not a safety one (`tests/asymmetric.rs`
`a_lying_view_makes_the_two_party_notary_release_early_and_nothing_releases_the_landed_commitment`), so a seat
may read at `confirmed` commitment from one endpoint (`--sol-confirmed`, the daemon's `"commitment"`).

The seat holds the secret xor the prover's pad, never the secret: the application stage (the Lean-emitted
`release_masked` and `pad_commit` programs, theorems `mask_eval` and `padCommit_eval`) gives the seat
`SATS_0 ⊕ pad` and both parties `Keccak-256("pqtlsn/pad" ‖ pad ‖ salt)`, which the seat signs. The pad goes
on-chain only at `Seal`, once `R` is fixed: with it public earlier, the seat would hold the secret and could
seal records of its own for a party on the prover's path. (A `Seal` included but failed publishes the pad
too; the buffer is then still the submitter's alone, holding the records it received before the pad left
it, so what it seals is unchanged unless the prover itself colludes with the seat.) The program xors the release with the pad and takes
it only if the result opens the secret's commitment in the statement, so a release that does not is the
seat's and lands nothing (`pqtlsn_sol_wire::release::open`; `crates/pqtlsn-mpc/tests/release_masked.rs` runs the
emitted circuit through it). The seat releases until the deadline or, for a late seal, 150 slots after it.
Chain-ordered release is for responses that will be public anyway (the chain publishes them, ciphertext first
and the key after). The seat never holds the client traffic secret, so a credential in the request stays
hidden. Then anyone opens the sealed buffer (`Open`, whenever: an opener sends only how far to go, so it can
change nothing and holds no lock), and the program opens every record from record 0 under
ChaCha20-Poly1305, parses the HTTP response and extracts the value. Once the request settled, `CloseBuffer`
returns the buffer's rent to the prover.

**What the chain checks itself.** Every record's Poly1305 tag under keys it derives from the revealed secret,
whose Keccak commitment the seat signed; that the opened records are the sealed buffer's, which no
instruction can change after `Seal`; that the release is signed by the request's seat over the stored commitment
and its masked secret; a whole HTTP/1.1 message (status, `Content-Length` or chunked, no `Content-Encoding`), and
the extraction, with a full JSON tokenizer. The statement's program id, cluster (the genesis hash the seat's owner
declared at `CreateSeat`: the program has no other source, and an honest seat refuses RPC endpoints of another
cluster), request account, submitter,
server, template, engine and its one seat; that the statement's time is within 300 s of the chain's clock. When
the session ran relative to the claim is not bound: a prover choosing its moment, or running again, forges
nothing. One commitment per request, from the submitter only, inside the claim window and before the deadline.
A forged answer needs both the submitter and the request's seat, and those need not be two people: a seat's
operator can run its own prover and claim the pool requests naming its seat. One seat is one trust root, so a
pool answer is as good as its seat and no better; a consumer that needs more combines sessions on seats it
believes have different operators (extra prover keys add nothing).

**What the seat signs.** A fixed 482-byte statement `H_C` (`pqtlsn_sol_wire::statement`, tag
`sol-pqtlsn/C/v6`): the session, the server's name and key, the transcript, the request template and request
record commitment, the commitment to the traffic secret, the engine, the program, cluster, request account and
submitter, the prover's pad commitment, and a digest of the seat's ML-DSA-87 key (`pqtlsn verify` refuses a
receipt whose carried key does not hash to it). It names no response, and is signed with ML-DSA-87 for
verifiers off-chain. On-chain, the release is signed with the seat's Jorts Everyday80 key (868 bytes) over
`Keccak-256` of the program, the request account, the statement's digest, the response commitment and record
count the seat read from the account, and its masked secret (`pqtlsn_sol_wire::release::SeatRelease`), so a
signature made for one commitment opens no other. The program keeps a used-leaf bitmap per key, and accepts a key once: `CreateSeat` and `RotateSeatRoot` make a
permanent record of the key (`account::key`) and refuse a key that has one, so the bitmap a rotation clears is
never one a key held before. A seat checks,
before anything is allocated, that the request is claimed and open, that its policy is one the seat implements,
that its seat fee is at least the seat's own minimum (`"min_seat_fee"`, `--sol-seat-min-fee`), and that the
request's seat account holds the seat's own key and its own owner; before the request record, that the request
is the template the account names. A seat account is created by its owner (`CreateSeat`, signed by the owner),
so a seat serves only seat accounts its owner made. The seat releases once per request account and statement
and journals the signature (synced) before it leaves, so a crash neither reuses a leaf nor signs twice, and a
retry posts the same signature. The last leaf of a key is kept to sign its rotation. The keys live in the
seat's signer process (`pqtlsn notary-signer --jorts-seed-file`) or its daemon (`"jorts_seed_file"`), and the
daemon's `"chain"` block names its RPC endpoints. A seat key is rotated by a signature of its current key (with
a leaf that signed no release), and expires at a slot it was created with; an expired seat stays expired. A seat
holds no stake and nothing is slashed: leaf safety is the seat's journal (named by its public key, locked,
refusing to start on a journal it cannot read) and the program's bitmap, and a second signature with one leaf
is never produced by an honest seat and never accepted twice on-chain.

**Two engines.** Under the authenticated engine nobody on the prover's side can read the response before it
is committed, so a prover cannot look and then decide whether to commit. Under the two-party asymmetric
engine a cheating prover can learn the keys early; it still cannot fabricate a response, because the notary
opens its inputs only after the finalized commitment and signs only if the proof of the whole computation
verifies (`tests/asymmetric.rs`, `asymmetric_prover_fabricating_records_gets_no_signature_under_chain_ordering`,
and with the secret handed to it before its commitment,
`a_prover_that_learned_the_secret_early_commits_its_forgery_and_gets_no_release`). What it can do is look and
walk away before committing (its claim lapses), or look and commit anything: the proof then fails, the notary
does not release, and the request expires with the seat marked silent and every amount returned, since the
chain cannot tell a failed proof from a silent seat. Resistance to rerolling is not a property of this protocol,
so the program accepts either engine on any request and stores which one ran (`account::answer` returns it).
After the seal a prover cannot withhold an answer under either engine: the seat releases on-chain itself and
the ciphertext is already on-chain, so anyone opens it.

**Fees.** Fees are in the DREGG token (Token-2022) only; SOL pays transaction fees and rent. The requester
sets two absolute amounts and escrows them: a prover fee (zero when it is its own prover) and a seat fee. On top
of them it escrows the **builders' fee**: 5% of each fee (`BUILDER_BPS` = 500 basis points, floored per fee), paid
at settlement to the builders' account only with a fee that is actually paid to its worker, and otherwise
returned to the requester with that fee; an outcome where nobody is paid (expiry, no release) pays the builders
nothing. The request stores the two amounts it was funded with, so a later version of the program cannot change
what a funded request pays, and `pqtlsn-sol create-request` prints the exact total before it sends. This fee is
the builders' (ember's): it is not a treasury, a protocol fund or a stake. DREGG itself secures nothing: no
stake, bond, vote or slashing rests on it; it is the unit fees and escrow are counted in, and a price move
changes what a request is worth to its workers, never what is escrowed. The rate is a constant of the program,
and the receiving account is the associated token account of a wallet fixed when the program is built
(`sol/DEPLOY.md`); there is no configuration account and no instruction that changes either. The program is
**upgradeable** on the clusters it is deployed to (devnet today), so whoever holds its upgrade authority can
change the rate for requests funded after an upgrade, never for one already funded (each stores its amounts);
the receiving wallet is not stored, so a new one receives the share of every request settled after the upgrade,
and an upgrade to a new request layout must wait until every old request is settled and closed (`sol/DEPLOY.md`).
There is no
server account and no burn: the fees go to the parties that do the work and the builders' share to the
builders; settlement pays the seat fee straight to a token account of the seat's owner. If the builders' account
was closed or changed so that it would refuse a transfer, its share goes back to the requester: the builders'
account can never hold a settlement up, and `CreateRequest` refuses to fund a request while it does not exist.
No escrowed amount moves from one party to another unless only that party's deviation reaches the outcome. The
value (`FULFILLED`) pays the prover. A whole HTTP response that does not match (`UNANSWERED`: an HTTP error
status, a body too long, no match) pays it only if the requester chose so at creation: the request's policy
carries `PROVER_PAY`, returned by `account::answer`, either `PAY_ON_ANSWER` (the default, for requests whose
negative is meaningful) or `PAY_ON_MATCH` (`--pay-on-match`; the prover is then paid only for the value, and the
fee comes back to the requester on an unmatched answer). The seat is paid for its release either way.
Committed records that carry no HTTP response (a record failing its tag, records that stop before the message
ends, a fatal server alert, a malformed TLS layer: `NO_ANSWER`) cannot be told on-chain from an on-path party's
doing: the prover fee goes back to the requester. A seat whose release is correct and lands by the end of the
release window is paid its seat fee, whatever the outcome; a concluded request settles at once. Settlement reads
the requester's token account only for a refund, and a refund its account cannot take stays in the escrow for
`CloseRequest`: the workers are never held up by the requester's account. No commitment by the deadline, or no
correct release in the window: every amount goes back to the requester, and a silent seat is logged. A released
request settles once anyone opened it, or, unopened, after `OPEN_GRACE` (216,000 slots, about a day) past its
release end: the seat paid, the prover fee back to the requester. Every account's rent goes back to whoever paid
it when the account is closed: a settled request by its requester at once (a consumer program by CPI), or by
anyone after `CLOSE_GRACE` (216,000 slots) past its settlement, once its response buffer went back to the prover
(`CloseBuffer`, anyone); a seat by its owner whenever it chooses, whatever requests name it (less a 40-byte
tombstone, its magic and owner, that keeps its address from ever naming another seat and still lets the owner be
paid for releases made before the close: a seat's address is the digest of its owner, genesis, first key and first
expiry; a request naming a closed seat is never released and expires). Every request becomes eligible to settle
and close once its windows pass; nobody is paid to send those transactions, so each party's software sends what
it is owed (`pqtlsn prove`, the prover daemon, the seat daemon's `settle_cmd`; `docs/DESIGN.md` §3 says who
does what). A pool request whose claim lapsed with nothing sealed is taken by the next `Claim` directly. A pool
request discloses the full response; a fact is self-proving only. Only an `UNANSWERED` request whose server answered status 200, with a `Date`, and whose path was absent,
`null` or of another type is evidence that the value is not there (`account::negative`); every other code (403,
429, 5xx, a challenge page, a framing fault) says something about the response a prover at a bad vantage point
can produce, not about the value, and `account::result` reads values only from a `FULFILLED` request. A consumer
reading an answer checks what `account::answer` returns besides the value (the seat, the requester, the mode, the
policy and the engine), since whoever creates a request chooses its seat; the example consumer pins a seat, asks
only joint, fully disclosed requests, and refuses an answer no newer than the last one it used.

**Measured** (LiteSVM, SBF v3, `the_upload_is_the_commitment_measured_for_the_three_fixtures`; rent at 5,080
lamports a byte including the 128-byte overhead):

| response | buffer | rent the prover fronts | legacy: commit + writes + seal | v1: commit + writes + seal | open | open CU |
|---|---|---|---|---|---|---|
| 330 B | 689 B | 4,150,360 lamports | 1 + 1 + 1 tx | 1 + 1 + 1 tx | 1 tx | 95k |
| 1.2 kB | 1,516 B | 8,351,520 | 1 + 2 + 1 | 1 + 1 + 1 | 1 | 168k |
| 16.5 kB | 16,897 B | 86,487,000 (0.0865 SOL) | 1 + 18 + 1 | 1 + 5 + 1 | 2 (max 1.23M CU each) | 1.53M |

The buffer is the records with their headers and tags (the fixtures carry two tickets and a `close_notify`) and
a 32-byte head naming the request. `Commit` is 6k to 104k CU (it checks the buffer is fresh), a write 0.4k to
0.5k, `Seal` 1.7k to 9.8k (one Keccak over the buffer, one over the pad). Opening costs about 93 CU a byte and 23k a record; a
response cut into one-byte records opens in 6 transactions. The release is 70k CU in a 1,178-byte transaction;
settlement 9.6k CU. The program is 147,192 bytes (SBF v3). A seat account is 289 bytes (2,118,360 lamports of rent, back at `CloseSeat` less the
tombstone's).

**Not built.** Mode T (the seat releases the single-use ML-KEM decapsulation key and the chain re-derives the
whole handshake, so the seat attests only ordering and key generation); several seats per session on-chain
(off-chain quorums remain; the on-chain seat sets were cut, `pqtlsn-research/MULTI_SEAT_ON_CHAIN_PARKED_2026-12-09.md`);
suites other than `TLS_CHACHA20_POLY1305_SHA256` on-chain; responses above the buffer's cap (`MAX_BUFFER`, four
16 KiB records).

**Run end to end.** The one-seat path has run in LiteSVM (`sol/client/tests/e2e.rs`) and in-process against a fake
chain (`tests/asymmetric.rs`), not yet on a validator. The last validator run (2026-12-09, Mac, local
`solana-test-validator` 4.0.2) was of the seat sets since cut: api.kraken.com `GET /0/public/Time`, three
`pqtlsn notary-daemon` seats with `t = 2`, FULFILLED in three runs; its record is in the parking document above.

**An example: a registry sentry** ([`docs/REGISTRY_SENTRY.md`](docs/REGISTRY_SENTRY.md), `sol/sentry`). A program
that keeps, per (crate, version), what crates.io's API said (the `.crate` file's SHA-256, the publication time, the
yank), each from a reading whose response the chain decrypted and parsed itself, made under a pinned server key by
a listed seat. Two readings of one version with one publication time and two checksums raise `CHANGED`; two
publication times raise `REPUBLISHED` (crates.io lets a young crate be deleted and its name taken again); a yank is
an event. Anyone records a reading or raises an alarm; an alarm says one of two readings is false or the registry
changed its record, never which, so no money moves. On a local validator (2026-12-10): serde, anyhow and log from
crates.io, 9 transactions and 7.2 to 7.8 s a reading, the whole response opened in one transaction (0.71 to 0.87M
CU); the alarm paths and five refused forgeries against a local stand-in server.

## Machine-checked

- `lean/` (no dependencies): each circuit the engines evaluate for SHA-256 and SHA-512 compression,
  Keccak-f[1600], the ChaCha20 block, AES-128 and AES-256 (key schedule and cipher, FIPS 197), multiplication in
  GF(2^128) (SP 800-38D), the rounded ML-KEM decode, the modular adders and the byte-class check is
  a Lean term with a theorem that evaluating its emitted rows in order gives the specification, and each
  specification is checked against a published vector. The handshake and application-key stages are whole
  programs with theorems that they output what RFC 8446 specifies. The emitted artifacts are pinned, and CI
  fails if re-emission is not byte-identical. What is trusted: the emitter that prints the rows and the Rust
  loader that reads them (covered by differential tests, not by proof).
- `lean-games/` (Mathlib), about the scheme itself: `lean/PqTlsn/Spec/MlKem.lean` is FIPS 203 ML-KEM-768/1024,
  run against the 66 NIST ACVP lines the Rust tests use (all pass), and its NTT is proved a ring isomorphism
  `R_q ≅ T_q` (`toRq_mul`).
  - Computing on shares is ML-KEM: key generation from additive shares gives the FIPS 203 encapsulation key of
    the summed secret, and decapsulation on shares followed by the rounded decode gives Decaps without the
    re-encryption check whenever no coefficient leaves the rounding margin (`MlKemShares.shares_are_mlkem`,
    `joint_key_honest`). The key noise generated inside the computation has exactly the CBD distribution when
    one party's bits are uniform (`keygen_noise_exact`).
  - Decryption failure on shares: for every public matrix, an honest ciphertext leaves the margin or decodes a
    wrong bit with probability at most `2^-75`, `2^-68`, `2^-75`, `2^-72` (ML-KEM-768, two to five parties) and
    `2^-94`, `2^-86`, `2^-94`, `2^-90` (ML-KEM-1024) (`DecodeFailure.honest_fail_numbers`; see Known limits).
  - The key exchange as TLS 1.3 derives keys: `(K, r) = G(m ‖ H(ek))`, `HS = HKDF-Extract(salt, K ‖ ss)`, the
    traffic secret `Derive-Secret(HS, label, transcript hash)`. With `G` and HMAC as random oracles, the KEM
    without the Fujisaki-Okamoto re-encryption is IND-1CCA: advantage at most `4 (q + 1)` times the IND-CPA
    advantage of an explicit reduction against K-PKE, plus `6 q (q + 1) / 2^256`, plus twice the probability that
    the adversary's decapsulation query is a transcript-hash collision (`MlKem.tls_real_bound_sha256`; Jiang, Ma
    and Zhang's Theorem 4.1 carried through the two-stage derivation). The X25519 half `ss` may be known to or
    chosen by the adversary. For the hybrid group the other direction also holds: with `K` known to the
    adversary and every other Derive-Secret of the same handshake secret opened, the target secret is
    pseudorandom up to `q` times the probability of computing the X25519 secret from the public shares, plus
    `q / 2^256` (`sk_le`), which is what the split key exchange needs against the prover. The one-query attack
    on the unbound KEM is an adversary in the same game.
  - Assumed: IND-CPA of K-PKE (Module-LWE), the computational Diffie-Hellman problem for X25519 (not specified
    in Lean here), `G` and HMAC as random oracles (no quantum random-oracle bound), and uniform PRF outputs as
    the CBD sampler's input. The IND-1CCA game hands the adversary one Derive-Secret per challenge; handing it
    the other Derive-Secrets of the same handshake secret as well, as the session does when it opens CHTS and
    SHTS, is proved for the split key exchange only (`lean-games/README.md`).
- Not machine-checked at all: the security of the garbling, OT and proof layers, which rest on the cited
  papers and on tests that remove each check and watch a test fail.

## What is borrowed and what is ours

Almost every idea here is published by others. Ours is the composition, the implementation, the measurements
and the Lean.

- Skipping the Fujisaki-Okamoto re-encryption for a single-use key rests on the line of work showing that
  TLS 1.3 needs only security against one decapsulation query (Huguenin-Dumittan and Vaudenay 2022; Jiang,
  Ma, Zhang 2023; Zhou, Jiang, Zhao 2024; Chen et al. 2026). It is sound only because the ciphertext is
  hashed into the key schedule, so every party here hashes the raw `ClientHello` and `ServerHello`
  itself, and only once per key: an aborted attempt consumes the key share at every party. We apply it
  inside a multi-party computation, where it removes the re-encryption, comparison and fallback hash
  that dominate threshold ML-KEM decapsulation.
- Decoding ML-KEM message bits from locally rounded shares is Algorithm 13 of Coron, Gérard, Montoya,
  Zeitoun (ePrint 2021/1314).
- Opening the handshake traffic secrets so that certificates are verified outside the computation, and
  withholding the server application key until the ciphertext is committed, follow DECO, TLSNotary,
  DiStefano and Garble-then-Prove. Garble-then-prove itself, three-halves garbling, QuickSilver, Ferret and
  authenticated garbling are used as published.
- The key schedule opens each secret HMAC key's inner state to every party and keeps the outer one, as
  Garble-then-Prove §5 does for TLS 1.2: 18 SHA-256 compressions inside the computation instead of 26 (19
  instead of 27 for `X25519MLKEM768`), for 474,183 AND gates against 621,002 for two-party `MLKEM1024`
  (`pqtlsn_mpc::kschedule`). Its first version was withdrawn for a soundness defect: each inner digest came
  from one seat and nothing tied it to its label, so a two-party notary could put the digest of `derived` in
  the slot of `c hs traffic`, be shown `D`, and derive the client write key, that is, read the prover's
  request. Now every party, the prover included, inputs its own copy of each digest, and each stage (a Lean
  program, `PqTlsn.Circuit.KeyScheduleGated`) zeroes every output and raises a flag unless all copies agree
  with the prover's; every party stops at the flag. The gate costs 5,724 AND gates of the 152,543 saved. The
  attack is shown against the ungated stage and refused through each engine and a quorum
  (`kschedule::tests`, `tests/kschedule.rs`). It applies to the SHA-256 suites with a 32-byte key
  (`TLS_CHACHA20_POLY1305_SHA256`) and the shared key exchange; the other rows run stages that fix each label
  inside the circuit.
- The resumption engine is *Ticket to Hide* (Little, Roche, Varia, ePrint 2026/540): the verifier alone holds
  the key exchange and a resumption secret, the prover alone holds the transcript hash, and no key exchange
  happens inside the computation (263K AND gates in their measurements). Ours are the post-quantum groups, the
  integration, and the attested inner digests that close a gap in their HMAC optimization. The other engines
  share the ML-KEM key instead, which needs nothing of the server beyond stock TLS 1.3 and extends to a quorum.

## Measured

One box, persvati (24 cores, shared with other work), all parties as threads of one process, against the
offline test server of the end-to-end tests (a 2-byte JSON request, one response record), one run each, at
the commit that turned the opened-inner-state key schedule on; its parent `697cdc9` ran the same tests with
the schedule off, and only the `TLS_CHACHA20_POLY1305_SHA256` rows with a shared key exchange changed (the
integrator's logs `integrator/logs/i7meas-{5,6}.log` on persvati; each `Session::report` prints the same
per-phase table). Offline is base OT and preprocessing; online is everything
from the `ClientHello` to the release. Wall-clock times vary by tens of percent between runs; bytes, rounds
and gate counts do not. Numbers from different machines are not comparable. The `TLS_CHACHA20_POLY1305_SHA256`
rows with a shared key exchange run the opened-inner-state key schedule (above): for two-party `MLKEM1024`,
146,819 fewer AND gates online, 15.0 MB less offline and 4.8 MB less online than the stages that fix each label
inside the circuit, for 8 more online rounds (asymmetric: 3.6 MB less online, 12 more rounds). Every other row
runs those stages.

### Two parties, `TLS_CHACHA20_POLY1305_SHA256`

| engine | group | key exchange | offline | online | online rounds | AND gates online |
|---|---|---|---|---|---|---|
| authenticated | `MLKEM768` | shared | 2.27 s, 62.3 MB | 1.11 s, 18.8 MB | 54 | 554,350 |
| authenticated | `MLKEM1024` | shared | 2.41 s, 68.5 MB | 1.07 s, 20.0 MB | 56 | 584,543 |
| authenticated | `X25519MLKEM768` | shared | 2.33 s, 68.4 MB | 0.99 s, 19.8 MB | 62 | 582,893 |
| authenticated | `X25519MLKEM768` | split | 2.47 s, 69.9 MB | 1.18 s, 20.8 MB | 41 | 630,902 |
| asymmetric | `MLKEM1024` | shared | 0.81 s, 5.9 MB | 0.75 s, 14.8 MB | 62 | |
| asymmetric | `MLKEM1024`, notary over TCP | shared | 0.81 s, 3.0 MB | 0.74 s, 14.8 MB | 66 | |
| asymmetric | `X25519MLKEM768` | shared | 0.76 s, 5.9 MB | 0.76 s, 14.8 MB | 68 | |
| asymmetric | `X25519MLKEM768` | split | 0.85 s, 5.9 MB | 0.83 s, 15.7 MB | 43 | |
| resumption | `MLKEM1024` | notary's | 0.46 s, 5.5 MB | 0.47 s, 6.9 MB | 53 | |
| resumption | `X25519MLKEM768` | notary's | 0.45 s, 5.5 MB | 0.49 s, 6.9 MB | 53 | |

### Two parties, AES-GCM

| engine | group | suite | offline | online | online rounds | AND gates online |
|---|---|---|---|---|---|---|
| authenticated | `MLKEM768` | `TLS_AES_128_GCM_SHA256` | 3.06 s, 81.5 MB | 1.42 s, 25.0 MB | 40 | 743,910 |
| authenticated | `X25519MLKEM768` | `TLS_AES_128_GCM_SHA256` | 3.10 s, 83.3 MB | 1.45 s, 25.6 MB | 46 | 761,716 |
| authenticated | `MLKEM1024` | `TLS_AES_256_GCM_SHA384` | 7.23 s, 172.4 MB | 3.32 s, 54.3 MB | 40 | 1,634,976 |
| authenticated | `X25519MLKEM768` | `TLS_AES_256_GCM_SHA384` | 7.32 s, 170.6 MB | 3.33 s, 53.6 MB | 46 | 1,617,034 |
| asymmetric | `MLKEM768` | `TLS_AES_128_GCM_SHA256` | 0.91 s, 5.9 MB | 1.00 s, 18.6 MB | 41 | |
| asymmetric | `MLKEM1024` | `TLS_AES_256_GCM_SHA384` | 1.99 s, 5.9 MB | 2.60 s, 40.7 MB | 41 | |
| asymmetric | `X25519MLKEM768` | `TLS_AES_256_GCM_SHA384` | 1.97 s, 5.9 MB | 2.48 s, 40.3 MB | 47 | |

The asymmetric engine garbles once, offline, and proves online; its gate counts are not in the per-phase
table. `TLS_AES_256_GCM_SHA384` costs about twice the SHA-256 suites, mostly in the key schedule: a SHA-512
compression is 57,947 AND gates against SHA-256's 22,573.

### Quorum, authenticated engine, every seat computing

| seats, threshold | group | suite | offline | online | online rounds | AND gates online |
|---|---|---|---|---|---|---|
| 2, 2 | `X25519MLKEM768` | `TLS_CHACHA20_POLY1305_SHA256` | 6.58 s, 233.6 MB | 1.96 s, 127.0 MB | 93 | 641,243 |
| 2, 2 | `X25519MLKEM768` | `TLS_AES_256_GCM_SHA384` | 16.02 s, 559.0 MB | 6.01 s, 326.9 MB | 74 | 1,673,494 |
| 3, 2 | `MLKEM1024` | `TLS_CHACHA20_POLY1305_SHA256` | 15.09 s, 682.8 MB | 3.85 s, 367.7 MB | 83 | 747,222 |
| 3, 2, seat 1 holds the connection | `MLKEM1024` | `TLS_AES_128_GCM_SHA256` | 17.57 s, 801.4 MB | 4.69 s, 446.3 MB | 58 | 910,966 |
| 4, 3 | `MLKEM768` | `TLS_CHACHA20_POLY1305_SHA256` | 21.92 s, 1,143 MB | 5.33 s, 685.2 MB | 79 | 750,048 |

Bytes per AND gate grow with the number of computing parties (about 34 for two, 197 for three, 491 for four,
914 for five). Every seat computes, so a quorum has at most four seats: seats that only checked, held a share
and signed (a committee smaller than the quorum) were removed, since all computing seats together hold every
share anyway and an outer seat added a signature and no security.

### Live servers

Two parties, prover and notary in one process on bb2 (32 cores), release build, `pqtlsn notarize-2pc` then
`pqtlsn verify` (every receipt valid, chain valid under the Mozilla roots), `TLS_CHACHA20_POLY1305_SHA256`,
at the commit that turned the opened-inner-state key schedule on. Offline here is the preprocessing phase
alone; peak RSS is the whole process.

| engine | server, group | offline | online | online rounds | wall | peak RSS |
|---|---|---|---|---|---|---|
| authenticated | www.google.com, `MLKEM1024` | 2.20 s, 59.7 MB | 1.06 s, 20.1 MB | 56 | 3.87 s | 1.15 GB |
| authenticated | pq.cloudflareresearch.com, `X25519MLKEM768` | 2.04 s, 59.6 MB | 1.06 s, 19.8 MB | 62 | 3.62 s | 1.14 GB |
| asymmetric | www.google.com, `MLKEM1024` | 0.72 s, 0.4 MB | 0.92 s, 14.9 MB | 62 | 2.35 s | 0.66 GB |
| asymmetric | pq.cloudflareresearch.com, `X25519MLKEM768` | 0.67 s, 0.4 MB | 0.89 s, 14.8 MB | 68 | 2.04 s | 0.64 GB |
| resumption | www.google.com, `MLKEM1024` | 0.31 s, 0 MB | 0.97 s, 7.0 MB | 51 | 2.20 s | 0.36 GB |
| resumption | pq.cloudflareresearch.com, `X25519MLKEM768` | 0.33 s, 0 MB | 0.69 s, 6.9 MB | 51 | 1.55 s | 0.36 GB |

A 2-of-3 quorum across machines, live against www.google.com (`MLKEM1024`, `TLS_CHACHA20_POLY1305_SHA256`):
the prover and seat 1 on persvati, seats 2 and 3 as two `pqtlsn notary-daemon` processes on bb2 across the
public internet, committee {1, 2} (seat 3 only checked and signed: a configuration since removed, every seat now
computes), the prover holding the server connection, tree `40616fe`, which ran the first, ungated version of the
opened-inner-state key schedule (not measured again with the gated one). The receipt
verified with three signatures against the threshold of two. Bytes are those of the prover's own links; peak RSS is the prover's process.

| seats, threshold, committee | offline | online | online rounds | AND gates online | prover wall | peak RSS |
|---|---|---|---|---|---|---|
| 3, 2, {1, 2} | 20.0 s, 79.7 MB | 11.2 s, 0.89 MB | 83 | 654,262 | 33.2 s | 0.97 GB |

## Known limits

- The server is authenticated by its WebPKI certificate, which today is almost always a classical
  signature. A post-quantum key exchange does not change that.
- The X25519 half of the hybrid group (when it is shared) and the Poly1305 key shares use passively secure
  multiplication, in which an active party chooses its error. On the X25519 leg it cannot complete a handshake
  with another secret (the server computes that secret itself and its `Finished` fails), but it tests a
  predicate of its choosing about the single-use ephemeral value, once per key share. On the Poly1305 shares
  the error used to buy a forgery (the status note above): now every party commits its shares under every other
  party's key (IT-MACs over `F_p`), and the request's tag leaves the computation only when a garbled stage
  has checked the power ladder's recurrence at a random point and every party's commitments
  (`pqtlsn_mpc::reqtag`; the stage is the Lean program `req_tag_n<n>`, theorem
  `PqTlsn.Circuit.RequestTag.reqTag_eval`). A cheater can then only abort. It costs every
  `TLS_CHACHA20_POLY1305_SHA256` request record about 129,000 AND gates with two parties (170,000 with three)
  and `130 n (n - 1) k` authenticated bits for `k` Poly1305 blocks; the tables above predate it.
- Silent OT adds a learning-parity-with-noise assumption. The statistical parameter of the authenticated
  core's triple check is 40 bits by default and configurable.
- The quorum is heavy (see the tables) and any single computing seat can stop a session. Its seats run in
  the prover's process or as separate `pqtlsn notary-daemon` processes (`pqtlsn notarize-quorum --roster`);
  the two-party notary as `pqtlsn notary-serve` (`pqtlsn notarize-2pc --notary host:port`).
- The request is encrypted inside the computation under `TLS_CHACHA20_POLY1305_SHA256`,
  `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. AES-GCM costs more gates per byte (about 330
  and 460 AND per byte for a 10 kB request, ChaCha20 about 165) but its GHASH is in the garbled circuit, so
  it adds no passively secure leg. The composition of the AES and GF(2^128) circuits into a record (counter
  blocks, the order of the GHASH products) is tested against NIST vectors, not proved.
- A notarized exchange with a valid credential, and so a notarized successful API response, has not been
  run yet.
- The proved probability that an honest ciphertext fails to decode on shares is `2^-75` for ML-KEM-768 with two
  parties (`2^-68` with three) and `2^-94` for ML-KEM-1024 (`2^-86` with three), for every public matrix. The
  rounding widths were chosen from `analysis/decode_failure.py`, which gives `2^-143` and `2^-153` for two
  parties because it treats the compression errors as independent uniform noise, as FIPS 203's own failure
  figure does; the proof bounds them in the worst case. A failure makes the session's keys disagree with the
  server's and the session fails; the key share is single-use and the security bounds hold for any decryption
  function.

## Build

```
cargo build --release
cargo run --release -p pqtlsn-cli -- probe www.google.com:443
cd lean && lake build
cd ../lean-games && lake exe cache get && lake build   # Mathlib; several GB
```

### What CI checks

[`ci`](https://github.com/emberian/pqtlsn/actions/workflows/ci.yml) runs on every push to `main`, from a
clean runner: rustfmt and clippy on both workspaces; the unit tests and the fast integration tests, each
named in the workflow (ML-KEM against the NIST vectors, TLS wire and signature algorithms, the MPC engine's units, receipts
and masked release, the seat transports over loopback and a simulated network, the CLI's units, the
on-chain crypto and extractor differentials); a two-party notarization against an offline server; every
sol-pqtlsn program built for SBF and every LiteSVM test, including in-place upgrades from the previous
request layout's build; `lake build` of `lean/`, and that re-emitted circuits are byte-identical to the
committed ones; `lean-games/` with no `sorry` and only the standard axioms; and that `docs/LAYOUTS.md` and the
explorer's layouts and fixtures are what the code prints.

Not run by CI, run by hand on our own machines before a commit lands (and so only as good as that):
the end-to-end MPC sessions (`pqtlsn-mpc`'s `two_party`, `quorum`, `asymmetric`, `suites`, `security`,
`malice`, `aes_gcm`, `kschedule`, `proved_tail`, `realistic`, `resumption` and `split_hybrid`, 1 to 7 GB and
minutes each, some with `--features fault-injection`) and `pqtlsn-transport`'s whole-session test; the
browser tests (the explorer's page tests, `seat/prove.test.mjs`, the seat in a browser tab); the
live-server tests; the cross-machine quorum; the devnet runs (`sol/DEVNET.md`); and the release builds
(`release.yml`, started by hand).

## License

MIT or Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`).
