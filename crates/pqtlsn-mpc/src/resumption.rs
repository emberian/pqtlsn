//! The resumption engine: **Ticket to Hide**'s partitioned handshake (Ryan Little, Daniel S. Roche,
//! Mayank Varia, *Ticket to Hide: Practical, Private Proofs of Provenance for TLS*, ePrint 2026/540,
//! `paperbin/2026-little-roche-varia-ticket-to-hide-tls-oracle-2026-540.txt`), in its single-server
//! form (`N = 1`), with post-quantum key exchange (`X25519MLKEM768`, `MLKEM1024`, `MLKEM768`). The
//! protocol is theirs; this module is an implementation of it on this repository's
//! garble-then-prove core ([`crate::gtp`]), with one change to their HMAC optimization (below)
//! that closes a soundness gap.
//!
//! # The protocol
//!
//! The other engines share the TLS secrets between the prover and the notary. Ticket to Hide
//! *partitions* them (paper §3.2, Fig. 2, Fig. 7):
//!
//! 1. **The notary authenticates the server itself.** It makes an ordinary TLS 1.3 connection to
//!    the server (a full handshake in the configured post-quantum group), verifies the certificate
//!    chain, `CertificateVerify` and `Finished` under its own [`FlightPolicy`], and keeps the
//!    `NewSessionTicket` and the pre-shared key `psk` it derives (RFC 8446 §4.6.1). Its bytes travel
//!    through the prover's connection, as the paper's §5.8 suggests, so that the resumption comes
//!    from the address that obtained the ticket; TLS keeps them from the prover.
//! 2. **The notary alone holds the key exchange and the PSK.** It generates the resumed
//!    connection's key share (ML-KEM, and X25519 for the hybrid) alone, decapsulates the server's
//!    answer with unmodified FIPS 203 (`ML-KEM.Decaps`, the full Fujisaki-Okamoto check), and derives
//!    the handshake secret `hs` and the main secret `ms` alone. The prover receives the ticket, its
//!    `ticket_age_add`, the binder key (`Derive-Secret(early, "res binder", "")`, from which `psk`
//!    is not computable) and the key share, and builds the resumption `ClientHello`
//!    (`pre_shared_key`, `psk_dhe_ke`).
//! 3. **The prover alone holds the transcript.** It chose the client random; it hashes
//!    `ClientHello .. ServerHello` (`h1`) and `ClientHello .. server Finished` (`h2`) itself and
//!    never shows the hellos to the notary. It sends the notary only the server's `key_share`.
//! 4. **Only the Expands that need both run jointly.** `CHTS`, `SHTS = Derive-Secret(hs, .., h1)`
//!    and `CATS`, `SATS = Derive-Secret(ms, .., h2)`: the key is the notary's, the message the
//!    prover's (paper §5.5, Fig. 3). The notary computes the HMAC chaining values
//!    `Sa(k) = f(IV, k xor ipad)`, `Sb(k) = f(IV, k xor opad)` and sends `Sa` to the prover; the
//!    prover computes the inner digest `d = f(Sa, HkdfLabel(label, h) || 1 || pad)`; one garbled
//!    SHA-256 compression `f(Sb, d || pad)` per Expand gives the traffic secret. `CHTS` and `SHTS`
//!    go to the prover alone; `CATS` stays in the computation, which derives the client write key
//!    and IV from it and encrypts the request ([`crate::session::request_stage`], shared with the
//!    other engines); `SATS xor pad` goes to the notary, with a commitment to `SATS` for both.
//! 5. The response is committed, the notary reveals its stage inputs (`Sb(hs)`, `Sb(ms)`), the
//!    prover proves every garbled stage (QuickSilver), the notary signs, and the prover derives
//!    `SATS` from the revealed `Sb(ms)` and its own `d` ([`crate::quorum`], shared).
//!
//! No key exchange runs inside the computation, so the post-quantum group costs nothing there
//! (paper §5.7, which states this but did not build it): no shared key generation, no Decode, no
//! FO-skip argument (the notary's decapsulation is the standard one).
//!
//! # A gap in the paper's HMAC optimization, and the fix used here
//!
//! As published (§5.5) and as implemented (`src/cpp/tickettohide/handshake_13.h`,
//! `compute_handshake_secrets` / `prove_handshake_secrets`, commit `a9dee1f`, archived as
//! `paperbin/2026-little-roche-varia-ticket-to-hide-code-benchmarks-branch.tar.gz`), the prover's
//! input to the joint compression is the inner digest `d` itself, and the zero-knowledge proof
//! covers only `f(Sb, d)`. Nothing ties `d` to a message of the right form. A malicious prover that
//! holds `Sa(hs)` feeds `d* = f(Sa(hs), HkdfLabel(32, "derived", SHA-256("")) || 1 || pad)` in the
//! `CHTS` slot and is handed `HMAC(hs, ..) = Derive-Secret(hs, "derived", "")`, from which
//! `ms = HKDF-Extract(derived, 0)` and every application key for any transcript follow, before it
//! commits to anything, without a server. Every gate was garbled honestly on its inputs, so the
//! proof verifies: the notary would sign a fabricated response. The paper's UC proof does not see
//! it because `F_2PC` is stated for the unoptimized circuit, whose prover input is the transcript
//! hash; the optimization enlarges the prover's input domain.
//!
//! Here the proof additionally covers, for each joint Expand, `d = f(Sa, HkdfLabel(label, h) || 1 ||
//! pad)` for the slot's fixed `label` and one committed `h` per stage ([`crate::gtp::Gtp::attest`]: the gates are
//! proved, not garbled). The garbled circuit is unchanged (one compression per Expand); the proof
//! grows by one compression per Expand, at one authenticated bit and one bit of traffic per AND gate.
//!
//! # (1) Privacy against the notary
//!
//! The notary knows `psk`, `hs`, `ms`. Every traffic secret is `Derive-Secret(hs or ms, label, h)`
//! for a transcript hash `h` of the prover's, so **the notary learns the session the moment it
//! learns `h1`**, and `h1` covers the `ClientHello` and `ServerHello`, which are plaintext on the
//! wire. Their only secret is the 32-byte client random (the server random, the key shares and the
//! ticket the notary knows or sees). Two deployments:
//!
//! * **A notary that never sees the prover-server wire** (it is not on the path, does not relay the
//!   connection, does not collude with an on-path observer or with the server): it faces 256 bits of
//!   client random under SHA-256, and privacy needs no ECH. This is the case this engine supports:
//!   it sends no ECH (there is no ECH client in this repository), and the session's own traffic is
//!   protected against everyone else by the post-quantum key exchange and `psk`.
//! * **A notary that records the wire**: without Encrypted Client Hello it reads `h1` and then the
//!   whole session. With ECH (the paper's choice, §2.4 and §3.2: the inner `ClientHello`, and so the
//!   client random, is HPKE-encrypted to the server's ECH key) privacy rests on the ECH config's
//!   HPKE KEM, and **ECH has no post-quantum KEM in deployment**: every ECH config observed for the
//!   servers probed (Cloudflare's, `cloudflare-ech.com`) is `DHKEM(X25519, HKDF-SHA256)`
//!   (RFC 9180). Against such a notary, privacy is classical: a notary that stores the wire and
//!   later breaks X25519 recovers the inner `ClientHello`, `h1`, and every key of the session,
//!   harvest-now-decrypt-later. The relay topology (a notary that forwards the prover's bytes) is
//!   this case, and this engine must not be used behind a relaying notary.
//!
//! What a deployment must ensure: the notary has no copy of the prover's connection (no relay, no
//! shared network path it can tap, no collusion with the server, which knows the client random); or,
//! once an ECH client exists here, ECH to a server whose config the notary did not supply, with
//! privacy then classical in the strength of the ECH KEM.
//!
//! # (2) What the notary holds that lets it check the prover, and which checks change
//!
//! The paper's Appendix B attack on DiStefano works because the verifier there must trust
//! transcript hashes the prover hands it. Here the notary trusts none: it holds `psk`, the root of
//! every resumed-session key, and `psk` is known only to it and to the server that authenticated
//! itself in the notary's own connection. Assumptions: HMAC-SHA-256 is a PRF in its key (the paper's
//! A.2.1 models it as a random oracle), ChaCha20-Poly1305 is an AEAD, the prover never receives `psk`
//! (only the binder key, a PRF output under `early`), and the gtp proof is sound
//! ([`crate::gtp`]: QuickSilver, `(t + 3) / 2^128`). If the notary signs, the proof verified, so
//! every bit the prover obtained during the session was the honest function of its committed inputs
//! and the notary's: `CHTS`, `SHTS` for transcript hashes of its choosing (PRF outputs under `hs` at
//! the labelled points; the attested inner digest is what forbids the `"derived"` point), the request
//! ciphertext and tag, its masked share of Poly1305's `r`. `hs` is pseudorandom to it because `psk`
//! is, **even though in the ML-KEM groups a prover that impersonates the server knows the KEM
//! secret** (it can encapsulate to the notary's key itself): in a resumption the key exchange adds
//! forward secrecy and post-quantum secrecy against third parties, and integrity against the prover
//! rests on `psk`. So `ms` and `SATS` were pseudorandom to the prover when it committed to the
//! response records, and records that open under `SATS` were made by a holder of `ms`: the server.
//!
//! The seat-side checks of the other engines change as follows.
//!
//! * **Hello binding** ([`pqtlsn_tls::flight::check_hellos`]) disappears: the notary never sees the
//!   hellos, and needs no binding because it runs the standard IND-CCA2 decapsulation (no FO skip)
//!   on whatever ciphertext the prover hands it, and no key it releases depends on the prover's
//!   honesty about the transcript. The prover checks the hellos itself (the server selected the
//!   offered identity, the group, the suite; [`pqtlsn_tls::flight::check_resumed_hellos`]); if the
//!   server falls back to a full handshake the session aborts.
//! * **Flight verification** moves. A resumption has no `Certificate` and no `CertificateVerify`; its
//!   server `Finished` authenticates the server by `psk` (RFC 8446 §2.2), and only the prover, holder
//!   of `SHTS`, can check it ([`pqtlsn_tls::flight::verify_resumed_flight`]). The certificate check
//!   happens in the notary's own ticket connection, where the notary is an ordinary client and
//!   verifies chain, `CertificateVerify` and `Finished` against its policy.
//! * **New**: the ticket is fetched inside the session and used once; the attested inner digests
//!   (above); the statement check is unchanged (request template and records, response
//!   commitment, `SATS` commitment), with the transcript fields absent.
//!
//! # (3) What a receipt from this engine attests
//!
//! The statement is a resumed one (`pqtlsn/statement` kind 3, [`crate::quorum::Part::Resumed`]):
//! its `server_key` is the chain the notary verified in **its own** full handshake with
//! `server_name`, inside the same session, moments before; it carries no transcript (no hello
//! hash, handshake hash or server handshake traffic secret: the notary never knows them, and must
//! not), and it names the notary's position, [`pqtlsn_wire::statement::NotaryPosition::OffPath`],
//! which the table makes a fact of the configuration (`ResumptionOffPath`: a seat never holds the
//! connection). With the
//! receipt's other checks ([`crate::receipt`]) it attests: an entity that could decrypt a ticket the
//! server issued to the notary, over a connection in which the server proved possession of the
//! certificate key for `server_name` (classical signature, as for every engine here), answered the
//! committed request records with the committed response records, fixed before the prover could
//! hold `SATS`. "The server" therefore means whoever holds the ticket-encryption key of the frontend
//! the notary reached: for a fleet that shares ticket keys across frontends (in the probe, Google and
//! Cloudflare frontends at other addresses of the same region accepted each other's tickets) that
//! is the fleet, which also holds the certificate key. The certificate
//! is not re-checked between the two connections (seconds apart here; RFC 8446 caps a ticket at
//! seven days). The notary does not see the resumed `ClientHello`'s SNI; the request's `Host` is in
//! the request template it checks. Like [`crate::session::Engine::Asymmetric`] (the same
//! garble-then-prove core) it is **not peek resistant**: a cheating prover can learn the keys before
//! committing and gets no receipt for it.
//!
//! # Where it works (probed 2026-12-08)
//!
//! Tickets with `psk_dhe_ke` in a post-quantum group: api.anthropic.com, api.openai.com,
//! generativelanguage.googleapis.com, www.google.com, pq.cloudflareresearch.com (pure `MLKEM1024`
//! only on Google; the Cloudflare-fronted hosts take `X25519MLKEM768`). Resumption from another
//! client address in the same region works on all five; across regions it falls back to a full
//! handshake, which is why the notary's ticket connection leaves from the prover's address.
//! generativelanguage.googleapis.com resumes only about half the time even from one address.

use crate::circuit::{const_bytes, Builder};
use crate::error::{MpcError, Result};
use crate::garble::{Handle, Output, Stage};
use crate::party::Party;
use crate::quorum::server_key_digest;
use crate::session::{stage_id, Config};
use crate::xorand::Program;
use pqtlsn_crypto::hmac_states;
use pqtlsn_crypto::kdf::hkdf_label;
use pqtlsn_crypto::mlkem::{DecapsKey, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::x25519;
use pqtlsn_tls::flight::{build_client_hello, check_hellos, verify_flight, FlightPolicy, FlightReader, PskOffer};
use pqtlsn_tls::record::{read_record, RecordKeys};
use pqtlsn_tls::wire::*;
use std::io::Write;
use std::net::TcpStream;
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

/// The prover: it garbles, proves, holds the transcript and owns the sockets.
pub const PROVER: usize = 0;
/// The notary: it evaluates, verifies, holds the PSK and the key exchange.
pub const NOTARY: usize = 1;

/// The labels of the two joint Expands of the handshake stage (`CHTS`, `SHTS`).
pub const HANDSHAKE_LABELS: [&str; 2] = ["c hs traffic", "s hs traffic"];
/// The labels of the two joint Expands of the application stage (`CATS`, `SATS`).
pub const APPLICATION_LABELS: [&str; 2] = ["c ap traffic", "s ap traffic"];

// ---------------------------------------------------------------------------------------------
// The circuits: the Lean-emitted programs of `PqTlsn.Circuit.Resumption` (`tth_outer_sha256`,
// `tth_inner_hs_sha256`, `tth_inner_ap_sha256`), each two calls of the proved `sha256_compress`.
// Their inputs are bytes with byte `i` bit `b` at `8 i + b`, as every party's input bits here.
// ---------------------------------------------------------------------------------------------

/// The native inner digest, as the prover computes it (what [`Program::TthInnerHsSha256`] and
/// [`Program::TthInnerApSha256`] compute).
#[must_use]
pub fn native_inner_digest(sa: &[u8; 32], label: &str, h: &[u8]) -> [u8; 32] {
    let mut info = hkdf_label(32, label, h);
    info.push(1);
    hmac_states::inner(&hmac_states::state_from_bytes(sa), &info)
}

/// The handshake stage (garbled): the notary's `Sb(hs)` and the prover's inner digests
/// `d_C || d_S` give `CHTS || SHTS`, to the prover alone. Keeps the prover's digest wires for
/// [`attest_stage`]. Two compressions. It depends on no public value of the session, so it is
/// garbled before the `ClientHello` ([`crate::gtp::Gtp::pregarble`]).
#[must_use]
pub fn handshake_stage(cfg: &Config) -> Stage {
    let mut b = Builder::new();
    let sb = b.inputs(NOTARY, 256);
    let d = b.inputs(PROVER, 512);
    let mut x = sb;
    x.extend_from_slice(&d);
    // `PqTlsn.Circuit.Resumption.outer_eval`: CHTS || SHTS when Sb = Sb(hs) and d is honest.
    let secrets = Program::TthOuterSha256.prog().instantiate(&mut b, &x);
    Stage {
        id: stage_id("resumption/handshake", &[&cfg.group.id().to_be_bytes(), &cfg.suite.id().to_be_bytes()]),
        circuit: b.finish(),
        carried: vec![],
        outputs: vec![Output { bits: secrets, to: vec![PROVER] }],
        keep: d,
    }
}

/// Length in bits of what [`application_stage`] keeps for the request: `CATS || key || iv`.
pub const CLIENT_KEYS_BITS: usize = 256 + 256 + 96;

/// The application stage (garbled): the notary's `Sb(ms)` and the prover's `d_C || d_S` give
/// `CATS` and `SATS`. `CATS` stays in the computation, which derives the client write key and IV
/// from it (`HKDF-Expand-Label(CATS, "key" | "iv", "", 32 | 12)`, RFC 8446 section 7.3); the
/// notary receives `SATS xor pad` (the prover's uniform `pad`), both parties
/// [`crate::quorum::sats_commitment`] of `SATS`. Keeps `CATS || key || iv`, then the prover's
/// digest wires. Outputs in the layout of [`crate::session::application_stage`] with one seat:
/// the seat's share, then the commitment.
#[must_use]
pub fn application_stage(cfg: &Config) -> Stage {
    let mut b = Builder::new();
    let sb = b.inputs(NOTARY, 256);
    let d = b.inputs(PROVER, 512);
    let pad = b.inputs(PROVER, 256);
    let mut x = sb;
    x.extend_from_slice(&d);
    let secrets = Program::TthOuterSha256.prog().instantiate(&mut b, &x);
    let (cats, sats) = (secrets[..256].to_vec(), secrets[256..].to_vec());
    // `PqTlsn.Circuit.Resumption.trafficKeys_eval`: the client write key and IV from CATS.
    let mut keep = cats.clone();
    keep.extend(Program::TrafficKeysSha256.prog().instantiate(&mut b, &cats));
    keep.extend_from_slice(&d);
    let q = b.xor_many(&sats, &pad);
    // `PqTlsn.Circuit.AppStage.satsCommit_eval`: Keccak-256("pqtlsn/sats" || SATS).
    let commitment = Program::SatsCommitKeccak256.prog().instantiate(&mut b, &sats);
    Stage {
        id: stage_id("resumption/application", &[&cfg.suite.id().to_be_bytes()]),
        circuit: b.finish(),
        carried: vec![],
        outputs: vec![Output { bits: q, to: vec![NOTARY] }, Output { bits: commitment, to: vec![PROVER, NOTARY] }],
        keep,
    }
}

/// The relation the proof adds to each joint Expand ([`crate::gtp::Gtp::attest`]; proved, never garbled): the
/// carried inner digests `d_0 || d_1` equal `inner_digest(Sa, labels[i], h)` for the prover's one
/// committed transcript hash `h`. Outputs the 512 difference bits, each asserted zero. `sa` is the
/// value the notary computed and sent, a constant of both parties' circuits.
#[must_use]
pub fn attest_stage(tag: &str, labels: [&str; 2], sa: &[u8; 32], digests: &[Handle]) -> Stage {
    assert_eq!(digests.len(), 512);
    // `PqTlsn.Circuit.Resumption.inner_eval` for the two labels of the stage.
    let program = if labels == HANDSHAKE_LABELS {
        Program::TthInnerHsSha256
    } else if labels == APPLICATION_LABELS {
        Program::TthInnerApSha256
    } else {
        panic!("no emitted relation for labels {labels:?}");
    };
    let mut b = Builder::new();
    let h = b.inputs(PROVER, 256);
    let d = b.carried(512);
    let mut x = const_bytes(sa);
    x.extend_from_slice(&h);
    let want = program.prog().instantiate(&mut b, &x);
    let diff = b.xor_many(&want, &d);
    Stage {
        id: stage_id(tag, &[sa, labels[0].as_bytes(), labels[1].as_bytes()]),
        circuit: b.finish(),
        carried: digests.to_vec(),
        outputs: vec![Output { bits: diff, to: vec![NOTARY] }],
        keep: vec![],
    }
}

// ---------------------------------------------------------------------------------------------
// The notary's ticket connection.
// ---------------------------------------------------------------------------------------------

fn tls(e: pqtlsn_tls::Error) -> MpcError {
    MpcError::Tls(e.to_string())
}

/// A carrier of one TLS connection's records: a socket, or the prover's relay of one.
pub trait RecordWire {
    /// Write raw record bytes.
    fn send(&mut self, bytes: &[u8]) -> Result<()>;
    /// Read the next record.
    fn record(&mut self) -> Result<Record>;
}

impl RecordWire for TcpStream {
    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.write_all(bytes).map_err(MpcError::io("writing to the server"))
    }

    fn record(&mut self) -> Result<Record> {
        read_record(self).map_err(tls)
    }
}

const OP_WRITE: u8 = 1;
const OP_READ: u8 = 2;
const OP_DONE: u8 = 3;

/// The prover's answers to [`OP_READ`]: records follow (one or more, each after its four-byte
/// length); or why none came.
const READ_RECORDS: u8 = 0;
const READ_ENDED: u8 = 1;
const READ_TIMED_OUT: u8 = 2;
const READ_MALFORMED: u8 = 3;
const READ_FAILED: u8 = 4;

/// At most this many records, and this many bytes past the first record, answer one [`OP_READ`]:
/// the first record and those already waiting behind it, so a flight of records costs one round
/// trip between the prover and the notary, not one each.
const READ_BATCH: usize = 32;
const READ_BATCH_BYTES: usize = 1 << 17;
/// Most relay operations one ticket connection may take (a handshake is about a dozen).
const RELAY_OPS: usize = 256;

/// The notary's end of a connection the prover relays (Ticket to Hide §5.8): the bytes leave from
/// the prover's address, so the resumption comes from the address the ticket was issued to. TLS
/// keeps them from the prover; the prover can only drop or garble them, which fails the
/// handshake.
pub struct RelayedWire<'a> {
    /// Records the prover sent ahead of this side's reads.
    pending: std::collections::VecDeque<Record>,
    pub party: &'a mut Party,
}

impl RecordWire for RelayedWire<'_> {
    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        let mut m = vec![OP_WRITE];
        m.extend_from_slice(bytes);
        self.party.net.send(PROVER, m)
    }

    fn record(&mut self) -> Result<Record> {
        if let Some(r) = self.pending.pop_front() {
            return Ok(r);
        }
        self.party.net.send(PROVER, vec![OP_READ])?;
        let r = self.party.net.recv(PROVER)?;
        match r.split_first() {
            Some((&READ_RECORDS, mut rest)) if !rest.is_empty() && rest.len() <= READ_BATCH * (4 + 5 + (1 << 14) + 256) => {
                while !rest.is_empty() {
                    let len =
                        rest.get(..4).map(|l| u32::from_be_bytes(l.try_into().unwrap()) as usize).ok_or(MpcError::Malformed("relayed records"))?;
                    let raw = rest.get(4..4 + len).ok_or(MpcError::Malformed("relayed records"))?;
                    self.pending.push_back(pqtlsn_tls::record::parse_record(raw).map_err(tls)?);
                    rest = &rest[4 + len..];
                }
                self.pending.pop_front().ok_or(MpcError::Malformed("relayed records"))
            }
            Some((&READ_ENDED, [])) => Err(MpcError::Refused("the server closed the ticket connection")),
            Some((&READ_TIMED_OUT, [])) => Err(MpcError::Refused("the server did not answer on the ticket connection in time")),
            Some((&READ_MALFORMED, [])) => Err(MpcError::Refused("the server sent a malformed record on the ticket connection")),
            Some((&READ_FAILED, [])) => Err(MpcError::Refused("the prover's ticket connection to the server failed")),
            _ => Err(MpcError::Malformed("relayed records")),
        }
    }
}

impl<'a> RelayedWire<'a> {
    /// The notary's side of the relay over `party`'s link to the prover.
    pub fn new(party: &'a mut Party) -> Self {
        Self { party, pending: std::collections::VecDeque::new() }
    }

    /// End the relay.
    pub fn close(self) -> Result<()> {
        self.party.net.send(PROVER, vec![OP_DONE])
    }
}

/// Whether a byte of the server's is waiting on `stream` now, without waiting for one.
fn waiting(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let r = stream.peek(&mut [0u8; 1]);
    let _ = stream.set_nonblocking(false);
    matches!(r, Ok(n) if n > 0)
}

/// The prover's answer to one [`OP_READ`]: the next record from `stream` and those already waiting
/// behind it ([`READ_BATCH`]), or why there was none.
fn read_batch(stream: &mut TcpStream) -> Vec<u8> {
    let why = |e: &pqtlsn_tls::Error| match e {
        pqtlsn_tls::Error::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => READ_ENDED,
        pqtlsn_tls::Error::Io(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => READ_TIMED_OUT,
        pqtlsn_tls::Error::Io(_) => READ_FAILED,
        _ => READ_MALFORMED,
    };
    let mut v = vec![READ_RECORDS];
    let mut n = 0;
    loop {
        match read_record(stream) {
            Ok(r) => {
                let r = r.encode();
                v.extend_from_slice(&(r.len() as u32).to_be_bytes());
                v.extend_from_slice(&r);
                n += 1;
            }
            // The first read's failure is the answer; a later one is the next read's.
            Err(e) if n == 0 => return vec![why(&e)],
            Err(_) => return v,
        }
        if n >= READ_BATCH || v.len() > READ_BATCH_BYTES || !waiting(stream) {
            return v;
        }
    }
}

/// The prover's half of [`RelayedWire`]: carry the notary's records to `stream` and the server's
/// back, until the notary ends the relay.
pub fn serve_relay(party: &mut Party, stream: &mut TcpStream) -> Result<()> {
    for _ in 0..RELAY_OPS {
        let m = party.net.recv(NOTARY)?;
        match m.split_first() {
            Some((&OP_WRITE, bytes)) => stream.write_all(bytes).map_err(MpcError::io("writing to the ticket connection"))?,
            Some((&OP_READ, [])) => {
                let reply = read_batch(stream);
                party.net.send(NOTARY, reply)?;
            }
            Some((&OP_DONE, [])) => return Ok(()),
            _ => return Err(MpcError::Malformed("relay operation")),
        }
    }
    Err(MpcError::Refused("the ticket connection took too many relay operations"))
}

/// A resumption ticket the notary obtained over its own full handshake, with the certificate it
/// verified there.
pub struct Ticket {
    pub server_name: String,
    pub group: NamedGroup,
    pub suite: CipherSuite,
    /// The `NewSessionTicket`'s ticket: the PSK identity.
    pub identity: Vec<u8>,
    pub age_add: u32,
    /// Seconds.
    pub lifetime: u32,
    /// When the `NewSessionTicket` was read.
    pub received: Instant,
    psk: Zeroizing<Vec<u8>>,
    /// The chain the notary verified under its [`FlightPolicy`], as sent.
    pub certificate_chain: Vec<Vec<u8>>,
    /// [`crate::quorum::server_key_digest`] of it.
    pub cert_digest: [u8; 32],
}

impl Ticket {
    /// `Early Secret = HKDF-Extract(0, psk)`.
    #[must_use]
    pub fn early_secret(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(tls13::early_secret(self.suite.hash(), &self.psk))
    }

    /// The binder key the prover needs to build the `ClientHello` ([`tls13::resumption_binder_key`]).
    #[must_use]
    pub fn binder_key(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(tls13::resumption_binder_key(self.suite.hash(), &self.early_secret()))
    }

    /// What the prover needs for the `ClientHello`.
    #[must_use]
    pub fn resumption(&self) -> Resumption {
        Resumption {
            identity: self.identity.clone(),
            age_add: self.age_add,
            age_ms: u32::try_from(self.received.elapsed().as_millis()).unwrap_or(u32::MAX),
            lifetime: self.lifetime,
            handed: Instant::now(),
            binder_key: self.binder_key(),
            certificate_chain: self.certificate_chain.clone(),
        }
    }

    /// The `psk` itself: for the clear reference engine and tests only.
    #[must_use]
    pub fn psk(&self) -> &[u8] {
        &self.psk
    }
}

/// The ticket as the prover holds it: no `psk`.
#[derive(Clone)]
pub struct Resumption {
    pub identity: Vec<u8>,
    pub age_add: u32,
    /// The ticket's age in milliseconds when the notary handed it over.
    pub age_ms: u32,
    /// The ticket's lifetime in seconds, as the server gave it (RFC 8446 section 4.6.1).
    pub lifetime: u32,
    /// When the prover received it.
    pub handed: Instant,
    pub binder_key: Zeroizing<Vec<u8>>,
    /// The chain the notary verified (public; the receipt carries it).
    pub certificate_chain: Vec<Vec<u8>>,
}

impl Resumption {
    /// The `pre_shared_key` offer at this moment: `obfuscated_ticket_age = age + ticket_age_add`;
    /// refused once the ticket is as old as its lifetime (the server would refuse it).
    pub fn offer(&self) -> Result<PskOffer> {
        let age = u64::from(self.age_ms) + u64::try_from(self.handed.elapsed().as_millis()).unwrap_or(u64::MAX / 2);
        if age >= 1000 * u64::from(self.lifetime) {
            return Err(MpcError::Refused("the ticket expired before the resumed handshake"));
        }
        Ok(PskOffer { identity: self.identity.clone(), obfuscated_age: self.age_add.wrapping_add(age as u32) })
    }

    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        encode_vec16(&mut v, &self.identity);
        v.extend_from_slice(&self.age_add.to_be_bytes());
        v.extend_from_slice(&self.age_ms.to_be_bytes());
        v.extend_from_slice(&self.lifetime.to_be_bytes());
        encode_vec8(&mut v, &self.binder_key);
        v.extend_from_slice(&(self.certificate_chain.len() as u16).to_be_bytes());
        for c in &self.certificate_chain {
            encode_vec24(&mut v, c);
        }
        v
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let bad = |_| MpcError::Malformed("resumption offer");
        let mut c = Cursor::new(b);
        let identity = c.vec16().map_err(bad)?.to_vec();
        let age_add = c.u32().map_err(bad)?;
        let age_ms = c.u32().map_err(bad)?;
        let lifetime = c.u32().map_err(bad)?;
        let binder_key = Zeroizing::new(c.vec8().map_err(bad)?.to_vec());
        let n = c.u16().map_err(bad)?;
        let mut certificate_chain = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            certificate_chain.push(c.vec24().map_err(bad)?.to_vec());
        }
        c.finish().map_err(bad)?;
        if identity.is_empty() || binder_key.len() != 32 {
            return Err(MpcError::Malformed("resumption offer"));
        }
        Ok(Self { identity, age_add, age_ms, lifetime, handed: Instant::now(), binder_key, certificate_chain })
    }
}

/// The ML-KEM (and, for the hybrid, X25519) key of one connection, held whole by one party.
pub(crate) struct ClientKey {
    dk: DecapsKey,
    x: Option<[u8; 32]>,
}

impl Drop for ClientKey {
    fn drop(&mut self) {
        if let Some(x) = self.x.as_mut() {
            x.zeroize();
        }
    }
}

impl ClientKey {
    /// A fresh key and its `key_share` bytes.
    pub(crate) fn generate(group: NamedGroup, prg: &mut Prg) -> (Self, Vec<u8>) {
        let params = if group.mlkem_rank() == 4 { ML_KEM_1024 } else { ML_KEM_768 };
        let dk = DecapsKey::generate(&params, prg);
        let mut share = dk.encapsulation_key().to_vec();
        let x = group.has_x25519().then(|| prg.seed());
        if let Some(x) = &x {
            share.extend_from_slice(&x25519::x25519_base(x));
        }
        (Self { dk, x }, share)
    }

    /// The group's shared secret from the server's `key_share` (RFC 10024 section 4.3 for the
    /// hybrid: the ML-KEM secret, then the X25519 secret, which must not be zero, RFC 7748 section
    /// 6.1). ML-KEM decapsulation is FIPS 203's, with the full re-encryption check.
    pub(crate) fn shared_secret(self, server_share: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let ct_len = self.dk.params().ct_len();
        if server_share.len() < ct_len {
            return Err(MpcError::Malformed("server key share"));
        }
        let mut ss = Zeroizing::new(self.dk.decapsulate(&server_share[..ct_len]).map_err(|_| MpcError::Malformed("ML-KEM ciphertext"))?.to_vec());
        if let Some(x) = self.x {
            let peer: [u8; 32] = server_share[ct_len..].try_into().map_err(|_| MpcError::Malformed("server X25519 share"))?;
            let mut dh = x25519::x25519(&x, &peer);
            if dh == [0u8; 32] {
                return Err(MpcError::Malformed("server X25519 share has small order"));
            }
            ss.extend_from_slice(&dh);
            dh.zeroize();
        } else if server_share.len() != ct_len {
            return Err(MpcError::Malformed("server key share"));
        }
        Ok(ss)
    }
}

/// How long the notary waits, after its request, for a `NewSessionTicket`: records read.
const TICKET_RECORDS: usize = 64;

/// The notary's ticket connection over `wire`: a full TLS 1.3 handshake in `group` and `suite`
/// as an ordinary client (the hellos it builds itself, the chain, `CertificateVerify` and server
/// `Finished` verified under `policy`), its `Finished`, then the first `NewSessionTicket`, from
/// which the PSK follows (RFC 8446 section 4.6.1); a `close_notify` ends the connection.
///
/// Live servers (Google, Cloudflare) send their tickets only once the client has sent application
/// data, or after about fifteen seconds of silence, so the notary sends one request of its own,
/// `HEAD /` with `Connection: close` for `policy.server_name`, and reads past the server's
/// application data to the ticket.
pub fn fetch_ticket(wire: &mut dyn RecordWire, group: NamedGroup, suite: CipherSuite, policy: &FlightPolicy, prg: &mut Prg) -> Result<Ticket> {
    let alg = suite.hash();
    let (key, share) = ClientKey::generate(group, prg);
    let random: [u8; 32] = prg.seed();
    let sid: [u8; 32] = prg.seed();
    let ch = build_client_hello(&policy.server_name, group, &share, &random, &sid, &policy.alpn_protocols, &[suite]).map_err(tls)?;
    let mut out = Vec::new();
    pqtlsn_tls::record::write_plain_record(&mut out, CONTENT_HANDSHAKE, &ch).map_err(tls)?;
    wire.send(&out)?;
    let mut clear = HandshakeReassembler::default();
    let sh = loop {
        let r = wire.record()?;
        match r.header.content_type {
            CONTENT_HANDSHAKE => {
                clear.push(&r.payload);
                if let Some(m) = clear.pop() {
                    break m;
                }
            }
            CONTENT_CHANGE_CIPHER_SPEC => {}
            t => return Err(crate::notarize::no_server_hello(t, &r.payload)),
        }
    };
    if clear.buffered_bytes() != 0 {
        return Err(MpcError::Malformed("plaintext handshake bytes after ServerHello"));
    }
    let binding = check_hellos(&ch, &sh, group, &share, &policy.server_name, &[suite]).map_err(tls)?;
    let ss = key.shared_secret(&binding.server_share)?;
    let hs = Zeroizing::new(tls13::handshake_secret(alg, &ss));
    let (chts, shts) = tls13::handshake_traffic_secrets(alg, &hs, &alg.hash(&binding.transcript));
    let (chts, shts) = (Zeroizing::new(chts), Zeroizing::new(shts));
    let mut reader = FlightReader::new(suite, &shts);
    let mut records = Vec::new();
    while !reader.finished() {
        let r = wire.record()?;
        reader.push_record(&r).map_err(tls)?;
        records.push(r.encode());
    }
    let verified = verify_flight(policy, suite, &shts, binding.transcript, &records).map_err(tls)?;
    let ms = Zeroizing::new(tls13::master_secret(alg, &hs));
    let (cats, sats) = tls13::application_traffic_secrets(alg, &ms, &alg.hash(&verified.transcript));
    let (cats, sats) = (Zeroizing::new(cats), Zeroizing::new(sats));
    let fin = handshake_message(HS_FINISHED, &tls13::finished_verify_data(alg, &chts, &alg.hash(&verified.transcript)));
    let mut out = Vec::new();
    pqtlsn_tls::record::write_plain_record(&mut out, CONTENT_CHANGE_CIPHER_SPEC, &[1]).map_err(tls)?;
    out.extend(RecordKeys::new(suite, &chts).seal(0, CONTENT_HANDSHAKE, &fin).map_err(tls)?.encode());
    wire.send(&out)?;
    let mut transcript = verified.transcript;
    transcript.extend_from_slice(&fin);
    let rms = Zeroizing::new(tls13::resumption_master_secret(alg, &ms, &alg.hash(&transcript)));
    let client = RecordKeys::new(suite, &cats);
    let head = format!("HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", policy.server_name);
    wire.send(&client.seal(0, CONTENT_APPLICATION_DATA, head.as_bytes()).map_err(tls)?.encode())?;
    // Records under SATS_0, up to TICKET_RECORDS, until a NewSessionTicket; application data (the
    // answer to the request) is skipped.
    let keys = RecordKeys::new(suite, &sats);
    let mut post = HandshakeReassembler::default();
    post.push(&verified.trailing_handshake);
    let mut seq = 0u64;
    let message = loop {
        if let Some(m) = post.pop() {
            break m;
        }
        if seq as usize >= TICKET_RECORDS {
            return Err(MpcError::Refused("the server sent no ticket"));
        }
        let r = wire.record()?;
        if r.header.content_type != CONTENT_APPLICATION_DATA {
            return Err(MpcError::Refused("the server sent no ticket"));
        }
        let (content, ty) = keys.open(seq, &r).map_err(tls)?;
        seq += 1;
        match ty {
            CONTENT_HANDSHAKE => post.push(&content),
            CONTENT_APPLICATION_DATA => {}
            _ => return Err(MpcError::Refused("the server sent no ticket")),
        }
    };
    if message[0] != HS_NEW_SESSION_TICKET {
        return Err(MpcError::Refused("a post-handshake message other than NewSessionTicket came first"));
    }
    let t = parse_new_session_ticket_body(parse_handshake_message(&message, HS_NEW_SESSION_TICKET).map_err(tls)?).map_err(tls)?;
    let received = Instant::now();
    let psk = Zeroizing::new(tls13::resumption_psk(alg, &rms, &t.nonce));
    let close = client.seal(1, CONTENT_ALERT, &[1, 0]).map_err(tls)?;
    wire.send(&close.encode())?;
    let digest = server_key_digest(&verified.certificate_chain).ok_or(MpcError::Refused("the leaf certificate does not parse"))?;
    Ok(Ticket {
        server_name: policy.server_name.clone(),
        group,
        suite,
        identity: t.ticket,
        age_add: t.age_add,
        lifetime: t.lifetime,
        received,
        psk,
        certificate_chain: verified.certificate_chain,
        cert_digest: digest,
    })
}

/// Authenticated bits one session of this engine consumes (no AND triples: garble-then-prove),
/// with the same margin as [`crate::session::preprocessing_budget`]: the two garbled stages, the
/// two attested relations, the request and checked tag stages ([`crate::reqtag`]), the Poly1305
/// powers and their commitments, and the proof's mask.
#[must_use]
pub fn preprocessing_budget(cfg: &Config) -> (usize, usize) {
    use crate::session::request_stage;
    use pqtlsn_tls::request::ByteClass;
    let handles: Vec<Handle> = (0..512).collect();
    let n = cfg.max_request_len + 1;
    let stages = [
        handshake_stage(cfg),
        application_stage(cfg),
        attest_stage("budget", HANDSHAKE_LABELS, &[0x5a; 32], &handles),
        attest_stage("budget", APPLICATION_LABELS, &[0x5a; 32], &handles),
        request_stage(cfg, &[0; 352], 0, &vec![0x5a; n], &vec![ByteClass::Printable; n]),
    ];
    let mut abits: usize = stages.iter().chain(&crate::reqtag::sizing_stages(2)).map(crate::gtp::abits_for).sum();
    abits += crate::quicksilver::MASK_BITS + 130 * (1 + n.div_ceil(16)) + crate::reqtag::commit_abits(2, 2 + n.div_ceil(16));
    (abits + abits / 50 + 1024, 0)
}

// ---------------------------------------------------------------------------------------------
// The protocol, one party's side ([`crate::session::SessionParty`] dispatches here under
// [`crate::session::Engine::Resumption`]).
// ---------------------------------------------------------------------------------------------

/// A deliberate deviation, for tests that show the other party refusing. Injected only with
/// [`crate::session::SessionParty::inject_resumption_cheat`], under `cfg(test)` or the
/// `fault-injection` feature.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Cheat {
    #[default]
    None,
    /// (Prover) commit to the handshake stage's attested relation a transcript hash other than
    /// the one its inner digests were computed from.
    WrongAttestedHash,
    /// (Prover) feed the `"derived"` inner digest in the `CHTS` slot, the gap of the paper's
    /// section 5.5: it receives the master secret's salt in place of `CHTS`.
    DerivedDigest,
    /// (Notary) hand the prover a wrong `Sa(hs)`.
    WrongInnerState,
}

impl PartyState {
    /// Whether this party still holds the resumed connection's key, which can decapsulate once.
    pub(crate) fn holds_key(&self) -> bool {
        self.key.is_some()
    }
}

/// One party's state in the resumption engine.
#[derive(Default)]
pub(crate) struct PartyState {
    pub(crate) cheat: Cheat,
    /// Notary: its ticket, until the handshake consumes it.
    ticket: Option<Ticket>,
    /// Notary: the resumed connection's key, until its one decapsulation.
    key: Option<ClientKey>,
    /// Notary: `(Sa(ms), Sb(ms))` until the application stage.
    ms_states: Option<Zeroizing<([u8; 32], [u8; 32])>>,
    /// Prover: what the notary handed over for the `ClientHello`.
    pub(crate) resumption: Option<Resumption>,
    /// Prover: `ClientHello || ServerHello`, then through the server `Finished`; `h1`, `h2`.
    transcript: Option<Vec<u8>>,
    h1: Option<Vec<u8>>,
    h2: Option<Vec<u8>>,
    /// Both: `CHTS || SHTS` (prover) for the flight; the chain the notary verified.
    chain: Vec<Vec<u8>>,
    /// Ids of the two stages garbled ahead.
    handshake_id: Option<[u8; 32]>,
    application_id: Option<[u8; 32]>,
}

impl crate::session::SessionParty {
    /// Make this party deviate as `cheat` says (resumption engine). For tests.
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn inject_resumption_cheat(&mut self, cheat: Cheat) {
        if let Some(st) = self.resumption.as_mut() {
            st.cheat = cheat;
        }
    }
}

fn bits_of(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)).collect()
}

fn bytes_of(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

fn state(p: &mut crate::session::SessionParty) -> Result<&mut PartyState> {
    p.resumption.as_mut().ok_or(MpcError::Protocol("not a resumption session"))
}

/// Phase "ticket": the notary's full handshake with the server over the prover's relay of
/// `stream` (a fresh connection to the server), then the offer for the `ClientHello` to the
/// prover. Returns the offer at the prover.
pub(crate) fn ticket(p: &mut crate::session::SessionParty, stream: Option<&mut TcpStream>) -> Result<Option<Resumption>> {
    let cfg = p.cfg;
    if state(p)?.ticket.is_some() || state(p)?.resumption.is_some() {
        return Err(MpcError::Protocol("a resumption session fetches one ticket"));
    }
    if p.party.me() == PROVER {
        let stream = stream.ok_or(MpcError::Protocol("the prover relays the ticket connection"))?;
        serve_relay(&mut p.party, stream)?;
        let offer = Resumption::decode(&p.party.net.recv(NOTARY)?)?;
        p.server_key = Some(server_key_digest(&offer.certificate_chain).ok_or(MpcError::Refused("the leaf certificate does not parse"))?);
        p.server_chain = Some(offer.certificate_chain.clone());
        let st = state(p)?;
        st.chain = offer.certificate_chain.clone();
        st.resumption = Some(offer.clone());
        return Ok(Some(offer));
    }
    let policy = p.policy.clone();
    let mut prg = Prg::from_os();
    let mut wire = RelayedWire::new(&mut p.party);
    let fetched = fetch_ticket(&mut wire, cfg.group, cfg.suite, &policy, &mut prg);
    // The relay is ended either way; the failure that ended the ticket is the one reported.
    let closed = wire.close();
    let t = fetched?;
    closed?;
    p.party.net.send(PROVER, t.resumption().encode())?;
    p.server_key = Some(t.cert_digest);
    p.server_chain = Some(t.certificate_chain.clone());
    let st = state(p)?;
    st.chain = t.certificate_chain.clone();
    st.ticket = Some(t);
    Ok(None)
}

/// The resumed connection's key share: generated by the notary alone, handed to the prover.
pub(crate) fn keygen(p: &mut crate::session::SessionParty) -> Result<Vec<u8>> {
    if p.key_generated {
        return Err(MpcError::Protocol("the client key share was already generated"));
    }
    let share = if p.party.me() == NOTARY {
        if state(p)?.ticket.is_none() {
            return Err(MpcError::Protocol("fetch the ticket first"));
        }
        let (key, share) = ClientKey::generate(p.cfg.group, &mut p.party.prg);
        state(p)?.key = Some(key);
        p.party.net.send(PROVER, share.clone())?;
        share
    } else {
        let share = p.party.net.recv(NOTARY)?;
        if share.len() != p.cfg.group.client_share_len() {
            return Err(MpcError::Malformed("key share"));
        }
        share
    };
    p.key_generated = true;
    Ok(share)
}

/// Garble both joint stages before the `ClientHello`: neither depends on a public value of the
/// session, so only input labels cross the network once the transcript exists. The prover then
/// waits for the notary's acknowledgement of the tables, as the full handshake's engine does
/// ([`crate::session::SessionParty::garbling_acknowledged`]), so the resumed handshake's input
/// labels never queue behind them.
pub(crate) fn garble_ahead(p: &mut crate::session::SessionParty) -> Result<()> {
    let cfg = p.cfg;
    let hs = handshake_stage(&cfg);
    let app = application_stage(&cfg);
    let g = p.gtp.as_mut().ok_or(MpcError::Protocol("the resumption engine runs on garble-then-prove"))?;
    g.pregarble(&mut p.party, &hs)?;
    g.pregarble(&mut p.party, &app)?;
    let st = state(p)?;
    st.handshake_id = Some(hs.id);
    st.application_id = Some(app.id);
    p.garbling_acknowledged()
}

fn run(
    p: &mut crate::session::SessionParty,
    id: Option<[u8; 32]>,
    build: impl FnOnce(&Config) -> Stage,
    inputs: &[u8],
) -> Result<crate::garble::StageResult> {
    let cfg = p.cfg;
    let g = p.gtp.as_mut().ok_or(MpcError::Protocol("the resumption engine runs on garble-then-prove"))?;
    match id {
        Some(id) => g.run_pregarbled(&mut p.party, &id, inputs),
        None => g.run_stage(&mut p.party, &build(&cfg), inputs),
    }
}

/// The handshake: the prover checks the hellos itself and hands the notary only the server's key
/// share; the notary decapsulates (the key is consumed first, whatever follows) and derives `hs`
/// from its `psk`; `CHTS || SHTS` from the garbled stage go to the prover alone; the proof will
/// cover the inner digests ([`attest_stage`]). The notary returns empty secrets.
pub(crate) fn handshake(p: &mut crate::session::SessionParty, hellos: Option<(&[u8], &[u8])>) -> Result<crate::session::HandshakeSecrets> {
    let cfg = p.cfg;
    let alg = cfg.suite.hash();
    if !p.key_generated {
        return Err(MpcError::Protocol("generate the client key share first"));
    }
    let me = p.party.me();
    let id = state(p)?.handshake_id.take();
    if me == NOTARY {
        let key = state(p)?.key.take().ok_or(MpcError::KeyShareConsumed)?;
        let ticket = state(p)?.ticket.take().ok_or(MpcError::Protocol("fetch the ticket first"))?;
        let server_share = p.party.net.recv(PROVER)?;
        if server_share.len() != cfg.group.server_share_len() {
            return Err(MpcError::Malformed("server key share length"));
        }
        let ss = key.shared_secret(&server_share)?;
        let hs = Zeroizing::new(tls13::psk_handshake_secret(alg, &ticket.early_secret(), &ss));
        drop(ticket);
        let (sa, sb) = hmac_states::key_states(&hs);
        let (sa, sb) = (hmac_states::state_bytes(&sa), Zeroizing::new(hmac_states::state_bytes(&sb)));
        let ms = Zeroizing::new(tls13::master_secret(alg, &hs));
        let (msa, msb) = hmac_states::key_states(&ms);
        state(p)?.ms_states = Some(Zeroizing::new((hmac_states::state_bytes(&msa), hmac_states::state_bytes(&msb))));
        let mut sent = sa;
        if state(p)?.cheat == Cheat::WrongInnerState {
            sent[0] ^= 1;
        }
        p.party.net.send(PROVER, sent.to_vec())?;
        let mut inputs = bits_of(&*sb);
        let out = run(p, id, handshake_stage, &inputs);
        inputs.zeroize();
        let out = out?;
        let attest = attest_stage("resumption/attest-handshake", HANDSHAKE_LABELS, &sa, &out.kept);
        p.gtp.as_mut().expect("checked").attest(&mut p.party, &attest, &[])?;
        return Ok(crate::session::HandshakeSecrets { client: Vec::new(), server: Vec::new() });
    }
    let (ch, sh) = hellos.ok_or(MpcError::Protocol("the prover holds the hellos"))?;
    let binding = pqtlsn_tls::flight::check_resumed_hellos(ch, sh, cfg.group, cfg.suite)
        .map_err(|_| MpcError::Refused("the server did not resume the offered ticket"))?;
    p.party.net.send(NOTARY, binding.server_share.clone())?;
    let h1 = alg.hash(&binding.transcript);
    let sa: [u8; 32] = p.party.net.recv(NOTARY)?.try_into().map_err(|_| MpcError::Malformed("Sa(hs)"))?;
    let cheat = state(p)?.cheat;
    let mut d = native_inner_digest(&sa, HANDSHAKE_LABELS[0], &h1).to_vec();
    d.extend_from_slice(&native_inner_digest(&sa, HANDSHAKE_LABELS[1], &h1));
    if cheat == Cheat::DerivedDigest {
        let mut derived = hkdf_label(32, "derived", &alg.hash(b""));
        derived.push(1);
        d[..32].copy_from_slice(&hmac_states::inner(&hmac_states::state_from_bytes(&sa), &derived));
    }
    let mut inputs = bits_of(&d);
    let out = run(p, id, handshake_stage, &inputs);
    inputs.zeroize();
    d.zeroize();
    let out = out?;
    let attest = attest_stage("resumption/attest-handshake", HANDSHAKE_LABELS, &sa, &out.kept);
    let mut committed = h1.clone();
    if cheat == Cheat::WrongAttestedHash {
        committed[0] ^= 1;
    }
    p.gtp.as_mut().expect("checked").attest(&mut p.party, &attest, &bits_of(&committed))?;
    let secrets = bytes_of(out.outputs[0].as_ref().ok_or(MpcError::Protocol("handshake secrets"))?);
    let (chts, shts) = secrets.split_at(alg.out_len());
    let hs = crate::session::HandshakeSecrets { client: chts.to_vec(), server: shts.to_vec() };
    p.handshake_secrets = Some(hs.clone());
    p.hello_hash = Some(h1.clone());
    let st = state(p)?;
    st.h1 = Some(h1);
    st.transcript = Some(binding.transcript);
    Ok(hs)
}

/// The resumed flight, verified by the prover alone (it holds `SHTS`; the notary never sees the
/// flight). The outcome carries the chain the notary verified in its ticket connection.
pub(crate) fn server_flight(p: &mut crate::session::SessionParty, records: Option<&[Vec<u8>]>) -> Result<crate::session::FlightOutcome> {
    let cfg = p.cfg;
    let alg = cfg.suite.hash();
    let digest = p.server_key.ok_or(MpcError::Protocol("fetch the ticket first"))?;
    if p.party.me() == NOTARY {
        let chain = state(p)?.chain.clone();
        return Ok(crate::session::FlightOutcome {
            hello_hash: Vec::new(),
            handshake_hash: Vec::new(),
            transcript: Vec::new(),
            server_key: digest,
            certificate_chain: chain,
        });
    }
    let shts = p.handshake_secrets.as_ref().map(|s| s.server.clone()).ok_or(MpcError::Protocol("handshake first"))?;
    let records = records.ok_or(MpcError::Protocol("the prover holds the flight"))?;
    let transcript = state(p)?.transcript.take().ok_or(MpcError::Protocol("handshake first, flight once"))?;
    let alpn = p.policy.alpn_protocols.clone();
    let flight = pqtlsn_tls::flight::verify_resumed_flight(cfg.suite, &shts, transcript, &alpn, records)
        .map_err(|_| MpcError::Refused("the resumed server flight does not verify"))?;
    let h2 = alg.hash(&flight.transcript);
    p.handshake_hash = Some(h2.clone());
    let st = state(p)?;
    st.h2 = Some(h2.clone());
    Ok(crate::session::FlightOutcome {
        hello_hash: st.h1.clone().expect("set by the handshake"),
        handshake_hash: h2,
        transcript: flight.transcript,
        server_key: digest,
        certificate_chain: st.chain.clone(),
    })
}

/// The application keys: the notary hands over `Sa(ms)`; the garbled stage keeps the client key
/// and IV, gives the notary `SATS xor pad` and both parties the commitment to `SATS`; the proof
/// will cover the inner digests. Returns the commitment.
pub(crate) fn application_keys(p: &mut crate::session::SessionParty) -> Result<[u8; 32]> {
    let me = p.party.me();
    let id = state(p)?.application_id.take();
    let (inputs, pad, sa) = if me == NOTARY {
        let states = state(p)?.ms_states.take().ok_or(MpcError::Protocol("handshake first"))?;
        p.party.net.send(PROVER, states.0.to_vec())?;
        (bits_of(&states.1), Vec::new(), states.0)
    } else {
        let h2 = state(p)?.h2.clone().ok_or(MpcError::Protocol("verify the server flight first"))?;
        let sa: [u8; 32] = p.party.net.recv(NOTARY)?.try_into().map_err(|_| MpcError::Malformed("Sa(ms)"))?;
        let mut d = native_inner_digest(&sa, APPLICATION_LABELS[0], &h2).to_vec();
        d.extend_from_slice(&native_inner_digest(&sa, APPLICATION_LABELS[1], &h2));
        let pad = p.party.prg.bytes(32);
        let mut inputs = bits_of(&d);
        inputs.extend(bits_of(&pad));
        d.zeroize();
        (inputs, pad, sa)
    };
    let out = run(p, id, application_stage, &inputs);
    let mut inputs = inputs;
    inputs.zeroize();
    let out = out?;
    let (keys, digests) = out.kept.split_at(CLIENT_KEYS_BITS);
    let attest = attest_stage("resumption/attest-application", APPLICATION_LABELS, &sa, digests);
    let h2 = if me == PROVER { bits_of(state(p)?.h2.as_ref().expect("checked")) } else { Vec::new() };
    p.gtp.as_mut().expect("checked").attest(&mut p.party, &attest, &h2)?;
    let keys = keys.to_vec();
    p.finish_application(&out, pad, keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::Bit;
    use crate::error::Check;
    use crate::party::{all_ok, local_parties, run_all, AsParty};
    use crate::session::{Engine, Mode};
    use pqtlsn_crypto::kdf::HashAlg;
    use pqtlsn_crypto::unhex;

    // RFC 8448 section 4 ("Resumed 0-RTT Handshake", psk_dhe_ke): the handshake secret, the
    // transcript hashes, and the four traffic secrets.
    const HS: &str = "005cb112fd8eb4ccc623bb88a07c64b3ede1605363fc7d0df8c7ce4ff0fb4ae6";
    const H1: &str = "f736cb34fe25e701551bee6fd24c1cc7102a7daf9405cb15d97aafe16f757d03";
    const CHTS: &str = "2faac08f851d35fea3604fcb4de82dc62c9b164a70974d0462e27f1ab278700f";
    const SHTS: &str = "fe927ae271312e8bf0275b581c54eef020450dc4ecffaa05a1a35d27518e7803";
    const MS: &str = "e2d32d4ed66dd37897a0e80c84107503ce58bf8aad4cb55a5002d77ecb890ece";
    const H2: &str = "b0aeffc46a2cfe33114e6fd7d51f9f04b1ca3c497dab08934a774a9d9ad7dbf3";
    const CATS: &str = "2abbf2b8e381d23dbebe1dd2a7d16a8bf484cb4950d23fb7fb7fa8547062d9a1";
    const SATS: &str = "cc21f1bf8feb7dd5fa505bd9c4b468a9984d554a993dc49e6d285598fb672691";

    /// Audit N26: the offer carries the ticket's lifetime across the relay and is refused once the
    /// ticket is that old; a resumption key the notary holds is a key not yet consumed.
    #[test]
    fn an_offer_carries_the_lifetime_and_an_expired_ticket_is_not_offered() {
        let r = Resumption {
            identity: vec![7; 16],
            age_add: 5,
            age_ms: 1_500,
            lifetime: 2,
            handed: Instant::now(),
            binder_key: Zeroizing::new(vec![1; 32]),
            certificate_chain: vec![vec![2; 10]],
        };
        let back = Resumption::decode(&r.encode()).unwrap();
        assert_eq!((back.lifetime, back.age_ms, back.age_add), (2, 1_500, 5));
        assert!(back.offer().is_ok(), "1.5 s into a 2 s ticket");
        let old = Resumption { age_ms: 2_000, ..back.clone() };
        assert_eq!(old.offer().err(), Some(MpcError::Refused("the ticket expired before the resumed handshake")));
        let mut st = PartyState::default();
        assert!(!st.holds_key());
        st.key = Some(ClientKey::generate(NamedGroup::MlKem768, &mut Prg::new(&[3; 32], 0)).0);
        assert!(st.holds_key());
    }

    fn cfg() -> Config {
        let mut c = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        c.engine = Engine::Resumption;
        c
    }

    fn states(k: &[u8]) -> ([u8; 32], [u8; 32]) {
        let (a, b) = hmac_states::key_states(k);
        (hmac_states::state_bytes(&a), hmac_states::state_bytes(&b))
    }

    fn digests(sa: &[u8; 32], labels: [&str; 2], h: &[u8]) -> Vec<u8> {
        let mut d = native_inner_digest(sa, labels[0], h).to_vec();
        d.extend_from_slice(&native_inner_digest(sa, labels[1], h));
        d
    }

    fn eval(stage: &Stage, inputs: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let x: Vec<bool> = inputs.iter().map(|b| *b == 1).collect();
        let w = stage.circuit.eval(&x);
        let read = |bits: &[Bit]| -> Vec<u8> { bytes_of(&bits.iter().map(|b| u8::from(crate::circuit::Circuit::read(&w, *b))).collect::<Vec<_>>()) };
        (stage.outputs.iter().map(|o| read(&o.bits)).collect(), read(&stage.keep))
    }

    /// The circuits, evaluated in the clear on RFC 8448 section 4's resumed schedule: the
    /// handshake stage gives CHTS and SHTS, the application stage CATS (and its key and IV), the
    /// masked SATS and its commitment; the attested relation is zero for the true transcript hash
    /// and nonzero for any other.
    #[test]
    fn stage_circuits_compute_the_rfc8448_resumed_secrets() {
        let c = cfg();
        let (sa, sb) = states(&unhex(HS));
        let h1 = unhex(H1);
        let d = digests(&sa, HANDSHAKE_LABELS, &h1);
        let mut x = bits_of(&sb);
        x.extend(bits_of(&d));
        let (out, keep) = eval(&handshake_stage(&c), &x);
        assert_eq!(out[0], [unhex(CHTS), unhex(SHTS)].concat());
        assert_eq!(keep, d);

        let (ma, mb) = states(&unhex(MS));
        let h2 = unhex(H2);
        let d2 = digests(&ma, APPLICATION_LABELS, &h2);
        let pad = [0x5a; 32];
        let mut x = bits_of(&mb);
        x.extend(bits_of(&d2));
        x.extend(bits_of(&pad));
        let (out, keep) = eval(&application_stage(&c), &x);
        let sats = unhex(SATS);
        assert_eq!(out[0], sats.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<_>>());
        assert_eq!(out[1], crate::quorum::sats_commitment(&sats).to_vec());
        let (key, iv) = tls13::traffic_keys(HashAlg::Sha256, &unhex(CATS), 32);
        assert_eq!(keep, [unhex(CATS), key, iv.to_vec(), d2.clone()].concat());

        // The attested relation over carried digests: zero for h1, nonzero for another hash.
        let att = attest_stage("t", HANDSHAKE_LABELS, &sa, &(0..512).collect::<Vec<Handle>>());
        let mut x = bits_of(&h1);
        x.extend(bits_of(&d));
        assert!(eval(&att, &x).0[0].iter().all(|b| *b == 0));
        let mut other = h1.clone();
        other[31] ^= 1;
        let mut x = bits_of(&other);
        x.extend(bits_of(&d));
        assert!(eval(&att, &x).0[0].iter().any(|b| *b != 0));
        println!(
            "AND gates: handshake stage {} (garbled), application stage {} (garbled), attested relation {} per stage (proved only)",
            handshake_stage(&c).circuit.ands,
            application_stage(&c).circuit.ands,
            att.circuit.ands
        );
    }

    /// A resumption's statement is kind 3: no engine byte (the kind is the engine), no transcript,
    /// the notary's position, and it parses back to [`Engine::Resumption`], which is not peek
    /// resistant.
    #[test]
    fn a_resumed_statement_is_kind_three() {
        use crate::quorum::{signed_message, Part, SignedMessage, Statement};
        use pqtlsn_wire::statement::{Kind, NotaryPosition, RESUMED_LEN};
        let st = Statement {
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix: 1,
            server_name: "notary.test".into(),
            server_key: [1; 32],
            req_commit: [2; 32],
            sats_commitment: [4; 32],
            seat_keys: [0; 32],
            request_template: [5; 32],
            context: [6; 32],
            part: Part::Resumed { position: NotaryPosition::OffPath, resp_commit: [3; 32] },
        };
        let m = signed_message(
            &[7; 32],
            1,
            1,
            Engine::Resumption,
            crate::relay::RequestBinding::Prover,
            crate::keyupdate::RequestSplit::Joint,
            &[[8; 32]],
            &st,
        );
        assert_eq!((m[17], m.len()), (Kind::Resumed as u8, RESUMED_LEN + 1 + st.server_name.len() + 32 + 32));
        let p = SignedMessage::parse(&m).unwrap();
        assert_eq!((p.engine, p.seats, &p.statement), (Engine::Resumption, 1, &st));
        for (b, e) in [(1, Some(Engine::Authenticated)), (2, Some(Engine::Asymmetric)), (3, None), (4, None)] {
            assert_eq!(Engine::from_id(b), e);
        }
    }

    struct Two {
        party: Party,
        gtp: crate::gtp::Gtp,
    }

    impl AsParty for Two {
        fn party(&mut self) -> &mut Party {
            &mut self.party
        }
    }

    fn pair() -> Vec<Two> {
        let (parties, _) = local_parties(2);
        let mut ps: Vec<Two> = parties
            .into_iter()
            .map(|mut party| {
                party.pre.delta |= u128::from(party.me() == PROVER);
                Two { party, gtp: crate::gtp::Gtp::new() }
            })
            .collect();
        all_ok(run_all(&mut ps, |p| p.party.setup_ot())).unwrap();
        ps
    }

    /// The handshake stage between two parties with the prover's inner digests `d` and its
    /// committed transcript hash `h`, attested or not; then reveal and prove. Returns what the
    /// prover received and each party's proof outcome.
    fn joint(d: &[u8], h: &[u8], attest: bool) -> (Vec<u8>, Vec<Result<bool>>) {
        let c = cfg();
        let (sa, sb) = states(&unhex(HS));
        let mut ps = pair();
        let got = all_ok(run_all(&mut ps, |p| {
            let me = p.party.me();
            let inputs = if me == PROVER { bits_of(d) } else { bits_of(&sb) };
            let out = p.gtp.run_stage(&mut p.party, &handshake_stage(&c), &inputs)?;
            if attest {
                let st = attest_stage("resumption/attest-handshake", HANDSHAKE_LABELS, &sa, &out.kept);
                p.gtp.attest(&mut p.party, &st, &if me == PROVER { bits_of(h) } else { vec![] })?;
            }
            Ok(out.outputs[0].clone().map(|b| bytes_of(&b)).unwrap_or_default())
        }))
        .unwrap();
        let proof = run_all(&mut ps, |p| {
            if p.party.me() == PROVER {
                p.gtp.prover_prove(&mut p.party)
            } else {
                p.gtp.notary_reveal_and_verify(&mut p.party, true)
            }
        });
        (got[PROVER].clone(), proof)
    }

    /// Ticket to Hide section 5.5 as published lets the prover feed any inner digest: with the
    /// `"derived"` digest in the CHTS slot it receives `Derive-Secret(hs, "derived", "")`, the
    /// master secret's salt, during the session, and the proof of the garbled stage alone accepts.
    /// With the attested relation the same prover is refused; so is one that commits a transcript
    /// hash other than the one its digests were computed from. The honest prover is accepted.
    #[test]
    fn the_derived_digest_opens_the_master_salt_and_only_the_attestation_refuses_it() {
        let (sa, _) = states(&unhex(HS));
        let h1 = unhex(H1);
        let honest = digests(&sa, HANDSHAKE_LABELS, &h1);
        let mut derived = pqtlsn_crypto::kdf::hkdf_label(32, "derived", &HashAlg::Sha256.hash(b""));
        derived.push(1);
        let d_star = hmac_states::inner(&hmac_states::state_from_bytes(&sa), &derived);
        let mut cheat = d_star.to_vec();
        cheat.extend_from_slice(&honest[32..]);
        let salt = tls13::handshake_derived(HashAlg::Sha256, &unhex(HS));

        // The gap: no attestation, the prover reads the salt and the proof verifies.
        let (got, proof) = joint(&cheat, &h1, false);
        assert_eq!(&got[..32], salt.as_slice());
        assert!(proof.iter().all(|r| matches!(r, Ok(true))), "{proof:?}");
        // The fix: the same prover with the attestation is refused at the proof.
        let (got, proof) = joint(&cheat, &h1, true);
        assert_eq!(&got[..32], salt.as_slice());
        assert!(matches!(proof[NOTARY], Err(MpcError::Cheat { check: Check::Proof, .. })), "{:?}", proof[NOTARY]);
        // Honest digests, another committed hash: refused.
        let mut other = h1.clone();
        other[0] ^= 0x80;
        let (_, proof) = joint(&honest, &other, true);
        assert!(matches!(proof[NOTARY], Err(MpcError::Cheat { check: Check::Proof, .. })), "{:?}", proof[NOTARY]);
        // Honest: CHTS and SHTS of RFC 8448, accepted.
        let (got, proof) = joint(&honest, &h1, true);
        assert_eq!(got, [unhex(CHTS), unhex(SHTS)].concat());
        assert!(proof.iter().all(|r| matches!(r, Ok(true))), "{proof:?}");
    }
}
