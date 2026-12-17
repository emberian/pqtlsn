//! The notarization statement, the seats' ML-DSA-87 signatures, and the release rule for the server's
//! application traffic secret.
//!
//! After the handshake nobody can read the server's application data: `SATS_0` exists only as the
//! prover's one-time pad and a Shamir `(t, N)` sharing of the padded secret among the notary
//! seats, each of which has published a commitment to its share. `CATS_0`, the client's first
//! application traffic secret, is held the same way (its own pad and its own sharing) and released
//! with it: until then nobody can seal a request record outside the computation, and afterwards
//! the prover can open its request records to a relying party against the statement's
//! `cats_commit`. The prover must first fix what
//! it is asking the notaries to attest (a [`Statement`]: the server name, the group and suite,
//! the hello and handshake transcript hashes, SHTS, the server certificate, the request records
//! it sent and the response *ciphertext* records it received) and collect at least `t`
//! signatures on that statement. A seat signs a statement only if it equals the one the seat
//! builds from its own view of the session ([`SessionParty::own_statement`]). Only a certificate of `t` signatures makes a seat release its share, once.
//! A prover that dislikes the response it has not yet read cannot ask again: the same session
//! will not sign a second statement, and a new session is a new handshake with new keys.
//!
//! Released shares are checked against their commitments. A seat that committed to a wrong share
//! in the first place is corrected by Gao's Reed-Solomon decoder as long as
//! `2 * wrong <= released - t`.
//!
//! Every seat of the quorum computes with the prover: there are no seats that only check, hold a
//! share and sign, since all computing seats together hold every share anyway. So the
//! computation needs every seat ([`crate::mesh`]: a seat that is down stops the session before the
//! `ClientHello`), and a seat of the set that did not take part holds no share of the session
//! and has nothing to release; at most five parties compute (the prover and
//! [`crate::session::MAX_SEATS`] seats).

use crate::error::{Check, MpcError, Result};
use crate::keyupdate::RequestSplit;
use crate::party::{commitment, Fault};
use crate::relay::RequestBinding;
use crate::session::{Engine, SessionParty};
use crate::shamir;
use pqtlsn_crypto::ct::ct_eq;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_wire::statement::{self as wire, Kind, NotaryPosition, MLDSA_CONTEXT, STATEMENT_TIME_SKEW};
use pqtlsn_wire::table;
use pqtlsn_wire::Keccak;
use zeroize::Zeroize;

/// Domain of [`sats_commitment`].
pub const SATS_COMMITMENT_DOMAIN: &[u8] = pqtlsn_wire::digest::SATS_DOMAIN;

/// `Keccak-256("pqtlsn/sats" || SATS_0)` ([`pqtlsn_wire::digest::sats_commitment`], `0x01`
/// padding): the commitment to `server_application_traffic_secret_0` that the application stage
/// outputs to every party and the statement carries, so a disclosed secret is bound by the seats'
/// signatures and a verifier never has to search for a key under which the records happen to
/// open (neither TLS 1.3 AEAD is key-committing). One Keccak-f in the
/// computation (38,400 AND gates; the Lean-emitted stage programs, `appStage_eval`,
/// `app384_eval`, `a1_eval`, `satsCommit_eval`). It hides a uniform 256- or 384-bit secret in the
/// random-oracle model.
#[must_use]
pub fn sats_commitment(sats: &[u8]) -> [u8; 32] {
    pqtlsn_wire::digest::sats_commitment(&pqtlsn_crypto::keccak::Keccak256, sats)
}

/// `Keccak-256("pqtlsn/cats" || CATS_0)` ([`pqtlsn_wire::digest::cats_commitment`]): the
/// commitment to `client_application_traffic_secret_0`, which the application stage outputs to
/// every party beside [`sats_commitment`] (the Lean-emitted stage programs `appStage_eval`,
/// `app384_eval`, and `catsCommit_eval` for the resumption engine) and the statement carries. A
/// disclosed `CATS_0` that opens it opens every request record: those under `CATS_0`, and after a
/// client `KeyUpdate` those under `CATS_1`, which `CATS_0` determines.
#[must_use]
pub fn cats_commitment(cats: &[u8]) -> [u8; 32] {
    pqtlsn_wire::digest::cats_commitment(&pqtlsn_crypto::keccak::Keccak256, cats)
}

/// The two commitments an application stage outputs to every party.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretCommitments {
    /// [`sats_commitment`] of `server_application_traffic_secret_0`.
    pub sats: [u8; 32],
    /// [`cats_commitment`] of `client_application_traffic_secret_0`.
    pub cats: [u8; 32],
}

/// A seat's commitment to its two release shares (of `SATS_0 xor pad` and of
/// `CATS_0 xor pad_c`) under `salt`, which it broadcasts after the application stage and opens
/// when it releases; [`pqtlsn_wire::digest::share_root`] of every seat's is in the statement.
#[must_use]
pub fn share_commitment(sid: &[u8; 32], seat: usize, sats_share: &[u8], cats_share: &[u8], salt: &[u8; 32]) -> [u8; 32] {
    commitment(b"release-shares", sid, seat, &[sats_share, cats_share].concat(), salt)
}

/// `Keccak-256("pqtlsn/pad" || pad || salt)` ([`pqtlsn_wire::digest::pad_commitment`]): under
/// deferred release, the commitment to the prover's pad on `SATS_0`, which the application
/// stage outputs to every party (`PqTlsn.Circuit.Release.padCommit_eval`) and the statement
/// carries. The prover hands the pad and the salt to the application with its response
/// commitment ([`crate::release::DeferredProver::commit`]), which refuses them unless they open it.
#[must_use]
pub fn pad_commitment(pad: &[u8], salt: &[u8; 32]) -> [u8; 32] {
    pqtlsn_wire::digest::pad_commitment(&pqtlsn_crypto::keccak::Keccak256, pad, salt)
}

/// [`pqtlsn_wire::digest::seat_keys`] of `SHA3-256` of each key in `keys` (the seats' ML-DSA-87
/// verification keys, by seat index): what a seat writes from its own roster and a receipt's
/// carried keys must hash to (sol-review-2 G2).
#[must_use]
pub fn seat_keys_digest(keys: &[Vec<u8>]) -> [u8; 32] {
    let digests: Vec<[u8; 32]> = keys.iter().map(|k| pqtlsn_crypto::keccak::sha3_256(k)).collect();
    pqtlsn_wire::digest::seat_keys(&Keccak256, &digests)
}

/// What the notary seats attest ([`pqtlsn_wire::statement`], `pqtlsn/statement` v1, with the
/// preimages of its digests). Every field is a value each seat computed itself.
///
/// The transcript values of a shared handshake are what a later proof about record contents
/// needs (the fields a zkTLS session notary signs over a record: server name, both transcript
/// hashes, SHTS, the record's sequence number and the record): a proof that some handshake
/// secret derives `SHTS` under `hello_hash` and, through the master secret and
/// `handshake_hash`, the key and nonce under which a committed record opens. Nothing in this
/// repository proves such a statement; the receipt only carries what one would start from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub group: NamedGroup,
    pub suite: CipherSuite,
    /// Unix time proposed by the prover; each signing seat checked it is within
    /// [`STATEMENT_TIME_SKEW`] of its own clock.
    pub time_unix: u64,
    /// The DNS name the seat checked the `ClientHello`'s SNI and the certificate against.
    pub server_name: String,
    /// [`server_key_digest`] of the chain each seat verified itself: SHA-256 of the leaf
    /// certificate's SubjectPublicKeyInfo, the key a consumer pins together with the name
    /// ([`pqtlsn_wire::digest::server_id`]).
    pub server_key: [u8; 32],
    /// [`request_commitment`] of the request records the session produced.
    pub req_commit: [u8; 32],
    /// [`sats_commitment`] of the server secret the seats release.
    pub sats_commitment: [u8; 32],
    /// [`cats_commitment`] of the client secret the seats release.
    pub cats_commitment: [u8; 32],
    /// [`seat_keys_digest`] of every seat's ML-DSA-87 key, by seat index, as the session's roster
    /// holds them.
    pub seat_keys: [u8; 32],
    /// [`pqtlsn_tls::request::template_digest`] of the request as every seat checked it: the
    /// public bytes, and where the private bytes are with their class. All zero if the session
    /// sent no request. The receipt carries the template (`crate::receipt::Receipt::request_template`),
    /// so a verifier sees exactly what was asked.
    pub request_template: [u8; 32],
    /// The application context ([`crate::session::Config::context`]): opaque bytes every party
    /// held before key generation, which the session signs and never interprets.
    pub context: [u8; 32],
    /// What the statement's kind adds.
    pub part: Part,
}

/// The part of a [`Statement`] its kind decides ([`pqtlsn_wire::statement::Kind`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    /// Kinds 1 and 2: every seat computed the handshake with the prover.
    Shared {
        /// `Hash(ClientHello || ServerHello)` under the suite's hash.
        hello_hash: Vec<u8>,
        /// `Hash(ClientHello .. server Finished)`.
        handshake_hash: Vec<u8>,
        /// `server_handshake_traffic_secret`, opened to every party during the handshake. It
        /// keys only the server's handshake flight; the application secrets need the master
        /// secret.
        server_handshake_traffic_secret: Vec<u8>,
        /// When the seats release, with the commitment that names: the [`response_commitment`]
        /// of the response records each seat holds, fixed before anyone can decrypt them
        /// (relayed), or the [`pad_commitment`] of the prover's pad and salt, output by the
        /// application stage (deferred: the response commitment is the application's), or the
        /// commitment to the seat's masked secret (sealed: the prover never posts its pad).
        release: wire::Release,
    },
    /// Kind 3, a partitioned resumption ([`crate::resumption`]): the seat never holds the
    /// notarized connection's transcript, and attests where it stood instead.
    Resumed {
        position: NotaryPosition,
        /// [`response_commitment`] of the response records the seat holds.
        resp_commit: [u8; 32],
    },
}

impl Statement {
    /// The statement's kind.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match &self.part {
            Part::Shared { release: wire::Release::Relayed { .. }, .. } => Kind::SharedRelayed,
            Part::Shared { release: wire::Release::Deferred { .. }, .. } => Kind::SharedDeferred,
            Part::Shared { release: wire::Release::Sealed { .. }, .. } => Kind::SharedSealed,
            Part::Resumed { .. } => Kind::Resumed,
        }
    }

    /// The response commitment the statement names: kinds 1 and 3.
    #[must_use]
    pub const fn resp_commit(&self) -> Option<[u8; 32]> {
        match &self.part {
            Part::Shared { release: wire::Release::Relayed { resp_commit }, .. } | Part::Resumed { resp_commit, .. } => Some(*resp_commit),
            Part::Shared { .. } => None,
        }
    }

    /// The pad commitment the statement names: kind 2.
    #[must_use]
    pub const fn pad_commit(&self) -> Option<[u8; 32]> {
        match &self.part {
            Part::Shared { release: wire::Release::Deferred { pad_commit }, .. } => Some(*pad_commit),
            _ => None,
        }
    }

    /// The masked-secret commitment the statement names: kind 4.
    #[must_use]
    pub const fn masked_commit(&self) -> Option<[u8; 32]> {
        match &self.part {
            Part::Shared { release: wire::Release::Sealed { masked_commit }, .. } => Some(*masked_commit),
            _ => None,
        }
    }
}

/// The commitment over one direction's records ([`pqtlsn_wire::records`]): a Merkle tree of
/// each record's header-and-tag and its 64-byte ciphertext chunks, so a verifier can stream
/// it from record 0. `None` if a record is not a protected TLS 1.3 record.
#[must_use]
pub fn records_commitment(domain: &[u8], sid: &[u8; 32], records: &[Vec<u8>]) -> Option<[u8; 32]> {
    pqtlsn_wire::records::commitment(&Keccak256, domain, sid, records.iter().map(Vec::as_slice)).ok()
}

/// [`records_commitment`] of the request records.
#[must_use]
pub fn request_commitment(sid: &[u8; 32], records: &[Vec<u8>]) -> Option<[u8; 32]> {
    records_commitment(pqtlsn_wire::records::REQUEST_DOMAIN, sid, records)
}

/// [`records_commitment`] of the response records.
#[must_use]
pub fn response_commitment(sid: &[u8; 32], records: &[Vec<u8>]) -> Option<[u8; 32]> {
    records_commitment(pqtlsn_wire::records::RESPONSE_DOMAIN, sid, records)
}

/// [`response_commitment`] and each record's [`record_root`], hashing every record once.
#[must_use]
pub fn response_commitment_and_roots(sid: &[u8; 32], records: &[Vec<u8>]) -> Option<([u8; 32], Vec<[u8; 32]>)> {
    let mut roots = Vec::with_capacity(records.len());
    let c =
        pqtlsn_wire::records::commitment_and_roots(&Keccak256, pqtlsn_wire::records::RESPONSE_DOMAIN, sid, records.iter().map(Vec::as_slice), |r| {
            roots.push(r);
        })
        .ok()?;
    Some((c, roots))
}

/// Under deferred release, the response commitment an application fixes and
/// [`crate::receipt::Receipt::verify_committed`] compares: `Keccak-256` of the records as the wire
/// carried them, concatenated (`pqtlsn_wire::records::buffer_commitment`). `None` unless the
/// records tile their concatenation as application-data records.
#[must_use]
pub fn deferred_response_commitment(records: &[Vec<u8>]) -> Option<[u8; 32]> {
    pqtlsn_wire::records::tile(&records.concat())?;
    Some(pqtlsn_wire::records::buffer_commitment(&Keccak256, &records.iter().map(Vec::as_slice).collect::<Vec<_>>()))
}

/// The root of record `i`'s own tree (`pqtlsn_wire::records::record_root`). `None` if it is not
/// a protected TLS 1.3 record (`0x17 0x03 0x03`).
#[must_use]
pub fn record_root(i: u32, record: &[u8]) -> Option<[u8; 32]> {
    pqtlsn_wire::records::record_root(&Keccak256, i, record).ok()
}

/// The first byte of a deferred session's endorsement frame, seat to prover: the application's
/// endorsement follows ([`crate::release::SeatHold::endorse`]).
const ENDORSED: u8 = 0;
/// The first byte of a deferred session's endorsement frame that refuses instead: a verdict block
/// follows ([`crate::remote::refusal_block`]), and the session ends with no endorsement.
const REFUSED: u8 = 1;

/// Records framed for a relay: each a four-byte big-endian length, then the record.
#[must_use]
pub fn frame_records(records: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::with_capacity(records.iter().map(|r| 4 + r.len()).sum());
    for r in records {
        v.extend_from_slice(&u32::try_from(r.len()).expect("a record is short").to_be_bytes());
        v.extend_from_slice(r);
    }
    v
}

/// The inverse of [`frame_records`]; `None` unless the bytes are exactly a framing.
#[must_use]
pub fn unframe_records(mut b: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let len = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
        out.push(b.get(4..4 + len)?.to_vec());
        b = &b[4 + len..];
    }
    Some(out)
}

/// SHA-256 of the leaf certificate's SubjectPublicKeyInfo: the server key a seat attests
/// ([`Statement::server_key`]). `None` if the chain is empty or its leaf does not parse.
#[must_use]
pub fn server_key_digest(chain: &[Vec<u8>]) -> Option<[u8; 32]> {
    pqtlsn_tls::webpki::leaf_spki_sha256(chain.first()?)
}

/// The bytes the seats sign of a [`signed_message`]: the statement at its head, as long as its
/// kind says ([`pqtlsn_wire::statement::head_of`]). ML-DSA-87 signs them under
/// [`MLDSA_CONTEXT`]. `None` if the head names no kind or the message is shorter.
#[must_use]
pub fn signed_part(message: &[u8]) -> Option<&[u8]> {
    wire::head_of(message)
}

/// `Keccak-256` of the statement at the head of `message` ([`signed_part`]): what an application
/// that stores or releases for a statement names it by.
#[must_use]
pub fn statement_digest(message: &[u8]) -> Option<[u8; 32]> {
    signed_part(message).map(|h| Keccak256.hash(h))
}

/// The byte string a seat signs and the receipt carries: the statement
/// ([`pqtlsn_wire::statement`]), every value fixed-width with the variable ones present as
/// digests (`server_id`, `transcript_id`, `share_root`), then their preimage:
///
/// * kinds 1 and 2: `len (1) || server_name || hello_hash || handshake_hash || SHTS || server_key
///   (32) || N x share commitment (32)`;
/// * kind 3: `len (1) || server_name || server_key (32) || share commitment (32)`.
///
/// [`SignedMessage::parse`] checks the tail against the digests, so the seats sign only the
/// statement ([`signed_part`]) and one format serves an application that reads only the
/// statement and verifiers that read the tail. A shared statement names the engine
/// ([`Engine::id`]), the seat holding the server connection or none ([`RequestBinding::byte`]),
/// the request split and the quorum shape; each seat writes them from its own configuration.
/// They do not give the same guarantees (see [`crate::session::Engine`] and [`RequestBinding`]): a
/// verifier that needs peek resistance reads them with [`SignedMessage::parse`] and refuses
/// [`Engine::Asymmetric`], and one that will not trust a single seat for what the server received
/// refuses [`RequestBinding::Seat`]. A resumed statement names none of them: its kind is its
/// engine, and it has one seat, a joint request and the prover's connection.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn signed_message(
    sid: &[u8; 32],
    seats: usize,
    threshold: usize,
    engine: Engine,
    binding: RequestBinding,
    split: RequestSplit,
    share_commitments: &[[u8; 32]],
    statement: &Statement,
) -> Vec<u8> {
    let h = Keccak256;
    let st = statement;
    let core = wire::Core {
        sid: *sid,
        context: st.context,
        time_unix: st.time_unix,
        group: st.group.id(),
        suite: st.suite.id(),
        server_id: pqtlsn_wire::digest::server_id(&h, st.server_name.as_bytes(), &st.server_key).expect("a DNS name is at most 253 bytes"),
        template: st.request_template,
        req_commit: st.req_commit,
        sats_commit: st.sats_commitment,
        cats_commit: st.cats_commitment,
        seat_keys: st.seat_keys,
        share_root: pqtlsn_wire::digest::share_root(&h, share_commitments),
    };
    let head = match &st.part {
        Part::Shared { hello_hash, handshake_hash, server_handshake_traffic_secret, release } => wire::Statement::Shared(wire::Shared {
            core,
            engine: engine.id(),
            binding: binding.byte(),
            split: split.id(),
            seats: u8::try_from(seats).expect("at most four seats"),
            threshold: u8::try_from(threshold).expect("at most four seats"),
            transcript_id: pqtlsn_wire::digest::transcript_id(&h, hello_hash, handshake_hash, server_handshake_traffic_secret)
                .expect("the three transcript values have the suite's hash length"),
            release: *release,
        }),
        Part::Resumed { position, resp_commit } => {
            debug_assert!(engine == Engine::Resumption && seats == 1 && binding == RequestBinding::Prover && split == RequestSplit::Joint);
            wire::Statement::Resumed(wire::Resumed { core, position: *position, resp_commit: *resp_commit })
        }
    };
    let transcript = match &st.part {
        Part::Shared { hello_hash, handshake_hash, server_handshake_traffic_secret, .. } => {
            Some(pqtlsn_wire::signed::Transcript { hello_hash, handshake_hash, shts: server_handshake_traffic_secret })
        }
        Part::Resumed { .. } => None,
    };
    pqtlsn_wire::signed::encode(&head, st.server_name.as_bytes(), &st.server_key, transcript, share_commitments)
}

/// A [`signed_message`], parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedMessage {
    pub sid: [u8; 32],
    pub seats: usize,
    pub threshold: usize,
    /// The engine, written by each seat from its own configuration (a resumed statement's kind).
    pub engine: Engine,
    /// Who saw the request records reach the server.
    pub request_binding: RequestBinding,
    /// Where the request bytes were encrypted ([`crate::keyupdate`]).
    pub request_split: RequestSplit,
    pub share_commitments: Vec<[u8; 32]>,
    pub statement: Statement,
}

impl SignedMessage {
    /// Parse exactly the bytes [`signed_message`] produces: a statement
    /// [`pqtlsn_wire::statement::Statement::from_bytes`] accepts, and a tail whose digests are
    /// the ones the statement carries.
    pub fn parse(m: &[u8]) -> Result<Self> {
        use pqtlsn_wire::signed::{Signed, SignedError};
        let p = Signed::parse(&Keccak256, m).map_err(|e| match e {
            SignedError::Statement(_) => MpcError::Malformed("signed statement"),
            SignedError::Suite => MpcError::Malformed("statement suite"),
            SignedError::Length => MpcError::Malformed("signed message"),
            SignedError::Digest => MpcError::Malformed("the signed statement's digests do not match the values carried"),
        })?;
        let w = p.statement;
        let c = *w.core();
        let group = NamedGroup::from_id(c.group).ok_or(MpcError::Malformed("statement group"))?;
        let suite = CipherSuite::from_id(c.suite).ok_or(MpcError::Malformed("statement suite"))?;
        let (engine, seats, threshold, request_binding, request_split) = match &w {
            wire::Statement::Shared(s) => {
                let seats = usize::from(s.seats);
                (
                    Engine::from_id(s.engine).ok_or(MpcError::Malformed("signed engine"))?,
                    seats,
                    usize::from(s.threshold),
                    RequestBinding::from_byte(s.binding, seats).ok_or(MpcError::Malformed("signed request binding"))?,
                    RequestSplit::from_id(s.split).ok_or(MpcError::Malformed("signed request split"))?,
                )
            }
            wire::Statement::Resumed(_) => (Engine::Resumption, 1, 1, RequestBinding::Prover, RequestSplit::Joint),
        };
        let server_name = String::from_utf8(p.server_name.to_vec()).map_err(|_| MpcError::Malformed("statement server name"))?;
        let part = match (w, p.transcript) {
            (wire::Statement::Shared(s), Some(t)) => Part::Shared {
                hello_hash: t.hello_hash.to_vec(),
                handshake_hash: t.handshake_hash.to_vec(),
                server_handshake_traffic_secret: t.shts.to_vec(),
                release: s.release,
            },
            (wire::Statement::Resumed(r), None) => Part::Resumed { position: r.position, resp_commit: r.resp_commit },
            _ => return Err(MpcError::Malformed("signed message")),
        };
        let statement = Statement {
            group,
            suite,
            time_unix: c.time_unix,
            server_name,
            server_key: p.server_key,
            req_commit: c.req_commit,
            sats_commitment: c.sats_commit,
            cats_commitment: c.cats_commit,
            seat_keys: c.seat_keys,
            request_template: c.template,
            context: c.context,
            part,
        };
        let parsed =
            Self { sid: c.sid, seats, threshold, engine, request_binding, request_split, share_commitments: p.shares().collect(), statement };
        debug_assert_eq!(parsed.to_bytes(), m);
        Ok(parsed)
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        signed_message(
            &self.sid,
            self.seats,
            self.threshold,
            self.engine,
            self.request_binding,
            self.request_split,
            &self.share_commitments,
            &self.statement,
        )
    }
}

/// One seat's signature on the signed message ([`pqtlsn_wire::receipt::SeatSignature`]): an
/// ML-DSA-87 signature on [`signed_part`] under [`MLDSA_CONTEXT`].
pub use pqtlsn_wire::receipt::SeatSignature;

/// Number of distinct seats with a valid ML-DSA-87 signature on `message`'s signed part.
#[must_use]
pub fn count_valid_signatures(seat_keys: &[Vec<u8>], message: &[u8], receipts: &[SeatSignature]) -> usize {
    let Some(signed) = signed_part(message) else { return 0 };
    let mut seen = vec![false; seat_keys.len()];
    for r in receipts {
        if r.seat < seat_keys.len() && !seen[r.seat] && mldsa::verify(&seat_keys[r.seat], signed, MLDSA_CONTEXT, &r.signature) {
            seen[r.seat] = true;
        }
    }
    seen.iter().filter(|s| **s).count()
}

fn encode_signatures(receipts: &[SeatSignature]) -> Vec<u8> {
    let mut v = Vec::with_capacity(receipts.len() * (2 + mldsa::SIG_LEN));
    for r in receipts {
        v.extend_from_slice(&(r.seat as u16).to_be_bytes());
        v.extend_from_slice(&r.signature);
    }
    v
}

fn decode_signatures(b: &[u8]) -> Result<Vec<SeatSignature>> {
    let item = 2 + mldsa::SIG_LEN;
    if !b.len().is_multiple_of(item) {
        return Err(MpcError::Malformed("quorum certificate"));
    }
    Ok(b.chunks_exact(item).map(|c| SeatSignature { seat: usize::from(u16::from_be_bytes([c[0], c[1]])), signature: c[2..].to_vec() }).collect())
}

/// The prover's result of a successful release.
#[derive(Clone, Debug)]
pub struct Release {
    /// `server_application_traffic_secret_0`.
    pub server_application_traffic_secret: Vec<u8>,
    /// `client_application_traffic_secret_0`: every request record opens under it (or, after a
    /// client `KeyUpdate`, under the next secret it determines).
    pub client_application_traffic_secret: Vec<u8>,
    /// The quorum certificate: at least `t` seat signatures.
    pub signatures: Vec<SeatSignature>,
    /// The exact bytes the seats sign (see [`signed_message`]).
    pub signed_message: Vec<u8>,
    /// Seats whose released share failed its commitment and was discarded.
    pub rejected_seats: Vec<usize>,
    /// Seats whose share matched its commitment but was wrong; corrected by Reed-Solomon decoding.
    pub corrected_seats: Vec<usize>,
}

/// What one party did in the release protocol.
#[derive(Debug)]
pub enum ReleaseOutcome {
    Prover(Release),
    /// The prover did not obtain the secret; the session is intact and may try again.
    NotReleased(&'static str),
    Seat {
        signed: bool,
        released: bool,
    },
}

impl SessionParty {
    /// The statement this party would sign at `time_unix`: every other field from its own view of
    /// the session. `None` before it verified a server flight and committed to a response, and
    /// `None` unless the chain it verified is valid under its policy at `time_unix` itself: the
    /// time a seat signs is a time it validated the certificate at, whenever the handshake ran.
    #[must_use]
    pub fn own_statement(&self, time_unix: u64) -> Option<Statement> {
        let chain = self.server_chain.as_deref()?;
        if server_key_digest(chain)? != self.server_key?
            || pqtlsn_tls::webpki::verify_chain(&self.policy.server_name, chain, time_unix, self.policy.p256_ca_policy, &self.policy.roots).is_err()
        {
            return None;
        }
        let part = if self.cfg.engine == Engine::Resumption {
            // A seat never holds the notarized connection's transcript (`crate::resumption`, item
            // 3); the server key is from its own ticket connection, which the prover relayed. The
            // position it signs is its configuration's: no seat holds the connection
            // (`ResumptionOffPath`, refused at the hello and by `Config::check`), so no party has
            // a relay of it; a party that has one signs no resumed statement.
            if self.cfg.wire_seat.is_some() || self.wire_log.is_some() {
                return None;
            }
            Part::Resumed { position: NotaryPosition::OffPath, resp_commit: self.resp_commit? }
        } else {
            Part::Shared {
                hello_hash: self.hello_hash.clone()?,
                handshake_hash: self.handshake_hash.clone()?,
                server_handshake_traffic_secret: self.handshake_secrets.as_ref()?.server.clone(),
                release: match self.cfg.release {
                    table::Release::Relayed => wire::Release::Relayed { resp_commit: self.resp_commit? },
                    // The response is the application's to commit; the seat has seen it end.
                    table::Release::Deferred => self.resp_commit.and(self.pad_commitment).map(|pad_commit| wire::Release::Deferred { pad_commit })?,
                    table::Release::Sealed => {
                        self.resp_commit.and(self.masked_commitment).map(|masked_commit| wire::Release::Sealed { masked_commit })?
                    }
                },
            }
        };
        Some(Statement {
            group: self.cfg.group,
            suite: self.cfg.suite,
            time_unix,
            server_name: self.policy.server_name.clone(),
            server_key: self.server_key?,
            req_commit: self.request_commit()?,
            sats_commitment: self.sats_commitment?,
            cats_commitment: self.cats_commitment?,
            seat_keys: seat_keys_digest(&self.roster[1..]),
            request_template: self.request_template.unwrap_or_default(),
            context: self.cfg.context,
            part,
        })
    }

    /// The commitment to this party's request records ([`request_commitment`]).
    pub(crate) fn request_commit(&self) -> Option<[u8; 32]> {
        request_commitment(&self.party.sid, &self.request_records)
    }

    /// Seat, deferred release, once the application holds the commitment for the statement
    /// `message` ([`crate::release::SeatHold::committed`]): this seat's release of its share
    /// ([`crate::release::SeatHold::release`]), its `SATS_0 xor pad`, the whole of it (one seat,
    /// `Config::check`).
    fn deferred_release(&mut self, message: &[u8]) -> Result<()> {
        let mut masked = self.sats_share.as_ref().ok_or(MpcError::Protocol("no secret to release"))?.0.clone();
        if self.party.fault == Fault::WrongShareRelease {
            masked[0] ^= 1;
        }
        let hold = self.hold.as_mut().ok_or(MpcError::Refused(crate::release::NOT_SERVED.why))?;
        hold.release(message, &masked)?;
        self.released = true;
        Ok(())
    }

    /// The commit-then-release protocol. Four rounds between the prover and each seat (five under
    /// deferred release: the seat's endorsement follows the statement). The prover names the
    /// statement; a seat reads it from the prover and ignores `statement`.
    pub(crate) fn commit_release(&mut self, statement: Option<&Statement>) -> Result<ReleaseOutcome> {
        let cfg = self.cfg;
        let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
        let commitments = self.share_commitments.clone().ok_or(MpcError::Protocol("application keys first"))?;
        let sid = self.party.sid;
        let seat_keys: Vec<Vec<u8>> = self.roster[1..].to_vec();
        if self.party.net.id() == 0 {
            let mut statement = statement.ok_or(MpcError::Protocol("the prover names the statement"))?.clone();
            if let Some(c) = self.forged_response.filter(|_| self.party.fault == Fault::ForgeResponse) {
                match &mut statement.part {
                    Part::Shared { release: wire::Release::Relayed { resp_commit }, .. } | Part::Resumed { resp_commit, .. } => *resp_commit = c,
                    Part::Shared { .. } => {}
                }
            }
            let statement = &statement;
            let message = signed_message(&sid, seats, t, cfg.engine, cfg.request_binding(), cfg.request_split, &commitments, statement);
            for seat in 1..=seats {
                self.party.net.send(seat, message.clone())?;
            }
            // Deferred release (one seat): the seat endorses the statement it computed itself, and
            // the prover fixes the commitment with that endorsement; the seat waits for it before
            // it opens anything, signs or releases. A seat that does not accept the statement ends
            // the session instead, so no commitment is made without its endorsement.
            if cfg.release.deferred() {
                let records = self.deferred_response.as_ref().ok_or(MpcError::Protocol("the response is not committed"))?;
                let prover = self.prover.clone().ok_or(MpcError::Refused(crate::release::NOT_SERVED.why))?;
                let pad = self.sats_pad.as_deref().ok_or(MpcError::Protocol("no pad"))?;
                // Under sealed release there is no salt: the statement commits to the masked secret.
                let salt = match cfg.release {
                    table::Release::Sealed => None,
                    _ => Some(self.pad_salt.ok_or(MpcError::Protocol("no pad commitment"))?),
                };
                // The records it will commit, for the seat to endorse by their commitment: the
                // seat holds them already under the response check, and checks they are the ones
                // the commit rule admitted.
                let mut shown = records.clone();
                if self.party.fault == Fault::OtherRecords {
                    if let Some(b) = shown.first_mut().and_then(|r| r.last_mut()) {
                        *b ^= 1;
                    }
                }
                self.party.net.send(1, frame_records(&shown))?;
                let frame = self.party.net.recv(1)?;
                let endorsement = match frame.split_first() {
                    Some((&ENDORSED, e)) if e.len() <= crate::release::MAX_ENDORSEMENT => e,
                    Some((&REFUSED, block)) => return Err(crate::remote::refused(block, prover.verdicts(), Some(&*prover))),
                    _ => return Err(MpcError::Malformed("endorsement")),
                };
                prover.commit(&message, endorsement, records, pad, salt.as_ref())?;
            }
            // Asymmetric engine: the seat opens its inputs only for a statement it accepts, and
            // signs only after the proof of every garbled stage verifies.
            if let Some(g) = self.gtp.as_mut() {
                g.prover_prove(&mut self.party)?;
            }
            let mut receipts = Vec::new();
            for seat in 0..seats {
                let got = self.party.net.recv(seat + 1)?;
                if got.len() == mldsa::SIG_LEN
                    && mldsa::verify(&seat_keys[seat], signed_part(&message).expect("a whole message"), MLDSA_CONTEXT, &got)
                {
                    receipts.push(SeatSignature { seat, signature: got });
                }
            }
            let quorum = receipts.len() >= t;
            let mut certificate = if quorum { receipts.clone() } else { Vec::new() };
            if self.party.fault == Fault::ShortCertificate {
                certificate.truncate(t - 1);
            }
            for seat in 1..=seats {
                self.party.net.send(seat, encode_signatures(&certificate))?;
            }
            let mut released = vec![Vec::new(); seats + 1];
            for seat in 1..=seats {
                released[seat] = self.party.net.recv(seat)?;
            }
            if !quorum {
                return Ok(ReleaseOutcome::NotReleased("fewer than t seats signed the statement"));
            }
            let hl = cfg.suite.hash().out_len();
            let (mut good, mut good_c, mut rejected) = (Vec::new(), Vec::new(), Vec::new());
            for seat in 0..seats {
                let msg = &released[seat + 1];
                if msg.is_empty() {
                    continue; // withheld
                }
                if msg.len() != 2 * hl + 32 {
                    rejected.push(seat);
                    continue;
                }
                let (share, rest) = msg.split_at(hl);
                let (cats_share, salt) = rest.split_at(hl);
                let c = share_commitment(&sid, seat + 1, share, cats_share, salt.try_into().unwrap());
                if ct_eq(&c, &commitments[seat]) {
                    good.push((shamir::eval_point(seat), share.to_vec()));
                    good_c.push((shamir::eval_point(seat), cats_share.to_vec()));
                } else {
                    rejected.push(seat);
                }
            }
            if good.len() < t {
                return Ok(ReleaseOutcome::NotReleased("fewer than t seats released a share"));
            }
            let pad = self.sats_pad.clone().ok_or(MpcError::Protocol("the server traffic secret was already released"))?;
            let cats_pad = self.cats_pad.clone().ok_or(MpcError::Protocol("the client traffic secret was already released"))?;
            let sats = recover(&mut good, t, &pad, |s| Some(sats_commitment(s)) == self.sats_commitment);
            let cats = recover(&mut good_c, t, &cats_pad, |s| Some(cats_commitment(s)) == self.cats_commitment);
            let ((sats, corrupt), (cats, _)) = (sats?, cats?);
            for p in [self.sats_pad.take(), self.cats_pad.take()].into_iter().flatten() {
                let mut p = p;
                p.zeroize();
            }
            // After a key-update split the seats handed over CATS_1 when the response was
            // committed; it must be the next secret of the released CATS_0.
            if let Some(cats1) = self.client_update() {
                if crate::keyupdate::next_traffic_secret(cfg.suite.hash(), &cats) != cats1 {
                    return Err(MpcError::Reconstruction("the released client secret does not determine the CATS_1 the tail was sealed under"));
                }
            }
            let corrected = corrupt.iter().map(|x| usize::from(*x) - 1).collect();
            Ok(ReleaseOutcome::Prover(Release {
                server_application_traffic_secret: sats,
                client_application_traffic_secret: cats,
                signatures: receipts,
                signed_message: message,
                rejected_seats: rejected,
                corrected_seats: corrected,
            }))
        } else {
            let stmt_bytes = self.party.net.recv(0)?;
            // A seat signs one statement per session, and only one that matches what it saw.
            // Equal to the seat's own statement at the proposed time, and that time is the seat's
            // own clock within the skew.
            let proposed = SignedMessage::parse(&stmt_bytes).map(|m| m.statement.time_unix).unwrap_or(0);
            let own_message =
                |own: &Statement| signed_message(&sid, seats, t, cfg.engine, cfg.request_binding(), cfg.request_split, &commitments, own);
            let acceptable = self.own_statement(proposed).is_some_and(|own| own_message(&own) == stmt_bytes)
                && unix_now().abs_diff(proposed) <= STATEMENT_TIME_SKEW
                && self.signed_statement.as_ref().is_none_or(|prev| *prev == stmt_bytes)
                && !self.released
                && self.sats_share.is_some()
                && self.party.fault != Fault::RefuseToSign
                || self.party.fault == Fault::Collude && self.sats_share.is_some();
            // Deferred release: one joint record per request of the list whose digest the seat
            // bound (the prover can send the server a prefix of them: the chain cannot tell that
            // from a server that closed early, and pays nobody for it), or a prover-held tail,
            // which `Config::check` admits and the signed split byte names (the prover can then
            // withhold a suffix of the records, as with any split).
            let request_shape = match cfg.request_split {
                RequestSplit::Joint => self.request_count.is_some_and(|n| self.request_records.len() == n),
                RequestSplit::ProverTail { .. } => !self.request_records.is_empty(),
                RequestSplit::KeyUpdate { .. } => false,
            };
            let deferred = cfg.release.deferred();
            // Deferred release: the seat endorses the statement, then the application fixes the
            // commitment to the response for it before anything is opened or signed. A statement
            // the seat does not accept, or a refusal of the application, ends the session with its
            // reason (the seat's error, so its log and the prover see why) and no endorsement
            // leaves the seat: a deferred session has one seat (`Config::check`), so no other
            // seat's signature is lost by it.
            if deferred {
                if !request_shape {
                    return Err(MpcError::Refused("a deferred session sends one record per request of its list, or a prover-held tail"));
                }
                if !acceptable {
                    return Err(MpcError::Refused("the seat does not accept the proposed statement"));
                }
                // The records the prover will commit, which the seat's endorsement names: under the
                // response check exactly the prefix the commit rule admitted of the records both
                // checked ([`Self::deferred_response`] at the seat), otherwise what the prover shows.
                let framed = self.party.net.recv(0)?;
                if framed.len() > cfg.max_response_len {
                    return Err(MpcError::Refused("the response is longer than the session's max_response_len"));
                }
                let records = unframe_records(&framed).ok_or(MpcError::Malformed("the committed response"))?;
                if self.deferred_response.as_ref().is_some_and(|admitted| *admitted != records) {
                    return Err(MpcError::Refused("the records to commit are not the ones the response check admitted"));
                }
                let masked = self.sats_share.as_ref().ok_or(MpcError::Protocol("no secret to release"))?.0.clone();
                let hold = self.hold.as_mut().ok_or(MpcError::Refused(crate::release::NOT_SERVED.why))?;
                if !hold.response_admissible(&records) {
                    return Err(MpcError::Refused("a response the application would not commit"));
                }
                // An application that refuses until a point (another session's endorsement is
                // outstanding) says so in place of the endorsement, and the session ends here: no
                // signature exists for it. Any other refusal ends the session as before.
                let endorsement = match hold.endorse(&stmt_bytes, &records, &masked) {
                    Ok(e) => e,
                    Err(e @ MpcError::RefusedUntil { verdict, until }) => {
                        let block = crate::remote::refusal_block(&crate::release::Refusal { verdict, until: Some(until) });
                        let _ = self.party.net.send(0, [&[REFUSED][..], &block].concat());
                        // Not a failure of the key the session is charged to: another session of
                        // the request holds the seat's one endorsement for it.
                        self.superseded = true;
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                };
                if endorsement.len() > crate::release::MAX_ENDORSEMENT {
                    return Err(MpcError::Protocol("the application's endorsement is longer than MAX_ENDORSEMENT"));
                }
                self.party.net.send(0, [&[ENDORSED][..], &endorsement].concat())?;
                // What follows is a wait on the application: the computation's state and the
                // daemon's place are not held through it.
                self.endorsed();
                let hold = self.hold.as_mut().ok_or(MpcError::Refused(crate::release::NOT_SERVED.why))?;
                if let Err(e) = hold.committed(&stmt_bytes) {
                    self.superseded = e == MpcError::Refused(crate::release::OTHER_COMMITMENT);
                    return Err(e);
                }
            }
            // The statement (or, deferred, the commitment) fixes the response, so the inputs can
            // be opened now.
            let acceptable = match self.gtp.as_mut() {
                Some(g) => g.notary_reveal_and_verify(&mut self.party, acceptable)?,
                None => acceptable,
            };
            // Deferred: this seat releases its share where the application holds it before
            // anything goes to the prover; a refusal there ends the session the same way.
            if acceptable && deferred {
                self.deferred_release(&stmt_bytes)?;
            }
            let message = acceptable.then(|| stmt_bytes.clone());
            let sig = match &message {
                Some(m) => {
                    self.signed_statement = Some(stmt_bytes.clone());
                    self.identity.sign(m, MLDSA_CONTEXT)?
                }
                None => Vec::new(),
            };
            self.party.net.send(0, sig)?;
            let cert = self.party.net.recv(0)?;
            let quorum = match (&message, decode_signatures(&cert)) {
                (Some(m), Ok(receipts)) => count_valid_signatures(&seat_keys, m, &receipts) >= t,
                _ => false,
            };
            let reply = if quorum {
                let (share, salt) = self.sats_share.as_ref().expect("checked above");
                let mut msg = share.clone();
                if self.party.fault == Fault::WrongShareRelease {
                    msg[0] ^= 1;
                }
                msg.extend_from_slice(self.cats_share.as_ref().ok_or(MpcError::Protocol("no client secret share"))?);
                msg.extend_from_slice(salt);
                self.released = true;
                msg
            } else {
                Vec::new()
            };
            self.party.net.send(0, reply)?;
            Ok(ReleaseOutcome::Seat { signed: message.is_some(), released: quorum })
        }
    }
}

/// The secret a set of released shares opens: the shares' polynomial at zero xor `pad`, which
/// `committed` must accept; and the points of the shares found wrong. Wrong shares within Gao's
/// decoding radius are corrected; beyond it (at most four seats: the radius is zero) the `t`-subsets
/// that open to a committed secret are tried, and of those the one whose polynomial agrees with the
/// most shares wins (two wrong shares can cancel at zero, so a subset holding them may open too;
/// the true polynomial agrees with every right share). The shares are wiped.
fn recover(good: &mut [(u8, Vec<u8>)], t: usize, pad: &[u8], committed: impl Fn(&[u8]) -> bool) -> Result<(Vec<u8>, Vec<u8>)> {
    // The secret the statement commits to, or nothing: a wrong reconstruction beyond the decoding
    // radius is caught here rather than handed to the caller.
    let unpad = |mut secret: Vec<u8>| {
        secret.iter_mut().zip(pad.iter()).for_each(|(s, p)| *s ^= p);
        if committed(&secret) {
            Some(secret)
        } else {
            secret.zeroize();
            None
        }
    };
    let decoded = shamir::gao_decode(good, t);
    let why = if decoded.is_err() { "too many wrong shares" } else { "the reconstructed secret does not match its commitment" };
    let mut found = decoded.ok().and_then(|d| unpad(d.secret).map(|s| (s, d.corrupt)));
    if found.is_none() {
        let mut best: Option<(usize, Vec<u8>, Vec<u8>)> = None;
        for subset in subsets(good.len(), t) {
            let pts: Vec<(u8, Vec<u8>)> = subset.iter().map(|i| good[*i].clone()).collect();
            let Some(secret) = shamir::reconstruct(&pts, t).and_then(&unpad) else { continue };
            let off: Vec<u8> = good
                .iter()
                .enumerate()
                .filter(|(i, sh)| {
                    !subset.contains(i)
                        && !matches!(shamir::gao_decode(&[pts.clone(), vec![(*sh).clone()]].concat(), t), Ok(d) if d.corrupt.is_empty())
                })
                .map(|(_, (x, _))| *x)
                .collect();
            if best.as_ref().is_none_or(|(n, _, _)| off.len() < *n) {
                best = Some((off.len(), secret, off));
            }
        }
        found = best.map(|(_, secret, off)| (secret, off));
    }
    for (_, share) in good.iter_mut() {
        share.zeroize();
    }
    found.ok_or(MpcError::Reconstruction(why))
}

/// Every `k`-subset of `0..n`, as ascending indices, in lexicographic order.
fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut cur: Vec<usize> = (0..k).collect();
    if k > n {
        return out;
    }
    loop {
        out.push(cur.clone());
        let Some(i) = (0..k).rev().find(|&i| cur[i] < n - k + i) else { return out };
        cur[i] += 1;
        for j in i + 1..k {
            cur[j] = cur[j - 1] + 1;
        }
    }
}

/// Seconds since the Unix epoch by this machine's clock.
#[must_use]
pub fn unix_now() -> u64 {
    pqtlsn_crypto::platform::unix_time().as_secs()
}

/// Convenience for verifiers: does `release` carry a quorum of valid receipts under `seat_keys`?
pub fn verify_release(seat_keys: &[Vec<u8>], threshold: usize, release: &Release) -> Result<()> {
    if count_valid_signatures(seat_keys, &release.signed_message, &release.signatures) >= threshold {
        Ok(())
    } else {
        Err(MpcError::Cheat { check: Check::Signature, peer: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Config, HandshakeEngine, Mode, Session};
    use pqtlsn_crypto::rng::Prg;
    use pqtlsn_tls::flight::FlightPolicy;
    use std::sync::Arc;

    #[test]
    fn signed_message_round_trip_and_receipt_counting() {
        let s = statement_with([8; 32], 3, REQ);
        let mut prg = Prg::new(&[1u8; 32], 0);
        let keys: Vec<mldsa::SigningKey> = (0..3).map(|_| mldsa::SigningKey::generate(&mut prg)).collect();
        let pks: Vec<Vec<u8>> = keys.iter().map(mldsa::SigningKey::public_key).collect();
        let sm =
            |t: usize, e: Engine, b: RequestBinding, st: &Statement| signed_message(&[7; 32], 3, t, e, b, RequestSplit::Joint, &[[9; 32]; 3], st);
        let msg = sm(2, Engine::Authenticated, RequestBinding::Prover, &s);
        let parsed = SignedMessage::parse(&msg).unwrap();
        assert_eq!((parsed.seats, parsed.threshold, &parsed.statement), (3, 2, &s));
        assert_eq!(parsed.to_bytes(), msg);
        assert!(SignedMessage::parse(&msg[..msg.len() - 1]).is_err());
        assert!(SignedMessage::parse(&[msg.clone(), vec![0]].concat()).is_err());
        // SHA-384 transcript values round-trip too.
        let s384 = Statement {
            suite: CipherSuite::Aes256GcmSha384,
            part: Part::Shared {
                hello_hash: vec![4; 48],
                handshake_hash: vec![5; 48],
                server_handshake_traffic_secret: vec![6; 48],
                release: wire::Release::Relayed { resp_commit: [3; 32] },
            },
            ..s.clone()
        };
        let m384 = sm(2, Engine::Authenticated, RequestBinding::Prover, &s384);
        assert_eq!(SignedMessage::parse(&m384).unwrap().statement, s384);
        // The preimage is bound by the signed digests: a changed name, transcript value, server
        // key or share commitment in the tail is refused, though the signed part is untouched.
        for at in [wire::SHARED_LEN + 1, wire::SHARED_LEN + 20, msg.len() - 40, msg.len() - 1] {
            let mut t = msg.clone();
            t[at] ^= 1;
            assert!(SignedMessage::parse(&t).is_err(), "tail byte {at}");
        }
        let sign = |k: &mldsa::SigningKey, m: &[u8], prg: &mut Prg| k.sign(signed_part(m).unwrap(), MLDSA_CONTEXT, prg);
        let r0 = SeatSignature { seat: 0, signature: sign(&keys[0], &msg, &mut prg) };
        let r2 = SeatSignature { seat: 2, signature: sign(&keys[2], &msg, &mut prg) };
        // The in-process identity signs exactly the signed part.
        let r1 = SeatSignature { seat: 1, signature: crate::identity::Identity::sign(&keys[1], &msg, MLDSA_CONTEXT).unwrap() };
        assert_eq!(count_valid_signatures(&pks, &msg, std::slice::from_ref(&r1)), 1);
        // Duplicates, wrong seats and out-of-range seats do not count.
        let forged = SeatSignature { seat: 1, ..r0.clone() };
        let far = SeatSignature { seat: 9, ..r0.clone() };
        assert_eq!(count_valid_signatures(&pks, &msg, &[r0.clone(), r0.clone(), forged, far]), 1);
        assert_eq!(count_valid_signatures(&pks, &msg, &[r0.clone(), r2.clone()]), 2);
        // A signature on another quorum shape, engine, request binding, release
        // order or statement does not count.
        let others = [
            sm(3, Engine::Authenticated, RequestBinding::Prover, &s),
            sm(2, Engine::Asymmetric, RequestBinding::Prover, &s),
            sm(2, Engine::Authenticated, RequestBinding::Seat(3), &s),
            sm(2, Engine::Authenticated, RequestBinding::Prover, &Statement { req_commit: [1; 32], ..s.clone() }),
        ];
        for o in &others {
            assert_eq!(count_valid_signatures(&pks, o, &[r0.clone(), r2.clone()]), 0);
        }
        assert_eq!(SignedMessage::parse(&others[1]).unwrap().engine, Engine::Asymmetric);
        assert_eq!(SignedMessage::parse(&others[2]).unwrap().request_binding, RequestBinding::Seat(3));
        // Engine bytes 0, 3, 4 and 5 (resumption is a kind, not an engine) name nothing in a shared
        // statement; a binding beyond the quorum is no binding.
        for b in [0, 3, 4, 5] {
            let mut m = msg.clone();
            m[wire::HEAD_LEN] = b;
            assert!(SignedMessage::parse(&m).is_err());
        }
        let mut far = msg.clone();
        far[wire::HEAD_LEN + 1] = 4;
        assert!(SignedMessage::parse(&far).is_err());
        assert_eq!(decode_signatures(&encode_signatures(&[r0.clone(), r2.clone()])).unwrap(), vec![r0, r2]);
        // The commitments fix order, direction and session.
        let recs = [rec(3, 20), rec(4, 70)];
        assert_ne!(response_commitment(&[7; 32], &recs), request_commitment(&[7; 32], &recs));
        assert_ne!(response_commitment(&[7; 32], &recs), response_commitment(&[7; 32], &[recs[1].clone(), recs[0].clone()]));
        assert_ne!(response_commitment(&[7; 32], &recs), response_commitment(&[8; 32], &recs));
        assert!(response_commitment(&[7; 32], &[b"abc".to_vec()]).is_none());
        assert_eq!(unframe_records(&frame_records(&recs)).unwrap(), recs);
        assert!(unframe_records(&frame_records(&recs)[1..]).is_none());
    }

    /// A protected application-data record of `len` ciphertext bytes, filled with `fill`.
    fn rec(fill: u8, len: usize) -> Vec<u8> {
        let mut r = vec![0x17, 0x03, 0x03];
        r.extend_from_slice(&((len + 16) as u16).to_be_bytes());
        r.extend(std::iter::repeat_n(fill, len + 16));
        r
    }

    const REQ: [u8; 32] = [5; 32];
    const TPL: [u8; 32] = [6; 32];
    const RESP: u8 = 1;

    /// A root and a one-certificate chain for `notary.test`, valid until `not_after` (Unix
    /// seconds) or far into the future.
    fn test_chain(not_after: Option<u64>) -> (Vec<u8>, Vec<Vec<u8>>) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ED25519};
        let root_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).unwrap();
        let issuer = Issuer::new(root_params, root_key);
        let mut leaf = CertificateParams::new(vec!["notary.test".to_string()]).unwrap();
        if let Some(t) = not_after {
            leaf.not_after = rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_secs(t);
        }
        let leaf = leaf.signed_by(&KeyPair::generate_for(&PKCS_ED25519).unwrap(), &issuer).unwrap();
        (root.der().to_vec(), vec![leaf.der().to_vec()])
    }

    /// A session whose parties hold a Shamir sharing of a known padded secret, as the application
    /// stage would leave them, without running the MPC. Seats in `bad` commit to a wrong share.
    fn synthetic(seats: usize, t: usize, bad: &[usize]) -> (Session, Vec<u8>) {
        synthetic_until(seats, t, bad, None)
    }

    /// [`synthetic`], the parties holding a verified chain that expires at `not_after`.
    fn synthetic_until(seats: usize, t: usize, bad: &[usize], not_after: Option<u64>) -> (Session, Vec<u8>) {
        let mode = if seats == 1 { Mode::TwoParty } else { Mode::Quorum { seats, threshold: t } };
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, mode);
        cfg.seal_links = false;
        let (root, chain) = test_chain(not_after);
        let policy = FlightPolicy { roots: pqtlsn_tls::webpki::Roots::Custom(vec![root]), ..FlightPolicy::web("notary.test", 0) };
        let mut s = Session::unprepared(cfg, policy).unwrap();
        let mut prg = Prg::from_os();
        let (sats, pad) = (prg.bytes(32), prg.bytes(32));
        let (cats, cats_pad) = (prg.bytes(32), prg.bytes(32));
        let q: Vec<u8> = sats.iter().zip(&pad).map(|(a, b)| a ^ b).collect();
        let qc: Vec<u8> = cats.iter().zip(&cats_pad).map(|(a, b)| a ^ b).collect();
        let mut shares = shamir::share(&q, t, seats, &mut prg);
        let cats_shares = shamir::share(&qc, t, seats, &mut prg);
        for b in bad {
            shares[*b][7] ^= 0x40;
        }
        let sid = s.parties[0].party.sid;
        let mut coms = Vec::new();
        for (j, (share, cats_share)) in shares.into_iter().zip(cats_shares).enumerate() {
            let salt = prg.seed();
            coms.push(share_commitment(&sid, j + 1, &share, &cats_share, &salt));
            s.parties[j + 1].sats_share = Some((share, salt));
            s.parties[j + 1].cats_share = Some(cats_share);
        }
        for p in &mut s.parties {
            p.share_commitments = Some(coms.clone());
            p.request_records = vec![rec(9, 40)];
            p.request_template = Some(TPL);
            p.request_count = Some(1);
            p.hello_hash = Some(vec![2; 32]);
            p.handshake_hash = Some(vec![3; 32]);
            p.handshake_secrets = Some(crate::session::HandshakeSecrets { client: vec![4; 32], server: vec![5; 32] });
            p.server_key = server_key_digest(&chain);
            p.server_chain = Some(chain.clone());
            p.resp_commit = Some([RESP; 32]);
            p.sats_commitment = Some(sats_commitment(&sats));
            p.cats_commitment = Some(cats_commitment(&cats));
        }
        s.parties[0].sats_pad = Some(pad);
        s.parties[0].cats_pad = Some(cats_pad);
        (s, sats)
    }

    fn statement(s: &Session, resp: u8) -> Statement {
        let p = &s.parties[0];
        let mut st = Statement {
            server_key: p.server_key.unwrap(),
            context: p.cfg.context,
            seat_keys: seat_keys_digest(&p.roster[1..]),
            cats_commitment: p.cats_commitment.unwrap(),
            ..statement_with(p.sats_commitment.unwrap(), resp, p.request_commit().unwrap())
        };
        if p.cfg.release.deferred() {
            st = with_release(&st, wire::Release::Deferred { pad_commit: p.pad_commitment.unwrap() });
        }
        st
    }

    fn statement_with(sats_commitment: [u8; 32], resp: u8, req_commit: [u8; 32]) -> Statement {
        Statement {
            sats_commitment,
            cats_commitment: [7; 32],
            seat_keys: [0; 32],
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix: unix_now(),
            server_name: "notary.test".into(),
            server_key: [1; 32],
            req_commit,
            request_template: TPL,
            context: [0; 32],
            part: Part::Shared {
                hello_hash: vec![2; 32],
                handshake_hash: vec![3; 32],
                server_handshake_traffic_secret: vec![5; 32],
                release: wire::Release::Relayed { resp_commit: [resp; 32] },
            },
        }
    }

    /// `st` with its shared part's release replaced.
    fn with_release(st: &Statement, r: wire::Release) -> Statement {
        let mut st = st.clone();
        if let Part::Shared { release, .. } = &mut st.part {
            *release = r;
        }
        st
    }

    /// `st` naming another response commitment.
    fn with_resp(st: &Statement, c: u8) -> Statement {
        with_release(st, wire::Release::Relayed { resp_commit: [c; 32] })
    }

    /// `st` with one transcript value (0: hello hash, 1: handshake hash, 2: SHTS) replaced.
    fn with_transcript(st: &Statement, which: usize, v: Vec<u8>) -> Statement {
        let mut st = st.clone();
        if let Part::Shared { hello_hash, handshake_hash, server_handshake_traffic_secret, .. } = &mut st.part {
            *[hello_hash, handshake_hash, server_handshake_traffic_secret][which] = v;
        }
        st
    }

    // ---- Deferred release (`crate::release`), against the in-memory application
    // (`crate::release::Ledger`): the order commitment -> open -> release -> sign, and the plan's
    // attacks A3 and A8 refused. What an application adds (finality, deadlines, its own keys) is
    // its own to test.

    const ACCT: [u8; 32] = [0xac; 32];

    fn new_ledger() -> Arc<crate::release::Ledger> {
        crate::release::Ledger::new(std::time::Duration::from_millis(200))
    }

    /// A two-party session under deferred release for context `ACCT`, served by `ledger`: the
    /// seat holds `SATS_0 xor pad`, admitted by the ledger's seat; the statement carries the pad's
    /// commitment. The secret.
    fn synthetic_deferred(ledger: &Arc<crate::release::Ledger>) -> (Session, Vec<u8>) {
        use crate::release::{Admission, DeferredSeat, Ledger, LedgerSeat};
        let (mut s, sats) = synthetic(1, 1, &[]);
        ledger.open(ACCT);
        let mut prg = Prg::new(&[0x44; 32], 0);
        let (pad, pad_salt) = (prg.bytes(32), prg.seed());
        let padded: Vec<u8> = sats.iter().zip(&pad).map(|(a, b)| a ^ b).collect();
        let sid = s.parties[0].party.sid;
        let salt = prg.seed();
        let cats_share = s.parties[1].cats_share.clone().unwrap();
        let coms = vec![share_commitment(&sid, 1, &padded, &cats_share, &salt)];
        s.parties[1].sats_share = Some((padded, salt));
        s.parties[0].sats_pad = Some(pad.clone());
        s.parties[0].pad_salt = Some(pad_salt);
        for p in &mut s.parties {
            p.pad_commitment = Some(pad_commitment(&pad, &pad_salt));
            p.share_commitments = Some(coms.clone());
            p.cfg.release = table::Release::Deferred;
            p.cfg.context = ACCT;
            p.resp_commit = Some([0; 32]);
        }
        let seat = LedgerSeat { ledger: ledger.clone(), provers: None };
        let proof = Ledger::admission(&ACCT, &sid);
        let a = Admission { cfg: &s.parties[1].cfg, sid: &sid, prover_key: &[0; 32], seat_key: &[], proof: &proof };
        let (hold, _) = seat.admit(&a).unwrap();
        s.parties[1].set_hold(hold);
        s.parties[0].set_deferred_prover(ledger.prover());
        s.parties[0].deferred_response = Some(vec![rec(0, 40)]);
        (s, sats)
    }

    /// The statement message of `s` for `st`, as the prover sends it.
    fn message_of(s: &Session, st: &Statement) -> Vec<u8> {
        let p = &s.parties[0];
        let cfg = p.cfg;
        signed_message(&p.party.sid, 1, 1, cfg.engine, cfg.request_binding(), cfg.request_split, p.share_commitments.as_ref().unwrap(), st)
    }

    /// Coordinator #9752 and sol-review F1/F2: the prover's commitment is fixed for the statement
    /// the seat signs, then the seat releases its masked secret where the application holds it,
    /// which with the committed pad is the secret with nothing more from the prover.
    #[test]
    fn deferred_release_after_the_commitment() {
        let ledger = new_ledger();
        let (mut s, sats) = synthetic_deferred(&ledger);
        let st = statement(&s, RESP);
        assert_eq!((st.kind(), st.resp_commit()), (Kind::SharedDeferred, None), "the statement names no response");
        let r = s.commit_and_release(&st).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        let entry = ledger.entry(&ACCT).unwrap();
        let (digest, records, pad) = entry.commitment.expect("committed");
        assert_eq!(digest, statement_digest(&r.signed_message).unwrap(), "the commitment is the signed statement's");
        assert_eq!(records, vec![rec(0, 40)]);
        let masked = entry.release.expect("released");
        assert_ne!(masked, sats, "the seat's release alone is not the secret");
        assert_eq!(masked.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), sats, "the released masked secret xor the committed pad");
    }

    /// The seam's three refusals, which the session relies on: a seat is admitted only for a
    /// context the application serves, under the prover's admission block for this session; it
    /// releases only for the statement whose commitment it saw, and once; and a context that holds
    /// another statement's commitment serves no second session.
    #[test]
    fn a_seat_releases_once_and_only_for_the_committed_statement() {
        use crate::release::{Admission, DeferredSeat, Ledger, LedgerSeat};
        let ledger = new_ledger();
        let (mut s, _) = synthetic_deferred(&ledger);
        let st = statement(&s, RESP);
        let other = message_of(&s, &Statement { time_unix: st.time_unix + 1, ..st.clone() });
        let r = s.commit_and_release(&st).unwrap();
        let seat = LedgerSeat { ledger: ledger.clone(), provers: None };
        let sid = [0x51; 32];
        let cfg = s.parties[1].cfg;
        let admit = |context: [u8; 32], proof: &[u8]| {
            let c = Config { context, ..cfg };
            seat.admit(&Admission { cfg: &c, sid: &sid, prover_key: &[0; 32], seat_key: &[], proof }).map(|_| ()).map_err(|v| v.verdict.name)
        };
        assert_eq!(admit([0xad; 32], &Ledger::admission(&[0xad; 32], &sid)), Err("context not open"), "a wrong context");
        assert_eq!(admit(ACCT, &Ledger::admission(&ACCT, &[0x52; 32])), Err("admission not proven"), "another session's block");
        // A second hold on the released context: its commitment is the signed statement's, and
        // the context already holds the one release.
        let c = Config { context: ACCT, ..cfg };
        let proof = Ledger::admission(&ACCT, &sid);
        let (mut hold, _) = seat.admit(&Admission { cfg: &c, sid: &sid, prover_key: &[0; 32], seat_key: &[], proof: &proof }).unwrap();
        hold.endorse(&other, &[rec(0, 40)], &[0; 32]).unwrap();
        assert!(hold.committed(&other).is_err(), "another statement than the committed one");
        assert!(hold.endorse(&r.signed_message, &[rec(0, 40)], &[0; 32]).is_err(), "a hold endorses one statement");
        let (mut hold, _) = seat.admit(&Admission { cfg: &c, sid: &sid, prover_key: &[0; 32], seat_key: &[], proof: &proof }).unwrap();
        assert!(hold.committed(&r.signed_message).is_err(), "a hold waits only for the statement it endorsed");
        hold.endorse(&r.signed_message, &[rec(0, 40)], &[0; 32]).unwrap();
        hold.committed(&r.signed_message).unwrap();
        assert!(hold.release(&r.signed_message, &[1; 32]).is_err(), "a second release for the context");
        // On a fresh context: a release for another statement than the one committed is refused,
        // and a hold releases once.
        let fresh = new_ledger();
        let (mut s2, _) = synthetic_deferred(&fresh);
        let st2 = statement(&s2, RESP);
        let m2 = message_of(&s2, &st2);
        let (pad, salt) = (s2.parties[0].sats_pad.clone().unwrap(), s2.parties[0].pad_salt.unwrap());
        let mut hold = s2.parties[1].hold.take().unwrap();
        let endorsed = hold.endorse(&m2, &[rec(0, 40)], &[0; 32]).unwrap();
        // P6: a commitment the seat did not endorse is refused: none at all, one for another
        // statement, or a statement no session produced with an endorsement of another.
        let unendorsed = MpcError::Refused("the statement is not endorsed by the seat");
        assert_eq!(fresh.prover().commit(&m2, &[], &[rec(0, 40)], &pad, Some(&salt)).err(), Some(unendorsed.clone()));
        let mut forged = endorsed.clone();
        forged[0] ^= 1;
        assert_eq!(fresh.prover().commit(&m2, &forged, &[rec(0, 40)], &pad, Some(&salt)).err(), Some(unendorsed.clone()));
        let fabricated = message_of(&s2, &Statement { time_unix: st2.time_unix + 1, ..st2.clone() });
        assert_eq!(fresh.prover().commit(&fabricated, &endorsed, &[rec(0, 40)], &pad, Some(&salt)).err(), Some(unendorsed));
        assert_eq!(fresh.entry(&ACCT).unwrap().commitment, None, "nothing committed without the endorsement");
        fresh.prover().commit(&m2, &endorsed, &[rec(0, 40)], &pad, Some(&salt)).unwrap();
        // A retry of the same commit succeeds; other records than the ones the seat endorsed are
        // not endorsed (the endorsement names their commitment), and the first commitment stays.
        fresh.prover().commit(&m2, &endorsed, &[rec(0, 40)], &pad, Some(&salt)).unwrap();
        assert_eq!(
            fresh.prover().commit(&m2, &endorsed, &[rec(0, 41)], &pad, Some(&salt)).err(),
            Some(MpcError::Refused("the statement is not endorsed by the seat"))
        );
        assert_eq!(fresh.entry(&ACCT).unwrap().commitment.unwrap().1, vec![rec(0, 40)]);
        hold.committed(&m2).unwrap();
        assert!(hold.release(&other, &[1; 32]).is_err(), "a statement other than the committed one");
        let mut hold = LedgerSeat { ledger: fresh.clone(), provers: None }
            .admit(&Admission { cfg: &c, sid: &sid, prover_key: &[0; 32], seat_key: &[], proof: &proof })
            .unwrap()
            .0;
        hold.endorse(&m2, &[rec(0, 40)], &[0; 32]).unwrap();
        hold.committed(&m2).unwrap();
        hold.release(&m2, &[2; 32]).unwrap();
        assert!(hold.release(&m2, &[2; 32]).is_err(), "once per session");
        assert_eq!(fresh.entry(&ACCT).unwrap().release, Some(vec![2; 32]));
        // The prover cannot commit another statement over the context's commitment, and a session
        // for it gets nothing.
        assert!(fresh.prover().commit(&other, &endorsed, &[rec(0, 40)], &pad, Some(&salt)).is_err());
        let (mut s3, _) = synthetic_deferred(&ledger);
        assert!(s3.commit_and_release(&statement(&s3, RESP)).is_err());
        assert!(s3.parties[1..].iter().all(|p| !p.released && p.signed_statement.is_none()));
    }

    /// A8: without the commitment the seat opens, signs and releases nothing.
    #[test]
    fn deferred_release_waits_for_the_commitment() {
        struct Withholding;
        impl crate::release::DeferredProver for Withholding {
            fn admission(&self, _: &Config, _: &[u8; 32]) -> Result<Vec<u8>> {
                Ok(Vec::new())
            }
            fn request(&self, _: &Config, _: &[u8; 32], _: usize) -> Result<()> {
                Ok(())
            }
            fn response_admissible(&self, _: &[Vec<u8>]) -> bool {
                true
            }
            fn commit(&self, _: &[u8], _: &[u8], _: &[Vec<u8>], _: &[u8], _: Option<&[u8; 32]>) -> Result<()> {
                Ok(())
            }
            fn verdicts(&self) -> &'static [crate::release::Verdict] {
                &[]
            }
        }
        let ledger = new_ledger();
        let (mut s, _) = synthetic_deferred(&ledger);
        s.parties[0].set_deferred_prover(Arc::new(Withholding));
        // The seat's application refuses, and the session ends with its reason.
        let why = MpcError::Refused("no commitment within the wait");
        assert_eq!(s.commit_and_release(&statement(&s, RESP)).err(), Some(why.clone()));
        assert_eq!(s.last_errors[1], Some(why), "the seat's own result");
        assert!(s.parties[1..].iter().all(|p| !p.released && p.signed_statement.is_none()));
        assert_eq!(ledger.entry(&ACCT).unwrap(), crate::release::Entry::default(), "nothing committed, nothing released");
    }

    /// A3: under deferred release a seat signs only a session that sent exactly one request record.
    #[test]
    fn deferred_release_needs_exactly_one_request_record_per_request() {
        let ledger = new_ledger();
        let (mut s, _) = synthetic_deferred(&ledger);
        for p in &mut s.parties {
            p.request_records.push(rec(9, 10));
        }
        assert!(s.commit_and_release(&statement(&s, RESP)).is_err());
        assert!(s.parties[1..].iter().all(|p| !p.released && p.signed_statement.is_none()));
    }

    /// A1, A3: the configurations deferred release refuses, and the ones it runs.
    #[test]
    fn deferred_release_refuses_peekable_and_split_configurations() {
        use crate::keyupdate::RequestSplit;
        let base = |mode| {
            let mut c = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, mode);
            c.release = table::Release::Deferred;
            c
        };
        assert!(base(Mode::TwoParty).check().is_ok());
        assert!(base(Mode::Quorum { seats: 3, threshold: 2 }).check().is_err(), "deferred release has one seat");
        assert!(base(Mode::Quorum { seats: 2, threshold: 2 }).check().is_err(), "deferred release has one seat");
        assert!(Config { engine: Engine::Asymmetric, ..base(Mode::TwoParty) }.check().is_ok());
        assert!(Config { engine: Engine::Resumption, ..base(Mode::TwoParty) }.check().is_err());
        assert!(Config { request_split: RequestSplit::KeyUpdate { ask_server: false }, ..base(Mode::TwoParty) }.check().is_err());
        assert!(Config { wire_seat: Some(1), ..base(Mode::TwoParty) }.check().is_err());
    }

    #[test]
    fn a_quorum_releases_and_the_receipts_verify() {
        let (mut s, sats) = synthetic(4, 3, &[]);
        let r = s.commit_and_release(&statement(&s, RESP)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        assert_eq!(r.signatures.len(), 4);
        assert!(r.rejected_seats.is_empty() && r.corrected_seats.is_empty());
        verify_release(&s.seat_keys(), 3, &r).unwrap();
        assert!(verify_release(&s.seat_keys(), 5, &r).is_err());
        assert_eq!(s.phases.last().unwrap().traffic.rounds, 4);
    }

    #[test]
    fn anti_reroll_one_statement_per_session() {
        let (mut s, _) = synthetic(3, 2, &[]);
        let first = statement(&s, 1);
        s.commit_and_release(&first).unwrap();
        // The prover has read the response and would like a different one attested.
        let other = with_resp(&first, 2);
        assert_eq!(s.commit_and_release(&other).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        // Even the same statement is not signed twice once shares are out.
        assert!(s.commit_and_release(&first).is_err());
        assert!(s.parties[1..].iter().all(|p| p.released));
    }

    #[test]
    fn nothing_is_released_below_the_threshold() {
        // Two of four seats refuse: two signatures, threshold three.
        let (mut s, sats) = synthetic(4, 3, &[]);
        for seat in [1, 3] {
            s.parties[seat + 1].party.fault = Fault::RefuseToSign;
        }
        // One statement, its time included: built again after a second boundary it would be
        // another statement, which the seats that signed this one refuse.
        let st = statement(&s, 1);
        assert_eq!(s.commit_and_release(&st).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        assert!(s.parties[1..].iter().all(|p| !p.released));
        // The two seats that signed statement 1 will not sign statement 2 ...
        s.parties[2].party.fault = Fault::None;
        s.parties[4].party.fault = Fault::None;
        // ... but the session can still complete statement 1 once enough seats agree.
        let r = s.commit_and_release(&st).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
    }

    #[test]
    fn seats_that_signed_one_statement_refuse_another() {
        let (mut s, _) = synthetic(4, 3, &[]);
        for seat in [2, 3] {
            s.parties[seat + 1].party.fault = Fault::RefuseToSign;
        }
        let first = statement(&s, 1);
        assert!(s.commit_and_release(&first).is_err()); // seats 0 and 1 are now bound to statement 1
        for p in &mut s.parties {
            p.party.fault = Fault::None;
        }
        // Seats 2 and 3 hold a different response (and so would sign statement 2); seats 0 and 1
        // are bound to statement 1, and two seats are not a quorum of three (2t > N).
        for seat in [2, 3] {
            s.parties[seat + 1].resp_commit = Some([2; 32]);
        }
        // Statement 2 differs from statement 1 in its response alone (the same time).
        let second = with_resp(&first, 2);
        assert_eq!(s.commit_and_release(&second).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        assert!(s.parties[1..].iter().all(|p| !p.released));
    }

    /// A seat signs only values it computed: the server name it checked, the transcript hashes and
    /// SHTS of its own handshake, the certificate digest from the flight it verified and the
    /// commitments to the records it holds.
    #[test]
    fn a_statement_with_values_the_seat_did_not_compute_is_refused() {
        let (mut s, sats) = synthetic(3, 2, &[]);
        let base = statement(&s, RESP);
        // Within the skew is accepted below, after the refusals.
        let variants = [
            Statement { server_name: "other.test".into(), ..base.clone() },
            with_transcript(&base, 0, vec![9; 32]),
            with_transcript(&base, 1, vec![9; 32]),
            with_transcript(&base, 2, vec![9; 32]),
            Statement { server_key: [9; 32], ..base.clone() },
            with_resp(&base, 9),
            Statement { sats_commitment: [9; 32], ..base.clone() },
            // Another request template (H2) or another application context (H3).
            Statement { request_template: [9; 32], ..base.clone() },
            Statement { context: [9; 32], ..base.clone() },
            // A time outside the seats' clock skew.
            Statement { time_unix: base.time_unix - STATEMENT_TIME_SKEW - 5, ..base.clone() },
            Statement { time_unix: base.time_unix + STATEMENT_TIME_SKEW + 5, ..base.clone() },
        ];
        for st in variants {
            assert_eq!(s.commit_and_release(&st).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"), "{st:?}");
        }
        assert!(s.parties[1..].iter().all(|p| p.signed_statement.is_none()));
        // A seat that never verified a flight signs nothing at all.
        let honest = statement(&s, RESP);
        s.parties[1].server_key = None;
        s.parties[2].server_key = None;
        assert!(s.commit_and_release(&honest).is_err());
        s.parties[1].server_key = s.parties[0].server_key;
        s.parties[2].server_key = s.parties[0].server_key;
        assert_eq!(s.commit_and_release(&statement(&s, RESP)).unwrap().server_application_traffic_secret, sats);
    }

    /// GLM audit B2: a seat signs a time only if the chain it verified is valid at that time,
    /// whenever the handshake ran. Here the chain expired before the statement: the handshake (of
    /// a renewed session, say) may have checked it at an earlier time, but no seat signs.
    #[test]
    fn a_seat_signs_only_at_a_time_its_certificate_is_valid() {
        let expired = unix_now() - 2 * STATEMENT_TIME_SKEW;
        let (mut s, _) = synthetic_until(3, 2, &[], Some(expired));
        assert_eq!(s.commit_and_release(&statement(&s, RESP)).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        assert!(s.parties[1..].iter().all(|p| p.signed_statement.is_none() && !p.released));
        // The same chain, valid at the signed time: the statement is signed and the secret released.
        let (mut s, sats) = synthetic_until(3, 2, &[], Some(unix_now() + 3600));
        assert_eq!(s.commit_and_release(&statement(&s, RESP)).unwrap().server_application_traffic_secret, sats);
    }

    #[test]
    fn a_short_certificate_releases_nothing() {
        let (mut s, _) = synthetic(3, 2, &[]);
        s.parties[0].party.fault = Fault::ShortCertificate;
        assert_eq!(s.commit_and_release(&statement(&s, 1)).unwrap_err(), MpcError::Refused("fewer than t seats released a share"));
        assert!(s.parties[1..].iter().all(|p| !p.released));
    }

    #[test]
    fn a_statement_about_another_request_is_refused() {
        let (mut s, _) = synthetic(3, 2, &[]);
        let mut st = statement(&s, 1);
        st.req_commit = [6; 32];
        assert!(s.commit_and_release(&st).is_err());
        st = statement(&s, 1);
        st.group = NamedGroup::MlKem768;
        assert!(s.commit_and_release(&st).is_err());
        assert!(s.parties[1..].iter().all(|p| p.signed_statement.is_none()));
    }

    #[test]
    fn a_share_that_breaks_its_commitment_is_discarded() {
        let (mut s, sats) = synthetic(3, 2, &[]);
        s.parties[2].party.fault = Fault::WrongShareRelease;
        let r = s.commit_and_release(&statement(&s, 1)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        assert_eq!(r.rejected_seats, vec![1]);
        assert!(r.corrected_seats.is_empty());
    }

    #[test]
    fn a_wrongly_committed_share_is_found_by_the_secrets_commitment() {
        // One wrong share is beyond the decoding radius of every quorum of at most four seats
        // (zero); the subset search, checked by the secret's commitment, finds `t` right shares
        // and names the wrong one.
        for (seats, t, bad) in [(3, 2, 1), (4, 3, 2)] {
            let (mut s, sats) = synthetic(seats, t, &[bad]);
            let r = s.commit_and_release(&statement(&s, 1)).unwrap();
            assert_eq!(r.server_application_traffic_secret, sats);
            assert_eq!(r.corrected_seats, vec![bad]);
            assert!(r.rejected_seats.is_empty());
        }
        // With two wrong among four, no three right shares remain.
        let (mut s, _) = synthetic(4, 3, &[0, 3]);
        assert!(matches!(s.commit_and_release(&statement(&s, 1)), Err(MpcError::Reconstruction(_))));
    }

    #[test]
    fn disjoint_quorums_are_not_configurable() {
        let p = FlightPolicy::web("notary.test", 0);
        let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 4, threshold: 2 });
        assert!(Session::unprepared(cfg, p.clone()).is_err());
        let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 4, threshold: 3 });
        assert!(Session::unprepared(cfg, p).is_ok());
    }
}
