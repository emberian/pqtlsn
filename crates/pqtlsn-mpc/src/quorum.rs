//! The notarization statement, the seats' ML-DSA-87 signatures, and the release rule for the server's
//! application traffic secret.
//!
//! After the handshake nobody can read the server's application data: `SATS_0` exists only as the
//! prover's one-time pad and a Shamir `(t, N)` sharing of the padded secret among the notary
//! seats, each of which has published a commitment to its share. The prover must first fix what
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
//! # The committee
//!
//! With [`crate::session::Committee`], only the prover and a committee `C` of at least `t` seats
//! compute; the outer seats check, hold a share and sign. Let at most `f` seats be corrupt, possibly
//! with the prover; `|C| >= t > f`, so `C` holds an honest seat.
//!
//! * Peek resistance: before the release the adversary holds the prover's pad and the shares of the
//!   corrupt seats, at most `f < t`. An honest outer seat's share leaves the computation as
//!   `share xor R`, `R` the XOR of one piece per committee seat, each sent to that seat alone.
//! * No forged receipt: `t` signers include an honest one. An honest outer seat compares the
//!   relayed bytes with every computing party's digest, accepts a computed value only if every
//!   committee seat sent the same, and checks the hellos, the flight (its own roots) and the request
//!   template itself; its statement is then the honest committee seat's.
//! * One statement per session: honest seats hold the same bytes and values, so their statements
//!   differ only in the proposed time; `2t - N > f` bounds that.
//! * The prover's hidden bytes: its own inputs, private while the prover is honest, whatever `C`.
//! * Liveness: outer seats send nothing before the release, so none can stop a session; a committee
//!   seat can, and since blame is neither shared nor transferable the prover retries with another
//!   committee. A corrupt committee seat can spoil an outer seat's share with a wrong piece (a
//!   release that fails after the request); a share from an outer seat is therefore checked through
//!   [`sats_commitment`], by decoding and, failing that, by the first `t`-subset that opens to it.
//! * The prover chooses `C`: every property but liveness holds for every `C` of at least `t` seats,
//!   and choosing lets it route around a seat that failed it. The signed message names `C`.

use crate::error::{Check, MpcError, Result};
use crate::party::{commitment, Fault};
use crate::relay::RequestBinding;
use crate::session::{Engine, SessionParty};
use crate::shamir;
use crate::split_hybrid::KeyExchange;
use pqtlsn_crypto::ct::ct_eq;
use pqtlsn_crypto::keccak::{sha3_256_parts, sha3_512_parts};
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use zeroize::Zeroize;

/// ML-DSA context string of statement signatures.
pub const STATEMENT_CONTEXT: &[u8] = b"pqtlsn/statement/v5";

/// How far the statement's time may be from a seat's clock, in seconds, for the seat to sign.
pub const STATEMENT_TIME_SKEW: u64 = 120;

/// Domain of [`sats_commitment`].
pub const SATS_COMMITMENT_DOMAIN: &[u8] = b"pqtlsn/sats";

/// `SHA3-512("pqtlsn/sats" || SATS_0)[0..32]`: the commitment to
/// `server_application_traffic_secret_0` that the application stage outputs to every party and
/// the statement carries, so a disclosed secret is bound by the seats' signatures and a verifier
/// never has to search for a key under which the records happen to open (neither TLS 1.3 AEAD is
/// key-committing). One Keccak-f in the computation (38,400 AND gates; `gadgets::sha3_512_short`,
/// the Lean-emitted permutation). It hides a uniform 256- or 384-bit secret in the random-oracle
/// model.
#[must_use]
pub fn sats_commitment(sats: &[u8]) -> [u8; 32] {
    sha3_512_parts(&[SATS_COMMITMENT_DOMAIN, sats])[..32].try_into().unwrap()
}

/// The share commitment of a seat outside the committee ([`crate::session::Committee`]):
/// `SHA3-256("pqtlsn/outer-share" || sid || seat || v)` of the masked share `v` the computation
/// output publicly. That seat never holds its share inside the computation, so it cannot commit
/// to it; this binds the signed message to what it was given. Its released share is checked
/// through [`sats_commitment`] instead (`SessionParty::commit_release`).
#[must_use]
pub fn outer_share_commitment(sid: &[u8; 32], seat: usize, masked: &[u8]) -> [u8; 32] {
    sha3_256_parts(&[b"pqtlsn/outer-share", sid, &(seat as u16).to_be_bytes(), masked])
}

/// What the notary seats attest. Every field is a value each seat computed itself.
///
/// The transcript fields are what a later proof about record contents needs (the fields a zkTLS
/// session notary signs over a record: server name, both transcript hashes, SHTS, the record's
/// sequence number and `H(aad, ciphertext, tag)`): a proof that some handshake secret derives `SHTS` under
/// `hello_hash` and, through the master secret and `handshake_hash`, the key and nonce under
/// which a committed record opens. Nothing in this repository proves such a statement; the
/// receipt only carries what one would start from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub group: NamedGroup,
    pub suite: CipherSuite,
    /// Unix time proposed by the prover; each signing seat checked it is within
    /// [`STATEMENT_TIME_SKEW`] of its own clock.
    pub time_unix: u64,
    /// The DNS name the seat checked the `ClientHello`'s SNI and the certificate against.
    pub server_name: String,
    /// `Hash(ClientHello || ServerHello)` under the suite's hash.
    pub hello_hash: Vec<u8>,
    /// `Hash(ClientHello .. server Finished)`.
    pub handshake_hash: Vec<u8>,
    /// `server_handshake_traffic_secret`, opened to every party during the handshake. It keys only
    /// the server's handshake flight; the application secrets need the master secret.
    pub server_handshake_traffic_secret: Vec<u8>,
    /// [`cert_chain_digest`] of the chain each seat verified itself.
    pub server_cert_digest: [u8; 32],
    /// [`request_commitment`] of the request records the session produced.
    pub req_commit: [u8; 32],
    /// [`response_commitment`] of the response records each seat holds, fixed before anyone can
    /// decrypt them.
    pub resp_ciphertext_commit: [u8; 32],
    /// [`sats_commitment`] of the secret the seats release.
    pub sats_commitment: [u8; 32],
    /// [`pqtlsn_tls::request::template_digest`] of the request as every seat checked it: the
    /// public bytes, and where the private bytes are with their class. All zero if the session
    /// sent no request. A verifier given the template sees exactly what was asked.
    pub request_template: [u8; 32],
    /// The application context ([`crate::session::Config::context`]): opaque bytes every party
    /// held before key generation. The hook for a layer above that registers a session before it
    /// runs and accepts only the receipt of that session; this crate attaches no rule to it.
    pub context: [u8; 32],
}

impl Statement {
    /// Canonical encoding: `group (2) || suite (2) || time_unix (8) || len (1) || server_name ||
    /// hello_hash || handshake_hash || SHTS || server_cert_digest (32) || req_commit (32) ||
    /// resp_ciphertext_commit (32) || sats_commitment (32) || request_template (32) || context (32)`,
    /// integers big-endian, the three
    /// transcript values each the suite's hash length.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(13 + self.server_name.len() + 3 * 48 + 128);
        v.extend_from_slice(&self.group.id().to_be_bytes());
        v.extend_from_slice(&self.suite.id().to_be_bytes());
        v.extend_from_slice(&self.time_unix.to_be_bytes());
        v.push(u8::try_from(self.server_name.len()).expect("a DNS name is at most 253 bytes"));
        v.extend_from_slice(self.server_name.as_bytes());
        v.extend_from_slice(&self.hello_hash);
        v.extend_from_slice(&self.handshake_hash);
        v.extend_from_slice(&self.server_handshake_traffic_secret);
        v.extend_from_slice(&self.server_cert_digest);
        v.extend_from_slice(&self.req_commit);
        v.extend_from_slice(&self.resp_ciphertext_commit);
        v.extend_from_slice(&self.sats_commitment);
        v.extend_from_slice(&self.request_template);
        v.extend_from_slice(&self.context);
        v
    }

    /// The inverse of [`Statement::to_bytes`]; refuses anything but an exact encoding.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let bad = MpcError::Malformed("statement");
        if b.len() < 13 {
            return Err(bad);
        }
        let group = NamedGroup::from_id(u16::from_be_bytes([b[0], b[1]])).ok_or(MpcError::Malformed("statement group"))?;
        let suite = CipherSuite::from_id(u16::from_be_bytes([b[2], b[3]])).ok_or(MpcError::Malformed("statement suite"))?;
        let time_unix = u64::from_be_bytes(b[4..12].try_into().unwrap());
        let n = usize::from(b[12]);
        let hl = suite.hash().out_len();
        if b.len() != 13 + n + 3 * hl + 192 {
            return Err(bad);
        }
        let server_name = String::from_utf8(b[13..13 + n].to_vec()).map_err(|_| MpcError::Malformed("statement server name"))?;
        let at = 13 + n;
        let field = |i: usize| b[at + i * hl..at + (i + 1) * hl].to_vec();
        let d = at + 3 * hl;
        Ok(Self {
            group,
            suite,
            time_unix,
            server_name,
            hello_hash: field(0),
            handshake_hash: field(1),
            server_handshake_traffic_secret: field(2),
            server_cert_digest: b[d..d + 32].try_into().unwrap(),
            req_commit: b[d + 32..d + 64].try_into().unwrap(),
            resp_ciphertext_commit: b[d + 64..d + 96].try_into().unwrap(),
            sats_commitment: b[d + 96..d + 128].try_into().unwrap(),
            request_template: b[d + 128..d + 160].try_into().unwrap(),
            context: b[d + 160..d + 192].try_into().unwrap(),
        })
    }
}

/// `H(aad, ciphertext, tag)` of one protected record: SHA3-256 over its wire bytes (the five-byte
/// header is the additional data).
#[must_use]
pub fn record_digest(record: &[u8]) -> [u8; 32] {
    sha3_256_parts(&[b"pqtlsn/record", record])
}

/// Extend a record chain: `c_0 = 0`, `c_(i+1) = SHA3-256(label || c_i || record_digest_i)`.
/// Record `i` of a direction is the record with sequence number `i` under that direction's
/// first application traffic secret, so the chain fixes each record's sequence number.
#[must_use]
pub fn extend_record_chain(label: &[u8], prev: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    sha3_256_parts(&[label, prev, digest])
}

/// Domain of the request record chain.
pub const REQUEST_CHAIN: &[u8] = b"pqtlsn/request";
/// Domain of the response record chain.
pub const RESPONSE_CHAIN: &[u8] = b"pqtlsn/response";

/// The request chain extended by one record.
#[must_use]
pub fn extend_request_commitment(prev: &[u8; 32], record: &[u8]) -> [u8; 32] {
    extend_record_chain(REQUEST_CHAIN, prev, &record_digest(record))
}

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

/// The digest a seat attests for a certificate chain: SHA3-256 over the length-prefixed DER
/// certificates in transmitted order.
#[must_use]
pub fn cert_chain_digest(chain: &[Vec<u8>]) -> [u8; 32] {
    let mut parts: Vec<Vec<u8>> = vec![b"pqtlsn/cert-chain".to_vec()];
    for c in chain {
        parts.push((c.len() as u64).to_le_bytes().to_vec());
        parts.push(c.clone());
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    sha3_256_parts(&refs)
}

/// The commitment to the server's encrypted application records: the response chain over them.
#[must_use]
pub fn response_commitment(records: &[Vec<u8>]) -> [u8; 32] {
    records.iter().fold([0u8; 32], |c, r| extend_record_chain(RESPONSE_CHAIN, &c, &record_digest(r)))
}

/// The commitment to a whole list of request records.
#[must_use]
pub fn request_commitment(records: &[Vec<u8>]) -> [u8; 32] {
    records.iter().fold([0u8; 32], |c, r| extend_request_commitment(&c, r))
}

/// Length of the fixed part of the signed message: session, quorum shape, engine, request
/// binding. The committee bitmap (`ceil(N / 8)` bytes) follows, then the share commitments.
pub const SIGNED_HEADER_LEN: usize = 38;

/// Offset of the engine byte in the signed message.
pub const ENGINE_BYTE: usize = 36;

/// Offset of the request-binding byte ([`RequestBinding`]) in the signed message.
pub const BINDING_BYTE: usize = 37;

/// The byte string a seat signs: the session, the quorum shape, the engine, who saw the request
/// reach the server, every seat's share commitment, and the statement. The engine byte
/// ([`KeyExchange::engine_byte`]) names the evaluation core and the key exchange, the binding
/// byte ([`RequestBinding::byte`]) the seat holding the server connection or none; the seat
/// writes both from its own configuration. They do not give the same guarantees (see
/// [`crate::session::Engine`], [`crate::split_hybrid`] and [`RequestBinding`]): a verifier that
/// needs peek resistance reads them with [`SignedMessage::parse`] and refuses
/// [`Engine::Asymmetric`], one that will not rest integrity on X25519 refuses
/// [`KeyExchange::SplitHybrid`], and one that will not trust a single seat for what the server
/// received refuses [`RequestBinding::Seat`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn signed_message(
    sid: &[u8; 32],
    seats: usize,
    threshold: usize,
    engine: Engine,
    key_exchange: KeyExchange,
    binding: RequestBinding,
    committee: &[usize],
    share_commitments: &[[u8; 32]],
    statement: &Statement,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(SIGNED_HEADER_LEN + seats.div_ceil(8) + 32 * share_commitments.len() + 100);
    v.extend_from_slice(sid);
    v.extend_from_slice(&(seats as u16).to_be_bytes());
    v.extend_from_slice(&(threshold as u16).to_be_bytes());
    v.push(key_exchange.engine_byte(engine));
    v.push(binding.byte());
    let mut bitmap = vec![0u8; seats.div_ceil(8)];
    for s in committee {
        bitmap[(s - 1) / 8] |= 1 << ((s - 1) % 8);
    }
    v.extend_from_slice(&bitmap);
    for c in share_commitments {
        v.extend_from_slice(c);
    }
    v.extend_from_slice(&statement.to_bytes());
    v
}

/// A [`signed_message`], parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedMessage {
    pub sid: [u8; 32],
    pub seats: usize,
    pub threshold: usize,
    /// The engine, written by each seat from its own configuration.
    pub engine: Engine,
    /// The key exchange, written in the same byte as the engine.
    pub key_exchange: KeyExchange,
    /// Who saw the request records reach the server.
    pub request_binding: RequestBinding,
    /// The seats that computed with the prover (every seat without a committee), ascending. Each
    /// seat writes it from its own configuration; there are at least `threshold` of them.
    pub committee: Vec<usize>,
    pub share_commitments: Vec<[u8; 32]>,
    pub statement: Statement,
}

impl SignedMessage {
    /// Parse exactly the bytes [`signed_message`] produces.
    pub fn parse(m: &[u8]) -> Result<Self> {
        let bad = MpcError::Malformed("signed message");
        if m.len() < SIGNED_HEADER_LEN {
            return Err(bad);
        }
        let seats = usize::from(u16::from_be_bytes([m[32], m[33]]));
        let threshold = usize::from(u16::from_be_bytes([m[34], m[35]]));
        let (engine, key_exchange) = KeyExchange::from_engine_byte(m[ENGINE_BYTE]).ok_or(MpcError::Malformed("signed engine"))?;
        if seats == 0 || threshold == 0 || threshold > seats || m.len() < SIGNED_HEADER_LEN + 32 * seats {
            return Err(bad);
        }
        let request_binding = RequestBinding::from_byte(m[BINDING_BYTE], seats).ok_or(MpcError::Malformed("signed request binding"))?;
        let start = SIGNED_HEADER_LEN + seats.div_ceil(8);
        let end = start + 32 * seats;
        if m.len() < end {
            return Err(bad);
        }
        let bitmap = &m[SIGNED_HEADER_LEN..start];
        let committee: Vec<usize> = (1..=8 * bitmap.len()).filter(|s| (bitmap[(s - 1) / 8] >> ((s - 1) % 8)) & 1 == 1).collect();
        // A committee names seats of the quorum, at least `threshold` of them (the computation is
        // then as hard to break as the release).
        if committee.len() < threshold || committee.last().is_some_and(|s| *s > seats) {
            return Err(MpcError::Malformed("signed committee"));
        }
        let share_commitments = m[start..end].chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
        let statement = Statement::from_bytes(&m[end..])?;
        let parsed = Self {
            sid: m[..32].try_into().unwrap(),
            seats,
            threshold,
            engine,
            key_exchange,
            request_binding,
            committee,
            share_commitments,
            statement,
        };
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
            self.key_exchange,
            self.request_binding,
            &self.committee,
            &self.share_commitments,
            &self.statement,
        )
    }
}

/// One seat's signature on the signed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatSignature {
    /// Seat index, `0..N`.
    pub seat: usize,
    /// ML-DSA-87 signature under [`STATEMENT_CONTEXT`].
    pub signature: Vec<u8>,
}

/// Number of distinct seats with a valid signature on `message`.
#[must_use]
pub fn count_valid_signatures(seat_keys: &[Vec<u8>], message: &[u8], receipts: &[SeatSignature]) -> usize {
    let mut seen = vec![false; seat_keys.len()];
    for r in receipts {
        if r.seat < seat_keys.len() && !seen[r.seat] && mldsa::verify(&seat_keys[r.seat], message, STATEMENT_CONTEXT, &r.signature) {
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
        if cert_chain_digest(chain) != self.server_cert_digest?
            || pqtlsn_tls::webpki::verify_chain(&self.policy.server_name, chain, time_unix, self.policy.p256_ca_policy, &self.policy.roots).is_err()
        {
            return None;
        }
        // Under the resumption engine a seat never holds the transcript (`crate::resumption`,
        // item 3): it signs zeros there, and the certificate digest is of its own ticket connection.
        let (hello_hash, handshake_hash, shts) = if self.cfg.engine == Engine::Resumption {
            let z = vec![0u8; self.cfg.suite.hash().out_len()];
            (z.clone(), z.clone(), z)
        } else {
            (self.hello_hash.clone()?, self.handshake_hash.clone()?, self.handshake_secrets.as_ref()?.server.clone())
        };
        Some(Statement {
            group: self.cfg.group,
            suite: self.cfg.suite,
            time_unix,
            server_name: self.policy.server_name.clone(),
            hello_hash,
            handshake_hash,
            server_handshake_traffic_secret: shts,
            server_cert_digest: self.server_cert_digest?,
            req_commit: self.request_commit,
            resp_ciphertext_commit: self.resp_commit?,
            sats_commitment: self.sats_commitment?,
            request_template: self.request_template.unwrap_or_default(),
            context: self.cfg.context,
        })
    }

    /// The commit-then-release protocol. Four rounds between the prover and each seat. The prover
    /// names the statement; a seat reads it from the prover and ignores `statement`.
    pub(crate) fn commit_release(&mut self, statement: Option<&Statement>) -> Result<ReleaseOutcome> {
        let cfg = self.cfg;
        let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
        let commitments = self.share_commitments.clone().ok_or(MpcError::Protocol("application keys first"))?;
        let sid = self.party.sid;
        let seat_keys: Vec<Vec<u8>> = self.roster[1..].to_vec();
        let committee = cfg.committee_seats();
        // Seats by seat index, inside the committee or not. A seat outside the committee that has
        // gone away is a seat that did not sign; one inside it would have stopped the computation.
        let recv_seat = |party: &mut crate::party::Party, seat: usize| match party.net.recv_physical(seat) {
            Err(MpcError::PeerAborted) if cfg.outer(seat) => Ok(Vec::new()),
            r => r,
        };
        let send_seat = |party: &mut crate::party::Party, seat: usize, data: Vec<u8>| {
            if cfg.outer(seat) {
                party.net.offer_physical(seat, data);
                Ok(())
            } else {
                party.net.send_physical(seat, data)
            }
        };
        if self.party.net.physical_id() == 0 {
            let mut statement = statement.ok_or(MpcError::Protocol("the prover names the statement"))?.clone();
            if let Some(c) = self.forged_response.filter(|_| self.party.fault == Fault::ForgeResponse) {
                statement.resp_ciphertext_commit = c;
            }
            let statement = &statement;
            let message = signed_message(&sid, seats, t, cfg.engine, cfg.key_exchange, cfg.request_binding(), &committee, &commitments, statement);
            for seat in 1..=seats {
                send_seat(&mut self.party, seat, statement.to_bytes())?;
            }
            // Asymmetric engine: the seat opens its inputs only for a statement it accepts, and
            // signs only after the proof of every garbled stage verifies.
            if let Some(g) = self.gtp.as_mut() {
                g.prover_prove(&mut self.party)?;
            }
            let mut receipts = Vec::new();
            for seat in 0..seats {
                let sig = recv_seat(&mut self.party, seat + 1)?;
                if mldsa::verify(&seat_keys[seat], &message, STATEMENT_CONTEXT, &sig) {
                    receipts.push(SeatSignature { seat, signature: sig });
                }
            }
            let quorum = receipts.len() >= t;
            let mut certificate = if quorum { receipts.clone() } else { Vec::new() };
            if self.party.fault == Fault::ShortCertificate {
                certificate.truncate(t - 1);
            }
            for seat in 1..=seats {
                send_seat(&mut self.party, seat, encode_signatures(&certificate))?;
            }
            let mut released = vec![Vec::new(); seats + 1];
            for seat in 1..=seats {
                released[seat] = recv_seat(&mut self.party, seat)?;
            }
            if !quorum {
                return Ok(ReleaseOutcome::NotReleased("fewer than t seats signed the statement"));
            }
            let hl = cfg.suite.hash().out_len();
            let (mut good, mut rejected) = (Vec::new(), Vec::new());
            for seat in 0..seats {
                let msg = &released[seat + 1];
                if msg.is_empty() {
                    continue; // withheld
                }
                if msg.len() != hl + 32 {
                    rejected.push(seat);
                    continue;
                }
                let (share, salt) = msg.split_at(hl);
                // A seat outside the committee never committed to its share (it learns it only
                // after the computation): its share is checked through the secret's commitment.
                let c = commitment(b"sats-share", &sid, seat + 1, share, salt.try_into().unwrap());
                if cfg.outer(seat + 1) || ct_eq(&c, &commitments[seat]) {
                    good.push((shamir::eval_point(seat), share.to_vec()));
                } else {
                    rejected.push(seat);
                }
            }
            if good.len() < t {
                return Ok(ReleaseOutcome::NotReleased("fewer than t seats released a share"));
            }
            let pad = self.sats_pad.clone().ok_or(MpcError::Protocol("the server traffic secret was already released"))?;
            let committed = self.sats_commitment;
            // The secret the statement commits to, or nothing: a wrong reconstruction beyond the
            // decoding radius is caught here rather than handed to the caller.
            let unpad = |mut secret: Vec<u8>| {
                secret.iter_mut().zip(pad.iter()).for_each(|(s, p)| *s ^= p);
                if Some(sats_commitment(&secret)) == committed {
                    Some(secret)
                } else {
                    secret.zeroize();
                    None
                }
            };
            let decoded = shamir::gao_decode(&good, t);
            let why = if decoded.is_err() { "too many wrong shares" } else { "the reconstructed secret does not match its commitment" };
            let mut found = decoded.ok().and_then(|d| unpad(d.secret).map(|s| (s, d.corrupt)));
            // Unchecked shares beyond the decoding radius (2-of-3: one wrong share among three is
            // beyond it): the `t`-subsets that open to the committed secret, and of those the one
            // whose polynomial agrees with the most shares. Two wrong shares can cancel at zero, so a
            // subset holding them may open too; the true polynomial agrees with every right share.
            if found.is_none() && cfg.committee.is_some() && good.len() <= 16 {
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
            let Some((sats, corrupt)) = found else {
                return Err(MpcError::Reconstruction(why));
            };
            if let Some(mut p) = self.sats_pad.take() {
                p.zeroize();
            }
            let corrected = corrupt.iter().map(|x| usize::from(*x) - 1).collect();
            Ok(ReleaseOutcome::Prover(Release {
                server_application_traffic_secret: sats,
                signatures: receipts,
                signed_message: message,
                rejected_seats: rejected,
                corrected_seats: corrected,
            }))
        } else {
            let stmt_bytes = self.party.net.recv_physical(0)?;
            // A seat signs one statement per session, and only one that matches what it saw.
            // Equal to the seat's own statement at the proposed time, and that time is the seat's
            // own clock within the skew.
            let proposed = Statement::from_bytes(&stmt_bytes).map(|s| s.time_unix).unwrap_or(0);
            let acceptable = self.own_statement(proposed).is_some_and(|own| own.to_bytes() == stmt_bytes)
                && unix_now().abs_diff(proposed) <= STATEMENT_TIME_SKEW
                && self.signed_statement.as_ref().is_none_or(|prev| *prev == stmt_bytes)
                && !self.released
                && self.sats_share.is_some()
                && self.party.fault != Fault::RefuseToSign
                || self.party.fault == Fault::Collude && self.sats_share.is_some();
            // The statement fixes the response commitment, so the inputs can be opened now.
            let acceptable = match self.gtp.as_mut() {
                Some(g) => g.notary_reveal_and_verify(&mut self.party, acceptable)?,
                None => acceptable,
            };
            let message = acceptable
                .then(|| {
                    Statement::from_bytes(&stmt_bytes)
                        .map(|s| signed_message(&sid, seats, t, cfg.engine, cfg.key_exchange, cfg.request_binding(), &committee, &commitments, &s))
                })
                .transpose()?;
            let sig = match &message {
                Some(m) => {
                    self.signed_statement = Some(stmt_bytes.clone());
                    self.identity.sign(m, STATEMENT_CONTEXT)?
                }
                None => Vec::new(),
            };
            self.party.net.send_physical(0, sig)?;
            let cert = self.party.net.recv_physical(0)?;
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
                msg.extend_from_slice(salt);
                self.released = true;
                msg
            } else {
                Vec::new()
            };
            self.party.net.send_physical(0, reply)?;
            Ok(ReleaseOutcome::Seat { signed: message.is_some(), released: quorum })
        }
    }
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
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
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

    #[test]
    fn statement_round_trip_and_receipt_counting() {
        let s = Statement { req_commit: request_commitment(&[b"a".to_vec(), b"bc".to_vec()]), ..statement_with([8; 32], 3) };
        assert_eq!(Statement::from_bytes(&s.to_bytes()).unwrap(), s);
        assert!(Statement::from_bytes(&s.to_bytes()[1..]).is_err());
        assert!(Statement::from_bytes(&[s.to_bytes(), vec![0]].concat()).is_err());
        let s384 = Statement {
            suite: CipherSuite::Aes256GcmSha384,
            hello_hash: vec![4; 48],
            handshake_hash: vec![5; 48],
            server_handshake_traffic_secret: vec![6; 48],
            ..s.clone()
        };
        assert_eq!(Statement::from_bytes(&s384.to_bytes()).unwrap(), s384);
        assert_ne!(request_commitment(&[b"ab".to_vec(), b"c".to_vec()]), s.req_commit);
        // The chains fix order and direction.
        let recs = [b"a".to_vec(), b"bc".to_vec()];
        assert_ne!(response_commitment(&recs), request_commitment(&recs));
        assert_ne!(response_commitment(&recs), response_commitment(&[recs[1].clone(), recs[0].clone()]));
        assert_eq!(unframe_records(&frame_records(&recs)).unwrap(), recs);
        assert!(unframe_records(&frame_records(&recs)[1..]).is_none());

        let mut prg = Prg::new(&[1u8; 32], 0);
        let keys: Vec<mldsa::SigningKey> = (0..3).map(|_| mldsa::SigningKey::generate(&mut prg)).collect();
        let pks: Vec<Vec<u8>> = keys.iter().map(mldsa::SigningKey::public_key).collect();
        let msg = signed_message(&[7; 32], 3, 2, Engine::Authenticated, KeyExchange::Shared, RequestBinding::Prover, &[1, 2, 3], &[[9; 32]; 3], &s);
        let r0 = SeatSignature { seat: 0, signature: keys[0].sign(&msg, STATEMENT_CONTEXT, &mut prg) };
        let r2 = SeatSignature { seat: 2, signature: keys[2].sign(&msg, STATEMENT_CONTEXT, &mut prg) };
        // Duplicates, wrong seats and out-of-range seats do not count.
        let forged = SeatSignature { seat: 1, signature: r0.signature.clone() };
        let far = SeatSignature { seat: 9, signature: r0.signature.clone() };
        assert_eq!(count_valid_signatures(&pks, &msg, &[r0.clone(), r0.clone(), forged, far]), 1);
        assert_eq!(count_valid_signatures(&pks, &msg, &[r0.clone(), r2.clone()]), 2);
        // A signature on another quorum shape or another statement does not count.
        let other = signed_message(&[7; 32], 3, 1, Engine::Authenticated, KeyExchange::Shared, RequestBinding::Prover, &[1, 2, 3], &[[9; 32]; 3], &s);
        assert_eq!(count_valid_signatures(&pks, &other, &[r0.clone(), r2.clone()]), 0);
        // Nor does one relabelled to the other engine: a receipt from the asymmetric engine
        // cannot pass for one from the authenticated engine, or the reverse.
        let relabelled =
            signed_message(&[7; 32], 3, 2, Engine::Asymmetric, KeyExchange::Shared, RequestBinding::Prover, &[1, 2, 3], &[[9; 32]; 3], &s);
        assert_eq!(SignedMessage::parse(&msg).unwrap().engine, Engine::Authenticated);
        assert_eq!(SignedMessage::parse(&relabelled).unwrap().engine, Engine::Asymmetric);
        let parsed = SignedMessage::parse(&msg).unwrap();
        assert_eq!((parsed.seats, parsed.threshold, &parsed.statement), (3, 2, &s));
        assert_eq!(parsed.to_bytes(), msg);
        assert!(SignedMessage::parse(&msg[..msg.len() - 1]).is_err());
        let mut bad_engine = msg.clone();
        bad_engine[ENGINE_BYTE] = 0;
        assert!(SignedMessage::parse(&bad_engine).is_err());
        assert_eq!(relabelled.len(), msg.len());
        assert_eq!(count_valid_signatures(&pks, &relabelled, &[r0.clone(), r2.clone()]), 0);
        let mut flipped = msg.clone();
        flipped[ENGINE_BYTE] = Engine::Asymmetric.id();
        assert_eq!(flipped, relabelled);
        // A receipt from the split-hybrid key exchange cannot pass for one from the shared key
        // exchange under either core, or the reverse.
        for engine in [Engine::Authenticated, Engine::Asymmetric] {
            let split = signed_message(&[7; 32], 3, 2, engine, KeyExchange::SplitHybrid, RequestBinding::Prover, &[1, 2, 3], &[[9; 32]; 3], &s);
            let parsed = SignedMessage::parse(&split).unwrap();
            assert_eq!((parsed.engine, parsed.key_exchange), (engine, KeyExchange::SplitHybrid));
            assert_eq!(count_valid_signatures(&pks, &split, &[r0.clone(), r2.clone()]), 0);
        }
        // Engine byte 5 is the resumption engine; 6 names nothing.
        let mut six = msg.clone();
        six[ENGINE_BYTE] = 6;
        assert!(SignedMessage::parse(&six).is_err());
        // The request binding: none, or one of the seats; a receipt under one cannot pass for the
        // other, and a seat outside the quorum is not a binding.
        assert_eq!(SignedMessage::parse(&msg).unwrap().request_binding, RequestBinding::Prover);
        let wire = signed_message(&[7; 32], 3, 2, Engine::Authenticated, KeyExchange::Shared, RequestBinding::Seat(3), &[1, 2, 3], &[[9; 32]; 3], &s);
        assert_eq!(SignedMessage::parse(&wire).unwrap().request_binding, RequestBinding::Seat(3));
        assert_eq!(count_valid_signatures(&pks, &wire, &[r0.clone(), r2.clone()]), 0);
        let mut far = wire.clone();
        far[BINDING_BYTE] = 4;
        assert!(SignedMessage::parse(&far).is_err());
        assert_eq!(decode_signatures(&encode_signatures(&[r0.clone(), r2.clone()])).unwrap(), vec![r0, r2]);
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
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats, threshold: t });
        cfg.seal_links = false;
        // At most five parties compute: beyond four seats, seats 1..=4 are the committee and the
        // others hold shares the prover checks through the secret's commitment.
        if seats > 4 {
            cfg.committee = Some(crate::session::Committee::new(&[1, 2, 3, 4]).unwrap());
        }
        let (root, chain) = test_chain(not_after);
        let policy = FlightPolicy { roots: pqtlsn_tls::webpki::Roots::Custom(vec![root]), ..FlightPolicy::web("notary.test", 0) };
        let mut s = Session::unprepared(cfg, policy).unwrap();
        let mut prg = Prg::from_os();
        let (sats, pad) = (prg.bytes(32), prg.bytes(32));
        let q: Vec<u8> = sats.iter().zip(&pad).map(|(a, b)| a ^ b).collect();
        let mut shares = shamir::share(&q, t, seats, &mut prg);
        for b in bad {
            shares[*b][7] ^= 0x40;
        }
        let sid = s.parties[0].party.sid;
        let mut coms = Vec::new();
        for (j, share) in shares.into_iter().enumerate() {
            let salt = prg.seed();
            coms.push(commitment(b"sats-share", &sid, j + 1, &share, &salt));
            s.parties[j + 1].sats_share = Some((share, salt));
        }
        for p in &mut s.parties {
            p.share_commitments = Some(coms.clone());
            p.request_commit = REQ;
            p.request_template = Some(TPL);
            p.hello_hash = Some(vec![2; 32]);
            p.handshake_hash = Some(vec![3; 32]);
            p.handshake_secrets = Some(crate::session::HandshakeSecrets { client: vec![4; 32], server: vec![5; 32] });
            p.server_cert_digest = Some(cert_chain_digest(&chain));
            p.server_chain = Some(chain.clone());
            p.resp_commit = Some([RESP; 32]);
            p.sats_commitment = Some(sats_commitment(&sats));
        }
        s.parties[0].sats_pad = Some(pad);
        (s, sats)
    }

    fn statement(s: &Session, resp: u8) -> Statement {
        Statement { server_cert_digest: s.parties[0].server_cert_digest.unwrap(), ..statement_with(s.parties[0].sats_commitment.unwrap(), resp) }
    }

    fn statement_with(sats_commitment: [u8; 32], resp: u8) -> Statement {
        Statement {
            sats_commitment,
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix: unix_now(),
            server_name: "notary.test".into(),
            hello_hash: vec![2; 32],
            handshake_hash: vec![3; 32],
            server_handshake_traffic_secret: vec![5; 32],
            server_cert_digest: [1; 32],
            req_commit: REQ,
            resp_ciphertext_commit: [resp; 32],
            request_template: TPL,
            context: [0; 32],
        }
    }

    #[test]
    fn a_quorum_releases_and_the_receipts_verify() {
        let (mut s, sats) = synthetic(5, 3, &[]);
        let r = s.commit_and_release(&statement(&s, RESP)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        assert_eq!(r.signatures.len(), 5);
        assert!(r.rejected_seats.is_empty() && r.corrected_seats.is_empty());
        verify_release(&s.seat_keys(), 3, &r).unwrap();
        assert!(verify_release(&s.seat_keys(), 6, &r).is_err());
        assert_eq!(s.phases.last().unwrap().traffic.rounds, 4);
    }

    #[test]
    fn anti_reroll_one_statement_per_session() {
        let (mut s, _) = synthetic(3, 2, &[]);
        s.commit_and_release(&statement(&s, 1)).unwrap();
        // The prover has read the response and would like a different one attested.
        assert_eq!(s.commit_and_release(&statement(&s, 2)).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        // Even the same statement is not signed twice once shares are out.
        assert!(s.commit_and_release(&statement(&s, 1)).is_err());
        assert!(s.parties[1..].iter().all(|p| p.released));
    }

    #[test]
    fn nothing_is_released_below_the_threshold() {
        // Three of five seats refuse: two signatures, threshold three.
        let (mut s, sats) = synthetic(5, 3, &[]);
        for seat in [1, 3, 4] {
            s.parties[seat + 1].party.fault = Fault::RefuseToSign;
        }
        assert_eq!(s.commit_and_release(&statement(&s, 1)).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        assert!(s.parties[1..].iter().all(|p| !p.released));
        // The two seats that signed statement 1 will not sign statement 2 ...
        s.parties[2].party.fault = Fault::None;
        s.parties[4].party.fault = Fault::None;
        s.parties[5].party.fault = Fault::None;
        // ... but the session can still complete statement 1 once enough seats agree.
        let r = s.commit_and_release(&statement(&s, 1)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
    }

    #[test]
    fn seats_that_signed_one_statement_refuse_another() {
        let (mut s, _) = synthetic(5, 3, &[]);
        for seat in [2, 3, 4] {
            s.parties[seat + 1].party.fault = Fault::RefuseToSign;
        }
        assert!(s.commit_and_release(&statement(&s, 1)).is_err()); // seats 0 and 1 are now bound to statement 1
        for p in &mut s.parties {
            p.party.fault = Fault::None;
        }
        // Seats 2, 3 and 4 hold a different response (and so would sign statement 2); seats 0
        // and 1 are bound to statement 1.
        for seat in [2, 3, 4] {
            s.parties[seat + 1].resp_commit = Some([2; 32]);
        }
        let r = s.commit_and_release(&statement(&s, 2)).unwrap();
        let signers: Vec<usize> = r.signatures.iter().map(|x| x.seat).collect();
        assert_eq!(signers, vec![2, 3, 4]);
        assert!(!s.parties[1].released && !s.parties[2].released);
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
            Statement { hello_hash: vec![9; 32], ..base.clone() },
            Statement { handshake_hash: vec![9; 32], ..base.clone() },
            Statement { server_handshake_traffic_secret: vec![9; 32], ..base.clone() },
            Statement { server_cert_digest: [9; 32], ..base.clone() },
            Statement { resp_ciphertext_commit: [9; 32], ..base.clone() },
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
        s.parties[1].server_cert_digest = None;
        s.parties[2].server_cert_digest = None;
        assert!(s.commit_and_release(&honest).is_err());
        s.parties[1].server_cert_digest = s.parties[0].server_cert_digest;
        s.parties[2].server_cert_digest = s.parties[0].server_cert_digest;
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
    fn a_wrongly_committed_share_is_corrected_by_reed_solomon_decoding() {
        // N = 7, t = 5: one wrong share among seven is within the decoding radius.
        let (mut s, sats) = synthetic(7, 4, &[4]);
        let r = s.commit_and_release(&statement(&s, 1)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        assert_eq!(r.corrected_seats, vec![4]);
        assert!(r.rejected_seats.is_empty());
        // Two wrong shares among seven are beyond the decoding radius (one); the subset search,
        // checked by the secret's commitment, still finds four right shares and names the two.
        let (mut s, sats) = synthetic(7, 4, &[1, 4]);
        let r = s.commit_and_release(&statement(&s, 1)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        assert_eq!(r.corrected_seats, vec![1, 4]);
        // With four wrong, no four right shares remain.
        let (mut s, _) = synthetic(7, 4, &[0, 1, 4, 6]);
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
