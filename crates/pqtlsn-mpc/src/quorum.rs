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
use crate::split_hybrid::KeyExchange;
use pqtlsn_crypto::ct::ct_eq;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_sol_wire::statement::{Statement as WireStatement, STATEMENT_LEN};
use pqtlsn_sol_wire::Keccak;
use zeroize::Zeroize;

/// ML-DSA context string of statement signatures.
pub const STATEMENT_CONTEXT: &[u8] = b"pqtlsn/statement/v6";

/// How far the statement's time may be from a seat's clock, in seconds, for the seat to sign.
pub const STATEMENT_TIME_SKEW: u64 = 120;

/// Domain of [`sats_commitment`].
pub const SATS_COMMITMENT_DOMAIN: &[u8] = pqtlsn_sol_wire::digest::SATS_DOMAIN;

/// `Keccak-256("pqtlsn/sats" || SATS_0)` ([`pqtlsn_sol_wire::digest::sats_commitment`], `0x01`
/// padding as Solana's `sol_keccak256` computes it): the commitment to
/// `server_application_traffic_secret_0` that the application stage outputs to every party and
/// the statement carries, so a disclosed secret is bound by the seats' signatures and a verifier
/// (a Solana program among them, in one syscall) never has to search for a key under which the
/// records happen to open (neither TLS 1.3 AEAD is key-committing). One Keccak-f in the
/// computation (38,400 AND gates; the Lean-emitted stage programs, `appStage_eval`,
/// `app384_eval`, `a1_eval`, `satsCommit_eval`). It hides a uniform 256- or 384-bit secret in the
/// random-oracle model.
#[must_use]
pub fn sats_commitment(sats: &[u8]) -> [u8; 32] {
    pqtlsn_sol_wire::digest::sats_commitment(&pqtlsn_crypto::keccak::Keccak256, sats)
}

/// `Keccak-256("pqtlsn/pad" || pad || salt)` ([`pqtlsn_sol_wire::digest::pad_commitment`]): under
/// chain-ordered release, the commitment to the prover's pad on `SATS_0`, which the application
/// stage outputs to every party (`PqTlsn.Circuit.Release.padCommit_eval`) and the statement
/// carries. The prover posts the pad and the salt with its response commitment and the program
/// refuses them unless they open it.
#[must_use]
pub fn pad_commitment(pad: &[u8], salt: &[u8; 32]) -> [u8; 32] {
    pqtlsn_sol_wire::digest::pad_commitment(&pqtlsn_crypto::keccak::Keccak256, pad, salt)
}

/// [`pqtlsn_sol_wire::digest::seat_keys`] of `SHA3-256` of each key in `keys` (the seats' ML-DSA-87
/// verification keys, by seat index): what a seat writes from its own roster and a receipt's
/// carried keys must hash to (sol-review-2 G2).
#[must_use]
pub fn seat_keys_digest(keys: &[Vec<u8>]) -> [u8; 32] {
    let digests: Vec<[u8; 32]> = keys.iter().map(|k| pqtlsn_crypto::keccak::sha3_256(k)).collect();
    pqtlsn_sol_wire::digest::seat_keys(&Keccak256, &digests)
}

/// What the notary seats attest. Every field is a value each seat computed itself, or (the chain
/// fields) read from the chain it watches.
///
/// The transcript fields are what a later proof about record contents needs (the fields a zkTLS
/// session notary signs over a record: server name, both transcript hashes, SHTS, the record's
/// sequence number and the record): a proof that some handshake secret derives `SHTS` under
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
    /// [`server_key_digest`] of the chain each seat verified itself: SHA-256 of the leaf
    /// certificate's SubjectPublicKeyInfo, the key a consumer pins on-chain together with the name
    /// ([`pqtlsn_sol_wire::digest::server_id`]).
    pub server_key: [u8; 32],
    /// [`request_commitment`] of the request records the session produced.
    pub req_commit: [u8; 32],
    /// [`response_commitment`] of the response records each seat holds, fixed before anyone can
    /// decrypt them; zero under [`ReleaseOrder::ChainOrdered`], where the commitment is on-chain.
    pub resp_ciphertext_commit: [u8; 32],
    /// [`sats_commitment`] of the secret the seats release.
    pub sats_commitment: [u8; 32],
    /// Under [`ReleaseOrder::ChainOrdered`], [`pad_commitment`] of the prover's pad on that secret
    /// and its salt, output by the application stage; zero otherwise.
    pub pad_commitment: [u8; 32],
    /// [`seat_keys_digest`] of every seat's ML-DSA-87 key, by seat index, as the session's roster
    /// holds them.
    pub seat_keys: [u8; 32],
    /// [`pqtlsn_tls::request::template_digest`] of the request as every seat checked it: the
    /// public bytes, and where the private bytes are with their class. All zero if the session
    /// sent no request. A verifier given the template sees exactly what was asked.
    pub request_template: [u8; 32],
    /// The application context ([`crate::session::Config::context`]): opaque bytes every party
    /// held before key generation; under chain-ordered release the request account the session
    /// was registered under.
    pub context: [u8; 32],
    /// When the seats release ([`crate::session::Config::release`]).
    pub release: ReleaseOrder,
    /// Under chain-ordered release, the program, cluster and submitter the seat read from the chain
    /// it watches; zero otherwise.
    pub chain: ChainBinding,
}

pub use pqtlsn_sol_wire::statement::Release as ReleaseOrder;

/// The chain a chain-ordered statement is for: the program that may consume it, the cluster's
/// genesis hash, and the Solana key allowed to post the response commitment. All zero off-chain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChainBinding {
    pub program_id: [u8; 32],
    pub genesis: [u8; 32],
    pub submitter: [u8; 32],
}

/// The commitment over one direction's records ([`pqtlsn_sol_wire::records`]): a Merkle tree of
/// each record's header-and-tag and its 64-byte ciphertext chunks, so a Solana program can stream
/// it from record 0. `None` if a record is not a protected TLS 1.3 record.
#[must_use]
pub fn records_commitment(domain: &[u8], sid: &[u8; 32], records: &[Vec<u8>]) -> Option<[u8; 32]> {
    pqtlsn_sol_wire::records::commitment(&Keccak256, domain, sid, records.iter().map(Vec::as_slice)).ok()
}

/// [`records_commitment`] of the request records.
#[must_use]
pub fn request_commitment(sid: &[u8; 32], records: &[Vec<u8>]) -> Option<[u8; 32]> {
    records_commitment(pqtlsn_sol_wire::records::REQUEST_DOMAIN, sid, records)
}

/// [`records_commitment`] of the response records.
#[must_use]
pub fn response_commitment(sid: &[u8; 32], records: &[Vec<u8>]) -> Option<[u8; 32]> {
    records_commitment(pqtlsn_sol_wire::records::RESPONSE_DOMAIN, sid, records)
}

/// Under chain-ordered release, the commitment the program fixes when the prover seals the
/// uploaded response (design D11): `Keccak-256` of the records as the wire carried them,
/// concatenated (`pqtlsn_sol_wire::records::buffer_commitment`). `None` unless the records are what
/// `Seal` accepts: application-data headers of record lengths, tiling the buffer.
#[must_use]
pub fn chain_response_commitment(records: &[Vec<u8>]) -> Option<[u8; 32]> {
    pqtlsn_sol_wire::records::tile(&records.concat())?;
    Some(pqtlsn_sol_wire::records::buffer_commitment(&Keccak256, &records.iter().map(Vec::as_slice).collect::<Vec<_>>()))
}

/// The root of record `i`'s own tree (its header-and-tag leaf and its chunk leaves): what a proof
/// about one record's contents starts from. `None` if it is not a protected record.
#[must_use]
pub fn record_root(i: u32, record: &[u8]) -> Option<[u8; 32]> {
    use pqtlsn_sol_wire::merkle::Frontier;
    use pqtlsn_sol_wire::records::{chunk_leaf, header_leaf, split, CHUNK, RECORD_DEPTH};
    let (header, ct, tag) = split(record)?;
    let mut f = Frontier::<RECORD_DEPTH>::new();
    let mut ok = f.push(&Keccak256, header_leaf(&Keccak256, i, &header, &tag));
    for (j, c) in ct.chunks(CHUNK).enumerate() {
        ok &= f.push(&Keccak256, chunk_leaf(&Keccak256, i, j as u32, c));
    }
    ok.then(|| f.root(&Keccak256))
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

/// SHA-256 of the leaf certificate's SubjectPublicKeyInfo: the server key a seat attests
/// ([`Statement::server_key`]). `None` if the chain is empty or its leaf does not parse.
#[must_use]
pub fn server_key_digest(chain: &[Vec<u8>]) -> Option<[u8; 32]> {
    pqtlsn_tls::webpki::leaf_spki_sha256(chain.first()?)
}

/// Length of the signed part of a signed message: the fixed statement `H_C`
/// ([`pqtlsn_sol_wire::statement`]).
pub const SIGNED_LEN: usize = STATEMENT_LEN;

/// The bytes the seats sign of a [`signed_message`]: its first [`SIGNED_LEN`] bytes, the
/// statement `H_C`. ML-DSA-87 signs them under [`STATEMENT_CONTEXT`]; a seat's Jorts key signs
/// their Keccak-256 ([`statement_digest`]). `None` if the message is shorter.
#[must_use]
pub fn signed_part(message: &[u8]) -> Option<&[u8; SIGNED_LEN]> {
    message.get(..SIGNED_LEN)?.try_into().ok()
}

/// `D = Keccak-256(H_C)`: what a seat's Jorts Everyday80 key signs and the program stores.
#[must_use]
pub fn statement_digest(message: &[u8]) -> Option<[u8; 32]> {
    signed_part(message).map(|h| Keccak256.hash(h))
}

/// The byte string a seat signs and the receipt carries:
///
/// `H_C (434) || len (1) || server_name || hello_hash || handshake_hash || SHTS || server_key (32)
/// || N x share commitment (32)`
///
/// `H_C` ([`pqtlsn_sol_wire::statement::Statement`]) is every value fixed-width, with the
/// variable values present as digests (`server_id`, `transcript_id`, `share_root`); the tail is
/// their preimage, which [`SignedMessage::parse`] checks against them, so the seats sign only `H_C`
/// ([`signed_part`]) and one format serves the Solana program (which needs only `H_C`) and
/// verifiers off-chain (which read the tail). `H_C` names the engine and key exchange
/// ([`KeyExchange::engine_byte`]), the seat holding the server connection or none
/// ([`RequestBinding::byte`]), the request split and the quorum shape; each seat
/// writes them from its own configuration. They do not give the same guarantees (see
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
    split: RequestSplit,
    share_commitments: &[[u8; 32]],
    statement: &Statement,
) -> Vec<u8> {
    let h = Keccak256;
    let st = statement;
    let wire = WireStatement {
        program_id: st.chain.program_id,
        genesis: st.chain.genesis,
        sid: *sid,
        request_account: st.context,
        group: st.group.id(),
        suite: st.suite.id(),
        engine: key_exchange.engine_byte(engine),
        binding: binding.byte(),
        split: split.id(),
        seats: u8::try_from(seats).expect("at most 199 seats"),
        threshold: u8::try_from(threshold).expect("at most 199 seats"),
        release: st.release,
        time_unix: st.time_unix,
        server_id: pqtlsn_sol_wire::digest::server_id(&h, st.server_name.as_bytes(), &st.server_key).expect("a DNS name is at most 253 bytes"),
        transcript_id: pqtlsn_sol_wire::digest::transcript_id(&h, &st.hello_hash, &st.handshake_hash, &st.server_handshake_traffic_secret)
            .expect("the three transcript values have the suite's hash length"),
        sats_commit: st.sats_commitment,
        template: st.request_template,
        req_commit: st.req_commit,
        resp_commit: st.resp_ciphertext_commit,
        share_root: pqtlsn_sol_wire::digest::share_root(&h, share_commitments),
        submitter: st.chain.submitter,
        pad_commit: st.pad_commitment,
        seat_keys: st.seat_keys,
    };
    let mut v = wire.to_bytes().to_vec();
    v.push(u8::try_from(st.server_name.len()).expect("a DNS name is at most 253 bytes"));
    v.extend_from_slice(st.server_name.as_bytes());
    v.extend_from_slice(&st.hello_hash);
    v.extend_from_slice(&st.handshake_hash);
    v.extend_from_slice(&st.server_handshake_traffic_secret);
    v.extend_from_slice(&st.server_key);
    for c in share_commitments {
        v.extend_from_slice(c);
    }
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
    /// Where the request bytes were encrypted ([`crate::keyupdate`]).
    pub request_split: RequestSplit,
    pub share_commitments: Vec<[u8; 32]>,
    pub statement: Statement,
}

impl SignedMessage {
    /// Parse exactly the bytes [`signed_message`] produces: `H_C` as
    /// [`pqtlsn_sol_wire::statement::Statement::from_bytes`] accepts it, and a tail whose digests
    /// are the ones `H_C` carries.
    pub fn parse(m: &[u8]) -> Result<Self> {
        let bad = MpcError::Malformed("signed message");
        let head = signed_part(m).ok_or(bad.clone())?;
        let w = WireStatement::from_bytes(head).map_err(|_| MpcError::Malformed("signed statement"))?;
        let group = NamedGroup::from_id(w.group).ok_or(MpcError::Malformed("statement group"))?;
        let suite = CipherSuite::from_id(w.suite).ok_or(MpcError::Malformed("statement suite"))?;
        let (engine, key_exchange) = KeyExchange::from_engine_byte(w.engine).ok_or(MpcError::Malformed("signed engine"))?;
        let seats = usize::from(w.seats);
        let threshold = usize::from(w.threshold);
        let request_binding = RequestBinding::from_byte(w.binding, seats).ok_or(MpcError::Malformed("signed request binding"))?;
        let request_split = RequestSplit::from_id(w.split).ok_or(MpcError::Malformed("signed request split"))?;
        let hl = suite.hash().out_len();
        let tail = &m[SIGNED_LEN..];
        let n = usize::from(*tail.first().ok_or(bad.clone())?);
        if tail.len() != 1 + n + 3 * hl + 32 + 32 * seats {
            return Err(bad);
        }
        let server_name = String::from_utf8(tail[1..1 + n].to_vec()).map_err(|_| MpcError::Malformed("statement server name"))?;
        let at = 1 + n;
        let field = |i: usize| tail[at + i * hl..at + (i + 1) * hl].to_vec();
        let (hello_hash, handshake_hash, shts) = (field(0), field(1), field(2));
        let k = at + 3 * hl;
        let server_key: [u8; 32] = tail[k..k + 32].try_into().unwrap();
        let share_commitments: Vec<[u8; 32]> = tail[k + 32..].chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
        let h = Keccak256;
        if pqtlsn_sol_wire::digest::server_id(&h, server_name.as_bytes(), &server_key) != Some(w.server_id)
            || pqtlsn_sol_wire::digest::transcript_id(&h, &hello_hash, &handshake_hash, &shts) != Some(w.transcript_id)
            || pqtlsn_sol_wire::digest::share_root(&h, &share_commitments) != w.share_root
        {
            return Err(MpcError::Malformed("the signed statement's digests do not match the values carried"));
        }
        let statement = Statement {
            group,
            suite,
            time_unix: w.time_unix,
            server_name,
            hello_hash,
            handshake_hash,
            server_handshake_traffic_secret: shts,
            server_key,
            req_commit: w.req_commit,
            resp_ciphertext_commit: w.resp_commit,
            sats_commitment: w.sats_commit,
            pad_commitment: w.pad_commit,
            seat_keys: w.seat_keys,
            request_template: w.template,
            context: w.request_account,
            release: w.release,
            chain: ChainBinding { program_id: w.program_id, genesis: w.genesis, submitter: w.submitter },
        };
        let parsed = Self { sid: w.sid, seats, threshold, engine, key_exchange, request_binding, request_split, share_commitments, statement };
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
            self.request_split,
            &self.share_commitments,
            &self.statement,
        )
    }
}

/// One seat's signatures on the signed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatSignature {
    /// Seat index, `0..N`.
    pub seat: usize,
    /// ML-DSA-87 signature on [`signed_part`] under [`STATEMENT_CONTEXT`].
    pub signature: Vec<u8>,
    /// Jorts Everyday80 signature ([`pqtlsn_sol_wire::jorts`]) on [`statement_digest`], from a seat
    /// that holds such a key: what the Solana program verifies. Empty otherwise.
    pub jorts: Vec<u8>,
}

/// Number of distinct seats with a valid ML-DSA-87 signature on `message`'s signed part.
#[must_use]
pub fn count_valid_signatures(seat_keys: &[Vec<u8>], message: &[u8], receipts: &[SeatSignature]) -> usize {
    let Some(signed) = signed_part(message) else { return 0 };
    let mut seen = vec![false; seat_keys.len()];
    for r in receipts {
        if r.seat < seat_keys.len() && !seen[r.seat] && mldsa::verify(&seat_keys[r.seat], signed, STATEMENT_CONTEXT, &r.signature) {
            seen[r.seat] = true;
        }
    }
    seen.iter().filter(|s| **s).count()
}

/// What a seat sends the prover: its ML-DSA-87 signature, then its Jorts signature if it has a key.
fn encode_seat_signature(mldsa_sig: &[u8], jorts: &[u8]) -> Vec<u8> {
    [mldsa_sig, jorts].concat()
}

fn decode_seat_signature(b: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    match b.len() {
        n if n == mldsa::SIG_LEN => Some((b.to_vec(), Vec::new())),
        n if n == mldsa::SIG_LEN + pqtlsn_sol_wire::jorts::SIG_LEN => Some((b[..mldsa::SIG_LEN].to_vec(), b[mldsa::SIG_LEN..].to_vec())),
        _ => None,
    }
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
    Ok(b.chunks_exact(item)
        .map(|c| SeatSignature { seat: usize::from(u16::from_be_bytes([c[0], c[1]])), signature: c[2..].to_vec(), jorts: Vec::new() })
        .collect())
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
        if server_key_digest(chain)? != self.server_key?
            || pqtlsn_tls::webpki::verify_chain(&self.policy.server_name, chain, time_unix, self.policy.p256_ca_policy, &self.policy.roots).is_err()
        {
            return None;
        }
        // Under the resumption engine a seat never holds the transcript (`crate::resumption`,
        // item 3): it signs zeros there, and the server key is from its own ticket connection.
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
            server_key: self.server_key?,
            req_commit: self.request_commit()?,
            resp_ciphertext_commit: self.resp_commit?,
            sats_commitment: self.sats_commitment?,
            pad_commitment: if self.cfg.release == ReleaseOrder::ChainOrdered { self.pad_commitment? } else { [0; 32] },
            seat_keys: seat_keys_digest(&self.roster[1..]),
            request_template: self.request_template.unwrap_or_default(),
            context: self.cfg.context,
            release: self.cfg.release,
            chain: self.chain_binding().ok()?,
        })
    }

    /// The commitment to this party's request records ([`request_commitment`]).
    pub(crate) fn request_commit(&self) -> Option<[u8; 32]> {
        request_commitment(&self.party.sid, &self.request_records)
    }

    /// Under chain-ordered release, the program, cluster and submitter this party reads from the
    /// chain it watches (the request account [`crate::session::Config::context`]); all zero
    /// otherwise.
    pub(crate) fn chain_binding(&self) -> Result<ChainBinding> {
        if self.cfg.release != ReleaseOrder::ChainOrdered {
            return Ok(ChainBinding::default());
        }
        let view = self.chain.as_deref().ok_or(MpcError::Refused("chain-ordered release without a chain to watch"))?;
        let reg = view
            .account(&self.cfg.context)?
            .as_deref()
            .and_then(crate::chain::Registration::read)
            .ok_or(MpcError::Refused("the context is not a request account of the program"))?;
        let c = view.cluster();
        Ok(ChainBinding { program_id: c.program_id, genesis: c.genesis, submitter: reg.submitter })
    }

    /// Seat, chain-ordered release: the request account holds the digest of `message`, as a view
    /// that suffices for this session's quorum reads it ([`crate::chain::reads_suffice`]: for
    /// `t < n`, finalized and from two agreeing sources), before the deadline
    /// ([`crate::chain::wait_committed`]); the account as read then.
    fn chain_committed(&self, message: &[u8]) -> Result<crate::chain::Registration> {
        let view = self.chain.as_deref().ok_or(MpcError::Refused("chain-ordered release without a chain to watch"))?;
        crate::chain::reads_suffice(self.cfg.mode.seats(), self.cfg.mode.threshold(), view.reads())?;
        let digest = statement_digest(message).ok_or(MpcError::Malformed("statement"))?;
        crate::chain::wait_committed(view, &self.cfg.context, &digest, self.chain_poll.0, self.chain_poll.1)
    }

    /// Seat, chain-ordered release: post this seat's own release for the statement `message`,
    /// over the commitment `reg` it read. The request's seat set must list this seat's key and
    /// owner at its index ([`crate::chain::check_seat`]); the signature is journaled before it
    /// leaves ([`crate::identity::JortsSeat::release`]), once per request account and statement,
    /// and posted again until the account shows it ([`crate::chain::post_until_seen`]).
    fn post_release(&mut self, message: &[u8], reg: &crate::chain::Registration) -> Result<()> {
        use pqtlsn_sol_wire::release::{SeatRelease, SHARE_LEN};
        let view = self.chain.clone().ok_or(MpcError::Refused("chain-ordered release without a chain to watch"))?;
        let (releaser, owner) = self.releaser.clone().ok_or(MpcError::Refused("chain-ordered release without a way to post it"))?;
        let seat = self.party.net.id() - 1;
        let pk = self.identity.jorts_public_key().ok_or(MpcError::Refused("this seat holds no Jorts key"))?;
        crate::chain::check_seat(&*view, reg, seat, &pk, &owner)?;
        let (share, _) = self.sats_share.as_ref().ok_or(MpcError::Protocol("no share to release"))?;
        let mut share: [u8; SHARE_LEN] = share.as_slice().try_into().map_err(|_| MpcError::Refused("the program opens SHA-256 suites only"))?;
        if self.party.fault == Fault::WrongShareRelease {
            share[0] ^= 1;
        }
        let rel = SeatRelease {
            program_id: view.cluster().program_id,
            request: self.cfg.context,
            statement_digest: statement_digest(message).ok_or(MpcError::Malformed("statement"))?,
            resp_commit: reg.resp_commit,
            n_records: reg.n_records,
            seat: u8::try_from(seat).map_err(|_| MpcError::Refused("seat index"))?,
            share,
        };
        let sig = self.identity.release_jorts(message, &rel)?;
        // Posted is what the account shows, not what one post returned.
        let end = pqtlsn_sol_wire::account::request::release_end(reg.deadline_slot, reg.commit_slot);
        let (poll, timeout) = self.chain_poll;
        crate::chain::post_until_seen(&*view, &*releaser, &self.cfg.context, rel.seat, &share, &sig, end, poll, crate::chain::REPOST_AFTER, timeout)?;
        self.released = true;
        Ok(())
    }

    /// The commit-then-release protocol. Four rounds between the prover and each seat. The prover
    /// names the statement; a seat reads it from the prover and ignores `statement`.
    pub(crate) fn commit_release(&mut self, statement: Option<&Statement>) -> Result<ReleaseOutcome> {
        let cfg = self.cfg;
        let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
        let commitments = self.share_commitments.clone().ok_or(MpcError::Protocol("application keys first"))?;
        let sid = self.party.sid;
        let seat_keys: Vec<Vec<u8>> = self.roster[1..].to_vec();
        if self.party.net.id() == 0 {
            let mut statement = statement.ok_or(MpcError::Protocol("the prover names the statement"))?.clone();
            if let Some(c) = self.forged_response.filter(|_| self.party.fault == Fault::ForgeResponse) {
                statement.resp_ciphertext_commit = c;
            }
            let statement = &statement;
            let message =
                signed_message(&sid, seats, t, cfg.engine, cfg.key_exchange, cfg.request_binding(), cfg.request_split, &commitments, statement);
            for seat in 1..=seats {
                self.party.net.send(seat, message.clone())?;
            }
            // Chain-ordered release: the seats wait for this commitment, finalized, before they
            // open anything, sign or release.
            if cfg.release == ReleaseOrder::ChainOrdered {
                let (resp, records) = self.chain_response.as_ref().ok_or(MpcError::Protocol("the response is not committed"))?;
                let committer = self.committer.clone().ok_or(MpcError::Refused("chain-ordered release without a way to commit"))?;
                let pad: [u8; 32] =
                    self.sats_pad.as_deref().and_then(|p| p.try_into().ok()).ok_or(MpcError::Refused("the program opens SHA-256 suites only"))?;
                let salt = self.pad_salt.ok_or(MpcError::Protocol("no pad commitment"))?;
                committer.commit(signed_part(&message).expect("a whole message"), resp, records, &pad, &salt)?;
            }
            // Asymmetric engine: the seat opens its inputs only for a statement it accepts, and
            // signs only after the proof of every garbled stage verifies.
            if let Some(g) = self.gtp.as_mut() {
                g.prover_prove(&mut self.party)?;
            }
            let mut receipts = Vec::new();
            for seat in 0..seats {
                let got = self.party.net.recv(seat + 1)?;
                let Some((sig, jorts)) = decode_seat_signature(&got) else { continue };
                if mldsa::verify(&seat_keys[seat], signed_part(&message).expect("a whole message"), STATEMENT_CONTEXT, &sig) {
                    // Under chain order a seat's Jorts signature is its release, which it posts
                    // itself; nothing Jorts comes here.
                    receipts.push(SeatSignature { seat, signature: sig, jorts });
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
                let c = commitment(b"sats-share", &sid, seat + 1, share, salt.try_into().unwrap());
                if ct_eq(&c, &commitments[seat]) {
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
            // Wrongly committed shares beyond the decoding radius (at most four seats: the radius
            // is zero): the `t`-subsets that open to the committed secret, and of those the one
            // whose polynomial agrees with the most shares. Two wrong shares can cancel at zero, so a
            // subset holding them may open too; the true polynomial agrees with every right share.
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
            let stmt_bytes = self.party.net.recv(0)?;
            // A seat signs one statement per session, and only one that matches what it saw.
            // Equal to the seat's own statement at the proposed time, and that time is the seat's
            // own clock within the skew.
            let proposed = SignedMessage::parse(&stmt_bytes).map(|m| m.statement.time_unix).unwrap_or(0);
            let own_message = |own: &Statement| {
                signed_message(&sid, seats, t, cfg.engine, cfg.key_exchange, cfg.request_binding(), cfg.request_split, &commitments, own)
            };
            let acceptable = self.own_statement(proposed).is_some_and(|own| own_message(&own) == stmt_bytes)
                && unix_now().abs_diff(proposed) <= STATEMENT_TIME_SKEW
                && self.signed_statement.as_ref().is_none_or(|prev| *prev == stmt_bytes)
                && !self.released
                && self.sats_share.is_some()
                && self.party.fault != Fault::RefuseToSign
                || self.party.fault == Fault::Collude && self.sats_share.is_some();
            // Chain-ordered release: the request is one joint record (nothing for the prover to
            // withhold), or a split whose tail is proved to the prover or held by it, which
            // `Config::check` admits and the signed split byte names (the prover can then withhold
            // a suffix of the records, as with any split); and the statement's digest committed
            // for the request account, finalized, before anything is opened or signed
            // (`crate::chain`).
            let request_shape = match cfg.request_split {
                RequestSplit::Joint => self.request_records.len() == 1,
                RequestSplit::ProvedTail { .. } | RequestSplit::ProverTail { .. } => !self.request_records.is_empty(),
                RequestSplit::KeyUpdate { .. } => false,
            };
            let mut reg = None;
            let acceptable = acceptable
                && (cfg.release != ReleaseOrder::ChainOrdered || request_shape && self.chain_committed(&stmt_bytes).map(|r| reg = Some(r)).is_ok());
            // The statement (or, under chain order, the finalized commitment) fixes the response,
            // so the inputs can be opened now.
            let acceptable = match self.gtp.as_mut() {
                Some(g) => g.notary_reveal_and_verify(&mut self.party, acceptable)?,
                None => acceptable,
            };
            // Chain order: this seat posts its own release (its share and its signature over the
            // commitment it read) before anything goes to the prover.
            let acceptable = acceptable
                && match reg {
                    Some(r) => self.post_release(&stmt_bytes, &r).is_ok(),
                    None => true,
                };
            let message = acceptable.then(|| stmt_bytes.clone());
            let sig = match &message {
                Some(m) => {
                    self.signed_statement = Some(stmt_bytes.clone());
                    encode_seat_signature(&self.identity.sign(m, STATEMENT_CONTEXT)?, &[])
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
        let sm = |t: usize, e: Engine, kx: KeyExchange, b: RequestBinding, st: &Statement| {
            signed_message(&[7; 32], 3, t, e, kx, b, RequestSplit::Joint, &[[9; 32]; 3], st)
        };
        let msg = sm(2, Engine::Authenticated, KeyExchange::Shared, RequestBinding::Prover, &s);
        let parsed = SignedMessage::parse(&msg).unwrap();
        assert_eq!((parsed.seats, parsed.threshold, &parsed.statement), (3, 2, &s));
        assert_eq!(parsed.to_bytes(), msg);
        assert!(SignedMessage::parse(&msg[..msg.len() - 1]).is_err());
        assert!(SignedMessage::parse(&[msg.clone(), vec![0]].concat()).is_err());
        // SHA-384 transcript values round-trip too.
        let s384 = Statement {
            suite: CipherSuite::Aes256GcmSha384,
            hello_hash: vec![4; 48],
            handshake_hash: vec![5; 48],
            server_handshake_traffic_secret: vec![6; 48],
            ..s.clone()
        };
        let m384 = sm(2, Engine::Authenticated, KeyExchange::Shared, RequestBinding::Prover, &s384);
        assert_eq!(SignedMessage::parse(&m384).unwrap().statement, s384);
        // The preimage is bound by the signed digests: a changed name, transcript value, server
        // key or share commitment in the tail is refused, though the signed part is untouched.
        for at in [SIGNED_LEN + 1, SIGNED_LEN + 20, msg.len() - 40, msg.len() - 1] {
            let mut t = msg.clone();
            t[at] ^= 1;
            assert!(SignedMessage::parse(&t).is_err(), "tail byte {at}");
        }
        let sign = |k: &mldsa::SigningKey, m: &[u8], prg: &mut Prg| k.sign(signed_part(m).unwrap(), STATEMENT_CONTEXT, prg);
        let r0 = SeatSignature { seat: 0, signature: sign(&keys[0], &msg, &mut prg), jorts: Vec::new() };
        let r2 = SeatSignature { seat: 2, signature: sign(&keys[2], &msg, &mut prg), jorts: Vec::new() };
        // The in-process identity signs exactly the signed part.
        let r1 = SeatSignature { seat: 1, signature: crate::identity::Identity::sign(&keys[1], &msg, STATEMENT_CONTEXT).unwrap(), jorts: Vec::new() };
        assert_eq!(count_valid_signatures(&pks, &msg, std::slice::from_ref(&r1)), 1);
        // Duplicates, wrong seats and out-of-range seats do not count.
        let forged = SeatSignature { seat: 1, ..r0.clone() };
        let far = SeatSignature { seat: 9, ..r0.clone() };
        assert_eq!(count_valid_signatures(&pks, &msg, &[r0.clone(), r0.clone(), forged, far]), 1);
        assert_eq!(count_valid_signatures(&pks, &msg, &[r0.clone(), r2.clone()]), 2);
        // A signature on another quorum shape, engine, key exchange, request binding, release
        // order or statement does not count.
        let others = [
            sm(3, Engine::Authenticated, KeyExchange::Shared, RequestBinding::Prover, &s),
            sm(2, Engine::Asymmetric, KeyExchange::Shared, RequestBinding::Prover, &s),
            sm(2, Engine::Authenticated, KeyExchange::SplitHybrid, RequestBinding::Prover, &s),
            sm(2, Engine::Authenticated, KeyExchange::Shared, RequestBinding::Seat(3), &s),
            sm(2, Engine::Authenticated, KeyExchange::Shared, RequestBinding::Prover, &Statement { req_commit: [1; 32], ..s.clone() }),
        ];
        for o in &others {
            assert_eq!(count_valid_signatures(&pks, o, &[r0.clone(), r2.clone()]), 0);
        }
        assert_eq!(SignedMessage::parse(&others[1]).unwrap().engine, Engine::Asymmetric);
        assert_eq!(SignedMessage::parse(&others[2]).unwrap().key_exchange, KeyExchange::SplitHybrid);
        assert_eq!(SignedMessage::parse(&others[3]).unwrap().request_binding, RequestBinding::Seat(3));
        // Engine byte 6 names nothing; a binding beyond the quorum is no binding.
        let mut six = msg.clone();
        six[148] = 6;
        assert!(SignedMessage::parse(&six).is_err());
        let mut far = msg.clone();
        far[149] = 4;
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
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats, threshold: t });
        cfg.seal_links = false;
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
            p.request_records = vec![rec(9, 40)];
            p.request_template = Some(TPL);
            p.hello_hash = Some(vec![2; 32]);
            p.handshake_hash = Some(vec![3; 32]);
            p.handshake_secrets = Some(crate::session::HandshakeSecrets { client: vec![4; 32], server: vec![5; 32] });
            p.server_key = server_key_digest(&chain);
            p.server_chain = Some(chain.clone());
            p.resp_commit = Some([RESP; 32]);
            p.sats_commitment = Some(sats_commitment(&sats));
        }
        s.parties[0].sats_pad = Some(pad);
        (s, sats)
    }

    fn statement(s: &Session, resp: u8) -> Statement {
        let p = &s.parties[0];
        let resp = if p.cfg.release == ReleaseOrder::ChainOrdered { 0 } else { resp };
        Statement {
            server_key: p.server_key.unwrap(),
            context: p.cfg.context,
            release: p.cfg.release,
            chain: p.chain_binding().unwrap(),
            pad_commitment: p.pad_commitment.unwrap_or_default(),
            seat_keys: seat_keys_digest(&p.roster[1..]),
            ..statement_with(p.sats_commitment.unwrap(), resp, p.request_commit().unwrap())
        }
    }

    fn statement_with(sats_commitment: [u8; 32], resp: u8, req_commit: [u8; 32]) -> Statement {
        Statement {
            sats_commitment,
            pad_commitment: [0; 32],
            seat_keys: [0; 32],
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix: unix_now(),
            server_name: "notary.test".into(),
            hello_hash: vec![2; 32],
            handshake_hash: vec![3; 32],
            server_handshake_traffic_secret: vec![5; 32],
            server_key: [1; 32],
            req_commit,
            resp_ciphertext_commit: [resp; 32],
            request_template: TPL,
            context: [0; 32],
            release: ReleaseOrder::Relayed,
            chain: ChainBinding::default(),
        }
    }

    // ---- Chain-ordered release (`crate::chain`): the plan's attacks A1, A3, A5, A8 run and refused.

    const ACCT: [u8; 32] = [0xac; 32];
    const SUBMITTER: [u8; 32] = [0x5b; 32];

    /// A 3-seat, threshold-2 [`synthetic`] session under chain-ordered release for request account
    /// [`ACCT`], every party reading `chain`; each seat holds a Jorts key, the prover knows them.
    /// The seats' identities of [`synthetic_chain`]: ML-DSA and Jorts keys, and the Solana owner
    /// of each seat in the request's seat set.
    fn chain_seats() -> Vec<Arc<crate::identity::SeatIdentity>> {
        use crate::identity::{JortsSeat, SeatIdentity};
        let mut prg = Prg::new(&[0x33; 32], 0);
        (1..=3u8)
            .map(|j| {
                let key = pqtlsn_crypto::jorts::JortsKey::generate(prg.seed(), [j; 20]);
                Arc::new(SeatIdentity { mldsa: mldsa::SigningKey::generate(&mut prg), jorts: Some(JortsSeat::new(key, None).unwrap()) })
            })
            .collect()
    }

    const SEAT_SET: [u8; 32] = [0x5e; 32];
    fn owner(j: usize) -> [u8; 32] {
        [0xa0 + j as u8; 32]
    }

    /// A 2-of-3 session under chain-ordered release for request account `ACCT`, whose seat set
    /// lists `ids`: the seats share `SATS_0 xor pad`, the statement carries the pad's commitment,
    /// and the seats post their releases to `chain`.
    fn synthetic_chain_with(chain: &Arc<crate::chain::FakeChain>, ids: &[Arc<crate::identity::SeatIdentity>]) -> (Session, Vec<u8>, Vec<[u8; 40]>) {
        let (mut s, sats) = synthetic(3, 2, &[]);
        let jorts_pks: Vec<[u8; 40]> = ids.iter().map(|id| crate::identity::Identity::jorts_public_key(&**id).unwrap()).collect();
        chain.add_seat_set(SEAT_SET, &(0..3).map(|k| (owner(k), jorts_pks[k])).collect::<Vec<_>>());
        chain.register(ACCT, SUBMITTER, 1_000, TPL);
        let mut prg = Prg::new(&[0x44; 32], 0);
        let (pad, pad_salt) = (prg.bytes(32), prg.seed());
        let padded: Vec<u8> = sats.iter().zip(&pad).map(|(a, b)| a ^ b).collect();
        let shares = shamir::share(&padded, 2, 3, &mut prg);
        let sid = s.parties[0].party.sid;
        let mut coms = Vec::new();
        for (j, share) in shares.into_iter().enumerate() {
            let salt = prg.seed();
            coms.push(commitment(b"sats-share", &sid, j + 1, &share, &salt));
            s.parties[j + 1].sats_share = Some((share, salt));
        }
        s.parties[0].sats_pad = Some(pad.clone());
        s.parties[0].pad_salt = Some(pad_salt);
        for p in &mut s.parties {
            p.pad_commitment = Some(pad_commitment(&pad, &pad_salt));
        }
        for (j, id) in ids.iter().enumerate() {
            let pk = crate::identity::Identity::public_key(&**id);
            for p in &mut s.parties {
                p.roster[j + 1] = pk.clone();
            }
            s.parties[j + 1].identity = id.clone();
            s.parties[j + 1].set_releaser(chain.clone(), owner(j));
        }
        for (i, p) in s.parties.iter_mut().enumerate() {
            p.share_commitments = Some(coms.clone());
            p.cfg.release = ReleaseOrder::ChainOrdered;
            p.cfg.context = ACCT;
            p.resp_commit = Some([0; 32]);
            let committer: Option<Arc<dyn crate::chain::Committer>> = (i == 0).then(|| chain.clone() as Arc<dyn crate::chain::Committer>);
            p.set_chain(chain.clone(), committer);
            p.set_chain_poll(std::time::Duration::from_millis(1), std::time::Duration::from_millis(300));
        }
        s.parties[0].chain_response = Some(([0x77; 32], vec![rec(0, 40)]));
        (s, sats, jorts_pks)
    }

    fn synthetic_chain(chain: &Arc<crate::chain::FakeChain>) -> (Session, Vec<u8>, Vec<[u8; 40]>) {
        synthetic_chain_with(chain, &chain_seats())
    }

    /// Coordinator #9752 and sol-review F1/F2: after the finalized commitment every seat posts
    /// its own release, its Jorts signature over the commitment it read (statement digest,
    /// response commitment, record count) and its share; any two of the posted shares give the
    /// committed secret with nothing from the prover.
    #[test]
    fn chain_ordered_release_after_the_finalized_commitment() {
        use pqtlsn_sol_wire::release::{reconstruct, SeatRelease};
        let chain = Arc::new(crate::chain::FakeChain::default());
        let (mut s, sats, jorts_pks) = synthetic_chain(&chain);
        let st = statement(&s, RESP);
        assert_eq!(st.chain.submitter, SUBMITTER);
        assert_eq!(st.resp_ciphertext_commit, [0; 32], "the statement names no response");
        let r = s.commit_and_release(&st).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        // The commitment landed, finalized, carrying this statement's digest, before the release.
        let digest = statement_digest(&r.signed_message).unwrap();
        assert_eq!(*chain.pending.lock().unwrap(), vec![(ACCT, digest, true)]);
        // Each seat posted its own release over the commitment on-chain.
        let posted = chain.releases.lock().unwrap().clone();
        assert_eq!(posted.len(), 3);
        for (req, seat, share, sig) in &posted {
            let rel = SeatRelease {
                program_id: [0; 32],
                request: *req,
                statement_digest: digest,
                resp_commit: [0x77; 32],
                n_records: 1,
                seat: *seat,
                share: *share,
            };
            let j: &[u8; pqtlsn_sol_wire::jorts::SIG_LEN] = sig.as_slice().try_into().unwrap();
            assert!(pqtlsn_sol_wire::jorts::verify(&Keccak256, &jorts_pks[usize::from(*seat)], &rel.digest(&Keccak256), j).is_some());
        }
        let pts: Vec<(u8, [u8; 32])> = posted.iter().take(2).map(|(_, k, sh, _)| (*k, *sh)).collect();
        // Two posted shares are the secret xor the pad, which the commitment carried.
        let pad = chain.pad(&ACCT).expect("the commitment carried the pad");
        let padded = reconstruct(&pts).unwrap();
        assert_ne!(padded.to_vec(), sats, "the seats' shares alone are not the secret");
        assert_eq!(padded.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), sats, "the posted shares xor the posted pad");
        // Nothing Jorts went to the prover: the chain holds the releases.
        assert!(r.signatures.iter().all(|x| x.jorts.is_empty()));
        // The statement passes the program's profile check for its program and cluster.
        let w = WireStatement::from_bytes(signed_part(&r.signed_message).unwrap()).unwrap();
        assert!(w.check_chain_profile(&[0; 32], &[0; 32]).is_ok());
    }

    /// Coordinator #10307 (design D7 as approved): in a 2-of-3 set, seat 3 colludes with the
    /// prover (it hands over its share) and the prover's RPC lies to honest seat 1: before
    /// anything is committed it shows the request committed with the session's statement digest
    /// `D` and a response commitment `R*` of the prover's choosing. If seat 1 rests its release on
    /// that view, the prover holds two shares, `SATS_0` with its pad, before it fixes anything; it
    /// seals a response of its choosing under `SATS_0`, commits its `R'` on the real chain, and
    /// honest seat 2 with seat 3 release over `R'`: two releases, the secret, and the forged
    /// record opens, which is the program's FULFILLED (`n - t + f >= t` with `f = 1 >= 2t - n`).
    /// The control (`rule` false) is that view reported as one the rule accepts. Under the rule a
    /// seat of a `t < n` set refuses a view that is not finalized from two agreeing sources, so
    /// seat 1 refuses the lying single confirmed endpoint, the prover learns nothing before its
    /// commitment, and no release exists under a commitment it chose knowing the secret.
    #[test]
    fn a_view_lying_to_one_seat_of_two_of_three_with_one_colluder_forges_only_without_the_read_rule() {
        use crate::chain::{Committer, FakeChain, Reads};
        use pqtlsn_sol_wire::release::reconstruct;
        let seal = |secret: &[u8], plaintext: &[u8]| {
            let (key, iv) = pqtlsn_crypto::tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, secret, 32);
            let mut inner = plaintext.to_vec();
            inner.push(0x17);
            let header = [0x17, 0x03, 0x03, ((inner.len() + 16) >> 8) as u8, (inner.len() + 16) as u8];
            let mut rec = header.to_vec();
            rec.extend(pqtlsn_crypto::aead::chacha20_poly1305_seal(
                &key.try_into().unwrap(),
                &pqtlsn_crypto::tls13::record_nonce(&iv, 0),
                &header,
                &inner,
            ));
            rec
        };
        let open = |secret: &[u8], rec: &[u8]| {
            let (key, iv) = pqtlsn_crypto::tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, secret, 32);
            pqtlsn_crypto::aead::chacha20_poly1305_open(&key.try_into().unwrap(), &pqtlsn_crypto::tls13::record_nonce(&iv, 0), &rec[..5], &rec[5..])
        };
        const FORGED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"price\":1000000.0}";
        /// The prover: shows the lying view `(D, R*)`, waits for seat 1's release there, adds the
        /// colluder's share, and only then commits on the real chain, a response sealed under the
        /// secret it learned; with no early release it commits nothing.
        struct Attack {
            real: Arc<FakeChain>,
            lying: Arc<FakeChain>,
            colluder: [u8; 32],
            seal: Box<dyn Fn(&[u8], &[u8]) -> Vec<u8> + Send + Sync>,
            learned: std::sync::Mutex<Option<(Vec<u8>, Vec<u8>)>>,
        }
        impl Committer for Attack {
            fn commit(
                &self,
                statement: &[u8; STATEMENT_LEN],
                _resp: &[u8; 32],
                _records: &[Vec<u8>],
                pad: &[u8; 32],
                _salt: &[u8; 32],
            ) -> Result<()> {
                let d = Keccak256.hash(statement);
                assert!(self.lying.post_commitment(&ACCT, &SUBMITTER, &d, &[0xbb; 32], 1, pad));
                let start = std::time::Instant::now();
                let early = loop {
                    if let Some(r) = self.lying.releases.lock().unwrap().iter().find(|r| r.1 == 0) {
                        break r.2;
                    }
                    if start.elapsed() > std::time::Duration::from_secs(2) {
                        return Err(MpcError::Refused("no early release"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                };
                let padded = reconstruct(&[(0, early), (2, self.colluder)]).unwrap();
                let secret: Vec<u8> = padded.iter().zip(pad).map(|(a, b)| a ^ b).collect();
                let forged = (self.seal)(&secret, FORGED);
                let resp = chain_response_commitment(std::slice::from_ref(&forged)).unwrap();
                *self.learned.lock().unwrap() = Some((secret, forged));
                assert!(self.real.post_commitment(&ACCT, &SUBMITTER, &d, &resp, 1, pad));
                Ok(())
            }
        }
        for rule in [false, true] {
            let ids = chain_seats();
            let real = Arc::new(FakeChain::default());
            let (mut s, sats, pks) = synthetic_chain_with(&real, &ids);
            let lying = Arc::new(FakeChain::default());
            lying.add_seat_set(SEAT_SET, &(0..3).map(|k| (owner(k), pks[k])).collect::<Vec<_>>());
            lying.register(ACCT, SUBMITTER, 1_000, TPL);
            // One endpoint at confirmed: what the relaxation would allow; the control reports it
            // as a view the rule accepts.
            *lying.reads.lock().unwrap() = Some(if rule { Reads { finalized: false, sources: 1 } } else { Reads { finalized: true, sources: 2 } });
            s.parties[1].set_chain(lying.clone(), None);
            s.parties[1].set_releaser(lying.clone(), owner(0));
            let colluder: [u8; 32] = s.parties[3].sats_share.as_ref().unwrap().0.as_slice().try_into().unwrap();
            let attack =
                Arc::new(Attack { real: real.clone(), lying: lying.clone(), colluder, seal: Box::new(seal), learned: std::sync::Mutex::new(None) });
            s.parties[0].set_chain(real.clone(), Some(attack.clone()));
            for p in &mut s.parties {
                p.set_chain_poll(std::time::Duration::from_millis(1), std::time::Duration::from_secs(3));
            }
            let _ = s.commit_and_release(&statement(&s, RESP));
            // What the program would do on the real chain: reconstruct from t released shares,
            // xor the posted pad, and open the committed records with it.
            let released = real.releases.lock().unwrap().clone();
            let fulfils_forgery = released.len() >= 2 && {
                let pts: Vec<(u8, [u8; 32])> = released.iter().take(2).map(|r| (r.1, r.2)).collect();
                let secret: Vec<u8> = reconstruct(&pts).unwrap().iter().zip(&real.pad(&ACCT).unwrap()).map(|(a, b)| a ^ b).collect();
                attack.learned.lock().unwrap().as_ref().is_some_and(|(_, forged)| open(&secret, forged).is_some_and(|pt| pt.starts_with(FORGED)))
            };
            if rule {
                assert!(lying.releases.lock().unwrap().is_empty(), "seat 1 released on a view the rule refuses");
                assert!(attack.learned.lock().unwrap().is_none(), "the prover learned the secret before committing");
                assert!(!fulfils_forgery, "the forged response opens under the reconstructed secret");
                assert!(s.parties[1].signed_statement.is_none());
            } else {
                assert_eq!(
                    attack.learned.lock().unwrap().as_ref().map(|(k, _)| k.clone()),
                    Some(sats.clone()),
                    "the control: SATS_0 before the commitment"
                );
                assert!(fulfils_forgery, "the control: honest seat 2 and the colluder release over the forged commitment, which opens");
                let mut seats: Vec<u8> = released.iter().map(|r| r.1).collect();
                seats.sort_unstable();
                assert_eq!(seats, vec![1, 2], "seat 2 (honest) and seat 3 (the colluder)");
            }
        }
    }

    /// Coordinator #9752 and design D7: a seat releases at most once per request account and
    /// statement. Asked for the same statement over another commitment, every seat refuses and
    /// spends no leaf; another session (another statement) for the address, as after the account
    /// was closed and created again, gets a release of its own.
    #[test]
    fn a_seat_releases_once_per_request_and_statement() {
        use crate::identity::Identity;
        use pqtlsn_sol_wire::release::SeatRelease;
        let ids = chain_seats();
        let chain = Arc::new(crate::chain::FakeChain::default());
        let (mut s, _, _) = synthetic_chain_with(&chain, &ids);
        let r = s.commit_and_release(&statement(&s, RESP)).unwrap();
        let d = statement_digest(&r.signed_message).unwrap();
        for (k, (_, seat, share, sig)) in chain.releases.lock().unwrap().iter().enumerate() {
            let rel = SeatRelease {
                program_id: [0; 32],
                request: ACCT,
                statement_digest: d,
                resp_commit: [0x77; 32],
                n_records: 1,
                seat: *seat,
                share: *share,
            };
            let id = &ids[usize::from(*seat)];
            assert_eq!(id.release_jorts(&r.signed_message, &rel).unwrap(), *sig, "seat {k}: the journaled release");
            assert!(id.release_jorts(&r.signed_message, &SeatRelease { resp_commit: [0x78; 32], ..rel }).is_err(), "seat {k}: another commitment");
            assert_eq!(id.jorts.as_ref().unwrap().remaining(), 1024 - 1, "seat {k}: one leaf");
        }
        let chain = Arc::new(crate::chain::FakeChain::default());
        let (mut s, _, _) = synthetic_chain_with(&chain, &ids);
        s.parties[0].chain_response = Some(([0x78; 32], vec![rec(0, 40)]));
        s.commit_and_release(&statement(&s, RESP)).unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 3, "another statement for the address");
    }

    /// sol-review F7: a seat works only for a request whose seat set lists its own key and owner
    /// at its index.
    #[test]
    fn a_seat_refuses_a_seat_set_that_does_not_list_it_with_its_owner() {
        let ids = chain_seats();
        let chain = Arc::new(crate::chain::FakeChain::default());
        let (mut s, _, pks) = synthetic_chain_with(&chain, &ids);
        // The same keys, the owners replaced by the requester's own key.
        chain.add_seat_set(SEAT_SET, &(0..3).map(|k| ([0xee; 32], pks[k])).collect::<Vec<_>>());
        assert!(s.commit_and_release(&statement(&s, RESP)).is_err());
        assert!(chain.releases.lock().unwrap().is_empty());
    }

    /// A8: a commitment that is posted but never finalized releases nothing; neither does a
    /// request past its deadline.
    #[test]
    fn chain_ordered_release_waits_for_finality_and_the_deadline() {
        let chain = Arc::new(crate::chain::FakeChain::default());
        let (mut s, _, _) = synthetic_chain(&chain);
        *chain.never_finalize.lock().unwrap() = true;
        assert!(s.commit_and_release(&statement(&s, RESP)).is_err());
        assert!(s.parties[1..].iter().all(|p| !p.released && p.signed_statement.is_none()));

        let chain = Arc::new(crate::chain::FakeChain::default());
        let (mut s, _, _) = synthetic_chain(&chain);
        *chain.slot.lock().unwrap() = 1_000;
        assert!(s.commit_and_release(&statement(&s, RESP)).is_err());
        assert!(s.parties[1..].iter().all(|p| !p.released));
    }

    /// A3: under chain order a seat signs only a session that sent exactly one request record.
    #[test]
    fn chain_ordered_release_needs_exactly_one_request_record() {
        let chain = Arc::new(crate::chain::FakeChain::default());
        let (mut s, _, _) = synthetic_chain(&chain);
        for p in &mut s.parties {
            p.request_records.push(rec(9, 10));
        }
        assert!(s.commit_and_release(&statement(&s, RESP)).is_err());
        assert!(s.parties[1..].iter().all(|p| !p.released && p.signed_statement.is_none()));
    }

    /// A1, A3: the configurations chain-ordered release refuses, and the ones it runs.
    #[test]
    fn chain_ordered_release_refuses_peekable_and_split_configurations() {
        use crate::keyupdate::RequestSplit;
        let base = |mode| {
            let mut c = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, mode);
            c.release = ReleaseOrder::ChainOrdered;
            c
        };
        let quorum = Mode::Quorum { seats: 3, threshold: 2 };
        assert!(base(quorum).check().is_ok());
        assert!(Config { engine: Engine::Asymmetric, ..base(Mode::TwoParty) }.check().is_ok());
        assert!(Config { engine: Engine::Resumption, ..base(Mode::TwoParty) }.check().is_err());
        assert!(Config { key_exchange: KeyExchange::SplitHybrid, ..base(Mode::TwoParty) }.check().is_err());
        assert!(Config { request_split: RequestSplit::KeyUpdate { ask_server: false }, ..base(Mode::TwoParty) }.check().is_err());
        assert!(Config { wire_seat: Some(1), ..base(quorum) }.check().is_err());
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
        s.commit_and_release(&statement(&s, 1)).unwrap();
        // The prover has read the response and would like a different one attested.
        assert_eq!(s.commit_and_release(&statement(&s, 2)).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        // Even the same statement is not signed twice once shares are out.
        assert!(s.commit_and_release(&statement(&s, 1)).is_err());
        assert!(s.parties[1..].iter().all(|p| p.released));
    }

    #[test]
    fn nothing_is_released_below_the_threshold() {
        // Two of four seats refuse: two signatures, threshold three.
        let (mut s, sats) = synthetic(4, 3, &[]);
        for seat in [1, 3] {
            s.parties[seat + 1].party.fault = Fault::RefuseToSign;
        }
        assert_eq!(s.commit_and_release(&statement(&s, 1)).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        assert!(s.parties[1..].iter().all(|p| !p.released));
        // The two seats that signed statement 1 will not sign statement 2 ...
        s.parties[2].party.fault = Fault::None;
        s.parties[4].party.fault = Fault::None;
        // ... but the session can still complete statement 1 once enough seats agree.
        let r = s.commit_and_release(&statement(&s, 1)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
    }

    #[test]
    fn seats_that_signed_one_statement_refuse_another() {
        let (mut s, _) = synthetic(4, 3, &[]);
        for seat in [2, 3] {
            s.parties[seat + 1].party.fault = Fault::RefuseToSign;
        }
        assert!(s.commit_and_release(&statement(&s, 1)).is_err()); // seats 0 and 1 are now bound to statement 1
        for p in &mut s.parties {
            p.party.fault = Fault::None;
        }
        // Seats 2 and 3 hold a different response (and so would sign statement 2); seats 0 and 1
        // are bound to statement 1, and two seats are not a quorum of three (2t > N).
        for seat in [2, 3] {
            s.parties[seat + 1].resp_commit = Some([2; 32]);
        }
        assert_eq!(s.commit_and_release(&statement(&s, 2)).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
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
            Statement { hello_hash: vec![9; 32], ..base.clone() },
            Statement { handshake_hash: vec![9; 32], ..base.clone() },
            Statement { server_handshake_traffic_secret: vec![9; 32], ..base.clone() },
            Statement { server_key: [9; 32], ..base.clone() },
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
