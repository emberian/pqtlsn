//! The notarization receipt: one type for both engines and both modes, its byte format, and the
//! function that verifies it.
//!
//! A receipt carries the message the seats signed exactly as they signed it
//! ([`crate::quorum::signed_message`]: session id, quorum shape, engine, share commitments, and the
//! [`Statement`]), the seats' verification keys and signatures, and the public material a verifier
//! recomputes the statement's digests from: the certificate chain, the hellos, the request template
//! (what was asked, as every seat checked it), and the request and response records as ciphertext.
//! If the prover chose to disclose it, it also carries `server_application_traffic_secret_0`, and
//! then anyone can read the response.
//!
//! # Byte format (`pqtlsn-receipt/5`)
//!
//! Integers are big-endian; `vec32(x)` is a four-byte length then `x`, `vec16`, `vec8` likewise.
//!
//! ```text
//! magic              16 bytes  "pqtlsn-receipt/5"
//! signed_message     vec32     the statement message: the statement every seat signed
//!                              (`pqtlsn/statement` v1, 355 bytes for kinds 1 and 2, 319 for
//!                              kind 3), then its preimage (`crate::quorum::signed_message`)
//! seat_keys          u16 count, then count x vec16(ML-DSA-87 verification key), by seat index
//! signatures         u16 count, then count x (u16 seat, vec16(ML-DSA-87 signature on the statement))
//! certificate_chain  u16 count, then count x vec32(DER), as transmitted
//! client_hello       vec32     the handshake message as sent; absent for kind 3
//! server_hello       vec32     the handshake message as received; absent for kind 3
//! request_template   vec32     the list of requests as every seat checked it
//!                              (`pqtlsn_tls::request::encode_templates`: each request's private
//!                              bytes zero, its holes listed), whose digest
//!                              (`pqtlsn_tls::request::requests_digest`) is the statement's
//!                              `request_template`
//! request_records    u32 count, then count x vec32(record), in sequence order
//! response_records   u32 count, then count x vec32(record), in sequence order
//! disclosed_sats     vec8      server_application_traffic_secret_0, or empty
//! ```
//!
//! Nothing may follow. A record is its wire bytes: the five-byte header (the AEAD's additional
//! data), the ciphertext and the tag; record `i` of a direction has sequence number `i` under that
//! direction's first application traffic secret. The JSON the CLI prints is a rendering of this
//! type, not its definition.
//!
//! # What a receipt attests
//!
//! [`Receipt::verify`] checks that the signed message parses (its preimage hashing to the digests
//! in the signed statement);
//! that at least `t` distinct seats signed it under the keys carried (or under pinned keys,
//! [`Receipt::verify_pinned`]); that the certificate chain, the hellos, the request templates and
//! both record lists hash to the statement's values; that the hellos are a TLS 1.3 exchange for the
//! statement's server name, group and suite; that the templates are a list in the request grammar
//! for that name ([`pqtlsn_tls::request::check_requests`]), which makes them
//! [`Verified::requests`]; and, if a secret is disclosed, that it is the one the statement commits
//! to ([`crate::quorum::sats_commitment`]) before any record is opened with it, and that every
//! response record opens under it. If that passes, and fewer than `t` seats are dishonest, and the
//! verifier knows the seat keys to be the seats':
//!
//! * a server holding the private key of a WebPKI certificate for `server_name` (verified by each
//!   signing seat against its own roots at the statement's time) completed this handshake: it
//!   signed `CertificateVerify` over a transcript containing a key share fresh to the session.
//!   That signature is the certificate's scheme, today classical (RSA, ECDSA, Ed25519);
//! * the request records are the only records that can exist under the client application key
//!   (made inside the computation, or, after a key-update split, by the seats), in order; what
//!   holds after a split is what [`Attested::Shared`]'s `request_split` names: the seats sealed
//!   the tail ([`RequestSplit::KeyUpdate`]); or the prover sealed a private body alone
//!   ([`RequestSplit::ProverTail`]: of the tail only its length, which the head fixes, is
//!   attested, and the tail records are the prover's report);
//! * of what the server received, only what [`Verified::request_binding`] says: with
//!   [`RequestBinding::Prover`] (the default: the prover held the connection) a **prefix** of
//!   those records, since the prover could withhold the rest; with [`RequestBinding::Seat`]
//!   exactly those records, on the word of that one seat, which held the connection to the server
//!   and checked its own log of it ([`crate::relay`]). No proper prefix of a request in the
//!   grammar the seats check is a complete HTTP/1.1 request, so under [`RequestBinding::Prover`]
//!   a server that frames by RFC 9112 answered either the whole request or an incomplete one;
//! * the response records were fixed before anyone on the prover's side could hold
//!   `server_application_traffic_secret_0`, so once that secret is known they open to what the
//!   server sent at sequence numbers `0..k`. A relayed statement (kind 1) names their commitment;
//!   a deferred one (kind 2) names none, and the order is the application's: the records are bound only by the commitment the
//!   application fixed, which its verifier reads where it was fixed and hands to
//!   [`Receipt::verify_committed`]. Without it a deferred receipt opens no plaintext
//!   ([`Verified::response_bound`] false): anyone holding the disclosed secret can seal records of
//!   its own under it;
//! * the seats signed within [`pqtlsn_wire::statement::STATEMENT_TIME_SKEW`] of `time_unix` by their clocks.
//!
//! It does **not** attest:
//!
//! * that the certificate chain validates under the verifier's roots: the seats' roots are not in
//!   the statement; [`Receipt::verify_chain`] re-checks the carried chain for the server name at the
//!   statement's time under roots the verifier chooses;
//! * that the response is complete: only [`Verified::close_notify`] (the server's encrypted
//!   `close_notify` as the last committed record) marks the end of the stream, and
//!   [`Verified::http`] which answers are whole HTTP messages, both known only with the secret
//!   disclosed; otherwise the records may be a prefix. Where each answer ends depends on its
//!   request's method too (a `HEAD` response ends with its headers): the stream is split by the
//!   methods of the templates the seats signed ([`pqtlsn_tls::http::completeness_each`]). Of a
//!   list, the prover may have sent the server a prefix of the requests;
//! * anything about plaintext unless the secret is disclosed; nothing in this repository proves
//!   statements about undisclosed plaintext;
//! * freshness beyond the signed time;
//! * peek resistance under [`Engine::Asymmetric`] or [`Engine::Resumption`]: there the prover could
//!   have read the response before committing to it ([`Verified::peek_resistant`] is false;
//!   [`crate::session::Engine`]).
//!
//! A resumed statement (kind 3, [`Engine::Resumption`], Ticket to Hide, [`crate::resumption`])
//! claims less, and differently: the chain's leaf key is the statement's `server_key`, which the
//! seat verified with the chain and `CertificateVerify` in **its own** full handshake with
//! `server_name` in the same session; the notarized connection resumed the ticket that handshake
//! issued, so the server proved possession of the resumption PSK rather than signing a transcript
//! the seat saw. The statement has no transcript and the receipt no hellos: the seat never knew
//! them, and must not. It claims: an entity able to use a ticket the server issued to the notary,
//! over a connection in which the server proved its certificate key to the notary, answered the
//! committed request with the committed response. What the prover's privacy against the notary
//! rests on is the notary's position, which the statement names ([`Attested::Resumed`]).

use crate::error::{MpcError, Result};
use crate::keyupdate::RequestSplit;
use crate::notarize::{decrypt_response, Notarized};
use crate::quorum::{
    count_valid_signatures, deferred_response_commitment, request_commitment, response_commitment_and_roots, sats_commitment, server_key_digest,
    Part, SeatSignature, SignedMessage, Statement,
};
pub use crate::relay::RequestBinding;
use crate::session::Engine;
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_tls::flight::check_hellos;
use pqtlsn_tls::http::{completeness_each, Completeness};
use pqtlsn_tls::request::{check_templates, ByteClass};
use pqtlsn_tls::webpki::{verify_chain, CertificateChainReport, P256CaPolicy, Roots};
use pqtlsn_tls::wire::{parse_client_hello_body, parse_handshake_message, HS_CLIENT_HELLO};
use pqtlsn_wire::statement::{Kind, NotaryPosition, Release as Commitment};
pub use pqtlsn_wire::table::Check;
use std::ops::Range;

const MAGIC: &[u8; 16] = b"pqtlsn-receipt/5";

/// A notarization receipt (see the module documentation for its byte format).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The bytes every signing seat signed.
    pub signed_message: Vec<u8>,
    /// The seats' ML-DSA-87 verification keys, by seat index.
    pub seat_keys: Vec<Vec<u8>>,
    pub signatures: Vec<SeatSignature>,
    pub certificate_chain: Vec<Vec<u8>>,
    /// The hellos of the notarized connection; absent for a resumed statement (kind 3), whose
    /// seat never saw them.
    pub hellos: Option<Hellos>,
    /// The list of requests as every seat checked it ([`pqtlsn_tls::request::encode_templates`]):
    /// the statement signs its digest.
    pub request_template: Vec<u8>,
    pub request_records: Vec<Vec<u8>>,
    pub response_records: Vec<Vec<u8>>,
    /// `server_application_traffic_secret_0`, if the prover disclosed it.
    pub disclosed_sats: Option<Vec<u8>>,
}

/// The hellos of a shared handshake, as the wire carried them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hellos {
    pub client_hello: Vec<u8>,
    pub server_hello: Vec<u8>,
}

/// What a receipt's statement attests about the session, by kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attested {
    /// Kinds 1 and 2: every seat computed the handshake with the prover.
    Shared {
        engine: Engine,
        /// Whether the engine prevents the prover from reading the response before it is
        /// committed.
        peek_resistant: bool,
        /// What the server is attested to have received of the request records: a prefix
        /// ([`RequestBinding::Prover`]), or exactly them on one seat's word
        /// ([`RequestBinding::Seat`]).
        request_binding: RequestBinding,
        /// Where the request was split at a client `KeyUpdate`, and who sealed what followed
        /// ([`crate::keyupdate::RequestSplit`]), as the seats signed it.
        request_split: RequestSplit,
    },
    /// Kind 3, a partitioned resumption: one seat, a joint request, the prover's connection, not
    /// peek resistant, no transcript. `privacy` is where the notary attests it stood, which is
    /// what the prover's privacy against it rests on ([`NotaryPosition`]).
    Resumed { privacy: NotaryPosition },
}

/// What a receipt that verified says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub statement: Statement,
    /// What the statement's kind attests.
    pub attested: Attested,
    pub seats: usize,
    pub threshold: usize,
    /// Seats whose signature verified.
    pub signers: Vec<usize>,
    /// SHA3-256 of each seat's verification key, by seat index: what a verifier pins.
    pub seat_key_digests: Vec<[u8; 32]>,
    /// `(sequence number, record root)` of every response record ([`crate::quorum::record_root`]):
    /// what a proof about a record's contents starts from.
    pub response_record_digests: Vec<(u64, [u8; 32])>,
    /// [`crate::quorum::response_commitment`] of the carried response records: under kinds 1
    /// and 3 the signed one. (Under deferred release the application holds another function of
    /// them, [`crate::quorum::deferred_response_commitment`], which [`Receipt::verify_committed`]
    /// compares.)
    pub response_commitment: [u8; 32],
    /// Whether the response records are bound to what the server sent: by the signed statement
    /// (kinds 1 and 3) or by the application's commitment the caller supplied (kind 2,
    /// [`Receipt::verify_committed`]). Only a bound response is opened.
    pub response_bound: bool,
    /// The response, if the secret was disclosed.
    pub response_plaintext: Option<Vec<u8>>,
    /// Whether the committed records end with the server's `close_notify` (known only if the
    /// secret was disclosed).
    pub close_notify: Option<bool>,
    /// The answers in the response, in order ([`pqtlsn_tls::http::completeness_each`] by the
    /// methods of [`Self::requests`]): one entry per message present, a cut one last; known only if
    /// the secret was disclosed, `None` also if it does not parse as HTTP.
    pub http: Option<Vec<Completeness>>,
    /// What was asked: the requests every signing seat checked, in order, from the templates the
    /// receipt carries.
    pub requests: Vec<AttestedRequest>,
}

/// The request as attested: every public byte, and the holes with their classes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedRequest {
    pub method: String,
    pub target: String,
    /// The plaintext with every private byte zero.
    pub template: Vec<u8>,
    /// Private ranges, in order, each with the class the computation enforced on its bytes.
    pub hidden: Vec<(Range<usize>, ByteClass)>,
}

impl AttestedRequest {
    /// The request for display: each hidden range shown as `[hidden: n bytes, class]`.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let mut at = 0;
        for (r, class) in &self.hidden {
            out.push_str(&String::from_utf8_lossy(&self.template[at..r.start]));
            out.push_str(&format!("[hidden: {} bytes, {class:?}]", r.len()));
            at = r.end;
        }
        out.push_str(&String::from_utf8_lossy(&self.template[at..]));
        out
    }
}

impl Verified {
    /// The engine the session ran (a resumed statement's kind is its engine).
    #[must_use]
    pub const fn engine(&self) -> Engine {
        match self.attested {
            Attested::Shared { engine, .. } => engine,
            Attested::Resumed { .. } => Engine::Resumption,
        }
    }

    /// Whether the engine prevented the prover from reading the response before it was
    /// committed: the authenticated engine's shared handshake only.
    #[must_use]
    pub const fn peek_resistant(&self) -> bool {
        matches!(self.attested, Attested::Shared { peek_resistant: true, .. })
    }

    /// What the server is attested to have received of the request records (a resumed session's
    /// prover held the connection).
    #[must_use]
    pub const fn request_binding(&self) -> RequestBinding {
        match self.attested {
            Attested::Shared { request_binding, .. } => request_binding,
            Attested::Resumed { .. } => RequestBinding::Prover,
        }
    }
}

fn refused(why: &'static str) -> MpcError {
    MpcError::Refused(why)
}

impl Receipt {
    /// The receipt of a notarized session; `disclose_response` puts the released secret in it.
    #[must_use]
    pub fn new(n: &Notarized, seat_keys: Vec<Vec<u8>>, disclose_response: bool) -> Self {
        // A resumption's seats never saw the hellos, which carry the client random: the receipt
        // does not either (`crate::resumption`, items 1 and 3).
        let resumed = crate::quorum::signed_part(&n.release.signed_message).and_then(pqtlsn_wire::statement::kind_of) == Some(Kind::Resumed);
        Self {
            signed_message: n.release.signed_message.clone(),
            seat_keys,
            signatures: n.release.signatures.clone(),
            certificate_chain: n.flight.certificate_chain.clone(),
            hellos: (!resumed).then(|| Hellos { client_hello: n.client_hello.clone(), server_hello: n.server_hello.clone() }),
            request_template: n.request_template.clone(),
            request_records: n.request_records.clone(),
            response_records: n.response_records.clone(),
            disclosed_sats: disclose_response.then(|| n.release.server_application_traffic_secret.clone()),
        }
    }

    /// The canonical encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        fn vec32(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&u32::try_from(b.len()).expect("field fits").to_be_bytes());
            out.extend_from_slice(b);
        }
        fn vec16(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&u16::try_from(b.len()).expect("field fits").to_be_bytes());
            out.extend_from_slice(b);
        }
        let count16 = |n: usize| u16::try_from(n).expect("count fits").to_be_bytes();
        let mut v = MAGIC.to_vec();
        vec32(&mut v, &self.signed_message);
        v.extend_from_slice(&count16(self.seat_keys.len()));
        for k in &self.seat_keys {
            vec16(&mut v, k);
        }
        v.extend_from_slice(&count16(self.signatures.len()));
        for s in &self.signatures {
            v.extend_from_slice(&count16(s.seat));
            vec16(&mut v, &s.signature);
        }
        v.extend_from_slice(&count16(self.certificate_chain.len()));
        for c in &self.certificate_chain {
            vec32(&mut v, c);
        }
        if let Some(h) = &self.hellos {
            vec32(&mut v, &h.client_hello);
            vec32(&mut v, &h.server_hello);
        }
        vec32(&mut v, &self.request_template);
        for list in [&self.request_records, &self.response_records] {
            v.extend_from_slice(&u32::try_from(list.len()).expect("count fits").to_be_bytes());
            for r in list {
                vec32(&mut v, r);
            }
        }
        let sats = self.disclosed_sats.as_deref().unwrap_or_default();
        v.push(u8::try_from(sats.len()).expect("a traffic secret is short"));
        v.extend_from_slice(sats);
        v
    }

    /// Parse exactly the bytes [`Receipt::to_bytes`] produces. Whether the hellos are present is
    /// read from the signed message's kind: absent exactly for kind 3.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader { b, at: 0 };
        if r.take(16)? != MAGIC {
            return Err(MpcError::Malformed("receipt magic"));
        }
        let signed_message = r.vec(4)?;
        let kind = pqtlsn_wire::statement::kind_of(&signed_message).ok_or(MpcError::Malformed("receipt statement kind"))?;
        let seat_keys = (0..r.int(2)?).map(|_| r.vec(2)).collect::<Result<_>>()?;
        let signatures = (0..r.int(2)?).map(|_| Ok(SeatSignature { seat: r.int(2)?, signature: r.vec(2)? })).collect::<Result<_>>()?;
        let certificate_chain = (0..r.int(2)?).map(|_| r.vec(4)).collect::<Result<_>>()?;
        let hellos = match kind {
            Kind::Resumed => None,
            Kind::SharedRelayed | Kind::SharedDeferred | Kind::SharedSealed => Some(Hellos { client_hello: r.vec(4)?, server_hello: r.vec(4)? }),
        };
        let request_template = r.vec(4)?;
        let request_records = (0..r.int(4)?).map(|_| r.vec(4)).collect::<Result<_>>()?;
        let response_records = (0..r.int(4)?).map(|_| r.vec(4)).collect::<Result<_>>()?;
        let sats = r.vec(1)?;
        if r.at != b.len() {
            return Err(MpcError::Malformed("bytes after the receipt"));
        }
        Ok(Self {
            signed_message,
            seat_keys,
            signatures,
            certificate_chain,
            hellos,
            request_template,
            request_records,
            response_records,
            disclosed_sats: (!sats.is_empty()).then_some(sats),
        })
    }

    /// Verify the receipt against the seat keys it carries. Those keys mean something only if the
    /// verifier knows them to be the seats': compare [`Verified::seat_key_digests`] with keys
    /// obtained out of band, or use [`Receipt::verify_pinned`].
    pub fn verify(&self) -> Result<Verified> {
        self.verify_bound(None)
    }

    /// [`Receipt::verify`] for a deferred receipt (kind 2) whose response commitment the
    /// application fixed: `resp_commit`, as [`crate::quorum::deferred_response_commitment`]
    /// computes it over the response records. The carried records must have it, and the response
    /// is then bound ([`Verified::response_bound`]). `check` is the response check the
    /// application demanded of the session (a chain request's `account::request::CHECK`), which
    /// the statement does not name: a disclosed response is read by the rule the application reads
    /// it by ([`crate::notarize::open_response`]), so a receipt opens to the bytes, and stops where
    /// the application's own opening stops, its verdict on the whole stream included. `over` is
    /// whether the committed records cross the application's response limit at their last record
    /// (a chain request's `account::request::OVER`): the rule then demands no `close_notify`. The
    /// caller has checked where the commitment, the check and `over` came from: a receipt cannot
    /// vouch for any of them.
    pub fn verify_committed(&self, resp_commit: [u8; 32], check: Check, over: bool) -> Result<Verified> {
        self.verify_bound(Some((resp_commit, check, over)))
    }

    /// [`Receipt::verify`] with, for a deferred receipt, the commitment the application fixed,
    /// which the carried records must have, the check it demanded and whether the records cross
    /// its limit ([`Receipt::verify_committed`]).
    fn verify_bound(&self, app: Option<([u8; 32], Check, bool)>) -> Result<Verified> {
        let m = SignedMessage::parse(&self.signed_message)?;
        let st = &m.statement;
        if self.seat_keys.len() != m.seats {
            return Err(refused("the receipt carries another number of seat keys than the signed quorum"));
        }
        // One key under two indices would let one seat's signature count twice (review-2 G2).
        if self.seat_keys.iter().enumerate().any(|(i, k)| self.seat_keys[..i].contains(k)) {
            return Err(refused("the receipt carries one seat key under two indices"));
        }
        // The keys, by index, are the ones every signing seat held (review-2 G2, part 3).
        if crate::quorum::seat_keys_digest(&self.seat_keys) != st.seat_keys {
            return Err(refused("the receipt's seat keys are not the ones the seats signed for"));
        }
        let mut signers = Vec::new();
        for s in &self.signatures {
            if count_valid_signatures(&self.seat_keys, &self.signed_message, std::slice::from_ref(s)) == 1 && !signers.contains(&s.seat) {
                signers.push(s.seat);
            }
        }
        if signers.len() < m.threshold {
            return Err(refused("fewer than t seats signed"));
        }
        if server_key_digest(&self.certificate_chain) != Some(st.server_key) {
            return Err(refused("the certificate chain's leaf key is not the one the seats verified"));
        }
        let attested = match (&st.part, &self.hellos) {
            // The seat held no transcript; the chain is the one it verified in its own ticket
            // connection.
            (Part::Resumed { position, .. }, None) => Attested::Resumed { privacy: *position },
            (Part::Resumed { .. }, Some(_)) => return Err(refused("a resumed receipt carries no hellos")),
            (Part::Shared { .. }, None) => return Err(refused("a shared-handshake receipt carries its hellos")),
            (Part::Shared { hello_hash, .. }, Some(h)) => {
                let hellos = [h.client_hello.as_slice(), h.server_hello.as_slice()].concat();
                if st.suite.hash().hash(&hellos) != *hello_hash {
                    return Err(refused("the hellos are not the ones the seats hashed"));
                }
                // The hellos are a TLS 1.3 exchange for the statement's name, group and suite (the
                // share binding itself the seats checked against the share they generated).
                let ch = parse_client_hello_body(parse_handshake_message(&h.client_hello, HS_CLIENT_HELLO).map_err(|_| refused("ClientHello"))?)
                    .map_err(|_| refused("ClientHello"))?;
                let share = ch.key_shares().ok().and_then(|s| s.first().map(|e| e.1.clone())).ok_or(refused("ClientHello key share"))?;
                check_hellos(&h.client_hello, &h.server_hello, st.group, &share, &st.server_name, &[st.suite])
                    .map_err(|_| refused("the hellos are not an exchange for the statement's server, group and suite"))?;
                Attested::Shared {
                    engine: m.engine,
                    peek_resistant: m.engine == Engine::Authenticated,
                    request_binding: m.request_binding,
                    request_split: m.request_split,
                }
            }
        };
        // What was asked: the templates the seats signed, a list in the grammar they checked.
        let (list, checked, digest) =
            check_templates(&self.request_template, &st.server_name).map_err(|_| refused("the request template is outside the request grammar"))?;
        if digest != st.request_template {
            return Err(refused("the request template is not the one the seats signed"));
        }
        let requests: Vec<AttestedRequest> = list
            .into_iter()
            .zip(checked)
            .map(|(r, c)| AttestedRequest {
                hidden: r.private.iter().map(|h| (h.clone(), c.classes[h.start])).collect(),
                method: c.method,
                target: c.target,
                template: r.text,
            })
            .collect();
        if request_commitment(&m.sid, &self.request_records) != Some(st.req_commit) {
            return Err(refused("the request records are not the ones the seats committed to"));
        }
        // Every record's own root and the stream's commitment, from one pass over the records.
        let (response, response_roots) =
            response_commitment_and_roots(&m.sid, &self.response_records).ok_or(refused("a response record is not a protected record"))?;
        let bound = match (&st.part, app.map(|(c, _, _)| c)) {
            (Part::Shared { release: Commitment::Relayed { resp_commit }, .. } | Part::Resumed { resp_commit, .. }, _)
                if response != *resp_commit =>
            {
                return Err(refused("the response records are not the ones the seats committed to"));
            }
            (Part::Shared { release: Commitment::Relayed { .. }, .. } | Part::Resumed { .. }, _) => true,
            (Part::Shared { release: Commitment::Deferred { .. } | Commitment::Sealed { .. }, .. }, Some(c))
                if deferred_response_commitment(&self.response_records) != Some(c) =>
            {
                return Err(refused("the response records are not the ones the application committed"));
            }
            (Part::Shared { release: Commitment::Deferred { .. } | Commitment::Sealed { .. }, .. }, c) => c.is_some(),
        };
        let opened = match &self.disclosed_sats {
            Some(sats) => {
                // The disclosed secret must be the committed one before it opens anything.
                if sats_commitment(sats) != st.sats_commitment {
                    return Err(refused("the disclosed secret is not the one the seats committed to"));
                }
                // Records nothing binds open to whatever their maker sealed: none are opened. A
                // relayed or resumed session ran no check (its release order admits none,
                // `pqtlsn_wire::table::Rule::CheckProfile`), where the limit decides nothing; a
                // deferred one ran the application's, judged at the limit the application recorded.
                let (check, over) = match (&st.part, app) {
                    (Part::Shared { release: Commitment::Deferred { .. } | Commitment::Sealed { .. }, .. }, Some((_, check, over))) => (check, over),
                    _ => (Check::Off, false),
                };
                bound.then(|| decrypt_response(st.suite, sats, &self.response_records, check, over)).transpose()?
            }
            None => None,
        };
        Ok(Verified {
            statement: st.clone(),
            attested,
            seats: m.seats,
            threshold: m.threshold,
            signers,
            seat_key_digests: self.seat_keys.iter().map(|k| sha3_256(k)).collect(),
            response_record_digests: response_roots.into_iter().enumerate().map(|(i, d)| (i as u64, d)).collect(),
            response_commitment: response,
            response_bound: bound,
            http: opened.as_ref().and_then(|o| completeness_each(&o.plaintext, &requests.iter().map(|r| r.method.as_str()).collect::<Vec<_>>()).ok()),
            requests,
            close_notify: opened.as_ref().map(|o| o.close_notify),
            response_plaintext: opened.map(|o| o.plaintext),
        })
    }

    /// Re-validate the carried certificate chain for the statement's server name at the
    /// statement's time under `roots` (the verifier's own trust anchors, which need not be the
    /// seats'). [`Receipt::verify`] checks only that the chain is the one the seats verified; the
    /// seats' roots are not in the statement. The `CertificateVerify` itself is not in the receipt:
    /// that the server signed this handshake rests on the seats having checked it.
    pub fn verify_chain(&self, roots: &Roots, policy: P256CaPolicy) -> Result<CertificateChainReport> {
        let m = SignedMessage::parse(&self.signed_message)?;
        verify_chain(&m.statement.server_name, &self.certificate_chain, m.statement.time_unix, policy, roots)
            .map_err(|_| refused("the certificate chain does not validate for the server name at the statement's time"))
    }

    /// [`Receipt::verify`], and the seat keys are exactly `pinned` (SHA3-256 digests), seat by
    /// seat in order: a pin list is the seat set, index to key, not a set of keys any of which may
    /// stand anywhere (review-2 G2).
    pub fn verify_pinned(&self, pinned: &[[u8; 32]]) -> Result<Verified> {
        let v = self.verify()?;
        if v.seat_key_digests != pinned {
            return Err(refused("the seat keys are not the pinned ones, seat by seat"));
        }
        Ok(v)
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n).ok_or(MpcError::Malformed("receipt"))?).ok_or(MpcError::Malformed("receipt truncated"))?;
        self.at += n;
        Ok(s)
    }

    fn int(&mut self, width: usize) -> Result<usize> {
        Ok(self.take(width)?.iter().fold(0usize, |a, b| (a << 8) | usize::from(*b)))
    }

    fn vec(&mut self, width: usize) -> Result<Vec<u8>> {
        let n = self.int(width)?;
        Ok(self.take(n)?.to_vec())
    }
}
