//! The notarization receipt: one type for both engines and both modes, its byte format, and the
//! function that verifies it.
//!
//! A receipt carries the message the seats signed exactly as they signed it
//! ([`crate::quorum::signed_message`]: session id, quorum shape, engine, share commitments, and the
//! [`Statement`]), the seats' verification keys and signatures, and the public material a verifier
//! recomputes the statement's digests from: the certificate chain, the hellos, the request template
//! (what was asked, as every seat checked it), and the request and response records as ciphertext.
//! If the prover chose to disclose them, it also carries `server_application_traffic_secret_0`,
//! and then anyone can read the response, and `client_application_traffic_secret_0`, and then anyone
//! can read the request, its private bytes included.
//!
//! # Byte format
//!
//! `pqtlsn-receipt/6`, defined in the dependency-free [`pqtlsn_wire::receipt`] (which parses and
//! encodes it, with no check): the signed message, the seat keys and signatures, the certificate
//! chain, the hellos (absent for kind 3), the request template, the request and response records,
//! and the disclosed `SATS_0` and `CATS_0`, each optional. [`Receipt`] is that type; this module
//! adds its construction from a session ([`ReceiptExt::new`]) and its verification
//! ([`ReceiptExt::verify`]). The JSON the CLI prints is a rendering of it, not its definition.
//!
//! # What a receipt attests
//!
//! [`ReceiptExt::verify`] checks that the signed message parses (its preimage hashing to the digests
//! in the signed statement);
//! that at least `t` distinct seats signed it under the keys carried (or under pinned keys,
//! [`ReceiptExt::verify_pinned`]); that the certificate chain, the hellos, the request templates and
//! both record lists hash to the statement's values; that the hellos are a TLS 1.3 exchange for the
//! statement's server name, group and suite; that the templates are a list in the request grammar
//! for that name ([`pqtlsn_tls::request::check_requests`]), which makes them
//! [`Verified::requests`]; if `SATS_0` is disclosed, that it is the one the statement commits to
//! ([`crate::quorum::sats_commitment`]) before any record is opened with it, and that every
//! response record opens under it; and if `CATS_0` is disclosed, that it is the one the statement
//! commits to ([`crate::quorum::cats_commitment`]), and that the request records open under it (and,
//! after a client `KeyUpdate`, under the next secret it determines) to the signed templates: every
//! public byte as the seats checked it, every private byte in its class, one record per request of
//! a joint list, at most one `KeyUpdate` and only under a split ([`Verified::request_plaintext`]).
//! If that passes, and fewer than `t` seats deviate, and the verifier knows the seat keys to be the
//! seats':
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
//!   [`ReceiptExt::verify_committed`]. Without it a deferred receipt opens no plaintext
//!   ([`Verified::response_bound`] false): anyone holding the disclosed secret can seal records of
//!   its own under it;
//! * the seats signed within [`pqtlsn_wire::statement::STATEMENT_TIME_SKEW`] of `time_unix` by their clocks.
//!
//! It does **not** attest:
//!
//! * that the certificate chain validates under the verifier's roots: the seats' roots are not in
//!   the statement; [`ReceiptExt::verify_chain`] re-checks the carried chain for the server name at the
//!   statement's time under roots the verifier chooses;
//! * that the response is complete: only [`Verified::close_notify`] (the server's encrypted
//!   `close_notify` as the last committed record) marks the end of the stream, and
//!   [`Verified::http`] which answers are whole HTTP messages, both known only with the secret
//!   disclosed; otherwise the records may be a prefix. Where each answer ends depends on its
//!   request's method too (a `HEAD` response ends with its headers): the stream is split by the
//!   methods of the templates the seats signed ([`pqtlsn_tls::http::completeness_each`]). Of a
//!   list, the prover may have sent the server a prefix of the requests;
//! * anything about the response's plaintext unless `SATS_0` is disclosed, or about the private
//!   bytes of the request unless `CATS_0` is; nothing in this repository proves statements about
//!   undisclosed plaintext (a proof about it starts from the commitments the statement signs);
//! * under [`RequestSplit::ProverTail`] with the prover holding the connection, that the server
//!   received the tail records the receipt carries: they are the prover's report, which the
//!   disclosed `CATS_0` shows to be records of the session's next key opening to a body of the
//!   attested length, and the prover could have sent the server other records under that key
//!   ([`crate::keyupdate`], "What binds the records after the split");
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
    cats_commitment, count_valid_signatures, deferred_response_commitment, request_commitment, response_commitment_and_roots, sats_commitment,
    server_key_digest, Part, SignedMessage, Statement,
};
pub use crate::relay::RequestBinding;
use crate::session::Engine;
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::tls13::CipherSuite;
use pqtlsn_tls::flight::check_hellos;
use pqtlsn_tls::http::{completeness_each, Completeness};
use pqtlsn_tls::request::{check_templates, ByteClass};
use pqtlsn_tls::webpki::{verify_chain, CertificateChainReport, P256CaPolicy, Roots};
use pqtlsn_tls::wire::{parse_client_hello_body, parse_handshake_message, HS_CLIENT_HELLO};
pub use pqtlsn_wire::receipt::{Hellos, Receipt, ReceiptError, SeatSignature, MAGIC};
use pqtlsn_wire::statement::{Kind, NotaryPosition, Release as Commitment};
pub use pqtlsn_wire::table::Check;
use std::ops::Range;
use zeroize::Zeroize;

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
    /// them, [`crate::quorum::deferred_response_commitment`], which [`ReceiptExt::verify_committed`]
    /// compares.)
    pub response_commitment: [u8; 32],
    /// Whether the response records are bound to what the server sent: by the signed statement
    /// (kinds 1 and 3) or by the application's commitment the caller supplied (kind 2,
    /// [`ReceiptExt::verify_committed`]). Only a bound response is opened.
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
    /// Each request's plaintext, private bytes included, if `CATS_0` was disclosed: what the
    /// request records open to under it, checked against [`Self::requests`] (`open_requests`).
    pub request_plaintext: Option<Vec<Vec<u8>>>,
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

/// How much of a session's released secrets a receipt carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Disclose {
    /// `server_application_traffic_secret_0`: anyone can read the response.
    pub response: bool,
    /// `client_application_traffic_secret_0`: anyone can read the request, its private bytes (a
    /// credential, a hidden body) included.
    pub request: bool,
}

impl Disclose {
    /// Neither secret.
    pub const NONE: Self = Self { response: false, request: false };
    /// The response's secret.
    pub const RESPONSE: Self = Self { response: true, request: false };
    /// Both secrets.
    pub const ALL: Self = Self { response: true, request: true };
}

/// [`Receipt`]'s construction from a session and its verification. The type and its bytes are
/// [`pqtlsn_wire::receipt`]'s, which a reader that only parses depends on alone.
pub trait ReceiptExt: Sized {
    /// The receipt of a notarized session, with the released secrets `disclose` names.
    fn new(n: &Notarized, seat_keys: Vec<Vec<u8>>, disclose: Disclose) -> Self;

    /// Verify the receipt against the seat keys it carries. Those keys mean something only if the
    /// verifier knows them to be the seats': compare [`Verified::seat_key_digests`] with keys
    /// obtained out of band, or use [`ReceiptExt::verify_pinned`].
    fn verify(&self) -> Result<Verified>;

    /// [`ReceiptExt::verify`] for a deferred receipt (kind 2) whose response commitment the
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
    fn verify_committed(&self, resp_commit: [u8; 32], check: Check, over: bool) -> Result<Verified>;

    /// Re-validate the carried certificate chain for the statement's server name at the
    /// statement's time under `roots` (the verifier's own trust anchors, which need not be the
    /// seats'). [`ReceiptExt::verify`] checks only that the chain is the one the seats verified; the
    /// seats' roots are not in the statement. The `CertificateVerify` itself is not in the receipt:
    /// that the server signed this handshake rests on the seats having checked it.
    fn verify_chain(&self, roots: &Roots, policy: P256CaPolicy) -> Result<CertificateChainReport>;

    /// [`ReceiptExt::verify`], and the seat keys are exactly `pinned` (SHA3-256 digests), seat by
    /// seat in order: a pin list is the seat set, index to key, not a set of keys any of which may
    /// stand anywhere (review-2 G2).
    fn verify_pinned(&self, pinned: &[[u8; 32]]) -> Result<Verified>;
}

impl ReceiptExt for Receipt {
    fn new(n: &Notarized, seat_keys: Vec<Vec<u8>>, disclose: Disclose) -> Self {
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
            disclosed_sats: disclose.response.then(|| n.release.server_application_traffic_secret.clone()),
            disclosed_cats: disclose.request.then(|| n.release.client_application_traffic_secret.clone()),
        }
    }

    fn verify(&self) -> Result<Verified> {
        verify_bound(self, None)
    }

    fn verify_committed(&self, resp_commit: [u8; 32], check: Check, over: bool) -> Result<Verified> {
        verify_bound(self, Some((resp_commit, check, over)))
    }

    fn verify_chain(&self, roots: &Roots, policy: P256CaPolicy) -> Result<CertificateChainReport> {
        let m = SignedMessage::parse(&self.signed_message)?;
        verify_chain(&m.statement.server_name, &self.certificate_chain, m.statement.time_unix, policy, roots)
            .map_err(|_| refused("the certificate chain does not validate for the server name at the statement's time"))
    }

    fn verify_pinned(&self, pinned: &[[u8; 32]]) -> Result<Verified> {
        let v = self.verify()?;
        if v.seat_key_digests != pinned {
            return Err(refused("the seat keys are not the pinned ones, seat by seat"));
        }
        Ok(v)
    }
}

/// [`ReceiptExt::verify`] with, for a deferred receipt, the commitment the application fixed,
/// which the carried records must have, the check it demanded and whether the records cross
/// its limit ([`ReceiptExt::verify_committed`]).
fn verify_bound(r: &Receipt, app: Option<([u8; 32], Check, bool)>) -> Result<Verified> {
    let m = SignedMessage::parse(&r.signed_message)?;
    let st = &m.statement;
    if r.seat_keys.len() != m.seats {
        return Err(refused("the receipt carries another number of seat keys than the signed quorum"));
    }
    // One key under two indices would let one seat's signature count twice (review-2 G2).
    if r.seat_keys.iter().enumerate().any(|(i, k)| r.seat_keys[..i].contains(k)) {
        return Err(refused("the receipt carries one seat key under two indices"));
    }
    // The keys, by index, are the ones every signing seat held (review-2 G2, part 3).
    if crate::quorum::seat_keys_digest(&r.seat_keys) != st.seat_keys {
        return Err(refused("the receipt's seat keys are not the ones the seats signed for"));
    }
    let mut signers = Vec::new();
    for s in &r.signatures {
        if count_valid_signatures(&r.seat_keys, &r.signed_message, std::slice::from_ref(s)) == 1 && !signers.contains(&s.seat) {
            signers.push(s.seat);
        }
    }
    if signers.len() < m.threshold {
        return Err(refused("fewer than t seats signed"));
    }
    if server_key_digest(&r.certificate_chain) != Some(st.server_key) {
        return Err(refused("the certificate chain's leaf key is not the one the seats verified"));
    }
    let attested = match (&st.part, &r.hellos) {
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
        check_templates(&r.request_template, &st.server_name).map_err(|_| refused("the request template is outside the request grammar"))?;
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
    if request_commitment(&m.sid, &r.request_records) != Some(st.req_commit) {
        return Err(refused("the request records are not the ones the seats committed to"));
    }
    // Every record's own root and the stream's commitment, from one pass over the records.
    let (response, response_roots) =
        response_commitment_and_roots(&m.sid, &r.response_records).ok_or(refused("a response record is not a protected record"))?;
    let bound = match (&st.part, app.map(|(c, _, _)| c)) {
        (Part::Shared { release: Commitment::Relayed { resp_commit }, .. } | Part::Resumed { resp_commit, .. }, _) if response != *resp_commit => {
            return Err(refused("the response records are not the ones the seats committed to"));
        }
        (Part::Shared { release: Commitment::Relayed { .. }, .. } | Part::Resumed { .. }, _) => true,
        (Part::Shared { release: Commitment::Deferred { .. } | Commitment::Sealed { .. }, .. }, Some(c))
            if deferred_response_commitment(&r.response_records) != Some(c) =>
        {
            return Err(refused("the response records are not the ones the application committed"));
        }
        (Part::Shared { release: Commitment::Deferred { .. } | Commitment::Sealed { .. }, .. }, c) => c.is_some(),
    };
    let opened = match &r.disclosed_sats {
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
            bound.then(|| decrypt_response(st.suite, sats, &r.response_records, check, over)).transpose()?
        }
        None => None,
    };
    let request_plaintext = match &r.disclosed_cats {
        Some(cats) => {
            // The disclosed client secret must be the committed one before it opens anything.
            if cats_commitment(cats) != st.cats_commitment {
                return Err(refused("the disclosed client secret is not the one the seats committed to"));
            }
            Some(open_requests(st.suite, cats, m.request_split, &r.request_records, &requests)?)
        }
        None => None,
    };
    Ok(Verified {
        statement: st.clone(),
        attested,
        seats: m.seats,
        threshold: m.threshold,
        signers,
        seat_key_digests: r.seat_keys.iter().map(|k| sha3_256(k)).collect(),
        response_record_digests: response_roots.into_iter().enumerate().map(|(i, d)| (i as u64, d)).collect(),
        response_commitment: response,
        response_bound: bound,
        http: opened.as_ref().and_then(|o| completeness_each(&o.plaintext, &requests.iter().map(|r| r.method.as_str()).collect::<Vec<_>>()).ok()),
        requests,
        close_notify: opened.as_ref().map(|o| o.close_notify),
        response_plaintext: opened.map(|o| o.plaintext),
        request_plaintext,
    })
}

/// The request records opened under `cats`, a client secret the statement commits to, and checked
/// against the requests the seats signed: each request's plaintext.
///
/// The records open in order from sequence number 0 under `cats`; a record whose content type is
/// handshake must be the `KeyUpdate` the signed `split` sends (at most one, and none for a joint
/// request), after which the records open under `HKDF-Expand-Label(cats, "traffic upd", "", Hl)`
/// from sequence number 0 again (RFC 8446 sections 4.6.3, 5.3, 7.2); every other record is
/// application data. A joint list is one record per request, in order; a split request is its
/// application data concatenated. Each plaintext must have its template's length, its template's
/// byte at every public position, and at every private position a byte of the class the seats
/// enforced.
fn open_requests(suite: CipherSuite, cats: &[u8], split: RequestSplit, records: &[Vec<u8>], requests: &[AttestedRequest]) -> Result<Vec<Vec<u8>>> {
    use crate::keyupdate::{key_update_message, next_traffic_secret};
    use pqtlsn_tls::record::{parse_record, RecordKeys};
    use pqtlsn_tls::wire::{CONTENT_APPLICATION_DATA, CONTENT_HANDSHAKE};
    let mut keys = RecordKeys::new(suite, cats);
    let (mut seq, mut updated) = (0u64, false);
    let mut contents: Vec<Vec<u8>> = Vec::new();
    for raw in records {
        let rec = parse_record(raw).map_err(|_| refused("a request record is not a protected record"))?;
        let (content, ty) = keys.open(seq, &rec).map_err(|_| refused("a request record does not open under the disclosed client secret"))?;
        match ty {
            CONTENT_APPLICATION_DATA => {
                contents.push(content);
                seq += 1;
            }
            CONTENT_HANDSHAKE if !updated && split.ask_server().is_some_and(|ask| content == key_update_message(ask)) => {
                let mut next = next_traffic_secret(suite.hash(), cats);
                keys = RecordKeys::new(suite, &next);
                next.zeroize();
                (seq, updated) = (0, true);
            }
            _ => return Err(refused("a request record is neither application data nor the signed split's KeyUpdate")),
        }
    }
    let plaintexts = match split {
        RequestSplit::Joint if contents.len() == requests.len() => contents,
        RequestSplit::Joint => return Err(refused("a joint list of requests is not one record per request")),
        _ if requests.len() == 1 => vec![contents.concat()],
        _ => return Err(refused("a split request is a list of one")),
    };
    for (p, r) in plaintexts.iter().zip(requests) {
        if p.len() != r.template.len() {
            return Err(refused("a request opens to another length than its template"));
        }
        let mut class = vec![ByteClass::Public; p.len()];
        for (range, c) in &r.hidden {
            class[range.clone()].fill(*c);
        }
        for ((b, t), c) in p.iter().zip(&r.template).zip(&class) {
            let fits = if *c == ByteClass::Public { b == t } else { c.admits(*b) };
            if !fits {
                return Err(refused("a request opens to bytes the seats did not check"));
            }
        }
    }
    Ok(plaintexts)
}
