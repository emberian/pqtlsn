//! The notarization receipt: one type for both engines and both modes, its byte format, and the
//! function that verifies it.
//!
//! A receipt carries the message the seats signed exactly as they signed it
//! ([`crate::quorum::signed_message`]: session id, quorum shape, engine, share commitments, and the
//! [`Statement`]), the seats' verification keys and signatures, and the public material a verifier
//! recomputes the statement's digests from: the certificate chain, the hellos, and the request and
//! response records as ciphertext. If the prover chose to disclose it, it also carries
//! `server_application_traffic_secret_0`, and then anyone can read the response.
//!
//! # Byte format (`pqtlsn-receipt/2`)
//!
//! Integers are big-endian; `vec32(x)` is a four-byte length then `x`, `vec16`, `vec8` likewise.
//!
//! ```text
//! magic              16 bytes  "pqtlsn-receipt/2"
//! signed_message     vec32     the statement message: the 434-byte statement H_C every seat
//!                              signed, then its preimage (`crate::quorum::signed_message`)
//! seat_keys          u16 count, then count x vec16(ML-DSA-87 verification key), by seat index
//! signatures         u16 count, then count x (u16 seat, vec16(ML-DSA-87 signature on H_C),
//!                    vec16(Jorts Everyday80 signature on Keccak-256(H_C), or empty))
//! certificate_chain  u16 count, then count x vec32(DER), as transmitted
//! client_hello       vec32     the handshake message as sent
//! server_hello       vec32     the handshake message as received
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
//! [`Receipt::verify_pinned`]); that the certificate chain, the hellos and both record lists hash
//! to the statement's values; that the hellos are a TLS 1.3 exchange for the statement's server
//! name, group and suite; and, if a secret is disclosed, that it is the one the statement commits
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
//!   holds after a split is what [`Verified::request_split`] names: the seats sealed the tail
//!   ([`RequestSplit::KeyUpdate`]); the notary sealed it and proved it to the prover before it was
//!   sent ([`RequestSplit::ProvedTail`]: exact, unless the notary was also on the network path,
//!   where it could replace the tail once); or the prover sealed a private body alone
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
//!   server sent at sequence numbers `0..k`. Under [`ReleaseOrder::Relayed`] the statement names
//!   their commitment; under [`ReleaseOrder::ChainOrdered`] it names none, and the order is the
//!   chain's: the records are bound only by the request account the statement names, which
//!   [`Receipt::verify_on_chain`] reads (the program and cluster the statement names, its
//!   statement digest, released, and its `RESP_COMMIT`, the Keccak-256 of the sealed buffer).
//!   Without it a chain-ordered receipt opens no plaintext ([`Verified::response_bound`] false):
//!   anyone holding the disclosed secret can seal records of its own under it;
//! * the seats signed within [`crate::quorum::STATEMENT_TIME_SKEW`] of `time_unix` by their clocks.
//!
//! It does **not** attest:
//!
//! * that the certificate chain validates under the verifier's roots: the seats' roots are not in
//!   the statement; [`Receipt::verify_chain`] re-checks the carried chain for the server name at the
//!   statement's time under roots the verifier chooses;
//! * that the response is complete: only [`Verified::close_notify`] (the server's encrypted
//!   `close_notify` as the last committed record) marks the end of the stream, and
//!   [`Verified::http`] whether the bytes are a whole HTTP message, both known only with the
//!   secret disclosed; otherwise the records may be a prefix;
//! * anything about plaintext unless the secret is disclosed; nothing in this repository proves
//!   statements about undisclosed plaintext;
//! * freshness beyond the signed time;
//! * peek resistance under [`Engine::Asymmetric`] or [`Engine::Resumption`]: there the prover could
//!   have read the response before committing to it ([`Verified::peek_resistant`] is false;
//!   [`crate::session::Engine`]).
//!
//! Under [`Engine::Resumption`] (Ticket to Hide, [`crate::resumption`]) the first bullet reads
//! differently: the seat verified the chain and `CertificateVerify` in **its own** full handshake
//! with `server_name` in the same session, and the notarized connection resumed the ticket that
//! handshake issued, so the server proved possession of the resumption PSK rather than signing
//! this transcript. The statement's `hello_hash`, `handshake_hash` and server handshake traffic
//! secret are zero, and the receipt carries no hellos: the seat never knew them, and must not.
//!
//! Under [`KeyExchange::SplitHybrid`] ([`Verified::key_exchange`]; engine bytes 3 and 4) the
//! first point above holds only if, in addition, X25519 was not broken by the prover during the
//! session: the prover holds the ML-KEM half of the shared secret, so the notary's X25519 half is
//! all that keeps the keys from it ([`crate::split_hybrid`], "What a relying party should
//! conclude"). Privacy of the request and response against the notary then rests on ML-KEM-768
//! alone.

use crate::error::{MpcError, Result};
use crate::keyupdate::RequestSplit;
use crate::notarize::{decrypt_response, Notarized};
use crate::quorum::{
    chain_response_commitment, count_valid_signatures, record_root, request_commitment, response_commitment, sats_commitment, server_key_digest,
    statement_digest, ReleaseOrder, SeatSignature, SignedMessage, Statement,
};
pub use crate::relay::RequestBinding;
use crate::session::Engine;
use crate::split_hybrid::KeyExchange;
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_tls::flight::check_hellos;
use pqtlsn_tls::http::{completeness, Completeness};
use pqtlsn_tls::webpki::{verify_chain, CertificateChainReport, P256CaPolicy, Roots};
use pqtlsn_tls::wire::{parse_client_hello_body, parse_handshake_message, HS_CLIENT_HELLO};

const MAGIC: &[u8; 16] = b"pqtlsn-receipt/2";

/// A notarization receipt (see the module documentation for its byte format).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The bytes every signing seat signed.
    pub signed_message: Vec<u8>,
    /// The seats' ML-DSA-87 verification keys, by seat index.
    pub seat_keys: Vec<Vec<u8>>,
    pub signatures: Vec<SeatSignature>,
    pub certificate_chain: Vec<Vec<u8>>,
    pub client_hello: Vec<u8>,
    pub server_hello: Vec<u8>,
    pub request_records: Vec<Vec<u8>>,
    pub response_records: Vec<Vec<u8>>,
    /// `server_application_traffic_secret_0`, if the prover disclosed it.
    pub disclosed_sats: Option<Vec<u8>>,
}

/// What a receipt that verified says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub statement: Statement,
    pub engine: Engine,
    /// Who held the key-exchange secret ([`crate::split_hybrid`]): what the first attested point
    /// rests on.
    pub key_exchange: KeyExchange,
    /// Whether the engine prevents the prover from reading the response before it is committed.
    pub peek_resistant: bool,
    /// What the server is attested to have received of the request records: a prefix
    /// ([`RequestBinding::Prover`]), or exactly them on one seat's word ([`RequestBinding::Seat`]).
    pub request_binding: RequestBinding,
    /// Where the request was split at a client `KeyUpdate`, and who sealed what followed
    /// ([`crate::keyupdate::RequestSplit`]), as the seats signed it.
    pub request_split: RequestSplit,
    pub seats: usize,
    pub threshold: usize,
    /// Seats whose signature verified.
    pub signers: Vec<usize>,
    /// SHA3-256 of each seat's verification key, by seat index: what a verifier pins.
    pub seat_key_digests: Vec<[u8; 32]>,
    /// `(sequence number, record root)` of every response record ([`crate::quorum::record_root`]):
    /// what a proof about a record's contents starts from.
    pub response_record_digests: Vec<(u64, [u8; 32])>,
    /// [`crate::quorum::response_commitment`] of the carried response records: under
    /// [`ReleaseOrder::Relayed`] the signed one. (Under [`ReleaseOrder::ChainOrdered`] the chain
    /// holds another function of them, [`crate::quorum::chain_response_commitment`], which
    /// [`Receipt::verify_on_chain`] compares.)
    pub response_commitment: [u8; 32],
    /// Whether the response records are bound to what the server sent: by the signed statement
    /// ([`ReleaseOrder::Relayed`]) or by the request account's commitment the caller supplied
    /// ([`ReleaseOrder::ChainOrdered`], [`Receipt::verify_on_chain`]). Only a bound response is
    /// opened.
    pub response_bound: bool,
    /// `Keccak-256(H_C)`: what each seat's Jorts key signed and the program stores.
    pub statement_digest: [u8; 32],
    /// Seats that carried a Jorts signature (not verified here: the program verifies it under the
    /// key it pins).
    pub jorts_signers: Vec<usize>,
    /// The response, if the secret was disclosed.
    pub response_plaintext: Option<Vec<u8>>,
    /// Whether the committed records end with the server's `close_notify` (known only if the
    /// secret was disclosed).
    pub close_notify: Option<bool>,
    /// Whether the response is one whole HTTP/1.1 message (known only if the secret was disclosed;
    /// `None` also if it does not parse as HTTP).
    pub http: Option<Completeness>,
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
        let resumed = SignedMessage::parse(&n.release.signed_message).is_ok_and(|m| m.engine == Engine::Resumption);
        let hello = |h: &Vec<u8>| if resumed { Vec::new() } else { h.clone() };
        Self {
            signed_message: n.release.signed_message.clone(),
            seat_keys,
            signatures: n.release.signatures.clone(),
            certificate_chain: n.flight.certificate_chain.clone(),
            client_hello: hello(&n.client_hello),
            server_hello: hello(&n.server_hello),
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
            vec16(&mut v, &s.jorts);
        }
        v.extend_from_slice(&count16(self.certificate_chain.len()));
        for c in &self.certificate_chain {
            vec32(&mut v, c);
        }
        vec32(&mut v, &self.client_hello);
        vec32(&mut v, &self.server_hello);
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

    /// Parse exactly the bytes [`Receipt::to_bytes`] produces.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader { b, at: 0 };
        if r.take(16)? != MAGIC {
            return Err(MpcError::Malformed("receipt magic"));
        }
        let signed_message = r.vec(4)?;
        let seat_keys = (0..r.int(2)?).map(|_| r.vec(2)).collect::<Result<_>>()?;
        let signatures =
            (0..r.int(2)?).map(|_| Ok(SeatSignature { seat: r.int(2)?, signature: r.vec(2)?, jorts: r.vec(2)? })).collect::<Result<_>>()?;
        let certificate_chain = (0..r.int(2)?).map(|_| r.vec(4)).collect::<Result<_>>()?;
        let client_hello = r.vec(4)?;
        let server_hello = r.vec(4)?;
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
            client_hello,
            server_hello,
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

    /// [`Receipt::verify`] of a chain-ordered receipt with its response bound by the chain: `view`
    /// (the cluster and program the statement names) holds the statement's request account, its
    /// `STATEMENT_DIGEST` is this statement's, the seat released (the account is past
    /// `COMMITTED`), and the carried records are the sealed buffer
    /// ([`crate::quorum::chain_response_commitment`] equals its `RESP_COMMIT`). Then the response
    /// is bound and, with the disclosed secret, opened.
    ///
    /// # Seam contract: receipt to verifier
    ///
    /// *A receipt that verifies here guarantees:* the seat keys it carries are the ones its
    /// statement names, and enough of them signed it; the request account the statement names
    /// holds this statement's digest and is past COMMITTED (the seat released); the records it
    /// carries are the buffer sealed there; and the response it discloses opens under the secret
    /// it discloses.
    ///
    /// *It assumes:* that `view` reads the chain honestly (the verifier's own endpoints), and
    /// that the verifier knows the seat's keys by other means ([`Verified::seat_key_digests`],
    /// [`Receipt::verify_pinned`]): a receipt cannot vouch for its own signers.
    ///
    /// *A breach is caught by* `sol/client/tests/matrix.rs` `run`: the receipt of every
    /// supported policy's session is verified by this function against the account the real
    /// program wrote (the commitment the chain computes, not one computed beside it), and must
    /// open to the response the server sent.
    pub fn verify_on_chain(&self, view: &dyn crate::chain::ChainView) -> Result<Verified> {
        use pqtlsn_sol_wire::account::request as rq;
        let m = SignedMessage::parse(&self.signed_message)?;
        let st = &m.statement;
        if st.release != ReleaseOrder::ChainOrdered {
            return Err(refused("a relayed receipt's statement binds its response itself: no request account to read"));
        }
        let cluster = view.cluster();
        if cluster.program_id != st.chain.program_id || cluster.genesis != st.chain.genesis {
            return Err(refused("the chain read is not the program and cluster the statement names"));
        }
        let data = view.account(&st.context)?.ok_or(refused("the statement's request account is not on the chain (or not the program's)"))?;
        rq::layout(&data).ok_or(refused("the statement's request account is not a request"))?;
        let at = |o: usize| -> [u8; 32] { data[o..o + 32].try_into().expect("32 bytes inside the head") };
        if Some(at(rq::STATEMENT_DIGEST)) != statement_digest(&self.signed_message) {
            return Err(refused("the request account committed another statement"));
        }
        if !matches!(data[rq::STATE], rq::RELEASED | rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED) {
            return Err(refused("the seat has not released the request (its account is not past COMMITTED)"));
        }
        self.verify_bound(Some(at(rq::RESP_COMMIT)))
    }

    /// [`Receipt::verify`] with, for a chain-ordered receipt, the request account's `RESP_COMMIT`,
    /// which the carried records must have. The caller has checked the account it came from
    /// ([`Receipt::verify_on_chain`]).
    fn verify_bound(&self, chain_commit: Option<[u8; 32]>) -> Result<Verified> {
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
        if m.engine == Engine::Resumption {
            // The seats held no transcript and signed zeros for it; the chain is the one the seat
            // verified in its own ticket connection.
            let zero = |v: &[u8]| v.len() == st.suite.hash().out_len() && v.iter().all(|b| *b == 0);
            if !(zero(&st.hello_hash) && zero(&st.handshake_hash) && zero(&st.server_handshake_traffic_secret)) {
                return Err(refused("a resumption statement carries no transcript values"));
            }
            if !self.client_hello.is_empty() || !self.server_hello.is_empty() {
                return Err(refused("a resumption receipt carries no hellos"));
            }
        } else {
            let hellos = [self.client_hello.as_slice(), self.server_hello.as_slice()].concat();
            if st.suite.hash().hash(&hellos) != st.hello_hash {
                return Err(refused("the hellos are not the ones the seats hashed"));
            }
            // The hellos are a TLS 1.3 exchange for the statement's name, group and suite (the
            // share binding itself the seats checked against the share they generated).
            let ch = parse_client_hello_body(parse_handshake_message(&self.client_hello, HS_CLIENT_HELLO).map_err(|_| refused("ClientHello"))?)
                .map_err(|_| refused("ClientHello"))?;
            let share = ch.key_shares().ok().and_then(|s| s.first().map(|e| e.1.clone())).ok_or(refused("ClientHello key share"))?;
            check_hellos(&self.client_hello, &self.server_hello, st.group, &share, &st.server_name, &[st.suite])
                .map_err(|_| refused("the hellos are not an exchange for the statement's server, group and suite"))?;
        }
        if request_commitment(&m.sid, &self.request_records) != Some(st.req_commit) {
            return Err(refused("the request records are not the ones the seats committed to"));
        }
        let response = response_commitment(&m.sid, &self.response_records).ok_or(refused("a response record is not a protected record"))?;
        let bound = match (st.release, chain_commit) {
            (ReleaseOrder::Relayed, _) if response != st.resp_ciphertext_commit => {
                return Err(refused("the response records are not the ones the seats committed to"));
            }
            (ReleaseOrder::Relayed, _) => true,
            (ReleaseOrder::ChainOrdered, Some(c)) if chain_response_commitment(&self.response_records) != Some(c) => {
                return Err(refused("the response records are not the ones sealed on-chain"));
            }
            (ReleaseOrder::ChainOrdered, c) => c.is_some(),
        };
        let opened = match &self.disclosed_sats {
            Some(sats) => {
                // The disclosed secret must be the committed one before it opens anything.
                if sats_commitment(sats) != st.sats_commitment {
                    return Err(refused("the disclosed secret is not the one the seats committed to"));
                }
                // Records nothing binds open to whatever their maker sealed: none are opened.
                bound.then(|| decrypt_response(st.suite, sats, &self.response_records)).transpose()?
            }
            None => None,
        };
        let jorts_signers = self.signatures.iter().filter(|s| !s.jorts.is_empty() && signers.contains(&s.seat)).map(|s| s.seat).collect();
        Ok(Verified {
            statement: st.clone(),
            engine: m.engine,
            key_exchange: m.key_exchange,
            peek_resistant: m.engine == Engine::Authenticated,
            request_binding: m.request_binding,
            request_split: m.request_split,
            seats: m.seats,
            threshold: m.threshold,
            signers,
            seat_key_digests: self.seat_keys.iter().map(|k| sha3_256(k)).collect(),
            response_record_digests: self
                .response_records
                .iter()
                .enumerate()
                .map(|(i, r)| record_root(i as u32, r).map(|d| (i as u64, d)))
                .collect::<Option<_>>()
                .ok_or(refused("a response record is not a protected record"))?,
            response_commitment: response,
            response_bound: bound,
            statement_digest: statement_digest(&self.signed_message).expect("parsed"),
            jorts_signers,
            http: opened.as_ref().and_then(|o| completeness(&o.plaintext).ok()),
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
