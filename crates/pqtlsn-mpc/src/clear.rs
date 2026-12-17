//! A single-party [`HandshakeEngine`]: the same interface as the MPC session with one ordinary
//! TLS client behind it. It exists so the TLS layer can be developed and tested against the seam
//! without running a multi-party protocol, and as the plain reference for what the MPC computes.
//! It decapsulates with the full FO transform, holds every secret in the clear, and runs the same
//! hello and flight checks as each MPC party. [`ClearEngine::resuming`] makes it the reference for
//! [`crate::session::Engine::Resumption`]: it fetches the ticket itself over a first connection
//! ([`crate::resumption::fetch_ticket`]) and resumes it with `psk_dhe_ke` on the notarized one.

use crate::error::{MpcError, Result};
use crate::keyupdate::{self, RequestSplit};
use crate::quorum::{
    cats_commitment, request_commitment, response_commitment, sats_commitment, server_key_digest, unix_now, Release, SecretCommitments, Statement,
};
use crate::session::{FlightOutcome, HandshakeEngine, HandshakeSecrets};
use pqtlsn_wire::statement::STATEMENT_TIME_SKEW;

use pqtlsn_crypto::mlkem::{DecapsKey, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::x25519;
use pqtlsn_tls::flight::{check_hellos, verify_flight, FlightPolicy};
use pqtlsn_tls::record::RecordKeys;
use pqtlsn_tls::request::Request;
use pqtlsn_tls::wire::{CONTENT_APPLICATION_DATA, CONTENT_HANDSHAKE};
use zeroize::Zeroize;

/// The clear engine has no seats and so no session id: its record commitments are under zero.
pub const CLEAR_SID: [u8; 32] = [0; 32];

pub struct ClearEngine {
    group: NamedGroup,
    suite: CipherSuite,
    policy: FlightPolicy,
    prg: Prg,
    client_share: Vec<u8>,
    hellos: Option<Vec<u8>>,
    hello_hash: Option<Vec<u8>>,
    hs: Option<HandshakeSecrets>,
    handshake_hash: Option<Vec<u8>>,
    cert_digest: Option<[u8; 32]>,
    resp_commit: Option<[u8; 32]>,
    key: Option<(DecapsKey, Option<[u8; 32]>)>,
    generated: bool,
    master: Option<Vec<u8>>,
    client_keys: Option<RecordKeys>,
    /// `CATS_0`, for a key-update split and the release.
    cats: Option<Vec<u8>>,
    sats: Option<Vec<u8>>,
    seq: u64,
    /// The request records sent, in order.
    request_records: Vec<Vec<u8>>,
    /// The list's requests whose records are not made yet.
    pending: std::collections::VecDeque<Vec<u8>>,
    request_template: [u8; 32],
    /// The application context ([`crate::session::Config::context`]).
    pub context: [u8; 32],
    /// Where the request changes keys ([`crate::keyupdate`]), as [`crate::session::Config::request_split`].
    pub request_split: RequestSplit,
    /// Resume a ticket this engine fetches ([`ClearEngine::resuming`]).
    resuming: bool,
    ticket: Option<crate::resumption::Ticket>,
}

impl ClearEngine {
    #[must_use]
    pub fn new(group: NamedGroup, suite: CipherSuite, policy: FlightPolicy) -> Self {
        Self {
            group,
            suite,
            policy,
            prg: Prg::from_os(),
            client_share: Vec::new(),
            hellos: None,
            hello_hash: None,
            hs: None,
            handshake_hash: None,
            cert_digest: None,
            resp_commit: None,
            key: None,
            generated: false,
            master: None,
            client_keys: None,
            cats: None,
            sats: None,
            seq: 0,
            request_records: Vec::new(),
            pending: std::collections::VecDeque::new(),
            request_template: [0; 32],
            context: [0; 32],
            request_split: RequestSplit::Joint,
            resuming: false,
            ticket: None,
        }
    }

    /// The clear reference of the resumption engine: [`HandshakeEngine::ticket`] fetches a ticket
    /// over a first connection, and the notarized connection resumes it.
    #[must_use]
    pub fn resuming(mut self) -> Self {
        self.resuming = true;
        self
    }
}

impl Drop for ClearEngine {
    fn drop(&mut self) {
        if let Some((_, Some(x))) = self.key.as_mut() {
            x.zeroize();
        }
        if let Some(m) = self.master.as_mut() {
            m.zeroize();
        }
        for s in [self.sats.as_mut(), self.cats.as_mut()].into_iter().flatten() {
            s.zeroize();
        }
    }
}

impl HandshakeEngine for ClearEngine {
    fn max_response_len(&self) -> usize {
        crate::session::MAX_RESPONSE_LEN
    }

    fn group(&self) -> NamedGroup {
        self.group
    }

    fn suite(&self) -> CipherSuite {
        self.suite
    }

    fn client_key_share(&mut self) -> Result<Vec<u8>> {
        if self.generated {
            return Err(MpcError::Protocol("the client key share was already generated"));
        }
        let params = if self.group.mlkem_rank() == 4 { ML_KEM_1024 } else { ML_KEM_768 };
        let dk = DecapsKey::generate(&params, &mut self.prg);
        let mut share = dk.encapsulation_key().to_vec();
        let x = self.group.has_x25519().then(|| self.prg.seed());
        if let Some(x) = &x {
            share.extend_from_slice(&x25519::x25519_base(x));
        }
        self.key = Some((dk, x));
        self.generated = true;
        self.client_share = share.clone();
        Ok(share)
    }

    fn ticket(&mut self, conn: &mut std::net::TcpStream) -> Result<Option<crate::resumption::Resumption>> {
        if !self.resuming {
            return Ok(None);
        }
        if self.ticket.is_some() || self.generated {
            return Err(MpcError::Protocol("one ticket, before the key share"));
        }
        let t = crate::resumption::fetch_ticket(conn, self.group, self.suite, &self.policy, &mut self.prg)?;
        let r = t.resumption();
        self.cert_digest = Some(t.cert_digest);
        self.ticket = Some(t);
        Ok(Some(r))
    }

    fn handshake(&mut self, client_hello: &[u8], server_hello: &[u8]) -> Result<HandshakeSecrets> {
        if !self.generated {
            return Err(MpcError::Protocol("generate the client key share first"));
        }
        let (dk, x) = self.key.take().ok_or(MpcError::KeyShareConsumed)?;
        let binding = match &self.ticket {
            Some(_) => pqtlsn_tls::flight::check_resumed_hellos(client_hello, server_hello, self.group, self.suite)
                .map_err(|_| MpcError::Refused("the server did not resume the offered ticket"))?,
            None => check_hellos(client_hello, server_hello, self.group, &self.client_share, &self.policy.server_name, &[self.suite])
                .map_err(|_| MpcError::Refused("the hellos do not bind the client key share"))?,
        };
        let alg = self.suite.hash();
        let server_key_share = &binding.server_share;
        let ct_len = dk.params().ct_len();
        let mut ss = dk.decapsulate(&server_key_share[..ct_len]).map_err(|_| MpcError::Malformed("ML-KEM ciphertext"))?.to_vec();
        if let Some(mut x) = x {
            let peer: [u8; 32] = server_key_share[ct_len..].try_into().unwrap();
            let dh = x25519::x25519(&x, &peer);
            x.zeroize();
            if dh == [0u8; 32] {
                return Err(MpcError::Malformed("server X25519 share has small order"));
            }
            ss.extend_from_slice(&dh);
        }
        let mut hs = match &self.ticket {
            Some(t) => tls13::psk_handshake_secret(alg, &t.early_secret(), &ss),
            None => tls13::handshake_secret(alg, &ss),
        };
        ss.zeroize();
        let hello_hash = alg.hash(&binding.transcript);
        let (client, server) = tls13::handshake_traffic_secrets(alg, &hs, &hello_hash);
        let secrets = HandshakeSecrets { client, server };
        self.hs = Some(secrets.clone());
        self.master = Some(tls13::master_secret(alg, &hs));
        hs.zeroize();
        self.hello_hash = Some(hello_hash);
        self.hellos = Some(binding.transcript);
        Ok(secrets)
    }

    fn server_flight(&mut self, records: &[Vec<u8>]) -> Result<FlightOutcome> {
        let shts = self.hs.as_ref().map(|s| s.server.clone()).ok_or(MpcError::Protocol("handshake first"))?;
        let transcript = self.hellos.take().ok_or(MpcError::Protocol("handshake first, flight once"))?;
        if let Some(t) = &self.ticket {
            let flight = pqtlsn_tls::flight::verify_resumed_flight(self.suite, &shts, transcript, &self.policy.alpn_protocols, records)
                .map_err(|_| MpcError::Refused("the resumed server flight does not verify"))?;
            let handshake_hash = self.suite.hash().hash(&flight.transcript);
            self.handshake_hash = Some(handshake_hash.clone());
            return Ok(FlightOutcome {
                hello_hash: self.hello_hash.clone().expect("set with the secrets"),
                handshake_hash,
                transcript: flight.transcript,
                server_key: t.cert_digest,
                certificate_chain: t.certificate_chain.clone(),
            });
        }
        let verified = verify_flight(&self.policy, self.suite, &shts, transcript, records)
            .map_err(|_| MpcError::Refused("the server flight does not verify"))?;
        let digest = server_key_digest(&verified.certificate_chain).ok_or(MpcError::Refused("the leaf certificate does not parse"))?;
        let handshake_hash = self.suite.hash().hash(&verified.transcript);
        self.handshake_hash = Some(handshake_hash.clone());
        self.cert_digest = Some(digest);
        Ok(FlightOutcome {
            hello_hash: self.hello_hash.clone().expect("set with the secrets"),
            handshake_hash,
            transcript: verified.transcript,
            server_key: digest,
            certificate_chain: verified.certificate_chain,
        })
    }

    fn application_keys(&mut self) -> Result<SecretCommitments> {
        let alg = self.suite.hash();
        let handshake_hash = self.handshake_hash.clone().ok_or(MpcError::Protocol("verify the server flight first"))?;
        let mut ms = self.master.take().ok_or(MpcError::Protocol("handshake secrets first"))?;
        let (mut cats, sats) = tls13::application_traffic_secrets(alg, &ms, &handshake_hash);
        ms.zeroize();
        self.client_keys = Some(RecordKeys::new(self.suite, &cats));
        let c = SecretCommitments { sats: sats_commitment(&sats), cats: cats_commitment(&cats) };
        self.cats = Some(core::mem::take(&mut cats));
        self.sats = Some(sats);
        Ok(c)
    }

    fn response(&mut self, records: &[Vec<u8>]) -> Result<[u8; 32]> {
        if self.client_keys.is_none() || self.resp_commit.is_some() {
            return Err(MpcError::Protocol("response after application keys, once"));
        }
        let c = response_commitment(&CLEAR_SID, records).ok_or(MpcError::Malformed("a response record is not a protected record"))?;
        self.resp_commit = Some(c);
        Ok(c)
    }

    fn encrypt_request(&mut self, requests: &[Request]) -> Result<Vec<Vec<u8>>> {
        let keys = self.client_keys.as_ref().ok_or(MpcError::Protocol("application keys first"))?;
        // The same grammar and the same split as every MPC party, so the clear engine signs the
        // same statement and puts the same plaintext under each key.
        if self.seq != 0 || self.request_template != [0; 32] {
            return Err(MpcError::Refused("a session encrypts its list of requests once"));
        }
        let templates: Vec<Request> = requests.iter().map(Request::redacted).collect();
        let checked = pqtlsn_tls::request::check_requests(&templates, &self.policy.server_name)
            .map_err(|_| MpcError::Refused("the request template is outside the request grammar"))?;
        if requests.len() > 1 && self.request_split != RequestSplit::Joint {
            return Err(MpcError::Refused("a session of several requests sends each as one joint record"));
        }
        self.request_template = pqtlsn_tls::request::list_digest(&templates);
        self.pending = requests[1..].iter().map(|r| r.text.clone()).collect();
        let (plaintext, private, checked) = (&requests[0].text, &requests[0].private, &checked[0]);
        let template = &templates[0].text;
        let split = self.request_split.split(template, private, &checked.classes)?;
        let ask = self.request_split.ask_server().filter(|_| split < plaintext.len());
        let too_long = |_| MpcError::Protocol("request too long for one record");
        let mut records = Vec::new();
        if split > 0 {
            records.push(keys.seal(self.seq, CONTENT_APPLICATION_DATA, &plaintext[..split]).map_err(too_long)?.encode());
            self.seq += 1;
        }
        if let Some(ask_server) = ask {
            records.push(keys.seal(self.seq, CONTENT_HANDSHAKE, &keyupdate::key_update_message(ask_server)).map_err(too_long)?.encode());
            self.seq += 1;
            let cats = self.cats.as_ref().ok_or(MpcError::Protocol("application keys first"))?;
            let cats1 = keyupdate::next_traffic_secret(self.suite.hash(), cats);
            records.extend(keyupdate::seal_tail(self.suite, &cats1, &plaintext[split..])?);
        }
        self.request_records.extend(records.iter().cloned());
        Ok(records)
    }

    fn next_request(&mut self) -> Result<Vec<u8>> {
        let keys = self.client_keys.as_ref().ok_or(MpcError::Protocol("application keys first"))?;
        let text = self.pending.pop_front().ok_or(MpcError::Protocol("every request of the list has its record"))?;
        let record =
            keys.seal(self.seq, CONTENT_APPLICATION_DATA, &text).map_err(|_| MpcError::Protocol("request too long for one record"))?.encode();
        self.seq += 1;
        self.request_records.push(record.clone());
        Ok(record)
    }

    fn request_commitment(&self) -> [u8; 32] {
        request_commitment(&CLEAR_SID, &self.request_records).unwrap_or_default()
    }

    fn request_template(&self) -> [u8; 32] {
        self.request_template
    }

    fn context(&self) -> [u8; 32] {
        self.context
    }

    fn commit_and_release(&mut self, statement: &Statement) -> Result<Release> {
        // A resumption's seats never hold the transcript: its statement has none (kind 3).
        let resp_commit = self.resp_commit.unwrap_or_default();
        let part = if self.ticket.is_some() {
            crate::quorum::Part::Resumed { position: pqtlsn_wire::statement::NotaryPosition::OffPath, resp_commit }
        } else {
            crate::quorum::Part::Shared {
                hello_hash: self.hello_hash.clone().unwrap_or_default(),
                handshake_hash: self.handshake_hash.clone().unwrap_or_default(),
                server_handshake_traffic_secret: self.hs.as_ref().map(|s| s.server.clone()).unwrap_or_default(),
                release: pqtlsn_wire::statement::Release::Relayed { resp_commit },
            }
        };
        let own = Statement {
            group: self.group,
            suite: self.suite,
            time_unix: statement.time_unix,
            server_name: self.policy.server_name.clone(),
            server_key: self.cert_digest.unwrap_or_default(),
            req_commit: self.request_commitment(),
            sats_commitment: self.sats.as_deref().map(sats_commitment).unwrap_or_default(),
            cats_commitment: self.cats.as_deref().map(cats_commitment).unwrap_or_default(),
            seat_keys: crate::quorum::seat_keys_digest(&[]),
            request_template: self.request_template,
            context: self.context,
            part,
        };
        if self.resp_commit.is_none() || *statement != own || unix_now().abs_diff(statement.time_unix) > STATEMENT_TIME_SKEW {
            return Err(MpcError::Refused("the statement does not match this session"));
        }
        let sats = self.sats.take().ok_or(MpcError::Protocol("the server traffic secret was already released"))?;
        let cats = self.cats.take().ok_or(MpcError::Protocol("the client traffic secret was already released"))?;
        Ok(Release {
            server_application_traffic_secret: sats,
            client_application_traffic_secret: cats,
            signatures: Vec::new(),
            signed_message: Vec::new(),
            rejected_seats: Vec::new(),
            corrected_seats: Vec::new(),
        })
    }
}
