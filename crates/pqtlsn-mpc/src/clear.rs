//! A single-party [`HandshakeEngine`]: the same interface as the MPC session with one ordinary
//! TLS client behind it. It exists so the TLS layer can be developed and tested against the seam
//! without running a multi-party protocol, and as the plain reference for what the MPC computes.
//! It decapsulates with the full FO transform, holds every secret in the clear, and runs the same
//! hello and flight checks as each MPC party.

use crate::error::{MpcError, Result};
use crate::quorum::{cert_chain_digest, extend_request_commitment, response_commitment, Release, Statement};
use crate::session::{FlightOutcome, HandshakeEngine, HandshakeSecrets};
use pqtlsn_tls::flight::{check_hellos, verify_flight, FlightPolicy};
use pqtlsn_tls::{CipherSuite as TlsSuite, NamedGroup as TlsGroup};
use pqtlsn_crypto::aead;
use pqtlsn_crypto::mlkem::{DecapsKey, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::x25519;
use std::ops::Range;
use zeroize::Zeroize;

pub struct ClearEngine {
    group: NamedGroup,
    suite: CipherSuite,
    policy: FlightPolicy,
    prg: Prg,
    client_share: Vec<u8>,
    hellos: Option<Vec<u8>>,
    hs: Option<(Vec<u8>, Vec<u8>)>,
    handshake_hash: Option<Vec<u8>>,
    cert_digest: Option<[u8; 32]>,
    resp_commit: Option<[u8; 32]>,
    key: Option<(DecapsKey, Option<[u8; 32]>)>,
    generated: bool,
    master: Option<Vec<u8>>,
    client_keys: Option<([u8; 32], [u8; 12])>,
    sats: Option<Vec<u8>>,
    seq: u64,
    request_commit: [u8; 32],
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
            hs: None,
            handshake_hash: None,
            cert_digest: None,
            resp_commit: None,
            key: None,
            generated: false,
            master: None,
            client_keys: None,
            sats: None,
            seq: 0,
            request_commit: [0; 32],
        }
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
        if let Some((k, _)) = self.client_keys.as_mut() {
            k.zeroize();
        }
        if let Some(s) = self.sats.as_mut() {
            s.zeroize();
        }
    }
}

impl HandshakeEngine for ClearEngine {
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

    fn handshake(&mut self, client_hello: &[u8], server_hello: &[u8]) -> Result<()> {
        if !self.generated {
            return Err(MpcError::Protocol("generate the client key share first"));
        }
        let (dk, x) = self.key.take().ok_or(MpcError::KeyShareConsumed)?;
        let binding = check_hellos(
            client_hello,
            server_hello,
            TlsGroup::from_mpc(self.group),
            &self.client_share,
            &self.policy.server_name,
            &[TlsSuite::from_mpc(self.suite)],
        )
        .map_err(|_| MpcError::Refused("the hellos do not bind the client key share"))?;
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
        let mut hs = tls13::handshake_secret(alg, &ss);
        ss.zeroize();
        self.hs = Some(tls13::handshake_traffic_secrets(alg, &hs, &alg.hash(&binding.transcript)));
        self.master = Some(tls13::master_secret(alg, &hs));
        hs.zeroize();
        self.hellos = Some(binding.transcript);
        Ok(())
    }

    fn server_flight(&mut self, records: &[Vec<u8>]) -> Result<FlightOutcome> {
        let (client, server) = self.hs.take().ok_or(MpcError::Protocol("handshake first"))?;
        let transcript = self.hellos.take().ok_or(MpcError::Protocol("handshake first"))?;
        let verified = verify_flight(&self.policy, TlsSuite::from_mpc(self.suite), &server, transcript, records)
            .map_err(|_| MpcError::Refused("the server flight does not verify"))?;
        let digest = cert_chain_digest(&verified.certificate_chain);
        self.handshake_hash = Some(self.suite.hash().hash(&verified.transcript));
        self.cert_digest = Some(digest);
        Ok(FlightOutcome {
            secrets: HandshakeSecrets { client, server },
            transcript: verified.transcript,
            server_cert_digest: digest,
            certificate_chain: verified.certificate_chain,
        })
    }

    fn application_keys(&mut self) -> Result<()> {
        let alg = self.suite.hash();
        let handshake_hash = self.handshake_hash.clone().ok_or(MpcError::Protocol("verify the server flight first"))?;
        let mut ms = self.master.take().ok_or(MpcError::Protocol("handshake secrets first"))?;
        let (mut cats, sats) = tls13::application_traffic_secrets(alg, &ms, &handshake_hash);
        ms.zeroize();
        let (key, iv) = tls13::traffic_keys(alg, &cats, 32);
        cats.zeroize();
        self.client_keys = Some((key.try_into().expect("32-byte key"), iv));
        self.sats = Some(sats);
        Ok(())
    }

    fn response(&mut self, records: &[Vec<u8>]) -> Result<[u8; 32]> {
        if self.client_keys.is_none() || self.resp_commit.is_some() {
            return Err(MpcError::Protocol("response after application keys, once"));
        }
        let c = response_commitment(records);
        self.resp_commit = Some(c);
        Ok(c)
    }

    fn encrypt_request(&mut self, plaintext: &[u8], private: &[Range<usize>]) -> Result<Vec<u8>> {
        let (key, iv) = self.client_keys.as_ref().ok_or(MpcError::Protocol("application keys first"))?;
        if private.iter().any(|r| r.end > plaintext.len() || r.start > r.end) {
            return Err(MpcError::Protocol("private range outside the plaintext"));
        }
        let mut inner = plaintext.to_vec();
        inner.push(0x17);
        let aad = tls13::record_aad(inner.len() + aead::TAG_LEN);
        let mut record = aad.to_vec();
        record.extend(aead::seal(self.suite.aead(), key, &tls13::record_nonce(iv, self.seq), &aad, &inner));
        inner.zeroize();
        self.seq += 1;
        self.request_commit = extend_request_commitment(&self.request_commit, &record);
        Ok(record)
    }

    fn request_commitment(&self) -> [u8; 32] {
        self.request_commit
    }

    fn commit_and_release(&mut self, statement: &Statement) -> Result<Release> {
        if statement.group != self.group
            || statement.suite != self.suite
            || statement.req_commit != self.request_commit
            || Some(statement.server_cert_digest) != self.cert_digest
            || Some(statement.resp_ciphertext_commit) != self.resp_commit
        {
            return Err(MpcError::Refused("the statement does not match this session"));
        }
        let sats = self.sats.take().ok_or(MpcError::Protocol("the server traffic secret was already released"))?;
        Ok(Release {
            server_application_traffic_secret: sats,
            receipts: Vec::new(),
            signed_message: Vec::new(),
            rejected_seats: Vec::new(),
            corrected_seats: Vec::new(),
        })
    }
}
