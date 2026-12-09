//! A single-party [`HandshakeEngine`]: the same interface as the MPC session with one ordinary
//! TLS client behind it. It exists so the TLS layer can be developed and tested against the seam
//! without running a multi-party protocol, and as the plain reference for what the MPC computes.
//! It decapsulates with the full FO transform and holds every secret in the clear.

use crate::error::{MpcError, Result};
use crate::quorum::{extend_request_commitment, Release, Statement};
use crate::session::{HandshakeEngine, HandshakeSecrets};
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
    prg: Prg,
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
    pub fn new(group: NamedGroup, suite: CipherSuite) -> Self {
        Self {
            group,
            suite,
            prg: Prg::from_os(),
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
        Ok(share)
    }

    fn handshake_secrets(&mut self, server_key_share: &[u8], hello_hash: &[u8]) -> Result<HandshakeSecrets> {
        let alg = self.suite.hash();
        if server_key_share.len() != self.group.server_share_len() || hello_hash.len() != alg.out_len() {
            return Err(MpcError::Malformed("server key share or transcript hash length"));
        }
        if !self.generated {
            return Err(MpcError::Protocol("generate the client key share first"));
        }
        let (dk, x) = self.key.take().ok_or(MpcError::KeyShareConsumed)?;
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
        let (client, server) = tls13::handshake_traffic_secrets(alg, &hs, hello_hash);
        self.master = Some(tls13::master_secret(alg, &hs));
        hs.zeroize();
        Ok(HandshakeSecrets { client, server })
    }

    fn application_keys(&mut self, handshake_hash: &[u8]) -> Result<()> {
        let alg = self.suite.hash();
        if handshake_hash.len() != alg.out_len() {
            return Err(MpcError::Malformed("transcript hash length"));
        }
        let mut ms = self.master.take().ok_or(MpcError::Protocol("handshake secrets first"))?;
        let (mut cats, sats) = tls13::application_traffic_secrets(alg, &ms, handshake_hash);
        ms.zeroize();
        let (key, iv) = tls13::traffic_keys(alg, &cats, 32);
        cats.zeroize();
        self.client_keys = Some((key.try_into().expect("32-byte key"), iv));
        self.sats = Some(sats);
        Ok(())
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
        if statement.group != self.group || statement.suite != self.suite || statement.req_commit != self.request_commit {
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
