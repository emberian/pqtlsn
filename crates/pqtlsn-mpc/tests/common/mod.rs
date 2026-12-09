//! A TLS 1.3 server's key-exchange half, computed with the stock (non-MPC) primitives: the
//! reference every MPC output is compared against.
#![allow(dead_code)]

use pqtlsn_crypto::kdf::HashAlg;
use pqtlsn_crypto::mlkem::{self, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::x25519;

pub struct Server {
    pub share: Vec<u8>,
    pub shared_secret: Vec<u8>,
}

/// Encapsulate (and, for the hybrid group, run X25519) against the client's `key_share`.
pub fn server_key_exchange(group: NamedGroup, client_share: &[u8], prg: &mut Prg) -> Server {
    assert_eq!(client_share.len(), group.client_share_len());
    let params = if group.mlkem_rank() == 4 { ML_KEM_1024 } else { ML_KEM_768 };
    let (ek, rest) = client_share.split_at(params.ek_len());
    let (ct, k) = mlkem::encapsulate(&params, ek, prg).expect("the joint encapsulation key is valid");
    let mut share = ct;
    let mut ss = k.to_vec();
    if group.has_x25519() {
        let y = prg.seed();
        share.extend_from_slice(&x25519::x25519_base(&y));
        ss.extend_from_slice(&x25519::x25519(&y, rest.try_into().unwrap()));
    }
    Server { share, shared_secret: ss }
}

pub struct Expected {
    pub chts: Vec<u8>,
    pub shts: Vec<u8>,
    pub cats: Vec<u8>,
    pub sats: Vec<u8>,
    pub client_key: [u8; 32],
    pub client_iv: [u8; 12],
}

/// The whole key schedule from the server's view.
pub fn key_schedule(suite: CipherSuite, shared_secret: &[u8], hello_hash: &[u8], handshake_hash: &[u8]) -> Expected {
    let alg: HashAlg = suite.hash();
    let hs = tls13::handshake_secret(alg, shared_secret);
    let (chts, shts) = tls13::handshake_traffic_secrets(alg, &hs, hello_hash);
    let ms = tls13::master_secret(alg, &hs);
    let (cats, sats) = tls13::application_traffic_secrets(alg, &ms, handshake_hash);
    let (key, iv) = tls13::traffic_keys(alg, &cats, 32);
    Expected { chts, shts, cats, sats, client_key: key.try_into().unwrap(), client_iv: iv }
}
