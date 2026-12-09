//! The distributed TLS 1.3 client: one protocol for both modes of the notary.
//!
//! Party 0 is the prover; parties `1..=N` are the notary seats. `Mode::TwoParty` is `N = 1`.
//!
//! ```text
//! key generation   rho by joint coin; t_hat = sum_i (A_hat s_hat_i + e_hat_i) under commitments
//!                  (and X = sum_i x_i B on Wei25519 for the hybrid group)
//! decapsulation    DecLin: each party's share of w = v - s^T u, locally (0 rounds)
//!                  [hybrid: ECtF to additive shares of the X25519 output]
//!   one garbled    Decode: shares of w -> message bits m
//!   stage          G: K = SHA3-512(m || H(ek))[0..32], one Keccak-f[1600]
//!                  HKDF-Extract, Derive-Secret: handshake secret, CHTS and SHTS (opened),
//!                  master secret (kept)
//! application keys CATS_0 -> client write key and IV (kept); SATS_0 xor pad, Shamir (t, N)
//!                  shares to the seats, who commit to them
//! request          ChaCha20 keystream xor plaintext, private bytes as the prover's inputs;
//!                  Poly1305 on additive shares of the powers of r
//! release          quorum of ML-DSA-87 receipts, then the seats' shares (see `quorum`)
//! ```
//!
//! The decapsulation skips the Fujisaki-Okamoto re-encryption. That is sound only because the
//! key decapsulates one ciphertext, chosen by the TLS server, which knows the shared secret
//! anyway; a malformed ciphertext yields keys under which the server's `Finished` does not
//! verify. [`EphemeralKeyShare`] makes "one ciphertext" a property of the types.

use crate::circuit::{const_bytes, Bit, Builder};
use crate::error::{MpcError, Result};
use crate::gadgets::{self, Bits};
use crate::garble::{Handle, Output, Stage};
use crate::net::{Stats, Traffic};
use crate::party::{all_ok, commitment, local_parties, run_all, AsParty, Fault, Party};
use crate::quorum::{extend_request_commitment, Release, ReleaseOutcome, Statement};
use pqtlsn_crypto::aead::chacha20_poly1305_mac_data;
use pqtlsn_crypto::field::{Fe1305, Fe25519};
use pqtlsn_crypto::keccak::{sha3_256, sha3_256_parts};
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::mlkem::{self, Params, Poly, SecretShare, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::poly1305;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::wei25519::{self, WeiPoint};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Who holds the client's secrets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// The prover and one notary.
    TwoParty,
    /// The prover and `seats` notary seats, any `threshold` of which can release the server
    /// traffic secret after signing the statement.
    ///
    /// `2 * threshold > seats` is required: a seat signs one statement per session, so two
    /// quorums that share a seat cannot attest two different responses. With `f` corrupted
    /// seats the anti-reroll guarantee needs `2 * threshold - seats > f`, and correcting `e`
    /// wrongly committed shares needs `seats - threshold >= 2 e`.
    Quorum { seats: usize, threshold: usize },
}

impl Mode {
    #[must_use]
    pub const fn seats(self) -> usize {
        match self {
            Self::TwoParty => 1,
            Self::Quorum { seats, .. } => seats,
        }
    }

    #[must_use]
    pub const fn threshold(self) -> usize {
        match self {
            Self::TwoParty => 1,
            Self::Quorum { threshold, .. } => threshold,
        }
    }

    /// Number of MPC parties: the prover and the seats.
    #[must_use]
    pub const fn parties(self) -> usize {
        self.seats() + 1
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub group: NamedGroup,
    pub suite: CipherSuite,
    pub mode: Mode,
    /// Run every link inside an ML-KEM-1024 / ML-DSA-87 authenticated encrypted channel.
    pub seal_links: bool,
    /// Size the offline preprocessing for request records up to this many plaintext bytes.
    pub max_request_len: usize,
}

impl Config {
    #[must_use]
    pub const fn new(group: NamedGroup, suite: CipherSuite, mode: Mode) -> Self {
        Self { group, suite, mode, seal_links: true, max_request_len: 256 }
    }

    fn params(&self) -> Params {
        if self.group.mlkem_rank() == 4 {
            ML_KEM_1024
        } else {
            ML_KEM_768
        }
    }
}

/// One party's share of the client's ephemeral key: an additive share of the ML-KEM secret
/// vector and, for the hybrid group, an additive share of the X25519 scalar.
///
/// The value is consumed by its single decapsulation and wiped when dropped. It is neither
/// `Clone` nor `Copy`, so a second decapsulation does not compile:
///
/// ```
/// # use pqtlsn_mpc::session::EphemeralKeyShare;
/// fn once(share: EphemeralKeyShare, ct: &[u8]) {
///     let _ = share.decapsulate(ct, true);
/// }
/// ```
///
/// ```compile_fail
/// # use pqtlsn_mpc::session::EphemeralKeyShare;
/// fn twice(share: EphemeralKeyShare, ct_a: &[u8], ct_b: &[u8]) {
///     let _ = share.decapsulate(ct_a, true);
///     let _ = share.decapsulate(ct_b, true); // error[E0382]: use of moved value: `share`
/// }
/// ```
///
/// ```compile_fail
/// # use pqtlsn_mpc::session::EphemeralKeyShare;
/// fn duplicate(share: &EphemeralKeyShare) -> EphemeralKeyShare {
///     share.clone() // error[E0599]: no method named `clone`
/// }
/// ```
pub struct EphemeralKeyShare {
    mlkem: Option<SecretShare>,
    x25519: Option<[u8; 32]>,
}

impl Drop for EphemeralKeyShare {
    fn drop(&mut self) {
        // The ML-KEM share wipes itself when dropped.
        if let Some(x) = self.x25519.as_mut() {
            x.zeroize();
        }
    }
}

/// What a consumed key share leaves behind: this party's share of the noisy message polynomial
/// and its X25519 scalar share for the one point multiplication of the hybrid leg.
pub struct DecapsulationShare {
    pub w: Poly,
    pub x25519: Option<[u8; 32]>,
}

impl Drop for DecapsulationShare {
    fn drop(&mut self) {
        self.w.zeroize();
        if let Some(x) = self.x25519.as_mut() {
            x.zeroize();
        }
    }
}

impl EphemeralKeyShare {
    /// The linear, interaction-free half of decapsulation (`DecLin`). Consumes the key share.
    pub fn decapsulate(mut self, ciphertext: &[u8], holds_v: bool) -> Result<DecapsulationShare> {
        let mlkem = self.mlkem.take().expect("present until this, the only consuming method");
        let x25519 = self.x25519.take();
        let w = mlkem::decaps_share(mlkem, ciphertext, holds_v).map_err(|_| MpcError::Malformed("ML-KEM ciphertext"))?;
        Ok(DecapsulationShare { w, x25519 })
    }
}

/// The two handshake traffic secrets, opened to every party.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeSecrets {
    pub client: Vec<u8>,
    pub server: Vec<u8>,
}

/// The seam the TLS layer drives: everything a TLS 1.3 client does with key material.
pub trait HandshakeEngine {
    fn group(&self) -> NamedGroup;
    fn suite(&self) -> CipherSuite;
    /// The `key_share` entry for the ClientHello.
    fn client_key_share(&mut self) -> Result<Vec<u8>>;
    /// Consume the server's `key_share` and the transcript hash of `ClientHello..ServerHello`;
    /// returns `client_handshake_traffic_secret` and `server_handshake_traffic_secret`.
    fn handshake_secrets(&mut self, server_key_share: &[u8], hello_hash: &[u8]) -> Result<HandshakeSecrets>;
    /// Derive the application traffic keys from the transcript hash of
    /// `ClientHello..server Finished`. Nothing is revealed.
    fn application_keys(&mut self, handshake_hash: &[u8]) -> Result<()>;
    /// Encrypt one application-data record (header, ciphertext, tag). Bytes in `private` ranges
    /// are known to the prover only.
    fn encrypt_request(&mut self, plaintext: &[u8], private: &[Range<usize>]) -> Result<Vec<u8>>;
    /// The commitment to all request records so far, as the seats compute it.
    fn request_commitment(&self) -> [u8; 32];
    /// Have the statement signed and obtain `server_application_traffic_secret_0`.
    fn commit_and_release(&mut self, statement: &Statement) -> Result<Release>;
}

// ---------------------------------------------------------------------------------------------
// Bit plumbing.
// ---------------------------------------------------------------------------------------------

fn to_bits(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)).collect()
}

fn from_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

fn stage_id(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut all: Vec<&[u8]> = vec![b"pqtlsn/stage/", tag.as_bytes()];
    let lens: Vec<[u8; 8]> = parts.iter().map(|p| (p.len() as u64).to_le_bytes()).collect();
    for (p, l) in parts.iter().zip(&lens) {
        all.push(l);
        all.push(p);
    }
    sha3_256_parts(&all)
}

fn everyone(n: usize) -> Vec<usize> {
    (0..n).collect()
}

// ---------------------------------------------------------------------------------------------
// The four circuits.
// ---------------------------------------------------------------------------------------------

/// Decode, G, HKDF-Extract and the handshake-phase Derive-Secrets. Opens `CHTS || SHTS`, keeps
/// the master secret.
#[must_use]
pub fn handshake_stage(cfg: &Config, ek_hash: &[u8; 32], server_share: &[u8], hello_hash: &[u8]) -> Stage {
    let n = cfg.mode.parties();
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let mut b = Builder::new();
    let w_in: Vec<Vec<Bits>> = (0..n).map(|p| (0..256).map(|_| b.inputs(p, 12)).collect()).collect();
    let u_in: Option<Vec<Bits>> = cfg.group.has_x25519().then(|| (0..n).map(|p| b.inputs(p, 255)).collect());
    let m = gadgets::mlkem_decode(&mut b, &w_in);
    let mut g_in = m;
    g_in.extend(const_bytes(ek_hash));
    let mut ikm = gadgets::sha3_512_short(&mut b, &g_in)[..256].to_vec();
    if let Some(u) = u_in {
        let p = Fe25519::modulus();
        let mut acc = u[0].clone();
        for s in &u[1..] {
            acc = gadgets::add_mod(&mut b, &acc, s, &p);
        }
        acc.push(Bit::ZERO);
        ikm.extend(acc);
    }
    let salt = gadgets::hmac_key(&mut b, alg, &const_bytes(&tls13::early_derived(alg)));
    let hs = gadgets::hmac(&mut b, &salt, &ikm);
    let hs_key = gadgets::hmac_key(&mut b, alg, &hs);
    let mut secrets = gadgets::hkdf_expand_label(&mut b, &hs_key, "c hs traffic", hello_hash, hl);
    secrets.extend(gadgets::hkdf_expand_label(&mut b, &hs_key, "s hs traffic", hello_hash, hl));
    let derived = gadgets::hkdf_expand_label(&mut b, &hs_key, "derived", &alg.hash(b""), hl);
    let d_key = gadgets::hmac_key(&mut b, alg, &derived);
    let ms = gadgets::hmac(&mut b, &d_key, &const_bytes(&vec![0u8; hl]));
    Stage {
        id: stage_id(
            "handshake",
            &[&cfg.group.id().to_be_bytes(), &cfg.suite.id().to_be_bytes(), &[n as u8], ek_hash, server_share, hello_hash],
        ),
        circuit: b.finish(),
        carried: vec![],
        outputs: vec![Output { bits: secrets, to: everyone(n) }],
        keep: ms,
    }
}

/// From the master secret: the client write key and IV (kept), and `SATS_0 xor pad` as Shamir
/// shares, one private output per seat.
#[must_use]
pub fn application_stage(cfg: &Config, master: &[Handle], handshake_hash: &[u8]) -> Stage {
    let n = cfg.mode.parties();
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
    let mut b = Builder::new();
    let ms = b.carried(8 * hl);
    let ms_key = gadgets::hmac_key(&mut b, alg, &ms);
    let cats = gadgets::hkdf_expand_label(&mut b, &ms_key, "c ap traffic", handshake_hash, hl);
    let sats = gadgets::hkdf_expand_label(&mut b, &ms_key, "s ap traffic", handshake_hash, hl);
    let c_key = gadgets::hmac_key(&mut b, alg, &cats);
    let mut keep = gadgets::hkdf_expand_label(&mut b, &c_key, "key", b"", 32);
    keep.extend(gadgets::hkdf_expand_label(&mut b, &c_key, "iv", b"", 12));
    let pad = b.inputs(0, 8 * hl);
    let q = b.xor_many(&sats, &pad);
    // Every seat contributes to every coefficient: unknown unless all seats collude.
    let coeffs: Vec<Bits> = (1..t)
        .map(|_| {
            let mut c = b.inputs(1, 8 * hl);
            for s in 2..n {
                let more = b.inputs(s, 8 * hl);
                c = b.xor_many(&c, &more);
            }
            c
        })
        .collect();
    let shares = gadgets::shamir_shares(&mut b, &q, &coeffs, seats);
    Stage {
        id: stage_id("application", &[&cfg.suite.id().to_be_bytes(), &[n as u8, seats as u8, t as u8], handshake_hash]),
        circuit: b.finish(),
        carried: master.to_vec(),
        outputs: shares.into_iter().enumerate().map(|(j, bits)| Output { bits, to: vec![j + 1] }).collect(),
        keep,
    }
}

/// ChaCha20 for one record: opens the ciphertext to everyone, gives the prover its additive
/// share of the Poly1305 `r`, keeps the Poly1305 `s`. `inner` is the TLS inner plaintext
/// (content and content type); bytes flagged in `private` are the prover's inputs, the rest are
/// public constants.
#[must_use]
pub fn request_stage(cfg: &Config, key_iv: &[Handle], seq: u64, inner: &[u8], private: &[bool]) -> Stage {
    let n = cfg.mode.parties();
    let mut b = Builder::new();
    let key = b.carried(256);
    let iv = b.carried(96);
    let mut seq_pad = [0u8; 12];
    seq_pad[4..].copy_from_slice(&seq.to_be_bytes());
    let nonce = b.xor_many(&iv, &const_bytes(&seq_pad));
    let block0 = gadgets::chacha20_block(&mut b, &key, 0, &nonce);
    let clamp = const_bytes(&poly1305::clamp_r(&[0xff; 16]));
    let mut r: Bits = (0..128).map(|i| b.and(block0[i], clamp[i])).collect();
    r.extend([Bit::ZERO, Bit::ZERO]);
    let s = block0[128..256].to_vec();
    let mut ks = Vec::with_capacity(8 * inner.len());
    for j in 0..inner.len().div_ceil(64) {
        ks.extend(gadgets::chacha20_block(&mut b, &key, 1 + j as u32, &nonce));
    }
    let mut pt = Vec::with_capacity(8 * inner.len());
    for (byte, private) in inner.iter().zip(private) {
        if *private {
            pt.extend(b.inputs(0, 8));
        } else {
            pt.extend(const_bytes(&[*byte]));
        }
    }
    let ct = b.xor_many(&ks[..pt.len()], &pt);
    let p = Fe1305::modulus();
    let mut others = b.inputs(1, 130);
    for g in 2..n {
        let more = b.inputs(g, 130);
        others = gadgets::add_mod(&mut b, &others, &more, &p);
    }
    let r0 = gadgets::sub_mod(&mut b, &r, &others, &p);
    let public: Vec<u8> = inner.iter().zip(private).map(|(v, p)| if *p { 0 } else { *v }).collect();
    let flags: Vec<u8> = private.iter().map(|p| u8::from(*p)).collect();
    Stage {
        id: stage_id("request", &[&[n as u8], &seq.to_be_bytes(), &public, &flags]),
        circuit: b.finish(),
        carried: key_iv.to_vec(),
        outputs: vec![Output { bits: ct, to: everyone(n) }, Output { bits: r0, to: vec![0] }],
        keep: s,
    }
}

/// The Poly1305 tag from every party's share of the accumulator and the kept `s`.
#[must_use]
pub fn tag_stage(cfg: &Config, s: &[Handle], seq: u64, ciphertext: &[u8]) -> Stage {
    let n = cfg.mode.parties();
    let mut b = Builder::new();
    let s_bits = b.carried(128);
    let p = Fe1305::modulus();
    let mut acc = b.inputs(0, 130);
    for g in 1..n {
        let more = b.inputs(g, 130);
        acc = gadgets::add_mod(&mut b, &acc, &more, &p);
    }
    let tag = gadgets::add(&mut b, &acc[..128], &s_bits);
    Stage {
        id: stage_id("tag", &[&[n as u8], &seq.to_be_bytes(), ciphertext]),
        circuit: b.finish(),
        carried: s.to_vec(),
        outputs: vec![Output { bits: tag, to: everyone(n) }],
        keep: vec![],
    }
}

fn fe1305_bits(v: &Fe1305) -> Vec<u8> {
    (0..130).map(|i| u8::from(v.bit(i))).collect()
}

// ---------------------------------------------------------------------------------------------
// One party of the session.
// ---------------------------------------------------------------------------------------------

/// A session party: the prover (index 0) or a notary seat.
pub struct SessionParty {
    pub party: Party,
    pub(crate) cfg: Config,
    pub(crate) identity: mldsa::SigningKey,
    /// ML-DSA-87 verification keys of all parties, by party index.
    pub(crate) roster: Vec<Vec<u8>>,
    key: Option<EphemeralKeyShare>,
    key_generated: bool,
    ek_hash: [u8; 32],
    master: Option<Vec<Handle>>,
    client_keys: Option<Vec<Handle>>,
    seq: u64,
    pub(crate) request_commit: [u8; 32],
    /// Prover: the pad on `SATS_0`.
    pub(crate) sats_pad: Option<Vec<u8>>,
    /// Seat: its Shamir share and the salt of its commitment.
    pub(crate) sats_share: Option<(Vec<u8>, [u8; 32])>,
    /// Every seat's commitment to its share.
    pub(crate) share_commitments: Option<Vec<[u8; 32]>>,
    pub(crate) signed_statement: Option<Vec<u8>>,
    pub(crate) released: bool,
}

impl AsParty for SessionParty {
    fn party(&mut self) -> &mut Party {
        &mut self.party
    }
}

impl Drop for SessionParty {
    fn drop(&mut self) {
        if let Some(p) = self.sats_pad.as_mut() {
            p.zeroize();
        }
        if let Some((s, _)) = self.sats_share.as_mut() {
            s.zeroize();
        }
    }
}

/// Authenticated bits and AND triples a whole session consumes, with a margin: the exact gate
/// count depends slightly on the public constants folded into the circuits.
#[must_use]
pub fn preprocessing_budget(cfg: &Config) -> (usize, usize) {
    let n = cfg.mode.parties();
    let hl = cfg.suite.hash().out_len();
    let stages = [
        handshake_stage(cfg, &[0x5a; 32], &vec![0x5a; cfg.group.server_share_len()], &vec![0x5a; hl]),
        application_stage(cfg, &vec![0; 8 * hl], &vec![0x5a; hl]),
        request_stage(cfg, &[0; 352], 0, &vec![0x5a; cfg.max_request_len + 1], &vec![true; cfg.max_request_len + 1]),
        tag_stage(cfg, &[0; 128], 0, &[]),
    ];
    let request_supported = cfg.suite == CipherSuite::ChaCha20Poly1305Sha256;
    let (mut abits, mut triples) = (0usize, 0usize);
    for (i, s) in stages.iter().enumerate() {
        if i >= 2 && !request_supported {
            continue;
        }
        triples += s.circuit.ands;
        abits += s.circuit.ands + s.circuit.inputs.len() - s.circuit.carried();
    }
    if cfg.group.has_x25519() {
        abits += 255 * (4 * (n - 1) - 1);
    }
    if request_supported {
        let poly_blocks = 2 + (cfg.max_request_len + 1).div_ceil(16);
        abits += 130 * (poly_blocks - 1);
    }
    (abits + abits / 50 + 1024, triples + triples / 50 + 512)
}

impl SessionParty {
    /// Channels, base OTs, and all preprocessing. Nothing here depends on the TLS session.
    pub fn link(&mut self) -> Result<()> {
        if self.cfg.seal_links {
            let sid = self.party.sid;
            self.party.net.secure_links(&self.identity, &self.roster, &sid, &mut self.party.prg)?;
        }
        Ok(())
    }

    pub fn preprocess(&mut self) -> Result<()> {
        let (abits, triples) = preprocessing_budget(&self.cfg);
        let batch = self.party.triple_batch;
        self.party.ensure_triples(triples, batch)?;
        self.party.ensure_abits(abits)
    }

    /// Distributed key generation; returns the client `key_share`. Four rounds.
    pub fn keygen(&mut self) -> Result<Vec<u8>> {
        if self.key_generated {
            return Err(MpcError::Protocol("the client key share was already generated"));
        }
        let params = self.cfg.params();
        let hybrid = self.cfg.group.has_x25519();
        let rho = self.party.coin()?;
        let (secret, t_share) = mlkem::keygen_share(&params, &rho, &mut self.party.prg);
        let mut public = mlkem::encode_public_share(&t_share);
        let scalar = if hybrid {
            let x = wei25519::random_cofactor_scalar(&mut self.party.prg);
            let point = WeiPoint::basepoint().mul(&x).ok_or(MpcError::Protocol("zero X25519 share"))?;
            public.extend_from_slice(&point.x.to_bytes_le());
            public.extend_from_slice(&point.y.to_bytes_le());
            Some(x)
        } else {
            None
        };
        // Commit before revealing: nobody can choose a share as a function of the others'.
        let com = self.party.commit(b"keygen", public)?;
        let all = self.party.reveal(com)?;
        let t_len = 384 * params.k;
        let mut t_shares = Vec::with_capacity(all.len());
        let mut sum: Option<WeiPoint> = None;
        for o in &all {
            if o.len() != t_len + if hybrid { 64 } else { 0 } {
                return Err(MpcError::Malformed("key share"));
            }
            t_shares.push(mlkem::decode_public_share(&params, &o[..t_len]).map_err(|_| MpcError::Malformed("key share"))?);
            if hybrid {
                let pt = WeiPoint { x: Fe25519::from_bytes_le(&o[t_len..t_len + 32]), y: Fe25519::from_bytes_le(&o[t_len + 32..]) };
                if !pt.is_on_curve() {
                    return Err(MpcError::Malformed("X25519 share is not on the curve"));
                }
                sum = Some(match sum {
                    None => pt,
                    Some(acc) => acc.add(&pt).ok_or(MpcError::Protocol("X25519 shares cancel"))?,
                });
            }
        }
        let ek = mlkem::combine_public_shares(&params, &rho, &t_shares);
        self.ek_hash = sha3_256(&ek);
        let mut share = ek;
        if let Some(x) = sum {
            share.extend_from_slice(&x.to_montgomery_u().to_bytes_le());
        }
        self.key = Some(EphemeralKeyShare { mlkem: Some(secret), x25519: scalar });
        self.key_generated = true;
        Ok(share)
    }

    /// Decapsulation and the handshake key schedule.
    pub fn handshake(&mut self, server_share: &[u8], hello_hash: &[u8]) -> Result<HandshakeSecrets> {
        let cfg = self.cfg;
        let hl = cfg.suite.hash().out_len();
        if server_share.len() != cfg.group.server_share_len() || hello_hash.len() != hl {
            return Err(MpcError::Malformed("server key share or transcript hash length"));
        }
        if !self.key_generated {
            return Err(MpcError::Protocol("generate the client key share first"));
        }
        // The one decapsulation this key share will ever perform.
        let key = self.key.take().ok_or(MpcError::KeyShareConsumed)?;
        let ct_len = cfg.params().ct_len();
        let me = self.party.me();
        let mut dec = key.decapsulate(&server_share[..ct_len], me == 0)?;
        let mut inputs: Vec<u8> = Vec::with_capacity(256 * 12 + 255);
        for c in dec.w.iter() {
            inputs.extend((0..12).map(|k| ((c >> k) & 1) as u8));
        }
        if cfg.group.has_x25519() {
            let mut u_bytes: [u8; 32] = server_share[ct_len..].try_into().unwrap();
            u_bytes[31] &= 0x7f; // RFC 7748: the top bit of a u-coordinate is ignored
            let peer = WeiPoint::from_montgomery_u(&Fe25519::from_bytes_le(&u_bytes))
                .ok_or(MpcError::Malformed("server X25519 share is not on the curve"))?;
            if peer.is_low_order() {
                return Err(MpcError::Malformed("server X25519 share has small order"));
            }
            let mut scalar = dec.x25519.take().ok_or(MpcError::Protocol("missing X25519 share"))?;
            let point = peer.mul(&scalar).ok_or(MpcError::Protocol("zero X25519 product"))?;
            scalar.zeroize();
            let mut share = self.party.ectf(&point)?;
            if me == 0 {
                share = share.sub(&wei25519::delta()); // Weierstrass x to Montgomery u
            }
            inputs.extend((0..255).map(|i| u8::from(share.bit(i))));
        }
        let stage = handshake_stage(&cfg, &self.ek_hash, server_share, hello_hash);
        let out = self.party.run_stage(&stage, &inputs)?;
        inputs.zeroize();
        let secrets = from_bits(out.outputs[0].as_ref().expect("public output"));
        self.master = Some(out.kept);
        Ok(HandshakeSecrets { client: secrets[..hl].to_vec(), server: secrets[hl..].to_vec() })
    }

    /// Application traffic keys, and the seats' commitments to their shares of `SATS_0 xor pad`.
    pub fn application_keys(&mut self, handshake_hash: &[u8]) -> Result<()> {
        let cfg = self.cfg;
        let hl = cfg.suite.hash().out_len();
        if handshake_hash.len() != hl {
            return Err(MpcError::Malformed("transcript hash length"));
        }
        let master = self.master.take().ok_or(MpcError::Protocol("handshake secrets first"))?;
        let stage = application_stage(&cfg, &master, handshake_hash);
        let (me, seats, t) = (self.party.me(), cfg.mode.seats(), cfg.mode.threshold());
        let mut mine = self.party.prg.bytes(if me == 0 { hl } else { (t - 1) * hl });
        let out = self.party.run_stage(&stage, &to_bits(&mine))?;
        self.client_keys = Some(out.kept);
        let sid = self.party.sid;
        if me == 0 {
            self.sats_pad = Some(core::mem::take(&mut mine));
            self.party.net.broadcast(&[])?;
        } else {
            mine.zeroize();
            let mut share = from_bits(out.outputs[me - 1].as_ref().expect("own share"));
            if self.party.fault == Fault::WrongShareCommitted {
                share[0] ^= 1;
            }
            let salt = self.party.prg.seed();
            self.party.net.broadcast(&commitment(b"sats-share", &sid, me, &share, &salt))?;
            self.sats_share = Some((share, salt));
        }
        let got = self.party.net.recv_broadcasts()?;
        let mut coms = Vec::with_capacity(seats);
        for seat in 0..seats {
            if seat + 1 == me {
                let (share, salt) = self.sats_share.as_ref().expect("just set");
                coms.push(commitment(b"sats-share", &sid, me, share, salt));
            } else {
                coms.push(<[u8; 32]>::try_from(got[seat + 1].as_slice()).map_err(|_| MpcError::Malformed("share commitment"))?);
            }
        }
        self.share_commitments = Some(coms);
        self.party.net.check_broadcasts()
    }

    /// One application-data record under the client write key.
    pub fn encrypt_request(&mut self, plaintext: &[u8], private: &[Range<usize>]) -> Result<Vec<u8>> {
        let cfg = self.cfg;
        if cfg.suite != CipherSuite::ChaCha20Poly1305Sha256 {
            return Err(MpcError::Protocol("in-MPC record encryption is implemented for TLS_CHACHA20_POLY1305_SHA256 only"));
        }
        let keys = self.client_keys.clone().ok_or(MpcError::Protocol("application keys first"))?;
        let me = self.party.me();
        let mut inner = plaintext.to_vec();
        inner.push(0x17); // TLSInnerPlaintext.type = application_data
        let mut flags = vec![false; inner.len()];
        for r in private {
            if r.end > plaintext.len() || r.start > r.end {
                return Err(MpcError::Protocol("private range outside the plaintext"));
            }
            flags[r.clone()].fill(true);
        }
        // Seats never see the private bytes: their copy of the plaintext has them zeroed, and
        // the circuit takes them from the prover's inputs.
        let stage = request_stage(&cfg, &keys, self.seq, &inner, &flags);
        let my_r = if me == 0 { None } else { Some(Fe1305::random(&mut self.party.prg)) };
        let inputs: Vec<u8> = match &my_r {
            None => inner.iter().zip(&flags).filter(|(_, f)| **f).flat_map(|(b, _)| to_bits(&[*b])).collect(),
            Some(a) => fe1305_bits(a),
        };
        let out = self.party.run_stage(&stage, &inputs)?;
        let ct = from_bits(out.outputs[0].as_ref().expect("public ciphertext"));
        let r_share = match my_r {
            Some(a) => a,
            None => {
                let mut bits = out.outputs[1].clone().expect("prover's share of r");
                bits.resize(136, 0);
                Fe1305::from_bytes_le(&from_bits(&bits))
            }
        };
        // Poly1305 over aad || pad || ct || pad || lengths, on additive shares of r's powers.
        let aad = tls13::record_aad(ct.len() + 16);
        let blocks = poly1305::blocks(&chacha20_poly1305_mac_data(&aad, &ct));
        let k = blocks.len();
        let mut powers = vec![r_share];
        while powers.len() < k {
            let m = powers.len();
            let cnt = m.min(k - m);
            let top = vec![powers[m - 1]; cnt];
            let more = self.party.arith_mul(&powers[..cnt], &top)?;
            powers.extend(more);
        }
        let mut acc = Fe1305::ZERO;
        for (i, c) in blocks.iter().enumerate() {
            acc = acc.add(&c.mul(&powers[k - 1 - i]));
        }
        let tag_out = self.party.run_stage(&tag_stage(&cfg, &out.kept, self.seq, &ct), &fe1305_bits(&acc))?;
        let tag = from_bits(tag_out.outputs[0].as_ref().expect("public tag"));
        let mut record = aad.to_vec();
        record.extend_from_slice(&ct);
        record.extend_from_slice(&tag);
        self.seq += 1;
        self.request_commit = extend_request_commitment(&self.request_commit, &record);
        Ok(record)
    }
}

// ---------------------------------------------------------------------------------------------
// The in-process session: all parties on threads, driven as one TLS client.
// ---------------------------------------------------------------------------------------------

/// Wall-clock time and traffic of one phase.
#[derive(Clone, Debug)]
pub struct Phase {
    pub name: &'static str,
    pub wall: Duration,
    pub traffic: Traffic,
}

/// A complete session with every party in this process, one thread per party.
pub struct Session {
    pub parties: Vec<SessionParty>,
    cfg: Config,
    stats: Arc<Stats>,
    /// Phases in the order they ran.
    pub phases: Vec<Phase>,
}

impl Session {
    /// Create the parties, key the links, run the base OTs and all preprocessing.
    pub fn new(cfg: Config) -> Result<Self> {
        let mut s = Self::unprepared(cfg)?;
        s.prepare()?;
        Ok(s)
    }

    /// The parties without any protocol run yet (tests that inject faults before setup).
    pub fn unprepared(cfg: Config) -> Result<Self> {
        let n = cfg.mode.parties();
        let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
        if t == 0 || t > seats || n > 200 {
            return Err(MpcError::Protocol("threshold must satisfy 1 <= t <= N"));
        }
        // Two disjoint quorums could sign two different statements for one session: the first
        // releases the secret, the second attests a response forged with it.
        if 2 * t <= seats {
            return Err(MpcError::Protocol("threshold must satisfy 2t > N so that any two quorums share a seat"));
        }
        let (parties, stats) = local_parties(n);
        let identities: Vec<mldsa::SigningKey> = (0..n).map(|_| mldsa::SigningKey::generate(&mut Prg::from_os())).collect();
        let roster: Vec<Vec<u8>> = identities.iter().map(mldsa::SigningKey::public_key).collect();
        let parties = parties
            .into_iter()
            .zip(identities)
            .map(|(mut party, identity)| {
                party.triple_batch = match n {
                    2 => 1 << 20,
                    3 => 1 << 18,
                    _ => 1 << 16,
                };
                SessionParty {
                    party,
                    cfg,
                    identity,
                    roster: roster.clone(),
                    key: None,
                    key_generated: false,
                    ek_hash: [0; 32],
                    master: None,
                    client_keys: None,
                    seq: 0,
                    request_commit: [0; 32],
                    sats_pad: None,
                    sats_share: None,
                    share_commitments: None,
                    signed_statement: None,
                    released: false,
                }
            })
            .collect();
        Ok(Self { parties, cfg, stats, phases: Vec::new() })
    }

    /// Links, base OTs and preprocessing.
    pub fn prepare(&mut self) -> Result<()> {
        self.phase("links", SessionParty::link)?;
        self.phase("base-ot", |p| p.party.setup_ot())?;
        self.phase("preprocessing", SessionParty::preprocess)?;
        Ok(())
    }

    fn phase<T: Send>(&mut self, name: &'static str, f: impl Fn(&mut SessionParty) -> Result<T> + Sync) -> Result<Vec<T>> {
        let before = self.stats.snapshot();
        let start = Instant::now();
        let r = all_ok(run_all(&mut self.parties, f));
        self.phases.push(Phase { name, wall: start.elapsed(), traffic: self.stats.snapshot().since(&before) });
        r
    }

    #[must_use]
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// ML-DSA-87 verification keys of the seats, by seat index.
    #[must_use]
    pub fn seat_keys(&self) -> Vec<Vec<u8>> {
        self.parties[0].roster[1..].to_vec()
    }

    /// Unused preprocessing left in the pools: `(authenticated bits, triples)`.
    #[must_use]
    pub fn pool(&self) -> (usize, usize) {
        (self.parties[0].party.pre.pool.len(), self.parties[0].party.pre.triples[0].len())
    }

    /// A table of the phases run so far: wall-clock milliseconds, bytes, rounds.
    #[must_use]
    pub fn report(&self) -> String {
        let mut s = format!(
            "group 0x{:04x} suite 0x{:04x} parties {} (seats {}, threshold {}) sealed links: {}\n",
            self.cfg.group.id(),
            self.cfg.suite.id(),
            self.cfg.mode.parties(),
            self.cfg.mode.seats(),
            self.cfg.mode.threshold(),
            self.cfg.seal_links
        );
        s.push_str("  phase               wall ms        bytes   rounds\n");
        for p in &self.phases {
            s.push_str(&format!(
                "  {:<16} {:>10.1} {:>12} {:>8}\n",
                p.name,
                p.wall.as_secs_f64() * 1e3,
                p.traffic.bytes,
                p.traffic.rounds
            ));
        }
        let online: Vec<&Phase> = self.phases.iter().filter(|p| !matches!(p.name, "links" | "base-ot" | "preprocessing")).collect();
        s.push_str(&format!(
            "  {:<16} {:>10.1} {:>12} {:>8}\n",
            "online total",
            online.iter().map(|p| p.wall.as_secs_f64() * 1e3).sum::<f64>(),
            online.iter().map(|p| p.traffic.bytes).sum::<u64>(),
            online.iter().map(|p| p.traffic.rounds).sum::<u64>()
        ));
        s
    }

    fn agree<T: PartialEq + Clone>(values: Vec<T>) -> Result<T> {
        if values.windows(2).all(|w| w[0] == w[1]) {
            Ok(values[0].clone())
        } else {
            Err(MpcError::Cheat { check: crate::error::Check::PublicInput, peer: None })
        }
    }
}

impl HandshakeEngine for Session {
    fn group(&self) -> NamedGroup {
        self.cfg.group
    }

    fn suite(&self) -> CipherSuite {
        self.cfg.suite
    }

    // Misuse of the interface is refused here, before any party sends a message, so that it
    // does not tear down a healthy session; every party repeats the checks for itself.

    fn client_key_share(&mut self) -> Result<Vec<u8>> {
        if self.parties[0].key_generated {
            return Err(MpcError::Protocol("the client key share was already generated"));
        }
        Self::agree(self.phase("keygen", SessionParty::keygen)?)
    }

    fn handshake_secrets(&mut self, server_key_share: &[u8], hello_hash: &[u8]) -> Result<HandshakeSecrets> {
        if server_key_share.len() != self.cfg.group.server_share_len() || hello_hash.len() != self.cfg.suite.hash().out_len() {
            return Err(MpcError::Malformed("server key share or transcript hash length"));
        }
        if !self.parties[0].key_generated {
            return Err(MpcError::Protocol("generate the client key share first"));
        }
        if self.parties.iter().any(|p| p.key.is_none()) {
            return Err(MpcError::KeyShareConsumed);
        }
        Self::agree(self.phase("handshake", |p| p.handshake(server_key_share, hello_hash))?)
    }

    fn application_keys(&mut self, handshake_hash: &[u8]) -> Result<()> {
        if handshake_hash.len() != self.cfg.suite.hash().out_len() {
            return Err(MpcError::Malformed("transcript hash length"));
        }
        if self.parties[0].master.is_none() {
            return Err(MpcError::Protocol("handshake secrets first"));
        }
        self.phase("application-keys", |p| p.application_keys(handshake_hash)).map(|_| ())
    }

    fn encrypt_request(&mut self, plaintext: &[u8], private: &[Range<usize>]) -> Result<Vec<u8>> {
        if self.cfg.suite != CipherSuite::ChaCha20Poly1305Sha256 {
            return Err(MpcError::Protocol("in-MPC record encryption is implemented for TLS_CHACHA20_POLY1305_SHA256 only"));
        }
        if self.parties[0].client_keys.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        if private.iter().any(|r| r.end > plaintext.len() || r.start > r.end) {
            return Err(MpcError::Protocol("private range outside the plaintext"));
        }
        // The seats' copies of the plaintext carry zeros in the private ranges.
        let mut redacted = plaintext.to_vec();
        for r in private {
            if r.end <= redacted.len() && r.start <= r.end {
                redacted[r.clone()].fill(0);
            }
        }
        Self::agree(self.phase("request", |p| p.encrypt_request(if p.party.me() == 0 { plaintext } else { &redacted }, private))?)
    }

    fn request_commitment(&self) -> [u8; 32] {
        self.parties[0].request_commit
    }

    fn commit_and_release(&mut self, statement: &Statement) -> Result<Release> {
        if self.parties[0].share_commitments.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        let outcomes = self.phase("release", |p| p.commit_release(statement))?;
        match outcomes.into_iter().next() {
            Some(ReleaseOutcome::Prover(r)) => Ok(r),
            Some(ReleaseOutcome::NotReleased(why)) => Err(MpcError::Refused(why)),
            _ => Err(MpcError::Protocol("prover outcome missing")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::Circuit;

    fn decode_and_g(n: usize) -> (Circuit, Circuit) {
        let mut b = Builder::new();
        let w: Vec<Vec<Bits>> = (0..n).map(|p| (0..256).map(|_| b.inputs(p, 12)).collect()).collect();
        let _ = gadgets::mlkem_decode(&mut b, &w);
        let decode = b.finish();
        let mut b = Builder::new();
        let mut m = b.inputs(0, 256);
        m.extend(const_bytes(&[0x5a; 32]));
        let _ = gadgets::sha3_512_short(&mut b, &m);
        (decode, b.finish())
    }

    /// The gate counts behind the report; `--nocapture` prints the table.
    #[test]
    fn circuit_sizes() {
        for n in [2usize, 3, 4, 6] {
            let (decode, g) = decode_and_g(n);
            println!("n = {n}: Decode {} AND (depth {}), G {} AND (depth {})", decode.ands, decode.and_depth(), g.ands, g.and_depth());
            assert_eq!(g.and_depth(), 24);
            assert!(g.ands <= 38_400);
        }
        for (group, suite) in [
            (NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::MlKem1024, CipherSuite::Aes256GcmSha384),
        ] {
            let cfg = Config::new(group, suite, Mode::TwoParty);
            let hl = suite.hash().out_len();
            let hs = handshake_stage(&cfg, &[1; 32], &vec![2; group.server_share_len()], &vec![3; hl]);
            let ap = application_stage(&cfg, &vec![0; 8 * hl], &vec![3; hl]);
            let rq = request_stage(&cfg, &[0; 352], 0, &[0x41; 135], &[true; 135]);
            let tg = tag_stage(&cfg, &[0; 128], 0, &[]);
            println!(
                "0x{:04x} / 0x{:04x}: handshake {} AND, application keys {} AND, request(134 B) {} AND, tag {} AND; budget {:?}",
                group.id(),
                suite.id(),
                hs.circuit.ands,
                ap.circuit.ands,
                rq.circuit.ands,
                tg.circuit.ands,
                preprocessing_budget(&cfg)
            );
            // Shamir sharing and the pad are XOR-only: the application stage is all key schedule.
            assert!(ap.circuit.ands > 0 && rq.circuit.ands < 45_000);
        }
    }
}
