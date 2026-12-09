//! The distributed TLS 1.3 client: one protocol for both modes of the notary.
//!
//! Party 0 is the prover; parties `1..=N` are the notary seats. `Mode::TwoParty` is `N = 1`.
//!
//! ```text
//! key generation   rho by joint coin; s, e from CBD_2 inside the sharing (one garbled stage,
//!                  `keygen_stage`); t_hat_i = A_hat s_hat_i + e_hat_i committed, then revealed
//!                  (and X = sum_i x_i B on Wei25519 for the hybrid group)
//! hellos           the prover relays ClientHello and ServerHello; every party checks that they
//!                  carry the joint share, takes the ciphertext from the ServerHello bytes and
//!                  hashes the same bytes; the key share is consumed before any check
//! decapsulation    DecLin: each party's share of w = v - s^T u, locally, then rounded locally
//!                  to k bits (`gadgets::round_share`)
//!   one garbled    Decode: the k-bit sum's top two bits -> message bits m
//!   stage          G: K = SHA3-512(m || H(ek))[0..32], one Keccak-f[1600]
//!                  HKDF-Extract, Derive-Secret: handshake secret, CHTS and SHTS and the master
//!                  secret; the master secret stays shared, CHTS and SHTS open to every party
//! server flight    read by the prover up to the server Finished, relayed to every party, and
//!                  verified by every party itself: the chain, CertificateVerify over the
//!                  transcript it hashed, the server Finished (see `crate::notarize` for why the
//!                  flight need not be committed before CHTS and SHTS open)
//! application keys CATS_0 -> client write key and IV (kept); SATS_0 xor pad, Shamir (t, N)
//!                  shares to the seats, who commit to them; `quorum::sats_commitment` of
//!                  SATS_0 (one Keccak-f) to every party, for the statement
//! request          ChaCha20 keystream xor plaintext, private bytes as the prover's inputs;
//!                  Poly1305 on additive shares of the powers of r
//! response         relayed ciphertext; every party commits to the records it holds
//! release          a seat signs only a statement whose certificate digest and response
//!                  commitment it computed; quorum of ML-DSA-87 receipts, then the shares
//! ```
//!
//! The decapsulation skips the Fujisaki-Okamoto re-encryption. The bare KEM
//! `K = G(m || H(ek))` is not IND-1CCA (Huguenin-Dumittan and Vaudenay, Eurocrypt 2022: one
//! query on a mauled ciphertext returns the challenge key). What makes the skip sound is that
//! TLS 1.3 derives every secret from `K` and the transcript hash, which contains the ciphertext:
//! the `T_H` transform, IND-1CCA from IND-CPA of K-PKE in the ROM and QROM (HDV22; Jiang, Ma,
//! Zhang, Asiacrypt 2023; Zhou, Jiang, Zhao, Asiacrypt 2024; Chen et al., Eurocrypt 2026), with a
//! loss that is provably unavoidable without a confirmation tag. In the MPC this needs two things
//! of every party: it hashes the ciphertext it decapsulates itself (the hello checks above), and
//! it decapsulates at most once per key ([`EphemeralKeyShare`] is consumed by the attempt,
//! whatever its outcome), because a prover that chose the ciphertext and later sees the opened
//! secrets has a multi-bit plaintext-checking oracle. The bound is `PqTlsnGames.ind1cca_le`
//! (`lean-games/`); the one-attempt state is `lean/PqTlsn/OneShotKeyShare.lean`.

use crate::circuit::{const_bytes, Bit, Builder};
use crate::error::Check;
use crate::error::{MpcError, Result};
use crate::gadgets::{self, Bits};
use crate::garble::{Handle, Output, Stage};
use crate::keyupdate::{self, RequestSplit};
use crate::net::{Stats, Traffic};
use crate::party::{all_ok, commitment, local_parties_viewed, run_all, AsParty, Fault, Party};
use crate::quorum::{
    cert_chain_digest, extend_request_commitment, frame_records, response_commitment, unframe_records, Release, ReleaseOutcome, Statement,
};
pub use crate::split_hybrid::KeyExchange;
use pqtlsn_crypto::aead::chacha20_poly1305_mac_data;
use pqtlsn_crypto::field::{Fe1305, Fe25519};
use pqtlsn_crypto::keccak::{sha3_256, sha3_256_parts};
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::mlkem::{self, Params, Poly, SecretShare, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::poly1305;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::wei25519::{self, WeiPoint};
use pqtlsn_tls::flight::{check_hellos, verify_flight, FlightPolicy};
use pqtlsn_tls::request::ByteClass;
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

/// The seats of a quorum that run the computation with the prover ([`Config::committee`]): a set
/// of seat indices in `1..=128`.
///
/// Every other seat (an *outer* seat) sends nothing during the session: it receives what the
/// prover relays and compares it with every computing party's digest, takes each value the
/// computation produced only if every committee seat sent it the same, checks the hellos, the
/// server flight and the request template itself, and receives its share of `SATS_0 xor pad`
/// masked by one piece from each committee seat. It signs and releases like any seat. A committee
/// has at least `threshold` seats, so a coalition that could break the computation (all of it)
/// could already reconstruct the secret: the committee never weakens what the threshold assumes.
/// Why the prover may choose it, and what each property needs: [`crate::quorum`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Committee(u128);

impl Committee {
    /// The committee of `seats` (distinct seat indices in `1..=128`, any order).
    pub fn new(seats: &[usize]) -> Result<Self> {
        let mut bits = 0u128;
        for &s in seats {
            if s == 0 || s > 128 || (bits >> (s - 1)) & 1 == 1 {
                return Err(MpcError::Protocol("a committee is distinct seats in 1..=128"));
            }
            bits |= 1 << (s - 1);
        }
        if bits == 0 {
            return Err(MpcError::Protocol("a committee has at least one seat"));
        }
        Ok(Self(bits))
    }

    /// The seats, ascending.
    #[must_use]
    pub fn seats(self) -> Vec<usize> {
        (1..=128).filter(|s| self.contains(*s)).collect()
    }

    #[must_use]
    pub const fn contains(self, seat: usize) -> bool {
        seat >= 1 && seat <= 128 && (self.0 >> (seat - 1)) & 1 == 1
    }

    #[must_use]
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The set from [`Committee::to_bytes`]; `None` for the empty set.
    #[must_use]
    pub const fn from_bytes(b: [u8; 16]) -> Option<Self> {
        let bits = u128::from_le_bytes(b);
        if bits == 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// The set as 16 little-endian bytes, bit `s - 1` for seat `s`.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }
}

/// How the garbled stages are computed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Engine {
    /// Multi-party authenticated garbling ([`crate::garble`]): actively secure with abort for any
    /// number of seats; no party can read anything before the release. Peek resistant.
    Authenticated,
    /// Garble-then-prove ([`crate::gtp`]), two parties only: the prover garbles, the notary
    /// evaluates, and the notary signs only after a zero-knowledge proof of everything it decoded.
    /// No forged receipt, but a cheating prover can learn the keys before the response commitment
    /// (it then gets no receipt): not peek resistant.
    Asymmetric,
    /// Ticket to Hide (Little, Roche, Varia, ePrint 2026/540; [`crate::resumption`]) on the
    /// garble-then-prove core, two parties only: the notary authenticates the server in its own
    /// full handshake and holds the resumption PSK and the key exchange alone; the prover holds the
    /// transcript; the notarized connection is a ticket resumption (`psk_dhe_ke`), and only the
    /// four Expands that need both run jointly. Not peek resistant (the same core as
    /// [`Engine::Asymmetric`]).
    Resumption,
}

impl Engine {
    /// The byte that names the engine in every signed message ([`crate::quorum::signed_message`]).
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Authenticated => 1,
            Self::Asymmetric => 2,
            // 3 and 4 are the split-hybrid key exchange under the first two
            // (`crate::split_hybrid::KeyExchange::engine_byte`).
            Self::Resumption => 5,
        }
    }

    #[must_use]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Authenticated),
            2 => Some(Self::Asymmetric),
            5 => Some(Self::Resumption),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub group: NamedGroup,
    pub suite: CipherSuite,
    pub mode: Mode,
    pub engine: Engine,
    /// Run every link inside an ML-KEM-1024 / ML-DSA-87 authenticated encrypted channel.
    pub seal_links: bool,
    /// Size the offline preprocessing for request records up to this many plaintext bytes.
    pub max_request_len: usize,
    pub keygen: Keygen,
    /// The application context: opaque bytes every party holds before key generation (in the
    /// two-process mode, in the hello, before any protocol message), signed in the
    /// [`crate::quorum::Statement`]. A layer above may require a session to be registered under
    /// a context before it runs and accept only that session's receipt (anti-reroll across
    /// sessions); this crate attaches no rule to it. Default: all zero.
    pub context: [u8; 32],
    /// Statistical security parameter of the authenticated engine's triple bucketing: a cheater
    /// owns a fully leaked bucket with probability at most `2^-rho` per batch, and otherwise each
    /// leaky triple it tampered with is caught with probability 1/2 at the check (WRK17 section
    /// 3, `crate::triple::bucket_size`). Default [`crate::triple::RHO`] = 40. The asymmetric
    /// engine does not use triples.
    pub rho: u32,
    /// Who holds the key-exchange secret: shared among all parties (default), or, for
    /// `X25519MLKEM768` with two parties, ML-KEM-768 at the prover and X25519 at the notary
    /// ([`crate::split_hybrid`]). Named in the signed engine byte.
    pub key_exchange: KeyExchange,
    /// Where request bytes are encrypted ([`crate::keyupdate`]). With a split, `max_request_len`
    /// sizes only the part through the last private byte. A quorum refuses a split unless
    /// [`Config::wire_seat`] names the seat it trusts for request binding ([`split_allowed`]).
    pub request_split: RequestSplit,
    /// The seat (party index, `1..=N`) that holds the TCP connection to the server: it forwards the
    /// prover's connection, logs it, and checks that exactly the agreed request records went up
    /// ([`crate::relay`]); it refuses to run without a [`SessionParty::wire_log`]. A connection has
    /// one far end, so this is one seat, and what it checks rests on it alone: in a quorum with a
    /// key-update split it also holds `CATS_1` and could send another tail by itself. Signed as
    /// the request-binding byte ([`crate::relay::RequestBinding`]). `None` (default): the prover
    /// holds the connection, and the server received a prefix of the request records.
    pub wire_seat: Option<usize>,
    /// In a quorum, the seats that compute with the prover ([`Committee`]: at least `threshold`
    /// of them; the others check, hold a share and sign). `None` (default): every seat computes.
    /// Named in every signed message ([`crate::quorum::signed_message`]).
    pub committee: Option<Committee>,
}

/// How the ML-KEM secret and error vectors are sampled.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Keygen {
    /// `CBD_2` inside the sharing: every party contributes uniform bits, the joint bits are their
    /// XOR, and one garbled stage converts each coefficient to additive shares modulo `q`
    /// ([`gadgets::cbd2_to_additive`]). The key has exactly the FIPS 203 distribution for any
    /// number of parties, and so the FIPS 203 decryption-failure rate.
    Exact,
    /// Two parties only: each samples `CBD_1` itself and the sum is `CBD_2` exactly, with no
    /// MPC. The price is that each party's view of the secret is the other's `CBD_1` share: an
    /// MLWE instance with `eta = 1`, core-SVP (Kyber security-estimates scripts) classical /
    /// quantum 164 / 149 for ML-KEM-768 (181 / 164 with `CBD_2`) and 231 / 210 for ML-KEM-1024
    /// (253 / 230). Every outside observer still faces the full `CBD_2` secret.
    SplitCbd1,
}

impl Config {
    #[must_use]
    pub const fn new(group: NamedGroup, suite: CipherSuite, mode: Mode) -> Self {
        Self {
            group,
            suite,
            mode,
            engine: Engine::Authenticated,
            seal_links: true,
            max_request_len: 256,
            keygen: Keygen::Exact,
            context: [0; 32],
            rho: crate::triple::RHO,
            key_exchange: KeyExchange::Shared,
            request_split: RequestSplit::Joint,
            wire_seat: None,
            committee: None,
        }
    }

    /// Who saw the request reach the server, as the seats sign it.
    #[must_use]
    pub fn request_binding(&self) -> crate::relay::RequestBinding {
        self.wire_seat.map_or(crate::relay::RequestBinding::Prover, crate::relay::RequestBinding::Seat)
    }

    /// Every combination of settings that is refused, checked before anything runs by every
    /// entry point ([`Session::unprepared`], [`crate::remote`] on both sides, [`crate::mesh`]).
    ///
    /// # Errors
    ///
    /// Why the configuration is refused.
    pub fn check(&self) -> std::result::Result<(), &'static str> {
        let (seats, t) = (self.mode.seats(), self.mode.threshold());
        if matches!(self.mode, Mode::Quorum { seats: 0 | 1, .. }) {
            return Err("a quorum has at least two seats; one notary is Mode::TwoParty");
        }
        if self.mode.parties() > 200 {
            return Err("at most 199 seats");
        }
        if t == 0 || t > seats {
            return Err("threshold must satisfy 1 <= t <= N");
        }
        // Two disjoint quorums could sign two different statements for one session: the first
        // releases the secret, the second attests a response forged with it.
        if 2 * t <= seats {
            return Err("threshold must satisfy 2t > N so that any two quorums share a seat");
        }
        if self.wire_seat.is_some_and(|k| k == 0 || k > seats) {
            return Err("the seat holding the server connection is not a seat");
        }
        if !split_allowed(self) {
            return Err("a key-update split in a quorum needs the seat holding the server connection named");
        }
        if matches!(self.engine, Engine::Asymmetric | Engine::Resumption) && self.mode != Mode::TwoParty {
            return Err("the garble-then-prove engines serve the two-party mode only");
        }
        if self.engine == Engine::Resumption {
            if self.suite != CipherSuite::ChaCha20Poly1305Sha256 || self.request_split != RequestSplit::Joint {
                return Err("the resumption engine runs TLS_CHACHA20_POLY1305_SHA256 with a joint request");
            }
            if self.key_exchange == KeyExchange::SplitHybrid {
                return Err("the resumption engine has no shared key exchange to split");
            }
        }
        if self.key_exchange == KeyExchange::SplitHybrid {
            if self.mode != Mode::TwoParty {
                return Err("the split-hybrid key exchange is for two parties");
            }
            if self.group != NamedGroup::X25519MlKem768 {
                return Err("the split-hybrid key exchange needs X25519MLKEM768");
            }
            if self.suite.hash() != pqtlsn_crypto::kdf::HashAlg::Sha256 {
                return Err("the split-hybrid key exchange is implemented for SHA-256 suites");
            }
        }
        if self.keygen == Keygen::SplitCbd1
            && (self.mode != Mode::TwoParty || self.key_exchange != KeyExchange::Shared || self.engine == Engine::Resumption)
        {
            return Err("split CBD_1 key generation is for a key shared by two parties");
        }
        if self.rho > 128 {
            return Err("rho above 128");
        }
        // The ML-KEM decode is the Lean-proved rounded circuit for two to five computing parties
        // (`gadgets::decode_rounding_bits`); there is no other. A larger quorum computes through a
        // committee.
        if self.computing() > 5 {
            return Err("at most five parties compute (the prover and four seats): name a committee");
        }
        // A committee: a quorum's seats under the authenticated engine, at least `threshold` of
        // them, with the seat holding the server connection among them.
        if let Some(c) = self.committee {
            if self.mode == Mode::TwoParty || self.engine != Engine::Authenticated {
                return Err("a committee is for a quorum under the authenticated engine");
            }
            if c.seats().iter().any(|s| *s > seats) {
                return Err("a committee seat is not a seat of the quorum");
            }
            if c.len() < t {
                return Err("a committee has at least threshold seats");
            }
            if self.wire_seat.is_some_and(|w| !c.contains(w)) {
                return Err("the seat holding the server connection is in the committee");
            }
        }
        Ok(())
    }

    /// The parties that run the computation, by party index (`0` the prover, `1..=N` the seats),
    /// ascending: the prover and the committee, or every party without one.
    #[must_use]
    pub fn computing_parties(&self) -> Vec<usize> {
        let committee = self.committee;
        core::iter::once(0).chain((1..=self.mode.seats()).filter(|s| committee.is_none_or(|c| c.contains(*s)))).collect()
    }

    /// The number of parties in the computation: the size of every garbled stage's party set.
    #[must_use]
    pub fn computing(&self) -> usize {
        self.committee.map_or(self.mode.parties(), |c| c.len() + 1)
    }

    /// The computing seats, ascending.
    #[must_use]
    pub fn committee_seats(&self) -> Vec<usize> {
        self.computing_parties().split_off(1)
    }

    /// Seats outside the committee, ascending (none without one).
    #[must_use]
    pub fn outer_seats(&self) -> Vec<usize> {
        (1..=self.mode.seats()).filter(|s| self.outer(*s)).collect()
    }

    /// Whether party `p` is a seat outside the committee.
    #[must_use]
    pub fn outer(&self, p: usize) -> bool {
        p != 0 && self.committee.is_some_and(|c| !c.contains(p))
    }

    /// The computation's index of party `p` (`None` for a seat outside the committee).
    #[must_use]
    pub fn view_index(&self, p: usize) -> Option<usize> {
        self.computing_parties().iter().position(|q| *q == p)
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
    pub(crate) mlkem: Option<SecretShare>,
    pub(crate) x25519: Option<[u8; 32]>,
    /// The prover's whole ML-KEM-768 key under [`KeyExchange::SplitHybrid`] (wiped on drop).
    pub(crate) kem: Option<mlkem::DecapsKey>,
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

/// The two handshake traffic secrets, opened to every party at the end of the handshake stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeSecrets {
    /// `client_handshake_traffic_secret` (CHTS).
    pub client: Vec<u8>,
    /// `server_handshake_traffic_secret` (SHTS).
    pub server: Vec<u8>,
}

/// The server flight as every party verified it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightOutcome {
    /// `Hash(ClientHello || ServerHello)`.
    pub hello_hash: Vec<u8>,
    /// `Hash(ClientHello .. server Finished)`, the hash the application secrets are derived from.
    pub handshake_hash: Vec<u8>,
    /// `ClientHello .. server Finished`, the transcript the client `Finished` is computed over.
    pub transcript: Vec<u8>,
    /// [`crate::quorum::cert_chain_digest`] of the verified chain.
    pub server_cert_digest: [u8; 32],
    pub certificate_chain: Vec<Vec<u8>>,
}

/// The seam the TLS layer drives: everything a TLS 1.3 client does with key material.
///
/// Every argument is raw wire data. An implementation with several parties hands each byte string
/// from the prover to every other party, and each party derives what it needs from the bytes
/// itself: nothing a party relies on is a value the prover computed.
pub trait HandshakeEngine {
    fn group(&self) -> NamedGroup;
    fn suite(&self) -> CipherSuite;
    /// The `key_share` entry for the ClientHello.
    fn client_key_share(&mut self) -> Result<Vec<u8>>;
    /// The `ClientHello` and `ServerHello` handshake messages as sent and received. Every party
    /// checks that the `ClientHello` carries the jointly generated share and that the
    /// `ServerHello` answers it, takes the ciphertext from the `ServerHello`, hashes the same
    /// bytes into the transcript, and runs the one decapsulation the key share allows. The key
    /// share is consumed whether or not this succeeds. Opens the handshake traffic secrets to
    /// every party; the master secret stays shared.
    fn handshake(&mut self, client_hello: &[u8], server_hello: &[u8]) -> Result<HandshakeSecrets>;
    /// The encrypted records that followed the `ServerHello` up to and including the one that
    /// completes the server `Finished`, as received. Every party verifies the certificate chain,
    /// `CertificateVerify` over the transcript it hashed itself, and the server `Finished`.
    fn server_flight(&mut self, records: &[Vec<u8>]) -> Result<FlightOutcome>;
    /// Derive the application traffic keys from each party's own transcript hash. Returns
    /// [`crate::quorum::sats_commitment`] of `server_application_traffic_secret_0`, which every
    /// party obtains from the computation; nothing else is revealed.
    fn application_keys(&mut self) -> Result<[u8; 32]>;
    /// Encrypt the one request of the session: its records (header, ciphertext, tag each), in the
    /// order they go on the wire. Bytes in `private` ranges are known to the prover only. Under a
    /// key-update split ([`crate::keyupdate`]) the records change generation after the
    /// `KeyUpdate` record.
    fn encrypt_request(&mut self, plaintext: &[u8], private: &[Range<usize>]) -> Result<Vec<Vec<u8>>>;
    /// `CATS_1` after a key-update split, once the response is committed (for disclosure to a
    /// relying party, who checks it against [`crate::keyupdate::client_update_commitment`]).
    fn client_update_secret(&self) -> Option<Vec<u8>> {
        None
    }
    /// The commitment to all request records so far, as the seats compute it.
    fn request_commitment(&self) -> [u8; 32];
    /// [`pqtlsn_tls::request::template_digest`] of the request every party checked; all zero
    /// before a request.
    fn request_template(&self) -> [u8; 32];
    /// The application context fixed before key generation ([`Config::context`]).
    fn context(&self) -> [u8; 32];
    /// The server's encrypted application records, as received and before anyone can read them;
    /// returns their commitment as every party computed it.
    fn response(&mut self, records: &[Vec<u8>]) -> Result<[u8; 32]>;
    /// Have the statement signed and obtain `server_application_traffic_secret_0`.
    fn commit_and_release(&mut self, statement: &Statement) -> Result<Release>;
    /// Engines that resume a ticket ([`Engine::Resumption`], [`crate::ClearEngine::resuming`]):
    /// obtain one over `conn`, a fresh connection to the server, and return what the resumption
    /// `ClientHello` offers ([`crate::notarize::notarize_resumed`]). Others: `None`.
    fn ticket(&mut self, _conn: &mut std::net::TcpStream) -> Result<Option<crate::resumption::Resumption>> {
        Ok(None)
    }
}

// ---------------------------------------------------------------------------------------------
// Bit plumbing.
// ---------------------------------------------------------------------------------------------

pub(crate) fn to_bits(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)).collect()
}

fn from_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

pub(crate) fn stage_id(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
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

/// Decode, G, HKDF-Extract and the handshake-phase Derive-Secrets. Opens nothing: keeps
/// `CHTS || SHTS` (opened by [`open_stage`] once every party holds the server flight) and the
/// master secret. The transcript hash through the `ServerHello` is the seats' input
/// ([`transcript_input`], declared after the key shares; with several seats their disagreement
/// flag is the one output), so the stage depends only on `H(ek)` and is built, and under the
/// asymmetric engine garbled, before the `ClientHello` ([`SessionParty::garble_ahead`]).
#[must_use]
pub fn handshake_stage(cfg: &Config, ek_hash: &[u8; 32]) -> Stage {
    if cfg.key_exchange == KeyExchange::SplitHybrid {
        return crate::split_hybrid::handshake_stage(cfg);
    }
    let n = cfg.computing();
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let mut b = Builder::new();
    let width = gadgets::decode_rounding_bits(n).unwrap_or(12);
    let w_in: Vec<Vec<Bits>> = (0..n).map(|p| (0..256).map(|_| b.inputs(p, width)).collect()).collect();
    let id = stage_id("handshake", &[&cfg.group.id().to_be_bytes(), &cfg.suite.id().to_be_bytes(), &[n as u8], ek_hash]);
    // ML-KEM groups with SHA-256: the Lean-emitted program `handshake_mlkem_sha256_n*_k*.prog`,
    // proved to output CHTS ‖ SHTS ‖ MS of RFC 8446 §7.1 on K = SHA3-512(m ‖ H(ek))[..32], where
    // m is the decode of the rounded shares (`PqTlsn.Circuit.Handshake.handshake_eval`, composed
    // with `PqTlsn.Circuit.Decode.decode_n*_k*` for the FIPS 203 bit). Its input layout is party
    // `p`'s bit `j` of coefficient `i` at `(256 p + i) width + j`, as `w_in` above.
    //
    // X25519MLKEM768 with SHA-256: `handshake_x25519mlkem_sha256_n*_k*.prog`, the same schedule
    // on `K ‖ le32(Σ u_p mod 2^255 - 19)` with the X25519 shares summed by the proved
    // `add_mod_p25519` (`PqTlsn.Circuit.Hybrid.hybrid_eval`); its X25519 inputs follow the
    // transcript hash, party `p`'s 255 bits at `255 p + j`.
    //
    // ML-KEM groups with SHA-384: `handshake_mlkem_sha384_n*_k*.prog`
    // (`PqTlsn.Circuit.Stages384.hs384_eval`), 48-byte transcript hash and secrets.
    let hybrid = cfg.group.has_x25519();
    let program = gadgets::decode_rounding_bits(n).and_then(|k| match (alg, hybrid) {
        (pqtlsn_crypto::kdf::HashAlg::Sha256, true) => crate::xorand::Program::hybrid(n, k),
        (pqtlsn_crypto::kdf::HashAlg::Sha256, false) => crate::xorand::Program::handshake(n, k),
        (pqtlsn_crypto::kdf::HashAlg::Sha384, false) => crate::xorand::Program::handshake384(n, k),
        (pqtlsn_crypto::kdf::HashAlg::Sha384, true) => None,
    });
    if let Some(program) = program {
        let u_in: Vec<Bits> = if hybrid { (0..n).map(|p| b.inputs(p, 255)).collect() } else { Vec::new() };
        let (hello_hash, agree) = transcript_input(&mut b, n, hl);
        let mut x: Bits = w_in.into_iter().flatten().flatten().collect();
        x.extend(const_bytes(ek_hash));
        x.extend(hello_hash);
        x.extend(u_in.into_iter().flatten());
        let keep = program.prog().instantiate(&mut b, &x);
        return Stage { id, circuit: b.finish(), carried: vec![], outputs: agree_output(agree, n), keep };
    }
    let u_in: Option<Vec<Bits>> = cfg.group.has_x25519().then(|| (0..n).map(|p| b.inputs(p, 255)).collect());
    let (hello_hash, agree) = transcript_input(&mut b, n, hl);
    let m = match gadgets::decode_rounding_bits(n) {
        Some(k) => gadgets::mlkem_decode_rounded(&mut b, &w_in, k),
        None => gadgets::mlkem_decode(&mut b, &w_in),
    };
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
    let mut secrets = gadgets::hkdf_expand_label_bits(&mut b, &hs_key, "c hs traffic", &hello_hash, hl);
    secrets.extend(gadgets::hkdf_expand_label_bits(&mut b, &hs_key, "s hs traffic", &hello_hash, hl));
    let derived = gadgets::hkdf_expand_label(&mut b, &hs_key, "derived", &alg.hash(b""), hl);
    let d_key = gadgets::hmac_key(&mut b, alg, &derived);
    let ms = gadgets::hmac(&mut b, &d_key, &const_bytes(&vec![0u8; hl]));
    Stage { id, circuit: b.finish(), carried: vec![], outputs: agree_output(agree, n), keep: secrets.into_iter().chain(ms).collect() }
}

/// A transcript hash of `len` bytes as circuit input, so that a stage can be built, and garbled,
/// before the hash exists (the handshake stage before the `ClientHello`). The bits are seat 1's
/// input; the prover supplies none, so it cannot substitute another transcript. With several
/// seats every seat inputs the hash and the returned flag (opened to every party by
/// [`agree_output`]) is set unless all seats input the same bits; each party then refuses. Its
/// cost is `8 len` AND gates per seat beyond the first. A seat that inputs a wrong hash only makes the
/// derived secrets wrong (the server flight then fails to verify), which any seat can do by
/// aborting.
pub(crate) fn transcript_input(b: &mut Builder, n: usize, len: usize) -> (Bits, Option<Bit>) {
    let first = b.inputs(1, 8 * len);
    let mut differ: Option<Bit> = None;
    for seat in 2..n {
        let other = b.inputs(seat, 8 * len);
        for (x, y) in first.iter().zip(&other) {
            let d = b.xor(*x, *y);
            differ = Some(match differ {
                None => d,
                Some(acc) => {
                    let both = b.and(acc, d);
                    let either = b.xor(acc, d);
                    b.xor(either, both)
                }
            });
        }
    }
    (first, differ)
}

/// The seats-disagree flag of [`transcript_input`], opened to every party (none with one seat).
pub(crate) fn agree_output(differ: Option<Bit>, n: usize) -> Vec<Output> {
    differ.map(|d| Output { bits: vec![d], to: everyone(n) }).into_iter().collect()
}

/// This party's input bits for a transcript hash taken by [`transcript_input`]: the hash at every
/// seat, nothing at the prover.
#[must_use]
pub fn transcript_bits(me: usize, hash: &[u8]) -> Vec<u8> {
    if me == 0 {
        Vec::new()
    } else {
        to_bits(hash)
    }
}

/// Refuse a stage whose seats input different transcript hashes (output `at`, present with more
/// than one seat).
fn check_agree(out: &crate::garble::StageResult, at: usize, n: usize) -> Result<()> {
    if n > 2 && out.outputs.get(at).and_then(|o| o.as_deref()) != Some(&[0]) {
        return Err(MpcError::Cheat { check: Check::PublicInput, peer: None });
    }
    Ok(())
}

/// The noise of key generation: for each of the `2 k 256` coefficients of `s || e`, every party's
/// XOR shares of four uniform bits and every seat's uniform mask `r_j`, to one `CBD_2` value in
/// additive shares modulo `q` ([`gadgets::cbd2_to_additive`]); the prover's share is its private
/// output, each seat's share is `-r_j` (and `-2` more at seat 1).
#[must_use]
pub fn keygen_stage(cfg: &Config, rho: &[u8; 32]) -> Stage {
    let n = cfg.computing();
    let coeffs = 2 * cfg.params().k * 256;
    let mut b = Builder::new();
    let mut out = Vec::with_capacity(12 * coeffs);
    for _ in 0..coeffs {
        let mut bits = Vec::with_capacity(n);
        let mut masks = Vec::with_capacity(n - 1);
        for p in 0..n {
            bits.push(<[Bit; 4]>::try_from(b.inputs(p, 4)).expect("four bits"));
            if p > 0 {
                masks.push(b.inputs(p, 12));
            }
        }
        out.extend(gadgets::cbd2_to_additive(&mut b, &bits, &masks));
    }
    Stage {
        id: stage_id("keygen-cbd2", &[&cfg.group.id().to_be_bytes(), &[n as u8], rho]),
        circuit: b.finish(),
        carried: vec![],
        outputs: vec![Output { bits: out, to: vec![0] }],
        keep: vec![],
    }
}

/// Open session secrets to every party: no gates.
#[must_use]
pub fn open_stage(cfg: &Config, tag: &str, handles: &[Handle], binding: &[u8]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let bits = b.carried(handles.len());
    Stage {
        id: stage_id(tag, &[&[n as u8], binding]),
        circuit: b.finish(),
        carried: handles.to_vec(),
        outputs: vec![Output { bits, to: everyone(n) }],
        keep: vec![],
    }
}

/// From the master secret: the client write key and IV (kept), `SATS_0 xor pad` as Shamir
/// shares, one private output per seat, and [`crate::quorum::sats_commitment`] of `SATS_0` to
/// every party (output index `seats`). The transcript hash through the server `Finished` is the
/// seats' input ([`transcript_input`]; with several seats their disagreement flag is output
/// `seats + 1`), so the stage can be built before the hash exists.
#[must_use]
pub fn application_stage(cfg: &Config, master: &[Handle]) -> Stage {
    let n = cfg.computing();
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
    let mut b = Builder::new();
    let ms = b.carried(8 * hl);
    // The transcript hash through the server Finished: the seats' first inputs.
    let (handshake_hash, agree) = transcript_input(&mut b, n, hl);
    // RFC 8446 §7.1/§7.3: SATS_0, the client write key and IV, and the commitment
    // SHA3-512("pqtlsn/sats" ‖ SATS_0)[..32] ([`crate::quorum::sats_commitment`]): the Lean-emitted
    // program `app_stage_sha256.prog` / `app_stage_sha384.prog`, proved to output
    // CATS_0 ‖ SATS_0 ‖ key ‖ iv ‖ commitment (`PqTlsn.Circuit.AppStage.appStage_eval`,
    // `PqTlsn.Circuit.Stages384.app384_eval`). Kept: CATS_0 ‖ key ‖ iv (CATS_0 for a client
    // KeyUpdate, [`keyupdate::key_update_stage`]; keeping costs no gate).
    // `app_stage_sha256_k16.prog` is the same program with the 16-byte key of
    // `TLS_AES_128_GCM_SHA256` (the length is inside the HkdfLabel).
    let key_len = cfg.suite.aead().key_len();
    let program = match (alg, key_len) {
        (pqtlsn_crypto::kdf::HashAlg::Sha256, 32) => crate::xorand::Program::AppStageSha256,
        (pqtlsn_crypto::kdf::HashAlg::Sha256, 16) => crate::xorand::Program::AppStageSha256K16,
        (pqtlsn_crypto::kdf::HashAlg::Sha384, 32) => crate::xorand::Program::AppStageSha384,
        (alg, key_len) => unreachable!("no TLS 1.3 suite with {alg:?} and a {key_len}-byte key"),
    };
    let (sats, keep, commitment) = {
        let (s, kv) = (8 * hl, 8 * (key_len + 12));
        let mut x = ms.clone();
        x.extend_from_slice(&handshake_hash);
        let out = program.prog().instantiate(&mut b, &x);
        let mut keep = out[..s].to_vec();
        keep.extend_from_slice(&out[2 * s..2 * s + kv]);
        (out[s..2 * s].to_vec(), keep, out[2 * s + kv..].to_vec())
    };
    let mut outputs = sats_release(&mut b, cfg, &sats, &commitment);
    outputs.extend(agree_output(agree, n));
    let committee = cfg.committee.map(Committee::to_bytes);
    let mut id_parts: Vec<&[u8]> = Vec::with_capacity(3);
    let suite_id = cfg.suite.id().to_be_bytes();
    let shape = [n as u8, seats as u8, t as u8];
    id_parts.push(&suite_id);
    id_parts.push(&shape);
    if let Some(c) = committee.as_ref() {
        id_parts.push(c);
    }
    Stage { id: stage_id("application", &id_parts), circuit: b.finish(), carried: master.to_vec(), outputs, keep }
}

/// The release outputs of an application stage: `SATS_0 xor pad` as Shamir shares (outputs
/// `0 .. seats`: a computing seat's share privately, an outer seat's under its pad), and the
/// commitment to `SATS_0` to every party (output `seats`). Declares, in order, the prover's pad,
/// the seats' coefficient inputs, and the outer seats' pad pieces.
pub(crate) fn sats_release(b: &mut Builder, cfg: &Config, sats: &[Bit], commitment: &[Bit]) -> Vec<Output> {
    let n = cfg.computing();
    let hl = cfg.suite.hash().out_len();
    let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
    let pad = b.inputs(0, 8 * hl);
    let q = b.xor_many(sats, &pad);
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
    let shares = gadgets::shamir_shares(b, &q, &coeffs, seats);
    // Output `j - 1` is seat `j`'s share: private to a computing seat; for a seat outside the
    // committee, `share xor R_j`, public in the computation, where `R_j` is the XOR of one input of
    // every committee seat, each sent to seat `j` alone afterwards
    // ([`SessionParty::finish_application`]). `R_j` is uniform to anyone missing one honest
    // committee seat's piece.
    let mut outputs: Vec<Output> = Vec::with_capacity(seats + 2);
    for (j, bits) in shares.into_iter().enumerate() {
        match cfg.view_index(j + 1) {
            Some(i) => outputs.push(Output { bits, to: vec![i] }),
            None => {
                let mut v = bits;
                for i in 1..n {
                    let r = b.inputs(i, 8 * hl);
                    v = b.xor_many(&v, &r);
                }
                outputs.push(Output { bits: v, to: everyone(n) });
            }
        }
    }
    outputs.push(Output { bits: commitment.to_vec(), to: everyone(n) });
    outputs
}

/// The plaintext bits of a request record: public bytes as constants, private bytes as the
/// prover's inputs, and the conjunction of every `Printable` private byte's class check
/// (`pqtlsn_tls::request`), which the record stages open to every party so that a seat refuses
/// a hole the prover filled with a line break.
pub(crate) fn request_plaintext(b: &mut Builder, inner: &[u8], classes: &[ByteClass]) -> (Bits, Option<Bit>) {
    let mut pt = Vec::with_capacity(8 * inner.len());
    let mut valid: Option<Bit> = None;
    for (byte, class) in inner.iter().zip(classes) {
        if class.is_private() {
            let x = b.inputs(0, 8);
            if *class == ByteClass::Printable {
                let ok = gadgets::printable_ascii(b, &x);
                valid = Some(match valid {
                    None => ok,
                    Some(v) => b.and(v, ok),
                });
            }
            pt.extend(x);
        } else {
            pt.extend(const_bytes(&[*byte]));
        }
    }
    (pt, valid)
}

/// ChaCha20 for one record: opens the ciphertext to everyone, gives the prover its additive
/// share of the Poly1305 `r`, keeps the Poly1305 `s`. `inner` is the TLS inner plaintext
/// (content and content type); bytes flagged in `private` are the prover's inputs, the rest are
/// public constants.
#[must_use]
pub fn request_stage(cfg: &Config, key_iv: &[Handle], seq: u64, inner: &[u8], classes: &[ByteClass]) -> Stage {
    let n = cfg.computing();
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
    let (pt, valid) = request_plaintext(&mut b, inner, classes);
    let ct = b.xor_many(&ks[..pt.len()], &pt);
    let p = Fe1305::modulus();
    let mut others = b.inputs(1, 130);
    for g in 2..n {
        let more = b.inputs(g, 130);
        others = gadgets::add_mod(&mut b, &others, &more, &p);
    }
    let r0 = gadgets::sub_mod(&mut b, &r, &others, &p);
    let public: Vec<u8> = inner.iter().zip(classes).map(|(v, c)| if c.is_private() { 0 } else { *v }).collect();
    let flags: Vec<u8> = classes.iter().map(|c| c.code()).collect();
    let mut outputs = vec![Output { bits: ct, to: everyone(n) }, Output { bits: r0, to: vec![0] }];
    if let Some(v) = valid {
        outputs.push(Output { bits: vec![v], to: everyone(n) });
    }
    Stage {
        id: stage_id("request", &[&[n as u8], &seq.to_be_bytes(), &public, &flags]),
        circuit: b.finish(),
        carried: key_iv.to_vec(),
        outputs,
        keep: s,
    }
}

/// The Poly1305 tag from every party's share of the accumulator and the kept `s`.
#[must_use]
pub fn tag_stage(cfg: &Config, s: &[Handle], seq: u64, ciphertext: &[u8]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let s_bits = b.carried(128);
    let p = Fe1305::modulus();
    let mut acc = b.inputs(0, 130);
    for g in 1..n {
        let more = b.inputs(g, 130);
        acc = gadgets::add_mod(&mut b, &acc, &more, &p);
    }
    let tag = gadgets::add_2e128(&mut b, &acc[..128], &s_bits);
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
    pub(crate) identity: Arc<dyn crate::identity::Identity>,
    /// ML-DSA-87 verification keys of all parties, by party index.
    pub(crate) roster: Vec<Vec<u8>>,
    /// What this party requires of the server's certificate and flight.
    pub(crate) policy: FlightPolicy,
    pub(crate) key: Option<EphemeralKeyShare>,
    pub(crate) key_generated: bool,
    pub(crate) ek_hash: [u8; 32],
    /// The joint client `key_share`, as this party computed it at key generation.
    pub(crate) client_share: Vec<u8>,
    /// `ClientHello || ServerHello`, checked by this party.
    hellos: Option<Vec<u8>>,
    /// `Hash(ClientHello || ServerHello)` of the hellos this party checked.
    pub(crate) hello_hash: Option<Vec<u8>>,
    /// CHTS and SHTS, opened at the end of the handshake stage.
    pub(crate) handshake_secrets: Option<HandshakeSecrets>,
    pub(crate) master: Option<Vec<Handle>>,
    /// The transcript hash through the server `Finished`, from this party's own verification.
    pub(crate) handshake_hash: Option<Vec<u8>>,
    /// [`crate::quorum::cert_chain_digest`] of the chain this party verified.
    pub(crate) server_cert_digest: Option<[u8; 32]>,
    /// That chain. A seat validates it again at the time it signs
    /// ([`SessionParty::own_statement`]), so the signed time is a time it was valid.
    pub(crate) server_chain: Option<Vec<Vec<u8>>>,
    /// This party's commitment to the response records it holds.
    pub(crate) resp_commit: Option<[u8; 32]>,
    /// [`crate::quorum::sats_commitment`], output by the application stage.
    pub(crate) sats_commitment: Option<[u8; 32]>,
    /// `CATS_0 || key || iv` (application stage), kept shared.
    pub(crate) client_keys: Option<Vec<Handle>>,
    /// `CATS_1` after a client key update: at a seat from the key-update stage, at the prover
    /// once the seats hand it over after the response commitment.
    client_update: Option<Vec<u8>>,
    /// Prover: the generation-one request records and their plaintext, to check `CATS_1`
    /// against when the seats hand it over.
    tail: Option<(Vec<Vec<u8>>, Vec<u8>)>,
    /// The request records this party made or agreed to, in wire order.
    request_records: Vec<Vec<u8>>,
    /// This seat's log of the relayed connection ([`crate::relay`]), when it is on the path.
    pub wire_log: Option<Arc<crate::relay::WireLog>>,
    seq: u64,
    pub(crate) request_commit: [u8; 32],
    /// [`pqtlsn_tls::request::template_digest`] of the request this party checked.
    pub(crate) request_template: Option<[u8; 32]>,
    /// Prover: the pad on `SATS_0`.
    pub(crate) sats_pad: Option<Vec<u8>>,
    /// Seat: its Shamir share and the salt of its commitment.
    pub(crate) sats_share: Option<(Vec<u8>, [u8; 32])>,
    /// Every seat's commitment to its share.
    pub(crate) share_commitments: Option<Vec<[u8; 32]>>,
    pub(crate) signed_statement: Option<Vec<u8>>,
    pub(crate) released: bool,
    /// The asymmetric engine's state; `None` under [`Engine::Authenticated`].
    pub gtp: Option<crate::gtp::Gtp>,
    /// The resumption engine's state; `None` under the other engines.
    pub(crate) resumption: Option<crate::resumption::PartyState>,
    /// Work done before the `ClientHello` ([`SessionParty::garble_ahead`]).
    ahead: Ahead,
    /// [`crate::kschedule`]: the opened `IV1(MS)` and the handles of the kept `IV2(MS)`.
    ks_ms: Option<([u32; 8], Vec<Handle>)>,
    /// Prover under [`Fault::ForgeResponse`]: the commitment to the forged copy it relayed.
    pub(crate) forged_response: Option<[u8; 32]>,
}

/// Stages prepared before the `ClientHello`: the handshake stage built (authenticated engine), or
/// the ids of the handshake and application stages garbled (asymmetric engine).
#[derive(Default)]
struct Ahead {
    handshake: Option<Stage>,
    /// Three or more computing parties: the handshake stage's garbling ([`crate::ywz`]), done
    /// before the `ClientHello`, so that only inputs, labels and the check cross the network
    /// between the `ServerHello` and the opened handshake secrets.
    garbled: Option<crate::ywz::Garbled>,
    handshake_id: Option<[u8; 32]>,
    application_id: Option<[u8; 32]>,
    /// The five stages of the opened-inner-state key schedule ([`crate::kschedule`]), garbled.
    ks_ids: Option<[[u8; 32]; 5]>,
}

impl AsParty for SessionParty {
    fn party(&mut self) -> &mut Party {
        &mut self.party
    }

    fn quiet_on_error(&self) -> bool {
        self.is_outer()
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

/// The two gate-bearing stages of one request record of the inner plaintext `inner` under
/// `cfg.suite`, with placeholder handles: for sizing the preprocessing.
fn record_stages(cfg: &Config, seq: u64, inner: &[u8], classes: &[ByteClass]) -> Vec<Stage> {
    match crate::aesgcm::key_bits(cfg.suite) {
        None => vec![request_stage(cfg, &[0; 352], seq, inner, classes), tag_stage(cfg, &[0; 128], seq, &[])],
        Some(k) => vec![
            crate::aesgcm::request_stage(cfg, &vec![0; k + 96], seq, inner, classes),
            crate::aesgcm::tag_stage(cfg, &[0; 256], seq, &tls13::record_aad(inner.len() + 16), &vec![0; inner.len()]),
        ],
    }
}

/// Authenticated bits and AND triples a whole session consumes, with a margin: the exact gate
/// count depends slightly on the public constants folded into the circuits.
#[must_use]
pub fn preprocessing_budget(cfg: &Config) -> (usize, usize) {
    if cfg.engine == Engine::Resumption {
        return crate::resumption::preprocessing_budget(cfg);
    }
    let n = cfg.computing();
    let hl = cfg.suite.hash().out_len();
    let mut stages = if crate::kschedule::applies(cfg) {
        vec![
            keygen_stage(cfg, &[0x5a; 32]),
            crate::kschedule::h1_stage(cfg, &[0x5a; 32]),
            crate::kschedule::h2_stage(cfg, &[0; 256]),
            crate::kschedule::ms_stage(cfg, &[0; 768]),
            crate::kschedule::a1_stage(cfg, &[0; 256]),
            crate::kschedule::a2_stage(cfg, &[0; 256]),
        ]
    } else {
        vec![keygen_stage(cfg, &[0x5a; 32]), handshake_stage(cfg, &[0x5a; 32]), application_stage(cfg, &vec![0; 8 * hl])]
    };
    stages.extend(record_stages(cfg, 0, &vec![0x5a; cfg.max_request_len + 1], &vec![ByteClass::Printable; cfg.max_request_len + 1]));
    let asymmetric = cfg.engine == Engine::Asymmetric;
    let (mut abits, mut triples) = (0usize, 0usize);
    for (i, s) in stages.iter().enumerate() {
        if i == 0 && (cfg.keygen != Keygen::Exact || cfg.key_exchange == KeyExchange::SplitHybrid) {
            continue;
        }
        if asymmetric {
            abits += crate::gtp::abits_for(s);
        } else {
            triples += s.circuit.ands;
            abits += s.circuit.ands + s.circuit.inputs.len() - s.circuit.carried();
        }
    }
    // A key update: the KeyUpdate record (one keystream block), its tag, and the derivation.
    if cfg.request_split != RequestSplit::Joint {
        let ku = keyupdate::key_update_inner(false);
        let mut more = record_stages(cfg, 1, &ku, &vec![ByteClass::Public; ku.len()]);
        more.push(keyupdate::key_update_stage(cfg, &vec![0; 8 * hl]));
        for s in &more {
            if asymmetric {
                abits += crate::gtp::abits_for(s);
            } else {
                triples += s.circuit.ands;
                abits += s.circuit.ands + s.circuit.inputs.len() - s.circuit.carried();
            }
        }
        if cfg.suite == CipherSuite::ChaCha20Poly1305Sha256 {
            abits += 130 * 3;
        }
    }
    if asymmetric {
        abits += crate::quicksilver::MASK_BITS;
    }
    if cfg.group.has_x25519() && cfg.key_exchange == KeyExchange::Shared {
        abits += 255 * (4 * (n - 1) - 1);
    }
    if cfg.suite == CipherSuite::ChaCha20Poly1305Sha256 {
        let poly_blocks = 2 + (cfg.max_request_len + 1).div_ceil(16);
        abits += 130 * (poly_blocks - 1);
    }
    let triples = if asymmetric { 0 } else { triples + triples / 50 + 512 };
    (abits + abits / 50 + 1024, triples)
}

impl SessionParty {
    /// A session party around `party`, which may be on an in-process or a TCP mesh.
    #[must_use]
    pub fn new(mut party: Party, cfg: Config, identity: Arc<dyn crate::identity::Identity>, roster: Vec<Vec<u8>>, policy: FlightPolicy) -> Self {
        if matches!(cfg.engine, Engine::Asymmetric | Engine::Resumption) && party.me() == 0 {
            // The prover garbles with three-halves: point and permute needs lsb(Delta) = 1.
            party.pre.delta |= 1;
        }
        // Triples per preprocessing batch: one batch is one set of flights, and a larger batch
        // also needs smaller buckets (B = 3 from 276,325 triples). The bound is memory, which grows
        // with the number of peers per authenticated bit.
        party.rho = cfg.rho;
        party.triple_batch = match party.n() {
            2 => 1 << 20,
            3 => 1 << 19,
            _ => 1 << 18,
        };
        SessionParty {
            party,
            cfg,
            identity,
            roster,
            policy,
            key: None,
            key_generated: false,
            ek_hash: [0; 32],
            client_share: Vec::new(),
            hellos: None,
            hello_hash: None,
            handshake_secrets: None,
            master: None,
            handshake_hash: None,
            server_cert_digest: None,
            server_chain: None,
            resp_commit: None,
            sats_commitment: None,
            client_keys: None,
            client_update: None,
            tail: None,
            request_records: Vec::new(),
            wire_log: None,
            seq: 0,
            request_commit: [0; 32],
            request_template: None,
            sats_pad: None,
            sats_share: None,
            share_commitments: None,
            signed_statement: None,
            released: false,
            gtp: matches!(cfg.engine, Engine::Asymmetric | Engine::Resumption).then(crate::gtp::Gtp::new),
            resumption: (cfg.engine == Engine::Resumption).then(Default::default),
            ahead: Ahead::default(),
            ks_ms: None,
            forged_response: None,
        }
    }

    /// Channels, base OTs, and all preprocessing. Nothing here depends on the TLS session.
    pub fn link(&mut self) -> Result<()> {
        if self.cfg.seal_links {
            let sid = self.party.sid;
            self.party.net.secure_links(&*self.identity, &self.roster, &sid, &mut self.party.prg)?;
        }
        Ok(())
    }

    /// Base OTs and the silent-OT setup with every other computing party; nothing outside a
    /// committee.
    pub fn setup_ot(&mut self) -> Result<()> {
        if self.is_outer() {
            return Ok(());
        }
        self.party.setup_ot()
    }

    pub fn preprocess(&mut self) -> Result<()> {
        if self.is_outer() {
            return Ok(());
        }
        let (abits, triples) = preprocessing_budget(&self.cfg);
        let batch = self.party.triple_batch;
        self.party.preprocess(triples, abits, batch)
    }

    /// The statement this seat signed, if any.
    #[must_use]
    pub fn signed_statement(&self) -> Option<&[u8]> {
        self.signed_statement.as_deref()
    }

    /// Whether this party is a seat outside the committee ([`Committee`]): it computes nothing.
    #[must_use]
    pub fn is_outer(&self) -> bool {
        self.cfg.outer(self.party.net.physical_id())
    }

    /// A committee seat hands every seat outside the committee `data` under `label`. Nobody waits
    /// on those seats, so a seat that has gone away does not stop this one.
    pub(crate) fn tell_outer(&mut self, label: &[u8], data: &[u8]) {
        if self.party.me() == 0 || self.is_outer() {
            return;
        }
        for j in self.cfg.outer_seats() {
            let mut m = label.to_vec();
            m.extend_from_slice(data);
            self.party.net.offer_physical(j, m);
        }
    }

    /// A seat outside the committee: the value every committee seat sent under `label`. They
    /// must all agree; one of them is honest and sends only what the computation output to it.
    pub(crate) fn hear_committee(&mut self, label: &[u8]) -> Result<Vec<u8>> {
        let mut agreed: Option<Vec<u8>> = None;
        for c in self.cfg.committee_seats() {
            let m = self.party.net.recv_physical(c)?;
            let data = m.strip_prefix(label).ok_or(MpcError::Malformed("committee message"))?;
            if agreed.as_deref().is_some_and(|a| a != data) {
                return Err(MpcError::Cheat { check: Check::PublicInput, peer: None });
            }
            agreed = Some(data.to_vec());
        }
        agreed.ok_or(MpcError::Protocol("a committee has a seat"))
    }

    /// One garbled stage under the configured [`Engine`].
    fn run_stage(&mut self, stage: &Stage, inputs: &[u8]) -> Result<crate::garble::StageResult> {
        match self.gtp.as_mut() {
            Some(g) => g.run_stage(&mut self.party, stage, inputs),
            None => self.party.run_stage(stage, inputs),
        }
    }

    /// This party's additive shares of `s` and `e`, sampled from `CBD_2` inside the sharing by
    /// one garbled stage ([`keygen_stage`]).
    fn exact_noise_shares(&mut self, rho: &[u8; 32]) -> Result<(Vec<Poly>, Vec<Poly>)> {
        let cfg = self.cfg;
        let k = cfg.params().k;
        let coeffs = 2 * k * 256;
        let me = self.party.me();
        let q = u32::from(mlkem::Q);
        let mut inputs = Vec::with_capacity(coeffs * 16);
        let mut masks = Vec::with_capacity(if me == 0 { 0 } else { coeffs });
        let mut bits = self.party.prg.bytes(coeffs.div_ceil(2));
        for c in 0..coeffs {
            inputs.extend((0..4).map(|j| (bits[c / 2] >> (4 * (c % 2) + j)) & 1));
            if me > 0 {
                let r = self.party.prg.below(u64::from(q)) as u16;
                inputs.extend((0..12).map(|j| ((r >> j) & 1) as u8));
                masks.push(r);
            }
        }
        bits.zeroize();
        let out = self.run_stage(&keygen_stage(&cfg, rho), &inputs)?;
        inputs.zeroize();
        let values: Vec<u16> = if me == 0 {
            let o = out.outputs[0].as_ref().ok_or(MpcError::Protocol("keygen output"))?;
            o.chunks(12).map(|c| c.iter().enumerate().fold(0u16, |a, (j, b)| a | (u16::from(*b & 1) << j))).collect()
        } else {
            masks.iter().map(|r| ((2 * q - u32::from(*r) - if me == 1 { 2 } else { 0 }) % q) as u16).collect()
        };
        masks.zeroize();
        let mut polys: Vec<Poly> = values.chunks(256).map(|c| c.try_into().expect("256 coefficients")).collect();
        let e = polys.split_off(k);
        Ok((polys, e))
    }

    /// Distributed key generation; returns the client `key_share`: a joint coin for `rho`, the
    /// noise stage, then commit-and-reveal of the public shares.
    pub fn keygen(&mut self) -> Result<Vec<u8>> {
        if self.resumption.is_some() {
            return crate::resumption::keygen(self);
        }
        if self.key_generated {
            return Err(MpcError::Protocol("the client key share was already generated"));
        }
        if self.is_outer() {
            // The joint share as the computing parties formed it; one committee seat is honest.
            let share = self.hear_committee(b"client-share")?;
            self.key_generated = true;
            self.client_share = share.clone();
            return Ok(share);
        }
        if self.cfg.key_exchange == KeyExchange::SplitHybrid {
            return self.split_keygen();
        }
        let params = self.cfg.params();
        let hybrid = self.cfg.group.has_x25519();
        let rho = self.party.coin()?;
        let (secret, t_share) = match self.cfg.keygen {
            Keygen::SplitCbd1 => mlkem::keygen_share_eta(&params, &rho, 1, &mut self.party.prg),
            Keygen::Exact => {
                let (s, e) = self.exact_noise_shares(&rho)?;
                mlkem::keygen_from_shares(&params, &rho, s, e)
            }
        };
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
        self.key = Some(EphemeralKeyShare { mlkem: Some(secret), x25519: scalar, kem: None });
        self.key_generated = true;
        self.client_share = share.clone();
        self.tell_outer(b"client-share", &share);
        Ok(share)
    }

    /// Everything about the handshake that does not depend on the server, done before the
    /// `ClientHello` is sent: the handshake stage depends only on `H(ek)` once the transcript
    /// hashes are inputs. The asymmetric engine garbles it, and the application-key stage that
    /// carries its master secret, now ([`crate::gtp::Gtp::pregarble`]), so that between the
    /// `ServerHello` and the opened handshake secrets only input labels cross the network. The
    /// authenticated engine builds the handshake stage now.
    pub fn garble_ahead(&mut self) -> Result<()> {
        if self.resumption.is_some() {
            return crate::resumption::garble_ahead(self);
        }
        if self.is_outer() {
            return Ok(());
        }
        if !self.key_generated || self.key.is_none() {
            return Err(MpcError::Protocol("garble ahead after key generation and before the handshake"));
        }
        if self.ahead.handshake.is_some() || self.ahead.handshake_id.is_some() {
            return Err(MpcError::Protocol("the handshake stage was already prepared"));
        }
        let cfg = self.cfg;
        if crate::kschedule::applies(&cfg) {
            // The authenticated engine builds the key-schedule stages as it runs them.
            if let Some(g) = self.gtp.as_mut() {
                use crate::kschedule as ks;
                let h1 = ks::h1_stage(&cfg, &self.ek_hash);
                let k1 = g.pregarble(&mut self.party, &h1)?;
                let h2 = ks::h2_stage(&cfg, &k1);
                let k2 = g.pregarble(&mut self.party, &h2)?;
                let ms = ks::ms_stage(&cfg, &k2);
                let k3 = g.pregarble(&mut self.party, &ms)?;
                let a1 = ks::a1_stage(&cfg, &k3);
                let k4 = g.pregarble(&mut self.party, &a1)?;
                let a2 = ks::a2_stage(&cfg, &k4[256..]);
                g.pregarble(&mut self.party, &a2)?;
                self.ahead.ks_ids = Some([h1.id, h2.id, ms.id, a1.id, a2.id]);
                return self.garbling_acknowledged();
            }
            return Ok(());
        }
        let stage = handshake_stage(&cfg, &self.ek_hash);
        match self.gtp.as_mut() {
            Some(g) => {
                let kept = g.pregarble(&mut self.party, &stage)?;
                self.ahead.handshake_id = Some(stage.id);
                drop(stage);
                let master = kept[16 * cfg.suite.hash().out_len()..].to_vec();
                let app = application_stage(&cfg, &master);
                g.pregarble(&mut self.party, &app)?;
                self.ahead.application_id = Some(app.id);
                self.garbling_acknowledged()?;
            }
            None => {
                if self.party.n() >= 3 {
                    self.ahead.garbled = Some(self.party.ywz_garble(&stage)?);
                }
                self.ahead.handshake = Some(stage);
            }
        }
        Ok(())
    }

    /// The notary acknowledges the tables it stored, and the prover waits for that before it sends
    /// the ClientHello: otherwise, on a slow uplink, the tables are still queued in the network
    /// when the ServerHello arrives and the handshake's input labels wait behind them (measured:
    /// 19.9 MB at 20 Mbit/s put 7.9 s between the ServerHello and the client Finished, and the
    /// server dropped the connection).
    fn garbling_acknowledged(&mut self) -> Result<()> {
        if self.party.me() == 0 {
            if !self.party.net.recv(1)?.is_empty() {
                return Err(MpcError::Malformed("garbling acknowledgement"));
            }
        } else {
            self.party.net.send(0, Vec::new())?;
        }
        Ok(())
    }

    /// Stage `idx` of [`crate::kschedule`]: its garbled copy if the asymmetric engine garbled it
    /// ahead, else built now by `build` and run.
    fn ks_run(&mut self, idx: usize, build: impl FnOnce(&Config) -> Stage, inputs: &[u8]) -> Result<crate::garble::StageResult> {
        match (self.ahead.ks_ids.map(|ids| ids[idx]), self.gtp.as_mut()) {
            (Some(id), Some(g)) => g.run_pregarbled(&mut self.party, &id, inputs),
            _ => {
                let stage = build(&self.cfg);
                self.run_stage(&stage, inputs)
            }
        }
    }

    /// [`Self::handshake`] under [`crate::kschedule`]: H1 opens `IV1(HS)`, every party computes the
    /// inner digests, H2 opens `IV1(D)`, and Ms opens `CHTS ‖ SHTS` and `IV1(MS)`. `inputs` are this
    /// party's handshake-stage inputs; a seat's transcript hash at their end is dropped (H1 takes
    /// none: the hash enters H2 through the digests).
    fn ks_handshake(&mut self, mut inputs: Vec<u8>, hello_hash: Vec<u8>, transcript: Vec<u8>) -> Result<HandshakeSecrets> {
        use crate::kschedule as ks;
        let (cfg, me) = (self.cfg, self.party.me());
        let n = cfg.computing();
        if me != 0 {
            inputs.truncate(inputs.len() - 8 * hello_hash.len());
        }
        let ek_hash = self.ek_hash;
        let o1 = self.ks_run(0, |c| ks::h1_stage(c, &ek_hash), &inputs);
        inputs.zeroize();
        let o1 = o1?;
        let iv1_hs = ks::state_from_bits(o1.outputs[0].as_ref().expect("public output"));
        let o2 = self.ks_run(1, |c| ks::h2_stage(c, &o1.kept), &transcript_bits(me, &ks::h2_digests(&iv1_hs, &hello_hash)))?;
        check_agree(&o2, 1, n)?;
        let iv1_d = ks::state_from_bits(o2.outputs[0].as_ref().expect("public output"));
        // CHTS and SHTS open before the server flight is held: every party verifies the flight's
        // CertificateVerify itself (`crate::notarize` states the argument).
        let o3 = self.ks_run(2, |c| ks::ms_stage(c, &o2.kept), &transcript_bits(me, &ks::ms_digest(&iv1_d)))?;
        check_agree(&o3, 2, n)?;
        self.ks_ms = Some((ks::state_from_bits(o3.outputs[1].as_ref().expect("public output")), o3.kept.clone()));
        let bytes = from_bits(o3.outputs[0].as_ref().expect("public output"));
        self.tell_outer(b"handshake-secrets", &bytes);
        let (chts, shts) = bytes.split_at(32);
        let secrets = HandshakeSecrets { client: chts.to_vec(), server: shts.to_vec() };
        self.handshake_secrets = Some(secrets.clone());
        self.hello_hash = Some(hello_hash);
        self.hellos = Some(transcript);
        Ok(secrets)
    }

    /// [`Self::application_keys`] under [`crate::kschedule`]: A1 releases `SATS_0` as the
    /// application stage does and opens `IV1(CATS_0)`; A2 gives the client write key and IV.
    fn ks_application_keys(&mut self, handshake_hash: &[u8]) -> Result<[u8; 32]> {
        use crate::kschedule as ks;
        let cfg = self.cfg;
        let (me, n, seats, t) = (self.party.me(), cfg.computing(), cfg.mode.seats(), cfg.mode.threshold());
        let (iv1_ms, iv2_ms) = self.ks_ms.take().ok_or(MpcError::Protocol("handshake secrets first"))?;
        let mine = self.party.prg.bytes(if me == 0 { 32 } else { (t - 1 + cfg.outer_seats().len()) * 32 });
        let mut inputs = transcript_bits(me, &ks::a1_digests(&iv1_ms, handshake_hash));
        inputs.extend(to_bits(&mine));
        let o4 = self.ks_run(3, |c| ks::a1_stage(c, &iv2_ms), &inputs);
        inputs.zeroize();
        let o4 = o4?;
        check_agree(&o4, seats + 2, n)?;
        let iv1_c = ks::state_from_bits(o4.outputs[seats + 1].as_ref().expect("public output"));
        let o5 = self.ks_run(4, |c| ks::a2_stage(c, &o4.kept[256..]), &transcript_bits(me, &ks::a2_digests(&iv1_c)))?;
        check_agree(&o5, 0, n)?;
        let mut keys = o4.kept[..256].to_vec();
        keys.extend_from_slice(&o5.kept);
        self.finish_application(&o4, mine, keys)
    }

    /// The log a seat checks what the prover relays against: its own, if it forwards the
    /// connection. The seat named [`Config::wire_seat`] must have one.
    fn wire_log(&self) -> Result<Option<Arc<crate::relay::WireLog>>> {
        let me = self.party.me();
        if me != 0 && self.cfg.wire_seat == Some(me) && self.wire_log.is_none() {
            return Err(MpcError::Protocol("the seat holding the server connection has no wire log"));
        }
        Ok(self.wire_log.clone().filter(|_| me != 0))
    }

    /// The prover hands `data` to every seat; returns this party's copy. Then every party
    /// sends every seat a digest of its copy, and each seat compares them all: a prover that
    /// showed two parties different bytes is caught here, before anything depends on them. One
    /// flight for the prover, two rounds for the seats.
    pub(crate) fn relay(&mut self, tag: &'static [u8], data: Option<&[u8]>) -> Result<Vec<u8>> {
        let cfg = self.cfg;
        let (me, n) = (self.party.net.physical_id(), self.party.net.physical_parties());
        let mine = if me == 0 {
            let data = data.ok_or(MpcError::Protocol("the prover relays data it holds"))?.to_vec();
            let last = n - 1;
            for p in 1..n {
                let mut copy = data.clone();
                if self.party.fault == Fault::RelayTamper && p == last && !copy.is_empty() {
                    let i = copy.len() / 2;
                    copy[i] ^= 1;
                }
                if self.party.fault == Fault::ForgeResponse && tag == b"response" && p == last {
                    copy = forged(&copy);
                    self.forged_response = unframe_records(&copy).map(|r| response_commitment(&r));
                }
                if cfg.outer(p) {
                    self.party.net.offer_physical(p, copy);
                } else {
                    self.party.net.send_physical(p, copy)?;
                }
            }
            data
        } else {
            self.party.net.recv_physical(0)?
        };
        if let Some(log) = self.wire_log()? {
            log.check_relayed(tag, &mine)?;
        }
        let digest = sha3_256_parts(&[b"pqtlsn/relay/", tag, &self.party.sid, &(mine.len() as u64).to_le_bytes(), &mine]);
        // Only the seats act on what they were shown, so only the seats compare: every computing
        // party sends its digest to every seat, and the prover waits for none. A prover that
        // equivocates is still caught by every seat before anything depends on the bytes, and the
        // prover saves a round trip per relay (between the server Finished and the client Finished
        // in particular). A seat outside the committee sends no digest (nobody waits on it) and
        // compares every computing party's, the honest committee seat's among them.
        if !cfg.outer(me) {
            for p in (1..n).filter(|p| *p != me) {
                let lie = tag == b"response" && p == n - 1 && matches!(self.party.fault, Fault::ForgeResponse | Fault::Collude);
                let d = if lie {
                    let f = forged(&mine);
                    sha3_256_parts(&[b"pqtlsn/relay/", tag, &self.party.sid, &(f.len() as u64).to_le_bytes(), &f]).to_vec()
                } else {
                    digest.to_vec()
                };
                if cfg.outer(p) {
                    self.party.net.offer_physical(p, d);
                } else {
                    self.party.net.send_physical(p, d)?;
                }
            }
        }
        if me != 0 {
            for p in cfg.computing_parties().into_iter().filter(|p| *p != me) {
                if self.party.net.recv_physical(p)? != digest {
                    return Err(MpcError::Cheat { check: Check::Broadcast, peer: Some(p) });
                }
            }
        }
        Ok(mine)
    }

    /// The handshake stage inputs under the shared key exchange: this party's share of the
    /// decapsulation (`DecLin`, rounded locally), its share of the X25519 u-coordinate for the
    /// hybrid group (ECtF), and the transcript hash (seats). Consumes the key share.
    fn shared_inputs(&mut self, key: EphemeralKeyShare, server_share: &[u8], hello_hash: &[u8]) -> Result<Vec<u8>> {
        let cfg = self.cfg;
        let ct_len = cfg.params().ct_len();
        let me = self.party.me();
        let mut dec = key.decapsulate(&server_share[..ct_len], me == 0)?;
        let mut inputs: Vec<u8> = Vec::with_capacity(256 * 12 + 255);
        // Each party rounds its own share locally (see `gadgets::mlkem_decode_rounded`).
        let width = gadgets::decode_rounding_bits(cfg.computing());
        for c in dec.w.iter() {
            let (v, bits) = match width {
                Some(k) => (gadgets::round_share(k, *c), k),
                None => (*c, 12),
            };
            inputs.extend((0..bits).map(|k| ((v >> k) & 1) as u8));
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
        inputs.extend(transcript_bits(me, hello_hash));
        Ok(inputs)
    }

    /// Hello binding, decapsulation and the handshake key schedule; opens CHTS and SHTS. The key
    /// share is consumed first, so any failure below leaves nothing that could decapsulate again.
    pub fn handshake(&mut self, hellos: Option<(&[u8], &[u8])>) -> Result<HandshakeSecrets> {
        if self.resumption.is_some() {
            return crate::resumption::handshake(self, hellos);
        }
        if !self.key_generated {
            return Err(MpcError::Protocol("generate the client key share first"));
        }
        // The one decapsulation this key share will ever perform (a seat outside the committee has
        // none).
        let key = if self.is_outer() { None } else { Some(self.key.take().ok_or(MpcError::KeyShareConsumed)?) };
        let cfg = self.cfg;
        let joined = hellos.map(|(ch, sh)| {
            let mut v = (ch.len() as u32).to_be_bytes().to_vec();
            v.extend_from_slice(ch);
            v.extend_from_slice(sh);
            v
        });
        let got = self.relay(b"hellos", joined.as_deref())?;
        if got.len() < 4 || got.len() - 4 < u32::from_be_bytes(got[..4].try_into().unwrap()) as usize {
            return Err(MpcError::Malformed("relayed hellos"));
        }
        let ch_len = u32::from_be_bytes(got[..4].try_into().unwrap()) as usize;
        let (ch, sh) = got[4..].split_at(ch_len);
        let binding = if self.party.fault == Fault::SkipChecks {
            None
        } else {
            Some(
                check_hellos(ch, sh, cfg.group, &self.client_share, &self.policy.server_name, &[cfg.suite])
                    .map_err(|_| MpcError::Cheat { check: Check::Transcript, peer: Some(0) })?,
            )
        };
        let (server_share, transcript) = match binding {
            Some(b) => (b.server_share, b.transcript),
            None => {
                // A prover that skips its own checks still has to use the bytes' share.
                let parsed = pqtlsn_tls::wire::parse_handshake_message(sh, pqtlsn_tls::wire::HS_SERVER_HELLO)
                    .and_then(pqtlsn_tls::wire::parse_server_hello_body)
                    .map_err(|_| MpcError::Malformed("ServerHello"))?;
                let mut t = ch.to_vec();
                t.extend_from_slice(sh);
                (parsed.key_exchange, t)
            }
        };
        if server_share.len() != cfg.group.server_share_len() {
            return Err(MpcError::Malformed("server key share length"));
        }
        let hello_hash = cfg.suite.hash().hash(&transcript);
        let hl = cfg.suite.hash().out_len();
        let Some(key) = key else {
            // Outside the committee: CHTS || SHTS as every committee seat opened them.
            let bytes = self.hear_committee(b"handshake-secrets")?;
            if bytes.len() != 2 * hl {
                return Err(MpcError::Malformed("handshake secrets"));
            }
            let (chts, shts) = bytes.split_at(hl);
            let secrets = HandshakeSecrets { client: chts.to_vec(), server: shts.to_vec() };
            self.handshake_secrets = Some(secrets.clone());
            self.hello_hash = Some(hello_hash);
            self.hellos = Some(transcript);
            return Ok(secrets);
        };
        let mut inputs = if cfg.key_exchange == KeyExchange::SplitHybrid {
            self.split_inputs(key, &server_share, &hello_hash)?
        } else {
            self.shared_inputs(key, &server_share, &hello_hash)?
        };
        if crate::kschedule::applies(&cfg) {
            return self.ks_handshake(inputs, hello_hash, transcript);
        }
        let out = match (self.ahead.handshake_id.take(), self.gtp.as_mut()) {
            (Some(id), Some(g)) => g.run_pregarbled(&mut self.party, &id, &inputs),
            _ => {
                let stage = self.ahead.handshake.take().unwrap_or_else(|| handshake_stage(&cfg, &self.ek_hash));
                match self.ahead.garbled.take() {
                    Some(g) => self.party.ywz_evaluate(&stage, g, &inputs),
                    None => self.run_stage(&stage, &inputs),
                }
            }
        };
        inputs.zeroize();
        let out = out?;
        check_agree(&out, 0, cfg.computing())?;
        let (secrets, master) = out.kept.split_at(16 * hl);
        self.master = Some(master.to_vec());
        // CHTS and SHTS open before the server flight is held: every party verifies the
        // flight's CertificateVerify itself (`crate::notarize` states the argument).
        let opened = self.run_stage(&open_stage(&cfg, "handshake-secrets", secrets, &hello_hash), &[])?;
        let bytes = from_bits(opened.outputs[0].as_ref().expect("public output"));
        self.tell_outer(b"handshake-secrets", &bytes);
        let (chts, shts) = bytes.split_at(hl);
        let secrets = HandshakeSecrets { client: chts.to_vec(), server: shts.to_vec() };
        self.handshake_secrets = Some(secrets.clone());
        self.hello_hash = Some(hello_hash);
        self.hellos = Some(transcript);
        Ok(secrets)
    }

    /// The encrypted server flight through the server `Finished`, relayed to every party, and
    /// verified by every party with the opened SHTS.
    pub fn server_flight(&mut self, records: Option<&[Vec<u8>]>) -> Result<FlightOutcome> {
        if self.resumption.is_some() {
            return crate::resumption::server_flight(self, records);
        }
        let cfg = self.cfg;
        let shts = self.handshake_secrets.as_ref().map(|s| s.server.clone()).ok_or(MpcError::Protocol("handshake first"))?;
        if self.handshake_hash.is_some() {
            return Err(MpcError::Protocol("the server flight was already verified"));
        }
        let transcript = self.hellos.clone().ok_or(MpcError::Protocol("handshake first"))?;
        let flight = self.relay(b"server-flight", records.map(frame_records).as_deref())?;
        let recs = unframe_records(&flight).ok_or(MpcError::Malformed("relayed flight"))?;
        let verified =
            verify_flight(&self.policy, cfg.suite, &shts, transcript, &recs).map_err(|_| MpcError::Refused("the server flight does not verify"))?;
        let digest = cert_chain_digest(&verified.certificate_chain);
        let handshake_hash = cfg.suite.hash().hash(&verified.transcript);
        self.handshake_hash = Some(handshake_hash.clone());
        self.server_cert_digest = Some(digest);
        self.server_chain = Some(verified.certificate_chain.clone());
        Ok(FlightOutcome {
            hello_hash: self.hello_hash.clone().expect("set with the secrets"),
            handshake_hash,
            transcript: verified.transcript,
            server_cert_digest: digest,
            certificate_chain: verified.certificate_chain,
        })
    }

    /// Hold the server's encrypted application records and commit to them.
    pub fn response(&mut self, records: Option<&[Vec<u8>]>) -> Result<[u8; 32]> {
        if self.client_keys.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        if self.resp_commit.is_some() {
            return Err(MpcError::Protocol("the response is already committed"));
        }
        let got = self.relay(b"response", records.map(frame_records).as_deref())?;
        // Each record is a protected record, so its position is its sequence number under SATS_0.
        let recs = unframe_records(&got).ok_or(MpcError::Malformed("relayed response"))?;
        if recs.iter().any(|r| r.len() < 5 || r[0] != pqtlsn_tls::wire::CONTENT_APPLICATION_DATA) {
            return Err(MpcError::Malformed("a response record is not a protected record"));
        }
        // A relaying seat: what went up after the client Finished is exactly the agreed request.
        if let Some(log) = self.wire_log()? {
            log.check_request(&self.request_records)?;
        }
        let c = response_commitment(&recs);
        self.resp_commit = Some(c);
        // The response is fixed: CATS_1 can no longer change what the server answered.
        self.hand_over_client_update()?;
        Ok(c)
    }

    /// Application traffic keys, and the seats' commitments to their shares of `SATS_0 xor pad`.
    pub fn application_keys(&mut self) -> Result<[u8; 32]> {
        if self.resumption.is_some() {
            return crate::resumption::application_keys(self);
        }
        let cfg = self.cfg;
        let hl = cfg.suite.hash().out_len();
        let handshake_hash = self.handshake_hash.clone().ok_or(MpcError::Protocol("verify the server flight first"))?;
        if self.is_outer() {
            return self.outer_application();
        }
        if crate::kschedule::applies(&cfg) {
            return self.ks_application_keys(&handshake_hash);
        }
        let master = self.master.take().ok_or(MpcError::Protocol("handshake secrets first"))?;
        let (me, seats, t) = (self.party.me(), cfg.mode.seats(), cfg.mode.threshold());
        // A seat: its Shamir coefficients, then one pad piece per seat outside the committee.
        let mine = self.party.prg.bytes(if me == 0 { hl } else { (t - 1 + cfg.outer_seats().len()) * hl });
        let mut inputs = transcript_bits(me, &handshake_hash);
        inputs.extend(to_bits(&mine));
        let out = match (self.ahead.application_id.take(), self.gtp.as_mut()) {
            (Some(id), Some(g)) => g.run_pregarbled(&mut self.party, &id, &inputs),
            _ => self.run_stage(&application_stage(&cfg, &master), &inputs),
        };
        inputs.zeroize();
        let out = out?;
        check_agree(&out, seats + 1, cfg.computing())?;
        let kept = out.kept.clone();
        self.finish_application(&out, mine, kept)
    }

    /// After an application stage (whatever engine built it): the commitment to `SATS_0` from
    /// output `seats`, the client keys kept, and the seats' commitments to their shares of
    /// `SATS_0 xor pad` (output `seat - 1`), broadcast and collected. `mine` is the prover's pad, or
    /// a seat's own coefficients (wiped).
    pub(crate) fn finish_application(&mut self, out: &crate::garble::StageResult, mut mine: Vec<u8>, client_keys: Vec<Handle>) -> Result<[u8; 32]> {
        let cfg = self.cfg;
        let (me, seats, hl) = (self.party.me(), cfg.mode.seats(), cfg.suite.hash().out_len());
        // Seats are named by their seat index (`1..=N`) in commitments, whatever their index in the
        // computation.
        let my_seat = self.party.net.physical_id();
        let sats_commitment: [u8; 32] = from_bits(out.outputs[seats].as_ref().expect("public output")).try_into().expect("256 bits");
        self.sats_commitment = Some(sats_commitment);
        self.client_keys = Some(client_keys);
        let sid = self.party.sid;
        let mut pieces = if me == 0 { Vec::new() } else { mine.split_off(mine.len().min((cfg.mode.threshold() - 1) * hl)) };
        if me == 0 {
            self.sats_pad = Some(core::mem::take(&mut mine));
            self.party.net.broadcast(&[])?;
        } else {
            mine.zeroize();
            let mut share = from_bits(out.outputs[my_seat - 1].as_ref().expect("own share"));
            if self.party.fault == Fault::WrongShareCommitted {
                share[0] ^= 1;
            }
            let salt = self.party.prg.seed();
            self.party.net.broadcast(&commitment(b"sats-share", &sid, my_seat, &share, &salt))?;
            self.sats_share = Some((share, salt));
        }
        let got = self.party.net.recv_broadcasts()?;
        let mut coms = Vec::with_capacity(seats);
        let mut masked = Vec::new();
        for seat in 1..=seats {
            if seat == my_seat {
                let (share, salt) = self.sats_share.as_ref().expect("just set");
                coms.push(commitment(b"sats-share", &sid, my_seat, share, salt));
            } else if let Some(i) = cfg.view_index(seat) {
                coms.push(<[u8; 32]>::try_from(got[i].as_slice()).map_err(|_| MpcError::Malformed("share commitment"))?);
            } else {
                let v = from_bits(out.outputs[seat - 1].as_ref().expect("public output"));
                coms.push(crate::quorum::outer_share_commitment(&sid, seat, &v));
                masked.extend_from_slice(&v);
            }
        }
        self.party.net.check_broadcasts()?;
        // Every seat outside the committee gets the values it will sign over (it takes them only if
        // every committee seat sent the same) and, from this seat alone, its piece of the mask.
        if me != 0 && !masked.is_empty() {
            let mut public = sats_commitment.to_vec();
            coms.iter().for_each(|c| public.extend_from_slice(c));
            public.extend_from_slice(&masked);
            self.tell_outer(b"application", &public);
            for (k, j) in cfg.outer_seats().into_iter().enumerate() {
                let mut m = b"piece".to_vec();
                m.extend_from_slice(&pieces[k * hl..(k + 1) * hl]);
                self.party.net.offer_physical(j, m);
            }
        }
        pieces.zeroize();
        self.share_commitments = Some(coms);
        Ok(sats_commitment)
    }

    /// The application keys at a seat outside the committee: the `SATS_0` commitment, every seat's
    /// share commitment and the masked shares as every committee seat sent them, and this seat's
    /// share unmasked with one piece from each committee seat. It holds no client key.
    fn outer_application(&mut self) -> Result<[u8; 32]> {
        let cfg = self.cfg;
        let (seats, hl, my_seat) = (cfg.mode.seats(), cfg.suite.hash().out_len(), self.party.net.physical_id());
        let outer = cfg.outer_seats();
        let public = self.hear_committee(b"application")?;
        if public.len() != 32 + 32 * seats + hl * outer.len() {
            return Err(MpcError::Malformed("application values"));
        }
        let sats_commitment: [u8; 32] = public[..32].try_into().expect("32 bytes");
        let coms: Vec<[u8; 32]> = public[32..32 + 32 * seats].chunks_exact(32).map(|c| c.try_into().expect("32 bytes")).collect();
        let k = outer.iter().position(|j| *j == my_seat).ok_or(MpcError::Protocol("not a seat outside the committee"))?;
        let v = &public[32 + 32 * seats + k * hl..][..hl];
        if coms[my_seat - 1] != crate::quorum::outer_share_commitment(&self.party.sid, my_seat, v) {
            return Err(MpcError::Cheat { check: Check::PublicInput, peer: None });
        }
        let mut share = v.to_vec();
        for c in cfg.committee_seats() {
            let m = self.party.net.recv_physical(c)?;
            let piece = m.strip_prefix(b"piece").filter(|p| p.len() == hl).ok_or(MpcError::Malformed("share piece"))?;
            share.iter_mut().zip(piece).for_each(|(s, r)| *s ^= r);
        }
        if self.party.fault == Fault::WrongShareCommitted {
            share[0] ^= 1;
        }
        self.sats_commitment = Some(sats_commitment);
        self.share_commitments = Some(coms);
        self.client_keys = Some(Vec::new());
        self.sats_share = Some((share, [0; 32]));
        Ok(sats_commitment)
    }

    /// The records of the one request of this session, in order.
    ///
    /// Every party checks the template it holds (zeros in the private bytes) against the request
    /// grammar, which fixes each private byte's class; the circuit enforces the class. Under
    /// [`RequestSplit::Joint`] the whole request is one record made by the computation. Under a key
    /// update ([`crate::keyupdate`]): the computation's record of the bytes through
    /// [`keyupdate::split_point`] (computed by every party from the checked template), the
    /// computation's `KeyUpdate` record, then the rest sealed by the seats under `CATS_1`, which
    /// only they hold; seat 1 hands those records to the prover and every party compares digests.
    /// Nothing follows: a second call is refused.
    pub fn encrypt_request(&mut self, plaintext: &[u8], private: &[Range<usize>]) -> Result<Vec<Vec<u8>>> {
        let cfg = self.cfg;
        let keys = self.client_keys.clone().ok_or(MpcError::Protocol("application keys first"))?;
        // One request per session: a second record would be a second, pipelined request.
        if self.seq != 0 || self.request_template.is_some() {
            return Err(MpcError::Refused("one request per session"));
        }
        let template = pqtlsn_tls::request::redact(plaintext, private);
        let checked = pqtlsn_tls::request::check_request(&template, private, &self.policy.server_name)
            .map_err(|_| MpcError::Refused("the request template is outside the request grammar"))?;
        let template_digest = pqtlsn_tls::request::template_digest(&pqtlsn_tls::request::encode_template(&template, private));
        if self.is_outer() {
            // The records as every committee seat made them, against the template checked above.
            let records = unframe_records(&self.hear_committee(b"request")?).ok_or(MpcError::Malformed("request records"))?;
            for r in &records {
                self.request_commit = extend_request_commitment(&self.request_commit, r);
            }
            self.seq = records.len() as u64;
            self.request_template = Some(template_digest);
            self.request_records = records.clone();
            return Ok(records);
        }
        let hl = cfg.suite.hash().out_len();
        let (cats, key_iv) = keys.split_at(8 * hl);
        let split = match cfg.request_split {
            RequestSplit::Joint => plaintext.len(),
            RequestSplit::KeyUpdate { .. } => keyupdate::split_point(&template, private),
        };
        // A split with nothing after it is the joint encryption.
        let ask = match cfg.request_split {
            RequestSplit::KeyUpdate { ask_server } if split < plaintext.len() => Some(ask_server),
            _ => None,
        };
        let mut records = Vec::new();
        if split > 0 {
            // Seats never see the private bytes: their copy of the plaintext has them zeroed, and
            // the circuit takes them from the prover's inputs.
            let mut inner = plaintext[..split].to_vec();
            inner.push(pqtlsn_tls::wire::CONTENT_APPLICATION_DATA);
            let mut classes = checked.classes[..split].to_vec();
            classes.push(ByteClass::Public);
            records.push(self.mpc_record(key_iv, &inner, &classes)?);
        }
        if let Some(ask_server) = ask {
            let inner = keyupdate::key_update_inner(ask_server);
            records.push(self.mpc_record(key_iv, &inner, &vec![ByteClass::Public; inner.len()])?);
            let out = self.run_stage(&keyupdate::key_update_stage(&cfg, cats), &[])?;
            let me = self.party.me();
            // After the split every byte is public, so the template is the plaintext there.
            let tail = &template[split..];
            let tail_records = if me == 0 {
                unframe_records(&self.party.net.recv(1)?).ok_or(MpcError::Malformed("tail records"))?
            } else {
                let cats1 = from_bits(out.outputs[me - 1].as_ref().ok_or(MpcError::Protocol("CATS_1 output"))?);
                let recs = keyupdate::seal_tail(cfg.suite, &cats1, tail)?;
                if me == 1 {
                    let mut sent = recs.clone();
                    if self.party.fault == Fault::TailTamper {
                        sent[0][7] ^= 1;
                    }
                    self.party.net.send(0, frame_records(&sent))?;
                }
                if self.party.fault == Fault::ForgeTail {
                    // Another tail of the same length: the last byte before the body's end changed.
                    let mut other = tail.to_vec();
                    let i = other.len().saturating_sub(3);
                    other[i] ^= 1;
                    let forged = keyupdate::seal_tail(cfg.suite, &cats1, &other)?;
                    if let Some(log) = &self.wire_log {
                        log.substitute(&recs, &forged);
                    }
                }
                self.client_update = Some(cats1);
                recs
            };
            let digest = keyupdate::tail_digest(&self.party.sid, &tail_records);
            self.party.net.send_all(&digest)?;
            let got = self.party.net.recv_all()?;
            for p in self.party.net.peers() {
                if got[p] != digest {
                    return Err(MpcError::Cheat { check: Check::Broadcast, peer: Some(p) });
                }
            }
            for r in &tail_records {
                self.request_commit = extend_request_commitment(&self.request_commit, r);
            }
            if me == 0 {
                self.tail = Some((tail_records.clone(), tail.to_vec()));
            }
            records.extend(tail_records);
        }
        self.request_template = Some(template_digest);
        self.request_records = records.clone();
        self.tell_outer(b"request", &frame_records(&records));
        Ok(records)
    }

    /// One record made by the computation under the client write key: ChaCha20 in a garbled
    /// stage, Poly1305 on additive shares of the powers of `r`, the tag in a garbled stage.
    /// `inner` is the TLS inner plaintext as this party holds it (zeros in private bytes at a
    /// seat).
    fn mpc_record(&mut self, key_iv: &[Handle], inner: &[u8], classes: &[ByteClass]) -> Result<Vec<u8>> {
        if crate::aesgcm::key_bits(self.cfg.suite).is_some() {
            return self.mpc_record_aes_gcm(key_iv, inner, classes);
        }
        let cfg = self.cfg;
        let me = self.party.me();
        let stage = request_stage(&cfg, key_iv, self.seq, inner, classes);
        let my_r = if me == 0 { None } else { Some(Fe1305::random(&mut self.party.prg)) };
        let inputs: Vec<u8> = match &my_r {
            None => inner.iter().zip(classes).filter(|(_, c)| c.is_private()).flat_map(|(b, _)| to_bits(&[*b])).collect(),
            Some(a) => fe1305_bits(a),
        };
        let out = self.run_stage(&stage, &inputs)?;
        if classes.contains(&ByteClass::Printable) && out.outputs[2].as_deref() != Some(&[1]) {
            return Err(MpcError::Refused("a private request byte is outside its byte class"));
        }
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
        let tag_out = self.run_stage(&tag_stage(&cfg, &out.kept, self.seq, &ct), &fe1305_bits(&acc))?;
        let tag = from_bits(tag_out.outputs[0].as_ref().expect("public tag"));
        let mut record = aad.to_vec();
        record.extend_from_slice(&ct);
        record.extend_from_slice(&tag);
        self.seq += 1;
        self.request_commit = extend_request_commitment(&self.request_commit, &record);
        Ok(record)
    }

    /// One AES-GCM record ([`crate::aesgcm`]): the CTR stage opens the ciphertext and keeps
    /// `H || E_K(J0)`; the tag stage computes GHASH over the now public blocks. No input but the
    /// prover's private bytes, and no multiplication outside a garbled stage.
    fn mpc_record_aes_gcm(&mut self, key_iv: &[Handle], inner: &[u8], classes: &[ByteClass]) -> Result<Vec<u8>> {
        let cfg = self.cfg;
        let stage = crate::aesgcm::request_stage(&cfg, key_iv, self.seq, inner, classes);
        let inputs: Vec<u8> = if self.party.me() == 0 {
            inner.iter().zip(classes).filter(|(_, c)| c.is_private()).flat_map(|(b, _)| to_bits(&[*b])).collect()
        } else {
            Vec::new()
        };
        let out = self.run_stage(&stage, &inputs)?;
        if classes.contains(&ByteClass::Printable) && out.outputs[1].as_deref() != Some(&[1]) {
            return Err(MpcError::Refused("a private request byte is outside its byte class"));
        }
        let ct = from_bits(out.outputs[0].as_ref().expect("public ciphertext"));
        let aad = tls13::record_aad(ct.len() + 16);
        let tag_out = self.run_stage(&crate::aesgcm::tag_stage(&cfg, &out.kept, self.seq, &aad, &ct), &[])?;
        let tag = from_bits(tag_out.outputs[0].as_ref().expect("public tag"));
        let mut record = aad.to_vec();
        record.extend_from_slice(&ct);
        record.extend_from_slice(&tag);
        self.seq += 1;
        self.request_commit = extend_request_commitment(&self.request_commit, &record);
        Ok(record)
    }

    /// The seats hand `CATS_1` to the prover once the response is committed; the prover checks
    /// that its tail records open under it to the bytes it asked for.
    fn hand_over_client_update(&mut self) -> Result<()> {
        if self.party.me() != 0 {
            if let Some(mut c) = self.client_update.clone() {
                if self.party.fault == Fault::WrongClientUpdate {
                    c[0] ^= 1;
                }
                self.party.net.send(0, c)?;
            }
            return Ok(());
        }
        let Some((records, plain)) = self.tail.take() else { return Ok(()) };
        let mut agreed: Option<Vec<u8>> = None;
        for seat in 1..self.party.n() {
            let c = self.party.net.recv(seat)?;
            if keyupdate::open_tail(self.cfg.suite, &c, &records).as_deref() != Some(plain.as_slice()) {
                return Err(MpcError::Cheat { check: Check::PublicInput, peer: Some(seat) });
            }
            if agreed.as_ref().is_some_and(|a| *a != c) {
                return Err(MpcError::Cheat { check: Check::PublicInput, peer: Some(seat) });
            }
            agreed = Some(c);
        }
        self.client_update = agreed;
        Ok(())
    }

    /// [`keyupdate::client_update_commitment`] of `CATS_1`, all zero without a key update (or, at
    /// the prover, before the response is committed).
    #[must_use]
    pub fn client_update_commitment(&self) -> [u8; 32] {
        self.client_update.as_deref().map(keyupdate::client_update_commitment).unwrap_or_default()
    }
}

/// The relayed bytes with the last one flipped ([`Fault::ForgeResponse`], [`Fault::Collude`]).
fn forged(data: &[u8]) -> Vec<u8> {
    let mut c = data.to_vec();
    if let Some(b) = c.last_mut() {
        *b ^= 1;
    }
    c
}

/// Whether the configuration may split a request at a key update: in the two-party mode, where
/// the one notary is the only holder of `CATS_1` before the response is committed, or in a
/// quorum whose configuration names the seat holding the server connection
/// ([`Config::wire_seat`]) and so trusts that one seat for the request after the split. Every
/// seat of a quorum holds `CATS_1`; the seat at the server's end of the connection could send
/// another tail by itself while the seats upstream sign what they forwarded
/// ([`crate::keyupdate`]). The signed request-binding byte names that seat, so a verifier can
/// refuse such a receipt.
#[must_use]
pub fn split_allowed(cfg: &Config) -> bool {
    cfg.request_split == RequestSplit::Joint || cfg.mode == Mode::TwoParty || cfg.wire_seat.is_some()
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
    /// Each party's error in the last phase, if it failed there.
    pub last_errors: Vec<Option<MpcError>>,
    /// Only the prover is in this process; the notary runs [`crate::remote::serve_notary`] and is
    /// told each phase before it starts.
    pub(crate) remote: bool,
    /// Called after every phase (measurement: e.g. heap readings per phase).
    pub phase_hook: Option<Box<dyn FnMut(&Phase) + Send>>,
}

impl Session {
    /// Whether no party holds a key share that could still decapsulate.
    #[must_use]
    pub fn key_consumed_everywhere(&self) -> bool {
        self.parties.iter().all(|p| p.key.is_none())
    }

    /// Create the parties, key the links, run the base OTs and all preprocessing. Every party
    /// verifies the server against `policy` (in a deployment, each seat brings its own).
    pub fn new(cfg: Config, policy: FlightPolicy) -> Result<Self> {
        let mut s = Self::unprepared(cfg, policy)?;
        s.prepare()?;
        Ok(s)
    }

    /// The parties without any protocol run yet (tests that inject faults before setup).
    pub fn unprepared(cfg: Config, policy: FlightPolicy) -> Result<Self> {
        cfg.check().map_err(MpcError::Protocol)?;
        let n = cfg.mode.parties();
        let (parties, stats) = local_parties_viewed(n, &cfg.computing_parties());
        let identities: Vec<mldsa::SigningKey> = (0..n).map(|_| mldsa::SigningKey::generate(&mut Prg::from_os())).collect();
        let roster: Vec<Vec<u8>> = identities.iter().map(mldsa::SigningKey::public_key).collect();
        let parties = parties
            .into_iter()
            .zip(identities)
            .map(|(party, identity)| SessionParty::new(party, cfg, Arc::new(identity), roster.clone(), policy.clone()))
            .collect();
        Ok(Self { parties, cfg, stats, phases: Vec::new(), last_errors: Vec::new(), remote: false, phase_hook: None })
    }

    /// Links, base OTs and preprocessing.
    pub fn prepare(&mut self) -> Result<()> {
        self.setup()?;
        self.preprocess()
    }

    /// The session's preprocessing (authenticated bits and triples sized by
    /// [`preprocessing_budget`]). [`Session::prepare`] runs it after setup; a renewed session
    /// ([`Session::renew`]) runs it before its `ClientHello`, or its first stage makes them on demand.
    pub fn preprocess(&mut self) -> Result<()> {
        self.phase("preprocessing", SessionParty::preprocess)?;
        Ok(())
    }

    /// Links and base OTs only; triples are then made when a stage first needs them.
    pub fn setup(&mut self) -> Result<()> {
        self.phase("links", SessionParty::link)?;
        self.phase("base-ot", SessionParty::setup_ot)?;
        Ok(())
    }

    fn phase<T: Send>(&mut self, name: &'static str, f: impl Fn(&mut SessionParty) -> Result<T> + Sync) -> Result<Vec<T>> {
        self.phase_with(name, &[], f)
    }

    /// A phase; with a remote notary, first tell it which phase (and `args`, the public data the
    /// notary needs that is not relayed inside the phase).
    fn phase_with<T: Send>(&mut self, name: &'static str, args: &[u8], f: impl Fn(&mut SessionParty) -> Result<T> + Sync) -> Result<Vec<T>> {
        let before = self.stats.snapshot();
        let start = Instant::now();
        if self.remote {
            // Every seat runs the phase the prover names (one remote seat, or a quorum's mesh).
            for seat in 1..self.cfg.mode.parties() {
                let op = crate::remote::opcode(name, args);
                if self.cfg.outer(seat) {
                    self.parties[0].party.net.offer_physical(seat, op);
                } else {
                    self.parties[0].party.net.send_physical(seat, op)?;
                }
            }
        }
        let results = run_all(&mut self.parties, |p| {
            if name == "handshake" && p.party.fault == Fault::Stop {
                p.party.net.disconnect();
                return Err(MpcError::PeerAborted);
            }
            f(p)
        });
        self.last_errors = results.iter().map(|r| r.as_ref().err().cloned()).collect();
        // A seat outside the committee that fails (gone away, or refusing what it was shown)
        // does not fail the phase: nobody waits on it, and it will not sign.
        let outer: Vec<bool> = self.parties.iter().map(SessionParty::is_outer).collect();
        let r = all_ok(results.into_iter().zip(outer).filter(|(r, o)| !(*o && r.is_err())).map(|(r, _)| r).collect());
        let phase = Phase { name, wall: start.elapsed(), traffic: self.stats.snapshot().since(&before) };
        if let Some(h) = self.phase_hook.as_mut() {
            h(&phase);
        }
        self.phases.push(phase);
        r
    }

    /// A session whose only local party is the prover `party`, the notary being reached over
    /// `party.net` (see [`crate::remote`]).
    pub(crate) fn remote_prover(
        cfg: Config,
        policy: FlightPolicy,
        party: Party,
        stats: Arc<Stats>,
        identity: Arc<dyn crate::identity::Identity>,
        roster: Vec<Vec<u8>>,
    ) -> Self {
        let parties = vec![SessionParty::new(party, cfg, identity, roster, policy)];
        Self { parties, cfg, stats, phases: Vec::new(), last_errors: Vec::new(), remote: true, phase_hook: None }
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
            "group 0x{:04x} suite 0x{:04x} parties {} computing (seats {}, threshold {}, committee {:?}) engine {:?} key exchange {:?} sealed links: {}\n",
            self.cfg.group.id(),
            self.cfg.suite.id(),
            self.cfg.computing(),
            self.cfg.mode.seats(),
            self.cfg.mode.threshold(),
            self.cfg.committee.map(Committee::seats),
            self.cfg.engine,
            self.cfg.key_exchange,
            self.cfg.seal_links
        );
        s.push_str("  phase               wall ms        bytes   rounds\n");
        for p in &self.phases {
            s.push_str(&format!("  {:<16} {:>10.1} {:>12} {:>8}\n", p.name, p.wall.as_secs_f64() * 1e3, p.traffic.bytes, p.traffic.rounds));
        }
        let online: Vec<&Phase> = self.phases.iter().filter(|p| !matches!(p.name, "links" | "base-ot" | "preprocessing")).collect();
        s.push_str(&format!(
            "  {:<16} {:>10.1} {:>12} {:>8}\n",
            "online total",
            online.iter().map(|p| p.wall.as_secs_f64() * 1e3).sum::<f64>(),
            online.iter().map(|p| p.traffic.bytes).sum::<u64>(),
            online.iter().map(|p| p.traffic.rounds).sum::<u64>()
        ));
        let pre = &self.parties[0].party.pre;
        let prep: u64 = self.phases.iter().filter(|p| p.name == "preprocessing").map(|p| p.traffic.bytes).sum();
        let on: u64 = online.iter().map(|p| p.traffic.bytes).sum();
        s.push_str(&format!(
            "  preprocessing made {} AND triples and {} authenticated bits ({} Ferret iterations): {:.1} bytes per triple
",
            pre.made_triples,
            pre.made_abits,
            pre.ferret_iterations,
            prep as f64 / pre.made_triples.max(1) as f64
        ));
        s.push_str(&format!(
            "  online evaluated {} AND gates: {:.1} bytes per AND gate (all online traffic)
",
            pre.evaluated_ands,
            on as f64 / pre.evaluated_ands.max(1) as f64
        ));
        s
    }

    /// What the TLS client sees of a phase: under [`Engine::Resumption`] only the prover holds the
    /// handshake secrets and the transcript, so its view is the result; otherwise every party's.
    fn prover_view<T: PartialEq + Clone>(&self, values: Vec<T>) -> Result<T> {
        if self.cfg.engine == Engine::Resumption {
            values.into_iter().next().ok_or(MpcError::Protocol("no prover"))
        } else {
            Self::agree(values)
        }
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
        let share = Self::agree(self.phase("keygen", SessionParty::keygen)?)?;
        self.phase("garble-ahead", SessionParty::garble_ahead)?;
        Ok(share)
    }

    // `handshake` has no early return: every party consumes its key share before it checks
    // anything, so a refused or failed attempt cannot be followed by another decapsulation.
    fn handshake(&mut self, client_hello: &[u8], server_hello: &[u8]) -> Result<HandshakeSecrets> {
        let all = self.phase("handshake", |p| p.handshake((p.party.me() == 0).then_some((client_hello, server_hello))))?;
        self.prover_view(all)
    }

    fn server_flight(&mut self, records: &[Vec<u8>]) -> Result<FlightOutcome> {
        if self.parties[0].handshake_secrets.is_none() || self.parties[0].handshake_hash.is_some() {
            return Err(MpcError::Protocol("handshake first, flight once"));
        }
        let all = self.phase("server-flight", |p| p.server_flight((p.party.me() == 0).then_some(records)))?;
        self.prover_view(all)
    }

    fn ticket(&mut self, conn: &mut std::net::TcpStream) -> Result<Option<crate::resumption::Resumption>> {
        if self.cfg.engine != Engine::Resumption {
            return Ok(None);
        }
        let conn = std::sync::Mutex::new(conn);
        let all = self.phase("ticket", |p| {
            if p.party.me() == 0 {
                let mut c = conn.lock().map_err(|_| MpcError::Protocol("ticket connection"))?;
                crate::resumption::ticket(p, Some(&mut **c))
            } else {
                crate::resumption::ticket(p, None)
            }
        })?;
        Ok(all.into_iter().next().flatten())
    }

    fn application_keys(&mut self) -> Result<[u8; 32]> {
        let resumed = self.cfg.engine == Engine::Resumption;
        if self.parties[0].handshake_hash.is_none() || (!resumed && self.parties[0].master.is_none() && self.parties[0].ks_ms.is_none()) {
            return Err(MpcError::Protocol("verify the server flight first"));
        }
        Self::agree(self.phase("application-keys", SessionParty::application_keys)?)
    }

    fn response(&mut self, records: &[Vec<u8>]) -> Result<[u8; 32]> {
        if self.parties[0].client_keys.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        Self::agree(self.phase("response", |p| p.response((p.party.me() == 0).then_some(records)))?)
    }

    fn client_update_secret(&self) -> Option<Vec<u8>> {
        self.parties[0].client_update.clone()
    }

    fn encrypt_request(&mut self, plaintext: &[u8], private: &[Range<usize>]) -> Result<Vec<Vec<u8>>> {
        if self.parties[0].client_keys.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        if private.iter().any(|r| r.end > plaintext.len() || r.start > r.end) {
            return Err(MpcError::Protocol("private range outside the plaintext"));
        }
        // The seats' copies of the plaintext carry zeros in the private ranges.
        let redacted = pqtlsn_tls::request::redact(plaintext, private);
        let args = pqtlsn_tls::request::encode_template(&redacted, private);
        Self::agree(self.phase_with("request", &args, |p| p.encrypt_request(if p.party.me() == 0 { plaintext } else { &redacted }, private))?)
    }

    fn request_commitment(&self) -> [u8; 32] {
        self.parties[0].request_commit
    }

    fn request_template(&self) -> [u8; 32] {
        self.parties[0].request_template.unwrap_or_default()
    }

    fn context(&self) -> [u8; 32] {
        self.cfg.context
    }

    fn commit_and_release(&mut self, statement: &Statement) -> Result<Release> {
        if self.parties[0].share_commitments.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        let outcomes = self.phase("release", |p| p.commit_release((p.party.me() == 0).then_some(statement)))?;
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

    /// The handshake stage for ML-KEM groups and SHA-256 (the Lean-emitted program) against the
    /// native RFC 8446 schedule on the message the rounded shares decode to, for every party count
    /// with an emitted program; the hybrid group and SHA-384 (gadget compositions) likewise.
    /// 2-of-3 with committee {1, 2}: the stage computes among three parties, seats 1 and 2 get
    /// their shares privately, and seat 3's share leaves the computation only masked by one input
    /// of each committee seat. The prover with seat 1 holds every value but seat 2's piece, and
    /// flipping that piece flips seat 3's masked share and nothing else.
    #[test]
    fn a_share_outside_the_committee_is_masked_by_every_committee_seat() {
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 3, threshold: 2 });
        cfg.committee = Some(Committee::new(&[1, 2]).unwrap());
        let hl = cfg.suite.hash().out_len();
        let st = application_stage(&cfg, &vec![0; 8 * hl]);
        assert_eq!(cfg.computing(), 3);
        assert_eq!(st.outputs.iter().take(3).map(|o| o.to.clone()).collect::<Vec<_>>(), vec![vec![1], vec![2], vec![0, 1, 2]]);
        let mut prg = Prg::new(&[0x3c; 32], 0);
        let mut x: Vec<bool> = (0..st.circuit.inputs.len()).map(|_| prg.below(2) == 1).collect();
        // Seat 2's transcript hash must equal seat 1's (the agreement flag): copy it.
        let of = |p: usize| {
            st.circuit.inputs.iter().enumerate().filter(move |(_, (_, s))| *s == crate::circuit::Source::Party(p)).map(|(i, _)| i).collect::<Vec<_>>()
        };
        let (one, two) = (of(1), of(2));
        for j in 0..8 * hl {
            x[two[j]] = x[one[j]];
        }
        let read = |w: &[bool], o: &Output| -> Vec<bool> { o.bits.iter().map(|b| Circuit::read(w, *b)).collect() };
        let w = st.circuit.eval(&x);
        // Seat 2's inputs: transcript, one coefficient, then its piece of seat 3's mask (last).
        let piece = two[two.len() - 1];
        x[piece] = !x[piece];
        let w2 = st.circuit.eval(&x);
        for (k, o) in st.outputs.iter().enumerate() {
            let changed = read(&w, o) != read(&w2, o);
            assert_eq!(changed, k == 2, "output {k}");
        }
        // Unmasked with both pieces, seat 3's share lies on the line through seats 1 and 2's shares.
        let bytes = |b: Vec<bool>| crate::circuit::bits_to_bytes(&b);
        let piece_bytes = |p: &[usize]| bytes(p[p.len() - 8 * hl..].iter().map(|i| x[*i]).collect());
        let mut s3 = bytes(read(&w2, &st.outputs[2]));
        for p in [&one, &two] {
            s3.iter_mut().zip(piece_bytes(p)).for_each(|(a, b)| *a ^= b);
        }
        let shares = vec![
            (crate::shamir::eval_point(0), bytes(read(&w2, &st.outputs[0]))),
            (crate::shamir::eval_point(1), bytes(read(&w2, &st.outputs[1]))),
            (crate::shamir::eval_point(2), s3),
        ];
        assert_eq!(crate::shamir::gao_decode(&shares, 2).unwrap().corrupt, Vec::<u8>::new());
    }

    #[test]
    fn a_committee_has_at_least_threshold_seats_of_the_quorum_and_at_most_five_parties_compute() {
        let base = |seats, threshold| Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats, threshold });
        let with = |mut c: Config, s: &[usize]| {
            c.committee = Some(Committee::new(s).unwrap());
            c
        };
        assert!(with(base(3, 2), &[1, 3]).check().is_ok());
        assert!(with(base(3, 2), &[2]).check().is_err(), "below the threshold");
        assert!(with(base(3, 2), &[1, 4]).check().is_err(), "not a seat");
        assert!(Committee::new(&[1, 1]).is_err() && Committee::new(&[]).is_err() && Committee::new(&[0]).is_err());
        let mut two = with(base(3, 2), &[1, 2]);
        two.mode = Mode::TwoParty;
        assert!(two.check().is_err(), "a committee is for a quorum");
        let mut wire = with(base(3, 2), &[1, 2]);
        wire.wire_seat = Some(3);
        assert!(wire.check().is_err(), "the seat on the wire computes");
        // Five seats: six parties would compute; a committee of three makes it four.
        assert!(base(5, 3).check().is_err());
        assert!(with(base(5, 3), &[1, 2, 3]).check().is_ok());
        assert!(with(base(7, 4), &[1, 2, 3, 4]).check().is_ok());
        assert!(with(base(9, 5), &[1, 2, 3, 4, 5]).check().is_err());
    }

    #[test]
    fn handshake_stage_matches_the_native_key_schedule() {
        use pqtlsn_crypto::kdf::{self, hkdf_extract};
        let mut prg = Prg::new(&[0x7c; 32], 0);
        let modes = [
            Mode::TwoParty,
            Mode::Quorum { seats: 2, threshold: 2 },
            Mode::Quorum { seats: 3, threshold: 2 },
            Mode::Quorum { seats: 4, threshold: 3 },
        ];
        for (group, suite) in [
            (NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::MlKem1024, CipherSuite::Aes256GcmSha384),
        ] {
            for mode in modes {
                let cfg = Config::new(group, suite, mode);
                let (n, alg) = (mode.parties(), suite.hash());
                let k = gadgets::decode_rounding_bits(n).expect("rounded decode");
                let (ekh, hh) = (prg.seed(), alg.hash(&prg.seed()));
                let st = handshake_stage(&cfg, &ekh);
                let rs: Vec<Vec<u64>> = (0..n).map(|_| (0..256).map(|_| prg.below(1 << k)).collect()).collect();
                let mut m = [0u8; 32];
                for i in 0..256 {
                    let s = rs.iter().map(|r| r[i]).sum::<u64>() % (1 << k);
                    if ((s >> (k - 1)) ^ (s >> (k - 2))) & 1 == 1 {
                        m[i / 8] |= 1 << (i % 8);
                    }
                }
                let us: Vec<Fe25519> = if group.has_x25519() { (0..n).map(|_| Fe25519::random(&mut prg)).collect() } else { Vec::new() };
                let mut ss = pqtlsn_crypto::keccak::sha3_512(&[&m[..], &ekh[..]].concat())[..32].to_vec();
                if let Some((u0, rest)) = us.split_first() {
                    ss.extend_from_slice(&rest.iter().fold(*u0, |a, u| a.add(u)).to_bytes_le());
                }
                let hs = hkdf_extract(alg, &tls13::early_derived(alg), &ss);
                let mut want = kdf::derive_secret(alg, &hs, "c hs traffic", &hh);
                want.extend(kdf::derive_secret(alg, &hs, "s hs traffic", &hh));
                let derived = kdf::derive_secret(alg, &hs, "derived", &alg.hash(b""));
                want.extend(hkdf_extract(alg, &derived, &vec![0u8; alg.out_len()]));
                let mut x: Vec<bool> = rs.iter().flat_map(|r| r.iter().flat_map(move |v| (0..k).map(move |j| (v >> j) & 1 == 1))).collect();
                for u in &us {
                    x.extend(u.to_bytes_le().iter().flat_map(|b| (0..8).map(move |j| (b >> j) & 1 == 1)).take(255));
                }
                // Every seat inputs the transcript hash, after all the shares.
                for seat in 1..n {
                    x.extend(transcript_bits(seat, &hh).into_iter().map(|b| b == 1));
                }
                let w = st.circuit.eval(&x);
                if n > 2 {
                    assert!(!Circuit::read(&w, st.outputs[0].bits[0]), "seats that agree raise no flag");
                    let last = x.len() - 1;
                    x[last] = !x[last];
                    assert!(Circuit::read(&st.circuit.eval(&x), st.outputs[0].bits[0]), "a seat with another hash raises the flag");
                    x[last] = !x[last];
                }
                let got: Vec<bool> = st.keep.iter().map(|o| Circuit::read(&w, *o)).collect();
                assert_eq!(crate::circuit::bits_to_bytes(&got), want, "{group:?} {suite:?} n {n}");
                println!("handshake {group:?} {suite:?} n {n}: {} AND", st.circuit.ands);
            }
        }
    }

    /// The joint noise of exact key generation is `CBD_2`: every recombined coefficient lies in
    /// `-2..=2`, with frequencies within a few standard deviations of `(1, 4, 6, 4, 1) / 16`.
    #[test]
    fn exact_keygen_noise_is_cbd2_for_two_and_three_parties() {
        for mode in [Mode::TwoParty, Mode::Quorum { seats: 2, threshold: 2 }] {
            let mut cfg = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, mode);
            cfg.seal_links = false;
            let mut s = Session::unprepared(cfg, FlightPolicy::web("notary.test", 0)).unwrap();
            s.setup().unwrap();
            let rho = [3u8; 32];
            let shares = s.phase("noise", |p| p.exact_noise_shares(&rho)).unwrap();
            let q = u32::from(mlkem::Q);
            let mut hist = [0u32; 5];
            for poly in 0..6 {
                for i in 0..256 {
                    let v: u32 = shares.iter().map(|(sv, ev)| u32::from(if poly < 3 { sv[poly][i] } else { ev[poly - 3][i] })).sum::<u32>() % q;
                    let centered = if v > q / 2 { v as i64 - i64::from(q) } else { i64::from(v) };
                    assert!((-2..=2).contains(&centered), "{mode:?}: coefficient {centered}");
                    hist[(centered + 2) as usize] += 1;
                }
            }
            let total = 6.0 * 256.0;
            for (j, w) in [1.0f64, 4.0, 6.0, 4.0, 1.0].iter().enumerate() {
                let expect = total * w / 16.0;
                let sd = (expect * (1.0 - w / 16.0)).sqrt();
                assert!((f64::from(hist[j]) - expect).abs() < 5.0 * sd, "{mode:?}: {hist:?}");
            }
        }
    }

    #[test]
    fn split_cbd1_is_two_party_only() {
        let p = FlightPolicy::web("notary.test", 0);
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.keygen = Keygen::SplitCbd1;
        cfg.seal_links = false;
        let mut s = Session::unprepared(cfg, p.clone()).unwrap();
        let share = s.client_key_share().unwrap();
        mlkem::validate_ek(&ML_KEM_1024, &share).unwrap();
        cfg.mode = Mode::Quorum { seats: 2, threshold: 2 };
        assert!(matches!(Session::unprepared(cfg, p), Err(MpcError::Protocol(_))));
    }

    /// Every refused combination is refused by [`Config::check`] before any party exists, and the
    /// valid neighbour of each passes.
    #[test]
    fn invalid_configurations_are_refused_at_construction() {
        use crate::keyupdate::RequestSplit;
        let p = FlightPolicy::web("notary.test", 0);
        let base = |group, suite, mode| {
            let mut c = Config::new(group, suite, mode);
            c.seal_links = false;
            c
        };
        let chacha = CipherSuite::ChaCha20Poly1305Sha256;
        let two = base(NamedGroup::MlKem768, chacha, Mode::TwoParty);
        let q = |seats, threshold| base(NamedGroup::MlKem768, chacha, Mode::Quorum { seats, threshold });
        let with = |mut c: Config, f: &dyn Fn(&mut Config)| {
            f(&mut c);
            c
        };
        let refused = [
            q(1, 1),
            q(0, 0),
            q(200, 101),
            q(5, 3),
            q(3, 0),
            q(3, 4),
            q(4, 2),
            with(q(3, 2), &|c| c.wire_seat = Some(0)),
            with(q(3, 2), &|c| c.wire_seat = Some(4)),
            with(two, &|c| c.wire_seat = Some(2)),
            with(q(3, 2), &|c| c.request_split = RequestSplit::KeyUpdate { ask_server: false }),
            with(q(3, 2), &|c| c.engine = Engine::Asymmetric),
            with(q(3, 2), &|c| c.engine = Engine::Resumption),
            with(two, &|c| (c.engine, c.suite) = (Engine::Resumption, CipherSuite::Aes128GcmSha256)),
            with(two, &|c| (c.engine, c.request_split) = (Engine::Resumption, RequestSplit::KeyUpdate { ask_server: false })),
            with(two, &|c| (c.engine, c.group, c.key_exchange) = (Engine::Resumption, NamedGroup::X25519MlKem768, KeyExchange::SplitHybrid)),
            with(two, &|c| c.key_exchange = KeyExchange::SplitHybrid),
            with(two, &|c| (c.group, c.suite, c.key_exchange) = (NamedGroup::X25519MlKem768, CipherSuite::Aes256GcmSha384, KeyExchange::SplitHybrid)),
            with(q(3, 2), &|c| (c.group, c.key_exchange) = (NamedGroup::X25519MlKem768, KeyExchange::SplitHybrid)),
            with(q(3, 2), &|c| c.keygen = Keygen::SplitCbd1),
            with(two, &|c| (c.engine, c.keygen) = (Engine::Resumption, Keygen::SplitCbd1)),
            with(two, &|c| (c.group, c.key_exchange, c.keygen) = (NamedGroup::X25519MlKem768, KeyExchange::SplitHybrid, Keygen::SplitCbd1)),
            with(two, &|c| c.rho = 129),
        ];
        for c in refused {
            assert!(c.check().is_err(), "{c:?}");
            assert!(matches!(Session::unprepared(c, p.clone()), Err(MpcError::Protocol(_))), "{c:?}");
        }
        let accepted = [
            two,
            q(2, 2),
            q(3, 2),
            q(4, 3),
            with(two, &|c| c.wire_seat = Some(1)),
            with(two, &|c| c.request_split = RequestSplit::KeyUpdate { ask_server: true }),
            with(q(3, 2), &|c| (c.wire_seat, c.request_split) = (Some(3), RequestSplit::KeyUpdate { ask_server: false })),
            with(two, &|c| c.engine = Engine::Resumption),
            with(two, &|c| (c.group, c.suite, c.key_exchange) = (NamedGroup::X25519MlKem768, CipherSuite::Aes128GcmSha256, KeyExchange::SplitHybrid)),
            with(two, &|c| c.keygen = Keygen::SplitCbd1),
            with(two, &|c| c.rho = 128),
        ];
        for c in accepted {
            assert_eq!(c.check(), Ok(()), "{c:?}");
        }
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
            let hs = handshake_stage(&cfg, &[1; 32]);
            let ap = application_stage(&cfg, &vec![0; 8 * hl]);
            let rq = request_stage(&cfg, &[0; 352], 0, &[0x41; 135], &[ByteClass::Printable; 135]);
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
