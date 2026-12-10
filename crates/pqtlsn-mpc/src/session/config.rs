//! A session's configuration: who takes part ([`Mode`]), how the stages are
//! evaluated ([`Engine`], [`Keygen`]), and [`Config::check`], the one place a combination is refused.

use super::*;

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

/// The most seats a quorum has. Every seat computes with the prover (there are no seats that only
/// check and sign: all computing seats together hold every share anyway), and the ML-KEM decode is
/// the Lean-proved rounded circuit for two to five computing parties.
pub const MAX_SEATS: usize = 4;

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
    /// 3, `crate::triple::bucket_size`). Default [`crate::triple::RHO`] = 40. The garble-then-prove
    /// engines make no triples, and [`Config::check`] refuses another value under them.
    pub rho: u32,
    /// Who holds the key-exchange secret: shared among all parties (default), or, for
    /// `X25519MLKEM768` with two parties, ML-KEM-768 at the prover and X25519 at the notary
    /// ([`crate::split_hybrid`]). Named in the signed engine byte.
    pub key_exchange: KeyExchange,
    /// Where request bytes are encrypted ([`crate::keyupdate`]). With a split, `max_request_len`
    /// sizes only the part through the last private byte. The seats sealing the tail unchecked
    /// ([`RequestSplit::KeyUpdate`]) are refused in the two-party mode, and in a quorum unless
    /// [`Config::wire_seat`] names the seat it trusts for request binding ([`split_allowed`]); the
    /// proved tail is two-party and asymmetric; the prover-held tail runs anywhere but the
    /// resumption engine.
    pub request_split: RequestSplit,
    /// The seat (party index, `1..=N`) that holds the TCP connection to the server: it forwards the
    /// prover's connection, logs it, and checks that exactly the agreed request records went up
    /// ([`crate::relay`]); it refuses to run without a [`SessionParty::wire_log`]. A connection has
    /// one far end, so this is one seat, and what it checks rests on it alone: in a quorum with a
    /// key-update split it also holds `CATS_1` and could send another tail by itself. Signed as
    /// the request-binding byte ([`crate::relay::RequestBinding`]). `None` (default): the prover
    /// holds the connection, and the server received a prefix of the request records.
    pub wire_seat: Option<usize>,
    /// When the seats release `SATS_0`: after a certificate on a statement naming the response
    /// they saw relayed ([`ReleaseOrder::Relayed`], default), or after each sees the response
    /// commitment on a Solana cluster for the request account [`Config::context`]
    /// ([`ReleaseOrder::ChainOrdered`], [`crate::chain`]). Named in the signed statement.
    pub release: ReleaseOrder,
    /// Whether the prover and the seat check the server's records in the computation before the
    /// prover commits ([`crate::respcheck`]): every record's tag, its content type, and under
    /// [`ResponseCheck::TagsAndClose`] a final `close_notify`. Chain-ordered, two parties,
    /// `TLS_CHACHA20_POLY1305_SHA256`. Default [`ResponseCheck::Off`]; a request account may require it.
    pub response_check: ResponseCheck,
}

/// The in-MPC response check a session runs ([`Config::response_check`]), as the request
/// account's policy byte names it (bit 0: checked; bit 1: and a final `close_notify`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ResponseCheck {
    #[default]
    Off = 0,
    /// Every record's tag and content type.
    Tags = 1,
    /// And the stream ends in an authenticated `close_notify`.
    TagsAndClose = 3,
}

impl ResponseCheck {
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Off),
            1 => Some(Self::Tags),
            3 => Some(Self::TagsAndClose),
            _ => None,
        }
    }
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
            release: ReleaseOrder::Relayed,
            response_check: ResponseCheck::Off,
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
        // Every seat computes, and the ML-KEM decode is the Lean-proved rounded circuit for two to
        // five computing parties (`gadgets::decode_rounding_bits`); there is no other.
        if seats > MAX_SEATS {
            return Err("at most four seats: every seat computes, and at most five parties compute");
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
        if matches!(self.request_split, RequestSplit::KeyUpdate { .. }) && self.mode == Mode::TwoParty {
            return Err("a key-update split needs a quorum: with one notary, the notary alone seals the request after the split");
        }
        if !split_allowed(self) {
            return Err("a key-update split in a quorum needs the seat holding the server connection named");
        }
        // The proved tail: the notary's garbled labels of the kept `CATS_1` are the commitment its
        // proof starts from (`crate::tailproof`), and its circuits are for SHA-256 and ChaCha20.
        if matches!(self.request_split, RequestSplit::ProvedTail { .. })
            && (self.mode != Mode::TwoParty
                || self.engine != Engine::Asymmetric
                || self.suite != CipherSuite::ChaCha20Poly1305Sha256
                || self.wire_seat.is_some())
        {
            return Err("a proved tail is two-party, under the asymmetric engine, TLS_CHACHA20_POLY1305_SHA256, the prover holding the connection");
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
        // `rho` sizes the authenticated engine's triple bucketing; the garble-then-prove engines
        // make no triples, so another value there would be a setting that changes nothing.
        if self.engine != Engine::Authenticated && self.rho != crate::triple::RHO {
            return Err("rho is the authenticated engine's parameter: the garble-then-prove engines make no triples");
        }
        // Chain-ordered release: the seat signs and releases after the commitment, never having
        // seen the response. One seat: a session on the chain path is two-party (several seats
        // are read as independent sessions; the t-of-n construction is parked). Only engines
        // under which records fabricated after a peek get no signature (the authenticated engine;
        // the garble-then-prove engine, whose notary signs only after its proof verifies, which it
        // checks only after the commitment), the key exchange shared, and one joint request the
        // prover sent (`crate::chain`).
        if self.release == ReleaseOrder::ChainOrdered {
            if self.mode != Mode::TwoParty {
                return Err("chain-ordered release has one seat: Mode::TwoParty");
            }
            if !matches!(self.engine, Engine::Authenticated | Engine::Asymmetric) {
                return Err("chain-ordered release needs the authenticated or the asymmetric engine");
            }
            if self.key_exchange != KeyExchange::Shared {
                return Err("chain-ordered release needs the key exchange shared");
            }
            // Every request byte is either made by the computation, sealed by the notary and proved
            // to the prover before it is sent, or (a prover-held tail) a private body the statement
            // leaves unattested; never on the notary's socket. (The seat-sealed key-update split
            // needs a quorum and is refused above.)
            if self.wire_seat.is_some() {
                return Err(
                    "chain-ordered release needs the request made by the computation, a proved tail, or a prover-held tail, sent by the prover",
                );
            }
        }
        if self.response_check != ResponseCheck::Off
            && (self.release != ReleaseOrder::ChainOrdered || self.suite != CipherSuite::ChaCha20Poly1305Sha256)
        {
            return Err("the response check runs in a chain-ordered TLS_CHACHA20_POLY1305_SHA256 session");
        }
        Ok(())
    }

    /// The number of parties in the computation: the prover and every seat.
    #[must_use]
    pub const fn computing(&self) -> usize {
        self.mode.parties()
    }

    pub(super) fn params(&self) -> Params {
        if self.group.mlkem_rank() == 4 {
            ML_KEM_1024
        } else {
            ML_KEM_768
        }
    }
}

/// Whether the configuration may split a request at a key update. A proved tail
/// ([`RequestSplit::ProvedTail`]: the notary proves the tail to the prover before it is sent) and a
/// prover-held tail ([`RequestSplit::ProverTail`]: no seat holds `CATS_1`) may, subject to
/// [`Config::check`]'s other rules. The seats sealing the tail unchecked
/// ([`RequestSplit::KeyUpdate`]) only in a quorum whose
/// configuration names the seat holding the server connection ([`Config::wire_seat`]) and so
/// trusts that one seat for the request after the split. Every seat of a quorum holds `CATS_1`;
/// the seat at the server's end of the connection could send another tail by itself while the
/// seats upstream sign what they forwarded ([`crate::keyupdate`]). The signed request-binding
/// byte names that seat, so a verifier can refuse such a receipt.
///
/// Never in the two-party mode: the notary is the only holder of `CATS_1` before the response is
/// committed, seals the tail, and its digest is compared only with the prover's digest of what
/// the notary itself handed over, so it can send the server another tail under the prover's
/// credential (review F2; `tests/realistic.rs`, `a_two_party_split_is_refused`).
#[must_use]
pub fn split_allowed(cfg: &Config) -> bool {
    match cfg.request_split {
        RequestSplit::Joint | RequestSplit::ProvedTail { .. } | RequestSplit::ProverTail { .. } => true,
        RequestSplit::KeyUpdate { .. } => cfg.mode != Mode::TwoParty && cfg.wire_seat.is_some(),
    }
}
