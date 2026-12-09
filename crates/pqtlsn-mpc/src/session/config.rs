//! A session's configuration: who takes part ([`Mode`], [`Committee`]), how the stages are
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
    /// 3, `crate::triple::bucket_size`). Default [`crate::triple::RHO`] = 40. The garble-then-prove
    /// engines make no triples, and [`Config::check`] refuses another value under them.
    pub rho: u32,
    /// Who holds the key-exchange secret: shared among all parties (default), or, for
    /// `X25519MLKEM768` with two parties, ML-KEM-768 at the prover and X25519 at the notary
    /// ([`crate::split_hybrid`]). Named in the signed engine byte.
    pub key_exchange: KeyExchange,
    /// Where request bytes are encrypted ([`crate::keyupdate`]). With a split, `max_request_len`
    /// sizes only the part through the last private byte. Refused in the two-party mode, and in a
    /// quorum unless [`Config::wire_seat`] names the seat it trusts for request binding
    /// ([`split_allowed`]).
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
    /// When the seats release `SATS_0`: after a certificate on a statement naming the response
    /// they saw relayed ([`ReleaseOrder::Relayed`], default), or after each sees the response
    /// commitment finalized on a Solana cluster for the request account [`Config::context`]
    /// ([`ReleaseOrder::ChainOrdered`], [`crate::chain`]). Named in the signed statement.
    pub release: ReleaseOrder,
    /// Chain-ordered release: a slot of the cluster, finalized, at or after the request's claim,
    /// and its hash as `SlotHashes` holds it. The prover proposes the newest when it starts; being
    /// in the configuration, it is in the session id before any key exists, and every seat checks
    /// it against its own chain ([`crate::chain::check_slot`]) and signs it in the statement, so
    /// a session cannot have been run before the claim. Zero otherwise.
    pub chain_slot: u64,
    pub chain_slot_hash: [u8; 32],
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
            release: ReleaseOrder::Relayed,
            chain_slot: 0,
            chain_slot_hash: [0; 32],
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
        // The release is the Lean-emitted program for the points 1 ..= 16 (`stages::sats_release`),
        // as many seats as a sol-pqtlsn seat set holds.
        if seats > super::stages::SHARE_POINTS {
            return Err("at most 16 seats");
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
        if self.request_split != RequestSplit::Joint && self.mode == Mode::TwoParty {
            return Err("a key-update split needs a quorum: with one notary, the notary alone seals the request after the split");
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
        // `rho` sizes the authenticated engine's triple bucketing; the garble-then-prove engines
        // make no triples, so another value there would be a setting that changes nothing.
        if self.engine != Engine::Authenticated && self.rho != crate::triple::RHO {
            return Err("rho is the authenticated engine's parameter: the garble-then-prove engines make no triples");
        }
        // The ML-KEM decode is the Lean-proved rounded circuit for two to five computing parties
        // (`gadgets::decode_rounding_bits`); there is no other. A larger quorum computes through a
        // committee.
        if self.computing() > 5 {
            return Err("at most five parties compute (the prover and four seats): name a committee");
        }
        // Chain-ordered release: the seats sign and release after a finalized commitment, never
        // having seen the response. Only engines under which records fabricated after a peek get
        // no signature (the authenticated engine; the two-party garble-then-prove engine, whose
        // notary signs only after its proof verifies, which it checks only after the commitment),
        // the key exchange shared, and one joint request the prover sent (`crate::chain`).
        if self.release == ReleaseOrder::ChainOrdered {
            if !matches!(self.engine, Engine::Authenticated | Engine::Asymmetric) {
                return Err("chain-ordered release needs the authenticated or the asymmetric engine");
            }
            if self.key_exchange != KeyExchange::Shared {
                return Err("chain-ordered release needs the key exchange shared");
            }
            if self.request_split != RequestSplit::Joint || self.wire_seat.is_some() {
                return Err("chain-ordered release needs the request encrypted jointly and sent by the prover");
            }
            if self.chain_slot_hash == [0; 32] {
                return Err("chain-ordered release needs the slot the session begins after");
            }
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

    pub(super) fn params(&self) -> Params {
        if self.group.mlkem_rank() == 4 {
            ML_KEM_1024
        } else {
            ML_KEM_768
        }
    }
}

/// Whether the configuration may split a request at a key update: only in a quorum whose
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
    cfg.request_split == RequestSplit::Joint || (cfg.mode != Mode::TwoParty && cfg.wire_seat.is_some())
}
