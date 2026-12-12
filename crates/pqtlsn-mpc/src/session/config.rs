//! A session's configuration: who takes part ([`Mode`]), how the stages are
//! evaluated ([`Engine`]), and [`Config::check`]: its parameters, and its combination of
//! settings as the notary's table decides it ([`pqtlsn_wire::table`]).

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
            // 3 and 4 retired (the split-hybrid key exchange under the first two).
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

/// The most bytes of server handshake flight a session reads and relays (its records as
/// [`crate::quorum::frame_records`] frames them): certificate chains of post-quantum signatures
/// included, a flight is tens of kilobytes; past this the server is not finishing its handshake.
pub const MAX_FLIGHT_LEN: usize = 1 << 20;

/// [`Config::max_response_len`] by default: 16 MiB of relayed response.
pub const MAX_RESPONSE_LEN: usize = 1 << 24;

/// The largest [`Config::max_response_len`]: the relayed response is one frame on a link
/// ([`crate::net::MAX_TCP_FRAME`]), with room left for the frame's own bytes.
pub const MAX_RESPONSE_CEILING: usize = crate::net::MAX_TCP_FRAME / 2;

/// The [`Config::max_response_len`] a response limit of `max_records` records and `max_bytes`
/// bytes needs: every record within the limit and the one that crosses it
/// ([`pqtlsn_wire::records::committed_ceiling`], the bytes the fee is priced on), each relayed after
/// its four-byte length ([`crate::quorum::frame_records`]).
#[must_use]
pub fn response_ceiling(max_records: u32, max_bytes: u32) -> usize {
    let records = usize::try_from(max_records).unwrap_or(usize::MAX).saturating_add(1);
    let bytes = usize::try_from(pqtlsn_wire::records::committed_ceiling(max_bytes)).unwrap_or(usize::MAX);
    bytes.saturating_add(records.saturating_mul(4))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    pub group: NamedGroup,
    pub suite: CipherSuite,
    pub mode: Mode,
    pub engine: Engine,
    /// Run every link inside an ML-KEM-1024 / ML-DSA-87 authenticated encrypted channel.
    pub seal_links: bool,
    /// Size the offline preprocessing for request records up to this many plaintext bytes.
    pub max_request_len: usize,
    /// How many requests the session sends at most, each its own record of up to
    /// `max_request_len` bytes ([`pqtlsn_tls::request::check_requests`]): the preprocessing is made
    /// for that many records and their responses. Default 1; at most
    /// [`pqtlsn_tls::request::MAX_REQUESTS`]; more than one only under [`RequestSplit::Joint`].
    pub requests: u8,
    /// The response limit in records ([`pqtlsn_wire::records::over_limit`]): the prover stops
    /// reading at the first record that crosses it or [`Config::max_response_bytes`], keeps that
    /// record, and the commit rule exempts the stream from its `close_notify` requirement
    /// ([`crate::respcheck::commit_rule`]). Default `u32::MAX`: no limit.
    pub max_response_records: u32,
    /// The response limit in bytes of records as a buffer holds them (each `5 + payload`). Default
    /// `u32::MAX`: no limit.
    pub max_response_bytes: u32,
    /// The most bytes of response the session carries, as it is relayed to the seats
    /// ([`crate::quorum::frame_records`]: each protected record as received, after a four-byte
    /// length). The prover stops reading the server past it (the session fails rather than
    /// commit a cut response), and a seat refuses a relayed response longer than it. In the
    /// hello, so a seat admits the memory for it ([`crate::daemon::session_memory`]) and refuses
    /// more than it serves. Default [`MAX_RESPONSE_LEN`]; at most [`MAX_RESPONSE_CEILING`].
    pub max_response_len: usize,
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
    /// Where request bytes are encrypted ([`crate::keyupdate`]). With a split, `max_request_len`
    /// sizes only the part through the last private byte. The seats sealing the tail unchecked
    /// ([`RequestSplit::KeyUpdate`]) are refused in the two-party mode, and in a quorum unless
    /// [`Config::wire_seat`] names the seat it trusts for request binding ([`split_allowed`]); the
    /// prover-held tail runs anywhere but the resumption engine.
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
    /// they saw relayed ([`table::Release::Relayed`], default), or after an application fixed the
    /// response commitment for the statement ([`table::Release::Deferred`], [`crate::release`]).
    /// Named in the signed statement's kind.
    pub release: table::Release,
    /// Whether the prover and the seat check the server's records in the computation before the
    /// prover commits ([`crate::respcheck`]): every record's tag, its content type, and under
    /// [`ResponseCheck::TagsAndClose`] a final `close_notify`. Deferred, two parties,
    /// `TLS_CHACHA20_POLY1305_SHA256` or `TLS_AES_128_GCM_SHA256`. Default [`ResponseCheck::Off`];
    /// an application may require it.
    pub response_check: ResponseCheck,
    /// When the session learns what it is for ([`BindAt`]). Default [`BindAt::Hello`].
    pub bind: BindAt,
}

/// When a session is bound to what it is for: the application context, the server, the request
/// templates, the response check and the response limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum BindAt {
    /// Before anything runs: the configuration and the hello name them and the session id hashes
    /// them. The cold path.
    #[default]
    Hello = 0,
    /// By one [`Binding`] before the handshake ([`SessionParty::bind`]): links, base OTs,
    /// preprocessing, key generation and the stages garbled ahead run first, for no request in
    /// particular (a prepared session). None of them takes the context or the server as an input.
    /// The release order is not among the late values: it shapes the application stage, which is
    /// garbled ahead, so the configuration fixes it and the binding restates it.
    Message = 1,
}

impl BindAt {
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Hello),
            1 => Some(Self::Message),
            _ => None,
        }
    }
}

/// What a prepared session ([`BindAt::Message`]) is bound to, once, before its handshake. Both
/// parties replace the session id by [`Binding::session_id`], so every commitment, relay digest
/// and statement made after it names these values and the prepared session they were given to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// [`Config::context`].
    pub context: [u8; 32],
    /// [`pqtlsn_tls::request::requests_digest`] of the list of requests this session will
    /// encrypt.
    pub template: [u8; 32],
    /// The release order, which must be the one the session was prepared under.
    pub release: table::Release,
    /// [`Config::response_check`].
    pub response_check: ResponseCheck,
    /// [`Config::max_response_records`].
    pub max_response_records: u32,
    /// [`Config::max_response_bytes`].
    pub max_response_bytes: u32,
    pub server_name: String,
}

impl Binding {
    /// Version of [`Binding::encode`].
    pub const VERSION: u8 = 2;

    /// `VERSION, context (32), template (32), release (1), response check (1), max response
    /// records (4, BE), max response bytes (4, BE), len (1), server name`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![Self::VERSION];
        v.extend_from_slice(&self.context);
        v.extend_from_slice(&self.template);
        v.push(self.release as u8);
        v.push(self.response_check as u8);
        v.extend_from_slice(&self.max_response_records.to_be_bytes());
        v.extend_from_slice(&self.max_response_bytes.to_be_bytes());
        v.push(u8::try_from(self.server_name.len()).unwrap_or(u8::MAX));
        v.extend_from_slice(self.server_name.as_bytes());
        v
    }

    /// [`Binding::encode`] read back: exactly those bytes, or `None`.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 76 || b[0] != Self::VERSION || b.len() != 76 + usize::from(b[75]) {
            return None;
        }
        let server_name = String::from_utf8(b[76..].to_vec()).ok()?;
        let this = Self {
            context: b[1..33].try_into().ok()?,
            template: b[33..65].try_into().ok()?,
            release: table::Release::from_byte(b[65])?,
            response_check: ResponseCheck::from_byte(b[66])?,
            max_response_records: u32::from_be_bytes(b[67..71].try_into().ok()?),
            max_response_bytes: u32::from_be_bytes(b[71..75].try_into().ok()?),
            server_name,
        };
        (this.encode() == b).then_some(this)
    }

    /// The session id after the bind: a hash of the prepared session's id (which names the
    /// configuration, both parties' keys and both nonces) and this binding.
    #[must_use]
    pub fn session_id(&self, prepared: &[u8; 32]) -> [u8; 32] {
        let b = self.encode();
        sha3_256_parts(&[b"pqtlsn/bind/v1", prepared, &(b.len() as u32).to_be_bytes(), &b])
    }

    /// The configuration of a session prepared under `prepared` once bound here: its context,
    /// response check and response limits, and the relay ceiling those limits need
    /// ([`response_ceiling`]), as a session bound at its hello for the same limits runs. The ceiling
    /// may not exceed the one the prepared session's hello carried, which is what its seat booked;
    /// a binding that declares no limit (both `u32::MAX`) keeps that one. Every other value is the
    /// preparation's.
    ///
    /// # Errors
    ///
    /// A binding whose limits need a larger ceiling than the prepared session carries.
    pub fn bound_config(&self, prepared: &Config) -> core::result::Result<Config, &'static str> {
        let mut cfg = *prepared;
        cfg.context = self.context;
        cfg.response_check = self.response_check;
        cfg.max_response_records = self.max_response_records;
        cfg.max_response_bytes = self.max_response_bytes;
        let ceiling = response_ceiling(self.max_response_records, self.max_response_bytes);
        if ceiling <= prepared.max_response_len {
            cfg.max_response_len = ceiling;
        } else if (self.max_response_records, self.max_response_bytes) != (u32::MAX, u32::MAX) {
            return Err(LIMITS_BEYOND_PREPARATION);
        }
        Ok(cfg)
    }
}

/// Why [`Binding::bound_config`] refuses a binding.
pub const LIMITS_BEYOND_PREPARATION: &str = "the binding's response limits need more relayed response than the prepared session carries";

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
            requests: 1,
            max_response_records: u32::MAX,
            max_response_bytes: u32::MAX,
            max_response_len: MAX_RESPONSE_LEN,
            context: [0; 32],
            rho: crate::triple::RHO,
            request_split: RequestSplit::Joint,
            wire_seat: None,
            release: table::Release::Relayed,
            response_check: ResponseCheck::Off,
            bind: BindAt::Hello,
        }
    }

    /// Who saw the request reach the server, as the seats sign it.
    #[must_use]
    pub fn request_binding(&self) -> crate::relay::RequestBinding {
        self.wire_seat.map_or(crate::relay::RequestBinding::Prover, crate::relay::RequestBinding::Seat)
    }

    /// The configuration on the axes of the notary's table ([`pqtlsn_wire::table::Session`]).
    #[must_use]
    pub fn axes(&self) -> table::Session {
        table::Session {
            engine: match self.engine {
                Engine::Authenticated => table::Engine::Authenticated,
                Engine::Asymmetric => table::Engine::Asymmetric,
                Engine::Resumption => table::Engine::Resumption,
            },
            suite: match self.suite {
                CipherSuite::Aes128GcmSha256 => table::Suite::Aes128GcmSha256,
                CipherSuite::Aes256GcmSha384 => table::Suite::Aes256GcmSha384,
                CipherSuite::ChaCha20Poly1305Sha256 => table::Suite::ChaCha20Poly1305Sha256,
            },
            group: match self.group {
                NamedGroup::MlKem768 => table::Group::MlKem768,
                NamedGroup::MlKem1024 => table::Group::MlKem1024,
                NamedGroup::X25519MlKem768 => table::Group::X25519MlKem768,
            },
            parties: match self.mode {
                Mode::TwoParty => table::Parties::TwoParty,
                Mode::Quorum { .. } => table::Parties::Quorum,
            },
            split: table::Split::from_byte(self.request_split.id()).expect("every request split has its byte in the table"),
            binding: if self.wire_seat.is_some() { table::Binding::Seat } else { table::Binding::Prover },
            release: self.release,
            check: match self.response_check {
                ResponseCheck::Off => table::Check::Off,
                ResponseCheck::Tags => table::Check::Tags,
                ResponseCheck::TagsAndClose => table::Check::TagsAndClose,
            },
            bind: match self.bind {
                BindAt::Hello => table::BindAt::Hello,
                BindAt::Message => table::BindAt::Message,
            },
        }
    }

    /// The parameters a configuration is refused for, whatever it combines: the quorum's size and
    /// threshold, the index of the seat holding the connection, `rho`.
    ///
    /// # Errors
    ///
    /// Why the parameters are refused.
    pub fn check_parameters(&self) -> std::result::Result<(), &'static str> {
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
        if self.rho > 128 {
            return Err("rho above 128");
        }
        if self.requests == 0 || usize::from(self.requests) > pqtlsn_tls::request::MAX_REQUESTS {
            return Err("a session sends 1 to MAX_REQUESTS requests");
        }
        // A list is one record per request; a split cuts the one request's record.
        if self.requests > 1 && self.request_split != RequestSplit::Joint {
            return Err("a session of several requests sends each as one joint record: no request split");
        }
        if self.max_response_len > MAX_RESPONSE_CEILING {
            return Err("max_response_len above the ceiling one relayed frame carries");
        }
        // `rho` sizes the authenticated engine's triple bucketing; the garble-then-prove engines
        // make no triples, so another value there would be a setting that changes nothing.
        if self.engine != Engine::Authenticated && self.rho != crate::triple::RHO {
            return Err("rho is the authenticated engine's parameter: the garble-then-prove engines make no triples");
        }
        Ok(())
    }

    /// The rule of the table of combinations that refuses this configuration, if one does
    /// ([`table::session`]): the seat's hello sends its name, so the prover reports the rule's
    /// message.
    #[must_use]
    pub fn refused_by(&self) -> Option<table::Rule> {
        table::session(&self.axes()).err()
    }

    /// Everything a configuration is refused for by itself, checked before anything runs by every
    /// entry point ([`Session::unprepared`], [`crate::remote`] on both sides, [`crate::mesh`]):
    /// its parameters ([`Config::check_parameters`]), then its combination of settings, which is
    /// not decided here but by the notary's table ([`table::session`]; the reasons for each rule
    /// are with the rule there).
    ///
    /// # Errors
    ///
    /// Why the configuration is refused.
    pub fn check(&self) -> std::result::Result<(), &'static str> {
        self.check_parameters()?;
        self.refused_by().map_or(Ok(()), |rule| Err(rule.why()))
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

/// Whether the configuration may split a request at a key update. A prover-held tail
/// ([`RequestSplit::ProverTail`]: no seat holds `CATS_1`) may, subject to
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
    !matches!(cfg.refused_by(), Some(table::Rule::SeatTailOneSeat | table::Rule::SeatTailUnnamedSeat))
}
