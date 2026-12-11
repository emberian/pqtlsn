//! Which combinations exist: the one table every component decides by.
//!
//! A request varies on three groups of axes:
//!
//! * its POLICY, fixed in the request account at `CreateRequest` ([`Request`]): [`Mode`],
//!   [`Disclosure`], [`Shape`], [`Check`], [`ProverPay`];
//! * the SESSION a prover and its seats run for it ([`Session`]): [`Engine`], [`KeyExchange`],
//!   [`Suite`], [`Group`], [`Parties`], [`Split`], [`Binding`], [`Keygen`], [`Release`], the check
//!   it runs, [`BindAt`];
//! * the DEPLOYMENT that carries the session ([`Deployment`]): [`SeatKind`], [`Transport`],
//!   [`TxFormat`].
//!
//! Every combination has exactly one verdict ([`verdict`]): supported, or refused by one [`Rule`],
//! which names who refuses it ([`Rule::by`]), at which point of a request's life ([`Rule::at`]) and
//! with which message ([`Rule::why`]). A rule sits at the earliest point where every axis it reads
//! is known: a rule about the policy alone at [`At::Create`], a rule that reads the session at
//! [`At::Hello`]. The functions are what each point can evaluate:
//!
//! | point | knows | function | who calls it |
//! |---|---|---|---|
//! | `CreateRequest` | the policy | [`request`] | the program (authoritative), the requester's client and page before they send |
//! | `Claim` | the policy | [`request`], [`servable_by`] | a pool prover's daemon before it claims and bonds |
//! | the hello | policy, session, deployment | [`session`], [`serve`], [`deploy`] | the prover before it dials; the seat before any work (authoritative), of the deployment its own half ([`seat_serves`]: it knows its kind, the prover how it reaches it) |
//! | `Commit` | policy, the statement | [`serve`] on [`Session::of_statement`] | the program, as the backstop: nothing is first refused here |
//!
//! Two properties make the points agree, both checked by this module's tests over every
//! combination: a policy [`request`] accepts has a session [`serve`] accepts (no policy that can
//! be created is unservable), and a chain-ordered session [`session`] accepts serves some policy
//! (no seat runs a session the program will refuse). Both are about these axes and nothing else.
//! The table does not read a request's queries, fees or deadline, so a servable policy does not
//! make a request one a session can conclude: a fact whose queries do not fit its predicate (a
//! decimal bound over a string, a subject outside the value's object) has a servable policy. The
//! program refuses that one at `CreateRequest` too, by the rule that reads its queries
//! (`pqtlsn_sol_extract::Query::serves_fact`), not by this table.
//!
//! No component keeps a rule of its own about which combinations exist. The callers of this
//! module: `pqtlsn_mpc::session::Config::check` ([`session`], both parties);
//! `pqtlsn_mpc::chain::Registration::refusal` ([`serve`], the seat's admission of a request
//! account and the prover's before it dials); the seat's hello (`pqtlsn_mpc::remote`: those two
//! and [`seat_serves`] for the kind of seat it is); the program's `create_request` ([`request`])
//! and `check_statement` ([`serve`]); the prover's `notarize` ([`deploy`], before it dials); the
//! requester's clients before they send a `CreateRequest` (`pqtlsn prove`, `pqtlsn-sol`:
//! [`request`]); the prover daemon's `servable` ([`request`], [`servable_by`]).
//! `cargo run -p pqtlsn-sol-wire --example combos` prints the table for `docs/` and as JSON for
//! the pages: the explorer shows a request's row of it; the prove page asks for one policy,
//! which a test of its bridge holds to the table. What a daemon's operator switches off
//! (`NotaryLimits`) and the request's other terms (fees, the deadline, the server, the
//! queries) are not combinations and are not here. A new axis value is added here, with its
//! rules, and nowhere else.

/// Declares an axis: a fieldless enum with every value ([`ALL`](Self::ALL)) and its name.
macro_rules! axis {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $n:literal => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        pub enum $name { $($(#[$vm])* $v = $n),+ }
        impl $name {
            /// Every value of the axis.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];
            /// The value's name in the printed table and the pages' JSON.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$v => $text),+ }
            }
            /// The value with this byte ([`Self`] `as u8`).
            #[must_use]
            pub const fn from_byte(b: u8) -> Option<Self> {
                match b { $($n => Some(Self::$v),)+ _ => None }
            }
        }
    };
}

axis! {
    /// Who commits the response (`account::request::MODE`).
    Mode {
        /// Any prover claims it, is paid the prover fee, and reads the request from the account.
        Pool = 0 => "pool",
        /// The requester is its own prover.
        SelfProving = 1 => "self",
    }
}

axis! {
    /// What of the response reaches the chain (`account::request::DISCLOSURE`, and under a fact
    /// whether its policy has the subject flag; the number of queries follows from it).
    Disclosure {
        /// The seat releases the masked secret; the program decrypts and extracts every query.
        Full = 0 => "full",
        /// One predicate of one field, proved to the seat; nothing is decrypted (one query).
        Fact = 1 => "fact",
        /// A fact about a subject the response names (two queries: the value, the subject).
        FactWithSubject = 2 => "fact+subject",
    }
}

axis! {
    /// How the request may be sent (`account::request::REQUEST_SHAPE`).
    Shape {
        /// One request record made inside the computation.
        Joint = 0 => "joint",
        /// After a client `KeyUpdate` the seat seals the rest and proves its keystream to the prover.
        ProvedTail = 1 => "proved-tail",
        /// After the `KeyUpdate`, a private body the prover seals alone.
        ProverTail = 2 => "prover-tail",
    }
}

axis! {
    /// The response check (`account::request::CHECK`; a session's is the check it runs).
    Check {
        Off = 0 => "off",
        /// Every record's tag and content type.
        Tags = 1 => "tags",
        /// And a final authenticated `close_notify`.
        TagsAndClose = 3 => "tags+close",
    }
}

axis! {
    /// When the prover is paid (`account::request::PROVER_PAY`).
    ProverPay {
        OnAnswer = 0 => "on-answer",
        OnMatch = 1 => "on-match",
    }
}

axis! {
    /// The evaluation core (`pqtlsn_mpc::session::Engine::id`).
    Engine {
        Authenticated = 1 => "authenticated",
        Asymmetric = 2 => "asymmetric",
        Resumption = 5 => "resumption",
    }
}

axis! {
    /// Who holds the key-exchange secret (`pqtlsn_mpc::split_hybrid::KeyExchange`).
    KeyExchange {
        Shared = 0 => "shared",
        SplitHybrid = 1 => "split-hybrid",
    }
}

axis! {
    /// The TLS 1.3 cipher suite (the low byte of its code point, `0x13xx`).
    Suite {
        Aes128GcmSha256 = 1 => "TLS_AES_128_GCM_SHA256",
        Aes256GcmSha384 = 2 => "TLS_AES_256_GCM_SHA384",
        ChaCha20Poly1305Sha256 = 3 => "TLS_CHACHA20_POLY1305_SHA256",
    }
}

axis! {
    /// The TLS 1.3 key-exchange group.
    Group {
        MlKem768 = 0 => "MLKEM768",
        MlKem1024 = 1 => "MLKEM1024",
        X25519MlKem768 = 2 => "X25519MLKEM768",
    }
}

axis! {
    /// How many seats compute with the prover (their number and threshold are parameters, checked
    /// where they are set: `0 < t <= N <= 4`, `2t > N`).
    Parties {
        TwoParty = 0 => "one-seat",
        Quorum = 1 => "quorum",
    }
}

axis! {
    /// Where request bytes are encrypted: the statement's split byte
    /// (`pqtlsn_mpc::keyupdate::RequestSplit::id`). `Ask`: the client's `KeyUpdate` asks the server
    /// to update its keys too.
    Split {
        Joint = 0 => "joint",
        SeatTail = 1 => "seat-tail",
        SeatTailAsk = 2 => "seat-tail+ask",
        ProvedTail = 3 => "proved-tail",
        ProvedTailAsk = 4 => "proved-tail+ask",
        ProverTail = 5 => "prover-tail",
        ProverTailAsk = 6 => "prover-tail+ask",
    }
}

axis! {
    /// Who held the connection to the server (the statement's request-binding byte is 0 for the
    /// prover, the seat's index otherwise).
    Binding {
        Prover = 0 => "prover",
        Seat = 1 => "seat",
    }
}

axis! {
    /// How the ML-KEM secret is sampled (`pqtlsn_mpc::session::Keygen`).
    Keygen {
        Exact = 0 => "exact",
        SplitCbd1 = 1 => "split-cbd1",
    }
}

axis! {
    /// When the seats release (`statement::Release`).
    Release {
        /// Off-chain: after a certificate naming the response the seats saw relayed.
        Relayed = 0 => "relayed",
        /// For a request account: after the response commitment is on-chain.
        ChainOrdered = 1 => "chain-ordered",
    }
}

axis! {
    /// When a session learns what it is for (`pqtlsn_mpc::session::BindAt`).
    BindAt {
        Hello = 0 => "hello",
        /// A prepared session, bound by one message before its handshake.
        Message = 1 => "message",
    }
}

axis! {
    /// What runs the seat.
    SeatKind {
        /// `pqtlsn notary-daemon` (or the notary in the prover's process), its limits its operator's.
        Daemon = 0 => "daemon",
        /// The daemon in an attested TD image (`docs/RUNNING_AN_ATTESTED_SEAT.md`).
        Attested = 1 => "attested",
        /// A browser tab (`seat/web`): the limits are the build's, with no switches.
        Browser = 2 => "browser",
    }
}

axis! {
    /// What carries the prover-to-seat link.
    Transport {
        /// Both parties in one process (tests, demos, `notarize-2pc` without `--notary`).
        InProcess = 0 => "in-process",
        Tcp = 1 => "tcp",
        Relay = 2 => "relay",
        WebRtcDirect = 3 => "webrtc-direct",
        WebTransport = 4 => "webtransport",
        Wss = 5 => "wss",
    }
}

axis! {
    /// The Solana transaction format of the request's instructions.
    TxFormat {
        Legacy = 0 => "legacy",
        /// SIMD-0385, up to 4,096 bytes.
        V1 = 1 => "v1",
    }
}

impl Disclosure {
    /// `account::request::DISCLOSURE` (0 full, 1 fact).
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::Fact | Self::FactWithSubject => 1,
        }
    }
    /// How many queries a request of this disclosure asks at least and at most.
    #[must_use]
    pub const fn queries(self) -> (u8, u8) {
        match self {
            Self::Full => (1, crate::account::request::MAX_QUERIES as u8),
            Self::Fact => (1, 1),
            Self::FactWithSubject => (2, 2),
        }
    }
    /// From the account's disclosure byte and its fact policy's subject flag.
    #[must_use]
    pub const fn of(disclosure: u8, fact_subject: bool) -> Option<Self> {
        match (disclosure, fact_subject) {
            (0, false) => Some(Self::Full),
            (1, false) => Some(Self::Fact),
            (1, true) => Some(Self::FactWithSubject),
            _ => None,
        }
    }
}

impl Check {
    /// Whether a session running `self` runs at least the check `demanded`.
    #[must_use]
    pub const fn covers(self, demanded: Self) -> bool {
        self as u8 & demanded as u8 == demanded as u8
    }
}

impl Suite {
    /// The TLS code point.
    #[must_use]
    pub const fn id(self) -> u16 {
        0x1300 | self as u16
    }
    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        if id >> 8 == 0x13 {
            Self::from_byte(id as u8)
        } else {
            None
        }
    }
    const fn sha256(self) -> bool {
        !matches!(self, Self::Aes256GcmSha384)
    }
}

impl Group {
    /// The TLS code point.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::MlKem768 => 0x0201,
            Self::MlKem1024 => 0x0202,
            Self::X25519MlKem768 => 0x11ec,
        }
    }
    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0201 => Some(Self::MlKem768),
            0x0202 => Some(Self::MlKem1024),
            0x11ec => Some(Self::X25519MlKem768),
            _ => None,
        }
    }
}

impl Split {
    /// The request shape this split is, or `None` for the seat-sealed tail no request allows.
    #[must_use]
    pub const fn shape(self) -> Option<Shape> {
        match self {
            Self::Joint => Some(Shape::Joint),
            Self::SeatTail | Self::SeatTailAsk => None,
            Self::ProvedTail | Self::ProvedTailAsk => Some(Shape::ProvedTail),
            Self::ProverTail | Self::ProverTailAsk => Some(Shape::ProverTail),
        }
    }
    /// The client's `KeyUpdate` asks the server to update its keys.
    #[must_use]
    pub const fn asks(self) -> bool {
        matches!(self, Self::SeatTailAsk | Self::ProvedTailAsk | Self::ProverTailAsk)
    }
}

/// The statement's engine byte for a core and a key exchange
/// (`pqtlsn_mpc::split_hybrid::KeyExchange::engine_byte`): 1 and 2 shared, 3 and 4 split, 5 the
/// resumption engine.
#[must_use]
pub const fn engine_byte(engine: Engine, kx: KeyExchange) -> u8 {
    match kx {
        KeyExchange::Shared => engine as u8,
        KeyExchange::SplitHybrid => engine as u8 + 2,
    }
}

/// The core and key exchange an engine byte names.
#[must_use]
pub const fn engine_of_byte(b: u8) -> Option<(Engine, KeyExchange)> {
    match b {
        1 => Some((Engine::Authenticated, KeyExchange::Shared)),
        2 => Some((Engine::Asymmetric, KeyExchange::Shared)),
        3 => Some((Engine::Authenticated, KeyExchange::SplitHybrid)),
        4 => Some((Engine::Asymmetric, KeyExchange::SplitHybrid)),
        5 => Some((Engine::Resumption, KeyExchange::Shared)),
        _ => None,
    }
}

/// A request account's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub mode: Mode,
    pub disclosure: Disclosure,
    pub shape: Shape,
    pub check: Check,
    pub prover_pay: ProverPay,
}

impl Request {
    /// From the bytes of a `CreateRequest` or a request account; `None` for a byte no axis has.
    #[must_use]
    pub const fn of(mode: u8, disclosure: u8, fact_subject: bool, shape: u8, check: u8, prover_pay: u8) -> Option<Self> {
        match (
            Mode::from_byte(mode),
            Disclosure::of(disclosure, fact_subject),
            Shape::from_byte(shape),
            Check::from_byte(check),
            ProverPay::from_byte(prover_pay),
        ) {
            (Some(mode), Some(disclosure), Some(shape), Some(check), Some(prover_pay)) => Some(Self { mode, disclosure, shape, check, prover_pay }),
            _ => None,
        }
    }

    /// The policy of a request account of the current layout (`account::request`), or `None` for
    /// an account too short or holding a byte no axis has.
    #[must_use]
    pub fn read(account: &[u8]) -> Option<Self> {
        use crate::account::request as rq;
        if account.len() < rq::HEAD_LEN {
            return None;
        }
        let subject = account[rq::FACT_POLICY] & crate::fact::SUBJECT_FLAG != 0;
        Self::of(account[rq::MODE], account[rq::DISCLOSURE], subject, account[rq::REQUEST_SHAPE], account[rq::CHECK], account[rq::PROVER_PAY])
    }
}

/// A session's configuration, as far as combinations go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub engine: Engine,
    pub key_exchange: KeyExchange,
    pub suite: Suite,
    pub group: Group,
    pub parties: Parties,
    pub split: Split,
    pub binding: Binding,
    pub keygen: Keygen,
    pub release: Release,
    /// The response check the session runs.
    pub check: Check,
    pub bind: BindAt,
}

impl Session {
    /// The session a statement describes, for the program at `Commit`. A statement does not say how
    /// the key was sampled, when the session was bound or which check it ran; those are given the
    /// values under which no rule refuses more than the statement can show (`demanded` is the
    /// request's check: a session that served it ran at least that). `None` for a byte no axis has.
    #[must_use]
    pub const fn of_statement(st: &crate::statement::Statement, demanded: Check) -> Option<Self> {
        match (
            engine_of_byte(st.engine),
            Suite::from_id(st.suite),
            Group::from_id(st.group),
            Split::from_byte(st.split),
            Release::from_byte(st.release as u8),
        ) {
            (Some((engine, key_exchange)), Some(suite), Some(group), Some(split), Some(release)) => Some(Self {
                engine,
                key_exchange,
                suite,
                group,
                parties: if st.seats == 1 && st.threshold == 1 { Parties::TwoParty } else { Parties::Quorum },
                split,
                binding: if st.binding == 0 { Binding::Prover } else { Binding::Seat },
                keygen: Keygen::Exact,
                release,
                check: demanded,
                bind: BindAt::Hello,
            }),
            _ => None,
        }
    }
}

/// What carries a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub seat: SeatKind,
    pub transport: Transport,
    pub tx: TxFormat,
}

/// One combination: a session and its deployment, for a request account (`Some`) or off-chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Combination {
    pub request: Option<Request>,
    pub session: Session,
    pub deployment: Deployment,
}

/// Who refuses: the party whose refusal the others cannot get around. Parties that could know
/// earlier apply the same rule first, to spare themselves ([`Rule::at`]'s table in the module text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// The Solana program.
    Program,
    /// The seat, at its hello, before any work (and the prover's own configuration check before
    /// it dials: both run [`session`]).
    Seat,
    /// The prover, before it dials or claims.
    Prover,
}

impl Who {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::Seat => "seat",
            Self::Prover => "prover",
        }
    }
}

/// The point of a request's life at which a rule refuses: the earliest at which every axis it
/// reads is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum At {
    /// `CreateRequest`: before anything is funded.
    Create,
    /// The hello: after a claim (a pool prover's bond is posted), before any link, OT or
    /// preprocessing, before a Jorts leaf or an RPC read is spent on the session.
    Hello,
}

impl At {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Create => "CreateRequest",
            Self::Hello => "hello",
        }
    }
}

/// Declares the rules: each a refusal with who, where and the message.
macro_rules! rules {
    ($($(#[$m:meta])* $v:ident: $who:ident @ $at:ident => $why:literal),+ $(,)?) => {
        /// Why a combination does not exist. One rule per reason; [`verdict`] names the first
        /// that applies, in the order of this list.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Rule { $($(#[$m])* $v),+ }
        impl Rule {
            pub const ALL: &'static [Self] = &[$(Self::$v),+];
            /// The rule's name in the printed table and the pages' JSON.
            #[must_use]
            pub const fn name(self) -> &'static str { match self { $(Self::$v => stringify!($v)),+ } }
            #[must_use]
            pub const fn by(self) -> Who { match self { $(Self::$v => Who::$who),+ } }
            #[must_use]
            pub const fn at(self) -> At { match self { $(Self::$v => At::$at),+ } }
            /// The message the refuser gives.
            #[must_use]
            pub const fn why(self) -> &'static str { match self { $(Self::$v => $why),+ } }
        }
    };
}

rules! {
    // The policy alone: `CreateRequest`.
    /// A fact opens nothing on-chain, so no committed record could be judged.
    CheckedFact: Program @ Create => "a response check needs the response disclosed: under a fact nothing is opened on-chain to judge",
    /// `MODE_SELF` has no prover fee.
    SelfPaysNoProver: Program @ Create => "a self-proving request has no prover to pay: its prover-pay rule is on-answer",
    /// A pool prover is a stranger: a tail would let it (or, proved, the seat) choose the
    /// question's body.
    PoolTail: Program @ Create => "a pool request is joint: a tail would let a stranger choose the request's body",
    /// A fact is about the credential that fetched it, which is the requester's own.
    PoolFact: Program @ Create => "a pool request discloses the response: a fact is about the requester's own credential, so it is self-proving only",
    /// The fact proof is built for a joint request.
    FactTail: Program @ Create => "a fact is proved about a joint request",

    // The session alone: the hello.
    SeatTailOneSeat: Seat @ Hello => "a key-update split needs a quorum: with one notary, the notary alone seals the request after the split",
    SeatTailUnnamedSeat: Seat @ Hello => "a key-update split in a quorum needs the seat holding the server connection named",
    ProvedTailProfile: Seat @ Hello => "a proved tail is two-party, under the asymmetric engine, TLS_CHACHA20_POLY1305_SHA256, the prover holding the connection",
    GarbleThenProveOneSeat: Seat @ Hello => "the garble-then-prove engines serve the two-party mode only",
    ResumptionProfile: Seat @ Hello => "the resumption engine runs TLS_CHACHA20_POLY1305_SHA256 with a joint request",
    ResumptionSplitHybrid: Seat @ Hello => "the resumption engine has no shared key exchange to split",
    SplitHybridOneSeat: Seat @ Hello => "the split-hybrid key exchange is for two parties",
    SplitHybridGroup: Seat @ Hello => "the split-hybrid key exchange needs X25519MLKEM768",
    SplitHybridHash: Seat @ Hello => "the split-hybrid key exchange is implemented for SHA-256 suites",
    SplitCbd1Profile: Seat @ Hello => "split CBD_1 key generation is for a key shared by two parties",
    ChainOneSeat: Seat @ Hello => "chain-ordered release has one seat: Mode::TwoParty",
    ChainEngine: Seat @ Hello => "chain-ordered release needs the authenticated or the asymmetric engine",
    ChainKeyExchange: Seat @ Hello => "chain-ordered release needs the key exchange shared",
    ChainBinding: Seat @ Hello => "chain-ordered release needs the request made by the computation, a proved tail, or a prover-held tail, sent by the prover",
    /// The program opens records with ChaCha20-Poly1305 and nothing else.
    ChainSuite: Seat @ Hello => "chain-ordered release runs TLS_CHACHA20_POLY1305_SHA256: the program opens no other suite",
    CheckProfile: Seat @ Hello => "the response check runs in a chain-ordered TLS_CHACHA20_POLY1305_SHA256 session",
    /// The check reads every record under the first application secret, as `Open` does; a server
    /// that honours the ask answers under the next.
    CheckAsksServer: Seat @ Hello => "the response check reads under the first application secret: a split that asks the server to update its keys could never commit",
    PreparedOneSeat: Seat @ Hello => "a session bound by a message has one seat: Mode::TwoParty",
    PreparedResumption: Seat @ Hello => "the resumption engine fetches its ticket from the server before key generation: it binds at the hello",
    PreparedSeatConnection: Seat @ Hello => "a seat holding the server connection opens it at the hello: it binds at the hello",

    // A session for a request: the hello (and `Commit`, the backstop).
    RequestNeedsChainOrder: Seat @ Hello => "a session for a request account is chain-ordered",
    ChainOrderNeedsRequest: Seat @ Hello => "a chain-ordered session is for a request account",
    ShapeMismatch: Seat @ Hello => "the request account's shape does not allow this request split",
    FactEngine: Seat @ Hello => "a fact is proved under the asymmetric engine",
    CheckNotRun: Seat @ Hello => "the request account demands a response check this session does not run",

    // The deployment: the hello.
    BrowserTail: Seat @ Hello => "a browser seat serves joint requests: tail not served",
    BrowserSplitHybrid: Seat @ Hello => "a browser seat serves the shared key exchange: key exchange not served",
    BrowserConnection: Seat @ Hello => "a browser seat cannot hold the server connection: connection not held",
    /// A tab holds no session that has no request yet (`NotaryLimits::prepared` is a daemon's).
    BrowserPrepared: Seat @ Hello => "a browser seat holds no prepared sessions: prepare not served",
    BrowserOneSeat: Prover @ Hello => "a browser seat is a session's one seat",
    BrowserTransport: Prover @ Hello => "a browser seat is reached over WebRTC Direct, WebTransport, wss or a relay",
    NativeTransport: Prover @ Hello => "a daemon seat is reached over TCP (or runs in the prover's process)",
    AttestedOneSeat: Seat @ Hello => "an attested seat is a session's one seat",
    AttestedTransport: Prover @ Hello => "an attested seat is reached over TCP",
}

/// The verdict on a request's policy: what `CreateRequest` takes.
pub const fn request(r: &Request) -> Result<(), Rule> {
    let fact = !matches!(r.disclosure, Disclosure::Full);
    let joint = matches!(r.shape, Shape::Joint);
    if !matches!(r.check, Check::Off) && fact {
        return Err(Rule::CheckedFact);
    }
    match r.mode {
        Mode::SelfProving => {
            if !matches!(r.prover_pay, ProverPay::OnAnswer) {
                return Err(Rule::SelfPaysNoProver);
            }
        }
        Mode::Pool => {
            if !joint {
                return Err(Rule::PoolTail);
            }
            if fact {
                return Err(Rule::PoolFact);
            }
        }
    }
    if fact && !joint {
        return Err(Rule::FactTail);
    }
    Ok(())
}

/// The verdict on a session's configuration by itself, on or off the chain path: what
/// `pqtlsn_mpc::session::Config::check` refuses of combinations (it also checks the parameters:
/// seat count and threshold, the wire seat's index, `rho`).
pub const fn session(s: &Session) -> Result<(), Rule> {
    let two = matches!(s.parties, Parties::TwoParty);
    let chacha = matches!(s.suite, Suite::ChaCha20Poly1305Sha256);
    let seat_holds = matches!(s.binding, Binding::Seat);
    let split_kx = matches!(s.key_exchange, KeyExchange::SplitHybrid);
    if matches!(s.split, Split::SeatTail | Split::SeatTailAsk) {
        if two {
            return Err(Rule::SeatTailOneSeat);
        }
        if !seat_holds {
            return Err(Rule::SeatTailUnnamedSeat);
        }
    }
    if matches!(s.split, Split::ProvedTail | Split::ProvedTailAsk) && (!two || !matches!(s.engine, Engine::Asymmetric) || !chacha || seat_holds) {
        return Err(Rule::ProvedTailProfile);
    }
    if !matches!(s.engine, Engine::Authenticated) && !two {
        return Err(Rule::GarbleThenProveOneSeat);
    }
    if matches!(s.engine, Engine::Resumption) {
        if !chacha || !matches!(s.split, Split::Joint) {
            return Err(Rule::ResumptionProfile);
        }
        if split_kx {
            return Err(Rule::ResumptionSplitHybrid);
        }
    }
    if split_kx {
        if !two {
            return Err(Rule::SplitHybridOneSeat);
        }
        if !matches!(s.group, Group::X25519MlKem768) {
            return Err(Rule::SplitHybridGroup);
        }
        if !s.suite.sha256() {
            return Err(Rule::SplitHybridHash);
        }
    }
    if matches!(s.keygen, Keygen::SplitCbd1) && (!two || split_kx || matches!(s.engine, Engine::Resumption)) {
        return Err(Rule::SplitCbd1Profile);
    }
    let chain = matches!(s.release, Release::ChainOrdered);
    if chain {
        if !two {
            return Err(Rule::ChainOneSeat);
        }
        if matches!(s.engine, Engine::Resumption) {
            return Err(Rule::ChainEngine);
        }
        if split_kx {
            return Err(Rule::ChainKeyExchange);
        }
        if seat_holds {
            return Err(Rule::ChainBinding);
        }
        if !chacha {
            return Err(Rule::ChainSuite);
        }
    }
    if !matches!(s.check, Check::Off) {
        if !chain || !chacha {
            return Err(Rule::CheckProfile);
        }
        if s.split.asks() {
            return Err(Rule::CheckAsksServer);
        }
    }
    if matches!(s.bind, BindAt::Message) {
        if !two {
            return Err(Rule::PreparedOneSeat);
        }
        if matches!(s.engine, Engine::Resumption) {
            return Err(Rule::PreparedResumption);
        }
        if seat_holds {
            return Err(Rule::PreparedSeatConnection);
        }
    }
    Ok(())
}

/// The verdict on session `s` serving a request of policy `r` ([`request`] and [`session`] being
/// satisfied): what the seat requires at its hello, the prover before it dials, and the program at
/// `Commit` of the statement ([`Session::of_statement`]).
pub const fn serves(r: &Request, s: &Session) -> Result<(), Rule> {
    if !matches!(s.release, Release::ChainOrdered) {
        return Err(Rule::RequestNeedsChainOrder);
    }
    match s.split.shape() {
        Some(shape) if shape as u8 == r.shape as u8 => {}
        _ => return Err(Rule::ShapeMismatch),
    }
    if !matches!(r.disclosure, Disclosure::Full) && !matches!(s.engine, Engine::Asymmetric) {
        return Err(Rule::FactEngine);
    }
    if !s.check.covers(r.check) {
        return Err(Rule::CheckNotRun);
    }
    Ok(())
}

/// [`request`], [`session`] and [`serves`], in that order: the whole verdict on a session for a
/// request.
pub const fn serve(r: &Request, s: &Session) -> Result<(), Rule> {
    if let Err(e) = request(r) {
        return Err(e);
    }
    if let Err(e) = session(s) {
        return Err(e);
    }
    serves(r, s)
}

/// The verdict on a deployment carrying session `s` ([`session`] being satisfied). A daemon's
/// operator may serve less than this (`NotaryLimits`: tails, the split key exchange and holding
/// the connection and holding prepared sessions are switches, off by default; engines and servers
/// are lists); those are the operator's refusals, each with its own message at the hello, not
/// combinations that do not exist. A browser seat has no switches: what it does not serve is in
/// the table.
pub const fn deploy(s: &Session, d: &Deployment) -> Result<(), Rule> {
    let two = matches!(s.parties, Parties::TwoParty);
    match d.seat {
        SeatKind::Browser => {
            if !two {
                return Err(Rule::BrowserOneSeat);
            }
            if !matches!(s.split, Split::Joint) {
                return Err(Rule::BrowserTail);
            }
            if matches!(s.key_exchange, KeyExchange::SplitHybrid) {
                return Err(Rule::BrowserSplitHybrid);
            }
            if matches!(s.binding, Binding::Seat) {
                return Err(Rule::BrowserConnection);
            }
            if matches!(s.bind, BindAt::Message) {
                return Err(Rule::BrowserPrepared);
            }
            if matches!(d.transport, Transport::InProcess | Transport::Tcp) {
                return Err(Rule::BrowserTransport);
            }
        }
        SeatKind::Daemon => {
            if !matches!(d.transport, Transport::InProcess | Transport::Tcp) {
                return Err(Rule::NativeTransport);
            }
        }
        SeatKind::Attested => {
            if !two {
                return Err(Rule::AttestedOneSeat);
            }
            if !matches!(d.transport, Transport::Tcp) {
                return Err(Rule::AttestedTransport);
            }
        }
    }
    Ok(())
}

/// The one verdict on a combination: `Ok`, or the first rule that refuses it, in the order of a
/// request's life (its policy, the session, the session for the policy, the deployment).
pub const fn verdict(c: &Combination) -> Result<(), Rule> {
    match &c.request {
        Some(r) => {
            if let Err(e) = serve(r, &c.session) {
                return Err(e);
            }
        }
        None => {
            if let Err(e) = session(&c.session) {
                return Err(e);
            }
            if matches!(c.session.release, Release::ChainOrdered) {
                return Err(Rule::ChainOrderNeedsRequest);
            }
        }
    }
    deploy(&c.session, &c.deployment)
}

/// The seat's half of [`deploy`]: whether a seat of kind `seat` serves session `s` at all, over
/// some transport the table has for that kind, or the rule that says why not. A seat asks this
/// of its own kind at the hello (`pqtlsn_mpc::remote::NotaryLimits::kind`), before any work; how
/// it is reached is the prover's half ([`deploy`], before it dials).
pub const fn seat_serves(s: &Session, seat: SeatKind) -> Result<(), Rule> {
    let transport = match seat {
        SeatKind::Browser => Transport::WebRtcDirect,
        SeatKind::Daemon | SeatKind::Attested => Transport::Tcp,
    };
    deploy(s, &Deployment { seat, transport, tx: TxFormat::Legacy })
}

/// Whether a prover that runs `engine` over `suite`, reaching a seat of kind `seat`, can serve a
/// request of policy `r` at all: some session [`serve`] accepts and a seat of that kind serves
/// ([`seat_serves`]) exists. A pool prover's daemon asks this before it claims (and bonds).
#[must_use]
pub fn servable_by(r: &Request, engine: Engine, seat: SeatKind) -> bool {
    Session::all().any(|s| s.engine == engine && serve(r, &s).is_ok() && seat_serves(&s, seat).is_ok())
}

/// What a property of a combination means for whoever relies on its answer: whose collusion (or
/// failure) a forged answer needs, and what else follows. `docs/DESIGN.md` section 7 is printed
/// from [`TRUST`] (`--example combos -- --design`), each entry with the combinations the table has
/// it in, so the document describes no configuration the table refuses, and a supported
/// combination none of these describes fails this module's tests.
#[derive(Clone, Copy)]
pub struct Trust {
    /// The property's name in the printed table.
    pub name: &'static str,
    /// Which combinations have it.
    pub applies: fn(&Request, &Session, &Deployment) -> bool,
    /// What a forged answer needs (`unchanged`: what the combination's other properties say).
    pub forge: &'static str,
    /// What else follows.
    pub also: &'static str,
}

/// The trust statements, the two modes first: every supported combination has exactly one of
/// those two, and each later entry changes or adds to what its mode says.
pub const TRUST: &[Trust] = &[
    Trust {
        name: "Self-proving (mode A)",
        applies: |r, _, _| matches!(r.mode, Mode::SelfProving),
        forge: "the submitter (the requester) and the seat together",
        also: "The requester is fooled by nobody but itself; consumers trust the pair.",
    },
    Trust {
        name: "Pool (mode B)",
        applies: |r, _, _| matches!(r.mode, Mode::Pool),
        forge: "the claimant and the seat; a seat's operator can claim with a fresh key, so in effect the seat alone",
        also: "A pool answer is as good as its seat. The prover sees every request byte. Extra prover keys add nothing.",
    },
    Trust {
        name: "Authenticated engine",
        applies: |_, s, _| matches!(s.engine, Engine::Authenticated),
        forge: "unchanged",
        also: "Nobody reads the response before it is committed.",
    },
    Trust {
        name: "Asymmetric engine",
        applies: |_, s, _| matches!(s.engine, Engine::Asymmetric),
        forge: "unchanged",
        also: "A deviating prover can read the response early, walk away and retry: rerolling is not prevented.",
    },
    Trust {
        name: "Proved tail",
        applies: |r, _, _| matches!(r.shape, Shape::ProvedTail),
        forge: "the same pair; the seat alone if it is on the prover's network path",
        also: "That seat can send another tail (every header after the credential's line, and the body, at any length) under the requester's credential and request line, unseen: a proved-tail answer is as good as its seat.",
    },
    Trust {
        name: "Prover-held tail",
        applies: |r, _, _| matches!(r.shape, Shape::ProverTail),
        forge: "unchanged",
        also: "The body is attested only by its length.",
    },
    Trust {
        name: "Fact",
        applies: |r, _, _| !matches!(r.disclosure, Disclosure::Full),
        forge: "the submitter and the seat, with no on-chain check of the response",
        also: "The seat sees all of the response but one field; the response is never public.",
    },
    Trust {
        name: "Fact without a subject",
        applies: |r, _, _| matches!(r.disclosure, Disclosure::Fact),
        forge: "unchanged",
        also: "The fact is about whoever's credential is in the template, not about the requester.",
    },
    Trust {
        name: "Response check",
        applies: |r, _, _| !matches!(r.check, Check::Off),
        forge: "unchanged",
        also: "Adds attribution (FAULTED) and, for a pool request, the claimant's bond.",
    },
    Trust {
        name: "Attested seat (section 8)",
        applies: |_, _, d| matches!(d.seat, SeatKind::Attested),
        forge: "the submitter and a seat whose measured code misbehaves, or a broken TEE (Intel, the cloud's firmware, physical access, side channels)",
        also: "Removes trust in the seat's operator, adds a vendor.",
    },
];

/// Mixed-radix enumeration: the `k`-th value of an axis from a running index.
fn pick<T: Copy>(all: &[T], i: &mut usize) -> T {
    let v = all[*i % all.len()];
    *i /= all.len();
    v
}

impl Request {
    /// How many policies there are.
    pub const COUNT: usize = Mode::ALL.len() * Disclosure::ALL.len() * Shape::ALL.len() * Check::ALL.len() * ProverPay::ALL.len();

    /// Every policy.
    pub fn all() -> impl Iterator<Item = Self> {
        (0..Self::COUNT).map(|mut i| Self {
            mode: pick(Mode::ALL, &mut i),
            disclosure: pick(Disclosure::ALL, &mut i),
            shape: pick(Shape::ALL, &mut i),
            check: pick(Check::ALL, &mut i),
            prover_pay: pick(ProverPay::ALL, &mut i),
        })
    }
}

impl Session {
    /// How many session configurations there are.
    pub const COUNT: usize = Engine::ALL.len()
        * KeyExchange::ALL.len()
        * Suite::ALL.len()
        * Group::ALL.len()
        * Parties::ALL.len()
        * Split::ALL.len()
        * Binding::ALL.len()
        * Keygen::ALL.len()
        * Release::ALL.len()
        * Check::ALL.len()
        * BindAt::ALL.len();

    /// Every session configuration.
    pub fn all() -> impl Iterator<Item = Self> {
        (0..Self::COUNT).map(|mut i| Self {
            engine: pick(Engine::ALL, &mut i),
            key_exchange: pick(KeyExchange::ALL, &mut i),
            suite: pick(Suite::ALL, &mut i),
            group: pick(Group::ALL, &mut i),
            parties: pick(Parties::ALL, &mut i),
            split: pick(Split::ALL, &mut i),
            binding: pick(Binding::ALL, &mut i),
            keygen: pick(Keygen::ALL, &mut i),
            release: pick(Release::ALL, &mut i),
            check: pick(Check::ALL, &mut i),
            bind: pick(BindAt::ALL, &mut i),
        })
    }
}

impl Deployment {
    /// How many deployments there are.
    pub const COUNT: usize = SeatKind::ALL.len() * Transport::ALL.len() * TxFormat::ALL.len();

    /// Every deployment.
    pub fn all() -> impl Iterator<Item = Self> {
        (0..Self::COUNT).map(|mut i| Self {
            seat: pick(SeatKind::ALL, &mut i),
            transport: pick(Transport::ALL, &mut i),
            tx: pick(TxFormat::ALL, &mut i),
        })
    }
}

impl Combination {
    /// Every supported combination for a request account: each policy [`request`] accepts, with
    /// each session that serves it and each deployment that carries the session.
    pub fn supported() -> impl Iterator<Item = Self> {
        Request::all().filter(|r| request(r).is_ok()).flat_map(|r| {
            Session::all().filter(move |s| serve(&r, s).is_ok()).flat_map(move |s| {
                Deployment::all().filter(move |d| deploy(&s, d).is_ok()).map(move |d| Self { request: Some(r), session: s, deployment: d })
            })
        })
    }

    /// The combination with one axis changed, for each axis and each other value of it (the
    /// request's axes only when there is a request): the neighbours of a combination. The refused
    /// neighbours of the supported combinations are the table's boundary, which the matrix harness
    /// asserts refusal by refusal.
    pub fn neighbours(&self) -> impl Iterator<Item = Self> + '_ {
        let me = *self;
        let requests = Request::all().filter_map(move |r| {
            let m = me.request?;
            let d = (r.mode != m.mode) as u8
                + (r.disclosure != m.disclosure) as u8
                + (r.shape != m.shape) as u8
                + (r.check != m.check) as u8
                + (r.prover_pay != m.prover_pay) as u8;
            (d == 1).then_some(Self { request: Some(r), ..me })
        });
        let sessions = Session::all().filter_map(move |s| {
            let m = me.session;
            let d = (s.engine != m.engine) as u8
                + (s.key_exchange != m.key_exchange) as u8
                + (s.suite != m.suite) as u8
                + (s.group != m.group) as u8
                + (s.parties != m.parties) as u8
                + (s.split != m.split) as u8
                + (s.binding != m.binding) as u8
                + (s.keygen != m.keygen) as u8
                + (s.release != m.release) as u8
                + (s.check != m.check) as u8
                + (s.bind != m.bind) as u8;
            (d == 1).then_some(Self { session: s, ..me })
        });
        let deployments = Deployment::all().filter_map(move |d| {
            let m = me.deployment;
            let n = (d.seat != m.seat) as u8 + (d.transport != m.transport) as u8 + (d.tx != m.tx) as u8;
            (n == 1).then_some(Self { deployment: d, ..me })
        });
        requests.chain(sessions).chain(deployments)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// No policy that can be created is unservable: every policy `CreateRequest` takes has a
    /// session that serves it and a deployment that carries it (review F5 was a policy that could
    /// never commit). Of the policy alone: a request's queries are not the table's.
    #[test]
    fn every_policy_the_program_takes_can_be_served() {
        let mut taken = 0;
        for r in Request::all().filter(|r| request(r).is_ok()) {
            taken += 1;
            assert!(
                Session::all().any(|s| serve(&r, &s).is_ok() && Deployment::all().any(|d| deploy(&s, &d).is_ok())),
                "{r:?} can be created and never served"
            );
        }
        // Pool: joint, full, three checks, two pay rules. Self: full in three shapes and three
        // checks, and the two facts.
        assert_eq!(taken, 6 + 9 + 2);
    }

    /// No seat runs a session the program will refuse (reviews F4, F8, F10's family): a
    /// chain-ordered session the hello admits serves some policy the program takes.
    #[test]
    fn every_chain_ordered_session_the_hello_admits_serves_a_policy() {
        let mut admitted = 0;
        for s in Session::all().filter(|s| s.release == Release::ChainOrdered && session(s).is_ok()) {
            admitted += 1;
            assert!(Request::all().any(|r| serve(&r, &s).is_ok()), "{s:?} is admitted and serves no request");
        }
        assert!(admitted > 0);
    }

    /// What the program can check at `Commit` agrees with the hello: the statement of a session
    /// that serves a request passes, and a session refused for a reason a statement shows is
    /// refused from the statement too.
    #[test]
    fn the_statement_view_agrees_with_the_session() {
        for r in Request::all().filter(|r| request(r).is_ok()) {
            for s in Session::all() {
                let (seats, threshold) = if s.parties == Parties::TwoParty { (1, 1) } else { (3, 2) };
                let release =
                    if s.release == Release::ChainOrdered { crate::statement::Release::ChainOrdered } else { crate::statement::Release::Relayed };
                // The resumption engine has one byte, whatever the key exchange axis says.
                if s.engine == Engine::Resumption && s.key_exchange == KeyExchange::SplitHybrid {
                    continue;
                }
                let z = [0u8; 32];
                let st = crate::statement::Statement {
                    program_id: z,
                    genesis: z,
                    sid: z,
                    request_account: z,
                    group: s.group.id(),
                    suite: s.suite.id(),
                    engine: engine_byte(s.engine, s.key_exchange),
                    binding: s.binding as u8,
                    split: s.split as u8,
                    seats,
                    threshold,
                    release,
                    time_unix: 0,
                    server_id: z,
                    transcript_id: z,
                    sats_commit: z,
                    template: z,
                    req_commit: z,
                    resp_commit: z,
                    share_root: z,
                    submitter: z,
                    pad_commit: z,
                    seat_keys: z,
                };
                let st = Session::of_statement(&st, r.check).expect("every axis value has its byte");
                if serve(&r, &s).is_ok() {
                    assert_eq!(serve(&r, &st), Ok(()), "{r:?} {s:?}");
                } else if serve(&r, &st).is_ok() {
                    // Only what a statement cannot show: how the key was sampled, a prepared
                    // session, a check the session did not run. Each of those is refused at the hello.
                    assert!(
                        s.keygen != Keygen::Exact || s.bind != BindAt::Hello || s.check != r.check,
                        "{r:?} {s:?} passes Commit and not the hello"
                    );
                }
            }
        }
    }

    /// Every rule refuses something, names a refuser and a point, and a rule about the policy
    /// alone is the program's at `CreateRequest`.
    #[test]
    fn every_rule_is_reached_and_sits_at_its_earliest_point() {
        let mut seen = Vec::new();
        let mut note = |r: Rule| {
            if !seen.contains(&r) {
                seen.push(r);
            }
        };
        for r in Request::all() {
            if let Err(e) = request(&r) {
                assert_eq!((e.by(), e.at()), (Who::Program, At::Create), "{e:?}");
                note(e);
            }
        }
        for s in Session::all() {
            if let Err(e) = session(&s) {
                assert_eq!(e.at(), At::Hello, "{e:?}");
                note(e);
                continue;
            }
            for r in Request::all().filter(|r| request(r).is_ok()) {
                if let Err(e) = serves(&r, &s) {
                    assert_eq!(e.at(), At::Hello, "{e:?}");
                    note(e);
                }
            }
            for d in Deployment::all() {
                if let Err(e) = deploy(&s, &d) {
                    assert_eq!(e.at(), At::Hello, "{e:?}");
                    note(e);
                }
            }
            if let Err(e) = verdict(&Combination {
                request: None,
                session: s,
                deployment: Deployment { seat: SeatKind::Daemon, transport: Transport::Tcp, tx: TxFormat::Legacy },
            }) {
                note(e);
            }
        }
        for r in Rule::ALL {
            assert!(seen.contains(r), "{r:?} refuses nothing");
            assert!(!r.why().is_empty());
        }
    }

    /// The supported combinations, counted: a change to the table shows here.
    #[test]
    fn the_supported_combinations_are_counted() {
        let all: Vec<Combination> = Combination::supported().collect();
        assert!(all.iter().all(|c| verdict(c).is_ok()));
        let policies = |f: &dyn Fn(&Request) -> bool| Request::all().filter(|r| request(r).is_ok() && f(r)).count();
        assert_eq!(policies(&|r| r.mode == Mode::Pool), 6);
        assert_eq!(policies(&|r| r.disclosure != Disclosure::Full), 2);
        // A joint, unchecked, fully disclosed request: both engines, any group, both key
        // generations, bound at the hello or by a message, the session running any check.
        let joint = Request {
            mode: Mode::SelfProving,
            disclosure: Disclosure::Full,
            shape: Shape::Joint,
            check: Check::Off,
            prover_pay: ProverPay::OnAnswer,
        };
        assert_eq!(Session::all().filter(|s| serve(&joint, s).is_ok()).count(), 2 * 3 * 2 * 2 * 3);
        // A proved tail: the asymmetric engine; under a check, not asking the server.
        let tail = Request { shape: Shape::ProvedTail, check: Check::Tags, ..joint };
        assert!(Session::all().filter(|s| serve(&tail, s).is_ok()).all(|s| s.engine == Engine::Asymmetric && s.split == Split::ProvedTail));
        // A browser seat carries a joint session over its four transports, in both formats.
        let s = Session::all().find(|s| serve(&joint, s).is_ok()).unwrap();
        assert_eq!(Deployment::all().filter(|d| d.seat == SeatKind::Browser && deploy(&s, d).is_ok()).count(), 4 * 2);
        // The same session bound by a message: a daemon's or an attested seat's, never a tab's.
        let late = Session { bind: BindAt::Message, ..s };
        assert_eq!((s.bind, serve(&joint, &late)), (BindAt::Hello, Ok(())));
        for d in Deployment::all().filter(|d| deploy(&s, d).is_ok()) {
            assert_eq!(deploy(&late, &d), if d.seat == SeatKind::Browser { Err(Rule::BrowserPrepared) } else { Ok(()) }, "{d:?}");
        }
    }

    /// The seat's half of the deployment is the table's: a seat of a kind serves a session
    /// exactly when some deployment of that kind carries it, and what it refuses it refuses by a
    /// rule that reads the session and the kind alone, never the transport.
    #[test]
    fn a_seat_serves_what_some_deployment_of_its_kind_carries() {
        let mut refused = Vec::new();
        for s in Session::all().filter(|s| session(s).is_ok()) {
            for kind in SeatKind::ALL {
                let carried = Deployment::all().any(|d| d.seat == *kind && deploy(&s, &d).is_ok());
                assert_eq!(seat_serves(&s, *kind).is_ok(), carried, "{s:?} {kind:?}");
                if let Err(rule) = seat_serves(&s, *kind) {
                    assert!(Deployment::all().filter(|d| d.seat == *kind).all(|d| deploy(&s, &d) == Err(rule)), "{rule:?} reads the transport");
                    if !refused.contains(&rule) {
                        refused.push(rule);
                    }
                }
            }
        }
        // A daemon serves every session the table has; a tab and an attested seat refuse by these.
        assert!(Session::all().filter(|s| session(s).is_ok()).all(|s| seat_serves(&s, SeatKind::Daemon).is_ok()));
        let rules = [
            Rule::BrowserTail,
            Rule::BrowserSplitHybrid,
            Rule::BrowserConnection,
            Rule::BrowserPrepared,
            Rule::BrowserOneSeat,
            Rule::AttestedOneSeat,
        ];
        assert!(rules.iter().all(|rule| refused.contains(rule)) && refused.len() == rules.len(), "{refused:?}");
    }

    /// A pool prover's daemon: it can serve a request only with an engine and a seat that some
    /// supported combination has.
    #[test]
    fn servable_by_follows_the_table() {
        let joint =
            Request { mode: Mode::Pool, disclosure: Disclosure::Full, shape: Shape::Joint, check: Check::Tags, prover_pay: ProverPay::OnMatch };
        assert!(servable_by(&joint, Engine::Asymmetric, SeatKind::Browser));
        assert!(servable_by(&joint, Engine::Authenticated, SeatKind::Daemon));
        assert!(!servable_by(&joint, Engine::Resumption, SeatKind::Daemon));
        let fact = Request { mode: Mode::SelfProving, disclosure: Disclosure::Fact, check: Check::Off, prover_pay: ProverPay::OnAnswer, ..joint };
        assert!(servable_by(&fact, Engine::Asymmetric, SeatKind::Daemon));
        assert!(!servable_by(&fact, Engine::Authenticated, SeatKind::Daemon));
        let tail = Request { shape: Shape::ProverTail, ..fact };
        assert!(!servable_by(&tail, Engine::Asymmetric, SeatKind::Daemon), "a fact with a tail is not a policy");
        let tail = Request { disclosure: Disclosure::Full, ..tail };
        assert!(servable_by(&tail, Engine::Authenticated, SeatKind::Daemon));
        assert!(!servable_by(&tail, Engine::Authenticated, SeatKind::Browser));
    }

    /// The trust statements cover the table and nothing else: every supported combination has
    /// its mode's statement (exactly one of the two) and its engine's, and every statement is
    /// about some supported combination.
    #[test]
    fn every_supported_combination_has_its_trust_stated() {
        let has = |c: &Combination, t: &Trust| (t.applies)(c.request.as_ref().unwrap(), &c.session, &c.deployment);
        let mut used = [false; TRUST.len()];
        for c in Combination::supported() {
            assert_eq!(TRUST[..2].iter().filter(|t| has(&c, t)).count(), 1, "{c:?}: one mode's statement");
            assert_eq!(TRUST[2..4].iter().filter(|t| has(&c, t)).count(), 1, "{c:?}: its engine's statement");
            for (i, t) in TRUST.iter().enumerate() {
                used[i] |= has(&c, t);
            }
        }
        for (t, used) in TRUST.iter().zip(used) {
            assert!(used, "{}: a trust statement about no supported combination", t.name);
        }
    }

    /// The byte encodings the accounts and the statement use.
    #[test]
    fn bytes_round_trip() {
        use crate::account::request as rq;
        assert_eq!((Mode::Pool as u8, Mode::SelfProving as u8), (rq::MODE_POOL, rq::MODE_SELF));
        assert_eq!(
            (Shape::Joint as u8, Shape::ProvedTail as u8, Shape::ProverTail as u8),
            (rq::SHAPE_JOINT, rq::SHAPE_PROVED_TAIL, rq::SHAPE_PROVER_TAIL)
        );
        assert_eq!((Disclosure::Full.byte(), Disclosure::Fact.byte()), (rq::DISCLOSE_FULL, rq::DISCLOSE_FACT));
        assert_eq!((Check::Tags as u8, Check::TagsAndClose as u8), (rq::CHECK_TAGS, rq::CHECK_TAGS | rq::CHECK_CLOSE));
        assert_eq!((ProverPay::OnAnswer as u8, ProverPay::OnMatch as u8), (rq::PAY_ON_ANSWER, rq::PAY_ON_MATCH));
        assert_eq!(
            (Split::ProvedTail as u8, Split::ProvedTailAsk as u8),
            (crate::statement::SPLIT_PROVED_TAIL, crate::statement::SPLIT_PROVED_TAIL_ASK)
        );
        assert_eq!(
            (Split::ProverTail as u8, Split::ProverTailAsk as u8),
            (crate::statement::SPLIT_PROVER_TAIL, crate::statement::SPLIT_PROVER_TAIL_ASK)
        );
        assert_eq!(Release::ChainOrdered as u8, crate::statement::Release::ChainOrdered as u8);
        assert_eq!(engine_byte(Engine::Asymmetric, KeyExchange::Shared), crate::statement::ENGINE_ASYMMETRIC_SHARED);
        for b in 0..=255u8 {
            if let Some((e, k)) = engine_of_byte(b) {
                assert_eq!(engine_byte(e, k), b);
            }
        }
        assert_eq!(Suite::from_id(0x1303), Some(Suite::ChaCha20Poly1305Sha256));
        assert_eq!(Suite::from_id(0x0003), None);
        for g in Group::ALL {
            assert_eq!(Group::from_id(g.id()), Some(*g));
        }
        assert_eq!(Request::of(0, 0, true, 0, 0, 0), None, "a subject flag without a fact");
        assert_eq!(Request::of(0, 0, false, 0, 2, 0), None, "close without tags");
    }
}
