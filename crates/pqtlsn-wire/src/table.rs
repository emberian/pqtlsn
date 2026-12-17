//! Which sessions exist: the notary's table of combinations.
//!
//! A session varies on the axes of [`Session`] ([`Engine`], [`Suite`], [`Group`], [`Parties`],
//! [`Split`], [`Binding`], [`Release`], the [`Check`] it runs, [`BindAt`]) and on the
//! [`Transport`] that carries the prover-to-seat link. Every combination has exactly one verdict
//! ([`verdict`]): supported, or refused by one [`Rule`], which names who refuses it ([`Rule::by`])
//! and with which message ([`Rule::why`]). Every rule refuses at the hello, before any link, OT or
//! preprocessing: the seat (authoritative) and the prover's own configuration check before it
//! dials both run [`session`]; how the seat is reached ([`carried`]) is known to the prover and to
//! the seat that is reached.
//!
//! What a daemon's operator switches off (`pqtlsn_mpc::remote::NotaryLimits`: tails, holding the
//! connection, prepared sessions, engines, servers) is not a combination and is not here. An
//! application that orders the release itself (a deferred session) adds a table of its own over
//! the sessions this one accepts; this table knows nothing of it. `cargo run -p pqtlsn-wire
//! --example table` prints this table (`docs/COMBINATIONS.md`). A new axis value is added here,
//! with its rules, and nowhere else.

/// Declares an axis: a fieldless enum with every value ([`ALL`](Self::ALL)) and its name.
#[macro_export]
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
    /// The evaluation core (`pqtlsn_mpc::session::Engine::id`).
    Engine {
        Authenticated = 1 => "authenticated",
        Asymmetric = 2 => "asymmetric",
        Resumption = 5 => "resumption",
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
        ProverTail = 5 => "prover-tail",
        ProverTailAsk = 6 => "prover-tail+ask",
    }
}

axis! {
    /// Who held the connection to the server (the statement's binding byte is 0 for the prover,
    /// the seat's index otherwise).
    Binding {
        Prover = 0 => "prover",
        Seat = 1 => "seat",
    }
}

axis! {
    /// When the seats release (`Config::release`; fixed at the hello because it shapes the
    /// application stage). The statement's kind says which ([`crate::statement::Kind`]).
    Release {
        /// After a certificate of `t` signatures naming the response the seats saw relayed.
        Relayed = 0 => "relayed",
        /// After an application fixed the response (`pqtlsn_mpc::release::DeferredSeat`).
        Deferred = 1 => "deferred",
        /// As [`Release::Deferred`], with the seat's masked secret committed in the computation
        /// (`crate::digest::masked_commitment`) in the pad commitment's place: the prover never
        /// posts its pad, and the response is readable only by whoever it gives the pad to.
        Sealed = 2 => "sealed",
    }
}

impl Release {
    /// Whether the seat releases after an application fixed the response: one seat, the
    /// application's release order ([`Release::Deferred`] and [`Release::Sealed`]).
    #[must_use]
    pub const fn deferred(self) -> bool {
        matches!(self, Self::Deferred | Self::Sealed)
    }
}

axis! {
    /// The response check the session runs (bits [`crate::check::TAGS`], [`crate::check::CLOSE`]).
    Check {
        Off = 0 => "off",
        /// Every record's tag and content type.
        Tags = 1 => "tags",
        /// And a final authenticated `close_notify`.
        TagsAndClose = 3 => "tags+close",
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
    /// What carries the prover-to-seat link.
    Transport {
        /// Both parties in one process (tests, demos, `notarize` without `--notary`).
        InProcess = 0 => "in-process",
        Tcp = 1 => "tcp",
        /// A seat and a prover without a public address both dialing a relay, which splices them
        /// (`pqtlsn_transport::relay`): the seat over WebTransport or wss, the prover over TCP.
        Relay = 2 => "relay",
        /// A seat dialing the prover's WebTransport endpoint (`pqtlsn_transport::wt`).
        WebTransport = 3 => "webtransport",
        /// A seat whose network blocks UDP, over WebSocket on TLS (`pqtlsn_transport::wss`).
        Wss = 4 => "wss",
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
    /// The client's `KeyUpdate` asks the server to update its keys.
    #[must_use]
    pub const fn asks(self) -> bool {
        matches!(self, Self::SeatTailAsk | Self::ProverTailAsk)
    }
}

impl Transport {
    /// A link carried for a seat that dials out (a browser tab): over a relay, WebTransport or wss.
    #[must_use]
    pub const fn carried(self) -> bool {
        matches!(self, Self::Relay | Self::WebTransport | Self::Wss)
    }
}

/// A session's configuration, as far as combinations go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub engine: Engine,
    pub suite: Suite,
    pub group: Group,
    pub parties: Parties,
    pub split: Split,
    pub binding: Binding,
    pub release: Release,
    /// The response check the session runs.
    pub check: Check,
    pub bind: BindAt,
}

impl Session {
    /// The session a statement describes. A statement does not say when the session was bound or
    /// which check it ran; `check` is given by the caller (an application: the check it demanded,
    /// which a session that served it ran at least) and the binding point is the hello, under
    /// which no rule refuses more than the statement can show. `None` for a byte no axis has.
    #[must_use]
    pub const fn of_statement(st: &crate::statement::Statement, check: Check) -> Option<Self> {
        use crate::statement::{Release as R, Statement};
        let c = st.core();
        let (Some(suite), Some(group)) = (Suite::from_id(c.suite), Group::from_id(c.group)) else {
            return None;
        };
        match st {
            Statement::Shared(s) => {
                let (Some(engine), Some(split)) = (Engine::from_byte(s.engine), Split::from_byte(s.split)) else {
                    return None;
                };
                Some(Self {
                    engine,
                    suite,
                    group,
                    parties: if s.seats == 1 && s.threshold == 1 { Parties::TwoParty } else { Parties::Quorum },
                    split,
                    binding: if s.binding == 0 { Binding::Prover } else { Binding::Seat },
                    release: match s.release {
                        R::Relayed { .. } => Release::Relayed,
                        R::Deferred { .. } => Release::Deferred,
                        R::Sealed { .. } => Release::Sealed,
                    },
                    check,
                    bind: BindAt::Hello,
                })
            }
            Statement::Resumed(_) => Some(Self {
                engine: Engine::Resumption,
                suite,
                group,
                parties: Parties::TwoParty,
                split: Split::Joint,
                binding: Binding::Prover,
                release: Release::Relayed,
                check,
                bind: BindAt::Hello,
            }),
        }
    }
}

/// Who refuses: the party whose refusal the other cannot get around. The prover applies the
/// seat's rules first, to spare itself the dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// The seat, at its hello, before any work (and the prover's configuration check before it
    /// dials: both run [`session`]).
    Seat,
    /// The prover, before it dials.
    Prover,
}

impl Who {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Seat => "seat",
            Self::Prover => "prover",
        }
    }
}

/// Declares the rules: each a refusal with who refuses and the message.
macro_rules! rules {
    ($($(#[$m:meta])* $v:ident: $who:ident => $why:literal),+ $(,)?) => {
        /// Why a session does not exist. One rule per reason; [`verdict`] names the first that
        /// applies, in the order of this list.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Rule { $($(#[$m])* $v),+ }
        impl Rule {
            pub const ALL: &'static [Self] = &[$(Self::$v),+];
            /// The rule's name in the printed table, the pages' JSON and the hello's verdict.
            #[must_use]
            pub const fn name(self) -> &'static str { match self { $(Self::$v => stringify!($v)),+ } }
            #[must_use]
            pub const fn by(self) -> Who { match self { $(Self::$v => Who::$who),+ } }
            /// The message the refuser gives.
            #[must_use]
            pub const fn why(self) -> &'static str { match self { $(Self::$v => $why),+ } }
        }
    };
}

rules! {
    SeatTailOneSeat: Seat => "a key-update split needs a quorum: with one notary, the notary alone seals the request after the split",
    SeatTailUnnamedSeat: Seat => "a key-update split in a quorum needs the seat holding the server connection named",
    GarbleThenProveOneSeat: Seat => "the garble-then-prove engines serve the two-party mode only",
    ResumptionProfile: Seat => "the resumption engine runs TLS_CHACHA20_POLY1305_SHA256 with a joint request",
    /// The privacy of a resumed session rests on the notary standing off the notarized
    /// connection's path ([`crate::statement::NotaryPosition::OffPath`]), so the statement's
    /// position is a fact of the configuration the seat ran and not a promise.
    ResumptionOffPath: Seat => "the resumption engine keeps the notary off the connection's path: a seat never holds it",
    DeferredOneSeat: Seat => "deferred release has one seat: Mode::TwoParty",
    /// A resumed statement has no deferred form.
    DeferredEngine: Seat => "deferred release needs the authenticated or the asymmetric engine",
    DeferredBinding: Seat => "deferred release needs the request made by the computation, or a prover-held tail, sent by the prover",
    /// The check reads records under ChaCha20-Poly1305 (the Poly1305 tag) or AES-128-GCM (the GHASH
    /// tag) from `SATS_0` of a SHA-256 suite, with the prover and one seat: not AES-256-GCM, whose
    /// SHA-384 key schedule and 48-byte secret it does not derive.
    CheckProfile: Seat => "the response check runs in a deferred TLS_CHACHA20_POLY1305_SHA256 or TLS_AES_128_GCM_SHA256 session, never TLS_AES_256_GCM_SHA384",
    /// The check reads every record under the first application secret; a server that honours the
    /// ask answers under the next.
    CheckAsksServer: Seat => "the response check reads under the first application secret: a split that asks the server to update its keys could never commit",
    PreparedOneSeat: Seat => "a session bound by a message has one seat: Mode::TwoParty",
    PreparedResumption: Seat => "the resumption engine fetches its ticket from the server before key generation: it binds at the hello",
    PreparedSeatConnection: Seat => "a seat holding the server connection opens it at the hello: it binds at the hello",
    CarriedOneSeat: Prover => "a seat reached over a relay, WebTransport or wss is a session's one seat",
    CarriedConnection: Prover => "a seat reached over a relay, WebTransport or wss cannot hold the server connection",
}

/// The verdict on a session's configuration by itself: what `pqtlsn_mpc::session::Config::check`
/// refuses of combinations (it also checks the parameters: seat count and threshold, the wire
/// seat's index, `rho`).
pub const fn session(s: &Session) -> Result<(), Rule> {
    let two = matches!(s.parties, Parties::TwoParty);
    let chacha = matches!(s.suite, Suite::ChaCha20Poly1305Sha256);
    let checked_suite = matches!(s.suite, Suite::ChaCha20Poly1305Sha256 | Suite::Aes128GcmSha256);
    let seat_holds = matches!(s.binding, Binding::Seat);
    let resumption = matches!(s.engine, Engine::Resumption);
    if matches!(s.split, Split::SeatTail | Split::SeatTailAsk) {
        if two {
            return Err(Rule::SeatTailOneSeat);
        }
        if !seat_holds {
            return Err(Rule::SeatTailUnnamedSeat);
        }
    }
    if !matches!(s.engine, Engine::Authenticated) && !two {
        return Err(Rule::GarbleThenProveOneSeat);
    }
    if resumption {
        if !chacha || !matches!(s.split, Split::Joint) {
            return Err(Rule::ResumptionProfile);
        }
        if seat_holds {
            return Err(Rule::ResumptionOffPath);
        }
    }
    let deferred = s.release.deferred();
    if deferred {
        if !two {
            return Err(Rule::DeferredOneSeat);
        }
        if resumption {
            return Err(Rule::DeferredEngine);
        }
        if seat_holds {
            return Err(Rule::DeferredBinding);
        }
    }
    if !matches!(s.check, Check::Off) {
        if !deferred || !checked_suite {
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
        if resumption {
            return Err(Rule::PreparedResumption);
        }
        if seat_holds {
            return Err(Rule::PreparedSeatConnection);
        }
    }
    Ok(())
}

/// The verdict on transport `t` carrying session `s` ([`session`] being satisfied).
pub const fn carried(s: &Session, t: Transport) -> Result<(), Rule> {
    if t.carried() {
        if !matches!(s.parties, Parties::TwoParty) {
            return Err(Rule::CarriedOneSeat);
        }
        if matches!(s.binding, Binding::Seat) {
            return Err(Rule::CarriedConnection);
        }
    }
    Ok(())
}

/// The one verdict on a session carried by `t`: `Ok`, or the first rule that refuses it.
pub const fn verdict(s: &Session, t: Transport) -> Result<(), Rule> {
    if let Err(e) = session(s) {
        return Err(e);
    }
    carried(s, t)
}

/// Mixed-radix enumeration: the `k`-th value of an axis from a running index.
fn pick<T: Copy>(all: &[T], i: &mut usize) -> T {
    let v = all[*i % all.len()];
    *i /= all.len();
    v
}

impl Session {
    /// How many session configurations there are.
    pub const COUNT: usize = Engine::ALL.len()
        * Suite::ALL.len()
        * Group::ALL.len()
        * Parties::ALL.len()
        * Split::ALL.len()
        * Binding::ALL.len()
        * Release::ALL.len()
        * Check::ALL.len()
        * BindAt::ALL.len();

    /// Every session configuration.
    pub fn all() -> impl Iterator<Item = Self> {
        (0..Self::COUNT).map(|mut i| Self {
            engine: pick(Engine::ALL, &mut i),
            suite: pick(Suite::ALL, &mut i),
            group: pick(Group::ALL, &mut i),
            parties: pick(Parties::ALL, &mut i),
            split: pick(Split::ALL, &mut i),
            binding: pick(Binding::ALL, &mut i),
            release: pick(Release::ALL, &mut i),
            check: pick(Check::ALL, &mut i),
            bind: pick(BindAt::ALL, &mut i),
        })
    }

    /// The session with one axis changed, for each axis and each other value of it.
    pub fn neighbours(self) -> impl Iterator<Item = Self> {
        let m = self;
        Self::all().filter(move |s| {
            (s.engine != m.engine) as u8
                + (s.suite != m.suite) as u8
                + (s.group != m.group) as u8
                + (s.parties != m.parties) as u8
                + (s.split != m.split) as u8
                + (s.binding != m.binding) as u8
                + (s.release != m.release) as u8
                + (s.check != m.check) as u8
                + (s.bind != m.bind) as u8
                == 1
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// Every rule refuses something, and a rule that reads the transport is the prover's.
    #[test]
    fn every_rule_is_reached() {
        let mut seen = Vec::new();
        for s in Session::all() {
            for t in Transport::ALL {
                if let Err(e) = verdict(&s, *t) {
                    if session(&s).is_ok() {
                        assert_eq!(e.by(), Who::Prover, "{e:?}");
                    }
                    if !seen.contains(&e) {
                        seen.push(e);
                    }
                }
            }
        }
        for r in Rule::ALL {
            assert!(seen.contains(r), "{r:?} refuses nothing");
            assert!(!r.why().is_empty());
        }
        assert_eq!(Rule::ALL.len(), 15);
    }

    /// The accepted sessions, counted: a change to the table shows here.
    #[test]
    fn the_accepted_sessions_are_counted() {
        assert_eq!(Session::COUNT, 9720);
        let ok = |f: &dyn Fn(&Session) -> bool| Session::all().filter(|s| session(s).is_ok() && f(s)).count();
        // Resumption: one seat, ChaCha20, joint, the prover's connection, relayed, unchecked, at
        // the hello: the three groups.
        assert_eq!(ok(&|s| s.engine == Engine::Resumption), 3);
        // Deferred: one seat, the authenticated or asymmetric engine, the prover's connection, a
        // joint request or a prover-held tail.
        assert!(Session::all().filter(|s| s.release.deferred() && session(s).is_ok()).all(|s| s.parties == Parties::TwoParty
            && s.binding == Binding::Prover
            && matches!(s.engine, Engine::Authenticated | Engine::Asymmetric)
            && matches!(s.split, Split::Joint | Split::ProverTail | Split::ProverTailAsk)));
        // A check runs only deferred, over ChaCha20-Poly1305 or AES-128-GCM, and under each of
        // those two exactly the sessions it runs under the other: never under AES-256-GCM.
        let checked = |suite: Suite| ok(&|s| s.check != Check::Off && s.suite == suite);
        assert!(Session::all().filter(|s| s.check != Check::Off && session(s).is_ok()).all(|s| s.release.deferred()));
        assert_eq!(checked(Suite::Aes128GcmSha256), checked(Suite::ChaCha20Poly1305Sha256));
        assert!(checked(Suite::ChaCha20Poly1305Sha256) > 0);
        assert_eq!(checked(Suite::Aes256GcmSha384), 0);
        for s in Session::all().filter(|s| s.check != Check::Off && s.suite == Suite::ChaCha20Poly1305Sha256 && session(s).is_ok()) {
            assert_eq!(session(&Session { suite: Suite::Aes128GcmSha256, ..s }), Ok(()), "{s:?} under AES-128-GCM");
            assert_eq!(session(&Session { suite: Suite::Aes256GcmSha384, ..s }), Err(Rule::CheckProfile), "{s:?} under AES-256-GCM");
        }
        // Sealed release takes exactly the sessions deferred release takes.
        assert_eq!(ok(&|s| s.release == Release::Sealed), ok(&|s| s.release == Release::Deferred));
    }

    /// A resumed session is the statement's kind 3, and every resumed session the table accepts
    /// reads back from its statement as itself.
    #[test]
    fn the_statement_view_agrees_with_the_session() {
        use crate::statement::{Core, NotaryPosition, Release as R, Resumed, Shared, Statement};
        let z = [0u8; 32];
        for s in Session::all().filter(|s| session(s).is_ok() && s.bind == BindAt::Hello) {
            let core = Core {
                sid: z,
                context: z,
                time_unix: 0,
                group: s.group.id(),
                suite: s.suite.id(),
                server_id: z,
                template: z,
                req_commit: z,
                sats_commit: z,
                cats_commit: z,
                seat_keys: z,
                share_root: z,
            };
            let (seats, threshold) = if s.parties == Parties::TwoParty { (1, 1) } else { (3, 2) };
            let st = if s.engine == Engine::Resumption {
                Statement::Resumed(Resumed { core, position: NotaryPosition::OffPath, resp_commit: z })
            } else {
                Statement::Shared(Shared {
                    core,
                    engine: s.engine as u8,
                    binding: s.binding as u8,
                    split: s.split as u8,
                    seats,
                    threshold,
                    transcript_id: z,
                    release: match s.release {
                        Release::Relayed => R::Relayed { resp_commit: z },
                        Release::Deferred => R::Deferred { pad_commit: z },
                        Release::Sealed => R::Sealed { masked_commit: z },
                    },
                })
            };
            let st = Statement::from_bytes(&st.to_bytes()).expect("an accepted session's statement parses");
            assert_eq!(Session::of_statement(&st, s.check), Some(s), "{s:?}");
        }
    }

    /// A carried link serves a two-party session in which the prover holds the connection, and
    /// nothing else; TCP and one process carry every accepted session.
    #[test]
    fn carried_links() {
        for s in Session::all().filter(|s| session(s).is_ok()) {
            for t in [Transport::InProcess, Transport::Tcp] {
                assert_eq!(carried(&s, t), Ok(()));
            }
            let ok = s.parties == Parties::TwoParty && s.binding == Binding::Prover;
            for t in [Transport::Relay, Transport::WebTransport, Transport::Wss] {
                assert_eq!(carried(&s, t).is_ok(), ok, "{s:?} {t:?}");
            }
        }
    }

    #[test]
    fn bytes_round_trip() {
        assert_eq!(Engine::Asymmetric as u8, crate::statement::ENGINE_ASYMMETRIC);
        assert_eq!(Engine::Authenticated as u8, crate::statement::ENGINE_AUTHENTICATED);
        assert_eq!((Check::Tags as u8, Check::TagsAndClose as u8), (crate::check::TAGS, crate::check::TAGS | crate::check::CLOSE));
        assert_eq!(Suite::from_id(0x1303), Some(Suite::ChaCha20Poly1305Sha256));
        assert_eq!(Suite::from_id(0x0003), None);
        for g in Group::ALL {
            assert_eq!(Group::from_id(g.id()), Some(*g));
        }
    }
}
