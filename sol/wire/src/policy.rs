//! Which requests exist and which sessions serve them: sol-pqtlsn's table, over the sessions the
//! notary's table ([`pqtlsn_wire::table`]) already accepts.
//!
//! A request varies on its POLICY, fixed in the request account at `CreateRequest` ([`Request`]:
//! [`Mode`], [`Shape`], [`Check`], [`ProverPay`], [`Engines`], [`Answer`]), on the SESSION a prover and its seat run for it
//! ([`Session`], the notary's), and on the DEPLOYMENT that carries the session ([`Deployment`]:
//! [`SeatKind`], the notary's [`Transport`], [`TxFormat`]). Every combination has exactly one
//! verdict ([`verdict`]): supported, or refused by one [`Refusal`]: a rule of the notary's table or
//! one of this module's [`Rule`]s, each naming who refuses it, where, and with which message.
//!
//! | point | knows | function | who calls it |
//! |---|---|---|---|
//! | `CreateRequest` | the policy | [`request`] | the program (authoritative), the requester's client and page before they send |
//! | before a session | the policy | [`request`], [`servable_by`] | a pool prover's daemon, before it dials a seat for an open request |
//! | the hello | policy, session, deployment | [`serve`], [`deploy`], [`seat_serves`] | the seat before any work (authoritative: `pqtlsn_sol_seat`'s admission), the prover before it dials |
//! | `Commit` | policy, the statement | [`serve`] on [`Session::of_statement`] | the program, as the backstop: nothing is first refused here |
//!
//! Two properties make the points agree, both checked by this module's tests over every
//! combination: a policy [`request`] accepts has a session [`serve`] accepts and a deployment
//! that carries it, and a deferred session the notary's table accepts serves some policy (no seat
//! runs a session the program will refuse). `cargo run -p pqtlsn-sol-wire --example combos`
//! prints this table (`sol/COMBINATIONS.md`, `docs/DESIGN.md`'s policies and trust table) and the
//! pages' JSON (`explorer/combos.json`).

use pqtlsn_wire::axis;
use pqtlsn_wire::table::{self, Release, Split, Suite};
pub use pqtlsn_wire::table::{Check, Engine, Session, Transport};

axis! {
    /// Who commits the response (`account::request::MODE`).
    Mode {
        /// Any prover the request allows commits it, is paid the prover fee, and reads the request
        /// from the account.
        Pool = 0 => "pool",
        /// The requester is its own prover.
        SelfProving = 1 => "self",
    }
}

axis! {
    /// How the request may be sent (`account::request::REQUEST_SHAPE`).
    Shape {
        /// One request record made inside the computation.
        Joint = 0 => "joint",
        /// After a client `KeyUpdate`, a private body the prover seals alone.
        ProverTail = 2 => "prover-tail",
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
    /// The engines whose sessions may commit the request (`account::request::ENGINES`).
    Engines {
        /// Either engine.
        Any = 0 => "any",
        /// Only the authenticated engine: after the commitment nothing more is needed from the
        /// prover, so a missing release is the seat's (logged, and the seat struck at `Reopen`).
        AuthenticatedOnly = 1 => "authenticated-only",
    }
}

impl Engines {
    /// What a client writes for a request of `mode`, always (no client offers another): a pool
    /// request is authenticated-only, the one value [`request`] takes for it
    /// ([`Rule::PoolAnyEngine`]); a self-proving requester is its own prover, and takes either.
    #[must_use]
    pub const fn default_for(mode: Mode) -> Self {
        match mode {
            Mode::Pool => Self::AuthenticatedOnly,
            Mode::SelfProving => Self::Any,
        }
    }

    /// Whether a session under `engine` may commit a request of these engines.
    #[must_use]
    pub const fn allow(self, engine: Engine) -> bool {
        match self {
            Self::Any => true,
            Self::AuthenticatedOnly => matches!(engine, Engine::Authenticated),
        }
    }
}

axis! {
    /// Who can read the answer (`account::request::ANSWER`).
    Answer {
        /// Everyone: the prover posts its pad with its commitment, the seat's release keys the
        /// response, and the program opens it and judges the queries.
        Public = 0 => "public",
        /// The request's recipient alone (`account::request::RECIPIENT`): the prover seals its pad
        /// to the recipient's key, the seat's release is checked against the computation's
        /// commitment to its masked secret, and the program never reads the response. Self-proving
        /// requests only ([`Rule::PoolSealed`]).
        Sealed = 1 => "sealed",
    }
}

axis! {
    /// What runs the seat.
    SeatKind {
        /// `pqtlsn-sol seat run` (or the seat in the prover's process), its limits its operator's.
        Daemon = 0 => "daemon",
        /// The same in an attested TD image (`docs/RUNNING_AN_ATTESTED_SEAT.md`).
        Attested = 1 => "attested",
        /// A browser tab (`seat/web`): the notary's default limits, with no switches.
        Browser = 2 => "browser",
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

impl Answer {
    /// The release order a session serving a request of this answer kind runs
    /// ([`Rule::AnswerRelease`]): a public answer's pad is posted with the commitment
    /// ([`Release::Deferred`]), a sealed one's is kept and the masked secret committed
    /// ([`Release::Sealed`]). The one place both a prover's configuration
    /// (`pqtlsn_sol_seat::chain::Registration::configure`) and the table's verdict take it from.
    #[must_use]
    pub const fn release(self) -> Release {
        match self {
            Self::Public => Release::Deferred,
            Self::Sealed => Release::Sealed,
        }
    }
}

/// The request shape a session's split is, or `None` for the seat-sealed tail no request allows.
#[must_use]
pub const fn shape_of(split: Split) -> Option<Shape> {
    match split {
        Split::Joint => Some(Shape::Joint),
        Split::SeatTail | Split::SeatTailAsk => None,
        Split::ProverTail | Split::ProverTailAsk => Some(Shape::ProverTail),
    }
}

/// A request account's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub mode: Mode,
    pub shape: Shape,
    pub check: Check,
    pub prover_pay: ProverPay,
    pub engines: Engines,
    pub answer: Answer,
}

impl Request {
    /// From the bytes of a `CreateRequest` or a request account; `None` for a byte no axis has.
    #[must_use]
    pub const fn of(mode: u8, shape: u8, check: u8, prover_pay: u8, engines: u8, answer: u8) -> Option<Self> {
        match (
            Mode::from_byte(mode),
            Shape::from_byte(shape),
            Check::from_byte(check),
            ProverPay::from_byte(prover_pay),
            Engines::from_byte(engines),
            Answer::from_byte(answer),
        ) {
            (Some(mode), Some(shape), Some(check), Some(prover_pay), Some(engines), Some(answer)) => {
                Some(Self { mode, shape, check, prover_pay, engines, answer })
            }
            _ => None,
        }
    }

    /// The policy of a request account (`account::request`), or `None` for an account too short
    /// or holding a byte no axis has.
    #[must_use]
    pub fn read(account: &[u8]) -> Option<Self> {
        use crate::account::request as rq;
        if account.len() < rq::HEAD_LEN {
            return None;
        }
        Self::of(
            account[rq::MODE],
            account[rq::REQUEST_SHAPE],
            account[rq::CHECK],
            account[rq::PROVER_PAY],
            account[rq::ENGINES],
            account[rq::ANSWER],
        )
    }
}

/// What carries a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub seat: SeatKind,
    pub transport: Transport,
    pub tx: TxFormat,
}

/// One combination: a request's policy, a session serving it and its deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Combination {
    pub request: Request,
    pub session: Session,
    pub deployment: Deployment,
}

/// Who refuses: the party whose refusal the others cannot get around.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// The Solana program.
    Program,
    /// The seat, at its hello, before any work.
    Seat,
    /// The prover, before it dials.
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
    /// The hello: before any link, OT or preprocessing, before a Jorts leaf or an RPC read is
    /// spent on the session.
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
        /// Why a request, or a session or deployment for one, does not exist on sol-pqtlsn
        /// although the notary's table has the session. [`verdict`] names the first that applies.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Rule { $($(#[$m])* $v),+ }
        impl Rule {
            pub const ALL: &'static [Self] = &[$(Self::$v),+];
            /// The rule's name in the printed table, the pages' JSON and the hello's verdict.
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
    /// `MODE_SELF` has no prover fee.
    SelfPaysNoProver: Program @ Create => "a self-proving request has no prover to pay: its prover-pay rule is on-answer",
    /// A pool prover is a stranger: a tail would let it choose the question's body.
    PoolTail: Program @ Create => "a pool request is joint: a tail would let a stranger choose the request's body",
    /// Under the asymmetric engine nothing tells a seat's silence from a prover's failed proof, so
    /// `Reopen` strikes nobody: a stranger prover could commit, withhold its proof and do it
    /// again until the deadline.
    PoolAnyEngine: Program @ Create => "a pool request is authenticated-only: under the asymmetric engine a stranger prover could fail its proof after its commitment, and nobody would be struck for the missing release",
    /// A pool prover is paid by the outcome the program reads from the response, and the program
    /// never reads a sealed one: what a hired prover would need instead (the recipient's
    /// acknowledgement, or a dispute window) is not built.
    PoolSealed: Program @ Create => "a sealed answer is self-proving: a pool prover is paid by an outcome the program reads, and it never reads a sealed response",

    // A session for a request: the hello (and `Commit`, the backstop).
    RequestNeedsDeferred: Seat @ Hello => "a session for a request account releases deferred, after the program fixed the response",
    /// A public answer's prover posts its pad, which a sealed session commits nothing to; a sealed
    /// answer's prover keeps it, and only a sealed session lets the program check the release
    /// without it.
    AnswerRelease: Seat @ Hello => "a public request takes a deferred release (the pad posted), a sealed one a sealed release (the pad kept, the masked secret committed)",
    /// The program opens records with ChaCha20-Poly1305 or AES-128-GCM and nothing else (not
    /// AES-256-GCM: its SHA-384 key schedule and 48-byte secret are not the program's).
    ChainSuite: Seat @ Hello => "a session for a request runs TLS_CHACHA20_POLY1305_SHA256 or TLS_AES_128_GCM_SHA256: the program opens no other suite",
    ShapeMismatch: Seat @ Hello => "the request account's shape does not allow this request split",
    CheckNotRun: Seat @ Hello => "the request account demands a response check this session does not run",
    /// An authenticated-only request (every pool request) and an asymmetric session.
    EngineNotAllowed: Seat @ Hello => "the request account allows only the authenticated engine",

    // The deployment: the hello.
    SeatKindTransport: Prover @ Hello => "a daemon or attested seat is reached over TCP (or runs in the prover's process); a browser seat over a relay, WebTransport or wss",
    AttestedOneSeat: Seat @ Hello => "an attested seat is a session's one seat",
}

/// A refusal on sol-pqtlsn: the notary's table's or this one's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Notary(table::Rule),
    Sol(Rule),
}

impl Refusal {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Notary(r) => r.name(),
            Self::Sol(r) => r.name(),
        }
    }
    #[must_use]
    pub const fn why(self) -> &'static str {
        match self {
            Self::Notary(r) => r.why(),
            Self::Sol(r) => r.why(),
        }
    }
    #[must_use]
    pub const fn by(self) -> Who {
        match self {
            Self::Notary(r) => match r.by() {
                table::Who::Seat => Who::Seat,
                table::Who::Prover => Who::Prover,
            },
            Self::Sol(r) => r.by(),
        }
    }
    #[must_use]
    pub const fn at(self) -> At {
        match self {
            Self::Notary(_) => At::Hello,
            Self::Sol(r) => r.at(),
        }
    }
}

/// The verdict on a request's policy: what `CreateRequest` takes.
pub const fn request(r: &Request) -> Result<(), Rule> {
    match r.mode {
        Mode::SelfProving => {
            if !matches!(r.prover_pay, ProverPay::OnAnswer) {
                return Err(Rule::SelfPaysNoProver);
            }
        }
        Mode::Pool => {
            if !matches!(r.shape, Shape::Joint) {
                return Err(Rule::PoolTail);
            }
            if !matches!(r.engines, Engines::AuthenticatedOnly) {
                return Err(Rule::PoolAnyEngine);
            }
            if matches!(r.answer, Answer::Sealed) {
                return Err(Rule::PoolSealed);
            }
        }
    }
    Ok(())
}

/// The verdict on session `s` serving a request of policy `r` ([`request`] and the notary's
/// [`table::session`] being satisfied).
pub const fn serves(r: &Request, s: &Session) -> Result<(), Rule> {
    if !s.release.deferred() {
        return Err(Rule::RequestNeedsDeferred);
    }
    if s.release as u8 != r.answer.release() as u8 {
        return Err(Rule::AnswerRelease);
    }
    if !matches!(s.suite, Suite::ChaCha20Poly1305Sha256 | Suite::Aes128GcmSha256) {
        return Err(Rule::ChainSuite);
    }
    match shape_of(s.split) {
        Some(shape) if shape as u8 == r.shape as u8 => {}
        _ => return Err(Rule::ShapeMismatch),
    }
    if !s.check.covers(r.check) {
        return Err(Rule::CheckNotRun);
    }
    if !r.engines.allow(s.engine) {
        return Err(Rule::EngineNotAllowed);
    }
    Ok(())
}

/// [`request`], the notary's [`table::session`] and [`serves`], in that order: the whole verdict
/// on a session for a request, what the seat requires at its hello, the prover before it dials,
/// and the program at `Commit` of the statement ([`Session::of_statement`]).
pub const fn serve(r: &Request, s: &Session) -> Result<(), Refusal> {
    if let Err(e) = request(r) {
        return Err(Refusal::Sol(e));
    }
    if let Err(e) = table::session(s) {
        return Err(Refusal::Notary(e));
    }
    match serves(r, s) {
        Ok(()) => Ok(()),
        Err(e) => Err(Refusal::Sol(e)),
    }
}

/// The seat's half of [`deploy`]: whether a seat of kind `seat` runs session `s` (one the notary's
/// table accepts, for a request or not) over some transport its kind is reached by.
pub const fn seat_serves(s: &Session, seat: SeatKind) -> Result<(), Refusal> {
    let transport = match seat {
        SeatKind::Browser => Transport::WebTransport,
        SeatKind::Daemon | SeatKind::Attested => Transport::Tcp,
    };
    deploy(s, &Deployment { seat, transport, tx: TxFormat::Legacy })
}

/// The verdict on a deployment carrying session `s` (the notary's [`table::session`] being
/// satisfied). A daemon's operator may serve less (`NotaryLimits`); a browser seat runs with the
/// notary's default limits, which refuse tails, holding the connection and prepared sessions.
pub const fn deploy(s: &Session, d: &Deployment) -> Result<(), Refusal> {
    if let Err(e) = table::carried(s, d.transport) {
        return Err(Refusal::Notary(e));
    }
    let carried = d.transport.carried();
    let fits = match d.seat {
        SeatKind::Browser => carried,
        SeatKind::Daemon => !carried,
        SeatKind::Attested => matches!(d.transport, Transport::Tcp),
    };
    if !fits {
        return Err(Refusal::Sol(Rule::SeatKindTransport));
    }
    if matches!(d.seat, SeatKind::Attested) && !matches!(s.parties, table::Parties::TwoParty) {
        return Err(Refusal::Sol(Rule::AttestedOneSeat));
    }
    Ok(())
}

/// The one verdict on a combination: `Ok`, or the first refusal, in the order of a request's life
/// (its policy, the session, the session for the policy, the deployment).
pub const fn verdict(c: &Combination) -> Result<(), Refusal> {
    if let Err(e) = serve(&c.request, &c.session) {
        return Err(e);
    }
    deploy(&c.session, &c.deployment)
}

/// Whether a prover that runs `engine`, reaching a seat of kind `seat`, can serve a request of
/// policy `r` at all. A pool prover's daemon asks this before it dials a seat for a request.
#[must_use]
pub fn servable_by(r: &Request, engine: Engine, seat: SeatKind) -> bool {
    Session::all().any(|s| s.engine == engine && serve(r, &s).is_ok() && seat_serves(&s, seat).is_ok())
}

/// What a property of a combination means for whoever relies on its answer: whose collusion (or
/// failure) a forged answer needs, and what else follows. `docs/DESIGN.md` section 7 is printed
/// from [`TRUST`] (`--example combos -- --design`).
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
        forge: "the submitter and the seat; a seat's operator can commit with a fresh key, so in effect the seat alone",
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
        also: "A deviating prover can read the response early, walk away and retry: rerolling is not prevented. A missing release is nobody's on-chain (the seat's silence and a failed proof look the same), so only a self-proving request allows this engine.",
    },
    Trust {
        name: "Prover-held tail",
        applies: |r, _, _| matches!(r.shape, Shape::ProverTail),
        forge: "unchanged",
        also: "The body is attested only by its length.",
    },
    Trust {
        name: "Response check",
        applies: |r, _, _| !matches!(r.check, Check::Off),
        forge: "unchanged",
        also: "Adds attribution (FAULTED) and, for a pool request, the submitter's bond, posted with its commitment.",
    },
    Trust {
        name: "Sealed answer",
        applies: |r, _, _| matches!(r.answer, Answer::Sealed),
        forge: "unchanged",
        also: "The response is readable by the request's recipient alone, the seat included: the prover seals its pad to the recipient's Curve25519 key, and this one step is classical (a recorded box is opened by whoever later breaks Curve25519). The program checks the seat's release against the computation's commitment to its masked secret and never reads the response: no consumer reads an answer on-chain, and the recipient verifies it off-chain against the commitments.",
    },
    Trust {
        name: "Attested seat (section 8)",
        applies: |_, _, d| matches!(d.seat, SeatKind::Attested),
        forge:
            "the submitter and a seat whose listed image misbehaves, or a broken TEE (Intel, a listed platform's firmware, physical access, side channels)",
        also: "Removes trust in the seat's operator, adds a vendor.",
    },
    Trust {
        name: "Several listed seats",
        applies: |_, _, _| true,
        forge: "any one listed seat in place of the seat: an answer is as good as the weakest seat the request lists",
        also: "One seat is the default. With several, a seat that refuses or stalls costs one session attempt: another listed seat serves.",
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
    pub const COUNT: usize = Mode::ALL.len() * Shape::ALL.len() * Check::ALL.len() * ProverPay::ALL.len() * Engines::ALL.len() * Answer::ALL.len();

    /// Every policy.
    pub fn all() -> impl Iterator<Item = Self> {
        (0..Self::COUNT).map(|mut i| Self {
            mode: pick(Mode::ALL, &mut i),
            shape: pick(Shape::ALL, &mut i),
            check: pick(Check::ALL, &mut i),
            prover_pay: pick(ProverPay::ALL, &mut i),
            engines: pick(Engines::ALL, &mut i),
            answer: pick(Answer::ALL, &mut i),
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
    /// Every supported combination: each policy [`request`] accepts, with each session that serves
    /// it and each deployment that carries the session.
    pub fn supported() -> impl Iterator<Item = Self> {
        Request::all().filter(|r| request(r).is_ok()).flat_map(|r| {
            Session::all().filter(move |s| serve(&r, s).is_ok()).flat_map(move |s| {
                Deployment::all().filter(move |d| deploy(&s, d).is_ok()).map(move |d| Self { request: r, session: s, deployment: d })
            })
        })
    }

    /// The combination with one axis changed, for each axis and each other value of it: the
    /// neighbours of a combination. The refused neighbours of the supported combinations are the
    /// table's boundary, which the matrix harness asserts refusal by refusal.
    pub fn neighbours(&self) -> impl Iterator<Item = Self> + '_ {
        let me = *self;
        let requests = Request::all().filter_map(move |r| {
            let m = me.request;
            let d = (r.mode != m.mode) as u8
                + (r.shape != m.shape) as u8
                + (r.check != m.check) as u8
                + (r.prover_pay != m.prover_pay) as u8
                + (r.engines != m.engines) as u8
                + (r.answer != m.answer) as u8;
            (d == 1).then_some(Self { request: r, ..me })
        });
        let sessions = me.session.neighbours().map(move |s| Self { session: s, ..me });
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
    /// session that serves it and a deployment that carries it.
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
        // Pool: joint, three checks, two pay rules, authenticated-only, public. Self: two shapes and
        // three checks, each with both engine choices, public or sealed.
        assert_eq!(taken, 6 + 2 * 6 * 2);
    }

    /// No seat runs a session the program will refuse: a deferred session the notary's table
    /// accepts over a suite the program opens serves a policy the program takes.
    #[test]
    fn every_deferred_session_the_hello_admits_serves_a_policy() {
        let mut admitted = 0;
        for s in Session::all().filter(|s| s.release.deferred() && s.suite != Suite::Aes256GcmSha384 && table::session(s).is_ok()) {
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
        use pqtlsn_wire::statement::{Core, NotaryPosition, Release as R, Resumed, Shared, Statement};
        let z = [0u8; 32];
        for r in Request::all().filter(|r| request(r).is_ok()) {
            for s in Session::all().filter(|s| table::session(s).is_ok()) {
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
                    seat_keys: z,
                    share_root: z,
                };
                let (seats, threshold) = if s.parties == table::Parties::TwoParty { (1, 1) } else { (3, 2) };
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
                let st = Session::of_statement(&st, r.check).expect("every axis value has its byte");
                if serve(&r, &s).is_ok() {
                    assert_eq!(serve(&r, &st), Ok(()), "{r:?} {s:?}");
                } else if serve(&r, &st).is_ok() {
                    // Only what a statement cannot show: a prepared session, a check the session
                    // did not run. Each of those is refused at the hello.
                    assert!(s.bind != table::BindAt::Hello || s.check != r.check, "{r:?} {s:?} passes Commit and not the hello");
                }
            }
        }
    }

    /// Every rule refuses something, and a rule about the policy alone is the program's at
    /// `CreateRequest`.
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
        for s in Session::all().filter(|s| table::session(s).is_ok()) {
            for r in Request::all().filter(|r| request(r).is_ok()) {
                if let Err(e) = serves(&r, &s) {
                    assert_eq!(e.at(), At::Hello, "{e:?}");
                    note(e);
                }
            }
            for d in Deployment::all() {
                if let Err(Refusal::Sol(e)) = deploy(&s, &d) {
                    assert_eq!(e.at(), At::Hello, "{e:?}");
                    note(e);
                }
            }
        }
        for r in Rule::ALL {
            assert!(seen.contains(r), "{r:?} refuses nothing");
            assert!(!r.why().is_empty());
        }
        assert_eq!(Rule::ALL.len() + table::Rule::ALL.len(), 27);
    }

    /// The supported combinations, counted: a change to the table shows here.
    #[test]
    fn the_supported_combinations_are_counted() {
        let all: Vec<Combination> = Combination::supported().collect();
        assert!(all.iter().all(|c| verdict(c).is_ok()));
        assert_eq!(Request::COUNT, 96);
        // A joint, unchecked request: both engines, any group, bound at the hello or by a
        // message, either suite the program opens, the session running any of the three checks.
        let joint = Request {
            mode: Mode::SelfProving,
            shape: Shape::Joint,
            check: Check::Off,
            prover_pay: ProverPay::OnAnswer,
            engines: Engines::Any,
            answer: Answer::Public,
        };
        assert_eq!(Session::all().filter(|s| serve(&joint, s).is_ok()).count(), 2 * 3 * 2 * (3 * 2));
        // Sealed: the same sessions under the sealed release order, and no deferred one.
        let sealed = Request { answer: Answer::Sealed, ..joint };
        assert_eq!(Session::all().filter(|s| serve(&sealed, s).is_ok()).count(), 2 * 3 * 2 * (3 * 2));
        assert!(Session::all().filter(|s| serve(&sealed, s).is_ok()).all(|s| s.release == Release::Sealed));
        let deferred = Session::all().find(|s| serve(&joint, s).is_ok()).unwrap();
        assert_eq!(serve(&sealed, &deferred), Err(Refusal::Sol(Rule::AnswerRelease)));
        assert_eq!(serve(&joint, &Session { release: Release::Sealed, ..deferred }), Err(Refusal::Sol(Rule::AnswerRelease)));
        assert_eq!(request(&Request { mode: Mode::Pool, engines: Engines::AuthenticatedOnly, ..sealed }), Err(Rule::PoolSealed));
        // Authenticated-only: half of them, none asymmetric.
        let auth = Request { engines: Engines::AuthenticatedOnly, ..joint };
        assert_eq!(Session::all().filter(|s| serve(&auth, s).is_ok()).count(), 3 * 2 * (3 * 2));
        // A pool request: the sessions of a self-proving one, under either suite the program opens
        // (the check reads both, `table::Rule::CheckProfile`), checked or not; never AES-256-GCM.
        let pool = Request { mode: Mode::Pool, ..auth };
        for check in Check::ALL {
            let (pool, auth) = (Request { check: *check, ..pool }, Request { check: *check, ..auth });
            let served: Vec<Session> = Session::all().filter(|s| serve(&pool, s).is_ok()).collect();
            assert_eq!(served, Session::all().filter(|s| serve(&auth, s).is_ok()).collect::<Vec<_>>(), "{check:?}");
            for suite in [Suite::ChaCha20Poly1305Sha256, Suite::Aes128GcmSha256] {
                assert!(served.iter().any(|s| s.suite == suite && s.check == *check), "a pool request checked {check:?} under {suite:?}");
            }
            assert!(served.iter().all(|s| s.suite != Suite::Aes256GcmSha384));
        }
        let aes = Session::all().find(|s| s.suite == Suite::Aes128GcmSha256 && s.check == Check::TagsAndClose && serve(&pool, s).is_ok()).unwrap();
        assert_eq!(serve(&Request { check: Check::TagsAndClose, ..pool }, &aes), Ok(()));
        assert_eq!(serve(&pool, &Session { suite: Suite::Aes256GcmSha384, ..aes }), Err(Refusal::Notary(table::Rule::CheckProfile)));
        assert_eq!(serve(&pool, &Session { suite: Suite::Aes256GcmSha384, check: Check::Off, ..aes }), Err(Refusal::Sol(Rule::ChainSuite)));
        assert!(Session::all().filter(|s| serve(&auth, s).is_ok()).all(|s| s.engine == Engine::Authenticated));
        // A prover-held tail under a check: never asking the server.
        let tail = Request { shape: Shape::ProverTail, check: Check::Tags, ..joint };
        assert!(Session::all().filter(|s| serve(&tail, s).is_ok()).all(|s| s.split == Split::ProverTail));
        // A browser seat carries a joint session over its three transports, in both formats.
        let s = Session::all().find(|s| serve(&joint, s).is_ok()).unwrap();
        assert_eq!(Deployment::all().filter(|d| d.seat == SeatKind::Browser && deploy(&s, d).is_ok()).count(), 3 * 2);
        // A daemon in the prover's process or over TCP; an attested seat over TCP.
        assert_eq!(Deployment::all().filter(|d| d.seat == SeatKind::Daemon && deploy(&s, d).is_ok()).count(), 2 * 2);
        assert_eq!(Deployment::all().filter(|d| d.seat == SeatKind::Attested && deploy(&s, d).is_ok()).count(), 2);
    }

    /// The seat's half of the deployment is the table's: a seat of a kind runs a session exactly
    /// when some deployment of that kind carries it.
    #[test]
    fn a_seat_serves_what_some_deployment_of_its_kind_carries() {
        for s in Session::all().filter(|s| table::session(s).is_ok()) {
            for kind in SeatKind::ALL {
                let carried = Deployment::all().any(|d| d.seat == *kind && deploy(&s, &d).is_ok());
                assert_eq!(seat_serves(&s, *kind).is_ok(), carried, "{s:?} {kind:?}");
            }
            assert_eq!(seat_serves(&s, SeatKind::Daemon), Ok(()), "a daemon serves every session the notary's table has");
        }
    }

    /// A pool prover's daemon: it can serve a request only with an engine and a seat that some
    /// supported combination has.
    #[test]
    fn servable_by_follows_the_table() {
        let joint = Request {
            mode: Mode::SelfProving,
            shape: Shape::Joint,
            check: Check::Tags,
            prover_pay: ProverPay::OnAnswer,
            engines: Engines::Any,
            answer: Answer::Public,
        };
        assert!(servable_by(&joint, Engine::Asymmetric, SeatKind::Browser));
        assert!(servable_by(&joint, Engine::Authenticated, SeatKind::Daemon));
        assert!(!servable_by(&joint, Engine::Resumption, SeatKind::Daemon));
        // A pool request: no asymmetric session, whatever the seat; allowing any engine, nothing.
        let pool = Request { mode: Mode::Pool, prover_pay: ProverPay::OnMatch, engines: Engines::default_for(Mode::Pool), ..joint };
        assert!(!servable_by(&pool, Engine::Asymmetric, SeatKind::Browser) && !servable_by(&pool, Engine::Asymmetric, SeatKind::Daemon));
        assert!(servable_by(&pool, Engine::Authenticated, SeatKind::Daemon));
        let pool_any = Request { engines: Engines::Any, ..pool };
        assert_eq!(request(&pool_any), Err(Rule::PoolAnyEngine));
        assert!(!servable_by(&pool_any, Engine::Authenticated, SeatKind::Daemon));
        let tail = Request {
            mode: Mode::SelfProving,
            shape: Shape::ProverTail,
            check: Check::Off,
            prover_pay: ProverPay::OnAnswer,
            engines: Engines::Any,
            answer: Answer::Public,
        };
        // A sealed pool request is refused at creation, so no prover serves it.
        assert!(!servable_by(&Request { answer: Answer::Sealed, ..pool }, Engine::Authenticated, SeatKind::Daemon));
        assert!(servable_by(&tail, Engine::Authenticated, SeatKind::Daemon));
        // A browser seat runs with the notary's default limits, which refuse tails: that is the
        // operator's switch (`NotaryLimits`), not a combination, so the table admits it.
        assert!(servable_by(&tail, Engine::Authenticated, SeatKind::Browser));
    }

    /// The trust statements cover the table and nothing else.
    #[test]
    fn every_supported_combination_has_its_trust_stated() {
        let has = |c: &Combination, t: &Trust| (t.applies)(&c.request, &c.session, &c.deployment);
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

    /// The byte encodings the accounts use.
    #[test]
    fn bytes_round_trip() {
        use crate::account::request as rq;
        assert_eq!((Mode::Pool as u8, Mode::SelfProving as u8), (rq::MODE_POOL, rq::MODE_SELF));
        assert_eq!((Shape::Joint as u8, Shape::ProverTail as u8), (rq::SHAPE_JOINT, rq::SHAPE_PROVER_TAIL));
        assert_eq!((Check::Tags as u8, Check::TagsAndClose as u8), (rq::CHECK_TAGS, rq::CHECK_TAGS | rq::CHECK_CLOSE));
        assert_eq!((ProverPay::OnAnswer as u8, ProverPay::OnMatch as u8), (rq::PAY_ON_ANSWER, rq::PAY_ON_MATCH));
        assert_eq!((Engines::Any as u8, Engines::AuthenticatedOnly as u8), (rq::ENGINES_ANY, rq::ENGINES_AUTHENTICATED_ONLY));
        assert_eq!((Suite::Aes128GcmSha256 as u8, Suite::ChaCha20Poly1305Sha256 as u8), (rq::SUITE_AES_128_GCM, rq::SUITE_CHACHA20_POLY1305));
        assert_eq!((Answer::Public as u8, Answer::Sealed as u8), (rq::ANSWER_PUBLIC, rq::ANSWER_SEALED));
        assert_eq!(Request::of(0, 0, 2, 0, 0, 0), None, "close without tags");
        assert_eq!(Request::of(0, 0, 0, 0, 2, 0), None, "an engines byte with no meaning");
        assert_eq!(Request::of(1, 0, 0, 0, 0, 2), None, "an answer byte with no meaning");
        assert_eq!((Engines::default_for(Mode::Pool), Engines::default_for(Mode::SelfProving)), (Engines::AuthenticatedOnly, Engines::Any));
    }
}
