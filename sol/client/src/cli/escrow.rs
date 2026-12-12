//! `pqtlsn-sol escrow`: conditional payments released by a web value (`sol/escrow`,
//! `docs/ESCROW.md`).
//!
//! The payer proposes (`propose`, its amount deposited): released to the payee if a reading of the
//! question meets the condition by the deadline, refunded otherwise. The payee reads every term and
//! accepts (`show`, `accept --terms-hash`, its deposit if the terms ask one). Anyone then asks a seat
//! of the payment the question and submits the answer (`ask`, the `Submit` riding in the
//! transaction that settles and closes its request; or `submit` for a request answered elsewhere);
//! `settle` releases as soon as the readings hold, or refunds after the deadline, and closes the
//! payment in the same transaction. The payer may release at once (`release`), the payee refund at
//! once (`refund`); an unaccepted payment is cancelled after its accept-by time.
//!
//! A payment stores its request template's digest, not the request: `show` and `accept` name the
//! request (method and URL) only when they can check it, from `--url` (and its `--header`s and
//! `--data`) or from a feeds topic of the same question; `accept` refuses terms it cannot show.

use crate::answer::{self, Question};
use crate::ctx::{App, Ctx, Global};
use crate::escrow::{condition_name, row_name, state_name, EscrowIx};
use crate::out::{b58, dregg, iso_date, parse_dregg, Out};
use crate::profile::Res;
use crate::question::{QueryArgs, RequestArgs};
use pqtlsn_crypto::hex;
use pqtlsn_escrow::layout::payment as P;
use pqtlsn_escrow::{condition, state, Payment, Propose};
use pqtlsn_sol_seat::soltx::Address;
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use serde_json::json;

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Propose a payment to a payee: the question, the condition, the seats whose readings count,
    /// the times; your amount is deposited now.
    Propose(Box<ProposeArgs>),
    /// Every term of a payment and where it stands.
    Show(ShowArgs),
    /// Accept a payment as its payee after reading it (`show`): its terms are printed again, and the
    /// terms hash you read must be the payment's; your deposit (if the terms ask one) is deposited.
    Accept(AcceptArgs),
    /// Ask one of the payment's seats its question as your own prover, submit the answer, then
    /// settle and close the request.
    Ask(AskArgs),
    /// Submit a FULFILLED request (answered elsewhere) as a reading.
    Submit(SubmitArgs),
    /// As the payer: release the payment to the payee now, and close it (its rent to you).
    Release(PaymentArg),
    /// As the payee: refund the payment (and your deposit) to the payer now, and close it.
    Refund(PaymentArg),
    /// Settle a payment: released as soon as its readings hold, refunded once the deadline (and the
    /// skew after it) has passed with none; it closes in the same transaction (its rent to the payer).
    Settle(PaymentArg),
    /// Cancel a payment its payee did not accept by its accept-by time: the amount back to the payer.
    Cancel(PaymentArg),
    /// Close a payment released or refunded but left open (by a client that settled it alone): its
    /// rent back to the payer.
    Close(PaymentArg),
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub enum Condition {
    /// Released if the value is at least the target (decimals compared exactly).
    Ge,
    /// Released if the value is greater than the target.
    Gt,
    /// Released if the value is at most the target.
    Le,
    /// Released if the value is less than the target.
    Lt,
    /// Released if the value's bytes are the target's (a string, a bool, a number as written).
    Eq,
}

impl Condition {
    const fn code(self) -> u8 {
        match self {
            Self::Ge => condition::GE,
            Self::Gt => condition::GT,
            Self::Le => condition::LE,
            Self::Lt => condition::LT,
            Self::Eq => condition::EQ,
        }
    }
}

/// A time for an option: Unix seconds, `YYYY-MM-DD` (midnight UTC), `YYYY-MM-DDTHH:MM[:SS]Z`, or a
/// span from now, `+<n>` with `s`, `m`, `h` or `d` (`+30m`, `+7d`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum When {
    At(u64),
    In(u64),
}

impl When {
    /// The Unix time this names, `now` being the chain's clock.
    #[must_use]
    pub fn at(self, now: u64) -> u64 {
        match self {
            Self::At(t) => t,
            Self::In(s) => now.saturating_add(s),
        }
    }
}

pub fn parse_when(s: &str) -> Result<When, String> {
    let bad = || format!("{s}: a time is Unix seconds, YYYY-MM-DD, YYYY-MM-DDTHH:MM[:SS]Z, or +<n>s/m/h/d from now");
    if let Some(span) = s.strip_prefix('+') {
        let (n, unit) = span.split_at(span.len().saturating_sub(1));
        let n: u64 = n.parse().map_err(|_| bad())?;
        let mul = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3_600,
            "d" => 86_400,
            _ => return Err(bad()),
        };
        return n.checked_mul(mul).map(When::In).ok_or_else(bad);
    }
    let (day, time) = match s.split_once('T') {
        Some((d, t)) => (d, Some(t.strip_suffix('Z').ok_or_else(bad)?)),
        None => (s, None),
    };
    let base = crate::cli::parse_date(day).map_err(|_| bad())?;
    let secs = match time {
        None => 0,
        Some(t) => {
            let parts: Vec<&str> = t.split(':').collect();
            let num = |x: &str, max: i64| x.parse::<i64>().ok().filter(|v| (0..max).contains(v) && x.len() == 2).ok_or_else(bad);
            match parts.as_slice() {
                [h, m] => num(h, 24)? * 3_600 + num(m, 60)? * 60,
                [h, m, sec] => num(h, 24)? * 3_600 + num(m, 60)? * 60 + num(sec, 60)?,
                _ => return Err(bad()),
            }
        }
    };
    u64::try_from(base + secs).map(When::At).map_err(|_| bad())
}

#[derive(clap::Args)]
pub struct ProposeArgs {
    /// The URL whose response answers the question (`https://`).
    pub url: String,
    #[command(flatten)]
    pub request: RequestArgs,
    #[command(flatten)]
    pub query: QueryArgs,
    /// The payee's address (who is paid if the condition is met, and accepts).
    #[arg(long)]
    pub payee: String,
    /// What you pay, in DREGG, deposited now.
    #[arg(long, value_parser = parse_dregg)]
    pub amount: u64,
    /// What the payee deposits when it accepts, in DREGG: released back to it with the payment,
    /// forfeited to you on a refund (a bond). Zero: a pure conditional payment.
    #[arg(long, value_parser = parse_dregg, default_value = "0")]
    pub payee_deposit: u64,
    /// How the value is compared with --target: the payment is released if it holds.
    #[arg(long, value_enum)]
    pub condition: Condition,
    /// What the value is compared with (a decimal for ge/gt/le/lt; the exact bytes for eq).
    #[arg(long)]
    pub target: String,
    /// Your own seat (by name in the profile, or address), if you run one: the payee proving
    /// through it releases with one reading. None: only the neutral seats release.
    #[arg(long)]
    pub my_seat: Option<String>,
    /// A neutral seat, owned by neither party (name or address; repeat the option).
    #[arg(long = "neutral", required_unless_present = "images")]
    pub neutral: Vec<String>,
    /// An image (hex, `seat/image/RELEASES.json`'s `images[].image`) any attested seat running it
    /// on a listed --platform is a neutral seat by, nobody naming it (repeat). Each machine counts
    /// once; anyone may run one, the payee too. At most 8 neutral seats, and 18 entries over
    /// neutral seats, images, platforms and provers. The lists are fixed once both parties sign.
    #[arg(long = "image", requires = "platforms")]
    pub images: Vec<String>,
    /// A platform (hex, `RELEASES.json`'s `platforms[].platform`) a listed image is taken on
    /// (repeat).
    #[arg(long = "platform", requires = "images")]
    pub platforms: Vec<String>,
    /// Take an attested neutral seat only on a machine Intel rates UpToDate (else
    /// SWHardeningNeeded too).
    #[arg(long)]
    pub up_to_date_only: bool,
    /// The lowest Intel TCB evaluation number taken for an attested neutral seat.
    #[arg(long, default_value_t = 0)]
    pub min_tcb_eval: u32,
    /// The earliest Intel TCB date taken for an attested neutral seat (YYYY-MM-DD or Unix seconds).
    #[arg(long, value_parser = crate::cli::parse_date, default_value = "0")]
    pub min_tcb_date: i64,
    /// The only prover whose neutral readings count (repeat). None: anyone's (the reading is as
    /// good as the neutral seat). A reading through your own seat takes no prover list.
    #[arg(long = "prover")]
    pub provers: Vec<String>,
    /// Neutral seats whose readings release (at most the neutral seats listed, or 8 with an
    /// --image).
    #[arg(long, default_value_t = 1)]
    pub q: u8,
    /// The SHA-256 of a server key's SubjectPublicKeyInfo a reading may be under (hex; repeat
    /// for up to 4). Default: the key the server presents now.
    #[arg(long, conflicts_with = "name_only")]
    pub spki: Vec<String>,
    /// Any key a certificate for the name carries (no key pinned).
    #[arg(long)]
    pub name_only: bool,
    /// A reading's server `Date` must be at least this (default: the chain's clock now).
    #[arg(long, value_parser = parse_when)]
    pub not_before: Option<When>,
    /// A reading's server `Date` must be at most this: with none by then, the payment refunds
    /// (once --max-skew-s more has passed).
    #[arg(long, value_parser = parse_when)]
    pub deadline: When,
    /// The payee accepts by this (default: a day from now, or the deadline if sooner); until then
    /// your amount stays in the vault, after it anyone cancels an unaccepted payment.
    #[arg(long, value_parser = parse_when)]
    pub accept_by: Option<When>,
    /// A reading's `Date` at most this many seconds before the chain's clock when submitted.
    #[arg(long, default_value_t = 600)]
    pub max_skew_s: u32,
    /// The payment's id between you and the payee (default: the chain's clock now).
    #[arg(long)]
    pub id: Option<u64>,
}

/// How a payment's request is named, to check it against the payment's template digest.
#[derive(clap::Args, Clone, Default)]
pub struct UrlArgs {
    /// The URL the payment's request asks (checked against its template digest).
    #[arg(long)]
    pub url: Option<String>,
    #[command(flatten)]
    pub request: RequestArgs,
}

#[derive(clap::Args)]
pub struct ShowArgs {
    /// The payment's address.
    pub payment: String,
    #[command(flatten)]
    pub url: UrlArgs,
}

#[derive(clap::Args)]
pub struct AcceptArgs {
    /// The payment's address.
    pub payment: String,
    /// The terms hash `show` printed for the terms you read and agree to (hex).
    #[arg(long)]
    pub terms_hash: String,
    #[command(flatten)]
    pub url: UrlArgs,
}

#[derive(clap::Args)]
pub struct AskArgs {
    /// The payment's address.
    pub payment: String,
    /// The seat to ask: one the payment takes (name in the profile, or address): the payer's own,
    /// a listed neutral seat, or an attested seat of a listed image.
    #[arg(long)]
    pub seat: String,
    /// The session's engine, as `ask`'s: `authenticated` (the prover cannot read the response
    /// before the seat signs) or `asymmetric` (far less traffic, for a seat in a browser tab on a
    /// home uplink; a prover that reads it early gets no receipt).
    #[arg(long, value_enum, default_value = "authenticated")]
    pub engine: pqtlsn_cli::notarize::EngineChoice,
    #[command(flatten)]
    pub url: UrlArgs,
}

#[derive(clap::Args)]
pub struct SubmitArgs {
    /// The payment's address.
    pub payment: String,
    /// The FULFILLED request to submit.
    #[arg(long)]
    pub request: String,
}

#[derive(clap::Args)]
pub struct PaymentArg {
    /// The payment's address.
    pub payment: String,
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let e = Escrow::new(&ctx)?;
    match c {
        Cmd::Propose(a) => e.propose(&a, out),
        Cmd::Show(a) => {
            let p = addr("payment", &a.payment)?;
            e.print(&p, &e.payment(&p)?, &a.url, out)
        }
        Cmd::Accept(a) => e.accept(&a, out),
        Cmd::Ask(a) => e.ask(&a, out),
        Cmd::Submit(a) => {
            let p = addr("payment", &a.payment)?;
            e.submit(&p, &addr("request", &a.request)?, out)?;
            e.print(&p, &e.payment(&p)?, &UrlArgs::default(), out)
        }
        Cmd::Release(a) => e.concede(&addr("payment", &a.payment)?, true, out),
        Cmd::Refund(a) => e.concede(&addr("payment", &a.payment)?, false, out),
        Cmd::Settle(a) => e.settle(&addr("payment", &a.payment)?, out),
        Cmd::Cancel(a) => e.close(&addr("payment", &a.payment)?, true, out),
        Cmd::Close(a) => e.close(&addr("payment", &a.payment)?, false, out),
    }
}

fn addr(what: &str, s: &str) -> Res<Address> {
    crate::net::addr(what, s)
}

struct Escrow<'a> {
    ctx: &'a Ctx,
    ix: EscrowIx,
}

impl<'a> Escrow<'a> {
    fn new(ctx: &'a Ctx) -> Res<Self> {
        Ok(Self { ctx, ix: EscrowIx { program: ctx.program(App::Escrow)?, mint: ctx.mint()? } })
    }

    fn payment(&self, p: &Address) -> Res<Vec<u8>> {
        let d = self.ctx.chain.owned("payment", p, &self.ix.program)?;
        if Payment::read(&d).is_none() {
            return Err(format!("{} is an account of the escrow program, not a payment", b58(p)));
        }
        Ok(d)
    }

    /// The chain's clock, Unix seconds.
    fn now(&self) -> Res<u64> {
        Ok(u64::try_from(self.ctx.chain.clock()?.1).unwrap_or(0))
    }

    fn send(&self, what: &str, ixs: &[pqtlsn_sol_seat::soltx::Instruction], out: &mut Out) -> Res<()> {
        let kp = self.ctx.keypair()?;
        let l = self.ctx.chain.send(what, ixs, &[&kp])?;
        out.note(l.line());
        out.push("transactions", l.json());
        Ok(())
    }

    /// A seat as the base program holds it, and its owner.
    fn seat_owner(&self, name: &str) -> Res<(Address, Address)> {
        let (s, _) = self.ctx.seat(name)?;
        let d = self.ctx.chain.owned("seat", &s, &self.ctx.base())?;
        if st::height_of(&d).is_none() {
            return Err(format!("seat {} is an account of the base program but not a seat", b58(&s)));
        }
        Ok((s, d[st::OWNER..st::OWNER + 32].try_into().expect("32")))
    }

    fn propose(&self, a: &ProposeArgs, out: &mut Out) -> Res<()> {
        let me = self.ctx.keypair()?.address();
        let payee = addr("--payee", &a.payee)?;
        let mut seats = Vec::new();
        for (j, name) in a.my_seat.iter().chain(&a.neutral).enumerate() {
            let (s, owner) = self.seat_owner(name)?;
            let (ok, want) = if j == 0 && a.my_seat.is_some() {
                (owner == me, "your own seat (--my-seat) must be yours")
            } else {
                (owner != me && owner != payee, "a neutral seat must be neither party's")
            };
            if !ok {
                return Err(format!("seat {} is owned by {} ({want})", b58(&s), b58(&owner)));
            }
            seats.push(s);
        }
        let url = &a.url;
        let name = crate::question::host_of(url)?;
        let template = pqtlsn_wire::digest::template_digest(&pqtlsn_crypto::keccak::Keccak256, &a.request.template(url)?);
        let keys: Vec<u8> = if a.name_only {
            Vec::new()
        } else if a.spki.is_empty() {
            let k = answer::server_key(self.ctx, url)?;
            out.note(format!("pinning the key {name} presents now: spki-sha256 {}", hex(&k)));
            k.to_vec()
        } else {
            a.spki
                .iter()
                .map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--spki {h}: 32 bytes of hex")))
                .collect::<Res<Vec<_>>>()?
                .concat()
        };
        let q = a.query.query()?.encode();
        let hashes = |flag: &str, l: &[String]| {
            l.iter()
                .map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--{flag} {h}: 32 bytes of hex")))
                .collect::<Res<Vec<_>>>()
                .map(|v| v.concat())
        };
        let (images, platforms) = (hashes("image", &a.images)?, hashes("platform", &a.platforms)?);
        let provers = a.provers.iter().map(|p| addr("--prover", p)).collect::<Res<Vec<_>>>()?.concat();
        let now = self.now()?;
        let deadline = a.deadline.at(now);
        let accept_by = a.accept_by.map_or_else(|| now.saturating_add(86_400).min(deadline), |w| w.at(now));
        let not_before = a.not_before.map_or(now, |w| w.at(now));
        let id = a.id.unwrap_or(now);
        let p = Propose {
            payee,
            id,
            amount: a.amount,
            payee_deposit: a.payee_deposit,
            not_before,
            deadline,
            accept_by,
            max_skew_s: a.max_skew_s,
            condition: a.condition.code(),
            q: a.q,
            n_neutral: u8::try_from(a.neutral.len()).map_err(|_| "--neutral: at most 8")?,
            own_seat: a.my_seat.is_some(),
            name_only: a.name_only,
            keys: &keys,
            value_kind: a.query.value_type.code(),
            target: a.target.as_bytes(),
            query_index: 0,
            template,
            name: name.as_bytes(),
            query: &q,
            images: &images,
            platforms: &platforms,
            floors: pqtlsn_sol_wire::accept::Floors {
                max_status: u8::from(!a.up_to_date_only),
                min_tcb_eval: a.min_tcb_eval,
                min_tcb_date: a.min_tcb_date,
            },
            provers: &provers,
        };
        if !p.valid(&me) {
            return Err(format!(
                "the terms are refused: the payee must not be you, an --amount above zero, 1 <= --q ({}) <= neutral seats ({}, or 8 with an --image), at most 8 neutral seats and 18 entries over neutral seats, images, platforms and provers, none twice, a --target the --condition reads (a decimal for ge/gt/le/lt, read as --type number or string), --not-before ({}) and --accept-by ({}) no later than --deadline ({})",
                a.q,
                a.neutral.len(),
                iso_date(not_before),
                iso_date(accept_by),
                iso_date(deadline),
            ));
        }
        let payer_token = self.ctx.token_from(&me)?;
        self.send("escrow_propose", &[self.ix.propose(me, payer_token, &seats, &p)], out)?;
        let payment = self.ix.payment(&me, &payee, id);
        let given = UrlArgs { url: Some(url.clone()), request: a.request.clone() };
        self.print(&payment, &self.payment(&payment)?, &given, out)
    }

    fn accept(&self, a: &AcceptArgs, out: &mut Out) -> Res<()> {
        let payment = addr("payment", &a.payment)?;
        let d = self.payment(&payment)?;
        self.print(&payment, &d, &a.url, out)?;
        let named = self.request_of(&d, &a.url)?;
        let want = pqtlsn_crypto::parse_hex_array::<32>(&a.terms_hash).ok_or("--terms-hash: 32 bytes of hex")?;
        let k = Payment::read(&d).ok_or("not a payment")?;
        if k.key(P::TERMS_HASH) != want {
            return Err(format!(
                "the payment's terms hash is {}, not the {} you read: read the terms again (`escrow show`)",
                hex(&k.key(P::TERMS_HASH)),
                a.terms_hash
            ));
        }
        if k.state() != state::PROPOSED {
            return Err(format!("the payment is {}, not PROPOSED", state_name(k.state())));
        }
        let me = self.ctx.keypair()?.address();
        if me != k.key(P::PAYEE) {
            return Err(format!("you ({}) are not the payment's payee ({})", b58(&me), b58(&k.key(P::PAYEE))));
        }
        if named.is_none() {
            return Err("the payment names its request only by a template digest: pass --url (with the --header and --data the request carries) to check which request you are agreeing to".into());
        }
        let deposit = k.u64(P::PAYEE_DEPOSIT);
        // A pure payment takes nothing from the payee: any account stands in for its DREGG account.
        let payee_token = if deposit > 0 { self.ctx.token_from(&me)? } else { self.ctx.token_of(&me)? };
        self.ctx.confirm(&if deposit > 0 {
            format!(
                "Accept, depositing {} DREGG (back to you on a release, the payer's on a refund) for a payment of {} DREGG?",
                dregg(deposit),
                dregg(k.u64(P::AMOUNT))
            )
        } else {
            format!("Accept a payment of {} DREGG, depositing nothing?", dregg(k.u64(P::AMOUNT)))
        })?;
        self.send("escrow_accept", &[self.ix.accept(me, payment, payee_token, &want)], out)?;
        out.line(format!("payment {} ACTIVE", b58(&payment)));
        out.set("state", "ACTIVE");
        Ok(())
    }

    fn ask(&self, a: &AskArgs, out: &mut Out) -> Res<()> {
        let payment = addr("payment", &a.payment)?;
        let d = self.payment(&payment)?;
        let k = Payment::read(&d).ok_or("not a payment")?;
        if d[P::QUERY_INDEX] != 0 {
            return Err("the payment's question is query #1 or later of a request: ask it with `pqtlsn-sol request create`".into());
        }
        if k.state() != state::ACTIVE {
            return Err(format!("the payment is {}: readings are taken while it is ACTIVE", state_name(k.state())));
        }
        let now = self.now()?;
        if now.saturating_add(pqtlsn_escrow::FUTURE_S) < k.u64(P::NOT_BEFORE) {
            return Err(format!(
                "too early: a reading counts from {} (the server's Date), and the chain's clock is {}",
                iso_date(k.u64(P::NOT_BEFORE)),
                iso_date(now)
            ));
        }
        if now > k.u64(P::DEADLINE) {
            return Err(format!("too late: a reading counts only if dated by the deadline, {}", iso_date(k.u64(P::DEADLINE))));
        }
        let (seat, _) = self.ctx.seat(&a.seat)?;
        if k.seat_index(&seat).is_none() && k.neutral().images.is_empty() {
            return Err(format!("seat {} is none of the payment's seats, and it lists no image an attested seat is taken by", b58(&seat)));
        }
        // A seat this prover cannot dial is a tab: a payment's question is public, so a pool prover
        // with a public address serves it, and nothing is created here.
        if !answer::has_way(self.ctx, &seat) {
            return Err(format!(
                "{} Then `pqtlsn-sol escrow submit {} --request <it>` once it is FULFILLED.",
                answer::tab_route(&a.seat, false),
                b58(&payment)
            ));
        }
        let Some(Asked { url, headers, data }) = self.request_of(&d, &a.url)? else {
            return Err("the payment names its request only by a template digest: pass --url (with its --header and --data)".into());
        };
        // Terms of several keys: the one the server presents now.
        let keys: Vec<[u8; 32]> = k.keys().chunks_exact(32).map(|x| x.try_into().expect("32")).collect();
        let mut request = pqtlsn_cli::notarize::Request::get(&url)?;
        let pinned = if d[P::NAME_ONLY] == 0 { Some(answer::presented_key(self.ctx, &request.url, &keys)?) } else { None };
        request.headers = headers;
        request.data = data;
        let probe = answer::keeper_probe(self.ctx, std::slice::from_ref(&request), out)?;
        let q = Question {
            requests: vec![request],
            query: k.query().to_vec(),
            seats: vec![seat],
            pool: None,
            seat_fee: None,
            deadline_slots: None,
            limits: Some(probe.limits()),
            check: Some(probe.check()),
            spki_sha256: pinned,
            template: Some(k.key(P::TEMPLATE)),
            sealed_to: None,
        };
        let made = answer::create(self.ctx, &q, out)?;
        let request = made.request;
        for l in &made.landed {
            out.push("transactions", l.json());
        }
        out.set("request", b58(&request));
        let ans = answer::answer_with(self.ctx, &request, &q, None, a.engine.engine(), out);
        // The answer is submitted in the transaction that settles and closes the request (the seat
        // paid, the rent back). That transaction is simulated first, so a refused `Submit` lands
        // nothing; the request is then finished alone, whatever became of it.
        let me = self.ctx.keypair()?.address();
        let submit = [self.ix.submit(me, payment, request)];
        let (submitted, finished) = match &ans {
            Ok(x) if x.state == rq::FULFILLED => match crate::finish::finish_with(self.ctx, &request, ("escrow_submit", &submit), out) {
                Ok(ls) => (Ok(()), Ok(ls)),
                Err(e) => (Err(e), crate::finish::finish(self.ctx, &request, out)),
            },
            Ok(x) => (
                Err(format!("request {} concluded {}: nothing to submit", b58(&request), x.state_name)),
                crate::finish::finish(self.ctx, &request, out),
            ),
            Err(e) => (Err(e.clone()), crate::finish::finish(self.ctx, &request, out)),
        };
        if let Ok(ls) = &finished {
            for l in ls {
                out.push("transactions", l.json());
            }
        }
        submitted?;
        finished?;
        self.print(&payment, &self.payment(&payment)?, &UrlArgs::default(), out)
    }

    fn submit(&self, payment: &Address, request: &Address, out: &mut Out) -> Res<()> {
        let me = self.ctx.keypair()?.address();
        // A request of the base program, or nothing is sent.
        crate::finish::request(self.ctx, request)?;
        self.send("escrow_submit", &[self.ix.submit(me, *payment, *request)], out)
    }

    /// `release` (the payer, `release`) or `refund` (the payee): the vault to the other party now,
    /// and the payment closed in the same transaction (its rent to the payer).
    fn concede(&self, payment: &Address, release: bool, out: &mut Out) -> Res<()> {
        let d = self.payment(payment)?;
        let k = Payment::read(&d).ok_or("not a payment")?;
        let me = self.ctx.keypair()?.address();
        let (payer, payee) = (k.key(P::PAYER), k.key(P::PAYEE));
        let (role, to) = if release { ("payer", payee) } else { ("payee", payer) };
        if me != if release { payer } else { payee } {
            return Err(format!(
                "you ({}) are not the payment's {role}: only the {role} {}",
                b58(&me),
                if release { "releases it" } else { "refunds it" }
            ));
        }
        if k.state() != state::ACTIVE {
            return Err(format!("the payment is {}, not ACTIVE", state_name(k.state())));
        }
        let (tt, create) = self.ctx.token_to(if release { "the payee" } else { "the payer" }, &to, &me, out)?;
        let (pt, create_p) = if to == payer { (tt, None) } else { self.ctx.token_to("the payer", &payer, &me, out)? };
        let all = k.u64(P::AMOUNT) + k.u64(P::PAYEE_DEPOSIT);
        self.ctx.confirm(&if release {
            format!("Release {} DREGG to the payee {} now?", dregg(all), b58(&payee))
        } else {
            format!("Refund {} DREGG (the payment and your deposit) to the payer {} now?", dregg(all), b58(&payer))
        })?;
        let ixs: Vec<_> =
            create.into_iter().chain(create_p).chain([self.ix.concede(me, *payment, tt), self.ix.close(me, *payment, pt, payer)]).collect();
        self.send(if release { "escrow_release+close" } else { "escrow_refund+close" }, &ixs, out)?;
        let word = if release { "RELEASED" } else { "REFUNDED" };
        out.line(format!("payment {} {word} by its {role}: {} DREGG to {}; closed, its rent to the payer", b58(payment), dregg(all), b58(&to)));
        out.set("payment", b58(payment));
        out.set("settled", json!({"row": pqtlsn_escrow::row::CONCEDED, "outcome": word.to_lowercase()}));
        out.set("state", "CLOSED");
        Ok(())
    }

    fn settle(&self, payment: &Address, out: &mut Out) -> Res<()> {
        let d = self.payment(payment)?;
        let k = Payment::read(&d).ok_or("not a payment")?;
        let now = self.now()?;
        let Some((row, release)) = pqtlsn_escrow::settlement(&k, now) else {
            return Err(match k.state() {
                state::ACTIVE => format!(
                    "nothing to settle yet: no reading releases it, and it refunds after {} (the deadline and {} s of skew; the chain's clock is {})",
                    iso_date(k.refund_after()),
                    k.max_skew_s(),
                    iso_date(now)
                ),
                s => format!("the payment is {}", state_name(s)),
            });
        };
        let me = self.ctx.keypair()?.address();
        let (payer, payee) = (k.key(P::PAYER), k.key(P::PAYEE));
        let (pt, cp) = self.ctx.token_to("the payer", &payer, &me, out)?;
        let (tt, ct) = if release { self.ctx.token_to("the payee", &payee, &me, out)? } else { (pt, None) };
        // Settled and closed in one transaction: the payment's and its vault's rent back at once.
        let ixs: Vec<_> = cp.into_iter().chain(ct).chain(self.ix.settle_and_close(me, *payment, tt, pt, payer)).collect();
        self.send("escrow_settle+close", &ixs, out)?;
        let word = if release { "released" } else { "refunded" };
        let all = k.u64(P::AMOUNT) + k.u64(P::PAYEE_DEPOSIT);
        out.line(format!(
            "payment {} {word} (row {row}: {}): {} DREGG to {}; closed, its rent to the payer",
            b58(payment),
            row_name(row),
            dregg(all),
            b58(if release { &payee } else { &payer })
        ));
        out.set("payment", b58(payment));
        out.set("settled", json!({"row": row, "outcome": word}));
        out.set("state", "CLOSED");
        Ok(())
    }

    fn close(&self, payment: &Address, cancel: bool, out: &mut Out) -> Res<()> {
        let d = self.payment(payment)?;
        let k = Payment::read(&d).ok_or("not a payment")?;
        let payer = k.key(P::PAYER);
        let me = self.ctx.keypair()?.address();
        if cancel {
            let now = self.now()?;
            if k.state() != state::PROPOSED || now <= k.u64(P::ACCEPT_BY) {
                return Err(format!(
                    "only a PROPOSED payment past its accept-by time ({}) is cancelled; this one is {} at {}",
                    iso_date(k.u64(P::ACCEPT_BY)),
                    state_name(k.state()),
                    iso_date(now)
                ));
            }
        } else if k.state() < state::RELEASED {
            return Err(format!("the payment is {}: it closes once RELEASED or REFUNDED", state_name(k.state())));
        }
        let (pt, create) = self.ctx.token_to("the payer", &payer, &me, out)?;
        let ix = if cancel { self.ix.cancel(me, *payment, pt, payer) } else { self.ix.close(me, *payment, pt, payer) };
        let ixs: Vec<_> = create.into_iter().chain([ix]).collect();
        self.send(if cancel { "escrow_cancel" } else { "escrow_close" }, &ixs, out)?;
        out.line(format!("payment {} {}", b58(payment), if cancel { "cancelled and closed: the amount back to the payer" } else { "closed" }));
        Ok(())
    }

    /// The request a payment asks, checked against its template digest: from `--url` (with its
    /// headers and body), else from a feeds topic of the same question (which holds the template's
    /// bytes, a GET only). `None` if neither names it; an error if `--url` names another request.
    fn request_of(&self, d: &[u8], u: &UrlArgs) -> Res<Option<Asked>> {
        let Some(k) = Payment::read(d) else { return Err("not a payment".into()) };
        let template = k.key(P::TEMPLATE);
        if let Some(url) = &u.url {
            let t = u.request.template(url)?;
            let got = pqtlsn_wire::digest::template_digest(&pqtlsn_crypto::keccak::Keccak256, &t);
            if got != template {
                return Err(format!(
                    "--url {url}{}: its template digest is {}, the payment's is {}: not the payment's request",
                    if u.request.headers.is_empty() && u.request.data.is_none() { "" } else { " (with its headers and body)" },
                    hex(&got),
                    hex(&template)
                ));
            }
            if crate::question::host_of(url)?.as_bytes() != k.name() {
                return Err(format!("--url {url}: the payment's server is {}", String::from_utf8_lossy(k.name())));
            }
            return Ok(Some(Asked { url: url.clone(), headers: u.request.headers.clone(), data: u.request.body()? }));
        }
        let Some(t) = self.topic_template(d)? else { return Ok(None) };
        Ok(Some(Asked { url: crate::question::get_url(k.name(), &t)?, headers: Vec::new(), data: None }))
    }

    /// The template bytes of the feeds topic with the payment's topic id, when the profile names a
    /// feeds program and the topic exists there with the payment's template.
    fn topic_template(&self, d: &[u8]) -> Res<Option<Vec<u8>>> {
        let Ok(feeds) = self.ctx.program(App::Feeds) else { return Ok(None) };
        let Some(k) = Payment::read(d) else { return Ok(None) };
        let at = crate::pda(&[pqtlsn_feeds_read::layout::topic::SEED, &k.key(P::TOPIC_ID)], &feeds);
        let Some(acc) = self.ctx.chain.account(&at)? else { return Ok(None) };
        let Some(t) = crate::feeds::Topic::from_account(&acc.data).filter(|_| acc.owner == feeds) else { return Ok(None) };
        Ok((t.template_digest() == k.key(P::TEMPLATE)).then_some(t.template))
    }

    /// Print every term of the payment and where it stands.
    fn print(&self, payment: &Address, d: &[u8], u: &UrlArgs, out: &mut Out) -> Res<()> {
        let request = self.request_of(d, u)?;
        print_payment(payment, &Payment::read(d).ok_or("not a payment")?, request.as_ref(), out);
        Ok(())
    }
}

/// The request a payment asks, checked against its template digest.
struct Asked {
    url: String,
    headers: Vec<String>,
    data: Option<Vec<u8>>,
}

/// A payment as a party reads it, prose and JSON; `request` when it was checked against the
/// template digest.
fn print_payment(payment: &Address, k: &Payment<'_>, request: Option<&Asked>, out: &mut Out) {
    let d = k.bytes();
    let st = state_name(k.state());
    let name = String::from_utf8_lossy(k.name()).into_owned();
    let template = hex(&k.key(P::TEMPLATE));
    let query = crate::question::describe_query_bytes(k.query());
    let target = String::from_utf8_lossy(k.target()).into_owned();
    let (amount, deposit) = (k.u64(P::AMOUNT), k.u64(P::PAYEE_DEPOSIT));
    out.line(format!("payment {} {st}", b58(payment)));
    out.line(format!("  terms hash  {}", hex(&k.key(P::TERMS_HASH))));
    out.line(format!("  payer       {}  pays {} DREGG", b58(&k.key(P::PAYER)), dregg(amount)));
    out.line(format!(
        "  payee       {}  {}",
        b58(&k.key(P::PAYEE)),
        if deposit == 0 {
            "deposits nothing".to_string()
        } else {
            format!("deposits {} DREGG (back with a release, the payer's on a refund)", dregg(deposit))
        }
    ));
    let asked = match request {
        Some(Asked { url, headers, data }) => {
            let (h, body) = (headers.len(), data.is_some());
            let method = if body { "POST" } else { "GET" };
            let extra = match (h, body) {
                (0, false) => String::new(),
                (h, b) => format!(" with {h} extra header(s){}", if b { " and a body" } else { "" }),
            };
            out.line(format!("  question    {method} {url}{extra}  (its template is the payment's: {template})"));
            json!({"method": method, "url": url, "headers": h, "body": body, "checked": true})
        }
        None => {
            out.line(format!("  question    a request to {name} with template {template} (pass --url to check which)"));
            json!({"server": name, "checked": false})
        }
    };
    out.line(format!("              {query}, query #{}", d[P::QUERY_INDEX]));
    let cond = condition_name(d[P::CONDITION]);
    out.line(format!("  condition   released if {cond} where target = {target:?}; refunded otherwise"));
    let keys: Vec<String> = k.keys().chunks_exact(32).map(hex).collect();
    if d[P::NAME_ONLY] != 0 {
        out.line(format!("  server keys any key of {name} (name only)"));
    } else {
        out.line(format!("  server keys spki-sha256 {}", keys.join(", ")));
    }
    let skew = k.max_skew_s();
    out.line(format!(
        "  readings    server Date from {} to {} (the deadline), each submitted within {skew} s of it",
        iso_date(k.u64(P::NOT_BEFORE)),
        iso_date(k.u64(P::DEADLINE))
    ));
    let seats: Vec<Option<String>> = (0..1 + k.n_neutral()).map(|j| k.seat(j).map(|s| b58(&s))).collect();
    let own = seats.first().cloned().flatten();
    let neutral: Vec<String> = seats.iter().skip(1).flatten().cloned().collect();
    out.line(format!(
        "  seats       payer's own {}",
        own.as_deref().map_or("none (only the neutral seats release)".to_string(), |s| format!("{s} (one reading through it releases)"))
    ));
    let lists = k.neutral();
    let images: Vec<String> = lists.images.chunks_exact(32).map(hex).collect();
    let platforms: Vec<String> = lists.platforms.chunks_exact(32).map(hex).collect();
    let provers: Vec<String> = lists.provers.chunks_exact(32).map(|p| b58(&<Address>::try_from(p).expect("32"))).collect();
    out.line(format!(
        "              neutral {}{} ({} release)",
        neutral.join(" "),
        if images.is_empty() { String::new() } else { format!(" and any attested seat running {} on {}", images.join(", "), platforms.join(", ")) },
        d[P::Q]
    ));
    out.line(format!(
        "              neutral readings proved by {}",
        if provers.is_empty() { "anyone (as good as the neutral seat)".to_string() } else { provers.join(", ") }
    ));
    let attested: Vec<String> = k.attested().chunks_exact(32).map(hex).collect();
    out.line(format!("  times       accept by {}; refunds after {} with no release", iso_date(k.u64(P::ACCEPT_BY)), iso_date(k.refund_after())));
    let read: Vec<String> = (0..1 + k.n_neutral()).filter(|j| k.evidence() & (1 << j) != 0).filter_map(|j| seats.get(j).cloned().flatten()).collect();
    if !read.is_empty() || !attested.is_empty() {
        out.line(format!(
            "  readings    the condition met through [{}]{}",
            read.join(" "),
            if attested.is_empty() { String::new() } else { format!(" and attested machines (PPID hashes) [{}]", attested.join(" ")) }
        ));
    }
    let settled = k.state() >= state::RELEASED;
    if settled {
        out.line(format!("  settled     {}: {} (row {}: {})", iso_date(k.u64(P::SETTLED_AT)), st, d[P::ROW], row_name(d[P::ROW])));
    }
    out.set("kind", "payment");
    out.set("payment", b58(payment));
    out.set("state", st);
    out.set("terms_hash", hex(&k.key(P::TERMS_HASH)));
    out.set("payer", json!({"address": b58(&k.key(P::PAYER)), "amount": amount}));
    out.set("payee", json!({"address": b58(&k.key(P::PAYEE)), "deposit": deposit}));
    let mut question = asked;
    question["template"] = template.into();
    question["query"] = query.into();
    question["query_index"] = d[P::QUERY_INDEX].into();
    question["name_only"] = (d[P::NAME_ONLY] != 0).into();
    question["spki_sha256"] = keys.into();
    question["max_skew_s"] = skew.into();
    question["topic_id"] = hex(&k.key(P::TOPIC_ID)).into();
    out.set("question", question);
    out.set("condition", json!({"compare": cond, "target": target}));
    out.set("seats", json!({"payer": own, "neutral": neutral, "q": d[P::Q], "images": images, "platforms": platforms, "provers": provers}));
    out.set(
        "times",
        json!({"not_before": k.u64(P::NOT_BEFORE), "deadline": k.u64(P::DEADLINE), "accept_by": k.u64(P::ACCEPT_BY), "refund_after": k.refund_after()}),
    );
    out.set("readings", json!({"seats": read, "attested": attested}));
    if settled {
        out.set(
            "settled",
            json!({"at": k.u64(P::SETTLED_AT), "row": d[P::ROW], "outcome": if k.state() == state::RELEASED { "released" } else { "refunded" }}),
        );
    }
}

/// Print the account at `address` if it is a payment (by its magic); false if not.
pub fn describe(ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    let Some(k) = Payment::read(data) else { return Ok(false) };
    let request = match Escrow::new(ctx) {
        Ok(e) => e.request_of(data, &UrlArgs::default()).ok().flatten(),
        Err(_) => None,
    };
    print_payment(address, &k, request.as_ref(), out);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{parse_when, When};
    use crate::cli::{Cli, Cmd};
    use clap::Parser;

    fn parse(args: &[&str]) -> Result<super::Cmd, clap::Error> {
        let mut v = vec!["pqtlsn-sol", "escrow"];
        v.extend_from_slice(args);
        match Cli::try_parse_from(v)?.cmd {
            Cmd::Escrow(c) => Ok(c),
            _ => unreachable!(),
        }
    }

    /// The weather refund as its payer types it.
    const WEATHER: [&str; 18] = [
        "propose",
        "https://api.weather.gov/stations/KSEA/observations/2026-12-10T23:53:00Z",
        "--pointer",
        "/properties/precipitationLast6Hours/value",
        "--content-type",
        "application/geo+json",
        "--payee",
        "B",
        "--amount",
        "25",
        "--condition",
        "gt",
        "--target",
        "2.5",
        "--not-before",
        "2026-12-10T23:53:00Z",
        "--deadline",
        "+3d",
    ];

    #[test]
    fn a_proposal_names_its_question_condition_and_seats() {
        let full: Vec<&str> = WEATHER.iter().copied().chain(["--neutral", "N1", "--neutral", "N2", "--my-seat", "S"]).collect();
        let Ok(super::Cmd::Propose(p)) = parse(&full) else { panic!("propose") };
        assert_eq!((p.amount, p.payee_deposit, p.neutral.len(), p.my_seat.as_deref()), (25_000_000, 0, 2, Some("S")));
        assert_eq!((p.not_before, p.deadline, p.accept_by), (Some(When::At(1_796_946_780)), When::In(3 * 86_400), None));
        assert!(parse(&WEATHER).is_err(), "a payment without a neutral seat or image");
        let both: Vec<&str> = full.iter().copied().chain(["--name-only", "--spki", "00"]).collect();
        assert!(parse(&both).is_err(), "--name-only and --spki");
        let no_deadline: Vec<&str> = full.iter().copied().filter(|a| !["--deadline", "+3d"].contains(a)).collect();
        assert!(parse(&no_deadline).is_err(), "no deadline");
        let bond: Vec<&str> = full.iter().copied().chain(["--payee-deposit", "5"]).collect();
        let Ok(super::Cmd::Propose(p)) = parse(&bond) else { panic!("propose") };
        assert_eq!(p.payee_deposit, 5_000_000);
    }

    #[test]
    fn times_are_dates_instants_or_spans() {
        assert_eq!(parse_when("1796946780"), Ok(When::At(1_796_946_780)));
        assert_eq!(parse_when("2026-12-10"), Ok(When::At(1_796_860_800)));
        assert_eq!(parse_when("2026-12-10T23:53Z"), Ok(When::At(1_796_946_780)));
        assert_eq!(parse_when("+30m"), Ok(When::In(1_800)));
        assert_eq!(parse_when("+7d"), Ok(When::In(604_800)));
        for bad in ["+7w", "+d", "2026-12-10T23:53", "2026-12-10T24:00Z", "2026-12-10T1:00Z", "tomorrow"] {
            assert!(parse_when(bad).is_err(), "{bad}");
        }
        assert_eq!(When::In(60).at(1_000), 1_060);
    }

    #[test]
    fn a_payment_is_named_bare_and_accept_needs_the_terms_hash() {
        assert!(matches!(parse(&["show", "9devWg"]), Ok(super::Cmd::Show(_))));
        assert!(matches!(parse(&["release", "9devWg"]), Ok(super::Cmd::Release(_))));
        assert!(matches!(parse(&["refund", "9devWg"]), Ok(super::Cmd::Refund(_))));
        assert!(parse(&["accept", "9devWg"]).is_err());
        assert!(parse(&["accept", "--payment", "9devWg", "--terms-hash", "00"]).is_err(), "no --payment");
    }
}
