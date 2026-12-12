//! `pqtlsn-sol escrow`: two-sided bets settled by a web value (`sol/escrow`, `docs/ESCROW.md`).
//!
//! Party A proposes (`propose`, its stake deposited), party B reads every term and accepts
//! (`show`, `accept --terms-hash`, its stake deposited); anyone then asks a seat the bet's question
//! and submits the answer as evidence (`ask`, the `Submit` riding in the transaction that settles
//! and closes its request; or `submit` for a request answered elsewhere); after the window anyone
//! settles, which closes the bet in the same transaction (`settle`). A party may concede at any
//! time, which closes it too; an unaccepted bet is cancelled after its accept deadline.
//!
//! A bet stores its request template's digest, not the request: `show` and `accept` name the
//! request (method and URL) only when they can check it, from `--url` (and its `--header`s and
//! `--data`) or from a feeds topic of the same question; `accept` refuses terms it cannot show.

use crate::answer::{self, Question};
use crate::ctx::{App, Ctx, Global};
use crate::escrow::{rule_name, state_name, EscrowIx};
use crate::out::{b58, dregg, iso_date, parse_dregg, Out};
use crate::profile::Res;
use crate::question::{QueryArgs, RequestArgs};
use pqtlsn_crypto::hex;
use pqtlsn_escrow::layout::bet as B;
use pqtlsn_escrow::{rule, state, Bet, Propose};
use pqtlsn_sol_seat::soltx::Address;
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use serde_json::json;

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Propose a bet to party B: the question, the rule and the strike, the seats whose answers
    /// count, the stakes; your stake is deposited now.
    Propose(Box<ProposeArgs>),
    /// Every term of a bet and where it stands.
    Show(ShowArgs),
    /// Accept a bet as party B after reading it (`show`): its terms are printed again, and the
    /// terms hash you read must be the bet's; your stake is deposited.
    Accept(AcceptArgs),
    /// Ask one of the bet's seats its question as your own prover, submit the answer as evidence,
    /// then settle and close the request.
    Ask(AskArgs),
    /// Submit a FULFILLED request (answered elsewhere) as evidence.
    Submit(SubmitArgs),
    /// Concede: both stakes go to the other party now, and the bet closes (its rent to A).
    Concede(BetArg),
    /// Settle a bet whose window is over (or which expired with no evidence): the settlement table
    /// decides, the stakes are paid, and the bet closes in the same transaction (its rent to A).
    Settle(BetArg),
    /// Cancel a bet B did not accept by its deadline: A's stake back.
    Cancel(BetArg),
    /// Close a bet settled or refunded but left open (by a client that settled it alone): its rent
    /// back to A.
    Close(BetArg),
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub enum Rule {
    /// A wins if the value is at least the strike (decimals compared exactly).
    Ge,
    /// A wins if the value is greater than the strike.
    Gt,
    /// A wins if the value is at most the strike.
    Le,
    /// A wins if the value is less than the strike.
    Lt,
    /// A wins if the value's bytes are the strike's.
    Eq,
}

impl Rule {
    const fn code(self) -> u8 {
        match self {
            Self::Ge => rule::GE,
            Self::Gt => rule::GT,
            Self::Le => rule::LE,
            Self::Lt => rule::LT,
            Self::Eq => rule::EQ,
        }
    }
}

#[derive(clap::Args)]
pub struct ProposeArgs {
    /// The URL whose response answers the question (`https://`).
    pub url: String,
    #[command(flatten)]
    pub request: RequestArgs,
    #[command(flatten)]
    pub query: QueryArgs,
    /// Party B's address (the other party, who accepts).
    #[arg(long)]
    pub party_b: String,
    /// Your own seat (by name in the profile, or address): its answers count only for B.
    /// Default: the profile's only seat.
    #[arg(long)]
    pub my_seat: Option<String>,
    /// B's own seat (name or address): its answers count only for you.
    #[arg(long)]
    pub their_seat: String,
    /// A neutral seat, owned by neither party (name or address; repeat the option).
    #[arg(long = "neutral", required_unless_present = "images")]
    pub neutral: Vec<String>,
    /// An image (hex, `seat/image/RELEASES.json`'s `images[].image`) any attested seat running it
    /// on a listed --platform is a neutral seat by, nobody naming it (repeat). Each machine counts
    /// once. At most 8 neutral seats, and 18 entries over neutral seats, images, platforms and
    /// provers. The bet's lists are fixed once both parties sign.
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
    /// The only prover whose neutral evidence counts (repeat). None: either party proves its own.
    /// Evidence from the other party's own seat takes no prover list.
    #[arg(long = "prover")]
    pub provers: Vec<String>,
    /// Neutral seats that must agree for a side with no contradiction (at most the neutral seats
    /// listed, or 8 with an --image).
    #[arg(long, default_value_t = 1)]
    pub q: u8,
    /// Your stake, in DREGG.
    #[arg(long, value_parser = parse_dregg)]
    pub stake: u64,
    /// B's stake, in DREGG (default: yours).
    #[arg(long, value_parser = parse_dregg)]
    pub their_stake: Option<u64>,
    /// How the value decides: A (you) wins if the rule holds, else B.
    #[arg(long, value_enum)]
    pub rule: Rule,
    /// The value the rule compares with (a decimal for ge/gt/le/lt; any bytes for eq).
    #[arg(long)]
    pub strike: String,
    /// The SHA-256 of a server key's SubjectPublicKeyInfo a reading may be under (hex; repeat
    /// for up to 4). Default: the key the server presents now.
    #[arg(long, conflicts_with = "name_only")]
    pub spki: Vec<String>,
    /// Any key a certificate for the name carries (no key pinned).
    #[arg(long)]
    pub name_only: bool,
    /// A reading's server `Date` must be at least this Unix time (default: the chain's clock now).
    #[arg(long)]
    pub not_before: Option<u64>,
    /// A reading's `Date` at most this many seconds before the chain's clock when submitted.
    #[arg(long, default_value_t = 600)]
    pub max_skew_s: u32,
    /// Slots B has to accept.
    #[arg(long, default_value_t = 1_500)]
    pub accept_slots: u64,
    /// Slots the window stays open after evidence (each new reading extends it).
    #[arg(long, default_value_t = 150)]
    pub window_slots: u64,
    /// Slots after the accept deadline and one window until the bet expires with no evidence.
    #[arg(long, default_value_t = 9_000)]
    pub expiry_slots: u64,
    /// The bet's id between you and B (default: the current slot).
    #[arg(long)]
    pub id: Option<u64>,
}

/// How a bet's request is named, to check it against the bet's template digest.
#[derive(clap::Args, Clone, Default)]
pub struct UrlArgs {
    /// The URL the bet's request asks (checked against the bet's template digest).
    #[arg(long)]
    pub url: Option<String>,
    #[command(flatten)]
    pub request: RequestArgs,
}

#[derive(clap::Args)]
pub struct ShowArgs {
    /// The bet's address.
    pub bet: String,
    #[command(flatten)]
    pub url: UrlArgs,
}

#[derive(clap::Args)]
pub struct AcceptArgs {
    /// The bet's address.
    pub bet: String,
    /// The terms hash `show` printed for the terms you read and agree to (hex).
    #[arg(long)]
    pub terms_hash: String,
    #[command(flatten)]
    pub url: UrlArgs,
}

#[derive(clap::Args)]
pub struct AskArgs {
    /// The bet's address.
    pub bet: String,
    /// The seat to ask: one of the bet's (name in the profile, or address).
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
    /// The bet's address.
    pub bet: String,
    /// The FULFILLED request to submit.
    #[arg(long)]
    pub request: String,
}

#[derive(clap::Args)]
pub struct BetArg {
    /// The bet's address.
    pub bet: String,
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let e = Escrow::new(&ctx)?;
    match c {
        Cmd::Propose(a) => e.propose(&a, out),
        Cmd::Show(a) => {
            let bet = addr("bet", &a.bet)?;
            e.print(&bet, &e.bet(&bet)?, &a.url, out)
        }
        Cmd::Accept(a) => e.accept(&a, out),
        Cmd::Ask(a) => e.ask(&a, out),
        Cmd::Submit(a) => {
            let bet = addr("bet", &a.bet)?;
            e.submit(&bet, &addr("request", &a.request)?, out)?;
            e.print(&bet, &e.bet(&bet)?, &UrlArgs::default(), out)
        }
        Cmd::Concede(a) => e.concede(&addr("bet", &a.bet)?, out),
        Cmd::Settle(a) => e.settle(&addr("bet", &a.bet)?, out),
        Cmd::Cancel(a) => e.close(&addr("bet", &a.bet)?, true, out),
        Cmd::Close(a) => e.close(&addr("bet", &a.bet)?, false, out),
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

    fn bet(&self, bet: &Address) -> Res<Vec<u8>> {
        let d = self.ctx.chain.owned("bet", bet, &self.ix.program)?;
        if Bet::read(&d).is_none() {
            return Err(format!("{} is an account of the escrow program, not a bet", b58(bet)));
        }
        Ok(d)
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
        let party_b = addr("--party-b", &a.party_b)?;
        let my_seat = match &a.my_seat {
            Some(s) => s.clone(),
            None => self.ctx.only_seat().map_err(|e| format!("--my-seat: {e}"))?,
        };
        let mut seats = Vec::new();
        for (j, name) in std::iter::once(&my_seat).chain(std::iter::once(&a.their_seat)).chain(&a.neutral).enumerate() {
            let (s, owner) = self.seat_owner(name)?;
            let (ok, want) = match j {
                0 => (owner == me, "your own seat (--my-seat) must be yours"),
                1 => (owner == party_b, "B's own seat (--their-seat) must be B's"),
                _ => (owner != me && owner != party_b, "a neutral seat must be neither party's"),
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
        let (slot, now) = self.ctx.chain.clock()?;
        let past = |what: &str| format!("{what} is past the last slot: a smaller --accept-slots, --window-slots or --expiry-slots");
        let accept = slot.checked_add(a.accept_slots).ok_or_else(|| past("the accept deadline"))?;
        let expiry = accept.checked_add(a.window_slots).and_then(|x| x.checked_add(a.expiry_slots)).ok_or_else(|| past("the expiry"))?;
        let id = a.id.unwrap_or(slot);
        let p = Propose {
            party_b,
            id,
            stake_a: a.stake,
            stake_b: a.their_stake.unwrap_or(a.stake),
            not_before: a.not_before.unwrap_or(u64::try_from(now).unwrap_or(0)),
            accept_deadline_slot: accept,
            window_slots: a.window_slots,
            expiry_slot: expiry,
            max_skew_s: a.max_skew_s,
            rule: a.rule.code(),
            q: a.q,
            n_neutral: u8::try_from(a.neutral.len()).map_err(|_| "--neutral: at most 8")?,
            name_only: a.name_only,
            keys: &keys,
            strike_kind: a.query.value_type.code(),
            strike: a.strike.as_bytes(),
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
                "the terms are refused: B must not be you, 1 <= --q ({}) <= neutral seats ({}, or 8 with an --image), at most 8 neutral seats and 18 entries over neutral seats, images, platforms and provers, none twice, the strike must be one --rule reads (a decimal for ge/gt/le/lt, read as --type number or string)",
                a.q,
                a.neutral.len()
            ));
        }
        let a_token = self.ctx.token_from(&me)?;
        self.send("escrow_propose", &[self.ix.propose(me, a_token, &seats, &p)], out)?;
        let bet = self.ix.bet(&me, &party_b, id);
        let given = UrlArgs { url: Some(url.clone()), request: a.request.clone() };
        self.print(&bet, &self.bet(&bet)?, &given, out)
    }

    fn accept(&self, a: &AcceptArgs, out: &mut Out) -> Res<()> {
        let bet = addr("bet", &a.bet)?;
        let d = self.bet(&bet)?;
        self.print(&bet, &d, &a.url, out)?;
        let named = self.request_of(&d, &a.url)?;
        let want = pqtlsn_crypto::parse_hex_array::<32>(&a.terms_hash).ok_or("--terms-hash: 32 bytes of hex")?;
        let k = Bet::read(&d).ok_or("not a bet")?;
        if k.key(B::TERMS_HASH) != want {
            return Err(format!(
                "the bet's terms hash is {}, not the {} you read: read the terms again (`escrow show`)",
                hex(&k.key(B::TERMS_HASH)),
                a.terms_hash
            ));
        }
        if k.state() != state::PROPOSED {
            return Err(format!("the bet is {}, not PROPOSED", state_name(k.state())));
        }
        let me = self.ctx.keypair()?.address();
        if me != k.key(B::PARTY_B) {
            return Err(format!("you ({}) are not the bet's party B ({})", b58(&me), b58(&k.key(B::PARTY_B))));
        }
        if named.is_none() {
            return Err("the bet names its request only by a template digest: pass --url (with the --header and --data the request carries) to check which request you are agreeing to".into());
        }
        let b_token = self.ctx.token_from(&me)?;
        self.ctx.confirm(&format!("Accept, depositing {} DREGG against party A's {}?", dregg(k.u64(B::STAKE_B)), dregg(k.u64(B::STAKE_A))))?;
        self.send("escrow_accept", &[self.ix.accept(me, bet, b_token, &want)], out)?;
        out.line(format!("bet {} ACTIVE", b58(&bet)));
        out.set("state", "ACTIVE");
        Ok(())
    }

    fn ask(&self, a: &AskArgs, out: &mut Out) -> Res<()> {
        let bet = addr("bet", &a.bet)?;
        let d = self.bet(&bet)?;
        let k = Bet::read(&d).ok_or("not a bet")?;
        if d[B::QUERY_INDEX] != 0 {
            return Err("the bet's question is query #1 or later of a request: ask it with `pqtlsn-sol request create`".into());
        }
        let (seat, _) = self.ctx.seat(&a.seat)?;
        if k.seat_index(&seat).is_none() {
            return Err(format!("seat {} is none of the bet's seats", b58(&seat)));
        }
        // A seat this prover cannot dial is a tab: a bet's question is public, so a pool prover
        // with a public address serves it, and nothing is created here.
        if !answer::has_way(self.ctx, &seat) {
            return Err(format!(
                "{} Then `pqtlsn-sol escrow submit {} --request <it>` once it is FULFILLED.",
                answer::tab_route(&a.seat, false),
                b58(&bet)
            ));
        }
        let Some(Asked { url, headers, data }) = self.request_of(&d, &a.url)? else {
            return Err("the bet names its request only by a template digest: pass --url (with its --header and --data)".into());
        };
        // A bet of several keys: the one its server presents now.
        let keys: Vec<[u8; 32]> = k.keys().chunks_exact(32).map(|x| x.try_into().expect("32")).collect();
        let mut request = pqtlsn_cli::notarize::Request::get(&url)?;
        let pinned = if d[B::NAME_ONLY] == 0 { Some(answer::presented_key(self.ctx, &request.url, &keys)?) } else { None };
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
            template: Some(k.key(B::TEMPLATE)),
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
        // paid, the rent back: a request left over was the survey's J6). That transaction is
        // simulated first, so a refused `Submit` lands nothing; the request is then finished alone,
        // whatever became of it.
        let me = self.ctx.keypair()?.address();
        let submit = [self.ix.submit(me, bet, request)];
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
        self.print(&bet, &self.bet(&bet)?, &UrlArgs::default(), out)
    }

    fn submit(&self, bet: &Address, request: &Address, out: &mut Out) -> Res<()> {
        let me = self.ctx.keypair()?.address();
        // A request of the base program, or nothing is sent.
        crate::finish::request(self.ctx, request)?;
        self.send("escrow_submit", &[self.ix.submit(me, *bet, *request)], out)
    }

    fn concede(&self, bet: &Address, out: &mut Out) -> Res<()> {
        let d = self.bet(bet)?;
        let k = Bet::read(&d).ok_or("not a bet")?;
        let me = self.ctx.keypair()?.address();
        let winner = if me == k.key(B::PARTY_A) {
            k.key(B::PARTY_B)
        } else if me == k.key(B::PARTY_B) {
            k.key(B::PARTY_A)
        } else {
            return Err(format!("you ({}) are neither party of the bet", b58(&me)));
        };
        let (wt, create) = self.ctx.token_to("winner", &winner, &me, out)?;
        let pa = k.key(B::PARTY_A);
        let (at, create_a) = if pa == winner { (wt, None) } else { self.ctx.token_to("party A", &pa, &me, out)? };
        self.ctx.confirm(&format!("Concede: both stakes ({} DREGG) to {}?", dregg(k.u64(B::STAKE_A) + k.u64(B::STAKE_B)), b58(&winner)))?;
        // Conceded and closed in one transaction: the bet's and its vault's rent back to A at once.
        let ixs: Vec<_> = create.into_iter().chain(create_a).chain([self.ix.concede(me, *bet, wt), self.ix.close(me, *bet, at, pa)]).collect();
        self.send("escrow_concede+close", &ixs, out)?;
        out.line(format!("bet {} conceded: both stakes to {}; closed, its rent to A", b58(bet), b58(&winner)));
        out.set("bet", b58(bet));
        out.set("state", "CLOSED");
        Ok(())
    }

    fn settle(&self, bet: &Address, out: &mut Out) -> Res<()> {
        let d = self.bet(bet)?;
        let k = Bet::read(&d).ok_or("not a bet")?;
        let (slot, _) = self.ctx.chain.clock()?;
        if !pqtlsn_escrow::settleable(&d, slot) {
            return Err(match k.state() {
                state::WINDOW => format!("the window is open until slot {} (now {slot})", k.u64(B::WINDOW_END_SLOT)),
                state::ACTIVE => format!("no evidence yet, and the bet expires at slot {} (now {slot})", k.u64(B::EXPIRY_SLOT)),
                s => format!("the bet is {}", state_name(s)),
            });
        }
        let me = self.ctx.keypair()?.address();
        let (at, ca) = self.ctx.token_to("party A", &k.key(B::PARTY_A), &me, out)?;
        let (bt, cb) = self.ctx.token_to("party B", &k.key(B::PARTY_B), &me, out)?;
        // Settled and closed in one transaction: the bet's and its vault's rent back to A at once.
        let ixs: Vec<_> = ca.into_iter().chain(cb).chain(self.ix.settle_and_close(me, *bet, at, bt, k.key(B::PARTY_A))).collect();
        let o = pqtlsn_escrow::outcome(k.for_a(), k.for_b(), d[B::N_ATT_A], d[B::N_ATT_B], d[B::Q]);
        self.send("escrow_settle+close", &ixs, out)?;
        let winner = match o.winner {
            pqtlsn_escrow::Winner::A => "A",
            pqtlsn_escrow::Winner::B => "B",
            pqtlsn_escrow::Winner::Refund => "refund",
        };
        out.line(format!("bet {} settled by row {}: {winner}; closed, its rent to A", b58(bet), o.row));
        out.set("bet", b58(bet));
        out.set("settled", json!({"row": o.row, "winner": winner}));
        out.set("state", "CLOSED");
        Ok(())
    }

    fn close(&self, bet: &Address, cancel: bool, out: &mut Out) -> Res<()> {
        let d = self.bet(bet)?;
        let k = Bet::read(&d).ok_or("not a bet")?;
        let pa = k.key(B::PARTY_A);
        let me = self.ctx.keypair()?.address();
        if cancel {
            let (slot, _) = self.ctx.chain.clock()?;
            if k.state() != state::PROPOSED || slot <= k.u64(B::ACCEPT_DEADLINE_SLOT) {
                return Err(format!(
                    "only a PROPOSED bet past its accept deadline (slot {}) is cancelled; this one is {} at slot {slot}",
                    k.u64(B::ACCEPT_DEADLINE_SLOT),
                    state_name(k.state())
                ));
            }
        } else if k.state() < state::SETTLED {
            return Err(format!("the bet is {}: it closes once SETTLED or REFUNDED", state_name(k.state())));
        }
        let (at, create) = self.ctx.token_to("party A", &pa, &me, out)?;
        let ix = if cancel { self.ix.cancel(me, *bet, at, pa) } else { self.ix.close(me, *bet, at, pa) };
        let ixs: Vec<_> = create.into_iter().chain([ix]).collect();
        self.send(if cancel { "escrow_cancel" } else { "escrow_close" }, &ixs, out)?;
        out.line(format!("bet {} {}", b58(bet), if cancel { "cancelled and closed" } else { "closed" }));
        Ok(())
    }

    /// The request a bet asks, checked against its template digest: from `--url` (with its
    /// headers and body), else from a feeds topic of the same question (which holds the template's
    /// bytes, a GET only). `None` if neither names it; an error if `--url` names another request.
    fn request_of(&self, d: &[u8], u: &UrlArgs) -> Res<Option<Asked>> {
        let Some(k) = Bet::read(d) else { return Err("not a bet".into()) };
        let template = k.key(B::TEMPLATE);
        if let Some(url) = &u.url {
            let t = u.request.template(url)?;
            let got = pqtlsn_wire::digest::template_digest(&pqtlsn_crypto::keccak::Keccak256, &t);
            if got != template {
                return Err(format!(
                    "--url {url}{}: its template digest is {}, the bet's is {}: not the bet's request",
                    if u.request.headers.is_empty() && u.request.data.is_none() { "" } else { " (with its headers and body)" },
                    hex(&got),
                    hex(&template)
                ));
            }
            if crate::question::host_of(url)?.as_bytes() != k.name() {
                return Err(format!("--url {url}: the bet's server is {}", String::from_utf8_lossy(k.name())));
            }
            return Ok(Some(Asked { url: url.clone(), headers: u.request.headers.clone(), data: u.request.body()? }));
        }
        let Some(t) = self.topic_template(d)? else { return Ok(None) };
        Ok(Some(Asked { url: crate::question::get_url(k.name(), &t)?, headers: Vec::new(), data: None }))
    }

    /// The template bytes of the feeds topic with the bet's topic id, when the profile names a
    /// feeds program and the topic exists there with the bet's template.
    fn topic_template(&self, d: &[u8]) -> Res<Option<Vec<u8>>> {
        let Ok(feeds) = self.ctx.program(App::Feeds) else { return Ok(None) };
        let Some(k) = Bet::read(d) else { return Ok(None) };
        let at = crate::pda(&[pqtlsn_feeds_read::layout::topic::SEED, &k.key(B::TOPIC_ID)], &feeds);
        let Some(acc) = self.ctx.chain.account(&at)? else { return Ok(None) };
        let Some(t) = crate::feeds::Topic::from_account(&acc.data).filter(|_| acc.owner == feeds) else { return Ok(None) };
        Ok((t.template_digest() == k.key(B::TEMPLATE)).then_some(t.template))
    }

    /// Print every term of the bet and where it stands.
    fn print(&self, bet: &Address, d: &[u8], u: &UrlArgs, out: &mut Out) -> Res<()> {
        let request = self.request_of(d, u)?;
        print_bet(bet, &Bet::read(d).ok_or("not a bet")?, request.as_ref(), out);
        Ok(())
    }
}

/// The request a bet asks, checked against its template digest.
struct Asked {
    url: String,
    headers: Vec<String>,
    data: Option<Vec<u8>>,
}

/// A bet as a party reads it, prose and JSON; `request` when it was checked against the template
/// digest.
fn print_bet(bet: &Address, k: &Bet<'_>, request: Option<&Asked>, out: &mut Out) {
    let d = k.bytes();
    let st = state_name(k.state());
    let name = String::from_utf8_lossy(k.name()).into_owned();
    let template = hex(&k.key(B::TEMPLATE));
    let query = crate::question::describe_query_bytes(k.query());
    let strike = String::from_utf8_lossy(k.strike()).into_owned();
    out.line(format!("bet {} {st}", b58(bet)));
    out.line(format!("  terms hash  {}", hex(&k.key(B::TERMS_HASH))));
    out.line(format!("  party A     {}  stake {} DREGG", b58(&k.key(B::PARTY_A)), dregg(k.u64(B::STAKE_A))));
    out.line(format!("  party B     {}  stake {} DREGG", b58(&k.key(B::PARTY_B)), dregg(k.u64(B::STAKE_B))));
    let asked = match request {
        Some(Asked { url, headers, data }) => {
            let (h, body) = (headers.len(), data.is_some());
            let method = if body { "POST" } else { "GET" };
            let extra = match (h, body) {
                (0, false) => String::new(),
                (h, b) => format!(" with {h} extra header(s){}", if b { " and a body" } else { "" }),
            };
            out.line(format!("  question    {method} {url}{extra}  (its template is the bet's: {template})"));
            json!({"method": method, "url": url, "headers": h, "body": body, "checked": true})
        }
        None => {
            out.line(format!("  question    a request to {name} with template {template} (pass --url to check which)"));
            json!({"server": name, "checked": false})
        }
    };
    out.line(format!("              {query}, query #{}", d[B::QUERY_INDEX]));
    let rule = rule_name(d[B::RULE]);
    out.line(format!("  rule        A wins if {} where strike = {strike:?}; else B", rule));
    let keys: Vec<String> = k.keys().chunks_exact(32).map(hex).collect();
    if d[B::NAME_ONLY] != 0 {
        out.line(format!("  server keys any key of {name} (name only)"));
    } else {
        out.line(format!("  server keys spki-sha256 {}", keys.join(", ")));
    }
    let skew = u32::from_le_bytes(d[B::MAX_SKEW_S..B::MAX_SKEW_S + 4].try_into().expect("4"));
    out.line(format!("  readings    server Date at or after {}, at most {skew} s old when submitted", iso_date(k.u64(B::NOT_BEFORE))));
    let seats: Vec<String> = (0..2 + k.n_neutral()).filter_map(|j| k.seat(j)).map(|s| b58(&s)).collect();
    out.line(format!("  seats       A's own {}  B's own {}", seats.first().map_or("?", String::as_str), seats.get(1).map_or("?", String::as_str)));
    let neutral = k.neutral();
    let images: Vec<String> = neutral.images.chunks_exact(32).map(hex).collect();
    let platforms: Vec<String> = neutral.platforms.chunks_exact(32).map(hex).collect();
    let provers: Vec<String> = neutral.provers.chunks_exact(32).map(|p| b58(&<Address>::try_from(p).expect("32"))).collect();
    out.line(format!(
        "              neutral {}{} ({} must agree)",
        seats.get(2..).unwrap_or_default().join(" "),
        if images.is_empty() { String::new() } else { format!(" and any attested seat running {} on {}", images.join(", "), platforms.join(", ")) },
        d[B::Q]
    ));
    out.line(format!(
        "              neutral evidence proved by {}",
        if provers.is_empty() { "either party (as good as the neutral seat)".to_string() } else { provers.join(", ") }
    ));
    let attested: Vec<Vec<String>> =
        [pqtlsn_escrow::Side::A, pqtlsn_escrow::Side::B].iter().map(|s| k.attested(*s).chunks_exact(32).map(hex).collect()).collect();
    if attested.iter().any(|x| !x.is_empty()) {
        out.line(format!("              attested neutral machines (PPID hashes) for A: {}; for B: {}", attested[0].join(" "), attested[1].join(" ")));
    }
    out.set("neutral_images", images);
    out.set("neutral_platforms", platforms);
    out.set("neutral_provers", provers);
    out.set("attested_for", json!({"a": attested[0], "b": attested[1]}));
    out.line(format!(
        "  slots       accept by {}, window {} slots, expiry {}",
        k.u64(B::ACCEPT_DEADLINE_SLOT),
        k.u64(B::WINDOW_SLOTS),
        k.u64(B::EXPIRY_SLOT)
    ));
    let bits = |m: u16| (0..10).filter(|j| m & (1 << j) != 0).filter_map(|j| seats.get(j).cloned()).collect::<Vec<_>>();
    let (fa, fb) = (bits(k.for_a()), bits(k.for_b()));
    if k.state() == state::WINDOW || !fa.is_empty() || !fb.is_empty() {
        out.line(format!(
            "  evidence    for A from [{}], for B from [{}]; window ends slot {}",
            fa.join(" "),
            fb.join(" "),
            k.u64(B::WINDOW_END_SLOT)
        ));
    }
    let winner = ["", "A", "B", "refund"].get(usize::from(d[B::WINNER])).copied().unwrap_or("?");
    if k.state() >= state::SETTLED {
        out.line(format!("  settled     slot {}: {winner} (row {})", k.u64(B::SETTLE_SLOT), d[B::ROW]));
    }
    out.set("kind", "bet");
    out.set("bet", b58(bet));
    out.set("state", st);
    out.set("terms_hash", hex(&k.key(B::TERMS_HASH)));
    out.set("party_a", json!({"address": b58(&k.key(B::PARTY_A)), "stake": k.u64(B::STAKE_A)}));
    out.set("party_b", json!({"address": b58(&k.key(B::PARTY_B)), "stake": k.u64(B::STAKE_B)}));
    let mut question = asked;
    question["template"] = template.into();
    question["query"] = query.into();
    question["query_index"] = d[B::QUERY_INDEX].into();
    question["rule"] = rule.into();
    question["strike"] = strike.into();
    question["name_only"] = (d[B::NAME_ONLY] != 0).into();
    question["spki_sha256"] = keys.into();
    question["not_before"] = k.u64(B::NOT_BEFORE).into();
    question["max_skew_s"] = skew.into();
    question["topic_id"] = hex(&k.key(B::TOPIC_ID)).into();
    out.set("question", question);
    out.set("seats", json!({"a": seats.first(), "b": seats.get(1), "neutral": seats.get(2..).unwrap_or_default(), "q": d[B::Q]}));
    out.set(
        "slots",
        json!({"accept_deadline": k.u64(B::ACCEPT_DEADLINE_SLOT), "window": k.u64(B::WINDOW_SLOTS), "expiry": k.u64(B::EXPIRY_SLOT), "window_end": k.u64(B::WINDOW_END_SLOT)}),
    );
    out.set("evidence", json!({"for_a": fa, "for_b": fb}));
    if k.state() >= state::SETTLED {
        out.set("settled", json!({"slot": k.u64(B::SETTLE_SLOT), "winner": winner, "row": d[B::ROW]}));
    }
}

/// Print the account at `address` if it is a bet (by its magic); false if not.
pub fn describe(ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    let Some(k) = Bet::read(data) else { return Ok(false) };
    let request = match Escrow::new(ctx) {
        Ok(e) => e.request_of(data, &UrlArgs::default()).ok().flatten(),
        Err(_) => None,
    };
    print_bet(address, &k, request.as_ref(), out);
    Ok(true)
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn a_proposal_names_its_question_rule_and_seats() {
        let base = ["propose", "https://api.kraken.com/0/public/Time", "--pointer", "/result/unixtime", "--party-b", "B", "--their-seat", "S1"];
        let full: Vec<&str> =
            base.iter().copied().chain(["--neutral", "N1", "--neutral", "N2", "--stake", "10", "--rule", "ge", "--strike", "1700000000"]).collect();
        let Ok(super::Cmd::Propose(p)) = parse(&full) else { panic!("propose") };
        assert_eq!((p.stake, p.their_stake, p.neutral.len()), (10_000_000, None, 2));
        let no_neutral: Vec<&str> = base.iter().copied().chain(["--stake", "10", "--rule", "ge", "--strike", "1"]).collect();
        assert!(parse(&no_neutral).is_err(), "a bet without a neutral seat");
        let both: Vec<&str> = full.iter().copied().chain(["--name-only", "--spki", "00"]).collect();
        assert!(parse(&both).is_err(), "--name-only and --spki");
    }

    #[test]
    fn a_bet_is_named_bare_and_accept_needs_the_terms_hash() {
        assert!(matches!(parse(&["show", "9devWg"]), Ok(super::Cmd::Show(_))));
        assert!(parse(&["accept", "9devWg"]).is_err());
        assert!(parse(&["accept", "--bet", "9devWg", "--terms-hash", "00"]).is_err(), "no --bet");
    }
}
