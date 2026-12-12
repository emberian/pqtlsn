//! `pqtlsn-sol feeds`: topics, sponsorships, readings and tallies of the feeds program
//! (`sol/feeds`, `docs/FEEDS.md`), its keeper, its reader, and a source's signed values (idea K).
//!
//! A topic is one question (a server, a request template, a query); each seat's latest reading of
//! it is that seat's Latest. Sponsorships, tallies and readers each say whose readings they take
//! (`pqtlsn_sol_wire::accept`: seats by address, or any attested seat of a listed image on a listed
//! platform over the floors; provers by key, or anyone): `--seat`, `--image`, `--platform`,
//! `--prover`.
//! `keep` refreshes Latests by asking the question (one seat named, or up to four its sponsorships
//! accept and would pay now, attested seats nobody listed among them), proved by the keeper's own key where
//! the lists take it, else by a listed prover its pool request names, and records the answer
//! (sponsorships pay the bounty to the keeper); `read` reads Latests as a consumer does, under the
//! reader's own pins, through the profile's endpoints that answer.

use crate::answer::{self, Question};
use crate::cli::sentry::AcceptArgs;
use crate::ctx::{App, Ctx, Global};
use crate::feeds::{FeedsIx, HostPda, Topic};
use crate::keeper::{self, KeepArgs, Keeper};
use crate::out::{b58, dregg, iso_date, parse_dregg, Out};
use crate::profile::Res;
use crate::question::{QueryArgs, RequestArgs};
use crate::sentry::{Lists, Proving};
use pqtlsn_crypto::hex;
use pqtlsn_feeds_read::layout::{latest as la, signed as sg, sponsorship as sp, tally as ta, topic as tp};
use pqtlsn_feeds_read::{agree, median, Account, Pins, Refusal};
use pqtlsn_sol_extract::{Query, TYPE_STRING};
use pqtlsn_sol_seat::soltx::{Address, Instruction};
use pqtlsn_sol_wire::accept::Appraisal;
use pqtlsn_sol_wire::account::request as rq;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Create or close a topic, or a seat's Latest of it.
    #[command(subcommand)]
    Topic(TopicCmd),
    /// Fund refreshes of a topic: whose, how many slots, a rate and a cap per slot, a deposit.
    #[command(subcommand)]
    Sponsor(SponsorCmd),
    /// Record a FULFILLED request as its seat's reading of a topic (anyone may; the bounty goes to
    /// the request's requester).
    Record(RecordArgs),
    /// Tallies: k of the seats a tally accepts agreeing on one value of a topic, finalized on-chain.
    #[command(subcommand)]
    Tally(TallyCmd),
    /// Keep Latests of a topic fresh: each round ask the topic's question of a seat (named, or up to
    /// four the sponsorships accept and have a slot for now), as your own prover or through a pool request naming
    /// a prover they list, record the answer with every sponsorship of the topic that pays it (the
    /// bounties to you; --sponsorship names which instead), attest it to a tally, then settle and close.
    Keep(KeepFeed),
    /// Read a topic's value as a consumer does: the Latests of the seats and provers you accept,
    /// under your pins, from the profile's endpoints that answer (those that do must agree).
    Read(ReadArgs),
    /// A source's own signed values (idea K): its key tree, a signed post, a reading of one.
    #[command(subcommand)]
    Signed(SignedCmd),
}

#[derive(clap::Subcommand)]
pub enum TopicCmd {
    /// Create the topic of a question (or say it exists): its address is its terms' hash.
    Create(TopicCreate),
    /// Create the key topic of a source: `https://HOST/.well-known/pqtlsn-key`, whose readings
    /// carry the root of the source's key tree.
    CreateKey(TopicCreateKey),
    /// Close a topic no Latest, sponsorship or tally refers to (its rent back to its payer).
    Close(TopicArg),
    /// Close one seat's Latest of a topic (its rent back to its payer).
    CloseLatest(CloseLatest),
}

#[derive(clap::Args)]
pub struct TopicCreate {
    /// The URL whose response answers the question (`https://`).
    pub url: String,
    #[command(flatten)]
    pub request: RequestArgs,
    #[command(flatten)]
    pub query: QueryArgs,
    /// A reading's `Date` at most this many seconds before the chain's clock when recorded.
    #[arg(long, default_value_t = 600)]
    pub max_skew_s: u32,
}

#[derive(clap::Args)]
pub struct TopicCreateKey {
    /// The source's host name.
    pub host: String,
    /// A reading's `Date` at most this many seconds before the chain's clock when recorded.
    #[arg(long, default_value_t = 600)]
    pub max_skew_s: u32,
}

#[derive(clap::Args)]
pub struct TopicArg {
    /// The topic's address.
    pub topic: String,
}

#[derive(clap::Args)]
pub struct CloseLatest {
    /// The topic's address.
    pub topic: String,
    /// The seat whose Latest closes (name in the profile, or address).
    #[arg(long)]
    pub seat: String,
}

#[derive(clap::Subcommand)]
pub enum SponsorCmd {
    /// Sponsor seats' refreshes of a topic: `--rate` DREGG a second of freshness, at most `--cap`
    /// a refresh, `--amount` deposited now.
    Create(SponsorCreate),
    /// Deposit more.
    TopUp(SponsorAmount),
    /// Change the rate and cap (they apply after the program's notice period).
    Terms(SponsorTerms),
    /// Announce a withdrawal (taken with `withdraw` after the notice period).
    RequestWithdraw(SponsorWithdraw),
    /// Take the announced withdrawal.
    Withdraw(SponsorshipArg),
    /// Close an emptied sponsorship (its rent back to the funder).
    Close(SponsorshipArg),
}

#[derive(clap::Args)]
pub struct SponsorCreate {
    /// The topic's address.
    pub topic: String,
    /// Whose refreshes are paid: seats by address, attested seats by image and platform, provers.
    /// At most 8 seats and 18 entries together. Fixed at creation.
    #[command(flatten)]
    pub accept: AcceptArgs,
    /// Slots, each with its own accrual and held by one machine at a time (an attested seat's
    /// machine, any other seat's address; one operator's n TEE machines can hold n slots):
    /// usually your readers' k plus a margin. The most this sponsorship pays over T seconds is
    /// slots x (rate x T + cap).
    #[arg(long)]
    pub slots: u8,
    /// A listed seat (name or address) with a slot of its own that only it refreshes (repeat).
    #[arg(long = "pin")]
    pub pins: Vec<String>,
    /// DREGG a second, per slot, since the slot's last paid refresh.
    #[arg(long, value_parser = parse_dregg)]
    pub rate: u64,
    /// The most DREGG one refresh is paid.
    #[arg(long, value_parser = parse_dregg)]
    pub cap: u64,
    /// DREGG deposited now.
    #[arg(long, value_parser = parse_dregg)]
    pub amount: u64,
    /// Your sponsorship's id on this topic (several may coexist).
    #[arg(long, default_value_t = 0)]
    pub id: u64,
}

#[derive(clap::Args)]
pub struct SponsorshipArg {
    /// The sponsorship's address.
    pub sponsorship: String,
}

#[derive(clap::Args)]
pub struct SponsorAmount {
    /// The sponsorship's address.
    pub sponsorship: String,
    /// DREGG deposited.
    #[arg(long, value_parser = parse_dregg)]
    pub amount: u64,
}

#[derive(clap::Args)]
pub struct SponsorTerms {
    /// The sponsorship's address.
    pub sponsorship: String,
    #[arg(long, value_parser = parse_dregg)]
    pub rate: u64,
    #[arg(long, value_parser = parse_dregg)]
    pub cap: u64,
}

#[derive(clap::Args)]
pub struct SponsorWithdraw {
    /// The sponsorship's address.
    pub sponsorship: String,
    /// DREGG to withdraw (default: all of it).
    #[arg(long, value_parser = parse_dregg)]
    pub amount: Option<u64>,
}

#[derive(clap::Args)]
pub struct RecordArgs {
    /// The topic's address.
    pub topic: String,
    /// The FULFILLED request.
    #[arg(long)]
    pub request: String,
    /// A sponsorship that pays this refresh (repeat for more).
    #[arg(long = "sponsorship")]
    pub sponsorships: Vec<String>,
}

#[derive(clap::Subcommand)]
pub enum TallyCmd {
    /// Create a tally of a topic: which seats count, how many must agree, until when.
    Create(TallyCreate),
    /// Attest a FULFILLED request of a seat the tally accepts.
    Attest(TallyAttest),
    /// Finalize a tally whose window is over.
    Finalize(TallyArg),
    /// Close a final or void tally (its rent back to its creator).
    Close(TallyArg),
}

#[derive(clap::Args)]
pub struct TallyCreate {
    /// The topic's address.
    pub topic: String,
    /// Whose readings count.
    #[command(flatten)]
    pub accept: AcceptArgs,
    /// Readings that must agree on one value.
    #[arg(long)]
    pub k: u8,
    /// Seats that must agree for a contested value to stand.
    #[arg(long)]
    pub q: u8,
    /// The most seats counted (2q must exceed it). Default: the seats listed, or 2q - 1 with an
    /// --image.
    #[arg(long)]
    pub slots: Option<u8>,
    /// Slots a proposal may be contested.
    #[arg(long, default_value_t = pqtlsn_feeds_read::MIN_WINDOW_SLOTS)]
    pub window_slots: u64,
    /// Slots until the tally expires (default: the window and a day more, `timing::DAY_SLOTS`,
    /// 576,000).
    #[arg(long)]
    pub expiry_slots: Option<u64>,
    /// Slots a final tally is kept before anyone may close it (default: at least a day,
    /// `timing::DAY_SLOTS`).
    #[arg(long, default_value_t = pqtlsn_sol_wire::timing::DAY_SLOTS)]
    pub retain_slots: u64,
    /// A reading's `Date` must be at least this Unix time (default: the chain's clock now).
    #[arg(long)]
    pub not_before: Option<i64>,
    #[command(flatten)]
    pub keys: KeyPins,
}

/// Which server keys a reading may be under.
#[derive(clap::Args, Clone)]
pub struct KeyPins {
    /// The SHA-256 of a server key's SubjectPublicKeyInfo (hex; repeat). This or --name-only is
    /// required: a reading under a key you did not pin does not count. A Latest's key is what
    /// `pqtlsn-sol show <latest>` prints as `spki-sha256`; the server's now, `pqtlsn probe <url>`.
    #[arg(long, required_unless_present = "name_only", conflicts_with = "name_only")]
    pub spki: Vec<String>,
    /// Any key a certificate for the topic's name carries.
    #[arg(long)]
    pub name_only: bool,
}

impl KeyPins {
    fn keys(&self) -> Res<Option<Vec<[u8; 32]>>> {
        if self.name_only {
            return Ok(None);
        }
        self.spki.iter().map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--spki {h}: 32 bytes of hex"))).collect::<Res<_>>().map(Some)
    }
}

#[derive(clap::Args)]
pub struct TallyAttest {
    /// The tally's address.
    pub tally: String,
    /// The FULFILLED request.
    #[arg(long)]
    pub request: String,
}

#[derive(clap::Args)]
pub struct TallyArg {
    /// The tally's address.
    pub tally: String,
}

#[derive(clap::Args)]
pub struct KeepFeed {
    /// The topic's address.
    pub topic: String,
    /// Ask only this seat (name or address); its readings are still recorded with the sponsorships
    /// that pay them. Default: up to four seats the sponsorships accept and would pay now (a slot
    /// their machine holds or may take over), those paid by more sponsorships first, else at random
    /// (a topic with no sponsorship: the profile's only seat).
    #[arg(long)]
    pub seat: Option<String>,
    /// The server key to ask under (hex SHA-256 of its SubjectPublicKeyInfo). Default: the key
    /// the server presents now.
    #[arg(long)]
    pub spki: Option<String>,
    /// Only this sponsorship pays the refresh (repeat for more). Default: every sponsorship of the
    /// topic, found on-chain each round: each reading is recorded with those whose lists take it
    /// and that have a slot for it, and their bounties go to you.
    #[arg(long = "sponsorship")]
    pub sponsorships: Vec<String>,
    /// Attest each reading to this tally too.
    #[arg(long)]
    pub tally: Option<String>,
    #[command(flatten)]
    pub keep: KeepArgs,
}

#[derive(clap::Args)]
pub struct ReadArgs {
    /// A topic (repeat: several topics of one value, as from several servers).
    #[arg(long = "topic", required = true)]
    pub topics: Vec<String>,
    /// Whose readings you take (seats one per operator you believe independent, or images on
    /// platforms: every attested machine running a listed image on a listed platform counts once).
    /// Default: the profile's seats.
    #[command(flatten)]
    pub accept: AcceptArgs,
    /// Readings that must agree.
    #[arg(long, default_value_t = 1)]
    pub k: u8,
    /// A reading's `Date` at most this many seconds old.
    #[arg(long, default_value_t = 600)]
    pub max_age_s: u64,
    #[command(flatten)]
    pub keys: KeyPins,
    /// With --name-only: a key must have been seen this long before the reading.
    #[arg(long, default_value_t = 0, requires = "name_only")]
    pub min_key_age_s: u64,
    /// The lower median of the readings at this many decimals, instead of one agreed value.
    #[arg(long)]
    pub median: Option<u8>,
    /// With --median: refuse readings further apart than this (in units of the last decimal).
    #[arg(long, requires = "median")]
    pub max_spread: Option<u64>,
    /// Across several topics, count one reading per seat (an attested seat by its machine; within
    /// one topic a machine is always one reading).
    #[arg(long)]
    pub distinct_seats: bool,
}

#[derive(clap::Subcommand)]
pub enum SignedCmd {
    /// A source's 64-key tree from its seed: the root, and the document to serve at
    /// `/.well-known/pqtlsn-key`.
    Key(SignedKey),
    /// Sign a value with the source's next leaf (journaled before the signature leaves this
    /// process) and post it beside the key topic's Latests.
    Post(SignedPost),
    /// Read a source's signed value under the key topic's agreed root.
    Read(SignedRead),
}

#[derive(clap::Args)]
pub struct SignedKey {
    /// The source's seed file (64 hex digits, owner-only).
    #[arg(long)]
    pub seed: PathBuf,
    /// Make a new seed at that path first (refused if the file exists).
    #[arg(long)]
    pub new: bool,
}

#[derive(clap::Args)]
pub struct SignedPost {
    /// The key topic's address.
    pub key_topic: String,
    /// The source's seed file.
    #[arg(long)]
    pub seed: PathBuf,
    /// A seat whose Latest of the key topic carries the root (repeat).
    #[arg(long = "seat", required = true)]
    pub seats: Vec<String>,
    /// The value's label (at most 32 bytes).
    #[arg(long)]
    pub label: String,
    /// The value.
    #[arg(long)]
    pub value: String,
    /// The value's time (Unix seconds; default now).
    #[arg(long)]
    pub timestamp: Option<i64>,
}

#[derive(clap::Args)]
pub struct SignedRead {
    /// The key topic's address.
    pub key_topic: String,
    /// Whose key-topic readings you take. Default: the profile's seats.
    #[command(flatten)]
    pub accept: AcceptArgs,
    /// The value's label.
    #[arg(long)]
    pub label: String,
    /// Readings of the key topic that must agree on the root.
    #[arg(long, default_value_t = 1)]
    pub k: u8,
    #[command(flatten)]
    pub keys: KeyPins,
    /// A key-topic reading at most this many seconds old.
    #[arg(long, default_value_t = 600)]
    pub max_age_s: u64,
    /// The signed value at most this many seconds old.
    #[arg(long, default_value_t = 600)]
    pub value_max_age_s: u64,
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    if let Cmd::Signed(SignedCmd::Key(a)) = &c {
        return signed_key(a, out);
    }
    let ctx = Ctx::load(g)?;
    let f = Feeds::new(&ctx)?;
    match c {
        Cmd::Topic(TopicCmd::Create(a)) => f.topic_create(&a, out),
        Cmd::Topic(TopicCmd::CreateKey(a)) => f.topic_create_key(&a, out),
        Cmd::Topic(TopicCmd::Close(a)) => f.topic_close(&addr("topic", &a.topic)?, out),
        Cmd::Topic(TopicCmd::CloseLatest(a)) => f.latest_close(&addr("topic", &a.topic)?, &a.seat, out),
        Cmd::Sponsor(s) => f.sponsor(s, out),
        Cmd::Record(a) => f.record_cmd(&a, out),
        Cmd::Tally(t) => f.tally(t, out),
        Cmd::Keep(a) => f.keep(&a, out),
        Cmd::Read(a) => f.read(&a, out),
        Cmd::Signed(SignedCmd::Post(a)) => f.signed_post(&a, out),
        Cmd::Signed(SignedCmd::Read(a)) => f.signed_read(&a, out),
        Cmd::Signed(SignedCmd::Key(_)) => unreachable!("handled before the profile is read"),
    }
}

fn addr(what: &str, s: &str) -> Res<Address> {
    crate::net::addr(what, s)
}

fn key_at(d: &[u8], at: usize) -> Address {
    d.get(at..at + 32).and_then(|b| b.try_into().ok()).unwrap_or([0; 32])
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8")))
}

/// What a reader's refusal means.
fn refusal(r: Refusal) -> &'static str {
    match r {
        Refusal::Owner => "an account the feeds program does not own",
        Refusal::Magic => "an account that is not a Latest",
        Refusal::Address => "a Latest at another address than its topic and seat give",
        Refusal::Pin => "a Latest of a topic you did not pin",
        Refusal::Duplicate => "the same Latest twice",
        Refusal::TooFew => {
            "fewer fresh readings under your pins than --k (stale, missing, from a seat or prover you do not take, or under a key you did not pin)"
        }
        Refusal::Ambiguous => "the readings disagree: no value has --k of them",
        Refusal::Spread => "the readings are further apart than --max-spread",
        Refusal::ConcurrentKeys => "another server key was seen for the same Latest within --max-age-s (--name-only)",
        Refusal::Bad => "too many readings, or --k 0",
        Refusal::KeyDisagree => "a fresh reading of the key topic carries another root (a revocation)",
        Refusal::Signed => "the signed value does not check: its root, seats or key are not yours, or it is too old or ahead of the clock",
    }
}

fn tally_state(s: u8) -> &'static str {
    ["OPEN", "PROPOSED", "CONTESTED", "FINAL", "VOID"].get(usize::from(s)).copied().unwrap_or("?")
}

struct Feeds<'a> {
    ctx: &'a Ctx,
    f: FeedsIx,
}

impl<'a> Feeds<'a> {
    fn new(ctx: &'a Ctx) -> Res<Self> {
        Ok(Self { ctx, f: FeedsIx { program: ctx.program(App::Feeds)?, base: ctx.base(), mint: ctx.mint()? } })
    }

    fn me(&self) -> Res<Address> {
        Ok(self.ctx.keypair()?.address())
    }

    fn send(&self, what: &str, ixs: &[Instruction], out: &mut Out) -> Res<()> {
        let kp = self.ctx.keypair()?;
        let l = self.ctx.chain.send(what, ixs, &[&kp])?;
        out.note(l.line());
        out.push("transactions", l.json());
        Ok(())
    }

    fn data(&self, what: &str, a: &Address, magic: &[u8; 8]) -> Res<Vec<u8>> {
        let d = self.ctx.chain.owned(what, a, &self.f.program)?;
        if d.get(..8) != Some(&magic[..]) {
            return Err(format!("{what} {} is an account of the feeds program but not a {what}", b58(a)));
        }
        Ok(d)
    }

    fn topic(&self, a: &Address) -> Res<Topic> {
        Topic::from_account(&self.data("topic", a, &tp::MAGIC)?).ok_or_else(|| format!("topic {} is unreadable", b58(a)))
    }

    /// A request's seat and requester, once it is FULFILLED.
    fn fulfilled(&self, req: &Address) -> Res<(Address, Address)> {
        let d = crate::finish::request(self.ctx, req)?;
        if d[rq::STATE] != rq::FULFILLED {
            return Err(format!("request {} is {}, not FULFILLED", b58(req), rq::state_name(d[rq::STATE])));
        }
        Ok((key_at(&d, rq::SEAT), key_at(&d, rq::REQUESTER)))
    }

    /// The lists `a` gives, the profile's seats when it names neither a seat nor an image.
    fn lists(&self, a: &AcceptArgs) -> Res<Lists> {
        a.lists(self.ctx, || {
            let all: Vec<String> = self.ctx.profile.seats.iter().filter(|(_, s)| s.account.is_some()).map(|(n, _)| n.clone()).collect();
            if all.is_empty() {
                return Err(format!("profile \"{}\" has no seats: name --seat, or --image and --platform", self.ctx.name));
            }
            all.iter().map(|n| self.ctx.seat(n).map(|x| x.0)).collect()
        })
    }

    /// The Latests of `topics` a reader under `lists` may count: those of the listed seats, and, if
    /// an image is listed, every Latest of each topic (one listing per topic: which seats ran
    /// the image is only known from the Latests themselves; `pqtlsn_feeds_read::agree` counts the
    /// ones the lists take).
    fn latests_of(&self, topics: &[Address], lists: &Lists) -> Res<Vec<Address>> {
        let mut all: Vec<Address> = topics.iter().flat_map(|t| lists.seats.iter().map(|s| self.f.latest(t, s))).collect();
        if !lists.images.is_empty() {
            for t in topics {
                let filters = json!([
                    {"dataSize": la::LEN},
                    {"memcmp": {"offset": 0, "bytes": pqtlsn_sol_seat::chain::base58(&la::MAGIC)}},
                    {"memcmp": {"offset": la::TOPIC, "bytes": b58(t)}},
                ]);
                for (a, _) in self.ctx.chain.program_accounts(&self.f.program, filters)? {
                    if !all.contains(&a) {
                        all.push(a);
                    }
                }
            }
        }
        all.truncate(pqtlsn_feeds_read::read::MAX_READINGS);
        Ok(all)
    }

    fn create_topic(&self, t: &Topic, out: &mut Out) -> Res<()> {
        let topic = self.f.topic(t);
        let made = if self.ctx.chain.account(&topic)?.is_some() {
            out.note("the topic exists");
            false
        } else {
            self.send("feeds_create_topic", &[self.f.create_topic(self.me()?, t)], out)?;
            true
        };
        let asked = crate::question::describe_template(&t.name, &t.template).unwrap_or_default();
        let query = crate::question::describe_query_bytes(&t.query);
        out.line(format!("topic {} {}", b58(&topic), if made { "created" } else { "exists" }));
        out.line(format!("  asks {asked}  {query}"));
        out.set("topic", b58(&topic));
        out.set("topic_id", hex(&self.f.topic_id(t)));
        out.set("request", asked);
        out.set("query", query);
        out.set("template_digest", hex(&t.template_digest()));
        out.set("created", made);
        Ok(())
    }

    fn topic_create(&self, a: &TopicCreate, out: &mut Out) -> Res<()> {
        let t = Topic {
            name: crate::question::host_of(&a.url)?.into_bytes(),
            template: a.request.template(&a.url)?,
            query_index: 0,
            query: a.query.query()?.encode(),
            max_skew_s: a.max_skew_s,
        };
        self.create_topic(&t, out)
    }

    fn topic_create_key(&self, a: &TopicCreateKey, out: &mut Out) -> Res<()> {
        let url = format!("https://{}/.well-known/pqtlsn-key", a.host);
        let t = Topic {
            name: a.host.clone().into_bytes(),
            template: RequestArgs::default().template(&url)?,
            query_index: 0,
            query: Query::json(b"application/json", &[], TYPE_STRING, 4_096, true).map_err(|e| format!("query: {e:?}"))?.encode(),
            max_skew_s: a.max_skew_s,
        };
        self.create_topic(&t, out)
    }

    fn topic_close(&self, topic: &Address, out: &mut Out) -> Res<()> {
        let d = self.data("topic", topic, &tp::MAGIC)?;
        self.send("feeds_close_topic", &[self.f.close_topic(self.me()?, key_at(&d, tp::PAYER), *topic)], out)?;
        out.line(format!("topic {} closed", b58(topic)));
        Ok(())
    }

    fn latest_close(&self, topic: &Address, seat: &str, out: &mut Out) -> Res<()> {
        let (seat, _) = self.ctx.seat(seat)?;
        let l = self.f.latest(topic, &seat);
        let d = self.data("Latest", &l, &la::MAGIC)?;
        self.send("feeds_close_latest", &[self.f.close_latest(self.me()?, key_at(&d, la::PAYER), l, *topic)], out)?;
        out.line(format!("Latest {} closed", b58(&l)));
        Ok(())
    }

    fn sponsor(&self, c: SponsorCmd, out: &mut Out) -> Res<()> {
        let me = self.me()?;
        let (what, ix, s) = match c {
            SponsorCmd::Create(a) => {
                let topic = addr("topic", &a.topic)?;
                self.topic(&topic)?;
                let lists = self.lists(&a.accept)?;
                let pinned = a.pins.iter().map(|p| self.ctx.seat(p).map(|x| x.0)).collect::<Res<Vec<_>>>()?;
                let token = self.ctx.token_from(&me)?;
                let s = self.f.sponsorship(&topic, &me, a.id);
                ("feeds_sponsor", self.f.sponsor(me, topic, token, a.id, a.rate, a.cap, a.slots, &pinned, &lists, a.amount)?, s)
            }
            SponsorCmd::TopUp(a) => {
                let s = addr("sponsorship", &a.sponsorship)?;
                self.data("sponsorship", &s, &sp::MAGIC)?;
                ("feeds_top_up", self.f.top_up(me, s, self.ctx.token_from(&me)?, a.amount), s)
            }
            SponsorCmd::Terms(a) => {
                let s = addr("sponsorship", &a.sponsorship)?;
                ("feeds_set_terms", self.f.set_terms(me, s, a.rate, a.cap), s)
            }
            SponsorCmd::RequestWithdraw(a) => {
                let s = addr("sponsorship", &a.sponsorship)?;
                ("feeds_request_withdraw", self.f.request_withdraw(me, s, a.amount.unwrap_or(u64::MAX)), s)
            }
            SponsorCmd::Withdraw(a) => {
                let s = addr("sponsorship", &a.sponsorship)?;
                let (t, create) = self.ctx.token_to("funder", &me, &me, out)?;
                let ixs: Vec<_> = create.into_iter().chain([self.f.withdraw(me, s, t)]).collect();
                self.send("feeds_withdraw", &ixs, out)?;
                return self.print_sponsorship(&s, out);
            }
            SponsorCmd::Close(a) => {
                let s = addr("sponsorship", &a.sponsorship)?;
                let d = self.data("sponsorship", &s, &sp::MAGIC)?;
                let funder = key_at(&d, sp::FUNDER);
                let (t, create) = self.ctx.token_to("funder", &funder, &me, out)?;
                let ixs: Vec<_> = create.into_iter().chain([self.f.close_sponsorship(me, funder, s, t, key_at(&d, sp::TOPIC))]).collect();
                self.send("feeds_close_sponsorship", &ixs, out)?;
                out.line(format!("sponsorship {} closed", b58(&s)));
                return Ok(());
            }
        };
        self.send(what, &[ix], out)?;
        self.print_sponsorship(&s, out)
    }

    fn print_sponsorship(&self, s: &Address, out: &mut Out) -> Res<()> {
        let d = self.data("sponsorship", s, &sp::MAGIC)?;
        let mint = self.ctx.mint()?;
        let balance = self.ctx.chain.account(&self.f.vault(s))?.and_then(|a| crate::token::held(&a, &mint)).unwrap_or(0);
        print_sponsorship(s, &d, Some(balance), out);
        Ok(())
    }

    /// `Record` of `req` (of `seat`, by `requester`) into `topic`'s Latest, the bounty of each
    /// sponsorship to the requester's DREGG account.
    fn record(&self, topic: &Address, req: &Address, seat: &Address, requester: &Address, sponsorships: &[Address], out: &mut Out) -> Res<u64> {
        let me = self.me()?;
        let (token, create) = self.ctx.token_to("requester", requester, &me, out)?;
        let mint = self.ctx.mint()?;
        let held = |token: &Address| -> Res<u64> { Ok(self.ctx.chain.account(token)?.and_then(|a| crate::token::held(&a, &mint)).unwrap_or(0)) };
        let before = held(&token)?;
        let ixs: Vec<_> = create.into_iter().chain([self.f.record(me, *topic, *req, *seat, token, sponsorships)]).collect();
        self.send("feeds_record", &ixs, out)?;
        let after = held(&token)?;
        Ok(after.saturating_sub(before))
    }

    fn record_cmd(&self, a: &RecordArgs, out: &mut Out) -> Res<()> {
        let topic = addr("topic", &a.topic)?;
        let req = addr("request", &a.request)?;
        let (seat, requester) = self.fulfilled(&req)?;
        let sponsorships = a.sponsorships.iter().map(|s| addr("sponsorship", s)).collect::<Res<Vec<_>>>()?;
        let bounty = self.record(&topic, &req, &seat, &requester, &sponsorships, out)?;
        let l = self.f.latest(&topic, &seat);
        let d = self.data("Latest", &l, &la::MAGIC)?;
        print_latest(&l, &d, out);
        out.line(format!("  bounty {} DREGG to {}", dregg(bounty), b58(&requester)));
        out.set("bounty", bounty);
        Ok(())
    }

    fn tally(&self, c: TallyCmd, out: &mut Out) -> Res<()> {
        let me = self.me()?;
        match c {
            TallyCmd::Create(a) => {
                let topic = addr("topic", &a.topic)?;
                self.topic(&topic)?;
                let lists = self.lists(&a.accept)?;
                let slots = a.slots.unwrap_or(if lists.images.is_empty() { lists.seats.len() as u8 } else { (2 * a.q).saturating_sub(1).max(1) });
                let (slot, now) = self.ctx.chain.clock()?;
                let keys = a.keys.keys()?;
                let expiry = a
                    .expiry_slots
                    .map_or_else(|| a.window_slots.checked_add(pqtlsn_sol_wire::timing::DAY_SLOTS), Some)
                    .and_then(|e| slot.checked_add(e))
                    .ok_or("--expiry-slots (or --window-slots): past the last slot")?;
                let terms = FeedsIx::tally_terms(
                    a.not_before.unwrap_or(now),
                    a.window_slots,
                    expiry,
                    a.retain_slots,
                    slots,
                    a.k,
                    a.q,
                    &lists,
                    keys.as_deref(),
                )?;
                if !pqtlsn_feeds_read::ix::TallyTerms::parse(&terms).is_some_and(|t| t.counts()) {
                    return Err(format!(
                        "the tally's terms are refused: 1 <= --k <= --q <= --slots ({slots}) <= 8 and 2 x --q > --slots; with no --image, --slots at most the seats listed; at most 4 --spki"
                    ));
                }
                let t = self.f.tally(&me, &topic, &terms);
                self.send("feeds_create_tally", &[self.f.create_tally(me, topic, &terms)], out)?;
                self.print_tally(&t, out)
            }
            TallyCmd::Attest(a) => {
                let t = addr("tally", &a.tally)?;
                let d = self.data("tally", &t, &ta::MAGIC)?;
                let req = addr("request", &a.request)?;
                self.fulfilled(&req)?;
                self.send("feeds_attest", &[self.f.attest(me, t, key_at(&d, ta::TOPIC), req)], out)?;
                self.print_tally(&t, out)
            }
            TallyCmd::Finalize(a) => {
                let t = addr("tally", &a.tally)?;
                self.send("feeds_finalize_tally", &[self.f.finalize_tally(me, t)], out)?;
                self.print_tally(&t, out)
            }
            TallyCmd::Close(a) => {
                let t = addr("tally", &a.tally)?;
                let d = self.data("tally", &t, &ta::MAGIC)?;
                self.send("feeds_close_tally", &[self.f.close_tally(me, key_at(&d, ta::CREATOR), t, key_at(&d, ta::TOPIC))], out)?;
                out.line(format!("tally {} closed", b58(&t)));
                Ok(())
            }
        }
    }

    fn print_tally(&self, t: &Address, out: &mut Out) -> Res<()> {
        print_tally(t, &self.data("tally", t, &ta::MAGIC)?, out);
        Ok(())
    }

    fn keep(&self, a: &KeepFeed, out: &mut Out) -> Res<()> {
        let topic = addr("topic", &a.topic)?;
        let t = self.topic(&topic)?;
        if t.query_index != 0 {
            return Err("the keeper asks topics of query index 0".into());
        }
        let url = crate::question::get_url(&t.name, &t.template)?;
        let named = !a.sponsorships.is_empty();
        let sponsorships: Vec<Address> =
            if named { a.sponsorships.iter().map(|s| addr("sponsorship", s)).collect::<Res<_>>()? } else { self.sponsorships_of(&topic)? };
        let seat = match (&a.seat, sponsorships.is_empty()) {
            (Some(s), _) => Some(self.ctx.seat(s)?.0),
            (None, true) => Some(self.ctx.seat(&self.ctx.only_seat().map_err(|e| format!("--seat: {e}"))?)?.0),
            (None, false) => None,
        };
        let spki = a.spki.as_deref().map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--spki {h}: 32 bytes of hex"))).transpose()?;
        let mut k = FeedKeeper {
            feeds: self,
            topic,
            t,
            url,
            seat,
            spki,
            sponsorships,
            named,
            tally: a.tally.as_deref().map(|s| addr("tally", s)).transpose()?,
            stood_for: std::collections::HashSet::new(),
            distrusted: std::collections::HashMap::new(),
        };
        keeper::run(&mut k, &a.keep, out)
    }

    /// Every sponsorship of `topic` ([`crate::feeds::sponsorships_of`]).
    fn sponsorships_of(&self, topic: &Address) -> Res<Vec<Address>> {
        crate::feeds::sponsorships_of(&self.ctx.chain, &self.f.program, topic)
    }

    /// The endpoints' Latests of `topics` x `seats`, as the reader's library fetches them: from the
    /// profile's endpoints that answer, which must return the same.
    fn fetch(&self, addrs: &[Address]) -> Res<Vec<pqtlsn_feeds_fetch::Fetched>> {
        let genesis = addr("genesis", &self.ctx.profile.genesis)?;
        // At the profile's commitment, as every other command reads.
        let fetcher = pqtlsn_feeds_fetch::Fetcher::new(&self.ctx.profile.rpc, &genesis, self.ctx.chain.commitment())?;
        fetcher.accounts(addrs)
    }

    fn read(&self, a: &ReadArgs, out: &mut Out) -> Res<()> {
        let topics = a.topics.iter().map(|t| addr("topic", t)).collect::<Res<Vec<_>>>()?;
        let lists = self.lists(&a.accept)?;
        let flat = lists.flat();
        let spkis = a.keys.keys()?;
        let fetched = self.fetch(&self.latests_of(&topics, &lists)?)?;
        let accounts: Vec<Account<'_>> = fetched.iter().map(pqtlsn_feeds_fetch::Fetched::account).collect();
        let keys: Vec<(Address, [u8; 32])> = topics.iter().flat_map(|t| spkis.iter().flatten().map(move |k| (*t, *k))).collect();
        let pins = Pins {
            feeds_program: self.f.program,
            topics: &topics,
            accept: flat.accept(),
            keys: &keys,
            name_only: a.keys.name_only,
            min_key_age_s: a.min_key_age_s,
            refuse_concurrent_keys: a.keys.name_only,
            k: a.k,
            max_age_s: a.max_age_s,
            distinct_seats: a.distinct_seats,
        };
        let now = i64::try_from(pqtlsn_cli::notarize::now_unix()).unwrap_or(i64::MAX);
        out.set("latests_found", fetched.len());
        out.set("endpoints", self.ctx.profile.rpc.len());
        if let Some(scale) = a.median {
            let m = median(&HostPda, &pins, &accounts, now, scale, a.max_spread.map(u128::from)).map_err(|r| format!("refused: {}", refusal(r)))?;
            let v = decimal(m.value, m.scale);
            out.line(format!("{v}  (the median of {}, the oldest dated {})", readings(m.count), iso_date(m.date_unix)));
            out.set("median", v);
            out.set("scale", m.scale);
            out.set("date_unix", m.date_unix);
            out.set("count", m.count);
        } else {
            let g = agree(&HostPda, &pins, &accounts, now).map_err(|r| match (r, pqtlsn_feeds_read::read::fresh_count(&HostPda, &pins, &accounts, now)) {
                // Enough fresh readings, but no value has --k of them: they disagree.
                (Refusal::TooFew, Ok(n)) if n >= usize::from(pins.k) => {
                    format!("refused: {n} fresh readings under your pins, but no value has --k {} of them (they disagree: --median reads a moving value)", pins.k)
                }
                _ => format!("refused: {}", refusal(r)),
            })?;
            let v = String::from_utf8_lossy(g.value).into_owned();
            out.line(format!("{v}  ({} in agreement, the oldest dated {})", readings(g.count), iso_date(g.date_unix)));
            out.set("value", v);
            out.set("type", g.kind);
            out.set("date_unix", g.date_unix);
            out.set("count", g.count);
        }
        Ok(())
    }

    fn signed_post(&self, a: &SignedPost, out: &mut Out) -> Res<()> {
        let key_topic = addr("key topic", &a.key_topic)?;
        let kt = self.topic(&key_topic)?;
        if !pqtlsn_feeds_read::k::is_key_topic(&kt.template, &kt.query) {
            return Err(format!("topic {} is not a key topic (`feeds topic create-key`)", b58(&key_topic)));
        }
        let source = Source::open(&a.seed)?;
        let label = label_of(&a.label)?;
        let timestamp = match a.timestamp {
            Some(t) => t,
            None => i64::try_from(pqtlsn_cli::notarize::now_unix()).map_err(|e| e.to_string())?,
        };
        let genesis = addr("genesis", &self.ctx.profile.genesis)?;
        let msg = pqtlsn_feeds_read::k::message(
            &pqtlsn_crypto::keccak::Keccak256,
            &genesis,
            &self.f.program,
            &key_topic,
            &label,
            timestamp,
            a.value.as_bytes(),
        );
        let s = source.sign(&msg)?;
        let seats = a.seats.iter().map(|x| self.ctx.seat(x).map(|y| y.0)).collect::<Res<Vec<_>>>()?;
        let k = usize::from(s.key_index);
        let ix = self.f.post_signed(
            self.me()?,
            key_topic,
            &source.root,
            &label,
            timestamp,
            a.value.as_bytes(),
            s.key_index,
            &source.keys[k],
            &source.paths[k],
            &s.sig,
            &seats,
        );
        self.send("feeds_post_signed", &[ix], out)?;
        let at = self.f.signed(&key_topic, &label);
        out.line(format!(
            "signed value {} posted ({} at {}, key {} leaf {}, {} leaves left)",
            b58(&at),
            a.value,
            iso_date(timestamp as u64),
            s.key_index,
            s.leaf,
            s.left
        ));
        out.set("signed", b58(&at));
        out.set("key_index", s.key_index);
        out.set("leaf", s.leaf);
        out.set("leaves_left", s.left);
        out.set("timestamp", timestamp);
        Ok(())
    }

    fn signed_read(&self, a: &SignedRead, out: &mut Out) -> Res<()> {
        let kt = addr("key topic", &a.key_topic)?;
        let lists = self.lists(&a.accept)?;
        let flat = lists.flat();
        let spkis = a.keys.keys()?;
        let mut addrs = self.latests_of(&[kt], &lists)?;
        let at = self.f.signed(&kt, &label_of(&a.label)?);
        addrs.push(at);
        let mut fetched = self.fetch(&addrs)?;
        let sv_pos = fetched.iter().position(|f| f.address == at).ok_or_else(|| format!("no signed value {} for this label", b58(&at)))?;
        let sv = fetched.remove(sv_pos);
        let latests: Vec<Account<'_>> = fetched.iter().map(pqtlsn_feeds_fetch::Fetched::account).collect();
        let keys: Vec<(Address, [u8; 32])> = spkis.iter().flatten().map(|k| (kt, *k)).collect();
        let topics = [kt];
        let pins = Pins {
            feeds_program: self.f.program,
            topics: &topics,
            accept: flat.accept(),
            keys: &keys,
            name_only: a.keys.name_only,
            min_key_age_s: 0,
            refuse_concurrent_keys: a.keys.name_only,
            k: a.k,
            max_age_s: a.max_age_s,
            distinct_seats: false,
        };
        let now = i64::try_from(pqtlsn_cli::notarize::now_unix()).unwrap_or(i64::MAX);
        let v = pqtlsn_feeds_read::signed(&HostPda, &pins, &kt, &latests, &sv.account(), now, a.value_max_age_s)
            .map_err(|r| format!("refused: {}", refusal(r)))?;
        let value = String::from_utf8_lossy(v.value).into_owned();
        out.line(format!("{value}  (signed at {}, under root {})", iso_date(v.timestamp as u64), hex(&v.root)));
        out.set("value", value);
        out.set("timestamp", v.timestamp);
        out.set("root", hex(&v.root));
        Ok(())
    }
}

/// `1 reading`, `3 readings`.
fn readings(n: u8) -> String {
    format!("{n} reading{}", if n == 1 { "" } else { "s" })
}

/// A scaled integer as a decimal: `123456` at scale 2 is `1234.56`.
fn decimal(v: i128, scale: u8) -> String {
    let s = v.unsigned_abs().to_string();
    let n = usize::from(scale);
    let sign = if v < 0 { "-" } else { "" };
    if n == 0 {
        return format!("{sign}{s}");
    }
    let s = format!("{s:0>width$}", width = n + 1);
    format!("{sign}{}.{}", &s[..s.len() - n], &s[s.len() - n..])
}

/// Refreshes of one topic, a round at a time: of one seat named, or of up to four seats the
/// sponsorships accept, at random.
struct FeedKeeper<'a, 'b> {
    feeds: &'b Feeds<'a>,
    topic: Address,
    t: Topic,
    url: String,
    /// The one seat asked (`None`: seats the sponsorships accept).
    seat: Option<Address>,
    spki: Option<[u8; 32]>,
    sponsorships: Vec<Address>,
    /// The sponsorships were named (`--sponsorship`); otherwise they are the topic's, found again
    /// each round ([`Feeds::sponsorships_of`]).
    named: bool,
    tally: Option<Address>,
    /// Requests in flight this keeper stood down for, and requesters it no longer stands down for
    /// (one of whose requests it stood down for sat open past its session unanswered), since when.
    stood_for: std::collections::HashSet<Address>,
    distrusted: std::collections::HashMap<Address, std::time::Instant>,
}

/// How long a keeper ignores the requests of a requester whose request it stood down for sat open
/// past its session unanswered (a decoy, or a keeper that failed): such a key silences each keeper
/// once an hour at most.
const DISTRUST: std::time::Duration = std::time::Duration::from_secs(3_600);

impl FeedKeeper<'_, '_> {
    /// The sponsorships' and the tally's accounts, read now.
    fn lists(&self) -> Res<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for s in &self.sponsorships {
            out.push(self.feeds.data("sponsorship", s, &sp::MAGIC)?);
        }
        if let Some(t) = self.tally {
            out.push(self.feeds.data("tally", &t, &ta::MAGIC)?);
        }
        Ok(out)
    }
}

/// The lists of a sponsorship's or a tally's bytes.
fn accept_of(d: &[u8]) -> Option<pqtlsn_sol_wire::accept::Accept<'_>> {
    if d.get(..8) == Some(&sp::MAGIC[..]) {
        sp::accept(d)
    } else {
        ta::accept(d)
    }
}

impl Keeper for FeedKeeper<'_, '_> {
    type Entry = ();

    fn wanted(&mut self, _: &Out) -> Res<Vec<()>> {
        Ok(vec![()])
    }

    fn label(&self, (): &()) -> String {
        self.url.clone()
    }

    fn work(&mut self, (): (), out: &Out) -> Res<Value> {
        let ctx = self.feeds.ctx;
        let me = ctx.keypair()?.address();
        if !self.named {
            self.sponsorships = self.feeds.sponsorships_of(&self.topic)?;
        }
        let datas = self.lists()?;
        let accepts: Vec<_> = datas.iter().filter_map(|d| accept_of(d)).collect();
        // The seats: the one named, or up to four the first sponsorship (and every other list)
        // accepts, attested seats nobody listed among them.
        let seats = match self.seat {
            Some(s) => vec![s],
            None => {
                let mut c = crate::sentry::candidates(ctx, &accepts, &[])?;
                if c.is_empty() {
                    return Err(
                        "no seat the sponsorships accept can be asked now (none reachable, no live attested seat of a listed image on a listed platform)".into()
                    );
                }
                // Only seats a sponsorship would pay now (a slot their machine holds, or one it may
                // take over), those paid by more sponsorships first; with a tally, any.
                let (_, now) = ctx.chain.clock()?;
                let appraisals = appraisals_now(ctx, &c)?;
                c = payable_first(&datas[..self.sponsorships.len()], &c, &appraisals, now, self.tally.is_some());
                if c.is_empty() {
                    return Ok(json!({
                        "line": "nothing asked: every slot of the sponsorships is held by the machine of a seat this keeper cannot ask, with a reading as new as one asked now",
                        "state": "NO_SLOT",
                    }));
                }
                c.truncate(rq::MAX_SEATS);
                c
            }
        };
        // Another keeper's request of this topic in flight refreshes a slot before this keeper's
        // reading could: with every slot this keeper could be paid from taken so, the round asks
        // nothing (a tally wants the reading anyway).
        if self.tally.is_none() && !self.sponsorships.is_empty() {
            let seen = in_flight(ctx, &self.t, &me)?;
            self.distrusted.retain(|_, t| t.elapsed() < DISTRUST);
            for f in &seen.overdue {
                if self.stood_for.remove(&f.request) {
                    out.note(format!(
                        "request {} of {} sat open past its session unanswered: its requester's requests are not stood down for for an hour",
                        b58(&f.request),
                        b58(&f.requester)
                    ));
                    self.distrusted.insert(f.requester, std::time::Instant::now());
                }
            }
            let flights: Vec<Flight> = seen.flights.into_iter().filter(|f| !self.distrusted.contains_key(&f.requester)).collect();
            if !flights.is_empty() {
                let (_, now) = ctx.chain.clock()?;
                let mine: Vec<(Address, Option<Appraisal>)> = seats.iter().copied().zip(appraisals_now(ctx, &seats)?).collect();
                let theirs: Vec<Vec<(Address, Option<Appraisal>)>> =
                    flights.iter().map(|f| Ok(f.seats.iter().copied().zip(appraisals_now(ctx, &f.seats)?).collect())).collect::<Res<_>>()?;
                if !pays_uncovered(&datas[..self.sponsorships.len()], &theirs, &mine, now) {
                    self.stood_for.extend(flights.iter().map(|f| f.request));
                    let list: Vec<String> = flights.iter().map(|f| b58(&f.request)).collect();
                    return Ok(json!({
                        "line": format!("nothing asked: {} in flight ({}) refresh{} every slot this keeper could be paid from first", if list.len() == 1 { "a request" } else { "requests" }, list.join(", "), if list.len() == 1 { "es" } else { "" }),
                        "state": "IN_FLIGHT",
                        "in_flight": list,
                    }));
                }
            }
        }
        let who = crate::sentry::proving(&me, &accepts, &|p: &Address| crate::sentry::last_commit_slot(ctx, p))?;
        let request = pqtlsn_cli::notarize::Request::get(&self.url)?;
        let probe = answer::keeper_probe(ctx, std::slice::from_ref(&request), out)?;
        let q = Question {
            requests: vec![request],
            query: self.t.query.to_vec(),
            seats,
            pool: who.pool(),
            seat_fee: None,
            deadline_slots: None,
            limits: Some(probe.limits()),
            check: Some(probe.check()),
            spki_sha256: self.spki,
            template: Some(self.t.template_digest()),
            sealed_to: None,
        };
        if who != Proving::Myself {
            crate::finish::sweep(ctx, out)?;
        }
        let made = answer::create(ctx, &q, out)?;
        let req = made.request;
        let ans = who.answer(ctx, &req, &q, out);
        // Progress lines go to stderr through a scratch `Out`; the row carries the result and the
        // transactions the scratch collected.
        let mut scratch = Out::new(true);
        let worked = ans.and_then(|ans| {
            if ans.state != rq::FULFILLED {
                return Err(format!("concluded {}: no reading to record", ans.state_name));
            }
            // The sponsorships that pay this seat's reading through this prover now, read again just
            // before the Record (another keeper's Record may have landed since the round began): a
            // sponsorship whose lists refuse it would refuse the whole Record, one with no slot for
            // it would pay nothing.
            let d = crate::finish::request(ctx, &req)?;
            let appraisal = reading_appraisal(ctx, &d, &ans.seat)?;
            let (_, now) = ctx.chain.clock()?;
            let mut paying = Vec::new();
            for s in &self.sponsorships {
                let d = self.feeds.data("sponsorship", s, &sp::MAGIC)?;
                let machine = sp::accept(&d).and_then(|a| a.answer(&ans.seat, &ans.submitter, appraisal.as_ref()).ok());
                if machine.is_some_and(|m| sp::choose(&d, &ans.seat, &m, ans.date_unix, now).is_some()) {
                    paying.push(*s);
                }
            }
            // A Record takes at most this many sponsorships.
            paying.truncate(pqtlsn_feeds_read::MAX_SEATS);
            let bounty = self.feeds.record(&self.topic, &req, &ans.seat, &me, &paying, &mut scratch)?;
            let attested = match self.tally {
                Some(t) => {
                    self.feeds.send("feeds_attest", &[self.feeds.f.attest(me, t, self.topic, req)], &mut scratch)?;
                    Some(tally_state(self.feeds.data("tally", &t, &ta::MAGIC)?[ta::STATE]))
                }
                None => None,
            };
            let value = ans.values.first().cloned().flatten().map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_default();
            // The Latest as the Record left it, read back.
            let l = self.feeds.f.latest(&self.topic, &ans.seat);
            let d = self.feeds.data("Latest", &l, &la::MAGIC)?;
            let latest = json!({
                "latest": b58(&l),
                "value": String::from_utf8_lossy(&d[la::VALUE..la::VALUE + usize::from(d[la::VALUE_LEN]).min(128)]),
                "date_unix": u64_at(&d, la::DATE),
                "count": u32::from_le_bytes(d[la::COUNT..la::COUNT + 4].try_into().expect("4")),
            });
            Ok(json!({
                "line": format!("request {} FULFILLED  seat {}{}  value {value}  recorded{}{}", b58(&req), b58(&ans.seat),
                    if who == Proving::Myself { String::new() } else { format!(" prover {}", b58(&ans.submitter)) },
                    if bounty > 0 { format!(", bounty {} DREGG", dregg(bounty)) } else { String::new() },
                    attested.map_or_else(String::new, |s| format!(", tally {s}"))),
                "request": b58(&req), "seat": b58(&ans.seat), "prover": b58(&ans.submitter), "state": "FULFILLED", "value": value,
                "date_unix": ans.date_unix, "bounty": bounty, "tally": attested, "session_s": ans.session_s, "latest": latest,
                "transactions": scratch.field("transactions").cloned().unwrap_or_else(|| json!([])),
            }))
        });
        let finished = crate::finish::finish(ctx, &req, out);
        match (worked, finished) {
            (Ok(row), Ok(_)) => Ok(row),
            (Err(e), _) => Err(format!("request {} failed: {e}", b58(&req))),
            (Ok(_), Err(e)) => Err(format!("request {} was recorded, but its settlement failed: {e}", b58(&req))),
        }
    }
}

/// The appraisal the feeds program keeps with a reading of the request whose account is `d`: the
/// one `Commit` copied into the request, under the base program's root, if its seat was attested.
fn reading_appraisal(ctx: &Ctx, d: &[u8], _seat: &Address) -> Res<Option<Appraisal>> {
    Ok(Appraisal::of_answer(d, &pqtlsn_sol_wire::deployment::attest_root(&ctx.base())))
}

/// Another keeper's base request of a topic in flight: its address, its requester and the seats
/// that may serve it.
pub struct Flight {
    pub request: Address,
    pub requester: Address,
    pub seats: Vec<Address>,
}

/// What [`in_flight`] finds: the requests a keeper stands down for, oldest first, and those that
/// sat open past their session unanswered (before their deadline), which it no longer counts.
pub struct InFlight {
    pub flights: Vec<Flight>,
    pub overdue: Vec<Flight>,
}

/// The base requests of topic `t` in flight that a keeper (`me`) stands down for, oldest first:
/// listed by one `getProgramAccounts` (the request magic and the topic's template digest, the one
/// memcmp a request's layout makes cheap; the state is read from what it returns), and counted
/// only when its conclusion would be a reading of the topic that a seat would serve now:
/// - it asks the topic's question (`pqtlsn_feeds_read::reading::asks`: server, template, query,
///   joint) and is not `me`'s;
/// - OPEN, younger than one session from its opening (`answer::session_slots`, and for a pool
///   request the first prover's window before it, [`rq::PROVER_WINDOW_SLOTS`]): an honest
///   refresh is committed by then; or COMMITTED (a seat endorsed a real session), before its
///   release end; before its deadline either way;
/// - its escrow covers a floor: the seat fee at least the lowest floor among its listed seats (a
///   seat's profile entry, else the stock one), and a pool request's prover fee the stock prover
///   floor. A request no seat (or no prover) would take never refreshes anything.
///
/// The bounds are what keep a decoy from silencing honest keepers cheaply (`docs/FEEDS.md` §3.1):
/// a decoy must be remade every session, escrowing real fees, and a pool decoy whose fees a prover
/// takes is a real refresh. A request still open past its session is returned apart (`overdue`):
/// the keeper stops standing down for its requester ([`DISTRUST`]).
pub fn in_flight(ctx: &Ctx, t: &Topic, me: &Address) -> Res<InFlight> {
    let base = ctx.base();
    let filters = json!([
        {"memcmp": {"offset": 0, "bytes": pqtlsn_sol_seat::chain::base58(&rq::MAGIC)}},
        {"memcmp": {"offset": rq::TEMPLATE, "bytes": b58(&t.template_digest())}},
    ]);
    let slot = ctx.chain.slot()?;
    let terms = t.terms();
    let (mut found, mut overdue): (Vec<(u64, Flight)>, Vec<Flight>) = (Vec::new(), Vec::new());
    for (at, d) in ctx.chain.program_accounts(&base, filters)? {
        let view = pqtlsn_feeds_read::reading::View { address: &at, owner: &base, data: &d };
        if pqtlsn_feeds_read::reading::asks(&pqtlsn_crypto::keccak::Keccak256, &base, &terms, view).is_err() || key_at(&d, rq::REQUESTER) == *me {
            continue;
        }
        let pool = d[rq::MODE] == rq::MODE_POOL;
        let opened = u64_at(&d, rq::OPENED_SLOT).max(u64_at(&d, rq::CREATED_SLOT));
        let young = match d[rq::STATE] {
            rq::OPEN => slot < opened + answer::session_slots(d[rq::N_REQUESTS]) + if pool { rq::PROVER_WINDOW_SLOTS } else { 0 },
            rq::COMMITTED => slot <= rq::release_end(u64_at(&d, rq::COMMIT_BY)),
            _ => false,
        };
        if slot >= u64_at(&d, rq::DEADLINE_SLOT) {
            continue;
        }
        let requester = key_at(&d, rq::REQUESTER);
        if !young {
            if d[rq::STATE] == rq::OPEN {
                overdue.push(Flight { request: at, requester, seats: Vec::new() });
            }
            continue;
        }
        let Some(asked) = pqtlsn_sol_wire::fees::Asked::of_request(&d) else { continue };
        let seats: Vec<Address> = if d[rq::STATE] == rq::COMMITTED {
            vec![key_at(&d, rq::SEAT)]
        } else {
            rq::seats(&d).unwrap_or_default().iter().copied().filter(|s| !rq::struck(&d, s)).collect()
        };
        let floor = seats
            .iter()
            .map(|s| answer::seat_entry(ctx, s).map_or(pqtlsn_sol_wire::fees::Floors::SEAT, |(_, e)| e.floors()).floor(asked).total)
            .min()
            .unwrap_or(u64::MAX);
        let prover_ok = !pool || u64_at(&d, rq::PROVER_FEE) >= pqtlsn_sol_wire::fees::Floors::PROVER.floor(asked).total;
        if seats.is_empty() || u64_at(&d, rq::SEAT_FEE) < floor || !prover_ok {
            continue;
        }
        found.push((opened, Flight { request: at, requester, seats }));
    }
    found.sort_by_key(|(opened, f)| (*opened, f.request));
    Ok(InFlight { flights: found.into_iter().map(|(_, f)| f).collect(), overdue })
}

/// Whether a reading by one of `mine` (seats with their appraisals) would be paid by a sponsorship
/// of `sponsorships` (accounts' bytes) from a slot that no request in flight (`flights`, each its
/// seats, oldest first) refreshes first. Each flight is played on a copy of each sponsorship as its
/// `Record` would land now ([`sp::choose`] for a reading dated now): it takes a slot only when every
/// seat it lists would take the same one (which serves it is not known yet); a flight that could go
/// to more than one slot takes none, so a keeper stands down only for slots surely taken. `false`:
/// every slot this keeper could be paid from is one a flight takes first, and its session would
/// lose the race.
#[must_use]
pub fn pays_uncovered(
    sponsorships: &[Vec<u8>],
    flights: &[Vec<(Address, Option<Appraisal>)>],
    mine: &[(Address, Option<Appraisal>)],
    now: i64,
) -> bool {
    let date = u64::try_from(now).unwrap_or(0);
    sponsorships.iter().any(|d| {
        let mut d = d.clone();
        let mut taken = Vec::new();
        for f in flights {
            let chosen: Vec<Option<(usize, [u8; 32])>> = f
                .iter()
                .map(|(s, a)| {
                    let m = sp::accept(&d).and_then(|l| l.seat(s, a.as_ref()).ok())?;
                    sp::choose(&d, s, &m, date, now).map(|i| (i, m))
                })
                .collect();
            let Some(Some((i, m))) = chosen.first().copied() else { continue };
            if chosen.iter().all(|c| c.is_some_and(|(j, _)| j == i)) {
                // The slot as the flight's `Record` leaves it: refreshed now, by its machine when
                // every seat it lists is that one machine.
                let same = chosen.iter().all(|c| c.is_some_and(|(_, n)| n == m));
                let at = sp::slot_at(i);
                if sp::slot(&d, i).is_some_and(|s| !s.pinned) {
                    d[at + sp::S_MACHINE..at + sp::S_MACHINE + 32].copy_from_slice(if same { &m } else { &[0xff; 32] });
                }
                d[at + sp::S_LAST_PAID..at + sp::S_LAST_PAID + 8].copy_from_slice(&now.to_le_bytes());
                d[at + sp::S_BANKED..at + sp::S_BANKED + 8].copy_from_slice(&0u64.to_le_bytes());
                d[at + sp::S_PAID_DATE..at + sp::S_PAID_DATE + 8].copy_from_slice(&date.to_le_bytes());
                taken.push(i);
            }
        }
        mine.iter().any(|(s, a)| {
            let m = sp::accept(&d).and_then(|l| l.seat(s, a.as_ref()).ok());
            m.and_then(|m| sp::choose(&d, s, &m, date + 1, now)).is_some_and(|i| !taken.contains(&i))
        })
    })
}

/// Of `seats` (appraised `appraisals`), those a sponsorship of `sponsorships` (their accounts'
/// bytes) would pay for a reading dated `now`: its lists take the seat, and a slot is the machine's
/// they take it as, or one it may take over ([`sp::choose`]); those paid by more sponsorships
/// first, in the given order otherwise. With `keep_unpaid` (a tally wants the reading anyway), the
/// others follow.
fn payable_first(sponsorships: &[Vec<u8>], seats: &[Address], appraisals: &[Option<Appraisal>], now: i64, keep_unpaid: bool) -> Vec<Address> {
    let pays = |d: &Vec<u8>, i: usize| {
        let machine = sp::accept(d).and_then(|a| a.seat(&seats[i], appraisals[i].as_ref()).ok());
        machine.is_some_and(|m| sp::choose(d, &seats[i], &m, now as u64, now).is_some())
    };
    let mut scored: Vec<(Address, usize)> = (0..seats.len()).map(|i| (seats[i], sponsorships.iter().filter(|d| pays(d, i)).count())).collect();
    scored.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    scored.into_iter().filter(|(_, n)| keep_unpaid || *n > 0).map(|(s, _)| s).collect()
}

/// The appraisals of `seats` as a keeper choosing one sees them now: a live attested seat's (its
/// record's, its platform included), none for any other.
fn appraisals_now(ctx: &Ctx, seats: &[Address]) -> Res<Vec<Option<Appraisal>>> {
    let base = ctx.base();
    let root = pqtlsn_sol_wire::deployment::attest_root(&base);
    let (slot, now) = ctx.chain.clock()?;
    let records: Vec<Address> = seats.iter().map(|s| crate::attest::attestation_address(&base, s)).collect();
    let accs = ctx.chain.accounts(&[seats, &records[..]].concat())?;
    let (seat_accs, rec_accs) = accs.split_at(seats.len());
    Ok(seats
        .iter()
        .zip(seat_accs.iter().zip(rec_accs))
        .map(|(s, (sa, ra))| match (sa.as_ref().filter(|a| a.owner == base), ra.as_ref().filter(|a| a.owner == base)) {
            (Some(sa), Some(ra)) => pqtlsn_sol_wire::attest::attested_seat(s, &sa.data, &ra.data, slot, now, &root).and_then(|f| Appraisal::of(&f)),
            _ => None,
        })
        .collect())
}

/// A label of at most 32 bytes of text, zero-padded.
fn label_of(t: &str) -> Res<[u8; 32]> {
    let mut l = [0u8; 32];
    l.get_mut(..t.len()).ok_or("--label: at most 32 bytes")?.copy_from_slice(t.as_bytes());
    Ok(l)
}

/// A source's key tree (idea K): 64 Jorts keys from one seed, their Merkle root and paths, and the
/// leaf journal every signature goes through.
struct Source {
    secret: [u8; 32],
    root: [u8; 32],
    paths: [[[u8; 32]; pqtlsn_feeds_read::k::DEPTH]; pqtlsn_feeds_read::k::KEYS],
    keys: Vec<[u8; pqtlsn_sol_wire::jorts::PK_LEN]>,
    seed_file: PathBuf,
}

/// One signature of a source: which key and leaf, and the leaves left.
struct Signature {
    key_index: u8,
    leaf: u32,
    left: u32,
    sig: [u8; pqtlsn_feeds_read::k::SIG_LEN],
}

/// Key `i` of a source's tree from its 32-byte secret: the secret seed
/// `Keccak("pqtlsn-feeds/k/sk" ‖ secret ‖ i)` and the public seed, the first 20 bytes of
/// `Keccak("pqtlsn-feeds/k/pk-seed" ‖ secret ‖ i)`.
fn source_key(secret: &[u8; 32], i: u8) -> pqtlsn_sol_seat::jorts::JortsKey {
    use pqtlsn_wire::Keccak;
    let h = pqtlsn_crypto::keccak::Keccak256;
    let sk = h.hashv(&[b"pqtlsn-feeds/k/sk", secret, &[i]]);
    let pk: [u8; 20] = h.hashv(&[b"pqtlsn-feeds/k/pk-seed", secret, &[i]])[..20].try_into().expect("20");
    pqtlsn_sol_seat::jorts::JortsKey::generate(sk, pk, pqtlsn_feeds_read::k::KEY_HEIGHT)
}

impl Source {
    /// The source of the seed at `seed_file`; its 64 public keys are kept beside it
    /// (`<seed>.keys`, one hex key a line), so a signature regenerates only its own key.
    fn open(seed_file: &std::path::Path) -> Res<Self> {
        let secret = crate::keys::seed(seed_file)?;
        let cache = seed_file.with_extension("keys");
        let n = pqtlsn_feeds_read::k::KEYS;
        let cached: Option<Vec<[u8; 40]>> = std::fs::read_to_string(&cache)
            .ok()
            .and_then(|t| t.lines().map(pqtlsn_crypto::parse_hex_array::<40>).collect::<Option<Vec<_>>>())
            .filter(|k| k.len() == n);
        let keys = match cached {
            Some(k) => k,
            None => {
                let keys: Vec<[u8; 40]> = (0..n as u8).map(|i| source_key(&secret, i).public_key()).collect();
                let text: String = keys.iter().map(|k| format!("{}\n", hex(k))).collect();
                let tmp = cache.with_extension("keys.tmp");
                std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &cache)).map_err(|e| format!("{}: {e}", cache.display()))?;
                keys
            }
        };
        let arr: [[u8; 40]; 64] = keys.clone().try_into().map_err(|_| "64 keys")?;
        let (root, paths) = pqtlsn_feeds_read::k::tree(&pqtlsn_crypto::keccak::Keccak256, &arr);
        Ok(Self { secret, root, paths, keys, seed_file: seed_file.to_path_buf() })
    }

    /// The journal of this source: named by its root, beside the seed.
    fn journal_path(&self) -> PathBuf {
        self.seed_file.parent().unwrap_or_else(|| std::path::Path::new(".")).join(format!("source-{}.journal", hex(&self.root[..16])))
    }

    /// Sign `msg` with the next leaf, journaled (synced) before the signature leaves; the same
    /// message again gets the journaled signature (a post that did not land, retried).
    fn sign(&self, msg: &[u8; 32]) -> Res<Signature> {
        journaled(&self.journal_path(), &hex(&self.root), msg, pqtlsn_feeds_read::k::KEYS as u32, |next, key_index, leaf| {
            let key = source_key(&self.secret, key_index);
            if key.public_key() != self.keys[usize::from(key_index)] {
                return Err(format!("{} does not match the seed", self.seed_file.with_extension("keys").display()));
            }
            let salt: [u8; 20] = {
                use pqtlsn_wire::Keccak;
                pqtlsn_crypto::keccak::Keccak256.hashv(&[b"pqtlsn-feeds/k/salt", msg, &next.to_le_bytes()])[..20].try_into().expect("20")
            };
            key.sign(leaf, msg, &salt).and_then(|s| s.try_into().ok()).ok_or_else(|| "no signature under this leaf (grinding bound)".into())
        })
    }
}

/// Sign `msg` through the journal at `path` of the key tree named `root` (`keys` keys of
/// [`pqtlsn_feeds_read::k::KEY_LEAVES`] leaves): the same message again gets its journaled signature;
/// otherwise `sign(n, key index, leaf)` signs with the next leaf `n`, journaled (synced) before the
/// signature is returned. A journal line this cannot read is an error, never a fresh start.
fn journaled(
    path: &std::path::Path,
    root: &str,
    msg: &[u8; 32],
    keys: u32,
    sign: impl FnOnce(u32, u8, u32) -> Res<[u8; pqtlsn_feeds_read::k::SIG_LEN]>,
) -> Res<Signature> {
    use pqtlsn_sol_seat::release_key::LeafJournal;
    let leaves = pqtlsn_feeds_read::k::KEY_LEAVES as u32;
    let total = keys * leaves;
    let unreadable = |what: &str| format!("{}: an unreadable {what}", path.display());
    let (mut j, records) = LeafJournal::open(path, root).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut next = 0u32;
    let mut again = None;
    for r in &records {
        let [kind, n, digest, sig] = &r[..] else { return Err(unreadable("line")) };
        if kind != "sign" {
            return Err(unreadable("line"));
        }
        let n: u32 = n.parse().map_err(|_| unreadable("leaf"))?;
        next = next.max(n + 1);
        if *digest == hex(msg) {
            again = Some((n, pqtlsn_crypto::parse_hex_array(sig).ok_or_else(|| unreadable("signature"))?));
        }
    }
    if let Some((n, sig)) = again {
        return Ok(Signature { key_index: (n / leaves) as u8, leaf: n % leaves, left: total.saturating_sub(next), sig });
    }
    if next >= total {
        return Err("every leaf of this source's tree is used: make a new seed and publish its root".into());
    }
    let (key_index, leaf) = ((next / leaves) as u8, next % leaves);
    let sig = sign(next, key_index, leaf)?;
    j.append(&["sign", &next.to_string(), &hex(msg), &hex(&sig)]).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Signature { key_index, leaf, left: total - next - 1, sig })
}

fn signed_key(a: &SignedKey, out: &mut Out) -> Res<()> {
    if a.new {
        crate::keys::new_seed(&a.seed)?;
        out.note(format!("seed {} made (owner-only)", a.seed.display()));
    }
    let s = Source::open(&a.seed)?;
    let root = hex(&s.root);
    out.line(format!("root {root}"));
    out.line(format!("serve \"{root}\" as application/json at https://<host>/.well-known/pqtlsn-key"));
    out.set("root", root.clone());
    out.set("serve", format!("\"{root}\""));
    out.set("content_type", "application/json");
    Ok(())
}

fn print_latest(at: &Address, d: &[u8], out: &mut Out) {
    let value = String::from_utf8_lossy(&d[la::VALUE..la::VALUE + usize::from(d[la::VALUE_LEN]).min(128)]).into_owned();
    let date = u64_at(d, la::DATE);
    out.line(format!("Latest {} of topic {} by seat {}", b58(at), b58(&key_at(d, la::TOPIC)), b58(&key_at(d, la::SEAT))));
    out.line(format!(
        "  value {value}  date {}  readings {}",
        iso_date(date),
        u32::from_le_bytes(d[la::COUNT..la::COUNT + 4].try_into().expect("4"))
    ));
    out.line(format!("  server key spki-sha256 {}  keeper {}", hex(&d[la::SPKI..la::SPKI + 32]), b58(&key_at(d, la::KEEPER))));
    let appraisal = Appraisal::kept(&d[la::APPRAISAL..]);
    out.line(format!(
        "  prover {}{}",
        b58(&key_at(d, la::SUBMITTER)),
        appraisal.map_or_else(String::new, |a| format!(
            "  seat attested, image {} on platform {} (TCB status {}, evaluation {}), machine {}",
            hex(&a.image),
            hex(&a.platform),
            a.status,
            a.tcb_eval,
            hex(&a.ppid_hash)
        ))
    ));
    out.set("prover", b58(&key_at(d, la::SUBMITTER)));
    out.set("machine", appraisal.map(|a| hex(&a.ppid_hash)));
    out.set("image", appraisal.map(|a| hex(&a.image)));
    out.set("platform", appraisal.map(|a| hex(&a.platform)));
    out.set("kind", "latest");
    out.set("latest", b58(at));
    out.set("topic", b58(&key_at(d, la::TOPIC)));
    out.set("seat", b58(&key_at(d, la::SEAT)));
    out.set("value", value);
    out.set("date_unix", date);
    out.set("record_unix", u64_at(d, la::RECORD_UNIX));
    out.set("count", u32::from_le_bytes(d[la::COUNT..la::COUNT + 4].try_into().expect("4")));
    out.set("spki", hex(&d[la::SPKI..la::SPKI + 32]));
    out.set("keeper", b58(&key_at(d, la::KEEPER)));
}

fn print_topic(at: &Address, d: &[u8], out: &mut Out) {
    let t = Topic::from_account(d);
    let asked = t.as_ref().and_then(|t| crate::question::describe_template(&t.name, &t.template)).unwrap_or_else(|| "?".into());
    let query = t.as_ref().map_or_else(String::new, |t| crate::question::describe_query_bytes(&t.query));
    let u32_at = |o: usize| u32::from_le_bytes(d[o..o + 4].try_into().expect("4"));
    out.line(format!("topic {}", b58(at)));
    out.line(format!("  asks {asked}  {query}"));
    out.line(format!(
        "  Latests {}, references {}, readings at most {} s old when recorded",
        u32_at(tp::LATEST_COUNT),
        u32_at(tp::REF_COUNT),
        t.as_ref().map_or(0, |t| t.max_skew_s)
    ));
    out.set("kind", "topic");
    out.set("topic", b58(at));
    out.set("request", asked);
    out.set("query", query);
    out.set("latests", u32_at(tp::LATEST_COUNT));
    out.set("refs", u32_at(tp::REF_COUNT));
}

fn print_sponsorship(at: &Address, d: &[u8], balance: Option<u64>, out: &mut Out) {
    let slot_rows: Vec<sp::Slot> = (0..sp::n_slots(d)).filter_map(|i| sp::slot(d, i)).collect();
    let holder = |x: &sp::Slot| {
        if x.machine == [0; 32] && !x.pinned {
            "empty".to_string()
        } else if x.machine == x.seat || x.machine == [0; 32] {
            format!("seat {}", b58(&x.seat))
        } else {
            format!("seat {} on machine {}", b58(&x.seat), hex(&x.machine[..8]))
        }
    };
    let slots: Vec<Value> = slot_rows
        .iter()
        .map(|x| {
            json!({"pinned": x.pinned, "seat": (x.seat != [0; 32]).then(|| b58(&x.seat)), "machine": (x.machine != [0; 32]).then(|| hex(&x.machine)),
                "last_paid_unix": x.last_paid, "banked": x.banked, "paid_date_unix": x.paid_date})
        })
        .collect();
    out.line(format!("sponsorship {} of topic {} by {}", b58(at), b58(&key_at(d, sp::TOPIC)), b58(&key_at(d, sp::FUNDER))));
    out.line(format!(
        "  {} slots, each {} DREGG a second, at most {} a refresh{}",
        sp::n_slots(d),
        dregg(u64_at(d, sp::RATE)),
        dregg(u64_at(d, sp::CAP)),
        balance.map_or_else(String::new, |b| format!(", {} DREGG left", dregg(b)))
    ));
    for (i, x) in slot_rows.iter().enumerate() {
        let paid = if x.paid_date == 0 { String::new() } else { format!(", last paid a reading of {}", iso_date(x.paid_date)) };
        out.line(format!("  slot {i}{}  {}  banked {} DREGG{paid}", if x.pinned { " (pinned)" } else { "" }, holder(x), dregg(x.banked)));
    }
    if let Some(a) = sp::accept(d) {
        crate::cli::sentry::print_lists(&Lists::of(&a), out);
    }
    if u64_at(d, sp::PENDING_WITHDRAW_AT) != 0 {
        out.line(format!("  withdrawal of {} DREGG from {}", dregg(u64_at(d, sp::PENDING_WITHDRAW)), iso_date(u64_at(d, sp::PENDING_WITHDRAW_AT))));
    }
    out.set("kind", "sponsorship");
    out.set("sponsorship", b58(at));
    out.set("topic", b58(&key_at(d, sp::TOPIC)));
    out.set("funder", b58(&key_at(d, sp::FUNDER)));
    out.set("rate", u64_at(d, sp::RATE));
    out.set("cap", u64_at(d, sp::CAP));
    out.set("balance", balance);
    out.set("slots", slots);
    out.set("pending_terms_at", u64_at(d, sp::PENDING_TERMS_AT));
    out.set("pending_withdraw_at", u64_at(d, sp::PENDING_WITHDRAW_AT));
}

fn print_tally(at: &Address, d: &[u8], out: &mut Out) {
    let values: Vec<Value> = (0..usize::from(d[ta::N_VALUES]))
        .map(|v| {
            let o = ta::VALUES + v * ta::VALUE_LEN;
            json!({"value": String::from_utf8_lossy(&d[o + ta::V_VALUE..o + ta::V_VALUE + usize::from(d[o + ta::V_LEN])]), "seats": d[o + ta::V_SEATS].count_ones()})
        })
        .collect();
    let fin = ta::final_value(d).map(|(_, v)| String::from_utf8_lossy(v).into_owned());
    let st = tally_state(d[ta::STATE]);
    out.line(format!("tally {} {st} of topic {}", b58(at), b58(&key_at(d, ta::TOPIC))));
    // The machines counted: a seat's address, or an attested seat's platform (PPID hash).
    let counted: Vec<String> = ta::counted(d).chunks_exact(32).map(|s| b58(&<Address>::try_from(s).expect("32"))).collect();
    out.line(format!("  {} to propose, {} to settle, of at most {} machines; {} attested", d[ta::K], d[ta::Q], d[ta::SLOTS], counted.len()));
    if let Some(a) = ta::accept(d) {
        crate::cli::sentry::print_lists(&Lists::of(&a), out);
    }
    out.set("counted", counted);
    for v in &values {
        out.line(format!("  value {} from {} seat(s)", v["value"].as_str().unwrap_or_default(), v["seats"]));
    }
    if let Some(f) = &fin {
        out.line(format!("  final {f}"));
    }
    out.set("kind", "tally");
    out.set("tally", b58(at));
    out.set("state", st);
    out.set("values", values);
    out.set("final", fin);
}

/// Print the account at `address` if it is one of the feeds program's (by its magic); false if not.
pub fn describe(_ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    let magic = data.get(..8).unwrap_or_default();
    if magic == tp::MAGIC {
        print_topic(address, data, out);
    } else if magic == la::MAGIC && data.len() == la::LEN {
        print_latest(address, data, out);
    } else if magic == sp::MAGIC {
        print_sponsorship(address, data, None, out);
    } else if magic == ta::MAGIC {
        print_tally(address, data, out);
    } else if magic == sg::MAGIC {
        out.line(format!("signed value {} of key topic {}", b58(address), b58(&key_at(data, sg::KEY_TOPIC))));
        out.set("kind", "signed");
        out.set("signed", b58(address));
        out.set("key_topic", b58(&key_at(data, sg::KEY_TOPIC)));
    } else {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    /// The source's journal: a message signed again gets its signature without a leaf; a new one
    /// takes the next leaf; another process cannot hold the journal; an unreadable line is an
    /// error, not leaf 0 again (the old counter file's failure).
    #[test]
    fn a_source_signs_each_leaf_once_through_its_journal() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-feeds-journal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("source.journal");
        let _ = std::fs::remove_file(&path);
        let fake = |n: u32| [u8::try_from(n % 251).unwrap(); pqtlsn_feeds_read::k::SIG_LEN];
        let mut leaves_used = Vec::new();
        let mut sign = |m: u8| {
            super::journaled(&path, "aa", &[m; 32], 2, |n, _, _| {
                leaves_used.push(n);
                Ok(fake(n))
            })
            .unwrap()
        };
        let (a, b, a2) = (sign(1), sign(2), sign(1));
        assert_eq!((a.leaf, b.leaf, a2.leaf), (0, 1, 0));
        assert_eq!(a2.sig, a.sig);
        assert_eq!(leaves_used, [0, 1], "the same message again spends no leaf");
        let held = pqtlsn_sol_seat::release_key::LeafJournal::open(&path, "aa").unwrap();
        assert!(super::journaled(&path, "aa", &[3; 32], 2, |n, _, _| Ok(fake(n))).is_err(), "a journal held by another");
        drop(held);
        assert!(super::journaled(&path, "bb", &[3; 32], 2, |n, _, _| Ok(fake(n))).is_err(), "another key's journal");
        std::fs::write(&path, "key aa\nsign 0 zz\n").unwrap();
        assert!(super::journaled(&path, "aa", &[3; 32], 2, |n, _, _| Ok(fake(n))).is_err(), "an unreadable line");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The keeper asks only seats a sponsorship would pay: a machine holding a slot is paid it, a
    /// newcomer may take over a slot paid before now, and when every slot was paid a reading of
    /// this second by another machine nobody but those machines is asked (unless a tally wants it).
    #[test]
    fn the_keeper_asks_seats_it_can_be_paid_for() {
        use pqtlsn_feeds_read::layout::sponsorship as sp;
        use pqtlsn_sol_wire::accept::Appraisal;
        // Two slots by image 7 on platform 8, at rate 1, cap 1,000, both paid a reading of `now` by
        // the machines 0xa1 and 0xa2.
        let now = 10_000i64;
        let lists = pqtlsn_sol_wire::accept::Accept { images: &[7; 32], platforms: &[8; 32], ..Default::default() };
        let mut d = vec![0u8; sp::len(2, lists.encoded_len())];
        d[..8].copy_from_slice(&sp::MAGIC);
        d[sp::N_SLOTS] = 2;
        d[sp::RATE..sp::RATE + 8].copy_from_slice(&1u64.to_le_bytes());
        d[sp::CAP..sp::CAP + 8].copy_from_slice(&1_000u64.to_le_bytes());
        let paid = |d: &mut [u8], i: usize, machine: [u8; 32], date: i64| {
            let at = sp::slot_at(i);
            d[at + sp::S_MACHINE..at + sp::S_MACHINE + 32].copy_from_slice(&machine);
            d[at + sp::S_LAST_PAID..at + sp::S_LAST_PAID + 8].copy_from_slice(&date.to_le_bytes());
            d[at + sp::S_PAID_DATE..at + sp::S_PAID_DATE + 8].copy_from_slice(&(date as u64).to_le_bytes());
        };
        paid(&mut d, 0, [0xa1; 32], now);
        paid(&mut d, 1, [0xa2; 32], now);
        lists.write(&mut d[sp::slot_at(2)..]).unwrap();
        let on = |machine: u8| Some(Appraisal { image: [7; 32], platform: [8; 32], ppid_hash: [machine; 32], ..Appraisal::default() });
        // Seat 1 on a new machine, seat 2 an identity of the holder 0xa1, seat 3 not attested.
        let seats = [[1; 32], [2; 32], [3; 32]];
        let appraisals = [on(0xb1), on(0xa1), None];
        assert!(super::payable_first(&[d.clone()], &seats, &appraisals, now, false).is_empty(), "both slots paid this second's readings");
        assert_eq!(super::payable_first(&[d.clone()], &seats, &appraisals, now, true), seats, "a tally asks anyway");
        // A second later: the holder's identity refreshes its slot, the newcomer may take over.
        assert_eq!(super::payable_first(&[d.clone()], &seats, &appraisals, now + 1, false), [[1; 32], [2; 32]]);
        // A second sponsorship where the newcomer's platform holds slot 1, paid a reading of this
        // very second, pays only the holder's identity: it is asked first, paid by both.
        let mut e = d.clone();
        paid(&mut e, 1, [0xb1; 32], now + 1);
        paid(&mut e, 0, [0xa1; 32], now - 5);
        assert_eq!(super::payable_first(&[d, e], &seats, &appraisals, now + 1, false), [[2; 32], [1; 32]], "paid by both, then by one");
    }

    /// A keeper stands down only for slots a request in flight surely takes first: a flight whose
    /// one seat (or whose seats all) would take the slot this keeper would be paid from covers it; a
    /// flight that could land in either of two slots covers neither; a slot of the keeper's own
    /// machine that no flight takes still pays it.
    #[test]
    fn a_keeper_stands_down_only_for_slots_a_flight_surely_takes() {
        use pqtlsn_feeds_read::layout::sponsorship as sp;
        use pqtlsn_sol_wire::accept::Appraisal;
        let now = 10_000i64;
        let lists = pqtlsn_sol_wire::accept::Accept { images: &[7; 32], platforms: &[8; 32], ..Default::default() };
        let sponsorship = |n: usize| {
            let mut d = vec![0u8; sp::len(n, lists.encoded_len())];
            d[..8].copy_from_slice(&sp::MAGIC);
            d[sp::N_SLOTS] = n as u8;
            d[sp::RATE..sp::RATE + 8].copy_from_slice(&1u64.to_le_bytes());
            d[sp::CAP..sp::CAP + 8].copy_from_slice(&1_000u64.to_le_bytes());
            for i in 0..n {
                let at = sp::slot_at(i);
                d[at + sp::S_LAST_PAID..at + sp::S_LAST_PAID + 8].copy_from_slice(&(now - 600).to_le_bytes());
            }
            lists.write(&mut d[sp::slot_at(n)..]).unwrap();
            d
        };
        let on = |machine: u8| Some(Appraisal { image: [7; 32], platform: [8; 32], ppid_hash: [machine; 32], ..Appraisal::default() });
        let seat = |n: u8, machine: u8| ([n; 32], on(machine));
        let mine = [seat(1, 0xa1)];

        // One empty slot: another machine's request in flight takes it first.
        let one = sponsorship(1);
        assert!(super::pays_uncovered(std::slice::from_ref(&one), &[], &mine, now), "nothing in flight");
        assert!(!super::pays_uncovered(std::slice::from_ref(&one), &[vec![seat(2, 0xb2)]], &mine, now), "the one slot is taken first");
        // A flight of another identity of the keeper's own machine takes the same slot.
        assert!(!super::pays_uncovered(std::slice::from_ref(&one), &[vec![seat(3, 0xa1)]], &mine, now));

        // Two slots: a flight takes the ripest, the keeper's reading would take the other.
        let two = sponsorship(2);
        assert!(super::pays_uncovered(std::slice::from_ref(&two), &[vec![seat(2, 0xb2)]], &mine, now));
        // Two flights take both.
        assert!(!super::pays_uncovered(std::slice::from_ref(&two), &[vec![seat(2, 0xb2)], vec![seat(4, 0xb4)]], &mine, now));
        // The keeper's machine holds slot 1, refreshed long ago: a flight of another machine that
        // holds slot 0 takes slot 0, and slot 1 still pays the keeper.
        let mut held = two.clone();
        for (i, m) in [(0usize, 0xb2u8), (1, 0xa1)] {
            let at = sp::slot_at(i);
            held[at + sp::S_MACHINE..at + sp::S_MACHINE + 32].copy_from_slice(&[m; 32]);
            held[at + sp::S_PAID_DATE..at + sp::S_PAID_DATE + 8].copy_from_slice(&((now - 600) as u64).to_le_bytes());
        }
        assert!(super::pays_uncovered(std::slice::from_ref(&held), &[vec![seat(2, 0xb2)], vec![seat(4, 0xb2)]], &mine, now));
        assert!(
            !super::pays_uncovered(std::slice::from_ref(&held), &[vec![seat(5, 0xa1)]], &mine, now),
            "an identity of its machine refreshes its slot"
        );
        // A flight listing a seat of each holder could land in either slot: it takes neither.
        assert!(super::pays_uncovered(std::slice::from_ref(&held), &[vec![seat(2, 0xb2), seat(5, 0xa1)]], &mine, now));
        // A seat no list accepts takes nothing.
        assert!(super::pays_uncovered(std::slice::from_ref(&one), &[vec![([9; 32], None)]], &mine, now));
        // Of two sponsorships, one with a slot left is enough.
        assert!(super::pays_uncovered(&[one.clone(), two.clone()], &[vec![seat(2, 0xb2)]], &mine, now));
    }

    #[test]
    fn a_median_prints_as_a_decimal() {
        assert_eq!(super::decimal(123_456, 2), "1234.56");
        assert_eq!(super::decimal(-5, 3), "-0.005");
        assert_eq!(super::decimal(7, 0), "7");
    }
}
