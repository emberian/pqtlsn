//! `pqtlsn-sol consumer`: the example consumer program (`sol/consumer`): a program that asks
//! sol-pqtlsn for a price by CPI under terms its upgrade authority fixed once, and takes the answer
//! of a seat it trusts (`use`) or of any seat attested under its policy (`use-attested`).

use crate::consumer::ConsumerIx;
use crate::ctx::{App, Ctx, Global};
use crate::out::{b58, dregg, iso_date, parse_dregg, Out};
use crate::profile::Res;
use crate::question::{QueryArgs, RequestArgs};
use crate::{r, w, ws, SYSTEM, TOKEN_2022};
use pqtlsn_crypto::hex;
use pqtlsn_sol_consumer::attested_policy as P;
use pqtlsn_sol_consumer::layout as L;
use pqtlsn_sol_seat::soltx::{Address, Instruction};
use pqtlsn_sol_wire::account::request as rq;

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Fix the consumer's terms, as its program's upgrade authority (your keypair): the question,
    /// the fees, the seat it trusts; you become its admin.
    Init(InitArgs),
    /// As its admin: the consumer asks its question by CPI (request `(consumer, NONCE)`), paying
    /// the fees from its own DREGG account.
    Ask(AskArgs),
    /// Anyone: the consumer takes the answer of request `(consumer, NONCE)` from the seat it trusts.
    /// As its admin, in the same transaction the request is settled (if it is not yet), its
    /// response buffer closed and the request closed by CPI (`--keep` leaves it open).
    Use(UseArgs),
    /// As its admin: close the settled request `(consumer, NONCE)` by CPI.
    Close(NonceArg),
    /// As its admin: close the consumer and its attested policy, their rent to you.
    CloseConsumer,
    /// As the upgrade authority, after `init --any-seat`: the policy under which an attested seat's
    /// answer is taken (Intel TDX).
    InitAttested(Policy),
    /// As the upgrade authority: replace the whole attested policy (every option given again).
    /// `pqtlsn-sol measurements follow` replaces only its images and platforms, from the published
    /// releases.
    SetAttested(Policy),
    /// The attested policy as the account holds it.
    ShowAttested,
    /// Anyone: the consumer takes the answer of request `(consumer, NONCE)` if its seat is
    /// attested under the policy (as its admin, then settled and closed in the same transaction,
    /// as `use`).
    UseAttested(UseArgs),
}

#[derive(clap::Args)]
pub struct InitArgs {
    /// The URL whose response answers the question (`https://`).
    pub url: String,
    #[command(flatten)]
    pub request: RequestArgs,
    #[command(flatten)]
    pub query: QueryArgs,
    /// The seat it trusts (name or address).
    #[arg(long, required_unless_present = "any_seat", conflicts_with = "any_seat")]
    pub seat: Option<String>,
    /// Any seat (an answer is then taken only through `use-attested`).
    #[arg(long)]
    pub any_seat: bool,
    /// The server key's SHA-256 of its SubjectPublicKeyInfo (hex). Default: the key it presents now.
    #[arg(long)]
    pub spki: Option<String>,
    /// The prover fee of each request, DREGG (default the stock prover floor for its template and
    /// check: 69, under the check 110 (88 declaring AES-128-GCM), plus 4.2 a started KiB of template).
    #[arg(long, value_parser = parse_dregg)]
    pub prover_fee: Option<u64>,
    /// The seat fee of each request, DREGG (default the trusted seat's floor for its template and
    /// check: its profile entry's, else the stock 67, under the check 108 (86 declaring
    /// AES-128-GCM), plus 4.2 a started KiB).
    #[arg(long, value_parser = parse_dregg)]
    pub seat_fee: Option<u64>,
    /// Slots from a request's creation to its deadline (default: three attempts, as every
    /// request's, for its response limit: a request whose seat does not release reopens and is
    /// answered through another).
    #[arg(long)]
    pub deadline_slots: Option<u64>,
    /// The response limit every request declares, `RECORDS:BYTES` (default: what the probe of the
    /// server saw, its records and two more, its bytes and half again). A larger limit is priced
    /// by the fee defaults.
    #[arg(long, value_parser = super::request::parse_limit)]
    pub response_limit: Option<crate::answer::Limits>,
    /// An answer's `Date` at most this many seconds old when used.
    #[arg(long, default_value_t = 600)]
    pub max_age_s: u32,
}

#[derive(clap::Args)]
pub struct AskArgs {
    /// The request's nonce under the consumer.
    #[arg(long)]
    pub nonce: u64,
    /// The seat to ask (a consumer of `--any-seat` needs one; else its own).
    #[arg(long)]
    pub seat: Option<String>,
}

#[derive(clap::Args)]
pub struct NonceArg {
    /// The request's nonce under the consumer.
    #[arg(long)]
    pub nonce: u64,
}

#[derive(clap::Args)]
pub struct UseArgs {
    /// The request's nonce under the consumer.
    #[arg(long)]
    pub nonce: u64,
    /// As the admin: take the answer only, leaving the request to `close`.
    #[arg(long)]
    pub keep: bool,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub enum Root {
    /// Intel's SGX/TDX root.
    Intel,
    /// The test PKI's root (local tests only).
    Test,
}

/// The attested policy (`sol/consumer/src/attested.rs`, `AttestWant`). It has no age: an answer is
/// judged by what its seat was when it released.
#[derive(clap::Args)]
pub struct Policy {
    #[arg(long, value_enum)]
    pub root: Root,
    /// An accepted image (hex, 32 bytes, `seat/image/RELEASES.json`'s `images[].image`; repeat, 1
    /// to 4).
    #[arg(long = "image", required = true)]
    pub images: Vec<String>,
    /// A platform an image is accepted on (hex, 32 bytes, `RELEASES.json`'s
    /// `platforms[].platform`: a firmware build on a machine type; repeat, 1 to 4).
    #[arg(long = "platform", required = true)]
    pub platforms: Vec<String>,
    /// The oldest TCB date accepted (YYYY-MM-DD or Unix seconds).
    #[arg(long, value_parser = crate::cli::parse_date, default_value = "0")]
    pub min_tcb_date: i64,
    /// Require Intel's UpToDate (otherwise SWHardeningNeeded passes too).
    #[arg(long)]
    pub up_to_date_only: bool,
    /// The lowest tcbEvaluationDataNumber accepted (0: any).
    #[arg(long, default_value_t = 0)]
    pub min_tcb_eval: u32,
    /// An advisory refused on the platform's TCB levels (`1312` for INTEL-SA-01312; repeat).
    #[arg(long = "refuse-advisory")]
    pub refuse_advisories: Vec<u16>,
    /// A platform family accepted (FMSPC, hex 6 bytes; repeat, at most 2).
    #[arg(long = "fmspc")]
    pub fmspcs: Vec<String>,
    /// A machine accepted (SHA-256 of its PPID, hex; repeat, at most 2).
    #[arg(long = "ppid-hash")]
    pub ppid_hashes: Vec<String>,
    /// An owner accepted (MROWNER, hex 48 bytes; repeat, at most 2).
    #[arg(long = "mrowner")]
    pub mrowners: Vec<String>,
    /// Seats attested by ECDSA P-256 and registered after this Unix time are refused.
    #[arg(long)]
    pub classical_until: Option<i64>,
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let k = Consumer::new(&ctx)?;
    match c {
        Cmd::Init(a) => k.init(&a, out),
        Cmd::Ask(a) => k.ask(&a, out),
        Cmd::Use(a) => k.use_(&a, false, out),
        Cmd::Close(a) => k.close(a.nonce, out),
        Cmd::CloseConsumer => k.close_consumer(out),
        Cmd::InitAttested(p) => k.policy(&p, false, out),
        Cmd::SetAttested(p) => k.policy(&p, true, out),
        Cmd::ShowAttested => k.show_policy(out),
        Cmd::UseAttested(a) => k.use_(&a, true, out),
    }
}

struct Consumer<'a> {
    ctx: &'a Ctx,
    program: Address,
    /// The consumer account `["consumer"]`.
    account: Address,
    ix: crate::Ix,
}

impl<'a> Consumer<'a> {
    fn new(ctx: &'a Ctx) -> Res<Self> {
        let program = ctx.program(App::Consumer)?;
        Ok(Self { ctx, program, account: crate::pda(&[L::SEED], &program), ix: ctx.ix()? })
    }

    fn send(&self, what: &str, ixs: &[Instruction], out: &mut Out) -> Res<()> {
        let kp = self.ctx.keypair()?;
        let l = self.ctx.chain.send(what, ixs, &[&kp])?;
        out.note(l.line());
        out.push("transactions", l.json());
        Ok(())
    }

    fn data(&self) -> Res<Vec<u8>> {
        let d = self.ctx.chain.owned("consumer", &self.account, &self.program)?;
        if d.len() != L::LEN || d[..8] != L::MAGIC {
            return Err(format!("{} is an account of the consumer program, not its consumer", b58(&self.account)));
        }
        Ok(d)
    }

    fn init(&self, a: &InitArgs, out: &mut Out) -> Res<()> {
        let me = self.ctx.keypair()?.address();
        let name = crate::question::host_of(&a.url)?;
        let tpl = a.request.template(&a.url)?;
        let seat = match &a.seat {
            Some(s) => self.ctx.seat(s)?.0,
            None => [0; 32],
        };
        // Its requests are pool requests: checked, as the server's answer to this request ends
        // (`tags+close` after close_notify, `tags` otherwise), probed once here and pinned with
        // the key it presents.
        let mut request = pqtlsn_cli::notarize::Request::get(&a.url)?;
        request.headers.clone_from(&a.request.headers);
        request.data = a.request.body()?;
        // Its requests are checked pool requests: the suite they declare is the first of
        // `chain_suites(true)` the server completes.
        let probe = crate::answer::probe(std::slice::from_ref(&request), &crate::answer::server_roots(self.ctx)?, true)?;
        out.note(format!(
            "{name} ended its answer {}: the consumer's requests are checked {}",
            if probe.close_notify { "with close_notify" } else { "without close_notify" },
            probe.check().name()
        ));
        let spki = match &a.spki {
            Some(h) => pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--spki {h}: 32 bytes of hex"))?,
            None => {
                out.note(format!("pinning the key {name} presents now: spki-sha256 {}", hex(&probe.spki)));
                probe.spki
            }
        };
        // The response limit every request declares, and the fees its requests carry: by default
        // what a stock prover and its seat take for this template under this check and this limit.
        let limits = a.response_limit.unwrap_or_else(|| probe.limits());
        out.note(format!(
            "its requests' response limit: {} records, {} B{}",
            limits.records,
            limits.bytes,
            if a.response_limit.is_some() { " as given" } else { " from the probe" }
        ));
        let asked = pqtlsn_sol_wire::fees::Asked {
            template_len: tpl.len(),
            checked: (probe.check() as u8) & rq::CHECK_TAGS != 0,
            requests: 1,
            max_records: limits.records,
            max_bytes: limits.bytes,
            suite: probe.suite as u8,
        };
        let floors = [crate::answer::seat_entry(self.ctx, &seat).map_or(pqtlsn_sol_wire::fees::Floors::SEAT, |(_, e)| e.floors())];
        let (seat_floor, prover_floor) = crate::answer::default_fees(&floors, true, asked);
        let prover_floor = prover_floor.expect("a pool request's");
        let (prover_fee, seat_fee) = (a.prover_fee.unwrap_or(prover_floor.total), a.seat_fee.unwrap_or(seat_floor.total));
        out.note(format!(
            "fees for its {} B template, checked: {}; {}",
            tpl.len(),
            crate::answer::offer_line("seat", seat_fee, a.seat_fee.is_some(), &seat_floor),
            crate::answer::offer_line("prover", prover_fee, a.prover_fee.is_some(), &prover_floor),
        ));
        let mut d = vec![0u8];
        d.extend(a.max_age_s.to_le_bytes());
        d.extend(me);
        for v in [prover_fee, seat_fee, a.deadline_slots.unwrap_or_else(|| crate::answer::deadline_slots(1, limits.bytes))] {
            d.extend(v.to_le_bytes());
        }
        d.push(probe.check() as u8);
        d.push(probe.suite as u8);
        d.extend(limits.records.to_le_bytes());
        d.extend(limits.bytes.to_le_bytes());
        d.extend(seat);
        d.extend(spki);
        d.push(u8::try_from(name.len()).map_err(|_| "the URL's host: at most 255 bytes")?);
        d.extend(name.as_bytes());
        d.extend(
            u16::try_from(tpl.len())
                .ok()
                .filter(|&n| usize::from(n) <= L::MAX_TEMPLATE)
                .ok_or(format!("the request's template is {} B, over {}", tpl.len(), L::MAX_TEMPLATE))?
                .to_le_bytes(),
        );
        d.extend(&tpl);
        d.extend(
            u16::try_from(a.url.len())
                .ok()
                .filter(|&n| usize::from(n) <= L::MAX_URL)
                .ok_or(format!("the URL is over {} B", L::MAX_URL))?
                .to_le_bytes(),
        );
        d.extend(a.url.as_bytes());
        d.extend(a.query.query()?.encode());
        let accounts = vec![ws(me), w(self.account), r(SYSTEM), r(crate::program_data(&self.program))];
        self.send("consumer_init", &[Instruction { program: self.program, accounts, data: d }], out)?;
        self.print(out)
    }

    fn ask(&self, a: &AskArgs, out: &mut Out) -> Res<()> {
        let d = self.data()?;
        let own: Address = d[L::SEAT..L::SEAT + 32].try_into().expect("32");
        let seat = match (&a.seat, own == [0; 32]) {
            (Some(s), _) => self.ctx.seat(s)?.0,
            (None, false) => own,
            (None, true) => return Err("the consumer takes any seat: name the one to ask with --seat".into()),
        };
        let me = self.ctx.keypair()?.address();
        let (req, bumps) = self.ix.pdas.request_bumps(&self.account, a.nonce);
        let token = self.ctx.token_from(&self.account)?;
        let fee = |at: usize| u64::from_le_bytes(d[at..at + 8].try_into().expect("8"));
        let (prover_fee, seat_fee) = (fee(L::PROVER_FEE), fee(L::SEAT_FEE));
        // What `CreateRequest` escrows: both fees and the builders' share of each.
        let total = rq::escrow_total(prover_fee, seat_fee).ok_or("the consumer's fees overflow: the program refuses the request")?;
        let cost = crate::request_cost(prover_fee, seat_fee).ok_or("the consumer's fees overflow")?;
        let mut ixs = Vec::new();
        if self.ctx.chain.account(&self.ix.builder_token())?.is_none() {
            ixs.push(self.ix.create_builder_token(me));
        }
        let accounts = vec![
            ws(me),
            r(self.account),
            w(req),
            w(self.ix.pdas.escrow(&req)),
            r(seat),
            w(token),
            r(self.ix.mint),
            r(TOKEN_2022),
            r(SYSTEM),
            r(self.ctx.base()),
            r(self.ix.builder_token()),
            // The request's template buffer, which `Ask` makes (the admin funds it) and writes
            // before its `CreateRequest`.
            w(self.ix.pdas.template(&self.account, &req)),
        ];
        ixs.push(Instruction {
            program: self.program,
            accounts,
            data: [&[1u8][..], &a.nonce.to_le_bytes(), &[bumps.request, bumps.escrow]].concat(),
        });
        out.note(cost);
        self.ctx.confirm(&format!("The consumer escrows {} DREGG from its account {} for request {}?", dregg(total), b58(&token), b58(&req)))?;
        self.send("consumer_ask", &ixs, out)?;
        out.line(format!("request {} of consumer {} nonce {}", b58(&req), b58(&self.account), a.nonce));
        out.set("request", b58(&req));
        Ok(())
    }

    const fn cix(&self) -> ConsumerIx {
        ConsumerIx { program: self.program, ix: self.ix }
    }

    /// `Use` (with `attested`, `UseAttested`: the appraisal `Commit` copied into the request). From the
    /// admin, unless `--keep`, the request is settled and closed in the same transaction
    /// ([`ConsumerIx::use_and_close`]): its rent back at once.
    fn use_(&self, a: &UseArgs, attested: bool, out: &mut Out) -> Res<()> {
        let c = self.cix();
        let me = self.ctx.keypair()?.address();
        let req = c.request(a.nonce);
        let d = crate::finish::request(self.ctx, &req)?;
        let what = if attested { "consumer_use_attested" } else { "consumer_use" };
        let admin = self.data()?[L::ADMIN..L::ADMIN + 32] == me;
        if !admin || a.keep {
            self.send(what, &[if attested { c.use_attested(a.nonce) } else { c.use_answer(a.nonce) }], out)?;
            return self.print(out);
        }
        let (settle, token) = crate::finish::settle_ixs(self.ctx, &me, &req, &d, out)?;
        let settled = d[rq::SETTLED] != 0;
        let ixs = c.use_and_close(me, a.nonce, attested, &d, settle, token).ok_or("not a request")?;
        self.send(&format!("{what}+{}close", if settled { "" } else { "settle+" }), &ixs, out)?;
        out.line(format!("request {} used and closed", b58(&req)));
        self.print(out)
    }

    fn close(&self, nonce: u64, out: &mut Out) -> Res<()> {
        let c = self.cix();
        let me = self.ctx.keypair()?.address();
        let req = c.request(nonce);
        let d = crate::finish::request(self.ctx, &req)?;
        if d[rq::SETTLED] == 0 {
            return Err(format!(
                "request {} is {} and not settled: settle it first (`pqtlsn-sol request settle`)",
                b58(&req),
                rq::state_name(d[rq::STATE])
            ));
        }
        let payer: Address = d[rq::PAYER..rq::PAYER + 32].try_into().expect("32");
        let token = self.ctx.token_from(&self.account)?;
        // `CloseRequest` refuses while the response buffer is open: close it first, its rent to
        // the prover that made it (anyone may, once the request settled).
        let mut ixs: Vec<Instruction> = self.ix.close_open_buffer(req, &d).ok_or("not a request")?.into_iter().collect();
        ixs.push(c.close(me, req, token, payer));
        self.send("consumer_close", &ixs, out)?;
        out.line(format!("request {} closed", b58(&req)));
        Ok(())
    }

    /// The admin closes the consumer and its attested policy: their rent back.
    fn close_consumer(&self, out: &mut Out) -> Res<()> {
        let c = self.cix();
        let me = self.ctx.keypair()?.address();
        let d = self.data()?;
        if d[L::ADMIN..L::ADMIN + 32] != me {
            return Err(format!("you ({}) are not the consumer's admin ({})", b58(&me), b58(&d[L::ADMIN..L::ADMIN + 32].try_into().expect("32"))));
        }
        self.ctx.confirm(&format!("Close the consumer {} and its attested policy (a new `init` is needed to ask again)?", b58(&self.account)))?;
        self.send("consumer_close_consumer", &[c.close_consumer(me)], out)?;
        out.line(format!("consumer {} closed", b58(&self.account)));
        out.set("consumer", b58(&self.account));
        out.set("state", "CLOSED");
        Ok(())
    }

    fn policy(&self, p: &Policy, set: bool, out: &mut Out) -> Res<()> {
        use pqtlsn_sol_consumer::attested::AttestWant;
        fn hexes<const N: usize>(what: &str, v: &[String]) -> Res<Vec<[u8; N]>> {
            v.iter().map(|m| pqtlsn_crypto::parse_hex_array::<N>(m.trim()).ok_or(format!("--{what} {m}: {N} bytes of hex"))).collect()
        }
        let me = self.ctx.keypair()?.address();
        let policy = crate::pda(&[P::SEED], &self.program);
        let images: Vec<[u8; 32]> = hexes("image", &p.images)?;
        let platforms: Vec<[u8; 32]> = hexes("platform", &p.platforms)?;
        let fmspcs: Vec<[u8; 6]> = hexes("fmspc", &p.fmspcs)?;
        let ppids: Vec<[u8; 32]> = hexes("ppid-hash", &p.ppid_hashes)?;
        let mrowners: Vec<[u8; 48]> = hexes("mrowner", &p.mrowners)?;
        let want = AttestWant {
            root: match p.root {
                Root::Intel => pqtlsn_sol_wire::attest::INTEL_ROOT,
                Root::Test => pqtlsn_sol_wire::attest::TEST_ROOT,
            },
            images: &images,
            platforms: &platforms,
            min_tcb_date: p.min_tcb_date,
            up_to_date_only: p.up_to_date_only,
            min_tcb_eval: p.min_tcb_eval,
            refused_advisories: &p.refuse_advisories,
            fmspcs: &fmspcs,
            ppid_hashes: &ppids,
            mrowners: &mrowners,
            classical_until: p.classical_until.unwrap_or(i64::MAX),
        };
        let ix = self.cix().attested_policy(me, &want, set).ok_or(format!(
            "the policy holds 1 to {} images and 1 to {} platforms, at most {} advisories and at most {} each of FMSPCs, PPID hashes and MROWNERs",
            P::MAX_IMAGES,
            P::MAX_PLATFORMS,
            P::MAX_ADVISORIES,
            P::MAX_PINS
        ))?;
        self.send(if set { "consumer_set_attested" } else { "consumer_init_attested" }, &[ix], out)?;
        out.line(format!("attested policy {} ({} image(s) on {} platform(s))", b58(&policy), images.len(), platforms.len()));
        out.set("policy", b58(&policy));
        Ok(())
    }

    fn show_policy(&self, out: &mut Out) -> Res<()> {
        let at = self.cix().policy();
        let d = self.ctx.chain.owned("attested policy", &at, &self.program)?;
        if !describe_policy(&at, &d, out) {
            return Err(format!("{} is an account of the consumer program, not its attested policy", b58(&at)));
        }
        Ok(())
    }

    fn print(&self, out: &mut Out) -> Res<()> {
        print_consumer(&self.account, &self.data()?, out);
        Ok(())
    }
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().expect("8"))
}

fn print_consumer(at: &Address, d: &[u8], out: &mut Out) {
    let name = String::from_utf8_lossy(&d[L::NAME..L::NAME + usize::from(d[L::NAME_LEN])]).into_owned();
    let url_len = usize::from(u16::from_le_bytes([d[L::URL_LEN], d[L::URL_LEN + 1]]));
    let url = String::from_utf8_lossy(&d[L::URL..L::URL + url_len.min(L::MAX_URL)]).into_owned();
    let query = crate::question::describe_query_bytes(&d[L::QUERY..L::QUERY + L::QUERY_LEN]);
    let seat: Address = d[L::SEAT..L::SEAT + 32].try_into().expect("32");
    let (price, date, slot) = (u64_at(d, L::PRICE_MICRO), u64_at(d, L::PRICE_DATE), u64_at(d, L::PRICE_SLOT));
    out.line(format!("consumer {} of {name}, admin {}", b58(at), b58(&d[L::ADMIN..L::ADMIN + 32].try_into().expect("32"))));
    out.line(format!("  asks {url}  {query}"));
    let check = pqtlsn_sol_wire::policy::Check::from_byte(d[L::CHECK]).map_or("?", pqtlsn_sol_wire::policy::Check::name);
    let records = u16::from_le_bytes([d[L::MAX_RESPONSE_RECORDS], d[L::MAX_RESPONSE_RECORDS + 1]]);
    let bytes = u32::from_le_bytes(d[L::MAX_RESPONSE_BYTES..L::MAX_RESPONSE_BYTES + 4].try_into().expect("4"));
    out.line(format!(
        "  fees prover {} DREGG, seat {} DREGG; seat {}; check {check}; response limit {records} records, {bytes} B",
        dregg(u64_at(d, L::PROVER_FEE)),
        dregg(u64_at(d, L::SEAT_FEE)),
        if seat == [0; 32] { "any (attested)".to_string() } else { b58(&seat) }
    ));
    if slot != 0 {
        out.line(format!("  price {price} micro, dated {}, slot {slot}", iso_date(date)));
    }
    out.set("kind", "consumer");
    out.set("consumer", b58(at));
    out.set("server", name);
    out.set("url", url);
    out.set("query", query);
    out.set("seat", if seat == [0; 32] { None } else { Some(b58(&seat)) });
    out.set("check", check);
    out.set("prover_fee", u64_at(d, L::PROVER_FEE));
    out.set("seat_fee", u64_at(d, L::SEAT_FEE));
    out.set("price_micro", price);
    out.set("price_date", date);
    out.set("price_slot", slot);
}

/// Print the attested policy at `at` (its bytes `d`); false if it is not one.
fn describe_policy(at: &Address, d: &[u8], out: &mut Out) -> bool {
    let Some(p) = P::Policy::read(d) else { return false };
    let w = p.want();
    let hexes = |l: &[[u8; 32]]| l.iter().map(|x| hex(x)).collect::<Vec<_>>();
    let root = match w.root {
        r if r == pqtlsn_sol_wire::attest::INTEL_ROOT => "intel",
        r if r == pqtlsn_sol_wire::attest::TEST_ROOT => "test",
        _ => "other",
    };
    out.line(format!("attested policy {} (root {root})", b58(at)));
    out.line(format!("  images: {}", hexes(w.images).join(" ")));
    out.line(format!("  platforms: {}", hexes(w.platforms).join(" ")));
    out.line(format!(
        "  TCB {}, date >= {}, evaluation >= {}; classical attestation until {}",
        if w.up_to_date_only { "UpToDate" } else { "UpToDate or SWHardeningNeeded" },
        iso_date(w.min_tcb_date.max(0) as u64),
        w.min_tcb_eval,
        if w.classical_until == i64::MAX { "always".to_string() } else { iso_date(w.classical_until.max(0) as u64) }
    ));
    out.set("kind", "attested_policy");
    out.set("policy", b58(at));
    out.set("root", root);
    out.set("images", hexes(w.images));
    out.set("platforms", hexes(w.platforms));
    out.set("min_tcb_date", w.min_tcb_date);
    out.set("min_tcb_eval", w.min_tcb_eval);
    out.set("up_to_date_only", w.up_to_date_only);
    out.set("refused_advisories", w.refused_advisories.to_vec());
    out.set("classical_until", w.classical_until);
    true
}

/// Print the account at `address` if it is the consumer's or its attested policy (by its magic);
/// false if not.
pub fn describe(_ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    if data.len() == L::LEN && data[..8] == L::MAGIC {
        print_consumer(address, data, out);
        return Ok(true);
    }
    Ok(describe_policy(address, data, out))
}
