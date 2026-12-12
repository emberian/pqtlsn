//! `pqtlsn-sol sentry`: the registry sentry (`sol/sentry`, `docs/REGISTRY_SENTRY.md`): what a
//! registry said about each (crate, version), read through seats and recorded on-chain, and the
//! alarms two contradicting readings raise.
//!
//! A sentry is `["sentry", admin]`: by default your keypair's own (`--sentry ADDR` or `--admin
//! ADDR` names another). Its terms accept seats by address (`--seat`), or any attested seat whose
//! record names a listed measurement over the floors (`--measurement`), and, if any is listed, only
//! the provers listed (`--prover`). `request` reads one version now; `keep` reads a list of
//! versions every round. A reading asks up to four seats the terms accept in a random order (any of
//! them may serve it: the listed seats you reach, and every live attested seat with a listed
//! measurement, found by its record). It is proved in this process by your own key when the terms
//! accept it (no prover listed, or yours is); otherwise it is a pool request naming one listed
//! prover at random, whose daemon answers it for the prover fee while this process follows it (a
//! prover that does not commit within about two minutes is passed over for an hour, the request
//! left to expire). It is recorded in the version's artifact; whatever else reads it (a lockfile
//! attestation's `Fill`) does so while it is open; the request is then settled and closed. An OSV
//! sentry's readings are batches of a lockfile attestation's entries (`lockfile watch`).

use crate::answer::{self, Answer, Question};
use crate::ctx::{App, Ctx, Global};
use crate::keeper::{self, KeepArgs, Keeper};
use crate::net::Landed;
use crate::out::{b58, iso_date, Out};
use crate::profile::Res;
use crate::sentry::{Lists, Proving, SentryIx};
use pqtlsn_crypto::hex;
use pqtlsn_registry_sentry as reg;
use pqtlsn_sol_seat::soltx::{Address, Instruction};
use pqtlsn_sol_wire::accept::Floors;
use pqtlsn_sol_wire::account::request as rq;
use reg::layout::{artifact as A, sentry as S};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Create your sentry: the registry it reads, the server keys and seats it trusts.
    Init(InitArgs),
    /// Replace your sentry's keys, seats and reading age.
    Terms(TermsArgs),
    /// Track a (crate, version): its artifact account, where readings are recorded.
    Track(VersionArgs),
    /// Read one version now: ask a seat (as your own prover, or through a listed prover's pool
    /// request), record the reading (with the seat's reading), then settle and close the request.
    Request(RequestArgs),
    /// Record a FULFILLED request (answered elsewhere) as a reading of a version.
    Record(RecordArgs),
    /// Raise an alarm with two readings of a version that cannot both be true.
    Contradict(ContradictArgs),
    /// The sentry, or what it recorded of one version.
    Show(ShowArgs),
    /// Read every version of a list (`crate version` lines) each round.
    Keep(KeepList),
}

/// Which sentry: by default your keypair's own.
#[derive(clap::Args, Clone, Default)]
pub struct Which {
    /// The sentry's address.
    #[arg(long, conflicts_with = "admin")]
    pub sentry: Option<String>,
    /// The admin whose sentry `["sentry", admin]` this is.
    #[arg(long)]
    pub admin: Option<String>,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, Default)]
pub enum Source {
    /// crates.io's per-version document (`GET /api/v1/crates/<crate>/<version>`).
    #[default]
    CratesIo,
    /// OSV's advisories for a lockfile attestation's entries, many versions a session (`POST
    /// /v1/querybatch`): its advisory flags and the dated negatives.
    Osv,
}

/// The keys, seats and age a sentry trusts.
#[derive(clap::Args, Clone)]
pub struct TrustArgs {
    /// The SHA-256 of a server key's SubjectPublicKeyInfo (hex; repeat, up to 8). Default: the key
    /// the server presents now.
    #[arg(long)]
    pub spki: Vec<String>,
    #[command(flatten)]
    pub accept: AcceptArgs,
    /// A reading's `Date` at most this many seconds before the chain's clock when recorded.
    #[arg(long, default_value_t = 3_600)]
    pub max_age_s: u32,
}

/// Whose readings count: seats by address or by measurement, and provers. At most 8 seats,
/// measurements and provers together.
#[derive(clap::Args, Clone, Default)]
pub struct AcceptArgs {
    /// A seat whose readings count (name or address; repeat). Default, when no --measurement
    /// either: the profile's seats.
    #[arg(long = "seat")]
    pub seats: Vec<String>,
    /// A measurement (hex) an attested seat's readings count by, whoever runs it (repeat):
    /// `seat/image/RELEASES.json` lists the published ones. Trusts every machine running that image.
    #[arg(long = "measurement")]
    pub measurements: Vec<String>,
    /// Take an attested seat only on a platform Intel rates UpToDate (else SWHardeningNeeded too).
    #[arg(long)]
    pub up_to_date_only: bool,
    /// The lowest Intel TCB evaluation number taken for an attested seat.
    #[arg(long, default_value_t = 0)]
    pub min_tcb_eval: u32,
    /// The only prover (the key that commits a reading) whose readings count (repeat). None: anyone,
    /// and a reading is then as good as its seat alone.
    #[arg(long = "prover")]
    pub provers: Vec<String>,
}

impl AcceptArgs {
    /// Whether any list is given.
    #[must_use]
    pub fn given(&self) -> bool {
        !self.seats.is_empty() || !self.measurements.is_empty() || !self.provers.is_empty()
    }

    /// The lists, `default_seats` taken when neither a seat nor a measurement is named.
    pub fn lists(&self, ctx: &Ctx, default_seats: impl FnOnce() -> Res<Vec<Address>>) -> Res<Lists> {
        let seats = if self.seats.is_empty() && self.measurements.is_empty() {
            default_seats()?
        } else {
            self.seats.iter().map(|n| ctx.seat(n).map(|x| x.0)).collect::<Res<_>>()?
        };
        let measurements = self
            .measurements
            .iter()
            .map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--measurement {h}: 32 bytes of hex")))
            .collect::<Res<_>>()?;
        let provers = self.provers.iter().map(|p| crate::net::addr("--prover", p)).collect::<Res<_>>()?;
        let floors = Floors { max_status: u8::from(!self.up_to_date_only), min_tcb_eval: self.min_tcb_eval, min_tcb_date: 0 };
        Ok(Lists { seats, measurements, floors, provers })
    }
}

#[derive(clap::Args)]
pub struct InitArgs {
    /// What the sentry reads.
    #[arg(long, value_enum, default_value_t)]
    pub source: Source,
    /// The server's name (default: crates.io, or api.osv.dev for --source osv).
    #[arg(long)]
    pub name: Option<String>,
    #[command(flatten)]
    pub trust: TrustArgs,
}

#[derive(clap::Args)]
pub struct TermsArgs {
    #[command(flatten)]
    pub trust: TrustArgs,
}

#[derive(clap::Args)]
pub struct VersionArgs {
    /// The crate.
    #[arg(value_name = "CRATE")]
    pub krate: String,
    /// The version.
    #[arg(value_name = "VERSION")]
    pub ver: String,
    #[command(flatten)]
    pub which: Which,
}

#[derive(clap::Args)]
pub struct RequestArgs {
    /// The crate.
    #[arg(value_name = "CRATE")]
    pub krate: String,
    /// The version.
    #[arg(value_name = "VERSION")]
    pub ver: String,
    /// The seat to ask (name or address; one the sentry accepts). Default: up to four the sentry
    /// accepts, at random.
    #[arg(long)]
    pub seat: Option<String>,
    #[command(flatten)]
    pub which: Which,
}

#[derive(clap::Args)]
pub struct RecordArgs {
    /// The crate.
    #[arg(value_name = "CRATE")]
    pub krate: String,
    /// The version.
    #[arg(value_name = "VERSION")]
    pub ver: String,
    /// The FULFILLED request.
    #[arg(long)]
    pub request: String,
    #[command(flatten)]
    pub which: Which,
}

#[derive(clap::Args)]
pub struct ContradictArgs {
    /// The crate.
    #[arg(value_name = "CRATE")]
    pub krate: String,
    /// The version.
    #[arg(value_name = "VERSION")]
    pub ver: String,
    /// One reading (a request).
    #[arg(long)]
    pub a: String,
    /// The reading that contradicts it.
    #[arg(long)]
    pub b: String,
    #[command(flatten)]
    pub which: Which,
}

#[derive(clap::Args)]
pub struct ShowArgs {
    /// A crate (with its version: what was recorded of it; without: the sentry).
    #[arg(value_name = "CRATE")]
    pub krate: Option<String>,
    /// The version.
    #[arg(value_name = "VERSION", requires = "krate")]
    pub ver: Option<String>,
    #[command(flatten)]
    pub which: Which,
}

#[derive(clap::Args)]
pub struct KeepList {
    /// A file of `crate version` lines (`#` starts a comment).
    #[arg(long)]
    pub list: PathBuf,
    /// The seat to ask (name or address). Default: up to four the sentry accepts, at random, for
    /// each reading.
    #[arg(long)]
    pub seat: Option<String>,
    #[command(flatten)]
    pub which: Which,
    #[command(flatten)]
    pub keep: KeepArgs,
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let ix = SentryIx { program: ctx.program(App::Sentry)?, base: ctx.base() };
    match c {
        Cmd::Init(a) => init(&ctx, &a, out),
        Cmd::Terms(a) => {
            let me = ctx.keypair()?.address();
            let s = Sentry::load(&ctx, &Which::default())?;
            let terms = trust_terms(&ctx, &a.trust, s.name())?;
            send(&ctx, "sentry_set_terms", &[ix.set_terms(me, &terms)], out)?;
            Sentry::at(&ctx, ix, ix.sentry(&me))?.print(out);
            Ok(())
        }
        Cmd::Track(a) => {
            let s = Sentry::load(&ctx, &a.which)?;
            let art = s.track(&ctx, &a.krate, &a.ver, out)?;
            out.line(format!("artifact {}", b58(&art)));
            out.set("artifact", b58(&art));
            Ok(())
        }
        Cmd::Request(a) => {
            let s = Sentry::load(&ctx, &a.which)?;
            let seats = s.seats_to_ask(&ctx, a.seat.as_deref(), &[])?;
            let l = s.lists().flat();
            let who = crate::sentry::proving(&ctx.keypair()?.address(), &[l.accept()])?;
            let row = read_one(&ctx, &s, &a.krate, &a.ver, &seats, who, &mut |_, _, _| Ok(Value::Null), out)?;
            out.line(format!("{} {}  {}", a.krate, a.ver, row["line"].as_str().unwrap_or_default()));
            if let Value::Object(m) = row {
                for (k, v) in m.into_iter().filter(|(k, _)| k != "line") {
                    out.set(&k, v);
                }
            }
            Ok(())
        }
        Cmd::Record(a) => {
            let s = Sentry::load(&ctx, &a.which)?;
            let req = crate::net::addr("request", &a.request)?;
            let d = crate::finish::request(&ctx, &req)?;
            let seat: Address = d[rq::SEAT..rq::SEAT + 32].try_into().expect("32");
            let art = s.track(&ctx, &a.krate, &a.ver, out)?;
            let me = ctx.keypair()?.address();
            send(&ctx, "sentry_record", &[s.ix.record(me, s.at, art, req, seat)], out)?;
            print_artifact(&art, &s.artifact_data(&ctx, &art)?, out);
            Ok(())
        }
        Cmd::Contradict(a) => {
            let s = Sentry::load(&ctx, &a.which)?;
            let art = s.ix.artifact(&s.at, &a.krate, &a.ver);
            let me = ctx.keypair()?.address();
            let (ra, rb) = (crate::net::addr("--a", &a.a)?, crate::net::addr("--b", &a.b)?);
            let seat_of = |r: &Address| -> Res<Address> { Ok(crate::finish::request(&ctx, r)?[rq::SEAT..rq::SEAT + 32].try_into().expect("32")) };
            send(&ctx, "sentry_contradict", &[s.ix.contradict(me, s.at, art, (ra, seat_of(&ra)?), (rb, seat_of(&rb)?))], out)?;
            print_artifact(&art, &s.artifact_data(&ctx, &art)?, out);
            Ok(())
        }
        Cmd::Show(a) => {
            let s = Sentry::load(&ctx, &a.which)?;
            match (&a.krate, &a.ver) {
                (Some(k), Some(v)) => {
                    let art = s.ix.artifact(&s.at, k, v);
                    print_artifact(&art, &s.artifact_data(&ctx, &art)?, out);
                }
                _ => s.print(out),
            }
            Ok(())
        }
        Cmd::Keep(a) => {
            let s = Sentry::load(&ctx, &a.which)?;
            let seat = a.seat.as_deref().map(|n| ctx.seat(n).map(|x| x.0)).transpose()?;
            let text = std::fs::read_to_string(&a.list).map_err(|e| format!("--list {}: {e}", a.list.display()))?;
            let mut list = Vec::new();
            for (n, line) in text.lines().enumerate().map(|(n, l)| (n + 1, l.trim())).filter(|(_, l)| !l.is_empty() && !l.starts_with('#')) {
                let mut w = line.split_whitespace();
                match (w.next(), w.next(), w.next()) {
                    (Some(k), Some(v), None) => list.push((k.to_string(), v.to_string())),
                    _ => return Err(format!("--list {} line {n}: `crate version`, not {line:?}", a.list.display())),
                }
            }
            keeper::run(&mut ListKeeper { ctx: &ctx, sentry: s, seat, list }, &a.keep, out)
        }
    }
}

/// The seat named, or the profile's only seat (a keeper's own seat).
pub fn seat_or_only(ctx: &Ctx, seat: Option<&str>) -> Res<Address> {
    let name = match seat {
        Some(s) => s.to_string(),
        None => ctx.only_seat().map_err(|e| format!("--seat: {e}"))?,
    };
    Ok(ctx.seat(&name)?.0)
}

/// Send `ixs` signed and paid by the profile's keypair; the landed line on stderr.
pub fn send(ctx: &Ctx, what: &str, ixs: &[Instruction], out: &Out) -> Res<Landed> {
    let kp = ctx.keypair()?;
    let l = ctx.chain.send(what, ixs, &[&kp])?;
    out.note(l.line());
    Ok(l)
}

/// `Init`'s or `SetTerms`'s terms from the options, their defaults filled in: the key `name`
/// presents now, the profile's seats (when neither a seat nor a measurement is named).
fn trust_terms(ctx: &Ctx, t: &TrustArgs, name: &[u8]) -> Res<Vec<u8>> {
    let keys: Vec<[u8; 32]> = if t.spki.is_empty() {
        let url = format!("https://{}/", String::from_utf8_lossy(name));
        vec![answer::server_key(ctx, &url)?]
    } else {
        t.spki.iter().map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--spki {h}: 32 bytes of hex"))).collect::<Res<_>>()?
    };
    let lists = t.accept.lists(ctx, || {
        let all: Vec<String> = ctx.profile.seats.iter().filter(|(_, s)| s.account.is_some()).map(|(n, _)| n.clone()).collect();
        if all.is_empty() {
            return Err(format!("profile \"{}\" has no seats: name the seats the sentry trusts with --seat, or a --measurement", ctx.name));
        }
        all.iter().map(|n| ctx.seat(n).map(|x| x.0)).collect()
    })?;
    crate::sentry::terms(t.max_age_s, &keys, &lists)
}

/// `sentry init`, also what `pqtlsn-sol local up` runs for the local profile's crates.io sentry.
pub fn init(ctx: &Ctx, a: &InitArgs, out: &mut Out) -> Res<()> {
    let ix = SentryIx { program: ctx.program(App::Sentry)?, base: ctx.base() };
    let me = ctx.keypair()?.address();
    let at = ix.sentry(&me);
    if ctx.chain.account(&at)?.is_some() {
        out.note(format!("your sentry {} exists", b58(&at)));
    } else {
        let (source, default_name) = match a.source {
            Source::CratesIo => (reg::SOURCE_CRATES_IO, "crates.io"),
            Source::Osv => (reg::SOURCE_OSV, "api.osv.dev"),
        };
        let name = a.name.as_deref().unwrap_or(default_name);
        if !reg::valid_host(name.as_bytes()) {
            return Err(format!("--name {name}: not a host name the sentry reads"));
        }
        let terms = trust_terms(ctx, &a.trust, name.as_bytes())?;
        send(ctx, "sentry_init", &[ix.init(me, source, name.as_bytes(), &terms)], out)?;
    }
    Sentry::at(ctx, ix, at)?.print(out);
    Ok(())
}

/// One sentry, read.
pub struct Sentry {
    pub ix: SentryIx,
    pub at: Address,
    pub data: Vec<u8>,
}

impl Sentry {
    /// The sentry `which` names (default: the keypair's own).
    pub fn load(ctx: &Ctx, which: &Which) -> Res<Self> {
        let ix = SentryIx { program: ctx.program(App::Sentry)?, base: ctx.base() };
        let at = match (&which.sentry, &which.admin) {
            (Some(s), _) => crate::net::addr("--sentry", s)?,
            (None, Some(a)) => ix.sentry(&crate::net::addr("--admin", a)?),
            (None, None) => {
                let at = ix.sentry(&ctx.keypair()?.address());
                if ctx.chain.account(&at)?.is_none() {
                    return Err(format!(
                        "you have no sentry ({} does not exist): create one with `pqtlsn-sol sentry init`, or name another with --sentry or --admin",
                        b58(&at)
                    ));
                }
                at
            }
        };
        Self::at(ctx, ix, at)
    }

    /// The sentry at `at`.
    pub fn at(ctx: &Ctx, ix: SentryIx, at: Address) -> Res<Self> {
        let data = ctx.chain.owned("sentry", &at, &ix.program)?;
        if data.len() != S::LEN || data[..8] != S::MAGIC {
            return Err(format!("{} is an account of the sentry program, not a sentry", b58(&at)));
        }
        Ok(Self { ix, at, data })
    }

    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.data[S::NAME..S::NAME + usize::from(self.data[S::NAME_LEN])]
    }

    #[must_use]
    pub fn source(&self) -> u8 {
        self.data[S::SOURCE]
    }

    /// The seats, measurements, floors and provers the sentry accepts now.
    #[must_use]
    pub fn lists(&self) -> Lists {
        reg::accept_of(&self.data).map(|a| Lists::of(&a)).unwrap_or_default()
    }

    /// The seats a reading is asked of: `named` (a seat name or address), or up to four the sentry
    /// accepts, at random, none of `exclude` ([`crate::sentry::candidates`]).
    pub fn seats_to_ask(&self, ctx: &Ctx, named: Option<&str>, exclude: &[Address]) -> Res<Vec<Address>> {
        if let Some(n) = named {
            return Ok(vec![ctx.seat(n)?.0]);
        }
        let l = self.lists();
        let f = l.flat();
        let mut seats = crate::sentry::candidates(ctx, &[f.accept()], exclude)?;
        seats.truncate(rq::MAX_SEATS);
        if seats.is_empty() {
            return Err(format!(
                "no seat the sentry {} accepts can be asked now: no listed seat this profile reaches, and no live attested seat with a listed measurement (name one with --seat)",
                b58(&self.at)
            ));
        }
        Ok(seats)
    }

    #[must_use]
    pub fn keys(&self) -> Vec<[u8; 32]> {
        (0..usize::from(self.data[S::N_KEYS])).map(|i| self.data[S::SPKIS + 32 * i..S::SPKIS + 32 * i + 32].try_into().expect("32")).collect()
    }

    /// The template digest a reading of (crate, version) carries.
    pub fn template(&self, krate: &str, version: &str) -> Res<[u8; 32]> {
        reg::template_digest(&pqtlsn_crypto::keccak::Keccak256, self.source(), self.name(), krate.as_bytes(), version.as_bytes())
            .ok_or_else(|| format!("{krate} {version}: not a crate name and version the sentry reads"))
    }

    /// The question a reading of (crate, version) from any of `seats` asks, as the sentry reads it,
    /// pinning the one of the sentry's keys the registry presents ([`answer::presented_key`]), under
    /// the check the registry's answers take ([`answer::keeper_check`]): self-proving, or a pool
    /// request naming the prover `who` names.
    pub fn question(&self, ctx: &Ctx, krate: &str, version: &str, seats: &[Address], who: Proving, out: &Out) -> Res<Question> {
        if self.source() != reg::SOURCE_CRATES_IO {
            return Err(format!(
                "sentry {} reads OSV: its readings are batches of a lockfile attestation's entries (`lockfile watch`)",
                b58(&self.at)
            ));
        }
        let name = String::from_utf8_lossy(self.name()).into_owned();
        let mut request = pqtlsn_cli::notarize::Request::get(&format!("https://{name}/api/v1/crates/{krate}/{version}"))?;
        request.headers = Vec::new();
        let queries = reg::queries(reg::SOURCE_CRATES_IO).ok_or("a sentry of an unknown source")?;
        self.asked(ctx, request, queries.concat(), seats, who, self.template(krate, version)?, out)
    }

    /// The question of an OSV batch reading of `names` (an attestation's entries, in order), read
    /// in `ranges` ([`reg::osv_batch_ranges`]), from any of `seats`: the template the lockfile
    /// program rebuilds from the entries ([`batch_template`]).
    pub fn batch_question(
        &self,
        ctx: &Ctx,
        names: &[(String, String)],
        ranges: &reg::Ranges,
        seats: &[Address],
        who: Proving,
        out: &Out,
    ) -> Res<Question> {
        if self.source() != reg::SOURCE_OSV {
            return Err(format!("sentry {} does not read OSV", b58(&self.at)));
        }
        let pairs = || names.iter().map(|(c, v)| (c.as_bytes(), v.as_bytes()));
        let mut body = Vec::new();
        reg::osv_batch_body(pairs(), |p| body.extend_from_slice(p)).ok_or("a version OSV is not asked about")?;
        let name = String::from_utf8_lossy(self.name()).into_owned();
        let mut request = pqtlsn_cli::notarize::Request::get(&format!("https://{name}/v1/querybatch"))?;
        request.headers = Vec::new();
        request.data = Some(body);
        let mut query = Vec::new();
        for &(first, count) in ranges.as_slice() {
            query.extend(reg::osv_batch_query(first, count).ok_or("a batch range the extractor refuses")?);
        }
        let template = batch_template(self.name(), names).ok_or("the batch is longer than one request record")?;
        self.asked(ctx, request, query, seats, who, template, out)
    }

    /// The question asking `request` with `query`, of `seats`, proved by `who`, pinning the one of
    /// the sentry's keys the server presents ([`answer::presented_key`]), under the check the
    /// server's answers take ([`answer::keeper_check`]); `template` the digest the program expects.
    #[allow(clippy::too_many_arguments)]
    fn asked(
        &self,
        ctx: &Ctx,
        request: pqtlsn_cli::notarize::Request,
        query: Vec<u8>,
        seats: &[Address],
        who: Proving,
        template: [u8; 32],
        out: &Out,
    ) -> Res<Question> {
        let spki = answer::presented_key(ctx, &request.url, &self.keys())?;
        let check = answer::keeper_check(ctx, &request, out)?;
        Ok(Question {
            request,
            query,
            seats: seats.to_vec(),
            pool: match who {
                Proving::Myself => None,
                Proving::Named(p) => Some(answer::Pool { prover_fee: None, prover: Some(p), pay_on_match: false }),
            },
            seat_fee: None,
            deadline_slots: None,
            check: Some(check),
            spki_sha256: Some(spki),
            template: Some(template),
        })
    }

    /// The artifact of (crate, version), tracked first if it is not yet (the profile's keypair
    /// paying its rent).
    pub fn track(&self, ctx: &Ctx, krate: &str, version: &str, out: &Out) -> Res<Address> {
        if !reg::valid_crate(krate.as_bytes()) || !reg::valid_version(version.as_bytes()) {
            return Err(format!("{krate} {version}: not a crate name and version the sentry reads"));
        }
        let art = self.ix.artifact(&self.at, krate, version);
        if ctx.chain.account(&art)?.is_none() {
            let me = ctx.keypair()?.address();
            send(ctx, "sentry_track", &[self.ix.track(me, self.at, krate, version)], out)?;
        }
        Ok(art)
    }

    pub fn artifact_data(&self, ctx: &Ctx, art: &Address) -> Res<Vec<u8>> {
        let d = ctx.chain.owned("artifact", art, &self.ix.program)?;
        if !is_artifact(&d) {
            return Err(format!("{} is not an artifact", b58(art)));
        }
        Ok(d)
    }

    fn print(&self, out: &mut Out) {
        print_sentry(&self.at, &self.data, out);
    }
}

/// The template digest of an OSV batch reading of `names` at `host`, as the lockfile program
/// rebuilds it ([`reg::osv_batch_template`]).
#[must_use]
pub fn batch_template(host: &[u8], names: &[(String, String)]) -> Option<[u8; 32]> {
    let (mut head, mut len) = ([0u8; reg::MAX_BATCH_HEAD], [0u8; 4]);
    let mut parts: Vec<Vec<u8>> = Vec::new();
    reg::osv_batch_template(host, names.iter().map(|(c, v)| (c.as_bytes(), v.as_bytes())), &mut head, &mut len, |p| parts.push(p.to_vec()))?;
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    Some(pqtlsn_wire::Keccak::hashv(&pqtlsn_crypto::keccak::Keccak256, &refs))
}

/// Whether `d` is an artifact's bytes (its magic, a length its names allow).
#[must_use]
pub fn is_artifact(d: &[u8]) -> bool {
    d.len() >= A::NAMES && d[..8] == A::MAGIC && reg::names_len(d).is_some_and(|n| A::valid_len(d.len(), n))
}

/// What [`read_one`] does with a concluded request (FULFILLED or UNANSWERED) before it is settled
/// and closed: a value for the row (a lockfile `Fill` or flag sent with it, while it is open).
pub type Then<'a> = dyn FnMut(&Address, &Answer, &Out) -> Res<Value> + 'a;

/// One crates.io reading of (crate, version) from any of `seats` under sentry `s` (the request
/// lists them all; the first that serves a session is the reading's seat), proved by `who`: the
/// artifact tracked if new, the request created and answered in this process (self-proving) or by
/// the prover it names (a pool request this key follows to its conclusion, [`answer::awaited`]),
/// recorded in the artifact, `then` run while the request is open, the request settled and
/// closed. A named prover that does not commit in time is passed over by this process for an hour,
/// and its request left to expire ([`crate::finish::sweep_expired`]). The row: `line` (prose),
/// request, its seat and prover, state, values, the record's outcome.
#[allow(clippy::too_many_arguments)]
pub fn read_one(ctx: &Ctx, s: &Sentry, krate: &str, version: &str, seats: &[Address], who: Proving, then: &mut Then<'_>, out: &Out) -> Res<Value> {
    let art = Some(s.track(ctx, krate, version, out)?);
    let q = s.question(ctx, krate, version, seats, who, out)?;
    let mut row = asked(ctx, s, q, who, art, then, out)?;
    row["crate"] = krate.into();
    row["version"] = version.into();
    Ok(row)
}

/// One OSV batch reading of `names` in `ranges` from any of `seats` under the OSV sentry `s`,
/// proved by `who`, `then` run while the request is open (a lockfile `Sweep` and flags), the request
/// settled and closed; as [`read_one`].
#[allow(clippy::too_many_arguments)]
pub fn read_batch(
    ctx: &Ctx,
    s: &Sentry,
    names: &[(String, String)],
    ranges: &reg::Ranges,
    seats: &[Address],
    who: Proving,
    then: &mut Then<'_>,
    out: &Out,
) -> Res<Value> {
    let q = s.batch_question(ctx, names, ranges, seats, who, out)?;
    asked(ctx, s, q, who, None, then, out)
}

/// Ask `q` and conclude it: [`read_one`] and [`read_batch`]; with `art`, a FULFILLED answer is
/// recorded there.
fn asked(ctx: &Ctx, s: &Sentry, q: Question, who: Proving, art: Option<Address>, then: &mut Then<'_>, out: &Out) -> Res<Value> {
    let osv = art.is_none();
    if let Proving::Named(_) = who {
        crate::finish::sweep_expired(ctx, out)?;
    }
    let made_at = ctx.chain.slot()?;
    let made = answer::create(ctx, &q, out)?;
    let req = made.request;
    let ans = match who {
        Proving::Myself => answer::answer(ctx, &req, &q, out),
        Proving::Named(p) => match answer::awaited(ctx, &req, made_at, out) {
            Ok(Some(a)) => Ok(a),
            Ok(None) => {
                crate::sentry::avoid(&p);
                return Err(format!(
                    "request {}: its prover {} did not commit it within {} slots; it is passed over for an hour, and the request expires at its deadline (settled then by this keeper)",
                    b58(&req),
                    b58(&p),
                    answer::PROVER_PATIENCE_SLOTS
                ));
            }
            Err(e) => Err(e),
        },
    };
    let worked = ans.and_then(|ans| {
        let recorded = if let (rq::FULFILLED, Some(art)) = (ans.state, art) {
            let me = ctx.keypair()?.address();
            send(ctx, "sentry_record", &[s.ix.record(me, s.at, art, req, ans.seat)], out).map(|_| ())
        } else {
            Ok(())
        };
        let then_v = if ans.state == rq::FULFILLED || ans.state == rq::UNANSWERED { then(&req, &ans, out)? } else { Value::Null };
        recorded.map_err(|e| format!("{} but its record was refused: {e}", ans.state_name))?;
        let values: Vec<Value> = ans.values.iter().map(|v| v.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()).into()).collect();
        let alarm = art.and_then(|art| s.artifact_data(ctx, &art).ok()).and_then(|d| d.get(A::ALARM).copied()).unwrap_or(0);
        let mut line = format!("request {} {} seat {}", b58(&req), ans.state_name, b58(&ans.seat));
        if let Proving::Named(p) = who {
            line.push_str(&format!(" prover {}", b58(&p)));
        }
        if ans.state == rq::FULFILLED && !osv {
            line.push_str("  recorded");
        }
        if alarm != 0 {
            line.push_str(&format!("  ALARM {}", alarm_name(alarm)));
        }
        Ok(json!({
            "line": line, "source": if osv { "osv" } else { "crates.io" },
            "request": b58(&req), "seat": b58(&ans.seat), "prover": b58(&ans.submitter), "state": ans.state_name, "values": values,
            "date_unix": ans.date_unix, "recorded": ans.state == rq::FULFILLED && !osv, "alarm": alarm, "then": then_v, "session_s": ans.session_s,
        }))
    });
    let finished = crate::finish::finish(ctx, &req, out);
    match (worked, finished) {
        (Ok(row), Ok(_)) => Ok(row),
        (Err(e), _) => Err(format!("request {} failed: {e}", b58(&req))),
        (Ok(_), Err(e)) => Err(format!("request {} was read, but its settlement failed: {e}", b58(&req))),
    }
}

/// `sentry keep`: every listed version, every round, of the seat named or of seats the sentry
/// accepts, chosen afresh for each reading.
struct ListKeeper<'a> {
    ctx: &'a Ctx,
    sentry: Sentry,
    seat: Option<Address>,
    list: Vec<(String, String)>,
}

impl Keeper for ListKeeper<'_> {
    type Entry = (String, String);
    /// A registry's versions change rarely: an hour between rounds unless told otherwise.
    const EVERY_S: u64 = 3_600;
    /// crates.io asks API clients for at most one request a second.
    const ENTRY_GAP: Duration = Duration::from_secs(1);

    fn wanted(&mut self, _: &Out) -> Res<Vec<(String, String)>> {
        Ok(self.list.clone())
    }

    fn label(&self, (k, v): &(String, String)) -> String {
        format!("{k} {v}")
    }

    fn work(&mut self, (k, v): (String, String), out: &Out) -> Res<Value> {
        let seats = match self.seat {
            Some(s) => vec![s],
            None => self.sentry.seats_to_ask(self.ctx, None, &[])?,
        };
        let l = self.sentry.lists().flat();
        let who = crate::sentry::proving(&self.ctx.keypair()?.address(), &[l.accept()])?;
        read_one(self.ctx, &self.sentry, &k, &v, &seats, who, &mut |_, _, _| Ok(Value::Null), out)
    }
}

fn alarm_name(a: u8) -> &'static str {
    match a {
        0 => "none",
        reg::ALARM_CHANGED => "CHANGED (one publication, two checksums)",
        reg::ALARM_REPUBLISHED => "REPUBLISHED (two publication times)",
        _ => "unknown",
    }
}

fn reading_json(r: &reg::Reading) -> Value {
    json!({
        "request": b58(&r.request), "seat": b58(&r.seat), "prover": b58(&r.submitter), "checksum": hex(&r.checksum),
        "created_ns": r.created, "date": r.date, "slot": r.slot, "yanked": r.yanked,
        "measurement": r.appraisal.map(|a| hex(&a.measurement)),
    })
}

/// The lists in words and JSON.
pub fn print_lists(l: &Lists, out: &mut Out) {
    let seats: Vec<String> = l.seats.iter().map(b58).collect();
    let ms: Vec<String> = l.measurements.iter().map(|m| hex(m)).collect();
    let provers: Vec<String> = l.provers.iter().map(b58).collect();
    out.line(format!("  seats by address: {}", if seats.is_empty() { "none".into() } else { seats.join(" ") }));
    if !ms.is_empty() {
        out.line(format!(
            "  any attested seat running: {} (TCB {}, evaluation >= {})",
            ms.join(" "),
            if l.floors.max_status == 0 { "UpToDate" } else { "UpToDate or SWHardeningNeeded" },
            l.floors.min_tcb_eval
        ));
    }
    out.line(format!("  provers: {}", if provers.is_empty() { "anyone (a reading is as good as its seat alone)".into() } else { provers.join(" ") }));
    out.set("seats", seats);
    out.set("measurements", ms);
    out.set("floors", json!({"max_status": l.floors.max_status, "min_tcb_eval": l.floors.min_tcb_eval, "min_tcb_date": l.floors.min_tcb_date}));
    out.set("provers", provers);
}

fn print_sentry(at: &Address, d: &[u8], out: &mut Out) {
    let name = String::from_utf8_lossy(&d[S::NAME..S::NAME + usize::from(d[S::NAME_LEN])]).into_owned();
    let source = if d[S::SOURCE] == reg::SOURCE_OSV { "osv" } else { "crates.io" };
    let keys: Vec<String> = (0..usize::from(d[S::N_KEYS])).map(|i| hex(&d[S::SPKIS + 32 * i..S::SPKIS + 32 * i + 32])).collect();
    let max_age = u32::from_le_bytes(d[S::MAX_AGE..S::MAX_AGE + 4].try_into().expect("4"));
    let admin: Address = d[S::ADMIN..S::ADMIN + 32].try_into().expect("32");
    out.line(format!("sentry {} reads {name} ({source}), admin {}", b58(at), b58(&admin)));
    out.line(format!("  server keys spki-sha256 {}", keys.join(", ")));
    print_lists(&reg::accept_of(d).map(|a| Lists::of(&a)).unwrap_or_default(), out);
    out.line(format!("  readings at most {max_age} s old when recorded"));
    out.set("kind", "sentry");
    out.set("sentry", b58(at));
    out.set("name", name);
    out.set("source", source);
    out.set("admin", b58(&admin));
    out.set("spki_sha256", keys);
    out.set("max_age_s", max_age);
}

fn print_artifact(at: &Address, d: &[u8], out: &mut Out) {
    let (krate, version) = reg::artifact_names(d)
        .map_or((String::new(), String::new()), |(c, v)| (String::from_utf8_lossy(c).into_owned(), String::from_utf8_lossy(v).into_owned()));
    let h = reg::History::read(d);
    let count = h.as_ref().map_or(0, |h| h.count);
    out.line(format!("artifact {} {krate} {version}: {count} reading(s), alarm {}", b58(at), alarm_name(d[A::ALARM])));
    out.set("kind", "artifact");
    out.set("artifact", b58(at));
    out.set("crate", krate);
    out.set("version", version);
    out.set("readings", count);
    out.set("yanked", d[A::YANKED] == 1);
    out.set("alarm", alarm_name(d[A::ALARM]));
    if let Some(h) = h.filter(|h| h.count > 0) {
        out.line(format!("  first  checksum {} dated {} {}", hex(&h.first.checksum), iso_date(h.first.date), served(&h.first)));
        out.line(format!(
            "  latest checksum {} dated {} {}{}",
            hex(&h.latest.checksum),
            iso_date(h.latest.date),
            served(&h.latest),
            if h.latest.yanked { " (yanked)" } else { "" }
        ));
        out.set("first", reading_json(&h.first));
        out.set("latest", reading_json(&h.latest));
        if let Some(y) = h.first_yanked {
            out.set("first_yanked", reading_json(&y));
        }
    }
    if let Some((_, a, b, slot, by)) = reg::alarm(d) {
        out.set("alarm_a", reading_json(&a));
        out.set("alarm_b", reading_json(&b));
        out.set("alarm_slot", slot);
        out.set("alarm_by", b58(&by));
    }
}

/// Which seat served a reading, how it is attested, and its prover: `from seat X (attested M…) by P`.
fn served(r: &reg::Reading) -> String {
    let how = r.appraisal.map_or(String::new(), |a| format!(" (attested, measurement {}…)", &hex(&a.measurement)[..12]));
    format!("from seat {}{how}, proved by {}", b58(&r.seat), b58(&r.submitter))
}

/// Print the account at `address` if it is one of the sentry program's (by its magic); false if not.
pub fn describe(_ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    let magic = data.get(..8).unwrap_or_default();
    if magic == S::MAGIC && data.len() == S::LEN {
        print_sentry(address, data, out);
    } else if is_artifact(data) {
        print_artifact(address, data, out);
    } else {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    /// The batch request the keeper sends (the CLI's request of the body) has the template the
    /// lockfile program rebuilds from the entries: a request the program would refuse is never made.
    #[test]
    fn the_keepers_batch_request_has_the_programs_template() {
        let names: Vec<(String, String)> =
            [("ahash", "0.7.6"), ("wasi", "0.11.0+wasi-snapshot-preview1")].iter().map(|(c, v)| (c.to_string(), v.to_string())).collect();
        let mut body = Vec::new();
        super::reg::osv_batch_body(names.iter().map(|(c, v)| (c.as_bytes(), v.as_bytes())), |p| body.extend_from_slice(p)).unwrap();
        let mut request = pqtlsn_cli::notarize::Request::get("https://api.osv.dev/v1/querybatch").unwrap();
        request.headers = Vec::new();
        request.data = Some(body);
        let (encoded, _) = request.template().unwrap();
        assert_eq!(Some(pqtlsn_tls::request::template_digest(&encoded)), super::batch_template(b"api.osv.dev", &names));
    }
}
