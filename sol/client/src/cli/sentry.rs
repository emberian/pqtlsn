//! `pqtlsn-sol sentry`: the registry sentry (`sol/sentry`, `docs/REGISTRY_SENTRY.md`): what a
//! registry said about each (crate, version), read through seats and recorded on-chain, and the
//! alarms two contradicting readings raise.
//!
//! A sentry is `["sentry", admin]`: by default your keypair's own (`--sentry ADDR` or `--admin
//! ADDR` names another). Its terms accept seats by address (`--seat`), or any attested seat of a
//! listed image (`--image`) on a listed platform (`--platform`) over the floors, and, if any is listed, only
//! the provers listed (`--prover`). `request` reads one version now; `keep` reads a list of
//! versions every round. A reading asks up to four seats the terms accept in a random order (any of
//! them may serve it: the listed seats you reach, and every live attested seat of a listed image on
//! a listed platform, found by its record). It is proved in this process by your own key when the terms
//! accept it (no prover listed, or yours is); otherwise it is a pool request listing up to four
//! provers the terms accept, the one whose last `Commit` is the latest first and the others as its
//! fallbacks (`sentry::proving`), whose daemons answer it for the prover fee while this process
//! follows it (a first prover that does not commit within its window, about two minutes, is passed
//! over by this process for an hour; a request no listed prover commits is left to expire). It is recorded in the version's artifact; whatever else reads it (a lockfile
//! attestation's `Fill`) does so while it is open; the request is then settled and closed. An OSV
//! sentry's readings are batches of a lockfile attestation's entries (`lockfile watch`).

use crate::answer::{self, Answer, Question};
use crate::ctx::{App, Ctx, Global};
use crate::keeper::{self, KeepArgs, Keeper};
use crate::net::Landed;
use crate::out::{b58, iso_date, Out};
use crate::profile::Res;
use crate::sentry::{At, Lists, Proving, SentryIx};
use pqtlsn_crypto::hex;
use pqtlsn_registry_sentry as reg;
use pqtlsn_sol_seat::soltx::{Address, Instruction};
use pqtlsn_sol_wire::accept::Floors;
use pqtlsn_sol_wire::account::request as rq;
use reg::layout::artifact as A;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ops::Range;
use std::path::PathBuf;
use std::time::{Duration, Instant};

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

/// Whose readings count: seats by address, attested seats by image and platform, and provers. At
/// most 8 seats and 18 entries over seats, images, platforms and provers.
#[derive(clap::Args, Clone, Default)]
pub struct AcceptArgs {
    /// A seat whose readings count (name or address; repeat). Default, when no --image either:
    /// the profile's seats.
    #[arg(long = "seat")]
    pub seats: Vec<String>,
    /// An image (hex, `seat/image/RELEASES.json`'s `images[].image`) an attested seat's readings
    /// count by, whoever runs it, on a listed --platform (repeat). Trusts every machine running it.
    /// `pqtlsn-sol measurements follow` keeps these and the platforms to the published releases.
    #[arg(long = "image")]
    pub images: Vec<String>,
    /// A platform (hex, `RELEASES.json`'s `platforms[].platform`: a firmware build on a machine
    /// type) a listed image is taken on (repeat). Images and platforms go together.
    #[arg(long = "platform")]
    pub platforms: Vec<String>,
    /// Take an attested seat only on a machine Intel rates UpToDate (else SWHardeningNeeded too).
    #[arg(long)]
    pub up_to_date_only: bool,
    /// The lowest Intel TCB evaluation number taken for an attested seat.
    #[arg(long, default_value_t = 0)]
    pub min_tcb_eval: u32,
    /// The earliest Intel TCB date taken for an attested seat (YYYY-MM-DD, or Unix seconds): the
    /// TCB recovery its machine is patched to.
    #[arg(long, value_parser = crate::cli::parse_date, default_value = "0")]
    pub min_tcb_date: i64,
    /// The only prover (the key that commits a reading) whose readings count (repeat). None: anyone,
    /// and a reading is then as good as its seat alone.
    #[arg(long = "prover")]
    pub provers: Vec<String>,
}

impl AcceptArgs {
    /// Whether any list is given.
    #[must_use]
    pub fn given(&self) -> bool {
        !self.seats.is_empty() || !self.images.is_empty() || !self.platforms.is_empty() || !self.provers.is_empty()
    }

    /// The lists, `default_seats` taken when neither a seat nor an image is named.
    pub fn lists(&self, ctx: &Ctx, default_seats: impl FnOnce() -> Res<Vec<Address>>) -> Res<Lists> {
        let seats = if self.seats.is_empty() && self.images.is_empty() {
            default_seats()?
        } else {
            self.seats.iter().map(|n| ctx.seat(n).map(|x| x.0)).collect::<Res<_>>()?
        };
        let hashes = |flag: &str, l: &[String]| {
            l.iter().map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--{flag} {h}: 32 bytes of hex"))).collect::<Res<Vec<_>>>()
        };
        let provers = self.provers.iter().map(|p| crate::net::addr("--prover", p)).collect::<Res<_>>()?;
        Ok(Lists { seats, images: hashes("image", &self.images)?, platforms: hashes("platform", &self.platforms)?, floors: self.floors(), provers })
    }

    /// The floors the options give.
    #[must_use]
    pub fn floors(&self) -> Floors {
        Floors { max_status: u8::from(!self.up_to_date_only), min_tcb_eval: self.min_tcb_eval, min_tcb_date: self.min_tcb_date }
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
    /// The request whose response reads it.
    #[arg(long)]
    pub request: String,
    /// Which response of the request's list (0 for a request of one).
    #[arg(long, default_value_t = 0)]
    pub response: usize,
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
    /// Which response of `--a`'s list reads it (0 for a request of one).
    #[arg(long, default_value_t = 0)]
    pub response_a: usize,
    /// Which response of `--b`'s list reads it.
    #[arg(long, default_value_t = 0)]
    pub response_b: usize,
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
    pub memory: SeatMemory,
    #[command(flatten)]
    pub bond: ProverMaxBond,
    #[command(flatten)]
    pub keep: KeepArgs,
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let ix = SentryIx { program: ctx.program(App::Sentry)? };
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
            let who = crate::sentry::proving(&ctx.keypair()?.address(), &[l.accept()], &|p: &Address| crate::sentry::last_commit_slot(&ctx, p))?;
            let row = read_checksums(&ctx, &s, &[(a.krate.clone(), a.ver.clone())], &seats, &who, None, &mut nothing, out)?;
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
            let art = s.track(&ctx, &a.krate, &a.ver, out)?;
            let me = ctx.keypair()?.address();
            let at = response_at(&ctx, &req, &d, a.response)?;
            send(&ctx, "sentry_record", &[s.ix.record(me, s.at, art, req, &at)], out)?;
            print_artifact(&art, &s.artifact_data(&ctx, &art)?, out);
            Ok(())
        }
        Cmd::Contradict(a) => {
            let s = Sentry::load(&ctx, &a.which)?;
            let art = s.ix.artifact(&s.at, &a.krate, &a.ver);
            let me = ctx.keypair()?.address();
            let (ra, rb) = (crate::net::addr("--a", &a.a)?, crate::net::addr("--b", &a.b)?);
            let read = |r: &Address, i: usize| -> Res<At> { response_at(&ctx, r, &crate::finish::request(&ctx, r)?, i) };
            let (at_a, at_b) = (read(&ra, a.response_a)?, read(&rb, a.response_b)?);
            send(&ctx, "sentry_contradict", &[s.ix.contradict(me, s.at, art, (ra, &at_a), (rb, &at_b))], out)?;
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
            keeper::run(&mut ListKeeper { ctx: &ctx, sentry: s, seat, list, budgets: Budgets::new(a.memory), max_bond: a.bond.get() }, &a.keep, out)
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
/// presents now, the profile's seats (when neither a seat nor an image is named).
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
            return Err(format!("profile \"{}\" has no seats: name the seats the sentry trusts with --seat, or --image and --platform", ctx.name));
        }
        all.iter().map(|n| ctx.seat(n).map(|x| x.0)).collect()
    })?;
    crate::sentry::terms(t.max_age_s, &keys, &lists)
}

/// `sentry init`, also what `pqtlsn-sol local up` runs for the local profile's crates.io sentry.
pub fn init(ctx: &Ctx, a: &InitArgs, out: &mut Out) -> Res<()> {
    let ix = SentryIx { program: ctx.program(App::Sentry)? };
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
        let ix = SentryIx { program: ctx.program(App::Sentry)? };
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
        if reg::SentryView::new(&data).is_none() {
            return Err(format!("{} is an account of the sentry program, not a sentry", b58(&at)));
        }
        Ok(Self { ix, at, data })
    }

    /// The sentry's bytes, checked when it was read ([`Self::at`]).
    fn view(&self) -> reg::SentryView<'_> {
        reg::SentryView::new(&self.data).expect("checked at read")
    }

    #[must_use]
    pub fn name(&self) -> &[u8] {
        self.view().name()
    }

    #[must_use]
    pub fn source(&self) -> u8 {
        self.view().source()
    }

    /// The seats, images, platforms, floors and provers the sentry accepts now.
    #[must_use]
    pub fn lists(&self) -> Lists {
        Lists::of(&self.view().accept())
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
                "no seat the sentry {} accepts can be asked now: no listed seat this profile reaches, and no live attested seat of a listed image on a listed platform (name one with --seat)",
                b58(&self.at)
            ));
        }
        Ok(seats)
    }

    #[must_use]
    pub fn keys(&self) -> Vec<[u8; 32]> {
        self.view().spkis().chunks_exact(32).map(|k| k.try_into().expect("32")).collect()
    }

    /// The template digest a reading of (crate, version) carries.
    pub fn template(&self, krate: &str, version: &str) -> Res<[u8; 32]> {
        reg::template_digest(&pqtlsn_crypto::keccak::Keccak256, self.source(), self.name(), krate.as_bytes(), version.as_bytes())
            .ok_or_else(|| format!("{krate} {version}: not a crate name and version the sentry reads"))
    }

    /// The template digest of a request reading `names` (crates.io readings, in order) in one
    /// session: the digest of their list ([`list_templates`]). What [`Self::question`] asks, and
    /// what a keeper finds its own open request of the same readings by ([`held_for`]).
    pub fn list_template(&self, names: &[(String, String)]) -> Res<[u8; 32]> {
        Ok(pqtlsn_tls::request::requests_digest(&list_templates(self.name(), names)?))
    }

    /// The question crates.io readings of `names` ((crate, version), 1 to `MAX_REQUESTS`) from any
    /// of `seats` ask, one request each, sent in one session as the sentry reads each response,
    /// pinning the one of the sentry's keys the registry presents ([`answer::presented_key`]),
    /// under the check the registry's answers take ([`answer::keeper_probe`]): self-proving, or a
    /// pool request listing the provers `who` lists. With it, each request's template digest, in
    /// order: what `Record`, `Fill` and `Flag` name a response by.
    pub fn question(&self, ctx: &Ctx, names: &[(String, String)], seats: &[Address], who: &Proving, out: &Out) -> Res<(Question, Vec<[u8; 32]>)> {
        if self.source() != reg::SOURCE_CRATES_IO {
            return Err(format!(
                "sentry {} reads OSV: its readings are batches of a lockfile attestation's entries (`lockfile watch`)",
                b58(&self.at)
            ));
        }
        let requests = self.version_requests(names)?;
        let digests = list_templates(self.name(), names)?;
        let queries = reg::queries(reg::SOURCE_CRATES_IO).ok_or("a sentry of an unknown source")?;
        let template = self.list_template(names)?;
        Ok((self.asked(ctx, requests, queries.concat(), seats, who, template, out)?, digests))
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
        who: &Proving,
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
        self.asked(ctx, vec![request], query, seats, who, template, out)
    }

    /// The question asking `requests` with `query`, of `seats`, proved by `who`, pinning the one of
    /// the sentry's keys the server presents ([`answer::presented_key`]), under the check the
    /// server's answers take and the limits its probe sets for this many requests
    /// ([`answer::keeper_probe`]); `template` the list digest the program expects.
    #[allow(clippy::too_many_arguments)]
    fn asked(
        &self,
        ctx: &Ctx,
        requests: Vec<pqtlsn_cli::notarize::Request>,
        query: Vec<u8>,
        seats: &[Address],
        who: &Proving,
        template: [u8; 32],
        out: &Out,
    ) -> Res<Question> {
        let spki = answer::presented_key(ctx, &requests[0].url, &self.keys())?;
        let probe = answer::keeper_probe(ctx, &requests, out)?;
        Ok(Question {
            limits: Some(probe.limits_for(requests.len())),
            requests,
            query,
            seats: seats.to_vec(),
            pool: who.pool(),
            seat_fee: None,
            deadline_slots: None,
            check: Some(probe.check()),
            spki_sha256: Some(spki),
            template: Some(template),
            sealed_to: None,
        })
    }

    /// The artifact of (crate, version), tracked first if it is not yet (the profile's keypair
    /// paying its rent).
    pub fn track(&self, ctx: &Ctx, krate: &str, version: &str, out: &Out) -> Res<Address> {
        let (art, track) = self.to_track(ctx, krate, version)?;
        if !track.is_empty() {
            send(ctx, "sentry_track", &track, out)?;
        }
        Ok(art)
    }

    /// The crates.io requests that read `names` ((crate, version)), one each, in order.
    fn version_requests(&self, names: &[(String, String)]) -> Res<Vec<pqtlsn_cli::notarize::Request>> {
        version_requests(&String::from_utf8_lossy(self.name()), names)
    }

    /// The registry's probe a keeper's readings go by ([`answer::keeper_probe`], made with the
    /// version `first` names twice, as a batch is sent, and kept for the process).
    fn version_probe(&self, ctx: &Ctx, first: &(String, String), out: &Out) -> Res<answer::Probe> {
        let r = self.version_requests(std::slice::from_ref(first))?.remove(0);
        answer::keeper_probe(ctx, &[r.clone(), r], out)
    }

    /// The memory a seat books for one session reading `names` (1 to `MAX_REQUESTS`) as
    /// [`Self::question`] asks them: under the probe's check and the limits it declares for that
    /// many ([`answer::booking`]).
    pub fn booking(&self, ctx: &Ctx, names: &[(String, String)], out: &Out) -> Res<usize> {
        let p = self.version_probe(ctx, &names[0], out)?;
        answer::booking(&self.version_requests(names)?, p.limits_for(names.len()), p.check(), p.suite)
    }

    /// How many of `names` (crates.io readings, in order) the next session of this sentry's keeper
    /// asks of a seat admitting `budget` bytes, within `bond` for a pool request ([`batch_size`]
    /// under the registry's probe), and at most `most` (what the seats asked take now,
    /// [`Budgets::most`]; at least one).
    pub fn batch_size(&self, ctx: &Ctx, names: &[(String, String)], budget: usize, most: usize, bond: Option<&PoolBond>, out: &Out) -> Res<usize> {
        let Some(first) = names.first() else { return Ok(0) };
        let p = self.version_probe(ctx, first, out)?;
        let requests = self.version_requests(names)?;
        if let Some(n) = batch_size(&p, &requests, budget, bond)? {
            return Ok(n.min(most.max(1)));
        }
        let booked = answer::booking(&requests[..1], p.limits_for(1), p.check(), p.suite)?;
        Err(match bond {
            Some(b) if booked <= budget => format!(
                "a pool request reading {} {} alone offers a seat fee whose bond is {} DREGG, more than the {} DREGG the provers it lists post (--prover-max-bond)",
                first.0,
                first.1,
                crate::out::dregg(b.bond(&p, &requests[..1])?),
                crate::out::dregg(b.max_bond)
            ),
            _ => format!(
                "a session reading {} {} books {} MiB, more than the {} MiB of the seat asked (--seat-memory-mib, or the profile's serve.memory_budget_mb for it)",
                first.0,
                first.1,
                booked >> 20,
                budget >> 20
            ),
        })
    }

    /// `names` cut into the batches [`Self::batch_size`] makes, in order, for a seat admitting
    /// `budget` bytes, at most `most` readings each, each within `bond` for a pool request.
    pub fn batches(
        &self,
        ctx: &Ctx,
        names: &[(String, String)],
        budget: usize,
        most: usize,
        bond: Option<&PoolBond>,
        out: &Out,
    ) -> Res<Vec<Range<usize>>> {
        let mut at = 0;
        let mut out_batches = Vec::new();
        while at < names.len() {
            let n = self.batch_size(ctx, &names[at..], budget, most, bond, out)?;
            out_batches.push(at..at + n);
            at += n;
        }
        Ok(out_batches)
    }

    /// `names` cut into a keeper's batches: each run of them that a request of this keeper's still
    /// holds open ([`Held`], of `held`) one batch, as that request asks it, so the keeper answers it
    /// again rather than paying for another ([`keep_batch`]); the readings between those runs cut
    /// as [`Self::batches`] cuts them.
    #[allow(clippy::too_many_arguments)]
    pub fn plan(
        &self,
        ctx: &Ctx,
        names: &[(String, String)],
        held: &[Held],
        budget: usize,
        most: usize,
        bond: Option<&PoolBond>,
        out: &Out,
    ) -> Res<Vec<Range<usize>>> {
        plan(names.len(), held, &|r| self.list_template(&names[r]), &mut |r: Range<usize>| {
            Ok(self.batches(ctx, &names[r.clone()], budget, most, bond, out)?.into_iter().map(|b| r.start + b.start..r.start + b.end).collect())
        })
    }

    /// The artifact of (crate, version), and the `Track` that creates it if it does not exist yet
    /// (nothing if it does), this key paying.
    pub fn to_track(&self, ctx: &Ctx, krate: &str, version: &str) -> Res<(Address, Vec<Instruction>)> {
        if !reg::valid_crate(krate.as_bytes()) || !reg::valid_version(version.as_bytes()) {
            return Err(format!("{krate} {version}: not a crate name and version the sentry reads"));
        }
        let art = self.ix.artifact(&self.at, krate, version);
        if ctx.chain.account(&art)?.is_some() {
            return Ok((art, Vec::new()));
        }
        Ok((art, vec![self.ix.track(ctx.keypair()?.address(), self.at, krate, version)]))
    }

    pub fn artifact_data(&self, ctx: &Ctx, art: &Address) -> Res<Vec<u8>> {
        let d = ctx.chain.owned("artifact", art, &self.ix.program)?;
        if !is_artifact(&d) {
            return Err(format!("{} is not an artifact", b58(art)));
        }
        Ok(d)
    }

    fn print(&self, out: &mut Out) {
        print_sentry(&self.at, &self.view(), out);
    }
}

/// The crates.io requests at `host` that read `names` ((crate, version)), one each, in order.
pub fn version_requests(host: &str, names: &[(String, String)]) -> Res<Vec<pqtlsn_cli::notarize::Request>> {
    names.iter().map(|(krate, version)| pqtlsn_cli::notarize::Request::get(&format!("https://{host}/api/v1/crates/{krate}/{version}"))).collect()
}

/// The template digests of one session's crates.io readings of `names` at `host`, in order, each
/// for its place in the list ([`reg::template_digest_at`]: every one before the last without
/// `Connection: close`, as the session sends them): what the request's list digest is made of and
/// what `Record`, `Fill` and `Flag` name a response by.
pub fn list_templates(host: &[u8], names: &[(String, String)]) -> Res<Vec<[u8; 32]>> {
    names
        .iter()
        .enumerate()
        .map(|(i, (k, v))| {
            reg::template_digest_at(&pqtlsn_crypto::keccak::Keccak256, reg::SOURCE_CRATES_IO, host, k.as_bytes(), v.as_bytes(), i + 1 == names.len())
                .ok_or_else(|| format!("{k} {v}: not a crate name and version the sentry reads"))
        })
        .collect()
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

/// Response `index` of the request `req` (account bytes `d`) as `Record`, `Fill` and `Flag` name it:
/// the list's per-request template digests from its template buffer (a pool request), or its
/// one digest (a request of one). A self request's list of more than one is not on-chain: the
/// keeper that made it names its responses as it reads them ([`read_checksums`]).
pub fn response_at(ctx: &Ctx, req: &Address, d: &[u8], index: usize) -> Res<At> {
    let ix = ctx.ix()?;
    let requester: Address = d[rq::REQUESTER..rq::REQUESTER + 32].try_into().expect("32");
    let results = ix.pdas.results(&requester, req);
    let n = usize::from(d[rq::N_REQUESTS]);
    let digests = if d[rq::MODE] == rq::MODE_POOL {
        let buffer = ctx.chain.owned("template buffer", &ix.pdas.template(&requester, req), &ctx.base())?;
        let list = rq::request_template(&pqtlsn_crypto::keccak::Keccak256, req, d, &buffer).ok_or("its template buffer does not hold its list")?;
        pqtlsn_tls::request::decode_templates(list).map_err(|e| e.to_string())?.iter().map(pqtlsn_tls::request::Request::digest).collect()
    } else if n == 1 {
        vec![d[rq::TEMPLATE..rq::TEMPLATE + 32].try_into().expect("32")]
    } else {
        return Err(format!("request {} is a self request of {n} requests: its list is not on-chain", b58(req)));
    };
    if index >= digests.len() {
        return Err(format!("request {} has {} responses, not {}", b58(req), digests.len(), index + 1));
    }
    Ok(At { index, digests, results })
}

/// Whether `d` is an artifact's bytes (its magic, the length its names and slots give).
#[must_use]
pub fn is_artifact(d: &[u8]) -> bool {
    d.len() >= A::NAMES && d[..8] == A::MAGIC && reg::names_len(d).zip(A::Slots::of(d)).is_some_and(|(n, s)| s.len(n) == d.len())
}

/// What a [`Then`] hands back for a concluded request: instructions that ride first in its settling
/// transaction, each part named (`lockfile_fill`), and the row's value for what it sent itself.
#[derive(Default)]
pub struct After {
    pub parts: Vec<(&'static str, Vec<Instruction>)>,
    pub value: Value,
}

/// A concluded request, as a [`Then`] reads it: its address, its answer, and for each response of
/// its list the [`At`] that `Record`, `Fill` and `Flag` name it by.
pub struct Read<'a> {
    pub request: Address,
    pub answer: &'a Answer,
    pub at: Vec<At>,
}

/// What [`read_checksums`] and [`read_batch`] do with a concluded request (FULFILLED, UNANSWERED or
/// NO_ANSWER with responses read whole) while it is open: what rides with its settlement (a
/// lockfile `Fill`, a yank's flag), and what it sends itself.
pub type Then<'a> = dyn FnMut(&Read<'_>, &Out) -> Res<After> + 'a;

/// A `then` that adds nothing.
pub fn nothing(_: &Read<'_>, _: &Out) -> Res<After> {
    Ok(After::default())
}

/// The bytes of records a crates.io version document took in the probe of 2026-12-12 (three
/// records, 2,970 to 3,028 B for three crates): what a checksum batch is sized by where no probe of
/// the keeper's own says otherwise (the default bounty).
pub const VERSION_RESPONSE: usize = 3_028;

/// The most crates.io readings one session asks when a response takes `per_response` bytes of
/// records: as many as the largest response limit holds ([`rq::MAX_BUFFER`]), at most
/// `MAX_REQUESTS`. At the 2,970 to 3,028 bytes a version document took on 2026-12-12, 21; the seat
/// asked admits fewer unless its budget holds them ([`Sentry::batch_size`]).
#[must_use]
pub fn checksum_batch(per_response: usize) -> usize {
    (rq::MAX_BUFFER as usize / per_response.max(1)).clamp(1, pqtlsn_tls::request::MAX_REQUESTS)
}

/// How many of `requests` (readings of one server, in order) one session asks of a seat admitting
/// `budget` bytes, the server probed `p`: at most [`checksum_batch`] of the bytes a response took in
/// the probe (as many as the largest response limit holds), and of those the most whose session the
/// seat takes ([`answer::booking`] under the probe's check and the limits it declares for that
/// many, [`answer::Probe::limits_for`]: the seat's own rule) and, for a pool request (`bond`), whose
/// bond a prover it lists posts ([`PoolBond`]). Of crates.io's version documents, 12 at a stock
/// seat's 4,096 MiB, and 21 at 6,144 MiB, self-proving. `None` when not even one fits.
pub fn batch_size(p: &answer::Probe, requests: &[pqtlsn_cli::notarize::Request], budget: usize, bond: Option<&PoolBond>) -> Res<Option<usize>> {
    let most = checksum_batch(p.bytes.div_ceil(p.responses.max(1))).min(requests.len());
    for n in (1..=most).rev() {
        if answer::booking(&requests[..n], p.limits_for(n), p.check(), p.suite)? <= budget
            && bond.map_or(Ok(true), |b| b.bond(p, &requests[..n]).map(|x| x <= b.max_bond))?
        {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// The fees of the request reading `requests` as a keeper asks them, the server probed `p`, as
/// `answer::create` offers them when none is named ([`answer::default_fees`] of `seat_floors`, a
/// prover's floor too for a pool request): [`answer::asked`] of its template list (a pool request
/// carries one; a self-proving request none), the probe's check, the limits it declares for that
/// many and the probe's suite. The one price a keeper's batch has: the bond a listed prover posts
/// for it ([`PoolBond::bond`]) and the default bounty (`lockfile::default_bounty`) are of these.
pub fn batch_fees(
    p: &answer::Probe,
    requests: &[pqtlsn_cli::notarize::Request],
    seat_floors: &[pqtlsn_sol_wire::fees::Floors],
    pool: bool,
) -> Res<(pqtlsn_sol_wire::fees::Floor, Option<pqtlsn_sol_wire::fees::Floor>)> {
    let template_len = if pool { pqtlsn_cli::notarize::Request::templates(requests)?.0.len() } else { 0 };
    let n = u8::try_from(requests.len()).map_err(|_| "more requests than a request lists")?;
    let asked = answer::asked(template_len, p.check(), n, p.limits_for(requests.len()), p.suite);
    Ok(answer::default_fees(seat_floors, pool, asked))
}

/// What a pool batch must stay within for the provers it lists to commit it: the bond a committing
/// prover posts under the check is the seat fee and its builders' share (`rq::bond`), and a prover
/// refuses a request whose bond is above its `max_bond` (`cli::prover::servable`), however good
/// its prover fee. A keeper that lists provers sizes its batches by the bond they post as well as
/// by the seat's memory; one that proves its own readings posts none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolBond {
    /// The floors of the seats the request lists: the seat fee the keeper's client offers is the
    /// highest of them (`answer::default_fees`).
    pub seat_floors: Vec<pqtlsn_sol_wire::fees::Floors>,
    /// The largest bond the listed provers post (`--prover-max-bond`, a stock prover's
    /// `max_bond` by default).
    pub max_bond: u64,
}

impl PoolBond {
    /// The bond a prover posts with its `Commit` of the pool request reading `requests` as the
    /// keeper asks them: the template list it carries, the probe's check, the limits it declares
    /// for that many and the probe's suite ([`answer::asked`], as `answer::create` prices it), its
    /// seat fee the one the client offers, and that fee's builders' share
    /// ([`answer::pool_bond`]).
    pub fn bond(&self, p: &answer::Probe, requests: &[pqtlsn_cli::notarize::Request]) -> Res<u64> {
        Ok(answer::pool_bond(batch_fees(p, requests, &self.seat_floors, true)?.0.total))
    }

    /// The terms a batch of a keeper proved by `who` asks of `seats` stays within: none when it
    /// proves its own readings, else the seats' floors as this profile knows them and `max_bond`.
    #[must_use]
    pub fn of(ctx: &Ctx, who: &Proving, seats: &[Address], max_bond: u64) -> Option<Self> {
        match who {
            Proving::Myself => None,
            Proving::Listed(_) => Some(Self { seat_floors: answer::seat_floors(ctx, seats), max_bond }),
        }
    }
}

/// `--prover-max-bond`: the bond a keeper assumes the provers it lists post at most.
#[derive(clap::Args, Clone, Copy, Debug)]
pub struct ProverMaxBond {
    /// The largest bond (DREGG) the provers a keeper's pool request lists post with a commitment:
    /// a batch whose seat fee and its builders' share exceed it is one none of them commits, so
    /// the keeper asks fewer readings in it. Default: a stock prover's `max_bond`. A keeper that
    /// proves its own readings posts no bond, and sizes its batches by the seat's memory alone.
    #[arg(long, value_parser = crate::out::parse_dregg)]
    pub prover_max_bond: Option<u64>,
}

impl ProverMaxBond {
    /// The bond assumed: as given, else a stock prover's `max_bond`
    /// ([`crate::profile::default_max_bond`]).
    #[must_use]
    pub fn get(self) -> u64 {
        self.prover_max_bond.unwrap_or(crate::profile::default_max_bond())
    }
}

/// The probe a keeper's crates.io readings are sized by where none of its own says otherwise: two
/// version documents of three records, [`VERSION_RESPONSE`] bytes each, ending with `close_notify`.
#[must_use]
pub fn version_probe_default() -> answer::Probe {
    answer::Probe {
        suite: pqtlsn_wire::table::Suite::ChaCha20Poly1305Sha256,
        spki: [0; 32],
        close_notify: true,
        requests: 2,
        responses: 2,
        records: 6,
        bytes: 2 * VERSION_RESPONSE,
    }
}

/// The batch a keeper at stock settings asks for readings of the longest crate name and version a
/// sentry takes, under [`version_probe_default`] declaring `suite`: [`batch_size`] at a stock seat's
/// [`pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB`] and, for a keeper that lists provers
/// (`listed`), the bond a stock prover posts at most ([`crate::profile::default_max_bond`], stock
/// seat floors): the probe, the readings (the batch is their first `n`) and `n`. Self-proving, 12
/// under either suite (the seat's memory cuts it); listing provers, 10 under AES-128-GCM and 7 under
/// ChaCha20-Poly1305 (the bond cuts it). A keeper's outlay per reading is its batch's escrow over its readings, the most
/// at the smallest batch: what a default bounty is priced at (`lockfile::default_bounty`).
#[must_use]
pub fn stock_batch(suite: pqtlsn_wire::table::Suite, listed: bool) -> (answer::Probe, Vec<pqtlsn_cli::notarize::Request>, usize) {
    let url = format!("https://crates.io/api/v1/crates/{}/{}", "a".repeat(A::MAX_CRATE), "1".repeat(A::MAX_VERSION));
    let requests = vec![pqtlsn_cli::notarize::Request::get(&url).expect("a crates.io URL"); pqtlsn_tls::request::MAX_REQUESTS];
    let stock = usize::try_from(pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB).unwrap_or(usize::MAX) << 20;
    let p = answer::Probe { suite, ..version_probe_default() };
    let bond = listed.then(|| PoolBond { seat_floors: vec![pqtlsn_sol_wire::fees::Floors::SEAT], max_bond: crate::profile::default_max_bond() });
    let n = batch_size(&p, &requests, stock, bond.as_ref()).ok().flatten().expect("a stock seat admits a crates.io reading");
    (p, requests, n)
}

/// `--seat-memory-mib`: the budget a keeper sizes its batches by for a seat whose budget it does not
/// know.
#[derive(clap::Args, Clone, Copy, Debug)]
pub struct SeatMemory {
    /// The memory budget (MiB) of a seat this profile does not run: a keeper's batch is as many
    /// readings as one session of such a seat admits (`pqtlsn_mpc::daemon::session_memory`, the
    /// seat's own rule). A seat the profile runs is sized by its `serve.memory_budget_mb`; a seat
    /// that refuses a batch as never fitting its budget is asked smaller ones from then on.
    #[arg(long, default_value_t = pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB, value_parser = clap::value_parser!(u64).range(1..))]
    pub seat_memory_mib: u64,
}

/// The memory budgets of the seats a keeper asks, as it knows them: a seat publishes none, so it is
/// the profile's `serve.memory_budget_mb` for a seat this operator runs, else the keeper's
/// `--seat-memory-mib` (a stock seat's by default), and below the least booking a seat refused as
/// never fitting. Nothing a seat sends says how much of that budget is free (the sessions it runs
/// and the prepared sessions it holds take theirs): a seat that refuses a session as busy is backed
/// off from, and asked smaller batches ([`Busy`]).
#[derive(Clone, Debug)]
pub struct Budgets {
    assumed: usize,
    /// Seats that refused a session as never fitting their budget, with the least booking refused.
    refused: HashMap<Address, usize>,
    /// Seats that refused a session at their session cap or memory budget.
    busy: HashMap<Address, Busy>,
}

/// How a keeper backs off from a seat that refused a session at its session cap or memory budget
/// (`pqtlsn_mpc::daemon::BUSY`): it is not asked for a while, and a new batch for it holds fewer
/// readings, down to one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Busy {
    /// The most readings a new batch for the seat holds: half of the refused batch's, at least one;
    /// one more for each session it serves, until no cap is left ([`MAX_REQUESTS`]).
    readings: usize,
    /// The seat is not asked before this.
    until: Instant,
    /// What its last refusal made the keeper wait: the next waits twice that, at most
    /// [`BUSY_WAIT_MOST`]; none once it serves, so the next refusal waits [`BUSY_WAIT`].
    wait: Duration,
}

/// The wait after a seat's first refusal as busy.
pub const BUSY_WAIT: Duration = Duration::from_secs(60);
/// The longest wait after a seat's refusals as busy (the fifth in a row).
pub const BUSY_WAIT_MOST: Duration = Duration::from_secs(960);
const MAX_REQUESTS: usize = pqtlsn_tls::request::MAX_REQUESTS;

impl Budgets {
    #[must_use]
    pub fn new(m: SeatMemory) -> Self {
        Self {
            assumed: usize::try_from(m.seat_memory_mib).unwrap_or(usize::MAX).saturating_mul(1 << 20),
            refused: HashMap::new(),
            busy: HashMap::new(),
        }
    }

    /// Bytes `seat` admits a session of, as far as this keeper knows.
    #[must_use]
    pub fn of(&self, ctx: &Ctx, seat: &Address) -> usize {
        let named = answer::seat_entry(ctx, seat)
            .and_then(|(_, e)| e.serve.as_ref())
            .map(|s| usize::try_from(s.memory_budget_mb.unwrap_or(pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB)).unwrap_or(usize::MAX) << 20);
        let known = named.unwrap_or(self.assumed);
        self.refused.get(seat).map_or(known, |&b| known.min(b - 1))
    }

    /// The least of `seats`' budgets: any of them may serve a request that lists them all, so its
    /// session must fit each. With no seat, the assumed one.
    #[must_use]
    pub fn least(&self, ctx: &Ctx, seats: &[Address]) -> usize {
        seats.iter().map(|s| self.of(ctx, s)).min().unwrap_or(self.assumed)
    }

    /// The most readings a new batch for `seats` holds now: the least that a seat of them that
    /// refused as busy takes ([`Busy`]), else [`MAX_REQUESTS`].
    #[must_use]
    pub fn most(&self, seats: &[Address]) -> usize {
        seats.iter().filter_map(|s| self.busy.get(s)).map(|b| b.readings).min().unwrap_or(MAX_REQUESTS)
    }

    /// How long `seat` is still backed off from at `now` (`None`: it may be asked).
    #[must_use]
    pub fn waiting(&self, seat: &Address, now: Instant) -> Option<Duration> {
        self.busy.get(seat).and_then(|b| b.until.checked_duration_since(now)).filter(|d| !d.is_zero())
    }

    /// The seats of `seats` asked at `now` for a session booking `booked` bytes of `readings`
    /// readings (`None`: a held request's, whatever its size, [`Held`]): not backed off from,
    /// their budget admitting it, and a new batch no larger than a seat that refused as busy takes.
    #[must_use]
    pub fn asking(&self, ctx: &Ctx, seats: &[Address], booked: usize, readings: Option<usize>, now: Instant) -> Vec<Address> {
        seats
            .iter()
            .copied()
            .filter(|s| {
                self.waiting(s, now).is_none()
                    && self.of(ctx, s) >= booked
                    && readings.is_none_or(|n| self.busy.get(s).is_none_or(|b| n <= b.readings))
            })
            .collect()
    }

    /// Of `seats`, those `error` (a failed request's, its per-seat causes `seat <address>: ...` as
    /// [`answer::attempt`] gives them) names with a cause `is` holds of; every seat when it names
    /// none and `is` holds of it whole.
    fn named(error: &str, seats: &[Address], is: impl Fn(&str) -> bool) -> Vec<Address> {
        if !is(error) {
            return Vec::new();
        }
        let cause = |s: &Address| {
            let tag = format!("seat {}: ", b58(s));
            let at = error.find(&tag)? + tag.len();
            let rest = &error[at..];
            Some(&rest[..rest.find("; seat ").unwrap_or(rest.len())])
        };
        let named: Vec<Address> = seats.iter().copied().filter(|s| cause(s).is_some()).collect();
        if named.is_empty() {
            seats.to_vec()
        } else {
            named.into_iter().filter(|s| cause(s).is_some_and(&is)).collect()
        }
    }

    /// Learn from `error` (as [`Self::named`] reads it) which of `seats` refused a session of
    /// `booked` bytes as never fitting its budget (`pqtlsn_mpc::daemon::SESSION_BEYOND_MEMORY` or
    /// `RESPONSE_LIMIT_BEYOND_MEMORY`). The seats learned.
    pub fn refused(&mut self, error: &str, seats: &[Address], booked: usize) -> Vec<Address> {
        use pqtlsn_mpc::daemon::{RESPONSE_LIMIT_BEYOND_MEMORY_WHY, SESSION_BEYOND_MEMORY_WHY};
        let learned = Self::named(error, seats, |t| t.contains(SESSION_BEYOND_MEMORY_WHY) || t.contains(RESPONSE_LIMIT_BEYOND_MEMORY_WHY));
        for s in &learned {
            let b = self.refused.entry(*s).or_insert(booked);
            *b = (*b).min(booked);
        }
        learned
    }

    /// Learn from `error` (as [`Self::named`] reads it) which of `seats` refused a batch of
    /// `readings` readings at `now` as busy (`pqtlsn_mpc::daemon::BUSY_WHY`): each is backed off
    /// from ([`Busy`]). The seats learned, with the most readings a new batch for each holds and
    /// how long it is not asked.
    pub fn busy(&mut self, error: &str, seats: &[Address], readings: usize, now: Instant) -> Vec<(Address, usize, Duration)> {
        let learned = Self::named(error, seats, |t| t.contains(pqtlsn_mpc::daemon::BUSY_WHY));
        learned
            .into_iter()
            .map(|s| {
                let b = self.busy.entry(s).or_insert(Busy { readings: MAX_REQUESTS, until: now, wait: Duration::ZERO });
                b.readings = b.readings.min((readings / 2).max(1));
                b.wait = if b.wait.is_zero() { BUSY_WAIT } else { b.wait.saturating_mul(2).min(BUSY_WAIT_MOST) };
                b.until = now + b.wait;
                (s, b.readings, b.wait)
            })
            .collect()
    }

    /// `seat` served a session: a seat backed off from takes one more reading in a new batch (and
    /// none fewer than [`MAX_REQUESTS`] is no cap at all), and its next refusal as busy waits
    /// [`BUSY_WAIT`] again.
    pub fn served(&mut self, seat: &Address) {
        if let Some(b) = self.busy.get_mut(seat) {
            b.readings += 1;
            b.wait = Duration::ZERO;
            if b.readings >= MAX_REQUESTS {
                self.busy.remove(seat);
            }
        }
    }
}

/// A request of this keeper's key that is OPEN and unanswered (never committed, or reopened) and
/// may not settle yet: its escrow and rent are held until its deadline whatever the keeper does, so
/// a later batch of the same readings answers it again rather than paying for another
/// ([`keep_batch`]). A seat that refuses its session at the hello leaves it so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub request: Address,
    /// The template digest it names (its list's, [`Sentry::list_template`]).
    pub template: [u8; 32],
    /// Its requests: the readings of its batch.
    pub n: usize,
    /// The seats it lists, struck ones left out.
    pub seats: Vec<Address>,
    /// The provers a pool request lists (`None`: self-proving).
    pub provers: Option<Vec<Address>>,
    pub deadline: u64,
    /// A session may still start before its deadline ([`answer::session_slots`]).
    pub answerable: bool,
}

impl Held {
    /// The request at `at` (account bytes `d`), if it is one of `me`'s held at `slot`.
    fn read(at: Address, d: &[u8], me: &Address, slot: u64) -> Option<Self> {
        if !rq::is_request(d) || d[rq::REQUESTER..rq::REQUESTER + 32] != me[..] || d[rq::STATE] != rq::OPEN || d[rq::SETTLED] != 0 {
            return None;
        }
        // Past its deadline (or with every seat struck) it settles now: the sweep's, not held.
        if !crate::finish::settles_from(d).is_some_and(|from| slot <= from) {
            return None;
        }
        let deadline = u64::from_le_bytes(d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().ok()?);
        Some(Self {
            request: at,
            template: d[rq::TEMPLATE..rq::TEMPLATE + 32].try_into().ok()?,
            n: usize::from(d[rq::N_REQUESTS]),
            seats: rq::seats(d)?.iter().copied().filter(|s| !rq::struck(d, s)).collect(),
            provers: (d[rq::MODE] == rq::MODE_POOL).then(|| rq::provers(d).unwrap_or_default().to_vec()),
            deadline,
            answerable: slot.saturating_add(answer::session_slots(d[rq::N_REQUESTS])) < deadline,
        })
    }

    /// Who answers it: this key, or the provers it lists.
    #[must_use]
    pub fn proving(&self) -> Proving {
        self.provers.clone().map_or(Proving::Myself, Proving::Listed)
    }
}

/// This key's held requests ([`Held`]), only those naming `template` when it is given.
fn held_requests(ctx: &Ctx, template: Option<&[u8; 32]>) -> Res<Vec<Held>> {
    let me = ctx.keypair()?.address();
    let mut filters = vec![
        json!({"memcmp": {"offset": 0, "bytes": pqtlsn_sol_seat::chain::base58(&rq::MAGIC)}}),
        json!({"memcmp": {"offset": rq::REQUESTER, "bytes": b58(&me)}}),
    ];
    if let Some(t) = template {
        filters.push(json!({"memcmp": {"offset": rq::TEMPLATE, "bytes": b58(t)}}));
    }
    let slot = ctx.chain.slot()?;
    Ok(ctx.chain.program_accounts(&ctx.base(), Value::Array(filters))?.into_iter().filter_map(|(at, d)| Held::read(at, &d, &me, slot)).collect())
}

/// Every request this key holds ([`Held`]): what a keeper's batches are cut around ([`Sentry::plan`]).
pub fn held_all(ctx: &Ctx) -> Res<Vec<Held>> {
    held_requests(ctx, None)
}

/// The request this key holds that names `template`, if any (one a session may still start for
/// first).
pub fn held_for(ctx: &Ctx, template: &[u8; 32]) -> Res<Option<Held>> {
    let mut held = held_requests(ctx, Some(template))?;
    held.sort_by_key(|h| !h.answerable);
    Ok(held.into_iter().next())
}

/// The batches of `len` readings, in order: each run that is the list of a request in `held` (by
/// its template, `template` of the run's range) one batch; the readings between such runs cut by
/// `cut`.
pub fn plan(
    len: usize,
    held: &[Held],
    template: &dyn Fn(Range<usize>) -> Res<[u8; 32]>,
    cut: &mut dyn FnMut(Range<usize>) -> Res<Vec<Range<usize>>>,
) -> Res<Vec<Range<usize>>> {
    let mut sizes: Vec<usize> = held.iter().map(|h| h.n).filter(|&n| n > 0).collect();
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    sizes.dedup();
    let (mut batches, mut run, mut i) = (Vec::new(), 0, 0);
    while i < len {
        let mut found = None;
        for &n in sizes.iter().filter(|&&n| i + n <= len) {
            let t = template(i..i + n)?;
            if held.iter().any(|h| h.n == n && h.template == t) {
                found = Some(n);
                break;
            }
        }
        match found {
            Some(n) => {
                if run < i {
                    batches.extend(cut(run..i)?);
                }
                batches.push(i..i + n);
                i += n;
                run = i;
            }
            None => i += 1,
        }
    }
    if run < len {
        batches.extend(cut(run..len)?);
    }
    Ok(batches)
}

/// The crates.io readings of `names` (1 to `MAX_REQUESTS` (crate, version)) from any of `seats`
/// under sentry `s`, one request each in one session (the request lists the seats; the first that
/// serves a session is the readings' seat), proved by `who`: the artifacts tracked first if new
/// (one in the request's creating transaction, more in their own), the request created and
/// answered in this process (self-proving) or by a prover it lists (a pool request this key
/// follows to its conclusion, [`answer::awaited`]), or `held`, this key's own request of the same
/// readings still open ([`Held`]), answered again; `then` run while it is open, then each response
/// read whole recorded in its artifact, what `then` adds, and the request's settlement and close
/// ([`settle`]). A response not read whole (a cut, an over-limit stream) records nothing: the
/// keeper asks for it again. A first-listed prover that does not commit within its window is
/// passed over by this process for an hour ([`crate::sentry::avoid`]), and a request no listed
/// prover commits is left to expire ([`crate::finish::sweep`]). The row: `line`
/// (prose), request, its seat and prover, state, values, the records' outcomes.
#[allow(clippy::too_many_arguments)]
pub fn read_checksums(
    ctx: &Ctx,
    s: &Sentry,
    names: &[(String, String)],
    seats: &[Address],
    who: &Proving,
    held: Option<Address>,
    then: &mut Then<'_>,
    out: &Out,
) -> Res<Value> {
    let mut arts = Vec::new();
    let mut tracks = Vec::new();
    for (k, v) in names {
        let (art, track) = s.to_track(ctx, k, v)?;
        arts.push(art);
        tracks.extend(track);
    }
    // One `Track` rides in the request's creating transaction; more go first, a few a transaction.
    let lead = if tracks.len() <= 1 {
        tracks
    } else {
        for chunk in tracks.chunks(4) {
            send(ctx, "sentry_track", chunk, out)?;
        }
        Vec::new()
    };
    let (q, digests) = s.question(ctx, names, seats, who, out)?;
    let mut row = asked(ctx, s, q, &digests, who, held, &arts, &lead, then, out)?;
    row["entries"] = names.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().into();
    Ok(row)
}

/// One OSV batch reading of `names` in `ranges` from any of `seats` under the OSV sentry `s`,
/// proved by `who`, `then` run while the request is open (a lockfile `Sweep` and flags), the request
/// settled and closed; as [`read_checksums`].
#[allow(clippy::too_many_arguments)]
pub fn read_batch(
    ctx: &Ctx,
    s: &Sentry,
    names: &[(String, String)],
    ranges: &reg::Ranges,
    seats: &[Address],
    who: &Proving,
    then: &mut Then<'_>,
    out: &Out,
) -> Res<Value> {
    let q = s.batch_question(ctx, names, ranges, seats, who, out)?;
    let template = q.template.ok_or("an OSV batch names its template")?;
    asked(ctx, s, q, &[template], who, None, &[], &[], then, out)
}

/// The request `req` settled and closed with `parts` first in the same transaction (when one
/// transaction carries them all: [`crate::finish::finish_with`] decides by size). A refused part
/// refuses that transaction, and nothing of it lands: then each part goes alone, and the
/// settlement after them, so one refused part costs no other its effect. Each part's outcome, in
/// order: its landing line or its refusal.
pub fn settle(ctx: &Ctx, req: &Address, parts: &[(&'static str, Vec<Instruction>)], out: &Out) -> Res<Vec<String>> {
    let lead: Vec<Instruction> = parts.iter().flat_map(|(_, ixs)| ixs.iter().cloned()).collect();
    let what = parts.iter().map(|(w, _)| *w).collect::<Vec<_>>().join("+");
    match crate::finish::finish_with(ctx, req, (&what, &lead), out) {
        Ok(landed) => {
            let line = landed.iter().map(Landed::line).collect::<Vec<_>>().join("; ");
            Ok(parts.iter().map(|_| format!("with the settlement: {line}")).collect())
        }
        Err(e) if !parts.is_empty() && ctx.chain.account(req)?.is_some() => {
            out.note(format!("request {}: the settlement with {what} was refused ({e}); each alone", b58(req)));
            let each = parts.iter().map(|(w, ixs)| send(ctx, w, ixs, out).map_or_else(|x| format!("refused: {x}"), |l| l.line())).collect();
            crate::finish::finish(ctx, req, out)?;
            Ok(each)
        }
        Err(e) => Err(e),
    }
}

/// A keeper's request for `q`, answered by `who`: `held`, this key's own request of the same
/// readings still open ([`Held`]), answered again, or else a new one, its create transaction led
/// by `lead`. A request that fails and is still OPEN is left open: its escrow is held until its
/// deadline either way, and the keeper answers it again rather than paying for another
/// ([`keep_batch`]); this key's expired ones are settled and closed by the sweep
/// ([`crate::finish::sweep`]). One that fails otherwise is settled and closed if it may be.
pub fn keeper_answer(ctx: &Ctx, q: &Question, held: Option<Address>, lead: &[Instruction], who: &Proving, out: &Out) -> Res<(Address, Answer)> {
    crate::finish::sweep(ctx, out)?;
    let req = match held {
        Some(r) => {
            out.note(format!("request {}: this key's own, still OPEN for these readings: answered again, not made anew", b58(&r)));
            r
        }
        None => answer::create_with(ctx, q, lead, out)?.request,
    };
    match who.answer(ctx, &req, q, out) {
        Ok(a) => Ok((req, a)),
        Err(e) => {
            let d = crate::finish::request(ctx, &req)?;
            let slot = ctx.chain.slot()?;
            if d[rq::STATE] == rq::OPEN && crate::finish::settles_from(&d).is_some_and(|from| slot <= from) {
                return Err(format!(
                    "request {} failed: {e}; it stays OPEN until its deadline (slot {}), and this keeper answers it again rather than making another",
                    b58(&req),
                    u64::from_le_bytes(d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().expect("8"))
                ));
            }
            Err(match crate::finish::finish(ctx, &req, out) {
                Ok(_) => format!("request {} failed: {e}", b58(&req)),
                Err(f) => format!("request {} failed: {e}; its settlement failed too: {f}", b58(&req)),
            })
        }
    }
}

/// Ask `q` (its create transaction led by `lead`; `digests` its requests' template digests), or
/// answer `held` again ([`keeper_answer`]), and conclude it: [`read_checksums`] and
/// [`read_batch`]; with `arts` (one per request), each response read whole is recorded in its
/// artifact.
#[allow(clippy::too_many_arguments)]
fn asked(
    ctx: &Ctx,
    s: &Sentry,
    q: Question,
    digests: &[[u8; 32]],
    who: &Proving,
    held: Option<Address>,
    arts: &[Address],
    lead: &[Instruction],
    then: &mut Then<'_>,
    out: &Out,
) -> Res<Value> {
    let osv = arts.is_empty();
    let (req, ans) = keeper_answer(ctx, &q, held, lead, who, out)?;
    let me = ctx.keypair()?.address();
    let results = ctx.ix()?.pdas.results(&me, &req);
    let read = Read { request: req, answer: &ans, at: (0..digests.len()).map(|index| At { index, digests: digests.to_vec(), results }).collect() };
    // Each response read whole, recorded in its artifact.
    let records: Vec<(&'static str, Vec<Instruction>)> = arts
        .iter()
        .zip(&read.at)
        .zip(&ans.responses)
        .filter(|(_, r)| r.is_some())
        .map(|((art, at), _)| ("sentry_record", vec![s.ix.record(me, s.at, *art, req, at)]))
        .collect();
    let after = if ans.responses.iter().any(Option::is_some) { then(&read, out) } else { Ok(After::default()) };
    let (mut parts, then_v) = match after {
        Ok(a) => (a.parts, Ok(a.value)),
        Err(e) => (Vec::new(), Err(e)),
    };
    let names: Vec<&str> = parts.iter().map(|(w, _)| *w).collect();
    let n_records = records.len();
    parts.splice(0..0, records);
    let outcomes = match settle(ctx, &req, &parts, out) {
        Ok(o) => o,
        Err(e) => return Err(format!("request {} was read, but its settlement failed: {e}", b58(&req))),
    };
    let then_v = then_v.map_err(|e| format!("request {} failed: {e}", b58(&req)))?;
    let (recorded, rest) = outcomes.split_at(n_records);
    let refused = recorded.iter().filter(|r| r.starts_with("refused")).count();
    let values: Vec<Value> = ans.values.iter().map(|v| v.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()).into()).collect();
    let alarms: Vec<u8> = arts.iter().map(|art| s.artifact_data(ctx, art).ok().and_then(|d| d.get(A::ALARM).copied()).unwrap_or(0)).collect();
    let mut line = format!("request {} {} seat {}", b58(&req), ans.state_name, b58(&ans.seat));
    if *who != Proving::Myself {
        line.push_str(&format!(" prover {}", b58(&ans.submitter)));
    }
    if !osv {
        line.push_str(&format!("  recorded {}/{}", n_records - refused, arts.len()));
    }
    if let Some(a) = alarms.iter().find(|&&a| a != 0) {
        line.push_str(&format!("  ALARM {}", alarm_name(*a)));
    }
    let with: serde_json::Map<String, Value> = names.iter().zip(rest).map(|(w, o)| ((*w).to_string(), Value::from(o.clone()))).collect();
    let row = json!({
        "line": line, "source": if osv { "osv" } else { "crates.io" },
        "request": b58(&req), "seat": b58(&ans.seat), "prover": b58(&ans.submitter), "state": ans.state_name, "values": values,
        "responses": ans.json()["responses"].clone(), "date_unix": ans.date_unix, "recorded": recorded, "alarms": alarms, "then": then_v,
        "with_settlement": with, "session_s": ans.session_s,
    });
    if refused > 0 {
        return Err(format!("request {} {} but {refused} of its records were refused: {}", b58(&req), ans.state_name, recorded.join("; ")));
    }
    Ok(row)
}

/// `sentry keep`: every listed version, every round, of the seat named or of seats the sentry
/// accepts, chosen afresh for each session; the versions read in batches of as many as one
/// session's buffer holds ([`checksum_batch`], sized by the registry's probe) and the seats asked
/// admit ([`Sentry::batch_size`]).
struct ListKeeper<'a> {
    ctx: &'a Ctx,
    sentry: Sentry,
    seat: Option<Address>,
    list: Vec<(String, String)>,
    budgets: Budgets,
    /// The bond the provers its pool requests list post at most ([`ProverMaxBond`]).
    max_bond: u64,
}

impl ListKeeper<'_> {
    /// The seats a session is asked of now: the one named, or those the sentry accepts.
    fn seats(&self) -> Res<Vec<Address>> {
        match self.seat {
            Some(s) => Ok(vec![s]),
            None => self.sentry.seats_to_ask(self.ctx, None, &[]),
        }
    }
}

impl Keeper for ListKeeper<'_> {
    type Entry = Vec<(String, String)>;
    /// A registry's versions change rarely: an hour between rounds unless told otherwise.
    const EVERY_S: u64 = 3_600;
    /// crates.io asks API clients for at most one request a second: a batch sends its own one a
    /// second, and the next batch starts a second after it ends.
    const ENTRY_GAP: Duration = Duration::from_secs(1);

    fn wanted(&mut self, out: &Out) -> Res<Vec<Vec<(String, String)>>> {
        crate::finish::sweep(self.ctx, out)?;
        if self.list.is_empty() {
            return Ok(Vec::new());
        }
        let seats = self.seats()?;
        let (budget, most) = (self.budgets.least(self.ctx, &seats), self.budgets.most(&seats));
        // Proved by this key, or by the provers the sentry lists (whichever of them `work` names,
        // the same lists decide which): a pool batch is sized by their bond too.
        let who = crate::sentry::proving(&self.ctx.keypair()?.address(), &[self.sentry.lists().flat().accept()], &|_: &Address| None)?;
        let bond = PoolBond::of(self.ctx, &who, &seats, self.max_bond);
        let held = held_all(self.ctx)?;
        Ok(self.sentry.plan(self.ctx, &self.list, &held, budget, most, bond.as_ref(), out)?.into_iter().map(|r| self.list[r].to_vec()).collect())
    }

    fn label(&self, names: &Vec<(String, String)>) -> String {
        batch_label(names)
    }

    fn work(&mut self, names: Vec<(String, String)>, out: &Out) -> Res<Value> {
        let (ctx, sentry, named) = (self.ctx, &self.sentry, self.seat);
        let batch = KeptBatch { template: sentry.list_template(&names)?, readings: names.len(), booked: sentry.booking(ctx, &names, out)? };
        let chosen = || match named {
            Some(s) => Ok(vec![s]),
            None => sentry.seats_to_ask(ctx, None, &[]),
        };
        let ask = |seats: &[Address], held: Option<&Held>| {
            let who = match held {
                Some(h) => h.proving(),
                None => {
                    let l = sentry.lists().flat();
                    crate::sentry::proving(&ctx.keypair()?.address(), &[l.accept()], &|p: &Address| crate::sentry::last_commit_slot(ctx, p))?
                }
            };
            read_checksums(ctx, sentry, &names, seats, &who, held.map(|h| h.request), &mut nothing, out)
        };
        keep_batch(ctx, &mut self.budgets, &batch, chosen, ask, out)
    }
}

/// A batch of a keeper's readings: its list's template digest ([`Sentry::list_template`]), how
/// many readings, and the bytes a seat books for its session ([`Sentry::booking`]).
#[derive(Clone, Copy, Debug)]
pub struct KeptBatch {
    pub template: [u8; 32],
    pub readings: usize,
    pub booked: usize,
}

/// One batch, as both keepers ask it (`sentry keep`, `lockfile keep`). A request of this keeper's
/// still open for the same readings ([`held_for`]) is answered again, through the seats it lists,
/// rather than another paid for while its escrow is held anyway; one too near its deadline for a
/// session is waited out (the sweep settles it after its deadline, and a later round asks anew).
/// Otherwise `chosen()` are the seats a new request would list. Of those, the ones asked are those
/// `budgets` lets the keeper ask now ([`Budgets::asking`]); when every one is backed off from, the
/// row says so and nothing is asked. `ask` asks them (with the held request, if any): from its
/// failure `budgets` learns the seats that refused the session as busy or as never fitting
/// ([`learned`]), from its success the seat that served (its row's `seat`).
pub fn keep_batch(
    ctx: &Ctx,
    budgets: &mut Budgets,
    batch: &KeptBatch,
    chosen: impl FnOnce() -> Res<Vec<Address>>,
    ask: impl FnOnce(&[Address], Option<&Held>) -> Res<Value>,
    out: &Out,
) -> Res<Value> {
    let held = held_for(ctx, &batch.template)?;
    if let Some(h) = held.as_ref().filter(|h| !h.answerable) {
        return Ok(json!({
            "line": format!(
                "request {} of these readings is OPEN until its deadline (slot {}), too near it for a session: they are asked again once it settles",
                b58(&h.request),
                h.deadline
            ),
            "request": b58(&h.request), "skipped": true,
        }));
    }
    let listed = match &held {
        Some(h) => h.seats.clone(),
        None => chosen()?,
    };
    let now = Instant::now();
    let seats = budgets.asking(ctx, &listed, batch.booked, held.is_none().then_some(batch.readings), now);
    if seats.is_empty() {
        let waits: Vec<String> =
            listed.iter().filter_map(|s| budgets.waiting(s, now).map(|d| format!("seat {} for {} s more", b58(s), d.as_secs().max(1)))).collect();
        if !listed.is_empty() && waits.len() == listed.len() {
            let mut row = json!({"line": format!("backing off ({}): it refused a session at its session cap or memory budget", waits.join(", ")), "skipped": true});
            if let Some(h) = &held {
                row["request"] = b58(&h.request).into();
            }
            return Ok(row);
        }
        return Err(format!(
            "no seat asked admits this batch's session now ({} readings, {} MiB; the least budget among them {} MiB): the next round's batches are sized for them",
            batch.readings,
            batch.booked >> 20,
            budgets.least(ctx, &listed) >> 20
        ));
    }
    match ask(&seats, held.as_ref()) {
        Ok(row) => {
            if let Some(s) = row["seat"].as_str().and_then(|s| crate::net::addr("seat", s).ok()) {
                budgets.served(&s);
            }
            Ok(row)
        }
        Err(e) => Err(learned(budgets, e, &seats, batch, out)),
    }
}

/// A batch's failure `e`, from which `budgets` learns the seats of `seats` that refused its session
/// as never fitting (the next round's batches to them sized below it) or as busy (backed off from,
/// and asked smaller batches), each said.
pub fn learned(budgets: &mut Budgets, e: String, seats: &[Address], batch: &KeptBatch, out: &Out) -> String {
    for s in budgets.refused(&e, seats, batch.booked) {
        out.note(format!(
            "seat {} refused a session of {} MiB as beyond its whole memory budget: its batches are sized below that from now on",
            b58(&s),
            batch.booked >> 20
        ));
    }
    for (s, most, wait) in budgets.busy(&e, seats, batch.readings, Instant::now()) {
        out.note(format!(
            "seat {} refused a session of {} readings at its session cap or memory budget: not asked for {} s, and a new batch for it holds at most {most} until it serves one",
            b58(&s),
            batch.readings,
            wait.as_secs()
        ));
    }
    e
}

/// A batch's name in a keeper's row: `itoa 1.0.19` for one, `itoa 1.0.19 and 20 more` for more.
#[must_use]
pub fn batch_label(names: &[(String, String)]) -> String {
    match names {
        [] => String::new(),
        [(k, v)] => format!("{k} {v}"),
        [(k, v), rest @ ..] => format!("{k} {v} and {} more", rest.len()),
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
        "image": r.appraisal.map(|a| hex(&a.image)),
        "platform": r.appraisal.map(|a| hex(&a.platform)),
    })
}

/// The lists in words and JSON.
pub fn print_lists(l: &Lists, out: &mut Out) {
    let seats: Vec<String> = l.seats.iter().map(b58).collect();
    let images: Vec<String> = l.images.iter().map(|m| hex(m)).collect();
    let platforms: Vec<String> = l.platforms.iter().map(|m| hex(m)).collect();
    let provers: Vec<String> = l.provers.iter().map(b58).collect();
    out.line(format!("  seats by address: {}", if seats.is_empty() { "none".into() } else { seats.join(" ") }));
    if !images.is_empty() {
        out.line(format!(
            "  any attested seat running an image of {} on a platform of {} (TCB {}, evaluation >= {}, TCB date >= {})",
            images.join(" "),
            platforms.join(" "),
            if l.floors.max_status == 0 { "UpToDate" } else { "UpToDate or SWHardeningNeeded" },
            l.floors.min_tcb_eval,
            l.floors.min_tcb_date
        ));
    }
    out.line(format!("  provers: {}", if provers.is_empty() { "anyone (a reading is as good as its seat alone)".into() } else { provers.join(" ") }));
    out.set("seats", seats);
    out.set("images", images);
    out.set("platforms", platforms);
    out.set("floors", json!({"max_status": l.floors.max_status, "min_tcb_eval": l.floors.min_tcb_eval, "min_tcb_date": l.floors.min_tcb_date}));
    out.set("provers", provers);
}

fn print_sentry(at: &Address, v: &reg::SentryView<'_>, out: &mut Out) {
    let name = String::from_utf8_lossy(v.name()).into_owned();
    let source = if v.source() == reg::SOURCE_OSV { "osv" } else { "crates.io" };
    let keys: Vec<String> = v.spkis().chunks_exact(32).map(hex).collect();
    let max_age = v.max_age();
    let admin = v.admin();
    out.line(format!("sentry {} reads {name} ({source}), admin {}", b58(at), b58(&admin)));
    out.line(format!("  server keys spki-sha256 {}", keys.join(", ")));
    print_lists(&Lists::of(&v.accept()), out);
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
    let how = r.appraisal.map_or(String::new(), |a| format!(" (attested, image {}… on platform {}…)", &hex(&a.image)[..12], &hex(&a.platform)[..12]));
    format!("from seat {}{how}, proved by {}", b58(&r.seat), b58(&r.submitter))
}

/// Print the account at `address` if it is one of the sentry program's (by its magic); false if not.
pub fn describe(_ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    if let Some(v) = reg::SentryView::new(data) {
        print_sentry(address, &v, out);
    } else if is_artifact(data) {
        print_artifact(address, data, out);
    } else {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    /// A checksum batch holds at most as many version documents as the largest response limit
    /// does, at most 32: 21 at the 3,028 bytes measured.
    #[test]
    fn a_checksum_batch_fills_at_most_the_largest_buffer() {
        assert_eq!(super::checksum_batch(super::VERSION_RESPONSE), 21);
        assert_eq!(super::checksum_batch(1), 32);
        assert_eq!(super::checksum_batch(70_000), 1, "a response larger than the buffer is read alone");
        assert_eq!(super::batch_label(&[("a".into(), "1".into()), ("b".into(), "2".into())]), "a 1 and 1 more");
    }

    /// The first 21 crates.io entries of Squads v3's attestation (`pqtlsn-research/watchtower-cost-2026-12-12`),
    /// as the keeper reads them, under the probe it defaults to (three records, 3,028 B a document).
    fn squads_first_21() -> (crate::answer::Probe, Vec<pqtlsn_cli::notarize::Request>) {
        let names = "ahash@0.7.6 aho-corasick@0.7.18 anchor-attribute-access-control@0.26.0 anchor-attribute-account@0.26.0 \
            anchor-attribute-constant@0.26.0 anchor-attribute-error@0.26.0 anchor-attribute-event@0.26.0 anchor-attribute-interface@0.26.0 \
            anchor-attribute-program@0.26.0 anchor-attribute-state@0.26.0 anchor-derive-accounts@0.26.0 anchor-lang@0.26.0 anchor-syn@0.26.0 \
            anyhow@1.0.60 arrayref@0.3.6 arrayvec@0.7.2 autocfg@1.1.0 base64@0.12.3 base64@0.13.0 bincode@1.3.3 bitflags@1.3.2";
        let requests = names
            .split_whitespace()
            .map(|e| {
                let (k, v) = e.split_once('@').unwrap();
                pqtlsn_cli::notarize::Request::get(&format!("https://crates.io/api/v1/crates/{k}/{v}")).unwrap()
            })
            .collect();
        (super::version_probe_default(), requests)
    }

    /// A keeper's batch is the most readings whose session the seat asked admits, by the seat's own
    /// rule: 12 at a stock seat's 4,096 MiB (with a 13th it would book past it, and the seat's
    /// verdict on that session is its "never fits" refusal), 21 at 6,144 MiB, and one at a time for a seat
    /// that holds only one; none at all below that.
    #[test]
    fn a_batch_is_as_many_readings_as_the_seats_budget_admits() {
        use pqtlsn_mpc::daemon::{beyond_budget, session_memory, RESPONSE_LIMIT_BEYOND_MEMORY};
        let (p, requests) = squads_first_21();
        let stock = usize::try_from(pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB).unwrap() << 20;
        let cfg = |n: usize| crate::answer::session_for(&requests[..n], p.limits_for(n), p.check(), p.suite).unwrap();
        assert_eq!(super::batch_size(&p, &requests, stock, None).unwrap(), Some(12));
        assert_eq!(beyond_budget(&cfg(12), stock), None, "the stock seat admits the batch");
        // One more is refused for good, for the response limit 13 documents need.
        assert_eq!(beyond_budget(&cfg(13), stock), Some(RESPONSE_LIMIT_BEYOND_MEMORY), "and refuses one more for good");
        assert_eq!(super::batch_size(&p, &requests, 6_144 << 20, None).unwrap(), Some(21));
        let one = session_memory(&cfg(1));
        assert_eq!(super::batch_size(&p, &requests, one, None).unwrap(), Some(1));
        assert_eq!(super::batch_size(&p, &requests, one - 1, None).unwrap(), None);
        assert_eq!(super::stock_batch(p.suite, false).2, 12, "readings of the longest names a sentry takes: still 12 at a stock seat");
        // The session the keeper runs is the one the request declares: its count and limits.
        assert_eq!((cfg(12).requests, cfg(12).max_response_records, cfg(12).max_response_bytes), (12, 38, 54 * 1024));
    }

    /// A keeper that lists provers sizes a pool batch by the bond they post as well as by the seat's
    /// memory (review ECON-04): the seat fee its client offers for the batch, and that fee's
    /// builders' share, are the committing prover's bond, which a stock prover refuses above its
    /// default `max_bond` (`cli::prover::servable`). Of the Squads entries under the suite a checked
    /// keeper request of crates.io declares (AES-128-GCM, `answer::chain_suites`) at a stock seat
    /// and the stock floors of 2026-12-12: memory admits 12, the bond 10 (390.83625 DREGG, within
    /// a stock prover's 395.64; 11 readings bond 422.5116); a cap set at exactly a batch's bond takes
    /// that batch and no more; below one reading's bond (94.71) nothing fits. A self-proving keeper
    /// posts no bond and is sized by the memory alone.
    #[test]
    fn a_pool_checksum_batch_fits_the_provers_bond_as_well_as_the_seat() {
        use pqtlsn_sol_wire::fees::Floors;
        let (p, requests) = squads_first_21();
        let p = crate::answer::Probe { suite: pqtlsn_wire::table::Suite::Aes128GcmSha256, ..p };
        let stock = usize::try_from(pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB).unwrap() << 20;
        let memory = super::batch_size(&p, &requests, stock, None).unwrap().unwrap();
        let bond = super::PoolBond { seat_floors: vec![Floors::SEAT], max_bond: crate::profile::default_max_bond() };
        let n = super::batch_size(&p, &requests, stock, Some(&bond)).unwrap().unwrap();
        let of = |k: usize| bond.bond(&p, &requests[..k]).unwrap();
        assert_eq!((memory, n, bond.max_bond), (12, 10, 395_640_000));
        assert_eq!((of(1), of(10), of(11)), (94_710_000, 390_836_250, 422_511_600));
        assert!(of(n) <= bond.max_bond && of(n + 1) > bond.max_bond, "the next reading's bond is over the stock prover's");
        // The bond is the one the prover reads off the account `CreateRequest` writes.
        let seat_fee = crate::answer::default_fees(&bond.seat_floors, true, {
            let (encoded, _, _) = pqtlsn_cli::notarize::Request::templates(&requests[..n]).unwrap();
            crate::answer::asked(encoded.len(), p.check(), n as u8, p.limits_for(n), p.suite)
        })
        .0
        .total;
        let mut d = vec![0u8; super::rq::HEAD_LEN];
        d[..8].copy_from_slice(&super::rq::MAGIC);
        (d[super::rq::MODE], d[super::rq::CHECK]) = (super::rq::MODE_POOL, p.check() as u8);
        d[super::rq::SEAT_FEE..super::rq::SEAT_FEE + 8].copy_from_slice(&seat_fee.to_le_bytes());
        d[super::rq::BUILDER_ON_SEAT..super::rq::BUILDER_ON_SEAT + 8].copy_from_slice(&super::rq::builder_share(seat_fee).to_le_bytes());
        assert_eq!(super::rq::bond(&d), Some(of(n)));
        // A keeper told its provers post more: exactly the memory batch's bond takes it, one base
        // unit less does not.
        let exact = super::PoolBond { max_bond: of(memory), ..bond.clone() };
        assert_eq!(super::batch_size(&p, &requests, stock, Some(&exact)).unwrap(), Some(memory));
        let under = super::PoolBond { max_bond: of(memory) - 1, ..bond.clone() };
        assert_eq!(super::batch_size(&p, &requests, stock, Some(&under)).unwrap(), Some(memory - 1));
        // Below one reading's bond nothing fits.
        let none = super::PoolBond { max_bond: of(1) - 1, ..bond };
        assert_eq!(super::batch_size(&p, &requests, stock, Some(&none)).unwrap(), None);
    }

    /// A seat's budget as a keeper knows it: assumed, below what it refused as never fitting, and
    /// only for the seats whose cause names that refusal.
    #[test]
    fn a_refusal_as_never_fitting_lowers_that_seats_budget() {
        use pqtlsn_mpc::daemon::{RESPONSE_LIMIT_BEYOND_MEMORY_WHY, SESSION_BEYOND_MEMORY_WHY};
        let mut b = super::Budgets::new(super::SeatMemory { seat_memory_mib: 4_096 });
        let (s1, s2) = ([1u8; 32], [2u8; 32]);
        let error = format!(
            "request X: no session committed it: seat {}: refused: {SESSION_BEYOND_MEMORY_WHY}; seat {}: connection refused",
            crate::out::b58(&s1),
            crate::out::b58(&s2)
        );
        assert_eq!(b.refused(&error, &[s1, s2], 3_000 << 20), vec![s1], "only the seat that refused");
        assert_eq!(b.refused("seat X: busy", &[s1, s2], 1), Vec::<[u8; 32]>::new(), "busy is not never");
        let any = format!("refused: {RESPONSE_LIMIT_BEYOND_MEMORY_WHY}");
        assert_eq!(b.refused(&any, &[s2], 3_500 << 20), vec![s2], "a refusal naming no seat is the seats asked");
        assert_eq!(b.refused(&error, &[s1], 3_200 << 20), vec![s1]);
        assert_eq!(b.refused.get(&s1), Some(&(3_000 << 20)), "the least booking refused");
        assert!(b.busy(&error, &[s1, s2], 12, std::time::Instant::now()).is_empty(), "never is not busy");
    }

    /// A seat that refuses a batch at its session cap or memory budget (the devnet keeper of
    /// 2026-12-12: 12 readings sized for a stock seat's whole budget, refused by a seat holding a
    /// prepared session) is not asked for a minute, then two, four, up to sixteen, and a new batch
    /// for it holds half the refused one's readings, down to one; each session it serves takes one
    /// more back, and its next refusal waits a minute again. Only the seat whose cause says so.
    #[test]
    fn a_seat_at_its_cap_is_backed_off_from_and_asked_smaller_batches() {
        use pqtlsn_mpc::daemon::BUSY_WHY;
        use std::time::{Duration, Instant};
        let mut b = super::Budgets::new(super::SeatMemory { seat_memory_mib: 4_096 });
        let (s1, s2) = ([1u8; 32], [2u8; 32]);
        let busy = format!("request X failed: seat {}: refused: {BUSY_WHY}; seat {}: connection refused", crate::out::b58(&s1), crate::out::b58(&s2));
        let t0 = Instant::now();
        assert_eq!(b.most(&[s1, s2]), 32, "no cap before a refusal");
        assert_eq!(b.busy(&busy, &[s1, s2], 12, t0), vec![(s1, 6, Duration::from_secs(60))], "only the seat that said so");
        assert!(b.refused(&busy, &[s1, s2], 1).is_empty(), "busy is not never");
        assert_eq!(b.waiting(&s1, t0 + Duration::from_secs(59)), Some(Duration::from_secs(1)));
        assert_eq!(b.waiting(&s1, t0 + Duration::from_secs(60)), None, "asked again after its wait");
        assert_eq!(b.waiting(&s2, t0), None);
        assert_eq!((b.most(&[s1]), b.most(&[s2]), b.most(&[s1, s2])), (6, 32, 6), "a request listing it holds what it takes");
        let t1 = t0 + Duration::from_secs(60);
        assert_eq!(b.busy(&busy, &[s1], 6, t1), vec![(s1, 3, Duration::from_secs(120))]);
        assert_eq!(b.busy(&busy, &[s1], 3, t1), vec![(s1, 1, Duration::from_secs(240))]);
        assert_eq!(b.busy(&busy, &[s1], 1, t1), vec![(s1, 1, Duration::from_secs(480))], "one reading at the least");
        assert_eq!(b.busy(&busy, &[s1], 1, t1)[0].2, Duration::from_secs(960));
        assert_eq!(b.busy(&busy, &[s1], 1, t1)[0].2, super::BUSY_WAIT_MOST, "at most sixteen minutes");
        b.served(&s1);
        assert_eq!(b.most(&[s1]), 2, "one more after a session it served");
        assert_eq!(b.busy(&busy, &[s1], 2, t1), vec![(s1, 1, super::BUSY_WAIT)], "its next refusal waits a minute again");
        for _ in 0..40 {
            b.served(&s1);
        }
        assert_eq!(b.most(&[s1]), 32, "no cap once it serves batches as large as any");
        let anon = format!("refused: {BUSY_WHY}");
        assert_eq!(b.busy(&anon, &[s2], 4, t0).len(), 1, "a refusal naming no seat is the seats asked");
    }

    fn held(n: usize, template: [u8; 32]) -> super::Held {
        super::Held { request: [9; 32], template, n, seats: vec![], provers: None, deadline: 0, answerable: true }
    }

    /// A keeper's batches are cut around its own open requests: the run a request reads is one
    /// batch, as it was asked (so it is answered again, not paid for twice), wherever it falls; the
    /// readings around it are cut afresh (here at most four a batch, as a smaller budget would).
    #[test]
    fn a_keepers_batches_keep_the_runs_its_open_requests_read() {
        use std::ops::Range;
        let template = |r: Range<usize>| -> crate::profile::Res<[u8; 32]> {
            let mut t = [0u8; 32];
            (t[0], t[1]) = (r.start as u8, r.end as u8);
            Ok(t)
        };
        let mut cut =
            |r: Range<usize>| -> crate::profile::Res<Vec<Range<usize>>> { Ok(r.clone().step_by(4).map(|a| a..(a + 4).min(r.end)).collect()) };
        let at = |a: usize, b: usize| template(a..b).unwrap();
        assert_eq!(super::plan(10, &[], &template, &mut cut).unwrap(), vec![0..4, 4..8, 8..10], "none held: cut afresh");
        assert_eq!(super::plan(12, &[held(6, at(2, 8))], &template, &mut cut).unwrap(), vec![0..2, 2..8, 8..12], "the held run, as it was asked");
        let two = [held(3, at(0, 3)), held(12, at(5, 17))];
        assert_eq!(super::plan(18, &two, &template, &mut cut).unwrap(), vec![0..3, 3..5, 5..17, 17..18]);
        assert_eq!(super::plan(4, &[held(6, at(0, 6))], &template, &mut cut).unwrap(), vec![0..4], "a run longer than what is wanted now");
    }

    /// The devnet red of 2026-12-12 (`lockfile keep` refused every batch before creating its
    /// request: "has the template d036…, not the 9e05… expected"): the template a keeper expects of
    /// its batch, and each response's digest it names, are those of the list the session sends (the
    /// client's own builder, `Request::templates`), for one reading and for several.
    #[test]
    fn a_keepers_batch_expects_the_template_of_the_list_its_session_sends() {
        let names: Vec<(String, String)> =
            [("cfg-if", "0.1.10"), ("serde", "1.0.215"), ("itoa", "1.0.19")].iter().map(|(c, v)| (c.to_string(), v.to_string())).collect();
        for n in [1, 3] {
            let requests = super::version_requests("crates.io", &names[..n]).unwrap();
            let (_, digests, list) = pqtlsn_cli::notarize::Request::templates(&requests).unwrap();
            let expected = super::list_templates(b"crates.io", &names[..n]).unwrap();
            assert_eq!(expected, digests, "each response's digest, {n} readings");
            assert_eq!(pqtlsn_tls::request::requests_digest(&expected), list, "the list digest, {n} readings");
        }
    }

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
