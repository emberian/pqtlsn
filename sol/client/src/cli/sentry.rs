//! `pqtlsn-sol sentry`: the registry sentry (`sol/sentry`, `docs/REGISTRY_SENTRY.md`): what a
//! registry said about each (crate, version), read through seats and recorded on-chain, and the
//! alarms two contradicting readings raise.
//!
//! A sentry is `["sentry", admin]`: by default your keypair's own (`--sentry ADDR` or `--admin
//! ADDR` names another). `request` reads one version now; `keep` reads a list of versions every
//! round. A reading is asked in this process as your own prover (no other program is run) and
//! recorded with the seat's reading (what a lockfile attestation counts); the request is then
//! settled and closed.

use crate::answer::{self, Answer, Question};
use crate::ctx::{App, Ctx, Global};
use crate::keeper::{self, KeepArgs, Keeper};
use crate::net::Landed;
use crate::out::{b58, iso_date, Out};
use crate::profile::Res;
use crate::sentry::SentryIx;
use pqtlsn_crypto::hex;
use pqtlsn_registry_sentry as reg;
use pqtlsn_sol_seat::soltx::{Address, Instruction};
use pqtlsn_sol_wire::account::request as rq;
use reg::layout::{artifact as A, seat_reading as SR, sentry as S};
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
    /// Read one version now: ask a seat as your own prover, record the reading (with the seat's
    /// reading), then settle and close the request.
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
    /// OSV's advisories for a crates.io version (`POST /v1/query`), for a lockfile attestation's
    /// advisory flags.
    Osv,
}

/// The keys, seats and age a sentry trusts.
#[derive(clap::Args, Clone)]
pub struct TrustArgs {
    /// The SHA-256 of a server key's SubjectPublicKeyInfo (hex; repeat, up to 8). Default: the key
    /// the server presents now.
    #[arg(long)]
    pub spki: Vec<String>,
    /// A seat whose readings count (name or address; repeat, up to 8). Default: the profile's seats.
    #[arg(long = "seat")]
    pub seats: Vec<String>,
    /// A reading's `Date` at most this many seconds before the chain's clock when recorded.
    #[arg(long, default_value_t = 3_600)]
    pub max_age_s: u32,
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
    /// The seat to ask (name or address; one the sentry trusts). Default: the profile's only seat.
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
    /// The seat to ask (name or address). Default: the profile's only seat.
    #[arg(long)]
    pub seat: Option<String>,
    #[command(flatten)]
    pub which: Which,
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
            let seat = seat_or_only(&ctx, a.seat.as_deref())?;
            let row = read_one(&ctx, &s, &a.krate, &a.ver, &seat, &mut |_, _, _| Ok(Value::Null), out)?;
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
            let keep_seat = (s.source() == reg::SOURCE_CRATES_IO).then_some(seat);
            send(&ctx, "sentry_record", &[s.ix.record(me, s.at, art, req, keep_seat)], out)?;
            print_artifact(&art, &s.artifact_data(&ctx, &art)?, out);
            Ok(())
        }
        Cmd::Contradict(a) => {
            let s = Sentry::load(&ctx, &a.which)?;
            let art = s.ix.artifact(&s.at, &a.krate, &a.ver);
            let me = ctx.keypair()?.address();
            let (ra, rb) = (crate::net::addr("--a", &a.a)?, crate::net::addr("--b", &a.b)?);
            send(&ctx, "sentry_contradict", &[s.ix.contradict(me, s.at, art, ra, rb)], out)?;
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
            let seat = seat_or_only(&ctx, a.seat.as_deref())?;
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

/// The seat named, or the profile's only seat.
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
/// presents now, the profile's seats.
fn trust_terms(ctx: &Ctx, t: &TrustArgs, name: &[u8]) -> Res<Vec<u8>> {
    let keys: Vec<[u8; 32]> = if t.spki.is_empty() {
        let url = format!("https://{}/", String::from_utf8_lossy(name));
        vec![answer::server_key(ctx, &url)?]
    } else {
        t.spki.iter().map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--spki {h}: 32 bytes of hex"))).collect::<Res<_>>()?
    };
    let seats: Vec<Address> = if t.seats.is_empty() {
        let all: Vec<String> = ctx.profile.seats.iter().filter(|(_, s)| s.account.is_some()).map(|(n, _)| n.clone()).collect();
        if all.is_empty() {
            return Err(format!("profile \"{}\" has no seats: name the seats the sentry trusts with --seat", ctx.name));
        }
        all.iter().map(|n| ctx.seat(n).map(|x| x.0)).collect::<Res<_>>()?
    } else {
        t.seats.iter().map(|n| ctx.seat(n).map(|x| x.0)).collect::<Res<_>>()?
    };
    crate::sentry::terms(t.max_age_s, &keys, &seats)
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

    #[must_use]
    pub fn seats(&self) -> Vec<Address> {
        (0..usize::from(self.data[S::N_SEATS])).map(|i| self.data[S::SEATS + 32 * i..S::SEATS + 32 * i + 32].try_into().expect("32")).collect()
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

    /// The question a reading of (crate, version) from `seat` asks, as the sentry reads it, pinning
    /// the one of the sentry's keys the registry presents ([`answer::presented_key`]).
    pub fn question(&self, ctx: &Ctx, krate: &str, version: &str, seat: &Address) -> Res<Question> {
        let name = String::from_utf8_lossy(self.name()).into_owned();
        let source = self.source();
        let mut request = if source == reg::SOURCE_OSV {
            let mut b = [0u8; reg::MAX_OSV_BODY];
            let n = reg::osv_body(krate.as_bytes(), version.as_bytes(), &mut b)
                .ok_or_else(|| format!("{krate} {version}: not a version OSV is asked about"))?;
            let mut r = pqtlsn_cli::notarize::Request::get(&format!("https://{name}/v1/query"))?;
            r.data = Some(b[..n].to_vec());
            r
        } else {
            pqtlsn_cli::notarize::Request::get(&format!("https://{name}/api/v1/crates/{krate}/{version}"))?
        };
        request.headers = Vec::new();
        let queries = reg::queries(source).ok_or("a sentry of an unknown source")?;
        let spki = answer::presented_key(ctx, &request.url, &self.keys())?;
        Ok(Question {
            request,
            query: queries[..reg::n_queries(source)].concat(),
            seat: *seat,
            pool: None,
            seat_fee: None,
            deadline_slots: None,
            check: pqtlsn_sol_wire::policy::Check::Off,
            spki_sha256: Some(spki),
            template: Some(self.template(krate, version)?),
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
        if d.len() != A::LEN || d[..8] != A::MAGIC {
            return Err(format!("{} is not an artifact", b58(art)));
        }
        Ok(d)
    }

    fn print(&self, out: &mut Out) {
        print_sentry(&self.at, &self.data, out);
    }
}

/// What [`read_one`] does with a concluded request (FULFILLED or UNANSWERED) before it is settled
/// and closed: a value for the row (a lockfile flag sent with it).
pub type Then<'a> = dyn FnMut(&Address, &Answer, &Out) -> Res<Value> + 'a;

/// One reading of (crate, version) from `seat` under sentry `s`: the artifact tracked if new, the
/// request created and answered in this process, a crates.io reading recorded with the seat's
/// reading (an OSV one is not: the sentry keeps no OSV history), `then` run, the request settled
/// and closed. The row: `line` (prose), request, state, values, the record's outcome.
pub fn read_one(ctx: &Ctx, s: &Sentry, krate: &str, version: &str, seat: &Address, then: &mut Then<'_>, out: &Out) -> Res<Value> {
    // An OSV sentry tracks nothing (the program refuses `Track` there): its readings flag advisories
    // and are not recorded.
    let osv = s.source() == reg::SOURCE_OSV;
    let art = if osv { None } else { Some(s.track(ctx, krate, version, out)?) };
    let q = s.question(ctx, krate, version, seat)?;
    let made = answer::create(ctx, &q, out)?;
    let req = made.request;
    let worked = (|| -> Res<Value> {
        let ans = answer::answer(ctx, &req, &q, out)?;
        let recorded = if let (rq::FULFILLED, Some(art)) = (ans.state, art) {
            let me = ctx.keypair()?.address();
            send(ctx, "sentry_record", &[s.ix.record(me, s.at, art, req, Some(*seat))], out).map(|_| ())
        } else {
            Ok(())
        };
        let then_v = if ans.state == rq::FULFILLED || ans.state == rq::UNANSWERED { then(&req, &ans, out)? } else { Value::Null };
        recorded.map_err(|e| format!("{} but its record was refused: {e}", ans.state_name))?;
        let values: Vec<Value> = ans.values.iter().map(|v| v.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()).into()).collect();
        let alarm = art.and_then(|art| s.artifact_data(ctx, &art).ok()).and_then(|d| d.get(A::ALARM).copied()).unwrap_or(0);
        let mut line = format!("request {} {}", b58(&req), ans.state_name);
        if ans.state == rq::FULFILLED && !osv {
            line.push_str("  recorded");
        }
        if alarm != 0 {
            line.push_str(&format!("  ALARM {}", alarm_name(alarm)));
        }
        Ok(json!({
            "line": line, "crate": krate, "version": version, "source": if osv { "osv" } else { "crates.io" },
            "request": b58(&req), "state": ans.state_name, "values": values, "date_unix": ans.date_unix,
            "recorded": ans.state == rq::FULFILLED && !osv, "alarm": alarm, "then": then_v, "session_s": ans.session_s,
        }))
    })();
    let finished = crate::finish::finish(ctx, &req, out);
    match (worked, finished) {
        (Ok(row), Ok(_)) => Ok(row),
        (Err(e), _) => Err(format!("request {} failed: {e}", b58(&req))),
        (Ok(_), Err(e)) => Err(format!("request {} was read, but its settlement failed: {e}", b58(&req))),
    }
}

/// `sentry keep`: every listed version, every round.
struct ListKeeper<'a> {
    ctx: &'a Ctx,
    sentry: Sentry,
    seat: Address,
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
        read_one(self.ctx, &self.sentry, &k, &v, &self.seat, &mut |_, _, _| Ok(Value::Null), out)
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
        "request": b58(&r.request), "seat": b58(&r.seat), "checksum": hex(&r.checksum),
        "created_ns": r.created, "date": r.date, "slot": r.slot, "yanked": r.yanked,
    })
}

fn print_sentry(at: &Address, d: &[u8], out: &mut Out) {
    let name = String::from_utf8_lossy(&d[S::NAME..S::NAME + usize::from(d[S::NAME_LEN])]).into_owned();
    let source = if d[S::SOURCE] == reg::SOURCE_OSV { "osv" } else { "crates.io" };
    let keys: Vec<String> = (0..usize::from(d[S::N_KEYS])).map(|i| hex(&d[S::SPKIS + 32 * i..S::SPKIS + 32 * i + 32])).collect();
    let seats: Vec<String> =
        (0..usize::from(d[S::N_SEATS])).map(|i| b58(&d[S::SEATS + 32 * i..S::SEATS + 32 * i + 32].try_into().expect("32"))).collect();
    let max_age = u32::from_le_bytes(d[S::MAX_AGE..S::MAX_AGE + 4].try_into().expect("4"));
    let admin: Address = d[S::ADMIN..S::ADMIN + 32].try_into().expect("32");
    out.line(format!("sentry {} reads {name} ({source}), admin {}", b58(at), b58(&admin)));
    out.line(format!("  server keys spki-sha256 {}", keys.join(", ")));
    out.line(format!("  seats {}", seats.join(" ")));
    out.line(format!("  readings at most {max_age} s old when recorded"));
    out.set("kind", "sentry");
    out.set("sentry", b58(at));
    out.set("name", name);
    out.set("source", source);
    out.set("admin", b58(&admin));
    out.set("spki_sha256", keys);
    out.set("seats", seats);
    out.set("max_age_s", max_age);
}

fn print_artifact(at: &Address, d: &[u8], out: &mut Out) {
    let text = |o: usize, len: usize| String::from_utf8_lossy(&d[o..o + len]).into_owned();
    let (krate, version) = (text(A::CRATE, usize::from(d[A::CRATE_LEN])), text(A::VERSION, usize::from(d[A::VERSION_LEN])));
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
        out.line(format!("  first  checksum {} dated {} from seat {}", hex(&h.first.checksum), iso_date(h.first.date), b58(&h.first.seat)));
        out.line(format!(
            "  latest checksum {} dated {} from seat {}{}",
            hex(&h.latest.checksum),
            iso_date(h.latest.date),
            b58(&h.latest.seat),
            if h.latest.yanked { " (yanked)" } else { "" }
        ));
        out.set("first", reading_json(&h.first));
        out.set("latest", reading_json(&h.latest));
        if let Some(y) = h.first_yanked {
            out.set("first_yanked", reading_json(&y));
        }
    }
    if d[A::ALARM] != 0 {
        let r = |o| reg::Reading::from_bytes(&d[o..]).map(|r| reading_json(&r));
        out.set("alarm_a", r(A::ALARM_A));
        out.set("alarm_b", r(A::ALARM_B));
        out.set("alarm_slot", u64::from_le_bytes(d[A::ALARM_SLOT..A::ALARM_SLOT + 8].try_into().expect("8")));
        out.set("alarm_by", b58(&d[A::ALARM_BY..A::ALARM_BY + 32].try_into().expect("32")));
    }
}

/// Print the account at `address` if it is one of the sentry program's (by its magic); false if not.
pub fn describe(_ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    let magic = data.get(..8).unwrap_or_default();
    if magic == S::MAGIC && data.len() == S::LEN {
        print_sentry(address, data, out);
    } else if magic == A::MAGIC && data.len() == A::LEN {
        print_artifact(address, data, out);
    } else if magic == SR::MAGIC {
        let Some(sr) = reg::SeatReading::from_bytes(data) else { return Ok(false) };
        out.line(format!(
            "seat reading {} of artifact {} by seat {}",
            b58(address),
            b58(&data[SR::ARTIFACT..SR::ARTIFACT + 32].try_into().expect("32")),
            b58(&sr.reading.seat)
        ));
        out.line(format!("  checksum {} dated {}, asked by {}", hex(&sr.reading.checksum), iso_date(sr.reading.date), b58(&sr.requester)));
        out.set("kind", "seat_reading");
        out.set("seat_reading", b58(address));
        out.set("reading", reading_json(&sr.reading));
        out.set("requester", b58(&sr.requester));
    } else {
        return Ok(false);
    }
    Ok(true)
}
