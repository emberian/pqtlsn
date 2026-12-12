//! `pqtlsn-sol lockfile`: the lockfile watchtower (`sol/lockfile`, `docs/LOCKFILE_ATTESTATION.md`).
//!
//! A program's publisher (or anyone) attests its `Cargo.lock` (`attest --subject PROGRAM`): every
//! crates.io entry, with a bounty for each seat reading still missing, and the seats (by address or
//! by measurement) and provers whose readings count, fixed then (default: the sentry's). Keepers
//! read the wanted entries through the registry sentry, asking seats the attestation accepts at
//! random (live attested seats with a listed measurement included, found by their records), proved
//! by the keeper's own key where the lists take it and otherwise by a listed prover its pool request
//! names, and are paid as the readings count (`keep`); a reader checks a lockfile against
//! the attestations of a program under its own terms (`verify`). After it completes, `watch` keeps
//! the attestation's yanks and advisories flagged.
//!
//! `--subject` is always the attested program.

use crate::answer::Answer;
use crate::cli::sentry::{print_lists, read_one, seat_or_only, send, AcceptArgs, Sentry, Which};
use crate::ctx::{App, Ctx, Global};
use crate::keeper::{self, KeepArgs, Keeper};
use crate::lockfile::{self as lf, AttIx, Lock};
use crate::out::{b58, dregg, parse_dregg, Out};
use crate::profile::Res;
use crate::sentry::{Lists, SentryIx};
use pqtlsn_crypto::hex;
use pqtlsn_lockfile_attestation::{self as la, layout as L, View};
use pqtlsn_registry_sentry as reg;
use pqtlsn_sol_seat::soltx::{AccountMeta, Address, Instruction};
use pqtlsn_sol_wire::account::request as rq;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Attest a program's Cargo.lock: create the attestation, post its crates.io entries, count
    /// the readings already recorded, and seal it with the bounty for the rest.
    Attest(AttestArgs),
    /// Where the attestations of a program (or one attestation) stand.
    Status(StatusArgs),
    /// Is there an attestation of the program that satisfies your terms for this lockfile?
    Verify(VerifyArgs),
    /// Read what OPEN attestations still want, of seats they accept (chosen at random), as your own
    /// prover or through a pool request naming a prover they list, and count each reading (the
    /// bounty is paid to you, the requester).
    Keep(KeepWanted),
    /// Keep the flags of attestations accepting your seat: poll crates.io's index and OSV with
    /// ordinary HTTP; on a yank or an advisory a flag lacks, one notarized reading, then Flag.
    Watch(WatchArgs),
    /// Flag an entry with a concluded reading (anyone may; the reading's requester is paid).
    Flag(FlagArgs),
    /// Count every recorded reading that can count now (anyone may).
    Fill(AttArg),
    /// Return a lapsed attestation's unpaid bounty to its payer.
    Reclaim(AttArg),
    /// Close your attestation (its rent and what is left of its deposit back to you).
    Close(AttArg),
}

#[derive(clap::Args)]
pub struct AttestArgs {
    /// The attested program.
    #[arg(long)]
    pub subject: String,
    /// The program's Cargo.lock.
    #[arg(long)]
    pub lockfile: PathBuf,
    /// Whose readings count (default, if none of these is given: the sentry's lists as they are
    /// now). Fixed at creation.
    #[command(flatten)]
    pub accept: AcceptArgs,
    /// Seats that must agree on each entry.
    #[arg(long, default_value_t = 1)]
    pub quorum: u8,
    /// DREGG paid for each reading that counts. Default: what a keeper pays out for the reading at
    /// the stock fees (`lockfile::default_bounty`: 451.5 DREGG with no prover listed, the seat's and
    /// a named prover's fees with provers listed), so a keeper never loses by default.
    #[arg(long, value_parser = parse_dregg)]
    pub bounty: Option<u64>,
    /// Slots until an incomplete attestation lapses.
    #[arg(long, default_value_t = 216_000)]
    pub deadline_slots: u64,
    /// Sign as the program's upgrade authority (your keypair must be it): readers may require it.
    #[arg(long)]
    pub as_authority: bool,
    /// DREGG paid to each counted reading's requester when a flag is confirmed. Default: as
    /// --bounty's.
    #[arg(long, value_parser = parse_dregg)]
    pub flag_bounty: Option<u64>,
    /// DREGG deposited for flag bounties.
    #[arg(long, value_parser = parse_dregg, default_value = "0")]
    pub watch_pool: u64,
    /// Slots after sealing that flags are paid.
    #[arg(long, default_value_t = 0)]
    pub watch_slots: u64,
    /// The OSV sentry whose readings flag advisories (none: no advisory flags).
    #[arg(long)]
    pub osv_sentry: Option<String>,
    #[command(flatten)]
    pub which: Which,
}

#[derive(clap::Args)]
pub struct StatusArgs {
    /// One attestation (else every attestation of --subject).
    #[arg(required_unless_present = "subject", conflicts_with = "subject")]
    pub attestation: Option<String>,
    /// The attested program.
    #[arg(long)]
    pub subject: Option<String>,
    /// List the entries still wanted.
    #[arg(long)]
    pub wanted: bool,
}

#[derive(clap::Args)]
pub struct VerifyArgs {
    /// The attested program.
    #[arg(long)]
    pub subject: String,
    /// The lockfile to check.
    #[arg(long)]
    pub lockfile: PathBuf,
    /// A seat you trust (name or address; repeat). Default: the profile's seats.
    #[arg(long = "seat")]
    pub seats: Vec<String>,
    /// A measurement (hex) you trust any attested seat running it by (repeat). Default: none, so
    /// an attestation accepting seats by measurement is refused.
    #[arg(long = "measurement")]
    pub measurements: Vec<String>,
    /// Seats that must have agreed on each entry, at least.
    #[arg(long, default_value_t = 1)]
    pub quorum: u8,
    /// Require the attestation to be signed by the program's current upgrade authority.
    #[arg(long)]
    pub require_authority: bool,
    /// Accept a lockfile with dependencies from outside crates.io (which no attestation covers).
    #[arg(long)]
    pub allow_others: bool,
    /// Accept entries the sentry raised an alarm on.
    #[arg(long)]
    pub allow_alarm: bool,
    /// Refuse attestations with a confirmed yank or advisory flag.
    #[arg(long)]
    pub refuse_flagged: bool,
    #[command(flatten)]
    pub which: Which,
}

#[derive(clap::Args)]
pub struct KeepWanted {
    /// Only attestations of this program.
    #[arg(long)]
    pub subject: Option<String>,
    /// Ask only this seat (name or address). Default: for each reading, up to four seats the
    /// attestation and its sentry accept, at random.
    #[arg(long)]
    pub seat: Option<String>,
    /// Keep looking for new attestations after the current ones have what they want.
    #[arg(long)]
    pub forever: bool,
    #[command(flatten)]
    pub keep: KeepArgs,
}

#[derive(clap::Args)]
pub struct WatchArgs {
    /// Only attestations of this program.
    #[arg(long)]
    pub subject: Option<String>,
    /// Your seat (name or address). Default: the profile's only seat.
    #[arg(long)]
    pub seat: Option<String>,
    /// The User-Agent of the ordinary HTTP polling.
    #[arg(long, default_value = "pqtlsn/0.1")]
    pub user_agent: String,
    /// crates.io's sparse index.
    #[arg(long, default_value = "https://index.crates.io")]
    pub index_base: String,
    /// OSV's API.
    #[arg(long, default_value = "https://api.osv.dev")]
    pub osv_base: String,
    #[command(flatten)]
    pub keep: KeepArgs,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub enum Kind {
    /// The version is yanked (a crates.io reading).
    Yanked,
    /// An advisory lists the version (an OSV reading).
    Advisory,
}

#[derive(clap::Args)]
pub struct FlagArgs {
    /// The attestation.
    pub attestation: String,
    /// The entry's index (`status --wanted` lists them).
    #[arg(long)]
    pub index: u16,
    #[arg(long, value_enum)]
    pub kind: Kind,
    /// The concluded reading.
    #[arg(long)]
    pub request: String,
}

#[derive(clap::Args)]
pub struct AttArg {
    /// The attestation.
    pub attestation: String,
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let w = Watchtower::new(&ctx)?;
    match c {
        Cmd::Attest(a) => w.attest(&a, out),
        Cmd::Status(a) => w.status(&a, out),
        Cmd::Verify(a) => w.verify(&a, out),
        Cmd::Keep(a) => {
            let subject = a.subject.as_deref().map(|s| crate::net::addr("--subject", s)).transpose()?;
            let seat = a.seat.as_deref().map(|n| ctx.seat(n).map(|x| x.0)).transpose()?;
            keeper::run(&mut WantedKeeper { w: &w, seat, subject, forever: a.forever }, &a.keep, out)
        }
        Cmd::Watch(a) => w.watch(&a, out),
        Cmd::Flag(a) => w.flag(&a, out),
        Cmd::Fill(a) => {
            let at = crate::net::addr("attestation", &a.attestation)?;
            let n = w.fill_all(&at, out)?;
            out.line(format!("{n} reading(s) counted"));
            out.set("counted", n);
            w.print(&at, out)
        }
        Cmd::Reclaim(a) => {
            let at = crate::net::addr("attestation", &a.attestation)?;
            let d = w.attestation(&at)?;
            let me = ctx.keypair()?.address();
            let (token, create) = ctx.token_to("payer", &View(&d).a32(L::PAYER), &me, out)?;
            send(&ctx, "lockfile_reclaim", &create.into_iter().chain([w.ix.reclaim(at, token)]).collect::<Vec<_>>(), out)?;
            w.print(&at, out)
        }
        Cmd::Close(a) => {
            let at = crate::net::addr("attestation", &a.attestation)?;
            let me = ctx.keypair()?.address();
            let (token, create) = ctx.token_to("payer", &me, &me, out)?;
            send(&ctx, "lockfile_close", &create.into_iter().chain([w.ix.close(me, at, token)]).collect::<Vec<_>>(), out)?;
            out.line(format!("attestation {} closed", b58(&at)));
            Ok(())
        }
    }
}

fn read_lock(path: &Path) -> Res<Lock> {
    lf::parse(&std::fs::read_to_string(path).map_err(|e| format!("--lockfile {}: {e}", path.display()))?)
        .map_err(|e| format!("--lockfile {}: {e}", path.display()))
}

fn entries_word(n: u32) -> &'static str {
    if n == 1 {
        "entry"
    } else {
        "entries"
    }
}

/// A seat reading that can count now: entry, seat reading, requester, and whether it names the
/// entry's checksum.
struct Fillable {
    index: u16,
    at: Address,
    requester: Address,
    agrees: bool,
}

struct Watchtower<'a> {
    ctx: &'a Ctx,
    ix: AttIx,
    sentries: SentryIx,
}

impl<'a> Watchtower<'a> {
    fn new(ctx: &'a Ctx) -> Res<Self> {
        Ok(Self {
            ctx,
            ix: AttIx { program: ctx.program(App::Lockfile)?, mint: ctx.mint()?, base: ctx.base() },
            sentries: SentryIx { program: ctx.program(App::Sentry)?, base: ctx.base() },
        })
    }

    fn attestation(&self, at: &Address) -> Res<Vec<u8>> {
        let d = self.ctx.chain.owned("attestation", at, &self.ix.program)?;
        View::new(&d).ok_or_else(|| format!("{} is an account of the lockfile program, not an attestation", b58(at)))?;
        Ok(d)
    }

    fn print(&self, at: &Address, out: &mut Out) -> Res<()> {
        let d = self.attestation(at)?;
        print_attestation(at, &d, out);
        Ok(())
    }

    /// The seat readings that can count now, at most what each entry still needs: every seat
    /// reading the attestation's sentry holds of a wanted entry, from a seat and a prover the
    /// attestation accepts, not counted yet (one listing of the sentry's seat readings).
    fn fillable(&self, d: &[u8]) -> Res<Vec<Fillable>> {
        let v = View(d);
        let (sentry_program, sentry) = (v.a32(L::SENTRY_PROGRAM), v.a32(L::SENTRY));
        let accept = v.accept();
        let mut by_artifact: HashMap<Address, Vec<(Address, reg::SeatReading)>> = HashMap::new();
        for (at, sr) in lf::seat_readings(&self.ctx.chain, &sentry_program, &sentry)? {
            by_artifact.entry(sr.artifact).or_default().push((at, sr));
        }
        let mut out = Vec::new();
        for i in 0..v.posted() {
            let e = v.entry(i).ok_or("an entry the attestation does not hold")?;
            if e.state != la::WANTED {
                continue;
            }
            let art = lf::artifact(&sentry_program, &sentry, &String::from_utf8_lossy(e.krate), &String::from_utf8_lossy(e.version));
            let mut room = usize::from(v.quorum()).saturating_sub(e.count());
            for (at, sr) in by_artifact.get(&art).into_iter().flatten() {
                let r = &sr.reading;
                if room == 0 {
                    break;
                }
                if pqtlsn_sol_wire::accept::listed(e.counted, &r.seat) || accept.answer(&r.seat, &r.submitter, r.appraisal.as_ref()).is_err() {
                    continue;
                }
                room -= 1;
                out.push(Fillable { index: i as u16, at: *at, requester: sr.requester, agrees: r.checksum == e.checksum });
            }
        }
        Ok(out)
    }

    /// Count every seat reading that can count now, five a transaction; while OPEN, the
    /// requesters' DREGG accounts are created first where missing (the sender paying their rent).
    /// A reading that names another checksum is sent first and alone: it fails the attestation,
    /// after which no other counts.
    fn fill_all(&self, at: &Address, out: &Out) -> Res<usize> {
        let d = self.attestation(at)?;
        let open = View(&d).state() == la::OPEN;
        let mut items = self.fillable(&d)?;
        if let Some(k) = items.iter().position(|f| !f.agrees) {
            items = vec![items.swap_remove(k)];
        }
        let me = self.ctx.keypair()?.address();
        for group in items.chunks(5) {
            let mut ixs = Vec::new();
            for f in group {
                let (token, create) =
                    if open { self.ctx.token_to("requester", &f.requester, &me, out)? } else { (self.ctx.token_of(&f.requester)?, None) };
                ixs.extend(create);
                ixs.push(self.ix.fill(*at, f.at, token, f.index));
            }
            send(self.ctx, "lockfile_fill", &ixs, out)?;
        }
        Ok(items.len())
    }

    fn attest(&self, a: &AttestArgs, out: &mut Out) -> Res<()> {
        /// What `Seal` takes for `missing` readings: their bounties and the watch pool.
        fn deposit(missing: u64, t: &lf::Terms) -> Option<u64> {
            missing.checked_mul(t.bounty)?.checked_add(t.watch.pool)
        }
        let subject = crate::net::addr("--subject", &a.subject)?;
        let sentry = Sentry::load(self.ctx, &a.which)?;
        let lock = read_lock(&a.lockfile)?;
        for (n, v, s) in &lock.others {
            out.note(format!("not attested (not crates.io): {n} {v} {s}"));
        }
        out.note(format!(
            "{} crates.io entries, {} path crates (the source tree), {} others",
            lock.entries.len(),
            lock.paths.len(),
            lock.others.len()
        ));
        let lists = if a.accept.given() { a.accept.lists(self.ctx, || Ok(sentry.lists().seats))? } else { sentry.lists() };
        let osv_sentry = a.osv_sentry.as_deref().map(|s| crate::net::addr("--osv-sentry", s)).transpose()?;
        let terms = lf::Terms {
            subject,
            quorum: a.quorum,
            lists: &lists,
            bounty: a.bounty.unwrap_or_else(|| lf::default_bounty(&lists)),
            deadline_slots: a.deadline_slots,
            watch: lf::Watch {
                flag_bounty: a.flag_bounty.unwrap_or_else(|| lf::default_bounty(&lists)),
                pool: a.watch_pool,
                slots: a.watch_slots,
                osv_sentry,
            },
        };
        // The most `Seal` can ask (every entry short of every reading), refused before anything is
        // sent if it does not fit.
        let most = (lock.entries.len() as u64).checked_mul(u64::from(a.quorum)).and_then(|n| deposit(n, &terms));
        most.ok_or("the bounty for every reading of every entry, and the watch pool, overflow: lower --bounty or --watch-pool")?;
        let payer = self.ctx.keypair()?;
        let p = payer.address();
        let token = self.ctx.token_from(&p)?;
        let att = crate::keys::fresh_keypair();
        let len = AttIx::account_len(&lock, a.quorum);
        let lamports = self.ctx.chain.rent_exempt(len)?;
        let mut alloc = vec![0u8; 4];
        alloc.extend(lamports.to_le_bytes());
        alloc.extend((len as u64).to_le_bytes());
        alloc.extend(self.ix.program);
        let create_account = Instruction {
            program: crate::SYSTEM,
            accounts: vec![AccountMeta::writable_signer(p), AccountMeta::writable_signer(att.address())],
            data: alloc,
        };
        let authority = a.as_authority.then_some(p);
        let create = self.ix.create(p, att.address(), sentry.at, crate::program_data(&subject), authority, &terms, &lock)?;
        let at = att.address();
        out.note(format!("attestation {} ({len} B, rent returned at close)", b58(&at)));
        let l = self.ctx.chain.send("lockfile_create", &[create_account, create], &[&payer, &att])?;
        out.note(l.line());
        for b in lock.post_batches(900) {
            send(self.ctx, "lockfile_post", &[self.ix.post(p, at, &b)], out)?;
        }
        let found = self.fill_all(&at, out)?;
        let d = self.attestation(&at)?;
        if View(&d).state() == la::FAILED {
            print_attestation(&at, &d, out);
            return Err(format!("{} FAILED at once: a reading already recorded names another checksum (above)", b58(&at)));
        }
        let missing = View(&d).readings_missing();
        let deposit = deposit(missing, &terms).ok_or("the deposit overflows")?;
        out.note(format!("{found} reading(s) already recorded; {missing} missing"));
        // The bounty and the pool are what the command line says; a total it does not say is asked.
        if missing > 1 {
            self.ctx.confirm(&format!(
                "Deposit {} DREGG ({missing} readings x {} DREGG, and the watch pool {})?",
                dregg(deposit),
                dregg(terms.bounty),
                dregg(terms.watch.pool)
            ))?;
        } else {
            out.note(format!("depositing {} DREGG", dregg(deposit)));
        }
        send(self.ctx, "lockfile_seal", &[self.ix.seal(p, at, token)], out)?;
        let d = self.attestation(&at)?;
        let v = View(&d);
        let wanted = (0..v.posted()).filter_map(|i| v.entry(i)).filter(|e| e.state == la::WANTED).count() as u32;
        out.line(format!("attestation {} {}, {wanted} crates.io {} wanted", b58(&at), lf::state_name(v.state()), entries_word(wanted)));
        print_attestation(&at, &d, out);
        Ok(())
    }

    fn status(&self, a: &StatusArgs, out: &mut Out) -> Res<()> {
        let list = match (&a.attestation, &a.subject) {
            (Some(at), _) => {
                let at = crate::net::addr("attestation", at)?;
                vec![(at, self.attestation(&at)?)]
            }
            (None, Some(s)) => {
                let s = crate::net::addr("--subject", s)?;
                let l = lf::attestations(&self.ctx.chain, &self.ix.program, Some(&s))?;
                if l.is_empty() {
                    return Err(format!("no attestation of {} (at {} commitment)", b58(&s), self.ctx.chain.commitment()));
                }
                l
            }
            (None, None) => unreachable!("clap requires one"),
        };
        let mut rows = Vec::new();
        for (at, d) in list {
            out.line(format!("attestation {} {}", b58(&at), summary_line(&d)));
            let mut row = json!({"attestation": b58(&at), "state": lf::state_name(View(&d).state())});
            if a.wanted {
                let v = View(&d);
                let wanted: Vec<String> = (0..v.posted())
                    .filter_map(|i| v.entry(i).map(|e| (i, e)))
                    .filter(|(_, e)| e.state == la::WANTED)
                    .map(|(i, e)| {
                        format!("#{i} {} {} ({} of {})", String::from_utf8_lossy(e.krate), String::from_utf8_lossy(e.version), e.count(), v.quorum())
                    })
                    .collect();
                for w in &wanted {
                    out.line(format!("  wanted {w}"));
                }
                row["wanted"] = wanted.into();
            }
            let flags = self.flag_list(&at, &d)?;
            for f in &flags {
                out.line(format!(
                    "  flag {} {} {} {}: {}",
                    f["kind"].as_str().unwrap_or_default(),
                    f["crate"].as_str().unwrap_or_default(),
                    f["version"].as_str().unwrap_or_default(),
                    if f["confirmed"] == true { "confirmed" } else { "pending" },
                    f["why"].as_str().unwrap_or_default()
                ));
            }
            row["flags"] = flags.into();
            rows.push(row);
        }
        out.set("attestations", rows);
        Ok(())
    }

    /// Attestation `d`'s flags (at `at`), as a reader sees them.
    fn flag_list(&self, at: &Address, d: &[u8]) -> Res<Vec<Value>> {
        let v = View(d);
        let mut out = Vec::new();
        for (fa, fd) in lf::flags(&self.ctx.chain, &self.ix.program, Some(at))? {
            let Some(f) = la::FlagView::new(&fd) else { continue };
            let e = v.entry(f.index());
            let evidence: Vec<Value> = (0..f.n_counted())
                .filter_map(|k| f.evidence(k))
                .map(|x| json!({"seat": b58(&x.seat), "request": b58(&x.request), "requester": b58(&x.requester), "date_unix": x.date, "slot": x.slot}))
                .collect();
            out.push(json!({
                "flag": b58(&fa), "kind": lf::kind_name(f.kind()), "entry": f.index(),
                "crate": e.map(|e| String::from_utf8_lossy(e.krate).into_owned()),
                "version": e.map(|e| String::from_utf8_lossy(e.version).into_owned()),
                "id": String::from_utf8_lossy(f.id()), "confirmed": f.confirmed(),
                "why": if f.kind() == la::ADVISORY { format!("advisory {} (OSV's word, notarized)", String::from_utf8_lossy(f.id())) } else { "yanked by its author; crates.io records no reason, so none can be notarized (a yank is not itself a vulnerability)".to_string() },
                "confirmed_slot": f.u64(L::flag::CONFIRMED_SLOT), "paid": f.u64(L::flag::PAID), "evidence": evidence,
                "latest": {"listed": f.latest_listed(), "date_unix": f.u64(L::flag::LATEST_DATE),
                    "request": b58(&f.a32(L::flag::LATEST_REQUEST)), "seat": b58(&f.a32(L::flag::LATEST_SEAT))},
            }));
        }
        out.sort_by_key(|f| (f["entry"].as_u64(), f["kind"].as_str().map(str::to_string)));
        Ok(out)
    }

    /// Why attestation `d` does not satisfy the reader's terms (empty: it does).
    #[allow(clippy::too_many_arguments)]
    fn objections(
        &self,
        d: &[u8],
        lock: &Lock,
        sentry: &Sentry,
        trusted: &[Address],
        trusted_measurements: &[[u8; 32]],
        a: &VerifyArgs,
        current: Option<(u64, [u8; 32])>,
    ) -> Res<Vec<String>> {
        let v = View(d);
        let mut no = Vec::new();
        if v.state() != la::COMPLETE {
            no.push(format!("state {}", lf::state_name(v.state())));
        }
        if v.a32(L::SENTRY_PROGRAM) != sentry.ix.program || v.a32(L::SENTRY) != sentry.at {
            no.push(format!("read through another sentry ({})", b58(&v.a32(L::SENTRY))));
        }
        let untrusted: Vec<String> =
            v.seats().chunks_exact(32).map(|s| <Address>::try_from(s).expect("32")).filter(|s| !trusted.contains(s)).map(|s| b58(&s)).collect();
        if !untrusted.is_empty() {
            no.push(format!("accepts seats you do not trust: {}", untrusted.join(" ")));
        }
        let unknown: Vec<String> =
            v.accept().measurements.chunks_exact(32).filter(|m| !trusted_measurements.iter().any(|t| t[..] == **m)).map(hex).collect();
        if !unknown.is_empty() {
            no.push(format!("accepts any attested seat running measurements you do not trust: {}", unknown.join(" ")));
        }
        if v.quorum() < a.quorum {
            no.push(format!("quorum {} < {}", v.quorum(), a.quorum));
        }
        if v.a32(L::DIGEST) != lock.digest() {
            no.push("its entries digest differs from this lockfile's".into());
        }
        match current {
            Some((slot, authority)) => {
                if v.u64(L::DEPLOY_SLOT) != slot {
                    no.push(format!("the program was deployed again (slot {} then, {slot} now)", v.u64(L::DEPLOY_SLOT)));
                }
                if a.require_authority && (d[L::AUTHORITY_SIGNED] != 1 || v.a32(L::AUTHORITY) != authority) {
                    no.push("not signed by the program's current upgrade authority".into());
                }
            }
            None if a.require_authority => no.push("the program is not upgradeable: no upgrade authority to sign".into()),
            None => {}
        }
        if !a.allow_alarm {
            let arts: Vec<Address> = lock.entries.iter().map(|e| sentry.ix.artifact(&sentry.at, &e.krate, &e.version)).collect();
            for (e, acc) in lock.entries.iter().zip(self.ctx.chain.accounts(&arts)?) {
                if acc.filter(|x| x.owner == sentry.ix.program).is_some_and(|x| x.data.get(reg::layout::artifact::ALARM).is_some_and(|&b| b != 0)) {
                    no.push(format!("sentry alarm on {} {}", e.krate, e.version));
                }
            }
        }
        Ok(no)
    }

    fn verify(&self, a: &VerifyArgs, out: &mut Out) -> Res<()> {
        let subject = crate::net::addr("--subject", &a.subject)?;
        let sentry = Sentry::load(self.ctx, &a.which)?;
        let lock = read_lock(&a.lockfile)?;
        if !lock.others.is_empty() && !a.allow_others {
            let names: Vec<String> = lock.others.iter().map(|(n, v, s)| format!("{n} {v} ({s})")).collect();
            return Err(format!(
                "the lockfile has dependencies from outside crates.io, which no attestation covers (--allow-others): {}",
                names.join("; ")
            ));
        }
        let names: Vec<String> = if a.seats.is_empty() {
            self.ctx.profile.seats.iter().filter(|(_, s)| s.account.is_some()).map(|(n, _)| n.clone()).collect()
        } else {
            a.seats.clone()
        };
        if names.is_empty() {
            return Err(format!("profile \"{}\" has no seats: name the seats you trust with --seat", self.ctx.name));
        }
        let trusted: Vec<Address> = names.iter().map(|n| self.ctx.seat(n).map(|x| x.0)).collect::<Res<_>>()?;
        let measurements: Vec<[u8; 32]> = a
            .measurements
            .iter()
            .map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--measurement {h}: 32 bytes of hex")))
            .collect::<Res<_>>()?;
        let current =
            self.ctx.chain.account(&crate::program_data(&subject))?.map(|a| a.data).filter(|d| d.len() >= 45 && d[..4] == 3u32.to_le_bytes()).map(
                |d| {
                    let authority = if d[12] == 1 { d[13..45].try_into().expect("32") } else { [0; 32] };
                    (u64::from_le_bytes(d[4..12].try_into().expect("8")), authority)
                },
            );
        let atts = lf::attestations(&self.ctx.chain, &self.ix.program, Some(&subject))?;
        let mut rejected = Vec::new();
        for (at, d) in &atts {
            let mut no = self.objections(d, &lock, &sentry, &trusted, &measurements, a, current)?;
            let flags = self.flag_list(at, d)?;
            if a.refuse_flagged {
                for f in flags.iter().filter(|f| f["confirmed"] == true) {
                    no.push(format!("flagged {} {} {} {}", f["kind"], f["crate"], f["version"], f["id"]));
                }
            }
            if no.is_empty() {
                let v = View(d);
                let seat_names: Vec<String> = v
                    .seats()
                    .chunks_exact(32)
                    .map(|s| <Address>::try_from(s).expect("32"))
                    .map(|s| trusted.iter().position(|t| *t == s).map_or_else(|| b58(&s), |i| names[i].clone()))
                    .collect();
                let ms: Vec<String> = v.accept().measurements.chunks_exact(32).map(hex).collect();
                let by = if ms.is_empty() { String::new() } else { format!(" or attested seats running [{}]", ms.join(", ")) };
                out.line(format!("verified: every entry attested by {} of [{}]{by}", v.quorum(), seat_names.join(", ")));
                out.line(format!("  attestation {}  {} crates.io {}", b58(at), v.n_entries(), entries_word(v.n_entries() as u32)));
                for f in flags.iter().filter(|f| f["confirmed"] == true) {
                    out.line(format!(
                        "  flag {} {} {} {}",
                        f["kind"].as_str().unwrap_or_default(),
                        f["crate"].as_str().unwrap_or_default(),
                        f["version"].as_str().unwrap_or_default(),
                        f["id"].as_str().unwrap_or_default()
                    ));
                }
                out.set("verified", true);
                out.set("attestation", b58(at));
                out.set("seats", seat_names);
                out.set("measurements", ms);
                out.set("quorum", v.quorum());
                out.set("flags", flags);
                return Ok(());
            }
            rejected.push(format!("{} refused: {}", b58(at), no.join("; ")));
        }
        out.set("verified", false);
        out.set("rejected", rejected.clone());
        Err(format!(
            "no attestation of {} satisfies these terms ({} found){}{}",
            b58(&subject),
            atts.len(),
            if rejected.is_empty() { "" } else { ":\n  " },
            rejected.join("\n  ")
        ))
    }

    /// The `Flag` of entry `index` of attestation `att` (bytes `d`) with `request` (from `seat`,
    /// of `requester`), preceded by the creation of each requester's account it would pay.
    #[allow(clippy::too_many_arguments)]
    fn flag_ixs(
        &self,
        att: &Address,
        d: &[u8],
        index: u16,
        kind: u8,
        request: &Address,
        seat: &Address,
        requester: &Address,
        out: &Out,
    ) -> Res<Vec<Instruction>> {
        let v = View(d);
        let source = v.a32(if kind == la::ADVISORY { L::OSV_SENTRY } else { L::SENTRY });
        let fd = self.ctx.chain.account(&self.ix.flag_address(att, index, kind))?.map(|a| a.data);
        let me = self.ctx.keypair()?.address();
        let mut ixs = Vec::new();
        let mut tokens = Vec::new();
        for p in lf::flag_payees(d, fd.as_deref(), seat, requester) {
            let (t, create) = self.ctx.token_to("requester", &p, &me, out)?;
            ixs.extend(create);
            tokens.push(t);
        }
        ixs.push(self.ix.flag(me, *att, index, kind, source, *request, *seat, &tokens));
        Ok(ixs)
    }

    fn flag(&self, a: &FlagArgs, out: &mut Out) -> Res<()> {
        let at = crate::net::addr("attestation", &a.attestation)?;
        let d = self.attestation(&at)?;
        let kind = match a.kind {
            Kind::Yanked => la::YANKED,
            Kind::Advisory => la::ADVISORY,
        };
        let req = crate::net::addr("--request", &a.request)?;
        let rd = crate::finish::request(self.ctx, &req)?;
        let seat: Address = rd[rq::SEAT..rq::SEAT + 32].try_into().expect("32");
        let requester: Address = rd[rq::REQUESTER..rq::REQUESTER + 32].try_into().expect("32");
        let ixs = self.flag_ixs(&at, &d, a.index, kind, &req, &seat, &requester, out)?;
        send(self.ctx, "lockfile_flag", &ixs, out)?;
        let d = self.attestation(&at)?;
        let flags = self.flag_list(&at, &d)?;
        for f in &flags {
            out.line(format!(
                "flag {} {} #{} {} {}",
                f["flag"].as_str().unwrap_or_default(),
                f["kind"].as_str().unwrap_or_default(),
                f["entry"],
                f["id"].as_str().unwrap_or_default(),
                if f["confirmed"] == true { "confirmed" } else { "pending" }
            ));
        }
        out.set("flags", flags);
        Ok(())
    }

    /// The sol-pqtlsn requests with this template (one crate version of one sentry's server), not
    /// closed, except `me`'s: `(address, state, server date)`. Another keeper's request in flight
    /// is its claim on that reading (it paid for it); this keeper's own are not.
    fn requests_like(&self, template: &[u8; 32], me: &Address) -> Res<Vec<(Address, u8, u64)>> {
        let filters = json!([
            {"memcmp": {"offset": rq::TEMPLATE, "bytes": b58(template)}},
        ]);
        let mut out = Vec::new();
        for (at, d) in self.ctx.chain.program_accounts(&self.ctx.base(), filters)? {
            if !rq::is_request(&d) || d[rq::REQUESTER..rq::REQUESTER + 32] == *me {
                continue;
            }
            out.push((at, d[rq::STATE], u64::from_le_bytes(d[rq::RESULT_DATE..rq::RESULT_DATE + 8].try_into().expect("8"))));
        }
        Ok(out)
    }

    fn watch(&self, a: &WatchArgs, out: &mut Out) -> Res<()> {
        let seat = seat_or_only(self.ctx, a.seat.as_deref())?;
        let subject = a.subject.as_deref().map(|s| crate::net::addr("--subject", s)).transpose()?;
        let mut k = WatchKeeper {
            w: self,
            seat,
            appraisal: crate::sentry::appraisal_now(self.ctx, &seat)?,
            subject,
            http: Polite::new(&a.user_agent),
            index_base: a.index_base.trim_end_matches('/').to_string(),
            osv_base: a.osv_base.trim_end_matches('/').to_string(),
        };
        keeper::run(&mut k, &a.keep, out)?;
        out.note(format!("ordinary requests sent: {:?}", k.http.sent));
        Ok(())
    }
}

/// `lockfile keep`: the entries the open attestations still want, each read from seats the
/// attestation and its sentry accept, by this keeper's key or a prover both lists accept
/// ([`crate::sentry::proving`]).
struct WantedKeeper<'a, 'b> {
    w: &'b Watchtower<'a>,
    /// Ask only this seat.
    seat: Option<Address>,
    subject: Option<Address>,
    forever: bool,
}

/// An entry wanted.
struct Wanted {
    attestation: Address,
    krate: String,
    version: String,
    sentry: Address,
    /// The seats it needs no reading of: counted already, or holding one already.
    exclude: Vec<Address>,
}

impl Keeper for WantedKeeper<'_, '_> {
    type Entry = Wanted;
    const ENTRY_GAP: Duration = Duration::from_secs(1);

    fn wanted(&mut self, out: &Out) -> Res<Vec<Wanted>> {
        let ctx = self.w.ctx;
        let me = ctx.keypair()?.address();
        let mut list = Vec::new();
        for (at, d) in lf::attestations(&ctx.chain, &self.w.ix.program, self.subject.as_ref())? {
            let v = View(&d);
            if v.state() != la::OPEN || v.a32(L::SENTRY_PROGRAM) != self.w.sentries.program {
                continue;
            }
            let sentry = Sentry::at(ctx, self.w.sentries, v.a32(L::SENTRY))?;
            let theirs = sentry.lists().flat();
            if let Err(why) = crate::sentry::proving(&me, &[v.accept(), theirs.accept()]) {
                out.note(format!("attestation {}: no reading can count: {why}", b58(&at)));
                continue;
            }
            self.w.fill_all(&at, out)?;
            let d = self.w.attestation(&at)?;
            let v = View(&d);
            // The seats that hold a reading the attestation can count (through a prover it accepts).
            let mut held: HashMap<Address, Vec<Address>> = HashMap::new();
            for (_, sr) in lf::seat_readings(&ctx.chain, &sentry.ix.program, &sentry.at)? {
                if v.accept().prover(&sr.reading.submitter).is_ok() {
                    held.entry(sr.artifact).or_default().push(sr.reading.seat);
                }
            }
            for i in 0..v.posted() {
                let e = v.entry(i).ok_or("an entry the attestation does not hold")?;
                if e.state != la::WANTED {
                    continue;
                }
                let (krate, version) = (String::from_utf8_lossy(e.krate).into_owned(), String::from_utf8_lossy(e.version).into_owned());
                let art = sentry.ix.artifact(&sentry.at, &krate, &version);
                let mut exclude: Vec<Address> = e.counted.chunks_exact(32).map(|s| s.try_into().expect("32")).collect();
                exclude.extend(held.get(&art).into_iter().flatten());
                if self.seat.is_some_and(|s| exclude.contains(&s)) {
                    continue;
                }
                let template = sentry.template(&krate, &version)?;
                if let Some((r, st, _)) = self.w.requests_like(&template, &me)?.into_iter().find(|&(_, st, _)| st <= rq::RELEASED) {
                    out.note(format!("{krate} {version}: another keeper's request {} is {}; left to it", b58(&r), rq::state_name(st)));
                    continue;
                }
                list.push(Wanted { attestation: at, krate, version, sentry: sentry.at, exclude });
            }
        }
        Ok(list)
    }

    fn label(&self, e: &Wanted) -> String {
        format!("{} {}", e.krate, e.version)
    }

    fn work(&mut self, e: Wanted, out: &Out) -> Res<Value> {
        let ctx = self.w.ctx;
        let sentry = Sentry::at(ctx, self.w.sentries, e.sentry)?;
        let d = self.w.attestation(&e.attestation)?;
        let (mine, theirs) = (View(&d).accept(), sentry.lists());
        let theirs = theirs.flat();
        let seats = match self.seat {
            Some(s) => vec![s],
            None => {
                let mut c = crate::sentry::candidates(ctx, &[mine, theirs.accept()], &e.exclude)?;
                c.truncate(rq::MAX_SEATS);
                if c.is_empty() {
                    return Err("no seat the attestation and its sentry accept can be asked now (none reachable, no live attested seat with a listed measurement)".into());
                }
                c
            }
        };
        let who = crate::sentry::proving(&ctx.keypair()?.address(), &[mine, theirs.accept()])?;
        let mut row = read_one(ctx, &sentry, &e.krate, &e.version, &seats, who, &mut |_, _, _| Ok(Value::Null), out)?;
        row["attestation"] = b58(&e.attestation).into();
        if row["recorded"] == true && self.w.attestation(&e.attestation).is_ok_and(|d| View(&d).state() == la::OPEN) {
            let counted = self.w.fill_all(&e.attestation, out).map_err(|x| format!("recorded, but counting it failed: {x}"))?;
            let d = self.w.attestation(&e.attestation)?;
            let v = View(&d);
            let have = (0..v.posted())
                .filter_map(|i| v.entry(i))
                .find(|x| String::from_utf8_lossy(x.krate) == e.krate && String::from_utf8_lossy(x.version) == e.version)
                .map_or(0, |x| x.count());
            let line = format!("{} {}/{}", row["line"].as_str().unwrap_or_default(), have, v.quorum());
            row["line"] = line.into();
            row["counted"] = counted.into();
            row["attestation_state"] = lf::state_name(v.state()).into();
        }
        Ok(row)
    }

    fn done_when_idle(&self) -> bool {
        !self.forever
    }
}

/// One HTTP client for the ordinary polling, its requests at least a second apart per service.
struct Polite {
    agent: ureq::Agent,
    user_agent: String,
    last: HashMap<&'static str, Instant>,
    /// Requests sent, per service.
    sent: HashMap<&'static str, u64>,
}

impl Polite {
    fn new(user_agent: &str) -> Self {
        Self {
            agent: ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build(),
            user_agent: user_agent.into(),
            last: HashMap::new(),
            sent: HashMap::new(),
        }
    }

    fn pace(&mut self, service: &'static str) {
        if let Some(t) = self.last.get(service) {
            std::thread::sleep(Duration::from_secs(1).saturating_sub(t.elapsed()));
        }
        self.last.insert(service, Instant::now());
        *self.sent.entry(service).or_default() += 1;
    }

    /// crates.io's sparse index file of `krate`: version -> yanked.
    fn index(&mut self, base: &str, krate: &str) -> Res<HashMap<String, bool>> {
        let k = krate.to_ascii_lowercase();
        let path = match k.len() {
            1 => format!("1/{k}"),
            2 => format!("2/{k}"),
            3 => format!("3/{}/{k}", &k[..1]),
            _ => format!("{}/{}/{k}", &k[..2], &k[2..4]),
        };
        self.pace("crates.io");
        let url = format!("{base}/{path}");
        let text = self
            .agent
            .get(&url)
            .set("User-Agent", &self.user_agent)
            .call()
            .map_err(|e| format!("{url}: {e}"))?
            .into_string()
            .map_err(|e| format!("{url}: {e}"))?;
        Ok(text
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| Some((v["vers"].as_str()?.to_string(), v["yanked"].as_bool()?)))
            .collect())
    }

    /// OSV's `querybatch` for `versions` (crates.io): the advisory ids of each, in order.
    fn osv(&mut self, base: &str, versions: &[(String, String)]) -> Res<Vec<Vec<String>>> {
        let mut out = Vec::with_capacity(versions.len());
        let url = format!("{base}/v1/querybatch");
        for chunk in versions.chunks(1000) {
            let queries: Vec<Value> = chunk.iter().map(|(c, v)| json!({"package": {"name": c, "ecosystem": "crates.io"}, "version": v})).collect();
            self.pace("osv");
            let v: Value = self
                .agent
                .post(&url)
                .set("User-Agent", &self.user_agent)
                .send_json(json!({"queries": queries}))
                .map_err(|e| format!("{url}: {e}"))?
                .into_json()
                .map_err(|e| format!("{url}: {e}"))?;
            let results = v["results"].as_array().filter(|r| r.len() == chunk.len()).ok_or_else(|| format!("{url}: not one result a query"))?;
            for r in results {
                out.push(
                    r["vulns"].as_array().map(|vs| vs.iter().filter_map(|x| x["id"].as_str().map(str::to_string)).collect()).unwrap_or_default(),
                );
            }
        }
        Ok(out)
    }
}

/// What a watched version needs from this keeper's seat for one kind: a reading showing it, or
/// one recording that it is no longer listed.
fn needs(flag: Option<&[u8]>, seat: &Address, listed_now: bool) -> bool {
    match flag.and_then(la::FlagView::new) {
        None => listed_now,
        Some(f) if listed_now => !f.counted(seat) || !f.latest_listed(),
        Some(f) => f.latest_listed(),
    }
}

/// `lockfile watch`: one (version, kind) whose flags need a reading from this seat.
struct WatchKeeper<'a, 'b> {
    w: &'b Watchtower<'a>,
    seat: Address,
    /// The seat's attestation now, if it is attested.
    appraisal: Option<pqtlsn_sol_wire::accept::Appraisal>,
    subject: Option<Address>,
    http: Polite,
    index_base: String,
    osv_base: String,
}

struct Watched {
    krate: String,
    version: String,
    kind: u8,
    listed_now: bool,
    /// The source sentry (the attestations' sentry for a yank, their OSV sentry for an advisory).
    source: Address,
    /// The (attestation, entry) pairs to flag.
    targets: Vec<(Address, u16)>,
}

impl Keeper for WatchKeeper<'_, '_> {
    type Entry = Watched;
    /// The sources are polled once an hour unless told otherwise.
    const EVERY_S: u64 = 3_600;
    const ENTRY_GAP: Duration = Duration::from_secs(1);

    fn wanted(&mut self, out: &Out) -> Res<Vec<Watched>> {
        let ctx = self.w.ctx;
        // (crate, version) -> the attestations listing it that accept this seat: (address, index).
        let mut watched: BTreeMap<(String, String), Vec<(Address, u16)>> = BTreeMap::new();
        let mut atts: HashMap<Address, Vec<u8>> = HashMap::new();
        for (at, d) in lf::attestations(&ctx.chain, &self.w.ix.program, self.subject.as_ref())? {
            let v = View(&d);
            if v.state() == la::POSTING || v.accept().seat(&self.seat, self.appraisal.as_ref()).is_err() {
                continue;
            }
            for i in 0..v.posted() {
                let e = v.entry(i).ok_or("an entry the attestation does not hold")?;
                watched
                    .entry((String::from_utf8_lossy(e.krate).into_owned(), String::from_utf8_lossy(e.version).into_owned()))
                    .or_default()
                    .push((at, i as u16));
            }
            atts.insert(at, d);
        }
        let versions: Vec<(String, String)> = watched.keys().cloned().collect();
        let mut yanked: HashMap<(String, String), bool> = HashMap::new();
        let mut crates: Vec<String> = versions.iter().map(|(c, _)| c.clone()).collect();
        crates.dedup();
        for k in crates {
            match self.http.index(&self.index_base, &k) {
                Ok(m) => {
                    for key in versions.iter().filter(|(c, _)| *c == k) {
                        if let Some(&y) = m.get(&key.1) {
                            yanked.insert(key.clone(), y);
                        }
                    }
                }
                Err(e) => out.note(format!("crates.io index of {k}: {e}")),
            }
        }
        let any_osv = atts.values().any(|d| View(d).a32(L::OSV_SENTRY) != [0; 32]);
        let advisories: HashMap<(String, String), Vec<String>> = if any_osv {
            match self.http.osv(&self.osv_base, &versions) {
                Ok(r) => versions.iter().cloned().zip(r).collect(),
                Err(e) => {
                    out.note(format!("OSV: {e}"));
                    HashMap::new()
                }
            }
        } else {
            HashMap::new()
        };
        out.note(format!(
            "{} versions in {} attestations; {} yanked, {} with advisories",
            versions.len(),
            atts.len(),
            yanked.values().filter(|&&y| y).count(),
            advisories.values().filter(|v| !v.is_empty()).count()
        ));
        let mut list = Vec::new();
        for (key, sites) in &watched {
            for kind in [la::YANKED, la::ADVISORY] {
                let listed_now = match kind {
                    la::YANKED => yanked.get(key).copied(),
                    _ => advisories.get(key).map(|v| !v.is_empty()),
                };
                let Some(listed_now) = listed_now else { continue };
                // One reading per source sentry: the attestations naming another are another entry.
                let mut by_source: BTreeMap<Address, Vec<(Address, u16)>> = BTreeMap::new();
                for &(at, i) in sites {
                    let d = &atts[&at];
                    let source = View(d).a32(if kind == la::ADVISORY { L::OSV_SENTRY } else { L::SENTRY });
                    if source == [0; 32] {
                        continue;
                    }
                    let fd = ctx.chain.account(&self.w.ix.flag_address(&at, i, kind))?.map(|a| a.data);
                    if needs(fd.as_deref(), &self.seat, listed_now) {
                        by_source.entry(source).or_default().push((at, i));
                    }
                }
                for (source, targets) in by_source {
                    list.push(Watched { krate: key.0.clone(), version: key.1.clone(), kind, listed_now, source, targets });
                }
            }
        }
        Ok(list)
    }

    fn label(&self, e: &Watched) -> String {
        format!("{} {} {}", e.krate, e.version, lf::kind_name(e.kind))
    }

    fn work(&mut self, e: Watched, out: &Out) -> Res<Value> {
        let ctx = self.w.ctx;
        let w = self.w;
        let seat = self.seat;
        let me = ctx.keypair()?.address();
        let sentry = Sentry::at(ctx, w.sentries, e.source)?;
        let flag_with = |req: &Address, requester: &Address, out: &Out| -> Value {
            let sent: Vec<Value> = e
                .targets
                .iter()
                .map(|(at, i)| {
                    let r = w
                        .attestation(at)
                        .and_then(|d| w.flag_ixs(at, &d, *i, e.kind, req, &seat, requester, out))
                        .and_then(|ixs| send(ctx, "lockfile_flag", &ixs, out));
                    json!({"attestation": b58(at), "entry": i, "flag": r.map_or_else(|x| format!("refused: {x}"), |l| l.line())})
                })
                .collect();
            sent.into()
        };
        let template = sentry.template(&e.krate, &e.version)?;
        let like = w.requests_like(&template, &me)?;
        if let Some((r, st, _)) = like.iter().find(|&&(_, st, _)| st <= rq::RELEASED) {
            return Ok(json!({"line": format!("another keeper's request {} is {}: left to it", b58(r), rq::state_name(*st)), "skipped": true}));
        }
        // A reading concluded and not yet closed is used as it is.
        if let Some(&(req, st, _)) = like.iter().filter(|&&(_, st, _)| st == rq::FULFILLED || st == rq::UNANSWERED).max_by_key(|x| x.2) {
            let d = crate::finish::request(ctx, &req)?;
            let requester: Address = d[rq::REQUESTER..rq::REQUESTER + 32].try_into().expect("32");
            let flagged = flag_with(&req, &requester, out);
            return Ok(
                json!({"line": format!("request {} {} (reused)  flagged", b58(&req), rq::state_name(st)), "request": b58(&req), "reused": true, "flags": flagged, "listed_by_poll": e.listed_now}),
            );
        }
        let mut then = |req: &Address, _: &Answer, out: &Out| Ok(flag_with(req, &me, out));
        // Proved by this key if every list takes it, else by a prover every list takes.
        let datas = e.targets.iter().map(|(at, _)| w.attestation(at)).collect::<Res<Vec<_>>>()?;
        let theirs = sentry.lists().flat();
        let accepts: Vec<_> = datas.iter().map(|d| View(d).accept()).chain([theirs.accept()]).collect();
        let who = crate::sentry::proving(&me, &accepts)?;
        let mut row = read_one(ctx, &sentry, &e.krate, &e.version, &[seat], who, &mut then, out)?;
        row["line"] = format!("{}  flagged", row["line"].as_str().unwrap_or_default()).into();
        row["kind"] = lf::kind_name(e.kind).into();
        row["listed_by_poll"] = e.listed_now.into();
        Ok(row)
    }
}

/// `COMPLETE, 3 of 3 entries`, `OPEN, 1 reading missing`.
fn summary_line(d: &[u8]) -> String {
    let v = View(d);
    let st = lf::state_name(v.state());
    match v.state() {
        la::OPEN => format!("{st}, {} reading(s) missing of {} {}", v.readings_missing(), v.n_entries(), entries_word(v.n_entries() as u32)),
        _ => format!("{st}, {} crates.io {}", v.n_entries(), entries_word(v.n_entries() as u32)),
    }
}

fn print_attestation(at: &Address, d: &[u8], out: &mut Out) {
    let v = View(d);
    out.line(format!("  subject {}  sentry {}  quorum {}", b58(&v.a32(L::SUBJECT)), b58(&v.a32(L::SENTRY)), v.quorum()));
    print_lists(&Lists::of(&v.accept()), out);
    out.line(format!("  bounty {} DREGG a reading: {} owed, {} paid", dregg(v.u64(L::BOUNTY)), dregg(v.u64(L::OWED)), dregg(v.u64(L::PAID))));
    out.line(format!("  entries digest {}  lockfile sha256 {}", hex(&v.a32(L::DIGEST)), hex(&v.a32(L::LOCKFILE_SHA256))));
    out.set("kind", "attestation");
    out.set("attestation", b58(at));
    out.set("state", lf::state_name(v.state()));
    out.set("subject", b58(&v.a32(L::SUBJECT)));
    out.set("payer", b58(&v.a32(L::PAYER)));
    out.set("sentry", b58(&v.a32(L::SENTRY)));
    out.set("authority_signed", d[L::AUTHORITY_SIGNED] == 1);
    out.set("upgrade_authority", b58(&v.a32(L::AUTHORITY)));
    out.set("deploy_slot", v.u64(L::DEPLOY_SLOT));
    out.set("quorum", v.quorum());
    out.set("entries", v.n_entries());
    out.set("present", v.present());
    out.set("readings_missing", v.readings_missing());
    out.set("entries_digest", hex(&v.a32(L::DIGEST)));
    out.set("lockfile_sha256", hex(&v.a32(L::LOCKFILE_SHA256)));
    out.set("bounty", v.u64(L::BOUNTY));
    out.set("owed", v.u64(L::OWED));
    out.set("paid", v.u64(L::PAID));
    out.set("deadline_slot", v.u64(L::DEADLINE_SLOT));
    out.set("osv_sentry", b58(&v.a32(L::OSV_SENTRY)));
    out.set("flag_bounty", v.u64(L::FLAG_BOUNTY));
    out.set("watch_pool", v.u64(L::WATCH_POOL));
    out.set("watch_until", v.u64(L::WATCH_UNTIL));
    if v.state() == la::FAILED {
        let i = u32::from_le_bytes(d[L::FAIL_ENTRY..L::FAIL_ENTRY + 4].try_into().expect("4")) as usize;
        if let (Some(e), Some(sr)) = (v.entry(i), reg::SeatReading::from_bytes(&d[L::FAIL_READING..L::FAIL_READING + reg::layout::seat_reading::LEN]))
        {
            out.line(format!(
                "  FAILED at {} {}: the lockfile says {}, seat {} read {} (request {})",
                String::from_utf8_lossy(e.krate),
                String::from_utf8_lossy(e.version),
                hex(&e.checksum),
                b58(&sr.reading.seat),
                hex(&sr.reading.checksum),
                b58(&sr.reading.request)
            ));
            out.set(
                "failed",
                json!({"entry": i, "crate": String::from_utf8_lossy(e.krate), "version": String::from_utf8_lossy(e.version),
                    "lockfile_checksum": hex(&e.checksum), "seat": b58(&sr.reading.seat), "registry_checksum": hex(&sr.reading.checksum),
                    "request": b58(&sr.reading.request), "requester": b58(&sr.requester)}),
            );
        }
    }
}

/// Print the account at `address` if it is an attestation (by its magic); false if not.
pub fn describe(_ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    if View::new(data).is_none() {
        return Ok(false);
    }
    out.line(format!("attestation {} {}", b58(address), summary_line(data)));
    print_attestation(address, data, out);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use crate::cli::{Cli, Cmd};
    use clap::Parser;

    fn parse(args: &[&str]) -> Result<super::Cmd, clap::Error> {
        let mut v = vec!["pqtlsn-sol", "lockfile"];
        v.extend_from_slice(args);
        match Cli::try_parse_from(v)?.cmd {
            Cmd::Lockfile(c) => Ok(c),
            _ => unreachable!(),
        }
    }

    /// Day one (e) as `sol/client/tests/day_one.sh` types it; the bounty is DREGG.
    #[test]
    fn the_day_one_watchtower_lines_parse() {
        let s = "4eCES6qrR4TmEw1JTpGU4NTUzmCm8ZZMR8tH8i4NTd5K";
        let Ok(super::Cmd::Attest(a)) = parse(&["attest", "--subject", s, "--lockfile", "Cargo.lock", "--quorum", "1", "--bounty", "400"]) else {
            panic!("attest")
        };
        assert_eq!((a.bounty, a.quorum, a.subject.as_str()), (Some(400_000_000), 1, s));
        let Ok(super::Cmd::Keep(k)) = parse(&["keep", "--subject", s, "--rounds", "1"]) else { panic!("keep") };
        assert_eq!(k.keep.rounds, Some(1));
        assert!(matches!(parse(&["verify", "--subject", s, "--lockfile", "Cargo.lock"]), Ok(super::Cmd::Verify(_))));
    }

    #[test]
    fn the_subject_is_never_called_program() {
        assert!(parse(&["attest", "--program", "x", "--lockfile", "Cargo.lock"]).is_err());
        assert!(parse(&["attest", "--subject", "x", "--lockfile", "Cargo.lock", "--bounty", "1.0000001"]).is_err(), "7 decimals of DREGG");
    }
}
