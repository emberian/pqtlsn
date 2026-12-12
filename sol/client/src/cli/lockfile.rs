//! `pqtlsn-sol lockfile`: the lockfile watchtower (`sol/lockfile`, `docs/LOCKFILE_ATTESTATION.md`).
//!
//! A program's publisher (or anyone) attests its dependency closure (`attest --subject PROGRAM
//! --lockfile Cargo.lock --package NAME`): every crates.io package the program's package reaches by
//! normal and build edges, read from the lockfile and its workspace members' manifests beside it,
//! with a bounty for each reading still missing, and the seats (by address, or by image on a
//! platform) and provers whose readings count, fixed then (default: the sentry's). Keepers read the
//! wanted entries through the registry sentry, asking seats the attestation accepts at random (live
//! attested seats of a listed image on a listed platform included, found by their records), proved by the
//! keeper's own key where the lists take it and otherwise by a listed prover its pool request
//! names, and count each reading from its request while it is open, paid as it counts, a yank it
//! shows flagged in the same flow (`keep`); a reader checks a lockfile against the attestations of
//! a program under its own terms (`verify`, which recomputes the closure of the root package the
//! attestation names). After it completes, `watch` keeps the attestation's yanks flagged and its
//! advisories read, every entry in one OSV session per batch, negatives included.
//!
//! `--subject` is always the attested program.

use crate::cli::sentry::{
    batch_label, held_all, keep_batch, print_lists, read_batch, read_checksums, response_at, seat_or_only, send, AcceptArgs, After, Budgets, Held,
    KeptBatch, PoolBond, ProverMaxBond, Read, SeatMemory, Sentry, Which,
};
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
    /// ordinary HTTP; on a yank a flag lacks, one notarized reading, then Flag; for advisories, one
    /// notarized OSV batch reading of every entry (Sweep: the negatives, dated) and the flags.
    Watch(WatchArgs),
    /// Flag an entry with a concluded reading (anyone may; the reading's requester is paid).
    Flag(FlagArgs),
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
    /// The program's Cargo.lock (its workspace's, with the members' Cargo.toml beside it).
    #[arg(long)]
    pub lockfile: PathBuf,
    /// The program's package, whose dependency closure is attested. Default: the lockfile's only
    /// path package.
    #[arg(long)]
    pub package: Option<String>,
    /// Whose readings count (default, if none of these is given: the sentry's lists as they are
    /// now). Fixed at creation.
    #[command(flatten)]
    pub accept: AcceptArgs,
    /// Seats that must agree on each entry.
    #[arg(long, default_value_t = 1)]
    pub quorum: u8,
    /// DREGG paid for each reading that counts. Default: what a keeper pays out for the reading at
    /// the stock fees, its share of the escrow of the batch its planner asks, the larger under
    /// either suite (`lockfile::default_bounty`: 48.3175 DREGG with no prover listed, 12 readings;
    /// 107.04 when provers are listed, the 7 readings a stock prover's bond leaves, with the
    /// prover's fee and the template list), so a keeper at stock settings never loses by default.
    #[arg(long, value_parser = parse_dregg)]
    pub bounty: Option<u64>,
    /// Slots until an incomplete attestation lapses (default: at least a day, `timing::DAY_SLOTS`).
    #[arg(long, default_value_t = pqtlsn_sol_wire::timing::DAY_SLOTS)]
    pub deadline_slots: u64,
    /// Sign as the program's upgrade authority (your keypair must be it): readers may require it.
    #[arg(long)]
    pub as_authority: bool,
    /// DREGG paid to each counted reading's requester when a flag is confirmed. Default: the default
    /// bounty (`lockfile::default_bounty`), whatever --bounty says.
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
    /// The lockfile to check (its workspace's, with the members' Cargo.toml beside it): the
    /// closure of the package an attestation names is recomputed from it.
    #[arg(long)]
    pub lockfile: PathBuf,
    /// A seat you trust (name or address; repeat). Default: the profile's seats.
    #[arg(long = "seat")]
    pub seats: Vec<String>,
    /// An image (hex) you trust any attested seat running it by, on a platform you trust (repeat).
    /// Default: none, so an attestation accepting seats by image is refused.
    #[arg(long = "image")]
    pub images: Vec<String>,
    /// A platform (hex) you trust an attested seat on (repeat).
    #[arg(long = "platform")]
    pub platforms: Vec<String>,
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
    pub memory: SeatMemory,
    #[command(flatten)]
    pub bond: ProverMaxBond,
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
    /// A yank's response of the reading's list (0 for a request of one).
    #[arg(long, default_value_t = 0)]
    pub response: usize,
    /// An advisory's batch reading covers the entries from this index...
    #[arg(long, required_if_eq("kind", "advisory"))]
    pub first: Option<u16>,
    /// ...this many of them.
    #[arg(long, required_if_eq("kind", "advisory"))]
    pub count: Option<u16>,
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
            keeper::run(
                &mut WantedKeeper { w: &w, seat, subject, forever: a.forever, budgets: Budgets::new(a.memory), max_bond: a.bond.get() },
                &a.keep,
                out,
            )
        }
        Cmd::Watch(a) => w.watch(&a, out),
        Cmd::Flag(a) => w.flag(&a, out),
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

/// The closure of `package` (default: the only path package) in the lockfile at `path`.
fn read_lock(path: &Path, package: Option<&str>) -> Res<Lock> {
    let root = match package {
        Some(p) => p.to_string(),
        None => match lf::path_packages(path)?.as_slice() {
            [one] => one.clone(),
            many => return Err(format!("--package: the program's package, one of the lockfile's path packages: {}", many.join(", "))),
        },
    };
    lf::read(path, &root).map_err(|e| format!("--lockfile {}: {e}", path.display()))
}

fn entries_word(n: u32) -> &'static str {
    if n == 1 {
        "entry"
    } else {
        "entries"
    }
}

/// An artifact's reading that can count while POSTING: entry, artifact, which reading, and whether
/// it names the entry's checksum.
struct Reusable {
    index: u16,
    artifact: Address,
    latest: bool,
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
            ix: AttIx { program: ctx.program(App::Lockfile)?, mint: ctx.mint()? },
            sentries: SentryIx { program: ctx.program(App::Sentry)? },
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

    /// The sentry's readings that can count while POSTING, at most what each entry still needs:
    /// each wanted entry's artifact's first and latest reading, from a seat and a prover the
    /// attestation accepts, not counted yet (one listing of the artifacts).
    fn reusable(&self, d: &[u8]) -> Res<Vec<Reusable>> {
        let v = View(d);
        let (sentry_program, sentry) = (v.a32(L::SENTRY_PROGRAM), v.a32(L::SENTRY));
        let accept = v.accept();
        let wanted: Vec<(usize, Address)> = (0..v.posted())
            .filter_map(|i| v.entry(i).map(|e| (i, e)))
            .filter(|(_, e)| e.state == la::WANTED)
            .map(|(i, e)| (i, lf::artifact(&sentry_program, &sentry, &String::from_utf8_lossy(e.krate), &String::from_utf8_lossy(e.version))))
            .collect();
        let accounts = self.ctx.chain.accounts(&wanted.iter().map(|w| w.1).collect::<Vec<_>>())?;
        let mut out = Vec::new();
        for ((i, art), acc) in wanted.into_iter().zip(accounts) {
            let Some(acc) = acc.filter(|a| a.owner == sentry_program && crate::cli::sentry::is_artifact(&a.data)) else { continue };
            let (Some(e), Some(h)) = (v.entry(i), reg::History::read(&acc.data)) else { continue };
            if h.count == 0 {
                continue;
            }
            let mut room = usize::from(v.quorum()).saturating_sub(e.count());
            // What each reading's seat counts as here (its address if listed, its platform if
            // attested): one per machine.
            let mut seen: Vec<[u8; 32]> = Vec::new();
            for (latest, r) in [(false, h.first), (true, h.latest)] {
                let Ok(id) = accept.answer(&r.seat, &r.submitter, r.appraisal.as_ref()) else { continue };
                if room == 0 || seen.contains(&id) || pqtlsn_sol_wire::accept::listed(e.counted, &id) {
                    continue;
                }
                seen.push(id);
                room -= 1;
                out.push(Reusable { index: i as u16, artifact: art, latest, agrees: r.checksum == e.checksum });
            }
        }
        Ok(out)
    }

    /// While POSTING, count every reading the sentry already holds that can count, eight a
    /// transaction, unpaid. A reading that names another checksum is sent first and alone: it fails
    /// the attestation, after which no other counts.
    fn reuse_all(&self, at: &Address, out: &Out) -> Res<usize> {
        let d = self.attestation(at)?;
        let mut items = self.reusable(&d)?;
        if let Some(k) = items.iter().position(|f| !f.agrees) {
            items = vec![items.swap_remove(k)];
        }
        for group in items.chunks(8) {
            let ixs: Vec<Instruction> = group.iter().map(|f| self.ix.reuse(*at, f.artifact, f.index, f.latest)).collect();
            send(self.ctx, "lockfile_reuse", &ixs, out)?;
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
        let lock = read_lock(&a.lockfile, a.package.as_deref())?;
        for (n, v, s) in &lock.others {
            out.note(format!("in the closure, not attested (not crates.io): {n} {v} {s}"));
        }
        if !lock.unread.is_empty() {
            // Every workspace member's manifest is under the lockfile's directory: a reached path
            // crate with none there is outside the workspace, and the lockfile holds none of its
            // dev-dependencies.
            out.note(format!("path crates outside the workspace (no dev-dependency of theirs is in the lockfile): {}", lock.unread.join(", ")));
        }
        out.note(format!(
            "the closure of {}: {} of the lockfile's {} crates.io entries, {} path crates (the source tree), {} others",
            lock.root,
            lock.entries.len(),
            lock.lockfile_entries,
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
        let len = AttIx::account_len(&lock, a.quorum, &lists)?;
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
        // As many entries a transaction as the cluster's largest transaction holds.
        let fee = self.ctx.chain.priority_fee();
        let room = lf::post_room(|n| {
            crate::net::transaction(&[self.ix.post(p, at, &vec![0; n])], &[&payer], &[0; 32], fee, pqtlsn_sol_seat::soltx::CU_MAX, || {
                self.ctx.chain.v1()
            })
            .is_ok()
        });
        for b in lock.post_batches(room) {
            send(self.ctx, "lockfile_post", &[self.ix.post(p, at, &b)], out)?;
        }
        let found = self.reuse_all(&at, out)?;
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
        for (fa, fd) in lf::flags(&self.ctx.chain, &self.ix.program, Some((at, v.u64(L::CREATED_SLOT))))? {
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
        (trusted_images, trusted_platforms): (&[[u8; 32]], &[[u8; 32]]),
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
        let untrusted: Vec<String> = v
            .accept()
            .seats
            .chunks_exact(32)
            .map(|s| <Address>::try_from(s).expect("32"))
            .filter(|s| !trusted.contains(s))
            .map(|s| b58(&s))
            .collect();
        if !untrusted.is_empty() {
            no.push(format!("accepts seats you do not trust: {}", untrusted.join(" ")));
        }
        for (what, listed, trusted) in [("images", v.accept().images, trusted_images), ("platforms", v.accept().platforms, trusted_platforms)] {
            let unknown: Vec<String> = listed.chunks_exact(32).filter(|m| !trusted.iter().any(|t| t[..] == **m)).map(hex).collect();
            if !unknown.is_empty() {
                no.push(format!("accepts attested seats by {what} you do not trust: {}", unknown.join(" ")));
            }
        }
        if v.quorum() < a.quorum {
            no.push(format!("quorum {} < {}", v.quorum(), a.quorum));
        }
        no.extend(lf::closure_objection(d, lock, a.allow_others));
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
        let names: Vec<String> = if a.seats.is_empty() {
            self.ctx.profile.seats.iter().filter(|(_, s)| s.account.is_some()).map(|(n, _)| n.clone()).collect()
        } else {
            a.seats.clone()
        };
        if names.is_empty() {
            return Err(format!("profile \"{}\" has no seats: name the seats you trust with --seat", self.ctx.name));
        }
        let trusted: Vec<Address> = names.iter().map(|n| self.ctx.seat(n).map(|x| x.0)).collect::<Res<_>>()?;
        let hashes = |flag: &str, l: &[String]| {
            l.iter().map(|h| pqtlsn_crypto::parse_hex_array::<32>(h).ok_or(format!("--{flag} {h}: 32 bytes of hex"))).collect::<Res<Vec<[u8; 32]>>>()
        };
        let (images, platforms) = (hashes("image", &a.images)?, hashes("platform", &a.platforms)?);
        let current =
            self.ctx.chain.account(&crate::program_data(&subject))?.map(|a| a.data).filter(|d| d.len() >= 45 && d[..4] == 3u32.to_le_bytes()).map(
                |d| {
                    let authority = if d[12] == 1 { d[13..45].try_into().expect("32") } else { [0; 32] };
                    (u64::from_le_bytes(d[4..12].try_into().expect("8")), authority)
                },
            );
        let atts = lf::attestations(&self.ctx.chain, &self.ix.program, Some(&subject))?;
        let mut rejected = Vec::new();
        // The closure of each root an attestation names, computed once.
        let mut locks: HashMap<String, Res<Lock>> = HashMap::new();
        for (at, d) in &atts {
            let root = String::from_utf8_lossy(View(d).root()).into_owned();
            let lock = match locks.entry(root.clone()).or_insert_with(|| lf::read(&a.lockfile, &root)) {
                Ok(l) => l,
                Err(e) => {
                    rejected.push(format!("{} refused: its package {root}: {e}", b58(at)));
                    continue;
                }
            };
            let mut no = self.objections(d, lock, &sentry, &trusted, (&images, &platforms), a, current)?;
            let flags = self.flag_list(at, d)?;
            if a.refuse_flagged {
                for f in flags.iter().filter(|f| f["confirmed"] == true) {
                    no.push(format!("flagged {} {} {} {}", f["kind"], f["crate"], f["version"], f["id"]));
                }
            }
            if no.is_empty() {
                let v = View(d);
                let seat_names: Vec<String> = v
                    .accept()
                    .seats
                    .chunks_exact(32)
                    .map(|s| <Address>::try_from(s).expect("32"))
                    .map(|s| trusted.iter().position(|t| *t == s).map_or_else(|| b58(&s), |i| names[i].clone()))
                    .collect();
                let images: Vec<String> = v.accept().images.chunks_exact(32).map(hex).collect();
                let platforms: Vec<String> = v.accept().platforms.chunks_exact(32).map(hex).collect();
                let by = if images.is_empty() {
                    String::new()
                } else {
                    format!(" or attested seats running [{}] on [{}]", images.join(", "), platforms.join(", "))
                };
                out.line(format!("verified: every entry attested by {} of [{}]{by}", v.quorum(), seat_names.join(", ")));
                out.line(format!(
                    "  attestation {}  {} crates.io {}: the closure of {} ({} of the lockfile's {})",
                    b58(at),
                    v.n_entries(),
                    entries_word(v.n_entries() as u32),
                    lock.root,
                    lock.entries.len(),
                    lock.lockfile_entries
                ));
                let (read, listed, oldest) = advisory_summary(&v);
                if read > 0 {
                    out.line(format!(
                        "  OSV: {read} of {} entries read, {listed} with an advisory, the oldest reading dated {}",
                        v.n_entries(),
                        crate::out::iso_date(oldest)
                    ));
                }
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
                out.set("root", lock.root.clone());
                out.set("seats", seat_names);
                out.set("images", images);
                out.set("platforms", platforms);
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

    /// The `Flag` of entry `index` of attestation `att` (bytes `d`) with `reading` of `request`
    /// (from `seat`, of `requester`), preceded by the creation of each requester's account it would
    /// pay.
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
        reading: lf::FlagReading<'_>,
        out: &Out,
    ) -> Res<Vec<Instruction>> {
        let v = View(d);
        let source = v.a32(if kind == la::ADVISORY { L::OSV_SENTRY } else { L::SENTRY });
        let fd = self.ctx.chain.account(&self.ix.flag_of(att, d, index, kind))?.map(|a| a.data);
        let me = self.ctx.keypair()?.address();
        let mut ixs = Vec::new();
        let mut tokens = Vec::new();
        let counts_as = crate::sentry::counts_as(self.ctx, &v.accept(), seat)?.unwrap_or(*seat);
        for p in lf::flag_payees(d, fd.as_deref(), &counts_as, requester) {
            let (t, create) = self.ctx.token_to("requester", &p, &me, out)?;
            ixs.extend(create);
            tokens.push(t);
        }
        ixs.push(self.ix.flag(me, *att, v.u64(L::CREATED_SLOT), index, kind, source, *request, reading, &tokens));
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
        let yank = response_at(self.ctx, &req, &rd, a.response)?;
        let reading = match (kind, a.first.zip(a.count)) {
            (la::ADVISORY, Some((first, n))) => lf::FlagReading::Advisory { first, n },
            _ => lf::FlagReading::Yank(&yank),
        };
        let ixs = self.flag_ixs(&at, &d, a.index, kind, &req, &seat, &requester, reading, out)?;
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
    budgets: Budgets,
    /// The bond the provers its pool requests list post at most ([`ProverMaxBond`]).
    max_bond: u64,
}

/// The seats a reading of attestation bytes `d` by `sentry` that excludes `exclude` is asked of
/// now: `named`, or up to four the attestation and its sentry accept.
fn seats_to_ask(ctx: &Ctx, named: Option<Address>, d: &[u8], sentry: &Sentry, exclude: &[[u8; 32]]) -> Res<Vec<Address>> {
    if let Some(s) = named {
        return Ok(vec![s]);
    }
    let theirs = sentry.lists();
    let mut c = crate::sentry::candidates(ctx, &[View(d).accept(), theirs.flat().accept()], exclude)?;
    c.truncate(rq::MAX_SEATS);
    if c.is_empty() {
        return Err("no seat the attestation and its sentry accept can be asked now (none reachable, no live attested seat of a listed image on a listed platform)".into());
    }
    Ok(c)
}

/// An entry wanted.
struct Wanted {
    attestation: Address,
    index: u16,
    krate: String,
    version: String,
    sentry: Address,
    /// What the seats it needs no reading of count as (`Accept::seat`): counted already.
    exclude: Vec<[u8; 32]>,
}

impl Keeper for WantedKeeper<'_, '_> {
    /// A batch of wanted entries of one attestation that need readings from the same seats, as
    /// many as one session reads and the seats it would ask admit ([`Sentry::batch_size`]).
    type Entry = Vec<Wanted>;
    const ENTRY_GAP: Duration = Duration::from_secs(1);

    fn wanted(&mut self, out: &Out) -> Res<Vec<Vec<Wanted>>> {
        let ctx = self.w.ctx;
        let me = ctx.keypair()?.address();
        // This key's expired requests settled and closed first (their escrow back), so that only
        // the ones still open are held for their readings ([`Held`]).
        crate::finish::sweep(ctx, out)?;
        let held = held_all(ctx)?;
        let mut list = Vec::new();
        for (at, d) in lf::attestations(&ctx.chain, &self.w.ix.program, self.subject.as_ref())? {
            let v = View(&d);
            if v.state() != la::OPEN || v.a32(L::SENTRY_PROGRAM) != self.w.sentries.program {
                continue;
            }
            let sentry = Sentry::at(ctx, self.w.sentries, v.a32(L::SENTRY))?;
            let theirs = sentry.lists().flat();
            if let Err(why) = crate::sentry::proving(&me, &[v.accept(), theirs.accept()], &|_: &Address| None) {
                out.note(format!("attestation {}: no reading can count: {why}", b58(&at)));
                continue;
            }
            for i in 0..v.posted() {
                let e = v.entry(i).ok_or("an entry the attestation does not hold")?;
                if e.state != la::WANTED {
                    continue;
                }
                let (krate, version) = (String::from_utf8_lossy(e.krate).into_owned(), String::from_utf8_lossy(e.version).into_owned());
                let exclude: Vec<[u8; 32]> = e.counted.chunks_exact(32).map(|s| s.try_into().expect("32")).collect();
                if let Some(s) = self.seat {
                    if crate::sentry::counts_as(ctx, &v.accept(), &s)?.is_some_and(|id| exclude.contains(&id)) {
                        continue;
                    }
                }
                list.push(Wanted { attestation: at, index: i as u16, krate, version, sentry: sentry.at, exclude });
            }
        }
        // Batches: entries of one attestation that exclude the same seats, in order.
        let mut batches: Vec<Vec<Wanted>> = Vec::new();
        for w in list {
            match batches.last_mut() {
                Some(b) if (b[0].attestation, &b[0].exclude) == (w.attestation, &w.exclude) => b.push(w),
                _ => batches.push(vec![w]),
            }
        }
        // Each cut for the seats it would ask: by their budgets, at most what a seat that refused as
        // busy takes now, within the bond of the provers a pool request lists (a keeper proving its
        // own readings posts none), and around the runs this key's open requests still read (each
        // answered again, not paid for twice). A group that cannot fit one reading is said, and the
        // other groups are read.
        let mut out_batches = Vec::new();
        for b in batches {
            let sentry = Sentry::at(ctx, self.w.sentries, b[0].sentry)?;
            let d = self.w.attestation(&b[0].attestation)?;
            let seats = seats_to_ask(ctx, self.seat, &d, &sentry, &b[0].exclude)?;
            let (budget, most) = (self.budgets.least(ctx, &seats), self.budgets.most(&seats));
            let who = crate::sentry::proving(&me, &[View(&d).accept(), sentry.lists().flat().accept()], &|_: &Address| None)?;
            let bond = PoolBond::of(ctx, &who, &seats, self.max_bond);
            let names: Vec<(String, String)> = b.iter().map(|e| (e.krate.clone(), e.version.clone())).collect();
            let cut = match sentry.plan(ctx, &names, &held, budget, most, bond.as_ref(), out) {
                Ok(cut) => cut,
                Err(why) => {
                    out.note(format!("attestation {}: {} not asked now: {why}", b58(&b[0].attestation), batch_label(&names)));
                    continue;
                }
            };
            let mut b = b.into_iter();
            for r in cut {
                out_batches.push(b.by_ref().take(r.len()).collect());
            }
        }
        Ok(out_batches)
    }

    fn label(&self, b: &Vec<Wanted>) -> String {
        batch_label(&b.iter().map(|e| (e.krate.clone(), e.version.clone())).collect::<Vec<_>>())
    }

    fn work(&mut self, batch: Vec<Wanted>, out: &Out) -> Res<Value> {
        let ctx = self.w.ctx;
        let e = &batch[0];
        let sentry = Sentry::at(ctx, self.w.sentries, e.sentry)?;
        let d = self.w.attestation(&e.attestation)?;
        let (mine, theirs) = (View(&d).accept(), sentry.lists());
        let theirs = theirs.flat();
        let names: Vec<(String, String)> = batch.iter().map(|x| (x.krate.clone(), x.version.clone())).collect();
        let me = ctx.keypair()?.address();
        let w = self.w;
        let (att, sentry_at) = (e.attestation, e.sentry);
        let indices: Vec<u16> = batch.iter().map(|x| x.index).collect();
        // With the settlement, while the request is open: count each response read whole (its
        // requester, this key, paid), and flag a yank one shows with the same reading where the
        // attestation pays flags.
        let mut then = |r: &Read<'_>, out: &Out| -> Res<After> {
            let (token, mut create) = ctx.token_to("requester", &me, &me, out)?;
            let mut parts = Vec::new();
            let d = w.attestation(&att)?;
            for ((&index, at), reply) in indices.iter().zip(&r.at).zip(&r.answer.responses) {
                let Some(reply) = reply else { continue };
                let fill: Vec<Instruction> =
                    std::mem::take(&mut create).into_iter().chain([w.ix.fill(att, sentry_at, r.request, token, index, at)]).collect();
                parts.push(("lockfile_fill", fill));
                let yanked = reply.values.get(4).map(Vec::as_slice) == Some(&b"true"[..]);
                // Only a flag this reading adds to: a refused part would send the settlement's
                // parts one by one.
                if keeper_flags(yanked, &d) {
                    let fd = ctx.chain.account(&w.ix.flag_of(&att, &d, index, la::YANKED))?.map(|a| a.data);
                    let id = crate::sentry::counts_as(ctx, &View(&d).accept(), &r.answer.seat)?.unwrap_or(r.answer.seat);
                    if needs(fd.as_deref(), &id, true) {
                        parts.push((
                            "lockfile_flag",
                            w.flag_ixs(&att, &d, index, la::YANKED, &r.request, &r.answer.seat, &me, lf::FlagReading::Yank(at), out)?,
                        ));
                    }
                }
            }
            Ok(After { parts, value: Value::Null })
        };
        let kept = KeptBatch { template: sentry.list_template(&names)?, readings: names.len(), booked: sentry.booking(ctx, &names, out)? };
        let (named, exclude) = (self.seat, &e.exclude);
        let chosen = || seats_to_ask(ctx, named, &d, &sentry, exclude);
        let ask = |seats: &[Address], held: Option<&Held>| {
            let who = match held {
                Some(h) => h.proving(),
                None => crate::sentry::proving(&me, &[mine, theirs.accept()], &|p: &Address| crate::sentry::last_commit_slot(ctx, p))?,
            };
            read_checksums(ctx, &sentry, &names, seats, &who, held.map(|h| h.request), &mut then, out)
        };
        let mut row = keep_batch(ctx, &mut self.budgets, &kept, chosen, ask, out)?;
        if row["skipped"] == true {
            return Ok(row);
        }
        row["attestation"] = b58(&att).into();
        let d = self.w.attestation(&att)?;
        let v = View(&d);
        let counted = indices.iter().filter(|&&i| v.entry(usize::from(i)).is_some_and(|x| x.count() >= usize::from(v.quorum()))).count();
        row["line"] = format!("{} present {counted}/{}", row["line"].as_str().unwrap_or_default(), indices.len()).into();
        row["attestation_state"] = lf::state_name(v.state()).into();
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

/// What a watched version needs from this keeper's seat, which counts as `counts_as` under the
/// attestation's lists (`Accept::seat`: its address if listed, its platform if attested), for one
/// kind: a reading showing it (while the flag still has room for this machine's evidence: it holds
/// `quorum` seats', and is confirmed when full), or one recording that it is listed again, or no
/// longer.
fn needs(flag: Option<&[u8]>, counts_as: &[u8; 32], listed_now: bool) -> bool {
    match flag.and_then(la::FlagView::new) {
        None => listed_now,
        Some(f) if listed_now => !f.latest_listed() || (!f.confirmed() && !f.counted(counts_as)),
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

/// One reading the watch needs from this keeper's seat.
enum Watched {
    /// A crates.io reading of one version: its yank flag in each attestation listing it.
    Yank {
        krate: String,
        version: String,
        listed_now: bool,
        /// The attestations' sentry.
        source: Address,
        /// The (attestation, entry) pairs to flag.
        targets: Vec<(Address, u16)>,
    },
    /// An OSV batch reading of one attestation's entries `first ..`: their sweep, and the flags it
    /// raises or updates.
    Advisories { attestation: Address, source: Address, first: u16, names: Vec<(String, String)>, ranges: reg::Ranges },
}

/// The runs of attestation `v`'s entries an OSV batch reads (each one request record and at most
/// eight list queries; `expected[i]` the length of entry *i*'s first advisory id as polled, 0 for
/// none): `(first, n, ranges)`. `None` if one entry alone does not fit.
fn batches(v: &View<'_>, expected: &[usize]) -> Option<Vec<(usize, usize, reg::Ranges)>> {
    let mut out = Vec::new();
    let mut first = 0usize;
    let fits = |first: usize, n: usize| -> Option<reg::Ranges> {
        let mut head = [0u8; reg::MAX_BATCH_HEAD];
        let body = reg::osv_batch_body_len(v.names(first, n)?)?;
        let h = reg::osv_batch_head(b"api.osv.dev", body, &mut head)?;
        (h + body <= reg::MAX_BATCH_TEMPLATE).then_some(())?;
        reg::osv_batch_ranges(&expected[first..first + n], 0)
    };
    while first < v.posted() {
        let mut n = 1;
        let mut best = fits(first, 1)?;
        while first + n < v.posted() {
            match fits(first, n + 1) {
                Some(r) => (n, best) = (n + 1, r),
                None => break,
            }
        }
        out.push((first, n, best));
        first += n;
    }
    Some(out)
}

/// What attestation `v`'s OSV readings say: entries read, entries listed, the oldest reading's date.
fn advisory_summary(v: &View<'_>) -> (usize, usize, u64) {
    let read: Vec<_> = (0..v.posted()).filter_map(|i| v.entry(i)).filter(|e| e.advisory != la::ADV_UNREAD).collect();
    (read.len(), read.iter().filter(|e| e.advisory == la::ADV_LISTED).count(), read.iter().map(|e| e.advisory_date).min().unwrap_or(0))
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
        let mut atts: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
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
            let Some(&listed_now) = yanked.get(key) else { continue };
            // One reading per sentry: the attestations naming another are another entry.
            let mut by_source: BTreeMap<Address, Vec<(Address, u16)>> = BTreeMap::new();
            for &(at, i) in sites {
                let fd = ctx.chain.account(&self.w.ix.flag_of(&at, &atts[&at], i, la::YANKED))?.map(|a| a.data);
                if needs(fd.as_deref(), &self.counts_as(&atts[&at]), listed_now) {
                    by_source.entry(View(&atts[&at]).a32(L::SENTRY)).or_default().push((at, i));
                }
            }
            for (source, targets) in by_source {
                list.push(Watched::Yank { krate: key.0.clone(), version: key.1.clone(), listed_now, source, targets });
            }
        }
        if advisories.is_empty() {
            return Ok(list);
        }
        // Advisories: per attestation, a batch reading of each run of entries any of whose recorded
        // answers is missing or differs from the poll, or whose flags lack this seat's evidence.
        for (at, d) in &atts {
            let v = View(d);
            let source = v.a32(L::OSV_SENTRY);
            if source == [0; 32] {
                continue;
            }
            let polled: Vec<Option<&String>> = (0..v.posted())
                .filter_map(|i| v.entry(i))
                .map(|e| {
                    advisories
                        .get(&(String::from_utf8_lossy(e.krate).into_owned(), String::from_utf8_lossy(e.version).into_owned()))
                        .and_then(|ids| ids.first())
                })
                .collect();
            let expected: Vec<usize> = polled.iter().map(|id| id.map_or(0, String::len)).collect();
            let Some(runs) = batches(&v, &expected) else {
                out.note(format!("attestation {}: an entry with more advisory id than one list query holds", b58(at)));
                continue;
            };
            let flags: HashMap<(usize, u8), Vec<u8>> = lf::flags(&ctx.chain, &self.w.ix.program, Some((at, v.u64(L::CREATED_SLOT))))?
                .into_iter()
                .filter_map(|(_, fd)| la::FlagView::new(&fd).map(|f| ((f.index(), f.kind()), fd.clone())))
                .collect();
            for (first, n, ranges) in runs {
                let need = (first..first + n).any(|i| {
                    let Some(e) = v.entry(i) else { return false };
                    let listed = polled[i].is_some();
                    e.advisory == la::ADV_UNREAD
                        || (e.advisory == la::ADV_LISTED) != listed
                        || needs(flags.get(&(i, la::ADVISORY)).map(Vec::as_slice), &self.counts_as(d), listed)
                });
                if need {
                    let names = v
                        .names(first, n)
                        .into_iter()
                        .flatten()
                        .map(|(c, ver)| (String::from_utf8_lossy(c).into_owned(), String::from_utf8_lossy(ver).into_owned()))
                        .collect();
                    list.push(Watched::Advisories { attestation: *at, source, first: first as u16, names, ranges });
                }
            }
        }
        Ok(list)
    }

    fn label(&self, e: &Watched) -> String {
        match e {
            Watched::Yank { krate, version, .. } => format!("{krate} {version} YANKED"),
            Watched::Advisories { attestation, first, names, .. } => {
                format!("{} entries {}..{} ADVISORY", b58(attestation), first, usize::from(*first) + names.len())
            }
        }
    }

    fn work(&mut self, e: Watched, out: &Out) -> Res<Value> {
        match e {
            Watched::Yank { krate, version, listed_now, source, targets } => self.yank(&krate, &version, listed_now, source, &targets, out),
            Watched::Advisories { attestation, source, first, names, ranges } => self.advisories(attestation, source, first, &names, &ranges, out),
        }
    }
}

impl WatchKeeper<'_, '_> {
    /// What this keeper's seat counts as under attestation `d`'s lists (`Accept::seat`: its address
    /// if listed, its platform if attested; its address if they do not take it).
    fn counts_as(&self, d: &[u8]) -> [u8; 32] {
        View(d).accept().seat(&self.seat, self.appraisal.as_ref()).unwrap_or(self.seat)
    }

    /// One crates.io reading of (crate, version) from this seat, flagging each target.
    fn yank(&self, krate: &str, version: &str, listed_now: bool, source: Address, targets: &[(Address, u16)], out: &Out) -> Res<Value> {
        let ctx = self.w.ctx;
        let w = self.w;
        let seat = self.seat;
        let me = ctx.keypair()?.address();
        let sentry = Sentry::at(ctx, w.sentries, source)?;
        let flag_with = |req: &Address, requester: &Address, reading: &crate::sentry::At, out: &Out| -> Value {
            let sent: Vec<Value> = targets
                .iter()
                .map(|(at, i)| {
                    let r = w
                        .attestation(at)
                        .and_then(|d| w.flag_ixs(at, &d, *i, la::YANKED, req, &seat, requester, lf::FlagReading::Yank(reading), out))
                        .and_then(|ixs| send(ctx, "lockfile_flag", &ixs, out));
                    json!({"attestation": b58(at), "entry": i, "flag": r.map_or_else(|x| format!("refused: {x}"), |l| l.line())})
                })
                .collect();
            sent.into()
        };
        let template = sentry.template(krate, version)?;
        let like = w.requests_like(&template, &me)?;
        if let Some((r, st, _)) = like.iter().find(|&&(_, st, _)| st <= rq::RELEASED) {
            return Ok(json!({"line": format!("another keeper's request {} is {}: left to it", b58(r), rq::state_name(*st)), "skipped": true}));
        }
        // A reading concluded and not yet closed is used as it is.
        if let Some(&(req, st, _)) = like.iter().filter(|&&(_, st, _)| st == rq::FULFILLED).max_by_key(|x| x.2) {
            let d = crate::finish::request(ctx, &req)?;
            let requester: Address = d[rq::REQUESTER..rq::REQUESTER + 32].try_into().expect("32");
            let flagged = flag_with(&req, &requester, &response_at(ctx, &req, &d, 0)?, out);
            return Ok(
                json!({"line": format!("request {} {} (reused)  flagged", b58(&req), rq::state_name(st)), "request": b58(&req), "reused": true, "flags": flagged, "listed_by_poll": listed_now}),
            );
        }
        let mut then = |r: &Read<'_>, out: &Out| Ok(After { parts: Vec::new(), value: flag_with(&r.request, &me, &r.at[0], out) });
        // Proved by this key if every list takes it, else by a prover every list takes.
        let datas = targets.iter().map(|(at, _)| w.attestation(at)).collect::<Res<Vec<_>>>()?;
        let theirs = sentry.lists().flat();
        let accepts: Vec<_> = datas.iter().map(|d| View(d).accept()).chain([theirs.accept()]).collect();
        let who = crate::sentry::proving(&me, &accepts, &|p: &Address| crate::sentry::last_commit_slot(ctx, p))?;
        let mut row = read_checksums(ctx, &sentry, &[(krate.to_string(), version.to_string())], &[seat], &who, None, &mut then, out)?;
        row["line"] = format!("{}  flagged", row["line"].as_str().unwrap_or_default()).into();
        row["kind"] = lf::kind_name(la::YANKED).into();
        row["listed_by_poll"] = listed_now.into();
        Ok(row)
    }

    /// One OSV batch reading of attestation `att`'s entries `first .. first + names.len()` from this
    /// seat: their sweep, then the flags it raises or updates for this seat.
    fn advisories(&self, att: Address, source: Address, first: u16, names: &[(String, String)], ranges: &reg::Ranges, out: &Out) -> Res<Value> {
        let ctx = self.w.ctx;
        let w = self.w;
        let seat = self.seat;
        let id = self.counts_as(&w.attestation(&att)?);
        let me = ctx.keypair()?.address();
        let sentry = Sentry::at(ctx, w.sentries, source)?;
        let n = names.len() as u16;
        let mut then = |r: &Read<'_>, out: &Out| -> Res<After> {
            let (req, ans) = (&r.request, r.answer);
            if ans.state != rq::FULFILLED {
                return Ok(After::default());
            }
            let swept = send(ctx, "lockfile_sweep", &[w.ix.sweep(me, att, source, *req, first, n)], out)
                .map_or_else(|x| format!("refused: {x}"), |l| l.line());
            let rd = crate::finish::request(ctx, req)?;
            let mut flagged = Vec::new();
            for i in 0..usize::from(n) {
                let listed = reg::batch_hit(&rd, i).map_err(|c| format!("the batch's result {i}: refusal {c}"))?.is_some();
                let index = first + i as u16;
                let d = w.attestation(&att)?;
                let fd = ctx.chain.account(&w.ix.flag_of(&att, &d, index, la::ADVISORY))?.map(|a| a.data);
                if !needs(fd.as_deref(), &id, listed) {
                    continue;
                }
                let r = w
                    .flag_ixs(&att, &d, index, la::ADVISORY, req, &ans.seat, &me, lf::FlagReading::Advisory { first, n }, out)
                    .and_then(|ixs| send(ctx, "lockfile_flag", &ixs, out));
                flagged.push(json!({"entry": index, "listed": listed, "flag": r.map_or_else(|x| format!("refused: {x}"), |l| l.line())}));
            }
            Ok(After { parts: Vec::new(), value: json!({"sweep": swept, "flags": flagged}) })
        };
        let d = w.attestation(&att)?;
        let theirs = sentry.lists().flat();
        let who = crate::sentry::proving(&me, &[View(&d).accept(), theirs.accept()], &|p: &Address| crate::sentry::last_commit_slot(ctx, p))?;
        let mut row = read_batch(ctx, &sentry, names, ranges, &[seat], &who, &mut then, out)?;
        row["line"] = format!("{}  swept", row["line"].as_str().unwrap_or_default()).into();
        row["kind"] = lf::kind_name(la::ADVISORY).into();
        row["attestation"] = b58(&att).into();
        row["entries"] = json!([first, first + n]);
        Ok(row)
    }
}

/// Whether `lockfile keep` flags the yank a reading it counts shows, for attestation `d`: only
/// where the attestation keeps a watch pool. A flag is a permanent account (and an artifact's yank
/// slot) that only the pool's bounty repays; without one, flagging is `lockfile watch`'s choice.
fn keeper_flags(yanked: bool, d: &[u8]) -> bool {
    yanked && View(d).u64(L::WATCH_POOL) > 0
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
    out.line(format!(
        "  subject {} (package {})  sentry {}  quorum {}",
        b58(&v.a32(L::SUBJECT)),
        String::from_utf8_lossy(v.root()),
        b58(&v.a32(L::SENTRY)),
        v.quorum()
    ));
    let (read, listed, oldest) = advisory_summary(&v);
    if read > 0 {
        out.line(format!(
            "  OSV: {read} of {} entries read, {listed} with an advisory, the oldest reading dated {}",
            v.n_entries(),
            crate::out::iso_date(oldest)
        ));
    }
    print_lists(&Lists::of(&v.accept()), out);
    out.line(format!("  bounty {} DREGG a reading: {} owed, {} paid", dregg(v.u64(L::BOUNTY)), dregg(v.u64(L::OWED)), dregg(v.u64(L::PAID))));
    out.line(format!("  entries digest {}  lockfile sha256 {}", hex(&v.a32(L::DIGEST)), hex(&v.a32(L::LOCKFILE_SHA256))));
    out.set("kind", "attestation");
    out.set("attestation", b58(at));
    out.set("state", lf::state_name(v.state()));
    out.set("subject", b58(&v.a32(L::SUBJECT)));
    out.set("root", String::from_utf8_lossy(v.root()));
    out.set("advisories", json!({"read": read, "listed": listed, "oldest_date_unix": oldest}));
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
        if let (Some(e), Some(r)) = (v.entry(i), reg::Reading::from_bytes(&d[L::FAIL_READING..])) {
            out.line(format!(
                "  FAILED at {} {}: the lockfile says {}, seat {} read {} (request {})",
                String::from_utf8_lossy(e.krate),
                String::from_utf8_lossy(e.version),
                hex(&e.checksum),
                b58(&r.seat),
                hex(&r.checksum),
                b58(&r.request)
            ));
            out.set(
                "failed",
                json!({"entry": i, "crate": String::from_utf8_lossy(e.krate), "version": String::from_utf8_lossy(e.version),
                    "lockfile_checksum": hex(&e.checksum), "seat": b58(&r.seat), "registry_checksum": hex(&r.checksum),
                    "request": b58(&r.request), "requester": b58(&v.a32(L::FAIL_REQUESTER))}),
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
    use pqtlsn_lockfile_attestation as la;

    /// A keeper reads again only for what a flag can still take: a full (confirmed) flag takes no
    /// more seats' evidence, so its seat not being counted is no reason for a session.
    #[test]
    fn a_full_flag_wants_only_a_change() {
        let (me, other) = ([1u8; 32], [2u8; 32]);
        let lists = crate::sentry::Lists { seats: vec![[3; 32]], ..Default::default() };
        let lock = crate::lockfile::Lock {
            root: "r".into(),
            entries: vec![crate::lockfile::Entry { krate: "a".into(), version: "1.0".into(), checksum: [0; 32] }],
            ..Default::default()
        };
        let terms = crate::lockfile::Terms { subject: [5; 32], quorum: 1, lists: &lists, bounty: 1, deadline_slots: 9, watch: Default::default() };
        let ix = crate::lockfile::AttIx { program: [6; 32], mint: [7; 32] };
        let create = ix.create([1; 32], [2; 32], [4; 32], [0; 32], None, &terms, &lock).unwrap();
        let mut att = vec![0u8; crate::lockfile::AttIx::account_len(&lock, 1, &lists).unwrap()];
        la::Terms::parse(&create.data[1..]).unwrap().write(&mut att, &[0; 32], &[0; 32], &[0; 32], &[0; 32], false, 0, 0, 0).unwrap();
        la::post(&pqtlsn_crypto::keccak::Keccak256, &mut att, &lock.post_batches(900)[0]).unwrap();
        let mut f = vec![0u8; la::layout::flag::len(1)];
        let ev = |seat: [u8; 32], listed, date| la::Evidence {
            request: [9; 32],
            seat,
            counts_as: seat,
            requester: [0; 32],
            date,
            slot: 1,
            listed,
            id: [0; 64],
            id_len: 0,
        };
        assert!(super::needs(None, &me, true) && !super::needs(None, &me, false));
        la::flag(&mut att, &mut f, &[7; 32], 0, la::YANKED, 1, &ev(other, true, 10), 1).unwrap();
        assert!(!super::needs(Some(&f), &me, true), "confirmed at quorum 1 by another seat: nothing to add");
        assert!(super::needs(Some(&f), &me, false), "no longer listed: the latest to record");
        la::flag(&mut att, &mut f, &[7; 32], 0, la::YANKED, 1, &ev(me, false, 20), 2).unwrap();
        assert!(super::needs(Some(&f), &me, true), "listed again");
    }

    /// `lockfile keep` flags a yank it reads only for an attestation with a watch pool: without
    /// one, the flag and the artifact's yank slot would be rent nobody repays.
    #[test]
    fn keep_flags_a_yank_only_where_a_watch_pool_pays() {
        let lists = crate::sentry::Lists { seats: vec![[3; 32]], ..Default::default() };
        let lock = crate::lockfile::Lock {
            root: "r".into(),
            entries: vec![crate::lockfile::Entry { krate: "a".into(), version: "1.0".into(), checksum: [0; 32] }],
            ..Default::default()
        };
        let ix = crate::lockfile::AttIx { program: [6; 32], mint: [7; 32] };
        let att = |watch| {
            let terms = crate::lockfile::Terms { subject: [5; 32], quorum: 1, lists: &lists, bounty: 1, deadline_slots: 9, watch };
            let create = ix.create([1; 32], [2; 32], [4; 32], [0; 32], None, &terms, &lock).unwrap();
            let mut d = vec![0u8; crate::lockfile::AttIx::account_len(&lock, 1, &lists).unwrap()];
            la::Terms::parse(&create.data[1..]).unwrap().write(&mut d, &[0; 32], &[0; 32], &[0; 32], &[0; 32], false, 0, 0, 0).unwrap();
            d
        };
        let unpaid = att(crate::lockfile::Watch::default());
        let paid = att(crate::lockfile::Watch { flag_bounty: 5, pool: 50, slots: 100, osv_sentry: None });
        assert!(!super::keeper_flags(true, &unpaid), "--watch-pool 0: the yank is not flagged");
        assert!(super::keeper_flags(true, &paid));
        assert!(!super::keeper_flags(false, &paid), "nothing yanked, nothing flagged");
    }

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
