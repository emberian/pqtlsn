//! `pqtlsn-sol measurements`: the published seat images and platforms (`seat/image/RELEASES.json`,
//! [`crate::releases`]), each checked here from its evidence, and the lists of every application
//! you administer kept to them.
//!
//! A release adds an image entry for every platform; a firmware roll adds a platform entry for
//! every image. `follow` reads the file, checks every entry itself (an entry whose evidence does
//! not give its values refuses the file), and for each application your keypair may change sends
//! one transaction with its new images and platforms, everything else it holds kept:
//!
//! * the example consumer's attested policy (`SetAttested`), when you are its program's upgrade
//!   authority;
//! * your registry sentry (`SetTerms` of `["sentry", you]`), when it already takes seats by image.
//!
//! Lists fixed at creation are reported, not touched: lockfile attestations you paid for, escrow
//! payments you are a party to, feeds tallies you created and sponsorships you fund (a sponsorship's
//! `SetTerms` changes its rate and cap only). Each needs a new instance to take a new image or
//! platform. Without `--send`, nothing is sent: what each transaction would change is printed.

use crate::consumer::ConsumerIx;
use crate::ctx::{App, Ctx, Global};
use crate::out::{b58, iso_date, Out};
use crate::profile::Res;
use crate::releases::{plan_consumer, plan_fixed, plan_sentry, Plan, Releases};
use crate::sentry::SentryIx;
use pqtlsn_crypto::hex;
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_seat::soltx::Address;
use pqtlsn_sol_wire::accept::Accept;
use serde_json::json;
use std::path::PathBuf;

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Check every entry of a release file from its evidence (Intel's verification of each
    /// platform's quote against its collateral, its event log replayed, its firmware endorsement;
    /// each image's hash, and the boots of it listed), and print them.
    Check(FileArgs),
    /// Keep the images and platforms of every application you administer to a release file: one
    /// transaction each, the rest of its terms kept. Lists fixed at creation are reported.
    Follow(FollowArgs),
}

#[derive(clap::Args)]
pub struct FileArgs {
    /// The release file (its evidence files are relative to its directory).
    #[arg(long, default_value = "seat/image/RELEASES.json")]
    pub releases: PathBuf,
}

#[derive(clap::Args)]
pub struct FollowArgs {
    #[command(flatten)]
    pub file: FileArgs,
    /// The deployment whose images the applications take (`seat/image/deployments/<name>`: the
    /// seat image of this cluster and program).
    #[arg(long)]
    pub deployment: String,
    /// Send the transactions. Without it, print what each would change and send nothing.
    #[arg(long)]
    pub send: bool,
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    match c {
        Cmd::Check(a) => check(&a, out),
        Cmd::Follow(a) => follow(&Ctx::load(g)?, &a, out),
    }
}

fn check(a: &FileArgs, out: &mut Out) -> Res<()> {
    let r = Releases::load(&a.releases)?;
    out.line(format!(
        "{}: {} image(s), {} platform(s), every entry checked from its evidence",
        a.releases.display(),
        r.images.len(),
        r.platforms.len()
    ));
    for i in &r.images {
        let w = i.withdrawn.as_ref().map_or(String::new(), |w| format!("  WITHDRAWN {} ({})", w.date, w.reason));
        out.line(format!("  image {} {}@{} {}{w}", hex(&i.image), i.deployment, &i.commit[..12], i.date));
        out.push(
            "images",
            json!({"image": hex(&i.image), "deployment": i.deployment, "commit": i.commit, "date": i.date, "withdrawn": i.withdrawn.is_some()}),
        );
    }
    for p in &r.platforms {
        let w = p.withdrawn.as_ref().map_or(String::new(), |w| format!("  WITHDRAWN {} ({})", w.date, w.reason));
        out.line(format!(
            "  platform {} {} first seen {}: Intel TCB status {}, date {}, evaluation {}{w}",
            hex(&p.platform),
            p.name,
            p.first_seen,
            p.tcb_status,
            iso_date(p.tcb_date.max(0) as u64),
            p.tcb_eval
        ));
        out.push(
            "platforms",
            json!({"platform": hex(&p.platform), "name": p.name, "machine_type": p.machine_type, "mrtd": hex(&p.mrtd),
                   "first_seen": p.first_seen, "tcb_status": p.tcb_status, "tcb_date": p.tcb_date, "tcb_eval": p.tcb_eval,
                   "withdrawn": p.withdrawn.is_some()}),
        );
    }
    out.line("an image entry's registers are its commit's build: seat/image/verify.sh <deployment> <commit> rebuilds and compares");
    Ok(())
}

fn follow(ctx: &Ctx, a: &FollowArgs, out: &mut Out) -> Res<()> {
    let r = Releases::load(&a.file.releases)?;
    let (images, platforms) = r.current(&a.deployment);
    if images.is_empty() || platforms.is_empty() {
        return Err(format!(
            "{}: no image of deployment {} and platform in force ({} image(s), {} platform(s)): nothing to follow",
            a.file.releases.display(),
            a.deployment,
            images.len(),
            platforms.len()
        ));
    }
    out.line(format!(
        "{}: every entry checked; deployment {}: {} image(s), {} platform(s) in force",
        a.file.releases.display(),
        a.deployment,
        images.len(),
        platforms.len()
    ));
    let kp = ctx.keypair()?;
    let me = kp.address();
    let owned =
        |at: &Address, program: &Address| -> Res<Option<Vec<u8>>> { Ok(ctx.chain.account(at)?.filter(|x| x.owner == *program).map(|x| x.data)) };
    let mut plans: Vec<Plan> = Vec::new();
    if let Ok(program) = ctx.program(App::Consumer) {
        let c = ConsumerIx { program, ix: ctx.ix()? };
        let pd = ctx.chain.account(&crate::program_data(&program))?.map(|x| x.data);
        plans.push(plan_consumer(&c, &me, owned(&c.policy(), &program)?.as_deref(), pd.as_deref(), &images, &platforms));
    }
    if let Ok(program) = ctx.program(App::Sentry) {
        let sx = SentryIx { program };
        plans.extend(plan_sentry(&sx, &me, owned(&sx.sentry(&me), &program)?.as_deref(), &images, &platforms));
    }
    plans.extend(fixed(ctx, &me, &images, &platforms)?);
    let mut sends = Vec::new();
    for p in &plans {
        let state = if p.state == "change" && a.send { "changed" } else { p.state };
        out.line(format!("  {} {}: {} ({})", p.app, b58(&p.account), state, p.why));
        if p.state == "change" {
            out.line(format!("    images {}", p.images.iter().map(|x| hex(x)).collect::<Vec<_>>().join(" ")));
            out.line(format!("    platforms {}", p.platforms.iter().map(|x| hex(x)).collect::<Vec<_>>().join(" ")));
        }
        out.push(
            "apps",
            json!({"app": p.app, "account": b58(&p.account), "state": state, "why": p.why,
                   "images": p.images.iter().map(|x| hex(x)).collect::<Vec<_>>(),
                   "platforms": p.platforms.iter().map(|x| hex(x)).collect::<Vec<_>>()}),
        );
        sends.extend(p.ix.clone().map(|ix| (p.app, ix)));
    }
    if !a.send {
        if !sends.is_empty() {
            out.line(format!("nothing sent: --send sends the {} transaction(s) above, one per application", sends.len()));
        }
        return Ok(());
    }
    for (app, ix) in sends {
        let l = ctx.chain.send(&format!("{app}_follow"), &[ix], &[&kp])?;
        out.note(l.line());
        out.push("transactions", l.json());
    }
    Ok(())
}

/// Lists fixed at creation that hold images: yours (paid for, a party to, created, funded).
fn fixed(ctx: &Ctx, me: &Address, images: &[[u8; 32]], platforms: &[[u8; 32]]) -> Res<Vec<Plan>> {
    type Reader = fn(&[u8]) -> Option<Accept<'_>>;
    /// An app, its name, its account magic, the offsets of the keys that own an account, its lists.
    type Kind = (App, &'static str, [u8; 8], &'static [usize], Reader);
    let mut out = Vec::new();
    let kinds: [Kind; 4] = [
        (App::Lockfile, "lockfile attestation", pqtlsn_lockfile_attestation::layout::MAGIC, &[pqtlsn_lockfile_attestation::layout::PAYER], |d| {
            pqtlsn_lockfile_attestation::View::new(d).map(|v| v.accept())
        }),
        (
            App::Escrow,
            "escrow payment",
            pqtlsn_escrow::layout::payment::MAGIC,
            &[pqtlsn_escrow::layout::payment::PAYER, pqtlsn_escrow::layout::payment::PAYEE],
            |d| pqtlsn_escrow::Payment::read(d).map(|p| p.neutral()),
        ),
        (
            App::Feeds,
            "feeds tally",
            pqtlsn_feeds_read::layout::tally::MAGIC,
            &[pqtlsn_feeds_read::layout::tally::CREATOR],
            pqtlsn_feeds_read::layout::tally::kept,
        ),
        (App::Feeds, "feeds sponsorship", pqtlsn_feeds_read::layout::sponsorship::MAGIC, &[pqtlsn_feeds_read::layout::sponsorship::FUNDER], |d| {
            pqtlsn_feeds_read::layout::sponsorship::kept(d)
        }),
    ];
    for (app, name, magic, owners, read) in kinds {
        let Ok(program) = ctx.program(app) else { continue };
        for &field in owners {
            let filters = json!([{"memcmp": {"offset": 0, "bytes": base58(&magic)}}, {"memcmp": {"offset": field, "bytes": base58(me)}}]);
            for (at, d) in ctx.chain.program_accounts(&program, filters)? {
                out.extend(read(&d).and_then(|l| plan_fixed(name, at, &l, images, platforms)));
            }
        }
    }
    Ok(out)
}
