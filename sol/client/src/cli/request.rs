//! `pqtlsn-sol request`: a request's single steps, for scripts and for what `ask` does not cover
//! (a pool request other provers answer, a settlement after the fact). There is no `commit`: the
//! session commits, since the seat endorses the statement inside the session and the pad it commits
//! to never leaves the prover's session.

use crate::ctx::{Ctx, Global};
use crate::net::addr;
use crate::out::{b58, dregg, Out};
use crate::profile::Res;
use std::time::Duration;

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Create a request: self-proving (you answer it with `ask`'s session) or, with --pool, one
    /// any prover may answer for its fee (the first whole commitment is the request's).
    Create(CreateArgs),
    /// Open a released response on-chain, waiting for the seat's release first.
    Open(OpenArgs),
    /// Settle a request that may settle: each party paid into its DREGG account.
    Settle(SettleArgs),
    /// Close a settled request (its buffer first) and get its rent back: at once by its requester,
    /// by anyone once its close grace has passed.
    Close(One),
}

#[derive(clap::Args)]
pub struct One {
    /// The request account.
    pub request: String,
}

#[derive(clap::Args)]
pub struct OpenArgs {
    /// The request account.
    pub request: String,
    /// Seconds to wait for the seat's release.
    #[arg(long, default_value_t = 60)]
    pub wait_s: u64,
}

#[derive(clap::Args)]
pub struct SettleArgs {
    /// The request account.
    pub request: String,
    /// Also close the buffer and the request in the same transaction (its requester only).
    #[arg(long)]
    pub close: bool,
}

#[derive(clap::Args)]
pub struct CreateArgs {
    /// The page: an https URL.
    pub url: String,
    #[command(flatten)]
    pub query: crate::question::QueryArgs,
    #[command(flatten)]
    pub request: crate::question::RequestArgs,
    /// A seat the request lists (a name in the profile, or an address; default: the profile's only
    /// seat). Repeat for up to 4: any one of them may serve it, and the answer is as good as the
    /// weakest.
    #[arg(long = "seat")]
    pub seats: Vec<String>,
    /// A request any prover may answer (the default is self-proving: you are its prover).
    #[arg(long)]
    pub pool: bool,
    /// The prover's fee, DREGG (a pool request; default 2,000).
    #[arg(long, value_parser = crate::out::parse_dregg)]
    pub prover_fee: Option<u64>,
    /// The seat's fee, DREGG (default 300).
    #[arg(long, value_parser = crate::out::parse_dregg)]
    pub seat_fee: Option<u64>,
    /// Only this prover (a name in the profile's provers, or an address) may commit it.
    #[arg(long)]
    pub prover: Option<String>,
    /// Slots until the request's deadline.
    #[arg(long)]
    pub deadline_slots: Option<u64>,
    /// Pay the prover only when every query matched (a pool request).
    #[arg(long)]
    pub pay_on_match: bool,
    /// Check the response in the computation before it is committed. Default: a pool request
    /// `tags-close` if the server ends its answer to this request with close_notify (the client
    /// sends it once to see), else `tags`; a self-proving request `none`.
    #[arg(long, value_enum)]
    pub check: Option<Check>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Check {
    None,
    /// The records' tags.
    Tags,
    /// The tags, and the response ends in close_notify.
    TagsClose,
}

impl Check {
    /// The check on the axis of sol-pqtlsn's table.
    #[must_use]
    pub const fn policy(self) -> pqtlsn_sol_wire::policy::Check {
        match self {
            Self::None => pqtlsn_sol_wire::policy::Check::Off,
            Self::Tags => pqtlsn_sol_wire::policy::Check::Tags,
            Self::TagsClose => pqtlsn_sol_wire::policy::Check::TagsAndClose,
        }
    }
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    match c {
        Cmd::Create(a) => create(&ctx, a, out),
        Cmd::Open(a) => {
            let req = addr("request", &a.request)?;
            let me = ctx.keypair()?;
            let landed = crate::finish::open(&ctx, &me, &req, Duration::from_secs(a.wait_s), out)?;
            report(&ctx, &req, &landed, out)
        }
        Cmd::Settle(a) => {
            let req = addr("request", &a.request)?;
            let me = ctx.keypair()?;
            let landed = crate::finish::settle_as(&ctx, &me, &req, a.close, out)?;
            if a.close {
                out.line(format!("request {} settled and closed", b58(&req)));
                out.set("request", b58(&req));
                for l in &landed {
                    out.push("transactions", l.json());
                }
                return Ok(());
            }
            report(&ctx, &req, &landed, out)
        }
        Cmd::Close(a) => {
            let req = addr("request", &a.request)?;
            let me = ctx.keypair()?;
            let landed = crate::finish::close_request_as(&ctx, &me, &req, out)?;
            out.line(format!("request {} closed; its rent returned", b58(&req)));
            out.set("request", b58(&req));
            out.push("transactions", landed.json());
            Ok(())
        }
    }
}

/// The request's state after a step, as `show` prints it.
fn report(ctx: &Ctx, req: &[u8; 32], landed: &[crate::net::Landed], out: &mut Out) -> Res<()> {
    for l in landed {
        out.push("transactions", l.json());
    }
    let d = crate::finish::request(ctx, req)?;
    let st = pqtlsn_sol_wire::account::request::state_name(d[pqtlsn_sol_wire::account::request::STATE]);
    let settled = d[pqtlsn_sol_wire::account::request::SETTLED] != 0;
    out.line(format!("request {} {st}{}", b58(req), if settled { ", settled" } else { "" }));
    out.set("request", b58(req));
    out.set("state", st);
    out.set("settled", settled);
    if let Some(ans) = pqtlsn_sol_wire::account::answer(&d) {
        out.set("value", String::from_utf8_lossy(ans.value).into_owned());
    }
    Ok(())
}

/// The seats `--seat` names (default: the profile's only seat), as addresses.
pub fn seats(ctx: &Ctx, names: &[String]) -> Res<Vec<[u8; 32]>> {
    if names.is_empty() {
        return Ok(vec![ctx.seat(&ctx.only_seat()?)?.0]);
    }
    names.iter().map(|n| ctx.seat(n).map(|(a, _)| a)).collect()
}

fn create(ctx: &Ctx, a: CreateArgs, out: &mut Out) -> Res<()> {
    let seats = seats(ctx, &a.seats)?;
    let prover = a.prover.as_deref().map(|p| ctx.prover(p)).transpose()?;
    if !a.pool && (a.prover_fee.is_some() || prover.is_some() || a.pay_on_match) {
        return Err("--prover-fee, --prover and --pay-on-match are a pool request's terms: add --pool".into());
    }
    let mut request = pqtlsn_cli::notarize::Request::get(&a.url)?;
    request.headers.clone_from(&a.request.headers);
    request.data = a.request.body()?;
    let q = crate::answer::Question {
        request,
        query: a.query.query()?.encode().to_vec(),
        pool: a.pool.then_some(crate::answer::Pool {
            prover_fee: a.prover_fee.unwrap_or(crate::answer::PROVER_FEE),
            prover,
            pay_on_match: a.pay_on_match,
        }),
        seats: seats.clone(),
        seat_fee: a.seat_fee,
        deadline_slots: a.deadline_slots,
        check: a.check.map(Check::policy),
        spki_sha256: None,
        template: None,
    };
    // Before anything is signed, as `ask` does: the template is one the seats take, and the user
    // agreed that the response is published.
    q.template()?;
    ctx.confirm(crate::answer::PUBLIC_RESPONSE)?;
    let made = crate::answer::create(ctx, &q, out)?;
    let fees = match &q.pool {
        Some(p) => format!("prover {} DREGG, seat {} DREGG", dregg(p.prover_fee), dregg(made.seat_fee)),
        None => format!("seat {} DREGG", dregg(made.seat_fee)),
    };
    let listed: Vec<String> = seats.iter().map(b58).collect();
    out.line(format!(
        "request {} OPEN, {} (seat {}, {fees}, check {})",
        b58(&made.request),
        if a.pool { "for provers to answer" } else { "self-proving" },
        listed.join(" or "),
        made.check.name()
    ));
    out.set("request", b58(&made.request));
    out.set("seats", listed);
    out.set("check", made.check.name());
    for l in &made.landed {
        out.push("transactions", l.json());
    }
    Ok(())
}
