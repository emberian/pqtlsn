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
// Parsed once per process: the size of its largest arguments costs nothing.
#[allow(clippy::large_enum_variant)]
pub enum Cmd {
    /// Create a request: self-proving (you answer it with `ask`'s session) or, with --pool, one
    /// any prover may answer for its fee (the first whole commitment is the request's), its
    /// template written to its template buffer first and only the authenticated engine allowed.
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
    /// The page: an https URL; or several on one server (up to 32), asked in one session one a
    /// second, each answer read by the same queries; `@FILE` reads them from a file, one a line.
    #[arg(required = true, value_name = "URL")]
    pub urls: Vec<String>,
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
    /// Seal the answer to this recipient (a Solana address): the pad is sealed to its key, the
    /// program never reads the response, and only the recipient reads it (`pqtlsn-sol unseal`).
    /// Self-proving only.
    #[arg(long, value_parser = |s: &str| crate::net::addr("--sealed-to", s), conflicts_with = "pool")]
    pub sealed_to: Option<[u8; 32]>,
    /// The prover's fee, DREGG (a pool request; default the stock prover floor for this request:
    /// 69, under the check 110 (88 declaring AES-128-GCM), plus 4.2 a started KiB of template, and the
    /// batch and response terms).
    #[arg(long, value_parser = crate::out::parse_dregg)]
    pub prover_fee: Option<u64>,
    /// The seat's fee, DREGG (default the highest floor among the listed seats for this request:
    /// a seat's profile entry, else the stock 67, under the check 108 (86 declaring AES-128-GCM), plus
    /// 4.2 a started KiB of a pool request's template, and the batch and response terms).
    #[arg(long, value_parser = crate::out::parse_dregg)]
    pub seat_fee: Option<u64>,
    /// A prover that may commit it (a name in the profile's provers, or an address). Repeat for up
    /// to 4: the first may commit at once, each other one once the first's window has passed
    /// (`PROVER_WINDOW_SLOTS`, 619 slots from the request's opening); a prover not listed never. None: any
    /// prover, at once.
    #[arg(long = "prover")]
    pub provers: Vec<String>,
    /// Slots until the request's deadline (default: three attempts, each a session, the seat's
    /// commit window for the declared response limit and the release window: a request whose seat
    /// does not release reopens and is answered through the next).
    #[arg(long)]
    pub deadline_slots: Option<u64>,
    /// The response limit, `RECORDS:BYTES` (records, and framed record bytes as the buffer holds
    /// them; at most 256:66580). Default: what the probe of the server saw, its records and two
    /// more, its bytes and half again. A larger limit is priced by the floors.
    #[arg(long, value_parser = parse_limit)]
    pub response_limit: Option<crate::answer::Limits>,
    /// Pay the prover only when every query matched (a pool request).
    #[arg(long)]
    pub pay_on_match: bool,
    /// Check the response in the computation before it is committed. Default: a pool request
    /// `tags-close` if the server ends its answer to this request with close_notify (the client
    /// sends it once to see), else `tags`; a self-proving request `none`.
    #[arg(long, value_enum)]
    pub check: Option<Check>,
    /// The cipher suite the request declares and its session runs: `aes128` (TLS_AES_128_GCM_SHA256)
    /// or `chacha20` (TLS_CHACHA20_POLY1305_SHA256), refused if the server does not complete a
    /// handshake in it. Default: the first the server completes, AES-128-GCM first for a checked
    /// request (its check costs less), ChaCha20-Poly1305 first otherwise.
    #[arg(long, value_enum)]
    pub suite: Option<Suite>,
}

/// `--response-limit RECORDS:BYTES`, each from 1 to the largest the program takes.
pub fn parse_limit(s: &str) -> Result<crate::answer::Limits, String> {
    use crate::answer::Limits;
    let largest = Limits::LARGEST;
    let bad = || format!("{s}: RECORDS:BYTES, 1 to {} records and 1 to {} bytes", largest.records, largest.bytes);
    let (r, b) = s.split_once(':').ok_or_else(bad)?;
    let (records, bytes) = (r.parse::<u16>().map_err(|_| bad())?, b.parse::<u32>().map_err(|_| bad())?);
    if records == 0 || bytes == 0 || records > largest.records || bytes > largest.bytes {
        return Err(bad());
    }
    Ok(Limits { records, bytes })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Check {
    None,
    /// The records' tags.
    Tags,
    /// The tags, and the response ends in close_notify.
    TagsClose,
}

/// `--suite`: one of the suites the program opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Suite {
    /// TLS_AES_128_GCM_SHA256.
    Aes128,
    /// TLS_CHACHA20_POLY1305_SHA256.
    Chacha20,
}

impl Suite {
    #[must_use]
    pub const fn suite(self) -> pqtlsn_crypto::tls13::CipherSuite {
        match self {
            Self::Aes128 => pqtlsn_crypto::tls13::CipherSuite::Aes128GcmSha256,
            Self::Chacha20 => pqtlsn_crypto::tls13::CipherSuite::ChaCha20Poly1305Sha256,
        }
    }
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
    let provers = a.provers.iter().map(|p| ctx.prover(p)).collect::<Res<Vec<_>>>()?;
    if !a.pool && (a.prover_fee.is_some() || !provers.is_empty() || a.pay_on_match) {
        return Err("--prover-fee, --prover and --pay-on-match are a pool request's terms: add --pool".into());
    }
    if provers.len() > pqtlsn_sol_wire::account::request::MAX_PROVERS {
        return Err(format!("--prover: at most {} provers", pqtlsn_sol_wire::account::request::MAX_PROVERS));
    }
    if let Some(p) = provers.iter().enumerate().find_map(|(i, p)| provers[..i].contains(p).then_some(p)) {
        return Err(format!("--prover: {} is named twice", b58(p)));
    }
    let q = crate::answer::Question {
        requests: a.request.requests(&a.urls, &[])?,
        query: a.query.query()?.encode().to_vec(),
        pool: a.pool.then(|| crate::answer::Pool { prover_fee: a.prover_fee, provers: provers.clone(), pay_on_match: a.pay_on_match }),
        seats: seats.clone(),
        seat_fee: a.seat_fee,
        deadline_slots: a.deadline_slots,
        limits: a.response_limit,
        check: a.check.map(Check::policy),
        spki_sha256: None,
        template: None,
        sealed_to: a.sealed_to,
    };
    // Before anything is signed, as `ask` does: the template is one the seats take, a sealed
    // request's recipient is a key, and the user agreed to who reads the response.
    q.template()?;
    if let Some(r) = &q.sealed_to {
        crate::answer::check_sealed_to(r, a.pool)?;
    }
    // A seat this profile has no address for may be a tab, which dials one prover: of a pool
    // request, its first listed prover.
    let tabs: Vec<String> = seats.iter().filter(|s| !crate::answer::has_way(ctx, s)).map(b58).collect();
    if !tabs.is_empty() {
        match (a.pool, provers.first()) {
            (true, None) => out.note(format!(
                "seat {}: this profile has no address for it. If it is a seat in a browser tab, only the prover it dials can serve this request: name that prover (--prover), a pool prover with a public address",
                tabs.join(", ")
            )),
            (true, Some(p)) => out.note(format!(
                "seat {}: if it is a seat in a browser tab, its holder pastes the registration of {} (`pqtlsn-sol prover registration` on that prover's machine) into the seat page and presses Serve; the tab serves while this request is open",
                tabs.join(", "),
                b58(p)
            )),
            (false, _) => out.note(crate::answer::tab_route(&tabs[0], false)),
        }
    }
    ctx.confirm(q.confirmation())?;
    // Without --type the probe's answer says the value's kind, as it says the response limit.
    let made = crate::answer::create_asked(ctx, &q, a.suite.map(Suite::suite), a.query.value_type.is_none(), out)?;
    let fees = if a.pool {
        format!("prover {} DREGG, seat {} DREGG", dregg(made.prover_fee), dregg(made.seat_fee))
    } else {
        format!("seat {} DREGG", dregg(made.seat_fee))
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
