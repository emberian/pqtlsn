//! `pqtlsn-sol ask`: ask the chain for a value from a web page, as your own prover.

use crate::answer::{self, Question};
use crate::ctx::{Ctx, Global};
use crate::out::{b58, dregg, parse_dregg, Out};
use crate::profile::Res;
use crate::question::{QueryArgs, RequestArgs};
use pqtlsn_sol_wire::account::request as rq;

/// Ask the chain for a value from a web page, as your own prover: create the request naming a
/// seat, run the session with that seat in this process, commit the response, wait for the seat's
/// release, open it on-chain and print the answer; then settle and close the request. Under the
/// response check the session is prepared with the first seat (a daemon the profile dials) while
/// the request is created, and bound to it once it exists; a seat that prepares no session for this
/// prover's key refuses that, and the session runs after the creation.
///
/// The whole HTTP response becomes public on-chain when the seat releases: ask only for a page
/// that carries nothing you would not publish; or seal it to a recipient (`--sealed-to`), and the
/// program never reads it. The server's name and key and the request's template are taken from
/// the URL and the server itself.
#[derive(clap::Args)]
pub struct Args {
    /// The `https://` URL to fetch; or several on one server (up to 32), asked in one session one
    /// a second, each answer read by the same queries; `@FILE` reads them from a file, one a line.
    #[arg(required = true, value_name = "URL")]
    pub urls: Vec<String>,
    #[command(flatten)]
    pub query: QueryArgs,
    #[command(flatten)]
    pub request: RequestArgs,
    /// The seat that runs the session and releases the response: a seat of the profile by name,
    /// or a seat account's address that the profile has an entry for (how to reach it). Default:
    /// the profile's only seat. Repeat for up to 4: the request lists them all, any one may serve
    /// it (tried in order), and the answer is as good as the weakest.
    #[arg(long = "seat")]
    pub seats: Vec<String>,
    /// A header (given with `--header`) whose value stays private: the seat never sees it, and the
    /// request's template has a hole in its place.
    #[arg(long = "redact-header")]
    pub redact_headers: Vec<String>,
    /// The seat fee in DREGG (default: the highest floor among the listed seats for this request,
    /// a seat's profile entry, else the stock 67, under the check 108, or 86 declaring AES-128-GCM).
    #[arg(long, value_parser = parse_dregg, conflicts_with = "existing")]
    pub seat_fee: Option<u64>,
    /// The response check the request demands: the records' tags (and with `tags-close` the
    /// server's close_notify) checked in the computation before the response is committed.
    /// Default `none`: you are the request's prover.
    #[arg(long, value_enum, conflicts_with = "existing")]
    pub check: Option<super::request::Check>,
    /// SHA-256 (hex) of the server's key (its SPKI) to pin (default: the key it presents now).
    #[arg(long, value_parser = parse_spki, conflicts_with = "existing")]
    pub spki: Option<[u8; 32]>,
    /// The response limit, `RECORDS:BYTES` (default: what the probe of the server saw, its records
    /// and two more, its bytes and half again; at most 256:66580).
    #[arg(long, value_parser = super::request::parse_limit, conflicts_with = "existing")]
    pub response_limit: Option<crate::answer::Limits>,
    /// Answer this request instead of creating one: a self-proving request of this profile's key
    /// (one `ask` created and did not answer), asked again with the same URL, headers and body.
    #[arg(long = "request", conflicts_with = "seats", value_parser = |s: &str| crate::net::addr("--request", s))]
    pub existing: Option<[u8; 32]>,
    /// The session's engine: `authenticated` (the prover cannot read the response before the seat
    /// signs) or `asymmetric` (far less traffic; a prover that reads it early gets no receipt).
    #[arg(long, value_enum, default_value = "authenticated")]
    pub engine: pqtlsn_cli::notarize::EngineChoice,
    /// Settle but keep the request account (to read it, or verify the receipt against it); close
    /// it later with `pqtlsn-sol request close`.
    #[arg(long)]
    pub keep: bool,
    /// Seal the answer to this recipient (a Solana address): the pad goes on-chain sealed to its
    /// key, the program checks the seat's release and never reads the response, and only the
    /// recipient reads it (`pqtlsn-sol unseal`). If it is this profile's key, `ask` unseals at
    /// once; otherwise the request is settled and kept, its buffer left for the recipient.
    #[arg(long, value_parser = |s: &str| crate::net::addr("--sealed-to", s), conflicts_with = "existing")]
    pub sealed_to: Option<[u8; 32]>,
    /// The cipher suite the request declares and its session runs: `aes128` (TLS_AES_128_GCM_SHA256)
    /// or `chacha20` (TLS_CHACHA20_POLY1305_SHA256), refused if the server does not complete a
    /// handshake in it. Default: the first the server completes, AES-128-GCM first for a checked
    /// request (its check costs less), ChaCha20-Poly1305 first otherwise.
    #[arg(long, value_enum, conflicts_with = "existing")]
    pub suite: Option<super::request::Suite>,
}

fn parse_spki(s: &str) -> Result<[u8; 32], String> {
    pqtlsn_crypto::parse_hex_array::<32>(s).ok_or_else(|| format!("{s}: 64 hex digits (the SHA-256 of the server's key)"))
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let requests = a.request.requests(&a.urls, &a.redact_headers)?;
    // An existing request names its seats and template; a new one the profile's seat.
    let existing = a.existing.map(|r| crate::finish::request(&ctx, &r).map(|d| (r, d))).transpose()?;
    let (seats, template) = match &existing {
        Some((_, d)) => (rq::seats(d).ok_or("not a request listing 1 to 4 seats")?.to_vec(), Some(key_at(d, rq::TEMPLATE))),
        None => (super::request::seats(&ctx, &a.seats)?, None),
    };
    let q = Question {
        requests,
        query: a.query.query()?.encode().to_vec(),
        seats,
        pool: None,
        seat_fee: a.seat_fee,
        deadline_slots: None,
        limits: a.response_limit,
        check: a.check.map(super::request::Check::policy),
        spki_sha256: a.spki,
        template,
        // An existing request's answer is its account's.
        sealed_to: match &existing {
            Some((_, d)) if d[rq::ANSWER] == rq::ANSWER_SEALED => Some(key_at(d, rq::RECIPIENT)),
            Some(_) => None,
            None => a.sealed_to,
        },
    };
    if let Some(r) = &q.sealed_to {
        answer::check_sealed_to(r, false)?;
    }
    // Before anything is signed: the request's template is one the seats take (and, for an
    // existing request, the one it names), and this prover can reach one of its seats.
    q.template()?;
    if !q.seats.iter().any(|s| answer::has_way(&ctx, s)) {
        let first = a.seats.first().cloned().unwrap_or_else(|| b58(&q.seats[0]));
        return Err(answer::tab_route(&first, !a.redact_headers.is_empty()));
    }
    ctx.confirm(q.confirmation())?;
    // A new request's session is prepared with its first seat while the request is created: its
    // links, base OTs, preprocessing and key share need no request.
    let suite = a.suite.map(super::request::Suite::suite);
    let warm = if existing.is_none() { crate::warm::prepare_ahead(&ctx, &q, a.engine.engine(), suite, out) } else { None };
    let (req, seat_fee) = match &existing {
        Some((r, d)) => (*r, u64_at(d, rq::SEAT_FEE)),
        None => {
            // Without --type the probe's answer says the value's kind, as it says the limit.
            let made = answer::create_asked(&ctx, &q, suite, a.query.value_type.is_none(), out)?;
            (made.request, made.seat_fee)
        }
    };
    let names = |s: &[[u8; 32]]| -> String {
        s.iter().map(|s| crate::answer::seat_entry(&ctx, s).map_or_else(|| b58(s), |(n, _)| n.to_string())).collect::<Vec<_>>().join(" or ")
    };
    out.set("request", b58(&req));
    out.set("seat_fee", seat_fee);
    out.note(format!("request {} (seat {}, fee {} DREGG)", b58(&req), names(&q.seats), dregg(seat_fee)));
    // Unless it is kept, the request is settled and closed with its last `Open` when they fit.
    let finishing = (!a.keep).then_some(crate::finish::Finish::Requester);
    let ans = answer::attempt(&ctx, &req, &q, None, a.engine.engine(), finishing, warm.as_ref(), out)
        .and_then(|o| o.answered(&req))
        .map_err(|e| unfinished(&ctx, &req, &e))?;
    drop(warm);
    let seat_name = names(&[ans.seat]);
    for (k, v) in ans.json().as_object().into_iter().flatten() {
        out.set(k, v.clone());
    }
    // A sealed answer: concluded by the release, never opened. Its recipient reads it from the
    // request and its buffer, before anyone closes them: at once if that is this key.
    let sealed = ans.state == rq::SEALED;
    let me = ctx.keypair()?;
    let unsealed = match q.sealed_to {
        Some(r) if sealed && r == me.address() => {
            let u = super::unseal::unseal_at(&ctx, &req, &me.seed())?;
            super::unseal::print(&req, &u, out);
            true
        }
        Some(r) if sealed => {
            out.note(format!(
                "request {} is sealed to {}: it reads it with `pqtlsn-sol unseal {} --keypair <its keypair>` while the request's buffer exists (anyone may close it once the request is settled); kept, not closed",
                b58(&req),
                b58(&r),
                b58(&req)
            ));
            false
        }
        _ => false,
    };
    // A sealed answer for another recipient is settled and kept, so its buffer outlives `ask`.
    let keep = a.keep || (sealed && !unsealed);
    // The requester's last steps: the seat is paid, the escrow's rest and the rents come back.
    let finished = if ans.finished {
        Ok(Vec::new())
    } else if keep {
        crate::finish::settle_as(&ctx, &me, &req, false, out)
    } else {
        crate::finish::finish(&ctx, &req, out)
    };
    let (settled, closed) = match &finished {
        Ok(_) => (true, !keep),
        Err(e) => {
            out.note(format!("not settled: {e}"));
            (false, false)
        }
    };
    out.set("settled", settled);
    out.set("closed", closed);
    let end = match (settled, closed) {
        (true, true) => "settled and closed".to_string(),
        (true, false) => "settled (kept)".to_string(),
        _ => format!("not settled: `pqtlsn-sol request settle {}`", b58(&req)),
    };
    out.line(format!(
        "request {} (seat {seat_name}, fee {} DREGG)   session {:.1} s   {}   {end}",
        b58(&req),
        dregg(seat_fee),
        ans.session_s,
        ans.line()
    ));
    if q.requests.len() > 1 {
        for (r, reply) in q.requests.iter().zip(&ans.responses) {
            let v = reply.as_ref().and_then(|x| x.values.first()).map_or_else(|| "no answer".to_string(), |v| answer::text(v));
            out.line(format!("  {}  {v}", r.url.path));
        }
    }
    out.line(format!("receipt {}", ans.receipt.display()));
    finished?;
    if q.requests.len() > 1 {
        let missing = ans.responses.iter().filter(|r| r.is_none()).count();
        if missing > 0 {
            return Err(format!(
                "request {} ended {}: {missing} of {} responses gave no value (`pqtlsn-sol show {}` says why)",
                b58(&req),
                ans.state_name,
                ans.responses.len(),
                b58(&req)
            ));
        }
    } else if ans.value().is_none() && !sealed {
        return Err(format!("request {} ended {}: the response gave no value (`pqtlsn-sol show {}` says why)", b58(&req), ans.state_name, b58(&req)));
    }
    Ok(())
}

fn key_at(d: &[u8], at: usize) -> [u8; 32] {
    d.get(at..at + 32).and_then(|b| b.try_into().ok()).unwrap_or([0; 32])
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

/// The error of a request made and not answered, with what is left of it: the escrow comes back
/// when it settles, at its deadline.
fn unfinished(ctx: &Ctx, req: &[u8; 32], e: &str) -> String {
    let after = crate::finish::request(ctx, req).ok().and_then(|d| crate::finish::settles_from(&d));
    let when = after.map_or_else(|| "now".to_string(), |s| format!("after slot {s}"));
    format!(
        "{e}\nrequest {} was created and is not answered: it settles (the escrow back to you) {when}: `pqtlsn-sol request settle {}`",
        b58(req),
        b58(req)
    )
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    #[derive(Parser)]
    struct T {
        #[command(flatten)]
        a: super::Args,
    }

    fn parse(extra: &[&str]) -> Result<super::Args, String> {
        let mut v = vec!["ask", "https://api.kraken.com/0/public/Time", "--pointer", "/result/unixtime"];
        v.extend(extra);
        T::try_parse_from(v).map(|t| t.a).map_err(|e| e.to_string())
    }

    /// Its options are consistent, a mistyped one is refused, and an existing request's terms are
    /// not asked for again.
    #[test]
    fn asks_options() {
        T::command().debug_assert();
        let a = parse(&["--seat-fee", "1.5", "--check", "tags", "--keep"]).unwrap();
        assert_eq!((a.seat_fee, a.check, a.keep), (Some(1_500_000), Some(super::super::request::Check::Tags), true));
        assert_eq!(parse(&[]).unwrap().check, None, "no check given: the default");
        assert_eq!(parse(&["--seat", "a", "--seat", "b"]).unwrap().seats, ["a", "b"]);
        assert!(parse(&["--seat-fe", "5"]).is_err(), "the survey's typo");
        let r = crate::out::b58(&[3; 32]);
        assert_eq!(parse(&["--request", &r]).unwrap().existing, Some([3; 32]));
        assert!(parse(&["--request", &r, "--seat-fee", "5"]).is_err());
        assert!(parse(&["--request", &r, "--seat", "mine"]).is_err());
        assert!(parse(&["--request", "not-an-address"]).is_err());
        assert!(parse(&["--spki", "00"]).is_err());
        let to = crate::out::b58(&[7; 32]);
        assert_eq!(parse(&["--sealed-to", &to]).unwrap().sealed_to, Some([7; 32]));
        assert!(parse(&["--sealed-to", &to, "--request", &r]).is_err(), "an existing request's answer is its account's");
        assert!(parse(&["--sealed-to", "nope"]).is_err());
    }
}
