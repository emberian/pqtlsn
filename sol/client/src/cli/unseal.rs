//! `pqtlsn-sol unseal`: a sealed answer read by its recipient.

use crate::ctx::{Ctx, Global};
use crate::out::{b58, Out};
use crate::profile::Res;
use crate::unseal::{UnsealError, Unsealed};
use pqtlsn_sol_program::open::Outcome;
use pqtlsn_sol_wire::account::request as rq;
use std::path::PathBuf;

/// Read a sealed answer as its recipient: open the pad the prover sealed to your key, check that
/// with the seat's released masked secret it makes the secret the statement commits to, that the
/// request's buffer holds the committed records and that every record opens, then read the
/// request's queries with the program's own opener. Prints the response and each query's result.
///
/// The request's buffer must still exist: anyone closes it once the request is settled.
#[derive(clap::Args)]
pub struct Args {
    /// The sealed request.
    #[arg(value_parser = |s: &str| crate::net::addr("request", s))]
    pub request: [u8; 32],
    /// The recipient's Solana keypair file (default: the profile's keypair).
    #[arg(long)]
    pub keypair: Option<PathBuf>,
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let seed = match &a.keypair {
        Some(p) => crate::keys::keypair(p)?.seed(),
        None => ctx.keypair()?.seed(),
    };
    let u = unseal_at(&ctx, &a.request, &seed)?;
    print(&a.request, &u, out);
    Ok(())
}

/// [`crate::unseal::unseal`] of `req` as the chain holds it now (the request and its buffer), with
/// the recipient's seed `seed`.
pub fn unseal_at(ctx: &Ctx, req: &[u8; 32], seed: &[u8; 32]) -> Res<Unsealed> {
    let d = crate::finish::request(ctx, req)?;
    let buffer: [u8; 32] = d[rq::BUFFER..rq::BUFFER + 32].try_into().expect("32 bytes");
    let wrap = |e: UnsealError| format!("request {}: {e}", b58(req));
    let records = match ctx.chain.account(&buffer)?.filter(|a| a.owner == ctx.base()) {
        Some(b) if d[rq::STATE] == rq::SEALED => b.data.get(rq::BUFFER_RECORDS..).map(<[u8]>::to_vec).ok_or_else(|| wrap(UnsealError::BufferGone))?,
        Some(_) => Vec::new(),
        None if d[rq::STATE] == rq::SEALED => return Err(wrap(UnsealError::BufferGone)),
        None => Vec::new(),
    };
    crate::unseal::unseal(&ctx.base(), req, &d, &records, seed).map_err(wrap)
}

/// The outcome's name and code, as `show` prints a public request's.
fn outcome_line(o: &Outcome) -> (&'static str, u32) {
    match *o {
        Outcome::Fulfilled { .. } => ("FULFILLED", 0),
        Outcome::Unanswered { code, .. } => ("UNANSWERED", code),
        Outcome::NoAnswer(code) => ("NO_ANSWER", code),
        Outcome::Faulted(code) => ("FAULTED", code),
    }
}

/// Print what `u` unsealed of `req`.
pub fn print(req: &[u8; 32], u: &Unsealed, out: &mut Out) {
    let (state, code) = outcome_line(&u.outcome);
    out.set("request", b58(req));
    out.set("outcome", state);
    out.set("code", code);
    out.set("responses", u.responses);
    let values: Vec<Vec<serde_json::Value>> = u
        .values
        .iter()
        .map(|r| r.iter().map(|(c, k, v)| serde_json::json!({ "code": c, "kind": k, "value": crate::answer::text(v) })).collect())
        .collect();
    out.set("values", values);
    out.set("response", u.plaintext.as_deref().map(|p| String::from_utf8_lossy(p).into_owned()));
    out.set("close_notify", u.close_notify);
    out.line(format!("request {} unsealed: {state}{}", b58(req), if code == 0 { String::new() } else { format!(" (code {code:#x})") }));
    for (i, r) in u.values.iter().enumerate() {
        for (k, (c, _, v)) in r.iter().enumerate() {
            let shown = if *c == 0 { crate::answer::text(v) } else { format!("no match (code {c})") };
            out.line(format!("  response {i} query {k}: {shown}"));
        }
    }
    match &u.plaintext {
        Some(p) => {
            out.line(format!("response ({} B{}):\n{}", p.len(), if u.close_notify { ", close_notify" } else { "" }, String::from_utf8_lossy(p)))
        }
        None => out.line("the records are no stream a TLS client reads to its end (the outcome says why)".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    #[derive(Parser)]
    struct T {
        #[command(flatten)]
        a: super::Args,
    }

    #[test]
    fn unseals_options() {
        T::command().debug_assert();
        let r = crate::out::b58(&[3; 32]);
        let a = T::try_parse_from(["unseal", &r, "--keypair", "/tmp/k.json"]).unwrap().a;
        assert_eq!((a.request, a.keypair.as_deref()), ([3; 32], Some(std::path::Path::new("/tmp/k.json"))));
        assert!(T::try_parse_from(["unseal", &r]).unwrap().a.keypair.is_none());
        assert!(T::try_parse_from(["unseal", "not-an-address"]).is_err());
        assert!(T::try_parse_from(["unseal", &r, "--key-pair", "x"]).is_err());
    }
}
