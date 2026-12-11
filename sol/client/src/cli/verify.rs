//! `pqtlsn-sol verify`: `pqtlsn verify`'s checks, then the chain's binding of a deferred
//! receipt's response (`pqtlsn_sol_seat::receipt::verify_on_chain`).

use crate::ctx::{Ctx, Global};
use crate::net::addr;
use crate::out::Out;
use crate::profile::Res;
use std::path::PathBuf;

/// Verify a receipt of a sol-pqtlsn request: the seats' signatures (against your pins), the
/// certificate chain, and, since a deferred receipt's response is bound only by the commitment the
/// request account holds, that the account committed this statement and these records.
#[derive(clap::Args)]
pub struct Args {
    /// The receipt (as `ask` writes it).
    pub receipt: PathBuf,
    /// The request account it was made for (a deferred receipt names no account: its statement
    /// signs only a hash of it).
    #[arg(long)]
    pub request: String,
    /// The SHA3-256 of a seat key you trust (repeat for several; `show <seat>` prints a seat's).
    #[arg(long = "pin")]
    pub pins: Vec<String>,
    /// Write the response's body to this file (`-`: stdout, its bytes unchanged and nothing else
    /// there, the summary on stderr; not with --json).
    #[arg(long)]
    pub body: Option<String>,
    /// DER or PEM root certificates to check the server's chain under (default: Mozilla's).
    #[arg(long = "roots")]
    pub roots: Vec<PathBuf>,
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    if out.json() && a.body.as_deref() == Some("-") {
        return Err("--body - writes the body to stdout, where --json writes its object: give --body a file".into());
    }
    let ctx = Ctx::load(g)?;
    let request = addr("--request", &a.request)?;
    let bytes = std::fs::read(&a.receipt).map_err(|e| format!("{}: {e}", a.receipt.display()))?;
    let receipt =
        pqtlsn_mpc::receipt::Receipt::from_bytes(&bytes).map_err(|e| format!("{}: not a receipt this version reads ({e})", a.receipt.display()))?;
    let pins = a.pins.iter().map(|p| pqtlsn_cli::keys::parse_pin(p)).collect::<Result<Vec<_>, _>>()?;
    let view = ctx.chain.clone();
    let bind = move |r: &pqtlsn_mpc::receipt::Receipt| pqtlsn_sol_seat::receipt::verify_on_chain(r, &*view, &request);
    let checked = pqtlsn_cli::verify::check(&receipt, &pins, &a.roots, Some(&bind))?;
    let summary = format!("{}; response bound by request {} at {} commitment", checked.line, crate::out::b58(&request), ctx.chain.commitment());
    // `--body -`: stdout is the response body, byte for byte; the summary goes to stderr.
    if a.body.as_deref() == Some("-") {
        out.note(summary);
    } else {
        out.line(summary);
    }
    for n in &checked.notes {
        out.note(format!("note: {n}"));
    }
    if let serde_json::Value::Object(m) = &checked.json {
        for (k, v) in m {
            out.set(k, v.clone());
        }
    }
    out.set("request", crate::out::b58(&request));
    if let Some(dest) = &a.body {
        let body = pqtlsn_cli::verify::body(&checked.verified, &receipt)?;
        if dest == "-" {
            use std::io::Write;
            let mut so = std::io::stdout().lock();
            so.write_all(&body).and_then(|()| so.flush()).map_err(|e| e.to_string())?;
        } else {
            std::fs::write(dest, &body).map_err(|e| format!("--body {dest}: {e}"))?;
            out.set("body_file", dest.clone());
        }
        out.set("body_bytes", body.len());
    }
    Ok(())
}
