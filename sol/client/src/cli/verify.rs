//! `pqtlsn-sol verify`: `pqtlsn verify`'s checks, pinned to the serving seat's key as the request's
//! commitment recorded it (its account, or after `CloseRequest` its `pqtlsn/request` event), then
//! the chain's binding of a deferred receipt's response (`pqtlsn_sol_seat::receipt::verify_committed`).
//! The seat's own account is not read: a seat that has closed leaves its answers verifiable.

use crate::ctx::{Ctx, Global};
use crate::net::addr;
use crate::out::Out;
use crate::profile::Res;
use pqtlsn_sol_seat::chain::ChainView;
use serde_json::json;
use std::path::PathBuf;

/// Verify a receipt of a sol-pqtlsn request: the seat's signature against the serving seat's key as
/// the request's commitment recorded it (whether or not the seat has closed since), the certificate
/// chain, and,
/// since a deferred receipt's response is bound only by the commitment the request account holds,
/// that the account committed this statement and these records.
#[derive(clap::Args)]
pub struct Args {
    /// The receipt (as `ask` writes it).
    pub receipt: PathBuf,
    /// The request account it was made for (a deferred receipt names no account: its statement
    /// signs only a hash of it).
    #[arg(long)]
    pub request: String,
    /// The SHA3-256 of the seat key you expect (`pqtlsn notary key` prints a seat's): the seat key
    /// pinned by the seat account must also be this one. Without it, the seat account's key alone.
    #[arg(long = "pin")]
    pub pins: Vec<String>,
    /// Write the response's body to this file (`-`: stdout, its bytes unchanged and nothing else
    /// there, the summary on stderr; not with --json).
    #[arg(long)]
    pub body: Option<String>,
    /// DER or PEM root certificates to check the server's chain under (default: Mozilla's). A
    /// chain they do not validate fails the verification.
    #[arg(long = "roots")]
    pub roots: Vec<PathBuf>,
    /// Accept a certificate chain the roots do not validate (the verdict says `waived`).
    #[arg(long)]
    pub waive_chain: bool,
}

/// The `pqtlsn/request` events (`account::event::REQUEST_TAG`) the base program `program` logged in
/// a transaction's `logs`: each `Program data:` line attributed to the program on top of the
/// invocation stack the `invoke`/`success`/`failed` lines make, so another program's line with the
/// same bytes is not taken.
fn request_events(logs: &[serde_json::Value], program: &str) -> Vec<Vec<u8>> {
    let mut stack: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for l in logs.iter().filter_map(serde_json::Value::as_str) {
        if let Some(rest) = l.strip_prefix("Program data: ") {
            let parts: Vec<Option<Vec<u8>>> = rest.split(' ').map(|p| pqtlsn_crypto::base64_decode(p.as_bytes())).collect();
            if stack.last() == Some(&program) {
                if let [Some(tag), Some(body)] = &parts[..] {
                    if tag.as_slice() == pqtlsn_sol_wire::account::event::REQUEST_TAG {
                        out.push(body.clone());
                    }
                }
            }
        } else if let Some(rest) = l.strip_prefix("Program ") {
            let mut w = rest.split(' ');
            match (w.next(), w.next()) {
                (Some(id), Some("invoke")) => stack.push(id),
                (Some(id), Some(end)) if (end == "success" || end.starts_with("failed")) && stack.last() == Some(&id) => {
                    stack.pop();
                }
                _ => {}
            }
        }
    }
    out
}

/// What the commitment of a closed request recorded, from its ledger: the newest `pqtlsn/request`
/// event the base program logged for it in a transaction that succeeded (`getSignaturesForAddress`
/// of the request, then `getTransaction` of each, newest first).
fn committed_from_ledger(ctx: &Ctx, request: &[u8; 32]) -> Res<pqtlsn_sol_seat::receipt::Committed> {
    let program = crate::out::b58(&ChainView::cluster(&*ctx.chain).program_id);
    let sigs = ctx.chain.call("getSignaturesForAddress", json!([crate::out::b58(request), {"limit": 1000, "commitment": ctx.chain.commitment()}]))?;
    for s in sigs.as_array().into_iter().flatten().filter(|s| s["err"].is_null()) {
        let Some(sig) = s["signature"].as_str() else { continue };
        let tx = ctx
            .chain
            .call("getTransaction", json!([sig, {"commitment": ctx.chain.commitment(), "maxSupportedTransactionVersion": 1, "encoding": "json"}]))?;
        if !tx["meta"]["err"].is_null() {
            continue;
        }
        let logs = tx["meta"]["logMessages"].as_array().cloned().unwrap_or_default();
        if let Some(c) = request_events(&logs, &program).iter().rev().find_map(|b| pqtlsn_sol_seat::receipt::Committed::of_event(b, request)) {
            return Ok(c);
        }
    }
    Err("the request account is closed and its ledger holds no pqtlsn/request event of it (or the endpoint no longer keeps its transactions)".into())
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
    let mine = a.pins.iter().map(|p| pqtlsn_cli::keys::parse_pin(p)).collect::<Result<Vec<_>, _>>()?;
    // What the commitment recorded: from the request account while it lives, else from the event
    // its conclusion or settlement logged. Never from the seat's account, which may have closed.
    let (committed, whence) = match ChainView::account(&*ctx.chain, &request).map_err(|e| e.to_string())? {
        Some(data) => (pqtlsn_sol_seat::receipt::Committed::of_account(&data).map_err(|e| e.to_string())?, "the request account"),
        None => (committed_from_ledger(&ctx, &request)?, "the request's pqtlsn/request event (its account is closed)"),
    };
    let seat = committed.seat;
    let pins = pqtlsn_sol_seat::receipt::seat_pins(&receipt.seat_keys, &committed.seat_link_key).map_err(|e| e.to_string())?;
    if !mine.is_empty() && mine != pins {
        return Err(format!("the seat key of seat {} is not the one you pinned", crate::out::b58(&seat)));
    }
    let from = format!("the key of seat {} that {whence} recorded", crate::out::b58(&seat));
    let policy = pqtlsn_cli::verify::Policy {
        keys: pqtlsn_cli::verify::Keys::Pinned { pins: &pins, from: &from },
        roots: &a.roots,
        waive_chain: a.waive_chain,
    };
    let cluster = ChainView::cluster(&*ctx.chain);
    let bind = move |r: &pqtlsn_mpc::receipt::Receipt| pqtlsn_sol_seat::receipt::verify_committed(r, &cluster, &request, &committed);
    let checked = pqtlsn_cli::verify::check(&receipt, &policy, Some(&bind))?;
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
    out.set("seat", crate::out::b58(&seat));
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
