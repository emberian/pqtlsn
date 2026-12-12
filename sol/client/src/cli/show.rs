//! `pqtlsn-sol show <ADDRESS>`: any account sol-pqtlsn or one of its applications made, recognised
//! by its owner and its magic.

use crate::ctx::{Ctx, Global};
use crate::net::addr;
use crate::out::{b58, dregg, iso_date, Out};
use crate::profile::Res;
use pqtlsn_sol_extract::{Query, Seg, EXTRACT_EACH, EXTRACT_JSON, TYPE_BOOL, TYPE_NULL, TYPE_NUMBER, TYPE_RAW, TYPE_STRING};
use pqtlsn_sol_seat::soltx::Address;
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use serde_json::json;

/// Show an account: a request, a seat, a payment, a topic, an attestation, a sentry record, a
/// consumer; whatever the address holds, decoded.
#[derive(clap::Args)]
pub struct Args {
    /// The account (base58), or a seat's name in the profile.
    pub address: String,
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let address = match ctx.profile.seats.get(&a.address) {
        Some(s) => addr("seat", s.account.as_deref().ok_or_else(|| format!("seat \"{}\" has no account yet", a.address))?)?,
        None => addr("address", &a.address)?,
    };
    let acc = ctx.chain.account(&address)?.ok_or_else(|| {
        format!(
            "{}: no account there at {} commitment (never created, closed, or not yet {})",
            a.address,
            ctx.chain.commitment(),
            ctx.chain.commitment()
        )
    })?;
    out.set("address", b58(&address));
    out.set("owner", b58(&acc.owner));
    if acc.owner == ctx.base() {
        if rq::is_request(&acc.data) {
            return request(&ctx, &address, &acc.data, out);
        }
        if st::height_of(&acc.data).is_some() {
            return seat(&ctx, &address, &acc.data, out);
        }
        if super::seat::describe(&ctx, &address, &acc.data, out)? {
            return Ok(());
        }
    }
    if acc.owner == crate::SYSTEM && acc.data.is_empty() {
        return wallet(&ctx, &address, acc.lamports, out);
    }
    if let Some(amount) = crate::token::held(&acc, &ctx.mint()?) {
        let owner = arr32(&acc.data, 32);
        out.line(format!("DREGG account {} of {}: {} DREGG", b58(&address), b58(&owner), dregg(amount)));
        out.set("kind", "dregg_account");
        out.set("account_owner", b58(&owner));
        out.set("amount", amount);
        return Ok(());
    }
    for describe in [super::escrow::describe, super::feeds::describe, super::lockfile::describe, super::sentry::describe, super::consumer::describe] {
        if describe(&ctx, &address, &acc.data, out)? {
            return Ok(());
        }
    }
    let magic = acc.data.get(..8).map(|m| String::from_utf8_lossy(m).into_owned()).unwrap_or_default();
    Err(format!(
        "{}: an account of {} ({} bytes, starting {magic:?}) that this client does not know: not one of the programs of profile \"{}\"",
        b58(&address),
        b58(&acc.owner),
        acc.data.len(),
        ctx.name
    ))
}

/// A wallet: its SOL and its DREGG account.
fn wallet(ctx: &Ctx, address: &Address, lamports: u64, out: &mut Out) -> Res<()> {
    let token = ctx.token_of(address)?;
    let mint = ctx.mint()?;
    let there = ctx.chain.account(&token)?;
    let dregg_held = there.as_ref().and_then(|a| crate::token::held(a, &mint));
    let sol = format!("{}.{:09}", lamports / 1_000_000_000, lamports % 1_000_000_000);
    let sol = sol.trim_end_matches('0').trim_end_matches('.');
    let held = match (dregg_held, &there) {
        (Some(n), _) => format!("{} DREGG in {}", dregg(n), b58(&token)),
        (None, Some(_)) => format!("no DREGG account ({} holds another account: lamports sent there before it was made)", b58(&token)),
        (None, None) => "no DREGG account".to_string(),
    };
    out.line(format!("wallet {}: {sol} SOL, {held}", b58(address)));
    out.set("kind", "wallet");
    out.set("lamports", lamports);
    out.set("token", b58(&token));
    out.set("dregg", dregg_held);
    Ok(())
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn u32_at(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
}

fn arr32(d: &[u8], at: usize) -> [u8; 32] {
    d.get(at..at + 32).and_then(|b| b.try_into().ok()).unwrap_or([0; 32])
}

/// What a query asks, as a reader says it: `/result/unixtime as number`, `bytes 0..64 of
/// text/plain`.
#[must_use]
pub fn describe_query(q: &Query) -> String {
    let ty = match q.expected_type {
        TYPE_RAW => "raw",
        TYPE_STRING => "string",
        TYPE_NUMBER => "number",
        TYPE_BOOL => "bool",
        TYPE_NULL => "null",
        _ => "?",
    };
    let ctype = String::from_utf8_lossy(q.content_type()).into_owned();
    let what = if q.extract_kind == EXTRACT_JSON || q.extract_kind == EXTRACT_EACH {
        let mut p = String::new();
        let mut i = 0;
        while let Some(s) = q.segment(i) {
            match s {
                Seg::Key(k) => p.push_str(&format!("/{}", String::from_utf8_lossy(k).replace('~', "~0").replace('/', "~1"))),
                Seg::Index(n) => p.push_str(&format!("/{n}")),
                Seg::Each => p.push_str(&format!("/[{}..{}]", q.range_offset, u64::from(q.range_offset) + u64::from(q.range_len))),
            }
            i += 1;
        }
        let list = if q.extract_kind == EXTRACT_EACH { "a list of each " } else { "" };
        format!("{list}{} as {ty}", if p.is_empty() { "/".into() } else { p })
    } else {
        format!("bytes {}..{}", q.range_offset, u64::from(q.range_offset) + u64::from(q.range_len))
    };
    let date = if q.require_date != 0 { ", Date required" } else { "" };
    if ctype.is_empty() {
        format!("{what}{date}")
    } else {
        format!("{what} of {ctype}{date}")
    }
}

/// A seat's name in the profile, or its address.
fn seat_label(ctx: &Ctx, seat: &Address) -> String {
    let a = b58(seat);
    ctx.profile.seats.iter().find(|(_, s)| s.account.as_deref() == Some(a.as_str())).map_or(a.clone(), |(n, _)| format!("{n} ({a})"))
}

fn request(ctx: &Ctx, address: &Address, d: &[u8], out: &mut Out) -> Res<()> {
    let state = d[rq::STATE];
    let settled = d[rq::SETTLED] != 0;
    let name = rq::state_name(state);
    out.line(format!("request {} {name}{}", b58(address), if settled { ", settled" } else { "" }));
    out.set("kind", "request");
    out.set("state", name);
    out.set("settled", settled);
    let url_len = usize::from(u16::from_le_bytes([d[rq::URL_LEN], d[rq::URL_LEN + 1]])).min(rq::MAX_URL);
    let url = String::from_utf8_lossy(&d[rq::URL..rq::URL + url_len]).into_owned();
    let n = usize::from(d[rq::N_QUERIES]);
    let queries: Vec<String> = (0..n)
        .filter_map(|k| d.get(rq::QUERY + k * rq::QUERY_STRIDE..rq::QUERY + k * rq::QUERY_STRIDE + rq::QUERY_SIZE))
        .map(|b| Query::decode(b).map_or_else(|_| "(an unreadable query)".into(), |q| describe_query(&q)))
        .collect();
    out.line(format!("  asked   {url}  {}", queries.join("; ")));
    out.set("url", url);
    out.set("queries", queries);
    let mode = if d[rq::MODE] == rq::MODE_SELF { "self-proving" } else { "pool" };
    let listed: Vec<Address> = rq::seats(d).map(<[Address]>::to_vec).unwrap_or_default();
    let serving = arr32(d, rq::SEAT);
    let seats: Vec<String> =
        listed.iter().map(|s| if rq::struck(d, s) { format!("{} (struck)", seat_label(ctx, s)) } else { seat_label(ctx, s) }).collect();
    let served = if serving == [0; 32] {
        String::new()
    } else {
        format!("   served by {} (owner {}, paid the seat fee)", seat_label(ctx, &serving), b58(&arr32(d, rq::SEAT_OWNER)))
    };
    out.line(format!("  seats   {}   {mode}{served}", seats.join(" or ")));
    out.set("seats", listed.iter().map(b58).collect::<Vec<_>>());
    out.set("struck", listed.iter().filter(|s| rq::struck(d, s)).map(b58).collect::<Vec<_>>());
    if serving != [0; 32] {
        out.set("seat", b58(&serving));
        out.set("seat_owner", b58(&arr32(d, rq::SEAT_OWNER)));
    }
    // The engines the request allows, and what a missing release then means.
    let attempt = u32_at(d, rq::ATTEMPT);
    let engines = if d[rq::ENGINES] == rq::ENGINES_AUTHENTICATED_ONLY {
        out.line(format!(
            "  engines authenticated only: a commitment its seat does not release by the release end is unreleased by the seat; before the deadline the request reopens and that seat is struck from it   attempt {attempt}"
        ));
        "authenticated-only"
    } else {
        out.line(format!(
            "  engines any: under the asymmetric engine a missing release is the seat's or the prover's, and reopening strikes nobody   attempt {attempt}"
        ));
        "any"
    };
    out.set("engines", engines);
    out.set("attempt", attempt);
    let requester = arr32(d, rq::REQUESTER);
    out.set("requester", b58(&requester));
    out.set("mode", mode);
    // Who reads the answer: everyone, or a sealed answer's recipient alone.
    if d[rq::ANSWER] == rq::ANSWER_SEALED {
        let recipient = arr32(d, rq::RECIPIENT);
        let boxed = d[rq::SEALED_PAD..rq::SEALED_PAD + rq::SEALED_PAD_LEN].iter().any(|b| *b != 0);
        out.line(format!(
            "  answer  sealed to {}: the program never reads the response; {}",
            b58(&recipient),
            if boxed {
                "its prover's pad is on-chain sealed to that key (X25519: the one classical step)"
            } else {
                "no pad sealed yet (not committed)"
            }
        ));
        out.set("answer", "sealed");
        out.set("recipient", b58(&recipient));
        out.set("sealed_pad", boxed);
        let masked_commit = arr32(d, rq::MASKED_COMMIT);
        if masked_commit != [0; 32] {
            out.line(format!("  masked  commitment {}", pqtlsn_crypto::hex(&masked_commit)));
            out.set("masked_commit", pqtlsn_crypto::hex(&masked_commit));
        }
        let masked = arr32(d, rq::MASKED);
        if masked != [0; 32] {
            out.line(format!("  masked  released {} (opens the commitment; with the pad, the secret)", pqtlsn_crypto::hex(&masked)));
            out.set("masked", pqtlsn_crypto::hex(&masked));
        }
    } else {
        out.set("answer", "public");
    }
    // A pool request's template is in its template buffer, which a prover reads and sends.
    if d[rq::MODE] == rq::MODE_POOL {
        let buffer = ctx.ix()?.pdas.template(&requester, address);
        let data = ctx.chain.account(&buffer)?.filter(|a| a.owner == ctx.base()).map(|a| a.data);
        match data.as_deref().and_then(|b| rq::request_template(&pqtlsn_crypto::keccak::Keccak256, address, d, b)) {
            Some(t) => {
                let line = pqtlsn_tls::request::decode_template(t)
                    .ok()
                    .and_then(|(text, _)| text.split(|b| *b == b'\r').next().map(|l| String::from_utf8_lossy(l).into_owned()))
                    .unwrap_or_default();
                out.line(format!("  sends   {line:?} ({} B template in {})", t.len(), b58(&buffer)));
                out.set("template_len", t.len());
            }
            None => out.line(format!("  sends   (its template buffer {} holds no template that checks)", b58(&buffer))),
        }
        out.set("template_buffer", b58(&buffer));
        // Who may commit it, and from which slot each.
        let provers = rq::provers(d).unwrap_or(&[]);
        out.line(format!("  provers {}", crate::answer::provers_line(d)));
        out.set("provers", provers.iter().map(b58).collect::<Vec<_>>());
        out.set("opened_slot", u64_at(d, rq::OPENED_SLOT));
        if provers.len() > 1 {
            out.set("fallbacks_from_slot", u64_at(d, rq::OPENED_SLOT).saturating_add(rq::PROVER_WINDOW_SLOTS));
        }
    }
    let submitter = arr32(d, rq::SUBMITTER);
    if submitter != [0; 32] {
        out.line(format!("  prover  {}", b58(&submitter)));
        out.set("submitter", b58(&submitter));
    }
    // The serving seat's appraisal, as `Commit` copied it from the seat's record: the one the
    // commitment was taken under, whatever became of the seat and its record since.
    let appraisal = &d[rq::APPRAISAL..rq::APPRAISAL + pqtlsn_sol_wire::attest::appraisal::LEN];
    if appraisal[pqtlsn_sol_wire::attest::appraisal::TEE] != 0 {
        let (lines, fields) = crate::cli::seat::attest::appraisal_fields(appraisal.try_into().expect("an appraisal's length"));
        out.line("  attested, as committed:");
        for l in lines {
            out.line(format!("  {l}"));
        }
        out.set("appraisal", fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<serde_json::Map<_, _>>());
    }
    if state == rq::FAULTED {
        let code = u32_at(d, rq::RESULT_CODE);
        let kind = ["?", "a bad tag", "a padded record", "a content type", "an alert", "a record after close_notify", "no close_notify"];
        let why =
            format!("record {}: {} (the submitter committed what its check refused)", code >> 8, kind.get((code & 0xff) as usize).unwrap_or(&"?"));
        out.line(format!("  faulted {why}"));
        out.set("fault", why);
    } else if let Some(ans) = pqtlsn_sol_wire::account::answer(d) {
        let value = String::from_utf8_lossy(ans.value).into_owned();
        out.line(format!("  answer  {value:?}  date {}  slot {}", iso_date(ans.date_unix), ans.slot));
        out.set("value", value);
        out.set("date", ans.date_unix);
        out.set("slot", ans.slot);
    } else if state == rq::SEALED {
        out.line(format!(
            "  sealed  released at slot {}: no answer on-chain; its recipient reads it with `pqtlsn-sol unseal {} --keypair <its keypair>`",
            u64_at(d, rq::RESULT_SLOT),
            b58(address)
        ));
        out.set("slot", u64_at(d, rq::RESULT_SLOT));
    } else if state >= rq::UNANSWERED {
        let code = u32_at(d, rq::RESULT_CODE);
        out.line(format!("  result  code {code:#x}"));
        out.set("result_code", code);
    } else if let Some(end) = rq::release_end_of(d) {
        out.line(format!("  release until slot {end} (the seat's commit-by slot {} + {})", u64_at(d, rq::COMMIT_BY), rq::RELEASE_WINDOW_SLOTS));
        out.set("release_end", end);
    } else {
        out.line(format!("  until   slot {} (deadline)", u64_at(d, rq::DEADLINE_SLOT)));
    }
    out.set("deadline_slot", u64_at(d, rq::DEADLINE_SLOT));
    if let Some(f) = pqtlsn_sol_wire::account::fees(d) {
        let when = if settled { "settled" } else { "escrowed" };
        let prover = if f.prover > 0 { format!("prover {} DREGG, ", dregg(f.prover)) } else { String::new() };
        out.line(format!("  fees    {prover}seat {} DREGG, builders {} DREGG ({when})", dregg(f.seat), dregg(f.builder())));
        out.set("fees", json!({"prover": f.prover, "seat": f.seat, "builders": f.builder(), "total": f.total()}));
    }
    if rq::check(d).unwrap_or(0) != 0 {
        let check = if rq::check(d).unwrap_or(0) & rq::CHECK_CLOSE != 0 { "tags+close" } else { "tags" };
        out.line(format!(
            "  check   {check}: the response is checked in the computation; a pool prover's bond {} DREGG",
            dregg(rq::bond(d).unwrap_or(0))
        ));
        out.set("check", check);
    }
    Ok(())
}

fn seat(ctx: &Ctx, address: &Address, d: &[u8], out: &mut Out) -> Res<()> {
    out.set("kind", "seat");
    let owner = arr32(d, st::OWNER);
    let expiry = u64_at(d, st::EXPIRY);
    let height = st::height_of(d).ok_or("not a seat account")?;
    let used = st::leaves_used(d).unwrap_or(0);
    let leaves = pqtlsn_sol_wire::jorts::leaves(height) as u32;
    let attested = u32_at(d, st::ATTESTED_UNTIL);
    let link = arr32(d, st::LINK_KEY);
    // As the program decides (`seat_live`): live through its expiry slot.
    let slot = ctx.chain.slot()?;
    let state = if slot > expiry { "EXPIRED" } else { "LIVE" };
    out.line(format!("seat {} {state}", seat_label(ctx, address)));
    out.line(format!("  owner   {}", b58(&owner)));
    out.line(format!(
        "  key     epoch {}, height {height}: {used} of its {} leaves taken by commitments (an endorsement no prover committed is spent too, in the seat's journal), expires at slot {expiry}",
        u32_at(d, st::EPOCH),
        super::seat::count(u64::from(leaves))
    ));
    out.line(format!("  link    {} (Keccak-256 of its ML-DSA-87 key)", pqtlsn_crypto::hex(&link)));
    if attested != 0 {
        out.line(format!("  attested until {}", iso_date(u64::from(attested))));
    }
    if let Some((name, s)) = ctx.profile.seats.iter().find(|(_, s)| s.account.as_deref() == Some(b58(address).as_str())) {
        if let Some(tcp) = &s.tcp {
            out.line(format!("  reach   {tcp} (profile seat \"{name}\")"));
        }
    }
    out.set("state", state);
    out.set("seat_owner", b58(&owner));
    out.set("epoch", u32_at(d, st::EPOCH));
    out.set("height", height);
    out.set("leaves_committed", used);
    out.set("expiry_slot", expiry);
    out.set("link_key_hash", pqtlsn_crypto::hex(&link));
    out.set("attested_until", attested);
    Ok(())
}
