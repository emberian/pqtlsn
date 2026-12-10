//! `pqtlsn-registry-sentry attest|status|verify|fill|reclaim|close|keep-wanted|flag|watch`: the
//! lockfile attestation (`sol/lockfile`, `docs/LOCKFILE_ATTESTATION.md`).

use super::{keep_one, keep_one_src, keypair, Args, Ctx};
use pqtlsn_lockfile_attestation::{self as la, layout as L, View};
use pqtlsn_registry_sentry as rs;
use pqtlsn_sol_client::lockfile::{self as lf, AttIx, Lock};
use pqtlsn_sol_client::rpc::{Res, Rpc};
use pqtlsn_sol_client::{associated_token, dregg_mint, program_data, v1_transaction, LEGACY_MAX, SYSTEM};
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn att_ix(a: &Args) -> Res<AttIx> {
    Ok(AttIx { program: a.addr("lockfile-program")? })
}

/// The sentry named by `--sentry`, else `["sentry", --admin]`, else `["sentry", --keypair]`.
fn sentry_of(a: &Args, sentry_program: &Address) -> Res<Address> {
    if a.opt("sentry").is_some() {
        return a.addr("sentry");
    }
    let admin = if a.opt("admin").is_some() { a.addr("admin")? } else { keypair(a.get("keypair")?)?.pubkey() };
    Ok(Address::find_program_address(&[rs::layout::sentry::SEED, admin.as_ref()], sentry_program).0)
}

/// Send `ixs` paid by `payer`, `extra` also signing: legacy when it fits, else v1.
fn send(rpc: &Rpc, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Res<u64> {
    let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(400_000)];
    all.extend_from_slice(ixs);
    let mut signers = vec![payer];
    signers.extend_from_slice(extra);
    let tx = Transaction::new_signed_with_payer(&all, Some(&payer.pubkey()), &signers, rpc.latest_blockhash()?);
    let mut bytes = wincode::serialize(&tx).map_err(|e| e.to_string())?;
    if bytes.len() > LEGACY_MAX {
        bytes = wincode::serialize(&v1_transaction(ixs, &signers, rpc.latest_blockhash()?).map_err(|e| format!("{label}: {e}"))?)
            .map_err(|e| e.to_string())?;
    }
    let t = Instant::now();
    let cu = rpc.send(&bytes, "confirmed").map_err(|e| format!("{label}: {e}"))?;
    eprintln!("{label:<16} {cu:>8} CU {:>5} B {:>7.2} s to confirmed", bytes.len(), t.elapsed().as_secs_f64());
    Ok(cu)
}

fn read_lock(a: &Args) -> Res<Lock> {
    let path = a.get("lockfile")?;
    lf::parse(&std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?)
}

fn attestation(rpc: &Rpc, program: &Address, at: &Address) -> Res<Vec<u8>> {
    let (owner, d) = rpc.account(at)?.ok_or(format!("no account at {at}"))?;
    if owner != *program || View::new(&d).is_none() {
        return Err(format!("{at} is not an attestation of {program}"));
    }
    Ok(d)
}

/// A summary of attestation `d` at `at`.
fn summary(at: &Address, d: &[u8]) -> serde_json::Value {
    let v = View(d);
    let addr = |o: usize| Address::new_from_array(v.a32(o)).to_string();
    let seats: Vec<String> = v.seats().chunks_exact(32).map(|s| Address::new_from_array(s.try_into().expect("32")).to_string()).collect();
    let mut out = serde_json::json!({
        "attestation": at.to_string(),
        "state": lf::state_name(v.state()),
        "subject": addr(L::SUBJECT),
        "payer": addr(L::PAYER),
        "sentry": addr(L::SENTRY),
        "sentry_program": addr(L::SENTRY_PROGRAM),
        "authority_signed": d[L::AUTHORITY_SIGNED] == 1,
        "upgrade_authority": addr(L::AUTHORITY),
        "deploy_slot": v.u64(L::DEPLOY_SLOT),
        "seats": seats,
        "quorum": v.quorum(),
        "entries": v.n_entries(),
        "posted": v.posted(),
        "present": v.present(),
        "readings_missing": v.readings_missing(),
        "others": u16::from_le_bytes([d[L::OTHERS], d[L::OTHERS + 1]]),
        "entries_digest": hex(&v.a32(L::DIGEST)),
        "lockfile_sha256": hex(&v.a32(L::LOCKFILE_SHA256)),
        "bounty": v.u64(L::BOUNTY),
        "owed": v.u64(L::OWED),
        "paid": v.u64(L::PAID),
        "created_slot": v.u64(L::CREATED_SLOT),
        "deadline_slot": v.u64(L::DEADLINE_SLOT),
        "done_slot": v.u64(L::DONE_SLOT),
        "osv_sentry": addr(L::OSV_SENTRY),
        "flag_bounty": v.u64(L::FLAG_BOUNTY),
        "watch_pool": v.u64(L::WATCH_POOL),
        "watch_until": v.u64(L::WATCH_UNTIL),
        "flag_paid": v.u64(L::FLAG_PAID),
        "flags": u32::from_le_bytes(d[L::N_FLAGS..L::N_FLAGS + 4].try_into().expect("4")),
        "flags_confirmed": u32::from_le_bytes(d[L::N_CONFIRMED..L::N_CONFIRMED + 4].try_into().expect("4")),
    });
    if v.state() == la::FAILED {
        let i = u32::from_le_bytes(d[L::FAIL_ENTRY..L::FAIL_ENTRY + 4].try_into().expect("4")) as usize;
        let sr = rs::SeatReading::from_bytes(&d[L::FAIL_READING..L::OSV_SENTRY]);
        if let (Some(e), Some(sr)) = (v.entry(i), sr) {
            out["failed"] = serde_json::json!({
                "entry": i,
                "crate": String::from_utf8_lossy(e.krate),
                "version": String::from_utf8_lossy(e.version),
                "lockfile_checksum": hex(&e.checksum),
                "seat": Address::new_from_array(sr.reading.seat).to_string(),
                "registry_checksum": hex(&sr.reading.checksum),
                "seat_reading": addr(L::FAIL_ADDRESS),
                "request": Address::new_from_array(sr.reading.request).to_string(),
                "requester": Address::new_from_array(sr.requester).to_string(),
            });
        }
    }
    out
}

/// A seat reading that can count now: entry, seat reading, requester, and whether it names the
/// entry's checksum.
struct Fillable {
    index: u16,
    at: Address,
    requester: Address,
    agrees: bool,
}

/// The seat readings that can count now, at most what each entry still needs.
fn fillable(rpc: &Rpc, d: &[u8]) -> Res<Vec<Fillable>> {
    let v = View(d);
    let (sentry_program, sentry) = (Address::new_from_array(v.a32(L::SENTRY_PROGRAM)), Address::new_from_array(v.a32(L::SENTRY)));
    let seats: Vec<Address> = v.seats().chunks_exact(32).map(|s| Address::new_from_array(s.try_into().expect("32"))).collect();
    let mut want: Vec<(u16, Address)> = Vec::new();
    for i in 0..v.posted() {
        let e = v.entry(i).ok_or("entry")?;
        if e.state != la::WANTED {
            continue;
        }
        let art = lf::artifact(&sentry_program, &sentry, &String::from_utf8_lossy(e.krate), &String::from_utf8_lossy(e.version));
        for (k, s) in seats.iter().enumerate() {
            if e.seats & (1 << k) == 0 {
                want.push((i as u16, lf::seat_reading(&sentry_program, &art, s)));
            }
        }
    }
    let found = lf::accounts(rpc, &want.iter().map(|w| w.1).collect::<Vec<_>>())?;
    let mut out = Vec::new();
    let mut taken: std::collections::HashMap<u16, u8> = std::collections::HashMap::new();
    for ((i, at), acc) in want.into_iter().zip(found) {
        let Some((owner, data)) = acc else { continue };
        let Some(sr) = rs::SeatReading::from_bytes(&data).filter(|_| owner == sentry_program) else { continue };
        let e = v.entry(usize::from(i)).ok_or("entry")?;
        let n = taken.entry(i).or_insert(e.seats.count_ones() as u8);
        if *n >= v.quorum() {
            continue;
        }
        *n += 1;
        out.push(Fillable { index: i, at, requester: Address::new_from_array(sr.requester), agrees: sr.reading.checksum == e.checksum });
    }
    Ok(out)
}

/// Count every seat reading that can count now, five a transaction; while OPEN, the requesters'
/// DREGG accounts are created first where missing (the sender paying their rent). A reading that
/// names another checksum is sent first and alone: it fails the attestation, after which no other
/// counts (in one transaction with others, their refusal would undo it).
fn fill_all(rpc: &Rpc, ix: &AttIx, at: &Address, payer: &Keypair) -> Res<usize> {
    let d = attestation(rpc, &ix.program, at)?;
    let open = View(&d).state() == la::OPEN;
    let mut items = fillable(rpc, &d)?;
    if let Some(k) = items.iter().position(|f| !f.agrees) {
        items = vec![items.swap_remove(k)];
    }
    for group in items.chunks(5) {
        let mut ixs = Vec::new();
        for f in group {
            if open {
                ixs.push(lf::create_ata(payer.pubkey(), f.requester));
            }
            ixs.push(ix.fill(*at, f.at, associated_token(&f.requester, &dregg_mint()), f.index));
        }
        send(rpc, "lockfile_fill", &ixs, payer, &[])?;
    }
    Ok(items.len())
}

/// `attest`: create, post, count the readings already recorded, seal.
pub fn attest(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let payer = keypair(a.get("keypair")?)?;
    let ix = att_ix(a)?;
    let sentry_program = a.addr("sentry-program")?;
    let sentry = sentry_of(a, &sentry_program)?;
    let subject = a.addr("program")?;
    let lock = read_lock(a)?;
    for (n, v, s) in &lock.others {
        eprintln!("not attested (not crates.io): {n} {v} {s}");
    }
    eprintln!("{} crates.io entries, {} path crates (the source tree), {} others", lock.entries.len(), lock.paths.len(), lock.others.len());
    let seats = a.addrs("seat")?;
    let terms = lf::Terms {
        subject,
        quorum: u8::try_from(a.num("quorum", 1)?).map_err(|_| "--quorum")?,
        seats: &seats,
        bounty: a.num("bounty", 400_000_000)?,
        deadline_slots: a.num("deadline-slots", 216_000)?,
        watch: lf::Watch {
            flag_bounty: a.num("flag-bounty", 400_000_000)?,
            pool: a.num("watch-pool", 0)?,
            slots: a.num("watch-slots", 0)?,
            osv_sentry: if a.opt("osv-sentry").is_some() { Some(a.addr("osv-sentry")?) } else { None },
        },
    };
    let att = Keypair::new();
    let len = AttIx::account_len(&lock);
    let lamports = rpc.rent_exempt(len)?;
    let mut alloc = vec![0u8; 4];
    alloc.extend(lamports.to_le_bytes());
    alloc.extend((len as u64).to_le_bytes());
    alloc.extend(ix.program.as_ref());
    let p = payer.pubkey();
    let create_account =
        Instruction { program_id: SYSTEM, accounts: vec![AccountMeta::new(p, true), AccountMeta::new(att.pubkey(), true)], data: alloc };
    let authority = a.0.contains_key("as-authority").then_some(p);
    let create = ix.create(p, att.pubkey(), sentry, program_data(&subject), authority, &terms, &lock);
    eprintln!("attestation {} ({len} B, {lamports} lamports of rent, returned at close)", att.pubkey());
    send(&rpc, "lockfile_create", &[create_account, create], &payer, &[&att])?;
    for b in lock.post_batches(900) {
        send(&rpc, "lockfile_post", &[ix.post(p, att.pubkey(), &b)], &payer, &[])?;
    }
    let found = fill_all(&rpc, &ix, &att.pubkey(), &payer)?;
    let token = if a.opt("token").is_some() { a.addr("token")? } else { associated_token(&p, &dregg_mint()) };
    let d = attestation(&rpc, &ix.program, &att.pubkey())?;
    if View(&d).state() == la::FAILED {
        println!("{}", serde_json::to_string_pretty(&summary(&att.pubkey(), &d)).map_err(|e| e.to_string())?);
        return Err(format!("{} FAILED at once: a reading already recorded names another checksum (\"failed\" above)", att.pubkey()));
    }
    eprintln!(
        "{found} readings already recorded; deposit {} DREGG base units ({} readings missing x bounty {}, and the watch pool {})",
        View(&d).readings_missing() * terms.bounty + terms.watch.pool,
        View(&d).readings_missing(),
        terms.bounty,
        terms.watch.pool
    );
    send(&rpc, "lockfile_seal", &[ix.seal(p, att.pubkey(), token)], &payer, &[])?;
    let d = attestation(&rpc, &ix.program, &att.pubkey())?;
    println!("{}", serde_json::to_string_pretty(&summary(&att.pubkey(), &d)).map_err(|e| e.to_string())?);
    Ok(())
}

/// `status`: one attestation (`--attestation`), or every one of `--program`; `--wanted` lists the
/// entries still wanted.
pub fn status(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let ix = att_ix(a)?;
    let list = if a.opt("attestation").is_some() {
        let at = a.addr("attestation")?;
        vec![(at, attestation(&rpc, &ix.program, &at)?)]
    } else {
        lf::attestations(&rpc, &ix.program, Some(&a.addr("program")?))?
    };
    for (at, d) in list {
        let mut s = summary(&at, &d);
        if a.0.contains_key("wanted") {
            let v = View(&d);
            let wanted: Vec<String> = (0..v.posted())
                .filter_map(|i| v.entry(i))
                .filter(|e| e.state == la::WANTED)
                .map(|e| {
                    format!(
                        "{} {} ({} of {})",
                        String::from_utf8_lossy(e.krate),
                        String::from_utf8_lossy(e.version),
                        e.seats.count_ones(),
                        v.quorum()
                    )
                })
                .collect();
            s["wanted"] = wanted.into();
        }
        s["flag_list"] = flag_list(&rpc, &ix.program, &at, &d)?.into();
        println!("{}", serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?);
    }
    Ok(())
}

/// Attestation `d`'s flags (at `at`), as a reader sees them: kind, entry, advisory id, whether
/// confirmed, each seat's evidence (request, requester, server date) and the latest reading.
fn flag_list(rpc: &Rpc, program: &Address, at: &Address, d: &[u8]) -> Res<Vec<serde_json::Value>> {
    let v = View(d);
    let seats: Vec<Address> = v.seats().chunks_exact(32).map(|s| Address::new_from_array(s.try_into().expect("32"))).collect();
    let mut out = Vec::new();
    for (fa, fd) in lf::flags(rpc, program, Some(at))? {
        let Some(f) = la::FlagView::new(&fd) else { continue };
        let e = v.entry(f.index());
        let evidence: Vec<serde_json::Value> = (0..seats.len())
            .filter_map(|k| {
                f.evidence(k).map(|(req, requester, date, slot)| {
                    serde_json::json!({
                        "seat": seats[k].to_string(), "request": Address::new_from_array(req).to_string(),
                        "requester": Address::new_from_array(requester).to_string(), "date_unix": date, "slot": slot,
                    })
                })
            })
            .collect();
        out.push(serde_json::json!({
            "flag": fa.to_string(),
            "kind": lf::kind_name(f.kind()),
            "entry": f.index(),
            "crate": e.map(|e| String::from_utf8_lossy(e.krate).into_owned()),
            "version": e.map(|e| String::from_utf8_lossy(e.version).into_owned()),
            "id": String::from_utf8_lossy(f.id()),
            "confirmed": f.confirmed(),
            "confirmed_slot": f.u64(L::flag::CONFIRMED_SLOT),
            "paid": f.u64(L::flag::PAID),
            "evidence": evidence,
            "latest": {
                "listed": f.latest_listed(), "date_unix": f.u64(L::flag::LATEST_DATE),
                "request": Address::new_from_array(f.a32(L::flag::LATEST_REQUEST)).to_string(),
                "seat": Address::new_from_array(f.a32(L::flag::LATEST_SEAT)).to_string(),
            },
        }));
    }
    out.sort_by_key(|f| (f["entry"].as_u64(), f["kind"].as_str().map(str::to_string)));
    Ok(out)
}

/// Why attestation `d` does not satisfy the reader's terms (empty: it does).
#[allow(clippy::too_many_arguments)]
fn objections(
    rpc: &Rpc,
    d: &[u8],
    lock: &Lock,
    sentry_program: &Address,
    sentry: &Address,
    trusted: &[Address],
    min_quorum: u8,
    current: Option<(u64, [u8; 32])>,
    require_authority: bool,
    allow_alarm: bool,
) -> Res<Vec<String>> {
    let v = View(d);
    let mut no = Vec::new();
    if v.state() != la::COMPLETE {
        no.push(format!("state {}", lf::state_name(v.state())));
    }
    if v.a32(L::SENTRY_PROGRAM) != sentry_program.to_bytes() || v.a32(L::SENTRY) != sentry.to_bytes() {
        no.push("another sentry".into());
    }
    let untrusted: Vec<String> = v
        .seats()
        .chunks_exact(32)
        .map(|s| Address::new_from_array(s.try_into().expect("32")))
        .filter(|s| !trusted.contains(s))
        .map(|s| s.to_string())
        .collect();
    if !untrusted.is_empty() {
        no.push(format!("accepts seats you do not trust: {}", untrusted.join(",")));
    }
    if v.quorum() < min_quorum {
        no.push(format!("quorum {} < {min_quorum}", v.quorum()));
    }
    if v.a32(L::DIGEST) != lock.digest() {
        no.push("entries digest differs from this lockfile's".into());
    }
    if let Some((slot, authority)) = current {
        if v.u64(L::DEPLOY_SLOT) != slot {
            no.push(format!("the program was deployed again (slot {} then, {slot} now)", v.u64(L::DEPLOY_SLOT)));
        }
        if require_authority && (d[L::AUTHORITY_SIGNED] != 1 || v.a32(L::AUTHORITY) != authority) {
            no.push("not signed by the program's current upgrade authority".into());
        }
    } else if require_authority {
        no.push("the program is not upgradeable: no upgrade authority to sign".into());
    }
    if !allow_alarm {
        let arts: Vec<Address> = lock.entries.iter().map(|e| lf::artifact(sentry_program, sentry, &e.krate, &e.version)).collect();
        for (e, acc) in lock.entries.iter().zip(lf::accounts(rpc, &arts)?) {
            if let Some((_, ad)) = acc.filter(|(o, _)| o == sentry_program) {
                if ad.get(rs::layout::artifact::ALARM).is_some_and(|&x| x != 0) {
                    no.push(format!("sentry alarm on {} {}", e.krate, e.version));
                }
            }
        }
    }
    Ok(no)
}

/// `verify`: is there an attestation of `--program` this reader accepts for `--lockfile`?
pub fn verify(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let ix = att_ix(a)?;
    let sentry_program = a.addr("sentry-program")?;
    let sentry = sentry_of(a, &sentry_program)?;
    let subject = a.addr("program")?;
    let lock = read_lock(a)?;
    if !lock.others.is_empty() && !a.0.contains_key("allow-others") {
        let names: Vec<String> = lock.others.iter().map(|(n, v, s)| format!("{n} {v} ({s})")).collect();
        return Err(format!("the lockfile has dependencies from outside crates.io, which no attestation covers: {}", names.join("; ")));
    }
    let trusted = a.addrs("seat")?;
    let min_quorum = u8::try_from(a.num("quorum", 1)?).map_err(|_| "--quorum")?;
    let pd = rpc.account(&program_data(&subject))?;
    let current = pd.filter(|(_, d)| d.len() >= 45 && d[..4] == 3u32.to_le_bytes()).map(|(_, d)| {
        let authority = if d[12] == 1 { d[13..45].try_into().expect("32") } else { [0; 32] };
        (u64::from_le_bytes(d[4..12].try_into().expect("8")), authority)
    });
    let atts = lf::attestations(&rpc, &ix.program, Some(&subject))?;
    let mut rejected = Vec::new();
    for (at, d) in &atts {
        let no = objections(
            &rpc,
            d,
            &lock,
            &sentry_program,
            &sentry,
            &trusted,
            min_quorum,
            current,
            a.0.contains_key("require-authority"),
            a.0.contains_key("allow-alarm"),
        )?;
        let flags = flag_list(&rpc, &ix.program, at, d)?;
        // Flags are the sources' word about the listed versions, not a mismatch: shown, and
        // refused only on the reader's request.
        let mut no = no;
        if a.0.contains_key("refuse-flagged") {
            for f in flags.iter().filter(|f| f["confirmed"] == true) {
                no.push(format!("flagged {} {} {} {}", f["kind"], f["crate"], f["version"], f["id"]));
            }
        }
        if no.is_empty() {
            let mut s = summary(at, d);
            s["flag_list"] = flags.into();
            s["verified"] = true.into();
            println!("{}", serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?);
            return Ok(());
        }
        rejected.push(format!("{at}: {}", no.join("; ")));
    }
    Err(format!(
        "no attestation of {subject} satisfies these terms ({} found){}{}",
        atts.len(),
        if rejected.is_empty() { "" } else { ":\n  " },
        rejected.join("\n  ")
    ))
}

/// `fill`: count every recorded reading that can count now (anyone may).
pub fn fill(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let payer = keypair(a.get("keypair")?)?;
    let n = fill_all(&rpc, &att_ix(a)?, &a.addr("attestation")?, &payer)?;
    println!("{n} readings counted");
    Ok(())
}

pub fn reclaim(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let payer = keypair(a.get("keypair")?)?;
    let ix = att_ix(a)?;
    let at = a.addr("attestation")?;
    let d = attestation(&rpc, &ix.program, &at)?;
    let owner = Address::new_from_array(View(&d).a32(L::PAYER));
    let token = associated_token(&owner, &dregg_mint());
    send(&rpc, "lockfile_reclaim", &[lf::create_ata(payer.pubkey(), owner), ix.reclaim(at, token)], &payer, &[])?;
    Ok(())
}

pub fn close(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let payer = keypair(a.get("keypair")?)?;
    let ix = att_ix(a)?;
    let at = a.addr("attestation")?;
    let p = payer.pubkey();
    send(&rpc, "lockfile_close", &[lf::create_ata(p, p), ix.close(p, at, associated_token(&p, &dregg_mint()))], &payer, &[])?;
    Ok(())
}

/// `keep-wanted`: a keeper for the OPEN attestations (of `--subject`, or all) that accept its
/// `--seat`: it counts readings already recorded, then reads each entry its seat has not read
/// (`keep`'s reading: one crates.io request, at least `--gap-s` apart) and counts it; the bounty is
/// paid to the requester, this keeper.
pub fn keep_wanted(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let ix = att_ix(a)?;
    let seat = a.addr("seat")?;
    // `--program` is keep's (sol-pqtlsn); the attested program is `--subject`.
    let subject = if a.opt("subject").is_some() { Some(a.addr("subject")?) } else { None };
    let work = PathBuf::from(a.opt("work").unwrap_or("sentry-work"));
    let gap = Duration::from_secs(a.num("gap-s", 5)?.max(1));
    let rounds = a.num("rounds", 1)?;
    for round in 0..rounds {
        let mut read = 0;
        for (at, d) in lf::attestations(&c.rpc, &ix.program, subject.as_ref())? {
            let v = View(&d);
            let Some(k) = v.seat_index(&seat.to_bytes()) else { continue };
            if v.state() != la::OPEN || v.a32(L::SENTRY) != c.sentry.to_bytes() || v.a32(L::SENTRY_PROGRAM) != c.sentry_program.to_bytes() {
                continue;
            }
            fill_all(&c.rpc, &ix, &at, &c.payer)?;
            let d = attestation(&c.rpc, &ix.program, &at)?;
            let v = View(&d);
            for i in 0..v.posted() {
                let e = v.entry(i).ok_or("entry")?;
                if e.state != la::WANTED || e.seats & (1 << k) != 0 {
                    continue;
                }
                let (krate, version) = (String::from_utf8_lossy(e.krate).into_owned(), String::from_utf8_lossy(e.version).into_owned());
                let art = c.artifact(&krate, &version);
                if c.rpc.account(&lf::seat_reading(&c.sentry_program, &art, &seat))?.is_some() {
                    continue;
                }
                // A Track that fails (an endpoint still answering 429 after the client's retries)
                // costs this entry its reading this round, as a failed `prove` does, not the run.
                if c.rpc.account(&art)?.is_none() {
                    if let Err(e) = super::track_one(&c, &krate, &version) {
                        let row = serde_json::json!({"crate": krate, "version": version, "attestation": at.to_string(), "round": round, "error": format!("track: {e}")});
                        println!("{row}");
                        continue;
                    }
                }
                // Another keeper's request for this reading from this seat, in flight, is its claim.
                let sd = c.sentry_data()?;
                let name = &sd[rs::layout::sentry::NAME..rs::layout::sentry::NAME + usize::from(sd[rs::layout::sentry::NAME_LEN])];
                let template = rs::template_digest(&pqtlsn_crypto::keccak::Keccak256, sd[rs::layout::sentry::SOURCE], name, e.krate, e.version)
                    .ok_or("a version the sentry does not read")?;
                if requests_like(&c.rpc, &a.addr("program")?, &template, &seat, &c.payer.pubkey())?.iter().any(|&(_, st, _)| st <= rq::RELEASED) {
                    eprintln!("{krate} {version}: a request is in flight for this reading from seat {seat}; skipped");
                    continue;
                }
                let mut row =
                    keep_one(a, &c, &krate, &version, &work).unwrap_or_else(|e| serde_json::json!({"crate": krate, "version": version, "error": e}));
                row["attestation"] = at.to_string().into();
                row["round"] = round.into();
                read += 1;
                if attestation(&c.rpc, &ix.program, &at).is_ok_and(|d| View(&d).state() == la::OPEN) {
                    row["counted"] = fill_all(&c.rpc, &ix, &at, &c.payer).map_or_else(|e| e.into(), |n| n.into());
                }
                println!("{row}");
                std::thread::sleep(gap);
            }
        }
        if read == 0 {
            eprintln!("round {round}: nothing wanted of seat {seat}");
            break;
        }
    }
    Ok(())
}

fn kind_arg(a: &Args) -> Res<u8> {
    match a.get("kind")? {
        "yanked" => Ok(la::YANKED),
        "advisory" => Ok(la::ADVISORY),
        k => Err(format!("--kind {k}: yanked or advisory")),
    }
}

/// The `Flag` of entry `index` of attestation `att` (bytes `d`) with `request` (from `seat`, of
/// `requester`), preceded by the associated-account creation of each requester it would pay.
#[allow(clippy::too_many_arguments)]
fn flag_ixs(
    rpc: &Rpc,
    ix: &AttIx,
    payer: &Address,
    att: &Address,
    d: &[u8],
    index: u16,
    kind: u8,
    request: &Address,
    seat: &Address,
    requester: &Address,
) -> Res<Vec<Instruction>> {
    let v = View(d);
    let source = Address::new_from_array(v.a32(if kind == la::ADVISORY { L::OSV_SENTRY } else { L::SENTRY }));
    let fd = rpc.account(&ix.flag_address(att, index, kind))?.map(|(_, d)| d);
    let payees = lf::flag_payees(d, fd.as_deref(), seat, requester);
    let tokens: Vec<Address> = payees.iter().map(|p| associated_token(p, &dregg_mint())).collect();
    let mut ixs: Vec<Instruction> = payees.iter().map(|p| lf::create_ata(*payer, *p)).collect();
    ixs.push(ix.flag(*payer, *att, index, kind, source, *request, &tokens));
    Ok(ixs)
}

/// `flag`: flag entry `--index` of `--attestation` with the concluded reading `--request`
/// (`--kind yanked|advisory`); anyone may, the reading's requester is paid.
pub fn flag(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let payer = keypair(a.get("keypair")?)?;
    let ix = att_ix(a)?;
    let at = a.addr("attestation")?;
    let d = attestation(&rpc, &ix.program, &at)?;
    let kind = kind_arg(a)?;
    let index = u16::try_from(a.num("index", 0)?).map_err(|_| "--index")?;
    let req = a.addr("request")?;
    let (_, rd) = rpc.account(&req)?.ok_or(format!("no request at {req}"))?;
    let seat = Address::new_from_array(rd.get(rq::SEAT..rq::SEAT + 32).ok_or("not a request")?.try_into().expect("32"));
    let requester = Address::new_from_array(rd.get(rq::REQUESTER..rq::REQUESTER + 32).ok_or("not a request")?.try_into().expect("32"));
    let ixs = flag_ixs(&rpc, &ix, &payer.pubkey(), &at, &d, index, kind, &req, &seat, &requester)?;
    send(&rpc, "lockfile_flag", &ixs, &payer, &[])?;
    let d = attestation(&rpc, &ix.program, &at)?;
    println!("{}", serde_json::to_string_pretty(&flag_list(&rpc, &ix.program, &at, &d)?).map_err(|e| e.to_string())?);
    Ok(())
}

use pqtlsn_sol_wire::account::request as rq;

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
            let gap = Duration::from_secs(1).saturating_sub(t.elapsed());
            std::thread::sleep(gap);
        }
        self.last.insert(service, Instant::now());
        *self.sent.entry(service).or_default() += 1;
    }

    /// crates.io's sparse index file of `krate`: version -> yanked. None if it cannot be read.
    fn index(&mut self, base: &str, krate: &str) -> Option<HashMap<String, bool>> {
        let k = krate.to_ascii_lowercase();
        let path = match k.len() {
            1 => format!("1/{k}"),
            2 => format!("2/{k}"),
            3 => format!("3/{}/{k}", &k[..1]),
            _ => format!("{}/{}/{k}", &k[..2], &k[2..4]),
        };
        self.pace("crates.io");
        let r = self.agent.get(&format!("{base}/{path}")).set("User-Agent", &self.user_agent).call().ok()?;
        let text = r.into_string().ok()?;
        Some(
            text.lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .filter_map(|v| Some((v["vers"].as_str()?.to_string(), v["yanked"].as_bool()?)))
                .collect(),
        )
    }

    /// OSV's `querybatch` for `versions` (crates.io): the advisory ids of each, in order. None if
    /// it cannot be read.
    fn osv(&mut self, base: &str, versions: &[(String, String)]) -> Option<Vec<Vec<String>>> {
        let mut out = Vec::with_capacity(versions.len());
        for chunk in versions.chunks(1000) {
            let queries: Vec<serde_json::Value> =
                chunk.iter().map(|(c, v)| serde_json::json!({"package": {"name": c, "ecosystem": "crates.io"}, "version": v})).collect();
            self.pace("osv");
            let r = self
                .agent
                .post(&format!("{base}/v1/querybatch"))
                .set("User-Agent", &self.user_agent)
                .send_json(serde_json::json!({"queries": queries}))
                .ok()?;
            let v: serde_json::Value = r.into_json().ok()?;
            let results = v["results"].as_array()?;
            if results.len() != chunk.len() {
                return None;
            }
            for r in results {
                out.push(
                    r["vulns"].as_array().map(|vs| vs.iter().filter_map(|x| x["id"].as_str().map(str::to_string)).collect()).unwrap_or_default(),
                );
            }
        }
        Some(out)
    }
}

/// The sol-pqtlsn requests of `sol` with this template from this seat, not closed, except
/// `me`'s: `(address, state, server date)`. Another keeper's request in flight is its claim on
/// that reading (it paid for it; if it concludes, a flag or fill with it pays its requester). This
/// keeper's own are not a claim against it: one it abandoned does not block it.
fn requests_like(rpc: &Rpc, sol: &Address, template: &[u8; 32], seat: &Address, me: &Address) -> Res<Vec<(Address, u8, u64)>> {
    let filters = vec![
        serde_json::json!({"memcmp": {"offset": rq::TEMPLATE, "bytes": Address::new_from_array(*template).to_string()}}),
        serde_json::json!({"memcmp": {"offset": rq::SEAT, "bytes": seat.to_string()}}),
    ];
    let mut out = Vec::new();
    for (at, d) in lf::program_accounts(rpc, sol, filters)? {
        if rq::layout(&d).is_none() || d[rq::REQUESTER..rq::REQUESTER + 32] == me.to_bytes() {
            continue;
        }
        let date = u64::from_le_bytes(d[rq::RESULT_DATE..rq::RESULT_DATE + 8].try_into().expect("8"));
        out.push((at, d[rq::STATE], date));
    }
    Ok(out)
}

/// What a watched version needs from this keeper's seat for one kind: a reading showing it, or
/// one recording that it is no longer listed.
fn needs(att: &[u8], flag: Option<&[u8]>, seat: &Address, listed_now: bool) -> bool {
    let Some(k) = View(att).seat_index(&seat.to_bytes()) else { return false };
    match flag.and_then(la::FlagView::new) {
        None => listed_now,
        Some(f) if listed_now => f.seats() & (1 << k) == 0 || !f.latest_listed(),
        Some(f) => f.latest_listed(),
    }
}

/// `watch`: a keeper of the flags of the attestations (of `--subject`, or all) that accept its
/// `--seat`. Each round it reads, with ordinary HTTP, crates.io's sparse index for every listed
/// crate and OSV's `querybatch` for every listed version (at most one request a second per
/// service, `--user-agent`, default `pqtlsn/0.1`); only where that shows a yank or an advisory a
/// flag lacks (or a flag whose source no longer shows it) does it run ONE notarized reading and
/// flag every attestation listing that version with it. A request with the same template from the
/// same seat already in flight is another keeper's claim: skipped; one concluded and not closed is
/// used as it is.
pub fn watch(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let ix = att_ix(a)?;
    let seat = a.addr("seat")?;
    let sol = a.addr("program")?;
    let subject = if a.opt("subject").is_some() { Some(a.addr("subject")?) } else { None };
    let osv_sentry = if a.opt("osv-sentry").is_some() {
        Some(a.addr("osv-sentry")?)
    } else if a.opt("osv-admin").is_some() {
        Some(Address::find_program_address(&[rs::layout::sentry::SEED, a.addr("osv-admin")?.as_ref()], &c.sentry_program).0)
    } else {
        None
    };
    let osv_sd = osv_sentry.map(|s| c.sentry_data_at(&s)).transpose()?;
    let crates_sd = c.sentry_data()?;
    let work = PathBuf::from(a.opt("work").unwrap_or("sentry-work"));
    let index_base = a.opt("index-base").unwrap_or("https://index.crates.io").trim_end_matches('/').to_string();
    let osv_base = a.opt("osv-base").unwrap_or("https://api.osv.dev").trim_end_matches('/').to_string();
    let mut http = Polite::new(a.opt("user-agent").unwrap_or("pqtlsn/0.1"));
    let gap = Duration::from_secs(a.num("gap-s", 5)?.max(1));
    let poll = Duration::from_secs(a.num("poll-s", 3600)?.max(60));
    let rounds = a.num("rounds", 1)?;
    for round in 0..rounds {
        if round > 0 {
            std::thread::sleep(poll);
        }
        // (crate, version) -> the attestations listing it that accept this seat: (address, index).
        let mut watched: BTreeMap<(String, String), Vec<(Address, u16)>> = BTreeMap::new();
        let mut atts: HashMap<Address, Vec<u8>> = HashMap::new();
        for (at, d) in lf::attestations(&c.rpc, &ix.program, subject.as_ref())? {
            let v = View(&d);
            if v.state() == la::POSTING || v.seat_index(&seat.to_bytes()).is_none() || v.a32(L::SENTRY) != c.sentry.to_bytes() {
                continue;
            }
            for i in 0..v.posted() {
                let e = v.entry(i).ok_or("entry")?;
                let key = (String::from_utf8_lossy(e.krate).into_owned(), String::from_utf8_lossy(e.version).into_owned());
                watched.entry(key).or_default().push((at, i as u16));
            }
            atts.insert(at, d);
        }
        let versions: Vec<(String, String)> = watched.keys().cloned().collect();
        let mut yanked: HashMap<&(String, String), bool> = HashMap::new();
        let mut crates: Vec<&str> = versions.iter().map(|(c, _)| c.as_str()).collect();
        crates.dedup();
        for k in crates {
            if let Some(m) = http.index(&index_base, k) {
                for key in versions.iter().filter(|(c, _)| c == k) {
                    if let Some(&y) = m.get(&key.1) {
                        yanked.insert(key, y);
                    }
                }
            }
        }
        let advisories: HashMap<&(String, String), Vec<String>> = if osv_sd.is_some() {
            http.osv(&osv_base, &versions).map(|r| versions.iter().zip(r).collect()).unwrap_or_default()
        } else {
            HashMap::new()
        };
        eprintln!(
            "round {round}: {} versions in {} attestations; {} yanked, {} with advisories (requests so far: {:?})",
            versions.len(),
            atts.len(),
            yanked.values().filter(|&&y| y).count(),
            advisories.values().filter(|v| !v.is_empty()).count(),
            http.sent
        );
        for (key, sites) in &watched {
            for kind in [la::YANKED, la::ADVISORY] {
                let listed_now = match kind {
                    la::YANKED => yanked.get(key).copied(),
                    _ => advisories.get(key).map(|v| !v.is_empty()),
                };
                let Some(listed_now) = listed_now else { continue };
                let sd = if kind == la::ADVISORY { osv_sd.as_deref() } else { Some(&crates_sd[..]) };
                let Some(sd) = sd else { continue };
                let source_at = if kind == la::ADVISORY { osv_sentry } else { Some(c.sentry) };
                let mut targets = Vec::new();
                for &(at, i) in sites {
                    let d = &atts[&at];
                    let src_field = if kind == la::ADVISORY { L::OSV_SENTRY } else { L::SENTRY };
                    if source_at.map(|s| s.to_bytes()) != Some(View(d).a32(src_field)) {
                        continue;
                    }
                    let fd = c.rpc.account(&ix.flag_address(&at, i, kind))?.map(|(_, d)| d);
                    if needs(d, fd.as_deref(), &seat, listed_now) {
                        targets.push((at, i));
                    }
                }
                if targets.is_empty() {
                    continue;
                }
                let (krate, version) = key;
                let name = &sd[rs::layout::sentry::NAME..rs::layout::sentry::NAME + usize::from(sd[rs::layout::sentry::NAME_LEN])];
                let template = rs::template_digest(
                    &pqtlsn_crypto::keccak::Keccak256,
                    sd[rs::layout::sentry::SOURCE],
                    name,
                    krate.as_bytes(),
                    version.as_bytes(),
                )
                .ok_or("a version the source does not read")?;
                let me = c.payer.pubkey();
                let flag_with = |req: Address, requester: Address| -> serde_json::Value {
                    let mut sent = Vec::new();
                    for (at, i) in &targets {
                        let r = attestation(&c.rpc, &ix.program, at)
                            .and_then(|d| flag_ixs(&c.rpc, &ix, &me, at, &d, *i, kind, &req, &seat, &requester))
                            .and_then(|ixs| send(&c.rpc, "lockfile_flag", &ixs, &c.payer, &[]));
                        sent.push(serde_json::json!({"attestation": at.to_string(), "entry": i, "flag": r.map_or_else(|e| format!("refused: {e}"), |cu| format!("{cu} CU"))}));
                    }
                    sent.into()
                };
                // A reading in flight is another keeper's (or ours from before): leave it; one
                // concluded and not closed is used as it is.
                let like = requests_like(&c.rpc, &sol, &template, &seat, &me)?;
                if like.iter().any(|&(_, st, _)| st <= rq::RELEASED) {
                    eprintln!("{krate} {version} {}: a request is in flight for this reading; skipped", lf::kind_name(kind));
                    continue;
                }
                if let Some(&(req, _, _)) = like.iter().filter(|&&(_, st, _)| st == rq::FULFILLED || st == rq::UNANSWERED).max_by_key(|x| x.2) {
                    let requester = c
                        .rpc
                        .account(&req)?
                        .and_then(|(_, d)| d.get(rq::REQUESTER..rq::REQUESTER + 32).map(|b| Address::new_from_array(b.try_into().expect("32"))));
                    if let Some(rq_of) = requester {
                        let out = flag_with(req, rq_of);
                        println!(
                            "{}",
                            serde_json::json!({"crate": krate, "version": version, "kind": lf::kind_name(kind), "request": req.to_string(), "reused": true, "then": out})
                        );
                        continue;
                    }
                }
                let base = if kind == la::ADVISORY { Some(osv_base.as_str()) } else { None };
                let mut then = |req: Address, _state: &str| Ok(flag_with(req, me));
                let mut row = keep_one_src(a, &c, krate, version, &work, sd, base, &mut then)
                    .unwrap_or_else(|e| serde_json::json!({"crate": krate, "version": version, "error": e}));
                row["kind"] = lf::kind_name(kind).into();
                row["listed_by_poll"] = listed_now.into();
                row["round"] = round.into();
                println!("{row}");
                std::thread::sleep(gap);
            }
        }
    }
    eprintln!("ordinary requests sent: {:?}", http.sent);
    Ok(())
}
