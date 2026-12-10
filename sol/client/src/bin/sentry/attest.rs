//! `pqtlsn-registry-sentry attest|status|verify|fill|reclaim|close|keep-wanted`: the lockfile
//! attestation (`sol/lockfile`, `docs/LOCKFILE_ATTESTATION.md`).

use super::{keep_one, keypair, Args, Ctx};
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
    });
    if v.state() == la::FAILED {
        let i = u32::from_le_bytes(d[L::FAIL_ENTRY..L::FAIL_ENTRY + 4].try_into().expect("4")) as usize;
        let sr = rs::SeatReading::from_bytes(&d[L::FAIL_READING..L::HEAD_LEN]);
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

/// The seat readings that can count now: `(entry, seat reading, requester)`, at most what each
/// entry still needs.
fn fillable(rpc: &Rpc, d: &[u8]) -> Res<Vec<(u16, Address, Address)>> {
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
        out.push((i, at, Address::new_from_array(sr.requester)));
    }
    Ok(out)
}

/// Count every seat reading that can count now, five a transaction; while OPEN, the requesters'
/// DREGG accounts are created first where missing (the sender paying their rent).
fn fill_all(rpc: &Rpc, ix: &AttIx, at: &Address, payer: &Keypair) -> Res<usize> {
    let d = attestation(rpc, &ix.program, at)?;
    let open = View(&d).state() == la::OPEN;
    let items = fillable(rpc, &d)?;
    for group in items.chunks(5) {
        let mut ixs = Vec::new();
        for (i, sr, requester) in group {
            if open {
                ixs.push(lf::create_ata(payer.pubkey(), *requester));
            }
            ixs.push(ix.fill(*at, *sr, associated_token(requester, &dregg_mint()), *i));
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
    eprintln!(
        "{found} readings already recorded; deposit {} DREGG base units ({} readings missing x bounty {})",
        View(&d).readings_missing() * terms.bounty,
        View(&d).readings_missing(),
        terms.bounty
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
        println!("{}", serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?);
    }
    Ok(())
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
        if no.is_empty() {
            let mut s = summary(at, d);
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
                if c.rpc.account(&art)?.is_none() {
                    super::track_one(&c, &krate, &version)?;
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
