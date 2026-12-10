//! `pqtlsn-registry-sentry`: the client and keeper of the registry sentry (`sol/sentry`,
//! `docs/REGISTRY_SENTRY.md`).
//!
//! ```text
//! pqtlsn-registry-sentry init       --rpc URL --program SOL --sentry-program ID --keypair FILE
//!                                   --name HOST --spki HEX[,HEX..] --seat ADDR[,ADDR..] [--max-age-s N]
//!                                   [--source crates.io|osv] (osv: api.osv.dev's keys, for advisory flags)
//!                                   (the keypair creates the sentry ["sentry", keypair] and is its admin)
//! pqtlsn-registry-sentry set-terms  --rpc URL --sentry-program ID --keypair FILE --spki .. --seat .. [--max-age-s N]
//! pqtlsn-registry-sentry track      --rpc URL --sentry-program ID --keypair FILE [--admin ADDR] --crate C --version V
//! pqtlsn-registry-sentry request    --rpc URL --program SOL --sentry-program ID --keypair FILE [--admin ADDR]
//!                                   --crate C --version V --seat ADDR --token ADDR [--spki HEX] [--base URL]
//!                                   [--seat-fee N] [--deadline-slots N]
//!                                   (a self request, the requester its own prover, with the sentry's queries)
//! pqtlsn-registry-sentry record     --rpc URL --sentry-program ID --keypair FILE [--admin ADDR] --crate C --version V
//!                                   --request ADDR
//! pqtlsn-registry-sentry contradict --rpc URL --sentry-program ID --keypair FILE [--admin ADDR] --crate C --version V
//!                                   --a ADDR --b ADDR
//! pqtlsn-registry-sentry show       --rpc URL --sentry-program ID (--keypair FILE | --admin ADDR) --crate C --version V
//! pqtlsn-registry-sentry keep       --rpc URL --program SOL --sentry-program ID --keypair FILE [--admin ADDR]
//!                                   --list FILE --seat ADDR --seat-tcp HOST:PORT --token ADDR [--seat-token ADDR]
//!                                   [--pqtlsn PATH] [--sol-client PATH] [--rounds N] [--gap-s N] [--base URL]
//!                                   [--roots DER] [--work DIR] [--engine authenticated|asymmetric]
//!                                   [--group hybrid|pure] (default hybrid: crates.io's X25519MLKEM768)
//! ```
//!
//!
//! The lockfile attestation (`sol/lockfile`, `docs/LOCKFILE_ATTESTATION.md`):
//!
//! ```text
//! pqtlsn-registry-sentry attest      --rpc URL --lockfile-program ID --sentry-program ID --keypair FILE [--admin ADDR]
//!                                    --program SUBJECT --lockfile Cargo.lock --seat ADDR[,ADDR..] [--quorum K]
//!                                    [--bounty N] [--deadline-slots N] [--token ADDR] [--as-authority]
//! pqtlsn-registry-sentry status      --rpc URL --lockfile-program ID (--attestation ADDR | --program SUBJECT) [--wanted]
//! pqtlsn-registry-sentry verify      --rpc URL --lockfile-program ID --sentry-program ID (--sentry ADDR | --admin ADDR)
//!                                    --program SUBJECT --lockfile Cargo.lock --seat TRUSTED[,..] [--quorum K]
//!                                    [--require-authority] [--allow-others] [--allow-alarm]
//! pqtlsn-registry-sentry fill|reclaim|close --rpc URL --lockfile-program ID --keypair FILE --attestation ADDR
//! pqtlsn-registry-sentry keep-wanted (keep's options, without --list) --lockfile-program ID [--subject PROGRAM]
//!                                    (reads what OPEN attestations accepting --seat still want of it)
//! pqtlsn-registry-sentry flag        --rpc URL --lockfile-program ID --keypair FILE --attestation ADDR --index N
//!                                    --kind yanked|advisory --request ADDR   (anyone; the reading's requester is paid)
//! pqtlsn-registry-sentry watch       (keep's options, without --list) --lockfile-program ID [--subject PROGRAM]
//!                                    [--osv-sentry ADDR | --osv-admin ADDR] [--rounds N] [--poll-s N]
//!                                    [--user-agent UA] [--index-base URL] [--osv-base URL]
//!                                    (polls crates.io's index and OSV with ordinary HTTP; on a hit one
//!                                    notarized reading, then Flag; `attest` takes --flag-bounty N
//!                                    --watch-pool N --watch-slots N --osv-sentry ADDR)
//! ```
//!
//! `keep` reads `crate version` lines and, for each, creates a request, runs `pqtlsn prove` on it
//! (the session with the seat, the commitment, the seat's release, the opening), records the
//! reading, settles and closes; one JSON line per reading on standard output. It sends one HTTP
//! request to the registry per reading and waits `--gap-s` (default 5, at least 1) between
//! sessions: crates.io asks API clients for at most one request a second
//! (<https://crates.io/data-access#api>).

use pqtlsn_registry_sentry as rs;
use pqtlsn_sol_client::rpc::{Res, Rpc};
use pqtlsn_sol_client::{v1_transaction, Ix, LEGACY_MAX, SYSTEM};
use pqtlsn_sol_wire::account::request as rq;
use rs::layout::{artifact as A, sentry as S};
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

#[path = "sentry/attest.rs"]
mod attest;

struct Args(HashMap<String, String>);

impl Args {
    fn parse(v: &[String]) -> Res<Self> {
        let mut m = HashMap::new();
        let mut i = 0;
        while i < v.len() {
            let k = v[i].strip_prefix("--").ok_or_else(|| format!("{}: options are --name value", v[i]))?;
            let val = v.get(i + 1).filter(|x| !x.starts_with("--")).cloned();
            i += if val.is_some() { 2 } else { 1 };
            m.insert(k.to_string(), val.unwrap_or_default());
        }
        Ok(Self(m))
    }
    fn get(&self, k: &str) -> Res<&str> {
        self.0.get(k).map(String::as_str).ok_or(format!("missing --{k}"))
    }
    fn opt(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(String::as_str)
    }
    fn addr(&self, k: &str) -> Res<Address> {
        self.get(k)?.parse().map_err(|_| format!("--{k}: not a base58 address"))
    }
    fn num(&self, k: &str, default: u64) -> Res<u64> {
        self.0.get(k).map_or(Ok(default), |v| v.parse().map_err(|_| format!("--{k}: not a number")))
    }
    fn addrs(&self, k: &str) -> Res<Vec<Address>> {
        self.get(k)?.split(',').map(|s| s.trim().parse().map_err(|_| format!("--{k}: not a base58 address"))).collect()
    }
    fn hex32s(&self, k: &str) -> Res<Vec<[u8; 32]>> {
        self.get(k)?.split(',').map(|s| unhex32(s.trim()).ok_or(format!("--{k}: not 32 bytes of hex"))).collect()
    }
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let v: Option<Vec<u8>> = (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect();
    v?.try_into().ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn keypair(path: &str) -> Res<Keypair> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let bytes: Vec<u8> = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let secret: [u8; 32] = bytes.get(..32).and_then(|s| s.try_into().ok()).ok_or(format!("{path}: not a keypair"))?;
    Ok(Keypair::new_from_array(secret))
}

struct Ctx {
    rpc: Rpc,
    payer: Keypair,
    sentry_program: Address,
    /// The sentry `["sentry", admin]`.
    sentry: Address,
}

/// One landed transaction: label, compute units, bytes, seconds to confirmed.
type Landed = (String, u64, usize, f64);

impl Ctx {
    fn new(a: &Args) -> Res<Self> {
        let rpc = Rpc::new(a.get("rpc")?);
        let payer = keypair(a.get("keypair")?)?;
        let sentry_program = a.addr("sentry-program")?;
        let admin = if a.opt("admin").is_some() { a.addr("admin")? } else { payer.pubkey() };
        let sentry = Address::find_program_address(&[S::SEED, admin.as_ref()], &sentry_program).0;
        Ok(Self { rpc, payer, sentry_program, sentry })
    }

    fn artifact(&self, krate: &str, version: &str) -> Address {
        let key = rs::artifact_key(&pqtlsn_crypto::keccak::Keccak256, krate.as_bytes(), version.as_bytes());
        Address::find_program_address(&[A::SEED, self.sentry.as_ref(), &key], &self.sentry_program).0
    }

    /// Send `ixs` signed by the payer, legacy when it fits, else v1; print and return the cost.
    fn send(&self, label: &str, ixs: &[Instruction]) -> Res<Landed> {
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000)];
        all.extend_from_slice(ixs);
        let blockhash = self.rpc.latest_blockhash()?;
        let tx = Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &[&self.payer], blockhash);
        let mut bytes = wincode::serialize(&tx).map_err(|e| e.to_string())?;
        let mut version = "legacy";
        if bytes.len() > LEGACY_MAX {
            let tx = v1_transaction(ixs, &[&self.payer], self.rpc.latest_blockhash()?).map_err(|e| format!("{label}: {e}"))?;
            bytes = wincode::serialize(&tx).map_err(|e| e.to_string())?;
            version = "v1";
        }
        let t = Instant::now();
        let cu = self.rpc.send(&bytes, "confirmed").map_err(|e| format!("{label}: {e}"))?;
        let s = t.elapsed().as_secs_f64();
        println!("{label:<16} {cu:>8} CU {:>5} B {version:<6} {s:>7.2} s to confirmed", bytes.len());
        Ok((label.to_string(), cu, bytes.len(), s))
    }

    fn sentry_data(&self) -> Res<Vec<u8>> {
        self.sentry_data_at(&self.sentry)
    }

    /// The bytes of the sentry at `at` (of this sentry program).
    fn sentry_data_at(&self, at: &Address) -> Res<Vec<u8>> {
        let (owner, d) = self.rpc.account(at)?.ok_or(format!("no sentry at {at}"))?;
        if owner != self.sentry_program || d.get(..8) != Some(&S::MAGIC[..]) {
            return Err(format!("{at} is not a sentry of {}", self.sentry_program));
        }
        Ok(d)
    }
}

fn terms(a: &Args) -> Res<Vec<u8>> {
    let keys = a.hex32s("spki")?;
    let seats = a.addrs("seat")?;
    let mut d = (a.num("max-age-s", 3600)? as u32).to_le_bytes().to_vec();
    d.push(u8::try_from(keys.len()).map_err(|_| "--spki: too many")?);
    keys.iter().for_each(|k| d.extend(k));
    d.push(u8::try_from(seats.len()).map_err(|_| "--seat: too many")?);
    seats.iter().for_each(|s| d.extend(s.as_ref()));
    Ok(d)
}

fn init(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let name = a.get("name")?;
    let mut d = vec![0u8];
    d.extend(a.addr("program")?.as_ref());
    // An OSV sentry holds OSV's keys and seats for a lockfile attestation's advisory flags.
    d.push(match a.opt("source").unwrap_or("crates.io") {
        "crates.io" => rs::SOURCE_CRATES_IO,
        "osv" => rs::SOURCE_OSV,
        s => return Err(format!("--source {s}: crates.io or osv")),
    });
    d.push(u8::try_from(name.len()).map_err(|_| "--name: too long")?);
    d.extend(name.as_bytes());
    d.extend(terms(a)?);
    let accounts = vec![AccountMeta::new(c.payer.pubkey(), true), AccountMeta::new(c.sentry, false), AccountMeta::new_readonly(SYSTEM, false)];
    c.send("sentry_init", &[Instruction { program_id: c.sentry_program, accounts, data: d }])?;
    println!("sentry {}", c.sentry);
    Ok(())
}

fn set_terms(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let d = [vec![1u8], terms(a)?].concat();
    let accounts = vec![AccountMeta::new_readonly(c.payer.pubkey(), true), AccountMeta::new(c.sentry, false)];
    c.send("sentry_set_terms", &[Instruction { program_id: c.sentry_program, accounts, data: d }])?;
    Ok(())
}

fn track(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    track_one(&c, a.get("crate")?, a.get("version")?)
}

fn track_one(c: &Ctx, krate: &str, version: &str) -> Res<()> {
    let art = c.artifact(krate, version);
    if c.rpc.account(&art)?.is_some() {
        println!("artifact {art} (already tracked)");
        return Ok(());
    }
    let mut d = vec![2u8, krate.len() as u8];
    d.extend(krate.as_bytes());
    d.push(version.len() as u8);
    d.extend(version.as_bytes());
    let accounts = vec![
        AccountMeta::new(c.payer.pubkey(), true),
        AccountMeta::new_readonly(c.sentry, false),
        AccountMeta::new(art, false),
        AccountMeta::new_readonly(SYSTEM, false),
    ];
    c.send("sentry_track", &[Instruction { program_id: c.sentry_program, accounts, data: d }])?;
    println!("artifact {art}");
    Ok(())
}

/// Create a self request whose template and queries are the sentry's for (crate, version); its
/// address.
fn request(a: &Args, c: &Ctx) -> Res<(Address, String, Landed)> {
    request_src(a, c, &c.sentry_data()?, None).map(|(r, u, l, _)| (r, u, l))
}

/// [`request`] under the sentry whose bytes are `sd` (crates.io's, or OSV's): also the POST body
/// for OSV. The URL's base is `base`, else `--base`, else the sentry's name.
fn request_src(a: &Args, c: &Ctx, sd: &[u8], base: Option<&str>) -> Res<(Address, String, Landed, Option<Vec<u8>>)> {
    let name = &sd[S::NAME..S::NAME + usize::from(sd[S::NAME_LEN])];
    let (krate, version) = (a.get("crate")?, a.get("version")?);
    let base = base
        .map(str::to_string)
        .or_else(|| a.opt("base").map(str::to_string))
        .unwrap_or_else(|| format!("https://{}", String::from_utf8_lossy(name)));
    let source = sd[S::SOURCE];
    let (url, body) = if source == rs::SOURCE_OSV {
        let mut b = [0u8; rs::MAX_OSV_BODY];
        let n = rs::osv_body(krate.as_bytes(), version.as_bytes(), &mut b).ok_or("the crate or version is not one OSV is asked about")?;
        (format!("{base}/v1/query"), Some(b[..n].to_vec()))
    } else {
        (format!("{base}/api/v1/crates/{krate}/{version}"), None)
    };
    let template = rs::template_digest(&pqtlsn_crypto::keccak::Keccak256, source, name, krate.as_bytes(), version.as_bytes())
        .ok_or("the crate or version is not one the sentry reads")?;
    let spki = match a.opt("spki").filter(|_| source == rs::SOURCE_CRATES_IO) {
        Some(h) => unhex32(h).ok_or("--spki: 32 bytes of hex")?,
        None => sd[S::SPKIS..S::SPKIS + 32].try_into().expect("32"),
    };
    let queries: Vec<u8> = rs::queries(source).ok_or("unknown source")?[..rs::n_queries(source)].concat();
    let program = a.addr("program")?;
    let ix = Ix::new(program);
    let (slot, _) = c.rpc.clock()?;
    let me = c.payer.pubkey();
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        nonce: slot,
        prover_fee: 0,
        seat_fee: a.num("seat-fee", 300_000_000)?,
        deadline_slot: slot + a.num("deadline-slots", 3_000)?,
        claim_window: 0,
        mode: rq::MODE_SELF,
        shape: rq::SHAPE_JOINT,
        disclosure: rq::DISCLOSE_FULL,
        prover_pay: rq::PAY_ON_ANSWER,
        check: 0,
        fact_policy: [0; rq::FACT_POLICY_LEN],
        prover: [0; 32],
        spki_sha256: spki,
        server_name: name,
        template,
        template_bytes: &[],
        url: url.as_bytes(),
        query: &queries,
    };
    println!("{}", pqtlsn_sol_client::request_cost(terms.prover_fee, terms.seat_fee).ok_or("the fees overflow")?);
    let ixs = pqtlsn_sol_client::with_builder_token(&c.rpc, me, &[ix.create_request(me, me, a.addr("token")?, a.addr("seat")?, &terms)])?;
    let landed = c.send("create_request", &ixs)?;
    let req = ix.pdas.request(&me, slot);
    Ok((req, url, landed, body))
}

/// `Record`; with `seat` (the request's), the seat's reading is kept too (created the first time,
/// the keeper paying its rent), which is what a lockfile attestation counts.
fn record_ix(c: &Ctx, art: Address, req: Address, seat: Option<Address>) -> Instruction {
    let mut accounts = vec![
        AccountMeta::new_readonly(c.payer.pubkey(), true),
        AccountMeta::new_readonly(c.sentry, false),
        AccountMeta::new(art, false),
        AccountMeta::new_readonly(req, false),
    ];
    if let Some(s) = seat {
        let sr = pqtlsn_sol_client::lockfile::seat_reading(&c.sentry_program, &art, &s);
        accounts.extend([AccountMeta::new(c.payer.pubkey(), true), AccountMeta::new(sr, false), AccountMeta::new_readonly(SYSTEM, false)]);
    }
    Instruction { program_id: c.sentry_program, accounts, data: vec![3u8] }
}

fn record(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let art = c.artifact(a.get("crate")?, a.get("version")?);
    let seat = if a.opt("seat").is_some() { Some(a.addr("seat")?) } else { None };
    c.send("sentry_record", &[record_ix(&c, art, a.addr("request")?, seat)])?;
    show_artifact(&c, art)
}

fn contradict(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let art = c.artifact(a.get("crate")?, a.get("version")?);
    let accounts = vec![
        AccountMeta::new_readonly(c.payer.pubkey(), true),
        AccountMeta::new_readonly(c.sentry, false),
        AccountMeta::new(art, false),
        AccountMeta::new_readonly(a.addr("a")?, false),
        AccountMeta::new_readonly(a.addr("b")?, false),
    ];
    c.send("sentry_contradict", &[Instruction { program_id: c.sentry_program, accounts, data: vec![4u8] }])?;
    show_artifact(&c, art)
}

fn reading_json(r: &rs::Reading) -> serde_json::Value {
    serde_json::json!({
        "request": Address::new_from_array(r.request).to_string(),
        "seat": Address::new_from_array(r.seat).to_string(),
        "checksum": hex(&r.checksum),
        "created_ns": r.created,
        "date": r.date,
        "slot": r.slot,
        "yanked": r.yanked,
    })
}

fn show_artifact(c: &Ctx, art: Address) -> Res<()> {
    let (owner, d) = c.rpc.account(&art)?.ok_or(format!("no artifact at {art}"))?;
    if owner != c.sentry_program || d.get(..8) != Some(&A::MAGIC[..]) {
        return Err(format!("{art} is not an artifact"));
    }
    let h = rs::History::read(&d).ok_or("malformed artifact")?;
    let text = |at: usize, len: usize| String::from_utf8_lossy(&d[at..at + len]).into_owned();
    let alarm = match d[A::ALARM] {
        0 => "none",
        rs::ALARM_CHANGED => "CHANGED (one publication, two checksums)",
        rs::ALARM_REPUBLISHED => "REPUBLISHED (two publication times)",
        _ => "unknown",
    };
    let mut out = serde_json::json!({
        "artifact": art.to_string(),
        "crate": text(A::CRATE, usize::from(d[A::CRATE_LEN])),
        "version": text(A::VERSION, usize::from(d[A::VERSION_LEN])),
        "readings": h.count,
        "yanked": d[A::YANKED] == 1,
        "alarm": alarm,
        "alarm_count": u32::from_le_bytes(d[A::ALARM_COUNT..A::ALARM_COUNT + 4].try_into().expect("4")),
    });
    if h.count > 0 {
        out["first"] = reading_json(&h.first);
        out["latest"] = reading_json(&h.latest);
    }
    if let Some(y) = h.first_yanked {
        out["first_yanked"] = reading_json(&y);
    }
    if d[A::ALARM] != 0 {
        let r = |at| rs::Reading::from_bytes(&d[at..]).map(|r| reading_json(&r));
        out["alarm_a"] = r(A::ALARM_A).into();
        out["alarm_b"] = r(A::ALARM_B).into();
        out["alarm_slot"] = u64::from_le_bytes(d[A::ALARM_SLOT..A::ALARM_SLOT + 8].try_into().expect("8")).into();
        out["alarm_by"] = Address::new_from_array(d[A::ALARM_BY..A::ALARM_BY + 32].try_into().expect("32")).to_string().into();
    }
    println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
    Ok(())
}

fn show(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    show_artifact(&c, c.artifact(a.get("crate")?, a.get("version")?))
}

/// The binary beside this one, else on `PATH`.
fn beside(name: &str) -> PathBuf {
    std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(name))).filter(|p| p.is_file()).unwrap_or_else(|| PathBuf::from(name))
}

/// `pqtlsn-sol` transaction lines (`label CU CU bytes B version secs s ...`) in `text`.
fn landed_lines(text: &str) -> Vec<Landed> {
    text.lines()
        .filter_map(|l| {
            let t: Vec<&str> = l.split_whitespace().collect();
            if t.len() < 8 || t[2] != "CU" || t[4] != "B" || t[7] != "s" {
                return None;
            }
            Some((t[0].to_string(), t[1].parse().ok()?, t[3].parse().ok()?, t[6].parse().ok()?))
        })
        .collect()
}

fn run_logged(cmd: &mut Command, log: &std::path::Path) -> Res<(String, String)> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    let (so, se) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
    std::fs::write(log, format!("{so}\n--- stderr ---\n{se}")).map_err(|e| format!("{}: {e}", log.display()))?;
    if !out.status.success() {
        return Err(format!("{cmd:?} failed ({}); log {}", out.status, log.display()));
    }
    Ok((so, se))
}

/// One reading of (crate, version): create, prove, record, settle, close.
fn keep_one(a: &Args, c: &Ctx, krate: &str, version: &str, work: &std::path::Path) -> Res<serde_json::Value> {
    keep_one_src(a, c, krate, version, work, &c.sentry_data()?, None, &mut |_, _| Ok(serde_json::Value::Null))
}

/// What [`keep_one_src`] does with a concluded reading before it settles and closes the request:
/// given the request and its state, a JSON value for the row (a lockfile flag sent with it).
type Then<'a> = dyn FnMut(Address, &str) -> Res<serde_json::Value> + 'a;

/// [`keep_one`] under the sentry whose bytes are `sd`: a crates.io reading is recorded (with the
/// seat's reading); an OSV one is not (the sentry keeps no OSV history). `then` runs on a FULFILLED
/// or UNANSWERED request before it is settled and closed.
#[allow(clippy::too_many_arguments)]
fn keep_one_src(
    a: &Args,
    c: &Ctx,
    krate: &str,
    version: &str,
    work: &std::path::Path,
    sd: &[u8],
    base: Option<&str>,
    then: &mut Then<'_>,
) -> Res<serde_json::Value> {
    let start = Instant::now();
    let art = c.artifact(krate, version);
    let osv = sd[S::SOURCE] == rs::SOURCE_OSV;
    let mut sub = a.0.clone();
    sub.insert("crate".into(), krate.into());
    sub.insert("version".into(), version.into());
    let (req, url, created, body) = request_src(&Args(sub), c, sd, base)?;
    let dir = work.join(format!("{}{krate}-{version}-{req}", if osv { "osv-" } else { "" }));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let rpc = a.get("rpc")?;
    let sol_client = a.opt("sol-client").map_or_else(|| beside("pqtlsn-sol"), PathBuf::from);
    let pqtlsn = a.opt("pqtlsn").map_or_else(|| beside("pqtlsn"), PathBuf::from);
    let mut prove = Command::new(&pqtlsn);
    prove
        .arg("prove")
        .args(["--rpc", rpc.strip_prefix("http://").unwrap_or(rpc), "--confirmed", "--program", a.get("program")?, "--keypair", a.get("keypair")?])
        .arg("--sol-client")
        .arg(&sol_client)
        .args(["--request", &req.to_string(), "--url", &url, "--seat-tcp", a.get("seat-tcp")?, "--no-settle"])
        .args(["--engine", a.opt("engine").unwrap_or("authenticated")])
        // A named group: `auto` would first probe the server with plain `GET /` handshakes, a request
        // to the registry beyond the reading.
        .args(["--group", a.opt("group").unwrap_or("hybrid")])
        .arg("--work")
        .arg(dir.join("prove"));
    if let Some(r) = a.opt("roots") {
        prove.args(["--roots", r]);
    }
    if let Some(b) = &body {
        let f = dir.join("body.json");
        std::fs::write(&f, b).map_err(|e| format!("{}: {e}", f.display()))?;
        prove.arg("--data").arg(&f);
    }
    let t = Instant::now();
    let (so, se) = run_logged(&mut prove, &dir.join("prove.log"))?;
    let session_s = t.elapsed().as_secs_f64();
    let answer: serde_json::Value = serde_json::from_str(so.trim()).map_err(|e| format!("pqtlsn prove output: {e}"))?;
    let mut txs = vec![created];
    txs.extend(landed_lines(&se));
    let state = answer["state"].as_str().unwrap_or("?").to_string();
    let mut recorded = serde_json::Value::Null;
    if state == "FULFILLED" && !osv {
        match c.send("sentry_record", &[record_ix(c, art, req, Some(a.addr("seat")?))]) {
            Ok(l) => txs.push(l),
            Err(e) => recorded = format!("refused: {e}").into(),
        }
    }
    let then_out = if state == "FULFILLED" || state == "UNANSWERED" {
        then(req, &state).unwrap_or_else(|e| format!("refused: {e}").into())
    } else {
        serde_json::Value::Null
    };
    // Settle and close through the reference client: the seat is paid, the rent comes back.
    let tok = a.get("token")?;
    let base = |cmd: &str| {
        let mut x = Command::new(&sol_client);
        x.args([
            cmd,
            "--rpc",
            rpc,
            "--program",
            a.get("program").unwrap_or_default(),
            "--keypair",
            a.get("keypair").unwrap_or_default(),
            "--request",
        ])
        .arg(req.to_string());
        x
    };
    // The seat fee is its owner's: without --seat-token, `pqtlsn-sol settle` pays the seat owner's
    // associated token account. The keeper's own account is right only when the keeper owns the
    // seat (found on devnet: a seat run by another key refused that settle, InvalidAccountData).
    let mut settle = vec!["--prover-token", tok, "--requester-token", tok];
    if let Some(s) = a.opt("seat-token") {
        settle.extend(["--seat-token", s]);
    }
    for (cmd, extra) in [("settle", settle), ("close-buffer", vec![]), ("close-request", vec!["--token", tok])] {
        let (so, _) = run_logged(base(cmd).args(&extra), &dir.join(format!("{cmd}.log")))?;
        txs.extend(landed_lines(&so));
    }
    let art_data = c.rpc.account(&art)?.map(|(_, d)| d).unwrap_or_default();
    Ok(serde_json::json!({
        "crate": krate, "version": version, "source": if osv { "osv" } else { "crates.io" },
        "request": req.to_string(), "state": state,
        "values": answer["values"], "date_unix": answer["date_unix"],
        "recorded": if osv { serde_json::Value::Null } else if recorded.is_null() { (state == "FULFILLED").into() } else { recorded },
        "then": then_out,
        "alarm": art_data.get(A::ALARM).copied().unwrap_or(0),
        "session_s": session_s, "total_s": start.elapsed().as_secs_f64(),
        "transactions": txs.len(), "cu": txs.iter().map(|t| t.1).sum::<u64>(),
        "txs": txs.iter().map(|t| serde_json::json!([t.0, t.1, t.2])).collect::<Vec<_>>(),
    }))
}

fn keep(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let list = std::fs::read_to_string(a.get("list")?).map_err(|e| format!("--list: {e}"))?;
    let pairs: Vec<(String, String)> = list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut w = l.split_whitespace();
            Ok((w.next().ok_or("crate")?.to_string(), w.next().ok_or("version")?.to_string()))
        })
        .collect::<Res<_>>()?;
    let work = PathBuf::from(a.opt("work").unwrap_or("sentry-work"));
    let gap = Duration::from_secs(a.num("gap-s", 5)?.max(1));
    for round in 0..a.num("rounds", 1)? {
        for (krate, version) in &pairs {
            let mut row =
                keep_one(a, &c, krate, version, &work).unwrap_or_else(|e| serde_json::json!({"crate": krate, "version": version, "error": e}));
            row["round"] = round.into();
            println!("{row}");
            std::thread::sleep(gap);
        }
    }
    Ok(())
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = argv.split_first() else {
        eprintln!("usage: pqtlsn-registry-sentry init|set-terms|track|request|record|contradict|show|keep|attest|status|verify|fill|reclaim|close|keep-wanted|flag|watch --help in the source");
        std::process::exit(2);
    };
    let r = Args::parse(rest).and_then(|a| match cmd.as_str() {
        "init" => init(&a),
        "set-terms" => set_terms(&a),
        "track" => track(&a),
        "request" => Ctx::new(&a).and_then(|c| request(&a, &c)).map(|(r, url, _)| println!("request {r} {url}")),
        "record" => record(&a),
        "contradict" => contradict(&a),
        "show" => show(&a),
        "keep" => keep(&a),
        "attest" => attest::attest(&a),
        "status" => attest::status(&a),
        "verify" => attest::verify(&a),
        "fill" => attest::fill(&a),
        "reclaim" => attest::reclaim(&a),
        "close" => attest::close(&a),
        "keep-wanted" => attest::keep_wanted(&a),
        "flag" => attest::flag(&a),
        "watch" => attest::watch(&a),
        _ => Err(format!("unknown command {cmd}")),
    });
    if let Err(e) = r {
        eprintln!("pqtlsn-registry-sentry: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn transaction_lines_parse() {
        let t = "  commit              12364 CU   958 B legacy    0.41 s to confirmed\nnoise\n";
        assert_eq!(super::landed_lines(t), vec![("commit".to_string(), 12364, 958, 0.41)]);
    }
}
