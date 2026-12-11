//! `pqtlsn-sol tdx-collateral …` and `pqtlsn-sol register-attested-seat`: Intel's collateral on
//! chain, and a seat's TDX quote registered against it (`docs/DESIGN.md`, "Attested seats").
//!
//! ```text
//! pqtlsn-sol tdx-collateral fetch --out FILE (--quote F | --fmspc HEX [--ca platform|processor])
//!                                 [--tcb-set early|standard] [--now UNIX]
//! pqtlsn-sol tdx-collateral post  --rpc URL --program ID --keypair FILE
//!                                 (--collateral FILE | --quote F | --fmspc HEX [--ca platform|processor])
//!                                 [--tcb-set early|standard] [--root intel|test] [--now UNIX]
//! pqtlsn-sol tdx-collateral keep  --rpc URL --program ID --keypair FILE --fmspc HEX[:processor][,HEX..]
//!                                 [--tcb-set early|standard] [--every-s 43200] [--rounds N]
//! pqtlsn-sol register-attested-seat --rpc URL --program ID --quote F --owner KEYPAIR --endpoint HOST:PORT
//!                                 --pk HEX --link-key-hash HEX
//!                                 (--seat ADDR | --create [--expiry SLOT | --expiry-slots N])
//!                                 [--slot N] [--genesis HEX] [--root intel|test] [--collateral [--tcb-set ..]]
//! pqtlsn-sol show --rpc URL --program ID --seat ADDR
//! ```
//!
//! **Collateral is permissionless.** `post` and `keep` may be run by anyone; the poster pays only
//! transaction fees and the rent of the accounts it creates (every byte posted is Intel-signed and
//! checked on-chain, and a held item is only ever replaced by a newer one, so a poster can neither
//! forge nor roll back anything). Expected to run it: every attested seat's operator (before
//! registering, `register-attested-seat --collateral` does it), our sentry (`keep` for the FMSPCs of
//! the seats we know), and any consumer that relies on attested seats and wants fresh revocation and
//! TCB data.
//!
//! **Which TCB evaluation set.** Intel's PCS serves two sets of TCB info and QE identity, `early`
//! (its newest TCB recovery) and `standard` (the recovery of about twelve months earlier, what it
//! serves when not asked). `--tcb-set` chooses, `early` by default ([`pcs::TcbSet`] says why): the
//! program keeps whichever posted document has the higher `tcbEvaluationDataNumber`, so the chain
//! holds `early` as soon as anyone posts it. The cost is that a platform its cloud has not yet
//! patched to Intel's newest recovery is refused until it is. Every command prints the set it asked
//! for and the number it got, and `fetch` writes both into its file (`tcb_set`,
//! `tcb_evaluation_data_number`, beside `dcap-qvl`'s members).
//!
//! **How old collateral may be.** A registration is refused when the TCB info, the QE identity or
//! the PCK CRL it is checked against was issued more than 7 days before
//! (`pqtlsn_attest::MAX_COLLATERAL_AGE_S`), though Intel's own `nextUpdate` is 30 days out. Intel's
//! PCS issues all three anew for every request, so whoever posts keeps them fresh: `keep` posts
//! every 12 hours by default and refuses an interval longer than a day, which leaves six days of a
//! keeper's outage before registrations stop. Within those 7 days, a TCB downgrade or a PCK
//! revocation Intel has published but nobody has posted is not seen. A registration counts for two
//! days (`pqtlsn_attest::ATTESTATION_PERIOD_S`); then the seat registers a fresh quote, which is
//! checked against the collateral held then.
//!
//! `fetch` reads Intel's PCS (`pcs`), checks everything the program will check
//! (`pqtlsn_attest::host::hold`) and writes `dcap-qvl`'s JSON. `post` reads the held accounts first
//! and sends only items missing or older on chain (the program refuses a post that is not newer).
//! A document whose precompile transaction would exceed 4,096 bytes (Intel's TDX TCB info, 5.5 KB
//! in 2026-12) is written into a buffer and posted by about a dozen transactions that verify its
//! signature in software (`TDX_BUFFER_POST`); the precompile path is used for everything that fits.
//!
//! `register-attested-seat` sends one v1 transaction: `CreateSeat` (with `--create`, if the seat is
//! missing), the secp256r1 precompile instruction and `RegisterAttestedSeat`. The quote binds the
//! hash of a recent slot, and the program takes it only while the `SlotHashes` sysvar still holds
//! that slot (512 slots, about 3.4 minutes): the command finds the slot by the hash in the quote
//! (or takes `--slot`) and refuses a quote that is already too old. With `--create`, `--expiry SLOT`
//! is the seat key's last slot as the seat printed it (the seat's address follows from it), and
//! `--expiry-slots N` counts from the current slot instead. The signer (`--owner`) is the seat's
//! owner for a first registration; a renewal with the same measurement, platform, link key and
//! endpoint may be signed by any fee payer.
//!
//! `show --seat` prints a seat's attestation record, every field, and whether it counts now.

use crate::attest::{self, SeatArg};
use crate::pcs::{self, CaType, TcbSet};
use crate::rpc::{Res, Rpc};
use crate::v1_transaction;
use pqtlsn_attest::host::{CollateralV3, HostSha};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::collections::HashMap;
use std::time::Instant;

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
    fn has(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }
    fn addr(&self, k: &str) -> Res<Address> {
        self.get(k)?.parse().map_err(|_| format!("--{k}: not a base58 address"))
    }
    fn num(&self, k: &str, default: u64) -> Res<u64> {
        self.0.get(k).map_or(Ok(default), |v| v.parse().map_err(|_| format!("--{k}: not a number")))
    }
    fn hex<const N: usize>(&self, k: &str) -> Res<[u8; N]> {
        unhex(self.get(k)?).and_then(|v| v.try_into().ok()).ok_or(format!("--{k}: not {N} bytes of hex"))
    }
    fn read(&self, k: &str) -> Res<Vec<u8>> {
        let p = self.get(k)?;
        std::fs::read(p).map_err(|e| format!("{p}: {e}"))
    }
    /// The root the collateral's chain must end at: Intel's, or the test PKI's for a program built
    /// with `attest-test-root`.
    fn root(&self) -> Res<[u8; 64]> {
        match self.0.get("root").map_or("intel", String::as_str) {
            "intel" => Ok(pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY),
            "test" => Ok(pqtlsn_attest::TEST_ROOT_KEY),
            r => Err(format!("--root {r}: intel or test")),
        }
    }
    /// `--tcb-set early|standard`, `early` if absent ([`TcbSet`]).
    fn tcb_set(&self) -> Res<TcbSet> {
        self.0.get("tcb-set").map_or(Ok(TcbSet::default()), |v| TcbSet::parse(v))
    }
    fn now(&self) -> Res<i64> {
        Ok(self.0.get("now").map(|v| v.parse()).transpose().map_err(|_| "--now: Unix seconds")?.unwrap_or_else(pcs::unix_now))
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect()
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

/// Sign `ixs` as one v1 transaction paid by `payer` (and signed by it alone), send and wait for
/// `confirmed`; print and return `(compute units, bytes)`.
fn send(rpc: &Rpc, payer: &Keypair, label: &str, ixs: &[Instruction]) -> Res<(u64, usize)> {
    let tx = v1_transaction(ixs, &[payer], rpc.latest_blockhash()?).map_err(|e| format!("{label}: {e}"))?;
    let bytes = wincode::serialize(&tx).map_err(|e| e.to_string())?;
    let t = Instant::now();
    let cu = rpc.send(&bytes, "confirmed").map_err(|e| format!("{label}: {e}"))?;
    println!("{label:<34} {cu:>8} CU {:>5} B v1 {:>6.2} s", bytes.len(), t.elapsed().as_secs_f64());
    Ok((cu, bytes.len()))
}

/// Send one collateral item: one transaction, or a buffer's writes and then its post, sent again
/// until the buffer is gone (each post runs part of the software P-256 verification).
fn send_item(rpc: &Rpc, payer: &Keypair, it: &attest::Item) -> Res<()> {
    match &it.tx {
        attest::Tx::One(ixs) => send(rpc, payer, it.label, ixs).map(|_| ()),
        attest::Tx::Buffered { buffer, writes, post } => {
            if rpc.account(buffer)?.is_none() {
                for w in writes {
                    send(rpc, payer, &format!("{} (buffer write)", it.label), w)?;
                }
            }
            let (mut n, mut cu) = (0, 0);
            while rpc.account(buffer)?.is_some() {
                n += 1;
                if n > attest::MAX_BUFFERED_POSTS {
                    return Err(format!("{}: the buffer {buffer} is still open after {} posts", it.label, n - 1));
                }
                cu += send(rpc, payer, &format!("{} (verify {n})", it.label), post)?.0;
            }
            println!("{:<34} {cu:>8} CU in {n} transactions", it.label);
            Ok(())
        }
    }
}

/// Collateral and where its TCB info and QE identity came from: the evaluation set asked of
/// Intel's PCS, or what the file it was read from records (`None` if the file does not say).
struct Sourced {
    c: CollateralV3,
    set: Option<TcbSet>,
}

impl Sourced {
    /// `TCB evaluation set early, tcbEvaluationDataNumber 21`.
    fn describe(&self) -> Res<String> {
        let set = self.set.map_or("not recorded in the file", TcbSet::name);
        Ok(format!("TCB evaluation set {set}, tcbEvaluationDataNumber {}", pcs::tcb_eval(&self.c)?))
    }
}

/// `--collateral FILE` (dcap-qvl JSON, with the `tcb_set` [`fetch`] records), else fetched for
/// `--quote` or `--fmspc` in the set `--tcb-set` names, at `now`.
fn collateral(a: &Args, now: i64) -> Res<Sourced> {
    if a.has("collateral") {
        if a.has("tcb-set") {
            return Err("--tcb-set chooses what to fetch; --collateral FILE is already fetched".into());
        }
        let text = String::from_utf8(a.read("collateral")?).map_err(|_| "--collateral: not UTF-8")?;
        let c = CollateralV3::from_json(&text).map_err(|e| format!("--collateral: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("--collateral: {e}"))?;
        let set = v.get("tcb_set").and_then(|s| s.as_str()).map(TcbSet::parse).transpose().map_err(|e| format!("--collateral: tcb_set: {e}"))?;
        return Ok(Sourced { c, set });
    }
    let set = a.tcb_set()?;
    let c = if a.has("quote") {
        pcs::fetch_for_quote(&a.read("quote")?, set, now)?
    } else {
        let (fmspc, ca) = fmspc_ca(a.get("fmspc")?, a.0.get("ca").map(String::as_str))?;
        pcs::fetch(&fmspc, ca, set, now)?
    };
    Ok(Sourced { c, set: Some(set) })
}

/// `dcap-qvl`'s JSON of `c` (`CollateralV3::to_json`, which `from_json` reads back) with two more
/// members: the evaluation set it was fetched in and the `tcbEvaluationDataNumber` it carries.
fn collateral_file(c: &CollateralV3, set: TcbSet) -> Res<String> {
    let mut v: serde_json::Value = serde_json::from_str(&c.to_json()).map_err(|e| e.to_string())?;
    let m = v.as_object_mut().ok_or("collateral JSON")?;
    m.insert("tcb_set".into(), set.name().into());
    m.insert("tcb_evaluation_data_number".into(), pcs::tcb_eval(c)?.into());
    Ok(v.to_string())
}

/// `HEX` or `HEX:platform|processor` (or the CA from `--ca`).
fn fmspc_ca(s: &str, ca: Option<&str>) -> Res<([u8; 6], CaType)> {
    let (f, c) = s.split_once(':').map_or((s, ca), |(f, c)| (f, Some(c)));
    let fmspc = unhex(f).and_then(|v| v.try_into().ok()).ok_or(format!("{f}: an FMSPC is 6 bytes of hex"))?;
    Ok((fmspc, c.map_or(Ok(CaType::Platform), CaType::parse)?))
}

fn fetch(a: &Args) -> Res<()> {
    let now = a.now()?;
    if a.has("collateral") {
        return Err("fetch reads Intel's PCS: name the platform (--quote F or --fmspc HEX), not --collateral".into());
    }
    let s = collateral(a, now)?;
    let (c, set) = (&s.c, s.set.ok_or("a fetch has a set")?);
    let out = a.get("out")?;
    let tmp = format!("{out}.tmp");
    std::fs::write(&tmp, collateral_file(c, set)?).and_then(|()| std::fs::rename(&tmp, out)).map_err(|e| format!("{out}: {e}"))?;
    println!("{}", s.describe()?);
    println!(
        "wrote {out}: TCB info {} B, QE identity {} B, PCK CRL {} B, root CRL {} B",
        c.tcb_info.len(),
        c.qe_identity.len(),
        c.pck_crl.len(),
        c.root_ca_crl.len()
    );
    Ok(())
}

/// Post what the program lacks of `c` (see [`attest::post_plan`]); every item is checked here first
/// as the program will check it. Returns how many items were sent.
pub fn post_collateral(rpc: &Rpc, program: &Address, payer: &Keypair, c: &CollateralV3, root: &[u8; 64], now: i64) -> Res<usize> {
    let ca = pcs::pck_ca(c)?;
    pqtlsn_attest::host::hold(c, &ca, now, root).map_err(|e| format!("collateral refused before posting: {e:?}"))?;
    let held = |addr: &Address| rpc.account(addr).ok().flatten().filter(|(owner, _)| owner == program).map(|(_, d)| d);
    let (items, skipped) = attest::post_plan(program, &payer.pubkey(), c, root, now, held).map_err(|e| format!("{e:?}"))?;
    for (label, why) in &skipped {
        println!("{label:<34} skipped: {why}");
    }
    let mut failed = Vec::new();
    for it in &items {
        if let Err(e) = send_item(rpc, payer, it) {
            println!("{:<34} failed: {e}", it.label);
            failed.push(it.label);
        }
    }
    if !failed.is_empty() {
        return Err(format!("not posted: {}", failed.join(", ")));
    }
    Ok(items.len())
}

fn post(a: &Args) -> Res<()> {
    let now = a.now()?;
    let s = collateral(a, now)?;
    println!("{}", s.describe()?);
    let rpc = Rpc::new(a.get("rpc")?);
    post_collateral(&rpc, &a.addr("program")?, &keypair(a.get("keypair")?)?, &s.c, &a.root()?, now).map(|_| ())
}

/// The longest interval `keep` takes: a registration is refused against collateral issued more
/// than `pqtlsn_attest::MAX_COLLATERAL_AGE_S` (7 days) before, so a keeper posts at least daily,
/// and one that misses rounds still has six days before registrations stop.
pub const KEEP_MAX_EVERY_S: u64 = 86_400;
/// `keep`'s default interval: twice a day, so one failed round costs half a day, not a whole one.
pub const KEEP_EVERY_S: u64 = 43_200;
const _: () = assert!(KEEP_MAX_EVERY_S as i64 * 7 <= pqtlsn_attest::MAX_COLLATERAL_AGE_S);

/// `--every-s` of `keep`: [`KEEP_EVERY_S`] unless given, at most [`KEEP_MAX_EVERY_S`], not zero.
fn keep_interval(every_s: u64) -> Res<std::time::Duration> {
    if every_s == 0 || every_s > KEEP_MAX_EVERY_S {
        return Err(format!(
            "--every-s {every_s}: between 1 and {KEEP_MAX_EVERY_S} (a registration is refused against collateral issued more than {} days \
             before, so a keeper posts at least daily)",
            pqtlsn_attest::MAX_COLLATERAL_AGE_S / 86_400
        ));
    }
    Ok(std::time::Duration::from_secs(every_s))
}

fn keep(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let (program, payer) = (a.addr("program")?, keypair(a.get("keypair")?)?);
    let platforms = a.get("fmspc")?.split(',').map(|s| fmspc_ca(s.trim(), None)).collect::<Res<Vec<_>>>()?;
    let every = keep_interval(a.num("every-s", KEEP_EVERY_S)?)?;
    let set = a.tcb_set()?;
    let rounds = a.num("rounds", u64::MAX)?;
    println!("{{\"tcb_set\":\"{}\",\"every_s\":{}}}", set.name(), every.as_secs());
    for round in 0..rounds {
        for (fmspc, ca) in &platforms {
            let now = pcs::unix_now();
            let r = pcs::fetch(fmspc, *ca, set, now).and_then(|c| {
                let eval = pcs::tcb_eval(&c)?;
                post_collateral(&rpc, &program, &payer, &c, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY, now).map(|n| (n, eval))
            });
            match r {
                Ok((n, eval)) => println!(
                    "{{\"round\":{round},\"fmspc\":\"{}\",\"ca\":\"{}\",\"tcb_set\":\"{}\",\"tcb_evaluation_data_number\":{eval},\"posted\":{n}}}",
                    hex(fmspc),
                    ca.name(),
                    set.name()
                ),
                Err(e) => println!("{{\"round\":{round},\"fmspc\":\"{}\",\"ca\":\"{}\",\"error\":{}}}", hex(fmspc), ca.name(), serde_json::json!(e)),
            }
        }
        if round + 1 < rounds {
            std::thread::sleep(every);
        }
    }
    Ok(())
}

/// `pqtlsn-sol tdx-collateral …`.
pub fn tdx_collateral(v: &[String]) -> Res<()> {
    let a = Args::parse(v.get(1..).unwrap_or(&[]))?;
    match v.first().map(String::as_str) {
        Some("fetch") => fetch(&a),
        Some("post") => post(&a),
        Some("keep") => keep(&a),
        _ => Err("usage: pqtlsn-sol tdx-collateral fetch|post|keep (see sol/client/src/attest_cli.rs)".into()),
    }
}

/// The slot whose hash the full quote `quote` binds, as the `SlotHashes` sysvar data
/// `slot_hashes` holds it: `--slot` if given (it must be listed with that hash), else the listed
/// slot with that hash.
fn bound_slot(quote: &[u8], slot_hashes: &[u8], given: Option<u64>) -> Res<u64> {
    let hash = pqtlsn_attest::host::slot_hash_of(quote).map_err(|e| format!("--quote: {e:?}"))?;
    const OLD: &str = "the quote is older than 512 slots: ask the seat for a fresh one";
    match given {
        Some(slot) => match pqtlsn_sol_wire::attest::slot_hash(slot_hashes, slot) {
            Some(h) if *h == hash => Ok(slot),
            Some(_) => Err(format!("--slot {slot}: the quote binds another slot's hash")),
            None => Err(format!("--slot {slot} is not among the cluster's recent slots: {OLD}")),
        },
        None => attest::slot_of_hash(slot_hashes, &hash).ok_or_else(|| format!("no recent slot has the hash the quote binds: {OLD}")),
    }
}

/// `pqtlsn-sol register-attested-seat …`.
pub fn register_attested_seat(v: &[String]) -> Res<()> {
    let a = Args::parse(v)?;
    let rpc = Rpc::new(a.get("rpc")?);
    let program = a.addr("program")?;
    let owner = keypair(a.get("owner")?)?;
    let quote = a.read("quote")?;
    let root = a.root()?;
    let pk: [u8; 40] = a.hex("pk")?;
    let link: [u8; 32] = a.hex("link-key-hash")?;
    let endpoint = a.get("endpoint")?.as_bytes().to_vec();
    let genesis: [u8; 32] = if a.has("genesis") { a.hex("genesis")? } else { rpc.genesis_hash()? };
    if a.has("expiry") && a.has("expiry-slots") {
        return Err("--expiry is the seat key's last slot, --expiry-slots counts from now: give one".into());
    }
    // The quote must bind this seat's key on this cluster and program: refuse here, not on chain.
    let q = pqtlsn_attest::quote::Quote::parse(&quote).map_err(|e| format!("--quote: {e:?}"))?;
    let slot_hash = pqtlsn_attest::host::slot_hash_of(&quote).map_err(|e| format!("--quote: {e:?}"))?;
    let want = pqtlsn_attest::binding::report_data(&HostSha, &program.to_bytes(), &genesis, &pk, &link, &slot_hash);
    if q.report_data() != want {
        return Err("the quote's REPORTDATA is not the binding of --pk and --link-key-hash for this program and cluster".into());
    }
    if a.has("collateral") {
        let set = a.tcb_set()?;
        let c = pcs::fetch_for_quote(&quote, set, pcs::unix_now())?;
        println!("TCB evaluation set {}, tcbEvaluationDataNumber {}", set.name(), pcs::tcb_eval(&c)?);
        post_collateral(&rpc, &program, &owner, &c, &root, pcs::unix_now())?;
    }
    let seat = if a.has("seat") {
        if a.has("expiry") || a.has("expiry-slots") || a.has("create") {
            return Err("--seat names a seat that exists; --create, --expiry and --expiry-slots make one".into());
        }
        SeatArg::Existing(a.addr("seat")?)
    } else if a.has("create") {
        let expiry = if a.has("expiry") { a.num("expiry", 0)? } else { rpc.clock()?.0 + a.num("expiry-slots", 10_000_000)? };
        SeatArg::Create { genesis, pk, expiry }
    } else {
        return Err("name the seat (--seat ADDR) or create it (--create)".into());
    };
    // Last, so the slot found is as recent a reading as the transaction can carry.
    let (_, slot_hashes) =
        rpc.account(&Address::new_from_array(pqtlsn_sol_wire::attest::SLOT_HASHES))?.ok_or("the cluster has no SlotHashes sysvar")?;
    let given = if a.has("slot") { Some(a.num("slot", 0)?) } else { None };
    let slot = bound_slot(&quote, &slot_hashes, given)?;
    let newest = pqtlsn_sol_wire::attest::newest_slot_hash(&slot_hashes).map_or(slot, |(s, _)| s);
    println!("the quote binds slot {slot}, {} slots ago (the program takes it for 512)", newest.saturating_sub(slot));
    let (addr, ixs) = attest::register_seat(&program, &owner.pubkey(), &seat, &quote, &link, &endpoint, slot, &root).map_err(|e| format!("{e:?}"))?;
    send(&rpc, &owner, "RegisterAttestedSeat", &ixs)?;
    println!("seat {addr} attested; attestation account {}", attest::attestation_address(&program, &addr));
    Ok(())
}

/// `2026-12-10T21:32:12Z` of Unix seconds.
fn iso(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // Civil date of a day count (Howard Hinnant's `civil_from_days`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3_600, secs % 3_600 / 60, secs % 60)
}

/// The lines `show --seat` prints for the attestation record `d` of `seat`, read at Unix `now`;
/// `counts` is [`pqtlsn_sol_wire::attest::attested_seat`]'s verdict under the record's own root.
fn attestation_lines(seat: &Address, d: &[u8], now: i64, counts: bool) -> Res<Vec<String>> {
    use pqtlsn_attest::x509;
    use pqtlsn_sol_wire::attest::{self as wa, attestation as at};
    if d.len() != at::LEN || d[..8] != at::MAGIC {
        return Err("not an attestation account of this layout (PQSLATT3)".into());
    }
    if d[at::SEAT..at::SEAT + 32] != seat.to_bytes() {
        return Err("the attestation account names another seat".into());
    }
    let i64_at = |o: usize| i64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
    let u64_at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
    let date = |o: usize| format!("{} ({})", iso(i64_at(o)), i64_at(o));
    let root = &d[at::ROOT..at::ROOT + 32];
    let root_name = if root == wa::INTEL_ROOT {
        "Intel SGX Root CA"
    } else if root == wa::TEST_ROOT {
        "the TEST root (proves the plumbing, not a TEE)"
    } else {
        "unknown"
    };
    let status = match d[at::STATUS] {
        pqtlsn_attest::STATUS_UP_TO_DATE => "UpToDate",
        pqtlsn_attest::STATUS_SW_HARDENING_NEEDED => "SWHardeningNeeded",
        _ => "?",
    };
    let evidence = if d[at::EVIDENCE] == pqtlsn_attest::EVIDENCE_TDX_ECDSA_P256 { "TDX DCAP quote, ECDSA P-256" } else { "?" };
    let algorithm = if d[at::ALGORITHM] == pqtlsn_attest::ALG_ECDSA_P256_SHA256 { "ECDSA P-256 with SHA-256 (classical)" } else { "?" };
    let n = usize::from(d[at::N_ADVISORIES] & !at::ADVISORIES_INCOMPLETE).min(at::MAX_ADVISORIES);
    let advisories: Vec<String> =
        d[at::ADVISORIES..at::ADVISORIES + 2 * n].chunks_exact(2).map(|c| format!("INTEL-SA-{:05}", u16::from_le_bytes([c[0], c[1]]))).collect();
    let incomplete = d[at::N_ADVISORIES] & at::ADVISORIES_INCOMPLETE != 0;
    let flags = d[at::PLATFORM_FLAGS];
    let flag_names = if flags & x509::FLAGS_PRESENT == 0 {
        "not stated by the PCK certificate".to_string()
    } else {
        let on = |bit: u8, name: &str| format!("{name} {}", if flags & bit != 0 { "yes" } else { "no" });
        [on(x509::FLAG_DYNAMIC_PLATFORM, "dynamic platform"), on(x509::FLAG_CACHED_KEYS, "cached keys"), on(x509::FLAG_SMT, "SMT")].join(", ")
    };
    let pck_ca = match d[at::PCK_CA] {
        pqtlsn_attest::collateral::CA_PLATFORM => "PCK Platform CA",
        pqtlsn_attest::collateral::CA_PROCESSOR => "PCK Processor CA",
        _ => "?",
    };
    let endpoint = &d[at::ENDPOINT..at::ENDPOINT + 64];
    let endpoint = String::from_utf8_lossy(&endpoint[..endpoint.iter().position(|&b| b == 0).unwrap_or(64)]).into_owned();
    let valid_until = i64_at(at::VALID_UNTIL);
    let verdict = if counts {
        format!("counts now, for {} s more", valid_until.saturating_sub(now))
    } else if now > valid_until {
        "does NOT count: lapsed (the seat lands no release until it registers a fresh quote; the answers it gave stay attested)".to_string()
    } else {
        "does NOT count: the seat is expired or closed (the answers it gave stay attested)".to_string()
    };
    Ok(vec![
        format!("attested seat {seat}: {verdict}"),
        format!("  platform            {}", if d[at::PLATFORM] == wa::PLATFORM_TDX { "Intel TDX" } else { "?" }),
        format!("  evidence            {} ({evidence})", d[at::EVIDENCE]),
        format!("  algorithm           {} ({algorithm})", d[at::ALGORITHM]),
        format!("  root                {} ({root_name})", hex(root)),
        format!("  measurement         {} (version {})", hex(&d[at::MEASUREMENT..at::MEASUREMENT + 32]), d[at::MEASUREMENT_VERSION]),
        format!("  MROWNER             {}", hex(&d[at::MROWNER..at::MROWNER + 48])),
        format!("  Jorts key           {}", hex(&d[at::PK..at::PK + 40])),
        format!("  link key hash       {}", hex(&d[at::LINK_KEY_HASH..at::LINK_KEY_HASH + 32])),
        format!("  endpoint            {endpoint} (a hint, not attested)"),
        format!("  TCB status          {} ({status})", d[at::STATUS]),
        format!("  TCB date            {}", date(at::TCB_DATE)),
        format!("  TCB evaluation      {}", u32::from_le_bytes(d[at::TCB_EVAL..at::TCB_EVAL + 4].try_into().expect("4"))),
        format!(
            "  advisories          {}{}",
            if advisories.is_empty() { "none listed".to_string() } else { advisories.join(" ") },
            if incomplete { " (INCOMPLETE: more apply than are listed, or one is not an INTEL-SA number)" } else { "" }
        ),
        format!("  collateral issued   {} (the oldest of TCB info, QE identity, PCK CRL)", date(at::COLLATERAL_ISSUED)),
        format!("  registered          {} at slot {}", date(at::UNIX), u64_at(at::SLOT)),
        format!("  valid until         {}", date(at::VALID_UNTIL)),
        format!("  quote slot          {} (the quote was made after it)", u64_at(at::QUOTE_SLOT)),
        format!("  quote digest        {}", hex(&d[at::QUOTE_DIGEST..at::QUOTE_DIGEST + 32])),
        format!("  FMSPC               {}", hex(&d[at::FMSPC..at::FMSPC + 6])),
        format!("  PPID hash           {}", hex(&d[at::PPID_HASH..at::PPID_HASH + 32])),
        format!("  PCK CA              {} ({pck_ca})", d[at::PCK_CA]),
        format!("  SGX type            {}", d[at::SGX_TYPE]),
        format!("  platform flags      {flags:#04x} ({flag_names})"),
    ])
}

/// `pqtlsn-sol show --seat ADDR`: the seat's attestation record, every field.
pub fn show_attested_seat(rpc: &Rpc, program: &Address, seat: &Address) -> Res<()> {
    use pqtlsn_sol_wire::attest::{self as wa, attestation as at};
    let addr = attest::attestation_address(program, seat);
    let (owner, d) = rpc.account(&addr)?.ok_or(format!("seat {seat} has no attestation account ({addr})"))?;
    if owner != *program {
        return Err(format!("{addr} is not the program's"));
    }
    let (slot, now) = rpc.clock()?;
    let seat_data = rpc.account(seat)?.filter(|(o, _)| o == program).map(|(_, s)| s).unwrap_or_default();
    let root: [u8; 32] = d.get(at::ROOT..at::ROOT + 32).and_then(|r| r.try_into().ok()).ok_or("not an attestation account")?;
    let counts = wa::attested_seat(&seat.to_bytes(), &seat_data, &d, slot, now, &root).is_some();
    for l in attestation_lines(seat, &d, now, counts)? {
        println!("{l}");
    }
    println!("  attestation account {addr}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_wire::attest::{self as wa, attestation as at};

    #[test]
    fn iso_dates() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_796_938_332), "2026-12-10T21:32:12Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(pqtlsn_attest::time::iso8601(iso(1_750_086_399).as_bytes()), Ok(1_750_086_399));
    }

    #[test]
    fn keep_posts_at_least_daily() {
        assert!(keep_interval(KEEP_EVERY_S).is_ok());
        assert!(keep_interval(KEEP_MAX_EVERY_S).is_ok());
        assert!(keep_interval(KEEP_MAX_EVERY_S + 1).is_err());
        assert!(keep_interval(0).is_err());
    }

    /// `show --seat` names every field of the record, the new ones included.
    #[test]
    fn show_prints_every_field() {
        let seat = Address::new_from_array([7; 32]);
        let mut d = vec![0u8; at::LEN];
        d[..8].copy_from_slice(&at::MAGIC);
        d[at::SEAT..at::SEAT + 32].copy_from_slice(&[7; 32]);
        d[at::PLATFORM] = wa::PLATFORM_TDX;
        (d[at::EVIDENCE], d[at::ALGORITHM], d[at::STATUS], d[at::MEASUREMENT_VERSION]) = (1, 1, 1, 2);
        (d[at::PCK_CA], d[at::SGX_TYPE], d[at::PLATFORM_FLAGS]) = (1, 1, 0x84);
        d[at::ROOT..at::ROOT + 32].copy_from_slice(&wa::INTEL_ROOT);
        d[at::TCB_EVAL..at::TCB_EVAL + 4].copy_from_slice(&20u32.to_le_bytes());
        d[at::N_ADVISORIES] = 2 | at::ADVISORIES_INCOMPLETE;
        d[at::ADVISORIES..at::ADVISORIES + 4].copy_from_slice(&[0x20, 0x05, 0x2a, 0x00]);
        d[at::UNIX..at::UNIX + 8].copy_from_slice(&1_796_938_332i64.to_le_bytes());
        d[at::VALID_UNTIL..at::VALID_UNTIL + 8].copy_from_slice(&(1_796_938_332i64 + 172_800).to_le_bytes());
        d[at::QUOTE_SLOT..at::QUOTE_SLOT + 8].copy_from_slice(&4_242u64.to_le_bytes());
        d[at::COLLATERAL_ISSUED..at::COLLATERAL_ISSUED + 8].copy_from_slice(&1_796_900_000i64.to_le_bytes());
        d[at::FMSPC..at::FMSPC + 6].copy_from_slice(&[0xb0, 0xc0, 0x6f, 0, 0, 0]);
        d[at::PPID_HASH..at::PPID_HASH + 32].copy_from_slice(&[0xaa; 32]);
        d[at::MROWNER..at::MROWNER + 48].copy_from_slice(&[0xbb; 48]);
        d[at::ENDPOINT..at::ENDPOINT + 18].copy_from_slice(b"seat.example:47910");
        let text = attestation_lines(&seat, &d, 1_796_938_400, true).unwrap().join("\n");
        for want in [
            "counts now, for 172732 s more",
            "evidence            1 (TDX DCAP quote, ECDSA P-256)",
            "algorithm           1 (ECDSA P-256 with SHA-256 (classical))",
            "(version 2)",
            "(Intel SGX Root CA)",
            &format!("MROWNER             {}", "bb".repeat(48)),
            "TCB status          1 (SWHardeningNeeded)",
            "TCB evaluation      20",
            "INTEL-SA-01312 INTEL-SA-00042 (INCOMPLETE",
            "collateral issued   2026-12-10T10:53:20Z (1796900000)",
            "valid until         2026-12-12T21:32:12Z",
            "quote slot          4242",
            "FMSPC               b0c06f000000",
            &format!("PPID hash           {}", "aa".repeat(32)),
            "PCK CA              1 (PCK Platform CA)",
            "SGX type            1",
            "platform flags      0x84 (dynamic platform no, cached keys no, SMT yes)",
            "endpoint            seat.example:47910",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        let lapsed = attestation_lines(&seat, &d, 1_796_938_332 + 172_801, false).unwrap();
        assert!(lapsed[0].contains("lapsed"), "{}", lapsed[0]);
        assert!(attestation_lines(&Address::new_from_array([8; 32]), &d, 0, false).is_err());
    }

    #[test]
    fn the_bound_slot_is_found_or_the_quote_is_too_old() {
        use pqtlsn_attest::test_pki;
        let mut rd = [0u8; 64];
        rd[32..].copy_from_slice(&[8; 32]);
        let (quote, _) = test_pki::make(&test_pki::Spec { report_data: rd, ..test_pki::Spec::default() });
        let mut sh = 3u64.to_le_bytes().to_vec();
        for (slot, h) in [(90u64, 9u8), (88, 8), (85, 5)] {
            sh.extend(slot.to_le_bytes());
            sh.extend([h; 32]);
        }
        assert_eq!(bound_slot(&quote, &sh, None), Ok(88));
        assert_eq!(bound_slot(&quote, &sh, Some(88)), Ok(88));
        assert!(bound_slot(&quote, &sh, Some(90)).unwrap_err().contains("another slot's hash"));
        assert!(bound_slot(&quote, &sh, Some(70)).unwrap_err().contains("older than 512 slots"));
        let gone = &sh[..8 + 40];
        let mut gone = gone.to_vec();
        gone[..8].copy_from_slice(&1u64.to_le_bytes());
        assert!(bound_slot(&quote, &gone, None).unwrap_err().contains("the quote is older than 512 slots: ask the seat for a fresh one"));
    }
}
