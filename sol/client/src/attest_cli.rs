//! `pqtlsn-sol tdx-collateral …` and `pqtlsn-sol register-attested-seat`: Intel's collateral on
//! chain, and a seat's TDX quote registered against it (`docs/DESIGN.md`, "Attested seats").
//!
//! ```text
//! pqtlsn-sol tdx-collateral fetch --out FILE (--quote F | --fmspc HEX [--ca platform|processor]) [--now UNIX]
//! pqtlsn-sol tdx-collateral post  --rpc URL --program ID --keypair FILE
//!                                 (--collateral FILE | --quote F | --fmspc HEX [--ca platform|processor])
//!                                 [--root intel|test] [--now UNIX]
//! pqtlsn-sol tdx-collateral keep  --rpc URL --program ID --keypair FILE --fmspc HEX[:processor][,HEX..]
//!                                 [--every-s 86400] [--rounds N]
//! pqtlsn-sol register-attested-seat --rpc URL --program ID --quote F --owner KEYPAIR --endpoint HOST:PORT
//!                                 --pk HEX --link-key-hash HEX (--seat ADDR | --create [--expiry-slots N])
//!                                 [--genesis HEX] [--root intel|test] [--collateral]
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
//! **What stale collateral means.** Registration is refused once any item it uses is past its
//! nextUpdate (Intel sets it about 30 days after issue). Within that window, a TCB downgrade or a
//! PCK revocation Intel has published but nobody has posted is not seen: a quote registers against
//! the older, kinder collateral. And an existing attestation is never re-evaluated when newer
//! collateral lands: a consumer that cares requires a recent `ATTESTED_UNIX` (the attestation
//! account's registration time) and/or asks the seat to re-register.
//!
//! `fetch` reads Intel's PCS (`pcs`), checks everything the program will check
//! (`pqtlsn_attest::host::hold`) and writes `dcap-qvl`'s JSON. `post` reads the held accounts first
//! and sends only items missing or older on chain (the program refuses a post that is not newer).
//! A document whose precompile transaction would exceed 4,096 bytes (Intel's TDX TCB info, 5.5 KB
//! in 2026-12) is written into a buffer and posted by about a dozen transactions that verify its
//! signature in software (`TDX_BUFFER_POST`); the precompile path is used for everything that fits.
//!
//! `register-attested-seat` sends one v1 transaction: `CreateSeat` (with `--create`, if the seat is
//! missing), the secp256r1 precompile instruction and `RegisterAttestedSeat`.

use crate::attest::{self, SeatArg};
use crate::pcs::{self, CaType};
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

/// `--collateral FILE` (dcap-qvl JSON), else fetched for `--quote` or `--fmspc`, at `now`.
fn collateral(a: &Args, now: i64) -> Res<CollateralV3> {
    if a.has("collateral") {
        let text = String::from_utf8(a.read("collateral")?).map_err(|_| "--collateral: not UTF-8")?;
        return CollateralV3::from_json(&text).map_err(|e| format!("--collateral: {e:?}"));
    }
    if a.has("quote") {
        return pcs::fetch_for_quote(&a.read("quote")?, now);
    }
    let (fmspc, ca) = fmspc_ca(a.get("fmspc")?, a.0.get("ca").map(String::as_str))?;
    pcs::fetch(&fmspc, ca, now)
}

/// `HEX` or `HEX:platform|processor` (or the CA from `--ca`).
fn fmspc_ca(s: &str, ca: Option<&str>) -> Res<([u8; 6], CaType)> {
    let (f, c) = s.split_once(':').map_or((s, ca), |(f, c)| (f, Some(c)));
    let fmspc = unhex(f).and_then(|v| v.try_into().ok()).ok_or(format!("{f}: an FMSPC is 6 bytes of hex"))?;
    Ok((fmspc, c.map_or(Ok(CaType::Platform), CaType::parse)?))
}

fn fetch(a: &Args) -> Res<()> {
    let now = a.now()?;
    let c = collateral(a, now)?;
    let out = a.get("out")?;
    let tmp = format!("{out}.tmp");
    std::fs::write(&tmp, c.to_json()).and_then(|()| std::fs::rename(&tmp, out)).map_err(|e| format!("{out}: {e}"))?;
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
    let (items, skipped) = attest::post_plan(program, &payer.pubkey(), c, root, held).map_err(|e| format!("{e:?}"))?;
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
    let c = collateral(a, now)?;
    let rpc = Rpc::new(a.get("rpc")?);
    post_collateral(&rpc, &a.addr("program")?, &keypair(a.get("keypair")?)?, &c, &a.root()?, now).map(|_| ())
}

fn keep(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let (program, payer) = (a.addr("program")?, keypair(a.get("keypair")?)?);
    let platforms = a.get("fmspc")?.split(',').map(|s| fmspc_ca(s.trim(), None)).collect::<Res<Vec<_>>>()?;
    let every = std::time::Duration::from_secs(a.num("every-s", 86_400)?);
    let rounds = a.num("rounds", u64::MAX)?;
    for round in 0..rounds {
        for (fmspc, ca) in &platforms {
            let now = pcs::unix_now();
            let r = pcs::fetch(fmspc, *ca, now).and_then(|c| post_collateral(&rpc, &program, &payer, &c, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY, now));
            match r {
                Ok(n) => println!("{{\"round\":{round},\"fmspc\":\"{}\",\"ca\":\"{}\",\"posted\":{n}}}", hex(fmspc), ca.name()),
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
    // The quote must bind this seat's key on this cluster and program: refuse here, not on chain.
    let q = pqtlsn_attest::quote::Quote::parse(&quote).map_err(|e| format!("--quote: {e:?}"))?;
    let want = pqtlsn_attest::binding::report_data(&HostSha, &program.to_bytes(), &genesis, &pk, &link);
    if q.report_data() != want {
        return Err("the quote's REPORTDATA is not the binding of --pk and --link-key-hash for this program and cluster".into());
    }
    if a.has("collateral") {
        let c = pcs::fetch_for_quote(&quote, pcs::unix_now())?;
        post_collateral(&rpc, &program, &owner, &c, &root, pcs::unix_now())?;
    }
    let seat = if a.has("seat") {
        SeatArg::Existing(a.addr("seat")?)
    } else if a.has("create") {
        let (slot, _) = rpc.clock()?;
        SeatArg::Create { genesis, pk, expiry: slot + a.num("expiry-slots", 10_000_000)? }
    } else {
        return Err("name the seat (--seat ADDR) or create it (--create)".into());
    };
    let (addr, ixs) = attest::register_seat(&program, &owner.pubkey(), &seat, &quote, &link, &endpoint, &root).map_err(|e| format!("{e:?}"))?;
    send(&rpc, &owner, "RegisterAttestedSeat", &ixs)?;
    println!("seat {addr} attested; attestation account {}", attest::attestation_address(&program, &addr));
    Ok(())
}
