//! `pqtlsn seat-attestation verify --platform snp|nitro`: a reader's check of a seat attested off
//! the chain (AMD SEV-SNP, AWS Nitro Enclaves; `pqtlsn_sol_wire::attest_doc`).
//!
//! The chain holds only the owner's record: the platform, the document's SHA-256, where it is, the
//! seat key and link key it binds. This command reads the seat and the record through agreeing
//! RPC endpoints, fetches the document from the record's URI (or takes `--doc`), compares its
//! SHA-256 with the record's, and checks it with `pqtlsn-tee-offchain`: the vendor's chain and
//! signature, the binding to the seat's current key, its genesis, the program and the record's
//! link key, the measurement against the pins given, and (SNP) the TCB floor. It prints JSON.
//!
//! The fetch is a convenience, not a trust input: the document is the one the record names or it
//! is refused. It goes over pqtlsn's own TLS client, which offers only the post-quantum groups
//! (`X25519MLKEM768`, `MLKEM1024`); for a host that offers neither, fetch the document another way
//! and pass `--doc`.

use pqtlsn_mpc::chain::ChainView;
use pqtlsn_sol_wire::attest_doc::{self as wd, PLATFORM_NITRO, PLATFORM_SNP};
use pqtlsn_tee_offchain::seat::{self, Details, Pins, Policy};
use pqtlsn_tee_offchain::{TcbVersion, VerifyTime};
use std::path::PathBuf;

/// The off-chain platforms' flags, beside the chain flags `seat-attestation verify` shares with
/// TDX (endpoints, program, genesis, seat).
#[derive(clap::Args, Clone, Debug, Default)]
pub struct OffchainArgs {
    /// The document's bytes from this file instead of the record's URI.
    #[arg(long = "doc")]
    pub doc: Option<PathBuf>,
    /// A measurement accepted (repeatable): 32 bytes hex, the folded measurement (SNP
    /// SHA-256(MEASUREMENT); Nitro SHA-256(PCR0 ‖ PCR1 ‖ PCR2)), or for SNP 48 bytes hex, the raw
    /// launch measurement.
    #[arg(long = "measurement")]
    pub measurement: Vec<String>,
    /// Nitro: a PCR value accepted, `INDEX:HEX` (48 bytes; repeatable). For every index named, the
    /// document's PCR must be one listed.
    #[arg(long = "pcr")]
    pub pcr: Vec<String>,
    /// SNP: the lowest platform TCB accepted, as the VCEK certifies it,
    /// `bootloader:tee:snp:microcode[:fmc]` (decimal). Required for SNP: take it from AMD's
    /// security bulletin for the product.
    #[arg(long = "snp-min-tcb")]
    pub snp_min_tcb: Option<String>,
    /// SNP: an AMD CRL (DER) to check the ASK against (repeatable); AMD serves the ARK's at
    /// https://kdsintf.amd.com/vcek/v1/<Milan|Genoa|Turin>/crl. Without one, revocation is not
    /// checked, and the output says so.
    #[arg(long = "amd-crl")]
    pub amd_crl: Vec<PathBuf>,
    /// Nitro: the largest document age accepted, seconds (0: no age limit; the certificate chain,
    /// whose leaf AWS issues for a few hours, is still checked at the document's time and now).
    #[arg(long = "nitro-max-age-s", default_value_t = 3600)]
    pub nitro_max_age_s: u64,
}

fn hex32(what: &str, s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s.trim()).map_err(|e| format!("{what}: {e}"))
}

/// The pins and policy the flags give, at `now` (Unix seconds; default the clock's).
fn policy_of(a: &OffchainArgs, platform: u8, now: Option<i64>) -> Result<(Pins, Policy), String> {
    let mut pins = Pins::default();
    for m in &a.measurement {
        let b = hex32("--measurement", m)?;
        match b.len() {
            32 => pins.measurements.push(b.try_into().expect("32 bytes")),
            48 if platform == PLATFORM_SNP => pins.snp_launch.push(b.try_into().expect("48 bytes")),
            n => return Err(format!("--measurement: {n} bytes; 32 (folded) or, for SNP, 48 (launch measurement)")),
        }
    }
    for p in &a.pcr {
        let (i, v) = p.split_once(':').ok_or("--pcr is INDEX:HEX")?;
        let i: u8 = i.trim().parse().map_err(|_| "--pcr index is 0..=31")?;
        let v: [u8; 48] = hex32("--pcr", v)?.try_into().map_err(|_| "--pcr value is 48 bytes (SHA-384)")?;
        pins.pcrs.push((i, v));
    }
    let snp_min_tcb = a
        .snp_min_tcb
        .as_deref()
        .map(|t| {
            let v: Vec<u8> = t.split(':').map(|x| x.trim().parse::<u8>()).collect::<Result<_, _>>().map_err(|_| "--snp-min-tcb: numbers 0..=255")?;
            match v[..] {
                [bootloader, tee, snp, microcode] => Ok(TcbVersion { fmc: 0, bootloader, tee, snp, microcode }),
                [bootloader, tee, snp, microcode, fmc] => Ok(TcbVersion { fmc, bootloader, tee, snp, microcode }),
                _ => Err("--snp-min-tcb is bootloader:tee:snp:microcode[:fmc]"),
            }
        })
        .transpose()?;
    let amd_crls = a.amd_crl.iter().map(|f| std::fs::read(f).map_err(|e| format!("{}: {e}", f.display()))).collect::<Result<_, _>>()?;
    let now = match now {
        Some(t) => t,
        None => VerifyTime::now()?.now_unix,
    };
    let time = VerifyTime { now_unix: now, nitro_max_age_secs: (a.nitro_max_age_s > 0).then_some(a.nitro_max_age_s) };
    Ok((pins, Policy { time, snp_min_tcb, amd_crls }))
}

/// `seat-attestation verify --platform snp|nitro --rpc E[,E…] --program P --seat S [--genesis G]
/// [--now T]` with [`OffchainArgs`]: read at `finalized`, check, print the JSON.
pub fn run(
    platform: &str,
    rpc: Option<&str>,
    program: &str,
    genesis: Option<&str>,
    seat: Option<&str>,
    now: Option<i64>,
    a: &OffchainArgs,
) -> Result<(), String> {
    let platform = match platform {
        "snp" => PLATFORM_SNP,
        "nitro" => PLATFORM_NITRO,
        p => return Err(format!("--platform {p}: tdx, snp or nitro")),
    };
    let rpc = rpc.ok_or("--platform snp|nitro reads the seat's record: --rpc")?;
    let seat = seat.ok_or("--platform snp|nitro: --seat (base58)")?;
    let view = super::chain_view(rpc, program, genesis, pqtlsn_mpc::chain::Commitment::Finalized)?;
    let out = verify(&view, platform, seat, now, a)?;
    println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
    Ok(())
}

/// Check the off-chain attestation of `seat` (base58) on `view`'s cluster at `now` (default the
/// clock): `platform` is the one the caller expects (`--platform`), and the record must say the
/// same. The JSON printed on success, or why it was refused.
pub fn verify(view: &dyn ChainView, platform: u8, seat_b58: &str, now: Option<i64>, a: &OffchainArgs) -> Result<serde_json::Value, String> {
    let program = view.cluster().program_id;
    let seat_addr: [u8; 32] = pqtlsn_mpc::chain::base58_decode(seat_b58).and_then(|v| v.try_into().ok()).ok_or("--seat: a base58 address")?;
    let record_addr = pqtlsn_mpc::soltx::find_program_address(&[wd::DOC_SEED, &seat_addr], &program).ok_or("no program address for the record")?.0;
    let seat_data = view.account(&seat_addr).map_err(|e| format!("seat: {e}"))?.ok_or("no seat account at that address (owned by the program)")?;
    let record =
        view.account(&record_addr).map_err(|e| format!("record: {e}"))?.ok_or("the seat has no attestation-document record (POST_ATTEST_DOC)")?;
    let slot = view.slot().map_err(|e| format!("slot: {e}"))?;
    let claim = wd::claimed_document(&seat_addr, &seat_data, &record, slot)
        .ok_or("the record does not name this live seat's current key (rotated, expired, closed, or another seat's)")?;
    if claim.platform != platform {
        return Err(format!("the record is for platform {} (2 = SNP, 3 = Nitro), not {platform}", claim.platform));
    }
    let uri = String::from_utf8(claim.uri.to_vec()).map_err(|_| "the record's URI is not UTF-8")?;
    let doc = match &a.doc {
        Some(f) => std::fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?,
        None => fetch(&uri)?,
    };
    let (pins, policy) = policy_of(a, platform, now)?;
    let v = seat::verify_seat(&program, &seat_addr, &seat_data, &record, slot, &doc, &pins, &policy, None).map_err(|e| format!("refused: {e}"))?;
    let mut out = serde_json::json!({
        "verdict": "attested",
        "platform": if platform == PLATFORM_SNP { "snp" } else { "nitro" },
        "seat": seat_b58,
        "record": pqtlsn_mpc::chain::base58(&record_addr),
        "record_slot": claim.slot,
        "uri": uri,
        "doc_sha256": hex::encode(pqtlsn_crypto::sha2::sha256(&doc)),
        "measurement": hex::encode(v.measurement),
        "report_data": hex::encode(v.report_data),
        "link_key_hash": hex::encode(claim.link_key_hash),
        "jorts_pk": hex::encode(claim.pk),
        "tcb": format!("{:?}", v.tcb),
        "checked_at_unix": policy.time.now_unix,
        // What the document says about time (review S3). `record_slot` is when the owner last
        // wrote the record, which it may do again for the same document.
        "freshness": if platform == PLATFORM_SNP {
            "none: an SNP report binds no time, nonce or slot hash, so it shows that a measured platform signed this binding once, not that the seat holds its key now; record_slot is when the owner last wrote the record, not when the report was made"
        } else {
            "the document's timestamp, within --nitro-max-age-s of checked_at_unix (unchecked if 0)"
        },
        "on_chain": false,
        "trust": if platform == PLATFORM_SNP {
            "AMD (VCEK chain to the pinned ARK) and whatever the launch measurement names: under measured direct boot the seat image, on a cloud that boots its own firmware only that firmware"
        } else {
            "AWS alone (the Nitro hypervisor; chain to AWS Nitro Enclaves Root G1)"
        },
    });
    match &v.details {
        Details::Snp(s) => {
            out["snp"] = serde_json::json!({
                "product": s.product.name(),
                "launch_measurement": hex::encode(s.report.measurement),
                "vmpl": s.report.vmpl,
                "guest_svn": s.report.guest_svn,
                "policy": format!("{:#x}", s.report.policy),
                "reported_tcb": format!("{:?}", s.report.reported_tcb),
                "chip_id": hex::encode(s.report.chip_id),
                "amd_crl_checked": v.amd_crl_checked,
            });
        }
        Details::Nitro(n) => {
            out["nitro"] = serde_json::json!({
                "module_id": n.module_id,
                "timestamp_ms": n.timestamp_ms,
                "pcr0": hex::encode(n.pcr0),
                "pcr1": hex::encode(n.pcr1),
                "pcr2": hex::encode(n.pcr2),
            });
        }
    }
    Ok(out)
}

/// `GET uri` over pqtlsn's TLS client: the body of a 200.
fn fetch(uri: &str) -> Result<Vec<u8>, String> {
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
    let url = super::parse_https_url(uri).map_err(|e| format!("the record's URI {uri:?}: {e}; fetch it yourself and pass --doc"))?;
    let request = pqtlsn_tls::http::build_get_request(&url.host_header(), &url.path, &[]).map_err(|e| e.to_string())?;
    let mut last = String::new();
    for group in [NamedGroup::X25519MlKem768, NamedGroup::MlKem1024] {
        let mut engine = pqtlsn_mpc::clear::ClearEngine::new(
            group,
            CipherSuite::ChaCha20Poly1305Sha256,
            pqtlsn_tls::flight::FlightPolicy::web(&url.host, super::now_unix()),
        );
        let mut stream = super::connect(&url)?;
        match super::mpc_notarize(&mut engine, &mut stream, &url.host, &request, &[], super::Timing::default()) {
            Ok(n) => return http_body(&n.response_plaintext).map_err(|e| format!("{uri}: {e}")),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("{uri}: {last}; fetch it yourself and pass --doc"))
}

/// The body of an HTTP/1.1 200 response (`Content-Length` or chunked).
fn http_body(resp: &[u8]) -> Result<Vec<u8>, String> {
    let split = resp.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no end of headers")?;
    let head = std::str::from_utf8(&resp[..split]).map_err(|_| "headers are not text")?;
    let mut body = &resp[split + 4..];
    let status = head.lines().next().unwrap_or("");
    if !status.starts_with("HTTP/1.1 200") && !status.starts_with("HTTP/1.0 200") {
        return Err(format!("status {status:?}"));
    }
    let header = |name: &str| {
        head.lines().skip(1).find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()))
    };
    if header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        let mut out = Vec::new();
        loop {
            let eol = body.windows(2).position(|w| w == b"\r\n").ok_or("bad chunk")?;
            let size = std::str::from_utf8(&body[..eol]).map_err(|_| "bad chunk")?;
            let n = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "bad chunk size")?;
            body = &body[eol + 2..];
            if n == 0 {
                return Ok(out);
            }
            out.extend_from_slice(body.get(..n).ok_or("truncated chunk")?);
            body = body.get(n + 2..).ok_or("truncated chunk")?;
        }
    }
    if let Some(n) = header("content-length") {
        let n: usize = n.parse().map_err(|_| "bad Content-Length")?;
        return body.get(..n).map(<[u8]>::to_vec).ok_or_else(|| "body shorter than its Content-Length".into());
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_mpc::chain::{Cluster, FakeChain};
    use pqtlsn_sol_wire::account::seat as st;
    use pqtlsn_sol_wire::attest_doc::record as rc;

    const NITRO: &[u8] = include_bytes!("../../pqtlsn-tee-offchain/tests/data/nitro_att.bin");
    const AZURE_HCL: &[u8] = include_bytes!("../../pqtlsn-tee-offchain/tests/data/azure_hcl_report_snp.bin");
    const AZURE_VCEK: &[u8] = include_bytes!("../../pqtlsn-tee-offchain/tests/data/azure_snp_vcek_kds.der");
    const PROGRAM: [u8; 32] = [0x50; 32];
    const SEAT: [u8; 32] = [0x5e; 32];
    const PK: [u8; 40] = [0x4b; 40];
    /// 2026-12-10, inside the KDS VCEK's validity.
    const SNP_NOW: Option<i64> = Some(1_796_860_800);

    /// A chain holding a live seat and its record naming `doc` (its digest xor `flip`).
    fn chain(platform: u8, doc: &[u8], flip: u8) -> (FakeChain, tempfile_path::Doc) {
        let c = FakeChain { cluster: Cluster { program_id: PROGRAM, genesis: [0x47; 32] }, ..FakeChain::default() };
        let mut s = vec![0u8; st::LEN];
        s[..8].copy_from_slice(&st::MAGIC);
        s[st::GENESIS..st::GENESIS + 32].copy_from_slice(&[0x47; 32]);
        s[st::PK_SEED..st::PK_SEED + 40].copy_from_slice(&PK);
        s[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        s[st::LINK_KEY..st::LINK_KEY + 32].copy_from_slice(&[0x1c; 32]);
        let mut r = vec![0u8; rc::LEN];
        r[..8].copy_from_slice(&rc::MAGIC);
        r[rc::SEAT..rc::SEAT + 32].copy_from_slice(&SEAT);
        r[rc::PLATFORM] = platform;
        r[rc::PK..rc::PK + 40].copy_from_slice(&PK);
        r[rc::LINK_KEY_HASH..rc::LINK_KEY_HASH + 32].copy_from_slice(&[0x1c; 32]);
        let mut d = pqtlsn_crypto::sha2::sha256(doc);
        d[0] ^= flip;
        r[rc::DOC_DIGEST..rc::DOC_DIGEST + 32].copy_from_slice(&d);
        let uri = b"https://seat.example/doc";
        r[rc::URI_LEN] = uri.len() as u8;
        r[rc::URI..rc::URI + uri.len()].copy_from_slice(uri);
        let record = pqtlsn_mpc::soltx::find_program_address(&[wd::DOC_SEED, &SEAT], &PROGRAM).unwrap().0;
        c.accounts.lock().unwrap().insert(SEAT, s);
        c.accounts.lock().unwrap().insert(record, r);
        (c, tempfile_path::Doc::new(doc))
    }

    /// A document written to a fresh file under the system temp dir, removed on drop.
    mod tempfile_path {
        pub struct Doc(pub std::path::PathBuf);
        impl Doc {
            pub fn new(b: &[u8]) -> Self {
                use std::sync::atomic::{AtomicU32, Ordering};
                static N: AtomicU32 = AtomicU32::new(0);
                let p = std::env::temp_dir().join(format!("pqtlsn-offchain-doc-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
                std::fs::write(&p, b).unwrap();
                Self(p)
            }
        }
        impl Drop for Doc {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
    }

    fn azure_doc() -> Vec<u8> {
        [&AZURE_HCL[32..32 + 1184], AZURE_VCEK].concat()
    }

    #[test]
    fn real_snp_document_is_refused_at_the_binding_and_a_wrong_digest_before_it() {
        let doc = azure_doc();
        let launch = hex::encode(&doc[0x90..0xc0]);
        let args = |f: &tempfile_path::Doc| OffchainArgs {
            doc: Some(f.0.clone()),
            measurement: vec![launch.clone()],
            snp_min_tcb: Some("3:0:8:115".into()),
            ..OffchainArgs::default()
        };
        let seat = pqtlsn_mpc::chain::base58(&SEAT);
        let (c, f) = chain(PLATFORM_SNP, &doc, 0);
        let e = verify(&c, PLATFORM_SNP, &seat, SNP_NOW, &args(&f)).unwrap_err();
        assert!(e.contains("does not bind this seat"), "{e}");
        let e = verify(&c, PLATFORM_NITRO, &seat, SNP_NOW, &args(&f)).unwrap_err();
        assert!(e.contains("is for platform 2"), "{e}");
        let (c, f) = chain(PLATFORM_SNP, &doc, 1);
        let e = verify(&c, PLATFORM_SNP, &seat, SNP_NOW, &args(&f)).unwrap_err();
        assert!(e.contains("SHA-256"), "{e}");
    }

    #[test]
    fn real_nitro_document_is_refused_as_debug_and_a_wrong_digest_before_it() {
        let seat = pqtlsn_mpc::chain::base58(&SEAT);
        let rep = pqtlsn_tee_offchain::nitro::verify_nitro_core(NITRO).unwrap();
        let nitro_now = Some((rep.timestamp_ms / 1000) as i64 + 10);
        let args = |f: &tempfile_path::Doc| OffchainArgs {
            doc: Some(f.0.clone()),
            pcr: vec![format!("0:{}", hex::encode(rep.pcr0))],
            nitro_max_age_s: 3600,
            ..OffchainArgs::default()
        };
        let (c, f) = chain(PLATFORM_NITRO, NITRO, 0);
        let e = verify(&c, PLATFORM_NITRO, &seat, nitro_now, &args(&f)).unwrap_err();
        assert!(e.contains("debug mode"), "{e}");
        let (c, f) = chain(PLATFORM_NITRO, NITRO, 1);
        let e = verify(&c, PLATFORM_NITRO, &seat, nitro_now, &args(&f)).unwrap_err();
        assert!(e.contains("SHA-256"), "{e}");
        let none = OffchainArgs { pcr: Vec::new(), ..args(&f) };
        let (c, f2) = chain(PLATFORM_NITRO, NITRO, 0);
        let e = verify(&c, PLATFORM_NITRO, &seat, nitro_now, &OffchainArgs { doc: Some(f2.0.clone()), ..none }).unwrap_err();
        assert!(e.contains("no measurement pinned"), "{e}");
    }

    #[test]
    fn http_bodies() {
        assert_eq!(http_body(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef").unwrap(), b"abc");
        assert_eq!(http_body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap(), b"abcde");
        assert!(http_body(b"HTTP/1.1 404 Not Found\r\n\r\n").is_err());
    }
}
