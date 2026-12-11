//! The seat inside an Intel TDX trust domain: `"identity": { "ephemeral": true }` in the daemon's
//! configuration (`seat/image/rootfs/etc/pqtlsn-seat.json`). At start, inside the TD:
//!
//! 1. it draws two 32-byte seeds from `getrandom` (RDRAND/RDSEED-backed in a TD, with
//!    `random.trust_cpu=on`): the ML-DSA-87 link key and the Jorts key. Nothing is sealed or written
//!    but the Jorts leaf journal, which must be on a tmpfs (guest memory) and lives for this boot
//!    only. A reboot is a new key and a new seat account; the old key is gone with the memory that
//!    held it, so a host has no journal to roll back under a key that still exists;
//! 2. it reads the chain itself, over TLS from inside, from several RPC endpoints on distinct hosts
//!    whose answers must agree, with the certificate roots pinned in the measured image
//!    (`chain.rpc_roots`), and checks that they serve the cluster whose genesis the image pins;
//! 3. it asks the platform for a quote over `pqtlsn_attest::binding::report_data` of the program,
//!    the genesis, its Jorts key and the Keccak-256 of its link key ([`QuoteDevice`]);
//! 4. it registers itself in ONE v1 transaction, `CreateSeat` + the secp256r1 precompile
//!    instruction + `RegisterAttestedSeat`, signed by the owner key and a fee payer the host gives
//!    it ([`HostInput`]), and prints the quote, the measurement, the seat and the signature;
//! 5. it serves, posting its releases itself ([`ChainReleaser`]), and stops for good when its key
//!    has only the leaf Jorts keeps for a rotation: a TD seat never rotates.
//!
//! # What the host holds, and what it can do with it
//!
//! The host is the operator. It hands the TD the seat's **owner** keypair and a **fee payer**, the
//! only runtime inputs; everything else is in the measured image. With the owner key the host can:
//! close the seat or end its key (`CloseSeat`, `ExpireSeat`); receive its seat fees (they are paid
//! to the owner's token account at `Settle`); re-register its attestation with another endpoint
//! hint. It can **not** sign a release, read or replace the seat's keys, or register a quote for
//! another key: the Jorts and ML-DSA keys never leave the TD's memory, and only a quote that binds
//! the seat's current Jorts key registers. Beyond the keys the host controls the network, the
//! clock and the schedule: it can stop the seat from serving or from registering (liveness), and it
//! decides what the seat sees of the chain only if every pinned RPC provider it reaches colludes
//! with it (Solana has no light client; DESIGN.md §11).
//!
//! # Time
//!
//! The TD's clock is the host's (kvmclock and the RTC). The seat uses wall time for two security
//! decisions: the validity of the RPC endpoints' certificates and the validity of the notarized
//! server's certificate. Both are bounded by chain time ([`ClockGuard`]): the Clock sysvar read
//! through the agreeing endpoints, every [`CLOCK_EVERY`]; while the local clock is more than
//! [`MAX_SKEW_S`] from it, or no reading is fresh, the seat refuses every session. (A host that
//! shifts the clock so far that the endpoints' certificates no longer verify cuts the seat off from
//! the chain, which is liveness only.) Nothing here checks Intel collateral: the program does, at
//! its own `Clock`.

use pqtlsn_attest::host::HostSha;
use pqtlsn_attest::quote::Quote;
use pqtlsn_mpc::chain::{base58, ChainView, Commitment, RpcChain};
use pqtlsn_mpc::identity::{jorts_key_from_seed, JortsSeat, SeatIdentity};
use pqtlsn_mpc::soltx::{self, AccountMeta, Instruction, Keypair};
use pqtlsn_sol_wire::account::{seat as st, KEY_SEED, SEAT_SEED};
use pqtlsn_sol_wire::attest as wa;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How far the local clock may be from chain time before the seat refuses sessions.
pub const MAX_SKEW_S: i64 = 120;
/// How often the [`ClockGuard`] reads chain time.
pub const CLOCK_EVERY: Duration = Duration::from_secs(30);
/// A chain-time reading older than this no longer vouches for the clock.
const CLOCK_FRESH: Duration = Duration::from_secs(120);
/// Where the image keeps the Jorts journal: the tmpfs `/init` mounts.
const JOURNAL_DIR: &str = "/var/lib/pqtlsn-seat";
/// Linux's view of the TD event log (the ACPI CCEL table's log area).
const CCEL_LOG: &str = "/sys/firmware/acpi/tables/data/CCEL";
/// How long the seat retries its registration (a refusal is logged with the program's reason each
/// time: collateral not posted yet, or refused).
const REGISTER_RETRY: Duration = Duration::from_secs(20);

fn yes(b: bool) -> pqtlsn_mpc::daemon::LogValue {
    if b { "yes" } else { "no" }.into()
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// One line on the console (the serial port in the image): what an operator or a harness reads.
fn say(ev: &str, fields: &[(&str, pqtlsn_mpc::daemon::LogValue)]) {
    println!("{}", pqtlsn_mpc::daemon::log_line(ev, fields));
}

// --- The quote -----------------------------------------------------------------------------------

/// Where a quote over the seat's report data comes from.
pub trait QuoteDevice: Send + Sync {
    /// A name for the console (`tsm`, `test`).
    fn name(&self) -> &'static str;
    /// The root key a registration's PCK chain ends in.
    fn root_key(&self) -> [u8; 64];
    /// A full TDX quote whose `REPORTDATA` is `report_data`.
    fn quote(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, String>;
}

/// The platform's own quote, through Linux's configfs-tsm (`pqtlsn_attest::tsm`): an Intel-signed
/// DCAP quote, verified on-chain under Intel's root.
pub struct Tsm;

impl QuoteDevice for Tsm {
    fn name(&self) -> &'static str {
        "tsm"
    }

    fn root_key(&self) -> [u8; 64] {
        pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY
    }

    fn quote(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, String> {
        let r = pqtlsn_attest::tsm::report(report_data).map_err(|e| format!("configfs-tsm: {e}"))?;
        match r.provider {
            pqtlsn_attest::tsm::Provider::Tdx => Ok(r.blob),
            // An SEV-SNP report is checked off-chain only (P-384); this seat registers on-chain.
            pqtlsn_attest::tsm::Provider::SevSnp => Err("configfs-tsm gave an SEV-SNP report; an on-chain attested seat is Intel TDX".into()),
        }
    }
}

/// A TEST platform (cargo feature `test-quote-device`, which the published image's build refuses):
/// it plays the TDX module and the quoting enclave with `pqtlsn_attest::test_pki`, so its quotes
/// verify only under `TEST_ROOT_KEY` (a program built with `attest-test-root`), never under Intel's.
///
/// The registers it reports (MRTD, RTMR0..2) and the certificates' issue time come from the host,
/// which plays the platform: QEMU's fw_cfg item `opt/pqtlsn/test-td`, JSON
/// `{"mrtd": hex48, "rtmr": [hex48, hex48, hex48], "issued": unix}`, which the e2e harness computes
/// from the very image it boots (`seat/image/measure.py`, `seat/image/e2e`). Where a vTPM is present
/// (the harness boots OVMF with swtpm), RTMR1 must equal its SHA-384 PCR 4 and RTMR2 its SHA-384
/// PCR 11, the measurements the firmware and systemd-stub made of what really booted: a harness that
/// reports an image other than the one it booted is refused here.
#[cfg(feature = "test-quote-device")]
pub struct TestTd {
    pub source: PathBuf,
}

#[cfg(feature = "test-quote-device")]
impl TestTd {
    pub const FW_CFG: &'static str = "/sys/firmware/qemu_fw_cfg/by_name/opt/pqtlsn/test-td/raw";

    fn registers(&self) -> Result<([u8; 48], [[u8; 48]; 3], i64), String> {
        let text = std::fs::read_to_string(&self.source).map_err(|e| format!("{}: {e}", self.source.display()))?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", self.source.display()))?;
        let reg = |x: &serde_json::Value| -> Result<[u8; 48], String> {
            x.as_str()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| "test-td: a register is 48 bytes of hex".to_string())
        };
        let r = v["rtmr"].as_array().filter(|a| a.len() == 3).ok_or("test-td: rtmr is three registers")?;
        let issued = v["issued"].as_i64().ok_or("test-td: issued (unix seconds)")?;
        Ok((reg(&v["mrtd"])?, [reg(&r[0])?, reg(&r[1])?, reg(&r[2])?], issued))
    }
}

#[cfg(feature = "test-quote-device")]
impl QuoteDevice for TestTd {
    fn name(&self) -> &'static str {
        // `seat/image/build.sh` refuses a published image whose binary holds this string.
        "test-quote-device (test_pki root, never Intel's)"
    }

    fn root_key(&self) -> [u8; 64] {
        pqtlsn_attest::TEST_ROOT_KEY
    }

    fn quote(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, String> {
        let (mrtd, rtmr, issued) = self.registers()?;
        for (pcr, i) in [(4, 1), (11, 2)] {
            let f = format!("/sys/class/tpm/tpm0/pcr-sha384/{pcr}");
            if let Ok(h) = std::fs::read_to_string(&f) {
                if !h.trim().eq_ignore_ascii_case(&hex::encode(rtmr[i])) {
                    return Err(format!(
                        "test-td: RTMR{i} is not the vTPM's PCR {pcr} ({}): the host reports an image other than the one that booted",
                        h.trim()
                    ));
                }
            }
        }
        let spec = pqtlsn_attest::test_pki::Spec { mrtd, rtmr, report_data: *report_data, issued, ..pqtlsn_attest::test_pki::Spec::default() };
        Ok(pqtlsn_attest::test_pki::make(&spec).0)
    }
}

/// The device the configuration names (`identity.quote_device`, default `"tsm"`).
fn quote_device(id: &serde_json::Value) -> Result<Box<dyn QuoteDevice>, String> {
    match id.get("quote_device").and_then(|v| v.as_str()).unwrap_or("tsm") {
        "tsm" => Ok(Box::new(Tsm)),
        #[cfg(feature = "test-quote-device")]
        "test" => {
            Ok(Box::new(TestTd { source: id.get("test_td").and_then(|v| v.as_str()).map_or_else(|| PathBuf::from(TestTd::FW_CFG), PathBuf::from) }))
        }
        other => Err(format!(
            "identity.quote_device {other}: this build has \"tsm\"{}",
            if cfg!(feature = "test-quote-device") { " and \"test\"" } else { "" }
        )),
    }
}

// --- What the host gives -------------------------------------------------------------------------

/// The host's runtime inputs: the owner keypair, the fee payer, and the endpoint hint the
/// attestation account carries (`host:port`, not attested: the link key authenticates whoever
/// answers there). JSON `{"owner": [64 bytes], "payer": [64 bytes], "endpoint": "host:port"}`
/// (Solana CLI keypair arrays), read from the first source in `identity.host_input` that has it:
/// `fw_cfg:<name>` (QEMU), `gce-metadata:<attribute>` (GCP's metadata server) or `file:<path>`.
pub struct HostInput {
    pub owner: Keypair,
    pub payer: Keypair,
    pub endpoint: String,
}

fn gce_metadata(attr: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect_timeout(&"169.254.169.254:80".parse().expect("an address"), Duration::from_secs(5)).map_err(err)?;
    s.set_read_timeout(Some(Duration::from_secs(10))).map_err(err)?;
    write!(
        s,
        "GET /computeMetadata/v1/instance/attributes/{attr} HTTP/1.1\r\nHost: metadata.google.internal\r\nMetadata-Flavor: Google\r\nConnection: close\r\n\r\n"
    )
    .map_err(err)?;
    let mut out = String::new();
    s.read_to_string(&mut out).map_err(err)?;
    let (head, body) = out.split_once("\r\n\r\n").ok_or("metadata answer")?;
    if !head.starts_with("HTTP/1.1 200") {
        return Err(head.lines().next().unwrap_or("").to_string());
    }
    Ok(body.to_string())
}

impl HostInput {
    fn read(sources: &[String]) -> Result<Self, String> {
        let mut why = Vec::new();
        for src in sources {
            let text = match src.split_once(':') {
                Some(("fw_cfg", name)) => std::fs::read_to_string(format!("/sys/firmware/qemu_fw_cfg/by_name/{name}/raw")).map_err(err),
                Some(("gce-metadata", attr)) => gce_metadata(attr),
                Some(("file", path)) => std::fs::read_to_string(path).map_err(err),
                _ => Err("a source is fw_cfg:<name>, gce-metadata:<attribute> or file:<path>".into()),
            };
            match text {
                Ok(t) => return Self::parse(&t).map_err(|e| format!("{src}: {e}")),
                Err(e) => why.push(format!("{src}: {e}")),
            }
        }
        Err(format!("no host input ({})", why.join("; ")))
    }

    fn parse(text: &str) -> Result<Self, String> {
        let v: serde_json::Value = serde_json::from_str(text).map_err(err)?;
        let key = |k: &str| Keypair::from_solana_json(&v.get(k).ok_or_else(|| format!("no {k}"))?.to_string()).map_err(|e| format!("{k}: {e}"));
        let endpoint = v.get("endpoint").and_then(|e| e.as_str()).unwrap_or("").to_string();
        if endpoint.len() > 64 {
            return Err("endpoint: at most 64 bytes".into());
        }
        Ok(Self { owner: key("owner")?, payer: key("payer")?, endpoint })
    }
}

// --- The clock -----------------------------------------------------------------------------------

/// The local clock checked against chain time ([`RpcChain::chain_time`]) every [`CLOCK_EVERY`].
pub struct ClockGuard {
    skew: AtomicI64,
    good: AtomicBool,
    at: std::sync::Mutex<Option<Instant>>,
}

impl ClockGuard {
    /// Whether the local clock is within [`MAX_SKEW_S`] of chain time, by a fresh reading.
    pub fn ok(&self) -> bool {
        self.good.load(Ordering::SeqCst) && self.at.lock().map(|a| a.is_some_and(|t| t.elapsed() < CLOCK_FRESH)).unwrap_or(false)
    }

    fn check(&self, view: &RpcChain) {
        let local = i64::try_from(crate::now_unix()).unwrap_or(i64::MAX);
        match view.chain_time() {
            Ok(chain) => {
                let skew = local - chain;
                let good = skew.abs() <= MAX_SKEW_S;
                let (was, first) = (self.ok(), self.at.lock().map(|a| a.is_none()).unwrap_or(true));
                self.skew.store(skew, Ordering::SeqCst);
                self.good.store(good, Ordering::SeqCst);
                if let Ok(mut a) = self.at.lock() {
                    *a = Some(Instant::now());
                }
                if first || good != was {
                    say(
                        "clock",
                        &[
                            ("chain_unix", chain.to_string().into()),
                            ("local_unix", local.to_string().into()),
                            ("skew_s", skew.to_string().into()),
                            ("serving", yes(good)),
                        ],
                    );
                }
            }
            Err(e) => say("clock_unread", &[("error", e.to_string().into()), ("serving", yes(self.ok()))]),
        }
    }

    fn start(view: Arc<RpcChain>) -> Arc<Self> {
        let g = Arc::new(Self { skew: AtomicI64::new(0), good: AtomicBool::new(false), at: std::sync::Mutex::new(None) });
        g.check(&view);
        let g2 = g.clone();
        let _ = std::thread::Builder::new().name("clock".into()).spawn(move || loop {
            std::thread::sleep(CLOCK_EVERY);
            g2.check(&view);
        });
        g
    }
}

// --- Posting releases ----------------------------------------------------------------------------

/// The seat's releases posted from this process (`Release` / `FactRelease`, paid by the host's fee
/// payer) through the same agreeing endpoints it reads: the image holds no `pqtlsn-sol`. It sends
/// and returns; `pqtlsn_mpc::chain::post_until_seen` decides by the request account whether the
/// release landed and posts the same signature again if not.
pub struct ChainReleaser {
    view: Arc<RpcChain>,
    payer: Keypair,
    seat: [u8; 32],
}

impl ChainReleaser {
    fn post(&self, request: &[u8; 32], data: Vec<u8>) -> pqtlsn_mpc::error::Result<()> {
        let ix = Instruction {
            program: self.view.cluster.program_id,
            accounts: vec![AccountMeta::readonly_signer(self.payer.address()), AccountMeta::writable(*request), AccountMeta::writable(self.seat)],
            data,
        };
        let refused = |_| pqtlsn_mpc::error::MpcError::Protocol("posting the release");
        let tx = soltx::legacy(&[ix], &[&self.payer], &self.view.latest_blockhash().map_err(refused)?).map_err(refused)?;
        self.view.send_transaction(&tx).map_err(refused)?;
        say("release_sent", &[("request", base58(request).into()), ("signature", base58(&tx.signature).into())]);
        Ok(())
    }
}

impl pqtlsn_mpc::chain::Releaser for ChainReleaser {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], sig: &[u8]) -> pqtlsn_mpc::error::Result<()> {
        let sig: &[u8; pqtlsn_sol_wire::jorts::SIG_LEN] = sig.try_into().map_err(|_| pqtlsn_mpc::error::MpcError::Malformed("release signature"))?;
        let mut d = vec![0u8; pqtlsn_sol_wire::ix::RELEASE_LEN];
        let n = pqtlsn_sol_wire::ix::release(&mut d, masked, sig).ok_or(pqtlsn_mpc::error::MpcError::Malformed("release"))?;
        d.truncate(n);
        self.post(request, d)
    }

    fn fact_release(&self, request: &[u8; 32], sig: &[u8]) -> pqtlsn_mpc::error::Result<()> {
        if sig.len() != pqtlsn_sol_wire::jorts::SIG_LEN {
            return Err(pqtlsn_mpc::error::MpcError::Malformed("release signature"));
        }
        let mut d = vec![pqtlsn_sol_wire::fact::FACT_RELEASE];
        d.extend_from_slice(sig);
        self.post(request, d)
    }
}

// --- Registration --------------------------------------------------------------------------------

fn pda(seeds: &[&[u8]], program: &[u8; 32]) -> Result<[u8; 32], String> {
    soltx::find_program_address(seeds, program).map(|(a, _)| a).ok_or_else(|| "no program address".to_string())
}

fn sha256(b: &[u8]) -> [u8; 32] {
    pqtlsn_attest::Sha256::hashv(&HostSha, &[b])
}

/// `[CreateSeat, secp256r1 precompile, RegisterAttestedSeat]`: the seat's account and its
/// attestation in one transaction, so no seat of this key exists unattested. The same accounts
/// and data as `sol/client` (`Ix::create_seat`, `attest::register`).
#[allow(clippy::too_many_arguments)]
pub fn registration_instructions(
    program: &[u8; 32],
    genesis: &[u8; 32],
    owner: &[u8; 32],
    pk: &[u8; 40],
    expiry: u64,
    quote: &[u8],
    link_key_hash: &[u8; 32],
    endpoint: &[u8],
    root_key: &[u8; 64],
) -> Result<([u8; 32], Vec<Instruction>), String> {
    let created = [&genesis[..], pk, &expiry.to_le_bytes()].concat();
    let digest = st::digest(&pqtlsn_crypto::keccak::Keccak256, owner, &created).ok_or("CreateSeat bytes")?;
    let seat = pda(&[SEAT_SEED, &digest], program)?;
    let key = pda(&[KEY_SEED, &pk[..20], &pk[20..]], program)?;
    let mut d = vec![pqtlsn_sol_wire::ix::CREATE_SEAT];
    d.extend(&created);
    let create = Instruction {
        program: *program,
        accounts: vec![
            AccountMeta::writable_signer(*owner),
            AccountMeta::writable(seat),
            AccountMeta::writable(key),
            AccountMeta::readonly(soltx::SYSTEM),
        ],
        data: d,
    };
    // The register instruction is the transaction's third (index 2): the precompile's messages
    // point into its data.
    let mut ixs = vec![create];
    ixs.extend(register_instructions(program, owner, &seat, quote, link_key_hash, endpoint, root_key, 2)?);
    Ok((seat, ixs))
}

/// `[secp256r1 precompile, RegisterAttestedSeat]` for the existing seat `seat`, the register
/// instruction being instruction `msg_ix` of its transaction (the precompile's messages point into
/// it). The same accounts and data as `sol/client`'s `attest::register`.
#[allow(clippy::too_many_arguments)]
pub fn register_instructions(
    program: &[u8; 32],
    owner: &[u8; 32],
    seat: &[u8; 32],
    quote: &[u8],
    link_key_hash: &[u8; 32],
    endpoint: &[u8],
    root_key: &[u8; 64],
    msg_ix: u16,
) -> Result<Vec<Instruction>, String> {
    let seat = *seat;
    let r = pqtlsn_attest::host::registration(quote, link_key_hash, endpoint, root_key, msg_ix).map_err(|e| format!("the quote: {e:?}"))?;
    let ca = pda(&[wa::CA_SEED, &sha256(&r.pck_ca_key)], program)?;
    let precompile = Instruction { program: wa::SECP256R1_PROGRAM, accounts: vec![], data: r.precompile };
    let register = Instruction {
        program: *program,
        accounts: vec![
            AccountMeta::writable_signer(*owner),
            AccountMeta::readonly(seat),
            AccountMeta::writable(pda(&[wa::ATTEST_SEED, &seat], program)?),
            AccountMeta::readonly(ca),
            AccountMeta::readonly(pda(&[wa::CRL_SEED, &wa::ROOT_ISSUER], program)?),
            AccountMeta::readonly(pda(&[wa::CRL_SEED, &ca], program)?),
            AccountMeta::readonly(pda(&[wa::TCB_SEED, &r.fmspc], program)?),
            AccountMeta::readonly(pda(&[wa::QE_SEED], program)?),
            AccountMeta::readonly(soltx::SYSTEM),
            AccountMeta::readonly(INSTRUCTIONS_SYSVAR),
        ],
        data: r.data,
    };
    Ok(vec![precompile, register])
}

/// `Sysvar1nstructions1111111111111111111111111`.
const INSTRUCTIONS_SYSVAR: [u8; 32] = [
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0x7b, 0xd1, 0x66, 0x35, 0xda, 0xd4, 0x04, 0x55, 0xfd, 0xc2, 0xc0, 0xc1, 0x24, 0xc6, 0x8f, 0x21, 0x56, 0x75, 0xa5,
    0xdb, 0xba, 0xcb, 0x5f, 0x08, 0x00, 0x00, 0x00,
];

// --- The seat ------------------------------------------------------------------------------------

/// A seat started in a TD: what the daemon serves with.
pub struct Seat {
    pub identity: Arc<SeatIdentity>,
    pub view: Arc<RpcChain>,
    pub owner: [u8; 32],
    pub clock: Arc<ClockGuard>,
    releaser: Arc<ChainReleaser>,
}

/// `chain.rpc_roots`: the DER root certificates the RPC endpoints' certificates must chain to (in
/// the image, files in the measured initrd), or the compiled-in Mozilla roots when absent.
pub fn rpc_roots(ch: &serde_json::Value) -> Result<pqtlsn_tls::webpki::Roots, String> {
    Ok(match ch.get("rpc_roots") {
        None | Some(serde_json::Value::Null) => pqtlsn_tls::webpki::Roots::Mozilla,
        Some(v) => pqtlsn_tls::webpki::Roots::Custom(
            v.as_array()
                .ok_or("chain.rpc_roots: a list of DER files")?
                .iter()
                .map(|f| f.as_str().ok_or("chain.rpc_roots: file names".to_string()).and_then(|f| std::fs::read(f).map_err(|e| format!("{f}: {e}"))))
                .collect::<Result<_, _>>()?,
        ),
    })
}

/// Whether `dir` is on a tmpfs or ramfs (Linux `/proc/self/mountinfo`): the journal must be in
/// guest memory, never on a disk the host holds.
fn in_memory(dir: &Path) -> Result<bool, String> {
    let dir = dir.canonicalize().map_err(|e| format!("{}: {e}", dir.display()))?;
    let info = std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| format!("/proc/self/mountinfo: {e}"))?;
    // The longest mount point that contains `dir` is its file system.
    let mut best: Option<(usize, String)> = None;
    for line in info.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let (Some(mp), Some(dash)) = (f.get(4), f.iter().position(|x| *x == "-")) else { continue };
        let mp = mp.replace("\\040", " ");
        if dir.starts_with(&mp) && best.as_ref().is_none_or(|(n, _)| mp.len() >= *n) {
            best = f.get(dash + 1).map(|fs| (mp.len(), (*fs).to_string()));
        }
    }
    Ok(best.is_some_and(|(_, fs)| fs == "tmpfs" || fs == "ramfs"))
}

impl Seat {
    /// The seat of a configuration whose `identity` is `{"ephemeral": true, ...}`: keys made here,
    /// the quote, the registration. `None` for any other identity.
    pub fn from_config(c: &serde_json::Value) -> Result<Option<Self>, String> {
        let id = c.get("identity").ok_or("identity")?;
        if id.get("ephemeral").and_then(serde_json::Value::as_bool) != Some(true) {
            return Ok(None);
        }
        // Nothing of the seat's keys comes from, or goes to, the host.
        for k in ["seed_file", "jorts_seed_file", "jorts_journal", "signer_socket", "signer_uid"] {
            if id.get(k).is_some() {
                return Err(format!("identity.{k}: an ephemeral seat makes its keys at boot and keeps them in memory"));
            }
        }
        let ch = c.get("chain").ok_or("chain: an ephemeral seat registers itself and reads the chain itself")?;
        for k in ["owner", "release_cmd", "settle_cmd"] {
            if ch.get(k).is_some() {
                return Err(format!("chain.{k}: an ephemeral seat takes its owner from the host and posts its releases itself"));
            }
        }
        let s = |k: &str| ch.get(k).and_then(|v| v.as_str()).ok_or_else(|| format!("chain.{k}"));
        let b58 = |k: &str| crate::b58_32(&format!("chain.{k}"), s(k)?);
        let program = b58("program")?;
        // Pinned: an endpoint's answer is never the source of which cluster this is.
        let genesis = b58("genesis")?;
        let rpc: Vec<String> = ch
            .get("rpc")
            .and_then(|v| v.as_array())
            .ok_or("chain.rpc: a list")?
            .iter()
            .map(|v| v.as_str().map(str::to_string).ok_or("chain.rpc: strings"))
            .collect::<Result<_, _>>()?;
        if rpc.len() < 2 || rpc.iter().any(|e| !e.starts_with("https://")) {
            return Err("chain.rpc: an ephemeral seat reads at least two https:// endpoints on distinct hosts (there is no validator in a TD)".into());
        }
        let roots = rpc_roots(ch)?;
        let commitment = match ch.get("commitment").and_then(|v| v.as_str()) {
            None | Some("finalized") => Commitment::Finalized,
            Some("confirmed") => Commitment::Confirmed,
            Some(_) => return Err("chain.commitment".into()),
        };
        let expiry_slots = ch.get("seat_expiry_slots").map_or(Some(6_480_000), serde_json::Value::as_u64).ok_or("chain.seat_expiry_slots")?;
        let journal_dir = PathBuf::from(id.get("journal_dir").and_then(|v| v.as_str()).unwrap_or(JOURNAL_DIR));
        if !in_memory(&journal_dir)? {
            return Err(format!("identity.journal_dir {}: not a tmpfs; the journal lives in guest memory only", journal_dir.display()));
        }
        let sources: Vec<String> = match id.get("host_input") {
            None => vec!["fw_cfg:opt/pqtlsn/host".into(), "gce-metadata:pqtlsn-host".into()],
            Some(v) => v.as_array().ok_or("identity.host_input")?.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        };
        let device = quote_device(id)?;

        // 1. The keys, from the TD's own randomness, in memory only.
        let (mldsa_seed, jorts_seed) = (pqtlsn_crypto::rng::os_seed(), pqtlsn_crypto::rng::os_seed());
        let mldsa = pqtlsn_crypto::mldsa::SigningKey::from_seed(&mldsa_seed);
        let jkey = jorts_key_from_seed(&jorts_seed);
        let pk = jkey.public_key();
        let journal = journal_dir.join(format!("jorts-{}.journal", hex::encode(&pk[..16])));
        let jorts = JortsSeat::new(jkey, Some(&journal)).map_err(|e| format!("{}: {e}", journal.display()))?;
        let identity = Arc::new(SeatIdentity { mldsa, jorts: Some(jorts) });
        let link_key = pqtlsn_mpc::identity::Identity::public_key(&*identity);
        let link_key_hash = pqtlsn_crypto::keccak::keccak256_parts(&[&link_key]);
        say(
            "keys",
            &[
                ("jorts_pk", hex::encode(pk).into()),
                ("link_key_sha3", hex::encode(pqtlsn_crypto::keccak::sha3_256(&link_key)).into()),
                ("link_key_keccak", hex::encode(link_key_hash).into()),
                ("journal", journal.display().to_string().into()),
            ],
        );

        // 2. The chain, read from inside, at the cluster the image pins.
        let view = Arc::new(
            RpcChain::new(
                pqtlsn_mpc::chain::Cluster { program_id: program, genesis },
                &rpc.iter().map(String::as_str).collect::<Vec<_>>(),
                commitment,
            )
            .map_err(err)?
            .with_roots(&roots),
        );
        let slot = loop {
            // `slot` first checks that every endpoint serves the pinned genesis.
            match view.slot() {
                Ok(s) => break s,
                Err(e) => {
                    say("chain_unread", &[("error", e.to_string().into())]);
                    std::thread::sleep(REGISTER_RETRY);
                }
            }
        };
        let clock = ClockGuard::start(view.clone());

        // 3. The quote over this seat's keys.
        let rd = pqtlsn_attest::binding::report_data(&HostSha, &program, &genesis, &pk, &link_key_hash);
        let quote = device.quote(&rd)?;
        let q = Quote::parse(&quote).map_err(|e| format!("the quote: {e:?}"))?;
        if q.report_data() != rd {
            return Err("the quote's REPORTDATA is not this seat's".into());
        }
        let measurement = pqtlsn_attest::binding::measurement(&HostSha, &q);
        let reg = |i| hex::encode(q.mr(i));
        use pqtlsn_attest::quote::td;
        say(
            "quote",
            &[
                ("device", device.name().into()),
                ("measurement", hex::encode(measurement).into()),
                ("mrtd", reg(td::MRTD).into()),
                ("rtmr0", reg(td::RTMR0).into()),
                ("rtmr1", reg(td::RTMR1).into()),
                ("rtmr2", reg(td::RTMR2).into()),
                ("report_data", hex::encode(rd).into()),
                ("quote_sha256", hex::encode(sha256(&quote)).into()),
                // What the attestation account records as QUOTE_DIGEST (the header and TD report).
                ("quote_digest", hex::encode(sha256(q.signed)).into()),
                ("quote", hex::encode(&quote).into()),
            ],
        );
        // The firmware's event log (ACPI CCEL, a TD's TCG2 log): the events RTMR0..2 were extended
        // with, so anyone can recompute the registers this quote reports from what booted
        // (`seat/image/eventlog.py`). The log area is 0xFF past its last event.
        if let Ok(log) = std::fs::read(CCEL_LOG) {
            let n = log.iter().rposition(|&b| b != 0xff).map_or(0, |i| i + 1);
            say("event_log", &[("ccel", hex::encode(&log[..n]).into()), ("bytes", n.into())]);
        }

        // 4. Register: one transaction, owner-signed, payer-paid.
        let host = loop {
            match HostInput::read(&sources) {
                Ok(h) => break h,
                Err(e) => {
                    say("host_input_missing", &[("error", e.into())]);
                    std::thread::sleep(REGISTER_RETRY);
                }
            }
        };
        let owner = host.owner.address();
        let expiry = slot + expiry_slots;
        let (seat, ixs) =
            registration_instructions(&program, &genesis, &owner, &pk, expiry, &quote, &link_key_hash, host.endpoint.as_bytes(), &device.root_key())?;
        say(
            "seat",
            &[
                ("seat", base58(&seat).into()),
                ("owner", base58(&owner).into()),
                ("payer", base58(&host.payer.address()).into()),
                ("expiry_slot", expiry.into()),
            ],
        );
        let signers: Vec<&Keypair> = if host.payer.address() == owner { vec![&host.owner] } else { vec![&host.payer, &host.owner] };
        loop {
            // Already registered (an earlier attempt landed though its answer was lost): done.
            if view.account(&pda(&[wa::ATTEST_SEED, &seat], &program)?).map_err(err)?.is_some() {
                break;
            }
            match view.send_v1(&ixs, &signers) {
                Ok(tx) => {
                    say(
                        "registered",
                        &[("seat", base58(&seat).into()), ("signature", base58(&tx.signature).into()), ("tx_bytes", tx.bytes.len().into())],
                    );
                    break;
                }
                Err(e) => {
                    say("register_refused", &[("seat", base58(&seat).into()), ("error", e.to_string().into())]);
                    std::thread::sleep(REGISTER_RETRY);
                }
            }
        }

        // 5. A TD seat never rotates: with only the rotation leaf left it is done.
        let watch = identity.clone();
        let _ = std::thread::Builder::new().name("leaves".into()).spawn(move || loop {
            if watch.jorts.as_ref().is_some_and(|j| j.remaining() <= 1) {
                say("last_leaf", &[("action", "stop: a seat in a TD never rotates; boot a new one".into())]);
                std::process::exit(0);
            }
            std::thread::sleep(Duration::from_secs(5));
        });
        let releaser = Arc::new(ChainReleaser { view: view.clone(), payer: host.payer, seat });
        Ok(Some(Self { identity, view, owner, clock, releaser }))
    }

    /// The daemon's chain-ordered service for this seat (`chain.poll_ms`, `timeout_s`,
    /// `min_seat_fee`; `release_dir` is not used: releases are posted from memory).
    pub fn chain_seat(&self, ch: &serde_json::Value) -> Result<pqtlsn_mpc::chain::ChainSeat, String> {
        let num = |k: &str, d: u64| ch.get(k).map_or(Some(d), serde_json::Value::as_u64).ok_or_else(|| format!("chain.{k}"));
        Ok(pqtlsn_mpc::chain::ChainSeat {
            view: self.view.clone() as Arc<dyn ChainView>,
            poll: Duration::from_millis(num("poll_ms", 500)?),
            timeout: Duration::from_secs(num("timeout_s", 300)?),
            releaser: Some(self.releaser.clone()),
            owner: self.owner,
            min_seat_fee: num("min_seat_fee", 0)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one transaction a TD seat registers with is the bytes `sol/client` builds for the same
    /// instructions: same accounts in the same order, the precompile pointing at instruction 2.
    #[cfg(feature = "test-quote-device")]
    #[test]
    fn registration_matches_the_client_layout() {
        let (q, _) = pqtlsn_attest::test_pki::make(&pqtlsn_attest::test_pki::Spec::default());
        let (program, genesis, owner, pk) = ([7u8; 32], [8u8; 32], [9u8; 32], [5u8; 40]);
        let (seat, ixs) =
            registration_instructions(&program, &genesis, &owner, &pk, 1000, &q, &[3; 32], b"seat.example:47910", &pqtlsn_attest::TEST_ROOT_KEY)
                .unwrap();
        assert_eq!(ixs.len(), 3);
        assert_eq!(ixs[0].data[0], pqtlsn_sol_wire::ix::CREATE_SEAT);
        assert_eq!(ixs[0].data.len(), 1 + st::CREATE_LEN);
        assert_eq!(ixs[0].accounts[1].address, seat);
        assert_eq!(ixs[2].accounts[1].address, seat);
        assert_eq!(ixs[2].data[0], wa::REGISTER_ATTESTED_SEAT);
        // Each signature entry's message instruction index is 2 (precompile layout: count, pad,
        // then 14-byte entries whose u16 at offset 4/10 index the message's instruction).
        let pre = &ixs[1].data;
        assert_eq!(pre[0], 3);
        for e in 0..3 {
            let at = 2 + 14 * e;
            assert_eq!(u16::from_le_bytes([pre[at + 12], pre[at + 13]]), 2, "message instruction index of entry {e}");
        }
        // It fits one v1 transaction.
        let (a, b) = (Keypair::from_seed(&[1; 32]), Keypair::from_seed(&[2; 32]));
        let ixs2 =
            registration_instructions(&program, &genesis, &b.address(), &pk, 1000, &q, &[3; 32], b"", &pqtlsn_attest::TEST_ROOT_KEY).unwrap().1;
        let tx = soltx::v1(&ixs2, &[&a, &b], &[0; 32]).unwrap();
        assert!(tx.bytes.len() <= soltx::V1_MAX);
    }

    #[test]
    fn host_input_parses_solana_keypairs() {
        let k = Keypair::from_seed(&[4; 32]);
        let mut bytes = vec![4u8; 32];
        bytes.extend(k.address());
        let arr = serde_json::to_string(&bytes).unwrap();
        let h = HostInput::parse(&format!(r#"{{"owner":{arr},"payer":{arr},"endpoint":"10.0.2.15:47910"}}"#)).unwrap();
        assert_eq!(h.owner.address(), k.address());
        assert_eq!(h.endpoint, "10.0.2.15:47910");
        assert!(HostInput::parse(&format!(r#"{{"owner":{arr}}}"#)).is_err(), "no payer");
    }
}
