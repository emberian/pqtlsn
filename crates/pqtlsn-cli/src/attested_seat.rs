//! The seat inside an Intel TDX trust domain: `"identity": { "ephemeral": true }` in the daemon's
//! configuration (`seat/image/rootfs/etc/pqtlsn-seat.json`). At start, inside the TD:
//!
//! 1. it draws two 32-byte seeds from `getrandom` (RDRAND/RDSEED-backed in a TD, with
//!    `random.trust_cpu=on`): the ML-DSA-87 link key and the Jorts key. Nothing is sealed or written
//!    but the Jorts leaf journal, which must be on a tmpfs (guest memory) and lives for this boot
//!    only. A reboot is a new key and a new seat account; the old key is gone with the memory that
//!    held it, so a host has no journal to roll back under a key that still exists;
//! 2. it reads the chain itself, over TLS from inside, from the RPC endpoints its image names
//!    (`chain.rpc`: one provider, or several on distinct hosts whose answers must then agree), under
//!    the certificate roots pinned in the measured image (`chain.rpc_roots`, required: never the
//!    general web roots), and checks that they serve the cluster whose genesis the image pins;
//! 3. it asks the platform for a quote over `pqtlsn_attest::binding::report_data` of the program,
//!    the genesis, its Jorts key and the Keccak-256 of its link key ([`QuoteDevice`]);
//! 4. it is registered in ONE v1 transaction (`CreateSeat`, the secp256r1 precompile instruction,
//!    `RegisterAttestedSeat`): sent by the seat itself when the host gave it the owner's keypair,
//!    or by the operator from another machine with the quote the seat prints when the host gave
//!    only the owner's address ([`Owner`]). Every 12 hours it registers a fresh quote over a
//!    recent slot hash (an attestation counts for two days): a renewal the fee payer alone signs;
//! 5. it serves, posting its releases itself ([`ChainReleaser`]). Its key signs a fixed number of
//!    releases and is never rotated: a session is admitted only while a release is left for it,
//!    and when the last is signed the seat admits nothing more, finishes the releases in flight
//!    and stops for good ([`Seat::end_with_the_key`]).
//!
//! # What the guest reads that is not measured
//!
//! Everything else the seat runs or reads is in the measured image (the UKI: kernel, command
//! line, initrd with this binary, its configuration and the pinned roots). What is not measured,
//! and so is the host's to choose, is exactly this:
//!
//! | Input | How it enters | A host that substitutes it can |
//! |---|---|---|
//! | the owner (address, or keypair) | [`HostInput`] | make another key the seat's owner: that key gets the seat's fees and may close or expire the seat. It is the operator's own choice of owner; a consumer's acceptance does not name the owner |
//! | the fee payer keypair | [`HostInput`] | pay the seat's transaction fees from another account, or from an empty one (the seat's releases do not land: liveness) |
//! | the RPC provider's API key | [`HostInput`], put where an endpoint in the image says `{rpc_key}` | use another account at the SAME provider host (the host and the roots are in the image), or a refused one (the seat reads nothing: liveness). The key is in no image and no log |
//! | the endpoint hint | [`HostInput`] | advertise another `host:port` in the attestation account; whoever answers there must still hold the attested link key |
//! | the DHCP lease, DNS answers, every packet | the kernel and `udhcpc` (`/init`) | choose where the seat's connections go: TLS under the pinned roots (the RPC provider) or the notarized server's certificate decides who is believed, so this is liveness |
//! | the clock | kvmclock / RTC | nothing past [`MAX_SKEW_S`]: see Time below |
//!
//! None of them is needed for the seat's safety: the seat's keys are made inside and never leave,
//! a release is signed only for a commitment the seat's chain view shows, and a consumer accepts a
//! seat by its measurement and its attested key, never by its owner, payer or address. The vTPM's
//! PCRs and the firmware's event log are read only to be printed. Any field in the host's input
//! other than these four is refused.
//!
//! With the owner's keypair the host can: close the seat or end its key (`CloseSeat`,
//! `ExpireSeat`), which stops its releases and leaves the answers it gave attested; receive its
//! seat fees (paid to the owner's token account at `Settle`); renew its attestation with another
//! endpoint hint. It can **not** sign a release, read or replace the seat's keys, rotate the
//! seat to another key, or make the seat's attestation name another TD: the Jorts and ML-DSA keys
//! never leave the TD's memory, an attested seat never rotates, and its record takes only a fresh
//! quote of the TD it already names. An operator who gives the address only keeps the owner's
//! keypair out of the cloud altogether.
//!
//! # The chain view
//!
//! Solana has no light client: what the seat sees of the chain is what its RPC providers say.
//! With one provider the view is **that provider's word**: it can show the seat a commitment the
//! chain does not hold, and the seat then signs its one release for that request over it (an early
//! release of the seat's share for a response nobody committed; the signature names the shown
//! response, so it opens nothing else, and the seat signs no second release for the request). The
//! host cannot play the provider without a certificate for its name under the pinned roots. With
//! several providers all of them must say the same.
//!
//! # Time
//!
//! The TD's clock is the host's (kvmclock and the RTC). The seat uses wall time for two security
//! decisions: the validity of the RPC endpoints' certificates and the validity of the notarized
//! server's certificate. Both are bounded by chain time ([`ClockGuard`]): the Clock sysvar read
//! through the seat's chain view, every [`CLOCK_EVERY`]; while the local clock is more than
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
///
/// A TD's firmware extends RTMR2 with every event a vTPM takes into PCRs 8 to 15, so what
/// systemd-stub measures beside the image's own sections lands there too: a command line a boot
/// option passes in place of the UKI's (PCR 12), credentials and add-ons the host put beside the
/// UKI on the ESP (PCR 12), system extensions (PCR 13). The image's own boot leaves both PCRs
/// zero. So when either is not zero this device reports `SHA-384(RTMR2 ‖ PCR12 ‖ PCR13)` as RTMR2:
/// a seat booted with anything added reports another measurement, as it would in a TD.
///
/// `"td_attributes": hex8` (optional) is the TD's attributes, which the host that launches a TD
/// chooses (a debug TD is byte 0 bit 0); default: SEPT_VE_DISABLE alone.
#[cfg(feature = "test-quote-device")]
pub struct TestTd {
    pub source: PathBuf,
}

#[cfg(feature = "test-quote-device")]
impl TestTd {
    pub const FW_CFG: &'static str = "/sys/firmware/qemu_fw_cfg/by_name/opt/pqtlsn/test-td/raw";

    fn td_attributes(&self) -> Result<Option<[u8; 8]>, String> {
        let text = std::fs::read_to_string(&self.source).map_err(|e| format!("{}: {e}", self.source.display()))?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", self.source.display()))?;
        match v.get("td_attributes") {
            None => Ok(None),
            Some(a) => a
                .as_str()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| b.try_into().ok())
                .map(Some)
                .ok_or("test-td: td_attributes is 8 bytes of hex".into()),
        }
    }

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
        let (mrtd, mut rtmr, issued) = self.registers()?;
        let pcr_file =
            |pcr: u32| std::fs::read_to_string(format!("/sys/class/tpm/tpm0/pcr-sha384/{pcr}")).ok().and_then(|h| hex::decode(h.trim()).ok());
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
        if let (Some(p12), Some(p13)) = (pcr_file(12), pcr_file(13)) {
            if p12.iter().chain(&p13).any(|b| *b != 0) {
                rtmr[2] = pqtlsn_crypto::sha2::sha384(&[&rtmr[2][..], &p12, &p13].concat());
            }
        }
        let mut spec = pqtlsn_attest::test_pki::Spec { mrtd, rtmr, report_data: *report_data, issued, ..pqtlsn_attest::test_pki::Spec::default() };
        if let Some(a) = self.td_attributes()? {
            spec.td_attributes = a;
        }
        Ok(pqtlsn_attest::test_pki::make(&spec).0)
    }
}

/// What a TEST platform may shorten so that the ends of a seat's life are run in minutes
/// (`"quote_device": "test"`, in the host's test-td file). No published image has either: the
/// feature is the test quote device's, which its build refuses.
#[derive(Default, Clone, Copy)]
struct TestKnobs {
    /// `"release_budget": n`: the seat ends after `n` releases as if its key had no more
    /// ([`Seat::end_with_the_key`]), without signing a thousand.
    release_budget: Option<usize>,
    /// `"refresh_s": n`: a fresh quote is registered every `n` seconds, not every [`REFRESH_EVERY`].
    refresh: Option<Duration>,
}

#[cfg(feature = "test-quote-device")]
fn test_knobs(id: &serde_json::Value) -> Result<TestKnobs, String> {
    if id.get("quote_device").and_then(|v| v.as_str()) != Some("test") {
        return Ok(TestKnobs::default());
    }
    let source = id.get("test_td").and_then(|v| v.as_str()).unwrap_or(TestTd::FW_CFG);
    let text = std::fs::read_to_string(source).map_err(|e| format!("{source}: {e}"))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{source}: {e}"))?;
    let count = |k: &str| match v.get(k) {
        None => Ok(None),
        Some(n) => n.as_u64().map(Some).ok_or(format!("test-td: {k} is a count")),
    };
    Ok(TestKnobs {
        release_budget: count("release_budget")?.map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
        refresh: count("refresh_s")?.map(Duration::from_secs),
    })
}

#[cfg(not(feature = "test-quote-device"))]
fn test_knobs(_: &serde_json::Value) -> Result<TestKnobs, String> {
    Ok(TestKnobs::default())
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

/// The seat's owner, as the host names it.
pub enum Owner {
    /// The owner's keypair (a Solana CLI keypair array): the seat registers itself.
    Key(Keypair),
    /// The owner's address only (base58): the seat prints its quote and waits while the operator
    /// registers it from another machine (`pqtlsn-sol register-attested-seat --create`), so the
    /// owner's keypair never enters the cloud.
    Address([u8; 32]),
}

impl Owner {
    #[must_use]
    pub fn address(&self) -> [u8; 32] {
        match self {
            Self::Key(k) => k.address(),
            Self::Address(a) => *a,
        }
    }
}

/// Everything the host gives the seat at boot, none of it measured (the module's table says what
/// a host that substitutes each can do): the owner, the fee payer, the RPC provider's API key and
/// the endpoint hint the attestation account carries (`host:port`, not attested: the link key
/// authenticates whoever answers there). JSON
/// `{"owner": [64 bytes] | "<address>", "payer": [64 bytes], "rpc_key": "…", "endpoint": "host:port"}`,
/// read from the first source in `identity.host_input` that has it: `gce-metadata:<attribute>`
/// (GCP's metadata server), `fw_cfg:<name>` (QEMU) or `file:<path>`. Any other field is refused.
pub struct HostInput {
    pub owner: Owner,
    pub payer: Keypair,
    pub rpc_key: Option<String>,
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
    // Bounded: the host's answer is read into guest memory.
    s.take(HOST_INPUT_MAX).read_to_string(&mut out).map_err(err)?;
    let (head, body) = out.split_once("\r\n\r\n").ok_or("metadata answer")?;
    if !head.starts_with("HTTP/1.1 200") {
        return Err(head.lines().next().unwrap_or("").to_string());
    }
    Ok(body.to_string())
}

/// The most the seat reads of a host input.
const HOST_INPUT_MAX: u64 = 16 * 1024;

fn read_bounded(path: &str) -> Result<String, String> {
    use std::io::Read;
    let mut out = String::new();
    std::fs::File::open(path).map_err(err)?.take(HOST_INPUT_MAX).read_to_string(&mut out).map_err(err)?;
    Ok(out)
}

impl HostInput {
    fn read(sources: &[String]) -> Result<Self, String> {
        let mut why = Vec::new();
        for src in sources {
            let text = match src.split_once(':') {
                Some(("fw_cfg", name)) => read_bounded(&format!("/sys/firmware/qemu_fw_cfg/by_name/{name}/raw")),
                Some(("gce-metadata", attr)) => gce_metadata(attr),
                Some(("file", path)) => read_bounded(path),
                _ => Err("a source is fw_cfg:<name>, gce-metadata:<attribute> or file:<path>".into()),
            };
            match text {
                Ok(t) => return Self::parse(&t).map_err(|e| format!("{src}: {e}")),
                Err(e) => why.push(format!("{src}: {e}")),
            }
        }
        Err(format!("no host input ({})", why.join("; ")))
    }

    /// No error here repeats a value: what the host gave may be a key.
    fn parse(text: &str) -> Result<Self, String> {
        let v: serde_json::Value = serde_json::from_str(text).map_err(|_| "not JSON".to_string())?;
        let o = v.as_object().ok_or("a JSON object")?;
        if let Some(k) = o.keys().find(|k| !["owner", "payer", "rpc_key", "endpoint"].contains(&k.as_str())) {
            return Err(format!("{}: the host gives owner, payer, rpc_key and endpoint, nothing else", k.escape_default()));
        }
        let key = |k: &str| {
            Keypair::from_solana_json(&o.get(k).ok_or_else(|| format!("no {k}"))?.to_string())
                .map_err(|_| format!("{k}: a Solana keypair (64 bytes)"))
        };
        let owner = match o.get("owner") {
            Some(serde_json::Value::String(a)) => Owner::Address(crate::b58_32("owner", a)?),
            Some(_) => Owner::Key(key("owner")?),
            None => return Err("no owner".into()),
        };
        let rpc_key = match o.get("rpc_key") {
            None | Some(serde_json::Value::Null) => None,
            // Letters, digits, `-` and `_` only: it is put into a URL's path or query, and can
            // name nothing but an account at the host the image pins.
            Some(serde_json::Value::String(k))
                if (1..=128).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                Some(k.clone())
            }
            Some(_) => return Err("rpc_key: 1 to 128 letters, digits, - or _".into()),
        };
        let endpoint = match o.get("endpoint") {
            None => String::new(),
            Some(serde_json::Value::String(e)) if e.len() <= 64 && e.bytes().all(|b| b.is_ascii_graphic()) => e.clone(),
            Some(_) => return Err("endpoint: host:port, at most 64 printable ASCII bytes".into()),
        };
        Ok(Self { owner, payer: key("payer")?, rpc_key, endpoint })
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
    payer: Arc<Keypair>,
    seat: [u8; 32],
    /// `chain.priority_fee`: micro-lamports a compute unit (0: none), so that on a busy mainnet a
    /// release competes for its window (review M3).
    priority_fee: u64,
    /// The requests whose release this process sent with their first `Open`: a repost carries the
    /// release alone, so an `Open` the program refuses never holds a release back.
    sent_with_open: std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,
}

/// The compute units a release transaction asks for when it pays a priority fee: the default of a
/// one-instruction transaction, which every release has fitted in.
const RELEASE_CU_LIMIT: u32 = 200_000;

/// A release transaction's instructions: the compute budget when `priority_fee` is set, then the
/// program's `Release` or `FactRelease` (`data`) by `payer` for `request` at `seat`.
fn release_ixs(program: [u8; 32], payer: [u8; 32], request: &[u8; 32], seat: [u8; 32], data: Vec<u8>, priority_fee: u64) -> Vec<Instruction> {
    let mut ixs = if priority_fee == 0 { Vec::new() } else { soltx::compute_budget(RELEASE_CU_LIMIT, priority_fee).to_vec() };
    ixs.push(Instruction {
        program,
        accounts: vec![AccountMeta::readonly_signer(payer), AccountMeta::writable(*request), AccountMeta::writable(seat)],
        data,
    });
    ixs
}

/// `[compute budget, Release, Open]` for the request whose account bytes are `d`: the release
/// (`release`, its data) with the request's first `Open`, as many bytes as
/// [`pqtlsn_sol_wire::ix::open_budget_after_release`] allows beside it, under the 1.4M compute
/// units a transaction may ask for (and the priority fee, if any, over them). A response within
/// that budget is answered by the release's own transaction. `None` if `d` names no buffer.
fn release_and_open_ixs(
    program: [u8; 32],
    payer: [u8; 32],
    request: &[u8; 32],
    seat: [u8; 32],
    release: Vec<u8>,
    d: &[u8],
    priority_fee: u64,
) -> Option<Vec<Instruction>> {
    use pqtlsn_sol_wire::account::request as rq;
    let buffer: [u8; 32] = d.get(rq::BUFFER..rq::BUFFER + 32)?.try_into().ok()?;
    if buffer == [0; 32] {
        return None;
    }
    let budget = pqtlsn_sol_wire::ix::open_budget_after_release(usize::from(*d.get(rq::N_QUERIES)?));
    let [limit, price] = soltx::compute_budget(soltx::CU_LIMIT, priority_fee);
    let mut ixs = vec![limit];
    if priority_fee != 0 {
        ixs.push(price);
    }
    ixs.push(Instruction {
        program,
        accounts: vec![AccountMeta::readonly_signer(payer), AccountMeta::writable(*request), AccountMeta::writable(seat)],
        data: release,
    });
    ixs.push(Instruction {
        program,
        accounts: vec![AccountMeta::readonly_signer(payer), AccountMeta::writable(*request), AccountMeta::readonly(buffer)],
        data: pqtlsn_sol_wire::ix::open(budget).to_vec(),
    });
    Some(ixs)
}

impl ChainReleaser {
    fn send(&self, request: &[u8; 32], tx: &soltx::Signed, with_open: bool) -> pqtlsn_mpc::error::Result<()> {
        self.view.send_transaction(tx).map_err(|_| pqtlsn_mpc::error::MpcError::Protocol("posting the release"))?;
        say("release_sent", &[("request", base58(request).into()), ("signature", base58(&tx.signature).into()), ("with_open", yes(with_open))]);
        Ok(())
    }

    fn post(&self, request: &[u8; 32], data: Vec<u8>) -> pqtlsn_mpc::error::Result<()> {
        let ixs = release_ixs(self.view.cluster.program_id, self.payer.address(), request, self.seat, data, self.priority_fee);
        let refused = |_| pqtlsn_mpc::error::MpcError::Protocol("posting the release");
        let tx = soltx::legacy(&ixs, &[&self.payer], &self.view.latest_blockhash().map_err(refused)?).map_err(refused)?;
        self.send(request, &tx, false)
    }

    /// The first post of a request's release carries its first `Open` when the pair fits one
    /// legacy transaction (1,221 bytes; with a priority fee's price instruction 1,233, one over, so
    /// then never) and the endpoints take it; any other post, or a refused pair, is the release
    /// alone ([`ChainReleaser::post`]).
    fn post_with_open(&self, request: &[u8; 32], data: Vec<u8>) -> pqtlsn_mpc::error::Result<()> {
        let first = self.sent_with_open.lock().map(|mut s| s.insert(*request)).unwrap_or(false);
        let pair = first
            .then(|| self.view.account(request).ok().flatten())
            .flatten()
            .and_then(|d| {
                release_and_open_ixs(self.view.cluster.program_id, self.payer.address(), request, self.seat, data.clone(), &d, self.priority_fee)
            })
            .and_then(|ixs| soltx::legacy(&ixs, &[&self.payer], &self.view.latest_blockhash().ok()?).ok());
        if let Some(tx) = pair {
            match self.send(request, &tx, true) {
                Ok(()) => return Ok(()),
                Err(e) => say("release_open_refused", &[("request", base58(request).into()), ("error", e.to_string().into())]),
            }
        }
        self.post(request, data)
    }
}

impl pqtlsn_mpc::chain::Releaser for ChainReleaser {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], sig: &[u8]) -> pqtlsn_mpc::error::Result<()> {
        let sig: &[u8; pqtlsn_sol_wire::jorts::SIG_LEN] = sig.try_into().map_err(|_| pqtlsn_mpc::error::MpcError::Malformed("release signature"))?;
        let mut d = vec![0u8; pqtlsn_sol_wire::ix::RELEASE_LEN];
        let n = pqtlsn_sol_wire::ix::release(&mut d, masked, sig).ok_or(pqtlsn_mpc::error::MpcError::Malformed("release"))?;
        d.truncate(n);
        self.post_with_open(request, d)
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
    slot: u64,
    root_key: &[u8; 64],
) -> Result<([u8; 32], Vec<Instruction>), String> {
    let created = st::created(genesis, pk, expiry, link_key_hash);
    let digest = st::digest(&pqtlsn_crypto::keccak::Keccak256, owner, &created).ok_or("CreateSeat bytes")?;
    let seat = pda(&[SEAT_SEED, &digest], program)?;
    let key = pda(&[KEY_SEED, &pk[..20], &pk[20..]], program)?;
    let mut d = vec![pqtlsn_sol_wire::ix::CREATE_SEAT];
    d.extend(created);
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
    ixs.extend(register_instructions(program, owner, &seat, quote, link_key_hash, endpoint, slot, root_key, 2)?);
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
    slot: u64,
    root_key: &[u8; 64],
    msg_ix: u16,
) -> Result<Vec<Instruction>, String> {
    let seat = *seat;
    let r = pqtlsn_attest::host::registration(quote, link_key_hash, endpoint, slot, root_key, msg_ix).map_err(|e| format!("the quote: {e:?}"))?;
    let ca = pda(&[wa::CA_SEED, &sha256(&r.pck_ca_key)], program)?;
    let precompile = Instruction { program: wa::SECP256R1_PROGRAM, accounts: vec![], data: r.precompile };
    let register = Instruction {
        program: *program,
        accounts: vec![
            AccountMeta::writable_signer(*owner),
            AccountMeta::writable(seat),
            AccountMeta::writable(pda(&[wa::ATTEST_SEED, &seat], program)?),
            AccountMeta::readonly(ca),
            AccountMeta::readonly(pda(&[wa::CRL_SEED, &wa::ROOT_ISSUER], program)?),
            AccountMeta::readonly(pda(&[wa::CRL_SEED, &ca], program)?),
            AccountMeta::readonly(pda(&[wa::TCB_SEED, &r.fmspc], program)?),
            AccountMeta::readonly(pda(&[wa::QE_SEED], program)?),
            AccountMeta::readonly(wa::SLOT_HASHES),
            AccountMeta::readonly(soltx::SYSTEM),
            AccountMeta::readonly(INSTRUCTIONS_SYSVAR),
        ],
        data: r.data,
    };
    Ok(vec![precompile, register])
}

/// How often a seat registers a fresh quote. The program accepts an attestation for two days
/// after its registration (`pqtlsn_sol_wire::attest`), so one missed round is not a lapse.
const REFRESH_EVERY: Duration = Duration::from_secs(12 * 3600);
/// How long a seat whose owner registers it from outside waits on one quote before it makes the
/// next: the program takes a quote only while the slot hash it binds is among the cluster's last
/// 512 (about 3.4 minutes).
const QUOTE_WINDOW: Duration = Duration::from_secs(150);

/// What registers this seat's attestation, at boot and again every [`REFRESH_EVERY`]: each time a
/// new quote, over the same keys and the newest slot hash the chain view shows.
struct Registrar {
    program: [u8; 32],
    genesis: [u8; 32],
    pk: [u8; 40],
    link_key_hash: [u8; 32],
    expiry: u64,
    seat: [u8; 32],
    attestation: [u8; 32],
    view: Arc<RpcChain>,
    device: Box<dyn QuoteDevice>,
    owner: Owner,
    payer: Arc<Keypair>,
    endpoint: String,
    /// `chain.priority_fee`, which registrations and renewals pay as releases do (review S9).
    priority_fee: u64,
    /// The `VALID_UNTIL` (Unix time) of the last registration this seat saw land; 0 before the
    /// first ([`Seat::end_with_the_key`] admits by it).
    valid_until: Arc<AtomicI64>,
}

/// The v1 configuration of a registration or renewal: [`soltx::V1Config::DEFAULT`] with the
/// seat's priority fee, if it pays one, as its releases carry it (review S9).
fn registration_config(priority_fee: u64) -> soltx::V1Config {
    soltx::V1Config { priority_fee: (priority_fee != 0).then_some(priority_fee), ..soltx::V1Config::DEFAULT }
}

/// The `VALID_UNTIL` of an attestation account's bytes.
fn valid_until_of(d: &[u8]) -> Option<i64> {
    use wa::attestation as at;
    (d.len() == at::LEN && d[..8] == at::MAGIC).then(|| i64::from_le_bytes(d[at::VALID_UNTIL..at::VALID_UNTIL + 8].try_into().expect("8 bytes")))
}

/// What a session itself may take, from its admission to the end of its last phase: the margin
/// [`lapse_margin`] allows it.
const SESSION_ALLOWANCE: Duration = Duration::from_secs(3600);

/// How long before its attestation's `VALID_UNTIL` an attested seat stops admitting sessions: a
/// session admitted now has posted its release, or given up, by the end of the session itself
/// ([`SESSION_ALLOWANCE`]), the wait for its commitment (`chain.timeout_s`) and the posting of the
/// release (`chain.timeout_s` again). It costs nothing while renewals land (each leaves some 36
/// hours).
fn lapse_margin(chain_timeout: Duration) -> Duration {
    SESSION_ALLOWANCE + 2 * chain_timeout
}

/// Whether an attestation valid until `valid_until` still counts `margin` after `now` (Unix
/// seconds).
fn counts_through(valid_until: i64, now: i64, margin: Duration) -> bool {
    now.saturating_add(i64::try_from(margin.as_secs()).unwrap_or(i64::MAX)) < valid_until
}

impl Registrar {
    /// One round: retried every [`REGISTER_RETRY`] until a registration made in this round shows
    /// (a refusal is logged with the program's reason each time: collateral not posted yet, or
    /// refused).
    fn until_registered(&self) {
        let mut first = true;
        while let Err(e) = self.attempt(first) {
            say("register_refused", &[("seat", base58(&self.seat).into()), ("error", e.into())]);
            first = false;
            std::thread::sleep(REGISTER_RETRY);
        }
        self.note_valid_until();
    }

    /// Read the landed registration's `VALID_UNTIL` into [`Registrar::valid_until`]: the chain
    /// view may show the new record a little after the landing, so it is read until it moves (for
    /// a renewal at most two minutes, and the next round reads it again; for the first
    /// registration until it is seen, since the seat admits nothing before).
    fn note_valid_until(&self) {
        let start = Instant::now();
        let first = self.valid_until.load(Ordering::SeqCst) == 0;
        loop {
            let seen = self.view.account(&self.attestation).ok().flatten().as_deref().and_then(valid_until_of);
            if let Some(v) = seen {
                if v > self.valid_until.load(Ordering::SeqCst) {
                    self.valid_until.store(v, Ordering::SeqCst);
                    say("attestation_valid_until", &[("seat", base58(&self.seat).into()), ("unix", v.to_string().into())]);
                    return;
                }
            }
            if !first && start.elapsed() > Duration::from_secs(120) {
                return;
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }

    /// Sign `ixs` as a v1 transaction (`signers[0]` paying) with [`registration_config`] and
    /// submit it until it lands.
    fn send(&self, ixs: &[Instruction], signers: &[&Keypair]) -> Result<soltx::Signed, String> {
        let tx = soltx::v1_with(ixs, signers, &self.view.latest_blockhash().map_err(err)?, &registration_config(self.priority_fee)).map_err(err)?;
        self.view.submit(&tx, soltx::SUBMIT_TIMEOUT).map_err(err)?;
        Ok(tx)
    }

    fn attempt(&self, print_quote: bool) -> Result<(), String> {
        let before = self.view.account(&self.attestation).map_err(err)?;
        let (slot, slot_hash) = self.view.slot_hash().map_err(err)?;
        let rd = pqtlsn_attest::binding::report_data(&HostSha, &self.program, &self.genesis, &self.pk, &self.link_key_hash, &slot_hash);
        let quote = self.device.quote(&rd)?;
        let q = Quote::parse(&quote).map_err(|e| format!("the quote: {e:?}"))?;
        if q.report_data() != rd {
            return Err("the quote's REPORTDATA is not this seat's".into());
        }
        let reg = |i| hex::encode(q.mr(i));
        use pqtlsn_attest::quote::td;
        let outside = matches!(self.owner, Owner::Address(_));
        let mut fields = vec![
            ("device", self.device.name().into()),
            ("measurement", hex::encode(pqtlsn_attest::binding::measurement(&HostSha, &q)).into()),
            ("mrtd", reg(td::MRTD).into()),
            ("rtmr0", reg(td::RTMR0).into()),
            ("rtmr1", reg(td::RTMR1).into()),
            ("rtmr2", reg(td::RTMR2).into()),
            ("slot", slot.into()),
            ("report_data", hex::encode(rd).into()),
            ("quote_sha256", hex::encode(sha256(&quote)).into()),
            // What the attestation account records as QUOTE_DIGEST (the header and TD report).
            ("quote_digest", hex::encode(sha256(q.signed)).into()),
        ];
        // The quote itself: once a round, and every time when the owner registers it from outside.
        if print_quote || outside {
            fields.push(("quote", hex::encode(&quote).into()));
        }
        say("quote", &fields);
        let owner = self.owner.address();
        let root = self.device.root_key();
        // The seat's account is made with its first registration, in the same transaction, so no
        // seat of this key exists unattested.
        let seat_exists = self.view.account(&self.seat).map_err(err)?.is_some();
        // A renewal: the record exists, and the program takes a fresh quote for it from any signer
        // when the evidence gives what the record holds (measurement, platform instance, link key,
        // root, endpoint). So a seat whose owner's keypair is outside renews by its fee payer
        // alone, and needs the operator for its first registration only.
        if let (true, true, Owner::Address(_)) = (seat_exists, before.is_some(), &self.owner) {
            let payer = self.payer.address();
            let ixs =
                register_instructions(&self.program, &payer, &self.seat, &quote, &self.link_key_hash, self.endpoint.as_bytes(), slot, &root, 1)?;
            let tx = self.send(&ixs, &[&self.payer])?;
            say(
                "registered",
                &[
                    ("seat", base58(&self.seat).into()),
                    ("slot", slot.into()),
                    ("by", "the fee payer (a renewal)".into()),
                    ("signature", base58(&tx.signature).into()),
                    ("tx_bytes", tx.bytes.len().into()),
                ],
            );
            return Ok(());
        }
        let ixs = if seat_exists {
            register_instructions(&self.program, &owner, &self.seat, &quote, &self.link_key_hash, self.endpoint.as_bytes(), slot, &root, 1)?
        } else {
            registration_instructions(
                &self.program,
                &self.genesis,
                &owner,
                &self.pk,
                self.expiry,
                &quote,
                &self.link_key_hash,
                self.endpoint.as_bytes(),
                slot,
                &root,
            )?
            .1
        };
        match &self.owner {
            Owner::Key(owner_key) => {
                let signers: Vec<&Keypair> = if self.payer.address() == owner { vec![owner_key] } else { vec![&self.payer, owner_key] };
                let tx = self.send(&ixs, &signers)?;
                let mut fields = vec![
                    ("seat", base58(&self.seat).into()),
                    ("slot", slot.into()),
                    ("signature", base58(&tx.signature).into()),
                    ("tx_bytes", tx.bytes.len().into()),
                ];
                // The quote the record's QUOTE_DIGEST is of, for anyone to fetch and compare: here
                // unless this round's `quote` line carried it.
                if !print_quote {
                    fields.push(("quote", hex::encode(&quote).into()));
                }
                say("registered", &fields);
                Ok(())
            }
            // The owner's keypair is not here: the operator registers this quote from another
            // machine while its slot hash is recent, and the round is done when the chain view
            // shows an attestation account written since (the program writes it only for a quote
            // binding this seat's key).
            Owner::Address(_) => {
                say(
                    "register_outside",
                    &[
                        ("seat", base58(&self.seat).into()),
                        ("within_s", QUOTE_WINDOW.as_secs().into()),
                        (
                            "command",
                            format!(
                                "pqtlsn-sol register-attested-seat --create --expiry {} --slot {slot} --program {} --genesis {} --pk {} --link-key-hash {} --quote <this quote> --owner <the owner's keypair> --endpoint {} --rpc <url>",
                                self.expiry,
                                base58(&self.program),
                                hex::encode(self.genesis),
                                hex::encode(self.pk),
                                hex::encode(self.link_key_hash),
                                // The record's endpoint must be the one this seat renews with.
                                if self.endpoint.is_empty() { "''" } else { &self.endpoint }
                            )
                            .into(),
                        ),
                    ],
                );
                let start = Instant::now();
                while start.elapsed() < QUOTE_WINDOW {
                    std::thread::sleep(Duration::from_secs(5));
                    if matches!(self.view.account(&self.attestation), Ok(now) if now.is_some() && now != before) {
                        say("registered", &[("seat", base58(&self.seat).into()), ("slot", slot.into()), ("by", "the owner, from outside".into())]);
                        return Ok(());
                    }
                }
                Err("the owner has not registered this quote; making a new one".into())
            }
        }
    }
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
    /// A test platform's [`TestKnobs::release_budget`]; `None` in every published image.
    release_budget: Option<usize>,
    /// The landed registration's `VALID_UNTIL` ([`Registrar::valid_until`]).
    valid_until: Arc<AtomicI64>,
    /// [`lapse_margin`] of the image's `chain.timeout_s`.
    lapse_margin: Duration,
}

fn root_files(ch: &serde_json::Value, image: Option<&Path>) -> Result<Option<Vec<Vec<u8>>>, String> {
    match ch.get("rpc_roots") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_array()
            .ok_or("chain.rpc_roots: a list of DER files")?
            .iter()
            .map(|f| {
                let f = f.as_str().ok_or("chain.rpc_roots: file names")?;
                // `image`: the files of an image being built, under its staged root.
                let at = image.map_or_else(|| PathBuf::from(f), |i| i.join(f.trim_start_matches('/')));
                std::fs::read(&at).map_err(|e| format!("{}: {e}", at.display()))
            })
            .collect::<Result<_, _>>()
            .map(Some),
    }
}

/// `chain.rpc_roots`: the DER root certificates the RPC endpoints' certificates must chain to, or
/// the compiled-in Mozilla roots when absent (an ordinary seat's choice; an ephemeral seat must pin
/// them, [`Plan::parse`]).
pub fn rpc_roots(ch: &serde_json::Value) -> Result<pqtlsn_tls::webpki::Roots, String> {
    Ok(root_files(ch, None)?.map_or(pqtlsn_tls::webpki::Roots::Mozilla, pqtlsn_tls::webpki::Roots::Custom))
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

/// Where an endpoint in the image's `chain.rpc` takes the provider's API key from the host
/// ([`HostInput::rpc_key`]): in its path or query, never in its host.
pub const RPC_KEY_SLOT: &str = "{rpc_key}";

/// What an ephemeral seat's configuration says, read and checked before any key is made: the
/// measured part of what the seat is. `seat/image/build.sh` runs the very binary it puts into an
/// image over that image's configuration (`pqtlsn notary-daemon --check-image`), so an image
/// whose daemon would stop at its own configuration is never built (review A2).
pub struct Plan {
    pub program: [u8; 32],
    /// Pinned: an endpoint's answer is never the source of which cluster this is.
    pub genesis: [u8; 32],
    /// `chain.rpc` as written: `https://` endpoints, each with at most one [`RPC_KEY_SLOT`].
    pub rpc: Vec<String>,
    /// The DER roots the endpoints' certificates must chain to. Never the general web roots.
    pub roots: Vec<Vec<u8>>,
    pub commitment: Commitment,
    pub expiry_slots: u64,
    /// `chain.priority_fee`: micro-lamports a compute unit for the seat's releases (0: none).
    pub priority_fee: u64,
    /// `chain.timeout_s`: how long a session waits for its commitment and posts its release.
    pub chain_timeout: Duration,
    pub journal_dir: PathBuf,
    pub host_input: Vec<String>,
    device: Box<dyn QuoteDevice>,
}

impl Plan {
    /// The plan of a configuration whose `identity` is `{"ephemeral": true, ...}`; `None` for any
    /// other identity. `image`: the staged root of an image being built, under which the files
    /// the configuration names are read (at boot, `None`).
    pub fn parse(c: &serde_json::Value, image: Option<&Path>) -> Result<Option<Self>, String> {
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
        for k in ["owner", "release_cmd", "settle_cmd", "release_dir"] {
            if ch.get(k).is_some() {
                return Err(format!("chain.{k}: an ephemeral seat takes its owner from the host and posts its releases itself"));
            }
        }
        let s = |k: &str| ch.get(k).and_then(|v| v.as_str()).ok_or_else(|| format!("chain.{k}"));
        let b58 = |k: &str| crate::b58_32(&format!("chain.{k}"), s(k)?);
        let (program, genesis) = (b58("program")?, b58("genesis")?);
        let rpc: Vec<String> = ch
            .get("rpc")
            .and_then(|v| v.as_array())
            .ok_or("chain.rpc: a list")?
            .iter()
            .map(|v| v.as_str().map(str::to_string).ok_or("chain.rpc: strings"))
            .collect::<Result<_, _>>()?;
        // One provider is the operator's choice, and then the seat's view of the chain is that
        // provider's word (the module's "chain view"); a second on the same host would add nothing,
        // and `RpcChain::new` refuses it.
        if rpc.is_empty() {
            return Err("chain.rpc: an ephemeral seat reads the chain from at least one https:// endpoint (there is no validator in a TD)".into());
        }
        for e in &rpc {
            let rest = e.strip_prefix("https://").ok_or("chain.rpc: an ephemeral seat reads https:// endpoints only")?;
            let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
            if authority.contains(['{', '}', '@', '?', '#'])
                || path.matches(RPC_KEY_SLOT).count() > 1
                || path.replace(RPC_KEY_SLOT, "").contains(['{', '}'])
            {
                return Err(format!("chain.rpc: {RPC_KEY_SLOT} stands once, in an endpoint's path or query, never in its host"));
            }
            // The configuration is in the published image: a provider's key written into it is
            // anyone's. A query value is the host's key or nothing, and no path segment is long
            // enough to be one.
            let (p, query) = path.split_once('?').unwrap_or((path, ""));
            let secret = |v: &str| v != RPC_KEY_SLOT && v.len() >= 16;
            if query.split('&').filter(|kv| !kv.is_empty()).any(|kv| kv.split_once('=').is_none_or(|(_, v)| v != RPC_KEY_SLOT))
                || p.split('/').any(secret)
            {
                return Err(format!(
                    "chain.rpc: an endpoint in a published image carries no key: write {RPC_KEY_SLOT} where the provider's key goes; the host gives it at boot"
                ));
            }
        }
        // Distinct hosts, and each endpoint well formed whatever the key.
        endpoints(&rpc, Some("k")).and_then(|e| {
            RpcChain::new(
                pqtlsn_mpc::chain::Cluster { program_id: program, genesis },
                &e.iter().map(String::as_str).collect::<Vec<_>>(),
                Commitment::Finalized,
            )
            .map_err(|e| format!("chain.rpc: {e}"))
        })?;
        let roots = root_files(ch, image)?
            .filter(|r| !r.is_empty())
            .ok_or("chain.rpc_roots: an ephemeral seat pins the roots its RPC endpoints' certificates chain to (DER files in the measured image), never the general web roots")?;
        pqtlsn_tls::webpki::Roots::Custom(roots.clone()).check().map_err(|e| format!("chain.rpc_roots: {e}"))?;
        let (_, chain_timeout, _) = chain_service(ch)?;
        let commitment = match ch.get("commitment").and_then(|v| v.as_str()) {
            None | Some("finalized") => Commitment::Finalized,
            Some("confirmed") => Commitment::Confirmed,
            Some(_) => return Err("chain.commitment".into()),
        };
        let expiry_slots = ch.get("seat_expiry_slots").map_or(Some(6_480_000), serde_json::Value::as_u64).ok_or("chain.seat_expiry_slots")?;
        let priority_fee =
            ch.get("priority_fee").map_or(Some(0), serde_json::Value::as_u64).ok_or("chain.priority_fee (micro-lamports a compute unit)")?;
        let journal_dir = PathBuf::from(id.get("journal_dir").and_then(|v| v.as_str()).unwrap_or(JOURNAL_DIR));
        let host_input: Vec<String> = match id.get("host_input") {
            None => vec!["gce-metadata:pqtlsn-host".into(), "fw_cfg:opt/pqtlsn/host".into()],
            Some(v) => v
                .as_array()
                .ok_or("identity.host_input")?
                .iter()
                .map(|x| x.as_str().map(str::to_string).ok_or("identity.host_input: strings"))
                .collect::<Result<_, _>>()?,
        };
        Ok(Some(Self {
            program,
            genesis,
            rpc,
            roots,
            commitment,
            expiry_slots,
            priority_fee,
            chain_timeout,
            journal_dir,
            host_input,
            device: quote_device(id)?,
        }))
    }

    /// The hosts the seat reads the chain from, as the image names them.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        self.rpc.iter().map(|e| e.trim_start_matches("https://").split(['/', ':']).next().unwrap_or("").to_ascii_lowercase()).collect()
    }

    /// What the image pins of the chain view, and what follows from it: one line for the console
    /// at boot and for `--check-image`. It names hosts and root hashes, never an endpoint's path.
    #[must_use]
    pub fn chain_view_fields(&self) -> Vec<(&'static str, pqtlsn_mpc::daemon::LogValue)> {
        let trust = if self.rpc.len() == 1 {
            "one RPC provider: what this seat sees of the chain is that provider's word (Solana has no light client)"
        } else {
            "the RPC providers must agree: what this seat sees of the chain is what all of them say (Solana has no light client)"
        };
        vec![
            ("program", base58(&self.program).into()),
            ("genesis", base58(&self.genesis).into()),
            ("providers", self.rpc.len().into()),
            ("hosts", self.hosts().join(",").into()),
            ("pinned_roots_sha256", self.roots.iter().map(|r| hex::encode(sha256(r))).collect::<Vec<_>>().join(",").into()),
            ("rpc_key_from_host", yes(self.rpc.iter().any(|e| e.contains(RPC_KEY_SLOT)))),
            ("quote_device", self.device.name().into()),
            ("trust", trust.into()),
        ]
    }
}

/// `templates` with the host's key at each [`RPC_KEY_SLOT`]. An error never repeats the key.
fn endpoints(templates: &[String], key: Option<&str>) -> Result<Vec<String>, String> {
    templates
        .iter()
        .map(|t| match (t.contains(RPC_KEY_SLOT), key) {
            (false, _) => Ok(t.clone()),
            (true, Some(k)) => Ok(t.replace(RPC_KEY_SLOT, k)),
            (true, None) => Err(format!("the image's RPC endpoint takes a key from the host ({RPC_KEY_SLOT}) and the host gave no rpc_key")),
        })
        .collect()
}

impl Seat {
    /// The seat of a configuration whose `identity` is `{"ephemeral": true, ...}`: keys made here,
    /// the quote, the registration. `None` for any other identity.
    pub fn from_config(c: &serde_json::Value) -> Result<Option<Self>, String> {
        let Some(plan) = Plan::parse(c, None)? else { return Ok(None) };
        let knobs = test_knobs(c.get("identity").ok_or("identity")?)?;
        if !in_memory(&plan.journal_dir)? {
            return Err(format!("identity.journal_dir {}: not a tmpfs; the journal lives in guest memory only", plan.journal_dir.display()));
        }
        let (program, genesis) = (plan.program, plan.genesis);
        say("chain_view", &plan.chain_view_fields());

        // 1. The keys, from the TD's own randomness, in memory only.
        let (mldsa_seed, jorts_seed) = (pqtlsn_crypto::rng::os_seed(), pqtlsn_crypto::rng::os_seed());
        let mldsa = pqtlsn_crypto::mldsa::SigningKey::from_seed(&mldsa_seed);
        let jkey = jorts_key_from_seed(&jorts_seed);
        let pk = jkey.public_key();
        let journal = plan.journal_dir.join(format!("jorts-{}.journal", hex::encode(&pk[..16])));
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

        // 2. What the host gives: the owner, the fee payer, the RPC key, the endpoint hint. Read
        //    before the chain, because the provider's key is among them.
        let (host, rpc) = loop {
            match HostInput::read(&plan.host_input).and_then(|h| endpoints(&plan.rpc, h.rpc_key.as_deref()).map(|e| (h, e))) {
                Ok(x) => break x,
                Err(e) => {
                    say("host_input_missing", &[("error", e.into())]);
                    std::thread::sleep(REGISTER_RETRY);
                }
            }
        };
        let owner = host.owner.address();
        say(
            "host_input",
            &[
                ("owner", base58(&owner).into()),
                ("owner_key_in_the_seat", yes(matches!(host.owner, Owner::Key(_)))),
                ("payer", base58(&host.payer.address()).into()),
                ("rpc_key", if host.rpc_key.is_some() { "given (not shown)" } else { "none" }.into()),
                ("endpoint", host.endpoint.clone().into()),
            ],
        );

        // 3. The chain, read from inside, at the cluster the image pins, under the roots it pins.
        let view = Arc::new(
            RpcChain::new(
                pqtlsn_mpc::chain::Cluster { program_id: program, genesis },
                &rpc.iter().map(String::as_str).collect::<Vec<_>>(),
                plan.commitment,
            )
            .map_err(err)?
            .with_roots(&pqtlsn_tls::webpki::Roots::Custom(plan.roots.clone())),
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

        // The firmware's event log (ACPI CCEL, a TD's TCG2 log): the events RTMR0..2 were extended
        // with, so anyone can recompute the registers a quote reports from what booted
        // (`seat/image/eventlog.py`). The log area is 0xFF past its last event.
        if let Ok(log) = std::fs::read(CCEL_LOG) {
            let n = log.iter().rposition(|&b| b != 0xff).map_or(0, |i| i + 1);
            say("event_log", &[("ccel", hex::encode(&log[..n]).into()), ("bytes", n.into())]);
        }

        // 4. The seat's account, and its registration: a quote over this seat's keys and a recent
        //    slot hash, in one owner-signed transaction, and again every [`REFRESH_EVERY`].
        let expiry = slot + plan.expiry_slots;
        let created = st::created(&genesis, &pk, expiry, &link_key_hash);
        let digest = st::digest(&pqtlsn_crypto::keccak::Keccak256, &owner, &created).ok_or("CreateSeat bytes")?;
        let seat = pda(&[SEAT_SEED, &digest], &program)?;
        say(
            "seat",
            &[
                ("seat", base58(&seat).into()),
                ("owner", base58(&owner).into()),
                ("payer", base58(&host.payer.address()).into()),
                ("expiry_slot", expiry.into()),
            ],
        );
        let payer = Arc::new(host.payer);
        let valid_until = Arc::new(AtomicI64::new(0));
        let registrar = Registrar {
            program,
            genesis,
            pk,
            link_key_hash,
            expiry,
            seat,
            attestation: pda(&[wa::ATTEST_SEED, &seat], &program)?,
            view: view.clone(),
            device: plan.device,
            owner: host.owner,
            payer: payer.clone(),
            endpoint: host.endpoint,
            priority_fee: plan.priority_fee,
            valid_until: valid_until.clone(),
        };
        registrar.until_registered();
        let every = knobs.refresh.unwrap_or(REFRESH_EVERY);
        let _ = std::thread::Builder::new().name("attestation".into()).spawn(move || loop {
            std::thread::sleep(every);
            registrar.until_registered();
        });
        let releaser =
            Arc::new(ChainReleaser { view: view.clone(), payer, seat, priority_fee: plan.priority_fee, sent_with_open: Default::default() });
        Ok(Some(Self {
            identity,
            view,
            owner,
            clock,
            releaser,
            release_budget: knobs.release_budget,
            valid_until,
            lapse_margin: lapse_margin(plan.chain_timeout),
        }))
    }

    /// A TD seat's key signs a fixed number of releases and is never rotated, so the seat ends
    /// with it, in this order (review A7): `admission` admits a session only while the key has a
    /// release left for it and for every session already admitted; once the last is signed no
    /// session is admitted; the sessions in flight finish (each posts its release until the seat's
    /// chain view shows it, and answers its prover); then the process exits and the VM powers off.
    /// Nor is a session admitted while the seat's attestation would lapse before its release lands
    /// ([`lapse_margin`], review S8): the program refuses an attested seat's release after its
    /// registration's `VALID_UNTIL` (the seat account's `ATTESTED_UNTIL` holds the same time), so
    /// the session would be worked for nothing. Admission resumes when a renewal lands.
    pub fn end_with_the_key(&self, admission: &Arc<pqtlsn_mpc::daemon::Admission>) {
        let (valid_until, margin) = (self.valid_until.clone(), self.lapse_margin);
        admission.bound_by_attestation(move || {
            let now =
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            counts_through(valid_until.load(Ordering::SeqCst), now, margin)
        });
        let left = {
            let id = self.identity.clone();
            let of_key = move || id.jorts.as_ref().map_or(0, |j| j.releases_left() as usize);
            // A test platform's budget: what is left of it after the releases signed since now.
            let (at_start, budget) = (of_key(), self.release_budget);
            move || {
                let left = of_key();
                budget.map_or(left, |b| left.min(b.saturating_sub(at_start - left.min(at_start))))
            }
        };
        admission.bound_by_releases(left.clone());
        let admission = admission.clone();
        let _ = std::thread::Builder::new().name("leaves".into()).spawn(move || {
            let mut told = false;
            loop {
                // Told before stopped, even when the last release lands within one poll.
                if !told && left() == 0 {
                    told = true;
                    say(
                        "last_release_signed",
                        &[
                            ("in_flight", admission.in_use().0.into()),
                            ("action", "no session is admitted; the releases in flight finish, then this seat stops".into()),
                        ],
                    );
                }
                if admission.finished() {
                    say(
                        "stopped",
                        &[("why", "the key's last release landed or its window passed; a seat in a TD never rotates: boot a new one".into())],
                    );
                    std::process::exit(0);
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
    }

    /// The daemon's chain-ordered service for this seat ([`chain_service`]; `release_dir` is not
    /// used: releases are posted from memory).
    pub fn chain_seat(&self, ch: &serde_json::Value) -> Result<pqtlsn_mpc::chain::ChainSeat, String> {
        let (poll, timeout, min_seat_fee) = chain_service(ch)?;
        Ok(pqtlsn_mpc::chain::ChainSeat {
            view: self.view.clone() as Arc<dyn ChainView>,
            poll,
            timeout,
            releaser: Some(self.releaser.clone()),
            owner: self.owner,
            min_seat_fee,
        })
    }
}

/// `chain.poll_ms`, `chain.timeout_s` and `chain.min_seat_fee`: how often a session looks for its
/// request's commitment, how long it waits for it, and the least fee the seat serves for.
fn chain_service(ch: &serde_json::Value) -> Result<(Duration, Duration, u64), String> {
    let num = |k: &str, d: u64| ch.get(k).map_or(Some(d), serde_json::Value::as_u64).ok_or_else(|| format!("chain.{k}"));
    Ok((Duration::from_millis(num("poll_ms", 500)?), Duration::from_secs(num("timeout_s", 300)?), num("min_seat_fee", 0)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review M3: the largest release (`Release`: tag, masked secret, Everyday80 signature) still
    /// fits one legacy transaction with the compute budget that carries the priority fee.
    #[test]
    fn a_release_with_a_priority_fee_fits_a_legacy_transaction() {
        let payer = Keypair::from_seed(&[1; 32]);
        let data = vec![0u8; pqtlsn_sol_wire::ix::RELEASE_LEN];
        for fee in [0, 7_772] {
            let ixs = release_ixs([9; 32], payer.address(), &[2; 32], [3; 32], data.clone(), fee);
            assert_eq!(ixs.len(), if fee == 0 { 1 } else { 3 });
            let tx = soltx::legacy(&ixs, &[&payer], &[0; 32]).expect("within 1,232 bytes");
            assert!(tx.bytes.len() <= 1_232, "{}", tx.bytes.len());
        }
    }

    /// D4a: the release carries the request's first `Open` in one legacy transaction under the
    /// 1.4M compute-unit limit (1,221 bytes); with a priority fee's price instruction the pair is
    /// one byte over, and the seat posts the release alone. A request with no buffer gets the
    /// release alone.
    #[test]
    fn the_release_carries_the_first_open() {
        use pqtlsn_sol_wire::account::request as rq;
        let payer = Keypair::from_seed(&[1; 32]);
        let data = vec![0u8; pqtlsn_sol_wire::ix::RELEASE_LEN];
        let mut d = vec![0u8; rq::BUFFER + 32];
        d[rq::N_QUERIES] = 1;
        assert!(release_and_open_ixs([9; 32], payer.address(), &[2; 32], [3; 32], data.clone(), &d, 0).is_none(), "no buffer");
        d[rq::BUFFER..].copy_from_slice(&[4; 32]);
        for fee in [0, 7_772] {
            let ixs = release_and_open_ixs([9; 32], payer.address(), &[2; 32], [3; 32], data.clone(), &d, fee).unwrap();
            assert_eq!(ixs.len(), if fee == 0 { 3 } else { 4 });
            let open = ixs.last().unwrap();
            assert_eq!(open.data, pqtlsn_sol_wire::ix::open(pqtlsn_sol_wire::ix::open_budget_after_release(1)));
            assert_eq!(open.accounts[2].address, [4; 32]);
            match soltx::legacy(&ixs, &[&payer], &[0; 32]) {
                Ok(tx) => assert_eq!((fee, tx.bytes.len()), (0, 1_221)),
                Err(e) => assert_eq!((fee, e), (7_772, soltx::TxError::Build("a legacy transaction over 1,232 bytes"))),
            }
        }
    }

    /// The one transaction a TD seat registers with is the bytes `sol/client` builds for the same
    /// instructions: same accounts in the same order, the precompile pointing at instruction 2.
    #[cfg(feature = "test-quote-device")]
    #[test]
    fn registration_matches_the_client_layout() {
        let (q, _) = pqtlsn_attest::test_pki::make(&pqtlsn_attest::test_pki::Spec::default());
        let (program, genesis, owner, pk) = ([7u8; 32], [8u8; 32], [9u8; 32], [5u8; 40]);
        let (seat, ixs) =
            registration_instructions(&program, &genesis, &owner, &pk, 1000, &q, &[3; 32], b"seat.example:47910", 77, &pqtlsn_attest::TEST_ROOT_KEY)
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
            registration_instructions(&program, &genesis, &b.address(), &pk, 1000, &q, &[3; 32], b"", 77, &pqtlsn_attest::TEST_ROOT_KEY).unwrap().1;
        let tx = soltx::v1(&ixs2, &[&a, &b], &[0; 32]).unwrap();
        assert!(tx.bytes.len() <= soltx::V1_MAX);
        // With the priority fee it pays (review S9): 8 bytes more, still one transaction.
        let paid = soltx::v1_with(&ixs2, &[&a, &b], &[0; 32], &registration_config(10_000)).unwrap();
        assert_eq!(paid.bytes.len(), tx.bytes.len() + 8);
    }

    /// Review S9: a registration or renewal carries the image's priority fee in its v1 header, as
    /// a release carries it in its compute budget; none when the image sets none.
    #[test]
    fn a_registration_pays_the_priority_fee_releases_pay() {
        let payer = Keypair::from_seed(&[1; 32]);
        let ix = Instruction { program: [9; 32], accounts: vec![AccountMeta::writable_signer(payer.address())], data: vec![1, 2, 3] };
        for fee in [0u64, 10_000] {
            let tx = soltx::v1_with(std::slice::from_ref(&ix), &[&payer], &[0; 32], &registration_config(fee)).unwrap();
            // Version byte, header (3), configuration mask (4), blockhash, instruction and key
            // counts, keys, then the priority fee if the mask says so.
            let m = &tx.bytes;
            let mask = u32::from_le_bytes(m[4..8].try_into().unwrap());
            assert_eq!(mask & 0b11 == 0b11, fee != 0, "fee {fee}");
            assert_eq!(mask & 0b1100, 0b1100, "the compute-unit and loaded-accounts limits as before");
            if fee != 0 {
                let at = 42 + 32 * usize::from(m[41]);
                assert_eq!(u64::from_le_bytes(m[at..at + 8].try_into().unwrap()), fee);
            }
        }
    }

    /// Review S8: the seat reads its attestation's `VALID_UNTIL`, and admits a session only while
    /// it still counts when a session admitted now has posted its release.
    #[test]
    fn an_attestation_counts_for_admission_until_the_margin() {
        use wa::attestation as at;
        let mut d = vec![0u8; at::LEN];
        d[..8].copy_from_slice(&at::MAGIC);
        d[at::VALID_UNTIL..at::VALID_UNTIL + 8].copy_from_slice(&1_000_000i64.to_le_bytes());
        assert_eq!(valid_until_of(&d), Some(1_000_000));
        assert_eq!(valid_until_of(&d[..at::LEN - 1]), None, "not an attestation account");
        d[0] ^= 1;
        assert_eq!(valid_until_of(&d), None, "another magic");
        // The default `chain.timeout_s` (300 s): an hour for the session, then 600 s.
        let margin = lapse_margin(Duration::from_secs(300));
        assert_eq!(margin, Duration::from_secs(4_200));
        assert!(counts_through(1_000_000, 1_000_000 - 4_201, margin));
        assert!(!counts_through(1_000_000, 1_000_000 - 4_200, margin), "inside the margin");
        assert!(!counts_through(0, 1_765_000_000, margin), "before the first registration is seen");
    }

    fn keypair_json(seed: u8) -> (Keypair, String) {
        let k = Keypair::from_seed(&[seed; 32]);
        let mut bytes = vec![seed; 32];
        bytes.extend(k.address());
        (k, serde_json::to_string(&bytes).unwrap())
    }

    /// What the host gives is the owner (keypair or address), the fee payer, the provider's key
    /// and the endpoint hint, and nothing else; a refusal never repeats what was given.
    #[test]
    fn the_host_gives_four_things_and_nothing_else() {
        let (k, arr) = keypair_json(4);
        let h = HostInput::parse(&format!(r#"{{"owner":{arr},"payer":{arr},"endpoint":"10.0.2.15:47910"}}"#)).unwrap();
        assert!(matches!(h.owner, Owner::Key(_)));
        assert_eq!(h.owner.address(), k.address());
        assert_eq!((h.endpoint.as_str(), h.rpc_key), ("10.0.2.15:47910", None));
        // The owner's address alone: its keypair stays out of the VM.
        let addr = base58(&k.address());
        let h = HostInput::parse(&format!(r#"{{"owner":"{addr}","payer":{arr},"rpc_key":"3f2a-Key_9"}}"#)).unwrap();
        assert!(matches!(h.owner, Owner::Address(a) if a == k.address()));
        assert_eq!(h.rpc_key.as_deref(), Some("3f2a-Key_9"));
        assert!(HostInput::parse(&format!(r#"{{"owner":{arr}}}"#)).is_err(), "no payer");
        assert!(HostInput::parse(&format!(r#"{{"payer":{arr}}}"#)).is_err(), "no owner");
        // Nothing else is read: no configuration rides in beside the four.
        for extra in
            [r#""chain":{"rpc":["https://evil.example"]}"#, r#""servers":["evil.example"]"#, r#""program":"x""#, r#""rpc":"https://evil.example""#]
        {
            let e = HostInput::parse(&format!(r#"{{"owner":{arr},"payer":{arr},{extra}}}"#)).err().expect(extra);
            assert!(e.contains("nothing else"), "{e}");
        }
        // A key that could leave the path or query it is put into, or name another host.
        for bad in [
            "",
            "a/b",
            "k@evil.example",
            "k?x=1",
            "k#f",
            "k&cluster=devnet",
            "a b",
            "k\r\nHost: evil.example",
            "%2f",
            "k.evil.example",
            &"k".repeat(129),
        ] {
            let text =
                serde_json::json!({"owner": addr, "payer": serde_json::from_str::<serde_json::Value>(&arr).unwrap(), "rpc_key": bad}).to_string();
            let e = HostInput::parse(&text).err().unwrap_or_else(|| panic!("accepted rpc_key {bad:?}"));
            assert!(bad.len() < 3 || !e.contains(bad), "the refusal repeats the key: {e}");
        }
        let e = HostInput::parse(r#"{"owner":"SECRETSECRET","payer":[1,2,3]}"#).err().unwrap();
        assert!(!e.contains("SECRET"), "{e}");
    }

    /// Review A2: what `seat/image/build.sh` asks of the binary it puts into an image
    /// (`notary-daemon --check-image`) is the daemon's whole reading of the image's configuration,
    /// so no image is built whose daemon would stop at it after boot. Every deployment in the
    /// tree passes it (one without a program yet is refused for that alone).
    #[test]
    fn an_image_is_checked_by_the_daemons_own_reading_of_its_configuration() {
        let deployments = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../seat/image/deployments"));
        let scratch = std::env::temp_dir().join(format!("pqtlsn-image-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        let mut seen = 0;
        for d in std::fs::read_dir(deployments).unwrap().map(|d| d.unwrap().path()).filter(|d| d.is_dir()) {
            // The staged root, as build.sh lays it out.
            let stage = scratch.join(d.file_name().unwrap());
            std::fs::create_dir_all(stage.join("etc/pqtlsn/rpc-roots")).unwrap();
            for r in std::fs::read_dir(d.join("rpc-roots")).unwrap().map(|r| r.unwrap().path()) {
                std::fs::copy(&r, stage.join("etc/pqtlsn/rpc-roots").join(r.file_name().unwrap())).unwrap();
            }
            let config = d.join("seat.json");
            let c: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
            let checked = crate::daemon(config.to_str().unwrap(), Some(&stage));
            if c["chain"]["program"] == "" {
                assert!(checked.unwrap_err().contains("chain.program"), "{}", d.display());
                continue;
            }
            checked.unwrap_or_else(|e| panic!("{}: {e}", d.display()));
            seen += 1;
            // The same configuration with a part the attested seat's own plan does not read gone
            // wrong: the daemon would have made its keys and registered before it stopped there.
            let wrong = |edit: &dyn Fn(&mut serde_json::Value)| {
                let mut c = c.clone();
                edit(&mut c);
                let f = stage.join("wrong.json");
                std::fs::write(&f, c.to_string()).unwrap();
                crate::daemon(f.to_str().unwrap(), Some(&stage)).expect_err("refused")
            };
            assert!(wrong(&|c| c["limits"]["puzzle_bits"] = "eighteen".into()).contains("puzzle_bits"));
            assert!(wrong(&|c| c["engines"] = serde_json::json!(["asymetric"])).contains("engines"));
            assert!(wrong(&|c| c["deadlines_s"]["idle"] = (-1).into()).contains("idle"));
            assert!(wrong(&|c| c["chain"]["timeout_s"] = "long".into()).contains("chain.timeout_s"));
            assert!(wrong(&|c| c["roots"] = serde_json::json!(["/etc/pqtlsn/none.der"])).contains("none.der"));
            assert!(wrong(&|c| c["log"] = "/var/log/seat.log".into()).contains("no disk"));
            assert!(wrong(&|c| c["identity"] = serde_json::json!({"seed_file": "/etc/seed"})).contains("not an attested seat"));
        }
        assert!(seen >= 2, "the devnet deployments");
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    /// The roots each deployment pins are the ones its provider's certificate chains to today,
    /// by this crate's own TLS client: under them the provider answers (HTTP, whatever it says
    /// to a caller without a key); under another deployment's roots its certificate is refused.
    /// Run it before a release: `cargo test -p pqtlsn-cli --bin pqtlsn pinned_roots -- --ignored`.
    #[test]
    #[ignore = "network: reads each deployment's RPC host"]
    fn the_pinned_roots_are_the_providers() {
        let deployments = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../seat/image/deployments"));
        let roots_of = |d: &str| -> Vec<Vec<u8>> {
            let mut files: Vec<_> = std::fs::read_dir(deployments.join(d).join("rpc-roots")).unwrap().map(|r| r.unwrap().path()).collect();
            files.sort();
            files.iter().map(|f| std::fs::read(f).unwrap()).collect()
        };
        // What the TLS client says of a server whose certificate does not chain to the roots.
        const NOT_VERIFIED: &str = "the server flight does not verify";
        let hears = |endpoint: &str, roots: Vec<Vec<u8>>| -> String {
            let cluster = pqtlsn_mpc::chain::Cluster { program_id: [7; 32], genesis: [8; 32] };
            let view = RpcChain::new(cluster, &[endpoint], Commitment::Finalized).unwrap().with_roots(&pqtlsn_tls::webpki::Roots::Custom(roots));
            // Never Ok: the genesis is not the cluster's. What matters is how far it got.
            view.slot().map_or_else(|e| e.to_string(), |s| format!("slot {s}"))
        };
        for (d, other) in [("mainnet", "devnet-public"), ("devnet", "devnet-public"), ("devnet-public", "mainnet")] {
            let c: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(deployments.join(d).join("seat.json")).unwrap()).unwrap();
            for e in c["chain"]["rpc"].as_array().unwrap() {
                let e = e.as_str().unwrap().replace(RPC_KEY_SLOT, "none");
                let (pinned, wrong) = (hears(&e, roots_of(d)), hears(&e, roots_of(other)));
                println!("{d} {}: pinned roots: {pinned} | {other}'s roots: {wrong}", e.split('?').next().unwrap());
                // Under the pinned roots the handshake completes and the provider answers: an HTTP
                // status for the key it does not know, or another cluster's genesis.
                assert!(!pinned.contains(NOT_VERIFIED), "{d} {e}: {pinned}");
                assert!(wrong.contains(NOT_VERIFIED), "{d} {e}: {wrong}");
            }
        }
    }

    fn seat_config(rpc: &[&str], roots: Option<&[&str]>) -> serde_json::Value {
        let mut chain = serde_json::json!({
            "rpc": rpc, "commitment": "finalized",
            "program": base58(&[7; 32]), "genesis": base58(&[8; 32]),
        });
        if let Some(r) = roots {
            chain["rpc_roots"] = serde_json::json!(r);
        }
        serde_json::json!({"identity": {"ephemeral": true}, "chain": chain})
    }

    /// Review A1: exactly one RPC provider is a configuration the attested seat accepts, and
    /// what follows is said in what it logs; its provider's certificate is judged under roots
    /// pinned in the image, never the general web roots; the provider's key is not in the image.
    #[test]
    fn one_rpc_provider_under_pinned_roots_is_an_attested_seats_plan() {
        let image = std::env::temp_dir().join(format!("pqtlsn-plan-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        std::fs::create_dir_all(image.join("etc/pqtlsn/rpc-roots")).unwrap();
        let root: &[u8] = include_bytes!("../../../seat/image/deployments/mainnet/rpc-roots/isrg-root-x1.der");
        std::fs::write(image.join("etc/pqtlsn/rpc-roots/a.der"), root).unwrap();
        std::fs::write(image.join("etc/pqtlsn/rpc-roots/junk.der"), b"not a certificate").unwrap();
        let roots: &[&str] = &["/etc/pqtlsn/rpc-roots/a.der"];
        let one = "https://mainnet.helius-rpc.com/?api-key={rpc_key}";
        let plan = Plan::parse(&seat_config(&[one], Some(roots)), Some(&image)).unwrap().expect("ephemeral");
        assert_eq!(plan.hosts(), ["mainnet.helius-rpc.com"]);
        assert_eq!(plan.roots, [root.to_vec()]);
        let line = pqtlsn_mpc::daemon::log_line("chain_view", &plan.chain_view_fields());
        assert!(line.contains(r#""providers":1"#) && line.contains("that provider's word"), "{line}");
        assert!(line.contains(&hex::encode(sha256(root))), "{line}");
        assert!(!line.contains("api-key") && !line.contains("rpc_key}"), "the console names hosts, never an endpoint's path: {line}");
        // The key is the host's, at boot; without it the seat reads nothing.
        assert_eq!(endpoints(&plan.rpc, Some("K9")).unwrap(), ["https://mainnet.helius-rpc.com/?api-key=K9"]);
        assert!(endpoints(&plan.rpc, None).is_err());
        // Two providers are still a plan, and say so.
        let two = Plan::parse(&seat_config(&[one, "https://rpc.example.org"], Some(roots)), Some(&image)).unwrap().unwrap();
        assert!(pqtlsn_mpc::daemon::log_line("chain_view", &two.chain_view_fields()).contains("must agree"));

        let refused = |rpc: &[&str], roots: Option<&[&str]>| Plan::parse(&seat_config(rpc, roots), Some(&image)).err().expect("refused");
        // Not pinned: the general web roots (any CA of some 140) are never an attested seat's.
        assert!(refused(&[one], None).contains("pins the roots"));
        assert!(refused(&[one], Some(&[])).contains("pins the roots"));
        assert!(refused(&[one], Some(&["/etc/pqtlsn/rpc-roots/missing.der"])).contains("missing.der"));
        assert!(refused(&[one], Some(&["/etc/pqtlsn/rpc-roots/junk.der"])).contains("unusable trust anchor"));
        assert!(refused(&[], Some(roots)).contains("at least one"));
        assert!(refused(&["http://127.0.0.1:8899"], Some(roots)).contains("https://"));
        // A second endpoint of the same provider checks nothing the first does not.
        assert!(refused(&[one, "https://mainnet.helius-rpc.com/other"], Some(roots)).contains("distinct hosts"));
        // A key written into the image is recoverable from the published image.
        for e in [
            "https://mainnet.helius-rpc.com/?api-key=3f2a9c1e-77aa-4c1b-9d2e-0123456789ab",
            "https://rpc.example.org/v2/abcdefghijklmnopqrstuvwx",
            "https://h.example/?k",
        ] {
            assert!(refused(&[e], Some(roots)).contains("carries no key"), "{e}");
        }
        // The host's key never chooses the host.
        for e in [
            "https://{rpc_key}.helius-rpc.com/",
            "https://{rpc_key}/",
            "https://h.example/{rpc_key}/{rpc_key}",
            "https://h.example/{other}",
            "https://u@h.example/",
        ] {
            assert!(refused(&[e], Some(roots)).contains("never in its host"), "{e}");
        }
        std::fs::remove_dir_all(&image).unwrap();
    }
}
