//! The seat inside an Intel TDX trust domain: `pqtlsn-sol seat run <name>` of a seat entry with an
//! `attested` table (`seat/image/deployments/<name>/profiles.toml`, `[<profile>.seats.attested]`).
//! At start, inside the TD:
//!
//! 1. it draws two 32-byte seeds from `getrandom` (RDRAND/RDSEED-backed in a TD, with
//!    `random.trust_cpu=on`): the ML-DSA-87 link key and the Jorts key. Nothing is sealed or written
//!    but the Jorts leaf journal and the release journal (each endorsed session's token and masked
//!    secret), which must be on a tmpfs (guest memory) and live for this boot only. A reboot is a
//!    new key and a new seat account; the old key is gone with the memory that held it, so a host
//!    has no journal to roll back under a key that still exists. A seat process that restarts
//!    inside the same boot releases what an earlier one endorsed ([`Seat::recovery`]);
//! 2. it reads the chain itself, over TLS from inside, from the profile's RPC endpoints (one
//!    provider, or several on distinct hosts whose answers must then agree), under the certificate
//!    roots pinned in the measured image (`attested.rpc_roots`, required: never the general web
//!    roots), and checks that they serve the cluster whose genesis the profile pins;
//! 3. it asks the platform for a quote over `pqtlsn_attest::binding::report_data` of the program,
//!    the genesis, its Jorts key and the Keccak-256 of its link key ([`QuoteDevice`]);
//! 4. it is registered in ONE v1 transaction (`CreateSeat`, the secp256r1 precompile instruction,
//!    `RegisterAttestedSeat`, built by [`crate::attest::register_seat`]): sent by the seat itself
//!    when the host gave it the owner's keypair, or by the operator from another machine with the
//!    quote the seat prints when the host gave only the owner's address ([`Owner`]). Every 12 hours
//!    it registers a fresh quote over a recent slot hash (an attestation counts for two days): a
//!    renewal the fee payer alone signs;
//! 5. it serves, endorsing each session's statement, posting its releases and settling its fees
//!    itself ([`crate::seat`]). Its key signs one endorsement per session, a fixed number in all,
//!    and is never rotated: a session is admitted only while an endorsement is left for it, and
//!    when the last is signed the seat admits nothing more, finishes the sessions in flight and
//!    stops for good ([`Seat::end_with_the_key`]); the image's supervisor then starts a successor,
//!    a new identity with fresh keys and a new seat account. Each release token is drawn in the TD
//!    and leaves it only in that session's release.
//!
//! One TD may run several such seats (`crate::image`): each its own process, its own keys, quote,
//! registration, journal directory and port, started by `pqtlsn-sol seat supervise`.
//!
//! # What the guest reads that is not measured
//!
//! Everything else the seat runs or reads is in the measured image (the UKI: kernel, command
//! line, initrd with this binary, its profiles file and the pinned roots). What is not measured,
//! and so is the host's to choose, is exactly this:
//!
//! | Input | How it enters | A host that substitutes it can |
//! |---|---|---|
//! | the owner (address, or keypair) | [`HostInput`] | make another key the seat's owner: that key gets the seat's fees and may close or expire the seat. It is the operator's own choice of owner; a consumer's acceptance does not name the owner |
//! | the fee payer keypair | [`HostInput`] | pay the seat's transaction fees from another account, or from an empty one (the seat's releases do not land: liveness) |
//! | the RPC provider's API key | [`HostInput`], put where an endpoint in the profile says `{rpc_key}` | use another account at the SAME provider host (the host and the roots are in the image), or a refused one (the seat reads nothing: liveness). The key is in no image and no log |
//! | the endpoint hint | [`HostInput`] | advertise another `host:port` in the attestation account; whoever answers there must still hold the attested link key |
//! | the DHCP lease, DNS answers, every packet | the kernel and `udhcpc` (`/init`) | choose where the seat's connections go: TLS under the pinned roots (the RPC provider) or the notarized server's certificate decides who is believed, so this is liveness |
//! | the clock | kvmclock / RTC | nothing past [`MAX_SKEW_S`]: see Time below |
//!
//! None of them is needed for the seat's safety: the seat's keys are made inside and never leave,
//! the seat endorses only a session it served and releases only for its own commitment as its
//! chain view shows it, and a consumer accepts a
//! seat by its measurement and its attested key, never by its owner, payer or address. The vTPM's
//! PCRs and the firmware's event log are read only to be printed. Any field in the host's input
//! other than these four is refused.
//!
//! With the owner's keypair the host can: close the seat or end its key (`CloseSeat`,
//! `ExpireSeat`), which stops its releases and leaves the answers it gave attested; receive its
//! seat fees (paid to the owner's token account at `Settle`); renew its attestation with another
//! endpoint hint. It can **not** endorse a statement, release a request, read or replace the
//! seat's keys or tokens, rotate the
//! seat to another key, or make the seat's attestation name another TD: the Jorts and ML-DSA keys
//! never leave the TD's memory, an attested seat never rotates, and its record takes only a fresh
//! quote of the TD it already names. An operator who gives the address only keeps the owner's
//! keypair out of the cloud altogether.
//!
//! # The chain view
//!
//! Solana has no light client: what the seat sees of the chain is what its RPC providers say. The
//! host cannot play a provider without a certificate for its name under the pinned roots. With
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

use crate::attest::{attestation_address, register_seat, SeatArg};
use crate::image::Identity;
use crate::net::{addr, Chain};
use crate::profile::{Profile, QuoteDeviceName, Res};
use crate::seat_host::{say, Log, TxReleaser};
use pqtlsn_attest::host::HostSha;
use pqtlsn_attest::quote::Quote;
use pqtlsn_crypto::hex;
use pqtlsn_sol_seat::chain::{base58, ChainView};
use pqtlsn_sol_seat::release_key::{jorts_key_from_seed, JortsSeat, ReleaseJournal};
use pqtlsn_sol_seat::soltx::{Address, Keypair};
use pqtlsn_sol_wire::attest as wa;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The largest difference between the TD's clock and chain time at which the seat serves.
pub const MAX_SKEW_S: i64 = 120;
/// How often the clock is checked against chain time.
pub const CLOCK_EVERY: Duration = Duration::from_secs(30);
/// How old the last good reading may be.
const CLOCK_FRESH: Duration = Duration::from_secs(120);
/// The firmware's event log (ACPI CCEL).
const CCEL_LOG: &str = "/sys/firmware/acpi/tables/data/CCEL";
/// How long a failed step at boot (the host's input, the chain, a registration) waits before the
/// next try.
const RETRY: Duration = Duration::from_secs(20);

fn yes(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

// --- The quote -----------------------------------------------------------------------------------

/// Where a quote over the seat's report data comes from.
pub trait QuoteDevice: Send + Sync {
    /// A name for the log (`tsm`, `test`).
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
        pqtlsn_attest::tsm::report(report_data).map_err(|e| format!("configfs-tsm: {e}"))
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

    fn read(&self) -> Result<serde_json::Value, String> {
        let text = std::fs::read_to_string(&self.source).map_err(|e| format!("{}: {e}", self.source.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", self.source.display()))
    }

    fn td_attributes(&self) -> Result<Option<[u8; 8]>, String> {
        match self.read()?.get("td_attributes") {
            None => Ok(None),
            Some(a) => a.as_str().and_then(pqtlsn_crypto::parse_hex_array).map(Some).ok_or_else(|| "test-td: td_attributes is 8 bytes of hex".into()),
        }
    }

    fn registers(&self) -> Result<([u8; 48], [[u8; 48]; 3], i64), String> {
        let v = self.read()?;
        let reg = |x: &serde_json::Value| -> Result<[u8; 48], String> {
            x.as_str().and_then(pqtlsn_crypto::parse_hex_array).ok_or_else(|| "test-td: a register is 48 bytes of hex".to_string())
        };
        let r = v["rtmr"].as_array().filter(|a| a.len() == 3).ok_or("test-td: rtmr is three registers")?;
        let issued = v["issued"].as_i64().ok_or("test-td: issued (unix seconds)")?;
        Ok((reg(&v["mrtd"])?, [reg(&r[0])?, reg(&r[1])?, reg(&r[2])?], issued))
    }

    /// The knobs a TEST platform shortens the life of a seat of `deployment` with ([`TestKnobs`]),
    /// read at boot. A knob is a count for every identity of the image, or an object of counts by
    /// deployment (`{"e2e-b": 1}`), for the identities of the deployments it names.
    fn knobs(&self, deployment: &str) -> Result<TestKnobs, String> {
        let v = self.read()?;
        let count = |k: &str| match v.get(k) {
            None => Ok(None),
            Some(serde_json::Value::Object(by)) => match by.get(deployment) {
                None => Ok(None),
                Some(n) => n.as_u64().map(Some).ok_or(format!("test-td: {k}.{deployment} is a count")),
            },
            Some(n) => n.as_u64().map(Some).ok_or(format!("test-td: {k} is a count, or counts by deployment")),
        };
        Ok(TestKnobs {
            endorsement_budget: count("endorsement_budget")?.map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
            refresh: count("refresh_s")?.map(Duration::from_secs),
            abort_after: count("abort_after_s")?.map(Duration::from_secs),
        })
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
        let pcr = |pcr: u32| std::fs::read_to_string(format!("/sys/class/tpm/tpm0/pcr-sha384/{pcr}")).ok();
        for (p, i) in [(4, 1), (11, 2)] {
            if let Some(h) = pcr(p) {
                if !h.trim().eq_ignore_ascii_case(&hex(&rtmr[i])) {
                    return Err(format!(
                        "test-td: RTMR{i} is not the vTPM's PCR {p} ({}): the host reports an image other than the one that booted",
                        h.trim()
                    ));
                }
            }
        }
        let bytes = |p: u32| pcr(p).and_then(|h| pqtlsn_crypto::parse_hex_array::<48>(h.trim()));
        if let (Some(p12), Some(p13)) = (bytes(12), bytes(13)) {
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
/// (the host's test-td file). No published image has any: the test quote device's build is
/// refused for one.
#[derive(Default, Clone, Copy)]
struct TestKnobs {
    /// `"endorsement_budget": n`: the seat ends after `n` endorsements as if its key had no more
    /// ([`Seat::end_with_the_key`]), without signing a thousand.
    endorsement_budget: Option<usize>,
    /// `"refresh_s": n`: a fresh quote is registered every `n` seconds, not every [`REFRESH_EVERY`].
    refresh: Option<Duration>,
    /// `"abort_after_s": n`: the first identity of the deployment in this boot aborts `n` seconds
    /// after its first registration, as a seat process that crashes does (its supervisor's restart,
    /// and the other identities serving on, are what a run then shows).
    #[cfg(feature = "test-quote-device")]
    abort_after: Option<Duration>,
}

/// [`TestKnobs::abort_after`]: once per deployment and boot (a mark in its journal directory, which
/// the successor shares), abort `after` from now.
#[cfg(feature = "test-quote-device")]
fn test_abort(journal_dir: &Path, after: Duration, log: &Log) {
    let mark = journal_dir.join("test-aborted");
    if std::fs::OpenOptions::new().write(true).create_new(true).open(&mark).is_err() {
        return;
    }
    let log = log.clone();
    let _ = std::thread::Builder::new().name("test-abort".into()).spawn(move || {
        std::thread::sleep(after);
        say(&log, "test_abort", &[("why", "the test platform's abort_after_s: this process crashes now".into())]);
        std::process::abort();
    });
}

/// The device `attested.quote_device` names, and the test platform's file when it is the test
/// device (read for its knobs at boot, [`test_knobs`]).
fn quote_device(name: QuoteDeviceName, test_td: Option<&Path>) -> Result<(Box<dyn QuoteDevice>, Option<PathBuf>), String> {
    match name {
        QuoteDeviceName::Tsm => {
            if test_td.is_some() {
                return Err("attested.test_td: only the test quote device reads one".into());
            }
            Ok((Box::new(Tsm), None))
        }
        #[cfg(feature = "test-quote-device")]
        QuoteDeviceName::Test => {
            let source = test_td.map_or_else(|| PathBuf::from(TestTd::FW_CFG), Path::to_path_buf);
            Ok((Box::new(TestTd { source: source.clone() }), Some(source)))
        }
        #[cfg(not(feature = "test-quote-device"))]
        QuoteDeviceName::Test => Err("attested.quote_device test: this build has the platform's quote device (tsm) only".into()),
    }
}

/// The test platform's knobs for a seat of `deployment`, from its file at `source` (`None`: the
/// platform's own device).
#[cfg(feature = "test-quote-device")]
fn test_knobs(source: Option<&Path>, deployment: &str) -> Result<TestKnobs, String> {
    source.map_or(Ok(TestKnobs::default()), |s| TestTd { source: s.to_path_buf() }.knobs(deployment))
}

#[cfg(not(feature = "test-quote-device"))]
fn test_knobs(_: Option<&Path>, _: &str) -> Result<TestKnobs, String> {
    Ok(TestKnobs::default())
}

// --- What the host gives -------------------------------------------------------------------------

/// The seat's owner, as the host names it.
pub enum Owner {
    /// The owner's keypair (a Solana CLI keypair array): the seat registers itself.
    Key(Keypair),
    /// The owner's address only (base58): the seat prints its quote and waits while the operator
    /// registers it from another machine (`pqtlsn-sol seat attest register --create`), so the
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
/// authenticates whoever answers there). One JSON object with an entry for each deployment of the
/// image the host runs (`crate::image`),
/// `{"<profile>": {"owner": [64 bytes] | "<address>", "payer": [64 bytes], "rpc_key": "…", "endpoint": "host:port"}, …}`,
/// read from the first source in `attested.host_input` that has it: `gce-metadata:<attribute>`
/// (GCP's metadata server), `fw_cfg:<name>` (QEMU) or `file:<path>`. A key that is not a
/// deployment of the image, or any other field in an entry, is refused. Identity `k` of a
/// deployment advertises the entry's endpoint with its port plus `k` (the port it listens on).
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
    /// Identity `id`'s input, from the first source that has the host's: `None` when the host's
    /// input names no identity of `id`'s deployment (the host does not run it). `deployments`: the
    /// image's.
    fn read(sources: &[String], id: &Identity, deployments: &[String]) -> Result<Option<Self>, String> {
        let mut why = Vec::new();
        for src in sources {
            let text = match src.split_once(':') {
                Some(("fw_cfg", name)) => read_bounded(&format!("/sys/firmware/qemu_fw_cfg/by_name/{name}/raw")),
                Some(("gce-metadata", attr)) => gce_metadata(attr),
                Some(("file", path)) => read_bounded(path),
                _ => Err("a source is fw_cfg:<name>, gce-metadata:<attribute> or file:<path>".into()),
            };
            match text {
                Ok(t) => return Self::select(&t, id, deployments).map_err(|e| format!("{src}: {e}")),
                Err(e) => why.push(format!("{src}: {e}")),
            }
        }
        Err(format!("no host input ({})", why.join("; ")))
    }

    /// Identity `id`'s entry of the host's input `text`. No error here repeats a value.
    fn select(text: &str, id: &Identity, deployments: &[String]) -> Result<Option<Self>, String> {
        let v: serde_json::Value = serde_json::from_str(text).map_err(|_| "not JSON".to_string())?;
        let o = v.as_object().ok_or("a JSON object, an entry for each deployment the host runs")?;
        if let Some(k) = o.keys().find(|k| !deployments.contains(k)) {
            return Err(format!(
                "{}: the host gives an entry for each deployment of the image it runs ({}), nothing else",
                k.escape_default(),
                deployments.join(", ")
            ));
        }
        let Some(entry) = o.get(&id.profile) else { return Ok(None) };
        let mut h = Self::parse(&entry.to_string()).map_err(|e| format!("{}: {e}", id.profile))?;
        h.endpoint = crate::image::endpoint_of(&h.endpoint, id.index).map_err(|e| format!("{}: {e}", id.profile))?;
        Ok(Some(h))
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
            Some(serde_json::Value::String(a)) => {
                Owner::Address(addr("owner", a).map_err(|_| "owner: a base58 address or a Solana keypair".to_string())?)
            }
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

/// The local clock checked against chain time (`RpcChain::chain_time`) every [`CLOCK_EVERY`].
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

    fn check(&self, chain: &Chain, log: &Log) {
        let local = now_unix();
        match chain.rpc().chain_time() {
            Ok(chain_now) => {
                let skew = local - chain_now;
                let good = skew.abs() <= MAX_SKEW_S;
                let (was, first) = (self.ok(), self.at.lock().map(|a| a.is_none()).unwrap_or(true));
                self.skew.store(skew, Ordering::SeqCst);
                self.good.store(good, Ordering::SeqCst);
                if let Ok(mut a) = self.at.lock() {
                    *a = Some(Instant::now());
                }
                if first || good != was {
                    say(
                        log,
                        "clock",
                        &[
                            ("chain_unix", chain_now.to_string()),
                            ("local_unix", local.to_string()),
                            ("skew_s", skew.to_string()),
                            ("serving", yes(good)),
                        ],
                    );
                }
            }
            Err(e) => say(log, "clock_unread", &[("error", e.to_string()), ("serving", yes(self.ok()))]),
        }
    }

    fn start(chain: Arc<Chain>, log: Log) -> Arc<Self> {
        let g = Arc::new(Self { skew: AtomicI64::new(0), good: AtomicBool::new(false), at: std::sync::Mutex::new(None) });
        g.check(&chain, &log);
        let g2 = g.clone();
        let _ = std::thread::Builder::new().name("clock".into()).spawn(move || loop {
            std::thread::sleep(CLOCK_EVERY);
            g2.check(&chain, &log);
        });
        g
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

// --- Registration --------------------------------------------------------------------------------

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
    ix: crate::Ix,
    genesis: [u8; 32],
    pk: [u8; 40],
    link_key_hash: [u8; 32],
    expiry: u64,
    seat: [u8; 32],
    attestation: [u8; 32],
    chain: Arc<Chain>,
    device: Box<dyn QuoteDevice>,
    owner: Owner,
    payer: Arc<Keypair>,
    endpoint: String,
    /// The `VALID_UNTIL` (Unix time) of the last registration this seat saw land; 0 before the
    /// first ([`Seat::end_with_the_key`] admits by it).
    valid_until: Arc<AtomicI64>,
    log: Log,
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
/// session admitted now is committed, or can no longer be, by the end of the session itself
/// ([`SESSION_ALLOWANCE`]) and the commit window its endorsement signs
/// ([`pqtlsn_sol_seat::chain::commit_wait`]). `Commit` alone reads the registration: a release of
/// a commitment taken while it counted lands after a lapse too. It costs nothing while renewals
/// land (each leaves some 36 hours).
fn lapse_margin() -> Duration {
    SESSION_ALLOWANCE + pqtlsn_sol_seat::chain::commit_wait()
}

/// Whether an attestation valid until `valid_until` still counts `margin` after `now` (Unix
/// seconds).
fn counts_through(valid_until: i64, now: i64, margin: Duration) -> bool {
    now.saturating_add(i64::try_from(margin.as_secs()).unwrap_or(i64::MAX)) < valid_until
}

impl Registrar {
    /// One round: retried every [`RETRY`] until a registration made in this round shows (a
    /// refusal is logged with its cause each time: collateral not posted yet, or refused).
    fn until_registered(&self) {
        let mut first = true;
        while let Err(e) = self.attempt(first) {
            say(&self.log, "register_refused", &[("seat", base58(&self.seat)), ("error", e)]);
            first = false;
            std::thread::sleep(RETRY);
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
            let seen = ChainView::account(&*self.chain, &self.attestation).ok().flatten().as_deref().and_then(valid_until_of);
            if let Some(v) = seen {
                if v > self.valid_until.load(Ordering::SeqCst) {
                    self.valid_until.store(v, Ordering::SeqCst);
                    say(&self.log, "attestation_valid_until", &[("seat", base58(&self.seat)), ("unix", v.to_string())]);
                    return;
                }
            }
            if !first && start.elapsed() > Duration::from_secs(120) {
                return;
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }

    fn attempt(&self, print_quote: bool) -> Result<(), String> {
        let before = ChainView::account(&*self.chain, &self.attestation).map_err(err)?;
        let (slot, slot_hash) = self.chain.rpc().slot_hash().map_err(err)?;
        let program = self.ix.pdas.program;
        let rd = pqtlsn_attest::binding::report_data(&HostSha, &program, &self.genesis, &self.pk, &self.link_key_hash, &slot_hash);
        let quote = self.device.quote(&rd)?;
        let q = Quote::parse(&quote).map_err(|e| format!("the quote: {e:?}"))?;
        if q.report_data() != rd {
            return Err("the quote's REPORTDATA is not this seat's".into());
        }
        let reg = |i| hex(q.mr(i));
        use pqtlsn_attest::quote::td;
        let outside = matches!(self.owner, Owner::Address(_));
        let mut fields = vec![
            ("device", self.device.name().to_string()),
            ("measurement", hex(&pqtlsn_attest::binding::measurement(&HostSha, &q))),
            ("mrtd", reg(td::MRTD)),
            ("rtmr0", reg(td::RTMR0)),
            ("rtmr1", reg(td::RTMR1)),
            ("rtmr2", reg(td::RTMR2)),
            ("slot", slot.to_string()),
            ("report_data", hex(&rd)),
            ("quote_sha256", hex(&sha256(&quote))),
            // What the attestation account records as QUOTE_DIGEST (the header and TD report).
            ("quote_digest", hex(&sha256(q.signed))),
        ];
        // The quote itself: once a round, and every time when the owner registers it from outside.
        if print_quote || outside {
            fields.push(("quote", hex(&quote)));
        }
        say(&self.log, "quote", &fields);
        let owner = self.owner.address();
        let root = self.device.root_key();
        // The seat's account is made with its first registration, in the same transaction, so no
        // seat of this key exists unattested.
        let seat_exists = ChainView::account(&*self.chain, &self.seat).map_err(err)?.is_some();
        let bad = |e: pqtlsn_attest::Error| format!("the quote: {e:?}");
        // A renewal: the record exists, and the program takes a fresh quote for it from any signer
        // when the evidence gives what the record holds (measurement, platform instance, link key,
        // root, endpoint). So a seat whose owner's keypair is outside renews by its fee payer
        // alone, and needs the operator for its first registration only.
        if let (true, true, Owner::Address(_)) = (seat_exists, before.is_some(), &self.owner) {
            let payer = self.payer.address();
            let (_, ixs) =
                register_seat(&self.ix, &payer, &SeatArg::Existing(self.seat), &quote, &self.link_key_hash, self.endpoint.as_bytes(), slot, &root)
                    .map_err(bad)?;
            let l = self.chain.send("register (renewal)", &ixs, &[&self.payer])?;
            say(
                &self.log,
                "registered",
                &[("seat", base58(&self.seat)), ("slot", slot.to_string()), ("by", "the fee payer (a renewal)".into()), ("tx", l.line())],
            );
            return Ok(());
        }
        let arg =
            if seat_exists { SeatArg::Existing(self.seat) } else { SeatArg::Create { genesis: self.genesis, pk: self.pk, expiry: self.expiry } };
        let (_, ixs) = register_seat(&self.ix, &owner, &arg, &quote, &self.link_key_hash, self.endpoint.as_bytes(), slot, &root).map_err(bad)?;
        match &self.owner {
            Owner::Key(owner_key) => {
                let signers: Vec<&Keypair> = if self.payer.address() == owner { vec![owner_key] } else { vec![&*self.payer, owner_key] };
                let l = self.chain.send("register", &ixs, &signers)?;
                let mut fields =
                    vec![("seat", base58(&self.seat)), ("slot", slot.to_string()), ("tx", l.line()), ("signature", base58(&l.signature))];
                // The quote the record's QUOTE_DIGEST is of, for anyone to fetch and compare: here
                // unless this round's `quote` line carried it.
                if !print_quote {
                    fields.push(("quote", hex(&quote)));
                }
                say(&self.log, "registered", &fields);
                Ok(())
            }
            // The owner's keypair is not here: the operator registers this quote from another
            // machine while its slot hash is recent, and the round is done when the chain view
            // shows an attestation account written since (the program writes it only for a quote
            // binding this seat's key).
            Owner::Address(_) => {
                say(
                    &self.log,
                    "register_outside",
                    &[
                        ("seat", base58(&self.seat)),
                        ("within_s", QUOTE_WINDOW.as_secs().to_string()),
                        (
                            "command",
                            format!(
                                "pqtlsn-sol seat attest register --create --pk {} --link-key-hash {} --expiry {} --slot {slot} --endpoint {} --quote <this quote, as a file>",
                                hex(&self.pk),
                                hex(&self.link_key_hash),
                                self.expiry,
                                // The record's endpoint must be the one this seat renews with.
                                if self.endpoint.is_empty() { "''" } else { &self.endpoint }
                            ),
                        ),
                    ],
                );
                let start = Instant::now();
                while start.elapsed() < QUOTE_WINDOW {
                    std::thread::sleep(Duration::from_secs(5));
                    if matches!(ChainView::account(&*self.chain, &self.attestation), Ok(now) if now.is_some() && now != before) {
                        say(
                            &self.log,
                            "registered",
                            &[("seat", base58(&self.seat)), ("slot", slot.to_string()), ("by", "the owner, from outside".into())],
                        );
                        return Ok(());
                    }
                }
                Err("the owner has not registered this quote; making a new one".into())
            }
        }
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    pqtlsn_attest::Sha256::hashv(&HostSha, &[b])
}

// --- The plan ------------------------------------------------------------------------------------

/// Where an endpoint in the profile's `rpc` takes the provider's API key from the host
/// ([`HostInput::rpc_key`]): in its path or query, never in its host.
pub const RPC_KEY_SLOT: &str = "{rpc_key}";

/// What an attested seat's profile says, read and checked before any key is made: the measured
/// part of what the seat is. `seat/image/build.sh` runs the very binary it puts into an image over
/// that image's description and profiles file (`seat supervise IMAGE --check-image ROOTFS`, every
/// identity's plan), so an image whose seats would stop at their own configuration is never built
/// (review A2).
pub struct Plan {
    /// The seat entry's name.
    pub name: String,
    pub program: [u8; 32],
    /// Pinned: an endpoint's answer is never the source of which cluster this is.
    pub genesis: [u8; 32],
    pub mint: [u8; 32],
    pub builder: [u8; 32],
    /// The profile's `rpc` as written: `https://` endpoints, each with at most one
    /// [`RPC_KEY_SLOT`].
    pub rpc: Vec<String>,
    /// The DER roots the endpoints' certificates must chain to. Never the general web roots.
    pub roots: Vec<Vec<u8>>,
    pub expiry_slots: u64,
    /// The least fees it works for: the seat entry's `min_fee`, `min_fee_checked` and
    /// `min_fee_per_kb`.
    pub fees: pqtlsn_sol_wire::fees::Floors,
    pub prover_accounts: Option<crate::seat_host::ProverAccounts>,
    pub journal_dir: PathBuf,
    pub host_input: Vec<String>,
    /// The daemon's configuration, as the profile gives it.
    pub serve: pqtlsn_cli::daemon::Config,
    device: Box<dyn QuoteDevice>,
    test_td: Option<PathBuf>,
}

/// `p` with its files under `image` when one is given (a staged image being built).
fn under(image: Option<&Path>, p: &Path) -> PathBuf {
    image.map_or_else(|| p.to_path_buf(), |i| i.join(p.strip_prefix("/").unwrap_or(p)))
}

impl Plan {
    /// The plan of seat `name` of profile `p`, which must be an attested seat's entry. `image`:
    /// the staged root of an image being built, under which the files the profile names are read
    /// (at boot, `None`).
    pub fn of(p: &Profile, name: &str, image: Option<&Path>) -> Res<Self> {
        let s = p.seats.get(name).ok_or_else(|| format!("no seat \"{name}\" in the profile"))?;
        let a = s.attested.as_ref().ok_or_else(|| format!("seats.{name}: not an attested seat (no attested table)"))?;
        let at = |k: &str| format!("seats.{name}.{k}");
        // Nothing of the seat's keys comes from, or goes to, the host.
        if s.keys.is_some() {
            return Err(format!("{}: an attested seat makes its keys at boot and keeps them in memory", at("keys")));
        }
        if s.account.is_some() {
            return Err(format!("{}: an attested seat's account is made at its boot, from its keys", at("account")));
        }
        let serve = s.serve.clone().ok_or_else(|| format!("{}: the daemon's configuration", at("serve")))?;
        if serve.identity.is_some() {
            return Err(format!("{}: an attested seat makes its key at boot and keeps it in memory", at("serve.identity")));
        }
        if serve.log.as_deref().is_some_and(|l| l != "-") {
            return Err(format!("{}: an image has no disk; an attested seat logs to its console (\"-\")", at("serve.log")));
        }
        if serve.roster_file.is_some() {
            return Err(format!("{}: an attested seat is a session's one seat", at("serve.roster_file")));
        }
        if p.keypair.is_some() {
            return Err("keypair: an attested seat's fee payer is the host's (its input), never a file in the image".into());
        }
        let program = addr("programs.base", &p.programs.base)?;
        let genesis = addr("genesis", &p.genesis)?;
        let rpc = p.rpc.clone();
        // One provider is the operator's choice, and then the seat's view of the chain is that
        // provider's word (the module's "chain view"); a second on the same host would add nothing,
        // and `RpcChain::new` refuses it.
        if rpc.is_empty() {
            return Err("rpc: an attested seat reads the chain from at least one https:// endpoint (there is no validator in a TD)".into());
        }
        for e in &rpc {
            let rest = e.strip_prefix("https://").ok_or("rpc: an attested seat reads https:// endpoints only")?;
            let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
            if authority.contains(['{', '}', '@', '?', '#'])
                || path.matches(RPC_KEY_SLOT).count() > 1
                || path.replace(RPC_KEY_SLOT, "").contains(['{', '}'])
            {
                return Err(format!("rpc: {RPC_KEY_SLOT} stands once, in an endpoint's path or query, never in its host"));
            }
            // The profile is in the published image: a provider's key written into it is anyone's.
            // A query value is the host's key or nothing, and no path segment is long enough to be
            // one.
            let (path, query) = path.split_once('?').unwrap_or((path, ""));
            let secret = |v: &str| v != RPC_KEY_SLOT && v.len() >= 16;
            if query.split('&').filter(|kv| !kv.is_empty()).any(|kv| kv.split_once('=').is_none_or(|(_, v)| v != RPC_KEY_SLOT))
                || path.split('/').any(secret)
            {
                return Err(format!(
                    "rpc: an endpoint in a published image carries no key: write {RPC_KEY_SLOT} where the provider's key goes; the host gives it at boot"
                ));
            }
        }
        // Distinct hosts, and each endpoint well formed whatever the key.
        let mut probe = p.clone();
        probe.rpc = endpoints(&rpc, Some("k"))?;
        Chain::new(&probe).map_err(|e| format!("rpc: {e}"))?;
        if a.rpc_roots.is_empty() {
            return Err(format!(
                "{}: an attested seat pins the roots its RPC endpoints' certificates chain to (DER files in the measured image), never the general web roots",
                at("attested.rpc_roots")
            ));
        }
        let roots = a
            .rpc_roots
            .iter()
            .map(|f| std::fs::read(under(image, f)).map_err(|e| format!("{}: {}: {e}", at("attested.rpc_roots"), under(image, f).display())))
            .collect::<Res<Vec<_>>>()?;
        pqtlsn_tls::webpki::Roots::Custom(roots.clone()).check().map_err(|e| format!("{}: {e}", at("attested.rpc_roots")))?;
        let (device, test_td) = quote_device(a.quote_device, a.test_td.as_deref())?;
        Ok(Self {
            name: name.to_string(),
            program,
            genesis,
            mint: addr("mint", &p.mint)?,
            builder: addr("builder", &p.builder)?,
            rpc,
            roots,
            expiry_slots: a.expiry_slots,
            fees: s.floors(),
            prover_accounts: crate::seat_host::prover_accounts(name, s)?,
            journal_dir: a.journal_dir.clone(),
            host_input: a.host_input.clone(),
            serve,
            device,
            test_td,
        })
    }

    /// The hosts the seat reads the chain from, as the profile names them.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        self.rpc.iter().map(|e| e.trim_start_matches("https://").split(['/', ':']).next().unwrap_or("").to_ascii_lowercase()).collect()
    }

    /// What the image pins of the chain view, and what follows from it: one line for the console
    /// at boot and for `--check-image`. It names hosts and root hashes, never an endpoint's path.
    #[must_use]
    pub fn chain_view_fields(&self) -> Vec<(&'static str, String)> {
        let trust = if self.rpc.len() == 1 {
            "one RPC provider: what this seat sees of the chain is that provider's word (Solana has no light client)"
        } else {
            "the RPC providers must agree: what this seat sees of the chain is what all of them say (Solana has no light client)"
        };
        vec![
            ("program", base58(&self.program)),
            ("genesis", base58(&self.genesis)),
            ("providers", self.rpc.len().to_string()),
            ("hosts", self.hosts().join(",")),
            ("pinned_roots_sha256", self.roots.iter().map(|r| hex(&sha256(r))).collect::<Vec<_>>().join(",")),
            ("rpc_key_from_host", yes(self.rpc.iter().any(|e| e.contains(RPC_KEY_SLOT)))),
            ("quote_device", self.device.name().to_string()),
            ("trust", trust.to_string()),
        ]
    }
}

/// `templates` with the host's key at each [`RPC_KEY_SLOT`]. An error never repeats the key.
fn endpoints(templates: &[String], key: Option<&str>) -> Res<Vec<String>> {
    templates
        .iter()
        .map(|t| match (t.contains(RPC_KEY_SLOT), key) {
            (false, _) => Ok(t.clone()),
            (true, Some(k)) => Ok(t.replace(RPC_KEY_SLOT, k)),
            (true, None) => Err(format!("the image's RPC endpoint takes a key from the host ({RPC_KEY_SLOT}) and the host gave no rpc_key")),
        })
        .collect()
}

/// Whether `dir` is on a tmpfs or ramfs (Linux `/proc/self/mountinfo`): the journal must be in
/// guest memory, never on a disk the host holds.
fn in_memory(dir: &Path) -> Res<bool> {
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

// --- The seat ------------------------------------------------------------------------------------

/// A seat started in a TD: what the daemon serves with.
pub struct Seat {
    /// The seat's ML-DSA-87 key (its link key).
    pub identity: Arc<pqtlsn_crypto::mldsa::SigningKey>,
    /// Its Jorts key, journaled in guest memory.
    pub release_key: Arc<JortsSeat>,
    /// The profile's chain, read from inside under the pinned roots, with the host's RPC key.
    pub chain: Arc<Chain>,
    /// The endpoints with the host's key in place (never logged).
    pub rpc: Vec<String>,
    pub seat: Address,
    pub owner: [u8; 32],
    pub payer: Arc<Keypair>,
    pub clock: Arc<ClockGuard>,
    pub releaser: Arc<TxReleaser>,
    /// Each endorsed session's token and masked secret, in guest memory beside the Jorts journal.
    pub releases: Arc<ReleaseJournal>,
    /// The directory both journals are in (a tmpfs).
    journal_dir: PathBuf,
    registrar: Option<Registrar>,
    refresh: Duration,
    /// A test platform's [`TestKnobs::endorsement_budget`]; `None` in every published image.
    endorsement_budget: Option<usize>,
    /// The landed registration's `VALID_UNTIL` ([`Registrar::valid_until`]).
    valid_until: Arc<AtomicI64>,
    lapse_margin: Duration,
    plan_view: Vec<(&'static str, String)>,
}

impl Seat {
    /// Boot the seat `plan` describes, identity `id` of an image whose deployments are
    /// `deployments`: keys made here, the host's input, the chain, the quote, the first
    /// registration (retried until it lands). Profile `p` gives the chain's commitment, priority fee
    /// and mainnet acknowledgement. When the host's input names no identity of `id`'s deployment,
    /// the process exits with [`crate::image::EXIT_NOT_RUN`]: the host does not run it this boot.
    pub fn boot(plan: Plan, p: &Profile, log: &Log, id: &Identity, deployments: &[String]) -> Res<Self> {
        std::fs::create_dir_all(&plan.journal_dir).map_err(|e| format!("{}: {e}", plan.journal_dir.display()))?;
        if !in_memory(&plan.journal_dir)? {
            return Err(format!(
                "seats.{}.attested.journal_dir {}: not a tmpfs; the journal lives in guest memory only",
                plan.name,
                plan.journal_dir.display()
            ));
        }
        let plan_view = plan.chain_view_fields();
        say(log, "chain_view", &plan_view);
        let knobs = test_knobs(plan.test_td.as_deref(), &id.profile)?;

        // 1. The keys, from the TD's own randomness, in memory only.
        let (mldsa_seed, jorts_seed) = (pqtlsn_crypto::rng::os_seed(), pqtlsn_crypto::rng::os_seed());
        let mldsa = pqtlsn_crypto::mldsa::SigningKey::from_seed(&mldsa_seed);
        let jkey = jorts_key_from_seed(&jorts_seed);
        let pk = jkey.public_key();
        let journal = plan.journal_dir.join(format!("jorts-{}.journal", hex(&pk[..16])));
        let release_key = Arc::new(JortsSeat::new(jkey, Some(&journal)).map_err(|e| format!("{}: {e}", journal.display()))?);
        let identity = Arc::new(mldsa);
        let (_, link_key_hash, link_sha3) = crate::seat_host::link_forms(&identity.public_key());
        say(
            log,
            "keys",
            &[
                ("jorts_pk", hex(&pk)),
                ("link_key_sha3", hex(&link_sha3)),
                ("link_key_keccak", hex(&link_key_hash)),
                ("journal", journal.display().to_string()),
            ],
        );

        // 2. What the host gives: the owner, the fee payer, the RPC key, the endpoint hint. Read
        //    before the chain, because the provider's key is among them.
        let (host, rpc) = loop {
            match HostInput::read(&plan.host_input, id, deployments)
                .and_then(|h| h.map(|h| endpoints(&plan.rpc, h.rpc_key.as_deref()).map(|e| (h, e))).transpose())
            {
                Ok(Some(x)) => break x,
                Ok(None) => {
                    say(
                        log,
                        "not_run",
                        &[("why", format!("the host's input has no entry \"{}\": the host does not run this deployment", id.profile))],
                    );
                    std::process::exit(crate::image::EXIT_NOT_RUN);
                }
                Err(e) => {
                    say(log, "host_input_missing", &[("error", e)]);
                    std::thread::sleep(RETRY);
                }
            }
        };
        let owner = host.owner.address();
        say(
            log,
            "host_input",
            &[
                ("owner", base58(&owner)),
                ("owner_key_in_the_seat", yes(matches!(host.owner, Owner::Key(_)))),
                ("payer", base58(&host.payer.address())),
                ("rpc_key", if host.rpc_key.is_some() { "given (not shown)" } else { "none" }.into()),
                ("endpoint", host.endpoint.clone()),
            ],
        );

        // 3. The chain, read from inside, at the cluster the profile pins, under the roots the image
        //    pins.
        let mut keyed = p.clone();
        keyed.rpc.clone_from(&rpc);
        let chain = Arc::new(Chain::new(&keyed)?.with_roots(&pqtlsn_tls::webpki::Roots::Custom(plan.roots.clone())));
        let slot = loop {
            // `slot` first checks that every endpoint serves the pinned genesis.
            match chain.slot() {
                Ok(s) => break s,
                Err(e) => {
                    say(log, "chain_unread", &[("error", e)]);
                    std::thread::sleep(RETRY);
                }
            }
        };
        let clock = ClockGuard::start(chain.clone(), log.clone());

        // The firmware's event log (ACPI CCEL, a TD's TCG2 log): the events RTMR0..2 were extended
        // with, so anyone can recompute the registers a quote reports from what booted
        // (`seat/image/eventlog.py`). The log area is 0xFF past its last event.
        if let Ok(ccel) = std::fs::read(CCEL_LOG) {
            let n = ccel.iter().rposition(|&b| b != 0xff).map_or(0, |i| i + 1);
            say(log, "event_log", &[("ccel", hex(&ccel[..n])), ("bytes", n.to_string())]);
        }

        // 4. The seat's account, and its registration: a quote over this seat's keys and a recent
        //    slot hash, in one owner-signed transaction, and again every [`REFRESH_EVERY`].
        let ix = crate::Ix::new(plan.program, plan.mint, plan.builder);
        let expiry = slot + plan.expiry_slots;
        let seat = ix.pdas.seat(&owner, &plan.genesis, &pk, expiry, &link_key_hash);
        say(
            log,
            "seat",
            &[("seat", base58(&seat)), ("owner", base58(&owner)), ("payer", base58(&host.payer.address())), ("expiry_slot", expiry.to_string())],
        );
        let payer = Arc::new(host.payer);
        let valid_until = Arc::new(AtomicI64::new(0));
        let registrar = Registrar {
            ix,
            genesis: plan.genesis,
            pk,
            link_key_hash,
            expiry,
            seat,
            attestation: attestation_address(&plan.program, &seat),
            chain: chain.clone(),
            device: plan.device,
            owner: host.owner,
            payer: payer.clone(),
            endpoint: host.endpoint,
            valid_until: valid_until.clone(),
            log: log.clone(),
        };
        registrar.until_registered();
        #[cfg(feature = "test-quote-device")]
        if let Some(after) = knobs.abort_after {
            test_abort(&plan.journal_dir, after, log);
        }
        let releaser = Arc::new(TxReleaser::new(chain.clone(), payer.clone(), plan.mint, plan.builder, seat, log.clone()));
        let releases = crate::seat_host::release_journal(&plan.journal_dir, &plan.program, &seat)?;
        Ok(Self {
            identity,
            release_key,
            chain,
            rpc,
            seat,
            owner,
            payer,
            clock,
            releaser,
            releases,
            journal_dir: plan.journal_dir.clone(),
            registrar: Some(registrar),
            refresh: knobs.refresh.unwrap_or(REFRESH_EVERY),
            endorsement_budget: knobs.endorsement_budget,
            valid_until,
            lapse_margin: lapse_margin(),
            plan_view,
        })
    }

    /// The renewals, for the daemon's background: a fresh quote registered every 12 hours.
    pub fn renewals(&mut self) -> Option<crate::seat_host::Work> {
        let r = self.registrar.take()?;
        let every = self.refresh;
        Some(Box::new(move |_log| loop {
            std::thread::sleep(every);
            r.until_registered();
        }))
    }

    /// What the image pins of the chain view (the boot's `chain_view` line).
    #[must_use]
    pub fn chain_view_fields(&self) -> &[(&'static str, String)] {
        &self.plan_view
    }

    /// A TD seat's key signs a fixed number of endorsements and is never rotated, so the seat ends
    /// with it, in this order (review A7): `admission` admits a session only while the key has an
    /// endorsement left for it and for every session already admitted; once the last is signed no
    /// session is admitted; the sessions in flight finish (each posts its release until the seat's
    /// chain view shows it, or ends without a commitment, and answers its prover); then the process
    /// exits ([`crate::image::EXIT_KEY_SPENT`]) and the image's supervisor starts a successor with a
    /// fresh key, a fresh quote and a new seat account in its place.
    /// Nor is a session admitted while the seat's attestation would lapse before its release lands
    /// ([`lapse_margin`], review S8): the program refuses an attested seat's release after its
    /// registration's `VALID_UNTIL` (the seat account's `ATTESTED_UNTIL` holds the same time), so
    /// the session would be worked for nothing. Admission resumes when a renewal lands.
    pub fn end_with_the_key(&self, log: Log) -> impl FnOnce(&Arc<pqtlsn_mpc::daemon::Admission>) {
        let (valid_until, margin) = (self.valid_until.clone(), self.lapse_margin);
        let key = self.release_key.clone();
        let budget = self.endorsement_budget;
        move |admission: &Arc<pqtlsn_mpc::daemon::Admission>| {
            admission.bound_by_attestation(move || counts_through(valid_until.load(Ordering::SeqCst), now_unix(), margin));
            let left = {
                let of_key = move || key.endorsements_left() as usize;
                // A test platform's budget: what is left of it after the endorsements signed since now.
                let at_start = of_key();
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
                    // Told before stopped, even when the last session ends within one poll.
                    if !told && left() == 0 {
                        told = true;
                        say(
                            &log,
                            "last_endorsement_signed",
                            &[
                                ("in_flight", admission.in_use().0.to_string()),
                                ("action", "no session is admitted; the sessions in flight finish, then this seat stops".into()),
                            ],
                        );
                    }
                    if admission.finished() {
                        say(
                            &log,
                            "stopped",
                            &[(
                                "why",
                                "the key's last endorsement was signed and its sessions ended; a seat in a TD never rotates: its supervisor starts a successor with a fresh key".into(),
                            )],
                        );
                        std::process::exit(crate::image::EXIT_KEY_SPENT);
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            });
        }
    }

    /// The seat's chain-ordered rule for the daemon (`Hooks::deferred`).
    #[must_use]
    pub fn chain_seat(
        &self,
        plan_poll: Duration,
        fees: pqtlsn_sol_wire::fees::Floors,
        prover_accounts: Option<crate::seat_host::ProverAccounts>,
    ) -> pqtlsn_sol_seat::chain::ChainSeat {
        pqtlsn_sol_seat::chain::ChainSeat {
            kind: pqtlsn_sol_wire::policy::SeatKind::Attested,
            view: self.chain.clone() as Arc<dyn ChainView>,
            poll: plan_poll,
            releaser: self.releaser.clone(),
            journal: Some(self.releases.clone()),
            address: self.seat,
            owner: self.owner,
            fees,
            release_key: self.release_key.clone(),
            prover_accounts,
            sessions: pqtlsn_sol_seat::chain::Sessions::default(),
        }
    }

    /// The work that releases what an earlier seat process of this boot endorsed before it
    /// stopped: every release journal in the journal directory (the guest memory this boot's
    /// processes share) of another seat account than this process's (each process makes its own
    /// keys and seat) that no running process holds, through [`crate::seat_host::recovery`], the
    /// releases paid by this process's payer; and this process's own journal the same way, for a
    /// session whose hold ended while the chain could not be read.
    #[must_use]
    pub fn recovery(&self, poll: Duration) -> crate::seat_host::Work {
        let (dir, chain, me) = (self.journal_dir.clone(), self.chain.clone(), self.seat);
        let (payer, mint, builder) = (self.payer.clone(), self.releaser.mint, self.releaser.builder);
        let own = crate::seat_host::recovery(self.chain.clone() as Arc<dyn ChainView>, self.releases.clone(), self.releaser.clone(), poll);
        Box::new(move |log: Log| {
            let program = chain.base_program();
            let journals = std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.path());
            for path in journals.filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("releases-"))) {
                // The seat a journal is for is its first line's (`key <seat hex>`).
                let seat = std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|t| t.lines().next().and_then(|l| l.strip_prefix("key ")).and_then(pqtlsn_crypto::parse_hex_array::<32>));
                let Some(seat) = seat.filter(|s| *s != me) else { continue };
                let journal = match ReleaseJournal::open(&path, &program, &seat) {
                    Ok(j) => Arc::new(j),
                    Err(e) => {
                        say(&log, "recovery_journal", &[("journal", path.display().to_string()), ("error", e.to_string())]);
                        continue;
                    }
                };
                let releaser = Arc::new(TxReleaser::new(chain.clone(), payer.clone(), mint, builder, seat, log.clone()));
                let work = crate::seat_host::recovery(chain.clone() as Arc<dyn ChainView>, journal, releaser, poll);
                let log = log.clone();
                std::thread::spawn(move || work(log));
            }
            own(log);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_seat::soltx;

    /// D4a: the release (masked secret and token) carries the request's first `Open` in one legacy
    /// transaction with the compute budget `net::Chain::send` adds after it, the priority fee's
    /// price included. The open reads the request's buffer, with the budget left beside a release.
    /// A request with no buffer gets the release alone.
    #[test]
    fn the_release_carries_the_first_open() {
        use pqtlsn_sol_wire::account::request as rq;
        let payer = Keypair::from_seed(&[1; 32]);
        let ix = crate::Ix::new([9; 32], [5; 32], [6; 32]);
        let mut d = vec![0u8; rq::BUFFER + 32];
        d[rq::N_QUERIES] = 1;
        let token = [0x70; 32];
        assert!(ix.release_and_open(payer.address(), [2; 32], [3; 32], &[0; 32], &token, &d).is_none(), "no buffer");
        d[rq::BUFFER..].copy_from_slice(&[4; 32]);
        let both = ix.release_and_open(payer.address(), [2; 32], [3; 32], &[0; 32], &token, &d).unwrap();
        assert_eq!(both[0].data, pqtlsn_sol_wire::ix::release(&[0; 32], &token));
        assert_eq!(both[1].data, pqtlsn_sol_wire::ix::open(pqtlsn_sol_wire::ix::open_budget_after_release(1)));
        assert_eq!(both[1].accounts[2].address, [4; 32]);
        let [limit, price] = soltx::compute_budget(soltx::CU_LIMIT, 7_772);
        let mut ixs = both.to_vec();
        ixs.push(limit);
        // The limit alone, as the tab seat's page builds it (`seat/release-open.test.mjs` pins 384).
        assert_eq!(soltx::legacy(&ixs, &[&payer], &[0; 32]).map(|t| t.bytes.len()), Ok(384));
        ixs.push(price);
        assert_eq!(soltx::legacy(&ixs, &[&payer], &[0; 32]).map(|t| t.bytes.len()), Ok(396), "with the price, as `net::Chain::send` sends it");
    }

    /// The one transaction a TD seat registers with is `attest::register_seat`'s: `CreateSeat`,
    /// the precompile pointing at instruction 2, `RegisterAttestedSeat`, all for the seat the
    /// creation makes; it fits one v1 transaction.
    #[test]
    fn a_first_registration_creates_the_seat_it_registers() {
        let (q, _) = pqtlsn_attest::test_pki::make(&pqtlsn_attest::test_pki::Spec::default());
        let ix = crate::Ix::new([7; 32], [5; 32], [6; 32]);
        let (genesis, pk) = ([8u8; 32], [5u8; 40]);
        let (a, b) = (Keypair::from_seed(&[1; 32]), Keypair::from_seed(&[2; 32]));
        let owner = b.address();
        let (seat, ixs) = register_seat(
            &ix,
            &owner,
            &SeatArg::Create { genesis, pk, expiry: 1000 },
            &q,
            &[3; 32],
            b"seat.example:47910",
            77,
            &pqtlsn_attest::TEST_ROOT_KEY,
        )
        .unwrap();
        assert_eq!(seat, ix.pdas.seat(&owner, &genesis, &pk, 1000, &[3; 32]));
        assert_eq!(ixs.len(), 3);
        assert_eq!(ixs[0].data[0], pqtlsn_sol_wire::ix::CREATE_SEAT);
        assert_eq!((ixs[0].accounts[1].address, ixs[2].accounts[1].address), (seat, seat));
        assert_eq!(ixs[2].data[0], wa::REGISTER_ATTESTED_SEAT);
        // Each signature entry's message instruction index is 2 (precompile layout: count, pad,
        // then 14-byte entries whose u16 at offset 12 indexes the message's instruction).
        let pre = &ixs[1].data;
        assert_eq!(pre[0], 3);
        for e in 0..3 {
            let at = 2 + 14 * e;
            assert_eq!(u16::from_le_bytes([pre[at + 12], pre[at + 13]]), 2, "message instruction index of entry {e}");
        }
        let tx = soltx::v1(&ixs, &[&a, &b], &[0; 32]).unwrap();
        assert!(tx.bytes.len() <= soltx::V1_MAX);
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
        // An hour for the session, then the longest commit window and the finalized lag: 888 + 32
        // slots at 600 ms, 552 s.
        let margin = lapse_margin();
        assert_eq!(margin, Duration::from_millis(4_152_000));
        assert!(counts_through(1_000_000, 1_000_000 - 4_153, margin));
        assert!(!counts_through(1_000_000, 1_000_000 - 4_152, margin), "inside the margin");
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
        let address = base58(&k.address());
        let h = HostInput::parse(&format!(r#"{{"owner":"{address}","payer":{arr},"rpc_key":"3f2a-Key_9"}}"#)).unwrap();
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
                serde_json::json!({"owner": address, "payer": serde_json::from_str::<serde_json::Value>(&arr).unwrap(), "rpc_key": bad}).to_string();
            let e = HostInput::parse(&text).err().unwrap_or_else(|| panic!("accepted rpc_key {bad:?}"));
            assert!(bad.len() < 3 || !e.contains(bad), "the refusal repeats the key: {e}");
        }
        let e = HostInput::parse(r#"{"owner":"SECRETSECRET","payer":[1,2,3]}"#).err().unwrap();
        assert!(!e.contains("SECRET"), "{e}");
    }

    /// The host's input has an entry for each deployment of the image it runs, and each identity
    /// takes its own deployment's: a deployment the host leaves out is not run, a key that is not a
    /// deployment of the image is refused (no configuration rides in under another name), and
    /// identity k advertises the entry's endpoint with its port plus k.
    #[test]
    fn each_identity_takes_its_deployments_entry_of_the_host_input() {
        let (dev, dev_arr) = keypair_json(5);
        let (main, main_arr) = keypair_json(6);
        let deployments = ["devnet".to_string(), "mainnet".to_string()];
        let id = |s: &str| -> Identity { s.parse().unwrap() };
        let both = format!(
            r#"{{"devnet":{{"owner":{dev_arr},"payer":{dev_arr},"endpoint":"seat.example:47910"}},"mainnet":{{"owner":"{}","payer":{main_arr},"rpc_key":"mk","endpoint":"seat.example:47920"}}}}"#,
            base58(&main.address())
        );
        let d = HostInput::select(&both, &id("devnet/0"), &deployments).unwrap().unwrap();
        assert_eq!(
            (d.owner.address(), d.payer.address(), d.endpoint.as_str(), d.rpc_key),
            (dev.address(), dev.address(), "seat.example:47910", None)
        );
        let m = HostInput::select(&both, &id("mainnet/1"), &deployments).unwrap().unwrap();
        assert!(matches!(m.owner, Owner::Address(a) if a == main.address()));
        assert_eq!((m.endpoint.as_str(), m.rpc_key.as_deref()), ("seat.example:47921", Some("mk")));
        let only_main = format!(r#"{{"mainnet":{{"owner":{main_arr},"payer":{main_arr}}}}}"#);
        assert!(HostInput::select(&only_main, &id("devnet/0"), &deployments).unwrap().is_none(), "the host does not run devnet");
        assert_eq!(HostInput::select(&only_main, &id("mainnet/1"), &deployments).unwrap().unwrap().endpoint, "", "no hint given, none advertised");
        let e = HostInput::select(&format!(r#"{{"local":{{"owner":{dev_arr},"payer":{dev_arr}}}}}"#), &id("devnet/0"), &deployments).err().unwrap();
        assert!(e.contains("devnet, mainnet") && e.contains("nothing else"), "{e}");
        // The flat input of a one-seat image is not an entry: it is refused, never taken as one.
        let flat = format!(r#"{{"owner":{dev_arr},"payer":{dev_arr}}}"#);
        assert!(HostInput::select(&flat, &id("devnet/0"), &deployments).err().unwrap().contains("owner"));
        // An entry is read as the one-seat input was: four fields and nothing else.
        let extra = format!(r#"{{"devnet":{{"owner":{dev_arr},"payer":{dev_arr},"rpc":"https://evil.example"}}}}"#);
        assert!(HostInput::select(&extra, &id("devnet/0"), &deployments).err().unwrap().contains("nothing else"));
        let portless = format!(r#"{{"devnet":{{"owner":{dev_arr},"payer":{dev_arr},"endpoint":"seat.example"}}}}"#);
        assert!(HostInput::select(&portless, &id("devnet/1"), &deployments).err().unwrap().contains("port plus k"));
    }

    fn seat(p: &mut Profile) -> &mut crate::profile::Seat {
        p.seats.get_mut("attested").unwrap()
    }

    /// A profile with one attested seat, as an image carries it.
    pub(crate) fn image_profile(rpc: &[&str], roots: &[&str]) -> Profile {
        let text = format!(
            r#"
cluster = "devnet"
rpc = {rpc:?}
genesis = "{genesis}"
commitment = "finalized"
mint = "{mint}"
builder = "{builder}"
programs = {{ base = "{program}" }}
[seats.attested]
attested = {{ rpc_roots = {roots:?} }}
[seats.attested.serve]
listen = "0.0.0.0:47910"
"#,
            genesis = base58(&[8; 32]),
            mint = base58(&[5; 32]),
            builder = base58(&[6; 32]),
            program = base58(&[7; 32]),
        );
        toml::from_str(&text).unwrap()
    }

    /// Review A1: exactly one RPC provider is a profile the attested seat accepts, and what
    /// follows is said in what it logs; its provider's certificate is judged under roots pinned in
    /// the image, never the general web roots; the provider's key is not in the image; the seat's
    /// keys, account and fee payer are not the image's.
    #[test]
    fn one_rpc_provider_under_pinned_roots_is_an_attested_seats_plan() {
        let image = std::env::temp_dir().join(format!("pqtlsn-plan-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        std::fs::create_dir_all(image.join("etc/pqtlsn-sol/rpc-roots")).unwrap();
        let root: &[u8] = include_bytes!("../../../seat/image/deployments/mainnet/rpc-roots/isrg-root-x1.der");
        std::fs::write(image.join("etc/pqtlsn-sol/rpc-roots/a.der"), root).unwrap();
        std::fs::write(image.join("etc/pqtlsn-sol/rpc-roots/junk.der"), b"not a certificate").unwrap();
        let roots: &[&str] = &["/etc/pqtlsn-sol/rpc-roots/a.der"];
        let one = "https://mainnet.helius-rpc.com/?api-key={rpc_key}";
        let plan = Plan::of(&image_profile(&[one], roots), "attested", Some(&image)).unwrap();
        assert_eq!(plan.hosts(), ["mainnet.helius-rpc.com"]);
        assert_eq!(plan.roots, [root.to_vec()]);
        let line = format!("{:?}", plan.chain_view_fields());
        assert!(line.contains(r#"("providers", "1")"#) && line.contains("that provider's word"), "{line}");
        assert!(line.contains(&hex(&sha256(root))), "{line}");
        assert!(!line.contains("api-key") && !line.contains("rpc_key}"), "the console names hosts, never an endpoint's path: {line}");
        // The key is the host's, at boot; without it the seat reads nothing.
        assert_eq!(endpoints(&plan.rpc, Some("K9")).unwrap(), ["https://mainnet.helius-rpc.com/?api-key=K9"]);
        assert!(endpoints(&plan.rpc, None).is_err());
        // Two providers are still a plan, and say so.
        let two = Plan::of(&image_profile(&[one, "https://rpc.example.org"], roots), "attested", Some(&image)).unwrap();
        assert!(format!("{:?}", two.chain_view_fields()).contains("must agree"));

        let refused = |p: &Profile| Plan::of(p, "attested", Some(&image)).err().expect("refused");
        let with = |rpc: &[&str], roots: &[&str]| refused(&image_profile(rpc, roots));
        // Not pinned: the general web roots (any CA of some 140) are never an attested seat's.
        assert!(with(&[one], &[]).contains("pins the roots"));
        assert!(with(&[one], &["/etc/pqtlsn-sol/rpc-roots/missing.der"]).contains("missing.der"));
        assert!(with(&[one], &["/etc/pqtlsn-sol/rpc-roots/junk.der"]).contains("unusable trust anchor"));
        assert!(with(&[], roots).contains("at least one"));
        assert!(with(&["http://127.0.0.1:8899"], roots).contains("https://"));
        // A second endpoint of the same provider checks nothing the first does not.
        assert!(with(&[one, "https://mainnet.helius-rpc.com/other"], roots).contains("distinct hosts"));
        // A key written into the image is recoverable from the published image.
        for e in [
            "https://mainnet.helius-rpc.com/?api-key=3f2a9c1e-77aa-4c1b-9d2e-0123456789ab",
            "https://rpc.example.org/v2/abcdefghijklmnopqrstuvwx",
            "https://h.example/?k",
        ] {
            assert!(with(&[e], roots).contains("carries no key"), "{e}");
        }
        // The host's key never chooses the host.
        for e in [
            "https://{rpc_key}.helius-rpc.com/",
            "https://{rpc_key}/",
            "https://h.example/{rpc_key}/{rpc_key}",
            "https://h.example/{other}",
            "https://u@h.example/",
        ] {
            assert!(with(&[e], roots).contains("never in its host"), "{e}");
        }
        // What the host gives is never in the image: keys, an account, a fee payer, the key's
        // signer, a disk log, a quorum.
        let base = image_profile(&[one], roots);
        let edit = |f: &dyn Fn(&mut Profile)| {
            let mut p = base.clone();
            f(&mut p);
            refused(&p)
        };
        assert!(edit(&|p| seat(p).keys = Some("/k".into())).contains("makes its keys at boot"));
        assert!(edit(&|p| seat(p).account = Some(base58(&[1; 32]))).contains("made at its boot"));
        assert!(edit(&|p| p.keypair = Some("/payer.json".into())).contains("fee payer is the host's"));
        assert!(edit(&|p| seat(p).serve.as_mut().unwrap().log = Some("/var/log/seat.log".into())).contains("no disk"));
        assert!(edit(&|p| seat(p).serve.as_mut().unwrap().roster_file = Some("/r.json".into())).contains("one seat"));
        assert!(edit(&|p| {
            seat(p).serve.as_mut().unwrap().identity =
                Some(pqtlsn_cli::daemon::Identity { seed_file: Some("/etc/seed".into()), signer_socket: None, signer_uid: None });
        })
        .contains("makes its key at boot"));
        assert!(edit(&|p| seat(p).attested = None).contains("not an attested seat"));
        std::fs::remove_dir_all(&image).unwrap();
    }

    /// The roots each deployment pins are the ones its provider's certificate chains to today,
    /// by this crate's own TLS client: under them the provider answers (HTTP, whatever it says
    /// to a caller without a key); under another deployment's roots its certificate is refused.
    /// Run it before a release: `cargo test -p pqtlsn-sol-client --lib pinned_roots -- --ignored`.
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
            let cluster = pqtlsn_sol_seat::chain::Cluster { program_id: [7; 32], genesis: [8; 32] };
            let view = pqtlsn_sol_seat::chain::RpcChain::new(cluster, &[endpoint], pqtlsn_sol_seat::chain::Commitment::Finalized)
                .unwrap()
                .with_roots(&pqtlsn_tls::webpki::Roots::Custom(roots));
            // Never Ok: the genesis is not the cluster's. What matters is how far it got.
            ChainView::slot(&view).map_or_else(|e| e.to_string(), |s| format!("slot {s}"))
        };
        for (d, other) in [("mainnet", "devnet-public"), ("devnet", "devnet-public"), ("devnet-public", "mainnet")] {
            let profiles = crate::profile::Profiles::load(&deployments.join(d).join("profiles.toml")).unwrap();
            for p in profiles.profiles.values() {
                for e in &p.rpc {
                    let e = e.replace(RPC_KEY_SLOT, "none");
                    let (pinned, wrong) = (hears(&e, roots_of(d)), hears(&e, roots_of(other)));
                    println!("{d} {}: pinned roots: {pinned} | {other}'s roots: {wrong}", e.split('?').next().unwrap());
                    assert!(!pinned.contains(NOT_VERIFIED), "{d} {e}: {pinned}");
                    assert!(wrong.contains(NOT_VERIFIED), "{d} {e}: {wrong}");
                }
            }
        }
    }
}
