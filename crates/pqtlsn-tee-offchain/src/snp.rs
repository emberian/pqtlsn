// SPDX-License-Identifier: Apache-2.0 OR MIT
//! AMD SEV-SNP attestation report verifier (versions 2..=5, 1184-byte `ATTESTATION_REPORT`).
//!
//! Enforces:
//! 1. Fixed-offset parsing of 1184-byte reports (ABI versions 2, 3, 4, and 5).
//! 2. `VCEK <- ASK <- pinned-ARK` X.509 verification (RSA-PSS-SHA384 for real AMD roots) plus
//!    optional ARK/ASK DER CRL revocation & currency verification.
//! 3. Report-body ECDSA-P384 / SHA-384 signature over bytes `0..0x2A0` under the verified VCEK.
//! 4. `KEY_INFO.SIGNING_KEY == 0` (VCEK-signed).
//! 5. F1 corroboration: report `REPORTED_TCB == VCEK.tcb`, `CHIP_ID == VCEK.hw_id`, non-zero
//!    `CHIP_ID`.
//! 6. F2 launch policy: `RESERVED_MBO` bit 17 set, unknown policy bits clear, `DEBUG` refused by
//!    default, `MIGRATE_MA` refused by default, VMPL allowlist (VMPL 0 default), `GUEST_SVN` floor.
//! 7. Platform TCB floor evaluated against the VCEK-certified TCB (`TcbStatus::MetPolicy` vs
//!    `TcbStatus::BelowPolicy`).

use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use crate::snp_chain::{
    amd_kds_cert_chain_url, amd_kds_crl_url, verify_rsa_pss_sha384, verify_snp_cert_chain, verify_snp_cert_chain_at,
    verify_snp_cert_chain_at_with_crl_requirement, SnpChainError, SnpProduct, SnpTrust, TcbVersion, VcekEndorsement, HW_ID_LEN, OID_VCEK_BL_SPL,
    OID_VCEK_FMC_SPL, OID_VCEK_HW_ID, OID_VCEK_SNP_SPL, OID_VCEK_TEE_SPL, OID_VCEK_UCODE_SPL,
};
use crate::types::TcbStatus;

/// Total size of a SEV-SNP `ATTESTATION_REPORT` (`0x4A0`).
pub const REPORT_LEN: usize = 1184;

pub(crate) const OFF_VERSION: usize = 0x000;
pub(crate) const OFF_GUEST_SVN: usize = 0x004;
pub(crate) const OFF_POLICY: usize = 0x008;
pub(crate) const OFF_VMPL: usize = 0x030;
pub(crate) const OFF_SIGNATURE_ALGO: usize = 0x034;
pub(crate) const OFF_CURRENT_TCB: usize = 0x038;
pub(crate) const OFF_KEY_INFO: usize = 0x048;
pub(crate) const OFF_REPORT_DATA: usize = 0x050;
pub(crate) const OFF_MEASUREMENT: usize = 0x090;
pub(crate) const OFF_HOST_DATA: usize = 0x0C0;
pub(crate) const OFF_REPORTED_TCB: usize = 0x180;
pub(crate) const OFF_CHIP_ID: usize = 0x1A0;
pub(crate) const OFF_SIGNATURE: usize = 0x2A0;

pub const REPORT_DATA_LEN: usize = 64;
pub const MEASUREMENT_LEN: usize = 48;
pub const HOST_DATA_LEN: usize = 32;
pub const CHIP_ID_LEN: usize = HW_ID_LEN;

pub(crate) const SIG_COMPONENT_LEN: usize = 72;
pub(crate) const P384_SCALAR_LEN: usize = 48;
pub(crate) const SIG_ALGO_ECDSA_P384_SHA384: u32 = 1;
const SIGNING_KEY_VCEK: u32 = 0;

/// Supported SEV-SNP `ATTESTATION_REPORT` ABI version range (Milan/Genoa v2/v3, Turin v3/v4/v5).
pub const MIN_REPORT_VERSION: u32 = 2;
pub const MAX_REPORT_VERSION: u32 = 5;

/// `GUEST_POLICY` bit definitions (AMD SEV-SNP ABI specification).
pub mod policy_bits {
    pub const SMT: u64 = 1 << 16;
    /// Reserved, MUST be 1.
    pub const RESERVED_MBO: u64 = 1 << 17;
    /// Migration agent allowed (refused by default).
    pub const MIGRATE_MA: u64 = 1 << 18;
    /// Debugging allowed: host can decrypt guest memory (refused by default).
    pub const DEBUG: u64 = 1 << 19;
    pub const SINGLE_SOCKET: u64 = 1 << 20;
    pub const CXL_ALLOW: u64 = 1 << 21;
    pub const MEM_AES_256_XTS: u64 = 1 << 22;
    pub const RAPL_DIS: u64 = 1 << 23;
    pub const CIPHERTEXT_HIDING: u64 = 1 << 24;
    pub const PAGE_SWAP_DISABLE: u64 = 1 << 25;
    /// All known policy bits (0..=25). Bits 63:26 are reserved MBZ.
    pub const KNOWN: u64 = (1 << 26) - 1;
}

/// Parsed AMD SEV-SNP `ATTESTATION_REPORT`.
#[derive(Debug, Clone)]
pub struct SnpReport {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub vmpl: u32,
    pub sig_algo: u32,
    pub key_info: u32,
    pub current_tcb: TcbVersion,
    pub reported_tcb: TcbVersion,
    pub report_data: [u8; REPORT_DATA_LEN],
    pub measurement: [u8; MEASUREMENT_LEN],
    pub host_data: [u8; HOST_DATA_LEN],
    pub chip_id: [u8; CHIP_ID_LEN],
    raw: Vec<u8>,
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

impl SnpReport {
    /// Parse a 1184-byte `ATTESTATION_REPORT` (versions 2..=5) under `product`'s TCB layout.
    pub fn parse(bytes: &[u8], product: SnpProduct) -> Result<SnpReport, String> {
        if bytes.len() != REPORT_LEN {
            return Err(format!("SNP report must be {REPORT_LEN} bytes, got {}", bytes.len()));
        }
        let version = rd_u32(bytes, OFF_VERSION);
        if !(MIN_REPORT_VERSION..=MAX_REPORT_VERSION).contains(&version) {
            return Err(format!("unsupported SNP report VERSION {version} (want {MIN_REPORT_VERSION}..={MAX_REPORT_VERSION})"));
        }

        let mut report_data = [0u8; REPORT_DATA_LEN];
        report_data.copy_from_slice(&bytes[OFF_REPORT_DATA..OFF_REPORT_DATA + REPORT_DATA_LEN]);
        let mut measurement = [0u8; MEASUREMENT_LEN];
        measurement.copy_from_slice(&bytes[OFF_MEASUREMENT..OFF_MEASUREMENT + MEASUREMENT_LEN]);
        let mut host_data = [0u8; HOST_DATA_LEN];
        host_data.copy_from_slice(&bytes[OFF_HOST_DATA..OFF_HOST_DATA + HOST_DATA_LEN]);
        let mut chip_id = [0u8; CHIP_ID_LEN];
        chip_id.copy_from_slice(&bytes[OFF_CHIP_ID..OFF_CHIP_ID + CHIP_ID_LEN]);

        let mut cur = [0u8; 8];
        cur.copy_from_slice(&bytes[OFF_CURRENT_TCB..OFF_CURRENT_TCB + 8]);
        let mut rep = [0u8; 8];
        rep.copy_from_slice(&bytes[OFF_REPORTED_TCB..OFF_REPORTED_TCB + 8]);

        Ok(SnpReport {
            version,
            guest_svn: rd_u32(bytes, OFF_GUEST_SVN),
            policy: rd_u64(bytes, OFF_POLICY),
            vmpl: rd_u32(bytes, OFF_VMPL),
            sig_algo: rd_u32(bytes, OFF_SIGNATURE_ALGO),
            key_info: rd_u32(bytes, OFF_KEY_INFO),
            current_tcb: TcbVersion::from_report_bytes(cur, product),
            reported_tcb: TcbVersion::from_report_bytes(rep, product),
            report_data,
            measurement,
            host_data,
            chip_id,
            raw: bytes.to_vec(),
        })
    }

    /// Signed body bytes (`0..0x2A0`).
    pub fn signed_body(&self) -> &[u8] {
        &self.raw[..OFF_SIGNATURE]
    }

    /// Folded 32-byte code identity: `SHA-256(MEASUREMENT)`.
    pub fn folded_measurement(&self) -> [u8; 32] {
        Sha256::digest(self.measurement).into()
    }

    /// First 32 bytes of `REPORT_DATA`.
    pub fn report_data_32(&self) -> [u8; 32] {
        let mut r = [0u8; 32];
        r.copy_from_slice(&self.report_data[..32]);
        r
    }

    /// `KEY_INFO.SIGNING_KEY` (bits 4:2): 0 = VCEK, 1 = VLEK, 7 = none.
    pub fn signing_key(&self) -> u32 {
        (self.key_info >> 2) & 0b111
    }

    /// Decode AMD's two 72-byte little-endian ECDSA P-384 components `(R, S)` into a big-endian
    /// `p384::ecdsa::Signature`, rejecting non-zero upper padding bytes.
    pub fn signature(&self) -> Result<Signature, String> {
        let r_field = &self.raw[OFF_SIGNATURE..OFF_SIGNATURE + SIG_COMPONENT_LEN];
        let s_field = &self.raw[OFF_SIGNATURE + SIG_COMPONENT_LEN..OFF_SIGNATURE + 2 * SIG_COMPONENT_LEN];
        for (name, field) in [("R", r_field), ("S", s_field)] {
            if field[P384_SCALAR_LEN..].iter().any(|&b| b != 0) {
                return Err(format!("SNP signature {name} component exceeds a P-384 scalar (non-zero high bytes)"));
            }
        }
        let mut be = [0u8; 2 * P384_SCALAR_LEN];
        for i in 0..P384_SCALAR_LEN {
            be[i] = r_field[P384_SCALAR_LEN - 1 - i];
            be[P384_SCALAR_LEN + i] = s_field[P384_SCALAR_LEN - 1 - i];
        }
        Signature::from_slice(&be).map_err(|e| format!("SNP signature decode: {e}"))
    }
}

/// Verify the report-body ECDSA-P384 / SHA-384 signature under `vcek_vk`.
pub fn verify_snp_signature(report: &SnpReport, vcek_vk: &VerifyingKey) -> Result<(), String> {
    if report.sig_algo != SIG_ALGO_ECDSA_P384_SHA384 {
        return Err(format!("unsupported SNP SIGNATURE_ALGO {} (want {SIG_ALGO_ECDSA_P384_SHA384} = ECDSA-P384/SHA-384)", report.sig_algo));
    }
    let sig = report.signature()?;
    vcek_vk.verify(report.signed_body(), &sig).map_err(|e| format!("SNP report signature verify FAILED: {e}"))
}

/// Conservative non-zero Milan/Genoa production floor: bootloader 3, TEE 1, SNP firmware 8,
/// microcode 72. This is the patched baseline used by the hardware-shaped Milan test vector;
/// callers with a newer AMD KDS baseline can raise every component with
/// [`SnpPolicy::new`]. Turin additionally has an FMC rung, which remains
/// caller-configurable rather than being assigned a fabricated default.
pub const PRODUCTION_MIN_SNP_TCB: TcbVersion = TcbVersion { fmc: 0, bootloader: 3, tee: 1, snp: 8, microcode: 72 };

/// Launch policy, privilege level, guest SVN, and platform TCB floor enforced on SEV-SNP reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpPolicy {
    pub min_tcb: TcbVersion,
    pub min_guest_svn: u32,
    allowed_vmpls: u8,
    allow_debug: bool,
    allow_migration_agent: bool,
}

impl SnpPolicy {
    /// Production launch policy with the non-zero [`PRODUCTION_MIN_SNP_TCB`] floor.
    pub fn production() -> SnpPolicy {
        SnpPolicy::new(PRODUCTION_MIN_SNP_TCB, 0)
    }

    /// Strict policy with explicit TCB and guest-SVN floors: DEBUG and MIGRATE_MA refused, VMPL 0
    /// only.
    pub fn new(min_tcb: TcbVersion, min_guest_svn: u32) -> SnpPolicy {
        SnpPolicy { min_tcb, min_guest_svn, allowed_vmpls: 0b0001, allow_debug: false, allow_migration_agent: false }
    }

    pub fn allow_vmpls(mut self, vmpls: &[u32]) -> Result<SnpPolicy, String> {
        let mut m = 0u8;
        for &v in vmpls {
            if v > 3 {
                return Err(format!("VMPL {v} does not exist (0..=3)"));
            }
            m |= 1 << v;
        }
        if m == 0 {
            return Err("an empty VMPL set accepts nothing; name at least one".into());
        }
        self.allowed_vmpls = m;
        Ok(self)
    }

    pub fn allow_migration_agent(mut self) -> SnpPolicy {
        self.allow_migration_agent = true;
        self
    }

    /// Accept DEBUG guests (host can decrypt guest memory). For lab rigs only.
    pub fn accept_debug_guests_insecure(mut self) -> SnpPolicy {
        self.allow_debug = true;
        self
    }

    pub fn vmpl_allowed(&self, vmpl: u32) -> bool {
        vmpl <= 3 && self.allowed_vmpls & (1 << vmpl) != 0
    }
}

/// Named refusal reasons from SEV-SNP verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SnpError {
    #[error("SNP proof too short: {0} bytes (need >= {REPORT_LEN} report [+ VCEK DER])")]
    TooShort(usize),
    #[error("{0}")]
    Parse(String),
    #[error("SNP verifier fail-closed: no pinned AMD roots (ARK/ASK) installed")]
    NoPinnedRoots,
    #[error("{0}")]
    Chain(#[from] SnpChainError),
    #[error("{0}")]
    Signature(String),
    #[error("SNP report SIGNING_KEY is {signing_key}, not the VCEK (0); refused")]
    SigningKeyNotVcek { signing_key: u32 },
    #[error("SNP report KEY_INFO {key_info:#x} sets reserved bits 31:5; refused")]
    KeyInfoReservedBitsSet { key_info: u32 },
    #[error("SNP ARK belongs to {actual:?}, violating required product {expected:?}; refused")]
    ProductMismatch { expected: SnpProduct, actual: SnpProduct },
    #[error("SNP REPORTED_TCB {report:?} is not the TCB the VCEK certifies {vcek:?}; refused")]
    ReportedTcbNotCorroborated { report: TcbVersion, vcek: TcbVersion },
    #[error("SNP CHIP_ID does not match the VCEK hwID; refused")]
    ChipIdNotCorroborated,
    #[error(
        "SNP CURRENT_TCB {current:?} is below REPORTED_TCB {reported:?}: the platform runs \
         firmware older than the TCB this report is signed for; refused"
    )]
    CurrentTcbBelowReported { current: TcbVersion, reported: TcbVersion },
    #[error("SNP guest policy {policy:#x} has reserved bit 17 clear; refused")]
    PolicyReservedBitClear { policy: u64 },
    #[error("SNP guest policy {policy:#x} sets bits this verifier cannot evaluate; refused")]
    PolicyUnknownBitsSet { policy: u64 },
    #[error("SNP guest policy {policy:#x} allows DEBUG (host can decrypt guest memory); refused")]
    DebugGuest { policy: u64 },
    #[error("SNP guest policy {policy:#x} allows a migration agent; refused")]
    MigrationAgentAllowed { policy: u64 },
    #[error("SNP report from VMPL {vmpl} is outside the accepted set; refused")]
    VmplNotAllowed { vmpl: u32 },
    #[error("SNP GUEST_SVN {guest_svn} is below the minimum {min}; refused")]
    GuestSvnBelowMinimum { guest_svn: u32, min: u32 },
}

/// Verified AMD SEV-SNP report, VCEK endorsement, and TCB verdict.
#[derive(Debug, Clone)]
pub struct SnpVerified {
    pub report: SnpReport,
    pub vcek: VcekEndorsement,
    pub product: SnpProduct,
    pub tcb: TcbStatus,
}

fn evaluate_snp_core(
    report_bytes: &[u8],
    vcek_der: &[u8],
    trust: &SnpTrust,
    policy: &SnpPolicy,
    at_unix: i64,
    require_crl: bool,
) -> Result<SnpVerified, SnpError> {
    let report = SnpReport::parse(report_bytes, trust.product).map_err(SnpError::Parse)?;
    let vcek = verify_snp_cert_chain_at_with_crl_requirement(vcek_der, trust, at_unix, require_crl)?;
    verify_snp_signature(&report, &vcek.key).map_err(SnpError::Signature)?;

    if report.key_info >> 5 != 0 {
        return Err(SnpError::KeyInfoReservedBitsSet { key_info: report.key_info });
    }
    if report.signing_key() != SIGNING_KEY_VCEK {
        return Err(SnpError::SigningKeyNotVcek { signing_key: report.signing_key() });
    }

    // F1: VCEK certificate corroborates REPORTED_TCB and CHIP_ID.
    if report.reported_tcb != vcek.tcb {
        return Err(SnpError::ReportedTcbNotCorroborated { report: report.reported_tcb, vcek: vcek.tcb });
    }
    if report.chip_id != vcek.hw_id || report.chip_id.iter().all(|&b| b == 0) {
        return Err(SnpError::ChipIdNotCorroborated);
    }
    // The firmware never reports a TCB above the one it is running. A report that says
    // otherwise comes from a platform below the TCB its VCEK certifies.
    if !report.current_tcb.meets(&report.reported_tcb) {
        return Err(SnpError::CurrentTcbBelowReported { current: report.current_tcb, reported: report.reported_tcb });
    }

    // F2: launch policy, VMPL, guest SVN.
    let p = report.policy;
    if p & policy_bits::RESERVED_MBO == 0 {
        return Err(SnpError::PolicyReservedBitClear { policy: p });
    }
    if p & !policy_bits::KNOWN != 0 {
        return Err(SnpError::PolicyUnknownBitsSet { policy: p });
    }
    if p & policy_bits::DEBUG != 0 && !policy.allow_debug {
        return Err(SnpError::DebugGuest { policy: p });
    }
    if p & policy_bits::MIGRATE_MA != 0 && !policy.allow_migration_agent {
        return Err(SnpError::MigrationAgentAllowed { policy: p });
    }
    if !policy.vmpl_allowed(report.vmpl) {
        return Err(SnpError::VmplNotAllowed { vmpl: report.vmpl });
    }
    if report.guest_svn < policy.min_guest_svn {
        return Err(SnpError::GuestSvnBelowMinimum { guest_svn: report.guest_svn, min: policy.min_guest_svn });
    }

    let tcb = if vcek.tcb.meets(&policy.min_tcb) { TcbStatus::MetPolicy } else { TcbStatus::BelowPolicy };

    Ok(SnpVerified { report, vcek, product: trust.product, tcb })
}

/// Verify a 4-part SEV-SNP evidence bundle `(report, vcek, ask, ark)` against pinned ARK anchors,
/// optional DER CRLs, and `policy` at `at_unix`.
#[allow(clippy::too_many_arguments)]
pub fn verify_snp_evidence(
    report: &[u8],
    vcek: &[u8],
    ask: &[u8],
    ark: &[u8],
    anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    policy: &SnpPolicy,
    product_override: Option<SnpProduct>,
    at_unix: i64,
) -> Result<SnpVerified, SnpError> {
    verify_snp_evidence_with_crl_requirement(report, vcek, ask, ark, anchors, crls, policy, product_override, at_unix, false)
}

/// Verify SNP evidence with explicit revocation policy. When `require_crl` is true, valid current
/// CRLs must cover both the ASK (issued by the ARK) and VCEK (issued by the ASK).
#[allow(clippy::too_many_arguments)]
pub fn verify_snp_evidence_with_crl_requirement(
    report: &[u8],
    vcek: &[u8],
    ask: &[u8],
    ark: &[u8],
    anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    policy: &SnpPolicy,
    product_override: Option<SnpProduct>,
    at_unix: i64,
    require_crl: bool,
) -> Result<SnpVerified, SnpError> {
    if anchors.is_empty() {
        return Err(SnpError::NoPinnedRoots);
    }
    if !anchors.iter().any(|a| a.as_slice() == ark) {
        return Err(SnpError::Chain(SnpChainError::UnpinnedRoot));
    }
    let embedded_product = SnpProduct::from_embedded_ark(ark);
    if let (Some(expected), Some(actual)) = (product_override, embedded_product) {
        if expected != actual {
            return Err(SnpError::ProductMismatch { expected, actual });
        }
    }
    let product = product_override.or(embedded_product).unwrap_or_else(|| {
        if crate::snp_chain::vcek_has_fmc_extension(vcek) {
            SnpProduct::Turin
        } else {
            SnpProduct::Milan
        }
    });
    let trust = SnpTrust { ark_der: ark.to_vec(), ask_der: ask.to_vec(), product, crls: crls.to_vec() };
    evaluate_snp_core(report, vcek, &trust, policy, at_unix, require_crl)
}

/// Stateful verifier for AMD SEV-SNP reports formatted as `report(1184) || vcek_der`.
/// Fail-closed until pinned AMD roots and an explicit [`SnpPolicy`] are installed.
pub struct SnpVerifier {
    trust: Option<SnpTrust>,
    policy: Option<SnpPolicy>,
}

impl SnpVerifier {
    /// Fail-closed verifier with no roots: rejects every report.
    pub fn new() -> SnpVerifier {
        SnpVerifier { trust: None, policy: None }
    }

    pub fn with_trust(trust: SnpTrust, policy: SnpPolicy) -> SnpVerifier {
        SnpVerifier { trust: Some(trust), policy: Some(policy) }
    }

    pub fn with_pinned_roots(ark_der: Vec<u8>, ask_der: Vec<u8>, product: SnpProduct, policy: SnpPolicy) -> SnpVerifier {
        SnpVerifier::with_trust(SnpTrust { ark_der, ask_der, product, crls: Vec::new() }, policy)
    }

    pub fn with_pinned_roots_pem(ark_pem: &str, ask_pem: &str, product: SnpProduct, policy: SnpPolicy) -> Result<SnpVerifier, String> {
        Ok(SnpVerifier::with_trust(SnpTrust::from_pem(ark_pem, ask_pem, product)?, policy))
    }

    /// Anchor to the embedded real AMD KDS roots for `product` under `policy`.
    pub fn new_with_amd_roots(product: SnpProduct, policy: SnpPolicy) -> Result<SnpVerifier, String> {
        Ok(SnpVerifier::with_trust(SnpTrust::for_product(product)?, policy))
    }

    pub fn with_crl(mut self, crl_der: Vec<u8>) -> SnpVerifier {
        self.trust = self.trust.map(|t| t.with_crl(crl_der));
        self
    }

    /// Verify `report(1184) || vcek_der` at timestamp `at_unix`.
    pub fn verify_at(&self, report_bytes: &[u8], at_unix: i64) -> Result<SnpVerified, SnpError> {
        if report_bytes.len() < REPORT_LEN {
            return Err(SnpError::TooShort(report_bytes.len()));
        }
        let (trust, policy) = match (&self.trust, &self.policy) {
            (Some(t), Some(p)) => (t, p),
            _ => return Err(SnpError::NoPinnedRoots),
        };
        evaluate_snp_core(&report_bytes[..REPORT_LEN], &report_bytes[REPORT_LEN..], trust, policy, at_unix, false)
    }

    /// Verify `report(1184) || vcek_der` at wall-clock `SystemTime::now()`.
    pub fn verify(&self, report_bytes: &[u8]) -> Result<SnpVerified, SnpError> {
        let now = crate::types::VerifyTime::now().map_err(SnpError::Parse)?;
        self.verify_at(report_bytes, now.now_unix)
    }
}

impl Default for SnpVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synthetic::{self, SnpFields, SnpPkiBundle};

    const HONEST_TCB: TcbVersion = TcbVersion { fmc: 0, bootloader: 3, tee: 1, snp: 8, microcode: 72 };
    const HONEST_TURIN_TCB: TcbVersion = TcbVersion { fmc: 2, bootloader: 3, tee: 1, snp: 8, microcode: 72 };
    const HONEST_POLICY: u64 = policy_bits::RESERVED_MBO | policy_bits::SMT;
    const HONEST_GUEST_SVN: u32 = 7;
    const NOW: i64 = 1_800_000_000;

    fn honest_chip_id() -> [u8; CHIP_ID_LEN] {
        let mut c = [0u8; CHIP_ID_LEN];
        for (i, b) in c.iter_mut().enumerate() {
            *b = 0x11u8.wrapping_add(i as u8);
        }
        c
    }

    fn honest_fields(product: SnpProduct) -> SnpFields {
        SnpFields {
            version: if product == SnpProduct::Turin { 4 } else { 2 },
            guest_svn: HONEST_GUEST_SVN,
            policy: HONEST_POLICY,
            vmpl: 0,
            sig_algo: SIG_ALGO_ECDSA_P384_SHA384,
            key_info: 0,
            reported_tcb: if product.has_fmc() { HONEST_TURIN_TCB } else { HONEST_TCB },
            current_tcb: None,
            chip_id: honest_chip_id(),
            measurement: [0xA0u8; MEASUREMENT_LEN],
            report_data: core::array::from_fn(|i| i as u8),
        }
    }

    fn build_bundle(product: SnpProduct, omit: Option<&'static str>) -> SnpPkiBundle {
        let tcb = honest_fields(product).reported_tcb;
        synthetic::build_snp_pki_bundle(product, tcb, honest_chip_id(), omit, false)
    }

    fn proof_for(b: &SnpPkiBundle, f: &SnpFields) -> Vec<u8> {
        let mut out = synthetic::snp_report_from_fields(&b.pki, f, b.product);
        out.extend_from_slice(&b.pki.leaf);
        out
    }

    fn verifier_for(b: &SnpPkiBundle, policy: SnpPolicy) -> SnpVerifier {
        SnpVerifier::with_pinned_roots(b.pki.root.clone(), b.pki.int.clone(), b.product, policy)
    }

    #[test]
    fn fail_closed_without_roots_and_versions_2_through_5_supported() {
        let b = build_bundle(SnpProduct::Milan, None);
        let f = honest_fields(SnpProduct::Milan);
        let proof = proof_for(&b, &f);
        assert_eq!(SnpVerifier::new().verify_at(&proof, NOW).unwrap_err(), SnpError::NoPinnedRoots);
        assert_eq!(SnpVerifier::new().verify_at(&[0u8; 100], NOW).unwrap_err(), SnpError::TooShort(100));

        let v = verifier_for(&b, SnpPolicy::new(HONEST_TCB, HONEST_GUEST_SVN));
        for ver in 2u32..=5 {
            let mut fv = f.clone();
            fv.version = ver;
            let got = v.verify_at(&proof_for(&b, &fv), NOW).expect("v2..=v5 accepted");
            assert_eq!(got.report.version, ver);
            assert_eq!(got.tcb, TcbStatus::MetPolicy);
        }
        for bad_ver in [1u32, 6, 9] {
            let mut fv = f.clone();
            fv.version = bad_ver;
            assert!(matches!(v.verify_at(&proof_for(&b, &fv), NOW), Err(SnpError::Parse(_))));
        }
    }

    #[test]
    fn turin_layout_and_fmc_corroboration_enforced() {
        let b = build_bundle(SnpProduct::Turin, None);
        let v = verifier_for(&b, SnpPolicy::new(HONEST_TURIN_TCB, HONEST_GUEST_SVN));
        let f = honest_fields(SnpProduct::Turin);
        let got = v.verify_at(&proof_for(&b, &f), NOW).expect("Turin passes");
        assert_eq!(got.vcek.tcb, HONEST_TURIN_TCB);
        assert_eq!(got.tcb, TcbStatus::MetPolicy);

        let mut bad_fmc = f;
        bad_fmc.reported_tcb.fmc = 9;
        assert!(matches!(v.verify_at(&proof_for(&b, &bad_fmc), NOW), Err(SnpError::ReportedTcbNotCorroborated { .. })));
    }

    #[test]
    fn launch_policy_corroboration_tcb_floor_and_crl_revocation() {
        let b = build_bundle(SnpProduct::Milan, None);
        let policy = SnpPolicy::new(HONEST_TCB, HONEST_GUEST_SVN);
        let v = verifier_for(&b, policy.clone());
        let f = honest_fields(SnpProduct::Milan);

        // DEBUG refused by default, accepted only via explicit insecure knob.
        let mut dbg = f.clone();
        dbg.policy |= policy_bits::DEBUG;
        assert!(matches!(v.verify_at(&proof_for(&b, &dbg), NOW), Err(SnpError::DebugGuest { .. })));
        let lab = verifier_for(&b, policy.clone().accept_debug_guests_insecure());
        lab.verify_at(&proof_for(&b, &dbg), NOW).expect("lab rig accepts debug");

        // MIGRATE_MA, reserved bit clear, unknown bits, VMPL, GUEST_SVN, VLEK signing key.
        let mut mig = f.clone();
        mig.policy |= policy_bits::MIGRATE_MA;
        assert!(matches!(v.verify_at(&proof_for(&b, &mig), NOW), Err(SnpError::MigrationAgentAllowed { .. })));

        let mut no_mbo = f.clone();
        no_mbo.policy &= !policy_bits::RESERVED_MBO;
        assert!(matches!(v.verify_at(&proof_for(&b, &no_mbo), NOW), Err(SnpError::PolicyReservedBitClear { .. })));

        let mut unk = f.clone();
        unk.policy |= 1 << 40;
        assert!(matches!(v.verify_at(&proof_for(&b, &unk), NOW), Err(SnpError::PolicyUnknownBitsSet { .. })));

        let mut vmpl1 = f.clone();
        vmpl1.vmpl = 1;
        assert_eq!(v.verify_at(&proof_for(&b, &vmpl1), NOW).unwrap_err(), SnpError::VmplNotAllowed { vmpl: 1 });

        let mut low_svn = f.clone();
        low_svn.guest_svn = HONEST_GUEST_SVN - 1;
        assert!(matches!(v.verify_at(&proof_for(&b, &low_svn), NOW), Err(SnpError::GuestSvnBelowMinimum { .. })));

        let mut vlek = f.clone();
        vlek.key_info = 1 << 2;
        assert_eq!(v.verify_at(&proof_for(&b, &vlek), NOW).unwrap_err(), SnpError::SigningKeyNotVcek { signing_key: 1 });

        // F1 corroboration: spoofed REPORTED_TCB & CHIP_ID.
        let mut spoof_tcb = f.clone();
        spoof_tcb.reported_tcb.microcode = 99;
        assert!(matches!(v.verify_at(&proof_for(&b, &spoof_tcb), NOW), Err(SnpError::ReportedTcbNotCorroborated { .. })));

        let mut spoof_chip = f.clone();
        spoof_chip.chip_id[0] ^= 1;
        assert_eq!(v.verify_at(&proof_for(&b, &spoof_chip), NOW).unwrap_err(), SnpError::ChipIdNotCorroborated);

        // CURRENT_TCB below REPORTED_TCB (in any one component) is refused although the VCEK
        // corroborates the reported value; CURRENT_TCB above it is the ordinary case.
        let mut rolled_back = f.clone();
        rolled_back.current_tcb = Some(TcbVersion { microcode: HONEST_TCB.microcode - 1, ..HONEST_TCB });
        assert_eq!(
            v.verify_at(&proof_for(&b, &rolled_back), NOW).unwrap_err(),
            SnpError::CurrentTcbBelowReported { current: rolled_back.current_tcb.unwrap(), reported: HONEST_TCB }
        );
        let mut mixed = f.clone();
        mixed.current_tcb = Some(TcbVersion { microcode: HONEST_TCB.microcode + 5, snp: HONEST_TCB.snp - 1, ..HONEST_TCB });
        assert!(matches!(v.verify_at(&proof_for(&b, &mixed), NOW), Err(SnpError::CurrentTcbBelowReported { .. })));
        let mut ahead = f.clone();
        ahead.current_tcb = Some(TcbVersion { microcode: HONEST_TCB.microcode + 5, ..HONEST_TCB });
        assert_eq!(v.verify_at(&proof_for(&b, &ahead), NOW).unwrap().tcb, TcbStatus::MetPolicy);

        // Down-level TCB floor -> BelowPolicy.
        let high_floor = TcbVersion { microcode: 80, ..HONEST_TCB };
        let strict = verifier_for(&b, SnpPolicy::new(high_floor, HONEST_GUEST_SVN));
        assert_eq!(strict.verify_at(&proof_for(&b, &f), NOW).unwrap().tcb, TcbStatus::BelowPolicy);

        // Missing VCEK extension -> refused.
        let b_missing = build_bundle(SnpProduct::Milan, Some(OID_VCEK_UCODE_SPL));
        let v_missing = verifier_for(&b_missing, policy.clone());
        assert_eq!(
            v_missing.verify_at(&proof_for(&b_missing, &f), NOW).unwrap_err(),
            SnpError::Chain(SnpChainError::VcekExtensionMissing { name: "ucodeSPL" })
        );

        // F3 CRL revocation: non-revoking CRL passes, revoked VCEK / ASK / stale CRL fail.
        let ok_crl = b.ask_crl(&[0x9999], 2100);
        verifier_for(&b, policy.clone()).with_crl(ok_crl).verify_at(&proof_for(&b, &f), NOW).expect("non-revoking CRL passes");

        let rev_vcek = b.ask_crl(&[synthetic::SYNTH_VCEK_SERIAL], 2100);
        assert_eq!(
            verifier_for(&b, policy.clone()).with_crl(rev_vcek).verify_at(&proof_for(&b, &f), NOW).unwrap_err(),
            SnpError::Chain(SnpChainError::Revoked { cert: "VCEK" })
        );

        let rev_ask = b.ark_crl(&[synthetic::SYNTH_ASK_SERIAL], 2100);
        assert_eq!(
            verifier_for(&b, policy.clone()).with_crl(rev_ask).verify_at(&proof_for(&b, &f), NOW).unwrap_err(),
            SnpError::Chain(SnpChainError::Revoked { cert: "ASK" })
        );

        let forged = b.forged_ark_crl(&[], 2100);
        assert!(matches!(
            verifier_for(&b, policy.clone()).with_crl(forged).verify_at(&proof_for(&b, &f), NOW).unwrap_err(),
            SnpError::Chain(SnpChainError::CrlSignature(_))
        ));

        let stale = b.ark_crl(&[], 2021);
        assert!(matches!(
            verifier_for(&b, policy).with_crl(stale).verify_at(&proof_for(&b, &f), NOW).unwrap_err(),
            SnpError::Chain(SnpChainError::CrlNotCurrent(_))
        ));
    }
}
