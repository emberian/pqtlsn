//! An attested pqtlsn seat: the check of an Intel TDX quote that says a seat's keys were made by
//! measured code, run the same way by the Solana program and by every reader off-chain.
//!
//! **What a pass means.** Intel's DCAP chain holds: the PCK certificate chains to the Intel SGX Root
//! CA under CRLs no older than their posted next-update; Intel's quoting enclave (QE) signed its
//! report under the PCK key, and the report binds the attestation key; the attestation key signed
//! the TD report; the platform's TCB level (CPU SVNs, PCE SVN, TEE TCB SVN, TDX module identity) and
//! the QE's are matched against Intel-signed TCB info and QE identity, and are at most
//! [`STATUS_SW_HARDENING_NEEDED`]; the TD is not a debug TD and runs an Intel-signed TDX module; and
//! its `REPORTDATA` is [`binding::report_data`] of the seat's key. What it does not mean is in
//! `docs/DESIGN.md` ("Attested seats"): Intel and the cloud's firmware are trusted, physical attacks
//! break it, and the signatures are classical.
//!
//! **One checker, two signature checkers.** Everything but SHA-256 and P-256 ECDSA is here, without
//! allocation or dependencies ([`Sha256`], [`P256`] are the caller's). The program supplies the
//! `sol_sha256` syscall and a [`P256`] that looks the triple up in the transaction's secp256r1
//! precompile instruction (which the runtime has already verified); a reader supplies the `p256`
//! crate (feature `host`, [`host`]). Collateral is parsed once into fixed layouts
//! ([`collateral`]) that the program stores in accounts and a reader keeps in memory, so both
//! evaluate the same bytes.
//!
//! The algorithm follows Intel's DCAP quote verification as `dcap-qvl` 0.7.1 implements it: TCB
//! levels ordered by SGX SVNs, PCE SVN, then TDX SVNs; the first level every SVN meets, TDX
//! components 0 and 1 left to the TDX module identity `TDX_<TEE_TCB_SVN[1]>` when the module's
//! version is not 0; that identity overriding the module's expected signer and attributes and
//! supplying the module's status; a QE or module status changing the platform's only when it is
//! `OutOfDate` or `Revoked` ([`converge`]); a TD 1.5 report's current TCB (`TEE_TCB_SVN2`)
//! appraised beside its launch TCB ([`relaunch`]). It is tested against the library's vectors.
//! Where this checker is stricter than the library, [`verify`] says so.
//!
//! **Evidence formats.** A registration names its evidence format ([`EVIDENCE_TDX_ECDSA_P256`] is
//! the only one) and a pass records the signature algorithm of the chain that admitted it
//! ([`ALG_ECDSA_P256_SHA256`]). Intel has said TDX gets ML-DSA attestation on a later hardware
//! generation only; a second format is a second checker beside [`verify::check`] under its own
//! format number, and nothing recorded about seats admitted under this one changes.

#![no_std]

#[cfg(feature = "host")]
extern crate std;

pub mod binding;
pub mod collateral;
pub mod der;
pub mod json;
#[cfg(feature = "ladder")]
pub mod ladder;
pub mod precompile;
pub mod quote;
pub mod time;
pub mod verify;
pub mod x509;

#[cfg(feature = "host")]
pub mod host;
#[cfg(feature = "test-pki")]
pub mod test_pki;
#[cfg(feature = "host")]
pub mod tsm;

/// Why a check failed. Every failure is a refusal: no partial result leaves the checker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed DER, quote, JSON or stored collateral.
    Malformed(&'static str),
    /// A signature the check needs is not valid (or, on-chain, not in the precompile instruction).
    Signature(&'static str),
    /// A certificate, CRL or collateral item outside its validity at the check's time.
    Expired(&'static str),
    /// Collateral older than what is already held.
    Stale(&'static str),
    /// A certificate on a revocation list.
    Revoked,
    /// The quote and the collateral do not match (FMSPC, QE identity, TDX module).
    Mismatch(&'static str),
    /// No TCB level the platform reaches, or a status worse than accepted.
    Tcb(&'static str),
    /// The TD's attributes refuse it (debug or profiling, reserved bits, migratable, no
    /// SEPT_VE_DISABLE, a service TD).
    Attributes(&'static str),
    /// `REPORTDATA` is not the binding of the seat's key.
    Binding,
}

pub type Result<T> = core::result::Result<T, Error>;

/// SHA-256, supplied by the caller (`sol_sha256` on-chain, `sha2` off-chain).
pub trait Sha256 {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32];
}

/// P-256 ECDSA with SHA-256 over `msg`, supplied by the caller. `pk` is the uncompressed point
/// without its `0x04` prefix (x ‖ y), `sig` is `r ‖ s` as Intel encodes it (either half of `s`: a
/// checker that needs low `s`, as Solana's precompile does, compares against `(r, n − s)`).
pub trait P256 {
    fn verify(&self, pk: &[u8; 64], msg: &[u8], sig: &[u8; 64]) -> bool;
}

/// Platform TCB statuses, by severity (Intel's order). A pass carries the merged status, at most
/// [`STATUS_SW_HARDENING_NEEDED`].
pub const STATUS_UP_TO_DATE: u8 = 0;
pub const STATUS_SW_HARDENING_NEEDED: u8 = 1;
pub const STATUS_CONFIGURATION_NEEDED: u8 = 2;
pub const STATUS_CONFIGURATION_AND_SW_HARDENING_NEEDED: u8 = 3;
pub const STATUS_OUT_OF_DATE: u8 = 4;
pub const STATUS_OUT_OF_DATE_CONFIGURATION_NEEDED: u8 = 5;
pub const STATUS_REVOKED: u8 = 6;
/// TD 1.5 only: the TD was launched on an out-of-date TCB and its current TCB (after a
/// TD-preserving module update) is not out of date. Never in collateral; never accepted here (a
/// seat keeps nothing across a boot, so relaunching costs it nothing).
pub const STATUS_TD_RELAUNCH_ADVISED: u8 = 7;
pub const STATUS_TD_RELAUNCH_ADVISED_CONFIGURATION_NEEDED: u8 = 8;

/// Converge a platform status with the status of a component (the QE, or the TDX module), as
/// Intel's QVL does (`convergeTcbStatuses`): only an `OutOfDate` or `Revoked` component changes it.
#[must_use]
pub const fn converge(platform: u8, component: u8) -> u8 {
    match (component, platform) {
        (STATUS_REVOKED, _) => STATUS_REVOKED,
        (STATUS_OUT_OF_DATE, STATUS_UP_TO_DATE | STATUS_SW_HARDENING_NEEDED) => STATUS_OUT_OF_DATE,
        (STATUS_OUT_OF_DATE, STATUS_CONFIGURATION_NEEDED | STATUS_CONFIGURATION_AND_SW_HARDENING_NEEDED) => STATUS_OUT_OF_DATE_CONFIGURATION_NEEDED,
        _ => platform,
    }
}

/// The status of a TD 1.5 from its launch status and its current one, as Intel's QVL does
/// (`checkForRelaunch`): launched out of date, no longer out of date, is "relaunch advised".
#[must_use]
pub const fn relaunch(launch: u8, current: u8) -> u8 {
    const fn needs_configuration(s: u8) -> bool {
        matches!(
            s,
            STATUS_CONFIGURATION_NEEDED
                | STATUS_OUT_OF_DATE_CONFIGURATION_NEEDED
                | STATUS_CONFIGURATION_AND_SW_HARDENING_NEEDED
                | STATUS_TD_RELAUNCH_ADVISED_CONFIGURATION_NEEDED
        )
    }
    match (launch, current) {
        (
            STATUS_OUT_OF_DATE | STATUS_OUT_OF_DATE_CONFIGURATION_NEEDED,
            STATUS_UP_TO_DATE | STATUS_SW_HARDENING_NEEDED | STATUS_CONFIGURATION_NEEDED | STATUS_CONFIGURATION_AND_SW_HARDENING_NEEDED,
        ) => {
            if needs_configuration(launch) || needs_configuration(current) {
                STATUS_TD_RELAUNCH_ADVISED_CONFIGURATION_NEEDED
            } else {
                STATUS_TD_RELAUNCH_ADVISED
            }
        }
        _ => launch,
    }
}

/// The evidence format of an Intel TDX DCAP quote (version 4 or 5) with an ECDSA P-256
/// attestation key and a PCK certificate chain: what [`verify::check`] checks.
pub const EVIDENCE_TDX_ECDSA_P256: u8 = 1;
/// The signature algorithm of every link of that chain (root, CA, PCK, QE, attestation key,
/// collateral): ECDSA P-256 with SHA-256. Classical: a quantum adversary forges it.
pub const ALG_ECDSA_P256_SHA256: u8 = 1;

/// How old the collateral a quote is checked against may be, in seconds: the TCB info's and the
/// QE identity's `issueDate` and the PCK CRL's `thisUpdate` (Intel's PCS makes all three anew for
/// each request, so a fetch is seconds old). Intel's own bound is `nextUpdate`, 30 days after
/// issue: for that long a stalled or hostile poster could keep a platform's old verdict alive
/// after Intel changed it. Seven days is the bound NEAR adopted for the same reason
/// (`near/mpc` issue 3042); it leaves a keeper that posts daily six days of outage. The root CRL
/// is exempt: Intel issues it about once a year, and it is bounded by its `nextUpdate`.
pub const MAX_COLLATERAL_AGE_S: i64 = 7 * 86_400;

/// How long a registration counts, in seconds. A registration is a check of one quote against
/// the collateral held that day; after this long the seat must present a fresh quote (bound to
/// a recent slot hash) and be checked against the collateral held then. Two days is the
/// shortest period a peer uses (NEAR's `verify_tee`; Switchboard re-verifies in 7 days, Oasis in
/// epochs): with [`MAX_COLLATERAL_AGE_S`] a verdict Intel withdrew stops counting within 9 days
/// at worst, against 30 days and never. It is not shorter because a seat re-registers itself
/// daily and one missed day (its RPC provider down, the chain congested) must not end it.
pub const ATTESTATION_PERIOD_S: i64 = 2 * 86_400;

/// The longest `nextUpdate − issueDate` of a TCB info or QE identity (Intel's is 30 days), and
/// the largest `tcbEvaluationDataNumber` (Intel's is 20 as of 2026-12 and rises by one per TCB
/// recovery). Bounds on what a stolen TCB Signing key could post before Intel revokes it.
pub const MAX_COLLATERAL_VALIDITY_S: i64 = 35 * 86_400;
pub const MAX_TCB_EVAL: u32 = 4096;

/// The worst merged status a pass accepts. `SWHardeningNeeded` means Intel knows of an attack the
/// platform's microcode cannot close and software must mitigate; the status is stored, so a
/// consumer may insist on [`STATUS_UP_TO_DATE`].
pub const WORST_ACCEPTED_STATUS: u8 = STATUS_SW_HARDENING_NEEDED;

/// The status named `s` in Intel's TCB info and QE identity.
#[must_use]
pub fn status_from_name(s: &[u8]) -> Option<u8> {
    Some(match s {
        b"UpToDate" => STATUS_UP_TO_DATE,
        b"SWHardeningNeeded" => STATUS_SW_HARDENING_NEEDED,
        b"ConfigurationNeeded" => STATUS_CONFIGURATION_NEEDED,
        b"ConfigurationAndSWHardeningNeeded" => STATUS_CONFIGURATION_AND_SW_HARDENING_NEEDED,
        b"OutOfDate" => STATUS_OUT_OF_DATE,
        b"OutOfDateConfigurationNeeded" => STATUS_OUT_OF_DATE_CONFIGURATION_NEEDED,
        b"Revoked" => STATUS_REVOKED,
        _ => return None,
    })
}

/// The Intel SGX Root CA's P-256 public key (x ‖ y): every DCAP chain ends here. It is the key of
/// the self-signed certificate Intel publishes at
/// `https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer`
/// (DER SHA-256 `44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3`), checked
/// against that certificate by this crate's tests.
pub const INTEL_SGX_ROOT_CA_KEY: [u8; 64] = [
    0x0b, 0xa9, 0xc4, 0xc0, 0xc0, 0xc8, 0x61, 0x93, 0xa3, 0xfe, 0x23, 0xd6, 0xb0, 0x2c, 0xda, 0x10, 0xa8, 0xbb, 0xd4, 0xe8, 0x8e, 0x48, 0xb4, 0x45,
    0x85, 0x61, 0xa3, 0x6e, 0x70, 0x55, 0x25, 0xf5, 0x67, 0x91, 0x8e, 0x2e, 0xdc, 0x88, 0xe4, 0x0d, 0x86, 0x0b, 0xd0, 0xcc, 0x4e, 0xe2, 0x6a, 0xac,
    0xc9, 0x88, 0xe5, 0x05, 0xa9, 0x53, 0x55, 0x8c, 0x45, 0x3f, 0x6b, 0x09, 0x04, 0xae, 0x73, 0x94,
];

/// The root of the test PKI (`test_pki`, scalar `0x11` repeated): a program built with
/// `attest-test-root` pins it for LiteSVM tests. Nothing Intel signed chains to it, and nothing it
/// signs chains to [`INTEL_SGX_ROOT_CA_KEY`].
pub const TEST_ROOT_KEY: [u8; 64] = [
    0x02, 0x17, 0xe6, 0x17, 0xf0, 0xb6, 0x44, 0x39, 0x28, 0x27, 0x8f, 0x96, 0x99, 0x9e, 0x69, 0xa2, 0x3a, 0x4f, 0x2c, 0x15, 0x2b, 0xdf, 0x6d, 0x6c,
    0xdf, 0x66, 0xe5, 0xb8, 0x02, 0x82, 0xd4, 0xed, 0x19, 0x4a, 0x7d, 0xeb, 0xcb, 0x97, 0x71, 0x2d, 0x2d, 0xda, 0x3c, 0xa8, 0x5a, 0xa8, 0x76, 0x5a,
    0x56, 0xf4, 0x5f, 0xc7, 0x58, 0x59, 0x96, 0x52, 0xf2, 0x89, 0x7c, 0x65, 0x30, 0x6e, 0x57, 0x94,
];
