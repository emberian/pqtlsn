//! The check of a quote against held collateral ([`check`]).
//!
//! Where it differs from `dcap-qvl` 0.7.1, it is stricter:
//!
//! * TD attributes: beside the debug bit, every bit but `SEPT_VE_DISABLE` (required), `PKS`, `KL`
//!   and `PERFMON` is refused, so also `ICSSD`, `LASS`, `TPA` and bits 18 to 22, which the
//!   library lets pass. The whole field is in the platform hash as well (`binding::platform`).
//! * A TD 1.5 whose current TCB (`TEE_TCB_SVN2`) is worse than accepted is refused. The library,
//!   like Intel's QVL, refuses only a revoked current TCB and otherwise reports the launch status.
//! * The collateral must be at most [`crate::MAX_COLLATERAL_AGE_S`] old, not merely unexpired.
//! * A status worse than `SWHardeningNeeded` is a refusal here, not a claim for a later policy.
//! * A quote version 5 with a TD 1.5ex body is refused ([`crate::quote`]).
//!
//! It does not check what a general X.509 path validator would beyond what is listed (names,
//! validity, signatures, revocation): the chain is three fixed certificates under one pinned key.

use crate::collateral::{Advisories, AdvisorySet, Ca, QeIdentity, TcbInfo, CA_TCB_SIGNING};
use crate::quote::{qe, td, Quote};
use crate::x509::{self, Cert, Crl, SgxExtension};
use crate::{Error, Result, Sha256, P256};

/// The collateral a quote is checked against, each item as checked when it was taken (the CAs
/// under the Intel root, each CRL under its issuer, the TCB info and QE identity under the TCB
/// Signing certificate held beside each: the program stores only what it checked, and
/// [`crate::host`] checks before it calls [`check`]). [`check`] checks, at its own time, every
/// date, the CRLs' issuers, and that no certificate of the three chains (the PCK CA, the PCK
/// leaf, the collateral's signers) is revoked or expired.
#[derive(Clone, Copy)]
pub struct Collateral<'a> {
    /// The PCK leaf's issuer: the PCK Platform CA or the PCK Processor CA.
    pub pck_ca: Ca<'a>,
    pub root_crl: Crl<'a>,
    /// The CRL of `pck_ca`.
    pub pck_crl: Crl<'a>,
    pub tcb_info: TcbInfo<'a>,
    /// The TCB Signing certificate `tcb_info` was verified under when it was taken.
    pub tcb_signer: Ca<'a>,
    pub qe_identity: QeIdentity<'a>,
    /// The TCB Signing certificate `qe_identity` was verified under.
    pub qe_signer: Ca<'a>,
}

/// What a passing quote says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attested {
    /// [`crate::EVIDENCE_TDX_ECDSA_P256`]: the format of the evidence checked.
    pub evidence: u8,
    /// [`crate::ALG_ECDSA_P256_SHA256`]: the signature algorithm of the chain that vouches for it.
    pub algorithm: u8,
    /// [`crate::binding::image`] and [`crate::binding::platform`], of version
    /// [`crate::binding::MEASUREMENT_VERSION`].
    pub image: [u8; 32],
    pub platform: [u8; 32],
    /// The TD report's `MROWNER`, which the host sets and neither hash covers.
    pub mrowner: [u8; 48],
    /// The converged status (platform, TDX module, QE; launch and current TCB), at most
    /// [`crate::WORST_ACCEPTED_STATUS`].
    pub status: u8,
    /// The earliest tcbDate among the matched platform, module and QE levels: the platform is
    /// patched to Intel's TCB recovery of that date.
    pub tcb_date: i64,
    /// The smaller `tcbEvaluationDataNumber` of the TCB info and the QE identity.
    pub tcb_eval: u32,
    /// The oldest of the TCB info's and QE identity's `issueDate` and the PCK CRL's `thisUpdate`:
    /// Intel's verdict as of then.
    pub collateral_issued: i64,
    /// The advisories Intel lists on the matched levels.
    pub advisories: AdvisorySet,
    pub fmspc: [u8; 6],
    /// SHA-256 of the platform's PPID (16 bytes, from its PCK certificate): the same for every
    /// quote of one platform, whatever it runs.
    pub ppid_hash: [u8; 32],
    /// [`crate::collateral::CA_PLATFORM`] or [`crate::collateral::CA_PROCESSOR`]: the PCK CA.
    pub pck_ca: u8,
    /// The PCK certificate's `sgxType` and configuration flags ([`x509::FLAG_SMT`] …).
    pub sgx_type: u8,
    pub platform_flags: u8,
    /// SHA-256 of what the attestation key signed (header and TD report): names the quote.
    pub quote_digest: [u8; 32],
}

fn crl_current(c: &Crl<'_>, issuer_cn: &[u8], now: i64) -> Result<()> {
    if c.issuer_cn != issuer_cn {
        return Err(Error::Mismatch("CRL issuer"));
    }
    if now < c.this_update || now > c.next_update {
        return Err(Error::Expired("CRL"));
    }
    Ok(())
}

fn masked_eq(actual: &[u8], expected: &[u8], mask: &[u8]) -> bool {
    actual.len() == expected.len() && actual.len() == mask.len() && actual.iter().zip(expected).zip(mask).all(|((a, e), m)| a & m == e & m)
}

/// Every component of `have` at least its counterpart of `need`; never true of slices of
/// different lengths.
fn dominates(have: &[u8], need: &[u8]) -> bool {
    have.len() == need.len() && have.iter().zip(need).all(|(a, b)| a >= b)
}

/// The TD's attributes: no TUD bit (debug, profiling), `SEPT_VE_DISABLE` set, and of the rest
/// only `PKS`, `KL` and `PERFMON` may be set (so not `MIGRATABLE`, `SERVTD_EXT` or a reserved
/// bit); and, for a TD 1.5 report, no service TD.
fn td_attributes(q: &Quote<'_>) -> Result<()> {
    let a = &q.td[td::TDATTRIBUTES..td::TDATTRIBUTES + 8];
    if a[0] & 0x01 != 0 {
        return Err(Error::Attributes("debug TD"));
    }
    if a[0] != 0 || a[1] != 0 || a[2] != 0 || a[3] & 0x0f != 0 || a[3] & 0x20 != 0 || a[4] != 0 || a[5] != 0 || a[6] != 0 || a[7] & 0x7f != 0 {
        return Err(Error::Attributes("reserved TD attribute bits"));
    }
    if a[3] & 0x10 == 0 {
        return Err(Error::Attributes("SEPT_VE_DISABLE not set"));
    }
    if q.td.len() == crate::quote::TD15_LEN && q.mr(td::MRSERVICETD).iter().any(|&b| b != 0) {
        return Err(Error::Attributes("service TD"));
    }
    Ok(())
}

/// The QE report against the QE identity: (status, date, advisories).
fn qe_policy<'a>(r: &[u8], id: &QeIdentity<'a>) -> Result<(u8, i64, Advisories<'a>)> {
    if &r[qe::MRSIGNER..qe::MRSIGNER + 32] != id.mrsigner() {
        return Err(Error::Mismatch("QE MRSIGNER"));
    }
    if r[qe::ATTRIBUTES] & 0x02 != 0 {
        return Err(Error::Attributes("debug QE"));
    }
    if u16::from_le_bytes([r[qe::ISVPRODID], r[qe::ISVPRODID + 1]]) != id.isvprodid() {
        return Err(Error::Mismatch("QE ISVPRODID"));
    }
    let (misc, misc_mask) = id.miscselect();
    if !masked_eq(&r[qe::MISCSELECT..qe::MISCSELECT + 4], misc, misc_mask) {
        return Err(Error::Mismatch("QE MISCSELECT"));
    }
    let (attr, attr_mask) = id.attributes();
    if !masked_eq(&r[qe::ATTRIBUTES..qe::ATTRIBUTES + 16], attr, attr_mask) {
        return Err(Error::Mismatch("QE ATTRIBUTES"));
    }
    let svn = u16::from_le_bytes([r[qe::ISVSVN], r[qe::ISVSVN + 1]]);
    id.levels().find(|(min, ..)| svn >= *min).map(|(_, date, status, adv)| (status, date, adv)).ok_or(Error::Tcb("QE ISVSVN below every level"))
}

/// The TDX module identity `TDX_<tee[1]>` that judges a module of version `tee[1]`; none for
/// version 0. A version the TCB info has no identity for is refused.
fn module_identity<'a>(info: &TcbInfo<'a>, tee: &[u8; 16]) -> Result<Option<crate::collateral::Module<'a>>> {
    if tee[1] == 0 {
        return Ok(None);
    }
    info.modules().find(|m| m.version == tee[1]).map(Some).ok_or(Error::Mismatch("no TDX module identity for the module's version"))
}

/// The TCB level the platform reaches with TEE TCB SVN `tee`, converged with the level of the
/// TDX module those SVNs name: (status, date), its advisories added to `adv`. When the module's
/// version (`tee[1]`) is not 0, TDX components 0 and 1 are the module identity's to judge and are
/// left out of the level match, as Intel's QVL does.
fn tdx_tcb(info: &TcbInfo<'_>, ext: &SgxExtension, tee: &[u8; 16], adv: &mut AdvisorySet) -> Result<(u8, i64)> {
    let skip = if tee[1] > 0 { 2 } else { 0 };
    let level = info
        .levels()
        .find(|l| ext.pce_svn >= l.pce_svn && dominates(&ext.cpu_svn, l.sgx) && l.tdx.len() == 16 && dominates(&tee[skip..], &l.tdx[skip..]))
        .ok_or(Error::Tcb("no TCB level matches the platform"))?;
    adv.add(&level.advisories);
    let (mut status, mut date) = (level.status, level.date);
    if let Some(m) = module_identity(info, tee)? {
        let (_, mdate, mstatus, madv) = m.levels().find(|(min, ..)| tee[0] >= *min).ok_or(Error::Tcb("TDX module ISVSVN below every level"))?;
        adv.add(&madv);
        status = crate::converge(status, mstatus);
        date = date.min(mdate);
    }
    Ok((status, date))
}

/// The TD report's module signer and attributes against the TCB info: the base module's, or
/// those of the identity the launch TCB names.
fn module_signer(q: &Quote<'_>, info: &TcbInfo<'_>) -> Result<()> {
    let (mut signer, mut attr, mut mask) = info.base_module();
    if let Some(m) = module_identity(info, q.tee_tcb_svn())? {
        (signer, attr, mask) = (m.mrsigner, m.attributes, m.attributes_mask);
    }
    if q.mr(td::MRSIGNERSEAM) != signer {
        return Err(Error::Mismatch("TDX module MRSIGNERSEAM"));
    }
    let seam = &q.td[td::SEAMATTRIBUTES..td::SEAMATTRIBUTES + 8];
    if !masked_eq(seam, attr, mask) || seam.iter().zip(mask).any(|(s, m)| s & !m != 0) {
        return Err(Error::Mismatch("TDX module SEAMATTRIBUTES"));
    }
    Ok(())
}

/// Check `quote` (full or compact) with PCK leaf `pck_leaf` (DER) against `col` at `now` (Unix
/// seconds), requiring `REPORTDATA == expected_report_data` ([`crate::binding::report_data`]).
/// Every signature goes through `ecdsa`; three are the quote's own (PCK leaf under its CA, QE
/// report under the PCK key, the TD report under the attestation key).
///
/// This is the check of evidence format [`crate::EVIDENCE_TDX_ECDSA_P256`]. Another format is
/// another function with its own collateral; what both return is [`Attested`].
pub fn check(
    quote: &Quote<'_>,
    pck_leaf: &[u8],
    col: &Collateral<'_>,
    now: i64,
    expected_report_data: &[u8; 64],
    sha: &impl Sha256,
    ecdsa: &dyn P256,
) -> Result<Attested> {
    // Collateral current at `now`, and recent.
    col.tcb_info.current(now)?;
    col.qe_identity.current(now)?;
    crl_current(&col.root_crl, x509::CN_ROOT, now)?;
    crl_current(&col.pck_crl, col.pck_ca.cn(), now)?;
    let collateral_issued = col.tcb_info.issue().min(col.qe_identity.issue()).min(col.pck_crl.this_update);
    if now - collateral_issued > crate::MAX_COLLATERAL_AGE_S {
        return Err(Error::Expired("collateral older than the accepted age"));
    }
    // Its certificates: still valid, still unrevoked (the signers were checked when their
    // documents were taken; a revocation since then must end those documents, review A3).
    if !matches!(col.pck_ca.kind(), crate::collateral::CA_PLATFORM | crate::collateral::CA_PROCESSOR) {
        return Err(Error::Mismatch("the PCK leaf's issuer is not a PCK CA"));
    }
    col.pck_ca.usable(now, &col.root_crl)?;
    for signer in [&col.tcb_signer, &col.qe_signer] {
        if signer.kind() != CA_TCB_SIGNING {
            return Err(Error::Mismatch("collateral signer is not TCB Signing"));
        }
        signer.usable(now, &col.root_crl)?;
    }

    // The PCK leaf under its CA, not revoked.
    let pck = Cert::parse(pck_leaf)?;
    if pck.subject_cn != x509::CN_PCK {
        return Err(Error::Mismatch("not a PCK certificate"));
    }
    pck.check(col.pck_ca.cn(), &col.pck_ca.key(), now, ecdsa)?;
    if col.pck_crl.serials().any(|s| s == pck.serial) {
        return Err(Error::Revoked);
    }
    let ext = SgxExtension::from_extensions(pck.extensions.ok_or(Error::Malformed("PCK certificate without extensions"))?)?;

    // The QE: its report under the PCK key, binding the attestation key, matching its identity.
    if !ecdsa.verify(&pck.key, quote.qe_report, &quote.qe_sig) {
        return Err(Error::Signature("QE report"));
    }
    let rd = &quote.qe_report[qe::REPORTDATA..qe::REPORTDATA + 64];
    if rd[..32] != sha.hashv(&[&quote.ak, quote.qe_auth]) || rd[32..].iter().any(|&b| b != 0) {
        return Err(Error::Mismatch("QE report does not bind the attestation key"));
    }
    let (qe_status, qe_date, qe_adv) = qe_policy(quote.qe_report, &col.qe_identity)?;

    // The TD report under the attestation key.
    if !ecdsa.verify(&quote.ak, quote.signed, &quote.sig) {
        return Err(Error::Signature("quote"));
    }

    // The platform's TCB: at launch, and (TD 1.5) now.
    if ext.fmspc != col.tcb_info.fmspc() {
        return Err(Error::Mismatch("FMSPC"));
    }
    let mut advisories = AdvisorySet::default();
    advisories.add(&qe_adv);
    let (launch, launch_date) = tdx_tcb(&col.tcb_info, &ext, quote.tee_tcb_svn(), &mut advisories)?;
    module_signer(quote, &col.tcb_info)?;
    let launch = crate::converge(launch, qe_status);
    let (status, platform_date) = match quote.tee_tcb_svn2() {
        None => (launch, launch_date),
        Some(svn2) => {
            let (current, current_date) = tdx_tcb(&col.tcb_info, &ext, svn2, &mut advisories)?;
            let current = crate::converge(current, qe_status);
            if current > crate::WORST_ACCEPTED_STATUS {
                return Err(Error::Tcb("the TD's current TCB (TEE_TCB_SVN2) is worse than accepted"));
            }
            // Launched out of date and updated since is "relaunch advised", which is refused
            // below; otherwise the worse of the two (both accepted) stands.
            (crate::relaunch(launch, current).max(current), launch_date.min(current_date))
        }
    };
    if status > crate::WORST_ACCEPTED_STATUS {
        return Err(Error::Tcb(match status {
            crate::STATUS_TD_RELAUNCH_ADVISED | crate::STATUS_TD_RELAUNCH_ADVISED_CONFIGURATION_NEEDED => {
                "the TD was launched on an out-of-date TCB: relaunch it"
            }
            _ => "TCB status worse than accepted",
        }));
    }
    td_attributes(quote)?;
    if quote.report_data() != expected_report_data {
        return Err(Error::Binding);
    }
    Ok(Attested {
        evidence: crate::EVIDENCE_TDX_ECDSA_P256,
        algorithm: crate::ALG_ECDSA_P256_SHA256,
        image: crate::binding::image(sha, quote),
        platform: crate::binding::platform(sha, quote),
        mrowner: quote.mr(td::MROWNER).try_into().expect("48"),
        status,
        tcb_date: platform_date.min(qe_date),
        tcb_eval: col.tcb_info.eval().min(col.qe_identity.eval()),
        collateral_issued,
        advisories,
        fmspc: ext.fmspc,
        ppid_hash: sha.hashv(&[&ext.ppid]),
        pck_ca: col.pck_ca.kind(),
        sgx_type: ext.sgx_type,
        platform_flags: ext.flags,
        quote_digest: sha.hashv(&[quote.signed]),
    })
}
