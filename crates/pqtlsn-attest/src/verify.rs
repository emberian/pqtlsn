//! The check of a quote against held collateral ([`check`]).

use crate::collateral::{Ca, QeIdentity, TcbInfo};
use crate::quote::{qe, td, Quote};
use crate::x509::{self, Cert, Crl, SgxExtension};
use crate::{Error, Result, Sha256, P256};

/// The collateral a quote is checked against, each item as checked when it was taken (the CA
/// under the Intel root, each CRL under its issuer, the TCB info and QE identity under TCB
/// Signing: the program stores only what it checked, and [`crate::host`] checks before it calls
/// [`check`]). [`check`] checks their dates at its own time and the CRLs' issuers.
#[derive(Clone, Copy)]
pub struct Collateral<'a> {
    /// The PCK leaf's issuer: the PCK Platform CA or the PCK Processor CA.
    pub pck_ca: Ca<'a>,
    pub root_crl: Crl<'a>,
    /// The CRL of `pck_ca`.
    pub pck_crl: Crl<'a>,
    pub tcb_info: TcbInfo<'a>,
    pub qe_identity: QeIdentity<'a>,
}

/// What a passing quote says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attested {
    /// [`crate::binding::measurement`].
    pub measurement: [u8; 32],
    /// The merged status (platform, TDX module, QE), at most [`crate::WORST_ACCEPTED_STATUS`].
    pub status: u8,
    /// The earliest tcbDate among the matched platform, module and QE levels: the platform is
    /// patched to Intel's TCB recovery of that date.
    pub tcb_date: i64,
    pub tcb_eval: u32,
    pub fmspc: [u8; 6],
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
    actual.len() == expected.len() && actual.iter().zip(expected).zip(mask).all(|((a, e), m)| a & m == e & m)
}

/// The TD's attributes as `dcap-qvl` requires them: not a debug TD, no reserved TUD, SEC or OTHER
/// bits, SEPT_VE_DISABLE set; and, for a TD 1.5 report, no service TD.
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

/// The QE report against the QE identity: (status, date).
fn qe_policy(r: &[u8], id: &QeIdentity<'_>) -> Result<(u8, i64)> {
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
    id.levels().find(|(min, _, _)| svn >= *min).map(|(_, date, status)| (status, date)).ok_or(Error::Tcb("QE ISVSVN below every level"))
}

/// The platform's TCB level and the TDX module's: (status, date) merged by severity, earliest date.
fn platform_tcb(q: &Quote<'_>, ext: &SgxExtension, info: &TcbInfo<'_>) -> Result<(u8, i64)> {
    if ext.fmspc != info.fmspc() {
        return Err(Error::Mismatch("FMSPC"));
    }
    let tee = q.tee_tcb_svn();
    let level = info
        .levels()
        .find(|l| ext.pce_svn >= l.pce_svn && ext.cpu_svn.iter().zip(l.sgx).all(|(a, b)| a >= b) && tee.iter().zip(l.tdx).all(|(a, b)| a >= b))
        .ok_or(Error::Tcb("no TCB level matches the platform"))?;
    let (mut status, mut date) = (level.status, level.date);

    // The TDX module: the base identity, or `TDX_<TEE_TCB_SVN[1]>` with its own levels.
    let (module_isvsvn, module_version) = (tee[0], tee[1]);
    let (base_signer, base_attr, base_mask) = info.base_module();
    let (mut signer, mut attr, mut mask) = (base_signer, base_attr, base_mask);
    let mut module = None;
    if module_version > 0 && info.modules().next().is_some() {
        let m = info.modules().find(|m| m.version == module_version).ok_or(Error::Mismatch("no TDX module identity for the module's version"))?;
        (signer, attr, mask) = (m.mrsigner, m.attributes, m.attributes_mask);
        module = Some(m);
    }
    if q.mr(td::MRSIGNERSEAM) != signer {
        return Err(Error::Mismatch("TDX module MRSIGNERSEAM"));
    }
    let seam = &q.td[td::SEAMATTRIBUTES..td::SEAMATTRIBUTES + 8];
    if !masked_eq(seam, attr, mask) || seam.iter().zip(mask).any(|(s, m)| s & !m != 0) {
        return Err(Error::Mismatch("TDX module SEAMATTRIBUTES"));
    }
    if let Some(m) = module {
        let (_, mdate, mstatus) = m.levels().find(|(min, _, _)| module_isvsvn >= *min).ok_or(Error::Tcb("TDX module ISVSVN below every level"))?;
        status = status.max(mstatus);
        date = date.min(mdate);
    }
    Ok((status, date))
}

/// Check `quote` (full or compact) with PCK leaf `pck_leaf` (DER) against `col` at `now` (Unix
/// seconds), requiring `REPORTDATA == expected_report_data` ([`crate::binding::report_data`]).
/// Every signature goes through `ecdsa`; three are the quote's own (PCK leaf under its CA, QE
/// report under the PCK key, the TD report under the attestation key).
pub fn check(
    quote: &Quote<'_>,
    pck_leaf: &[u8],
    col: &Collateral<'_>,
    now: i64,
    expected_report_data: &[u8; 64],
    sha: &impl Sha256,
    ecdsa: &impl P256,
) -> Result<Attested> {
    // Collateral current at `now`.
    col.tcb_info.current(now)?;
    col.qe_identity.current(now)?;
    crl_current(&col.root_crl, x509::CN_ROOT, now)?;
    crl_current(&col.pck_crl, col.pck_ca.cn(), now)?;
    if !matches!(col.pck_ca.kind(), crate::collateral::CA_PLATFORM | crate::collateral::CA_PROCESSOR) {
        return Err(Error::Mismatch("the PCK leaf's issuer is not a PCK CA"));
    }
    col.pck_ca.usable(now, &col.root_crl)?;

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
    let (qe_status, qe_date) = qe_policy(quote.qe_report, &col.qe_identity)?;

    // The TD report under the attestation key.
    if !ecdsa.verify(&quote.ak, quote.signed, &quote.sig) {
        return Err(Error::Signature("quote"));
    }

    let (platform_status, platform_date) = platform_tcb(quote, &ext, &col.tcb_info)?;
    let status = platform_status.max(qe_status);
    if status > crate::WORST_ACCEPTED_STATUS {
        return Err(Error::Tcb("TCB status worse than accepted"));
    }
    td_attributes(quote)?;
    if quote.report_data() != expected_report_data {
        return Err(Error::Binding);
    }
    Ok(Attested {
        measurement: crate::binding::measurement(sha, quote),
        status,
        tcb_date: platform_date.min(qe_date),
        tcb_eval: col.tcb_info.eval().min(col.qe_identity.eval()),
        fmspc: ext.fmspc,
        quote_digest: sha.hashv(&[quote.signed]),
    })
}
