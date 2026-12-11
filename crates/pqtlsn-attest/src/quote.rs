//! An Intel TDX quote, DCAP version 4 or 5, with ECDSA P-256 attestation key and QE certification
//! data (type 6) carrying the PCK chain (type 5). A version 5 quote's body is a TD 1.0 report
//! (type 2) or a TD 1.5 report (type 3); the TD 1.5ex body (type 4, which adds a VM index and the
//! service TD bindings of a partitioned or migratable TD) is refused: nothing a seat runs as makes
//! one, and its added fields would be unpinned.
//!
//! A full quote (about 5 KB, most of it the PEM PCK chain) does not fit one Solana transaction. Its
//! [compact form](Quote::write_compact) does: the signed header and TD report, the quote signature,
//! the attestation key, the QE report, its signature and the QE authentication data. The PCK leaf
//! travels separately as DER.

use crate::{Error, Result};

pub const HEADER_LEN: usize = 48;
pub const TD10_LEN: usize = 584;
pub const TD15_LEN: usize = 648;
pub const QE_REPORT_LEN: usize = 384;
/// The QE authentication data's length, as every Intel QE produces it and `dcap-qvl` requires.
pub const QE_AUTH_LEN: usize = 32;
const TEE_TDX: u32 = 0x81;
const AK_P256: u16 = 2;
const CERT_QE_REPORT: u16 = 6;
const CERT_PCK_CHAIN: u16 = 5;
/// Intel's QE vendor ID.
pub const INTEL_QE_VENDOR_ID: [u8; 16] = [0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07];

/// Offsets in a TD report (1.0; 1.5 appends TEE_TCB_SVN2 and MRSERVICETD).
pub mod td {
    pub const TEE_TCB_SVN: usize = 0; // 16
    pub const MRSEAM: usize = 16; // 48
    pub const MRSIGNERSEAM: usize = 64; // 48
    pub const SEAMATTRIBUTES: usize = 112; // 8
    pub const TDATTRIBUTES: usize = 120; // 8
    pub const XFAM: usize = 128; // 8
    pub const MRTD: usize = 136; // 48
    pub const MRCONFIGID: usize = 184; // 48
    pub const MROWNER: usize = 232; // 48
    pub const MROWNERCONFIG: usize = 280; // 48
    pub const RTMR0: usize = 328; // 48
    pub const RTMR1: usize = 376;
    pub const RTMR2: usize = 424;
    pub const RTMR3: usize = 472;
    pub const REPORTDATA: usize = 520; // 64
    /// The TD's current TCB, which differs from [`TEE_TCB_SVN`] (its TCB at launch) after a
    /// TD-preserving update of the TDX module. TD 1.5 only.
    pub const TEE_TCB_SVN2: usize = 584; // 16
    pub const MRSERVICETD: usize = 600; // 48, TD 1.5 only
}

/// Offsets in an SGX enclave report (the QE's).
pub mod qe {
    pub const CPUSVN: usize = 0;
    pub const MISCSELECT: usize = 16; // 4
    pub const ATTRIBUTES: usize = 48; // 16
    pub const MRSIGNER: usize = 128; // 32
    pub const ISVPRODID: usize = 256; // u16
    pub const ISVSVN: usize = 258; // u16
    pub const REPORTDATA: usize = 320; // 64
}

/// A TDX quote's parts.
#[derive(Clone, Copy, Debug)]
pub struct Quote<'a> {
    pub version: u16,
    /// What the attestation key signed: the header, (v5) the body's type and size, and the TD report.
    pub signed: &'a [u8],
    /// The TD report (1.0 or 1.5).
    pub td: &'a [u8],
    pub sig: [u8; 64],
    pub ak: [u8; 64],
    pub qe_report: &'a [u8],
    pub qe_sig: [u8; 64],
    pub qe_auth: &'a [u8],
    /// The PEM PCK chain (leaf first), when parsed from a full quote.
    pub pck_chain: Option<&'a [u8]>,
}

const BAD: Error = Error::Malformed("quote");

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(at..at + 2).ok_or(BAD)?.try_into().expect("2")))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(at..at + 4).ok_or(BAD)?.try_into().expect("4")))
}

fn arr64(b: &[u8], at: usize) -> Result<[u8; 64]> {
    Ok(b.get(at..at + 64).ok_or(BAD)?.try_into().expect("64"))
}

/// The header and TD report at the start of `b`: (signed bytes, TD report, rest).
fn signed_part(b: &[u8]) -> Result<(u16, &[u8], &[u8], &[u8])> {
    let version = u16_at(b, 0)?;
    if u16_at(b, 2)? != AK_P256 || u32_at(b, 4)? != TEE_TDX || b.get(12..28) != Some(&INTEL_QE_VENDOR_ID[..]) {
        return Err(Error::Malformed("not an Intel TDX quote with a P-256 attestation key"));
    }
    let (signed_len, td_at, td_len) = match version {
        4 => (HEADER_LEN + TD10_LEN, HEADER_LEN, TD10_LEN),
        5 => {
            let len = match (u16_at(b, HEADER_LEN)?, u32_at(b, HEADER_LEN + 2)?) {
                (2, 584) => TD10_LEN,
                (3, 648) => TD15_LEN,
                _ => return Err(Error::Malformed("quote v5 body type")),
            };
            (HEADER_LEN + 6 + len, HEADER_LEN + 6, len)
        }
        _ => return Err(Error::Malformed("quote version")),
    };
    let signed = b.get(..signed_len).ok_or(BAD)?;
    Ok((version, signed, &signed[td_at..td_at + td_len], &b[signed_len..]))
}

impl<'a> Quote<'a> {
    /// Parse a full quote (followed by zero padding at most).
    pub fn parse(b: &'a [u8]) -> Result<Self> {
        let (version, signed, td, rest) = signed_part(b)?;
        let sig_len = u32_at(rest, 0)? as usize;
        let s = rest.get(4..4 + sig_len).ok_or(BAD)?;
        // The guest's quote buffer is fixed-size: what follows the signature data may be zero
        // padding, and nothing else.
        if rest[4 + sig_len..].iter().any(|&b| b != 0) {
            return Err(Error::Malformed("bytes after the quote"));
        }
        let (sig, ak) = (arr64(s, 0)?, arr64(s, 64)?);
        if u16_at(s, 128)? != CERT_QE_REPORT {
            return Err(Error::Malformed("certification data is not a QE report"));
        }
        let c = s.get(134..134 + u32_at(s, 130)? as usize).ok_or(BAD)?;
        if s.len() != 134 + c.len() {
            return Err(BAD);
        }
        let qe_report = c.get(..QE_REPORT_LEN).ok_or(BAD)?;
        let qe_sig = arr64(c, QE_REPORT_LEN)?;
        let auth_len = usize::from(u16_at(c, QE_REPORT_LEN + 64)?);
        let auth_at = QE_REPORT_LEN + 66;
        let qe_auth = c.get(auth_at..auth_at + auth_len).ok_or(BAD)?;
        let inner = &c[auth_at + auth_len..];
        if u16_at(inner, 0)? != CERT_PCK_CHAIN {
            return Err(Error::Malformed("QE certification data is not a PCK chain"));
        }
        let chain = inner.get(6..6 + u32_at(inner, 2)? as usize).ok_or(BAD)?;
        if inner.len() != 6 + chain.len() {
            return Err(BAD);
        }
        let q = Self { version, signed, td, sig, ak, qe_report, qe_sig, qe_auth, pck_chain: Some(chain) };
        q.lengths()?;
        Ok(q)
    }

    fn lengths(&self) -> Result<()> {
        if self.qe_auth.len() != QE_AUTH_LEN {
            return Err(Error::Malformed("QE authentication data length"));
        }
        Ok(())
    }

    /// The compact form's length for a quote of this version and body.
    #[must_use]
    pub fn compact_len(&self) -> usize {
        self.signed.len() + 64 + 64 + QE_REPORT_LEN + 64 + QE_AUTH_LEN
    }

    /// Write the compact form: signed ‖ sig ‖ ak ‖ QE report ‖ QE sig ‖ QE auth data. `out` must be
    /// [`Quote::compact_len`] bytes.
    pub fn write_compact(&self, out: &mut [u8]) -> Result<()> {
        if out.len() != self.compact_len() {
            return Err(BAD);
        }
        let mut at = 0;
        for part in [self.signed, &self.sig, &self.ak, self.qe_report, &self.qe_sig, self.qe_auth] {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        Ok(())
    }

    /// Parse a compact form, exactly.
    pub fn parse_compact(b: &'a [u8]) -> Result<Self> {
        let (version, signed, td, rest) = signed_part(b)?;
        if rest.len() != 64 + 64 + QE_REPORT_LEN + 64 + QE_AUTH_LEN {
            return Err(Error::Malformed("compact quote length"));
        }
        let qe_at = 128;
        Ok(Self {
            version,
            signed,
            td,
            sig: arr64(rest, 0)?,
            ak: arr64(rest, 64)?,
            qe_report: &rest[qe_at..qe_at + QE_REPORT_LEN],
            qe_sig: arr64(rest, qe_at + QE_REPORT_LEN)?,
            qe_auth: &rest[qe_at + QE_REPORT_LEN + 64..],
            pck_chain: None,
        })
    }

    /// A 48-byte measurement register of the TD report at `at` ([`td`]).
    #[must_use]
    pub fn mr(&self, at: usize) -> &'a [u8] {
        &self.td[at..at + 48]
    }

    #[must_use]
    pub fn report_data(&self) -> &'a [u8] {
        &self.td[td::REPORTDATA..td::REPORTDATA + 64]
    }

    /// The TD's TCB when it was launched.
    #[must_use]
    pub fn tee_tcb_svn(&self) -> &'a [u8; 16] {
        self.td[td::TEE_TCB_SVN..td::TEE_TCB_SVN + 16].try_into().expect("16")
    }

    /// The TD's current TCB (`TEE_TCB_SVN2`), which only a TD 1.5 report carries.
    #[must_use]
    pub fn tee_tcb_svn2(&self) -> Option<&'a [u8; 16]> {
        (self.td.len() == TD15_LEN).then(|| self.td[td::TEE_TCB_SVN2..td::TEE_TCB_SVN2 + 16].try_into().expect("16"))
    }

    /// `TDATTRIBUTES` and `XFAM`, 8 bytes each.
    #[must_use]
    pub fn td_attributes(&self) -> &'a [u8] {
        &self.td[td::TDATTRIBUTES..td::TDATTRIBUTES + 8]
    }

    #[must_use]
    pub fn xfam(&self) -> &'a [u8] {
        &self.td[td::XFAM..td::XFAM + 8]
    }
}
