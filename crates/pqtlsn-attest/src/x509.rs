//! The X.509 a DCAP chain holds: Intel's CA certificates, the PCK leaf with its SGX extension, and
//! CRLs. Only what the check uses is read; everything is ECDSA P-256 with SHA-256.

use crate::der::{self, Reader};
use crate::{Error, Result, P256};

const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const CN: &[u8] = &[0x55, 0x04, 0x03];
/// 1.2.840.113741.1.13.1, Intel's SGX extension of a PCK certificate.
const SGX_EXT: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01];

/// The subject CNs of Intel's DCAP certificates.
pub const CN_ROOT: &[u8] = b"Intel SGX Root CA";
pub const CN_PLATFORM_CA: &[u8] = b"Intel SGX PCK Platform CA";
pub const CN_PROCESSOR_CA: &[u8] = b"Intel SGX PCK Processor CA";
pub const CN_TCB_SIGNING: &[u8] = b"Intel SGX TCB Signing";
pub const CN_PCK: &[u8] = b"Intel SGX PCK Certificate";

/// A certificate's fields this checker uses.
#[derive(Clone, Copy, Debug)]
pub struct Cert<'a> {
    /// The signed bytes (the TBSCertificate's TLV).
    pub tbs: &'a [u8],
    pub sig: [u8; 64],
    /// The serial number, unsigned big-endian (at most 20 bytes).
    pub serial: &'a [u8],
    pub issuer_cn: &'a [u8],
    pub subject_cn: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    pub key: [u8; 64],
    /// The contents of the extensions SEQUENCE, if any.
    pub extensions: Option<&'a [u8]>,
}

fn alg_is_ecdsa_sha256(r: &mut Reader<'_>) -> Result<()> {
    let mut alg = r.sequence()?;
    if alg.expect(der::OID)?.value != ECDSA_WITH_SHA256 || !alg.is_empty() {
        return Err(Error::Malformed("not ecdsa-with-SHA256"));
    }
    Ok(())
}

/// The CN of a Name (the last one, if there are several; Intel's names have one).
fn common_name(name: &[u8]) -> Result<&[u8]> {
    let mut rdns = Reader::new(name);
    let mut cn = None;
    while !rdns.is_empty() {
        let mut set = Reader::new(rdns.expect(der::SET)?.value);
        while !set.is_empty() {
            let mut atv = set.sequence()?;
            let oid = atv.expect(der::OID)?.value;
            let v = atv.any()?;
            if oid == CN {
                if v.tag != der::UTF8_STRING && v.tag != der::PRINTABLE_STRING {
                    return Err(Error::Malformed("CN type"));
                }
                cn = Some(v.value);
            }
        }
    }
    cn.ok_or(Error::Malformed("no CN"))
}

fn signature_value(r: &mut Reader<'_>) -> Result<[u8; 64]> {
    match r.expect(der::BIT_STRING)?.value {
        [0, sig @ ..] => der::ecdsa_sig(sig),
        _ => Err(Error::Malformed("signature bits")),
    }
}

impl<'a> Cert<'a> {
    /// Parse a DER certificate.
    pub fn parse(der: &'a [u8]) -> Result<Self> {
        let mut outer = Reader::new(der);
        let mut cert = outer.sequence()?;
        if !outer.is_empty() {
            return Err(Error::Malformed("bytes after the certificate"));
        }
        let tbs_tlv = cert.expect(der::SEQUENCE)?;
        alg_is_ecdsa_sha256(&mut cert)?;
        let sig = signature_value(&mut cert)?;
        if !cert.is_empty() {
            return Err(Error::Malformed("certificate fields"));
        }
        let mut tbs = Reader::new(tbs_tlv.value);
        let version = tbs.expect(0xa0)?;
        if version.value != [der::INTEGER, 1, 2] {
            return Err(Error::Malformed("not an X.509 v3 certificate"));
        }
        let serial = der::unsigned(tbs.expect(der::INTEGER)?.value)?;
        if serial.len() > 20 {
            return Err(Error::Malformed("serial"));
        }
        alg_is_ecdsa_sha256(&mut tbs)?;
        let issuer_cn = common_name(tbs.expect(der::SEQUENCE)?.value)?;
        let mut validity = tbs.sequence()?;
        let nb = validity.any()?;
        let na = validity.any()?;
        let not_before = crate::time::x509(nb.tag, nb.value)?;
        let not_after = crate::time::x509(na.tag, na.value)?;
        let subject_cn = common_name(tbs.expect(der::SEQUENCE)?.value)?;
        let key = der::p256_spki(tbs.expect(der::SEQUENCE)?.raw)?;
        let mut extensions = None;
        while !tbs.is_empty() {
            let t = tbs.any()?;
            match t.tag {
                0x81 | 0x82 => {}
                0xa3 if extensions.is_none() => {
                    let mut e = Reader::new(t.value);
                    extensions = Some(e.expect(der::SEQUENCE)?.value);
                    if !e.is_empty() {
                        return Err(Error::Malformed("extensions"));
                    }
                }
                _ => return Err(Error::Malformed("TBSCertificate field")),
            }
        }
        Ok(Self { tbs: tbs_tlv.raw, sig, serial, issuer_cn, subject_cn, not_before, not_after, key, extensions })
    }

    /// Signed by `issuer_key`, issued under `issuer_cn`, and valid at `now`.
    pub fn check(&self, issuer_cn: &[u8], issuer_key: &[u8; 64], now: i64, ecdsa: &impl P256) -> Result<()> {
        if self.issuer_cn != issuer_cn {
            return Err(Error::Mismatch("certificate issuer"));
        }
        if now < self.not_before || now > self.not_after {
            return Err(Error::Expired("certificate"));
        }
        if !ecdsa.verify(issuer_key, self.tbs, &self.sig) {
            return Err(Error::Signature("certificate"));
        }
        Ok(())
    }
}

/// What a PCK certificate's SGX extension says about its platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SgxExtension {
    pub cpu_svn: [u8; 16],
    pub pce_svn: u16,
    pub fmspc: [u8; 6],
    /// The Platform Provisioning ID: one per platform (a processor package set), the same in
    /// every PCK certificate Intel issues it.
    pub ppid: [u8; 16],
    pub pce_id: [u8; 2],
    /// 0 standard, 1 scalable, 2 scalable with integrity.
    pub sgx_type: u8,
    /// [`FLAG_DYNAMIC_PLATFORM`], [`FLAG_CACHED_KEYS`], [`FLAG_SMT`] where the certificate says
    /// `TRUE`, and [`FLAGS_PRESENT`] if it has the configuration at all (a Processor CA's
    /// certificate has none).
    pub flags: u8,
}

/// The platform may gain processor packages after registration.
pub const FLAG_DYNAMIC_PLATFORM: u8 = 1;
/// The platform's root keys are cached by its registration service.
pub const FLAG_CACHED_KEYS: u8 = 2;
/// Simultaneous multithreading is on.
pub const FLAG_SMT: u8 = 4;
pub const FLAGS_PRESENT: u8 = 0x80;

impl SgxExtension {
    /// The SGX extension of a PCK certificate's extensions: PPID (`…13.1.1`), CPUSVN
    /// (`…13.1.2.18`), PCESVN (`…13.1.2.17`), PCEID (`…13.1.3`), FMSPC (`…13.1.4`) and the SGX
    /// type (`…13.1.5`), each exactly once, and the configuration flags (`…13.1.7`) at most once.
    pub fn from_extensions(exts: &[u8]) -> Result<Self> {
        let bad = Error::Malformed("SGX extension");
        let mut r = Reader::new(exts);
        let mut found = None;
        while !r.is_empty() {
            let mut ext = r.sequence()?;
            let oid = ext.expect(der::OID)?.value;
            ext.optional(der::BOOLEAN)?;
            let value = ext.expect(der::OCTET_STRING)?.value;
            if oid == SGX_EXT {
                if found.is_some() {
                    return Err(bad);
                }
                found = Some(value);
            }
        }
        let mut outer = Reader::new(found.ok_or(bad)?);
        let mut items = outer.sequence()?;
        let (mut cpu_svn, mut pce_svn, mut fmspc, mut ppid, mut pce_id, mut sgx_type, mut flags) = (None, None, None, None, None, None, None);
        let sub = |oid: &[u8], n: &[u8]| oid.len() == SGX_EXT.len() + n.len() && oid.starts_with(SGX_EXT) && &oid[SGX_EXT.len()..] == n;
        // One value per field: a second one is refused, whichever would have been read.
        fn once<T>(slot: &mut Option<T>, v: T) -> Result<()> {
            match slot.replace(v) {
                None => Ok(()),
                Some(_) => Err(Error::Malformed("SGX extension")),
            }
        }
        while !items.is_empty() {
            let mut item = items.sequence()?;
            let oid = item.expect(der::OID)?.value;
            if sub(oid, &[1]) {
                once(&mut ppid, <[u8; 16]>::try_from(item.expect(der::OCTET_STRING)?.value).map_err(|_| bad)?)?;
            } else if sub(oid, &[3]) {
                once(&mut pce_id, <[u8; 2]>::try_from(item.expect(der::OCTET_STRING)?.value).map_err(|_| bad)?)?;
            } else if sub(oid, &[4]) {
                once(&mut fmspc, <[u8; 6]>::try_from(item.expect(der::OCTET_STRING)?.value).map_err(|_| bad)?)?;
            } else if sub(oid, &[5]) {
                once(&mut sgx_type, u8::try_from(der::small(item.expect(der::ENUMERATED)?.value)?).map_err(|_| bad)?)?;
            } else if sub(oid, &[7]) {
                let mut conf = item.sequence()?;
                let mut f = FLAGS_PRESENT;
                while !conf.is_empty() {
                    let mut c = conf.sequence()?;
                    let coid = c.expect(der::OID)?.value;
                    let bit = if sub(coid, &[7, 1]) {
                        FLAG_DYNAMIC_PLATFORM
                    } else if sub(coid, &[7, 2]) {
                        FLAG_CACHED_KEYS
                    } else if sub(coid, &[7, 3]) {
                        FLAG_SMT
                    } else {
                        continue;
                    };
                    match c.expect(der::BOOLEAN)?.value {
                        [0] => {}
                        [_] => f |= bit,
                        _ => return Err(bad),
                    }
                }
                once(&mut flags, f)?;
            } else if sub(oid, &[2]) {
                let mut tcb = item.sequence()?;
                while !tcb.is_empty() {
                    let mut c = tcb.sequence()?;
                    let coid = c.expect(der::OID)?.value;
                    if sub(coid, &[2, 17]) {
                        once(&mut pce_svn, u16::try_from(der::small(c.expect(der::INTEGER)?.value)?).map_err(|_| bad)?)?;
                    } else if sub(coid, &[2, 18]) {
                        once(&mut cpu_svn, <[u8; 16]>::try_from(c.expect(der::OCTET_STRING)?.value).map_err(|_| bad)?)?;
                    }
                }
            }
        }
        Ok(Self {
            cpu_svn: cpu_svn.ok_or(bad)?,
            pce_svn: pce_svn.ok_or(bad)?,
            fmspc: fmspc.ok_or(bad)?,
            ppid: ppid.ok_or(bad)?,
            pce_id: pce_id.ok_or(bad)?,
            sgx_type: sgx_type.ok_or(bad)?,
            flags: flags.unwrap_or(0),
        })
    }
}

/// A CRL's fields this checker uses.
#[derive(Clone, Copy, Debug)]
pub struct Crl<'a> {
    pub tbs: &'a [u8],
    pub sig: [u8; 64],
    pub issuer_cn: &'a [u8],
    pub this_update: i64,
    pub next_update: i64,
    /// The `revokedCertificates` SEQUENCE's contents (empty if absent).
    revoked: &'a [u8],
}

impl<'a> Crl<'a> {
    /// Parse a DER CRL. One without a nextUpdate is refused: its freshness could not be bounded.
    pub fn parse(der: &'a [u8]) -> Result<Self> {
        let mut outer = Reader::new(der);
        let mut crl = outer.sequence()?;
        if !outer.is_empty() {
            return Err(Error::Malformed("bytes after the CRL"));
        }
        let tbs_tlv = crl.expect(der::SEQUENCE)?;
        alg_is_ecdsa_sha256(&mut crl)?;
        let sig = signature_value(&mut crl)?;
        let mut tbs = Reader::new(tbs_tlv.value);
        tbs.optional(der::INTEGER)?;
        alg_is_ecdsa_sha256(&mut tbs)?;
        let issuer_cn = common_name(tbs.expect(der::SEQUENCE)?.value)?;
        let tu = tbs.any()?;
        let this_update = crate::time::x509(tu.tag, tu.value)?;
        let nu = tbs.any()?;
        let next_update = crate::time::x509(nu.tag, nu.value).map_err(|_| Error::Malformed("CRL without nextUpdate"))?;
        let revoked = tbs.optional(der::SEQUENCE)?.map_or(&[][..], |t| t.value);
        tbs.optional(0xa0)?;
        if !tbs.is_empty() {
            return Err(Error::Malformed("TBSCertList field"));
        }
        // Every entry must parse, so a malformed list never hides a serial.
        let mut r = Reader::new(revoked);
        while !r.is_empty() {
            let mut e = r.sequence()?;
            if der::unsigned(e.expect(der::INTEGER)?.value)?.len() > 20 {
                return Err(Error::Malformed("CRL serial"));
            }
        }
        Ok(Self { tbs: tbs_tlv.raw, sig, issuer_cn, this_update, next_update, revoked })
    }

    /// The revoked serials (unsigned big-endian).
    pub fn serials(&self) -> impl Iterator<Item = &'a [u8]> {
        let mut r = Reader::new(self.revoked);
        core::iter::from_fn(move || {
            if r.is_empty() {
                return None;
            }
            let mut e = r.sequence().ok()?;
            der::unsigned(e.expect(der::INTEGER).ok()?.value).ok()
        })
    }

    /// Signed by `issuer_key` under `issuer_cn`, and current at `now`.
    pub fn check(&self, issuer_cn: &[u8], issuer_key: &[u8; 64], now: i64, ecdsa: &impl P256) -> Result<()> {
        if self.issuer_cn != issuer_cn {
            return Err(Error::Mismatch("CRL issuer"));
        }
        if now < self.this_update || now > self.next_update {
            return Err(Error::Expired("CRL"));
        }
        if !ecdsa.verify(issuer_key, self.tbs, &self.sig) {
            return Err(Error::Signature("CRL"));
        }
        Ok(())
    }
}
