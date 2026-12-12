//! Google's launch endorsement of a TDX firmware build (`gce-tcb-verifier`, its
//! `proto/endorsement.proto`): which MRTDs Google signed as its own firmware, checked to Google's
//! published root, pinned here. The same rule as `seat/image/releases.py`
//! (`check_launch_endorsement`), an implementation apart:
//!
//! An endorsement vouches for MRTD `m` at time `t` iff
//! * it is protobuf: `VMLaunchEndorsement` holds `serialized_uefi_golden` (1) and `signature` (2),
//!   each exactly once; the golden (`VMGoldenMeasurement`) holds `cert` (4) and `tdx` (8) exactly
//!   once; `tdx` (`VMTdx`) holds `measurements` (2), each holding `mrtd` (3) at most once. Other
//!   fields of the wire types 0, 1, 2 and 5 are skipped; a varint past 64 bits is refused.
//! * `cert` is an X.509 v3 certificate whose signature algorithm, inside and outside the signed
//!   part, is exactly RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt; its issuer is the
//!   pinned root's subject, byte for byte; its signature verifies under the root's key; `t` lies in
//!   its validity and in the root's; its key is `rsaEncryption` with a modulus of 2048 to 8192 bits
//!   and an odd exponent of 3 to 2^33 - 1.
//! * `signature` is RSASSA-PSS/SHA-256 (salt 32) over the golden's bytes under `cert`'s key,
//!   exactly the modulus' length.
//! * one of `tdx`'s measurements has `mrtd` `m`.
//!
//! The golden's `ca_bundle` is not read: the root is Google's published one, never one the
//! endorsement brings.

use crate::profile::Res;
use pqtlsn_attest::der::{self, Reader};

/// Google's root for launch endorsements, `GCE-cc-tcb-root_1.crt` (DER) as served on 2026-12-12
/// (fetched once, 16:43:35Z) from <https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt>
/// (`gce-tcb-verifier`'s `gcetcbendorsement.DefaultRootURL`): CN=GCE-cc-tcb-root, serial 1,
/// RSA-4096, 2023-10-16 to 2048-10-15. Byte for byte the `ca_bundle` of both endorsements in
/// `seat/image/gcp-2026-12-12/`.
pub const GCE_TCB_ROOT: &[u8] = include_bytes!("../../../seat/image/gce-cc-tcb-root_1.crt");

/// SHA-256 of [`GCE_TCB_ROOT`]: `e876bc69…6cb0f18c`.
pub const GCE_TCB_ROOT_SHA256: [u8; 32] = [
    0xe8, 0x76, 0xbc, 0x69, 0x78, 0xbf, 0x4f, 0x3d, 0xa4, 0x45, 0xf9, 0x8a, 0x0a, 0x82, 0x36, 0x3c, 0x8c, 0x0b, 0xae, 0x5a, 0x1f, 0xc0, 0x33, 0xc6,
    0xdf, 0x65, 0x84, 0x6a, 0x6c, 0xb0, 0xf1, 0x8c,
];

/// 1.2.840.113549.1.1.1.
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// `AlgorithmIdentifier { id-RSASSA-PSS, { sha256, mgf1(sha256), saltLength 32 } }`, the one
/// encoding accepted.
const RSA_PSS_SHA256_ALG: &[u8] = &[
    0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30,
    0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20,
];

/// RSASSA-PSS/SHA-256 with a salt of the digest's length, a modulus of 2048 to 8192 bits, an odd
/// exponent of 3 to 2^33 - 1 and a signature of exactly the modulus' length: `key` is the
/// `RSAPublicKey` DER of a subjectPublicKey.
fn rsa_pss_sha256(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    pqtlsn_tls::sigalgs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY.verify_signature(key, msg, sig).is_ok()
}

/// What the check reads of a certificate.
struct Cert<'a> {
    tbs: &'a [u8],
    sig: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    not_before: i64,
    not_after: i64,
    /// The `RSAPublicKey` DER.
    key: &'a [u8],
}

fn malformed(e: pqtlsn_attest::Error) -> String {
    format!("certificate: DER ({e:?})")
}

impl<'a> Cert<'a> {
    fn parse(b: &'a [u8]) -> Res<Self> {
        let mut outer = Reader::new(b);
        let mut cert = outer.sequence().map_err(malformed)?;
        if !outer.is_empty() {
            return Err("certificate: bytes after it".into());
        }
        let tbs = cert.expect(der::SEQUENCE).map_err(malformed)?;
        if cert.expect(der::SEQUENCE).map_err(malformed)?.raw != RSA_PSS_SHA256_ALG {
            return Err("certificate: not signed with RSASSA-PSS/SHA-256, salt 32".into());
        }
        let sig = match cert.expect(der::BIT_STRING).map_err(malformed)?.value {
            [0, sig @ ..] => sig,
            _ => return Err("certificate: signature BIT STRING has unused bits".into()),
        };
        if !cert.is_empty() {
            return Err("certificate: not tbsCertificate, signatureAlgorithm, signatureValue".into());
        }
        let mut f = Reader::new(tbs.value);
        if f.expect(0xa0).map_err(malformed)?.value != [der::INTEGER, 1, 2] {
            return Err("certificate: not X.509 v3".into());
        }
        f.expect(der::INTEGER).map_err(malformed)?;
        if f.expect(der::SEQUENCE).map_err(malformed)?.raw != RSA_PSS_SHA256_ALG {
            return Err("certificate: tbsCertificate names another signature algorithm".into());
        }
        let issuer = f.expect(der::SEQUENCE).map_err(malformed)?.raw;
        let mut validity = f.sequence().map_err(malformed)?;
        let time = |t: der::Tlv<'_>| pqtlsn_attest::time::x509(t.tag, t.value).map_err(|_| "certificate: a validity time".to_string());
        let not_before = time(validity.any().map_err(malformed)?)?;
        let not_after = time(validity.any().map_err(malformed)?)?;
        if !validity.is_empty() {
            return Err("certificate: validity is not two times".into());
        }
        let subject = f.expect(der::SEQUENCE).map_err(malformed)?.raw;
        let mut spki = f.sequence().map_err(malformed)?;
        let mut alg = spki.sequence().map_err(malformed)?;
        if alg.expect(der::OID).map_err(malformed)?.value != RSA_ENCRYPTION
            || !alg.expect(0x05).map_err(malformed)?.value.is_empty()
            || !alg.is_empty()
        {
            return Err("certificate: not an RSA key".into());
        }
        let key = match spki.expect(der::BIT_STRING).map_err(malformed)?.value {
            [0, key @ ..] => key,
            _ => return Err("certificate: key BIT STRING has unused bits".into()),
        };
        Ok(Self { tbs: tbs.raw, sig, issuer, subject, not_before, not_after, key })
    }

    fn valid_at(&self, t: i64) -> bool {
        self.not_before <= t && t <= self.not_after
    }
}

/// A protobuf field's value: a varint, a length-delimited field's bytes, or a fixed32/fixed64.
#[derive(Clone, Copy)]
enum Pb<'a> {
    Varint,
    Bytes(&'a [u8]),
    Fixed,
}

/// The fields of the protobuf message `b`, in order: (number, value). Groups, truncation and
/// varints past 64 bits are refused.
fn fields<'a>(b: &'a [u8], what: &str) -> Res<Vec<(u64, Pb<'a>)>> {
    let mut i = 0usize;
    let varint = |i: &mut usize| -> Res<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let c = *b.get(*i).ok_or(format!("{what}: a truncated varint"))?;
            *i += 1;
            if shift == 63 && c & 0x7e != 0 {
                return Err(format!("{what}: a varint past 64 bits"));
            }
            v |= u64::from(c & 0x7f) << shift;
            if c & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(format!("{what}: a truncated varint"))
    };
    let mut out = Vec::new();
    while i < b.len() {
        let key = varint(&mut i)?;
        let number = key >> 3;
        if number == 0 {
            return Err(format!("{what}: field number 0"));
        }
        let take = |i: &mut usize, n: u64| -> Res<&'a [u8]> {
            let end = usize::try_from(n)
                .ok()
                .and_then(|n| i.checked_add(n))
                .filter(|&e| e <= b.len())
                .ok_or(format!("{what}: a field runs past the message"))?;
            let v = &b[*i..end];
            *i = end;
            Ok(v)
        };
        let v = match key & 7 {
            0 => varint(&mut i).map(|_| Pb::Varint)?,
            1 => take(&mut i, 8).map(|_| Pb::Fixed)?,
            5 => take(&mut i, 4).map(|_| Pb::Fixed)?,
            2 => {
                let n = varint(&mut i)?;
                Pb::Bytes(take(&mut i, n)?)
            }
            w => return Err(format!("{what}: wire type {w}")),
        };
        out.push((number, v));
    }
    Ok(out)
}

/// The one length-delimited field `number` of `fields` (`None` if absent and not `required`).
fn one<'a>(fields: &[(u64, Pb<'a>)], number: u64, what: &str, required: bool) -> Res<Option<&'a [u8]>> {
    let mut found = fields.iter().filter(|(n, _)| *n == number);
    match (found.next(), found.next()) {
        (Some(_), Some(_)) => Err(format!("{what}: field {number} more than once")),
        (Some((_, Pb::Bytes(v))), None) => Ok(Some(v)),
        (Some(_), None) => Err(format!("{what}: field {number} is not length-delimited")),
        (None, _) if required => Err(format!("{what}: no field {number}")),
        (None, _) => Ok(None),
    }
}

/// That the launch endorsement `endorsement` vouches for `mrtd` at Unix time `at` under Google's
/// pinned root ([`GCE_TCB_ROOT`], its SHA-256 checked): the rule in this module's docs.
pub fn check(endorsement: &[u8], mrtd: &[u8; 48], at: i64) -> Res<()> {
    if pqtlsn_crypto::sha2::sha256(GCE_TCB_ROOT) != GCE_TCB_ROOT_SHA256 {
        return Err("the compiled-in root is not the pinned GCE-cc-tcb-root_1".into());
    }
    check_under(GCE_TCB_ROOT, endorsement, mrtd, at)
}

/// [`check`] under the root `root` (DER): the same rule, for a test's own root.
pub fn check_under(root: &[u8], endorsement: &[u8], mrtd: &[u8; 48], at: i64) -> Res<()> {
    let root = Cert::parse(root).map_err(|e| format!("root: {e}"))?;
    let top = fields(endorsement, "endorsement")?;
    let golden_bytes = one(&top, 1, "endorsement", true)?.expect("required");
    let signature = one(&top, 2, "endorsement", true)?.expect("required");
    let golden = fields(golden_bytes, "endorsement golden")?;
    let cert = match one(&golden, 4, "endorsement golden", false)? {
        Some(c) if !c.is_empty() => Cert::parse(c)?,
        _ => return Err("endorsement: no signer certificate".into()),
    };
    if cert.issuer != root.subject {
        return Err("endorsement: the signer certificate's issuer is not Google's root".into());
    }
    if !rsa_pss_sha256(root.key, cert.tbs, cert.sig) {
        return Err("endorsement: the signer certificate is not signed by Google's root".into());
    }
    if !(cert.valid_at(at) && root.valid_at(at)) {
        return Err(format!("endorsement: the signer certificate or the root is not valid at {at}"));
    }
    if !rsa_pss_sha256(cert.key, golden_bytes, signature) {
        return Err("endorsement: its signature does not verify under the signer certificate".into());
    }
    let tdx = fields(one(&golden, 8, "endorsement golden", true)?.expect("required"), "endorsement tdx")?;
    let mut named = false;
    for (n, v) in tdx {
        if n == 2 {
            let Pb::Bytes(m) = v else { return Err("endorsement tdx: a measurement is not a message".into()) };
            named |= one(&fields(m, "endorsement measurement")?, 3, "endorsement measurement", false)? == Some(&mrtd[..]);
        }
    }
    if named {
        Ok(())
    } else {
        Err("endorsement: Google's signed measurements do not include the MRTD".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_root_is_the_file() {
        assert_eq!(pqtlsn_crypto::sha2::sha256(GCE_TCB_ROOT), GCE_TCB_ROOT_SHA256);
        let r = Cert::parse(GCE_TCB_ROOT).unwrap();
        assert_eq!(r.issuer, r.subject, "self-issued");
        assert!(rsa_pss_sha256(r.key, r.tbs, r.sig), "self-signed under its own key");
    }

    #[test]
    fn varints_past_64_bits_and_groups_are_refused() {
        assert!(fields(&[0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01], "t").is_ok(), "u64::MAX");
        assert!(fields(&[0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02], "t").is_err());
        assert!(fields(&[0x0b], "t").is_err(), "start group");
        assert!(fields(&[0x0a, 0x05, 1, 2], "t").is_err(), "runs past");
        assert!(fields(&[0x00, 0x00], "t").is_err(), "field 0");
    }
}
