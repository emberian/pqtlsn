//! A reader's side: SHA-256 and P-256 from RustCrypto, PEM, and the check of a full quote with the
//! collateral `dcap-qvl` fetches from Intel's PCS (its `QuoteCollateralV3` JSON), by the same
//! steps the program takes when collateral is posted and a seat registers.

use crate::collateral::{self, Ca, QeIdentity, TcbInfo};
use crate::quote::Quote;
use crate::verify::{self, Attested, Collateral};
use crate::x509::{self, Cert, Crl};
use crate::{Error, Result};
use std::boxed::Box;
use std::string::String;
use std::vec::Vec;

/// SHA-256 from `sha2`.
pub struct HostSha;

impl crate::Sha256 for HostSha {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }
}

/// P-256 ECDSA (SHA-256) from `p256`; either half of `s` verifies.
pub struct HostP256;

impl crate::P256 for HostP256 {
    fn verify(&self, pk: &[u8; 64], msg: &[u8], sig: &[u8; 64]) -> bool {
        use p256::ecdsa::signature::Verifier;
        let mut sec1 = [4u8; 65];
        sec1[1..].copy_from_slice(pk);
        let (Ok(vk), Ok(s)) = (p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1), p256::ecdsa::Signature::from_slice(sig)) else {
            return false;
        };
        vk.verify(msg, &s).is_ok()
    }
}

fn b64(c: u8) -> Option<u32> {
    Some(u32::from(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    }))
}

/// The DER certificates of a PEM chain, in order.
pub fn pem_certs(pem: &[u8]) -> Result<Vec<Vec<u8>>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let bad = Error::Malformed("PEM");
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(i) = rest.windows(BEGIN.len()).position(|w| w == BEGIN) {
        rest = &rest[i + BEGIN.len()..];
        let j = rest.windows(END.len()).position(|w| w == END).ok_or(bad)?;
        let (body, after) = rest.split_at(j);
        rest = &after[END.len()..];
        let mut der = Vec::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        let mut pad = 0;
        for &c in body.iter().filter(|c| !c.is_ascii_whitespace()) {
            if c == b'=' {
                pad += 1;
                continue;
            }
            if pad > 0 {
                return Err(bad);
            }
            acc = (acc << 6) | b64(c).ok_or(bad)?;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                der.push((acc >> bits) as u8);
            }
        }
        out.push(der);
    }
    if out.is_empty() {
        return Err(bad);
    }
    Ok(out)
}

/// Intel's collateral for one quote, as `dcap-qvl` serialises `QuoteCollateralV3`.
pub struct CollateralV3 {
    pub pck_crl_issuer_chain: String,
    pub root_ca_crl: Vec<u8>,
    pub pck_crl: Vec<u8>,
    pub tcb_info_issuer_chain: String,
    pub tcb_info: String,
    pub tcb_info_signature: [u8; 64],
    pub qe_identity_issuer_chain: String,
    pub qe_identity: String,
    pub qe_identity_signature: [u8; 64],
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(Error::Malformed("hex"));
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Error::Malformed("hex"))).collect()
}

impl CollateralV3 {
    /// From `dcap-qvl`'s JSON (byte fields hex-encoded).
    pub fn from_json(text: &str) -> Result<Self> {
        let v: serde_json::Value = serde_json::from_str(text).map_err(|_| Error::Malformed("collateral JSON"))?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from).ok_or(Error::Malformed("collateral field"));
        let sig = |k: &str| -> Result<[u8; 64]> { unhex(&s(k)?)?.try_into().map_err(|_| Error::Malformed("collateral signature")) };
        Ok(Self {
            pck_crl_issuer_chain: s("pck_crl_issuer_chain")?,
            root_ca_crl: unhex(&s("root_ca_crl")?)?,
            pck_crl: unhex(&s("pck_crl")?)?,
            tcb_info_issuer_chain: s("tcb_info_issuer_chain")?,
            tcb_info: s("tcb_info")?,
            tcb_info_signature: sig("tcb_info_signature")?,
            qe_identity_issuer_chain: s("qe_identity_issuer_chain")?,
            qe_identity: s("qe_identity")?,
            qe_identity_signature: sig("qe_identity_signature")?,
        })
    }

    /// As `dcap-qvl` serialises `QuoteCollateralV3` (byte fields hex), which [`CollateralV3::from_json`]
    /// reads back exactly: the signed documents travel as the strings Intel served.
    #[must_use]
    pub fn to_json(&self) -> String {
        let hex = |b: &[u8]| b.iter().map(|x| std::format!("{x:02x}")).collect::<String>();
        let v = serde_json::json!({
            "pck_crl_issuer_chain": self.pck_crl_issuer_chain,
            "root_ca_crl": hex(&self.root_ca_crl),
            "pck_crl": hex(&self.pck_crl),
            "tcb_info_issuer_chain": self.tcb_info_issuer_chain,
            "tcb_info": self.tcb_info,
            "tcb_info_signature": hex(&self.tcb_info_signature),
            "qe_identity_issuer_chain": self.qe_identity_issuer_chain,
            "qe_identity": self.qe_identity,
            "qe_identity_signature": hex(&self.qe_identity_signature),
        });
        std::string::ToString::to_string(&v)
    }
}

/// Collateral checked as the program checks what is posted, held in the program's layouts.
pub struct Held {
    pub pck_ca: [u8; collateral::ca_record::LEN],
    pub tcb_signing: [u8; collateral::ca_record::LEN],
    pub root_crl: Vec<u8>,
    pub pck_crl: Vec<u8>,
    pub tcb_info: Box<[u8; collateral::tcb_info::LEN]>,
    pub qe_identity: Box<[u8; collateral::qe_identity::LEN]>,
}

/// The PCK chain of a full quote: (leaf DER, issuing CA DER). The chain must end in a certificate
/// whose key is `root_key`; the chain's own root is never trusted for anything else.
pub fn pck_chain(quote: &Quote<'_>, root_key: &[u8; 64]) -> Result<(Vec<u8>, Vec<u8>)> {
    let certs = pem_certs(quote.pck_chain.ok_or(Error::Malformed("compact quote has no PCK chain"))?)?;
    let [leaf, ca, root] = <[Vec<u8>; 3]>::try_from(certs).map_err(|_| Error::Malformed("PCK chain is not leaf, CA, root"))?;
    if Cert::parse(&root)?.key != *root_key {
        return Err(Error::Mismatch("PCK chain does not end at the Intel root"));
    }
    Ok((leaf, ca))
}

/// Check and hold `c` for the PCK CA `pck_ca_der` at `now` under `root_key`: each step the program
/// takes when the item is posted.
pub fn hold(c: &CollateralV3, pck_ca_der: &[u8], now: i64, root_key: &[u8; 64]) -> Result<Held> {
    let e = HostP256;
    let root_crl = Crl::parse(&c.root_ca_crl)?;
    root_crl.check(x509::CN_ROOT, root_key, now, &e)?;
    let pck_ca = collateral::ca_record(pck_ca_der, root_key, now, &e)?;
    let ca = Ca::new(&pck_ca)?;
    ca.usable(now, &root_crl)?;
    Crl::parse(&c.pck_crl)?.check(ca.cn(), &ca.key(), now, &e)?;
    let tcb_chain = pem_certs(c.tcb_info_issuer_chain.as_bytes())?;
    let tcb_signing = collateral::ca_record(tcb_chain.first().ok_or(Error::Malformed("TCB chain"))?, root_key, now, &e)?;
    let ts = Ca::new(&tcb_signing)?;
    if ts.kind() != collateral::CA_TCB_SIGNING {
        return Err(Error::Mismatch("TCB info signer is not TCB Signing"));
    }
    ts.usable(now, &root_crl)?;
    let qe_chain = pem_certs(c.qe_identity_issuer_chain.as_bytes())?;
    if Cert::parse(qe_chain.first().ok_or(Error::Malformed("QE chain"))?)?.key != ts.key() {
        return Err(Error::Mismatch("QE identity signed by another key"));
    }
    collateral::check_signed(c.tcb_info.as_bytes(), &c.tcb_info_signature, &ts.key(), &e)?;
    let mut tcb_info = Box::new([0u8; collateral::tcb_info::LEN]);
    collateral::parse_tcb_info(c.tcb_info.as_bytes(), &mut tcb_info)?;
    collateral::check_signed(c.qe_identity.as_bytes(), &c.qe_identity_signature, &ts.key(), &e)?;
    let mut qe_identity = Box::new([0u8; collateral::qe_identity::LEN]);
    collateral::parse_qe_identity(c.qe_identity.as_bytes(), &mut qe_identity)?;
    let (t, q) = (TcbInfo::new(&tcb_info[..])?, QeIdentity::new(&qe_identity[..])?);
    t.current(now)?;
    t.bounded()?;
    q.current(now)?;
    q.bounded()?;
    Ok(Held { pck_ca, tcb_signing, root_crl: c.root_ca_crl.clone(), pck_crl: c.pck_crl.clone(), tcb_info, qe_identity })
}

impl Held {
    pub fn collateral(&self) -> Result<Collateral<'_>> {
        Ok(Collateral {
            pck_ca: Ca::new(&self.pck_ca)?,
            root_crl: Crl::parse(&self.root_crl)?,
            pck_crl: Crl::parse(&self.pck_crl)?,
            tcb_info: TcbInfo::new(&self.tcb_info[..])?,
            tcb_signer: Ca::new(&self.tcb_signing)?,
            qe_identity: QeIdentity::new(&self.qe_identity[..])?,
            // `hold` took the QE identity only under the same TCB Signing key.
            qe_signer: Ca::new(&self.tcb_signing)?,
        })
    }
}

/// The upper half of a full quote's `REPORTDATA`: the slot hash it binds
/// ([`crate::binding::report_data`]). A reader that checks an archived quote cannot ask the
/// cluster for a slot hash that old; it takes this one from the quote and relies on the program
/// having found it in `SlotHashes` when the quote was registered (the attestation account's
/// `QUOTE_SLOT`).
pub fn slot_hash_of(quote: &[u8]) -> Result<[u8; 32]> {
    Ok(Quote::parse(quote)?.report_data()[32..].try_into().expect("32"))
}

/// Check a full quote with its collateral at `now`, under the Intel root, requiring
/// `expected_report_data`.
pub fn check_quote(quote: &[u8], c: &CollateralV3, now: i64, expected_report_data: &[u8; 64]) -> Result<Attested> {
    check_quote_under(quote, c, now, expected_report_data, &crate::INTEL_SGX_ROOT_CA_KEY)
}

/// [`check_quote`] under another root: for test PKI only.
pub fn check_quote_under(quote: &[u8], c: &CollateralV3, now: i64, expected_report_data: &[u8; 64], root_key: &[u8; 64]) -> Result<Attested> {
    let q = Quote::parse(quote)?;
    let (leaf, ca) = pck_chain(&q, root_key)?;
    let held = hold(c, &ca, now, root_key)?;
    verify::check(&q, &leaf, &held.collateral()?, now, expected_report_data, &HostSha, &HostP256)
}

/// A seat's `REGISTER_ATTESTED_SEAT` for a full quote, as both workspaces build it: the program
/// instruction's data and the secp256r1 precompile instruction's data that verifies its three
/// signatures (the PCK leaf under its CA, the QE report under the PCK key, the quote under the
/// attestation key) in place, plus what names the accounts the instruction reads.
pub struct Registration {
    /// The program instruction's data, tag included (`pqtlsn_sol_wire::attest::register`).
    pub data: Vec<u8>,
    /// The precompile instruction's data; its messages lie in [`Registration::data`], which the
    /// transaction must carry as instruction `msg_ix` (the precompile first, so `1`).
    pub precompile: Vec<u8>,
    /// The PCK CA's key: its held account is `[CA_SEED, SHA-256(key)]`.
    pub pck_ca_key: [u8; 64],
    /// The platform's FMSPC: its held TCB info is `[TCB_SEED, fmspc]`.
    pub fmspc: [u8; 6],
}

/// Offset of `inner` in `outer`, a subslice of it.
fn offset_in(outer: &[u8], inner: &[u8]) -> Result<usize> {
    let off = (inner.as_ptr() as usize).checked_sub(outer.as_ptr() as usize).ok_or(Error::Malformed("not a subslice"))?;
    if off + inner.len() > outer.len() {
        return Err(Error::Malformed("not a subslice"));
    }
    Ok(off)
}

/// The [`Registration`] of the full quote `quote` (its PCK chain ending at `root_key`), binding
/// the link key hash `link_key_hash` and the hash of slot `slot` (as `SlotHashes` holds it), with
/// the owner's endpoint hint (at most 64 bytes, else refused), for a transaction whose program
/// instruction is instruction `msg_ix`.
pub fn registration(quote: &[u8], link_key_hash: &[u8; 32], endpoint: &[u8], slot: u64, root_key: &[u8; 64], msg_ix: u16) -> Result<Registration> {
    use crate::precompile::{instruction_data, Sig};
    use pqtlsn_sol_wire::attest as wa;
    let q = Quote::parse(quote)?;
    let (leaf, ca) = pck_chain(&q, root_key)?;
    let ca_cert = Cert::parse(&ca)?;
    let pck = Cert::parse(&leaf)?;
    let fmspc = x509::SgxExtension::from_extensions(pck.extensions.ok_or(Error::Malformed("PCK extensions"))?)?.fmspc;
    if endpoint.len() > 64 {
        return Err(Error::Malformed("endpoint hint longer than 64 bytes"));
    }
    let leaf_len = u16::try_from(leaf.len()).map_err(|_| Error::Malformed("PCK certificate length"))?;
    let mut ep = [0u8; 64];
    ep[..endpoint.len()].copy_from_slice(endpoint);
    let mut data = Vec::with_capacity(1 + wa::register::PCK + leaf.len() + q.compact_len());
    data.push(wa::REGISTER_ATTESTED_SEAT);
    data.push(crate::EVIDENCE_TDX_ECDSA_P256);
    data.extend_from_slice(link_key_hash);
    data.extend_from_slice(&ep);
    data.extend_from_slice(&slot.to_le_bytes());
    data.extend_from_slice(&leaf_len.to_le_bytes());
    data.extend_from_slice(&leaf);
    let quote_at = data.len();
    data.resize(quote_at + q.compact_len(), 0);
    q.write_compact(&mut data[quote_at..])?;
    let leaf_at = 1 + wa::register::PCK;
    let cq = Quote::parse_compact(&data[quote_at..])?;
    let sigs = [
        Sig { key: ca_cert.key, sig: pck.sig, msg_off: leaf_at + offset_in(&leaf, pck.tbs)?, msg_len: pck.tbs.len() },
        Sig { key: pck.key, sig: cq.qe_sig, msg_off: offset_in(&data, cq.qe_report)?, msg_len: cq.qe_report.len() },
        Sig { key: cq.ak, sig: cq.sig, msg_off: offset_in(&data, cq.signed)?, msg_len: cq.signed.len() },
    ];
    let precompile = instruction_data(&sigs, msg_ix);
    Ok(Registration { data, precompile, pck_ca_key: ca_cert.key, fmspc })
}

/// `s⁻¹ mod n` of a P-256 signature `r ‖ s` (`None` if `s` is not in `[1, n − 1]`): what a
/// software verification on chain (`ladder::start`) takes from its caller rather than computing.
#[must_use]
pub fn s_inverse(sig: &[u8; 64]) -> Option<[u8; 32]> {
    use p256::elliptic_curve::PrimeField;
    let s = Option::<p256::Scalar>::from(p256::Scalar::from_repr(p256::FieldBytes::clone_from_slice(&sig[32..])))?;
    Option::<p256::Scalar>::from(s.invert()).map(|w| w.to_repr().into())
}
