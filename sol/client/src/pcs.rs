//! Intel's collateral for a TDX quote, fetched from Intel's Provisioning Certification Service
//! (PCS, API v4) and checked before it is returned.
//!
//! For a quote's platform (its FMSPC, and whether its PCK certificate was issued by the PCK
//! Platform CA or the PCK Processor CA, both read from the PCK certificate in the quote) four
//! documents are fetched:
//!
//! | what | URL | issuer chain header |
//! |---|---|---|
//! | TDX TCB info | `{PCS}/tdx/certification/v4/tcb?fmspc=…&update=early|standard` | `TCB-Info-Issuer-Chain` |
//! | TD QE identity | `{PCS}/tdx/certification/v4/qe/identity?update=early|standard` | `SGX-Enclave-Identity-Issuer-Chain` |
//! | PCK CRL | `{PCS}/sgx/certification/v4/pckcrl?ca=platform|processor&encoding=der` | `SGX-PCK-CRL-Issuer-Chain` |
//! | root CA CRL | [`ROOT_CRL_URL`] | — |
//!
//! Intel signs the `tcbInfo` and `enclaveIdentity` values **as served**: [`cut_member`] cuts the
//! value out of the response text, byte for byte, and nothing here ever re-serializes it.
//!
//! Intel serves two TCB evaluation sets; which one is asked for is [`TcbSet`], `early` unless the
//! caller says otherwise.
//!
//! The result is `pqtlsn_attest::host::CollateralV3` (writable as `dcap-qvl`'s JSON with its
//! `to_json`), and [`fetch`] runs `pqtlsn_attest::host::hold` on it, every check the program makes
//! when the items are posted, before returning it.

use crate::rpc::Res;
use pqtlsn_attest::host::{self, CollateralV3};
use pqtlsn_attest::quote::Quote;
use pqtlsn_attest::x509::{self, Cert, SgxExtension};

/// Intel's PCS.
pub const PCS: &str = "https://api.trustedservices.intel.com";
/// The Intel SGX Root CA's CRL (DER).
pub const ROOT_CRL_URL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";

/// Which PCK CA issued a platform's PCK certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaType {
    Platform,
    Processor,
}

impl CaType {
    /// The PCS `ca` parameter.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Processor => "processor",
        }
    }

    pub fn parse(s: &str) -> Res<Self> {
        match s {
            "platform" => Ok(Self::Platform),
            "processor" => Ok(Self::Processor),
            _ => Err(format!("{s}: a PCK CA is platform or processor")),
        }
    }
}

/// Which of Intel's two TCB evaluation data sets to ask the PCS for (its `update` parameter on
/// the TDX TCB info and TD QE identity URLs). With no parameter the PCS serves `standard`.
///
/// * `early` is the set of Intel's newest TCB recovery, published when the recovery is.
/// * `standard` is the set of the recovery of about twelve months earlier: it calls a platform
///   that is a year behind on microcode `UpToDate`.
///
/// The default is [`TcbSet::Early`]. The program keeps whichever posted document has the higher
/// `tcbEvaluationDataNumber`, and anyone may post, so the chain converges on `early` as soon as
/// one person posts it; a keeper that posted `standard` would only delay that, and until then
/// seats would be appraised against a year-old bar.
///
/// What `early` costs: a platform its cloud has not yet patched to Intel's newest recovery is
/// `OutOfDate` under it, so its registration is refused until the cloud patches it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TcbSet {
    #[default]
    Early,
    Standard,
}

impl TcbSet {
    /// The PCS `update` parameter.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Early => "early",
            Self::Standard => "standard",
        }
    }

    pub fn parse(s: &str) -> Res<Self> {
        match s {
            "early" => Ok(Self::Early),
            "standard" => Ok(Self::Standard),
            _ => Err(format!("{s}: a TCB evaluation set is early or standard")),
        }
    }
}

/// The URLs of the TDX TCB info of `fmspc` and of the TD QE identity, for the evaluation set `set`.
#[must_use]
pub fn tcb_urls(fmspc: &[u8; 6], set: TcbSet) -> (String, String) {
    (
        format!("{PCS}/tdx/certification/v4/tcb?fmspc={}&update={}", hex(fmspc), set.name()),
        format!("{PCS}/tdx/certification/v4/qe/identity?update={}", set.name()),
    )
}

/// The `tcbEvaluationDataNumber` of collateral `c`: the smaller of its TCB info's and its QE
/// identity's, which is the number a registration against it records.
pub fn tcb_eval(c: &CollateralV3) -> Res<u32> {
    use pqtlsn_attest::collateral as col;
    let mut t = Box::new([0u8; col::tcb_info::LEN]);
    col::parse_tcb_info(c.tcb_info.as_bytes(), &mut t).map_err(|e| format!("TCB info: {e:?}"))?;
    let mut q = Box::new([0u8; col::qe_identity::LEN]);
    col::parse_qe_identity(c.qe_identity.as_bytes(), &mut q).map_err(|e| format!("QE identity: {e:?}"))?;
    let (t, q) = (col::TcbInfo::new(&t[..]).map_err(|e| format!("{e:?}"))?, col::QeIdentity::new(&q[..]).map_err(|e| format!("{e:?}"))?);
    Ok(t.eval().min(q.eval()))
}

/// The platform a full quote's PCK certificate names: its FMSPC (from the SGX extension) and the
/// CA that issued it (from its issuer), for a chain ending at `root_key`.
pub fn platform(quote: &[u8], root_key: &[u8; 64]) -> Res<([u8; 6], CaType)> {
    let q = Quote::parse(quote).map_err(|e| format!("quote: {e:?}"))?;
    let (leaf, _) = host::pck_chain(&q, root_key).map_err(|e| format!("quote's PCK chain: {e:?}"))?;
    let pck = Cert::parse(&leaf).map_err(|e| format!("PCK certificate: {e:?}"))?;
    let ext = SgxExtension::from_extensions(pck.extensions.ok_or("PCK certificate has no extensions")?).map_err(|e| format!("{e:?}"))?;
    let ca = match pck.issuer_cn {
        x if x == x509::CN_PLATFORM_CA => CaType::Platform,
        x if x == x509::CN_PROCESSOR_CA => CaType::Processor,
        _ => return Err("the PCK certificate's issuer is neither PCK CA".into()),
    };
    Ok((ext.fmspc, ca))
}

/// One PCS response: its body as served and its issuer chain header's value (URL-encoded PEM, as
/// served).
#[derive(Clone, Debug)]
pub struct Served {
    pub body: Vec<u8>,
    pub issuer_chain: String,
}

/// The four responses one platform's collateral is made of.
#[derive(Clone, Debug)]
pub struct Responses {
    pub tcb_info: Served,
    pub qe_identity: Served,
    pub pck_crl: Served,
    pub root_crl: Vec<u8>,
}

/// `%XX` decoding of a header value (Intel URL-encodes the PEM chains it puts in headers).
pub fn url_decode(s: &str) -> Res<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or("a malformed %-escape in an issuer chain")?;
            out.push(h);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "an issuer chain is not UTF-8".into())
}

/// The end of the JSON value starting at `b[i]` (after whitespace), and its start.
fn skip_value(b: &[u8], mut i: usize) -> Res<(usize, usize)> {
    while b.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    let start = i;
    match b.get(i).ok_or("JSON cut short")? {
        b'"' => Ok((start, skip_string(b, i)?)),
        b'{' | b'[' => {
            let mut depth = 0usize;
            while i < b.len() {
                match b[i] {
                    b'"' => {
                        i = skip_string(b, i)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok((start, i + 1));
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            Err("JSON cut short".into())
        }
        _ => {
            while b.get(i).is_some_and(|c| !matches!(c, b',' | b'}' | b']') && !c.is_ascii_whitespace()) {
                i += 1;
            }
            Ok((start, i))
        }
    }
}

/// The index just past the string starting at `b[i]` (a `"`).
fn skip_string(b: &[u8], mut i: usize) -> Res<usize> {
    i += 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Ok(i + 1),
            _ => i += 1,
        }
    }
    Err("JSON string cut short".into())
}

/// The value of the top-level member `key` of the JSON object `json`, exactly as it appears in
/// the text: the bytes Intel signed. Refused unless `json` is one object whose members are all
/// well-formed, `key` appears once at the top level, and the cut value parses to the same value
/// `serde_json` reads for that member (so the cut is the member, not a lookalike inside a string).
pub fn cut_member<'a>(json: &'a str, key: &str) -> Res<&'a str> {
    let b = json.as_bytes();
    let parsed: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("PCS response is not JSON: {e}"))?;
    let want = parsed.get(key).ok_or(format!("PCS response has no {key}"))?;
    let mut i = 0;
    while b.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    if b.get(i) != Some(&b'{') {
        return Err("PCS response is not a JSON object".into());
    }
    i += 1;
    let mut found = None;
    loop {
        let (ks, ke) = skip_value(b, i)?;
        if b[ks] == b'}' {
            break;
        }
        if b[ks] != b'"' {
            return Err("a JSON member name is not a string".into());
        }
        let name: String = serde_json::from_str(&json[ks..ke]).map_err(|_| "a JSON member name")?;
        i = ke;
        while b.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if b.get(i) != Some(&b':') {
            return Err("JSON member without a colon".into());
        }
        let (vs, ve) = skip_value(b, i + 1)?;
        if name == key {
            if found.is_some() {
                return Err(format!("{key} appears twice"));
            }
            found = Some(&json[vs..ve]);
        }
        i = ve;
        while b.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        match b.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => break,
            _ => return Err("JSON object members are not separated by commas".into()),
        }
    }
    let cut = found.ok_or(format!("PCS response has no top-level {key}"))?;
    let reparsed: serde_json::Value = serde_json::from_str(cut).map_err(|_| format!("the cut {key} is not JSON"))?;
    if &reparsed != want {
        return Err(format!("the cut {key} is not the member serde_json reads"));
    }
    Ok(cut)
}

/// The `signature` member (hex, 64 bytes) of a PCS JSON response.
fn signature(json: &str) -> Res<[u8; 64]> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("PCS response: {e}"))?;
    let s = v["signature"].as_str().ok_or("PCS response has no signature")?;
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect::<Option<Vec<u8>>>()
        .and_then(|v| v.try_into().ok())
        .ok_or("a PCS signature is not 64 bytes of hex".into())
}

/// Collateral of the four responses, the signed documents cut out as served. Not yet checked:
/// [`hold`] checks it.
pub fn assemble(r: &Responses) -> Res<CollateralV3> {
    let tcb = std::str::from_utf8(&r.tcb_info.body).map_err(|_| "TCB info is not UTF-8")?;
    let qe = std::str::from_utf8(&r.qe_identity.body).map_err(|_| "QE identity is not UTF-8")?;
    Ok(CollateralV3 {
        pck_crl_issuer_chain: url_decode(&r.pck_crl.issuer_chain)?,
        root_ca_crl: r.root_crl.clone(),
        pck_crl: r.pck_crl.body.clone(),
        tcb_info_issuer_chain: url_decode(&r.tcb_info.issuer_chain)?,
        tcb_info: cut_member(tcb, "tcbInfo")?.to_string(),
        tcb_info_signature: signature(tcb)?,
        qe_identity_issuer_chain: url_decode(&r.qe_identity.issuer_chain)?,
        qe_identity: cut_member(qe, "enclaveIdentity")?.to_string(),
        qe_identity_signature: signature(qe)?,
    })
}

/// The PCK CA certificate (DER) a collateral's PCK CRL is issued by: the first certificate of its
/// issuer chain.
pub fn pck_ca(c: &CollateralV3) -> Res<Vec<u8>> {
    let mut chain = host::pem_certs(c.pck_crl_issuer_chain.as_bytes()).map_err(|e| format!("PCK CRL issuer chain: {e:?}"))?;
    if chain.is_empty() {
        return Err("PCK CRL issuer chain is empty".into());
    }
    Ok(chain.remove(0))
}

/// Every check the program makes when `c` is posted, at `now` under `root_key`
/// (`pqtlsn_attest::host::hold`); `c` must also be about `fmspc` and its PCK CRL issued by the CA
/// `ca` names.
pub fn hold(c: &CollateralV3, fmspc: &[u8; 6], ca: CaType, now: i64, root_key: &[u8; 64]) -> Res<host::Held> {
    let ca_der = pck_ca(c)?;
    let cn = Cert::parse(&ca_der).map_err(|e| format!("PCK CA: {e:?}"))?.subject_cn;
    let want: &[u8] = if ca == CaType::Platform { x509::CN_PLATFORM_CA } else { x509::CN_PROCESSOR_CA };
    if cn != want {
        return Err(format!("the PCK CRL is not the {} CA's", ca.name()));
    }
    let held = host::hold(c, &ca_der, now, root_key).map_err(|e| format!("collateral refused: {e:?}"))?;
    let got = pqtlsn_attest::collateral::TcbInfo::new(&held.tcb_info[..]).map_err(|e| format!("{e:?}"))?.fmspc();
    if got != *fmspc {
        return Err(format!("TCB info is for FMSPC {}, not {}", hex(&got), hex(fmspc)));
    }
    Ok(held)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn get(url: &str, chain_header: Option<&str>) -> Res<Served> {
    let resp = ureq::get(url).timeout(std::time::Duration::from_secs(30)).call().map_err(|e| format!("{url}: {e}"))?;
    let issuer_chain = match chain_header {
        Some(h) => resp.header(h).ok_or(format!("{url}: no {h} header"))?.to_string(),
        None => String::new(),
    };
    let mut body = Vec::new();
    std::io::Read::read_to_end(&mut resp.into_reader().take(1 << 20), &mut body).map_err(|e| format!("{url}: {e}"))?;
    Ok(Served { body, issuer_chain })
}

use std::io::Read as _;

/// The four PCS responses for platform `(fmspc, ca)`, live, its TCB info and QE identity of the
/// evaluation set `set`.
pub fn fetch_responses(fmspc: &[u8; 6], ca: CaType, set: TcbSet) -> Res<Responses> {
    let (tcb_url, qe_url) = tcb_urls(fmspc, set);
    Ok(Responses {
        tcb_info: get(&tcb_url, Some("TCB-Info-Issuer-Chain"))?,
        qe_identity: get(&qe_url, Some("SGX-Enclave-Identity-Issuer-Chain"))?,
        pck_crl: get(&format!("{PCS}/sgx/certification/v4/pckcrl?ca={}&encoding=der", ca.name()), Some("SGX-PCK-CRL-Issuer-Chain"))?,
        root_crl: get(ROOT_CRL_URL, None)?.body,
    })
}

/// Fetch platform `(fmspc, ca)`'s collateral of the evaluation set `set` and [`hold`] it at `now`
/// (Unix seconds) under the Intel root: what is returned passed every check the program makes
/// when it is posted.
pub fn fetch(fmspc: &[u8; 6], ca: CaType, set: TcbSet, now: i64) -> Res<CollateralV3> {
    let c = assemble(&fetch_responses(fmspc, ca, set)?)?;
    hold(&c, fmspc, ca, now, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY)?;
    Ok(c)
}

/// [`fetch`] for the platform of a full quote, whose PCK CA must also be the one the fetched CRL
/// names.
pub fn fetch_for_quote(quote: &[u8], set: TcbSet, now: i64) -> Res<CollateralV3> {
    let root = pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY;
    let (fmspc, ca) = platform(quote, &root)?;
    let c = fetch(&fmspc, ca, set, now)?;
    let q = Quote::parse(quote).map_err(|e| format!("quote: {e:?}"))?;
    let (_, quote_ca) = host::pck_chain(&q, &root).map_err(|e| format!("{e:?}"))?;
    if pck_ca(&c)? != quote_ca {
        return Err("the PCK CRL's issuer is not the quote's PCK CA".into());
    }
    Ok(c)
}

/// The current Unix time.
#[must_use]
pub fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}
