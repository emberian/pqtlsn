//! What a party that never touches the socket checks about a TLS 1.3 handshake it is asked to
//! help complete: the hellos, and the encrypted server flight.
//!
//! The MPC notary's seats receive every handshake byte from the prover. Two checks make that safe.
//!
//! * [`check_hellos`] runs before any secret computation. The `ClientHello` must carry exactly the
//!   jointly generated key share, no PSK and no early data; the `ServerHello` must answer it in the
//!   configured group and suite. The ciphertext that enters decapsulation is the one inside these
//!   `ServerHello` bytes, and the transcript hash is computed over the same bytes. That binding is
//!   what lets the distributed client skip the Fujisaki-Okamoto re-encryption (Huguenin-Dumittan
//!   and Vaudenay, Eurocrypt 2022; Jiang, Ma and Zhang, Asiacrypt 2023): a different ciphertext
//!   is a different transcript, hence unrelated traffic secrets.
//! * [`ServerFlight`] verifies `EncryptedExtensions`, `Certificate`, `CertificateVerify` and the
//!   server `Finished` from records the party already holds. The notary obtains the records
//!   before the handshake traffic secrets are opened (DiStefano, ePrint 2023/1063, section 4.1),
//!   so the prover cannot choose them knowing the keys.

use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};

use crate::error::{handshake as hs_err, wire, Error, Result};
use crate::record::{parse_record, RecordKeys};
use crate::webpki::{verify_server_certificate, CertificateChainReport, P256CaPolicy, Roots};
use crate::wire::*;

/// What a party requires of the server's authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightPolicy {
    pub server_name: String,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub now_unix: u64,
    pub p256_ca_policy: P256CaPolicy,
    pub roots: Roots,
}

impl FlightPolicy {
    /// Mozilla roots, the Chrome P-256 sunset, ALPN `http/1.1`.
    #[must_use]
    pub fn web(server_name: impl Into<String>, now_unix: u64) -> Self {
        Self {
            server_name: server_name.into(),
            alpn_protocols: vec![b"http/1.1".to_vec()],
            now_unix,
            p256_ca_policy: P256CaPolicy::ChromeSunset2027,
            roots: Roots::Mozilla,
        }
    }
}

fn extension(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut out = ty.to_be_bytes().to_vec();
    encode_vec16(&mut out, body);
    out
}

/// The `ClientHello` handshake message every party will accept from [`check_hellos`]: exactly one
/// group with its one key share, exactly the given `suites`, TLS 1.3 only, no PSK, no early data.
/// One group with its share leaves the server no legitimate reason for a `HelloRetryRequest`.
pub fn build_client_hello(
    server_name: &str,
    group: NamedGroup,
    key_share: &[u8],
    random: &[u8; 32],
    legacy_session_id: &[u8],
    alpn_protocols: &[Vec<u8>],
    suites: &[CipherSuite],
) -> Result<Vec<u8>> {
    if suites.is_empty() {
        return hs_err("no cipher suite offered");
    }
    if server_name.is_empty() || server_name.len() > 253 || server_name.bytes().any(|b| b == 0) {
        return hs_err("invalid DNS server name");
    }
    if key_share.len() != group.client_share_len() {
        return hs_err(format!("{} client key share is {} bytes, expected {}", group.name(), key_share.len(), group.client_share_len()));
    }
    if legacy_session_id.len() > 32 {
        return hs_err("legacy_session_id longer than 32 bytes");
    }
    let mut body = TLS12_LEGACY_VERSION.to_be_bytes().to_vec();
    body.extend_from_slice(random);
    encode_vec8(&mut body, legacy_session_id);
    let suite_bytes: Vec<u8> = suites.iter().flat_map(|s| s.id().to_be_bytes()).collect();
    encode_vec16(&mut body, &suite_bytes);
    encode_vec8(&mut body, &[0]);

    let mut exts = Vec::new();
    let mut sni_entry = vec![0u8];
    encode_vec16(&mut sni_entry, server_name.as_bytes());
    let mut sni = Vec::new();
    encode_vec16(&mut sni, &sni_entry);
    exts.extend(extension(EXT_SERVER_NAME, &sni));
    exts.extend(extension(EXT_SUPPORTED_VERSIONS, &[2, 0x03, 0x04]));
    let mut groups = Vec::new();
    encode_vec16(&mut groups, &group.id().to_be_bytes());
    exts.extend(extension(EXT_SUPPORTED_GROUPS, &groups));
    let mut entry = group.id().to_be_bytes().to_vec();
    encode_vec16(&mut entry, key_share);
    let mut shares = Vec::new();
    encode_vec16(&mut shares, &entry);
    exts.extend(extension(EXT_KEY_SHARE, &shares));
    // CertificateVerify schemes the WebPKI verifier accepts; RFC 8446 forbids PKCS#1 v1.5 here.
    // rsa_pss_rsae_sha{256,384,512}, ecdsa_secp{256,384}r1_sha{256,384}, ed25519.
    let schemes: Vec<u8> = [0x0804u16, 0x0805, 0x0806, 0x0403, 0x0503, 0x0807].iter().flat_map(|s| s.to_be_bytes()).collect();
    let mut sigs = Vec::new();
    encode_vec16(&mut sigs, &schemes);
    exts.extend(extension(EXT_SIGNATURE_ALGORITHMS, &sigs));
    exts.extend(extension(EXT_PSK_KEY_EXCHANGE_MODES, &[1, 1]));
    if !alpn_protocols.is_empty() {
        let mut list = Vec::new();
        for proto in alpn_protocols {
            if proto.is_empty() || proto.len() > 255 {
                return hs_err("invalid ALPN protocol length");
            }
            encode_vec8(&mut list, proto);
        }
        let mut alpn = Vec::new();
        encode_vec16(&mut alpn, &list);
        exts.extend(extension(EXT_ALPN, &alpn));
    }
    encode_vec16(&mut body, &exts);
    Ok(handshake_message(HS_CLIENT_HELLO, &body))
}

/// The result of [`check_hellos`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelloBinding {
    pub suite: CipherSuite,
    /// The server's `key_share` bytes: exactly what decapsulation consumes.
    pub server_share: Vec<u8>,
    /// `ClientHello || ServerHello` handshake messages: the transcript the hash is taken over.
    pub transcript: Vec<u8>,
}

fn server_name_of(ch: &ClientHello) -> Result<String> {
    let body = ch.extension(EXT_SERVER_NAME).ok_or_else(|| Error::Handshake("ClientHello has no server_name".into()))?;
    let mut c = Cursor::new(body);
    let list = c.vec16()?;
    c.finish()?;
    let mut lc = Cursor::new(list);
    if lc.u8()? != 0 {
        return hs_err("server_name entry is not a host_name");
    }
    let name = lc.vec16()?;
    lc.finish()?;
    String::from_utf8(name.to_vec()).map_err(|_| Error::Handshake("server_name is not UTF-8".into()))
}

/// Check that `client_hello` and `server_hello` (complete handshake messages) are a TLS 1.3
/// exchange of `expected_client_share` in `group`, for `server_name`, and that the server chose a
/// suite in `suites`. Returns the server's share and the transcript.
pub fn check_hellos(
    client_hello: &[u8],
    server_hello: &[u8],
    group: NamedGroup,
    expected_client_share: &[u8],
    server_name: &str,
    suites: &[CipherSuite],
) -> Result<HelloBinding> {
    let ch = parse_client_hello_body(parse_handshake_message(client_hello, HS_CLIENT_HELLO)?)?;
    let shares = ch.key_shares()?;
    if shares.len() != 1 || shares[0].0 != group.id() {
        return hs_err("ClientHello must carry exactly one key_share, in the configured group");
    }
    if shares[0].1 != expected_client_share {
        return hs_err("ClientHello key_share is not the jointly generated client share");
    }
    if ch.supported_groups()? != [group.id()] {
        return hs_err("ClientHello supported_groups must be exactly the configured group");
    }
    for forbidden in [EXT_PRE_SHARED_KEY, EXT_EARLY_DATA, EXT_COOKIE] {
        if ch.extension(forbidden).is_some() {
            return hs_err(format!("ClientHello carries extension {forbidden}, which changes the key schedule"));
        }
    }
    let versions = ch.extension(EXT_SUPPORTED_VERSIONS).ok_or_else(|| Error::Handshake("ClientHello offers no supported_versions".into()))?;
    if versions != [2, 0x03, 0x04] {
        return hs_err("ClientHello supported_versions must be exactly TLS 1.3");
    }
    if server_name_of(&ch)? != server_name {
        return hs_err("ClientHello server_name is not the host being notarized");
    }

    let sh = parse_server_hello_body(parse_handshake_message(server_hello, HS_SERVER_HELLO)?)?;
    if sh.session_id_echo != ch.legacy_session_id {
        return hs_err("ServerHello legacy_session_id_echo does not match ClientHello");
    }
    if sh.selected_group != group.id() {
        return hs_err("ServerHello selected another group");
    }
    let suite = CipherSuite::from_id(sh.cipher_suite)
        .filter(|s| suites.contains(s) && ch.cipher_suites.contains(&s.id()))
        .ok_or_else(|| Error::Handshake(format!("ServerHello selected suite {:#06x}", sh.cipher_suite)))?;
    if sh.key_exchange.len() != group.server_share_len() {
        return hs_err("ServerHello key_share has the wrong length for the group");
    }
    let mut transcript = client_hello.to_vec();
    transcript.extend_from_slice(server_hello);
    Ok(HelloBinding { suite, server_share: sh.key_exchange, transcript })
}

/// A server flight that verified.
#[derive(Clone, Debug)]
pub struct VerifiedFlight {
    /// `ClientHello .. server Finished`.
    pub transcript: Vec<u8>,
    pub certificate_chain: Vec<Vec<u8>>,
    pub certificate_verify_scheme: u16,
    pub certificate_verify_signature: Vec<u8>,
    pub certificate_verify_signed_content: Vec<u8>,
    pub certificate_report: CertificateChainReport,
    pub alpn: Option<Vec<u8>>,
    /// Handshake bytes that followed `Finished` in its record (post-handshake messages).
    pub trailing_handshake: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Expect {
    EncryptedExtensions,
    Certificate,
    CertificateVerify,
    Finished,
    Done,
}

/// Where the encrypted server flight ends: the record that completes the server `Finished`.
///
/// It decrypts each record under the server handshake traffic secret and reassembles handshake
/// messages, and checks nothing about them: the prover uses it to know when to stop reading, and
/// [`ServerFlight`] verifies what it yields.
pub struct FlightReader {
    keys: RecordKeys,
    seq: u64,
    reassembler: HandshakeReassembler,
    finished: bool,
}

impl FlightReader {
    #[must_use]
    pub fn new(suite: CipherSuite, server_handshake_traffic_secret: &[u8]) -> Self {
        Self { keys: RecordKeys::new(suite, server_handshake_traffic_secret), seq: 0, reassembler: HandshakeReassembler::default(), finished: false }
    }

    /// Whether a complete server `Finished` message has been read.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// Feed one record exactly as received; returns the handshake messages it completed, up to
    /// and including the first `Finished`. Compatibility `change_cipher_spec` records are
    /// skipped; everything else must be a protected handshake record.
    pub fn push_record(&mut self, record: &Record) -> Result<Vec<Vec<u8>>> {
        if self.finished {
            return hs_err("record after the server Finished in the handshake flight");
        }
        if record.header.content_type == CONTENT_CHANGE_CIPHER_SPEC {
            if record.payload != [1] {
                return wire("malformed compatibility change_cipher_spec record");
            }
            return Ok(Vec::new());
        }
        if record.header.content_type != CONTENT_APPLICATION_DATA {
            return wire(format!("unexpected plaintext record type {} in encrypted server flight", record.header.content_type));
        }
        let (content, inner_type) = self.keys.open(self.seq, record)?;
        self.seq += 1;
        if inner_type != CONTENT_HANDSHAKE {
            return hs_err(format!("unexpected inner content type {inner_type} in the server handshake flight"));
        }
        self.reassembler.push(&content);
        let mut out = Vec::new();
        while let Some(m) = self.reassembler.pop() {
            let fin = m[0] == HS_FINISHED;
            out.push(m);
            if fin {
                self.finished = true;
                break;
            }
        }
        Ok(out)
    }

    /// Complete handshake messages after the `Finished` in its record (post-handshake messages).
    #[must_use]
    pub fn trailing(&mut self) -> Vec<u8> {
        let mut t = Vec::new();
        while let Some(m) = self.reassembler.pop() {
            t.extend_from_slice(&m);
        }
        t
    }
}

/// Incremental verification of the encrypted server flight.
pub struct ServerFlight {
    policy: FlightPolicy,
    suite: CipherSuite,
    shts: Vec<u8>,
    reader: FlightReader,
    expect: Expect,
    transcript: Vec<u8>,
    chain: Vec<Vec<u8>>,
    cv: Option<(u16, Vec<u8>, Vec<u8>, CertificateChainReport)>,
    alpn: Option<Vec<u8>>,
}

impl ServerFlight {
    /// Start after `ServerHello`; `transcript` is `ClientHello || ServerHello`.
    pub fn new(policy: &FlightPolicy, suite: CipherSuite, server_handshake_traffic_secret: &[u8], transcript: Vec<u8>) -> Result<Self> {
        if server_handshake_traffic_secret.len() != suite.hash().out_len() {
            return hs_err("server handshake traffic secret has the wrong length for the suite");
        }
        Ok(Self {
            policy: policy.clone(),
            suite,
            shts: server_handshake_traffic_secret.to_vec(),
            reader: FlightReader::new(suite, server_handshake_traffic_secret),
            expect: Expect::EncryptedExtensions,
            transcript,
            chain: Vec::new(),
            cv: None,
            alpn: None,
        })
    }

    /// Whether the server `Finished` has verified.
    #[must_use]
    pub fn done(&self) -> bool {
        self.expect == Expect::Done
    }

    /// Feed one record exactly as received. Compatibility `change_cipher_spec` records are
    /// skipped; everything else must be an encrypted handshake record of this flight.
    pub fn push_record(&mut self, record: &Record) -> Result<()> {
        for message in self.reader.push_record(record)? {
            self.message(&message)?;
        }
        Ok(())
    }

    fn message(&mut self, message: &[u8]) -> Result<()> {
        let ty = message[0];
        match (self.expect, ty) {
            (Expect::EncryptedExtensions, HS_ENCRYPTED_EXTENSIONS) => {
                let exts = parse_extension_list(parse_handshake_message(message, HS_ENCRYPTED_EXTENSIONS)?)?;
                for (t, _) in &exts {
                    if matches!(*t, EXT_SUPPORTED_GROUPS | EXT_KEY_SHARE | EXT_PRE_SHARED_KEY | EXT_EARLY_DATA) {
                        return hs_err(format!("forbidden EncryptedExtensions extension {t}"));
                    }
                }
                let alpn = alpn_from_encrypted_extensions(&exts)?;
                if let Some(a) = &alpn {
                    if !self.policy.alpn_protocols.contains(a) {
                        return hs_err("server selected an unoffered ALPN protocol");
                    }
                }
                self.alpn = alpn;
                self.expect = Expect::Certificate;
            }
            (Expect::Certificate, HS_CERTIFICATE) => {
                let (context, certs) = parse_certificate_body(parse_handshake_message(message, HS_CERTIFICATE)?)?;
                if !context.is_empty() {
                    return hs_err("server Certificate has a non-empty certificate_request_context");
                }
                self.chain = certs;
                self.expect = Expect::CertificateVerify;
            }
            (Expect::CertificateVerify, HS_CERTIFICATE_VERIFY) => {
                let (scheme, sig) = parse_certificate_verify_body(parse_handshake_message(message, HS_CERTIFICATE_VERIFY)?)?;
                let mut signed = vec![0x20; 64];
                signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                signed.push(0);
                signed.extend_from_slice(&self.suite.hash().hash(&self.transcript));
                let report = verify_server_certificate(
                    &self.policy.server_name,
                    &self.chain,
                    scheme,
                    &sig,
                    &signed,
                    self.policy.now_unix,
                    self.policy.p256_ca_policy,
                    &self.policy.roots,
                )?;
                self.cv = Some((scheme, sig, signed, report));
                self.expect = Expect::Finished;
            }
            (Expect::Finished, HS_FINISHED) => {
                let body = parse_handshake_message(message, HS_FINISHED)?;
                let alg = self.suite.hash();
                let expected = tls13::finished_verify_data(alg, &self.shts, &alg.hash(&self.transcript));
                if !pqtlsn_crypto::ct::ct_eq(body, &expected) {
                    return hs_err("server Finished verify_data mismatch");
                }
                self.expect = Expect::Done;
            }
            (_, HS_CERTIFICATE_REQUEST) => return hs_err("server requested client authentication, which is not supported"),
            _ => return hs_err(format!("server flight message type {ty} out of order")),
        }
        self.transcript.extend_from_slice(message);
        Ok(())
    }

    /// The verified flight; an error unless the server `Finished` verified.
    pub fn finish(mut self) -> Result<VerifiedFlight> {
        if !self.done() {
            return hs_err("the server flight ended before a verified Finished");
        }
        let (scheme, sig, signed, report) = self.cv.take().expect("CertificateVerify precedes Finished");
        let trailing = self.reader.trailing();
        Ok(VerifiedFlight {
            transcript: core::mem::take(&mut self.transcript),
            certificate_chain: core::mem::take(&mut self.chain),
            certificate_verify_scheme: scheme,
            certificate_verify_signature: sig,
            certificate_verify_signed_content: signed,
            certificate_report: report,
            alpn: self.alpn.take(),
            trailing_handshake: trailing,
        })
    }
}

impl Drop for ServerFlight {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.shts);
    }
}

/// Verify a complete flight given as raw records: the server `Finished` must arrive in the last
/// record that is not a compatibility `change_cipher_spec`, and nothing may follow it.
pub fn verify_flight(
    policy: &FlightPolicy,
    suite: CipherSuite,
    server_handshake_traffic_secret: &[u8],
    transcript: Vec<u8>,
    records: &[Vec<u8>],
) -> Result<VerifiedFlight> {
    let mut f = ServerFlight::new(policy, suite, server_handshake_traffic_secret, transcript)?;
    for raw in records {
        f.push_record(&parse_record(raw)?)?;
    }
    f.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARE: [u8; 1568] = [7; 1568];

    fn ch_with(exts_patch: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut m = build_client_hello(
            "host.test",
            NamedGroup::MlKem1024,
            &SHARE,
            &[1; 32],
            &[2; 32],
            &[b"http/1.1".to_vec()],
            &[CipherSuite::ChaCha20Poly1305Sha256],
        )
        .unwrap();
        exts_patch(&mut m);
        m
    }

    fn sh(group: u16, suite: u16, sid: &[u8], share_len: usize) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[9; 32]);
        encode_vec8(&mut body, sid);
        body.extend_from_slice(&suite.to_be_bytes());
        body.push(0);
        let mut exts = EXT_SUPPORTED_VERSIONS.to_be_bytes().to_vec();
        exts.extend_from_slice(&[0, 2, 3, 4]);
        let mut ks = group.to_be_bytes().to_vec();
        encode_vec16(&mut ks, &vec![5; share_len]);
        exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        encode_vec16(&mut exts, &ks);
        encode_vec16(&mut body, &exts);
        handshake_message(HS_SERVER_HELLO, &body)
    }

    fn check(ch: &[u8], sh: &[u8], name: &str) -> Result<HelloBinding> {
        check_hellos(ch, sh, NamedGroup::MlKem1024, &SHARE, name, &[CipherSuite::ChaCha20Poly1305Sha256])
    }

    /// Append an extension to a ClientHello message, fixing the three length fields.
    fn add_extension(m: &mut Vec<u8>, ty: u16, body: &[u8]) {
        let mut ext = ty.to_be_bytes().to_vec();
        encode_vec16(&mut ext, body);
        m.extend_from_slice(&ext);
        let ext_len_at = {
            let b = &m[4..];
            let sid_len = usize::from(b[34]);
            let suites_len = usize::from(u16::from_be_bytes([b[35 + sid_len], b[36 + sid_len]]));
            4 + 35 + sid_len + 2 + suites_len + 2
        };
        let old = u16::from_be_bytes([m[ext_len_at], m[ext_len_at + 1]]) as usize;
        m[ext_len_at..ext_len_at + 2].copy_from_slice(&((old + ext.len()) as u16).to_be_bytes());
        let body_len = m.len() - 4;
        m[1..4].copy_from_slice(&[(body_len >> 16) as u8, (body_len >> 8) as u8, body_len as u8]);
    }

    #[test]
    fn the_hellos_must_bind_the_joint_share() {
        let ch = ch_with(|_| {});
        let good = sh(0x0202, 0x1303, &[2; 32], 1568);
        let b = check(&ch, &good, "host.test").unwrap();
        assert_eq!(b.server_share, vec![5; 1568]);
        assert_eq!(b.transcript, [ch.clone(), good.clone()].concat());
        // Another client share, another server name, another session id, another group or suite,
        // a short share: each refused.
        let mut other = SHARE;
        other[0] ^= 1;
        let ch_other = build_client_hello(
            "host.test",
            NamedGroup::MlKem1024,
            &other,
            &[1; 32],
            &[2; 32],
            &[b"http/1.1".to_vec()],
            &[CipherSuite::ChaCha20Poly1305Sha256],
        )
        .unwrap();
        assert!(check(&ch_other, &good, "host.test").is_err());
        assert!(check(&ch, &good, "other.test").is_err());
        assert!(check(&ch, &sh(0x0202, 0x1303, &[3; 32], 1568), "host.test").is_err());
        assert!(check(&ch, &sh(0x0201, 0x1303, &[2; 32], 1568), "host.test").is_err());
        assert!(check(&ch, &sh(0x0202, 0x1302, &[2; 32], 1568), "host.test").is_err());
        assert!(check(&ch, &sh(0x0202, 0x1303, &[2; 32], 1567), "host.test").is_err());
        // A PSK, early data or a cookie would change the key schedule the MPC computes.
        for ty in [EXT_PRE_SHARED_KEY, EXT_EARLY_DATA, EXT_COOKIE] {
            let m = ch_with(|m| add_extension(m, ty, &[0, 0]));
            parse_client_hello_body(parse_handshake_message(&m, HS_CLIENT_HELLO).unwrap()).unwrap();
            assert!(check(&m, &good, "host.test").is_err(), "extension {ty}");
        }
        // A repeated extension is malformed.
        let m = ch_with(|m| add_extension(m, EXT_KEY_SHARE, &[0, 0]));
        assert!(check(&m, &good, "host.test").is_err());
    }
}
