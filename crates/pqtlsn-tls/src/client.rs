//! Blocking RFC 8446 TLS 1.3 client state machine over any `Read + Write` transport.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use rand_core::{OsRng, RngCore};

use crate::aead::{RecordAead, AEAD_TAG_LEN};
use crate::commitment::{Direction, RecordEpoch, RecordObservation};
use crate::error::{handshake as hs_err, wire, Error, Result};
use crate::groups::{NamedGroup, SoftwareKeyExchange, TlsClientKeyExchange};
use crate::key_schedule::{
    finished_verify_data, ApplicationSecrets, CipherSuite, HandshakeSecrets, TrafficKeys,
};
use crate::webpki::{verify_server_certificate, CertificateChainReport, P256CaPolicy};
use crate::wire::*;

const MAX_TLS_RECORD_PAYLOAD: usize = 18_432;
const MAX_APPLICATION_PLAINTEXT: usize = 16_384;

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub server_name: String,
    pub group: NamedGroup,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub p256_ca_policy: P256CaPolicy,
    /// Certificate validation time. Tests may pin it; CLI uses the current clock.
    pub now_unix: u64,
    /// RFC 8446 middlebox compatibility mode: non-empty legacy session id plus one optional CCS
    /// before the client's encrypted Finished.
    pub compatibility_ccs: bool,
}

impl ClientConfig {
    pub fn new(server_name: impl Into<String>, group: NamedGroup, now_unix: u64) -> Self {
        Self {
            server_name: server_name.into(),
            group,
            alpn_protocols: vec![b"http/1.1".to_vec()],
            p256_ca_policy: P256CaPolicy::ChromeSunset2027,
            now_unix,
            compatibility_ccs: true,
        }
    }
}

fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    OsRng.fill_bytes(&mut out);
    out
}

fn extension(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&ty.to_be_bytes());
    encode_vec16(&mut out, body);
    out
}

/// Build a strict single-group TLS 1.3 ClientHello. Sending exactly one supported group and its
/// matching key share removes every legitimate reason for HelloRetryRequest.
pub fn build_client_hello(
    server_name: &str,
    group: NamedGroup,
    key_exchange: &[u8],
    random: &[u8; 32],
    legacy_session_id: &[u8],
    alpn_protocols: &[Vec<u8>],
) -> Result<Vec<u8>> {
    if server_name.is_empty() || server_name.len() > 253 || server_name.bytes().any(|b| b == 0) {
        return hs_err("invalid DNS server name");
    }
    if key_exchange.len() != group.client_key_share_len() {
        return hs_err(format!(
            "{} client key share is {} bytes, expected {}",
            group.iana_name(),
            key_exchange.len(),
            group.client_key_share_len()
        ));
    }
    let mut body = Vec::new();
    body.extend_from_slice(&TLS12_LEGACY_VERSION.to_be_bytes());
    body.extend_from_slice(random);
    encode_vec8(&mut body, legacy_session_id);

    let mut suites = Vec::new();
    for suite in CipherSuite::offered_codes() {
        suites.extend_from_slice(&suite.to_be_bytes());
    }
    encode_vec16(&mut body, &suites);
    encode_vec8(&mut body, &[0]);

    let mut extensions = Vec::new();
    let mut sni_body = Vec::new();
    let mut sni_entry = vec![0u8];
    encode_vec16(&mut sni_entry, server_name.as_bytes());
    encode_vec16(&mut sni_body, &sni_entry);
    extensions.extend_from_slice(&extension(EXT_SERVER_NAME, &sni_body));

    extensions.extend_from_slice(&extension(EXT_SUPPORTED_VERSIONS, &[2, 0x03, 0x04]));

    let mut groups = Vec::new();
    groups.extend_from_slice(&group.code().to_be_bytes());
    let mut groups_body = Vec::new();
    encode_vec16(&mut groups_body, &groups);
    extensions.extend_from_slice(&extension(EXT_SUPPORTED_GROUPS, &groups_body));

    let mut share_entry = Vec::new();
    share_entry.extend_from_slice(&group.code().to_be_bytes());
    encode_vec16(&mut share_entry, key_exchange);
    let mut share_body = Vec::new();
    encode_vec16(&mut share_body, &share_entry);
    extensions.extend_from_slice(&extension(EXT_KEY_SHARE, &share_body));

    // TLS 1.3 CertificateVerify schemes accepted by the verifier. PKCS#1 v1.5 is deliberately
    // absent because RFC 8446 forbids it in TLS 1.3 authentication messages.
    let sigs = [
        0x0804u16, 0x0805, 0x0806, // rsa_pss_rsae_sha{256,384,512}
        0x0403, 0x0503, // ecdsa_secp{256,384}r1_sha{256,384}
        0x0807, // ed25519
    ];
    let mut sig_body_values = Vec::new();
    for sig in sigs {
        sig_body_values.extend_from_slice(&sig.to_be_bytes());
    }
    let mut sig_body = Vec::new();
    encode_vec16(&mut sig_body, &sig_body_values);
    extensions.extend_from_slice(&extension(EXT_SIGNATURE_ALGORITHMS, &sig_body));

    extensions.extend_from_slice(&extension(EXT_PSK_KEY_EXCHANGE_MODES, &[1, 1]));

    if !alpn_protocols.is_empty() {
        let mut list = Vec::new();
        for proto in alpn_protocols {
            if proto.is_empty() || proto.len() > 255 {
                return hs_err("invalid ALPN protocol length");
            }
            encode_vec8(&mut list, proto);
        }
        let mut alpn_body = Vec::new();
        encode_vec16(&mut alpn_body, &list);
        extensions.extend_from_slice(&extension(EXT_ALPN, &alpn_body));
    }

    encode_vec16(&mut body, &extensions);
    Ok(handshake_message(HS_CLIENT_HELLO, &body))
}

fn read_record(stream: &mut impl Read) -> Result<Record> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header)?;
    let header = RecordHeader::decode(&header)?;
    let len = header.length as usize;
    if len > MAX_TLS_RECORD_PAYLOAD {
        return wire(format!(
            "TLS record payload length {len} exceeds this client's bound"
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok(Record { header, payload })
}

fn write_plain_record(stream: &mut impl Write, content_type: u8, payload: &[u8]) -> Result<Record> {
    if payload.len() > u16::MAX as usize {
        return wire("outgoing TLS record is too large");
    }
    let record = Record {
        header: RecordHeader {
            content_type,
            legacy_version: TLS12_LEGACY_VERSION,
            length: payload.len() as u16,
        },
        payload: payload.to_vec(),
    };
    stream.write_all(&record.encode())?;
    stream.flush()?;
    Ok(record)
}

fn seal_record(
    aead: &RecordAead,
    iv: &[u8; 12],
    sequence: u64,
    inner_type: u8,
    plaintext: &[u8],
) -> Result<Record> {
    let inner = build_inner_plaintext(plaintext, inner_type, 0);
    let payload_len = inner.len() + AEAD_TAG_LEN;
    if payload_len > u16::MAX as usize {
        return wire("outgoing encrypted TLS record is too large");
    }
    let header = RecordHeader {
        content_type: CONTENT_APPLICATION_DATA,
        legacy_version: TLS12_LEGACY_VERSION,
        length: payload_len as u16,
    };
    let aad = header.encode();
    let nonce = crate::key_schedule::record_nonce(iv, sequence);
    let ciphertext = aead.seal(&nonce, &aad, &inner)?;
    debug_assert_eq!(ciphertext.len(), payload_len);
    Ok(Record {
        header,
        payload: ciphertext,
    })
}

fn open_record(
    aead: &RecordAead,
    iv: &[u8; 12],
    sequence: u64,
    record: &Record,
) -> Result<(Vec<u8>, u8)> {
    if record.header.content_type != CONTENT_APPLICATION_DATA {
        return wire("expected a TLS 1.3 encrypted application_data wrapper");
    }
    let aad = record.header.encode();
    let nonce = crate::key_schedule::record_nonce(iv, sequence);
    let inner = aead.open(&nonce, &aad, &record.payload)?;
    let (content, ty) = split_inner_plaintext(&inner)?;
    Ok((content.to_vec(), ty))
}

fn parse_alert(bytes: &[u8]) -> Result<(u8, u8)> {
    if bytes.len() != 2 {
        return wire("TLS alert record is not exactly two bytes");
    }
    Ok((bytes[0], bytes[1]))
}

/// Certificate and transcript evidence retained after a successful handshake.
#[derive(Clone, Debug)]
pub struct HandshakeEvidence {
    pub server_name: String,
    pub group: NamedGroup,
    pub cipher_suite: CipherSuite,
    pub client_hello: Vec<u8>,
    pub server_hello: Vec<u8>,
    pub certificate_chain: Vec<Vec<u8>>,
    pub certificate_verify_scheme: u16,
    pub certificate_verify_signature: Vec<u8>,
    pub certificate_verify_signed_content: Vec<u8>,
    pub certificate_report: CertificateChainReport,
    pub hello_hash: Vec<u8>,
    pub handshake_hash: Vec<u8>,
    /// `server_handshake_traffic_secret`; publishing it reveals only the authentication flight,
    /// never application traffic, because application secrets require `handshake_secret`.
    pub server_handshake_traffic_secret: Vec<u8>,
}

/// A live TLS 1.3 client connection. Application sequence numbers are exact wire sequence numbers;
/// post-handshake tickets consume server sequence numbers even though they are skipped.
pub struct TlsConnection<S> {
    stream: S,
    client_app: (TrafficKeys, RecordAead, u64, u64),
    server_app: (TrafficKeys, RecordAead, u64, u64),
    evidence: HandshakeEvidence,
    observations: Vec<RecordObservation>,
    plaintext_archive: Vec<(Direction, u64, u64, Vec<u8>)>,
    pending_post_handshake: HandshakeReassembler,
}

impl<S: Read + Write> TlsConnection<S> {
    pub fn evidence(&self) -> &HandshakeEvidence {
        &self.evidence
    }

    pub fn observations(&self) -> &[RecordObservation] {
        &self.observations
    }

    /// Archived plaintext for local receipt construction. A production MPC notary never exposes
    /// redacted plaintext to any single party; this archive is part of the software reference path.
    pub fn archived_plaintext(
        &self,
        direction: Direction,
        epoch: u64,
        sequence: u64,
    ) -> Option<&[u8]> {
        self.plaintext_archive
            .iter()
            .find(|(d, e, s, _)| *d == direction && *e == epoch && *s == sequence)
            .map(|(_, _, _, p)| p.as_slice())
    }

    pub fn into_parts(self) -> (S, HandshakeEvidence, Vec<RecordObservation>) {
        (self.stream, self.evidence, self.observations)
    }

    /// Encrypt and write application data, splitting at the TLS maximum plaintext record size.
    pub fn write_application_data(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(MAX_APPLICATION_PLAINTEXT) {
            let (keys, aead, seq, epoch) = &mut self.client_app;
            let sequence = *seq;
            let record = seal_record(aead, &keys.iv, sequence, CONTENT_APPLICATION_DATA, chunk)?;
            let encoded = record.encode();
            self.stream.write_all(&encoded)?;
            self.observations.push(RecordObservation::new(
                Direction::ClientToServer,
                RecordEpoch::Application(*epoch),
                sequence,
                CONTENT_APPLICATION_DATA,
                Some(CONTENT_APPLICATION_DATA),
                chunk,
                &record.payload,
            ));
            self.plaintext_archive.push((
                Direction::ClientToServer,
                *epoch,
                sequence,
                chunk.to_vec(),
            ));
            *seq = seq
                .checked_add(1)
                .ok_or_else(|| Error::Crypto("TLS sequence number wrapped".into()))?;
        }
        self.stream.flush()?;
        Ok(())
    }

    /// Send close_notify. Failure to close cleanly does not invalidate an already complete response.
    pub fn close_notify(&mut self) -> Result<()> {
        let (keys, aead, seq, epoch) = &mut self.client_app;
        let sequence = *seq;
        let record = seal_record(aead, &keys.iv, sequence, CONTENT_ALERT, &[1, 0])?;
        self.stream.write_all(&record.encode())?;
        self.stream.flush()?;
        self.observations.push(RecordObservation::new(
            Direction::ClientToServer,
            RecordEpoch::Application(*epoch),
            sequence,
            CONTENT_APPLICATION_DATA,
            Some(CONTENT_ALERT),
            &[1, 0],
            &record.payload,
        ));
        self.plaintext_archive
            .push((Direction::ClientToServer, *epoch, sequence, vec![1, 0]));
        *seq += 1;
        Ok(())
    }

    /// Read one useful application event, gracefully skipping well-formed post-handshake
    /// NewSessionTicket messages. Encrypted alerts are returned to the caller.
    pub fn read_event(&mut self) -> Result<TlsEvent> {
        loop {
            let record = match read_record(&mut self.stream) {
                Ok(r) => r,
                Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(TlsEvent::TransportClosed)
                }
                Err(e) => return Err(e),
            };
            if record.header.content_type == CONTENT_CHANGE_CIPHER_SPEC {
                if record.payload != [1] {
                    return wire("malformed compatibility change_cipher_spec record");
                }
                continue;
            }
            if record.header.content_type == CONTENT_ALERT {
                let (level, description) = parse_alert(&record.payload)?;
                return Ok(TlsEvent::Alert { level, description });
            }
            if record.header.content_type != CONTENT_APPLICATION_DATA {
                return wire(format!(
                    "unexpected plaintext record content type {} after handshake",
                    record.header.content_type
                ));
            }

            let (keys, aead, seq, epoch) = &mut self.server_app;
            let sequence = *seq;
            let (content, inner_type) = open_record(aead, &keys.iv, sequence, &record)?;
            *seq = seq
                .checked_add(1)
                .ok_or_else(|| Error::Crypto("TLS sequence number wrapped".into()))?;
            let epoch_copy = *epoch;
            match inner_type {
                CONTENT_APPLICATION_DATA => {
                    self.observations.push(RecordObservation::new(
                        Direction::ServerToClient,
                        RecordEpoch::Application(epoch_copy),
                        sequence,
                        CONTENT_APPLICATION_DATA,
                        Some(inner_type),
                        &content,
                        &record.payload,
                    ));
                    self.plaintext_archive.push((
                        Direction::ServerToClient,
                        epoch_copy,
                        sequence,
                        content.clone(),
                    ));
                    return Ok(TlsEvent::ApplicationData(content));
                }
                CONTENT_HANDSHAKE => {
                    self.observations.push(RecordObservation::new(
                        Direction::ServerToClient,
                        RecordEpoch::Application(epoch_copy),
                        sequence,
                        CONTENT_APPLICATION_DATA,
                        Some(inner_type),
                        &content,
                        &record.payload,
                    ));
                    self.pending_post_handshake.push(&content);
                    while let Some(message) = self.pending_post_handshake.pop() {
                        match message[0] {
                            HS_NEW_SESSION_TICKET => {
                                let body =
                                    parse_handshake_message(&message, HS_NEW_SESSION_TICKET)?;
                                check_new_session_ticket_body(body)?;
                            }
                            HS_KEY_UPDATE => {
                                return hs_err(
                                    "server KeyUpdate is not yet accepted by this notary client",
                                );
                            }
                            ty => {
                                return hs_err(format!(
                                    "unexpected post-handshake handshake message type {ty}"
                                ))
                            }
                        }
                    }
                }
                CONTENT_ALERT => {
                    let (level, description) = parse_alert(&content)?;
                    self.observations.push(RecordObservation::new(
                        Direction::ServerToClient,
                        RecordEpoch::Application(epoch_copy),
                        sequence,
                        CONTENT_APPLICATION_DATA,
                        Some(inner_type),
                        &content,
                        &record.payload,
                    ));
                    if level == 1 && description == 0 {
                        return Ok(TlsEvent::CloseNotify);
                    }
                    return Ok(TlsEvent::Alert { level, description });
                }
                ty => return wire(format!("unexpected TLS inner plaintext content type {ty}")),
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum TlsEvent {
    ApplicationData(Vec<u8>),
    CloseNotify,
    TransportClosed,
    Alert { level: u8, description: u8 },
}

/// Perform a complete blocking TLS 1.3 handshake, with strict WebPKI verification.
pub fn handshake_with_key_exchange<S: Read + Write>(
    mut stream: S,
    config: &ClientConfig,
    kex: Box<dyn TlsClientKeyExchange>,
) -> Result<TlsConnection<S>> {
    if kex.named_group() != config.group {
        return hs_err("key-exchange object does not match the configured named group");
    }
    let random = random32();
    let session_id = if config.compatibility_ccs {
        random32().to_vec()
    } else {
        Vec::new()
    };
    let client_hello = build_client_hello(
        &config.server_name,
        config.group,
        kex.client_key_exchange(),
        &random,
        &session_id,
        &config.alpn_protocols,
    )?;
    write_plain_record(&mut stream, CONTENT_HANDSHAKE, &client_hello)?;
    let mut transcript = client_hello.clone();

    let mut clear_hs = HandshakeReassembler::default();
    let server_hello_message = loop {
        let record = read_record(&mut stream)?;
        match record.header.content_type {
            CONTENT_HANDSHAKE => {
                clear_hs.push(&record.payload);
                if let Some(message) = clear_hs.pop() {
                    break message;
                }
            }
            CONTENT_CHANGE_CIPHER_SPEC if record.payload == [1] => {}
            CONTENT_ALERT => {
                let (level, description) = parse_alert(&record.payload)?;
                return hs_err(format!(
                    "server sent alert level={level} description={description} before ServerHello"
                ));
            }
            ty => return wire(format!("unexpected pre-ServerHello record type {ty}")),
        }
    };
    let sh_body = parse_handshake_message(&server_hello_message, HS_SERVER_HELLO)?;
    let sh = parse_server_hello_body(sh_body)?;
    if sh.session_id_echo != session_id {
        return hs_err("ServerHello legacy_session_id_echo does not match ClientHello");
    }
    if sh.selected_group != config.group.code() {
        return hs_err(format!(
            "server selected group {:#x}, not offered PQ group {} ({:#x}) — refusing classical/downgrade key exchange",
            sh.selected_group,
            config.group.iana_name(),
            config.group.code()
        ));
    }
    let suite = CipherSuite::from_u16(sh.cipher_suite).ok_or_else(|| {
        Error::Handshake(format!(
            "server selected unsupported cipher suite {:#x}",
            sh.cipher_suite
        ))
    })?;
    if !CipherSuite::offered_codes().contains(&sh.cipher_suite) {
        return hs_err("server selected a cipher suite absent from ClientHello");
    }
    transcript.extend_from_slice(&server_hello_message);

    let shared_secret = kex.complete(&sh.key_exchange)?;
    let secrets = HandshakeSecrets::new(suite, &shared_secret, &transcript)?;
    let client_hs_keys = TrafficKeys::new(suite, secrets.client_handshake_traffic.clone())?;
    let server_hs_keys = TrafficKeys::new(suite, secrets.server_handshake_traffic.clone())?;
    let client_hs_aead = RecordAead::new(suite, &client_hs_keys.key)?;
    let server_hs_aead = RecordAead::new(suite, &server_hs_keys.key)?;
    let client_hs_seq = 0u64;
    let mut server_hs_seq = 0u64;

    #[derive(PartialEq)]
    enum Stage {
        Ee,
        Cert,
        Cv,
        Fin,
        Done,
    }
    let mut stage = Stage::Ee;
    let mut encrypted_hs = HandshakeReassembler::default();
    let mut chain = Vec::new();
    let mut cv_scheme = 0u16;
    let mut cv_signature = Vec::new();
    let mut cv_signed_content = Vec::new();
    let mut cert_report: Option<CertificateChainReport> = None;

    while stage != Stage::Done {
        let record = read_record(&mut stream)?;
        if record.header.content_type == CONTENT_CHANGE_CIPHER_SPEC {
            if record.payload != [1] {
                return wire("malformed compatibility change_cipher_spec record");
            }
            continue;
        }
        if record.header.content_type != CONTENT_APPLICATION_DATA {
            return wire(format!(
                "unexpected plaintext record type {} in encrypted server flight",
                record.header.content_type
            ));
        }
        let (content, inner_type) =
            open_record(&server_hs_aead, &server_hs_keys.iv, server_hs_seq, &record)?;
        server_hs_seq += 1;
        if inner_type != CONTENT_HANDSHAKE {
            if inner_type == CONTENT_ALERT {
                let (level, description) = parse_alert(&content)?;
                return hs_err(format!("server sent encrypted alert level={level} description={description} during handshake"));
            }
            return hs_err(format!(
                "unexpected inner content type {inner_type} in server handshake flight"
            ));
        }
        encrypted_hs.push(&content);
        while let Some(message) = encrypted_hs.pop() {
            let ty = message[0];
            match (stage, ty) {
                (Stage::Ee, HS_ENCRYPTED_EXTENSIONS) => {
                    let body = parse_handshake_message(&message, HS_ENCRYPTED_EXTENSIONS)?;
                    let exts = parse_extension_list(body)?;
                    for (ty, _) in &exts {
                        if matches!(
                            *ty,
                            EXT_SUPPORTED_GROUPS
                                | EXT_KEY_SHARE
                                | EXT_PRE_SHARED_KEY
                                | EXT_EARLY_DATA
                        ) {
                            return hs_err(format!("forbidden EncryptedExtensions extension {ty}"));
                        }
                    }
                    let alpn = alpn_from_encrypted_extensions(&exts)?;
                    if let Some(alpn) = alpn {
                        if !config.alpn_protocols.contains(&alpn) {
                            return hs_err("server selected an unoffered ALPN protocol");
                        }
                        if alpn != b"http/1.1" {
                            return hs_err("server selected non-HTTP/1.1 ALPN; this client only implements HTTP/1.1");
                        }
                    }
                    transcript.extend_from_slice(&message);
                    stage = Stage::Cert;
                }
                (Stage::Cert, HS_CERTIFICATE) => {
                    let body = parse_handshake_message(&message, HS_CERTIFICATE)?;
                    let (context, certs) = parse_certificate_body(body)?;
                    if !context.is_empty() {
                        return hs_err(
                            "server Certificate has a non-empty certificate_request_context",
                        );
                    }
                    chain = certs;
                    transcript.extend_from_slice(&message);
                    stage = Stage::Cv;
                }
                (Stage::Cv, HS_CERTIFICATE_VERIFY) => {
                    let body = parse_handshake_message(&message, HS_CERTIFICATE_VERIFY)?;
                    let (scheme, sig) = parse_certificate_verify_body(body)?;
                    let transcript_hash = suite.hash().hash(&transcript);
                    let mut signed = vec![0x20; 64];
                    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                    signed.push(0);
                    signed.extend_from_slice(&transcript_hash);
                    cv_signed_content = signed.clone();
                    cert_report = Some(verify_server_certificate(
                        &config.server_name,
                        &chain,
                        scheme,
                        &sig,
                        &signed,
                        config.now_unix,
                        config.p256_ca_policy,
                    )?);
                    cv_scheme = scheme;
                    cv_signature = sig;
                    transcript.extend_from_slice(&message);
                    stage = Stage::Fin;
                }
                (Stage::Fin, HS_FINISHED) => {
                    let body = parse_handshake_message(&message, HS_FINISHED)?;
                    let expected = finished_verify_data(
                        suite,
                        &secrets.server_handshake_traffic,
                        &transcript,
                    )?;
                    if body != expected.as_slice() {
                        return hs_err("server Finished verify_data mismatch");
                    }
                    transcript.extend_from_slice(&message);
                    stage = Stage::Done;
                }
                (_, HS_CERTIFICATE_REQUEST) => {
                    return hs_err("server requested client certificate authentication, which this notary client does not support");
                }
                _ => return hs_err(format!("server flight message type {ty} out of order")),
            }
        }
    }

    let mut hello_transcript = client_hello.clone();
    hello_transcript.extend_from_slice(&server_hello_message);
    let hello_hash = suite.hash().hash(&hello_transcript);
    let handshake_hash = suite.hash().hash(&transcript);
    let app: ApplicationSecrets = secrets.application_secrets(suite, &transcript)?;
    let client_app_keys = TrafficKeys::new(suite, app.client_application.clone())?;
    let server_app_keys = TrafficKeys::new(suite, app.server_application.clone())?;
    let client_app_aead = RecordAead::new(suite, &client_app_keys.key)?;
    let server_app_aead = RecordAead::new(suite, &server_app_keys.key)?;

    if config.compatibility_ccs {
        write_plain_record(&mut stream, CONTENT_CHANGE_CIPHER_SPEC, &[1])?;
    }
    let client_verify =
        finished_verify_data(suite, &secrets.client_handshake_traffic, &transcript)?;
    let client_finished = handshake_message(HS_FINISHED, &client_verify);
    let fin_record = seal_record(
        &client_hs_aead,
        &client_hs_keys.iv,
        client_hs_seq,
        CONTENT_HANDSHAKE,
        &client_finished,
    )?;
    stream.write_all(&fin_record.encode())?;
    stream.flush()?;

    let evidence = HandshakeEvidence {
        server_name: config.server_name.clone(),
        group: config.group,
        cipher_suite: suite,
        client_hello,
        server_hello: server_hello_message,
        certificate_chain: chain,
        certificate_verify_scheme: cv_scheme,
        certificate_verify_signature: cv_signature,
        certificate_verify_signed_content: cv_signed_content,
        certificate_report: cert_report.expect("CertificateVerify stage completed"),
        hello_hash,
        handshake_hash,
        server_handshake_traffic_secret: secrets.server_handshake_traffic.clone(),
    };

    Ok(TlsConnection {
        stream,
        client_app: (client_app_keys, client_app_aead, 0, 0),
        server_app: (server_app_keys, server_app_aead, 0, 0),
        evidence,
        observations: Vec::new(),
        plaintext_archive: Vec::new(),
        pending_post_handshake: encrypted_hs,
    })
}

/// Perform a local software-key TLS handshake. This is the probe/reference path; MPC callers use
/// `handshake_with_key_exchange` with a distributed key exchange implementation instead.
pub fn handshake<S: Read + Write>(stream: S, config: &ClientConfig) -> Result<TlsConnection<S>> {
    let kex = SoftwareKeyExchange::generate(config.group)?;
    handshake_with_key_exchange(stream, config, Box::new(kex))
}

/// Connect with timeout and perform the TLS handshake.
pub fn connect_tcp(
    host: &str,
    port: u16,
    config: &ClientConfig,
    timeout: Duration,
) -> Result<TlsConnection<TcpStream>> {
    let mut last_error = None;
    let mut stream = None;
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_error = Some(e),
        }
    }
    let stream = stream.ok_or_else(|| {
        Error::Io(last_error.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "no socket address resolved")
        }))
    })?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true).ok();
    handshake(stream, config)
}
