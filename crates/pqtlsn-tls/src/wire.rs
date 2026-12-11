//! RFC 8446 TLS 1.3 wire types, encoders, and strict parsers.

use crate::error::{handshake, wire, Result};

pub const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CONTENT_ALERT: u8 = 21;
pub const CONTENT_HANDSHAKE: u8 = 22;
pub const CONTENT_APPLICATION_DATA: u8 = 23;

pub const HS_CLIENT_HELLO: u8 = 1;
pub const HS_SERVER_HELLO: u8 = 2;
pub const HS_NEW_SESSION_TICKET: u8 = 4;
pub const HS_END_OF_EARLY_DATA: u8 = 5;
pub const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const HS_CERTIFICATE: u8 = 11;
pub const HS_CERTIFICATE_REQUEST: u8 = 13;
pub const HS_CERTIFICATE_VERIFY: u8 = 15;
pub const HS_FINISHED: u8 = 20;
pub const HS_KEY_UPDATE: u8 = 24;
pub const HS_MESSAGE_HASH: u8 = 254;

pub const EXT_SERVER_NAME: u16 = 0;
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub const EXT_ALPN: u16 = 16;
pub const EXT_PRE_SHARED_KEY: u16 = 41;
pub const EXT_EARLY_DATA: u16 = 42;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_COOKIE: u16 = 44;
pub const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
pub const EXT_KEY_SHARE: u16 = 51;

pub const TLS12_LEGACY_VERSION: u16 = 0x0303;
pub const TLS13_VERSION: u16 = 0x0304;

/// The `ServerHello.random` value which RFC 8446 uses to signal HelloRetryRequest.
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
    0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Five-byte TLS record header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    pub content_type: u8,
    pub legacy_version: u16,
    pub length: u16,
}

impl RecordHeader {
    pub fn encode(self) -> [u8; 5] {
        [self.content_type, (self.legacy_version >> 8) as u8, self.legacy_version as u8, (self.length >> 8) as u8, self.length as u8]
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 5 {
            return wire("record header must be exactly five bytes");
        }
        Ok(Self {
            content_type: bytes[0],
            legacy_version: u16::from_be_bytes([bytes[1], bytes[2]]),
            length: u16::from_be_bytes([bytes[3], bytes[4]]),
        })
    }
}

/// One exactly-delimited TLS record. `payload` excludes the five-byte header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub header: RecordHeader,
    pub payload: Vec<u8>,
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.payload.len());
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&self.payload);
        out
    }
}

/// A byte cursor with TLS's dense unsigned-vector helpers.
#[derive(Clone)]
pub struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn rest(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.bytes.len() < n {
            return wire("truncated TLS integer or vector");
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u24(&mut self) -> Result<u32> {
        let b = self.take(3)?;
        Ok(((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32)
    }

    pub fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn vec8(&mut self) -> Result<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }

    pub fn vec16(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    pub fn vec24(&mut self) -> Result<&'a [u8]> {
        let n = self.u24()? as usize;
        self.take(n)
    }

    pub fn finish(&self) -> Result<()> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            wire(format!("{} trailing bytes", self.bytes.len()))
        }
    }
}

pub fn put_u24(out: &mut Vec<u8>, n: usize) {
    assert!(n <= 0x00ff_ffff);
    out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
}

pub fn encode_vec8(out: &mut Vec<u8>, body: &[u8]) {
    assert!(body.len() <= 0xff);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
}

pub fn encode_vec16(out: &mut Vec<u8>, body: &[u8]) {
    assert!(body.len() <= 0xffff);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

pub fn encode_vec24(out: &mut Vec<u8>, body: &[u8]) {
    put_u24(out, body.len());
    out.extend_from_slice(body);
}

/// Wrap a handshake body in its four-byte handshake header.
pub fn handshake_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    put_u24(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

/// Parse exactly one complete handshake message.
pub fn parse_handshake_message(message: &[u8], expected_type: u8) -> Result<&[u8]> {
    if message.len() < 4 {
        return handshake("handshake message shorter than its header");
    }
    if message[0] != expected_type {
        return handshake(format!("expected handshake type {expected_type}, got {}", message[0]));
    }
    let n = ((message[1] as usize) << 16) | ((message[2] as usize) << 8) | message[3] as usize;
    if n + 4 != message.len() {
        return handshake("handshake message length does not match its header");
    }
    Ok(&message[4..])
}

/// Incrementally reassembles the TLS handshake byte stream. Handshake messages may be fragmented
/// arbitrarily across records, and several may share one record.
#[derive(Default)]
pub struct HandshakeReassembler {
    buf: Vec<u8>,
}

impl HandshakeReassembler {
    pub fn push(&mut self, fragment: &[u8]) {
        self.buf.extend_from_slice(fragment);
    }

    pub fn pop(&mut self) -> Option<Vec<u8>> {
        if self.buf.len() < 4 {
            return None;
        }
        let n = ((self.buf[1] as usize) << 16) | ((self.buf[2] as usize) << 8) | self.buf[3] as usize;
        if self.buf.len() < 4 + n {
            return None;
        }
        Some(self.buf.drain(..4 + n).collect())
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buf.len()
    }
}

/// A parsed TLS 1.3 ServerHello. HelloRetryRequest is deliberately not represented: this crate
/// sends exactly one group and one key share and rejects HRR as a downgrade/renegotiation attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub random: [u8; 32],
    pub session_id_echo: Vec<u8>,
    pub cipher_suite: u16,
    pub selected_group: u16,
    pub key_exchange: Vec<u8>,
    pub alpn_protocol: Option<Vec<u8>>,
    /// The `pre_shared_key` extension's `selected_identity`: present only when the server resumes
    /// (RFC 8446 section 4.2.11). Callers that offered no PSK refuse it.
    pub pre_shared_key: Option<u16>,
}

pub fn parse_server_hello_body(body: &[u8]) -> Result<ServerHello> {
    let mut c = Cursor::new(body);
    let legacy_version = c.u16()?;
    if legacy_version != TLS12_LEGACY_VERSION {
        return handshake(format!("ServerHello legacy_version is {legacy_version:#x}, not 0x0303"));
    }
    let random: [u8; 32] = c.take(32)?.try_into().unwrap();
    if random == HELLO_RETRY_REQUEST_RANDOM {
        return handshake("server sent HelloRetryRequest; this client offers one exact PQ group/key_share and refuses downgrade-driven retry");
    }
    let session_id_echo = c.vec8()?.to_vec();
    let cipher_suite = c.u16()?;
    let compression = c.u8()?;
    if compression != 0 {
        return handshake("ServerHello selects a compression method");
    }
    let extensions = c.vec16()?;
    c.finish()?;

    let mut saw_supported_version = false;
    let mut selected_group = None;
    let mut key_exchange = None;
    let mut alpn_protocol = None;
    let mut pre_shared_key = None;
    // RFC 8446 section 4.2: no extension type appears twice (as for the ClientHello and
    // EncryptedExtensions above).
    let mut seen: Vec<u16> = Vec::new();
    let mut ec = Cursor::new(extensions);
    while !ec.is_empty() {
        let ty = ec.u16()?;
        let data = ec.vec16()?;
        if seen.contains(&ty) {
            return handshake(format!("ServerHello repeats extension {ty}"));
        }
        seen.push(ty);
        match ty {
            EXT_SUPPORTED_VERSIONS => {
                if data != TLS13_VERSION.to_be_bytes() {
                    return handshake("ServerHello supported_versions is not exactly TLS 1.3");
                }
                saw_supported_version = true;
            }
            EXT_KEY_SHARE => {
                let mut kc = Cursor::new(data);
                let group = kc.u16()?;
                let share = kc.vec16()?;
                kc.finish()?;
                selected_group = Some(group);
                key_exchange = Some(share.to_vec());
            }
            EXT_ALPN => {
                let mut ac = Cursor::new(data);
                let list = ac.vec16()?;
                ac.finish()?;
                let mut lc = Cursor::new(list);
                let proto = lc.vec8()?;
                if !lc.is_empty() {
                    return handshake("ServerHello ALPN extension contains more than one protocol");
                }
                alpn_protocol = Some(proto.to_vec());
            }
            EXT_PRE_SHARED_KEY => {
                let mut pc = Cursor::new(data);
                let selected = pc.u16()?;
                pc.finish()?;
                pre_shared_key = Some(selected);
            }
            _ => {
                return handshake(format!("unexpected ServerHello extension {ty}"));
            }
        }
    }
    if !saw_supported_version {
        return handshake("ServerHello does not select TLS 1.3");
    }
    let selected_group = selected_group.ok_or_else(|| crate::error::Error::Handshake("ServerHello carries no key_share".into()))?;
    let key_exchange = key_exchange.ok_or_else(|| crate::error::Error::Handshake("ServerHello carries no key_exchange bytes".into()))?;
    Ok(ServerHello { random, session_id_echo, cipher_suite, selected_group, key_exchange, alpn_protocol, pre_shared_key })
}

/// A parsed `NewSessionTicket` (RFC 8446 section 4.6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSessionTicket {
    /// Seconds the ticket may be used for (at most seven days).
    pub lifetime: u32,
    /// Added (mod 2^32) to the ticket age in milliseconds to obfuscate it on the wire.
    pub age_add: u32,
    pub nonce: Vec<u8>,
    /// The PSK identity to offer.
    pub ticket: Vec<u8>,
    /// `early_data`'s `max_early_data_size`, if the server allows 0-RTT with this ticket.
    pub max_early_data: Option<u32>,
}

/// Parse a `NewSessionTicket` body strictly: a non-empty ticket, a lifetime of at most seven days,
/// no repeated extension.
pub fn parse_new_session_ticket_body(body: &[u8]) -> Result<NewSessionTicket> {
    let mut c = Cursor::new(body);
    let lifetime = c.u32()?;
    let age_add = c.u32()?;
    let nonce = c.vec8()?.to_vec();
    let ticket = c.vec16()?.to_vec();
    let exts = c.vec16()?;
    c.finish()?;
    if ticket.is_empty() {
        return handshake("NewSessionTicket carries an empty ticket");
    }
    if lifetime > 604_800 {
        return handshake("NewSessionTicket lifetime exceeds seven days");
    }
    let mut max_early_data = None;
    let mut seen: Vec<u16> = Vec::new();
    let mut ec = Cursor::new(exts);
    while !ec.is_empty() {
        let ty = ec.u16()?;
        let data = ec.vec16()?;
        if seen.contains(&ty) {
            return handshake(format!("NewSessionTicket repeats extension {ty}"));
        }
        seen.push(ty);
        if ty == EXT_EARLY_DATA {
            let mut d = Cursor::new(data);
            max_early_data = Some(d.u32()?);
            d.finish()?;
        }
    }
    Ok(NewSessionTicket { lifetime, age_add, nonce, ticket, max_early_data })
}

/// Parse a TLS 1.3 Certificate body into `(request_context, DER certificates)`.
pub fn parse_certificate_body(body: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut c = Cursor::new(body);
    let context = c.vec8()?.to_vec();
    let list = c.vec24()?;
    c.finish()?;
    let mut certs = Vec::new();
    let mut lc = Cursor::new(list);
    while !lc.is_empty() {
        let cert = lc.vec24()?;
        let extensions = lc.vec16()?;
        if !extensions.is_empty() {
            return certificate_extensions_unsupported();
        }
        certs.push(cert.to_vec());
    }
    if certs.is_empty() {
        return handshake("server Certificate message contains no certificates");
    }
    Ok((context, certs))
}

fn certificate_extensions_unsupported<T>() -> Result<T> {
    handshake("server Certificate entry carries per-certificate extensions, which this strict verifier does not accept")
}

/// Parse a CertificateVerify body.
pub fn parse_certificate_verify_body(body: &[u8]) -> Result<(u16, Vec<u8>)> {
    let mut c = Cursor::new(body);
    let scheme = c.u16()?;
    let sig = c.vec16()?;
    c.finish()?;
    Ok((scheme, sig.to_vec()))
}

/// Parse EncryptedExtensions, returning every `(type, body)` pair. Unknown extensions are kept;
/// semantics which affect security are checked by the caller.
pub fn parse_extension_list(body: &[u8]) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut c = Cursor::new(body);
    let exts = c.vec16()?;
    c.finish()?;
    let mut out = Vec::new();
    let mut ec = Cursor::new(exts);
    while !ec.is_empty() {
        let ty = ec.u16()?;
        let data = ec.vec16()?;
        if out.iter().any(|(seen, _)| *seen == ty) {
            return handshake(format!("duplicate extension {ty}"));
        }
        out.push((ty, data.to_vec()));
    }
    Ok(out)
}

/// Extract the ALPN protocol from an EncryptedExtensions extension list, if present.
pub fn alpn_from_encrypted_extensions(exts: &[(u16, Vec<u8>)]) -> Result<Option<Vec<u8>>> {
    let Some((_, data)) = exts.iter().find(|(ty, _)| *ty == EXT_ALPN) else {
        return Ok(None);
    };
    let mut c = Cursor::new(data);
    let list = c.vec16()?;
    c.finish()?;
    let mut lc = Cursor::new(list);
    let proto = lc.vec8()?;
    lc.finish()?;
    Ok(Some(proto.to_vec()))
}

/// The plaintext of a TLS 1.3 `TLSInnerPlaintext`, after removing the trailing content type and
/// zero padding. RFC 8446 §5.2 requires every padding byte after the content byte to be zero.
pub fn split_inner_plaintext(record: &[u8]) -> Result<(&[u8], u8)> {
    let mut i = record.len();
    while i > 0 && record[i - 1] == 0 {
        i -= 1;
    }
    if i == 0 {
        return wire("TLSInnerPlaintext has no inner content type");
    }
    let content_type = record[i - 1];
    Ok((&record[..i - 1], content_type))
}

/// Build a `TLSInnerPlaintext` (`content || type || zeros`).
pub fn build_inner_plaintext(content: &[u8], content_type: u8, padding: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 1 + padding);
    out.extend_from_slice(content);
    out.push(content_type);
    out.resize(out.len() + padding, 0);
    out
}

/// A parsed TLS 1.3 `ClientHello`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub random: [u8; 32],
    pub legacy_session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    /// Extensions in wire order; every type occurs at most once.
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl ClientHello {
    /// The body of extension `ty`, if present.
    #[must_use]
    pub fn extension(&self, ty: u16) -> Option<&[u8]> {
        self.extensions.iter().find(|(t, _)| *t == ty).map(|(_, b)| b.as_slice())
    }

    /// The `(group, key_exchange)` entries of the `key_share` extension.
    pub fn key_shares(&self) -> Result<Vec<(u16, Vec<u8>)>> {
        let Some(body) = self.extension(EXT_KEY_SHARE) else {
            return Ok(Vec::new());
        };
        let mut c = Cursor::new(body);
        let list = c.vec16()?;
        c.finish()?;
        let mut lc = Cursor::new(list);
        let mut out = Vec::new();
        while !lc.is_empty() {
            let group = lc.u16()?;
            let share = lc.vec16()?;
            out.push((group, share.to_vec()));
        }
        Ok(out)
    }

    /// The `supported_groups` list.
    pub fn supported_groups(&self) -> Result<Vec<u16>> {
        let Some(body) = self.extension(EXT_SUPPORTED_GROUPS) else {
            return Ok(Vec::new());
        };
        let mut c = Cursor::new(body);
        let list = c.vec16()?;
        c.finish()?;
        if list.len() % 2 != 0 {
            return handshake("supported_groups list has odd length");
        }
        Ok(list.chunks(2).map(|g| u16::from_be_bytes([g[0], g[1]])).collect())
    }
}

/// Parse a `ClientHello` body strictly: TLS 1.2 legacy version, null compression only, and no
/// repeated extension type.
pub fn parse_client_hello_body(body: &[u8]) -> Result<ClientHello> {
    let mut c = Cursor::new(body);
    if c.u16()? != TLS12_LEGACY_VERSION {
        return handshake("ClientHello legacy_version is not 0x0303");
    }
    let random: [u8; 32] = c.take(32)?.try_into().unwrap();
    let legacy_session_id = c.vec8()?.to_vec();
    if legacy_session_id.len() > 32 {
        return handshake("ClientHello legacy_session_id longer than 32 bytes");
    }
    let suites = c.vec16()?;
    if suites.is_empty() || suites.len() % 2 != 0 {
        return handshake("ClientHello cipher_suites list is empty or odd");
    }
    let cipher_suites = suites.chunks(2).map(|s| u16::from_be_bytes([s[0], s[1]])).collect();
    if c.vec8()? != [0] {
        return handshake("ClientHello offers a compression method other than null");
    }
    let ext_bytes = c.vec16()?;
    c.finish()?;
    let mut extensions: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut ec = Cursor::new(ext_bytes);
    while !ec.is_empty() {
        let ty = ec.u16()?;
        let data = ec.vec16()?.to_vec();
        if extensions.iter().any(|(t, _)| *t == ty) {
            return handshake(format!("ClientHello repeats extension {ty}"));
        }
        extensions.push((ty, data));
    }
    Ok(ClientHello { random, legacy_session_id, cipher_suites, extensions })
}

#[cfg(test)]
mod server_hello_tests {
    use super::*;

    /// A ServerHello body with these extensions (type, data).
    fn sh(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut v = TLS12_LEGACY_VERSION.to_be_bytes().to_vec();
        v.extend_from_slice(&[7; 32]);
        v.push(0);
        v.extend_from_slice(&0x1303u16.to_be_bytes());
        v.push(0);
        let mut e = Vec::new();
        for (ty, data) in exts {
            e.extend_from_slice(&ty.to_be_bytes());
            e.extend_from_slice(&(data.len() as u16).to_be_bytes());
            e.extend_from_slice(data);
        }
        v.extend_from_slice(&(e.len() as u16).to_be_bytes());
        v.extend(e);
        v
    }

    /// Audit N2: every extension appears at most once (RFC 8446 section 4.2), not only
    /// `pre_shared_key`: a repeated `supported_versions`, `key_share` or ALPN is refused rather
    /// than its last value taken.
    #[test]
    fn a_server_hello_repeating_any_extension_is_refused() {
        let versions = (EXT_SUPPORTED_VERSIONS, TLS13_VERSION.to_be_bytes().to_vec());
        let share = (EXT_KEY_SHARE, [&0x0202u16.to_be_bytes()[..], &3u16.to_be_bytes(), &[1, 2, 3]].concat());
        let alpn = (EXT_ALPN, [&3u16.to_be_bytes()[..], &[2], b"h2"].concat());
        let psk = (EXT_PRE_SHARED_KEY, 0u16.to_be_bytes().to_vec());
        let all = [versions.clone(), share.clone(), alpn.clone(), psk.clone()];
        let ok = parse_server_hello_body(&sh(&all)).unwrap();
        assert_eq!((ok.selected_group, ok.alpn_protocol.as_deref(), ok.pre_shared_key), (0x0202, Some(&b"h2"[..]), Some(0)));
        for twice in &all {
            let mut exts = all.to_vec();
            exts.push(twice.clone());
            assert!(parse_server_hello_body(&sh(&exts)).is_err(), "extension {} twice", twice.0);
        }
    }
}
