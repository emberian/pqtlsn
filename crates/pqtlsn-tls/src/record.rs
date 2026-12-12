//! TLS 1.3 records on a stream, and record protection (RFC 8446 section 5) with the
//! `pqtlsn-crypto` AEADs and key schedule.

use std::io::{Read, Write};

use pqtlsn_crypto::aead;
use pqtlsn_crypto::tls13::{self, CipherSuite};
use zeroize::Zeroize;

use crate::error::{wire, Error, Result};
use crate::wire::{build_inner_plaintext, split_inner_plaintext, Record, RecordHeader, CONTENT_APPLICATION_DATA, TLS12_LEGACY_VERSION};

/// RFC 8446 section 5.2: a protected record's payload is at most `2^14 + 256` bytes.
pub const MAX_CIPHERTEXT: usize = 16_384 + 256;

/// Read one record. A payload longer than [`MAX_CIPHERTEXT`] is refused.
pub fn read_record(stream: &mut impl Read) -> Result<Record> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header)?;
    let header = RecordHeader::decode(&header)?;
    if usize::from(header.length) > MAX_CIPHERTEXT {
        return wire(format!("record payload of {} bytes exceeds RFC 8446's bound", header.length));
    }
    let mut payload = vec![0u8; usize::from(header.length)];
    stream.read_exact(&mut payload)?;
    Ok(Record { header, payload })
}

/// Write one unprotected record (`ClientHello`, compatibility `change_cipher_spec`).
pub fn write_plain_record(stream: &mut impl Write, content_type: u8, payload: &[u8]) -> Result<()> {
    let length = u16::try_from(payload.len()).map_err(|_| Error::Wire("outgoing record is too large".into()))?;
    let record = Record { header: RecordHeader { content_type, legacy_version: TLS12_LEGACY_VERSION, length }, payload: payload.to_vec() };
    stream.write_all(&record.encode())?;
    stream.flush()?;
    Ok(())
}

/// One complete record from its wire bytes.
pub fn parse_record(raw: &[u8]) -> Result<Record> {
    if raw.len() < 5 {
        return wire("record shorter than its header");
    }
    let header = RecordHeader::decode(&raw[..5])?;
    if usize::from(header.length) != raw.len() - 5 {
        return wire("record length field does not match its bytes");
    }
    Ok(Record { header, payload: raw[5..].to_vec() })
}

/// The write key and IV of one traffic secret, for one direction and epoch: the AEAD key made
/// ready once ([`aead::Key`]: AES-GCM's expanded key and `H`) for every record under it, wiped on
/// drop.
pub struct RecordKeys {
    key: aead::Key,
    iv: [u8; 12],
}

impl RecordKeys {
    /// `key` and `iv` of `traffic_secret` (RFC 8446 section 7.3).
    #[must_use]
    pub fn new(suite: CipherSuite, traffic_secret: &[u8]) -> Self {
        let (mut key, iv) = tls13::record_keys(suite, traffic_secret);
        let ready = aead::Key::new(suite.aead(), &key);
        key.zeroize();
        Self { key: ready, iv }
    }

    /// Protect `content` of `inner_type` as record number `seq`.
    pub fn seal(&self, seq: u64, inner_type: u8, content: &[u8]) -> Result<Record> {
        let mut inner = build_inner_plaintext(content, inner_type, 0);
        let length = u16::try_from(inner.len() + aead::TAG_LEN).ok().filter(|l| usize::from(*l) <= MAX_CIPHERTEXT);
        let Some(length) = length else {
            inner.zeroize();
            return wire("outgoing protected record is too large");
        };
        let header = RecordHeader { content_type: CONTENT_APPLICATION_DATA, legacy_version: TLS12_LEGACY_VERSION, length };
        let payload = self.key.seal(&tls13::record_nonce(&self.iv, seq), &header.encode(), &inner);
        inner.zeroize();
        Ok(Record { header, payload })
    }

    /// Open record number `seq`: its content and inner content type.
    pub fn open(&self, seq: u64, record: &Record) -> Result<(Vec<u8>, u8)> {
        let inner = self.open_inner(seq, record)?;
        split_inner_plaintext(&inner).map(|(c, t)| (c.to_vec(), t))
    }

    /// Open record number `seq` to its whole authenticated `TLSInnerPlaintext` (content, type,
    /// padding), for a reader that judges the record by those bytes as they are
    /// (`pqtlsn_wire::check::step`: a padded record's last byte is zero).
    pub fn open_inner(&self, seq: u64, record: &Record) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        if record.header.content_type != CONTENT_APPLICATION_DATA {
            return wire("expected a protected (application_data) record");
        }
        // TLS 1.3 fixes a protected record's legacy_version (RFC 8446 section 5.2), as `seal`
        // writes it.
        if record.header.legacy_version != TLS12_LEGACY_VERSION {
            return wire("a protected record's legacy_version is not 0x0303");
        }
        if record.payload.len() < aead::TAG_LEN {
            return wire("protected record shorter than its tag");
        }
        self.key
            .open(&tls13::record_nonce(&self.iv, seq), &record.header.encode(), &record.payload)
            .map(zeroize::Zeroizing::new)
            .ok_or_else(|| Error::Crypto("record authentication failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::CONTENT_HANDSHAKE;

    /// Sealing is the `pqtlsn-crypto` AEAD (whose known-answer tests are RFC 8439 and the GCM
    /// vectors) over `TLSInnerPlaintext`, with the record header as additional data and the nonce
    /// of RFC 8446 section 5.3; opening refuses another sequence number, a flipped bit and another
    /// header.
    #[test]
    fn records_round_trip_and_refuse_tampering_for_every_suite() {
        for suite in [CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes128GcmSha256, CipherSuite::Aes256GcmSha384] {
            let secret = vec![0x42u8; suite.hash().out_len()];
            let k = RecordKeys::new(suite, &secret);
            for seq in [0u64, 1, 1 << 40] {
                let r = k.seal(seq, CONTENT_HANDSHAKE, b"hello").unwrap();
                assert_eq!(r.header.length as usize, 5 + 1 + 16);
                assert_eq!(k.open(seq, &r).unwrap(), (b"hello".to_vec(), CONTENT_HANDSHAKE));
                // Another sequence number, a flipped bit, another header: refused.
                assert!(k.open(seq + 1, &r).is_err());
                let mut bad = r.clone();
                bad.payload[0] ^= 1;
                assert!(k.open(seq, &bad).is_err());
                let mut bad = r.clone();
                bad.header.legacy_version = 0x0301;
                assert!(k.open(seq, &bad).is_err());
                // Audit N2: a record that authenticates under a 0x0301 header (sealed with that
                // header as its additional data) is still not a TLS 1.3 protected record.
                let (key, iv) = tls13::record_keys(suite, &secret);
                let forged = Record {
                    payload: aead::seal(suite.aead(), &key, &tls13::record_nonce(&iv, seq), &bad.header.encode(), b"hello\x16"),
                    header: bad.header,
                };
                assert!(matches!(k.open(seq, &forged), Err(Error::Wire(_))), "{:?}", k.open(seq, &forged));
                // The same bytes as sealing directly with the crypto module.
                let (key, iv) = tls13::record_keys(suite, &secret);
                let direct = aead::seal(suite.aead(), &key, &tls13::record_nonce(&iv, seq), &r.header.encode(), b"hello\x16");
                assert_eq!(direct, r.payload);
                assert_eq!(parse_record(&r.encode()).unwrap(), r);
            }
        }
    }
}
