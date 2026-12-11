//! A client `KeyUpdate` as the boundary between the private and the public part of a request.
//!
//! Encrypting a request inside the computation costs one ChaCha20 block, 10,416 AND gates, per
//! 64 bytes (`session::request_stage`), about 5 kB of garbled tables per plaintext byte. A prompt
//! of kilobytes is megabytes of tables. Only the credential needs the computation: everything
//! after it is public to every seat anyway (the seats check the whole request template). So:
//!
//! ```text
//! seq     key        record                                   who encrypts
//! 0..h    CATS_0     request[0..B]: request line, credential  the computation (as before)
//! h       CATS_0     KeyUpdate(update_not_requested)          the computation, all public
//!         CATS_1 = HKDF-Expand-Label(CATS_0, "traffic upd", "", Hl): derived in the computation,
//!                  opened to the seats only
//! 0..     CATS_1     request[B..]: the rest, in 2^14-byte records  every seat, in the clear
//! ```
//!
//! RFC 8446 section 4.6.3: a client may send `KeyUpdate` at any time after its `Finished`; the
//! sender's next records use `application_traffic_secret_(N+1)`, numbered from 0 (section 5.3).
//! HTTP/1.1 sees one byte stream: the key change is invisible to it. Measured on 2026-12-08 with
//! OpenSSL 4.1 `s_client` (ChaCha20-Poly1305, `X25519MLKEM768`): `api.anthropic.com`,
//! `api.openai.com` and `generativelanguage.googleapis.com` each decrypted a header block split by
//! a client `KeyUpdate` and answered (401 to a dummy key) only after reading the bytes under the
//! new key; each also answered `update_requested` with its own `KeyUpdate` before the response.
//!
//! # Split point
//!
//! [`split_point`]: zero if nothing is private; otherwise the end of the header line (its CR LF
//! included) that holds the last private byte, or, if that byte is in the body, the end of the
//! last private range. A prover that puts its credential header first pays for the request line
//! and that one line. Seats compute the split from the template themselves.
//!
//! # What opening `CATS_1` reveals
//!
//! * Nothing about `CATS_0`, hence nothing about the records before the split: `CATS_1` is
//!   `HMAC-Hash(CATS_0, info)` for a public `info`, and `CATS_0` is pseudorandom given the
//!   transcript. Assumption: HMAC is a PRF (Bellare, "New proofs for NMAC and HMAC", Crypto 2006),
//!   and the TLS 1.3 key-schedule security its analyses establish (Dowling, Fischlin, Günther,
//!   Stebila, J. Cryptology 2021).
//! * Nothing about `server_application_traffic_secret_0`, the master secret, or the resumption and
//!   exporter secrets: those are Derive-Secret outputs of the master secret under other labels
//!   (RFC 8446 section 7.1); `CATS_1` is a function of `CATS_0` alone. Same assumption.
//!
//! # Who can put bytes on the wire after the split (the integrity argument)
//!
//! A record under `CATS_1` needs the key derived from it: forging one is breaking the AEAD's
//! integrity (ChaCha20-Poly1305: INT-CTXT, Procter, ePrint 2014/613; the Poly1305 bound of
//! RFC 8439). Until the response is committed only the seats hold `CATS_1`, so the prover can, at
//! the server, only drop a suffix of the seats' records (the record numbers in the nonces fix the
//! order): the server then waits for the rest of a body whose length the public `Content-Length`
//! fixes. That is a denial of service, which a prover can always cause. Records before the split
//! and the `KeyUpdate` itself are made by the computation, so the prover cannot move the switch
//! either. A seat signs a request commitment over records it made or computed itself.
//!
//! Whoever holds `CATS_1` can write the tail, and the tail goes out under the prover's
//! credential (in the records before the split). Seat 1 hands the prover the tail records and
//! every party compares a digest of the records it holds ([`tail_digest`]); a seat that sealed the
//! agreed tail itself refuses another. With one notary there is no such seat: the notary's digest
//! is compared only with the prover's digest of what the notary handed over, so the notary could
//! send the server a body of its choice, and the prover would see it only when `CATS_1` is handed
//! over, after the server answered. So the two-party mode refuses this split
//! ([`crate::session::split_allowed`]); `tests/proved_tail.rs`,
//! `the_split_as_built_lets_the_notary_choose_the_body`, runs the attack.
//!
//! In the quorum every seat holds `CATS_1`, so one corrupt seat could seal another tail. With the
//! prover holding the connection, a prover colluding with that seat sends it; with seats relaying
//! the connection, they form a chain (a TCP connection has one far end), and the seat at the
//! server's end sends it by itself while every seat upstream signs the agreed tail it saw go by
//! (`tests/realistic.rs`, `the_wire_seat_of_a_quorum_can_replace_the_tail`). Either way the
//! request after the split rests on **one** seat. So a quorum runs the split only if its
//! configuration names the seat holding the server connection
//! ([`crate::session::Config::wire_seat`], [`crate::session::split_allowed`]), and every seat
//! signs that name ([`crate::relay::RequestBinding::Seat`]): a verifier that will not trust one
//! seat for the request refuses the receipt. The credential stays private and the response
//! guarantees are unchanged.
//!
//! # Two parties: the proved tail, and the prover-held tail
//!
//! [`RequestSplit::KeyUpdate`] stays refused with one notary. Two policies take its place, each
//! opt-in per request and named in the signed statement's split byte, so a counterparty or
//! consumer sees which one ran:
//!
//! * [`RequestSplit::ProvedTail`]: the notary seals the tail, and before the prover sends it, proves
//!   that every record's keystream is the one `CATS_1` gives ([`crate::tailproof`]); the prover
//!   compares the opened keystream with `ct xor template[split..]` and sends nothing otherwise. The
//!   tail is then bound by (K) against the prover, as the head is. **It weakens one thing**: a
//!   notary that is also on the network path between the prover and the server can drop the proved
//!   records and send another tail, every header after the line holding the last private byte
//!   and the body, at any length (only the head is the computation's; nothing binds the tail's
//!   length on the wire), once, under the prover's credential, and the prover does not learn of
//!   it. A proved tail with nothing private (an empty head) is refused: the request line would be
//!   in the tail too ([`RequestSplit::split`]). With one joint record a seat on the path can only deny service.
//! * [`RequestSplit::ProverTail`]: for a request ending in one private body of class `Any`, the
//!   key-update stage gives `CATS_1` to the prover alone, which seals the body. No seat can write a
//!   request byte. The seats attest the head exactly and of the body only its length, which is what
//!   they attest of an `Any` hole encrypted jointly; the records after the `KeyUpdate` are the
//!   prover's report (the request commitment covers them as such), and a prover can send more after
//!   them, which a server honouring the head's `Connection: close` does not process.
//!
//! Under either, the prover can withhold a suffix of the records, as with any request in several
//! records (the server then answers an incomplete request, if at all).
//!
//! # What the seats and a relying party learn
//!
//! The seats see what they saw before: the template (public bytes, holes, classes). They now also
//! hold `CATS_1`, which opens nothing they have not seen, and lets them write the tail (above). The seats hand `CATS_1` to the prover
//! once the response is committed (then it can no longer change what the server answered); a
//! relying party given it can open the records after the split and compare them with the template.
//! [`client_update_commitment`] binds it, so no key-commitment property of the AEAD is needed for
//! that comparison.
//!
//! # The response side
//!
//! The server decides when its own keys change. With `ask_server` the `KeyUpdate` says
//! `update_requested`, and the server switches to `SATS_1` before its next application data; the
//! verifier derives every later generation from the released `SATS_0`
//! ([`crate::notarize::decrypt_response`]). That gives no privacy boundary inside a response:
//! `SATS_(N+1)` is a function of `SATS_N`, so the secret that opens the first response record opens
//! all later ones.

use crate::circuit::Builder;
use crate::garble::{Handle, Output, Stage};
use crate::session::Config;
use pqtlsn_crypto::kdf::HashAlg;
use pqtlsn_crypto::keccak::{sha3_256_parts, sha3_512_parts};
use pqtlsn_crypto::tls13::CipherSuite;
use pqtlsn_tls::record::RecordKeys;
use pqtlsn_tls::request::ByteClass;
use pqtlsn_tls::wire::CONTENT_APPLICATION_DATA;
use std::ops::Range;

/// Where a request's plaintext is encrypted.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum RequestSplit {
    /// Every byte inside the computation under `CATS_0`.
    #[default]
    Joint,
    /// The part through the last private byte inside the computation, then a `KeyUpdate`, then
    /// the rest by the seats under `CATS_1` (module documentation). `ask_server` sets
    /// `update_requested`, so the server's response comes under `SATS_1`.
    KeyUpdate { ask_server: bool },
    /// The proved tail, two parties under the asymmetric engine: as [`RequestSplit::KeyUpdate`],
    /// and before the prover sends the tail the notary proves to it that the keystream of every
    /// tail record is the one `CATS_1` gives ([`crate::tailproof`]), so the prover sends only the
    /// tail it asked for. Weakening against the joint request: a notary that is also on the
    /// network path between the prover and the server can replace the tail (at any length; the
    /// head, which must hold a private byte, fixed) once, under the prover's credential, and the
    /// prover does not learn of it.
    ProvedTail { ask_server: bool },
    /// The prover-held tail: the request must end in one private range of class `Any` (a body
    /// nobody attests); the head through the start of that range is made by the computation, then
    /// the `KeyUpdate`, then the prover alone, holding `CATS_1`, seals the body. The seats attest
    /// the head exactly and of the tail only its length (the head's `Content-Length`): what they
    /// attest of a joint `Any` hole, for the split's fixed cost. A seat never holds `CATS_1`.
    ProverTail { ask_server: bool },
}

impl RequestSplit {
    /// The byte that names the split in configurations, stage identifiers and the signed
    /// statement (`pqtlsn_sol_wire::statement`, offset 150).
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Joint => 0,
            Self::KeyUpdate { ask_server: false } => 1,
            Self::KeyUpdate { ask_server: true } => 2,
            Self::ProvedTail { ask_server: false } => 3,
            Self::ProvedTail { ask_server: true } => 4,
            Self::ProverTail { ask_server: false } => 5,
            Self::ProverTail { ask_server: true } => 6,
        }
    }

    #[must_use]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Joint),
            1 => Some(Self::KeyUpdate { ask_server: false }),
            2 => Some(Self::KeyUpdate { ask_server: true }),
            3 => Some(Self::ProvedTail { ask_server: false }),
            4 => Some(Self::ProvedTail { ask_server: true }),
            5 => Some(Self::ProverTail { ask_server: false }),
            6 => Some(Self::ProverTail { ask_server: true }),
            _ => None,
        }
    }

    /// `update_requested` of the split's `KeyUpdate`; `None` for the joint request.
    #[must_use]
    pub const fn ask_server(self) -> Option<bool> {
        match self {
            Self::Joint => None,
            Self::KeyUpdate { ask_server } | Self::ProvedTail { ask_server } | Self::ProverTail { ask_server } => Some(ask_server),
        }
    }

    /// Where the computation's part of the request ends: the whole request when joint;
    /// [`split_point`] when the seats seal the tail; [`prover_tail_point`] when the prover does.
    /// A proved tail needs a private byte before it: with an empty head the notary would seal the
    /// whole request, request line included, and a notary on the server path could send any
    /// request of any length under the prover's connection (system read F2).
    pub fn split(self, template: &[u8], private: &[Range<usize>], classes: &[ByteClass]) -> crate::Result<usize> {
        match self {
            Self::Joint => Ok(template.len()),
            Self::KeyUpdate { .. } => Ok(split_point(template, private)),
            Self::ProvedTail { .. } => match split_point(template, private) {
                0 => Err(crate::MpcError::Refused(
                    "a proved tail needs a private byte in the computation's part: with none the notary would seal the whole request",
                )),
                b => Ok(b),
            },
            Self::ProverTail { .. } => prover_tail_point(template, private, classes)
                .ok_or(crate::MpcError::Refused("a prover-held tail is one private body range of class Any that ends the request")),
        }
    }

    /// Who receives `CATS_1` from the key-update stage: every seat, or the prover alone.
    #[must_use]
    pub const fn prover_holds_tail_key(self) -> bool {
        matches!(self, Self::ProverTail { .. })
    }
}

/// The largest content of one record (RFC 8446 section 5.1: `TLSInnerPlaintext` content is at most
/// `2^14` bytes).
pub const MAX_RECORD_CONTENT: usize = 1 << 14;

/// The `KeyUpdate` handshake message (RFC 8446 section 4.6.3): type 24, length 1,
/// `request_update`.
#[must_use]
pub const fn key_update_message(ask_server: bool) -> [u8; 5] {
    [24, 0, 0, 1, ask_server as u8]
}

/// The TLS inner plaintext of the `KeyUpdate` record: the message, then content type `handshake`.
#[must_use]
pub fn key_update_inner(ask_server: bool) -> Vec<u8> {
    let mut v = key_update_message(ask_server).to_vec();
    v.push(pqtlsn_tls::wire::CONTENT_HANDSHAKE);
    v
}

/// Where the computation's part of `template` ends (module documentation). `private` are the
/// template's holes; `template` must already have passed `pqtlsn_tls::request::check_request`.
#[must_use]
pub fn split_point(template: &[u8], private: &[Range<usize>]) -> usize {
    let Some(last) = private.iter().map(|r| r.end).max() else { return 0 };
    let head_end = template.windows(4).position(|w| w == b"\r\n\r\n").map_or(template.len(), |i| i + 4);
    if last > head_end {
        return last;
    }
    // The CR LF that ends the line holding byte `last - 1`; every line break in the head is
    // public (the grammar), so the first one at or after `last` is it.
    template[last..].windows(2).position(|w| w == b"\r\n").map_or(template.len(), |i| last + i + 2)
}

/// The start of the request's last private range, if it ends the request, lies in the body and
/// every byte of it is of class `Any` (so the head, and its `Content-Length`, are all before it).
/// `None` otherwise: a prover-held tail leaves exactly a private body unattested.
#[must_use]
pub fn prover_tail_point(template: &[u8], private: &[Range<usize>], classes: &[ByteClass]) -> Option<usize> {
    let last = private.iter().max_by_key(|r| r.end)?;
    let head_end = template.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    (last.end == template.len() && last.start >= head_end && last.start < last.end && classes.get(last.clone())?.iter().all(|c| *c == ByteClass::Any))
        .then_some(last.start)
}

/// `CATS_(N+1) = HKDF-Expand-Label(CATS_N, "traffic upd", "", Hl)` (RFC 8446 section 7.2).
#[must_use]
pub fn next_traffic_secret(alg: HashAlg, secret: &[u8]) -> Vec<u8> {
    pqtlsn_crypto::kdf::hkdf_expand_label(alg, secret, "traffic upd", b"", alg.out_len())
}

/// Domain of [`client_update_commitment`].
pub const CLIENT_UPDATE_DOMAIN: &[u8] = b"pqtlsn/cats1";

/// `SHA3-512("pqtlsn/cats1" || CATS_1)[0..32]`: binds the generation-one client secret, as
/// [`crate::quorum::sats_commitment`] binds `SATS_0`. All zero means no key update.
#[must_use]
pub fn client_update_commitment(cats1: &[u8]) -> [u8; 32] {
    sha3_512_parts(&[CLIENT_UPDATE_DOMAIN, cats1])[..32].try_into().expect("32 bytes")
}

/// The records of `tail` under `secret` (generation one), numbered from 0, each at most
/// [`MAX_RECORD_CONTENT`] bytes of content. Deterministic: every seat computes the same bytes.
pub fn seal_tail(suite: CipherSuite, secret: &[u8], tail: &[u8]) -> crate::Result<Vec<Vec<u8>>> {
    let keys = RecordKeys::new(suite, secret);
    tail.chunks(MAX_RECORD_CONTENT)
        .enumerate()
        .map(|(seq, chunk)| {
            keys.seal(seq as u64, CONTENT_APPLICATION_DATA, chunk).map(|r| r.encode()).map_err(|_| crate::MpcError::Protocol("a tail record"))
        })
        .collect()
}

/// Open `records` as generation-one records numbered from 0 and concatenate their application
/// data; `None` if any fails or is not application data.
#[must_use]
pub fn open_tail(suite: CipherSuite, secret: &[u8], records: &[Vec<u8>]) -> Option<Vec<u8>> {
    let keys = RecordKeys::new(suite, secret);
    let mut out = Vec::new();
    for (seq, raw) in records.iter().enumerate() {
        let r = pqtlsn_tls::record::parse_record(raw).ok()?;
        let (content, ty) = keys.open(seq as u64, &r).ok()?;
        if ty != CONTENT_APPLICATION_DATA {
            return None;
        }
        out.extend_from_slice(&content);
    }
    Some(out)
}

/// The digest every party compares of the tail records it computed or received.
#[must_use]
pub fn tail_digest(sid: &[u8; 32], records: &[Vec<u8>]) -> [u8; 32] {
    let framed = crate::quorum::frame_records(records);
    sha3_256_parts(&[b"pqtlsn/tail", sid, &framed])
}

/// From the kept `CATS_0`: `CATS_1`, one private output per seat, or (a prover-held tail) one
/// output to the prover alone. Under [`RequestSplit::ProvedTail`] the stage also keeps `CATS_1`,
/// for [`cats1_equality_stage`], whose notary-input labels are what [`crate::tailproof`] proves from. One HMAC:
/// four compressions (two of them keying the HMAC).
#[must_use]
pub fn key_update_stage(cfg: &Config, cats: &[Handle]) -> Stage {
    let n = cfg.computing();
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let mut b = Builder::new();
    let secret = b.carried(8 * hl);
    // The Lean-emitted program `key_update_sha256.prog` / `key_update_sha384.prog`, proved to
    // output HKDF-Expand-Label(input, "traffic upd", "", Hash.length)
    // (`PqTlsn.Circuit.KeyUpdate.keyUpdate_eval`, `PqTlsn.Circuit.Stages384.keyUpdate384_eval`).
    let program = match alg {
        HashAlg::Sha256 => crate::xorand::Program::KeyUpdateSha256,
        HashAlg::Sha384 => crate::xorand::Program::KeyUpdateSha384,
    };
    let next = program.prog().instantiate(&mut b, &secret);
    let outputs = if cfg.request_split.prover_holds_tail_key() {
        vec![Output { bits: next.clone(), to: vec![0] }]
    } else {
        (1..n).map(|seat| Output { bits: next.clone(), to: vec![seat] }).collect()
    };
    let keep = if matches!(cfg.request_split, RequestSplit::ProvedTail { .. }) { next } else { vec![] };
    Stage {
        id: sha3_256_parts(&[b"pqtlsn/stage/key-update", &cfg.suite.id().to_be_bytes(), &[n as u8, cfg.request_split.id()]]),
        circuit: b.finish(),
        carried: cats.to_vec(),
        outputs,
        keep,
    }
}

/// The proved tail's commitment to `CATS_1` (review F2/F3 (b), `PQTLSN_OPUS_GTP_LABEL_REVIEW.md`):
/// the notary inputs the `CATS_1` it decoded, and the stage outputs `kept xor input` to both
/// parties, which must be all zero. The reverse proof ([`crate::tailproof`]) then starts from the
/// labels of these INPUT wires, which are the abit layer's MACs (malicious-secure: a garbler cannot
/// skew them), not from the kept output labels, which a garbler can skew on terminal rows without
/// changing a decoded value. The zero output binds the input to the true `CATS_1` against a
/// malicious notary (garbling authenticity); what a skewed kept label can still tell the garbler is
/// the equality test of this output's labels (one bit, with the engine's commit-then-compare). No AND
/// gate.
#[must_use]
pub fn cats1_equality_stage(cfg: &Config, kept: &[Handle]) -> Stage {
    let bits = 8 * cfg.suite.hash().out_len();
    let mut b = Builder::new();
    let carried = b.carried(bits);
    let input = b.inputs(1, bits);
    let zero = b.xor_many(&carried, &input);
    Stage {
        id: sha3_256_parts(&[b"pqtlsn/stage/cats1-equality", &cfg.suite.id().to_be_bytes()]),
        circuit: b.finish(),
        carried: kept.to_vec(),
        outputs: vec![Output { bits: zero, to: vec![0, 1] }],
        keep: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::Circuit;

    const REQ: &[u8] = b"POST /v1/messages HTTP/1.1\r\nx-api-key: SECRET\r\nHost: notary.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

    fn range(needle: &[u8]) -> Range<usize> {
        let s = REQ.windows(needle.len()).position(|w| w == needle).unwrap();
        s..s + needle.len()
    }

    #[test]
    fn the_split_is_the_end_of_the_line_with_the_last_private_byte() {
        let r = range(b"SECRET");
        let b = split_point(REQ, std::slice::from_ref(&r));
        assert_eq!(&REQ[..b], b"POST /v1/messages HTTP/1.1\r\nx-api-key: SECRET\r\n");
        assert_eq!(split_point(REQ, &[]), 0);
        // A private body byte: the split is the end of the last private range.
        let body = REQ.len() - 1..REQ.len();
        assert_eq!(split_point(REQ, &[r, body]), REQ.len());
    }

    /// System read F2: a proved tail with nothing private would put the request line and every
    /// header in the notary's tail; it is refused, and the same template with its credential
    /// private splits after the credential's line.
    #[test]
    fn a_proved_tail_with_an_empty_head_is_refused() {
        for ask_server in [false, true] {
            let split = RequestSplit::ProvedTail { ask_server };
            assert!(split.split(REQ, &[], &[]).is_err());
            let r = range(b"SECRET");
            assert_eq!(split.split(REQ, std::slice::from_ref(&r), &[]).unwrap(), split_point(REQ, std::slice::from_ref(&r)));
            assert_eq!(
                RequestSplit::KeyUpdate { ask_server }.split(REQ, &[], &[]).unwrap(),
                0,
                "the quorum's split names its wire seat for the whole request"
            );
        }
    }

    /// The KeyUpdate stage evaluated in the clear equals RFC 8446's `traffic upd` derivation, for
    /// both hashes; and the stage gives `CATS_1` to every seat and to nobody else.
    #[test]
    fn the_stage_computes_the_rfc_8446_next_generation() {
        use crate::session::Mode;
        use pqtlsn_crypto::tls13::NamedGroup;
        for suite in [CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes256GcmSha384] {
            let hl = suite.hash().out_len();
            let secret: Vec<u8> = (0..hl as u8).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
            let cfg = Config::new(NamedGroup::MlKem768, suite, Mode::Quorum { seats: 3, threshold: 2 });
            let st = key_update_stage(&cfg, &vec![0; 8 * hl]);
            let w = st.circuit.eval(&crate::circuit::bytes_to_bits(&secret));
            let want = next_traffic_secret(suite.hash(), &secret);
            assert_eq!(st.outputs.iter().map(|o| o.to.clone()).collect::<Vec<_>>(), vec![vec![1], vec![2], vec![3]]);
            for o in &st.outputs {
                let got: Vec<bool> = o.bits.iter().map(|b| Circuit::read(&w, *b)).collect();
                assert_eq!(crate::circuit::bits_to_bytes(&got), want);
            }
            println!("{suite:?}: key-update stage {} AND", st.circuit.ands);
        }
    }

    #[test]
    fn tail_records_round_trip_and_refuse_another_secret() {
        let suite = CipherSuite::ChaCha20Poly1305Sha256;
        let s1 = next_traffic_secret(suite.hash(), &[7; 32]);
        let tail = vec![b'x'; 2 * MAX_RECORD_CONTENT + 5];
        let recs = seal_tail(suite, &s1, &tail).unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(open_tail(suite, &s1, &recs).unwrap(), tail);
        assert!(open_tail(suite, &[7; 32], &recs).is_none());
        // Reordered records do not open (record numbers are in the nonces).
        let swapped = vec![recs[1].clone(), recs[0].clone(), recs[2].clone()];
        assert!(open_tail(suite, &s1, &swapped).is_none());
        assert_ne!(client_update_commitment(&s1), client_update_commitment(&[7; 32]));
    }
}
