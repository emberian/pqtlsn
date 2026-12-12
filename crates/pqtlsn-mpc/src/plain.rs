//! An ordinary TLS 1.3 client, one party holding every secret: the notary's ticket connection
//! ([`crate::resumption::fetch_ticket`]) and the kept connections of a JSON-RPC client
//! (`pqtlsn_sol_seat::chain::Endpoint`). The key exchange ([`ClientKey`]: ML-KEM with the full
//! re-encryption check, and X25519 for the hybrid), the hello checks and the flight verification
//! under a [`FlightPolicy`] (chain, name, `CertificateVerify`, server `Finished`) are the ones each
//! party of a session runs.

use crate::error::{MpcError, Result};
use crate::resumption::{ClientKey, RecordWire};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_tls::flight::{build_client_hello, check_hellos, verify_flight, FlightPolicy, FlightReader};
use pqtlsn_tls::record::{read_record, write_plain_record, RecordKeys};
use pqtlsn_tls::wire::*;
use std::io::{ErrorKind, Write};
use std::net::TcpStream;
use zeroize::Zeroizing;

fn tls(e: pqtlsn_tls::Error) -> MpcError {
    MpcError::Tls(e.to_string())
}

/// What a full handshake leaves the client with.
pub(crate) struct Established {
    pub cats: Zeroizing<Vec<u8>>,
    pub sats: Zeroizing<Vec<u8>>,
    /// `resumption_master_secret` (RFC 8446 section 7.1), for a ticket's PSK.
    pub rms: Zeroizing<Vec<u8>>,
    pub certificate_chain: Vec<Vec<u8>>,
    /// Handshake bytes the last flight record carried past the server `Finished`.
    pub trailing_handshake: Vec<u8>,
}

/// A full TLS 1.3 handshake over `wire` in `group` and `suite`, offering the ALPN protocols of
/// `policy`: the `ClientHello`, the `ServerHello` checked to bind the key share, the encrypted
/// flight verified under `policy`, the client `Finished` sent.
pub(crate) fn handshake(
    wire: &mut dyn RecordWire,
    group: NamedGroup,
    suite: CipherSuite,
    policy: &FlightPolicy,
    prg: &mut Prg,
) -> Result<Established> {
    let alg = suite.hash();
    let (key, share) = ClientKey::generate(group, prg);
    let random: [u8; 32] = prg.seed();
    let sid: [u8; 32] = prg.seed();
    let ch = build_client_hello(&policy.server_name, group, &share, &random, &sid, &policy.alpn_protocols, &[suite]).map_err(tls)?;
    let mut out = Vec::new();
    write_plain_record(&mut out, CONTENT_HANDSHAKE, &ch).map_err(tls)?;
    wire.send(&out)?;
    let mut clear = HandshakeReassembler::default();
    let sh = loop {
        let r = wire.record()?;
        match r.header.content_type {
            CONTENT_HANDSHAKE => {
                clear.push(&r.payload);
                if let Some(m) = clear.pop() {
                    break m;
                }
            }
            CONTENT_CHANGE_CIPHER_SPEC => {}
            t => return Err(crate::notarize::no_server_hello(t, &r.payload)),
        }
    };
    if clear.buffered_bytes() != 0 {
        return Err(MpcError::Malformed("plaintext handshake bytes after ServerHello"));
    }
    let binding = check_hellos(&ch, &sh, group, &share, &policy.server_name, &[suite]).map_err(tls)?;
    let ss = key.shared_secret(&binding.server_share)?;
    let hs = Zeroizing::new(tls13::handshake_secret(alg, &ss));
    let (chts, shts) = tls13::handshake_traffic_secrets(alg, &hs, &alg.hash(&binding.transcript));
    let (chts, shts) = (Zeroizing::new(chts), Zeroizing::new(shts));
    let mut reader = FlightReader::new(suite, &shts);
    let mut records = Vec::new();
    let mut flight_len = 0;
    while !reader.finished() {
        let r = wire.record()?;
        reader.push_record(&r).map_err(tls)?;
        let r = r.encode();
        flight_len += 4 + r.len();
        if flight_len > crate::session::MAX_FLIGHT_LEN {
            return Err(MpcError::Refused("the server's handshake flight is longer than a client reads"));
        }
        records.push(r);
    }
    let verified = verify_flight(policy, suite, &shts, binding.transcript, &records).map_err(tls)?;
    let ms = Zeroizing::new(tls13::master_secret(alg, &hs));
    let (cats, sats) = tls13::application_traffic_secrets(alg, &ms, &alg.hash(&verified.transcript));
    let fin = handshake_message(HS_FINISHED, &tls13::finished_verify_data(alg, &chts, &alg.hash(&verified.transcript)));
    let mut out = Vec::new();
    write_plain_record(&mut out, CONTENT_CHANGE_CIPHER_SPEC, &[1]).map_err(tls)?;
    out.extend(RecordKeys::new(suite, &chts).seal(0, CONTENT_HANDSHAKE, &fin).map_err(tls)?.encode());
    wire.send(&out)?;
    let mut transcript = verified.transcript;
    transcript.extend_from_slice(&fin);
    let rms = Zeroizing::new(tls13::resumption_master_secret(alg, &ms, &alg.hash(&transcript)));
    Ok(Established {
        cats: Zeroizing::new(cats),
        sats: Zeroizing::new(sats),
        rms,
        certificate_chain: verified.certificate_chain,
        trailing_handshake: verified.trailing_handshake,
    })
}

/// One direction's record protection: the traffic secret of its current generation, its keys and
/// the next record number.
struct Direction {
    suite: CipherSuite,
    secret: Zeroizing<Vec<u8>>,
    keys: RecordKeys,
    seq: u64,
}

impl Direction {
    fn new(suite: CipherSuite, secret: &[u8]) -> Self {
        Self { suite, secret: Zeroizing::new(secret.to_vec()), keys: RecordKeys::new(suite, secret), seq: 0 }
    }

    /// The next generation (RFC 8446 section 7.2), after a `KeyUpdate`.
    fn update(&mut self) {
        *self = Self::new(self.suite, &crate::keyupdate::next_traffic_secret(self.suite.hash(), &self.secret));
    }
}

/// What one protected record from the server was.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// Application data (possibly empty).
    Data(Vec<u8>),
    /// A post-handshake message the connection took itself (a `NewSessionTicket`, which a client
    /// that never resumes ignores; a `KeyUpdate`, followed).
    Control,
    /// The server's `close_notify`, or the end of the stream at a record boundary (`notify`
    /// false). Nothing more can be read.
    End { notify: bool },
}

/// A TLS 1.3 connection that carries any number of requests and answers, both directions'
/// sequence numbers and key generations kept: an ordinary client, keeping no secret from its
/// user.
pub struct Connection {
    stream: TcpStream,
    client: Direction,
    server: Direction,
    post: HandshakeReassembler,
    ended: bool,
}

impl Connection {
    /// A full handshake over `stream` in `group` and `suite`, the server checked under `policy`.
    pub fn open(mut stream: TcpStream, group: NamedGroup, suite: CipherSuite, policy: &FlightPolicy) -> Result<Self> {
        let est = handshake(&mut stream, group, suite, policy, &mut Prg::from_os())?;
        let mut post = HandshakeReassembler::default();
        post.push(&est.trailing_handshake);
        Ok(Self { stream, client: Direction::new(suite, &est.cats), server: Direction::new(suite, &est.sats), post, ended: false })
    }

    /// The socket, for its timeouts and its readiness.
    #[must_use]
    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    /// `data` as application data, in records of at most 2^14 bytes.
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        let mut out = Vec::with_capacity(data.len() + 32 * (1 + data.len() / crate::keyupdate::MAX_RECORD_CONTENT));
        for piece in data.chunks(crate::keyupdate::MAX_RECORD_CONTENT) {
            out.extend(self.client.keys.seal(self.client.seq, CONTENT_APPLICATION_DATA, piece).map_err(tls)?.encode());
            self.client.seq += 1;
        }
        self.stream.write_all(&out).map_err(MpcError::io("writing to the server"))
    }

    /// The next record from the server. A `KeyUpdate` is followed (and answered with the client's
    /// own when the server asks for one); an alert other than `close_notify` and any other
    /// post-handshake message are errors.
    pub fn read(&mut self) -> Result<Received> {
        if self.ended {
            return Ok(Received::End { notify: false });
        }
        let record = match read_record(&mut self.stream) {
            Ok(r) => r,
            Err(pqtlsn_tls::Error::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => {
                self.ended = true;
                return Ok(Received::End { notify: false });
            }
            Err(pqtlsn_tls::Error::Io(e)) => return Err(MpcError::io("reading from the server")(e)),
            Err(e) => return Err(tls(e)),
        };
        let (content, ty) = self.server.keys.open(self.server.seq, &record).map_err(tls)?;
        self.server.seq += 1;
        match ty {
            CONTENT_APPLICATION_DATA => Ok(Received::Data(content)),
            CONTENT_ALERT if content == [1, 0] => {
                self.ended = true;
                Ok(Received::End { notify: true })
            }
            CONTENT_ALERT => Err(MpcError::Refused("the server sent an alert")),
            CONTENT_HANDSHAKE => {
                self.post.push(&content);
                while let Some(m) = self.post.pop() {
                    match m.as_slice() {
                        [HS_NEW_SESSION_TICKET, ..] => {}
                        [HS_KEY_UPDATE, 0, 0, 1, ask] if *ask <= 1 => {
                            self.server.update();
                            if *ask == 1 {
                                let r = self
                                    .client
                                    .keys
                                    .seal(self.client.seq, CONTENT_HANDSHAKE, &crate::keyupdate::key_update_message(false))
                                    .map_err(tls)?;
                                self.stream.write_all(&r.encode()).map_err(MpcError::io("writing to the server"))?;
                                self.client.update();
                            }
                        }
                        _ => return Err(MpcError::Refused("the server sent a post-handshake message a client does not take")),
                    }
                }
                Ok(Received::Control)
            }
            _ => Err(MpcError::Malformed("a protected record of an unknown content type")),
        }
    }
}
