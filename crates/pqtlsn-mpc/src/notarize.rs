//! Drive a [`HandshakeEngine`] through one TLS 1.3 connection to a real server.
//!
//! The prover owns the socket. It never holds a key that could decrypt server application data
//! before the notary releases it:
//!
//! 1. `ClientHello` with the engine's key share, offering exactly the engine's group and suite;
//! 2. `ServerHello`, then both hellos to the engine: each party checks the binding, runs the one
//!    decapsulation, and the handshake traffic secrets `CHTS` and `SHTS` open to every party (the
//!    master secret stays shared);
//! 3. the encrypted server flight, read until a server `Finished` has been decrypted under `SHTS`
//!    ([`FlightReader`]), to the engine, which relays exactly those records to every party, and
//!    every party verifies them itself;
//! 4. the client `Finished` under `CHTS`; application keys inside the engine;
//! 5. the request records from the engine, one per request of the session's list, each sent
//!    [`Timing::request_gap`] after the one before (records 2..N are made while the first
//!    response is in flight); the response records read until the server closes, committed
//!    through the engine before anyone can read them;
//! 6. the statement, the quorum's signatures, the released `SATS_0`, and only then decryption.
//!
//! # Where the server flight ends, and why `SHTS` may open before it arrives
//!
//! The flight (`EncryptedExtensions`, `Certificate`, `CertificateVerify`, `Finished`) carries no
//! plaintext length: it ends with the record that completes the server `Finished`, which only a
//! holder of `SHTS` can find. So `SHTS` opens at the end of the handshake stage, the prover reads
//! until a `Finished` decrypts, and completion is a fact of the protocol, not a guess from silence.
//! A slow or split flight is read to its end however it is paced.
//!
//! DiStefano (Celi et al., ePrint 2023/1063, section 4.1) does the opposite: the client forwards
//! the encrypted flight, with a commitment to its `SHTS` share, before the verifier discloses its
//! own share, "to make AES-GCM act as a committing cipher from the perspective of V". There the
//! verifier does not see the certificate (the server's identity is hidden behind a ring signature)
//! and so relies on the server `Finished`, which anyone holding `SHTS` can compute. Its Appendix I
//! shows the attack on a verifier that checks neither `CertificateVerify` nor the certificate,
//! and names the remedy: "require that V learns the identity of S and the SCV value, allowing V to
//! authenticate S".
//!
//! Here every party applies that remedy ([`crate::session`]): it verifies the chain for the name in
//! its own [`pqtlsn_tls::flight::FlightPolicy`], and `CertificateVerify` over
//! `Hash(ClientHello .. Certificate)`, where it checked the `ClientHello` carries the fresh key
//! share it helped generate and decapsulated the ciphertext in the `ServerHello` itself. Assume the
//! server's certificate key is not the prover's, EUF-CMA of the certificate's signature scheme,
//! and collision resistance of the transcript hash. A prover that knows `SHTS` can encrypt any
//! records under it, but it cannot make a party accept a `CertificateVerify` for another
//! `EncryptedExtensions`, `Certificate` or hellos, because those are inside the signed transcript
//! and the share in it is fresh. What `SHTS` gives the prover is:
//!
//! * replacing the signature by another valid signature on the same transcript (a malleable scheme
//!   such as ECDSA) and recomputing `Finished`. That changes the handshake hash, so the application
//!   secrets the parties derive differ from the server's: the server cannot read the request and no
//!   response record opens under the released secret. The committed-before-open order prevented
//!   this one; now it is a denial of service;
//! * dropping or truncating the flight, which makes every party refuse. That is also a denial of
//!   service, which a prover can always cause.
//!
//! The response is protected by `SATS_0`, derived from the master secret, never from `SHTS` (RFC
//! 8446 section 7.1; DiStefano Appendix C.1: "the eventual application traffic secrets are
//! independent of the handshake-encryption traffic keys"), and it stays committed before release.
//! A failed attempt still consumes the key share at every party, as any failure after the
//! decapsulation does.
//!
//! The response has no such marker either: it is read until the server closes (the last request
//! says `Connection: close`), falls silent for [`Timing::response_idle`] after the last request was
//! sent, or sends the record that crosses the session's response limit
//! ([`HandshakeEngine::response_limit`], [`pqtlsn_wire::records::over_limit`]), which is kept and
//! read no further. Ending early commits to a truncated response; it does not fail the session.
//! Nothing is pipelined on purpose: a server answers in order whatever arrives, and only the
//! chain, after the release, splits the answers ([`pqtlsn_tls::http::completeness_each`]).

use crate::error::{MpcError, Result};
use crate::quorum::{Part, Release, Statement};
use crate::session::{FlightOutcome, HandshakeEngine, HandshakeSecrets};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite};
use pqtlsn_tls::flight::{build_client_hello, build_resumption_client_hello, FlightReader};
use pqtlsn_tls::record::{parse_record, read_record, write_plain_record, RecordKeys};
pub use pqtlsn_tls::request::Request;
use pqtlsn_tls::wire::*;
use pqtlsn_wire::records::Over;
use pqtlsn_wire::statement::NotaryPosition;
use pqtlsn_wire::table::Check;
use std::io::{ErrorKind, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Read timeouts of the driver.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Waiting for the server's next byte during the handshake, and for the first byte of the
    /// response.
    pub first_byte: Duration,
    /// Silence after the last request was sent after which the response is taken to be
    /// complete (if the server does not close).
    pub response_idle: Duration,
    /// The least time between one request record and the next (a server's rate rule, such as
    /// one request a second).
    pub request_gap: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self { first_byte: Duration::from_secs(20), response_idle: Duration::from_secs(3), request_gap: Duration::from_secs(1) }
    }
}

/// Everything a notarized connection produced.
#[derive(Clone, Debug)]
pub struct Notarized {
    pub client_hello: Vec<u8>,
    pub server_hello: Vec<u8>,
    pub secrets: HandshakeSecrets,
    pub flight: FlightOutcome,
    /// The encrypted flight records as received and relayed.
    pub flight_records: Vec<Vec<u8>>,
    pub request_records: Vec<Vec<u8>>,
    /// The requests as every party checked them ([`pqtlsn_tls::request::encode_templates`]: each
    /// plaintext with the private bytes zeroed, and its private ranges); their digest is the
    /// statement's `request_template`.
    pub request_template: Vec<u8>,
    pub response_records: Vec<Vec<u8>>,
    /// Where the response records stand against the session's response limit: `Crossed` when
    /// the server sent more and the read stopped at the crossing record.
    pub response_over: Over,
    pub statement: Statement,
    pub release: Release,
    /// The server's application data, decrypted after the release.
    pub response_plaintext: Vec<u8>,
    /// Whether the committed records end with the server's `close_notify`.
    pub response_close_notify: bool,
    /// When the client's messages left and the server's arrived, as the server's timers see them.
    pub windows: Windows,
}

/// The intervals of one connection that a TLS server's timers see.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Windows {
    /// `ClientHello` written to the last byte of the `ServerHello` read: the server's own
    /// computation and one round trip.
    pub hello: Duration,
    /// Last byte of the `ServerHello` read to the client `Finished` written: what the server's
    /// handshake timeout sees. It holds the handshake phase (decapsulation, key schedule,
    /// opening CHTS and SHTS), reading the server flight, and its relay and verification by
    /// every party.
    pub handshake: Duration,
    /// Client `Finished` written to the first request record written: the server's wait for the
    /// first application data (the application keys and the request stage).
    pub request: Duration,
}

fn tls(e: pqtlsn_tls::Error) -> MpcError {
    MpcError::Tls(e.to_string())
}

fn io(e: std::io::Error) -> MpcError {
    MpcError::io("the connection to the server")(e)
}

/// What the server sent instead of a ServerHello: an alert is named, since `handshake_failure` is
/// how a server says it accepts none of the offered groups (`probe` reports it per group).
pub(crate) fn no_server_hello(content_type: u8, payload: &[u8]) -> MpcError {
    MpcError::Refused(match (content_type, payload.get(1)) {
        (CONTENT_ALERT, Some(40)) => "the server answered the ClientHello with a handshake_failure alert: it accepts none of the offered groups, suites or signature algorithms",
        (CONTENT_ALERT, Some(47)) => "the server answered the ClientHello with an illegal_parameter alert",
        (CONTENT_ALERT, Some(70)) => "the server answered the ClientHello with a protocol_version alert: it does not speak TLS 1.3",
        (CONTENT_ALERT, Some(112)) => "the server answered the ClientHello with an unrecognized_name alert: it serves no such name",
        (CONTENT_ALERT, _) => "the server answered the ClientHello with an alert",
        _ => "the server did not answer with a ServerHello",
    })
}

/// Whether a byte arrives within `wait`: `Ok(false)` on silence (the wait passes) or a clean end
/// of the connection; any other socket failure (a reset, say) is the session's error, not the
/// response's end.
fn more_within(stream: &TcpStream, wait: Duration, restore: Duration) -> Result<bool> {
    stream.set_read_timeout(Some(wait)).map_err(io)?;
    let mut b = [0u8; 1];
    let r = loop {
        match stream.peek(&mut b) {
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            r => break r,
        }
    };
    stream.set_read_timeout(Some(restore)).map_err(io)?;
    match r {
        Ok(n) => Ok(n > 0),
        Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => Ok(false),
        Err(e) => Err(io(e)),
    }
}

/// Run one notarized session of `requests` (one, or a list on one connection,
/// [`pqtlsn_tls::request::check_requests`]). The private ranges of each request never leave the
/// prover in the clear.
pub fn notarize(
    engine: &mut dyn HandshakeEngine,
    stream: &mut TcpStream,
    server_name: &str,
    requests: &[Request],
    timing: Timing,
) -> Result<Notarized> {
    drive(engine, &mut || stream.try_clone().map_err(io), server_name, requests, timing, None)
}

/// [`notarize`], opening the connection to the server with `connect` only once the key share
/// exists (and, under the asymmetric engine, the stages are garbled): a server closes a
/// connection that stays silent before its `ClientHello` (measured: www.google.com dropped one
/// after the 12 s a four-party quorum spent on key generation across data centers).
pub fn notarize_connecting(
    engine: &mut dyn HandshakeEngine,
    connect: &mut dyn FnMut() -> std::io::Result<TcpStream>,
    server_name: &str,
    requests: &[Request],
    timing: Timing,
) -> Result<Notarized> {
    drive(engine, &mut || connect().map_err(io), server_name, requests, timing, None)
}

/// Run one notarized request as a TLS 1.3 session resumption: the resumption engine
/// ([`crate::session::Engine::Resumption`], Ticket to Hide) or the clear reference running it
/// ([`crate::ClearEngine::resuming`]). `ticket_stream` is a fresh connection to the server: the
/// notary's full handshake runs over it, relayed by the prover ([`HandshakeEngine::ticket`]).
/// `connect` opens the notarized connection, which resumes the ticket under `psk_dhe_ke`; it is
/// called once the key share exists, just before the `ClientHello`, because servers close a
/// connection that stays silent for seconds (Cloudflare did, while the ticket was fetched). The
/// statement is a resumed one (kind 3), with no transcript: the notary never learns it
/// ([`crate::resumption`], item 3).
pub fn notarize_resumed(
    engine: &mut dyn HandshakeEngine,
    ticket_stream: &mut TcpStream,
    connect: &mut dyn FnMut() -> std::io::Result<TcpStream>,
    server_name: &str,
    requests: &[Request],
    timing: Timing,
) -> Result<Notarized> {
    ticket_stream.set_read_timeout(Some(timing.first_byte)).map_err(io)?;
    let resumption = engine.ticket(ticket_stream)?.ok_or(MpcError::Protocol("this engine does not resume a ticket"))?;
    drive(engine, &mut || connect().map_err(io), server_name, requests, timing, Some(resumption))
}

/// One notarized connection: the key share, then `open` for the socket, then the exchange.
fn drive(
    engine: &mut dyn HandshakeEngine,
    open: &mut dyn FnMut() -> Result<TcpStream>,
    server_name: &str,
    requests: &[Request],
    timing: Timing,
    resumption: Option<crate::resumption::Resumption>,
) -> Result<Notarized> {
    if requests.is_empty() {
        return Err(MpcError::Protocol("a session sends at least one request"));
    }
    let (group, suite) = (engine.group(), engine.suite());
    let mut prg = Prg::from_os();
    let random: [u8; 32] = prg.seed();
    let session_id = prg.seed();
    let share = engine.client_key_share()?;
    let mut owned = open()?;
    let stream = &mut owned;
    stream.set_read_timeout(Some(timing.first_byte)).map_err(io)?;
    let alpn = [b"http/1.1".to_vec()];
    let client_hello = match &resumption {
        None => build_client_hello(server_name, group, &share, &random, &session_id, &alpn, &[suite]),
        Some(r) => build_resumption_client_hello(server_name, group, &share, &random, &session_id, &alpn, suite, &r.offer()?, &r.binder_key),
    }
    .map_err(tls)?;
    write_plain_record(stream, CONTENT_HANDSHAKE, &client_hello).map_err(tls)?;
    let hello_sent = Instant::now();
    // While the ServerHello is on its way: what of the request needs no key yet.
    engine.prepare_request(server_name, requests)?;

    let mut clear = HandshakeReassembler::default();
    let server_hello = loop {
        let record = read_record(stream).map_err(tls)?;
        match record.header.content_type {
            CONTENT_HANDSHAKE => {
                clear.push(&record.payload);
                if let Some(m) = clear.pop() {
                    break m;
                }
            }
            CONTENT_CHANGE_CIPHER_SPEC => {}
            t => return Err(no_server_hello(t, &record.payload)),
        }
    };
    let hello_received = Instant::now();
    if clear.buffered_bytes() != 0 {
        return Err(MpcError::Malformed("plaintext handshake bytes after ServerHello"));
    }
    let secrets = engine.handshake(&client_hello, &server_hello)?;

    // The encrypted flight, as received, through the record that completes the server Finished.
    let mut reader = FlightReader::new(suite, &secrets.server);
    let mut flight_records = Vec::new();
    let mut flight_len = 0;
    while !reader.finished() {
        let record = read_record(stream).map_err(tls)?;
        reader.push_record(&record).map_err(tls)?;
        flight_len += 4 + record.encode().len();
        if flight_len > crate::session::MAX_FLIGHT_LEN {
            return Err(MpcError::Refused("the server's handshake flight is longer than a session reads"));
        }
        flight_records.push(record.encode());
    }
    let flight = engine.server_flight(&flight_records)?;

    // Client Finished under the opened CHTS.
    let alg = suite.hash();
    let verify = tls13::finished_verify_data(alg, &secrets.client, &alg.hash(&flight.transcript));
    let fin = RecordKeys::new(suite, &secrets.client).seal(0, CONTENT_HANDSHAKE, &handshake_message(HS_FINISHED, &verify)).map_err(tls)?;
    write_plain_record(stream, CONTENT_CHANGE_CIPHER_SPEC, &[1]).map_err(tls)?;
    stream.write_all(&fin.encode()).map_err(io)?;
    let finished_sent = Instant::now();

    let commitments = engine.application_keys()?;
    let mut request_records = engine.encrypt_request(requests)?;
    // What the server sent while the request was made: its tickets, or its close. A server waits
    // only so long for a first request after its handshake (api.kraken.com: 15 s, then
    // `close_notify`), and a request stage that outlasts the wait meets a closed connection: its
    // records would be the tickets and the close, no answer to anything, committed as a response
    // the requester then pays for. The session ends here instead, nothing committed, and the
    // request stays open for another.
    let mut read = ResponseRead::new(engine.max_response_len(), engine.response_limit());
    read.available(stream, timing)?;
    if read.ended && read.over == Over::Within {
        return Err(MpcError::ClosedBeforeRequest { waited: finished_sent.elapsed() });
    }
    let mut writing = send(stream, &request_records.concat())?;
    let mut sent = Instant::now();
    let windows = Windows { hello: hello_received - hello_sent, handshake: finished_sent - hello_received, request: sent - finished_sent };
    // The later requests: each made while the answers to the earlier ones arrive, and sent on the
    // clock. What arrived meanwhile is read before each write, so that a server that has closed
    // is seen (and no write provokes a reset that could discard bytes not yet read). Every record
    // is made even when no more are sent: the seat counts them. A server that closes between two
    // requests did so after the first was written: what it sent is committed, and the program
    // reads the whole answers before its close (fewer than the list: `INCOMPLETE`).
    for _ in 1..requests.len() {
        let record = engine.next_request()?;
        let due = sent + timing.request_gap;
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
        read.available(stream, timing)?;
        if writing && !read.ended {
            writing = send(stream, &record)?;
            sent = Instant::now();
        }
        request_records.push(record);
    }
    read.rest(stream, timing)?;
    let ResponseRead { records: response_records, over: response_over, .. } = read;
    let resp_commit = engine.response(&response_records)?;
    // A resumption's seats never hold the transcript: its statement has none (kind 3).
    let part = match (&resumption, engine.release_order()) {
        (Some(_), _) => Part::Resumed { position: NotaryPosition::OffPath, resp_commit },
        (None, order) => Part::Shared {
            hello_hash: flight.hello_hash.clone(),
            handshake_hash: flight.handshake_hash.clone(),
            server_handshake_traffic_secret: secrets.server.clone(),
            release: match order {
                pqtlsn_wire::table::Release::Relayed => pqtlsn_wire::statement::Release::Relayed { resp_commit },
                pqtlsn_wire::table::Release::Deferred => {
                    pqtlsn_wire::statement::Release::Deferred { pad_commit: engine.pad_commitment().ok_or(MpcError::Protocol("no pad commitment"))? }
                }
                pqtlsn_wire::table::Release::Sealed => pqtlsn_wire::statement::Release::Sealed {
                    masked_commit: engine.masked_commitment().ok_or(MpcError::Protocol("no masked-secret commitment"))?,
                },
            },
        },
    };
    let statement = Statement {
        group,
        suite,
        time_unix: crate::quorum::unix_now(),
        server_name: server_name.to_string(),
        server_key: flight.server_key,
        req_commit: engine.request_commitment(),
        sats_commitment: commitments.sats,
        cats_commitment: commitments.cats,
        seat_keys: engine.seat_keys(),
        request_template: engine.request_template(),
        context: engine.context(),
        part,
    };
    let release = engine.commit_and_release(&statement)?;
    let opened = decrypt_response(
        suite,
        &release.server_application_traffic_secret,
        &response_records,
        engine.response_check(),
        matches!(response_over, Over::Crossed { .. }),
    )?;
    Ok(Notarized {
        client_hello,
        server_hello,
        secrets,
        flight,
        flight_records,
        request_records,
        request_template: pqtlsn_tls::request::encode_templates(requests),
        response_records,
        response_over,
        statement,
        release,
        response_plaintext: opened.plaintext,
        response_close_notify: opened.close_notify,
        windows,
    })
}

/// Write request bytes to the server: `Ok(false)` when it has closed the connection (a server may
/// answer and close before it has read every request, an authentication failure decided from a
/// header section, say: what it sent is still read).
fn send(stream: &mut TcpStream, bytes: &[u8]) -> Result<bool> {
    match stream.write_all(bytes) {
        Err(e) if matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) => Ok(false),
        r => r.map(|()| true).map_err(io),
    }
}

/// The response as the prover reads it: protected records until the server closes or sends
/// anything else, or the record that crosses the session's response limit.
struct ResponseRead {
    records: Vec<Vec<u8>>,
    /// Bytes as relayed ([`crate::quorum::frame_records`]), against `max_len`: a longer response
    /// fails the session rather than being cut and committed as if the server had stopped there.
    relayed: usize,
    max_len: usize,
    limit: (u32, u32),
    over: Over,
    /// The read is over: the server closed or sent a record that is not application data, or a
    /// record crossed the limit.
    ended: bool,
}

impl ResponseRead {
    fn new(max_len: usize, limit: (u32, u32)) -> Self {
        Self { records: Vec::new(), relayed: 0, max_len, limit, over: Over::Within, ended: false }
    }

    /// Read one record (a byte of it has arrived).
    fn one(&mut self, stream: &mut TcpStream) -> Result<()> {
        match read_record(stream) {
            Ok(r) if r.header.content_type == CONTENT_APPLICATION_DATA => {
                let r = r.encode();
                self.relayed += 4 + r.len();
                if self.relayed > self.max_len {
                    return Err(MpcError::Refused("the response is longer than the session's max_response_len"));
                }
                self.records.push(r);
                self.over = pqtlsn_wire::records::over_limit(self.records.iter().map(Vec::len), self.limit.0, self.limit.1);
                self.ended = self.over != Over::Within;
            }
            Ok(_) => self.ended = true,
            Err(pqtlsn_tls::Error::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => self.ended = true,
            Err(e) => return Err(tls(e)),
        }
        Ok(())
    }

    /// Whatever has arrived by now, without waiting for more.
    fn available(&mut self, stream: &mut TcpStream, timing: Timing) -> Result<()> {
        while !self.ended && more_within(stream, Duration::from_millis(1), timing.first_byte)? {
            self.one(stream)?;
        }
        if !self.ended && closed(stream)? {
            self.ended = true;
        }
        Ok(())
    }

    /// After the last request: the first byte within [`Timing::first_byte`] if none came yet, then
    /// records until silence of [`Timing::response_idle`], the server's close or the limit.
    fn rest(&mut self, stream: &mut TcpStream, timing: Timing) -> Result<()> {
        let mut wait = if self.records.is_empty() { timing.first_byte } else { timing.response_idle };
        while !self.ended && more_within(stream, wait, timing.first_byte)? {
            self.one(stream)?;
            wait = timing.response_idle;
        }
        Ok(())
    }
}

/// Whether the server has closed its end (a read would return end of stream now).
fn closed(stream: &TcpStream) -> Result<bool> {
    stream.set_nonblocking(true).map_err(io)?;
    let mut b = [0u8; 1];
    let r = stream.peek(&mut b);
    stream.set_nonblocking(false).map_err(io)?;
    match r {
        Ok(0) => Ok(true),
        Ok(_) => Ok(false),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
        Err(e) => Err(io(e)),
    }
}

/// The committed response records, opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedResponse {
    /// The application data, concatenated.
    pub plaintext: Vec<u8>,
    /// Whether the last record is the server's `close_notify` alert: the only cryptographic end
    /// of a TLS 1.3 stream (RFC 8446 section 6.1). Without it the records may be a prefix of what
    /// the server sent.
    pub close_notify: bool,
}

/// Where [`open_response`] stopped reading: the record (the record count for a stream that ends
/// inside a post-handshake message) and why. Nothing from that record on is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stopped {
    pub record: usize,
    pub error: MpcError,
}

/// [`open_response`], failing where it stops.
///
/// # Errors
///
/// [`Stopped::error`] of the record where reading stops.
pub fn decrypt_response(suite: CipherSuite, sats: &[u8], records: &[Vec<u8>], check: Check, over: bool) -> Result<OpenedResponse> {
    open_response(suite, sats, records, check, over).map_err(|s| s.error)
}

/// Read committed server application records with the released secret, as the chain's `Open`
/// reads them (`pqtlsn_sol_program::open`) for a request demanding the response check `check`.
/// Records are numbered from 0 under `SATS_0`; every record must open; application data is
/// concatenated. Post-handshake messages are framed across records by RFC 8446 section 4: a
/// `NewSessionTicket` is skipped (resumption needs the resumption secret, which is never derived),
/// a `KeyUpdate` (`request_update` 0 or 1) must end its record (section 5.1), any other message is
/// refused as soon as its header is read. An alert is two bytes and nothing follows it.
///
/// Where the server's next traffic secret applies (`SATS_(i+1) = HKDF-Expand-Label(SATS_i,
/// "traffic upd", "", Hl)`, numbered from 0, sections 4.6.3 and 7.2) depends on the session:
///
/// * Under the response check ([`Check::Tags`], [`Check::TagsAndClose`]) by the commit rule alone
///   ([`pqtlsn_wire::check::step`], [`pqtlsn_wire::check::updates`]), which the check, the prover
///   and the chain apply: after a record whose whole inner plaintext is one `KeyUpdate`, at most
///   [`pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES`] times, whatever the framing says. A framed
///   `KeyUpdate` the rule does not follow (after a ticket in its record, split across records, or
///   past the count) leaves the key; the record after it is where reading stops (the chain's
///   `STALE_KEY`, or the rule's refusal of its tag). A record the rule refuses (a failed tag,
///   padding, an alert other than `close_notify`, anything after one) stops reading too.
/// * Without it ([`Check::Off`]: every relayed and resumed session, whose release order admits no
///   check, `pqtlsn_wire::table::Rule::CheckProfile`; and a deferred session whose application
///   demanded none) by RFC 8446 framing: after every `KeyUpdate` message. The chain reads an
///   unchecked request's records the same way, so the session's own reading, the receipt's and the
///   chain's agree; and with no check nobody judged the records before the commitment, so the only
///   rule a reader can stand behind is the protocol's.
///
/// After the last record the rule's verdict on the whole stream applies, as `Open` concludes by it
/// ([`pqtlsn_wire::check::verdict`]): under [`Check::TagsAndClose`] records that do not end in a
/// `close_notify` stop at the last record (the chain's `FAULTED` with `NO_CLOSE`), unless `over`:
/// the records cross the request's response limit at their last record
/// ([`pqtlsn_wire::records::Over::Crossed`], a chain request's `account::request::OVER`), where
/// the prover had to stop reading and the server, not the prover, ended the stream early.
///
/// `check` and `over` are not in the statement: they are the application's (a chain request's
/// `account::request::CHECK` and `OVER`), read where its commitment is read. A reader with no
/// application (a relayed or resumed statement) reads under [`Check::Off`], where `over` decides
/// nothing.
///
/// # Errors
///
/// Where reading stops ([`Stopped`]).
pub fn open_response(suite: CipherSuite, sats: &[u8], records: &[Vec<u8>], check: Check, over: bool) -> std::result::Result<OpenedResponse, Stopped> {
    use pqtlsn_wire::check as rule;
    let checked = check != Check::Off;
    let hl = suite.hash().out_len();
    if sats.len() != hl {
        return Err(Stopped { record: 0, error: MpcError::Malformed("server application traffic secret") });
    }
    let mut secret = zeroize::Zeroizing::new(sats.to_vec());
    let mut keys = RecordKeys::new(suite, &secret);
    let mut seq = 0u64;
    let mut framer = PostHandshake::default();
    let (mut state, mut stale, mut closed, mut close_notify) = (0u32, false, false, false);
    let mut plaintext = Vec::new();
    for (i, raw) in records.iter().enumerate() {
        let stop = |error| Err(Stopped { record: i, error });
        let inner = parse_record(raw).and_then(|r| keys.open_inner(seq, &r)).ok();
        let tag_ok = inner.is_some();
        let inner = inner.unwrap_or_default();
        let last = inner.last().copied().unwrap_or(0);
        state = rule::step(
            state,
            u32::try_from(i).unwrap_or(u32::MAX),
            tag_ok,
            last,
            inner.len() == 3 && rule::close_notify(&inner[..2]),
            tag_ok && rule::key_update(&inner),
        );
        if checked && rule::refusal(state) != 0 {
            return stop(MpcError::Refused(match rule::refusal(state) {
                rule::BAD_TAG => "a committed response record does not decrypt",
                rule::PADDED => "a committed response record is padded, which the response check refuses",
                rule::ALERT => "a committed response record is an alert other than close_notify, which the response check refuses",
                rule::AFTER_CLOSE => "a committed response record follows the close_notify",
                _ => "a committed response record has a content type the response check refuses",
            }));
        }
        if !tag_ok {
            return stop(MpcError::Refused("a committed response record does not decrypt"));
        }
        if closed {
            return stop(MpcError::Malformed("records after an alert"));
        }
        if stale {
            return stop(MpcError::Refused(
                "a record after a server KeyUpdate the commit rule does not follow, under the key before it: the server sealed it against RFC 8446",
            ));
        }
        let Ok((content, ty)) = split_inner_plaintext(&inner) else {
            return stop(MpcError::Malformed("a response record has no content type"));
        };
        if ty != CONTENT_HANDSHAKE && framer.mid_message() {
            return stop(MpcError::Malformed("a record inside a split post-handshake message"));
        }
        let mut framed_update = false;
        match ty {
            CONTENT_APPLICATION_DATA => plaintext.extend_from_slice(content),
            CONTENT_HANDSHAKE => {
                if let Err(why) = framer.feed(content) {
                    return stop(MpcError::Malformed(why));
                }
                framed_update = std::mem::take(&mut framer.key_update);
            }
            CONTENT_ALERT if content.len() == 2 => (closed, close_notify) = (true, rule::close_notify(content)),
            CONTENT_ALERT => return stop(MpcError::Malformed("an alert that is not two bytes")),
            _ => return stop(MpcError::Malformed("response record type")),
        }
        let update = if checked { rule::updates(state) } else { framed_update };
        // Under the check a framed `KeyUpdate` the rule does not follow leaves the key; the server
        // sealed what follows under the next one, which nobody reads.
        stale = checked && framed_update && !update;
        if update {
            secret = zeroize::Zeroizing::new(pqtlsn_crypto::kdf::hkdf_expand_label(suite.hash(), &secret, "traffic upd", b"", hl));
            keys = RecordKeys::new(suite, &secret);
            seq = 0;
        } else {
            seq += 1;
        }
    }
    // The rule's verdict on the stream, first, as `Open` concludes: every per-record refusal has
    // stopped reading above, so what is left is `NO_CLOSE`, at the record it names.
    if let Some(code) = rule::verdict(state, u32::try_from(records.len()).unwrap_or(u32::MAX), check as u8, over) {
        return Err(Stopped {
            record: (code >> 8) as usize,
            error: MpcError::Refused(
                "the committed response records do not end in the server's close_notify, which the response check demands of a response within the request's limit",
            ),
        });
    }
    if framer.mid_message() {
        return Err(Stopped { record: records.len(), error: MpcError::Malformed("a post-handshake message cut short") });
    }
    Ok(OpenedResponse { plaintext, close_notify })
}

/// Post-handshake messages framed across records, byte by byte (RFC 8446 section 4): each one's
/// type and length are judged as soon as its header is read, so nothing is buffered.
#[derive(Default)]
struct PostHandshake {
    header: [u8; 4],
    header_len: usize,
    /// Body bytes still owed.
    need: u32,
    /// A `KeyUpdate` ended in the record being fed.
    key_update: bool,
}

impl PostHandshake {
    fn feed(&mut self, mut b: &[u8]) -> std::result::Result<(), &'static str> {
        while let Some(&first) = b.first() {
            if self.key_update {
                return Err("a KeyUpdate does not end its record");
            }
            if self.header_len < 4 {
                self.header[self.header_len] = first;
                self.header_len += 1;
                b = &b[1..];
                if self.header_len == 4 {
                    self.need = u32::from_be_bytes([0, self.header[1], self.header[2], self.header[3]]);
                    match (self.header[0], self.need) {
                        (HS_NEW_SESSION_TICKET, 1..) | (HS_KEY_UPDATE, 1) => {}
                        (HS_NEW_SESSION_TICKET | HS_KEY_UPDATE, _) => return Err("a post-handshake message of a length its type cannot have"),
                        _ => return Err("a post-handshake message other than NewSessionTicket or KeyUpdate"),
                    }
                }
                continue;
            }
            let take = b.len().min(self.need as usize);
            if self.header[0] == HS_KEY_UPDATE && first > 1 {
                return Err("a KeyUpdate whose request_update is neither 0 nor 1");
            }
            self.need -= take as u32;
            b = &b[take..];
            if self.need == 0 {
                self.key_update = self.header[0] == HS_KEY_UPDATE;
                self.header_len = 0;
            }
        }
        Ok(())
    }

    fn mid_message(&self) -> bool {
        self.header_len != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Audit N28: silence and a clean close end the response; a reset is the session's error, with
    /// its cause, not a quiet end that would commit what arrived as if it were all.
    #[test]
    fn a_reset_is_an_error_and_silence_or_a_close_is_the_end() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let w = Duration::from_millis(100);
        let pair = || {
            let c = TcpStream::connect(at).unwrap();
            (c, l.accept().unwrap().0)
        };
        let (c, s) = pair();
        assert_eq!(more_within(&c, w, w), Ok(false), "silence");
        (&s).write_all(b"x").unwrap();
        assert_eq!(more_within(&c, w, w), Ok(true), "a byte");
        let (c, s) = pair();
        drop(s);
        assert_eq!(more_within(&c, w, w), Ok(false), "a clean close");
        // The server closes with bytes of ours unread: its kernel resets the connection.
        let (c, s) = pair();
        (&c).write_all(&[7; 4096]).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        drop(s);
        std::thread::sleep(Duration::from_millis(50));
        // Linux reports the reset at the read (ECONNRESET), macOS already when the wait is set
        // (EINVAL): either way an I/O error with the system's words.
        let r = more_within(&c, w, w);
        assert!(matches!(r, Err(MpcError::Io { kind: ErrorKind::ConnectionReset | ErrorKind::InvalidInput, .. })), "a reset: {r:?}");
    }
}
