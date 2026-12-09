//! Drive a [`HandshakeEngine`] through one TLS 1.3 connection to a real server.
//!
//! The prover owns the socket. It never holds a key that could decrypt server traffic before the
//! notary releases it:
//!
//! 1. `ClientHello` with the engine's key share, offering exactly the engine's group and suite;
//! 2. `ServerHello`, then both hellos to the engine (each party checks the binding and runs the
//!    one decapsulation);
//! 3. the encrypted server flight, read without decrypting until the server falls silent, to the
//!    engine, which opens the handshake traffic secrets only after every party holds it and then
//!    verifies it at every party;
//! 4. the client `Finished` under the opened `CHTS`; application keys inside the engine;
//! 5. the request record from the engine; the response records read until the server closes,
//!    committed through the engine before anyone can read them;
//! 6. the statement, the quorum's signatures, the released `SATS_0`, and only then decryption.
//!
//! The flight cannot be delimited without the keys, so step 3 ends when no byte arrives for
//! [`Timing::flight_idle`]. Ending it early makes every party refuse the flight; the key share
//! is already spent, so a retry is a new session.

use crate::error::{MpcError, Result};
use crate::quorum::{Release, Statement};
use crate::session::{FlightOutcome, HandshakeEngine};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_tls::aead::RecordAead;
use pqtlsn_tls::client::{build_client_hello_with_suites, open_record, read_record, seal_record, write_plain_record};
use pqtlsn_tls::key_schedule::{finished_verify_data, TrafficKeys};
use pqtlsn_tls::wire::*;
use pqtlsn_tls::{CipherSuite as TlsSuite, NamedGroup as TlsGroup};
use std::io::ErrorKind;
use std::net::TcpStream;
use std::ops::Range;
use std::time::Duration;

/// Read timeouts of the driver.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Waiting for the server's first byte of a flight or response.
    pub first_byte: Duration,
    /// Silence after which the encrypted server flight is taken to be complete.
    pub flight_idle: Duration,
    /// Silence after which the response is taken to be complete (if the server does not close).
    pub response_idle: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self { first_byte: Duration::from_secs(20), flight_idle: Duration::from_millis(400), response_idle: Duration::from_secs(3) }
    }
}

/// Everything a notarized connection produced.
#[derive(Clone, Debug)]
pub struct Notarized {
    pub client_hello: Vec<u8>,
    pub server_hello: Vec<u8>,
    pub flight: FlightOutcome,
    pub request_records: Vec<Vec<u8>>,
    pub response_records: Vec<Vec<u8>>,
    pub statement: Statement,
    pub release: Release,
    /// The server's application data, decrypted after the release.
    pub response_plaintext: Vec<u8>,
}

fn tls(e: pqtlsn_tls::Error) -> MpcError {
    MpcError::Tls(e.to_string())
}

fn timed_out(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// Whether a byte arrives within `wait`; `Ok(false)` on silence or a closed connection.
fn more_within(stream: &TcpStream, wait: Duration) -> Result<bool> {
    stream.set_read_timeout(Some(wait)).map_err(|_| MpcError::Malformed("socket"))?;
    let mut b = [0u8; 1];
    let r = stream.peek(&mut b);
    stream.set_read_timeout(Some(Duration::from_secs(20))).map_err(|_| MpcError::Malformed("socket"))?;
    match r {
        Ok(0) => Ok(false),
        Ok(_) => Ok(true),
        Err(e) if timed_out(&e) => Ok(false),
        Err(_) => Ok(false),
    }
}

fn raw(record: &Record) -> Vec<u8> {
    record.encode()
}

/// Run one notarized request. `private` ranges of `request` never leave the prover in the clear.
pub fn notarize(
    engine: &mut dyn HandshakeEngine,
    stream: &mut TcpStream,
    server_name: &str,
    request: &[u8],
    private: &[Range<usize>],
    timing: Timing,
) -> Result<Notarized> {
    let group = TlsGroup::from_mpc(engine.group());
    let suite = TlsSuite::from_mpc(engine.suite());
    let mut prg = Prg::from_os();
    let random: [u8; 32] = prg.seed();
    let session_id = prg.seed();
    let share = engine.client_key_share()?;
    let client_hello = build_client_hello_with_suites(server_name, group, &share, &random, &session_id, &[b"http/1.1".to_vec()], &[suite.code()])
        .map_err(tls)?;
    write_plain_record(stream, CONTENT_HANDSHAKE, &client_hello).map_err(tls)?;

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
            _ => return Err(MpcError::Refused("the server did not answer with a ServerHello")),
        }
    };
    if clear.buffered_bytes() != 0 {
        return Err(MpcError::Malformed("plaintext handshake bytes after ServerHello"));
    }
    engine.handshake(&client_hello, &server_hello)?;

    // The encrypted flight, as received, without decrypting.
    let mut flight_records = vec![raw(&read_record(stream).map_err(tls)?)];
    while more_within(stream, timing.flight_idle)? {
        flight_records.push(raw(&read_record(stream).map_err(tls)?));
    }
    let flight = engine.server_flight(&flight_records)?;

    // Client Finished under the opened CHTS.
    let chts = TrafficKeys::new(suite, flight.secrets.client.clone()).map_err(tls)?;
    let verify = finished_verify_data(suite, &flight.secrets.client, &flight.transcript).map_err(tls)?;
    let fin = seal_record(&RecordAead::new(suite, &chts.key).map_err(tls)?, &chts.iv, 0, CONTENT_HANDSHAKE, &handshake_message(HS_FINISHED, &verify))
        .map_err(tls)?;
    write_plain_record(stream, CONTENT_CHANGE_CIPHER_SPEC, &[1]).map_err(tls)?;
    std::io::Write::write_all(stream, &fin.encode()).map_err(|_| MpcError::Malformed("socket"))?;

    engine.application_keys()?;
    let request_record = engine.encrypt_request(request, private)?;
    std::io::Write::write_all(stream, &request_record).map_err(|_| MpcError::Malformed("socket"))?;

    // The response, as ciphertext, until the server closes or falls silent.
    let mut response_records = Vec::new();
    if more_within(stream, timing.first_byte)? {
        loop {
            match read_record(stream) {
                Ok(r) => response_records.push(raw(&r)),
                Err(pqtlsn_tls::Error::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(tls(e)),
            }
            if !more_within(stream, timing.response_idle)? {
                break;
            }
        }
    }
    let resp_commit = engine.response(&response_records)?;
    let statement = Statement {
        group: engine.group(),
        suite: engine.suite(),
        server_cert_digest: flight.server_cert_digest,
        req_commit: engine.request_commitment(),
        resp_ciphertext_commit: resp_commit,
    };
    let release = engine.commit_and_release(&statement)?;
    let response_plaintext = decrypt_response(suite, &release.server_application_traffic_secret, &response_records)?;
    Ok(Notarized {
        client_hello,
        server_hello,
        flight,
        request_records: vec![request_record],
        response_records,
        statement,
        release,
        response_plaintext,
    })
}

/// Decrypt committed server application records with the released secret: application data is
/// concatenated, post-handshake `NewSessionTicket`s are skipped, `close_notify` ends the stream.
pub fn decrypt_response(suite: TlsSuite, sats: &[u8], records: &[Vec<u8>]) -> Result<Vec<u8>> {
    let keys = TrafficKeys::new(suite, sats.to_vec()).map_err(tls)?;
    let aead = RecordAead::new(suite, &keys.key).map_err(tls)?;
    let mut seq = 0u64;
    let mut out = Vec::new();
    for raw in records {
        let record = pqtlsn_tls::flight::parse_record(raw).map_err(tls)?;
        if record.header.content_type == CONTENT_CHANGE_CIPHER_SPEC {
            continue;
        }
        let (content, ty) = open_record(&aead, &keys.iv, seq, &record).map_err(|_| MpcError::Refused("a committed response record does not decrypt"))?;
        seq += 1;
        match ty {
            CONTENT_APPLICATION_DATA => out.extend_from_slice(&content),
            CONTENT_HANDSHAKE => {}
            CONTENT_ALERT => break,
            _ => return Err(MpcError::Malformed("response record type")),
        }
    }
    Ok(out)
}
