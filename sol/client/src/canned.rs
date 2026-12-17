//! A complete TLS 1.3 response under a chosen server application traffic secret and one of the
//! suites the program opens (`TLS_CHACHA20_POLY1305_SHA256` unless a test says otherwise, or
//! `TLS_AES_128_GCM_SHA256`), as a server would send it: optional `NewSessionTicket` records
//! first, the HTTP response split into records of a chosen size, an optional `KeyUpdate`, an
//! optional `close_notify`. Records are sealed with `pqtlsn-crypto`'s AEADs and keyed with its
//! RFC 8446 key schedule, independently of the program's own code.

use pqtlsn_crypto::{aead, kdf::HashAlg, keccak::Keccak256, tls13};
use pqtlsn_wire::digest;
use pqtlsn_wire::records::buffer_commitment;
use pqtlsn_wire::statement::{Core, Release, Shared, Statement, ENGINE_AUTHENTICATED};
pub use pqtlsn_wire::table::Suite;

/// What the server sends after the handshake.
#[derive(Clone, Debug)]
pub struct Spec {
    /// The HTTP/1.1 response bytes.
    pub response: Vec<u8>,
    /// Plaintext bytes of the response per record.
    pub record_size: usize,
    /// `NewSessionTicket` records before the response.
    pub tickets: usize,
    /// A `KeyUpdate` after this many response records.
    pub key_update_after: Option<usize>,
    /// Zero padding added to each response record's inner plaintext.
    pub padding: usize,
    pub close_notify: bool,
    /// `Suite::ChaCha20Poly1305Sha256` or `Suite::Aes128GcmSha256`.
    pub suite: Suite,
}

impl Spec {
    pub fn new(response: &[u8]) -> Self {
        Self {
            response: response.to_vec(),
            record_size: 1 << 14,
            tickets: 0,
            key_update_after: None,
            padding: 0,
            close_notify: false,
            suite: Suite::ChaCha20Poly1305Sha256,
        }
    }
}

/// A record sealed under ChaCha20-Poly1305: `header || ciphertext || tag`.
pub fn seal(secret: &[u8], seq: u64, content: &[u8], ctype: u8, padding: usize) -> Vec<u8> {
    seal_with(Suite::ChaCha20Poly1305Sha256, secret, seq, content, ctype, padding)
}

/// A record sealed under `suite` (a SHA-256 suite).
///
/// # Panics
///
/// Under `TLS_AES_256_GCM_SHA384`, which the program does not open.
pub fn seal_with(suite: Suite, secret: &[u8], seq: u64, content: &[u8], ctype: u8, padding: usize) -> Vec<u8> {
    let alg = match suite {
        Suite::ChaCha20Poly1305Sha256 => aead::AeadAlg::ChaCha20Poly1305,
        Suite::Aes128GcmSha256 => aead::AeadAlg::Aes128Gcm,
        Suite::Aes256GcmSha384 => panic!("the program opens no SHA-384 suite"),
    };
    let (key, iv) = tls13::traffic_keys(HashAlg::Sha256, secret, alg.key_len());
    let mut inner = content.to_vec();
    inner.push(ctype);
    inner.extend(std::iter::repeat_n(0u8, padding));
    let header = tls13::record_aad(inner.len() + 16);
    let mut rec = header.to_vec();
    rec.extend(aead::seal(alg, &key, &tls13::record_nonce(&iv, seq), &header, &inner));
    rec
}

/// A plausible `NewSessionTicket` message (type 4).
pub fn ticket(n: u8) -> Vec<u8> {
    let mut body = vec![0, 0, 0x1c, 0x20, 1, 2, 3, n, 1, n];
    body.extend((n as u16 + 100).to_be_bytes());
    body.extend(vec![0xab; 100 + n as usize]);
    body.extend([0, 0]);
    let mut m = vec![4];
    m.extend(&(body.len() as u32).to_be_bytes()[1..]);
    m.extend(body);
    m
}

/// The records of `spec` under `sats`.
pub fn records(spec: &Spec, sats: &[u8; 32]) -> Vec<Vec<u8>> {
    let mut secret = sats.to_vec();
    let mut seq = 0u64;
    let mut out = Vec::new();
    let seal = |secret: &[u8], seq, content: &[u8], ctype, padding| seal_with(spec.suite, secret, seq, content, ctype, padding);
    for t in 0..spec.tickets {
        out.push(seal(&secret, seq, &ticket(t as u8), 22, 0));
        seq += 1;
    }
    for (i, piece) in spec.response.chunks(spec.record_size.max(1)).enumerate() {
        out.push(seal(&secret, seq, piece, 23, spec.padding));
        seq += 1;
        if spec.key_update_after == Some(i + 1) {
            out.push(seal(&secret, seq, &[24, 0, 0, 1, 0], 22, 0));
            secret = pqtlsn_crypto::kdf::hkdf_expand_label(HashAlg::Sha256, &secret, "traffic upd", &[], 32);
            seq = 0;
        }
    }
    if spec.close_notify {
        out.push(seal(&secret, seq, &[1, 0], 21, 0));
    }
    out
}

/// A session ready to post: the statement the seats sign, the response commitment, the records.
#[derive(Clone)]
pub struct Session {
    pub sats: [u8; 32],
    /// The prover's pad on the secret and the salt of its commitment, and the seat's release token
    /// (each a function of the secret, so a test's values are stable).
    pub pad: [u8; 32],
    pub salt: [u8; 32],
    pub token: [u8; 32],
    /// The session's `pqtlsn/statement`: a shared handshake with deferred release (kind 2).
    pub statement: Shared,
    pub records: Vec<Vec<u8>>,
    /// `Keccak-256` of the records concatenated: what `Commit` fixes over the uploaded buffer.
    pub resp_commit: [u8; 32],
}

impl Session {
    /// The records as the wire carried them, concatenated: the buffer the prover uploads.
    #[must_use]
    pub fn buffer(&self) -> Vec<u8> {
        self.records.concat()
    }

    /// The statement's bytes, as `Commit` carries them.
    #[must_use]
    pub fn statement_bytes(&self) -> Vec<u8> {
        Statement::Shared(self.statement).to_bytes().to_vec()
    }

    /// Keccak-256 of [`Session::statement_bytes`]: what the seat's endorsement names.
    #[must_use]
    pub fn statement_digest(&self) -> [u8; 32] {
        Statement::Shared(self.statement).digest(&Keccak256)
    }
}

/// What a statement for a request must name: its context's parts
/// ([`pqtlsn_sol_wire::context::context`]), the server and template the request pins, and the time.
#[derive(Clone, Copy, Debug)]
pub struct Context {
    pub program_id: [u8; 32],
    pub genesis: [u8; 32],
    pub request_account: [u8; 32],
    pub submitter: [u8; 32],
    /// The seat that serves the session: one the request lists.
    pub seat: [u8; 32],
    pub server_id: [u8; 32],
    pub template: [u8; 32],
    pub time_unix: u64,
}

pub fn session(ctx: &Context, sats: [u8; 32], sid: [u8; 32], records: Vec<Vec<u8>>) -> Session {
    use pqtlsn_wire::Keccak;
    let resp_commit = buffer_commitment(&Keccak256, &records.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let pad = Keccak256.hashv(&[b"canned/pad", &sats]);
    let salt = Keccak256.hashv(&[b"canned/salt", &sats]);
    let token = Keccak256.hashv(&[b"canned/token", &sats]);
    let statement = Shared {
        core: Core {
            sid,
            context: pqtlsn_sol_wire::context::context(&Keccak256, &ctx.program_id, &ctx.genesis, &ctx.request_account, &ctx.submitter, &ctx.seat),
            time_unix: ctx.time_unix,
            group: 0x0202,
            suite: 0x1303,
            server_id: ctx.server_id,
            template: ctx.template,
            req_commit: [0x22; 32],
            sats_commit: digest::sats_commitment(&Keccak256, &sats),
            cats_commit: digest::cats_commitment(&Keccak256, &Keccak256.hashv(&[b"canned/cats", &sats])),
            seat_keys: [0x44; 32],
            share_root: [0x33; 32],
        },
        engine: ENGINE_AUTHENTICATED,
        binding: 0,
        split: 0,
        seats: 1,
        threshold: 1,
        transcript_id: [0x11; 32],
        release: Release::Deferred { pad_commit: digest::pad_commitment(&Keccak256, &pad, &salt) },
    };
    Session { sats, pad, salt, token, statement, records, resp_commit }
}

impl Session {
    /// What the serving `seat` signs for this session of instance `instance` of `request` (its
    /// `CREATED_SLOT`) at its attempt `attempt` (its `ATTEMPT`) before the commitment, bounded by
    /// `commit_by`: the statement's digest, the records' `R` and the lock of [`Session::token`].
    #[must_use]
    pub fn endorsement(
        &self,
        program_id: [u8; 32],
        request: [u8; 32],
        instance: u64,
        attempt: u32,
        seat: [u8; 32],
        commit_by: u64,
    ) -> pqtlsn_sol_wire::release::Endorsement {
        pqtlsn_sol_wire::release::Endorsement {
            program_id,
            request,
            instance,
            attempt,
            seat,
            statement_digest: self.statement_digest(),
            resp_commit: self.resp_commit,
            lock: pqtlsn_sol_wire::release::lock(&Keccak256, &self.token),
            commit_by,
        }
    }

    /// The seat's masked secret, `secret xor pad`, as the application stage gives it to the seat.
    #[must_use]
    pub fn masked(&self) -> [u8; 32] {
        let mut m = self.sats;
        m.iter_mut().zip(&self.pad).for_each(|(s, p)| *s ^= p);
        m
    }
}
