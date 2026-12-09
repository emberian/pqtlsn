//! A complete TLS 1.3 `TLS_CHACHA20_POLY1305_SHA256` response under a chosen server application
//! traffic secret, as a server would send it: optional `NewSessionTicket` records first, the HTTP
//! response split into records of a chosen size, an optional `KeyUpdate`, an optional
//! `close_notify`. Records are sealed with `pqtlsn-crypto`'s ChaCha20-Poly1305 and keyed with its
//! RFC 8446 key schedule, independently of the program's own code.

use pqtlsn_crypto::{aead, kdf::HashAlg, keccak::Keccak256, tls13};
use pqtlsn_sol_wire::digest;
use pqtlsn_sol_wire::records::buffer_commitment;
use pqtlsn_sol_wire::statement::{Release, Statement, ENGINE_AUTHENTICATED_SHARED};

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
}

impl Spec {
    pub fn new(response: &[u8]) -> Self {
        Self { response: response.to_vec(), record_size: 1 << 14, tickets: 0, key_update_after: None, padding: 0, close_notify: false }
    }
}

/// A sealed record: `header || ciphertext || tag`.
pub fn seal(secret: &[u8], seq: u64, content: &[u8], ctype: u8, padding: usize) -> Vec<u8> {
    let (key, iv) = tls13::traffic_keys(HashAlg::Sha256, secret, 32);
    let mut inner = content.to_vec();
    inner.push(ctype);
    inner.extend(std::iter::repeat_n(0u8, padding));
    let header = tls13::record_aad(inner.len() + 16);
    let key: [u8; 32] = key.try_into().expect("32-byte key");
    let mut rec = header.to_vec();
    rec.extend(aead::chacha20_poly1305_seal(&key, &tls13::record_nonce(&iv, seq), &header, &inner));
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
    /// The prover's pad on the secret and the salt of its commitment (a function of the secret,
    /// so a test's values are stable).
    pub pad: [u8; 32],
    pub salt: [u8; 32],
    pub statement: Statement,
    pub records: Vec<Vec<u8>>,
    /// `Keccak-256` of the records concatenated: what `Seal` fixes over the uploaded buffer.
    pub resp_commit: [u8; 32],
}

impl Session {
    /// The records as the wire carried them, concatenated: the buffer the prover uploads.
    #[must_use]
    pub fn buffer(&self) -> Vec<u8> {
        self.records.concat()
    }
}

/// Fields of the chain profile a statement must carry.
#[derive(Clone, Copy, Debug)]
pub struct Context {
    pub program_id: [u8; 32],
    pub genesis: [u8; 32],
    pub request_account: [u8; 32],
    pub submitter: [u8; 32],
    pub server_id: [u8; 32],
    pub template: [u8; 32],
    pub seats: u8,
    pub threshold: u8,
    pub time_unix: u64,
}

pub fn session(ctx: &Context, sats: [u8; 32], sid: [u8; 32], records: Vec<Vec<u8>>) -> Session {
    use pqtlsn_sol_wire::Keccak;
    let resp_commit = buffer_commitment(&Keccak256, &records.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let _ = sid;
    let pad = Keccak256.hashv(&[b"canned/pad", &sats]);
    let salt = Keccak256.hashv(&[b"canned/salt", &sats]);
    let statement = Statement {
        program_id: ctx.program_id,
        genesis: ctx.genesis,
        sid,
        request_account: ctx.request_account,
        group: 0x0202,
        suite: 0x1303,
        engine: ENGINE_AUTHENTICATED_SHARED,
        binding: 0,
        split: 0,
        seats: ctx.seats,
        threshold: ctx.threshold,
        release: Release::ChainOrdered,
        time_unix: ctx.time_unix,
        server_id: ctx.server_id,
        transcript_id: [0x11; 32],
        sats_commit: digest::sats_commitment(&Keccak256, &sats),
        template: ctx.template,
        req_commit: [0x22; 32],
        resp_commit: [0; 32],
        share_root: [0x33; 32],
        submitter: ctx.submitter,
        pad_commit: digest::pad_commitment(&Keccak256, &pad, &salt),
        seat_keys: [0x44; 32],
    };
    Session { sats, pad, salt, statement, records, resp_commit }
}

impl Session {
    /// The seats' Shamir shares of `secret xor pad` for `n` seats, any `t` reconstructing
    /// (GF(2^8), bytewise, seat `k` at `k + 1`, as the application stage deals them); the
    /// coefficients are a function of the secret, so a test's shares are stable.
    pub fn shares(&self, n: usize, t: usize) -> Vec<[u8; 32]> {
        use pqtlsn_sol_wire::Keccak;
        let coeffs: Vec<[u8; 32]> = (1..t).map(|j| Keccak256.hashv(&[b"canned/coeff", &self.sats, &[j as u8]])).collect();
        let mut padded = self.sats;
        padded.iter_mut().zip(&self.pad).for_each(|(s, p)| *s ^= p);
        let mut out = vec![[0u8; 32]; n];
        pqtlsn_sol_wire::release::share(&padded, &coeffs, &mut out);
        out
    }
}
