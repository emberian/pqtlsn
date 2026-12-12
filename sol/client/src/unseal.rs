//! A sealed answer read by its recipient, off-chain ([`unseal`]).
//!
//! A sealed request (`account::request::ANSWER_SEALED`) concludes SEALED at the seat's release:
//! the program checked the seat's masked secret against the computation's commitment to it and
//! never read the response. Its prover sealed the pad on that secret to the request's recipient
//! (`account::request::SEALED_PAD`). The recipient opens the box with its Ed25519 seed, and then
//! checks everything the program would have, against what the chain holds: the pad and the
//! released masked secret make the secret the statement commits to (`SATS_COMMIT`), the buffer's
//! records are the ones committed (`RESP_COMMIT`), every record opens under that secret, and the
//! request's queries read the response with the program's own opener and extractor
//! (`pqtlsn_sol_program::open`), so the outcome is the one `Open` would have reached.
//!
//! A pad that does not make the committed secret is the prover's doing: the masked secret was
//! checked on-chain against the computation's commitment, so `masked xor pad` opens the SATS
//! commitment for the session's pad and no other ([`UnsealError::WrongPad`]).

use pqtlsn_crypto::tls13::CipherSuite;
use pqtlsn_sol_extract::{Extractor, Query};
use pqtlsn_sol_program::open::{OpenState, Outcome, Progress, Put, Readers};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_wire::Keccak;

/// What a sealed request opens to, for its recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsealed {
    /// `SATS_0`: the released masked secret xor the pad, which opens the statement's commitment.
    pub secret: [u8; 32],
    /// The outcome the program's `Open` would have reached on these records.
    pub outcome: Outcome,
    /// How many responses were read whole (of `account::request::N_REQUESTS`).
    pub responses: u32,
    /// For each response read whole, each query's result: its code (0: matched), the value's JSON
    /// type (0: a byte range) and its bytes, as the program passes them on.
    pub values: Vec<Vec<(u32, u8, Vec<u8>)>>,
    /// The response's application data, decrypted record by record (tickets skipped, a server
    /// `KeyUpdate` followed); `None` if the records are not a stream a TLS client reads to its end
    /// (an alert before the last record, a record of another type) or one the request's response
    /// check refuses (under `CHECK_CLOSE` no `close_notify` within the limit): [`Self::outcome`]
    /// says why.
    pub plaintext: Option<Vec<u8>>,
    /// Whether the last record is the server's `close_notify`.
    pub close_notify: bool,
}

/// Why a sealed request does not open, or not to an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnsealError {
    /// Not a request account, or not one this client reads.
    Malformed(&'static str),
    /// Not a sealed request concluded by its release (its answer byte, its state).
    NotSealed { answer: u8, state: &'static str },
    /// The box does not open with this key: another recipient's, or not a box of this request,
    /// instance and statement.
    WrongKey,
    /// The box opens, and the pad in it does not make the committed secret with the released
    /// masked secret: the pad the prover sealed is not the session's. The masked secret opened the
    /// computation's commitment on-chain, so the evidence is the account's `MASKED`,
    /// `MASKED_COMMIT` and `SATS_COMMIT` with this pad.
    WrongPad { pad: [u8; 32] },
    /// The request's buffer is gone: anyone closes it once the request is settled, and its records
    /// are then only in the transactions that wrote them.
    BufferGone,
    /// The bytes given are not the records the request committed (`RESP_COMMIT`).
    RecordsNotCommitted,
    /// A committed record fails its tag under the committed secret: the outcome the program would
    /// have reached (`NO_ANSWER` with a bad-tag fault, or under the check `FAULTED`).
    TagFails { outcome: Outcome },
}

impl std::fmt::Display for UnsealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "not a request this client reads: {why}"),
            Self::NotSealed { answer, state } => write!(f, "not a sealed answer concluded by its release (answer byte {answer}, state {state})"),
            Self::WrongKey => f.write_str("the sealed pad does not open with this key: it is sealed to another recipient (or is not this request's)"),
            Self::WrongPad { pad } => write!(
                f,
                "WRONG PAD: the box opens, but its pad {} with the released masked secret does not make the secret the statement commits to; the masked secret was checked on-chain against the computation's commitment, so the pad the prover sealed is not the session's (evidence: the account's MASKED, MASKED_COMMIT and SATS_COMMIT with this pad)",
                pqtlsn_crypto::hex(pad)
            ),
            Self::BufferGone => f.write_str(
                "the request's buffer is closed (anyone closes it once the request is settled): its records are only in the transactions that wrote them",
            ),
            Self::RecordsNotCommitted => f.write_str("the records given do not hash to the response commitment the request recorded"),
            Self::TagFails { outcome } => write!(f, "a committed record fails its tag under the committed secret (the program would conclude {outcome:?})"),
        }
    }
}

/// SHA-256 for the program's opener and a results account's address
/// (`account::request::results_address`), on the host.
pub(crate) struct SolSha;
impl pqtlsn_sbf_crypto::hkdf::Sha256 for SolSha {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut s = pqtlsn_crypto::sha2::Sha256::new();
        for p in parts {
            s.update(p);
        }
        s.finalize()
    }
}

fn arr<const N: usize>(d: &[u8], at: usize) -> Result<[u8; N], UnsealError> {
    d.get(at..at + N).and_then(|b| b.try_into().ok()).ok_or(UnsealError::Malformed("too short"))
}

/// Open the sealed request at `request` of the program `program` for its recipient, whose Ed25519
/// seed (the first 32 bytes of its Solana keypair) is `seed`: `data` is the request account,
/// `records` its buffer's records (the buffer's bytes from `account::request::BUFFER_RECORDS`).
/// Checked in this order, each a distinct [`UnsealError`]: a sealed request concluded SEALED; the
/// box opens with this key under this request, its instance and its statement digest; the masked
/// secret xor the pad opens the SATS commitment; the records hash to `R`; every record opens; then
/// the queries are read as the program's `Open` reads them.
///
/// # Errors
///
/// The first check that fails.
pub fn unseal(program: &[u8; 32], request: &[u8; 32], data: &[u8], records: &[u8], seed: &[u8; 32]) -> Result<Unsealed, UnsealError> {
    if !rq::is_request(data) {
        return Err(UnsealError::Malformed("not a request account"));
    }
    let (answer, state) = (data[rq::ANSWER], data[rq::STATE]);
    if answer != rq::ANSWER_SEALED || state != rq::SEALED {
        return Err(UnsealError::NotSealed { answer, state: rq::state_name(state) });
    }
    let instance = u64::from_le_bytes(arr(data, rq::CREATED_SLOT)?);
    let digest: [u8; 32] = arr(data, rq::STATEMENT_DIGEST)?;
    let sealed_pad: [u8; rq::SEALED_PAD_LEN] = arr(data, rq::SEALED_PAD)?;
    let pad = pqtlsn_sol_seat::chain::open_sealed_pad(program, request, instance, seed, &digest, &sealed_pad).ok_or(UnsealError::WrongKey)?;
    let masked: [u8; 32] = arr(data, rq::MASKED)?;
    let secret = pqtlsn_sol_wire::release::open(&pqtlsn_crypto::keccak::Keccak256, &masked, &pad, &arr(data, rq::SATS_COMMIT)?)
        .ok_or(UnsealError::WrongPad { pad })?;
    if pqtlsn_crypto::keccak::Keccak256.hash(records) != arr::<32>(data, rq::RESP_COMMIT)? {
        return Err(UnsealError::RecordsNotCommitted);
    }
    let n_records = pqtlsn_wire::records::tile(records).ok_or(UnsealError::RecordsNotCommitted)?;
    let (outcome, responses, values) = open_as_the_program(data, records, n_records, &secret)?;
    let bad_tag = match outcome {
        Outcome::NoAnswer(code) => code == 0x100 | pqtlsn_sol_program::open::fault::BAD_TAG,
        Outcome::Faulted(code) => code & 0xff == pqtlsn_wire::check::BAD_TAG,
        _ => false,
    };
    if bad_tag {
        return Err(UnsealError::TagFails { outcome });
    }
    let suite = match data[rq::SUITE] {
        rq::SUITE_AES_128_GCM => CipherSuite::Aes128GcmSha256,
        rq::SUITE_CHACHA20_POLY1305 => CipherSuite::ChaCha20Poly1305Sha256,
        _ => return Err(UnsealError::Malformed("a suite the program does not open")),
    };
    let list = split(records);
    // Read by the request's response check at its limit crossing, as `open_as_the_program` read it.
    let check = pqtlsn_wire::table::Check::from_byte(data[rq::CHECK]).ok_or(UnsealError::Malformed("a response check the program does not run"))?;
    let opened = pqtlsn_mpc::notarize::decrypt_response(suite, &secret, &list, check, data[rq::OVER] != 0).ok();
    Ok(Unsealed {
        secret,
        outcome,
        responses,
        values,
        close_notify: opened.as_ref().is_some_and(|o| o.close_notify),
        plaintext: opened.map(|o| o.plaintext),
    })
}

/// The records of a buffer `pqtlsn_wire::records::tile` took, one by one.
fn split(records: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(h) = records.get(at + 3..at + 5) {
        let n = 5 + usize::from(u16::from_be_bytes([h[0], h[1]]));
        out.push(records[at..at + n].to_vec());
        at += n;
    }
    out
}

/// What the program's `Open` concludes on `records` under `secret` for the request `data`, with
/// its queries, check, request count and limit crossing: the outcome, the responses read whole
/// and each one's query results.
#[allow(clippy::type_complexity)]
fn open_as_the_program(
    data: &[u8],
    records: &[u8],
    n_records: u32,
    secret: &[u8; 32],
) -> Result<(Outcome, u32, Vec<Vec<(u32, u8, Vec<u8>)>>), UnsealError> {
    let n = usize::from(data[rq::N_QUERIES]);
    let requests = u32::from(data[rq::N_REQUESTS]);
    if !(1..=rq::MAX_QUERIES).contains(&n) || requests == 0 {
        return Err(UnsealError::Malformed("its counts of queries and requests"));
    }
    let queries = (0..n)
        .map(|k| data.get(rq::QUERY + k * rq::QUERY_STRIDE..rq::QUERY + k * rq::QUERY_STRIDE + rq::QUERY_SIZE).and_then(|b| Query::decode(b).ok()))
        .collect::<Option<Vec<Query>>>()
        .ok_or(UnsealError::Malformed("a query this client does not read"))?;
    let (mut ext, mut spec) = (vec![Extractor::new(); n], vec![Extractor::new(); n]);
    let mut x = Readers { queries: &queries, ext: &mut ext, spec: &mut spec, requests };
    let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).ok_or(UnsealError::Malformed("the opener's state"))?;
    if !st.reveal(&SolSha, &mut x, secret, data[rq::SUITE]) {
        return Err(UnsealError::Malformed("a suite the program does not open"));
    }
    let mut values = vec![vec![(0u32, 0u8, Vec::new()); n]; requests as usize];
    let (check, over) = (data[rq::CHECK], data[rq::OVER] != 0);
    let outcome = loop {
        let put = |p: Put<'_>| {
            if let Put::Query { response, k, result } = p {
                if let Some(v) = values.get_mut(response as usize).and_then(|r| r.get_mut(k)) {
                    *v = (result.code, result.kind, result.value.to_vec());
                }
            }
        };
        match st.open(&SolSha, &mut x, records, n_records, u32::MAX, check, over, put) {
            Ok(Progress::Done(o)) => break o,
            Ok(Progress::More) => {}
            Err(_) => return Err(UnsealError::Malformed("records the program's opener refuses")),
        }
    };
    let whole = st.responses();
    values.truncate(whole as usize);
    Ok((outcome, whole, values))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_extract::{Seg, TYPE_NUMBER};

    const PROGRAM: [u8; 32] = [0x50; 32];
    const REQUEST: [u8; 32] = [0x52; 32];
    const INSTANCE: u64 = 77;
    const DIGEST: [u8; 32] = [0xd1; 32];
    const RECIPIENT_SEED: [u8; 32] = [0x11; 32];
    const RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"data\":{\"price\":42}}";

    fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
        pqtlsn_sol_seat::soltx::Keypair::from_seed(seed).address()
    }

    /// A sealed request as the program leaves it at its release: records sealed under `sats`,
    /// `masked = sats xor pad`, the box of `boxed` sealed to the recipient's key. The buffer's
    /// records with it.
    fn sealed(sats: [u8; 32], pad: [u8; 32], boxed: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let mut spec = crate::canned::Spec::new(RESPONSE);
        spec.close_notify = true;
        let records = crate::canned::records(&spec, &sats).concat();
        let q = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap();
        let mut d = vec![0u8; pqtlsn_sol_program::tail::len(1, 1)];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::SEALED;
        d[rq::ANSWER] = rq::ANSWER_SEALED;
        d[rq::N_QUERIES] = 1;
        d[rq::N_REQUESTS] = 1;
        d[rq::SUITE] = rq::SUITE_CHACHA20_POLY1305;
        d[rq::CREATED_SLOT..rq::CREATED_SLOT + 8].copy_from_slice(&INSTANCE.to_le_bytes());
        d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32].copy_from_slice(&DIGEST);
        let h = pqtlsn_crypto::keccak::Keccak256;
        d[rq::SATS_COMMIT..rq::SATS_COMMIT + 32].copy_from_slice(&pqtlsn_wire::digest::sats_commitment(&h, &sats));
        let masked: [u8; 32] = core::array::from_fn(|i| sats[i] ^ pad[i]);
        d[rq::MASKED_COMMIT..rq::MASKED_COMMIT + 32].copy_from_slice(&pqtlsn_wire::digest::masked_commitment(&h, &masked));
        d[rq::MASKED..rq::MASKED + 32].copy_from_slice(&masked);
        d[rq::RESP_COMMIT..rq::RESP_COMMIT + 32].copy_from_slice(&h.hash(&records));
        let recipient = ed25519_public(&RECIPIENT_SEED);
        d[rq::RECIPIENT..rq::RECIPIENT + 32].copy_from_slice(&recipient);
        let b = pqtlsn_sol_seat::chain::seal_pad(&PROGRAM, &REQUEST, INSTANCE, &recipient, &DIGEST, &boxed).unwrap();
        d[rq::SEALED_PAD..rq::SEALED_PAD + rq::SEALED_PAD_LEN].copy_from_slice(&b);
        d[rq::QUERY..rq::QUERY + rq::QUERY_SIZE].copy_from_slice(&q.encode());
        (d, records)
    }

    /// The recipient's key unseals the response and the query's value, as the program would have
    /// fulfilled it; no other key opens the box; the pad appears nowhere in the account.
    #[test]
    fn a_sealed_answer_opens_for_its_recipient_and_no_other() {
        let (sats, pad) = ([0x33; 32], [0x9c; 32]);
        let (d, records) = sealed(sats, pad, pad);
        let u = unseal(&PROGRAM, &REQUEST, &d, &records, &RECIPIENT_SEED).unwrap();
        assert_eq!(u.secret, sats);
        assert!(matches!(u.outcome, Outcome::Fulfilled { .. }), "{:?}", u.outcome);
        assert_eq!((u.responses, &u.values[0][0].2[..]), (1, &b"42"[..]));
        assert_eq!(u.plaintext.as_deref(), Some(RESPONSE));
        assert!(u.close_notify);
        assert_eq!(unseal(&PROGRAM, &REQUEST, &d, &records, &[0x12; 32]), Err(UnsealError::WrongKey));
        // Not this request's box, nor this instance's.
        assert_eq!(unseal(&PROGRAM, &[0x53; 32], &d, &records, &RECIPIENT_SEED), Err(UnsealError::WrongKey));
        assert!(!d.windows(32).any(|w| w == pad), "the pad is nowhere in the account");
        assert!(!d.windows(32).any(|w| w == sats), "nor the secret");
    }

    /// A box of another pad opens, and is caught as the prover's wrong pad against the on-chain
    /// commitments; other records, a request still committed, a public request are refused.
    #[test]
    fn a_wrong_sealed_pad_and_other_records_are_caught() {
        let (sats, pad, other) = ([0x33; 32], [0x9c; 32], [0x9d; 32]);
        let (d, records) = sealed(sats, pad, other);
        assert_eq!(unseal(&PROGRAM, &REQUEST, &d, &records, &RECIPIENT_SEED), Err(UnsealError::WrongPad { pad: other }));
        let (d, mut records) = sealed(sats, pad, pad);
        *records.last_mut().unwrap() ^= 1;
        assert_eq!(unseal(&PROGRAM, &REQUEST, &d, &records, &RECIPIENT_SEED), Err(UnsealError::RecordsNotCommitted));
        let mut committed = d.clone();
        committed[rq::STATE] = rq::COMMITTED;
        assert!(matches!(unseal(&PROGRAM, &REQUEST, &committed, &records, &RECIPIENT_SEED), Err(UnsealError::NotSealed { .. })));
        let mut public = d;
        public[rq::ANSWER] = rq::ANSWER_PUBLIC;
        assert!(matches!(unseal(&PROGRAM, &REQUEST, &public, &records, &RECIPIENT_SEED), Err(UnsealError::NotSealed { .. })));
    }

    /// Records the prover committed under another secret: every tag fails, and the recipient is
    /// told so with the outcome the program would have reached.
    #[test]
    fn records_under_another_secret_fail_their_tags() {
        let (sats, pad) = ([0x33; 32], [0x9c; 32]);
        let (mut d, _) = sealed(sats, pad, pad);
        let mut spec = crate::canned::Spec::new(RESPONSE);
        spec.close_notify = true;
        let records = crate::canned::records(&spec, &[0x44; 32]).concat();
        d[rq::RESP_COMMIT..rq::RESP_COMMIT + 32].copy_from_slice(&pqtlsn_crypto::keccak::Keccak256.hash(&records));
        assert!(matches!(unseal(&PROGRAM, &REQUEST, &d, &records, &RECIPIENT_SEED), Err(UnsealError::TagFails { .. })));
    }
}
