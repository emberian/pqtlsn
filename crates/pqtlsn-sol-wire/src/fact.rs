//! A FACT outcome: a request whose disclosure policy is "fact" concludes with a predicate of one
//! field of the response, proved to the seat, and never with the response itself. No secret is
//! released and nothing is decrypted on-chain.
//!
//! The request fixes the predicate and its constant ([`FactPolicy`], in the request account, so
//! every consumer reads it). After its commitment the submitter, and only the submitter, posts the
//! claimed output ([`FactBody`]: the policy and one output byte); the program stores
//! [`FactBody::digest`]. The seat's [`FactRelease`] signs that digest together with the request,
//! the statement digest and the response commitment it read, and the program takes a release only
//! if its digest is the one the submitter posted. So a false fact needs the submitter **and** the
//! seat, as a false answer does; the seat alone, even a counterparty's, cannot conclude anything
//! the submitter did not post, and a release signed for one commitment or one output is worthless
//! for another.
//!
//! # Whom a fact is about
//!
//! What the seat checks is that the server named in the request answered the template, and that
//! the member at the pointer satisfies the predicate. Which account the template addresses is
//! decided by the credential inside it, which is private. So a fact **without a subject** is about
//! the holder of the credential in the template, not about the requester ([`about`]). A policy with
//! the subject flag ([`FactPolicy::subject`]) asks a second query, a member of the same JSON object
//! that names the account, disclosed in full: the submitter posts it with the output and the
//! response's `Date` ([`FactBody`]), the seat signs only if they are what it read from the
//! response, and the program stores the subject as result row 1 and the date as `RESULT_DATE`.

use crate::Keccak;

/// The value at the pointer, a nonnegative decimal integer, is at least the constant.
pub const AT_LEAST: u8 = 1;
/// ... at most the constant.
pub const AT_MOST: u8 = 2;
/// ... equals the constant.
pub const EQUALS: u8 = 3;
/// The value at the pointer, a JSON string without escapes of at most [`MAX_STRING`] bytes, has
/// the constant as its Keccak-256 (legacy `0x01` padding, `sol_keccak256`). An assertion: the
/// proof exists only when it holds, so its output is always 1.
pub const KECCAK256: u8 = 4;

/// Most digits of a decimal constant or value.
pub const MAX_DIGITS: usize = 20;
/// Most bytes of a hashed string value (one Keccak-f block).
pub const MAX_STRING: usize = 134;
/// Most bytes of a subject (the extractor's longest value).
pub const MAX_SUBJECT: usize = 128;
/// In the policy's first byte, beside the predicate: query 1 is the subject.
pub const SUBJECT_FLAG: u8 = 0x80;

/// The answer's `RESULT_KIND` for a concluded fact; its value is the one output byte.
pub const KIND_FACT: u8 = 0x10;

// Instruction tags. (Tag 29, a fact release naming a seat index, is retired.)
/// `[submitter s, request w]` [`FactBody::post_bytes`]: the submitter's `PostFact`, the fact's
/// output.
pub const POST_FACT: u8 = 28;
/// `[payer s, request w, seat w]` `sig (868)`: the seat's `FactRelease`, its Everyday80 signature
/// over [`FactRelease::digest`]. Refused, as a `Release` is, for an attested seat whose
/// registration has lapsed (`crate::account::seat::ATTESTED_UNTIL`).
pub const FACT_RELEASE: u8 = 36;

/// Domains.
pub const BODY_DOMAIN: &[u8] = b"sol-pqtlsn/fact-body/v2";
pub const FACT_RELEASE_DOMAIN: &[u8] = b"sol-pqtlsn/fact-release/v2";

/// The predicate a request names, with its constant: decimal ASCII digits (no leading zero) for
/// [`AT_LEAST`], [`AT_MOST`], [`EQUALS`]; the 32-byte digest for [`KECCAK256`]. With `subject`,
/// the request has two queries and query 1 is the subject (encoded as [`SUBJECT_FLAG`] in the
/// first byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactPolicy {
    pub predicate: u8,
    pub len: u8,
    pub constant: [u8; 32],
    pub subject: bool,
}

/// [`FactPolicy::value_type`] of [`KECCAK256`]: the extractor's JSON string type.
pub const VALUE_STRING: u8 = 1;
/// [`FactPolicy::value_type`] of a decimal predicate: the extractor's JSON number type.
pub const VALUE_NUMBER: u8 = 2;

/// Length of [`FactPolicy::to_bytes`].
pub const POLICY_BYTES: usize = 2 + 32;

impl FactPolicy {
    /// A checked policy: `None` for an unknown predicate or a malformed constant.
    #[must_use]
    pub fn new(predicate: u8, constant: &[u8]) -> Option<Self> {
        let ok = match predicate {
            AT_LEAST | AT_MOST | EQUALS => {
                (1..=MAX_DIGITS).contains(&constant.len()) && constant.iter().all(u8::is_ascii_digit) && (constant.len() == 1 || constant[0] != b'0')
            }
            KECCAK256 => constant.len() == 32,
            _ => false,
        };
        if !ok {
            return None;
        }
        let mut c = [0u8; 32];
        c[..constant.len()].copy_from_slice(constant);
        Some(Self { predicate, len: constant.len() as u8, constant: c, subject: false })
    }

    /// The same policy with query 1 as its subject.
    #[must_use]
    pub const fn with_subject(self) -> Self {
        Self { subject: true, ..self }
    }

    /// The JSON type the value query (query 0) must select, as the extractor numbers its types
    /// (`pqtlsn_sol_extract::TYPE_NUMBER`, `TYPE_STRING`): a number for a decimal predicate, a
    /// string for [`KECCAK256`]. The fact protocol opens that token as written, so a request
    /// whose value query selects anything else can never be served (`CreateRequest` refuses it).
    #[must_use]
    pub const fn value_type(&self) -> u8 {
        if self.predicate == KECCAK256 {
            VALUE_STRING
        } else {
            VALUE_NUMBER
        }
    }

    /// How many queries a request under this policy asks: the value, and the subject if flagged.
    #[must_use]
    pub const fn n_queries(&self) -> u8 {
        if self.subject {
            2
        } else {
            1
        }
    }

    #[must_use]
    pub fn constant(&self) -> &[u8] {
        &self.constant[..usize::from(self.len).min(32)]
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; POLICY_BYTES] {
        let mut b = [0u8; POLICY_BYTES];
        b[0] = self.predicate | if self.subject { SUBJECT_FLAG } else { 0 };
        b[1] = self.len;
        b[2..].copy_from_slice(&self.constant);
        b
    }

    /// The policy, checked as [`FactPolicy::new`] checks it (unused constant bytes must be zero).
    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != POLICY_BYTES {
            return None;
        }
        let len = usize::from(b[1]);
        let mut p = Self::new(b[0] & !SUBJECT_FLAG, b.get(2..2 + len)?)?;
        p.subject = b[0] & SUBJECT_FLAG != 0;
        (p.to_bytes() == *b).then_some(p)
    }
}

/// Whom a fact under `policy` is about, as every place that prints a fact says it.
#[must_use]
pub const fn about(policy: &FactPolicy) -> &'static str {
    if policy.subject {
        "about the subject named in the same JSON object (result row 1)"
    } else {
        "about the holder of the credential in the template, not bound to the requester"
    }
}

/// A fact's subject: the JSON type the extractor gave query 1's value (`pqtlsn_sol_extract`
/// `TYPE_*`) and its bytes as written; kind 0 and no bytes for a policy without a subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactSubject {
    pub kind: u8,
    pub len: u8,
    pub bytes: [u8; MAX_SUBJECT],
}

impl FactSubject {
    pub const NONE: Self = Self { kind: 0, len: 0, bytes: [0; MAX_SUBJECT] };

    /// `None` for kind 0, more than [`MAX_SUBJECT`] bytes, or no bytes.
    #[must_use]
    pub fn new(kind: u8, value: &[u8]) -> Option<Self> {
        if kind == 0 || value.is_empty() || value.len() > MAX_SUBJECT {
            return None;
        }
        let mut bytes = [0u8; MAX_SUBJECT];
        bytes[..value.len()].copy_from_slice(value);
        Some(Self { kind, len: value.len() as u8, bytes })
    }

    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len).min(MAX_SUBJECT)]
    }
}

/// A claimed fact: the request's policy, the output the submitter posts (1 or 0; always 1 for
/// [`KECCAK256`]), the subject (only under a policy with the subject flag) and the response's
/// `Date` as unix seconds (0 when it had none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactBody {
    pub policy: FactPolicy,
    pub output: u8,
    pub subject: FactSubject,
    pub date_unix: u64,
}

/// Length of [`FactBody::post_bytes`] before the subject's bytes.
pub const POST_HEAD: usize = 1 + 1 + 1 + 8;

impl FactBody {
    /// `None` unless the output is 0 or 1 (1 for an assertion) and a subject is present exactly
    /// when the policy has the subject flag.
    #[must_use]
    pub fn new(policy: FactPolicy, output: u8, subject: Option<FactSubject>, date_unix: u64) -> Option<Self> {
        let ok = output <= 1 && (policy.predicate != KECCAK256 || output == 1) && subject.is_some() == policy.subject;
        ok.then_some(Self { policy, output, subject: subject.unwrap_or(FactSubject::NONE), date_unix })
    }

    /// `Keccak-256(domain || policy (34) || output || subject kind || subject len || subject bytes
    /// || date_unix (8, LE))`.
    #[must_use]
    pub fn digest<H: Keccak>(&self, h: &H) -> [u8; 32] {
        h.hashv(&[
            BODY_DOMAIN,
            &self.policy.to_bytes(),
            &[self.output, self.subject.kind, self.subject.len],
            self.subject.value(),
            &self.date_unix.to_le_bytes(),
        ])
    }

    /// `PostFact` data: `output || subject kind || subject len || date_unix (8, LE) || subject
    /// bytes`. Returns the buffer and its length.
    #[must_use]
    pub fn post_bytes(&self) -> ([u8; POST_HEAD + MAX_SUBJECT], usize) {
        let mut b = [0u8; POST_HEAD + MAX_SUBJECT];
        b[0] = self.output;
        b[1] = self.subject.kind;
        b[2] = self.subject.len;
        b[3..11].copy_from_slice(&self.date_unix.to_le_bytes());
        let n = self.subject.value().len();
        b[POST_HEAD..POST_HEAD + n].copy_from_slice(self.subject.value());
        (b, POST_HEAD + n)
    }

    /// Parse `PostFact` data under the request's `policy`, checked as [`FactBody::new`] checks.
    #[must_use]
    pub fn from_post_bytes(policy: FactPolicy, d: &[u8]) -> Option<Self> {
        let (&[output, kind, len], rest) = d.split_first_chunk::<3>()?;
        let (date, value) = rest.split_first_chunk::<8>()?;
        if value.len() != usize::from(len) {
            return None;
        }
        let subject = if kind == 0 && len == 0 { None } else { Some(FactSubject::new(kind, value)?) };
        Self::new(policy, output, subject, u64::from_le_bytes(*date))
    }
}

/// A fact request's policy and the fact its submitter posted, as the request account `data` holds
/// them: the output from `FACT_POSTED`, under the subject flag the subject from result row 1 (the
/// post writes it), the date from `RESULT_DATE`; `None` for the fact before a post. `None` overall
/// for an account that is not a fact request, or whose posted fact is not its `FACT_DIGEST`. Only a
/// [`crate::account::request::FULFILLED`] request with [`KIND_FACT`] has a released fact. A request
/// of a retired layout ([`crate::account::request::layout`]) reads as one of the current: a fact
/// posted before an upgrade stays readable after it, as its answer does.
#[must_use]
pub fn posted<H: Keccak>(h: &H, data: &[u8]) -> Option<(FactPolicy, Option<FactBody>)> {
    use crate::account::request as rq;
    let l = rq::layout(data)?;
    let fields =
        [(rq::DISCLOSURE, 1), (rq::FACT_POLICY, POLICY_BYTES), (rq::FACT_POSTED, 1), (rq::RESULTS, 4), (rq::RESULT_DATE, 8), (rq::FACT_DIGEST, 32)];
    if !fields.iter().all(|&(at, width)| l.has(at, width)) || data[rq::DISCLOSURE] != rq::DISCLOSE_FACT {
        return None;
    }
    let policy = FactPolicy::from_bytes(data.get(rq::FACT_POLICY..rq::FACT_POLICY + POLICY_BYTES)?)?;
    let posted = *data.get(rq::FACT_POSTED)?;
    if posted == 0 {
        return Some((policy, None));
    }
    let subject = if policy.subject {
        let at = u32::from_le_bytes(data.get(rq::RESULTS..rq::RESULTS + 4)?.try_into().ok()?) as usize;
        let row = data.get(at..at.checked_add(rq::RESULT_ROW_LEN)?)?;
        Some(FactSubject::new(row[4], row.get(8..8 + usize::from(row[5]))?)?)
    } else {
        None
    };
    let date = u64::from_le_bytes(data.get(rq::RESULT_DATE..rq::RESULT_DATE + 8)?.try_into().ok()?);
    let body = FactBody::new(policy, posted - 1, subject, date)?;
    (body.digest(h)[..] == *data.get(rq::FACT_DIGEST..rq::FACT_DIGEST + 32)?).then_some((policy, Some(body)))
}

/// How a fact is printed: the predicate and constant, the output, whom it is about ([`about`]),
/// the subject (as text when it is UTF-8, else hex) and the response's `Date`.
impl core::fmt::Display for FactBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let p = &self.policy;
        let op = match p.predicate {
            AT_LEAST => ">=",
            AT_MOST => "<=",
            EQUALS => "==",
            _ => "keccak256 ==",
        };
        write!(f, "value {op} ")?;
        match core::str::from_utf8(p.constant()) {
            Ok(t) if p.predicate != KECCAK256 => write!(f, "{t}")?,
            _ => p.constant().iter().try_for_each(|b| write!(f, "{b:02x}"))?,
        }
        write!(f, ": {}, {}", if self.output == 1 { "true" } else { "false" }, about(p))?;
        if p.subject {
            match core::str::from_utf8(self.subject.value()) {
                Ok(t) => write!(f, ", subject {t:?}")?,
                Err(_) => {
                    write!(f, ", subject 0x")?;
                    self.subject.value().iter().try_for_each(|b| write!(f, "{b:02x}"))?;
                }
            }
        }
        write!(f, ", Date {} (unix; 0 = none)", self.date_unix)
    }
}

/// The seat's release of a fact: as [`crate::release::SeatRelease`] with the fact's digest in
/// place of the masked secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactRelease {
    pub program_id: [u8; 32],
    pub request: [u8; 32],
    pub statement_digest: [u8; 32],
    pub resp_commit: [u8; 32],
    pub n_records: u32,
    pub fact: [u8; 32],
}

/// Length of [`FactRelease::to_bytes`].
pub const FACT_RELEASE_BYTES: usize = 32 * 5 + 4;

impl FactRelease {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FACT_RELEASE_BYTES] {
        let mut b = [0u8; FACT_RELEASE_BYTES];
        b[..32].copy_from_slice(&self.program_id);
        b[32..64].copy_from_slice(&self.request);
        b[64..96].copy_from_slice(&self.statement_digest);
        b[96..128].copy_from_slice(&self.resp_commit);
        b[128..132].copy_from_slice(&self.n_records.to_le_bytes());
        b[132..].copy_from_slice(&self.fact);
        b
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != FACT_RELEASE_BYTES {
            return None;
        }
        let a = |i: usize| -> [u8; 32] { b[i..i + 32].try_into().expect("32 bytes") };
        Some(Self {
            program_id: a(0),
            request: a(32),
            statement_digest: a(64),
            resp_commit: a(96),
            n_records: u32::from_le_bytes(b[128..132].try_into().ok()?),
            fact: a(132),
        })
    }

    /// What the seat signs: `Keccak-256(domain || program_id || request || statement_digest ||
    /// resp_commit || n_records (4, LE) || fact)`.
    #[must_use]
    pub fn digest<H: Keccak>(&self, h: &H) -> [u8; 32] {
        h.hashv(&[
            FACT_RELEASE_DOMAIN,
            &self.program_id,
            &self.request,
            &self.statement_digest,
            &self.resp_commit,
            &self.n_records.to_le_bytes(),
            &self.fact,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    #[test]
    fn policies_are_checked_and_round_trip() {
        assert!(FactPolicy::new(AT_LEAST, b"1000").is_some());
        assert!(FactPolicy::new(AT_LEAST, b"0").is_some());
        assert!(FactPolicy::new(AT_LEAST, b"0100").is_none());
        assert!(FactPolicy::new(AT_LEAST, b"").is_none());
        assert!(FactPolicy::new(AT_LEAST, b"12a").is_none());
        assert!(FactPolicy::new(AT_LEAST, &[b'9'; 21]).is_none());
        assert!(FactPolicy::new(KECCAK256, &[7; 31]).is_none());
        assert!(FactPolicy::new(9, b"1").is_none());
        let p = FactPolicy::new(AT_MOST, b"42").unwrap();
        assert_eq!(FactPolicy::from_bytes(&p.to_bytes()), Some(p));
        let mut b = p.to_bytes();
        b[10] = 1; // a byte past the constant
        assert_eq!(FactPolicy::from_bytes(&b), None);
        assert!(FactBody::new(FactPolicy::new(KECCAK256, &[1; 32]).unwrap(), 0, None, 0).is_none());
        assert!(FactBody::new(p, 2, None, 0).is_none());
        // The subject flag round-trips and asks two queries; a subject only under it.
        let ps = p.with_subject();
        assert_eq!((p.n_queries(), ps.n_queries()), (1, 2));
        assert_eq!(FactPolicy::from_bytes(&ps.to_bytes()), Some(ps));
        assert_eq!(ps.to_bytes()[0], AT_MOST | SUBJECT_FLAG);
        let who = FactSubject::new(1, b"alice").unwrap();
        assert!(FactBody::new(ps, 1, None, 0).is_none(), "no subject under the flag");
        assert!(FactBody::new(p, 1, Some(who), 0).is_none(), "a subject without the flag");
        assert!(FactSubject::new(1, &[b'a'; MAX_SUBJECT + 1]).is_none());
        assert!(FactSubject::new(0, b"a").is_none());
        assert_ne!(about(&p), about(&ps));
    }

    #[test]
    fn a_posted_fact_round_trips_and_its_digest_binds_the_subject_and_date() {
        let p = FactPolicy::new(AT_LEAST, b"1000").unwrap().with_subject();
        let who = FactSubject::new(1, b"alice").unwrap();
        let body = FactBody::new(p, 1, Some(who), 1_765_000_000).unwrap();
        let (b, n) = body.post_bytes();
        assert_eq!(FactBody::from_post_bytes(p, &b[..n]), Some(body));
        assert_eq!(FactBody::from_post_bytes(p, &b[..n - 1]), None, "a short subject");
        assert_eq!(FactBody::from_post_bytes(FactPolicy { subject: false, ..p }, &b[..n]), None, "a subject the policy did not ask");
        let d = body.digest(&H);
        let other = FactBody { subject: FactSubject::new(1, b"mallory").unwrap(), ..body };
        assert_ne!(d, other.digest(&H));
        assert_ne!(d, FactBody { subject: FactSubject::new(2, b"alice").unwrap(), ..body }.digest(&H));
        assert_ne!(d, FactBody { date_unix: 1, ..body }.digest(&H));
        let plain = FactBody::new(FactPolicy { subject: false, ..p }, 1, None, 7).unwrap();
        let (b, n) = plain.post_bytes();
        assert_eq!(n, POST_HEAD);
        assert_eq!(FactBody::from_post_bytes(plain.policy, &b[..n]), Some(plain));
    }

    #[test]
    fn a_release_digest_binds_every_field() {
        let p = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        let yes = FactBody::new(p, 1, None, 0).unwrap().digest(&H);
        let no = FactBody::new(p, 0, None, 0).unwrap().digest(&H);
        assert_ne!(yes, no);
        let r = FactRelease { program_id: [1; 32], request: [2; 32], statement_digest: [3; 32], resp_commit: [4; 32], n_records: 5, fact: yes };
        assert_eq!(FactRelease::from_bytes(&r.to_bytes()), Some(r));
        let d = r.digest(&H);
        assert_ne!(d, FactRelease { fact: no, ..r }.digest(&H));
        assert_ne!(d, FactRelease { resp_commit: [9; 32], ..r }.digest(&H));
        assert_ne!(d, FactRelease { n_records: 6, ..r }.digest(&H));
    }

    /// [`FactPolicy::value_type`] names the extractor's own type codes.
    #[test]
    fn value_types_are_the_extractors() {
        assert_eq!((VALUE_STRING, VALUE_NUMBER), (pqtlsn_sol_extract::TYPE_STRING, pqtlsn_sol_extract::TYPE_NUMBER));
        assert_eq!(FactPolicy::new(AT_LEAST, b"1").unwrap().value_type(), VALUE_NUMBER);
        assert_eq!(FactPolicy::new(KECCAK256, &[0; 32]).unwrap().value_type(), VALUE_STRING);
    }

    /// The posted fact reads back from a request account as the post wrote it (output, subject in
    /// result row 1, date), only while it is the posted digest; before a post there is none. So
    /// does one of every retired layout (review Kimi money F7: `pqtlsn-sol show` printed none after
    /// an upgrade), each with its own head; an unknown magic is not a request.
    #[test]
    fn a_posted_fact_reads_back_from_the_account() {
        use crate::account::request as rq;
        for l in core::iter::once(rq::CURRENT).chain(rq::RETIRED) {
            a_posted_fact_reads_back_from(l);
        }
        let mut d = [0u8; rq::HEAD_LEN + 2 * rq::QUERY_STRIDE + rq::RESULT_ROW_LEN];
        d[..8].copy_from_slice(b"PQSLREQ8");
        d[rq::DISCLOSURE] = rq::DISCLOSE_FACT;
        assert_eq!(posted(&H, &d), None, "not a layout this build knows");
    }

    fn a_posted_fact_reads_back_from(l: crate::account::request::Layout) {
        use crate::account::request as rq;
        let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap().with_subject();
        let body = FactBody::new(policy, 1, FactSubject::new(2, b"alice"), 1_765_188_000).unwrap();
        let mut whole = [0u8; rq::HEAD_LEN + 2 * rq::QUERY_STRIDE + rq::RESULT_ROW_LEN];
        let d = &mut whole[..l.head_len + 2 * rq::QUERY_STRIDE + rq::RESULT_ROW_LEN];
        d[..8].copy_from_slice(&l.magic);
        d[rq::DISCLOSURE] = rq::DISCLOSE_FACT;
        d[rq::FACT_POLICY..rq::FACT_POLICY + POLICY_BYTES].copy_from_slice(&policy.to_bytes());
        assert_eq!(posted(&H, d), Some((policy, None)), "nothing posted yet");
        let at = l.head_len + 2 * rq::QUERY_STRIDE;
        d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(at as u32).to_le_bytes());
        d[at + 4] = 2;
        d[at + 5] = 5;
        d[at + 8..at + 13].copy_from_slice(b"alice");
        d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&body.date_unix.to_le_bytes());
        d[rq::FACT_DIGEST..rq::FACT_DIGEST + 32].copy_from_slice(&body.digest(&H));
        d[rq::FACT_POSTED] = 2;
        assert_eq!(posted(&H, d), Some((policy, Some(body))));
        d[at + 8] = b'A';
        assert_eq!(posted(&H, d), None, "a subject that is not the posted digest's");
        d[at + 8] = b'a';
        d[rq::DISCLOSURE] = rq::DISCLOSE_FULL;
        assert_eq!(posted(&H, d), None, "not a fact request");
    }
}
