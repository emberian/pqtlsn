//! Facts proved to the seat: the disclosure policy "fact" in the asymmetric two-party engine
//! ([`crate::gtp`]). The chain never sees the response; the seat sees the response's skeleton and
//! one predicate output, and signs the fact.
//!
//! # The statement
//!
//! After the response is committed and the notary has revealed its inputs, the prover knows every
//! session secret. It locates the value at the request's JSON pointer and tells the notary where
//! it lies ([`Hole`]: record, offset, length; the lengths are public anyway). Both then attest one
//! stage with **opened** outputs ([`crate::gtp::Gtp::attest_open`]), proved at one authenticated bit
//! per AND gate inside the session's QuickSilver proof, over the server traffic secret `SATS_0`
//! that the application stage keeps as a carried wire ([`fact_stage`]):
//!
//! 1. the server write key and IV from `SATS_0` (`traffic_keys_sha256`,
//!    `PqTlsn.Circuit.Resumption.trafficKeys_eval`);
//! 2. for every response record `i` (nonce `iv xor i`): ChaCha20 block 0, opened whole (the
//!    Poly1305 one-time key `r || s`; the seat checks every tag itself over the committed
//!    ciphertext, [`seat_check`]); the keystream for the record (`chacha20_block`,
//!    `PqTlsn.Circuit.ChaCha20.chacha_circuit_eval`), XORed with the public ciphertext;
//! 3. every plaintext byte **except the hole** opened: the skeleton;
//! 4. on the hole, the request's predicate ([`pqtlsn_sol_wire::fact`]): for a decimal comparison
//!    the digit class of every byte and the comparison with the constant (`dec_cmp20`,
//!    `PqTlsn.Circuit.Fact.decCmp_eval`, `decCmp_numeric`) and, for more than one digit, "the
//!    first digit is not zero" (`dec_step`, `step_circuit_eval`); for a digest the JSON
//!    string-content class of every byte (`json_str_class`, `strClass_circuit_eval`) and
//!    `Keccak-256(field) xor constant` (`field_keccak256`, `fieldKeccak_eval`).
//!
//! Reading and sealing are different blocks of ChaCha20-Poly1305: opening block 0 lets the seat
//! check tags (and would let anyone seal), but the commitment is already fixed, so nothing can be
//! sealed that counts (study §A.1).
//!
//! # What the seat learns
//!
//! The opened values and nothing else (QuickSilver is zero knowledge given ideal VOLE): the
//! Poly1305 keys, every plaintext byte outside the hole (header names and values, every JSON key,
//! every structural byte, every other value), the hole's position and length (so a number's digit
//! count), the class bits (all one for an honest response) and the predicate's output. Not the
//! hole's bytes. For [`KECCAK256`] the opened value is the digest XOR the constant, all zero when
//! the fact holds: a prover that attests a false digest fact shows the seat the field's digest, so
//! it should not run one. The test
//! `the_seat_sees_the_same_values_for_two_responses_that_differ_in_the_hidden_field` runs two
//! responses that differ only inside the hole and asserts every value the notary decodes is equal.
//!
//! # Why the hole is the value at the pointer
//!
//! The seat decides it on its own copy of the skeleton ([`hole_certificate`]): it runs the
//! request's extractor ([`pqtlsn_sol_extract`]) a byte at a time over the skeleton's prefix, then
//! at each hole position `i` feeds **every** byte of the hole's class (all digits, or all 93
//! string-content bytes) from every state the hole can have reached, and requires each step to
//! write that byte at `out[i]` and nowhere else; the rest of the response must bring every state
//! the hole can end in to one state, without writing the hole's positions, ending with the
//! expected JSON type and the hole's length. `PqTlsn.FactHole.hole_is_value` (Lean) proves that
//! these checks imply the property for **every** completion of the hole in its class: the same
//! parse, error or success, type, length and `Date`, and the hole as the value. The Lean model is
//! the extractor with its state split into a control part and the write-only buffer `out`; that
//! the extractor has that shape is read off `pqtlsn-sol-extract/src/lib.rs` (`out` is only a write
//! target while feeding) and is also checked at each visited state by the seat, which feeds from
//! the state with `out` complemented.
//!
//! # Whom the fact is about
//!
//! Without a subject (`FactPolicy::subject` unset) a fact is about the holder of the credential in
//! the template, not about the requester ([`pqtlsn_sol_wire::fact::about`]). With it, query 1
//! names the subject, a member of the same JSON object as the value
//! ([`pqtlsn_sol_extract::Query::same_object`]) outside the hole: the seat extracts it from the
//! opened skeleton, with the response's `Date`, and both are in the fact it signs
//! ([`FactBody`]), so the release counts only if the submitter posted the same ([`fact_release`]).
//!
//! # What is signed
//!
//! The submitter posts the claimed output on-chain ([`pqtlsn_sol_wire::fact::FactBody`]); the seat
//! signs [`pqtlsn_sol_wire::fact::FactRelease`] with the fact digest it computed itself, so a
//! release counts only for the value the submitter posted.

use crate::chain::{ChainView, Registration};
use crate::circuit::{const_bytes, Bit, Builder};
use crate::error::{MpcError, Result};
use crate::gadgets;
use crate::gadgets::Bits;
use crate::garble::{Handle, Output, Stage};
use crate::gtp::{Gtp, NOTARY, PROVER};
use crate::party::Party;
use crate::session::stage_id;
use crate::xorand::{Artifact, Program};
use pqtlsn_crypto::kdf::HashAlg;
use pqtlsn_crypto::platform::{sleep, Duration, Instant};
use pqtlsn_sol_extract::{Extractor, Output as Extracted, Query, MAX_VALUE, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_wire::fact::{FactBody, FactPolicy, FactRelease, FactSubject, AT_LEAST, AT_MOST, EQUALS, KECCAK256, MAX_DIGITS, MAX_STRING};
use pqtlsn_sol_wire::records::split;

/// The inner content type of application data (RFC 8446 §5.1).
const APPLICATION_DATA: u8 = 0x17;
/// Of a handshake message; only `NewSessionTicket` (4) may follow the handshake here.
const HANDSHAKE: u8 = 0x16;
/// Of an alert; only a last `close_notify`.
const ALERT: u8 = 0x15;
const NEW_SESSION_TICKET: u8 = 4;

/// Where the hidden field lies: record `record` (its index under `SATS_0`), bytes
/// `start .. start + len` of its inner plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hole {
    pub record: u32,
    pub start: u32,
    pub len: u32,
}

impl Hole {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[..4].copy_from_slice(&self.record.to_le_bytes());
        b[4..8].copy_from_slice(&self.start.to_le_bytes());
        b[8..].copy_from_slice(&self.len.to_le_bytes());
        b
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let w = |i: usize| -> Option<u32> { Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?)) };
        (b.len() == 12).then_some(())?;
        Some(Self { record: w(0)?, start: w(4)?, len: w(8)? })
    }

    fn range(&self) -> core::ops::Range<usize> {
        self.start as usize..self.start as usize + self.len as usize
    }
}

fn decimal(policy: &FactPolicy) -> bool {
    matches!(policy.predicate, AT_LEAST | AT_MOST | EQUALS)
}

/// Check the hole's shape against the records and the policy (both parties, before building).
fn check_hole(records: &[Vec<u8>], hole: &Hole, policy: &FactPolicy) -> Result<()> {
    let (_, ct, _) = records.get(hole.record as usize).and_then(|r| split(r)).ok_or(MpcError::Refused("the hole names no protected record"))?;
    let max = if decimal(policy) { MAX_DIGITS } else { MAX_STRING };
    if hole.len == 0 || hole.len as usize > max || hole.range().end >= ct.len() {
        return Err(MpcError::Refused("the hole does not fit the record or the predicate"));
    }
    Ok(())
}

/// Bits of `v`, least significant first.
fn nibble(v: u8) -> Bits {
    (0..4).map(|i| Bit::Const((v >> i) & 1 == 1)).collect()
}

/// The fact stage (attested with opened outputs, never garbled): carried `SATS_0` (256 wires);
/// outputs, each to both parties: (0) `r || s` of every record, (1) the skeleton, every inner
/// plaintext byte outside the hole in record order, (2) the predicate's bits ([`FactOpening`]).
pub fn fact_stage(sats: &[Handle], records: &[Vec<u8>], hole: &Hole, policy: &FactPolicy) -> Result<Stage> {
    if sats.len() != 256 {
        return Err(MpcError::Protocol("the fact stage carries SATS_0 of a SHA-256 suite"));
    }
    check_hole(records, hole, policy)?;
    let mut b = Builder::new();
    let s = b.carried(256);
    // `PqTlsn.Circuit.Resumption.trafficKeys_eval`: key (32 bytes) || iv (12 bytes).
    let kiv = Program::TrafficKeysSha256.prog().instantiate(&mut b, &s);
    let (key, iv) = (kiv[..256].to_vec(), kiv[256..352].to_vec());
    let (mut poly, mut skel, mut field) = (Vec::new(), Vec::new(), Vec::new());
    for (i, rec) in records.iter().enumerate() {
        let (_, ct, _) = split(rec).ok_or(MpcError::Malformed("a response record is not a protected record"))?;
        let mut seq = [0u8; 12];
        seq[4..].copy_from_slice(&(i as u64).to_be_bytes());
        let nonce = b.xor_many(&iv, &const_bytes(&seq));
        poly.extend_from_slice(&gadgets::chacha20_block(&mut b, &key, 0, &nonce)[..256]);
        let mut ks = Vec::with_capacity(8 * ct.len().next_multiple_of(64));
        for j in 0..ct.len().div_ceil(64) {
            ks.extend(gadgets::chacha20_block(&mut b, &key, 1 + j as u32, &nonce));
        }
        let pt = b.xor_many(&ks[..8 * ct.len()], &const_bytes(ct));
        for (k, byte) in pt.chunks(8).enumerate() {
            if i == hole.record as usize && hole.range().contains(&k) {
                field.extend_from_slice(byte);
            } else {
                skel.extend_from_slice(byte);
            }
        }
    }
    let l = hole.len as usize;
    let mut pred = Vec::new();
    if decimal(policy) {
        // `dec_cmp20`: the field and the constant, each padded with leading '0' to 20 digits.
        let mut a = const_bytes(&vec![b'0'; MAX_DIGITS - l]);
        a.extend_from_slice(&field);
        let c = policy.constant();
        let mut x = a;
        for j in 0..MAX_DIGITS {
            let d = if j < MAX_DIGITS - c.len() { 0 } else { c[j - (MAX_DIGITS - c.len())] - b'0' };
            x.extend(nibble(d));
        }
        let out = Program::DecCmp20.prog().instantiate(&mut b, &x);
        pred.extend_from_slice(&out[MAX_DIGITS - l..MAX_DIGITS]);
        pred.extend_from_slice(&out[MAX_DIGITS..MAX_DIGITS + 2]);
        // `dec_step` on the first digit against 0 from (gt, eq) = (0, 1): its gt is "not '0'".
        if l > 1 {
            let mut y = field[..4].to_vec();
            y.extend(nibble(0));
            y.extend([Bit::Const(false), Bit::Const(true)]);
            pred.push(Artifact::DecStep.circuit().instantiate(&mut b, &y)[0]);
        }
    } else {
        for byte in field.chunks(8) {
            pred.push(Artifact::JsonStrClass.circuit().instantiate(&mut b, byte)[0]);
        }
        // The Keccak-256 block of the field: field || 0x01 || 0 .. || 0x80 (`keccak256Block`).
        let mut blk = field.clone();
        blk.extend(const_bytes(&[0x01]));
        blk.extend(const_bytes(&vec![0u8; MAX_STRING - l]));
        blk.extend(const_bytes(&[0x80]));
        let digest = Program::FieldKeccak256.prog().instantiate(&mut b, &blk);
        pred.extend(b.xor_many(&digest, &const_bytes(policy.constant())));
    }
    let both = vec![PROVER, NOTARY];
    let commitment = pqtlsn_crypto::keccak::keccak256_parts(&records.iter().map(Vec::as_slice).collect::<Vec<_>>());
    Ok(Stage {
        id: stage_id("fact", &[&policy.to_bytes(), &hole.to_bytes(), &commitment]),
        circuit: b.finish(),
        carried: sats.to_vec(),
        outputs: vec![Output { bits: poly, to: both.clone() }, Output { bits: skel, to: both.clone() }, Output { bits: pred, to: both }],
        keep: vec![],
    })
}

fn bytes(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

/// What the fact stage opened, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactOpening {
    /// Every record's Poly1305 key `r || s` (ChaCha20 block 0, unclamped).
    pub poly_keys: Vec<[u8; 32]>,
    /// Every record's inner plaintext, the hole's bytes zero.
    pub inner: Vec<Vec<u8>>,
    /// Every hidden byte is in the predicate's class (and a number's first digit is not '0').
    pub class_ok: bool,
    /// The predicate's output.
    pub output: u8,
}

impl FactOpening {
    /// Decode the stage's outputs (`out`, as [`crate::gtp::Gtp::attest_open`] returns them).
    pub fn decode(records: &[Vec<u8>], hole: &Hole, policy: &FactPolicy, out: &[Vec<u8>]) -> Result<Self> {
        let bad = MpcError::Malformed("fact stage outputs");
        if out.len() != 3 || out[0].len() != 256 * records.len() {
            return Err(bad);
        }
        let poly_keys = out[0].chunks(256).map(|c| bytes(c).try_into().expect("32 bytes")).collect();
        let skel = bytes(&out[1]);
        let mut at = 0usize;
        let mut inner = Vec::with_capacity(records.len());
        for (i, rec) in records.iter().enumerate() {
            let n = split(rec).ok_or(MpcError::Malformed("a response record is not a protected record"))?.1.len();
            let mut pt = vec![0u8; n];
            for (k, v) in pt.iter_mut().enumerate() {
                if !(i == hole.record as usize && hole.range().contains(&k)) {
                    *v = *skel.get(at).ok_or(MpcError::Malformed("fact stage outputs"))?;
                    at += 1;
                }
            }
            inner.push(pt);
        }
        if at != skel.len() {
            return Err(bad);
        }
        let p = &out[2];
        let l = hole.len as usize;
        let (class_ok, output) = if decimal(policy) {
            let nz = usize::from(l > 1);
            if p.len() != l + 2 + nz {
                return Err(bad);
            }
            let (gt, eq) = (p[l] == 1, p[l + 1] == 1);
            let ok = p[..l].iter().all(|b| *b == 1) && (nz == 0 || p[l + 2] == 1);
            let o = match policy.predicate {
                AT_LEAST => gt || eq,
                AT_MOST => !gt,
                _ => eq,
            };
            (ok, u8::from(o))
        } else {
            if p.len() != l + 256 {
                return Err(bad);
            }
            (p[..l].iter().all(|b| *b == 1), u8::from(p[l..].iter().all(|b| *b == 0)))
        };
        Ok(Self { poly_keys, inner, class_ok, output })
    }
}

/// The response's content as the extractor reads it: the application-data records' contents in
/// order, and where the hole starts in it. `filler` fills the hole. Refuses a record whose content
/// type is hidden, any content type other than application data, a `NewSessionTicket` and a last
/// record that is exactly a `close_notify` alert, and a hole outside an application-data record's
/// content.
fn content(inner: &[Vec<u8>], hole: &Hole, filler: Option<u8>) -> Result<(Vec<u8>, Option<usize>)> {
    let (mut stream, mut at) = (Vec::new(), None);
    for (i, pt) in inner.iter().enumerate() {
        let in_hole = |k: usize| i == hole.record as usize && hole.range().contains(&k);
        // The content type is the last nonzero byte; hidden bytes are nonzero by their class.
        let t = (0..pt.len()).rev().find(|k| in_hole(*k) || pt[*k] != 0).ok_or(MpcError::Refused("a record with no content type"))?;
        if in_hole(t) {
            return Err(MpcError::Refused("the hole covers a record's content type"));
        }
        match pt[t] {
            APPLICATION_DATA => {
                if i == hole.record as usize {
                    at = Some(stream.len() + hole.start as usize);
                }
                stream.extend((0..t).map(|k| if in_hole(k) { filler.unwrap_or(0) } else { pt[k] }));
            }
            HANDSHAKE if i != hole.record as usize => {
                // Only NewSessionTicket messages (a KeyUpdate would change the key).
                let mut m = &pt[..t];
                while !m.is_empty() {
                    if m.len() < 4 || m[0] != NEW_SESSION_TICKET {
                        return Err(MpcError::Refused("a post-handshake message other than NewSessionTicket"));
                    }
                    let n = 4 + (usize::from(m[1]) << 16 | usize::from(m[2]) << 8 | usize::from(m[3]));
                    m = m.get(n..).ok_or(MpcError::Refused("a truncated post-handshake message"))?;
                }
            }
            // The server's `close_notify` (warning, close_notify), opened whole, as the last record:
            // it carries nothing the extractor reads.
            ALERT if i != hole.record as usize && i + 1 == inner.len() && pt[..t] == [1, 0] => {}
            _ => return Err(MpcError::Refused("a response record of another content type")),
        }
    }
    Ok((stream, at))
}

/// Run the extractor on `stream`; the value it returns and its JSON type.
fn extract(q: &Query, stream: &[u8]) -> Option<(Vec<u8>, u8)> {
    let mut e = Extractor::init(q).ok()?;
    e.feed(q, stream).ok()?;
    let o = e.finish(q).ok()?;
    Some((o.value().to_vec(), o.kind))
}

/// Two fillers of the hole's class that differ at every position (a decimal hole's first digit
/// is never '0').
fn fillers(policy: &FactPolicy) -> [u8; 2] {
    if decimal(policy) {
        *b"17"
    } else {
        *b"az"
    }
}

/// The bytes of the hole's class at position `i` of `n`, as the fact stage attests them: a digit
/// (`PqTlsn.Circuit.Fact.digit_circuit_eval`), not '0' first when `n > 1` (`dec_step`); or JSON
/// string content, `0x20 ..= 0x7E` but '"' and '\\' (`strClass_circuit_eval`).
fn class_bytes(policy: &FactPolicy, i: usize, n: usize) -> impl Iterator<Item = u8> {
    let dec = decimal(policy);
    (0u8..=255).filter(move |&c| {
        if dec {
            c.is_ascii_digit() && !(i == 0 && n > 1 && c == b'0')
        } else {
            (0x20..=0x7e).contains(&c) && c != b'"' && c != b'\\'
        }
    })
}

/// The extractor's state without its value buffer: the control part of `PqTlsn.FactHole.Reader`.
fn control(e: &Extractor) -> Extractor {
    Extractor { out: [0; MAX_VALUE], ..*e }
}

/// The state with its value buffer complemented.
fn complemented(e: &Extractor) -> Extractor {
    let mut x = *e;
    for b in &mut x.out {
        *b = !*b;
    }
    x
}

/// Feed `bytes` one at a time (an error is sticky in the state, which is compared whole).
fn feed_each(e: &Extractor, q: &Query, bytes: &[u8]) -> Extractor {
    let mut x = *e;
    for &c in bytes {
        let _ = x.feed(q, &[c]);
    }
    x
}

/// Most distinct control states the hole may leave the extractor in at one position.
const MAX_HOLE_STATES: usize = 8;

/// **The hole is the value at the pointer**, decided on the skeleton (`inner`, the hole's bytes
/// ignored), checking the hypotheses of `PqTlsn.FactHole.hole_is_value` on the real extractor fed
/// one byte at a time. `S 0` is the state after the skeleton's prefix; for every hole position `i`,
/// every state `x` of `S i` and **every** byte `c` of the class there ([`class_bytes`]), it feeds
/// `c` from `x` and from `x` with `out` complemented: both control parts equal, and `out` changed at
/// position `i`, to `c`, and nowhere else (`h2`: a position written agrees in the two runs, one not
/// written differs); the result joins `S (i + 1)` (`h1`). Then from every state of `S n` the
/// suffix, again with `out` and its complement: one control state for all (`hq1`), the hole's
/// positions not written (`hq2`). By `hole_is_value` every completion of the hole in its class
/// parses the same and returns the hole as the value; the run must end with the expected JSON type
/// and a value of the hole's length. Returns that run's extraction (its `date_unix` is the
/// response's `Date`).
fn hole_certificate(query: &Query, inner: &[Vec<u8>], hole: &Hole, policy: &FactPolicy) -> Result<Extracted> {
    let refuse = MpcError::Refused("the hole is not the value the query selects");
    let n = hole.len as usize;
    let (stream, at) = content(inner, hole, Some(fillers(policy)[0]))?;
    let at = at.ok_or(MpcError::Refused("the hole is not in application data"))?;
    let (prefix, suffix) = (stream.get(..at).ok_or(refuse.clone())?, stream.get(at + n..).ok_or(refuse.clone())?);
    let init = Extractor::init(query).map_err(|_| refuse.clone())?;
    let mut states = vec![feed_each(&init, query, prefix)];
    for i in 0..n {
        let mut next: Vec<Extractor> = Vec::new();
        for x in &states {
            let flipped = complemented(x);
            for c in class_bytes(policy, i, n) {
                let (y, z) = (feed_each(x, query, &[c]), feed_each(&flipped, query, &[c]));
                let wrote_only_i =
                    |r: &Extractor, base: &Extractor| r.out.iter().zip(&base.out).enumerate().all(|(j, (v, b))| *v == if j == i { c } else { *b });
                if control(&y) != control(&z) || !wrote_only_i(&y, x) || !wrote_only_i(&z, &flipped) {
                    return Err(refuse);
                }
                if !next.iter().any(|s| control(s) == control(&y)) {
                    next.push(y);
                }
            }
        }
        if next.len() > MAX_HOLE_STATES {
            return Err(refuse);
        }
        states = next;
    }
    let mut end: Option<Extractor> = None;
    for x in &states {
        let flipped = complemented(x);
        let (r, rc) = (feed_each(x, query, suffix), feed_each(&flipped, query, suffix));
        let hole_untouched = (0..n).all(|j| r.out[j] == x.out[j] && rc.out[j] == flipped.out[j]);
        if control(&r) != control(&rc) || !hole_untouched || end.is_some_and(|e| control(&e) != control(&r)) {
            return Err(refuse);
        }
        end.get_or_insert(r);
    }
    let want = if decimal(policy) { TYPE_NUMBER } else { TYPE_STRING };
    let o = end.ok_or(refuse.clone())?.finish(query).map_err(|_| refuse.clone())?;
    if o.kind != want || usize::from(o.len) != n {
        return Err(refuse);
    }
    Ok(o)
}

/// The subject a fact names, read from the skeleton: query 1's value (`None` for a policy without
/// the subject flag). Refused unless query 1 selects a member of the same JSON object as query 0
/// ([`Query::same_object`]) and its value is the same for both fillers, so outside the hole.
fn subject(queries: &[Query], inner: &[Vec<u8>], hole: &Hole, policy: &FactPolicy) -> Result<Option<FactSubject>> {
    if queries.len() != usize::from(policy.n_queries()) {
        return Err(MpcError::Refused("a fact asks one query, or two with the subject flag"));
    }
    if !policy.subject {
        return Ok(None);
    }
    if !queries[0].same_object(&queries[1]) {
        return Err(MpcError::Refused("the subject is not a member of the value's object"));
    }
    let mut got = None;
    for f in fillers(policy) {
        let (stream, _) = content(inner, hole, Some(f))?;
        let v = extract(&queries[1], &stream).ok_or(MpcError::Refused("the response has no subject at query 1's pointer"))?;
        if got.as_ref().is_some_and(|g| *g != v) {
            return Err(MpcError::Refused("the subject overlaps the hole"));
        }
        got = Some(v);
    }
    let (value, kind) = got.ok_or(MpcError::Refused("no subject"))?;
    FactSubject::new(kind, &value).map(Some).ok_or(MpcError::Refused("the subject is empty or too long"))
}

/// The fact the skeleton supports: the output, the subject and the response's `Date`, after
/// [`hole_certificate`]. The seat and the prover both compute it from the skeleton alone, so the
/// prover posts what the seat will sign.
fn fact_body(queries: &[Query], inner: &[Vec<u8>], hole: &Hole, policy: &FactPolicy, output: u8) -> Result<FactBody> {
    let who = subject(queries, inner, hole, policy)?;
    let value = hole_certificate(&queries[0], inner, hole, policy)?;
    if policy.predicate == KECCAK256 && output != 1 {
        return Err(MpcError::Refused("the digest assertion does not hold"));
    }
    FactBody::new(*policy, output, who, value.date_unix).ok_or(MpcError::Refused("fact output"))
}

/// The seat's checks before it signs a fact, on the opened values: every record's tag verifies
/// under its opened Poly1305 key over the committed ciphertext; the content types are visible and
/// allowed; every hidden byte is in its class; the hole is exactly the value query 0 selects, of
/// the predicate's type ([`hole_certificate`]); under the subject flag, query 1's subject
/// ([`subject`]). Returns the fact, with the subject and the response's `Date`.
pub fn seat_check(queries: &[Query], records: &[Vec<u8>], hole: &Hole, policy: &FactPolicy, o: &FactOpening) -> Result<FactBody> {
    for (rec, key) in records.iter().zip(&o.poly_keys) {
        let (header, ct, tag) = split(rec).ok_or(MpcError::Malformed("a response record is not a protected record"))?;
        let mac = pqtlsn_crypto::poly1305::poly1305(key, &pqtlsn_crypto::aead::chacha20_poly1305_mac_data(&header, ct));
        if !pqtlsn_crypto::ct::ct_eq(&mac, &tag) {
            return Err(MpcError::Refused("a response record's tag does not verify under the opened key"));
        }
    }
    if !o.class_ok {
        return Err(MpcError::Refused("a hidden byte is outside its class"));
    }
    fact_body(queries, &o.inner, hole, policy, o.output)
}

/// The seat's release of `fact` (what it checked, [`seat_check`]) for the request account
/// `request` as it reads it now (`reg`): only if the submitter posted that same fact (the
/// account's `FACT_DIGEST`), so a post with another output, subject or date is never signed.
pub fn fact_release(fact: &FactBody, reg: &crate::chain::Registration, program_id: [u8; 32], request: [u8; 32]) -> Result<FactRelease> {
    if reg.fact_posted == 0 {
        return Err(MpcError::Refused("the submitter has not posted its fact"));
    }
    let digest = fact.digest(&pqtlsn_crypto::keccak::Keccak256);
    if !pqtlsn_crypto::ct::ct_eq(&digest, &reg.fact_digest) {
        return Err(MpcError::Refused("the posted fact is not the one the seat checked"));
    }
    Ok(FactRelease {
        program_id,
        request,
        statement_digest: reg.statement_digest,
        resp_commit: reg.resp_commit,
        n_records: reg.n_records,
        fact: digest,
    })
}

/// Prover: the server write key and IV from `SATS_0`, and the inner plaintexts.
fn decrypt(sats: &[u8], records: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    let (key, iv) = pqtlsn_crypto::tls13::traffic_keys(HashAlg::Sha256, sats, 32);
    let key: [u8; 32] = key.as_slice().try_into().map_err(|_| MpcError::Protocol("key length"))?;
    records
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            let mut nonce = iv;
            for (n, s) in nonce[4..].iter_mut().zip((i as u64).to_be_bytes()) {
                *n ^= s;
            }
            pqtlsn_crypto::aead::chacha20_poly1305_open(&key, &nonce, &rec[..5], &rec[5..])
                .ok_or(MpcError::Refused("a response record does not open"))
        })
        .collect()
}

/// Prover: where the value at the query's pointer lies. The extractor returns the value's bytes;
/// the hole is the occurrence of them in an application-data record that passes the seat's
/// [`hole_certificate`].
pub fn locate(query: &Query, inner: &[Vec<u8>], policy: &FactPolicy) -> Result<Hole> {
    let none = Hole { record: u32::MAX, start: 0, len: 0 };
    let (stream, _) = content(inner, &none, None)?;
    let (value, _) = extract(query, &stream).ok_or(MpcError::Refused("the response has no value at the pointer"))?;
    if value.is_empty() {
        return Err(MpcError::Refused("an empty value"));
    }
    let mut seen = false;
    for (i, pt) in inner.iter().enumerate() {
        let Some(t) = pt.iter().rposition(|b| *b != 0) else { continue };
        if pt[t] != APPLICATION_DATA {
            continue;
        }
        for start in 0..t.saturating_sub(value.len() - 1) {
            if pt[start..start + value.len()] != value[..] {
                continue;
            }
            seen = true;
            let hole = Hole { record: i as u32, start: start as u32, len: value.len() as u32 };
            if hole_certificate(query, inner, &hole, policy).is_ok() {
                return Ok(hole);
            }
        }
    }
    Err(MpcError::Refused(if seen {
        "the value at the pointer is not of the predicate's class (a decimal comparison takes a JSON number of digits, a digest a JSON string)"
    } else {
        "the value is not inside one record"
    }))
}

/// Prover, before it sends the hole: refuse if the seat would refuse the subject, or if a digest
/// assertion is false (attesting it would open the field's digest xor the constant to the seat).
fn prover_precheck(queries: &[Query], inner: &[Vec<u8>], hole: &Hole, policy: &FactPolicy) -> Result<()> {
    subject(queries, inner, hole, policy)?;
    if policy.predicate == KECCAK256 {
        let field = inner.get(hole.record as usize).and_then(|pt| pt.get(hole.range())).ok_or(MpcError::Protocol("hole"))?;
        if pqtlsn_crypto::keccak::keccak256_parts(&[field]) != *policy.constant() {
            return Err(MpcError::Refused("the digest assertion does not hold"));
        }
    }
    Ok(())
}

/// Prover, after [`Gtp::prover_accept_reveal`]: locate the hole of query 0, send it, attest the
/// fact stage with opened outputs. The caller then runs [`Gtp::prover_send_proof`]. Returns the
/// hole, the opening and the fact to post with `PostFact` (computed from the skeleton as the seat
/// computes it: the output, the subject under the subject flag, the response's `Date`).
pub fn prove_fact(
    gtp: &mut Gtp,
    party: &mut Party,
    sats: &[Handle],
    records: &[Vec<u8>],
    queries: &[Query],
    policy: &FactPolicy,
) -> Result<(Hole, FactOpening, FactBody)> {
    let bits: Option<Vec<u8>> = sats.iter().map(|h| gtp.kept_clear(*h)).collect();
    let secret = bytes(&bits.ok_or(MpcError::Protocol("the reveal first"))?);
    let inner = decrypt(&secret, records)?;
    let query = queries.first().ok_or(MpcError::Refused("a fact asks one query, or two with the subject flag"))?;
    let hole = locate(query, &inner, policy)?;
    prover_precheck(queries, &inner, &hole, policy)?;
    let opening = attest_hole(gtp, party, sats, records, &hole, policy)?;
    let body = fact_body(queries, &opening.inner, &hole, policy, opening.output)?;
    Ok((hole, opening, body))
}

/// Prover: send `hole` and attest the fact stage over it ([`prove_fact`] after locating it).
pub fn attest_hole(gtp: &mut Gtp, party: &mut Party, sats: &[Handle], records: &[Vec<u8>], hole: &Hole, policy: &FactPolicy) -> Result<FactOpening> {
    party.net.send(NOTARY, hole.to_bytes().to_vec())?;
    let stage = fact_stage(sats, records, hole, policy)?;
    let out = gtp.attest_open(party, &stage, &[])?;
    FactOpening::decode(records, hole, policy, &out)
}

/// Notary (the seat), after [`Gtp::notary_reveal`]: receive the hole, attest the fact stage, and
/// run [`seat_check`] on what it opened. The caller then runs [`Gtp::notary_verify`] and signs the
/// returned fact only if that verifies.
pub fn check_fact(
    gtp: &mut Gtp,
    party: &mut Party,
    sats: &[Handle],
    records: &[Vec<u8>],
    queries: &[Query],
    policy: &FactPolicy,
) -> Result<(FactBody, FactOpening)> {
    let hole = Hole::from_bytes(&party.net.recv(PROVER)?).ok_or(MpcError::Malformed("hole"))?;
    let stage = fact_stage(sats, records, &hole, policy)?;
    let out = gtp.attest_open(party, &stage, &[])?;
    let o = FactOpening::decode(records, &hole, policy, &out)?;
    Ok((seat_check(queries, records, &hole, policy, &o)?, o))
}

/// What [`crate::session::SessionParty::fact_after_commit`] ends with.
#[derive(Debug)]
pub enum FactOutcome {
    /// The prover: where the field was, what the stage opened, and the fact to post with
    /// `PostFact` ([`FactBody::post_bytes`]).
    Prover { hole: Hole, opening: FactOpening, body: FactBody },
    /// The seat: the fact it checked and whose proof verified, to sign ([`fact_release`]) only if
    /// the submitter posted the same.
    Seat { fact: FactBody },
    /// The seat declined to reveal (the statement or commitment was not its own), or the prover
    /// was told so.
    Declined,
}

impl crate::session::SessionParty {
    /// A request under the FACT policy, asymmetric two-party engine, after the response
    /// commitment `resp_commit` over `records` is fixed (and, under chain order, finalized): the
    /// reveal, the fact stage with opened outputs ([`prove_fact`] / [`check_fact`]), the proof. The
    /// seat reveals only if `accept` (its own statement) and the records are the committed ones;
    /// it returns a fact only if [`seat_check`] passed **and** the proof verified. The pad is never
    /// posted and no share is released under this policy: they would give `SATS_0` to the seats.
    pub fn fact_after_commit(
        &mut self,
        records: &[Vec<u8>],
        resp_commit: &[u8; 32],
        queries: &[Query],
        policy: &FactPolicy,
        accept: bool,
    ) -> Result<FactOutcome> {
        let sats = self.sats_wires.clone().ok_or(MpcError::Protocol("the application stage kept no SATS_0"))?;
        let ours = crate::quorum::chain_response_commitment(records).is_some_and(|c| pqtlsn_crypto::ct::ct_eq(&c, resp_commit));
        let g = self.gtp.as_mut().ok_or(MpcError::Refused("facts are proved under the asymmetric engine"))?;
        let party = &mut self.party;
        if party.me() == PROVER {
            if !g.prover_accept_reveal(party)? {
                return Ok(FactOutcome::Declined);
            }
            let (hole, opening, body) = prove_fact(g, party, &sats, records, queries, policy)?;
            g.prover_send_proof(party)?;
            Ok(FactOutcome::Prover { hole, opening, body })
        } else {
            if !g.notary_reveal(party, accept && ours)? {
                return Ok(FactOutcome::Declined);
            }
            let checked = check_fact(g, party, &sats, records, queries, policy);
            // The proof is received whatever the checks said; a fact is returned only if both pass.
            let verified = g.notary_verify(party);
            let (fact, _) = checked?;
            verified?;
            Ok(FactOutcome::Seat { fact })
        }
    }
}

/// A request account's fact terms: under [`DISCLOSE_FACT`](pqtlsn_sol_wire::account::request::DISCLOSE_FACT)
/// its policy and its queries (the value, then the subject under the subject flag); `None` under
/// any other disclosure.
pub fn request_fact(data: &[u8]) -> Result<Option<(FactPolicy, Vec<Query>)>> {
    use pqtlsn_sol_wire::account::request as rq;
    if data.get(rq::DISCLOSURE).copied() != Some(rq::DISCLOSE_FACT) {
        return Ok(None);
    }
    let policy = data
        .get(rq::FACT_POLICY..rq::FACT_POLICY + rq::FACT_POLICY_LEN)
        .and_then(FactPolicy::from_bytes)
        .ok_or(MpcError::Malformed("the request's fact policy"))?;
    let n = usize::from(*data.get(rq::N_QUERIES).ok_or(MpcError::Malformed("request account"))?);
    if n != usize::from(policy.n_queries()) {
        return Err(MpcError::Malformed("the request's query count is not its fact policy's"));
    }
    let queries = (0..n)
        .map(|k| data.get(rq::QUERY + k * rq::QUERY_STRIDE..).and_then(|b| b.get(..rq::QUERY_SIZE)).and_then(|b| Query::decode(b).ok()))
        .collect::<Option<Vec<_>>>()
        .ok_or(MpcError::Malformed("a query of the request"))?;
    Ok(Some((policy, queries)))
}

/// The seat's word to the prover after the fact proof: it checked the fact and the proof verified,
/// so the prover posts the fact; anything else and nothing is posted.
const FACT_CHECKED: u8 = 1;

/// Wait until the submitter has posted a fact for `account` (as `view` reads it), while the
/// request still takes releases and before `release_end`, within `timeout`.
pub fn wait_fact_posted(view: &dyn ChainView, account: &[u8; 32], release_end: u64, poll: Duration, timeout: Duration) -> Result<Registration> {
    let start = Instant::now();
    loop {
        let r = view.account(account)?.as_deref().and_then(Registration::read).ok_or(MpcError::Refused("the request account is gone"))?;
        if r.fact_posted != 0 {
            return Ok(r);
        }
        if !crate::chain::takes_releases(&r) {
            return Err(MpcError::Refused("the request settled or expired before the submitter posted its fact"));
        }
        if view.slot()? > release_end || start.elapsed() >= timeout {
            return Err(MpcError::Refused("the submitter posted no fact in the release window"));
        }
        sleep(poll);
    }
}

impl crate::session::SessionParty {
    /// Under chain-ordered release, the fact terms of the session's request account
    /// ([`request_fact`]) as this party's view reads them; `None` otherwise.
    pub(crate) fn chain_fact(&self) -> Result<Option<(FactPolicy, Vec<Query>)>> {
        if self.cfg.release != crate::quorum::ReleaseOrder::ChainOrdered {
            return Ok(None);
        }
        let view = self.chain.as_deref().ok_or(MpcError::Refused("chain-ordered release without a chain to watch"))?;
        let data = view.account(&self.cfg.context)?.ok_or(MpcError::Refused("the request account is gone"))?;
        request_fact(&data)
    }

    /// Prover, a chain-ordered fact, once its commitment (no pad) is on-chain: the committed
    /// records to the seat, the reveal and the fact proof ([`Self::fact_after_commit`]); on the
    /// seat's word that it checked the fact, the post ([`crate::chain::Committer::post_fact`]);
    /// then the seat's statement signature, which it sends only once its `FactRelease` is on-chain.
    /// The prover holds `SATS_0` from the reveal; the release carries it and that one signature.
    pub(crate) fn prover_fact(&mut self, message: &[u8], policy: &FactPolicy, queries: &[Query]) -> Result<crate::quorum::ReleaseOutcome> {
        use crate::quorum::{Release, ReleaseOutcome, SeatSignature};
        let (resp, records) = self.chain_response.clone().ok_or(MpcError::Protocol("the response is not committed"))?;
        if crate::quorum::chain_response_commitment(&records) != Some(resp) {
            return Err(MpcError::Protocol("the committed records"));
        }
        self.party.net.send(NOTARY, crate::quorum::frame_records(&records))?;
        // [`Self::fact_after_commit`]'s prover half, reading `SATS_0` once it is revealed.
        let sats = self.sats_wires.clone().ok_or(MpcError::Protocol("the application stage kept no SATS_0"))?;
        let g = self.gtp.as_mut().ok_or(MpcError::Refused("facts are proved under the asymmetric engine"))?;
        if !g.prover_accept_reveal(&mut self.party)? {
            return Ok(ReleaseOutcome::NotReleased("the seat declined to open its inputs"));
        }
        let bits: Option<Vec<u8>> = sats.iter().map(|h| g.kept_clear(*h)).collect();
        let secret = bytes(&bits.ok_or(MpcError::Protocol("the reveal first"))?);
        let (_, _, body) = prove_fact(g, &mut self.party, &sats, &records, queries, policy)?;
        g.prover_send_proof(&mut self.party)?;
        if self.party.net.recv(NOTARY)? != [FACT_CHECKED] {
            return Ok(ReleaseOutcome::NotReleased("the seat did not accept the fact proof"));
        }
        let committer = self.committer.clone().ok_or(MpcError::Refused("chain-ordered release without a way to commit"))?;
        let (post, n) = body.post_bytes();
        committer.post_fact(&self.cfg.context, &post[..n])?;
        let got = self.party.net.recv(NOTARY)?;
        let signed = signed_part_of(message)?;
        let seat_key = self.roster.get(1).ok_or(MpcError::Protocol("roster"))?;
        let Some((sig, _)) = crate::quorum::decode_seat_signature(&got) else {
            return Ok(ReleaseOutcome::NotReleased("the seat posted no fact release"));
        };
        if !pqtlsn_crypto::mldsa::verify(seat_key, signed, crate::quorum::STATEMENT_CONTEXT, &sig) {
            return Ok(ReleaseOutcome::NotReleased("the seat's statement signature does not verify"));
        }
        Ok(ReleaseOutcome::Prover(Release {
            server_application_traffic_secret: secret,
            signatures: vec![SeatSignature { seat: 0, signature: sig, jorts: Vec::new() }],
            signed_message: message.to_vec(),
            rejected_seats: Vec::new(),
            corrected_seats: Vec::new(),
            fact: Some(Box::new(body)),
        }))
    }

    /// Seat, a chain-ordered fact, after the statement checks of
    /// [`crate::quorum`]'s release (`acceptable`, and `reg`, the commitment it read): the records
    /// from the prover (refused unless they are the committed ones), the reveal and the fact
    /// stage ([`Self::fact_after_commit`]); then, once the submitter posts, its `FactRelease` only
    /// if the posted fact is the one it checked ([`fact_release`]), posted until the account shows
    /// it; and only then its statement signature to the prover. Returns whether it released.
    pub(crate) fn seat_fact(
        &mut self,
        message: &[u8],
        acceptable: bool,
        reg: Option<Registration>,
        policy: &FactPolicy,
        queries: &[Query],
    ) -> Result<bool> {
        let records = crate::quorum::unframe_records(&self.party.net.recv(PROVER)?).unwrap_or_default();
        let resp = reg.map_or([0; 32], |r| r.resp_commit);
        let accept = acceptable && reg.is_some() && !records.is_empty();
        let checked = match self.fact_after_commit(&records, &resp, queries, policy, accept) {
            Ok(FactOutcome::Seat { fact }) => Some(fact),
            Ok(_) => return Ok(false),
            Err(e) => {
                self.party.net.send(PROVER, vec![0])?;
                return Err(e);
            }
        };
        let (Some(fact), Some(reg)) = (checked, reg) else { return Ok(false) };
        self.party.net.send(PROVER, vec![FACT_CHECKED])?;
        let posted = self.post_fact_release(message, &fact, &reg);
        let sig = match &posted {
            Ok(()) => {
                self.signed_statement = Some(message.to_vec());
                crate::quorum::encode_seat_signature(&self.identity.sign(message, crate::quorum::STATEMENT_CONTEXT)?, &[])
            }
            Err(_) => Vec::new(),
        };
        self.party.net.send(PROVER, sig)?;
        posted.map(|()| true)
    }

    /// Seat: wait for the submitter's post, sign the fact release if it is the fact this seat
    /// checked, and post it until the account shows it (the request is then fulfilled).
    fn post_fact_release(&mut self, message: &[u8], fact: &FactBody, reg: &Registration) -> Result<()> {
        let view = self.chain.clone().ok_or(MpcError::Refused("chain-ordered release without a chain to watch"))?;
        let (releaser, owner) = self.releaser.clone().ok_or(MpcError::Refused("chain-ordered release without a way to post it"))?;
        let pk = self.identity.jorts_public_key().ok_or(MpcError::Refused("this seat holds no Jorts key"))?;
        crate::chain::check_seat(&*view, reg, &pk, &owner, &self.identity.public_key())?;
        let end = pqtlsn_sol_wire::account::request::release_end(reg.deadline_slot, reg.commit_slot);
        let (poll, timeout) = self.chain_poll;
        let now = wait_fact_posted(&*view, &self.cfg.context, end, poll, timeout)?;
        // The commitment is the one this seat checked the proof against.
        if now.statement_digest != reg.statement_digest || now.resp_commit != reg.resp_commit || now.n_records != reg.n_records {
            return Err(MpcError::Refused("the request's commitment changed"));
        }
        let rel = fact_release(fact, &now, view.cluster().program_id, self.cfg.context)?;
        if Some(rel.statement_digest) != crate::quorum::statement_digest(message) {
            return Err(MpcError::Refused("the committed statement is not the one this seat accepted"));
        }
        // The window first: a release that cannot land spends no leaf (review A6).
        crate::chain::release_window_open(&*view, &self.cfg.context, end)?;
        let sig = self.identity.release_fact_jorts(message, &rel)?;
        let ctx = self.cfg.context;
        crate::chain::post_until_seen_with(&*view, &|| releaser.fact_release(&ctx, &sig), &ctx, end, poll, crate::chain::REPOST_AFTER, timeout)?;
        self.released = true;
        Ok(())
    }
}

/// The signed part of a statement message.
fn signed_part_of(message: &[u8]) -> Result<&[u8]> {
    crate::quorum::signed_part(message).map(|s| &s[..]).ok_or(MpcError::Malformed("statement"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::Builder;
    use crate::error::Check;
    use crate::gtp::GtpFault;
    use crate::party::{all_ok, local_parties, run_all, AsParty};
    use pqtlsn_sol_extract::Seg;
    use pqtlsn_sol_wire::fact::FactPolicy;

    struct Two {
        party: Party,
        gtp: Gtp,
    }

    impl AsParty for Two {
        fn party(&mut self) -> &mut Party {
            &mut self.party
        }
    }

    const SATS: [u8; 32] = [0x5a; 32];

    fn pair() -> Vec<Two> {
        let (parties, _) = local_parties(2);
        let mut ps: Vec<Two> = parties
            .into_iter()
            .map(|mut party| {
                party.pre.delta |= u128::from(party.me() == PROVER);
                Two { party, gtp: Gtp::new() }
            })
            .collect();
        all_ok(run_all(&mut ps, |p| p.party.setup_ot())).unwrap();
        ps
    }

    /// A garbled stage standing in for the application stage: the prover's `SATS_0` reaches the
    /// notary only under the notary's own uniform pad and is kept (handles `0 .. 256`).
    fn app_stage() -> Stage {
        let mut b = Builder::new();
        let s = b.inputs(PROVER, 256);
        let y = b.inputs(NOTARY, 256);
        let q = b.xor_many(&s, &y);
        Stage { id: [40; 32], circuit: b.finish(), carried: vec![], outputs: vec![Output { bits: q, to: vec![NOTARY] }], keep: s }
    }

    fn to_bits(b: &[u8]) -> Vec<u8> {
        b.iter().flat_map(|x| (0..8).map(move |i| (x >> i) & 1)).collect()
    }

    /// Seal `inner` plaintexts (content || type) as records under `SATS`, sequence numbers from 0.
    fn seal(inner: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let (key, iv) = pqtlsn_crypto::tls13::traffic_keys(HashAlg::Sha256, &SATS, 32);
        let key: [u8; 32] = key.try_into().unwrap();
        inner
            .iter()
            .enumerate()
            .map(|(i, pt)| {
                let mut nonce = iv;
                for (n, s) in nonce[4..].iter_mut().zip((i as u64).to_be_bytes()) {
                    *n ^= s;
                }
                let len = (pt.len() + 16) as u16;
                let mut rec = vec![0x17, 0x03, 0x03];
                rec.extend_from_slice(&len.to_be_bytes());
                let ct = pqtlsn_crypto::aead::chacha20_poly1305_seal(&key, &nonce, &rec.clone(), pt);
                rec.extend(ct);
                rec
            })
            .collect()
    }

    /// A response with `balance` and `memo` members, `pad` filler bytes in another member, in two
    /// application-data records after a `NewSessionTicket` record.
    fn response(balance: &str, memo: &str, pad: usize) -> Vec<Vec<u8>> {
        let body = format!("{{\"id\":12345,\"memo\":\"{memo}\",\"balance\":{balance},\"note\":\"{}\"}}", "x".repeat(pad));
        let http = format!("HTTP/1.1 200 OK\r\nDate: {DATE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let h = http.as_bytes();
        let cut = h.len() / 2;
        let mut nst = vec![NEW_SESSION_TICKET, 0, 0, 3, 1, 2, 3, HANDSHAKE];
        nst.extend([0, 0]);
        let mut a = h[..cut].to_vec();
        a.push(APPLICATION_DATA);
        let mut b = h[cut..].to_vec();
        b.push(APPLICATION_DATA);
        seal(&[nst, a, b])
    }

    const DATE: &str = "Tue, 08 Dec 2026 10:00:00 GMT";

    fn number_query() -> Query {
        Query::json(b"application/json", &[Seg::Key(b"balance")], TYPE_NUMBER, 1 << 16, false).unwrap()
    }

    fn string_query() -> Query {
        Query::json(b"application/json", &[Seg::Key(b"memo")], TYPE_STRING, 1 << 16, false).unwrap()
    }

    struct Run {
        /// The hole, the opening and (when the prover located the hole itself) the fact to post.
        prover: Result<(Hole, FactOpening, Option<FactBody>)>,
        notary: Result<(FactBody, FactOpening)>,
        verified: Result<bool>,
        ands: usize,
    }

    /// One session: the application stand-in, the reveal, the fact stage (the prover's own hole,
    /// or `hole`), the proof. `lie` flips the prover's opened output bit at that index.
    fn run(records: &[Vec<u8>], query: &Query, policy: &FactPolicy, hole: Option<Hole>, lie: Option<usize>) -> Run {
        run_queries(records, std::slice::from_ref(query), policy, hole, lie)
    }

    fn run_queries(records: &[Vec<u8>], queries: &[Query], policy: &FactPolicy, hole: Option<Hole>, lie: Option<usize>) -> Run {
        let mut ps = pair();
        if let Some(i) = lie {
            ps[PROVER].gtp.inject_fault(GtpFault::OpenedOutput, i);
        }
        let sats: Vec<Handle> = (0..256).collect();
        all_ok(run_all(&mut ps, |p| {
            let me = p.party.me();
            let inputs = if me == PROVER { to_bits(&SATS) } else { to_bits(&[0xa5; 32]) };
            p.gtp.run_stage(&mut p.party, &app_stage(), &inputs).map(|_| ())
        }))
        .unwrap();
        let r = run_all(&mut ps, |p| {
            if p.party.me() == PROVER {
                assert!(p.gtp.prover_accept_reveal(&mut p.party)?);
                let got = match hole {
                    None => prove_fact(&mut p.gtp, &mut p.party, &sats, records, queries, policy).map(|(h, o, b)| (h, o, Some(b))),
                    Some(h) => attest_hole(&mut p.gtp, &mut p.party, &sats, records, &h, policy).map(|o| (h, o, None)),
                };
                let ands = p.gtp.proof_ands();
                let v = if got.is_ok() { p.gtp.prover_send_proof(&mut p.party) } else { Ok(false) };
                Ok((Some(got), None, v, ands))
            } else {
                assert!(p.gtp.notary_reveal(&mut p.party, true)?);
                let got = check_fact(&mut p.gtp, &mut p.party, &sats, records, queries, policy);
                let ands = p.gtp.proof_ands();
                // The seat verifies whenever the stage ran (a refused check still ends the session).
                let v = if got.is_ok() || !matches!(got, Err(MpcError::Malformed(_))) { p.gtp.notary_verify(&mut p.party) } else { Ok(false) };
                Ok((None, Some(got), v, ands))
            }
        });
        let mut it = r.into_iter();
        let (Ok((Some(prover), _, _, ands)), Ok((_, Some(notary), verified, _))) = (it.next().unwrap(), it.next().unwrap()) else {
            panic!("session")
        };
        Run { prover, notary, verified, ands }
    }

    #[test]
    fn a_true_fact_is_proved_and_the_seat_signs_it() {
        let recs = response("1500", "hello", 0);
        for (pred, c, want) in
            [(AT_LEAST, "1000", 1), (AT_LEAST, "2000", 0), (AT_MOST, "1500", 1), (AT_MOST, "999", 0), (EQUALS, "1500", 1), (EQUALS, "15000", 0)]
        {
            let policy = FactPolicy::new(pred, c.as_bytes()).unwrap();
            let r = run(&recs, &number_query(), &policy, None, None);
            let (body, o) = r.notary.unwrap();
            assert_eq!((body.output, o.output), (want, want), "{pred} {c}");
            assert_eq!(r.prover.unwrap().1.output, want);
            assert!(matches!(r.verified, Ok(true)), "{:?}", r.verified);
        }
        let digest = pqtlsn_crypto::keccak::keccak256_parts(&[b"hello"]);
        let policy = FactPolicy::new(KECCAK256, &digest).unwrap();
        let r = run(&recs, &string_query(), &policy, None, None);
        assert_eq!(r.notary.unwrap().0.output, 1);
        assert!(matches!(r.verified, Ok(true)));
        // A digest that is not the field's: the prover refuses before attesting (it would show the
        // seat the field's digest), and a prover that attests it anyway gets no signature.
        let hole = r.prover.unwrap().0;
        let policy = FactPolicy::new(KECCAK256, &[7; 32]).unwrap();
        let inner = decrypt(&SATS, &recs).unwrap();
        assert_eq!(locate(&string_query(), &inner, &policy), Ok(hole));
        assert!(prover_precheck(&[string_query()], &inner, &hole, &policy).is_err());
        assert!(prover_precheck(&[string_query()], &inner, &hole, &FactPolicy::new(KECCAK256, &digest).unwrap()).is_ok());
        assert!(run(&recs, &string_query(), &policy, Some(hole), None).notary.is_err());
    }

    /// The prover claims `balance >= 2000` for a balance of 1500: it opens the comparison's `gt`
    /// bit flipped. The seat's own checks pass on the claimed bits, and the proof refuses them.
    /// (With fewer digits than the constant, `gt` and `eq` are constants of the circuit, decided by
    /// the public length, and there is no bit to lie with.)
    #[test]
    fn a_prover_claiming_a_false_fact_gets_no_signature() {
        let recs = response("1500", "hello", 0);
        let policy = FactPolicy::new(AT_LEAST, b"2000").unwrap();
        let honest = run(&recs, &number_query(), &policy, None, None);
        assert_eq!(honest.notary.as_ref().unwrap().0.output, 0);
        let hole = honest.prover.unwrap().0;
        // The index of gt among the wires the notary decodes (constant output bits are not sent).
        let st = fact_stage(&(0..256).collect::<Vec<Handle>>(), &recs, &hole, &policy).unwrap();
        let wires = |bits: &[Bit]| bits.iter().filter(|b| matches!(b, Bit::Wire(_))).count();
        let gt = wires(&st.outputs[0].bits) + wires(&st.outputs[1].bits) + wires(&st.outputs[2].bits[..hole.len as usize]);
        assert!(matches!(st.outputs[2].bits[hole.len as usize], Bit::Wire(_)));
        let r = run(&recs, &number_query(), &policy, None, Some(gt));
        assert_eq!(r.notary.as_ref().unwrap().0.output, 1, "the lie reaches the seat's checks");
        assert!(matches!(r.verified, Err(MpcError::Cheat { check: Check::Proof, .. })), "{:?}", r.verified);
    }

    /// What a malicious seat sees: two responses that differ only inside the hidden field (and so
    /// in the ciphertext under a key the seat does not hold) give the seat the same opened values
    /// (Poly1305 keys, skeleton, class bits, predicate bits). The rest of its view is masked by
    /// uniform authenticated bits (QuickSilver's zero knowledge), so the opened values are all of it.
    #[test]
    fn the_seat_sees_the_same_values_for_two_responses_that_differ_in_the_hidden_field() {
        let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        let a = run(&response("1500", "hello", 0), &number_query(), &policy, None, None);
        let b = run(&response("1700", "hello", 0), &number_query(), &policy, None, None);
        let (fa, oa) = a.notary.unwrap();
        let (fb, ob) = b.notary.unwrap();
        assert_eq!(fa, fb);
        assert_eq!(oa, ob);
        let (ha, hb) = (a.prover.unwrap().0, b.prover.unwrap().0);
        assert_eq!(ha, hb);
        let (r, k) = (ha.record as usize, ha.range());
        assert!(oa.inner[r][k].iter().all(|b| *b == 0), "the hole's bytes are not opened");
    }

    /// The hole must be exactly the value at the pointer: the `id` member, the value with its
    /// first digit shown, a hole across a structural byte, all refused by the seat.
    #[test]
    fn a_hole_that_is_not_the_value_at_the_pointer_is_refused() {
        let recs = response("1500", "hello", 0);
        let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        let honest = run(&recs, &number_query(), &policy, None, None).prover.unwrap().0;
        let inner1 = String::from_utf8_lossy(&decrypt(&SATS, &recs).unwrap()[honest.record as usize]).to_string();
        let id = inner1.find("12345").map(|s| Hole { record: honest.record, start: s as u32, len: 5 });
        for h in [
            Hole { start: honest.start + 1, len: honest.len - 1, ..honest },
            Hole { start: honest.start - 1, len: honest.len + 1, ..honest },
            Hole { len: honest.len + 1, ..honest },
        ]
        .into_iter()
        .chain(id)
        {
            let r = run(&recs, &number_query(), &policy, Some(h), None);
            assert!(matches!(r.notary, Err(MpcError::Refused(_))), "{h:?}: {:?}", r.notary.map(|x| x.0));
        }
    }

    /// One ciphertext bit flipped in the committed records: the opened key's tag fails at the seat.
    #[test]
    fn a_ciphertext_bit_flipped_before_the_commitment_is_refused() {
        let mut recs = response("1500", "hello", 0);
        let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        let hole = run(&recs, &number_query(), &policy, None, None).prover.unwrap().0;
        recs[2][7] ^= 1;
        let r = run(&recs, &number_query(), &policy, Some(hole), None);
        assert!(matches!(r.notary, Err(MpcError::Refused(m)) if m.contains("tag")), "{:?}", r.notary.map(|x| x.0));
    }

    /// The cost for a 2 kB response, against the study's estimate (§C.3: about 0.53 million proved
    /// gates, 66 kB, with the skeleton shown to the seat). Prints gates, proof traffic, time.
    #[test]
    fn cost_of_a_fact_about_a_2kb_response() {
        let recs = response("1500", "hello", 2048 - 140);
        let total: usize = recs.iter().map(|r| split(r).unwrap().1.len()).sum();
        let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        let t = std::time::Instant::now();
        let r = run(&recs, &number_query(), &policy, None, None);
        let dt = t.elapsed();
        assert!(matches!(r.verified, Ok(true)));
        let stage_ands = r.ands - app_stage().circuit.ands;
        println!(
            "fact over {total} B in {} records: {stage_ands} proved AND ({} B of d_i at one bit each), {} opened bits; whole run (OT setup, stage, reveal, fact, proof) {dt:?}",
            recs.len(),
            stage_ands.div_ceil(8),
            256 * recs.len() + 8 * (total - 4) + 4 + 3,
        );
    }

    fn subject_policy() -> FactPolicy {
        FactPolicy::new(AT_LEAST, b"1000").unwrap().with_subject()
    }

    /// A request account as the seat reads it, with `posted` as the posted fact.
    fn registration(posted: &FactBody) -> crate::chain::Registration {
        use pqtlsn_sol_wire::account::request as rq;
        let mut a = vec![0u8; rq::HEAD_LEN];
        a[..8].copy_from_slice(&rq::MAGIC);
        a[rq::FACT_POSTED] = 1 + posted.output;
        a[rq::FACT_DIGEST..rq::FACT_DIGEST + 32].copy_from_slice(&posted.digest(&pqtlsn_crypto::keccak::Keccak256));
        a[rq::FACT_POLICY..rq::FACT_POLICY + 34].copy_from_slice(&posted.policy.to_bytes());
        crate::chain::Registration::read(&a).unwrap()
    }

    /// C12: under the subject flag the seat reads query 1 (`memo`, a member of the same object as
    /// `balance`) and the response's `Date` from the skeleton; the prover's fact to post is the
    /// same; the seat releases only a posted fact with that subject and date.
    #[test]
    fn a_fact_names_its_subject_and_a_post_with_another_subject_is_not_signed() {
        let recs = response("1500", "alice", 0);
        let policy = subject_policy();
        let qs = [number_query(), string_query()];
        let r = run_queries(&recs, &qs, &policy, None, None);
        assert!(matches!(r.verified, Ok(true)), "{:?}", r.verified);
        let (seat, _) = r.notary.unwrap();
        let posted = r.prover.unwrap().2.unwrap();
        assert_eq!(seat, posted, "the prover posts what the seat signs");
        assert_eq!((seat.output, seat.subject.kind, seat.subject.value()), (1, TYPE_STRING, &b"alice"[..]));
        assert_eq!(seat.date_unix, pqtlsn_sol_extract::parse_imf_fixdate(DATE.as_bytes()).unwrap());
        let rel = fact_release(&seat, &registration(&posted), [1; 32], [2; 32]).unwrap();
        assert_eq!(rel.fact, posted.digest(&pqtlsn_crypto::keccak::Keccak256));
        for lie in [
            FactBody { subject: FactSubject::new(TYPE_STRING, b"mallory").unwrap(), ..posted },
            FactBody { subject: FactSubject::new(TYPE_NUMBER, b"alice").unwrap(), ..posted },
            FactBody { date_unix: posted.date_unix + 86_400, ..posted },
            FactBody { output: 0, ..posted },
        ] {
            assert!(fact_release(&seat, &registration(&lie), [1; 32], [2; 32]).is_err(), "{lie:?}");
        }
        let mut unposted = registration(&posted);
        unposted.fact_posted = 0;
        assert!(fact_release(&seat, &unposted, [1; 32], [2; 32]).is_err(), "nothing posted yet");
    }

    /// The subject query must name a member of the value's own object, and the number of queries
    /// must be the policy's: the seat refuses on the opened values, and the prover refuses before
    /// attesting (its check is the same function on its plaintext).
    #[test]
    fn a_subject_outside_the_values_object_or_a_query_count_off_the_policy_is_refused() {
        let recs = response("1500", "alice", 0);
        let plain = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        let r = run(&recs, &number_query(), &plain, None, None);
        let (hole, _, _) = r.prover.unwrap();
        let (_, opening) = r.notary.unwrap();
        let inner = decrypt(&SATS, &recs).unwrap();
        let nested = Query::json(b"application/json", &[Seg::Key(b"id"), Seg::Key(b"owner")], TYPE_STRING, 1 << 16, false).unwrap();
        for (qs, policy) in [
            (vec![number_query(), nested], subject_policy()),
            (vec![number_query(), number_query()], subject_policy()),
            (vec![number_query()], subject_policy()),
            (vec![number_query(), string_query()], plain),
        ] {
            assert!(seat_check(&qs, &recs, &hole, &policy, &opening).is_err(), "seat: {qs:?} {policy:?}");
            assert!(subject(&qs, &inner, &hole, &policy).is_err(), "prover: {qs:?} {policy:?}");
        }
        let good = [number_query(), string_query()];
        assert!(seat_check(&good, &recs, &hole, &subject_policy(), &opening).is_ok());
    }

    /// Without the subject flag the fact carries no subject, and whatever prints it says it is
    /// about the credential holder.
    #[test]
    fn a_fact_without_a_subject_is_about_the_credential_holder() {
        let recs = response("1500", "alice", 0);
        let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        let (seat, _) = run(&recs, &number_query(), &policy, None, None).notary.unwrap();
        assert_eq!(seat.subject, FactSubject::NONE);
        assert!(pqtlsn_sol_wire::fact::about(&seat.policy).contains("holder of the credential"));
        assert!(seat.to_string().contains("holder of the credential"), "{seat}");
        let with = run_queries(&recs, &[number_query(), string_query()], &subject_policy(), None, None).notary.unwrap().0;
        assert!(with.to_string().contains("alice") && !with.to_string().contains("holder of the credential"), "{with}");
    }

    /// C13: the certificate accepts the value at the pointer (a number, a string, a lone "0" whose
    /// '0' and '1' leave different number sub-states) and refuses a hole that takes in a
    /// structural byte or has the wrong class; completions other than the fillers extract as
    /// themselves.
    #[test]
    fn the_hole_certificate_checks_every_class_byte_at_every_position() {
        let recs = response("1500", "alice", 0);
        let inner = decrypt(&SATS, &recs).unwrap();
        let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        let hole = locate(&number_query(), &inner, &policy).unwrap();
        let o = hole_certificate(&number_query(), &inner, &hole, &policy).unwrap();
        assert_eq!((o.value().len(), o.kind), (4, TYPE_NUMBER));
        // Every completion in the class, not only the fillers, extracts as itself.
        for w in ["1000", "9999", "1234", "5070"] {
            let mut x = inner.clone();
            x[hole.record as usize][hole.range()].copy_from_slice(w.as_bytes());
            let (stream, _) = content(&x, &Hole { record: u32::MAX, ..hole }, None).unwrap();
            assert_eq!(extract(&number_query(), &stream).unwrap().0, w.as_bytes());
        }
        // A hole that starts one byte early takes in the ':' before the value: refused, as is one
        // that ends one byte late (the ','), and a string-class hole over a number.
        for (h, p) in [
            (Hole { start: hole.start - 1, len: hole.len + 1, ..hole }, policy),
            (Hole { len: hole.len + 1, ..hole }, policy),
            (hole, FactPolicy::new(KECCAK256, &[0; 32]).unwrap()),
        ] {
            assert!(hole_certificate(&number_query(), &inner, &h, &p).is_err(), "{h:?}");
        }
        // The string class at the memo: 93 bytes at each of 5 positions.
        let sp = FactPolicy::new(KECCAK256, &[0; 32]).unwrap();
        assert_eq!(class_bytes(&sp, 0, 5).count(), 93);
        assert_eq!((class_bytes(&policy, 0, 4).count(), class_bytes(&policy, 1, 4).count(), class_bytes(&policy, 0, 1).count()), (9, 10, 10));
        let sh = locate(&string_query(), &inner, &sp).unwrap();
        assert_eq!(hole_certificate(&string_query(), &inner, &sh, &sp).unwrap().value().len(), 5);
        // The number "0" alone: the class at a one-digit hole includes '0', which leaves the
        // extractor in another number sub-state than '1' to '9' (two states in `S 1`, joined by
        // the ',' after it).
        let recs0 = response("0", "alice", 0);
        let inner0 = decrypt(&SATS, &recs0).unwrap();
        let h0 = locate(&number_query(), &inner0, &policy).unwrap();
        assert!(hole_certificate(&number_query(), &inner0, &h0, &policy).is_ok());
    }

    /// The certificate's byte classes are the emitted class circuits' (`digit_class`,
    /// `json_str_class`, whose Lean evaluation theorems state them), on all 256 bytes.
    #[test]
    fn the_certificate_classes_are_the_attested_classes() {
        let bits = |v: u8| (0..8).map(|i| (v >> i) & 1 == 1).collect::<Vec<_>>();
        let dec = FactPolicy::new(AT_LEAST, b"1").unwrap();
        let st = FactPolicy::new(KECCAK256, &[0; 32]).unwrap();
        for v in 0u8..=255 {
            let digit = Artifact::DigitClass.circuit().eval(&bits(v))[0];
            let string = Artifact::JsonStrClass.circuit().eval(&bits(v))[0];
            assert_eq!(class_bytes(&dec, 1, 2).any(|c| c == v), digit, "{v}");
            assert_eq!(class_bytes(&st, 0, 1).any(|c| c == v), string, "{v}");
        }
    }
}
