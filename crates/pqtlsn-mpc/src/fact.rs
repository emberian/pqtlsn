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
//! The seat runs the request's extractor ([`pqtlsn_sol_extract`]) over the skeleton with the hole
//! filled by two different fillers of the hole's class, and requires the extracted value to be
//! exactly the filler both times, with the expected JSON type. With the class bits attested, every
//! hidden byte is one on which the extractor's state machine loops without a structural change (a
//! digit inside a number's integer part, or string content that is neither a quote nor a
//! backslash; study §A.4, S3), so every completion of the hole in its class parses to the same
//! skeleton with the hole as the value. The study's Lean statement of that self-loop property over
//! a model of the extractor does not exist yet; the two-filler check is a test of it on this
//! document, not a proof.
//!
//! # What is signed
//!
//! The submitter posts the claimed output on-chain ([`pqtlsn_sol_wire::fact::FactBody`]); the seat
//! signs [`pqtlsn_sol_wire::fact::FactRelease`] with the fact digest it computed itself, so a
//! release counts only for the value the submitter posted.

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
use pqtlsn_sol_extract::{Extractor, Query, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_wire::fact::{FactBody, FactPolicy, AT_LEAST, AT_MOST, EQUALS, KECCAK256, MAX_DIGITS, MAX_STRING};
use pqtlsn_sol_wire::records::split;

/// The inner content type of application data (RFC 8446 §5.1).
const APPLICATION_DATA: u8 = 0x17;
/// Of a handshake message; only `NewSessionTicket` (4) may follow the handshake here.
const HANDSHAKE: u8 = 0x16;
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
/// type is hidden, any content type other than application data and a `NewSessionTicket`, and a
/// hole outside an application-data record's content.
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

fn fillers(policy: &FactPolicy) -> [u8; 2] {
    if decimal(policy) {
        *b"17"
    } else {
        *b"az"
    }
}

/// The seat's checks before it signs a fact, on the opened values: every record's tag verifies
/// under its opened Poly1305 key over the committed ciphertext; the content types are visible and
/// allowed; the hole is exactly the value the request's query selects, of the predicate's type
/// (two fillers); every hidden byte is in its class. Returns the fact.
pub fn seat_check(query: &Query, records: &[Vec<u8>], hole: &Hole, policy: &FactPolicy, o: &FactOpening) -> Result<FactBody> {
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
    let want = if decimal(policy) { TYPE_NUMBER } else { TYPE_STRING };
    for f in fillers(policy) {
        let (stream, at) = content(&o.inner, hole, Some(f))?;
        if at.is_none() {
            return Err(MpcError::Refused("the hole is not in application data"));
        }
        let filled = vec![f; hole.len as usize];
        match extract(query, &stream) {
            Some((v, kind)) if v == filled && kind == want => {}
            _ => return Err(MpcError::Refused("the hole is not the value the query selects")),
        }
    }
    if policy.predicate == KECCAK256 && o.output != 1 {
        return Err(MpcError::Refused("the digest assertion does not hold"));
    }
    FactBody::new(*policy, o.output).ok_or(MpcError::Refused("fact output"))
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
/// the hole is the occurrence of them in an application-data record that two fillers move.
pub fn locate(query: &Query, inner: &[Vec<u8>], policy: &FactPolicy) -> Result<Hole> {
    let none = Hole { record: u32::MAX, start: 0, len: 0 };
    let (stream, _) = content(inner, &none, None)?;
    let (value, _) = extract(query, &stream).ok_or(MpcError::Refused("the response has no value at the pointer"))?;
    if value.is_empty() {
        return Err(MpcError::Refused("an empty value"));
    }
    for (i, pt) in inner.iter().enumerate() {
        let Some(t) = pt.iter().rposition(|b| *b != 0) else { continue };
        if pt[t] != APPLICATION_DATA {
            continue;
        }
        for start in 0..t.saturating_sub(value.len() - 1) {
            if pt[start..start + value.len()] != value[..] {
                continue;
            }
            let hole = Hole { record: i as u32, start: start as u32, len: value.len() as u32 };
            let moves = fillers(policy)
                .iter()
                .all(|f| content(inner, &hole, Some(*f)).ok().and_then(|(s, _)| extract(query, &s)).is_some_and(|(v, _)| v == vec![*f; value.len()]));
            if moves {
                return Ok(hole);
            }
        }
    }
    Err(MpcError::Refused("the value is not inside one record"))
}

/// Prover, after [`Gtp::prover_accept_reveal`]: locate the hole, send it, attest the fact stage
/// with opened outputs. The caller then runs [`Gtp::prover_send_proof`]. Returns the hole and the
/// opening (whose `output` is the fact to post).
pub fn prove_fact(
    gtp: &mut Gtp,
    party: &mut Party,
    sats: &[Handle],
    records: &[Vec<u8>],
    query: &Query,
    policy: &FactPolicy,
) -> Result<(Hole, FactOpening)> {
    let bits: Option<Vec<u8>> = sats.iter().map(|h| gtp.kept_clear(*h)).collect();
    let secret = bytes(&bits.ok_or(MpcError::Protocol("the reveal first"))?);
    let inner = decrypt(&secret, records)?;
    let hole = locate(query, &inner, policy)?;
    Ok((hole, attest_hole(gtp, party, sats, records, &hole, policy)?))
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
    query: &Query,
    policy: &FactPolicy,
) -> Result<(FactBody, FactOpening)> {
    let hole = Hole::from_bytes(&party.net.recv(PROVER)?).ok_or(MpcError::Malformed("hole"))?;
    let stage = fact_stage(sats, records, &hole, policy)?;
    let out = gtp.attest_open(party, &stage, &[])?;
    let o = FactOpening::decode(records, &hole, policy, &out)?;
    Ok((seat_check(query, records, &hole, policy, &o)?, o))
}

/// What [`crate::session::SessionParty::fact_after_commit`] ends with.
#[derive(Debug)]
pub enum FactOutcome {
    /// The prover: where the field was and what the stage opened (`opening.output` is the fact to
    /// post with `PostFact`).
    Prover { hole: Hole, opening: FactOpening },
    /// The seat: the fact it checked and whose proof verified, to sign as a
    /// [`pqtlsn_sol_wire::fact::FactRelease`] over the posted digest.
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
        query: &Query,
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
            let (hole, opening) = prove_fact(g, party, &sats, records, query, policy)?;
            g.prover_send_proof(party)?;
            Ok(FactOutcome::Prover { hole, opening })
        } else {
            if !g.notary_reveal(party, accept && ours)? {
                return Ok(FactOutcome::Declined);
            }
            let checked = check_fact(g, party, &sats, records, query, policy);
            // The proof is received whatever the checks said; a fact is returned only if both pass.
            let verified = g.notary_verify(party);
            let (fact, _) = checked?;
            verified?;
            Ok(FactOutcome::Seat { fact })
        }
    }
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
        let http = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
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

    fn number_query() -> Query {
        Query::json(b"application/json", &[Seg::Key(b"balance")], TYPE_NUMBER, 1 << 16, false).unwrap()
    }

    fn string_query() -> Query {
        Query::json(b"application/json", &[Seg::Key(b"memo")], TYPE_STRING, 1 << 16, false).unwrap()
    }

    struct Run {
        prover: Result<(Hole, FactOpening)>,
        notary: Result<(FactBody, FactOpening)>,
        verified: Result<bool>,
        ands: usize,
    }

    /// One session: the application stand-in, the reveal, the fact stage (the prover's own hole,
    /// or `hole`), the proof. `lie` flips the prover's opened output bit at that index.
    fn run(records: &[Vec<u8>], query: &Query, policy: &FactPolicy, hole: Option<Hole>, lie: Option<usize>) -> Run {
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
                    None => prove_fact(&mut p.gtp, &mut p.party, &sats, records, query, policy),
                    Some(h) => attest_hole(&mut p.gtp, &mut p.party, &sats, records, &h, policy).map(|o| (h, o)),
                };
                let ands = p.gtp.proof_ands();
                let v = if got.is_ok() { p.gtp.prover_send_proof(&mut p.party) } else { Ok(false) };
                Ok((Some(got), None, v, ands))
            } else {
                assert!(p.gtp.notary_reveal(&mut p.party, true)?);
                let got = check_fact(&mut p.gtp, &mut p.party, &sats, records, query, policy);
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
        // A digest that is not the field's: the seat refuses to sign.
        let policy = FactPolicy::new(KECCAK256, &[7; 32]).unwrap();
        assert!(run(&recs, &string_query(), &policy, None, None).notary.is_err());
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
}
