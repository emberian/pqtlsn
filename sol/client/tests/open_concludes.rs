//! `Settle` waits while a request is RELEASED, so every escrowed amount depends on `Open`
//! concluding for every buffer `Seal` accepts. Property: for any buffer `records::tile` accepts
//! (well-formed records under the secret, records under another key, random bytes, every content
//! type, KeyUpdates, alerts, padding) under either suite the program opens and any secret, repeated `OpenState::open` calls with any
//! budget never fail, advance at every call, and reach `Progress::Done`.
//!
//! Under a request's response check (`account::request::CHECK`) the chain judges the committed
//! records by the prover's commit rule (`pqtlsn_wire::check::step`): it must read each record as the check read
//! it (`pqtlsn_mpc::respcheck::Verdict`: the tag under the key of its generation at its sequence
//! number there, the last inner-plaintext byte, a 3-byte alert's description, whether it is one
//! `KeyUpdate`), moving to the server's next secret exactly where the rule says, so a prefix the
//! rule admits never faults, and a stream it refuses faults with the rule's own code. The check
//! reads both suites the program opens (`table::Rule::CheckProfile`): the Poly1305 tag under
//! ChaCha20-Poly1305, the GHASH tag under AES-128-GCM; every property here holds under each.

use pqtlsn_crypto::{aead, tls13};
use pqtlsn_crypto::{kdf::HashAlg, sha2};
use pqtlsn_sbf_crypto::hkdf;
use pqtlsn_sol_client::canned::{self, Suite};
use pqtlsn_sol_extract::{Extractor, Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_program::open::{fault, OpenState, Outcome, Progress, Put, Readers};
use pqtlsn_sol_wire::account::request::{CHECK_CLOSE, CHECK_TAGS, SUITE_AES_128_GCM, SUITE_CHACHA20_POLY1305};

/// The suites the response check reads (`table::Rule::CheckProfile`), each with the byte `Commit`
/// writes for it (`account::request::SUITE`).
const CHECKED_SUITES: [(Suite, u8); 2] = [(Suite::ChaCha20Poly1305Sha256, SUITE_CHACHA20_POLY1305), (Suite::Aes128GcmSha256, SUITE_AES_128_GCM)];

/// The byte `Commit` writes for `suite`.
fn suite_byte(suite: Suite) -> u8 {
    CHECKED_SUITES.iter().find(|(s, _)| *s == suite).expect("a suite the check reads").1
}
use pqtlsn_wire::check::{self as commit_rule, CLOSED};
use pqtlsn_wire::records::{tile, MAX_PAYLOAD};

struct HostSha;
impl hkdf::Sha256 for HostSha {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut s = sha2::Sha256::new();
        for p in parts {
            s.update(p);
        }
        s.finalize()
    }
}

/// xorshift64*.
pub(crate) struct Rng(pub(crate) u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn vec(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// A response the query answers, so some cases fulfil.
fn http(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nDate: Wed, 09 Dec 2026 12:00:00 GMT\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Records for one case, every one of a length `tile` accepts: a quarter of the time a whole
/// response as a server sends it (fragmented, padded, with tickets, a KeyUpdate, a close_notify),
/// otherwise a random mix; every record that is sealed is sealed under `suite`.
pub(crate) fn records(rng: &mut Rng, sats: &[u8; 32], suite: Suite) -> Vec<Vec<u8>> {
    let seal = |secret: &[u8], seq, content: &[u8], ctype, padding| canned::seal_with(suite, secret, seq, content, ctype, padding);
    if rng.below(4) == 0 {
        let mut spec = canned::Spec::new(&http("{\"data\":{\"price\":42}}"));
        spec.suite = suite;
        spec.record_size = 1 + rng.below(200) as usize;
        spec.padding = rng.below(32) as usize;
        spec.tickets = rng.below(3) as usize;
        spec.key_update_after = (rng.below(2) == 0).then_some(1);
        spec.close_notify = rng.below(2) == 0;
        return canned::records(&spec, sats);
    }
    let mut secret = sats.to_vec();
    let mut seq = 0u64;
    let mut out = Vec::new();
    let resp = http("{\"data\":{\"price\":42}}");
    let mut resp_at = 0;
    for _ in 0..1 + rng.below(8) {
        let padding = if rng.below(4) == 0 { rng.below(64) as usize } else { 0 };
        let rec = match rng.below(10) {
            0 | 1 => {
                // The next piece of the HTTP response.
                let take = (1 + rng.below(40) as usize).min(resp.len() - resp_at).max(1);
                let piece = if resp_at < resp.len() { resp[resp_at..resp_at + take].to_vec() } else { b"x".to_vec() };
                resp_at = (resp_at + take).min(resp.len());
                seal(&secret, seq, &piece, 23, padding)
            }
            2 => seal(&secret, seq, &canned::ticket(rng.next() as u8), 22, padding),
            3 => {
                let r = seal(&secret, seq, &[24, 0, 0, 1, rng.below(3) as u8], 22, padding);
                secret = pqtlsn_crypto::kdf::hkdf_expand_label(HashAlg::Sha256, &secret, "traffic upd", &[], 32);
                seq = 0;
                out.push(r);
                continue;
            }
            4 => seal(&secret, seq, &[rng.below(3) as u8, rng.next() as u8], 21, padding),
            5 => {
                // Any content type, any content, possibly all zeros.
                let n = rng.below(200) as usize;
                let content = if rng.below(3) == 0 { vec![0; n] } else { rng.vec(n) };
                seal(&secret, seq, &content, rng.next() as u8, padding)
            }
            6 => {
                // Under another key: fails its tag.
                let (other, n) = (rng.vec(32), 1 + rng.below(300) as usize);
                seal(&other, seq, &rng.vec(n), 23, padding)
            }
            8 => {
                // A handshake message the server sent behind a valid tag that the framer refuses
                // (an unknown type, or a KeyUpdate of the wrong length): nobody's fault but the
                // server's, and the records after it are still read in order.
                let m: &[u8] = if rng.below(2) == 0 { &[99, 0, 0, 1, 0] } else { &[24, 0, 0, 2, 0, 0] };
                seal(&secret, seq, m, 22, padding)
            }
            7 if rng.below(3) == 0 => {
                // A ticket and a KeyUpdate in one record: the framer completes it, the commit
                // rule does not follow it; the server moves on, or not.
                let mut m = canned::ticket(rng.next() as u8);
                m.extend_from_slice(&[24, 0, 0, 1, rng.below(2) as u8]);
                let r = canned::seal_with(suite, &secret, seq, &m, 22, padding);
                if rng.below(2) == 0 {
                    secret = pqtlsn_crypto::kdf::hkdf_expand_label(HashAlg::Sha256, &secret, "traffic upd", &[], 32);
                    seq = 0;
                } else {
                    seq += 1;
                }
                out.push(r);
                continue;
            }
            7 => {
                // The largest record a server may send.
                let n = MAX_PAYLOAD - 17 - padding.min(200);
                seal(&secret, seq, &rng.vec(n), 23, padding.min(200))
            }
            _ => {
                // Random bytes behind a valid header.
                let span = if rng.below(4) == 0 { (MAX_PAYLOAD - 16) as u64 } else { 400 };
                let len = 17 + rng.below(span) as usize;
                let mut r = vec![0x17, 0x03, 0x03];
                r.extend((len as u16).to_be_bytes());
                r.extend(rng.vec(len));
                r
            }
        };
        seq += 1;
        out.push(rec);
    }
    out
}

/// Records of a server that updates its keys often, so that streams past the rule's cap
/// (`check::MAX_FOLLOWED_KEY_UPDATES`) come up: 2 to 13 records, each a lone `KeyUpdate` (any
/// `request_update`, the valid two most often) with a chance of two in five, after which the server
/// moves to its next secret three times in four (TLS) or stays; otherwise a piece of the answer, a
/// ticket, a `close_notify` or a record under another key. Every record sealed under `suite`.
fn updating_records(rng: &mut Rng, sats: &[u8; 32], suite: Suite) -> Vec<Vec<u8>> {
    let seal = |secret: &[u8], seq, content: &[u8], ctype| canned::seal_with(suite, secret, seq, content, ctype, 0);
    let resp = http("{\"data\":{\"price\":42}}");
    let (mut secret, mut seq, mut at) = (sats.to_vec(), 0u64, 0usize);
    let mut out = Vec::new();
    for _ in 0..2 + rng.below(12) {
        let rec = match rng.below(10) {
            0..=3 => {
                let r = seal(&secret, seq, &[24, 0, 0, 1, [0, 1, 0, 1, 2][rng.below(5) as usize]], 22);
                if rng.below(4) != 0 {
                    secret = pqtlsn_crypto::kdf::hkdf_expand_label(HashAlg::Sha256, &secret, "traffic upd", &[], 32);
                    seq = 0;
                } else {
                    seq += 1;
                }
                out.push(r);
                continue;
            }
            4..=7 => {
                let take = (1 + rng.below(30) as usize).min(resp.len() - at.min(resp.len())).max(1);
                let piece = if at < resp.len() { resp[at..at + take].to_vec() } else { b"x".to_vec() };
                at = (at + take).min(resp.len());
                seal(&secret, seq, &piece, 23)
            }
            8 => seal(&secret, seq, &canned::ticket(rng.next() as u8), 22),
            _ if rng.below(2) == 0 => seal(&secret, seq, &[1, 0], 21),
            _ => seal(&rng.vec(32), seq, b"elsewhere", 23),
        };
        seq += 1;
        out.push(rec);
    }
    out
}

#[test]
fn opening_any_sealable_buffer_concludes() {
    let q = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut fulfilled, mut other) = ([0; 2], 0);
    for case in 0..400 {
        let sats: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let (suite, suite_byte) =
            if case % 2 == 0 { (Suite::ChaCha20Poly1305Sha256, SUITE_CHACHA20_POLY1305) } else { (Suite::Aes128GcmSha256, SUITE_AES_128_GCM) };
        let recs = records(&mut rng, &sats, suite);
        let buf: Vec<u8> = recs.concat();
        let n = tile(&buf).unwrap_or_else(|| panic!("case {case}: a generated buffer does not tile"));
        assert_eq!(n as usize, recs.len());
        // The secret the seats release is the one the records are under, or (a third of the
        // time) another: opening concludes either way.
        let secret = if rng.below(3) == 0 { core::array::from_fn(|_| rng.next() as u8) } else { sats };
        let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).unwrap();
        // One to eight queries, the first the price, the rest random among a few.
        let others = [
            q,
            Query::json(b"application/json", &[Seg::Key(b"data")], pqtlsn_sol_extract::TYPE_STRING, 1 << 20, false).unwrap(),
            Query::json(b"application/json", &[Seg::Key(b"nope")], TYPE_NUMBER, 1 << 20, true).unwrap(),
            Query::json(b"text/plain", &[Seg::Key(b"data")], TYPE_NUMBER, 1 << 20, false).unwrap(),
        ];
        let n_q = 1 + rng.below(8) as usize;
        let queries: Vec<Query> = (0..n_q).map(|k| if k == 0 || rng.below(2) == 0 { q } else { others[rng.below(4) as usize] }).collect();
        let (mut ext, mut spec) = (vec![Extractor::new(); n_q], vec![Extractor::new(); n_q]);
        // One to three requests: the responses split, and opening concludes whatever their count.
        let requests = 1 + rng.below(3) as u32;
        let mut x = Readers { queries: &queries, ext: &mut ext, spec: &mut spec, requests };
        assert!(st.reveal(&HostSha, &mut x, &secret, suite_byte));
        let budgets = [1u32, 17, 63, 64, 65, 255, 256, 257, 1000, 14_336, 1 << 20];
        let mut calls = 0usize;
        let mut pos = st.position();
        let outcome = loop {
            let budget = if rng.below(2) == 0 { budgets[rng.below(budgets.len() as u64) as usize] } else { 1 + rng.below(5000) as u32 };
            calls += 1;
            assert!(calls <= buf.len() + recs.len() + 1, "case {case}: no conclusion after {calls} calls");
            let mut seen = 0usize;
            let check = [0, CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE][case % 3];
            match st.open(&HostSha, &mut x, &buf, n, budget, check, false, |p| match p {
                Put::Query { k, .. } => {
                    assert_eq!(k, seen, "results in query order");
                    seen += 1;
                }
                Put::Entry { .. } => {
                    assert_eq!(seen, n_q, "a response's entry after each of its queries' results");
                    seen = 0;
                }
            }) {
                Ok(Progress::Done(o)) => break o,
                Ok(Progress::More) => {
                    let now = st.position();
                    assert!(now > pos, "case {case}: an open call made no progress ({pos:?} -> {now:?}, budget {budget})");
                    pos = now;
                }
                Err(e) => panic!("case {case}: open failed with {e:?} at {:?}, budget {budget}", st.position()),
            }
        };
        if matches!(outcome, Outcome::Fulfilled { .. }) {
            fulfilled[case % 2] += 1;
        } else {
            other += 1;
        }
    }
    // The generator reaches both kinds of conclusion (a fulfilment is rare here, a few in 400; each
    // suite's own is `aes128_gcm_records_open_as_chacha20_poly1305_records_do`'s).
    assert!(fulfilled[0] + fulfilled[1] > 0 && other > 0, "fulfilled {fulfilled:?}, other {other}");
}

/// What the check opens of a record (`respcheck::Verdict`): whether its tag holds, its last
/// inner-plaintext byte, whether its inner plaintext is a 3-byte alert with description 0, and
/// whether it is one `KeyUpdate` (`check::key_update`).
type View = (bool, u8, bool, bool);

/// `SATS_(n+1)` from `SATS_n` (RFC 8446 section 7.2).
fn next(secret: &[u8; 32]) -> [u8; 32] {
    pqtlsn_crypto::kdf::hkdf_expand_label(HashAlg::Sha256, secret, "traffic upd", &[], 32).try_into().unwrap()
}

/// One record as the response check reads it (`respcheck`'s verdict for one record): under
/// `suite`'s write key and IV of the server traffic secret `secret` (`tls13::traffic_keys` of 32
/// bytes for ChaCha20-Poly1305, 16 for AES-128-GCM) at sequence number `seq`, its header the
/// associated data. The native model of the computation, from `pqtlsn-crypto`'s AEADs (not the
/// program's): the one function a test swaps for the verdict bits the emitted programs compute.
fn checked_record(suite: Suite, secret: &[u8; 32], seq: u64, rec: &[u8]) -> View {
    let alg = match suite {
        Suite::ChaCha20Poly1305Sha256 => aead::AeadAlg::ChaCha20Poly1305,
        Suite::Aes128GcmSha256 => aead::AeadAlg::Aes128Gcm,
        Suite::Aes256GcmSha384 => panic!("the check reads no SHA-384 suite"),
    };
    let (key, iv) = tls13::traffic_keys(HashAlg::Sha256, secret, alg.key_len());
    match aead::open(alg, &key, &tls13::record_nonce(&iv, seq), &rec[..5], &rec[5..]) {
        Some(inner) => {
            let last = *inner.last().unwrap();
            (true, last, last == 21 && inner.len() == 3 && inner[1] == 0, commit_rule::key_update(&inner))
        }
        None => (false, 0, false, false),
    }
}

/// Each record as the response check reads it (`respcheck::check`) under `suite`: from `SATS_0`,
/// each record under its generation's key at its sequence number there ([`checked_record`]),
/// moving to the next secret where the commit rule says (`check::updates`); and the secret the
/// check ends on.
fn check_view(suite: Suite, recs: &[Vec<u8>], sats: &[u8; 32]) -> (Vec<View>, [u8; 32]) {
    let mut secret = *sats;
    let (mut seq, mut rule) = (0u64, 0u32);
    let mut out = Vec::with_capacity(recs.len());
    for (i, r) in recs.iter().enumerate() {
        let v = checked_record(suite, &secret, seq, r);
        rule = commit_rule::step(rule, i as u32, v.0, v.1, v.2, v.3);
        if commit_rule::updates(rule) {
            secret = next(&secret);
            seq = 0;
        } else {
            seq += 1;
        }
        out.push(v);
    }
    (out, secret)
}

/// Open `recs` (a session under `suite`, released under `sats`) to the end under `check`; also the
/// secret the opening ends on (moved by every `KeyUpdate` it followed).
fn open_all(suite: Suite, recs: &[Vec<u8>], sats: &[u8; 32], check: u8) -> (Outcome, [u8; 32]) {
    let q = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap();
    let buf: Vec<u8> = recs.concat();
    let n = tile(&buf).unwrap();
    let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).unwrap();
    let queries = [q];
    let (mut ext, mut spec) = ([Extractor::new()], [Extractor::new()]);
    let mut x = Readers { queries: &queries, ext: &mut ext, spec: &mut spec, requests: 1 };
    assert!(st.reveal(&HostSha, &mut x, sats, suite_byte(suite)));
    loop {
        if let Progress::Done(o) = st.open(&HostSha, &mut x, &buf, n, 4096, check, false, |_| {}).unwrap() {
            return (o, st.secret);
        }
    }
}

/// The rule over a whole view.
fn rule_of(view: &[View]) -> u32 {
    view.iter().enumerate().fold(0, |r, (i, &(ok, last, close, ku))| commit_rule::step(r, i as u32, ok, last, close, ku))
}

/// The honest prover's commitment by the rule over the check's view: the records through the first
/// `close_notify`, or all; nothing on a refusal (or under `CHECK_CLOSE` without a `close_notify`).
fn honest_prefix(view: &[View], check: u8) -> Option<usize> {
    let mut rule = 0;
    for (i, &(ok, last, close, ku)) in view.iter().enumerate() {
        rule = commit_rule::step(rule, i as u32, ok, last, close, ku);
        if commit_rule::refusal(rule) != 0 {
            return None;
        }
        if rule & CLOSED != 0 {
            return Some(i + 1);
        }
    }
    (check & CHECK_CLOSE == 0).then_some(view.len())
}

fn faulted(o: Outcome) -> Option<u32> {
    match o {
        Outcome::Faulted(code) => Some(code),
        _ => None,
    }
}

#[test]
fn the_chain_judges_committed_records_as_the_check_read_them() {
    let mut rng = Rng(0x5851_f42d_4c95_7f2d);
    // Per suite (`CHECKED_SUITES` order): honest commitments, faults, KeyUpdates followed under the
    // check and without it, streams past the cap.
    let (mut honest, mut faults, mut followed, mut updated, mut capped) = ([0; 2], [0; 2], [0; 2], [0; 2], [0; 2]);
    for case in 0..1200 {
        let sats: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        // The check reads both suites the program opens (`table::Rule::CheckProfile`): eight cases
        // under one, eight under the other, so each suite meets both checks and the servers that
        // update their keys often (every eighth case).
        let at = (case / 8) % 2;
        let suite = CHECKED_SUITES[at].0;
        let recs = if case % 8 == 7 { updating_records(&mut rng, &sats, suite) } else { records(&mut rng, &sats, suite) };
        let check = if case % 2 == 0 { CHECK_TAGS } else { CHECK_TAGS | CHECK_CLOSE };
        let (view, check_secret) = check_view(suite, &recs, &sats);
        // Streams with a lone KeyUpdate the rule admits past its cap, which it does not follow.
        capped[at] += usize::from(view.iter().filter(|v| v.0 && v.1 == 22 && v.3).count() > commit_rule::MAX_FOLLOWED_KEY_UPDATES as usize);
        // What the honest prover commits is never a fault, whatever else the chain concludes.
        if let Some(k) = honest_prefix(&view, check).filter(|&k| k > 0) {
            let (o, _) = open_all(suite, &recs[..k], &sats, check);
            assert!(!matches!(o, Outcome::Faulted(_)), "case {case}, {suite:?}: an honest commitment of {k} records faulted: {o:?}");
            honest[at] += 1;
        }
        // The whole stream, KeyUpdates and all: the chain's fault is exactly the rule's verdict
        // on the check's view, and the chain ends on the check's key.
        let want = commit_rule::verdict(rule_of(&view), view.len() as u32, check, false);
        let (o, chain_secret) = open_all(suite, &recs, &sats, check);
        assert_eq!(chain_secret, check_secret, "case {case}, {suite:?}: the chain and the check moved apart");
        assert_eq!(faulted(o), want, "case {case}, {suite:?}: the rule says {want:?} and the chain concluded {o:?}");
        faults[at] += usize::from(want.is_some());
        followed[at] += usize::from(check_secret != sats);
        // Without the check the chain follows a KeyUpdate as the framer reads it, and faults nobody.
        let (o, plain_secret) = open_all(suite, &recs, &sats, 0);
        assert!(!matches!(o, Outcome::Faulted(_)), "case {case}, {suite:?}: a fault without the check");
        updated[at] += usize::from(plain_secret != sats);
    }
    for (at, (suite, _)) in CHECKED_SUITES.iter().enumerate() {
        assert!(
            honest[at] > 0 && faults[at] > 0 && followed[at] > 0 && updated[at] > 0 && capped[at] > 0,
            "{suite:?}: honest {}, faulted {}, KeyUpdates followed under the check {}, without it {}, past the cap {}",
            honest[at],
            faults[at],
            followed[at],
            updated[at],
            capped[at]
        );
    }
}

/// A whole response under `suite` after a genuine server `KeyUpdate`, sealed by `canned` (`secret`
/// advances).
fn updated_stream(suite: Suite, sats: &[u8; 32], close_notify: bool) -> Vec<Vec<u8>> {
    let mut spec = canned::Spec::new(&http("{\"data\":{\"price\":42}}"));
    spec.suite = suite;
    spec.record_size = 40;
    spec.key_update_after = Some(1);
    spec.close_notify = close_notify;
    canned::records(&spec, sats)
}

/// A server `KeyUpdate` alone in its record, then the rest under the next secret (TLS as specified):
/// the check sees the update (one opened bit), moves, and passes the records after it; the honest
/// prover commits them and the chain, moving by the same rule, answers under either check (without
/// `close_notify`, `CHECK_CLOSE` refuses at the last record, as for any stream). Controls, each
/// the rule's own code at the record it names: a bit flipped in the record after the update
/// (BAD_TAG there); the stream cut right after the update (only `CHECK_CLOSE` refuses it). Under
/// both suites the check reads.
#[test]
fn under_the_check_a_server_key_update_alone_in_its_record_is_followed_and_answered() {
    use pqtlsn_wire::check::{BAD_TAG, NO_CLOSE};
    let sats = [7u8; 32];
    let ku = 1;
    for (suite, _) in CHECKED_SUITES {
        for close in [true, false] {
            let recs = updated_stream(suite, &sats, close);
            // Record 0 is the first piece, record 1 the KeyUpdate, record 2 the first under SATS_1.
            assert_eq!(recs[ku].len(), 27);
            let (view, after) = check_view(suite, &recs, &sats);
            assert!(view[ku].3 && view[ku + 1].0, "{suite:?}: the check sees the update and passes the record after it");
            assert_eq!(after, next(&sats));
            assert!(matches!(open_all(suite, &recs, &sats, 0).0, Outcome::Fulfilled { .. }));
            for check in [CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE] {
                let (o, at) = open_all(suite, &recs, &sats, check);
                assert_eq!(at, after, "{suite:?}, close_notify {close}, check {check}: the chain moved as the check did");
                if close || check & CHECK_CLOSE == 0 {
                    assert_eq!(honest_prefix(&view, check), Some(recs.len()));
                    assert!(matches!(o, Outcome::Fulfilled { .. }), "{suite:?}, close_notify {close}, check {check}: {o:?}");
                } else {
                    assert_eq!(honest_prefix(&view, check), None);
                    assert_eq!(o, Outcome::Faulted(NO_CLOSE | (recs.len() as u32 - 1) << 8));
                }
                let mut flipped = recs.clone();
                flipped[ku + 1][7] ^= 1;
                assert_eq!(honest_prefix(&check_view(suite, &flipped, &sats).0, check), None);
                assert_eq!(open_all(suite, &flipped, &sats, check).0, Outcome::Faulted(BAD_TAG | (ku as u32 + 1) << 8));
                let cut = &recs[..ku + 1];
                let want = (check & CHECK_CLOSE != 0).then_some(NO_CLOSE | (ku as u32) << 8);
                assert_eq!(faulted(open_all(suite, cut, &sats, check).0), want, "{suite:?}: truncated after the update, check {check}");
            }
        }
    }
}

/// The attack the module doc of `open.rs` names, against the rule that follows: a server the
/// requester runs sends a `KeyUpdate` alone in its record and seals what follows under the old key,
/// numbered on. The check, moving, fails the record after the update: the honest prover commits
/// nothing (the request expires, nobody is charged); a prover that commits anyway is the rule's
/// BAD_TAG there, FAULTED. And a `KeyUpdate` the rule does not follow (after a ticket in one
/// record), then records under the old key: the check, not moving, passes them, the honest prover
/// commits, and the chain, not moving either, faults nobody and takes no answer from records a TLS
/// client would have refused (`STALE_KEY`, NO_ANSWER); the same records under the next key fail in
/// the check (no commitment) and fault a prover that commits them. Under both suites the check
/// reads.
#[test]
fn a_server_sealing_past_its_key_update_under_the_old_key_faults_nobody_honest() {
    use pqtlsn_wire::check::BAD_TAG;
    let sats = [9u8; 32];
    let body = http("{\"data\":{\"price\":42}}");
    let (a, b) = body.split_at(20);
    for (suite, _) in CHECKED_SUITES {
        let seal = |secret: &[u8; 32], seq, content: &[u8], ctype| canned::seal_with(suite, secret, seq, content, ctype, 0);
        let recs = vec![seal(&sats, 0, a, 23), seal(&sats, 1, &[24, 0, 0, 1, 0], 22), seal(&sats, 2, b, 23), seal(&sats, 3, &[1, 0], 21)];
        let (view, _) = check_view(suite, &recs, &sats);
        for check in [CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE] {
            assert_eq!(honest_prefix(&view, check), None, "{suite:?}: the honest prover does not commit");
            assert_eq!(open_all(suite, &recs, &sats, check).0, Outcome::Faulted(BAD_TAG | 2 << 8), "{suite:?}, check {check}");
        }
        // The answer whole before the update, the update last: the update itself is no fault.
        let body_whole = [recs[0].clone(), seal(&sats, 1, b, 23), seal(&sats, 2, &[24, 0, 0, 1, 0], 22)];
        assert!(matches!(open_all(suite, &body_whole, &sats, CHECK_TAGS).0, Outcome::Fulfilled { .. }), "{suite:?}");
        // Without the check the chain follows the update and the record after it fails: nobody's fault.
        assert!(matches!(open_all(suite, &recs, &sats, 0).0, Outcome::NoAnswer(_)), "{suite:?}");

        // A ticket and a KeyUpdate in one record: not followed by either side.
        let mut shared = canned::ticket(3);
        shared.extend_from_slice(&[24, 0, 0, 1, 0]);
        let stale = vec![seal(&sats, 0, a, 23), seal(&sats, 1, &shared, 22), seal(&sats, 2, b, 23), seal(&sats, 3, &[1, 0], 21)];
        let (view, after) = check_view(suite, &stale, &sats);
        assert!(!view[1].3 && after == sats, "{suite:?}: the check does not move");
        for check in [CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE] {
            assert_eq!(honest_prefix(&view, check), Some(4));
            let (o, at) = open_all(suite, &stale, &sats, check);
            assert_eq!((o, at), (Outcome::NoAnswer(0x100 | fault::STALE_KEY), sats), "{suite:?}, check {check}");
        }
        let s1 = next(&sats);
        let moved = vec![stale[0].clone(), stale[1].clone(), seal(&s1, 0, b, 23), seal(&s1, 1, &[1, 0], 21)];
        let (view, _) = check_view(suite, &moved, &sats);
        for check in [CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE] {
            assert_eq!(honest_prefix(&view, check), None);
            assert_eq!(open_all(suite, &moved, &sats, check).0, Outcome::Faulted(BAD_TAG | 2 << 8), "{suite:?}");
        }
        assert!(matches!(open_all(suite, &moved, &sats, 0).0, Outcome::Fulfilled { .. }), "{suite:?}: without the check the framer follows it");
    }
}

/// Review W4 F1, the cap: a server that sends three lone `KeyUpdate`s, each between pieces of its
/// answer. The rule (`check::MAX_FOLLOWED_KEY_UPDATES`, two) follows the first two and not the
/// third, on both sides, so the check and the chain end on the same secret, `SATS_2`.
/// - As TLS specifies (the records after the third under `SATS_3`): the check fails the record after
///   the third update, the honest prover commits nothing (the request expires, nobody is charged).
///   A prover that commits it anyway committed a record its own check refused: the rule's BAD_TAG
///   there, FAULTED, as for any record it was told failed (`K2'` of the build's walk); the cap
///   changes nothing in who is at fault, only where the rule stops following.
/// - The server not acting on its third update (the records after it under `SATS_2`, numbered on):
///   the check passes them, the honest prover commits, and the chain, which did not follow the
///   third update either, takes no answer from records a TLS client would have read under the next
///   key: `STALE_KEY`, NO_ANSWER, nobody FAULTED. An honest prover is never faulted by the cap.
///
/// The control: two updates, as TLS specifies, followed and answered. Under both suites the check
/// reads.
#[test]
fn a_third_server_key_update_is_not_followed_and_faults_only_a_knowing_commitment() {
    use pqtlsn_wire::check::{BAD_TAG, MAX_FOLLOWED_KEY_UPDATES};
    assert_eq!(MAX_FOLLOWED_KEY_UPDATES, 2);
    let sats = [0x33u8; 32];
    let body = http("{\"data\":{\"price\":42}}");
    for (suite, _) in CHECKED_SUITES {
        let seal = |secret: &[u8; 32], seq, content: &[u8], ctype| canned::seal_with(suite, secret, seq, content, ctype, 0);
        // The answer in `updates + 1` pieces under SATS_0, SATS_1, ..., a lone KeyUpdate between each
        // two; with `stale` the last piece and the close_notify stay under the generation before the
        // last update, numbered on.
        let stream = |updates: usize, stale: bool| {
            let mut secret = sats;
            let mut out = Vec::new();
            let n = updates + 1;
            let pieces: Vec<&[u8]> = (0..n).map(|i| &body[body.len() * i / n..body.len() * (i + 1) / n]).collect();
            for (i, p) in pieces.iter().enumerate() {
                if i > 0 {
                    out.push(seal(&secret, 1, &[24, 0, 0, 1, 0], 22));
                    if !(stale && i == updates) {
                        secret = next(&secret);
                    }
                }
                let seq = if stale && i == updates { 2 } else { 0 };
                out.push(seal(&secret, seq, p, 23));
            }
            let seq = if stale { 3 } else { 1 };
            out.push(seal(&secret, seq, &[1, 0], 21));
            out
        };
        let s2 = next(&next(&sats));
        for check in [CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE] {
            // Two updates: followed both times, answered.
            let two = stream(2, false);
            let (view, after) = check_view(suite, &two, &sats);
            assert_eq!((honest_prefix(&view, check), after), (Some(two.len()), s2));
            let (o, at) = open_all(suite, &two, &sats, check);
            assert!(matches!(o, Outcome::Fulfilled { .. }) && at == s2, "{suite:?}: two updates, check {check}: {o:?}");
            // Three, as TLS specifies: record 6 (the piece after the third update) fails.
            let three = stream(3, false);
            let (view, after) = check_view(suite, &three, &sats);
            assert!(view[5].3 && !view[6].0, "{suite:?}: the check sees the third update and fails the record after it");
            assert_eq!((honest_prefix(&view, check), after), (None, s2), "{suite:?}: the honest prover commits nothing");
            let (o, at) = open_all(suite, &three, &sats, check);
            assert_eq!((o, at), (Outcome::Faulted(BAD_TAG | 6 << 8), s2), "{suite:?}: a knowing commitment, check {check}");
            // Three, the server staying on SATS_2 after the third: committed, nobody's fault.
            let stale = stream(3, true);
            let (view, after) = check_view(suite, &stale, &sats);
            assert_eq!((honest_prefix(&view, check), after), (Some(stale.len()), s2));
            let (o, at) = open_all(suite, &stale, &sats, check);
            assert_eq!((o, at), (Outcome::NoAnswer(0x100 | fault::STALE_KEY), s2), "{suite:?}, check {check}");
        }
        // Without the check the chain follows every update as the framer reads it: the TLS stream answers.
        assert!(matches!(open_all(suite, &stream(3, false), &sats, 0).0, Outcome::Fulfilled { .. }), "{suite:?}");
    }
}

/// A forged "KeyUpdate": a record that is not exactly the message (the message and one more byte;
/// the message padded; `request_update` 2), behind a valid tag, then the rest under the next key as
/// if it were one. The rule does not move (the check opens 0 for it): the record after it fails in
/// the check, the honest prover commits nothing, and a prover that commits is FAULTED by the rule
/// at the first record it refuses (the padded one at itself, the others at the next record). The
/// control: the lone message in the same place is followed and answered. Under both suites the
/// check reads.
#[test]
fn a_forged_key_update_moves_neither_side_and_faults_only_a_knowing_commitment() {
    use pqtlsn_wire::check::{BAD_TAG, PADDED};
    let sats = [0x33u8; 32];
    let s1 = next(&sats);
    let body = http("{\"data\":{\"price\":42}}");
    let (a, b) = body.split_at(20);
    for (suite, _) in CHECKED_SUITES {
        let stream = |content: &[u8], padding: usize| {
            vec![
                canned::seal_with(suite, &sats, 0, a, 23, 0),
                canned::seal_with(suite, &sats, 1, content, 22, padding),
                canned::seal_with(suite, &s1, 0, b, 23, 0),
                canned::seal_with(suite, &s1, 1, &[1, 0], 21, 0),
            ]
        };
        let control = stream(&[24, 0, 0, 1, 1], 0);
        let (view, _) = check_view(suite, &control, &sats);
        assert_eq!(honest_prefix(&view, CHECK_TAGS | CHECK_CLOSE), Some(4));
        assert!(matches!(open_all(suite, &control, &sats, CHECK_TAGS | CHECK_CLOSE).0, Outcome::Fulfilled { .. }), "{suite:?}");
        for (what, content, padding, want) in [
            ("the message and one more byte", &[24u8, 0, 0, 1, 0, 0x41][..], 0, BAD_TAG | 2 << 8),
            ("the message padded", &[24, 0, 0, 1, 0][..], 1, PADDED | 1 << 8),
            ("request_update 2", &[24, 0, 0, 1, 2][..], 0, BAD_TAG | 2 << 8),
        ] {
            let recs = stream(content, padding);
            let (view, after) = check_view(suite, &recs, &sats);
            assert!(!view[1].3 && after == sats, "{suite:?}, {what}: the check does not move");
            for check in [CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE] {
                assert_eq!(honest_prefix(&view, check), None, "{suite:?}, {what}");
                let (o, at) = open_all(suite, &recs, &sats, check);
                assert_eq!((o, at), (Outcome::Faulted(want), sats), "{suite:?}, {what}, check {check}");
            }
        }
    }
}

/// The same response under AES-128-GCM opens to the same outcome and values as under
/// ChaCha20-Poly1305: whole, fragmented and padded, after tickets, across a `KeyUpdate` the chain
/// follows, with a `close_notify`; a record under the other suite fails its tag; and a suite the
/// program does not open is refused at the reveal.
#[test]
fn aes128_gcm_records_open_as_chacha20_poly1305_records_do() {
    let q = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap();
    let run = |recs: &[Vec<u8>], sats: &[u8; 32], suite: u8, budget: u32| {
        let buf: Vec<u8> = recs.concat();
        let n = tile(&buf).unwrap();
        let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).unwrap();
        let queries = [q];
        let (mut ext, mut spec) = ([Extractor::new()], [Extractor::new()]);
        let mut x = Readers { queries: &queries, ext: &mut ext, spec: &mut spec, requests: 1 };
        assert!(st.reveal(&HostSha, &mut x, sats, suite));
        let mut value = Vec::new();
        loop {
            let p = st.open(&HostSha, &mut x, &buf, n, budget, 0, false, |p| {
                if let Put::Query { result, .. } = p {
                    value = result.value.to_vec();
                }
            });
            if let Progress::Done(o) = p.unwrap() {
                return (o, value, st.secret != st.secret0);
            }
        }
    };
    let sats = [0x5au8; 32];
    for (record_size, padding, tickets, key_update_after, close_notify) in
        [(1 << 14, 0, 0, None, false), (17, 3, 2, Some(2), true), (40, 0, 1, Some(1), false), (5, 30, 0, None, true)]
    {
        let mut spec = canned::Spec::new(&http("{\"data\":{\"price\":42}}"));
        (spec.record_size, spec.padding, spec.tickets, spec.key_update_after, spec.close_notify) =
            (record_size, padding, tickets, key_update_after, close_notify);
        let chacha = canned::records(&spec, &sats);
        spec.suite = Suite::Aes128GcmSha256;
        let aes = canned::records(&spec, &sats);
        for budget in [64, 1000, u32::MAX] {
            let want = run(&chacha, &sats, SUITE_CHACHA20_POLY1305, budget);
            assert!(matches!(want.0, Outcome::Fulfilled { .. }) && want.1 == b"42", "{want:?}");
            assert_eq!(want.2, key_update_after.is_some());
            assert_eq!(run(&aes, &sats, SUITE_AES_128_GCM, budget), want, "record size {record_size}, budget {budget}");
        }
        // Each stream read as the other suite: the first record fails its tag.
        assert_eq!(run(&aes, &sats, SUITE_CHACHA20_POLY1305, 4096).0, Outcome::NoAnswer(0x100 | fault::BAD_TAG));
        assert_eq!(run(&chacha, &sats, SUITE_AES_128_GCM, 4096).0, Outcome::NoAnswer(0x100 | fault::BAD_TAG));
    }
    let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).unwrap();
    let queries = [q];
    let (mut ext, mut spec) = ([Extractor::new()], [Extractor::new()]);
    let mut x = Readers { queries: &queries, ext: &mut ext, spec: &mut spec, requests: 1 };
    for suite in [0u8, 0x02, 0x04, 0xff] {
        assert!(!st.reveal(&HostSha, &mut x, &sats, suite), "suite {suite:#x}");
    }
}
