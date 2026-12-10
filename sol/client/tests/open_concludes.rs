//! `Settle` waits while a request is RELEASED, so every escrowed amount depends on `Open`
//! concluding for every buffer `Seal` accepts. Property: for any buffer `records::tile` accepts
//! (well-formed records under the secret, records under another key, random bytes, every content
//! type, KeyUpdates, alerts, padding) and any secret, repeated `OpenState::open` calls with any
//! budget never fail, advance at every call, and reach `Progress::Done`.
//!
//! Under a request's response check (`account::request::CHECK`) the chain judges the committed
//! records by the prover's commit rule (`rule_step`): it must read each record as the check read
//! it (`pqtlsn_mpc::respcheck::Verdict`: the tag under the first application secret at sequence
//! number `i`, the last inner-plaintext byte, a 3-byte alert's description), so a prefix the rule
//! admits never faults, and a stream it refuses faults with the rule's own code.

use pqtlsn_crypto::{aead, tls13};
use pqtlsn_crypto::{kdf::HashAlg, sha2};
use pqtlsn_sbf_crypto::hkdf;
use pqtlsn_sol_client::canned;
use pqtlsn_sol_extract::{Extractor, Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_program::open::{OpenState, Outcome, Progress, Readers};
use pqtlsn_sol_wire::account::request::{rule_refusal, rule_step, rule_verdict, CHECK_CLOSE, CHECK_TAGS, RULE_CLOSED};
use pqtlsn_sol_wire::records::{tile, MAX_PAYLOAD};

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
struct Rng(u64);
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
/// otherwise a random mix.
fn records(rng: &mut Rng, sats: &[u8; 32]) -> Vec<Vec<u8>> {
    if rng.below(4) == 0 {
        let mut spec = canned::Spec::new(&http("{\"data\":{\"price\":42}}"));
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
                canned::seal(&secret, seq, &piece, 23, padding)
            }
            2 => canned::seal(&secret, seq, &canned::ticket(rng.next() as u8), 22, padding),
            3 => {
                let r = canned::seal(&secret, seq, &[24, 0, 0, 1, rng.below(3) as u8], 22, padding);
                secret = pqtlsn_crypto::kdf::hkdf_expand_label(HashAlg::Sha256, &secret, "traffic upd", &[], 32);
                seq = 0;
                out.push(r);
                continue;
            }
            4 => canned::seal(&secret, seq, &[rng.below(3) as u8, rng.next() as u8], 21, padding),
            5 => {
                // Any content type, any content, possibly all zeros.
                let n = rng.below(200) as usize;
                let content = if rng.below(3) == 0 { vec![0; n] } else { rng.vec(n) };
                canned::seal(&secret, seq, &content, rng.next() as u8, padding)
            }
            6 => {
                // Under another key: fails its tag.
                let (other, n) = (rng.vec(32), 1 + rng.below(300) as usize);
                canned::seal(&other, seq, &rng.vec(n), 23, padding)
            }
            8 => {
                // A handshake message the server sent behind a valid tag that the framer refuses
                // (an unknown type, or a KeyUpdate of the wrong length): nobody's fault but the
                // server's, and the records after it are still read in order.
                let m: &[u8] = if rng.below(2) == 0 { &[99, 0, 0, 1, 0] } else { &[24, 0, 0, 2, 0, 0] };
                canned::seal(&secret, seq, m, 22, padding)
            }
            7 => {
                // The largest record a server may send.
                let n = MAX_PAYLOAD - 17 - padding.min(200);
                canned::seal(&secret, seq, &rng.vec(n), 23, padding.min(200))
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

#[test]
fn opening_any_sealable_buffer_concludes() {
    let q = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut fulfilled, mut other) = (0, 0);
    for case in 0..400 {
        let sats: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let recs = records(&mut rng, &sats);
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
        let mut x = Readers { queries: &queries, ext: &mut ext, spec: &mut spec };
        st.reveal(&HostSha, &mut x, &secret);
        let budgets = [1u32, 17, 63, 64, 65, 255, 256, 257, 1000, 14_336, 1 << 20];
        let mut calls = 0usize;
        let mut pos = st.position();
        let outcome = loop {
            let budget = if rng.below(2) == 0 { budgets[rng.below(budgets.len() as u64) as usize] } else { 1 + rng.below(5000) as u32 };
            calls += 1;
            assert!(calls <= buf.len() + recs.len() + 1, "case {case}: no conclusion after {calls} calls");
            let mut seen = 0usize;
            let check = [0, CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE][case % 3];
            match st.open(&HostSha, &mut x, &buf, n, budget, check, |k, _| {
                assert_eq!(k, seen, "results in query order");
                seen += 1;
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
            fulfilled += 1;
        } else {
            other += 1;
        }
    }
    // The generator reaches both kinds of conclusion.
    assert!(fulfilled > 0 && other > 0, "fulfilled {fulfilled}, other {other}");
}

/// Each record as the response check reads it (`respcheck::Verdict`): under the first application
/// secret at sequence number `i`, whether its tag holds, its last inner-plaintext byte, and whether
/// its inner plaintext is a 3-byte alert with description 0.
fn check_view(recs: &[Vec<u8>], sats: &[u8; 32]) -> Vec<(bool, u8, bool)> {
    let (key, iv) = tls13::traffic_keys(HashAlg::Sha256, sats, 32);
    let key: [u8; 32] = key.try_into().unwrap();
    recs.iter()
        .enumerate()
        .map(|(i, r)| match aead::chacha20_poly1305_open(&key, &tls13::record_nonce(&iv, i as u64), &r[..5], &r[5..]) {
            Some(inner) => {
                let last = *inner.last().unwrap();
                (true, last, last == 21 && inner.len() == 3 && inner[1] == 0)
            }
            None => (false, 0, false),
        })
        .collect()
}

/// Open `recs` (released under their own secret) to the end under `check`; also whether the
/// opening moved off the first secret (a `KeyUpdate` it followed).
fn open_all(recs: &[Vec<u8>], sats: &[u8; 32], check: u8) -> (Outcome, bool) {
    let q = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap();
    let buf: Vec<u8> = recs.concat();
    let n = tile(&buf).unwrap();
    let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).unwrap();
    let queries = [q];
    let (mut ext, mut spec) = ([Extractor::new()], [Extractor::new()]);
    let mut x = Readers { queries: &queries, ext: &mut ext, spec: &mut spec };
    st.reveal(&HostSha, &mut x, sats);
    loop {
        if let Progress::Done(o) = st.open(&HostSha, &mut x, &buf, n, 4096, check, |_, _| {}).unwrap() {
            return (o, st.secret != st.secret0);
        }
    }
}

/// The honest prover's commitment by the rule over the check's view: the records through the first
/// `close_notify`, or all; nothing on a refusal (or under `CHECK_CLOSE` without a `close_notify`).
fn honest_prefix(view: &[(bool, u8, bool)], check: u8) -> Option<usize> {
    let mut rule = 0;
    for (i, &(ok, last, close)) in view.iter().enumerate() {
        rule = rule_step(rule, i as u32, ok, last, close);
        if rule_refusal(rule) != 0 {
            return None;
        }
        if rule & RULE_CLOSED != 0 {
            return Some(i + 1);
        }
    }
    (check & CHECK_CLOSE == 0).then_some(view.len())
}

#[test]
fn the_chain_judges_committed_records_as_the_check_read_them() {
    let mut rng = Rng(0x5851_f42d_4c95_7f2d);
    let (mut honest, mut faulted, mut off_secret) = (0, 0, 0);
    for case in 0..600 {
        let sats: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let recs = records(&mut rng, &sats);
        let check = if case % 2 == 0 { CHECK_TAGS } else { CHECK_TAGS | CHECK_CLOSE };
        let view = check_view(&recs, &sats);
        // What the honest prover commits is never a fault, whatever else the chain concludes.
        if let Some(k) = honest_prefix(&view, check).filter(|&k| k > 0) {
            let (o, _) = open_all(&recs[..k], &sats, check);
            assert!(!matches!(o, Outcome::Faulted(_)), "case {case}: an honest commitment of {k} records faulted: {o:?}");
            honest += 1;
        }
        // The whole stream: the chain's fault is the rule's verdict on the check's view; when the
        // chain stayed on the first secret throughout, exactly that verdict.
        let rule = view.iter().enumerate().fold(0, |r, (i, &(ok, last, close))| rule_step(r, i as u32, ok, last, close));
        let want = rule_verdict(rule, view.len() as u32, check);
        let (o, moved) = open_all(&recs, &sats, check);
        match o {
            Outcome::Faulted(code) => {
                assert_eq!(Some(code), want, "case {case}: a fault the check's view does not give");
                faulted += 1;
            }
            _ if !moved => assert_eq!(want, None, "case {case}: the rule refuses ({want:?}) and the chain concluded {o:?}"),
            _ => off_secret += 1,
        }
    }
    assert!(honest > 0 && faulted > 0 && off_secret > 0, "honest {honest}, faulted {faulted}, after a KeyUpdate {off_secret}");
}
