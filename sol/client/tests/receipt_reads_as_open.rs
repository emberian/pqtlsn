//! A disclosed response reads the same in a receipt (`pqtlsn_mpc::notarize::open_response`) as in
//! the chain's `Open` (`pqtlsn_sol_program::open::OpenState`, run on the host): under the request's
//! response check (`account::request::CHECK_TAGS`) both follow a server `KeyUpdate` by the commit
//! rule alone (`pqtlsn_wire::check::step`), without it both by RFC 8446 framing. For random streams
//! with the crafted cases among them (a `KeyUpdate` after a ticket in one record, split across
//! records, past the rule's count, hidden as the tail of a ticket split across records; records
//! sealed under the key either reading expects, the next one, or another), both read every record
//! under the same key, stop at the same record, and open to the same application bytes; and both
//! end alike: the rule's verdict on the whole stream (`pqtlsn_wire::check::verdict`, under
//! `CHECK_CLOSE` no `close_notify` within the request's limit) refuses where `Open` concludes
//! FAULTED, waived where the records cross the limit (`account::request::OVER`), and the receipt
//! says `close_notify` exactly when `Open` closed on one.

use pqtlsn_crypto::kdf::HashAlg;
use pqtlsn_crypto::{sha2, tls13::CipherSuite};
use pqtlsn_mpc::notarize::open_response;
use pqtlsn_sbf_crypto::hkdf;
use pqtlsn_sol_client::canned::{self, Suite};
use pqtlsn_sol_extract::{Extractor, Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_program::open::{fault, OpenState, Outcome, Progress, Readers};
use pqtlsn_sol_wire::account::request::{CHECK_CLOSE, CHECK_TAGS, SUITE_AES_128_GCM, SUITE_CHACHA20_POLY1305};
use pqtlsn_tls::record::RecordKeys;
use pqtlsn_wire::check as commit_rule;
use pqtlsn_wire::records::tile;
use pqtlsn_wire::table::Check;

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

fn next_secret(s: &[u8; 32]) -> [u8; 32] {
    pqtlsn_crypto::kdf::hkdf_expand_label(HashAlg::Sha256, s, "traffic upd", &[], 32).try_into().unwrap()
}

/// What the chain's `Open` made of a stream: the key (secret, sequence number) it read each record
/// under, and the first record from which nothing counts (its TLS layer faulted there, or under the
/// check the commit rule refused it; the record count when the stream ends inside a handshake
/// message; the record the rule's verdict on the whole stream names, `NO_CLOSE`), if any.
struct ChainRead {
    keys: Vec<([u8; 32], u64)>,
    stop: Option<usize>,
    /// The key the record after the last would be read under.
    next: ([u8; 32], u64),
    outcome: Outcome,
    /// The stream closed on the server's `close_notify` (no other alert).
    close_notify: bool,
}

/// Run `Open` over `recs` one 64-byte chunk at a time, noting the key before each record begins
/// and the state after each record ends; `over` is the request's `OVER`.
fn chain_read(recs: &[Vec<u8>], sats: &[u8; 32], suite: u8, check: u8, over: bool) -> ChainRead {
    let q = Query::json(b"application/json", &[Seg::Key(b"data")], TYPE_NUMBER, 1 << 20, false).unwrap();
    let buf: Vec<u8> = recs.concat();
    let n = tile(&buf).expect("records tile accepts");
    let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).unwrap();
    let queries = [q];
    let (mut ext, mut spec) = ([Extractor::new()], [Extractor::new()]);
    let mut x = Readers { queries: &queries, ext: &mut ext, spec: &mut spec, requests: 1 };
    assert!(st.reveal(&HostSha, &mut x, sats, suite));
    let mut keys = vec![(st.secret, st.seq)];
    let mut stop = None;
    let mut ended = 0;
    let outcome = loop {
        let p = st.open(&HostSha, &mut x, &buf, n, 1, check, over, |_| {}).unwrap();
        if st.records as usize > ended {
            ended = st.records as usize;
            let refused = check & CHECK_TAGS != 0 && commit_rule::refusal(st.rule) != 0;
            if stop.is_none() && (st.fault != 0 || refused) {
                stop = Some(ended - 1);
            }
            keys.push((st.secret, st.seq));
        }
        if let Progress::Done(o) = p {
            break o;
        }
    };
    if stop.is_none() && outcome == Outcome::NoAnswer(0x100 | fault::SPLIT_HANDSHAKE) {
        stop = Some(recs.len());
    }
    // Every record counted, and the conclusion faults the stream: the rule's verdict on all of it.
    if let (None, Outcome::Faulted(code)) = (stop, outcome) {
        assert_eq!(code & 0xff, commit_rule::NO_CLOSE, "a per-record refusal stopped above");
        stop = Some((code >> 8) as usize);
    }
    let next = keys.pop().unwrap();
    ChainRead { keys, stop, next, outcome, close_notify: st.closed != 0 && st.alert_code == 0 }
}

/// The application bytes of `recs` read under `keys`, before `stop`.
fn plaintext(recs: &[Vec<u8>], keys: &[([u8; 32], u64)], stop: Option<usize>, suite: CipherSuite) -> Vec<u8> {
    let mut out = Vec::new();
    for (r, (secret, seq)) in recs.iter().zip(keys).take(stop.unwrap_or(recs.len())) {
        let (content, ty) = RecordKeys::new(suite, secret).open(*seq, &pqtlsn_tls::record::parse_record(r).unwrap()).unwrap();
        if ty == 23 {
            out.extend_from_slice(&content);
        }
    }
    out
}

/// One record's inner content and type as a server might send it, crafted cases included; two
/// pieces for a message the server splits across records.
fn content(rng: &mut Rng) -> Vec<(Vec<u8>, u8)> {
    let ku = |rng: &mut Rng| vec![24, 0, 0, 1, if rng.below(8) == 0 { 2 } else { rng.below(2) as u8 }];
    match rng.below(16) {
        0..=3 => {
            let n = rng.below(60) as usize;
            vec![(rng.vec(n), 23)]
        }
        4 | 5 => vec![(ku(rng), 22)],
        6 => vec![(canned::ticket(rng.next() as u8), 22)],
        7 => {
            // A ticket and a KeyUpdate in one record.
            let mut m = canned::ticket(rng.next() as u8);
            m.extend(ku(rng));
            vec![(m, 22)]
        }
        8 => {
            // A KeyUpdate split across two records.
            let m = ku(rng);
            let at = 1 + rng.below(4) as usize;
            vec![(m[..at].to_vec(), 22), (m[at..].to_vec(), 22)]
        }
        9 => {
            // A ticket whose second piece is exactly a lone KeyUpdate's bytes.
            vec![(vec![4, 0, 0, 5], 22), (ku(rng), 22)]
        }
        10 => {
            // A ticket split anywhere.
            let m = canned::ticket(rng.next() as u8);
            let at = 1 + rng.below(m.len() as u64 - 1) as usize;
            vec![(m[..at].to_vec(), 22), (m[at..].to_vec(), 22)]
        }
        11 => {
            let a: &[u8] = match rng.below(5) {
                0 | 1 => &[1, 0],
                2 => &[2, 40],
                3 => &[1],
                _ => &[1, 0, 0],
            };
            vec![(a.to_vec(), 21)]
        }
        12 => {
            let m: &[u8] = match rng.below(3) {
                0 => &[13, 0, 0, 0],
                1 => &[24, 0, 0, 2, 0, 0],
                _ => &[4, 0, 0, 0],
            };
            vec![(m.to_vec(), 22)]
        }
        13 => {
            // No content type (all zeros), or one the program refuses.
            let n = rng.below(20) as usize;
            vec![(vec![0; n], if rng.below(2) == 0 { 0 } else { 20 + 79 * rng.below(2) as u8 })]
        }
        _ => {
            let n = 1 + rng.below(40) as usize;
            vec![(rng.vec(n), 23)]
        }
    }
}

/// A stream built a record at a time, each sealed under the key the checked or the unchecked
/// reading of the stream so far expects next (as `Open` says), under the next generation of one of
/// those, or under another key.
fn stream(rng: &mut Rng, sats: &[u8; 32], suite: Suite, wire: u8) -> Vec<Vec<u8>> {
    let mut recs: Vec<Vec<u8>> = Vec::new();
    let mut pending: Vec<(Vec<u8>, u8)> = Vec::new();
    for _ in 0..1 + rng.below(10) {
        let expect = |check| if recs.is_empty() { (*sats, 0) } else { chain_read(&recs, sats, wire, check, false).next };
        let (secret, seq) = match rng.below(10) {
            0..=4 => expect(CHECK_TAGS),
            5..=7 => expect(0),
            8 => {
                let (s, _) = expect(if rng.below(2) == 0 { CHECK_TAGS } else { 0 });
                (next_secret(&s), 0)
            }
            _ => (rng.vec(32).try_into().unwrap(), rng.below(3)),
        };
        if pending.is_empty() {
            pending = content(rng);
            pending.reverse();
        }
        let (c, ty) = pending.pop().unwrap();
        let padding = if rng.below(5) == 0 { 1 + rng.below(16) as usize } else { 0 };
        recs.push(canned::seal_with(suite, &secret, seq, &c, ty, padding));
    }
    recs
}

#[test]
fn a_receipt_reads_a_response_as_open_does_under_and_without_the_check() {
    let mut rng = Rng(0x5eed_0f0b_e11e_5eed);
    let mut seen = [[0usize; 2]; 3];
    let (mut no_close, mut waived) = (0, 0);
    let mut diverged = 0;
    for case in 0..2400 {
        let (suite, cipher, wire) = if case % 2 == 0 {
            (Suite::ChaCha20Poly1305Sha256, CipherSuite::ChaCha20Poly1305Sha256, SUITE_CHACHA20_POLY1305)
        } else {
            (Suite::Aes128GcmSha256, CipherSuite::Aes128GcmSha256, SUITE_AES_128_GCM)
        };
        let sats: [u8; 32] = rng.vec(32).try_into().unwrap();
        let recs = stream(&mut rng, &sats, suite, wire);
        let over = rng.below(2) == 0;
        let mut reads = Vec::new();
        for (m, (check, wire_check)) in
            [(Check::Tags, CHECK_TAGS), (Check::Off, 0), (Check::TagsAndClose, CHECK_TAGS | CHECK_CLOSE)].into_iter().enumerate()
        {
            let chain = chain_read(&recs, &sats, wire, wire_check, over);
            let receipt = open_response(cipher, &sats, &recs, check, over);
            let stop = receipt.as_ref().err().map(|s| s.record);
            // The end verdict: the receipt accepts exactly the streams every record of which counts
            // on-chain and whose conclusion is not FAULTED, and stops where they stop counting.
            assert_eq!(stop, chain.stop, "case {case} {check:?} over {over}: where reading stops; {receipt:?}, chain {:?}", chain.outcome);
            if stop.is_none() {
                assert!(!matches!(chain.outcome, Outcome::Faulted(_)), "case {case} {check:?}: accepted, chain {:?}", chain.outcome);
            }
            let want = plaintext(&recs, &chain.keys, chain.stop, cipher);
            match (&receipt, chain.stop) {
                (Ok(o), None) => {
                    assert_eq!(o.plaintext, want, "case {case} {check:?}");
                    assert_eq!(o.close_notify, chain.close_notify, "case {case} {check:?}: the end is the server's close_notify");
                }
                // Stopped at a record: the records before it read alike.
                (Err(_), Some(k)) if k < recs.len() => {
                    if let Ok(o) = open_response(cipher, &sats, &recs[..k], check, over) {
                        assert_eq!(o.plaintext, want, "case {case} {check:?}: before the stop");
                    }
                }
                _ => {}
            }
            if check == Check::TagsAndClose {
                // The same check without the close: whether the end verdict alone decided.
                let tags = chain_read(&recs, &sats, wire, CHECK_TAGS, over);
                if tags.stop.is_none() && !chain.close_notify {
                    if over {
                        assert_eq!(stop, None, "case {case}: past the limit no close_notify is demanded");
                        waived += 1;
                    } else {
                        assert_eq!(chain.outcome, Outcome::Faulted(commit_rule::NO_CLOSE | ((recs.len() as u32 - 1) << 8)), "case {case}");
                        no_close += 1;
                    }
                }
            }
            seen[m][usize::from(stop.is_none())] += 1;
            reads.push((chain.keys, chain.stop));
        }
        if reads[0] != reads[1] {
            diverged += 1;
        }
    }
    // Every reading both finishes and stops (under tags+close fewer finish: a random stream rarely
    // ends in close_notify), and the two readings part on a share of the streams: the crafted cases
    // are reached; so are the end verdict's refusal and its waiver.
    println!("finished/stopped by check {seen:?}; refused by the end verdict alone {no_close}, waived past the limit {waived}");
    assert!(seen.iter().flatten().all(|&n| n > 50), "{seen:?}");
    assert!(diverged > 100, "streams the checked and the unchecked reading read apart: {diverged}");
    assert!(no_close > 50 && waived > 50, "streams only the end verdict refuses {no_close}, it waives past the limit {waived}");
}

/// The end verdict on its own: one valid application record, no `close_notify`. Under
/// `CHECK_TAGS | CHECK_CLOSE` within the limit `Open` concludes FAULTED (`NO_CLOSE` at record 0)
/// and the receipt reader refuses at record 0; the same stream crossing the limit (`OVER = 1`)
/// both accept, and it opens to the record's bytes, not closed. Under `CHECK_TAGS` alone (the
/// control) both accept it within the limit.
#[test]
fn a_stream_without_close_notify_faults_within_the_limit_and_opens_past_it() {
    let body = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n42";
    for (suite, cipher, wire) in [
        (Suite::ChaCha20Poly1305Sha256, CipherSuite::ChaCha20Poly1305Sha256, SUITE_CHACHA20_POLY1305),
        (Suite::Aes128GcmSha256, CipherSuite::Aes128GcmSha256, SUITE_AES_128_GCM),
    ] {
        let sats = [0x5a; 32];
        let recs = vec![canned::seal_with(suite, &sats, 0, body, 23, 0)];
        let closing = CHECK_TAGS | CHECK_CLOSE;
        let chain = chain_read(&recs, &sats, wire, closing, false);
        assert_eq!(chain.outcome, Outcome::Faulted(commit_rule::NO_CLOSE));
        let r = open_response(cipher, &sats, &recs, Check::TagsAndClose, false);
        assert_eq!(r.as_ref().err().map(|s| s.record), Some(0), "the receipt reader refuses: {r:?}");
        assert!(pqtlsn_mpc::notarize::decrypt_response(cipher, &sats, &recs, Check::TagsAndClose, false).is_err());
        // Past the limit: the authenticated prefix, on both sides.
        let chain = chain_read(&recs, &sats, wire, closing, true);
        assert!(!matches!(chain.outcome, Outcome::Faulted(_)), "{:?}", chain.outcome);
        let o = open_response(cipher, &sats, &recs, Check::TagsAndClose, true).unwrap();
        assert_eq!((o.plaintext.as_slice(), o.close_notify), (&body[..], false));
        // The control: no close demanded.
        assert!(!matches!(chain_read(&recs, &sats, wire, CHECK_TAGS, false).outcome, Outcome::Faulted(_)));
        assert_eq!(open_response(cipher, &sats, &recs, Check::Tags, false).unwrap().plaintext, body);
    }
}
