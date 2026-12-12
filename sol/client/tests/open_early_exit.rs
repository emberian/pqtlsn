//! `Open`'s early exit for public data (`sol/program/src/open.rs`, `OpenState::open`): once every
//! query of a response holds its value at its first occurrence, the rest of that response's body is
//! counted by its framing alone, and its ciphertext is authenticated, never decrypted. What may
//! differ from reading every byte is only what a query parses after its value; every other
//! decision is the one full reading makes: the commit rule, the framing (`Content-Length` against
//! the records' public lengths, chunk sizes), FAULTED, INCOMPLETE, OVER_LIMIT, and each response of
//! a list exiting on its own.
//!
//! Full reading is the same program with every query asking for the whole body
//! (`pqtlsn_sol_extract::WHOLE`): its responses never exit early, so the two runs differ in nothing
//! but the early exit. The property: for random responses (JSON bodies whose keys are unique, any
//! framing, any record split, padding, tickets, lists, cuts, bytes after the last response, records
//! under another key), under either suite and any budget, the two reach the same outcome and pass
//! on the same values and entries (but the entry's first-match bit), and the early exit skips bytes
//! in most of them.

#[path = "open_concludes.rs"]
#[allow(dead_code, unused_imports)]
mod open_concludes;

use open_concludes::Rng;
use pqtlsn_sbf_crypto::hkdf;
use pqtlsn_sol_client::canned::{self, Suite};
use pqtlsn_sol_extract::{Error as ExtractError, Extractor, Query, Seg, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_program::open::{OpenState, Outcome, Progress, Put, Readers};
use pqtlsn_sol_wire::account::request::{CHECK_CLOSE, CHECK_TAGS, SUITE_AES_128_GCM, SUITE_CHACHA20_POLY1305};
use pqtlsn_wire::records::tile;

struct HostSha;
impl hkdf::Sha256 for HostSha {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut s = pqtlsn_crypto::sha2::Sha256::new();
        for p in parts {
            s.update(p);
        }
        s.finalize()
    }
}

fn below(rng: &mut Rng, n: u64) -> u64 {
    rng.next_u64() % n
}

trait Next {
    fn next_u64(&mut self) -> u64;
}
impl Next for Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// A JSON body: `data` (with `price` and `name`) among filler members, in a random order, so the
/// value comes early in some bodies and late in others; `list` an array of numbers. Every key is
/// unique; `duplicate` adds a second `data` member after the first, with other values.
fn body(rng: &mut Rng, duplicate: bool) -> String {
    let filler = |rng: &mut Rng, n: usize| -> String { (0..n).map(|i| (b'a' + ((i as u64 + rng.next_u64()) % 26) as u8) as char).collect() };
    let mut members = vec![
        format!("\"data\":{{\"price\":{},\"name\":\"n{}\"}}", below(rng, 100_000), below(rng, 1000)),
        format!("\"list\":[{}]", (0..1 + below(rng, 40)).map(|i| (i * 7).to_string()).collect::<Vec<_>>().join(",")),
    ];
    for i in 0..below(rng, 4) {
        let n = if below(rng, 3) == 0 { below(rng, 9000) as usize } else { below(rng, 300) as usize };
        members.push(format!("\"pad{i}\":\"{}\"", filler(rng, n)));
    }
    for i in (1..members.len()).rev() {
        members.swap(i, below(rng, i as u64 + 1) as usize);
    }
    if duplicate {
        members.push("\"data\":{\"price\":1,\"name\":\"second\"}".to_string());
    }
    format!("{{{}}}", members.join(","))
}

/// One HTTP response: a 200 with `body` under `Content-Length` or chunked (random chunk sizes),
/// now and then a 429.
fn response(rng: &mut Rng, body: &str) -> Vec<u8> {
    let status = if below(rng, 8) == 0 { "429 Too Many Requests" } else { "200 OK" };
    let date = "Date: Wed, 09 Dec 2026 12:00:00 GMT\r\n";
    if below(rng, 3) == 0 {
        let mut out = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{date}Transfer-Encoding: chunked\r\n\r\n").into_bytes();
        let b = body.as_bytes();
        let mut at = 0;
        while at < b.len() {
            let n = (1 + below(rng, 4000) as usize).min(b.len() - at);
            out.extend(format!("{n:x}\r\n").bytes());
            out.extend(&b[at..at + n]);
            out.extend(b"\r\n");
            at += n;
        }
        out.extend(b"0\r\n\r\n");
        out
    } else {
        format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{date}\r\n{body}", body.len()).into_bytes()
    }
}

/// What one run of `Open` to its conclusion passed on and concluded.
#[derive(Debug, PartialEq)]
struct Run {
    outcome: Outcome,
    responses: u32,
    /// Each response's last entry: code, query, date, first-match bit.
    entries: Vec<Option<(u32, u8, u64, bool)>>,
    values: Vec<Vec<(u32, u8, Vec<u8>)>>,
    unread: u32,
}

fn open(buf: &[u8], secret: &[u8; 32], suite: u8, queries: &[Query], requests: u32, check: u8, over: bool, rng: &mut Rng) -> Run {
    let n = tile(buf).expect("a generated buffer tiles");
    let (mut ext, mut spec) = (vec![Extractor::new(); queries.len()], vec![Extractor::new(); queries.len()]);
    let mut x = Readers { queries, ext: &mut ext, spec: &mut spec, requests };
    let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).unwrap();
    assert!(st.reveal(&HostSha, &mut x, secret, suite));
    let mut entries = vec![None; requests as usize];
    let mut values = vec![vec![(0, 0, Vec::new()); queries.len()]; requests as usize];
    let mut calls = 0;
    let outcome = loop {
        let budget = [64, 1000, 6_000, 14_336, 1 << 20][below(rng, 5) as usize];
        calls += 1;
        assert!(calls < 10 * buf.len() + 10, "no conclusion");
        let put = |p: Put<'_>| match p {
            Put::Query { response, k, result } => values[response as usize][k] = (result.code, result.kind, result.value.to_vec()),
            Put::Entry { response, code, query, date_unix, first_match } => entries[response as usize] = Some((code, query, date_unix, first_match)),
        };
        match st.open(&HostSha, &mut x, buf, n, budget, check, over, put) {
            Ok(Progress::Done(o)) => break o,
            Ok(Progress::More) => {}
            Err(e) => panic!("open failed: {e:?}"),
        }
    };
    let responses = st.responses();
    // What the request keeps: the entries and values of the responses read whole.
    for i in responses as usize..requests as usize {
        entries[i] = None;
        values[i] = vec![(0, 0, Vec::new()); queries.len()];
    }
    Run { outcome, responses, entries, values, unread: st.unread_bytes }
}

/// The run without the entries' first-match bit, for comparing with full reading.
fn plain(mut r: Run) -> Run {
    for (_, _, _, f) in r.entries.iter_mut().flatten() {
        *f = false;
    }
    r.unread = 0;
    r
}

fn queries() -> Vec<Query> {
    let json = |path: &[Seg<'_>], ty| Query::json(b"application/json", path, ty, 1 << 20, false).unwrap();
    vec![
        json(&[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER),
        json(&[Seg::Key(b"data"), Seg::Key(b"name")], TYPE_STRING),
        json(&[Seg::Key(b"list"), Seg::Index(3)], TYPE_NUMBER),
        json(&[Seg::Key(b"nope")], TYPE_NUMBER),
        Query::each(b"application/json", &[Seg::Key(b"list"), Seg::Each], 0, 2, TYPE_NUMBER, 1 << 20, false).unwrap(),
        Query::byte_range(b"application/json", 2, 6, 1 << 20, false).unwrap(),
    ]
}

/// The case's buffer: `requests` responses (or, in some cases, fewer, one cut short, or bytes after
/// the last), split into records of a random size, with padding, tickets and a `close_notify` now
/// and then; a record of the response after its first may be sealed under another key (a failing
/// tag after the exit point), or a byte of it flipped.
fn case(rng: &mut Rng, sats: &[u8; 32], suite: Suite, requests: u32, duplicate: bool) -> (Vec<u8>, &'static str) {
    let mut stream: Vec<u8> = (0..requests)
        .flat_map(|_| {
            let b = body(rng, duplicate);
            response(rng, &b)
        })
        .collect();
    let mut shape = "whole";
    match below(rng, 10) {
        0 => {
            stream.truncate(below(rng, stream.len() as u64) as usize);
            shape = "cut";
        }
        1 => {
            stream.extend_from_slice(b"HTTP/1.1 2");
            shape = "trailing";
        }
        _ => {}
    }
    if stream.is_empty() {
        stream.push(b'x');
    }
    let mut spec = canned::Spec::new(&stream);
    spec.suite = suite;
    spec.record_size = [16, 300, 1_500, 4_096, 16_000][below(rng, 5) as usize];
    spec.padding = if below(rng, 3) == 0 { below(rng, 80) as usize } else { 0 };
    spec.tickets = below(rng, 2) as usize;
    spec.close_notify = below(rng, 2) == 0;
    let mut recs = canned::records(&spec, sats);
    let first_response_record = spec.tickets;
    if recs.len() > first_response_record + 1 && below(rng, 4) == 0 {
        let i = first_response_record + 1 + below(rng, (recs.len() - first_response_record - 1) as u64) as usize;
        if below(rng, 2) == 0 {
            let len = recs[i].len();
            recs[i][5 + below(rng, (len - 5) as u64) as usize] ^= 0x20;
            shape = "flipped";
        } else {
            let content = vec![b'z'; recs[i].len() - 5 - 17];
            recs[i] = canned::seal_with(suite, &[0x55; 32], 0, &content, 23, 0);
            shape = "other key";
        }
    }
    (recs.concat(), shape)
}

/// Early exit against full reading over random responses: the same outcome, values and entries
/// whenever no key repeats; bytes skipped in most cases, under both suites, in lists too.
#[test]
fn early_exit_agrees_with_full_reading_when_no_key_repeats() {
    let mut rng = Rng(0xea21_e0e1_7000_0001);
    let all = queries();
    let mut skipped = [0usize; 2];
    let mut cases = [0usize; 2];
    let mut shapes = std::collections::BTreeMap::<String, usize>::new();
    for c in 0..600 {
        let (suite, suite_byte) =
            if c % 2 == 0 { (Suite::ChaCha20Poly1305Sha256, SUITE_CHACHA20_POLY1305) } else { (Suite::Aes128GcmSha256, SUITE_AES_128_GCM) };
        let sats: [u8; 32] = core::array::from_fn(|_| rng.next_u64() as u8);
        let requests = if below(&mut rng, 3) == 0 { 2 + below(&mut rng, 3) as u32 } else { 1 };
        let (buf, shape) = case(&mut rng, &sats, suite, requests, false);
        let check = [0, CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE][c % 3];
        let over = below(&mut rng, 8) == 0;
        let n_q = 1 + below(&mut rng, 8) as usize;
        let qs: Vec<Query> =
            (0..n_q).map(|k| all[if k == 0 { below(&mut rng, 3) as usize } else { below(&mut rng, all.len() as u64) as usize }]).collect();
        let whole: Vec<Query> = qs.iter().map(|q| q.read_whole()).collect();
        let early = open(&buf, &sats, suite_byte, &qs, requests, check, over, &mut rng);
        let full = open(&buf, &sats, suite_byte, &whole, requests, check, over, &mut rng);
        assert!(full.entries.iter().flatten().all(|e| !e.3), "case {c}: a query reading the whole body never takes a first match");
        let unread = early.unread;
        let flagged = early.entries.iter().flatten().any(|e| e.3);
        assert!(flagged || unread == full.unread, "case {c}: bytes skipped beyond full reading's with no first match");
        assert_eq!(plain(early), plain(full), "case {c} ({shape}, suite {suite_byte}, {requests} requests, check {check}, over {over})");
        cases[c % 2] += 1;
        if flagged {
            skipped[c % 2] += 1;
        }
        *shapes.entry(shape.to_string()).or_default() += 1;
    }
    // Not a vacuous agreement: the early exit took a first match in most cases of either suite.
    for s in 0..2 {
        assert!(skipped[s] * 2 > cases[s], "suite {s}: a first match in only {} of {} cases", skipped[s], cases[s]);
    }
    for shape in ["whole", "cut", "trailing", "flipped", "other key"] {
        assert!(shapes.get(shape).copied().unwrap_or(0) > 5, "shape {shape} too rare: {shapes:?}");
    }
}

/// Where the two readings differ, and only there: a second `data` member after the first. The
/// early exit answers the first occurrence and says so (the entry's first-match bit); full reading
/// refuses the body (`DuplicateKeyOnPath`).
#[test]
fn a_repeated_key_after_the_value_is_the_one_difference() {
    let mut rng = Rng(0xd0b1_e000_0000_0002);
    let price = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap();
    for (suite, suite_byte) in [(Suite::ChaCha20Poly1305Sha256, SUITE_CHACHA20_POLY1305), (Suite::Aes128GcmSha256, SUITE_AES_128_GCM)] {
        let sats = [7u8; 32];
        let b = body(&mut rng, true);
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes();
        let mut spec = canned::Spec::new(&resp);
        spec.suite = suite;
        let buf = canned::records(&spec, &sats).concat();
        let early = open(&buf, &sats, suite_byte, &[price], 1, 0, false, &mut rng);
        let full = open(&buf, &sats, suite_byte, &[price.read_whole()], 1, 0, false, &mut rng);
        assert!(matches!(early.outcome, Outcome::Fulfilled { .. }), "{:?}", early.outcome);
        assert_eq!(early.entries[0].map(|e| e.3), Some(true), "the entry says first match");
        assert_ne!(early.values[0][0].2, b"1", "the first occurrence, not the second");
        assert!(
            matches!(full.outcome, Outcome::Unanswered { code, .. } if code == u32::from(ExtractError::DuplicateKeyOnPath.code())),
            "{:?}",
            full.outcome
        );
    }
}

/// A record failing its tag after the exit point: the early exit, which never decrypted it, faults
/// (NO_ANSWER without the check, FAULTED under it) exactly as full reading does; and a cut or an
/// extra byte after the exit point is framed as full reading frames it.
#[test]
fn a_failing_tag_or_a_framing_fault_after_the_exit_point_decides_as_full_reading() {
    let mut rng = Rng(0xfa11_7a90_0000_0003);
    let price = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap();
    // The value in the first record of eight, the rest a long filler.
    let b = format!("{{\"data\":{{\"price\":42}},\"pad\":\"{}\"}}", "q".repeat(14_000));
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes();
    for (suite, suite_byte) in [(Suite::ChaCha20Poly1305Sha256, SUITE_CHACHA20_POLY1305), (Suite::Aes128GcmSha256, SUITE_AES_128_GCM)] {
        let sats = [9u8; 32];
        for check in [0, CHECK_TAGS] {
            for (what, fault) in
                [("flipped byte in record 5", 0usize), ("record 5 under another key", 1), ("cut in record 6", 2), ("a byte past the body", 3)]
            {
                let mut spec = canned::Spec::new(&resp);
                spec.suite = suite;
                spec.record_size = 2_000;
                spec.close_notify = true;
                match fault {
                    2 => spec.response.truncate(spec.response.len() - 1_500),
                    3 => spec.response.push(b' '),
                    _ => {}
                }
                let mut recs = canned::records(&spec, &sats);
                match fault {
                    0 => recs[5][900] ^= 1,
                    1 => recs[5] = canned::seal_with(suite, &[0x55; 32], 5, &[b'q'; 2_000], 23, 0),
                    _ => {}
                }
                let buf = recs.concat();
                let early = open(&buf, &sats, suite_byte, &[price], 1, check, false, &mut rng);
                let full = open(&buf, &sats, suite_byte, &[price.read_whole()], 1, check, false, &mut rng);
                assert!(early.unread > 0, "{what}: the early exit skipped the filler");
                assert_eq!(plain(early), plain(full), "{what}, suite {suite_byte}, check {check}");
            }
        }
    }
}
