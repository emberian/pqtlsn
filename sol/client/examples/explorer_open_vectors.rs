//! Cases for the explorer's parity test (`explorer/test/open.test.mjs`): sealed buffers from
//! `tests/open_concludes.rs`'s generator (whole responses, padding, tickets, KeyUpdates, alerts of
//! any level and description, any content type, records under another key, random bytes) and
//! streams of several HTTP responses for a list of requests (whole, cut short, refused by the
//! splitter, a 429 among them, bytes after the last), under either suite the program opens (an
//! AES-128-GCM case never under the response check, which no such session runs), the secret, the request's response check,
//! its count of requests, whether its records cross its limit (`OVER`), its queries, and what the
//! program's `OpenState::open` concludes: the outcome, the responses read whole, and each one's
//! entry and query results as the program passes them on. The explorer must reach the same from
//! the same bytes.
//!
//!   cargo run -q -p pqtlsn-sol-client --example explorer_open_vectors > ../explorer/test/open-vectors.json

#[path = "../tests/open_concludes.rs"]
#[allow(dead_code, unused_imports)]
mod open_concludes;

use pqtlsn_crypto::hex;
use pqtlsn_sbf_crypto::hkdf;
use pqtlsn_sol_client::canned::{self, Suite};
use pqtlsn_sol_extract::{Extractor, Query, Seg, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_program::open::{OpenState, Outcome, Progress, Put, Readers};
use pqtlsn_sol_wire::account::request::{CHECK_CLOSE, CHECK_TAGS};

/// The suite of the `made`-th case of a kind: AES-128-GCM for half the unchecked ones.
fn suite_of(made: usize) -> Suite {
    if made % 6 == 3 {
        Suite::Aes128GcmSha256
    } else {
        Suite::ChaCha20Poly1305Sha256
    }
}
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

/// How many cases of each kind, and the largest buffer one may hold (the file stays small).
const CASES: usize = 160;
const LIST_CASES: usize = 120;
const MAX_BUFFER: usize = 2500;

/// One HTTP response of a list's stream, by kind: answered, a 429, chunked, a value of another
/// type, a 204, an interim 100 (the splitter refuses it) and a body delimited by the close (refused
/// too).
fn message(kind: u64) -> Vec<u8> {
    let json = |status: &str, body: &str| {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nDate: Wed, 09 Dec 2026 12:00:0{} GMT\r\n\r\n{body}",
            body.len(),
            body.len() % 10
        )
        .into_bytes()
    };
    match kind {
        0 => json("200 OK", "{\"data\":{\"price\":42}}"),
        1 => json("429 Too Many Requests", "{}"),
        2 => b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{\"data\":{\r\nB\r\n\"price\":7}}\r\n0\r\n\r\n".to_vec(),
        3 => json("200 OK", "{\"data\":\"x\"}"),
        4 => b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
        5 => b"HTTP/1.1 100 Continue\r\n\r\n".to_vec(),
        _ => b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"price\":1}}".to_vec(),
    }
}

/// What the program concludes for `buf` (`n` records) under `secret`, and the entries and values
/// it passed on for each response it read whole (the last write of each, as the accounts keep).
#[allow(clippy::type_complexity)]
#[allow(clippy::too_many_arguments)]
fn open(
    secret: &[u8; 32],
    suite: Suite,
    buf: &[u8],
    n: u32,
    check: u8,
    qs: &[Query],
    requests: u32,
    over: bool,
) -> (Outcome, u32, Vec<serde_json::Value>) {
    let (mut ext, mut spec) = (vec![Extractor::new(); qs.len()], vec![Extractor::new(); qs.len()]);
    let mut x = Readers { queries: qs, ext: &mut ext, spec: &mut spec, requests };
    let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).unwrap();
    assert!(st.reveal(&HostSha, &mut x, secret, suite as u8));
    let mut entries: Vec<Option<(u32, u8, u64, bool)>> = vec![None; requests as usize];
    let mut values: Vec<Vec<(u32, u8, Vec<u8>)>> = vec![vec![(0, 0, Vec::new()); qs.len()]; requests as usize];
    let outcome = loop {
        let put = |p: Put<'_>| match p {
            Put::Query { response, k, result } => values[response as usize][k] = (result.code, result.kind, result.value.to_vec()),
            Put::Entry { response, code, query, date_unix, first_match } => entries[response as usize] = Some((code, query, date_unix, first_match)),
        };
        match st.open(&HostSha, &mut x, buf, n, u32::MAX, check, over, put) {
            Ok(Progress::Done(o)) => break o,
            Ok(Progress::More) => {}
            Err(e) => panic!("open failed: {e:?}"),
        }
    };
    let whole = st.responses();
    let read = (0..whole as usize)
        .map(|i| {
            let (code, query, date, first_match) = entries[i].expect("a response read whole has its entry");
            serde_json::json!({
                "code": code, "query": query, "date": date.to_string(), "first_match": first_match,
                "values": values[i].iter().map(|(c, k, v)| serde_json::json!([c, k, hex(v)])).collect::<Vec<_>>(),
            })
        })
        .collect();
    (outcome, whole, read)
}

fn main() {
    let queries = [
        Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap(),
        Query::json(b"application/json", &[Seg::Key(b"data")], TYPE_STRING, 1 << 20, false).unwrap(),
        Query::json(b"application/json", &[Seg::Key(b"nope")], TYPE_NUMBER, 1 << 20, true).unwrap(),
        Query::json(b"text/plain", &[Seg::Key(b"data")], TYPE_NUMBER, 1 << 20, false).unwrap(),
    ];
    let mut gen = open_concludes::Rng(0x5e_ed0f_ce11_0001);
    // This file's own choices (secret, check, queries), apart from the generator's stream.
    let mut s = 0x2545_f491_4f6c_dd1du64;
    let mut pick = move |n: u64| {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        s.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
    };
    let mut out = Vec::new();
    let mut case = |secret: [u8; 32], suite: Suite, buf: &[u8], check: u8, qs: &[Query], requests: u32, over: bool| {
        let n = tile(buf).expect("a generated buffer tiles");
        let (outcome, whole, entries) = open(&secret, suite, buf, n, check, qs, requests, over);
        let (state, code, query, response, date) = match outcome {
            Outcome::Fulfilled { date_unix } => ("FULFILLED", 0, None, None, Some(date_unix.to_string())),
            Outcome::Unanswered { code, query, response, date_unix, .. } => {
                ("UNANSWERED", code, Some(query), Some(response), Some(date_unix.to_string()))
            }
            Outcome::NoAnswer(code) => ("NO_ANSWER", code, None, None, None),
            Outcome::Faulted(code) => ("FAULTED", code, None, None, None),
        };
        out.push(serde_json::json!({
            "secret": hex(&secret),
            "suite": suite as u8,
            "buffer": pqtlsn_crypto::base64(buf),
            "check": check,
            "requests": requests,
            "over": over,
            "queries": qs.iter().map(|q| hex(&q.encode())).collect::<Vec<_>>(),
            "outcome": { "state": state, "code": code, "query": query, "response": response, "date": date },
            "responses": whole,
            "entries": entries,
        }));
    };
    let mut tried = 0;
    let mut made = 0;
    while made < CASES {
        tried += 1;
        assert!(tried < 100 * CASES, "the generator gives too few small buffers");
        let sats: [u8; 32] = core::array::from_fn(|_| pick(256) as u8);
        let suite = suite_of(made);
        let buf: Vec<u8> = open_concludes::records(&mut gen, &sats, suite).concat();
        if buf.len() > MAX_BUFFER {
            continue;
        }
        let secret = if pick(5) == 0 { core::array::from_fn(|_| pick(256) as u8) } else { sats };
        let check = [0, CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE][made % 3];
        // A query reads the whole body now and then (`pqtlsn_sol_extract::WHOLE`); otherwise it
        // takes its value at its first occurrence, the rest of the body skimmed.
        let qs: Vec<Query> = (0..1 + pick(3) as usize)
            .map(|k| {
                let q = queries[if k == 0 { 0 } else { pick(4) as usize }];
                if pick(4) == 0 {
                    q.read_whole()
                } else {
                    q
                }
            })
            .collect();
        // Mostly one request; a list or a crossed limit now and then.
        let requests = if pick(4) == 0 { 2 + pick(2) as u32 } else { 1 };
        case(secret, suite, &buf, check, &qs, requests, pick(6) == 0);
        made += 1;
    }
    // Streams of several responses for lists of two to four requests.
    let mut made = 0;
    while made < LIST_CASES {
        let sats: [u8; 32] = core::array::from_fn(|_| pick(256) as u8);
        let requests = 2 + pick(3) as u32;
        // Half the lists are answered whole (every response read by the first query, a server's
        // close_notify, no padding), so that lists are fulfilled under every check; the rest mix
        // any response, cut or followed by bytes.
        let clean = made % 2 == 0;
        let mut stream: Vec<u8> = if clean {
            (0..requests).flat_map(|_| message(if pick(2) == 0 { 0 } else { 2 })).collect()
        } else {
            (0..pick(u64::from(requests) + 2)).flat_map(|_| message(if pick(2) == 0 { 0 } else { pick(7) })).collect()
        };
        match if clean { 3 } else { pick(4) } {
            0 if !stream.is_empty() => stream.truncate(pick(stream.len() as u64) as usize),
            1 => stream.extend_from_slice(b"HTTP/1.1 2"),
            _ => {}
        }
        if stream.is_empty() {
            stream.push(b'x');
        }
        let mut spec = canned::Spec::new(&stream);
        spec.record_size = 1 + pick(300) as usize;
        spec.padding = if clean { 0 } else { pick(8) as usize };
        spec.tickets = pick(2) as usize;
        spec.close_notify = clean || pick(3) != 0;
        spec.suite = suite_of(made);
        let buf: Vec<u8> = canned::records(&spec, &sats).concat();
        if buf.len() > MAX_BUFFER {
            continue;
        }
        let check = [0, CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE][made % 3];
        let n_q = if clean { 1 } else { 1 + pick(3) as usize };
        let qs: Vec<Query> = (0..n_q)
            .map(|k| {
                let q = queries[if k == 0 { 0 } else { pick(4) as usize }];
                if pick(4) == 0 {
                    q.read_whole()
                } else {
                    q
                }
            })
            .collect();
        case(sats, spec.suite, &buf, check, &qs, requests, !clean && pick(4) == 0);
        made += 1;
    }
    // Whole answers under AES-128-GCM as servers send them (fragmented, padded, after tickets,
    // across a KeyUpdate, ending in close_notify or not): a fulfilment under that suite is rare
    // among the random cases above, and the explorer must reach this one too.
    let answer = message(0);
    for (record_size, padding, tickets, key_update_after, close_notify) in
        [(1 << 14, 0, 0, None, false), (17, 3, 1, Some(2), true), (40, 0, 2, Some(1), false)]
    {
        let mut spec = canned::Spec::new(&answer);
        (spec.record_size, spec.padding, spec.tickets, spec.key_update_after, spec.close_notify) =
            (record_size, padding, tickets, key_update_after, close_notify);
        spec.suite = Suite::Aes128GcmSha256;
        let sats: [u8; 32] = core::array::from_fn(|_| pick(256) as u8);
        let buf: Vec<u8> = canned::records(&spec, &sats).concat();
        case(sats, spec.suite, &buf, 0, &queries[..1], 1, false);
    }
    // A server that sends lone KeyUpdates between pieces of its answer, two or three of them, as
    // TLS specifies or staying on the old key after the last: the rule follows two at most
    // (`check::MAX_FOLLOWED_KEY_UPDATES`), under either check, and the explorer must stop where the
    // program stops.
    for (updates, stale) in [(2usize, false), (3, false), (3, true)] {
        let sats: [u8; 32] = core::array::from_fn(|_| pick(256) as u8);
        let (mut secret, n) = (sats, updates + 1);
        let mut recs = Vec::new();
        for i in 0..n {
            if i > 0 {
                recs.push(canned::seal(&secret, 1, &[24, 0, 0, 1, 0], 22, 0));
                if !(stale && i == updates) {
                    secret = pqtlsn_crypto::kdf::hkdf_expand_label(pqtlsn_crypto::kdf::HashAlg::Sha256, &secret, "traffic upd", b"", 32)
                        .try_into()
                        .unwrap();
                }
            }
            let seq = if stale && i == updates { 2 } else { 0 };
            recs.push(canned::seal(&secret, seq, &answer[answer.len() * i / n..answer.len() * (i + 1) / n], 23, 0));
        }
        recs.push(canned::seal(&secret, if stale { 3 } else { 1 }, &[1, 0], 21, 0));
        for check in [CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE] {
            case(sats, Suite::ChaCha20Poly1305Sha256, &recs.concat(), check, &queries[..1], 1, false);
        }
    }
    println!("{}", serde_json::to_string(&out).unwrap());
}
