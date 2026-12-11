//! Cases for the explorer's parity test (`explorer/test/open.test.mjs`): sealed buffers from
//! `tests/open_concludes.rs`'s generator (whole responses, padding, tickets, KeyUpdates, alerts of
//! any level and description, any content type, records under another key, random bytes), the
//! secret, the request's response check, its queries, and what the program's `OpenState::open`
//! concludes. The explorer must reach the same outcome from the same bytes.
//!
//!   cargo run -q -p pqtlsn-sol-client --example explorer_open_vectors > ../explorer/test/open-vectors.json

#[path = "../tests/open_concludes.rs"]
#[allow(dead_code, unused_imports)]
mod open_concludes;

use base64::Engine as _;
use pqtlsn_sbf_crypto::hkdf;
use pqtlsn_sol_extract::{Extractor, Query, Seg, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_program::open::{OpenState, Outcome, Progress, Readers};
use pqtlsn_sol_wire::account::request::{CHECK_CLOSE, CHECK_TAGS};
use pqtlsn_sol_wire::records::tile;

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

fn hex(b: impl AsRef<[u8]>) -> String {
    b.as_ref().iter().map(|x| format!("{x:02x}")).collect()
}

/// How many cases, and the largest buffer one may hold (the file stays small).
const CASES: usize = 160;
const MAX_BUFFER: usize = 2500;

fn main() {
    let b64 = base64::engine::general_purpose::STANDARD;
    let queries = [
        Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap(),
        Query::json(b"application/json", &[Seg::Key(b"data")], TYPE_STRING, 1 << 20, false).unwrap(),
        Query::json(b"application/json", &[Seg::Key(b"nope")], TYPE_NUMBER, 1 << 20, true).unwrap(),
        Query::json(b"text/plain", &[Seg::Key(b"data")], TYPE_NUMBER, 1 << 20, false).unwrap(),
    ];
    let mut gen = open_concludes::Rng(0x5eed_0f_ce11_0001);
    // This file's own choices (secret, check, queries), apart from the generator's stream.
    let mut s = 0x2545_f491_4f6c_dd1du64;
    let mut pick = move |n: u64| {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        s.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
    };
    let mut out = Vec::new();
    let mut tried = 0;
    while out.len() < CASES {
        tried += 1;
        assert!(tried < 100 * CASES, "the generator gives too few small buffers");
        let sats: [u8; 32] = core::array::from_fn(|_| pick(256) as u8);
        let buf: Vec<u8> = open_concludes::records(&mut gen, &sats).concat();
        if buf.len() > MAX_BUFFER {
            continue;
        }
        let n = tile(&buf).expect("a generated buffer tiles");
        let secret = if pick(5) == 0 { core::array::from_fn(|_| pick(256) as u8) } else { sats };
        let check = [0, CHECK_TAGS, CHECK_TAGS | CHECK_CLOSE][out.len() % 3];
        let qs: Vec<Query> = (0..1 + pick(3) as usize).map(|k| queries[if k == 0 { 0 } else { pick(4) as usize }]).collect();
        let (mut ext, mut spec) = (vec![Extractor::new(); qs.len()], vec![Extractor::new(); qs.len()]);
        let mut x = Readers { queries: &qs, ext: &mut ext, spec: &mut spec };
        let mut st = OpenState::read(&vec![0u8; core::mem::size_of::<OpenState>()]).unwrap();
        st.reveal(&HostSha, &mut x, &secret);
        let outcome = loop {
            match st.open(&HostSha, &mut x, &buf, n, u32::MAX, check, |_, _| {}) {
                Ok(Progress::Done(o)) => break o,
                Ok(Progress::More) => {}
                Err(e) => panic!("open failed: {e:?}"),
            }
        };
        let (state, code, query) = match outcome {
            Outcome::Fulfilled { .. } => ("FULFILLED", 0, None),
            Outcome::Unanswered { code, query, .. } => ("UNANSWERED", code, Some(query)),
            Outcome::NoAnswer(code) => ("NO_ANSWER", code, None),
            Outcome::Faulted(code) => ("FAULTED", code, None),
        };
        out.push(serde_json::json!({
            "secret": hex(secret),
            "buffer": b64.encode(&buf),
            "check": check,
            "queries": qs.iter().map(|q| hex(q.encode())).collect::<Vec<_>>(),
            "outcome": { "state": state, "code": code, "query": query },
        }));
    }
    println!("{}", serde_json::to_string(&out).unwrap());
}
