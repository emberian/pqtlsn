//! Prints the fixtures the explorer's decoders are tested against (`explorer/test/fixtures.json`):
//! accounts and instruction data built by this crate's constants and encoders, a Jorts Everyday80
//! signature by the signer seats use, and the digests the page recomputes, each with the values it
//! must decode to.
//!
//! ```text
//! cargo run -q -p pqtlsn-sol-wire --example explorer_fixtures > explorer/test/fixtures.json
//! ```

use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use pqtlsn_sol_wire::release::SeatRelease;
use pqtlsn_sol_wire::statement::{Release, Statement};
use pqtlsn_sol_wire::{digest, fact, ix, Keccak};

struct H;
impl Keccak for H {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        pqtlsn_crypto::keccak::keccak256_parts(parts)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn put(d: &mut [u8], at: usize, b: &[u8]) {
    d[at..at + b.len()].copy_from_slice(b);
}

fn main() {
    let mut out: Vec<String> = Vec::new();

    // A seat.
    let mut seat = vec![0u8; st::LEN];
    put(&mut seat, 0, &st::MAGIC);
    put(&mut seat, st::OWNER, &[0x11; 32]);
    put(&mut seat, st::PK_SEED, &[0x22; 20]);
    put(&mut seat, st::PK_ROOT, &[0x33; 20]);
    put(&mut seat, st::EPOCH, &3u32.to_le_bytes());
    put(&mut seat, st::ATTESTED_UNTIL, &1_800_000_000u32.to_le_bytes());
    put(&mut seat, st::EXPIRY, &123_456_789u64.to_le_bytes());
    seat[st::LEAVES] = 0b1011;
    out.push(format!(
        "\"seat\":{{\"data\":\"{}\",\"OWNER\":\"{}\",\"PK_SEED\":\"{}\",\"EPOCH\":3,\"ATTESTED_UNTIL\":1800000000,\"EXPIRY\":\"123456789\",\"signatures\":3}}",
        hex(&seat),
        hex(&[0x11; 32]),
        hex(&[0x22; 20])
    ));

    // A request with two queries, results, a url and its template's bytes.
    let q0 = Query::json(b"application/json", &[Seg::Key(b"result"), Seg::Key(b"unixtime")], TYPE_NUMBER, 4096, true).expect("query 0");
    let q1 = Query::json(b"application/json", &[Seg::Key(b"items"), Seg::Index(2), Seg::Key(b"name")], TYPE_STRING, 4096, false).expect("query 1");
    let template = b"GET /time HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let results_at = rq::QUERY + 2 * rq::QUERY_SIZE + 64; // any offset past the queries: the head says where
    let len = results_at + rq::RESULT_ROW_LEN + template.len();
    let mut r = vec![0u8; len];
    put(&mut r, 0, &rq::MAGIC);
    r[rq::STATE] = rq::FULFILLED;
    r[rq::MODE] = rq::MODE_POOL;
    r[rq::N_QUERIES] = 2;
    r[rq::PROVER_PAY] = rq::PAY_ON_MATCH;
    put(&mut r, rq::NONCE, &7u64.to_le_bytes());
    put(&mut r, rq::REQUESTER, &[0x44; 32]);
    put(&mut r, rq::SEAT, &[0x55; 32]);
    put(&mut r, rq::PROVER_FEE, &2_000_000u64.to_le_bytes());
    put(&mut r, rq::SEAT_FEE, &1_000_000u64.to_le_bytes());
    put(&mut r, rq::BUILDER_ON_PROVER, &rq::builder_share(2_000_000).to_le_bytes());
    put(&mut r, rq::BUILDER_ON_SEAT, &rq::builder_share(1_000_000).to_le_bytes());
    put(&mut r, rq::CREATED_SLOT, &1000u64.to_le_bytes());
    put(&mut r, rq::DEADLINE_SLOT, &5000u64.to_le_bytes());
    let url = b"https://example.com/time";
    put(&mut r, rq::URL_LEN, &(url.len() as u16).to_le_bytes());
    put(&mut r, rq::URL, url);
    put(&mut r, rq::RESULT_CODE, &0u32.to_le_bytes());
    r[rq::RESULT_KIND] = TYPE_NUMBER;
    r[rq::RESULT_LEN] = 10;
    put(&mut r, rq::RESULT_VALUE, b"1796934029");
    put(&mut r, rq::RESULTS, &(results_at as u32).to_le_bytes());
    put(&mut r, rq::QUERY, &q0.encode());
    put(&mut r, rq::QUERY + rq::QUERY_SIZE, &q1.encode());
    put(&mut r, results_at, &48u32.to_le_bytes()); // query 1: TargetNotFound
    r[results_at + 4] = 0;
    r[results_at + 5] = 0;
    put(&mut r, rq::TEMPLATE_LEN, &(template.len() as u16).to_le_bytes());
    let tl = r.len() - template.len();
    put(&mut r, tl, template);
    let policy = fact::FactPolicy::new(fact::AT_LEAST, b"1000").expect("policy").with_subject().to_bytes();
    put(&mut r, rq::FACT_POLICY, &policy);
    out.push(format!(
        "\"request\":{{\"data\":\"{}\",\"STATE\":{},\"N_QUERIES\":2,\"PROVER_PAY\":{},\"PROVER_FEE\":\"2000000\",\"BUILDER_ON_PROVER\":\"{}\",\"url\":\"https://example.com/time\",\
         \"value0\":\"1796934029\",\"code1\":48,\"template\":\"{}\",\"q0\":[\"result\",\"unixtime\"],\"q1\":[\"items\",2,\"name\"],\"policy\":{{\"predicate\":\"AT_LEAST\",\"constant\":\"1000\",\"subject\":true}}}}",
        hex(&r),
        rq::FULFILLED,
        rq::PAY_ON_MATCH,
        rq::builder_share(2_000_000),
        hex(template)
    ));

    // The same request in the newest retired layout (`request::RETIRED[0]`): its head cut at that
    // layout's length, everything after moved up by the difference, so it decodes to the same values.
    let old = rq::RETIRED[0];
    let shift = rq::HEAD_LEN - old.head_len;
    let mut rb = [&r[..old.head_len], &r[rq::HEAD_LEN..]].concat();
    put(&mut rb, 0, &old.magic);
    put(&mut rb, rq::RESULTS, &((results_at - shift) as u32).to_le_bytes());
    out.push(format!(
        "\"request_retired\":{{\"data\":\"{}\",\"magic\":\"{}\",\"head_len\":{}}}",
        hex(&rb),
        String::from_utf8_lossy(&old.magic),
        old.head_len
    ));

    // CreateRequest data.
    let qq = [q0.encode(), q1.encode()].concat();
    let c = ix::CreateRequest {
        nonce: 9,
        prover_fee: 2_000_000,
        seat_fee: 1_000_000,
        deadline_slot: 7777,
        claim_window: 150,
        mode: rq::MODE_POOL,
        shape: rq::SHAPE_JOINT,
        disclosure: rq::DISCLOSE_FULL,
        prover_pay: rq::PAY_ON_MATCH,
        check: 0,
        fact_policy: [0; rq::FACT_POLICY_LEN],
        prover: [0; 32],
        spki_sha256: [0x66; 32],
        server_name: b"example.com",
        template: digest::template_digest(&H, template),
        template_bytes: template,
        url,
        query: &qq,
    };
    let mut b = vec![0u8; c.len()];
    let n = c.encode(&mut b).expect("encodes");
    b.truncate(n);
    out.push(format!(
        "\"create_request\":{{\"data\":\"{}\",\"nonce\":\"9\",\"deadline_slot\":\"7777\",\"prover_pay\":{},\"name\":\"example.com\",\"url\":\"https://example.com/time\",\"template\":\"{}\",\"queries\":2}}",
        hex(&b),
        rq::PAY_ON_MATCH,
        hex(template)
    ));

    // A statement, its digest, the digests the page recomputes, and a release signed by a seat key.
    let sats = [0x77u8; 32];
    let (pad, salt) = ([0x88u8; 32], [0x99u8; 32]);
    let s = Statement {
        program_id: [1; 32],
        genesis: [2; 32],
        sid: [3; 32],
        request_account: [4; 32],
        group: 0x11ec,
        suite: 0x1303,
        engine: 1,
        binding: 0,
        split: 0,
        seats: 1,
        threshold: 1,
        release: Release::ChainOrdered,
        time_unix: 1_796_934_029,
        server_id: digest::server_id(&H, b"example.com", &[0x66; 32]).expect("name"),
        transcript_id: [5; 32],
        sats_commit: digest::sats_commitment(&H, &sats),
        template: digest::template_digest(&H, template),
        req_commit: [6; 32],
        resp_commit: [0; 32],
        share_root: [7; 32],
        submitter: [8; 32],
        pad_commit: digest::pad_commitment(&H, &pad, &salt),
        seat_keys: [9; 32],
    };
    let sb = s.to_bytes();
    let masked: [u8; 32] = core::array::from_fn(|i| sats[i] ^ pad[i]);
    let buffer = b"\x17\x03\x03\x00\x14any twenty bytes....";
    let rel =
        SeatRelease { program_id: [1; 32], request: [4; 32], statement_digest: s.digest(&H), resp_commit: H.hash(buffer), n_records: 1, masked };
    let key = pqtlsn_crypto::jorts::JortsKey::generate([0x5a; 32], [0x3c; 20]);
    let rd = rel.digest(&H);
    let sig = key.sign(5, &rd, &[0x42; 20]).expect("leaf 5 signs");
    out.push(format!(
        "\"statement\":{{\"data\":\"{}\",\"digest\":\"{}\",\"suite\":4867,\"time_unix\":\"1796934029\",\"server_id\":\"{}\",\"sats_commit\":\"{}\",\"pad_commit\":\"{}\"}}",
        hex(&sb),
        hex(&s.digest(&H)),
        hex(&s.server_id),
        hex(&s.sats_commit),
        hex(&s.pad_commit)
    ));
    out.push(format!(
        "\"release\":{{\"sats\":\"{}\",\"pad\":\"{}\",\"salt\":\"{}\",\"masked\":\"{}\",\"buffer\":\"{}\",\"program\":\"{}\",\"request\":\"{}\",\"digest\":\"{}\",\"pk\":\"{}\",\"sig\":\"{}\",\"leaf\":5}}",
        hex(&sats),
        hex(&pad),
        hex(&salt),
        hex(&masked),
        hex(buffer),
        hex(&[1; 32]),
        hex(&[4; 32]),
        hex(&rd),
        hex(&key.public_key()),
        hex(&sig)
    ));
    // The extractor (`pqtlsn_sol_extract`) on a response, as the program runs it: what the explorer's
    // wasm build of it must return for the same query and bytes; and a refusal.
    let resp = b"HTTP/1.1 200 OK\r\nDate: Thu, 10 Dec 2026 20:20:29 GMT\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n11\r\n{\"result\":{\"unixt\r\n11\r\nime\":1796934029}}\r\n0\r\n\r\n";
    let mut x = pqtlsn_sol_extract::Extractor::init(&q0).expect("valid");
    x.feed(&q0, resp).expect("feeds");
    let o = x.finish(&q0).expect("matches");
    let mut y = pqtlsn_sol_extract::Extractor::init(&q1).expect("valid");
    let refusal = match y.feed(&q1, resp).and_then(|()| y.finish(&q1).map(|_| ())) {
        Ok(()) => 0,
        Err(e) => e.code(),
    };
    out.push(format!(
        "\"extract\":{{\"response\":\"{}\",\"q0\":\"{}\",\"q1\":\"{}\",\"value0\":\"{}\",\"kind0\":{},\"date0\":\"{}\",\"body_len0\":\"{}\",\"code1\":{}}}",
        hex(resp),
        hex(&q0.encode()),
        hex(&q1.encode()),
        hex(o.value()),
        o.kind,
        o.date_unix,
        o.body_len,
        refusal
    ));
    println!("{{\"generator\":\"cargo run -q -p pqtlsn-sol-wire --example explorer_fixtures\",\n{}}}", out.join(",\n"));
}
