//! Prints the fixtures the explorer's decoders are tested against (`explorer/test/fixtures.json`):
//! accounts and instruction data built by this crate's constants and encoders, a seat's endorsement
//! signed with Jorts Everyday80 by the signer seats use, a release, and the digests the page
//! recomputes, each with the values it must decode to.
//!
//! ```text
//! cargo run -q -p pqtlsn-sol-wire --example explorer_fixtures > explorer/test/fixtures.json
//! ```

use pqtlsn_crypto::hex;
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use pqtlsn_sol_wire::ix;
use pqtlsn_sol_wire::release::{self, Endorsement};
use pqtlsn_wire::statement::{Core, Release, Shared, Statement};
use pqtlsn_wire::{digest, Keccak};

struct H;
impl Keccak for H {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        pqtlsn_crypto::keccak::keccak256_parts(parts)
    }
}

fn put(d: &mut [u8], at: usize, b: &[u8]) {
    d[at..at + b.len()].copy_from_slice(b);
}

fn main() {
    let mut out: Vec<String> = Vec::new();

    // A seat.
    // A browser tab's height: a bitmap of 128 bytes.
    let mut seat = vec![0u8; st::len(10)];
    put(&mut seat, 0, &st::MAGIC);
    seat[st::HEIGHT] = 10;
    put(&mut seat, st::OWNER, &[0x11; 32]);
    put(&mut seat, st::PK_SEED, &[0x22; 20]);
    put(&mut seat, st::PK_ROOT, &[0x33; 20]);
    put(&mut seat, st::EPOCH, &3u32.to_le_bytes());
    put(&mut seat, st::ATTESTED_UNTIL, &1_800_000_000u32.to_le_bytes());
    put(&mut seat, st::EXPIRY, &123_456_789u64.to_le_bytes());
    seat[st::LEAVES] = 0b1011;
    out.push(format!(
        "\"seat\":{{\"data\":\"{}\",\"OWNER\":\"{}\",\"PK_SEED\":\"{}\",\"EPOCH\":3,\"ATTESTED_UNTIL\":1800000000,\"EXPIRY\":\"123456789\",\"HEIGHT\":10,\"signatures\":3}}",
        hex(&seat),
        hex(&[0x11; 32]),
        hex(&[0x22; 20])
    ));

    // A request with two queries, results and a url, in its second attempt (its first seat struck),
    // and its template buffer.
    let q0 = Query::json(b"application/json", &[Seg::Key(b"result"), Seg::Key(b"unixtime")], TYPE_NUMBER, 4096, true).expect("query 0");
    let q1 = Query::json(b"application/json", &[Seg::Key(b"items"), Seg::Index(2), Seg::Key(b"name")], TYPE_STRING, 4096, false).expect("query 1");
    let template = b"GET /time HTTP/1.1\r\nHost: example.com\r\n\r\n";
    // Its encoding as a template list holds it (`account::request::split_template`: the text's
    // length and the count of private ranges, big-endian, around the text): one request, no ranges.
    let tenc = [&(template.len() as u32).to_be_bytes()[..], template, &0u32.to_be_bytes()].concat();
    let tdigest = digest::template_digest(&H, &tenc);
    let results_at = rq::QUERY + 2 * rq::QUERY_SIZE + 64; // any offset past the queries: the head says where
                                                          // The rows of queries 1.., then the one response's entry.
    let len = results_at + rq::RESULT_ROW_LEN + rq::ENTRY_LEN;
    let mut r = vec![0u8; len];
    put(&mut r, 0, &rq::MAGIC);
    r[rq::STATE] = rq::FULFILLED;
    r[rq::MODE] = rq::MODE_POOL;
    r[rq::N_QUERIES] = 2;
    r[rq::PROVER_PAY] = rq::PAY_ON_MATCH;
    r[rq::ENGINES] = rq::ENGINES_AUTHENTICATED_ONLY;
    r[rq::SUITE] = rq::SUITE_AES_128_GCM;
    r[rq::STRUCK] = 0b01;
    put(&mut r, rq::ATTEMPT, &1u32.to_le_bytes());
    put(&mut r, rq::NONCE, &7u64.to_le_bytes());
    put(&mut r, rq::REQUESTER, &[0x44; 32]);
    put(&mut r, rq::SEAT, &[0x55; 32]);
    r[rq::N_SEATS] = 2;
    put(&mut r, rq::SEATS, &[0x56; 32]);
    put(&mut r, rq::SEATS + 32, &[0x55; 32]);
    put(&mut r, rq::RELEASE_LOCK, &[0x57; 32]);
    put(&mut r, rq::PROVER_FEE, &2_000_000u64.to_le_bytes());
    put(&mut r, rq::SEAT_FEE, &1_000_000u64.to_le_bytes());
    put(&mut r, rq::BUILDER_ON_PROVER, &rq::builder_share(2_000_000).to_le_bytes());
    put(&mut r, rq::BUILDER_ON_SEAT, &rq::builder_share(1_000_000).to_le_bytes());
    put(&mut r, rq::CREATED_SLOT, &1000u64.to_le_bytes());
    // Reopened once (ATTEMPT 1), at slot 1100: two provers listed, the second from 1100 plus the
    // first's window.
    put(&mut r, rq::OPENED_SLOT, &1100u64.to_le_bytes());
    r[rq::N_PROVERS] = 2;
    put(&mut r, rq::PROVERS, &[0x71; 32]);
    put(&mut r, rq::PROVERS + 32, &[0x72; 32]);
    put(&mut r, rq::DEADLINE_SLOT, &5000u64.to_le_bytes());
    put(&mut r, rq::COMMIT_SLOT, &1200u64.to_le_bytes());
    put(&mut r, rq::COMMIT_BY, &1300u64.to_le_bytes());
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
    put(&mut r, rq::TEMPLATE_LEN, &(tenc.len() as u16).to_le_bytes());
    put(&mut r, rq::TEMPLATE, &tdigest);
    // One request, its limits as declared, read whole.
    r[rq::N_REQUESTS] = 1;
    put(&mut r, rq::MAX_RESPONSE_RECORDS, &6u16.to_le_bytes());
    put(&mut r, rq::MAX_RESPONSE_BYTES, &9_000u32.to_le_bytes());
    r[rq::RESPONSES] = 1;
    let entry = results_at + rq::RESULT_ROW_LEN;
    put(&mut r, entry + rq::ENTRY_CODE, &48u32.to_le_bytes());
    r[entry + rq::ENTRY_QUERY] = 1;
    r[entry + rq::ENTRY_FLAGS] = rq::ENTRY_WHOLE;
    put(&mut r, entry + rq::ENTRY_DATE, &1_796_934_029u64.to_le_bytes());
    // The template buffer of the request at [4; 32]: its head the request, then the template.
    let tb = [&[4u8; 32][..], &tenc].concat();
    assert_eq!(rq::request_template(&H, &[4; 32], &r, &tb), Some(&tenc[..]));
    out.push(format!("\"template_buffer\":{{\"data\":\"{}\",\"request\":\"{}\",\"template\":\"{}\"}}", hex(&tb), hex(&[4; 32]), hex(&tenc)));
    out.push(format!(
        "\"request\":{{\"data\":\"{}\",\"STATE\":{},\"N_QUERIES\":2,\"N_SEATS\":2,\"ENGINES\":{},\"STRUCK\":1,\"ATTEMPT\":1,\"SEAT\":\"{}\",\"seats\":[\"{}\",\"{}\"],\"RELEASE_LOCK\":\"{}\",\"COMMIT_BY\":\"1300\",\"release_end\":\"{}\",\"PROVER_PAY\":{},\"PROVER_FEE\":\"2000000\",\"BUILDER_ON_PROVER\":\"{}\",\"url\":\"https://example.com/time\",\
         \"OPENED_SLOT\":\"1100\",\"provers\":[\"{}\",\"{}\"],\"fallbacks_from\":\"{}\",\
         \"value0\":\"1796934029\",\"code1\":48,\"template\":\"{}\",\"q0\":[\"result\",\"unixtime\"],\"q1\":[\"items\",2,\"name\"]}}",
        hex(&r),
        rq::FULFILLED,
        rq::ENGINES_AUTHENTICATED_ONLY,
        hex(&[0x55; 32]),
        hex(&[0x56; 32]),
        hex(&[0x55; 32]),
        hex(&[0x57; 32]),
        rq::release_end(1300),
        rq::PAY_ON_MATCH,
        rq::builder_share(2_000_000),
        hex(&[0x71; 32]),
        hex(&[0x72; 32]),
        1100 + rq::PROVER_WINDOW_SLOTS,
        hex(template)
    ));

    // CreateRequest data.
    let qq = [q0.encode(), q1.encode()].concat();
    let c = ix::CreateRequest {
        nonce: 9,
        prover_fee: 2_000_000,
        seat_fee: 1_000_000,
        deadline_slot: 7777,
        mode: rq::MODE_POOL,
        prover_pay: rq::PAY_ON_MATCH,
        check: 0,
        engines: rq::ENGINES_AUTHENTICATED_ONLY,
        answer: 0,
        suite: rq::SUITE_AES_128_GCM,
        recipient: [0; 32],
        n_requests: 1,
        max_response_records: 6,
        max_response_bytes: 9_000,
        provers: &[[0x71; 32], [0x72; 32]],
        spki_sha256: [0x66; 32],
        server_name: b"example.com",
        template: tdigest,
        url,
        query: &qq,
    };
    let mut b = vec![0u8; c.len()];
    let n = c.encode(ix::RequestBumps { request: 253, escrow: 255 }, &mut b).expect("encodes");
    b.truncate(n);
    out.push(format!(
        "\"create_request\":{{\"data\":\"{}\",\"request_bump\":253,\"escrow_bump\":255,\"nonce\":\"9\",\"deadline_slot\":\"7777\",\"prover_pay\":{},\"engines\":{},\"name\":\"example.com\",\"url\":\"https://example.com/time\",\"template\":\"{}\",\"queries\":2,\"provers\":[\"{}\",\"{}\"]}}",
        hex(&b),
        rq::PAY_ON_MATCH,
        rq::ENGINES_AUTHENTICATED_ONLY,
        hex(&tenc),
        hex(&[0x71; 32]),
        hex(&[0x72; 32])
    ));

    // A statement, its digest, the digests the page recomputes, the seat's endorsement of it signed by
    // a seat key, and the release that opens it.
    let sats = [0x77u8; 32];
    let (pad, salt) = ([0x88u8; 32], [0x99u8; 32]);
    // Its context: program [1; 32], genesis [2; 32], request [4; 32], submitter [8; 32], seat [0x10; 32].
    let context = pqtlsn_sol_wire::context::context(&H, &[1; 32], &[2; 32], &[4; 32], &[8; 32], &[0x10; 32]);
    let core = Core {
        sid: [3; 32],
        context,
        time_unix: 1_796_934_029,
        group: 0x11ec,
        suite: 0x1303,
        server_id: digest::server_id(&H, b"example.com", &[0x66; 32]).expect("name"),
        template: tdigest,
        req_commit: [6; 32],
        sats_commit: digest::sats_commitment(&H, &sats),
        cats_commit: digest::cats_commitment(&H, &[0x55; 32]),
        seat_keys: [9; 32],
        share_root: [7; 32],
    };
    let pad_commit = digest::pad_commitment(&H, &pad, &salt);
    let s = Statement::Shared(Shared {
        core,
        engine: 1,
        binding: 0,
        split: 0,
        seats: 1,
        threshold: 1,
        transcript_id: [5; 32],
        release: Release::Deferred { pad_commit },
    });
    let sb = s.to_bytes();
    let masked: [u8; 32] = core::array::from_fn(|i| sats[i] ^ pad[i]);
    let buffer = b"\x17\x03\x03\x00\x14any twenty bytes....";
    let token = [0x6b; 32];
    let lock = release::lock(&H, &token);
    // The request's instance (its CREATED_SLOT) and attempt, R of the records, and the seat's
    // commit-by slot.
    let (instance, attempt, commit_by) = (1000u64, 1u32, 1300u64);
    let resp_commit = pqtlsn_wire::records::buffer_commitment(&H, &[buffer]);
    let e = Endorsement {
        program_id: [1; 32],
        request: [4; 32],
        instance,
        attempt,
        seat: [0x10; 32],
        statement_digest: s.digest(&H),
        resp_commit,
        lock,
        commit_by,
    };
    let key = pqtlsn_sol_seat::jorts::JortsKey::generate([0x5a; 32], [0x3c; 20], 10);
    let ed = e.digest(&H);
    let sig = key.sign(5, &ed, &[0x42; 20]).expect("leaf 5 signs");
    out.push(format!(
        "\"statement\":{{\"data\":\"{}\",\"digest\":\"{}\",\"kind\":2,\"suite\":4867,\"time_unix\":\"1796934029\",\"server_id\":\"{}\",\"sats_commit\":\"{}\",\"pad_commit\":\"{}\",\"context\":\"{}\",\"program\":\"{}\",\"genesis\":\"{}\",\"request\":\"{}\",\"submitter\":\"{}\",\"seat\":\"{}\"}}",
        hex(&sb),
        hex(&s.digest(&H)),
        hex(&core.server_id),
        hex(&core.sats_commit),
        hex(&pad_commit),
        hex(&context),
        hex(&[1; 32]),
        hex(&[2; 32]),
        hex(&[4; 32]),
        hex(&[8; 32]),
        hex(&[0x10; 32])
    ));
    out.push(format!(
        "\"release\":{{\"sats\":\"{}\",\"pad\":\"{}\",\"salt\":\"{}\",\"masked\":\"{}\",\"token\":\"{}\",\"lock\":\"{}\",\"records\":\"{}\",\"program\":\"{}\",\"request\":\"{}\",\"seat\":\"{}\",\"instance\":\"{instance}\",\"attempt\":{attempt},\"resp_commit\":\"{}\",\"commit_by\":\"{commit_by}\",\"release_end\":\"{}\",\"digest\":\"{}\",\"pk\":\"{}\",\"height\":10,\"sig\":\"{}\",\"leaf\":5,\"in_buffer\":\"{}\",\"data\":\"{}\"}}",
        hex(&sats),
        hex(&pad),
        hex(&salt),
        hex(&masked),
        hex(&token),
        hex(&lock),
        hex(buffer),
        hex(&[1; 32]),
        hex(&[4; 32]),
        hex(&[0x10; 32]),
        hex(&resp_commit),
        rq::release_end(commit_by),
        hex(&ed),
        hex(&key.public_key()),
        hex(&sig),
        hex(&e.in_buffer(&sig).expect("a signature of the field's width or less")),
        hex(&ix::release(&masked, &token))
    ));
    // A sealed request: its statement (kind 4) commits to the seat's masked secret instead of the
    // pad, its Commit carries the pad sealed to the recipient (bytes the page never opens), its
    // release concludes it SEALED, and its CreateRequest names the recipient.
    let masked_commit = digest::masked_commitment(&H, &masked);
    let ss = Statement::Shared(Shared {
        release: Release::Sealed { masked_commit },
        ..match s {
            Statement::Shared(x) => x,
            _ => unreachable!(),
        }
    });
    let ssb = ss.to_bytes();
    let sealed_pad = [0xa5u8; rq::SEALED_PAD_LEN];
    let mut cd = vec![0u8; ix::COMMIT_SEALED_LEN];
    let n = ix::commit_sealed(&mut cd, &ssb, &sealed_pad).expect("encodes");
    cd.truncate(n);
    let recipient = [0x3e; 32];
    let mut sr = vec![0u8; rq::QUERY + rq::QUERY_SIZE + 64];
    put(&mut sr, 0, &rq::MAGIC);
    sr[rq::STATE] = rq::SEALED;
    sr[rq::MODE] = rq::MODE_SELF;
    sr[rq::N_QUERIES] = 1;
    sr[rq::N_SEATS] = 1;
    sr[rq::N_REQUESTS] = 1;
    sr[rq::ANSWER] = rq::ANSWER_SEALED;
    put(&mut sr, rq::SEATS, &[0x10; 32]);
    put(&mut sr, rq::SEAT, &[0x10; 32]);
    put(&mut sr, rq::REQUESTER, &[8; 32]);
    put(&mut sr, rq::RECIPIENT, &recipient);
    put(&mut sr, rq::MASKED_COMMIT, &masked_commit);
    put(&mut sr, rq::MASKED, &masked);
    put(&mut sr, rq::SEALED_PAD, &sealed_pad);
    put(&mut sr, rq::STATEMENT_DIGEST, &ss.digest(&H));
    put(&mut sr, rq::RESULTS, &((rq::QUERY + rq::QUERY_SIZE) as u32).to_le_bytes());
    put(&mut sr, rq::QUERY, &q0.encode());
    let c2 = ix::CreateRequest {
        mode: rq::MODE_SELF,
        prover_fee: 0,
        provers: &[],
        engines: rq::ENGINES_ANY,
        answer: rq::ANSWER_SEALED,
        recipient,
        prover_pay: rq::PAY_ON_ANSWER,
        ..c
    };
    let mut cb = vec![0u8; c2.len()];
    let n = c2.encode(ix::RequestBumps { request: 253, escrow: 255 }, &mut cb).expect("encodes");
    cb.truncate(n);
    out.push(format!(
        "\"sealed\":{{\"statement\":\"{}\",\"kind\":4,\"masked_commit\":\"{}\",\"masked\":\"{}\",\"commit\":\"{}\",\"sealed_pad\":\"{}\",\"resp_commit\":\"{}\",\"request\":\"{}\",\"STATE\":{},\"ANSWER\":{},\"recipient\":\"{}\",\"create_request\":\"{}\"}}",
        hex(&ssb),
        hex(&masked_commit),
        hex(&masked),
        hex(&cd),
        hex(&sealed_pad),
        hex(&resp_commit),
        hex(&sr),
        rq::SEALED,
        rq::ANSWER_SEALED,
        hex(&recipient),
        hex(&cb)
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
    // A request event as the program logs it at a conclusion (`event::request_event`): the body
    // the explorer's `requestEvents` must decode to these fields.
    let mut head = vec![0u8; rq::HEAD_LEN];
    head[rq::STATE] = rq::FULFILLED;
    head[rq::RESPONSES] = 1;
    put(&mut head, rq::SEAT, &[0x11; 32]);
    put(&mut head, rq::SUBMITTER, &[0x22; 32]);
    head[rq::RESULT_KIND] = TYPE_NUMBER;
    head[rq::RESULT_LEN] = 10;
    put(&mut head, rq::RESULT_VALUE, b"1796934029");
    // Checked under tags+close, its records crossing the limit (the event's OVER).
    head[rq::CHECK] = rq::CHECK_TAGS | rq::CHECK_CLOSE;
    head[rq::OVER] = 1;
    let (body, len) =
        pqtlsn_sol_wire::account::event::request_event(&head, pqtlsn_sol_wire::account::event::CONCLUDED, &[0x33; 32], 531_994_988).expect("a head");
    out.push(format!(
        "\"request_event\":{{\"tag\":\"{}\",\"body\":\"{}\",\"request\":\"{}\",\"seat\":\"{}\",\"submitter\":\"{}\",\"state\":{},\"slot\":\"531994988\",\"value\":\"{}\",\"kind\":{},\"check\":{},\"over\":1}}",
        hex(pqtlsn_sol_wire::account::event::REQUEST_TAG),
        hex(&body[..len]),
        hex(&[0x33; 32]),
        hex(&[0x11; 32]),
        hex(&[0x22; 32]),
        rq::FULFILLED,
        hex(b"1796934029"),
        TYPE_NUMBER,
        rq::CHECK_TAGS | rq::CHECK_CLOSE
    ));
    println!("{{\"generator\":\"cargo run -q -p pqtlsn-sol-wire --example explorer_fixtures\",\n{}}}", out.join(",\n"));
}
