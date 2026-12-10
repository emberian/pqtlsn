use super::*;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_wire::account::request as rq;

const HOST: &[u8] = b"crates.io";
const SRC: u8 = SOURCE_CRATES_IO;
const SUM_A: &[u8] = b"6513c1ad0b11a9376da888e3e0baa0077f1aed55c17f50e7b2397136129fb88f";
const CREATED: &[u8] = b"2024-11-11T21:04:04.377510Z";

#[test]
fn the_request_is_the_cli_get() {
    let mut out = [0u8; MAX_REQUEST];
    let n = request_text(SRC, HOST, b"serde", b"1.0.215", &mut out).unwrap();
    assert_eq!(
        &out[..n],
        &b"GET /api/v1/crates/serde/1.0.215 HTTP/1.1\r\nHost: crates.io\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"[..]
    );
    let mut enc = [0u8; MAX_REQUEST + 8];
    let m = encoded_template(SRC, HOST, b"serde", b"1.0.215", &mut enc).unwrap();
    assert_eq!(m, n + 8);
    assert_eq!(&enc[..4], &(n as u32).to_be_bytes());
    assert_eq!(&enc[4 + n..m], &[0; 4]);
    assert_eq!(request_text(0, HOST, b"serde", b"1.0.215", &mut out), None, "an unknown source");
}

/// `pqtlsn template --url https://crates.io/api/v1/crates/serde/1.0.215` printed this digest
/// (2026-12-10): the template the sentry computes on-chain is the request the prover sends.
#[test]
fn the_template_digest_is_the_clis() {
    let d = template_digest(&Keccak256, SRC, HOST, b"serde", b"1.0.215").unwrap();
    assert_eq!(hex(&d), "4e73e65bc3ed419c5f42e077791f46d3349beb5921ee6197aa7d6847e918137e");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn names_that_would_change_the_request_or_the_json_string_are_refused() {
    for c in [&b""[..], b"1serde", b"-x", b"a/b", b"a b", b"a%2fb", b"a.b"] {
        assert!(!valid_crate(c), "{c:?}");
    }
    assert!(valid_crate(b"serde_json") && valid_crate(b"tokio-util") && valid_crate(b"Inflector"));
    assert!(!valid_crate(&[b'a'; 65]));
    for v in [&b""[..], b"1.0 ", b"1/0", b"1.0\r\n", b"1\"0"] {
        assert!(!valid_version(v), "{v:?}");
    }
    assert!(valid_version(b"1.0.0-alpha.1+build.5"));
    let mut out = [0u8; MAX_REQUEST];
    assert_eq!(request_text(SRC, b"crates.io\r\nX: y", b"a", b"1", &mut out), None);
}

#[test]
fn timestamps_parse_to_one_instant_whatever_their_precision() {
    let t = parse_rfc3339(CREATED).unwrap();
    assert_eq!(t / 1_000_000_000, 1_731_359_044, "2024-11-11T21:04:04Z");
    assert_eq!(parse_rfc3339(b"2024-11-11T21:04:04.37751Z"), Some(t));
    assert_eq!(parse_rfc3339(b"2024-11-11T21:04:04.377510000Z"), Some(t));
    assert_eq!(parse_rfc3339(b"1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_rfc3339(b"2000-03-01T00:00:00Z"), Some(951_868_800_000_000_000));
    for bad in [
        &b"2024-11-11 21:04:04Z"[..],
        b"2024-11-11T21:04:04",
        b"2024-11-11T21:04:04+00:00",
        b"2024-13-11T21:04:04Z",
        b"2024-11-11T21:04:04.Z",
        b"2024-11-11T21:04:04.1234567890Z",
    ] {
        assert_eq!(parse_rfc3339(bad), None, "{:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn checksums_parse_strictly() {
    assert!(parse_sha256(SUM_A).is_some());
    assert_eq!(parse_sha256(&SUM_A[..63]), None);
    let mut upper = SUM_A.to_vec();
    upper[0] = b'A';
    assert_eq!(parse_sha256(&upper), None);
}

const SEAT: [u8; 32] = [7; 32];
const SPKI: [u8; 32] = [9; 32];
const NOW: u64 = 1_796_930_728;

fn sid() -> [u8; 32] {
    pqtlsn_sol_wire::digest::server_id(&Keccak256, HOST, &SPKI).unwrap()
}

/// A FULFILLED request account as the sol-pqtlsn program leaves it, answering the queries with
/// these values.
fn fulfilled(krate: &[u8], num: &[u8], sum: &[u8], created: &[u8], yanked: &[u8], date: u64) -> Vec<u8> {
    let q = queries(SRC).unwrap();
    let results = rq::HEAD_LEN + N_QUERIES * rq::QUERY_STRIDE;
    let mut d = vec![0u8; results + (N_QUERIES - 1) * rq::RESULT_ROW_LEN];
    d[..8].copy_from_slice(&rq::MAGIC);
    d[rq::STATE] = rq::FULFILLED;
    d[rq::N_QUERIES] = N_QUERIES as u8;
    d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&SEAT);
    d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&sid());
    d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&template_digest(&Keccak256, SRC, HOST, b"serde", b"1.0.215").unwrap());
    d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
    d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].copy_from_slice(&42u64.to_le_bytes());
    for (k, qk) in q.iter().enumerate() {
        d[rq::QUERY + k * rq::QUERY_STRIDE..rq::QUERY + k * rq::QUERY_STRIDE + rq::QUERY_SIZE].copy_from_slice(qk);
    }
    d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(results as u32).to_le_bytes());
    let vals: [(&[u8], u8); N_QUERIES] = [(krate, TYPE_STRING), (num, TYPE_STRING), (sum, TYPE_STRING), (created, TYPE_STRING), (yanked, TYPE_BOOL)];
    d[rq::RESULT_KIND] = vals[0].1;
    d[rq::RESULT_LEN] = vals[0].0.len() as u8;
    d[rq::RESULT_VALUE..rq::RESULT_VALUE + vals[0].0.len()].copy_from_slice(vals[0].0);
    for (k, (v, kind)) in vals.iter().enumerate().skip(1) {
        let at = results + (k - 1) * rq::RESULT_ROW_LEN;
        d[at + 4] = *kind;
        d[at + 5] = v.len() as u8;
        d[at + 8..at + 8 + v.len()].copy_from_slice(v);
    }
    d
}

fn read(d: &[u8], max_age: Option<u64>) -> Result<Reading, u32> {
    let (ids, seats) = ([sid()], [SEAT]);
    let template = template_digest(&Keccak256, SRC, HOST, b"serde", b"1.0.215").unwrap();
    let t = Terms { source: SRC, server_ids: &ids, seats: &seats, template, krate: b"serde", version: b"1.0.215" };
    reading_of(d, [1; 32], &t, NOW, max_age)
}

fn good() -> Vec<u8> {
    fulfilled(b"serde", b"1.0.215", SUM_A, CREATED, b"false", NOW - 5)
}

#[test]
fn a_reading_carries_the_values() {
    let r = read(&good(), Some(3600)).unwrap();
    assert_eq!((r.date, r.yanked, r.seat, r.slot), (NOW - 5, false, SEAT, 42));
    assert_eq!(r.checksum, parse_sha256(SUM_A).unwrap());
    assert_eq!(r.created, parse_rfc3339(CREATED).unwrap());
    assert_eq!(Reading::from_bytes(&r.to_bytes()), Some(r));
}

/// A reading from before the base program's upgrade past its layout (v11: the head 32 bytes
/// shorter, the queries and result rows after it) carries the same values; with today's magic on
/// that shorter head the queries do not match.
#[test]
fn a_reading_of_a_retired_layout_carries_the_values() {
    let v11 = rq::RETIRED[0];
    let mut d = good();
    d.drain(v11.head_len..rq::HEAD_LEN);
    d[..8].copy_from_slice(&v11.magic);
    let at = u32::from_le_bytes(d[rq::RESULTS..rq::RESULTS + 4].try_into().unwrap()) - v11.shift() as u32;
    d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&at.to_le_bytes());
    assert_eq!(read(&d, Some(3600)), read(&good(), Some(3600)));
    d[..8].copy_from_slice(&rq::MAGIC);
    assert_ne!(read(&d, Some(3600)), read(&good(), Some(3600)));
}

#[test]
fn every_term_of_a_reading_is_checked() {
    let base = good();
    let edit = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut d = base.clone();
        f(&mut d);
        read(&d, Some(3600))
    };
    assert_eq!(edit(&|d| d[rq::STATE] = rq::UNANSWERED), Err(refuse::NOT_FULFILLED));
    assert_eq!(edit(&|d| d[..8].copy_from_slice(b"PQSLREQ8")), Err(refuse::NOT_FULFILLED));
    assert_eq!(edit(&|d| d[rq::REQUEST_SHAPE] = rq::SHAPE_PROVER_TAIL), Err(refuse::POLICY));
    assert_eq!(edit(&|d| d[rq::DISCLOSURE] = rq::DISCLOSE_FACT), Err(refuse::POLICY));
    assert_eq!(edit(&|d| d[rq::SERVER_ID] ^= 1), Err(refuse::SERVER));
    assert_eq!(edit(&|d| d[rq::TEMPLATE] ^= 1), Err(refuse::TEMPLATE));
    assert_eq!(edit(&|d| d[rq::N_QUERIES] = 4), Err(refuse::QUERIES));
    assert_eq!(edit(&|d| d[rq::QUERY + 2 * rq::QUERY_STRIDE] ^= 1), Err(refuse::QUERIES), "another body limit on one query");
    assert_eq!(edit(&|d| d[rq::SEAT] ^= 1), Err(refuse::SEAT));
    assert_eq!(edit(&|d| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].fill(0)), Err(refuse::DATE));
    assert_eq!(edit(&|d| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(NOW + 61).to_le_bytes())), Err(refuse::DATE));
    assert_eq!(edit(&|d| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(NOW - 3601).to_le_bytes())), Err(refuse::STALE));
    // Contradict reads old readings: no age limit.
    let mut old = base.clone();
    old[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(NOW - 1_000_000).to_le_bytes());
    assert!(read(&old, None).is_ok());
    let v = |c: &[u8], num: &[u8], sum: &[u8], created: &[u8], y: &[u8]| read(&fulfilled(c, num, sum, created, y, NOW), None);
    assert_eq!(v(b"serde_json", b"1.0.215", SUM_A, CREATED, b"false"), Err(refuse::SUBJECT));
    assert_eq!(v(b"serde", b"1.0.214", SUM_A, CREATED, b"false"), Err(refuse::SUBJECT));
    assert_eq!(v(b"serde", b"1.0.215", &SUM_A[..62], CREATED, b"false"), Err(refuse::VALUE));
    assert_eq!(v(b"serde", b"1.0.215", SUM_A, b"yesterday", b"false"), Err(refuse::VALUE));
    assert_eq!(v(b"serde", b"1.0.215", SUM_A, CREATED, b"true").map(|r| r.yanked), Ok(true));
}

fn rd(created: u64, date: u64, sum: u8) -> Reading {
    Reading {
        request: [created as u8 ^ date as u8 ^ 0x5a; 32],
        seat: SEAT,
        server_id: sid(),
        checksum: [sum; 32],
        created,
        date,
        slot: date / 2,
        yanked: false,
    }
}

#[test]
fn the_two_alarms() {
    assert_eq!(conflict(&rd(10, 1000, 1), &rd(10, 2000, 2)), ALARM_CHANGED);
    assert_eq!(conflict(&rd(10, 1000, 1), &rd(11, 2000, 2)), ALARM_REPUBLISHED, "a new publication explains the new checksum");
    assert_eq!(conflict(&rd(10, 1000, 1), &rd(11, 2000, 1)), ALARM_REPUBLISHED);
    assert_eq!(conflict(&rd(10, 1000, 1), &rd(10, 9000, 1)), 0);
    let mut y = rd(10, 9000, 1);
    y.yanked = true;
    assert_eq!(conflict(&rd(10, 1000, 1), &y), 0, "a yank is no contradiction");
}

#[test]
fn a_history_compares_with_the_first_and_keeps_the_latest_and_the_yank() {
    let mut h = History::default();
    assert_eq!(h.take(&rd(10, 1000, 1)), None);
    let mut y = rd(10, 2000, 1);
    y.yanked = true;
    assert_eq!(h.take(&y), None);
    assert_eq!(h.take(&rd(10, 1500, 1)), None, "an older unyanked reading arriving late");
    assert_eq!((h.latest.date, h.latest.yanked, h.first_yanked), (2000, true, Some(y)));
    assert_eq!(h.take(&rd(10, 3000, 2)), Some(ALARM_CHANGED));
    assert_eq!(h.count, 4);
    let mut d = vec![0u8; layout::artifact::LEN];
    h.write(&mut d).unwrap();
    assert_eq!(d[layout::artifact::YANKED], 0, "the latest reading is unyanked");
    assert_eq!(History::read(&d), Some(h));
}

#[test]
fn the_alarm_keeps_the_first_and_counts_every_one() {
    use layout::artifact as A;
    let mut d = vec![0u8; A::LEN];
    raise(&mut d, ALARM_CHANGED, &rd(1, 1, 1), &rd(1, 2, 2), 77, &[3; 32]).unwrap();
    raise(&mut d, ALARM_REPUBLISHED, &rd(4, 4, 4), &rd(5, 5, 5), 78, &[4; 32]).unwrap();
    assert_eq!(d[A::ALARM], ALARM_CHANGED);
    assert_eq!(Reading::from_bytes(&d[A::ALARM_B..]), Some(rd(1, 2, 2)));
    assert_eq!(&d[A::ALARM_BY..A::ALARM_BY + 32], &[3; 32]);
    assert_eq!(u32::from_le_bytes(d[A::ALARM_COUNT..A::ALARM_COUNT + 4].try_into().unwrap()), 2);
}

const OSV: &[u8] = b"api.osv.dev";

/// `pqtlsn template --url https://api.osv.dev/v1/query --data <body>` printed this digest
/// (2026-12-10) for the body `{"package":{"name":"time","ecosystem":"crates.io"},"version":"0.3.36"}`:
/// the template the program recomputes is the POST the prover sends.
#[test]
fn the_osv_template_is_the_clis_post() {
    let mut out = [0u8; MAX_REQUEST];
    let n = request_text(SOURCE_OSV, OSV, b"time", b"0.3.36", &mut out).unwrap();
    let body = br#"{"package":{"name":"time","ecosystem":"crates.io"},"version":"0.3.36"}"#;
    let mut want =
        b"POST /v1/query HTTP/1.1\r\nHost: api.osv.dev\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nContent-Length: 70\r\nConnection: close\r\n\r\n"
            .to_vec();
    want.extend_from_slice(body);
    assert_eq!(&out[..n], &want[..]);
    let d = template_digest(&Keccak256, SOURCE_OSV, OSV, b"time", b"0.3.36").unwrap();
    assert_eq!(hex(&d), "7848f739d692bf90b48d58896116add470cc6207b9c57a63aa722c6ee40161d8");
    // The longest names still fit, with a three-digit Content-Length.
    let long = [b'a'; 64];
    let n = request_text(SOURCE_OSV, OSV, &long, &long[..60], &mut out).unwrap();
    assert!(out[..n].windows(20).any(|w| w == b"Content-Length: 184\r"));
    assert_ne!(template_digest(&Keccak256, SOURCE_OSV, OSV, b"time", b"0.3.37"), Some(d), "the version is in the body");
    assert_eq!(n_queries(SOURCE_OSV), 1);
    assert_eq!(&queries(SOURCE_OSV).unwrap()[1], &[0u8; pqtlsn_sol_extract::Query::SIZE]);
}

fn osv_sid() -> [u8; 32] {
    pqtlsn_sol_wire::digest::server_id(&Keccak256, OSV, &SPKI).unwrap()
}

/// An OSV request account: FULFILLED with `id`, or (None) UNANSWERED with query 0 absent.
fn osv_account(id: Option<&[u8]>, date: u64) -> Vec<u8> {
    let q = queries(SOURCE_OSV).unwrap();
    let results = rq::HEAD_LEN + rq::QUERY_STRIDE;
    let mut d = vec![0u8; results];
    d[..8].copy_from_slice(&rq::MAGIC);
    d[rq::N_QUERIES] = 1;
    d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&[9; 32]);
    d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&SEAT);
    d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&osv_sid());
    d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&template_digest(&Keccak256, SOURCE_OSV, OSV, b"time", b"0.3.36").unwrap());
    d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
    d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].copy_from_slice(&42u64.to_le_bytes());
    d[rq::QUERY..rq::QUERY + rq::QUERY_SIZE].copy_from_slice(&q[0]);
    d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(results as u32).to_le_bytes());
    match id {
        Some(v) => {
            d[rq::STATE] = rq::FULFILLED;
            d[rq::RESULT_KIND] = TYPE_STRING;
            d[rq::RESULT_LEN] = v.len() as u8;
            d[rq::RESULT_VALUE..rq::RESULT_VALUE + v.len()].copy_from_slice(v);
        }
        None => {
            d[rq::STATE] = rq::UNANSWERED;
            d[rq::RESULT_QUERY] = 0;
            d[rq::RESULT_CODE..rq::RESULT_CODE + 4].copy_from_slice(&48u32.to_le_bytes());
        }
    }
    d
}

fn advisory(d: &[u8]) -> Result<Advisory, u32> {
    let (ids, seats) = ([osv_sid()], [SEAT]);
    let template = template_digest(&Keccak256, SOURCE_OSV, OSV, b"time", b"0.3.36").unwrap();
    let t = Terms { source: SOURCE_OSV, server_ids: &ids, seats: &seats, template, krate: b"", version: b"" };
    advisory_of(d, [1; 32], &t, NOW)
}

#[test]
fn an_osv_reading_names_the_first_advisory_or_none() {
    let a = advisory(&osv_account(Some(b"RUSTSEC-2026-0009"), NOW - 5)).unwrap();
    assert!(a.listed());
    assert_eq!(&a.id[..usize::from(a.id_len)], b"RUSTSEC-2026-0009");
    assert_eq!((a.seat, a.requester, a.date, a.slot, a.request), (SEAT, [9; 32], NOW - 5, 42, [1; 32]));
    let clean = advisory(&osv_account(None, NOW - 5)).unwrap();
    assert!(!clean.listed());
    // Old readings count (a flag records a date, not a freshness).
    assert!(advisory(&osv_account(Some(b"GHSA-r6v5-fh4h-64xc"), NOW - 10_000_000)).is_ok());
}

#[test]
fn every_term_of_an_osv_reading_is_checked() {
    let base = osv_account(Some(b"RUSTSEC-2026-0009"), NOW);
    let edit = |b: &[u8], f: &dyn Fn(&mut Vec<u8>)| {
        let mut d = b.to_vec();
        f(&mut d);
        advisory(&d)
    };
    assert_eq!(edit(&base, &|d| d[rq::STATE] = rq::RELEASED), Err(refuse::NOT_FULFILLED));
    assert_eq!(edit(&base, &|d| d[rq::REQUEST_SHAPE] = rq::SHAPE_PROVER_TAIL), Err(refuse::POLICY));
    assert_eq!(edit(&base, &|d| d[rq::DISCLOSURE] = rq::DISCLOSE_FACT), Err(refuse::POLICY));
    assert_eq!(edit(&base, &|d| d[rq::SERVER_ID] ^= 1), Err(refuse::SERVER));
    assert_eq!(edit(&base, &|d| d[rq::TEMPLATE] ^= 1), Err(refuse::TEMPLATE), "another crate or version");
    assert_eq!(edit(&base, &|d| d[rq::QUERY + 4] ^= 1), Err(refuse::QUERIES));
    assert_eq!(edit(&base, &|d| d[rq::N_QUERIES] = 2), Err(refuse::QUERIES));
    assert_eq!(edit(&base, &|d| d[rq::SEAT] ^= 1), Err(refuse::SEAT));
    assert_eq!(edit(&base, &|d| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(NOW + 61).to_le_bytes())), Err(refuse::DATE));
    assert_eq!(edit(&base, &|d| d[rq::RESULT_VALUE] = b'"'), Err(refuse::VALUE), "an id with a quote");
    assert_eq!(edit(&base, &|d| d[rq::RESULT_KIND] = pqtlsn_sol_extract::TYPE_NUMBER), Err(refuse::VALUE));
    let clean = osv_account(None, NOW);
    assert_eq!(edit(&clean, &|d| d[rq::RESULT_CODE] = 46), Err(refuse::VALUE), "null is not 'none listed'");
    assert_eq!(edit(&clean, &|d| d[rq::RESULT_CODE] = 5), Err(refuse::NOT_FULFILLED), "a non-200 says nothing");
    assert_eq!(edit(&clean, &|d| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].fill(0)), Err(refuse::NOT_FULFILLED));
    // A crates.io reading is not an OSV one, and the other way round.
    let (ids, seats) = ([osv_sid()], [SEAT]);
    let t = Terms { source: SRC, server_ids: &ids, seats: &seats, template: [0; 32], krate: b"time", version: b"0.3.36" };
    assert_eq!(advisory_of(&base, [1; 32], &t, NOW), Err(refuse::TERMS));
    let t = Terms { source: SOURCE_OSV, ..t };
    assert_eq!(reading_of(&good(), [1; 32], &t, NOW, None), Err(refuse::TERMS));
}
