use super::*;
use pqtlsn_crypto::hex;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_wire::accept::{Accept, Floors};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::attest::{attestation as at, INTEL_ROOT, MEASUREMENT_VERSION, PLATFORM_TDX};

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
/// The prover of every request here.
const PROVER: [u8; 32] = [0x44; 32];
/// The measurement the attested seats here run.
const MEASURED: [u8; 32] = [0x6d; 32];

/// What the terms of these tests accept: [`SEAT`] by address, [`MEASURED`] at evaluation 17 or
/// later, `provers`.
fn accept(provers: &[u8]) -> Accept<'_> {
    Accept { seats: &SEAT, measurements: &MEASURED, floors: Floors { max_status: 0, min_tcb_eval: 17, min_tcb_date: 0 }, provers }
}

/// The base program's attestation record of `seat`, under Intel's root, running `measurement`
/// appraised at evaluation `eval`.
fn record(seat: &[u8; 32], measurement: &[u8; 32], eval: u32) -> Vec<u8> {
    let mut a = vec![0u8; at::LEN];
    a[..8].copy_from_slice(&at::MAGIC);
    a[at::SEAT..at::SEAT + 32].copy_from_slice(seat);
    a[at::PLATFORM] = PLATFORM_TDX;
    a[at::MEASUREMENT_VERSION] = MEASUREMENT_VERSION;
    a[at::MEASUREMENT..at::MEASUREMENT + 32].copy_from_slice(measurement);
    a[at::ROOT..at::ROOT + 32].copy_from_slice(&INTEL_ROOT);
    a[at::TCB_EVAL..at::TCB_EVAL + 4].copy_from_slice(&eval.to_le_bytes());
    a
}

fn sid() -> [u8; 32] {
    pqtlsn_wire::digest::server_id(&Keccak256, HOST, &SPKI).unwrap()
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
    d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&PROVER);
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
    read_as(d, None, &[], max_age)
}

/// [`read`] with the seat's record and a prover list.
fn read_as(d: &[u8], rec: Option<&[u8]>, provers: &[u8], max_age: Option<u64>) -> Result<Reading, u32> {
    let ids = [sid()];
    let template = template_digest(&Keccak256, SRC, HOST, b"serde", b"1.0.215").unwrap();
    let t = Terms { source: SRC, server_ids: &ids, accept: accept(provers), root: INTEL_ROOT, template, krate: b"serde", version: b"1.0.215" };
    reading_of(d, [1; 32], &t, rec, NOW, max_age)
}

fn good() -> Vec<u8> {
    fulfilled(b"serde", b"1.0.215", SUM_A, CREATED, b"false", NOW - 5)
}

#[test]
fn a_reading_carries_the_values() {
    let r = read(&good(), Some(3600)).unwrap();
    assert_eq!((r.date, r.yanked, r.seat, r.slot, r.submitter, r.appraisal), (NOW - 5, false, SEAT, 42, PROVER, None));
    assert_eq!(r.checksum, parse_sha256(SUM_A).unwrap());
    assert_eq!(r.created, parse_rfc3339(CREATED).unwrap());
    assert_eq!(Reading::from_bytes(&r.to_bytes()), Some(r));
}

/// A seat nobody listed is accepted by its record's measurement, kept with the reading; an
/// unlisted measurement, an appraisal below the floors, a record of another seat or a request not
/// released are not. A listed prover list refuses every other submitter.
#[test]
fn an_attested_seat_is_accepted_by_its_measurement_and_a_prover_list_by_the_submitter() {
    let newcomer = [0x21; 32];
    let mut d = good();
    d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&newcomer);
    d[rq::STATE] = rq::FULFILLED;
    assert_eq!(read(&d, None), Err(refuse::SEAT), "neither listed nor attested");
    let rec = record(&newcomer, &MEASURED, 17);
    let r = read_as(&d, Some(&rec), &[], None).unwrap();
    assert_eq!((r.seat, r.appraisal.map(|a| (a.measurement, a.tcb_eval))), (newcomer, Some((MEASURED, 17))));
    assert_eq!(Reading::from_bytes(&r.to_bytes()), Some(r), "the appraisal is kept");
    assert_eq!(read_as(&d, Some(&record(&newcomer, &[0x6e; 32], 17)), &[], None), Err(refuse::MEASUREMENT));
    assert_eq!(read_as(&d, Some(&record(&newcomer, &MEASURED, 16)), &[], None), Err(refuse::FLOOR));
    assert_eq!(read_as(&d, Some(&record(&[0x22; 32], &MEASURED, 17)), &[], None), Err(refuse::SEAT), "another seat's record");
    // A listed seat with a record: accepted by address, its appraisal kept all the same.
    let listed = read_as(&good(), Some(&record(&SEAT, &[0x6e; 32], 1)), &[], None).unwrap();
    assert_eq!(listed.appraisal.map(|a| a.measurement), Some([0x6e; 32]));
    // Provers: the submitter must be listed.
    assert!(read_as(&d, Some(&rec), &PROVER, None).is_ok());
    assert_eq!(read_as(&d, Some(&rec), &[0x45; 32], None), Err(refuse::PROVER));
    assert_eq!(read_as(&good(), None, &[0x45; 32], None), Err(refuse::PROVER), "a listed seat too");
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
        submitter: PROVER,
        created,
        date,
        slot: date / 2,
        yanked: false,
        appraisal: None,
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
    let mut d = artifact(false, false);
    assert_eq!(h.write(&mut d), None, "a first yanked reading needs its slot");
    assert_eq!(h.need(&d, false), Some(layout::artifact::need(12, true, false)));
    assert_eq!(h.need(&d, true), Some(layout::artifact::need(12, true, true)), "and a first alarm its slots too");
    let mut d = artifact(true, false);
    h.write(&mut d).unwrap();
    assert_eq!(d[layout::artifact::YANKED], 0, "the latest reading is unyanked");
    assert_eq!(History::read(&d), Some(h));
    assert_eq!(artifact_names(&d), Some((&b"serde"[..], &b"1.0.215"[..])));
}

/// A fresh artifact of serde 1.0.215 with the yank slot and the alarm's if asked.
fn artifact(yank: bool, alarm: bool) -> Vec<u8> {
    use layout::artifact as A;
    let mut d = vec![0u8; A::need(12, yank || alarm, alarm)];
    d[..8].copy_from_slice(&A::MAGIC);
    d[A::CRATE_LEN] = 5;
    d[A::VERSION_LEN] = 7;
    d[A::NAMES..A::NAMES + 12].copy_from_slice(b"serde1.0.215");
    d
}

#[test]
fn an_artifact_is_its_two_readings_and_names_until_a_yank_or_an_alarm() {
    use layout::artifact as A;
    assert_eq!(A::len(12), 56 + 2 * Reading::LEN + 12, "530 bytes for serde 1.0.215");
    assert!(A::valid_len(A::len(12), 12) && A::valid_len(A::len(12) + A::YANK_LEN, 12) && A::valid_len(A::len(12) + A::YANK_LEN + A::ALARM_LEN, 12));
    assert!(!A::valid_len(A::len(12) + A::ALARM_LEN, 12), "the alarm's slots come after the yank's");
    let mut h = History::default();
    h.take(&rd(10, 1000, 1));
    let d = artifact(false, false);
    assert_eq!(h.need(&d, false), Some(A::len(12)), "an unyanked, unalarmed reading needs nothing more");
}

#[test]
fn the_alarm_keeps_the_first_and_counts_every_one() {
    use layout::artifact as A;
    let mut short = artifact(true, false);
    assert_eq!(raise(&mut short, ALARM_CHANGED, &rd(1, 1, 1), &rd(1, 2, 2), 77, &[3; 32]), None, "no slot for it");
    let mut d = artifact(true, true);
    raise(&mut d, ALARM_CHANGED, &rd(1, 1, 1), &rd(1, 2, 2), 77, &[3; 32]).unwrap();
    raise(&mut d, ALARM_REPUBLISHED, &rd(4, 4, 4), &rd(5, 5, 5), 78, &[4; 32]).unwrap();
    assert_eq!(alarm(&d), Some((ALARM_CHANGED, rd(1, 1, 1), rd(1, 2, 2), 77, [3; 32])));
    assert_eq!(u32::from_le_bytes(d[A::ALARM_COUNT..A::ALARM_COUNT + 4].try_into().unwrap()), 2);
}

const OSV: &[u8] = b"api.osv.dev";

/// Five versions as an attestation lists them, one with a `+`.
const BATCH: [(&[u8], &[u8]); 5] =
    [(b"ahash", b"0.7.6"), (b"borsh", b"0.9.3"), (b"serde", b"1.0.215"), (b"time", b"0.3.36"), (b"wasi", b"0.11.0+wasi-snapshot-preview1")];

/// The batch request as text, from the pieces.
fn batch_text(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    osv_batch_body(entries.iter().copied(), |p| body.extend_from_slice(p)).unwrap();
    let mut head = [0u8; MAX_BATCH_HEAD];
    let n = osv_batch_head(OSV, body.len(), &mut head).unwrap();
    [&head[..n], &body[..]].concat()
}

/// The digest from the pieces [`osv_batch_template`] hands over.
fn batch_digest(entries: &[(&[u8], &[u8])]) -> [u8; 32] {
    let (mut head, mut len) = ([0u8; MAX_BATCH_HEAD], [0u8; 4]);
    let mut parts: Vec<Vec<u8>> = Vec::new();
    osv_batch_template(OSV, entries.iter().copied(), &mut head, &mut len, |p| parts.push(p.to_vec())).unwrap();
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    pqtlsn_wire::Keccak::hashv(&Keccak256, &refs)
}

/// The batch is the POST the CLI's builder makes, its body the purl form with `+` as `%2B`, and
/// the digest the program hashes from the pieces is the template digest of that request.
#[test]
fn an_osv_batch_is_the_clis_post_and_its_digest_the_templates() {
    let text = batch_text(&BATCH);
    let body = br#"{"queries":[{"package":{"purl":"pkg:cargo/ahash@0.7.6"}},{"package":{"purl":"pkg:cargo/borsh@0.9.3"}},{"package":{"purl":"pkg:cargo/serde@1.0.215"}},{"package":{"purl":"pkg:cargo/time@0.3.36"}},{"package":{"purl":"pkg:cargo/wasi@0.11.0%2Bwasi-snapshot-preview1"}}]}"#;
    assert_eq!(text, pqtlsn_tls::http::build_post_request("api.osv.dev", "/v1/querybatch", &[], body).unwrap());
    assert_eq!(osv_batch_body_len(BATCH.iter().copied()), Some(body.len()));
    let encoded = pqtlsn_tls::request::encode_template(&text, &[]);
    assert_eq!(batch_digest(&BATCH), pqtlsn_tls::request::template_digest(&encoded));
    assert_ne!(batch_digest(&BATCH[..4]), batch_digest(&BATCH), "the versions are the template");
    assert_eq!(osv_batch_body(core::iter::empty(), |_| {}), None, "no version");
    assert_eq!(osv_batch_body([(&b"a/b"[..], &b"1"[..])], |_| {}), None);
    // A request longer than one request record is refused.
    let many: Vec<(Vec<u8>, &[u8])> = (0..400).map(|i| (format!("crate-number-{i:04}").into_bytes(), &b"1.0.0"[..])).collect();
    let refs: Vec<(&[u8], &[u8])> = many.iter().map(|(c, v)| (c.as_slice(), *v)).collect();
    let (mut head, mut len) = ([0u8; MAX_BATCH_HEAD], [0u8; 4]);
    assert_eq!(osv_batch_template(OSV, refs.iter().copied(), &mut head, &mut len, |_| {}), None);
}

/// Ranges hold every expected hit with room to spare, and tile the batch.
#[test]
fn batch_ranges_fit_the_expected_hits_in_eight_queries() {
    let mut expected = vec![0usize; 224];
    for i in [3, 4, 5, 6, 7, 8, 9, 50, 51, 52, 53, 54, 55, 56, 120, 121, 122, 200, 223] {
        expected[i] = 19;
    }
    let r = osv_batch_ranges(&expected, 0).unwrap();
    let mut next = 0;
    for &(first, count) in r.as_slice() {
        assert_eq!(first, next);
        let used: usize = expected[first as usize..(first + u32::from(count)) as usize].iter().filter(|&&l| l > 0).map(|l| 3 + l).sum();
        assert!(used <= LIST_ROOM, "{first}+{count}: {used}");
        next = first + u32::from(count);
    }
    assert_eq!((next, r.as_slice().len()), (224, 4), "19 hits of 22 bytes: 5 a query");
    assert_eq!(osv_batch_ranges(&[19; 41], 0), None, "41 hits do not fit 8 queries");
    assert_eq!(osv_batch_ranges(&[0; 224], 0).unwrap().as_slice(), &[(0, 224)], "no hit: one query");
}

fn osv_sid() -> [u8; 32] {
    pqtlsn_wire::digest::server_id(&Keccak256, OSV, &SPKI).unwrap()
}

/// A FULFILLED batch request of [`BATCH`] read in the ranges `ranges`, its answers `outputs` (the
/// list outputs, one a query).
fn batch_account(ranges: &[(u32, u16)], outputs: &[Vec<u8>], date: u64) -> Vec<u8> {
    let nq = ranges.len();
    let results = rq::HEAD_LEN + nq * rq::QUERY_STRIDE;
    let mut d = vec![0u8; results + nq.saturating_sub(1) * rq::RESULT_ROW_LEN];
    d[..8].copy_from_slice(&rq::MAGIC);
    d[rq::STATE] = rq::FULFILLED;
    d[rq::N_QUERIES] = nq as u8;
    d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&[9; 32]);
    d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&SEAT);
    d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&PROVER);
    d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&osv_sid());
    d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&batch_digest(&BATCH));
    d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
    d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].copy_from_slice(&42u64.to_le_bytes());
    d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(results as u32).to_le_bytes());
    for (k, (&(first, count), out)) in ranges.iter().zip(outputs).enumerate() {
        d[rq::QUERY + k * rq::QUERY_STRIDE..rq::QUERY + k * rq::QUERY_STRIDE + rq::QUERY_SIZE]
            .copy_from_slice(&osv_batch_query(first, count).unwrap());
        if k == 0 {
            d[rq::RESULT_KIND] = pqtlsn_sol_extract::TYPE_LIST;
            d[rq::RESULT_LEN] = out.len() as u8;
            d[rq::RESULT_VALUE..rq::RESULT_VALUE + out.len()].copy_from_slice(out);
        } else {
            let at = results + (k - 1) * rq::RESULT_ROW_LEN;
            d[at + 4] = pqtlsn_sol_extract::TYPE_LIST;
            d[at + 5] = out.len() as u8;
            d[at + 8..at + 8 + out.len()].copy_from_slice(out);
        }
    }
    d
}

/// A list output: `n` results, then the items.
fn list(n: u16, items: &[(u16, &[u8])]) -> Vec<u8> {
    let mut o = n.to_le_bytes().to_vec();
    for (ix, v) in items {
        o.extend(ix.to_le_bytes());
        o.push(v.len() as u8);
        o.extend(*v);
    }
    o
}

fn batch(d: &[u8], entries: usize) -> Result<Batch, u32> {
    let ids = [osv_sid()];
    let t = Terms {
        source: SOURCE_OSV,
        server_ids: &ids,
        accept: accept(&[]),
        root: INTEL_ROOT,
        template: batch_digest(&BATCH),
        krate: b"",
        version: b"",
    };
    batch_of(d, [1; 32], &t, None, NOW, entries)
}

/// The batch names an advisory for ahash and borsh's and none for the other three: those are
/// authenticated negatives, at the reading's one `Date`.
#[test]
fn a_batch_reading_names_each_versions_first_advisory_or_none() {
    let ranges = [(0, 3), (3, 2)];
    let d = batch_account(&ranges, &[list(5, &[(0, b"RUSTSEC-2026-0001"), (1, b"RUSTSEC-2023-0033")]), list(5, &[])], NOW - 5);
    let b = batch(&d, 5).unwrap();
    assert_eq!((b.seat, b.submitter, b.requester, b.date, b.slot, b.request), (SEAT, PROVER, [9; 32], NOW - 5, 42, [1; 32]));
    assert_eq!(batch_hit(&d, 0), Ok(Some(&b"RUSTSEC-2026-0001"[..])));
    assert_eq!(batch_hit(&d, 1), Ok(Some(&b"RUSTSEC-2023-0033"[..])));
    for i in 2..5 {
        assert_eq!(batch_hit(&d, i), Ok(None), "{i}: none listed");
    }
    assert_eq!(batch_hit(&d, 5), Err(refuse::VALUE), "past the batch");
}

#[test]
fn every_term_of_a_batch_reading_is_checked() {
    let ranges = [(0, 3), (3, 2)];
    let good = || batch_account(&ranges, &[list(5, &[(0, b"RUSTSEC-2026-0001")]), list(5, &[(4, b"GHSA-r6v5-fh4h-64xc")])], NOW);
    let edit = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut d = good();
        f(&mut d);
        batch(&d, 5)
    };
    assert!(batch(&good(), 5).is_ok());
    assert_eq!(batch(&good(), 4), Err(refuse::QUERIES), "the ranges tile another batch");
    assert_eq!(edit(&|d| d[rq::STATE] = rq::UNANSWERED), Err(refuse::NOT_FULFILLED));
    assert_eq!(edit(&|d| d[rq::REQUEST_SHAPE] = rq::SHAPE_PROVER_TAIL), Err(refuse::POLICY));
    assert_eq!(edit(&|d| d[rq::SERVER_ID] ^= 1), Err(refuse::SERVER));
    assert_eq!(edit(&|d| d[rq::TEMPLATE] ^= 1), Err(refuse::TEMPLATE), "other versions");
    assert_eq!(edit(&|d| d[rq::SEAT] ^= 1), Err(refuse::SEAT));
    assert_eq!(edit(&|d| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(NOW + 61).to_le_bytes())), Err(refuse::DATE));
    // Queries that leave a gap, overlap, or are not the list query.
    let gap = batch_account(&[(0, 2), (3, 2)], &[list(5, &[]), list(5, &[])], NOW);
    assert_eq!(batch(&gap, 5), Err(refuse::QUERIES));
    let overlap = batch_account(&[(0, 3), (2, 3)], &[list(5, &[]), list(5, &[])], NOW);
    assert_eq!(batch(&overlap, 5), Err(refuse::QUERIES));
    assert_eq!(edit(&|d| d[rq::QUERY + 100] ^= 1), Err(refuse::QUERIES), "another path");
    // Answers: a count that is not the batch's, an item outside its query's range, out of order, an id
    // with a quote, another kind.
    let bad = |out: Vec<u8>| batch(&batch_account(&ranges, &[out, list(5, &[])], NOW), 5);
    assert_eq!(bad(list(6, &[])), Err(refuse::VALUE), "OSV answered six results for five queries");
    assert_eq!(bad(list(5, &[(3, b"X")])), Err(refuse::VALUE), "result 3 is the second query's");
    assert_eq!(bad(list(5, &[(1, b"X"), (0, b"Y")])), Err(refuse::VALUE));
    assert_eq!(bad(list(5, &[(1, b"a\"b")])), Err(refuse::VALUE));
    assert_eq!(edit(&|d| d[rq::RESULT_KIND] = TYPE_STRING), Err(refuse::VALUE));
    // A crates.io reading is not a batch, and the other way round.
    let ids = [osv_sid()];
    let t = Terms { source: SRC, server_ids: &ids, accept: accept(&[]), root: INTEL_ROOT, template: [0; 32], krate: b"", version: b"" };
    assert_eq!(batch_of(&good(), [1; 32], &t, None, NOW, 5), Err(refuse::TERMS));
    let t = Terms { source: SOURCE_OSV, ..t };
    assert_eq!(reading_of(&good(), [1; 32], &t, None, NOW, None), Err(refuse::TERMS));
}
