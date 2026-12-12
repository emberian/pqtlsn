use super::*;
use pqtlsn_crypto::hex;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_wire::accept::{Accept, Floors};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::attest::{appraisal as ap, INTEL_ROOT, MEASUREMENT_VERSION, TEE_TDX};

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
/// The request account read.
const REQ: [u8; 32] = [1; 32];
/// The image the attested seats here run, and the platform they run it on.
const IMAGE: [u8; 32] = [0x6d; 32];
const PLATFORM: [u8; 32] = [0x7d; 32];

/// What the terms of these tests accept: [`SEAT`] by address, [`IMAGE`] on [`PLATFORM`] at
/// evaluation 17 or later, `provers`.
fn accept(provers: &[u8]) -> Accept<'_> {
    Accept { seats: &SEAT, images: &IMAGE, platforms: &PLATFORM, floors: Floors { max_status: 0, min_tcb_eval: 17, min_tcb_date: 0 }, provers }
}

/// The machine (PPID hash) the attested seats here run on.
const MACHINE: [u8; 32] = [0x9d; 32];

/// The request `d` as `Commit` leaves it for a seat attested under Intel's root, running `image`
/// on `platform` appraised at evaluation `eval`, on [`MACHINE`]: the appraisal copied into it.
fn appraised(d: &[u8], image: &[u8; 32], platform: &[u8; 32], eval: u32) -> Vec<u8> {
    let mut d = d.to_vec();
    let a = &mut d[rq::APPRAISAL..rq::APPRAISAL + ap::LEN];
    a[ap::PPID_HASH..ap::PPID_HASH + 32].copy_from_slice(&MACHINE);
    a[ap::TEE] = TEE_TDX;
    a[ap::MEASUREMENT_VERSION] = MEASUREMENT_VERSION;
    a[ap::IMAGE..ap::IMAGE + 32].copy_from_slice(image);
    a[ap::PLATFORM..ap::PLATFORM + 32].copy_from_slice(platform);
    a[ap::ROOT..ap::ROOT + 32].copy_from_slice(&INTEL_ROOT);
    a[ap::TCB_EVAL..ap::TCB_EVAL + 4].copy_from_slice(&eval.to_le_bytes());
    d
}

/// The host's SHA-256, for a results account's address.
struct Sha;
impl account::Sha256 for Sha {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        pqtlsn_crypto::sha2::sha256(&parts.concat())
    }
}

/// The address of [`REQ`]'s results account under the base program, its requester as
/// [`concluded`] leaves it (zero).
fn results_at() -> [u8; 32] {
    rq::results_address(&Sha, &pqtlsn_sol_wire::deployment::BASE_PROGRAM, &[0; 32], &REQ)
}

fn sid() -> [u8; 32] {
    pqtlsn_wire::digest::server_id(&Keccak256, HOST, &SPKI).unwrap()
}

type Vals<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8], &'a [u8]);

/// Where response `i`'s entry is in a request account of `N_QUERIES` queries.
fn entry_at(i: usize) -> usize {
    rq::HEAD_LEN + N_QUERIES * rq::QUERY_STRIDE + (N_QUERIES - 1) * rq::RESULT_ROW_LEN + i * rq::ENTRY_LEN
}

/// A request account concluded `state` as the sol-pqtlsn program leaves it, its list of the
/// requests `names` (crate, version), and its results account at `REQ`: response `i` whole with
/// `responses[i]` as its values and dated `date`, for each given; the list's digest in the head.
fn concluded(state: u8, names: &[(&[u8], &[u8])], responses: &[Vals<'_>], date: u64) -> (Vec<u8>, Vec<u8>) {
    let q = queries(SRC).unwrap();
    let n = names.len();
    let results = rq::HEAD_LEN + N_QUERIES * rq::QUERY_STRIDE;
    let mut d = vec![0u8; entry_at(n)];
    let mut r = vec![0u8; rq::results_len(n, N_QUERIES)];
    if n > 1 {
        r[..32].copy_from_slice(&REQ);
    }
    d[..8].copy_from_slice(&rq::MAGIC);
    d[rq::STATE] = state;
    d[rq::N_QUERIES] = N_QUERIES as u8;
    d[rq::N_REQUESTS] = n as u8;
    d[rq::RESPONSES] = responses.len() as u8;
    d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&SEAT);
    d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&PROVER);
    d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&sid());
    let digests = list_digests(names);
    d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&pqtlsn_wire::digest::requests_digest(&Keccak256, &digests).unwrap());
    d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
    d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].copy_from_slice(&42u64.to_le_bytes());
    for (k, qk) in q.iter().enumerate() {
        d[rq::QUERY + k * rq::QUERY_STRIDE..rq::QUERY + k * rq::QUERY_STRIDE + rq::QUERY_SIZE].copy_from_slice(qk);
    }
    d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(results as u32).to_le_bytes());
    for (i, &(krate, num, sum, created, yanked)) in responses.iter().enumerate() {
        let vals: [(&[u8], u8); N_QUERIES] =
            [(krate, TYPE_STRING), (num, TYPE_STRING), (sum, TYPE_STRING), (created, TYPE_STRING), (yanked, TYPE_BOOL)];
        for (k, (v, kind)) in vals.iter().enumerate() {
            let (b, at) = match (i, k) {
                (0, 0) => {
                    d[rq::RESULT_KIND] = *kind;
                    d[rq::RESULT_LEN] = v.len() as u8;
                    d[rq::RESULT_VALUE..rq::RESULT_VALUE + v.len()].copy_from_slice(v);
                    continue;
                }
                (0, k) => (&mut d, results + (k - 1) * rq::RESULT_ROW_LEN),
                (i, k) => (&mut r, rq::RESULTS_HEAD + ((i - 1) * N_QUERIES + k) * rq::RESULT_ROW_LEN),
            };
            b[at + 4] = *kind;
            b[at + 5] = v.len() as u8;
            b[at + 8..at + 8 + v.len()].copy_from_slice(v);
        }
        let e = entry_at(i);
        d[e + rq::ENTRY_FLAGS] = rq::ENTRY_WHOLE;
        d[e + rq::ENTRY_DATE..e + rq::ENTRY_DATE + 8].copy_from_slice(&date.to_le_bytes());
    }
    (d, r)
}

/// A FULFILLED request of the one request for serde 1.0.215, answering the queries with these
/// values.
fn fulfilled(krate: &[u8], num: &[u8], sum: &[u8], created: &[u8], yanked: &[u8], date: u64) -> Vec<u8> {
    concluded(rq::FULFILLED, &[(b"serde", b"1.0.215")], &[(krate, num, sum, created, yanked)], date).0
}

fn terms<'a>(ids: &'a [[u8; 32]], provers: &'a [u8], krate: &'a [u8], version: &'a [u8]) -> Terms<'a> {
    let template = template_digest(&Keccak256, SRC, HOST, krate, version).unwrap();
    let template_kept = template_digest_at(&Keccak256, SRC, HOST, krate, version, false).unwrap();
    Terms { source: SRC, server_ids: ids.as_flattened(), accept: accept(provers), root: INTEL_ROOT, template, template_kept, krate, version }
}

/// The template digests of a session's list of crates.io readings of `names`, as the session's
/// requests are: every one before the last without `Connection: close`.
fn list_digests(names: &[(&[u8], &[u8])]) -> Vec<[u8; 32]> {
    names.iter().enumerate().map(|(i, (c, v))| template_digest_at(&Keccak256, SRC, HOST, c, v, i + 1 == names.len()).unwrap()).collect()
}

fn read(d: &[u8], max_age: Option<u64>) -> Result<Reading, u32> {
    read_as(d, &[], max_age)
}

/// [`read`] with a prover list.
fn read_as(d: &[u8], provers: &[u8], max_age: Option<u64>) -> Result<Reading, u32> {
    let ids = [sid()];
    let digests = [template_digest(&Keccak256, SRC, HOST, b"serde", b"1.0.215").unwrap()];
    reading_of(
        &Keccak256,
        &Sha,
        d,
        REQ,
        &terms(&ids, provers, b"serde", b"1.0.215"),
        &At { index: 0, digests: &digests, results: account::Results::NONE },
        NOW,
        max_age,
    )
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

/// A seat nobody listed is accepted by the appraisal its answer was committed under, kept with the
/// reading: a listed image on a listed platform over the floors. An unlisted image, a listed image
/// on an unlisted platform, an appraisal below the floors or a request not released are not. A
/// listed prover list refuses every other submitter.
#[test]
fn an_attested_seat_is_accepted_by_its_image_and_platform_and_a_prover_list_by_the_submitter() {
    let newcomer = [0x21; 32];
    let mut bare = good();
    bare[rq::SEAT..rq::SEAT + 32].copy_from_slice(&newcomer);
    bare[rq::STATE] = rq::FULFILLED;
    assert_eq!(read(&bare, None), Err(refuse::SEAT), "neither listed nor attested");
    let d = appraised(&bare, &IMAGE, &PLATFORM, 17);
    let r = read(&d, None).unwrap();
    assert_eq!((r.seat, r.appraisal.map(|a| (a.image, a.platform, a.tcb_eval, a.ppid_hash))), (newcomer, Some((IMAGE, PLATFORM, 17, MACHINE))));
    assert_eq!(Reading::from_bytes(&r.to_bytes()), Some(r), "the appraisal is kept, its machine with it");
    // What an application counting readings counts: this seat's machine. Another identity on the
    // same TDX host is the same machine; a listed seat stays its address.
    let a = accept(&[]);
    let twin = [0x23; 32];
    assert_eq!(a.seat(&r.seat, r.appraisal.as_ref()), Ok(MACHINE));
    assert_eq!(a.seat(&twin, r.appraisal.as_ref()), a.seat(&r.seat, r.appraisal.as_ref()), "two identities, one machine");
    assert_eq!(read(&appraised(&bare, &[0x6e; 32], &PLATFORM, 17), None), Err(refuse::IMAGE), "an unlisted image");
    assert_eq!(read(&appraised(&bare, &IMAGE, &[0x7e; 32], 17), None), Err(refuse::PLATFORM), "a listed image on an unlisted platform");
    assert_eq!(read(&appraised(&bare, &PLATFORM, &IMAGE, 17), None), Err(refuse::IMAGE), "the lists are not one pool");
    assert_eq!(read(&appraised(&bare, &IMAGE, &PLATFORM, 16), None), Err(refuse::FLOOR));
    // A listed seat that was attested: accepted by address, its appraisal kept all the same.
    let listed = read(&appraised(&good(), &[0x6e; 32], &[0x7e; 32], 1), None).unwrap();
    assert_eq!(listed.appraisal.map(|a| (a.image, a.platform)), Some(([0x6e; 32], [0x7e; 32])));
    // Provers: the submitter must be listed.
    assert!(read_as(&d, &PROVER, None).is_ok());
    assert_eq!(read_as(&d, &[0x45; 32], None), Err(refuse::PROVER));
    assert_eq!(read_as(&good(), &[0x45; 32], None), Err(refuse::PROVER), "a listed seat too");
}

#[test]
fn every_term_of_a_reading_is_checked() {
    let base = good();
    let edit = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut d = base.clone();
        f(&mut d);
        read(&d, Some(3600))
    };
    assert_eq!(edit(&|d| d[rq::STATE] = rq::FAULTED), Err(refuse::NO_RESPONSE));
    assert_eq!(edit(&|d| d[..8].copy_from_slice(b"PQSLREQ8")), Err(refuse::NO_RESPONSE));
    assert_eq!(edit(&|d| d[entry_at(0) + rq::ENTRY_FLAGS] = 0), Err(refuse::NO_RESPONSE), "a response not read to its end");
    assert_eq!(edit(&|d| d[rq::RESPONSES] = 0), Err(refuse::NO_RESPONSE));
    assert_eq!(edit(&|d| d[rq::REQUEST_SHAPE] = rq::SHAPE_PROVER_TAIL), Err(refuse::POLICY));
    assert_eq!(edit(&|d| d[rq::SERVER_ID] ^= 1), Err(refuse::SERVER));
    assert_eq!(edit(&|d| d[rq::TEMPLATE] ^= 1), Err(refuse::TEMPLATE));
    assert_eq!(edit(&|d| d[rq::N_QUERIES] = 4), Err(refuse::QUERIES));
    assert_eq!(edit(&|d| d[rq::QUERY + 2 * rq::QUERY_STRIDE] ^= 1), Err(refuse::QUERIES), "another body limit on one query");
    assert_eq!(edit(&|d| d[rq::SEAT] ^= 1), Err(refuse::SEAT));
    let date = entry_at(0) + rq::ENTRY_DATE;
    assert_eq!(edit(&|d| d[date..date + 8].fill(0)), Err(refuse::DATE));
    assert_eq!(edit(&|d| d[date..date + 8].copy_from_slice(&(NOW + 61).to_le_bytes())), Err(refuse::DATE));
    assert_eq!(edit(&|d| d[date..date + 8].copy_from_slice(&(NOW - 3601).to_le_bytes())), Err(refuse::STALE));
    // Contradict reads old readings: no age limit.
    let mut old = base.clone();
    old[date..date + 8].copy_from_slice(&(NOW - 1_000_000).to_le_bytes());
    assert!(read(&old, None).is_ok());
    let v = |c: &[u8], num: &[u8], sum: &[u8], created: &[u8], y: &[u8]| read(&fulfilled(c, num, sum, created, y, NOW), None);
    assert_eq!(v(b"serde_json", b"1.0.215", SUM_A, CREATED, b"false"), Err(refuse::SUBJECT));
    assert_eq!(v(b"serde", b"1.0.214", SUM_A, CREATED, b"false"), Err(refuse::SUBJECT));
    assert_eq!(v(b"serde", b"1.0.215", &SUM_A[..62], CREATED, b"false"), Err(refuse::VALUE));
    assert_eq!(v(b"serde", b"1.0.215", SUM_A, b"yesterday", b"false"), Err(refuse::VALUE));
    assert_eq!(v(b"serde", b"1.0.215", SUM_A, CREATED, b"true").map(|r| r.yanked), Ok(true));
}

/// A batch: one session's list of three requests (ahash, serde, keccak) records serde from its
/// own response, 1, read from the results account, whatever the list's other requests asked
/// and however the request as a whole concluded (UNANSWERED by a later response). The digest at
/// the index must be the artifact's template and the list must hash to the request's digest;
/// the results account must be the request's, at the address derived for it (the request's
/// response buffer carries the same head at a length its submitter chooses); a response not read
/// whole gives no reading. The control is the reading itself.
#[test]
fn a_batch_reading_is_its_own_response() {
    let names: [(&[u8], &[u8]); 3] = [(b"ahash", b"0.8.11"), (b"serde", b"1.0.215"), (b"keccak", b"0.1.5")];
    let digests = list_digests(&names);
    let resp: [Vals<'_>; 2] = [(b"ahash", b"0.8.11", SUM_A, CREATED, b"false"), (b"serde", b"1.0.215", SUM_A, CREATED, b"true")];
    let (d, r) = concluded(rq::UNANSWERED, &names, &resp, NOW - 5);
    let ids = [sid()];
    let t = terms(&ids, &[], b"serde", b"1.0.215");
    let read_at = |d: &[u8], i: usize, digests: &[[u8; 32]], address: [u8; 32], data: &[u8]| {
        reading_of(&Keccak256, &Sha, d, REQ, &t, &At { index: i, digests, results: account::Results { address, data } }, NOW, Some(3600))
    };
    let read = |d: &[u8], i: usize, digests: &[[u8; 32]], r: &[u8]| read_at(d, i, digests, results_at(), r);
    let x = read(&d, 1, &digests, &r).expect("serde from response 1");
    assert_eq!((x.yanked, x.date, x.request), (true, NOW - 5, REQ));
    assert_eq!(read(&d, 0, &digests, &r), Err(refuse::TEMPLATE), "response 0 is ahash's request");
    // Each request standing alone (each closing the connection) is a list no session sends: a
    // seat refuses it, and its digest is not the request's.
    let alone: Vec<[u8; 32]> = names.iter().map(|(c, v)| template_digest(&Keccak256, SRC, HOST, c, v).unwrap()).collect();
    assert_ne!(alone[1], digests[1]);
    assert_eq!(read(&d, 1, &alone, &r), Err(refuse::TEMPLATE), "the standalone form at serde's place");
    assert_eq!(read(&d, 2, &digests, &r), Err(refuse::NO_RESPONSE), "response 2 never came whole");
    let mut swapped = digests.clone();
    swapped.swap(0, 1);
    assert_eq!(read(&d, 0, &swapped, &r), Err(refuse::TEMPLATE), "another order is another list");
    assert_eq!(read(&d, 1, &digests[..2], &r), Err(refuse::TEMPLATE), "a shorter list");
    let mut other = r.clone();
    other[0] ^= 1;
    assert_eq!(read(&d, 1, &digests, &other), Err(refuse::NO_RESPONSE), "another request's results account");
    assert_eq!(read(&d, 1, &digests, &[]), Err(refuse::NO_RESPONSE), "no results account");
    assert_eq!(read_at(&d, 1, &digests, [0x42; 32], &r), Err(refuse::NO_RESPONSE), "the same bytes at an address not derived for the request");
    let mut cut = d.clone();
    cut[entry_at(1) + rq::ENTRY_FLAGS] = 0;
    assert_eq!(read(&cut, 1, &digests, &r), Err(refuse::NO_RESPONSE));
}

/// A batch's list as [`request_text_at`] writes it is one a seat takes (every request but the last
/// without a `Connection` header, the last closing it); the same readings each as a request of one
/// are not.
#[test]
fn a_batch_list_is_written_as_a_seat_takes_it() {
    let names: [(&[u8], &[u8]); 3] = [(b"ahash", b"0.8.11"), (b"serde", b"1.0.215"), (b"keccak", b"0.1.5")];
    let host = core::str::from_utf8(HOST).unwrap();
    let list = |last: &dyn Fn(usize) -> bool| -> Vec<pqtlsn_tls::request::Request> {
        names
            .iter()
            .enumerate()
            .map(|(i, (c, v))| {
                let mut out = [0u8; MAX_REQUEST];
                let n = request_text_at(SRC, HOST, c, v, last(i), &mut out).unwrap();
                pqtlsn_tls::request::Request::new(&out[..n], &[])
            })
            .collect()
    };
    let batch = list(&|i| i + 1 == names.len());
    assert!(pqtlsn_tls::request::check_requests(&batch, host).is_ok());
    assert_eq!(pqtlsn_tls::request::list_digest(&batch), pqtlsn_wire::digest::requests_digest(&Keccak256, &list_digests(&names)).unwrap());
    assert!(pqtlsn_tls::request::check_requests(&list(&|_| true), host).is_err(), "each closing the connection");
}

/// The response an instruction reads is `index, n` and `n` digests, `index < n <= 32`.
#[test]
fn an_instruction_names_a_response_of_a_list_of_one_to_thirty_two() {
    let list = |index: u8, n: u8| [vec![index, n], vec![7u8; 32 * usize::from(n)], vec![9]].concat();
    let l = list(2, 3);
    let (i, d, rest) = at_of(&l).unwrap();
    assert_eq!((i, d.len(), rest), (2, 3, &[9u8][..]));
    assert!(at_of(&list(3, 3)).is_none() && at_of(&list(0, 0)).is_none() && at_of(&list(0, 33)).is_none());
    assert!(at_of(&list(0, 32)).is_some());
    assert!(at_of(&list(0, 2)[..2 + 63]).is_none(), "a digest cut short");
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

fn yanked(mut r: Reading) -> Reading {
    r.yanked = true;
    r
}

/// `h` written into artifact `d`, grown first as [`History::need`] says (with a first alarm if
/// `alarm`), as `Record` does.
fn store(h: &History, d: &mut Vec<u8>, alarm: bool) {
    let need = h.need(d, alarm).unwrap();
    assert!(need >= d.len(), "an artifact never shrinks");
    d.resize(need, 0);
    h.write(d).unwrap();
}

/// The artifact's length as its head says, and the slots.
fn slots(d: &[u8]) -> layout::artifact::Slots {
    let s = layout::artifact::Slots::of(d).unwrap();
    assert_eq!(s.len(12), d.len(), "the head says the length");
    s
}

#[test]
fn a_history_compares_with_the_first_and_keeps_the_latest_and_the_yank() {
    use layout::artifact as A;
    let mut h = History::default();
    let mut d = artifact();
    assert_eq!(h.take(&rd(10, 1000, 1)), None);
    store(&h, &mut d, false);
    assert_eq!((d.len(), slots(&d)), (A::len(12), A::Slots::default()), "one reading: the first and the names, nothing else");
    assert_eq!(History::read(&d).unwrap().latest, rd(10, 1000, 1), "the latest is the first");
    let y = yanked(rd(10, 2000, 1));
    assert_eq!(h.take(&y), None);
    store(&h, &mut d, false);
    assert_eq!(slots(&d), A::Slots { latest: true, yank: A::YANK_LATEST, alarm: false }, "a yanked latest is marked, not copied");
    assert_eq!(d.len(), A::len(12) + A::SLOT_LEN);
    assert_eq!(h.take(&rd(10, 1500, 1)), None, "an older unyanked reading arriving late");
    assert_eq!((h.latest.date, h.latest.yanked, h.first_yanked), (2000, true, Some(y)));
    assert_eq!(h.take(&rd(10, 3000, 2)), Some(ALARM_CHANGED));
    assert_eq!(h.count, 4);
    store(&h, &mut d, true);
    raise(&mut d, ALARM_CHANGED, &h.first, &rd(10, 3000, 2), 9, &[3; 32]).unwrap();
    assert_eq!(slots(&d), A::Slots { latest: true, yank: A::YANK_SLOT, alarm: true }, "a newer latest moves the yank to its own slot");
    assert_eq!(d[A::YANKED], 0, "the latest reading is unyanked");
    assert_eq!(History::read(&d), Some(h));
    assert_eq!(alarm(&d).map(|a| (a.0, a.2)), Some((ALARM_CHANGED, rd(10, 3000, 2))));
    assert_eq!(artifact_names(&d), Some((&b"serde"[..], &b"1.0.215"[..])));
}

#[test]
fn a_yanked_first_reading_is_marked_and_a_kept_alarm_moves_after_the_slots_added_later() {
    use layout::artifact as A;
    let mut h = History::default();
    let mut d = artifact();
    h.take(&yanked(rd(10, 1000, 1)));
    store(&h, &mut d, false);
    assert_eq!((slots(&d), d.len()), (A::Slots { latest: false, yank: A::YANK_FIRST, alarm: false }, A::len(12)), "stored once, not three times");
    assert_eq!(History::read(&d).unwrap().first_yanked, Some(yanked(rd(10, 1000, 1))));
    // An alarm between two other readings (Contradict) before any second reading is recorded.
    let need = History::read(&d).unwrap().need(&d, true).unwrap();
    d.resize(need, 0);
    raise(&mut d, ALARM_REPUBLISHED, &rd(1, 1, 1), &rd(2, 2, 2), 77, &[4; 32]).unwrap();
    assert_eq!(slots(&d), A::Slots { latest: false, yank: A::YANK_FIRST, alarm: true });
    // A second, later reading adds the latest slot before the alarm: the alarm moves.
    h.take(&rd(10, 2000, 1));
    store(&h, &mut d, false);
    assert_eq!(slots(&d), A::Slots { latest: true, yank: A::YANK_FIRST, alarm: true });
    assert_eq!(alarm(&d), Some((ALARM_REPUBLISHED, rd(1, 1, 1), rd(2, 2, 2), 77, [4; 32])));
    assert_eq!(History::read(&d), Some(h));
}

/// A fresh artifact of serde 1.0.215, as `Track` leaves it.
fn artifact() -> Vec<u8> {
    use layout::artifact as A;
    let mut d = vec![0u8; A::len(12)];
    d[..8].copy_from_slice(&A::MAGIC);
    d[A::CRATE_LEN] = 5;
    d[A::VERSION_LEN] = 7;
    d[A::NAMES..A::NAMES + 12].copy_from_slice(b"serde1.0.215");
    d
}

#[test]
fn an_artifact_read_once_is_its_first_reading_and_names() {
    use layout::artifact as A;
    assert_eq!(A::len(12), 56 + Reading::LEN + 12, "331 bytes for serde 1.0.215");
    let mut d = artifact();
    d[A::FIRST_YANKED] = A::YANK_LATEST;
    assert_eq!(A::Slots::of(&d), None, "a yank marked on a latest slot that does not exist");
    d[A::FIRST_YANKED] = 4;
    assert_eq!(A::Slots::of(&d), None, "a marker no artifact has");
}

#[test]
fn the_alarm_keeps_the_first_and_counts_every_one() {
    use layout::artifact as A;
    let mut short = artifact();
    assert_eq!(raise(&mut short, ALARM_CHANGED, &rd(1, 1, 1), &rd(1, 2, 2), 77, &[3; 32]), None, "no slot for it");
    let mut d = artifact();
    d.resize(A::len(12) + A::ALARM_LEN, 0);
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
        server_ids: ids.as_flattened(),
        accept: accept(&[]),
        root: INTEL_ROOT,
        template: batch_digest(&BATCH),
        template_kept: [0; 32],
        krate: b"",
        version: b"",
    };
    batch_of(d, [1; 32], &t, NOW, entries)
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
    let t = Terms {
        source: SRC,
        server_ids: ids.as_flattened(),
        accept: accept(&[]),
        root: INTEL_ROOT,
        template: [0; 32],
        template_kept: [0; 32],
        krate: b"",
        version: b"",
    };
    assert_eq!(batch_of(&good(), [1; 32], &t, NOW, 5), Err(refuse::TERMS));
    let t = Terms { source: SOURCE_OSV, ..t };
    assert_eq!(
        reading_of(&Keccak256, &Sha, &good(), REQ, &t, &At { index: 0, digests: &[[0; 32]], results: account::Results::NONE }, NOW, None),
        Err(refuse::TERMS)
    );
}

#[test]
fn a_sentry_is_exactly_its_name_keys_and_lists() {
    use layout::sentry as S;
    let lists = accept(&[]);
    let mut d = vec![0u8; S::len(HOST.len(), 1, lists.encoded_len())];
    d[..8].copy_from_slice(&S::MAGIC);
    d[S::N_KEYS] = 1;
    d[S::NAME_LEN] = HOST.len() as u8;
    d[S::NAME..S::NAME + HOST.len()].copy_from_slice(HOST);
    d[S::server_ids_at(HOST.len())..S::spkis_at(HOST.len(), 1)].copy_from_slice(&sid());
    d[S::spkis_at(HOST.len(), 1)..S::accept_at(HOST.len(), 1)].copy_from_slice(&SPKI);
    lists.write(&mut d[S::accept_at(HOST.len(), 1)..]).unwrap();
    assert_eq!(d.len(), 48 + 9 + 64 + 4 + 13 + 96, "234 bytes for crates.io, one key, a seat, an image and a platform");
    let v = SentryView::new(&d).unwrap();
    assert_eq!((v.name(), v.server_ids(), v.spkis(), v.accept()), (HOST, &sid()[..], &SPKI[..], lists));
    assert!(SentryView::new(&[&d[..], &[0]].concat()).is_none(), "a byte after the lists");
    assert!(SentryView::new(&d[..d.len() - 1]).is_none(), "a byte short");
    d[S::N_KEYS] = 0;
    assert!(SentryView::new(&d).is_none(), "no key");
}
