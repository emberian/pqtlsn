//! The receipt's byte format and verifier, on a real session against the offline server (the
//! clear engine, so no multi-party computation), with seat signatures made over the exact
//! signed-message shape the seats use. Every check is shown to refuse a receipt that violates it.
//! Also: the server flight is delimited by its `Finished`, however slowly it arrives.

use pqtlsn_test_support as common;

use common::server::{ServerFault, Shape, RESPONSE, SLOW_GAP};
use common::{run_against_test_server, run_shaped, test_pki};
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::notarize::Notarized;
use pqtlsn_mpc::quorum::{sats_commitment, signed_message, Part, SeatSignature};
use pqtlsn_mpc::receipt::{Attested, Check, Disclose, Hellos, Receipt, ReceiptExt};
use pqtlsn_mpc::session::Engine;
use pqtlsn_tls::http::Completeness;
use pqtlsn_wire::statement::{Kind, NotaryPosition, Release, MLDSA_CONTEXT};

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n";

fn session(fault: ServerFault) -> Notarized {
    let (pki, policy) = test_pki();
    ROOT.with(|r| *r.borrow_mut() = Some(pki.root_der.clone()));
    let mut engine = ClearEngine::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, policy);
    let (r, _) = run_against_test_server(&mut engine, pki, fault, REQUEST, &[]);
    r.unwrap()
}

/// A 2-of-3 receipt for `n`, signed by seats 0 and 2.
fn receipt(n: &Notarized, engine: Engine, disclose: bool) -> (Receipt, Vec<mldsa::SigningKey>) {
    receipt_of(n, engine, disclose, (3, 2), &[0, 2])
}

/// A `t`-of-`seats` receipt for `n`, signed by `signers`.
fn receipt_of(n: &Notarized, engine: Engine, disclose: bool, shape: (usize, usize), signers: &[usize]) -> (Receipt, Vec<mldsa::SigningKey>) {
    let disclose = if disclose { Disclose::RESPONSE } else { Disclose::NONE };
    receipt_split(n, engine, disclose, pqtlsn_mpc::keyupdate::RequestSplit::Joint, shape, signers)
}

/// [`receipt_of`] with the request split the seats sign and the secrets disclosed.
fn receipt_split(
    n: &Notarized,
    engine: Engine,
    disclose: Disclose,
    split: pqtlsn_mpc::keyupdate::RequestSplit,
    (seats, t): (usize, usize),
    signers: &[usize],
) -> (Receipt, Vec<mldsa::SigningKey>) {
    let mut prg = Prg::from_os();
    let keys: Vec<mldsa::SigningKey> = (0..seats).map(|_| mldsa::SigningKey::generate(&mut prg)).collect();
    // The session's own id, to which the record commitments are bound: the clear engine that
    // produced `n` has no seats and commits under its fixed one.
    let sid = pqtlsn_mpc::clear::CLEAR_SID;
    // The seats' keys as each signing seat's roster holds them.
    let mut statement = n.statement.clone();
    statement.seat_keys = pqtlsn_mpc::quorum::seat_keys_digest(&keys.iter().map(mldsa::SigningKey::public_key).collect::<Vec<_>>());
    let commitments: Vec<[u8; 32]> = (1..=seats as u8).map(|i| [i; 32]).collect();
    let msg = signed_message(&sid, seats, t, engine, pqtlsn_mpc::relay::RequestBinding::Prover, split, &commitments, &statement);
    let mut n = n.clone();
    n.release.signed_message = msg.clone();
    let signed = pqtlsn_mpc::quorum::signed_part(&msg).unwrap();
    n.release.signatures = signers.iter().map(|&seat| SeatSignature { seat, signature: keys[seat].sign(signed, MLDSA_CONTEXT, &mut prg) }).collect();
    (Receipt::new(&n, keys.iter().map(mldsa::SigningKey::public_key).collect(), disclose), keys)
}

/// The root of the test PKI that issued `n`'s chain (recorded by [`session`]).
fn test_roots(n: &Notarized) -> pqtlsn_tls::webpki::Roots {
    ROOT.with(|r| pqtlsn_tls::webpki::Roots::Custom(vec![r.borrow().clone().unwrap_or_else(|| panic!("no root for {:?}", n.statement.server_name))]))
}

thread_local! {
    static ROOT: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

fn refused(r: &Receipt) -> bool {
    matches!(r.verify(), Err(MpcError::Refused(_) | MpcError::Malformed(_)))
}

/// Audit N4: private ranges that overlap, repeat or run backwards are refused by the template
/// check every seat and verifier runs, so a template the seats signed is never one whose rendering
/// slices backwards. Here a receipt is made to carry such a template and sign its digest (as a seat
/// that skipped the check would): the verifier refuses it instead of rendering it.
#[test]
fn a_template_with_overlapping_ranges_is_refused_not_rendered() {
    use pqtlsn_tls::request::{encode_template, redact, template_digest};
    let n = session(ServerFault::None);
    let text = b"GET / HTTP/1.1\r\nHost: notary.test\r\nX-Key: abcdefghij\r\nConnection: close\r\n\r\n";
    let v = text.windows(10).position(|w| w == b"abcdefghij").unwrap();
    let carrying = |ranges: &[std::ops::Range<usize>]| {
        let mut n = n.clone();
        n.request_template = encode_template(&redact(text, ranges), ranges);
        n.statement.request_template = template_digest(&n.request_template);
        receipt(&n, Engine::Authenticated, true).0
    };
    for ranges in [vec![v..v + 6, v + 3..v + 10], vec![v..v + 5, v..v + 5], vec![v + 5..v + 10, v..v + 5]] {
        let seen = carrying(&ranges).verify();
        assert!(matches!(seen, Err(MpcError::Refused(_))), "{ranges:?}: {:?}", seen.map(|v| v.requests[0].render()));
    }
    // The control: the same value as one range is a template the verifier reads and renders.
    let seen = carrying(&[v..v + 10]).verify().unwrap();
    assert!(seen.requests[0].render().contains("X-Key: [hidden: 10 bytes, Printable]"));
}

/// A HEAD request is answered with its GET's header section alone, `Content-Length` and all. The
/// receipt carries the template the seats signed, and the verifier frames the response by its
/// method from the receipt alone: whole, with no body. The same records under a statement that
/// signed the same request as a GET are a cut-short response; neither template stands in for the
/// other under the same signature.
#[test]
fn a_head_response_is_framed_by_the_method_the_seats_signed() {
    use pqtlsn_tls::request::{encode_template, template_digest};
    const HEAD: &[u8] = b"HEAD / HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n";
    let headers: &'static [u8] = &RESPONSE[..RESPONSE.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4];
    assert!(headers.windows(18).any(|w| w == b"Content-Length: 14"), "the GET body's length");
    let (pki, policy) = test_pki();
    ROOT.with(|r| *r.borrow_mut() = Some(pki.root_der.clone()));
    let mut engine = ClearEngine::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, policy);
    let (n, _) = run_shaped(&mut engine, pki, ServerFault::None, Shape::Bytes(headers), &[pqtlsn_mpc::notarize::Request::new(HEAD, &[])]);
    let n = n.unwrap();
    let (head_t, get_t) = (encode_template(HEAD, &[]), encode_template(REQUEST, &[]));
    assert_eq!(n.request_template, head_t);
    let (r, _) = receipt(&n, Engine::Authenticated, true);
    let v = Receipt::from_bytes(&r.to_bytes()).unwrap().verify().unwrap();
    assert_eq!((v.response_plaintext.as_deref(), v.close_notify), (Some(headers), Some(true)));
    assert_eq!((v.requests[0].method.as_str(), v.http), ("HEAD", Some(vec![Completeness::Complete])));
    assert_eq!(pqtlsn_tls::http::body(headers, &v.requests[0].method).unwrap().as_deref(), Some(&b""[..]));
    // The GET template in the HEAD receipt is not the one signed.
    let swapped = Receipt { request_template: get_t.clone(), ..r.clone() };
    assert!(matches!(swapped.verify(), Err(MpcError::Refused("the request template is not the one the seats signed"))));
    // The same records under a statement that signs the GET template: a GET's answer, cut short;
    // and the HEAD template is not that statement's.
    let mut g = n.clone();
    (g.request_template, g.statement.request_template) = (get_t.clone(), template_digest(&get_t));
    let (r, _) = receipt(&g, Engine::Authenticated, true);
    let v = r.verify().unwrap();
    assert_eq!((v.requests[0].method.as_str(), v.http), ("GET", Some(vec![Completeness::Truncated])));
    assert_eq!(pqtlsn_tls::http::body(headers, "GET").unwrap(), None);
    assert!(matches!(
        Receipt { request_template: head_t, ..r }.verify(),
        Err(MpcError::Refused("the request template is not the one the seats signed"))
    ));
}

#[test]
fn a_receipt_round_trips_and_verifies() {
    let n = session(ServerFault::None);
    let (r, _) = receipt(&n, Engine::Authenticated, true);
    let bytes = r.to_bytes();
    assert_eq!(&bytes[..16], b"pqtlsn-receipt/6");
    assert_eq!(Receipt::from_bytes(&bytes).unwrap(), r);
    assert!(Receipt::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert!(Receipt::from_bytes(&[bytes.clone(), vec![0]].concat()).is_err());
    let v = r.verify().unwrap();
    assert_eq!((v.seats, v.threshold, v.signers.clone()), (3, 2, vec![0, 2]));
    assert!(v.peek_resistant());
    // The session's statement, with the seats' keys as the signing seats held them.
    let keys_digest = pqtlsn_mpc::quorum::seat_keys_digest(&r.seat_keys);
    assert_eq!(v.statement, pqtlsn_mpc::quorum::Statement { seat_keys: keys_digest, ..n.statement.clone() });
    assert_eq!(v.response_plaintext.as_deref(), Some(RESPONSE));
    assert_eq!(v.close_notify, Some(true));
    assert_eq!(v.http, Some(vec![Completeness::Complete]));
    assert_eq!(v.response_record_digests.len(), n.response_records.len());
    assert_eq!(v.response_record_digests.iter().map(|d| d.0).collect::<Vec<_>>(), (0..n.response_records.len() as u64).collect::<Vec<_>>());
    // The chain re-validates under the test root at the statement's time, not under the web's
    // roots, and not for another name.
    r.verify_chain(&test_roots(&n), pqtlsn_tls::webpki::P256CaPolicy::ReportOnly).unwrap();
    assert!(r.verify_chain(&pqtlsn_tls::webpki::Roots::Mozilla, pqtlsn_tls::webpki::P256CaPolicy::ReportOnly).is_err());
    // Pinning: all keys pinned verifies; one missing does not.
    r.verify_pinned(&v.seat_key_digests).unwrap();
    assert!(r.verify_pinned(&v.seat_key_digests[..2]).is_err());
    let mut swapped = v.seat_key_digests.clone();
    swapped.swap(0, 1);
    assert!(r.verify_pinned(&swapped).is_err(), "pins are seat by seat");
    // Undisclosed: verifies, says nothing about the plaintext or the end.
    let (u, _) = receipt(&n, Engine::Asymmetric, false);
    let v = u.verify().unwrap();
    assert!(!v.peek_resistant() && v.response_plaintext.is_none() && v.close_notify.is_none() && v.http.is_none());
}

#[test]
fn every_check_refuses_a_receipt_that_violates_it() {
    let n = session(ServerFault::None);
    let (good, keys) = receipt(&n, Engine::Authenticated, true);
    good.verify().unwrap();
    let mutate = |f: &dyn Fn(&mut Receipt)| {
        let mut r = good.clone();
        f(&mut r);
        r
    };
    // Signatures: below the threshold, a duplicate, a signature by the wrong seat.
    assert!(refused(&mutate(&|r| r.signatures.truncate(1))));
    assert!(refused(&mutate(&|r| r.signatures[1] = r.signatures[0].clone())));
    assert!(refused(&mutate(&|r| r.signatures[1].seat = 1)));
    // Seat keys: another count than the signed quorum, or another key.
    assert!(refused(&mutate(&|r| {
        r.seat_keys.pop();
    })));
    assert!(refused(&mutate(&|r| r.seat_keys[0] = r.seat_keys[1].clone())));
    // review-2 G2: one seat's key under every index, its one signature under two of them.
    let one_seat = mutate(&|r| {
        r.seat_keys = vec![r.seat_keys[0].clone(); 3];
        r.signatures = vec![r.signatures[0].clone(), SeatSignature { seat: 1, ..r.signatures[0].clone() }];
    });
    assert!(refused(&one_seat));
    let digests = good.verify().unwrap().seat_key_digests;
    assert!(one_seat.verify_pinned(&digests).is_err(), "with every real key pinned");
    // review-2 G2 part 3: another key for a seat that did not sign (seats 0 and 2 did): the
    // signatures still verify, but the keys are not the ones the seats signed for.
    let other = mldsa::SigningKey::generate(&mut Prg::from_os()).public_key();
    assert!(refused(&mutate(&|r| r.seat_keys[1] = other.clone())), "a substituted non-signer's key");
    // The signed message: any byte (here the engine and the statement's time) breaks it.
    assert!(refused(&mutate(&|r| r.signed_message[pqtlsn_wire::statement::HEAD_LEN] = Engine::Asymmetric.id())));
    assert!(refused(&mutate(&|r| {
        let l = r.signed_message.len();
        r.signed_message[l - 140] ^= 1;
    })));
    // Public material that must hash to the statement.
    assert!(refused(&mutate(&|r| r.certificate_chain[0][10] ^= 1)));
    assert!(refused(&mutate(&|r| {
        r.certificate_chain.pop();
    })));
    assert!(refused(&mutate(&|r| r.hellos.as_mut().unwrap().client_hello[40] ^= 1)));
    assert!(refused(&mutate(&|r| r.hellos.as_mut().unwrap().server_hello[40] ^= 1)));
    // A shared handshake's receipt carries its hellos.
    assert!(matches!(mutate(&|r| r.hellos = None).verify(), Err(MpcError::Refused("a shared-handshake receipt carries its hellos"))));
    // The carried request template: another request (here its method), or one with a hole in its
    // request line (outside the grammar the seats check), or none.
    use pqtlsn_tls::request::{encode_template, redact};
    let delete = encode_template(b"DELETE / HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n", &[]);
    let refused_as = |r: Receipt, why: &str| matches!(r.verify(), Err(MpcError::Refused(w)) if w == why);
    assert!(refused_as(mutate(&|r| r.request_template.clone_from(&delete)), "the request template is not the one the seats signed"));
    let hole = encode_template(&redact(REQUEST, &[4..5]), &[4..5]);
    assert!(refused_as(mutate(&|r| r.request_template.clone_from(&hole)), "the request template is outside the request grammar"));
    assert!(refused(&mutate(&|r| r.request_template.clear())));
    assert!(refused(&mutate(&|r| r.request_records[0][7] ^= 1)));
    assert!(refused(&mutate(&|r| r.response_records[1][7] ^= 1)));
    assert!(refused(&mutate(&|r| r.response_records.swap(0, 1))));
    assert!(refused(&mutate(&|r| {
        r.response_records.pop();
    })));
    // A disclosed secret other than the committed one is refused by the commitment, before
    // anything is decrypted with it.
    assert!(matches!(
        mutate(&|r| r.disclosed_sats.as_mut().unwrap()[0] ^= 1).verify(),
        Err(MpcError::Refused("the disclosed secret is not the one the seats committed to"))
    ));
    // A receipt re-signed over a statement whose commitment matches another secret still cannot
    // pass with the real records unless they open under it: build one honestly for a different
    // secret and see the records refuse.
    let mut other = n.clone();
    let fake = vec![0x5a; 32];
    other.statement.sats_commitment = sats_commitment(&fake);
    other.release.server_application_traffic_secret = fake;
    let (r, _) = receipt(&other, Engine::Authenticated, true);
    assert_eq!(r.verify().unwrap_err(), MpcError::Refused("a committed response record does not decrypt"));
    drop(keys);
}

/// The flight arrives as six records with 700 ms gaps; the driver reads it to its `Finished`
/// (where a 400 ms silence rule would have cut it after the first record).
#[test]
fn a_slow_split_flight_is_read_to_its_finished() {
    let start = std::time::Instant::now();
    let n = session(ServerFault::SlowSplitFlight);
    assert!(start.elapsed() >= 6 * SLOW_GAP);
    // The compatibility change_cipher_spec, then the six protected records.
    assert_eq!(n.flight_records.len(), 7);
    assert_eq!(n.response_plaintext, RESPONSE);
    let (r, _) = receipt(&n, Engine::Authenticated, true);
    r.verify().unwrap();
}

/// review-2 G1, system read F6: a deferred statement (kind 2) names no response, so the carried
/// records are bound only by the commitment the application fixed. Without it the receipt
/// verifies but reports the response unbound and opens nothing; with it, the honest records open
/// against it as the application computes it (the buffer's Keccak-256, not the record tree), and
/// records sealed under the disclosed secret by anyone else are refused. (Where the commitment is
/// read, and what else it must show, is the application's.)
#[test]
fn a_deferred_receipt_opens_only_records_bound_by_the_applications_commitment() {
    use pqtlsn_mpc::quorum::{deferred_response_commitment, response_commitment};
    let mut n = session(ServerFault::None);
    let Part::Shared { release, .. } = &mut n.statement.part else { unreachable!("a full handshake") };
    *release = Release::Deferred { pad_commit: [0x9d; 32] };
    n.statement.context = [7; 32];
    let (r, _) = receipt_of(&n, Engine::Authenticated, true, (1, 1), &[0]);
    assert_eq!(n.statement.kind(), Kind::SharedDeferred);
    let sealed = deferred_response_commitment(&r.response_records).unwrap();
    let v = r.verify().unwrap();
    assert!(!v.response_bound && v.response_plaintext.is_none(), "unbound: nothing opened");
    assert_eq!(v.statement.pad_commit(), Some([0x9d; 32]));
    let v = r.verify_committed(sealed, Check::Off, false).unwrap();
    assert!(v.response_bound);
    assert!(v.response_plaintext.unwrap().ends_with(RESPONSE.split(|b| *b == b'\n').next_back().unwrap()));
    // The record tree's root is not the application's commitment.
    let tree = response_commitment(&pqtlsn_mpc::clear::CLEAR_SID, &r.response_records).unwrap();
    assert!(r.verify_committed(tree, Check::Off, false).is_err(), "the record tree is not the commitment");
    // Records anyone holding the secret seals: refused against the application's commitment, opened by
    // nothing without it.
    let sats = r.disclosed_sats.clone().unwrap();
    let (key, iv) = pqtlsn_crypto::tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, &sats, 32);
    let mut inner = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nforged".to_vec();
    inner.push(23);
    let header = pqtlsn_crypto::tls13::record_aad(inner.len() + 16);
    let mut rec = header.to_vec();
    rec.extend(pqtlsn_crypto::aead::chacha20_poly1305_seal(&key.try_into().unwrap(), &pqtlsn_crypto::tls13::record_nonce(&iv, 0), &header, &inner));
    let mut forged = r.clone();
    forged.response_records = vec![rec];
    assert!(forged.verify_committed(sealed, Check::Off, false).is_err(), "not the sealed records");
    let v = forged.verify().unwrap();
    assert!(!v.response_bound && v.response_plaintext.is_none(), "the forged plaintext is never returned");
}

/// Receipt 3, kind 3: a resumed statement's receipt carries no hellos (refused if it does, and
/// unreadable with them as bytes), verifies as its own shape naming the notary's position, and
/// claims no transcript. A shared statement's receipt read without its hellos does not parse.
#[test]
fn a_resumed_receipt_has_no_hellos_and_attests_the_notarys_position() {
    let mut n = session(ServerFault::None);
    let resp_commit = n.statement.resp_commit().expect("relayed");
    n.statement.part = Part::Resumed { position: NotaryPosition::OffPath, resp_commit };
    let (r, _) = receipt_of(&n, Engine::Resumption, true, (1, 1), &[0]);
    assert_eq!(r.hellos, None, "Receipt::new leaves a resumed session's hellos out");
    let bytes = r.to_bytes();
    assert_eq!(Receipt::from_bytes(&bytes).unwrap(), r);
    let v = r.verify().unwrap();
    assert_eq!(v.attested, Attested::Resumed { privacy: NotaryPosition::OffPath });
    assert!(!v.peek_resistant() && v.response_bound);
    assert_eq!(v.response_plaintext.as_deref(), Some(RESPONSE));
    // With the hellos of the full handshake added: refused as a value, and as bytes the reader
    // (which takes their absence from the kind) finds bytes it cannot place.
    let mut with = r.clone();
    with.hellos = Some(Hellos { client_hello: n.client_hello.clone(), server_hello: n.server_hello.clone() });
    assert_eq!(with.verify().unwrap_err(), MpcError::Refused("a resumed receipt carries no hellos"));
    assert!(Receipt::from_bytes(&with.to_bytes()).is_err());
    // A shared receipt's bytes with its hellos cut out do not parse either.
    let (shared, _) = receipt(&session(ServerFault::None), Engine::Authenticated, false);
    let mut cut = shared.clone();
    cut.hellos = None;
    assert!(Receipt::from_bytes(&cut.to_bytes()).is_err());
}

/// A request with a credential header the seats see only as a printable hole.
const CREDENTIAL_REQUEST: &[u8] = b"GET /v1/models HTTP/1.1\r\nx-api-key: sk-0123456789abcdef\r\nHost: notary.test\r\nConnection: close\r\n\r\n";

fn credential() -> std::ops::Range<usize> {
    let at = CREDENTIAL_REQUEST.windows(19).position(|w| w == b"sk-0123456789abcdef").unwrap();
    at..at + 19
}

/// The prover's disclosed `CATS_0` opens the request records: the verifier checks it against the
/// signed `cats_commit`, opens every record under it and finds exactly the request, the credential
/// in its hole included. Withheld, the receipt still verifies and opens nothing of the request.
#[test]
fn the_disclosed_client_secret_opens_the_request_records() {
    let (pki, policy) = test_pki();
    ROOT.with(|r| *r.borrow_mut() = Some(pki.root_der.clone()));
    let mut engine = ClearEngine::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, policy);
    let (n, seen) = run_against_test_server(&mut engine, pki, ServerFault::None, CREDENTIAL_REQUEST, &[credential()]);
    let n = n.unwrap();
    assert_eq!(n.release.client_application_traffic_secret, seen.cats, "the released secret is the server's CATS_0");
    assert_eq!(n.statement.cats_commitment, pqtlsn_mpc::quorum::cats_commitment(&seen.cats));
    let (r, _) = receipt_split(&n, Engine::Authenticated, Disclose::ALL, pqtlsn_mpc::keyupdate::RequestSplit::Joint, (3, 2), &[0, 2]);
    let v = Receipt::from_bytes(&r.to_bytes()).unwrap().verify().unwrap();
    assert_eq!(v.request_plaintext, Some(vec![CREDENTIAL_REQUEST.to_vec()]));
    assert_eq!(v.requests[0].hidden, vec![(credential(), pqtlsn_tls::request::ByteClass::Printable)]);
    // Withheld: the same receipt with no client secret verifies, its request unopened.
    let withheld = Receipt { disclosed_cats: None, ..r.clone() };
    let v = withheld.verify().unwrap();
    assert_eq!((v.request_plaintext, v.response_plaintext.as_deref()), (None, Some(RESPONSE)));
}

/// A disclosed client secret other than the one the statement commits to is refused before it
/// opens anything; and a statement that commits to a secret under which the carried records do not
/// open (here the server's `SATS_0` in `CATS_0`'s place) is refused when the records are opened, so
/// the verifier reads the records under the committed key and does not take the commitment alone.
#[test]
fn a_disclosed_client_secret_other_than_the_committed_one_is_refused() {
    let (pki, policy) = test_pki();
    ROOT.with(|r| *r.borrow_mut() = Some(pki.root_der.clone()));
    let mut engine = ClearEngine::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, policy);
    let (n, seen) = run_against_test_server(&mut engine, pki, ServerFault::None, CREDENTIAL_REQUEST, &[credential()]);
    let n = n.unwrap();
    let (r, _) = receipt_split(&n, Engine::Authenticated, Disclose::ALL, pqtlsn_mpc::keyupdate::RequestSplit::Joint, (3, 2), &[0, 2]);
    r.verify().unwrap();
    let mut other = r.clone();
    other.disclosed_cats.as_mut().unwrap()[31] ^= 1;
    assert!(matches!(other.verify(), Err(MpcError::Refused("the disclosed client secret is not the one the seats committed to"))));
    let mut short = r.clone();
    short.disclosed_cats.as_mut().unwrap().pop();
    assert!(matches!(short.verify(), Err(MpcError::Refused("the disclosed client secret is not the one the seats committed to"))));
    // The statement signs a commitment to SATS_0 as the client secret, and the receipt discloses
    // it: the commitment opens, the request records do not.
    let mut m = n.clone();
    m.statement.cats_commitment = pqtlsn_mpc::quorum::cats_commitment(&seen.sats);
    m.release.client_application_traffic_secret = seen.sats.clone();
    let (r, _) = receipt_split(&m, Engine::Authenticated, Disclose::ALL, pqtlsn_mpc::keyupdate::RequestSplit::Joint, (3, 2), &[0, 2]);
    assert!(matches!(r.verify(), Err(MpcError::Refused("a request record does not open under the disclosed client secret"))));
}

/// Across a client `KeyUpdate` (the clear engine's split): the head opens under `CATS_0`, then the
/// `KeyUpdate`, then the tail under `CATS_1`, which the disclosed `CATS_0` determines; the verifier
/// finds exactly the request. The same records under a statement that signs a joint request (no
/// `KeyUpdate`) are refused.
#[test]
fn the_disclosed_client_secret_opens_the_records_across_a_key_update() {
    use pqtlsn_mpc::keyupdate::RequestSplit;
    let (pki, policy) = test_pki();
    ROOT.with(|r| *r.borrow_mut() = Some(pki.root_der.clone()));
    let mut engine = ClearEngine::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, policy);
    let split = RequestSplit::KeyUpdate { ask_server: false };
    engine.request_split = split;
    let (n, seen) = run_against_test_server(&mut engine, pki, ServerFault::None, CREDENTIAL_REQUEST, &[credential()]);
    let n = n.unwrap();
    assert_eq!((seen.request.as_slice(), seen.client_updates), (CREDENTIAL_REQUEST, 1));
    assert_eq!(n.request_records.len(), 3, "head, KeyUpdate, tail");
    let (r, _) = receipt_split(&n, Engine::Authenticated, Disclose::ALL, split, (3, 2), &[0, 2]);
    let v = r.verify().unwrap();
    assert_eq!(v.request_plaintext, Some(vec![CREDENTIAL_REQUEST.to_vec()]));
    let (joint, _) = receipt_split(&n, Engine::Authenticated, Disclose::ALL, RequestSplit::Joint, (3, 2), &[0, 2]);
    assert!(matches!(joint.verify(), Err(MpcError::Refused("a request record is neither application data nor the signed split's KeyUpdate"))));
    // The response's secret alone discloses nothing of the request.
    let (resp_only, _) = receipt_split(&n, Engine::Authenticated, Disclose::RESPONSE, split, (3, 2), &[0, 2]);
    assert_eq!(resp_only.verify().unwrap().request_plaintext, None);
}
