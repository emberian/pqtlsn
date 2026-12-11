//! The receipt's byte format and verifier, on a real session against the offline server (the
//! clear engine, so no multi-party computation), with seat signatures made over the exact
//! signed-message shape the seats use. Every check is shown to refuse a receipt that violates it.
//! Also: the server flight is delimited by its `Finished`, however slowly it arrives.

use pqtlsn_test_support as common;

use common::server::{ServerFault, RESPONSE, SLOW_GAP};
use common::{run_against_test_server, test_pki};
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::notarize::Notarized;
use pqtlsn_mpc::quorum::{sats_commitment, signed_message, SeatSignature, STATEMENT_CONTEXT};
use pqtlsn_mpc::receipt::Receipt;
use pqtlsn_mpc::session::{Engine, KeyExchange};
use pqtlsn_tls::http::Completeness;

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
    receipt_kx(n, engine, KeyExchange::Shared, disclose)
}

fn receipt_kx(n: &Notarized, engine: Engine, kx: KeyExchange, disclose: bool) -> (Receipt, Vec<mldsa::SigningKey>) {
    let mut prg = Prg::from_os();
    let keys: Vec<mldsa::SigningKey> = (0..3).map(|_| mldsa::SigningKey::generate(&mut prg)).collect();
    // The session's own id, to which the record commitments are bound: the clear engine that
    // produced `n` has no seats and commits under its fixed one.
    let sid = pqtlsn_mpc::clear::CLEAR_SID;
    // The seats' keys as each signing seat's roster holds them.
    let mut statement = n.statement.clone();
    statement.seat_keys = pqtlsn_mpc::quorum::seat_keys_digest(&keys.iter().map(mldsa::SigningKey::public_key).collect::<Vec<_>>());
    let msg = signed_message(
        &sid,
        3,
        2,
        engine,
        kx,
        pqtlsn_mpc::relay::RequestBinding::Prover,
        pqtlsn_mpc::keyupdate::RequestSplit::Joint,
        &[[1; 32], [2; 32], [3; 32]],
        &statement,
    );
    let mut n = n.clone();
    n.release.signed_message = msg.clone();
    let signed = pqtlsn_mpc::quorum::signed_part(&msg).unwrap();
    n.release.signatures = [0, 2]
        .iter()
        .map(|&seat| SeatSignature { seat, signature: keys[seat].sign(signed, STATEMENT_CONTEXT, &mut prg), jorts: Vec::new() })
        .collect();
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

#[test]
fn a_receipt_round_trips_and_verifies() {
    let n = session(ServerFault::None);
    let (r, _) = receipt(&n, Engine::Authenticated, true);
    let bytes = r.to_bytes();
    assert_eq!(&bytes[..16], b"pqtlsn-receipt/2");
    assert_eq!(Receipt::from_bytes(&bytes).unwrap(), r);
    assert!(Receipt::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert!(Receipt::from_bytes(&[bytes.clone(), vec![0]].concat()).is_err());
    let v = r.verify().unwrap();
    assert_eq!((v.seats, v.threshold, v.signers.clone()), (3, 2, vec![0, 2]));
    assert!(v.peek_resistant);
    // The session's statement, with the seats' keys as the signing seats held them.
    let keys_digest = pqtlsn_mpc::quorum::seat_keys_digest(&r.seat_keys);
    assert_eq!(v.statement, pqtlsn_mpc::quorum::Statement { seat_keys: keys_digest, ..n.statement.clone() });
    assert_eq!(v.response_plaintext.as_deref(), Some(RESPONSE));
    assert_eq!(v.close_notify, Some(true));
    assert_eq!(v.http, Some(Completeness::Complete));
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
    assert!(!v.peek_resistant && v.response_plaintext.is_none() && v.close_notify.is_none() && v.http.is_none());
    assert_eq!(v.key_exchange, KeyExchange::Shared);
    // The split-hybrid key exchange is named in the signed bytes and reported, under either core.
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let (s, _) = receipt_kx(&n, engine, KeyExchange::SplitHybrid, true);
        let v = s.verify().unwrap();
        assert_eq!((v.engine, v.key_exchange, v.peek_resistant), (engine, KeyExchange::SplitHybrid, engine == Engine::Authenticated));
    }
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
    assert!(refused(&mutate(&|r| r.signed_message[36] = Engine::Asymmetric.id())));
    // Relabelled to the split-hybrid key exchange (or from it): the signatures no longer verify.
    assert!(refused(&mutate(&|r| r.signed_message[36] = KeyExchange::SplitHybrid.engine_byte(Engine::Authenticated))));
    assert!(refused(&mutate(&|r| {
        let l = r.signed_message.len();
        r.signed_message[l - 140] ^= 1;
    })));
    // Public material that must hash to the statement.
    assert!(refused(&mutate(&|r| r.certificate_chain[0][10] ^= 1)));
    assert!(refused(&mutate(&|r| {
        r.certificate_chain.pop();
    })));
    assert!(refused(&mutate(&|r| r.client_hello[40] ^= 1)));
    assert!(refused(&mutate(&|r| r.server_hello[40] ^= 1)));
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

/// The request account a chain-ordered receipt names, as the program leaves it: `state`, the
/// statement digest it committed and the sealed buffer's `RESP_COMMIT`, in the cluster `cluster`.
struct OneRequest {
    cluster: pqtlsn_mpc::chain::Cluster,
    address: [u8; 32],
    data: Vec<u8>,
}

impl OneRequest {
    fn new(cluster: pqtlsn_mpc::chain::Cluster, address: [u8; 32], state: u8, digest: [u8; 32], resp: [u8; 32]) -> Self {
        use pqtlsn_sol_wire::account::request as rq;
        let mut data = vec![0u8; rq::HEAD_LEN];
        data[..8].copy_from_slice(&rq::MAGIC);
        data[rq::STATE] = state;
        data[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32].copy_from_slice(&digest);
        data[rq::RESP_COMMIT..rq::RESP_COMMIT + 32].copy_from_slice(&resp);
        Self { cluster, address, data }
    }
}

impl pqtlsn_mpc::chain::ChainView for OneRequest {
    fn cluster(&self) -> pqtlsn_mpc::chain::Cluster {
        self.cluster
    }
    fn account(&self, address: &[u8; 32]) -> pqtlsn_mpc::error::Result<Option<Vec<u8>>> {
        Ok((*address == self.address).then(|| self.data.clone()))
    }
    fn slot(&self) -> pqtlsn_mpc::error::Result<u64> {
        Ok(0)
    }
}

/// review-2 G1, system read F6: a chain-ordered statement names no response, so the carried
/// records are bound only by the request account the statement names. Without reading it the
/// receipt verifies but opens nothing; read, the honest records open against `RESP_COMMIT` as
/// `Seal` computes it (the buffer's Keccak-256, not the record tree), and records sealed under
/// the disclosed secret by anyone else are refused. So is an account that committed another
/// statement, one the seat has not released, and a view of another program.
#[test]
fn a_chain_ordered_receipt_opens_only_records_bound_by_the_chains_commitment() {
    use pqtlsn_mpc::quorum::{chain_response_commitment, response_commitment, statement_digest, ReleaseOrder};
    use pqtlsn_sol_wire::account::request as rq;
    let mut n = session(ServerFault::None);
    n.statement.release = ReleaseOrder::ChainOrdered;
    n.statement.resp_ciphertext_commit = [0; 32];
    n.statement.context = [7; 32];
    n.statement.chain.program_id = [8; 32];
    n.statement.chain.genesis = [9; 32];
    let (r, _) = receipt(&n, Engine::Authenticated, true);
    let cluster = pqtlsn_mpc::chain::Cluster { program_id: [8; 32], genesis: [9; 32] };
    let digest = statement_digest(&r.signed_message).unwrap();
    let sealed = chain_response_commitment(&r.response_records).unwrap();
    let chain = |state, digest, resp| OneRequest::new(cluster, [7; 32], state, digest, resp);
    let v = r.verify().unwrap();
    assert!(!v.response_bound && v.response_plaintext.is_none(), "unbound: nothing opened");
    for state in [rq::RELEASED, rq::FULFILLED, rq::UNANSWERED, rq::NO_ANSWER, rq::FAULTED] {
        let v = r.verify_on_chain(&chain(state, digest, sealed)).unwrap();
        assert!(v.response_bound);
        assert!(v.response_plaintext.unwrap().ends_with(RESPONSE.split(|b| *b == b'\n').next_back().unwrap()));
    }
    // The record tree's root is not what the chain holds.
    let tree = response_commitment(&pqtlsn_mpc::clear::CLEAR_SID, &r.response_records).unwrap();
    assert!(r.verify_on_chain(&chain(rq::RELEASED, digest, tree)).is_err(), "the record tree is not RESP_COMMIT");
    assert!(r.verify_on_chain(&chain(rq::COMMITTED, digest, sealed)).is_err(), "not released");
    assert!(r.verify_on_chain(&chain(rq::EXPIRED, digest, sealed)).is_err(), "expired unreleased");
    assert!(r.verify_on_chain(&chain(rq::RELEASED, [1; 32], sealed)).is_err(), "another statement");
    let elsewhere = OneRequest::new(pqtlsn_mpc::chain::Cluster { program_id: [1; 32], genesis: [9; 32] }, [7; 32], rq::RELEASED, digest, sealed);
    assert!(r.verify_on_chain(&elsewhere).is_err(), "another program");
    let other_account = OneRequest::new(cluster, [6; 32], rq::RELEASED, digest, sealed);
    assert!(r.verify_on_chain(&other_account).is_err(), "not the statement's request account");
    // Records anyone holding the secret seals: refused against the chain's commitment, opened by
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
    assert!(forged.verify_on_chain(&chain(rq::RELEASED, digest, sealed)).is_err(), "not the sealed records");
    let v = forged.verify().unwrap();
    assert!(!v.response_bound && v.response_plaintext.is_none(), "the forged plaintext is never returned");
}
