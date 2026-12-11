//! Chain-ordered release under the asymmetric engine (garble-then-prove), with the chain the
//! seat watches (`pqtlsn_sol_seat::chain`): the order is commitment finalized on-chain -> the
//! notary opens its inputs -> the proof verifies -> it signs, and what the chain adds (finality,
//! the seat account, the seat fee, the release key and its journal, a lying view) holds.
//! (The notary's side of deferred release, without a chain, is `pqtlsn-mpc`'s `tests/asymmetric.rs`.)

use pqtlsn_test_support as common;

use common::server::{ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_crypto::tls13::{self, NamedGroup};
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::gtp::{GtpFault, NOTARY, PROVER};
use pqtlsn_mpc::session::{Config, Engine as SessionEngine, Session};

const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn asymmetric(group: NamedGroup) -> Config {
    let mut c = Config::new(group, pqtlsn_crypto::tls13::CipherSuite::ChaCha20Poly1305Sha256, pqtlsn_mpc::session::Mode::TwoParty);
    c.engine = pqtlsn_mpc::session::Engine::Asymmetric;
    c
}

/// The request stage's index among the garbled stages.
const REQUEST_STAGE: usize = 3;

// ---------------------------------------------------------------------------------------------
// Chain-ordered release (`pqtlsn_sol_seat::chain`) under the asymmetric engine: the order is
// commitment finalized on-chain -> the notary opens its inputs -> the proof verifies -> it signs.
// ---------------------------------------------------------------------------------------------

use pqtlsn_sol_seat::chain::{session_context, solana_address, ChainProver, ChainSeat, ChainView, Committer, FakeChain, Releaser};
use pqtlsn_sol_seat::release_key::JortsSeat;
use pqtlsn_sol_wire::policy::SeatKind;
use std::sync::{Arc, Mutex};

const ACCT: [u8; 32] = [0xac; 32];
/// The secret seed of the Solana key that claimed [`ACCT`]: the prover signs the chain-ordered
/// hello with it (`connect_prover_with`).
const SUBMITTER_SEED: [u8; 32] = [0x5b; 32];
/// Its public key, the request's submitter.
fn submitter() -> [u8; 32] {
    solana_address(&SUBMITTER_SEED)
}
/// The context of a session for [`ACCT`] on the default chain: what `Config::context` is.
fn context() -> [u8; 32] {
    session_context(&FakeChain::default().cluster, &ACCT, &submitter())
}
/// The notary's seat, and the Solana key that owns it.
const SEAT: [u8; 32] = [0x5e; 32];
const OWNER: [u8; 32] = [0x0e; 32];
/// The seat's ML-DSA-87 link key, which its seat account names: the notary of every chain-ordered
/// session here holds it, and a prover in another process accepts no other.
fn seat_link() -> pqtlsn_crypto::mldsa::SigningKey {
    pqtlsn_crypto::mldsa::SigningKey::from_seed(&[7; 32])
}

/// Request account [`ACCT`] for [`REQUEST`], claimed by [`submitter`], naming a seat that holds
/// the notary's Jorts key `pk` with [`OWNER`] and names its link key ([`seat_link`]).
fn register(chain: &FakeChain, pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN]) {
    register_for(chain, pk, REQUEST);
}

/// [`register`], the account naming the template of `request` (its bearer token private).
fn register_for(chain: &FakeChain, pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN], request: &[u8]) {
    use pqtlsn_tls::request::{encode_template, redact, template_digest};
    let private = [bearer_range()];
    chain.add_seat(SEAT, OWNER, pk, &seat_link().public_key());
    chain.register(ACCT, submitter(), 1_000, template_digest(&encode_template(&redact(request, &private), &private)));
}

/// The prover's committer: posts to the chain the records it is given, or, forging, those
/// records with the last byte of the last one's ciphertext flipped (a record it would make up
/// after reading the response under keys it peeked). Keeps what it posted.
struct Posting {
    chain: Arc<FakeChain>,
    forge: bool,
    posted: Mutex<Option<Vec<Vec<u8>>>>,
}

impl Committer for Posting {
    fn commit(
        &self,
        request: &[u8; 32],
        statement: &[u8; pqtlsn_wire::statement::SHARED_LEN],
        resp: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> pqtlsn_mpc::error::Result<()> {
        let mut records = records.to_vec();
        let mut resp = *resp;
        if self.forge {
            let last = records.last_mut().unwrap();
            let at = last.len() - 17;
            last[at] ^= 1;
            resp = pqtlsn_mpc::quorum::deferred_response_commitment(&records).unwrap();
        }
        let r = self.chain.commit(request, statement, &resp, &records, pad, salt);
        *self.posted.lock().unwrap() = Some(records);
        r
    }
}

/// An asymmetric two-party session under chain-ordered release for request account [`ACCT`] on
/// `chain`; the notary holds a Jorts key journaled at `journal`.
fn chain_ordered_asymmetric(chain: &Arc<FakeChain>, posting: Arc<Posting>, journal: &std::path::Path) -> (Session, common::server::TestPki) {
    chain_ordered_asymmetric_within(chain, posting, journal, std::time::Duration::from_secs(20))
}

/// [`chain_ordered_asymmetric`], the seat waiting at most `wait` for the commitment.
fn chain_ordered_asymmetric_within(
    chain: &Arc<FakeChain>,
    posting: Arc<Posting>,
    journal: &std::path::Path,
    wait: std::time::Duration,
) -> (Session, common::server::TestPki) {
    let (mut s, pki) = chain_ordered_unprepared_within(chain, posting, journal, 0, wait);
    s.prepare().unwrap();
    (s, pki)
}

/// The two sides of chain-ordered release on session `s`: the prover reads `prover_view` and
/// commits through `committer` as the submitter [`SUBMITTER_SEED`]; the notary, whose release key
/// is `release_key`, reads `seat_view` and posts through `releaser`.
#[allow(clippy::too_many_arguments)]
fn defer(
    s: &mut Session,
    prover_view: Arc<dyn ChainView>,
    committer: Arc<dyn Committer>,
    seat_view: Arc<dyn ChainView>,
    releaser: Arc<dyn Releaser>,
    release_key: Arc<JortsSeat>,
    min_seat_fee: u64,
    wait: std::time::Duration,
) {
    s.parties[PROVER].set_deferred_prover(Arc::new(ChainProver { view: prover_view, committer, submitter: SUBMITTER_SEED, request: ACCT }));
    s.parties[NOTARY].set_deferred_seat(Arc::new(ChainSeat {
        kind: SeatKind::Daemon,
        view: seat_view,
        poll: std::time::Duration::from_millis(5),
        timeout: wait,
        releaser,
        owner: OWNER,
        min_seat_fee,
        release_key,
        prover_accounts: None,
    }));
}

/// [`chain_ordered_asymmetric`] before [`Session::prepare`], the notary working for a seat fee of
/// at least `min_seat_fee`.
fn chain_ordered_unprepared(
    chain: &Arc<FakeChain>,
    posting: Arc<Posting>,
    journal: &std::path::Path,
    min_seat_fee: u64,
) -> (Session, common::server::TestPki) {
    chain_ordered_unprepared_within(chain, posting, journal, min_seat_fee, std::time::Duration::from_secs(20))
}

fn chain_ordered_unprepared_within(
    chain: &Arc<FakeChain>,
    posting: Arc<Posting>,
    journal: &std::path::Path,
    min_seat_fee: u64,
    wait: std::time::Duration,
) -> (Session, common::server::TestPki) {
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    cfg.context = context();
    let (pki, policy) = test_pki();
    let mut s = Session::unprepared(cfg, policy).unwrap();
    let jorts = JortsSeat::new(pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]), Some(journal)).unwrap();
    s.set_identity(NOTARY, Arc::new(seat_link()));
    let id = Arc::new(jorts);
    defer(&mut s, chain.clone(), posting, chain.clone(), chain.clone(), id, min_seat_fee, wait);
    (s, pki)
}

/// Design ruling R6 and sol-review F7, for a notary in the prover's process (the remote hello is
/// [`remote_notary_serves_chain_order_only_for_an_open_request_it_can_watch`]): the notary admits
/// a request before any work only if it pays at least the notary's minimum seat fee and its seat
/// holds the notary's Jorts key with the notary's owner. A refused session stops at the links,
/// with the notary's reason: no base OT, nothing committed, no Jorts leaf spent. The control: the
/// same notary, the request paying exactly its minimum, runs the session and releases.
#[test]
fn a_seat_refuses_a_request_below_its_minimum_seat_fee_or_naming_another_owners_seat() {
    const MIN: u64 = 1_000_000;
    let _g = serial();
    let pk = pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]).public_key();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pk);
    let posting = Arc::new(Posting { chain: chain.clone(), forge: false, posted: Mutex::new(None) });
    let journal = fresh_journal("seat-fee");
    let refused = |why: &str| {
        let (mut session, _) = chain_ordered_unprepared(&chain, posting.clone(), &journal, MIN);
        match session.prepare() {
            Err(MpcError::Refused(r)) => assert_eq!(r, why),
            r => panic!("{r:?}"),
        }
        assert_eq!(session.phases.iter().map(|p| p.name).collect::<Vec<_>>(), ["links"], "refused before any OT");
        assert!(chain.pending.lock().unwrap().is_empty(), "nothing committed");
        assert_eq!(leaves_spent(&journal), 0, "nothing signed");
    };
    chain.set_seat_fee(ACCT, MIN);
    // A request whose seat holds this notary's key but is owned by another key.
    chain.add_seat(SEAT, [0xee; 32], pk, &seat_link().public_key());
    // The seat's one admission, in process as at a remote hello: the verdict's reason.
    let why = |name: &str| pqtlsn_sol_seat::chain::VERDICTS.iter().find(|v| v.name == name).expect("a chain verdict").why;
    refused(why("not the request's seat"));
    chain.add_seat(SEAT, OWNER, pk, &seat_link().public_key());
    // One base unit below the minimum.
    chain.set_seat_fee(ACCT, MIN - 1);
    refused(why("seat fee too low"));
    // Exactly the minimum: served, and released.
    chain.set_seat_fee(ACCT, MIN);
    let (mut session, pki) = chain_ordered_unprepared(&chain, posting.clone(), &journal, MIN);
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    let digest = pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).unwrap();
    let resp = pqtlsn_mpc::quorum::deferred_response_commitment(&n.response_records).unwrap();
    check_release(&chain, &pk, &digest, &resp, n.response_records.len() as u32, &seen.sats);
    let _ = std::fs::remove_file(&journal);
}

/// Design row 6: a seat refuses a session whose request differs by one byte from the template the
/// request account names, before any request record is made, and nothing is committed. The
/// control is [`asymmetric_chain_ordered_session_signs_after_the_finalized_commitment`].
#[test]
fn a_seat_refuses_a_request_one_byte_off_the_request_accounts_template() {
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    let mut other = REQUEST.to_vec();
    other[1] ^= 0x20; // "GET" -> "GeT"
    register_for(&chain, pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]).public_key(), &other);
    let posting = Arc::new(Posting { chain: chain.clone(), forge: false, posted: Mutex::new(None) });
    let journal = fresh_journal("template");
    let (mut session, pki) = chain_ordered_asymmetric(&chain, posting.clone(), &journal);
    let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let Err(e) = r else { panic!("a request off the account's template ran") };
    assert!(format!("{e:?}").contains("template the request account names"), "{e:?}");
    assert!(chain.pending.lock().unwrap().is_empty(), "nothing committed");
    assert_eq!(leaves_spent(&journal), 0, "nothing signed");
}

/// The notary's one release on `chain`: signed with `pk` over the commitment the prover posted
/// (`digest`, `resp`, `n_records`), and its masked secret xor the posted pad is the secret.
fn check_release(chain: &FakeChain, pk: &[u8; 40], digest: &[u8; 32], resp: &[u8; 32], n_records: u32, sats: &[u8]) {
    use pqtlsn_sol_wire::release::SeatRelease;
    let posted = chain.releases.lock().unwrap().clone();
    assert_eq!(posted.len(), 1, "one release, posted by the notary itself");
    let (req, masked, sig) = &posted[0];
    let rel = SeatRelease { program_id: [0; 32], request: *req, statement_digest: *digest, resp_commit: *resp, n_records, masked: *masked };
    let h = pqtlsn_crypto::keccak::Keccak256;
    assert_eq!(pqtlsn_sol_wire::jorts::verify(&h, pk, &rel.digest(&h), sig.as_slice().try_into().unwrap()), Some(0));
    // The seat's release is SATS_0 xor the prover's pad, which went on-chain with the commitment.
    assert_ne!(&masked[..], sats, "the seat never held SATS_0");
    let pad = chain.pad(req).expect("the commitment carried the pad");
    assert_eq!(masked.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), sats, "masked xor pad is SATS_0");
}

/// Leaves the seat's Jorts journal at `journal` records as spent; the journal must be the one the
/// seat opened (its first line names the key).
fn leaves_spent(journal: &std::path::Path) -> usize {
    let text = std::fs::read_to_string(journal).expect("the seat's journal");
    assert!(text.starts_with("key "), "a journal the seat opened");
    text.lines().filter(|l| l.starts_with("release ") || l.starts_with("release-d ") || l.starts_with("leaf ")).count()
}

fn fresh_journal(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("pqtlsn-asym-chain-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// The honest control: the commitment lands finalized before anything is opened, the proof
/// verifies, the notary signs (ML-DSA over the statement) and posts its own release (its share,
/// Jorts-signed over the commitment it read); the records the prover posted are the server's, and
/// the response opens.
#[test]
fn asymmetric_chain_ordered_session_signs_after_the_finalized_commitment() {
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]).public_key());
    let posting = Arc::new(Posting { chain: chain.clone(), forge: false, posted: Mutex::new(None) });
    let journal = fresh_journal("honest");
    let (mut session, pki) = chain_ordered_asymmetric(&chain, posting.clone(), &journal);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    let digest = pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).unwrap();
    assert_eq!(*chain.pending.lock().unwrap(), vec![(ACCT, digest, true)], "one finalized commitment, of the signed statement");
    assert_eq!(posting.posted.lock().unwrap().as_deref(), Some(&n.response_records[..]));
    let pk = pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]).public_key();
    let resp = pqtlsn_mpc::quorum::deferred_response_commitment(&n.response_records).unwrap();
    check_release(&chain, &pk, &digest, &resp, n.response_records.len() as u32, &seen.sats);
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().proven(), "the notary signed after the proof");
    // sol-review-3 H1: nothing the seat holds in the clear opens a request record (the client
    // traffic secret is never the seat's) or a response record: its share is of SATS_0 xor the
    // prover's pad, so it cannot seal records an on-path party could inject in the server's place.
    // The control: its share xor the pad the prover posted at commit opens the response.
    let held = session.parties[NOTARY].clear_secrets();
    assert!(!held.is_empty());
    let opens = |secret: &[u8], record: &[u8], seq: u64| {
        secret.len() == 32 && {
            let (key, iv) = pqtlsn_crypto::tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, secret, 32);
            pqtlsn_crypto::aead::chacha20_poly1305_open(
                &key.try_into().unwrap(),
                &pqtlsn_crypto::tls13::record_nonce(&iv, seq),
                &record[..5],
                &record[5..],
            )
            .is_some()
        }
    };
    for (seq, rec) in n.request_records.iter().enumerate() {
        assert!(held.iter().all(|s| !opens(s, rec, seq as u64)), "a seat's secret opens request record {seq}");
    }
    for (seq, rec) in n.response_records.iter().enumerate() {
        assert!(held.iter().all(|s| !opens(s, rec, seq as u64)), "a seat's secret opens response record {seq}");
    }
    let pad = chain.pad(&ACCT).unwrap();
    let unpad = |h: &Vec<u8>| -> Vec<u8> { h.iter().zip(&pad).map(|(a, b)| a ^ b).collect() };
    assert!(held.iter().any(|h| opens(&unpad(h), &n.response_records[0], 0)), "the control: share xor the posted pad opens the response");
    let _ = std::fs::remove_file(&journal);
}

/// The coordinator's test: a prover that used the asymmetric engine's peek channel (a wrong pad
/// on its private output, the way a cheating garbler reads a secret) and commits fabricated
/// records gets the commitment on-chain, finalized, and nothing else: the notary opens its inputs
/// only after it, the proof fails, and it neither signs (ML-DSA or Jorts: no leaf is spent) nor
/// releases. The program opens nothing without the seat's signature.
#[test]
fn asymmetric_prover_fabricating_records_gets_no_signature_under_chain_ordering() {
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]).public_key());
    let posting = Arc::new(Posting { chain: chain.clone(), forge: true, posted: Mutex::new(None) });
    let journal = fresh_journal("forge");
    let (mut session, pki) = chain_ordered_asymmetric(&chain, posting.clone(), &journal);
    session.parties[PROVER].gtp.as_mut().unwrap().inject_fault(GtpFault::WrongPad, REQUEST_STAGE);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    assert!(r.is_err(), "no receipt");
    // The fabricated records were committed, finalized, before the notary opened anything.
    assert!(posting.posted.lock().unwrap().is_some());
    assert_eq!(chain.pending.lock().unwrap().len(), 1);
    assert!(chain.pending.lock().unwrap()[0].2, "finalized");
    let reg = pqtlsn_sol_seat::chain::Registration::read(&chain.account(&ACCT).unwrap().unwrap()).unwrap();
    assert_eq!(reg.state, pqtlsn_sol_wire::account::request::COMMITTED);
    assert_eq!(session.last_errors[NOTARY], Some(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) }));
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().revealed(), "the notary opened its inputs, after the finalization");
    assert!(session.parties[NOTARY].signed_statement().is_none(), "nothing signed");
    assert!(chain.releases.lock().unwrap().is_empty(), "nothing released on-chain");
    assert_eq!(leaves_spent(&journal), 0, "no Jorts leaf spent");
    let _ = std::fs::remove_file(&journal);
}

/// One TLS 1.3 application-data record, sequence 0, sealed under `secret` (SHA-256,
/// ChaCha20-Poly1305), and the same opened: how anyone holding the secret seals and the program
/// opens.
fn seal_record(secret: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let (key, iv) = tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, secret, 32);
    let mut inner = plaintext.to_vec();
    inner.push(0x17);
    let header = [0x17, 0x03, 0x03, ((inner.len() + 16) >> 8) as u8, (inner.len() + 16) as u8];
    let mut rec = header.to_vec();
    rec.extend(pqtlsn_crypto::aead::chacha20_poly1305_seal(&key.try_into().unwrap(), &tls13::record_nonce(&iv, 0), &header, &inner));
    rec
}

/// Design row 7 and D7, two parties: the notary's view of the chain lies (one endpoint at
/// confirmed commitment is its operator's choice to make): before anything is committed it
/// shows the request committed with the session's statement digest `D` and a response commitment
/// `R*` the prover chose. The notary opens its inputs, the proof verifies, and it releases over
/// `R*`; the prover learns `SATS_0`, seals records of its choosing under it and commits their
/// `R'` on the real chain. No release under `R'` exists or can be had: the notary's journal holds
/// one release for `(request account, D)`, over `R*`, and refuses any other, so the request is
/// never released, and never fulfilled. Asked again over `R*`, the journal gives the very
/// signature, spending no leaf.
#[test]
fn a_lying_view_makes_the_two_party_notary_release_early_and_nothing_releases_the_landed_commitment() {
    use pqtlsn_sol_seat::chain::Registration;
    use pqtlsn_sol_wire::release::SeatRelease;
    use pqtlsn_wire::Keccak;
    let _g = serial();
    let key = || pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]);
    let (real, lying) = (Arc::new(FakeChain::default()), Arc::new(FakeChain::default()));
    register(&real, key().public_key());
    register(&lying, key().public_key());
    /// The prover's side: shows the lying view a commitment of the session's statement over `R*`
    /// and commits nothing on the real chain.
    struct Lie {
        lying: Arc<FakeChain>,
        posted: Mutex<Option<([u8; 32], [u8; 32])>>,
    }
    impl Committer for Lie {
        fn commit(
            &self,
            _request: &[u8; 32],
            statement: &[u8; pqtlsn_wire::statement::SHARED_LEN],
            _resp: &[u8; 32],
            records: &[Vec<u8>],
            pad: &[u8; 32],
            _salt: &[u8; 32],
        ) -> pqtlsn_mpc::error::Result<()> {
            let d = pqtlsn_crypto::keccak::Keccak256.hash(statement);
            assert!(self.lying.post_commitment(&ACCT, &submitter(), &d, &[0xbb; 32], records.len() as u32, pad));
            *self.posted.lock().unwrap() = Some((d, *pad));
            Ok(())
        }
    }
    let lie = Arc::new(Lie { lying: lying.clone(), posted: Mutex::new(None) });
    let journal = fresh_journal("lying");
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    cfg.context = context();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg, policy).unwrap();
    session.set_identity(NOTARY, Arc::new(seat_link()));
    let id = Arc::new(JortsSeat::new(key(), Some(&journal)).unwrap());
    defer(&mut session, real.clone(), lie.clone(), lying.clone(), lying.clone(), id.clone(), 0, std::time::Duration::from_secs(20));
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    // The prover holds SATS_0, from the early release, and nothing is committed on the real chain.
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert!(real.pending.lock().unwrap().is_empty());
    let (d, pad) = lie.posted.lock().unwrap().unwrap();
    let early = lying.releases.lock().unwrap().clone();
    assert_eq!(early.len(), 1, "the notary released into the lying view");
    let (_, masked, early_sig) = early[0].clone();
    assert_eq!(masked.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), seen.sats, "the early release and the pad give SATS_0");
    // The prover seals a response of its choosing under SATS_0 and commits it on the real chain.
    let forged = seal_record(&seen.sats, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    let resp = pqtlsn_mpc::quorum::deferred_response_commitment(std::slice::from_ref(&forged)).unwrap();
    assert!(real.post_commitment(&ACCT, &submitter(), &d, &resp, 1, &pad));
    // No release under it: the journal holds the one for (ACCT, D), over R*.
    let shown = Registration::read(&lying.account(&ACCT).unwrap().unwrap()).unwrap();
    let rel = |resp_commit, n_records| SeatRelease { program_id: [0; 32], request: ACCT, statement_digest: d, resp_commit, n_records, masked };
    assert!(id.release(&rel(resp, 1)).is_err(), "a release over the landed commitment");
    assert_eq!(id.release(&rel(shown.resp_commit, shown.n_records)).unwrap(), early_sig, "the journaled one");
    assert_eq!(leaves_spent(&journal), 1);
    assert!(real.releases.lock().unwrap().is_empty(), "nothing released on the real chain");
    let reg = Registration::read(&real.account(&ACCT).unwrap().unwrap()).unwrap();
    assert_eq!(reg.state, pqtlsn_sol_wire::account::request::COMMITTED, "committed, never released");
    let _ = std::fs::remove_file(&journal);
}

/// Record 0 of `secret`'s server direction opened, as the program opens it; `None` if its tag
/// fails under `secret`.
fn open_record(secret: &[u8], rec: &[u8]) -> Option<Vec<u8>> {
    let (key, iv) = tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, secret, 32);
    let key: [u8; 32] = key.try_into().ok()?;
    pqtlsn_crypto::aead::chacha20_poly1305_open(&key, &tls13::record_nonce(&iv, 0), rec.get(..5)?, rec.get(5..)?)
}

/// Coordinator #10944, the strong form of the lying-view question for two parties under the
/// asymmetric engine: a prover that deviates in its garbling (the peek channel, `WrongPad`) and
/// is handed `SATS_0` before its commitment (the test server's own secret: the most any deviation
/// could teach it) seals a forged response under that secret, shows the notary's view `R*` =
/// Keccak of those records, and commits exactly them on the real chain too, so the view the notary
/// reads is the chain. The notary reveals its inputs only after it reads the commitment, the
/// proof of the deviating garbling fails, and nothing is signed or released on either chain: the
/// real request stays committed, never released, and no Jorts leaf is spent.
///
/// The control (`deviate` false) hands the same oracle to a prover that garbles honestly, which
/// no real prover could have (the next test shows what an honest one holds at its commitment):
/// then the proof verifies, the release lands over `R*` and the real request is RELEASED, so the
/// proof is what refuses the forgery, and the test would see a release if it did not.
#[test]
fn a_prover_that_learned_the_secret_early_commits_its_forgery_and_gets_no_release() {
    for deviate in [true, false] {
        early_secret_forgery(deviate);
    }
}

fn early_secret_forgery(deviate: bool) {
    use pqtlsn_sol_seat::chain::Registration;
    use pqtlsn_wire::Keccak;
    const FORGED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n{\"balance\":1000000}";
    /// The forging prover's committer: what it holds at its commitment is the oracle's `SATS_0`.
    struct Forge {
        real: Arc<FakeChain>,
        view: Arc<FakeChain>,
        held: Mutex<Option<(Vec<u8>, Vec<u8>, [u8; 32])>>,
    }
    impl Committer for Forge {
        fn commit(
            &self,
            _request: &[u8; 32],
            statement: &[u8; pqtlsn_wire::statement::SHARED_LEN],
            _resp: &[u8; 32],
            _records: &[Vec<u8>],
            pad: &[u8; 32],
            _salt: &[u8; 32],
        ) -> pqtlsn_mpc::error::Result<()> {
            let sats = common::server::SATS_ORACLE.lock().unwrap().clone().expect("the server derived SATS_0");
            let forged = seal_record(&sats, FORGED);
            let r = pqtlsn_mpc::quorum::deferred_response_commitment(std::slice::from_ref(&forged)).unwrap();
            let d = pqtlsn_crypto::keccak::Keccak256.hash(statement);
            assert!(self.view.post_commitment(&ACCT, &submitter(), &d, &r, 1, pad));
            assert!(self.real.post_commitment(&ACCT, &submitter(), &d, &r, 1, pad));
            *self.held.lock().unwrap() = Some((sats, forged, r));
            Ok(())
        }
    }
    let _g = serial();
    *common::server::SATS_ORACLE.lock().unwrap() = None;
    let key = || pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]);
    let (real, view) = (Arc::new(FakeChain::default()), Arc::new(FakeChain::default()));
    register(&real, key().public_key());
    register(&view, key().public_key());
    let forge = Arc::new(Forge { real: real.clone(), view: view.clone(), held: Mutex::new(None) });
    let journal = fresh_journal("early-secret");
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    cfg.context = context();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg, policy).unwrap();
    session.set_identity(NOTARY, Arc::new(seat_link()));
    let id = Arc::new(JortsSeat::new(key(), Some(&journal)).unwrap());
    // A release, if one were made, would land: it goes to the real chain.
    defer(&mut session, real.clone(), forge.clone(), view.clone(), real.clone(), id, 0, std::time::Duration::from_secs(20));
    session.prepare().unwrap();
    if deviate {
        session.parties[PROVER].gtp.as_mut().unwrap().inject_fault(GtpFault::WrongPad, REQUEST_STAGE);
    }
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    // The attack's precondition held: at its commitment the prover had SATS_0, and the records it
    // committed open under it to the forged answer.
    let (sats, forged, r_star) = forge.held.lock().unwrap().clone().expect("the prover committed");
    assert_eq!(sats, seen.sats, "the prover held SATS_0 before the notary revealed anything");
    assert_eq!(open_record(&sats, &forged).unwrap(), [FORGED, &[0x17]].concat(), "the forgery opens under the secret");
    // R* is on both chains. The notary releases only to the real chain, and a release moves the
    // request to RELEASED at once: the real one is RELEASED exactly when a release landed.
    use pqtlsn_sol_wire::account::request::{COMMITTED, RELEASED};
    for (chain, state) in [(&real, if deviate { COMMITTED } else { RELEASED }), (&view, COMMITTED)] {
        let reg = Registration::read(&chain.account(&ACCT).unwrap().unwrap()).unwrap();
        assert_eq!((reg.state, reg.resp_commit, reg.n_records), (state, r_star, 1), "R* is on the chain (deviate={deviate})");
    }
    if !deviate {
        // The on-chain release is what a forgery needs. (The notary then waits to see it on its own
        // view, which this test does not feed, so the off-chain receipt does not complete.)
        assert_eq!(real.releases.lock().unwrap().len(), 1, "the control: released over R* ({:?})", r.as_ref().err());
        assert!(view.releases.lock().unwrap().is_empty());
        assert_eq!(
            real.releases.lock().unwrap()[0].1.iter().zip(&real.pad(&ACCT).unwrap()).map(|(a, b)| a ^ b).collect::<Vec<u8>>(),
            seen.sats,
            "masked xor pad is SATS_0"
        );
        assert_eq!(leaves_spent(&journal), 1);
        let _ = std::fs::remove_file(&journal);
        return;
    }
    assert!(r.is_err(), "no receipt");
    // And nothing came of it: the proof failed after the reveal, nothing was signed or released.
    assert_eq!(session.last_errors[NOTARY], Some(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) }));
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().revealed(), "the notary revealed after reading the commitment");
    assert!(session.parties[NOTARY].signed_statement().is_none(), "nothing signed");
    assert!(real.releases.lock().unwrap().is_empty() && view.releases.lock().unwrap().is_empty(), "no release on either chain");
    assert_eq!(leaves_spent(&journal), 0, "no Jorts leaf spent");
    let _ = std::fs::remove_file(&journal);
}

/// The control for the test above: an honestly garbling prover, at its commitment, holds nothing
/// that opens a response record (its pad, and every 32 bytes of the statement it commits, the
/// handshake traffic secret among them), so it could not have fixed records of its own choosing
/// under `SATS_0`; it learns `SATS_0` only from the notary's release, which is over the records it
/// committed, and that release with its pad is the secret.
#[test]
fn an_honest_prover_holds_nothing_that_opens_the_response_before_the_release() {
    /// The honest committer, recording what the prover holds when it commits.
    struct Capture {
        chain: Arc<FakeChain>,
        held: Mutex<Option<(Vec<u8>, [u8; 32], Vec<Vec<u8>>)>>,
    }
    impl Committer for Capture {
        fn commit(
            &self,
            request: &[u8; 32],
            statement: &[u8; pqtlsn_wire::statement::SHARED_LEN],
            resp: &[u8; 32],
            records: &[Vec<u8>],
            pad: &[u8; 32],
            salt: &[u8; 32],
        ) -> pqtlsn_mpc::error::Result<()> {
            // At this moment: nothing the prover holds opens record 0.
            let opens = |c: &[u8]| open_record(c, &records[0]).is_some();
            assert!(!opens(pad), "the pad opens the response");
            assert!(statement.windows(32).all(|w| !opens(w)), "a value in the statement opens the response");
            *self.held.lock().unwrap() = Some((statement.to_vec(), *pad, records.to_vec()));
            self.chain.commit(request, statement, resp, records, pad, salt)
        }
    }
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]).public_key());
    let capture = Arc::new(Capture { chain: chain.clone(), held: Mutex::new(None) });
    let journal = fresh_journal("honest-holds");
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    cfg.context = context();
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg, policy).unwrap();
    let id = Arc::new(JortsSeat::new(pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]), Some(&journal)).unwrap());
    session.set_identity(NOTARY, Arc::new(seat_link()));
    defer(&mut session, chain.clone(), capture.clone(), chain.clone(), chain.clone(), id, 0, std::time::Duration::from_secs(20));
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    let (_, pad, records) = capture.held.lock().unwrap().clone().expect("the prover committed");
    // Only the release gave it SATS_0: the posted masked secret xor its pad.
    let released = chain.releases.lock().unwrap().clone();
    assert_eq!(released.len(), 1);
    let masked = released[0].1;
    assert_eq!(masked.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), seen.sats);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    // Over the records it committed, which are the server's.
    assert!(open_record(&seen.sats, &records[0]).is_some(), "the committed records open under the released secret");
    let _ = std::fs::remove_file(&journal);
}

/// The order behind the test above: the same fabricating prover, with a chain on which the
/// commitment lands but never finalizes. The notary must open nothing (its inputs stay
/// unrevealed, so the prover cannot complete the proof or read anything from the openings), sign
/// nothing and release nothing. A notary that opened its inputs before the finalized commitment
/// fails here.
#[test]
fn asymmetric_notary_opens_nothing_before_the_commitment_is_finalized() {
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pqtlsn_sol_seat::jorts::JortsKey::generate([4; 32], [5; 20]).public_key());
    *chain.never_finalize.lock().unwrap() = true;
    let posting = Arc::new(Posting { chain: chain.clone(), forge: true, posted: Mutex::new(None) });
    let journal = fresh_journal("unfinalized");
    let (mut session, pki) = chain_ordered_asymmetric_within(&chain, posting.clone(), &journal, std::time::Duration::from_secs(1));
    session.parties[PROVER].gtp.as_mut().unwrap().inject_fault(GtpFault::WrongPad, REQUEST_STAGE);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    assert!(r.is_err(), "no receipt");
    assert!(posting.posted.lock().unwrap().is_some(), "the prover posted");
    let pending = chain.pending.lock().unwrap().clone();
    assert!(pending.len() == 1 && pending[0].0 == ACCT && !pending[0].2, "posted, never finalized: {pending:?}");
    assert!(!session.parties[NOTARY].gtp.as_ref().unwrap().revealed(), "the notary opened its inputs before finalization");
    assert!(session.parties[NOTARY].signed_statement().is_none(), "nothing signed");
    assert!(chain.releases.lock().unwrap().is_empty(), "nothing released on-chain");
    assert_eq!(leaves_spent(&journal), 0, "no Jorts leaf spent");
    let _ = std::fs::remove_file(&journal);
}

/// A notary in another process (here a thread behind a TCP socket) serves chain-ordered release
/// only with a chain to watch, and only for a request account that is claimed and open on it,
/// refusing at the hello before anything is allocated; for an open one it waits for the
/// finalized commitment and signs with its Jorts key, which the prover checks.
#[test]
fn remote_notary_serves_chain_order_only_for_an_open_request_it_can_watch() {
    use pqtlsn_mpc::remote::{serve_notary, NotaryConfig, NotaryLimits};
    let chain = Arc::new(FakeChain::default());
    let posting = Arc::new(Posting { chain: chain.clone(), forge: false, posted: Mutex::new(None) });
    let (chain_for_prover, posting_for_prover) = (chain.clone(), posting.clone());
    // Under chain order the prover proves the request's submitter key in the hello, and runs only
    // with the link key the request's seat account names.
    let connect_prover_on = |view: Arc<dyn ChainView>, request: [u8; 32], policy, stream| {
        let prover = ChainProver { view, committer: posting_for_prover.clone(), submitter: SUBMITTER_SEED, request };
        let mut cfg = asymmetric(NamedGroup::MlKem1024);
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        cfg.context = prover.context();
        pqtlsn_mpc::remote::connect_prover_with(
            cfg,
            policy,
            stream,
            pqtlsn_crypto::mldsa::SigningKey::generate(&mut pqtlsn_crypto::rng::Prg::from_os()),
            Some(Arc::new(prover)),
            pqtlsn_mpc::remote::SeatKey::Keccak256(pqtlsn_sol_seat::chain::link_key_hash(&seat_link().public_key())),
        )
    };
    let _g = serial();
    let (pki, policy) = test_pki();
    let key = || pqtlsn_sol_seat::jorts::JortsKey::generate([6; 32], [7; 20]);
    register(&chain, key().public_key());
    chain.set_seat_fee(ACCT, 1_000_000);
    let journal = fresh_journal("remote");
    let serve = |watch: bool, sessions: usize| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let notary_policy = policy.clone();
        let release_key = Arc::new(JortsSeat::new(key(), Some(&journal)).unwrap());
        let identity = Arc::new(seat_link());
        let deferred: Option<Arc<dyn pqtlsn_mpc::release::DeferredSeat>> = watch.then(|| {
            Arc::new(ChainSeat {
                kind: SeatKind::Daemon,
                view: chain.clone(),
                poll: std::time::Duration::from_millis(5),
                timeout: std::time::Duration::from_secs(20),
                releaser: chain.clone(),
                owner: OWNER,
                min_seat_fee: 1_000_000,
                release_key: release_key.clone(),
                prover_accounts: None,
            }) as Arc<dyn pqtlsn_mpc::release::DeferredSeat>
        });
        let notary = NotaryConfig {
            policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
            engines: vec![SessionEngine::Asymmetric],
            identity,
            limits: NotaryLimits { deferred, ..NotaryLimits::default() },
        };
        let t = std::thread::spawn(move || (0..sessions).map(|_| serve_notary(listener.accept().unwrap().0, &notary, |_| {})).collect::<Vec<_>>());
        (addr, t)
    };
    let connect_prover = |request: [u8; 32], policy, stream| connect_prover_on(chain_for_prover.clone(), request, policy, stream);
    let refused = |r: pqtlsn_mpc::error::Result<Session>| match r {
        Err(MpcError::Refused(why)) => why,
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("served"),
    };

    // No chain to watch: refused.
    let (addr, t) = serve(false, 1);
    let why = refused(connect_prover(ACCT, policy.clone(), std::net::TcpStream::connect(addr).unwrap()));
    assert_eq!(why, pqtlsn_mpc::release::NOT_SERVED.why);
    assert!(t.join().unwrap()[0].is_err());
    // A request account the chain does not hold: refused.
    let (addr, t) = serve(true, 1);
    let why = refused(connect_prover([0x01; 32], policy.clone(), std::net::TcpStream::connect(addr).unwrap()));
    assert!(why.starts_with("the request account is not claimed"), "{why}");
    assert!(t.join().unwrap()[0].is_err());
    // Spec stage 3: a prover reading another cluster (its context hashes another genesis) is
    // refused at the hello, the seat recomputing the context from its own program and genesis.
    let elsewhere = Arc::new(FakeChain { cluster: pqtlsn_sol_seat::chain::Cluster { genesis: [0x47; 32], ..chain.cluster }, ..FakeChain::default() });
    let (addr, t) = serve(true, 1);
    let why = refused(connect_prover_on(elsewhere, ACCT, policy.clone(), std::net::TcpStream::connect(addr).unwrap()));
    assert!(why.starts_with("the session's context is not the hash of the notary's program and cluster"), "{why}");
    assert!(t.join().unwrap()[0].is_err());
    // sol-review-3 L7: a request whose seat has another owner is refused at the hello, before any
    // work.
    chain.add_seat(SEAT, [0xee; 32], key().public_key(), &seat_link().public_key());
    let (addr, t) = serve(true, 1);
    let why = refused(connect_prover(ACCT, policy.clone(), std::net::TcpStream::connect(addr).unwrap()));
    assert!(why.starts_with("the request's seat does not hold"), "{why}");
    assert!(t.join().unwrap()[0].is_err());
    chain.add_seat(SEAT, OWNER, key().public_key(), &seat_link().public_key());
    // R6: a request paying one base unit less than the notary's minimum seat fee is refused at
    // the hello, with the reason sent to the prover.
    chain.set_seat_fee(ACCT, 1_000_000 - 1);
    let (addr, t) = serve(true, 1);
    let why = refused(connect_prover(ACCT, policy.clone(), std::net::TcpStream::connect(addr).unwrap()));
    assert_eq!(why, "the request's seat fee is below the least this notary works for");
    assert!(t.join().unwrap()[0].is_err());
    assert!(chain.pending.lock().unwrap().is_empty(), "nothing committed");
    chain.set_seat_fee(ACCT, 1_000_000);

    // Open, paying exactly the minimum: served, signed after the finalized commitment, Jorts signature checked by the prover.
    let (addr, t) = serve(true, 1);
    let mut session = connect_prover(ACCT, policy.clone(), std::net::TcpStream::connect(addr).unwrap()).unwrap();
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    let digest = pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).unwrap();
    assert_eq!(*chain.pending.lock().unwrap(), vec![(ACCT, digest, true)]);
    let resp = pqtlsn_mpc::quorum::deferred_response_commitment(&n.response_records).unwrap();
    check_release(&chain, &key().public_key(), &digest, &resp, n.response_records.len() as u32, &seen.sats);
    drop(session);
    let report = t.join().unwrap().remove(0).unwrap();
    assert_eq!(report.signed.as_deref(), Some(&n.release.signed_message[..]));
    let _ = std::fs::remove_file(&journal);
}
