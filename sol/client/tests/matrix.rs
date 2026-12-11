//! The matrix: every combination the one table has (`pqtlsn_sol_wire::combos`), run or refused.
//!
//! For each SUPPORTED combination this binary has a fixture for, one real request end to end: the
//! program built for SBF in LiteSVM, the real session code (`pqtlsn_mpc::session::Session`, both
//! parties in this process) against the stand-in TLS 1.3 server of `pqtlsn-mpc`'s tests, the
//! prover committing and the seat releasing through the chain traits onto the SVM; then `Open`,
//! the receipt verified off-chain against the account, the answer read as a consumer reads it,
//! `Settle` with the books checked, and the closes. A session bound by a message is prepared for
//! no request (links, base OTs, preprocessing, the key share, the stages garbled ahead), prepares
//! the request's first record and is bound to the request account before its handshake, where
//! its seat admits the request. For each REFUSED neighbour of those
//! combinations (one axis changed), the refusal where the table says, with the table's message,
//! before anything is funded, signed or sent; and, for a session refused at the hello, the
//! program's refusal of its statement at `Commit` (the backstop behind a seat that did not ask).
//!
//! ```text
//! # every push (the core subset: every policy the table takes, each engine once):
//! (cd sol/program && cargo-build-sbf --arch v3 -- --ignore-rust-version)
//! (cd sol && cargo test -p pqtlsn-sol-client --test matrix -- --test-threads=1)
//! # one combination by itself (any part of the name the run prints):
//! (cd sol && PQTLSN_MATRIX_ONLY='self/full/joint/tags+close/on-answer | authenticated' cargo test -p pqtlsn-sol-client --test matrix)
//! # the slow lane (every supported combination with a fixture, and what has none, by name):
//! (cd sol && cargo test -p pqtlsn-sol-client --test matrix -- --ignored --test-threads=1 --nocapture)
//! # the slow lane in n processes side by side (a session takes one core): process i of n runs
//! # every n-th combination and the refusals around those, i = 0..n-1; together they are the lane:
//! (cd sol && PQTLSN_MATRIX_SHARD=0/8 cargo test -p pqtlsn-sol-client --test matrix -- --ignored --test-threads=1 --nocapture)
//! ```
//!
//! What this binary does not carry is said, not skipped: [`carried`] names the harness that runs a
//! combination this one cannot (a browser seat, a link over a socket), and the slow lane fails on
//! a supported combination that nothing carries.

#[path = "../../../crates/pqtlsn-mpc/tests/common/mod.rs"]
mod common;

use common::server::{ServerFault, Shape as ServerShape};
use litesvm::LiteSVM;
use pqtlsn_crypto::jorts::JortsKey;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::chain::{ChainView, Cluster, Committer, Releaser};
use pqtlsn_mpc::error::{MpcError, Result as MpcResult};
use pqtlsn_mpc::gtp::{NOTARY, PROVER};
use pqtlsn_mpc::identity::{JortsSeat, SeatIdentity};
use pqtlsn_mpc::session::{Config, Mode as SessionMode, Session};
use pqtlsn_sol_client::{dregg_mint, token, token_2022, writes, Ix, WRITE_BYTES, WRITE_BYTES_V1};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_wire::account::{self, request as rq};
use pqtlsn_sol_wire::combos::{self, Combination, Deployment, Request, Rule};
use pqtlsn_sol_wire::fact::{FactBody, FactPolicy, FactSubject, AT_LEAST, KIND_FACT};
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const GENESIS: [u8; 32] = [7; 32];
const PROVER_FEE: u64 = 1_000_000;
const SEAT_FEE: u64 = 100_000;
/// What the requester and the pool prover hold: enough for every request the refusals create in
/// one world.
const FUNDED: u64 = 1_000_000_000_000;
const DEADLINE_IN: u64 = 2_000;

/// What the stand-in server answers: a JSON number at `/data/price` and, in the same object, whose
/// it is at `/data/owner` (a fact's subject), in one record, then `close_notify`.
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"data\":{\"price\":12345,\"owner\":\"alice\"}}";
const DATE: &[u8] = b"Wed, 09 Dec 2026 07:00:00 GMT";
const PRICE: &[u8] = b"12345";
const OWNER: &[u8] = b"alice";
/// The fact a fact request asks: the price is at least this.
const AT_LEAST_PRICE: &[u8] = b"1000";
/// The body of a request with a tail, in bytes: one tail record.
const TAIL_BODY: usize = 600;

/// A self-proving requester's request: its bearer token is private.
const REQUEST: &[u8] = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";
/// A pool request: a stranger sends it, so nothing in it is private.
const POOL_REQUEST: &[u8] = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n";

fn bearer(text: &[u8]) -> std::ops::Range<usize> {
    let at = text.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    at..at + 32
}

fn query(member: &'static [u8], kind: u8) -> Query {
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(member)], kind, 1 << 20, true).unwrap()
}

/// What a request of a policy is: the text sent, what of it is private, the fact asked (under a
/// fact) and the queries. One per policy the table has, refused ones included (their
/// `CreateRequest` is well-formed, so the program refuses the policy and nothing else).
struct Fixture {
    text: Vec<u8>,
    private: Vec<std::ops::Range<usize>>,
    fact: Option<FactPolicy>,
    queries: Vec<Query>,
}

fn fixture(r: &Request) -> Fixture {
    let (text, private) = match (r.mode, r.shape) {
        (combos::Mode::Pool, _) => (POOL_REQUEST.to_vec(), vec![]),
        (combos::Mode::SelfProving, combos::Shape::Joint) => (REQUEST.to_vec(), vec![bearer(REQUEST)]),
        // A tail: the credential on the line after the request line (the computation's part ends
        // with it), then a body after a client `KeyUpdate`: public and proved by the seat, or
        // private and the prover's alone.
        (combos::Mode::SelfProving, shape) => {
            let body = common::server::large_body(TAIL_BODY);
            let mut text = format!(
                "POST /v1/price?symbol=DREGG HTTP/1.1\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nHost: notary.test\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            let head = text.len();
            text.extend_from_slice(&body);
            let mut private = vec![bearer(&text)];
            if shape == combos::Shape::ProverTail {
                private.push(head..text.len());
            }
            (text, private)
        }
    };
    let fact = FactPolicy::new(AT_LEAST, AT_LEAST_PRICE).unwrap();
    let (fact, queries) = match r.disclosure {
        combos::Disclosure::Full => (None, vec![query(b"price", TYPE_NUMBER)]),
        combos::Disclosure::Fact => (Some(fact), vec![query(b"price", TYPE_NUMBER)]),
        combos::Disclosure::FactWithSubject => (Some(fact.with_subject()), vec![query(b"price", TYPE_NUMBER), query(b"owner", TYPE_STRING)]),
    };
    Fixture { text, private, fact, queries }
}

/// How much of a request the computation encrypts, as the prover's client sets it
/// (`pqtlsn-cli`'s `notarize`): all of a joint request, through the credential's line before a
/// proved tail, up to the private body before a prover-held one.
fn head_len(f: &Fixture, split: combos::Split) -> usize {
    match split.shape() {
        Some(combos::Shape::ProvedTail) => pqtlsn_mpc::keyupdate::split_point(&pqtlsn_tls::request::redact(&f.text, &f.private), &f.private) + 1,
        Some(combos::Shape::ProverTail) => f.private.last().map_or(f.text.len(), |r| r.start) + 1,
        _ => f.text.len().max(256),
    }
}

fn so_path() -> PathBuf {
    std::env::var_os("SOL_PQTLSN_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_program.so"))
}

/// The seat's keys: its Jorts release key and its ML-DSA-87 link key, which its seat account names.
fn seat_jorts() -> JortsKey {
    JortsKey::generate([4; 32], [5; 20])
}
fn seat_link() -> pqtlsn_crypto::mldsa::SigningKey {
    pqtlsn_crypto::mldsa::SigningKey::from_seed(&[7; 32])
}

/// The chain: the program in LiteSVM with a seat, a requester, a pool prover and their DREGG
/// accounts. One per combination.
struct World {
    svm: LiteSVM,
    program: Address,
    ix: Ix,
    payer: Keypair,
    requester: Keypair,
    prover: Keypair,
    seat_owner: Keypair,
    seat: Address,
    requester_token: Address,
    prover_token: Address,
    seat_token: Address,
    builder_token: Address,
    v1: bool,
    /// The last request's nonce: each request of a world has its own address.
    nonce: u64,
    /// Every transaction sent, by label: a refusal is asserted to have sent none.
    sent: Vec<String>,
    /// Why the last chain call of the session failed, for the report.
    errors: Vec<String>,
}

fn token_acct(svm: &mut LiteSVM, owner: &Address, amount: u64) -> Address {
    let a = Address::new_unique();
    svm.set_account(
        a,
        Account { lamports: 10_000_000, data: token::account(&dregg_mint(), owner, amount), owner: token_2022(), executable: false, rent_epoch: 0 },
    )
    .unwrap();
    a
}

impl World {
    fn new(v1: bool) -> Self {
        let mut svm = LiteSVM::new();
        let program = Address::new_from_array([0x9d; 32]);
        let so = so_path();
        svm.add_program_from_file(program, &so).unwrap_or_else(|e| panic!("load the SBF program {}: {e:?}", so.display()));
        // The statement's time is the session's wall clock; the program takes it within 300 s of
        // the chain's.
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        svm.set_sysvar(&clock);
        let mint = dregg_mint();
        svm.set_account(
            mint,
            Account { lamports: 10_000_000, data: token::mint(&mint, 10_000_000_000), owner: token_2022(), executable: false, rent_epoch: 0 },
        )
        .unwrap();
        let (payer, requester, prover, seat_owner) = (Keypair::new(), Keypair::new(), Keypair::new(), Keypair::new());
        for k in [&payer, &requester, &prover, &seat_owner] {
            svm.airdrop(&k.pubkey(), 10_000_000_000_000).unwrap();
        }
        let requester_token = token_acct(&mut svm, &requester.pubkey(), FUNDED);
        let prover_token = token_acct(&mut svm, &prover.pubkey(), FUNDED);
        let seat_token = token_acct(&mut svm, &seat_owner.pubkey(), 0);
        let builder_token = pqtlsn_sol_client::builder_token();
        let image = token::associated_account(&mint, &pqtlsn_sol_client::builder_owner(), 0);
        svm.set_account(builder_token, Account { lamports: 10_000_000, data: image, owner: token_2022(), executable: false, rent_epoch: 0 }).unwrap();
        let ix = Ix::new(program);
        let (pk, link) = (seat_jorts().public_key(), pqtlsn_mpc::chain::link_key_hash(&seat_link().public_key()));
        let seat = ix.pdas.seat(&seat_owner.pubkey(), &GENESIS, &pk, 1_000_000, &link);
        let mut w = Self {
            svm,
            program,
            ix,
            payer,
            requester,
            prover,
            seat_owner,
            seat,
            requester_token,
            prover_token,
            seat_token,
            builder_token,
            v1,
            nonce: 0,
            sent: Vec::new(),
            errors: Vec::new(),
        };
        let o = w.seat_owner.insecure_clone();
        let create = w.ix.create_seat(o.pubkey(), &GENESIS, &pk, 1_000_000, &link);
        w.send("create_seat", &[create], &o, &[]).unwrap();
        w.sent.clear();
        w
    }

    /// Send `ixs` as one transaction in the world's format, `payer` paying.
    fn send(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<(), String> {
        self.svm.expire_blockhash();
        let mut signers: Vec<&Keypair> = vec![payer];
        signers.extend_from_slice(extra);
        let tx: solana_transaction::versioned::VersionedTransaction = if self.v1 {
            pqtlsn_sol_client::v1_transaction(ixs, &signers, self.svm.latest_blockhash()).map_err(|e| format!("{label}: {e}"))?
        } else {
            let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000)];
            all.extend_from_slice(ixs);
            Transaction::new_signed_with_payer(&all, Some(&payer.pubkey()), &signers, self.svm.latest_blockhash()).into()
        };
        self.sent.push(label.to_string());
        self.svm.send_transaction(tx).map(|_| ()).map_err(|e| format!("{label}: {:?} {}", e.err, e.meta.logs.join("\n")))
    }

    fn slot(&self) -> u64 {
        self.svm.get_sysvar::<solana_clock::Clock>().slot
    }

    /// How many transactions labelled `label` were sent.
    fn posted(&self, label: &str) -> usize {
        self.sent.iter().filter(|s| s.as_str() == label).count()
    }

    fn data(&self, a: &Address) -> Vec<u8> {
        self.svm.get_account(a).map(|a| a.data).unwrap_or_default()
    }

    fn balance(&self, a: &Address) -> u64 {
        let d = self.data(a);
        if d.is_empty() {
            0
        } else {
            token::amount(&d)
        }
    }

    /// `CreateRequest` for policy `r` about the server whose leaf key hashes to `spki`.
    fn create(&mut self, r: &Request, spki: [u8; 32]) -> Result<Address, String> {
        let pool = r.mode == combos::Mode::Pool;
        let f = fixture(r);
        let encoded = pqtlsn_tls::request::encode_template(&pqtlsn_tls::request::redact(&f.text, &f.private), &f.private);
        let query: Vec<u8> = f.queries.iter().flat_map(|q| q.encode()).collect();
        self.nonce += 1;
        let terms = pqtlsn_sol_wire::ix::CreateRequest {
            nonce: self.nonce,
            prover_fee: if pool { PROVER_FEE } else { 0 },
            seat_fee: SEAT_FEE,
            deadline_slot: self.slot() + DEADLINE_IN,
            claim_window: if pool { 300 } else { 0 },
            mode: r.mode as u8,
            shape: r.shape as u8,
            disclosure: r.disclosure.byte(),
            prover_pay: r.prover_pay as u8,
            check: r.check as u8,
            fact_policy: f.fact.map_or([0; rq::FACT_POLICY_LEN], |p| p.to_bytes()),
            prover: [0; 32],
            spki_sha256: spki,
            server_name: common::HOST.as_bytes(),
            template: pqtlsn_tls::request::template_digest(&encoded),
            template_bytes: if pool { &encoded } else { &[] },
            url: b"https://notary.test/v1/price?symbol=DREGG",
            query: &query,
        };
        let q = self.requester.insecure_clone();
        let ix = self.ix.create_request(self.payer.pubkey(), q.pubkey(), self.requester_token, self.seat, &terms);
        let payer = self.payer.insecure_clone();
        self.send("create_request", &[ix], &payer, &[&q])?;
        Ok(self.ix.pdas.request(&q.pubkey(), terms.nonce))
    }

    /// The key that commits `req`: its claimant (a pool request, claimed here, the bond posted
    /// under a check) or its requester.
    fn submitter(&mut self, r: &Request, req: Address) -> Result<Keypair, String> {
        if r.mode == combos::Mode::SelfProving {
            return Ok(self.requester.insecure_clone());
        }
        let p = self.prover.insecure_clone();
        // Under a check the claim posts the claimant's bond from its token account.
        let claim = if r.check == combos::Check::Off {
            self.ix.claim(p.pubkey(), req)
        } else {
            self.ix.claim_bonded(p.pubkey(), req, self.prover_token, self.prover_token)
        };
        self.send("claim", &[claim], &p, &[])?;
        Ok(p)
    }
}

/// The session's view of the chain and its two ways onto it, over one [`World`].
struct Chain {
    w: Mutex<World>,
    submitter: Mutex<Option<Keypair>>,
}

impl Chain {
    fn fail(&self, e: String) -> MpcError {
        self.w.lock().unwrap().errors.push(e);
        MpcError::Refused("the chain refused a transaction of the session (see the report)")
    }
}

impl ChainView for Chain {
    fn cluster(&self) -> Cluster {
        Cluster { program_id: self.w.lock().unwrap().program.to_bytes(), genesis: GENESIS }
    }
    fn account(&self, address: &[u8; 32]) -> MpcResult<Option<Vec<u8>>> {
        let w = self.w.lock().unwrap();
        Ok(w.svm.get_account(&Address::new_from_array(*address)).filter(|a| a.owner == w.program).map(|a| a.data))
    }
    fn slot(&self) -> MpcResult<u64> {
        Ok(self.w.lock().unwrap().slot())
    }
}

impl Committer for Chain {
    fn commit(
        &self,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        _resp: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> MpcResult<()> {
        let p = self.submitter.lock().unwrap().as_ref().expect("a submitter").insecure_clone();
        let req = Address::new_from_array(statement[112..144].try_into().unwrap());
        let buf = records.concat();
        let mut w = self.w.lock().unwrap();
        let commit = w.ix.commit(p.pubkey(), req, w.seat, statement, buf.len() as u32);
        let rent = w.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + buf.len());
        let mut create = w.ix.create_buffer(p.pubkey(), req, buf.len() as u32, rent);
        create.push(commit);
        let mut all = vec![("commit", create)];
        for (offset, bytes) in writes(&buf, if w.v1 { WRITE_BYTES_V1 } else { WRITE_BYTES }) {
            all.push(("write", vec![w.ix.write(p.pubkey(), req, offset, bytes)]));
        }
        all.push(("seal", vec![w.ix.seal(p.pubkey(), req, pad, salt, &buf)]));
        for (label, ixs) in all {
            if let Err(e) = w.send(label, &ixs, &p, &[]) {
                drop(w);
                return Err(self.fail(e));
            }
        }
        Ok(())
    }

    fn post_fact(&self, request: &[u8; 32], post: &[u8]) -> MpcResult<()> {
        let p = self.submitter.lock().unwrap().as_ref().expect("a submitter").insecure_clone();
        let mut w = self.w.lock().unwrap();
        let ix = w.ix.post_fact(p.pubkey(), Address::new_from_array(*request), post);
        let sent = w.send("post_fact", &[ix], &p, &[]);
        drop(w);
        sent.map_err(|e| self.fail(e))
    }
}

impl Releaser for Chain {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], sig: &[u8]) -> MpcResult<()> {
        let mut w = self.w.lock().unwrap();
        let sig: &[u8; 868] = sig.try_into().map_err(|_| MpcError::Refused("a Jorts signature is 868 bytes"))?;
        let ix = w.ix.release(w.payer.pubkey(), Address::new_from_array(*request), w.seat, masked, sig);
        let payer = w.payer.insecure_clone();
        let sent = w.send("release", &[ix], &payer, &[]);
        drop(w);
        sent.map_err(|e| self.fail(e))
    }

    fn fact_release(&self, request: &[u8; 32], sig: &[u8]) -> MpcResult<()> {
        let mut w = self.w.lock().unwrap();
        let sig: &[u8; 868] = sig.try_into().map_err(|_| MpcError::Refused("a Jorts signature is 868 bytes"))?;
        let ix = w.ix.fact_release(w.payer.pubkey(), Address::new_from_array(*request), w.seat, sig);
        let payer = w.payer.insecure_clone();
        let sent = w.send("fact_release", &[ix], &payer, &[]);
        drop(w);
        sent.map_err(|e| self.fail(e))
    }
}

fn group_of(g: combos::Group) -> NamedGroup {
    match g {
        combos::Group::MlKem768 => NamedGroup::MlKem768,
        combos::Group::MlKem1024 => NamedGroup::MlKem1024,
        combos::Group::X25519MlKem768 => NamedGroup::X25519MlKem768,
    }
}

/// The session configuration of a combination this binary runs. Its axes are read back through
/// `Config::axes` and compared, so a configuration never runs under another combination's name.
fn config(s: &combos::Session, f: &Fixture, context: [u8; 32]) -> Config {
    use pqtlsn_mpc::session::{BindAt, Engine, Keygen, ResponseCheck};
    let mut cfg = Config::new(group_of(s.group), CipherSuite::ChaCha20Poly1305Sha256, SessionMode::TwoParty);
    cfg.bind = if s.bind == combos::BindAt::Message { BindAt::Message } else { BindAt::Hello };
    cfg.request_split = pqtlsn_mpc::keyupdate::RequestSplit::from_id(s.split as u8).expect("a split");
    cfg.max_request_len = head_len(f, s.split);
    cfg.engine = match s.engine {
        combos::Engine::Authenticated => Engine::Authenticated,
        combos::Engine::Asymmetric => Engine::Asymmetric,
        combos::Engine::Resumption => Engine::Resumption,
    };
    cfg.keygen = if s.keygen == combos::Keygen::SplitCbd1 { Keygen::SplitCbd1 } else { Keygen::Exact };
    cfg.release = pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered;
    cfg.response_check = ResponseCheck::from_byte(s.check as u8).unwrap();
    cfg.context = context;
    assert_eq!(cfg.axes(), *s, "the configuration is the combination's");
    cfg
}

/// The harness that carries a supported combination: this binary, or the one named. `None`: none
/// does, which the slow lane reports as a failure.
fn carried(c: &Combination) -> Option<&'static str> {
    let d = &c.deployment;
    c.request.as_ref()?;
    if d.seat == combos::SeatKind::Browser {
        // The headless page harness, the seat in a tab: one run per line of its `--list`, which
        // it reads from the same table (`explorer/combos.json`; `seat/run-chain.test.mjs`): the
        // self-proving joint rows, fully disclosed and facts; it names the pool rows it leaves.
        return Some("seat/run-chain.mjs");
    }
    if d.transport == combos::Transport::Tcp {
        // The two-process runs on the build boxes (a daemon seat or the attested image over TCP).
        return Some("docs/BUILDING.md, a local run (integrator: end-to-end binaries)");
    }
    // Every policy, under every session, bound at its hello or by a message, both parties in
    // this process.
    (d.seat == combos::SeatKind::Daemon && d.transport == combos::Transport::InProcess).then_some("matrix")
}

/// What a run leaves for the report.
struct Ran {
    answer: Vec<u8>,
    paid: [u64; 3],
}

/// One supported combination, end to end.
fn run(c: &Combination) -> Result<Ran, String> {
    let (r, s) = (c.request.expect("a request"), c.session);
    let f = fixture(&r);
    let _g = common::serial();
    let (pki, policy) = common::test_pki();
    let spki = pqtlsn_tls::webpki::leaf_spki_sha256(pki.leaf_der()).ok_or("the test leaf has no key")?;
    let mut w = World::new(c.deployment.tx == combos::TxFormat::V1);
    let req = w.create(&r, spki)?;
    let submitter = w.submitter(&r, req)?;
    let before = [w.balance(&w.prover_token), w.balance(&w.seat_token), w.balance(&w.requester_token)];
    let chain = Arc::new(Chain { w: Mutex::new(w), submitter: Mutex::new(Some(submitter.insecure_clone())) });

    // The session: the table's verdict first, by the functions the parties themselves call.
    let cfg = config(&s, &f, req.to_bytes());
    cfg.check().map_err(|e| format!("Config::check refused a supported combination: {e}"))?;
    let journal = std::env::temp_dir().join(format!("pqtlsn-matrix-{}-{}.journal", std::process::id(), Address::new_unique()));
    // A session bound by a message starts for no request, no server and no check: its bind gives
    // it the three (`pqtlsn_mpc::remote::prepare_prover` clears the same fields).
    let late = s.bind == combos::BindAt::Message;
    let (first, served) = if late {
        let mut ahead = cfg;
        (ahead.context, ahead.response_check) = ([0; 32], pqtlsn_mpc::session::ResponseCheck::Off);
        (ahead, pqtlsn_tls::flight::FlightPolicy::web(String::new(), 0))
    } else {
        (cfg, policy.clone())
    };
    let mut session = Session::unprepared(first, served).map_err(|e| e.to_string())?;
    let jorts = JortsSeat::new(seat_jorts(), Some(&journal)).map_err(|e| e.to_string())?;
    session.set_identity(NOTARY, Arc::new(SeatIdentity { mldsa: seat_link(), jorts: Some(jorts) }));
    let owner = chain.w.lock().unwrap().seat_owner.pubkey().to_bytes();
    session.parties[PROVER].set_chain(chain.clone(), Some(chain.clone()));
    session.parties[NOTARY].set_chain(chain.clone(), None);
    session.parties[NOTARY].set_releaser(chain.clone(), owner);
    for p in &mut session.parties {
        p.set_chain_poll(std::time::Duration::from_millis(5), std::time::Duration::from_secs(30));
    }
    if late {
        // As `pqtlsn prove` does while its request confirms: everything that needs no request,
        // the request's first record, then the bind, where the seat admits the request account.
        use pqtlsn_tls::request::{encode_template, redact, template_digest};
        session.prepare_ahead().map_err(|e| format!("prepare ahead: {e}"))?;
        session.garble_request(common::HOST, &f.text, &f.private).map_err(|e| format!("garble-request: {e}"))?;
        if chain.w.lock().unwrap().sent.iter().any(|l| l != "create_request" && l != "claim") || session.bound() {
            return Err("a prepared session touched the chain or was bound before its bind".into());
        }
        let binding = pqtlsn_mpc::session::Binding {
            context: cfg.context,
            template: template_digest(&encode_template(&redact(&f.text, &f.private), &f.private)),
            release: cfg.release,
            response_check: cfg.response_check,
            server_name: common::HOST.into(),
        };
        session.bind(&binding, policy).map_err(|e| format!("bind: {e}"))?;
        if session.config().axes() != s || session.config().context != req.to_bytes() || !session.bound() {
            return Err("the bound session is not the combination's".into());
        }
    } else {
        session.prepare().map_err(|e| format!("prepare: {e}"))?;
    }
    let (n, seen) = common::run_shaped(&mut session, pki, ServerFault::None, ServerShape::Bytes(RESPONSE), &f.text, &f.private);
    let _ = std::fs::remove_file(&journal);
    let n = n.map_err(|e| format!("the session: {e}; chain: {:?}", chain.w.lock().unwrap().errors))?;
    // The server received the request asked, whoever sealed its tail, after one client
    // `KeyUpdate` under a tail and none otherwise.
    let tail = usize::from(r.shape != combos::Shape::Joint);
    if seen.request != f.text || seen.client_updates != tail {
        return Err(format!(
            "the server received another request ({} B for {} B, {} client KeyUpdates)",
            seen.request.len(),
            f.text.len(),
            seen.client_updates
        ));
    }

    // The receipt, off-chain, against the account as a verifier reads it.
    let receipt = pqtlsn_mpc::receipt::Receipt::new(&n, vec![seat_link().public_key()], true);
    let verified = receipt.verify_on_chain(&*chain).map_err(|e| format!("the receipt does not verify against the chain: {e}"))?;
    let digest = pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).ok_or("no statement")?;
    if n.response_plaintext != RESPONSE {
        return Err("the receipt opens another response".into());
    }

    let mut w = chain.w.lock().unwrap();
    let d = w.data(&req);
    // The session ends with the seat's release on-chain: of the masked secret (then anyone
    // opens), or under a fact of the fact its submitter posted, which concludes the request with
    // no secret on-chain and nothing to open.
    let fact = f.fact.is_some();
    let ended = if fact { rq::FULFILLED } else { rq::RELEASED };
    if d[rq::STATE] != ended || d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32] != digest {
        return Err(format!("after the session the request is in state {} ({ended} expected) or holds another statement", d[rq::STATE]));
    }
    let releases = if fact { [0, 1, 1] } else { [1, 0, 0] };
    if [w.posted("release"), w.posted("post_fact"), w.posted("fact_release")] != releases {
        return Err(format!("the session sent {:?}", w.sent));
    }
    let _ = verified;
    // Anyone opens.
    let payer = w.payer.insecure_clone();
    for _ in 0..64 {
        let d = w.data(&req);
        if d[rq::STATE] != rq::RELEASED {
            break;
        }
        let buffer = Address::new_from_array(d[rq::BUFFER..rq::BUFFER + 32].try_into().unwrap());
        let open = w.ix.open(payer.pubkey(), req, buffer, pqtlsn_sol_client::open_budget(usize::from(d[rq::N_QUERIES])));
        w.send("open", &[open], &payer, &[])?;
    }
    // The consumer's read: a FULFILLED request of this program, the policy it asked for, the
    // server and template it pinned, the seat it named, the value.
    let d = w.data(&req);
    let a = account::answer(&d).ok_or_else(|| {
        format!("no answer: state {} code {}", d[rq::STATE], u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()))
    })?;
    let asked = Request::read(&d).ok_or("the account's policy does not read back")?;
    if asked != r
        || a.seat != w.seat.to_bytes()
        || a.requester != w.requester.pubkey().to_bytes()
        || a.engine != combos::engine_byte(s.engine, s.key_exchange)
    {
        return Err(format!("the answer is not to the request asked: {asked:?}, engine {}", a.engine));
    }
    let answer = match f.fact {
        None => {
            if a.value != PRICE || a.kind != TYPE_NUMBER {
                return Err(format!("the answer is {:?}", String::from_utf8_lossy(a.value)));
            }
            a.value.to_vec()
        }
        // A fact: one true bit about the predicate asked, dated by the response, with its subject
        // as the second row; the prover's receipt holds the same fact; nothing was opened.
        Some(policy) => {
            let date = pqtlsn_sol_extract::parse_imf_fixdate(DATE).ok_or("the fixture's date")?;
            let who = policy.subject.then(|| FactSubject::new(TYPE_STRING, OWNER).expect("a subject"));
            let want = FactBody::new(policy, 1, who, date).ok_or("the fixture's fact")?;
            if (a.kind, a.value, a.disclosure, a.fact_policy, a.date_unix) != (KIND_FACT, &[1u8][..], rq::DISCLOSE_FACT, policy.to_bytes(), date) {
                return Err(format!("the fact's answer is kind {} value {:?} dated {}", a.kind, a.value, a.date_unix));
            }
            if n.release.fact.as_deref() != Some(&want) {
                return Err(format!("the receipt holds another fact: {:?}", n.release.fact));
            }
            if policy.subject && account::result(&d, 1).map(|row| (row.code, row.kind, row.value)) != Some((0, TYPE_STRING, OWNER)) {
                return Err("the fact's subject is not the answer's second row".into());
            }
            if w.posted("open") != 0 {
                return Err("a fact was opened on-chain".into());
            }
            b"true".to_vec()
        }
    };
    // Settle: the seat for its release, the prover by the request's rule (FULFILLED always pays).
    let settle = w.ix.settle(req, w.seat, w.prover_token, w.requester_token, w.seat_token);
    w.send("settle", &[settle], &payer, &[])?;
    let after = [w.balance(&w.prover_token), w.balance(&w.seat_token), w.balance(&w.requester_token)];
    let pool = r.mode == combos::Mode::Pool;
    let paid = [after[0] - before[0], after[1] - before[1], after[2].saturating_sub(before[2])];
    // The claimant's bond (under a check) was posted before `before` was read and returns here.
    let bond = if pool && r.check != combos::Check::Off { SEAT_FEE + rq::builder_share(SEAT_FEE) } else { 0 };
    if paid[0] != if pool { PROVER_FEE + bond } else { 0 } || paid[1] != SEAT_FEE {
        return Err(format!("settlement paid prover {} seat {} (bond {bond})", paid[0], paid[1]));
    }
    if w.balance(&w.builder_token) != rq::builder_share(SEAT_FEE) + if pool { rq::builder_share(PROVER_FEE) } else { 0 } {
        return Err("the builders' share is not the share of the fees paid".into());
    }
    // The closes: the buffer's rent to the submitter, the request's to its payer.
    let q = w.requester.insecure_clone();
    let d = w.data(&req);
    let close = w.ix.close_settled(q.pubkey(), req, &d, w.requester_token).ok_or("no close")?;
    w.send("close", &close, &q, &[])?;
    if !w.data(&req).is_empty() {
        return Err("the request account is still there after its close".into());
    }
    Ok(Ran { answer, paid })
}

/// One refused combination: refused where the table says, by the function that party calls, with
/// the table's message, and nothing spent.
fn refuse(chain: &Chain, c: &Combination, rule: Rule) -> Result<&'static str, String> {
    let r = c.request.expect("a request");
    match rule.at() {
        // The program at `CreateRequest`: the transaction fails and nothing is funded.
        combos::At::Create => {
            let mut w = chain.w.lock().unwrap();
            let before = w.balance(&w.requester_token);
            // The program's code for the refusal: a rule about who proves is `MODE` (24), any
            // other rule about the policy `POLICY` (26); the fixture's request is well-formed, so
            // any other error is another refusal than the table's.
            let code = match rule {
                Rule::SelfPaysNoProver | Rule::PoolTail | Rule::PoolFact => 24,
                _ => 26,
            };
            match w.create(&r, [0x5a; 32]) {
                Ok(_) => Err("CreateRequest took it".into()),
                Err(_) if w.balance(&w.requester_token) != before => Err("refused, but the requester's tokens moved".into()),
                Err(e) if !e.contains(&format!("Custom({code})")) => Err(format!("refused for another reason than Custom({code}): {e}")),
                Err(_) => Ok("the program, CreateRequest"),
            }
        }
        combos::At::Hello => {
            // A deployment the table refuses has no session to start: the verdict is the table's.
            if combos::serve(&r, &c.session).is_ok() {
                return if combos::deploy(&c.session, &c.deployment) == Err(rule) {
                    Ok("the table (no party runs it)")
                } else {
                    Err("another verdict".into())
                };
            }
            // The session by itself: both parties' `Config::check`, before a link exists.
            if combos::session(&c.session) == Err(rule) {
                let mut cfg = Config::new(group_of(c.session.group), CipherSuite::ChaCha20Poly1305Sha256, SessionMode::TwoParty);
                apply(&mut cfg, &c.session);
                if cfg.axes() != c.session {
                    return Ok("the table (not a configuration this binary can express)");
                }
                return match cfg.check() {
                    Err(why) if why == rule.why() => Ok("Config::check, both parties"),
                    other => Err(format!("Config::check says {other:?}")),
                };
            }
            // The session for the request: the seat's admission, reading the real account, before
            // any work; no transaction is sent and no Jorts leaf is spent.
            let (req, owner) = {
                let mut w = chain.w.lock().unwrap();
                let req = w.create(&r, [0x5a; 32])?;
                w.submitter(&r, req)?;
                w.sent.clear();
                (req, w.seat_owner.pubkey().to_bytes())
            };
            let mut cfg = Config::new(group_of(c.session.group), CipherSuite::ChaCha20Poly1305Sha256, SessionMode::TwoParty);
            apply(&mut cfg, &c.session);
            cfg.context = req.to_bytes();
            let admitted = pqtlsn_mpc::chain::admit(chain, &cfg, &seat_jorts().public_key(), &owner, &seat_link().public_key(), 0);
            let sent = chain.w.lock().unwrap().sent.len();
            match admitted {
                Err(MpcError::Refused(why)) if why == rule.why() && sent == 0 => Ok("the seat's admission (chain::admit)"),
                Err(e) => Err(format!("the seat refused with {e} ({sent} transactions sent)")),
                Ok(_) => Err("the seat admitted it".into()),
            }
        }
    }
}

/// The program's backstop for a session the table refuses for request `c.request`: the statement
/// such a session would sign, for a real claimed request, is refused at `Commit` (`STATEMENT`, 3,
/// or `POLICY`, 26), and the request stays claimed with no buffer. `None` when the statement
/// cannot show the refusal (how the key was sampled, when the session was bound, a check the
/// session did not run): those the hello alone refuses, as the table says.
fn backstop(chain: &Chain, c: &Combination) -> Result<Option<&'static str>, String> {
    use pqtlsn_sol_wire::statement::{Release, Statement};
    let (r, s) = (c.request.expect("a request"), c.session);
    if s.engine == combos::Engine::Resumption && s.key_exchange == combos::KeyExchange::SplitHybrid {
        return Ok(None); // No engine byte says both.
    }
    let (seats, threshold) = if s.parties == combos::Parties::TwoParty { (1, 1) } else { (3, 2) };
    let mut st = Statement {
        program_id: [0; 32],
        genesis: GENESIS,
        sid: [0x51; 32],
        request_account: [0; 32],
        group: s.group.id(),
        suite: s.suite.id(),
        engine: combos::engine_byte(s.engine, s.key_exchange),
        binding: s.binding as u8,
        split: s.split as u8,
        seats,
        threshold,
        release: if s.release == combos::Release::ChainOrdered { Release::ChainOrdered } else { Release::Relayed },
        time_unix: 0,
        server_id: [0; 32],
        transcript_id: [0x52; 32],
        sats_commit: [0x53; 32],
        template: [0; 32],
        req_commit: [0x54; 32],
        resp_commit: [0; 32],
        share_root: [0; 32],
        submitter: [0; 32],
        pad_commit: [0x55; 32],
        seat_keys: [0x56; 32],
    };
    let shown = combos::Session::of_statement(&st, r.check).ok_or("an axis value without a statement byte")?;
    if combos::serve(&r, &shown).is_ok() {
        return Ok(None);
    }
    let mut w = chain.w.lock().unwrap();
    let req = w.create(&r, [0x5a; 32])?;
    let p = w.submitter(&r, req)?;
    let d = w.data(&req);
    let at = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().unwrap() };
    st.program_id = w.program.to_bytes();
    st.request_account = req.to_bytes();
    st.server_id = at(rq::SERVER_ID);
    st.template = at(rq::TEMPLATE);
    st.submitter = p.pubkey().to_bytes();
    st.time_unix = w.svm.get_sysvar::<solana_clock::Clock>().unix_timestamp as u64;
    let rent = w.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + 64);
    let mut ixs = w.ix.create_buffer(p.pubkey(), req, 64, rent);
    ixs.push(w.ix.commit(p.pubkey(), req, w.seat, &st.to_bytes(), 64));
    let sent = w.send("commit", &ixs, &p, &[]);
    let d = w.data(&req);
    let untouched = d[rq::STATE] == rq::CLAIMED && d[rq::BUFFER_LEN..rq::BUFFER_LEN + 4] == [0; 4];
    match sent {
        Ok(()) => Err("Commit took the statement of a session the table refuses".into()),
        Err(_) if !untouched => Err("Commit refused it and the request changed".into()),
        Err(e) if e.contains("Custom(3)") || e.contains("Custom(26)") => Ok(Some("and the program at Commit")),
        Err(e) => Err(format!("Commit refused it for another reason than its statement or policy: {e}")),
    }
}

/// Set on `cfg` every axis of `s` a two-party configuration has.
fn apply(cfg: &mut Config, s: &combos::Session) {
    use pqtlsn_mpc::keyupdate::RequestSplit;
    use pqtlsn_mpc::session::{BindAt, Engine, Keygen, ResponseCheck};
    use pqtlsn_mpc::split_hybrid::KeyExchange;
    cfg.suite = match s.suite {
        combos::Suite::Aes128GcmSha256 => CipherSuite::Aes128GcmSha256,
        combos::Suite::Aes256GcmSha384 => CipherSuite::Aes256GcmSha384,
        combos::Suite::ChaCha20Poly1305Sha256 => CipherSuite::ChaCha20Poly1305Sha256,
    };
    cfg.engine = match s.engine {
        combos::Engine::Authenticated => Engine::Authenticated,
        combos::Engine::Asymmetric => Engine::Asymmetric,
        combos::Engine::Resumption => Engine::Resumption,
    };
    cfg.key_exchange = if s.key_exchange == combos::KeyExchange::SplitHybrid { KeyExchange::SplitHybrid } else { KeyExchange::Shared };
    cfg.mode = if s.parties == combos::Parties::Quorum { SessionMode::Quorum { seats: 3, threshold: 2 } } else { SessionMode::TwoParty };
    cfg.request_split = RequestSplit::from_id(s.split as u8).expect("a split");
    cfg.wire_seat = (s.binding == combos::Binding::Seat).then_some(1);
    cfg.keygen = if s.keygen == combos::Keygen::SplitCbd1 { Keygen::SplitCbd1 } else { Keygen::Exact };
    cfg.release = if s.release == combos::Release::ChainOrdered {
        pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered
    } else {
        pqtlsn_mpc::quorum::ReleaseOrder::Relayed
    };
    cfg.response_check = ResponseCheck::from_byte(s.check as u8).unwrap();
    cfg.bind = if s.bind == combos::BindAt::Message { BindAt::Message } else { BindAt::Hello };
}

fn name(c: &Combination) -> String {
    let (s, d) = (&c.session, &c.deployment);
    let r = c.request.map_or_else(
        || "off-chain".to_string(),
        |r| format!("{}/{}/{}/{}/{}", r.mode.name(), r.disclosure.name(), r.shape.name(), r.check.name(), r.prover_pay.name()),
    );
    format!(
        "{r} | {} {} {} {} {} {} conn={} {} {} check={} bind={} | {} {} {}",
        s.engine.name(),
        s.key_exchange.name(),
        s.suite.name(),
        s.group.name(),
        s.parties.name(),
        s.split.name(),
        s.binding.name(),
        s.keygen.name(),
        s.release.name(),
        s.check.name(),
        s.bind.name(),
        d.seat.name(),
        d.transport.name(),
        d.tx.name()
    )
}

/// The supported combinations this binary runs.
fn mine() -> Vec<Combination> {
    Combination::supported().filter(|c| carried(c) == Some("matrix")).collect()
}

/// The core subset: every policy the table takes (the joint ones, the two facts, each tail with
/// and without the ask of the server where the policy's check allows it), under the asymmetric
/// engine, the session running exactly the request's check and bound at its hello; the
/// authenticated engine, the other groups, the other key generation and v1 transactions once
/// each; a session that checks more than its request demands; and sessions bound by a message.
fn core() -> Vec<Combination> {
    use combos::{BindAt, Engine, Group, Keygen, TxFormat};
    let all = mine();
    let base = |c: &&Combination| c.session.check == c.request.unwrap().check && c.session.keygen == Keygen::Exact && c.session.bind == BindAt::Hello;
    let mut out: Vec<Combination> = all
        .iter()
        .filter(base)
        .filter(|c| c.session.engine == Engine::Asymmetric && c.session.group == Group::X25519MlKem768 && c.deployment.tx == TxFormat::Legacy)
        .copied()
        .collect();
    let pick = |f: &dyn Fn(&Combination) -> bool| all.iter().filter(base).find(|c| f(c)).copied();
    out.extend(pick(&|c| {
        c.session.engine == Engine::Authenticated && c.session.group == Group::X25519MlKem768 && c.deployment.tx == TxFormat::Legacy
    }));
    out.extend(pick(&|c| c.session.engine == Engine::Asymmetric && c.session.group == Group::MlKem1024 && c.deployment.tx == TxFormat::V1));
    out.extend(pick(&|c| {
        c.session.engine == Engine::Asymmetric && c.session.group == Group::MlKem768 && c.request.unwrap().check == combos::Check::TagsAndClose
    }));
    out.extend(
        all.iter()
            .find(|c| {
                (c.session.keygen, c.session.engine, c.session.bind) == (Keygen::SplitCbd1, Engine::Asymmetric, BindAt::Hello)
                    && c.session.check == c.request.unwrap().check
            })
            .copied(),
    );
    // A session may run more than its request demands (`Check::covers`): an unchecked request
    // under a session that checks tags and the close, for a disclosed response, a fact and a tail.
    for (disclosure, shape) in [
        (combos::Disclosure::Full, combos::Shape::Joint),
        (combos::Disclosure::Fact, combos::Shape::Joint),
        (combos::Disclosure::Full, combos::Shape::ProverTail),
    ] {
        out.extend(pick_any(&all, &|c| {
            let r = c.request.unwrap();
            (r.mode, r.disclosure, r.shape, r.check) == (combos::Mode::SelfProving, disclosure, shape, combos::Check::Off)
                && (c.session.check, c.session.engine, c.session.keygen) == (combos::Check::TagsAndClose, Engine::Asymmetric, Keygen::Exact)
                && c.session.bind == BindAt::Hello
                && c.session.group == Group::X25519MlKem768
                && c.deployment.tx == TxFormat::Legacy
        }));
    }
    // A session bound by a message (a prepared session), where a bind could differ from a hello
    // or a stage garbled ahead could be the wrong one: each engine, unchecked and with the check
    // the bind turns on; a prover-held tail; a fact.
    use combos::{Check, Disclosure, Shape};
    for (engine, disclosure, shape, check) in [
        (Engine::Asymmetric, Disclosure::Full, Shape::Joint, Check::Off),
        (Engine::Authenticated, Disclosure::Full, Shape::Joint, Check::Off),
        (Engine::Asymmetric, Disclosure::Full, Shape::Joint, Check::TagsAndClose),
        (Engine::Authenticated, Disclosure::Full, Shape::Joint, Check::TagsAndClose),
        (Engine::Asymmetric, Disclosure::Full, Shape::ProverTail, Check::Off),
        (Engine::Asymmetric, Disclosure::Fact, Shape::Joint, Check::Off),
    ] {
        let bound_late = pick_any(&all, &|c| {
            let r = c.request.unwrap();
            (r.mode, r.disclosure, r.shape, r.check) == (combos::Mode::SelfProving, disclosure, shape, check)
                && (c.session.bind, c.session.engine, c.session.check, c.session.keygen) == (BindAt::Message, engine, check, Keygen::Exact)
                && c.session.group == Group::X25519MlKem768
                && c.deployment.tx == TxFormat::Legacy
        });
        out.push(bound_late.expect("the table has a session bound by a message for this policy"));
    }
    out
}

fn pick_any(all: &[Combination], f: &dyn Fn(&Combination) -> bool) -> Option<Combination> {
    all.iter().find(|c| f(c)).copied()
}

/// The combinations of `list` one process takes: with `only`, those whose printed name contains
/// the text (one combination by itself, to debug it); with a shard `(i, n)`, every n-th of those
/// from the i-th, so that n processes take each combination exactly once between them.
fn taken(list: &[Combination], only: Option<&str>, shard: Option<(usize, usize)>) -> Vec<Combination> {
    let named = list.iter().filter(|c| only.is_none_or(|o| name(c).contains(o)));
    named.enumerate().filter(|(k, _)| shard.is_none_or(|(i, n)| k % n == i)).map(|(_, c)| *c).collect()
}

/// [`taken`] as this process was asked: `PQTLSN_MATRIX_ONLY=<text>`, `PQTLSN_MATRIX_SHARD=<i>/<n>`.
fn asked(list: &[Combination]) -> Vec<Combination> {
    let only = std::env::var("PQTLSN_MATRIX_ONLY").ok();
    let shard = std::env::var("PQTLSN_MATRIX_SHARD").ok().map(|s| {
        let parts = s.split_once('/').and_then(|(i, n)| Some((i.parse::<usize>().ok()?, n.parse::<usize>().ok()?)));
        parts.filter(|(i, n)| i < n).unwrap_or_else(|| panic!("PQTLSN_MATRIX_SHARD={s}: <i>/<n> with i < n"))
    });
    taken(list, only.as_deref(), shard)
}

/// Run each of `list`; how many ran, and the failures.
fn run_all(list: &[Combination]) -> (usize, Vec<String>) {
    let mut failures = Vec::new();
    for (i, c) in list.iter().enumerate() {
        let started = std::time::Instant::now();
        match run(c) {
            Ok(ran) => eprintln!(
                "ok   {}/{} {} : answer {} prover {} seat {} ({:.1} s)",
                i + 1,
                list.len(),
                name(c),
                String::from_utf8_lossy(&ran.answer),
                ran.paid[0],
                ran.paid[1],
                started.elapsed().as_secs_f64()
            ),
            Err(e) => {
                eprintln!("FAIL {}/{} {} : {e}", i + 1, list.len(), name(c));
                failures.push(format!("{} : {e}", name(c)));
            }
        }
    }
    (list.len(), failures)
}

/// Every refused neighbour of `list` (one axis changed), each once; how each was refused. None of
/// them runs a session, so one world holds all their requests.
fn refuse_neighbours(list: &[Combination]) -> (usize, Vec<String>) {
    let chain = Chain { w: Mutex::new(World::new(false)), submitter: Mutex::new(None) };
    let mut seen: Vec<(Rule, Option<Request>, combos::Session, Deployment)> = Vec::new();
    let mut failures = Vec::new();
    for c in list {
        for n in c.neighbours() {
            let Err(rule) = combos::verdict(&n) else { continue };
            let key = (rule, n.request, n.session, n.deployment);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            // Where the table says, and (a session for a request) again by the program at
            // `Commit` whenever the statement shows what the hello refused.
            let refused = refuse(&chain, &n, rule).and_then(|by| {
                let again = if rule.at() == combos::At::Hello && n.request.is_some() { backstop(&chain, &n)? } else { None };
                Ok((by, again.unwrap_or("")))
            });
            match refused {
                Ok((by, again)) => eprintln!("ref  {} : {} : {by} {again}", rule.name(), name(&n)),
                Err(e) => failures.push(format!("{} not refused as the table says ({}): {e}", name(&n), rule.name())),
            }
        }
    }
    (seen.len(), failures)
}

/// Every push: the core subset end to end, and every refusal on its boundary.
#[test]
fn the_core_combinations_run_end_to_end_and_their_refused_neighbours_are_refused() {
    let list = core();
    assert!(list.len() >= 17, "every policy at least once: {}", list.len());
    let list = asked(&list);
    let (ran, mut failures) = run_all(&list);
    let (refused, more) = refuse_neighbours(&list);
    failures.extend(more);
    eprintln!("matrix core: {ran} combinations run end to end, {refused} refusals asserted");
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// The slow lane: every supported combination this binary carries, end to end; every refusal on
/// their boundary; and an account of the rest: who carries each, and a failure for any supported
/// combination nothing carries.
#[test]
#[ignore = "the slow lane: every supported combination with a fixture (minutes to hours)"]
fn every_supported_combination_runs_or_is_carried_elsewhere() {
    let all = mine();
    let list = asked(&all);
    let (ran, mut failures) = run_all(&list);
    let (refused, more) = refuse_neighbours(&list);
    failures.extend(more);
    let mut elsewhere: Vec<(&'static str, usize)> = Vec::new();
    let mut uncarried: Vec<Request> = Vec::new();
    for c in Combination::supported() {
        match carried(&c) {
            Some("matrix") => {}
            Some(h) => match elsewhere.iter_mut().find(|e| e.0 == h) {
                Some(e) => e.1 += 1,
                None => elsewhere.push((h, 1)),
            },
            None => {
                let r = c.request.unwrap();
                if !uncarried.contains(&r) {
                    uncarried.push(r);
                }
            }
        }
    }
    eprintln!("matrix full: {ran} of {} run here end to end, {refused} refusals asserted", all.len());
    for (h, n) in &elsewhere {
        eprintln!("  carried by {h}: {n}");
    }
    for r in &uncarried {
        failures.push(format!("no harness carries a supported policy in-process: {r:?}"));
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// The table's enumeration and this binary agree on what there is to run (cheap; no session).
#[test]
fn the_matrix_is_the_tables() {
    let supported = Combination::supported().count();
    let here = mine();
    assert!(!here.is_empty() && here.len() < supported);
    assert!(here.iter().all(|c| combos::verdict(c).is_ok()));
    let core = core();
    assert!(core.iter().all(|c| here.contains(c)));
    // Every policy the program takes is run on every push, and each split a tail's policy allows.
    for r in Request::all().filter(|r| combos::request(r).is_ok()) {
        assert!(core.iter().any(|k| k.request == Some(r)), "{r:?} is not run on every push");
        for c in here.iter().filter(|c| c.request == Some(r)) {
            assert!(core.iter().any(|k| k.request == Some(r) && k.session.split == c.session.split), "{r:?} never runs split {:?}", c.session.split);
        }
    }
    // The slow lane in several processes: the shards take each combination exactly once.
    let shards: Vec<Vec<Combination>> = (0..5).map(|i| taken(&here, None, Some((i, 5)))).collect();
    assert_eq!(shards.iter().map(Vec::len).sum::<usize>(), here.len());
    assert!(here.iter().all(|c| shards.iter().filter(|s| s.contains(c)).count() == 1));
    assert_eq!(taken(&here, None, None), here);
    eprintln!("matrix: {} supported combinations, {} run here in the slow lane, {} on every push", supported, here.len(), core.len());
}

/// The fixtures are what they say (cheap; no session): the response's length is its header's and
/// carries the date the fact is checked against; each policy's request is one the request grammar
/// takes, its tail (if any) where the session's split puts it.
#[test]
fn the_fixtures_are_well_formed() {
    let body = RESPONSE.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert!(RESPONSE.windows(18).any(|w| w == b"Content-Length: 40"));
    assert_eq!(RESPONSE.len() - body, 40);
    assert!(RESPONSE.windows(DATE.len()).any(|w| w == DATE));
    for r in Request::all() {
        let f = fixture(&r);
        let template = pqtlsn_tls::request::redact(&f.text, &f.private);
        let checked = pqtlsn_tls::request::check_request(&template, &f.private, common::HOST).unwrap_or_else(|e| panic!("{r:?}: {e}"));
        assert_eq!(f.queries.len(), usize::from(r.disclosure.queries().0), "{r:?}");
        assert_eq!(f.fact.is_some(), r.disclosure != combos::Disclosure::Full);
        let split = match r.shape {
            combos::Shape::Joint => continue,
            combos::Shape::ProvedTail => pqtlsn_mpc::keyupdate::RequestSplit::ProvedTail { ask_server: false },
            combos::Shape::ProverTail => pqtlsn_mpc::keyupdate::RequestSplit::ProverTail { ask_server: false },
        };
        if r.mode == combos::Mode::Pool {
            continue;
        }
        let at = split.split(&template, &f.private, &checked.classes).unwrap_or_else(|e| panic!("{r:?}: {e}"));
        let s = if r.shape == combos::Shape::ProvedTail { combos::Split::ProvedTail } else { combos::Split::ProverTail };
        assert_eq!(at + 1, head_len(&f, s), "{r:?}: the computation's part");
        assert!(at < f.text.len() - TAIL_BODY + 1, "{r:?}: the body is the tail");
    }
}
