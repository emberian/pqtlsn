//! The matrix: every combination sol-pqtlsn's table has (`pqtlsn_sol_wire::policy`, over the
//! notary's `pqtlsn_wire::table`), run or refused.
//!
//! For each SUPPORTED combination this binary has a fixture for, one real request end to end: the
//! program built for SBF in LiteSVM, the real session code (`pqtlsn_mpc::session::Session`, both
//! parties in this process) against the stand-in TLS 1.3 server of `pqtlsn-mpc`'s tests, the
//! prover committing (the instructions `pqtlsn_sol_seat::commit::upload` plans, which the prover's
//! own sender signs) and the seat releasing through the chain traits onto the SVM; then `Open`,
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
//! (cd sol && PQTLSN_MATRIX_ONLY='self/joint/tags+close/on-answer | authenticated' cargo test -p pqtlsn-sol-client --test matrix)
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

mod common;

use common::*;
use litesvm::LiteSVM;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::{MpcError, Result as MpcResult};
use pqtlsn_mpc::gtp::{NOTARY, PROVER};
use pqtlsn_mpc::session::{Config, Mode as SessionMode, Session};
use pqtlsn_sol_client::{token, Ix, DREGG_MINT_MAINNET, TOKEN_2022};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_seat::chain::{base58, session_context, submitter_proof, ChainView, Cluster, Committer, Releaser, Submission};
use pqtlsn_sol_seat::commit::Commitment;
use pqtlsn_sol_seat::jorts::JortsKey;
use pqtlsn_sol_seat::release_key::JortsSeat;
use pqtlsn_sol_seat::soltx;
use pqtlsn_sol_wire::account::{self, request as rq};
use pqtlsn_sol_wire::policy::{self, Combination, Deployment, Refusal, Request, Rule};
use pqtlsn_test_support as support;
use pqtlsn_wire::table;
use solana_keypair::Keypair;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use support::server::{ServerFault, Shape as ServerShape};

const GENESIS: [u8; 32] = [7; 32];
const PROVER_FEE: u64 = 1_000_000;
const SEAT_FEE: u64 = 100_000;
/// What the requester and the pool prover hold: enough for every request the refusals create in
/// one world.
const FUNDED: u64 = 1_000_000_000_000;
const DEADLINE_IN: u64 = 2_000;

/// What the stand-in server answers: a JSON number at `/data/price` and, in the same object, whose
/// it is at `/data/owner`, in one record, then `close_notify`.
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"data\":{\"price\":12345,\"owner\":\"alice\"}}";
const DATE: &[u8] = b"Wed, 09 Dec 2026 07:00:00 GMT";
const PRICE: &[u8] = b"12345";
/// The body of a request with a tail, in bytes: one tail record.
const TAIL_BODY: usize = 600;

/// A self-proving requester's request: its bearer token is private.
const REQUEST: &[u8] = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";
/// A pool request: a stranger sends it, so nothing in it is private.
const POOL_REQUEST: &[u8] = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n";

/// A sealed request's recipient: an ordinary Solana key pair (its seed fixed, so a run can open the
/// box with it), named by its Ed25519 public key.
fn recipient() -> Keypair {
    Keypair::new_from_array([0x5e; 32])
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn bearer(text: &[u8]) -> std::ops::Range<usize> {
    let at = text.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    at..at + 32
}

fn query(member: &'static [u8], kind: u8) -> Query {
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(member)], kind, 1 << 20, true).unwrap()
}

/// What a request of a policy is: the text sent, what of it is private and the queries. One per policy the table has, refused ones included (their
/// `CreateRequest` is well-formed, so the program refuses the policy and nothing else).
struct Fixture {
    text: Vec<u8>,
    private: Vec<std::ops::Range<usize>>,
    queries: Vec<Query>,
}

fn fixture(r: &Request) -> Fixture {
    let (text, private) = match (r.mode, r.shape) {
        (policy::Mode::Pool, _) => (POOL_REQUEST.to_vec(), vec![]),
        (policy::Mode::SelfProving, policy::Shape::Joint) => (REQUEST.to_vec(), vec![bearer(REQUEST)]),
        // A tail: the credential on the line after the request line (the computation's part ends
        // with it), then a private body after a client `KeyUpdate`, the prover's alone.
        (policy::Mode::SelfProving, policy::Shape::ProverTail) => {
            let body = support::server::large_body(TAIL_BODY);
            let mut text = format!(
                "POST /v1/price?symbol=DREGG HTTP/1.1\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nHost: notary.test\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            let head = text.len();
            text.extend_from_slice(&body);
            let private = vec![bearer(&text), head..text.len()];
            (text, private)
        }
    };
    Fixture { text, private, queries: vec![query(b"price", TYPE_NUMBER)] }
}

/// How much of a request the computation encrypts, as the prover's client sets it
/// (`pqtlsn-cli`'s `notarize`): all of a joint request, up to the private body before a
/// prover-held tail.
fn head_len(f: &Fixture, split: table::Split) -> usize {
    match policy::shape_of(split) {
        Some(policy::Shape::ProverTail) => f.private.last().map_or(f.text.len(), |r| r.start) + 1,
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
    JortsKey::generate([4; 32], [5; 20], 10)
}
fn seat_link() -> pqtlsn_crypto::mldsa::SigningKey {
    pqtlsn_crypto::mldsa::SigningKey::from_seed(&[7; 32])
}

/// The chain: the program in LiteSVM with a seat, a requester, a pool prover and their DREGG
/// accounts. One per combination.
struct World {
    svm: Svm,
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
    /// Every instruction's data sent, for the runs that assert a secret was never posted.
    tx_data: Vec<Vec<u8>>,
    /// The log lines of the last transaction that landed.
    logs: Vec<String>,
    /// Why the last chain call of the session failed, for the report.
    errors: Vec<String>,
}

fn token_acct(svm: &mut Svm, owner: &Address, amount: u64) -> Address {
    let a = unique();
    svm.set_account(a, common::account(&TOKEN_2022, 10_000_000, token::account(&DREGG_MINT_MAINNET, owner, amount))).unwrap();
    a
}

impl World {
    fn new(v1: bool) -> Self {
        let mut svm = Svm(LiteSVM::new());
        let program = [0x9d; 32];
        let so = so_path();
        svm.add_program_from_file(program, &so).unwrap_or_else(|e| panic!("load the SBF program {}: {e:?}", so.display()));
        // The statement's time is the session's wall clock; the program takes it within 300 s of
        // the chain's.
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        svm.set_sysvar(&clock);
        let mint = DREGG_MINT_MAINNET;
        svm.set_account(mint, common::account(&TOKEN_2022, 10_000_000, token::mint(&mint, 10_000_000_000))).unwrap();
        let (payer, requester, prover, seat_owner) = (Keypair::new(), Keypair::new(), Keypair::new(), Keypair::new());
        for k in [&payer, &requester, &prover, &seat_owner] {
            svm.airdrop(&k.pubkey(), 10_000_000_000_000).unwrap();
        }
        let requester_token = token_acct(&mut svm, &requester.pubkey(), FUNDED);
        let prover_token = token_acct(&mut svm, &prover.pubkey(), FUNDED);
        let seat_token = token_acct(&mut svm, &seat_owner.pubkey(), 0);
        let builder = pqtlsn_sol_wire::base58_32(rq::BUILDER_OWNER_MAINNET.as_bytes());
        let ix = Ix::new(program, mint, builder);
        let builder_token = ix.builder_token();
        svm.set_account(builder_token, common::account(&TOKEN_2022, 10_000_000, token::associated_account(&mint, &builder, 0))).unwrap();
        let (pk, link) = (seat_jorts().public_key(), pqtlsn_sol_seat::chain::link_key_hash(&seat_link().public_key()));
        let seat = ix.pdas.seat(&seat_owner.pubkey(), &GENESIS, &pk, 10, 1_000_000, &link);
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
            tx_data: Vec::new(),
            logs: Vec::new(),
            errors: Vec::new(),
        };
        let o = w.seat_owner.insecure_clone();
        let create = w.ix.create_seat(o.pubkey(), &GENESIS, &pk, 10, 1_000_000, &link);
        w.send("create_seat", &[create], &o, &[]).unwrap();
        w.sent.clear();
        w
    }

    /// Send `ixs` as one transaction in the world's format, `payer` paying.
    fn send(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<(), String> {
        self.svm.expire_blockhash();
        let mut signers: Vec<&Keypair> = vec![payer];
        signers.extend_from_slice(extra);
        let tx = if self.v1 {
            v1_tx(ixs, &signers, self.svm.latest_blockhash()).map_err(|e| format!("{label}: {e}"))?
        } else {
            let [limit, _] = soltx::compute_budget(1_400_000, 0);
            let mut all = vec![limit];
            all.extend_from_slice(ixs);
            legacy_tx(&all, payer, extra, self.svm.latest_blockhash())
        };
        self.sent.push(label.to_string());
        self.tx_data.extend(ixs.iter().map(|i| i.data.clone()));
        self.svm.send_transaction(tx).map(|m| self.logs = m.logs).map_err(|e| format!("{label}: {:?} {}", e.err, e.meta.logs.join("\n")))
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

    /// `CreateRequest` for policy `r` about the server whose leaf key hashes to `spki`; a pool
    /// request's template buffer made and written first ([`Ix::template_upload`]).
    fn create(&mut self, r: &Request, spki: [u8; 32]) -> Result<Address, String> {
        let pool = r.mode == policy::Mode::Pool;
        let f = fixture(r);
        let encoded = pqtlsn_tls::request::encode_template(&pqtlsn_tls::request::redact(&f.text, &f.private), &f.private);
        let query: Vec<u8> = f.queries.iter().flat_map(|q| q.encode()).collect();
        self.nonce += 1;
        let terms = pqtlsn_sol_wire::ix::CreateRequest {
            nonce: self.nonce,
            prover_fee: if pool { PROVER_FEE } else { 0 },
            seat_fee: SEAT_FEE,
            deadline_slot: self.slot() + DEADLINE_IN,
            mode: r.mode as u8,
            shape: r.shape as u8,
            prover_pay: r.prover_pay as u8,
            check: r.check as u8,
            engines: r.engines as u8,
            answer: r.answer as u8,
            recipient: if r.answer == policy::Answer::Sealed { recipient().pubkey() } else { [0; 32] },
            n_requests: 1,
            max_response_records: 0,
            max_response_bytes: 0,
            provers: &[],
            spki_sha256: spki,
            server_name: support::HOST.as_bytes(),
            template: pqtlsn_tls::request::template_digest(&encoded),
            url: b"https://notary.test/v1/price?symbol=DREGG",
            query: &query,
        };
        let q = self.requester.insecure_clone();
        let req = self.ix.pdas.request(&q.pubkey(), terms.nonce);
        let ix = self.ix.create_request(self.payer.pubkey(), q.pubkey(), self.requester_token, &[self.seat], &terms);
        let payer = self.payer.insecure_clone();
        if !pool {
            self.send("create_request", &[ix], &payer, &[&q])?;
            return Ok(req);
        }
        let rent = self.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + encoded.len());
        let kp = |k: &Keypair| soltx::Keypair::from_seed(&k.to_bytes()[..32].try_into().expect("a keypair's seed"));
        let (p, r) = (kp(&payer), kp(&q));
        let v1 = self.v1;
        let fits = |ixs: &[soltx::Instruction]| {
            if v1 {
                soltx::v1(ixs, &[&p, &r], &[0; 32]).is_ok()
            } else {
                let mut all = soltx::compute_budget(soltx::CU_MAX, 0).to_vec();
                all.extend_from_slice(ixs);
                soltx::legacy(&all, &[&p, &r], &[0; 32]).is_ok()
            }
        };
        let plan = self.ix.template_upload(payer.pubkey(), q.pubkey(), req, &encoded, rent, vec![], ix, fits)?;
        let n = plan.len();
        for (i, tx) in plan.iter().enumerate() {
            self.send(if i + 1 == n { "create_request" } else { "write_template" }, tx, &payer, &[&q])?;
        }
        Ok(req)
    }

    /// The key that commits a request of policy `r`: the pool prover (any key may commit a pool
    /// request; its bond, under a check, moves with its commitment) or the requester.
    fn submitter(&self, r: &Request) -> Keypair {
        if r.mode == policy::Mode::SelfProving {
            self.requester.insecure_clone()
        } else {
            self.prover.insecure_clone()
        }
    }

    /// The bond accounts of `submitter`'s commitment of `req`, when the request takes a bond.
    fn bond(&self, req: &Address, submitter: &Address) -> Option<pqtlsn_sol_seat::commit::Bond> {
        let token = if *submitter == self.prover.pubkey() { self.prover_token } else { self.requester_token };
        (rq::bond(&self.data(req)).unwrap_or(0) != 0).then(|| pqtlsn_sol_seat::commit::Bond {
            prover_token: token,
            escrow: self.ix.pdas.escrow(req),
            mint: DREGG_MINT_MAINNET,
        })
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
        Cluster { program_id: self.w.lock().unwrap().program, genesis: GENESIS }
    }
    fn account(&self, address: &[u8; 32]) -> MpcResult<Option<Vec<u8>>> {
        let w = self.w.lock().unwrap();
        Ok(w.svm.get_account(address).filter(|a| raw(&a.owner) == w.program).map(|a| a.data))
    }
    fn owner(&self, address: &[u8; 32]) -> MpcResult<Option<[u8; 32]>> {
        Ok(self.w.lock().unwrap().svm.get_account(address).map(|a| raw(&a.owner)))
    }
    fn slot(&self) -> MpcResult<u64> {
        Ok(self.w.lock().unwrap().slot())
    }
}

impl Committer for Chain {
    /// What the prover's own sender sends (`pqtlsn_sol_seat::commit::upload`: the buffer, the
    /// writes of the seat's endorsement and the records, and the one `Commit`, with the bond under
    /// a check, sized for the world's transaction format), signed and sent here into the SVM,
    /// stage by stage.
    fn commit(&self, s: &Submission<'_>) -> MpcResult<()> {
        let p = self.submitter.lock().unwrap().as_ref().expect("a submitter").insecure_clone();
        let kp = soltx::Keypair::from_seed(&p.to_bytes()[..32].try_into().expect("a keypair's seed"));
        let buf = s.records.concat();
        let mut w = self.w.lock().unwrap();
        let c = Commitment {
            program: w.program,
            submitter: kp.address(),
            request: s.request,
            seat: s.seat,
            statement: s.statement,
            endorsement: s.endorsement,
            records: &buf,
            opening: s.opening,
            bond: w.bond(&s.request, &kp.address()),
        };
        let rent = w.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + s.endorsement.len() + buf.len());
        let v1 = w.v1;
        let fits = |ixs: &[soltx::Instruction]| {
            if v1 {
                soltx::v1(ixs, &[&kp], &[0; 32]).is_ok()
            } else {
                let mut all = soltx::compute_budget(soltx::CU_MAX, 0).to_vec();
                all.extend_from_slice(ixs);
                soltx::legacy(&all, &[&kp], &[0; 32]).is_ok()
            }
        };
        for stage in pqtlsn_sol_seat::commit::upload(&c, true, rent, fits) {
            for tx in stage {
                let label = if tx.iter().any(|i| i.program == w.program && i.data.first() == Some(&pqtlsn_sol_wire::ix::COMMIT)) {
                    "commit"
                } else {
                    "write"
                };
                if let Err(e) = w.send(label, &tx, &p, &[]) {
                    drop(w);
                    return Err(self.fail(e));
                }
            }
        }
        Ok(())
    }
}

impl Releaser for Chain {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], token: &[u8; 32]) -> MpcResult<()> {
        let mut w = self.w.lock().unwrap();
        let ix = w.ix.release(w.payer.pubkey(), *request, w.seat, masked, token);
        let payer = w.payer.insecure_clone();
        let sent = w.send("release", &[ix], &payer, &[]);
        drop(w);
        sent.map_err(|e| self.fail(e))
    }
}

fn group_of(g: table::Group) -> NamedGroup {
    match g {
        table::Group::MlKem768 => NamedGroup::MlKem768,
        table::Group::MlKem1024 => NamedGroup::MlKem1024,
        table::Group::X25519MlKem768 => NamedGroup::X25519MlKem768,
    }
}

fn suite_of(s: table::Suite) -> CipherSuite {
    match s {
        table::Suite::Aes128GcmSha256 => CipherSuite::Aes128GcmSha256,
        table::Suite::Aes256GcmSha384 => CipherSuite::Aes256GcmSha384,
        table::Suite::ChaCha20Poly1305Sha256 => CipherSuite::ChaCha20Poly1305Sha256,
    }
}

/// The session configuration of a combination this binary runs. Its axes are read back through
/// `Config::axes` and compared, so a configuration never runs under another combination's name.
fn config(s: &table::Session, f: &Fixture, context: [u8; 32]) -> Config {
    use pqtlsn_mpc::session::{BindAt, Engine, ResponseCheck};
    let mut cfg = Config::new(group_of(s.group), suite_of(s.suite), SessionMode::TwoParty);
    cfg.bind = if s.bind == table::BindAt::Message { BindAt::Message } else { BindAt::Hello };
    cfg.request_split = pqtlsn_mpc::keyupdate::RequestSplit::from_id(s.split as u8).expect("a split");
    cfg.max_request_len = head_len(f, s.split);
    cfg.engine = match s.engine {
        table::Engine::Authenticated => Engine::Authenticated,
        table::Engine::Asymmetric => Engine::Asymmetric,
        table::Engine::Resumption => Engine::Resumption,
    };
    cfg.release = s.release;
    cfg.response_check = ResponseCheck::from_byte(s.check as u8).unwrap();
    cfg.context = context;
    assert_eq!(cfg.axes(), *s, "the configuration is the combination's");
    cfg
}

/// The harness that carries a supported combination: this binary, or the one named. `None`: none
/// does, which the slow lane reports as a failure.
fn carried(c: &Combination) -> Option<&'static str> {
    let d = &c.deployment;
    if d.seat == policy::SeatKind::Browser {
        // The headless page harness, the seat in a tab: one run per line of its `--list`, which
        // it reads from the same table (`explorer/combos.json`; `seat/run-chain.test.mjs`): the
        // self-proving joint rows; it names the pool rows it leaves.
        return Some("seat/run-chain.mjs");
    }
    if d.transport == policy::Transport::Tcp {
        // The two-process runs on the build boxes (a daemon seat or the attested image over TCP).
        return Some("docs/BUILDING.md, a local run (integrator: end-to-end binaries)");
    }
    // Every policy, under every session, bound at its hello or by a message, both parties in
    // this process.
    (d.seat == policy::SeatKind::Daemon && d.transport == policy::Transport::InProcess).then_some("matrix")
}

/// What a run leaves for the report.
struct Ran {
    answer: Vec<u8>,
    paid: [u64; 3],
}

/// One supported combination, end to end.
fn run(c: &Combination) -> Result<Ran, String> {
    let (r, s) = (c.request, c.session);
    let f = fixture(&r);
    let _g = support::serial();
    let (pki, policy) = support::test_pki();
    let spki = pqtlsn_tls::webpki::leaf_spki_sha256(pki.leaf_der()).ok_or("the test leaf has no key")?;
    let mut w = World::new(c.deployment.tx == policy::TxFormat::V1);
    let req = w.create(&r, spki)?;
    let submitter = w.submitter(&r);
    let seat_address = w.seat;
    let before = [w.balance(&w.prover_token), w.balance(&w.seat_token), w.balance(&w.requester_token)];
    let chain = Arc::new(Chain { w: Mutex::new(w), submitter: Mutex::new(Some(submitter.insecure_clone())) });

    // The session: the table's verdict first, by the functions the parties themselves call.
    let context = session_context(&chain.cluster(), &req, &submitter.pubkey(), &seat_address);
    let mut cfg = config(&s, &f, context);
    // The request's count of requests and response limits, as a prover's client runs them
    // (`Registration::configure`): the seat admits only a session that runs exactly those.
    let account = chain.account(&req).map_err(|e| e.to_string())?.ok_or("no request account")?;
    pqtlsn_sol_seat::chain::Registration::read(&account).ok_or("not a request account")?.configure(&mut cfg);
    cfg.check().map_err(|e| format!("Config::check refused a supported combination: {e}"))?;
    let journal = std::env::temp_dir().join(format!("pqtlsn-matrix-{}-{}.journal", std::process::id(), base58(&unique())));
    // A session bound by a message starts for no request, no server and no check: its bind gives
    // it the three (`pqtlsn_mpc::remote::prepare_prover` clears the same fields).
    let late = s.bind == table::BindAt::Message;
    let (first, served) = if late {
        let mut ahead = cfg;
        (ahead.context, ahead.response_check) = ([0; 32], pqtlsn_mpc::session::ResponseCheck::Off);
        (ahead, pqtlsn_tls::flight::FlightPolicy::web(String::new(), 0))
    } else {
        (cfg, policy.clone())
    };
    let mut session = Session::unprepared(first, served).map_err(|e| e.to_string())?;
    let release_key = Arc::new(JortsSeat::new(seat_jorts(), Some(&journal)).map_err(|e| e.to_string())?);
    session.set_identity(NOTARY, Arc::new(seat_link()));
    let owner = chain.w.lock().unwrap().seat_owner.pubkey();
    let seed: [u8; 32] = submitter.to_bytes()[..32].try_into().expect("a keypair's seed");
    session.parties[PROVER].set_deferred_prover(Arc::new(pqtlsn_sol_seat::chain::ChainProver {
        view: chain.clone(),
        committer: chain.clone(),
        submitter: seed,
        request: req,
        seat: seat_address,
    }));
    session.parties[NOTARY].set_deferred_seat(Arc::new(pqtlsn_sol_seat::chain::ChainSeat {
        kind: c.deployment.seat,
        view: chain.clone(),
        poll: std::time::Duration::from_millis(5),
        releaser: chain.clone(),
        journal: None,
        address: seat_address,
        owner,
        fees: pqtlsn_sol_wire::fees::Floors::NONE,
        release_key,
        prover_accounts: None,
        sessions: pqtlsn_sol_seat::chain::Sessions::default(),
    }));
    if late {
        // As `pqtlsn prove` does while its request confirms: everything that needs no request,
        // the request's first record, then the bind, where the seat admits the request account.
        use pqtlsn_tls::request::{encode_template, redact, template_digest};
        session.prepare_ahead().map_err(|e| format!("prepare ahead: {e}"))?;
        session
            .garble_request(support::HOST, &[pqtlsn_mpc::notarize::Request::new(&f.text, &f.private)])
            .map_err(|e| format!("garble-request: {e}"))?;
        // Creating the request is the client's (a pool request's template buffer writes, then
        // CreateRequest); the prepared session itself sends nothing before its bind.
        if chain.w.lock().unwrap().sent.iter().any(|l| l != "create_request" && l != "write_template") || session.bound() {
            return Err("a prepared session touched the chain or was bound before its bind".into());
        }
        let binding = pqtlsn_mpc::session::Binding {
            context: cfg.context,
            template: template_digest(&encode_template(&redact(&f.text, &f.private), &f.private)),
            release: cfg.release,
            response_check: cfg.response_check,
            max_response_records: cfg.max_response_records,
            max_response_bytes: cfg.max_response_bytes,
            server_name: support::HOST.into(),
        };
        session.bind(&binding, policy).map_err(|e| format!("bind: {e}"))?;
        if session.config().axes() != s || session.config().context != context || !session.bound() {
            return Err("the bound session is not the combination's".into());
        }
    } else {
        session.prepare().map_err(|e| format!("prepare: {e}"))?;
    }
    let (n, seen) = support::run_shaped(
        &mut session,
        pki,
        ServerFault::None,
        ServerShape::Bytes(RESPONSE),
        &[pqtlsn_mpc::notarize::Request::new(&f.text, &f.private)],
    );
    let _ = std::fs::remove_file(&journal);
    let n = n.map_err(|e| format!("the session: {e}; chain: {:?}", chain.w.lock().unwrap().errors))?;
    // The server received the request asked, whoever sealed its tail, after one client
    // `KeyUpdate` under a tail and none otherwise.
    let tail = usize::from(r.shape != policy::Shape::Joint);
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
    let verified = pqtlsn_sol_seat::receipt::verify_on_chain(&receipt, &*chain, &req)
        .map_err(|e| format!("the receipt does not verify against the chain: {e}"))?;
    let digest = pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).ok_or("no statement")?;
    if n.response_plaintext != RESPONSE {
        return Err("the receipt opens another response".into());
    }

    let mut w = chain.w.lock().unwrap();
    let d = w.data(&req);
    if r.answer == policy::Answer::Sealed {
        drop(w);
        return sealed_end(&chain, &req, &r, &n, digest, before);
    }
    // The session ends with the seat's release of the masked secret on-chain (then anyone opens).
    if d[rq::STATE] != rq::RELEASED || d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32] != digest {
        return Err(format!("after the session the request is in state {} (RELEASED expected) or holds another statement", d[rq::STATE]));
    }
    if w.posted("release") != 1 {
        return Err(format!("the session sent {:?}", w.sent));
    }
    let _ = verified;
    // Retiring the seat does not un-accept its answer: the receipt is pinned to the key the
    // request recorded at `Commit`, never to the seat's account (owner ruling, 2026-12-12).
    let o = w.seat_owner.insecure_clone();
    let close = w.ix.close_seat(o.pubkey(), w.seat);
    w.send("close_seat", &[close], &o, &[])?;
    drop(w);
    pqtlsn_sol_seat::receipt::verify_on_chain(&receipt, &*chain, &req)
        .map_err(|e| format!("the receipt does not verify after its seat closed: {e}"))?;
    let mut w = chain.w.lock().unwrap();
    // Anyone opens.
    let payer = w.payer.insecure_clone();
    for _ in 0..64 {
        let d = w.data(&req);
        if d[rq::STATE] != rq::RELEASED {
            break;
        }
        let buffer: Address = d[rq::BUFFER..rq::BUFFER + 32].try_into().unwrap();
        let open = w.ix.open(payer.pubkey(), req, &d, buffer, pqtlsn_sol_client::open_budget(d[rq::SUITE], usize::from(d[rq::N_QUERIES])));
        w.send("open", &[open], &payer, &[])?;
    }
    // The consumer's read: a FULFILLED request of this program, the policy it asked for, the
    // server and template it pinned, the seat it named, the value.
    let d = w.data(&req);
    let a = account::answer(&d).ok_or_else(|| {
        format!("no answer: state {} code {}", d[rq::STATE], u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()))
    })?;
    let asked = Request::read(&d).ok_or("the account's policy does not read back")?;
    if asked != r || a.seat != w.seat || a.requester != w.requester.pubkey() || a.engine != s.engine as u8 {
        return Err(format!("the answer is not to the request asked: {asked:?}, engine {}", a.engine));
    }
    if a.value != PRICE || a.kind != TYPE_NUMBER {
        return Err(format!("the answer is {:?}", String::from_utf8_lossy(a.value)));
    }
    let answer = a.value.to_vec();
    // Settle: the seat for its release, the prover by the request's rule (FULFILLED always pays).
    let settle = w.ix.settle(req, w.seat, w.prover_token, w.requester_token, w.seat_token);
    w.send("settle", &[settle], &payer, &[])?;
    let settled = request_events(&w.logs);
    let after = [w.balance(&w.prover_token), w.balance(&w.seat_token), w.balance(&w.requester_token)];
    let pool = r.mode == policy::Mode::Pool;
    let paid = [after[0] - before[0], after[1] - before[1], after[2].saturating_sub(before[2])];
    // A pool prover's bond (under a check) moved in with its commitment and is back: its net is
    // the fee.
    if paid[0] != if pool { PROVER_FEE } else { 0 } || paid[1] != SEAT_FEE {
        return Err(format!("settlement paid prover {} seat {}", paid[0], paid[1]));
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
    drop(w);
    // With the request closed (and its seat), the receipt verifies from the request's ledger
    // alone: the Settle's pqtlsn/request event records the commitment and the seat's link key.
    let [body] = &settled[..] else { return Err(format!("the Settle logged {} request events", settled.len())) };
    let committed = pqtlsn_sol_seat::receipt::Committed::of_event(body, &req).ok_or("the Settle's event is not this request's")?;
    pqtlsn_sol_seat::receipt::verify_committed(&receipt, &chain.cluster(), &req, &committed)
        .map_err(|e| format!("the receipt does not verify from the event after the request closed: {e}"))?;
    let mut other = committed;
    other.seat_link_key[0] ^= 1;
    if pqtlsn_sol_seat::receipt::verify_committed(&receipt, &chain.cluster(), &req, &other).is_ok() {
        return Err("the receipt verifies against an event naming another seat link key".into());
    }
    Ok(Ran { answer, paid })
}

/// The `pqtlsn/request` event bodies (`account::event::REQUEST_TAG`) in a transaction's log lines.
fn request_events(logs: &[String]) -> Vec<Vec<u8>> {
    logs.iter()
        .filter_map(|l| l.strip_prefix("Program data: "))
        .filter_map(|l| match &l.split(' ').map(|p| pqtlsn_crypto::base64_decode(p.as_bytes())).collect::<Vec<_>>()[..] {
            [Some(tag), Some(body)] if tag.as_slice() == account::event::REQUEST_TAG => Some(body.clone()),
            _ => None,
        })
        .collect()
}

/// The rest of a sealed request's run, after its session: the seat's release concluded it SEALED
/// (no `Open`), no consumer reads an answer, the recipient's key opens the sealed pad and nobody
/// else's, the pad xor the released masked secret opens the SATS commitment to the secret the
/// response opens under, the pad and the secret are in no account and no transaction, `Settle`
/// pays the seat at once, and the closes.
fn sealed_end(chain: &Arc<Chain>, req: &Address, r: &Request, n: &pqtlsn_mpc::Notarized, digest: [u8; 32], before: [u64; 3]) -> Result<Ran, String> {
    let mut w = chain.w.lock().unwrap();
    let d = w.data(req);
    if d[rq::STATE] != rq::SEALED || d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32] != digest {
        return Err(format!("after the session the request is in state {} (SEALED expected) or holds another statement", d[rq::STATE]));
    }
    if w.posted("release") != 1 || w.posted("open") != 0 {
        return Err(format!("the session sent {:?}", w.sent));
    }
    if account::answer(&d).is_some() {
        return Err("a consumer reads an answer from a sealed request".into());
    }
    let arr = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().unwrap() };
    let instance = u64::from_le_bytes(d[rq::CREATED_SLOT..rq::CREATED_SLOT + 8].try_into().unwrap());
    let boxed = &d[rq::SEALED_PAD..rq::SEALED_PAD + rq::SEALED_PAD_LEN];
    let open_with = |seed: &[u8; 32]| pqtlsn_sol_seat::chain::open_sealed_pad(&w.program, req, instance, seed, &arr(rq::STATEMENT_DIGEST), boxed);
    let seed = |k: &Keypair| -> [u8; 32] { k.to_bytes()[..32].try_into().unwrap() };
    let pad = open_with(&seed(&recipient())).ok_or("the recipient does not open the sealed pad")?;
    for other in [&w.requester, &w.payer, &w.seat_owner] {
        if open_with(&seed(other)).is_some() {
            return Err("another key opens the sealed pad".into());
        }
    }
    let secret = pqtlsn_sol_wire::release::open(&pqtlsn_crypto::keccak::Keccak256, &arr(rq::MASKED), &pad, &arr(rq::SATS_COMMIT))
        .ok_or("the sealed pad xor the released masked secret does not open the SATS commitment")?;
    if secret[..] != n.release.server_application_traffic_secret[..] {
        return Err("the unsealed secret is not the session's".into());
    }
    let buffer: Address = arr(rq::BUFFER);
    let records = w.data(&buffer);
    for (what, bytes) in [("request account", &d), ("buffer", &records)] {
        if contains(bytes, &pad) || contains(bytes, &secret) {
            return Err(format!("the pad or the secret is in the {what}"));
        }
    }
    if w.tx_data.iter().any(|t| contains(t, &pad) || contains(t, &secret)) {
        return Err("the pad or the secret is in a transaction".into());
    }
    let payer = w.payer.insecure_clone();
    let settle = w.ix.settle(*req, w.seat, w.prover_token, w.requester_token, w.seat_token);
    w.send("settle", &[settle], &payer, &[])?;
    let after = [w.balance(&w.prover_token), w.balance(&w.seat_token), w.balance(&w.requester_token)];
    let paid = [after[0] - before[0], after[1] - before[1], after[2].saturating_sub(before[2])];
    if paid[0] != 0 || paid[1] != SEAT_FEE || w.balance(&w.builder_token) != rq::builder_share(SEAT_FEE) {
        return Err(format!("settlement paid prover {} seat {}", paid[0], paid[1]));
    }
    let q = w.requester.insecure_clone();
    let d = w.data(req);
    let close = w.ix.close_settled(q.pubkey(), *req, &d, w.requester_token).ok_or("no close")?;
    w.send("close", &close, &q, &[])?;
    if !w.data(req).is_empty() {
        return Err("the request account is still there after its close".into());
    }
    let _ = r;
    Ok(Ran { answer: b"(sealed)".to_vec(), paid })
}

/// One refused combination: refused where the table says, by the function that party calls, with
/// the table's message, and nothing spent.
fn refuse(chain: &Arc<Chain>, c: &Combination, rule: Refusal) -> Result<&'static str, String> {
    let r = c.request;
    match rule.at() {
        // The program at `CreateRequest`: the transaction fails and nothing is funded.
        policy::At::Create => {
            let mut w = chain.w.lock().unwrap();
            let before = w.balance(&w.requester_token);
            // The program's code for the refusal: a rule about who proves (a pool request's shape,
            // engines or sealed answer) is `MODE` (24), any other rule about the policy `POLICY`
            // (26); the fixture's request is well-formed, so any other error is another refusal
            // than the table's.
            let code = match rule {
                Refusal::Sol(Rule::SelfPaysNoProver | Rule::PoolTail | Rule::PoolAnyEngine | Rule::PoolSealed) => 24,
                _ => 26,
            };
            match w.create(&r, [0x5a; 32]) {
                Ok(_) => Err("CreateRequest took it".into()),
                Err(_) if w.balance(&w.requester_token) != before => Err("refused, but the requester's tokens moved".into()),
                Err(e) if !e.contains(&format!("Custom({code})")) => Err(format!("refused for another reason than Custom({code}): {e}")),
                Err(_) => Ok("the program, CreateRequest"),
            }
        }
        policy::At::Hello => {
            // A deployment the table refuses has no session to start: the verdict is the table's.
            if policy::serve(&r, &c.session).is_ok() {
                return if policy::deploy(&c.session, &c.deployment) == Err(rule) {
                    Ok("the table (no party runs it)")
                } else {
                    Err("another verdict".into())
                };
            }
            // The session by itself: both parties' `Config::check`, before a link exists.
            if table::session(&c.session).err().map(Refusal::Notary) == Some(rule) {
                let mut cfg = Config::new(group_of(c.session.group), suite_of(c.session.suite), SessionMode::TwoParty);
                apply(&mut cfg, &c.session);
                if cfg.axes() != c.session {
                    return Ok("the table (not a configuration this binary can express)");
                }
                return match cfg.check() {
                    Err(why) if why == rule.why() => Ok("Config::check, both parties"),
                    other => Err(format!("Config::check says {other:?}")),
                };
            }
            // The session for the request: the seat's admission (`ChainSeat::admit`, the
            // `DeferredSeat` a hello or a bind calls), reading the real account, before any work;
            // no transaction is sent and no Jorts leaf is spent.
            let (req, owner, submitter, seat_address) = {
                let mut w = chain.w.lock().unwrap();
                let req = w.create(&r, [0x5a; 32])?;
                let p = w.submitter(&r);
                w.sent.clear();
                (req, w.seat_owner.pubkey(), p, w.seat)
            };
            let mut cfg = Config::new(group_of(c.session.group), suite_of(c.session.suite), SessionMode::TwoParty);
            apply(&mut cfg, &c.session);
            cfg.context = session_context(&chain.cluster(), &req, &submitter.pubkey(), &seat_address);
            let seat = pqtlsn_sol_seat::chain::ChainSeat {
                kind: c.deployment.seat,
                view: chain.clone(),
                poll: std::time::Duration::from_millis(5),
                releaser: chain.clone(),
                journal: None,
                address: seat_address,
                owner,
                fees: pqtlsn_sol_wire::fees::Floors::NONE,
                release_key: Arc::new(JortsSeat::new(seat_jorts(), None).map_err(|e| e.to_string())?),
                prover_accounts: None,
                sessions: pqtlsn_sol_seat::chain::Sessions::default(),
            };
            let sid = [0x51; 32];
            let seed: [u8; 32] = submitter.to_bytes()[..32].try_into().expect("a keypair's seed");
            let proof =
                pqtlsn_sol_wire::context::Admission { request: req, submitter: submitter.pubkey(), submitter_sig: submitter_proof(&seed, &sid) }
                    .to_bytes();
            let link = seat_link().public_key();
            let admitted = pqtlsn_mpc::release::DeferredSeat::admit(
                &seat,
                &pqtlsn_mpc::release::Admission { cfg: &cfg, sid: &sid, prover_key: &[0; 32], seat_key: &link, proof: &proof },
            );
            let sent = chain.w.lock().unwrap().sent.len();
            match admitted {
                Err(v) if v.name == rule.name() && v.why == rule.why() && sent == 0 => Ok("the seat's admission (ChainSeat::admit)"),
                Err(v) => Err(format!("the seat refused with {} ({sent} transactions sent)", v.name)),
                Ok(_) => Err("the seat admitted it".into()),
            }
        }
    }
}

/// The program's backstop for a session the table refuses for request `c.request`: the statement
/// such a session would sign, for a real open request and under its context, is refused at
/// `Commit` (a kind other than 2 by its length; `STATEMENT`, 3: a shape that could not have run;
/// `POLICY`, 26; `ENGINE`, 37: an engine the request does not allow), and the request stays open
/// with no buffer. `None` when the statement cannot show the refusal
/// (when the session was bound, a check the session did not run): those the hello alone refuses,
/// as the table says.
fn backstop(chain: &Arc<Chain>, c: &Combination) -> Result<Option<&'static str>, String> {
    use pqtlsn_wire::statement::{Core, NotaryPosition, Release, Resumed, Shared, Statement};
    let (r, s) = (c.request, c.session);
    let (seats, threshold) = if s.parties == table::Parties::TwoParty { (1, 1) } else { (3, 2) };
    let statement = |core: Core| {
        if s.engine == table::Engine::Resumption {
            Statement::Resumed(Resumed { core, position: NotaryPosition::OffPath, resp_commit: [0x57; 32] })
        } else {
            Statement::Shared(Shared {
                core,
                engine: s.engine as u8,
                binding: s.binding as u8,
                split: s.split as u8,
                seats,
                threshold,
                transcript_id: [0x52; 32],
                release: match s.release {
                    table::Release::Deferred => Release::Deferred { pad_commit: [0x55; 32] },
                    table::Release::Sealed => Release::Sealed { masked_commit: [0x55; 32] },
                    table::Release::Relayed => Release::Relayed { resp_commit: [0x57; 32] },
                },
            })
        }
    };
    let mut core = Core {
        sid: [0x51; 32],
        context: [0; 32],
        time_unix: 0,
        group: s.group.id(),
        suite: s.suite.id(),
        server_id: [0; 32],
        template: [0; 32],
        req_commit: [0x54; 32],
        sats_commit: [0x53; 32],
        seat_keys: [0x56; 32],
        share_root: [0; 32],
    };
    let shown = table::Session::of_statement(&statement(core), r.check).ok_or("an axis value without a statement byte")?;
    if policy::serve(&r, &shown).is_ok() {
        return Ok(None);
    }
    let cluster = chain.cluster();
    let mut w = chain.w.lock().unwrap();
    let req = w.create(&r, [0x5a; 32])?;
    let p = w.submitter(&r);
    let d = w.data(&req);
    let at = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().unwrap() };
    core.context = session_context(&cluster, &req, &p.pubkey(), &w.seat);
    core.server_id = at(rq::SERVER_ID);
    core.template = at(rq::TEMPLATE);
    core.time_unix = w.svm.get_sysvar::<solana_clock::Clock>().unix_timestamp as u64;
    let st = statement(core).to_bytes();
    let endorsement = [0u8; pqtlsn_sol_wire::release::ENDORSEMENT_LEN];
    let rent = w.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + endorsement.len() + 64);
    let c = Commitment {
        program: w.program,
        submitter: p.pubkey(),
        request: req,
        seat: w.seat,
        statement: &st,
        endorsement: &endorsement,
        records: &[0; 64],
        opening: if r.answer == policy::Answer::Sealed {
            pqtlsn_sol_seat::commit::Opening::Sealed { sealed_pad: [0; rq::SEALED_PAD_LEN] }
        } else {
            pqtlsn_sol_seat::commit::Opening::Posted { pad: [0; 32], salt: [0; 32] }
        },
        bond: w.bond(&req, &p.pubkey()),
    };
    let mut ixs = c.create_buffer(rent).to_vec();
    ixs.push(c.commit());
    let sent = w.send("commit", &ixs, &p, &[]);
    let d = w.data(&req);
    let untouched = d[rq::STATE] == rq::OPEN && d[rq::BUFFER_LEN..rq::BUFFER_LEN + 4] == [0; 4];
    // A statement of another kind than 2 has another length than the one `Commit` carries (a
    // resumed one, kind 3): the instruction itself does not parse.
    let other_length = st.len() != pqtlsn_wire::statement::SHARED_LEN;
    match sent {
        Ok(()) => Err("Commit took the statement of a session the table refuses".into()),
        Err(_) if !untouched => Err("Commit refused it and the request changed".into()),
        Err(e) if other_length && e.contains("InvalidInstructionData") => Ok(Some("and the program at Commit (its length)")),
        Err(e) if !other_length && (e.contains("Custom(3)") || e.contains("Custom(26)") || e.contains("Custom(37)")) => {
            Ok(Some("and the program at Commit"))
        }
        Err(e) => Err(format!("Commit refused it for another reason than its statement or policy: {e}")),
    }
}

/// Set on `cfg` every axis of `s` a two-party configuration has.
fn apply(cfg: &mut Config, s: &table::Session) {
    use pqtlsn_mpc::keyupdate::RequestSplit;
    use pqtlsn_mpc::session::{BindAt, Engine, ResponseCheck};
    cfg.suite = suite_of(s.suite);
    cfg.engine = match s.engine {
        table::Engine::Authenticated => Engine::Authenticated,
        table::Engine::Asymmetric => Engine::Asymmetric,
        table::Engine::Resumption => Engine::Resumption,
    };
    cfg.mode = if s.parties == table::Parties::Quorum { SessionMode::Quorum { seats: 3, threshold: 2 } } else { SessionMode::TwoParty };
    cfg.request_split = RequestSplit::from_id(s.split as u8).expect("a split");
    cfg.wire_seat = (s.binding == table::Binding::Seat).then_some(1);
    cfg.release = s.release;
    cfg.response_check = ResponseCheck::from_byte(s.check as u8).unwrap();
    cfg.bind = if s.bind == table::BindAt::Message { BindAt::Message } else { BindAt::Hello };
}

fn name(c: &Combination) -> String {
    let (r, s, d) = (&c.request, &c.session, &c.deployment);
    let r = format!("{}/{}/{}/{}/{}/{}", r.mode.name(), r.shape.name(), r.check.name(), r.prover_pay.name(), r.engines.name(), r.answer.name());
    format!(
        "{r} | {} {} {} {} {} conn={} {} check={} bind={} | {} {} {}",
        s.engine.name(),
        s.suite.name(),
        s.group.name(),
        s.parties.name(),
        s.split.name(),
        s.binding.name(),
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

/// The core subset: every policy the table takes (the joint ones, each tail with
/// and without the ask of the server where the policy's check allows it), under the asymmetric
/// engine where the policy allows it and the authenticated one where it allows only that, the
/// session running exactly the request's check and bound at its hello; the
/// authenticated engine, the other groups and v1 transactions once
/// each; a session that checks more than its request demands; and sessions bound by a message.
fn core() -> Vec<Combination> {
    use policy::{Engine, Engines, TxFormat};
    use table::{BindAt, Group};
    let all = mine();
    let base = |c: &&Combination| c.session.check == c.request.check && c.session.bind == BindAt::Hello;
    let cheapest = |r: &Request| if r.engines == Engines::AuthenticatedOnly { Engine::Authenticated } else { Engine::Asymmetric };
    let mut out: Vec<Combination> = all
        .iter()
        .filter(base)
        .filter(|c| c.session.engine == cheapest(&c.request) && c.session.group == Group::X25519MlKem768 && c.deployment.tx == TxFormat::Legacy)
        .copied()
        .collect();
    let pick = |f: &dyn Fn(&Combination) -> bool| all.iter().filter(base).find(|c| f(c)).copied();
    out.extend(pick(&|c| {
        c.session.engine == Engine::Authenticated && c.session.group == Group::X25519MlKem768 && c.deployment.tx == TxFormat::Legacy
    }));
    out.extend(pick(&|c| c.session.engine == Engine::Asymmetric && c.session.group == Group::MlKem1024 && c.deployment.tx == TxFormat::V1));
    out.extend(pick(&|c| {
        c.session.engine == Engine::Asymmetric && c.session.group == Group::MlKem768 && c.request.check == policy::Check::TagsAndClose
    }));
    // A session may run more than its request demands (`Check::covers`): an unchecked request
    // under a session that checks tags and the close, for a joint request and a tail.
    for shape in [policy::Shape::Joint, policy::Shape::ProverTail] {
        out.extend(pick_any(&all, &|c| {
            let r = c.request;
            (r.mode, r.shape, r.check) == (policy::Mode::SelfProving, shape, policy::Check::Off)
                && (c.session.check, c.session.engine) == (policy::Check::TagsAndClose, Engine::Asymmetric)
                && c.session.bind == BindAt::Hello
                && c.session.group == Group::X25519MlKem768
                && c.deployment.tx == TxFormat::Legacy
        }));
    }
    // A session bound by a message (a prepared session), where a bind could differ from a hello
    // or a stage garbled ahead could be the wrong one: each engine, unchecked and with the check
    // the bind turns on; a prover-held tail.
    use policy::{Check, Shape};
    for (engine, shape, check) in [
        (Engine::Asymmetric, Shape::Joint, Check::Off),
        (Engine::Authenticated, Shape::Joint, Check::Off),
        (Engine::Asymmetric, Shape::Joint, Check::TagsAndClose),
        (Engine::Authenticated, Shape::Joint, Check::TagsAndClose),
        (Engine::Asymmetric, Shape::ProverTail, Check::Off),
    ] {
        let bound_late = pick_any(&all, &|c| {
            let r = c.request;
            (r.mode, r.shape, r.check, r.engines) == (policy::Mode::SelfProving, shape, check, Engines::Any)
                && (c.session.bind, c.session.engine, c.session.check) == (BindAt::Message, engine, check)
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
    let chain = Arc::new(Chain { w: Mutex::new(World::new(false)), submitter: Mutex::new(None) });
    let mut seen: Vec<(Refusal, Request, table::Session, Deployment)> = Vec::new();
    let mut failures = Vec::new();
    for c in list {
        for n in c.neighbours() {
            let Err(rule) = policy::verdict(&n) else { continue };
            let key = (rule, n.request, n.session, n.deployment);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            // Where the table says, and (a session for a request) again by the program at
            // `Commit` whenever the statement shows what the hello refused.
            let refused = refuse(&chain, &n, rule).and_then(|by| {
                let again = if rule.at() == policy::At::Hello { backstop(&chain, &n)? } else { None };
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
                let r = c.request;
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
    assert!(here.iter().all(|c| policy::verdict(c).is_ok()));
    let core = core();
    assert!(core.iter().all(|c| here.contains(c)));
    // Every policy the program takes is run on every push, and each split a tail's policy allows.
    for r in Request::all().filter(|r| policy::request(r).is_ok()) {
        assert!(core.iter().any(|k| k.request == r), "{r:?} is not run on every push");
        for c in here.iter().filter(|c| c.request == r) {
            assert!(core.iter().any(|k| k.request == r && k.session.split == c.session.split), "{r:?} never runs split {:?}", c.session.split);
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
/// carries a date; each policy's request is one the request grammar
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
        let checked = pqtlsn_tls::request::check_request(&template, &f.private, support::HOST).unwrap_or_else(|e| panic!("{r:?}: {e}"));
        let split = match r.shape {
            policy::Shape::Joint => continue,
            policy::Shape::ProverTail => pqtlsn_mpc::keyupdate::RequestSplit::ProverTail { ask_server: false },
        };
        if r.mode == policy::Mode::Pool {
            continue;
        }
        let at = split.split(&template, &f.private, &checked.classes).unwrap_or_else(|e| panic!("{r:?}: {e}"));
        assert_eq!(at + 1, head_len(&f, table::Split::ProverTail), "{r:?}: the computation's part");
        assert!(at < f.text.len() - TAIL_BODY + 1, "{r:?}: the body is the tail");
    }
}
