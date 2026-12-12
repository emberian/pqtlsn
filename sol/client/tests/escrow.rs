//! Conditional payments (`sol/escrow`) in LiteSVM, beside the base program: both built for SBF v3,
//! the escrow reading the base program at `[0x9d; 32]`, where these tests load it (or
//! `SOL_PQTLSN_SO` and `SOL_ESCROW_SO`):
//!
//! ```sh
//! (cd sol/program && cargo-build-sbf --arch v3 -- --ignore-rust-version)
//! (cd sol/escrow && SOL_PQTLSN_BASE_PROGRAM=BcGQUH7bqpdZuDGgUuDFgSAmKw2bjynjj4e29g34JJdz \
//!   cargo-build-sbf --arch v3 --sbf-out-dir ../target/deploy/litesvm -- --ignore-rust-version)
//! ```
//! (`.github/workflows/ci.yml` builds every application program so, into the same directory.)
//! Seats are created by the base program's own `CreateSeat`. Two tests take a request the base
//! program fulfilled itself (a canned TLS session sealed with real ChaCha20-Poly1305, released under
//! the payer's seat's real Jorts Everyday80 key, opened on-chain); the others place FULFILLED request
//! accounts owned by the base program at their request addresses, to reach every step of the
//! lifecycle (docs/ESCROW.md, "The lifecycle") and every refusal with chosen values, seats and dates.

mod common;

use common::*;
use litesvm::LiteSVM;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_escrow::layout::payment as P;
use pqtlsn_escrow::{condition, refuse, row, state, Payment, Propose};
use pqtlsn_sol_client::escrow::EscrowIx;
use pqtlsn_sol_client::{canned, token, Ix, DREGG_MINT_MAINNET, TOKEN_2022};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_seat::commit::{self, Commitment};
use pqtlsn_sol_seat::jorts::JortsKey;
use pqtlsn_sol_seat::soltx;
use pqtlsn_sol_wire::account::{request as rq, seat as st, REQUEST_SEED};
use pqtlsn_wire::digest;
use solana_keypair::Keypair;
use solana_transaction::versioned::VersionedTransaction;
use std::path::PathBuf;

const GENESIS: [u8; 32] = [7; 32];
const NAME: &[u8] = b"api.example.com";
const SPKI: [u8; 32] = [0x5a; 32];
/// Wed, 09 Dec 2026 07:00:00 GMT: the `Date` of the canned response.
const DATE: u64 = 1_796_799_600;
/// The chain clock at the start: 400 s after [`DATE`].
const START_UNIX: i64 = 1_796_800_000;
const NOT_BEFORE: u64 = DATE - 3_600;
const DEADLINE: u64 = DATE + 3_600;
const MAX_SKEW: u32 = 3_600;
/// `deadline + max_skew_s`: a payment with no release refunds after it.
const REFUND_AFTER: u64 = DEADLINE + MAX_SKEW as u64;
const ACCEPT_IN: u64 = 100;
const AMOUNT: u64 = 4_000_000;
const DEPOSIT: u64 = 6_000_000;
const FUNDS: u64 = 100_000_000;
const SEAT_EXPIRY: u64 = 1_000_000;

fn so(var: &str, name: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy").join(name))
}

fn template() -> [u8; 32] {
    let text = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";
    digest::template_digest(&Keccak256, &[&(text.len() as u32).to_be_bytes()[..], text, &0u32.to_be_bytes()].concat())
}

fn price_query() -> Query {
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, true).unwrap()
}

/// The payer's own seat's Jorts key, for the tests whose reading the base program fulfils itself.
fn payer_key() -> JortsKey {
    JortsKey::generate([3; 32], [0x42; 20], 10)
}

/// The platform the attested seats here run on (`appraisal::PLATFORM`).
const ON_PLATFORM: [u8; 32] = [0x7a; 32];

struct World {
    svm: Svm,
    base: Address,
    ix: Ix,
    esc: EscrowIx,
    /// The payer (A) and the payee (B).
    a: Keypair,
    b: Keypair,
    /// The owner of the neutral seats, and a third party who sends what anyone may.
    n: Keypair,
    a_token: Address,
    b_token: Address,
    /// The payer's own seat, and the payee's (which no payment names).
    seat_a: Address,
    seat_b: Address,
    neutral: Vec<Address>,
    /// A seat of a stranger, neither party's nor listed.
    stranger: Address,
    nonce: u64,
    cu: Vec<(String, u64)>,
    /// The appraisal of each attested seat, which `Commit` copies into its requests.
    appraisals: std::collections::HashMap<Address, [u8; pqtlsn_sol_wire::attest::appraisal::LEN]>,
}

fn token_acct(svm: &mut Svm, owner: &Address, amount: u64) -> Address {
    let a = unique();
    svm.set_account(a, account(&TOKEN_2022, 10_000_000, token::account(&DREGG_MINT_MAINNET, owner, amount))).unwrap();
    a
}

/// The legacy transaction `send` sends: a compute-unit limit, then `ixs`, `payer` paying and
/// signing alone.
fn tx(ixs: &[Instruction], payer: &Keypair, blockhash: solana_message::Hash) -> VersionedTransaction {
    let mut all = vec![soltx::compute_budget(1_400_000, 0)[0].clone()];
    all.extend_from_slice(ixs);
    legacy_tx(&all, payer, &[], blockhash)
}

impl World {
    fn new() -> Self {
        let mut svm = Svm(LiteSVM::new());
        let base = [0x9d; 32];
        let esc = [0xe5; 32];
        svm.add_program_from_file(base, so("SOL_PQTLSN_SO", "pqtlsn_sol_program.so")).expect("the base program");
        svm.add_program_from_file(esc, so("SOL_ESCROW_SO", "litesvm/pqtlsn_escrow.so")).expect("the escrow program: see this file's header");
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = START_UNIX;
        svm.set_sysvar(&clock);
        let mint = DREGG_MINT_MAINNET;
        let builder_owner = pqtlsn_sol_wire::base58_32(pqtlsn_sol_wire::account::request::BUILDER_OWNER_MAINNET.as_bytes());
        let ix = Ix::new(base, mint, builder_owner);
        svm.set_account(mint, account(&TOKEN_2022, 10_000_000, token::mint(&mint, 10_000_000_000))).unwrap();
        let img = token::associated_account(&mint, &builder_owner, 0);
        svm.set_account(ix.builder_token(), account(&TOKEN_2022, 10_000_000, img)).unwrap();
        let (a, b, n) = (Keypair::new(), Keypair::new(), Keypair::new());
        for k in [&a, &b, &n] {
            svm.airdrop(&k.pubkey(), 10_000_000_000).unwrap();
        }
        let a_token = token_acct(&mut svm, &a.pubkey(), FUNDS);
        let b_token = token_acct(&mut svm, &b.pubkey(), FUNDS);
        let mut w = World {
            svm,
            base,
            ix,
            esc: EscrowIx { program: esc, mint },
            a,
            b,
            n,
            a_token,
            b_token,
            seat_a: [0; 32],
            seat_b: [0; 32],
            neutral: Vec::new(),
            stranger: [0; 32],
            nonce: 0,
            cu: Vec::new(),
            appraisals: std::collections::HashMap::new(),
        };
        let (a, b, n) = (w.a.insecure_clone(), w.b.insecure_clone(), w.n.insecure_clone());
        w.seat_a = w.seat(&a, &payer_key().public_key());
        w.seat_b = w.seat(&b, &[0x0b; 40]);
        w.neutral = (0..3).map(|k| w.seat(&n, &[0xc0 + k; 40])).collect();
        let s = Keypair::new();
        w.svm.airdrop(&s.pubkey(), 1_000_000_000).unwrap();
        w.stranger = w.seat(&s, &[0x5e; 40]);
        w
    }

    /// A seat of `owner` made by the base program's `CreateSeat`.
    fn seat(&mut self, owner: &Keypair, pk: &[u8; 40]) -> Address {
        self.send("create_seat", &[self.ix.create_seat(owner.pubkey(), &GENESIS, pk, 10, SEAT_EXPIRY, &[0x1c; 32])], owner).unwrap();
        self.ix.pdas.seat(&owner.pubkey(), &GENESIS, pk, 10, SEAT_EXPIRY, &[0x1c; 32])
    }

    fn send(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let tx = tx(ixs, payer, self.svm.latest_blockhash());
        let bytes = wincode::serialize(&tx).unwrap().len();
        assert!(bytes <= 1232, "{label}: {bytes} B");
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                self.cu.push((label.into(), m.compute_units_consumed));
                Ok(m.compute_units_consumed)
            }
            Err(e) => Err(format!("{label}: {:?} {}", e.err, e.meta.logs.join("\n"))),
        }
    }

    /// [`World::send`] as a v1 transaction (up to 4,096 bytes, as devnet and mainnet take): how a
    /// client uploads a response.
    fn send_v1(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let tx = v1_tx(ixs, &[payer], self.svm.latest_blockhash())?;
        let bytes = wincode::serialize(&tx).unwrap().len();
        assert!(bytes <= soltx::V1_MAX, "{label}: {bytes} B");
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                self.cu.push((label.into(), m.compute_units_consumed));
                Ok(m.compute_units_consumed)
            }
            Err(e) => Err(format!("{label}: {:?} {}", e.err, e.meta.logs.join("\n"))),
        }
    }

    /// The chain clock: slot and Unix seconds.
    fn now(&self) -> (u64, u64) {
        let c: solana_clock::Clock = self.svm.get_sysvar();
        (c.slot, c.unix_timestamp as u64)
    }

    /// Move the chain clock to Unix second `t` (the slot along at 400 ms a slot).
    fn warp_to(&mut self, t: u64) {
        let mut c: solana_clock::Clock = self.svm.get_sysvar();
        assert!(t >= c.unix_timestamp as u64, "the clock goes forward");
        c.slot += (t - c.unix_timestamp as u64) * 5 / 2;
        c.unix_timestamp = t as i64;
        self.svm.set_sysvar(&c);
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

    fn lamports(&self, a: &Address) -> u64 {
        self.svm.get_account(a).map_or(0, |a| a.lamports)
    }

    /// The terms of a payment `id` released if `price >= 0.04`, naming the payer's own seat, with
    /// `n_neutral` neutral seats and `q`.
    fn terms<'a>(&self, id: u64, q: u8, n_neutral: u8, query: &'a [u8], keys: &'a [u8]) -> Propose<'a> {
        Propose {
            payee: self.b.pubkey(),
            id,
            amount: AMOUNT,
            payee_deposit: DEPOSIT,
            not_before: NOT_BEFORE,
            deadline: DEADLINE,
            accept_by: self.now().1 + ACCEPT_IN,
            max_skew_s: MAX_SKEW,
            condition: condition::GE,
            q,
            n_neutral,
            own_seat: true,
            name_only: false,
            keys,
            value_kind: TYPE_NUMBER,
            target: b"0.04",
            query_index: 0,
            template: template(),
            name: NAME,
            query,
            images: &[],
            platforms: &[],
            floors: pqtlsn_sol_wire::accept::Floors { max_status: 1, min_tcb_eval: 17, min_tcb_date: 0 },
            provers: &[],
        }
    }

    /// The seats of a payment: the payer's own, then the first `n` neutral ones.
    fn seats(&self, n: usize) -> Vec<Address> {
        [vec![self.seat_a], self.neutral[..n].to_vec()].concat()
    }

    fn propose_with(&mut self, p: &Propose, seats: &[Address]) -> Result<Address, String> {
        let a = self.a.insecure_clone();
        self.send("propose", &[self.esc.propose(a.pubkey(), self.a_token, seats, p)], &a)?;
        Ok(self.esc.payment(&a.pubkey(), &self.b.pubkey(), p.id))
    }

    fn terms_hash(&self, pay: &Address) -> [u8; 32] {
        self.data(pay)[P::TERMS_HASH..P::TERMS_HASH + 32].try_into().unwrap()
    }

    fn accept(&mut self, pay: Address) -> Result<u64, String> {
        let b = self.b.insecure_clone();
        let th = self.terms_hash(&pay);
        self.send("accept", &[self.esc.accept(b.pubkey(), pay, self.b_token, &th)], &b)
    }

    /// An accepted payment `id` naming the payer's seat, with `n` neutral seats and `q`.
    fn active(&mut self, id: u64, q: u8, n: usize) -> Address {
        let (qb, keys) = (price_query().encode(), SPKI);
        let p = self.terms(id, q, n as u8, &qb, &keys);
        let seats = self.seats(n);
        let pay = self.propose_with(&p, &seats).unwrap();
        self.accept(pay).unwrap();
        assert_eq!(self.data(&pay)[P::STATE], state::ACTIVE);
        pay
    }

    /// A FULFILLED request account of the base program, at the request address of a fresh
    /// requester and nonce, answering the payment's question through `seat` with `value` and
    /// `date`; `bend` changes its bytes before it is placed.
    fn reading_with(&mut self, seat: &Address, value: &[u8], date: u64, bend: &dyn Fn(&mut Vec<u8>)) -> Address {
        self.nonce += 1;
        let requester = unique();
        let nonce = self.nonce.to_le_bytes();
        let (addr, bump) = soltx::find_program_address(&[REQUEST_SEED, requester.as_ref(), &nonce], &self.base).unwrap();
        let mut d = vec![0u8; rq::QUERY + rq::QUERY_STRIDE];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::FULFILLED;
        d[rq::BUMP] = bump;
        d[rq::N_QUERIES] = 1;
        d[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce);
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(requester.as_ref());
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(seat.as_ref());
        // The appraisal `Commit` copies (zero for a seat that is not attested).
        if let Some(a) = self.appraisals.get(seat) {
            d[rq::APPRAISAL..rq::APPRAISAL + a.len()].copy_from_slice(a);
        }
        d[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32].copy_from_slice(&SPKI);
        d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&digest::server_id(&Keccak256, NAME, &SPKI).unwrap());
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&template());
        d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
        d[rq::RESULT_KIND] = TYPE_NUMBER;
        d[rq::RESULT_LEN] = value.len() as u8;
        d[rq::RESULT_VALUE..rq::RESULT_VALUE + value.len()].copy_from_slice(value);
        d[rq::QUERY..rq::QUERY + rq::QUERY_SIZE].copy_from_slice(&price_query().encode());
        bend(&mut d);
        let lamports = self.svm.minimum_balance_for_rent_exemption(d.len());
        self.svm.set_account(addr, account(&self.base, lamports, d)).unwrap();
        addr
    }

    fn reading(&mut self, seat: &Address, value: &[u8]) -> Address {
        self.reading_with(seat, value, DATE, &|_| {})
    }

    fn submit(&mut self, pay: Address, req: Address) -> Result<u64, String> {
        let n = self.n.insecure_clone();
        self.send("submit", &[self.esc.submit(n.pubkey(), pay, req)], &n)
    }

    /// A seat nobody lists, attested: TDX, running `image` on [`ON_PLATFORM`] at evaluation
    /// `eval`, under Intel's root (the root of a base program at any id but the test-root one), on
    /// a machine of its own (its address stands for its PPID hash). Its requests carry that
    /// appraisal, as `Commit` copies it (`rq::APPRAISAL`).
    fn attested_seat(&mut self, image: [u8; 32], eval: u32) -> Address {
        use pqtlsn_sol_wire::attest::{appraisal as ap, INTEL_ROOT, MEASUREMENT_VERSION, TEE_TDX};
        let seat = unique();
        let mut a = [0u8; ap::LEN];
        a[ap::TEE] = TEE_TDX;
        a[ap::MEASUREMENT_VERSION] = MEASUREMENT_VERSION;
        a[ap::IMAGE..ap::IMAGE + 32].copy_from_slice(&image);
        a[ap::PLATFORM..ap::PLATFORM + 32].copy_from_slice(&ON_PLATFORM);
        a[ap::ROOT..ap::ROOT + 32].copy_from_slice(&INTEL_ROOT);
        a[ap::TCB_EVAL..ap::TCB_EVAL + 4].copy_from_slice(&eval.to_le_bytes());
        a[ap::PPID_HASH..ap::PPID_HASH + 32].copy_from_slice(&seat);
        self.appraisals.insert(seat, a);
        seat
    }

    /// `Settle` by the third party, paying `to`.
    fn settle_to(&mut self, pay: Address, to: Address) -> Result<u64, String> {
        let n = self.n.insecure_clone();
        self.send("settle", &[self.esc.settle(n.pubkey(), pay, to)], &n)
    }

    /// `Settle` paying whoever the payment's state says: the payee's account if its readings release
    /// it, the payer's otherwise.
    fn settle(&mut self, pay: Address) -> Result<u64, String> {
        let d = self.data(&pay);
        let release = Payment::read(&d).is_some_and(|k| pqtlsn_escrow::released(k.evidence(), d[P::N_ATT], d[P::Q]).is_some());
        let to = if release { self.b_token } else { self.a_token };
        self.settle_to(pay, to)
    }

    /// Settle once the refund time has passed, refused before it.
    fn settle_late(&mut self, pay: Address) -> Result<u64, String> {
        self.warp_to(REFUND_AFTER);
        assert!(custom(&self.settle(pay).unwrap_err(), refuse::STATE), "refunded before deadline + skew");
        self.warp_to(REFUND_AFTER + 1);
        self.settle(pay)
    }

    /// A self-proving request of the payee's naming the payer's own seat, with the payment's
    /// question, which the base program fulfils itself: a canned TLS session (real
    /// ChaCha20-Poly1305 records, saying 0.0421, dated [`DATE`]) endorsed and released under the
    /// payer's seat's real Jorts key, committed by `prover` in the transactions `commit::upload`
    /// plans, and released with its first `Open` in one transaction (as a seat sends it), which
    /// opens it whole. Returns the FULFILLED request.
    fn payer_seat_reading(&mut self, prover: &Keypair, prover_token: Address, nonce: u64) -> Address {
        let n = self.n.insecure_clone();
        let q = price_query().encode();
        let slot = self.now().0;
        let terms = pqtlsn_sol_wire::ix::CreateRequest {
            nonce,
            prover_fee: 0,
            seat_fee: 100_000,
            deadline_slot: slot + 500,
            mode: rq::MODE_SELF,
            shape: rq::SHAPE_JOINT,
            prover_pay: rq::PAY_ON_ANSWER,
            check: 0,
            engines: rq::ENGINES_ANY,
            answer: 0,
            recipient: [0; 32],
            n_requests: 1,
            max_response_records: 0,
            max_response_bytes: 0,
            provers: &[],
            spki_sha256: SPKI,
            server_name: NAME,
            template: template(),
            url: b"https://api.example.com/v1/price?symbol=DREGG",
            query: &q,
        };
        self.send("create_request", &[self.ix.create_request(prover.pubkey(), prover.pubkey(), prover_token, &[self.seat_a], &terms)], prover)
            .unwrap();
        let req = self.ix.pdas.request(&prover.pubkey(), nonce);
        let body = "{\"data\":{\"symbol\":\"DREGG\",\"price\":0.0421}}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let sats = [0x3c; 32];
        let ctx = canned::Context {
            program_id: self.base,
            genesis: GENESIS,
            request_account: req,
            submitter: prover.pubkey(),
            seat: self.seat_a,
            server_id: digest::server_id(&Keccak256, NAME, &SPKI).unwrap(),
            template: template(),
            time_unix: self.now().1,
        };
        let s = canned::session(&ctx, sats, [0x3c; 32], canned::records(&canned::Spec::new(resp.as_bytes()), &sats));
        let buf = s.buffer();
        // The payer's seat endorsed the session: its Jorts signature over this instance of the
        // request, the statement, the records, its release lock and its commit-by slot.
        let d = self.data(&req);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        let commit_by = (self.now().0 + pqtlsn_sol_seat::chain::commit_window(buf.len())).min(at(rq::DEADLINE_SLOT));
        let e = s.endorsement(self.base, req, at(rq::CREATED_SLOT), 0, self.seat_a, commit_by);
        // A leaf of its own for each request.
        let endorsement = e.in_buffer(&payer_key().sign(nonce as u32 % 1_000, &e.digest(&Keccak256), &[5; 20]).unwrap()).unwrap();
        let rent = self.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + endorsement.len() + buf.len());
        let statement = s.statement_bytes();
        let c = Commitment {
            program: self.base,
            submitter: prover.pubkey(),
            request: req,
            seat: self.seat_a,
            statement: &statement,
            endorsement: &endorsement,
            records: &buf,
            opening: pqtlsn_sol_seat::commit::Opening::Posted { pad: s.pad, salt: s.salt },
            bond: None,
        };
        // The buffer, the writes and `Commit`, in the v1 transactions a client sends on a v1 cluster:
        // one, for a response this small.
        let blockhash = self.svm.latest_blockhash();
        let fits = |ixs: &[Instruction]| v1_tx(ixs, &[prover], blockhash).is_ok_and(|t| wincode::serialize(&t).unwrap().len() <= soltx::V1_MAX);
        for stage in commit::upload(&c, true, rent, fits) {
            for ixs in stage {
                self.send_v1("upload", &ixs, prover).unwrap();
            }
        }
        // The payer's seat releases with the token its endorsement locked, and the first `Open`
        // rides along.
        let both = self.ix.release_and_open(n.pubkey(), req, self.seat_a, &s.masked(), &s.token, &self.data(&req)).expect("committed");
        self.send("release+open", &both, &n).unwrap();
        assert_eq!(self.data(&req)[rq::STATE], rq::FULFILLED);
        req
    }

    /// (state, row) of a payment.
    fn row(&self, pay: &Address) -> (u8, u8) {
        let d = self.data(pay);
        (d[P::STATE], d[P::ROW])
    }
}

fn custom(e: &str, code: u32) -> bool {
    e.contains(&format!("Custom({code})"))
}

/// Who ended with what: (the payer's change, the payee's change) over a payment, in DREGG base
/// units.
fn paid(w: &World, before: (u64, u64)) -> (i64, i64) {
    (w.balance(&w.a_token) as i64 - before.0 as i64, w.balance(&w.b_token) as i64 - before.1 as i64)
}

/// A release: the payer paid the amount, the payee's deposit came back.
const RELEASED: (i64, i64) = (-(AMOUNT as i64), AMOUNT as i64);
/// A refund: the amount came back, and the payee's deposit went to the payer.
const REFUNDED: (i64, i64) = (DEPOSIT as i64, -(DEPOSIT as i64));

/// L5 (and L4's honest path): every row, with its payment. A release comes as soon as the readings
/// hold, whenever; a refund only after the deadline and the skew after it.
#[test]
fn every_row_releases_or_refunds_as_written() {
    // (label, q, readings by seat (0: the payer's own, 1 + k: neutral k), expected (state, row), payment)
    type Case<'a> = (&'a str, u8, &'a [usize], (u8, u8), (i64, i64));
    let cases: [Case; 5] = [
        ("row 1: the payer's own seat read the condition met", 3, &[0], (state::RELEASED, row::PAYER_SEAT), RELEASED),
        ("row 2: q = 2 neutral seats", 2, &[1, 3], (state::RELEASED, row::NEUTRAL), RELEASED),
        ("row 2: one neutral seat at q = 1", 1, &[2], (state::RELEASED, row::NEUTRAL), RELEASED),
        ("row 3: fewer neutral seats than q", 2, &[1], (state::REFUNDED, row::DEADLINE), REFUNDED),
        ("row 3: no reading by the deadline", 1, &[], (state::REFUNDED, row::DEADLINE), REFUNDED),
    ];
    for (label, q, readings, want, pay) in cases {
        let mut w = World::new();
        let before = (w.balance(&w.a_token), w.balance(&w.b_token));
        let p = w.active(1, q, 3);
        for &j in readings {
            let seat = w.seats(3)[j];
            let r = w.reading(&seat, b"0.0421");
            w.submit(p, r).unwrap_or_else(|e| panic!("{label}: {e}"));
        }
        if want.0 == state::RELEASED {
            // At once: the clock has not moved past the reading.
            w.settle(p).unwrap_or_else(|e| panic!("{label}: {e}"));
        } else {
            w.settle_late(p).unwrap_or_else(|e| panic!("{label}: {e}"));
        }
        assert_eq!(w.row(&p), want, "{label}");
        assert_eq!(paid(&w, before), pay, "{label}");
        assert_eq!(w.balance(&w.esc.vault(&p)), 0, "{label}: the vault is empty");
        assert!(custom(&w.settle(p).unwrap_err(), refuse::STATE), "{label}: settled twice");
        let n0 = w.neutral[0];
        let r = w.reading_with(&n0, b"0.0421", w.now().1.min(DEADLINE), &|_| {});
        assert!(w.submit(p, r).is_err(), "{label}: a reading after settlement");
    }
}

/// L6: the payer releases now, the payee refunds now; nobody else concedes, and a settled payment
/// is conceded no more.
#[test]
fn either_party_concedes_to_the_other() {
    for (id, payer_concedes) in [(100u64, true), (101, false)] {
        let mut w = World::new();
        let before = (w.balance(&w.a_token), w.balance(&w.b_token));
        let p = w.active(id, 1, 1);
        let (party, to) = if payer_concedes { (w.a.insecure_clone(), w.b_token) } else { (w.b.insecure_clone(), w.a_token) };
        let n = w.n.insecure_clone();
        assert!(custom(&w.send("concede", &[w.esc.concede(n.pubkey(), p, to)], &n).unwrap_err(), refuse::PARTY), "a third party");
        let wrong = if payer_concedes { w.a_token } else { w.b_token };
        assert!(w.send("concede", &[w.esc.concede(party.pubkey(), p, wrong)], &party).is_err(), "to the conceding party's own account");
        w.send("concede", &[w.esc.concede(party.pubkey(), p, to)], &party).unwrap();
        assert_eq!(w.row(&p), (if payer_concedes { state::RELEASED } else { state::REFUNDED }, row::CONCEDED));
        assert_eq!(paid(&w, before), if payer_concedes { RELEASED } else { REFUNDED });
        assert!(custom(&w.send("concede", &[w.esc.concede(party.pubkey(), p, to)], &party).unwrap_err(), refuse::STATE), "twice");
        assert!(w.settle_late(p).is_err(), "nothing left to settle");
    }
    // Before acceptance nobody concedes: the payer cancels after accept_by instead.
    let mut w = World::new();
    let (qb, keys) = (price_query().encode(), SPKI);
    let p = w.terms(102, 1, 1, &qb, &keys);
    let seats = w.seats(1);
    let p = w.propose_with(&p, &seats).unwrap();
    let a = w.a.insecure_clone();
    assert!(custom(&w.send("concede", &[w.esc.concede(a.pubkey(), p, w.b_token)], &a).unwrap_err(), refuse::STATE));
}

/// L4: a reading that does not meet the condition is evidence of nothing, whoever's seat it came
/// through: the payer's "not yet" takes no release away, and a later reading that meets it releases.
#[test]
fn a_reading_that_does_not_meet_the_condition_counts_for_nothing() {
    let mut w = World::new();
    let p = w.active(1, 1, 1);
    let (sa, n0) = (w.seat_a, w.neutral[0]);
    for seat in [sa, n0] {
        let r = w.reading(&seat, b"0.0399");
        assert!(custom(&w.submit(p, r).unwrap_err(), refuse::NOT_MET));
    }
    assert_eq!(Payment::read(&w.data(&p)).unwrap().evidence(), 0, "nothing recorded");
    assert!(custom(&w.settle(p).unwrap_err(), refuse::STATE), "nothing to settle yet");
    let r = w.reading(&n0, b"0.04");
    w.submit(p, r).unwrap();
    w.settle(p).unwrap();
    assert_eq!(w.row(&p), (state::RELEASED, row::NEUTRAL));
}

/// L4: the payee's own seat is never one of a payment's, nor is a stranger's or another payment's
/// neutral seat; and neither party's seat can be slipped in as a neutral one.
#[test]
fn the_payees_own_seat_and_unlisted_seats_count_for_nothing() {
    let mut w = World::new();
    let p = w.active(1, 1, 1);
    let (sb, s, n2) = (w.seat_b, w.stranger, w.neutral[2]);
    for (seat, what) in [(sb, "the payee's own seat"), (s, "a stranger's seat"), (n2, "a neutral seat of another payment")] {
        let r = w.reading(&seat, b"0.05");
        assert!(custom(&w.submit(p, r).unwrap_err(), refuse::NOT_PINNED), "{what}");
    }
    let (qb, keys) = (price_query().encode(), SPKI);
    let t = w.terms(2, 1, 1, &qb, &keys);
    assert!(custom(&w.propose_with(&t, &[w.seat_a, w.seat_b]).unwrap_err(), refuse::SEAT), "the payee's seat as neutral");
    assert!(custom(&w.propose_with(&t, &[w.seat_a, w.seat_a]).unwrap_err(), refuse::SEAT), "the payer's seat as neutral too");
    assert!(custom(&w.propose_with(&t, &[w.neutral[0], w.neutral[1]]).unwrap_err(), refuse::SEAT), "a seat not the payer's as its own");
    assert!(
        custom(&w.propose_with(&Propose { own_seat: false, ..t }, &[w.seat_a]).unwrap_err(), refuse::SEAT),
        "the payer's seat as neutral, no own seat"
    );
    assert_eq!(w.data(&p)[P::STATE], state::ACTIVE, "nothing recorded");
}

/// L4: a reading counts only with a server `Date` in `[not_before, deadline]`, submitted within the
/// skew of it.
#[test]
fn a_reading_dated_outside_the_window_is_refused() {
    let mut w = World::new();
    let n0 = w.neutral[0];
    // Within the skew of the clock, a second before not_before.
    let (qb, keys) = (price_query().encode(), SPKI);
    let t = Propose { not_before: DATE + 1, ..w.terms(9, 1, 1, &qb, &keys) };
    let seats = w.seats(1);
    let early = w.propose_with(&t, &seats).unwrap();
    w.accept(early).unwrap();
    let r = w.reading_with(&n0, b"0.05", DATE, &|_| {});
    assert!(custom(&w.submit(early, r).unwrap_err(), refuse::PREMATURE));
    let p = w.active(1, 1, 1);
    let r = w.reading_with(&n0, b"0.05", DEADLINE + 1, &|_| {});
    w.warp_to(DEADLINE + 1);
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::LATE), "a second after the deadline");
    let r = w.reading_with(&n0, b"0.05", w.now().1 - u64::from(MAX_SKEW) - 1, &|_| {});
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::DATE), "older than the skew");
    let r = w.reading_with(&n0, b"0.05", w.now().1 + 61, &|_| {});
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::DATE), "ahead of the chain");
    assert_eq!(Payment::read(&w.data(&p)).unwrap().evidence(), 0, "nothing recorded");
}

/// L5: no race at the deadline. A reading dated at the deadline still lands at the last second of
/// the skew, and releases; one second later nothing can land, and only then does an unreleased
/// payment refund.
#[test]
fn a_refund_never_races_a_release() {
    let mut w = World::new();
    let p = w.active(1, 1, 1);
    let q = w.active(2, 1, 1);
    let n0 = w.neutral[0];
    w.warp_to(REFUND_AFTER);
    for pay in [p, q] {
        assert!(custom(&w.settle_to(pay, w.a_token).unwrap_err(), refuse::STATE), "no refund at deadline + skew");
    }
    let r = w.reading_with(&n0, b"0.05", DEADLINE, &|_| {});
    w.submit(p, r).unwrap();
    w.warp_to(REFUND_AFTER + 1);
    let r = w.reading_with(&n0, b"0.05", DEADLINE, &|_| {});
    assert!(custom(&w.submit(q, r).unwrap_err(), refuse::DATE), "too old once the refund time has come");
    // A release is paid to the payee whenever it is settled, the deadline long past.
    assert!(w.settle_to(p, w.a_token).is_err(), "a release paid to the payer");
    w.settle_to(p, w.b_token).unwrap();
    assert_eq!(w.row(&p), (state::RELEASED, row::NEUTRAL));
    assert!(w.settle_to(q, w.b_token).is_err(), "a refund paid to the payee");
    w.settle_to(q, w.a_token).unwrap();
    assert_eq!(w.row(&q), (state::REFUNDED, row::DEADLINE));
}

/// L4: one seat counts once, however many readings it gives; the same request twice too.
#[test]
fn one_seat_counts_once() {
    let mut w = World::new();
    let p = w.active(1, 2, 2);
    let (n0, n1) = (w.neutral[0], w.neutral[1]);
    let r = w.reading(&n0, b"0.05");
    w.submit(p, r).unwrap();
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::DUPLICATE), "the same request again");
    for k in 0..10 {
        let r = w.reading(&n0, b"0.06");
        assert!(custom(&w.submit(p, r).unwrap_err(), refuse::DUPLICATE), "duplicate {k}");
    }
    assert!(custom(&w.settle(p).unwrap_err(), refuse::STATE), "one seat of q = 2");
    let r = w.reading(&n1, b"0.07");
    w.submit(p, r).unwrap();
    w.settle(p).unwrap();
    assert_eq!(w.row(&p), (state::RELEASED, row::NEUTRAL));
}

/// L4: every check of the request account.
#[test]
fn a_reading_of_another_question_or_account_is_refused() {
    let mut w = World::new();
    let p = w.active(1, 1, 1);
    let n0 = w.neutral[0];
    type Bend = Box<dyn Fn(&mut Vec<u8>)>;
    let cases: Vec<(&str, u32, Bend)> = vec![
        ("UNANSWERED", refuse::NOT_FULFILLED, Box::new(|d| d[rq::STATE] = rq::UNANSWERED)),
        ("RELEASED, not yet opened", refuse::NOT_FULFILLED, Box::new(|d| d[rq::STATE] = rq::RELEASED)),
        ("a prover-held tail", refuse::POLICY, Box::new(|d| d[rq::REQUEST_SHAPE] = rq::SHAPE_PROVER_TAIL)),
        (
            "another server name",
            refuse::SERVER,
            Box::new(|d| d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&digest::server_id(&Keccak256, b"evil.example.com", &SPKI).unwrap())),
        ),
        (
            "an unpinned key",
            refuse::SERVER,
            Box::new(|d| {
                d[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32].copy_from_slice(&[0x66; 32]);
                d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&digest::server_id(&Keccak256, NAME, &[0x66; 32]).unwrap());
            }),
        ),
        ("another template", refuse::TEMPLATE, Box::new(|d| d[rq::TEMPLATE] ^= 1)),
        ("another query", refuse::QUERY, Box::new(|d| d[rq::QUERY + 40] ^= 1)),
        ("no Date", refuse::DATE, Box::new(|d| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].fill(0))),
        ("a string where the payment reads a number", refuse::VALUE, Box::new(|d| d[rq::RESULT_KIND] = TYPE_STRING)),
        ("a null (no value reported)", refuse::VALUE, Box::new(|d| d[rq::RESULT_KIND] = pqtlsn_sol_extract::TYPE_NULL)),
        ("a number the condition cannot read", refuse::VALUE, Box::new(|d| d[rq::RESULT_VALUE..rq::RESULT_VALUE + 6].copy_from_slice(b"4.2e-2"))),
        ("another magic", refuse::NOT_REQUEST, Box::new(|d| d[0] ^= 1)),
        ("the previous layout's magic", refuse::NOT_REQUEST, Box::new(|d| d[7] = b'C')),
    ];
    for (label, code, bend) in cases {
        let r = w.reading_with(&n0, b"0.0421", DATE, &*bend);
        let e = w.submit(p, r).unwrap_err();
        assert!(custom(&e, code), "{label}: {e}");
    }
    // The bytes of a good reading at an address that is not its request address.
    let good = w.reading(&n0, b"0.0421");
    let mut acct = w.svm.get_account(&good).unwrap();
    let elsewhere = unique();
    w.svm.set_account(elsewhere, acct.clone()).unwrap();
    assert!(custom(&w.submit(p, elsewhere).unwrap_err(), refuse::NOT_REQUEST), "not at its request address");
    // The same bytes under another program.
    acct.owner = sdk(&unique());
    let other = unique();
    w.svm.set_account(other, acct).unwrap();
    assert!(custom(&w.submit(p, other).unwrap_err(), refuse::NOT_REQUEST), "another program's account");
    assert_eq!(Payment::read(&w.data(&p)).unwrap().evidence(), 0, "nothing recorded");
}

/// Review F1: a payer who deploys a program of its own cannot make it the payment's evidence. A
/// payment names no base program (`Propose` has no such field); seats and requests are read only
/// from the deployment the escrow was built for. Here the attacker's program holds byte-for-byte
/// copies of the real seats at its own seat addresses, and a FULFILLED request meeting the
/// condition at its own request address: Propose refuses the seats, and Submit refuses the request.
#[test]
fn a_payment_reads_only_the_base_program_it_was_built_for() {
    let mut w = World::new();
    let x = [0x66; 32];
    let (qb, keys) = (price_query().encode(), SPKI);
    let t = w.terms(1, 1, 1, &qb, &keys);
    // Each seat, copied under the attacker's program at the seat address of its own digest there.
    let fake: Vec<Address> = w
        .seats(1)
        .iter()
        .map(|s| {
            let mut acct = w.svm.get_account(s).unwrap();
            let digest: [u8; 32] = acct.data[st::DIGEST..st::DIGEST + 32].try_into().unwrap();
            let (at, bump) = soltx::find_program_address(&[pqtlsn_sol_wire::account::SEAT_SEED, &digest], &x).unwrap();
            acct.data[st::BUMP] = bump;
            acct.owner = sdk(&x);
            w.svm.set_account(at, acct).unwrap();
            at
        })
        .collect();
    assert!(custom(&w.propose_with(&t, &fake).unwrap_err(), refuse::SEAT), "the attacker's seats");
    // A base program in the data, after the query index: refused whole.
    let mut d = w.esc.propose(w.a.pubkey(), w.a_token, &w.seats(1), &t).data;
    let at = d.len() - rq::QUERY_SIZE - 1 - NAME.len() - 32;
    d.splice(at..at, x);
    let a = w.a.insecure_clone();
    let mut ix = w.esc.propose(a.pubkey(), w.a_token, &w.seats(1), &t);
    ix.data = d;
    assert!(custom(&w.send("propose", &[ix], &a).unwrap_err(), refuse::TERMS), "a base program in the data");
    // A genuine payment; the attacker's program holds a reading of its question at that program's
    // request address, through a seat the payment pins, meeting the condition.
    let p = w.active(2, 1, 1);
    let n0 = w.neutral[0];
    let good = w.reading(&n0, b"0.0421");
    let mut acct = w.svm.get_account(&good).unwrap();
    let requester = unique();
    let nonce = 9u64.to_le_bytes();
    let (at, bump) = soltx::find_program_address(&[REQUEST_SEED, requester.as_ref(), &nonce], &x).unwrap();
    acct.data[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(requester.as_ref());
    acct.data[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce);
    acct.data[rq::BUMP] = bump;
    acct.owner = sdk(&x);
    w.svm.set_account(at, acct).unwrap();
    assert!(custom(&w.submit(p, at).unwrap_err(), refuse::NOT_REQUEST), "the attacker's request");
    assert_eq!(Payment::read(&w.data(&p)).unwrap().evidence(), 0, "nothing recorded");
    w.submit(p, good).unwrap();
}

/// L1: every refusal of `Propose`, and the payment as stored.
#[test]
fn propose_refuses_terms_without_a_neutral_seat_or_out_of_shape() {
    let mut w = World::new();
    let (qb, keys) = (price_query().encode(), SPKI);
    let t = w.terms(1, 1, 1, &qb, &keys);
    let own = [w.seat_a];
    let seats = w.seats(1);
    for (label, bad, s) in [
        ("no neutral seat", Propose { n_neutral: 0, q: 0, ..t }, &own[..]),
        ("q above the neutral seats", Propose { n_neutral: 0, ..t }, &own[..]),
        ("q = 2 of one neutral seat", Propose { q: 2, ..t }, &seats[..]),
        ("a payment of nothing", Propose { amount: 0, ..t }, &seats[..]),
        ("a window that ends before it starts", Propose { not_before: DEADLINE + 1, ..t }, &seats[..]),
        ("accepted after the deadline", Propose { accept_by: DEADLINE + 1, ..t }, &seats[..]),
        ("the payee is the payer", Propose { payee: w.a.pubkey(), ..t }, &seats[..]),
        ("a target the condition cannot read", Propose { target: b"4e-2", ..t }, &seats[..]),
    ] {
        assert!(custom(&w.propose_with(&bad, s).unwrap_err(), refuse::TERMS), "{label}");
    }
    assert!(custom(&w.propose_with(&t, &w.seats(2)).unwrap_err(), refuse::TERMS), "more seats than the terms name");
    assert!(custom(&w.propose_with(&Propose { own_seat: false, ..t }, &seats).unwrap_err(), refuse::TERMS), "a seat more than the terms name");
    let dup = [w.seat_a, w.neutral[0], w.neutral[0]];
    assert!(custom(&w.propose_with(&Propose { n_neutral: 2, ..t }, &dup).unwrap_err(), refuse::SEAT), "one neutral seat twice");
    // A request account (not a seat) where a seat goes.
    let r = w.reading(&w.neutral[0].clone(), b"1");
    assert!(custom(&w.propose_with(&t, &[w.seat_a, r]).unwrap_err(), refuse::SEAT), "not a seat");
    // A query the base program would refuse in a request, or one whose answer is never the
    // payment's kind: a payment no request can release is refused before it takes the amount.
    let junk = [0x41u8; rq::QUERY_SIZE];
    assert!(custom(&w.propose_with(&Propose { query: &junk, ..t }, &seats).unwrap_err(), refuse::TERMS), "not a query");
    let quoted = Query::json(b"application/json", &[Seg::Key(b"a\"b")], TYPE_NUMBER, 1 << 20, true);
    assert!(quoted.is_err(), "the base program's own constructor refuses a key with a quote");
    let mut q2 = qb;
    q2[100] = b'"';
    assert!(custom(&w.propose_with(&Propose { query: &q2, ..t }, &seats).unwrap_err(), refuse::TERMS), "a key with a quote");
    let qs = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_STRING, 1 << 20, true).unwrap().encode();
    assert!(custom(&w.propose_with(&Propose { query: &qs, ..t }, &seats).unwrap_err(), refuse::TERMS), "a string query, a number kind");
    assert_eq!(w.balance(&w.a_token), FUNDS, "no refused proposal took anything");
    let ok = w.propose_with(&t, &seats).unwrap();
    assert_eq!(w.balance(&w.esc.vault(&ok)), AMOUNT);
    assert!(w.propose_with(&t, &seats).is_err(), "the same payment twice");
    // The terms as stored, and the hash over them.
    let d = w.data(&ok);
    let k = Payment::read(&d).unwrap();
    assert_eq!(pqtlsn_escrow::terms_hash(&Keccak256, &k), w.terms_hash(&ok));
    assert_eq!((k.query(), k.seat(0), k.seat(1)), (&qb[..], Some(w.seat_a), Some(w.neutral[0])));
    // Sized to its terms: one key, a 4-byte target, a 15-byte name and one neutral seat make 584
    // bytes, and the payment holds the rent of those alone.
    assert_eq!(d.len(), 584);
    assert_eq!(w.lamports(&ok), w.svm.minimum_balance_for_rent_exemption(584));
}

/// L2: `Accept` names the terms, by `accept_by`, by the payee only; nothing is taken before it.
#[test]
fn accept_names_the_terms_by_accept_by_and_only_the_payee_may() {
    let mut w = World::new();
    let (qb, keys) = (price_query().encode(), SPKI);
    let t = w.terms(1, 1, 1, &qb, &keys);
    let seats = w.seats(1);
    let p = w.propose_with(&t, &seats).unwrap();
    let (b, a) = (w.b.insecure_clone(), w.a.insecure_clone());
    let mut wrong = w.terms_hash(&p);
    wrong[0] ^= 1;
    let e = w.send("accept", &[w.esc.accept(b.pubkey(), p, w.b_token, &wrong)], &b).unwrap_err();
    assert!(custom(&e, refuse::TERMS_HASH), "{e}");
    let th = w.terms_hash(&p);
    let e = w.send("accept", &[w.esc.accept(a.pubkey(), p, w.a_token, &th)], &a).unwrap_err();
    assert!(custom(&e, refuse::PARTY), "the payer cannot accept for the payee: {e}");
    // A reading before acceptance is not taken, and nothing settles.
    let r = w.reading(&w.neutral[0].clone(), b"0.05");
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::STATE));
    assert!(custom(&w.settle(p).unwrap_err(), refuse::STATE));
    let n = w.n.insecure_clone();
    assert!(custom(&w.send("cancel", &[w.esc.cancel(n.pubkey(), p, w.a_token, a.pubkey())], &n).unwrap_err(), refuse::STATE), "cancel by accept_by");
    w.warp_to(t.accept_by + 1);
    assert!(custom(&w.accept(p).unwrap_err(), refuse::STATE), "after accept_by");
    assert_eq!(w.balance(&w.b_token), FUNDS, "the payee deposited nothing");
}

/// L2: a pure payment (no deposit) takes nothing from the payee, which needs no DREGG account to
/// accept, and pays it the amount alone on a release.
#[test]
fn a_pure_payment_takes_nothing_from_the_payee() {
    let mut w = World::new();
    let (qb, keys) = (price_query().encode(), SPKI);
    let t = Propose { payee_deposit: 0, ..w.terms(1, 1, 1, &qb, &keys) };
    let seats = w.seats(1);
    let p = w.propose_with(&t, &seats).unwrap();
    let b = w.b.insecure_clone();
    let th = w.terms_hash(&p);
    // An address that holds no account at all stands in for the payee's DREGG account.
    w.send("accept", &[w.esc.accept(b.pubkey(), p, unique(), &th)], &b).unwrap();
    assert_eq!((w.data(&p)[P::STATE], w.balance(&w.esc.vault(&p))), (state::ACTIVE, AMOUNT));
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    let r = w.reading(&w.neutral[0].clone(), b"0.05");
    w.submit(p, r).unwrap();
    w.settle(p).unwrap();
    assert_eq!(paid(&w, before), (0, AMOUNT as i64), "the amount to the payee");
}

/// L3 and L7: anyone cancels an unaccepted payment after accept_by and closes a settled one; the
/// amount, any stray tokens and both rents go to the payer, and nowhere else.
#[test]
fn cancel_and_close_are_anyones_and_return_rent_and_amount_to_the_payer() {
    let mut w = World::new();
    let (qb, keys) = (price_query().encode(), SPKI);
    let t = w.terms(1, 1, 1, &qb, &keys);
    let seats = w.seats(1);
    let a0 = w.balance(&w.a_token);
    let p = w.propose_with(&t, &seats).unwrap();
    let rent = w.lamports(&p) + w.lamports(&w.esc.vault(&p));
    w.warp_to(t.accept_by + 1);
    let (n, a) = (w.n.insecure_clone(), w.a.insecure_clone());
    // Only to the payer: another lamport destination, or another owner's token account, is refused.
    assert!(custom(&w.send("cancel", &[w.esc.cancel(n.pubkey(), p, w.a_token, n.pubkey())], &n).unwrap_err(), refuse::PARTY));
    assert!(w.send("cancel", &[w.esc.cancel(n.pubkey(), p, w.b_token, a.pubkey())], &n).is_err());
    let l = w.lamports(&a.pubkey());
    w.send("cancel", &[w.esc.cancel(n.pubkey(), p, w.a_token, a.pubkey())], &n).unwrap();
    assert_eq!(w.balance(&w.a_token), a0, "the amount back");
    assert_eq!(w.lamports(&a.pubkey()) - l, rent, "both accounts' rent to the payer");
    assert!(w.svm.get_account(&p).is_none_or(|x| x.lamports == 0));
    // The address is free again: a new payment with the same parties and id.
    let t = w.terms(1, 1, 1, &qb, &keys);
    let p = w.propose_with(&t, &seats).unwrap();
    w.accept(p).unwrap();
    assert!(custom(&w.send("cancel", &[w.esc.cancel(n.pubkey(), p, w.a_token, a.pubkey())], &n).unwrap_err(), refuse::STATE), "an accepted payment");
    assert!(
        custom(&w.send("close", &[w.esc.close(n.pubkey(), p, w.a_token, a.pubkey())], &n).unwrap_err(), refuse::STATE),
        "close before settlement"
    );
    w.settle_late(p).unwrap();
    // A token sent to the vault after settlement is nobody's deposit: Close sweeps it to the payer.
    let v = w.esc.vault(&p);
    let mut vd = w.svm.get_account(&v).unwrap();
    vd.data[64..72].copy_from_slice(&5u64.to_le_bytes());
    w.svm.set_account(v, vd).unwrap();
    let (t0, l) = (w.balance(&w.a_token), w.lamports(&a.pubkey()));
    let rent = w.lamports(&p) + w.lamports(&v);
    assert!(custom(&w.send("close", &[w.esc.close(n.pubkey(), p, w.a_token, n.pubkey())], &n).unwrap_err(), refuse::PARTY), "rent elsewhere");
    w.send("close", &[w.esc.close(n.pubkey(), p, w.a_token, a.pubkey())], &n).unwrap();
    assert_eq!((w.balance(&w.a_token) - t0, w.lamports(&a.pubkey()) - l), (5, rent));
}

/// L5: settlement pays only a DREGG account of whoever it pays, and any account of theirs (anyone
/// can make one): the payee cannot hold a refund up, nor the payer a release, by closing its own.
#[test]
fn settle_pays_only_the_recipients_accounts_and_any_of_theirs() {
    let mut w = World::new();
    let p = w.active(1, 1, 1);
    let n0 = w.neutral[0];
    let r = w.reading(&n0, b"0.05");
    w.submit(p, r).unwrap();
    let n = w.n.insecure_clone();
    let mine = token_acct(&mut w.svm, &n.pubkey(), 0);
    assert!(w.settle_to(p, mine).is_err(), "a release to a third party's account");
    assert!(w.settle_to(p, w.a_token).is_err(), "a release to the payer's account");
    let fresh = token_acct(&mut w.svm, &w.b.pubkey(), 0);
    w.settle_to(p, fresh).unwrap();
    assert_eq!(w.balance(&fresh), AMOUNT + DEPOSIT);
    let q = w.active(2, 1, 1);
    w.warp_to(REFUND_AFTER + 1);
    assert!(w.settle_to(q, w.b_token).is_err(), "a refund to the payee's account");
    let fresh = token_acct(&mut w.svm, &w.a.pubkey(), 0);
    w.settle_to(q, fresh).unwrap();
    assert_eq!(w.balance(&fresh), AMOUNT + DEPOSIT);
}

/// The starvation case: a payer that names no seat of its own (or never serves it) cannot keep the
/// payee from its release: the payee proves through a neutral seat.
#[test]
fn a_payment_without_the_payers_seat_is_released_by_its_neutral_seat() {
    let mut w = World::new();
    let (qb, keys) = (price_query().encode(), SPKI);
    let t = Propose { own_seat: false, ..w.terms(1, 1, 1, &qb, &keys) };
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    let p = w.propose_with(&t, &[w.neutral[0]]).unwrap();
    w.accept(p).unwrap();
    let k = Payment::read(&w.data(&p)).unwrap().has_seat();
    assert!(!k, "no seat of the payer's");
    let sa = w.seat_a;
    let r = w.reading(&sa, b"0.05");
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::NOT_PINNED), "the payer's seat, not named");
    let r = w.reading(&w.neutral[0].clone(), b"0.0421");
    w.submit(p, r).unwrap();
    w.settle(p).unwrap();
    assert_eq!(w.row(&p), (state::RELEASED, row::NEUTRAL));
    assert_eq!(paid(&w, before), RELEASED);
}

/// A request the base program itself fulfilled through the payer's own seat (a canned TLS session:
/// real ChaCha20-Poly1305 records, the seat's real Jorts release, opened on-chain), proved by the
/// payee, releases the payment at once (row 1). Then the request and the payer's seat are closed:
/// the release stands (the payment holds the question and the seat's address).
#[test]
fn the_base_programs_own_reading_through_the_payers_seat_releases_and_closing_its_accounts_changes_nothing() {
    let mut w = World::new();
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    let p = w.active(1, 3, 3);
    let (a, b, n) = (w.a.insecure_clone(), w.b.insecure_clone(), w.n.insecure_clone());
    let req = w.payer_seat_reading(&b, w.b_token, 77);
    w.submit(p, req).unwrap();
    assert_eq!(Payment::read(&w.data(&p)).unwrap().evidence(), 1 << pqtlsn_escrow::PAYER_SEAT);
    // Settle the request (the seat fee to the payer), close it (its requester), and the payer
    // closes its seat.
    let a_seat_token = token_acct(&mut w.svm, &a.pubkey(), 0);
    w.send("settle_request", &[w.ix.settle(req, w.seat_a, w.b_token, w.b_token, a_seat_token)], &n).unwrap();
    w.send("close_buffer", &[w.ix.close_buffer_to(req, w.ix.pdas.buffer(&b.pubkey(), &req), b.pubkey())], &n).unwrap();
    w.send("close_request", &[w.ix.close_request(b.pubkey(), req, &w.data(&req), w.b_token, b.pubkey()).unwrap()], &b).unwrap();
    w.send("close_seat", &[w.ix.close_seat(a.pubkey(), w.seat_a)], &a).unwrap();
    assert!(w.svm.get_account(&req).is_none_or(|x| x.lamports == 0), "the request is gone");
    w.settle(p).unwrap();
    assert_eq!(w.row(&p), (state::RELEASED, row::PAYER_SEAT), "q = 3 neutral seats, but the payer's own seat releases alone");
    let fee = (100_000 + rq::builder_share(100_000)) as i64;
    assert_eq!(paid(&w, before), (RELEASED.0, RELEASED.1 - fee), "the payment released; the payee paid its request's fee");
    assert_eq!(w.balance(&a_seat_token), 100_000, "the payer's seat was paid its fee for serving");
    let mut rows: Vec<_> = w.cu.iter().filter(|(l, _)| ["propose", "accept", "submit", "settle"].contains(&l.as_str())).collect();
    rows.dedup_by(|x, y| x.0 == y.0);
    for (l, cu) in rows {
        println!("escrow {l:<8} {cu:>7} CU");
    }
}

/// A payment from proposal to its rent back in seven transactions, each the program takes
/// together: `Propose`; `Accept`; the request (the payee proving for itself through the payer's own
/// seat); its upload and `Commit`; the seat's release carrying the first `Open`; `Submit` riding in
/// the transaction that settles and closes the request (`pqtlsn-sol escrow ask`); and `Settle` with
/// `Close` (`EscrowIx::settle_and_close`, as `pqtlsn-sol escrow settle` sends them), at once, which
/// returns the payment's and its vault's rent to the payer. A refused part refuses the whole: a
/// `Submit` of the same reading again rides with nothing.
#[test]
fn a_payment_runs_in_seven_transactions_and_its_rent_returns_at_settlement() {
    let mut w = World::new();
    let start = w.cu.len();
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    let p = w.active(1, 1, 1);
    let (a, b) = (w.a.insecure_clone(), w.b.insecure_clone());
    let req = w.payer_seat_reading(&b, w.b_token, 78);
    // Submit, Settle, CloseBuffer and CloseRequest of the request: one transaction of the payee's.
    let a_seat_token = token_acct(&mut w.svm, &a.pubkey(), 0);
    let d = w.data(&req);
    let merged = vec![
        w.esc.submit(b.pubkey(), p, req),
        w.ix.settle(req, w.seat_a, w.b_token, w.b_token, a_seat_token),
        w.ix.close_buffer_to(req, w.ix.pdas.buffer(&b.pubkey(), &req), b.pubkey()),
        w.ix.close_request(b.pubkey(), req, &d, w.b_token, b.pubkey()).unwrap(),
    ];
    w.send("submit+settle+close", &merged, &b).unwrap();
    assert!(w.svm.get_account(&req).is_none_or(|x| x.lamports == 0), "the request is closed");
    // Settle and Close at once: the vault to the payee, the rent of the payment and its vault to
    // the payer.
    let n = w.n.insecure_clone();
    let rent = w.lamports(&p) + w.lamports(&w.esc.vault(&p));
    let lamports = w.lamports(&a.pubkey());
    w.send("settle+close", &w.esc.settle_and_close(n.pubkey(), p, w.b_token, w.a_token, a.pubkey()), &n).unwrap();
    assert_eq!(w.lamports(&a.pubkey()) - lamports, rent, "the payer's rent back at settlement");
    assert!(w.svm.get_account(&p).is_none_or(|x| x.lamports == 0), "the payment is closed");
    assert_eq!(paid(&w, before).0, -(AMOUNT as i64), "the amount to the payee");
    let sent: Vec<&str> = w.cu[start..].iter().map(|(l, _)| l.as_str()).collect();
    assert_eq!(sent, ["propose", "accept", "create_request", "upload", "release+open", "submit+settle+close", "settle+close"]);
    // A part the program refuses refuses the whole transaction: another payment, the same request
    // submitted twice in one transaction lands nothing.
    let p2 = w.active(2, 1, 1);
    let req2 = w.payer_seat_reading(&b, w.b_token, 79);
    let twice = [w.esc.submit(b.pubkey(), p2, req2), w.esc.submit(b.pubkey(), p2, req2)];
    assert!(custom(&w.send("submit twice", &twice, &b).unwrap_err(), refuse::DUPLICATE));
    assert_eq!(Payment::read(&w.data(&p2)).unwrap().evidence(), 0, "nothing of a refused transaction landed");
}

/// L4 and L5 with attested neutral seats: a payment whose neutral side is an image on a platform;
/// two TD seats nobody named, each running it, read the condition met; each counts as one neutral
/// seat of its own, and at q = 2 the payment releases (row 2). A seat running another image, the
/// image on another platform, a seat below the floors, the same seat twice, and (with a prover list)
/// a neutral reading, attested or listed, from another prover are refused; the payer's own seat
/// takes no prover list.
#[test]
fn a_payment_with_attested_neutral_seats_releases() {
    let mut w = World::new();
    let m = [0x6d; 32];
    let (qb, keys) = (price_query().encode(), SPKI);
    let t = Propose { images: &m, platforms: &ON_PLATFORM, n_neutral: 0, own_seat: false, ..w.terms(31, 2, 0, &qb, &keys) };
    let p = w.propose_with(&t, &[]).unwrap();
    w.accept(p).unwrap();
    let (x, y) = (w.attested_seat(m, 17), w.attested_seat(m, 20));
    let r = w.reading(&x, b"0.05");
    w.submit(p, r).unwrap();
    let again = w.reading(&x, b"0.05");
    assert!(custom(&w.submit(p, again).unwrap_err(), refuse::DUPLICATE), "one seat counts once");
    let other = w.attested_seat([0x6e; 32], 17);
    let r = w.reading(&other, b"0.05");
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::IMAGE));
    let elsewhere = w.attested_seat(m, 17);
    let r = w.reading_with(&elsewhere, b"0.05", DATE, &|d| d[rq::APPRAISAL + pqtlsn_sol_wire::attest::appraisal::PLATFORM] ^= 1);
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::PLATFORM), "the listed image on a platform the payment does not list");
    let low = w.attested_seat(m, 16);
    let r = w.reading(&low, b"0.05");
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::FLOOR));
    assert!(custom(&w.settle(p).unwrap_err(), refuse::STATE), "one machine of q = 2");
    let r = w.reading(&y, b"0.05");
    w.submit(p, r).unwrap();
    assert_eq!(Payment::read(&w.data(&p)).unwrap().attested(), &[x, y].concat()[..]);
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    w.settle(p).unwrap();
    assert_eq!(w.row(&p), (state::RELEASED, row::NEUTRAL), "two neutral machines: released");
    assert_eq!(paid(&w, before), (0, (AMOUNT + DEPOSIT) as i64));

    // A prover list: neutral readings only from a listed prover.
    let listed = [0x77; 32];
    let t = Propose { images: &m, platforms: &ON_PLATFORM, n_neutral: 0, own_seat: false, provers: &listed, ..w.terms(32, 1, 0, &qb, &keys) };
    let p = w.propose_with(&t, &[]).unwrap();
    w.accept(p).unwrap();
    let z = w.attested_seat(m, 17);
    let r = w.reading(&z, b"0.05");
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::PROVER), "proved by its requester, not the listed prover");
    let r = w.reading_with(&z, b"0.05", DATE, &|d| d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&listed));
    w.submit(p, r).unwrap();
    // The same list over a neutral seat listed by address; the payer's own seat takes no list.
    let t = Propose { provers: &listed, ..w.terms(33, 1, 1, &qb, &keys) };
    let seats = w.seats(1);
    let p = w.propose_with(&t, &seats).unwrap();
    w.accept(p).unwrap();
    let (n0, sa) = (w.neutral[0], w.seat_a);
    let r = w.reading(&n0, b"0.05");
    assert!(custom(&w.submit(p, r).unwrap_err(), refuse::PROVER), "a listed neutral seat, proved by another");
    let r = w.reading(&sa, b"0.05");
    w.submit(p, r).unwrap();
    assert_eq!(Payment::read(&w.data(&p)).unwrap().evidence(), 1 << pqtlsn_escrow::PAYER_SEAT, "the payer's own seat, whoever proved");
}
