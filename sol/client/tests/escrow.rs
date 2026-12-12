//! The two-sided escrow (`sol/escrow`) in LiteSVM, beside the base program: both built for SBF v3,
//! the escrow reading the base program at `[0x9d; 32]`, where these tests load it (or
//! `SOL_PQTLSN_SO` and `SOL_ESCROW_SO`):
//!
//! ```sh
//! (cd sol/program && cargo-build-sbf --arch v3 -- --ignore-rust-version)
//! (cd sol/escrow && SOL_PQTLSN_BASE_PROGRAM=BcGQUH7bqpdZuDGgUuDFgSAmKw2bjynjj4e29g34JJdz \
//!   cargo-build-sbf --arch v3 --sbf-out-dir ../target/deploy/litesvm -- --ignore-rust-version)
//! ```
//! (`.github/workflows/ci.yml` builds every application program so, into the same directory.)
//! Seats are created by the base program's own `CreateSeat`. One test takes a
//! request the base program fulfilled itself (a canned TLS session sealed with real
//! ChaCha20-Poly1305, released under a real Jorts Everyday80 key, opened on-chain); the others
//! place FULFILLED request accounts owned by the base program at their request addresses, to
//! reach every row of the settlement table and every refusal with chosen values, seats and dates.

mod common;

use common::*;
use litesvm::LiteSVM;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_escrow::layout::bet as B;
use pqtlsn_escrow::{refuse, rule, state, Bet, Propose};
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
const START_UNIX: i64 = 1_796_800_000;
const NOT_BEFORE: u64 = DATE - 3_600;
const MAX_SKEW: u32 = 3_600;
const STAKE_A: u64 = 4_000_000;
const STAKE_B: u64 = 6_000_000;
const FUNDS: u64 = 100_000_000;
const ACCEPT_IN: u64 = 100;
const WINDOW: u64 = 50;
const EXPIRY_IN: u64 = 2_000;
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

/// B's own seat's Jorts key, for the test whose evidence the base program fulfils itself.
fn b_key() -> JortsKey {
    JortsKey::generate([3; 32], [0x42; 20], 10)
}

/// The platform the attested seats here run on (`appraisal::PLATFORM`).
const ON_PLATFORM: [u8; 32] = [0x7a; 32];

struct World {
    svm: Svm,
    base: Address,
    ix: Ix,
    esc: EscrowIx,
    a: Keypair,
    b: Keypair,
    /// The owner of the neutral seats, and a third party who sends what anyone may.
    n: Keypair,
    a_token: Address,
    b_token: Address,
    seat_a: Address,
    seat_b: Address,
    neutral: Vec<Address>,
    /// Another seat B created before the bet: not pinned.
    old_b: Address,
    /// A seat of a stranger, neither party's nor neutral.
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
            old_b: [0; 32],
            stranger: [0; 32],
            nonce: 0,
            cu: Vec::new(),
            appraisals: std::collections::HashMap::new(),
        };
        let (a, b, n) = (w.a.insecure_clone(), w.b.insecure_clone(), w.n.insecure_clone());
        w.old_b = w.seat(&b, &[0x0b; 40]);
        w.seat_a = w.seat(&a, &[0x0a; 40]);
        w.seat_b = w.seat(&b, &b_key().public_key());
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

    fn now(&self) -> (u64, i64) {
        let c: solana_clock::Clock = self.svm.get_sysvar();
        (c.slot, c.unix_timestamp)
    }

    fn warp(&mut self, slot: u64) {
        let mut c: solana_clock::Clock = self.svm.get_sysvar();
        c.unix_timestamp += ((slot - c.slot) * 2 / 5) as i64;
        c.slot = slot;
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

    /// The terms of a bet `id` on `price >= 0.04` with `n_neutral` neutral seats and `q`.
    fn terms<'a>(&self, id: u64, q: u8, n_neutral: u8, query: &'a [u8], keys: &'a [u8]) -> Propose<'a> {
        let slot = self.now().0;
        Propose {
            party_b: self.b.pubkey(),
            id,
            stake_a: STAKE_A,
            stake_b: STAKE_B,
            not_before: NOT_BEFORE,
            accept_deadline_slot: slot + ACCEPT_IN,
            window_slots: WINDOW,
            expiry_slot: slot + EXPIRY_IN,
            max_skew_s: MAX_SKEW,
            rule: rule::GE,
            q,
            n_neutral,
            name_only: false,
            keys,
            strike_kind: TYPE_NUMBER,
            strike: b"0.04",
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

    /// The seats of a bet: A's, B's, then the first `n` neutral ones.
    fn seats(&self, n: usize) -> Vec<Address> {
        [vec![self.seat_a, self.seat_b], self.neutral[..n].to_vec()].concat()
    }

    fn propose_with(&mut self, p: &Propose, seats: &[Address]) -> Result<Address, String> {
        let a = self.a.insecure_clone();
        self.send("propose", &[self.esc.propose(a.pubkey(), self.a_token, seats, p)], &a)?;
        Ok(self.esc.bet(&a.pubkey(), &self.b.pubkey(), p.id))
    }

    fn terms_hash(&self, bet: &Address) -> [u8; 32] {
        self.data(bet)[B::TERMS_HASH..B::TERMS_HASH + 32].try_into().unwrap()
    }

    fn accept(&mut self, bet: Address) -> Result<u64, String> {
        let b = self.b.insecure_clone();
        let th = self.terms_hash(&bet);
        self.send("accept", &[self.esc.accept(b.pubkey(), bet, self.b_token, &th)], &b)
    }

    /// An accepted bet `id` with `n` neutral seats and `q`.
    fn active(&mut self, id: u64, q: u8, n: usize) -> Address {
        let (qb, keys) = (price_query().encode(), SPKI);
        let p = self.terms(id, q, n as u8, &qb, &keys);
        let seats = self.seats(n);
        let bet = self.propose_with(&p, &seats).unwrap();
        self.accept(bet).unwrap();
        assert_eq!(self.data(&bet)[B::STATE], state::ACTIVE);
        bet
    }

    /// A FULFILLED request account of the base program, at the request address of a fresh
    /// requester and nonce, answering the bet's question through `seat` with `value` and `date`;
    /// `bend` changes its bytes before it is placed.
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

    fn submit(&mut self, bet: Address, req: Address) -> Result<u64, String> {
        let n = self.n.insecure_clone();
        self.send("submit", &[self.esc.submit(n.pubkey(), bet, req)], &n)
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

    fn settle(&mut self, bet: Address) -> Result<u64, String> {
        let n = self.n.insecure_clone();
        self.send("settle", &[self.esc.settle(n.pubkey(), bet, self.a_token, self.b_token)], &n)
    }

    /// Settle once the window (or the expiry) has passed.
    fn settle_late(&mut self, bet: Address) -> Result<u64, String> {
        let d = self.data(&bet);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        let end = if d[B::STATE] == state::WINDOW { at(B::WINDOW_END_SLOT) } else { at(B::EXPIRY_SLOT) };
        assert!(self.settle(bet).is_err(), "settled before its time");
        self.warp(end + 1);
        self.settle(bet)
    }

    /// A self-proving request of `a`'s naming B's own seat, with the bet's question, which the base
    /// program fulfils itself: a canned TLS session (real ChaCha20-Poly1305 records, saying 0.0421,
    /// dated [`DATE`]) endorsed and released under B's seat's real Jorts key, committed by `a` in
    /// the transactions `commit::upload` plans, and released with its first `Open` in one
    /// transaction (as a seat sends it), which opens it whole. Returns the FULFILLED request.
    fn b_seat_reading(&mut self, a: &Keypair, nonce: u64) -> Address {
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
        self.send("create_request", &[self.ix.create_request(a.pubkey(), a.pubkey(), self.a_token, &[self.seat_b], &terms)], a).unwrap();
        let req = self.ix.pdas.request(&a.pubkey(), nonce);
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
            submitter: a.pubkey(),
            seat: self.seat_b,
            server_id: digest::server_id(&Keccak256, NAME, &SPKI).unwrap(),
            template: template(),
            time_unix: self.now().1 as u64,
        };
        let s = canned::session(&ctx, sats, [0x3c; 32], canned::records(&canned::Spec::new(resp.as_bytes()), &sats));
        let buf = s.buffer();
        // B's seat endorsed the session: its Jorts signature over this instance of the request, the
        // statement, the records, its release lock and its commit-by slot.
        let d = self.data(&req);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        let commit_by = (self.now().0 + pqtlsn_sol_seat::chain::commit_window(buf.len())).min(at(rq::DEADLINE_SLOT));
        let e = s.endorsement(self.base, req, at(rq::CREATED_SLOT), 0, self.seat_b, commit_by);
        // A leaf of its own for each request.
        let endorsement = e.in_buffer(&b_key().sign(nonce as u32 % 1_000, &e.digest(&Keccak256), &[5; 20]).unwrap()).unwrap();
        let rent = self.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + endorsement.len() + buf.len());
        let statement = s.statement_bytes();
        let c = Commitment {
            program: self.base,
            submitter: a.pubkey(),
            request: req,
            seat: self.seat_b,
            statement: &statement,
            endorsement: &endorsement,
            records: &buf,
            opening: pqtlsn_sol_seat::commit::Opening::Posted { pad: s.pad, salt: s.salt },
            bond: None,
        };
        // The buffer, the writes and `Commit`, in the v1 transactions a client sends on a v1 cluster:
        // one, for a response this small.
        let blockhash = self.svm.latest_blockhash();
        let fits = |ixs: &[Instruction]| v1_tx(ixs, &[a], blockhash).is_ok_and(|t| wincode::serialize(&t).unwrap().len() <= soltx::V1_MAX);
        for stage in commit::upload(&c, true, rent, fits) {
            for ixs in stage {
                self.send_v1("upload", &ixs, a).unwrap();
            }
        }
        // B's seat releases with the token its endorsement locked, and the first `Open` rides along.
        let both = self.ix.release_and_open(n.pubkey(), req, self.seat_b, &s.masked(), &s.token, &self.data(&req)).expect("committed");
        self.send("release+open", &both, &n).unwrap();
        assert_eq!(self.data(&req)[rq::STATE], rq::FULFILLED);
        req
    }

    fn row(&self, bet: &Address) -> (u8, u8, u8) {
        let d = self.data(bet);
        (d[B::STATE], d[B::ROW], d[B::WINNER])
    }
}

fn custom(e: &str, code: u32) -> bool {
    e.contains(&format!("Custom({code})"))
}

/// Who ended with what: (A's change, B's change) over a bet, in DREGG base units.
fn paid(w: &World, before: (u64, u64)) -> (i64, i64) {
    (w.balance(&w.a_token) as i64 - before.0 as i64, w.balance(&w.b_token) as i64 - before.1 as i64)
}

const WIN_A: (i64, i64) = (STAKE_B as i64, -(STAKE_B as i64));
const WIN_B: (i64, i64) = (-(STAKE_A as i64), STAKE_A as i64);
const REFUND: (i64, i64) = (0, 0);

#[test]
fn every_row_of_the_settlement_table_pays_as_written() {
    let mut w = World::new();
    let (sa, sb, n0, n1, n2) = (w.seat_a, w.seat_b, w.neutral[0], w.neutral[1], w.neutral[2]);
    // (label, q, evidence as (seat, value), expected (state, row, winner), payment)
    let yes = b"0.0421" as &[u8];
    let no = b"0.0399" as &[u8];
    type Case<'a> = (&'a str, u8, Vec<(Address, &'a [u8])>, (u8, u8, u8), (i64, i64));
    let cases: Vec<Case> = vec![
        ("row 1: B's own seat says A, over two neutral seats saying B", 1, vec![(sb, yes), (n0, no), (n1, no)], (state::SETTLED, 1, 1), WIN_A),
        ("row 1: A's own seat says B, over a neutral seat saying A", 1, vec![(sa, no), (n0, yes)], (state::SETTLED, 1, 2), WIN_B),
        ("row 2: each party's opponent's seat for the other side", 1, vec![(sb, yes), (sa, no)], (state::REFUNDED, 2, 3), REFUND),
        ("row 3: q = 2 neutral seats for A, none for B", 2, vec![(n0, yes), (n2, yes)], (state::SETTLED, 3, 1), WIN_A),
        ("row 3: one neutral seat for B at q = 1", 1, vec![(n1, no)], (state::SETTLED, 3, 2), WIN_B),
        ("row 4: neutral seats on both sides", 1, vec![(n0, yes), (n1, yes), (n2, no)], (state::REFUNDED, 4, 3), REFUND),
        ("row 5: fewer neutral seats than q", 2, vec![(n0, yes)], (state::REFUNDED, 5, 3), REFUND),
        ("row 6: no evidence by expiry", 1, vec![], (state::REFUNDED, 6, 3), REFUND),
    ];
    for (id, (label, q, ev, want, pay)) in cases.into_iter().enumerate() {
        let before = (w.balance(&w.a_token), w.balance(&w.b_token));
        let bet = w.active(id as u64, q, 3);
        for (seat, v) in ev {
            let r = w.reading(&seat, v);
            w.submit(bet, r).unwrap_or_else(|e| panic!("{label}: {e}"));
        }
        w.settle_late(bet).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(w.row(&bet), want, "{label}");
        assert_eq!(paid(&w, before), pay, "{label}");
        assert_eq!(w.balance(&w.esc.vault(&bet)), 0, "{label}: the vault is empty");
        assert!(w.settle(bet).is_err(), "{label}: settled twice");
    }
    // Row 0: a concession pays the other party at once, whoever concedes.
    for (id, loser_is_a) in [(100u64, true), (101, false)] {
        let before = (w.balance(&w.a_token), w.balance(&w.b_token));
        let bet = w.active(id, 1, 1);
        let r = w.reading(&w.neutral[0].clone(), b"0.05");
        w.submit(bet, r).unwrap();
        let (loser, wt) = if loser_is_a { (w.a.insecure_clone(), w.b_token) } else { (w.b.insecure_clone(), w.a_token) };
        let n = w.n.insecure_clone();
        assert!(w.send("concede", &[w.esc.concede(n.pubkey(), bet, wt)], &n).is_err(), "a third party cannot concede");
        w.send("concede", &[w.esc.concede(loser.pubkey(), bet, wt)], &loser).unwrap();
        assert_eq!(w.row(&bet), (state::SETTLED, 0, if loser_is_a { 2 } else { 1 }));
        assert_eq!(paid(&w, before), if loser_is_a { WIN_B } else { WIN_A });
        assert!(w.settle_late(bet).is_err(), "nothing left to settle");
    }
}

#[test]
fn a_partys_own_seat_vouching_for_it_is_refused() {
    let mut w = World::new();
    let bet = w.active(1, 1, 1);
    let (sa, sb) = (w.seat_a, w.seat_b);
    let r = w.reading(&sa, b"0.05");
    assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::OWN_SEAT));
    let r = w.reading(&sb, b"0.01");
    assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::OWN_SEAT));
    assert_eq!(w.data(&bet)[B::STATE], state::ACTIVE, "nothing recorded");
}

#[test]
fn evidence_too_late_for_a_full_window_before_expiry_is_refused() {
    let mut w = World::new();
    let bet = w.active(1, 1, 1);
    let expiry = u64::from_le_bytes(w.data(&bet)[B::EXPIRY_SLOT..B::EXPIRY_SLOT + 8].try_into().unwrap());
    w.warp(expiry - WINDOW + 1);
    let n0 = w.neutral[0];
    // The clock moved: a reading dated now.
    let now = w.now().1 as u64;
    let r = w.reading_with(&n0, b"0.05", now, &|_| {});
    assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::LATE));
    w.warp(expiry + 1);
    w.settle(bet).unwrap();
    assert_eq!(w.row(&bet), (state::REFUNDED, 6, 3));
}

#[test]
fn eleven_readings_from_one_seat_leave_room_for_the_opposing_one() {
    let mut w = World::new();
    let bet = w.active(1, 1, 2);
    let (n0, n1) = (w.neutral[0], w.neutral[1]);
    let r = w.reading(&n0, b"0.05");
    w.submit(bet, r).unwrap();
    for k in 0..10 {
        let r = w.reading(&n0, b"0.06");
        assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::DUPLICATE), "duplicate {k}");
    }
    let r = w.reading(&n1, b"0.03");
    w.submit(bet, r).unwrap();
    // The same request twice is one (seat, side) too.
    assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::DUPLICATE));
    w.settle_late(bet).unwrap();
    assert_eq!(w.row(&bet), (state::REFUNDED, 4, 3), "contradictory neutral seats: refund");
}

#[test]
fn an_old_seat_the_opponent_created_counts_for_nothing() {
    let mut w = World::new();
    let bet = w.active(1, 1, 1);
    // B's other seat says B: not pinned, refused (B's pinned seat would be refused for B anyway).
    let old = w.old_b;
    let r = w.reading(&old, b"0.01");
    assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::NOT_PINNED));
    // And B's old seat cannot be slipped in as a neutral one: the program refuses a "neutral"
    // seat owned by either party.
    let (qb, keys) = (price_query().encode(), SPKI);
    let p = w.terms(2, 1, 1, &qb, &keys);
    let seats = [w.seat_a, w.seat_b, old];
    assert!(custom(&w.propose_with(&p, &seats).unwrap_err(), refuse::SEAT));
    let seats = [w.seat_a, w.seat_b, w.seat_a];
    assert!(custom(&w.propose_with(&p, &seats).unwrap_err(), refuse::SEAT), "A's own seat as neutral");
    // Nor in place of B's own seat by A: B's own seat must be one B owns.
    let seats = [w.seat_a, w.neutral[0], w.neutral[1]];
    assert!(custom(&w.propose_with(&p, &seats).unwrap_err(), refuse::SEAT));
}

#[test]
fn a_value_read_before_not_before_is_refused() {
    let mut w = World::new();
    let bet = w.active(1, 1, 1);
    let n0 = w.neutral[0];
    let r = w.reading_with(&n0, b"0.05", NOT_BEFORE - 1, &|_| {});
    let e = w.submit(bet, r).unwrap_err();
    // Also older than max_skew here; either refusal keeps it out. A premature reading within the
    // skew is refused for being premature:
    assert!(custom(&e, refuse::PREMATURE) || custom(&e, refuse::DATE), "{e}");
    let mut w = World::new();
    let n0 = w.neutral[0];
    let (qb, keys) = (price_query().encode(), SPKI);
    let p = Propose { not_before: DATE + 1, ..w.terms(1, 1, 1, &qb, &keys) };
    let seats = w.seats(1);
    let bet = w.propose_with(&p, &seats).unwrap();
    w.accept(bet).unwrap();
    let r = w.reading(&n0, b"0.05");
    assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::PREMATURE));
}

#[test]
fn a_seat_neither_partys_nor_neutral_is_refused() {
    let mut w = World::new();
    let bet = w.active(1, 1, 1);
    let (s, n2) = (w.stranger, w.neutral[2]);
    let r = w.reading(&s, b"0.05");
    assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::NOT_PINNED));
    let r = w.reading(&n2, b"0.05");
    assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::NOT_PINNED), "a neutral seat of another bet");
}

#[test]
fn a_stonewalling_loser_is_decided_by_the_neutral_seat() {
    // B's seat (the loser's) never serves; A proves with the neutral seat instead.
    let mut w = World::new();
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    let bet = w.active(1, 1, 1);
    let n0 = w.neutral[0];
    let r = w.reading(&n0, b"0.0421");
    w.submit(bet, r).unwrap();
    w.settle_late(bet).unwrap();
    assert_eq!(w.row(&bet), (state::SETTLED, 3, 1));
    assert_eq!(paid(&w, before), WIN_A);
}

#[test]
fn contradictory_neutral_evidence_refunds() {
    let mut w = World::new();
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    let bet = w.active(1, 2, 3);
    for (k, v) in [(0, b"0.05"), (1, b"0.06"), (2, b"0.01")] {
        let s = w.neutral[k];
        let r = w.reading(&s, v);
        w.submit(bet, r).unwrap();
    }
    w.settle_late(bet).unwrap();
    assert_eq!(w.row(&bet), (state::REFUNDED, 4, 3));
    assert_eq!(paid(&w, before), REFUND);
}

#[test]
fn a_reading_of_another_question_or_account_is_refused() {
    let mut w = World::new();
    let bet = w.active(1, 1, 1);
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
        (
            "a Date in the future",
            refuse::DATE,
            Box::new(|d| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(START_UNIX as u64 + 61).to_le_bytes())),
        ),
        ("a string where the strike is a number", refuse::VALUE, Box::new(|d| d[rq::RESULT_KIND] = TYPE_STRING)),
        ("a number the rule cannot read", refuse::VALUE, Box::new(|d| d[rq::RESULT_VALUE..rq::RESULT_VALUE + 6].copy_from_slice(b"4.2e-2"))),
        ("another magic", refuse::NOT_REQUEST, Box::new(|d| d[0] ^= 1)),
        ("the previous layout's magic", refuse::NOT_REQUEST, Box::new(|d| d[7] = b'C')),
    ];
    for (label, code, bend) in cases {
        let r = w.reading_with(&n0, b"0.0421", DATE, &*bend);
        let e = w.submit(bet, r).unwrap_err();
        assert!(custom(&e, code), "{label}: {e}");
    }
    // The bytes of a good reading at an address that is not its request address.
    let good = w.reading(&n0, b"0.0421");
    let mut acct = w.svm.get_account(&good).unwrap();
    let elsewhere = unique();
    w.svm.set_account(elsewhere, acct.clone()).unwrap();
    assert!(custom(&w.submit(bet, elsewhere).unwrap_err(), refuse::NOT_REQUEST), "not at its request address");
    // The same bytes under another program.
    acct.owner = sdk(&unique());
    let other = unique();
    w.svm.set_account(other, acct).unwrap();
    assert!(custom(&w.submit(bet, other).unwrap_err(), refuse::NOT_REQUEST), "another program's account");
    assert_eq!(w.data(&bet)[B::STATE], state::ACTIVE, "nothing recorded");
}

/// Review F1: a proposer who deploys a program of its own cannot make it the bet's evidence. A bet
/// names no base program (`Propose` has no such field); seats and requests are read only from
/// the deployment the escrow was built for. Here the attacker's program holds byte-for-byte copies
/// of the real seats at its own seat addresses, and a FULFILLED request saying A wins at its own
/// request address: Propose refuses the seats, and Submit refuses the request.
#[test]
fn a_bet_reads_only_the_base_program_it_was_built_for() {
    let mut w = World::new();
    let x = [0x66; 32];
    let (qb, keys) = (price_query().encode(), SPKI);
    let p = w.terms(1, 1, 1, &qb, &keys);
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
    assert!(custom(&w.propose_with(&p, &fake).unwrap_err(), refuse::SEAT), "the attacker's seats");
    // The old `Propose` data, which named a base program after the query index: refused whole.
    let mut d = w.esc.propose(w.a.pubkey(), w.a_token, &w.seats(1), &p).data;
    let at = d.len() - rq::QUERY_SIZE - 1 - NAME.len() - 32;
    d.splice(at..at, x);
    let a = w.a.insecure_clone();
    let mut ix = w.esc.propose(a.pubkey(), w.a_token, &w.seats(1), &p);
    ix.data = d;
    assert!(custom(&w.send("propose", &[ix], &a).unwrap_err(), refuse::TERMS), "a base program in the data");
    // A genuine bet; the attacker's program holds a reading of its question at that program's
    // request address, through a seat the bet pins, saying A wins.
    let bet = w.active(2, 1, 1);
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
    assert!(custom(&w.submit(bet, at).unwrap_err(), refuse::NOT_REQUEST), "the attacker's request");
    assert_eq!(w.data(&bet)[B::STATE], state::ACTIVE, "nothing recorded");
    w.submit(bet, good).unwrap();
}

#[test]
fn propose_refuses_terms_without_a_neutral_seat_or_out_of_shape() {
    let mut w = World::new();
    let (qb, keys) = (price_query().encode(), SPKI);
    let p = w.terms(1, 1, 1, &qb, &keys);
    let two = [w.seat_a, w.seat_b];
    assert!(custom(&w.propose_with(&Propose { n_neutral: 0, q: 0, ..p }, &two).unwrap_err(), refuse::TERMS), "no neutral seat");
    assert!(custom(&w.propose_with(&Propose { n_neutral: 0, ..p }, &two).unwrap_err(), refuse::TERMS));
    let seats = w.seats(1);
    assert!(custom(&w.propose_with(&Propose { q: 2, ..p }, &seats).unwrap_err(), refuse::TERMS), "q above the neutral seats");
    assert!(custom(&w.propose_with(&p, &w.seats(2)).unwrap_err(), refuse::TERMS), "more seats than n_neutral");
    let dup = [w.seat_a, w.seat_b, w.neutral[0], w.neutral[0]];
    assert!(custom(&w.propose_with(&Propose { n_neutral: 2, ..p }, &dup).unwrap_err(), refuse::SEAT), "one neutral seat twice");
    let swapped = [w.seat_b, w.seat_a, w.neutral[0]];
    assert!(custom(&w.propose_with(&p, &swapped).unwrap_err(), refuse::SEAT), "each party's own seat in the other's place");
    // A request account (not a seat) where a seat goes.
    let r = w.reading(&w.neutral[0].clone(), b"1");
    assert!(custom(&w.propose_with(&p, &[w.seat_a, w.seat_b, r]).unwrap_err(), refuse::SEAT), "not a seat");
    // A query the base program would refuse in a request, or one whose answer is never the
    // strike's kind: a bet no request can answer is refused before it takes A's stake.
    let junk = [0x41u8; rq::QUERY_SIZE];
    assert!(custom(&w.propose_with(&Propose { query: &junk, ..p }, &seats).unwrap_err(), refuse::TERMS), "not a query");
    let quoted = Query::json(b"application/json", &[Seg::Key(b"a\"b")], TYPE_NUMBER, 1 << 20, true);
    assert!(quoted.is_err(), "the base program's own constructor refuses a key with a quote");
    let mut q2 = qb;
    q2[100] = b'"';
    assert!(custom(&w.propose_with(&Propose { query: &q2, ..p }, &seats).unwrap_err(), refuse::TERMS), "a key with a quote");
    let qs = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_STRING, 1 << 20, true).unwrap().encode();
    assert!(custom(&w.propose_with(&Propose { query: &qs, ..p }, &seats).unwrap_err(), refuse::TERMS), "a string query, a number strike");
    let ok = w.propose_with(&p, &seats).unwrap();
    assert_eq!(w.balance(&w.esc.vault(&ok)), STAKE_A);
    assert!(w.propose_with(&p, &seats).is_err(), "the same bet twice");
    // The terms as stored, and the hash over them.
    let d = w.data(&ok);
    let k = Bet::read(&d).unwrap();
    assert_eq!(pqtlsn_escrow::terms_hash(&Keccak256, &k), w.terms_hash(&ok));
    assert_eq!(k.query(), &qb[..]);
    // Sized to its terms: one key, a 4-byte strike, a 15-byte name and one neutral seat make 632
    // bytes, and the bet holds the rent of those alone.
    assert_eq!(d.len(), 632);
    assert_eq!(w.lamports(&ok), w.svm.minimum_balance_for_rent_exemption(632));
}

#[test]
fn accept_names_the_terms_before_the_deadline_and_only_b_may() {
    let mut w = World::new();
    let (qb, keys) = (price_query().encode(), SPKI);
    let p = w.terms(1, 1, 1, &qb, &keys);
    let seats = w.seats(1);
    let bet = w.propose_with(&p, &seats).unwrap();
    let (b, a) = (w.b.insecure_clone(), w.a.insecure_clone());
    let mut wrong = w.terms_hash(&bet);
    wrong[0] ^= 1;
    let e = w.send("accept", &[w.esc.accept(b.pubkey(), bet, w.b_token, &wrong)], &b).unwrap_err();
    assert!(custom(&e, refuse::TERMS_HASH), "{e}");
    let th = w.terms_hash(&bet);
    let e = w.send("accept", &[w.esc.accept(a.pubkey(), bet, w.a_token, &th)], &a).unwrap_err();
    assert!(custom(&e, refuse::PARTY), "A cannot accept for B: {e}");
    // Evidence before acceptance is not taken.
    let r = w.reading(&w.neutral[0].clone(), b"0.05");
    assert!(custom(&w.submit(bet, r).unwrap_err(), refuse::STATE));
    let n = w.n.insecure_clone();
    assert!(w.send("cancel", &[w.esc.cancel(n.pubkey(), bet, w.a_token, a.pubkey())], &n).is_err(), "cancel before the deadline");
    let slot = w.now().0;
    w.warp(slot + ACCEPT_IN + 1);
    assert!(custom(&w.accept(bet).unwrap_err(), refuse::STATE), "after the deadline");
}

#[test]
fn cancel_and_close_are_anyones_and_return_rent_and_stake_to_a() {
    let mut w = World::new();
    let (qb, keys) = (price_query().encode(), SPKI);
    let p = w.terms(1, 1, 1, &qb, &keys);
    let seats = w.seats(1);
    let a0 = (w.balance(&w.a_token), w.lamports(&w.a.pubkey()));
    let bet = w.propose_with(&p, &seats).unwrap();
    let rent = w.lamports(&bet) + w.lamports(&w.esc.vault(&bet));
    let slot = w.now().0;
    w.warp(slot + ACCEPT_IN + 1);
    let (n, a) = (w.n.insecure_clone(), w.a.insecure_clone());
    // Only to A: another lamport destination, or another owner's token account, is refused.
    assert!(custom(&w.send("cancel", &[w.esc.cancel(n.pubkey(), bet, w.a_token, n.pubkey())], &n).unwrap_err(), refuse::PARTY));
    assert!(w.send("cancel", &[w.esc.cancel(n.pubkey(), bet, w.b_token, a.pubkey())], &n).is_err());
    let l = w.lamports(&a.pubkey());
    w.send("cancel", &[w.esc.cancel(n.pubkey(), bet, w.a_token, a.pubkey())], &n).unwrap();
    assert_eq!(w.balance(&w.a_token), a0.0, "A's stake back");
    assert_eq!(w.lamports(&a.pubkey()) - l, rent, "both accounts' rent to A");
    assert!(w.svm.get_account(&bet).is_none_or(|x| x.lamports == 0));
    // The address is free again: a new bet with the same parties and id.
    let p = w.terms(1, 1, 1, &qb, &keys);
    let bet = w.propose_with(&p, &seats).unwrap();
    w.accept(bet).unwrap();
    assert!(w.send("close", &[w.esc.close(n.pubkey(), bet, w.a_token, a.pubkey())], &n).is_err(), "close before settlement");
    w.settle_late(bet).unwrap();
    // A token sent to the vault after settlement is nobody's stake: Close sweeps it to A.
    let v = w.esc.vault(&bet);
    let mut vd = w.svm.get_account(&v).unwrap();
    vd.data[64..72].copy_from_slice(&5u64.to_le_bytes());
    w.svm.set_account(v, vd).unwrap();
    let (t, l) = (w.balance(&w.a_token), w.lamports(&a.pubkey()));
    let rent = w.lamports(&bet) + w.lamports(&v);
    w.send("close", &[w.esc.close(n.pubkey(), bet, w.a_token, a.pubkey())], &n).unwrap();
    assert_eq!((w.balance(&w.a_token) - t, w.lamports(&a.pubkey()) - l), (5, rent));
}

#[test]
fn settle_pays_only_the_parties_accounts_and_any_of_theirs() {
    let mut w = World::new();
    let bet = w.active(1, 1, 1);
    let n0 = w.neutral[0];
    let r = w.reading(&n0, b"0.05");
    w.submit(bet, r).unwrap();
    let end = u64::from_le_bytes(w.data(&bet)[B::WINDOW_END_SLOT..B::WINDOW_END_SLOT + 8].try_into().unwrap());
    w.warp(end + 1);
    let n = w.n.insecure_clone();
    let mine = token_acct(&mut w.svm, &n.pubkey(), 0);
    assert!(w.send("settle", &[w.esc.settle(n.pubkey(), bet, mine, w.b_token)], &n).is_err(), "A's payment to another owner");
    // A fresh account of A's (anyone can make one): A cannot hold settlement up by closing its own.
    let fresh = token_acct(&mut w.svm, &w.a.pubkey(), 0);
    w.send("settle", &[w.esc.settle(n.pubkey(), bet, fresh, w.b_token)], &n).unwrap();
    assert_eq!(w.balance(&fresh), STAKE_A + STAKE_B);
}

#[test]
fn a_later_reading_extends_the_window_so_none_lands_unanswerable() {
    let mut w = World::new();
    let bet = w.active(1, 1, 2);
    let (n0, n1) = (w.neutral[0], w.neutral[1]);
    let r = w.reading(&n0, b"0.05");
    w.submit(bet, r).unwrap();
    let end0 = u64::from_le_bytes(w.data(&bet)[B::WINDOW_END_SLOT..B::WINDOW_END_SLOT + 8].try_into().unwrap());
    w.warp(end0 - 1);
    let now = w.now().1 as u64;
    let r = w.reading_with(&n1, b"0.01", now, &|_| {});
    w.submit(bet, r).unwrap();
    let end1 = u64::from_le_bytes(w.data(&bet)[B::WINDOW_END_SLOT..B::WINDOW_END_SLOT + 8].try_into().unwrap());
    assert_eq!(end1, end0 - 1 + WINDOW);
    w.warp(end0 + 1);
    assert!(custom(&w.settle(bet).unwrap_err(), refuse::STATE), "the window was extended");
    w.warp(end1 + 1);
    w.settle(bet).unwrap();
    assert_eq!(w.row(&bet), (state::REFUNDED, 4, 3));
}

/// A request the base program itself fulfilled through B's own seat (a canned TLS session: real
/// ChaCha20-Poly1305 records, B's seat's real Jorts release, opened on-chain) is evidence for A.
/// Then the request is closed and B's seat is closed: the evidence stands (the bet holds the
/// question and the seat's address), and an opposing reading from A's own seat still lands, so
/// the bet is contested and refunds (row 2).
#[test]
fn the_base_programs_own_reading_is_evidence_and_closing_its_accounts_changes_nothing() {
    let mut w = World::new();
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    let bet = w.active(1, 1, 1);
    let (a, b, n) = (w.a.insecure_clone(), w.b.insecure_clone(), w.n.insecure_clone());
    let req = w.b_seat_reading(&a, 77);
    // B's own seat says A.
    w.submit(bet, req).unwrap();
    assert_eq!(Bet::read(&w.data(&bet)).unwrap().for_a(), 1 << pqtlsn_escrow::SEAT_B);
    // Settle the request (the seat fee to B), close it at once (its requester), and B closes its seat.
    let b_seat_token = token_acct(&mut w.svm, &b.pubkey(), 0);
    w.send("settle_request", &[w.ix.settle(req, w.seat_b, w.a_token, w.a_token, b_seat_token)], &n).unwrap();
    w.send("close_buffer", &[w.ix.close_buffer_to(req, w.ix.pdas.buffer(&a.pubkey(), &req), a.pubkey())], &n).unwrap();
    w.send("close_request", &[w.ix.close_request(a.pubkey(), req, &w.data(&req), w.a_token, a.pubkey()).unwrap()], &a).unwrap();
    w.send("close_seat", &[w.ix.close_seat(b.pubkey(), w.seat_b)], &b).unwrap();
    assert!(w.svm.get_account(&req).is_none_or(|x| x.lamports == 0), "the request is gone");
    // A's own seat says B: still taken, after the evidence's accounts are gone.
    let sa = w.seat_a;
    let r = w.reading(&sa, b"0.0399");
    w.submit(bet, r).unwrap();
    w.settle_late(bet).unwrap();
    assert_eq!(w.row(&bet), (state::REFUNDED, 2, 3));
    assert_eq!(paid(&w, before), (-((100_000 + rq::builder_share(100_000)) as i64), 0), "the stakes back; only A's request fee moved");
    assert_eq!(w.balance(&b_seat_token), 100_000, "B's seat was paid its fee for serving");
    let mut rows: Vec<_> = w.cu.iter().filter(|(l, _)| ["propose", "accept", "submit", "settle"].contains(&l.as_str())).collect();
    rows.dedup_by(|x, y| x.0 == y.0);
    for (l, cu) in rows {
        println!("escrow {l:<8} {cu:>7} CU");
    }
}

/// A bet from proposal to its rent back in seven transactions, each the program takes together:
/// `Propose`; `Accept`; the request (A proving for itself through B's own seat); its upload and
/// `Commit`; B's seat's release carrying the first `Open`; `Submit` riding in the transaction that
/// settles and closes the request (`pqtlsn-sol escrow ask`); and after the window `Settle` and
/// `Close` together (`EscrowIx::settle_and_close`, as `pqtlsn-sol escrow settle` sends them), which
/// returns the bet's and its vault's rent to A at settlement. A refused part refuses the whole: a
/// `Submit` of the same reading again rides with nothing.
#[test]
fn a_bet_runs_in_seven_transactions_and_its_rent_returns_at_settlement() {
    let mut w = World::new();
    let start = w.cu.len();
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    let bet = w.active(1, 1, 1);
    let (a, b) = (w.a.insecure_clone(), w.b.insecure_clone());
    let req = w.b_seat_reading(&a, 78);
    // Submit, Settle, CloseBuffer and CloseRequest of the request: one transaction of A's.
    let b_seat_token = token_acct(&mut w.svm, &b.pubkey(), 0);
    let finish = |w: &World| {
        let d = w.data(&req);
        vec![
            w.esc.submit(a.pubkey(), bet, req),
            w.ix.settle(req, w.seat_b, w.a_token, w.a_token, b_seat_token),
            w.ix.close_buffer_to(req, w.ix.pdas.buffer(&a.pubkey(), &req), a.pubkey()),
            w.ix.close_request(a.pubkey(), req, &d, w.a_token, a.pubkey()).unwrap(),
        ]
    };
    let merged = finish(&w);
    w.send("submit+settle+close", &merged, &a).unwrap();
    assert!(w.svm.get_account(&req).is_none_or(|x| x.lamports == 0), "the request is closed");
    assert_eq!(Bet::read(&w.data(&bet)).unwrap().for_a(), 1 << pqtlsn_escrow::SEAT_B, "B's own seat said A");
    // Settle and Close after the window: the stakes to A, the rent of the bet and its vault to A.
    let end = u64::from_le_bytes(w.data(&bet)[B::WINDOW_END_SLOT..B::WINDOW_END_SLOT + 8].try_into().unwrap());
    w.warp(end + 1);
    let n = w.n.insecure_clone();
    let rent = w.lamports(&bet) + w.lamports(&w.esc.vault(&bet));
    let lamports = w.lamports(&a.pubkey());
    w.send("settle+close", &w.esc.settle_and_close(n.pubkey(), bet, w.a_token, w.b_token, a.pubkey()), &n).unwrap();
    assert_eq!(w.lamports(&a.pubkey()) - lamports, rent, "A's rent back at settlement");
    assert!(w.svm.get_account(&bet).is_none_or(|x| x.lamports == 0), "the bet is closed");
    assert_eq!(paid(&w, before).1, -(STAKE_B as i64), "B's stake to A");
    let sent: Vec<&str> = w.cu[start..].iter().map(|(l, _)| l.as_str()).collect();
    assert_eq!(sent, ["propose", "accept", "create_request", "upload", "release+open", "submit+settle+close", "settle+close"]);
    // A part the program refuses refuses the whole transaction: another bet, the same request
    // submitted twice in one transaction with a settlement of a closed request lands nothing.
    let bet2 = w.active(2, 1, 1);
    let req2 = w.b_seat_reading(&a, 79);
    let twice = [w.esc.submit(a.pubkey(), bet2, req2), w.esc.submit(a.pubkey(), bet2, req2)];
    assert!(custom(&w.send("submit twice", &twice, &a).unwrap_err(), refuse::DUPLICATE));
    assert_eq!(w.data(&bet2)[B::STATE], state::ACTIVE, "nothing of a refused transaction landed");
}

/// A bet whose neutral side is an image on a platform: two TD seats nobody named, each running it,
/// read the value for A; each counts as one neutral seat of its own, and at q = 2 the bet settles to
/// A (row 3). A seat running another image, the image on another platform, a seat below the floors,
/// and the same seat twice are refused; a neutral reading from a prover the bet does not list is refused when it lists one.
#[test]
fn a_bet_with_an_attested_neutral_seat_settles() {
    let mut w = World::new();
    let m = [0x6d; 32];
    let (qb, keys) = (price_query().encode(), SPKI);
    let p = Propose { images: &m, platforms: &ON_PLATFORM, n_neutral: 0, ..w.terms(31, 2, 0, &qb, &keys) };
    let seats = w.seats(0);
    let bet = w.propose_with(&p, &seats).unwrap();
    w.accept(bet).unwrap();
    let (x, y) = (w.attested_seat(m, 17), w.attested_seat(m, 20));
    let r = w.reading(&x, b"0.05");
    w.submit(bet, r).unwrap();
    let again = w.reading(&x, b"0.05");
    assert!(custom(&w.submit(bet, again).unwrap_err(), pqtlsn_escrow::refuse::DUPLICATE), "one seat counts once");
    let other = w.attested_seat([0x6e; 32], 17);
    let r = w.reading(&other, b"0.05");
    assert!(custom(&w.submit(bet, r).unwrap_err(), pqtlsn_escrow::refuse::IMAGE));
    let elsewhere = w.attested_seat(m, 17);
    let r = w.reading_with(&elsewhere, b"0.05", DATE, &|d| d[rq::APPRAISAL + pqtlsn_sol_wire::attest::appraisal::PLATFORM] ^= 1);
    assert!(custom(&w.submit(bet, r).unwrap_err(), pqtlsn_escrow::refuse::PLATFORM), "the listed image on a platform the bet does not list");
    let low = w.attested_seat(m, 16);
    let r = w.reading(&low, b"0.05");
    assert!(custom(&w.submit(bet, r).unwrap_err(), pqtlsn_escrow::refuse::FLOOR));
    let r = w.reading(&y, b"0.05");
    w.submit(bet, r).unwrap();
    let d = w.data(&bet);
    assert_eq!(Bet::read(&d).unwrap().attested(pqtlsn_escrow::Side::A), &[x, y].concat()[..]);
    let before = (w.balance(&w.a_token), w.balance(&w.b_token));
    w.settle_late(bet).unwrap();
    assert_eq!(w.row(&bet).0, 3, "two neutral seats, nobody against: A");
    assert_eq!(paid(&w, before), ((STAKE_A + STAKE_B) as i64, 0));

    // A prover list: neutral evidence only from a listed prover.
    let listed = [0x77; 32];
    let p = Propose { images: &m, platforms: &ON_PLATFORM, n_neutral: 0, provers: &listed, ..w.terms(32, 1, 0, &qb, &keys) };
    let bet = w.propose_with(&p, &seats).unwrap();
    w.accept(bet).unwrap();
    let z = w.attested_seat(m, 17);
    let r = w.reading(&z, b"0.05");
    assert!(custom(&w.submit(bet, r).unwrap_err(), pqtlsn_escrow::refuse::PROVER), "proved by its requester, not the listed prover");
    let r = w.reading_with(&z, b"0.05", DATE, &|d| d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&listed));
    w.submit(bet, r).unwrap();
}
