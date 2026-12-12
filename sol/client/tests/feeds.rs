//! pqtlsn-feeds in LiteSVM (`docs/FEEDS.md` §6): every check of the reading rule, the key
//! history, the bounty and its notice, the Tally, idea K's `PostSigned`, and the closes.
//!
//! The program is built for these tests against the base program id `[0x9d; 32]` (the id the base
//! program's own LiteSVM tests load it at); the seats here declare the genesis `[7; 32]`:
//!
//! ```sh
//! cd sol/feeds/program && SOL_PQTLSN_BASE_PROGRAM=BcGQUH7bqpdZuDGgUuDFgSAmKw2bjynjj4e29g34JJdz \
//!   cargo-build-sbf --arch v3 --sbf-out-dir ../../target/deploy/litesvm -- --ignore-rust-version
//! ```
//!
//! (or `PQTLSN_FEEDS_SO`). The base program's request and seat accounts are written here byte for
//! byte as the base lays them out (`pqtlsn_sol_wire::account`), owned by the base program id: the
//! feeds program only reads them. `e2e.rs` records a request the base program itself fulfilled.

mod common;

use common::*;
use litesvm::LiteSVM;
use pqtlsn_crypto::hex;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_feeds_read::ix::err;
use pqtlsn_feeds_read::layout::{latest as la, signed as sg, source_key as sk, sponsorship as sp, tally as ta, topic as tp};
use pqtlsn_feeds_read::{bounty, k};
use pqtlsn_sol_client::feeds::{FeedsIx, HostPda, Topic};
use pqtlsn_sol_client::sentry::Lists;
use pqtlsn_sol_client::{token, DREGG_MINT_MAINNET, TOKEN_2022};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_seat::jorts::JortsKey;
use pqtlsn_sol_seat::soltx;
use pqtlsn_sol_wire::accept::{Appraisal, Floors};
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use pqtlsn_sol_wire::attest::{appraisal as ap, INTEL_ROOT, MEASUREMENT_VERSION, TEE_TDX};
use pqtlsn_wire::digest;
use solana_keypair::Keypair;
use std::path::PathBuf;

const BASE: Address = [0x9d; 32];
const FEEDS: Address = [0xfe; 32];
const GENESIS: [u8; 32] = [7; 32];
const NAME: &[u8] = b"api.example.com";
const SPKI: [u8; 32] = [0x5a; 32];
const START: i64 = 1_796_800_000;
const SKEW: u32 = 600;
/// The measurement of the seat image the lists below accept attested seats by.
const MEASURED: [u8; 32] = [0x6d; 32];
/// The platform (`appraisal::PLATFORM`) the attested seats here run on.
const ON_PLATFORM: [u8; 32] = [0x7a; 32];

/// Seats by address only.
fn seats(s: &[Address]) -> Lists {
    Lists { seats: s.to_vec(), ..Lists::default() }
}

/// Any attested seat running the image [`MEASURED`] on [`ON_PLATFORM`], evaluation 17 or later,
/// and `seats` by address.
fn measured(seats: &[Address]) -> Lists {
    Lists {
        seats: seats.to_vec(),
        images: vec![MEASURED],
        platforms: vec![ON_PLATFORM],
        floors: Floors { max_status: 1, min_tcb_eval: 17, min_tcb_date: 0 },
        provers: vec![],
    }
}

fn so_path() -> PathBuf {
    std::env::var_os("PQTLSN_FEEDS_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/litesvm/pqtlsn_feeds.so"))
}

fn template_bytes(text: &[u8]) -> Vec<u8> {
    [&(text.len() as u32).to_be_bytes()[..], text, &0u32.to_be_bytes()].concat()
}

fn price_query() -> [u8; rq::QUERY_SIZE] {
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, true).unwrap().encode()
}

fn price_topic() -> Topic {
    Topic {
        name: NAME.to_vec(),
        template: template_bytes(b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n"),
        query_index: 0,
        query: price_query(),
        max_skew_s: SKEW,
    }
}

fn key_topic() -> Topic {
    Topic {
        name: NAME.to_vec(),
        template: template_bytes(b"GET /.well-known/pqtlsn-key HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n"),
        query_index: 0,
        query: Query::json(b"application/json", &[], TYPE_STRING, 4096, true).unwrap().encode(),
        max_skew_s: SKEW,
    }
}

/// A base request: everything the reading rule reads.
#[derive(Clone)]
struct Req {
    seat: Address,
    requester: Address,
    /// The key that committed it (its prover).
    submitter: Address,
    name: Vec<u8>,
    spki: [u8; 32],
    template: [u8; 32],
    queries: Vec<[u8; rq::QUERY_SIZE]>,
    state: u8,
    shape: u8,
    kind: u8,
    value: Vec<u8>,
    date: u64,
    magic: [u8; 8],
    owner: Address,
    /// The appraisal `Commit` copied from the seat's record (zero: not attested).
    appraisal: [u8; ap::LEN],
}

impl Req {
    fn bytes(&self) -> Vec<u8> {
        let mut r = vec![0u8; rq::HEAD_LEN + rq::QUERY_SIZE * self.queries.len()];
        r[..8].copy_from_slice(&self.magic);
        r[rq::STATE] = self.state;
        r[rq::N_QUERIES] = self.queries.len() as u8;
        r[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32].copy_from_slice(&self.spki);
        r[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&digest::server_id(&Keccak256, &self.name, &self.spki).unwrap());
        r[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&self.template);
        for (i, q) in self.queries.iter().enumerate() {
            r[rq::QUERY + i * rq::QUERY_STRIDE..][..rq::QUERY_SIZE].copy_from_slice(q);
        }
        r[rq::SEAT..rq::SEAT + 32].copy_from_slice(self.seat.as_ref());
        r[rq::APPRAISAL..rq::APPRAISAL + ap::LEN].copy_from_slice(&self.appraisal);
        r[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(self.requester.as_ref());
        r[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(self.submitter.as_ref());
        r[rq::REQUEST_SHAPE] = self.shape;
        r[rq::RESULT_KIND] = self.kind;
        r[rq::RESULT_LEN] = self.value.len() as u8;
        r[rq::RESULT_VALUE..rq::RESULT_VALUE + self.value.len()].copy_from_slice(&self.value);
        r[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&self.date.to_le_bytes());
        r[rq::COMMIT_SLOT..rq::COMMIT_SLOT + 8].copy_from_slice(&77u64.to_le_bytes());
        // Rows for queries 1..: right after the queries; each matched (code 0).
        let rows = r.len();
        r[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(rows as u32).to_le_bytes());
        for _ in 1..self.queries.len() {
            let mut row = vec![0u8; rq::RESULT_ROW_LEN];
            row[4] = self.kind;
            row[5] = self.value.len() as u8;
            row[8..8 + self.value.len()].copy_from_slice(&self.value);
            r.extend(row);
        }
        r
    }
}

struct World {
    svm: Svm,
    f: FeedsIx,
    payer: Keypair,
    nonce: u64,
    /// The platform (PPID hash) of each attested seat made here.
    platforms: std::collections::HashMap<Address, [u8; 32]>,
    /// The appraisal of each attested seat, which `Commit` copies into its requests.
    appraisals: std::collections::HashMap<Address, [u8; ap::LEN]>,
}

fn custom(e: &str) -> Option<u32> {
    let i = e.find("Custom(")?;
    e[i + 7..].split(')').next()?.parse().ok()
}

impl World {
    fn new() -> Self {
        let mut svm = Svm(LiteSVM::new());
        svm.add_program_from_file(FEEDS, so_path()).expect("build the feeds program for LiteSVM: see this file's header");
        let mint = DREGG_MINT_MAINNET;
        svm.set_account(mint, account(&TOKEN_2022, 10_000_000, token::mint(&mint, 10_000_000_000))).unwrap();
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
        let mut w = World {
            svm,
            f: FeedsIx { program: FEEDS, base: BASE, mint },
            payer,
            nonce: 0,
            platforms: std::collections::HashMap::new(),
            appraisals: std::collections::HashMap::new(),
        };
        w.set_clock(1_000, START);
        w
    }

    fn set_clock(&mut self, slot: u64, unix: i64) {
        let mut c: solana_clock::Clock = self.svm.get_sysvar();
        c.slot = slot;
        c.unix_timestamp = unix;
        self.svm.set_sysvar(&c);
    }
    fn now(&self) -> (u64, i64) {
        let c: solana_clock::Clock = self.svm.get_sysvar();
        (c.slot, c.unix_timestamp)
    }
    /// Advance the clock `secs` seconds and `secs × 2.5` slots.
    fn wait(&mut self, secs: i64) {
        let (s, u) = self.now();
        self.set_clock(s + (secs as u64) * 5 / 2, u + secs);
    }

    fn send(&mut self, ixs: &[Instruction], extra: &[&Keypair]) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let mut all = vec![soltx::compute_budget(1_400_000, 0)[0].clone()];
        all.extend_from_slice(ixs);
        let tx = legacy_tx(&all, &self.payer, extra, self.svm.latest_blockhash());
        self.svm.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|e| format!("{:?} {}", e.err, e.meta.logs.join("\n")))
    }
    fn send_v1(&mut self, ixs: &[Instruction]) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let tx = v1_tx(ixs, &[&self.payer], self.svm.latest_blockhash())?;
        self.svm.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|e| format!("{:?} {}", e.err, e.meta.logs.join("\n")))
    }
    /// The custom error code `ixs` fail with.
    fn refused(&mut self, ixs: &[Instruction], extra: &[&Keypair]) -> u32 {
        let e = self.send(ixs, extra).expect_err("refused");
        custom(&e).unwrap_or_else(|| panic!("not a custom error: {e}"))
    }

    fn data(&self, a: &Address) -> Vec<u8> {
        self.svm.get_account(a).map(|a| a.data).unwrap_or_default()
    }
    fn lamports(&self, a: &Address) -> u64 {
        self.svm.get_account(a).map_or(0, |a| a.lamports)
    }
    fn balance(&self, a: &Address) -> u64 {
        let d = self.data(a);
        if d.is_empty() {
            0
        } else {
            token::amount(&d)
        }
    }
    fn token(&mut self, owner: &Address, amount: u64) -> Address {
        let a = unique();
        self.svm.set_account(a, account(&TOKEN_2022, 10_000_000, token::account(&DREGG_MINT_MAINNET, owner, amount))).unwrap();
        a
    }

    /// A live seat of the base program, owned by a fresh key, declaring [`GENESIS`].
    fn seat(&mut self) -> Address {
        let a = unique();
        let mut d = vec![0u8; st::len(10)];
        d[..8].copy_from_slice(&st::MAGIC);
        d[st::HEIGHT] = 10;
        d[st::OWNER..st::OWNER + 32].copy_from_slice(&unique());
        d[st::GENESIS..st::GENESIS + 32].copy_from_slice(&GENESIS);
        self.svm.set_account(a, account(&BASE, 10_000_000, d)).unwrap();
        a
    }

    /// A seat nobody lists, attested: a live seat of the base program, TDX, running `measurement`
    /// (the image) on [`ON_PLATFORM`], appraised at evaluation `eval`, under Intel's root (the root
    /// of a base program at any id but the test-root one), on a machine of its own. Its requests
    /// carry that appraisal, as `Commit` copies it (`rq::APPRAISAL`).
    fn attested_seat(&mut self, measurement: [u8; 32], eval: u32) -> Address {
        self.attested_on(measurement, eval, unique())
    }

    /// [`World::attested_seat`] on the platform whose PPID hash is `platform`: several seat
    /// identities of one TDX host share it.
    fn attested_on(&mut self, measurement: [u8; 32], eval: u32, platform: [u8; 32]) -> Address {
        let seat = self.seat();
        self.platforms.insert(seat, platform);
        let mut a = [0u8; ap::LEN];
        a[ap::TEE] = TEE_TDX;
        a[ap::MEASUREMENT_VERSION] = MEASUREMENT_VERSION;
        a[ap::IMAGE..ap::IMAGE + 32].copy_from_slice(&measurement);
        a[ap::PLATFORM..ap::PLATFORM + 32].copy_from_slice(&ON_PLATFORM);
        a[ap::ROOT..ap::ROOT + 32].copy_from_slice(&INTEL_ROOT);
        a[ap::TCB_EVAL..ap::TCB_EVAL + 4].copy_from_slice(&eval.to_le_bytes());
        a[ap::PPID_HASH..ap::PPID_HASH + 32].copy_from_slice(&platform);
        self.appraisals.insert(seat, a);
        seat
    }

    /// What lists taking attested seats by measurement count `seat` as: its platform if it was made
    /// attested here, else (a seat they list) its address.
    fn machine(&self, seat: &Address) -> [u8; 32] {
        self.platforms.get(seat).copied().unwrap_or(*seat)
    }

    /// Close `seat` as the base program's `CloseSeat` does: the account is gone.
    fn close_seat(&mut self, seat: &Address) {
        self.svm.set_account(*seat, solana_account::Account::default()).unwrap();
        assert!(self.svm.get_account(seat).is_none_or(|a| a.lamports == 0 && a.data.is_empty()));
    }

    /// A fulfilled request of `seat` for [`price_topic`] dated `date` (unix), `value` its answer.
    fn req(&self, seat: Address, requester: Address, date: i64, value: &[u8]) -> Req {
        let t = price_topic();
        Req {
            seat,
            requester,
            submitter: requester,
            name: NAME.to_vec(),
            spki: SPKI,
            template: t.template_digest(),
            queries: vec![t.query],
            state: rq::FULFILLED,
            shape: rq::SHAPE_JOINT,
            kind: TYPE_NUMBER,
            value: value.to_vec(),
            date: date as u64,
            magic: rq::MAGIC,
            owner: BASE,
            appraisal: self.appraisals.get(&seat).copied().unwrap_or([0; ap::LEN]),
        }
    }
    fn put(&mut self, r: &Req) -> Address {
        self.nonce += 1;
        let a = unique();
        self.svm.set_account(a, account(&r.owner, 10_000_000, r.bytes())).unwrap();
        a
    }

    /// The topic of `t`, created unless it exists.
    fn create_topic(&mut self, t: &Topic) -> Address {
        let a = self.f.topic(t);
        if self.data(&a).is_empty() {
            let ix = self.f.create_topic(self.payer.pubkey(), t);
            self.send(&[ix], &[]).unwrap();
        }
        a
    }

    /// Record `r` (put on-chain) into `topic`, paying `sponsorships`' bounties to `keeper_token`.
    fn record(&mut self, topic: Address, r: &Req, keeper_token: Address, sponsorships: &[Address]) -> Result<u64, String> {
        let req = self.put(r);
        let ix = self.f.record(self.payer.pubkey(), topic, req, r.seat, keeper_token, sponsorships);
        self.send(&[ix], &[])
    }

    fn u64_at(&self, a: &Address, at: usize) -> u64 {
        u64::from_le_bytes(self.data(a)[at..at + 8].try_into().unwrap())
    }
    fn i64_at(&self, a: &Address, at: usize) -> i64 {
        i64::from_le_bytes(self.data(a)[at..at + 8].try_into().unwrap())
    }
    fn u32_at(&self, a: &Address, at: usize) -> u32 {
        u32::from_le_bytes(self.data(a)[at..at + 4].try_into().unwrap())
    }
}

// ---------------------------------------------------------------------------------------------
// Topics and Record.

#[test]
fn feeds_a_topic_is_created_once_at_its_terms_and_shows_its_question() {
    let mut w = World::new();
    let t = price_topic();
    let topic = w.create_topic(&t);
    let d = w.data(&topic);
    assert_eq!(d.len(), tp::HEAD + t.template.len());
    assert_eq!(Topic::from_account(&d).unwrap(), t);
    assert_eq!(d[tp::TOPIC_ID..tp::TOPIC_ID + 32], w.f.topic_id(&t));
    assert_eq!(d[tp::BASE_PROGRAM..tp::BASE_PROGRAM + 32], BASE);
    // The same question again meets the account; another skew is another topic.
    let ix = w.f.create_topic(w.payer.pubkey(), &t);
    assert_eq!(w.refused(&[ix], &[]), err::IN_USE, "the same question meets its account");
    let t2 = Topic { max_skew_s: 120, ..t.clone() };
    assert_ne!(w.create_topic(&t2), topic);
    // A skew at FRESH_S, a template under another digest, an invalid query: refused.
    for bad in [
        Topic { max_skew_s: 60, ..t.clone() },
        Topic { max_skew_s: 86_401, ..t.clone() },
        Topic { query: [0; rq::QUERY_SIZE], ..t.clone() },
        Topic { query_index: rq::MAX_QUERIES as u8, ..t.clone() },
    ] {
        let ix = w.f.create_topic(w.payer.pubkey(), &bad);
        assert_eq!(w.refused(&[ix], &[]), err::BAD_DATA);
    }
    let mut ix = w.f.create_topic(w.payer.pubkey(), &Topic { name: b"api2.example.com".to_vec(), ..t.clone() });
    let at = ix.data.len() - 1;
    ix.data[at] ^= 1;
    assert_eq!(w.refused(&[ix], &[]), err::BAD_DATA, "template bytes not under the digest");
}

#[test]
fn feeds_record_takes_a_reading_and_refuses_each_check_alone() {
    let mut w = World::new();
    let topic = w.create_topic(&price_topic());
    let seat = w.seat();
    let keeper = unique();
    let (_, now) = w.now();
    let good = w.req(seat, keeper, now - 10, b"0.0421");
    let nr = err::not_reading;
    let mut cases: Vec<(&str, Req, u32)> = Vec::new();
    let mut c = |label: &'static str, f: &dyn Fn(&mut Req), code: u32| {
        let mut r = good.clone();
        f(&mut r);
        cases.push((label, r, code));
    };
    c("another program", &|r| r.owner = unique(), nr(1));
    c("a request magic no build knows", &|r| r.magic = *b"PQSLREQ8", nr(1));
    c("unanswered", &|r| r.state = rq::UNANSWERED, nr(2));
    c("released, not opened", &|r| r.state = rq::RELEASED, nr(2));
    c("another server name", &|r| r.name = b"api.example.org".to_vec(), nr(3));
    c("another template", &|r| r.template = [1; 32], nr(4));
    c("another query", &|r| r.queries[0][0] ^= 1, nr(5));
    c("the query at another index", &|r| r.queries.insert(0, [0; rq::QUERY_SIZE]), nr(5));
    c("a prover-held tail", &|r| r.shape = rq::SHAPE_PROVER_TAIL, nr(8));
    c("no Date", &|r| r.date = 0, nr(9));
    c("older than max_skew", &|r| r.date = (START - i64::from(SKEW) - 1) as u64, nr(10));
    c("more than FUTURE_S ahead", &|r| r.date = (START + 61) as u64, nr(10));
    for (label, r, code) in cases {
        let req = w.put(&r);
        let ix = w.f.record(w.payer.pubkey(), topic, req, seat, unique(), &[]);
        assert_eq!(w.refused(&[ix], &[]), code, "{label}");
    }
    // The seat is the request's: its Latest is at that seat's address (passing another seat's is
    // refused).
    let other = w.seat();
    let req = w.put(&w.req(other, keeper, now - 10, b"1"));
    let ix = w.f.record(w.payer.pubkey(), topic, req, seat, unique(), &[]);
    assert_eq!(w.refused(&[ix], &[]), err::BAD_ADDRESS, "another seat's Latest");

    // The good one, then the same Date and an older one.
    w.record(topic, &good, unique(), &[]).unwrap();
    let latest = w.f.latest(&topic, &seat);
    let l = w.data(&latest);
    assert_eq!(l.len(), la::LEN);
    assert_eq!(&l[la::VALUE..la::VALUE + 6], b"0.0421");
    assert_eq!((l[la::KIND], l[la::VALUE_LEN]), (TYPE_NUMBER, 6));
    assert_eq!(w.u64_at(&latest, la::DATE), (now - 10) as u64);
    assert_eq!(l[la::KEEPER..la::KEEPER + 32], keeper);
    assert_eq!((&l[la::SUBMITTER..la::SUBMITTER + 32], Appraisal::kept(&l[la::APPRAISAL..])), (&keeper[..], None), "its prover; no attestation");
    assert_eq!(w.u32_at(&topic, tp::LATEST_COUNT), 1);
    for date in [now - 10, now - 11] {
        let r = w.req(seat, keeper, date, b"0.05");
        let req = w.put(&r);
        let ix = w.f.record(w.payer.pubkey(), topic, req, seat, unique(), &[]);
        assert_eq!(w.refused(&[ix], &[]), err::NOT_NEWER, "date {date}");
    }
    // A query at index 1 of a two-query request, for a topic asking index 1.
    let t1 = Topic { query_index: 1, ..price_topic() };
    let topic1 = w.create_topic(&t1);
    let mut r = w.req(seat, keeper, now - 5, b"7");
    r.queries = vec![[0; rq::QUERY_SIZE], price_query()];
    r.queries[0] = Query::json(b"application/json", &[Seg::Key(b"x")], TYPE_NUMBER, 1 << 20, true).unwrap().encode();
    w.record(topic1, &r, unique(), &[]).unwrap();
    assert_eq!(&w.data(&w.f.latest(&topic1, &seat))[la::VALUE..la::VALUE + 1], b"7");
}

#[test]
fn feeds_the_key_history_keeps_runs_on_the_chain_clock() {
    let mut w = World::new();
    let topic = w.create_topic(&price_topic());
    let seat = w.seat();
    let latest = w.f.latest(&topic, &seat);
    let keeper = unique();
    let key_entry = |w: &World, spki: [u8; 32]| -> Option<(i64, i64, u32)> {
        let d = w.data(&latest);
        (0..usize::from(d[la::N_KEYS])).map(|j| la::KEYS + j * la::KEY_LEN).find(|&at| d[at..at + 32] == spki).map(|at| {
            (
                i64::from_le_bytes(d[at + 32..at + 40].try_into().unwrap()),
                i64::from_le_bytes(d[at + 40..at + 48].try_into().unwrap()),
                u32::from_le_bytes(d[at + 48..at + 52].try_into().unwrap()),
            )
        })
    };
    let read = |w: &mut World, spki: [u8; 32], back: i64| {
        w.wait(100);
        let (_, now) = w.now();
        let mut r = w.req(seat, keeper, now - back, b"1");
        r.spki = spki;
        w.record(topic, &r, unique(), &[]).unwrap();
    };
    let (a, b) = ([0xa1; 32], [0xb2; 32]);
    read(&mut w, a, 0);
    let first_a = w.now().1;
    read(&mut w, b, 0);
    let first_b = w.now().1;
    for _ in 0..3 {
        read(&mut w, a, 0);
        read(&mut w, b, 0);
    }
    assert_eq!(key_entry(&w, a).map(|e| (e.0, e.2)), Some((first_a, 4)), "alternating keys keep their first_unix");
    assert_eq!(key_entry(&w, b).map(|e| (e.0, e.2)), Some((first_b, 4)));
    assert_eq!(w.data(&latest)[la::SPKI..la::SPKI + 32], b);
    // Unseen for RUN_GAP_S: a new run.
    w.wait(pqtlsn_feeds_read::RUN_GAP_S);
    read(&mut w, a, 0);
    assert_eq!(key_entry(&w, a), Some((w.now().1, w.now().1, 1)));
    // A reading back-dated by max_skew does not age its key: times are the chain's.
    let c = [0xc3; 32];
    w.wait(i64::from(SKEW));
    read(&mut w, c, i64::from(SKEW) - 1);
    assert_eq!(key_entry(&w, c).map(|e| e.0), Some(w.now().1));
    // A fifth key replaces the least recently seen (b).
    let d = [0xd4; 32];
    read(&mut w, [0xe5; 32], 0);
    assert_eq!(w.data(&latest)[la::N_KEYS], 4);
    read(&mut w, d, 0);
    assert_eq!(w.data(&latest)[la::N_KEYS], 4);
    assert_eq!(key_entry(&w, b), None, "the least recently seen key went");
    assert!(key_entry(&w, a).is_some() && key_entry(&w, c).is_some() && key_entry(&w, d).is_some());
}

// ---------------------------------------------------------------------------------------------
// The bounty.

struct Sponsored {
    topic: Address,
    seat: Address,
    funder: Keypair,
    funder_token: Address,
    sponsorship: Address,
}

fn sponsored(w: &mut World, rate: u64, cap: u64, amount: u64) -> Sponsored {
    let topic = w.create_topic(&price_topic());
    let seat = w.seat();
    let funder = Keypair::new();
    w.svm.airdrop(&funder.pubkey(), 10_000_000_000).unwrap();
    let funder_token = w.token(&funder.pubkey(), 10_000_000_000);
    // One slot, pinned to the one seat listed.
    let ix = w.f.sponsor(funder.pubkey(), topic, funder_token, 1, rate, cap, 1, &[seat], &seats(&[seat]), amount).unwrap();
    w.send(&[ix], &[&funder]).unwrap();
    let sponsorship = w.f.sponsorship(&topic, &funder.pubkey(), 1);
    Sponsored { topic, seat, funder, funder_token, sponsorship }
}

impl World {
    /// A refresh by `keeper` (the request's requester) dated `back` seconds ago; what it was paid.
    fn refresh(&mut self, s: &Sponsored, keeper: &Address, keeper_token: Address, back: i64) -> Result<u64, String> {
        let (_, now) = self.now();
        let before = self.balance(&keeper_token);
        let r = self.req(s.seat, *keeper, now - back, b"0.0421");
        self.record(s.topic, &r, keeper_token, &[s.sponsorship])?;
        Ok(self.balance(&keeper_token) - before)
    }
}

#[test]
fn feeds_the_bounty_is_the_cap_after_cap_over_rate_and_never_more() {
    let mut w = World::new();
    let (rate, cap) = (10, 36_000);
    let s = sponsored(&mut w, rate, cap, 1_000_000);
    let sp_data = w.data(&s.sponsorship);
    // Its head, one slot and its lists sized to the one seat they list: 152 + 88 + 49 bytes (four
    // counts, the seat, the floors), and the rent of those.
    assert_eq!(sp_data.len(), sp::slot_at(1) + 4 + 32 + 13);
    assert_eq!(sp_data.len(), 289);
    assert_eq!(w.lamports(&s.sponsorship), w.svm.minimum_balance_for_rent_exemption(289));
    assert_eq!(w.balance(&w.f.vault(&s.sponsorship)), 1_000_000);
    assert_eq!(w.u32_at(&s.topic, tp::REF_COUNT), 1);
    let keeper = unique();
    let kt = w.token(&keeper, 0);
    w.wait((cap / rate) as i64);
    assert_eq!(w.refresh(&s, &keeper, kt, 0).unwrap(), cap);
    w.wait(2 * (cap / rate) as i64);
    assert_eq!(w.refresh(&s, &keeper, kt, 5).unwrap(), cap, "waiting past cap/rate earns nothing more");
    // A fresh reading one second later is paid one second.
    w.wait(1);
    assert_eq!(w.refresh(&s, &keeper, kt, 0).unwrap(), rate);
}

#[test]
fn feeds_a_stale_reading_is_paid_less_and_the_rest_stays_banked() {
    let mut w = World::new();
    let s = sponsored(&mut w, 1, 1_000, 1_000_000);
    let keeper = unique();
    let kt = w.token(&keeper, 0);
    w.wait(5_000);
    let half_age = (i64::from(SKEW) + 60) / 2;
    assert_eq!(w.refresh(&s, &keeper, kt, half_age).unwrap(), 500);
    assert_eq!(w.u64_at(&s.sponsorship, sp::slot_at(0) + sp::S_BANKED), 500);
    w.wait(1);
    assert_eq!(w.refresh(&s, &keeper, kt, 0).unwrap(), 501, "the other half and one second's accrual");
    assert_eq!(w.u64_at(&s.sponsorship, sp::slot_at(0) + sp::S_BANKED), 0);
    // At max_skew nothing is paid; the accrual stays.
    w.wait(700);
    assert_eq!(w.refresh(&s, &keeper, kt, i64::from(SKEW)).unwrap(), 0);
    assert_eq!(w.u64_at(&s.sponsorship, sp::slot_at(0) + sp::S_BANKED), 700);
}

#[test]
fn feeds_a_front_runner_who_sends_anothers_request_pays_the_requester() {
    let mut w = World::new();
    let s = sponsored(&mut w, 10, 1_000, 1_000_000);
    let keeper = unique();
    let kt = w.token(&keeper, 0);
    let thief = unique();
    let thief_token = w.token(&thief, 0);
    w.wait(1_000);
    let (_, now) = w.now();
    let r = w.req(s.seat, keeper, now, b"1");
    // The front-runner sends the keeper's request naming its own token account: refused.
    let req = w.put(&r);
    let ix = w.f.record(w.payer.pubkey(), s.topic, req, s.seat, thief_token, &[s.sponsorship]);
    assert!(w.send(&[ix], &[]).is_err());
    // Sending it to the keeper's account pays the keeper, whoever sent it.
    let ix = w.f.record(w.payer.pubkey(), s.topic, req, s.seat, kt, &[s.sponsorship]);
    w.send(&[ix], &[]).unwrap();
    assert_eq!((w.balance(&kt), w.balance(&thief_token)), (1_000, 0));
}

/// Review F1: a third party Records the keeper's reading with no sponsorship accounts. The
/// keeper's own Record of the same request then still claims the bounty, once per sponsorship.
#[test]
fn feeds_a_reading_recorded_without_sponsorships_still_pays_its_requester_once() {
    let mut w = World::new();
    let s = sponsored(&mut w, 10, 1_000, 1_000_000);
    let keeper = unique();
    let kt = w.token(&keeper, 0);
    w.wait(1_000);
    let (_, now) = w.now();
    let req = w.put(&w.req(s.seat, keeper, now, b"1"));
    let latest = w.f.latest(&s.topic, &s.seat);
    // The griefer records it first, paying nothing out.
    let ix = w.f.record(w.payer.pubkey(), s.topic, req, s.seat, unique(), &[]);
    w.send(&[ix], &[]).unwrap();
    let count = w.u32_at(&latest, la::COUNT);
    // The same reading again with nothing to pay: refused, nothing changes.
    let ix = w.f.record(w.payer.pubkey(), s.topic, req, s.seat, kt, &[]);
    assert_eq!(w.refused(&[ix], &[]), err::NOT_NEWER);
    // The keeper's Record of the same request claims the bounty, and the Latest is not counted twice.
    w.wait(5);
    let ix = w.f.record(w.payer.pubkey(), s.topic, req, s.seat, kt, &[s.sponsorship]);
    w.send(&[ix], &[]).unwrap();
    assert_eq!(w.balance(&kt), 1_000);
    assert_eq!(w.u32_at(&latest, la::COUNT), count);
    // Once paid, the same reading pays nothing more, whoever sends it.
    w.wait(50);
    let ix = w.f.record(w.payer.pubkey(), s.topic, req, s.seat, kt, &[s.sponsorship]);
    w.send(&[ix], &[]).unwrap();
    assert_eq!(w.balance(&kt), 1_000);
    // Another request of the same Date is not the recorded reading.
    let other = w.put(&w.req(s.seat, keeper, now, b"2"));
    let ix = w.f.record(w.payer.pubkey(), s.topic, other, s.seat, kt, &[s.sponsorship]);
    assert_eq!(w.refused(&[ix], &[]), err::NOT_NEWER);
    // A newer reading is paid the accrual since the last payment.
    let r = w.req(s.seat, keeper, w.now().1, b"3");
    w.record(s.topic, &r, kt, &[s.sponsorship]).unwrap();
    assert_eq!(w.balance(&kt), 1_000 + 500);
}

#[test]
fn feeds_terms_changes_keep_the_accrual_and_cuts_wait_for_notice() {
    let mut w = World::new();
    let s = sponsored(&mut w, 10, 50_000, 1_000_000);
    let keeper = unique();
    let kt = w.token(&keeper, 0);
    w.wait(100);
    // A cut is pending for NOTICE_S; the accrual up to it stays at the old rate.
    let ix = w.f.set_terms(s.funder.pubkey(), s.sponsorship, 1, 5_000);
    w.send(&[ix], &[&s.funder]).unwrap();
    assert_eq!(w.u64_at(&s.sponsorship, sp::RATE), 10);
    assert_eq!(w.i64_at(&s.sponsorship, sp::PENDING_TERMS_AT), w.now().1 + pqtlsn_feeds_read::NOTICE_S);
    w.wait(pqtlsn_feeds_read::NOTICE_S - 1);
    assert_eq!(w.refresh(&s, &keeper, kt, 0).unwrap(), 10 * (100 + 599), "still the old terms");
    w.wait(11);
    // 1 s at the old rate up to the notice, then 10 s at the new.
    assert_eq!(w.refresh(&s, &keeper, kt, 0).unwrap(), 10 + 10);
    assert_eq!(w.u64_at(&s.sponsorship, sp::RATE), 1);
    // 1,000 banked at rate 10 (a stale reading pays nothing), then a cut keeps it as an amount
    // and a raise does not multiply it.
    let s = sponsored(&mut w, 10, 5_000, 1_000_000);
    w.wait(100);
    assert_eq!(w.refresh(&s, &keeper, kt, i64::from(SKEW)).unwrap(), 0);
    assert_eq!(w.u64_at(&s.sponsorship, sp::slot_at(0) + sp::S_BANKED), 1_000);
    let ix = w.f.set_terms(s.funder.pubkey(), s.sponsorship, 1, 600);
    w.send(&[ix], &[&s.funder]).unwrap();
    w.wait(pqtlsn_feeds_read::NOTICE_S);
    // The notice's 600 s accrue at 10 a second (capped at 5,000), then the new cap trims it.
    assert_eq!(w.refresh(&s, &keeper, kt, 0).unwrap(), 600);
    let s = sponsored(&mut w, 10, 5_000, 1_000_000);
    w.wait(100);
    assert_eq!(w.refresh(&s, &keeper, kt, i64::from(SKEW)).unwrap(), 0);
    let ix = w.f.set_terms(s.funder.pubkey(), s.sponsorship, 100, 50_000);
    w.send(&[ix], &[&s.funder]).unwrap();
    assert_eq!(w.u64_at(&s.sponsorship, sp::RATE), 100, "a raise applies at once");
    assert_eq!(w.i64_at(&s.sponsorship, sp::PENDING_TERMS_AT), 0);
    w.wait(1);
    assert_eq!(w.refresh(&s, &keeper, kt, 0).unwrap(), 1_100);
    // Only the funder sets terms.
    let stranger = Keypair::new();
    let ix = w.f.set_terms(stranger.pubkey(), s.sponsorship, 1_000, 1_000_000);
    assert_eq!(w.refused(&[ix], &[&stranger]), err::NOT_SIGNER);
}

#[test]
fn feeds_withdrawal_waits_for_notice_and_the_sponsorship_closes_empty() {
    let mut w = World::new();
    let s = sponsored(&mut w, 10, 1_000, 50_000);
    let vault = w.f.vault(&s.sponsorship);
    let ix = w.f.withdraw(s.funder.pubkey(), s.sponsorship, s.funder_token);
    assert_eq!(w.refused(&[ix], &[&s.funder]), err::TOO_EARLY, "nothing requested");
    let ix = w.f.request_withdraw(s.funder.pubkey(), s.sponsorship, u64::MAX);
    w.send(&[ix], &[&s.funder]).unwrap();
    w.wait(pqtlsn_feeds_read::NOTICE_S - 1);
    let ix = w.f.withdraw(s.funder.pubkey(), s.sponsorship, s.funder_token);
    assert_eq!(w.refused(std::slice::from_ref(&ix), &[&s.funder]), err::TOO_EARLY);
    // The vault keeps paying meanwhile.
    let keeper = unique();
    let kt = w.token(&keeper, 0);
    assert_eq!(w.refresh(&s, &keeper, kt, 0).unwrap(), 1_000);
    // Closing with a balance waits for the notice too.
    let closer = Keypair::new();
    w.svm.airdrop(&closer.pubkey(), 1_000_000_000).unwrap();
    let close = w.f.close_sponsorship(closer.pubkey(), s.funder.pubkey(), s.sponsorship, s.funder_token, s.topic);
    assert_eq!(w.refused(std::slice::from_ref(&close), &[&closer]), err::TOO_EARLY);
    w.wait(1);
    let before = w.balance(&s.funder_token);
    w.send(&[ix], &[&s.funder]).unwrap();
    assert_eq!(w.balance(&s.funder_token) - before, 49_000);
    assert_eq!(w.balance(&vault), 0);
    // Anyone closes it now; the rent goes to the funder.
    let rent = w.lamports(&s.sponsorship) + w.lamports(&vault);
    let funder_before = w.lamports(&s.funder.pubkey());
    w.send(&[close], &[&closer]).unwrap();
    assert_eq!(w.lamports(&s.funder.pubkey()) - funder_before, rent);
    assert_eq!(w.u32_at(&s.topic, tp::REF_COUNT), 0);
}

/// Review F3: a stranger's top-up between the funder's `Withdraw` and its `CloseSponsorship` no
/// longer holds the sponsorship open: the close pays what the vault holds (the stranger's units) to
/// the funder and closes, under the funder's notice of everything, which stands after the
/// `Withdraw`. The controls: with a balance and only a notice of an amount, the close is `IN_USE`
/// (the funder's units leave only after a notice of them), and the amount's `Withdraw` clears that
/// notice.
#[test]
fn feeds_a_top_up_after_the_withdrawal_goes_to_the_funder_at_the_close() {
    let mut w = World::new();
    let s = sponsored(&mut w, 10, 1_000, 50_000);
    let vault = w.f.vault(&s.sponsorship);
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let st = w.token(&stranger.pubkey(), 1_000);
    let close = w.f.close_sponsorship(stranger.pubkey(), s.funder.pubkey(), s.sponsorship, s.funder_token, s.topic);
    // A notice of an amount: the close is refused with a balance, before and after it runs, and its
    // Withdraw clears it.
    w.send(&[w.f.request_withdraw(s.funder.pubkey(), s.sponsorship, 20_000)], &[&s.funder]).unwrap();
    w.wait(pqtlsn_feeds_read::NOTICE_S);
    assert_eq!(w.refused(std::slice::from_ref(&close), &[&stranger]), err::IN_USE, "a notice of an amount is no notice of closing");
    w.send(&[w.f.withdraw(s.funder.pubkey(), s.sponsorship, s.funder_token)], &[&s.funder]).unwrap();
    assert_eq!((w.balance(&vault), w.i64_at(&s.sponsorship, sp::PENDING_WITHDRAW_AT)), (30_000, 0));
    // A notice of everything, its Withdraw, then a stranger's top-up.
    w.send(&[w.f.request_withdraw(s.funder.pubkey(), s.sponsorship, u64::MAX)], &[&s.funder]).unwrap();
    w.wait(pqtlsn_feeds_read::NOTICE_S);
    let before = w.balance(&s.funder_token);
    w.send(&[w.f.withdraw(s.funder.pubkey(), s.sponsorship, s.funder_token)], &[&s.funder]).unwrap();
    assert_eq!((w.balance(&s.funder_token) - before, w.balance(&vault)), (30_000, 0));
    assert_eq!(w.u64_at(&s.sponsorship, sp::PENDING_WITHDRAW), u64::MAX, "a notice of everything stands");
    w.send(&[w.f.top_up(stranger.pubkey(), s.sponsorship, st, 1)], &[&stranger]).unwrap();
    assert_eq!(w.balance(&vault), 1);
    // The close lands, the stranger's unit to the funder, the rent to the funder.
    let (units, rent, lamports) = (w.balance(&s.funder_token), w.lamports(&s.sponsorship) + w.lamports(&vault), w.lamports(&s.funder.pubkey()));
    w.send(&[close], &[&stranger]).unwrap();
    assert_eq!(w.balance(&s.funder_token) - units, 1, "the stranger's top-up, to the funder");
    assert_eq!(w.lamports(&s.funder.pubkey()) - lamports, rent);
    assert!(w.svm.get_account(&s.sponsorship).is_none_or(|a| a.lamports == 0));
    assert_eq!(w.u32_at(&s.topic, tp::REF_COUNT), 0);
}

#[test]
fn feeds_several_sponsorships_add_up_and_only_listed_seats_are_paid() {
    let mut w = World::new();
    let s = sponsored(&mut w, 10, 1_000, 1_000_000);
    let funder2 = Keypair::new();
    w.svm.airdrop(&funder2.pubkey(), 10_000_000_000).unwrap();
    let ft2 = w.token(&funder2.pubkey(), 1_000_000);
    let other_seat = w.seat();
    let ix = w.f.sponsor(funder2.pubkey(), s.topic, ft2, 7, 5, 300, 2, &[other_seat, s.seat], &seats(&[other_seat, s.seat]), 1_000_000).unwrap();
    w.send(&[ix], &[&funder2]).unwrap();
    let s2 = w.f.sponsorship(&s.topic, &funder2.pubkey(), 7);
    let keeper = unique();
    let kt = w.token(&keeper, 0);
    w.wait(1_000);
    let (_, now) = w.now();
    let r = w.req(s.seat, keeper, now, b"1");
    w.record(s.topic, &r, kt, &[s.sponsorship, s2]).unwrap();
    assert_eq!(w.balance(&kt), 1_000 + 300);
    // The same sponsorship twice in one Record is refused; a seat not listed is refused.
    w.wait(10);
    let r = w.req(s.seat, keeper, w.now().1, b"1");
    assert_eq!(w.record(s.topic, &r, kt, &[s.sponsorship, s.sponsorship]).map_err(|e| custom(&e)), Err(Some(err::BAD_DATA)));
    let unlisted = w.seat();
    let r = w.req(unlisted, keeper, w.now().1, b"1");
    assert_eq!(w.record(s.topic, &r, kt, &[s.sponsorship]).map_err(|e| custom(&e)), Err(Some(err::NOT_LISTED)));
    // A sponsorship of another topic.
    let t2 = Topic { max_skew_s: 300, ..price_topic() };
    let topic2 = w.create_topic(&t2);
    let r = w.req(s.seat, keeper, w.now().1, b"1");
    assert_eq!(w.record(topic2, &r, kt, &[s.sponsorship]).map_err(|e| custom(&e)), Err(Some(err::BAD_ADDRESS)));
    // Sponsor refuses duplicate seats (the lists' rule, before anything is signed) and zero terms.
    let funder3 = Keypair::new();
    w.svm.airdrop(&funder3.pubkey(), 10_000_000_000).unwrap();
    let ft3 = w.token(&funder3.pubkey(), 1_000_000);
    assert!(w.f.sponsor(funder3.pubkey(), s.topic, ft3, 1, 1, 1, 1, &[], &seats(&[s.seat, s.seat]), 0).is_err());
    assert!(w.f.sponsor(funder3.pubkey(), s.topic, ft3, 1, 0, 1, 1, &[], &seats(&[s.seat]), 0).is_err(), "the builder refuses zero terms");
    // The program refuses what the builder would not make: zero terms, no slot, more slots than
    // the seats listed with no measurement, a pin on no listed seat, more pins than slots, more
    // than MAX_SLOTS.
    let good = w.f.sponsor(funder3.pubkey(), s.topic, ft3, 1, 1, 1, 1, &[], &seats(&[s.seat]), 0).unwrap();
    let mut variants: Vec<(&str, Instruction)> = Vec::new();
    for (why, at, byte) in [("rate 0", 9usize, 0u8), ("no slot", 25, 0), ("two slots, one seat", 25, 2), ("a pin on no seat", 26, 0b10)] {
        let mut ix = good.clone();
        if why == "rate 0" {
            ix.data[at..at + 8].fill(byte);
        } else {
            ix.data[at] = byte;
        }
        variants.push((why, ix));
    }
    let two = w.seat();
    let mut ix = w.f.sponsor(funder3.pubkey(), s.topic, ft3, 1, 1, 1, 2, &[], &seats(&[s.seat, two]), 0).unwrap();
    ix.data[25] = 1;
    ix.data[26] = 0b11;
    variants.push(("two pins, one slot", ix));
    let mut ix = w.f.sponsor(funder3.pubkey(), s.topic, ft3, 1, 1, 1, 1, &[], &measured(&[]), 0).unwrap();
    ix.data[25] = pqtlsn_feeds_read::MAX_SLOTS as u8 + 1;
    variants.push(("more than MAX_SLOTS", ix));
    for (why, ix) in variants {
        assert_eq!(w.refused(&[ix], &[&funder3]), err::BAD_DATA, "{why}");
    }
}

/// The program's payments over a long run of random record times, ages and terms changes equal
/// the model's (`pqtlsn_feeds_read::bounty`), and stay within `rate × T + cap` at the highest
/// terms in force.
#[test]
fn feeds_the_program_pays_what_the_bounty_model_pays_over_a_random_run() {
    let mut w = World::new();
    let (mut rate, mut cap) = (7u64, 2_000u64);
    let s = sponsored(&mut w, rate, cap, 10_000_000);
    let keeper = unique();
    let kt = w.token(&keeper, 0);
    let (mut max_rate, mut max_cap) = (rate, cap);
    let t0 = w.now().1;
    let mut slot = bounty::Slot { last_paid: t0, banked: 0 };
    let mut pending: Option<(u64, u64, i64)> = None;
    let mut total = 0u64;
    let mut last_date = t0 - 1_000;
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |m: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % m
    };
    for _ in 0..40 {
        w.wait(1 + next(900) as i64);
        let now = w.now().1;
        if let Some((r, c, at)) = pending {
            if now >= at {
                slot = bounty::settle_terms(slot, rate, cap, at);
                (rate, cap) = (r, c);
                pending = None;
            }
        }
        if next(5) == 0 {
            let (r, c) = (1 + next(20), 1 + next(4_000));
            let ix = w.f.set_terms(s.funder.pubkey(), s.sponsorship, r, c);
            w.send(&[ix], &[&s.funder]).unwrap();
            max_rate = max_rate.max(r);
            max_cap = max_cap.max(c);
            if r >= rate && c >= cap {
                slot = bounty::settle_terms(slot, rate, cap, now);
                (rate, cap) = (r, c);
                pending = None;
            } else {
                pending = Some((r, c, now + pqtlsn_feeds_read::NOTICE_S));
            }
        }
        // Dates strictly increase (a Latest takes only a newer reading).
        let age = (next(631) as i64 - 30).min(now - last_date - 1);
        last_date = now - age;
        let got = w.refresh(&s, &keeper, kt, age).unwrap();
        let (n, want) = bounty::refresh(slot, rate, cap, now, (now - age) as u64, SKEW, u64::MAX);
        slot = n;
        assert_eq!(got, want, "at {now}");
        total += got;
        assert!(u128::from(total) <= u128::from(max_rate) * (now - t0) as u128 + u128::from(max_cap));
    }
}

// ---------------------------------------------------------------------------------------------
// Tallies.

struct Tallied {
    topic: Address,
    seats: Vec<Address>,
    creator: Keypair,
    terms: Vec<u8>,
    tally: Address,
}

fn tallied(w: &mut World, n: usize, k: u8, q: u8, window: u64, keys: Option<&[[u8; 32]]>) -> Result<Tallied, u32> {
    let topic = w.create_topic(&price_topic());
    let listed: Vec<Address> = (0..n).map(|_| w.seat()).collect();
    let creator = Keypair::new();
    w.svm.airdrop(&creator.pubkey(), 10_000_000_000).unwrap();
    let (slot, now) = w.now();
    let terms = FeedsIx::tally_terms(now - 3_600, window, slot + window + 20_000, 1_000, n as u8, k, q, &seats(&listed), keys).unwrap();
    let seats = listed;
    let ix = w.f.create_tally(creator.pubkey(), topic, &terms);
    let tally = w.f.tally(&creator.pubkey(), &topic, &terms);
    if let Err(e) = w.send(&[ix], &[&creator]) {
        return Err(custom(&e).unwrap());
    }
    Ok(Tallied { topic, seats, creator, terms, tally })
}

impl World {
    fn attest(&mut self, t: &Tallied, i: usize, value: &[u8], spki: [u8; 32]) -> Result<u64, String> {
        let (_, now) = self.now();
        let mut r = self.req(t.seats[i], unique(), now - 5, value);
        r.spki = spki;
        let req = self.put(&r);
        let ix = self.f.attest(self.payer.pubkey(), t.tally, t.topic, req);
        self.send(&[ix], &[])
    }
    fn finalize(&mut self, t: &Tallied) -> Result<u64, String> {
        let ix = self.f.finalize_tally(self.payer.pubkey(), t.tally);
        self.send(&[ix], &[])
    }
    fn slots(&mut self, n: u64) {
        let (s, u) = self.now();
        self.set_clock(s + n, u + (n as i64) * 2 / 5);
    }
}

#[test]
fn feeds_a_tally_proposes_at_k_and_finalizes_a_full_window_after_the_last_attestation() {
    let mut w = World::new();
    let window = pqtlsn_feeds_read::MIN_WINDOW_SLOTS;
    let t = tallied(&mut w, 3, 1, 2, window, Some(&[SPKI])).unwrap();
    // Its lists (three seats) end it: 1,960 + 113 bytes (four counts, the seats, the floors).
    assert_eq!(w.data(&t.tally).len(), ta::LISTS + 4 + 96 + 13);
    assert_eq!(w.data(&t.tally).len(), 2_073);
    w.attest(&t, 0, b"42", SPKI).unwrap();
    assert_eq!(w.data(&t.tally)[ta::STATE], ta::PROPOSED);
    w.slots(window - 10);
    // A late attestation of the same value restarts the wait (and at q it is final at once, so
    // this tally has q = 2: the second seat finalizes; test the restart with a 5-seat tally).
    assert!(w.finalize(&t).is_err());
    let t5 = tallied(&mut w, 5, 1, 3, window, Some(&[SPKI])).unwrap();
    w.attest(&t5, 0, b"42", SPKI).unwrap();
    w.slots(window - 10);
    w.attest(&t5, 1, b"42", SPKI).unwrap();
    w.slots(20);
    assert_eq!(w.finalize(&t5).map_err(|e| custom(&e)), Err(Some(err::TOO_EARLY)), "the window restarted at the second attestation");
    w.slots(window);
    w.finalize(&t5).unwrap();
    let d = w.data(&t5.tally);
    assert_eq!(ta::final_value(&d), Some((TYPE_NUMBER, &b"42"[..])));
    // At q it is final at once.
    w.attest(&t, 1, b"42", SPKI).unwrap();
    assert_eq!(w.data(&t.tally)[ta::STATE], ta::FINAL);
}

#[test]
fn feeds_a_contradiction_contests_and_q_settles_it() {
    let mut w = World::new();
    let t = tallied(&mut w, 5, 1, 3, pqtlsn_feeds_read::MIN_WINDOW_SLOTS, Some(&[SPKI])).unwrap();
    w.attest(&t, 0, b"1", SPKI).unwrap();
    w.attest(&t, 1, b"2", SPKI).unwrap();
    assert_eq!(w.data(&t.tally)[ta::STATE], ta::CONTESTED);
    w.slots(2 * pqtlsn_feeds_read::MIN_WINDOW_SLOTS);
    assert!(w.finalize(&t).is_err(), "a contest is never finalized by waiting");
    w.attest(&t, 2, b"2", SPKI).unwrap();
    assert_eq!(w.data(&t.tally)[ta::STATE], ta::CONTESTED);
    w.attest(&t, 3, b"2", SPKI).unwrap();
    let d = w.data(&t.tally);
    assert_eq!((d[ta::STATE], ta::final_value(&d)), (ta::FINAL, Some((TYPE_NUMBER, &b"2"[..]))));
    assert_eq!(w.attest(&t, 4, b"2", SPKI).map_err(|e| custom(&e)), Err(Some(err::WRONG_STATE)), "nothing after FINAL");
}

#[test]
fn feeds_tally_refusals_void_and_eight_values() {
    let mut w = World::new();
    let window = pqtlsn_feeds_read::MIN_WINDOW_SLOTS;
    assert_eq!(tallied(&mut w, 3, 1, 2, window - 1, Some(&[SPKI])).err(), Some(err::BAD_DATA), "a window below MIN_WINDOW_SLOTS");
    assert_eq!(tallied(&mut w, 4, 1, 2, window, Some(&[SPKI])).err(), Some(err::BAD_DATA), "2q must exceed n");
    assert_eq!(tallied(&mut w, 3, 3, 2, window, Some(&[SPKI])).err(), Some(err::BAD_DATA), "k above q");
    assert_eq!(tallied(&mut w, 3, 1, 2, window, Some(&[])).err(), Some(err::BAD_DATA), "no key and not name_only");
    let t = tallied(&mut w, 8, 1, 5, window, Some(&[SPKI])).unwrap();
    // The same seat twice; an unpinned key; a seat not listed.
    w.attest(&t, 0, b"0", SPKI).unwrap();
    assert_eq!(w.attest(&t, 0, b"0", SPKI).map_err(|e| custom(&e)), Err(Some(err::NOT_NEWER)));
    assert_eq!(w.attest(&t, 1, b"0", [0x66; 32]).map_err(|e| custom(&e)), Err(Some(err::NOT_PINNED)));
    let stranger = w.seat();
    let r = w.req(stranger, unique(), w.now().1, b"0");
    let req = w.put(&r);
    let ix = w.f.attest(w.payer.pubkey(), t.tally, t.topic, req);
    assert_eq!(w.refused(&[ix], &[]), err::NOT_LISTED);
    // Eight distinct values, one per seat.
    for i in 1..8 {
        w.attest(&t, i, format!("{i}").as_bytes(), SPKI).unwrap();
    }
    let d = w.data(&t.tally);
    assert_eq!((d[ta::N_VALUES], d[ta::N_COUNTED], d[ta::STATE]), (8, 8, ta::CONTESTED));
    assert_eq!(ta::counted(&d), &t.seats.concat()[..], "each seat with no attestation by its address, in the order they attested");
    // VOID at expiry.
    assert!(w.finalize(&t).is_err());
    let expiry = w.u64_at(&t.tally, ta::EXPIRY_SLOT);
    let (s, _) = w.now();
    w.slots(expiry + 1 - s);
    w.finalize(&t).unwrap();
    assert_eq!(w.data(&t.tally)[ta::STATE], ta::VOID);
    // With name_only any key counts.
    let tn = tallied(&mut w, 3, 1, 2, window, None).unwrap();
    w.attest(&tn, 0, b"5", [0x66; 32]).unwrap();
    // A reading dated before not_before, on a topic whose skew admits it.
    let wide = Topic { max_skew_s: 86_400, ..price_topic() };
    let topic = w.create_topic(&wide);
    let listed: Vec<Address> = (0..3).map(|_| w.seat()).collect();
    let (slot, now) = w.now();
    let terms = FeedsIx::tally_terms(now - 3_600, window, slot + 50_000, 0, 3, 1, 2, &seats(&listed), Some(&[SPKI])).unwrap();
    let seats = listed;
    let ix = w.f.create_tally(w.payer.pubkey(), topic, &terms);
    w.send(&[ix], &[]).unwrap();
    let tally = w.f.tally(&w.payer.pubkey(), &topic, &terms);
    let mut r = w.req(seats[0], unique(), now - 3_601, b"5");
    r.date = (now - 3_601) as u64;
    let req = w.put(&r);
    let ix = w.f.attest(w.payer.pubkey(), tally, topic, req);
    assert_eq!(w.refused(&[ix], &[]), err::TOO_EARLY);
    let r = w.req(seats[0], unique(), now - 3_599, b"5");
    let req = w.put(&r);
    let ix = w.f.attest(w.payer.pubkey(), tally, topic, req);
    w.send(&[ix], &[]).unwrap();
}

#[test]
fn feeds_a_closed_tally_returns_all_its_rent_and_its_terms_are_never_reused() {
    let mut w = World::new();
    let t = tallied(&mut w, 3, 2, 2, pqtlsn_feeds_read::MIN_WINDOW_SLOTS, Some(&[SPKI])).unwrap();
    w.attest(&t, 0, b"9", SPKI).unwrap();
    w.attest(&t, 1, b"9", SPKI).unwrap();
    let closer = Keypair::new();
    w.svm.airdrop(&closer.pubkey(), 1_000_000_000).unwrap();
    let close = w.f.close_tally(closer.pubkey(), t.creator.pubkey(), t.tally, t.topic);
    assert_eq!(w.refused(std::slice::from_ref(&close), &[&closer]), err::TOO_EARLY, "not before expiry + retain");
    let until = w.u64_at(&t.tally, ta::EXPIRY_SLOT) + w.u64_at(&t.tally, ta::RETAIN_SLOTS);
    let (s, _) = w.now();
    w.slots(until + 1 - s);
    let before = w.lamports(&t.creator.pubkey());
    let rent = w.lamports(&t.tally);
    w.send(&[close], &[&closer]).unwrap();
    // Closed outright: every lamport of its rent to its creator, nothing left at the address.
    assert_eq!((w.lamports(&t.tally), w.lamports(&t.creator.pubkey()) - before), (0, rent));
    assert!(w.data(&t.tally).is_empty());
    assert_eq!(w.u32_at(&t.topic, tp::REF_COUNT), 0);
    // The same terms again, by their creator (the only key whose terms digest names this
    // address): refused, for their expiry has passed, so no Tally is ever made at the address again.
    let ix = w.f.create_tally(t.creator.pubkey(), t.topic, &t.terms);
    assert_eq!(w.refused(&[ix], &[&t.creator]), err::BAD_DATA);
    assert_eq!(w.lamports(&t.tally), 0, "nothing was made there");
    // Other terms land elsewhere.
    let (slot, now) = w.now();
    let other =
        FeedsIx::tally_terms(now, pqtlsn_feeds_read::MIN_WINDOW_SLOTS, slot + 50_000, 0, 3, 2, 2, &seats(&t.seats[..3]), Some(&[SPKI])).unwrap();
    let ix = w.f.create_tally(t.creator.pubkey(), t.topic, &other);
    w.send(&[ix], &[&t.creator]).unwrap();
    assert_ne!(w.f.tally(&t.creator.pubkey(), &t.topic, &other), t.tally);
}

// ---------------------------------------------------------------------------------------------
// Closes.

#[test]
fn feeds_latests_and_topics_close_only_when_unused_and_pay_their_payer() {
    let mut w = World::new();
    let topic = w.create_topic(&price_topic());
    let seat = w.seat();
    let r = w.req(seat, unique(), w.now().1, b"1");
    w.record(topic, &r, unique(), &[]).unwrap();
    let latest = w.f.latest(&topic, &seat);
    let closer = Keypair::new();
    w.svm.airdrop(&closer.pubkey(), 1_000_000_000).unwrap();
    let payer = w.payer.pubkey();
    let ct = w.f.close_topic(closer.pubkey(), payer, topic);
    assert_eq!(w.refused(std::slice::from_ref(&ct), &[&closer]), err::IN_USE);
    let cl = w.f.close_latest(closer.pubkey(), payer, latest, topic);
    assert_eq!(w.refused(std::slice::from_ref(&cl), &[&closer]), err::TOO_EARLY, "anyone else waits for the retention");
    w.wait(pqtlsn_feeds_read::RETENTION_S);
    let wrong = w.f.close_latest(closer.pubkey(), closer.pubkey(), latest, topic);
    assert_eq!(w.refused(&[wrong], &[&closer]), err::BAD_ADDRESS, "the rent goes to the recorded payer only");
    let before = w.lamports(&payer);
    let rent = w.lamports(&latest) + w.lamports(&topic);
    w.send(&[cl], &[&closer]).unwrap();
    w.send(&[ct], &[&closer]).unwrap();
    // The payer also paid the two transactions' fees (two signatures each).
    assert_eq!(w.lamports(&payer) + 4 * 5_000 - before, rent);
    assert!(w.data(&topic).is_empty() && w.data(&latest).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Idea K.

fn source_key() -> &'static JortsKey {
    static K: std::sync::OnceLock<JortsKey> = std::sync::OnceLock::new();
    K.get_or_init(|| JortsKey::generate([3; 32], [0x43; 20], k::KEY_HEIGHT))
}

/// A tree whose key `index` is [`source_key`] and whose other keys are stand-in bytes (they never
/// sign here).
fn source_tree(index: u8) -> ([u8; 32], [[u8; 32]; k::DEPTH]) {
    let keys: [[u8; 40]; k::KEYS] = std::array::from_fn(|i| if i == usize::from(index) { source_key().public_key() } else { [i as u8; 40] });
    let (root, paths) = k::tree(&Keccak256, &keys);
    (root, paths[usize::from(index)])
}

struct Source {
    key_topic: Address,
    seats: Vec<Address>,
    latests: Vec<Address>,
    root: [u8; 32],
    path: [[u8; 32]; k::DEPTH],
    index: u8,
}

impl World {
    /// A key topic with Latests from `n` seats carrying `root_of(index)`, read under `spki`.
    fn source(&mut self, n: usize, index: u8, spki: &[[u8; 32]]) -> Source {
        let kt = key_topic();
        let key_topic = self.create_topic(&kt);
        let (root, path) = source_tree(index);
        let (mut seats, mut latests) = (Vec::new(), Vec::new());
        for i in 0..n {
            let seat = self.seat();
            let (_, now) = self.now();
            let mut r = self.req(seat, unique(), now - 5, &hex(&root).into_bytes());
            r.kind = TYPE_STRING;
            r.template = kt.template_digest();
            r.queries = vec![kt.query];
            r.spki = spki[i % spki.len()];
            self.record(key_topic, &r, unique(), &[]).unwrap();
            latests.push(self.f.latest(&key_topic, &seat));
            seats.push(seat);
        }
        Source { key_topic, seats, latests, root, path, index }
    }

    /// Seat `seat` now declares `genesis`.
    fn declare(&mut self, seat: &Address, genesis: [u8; 32]) {
        let mut a = self.svm.get_account(seat).unwrap();
        a.data[st::GENESIS..st::GENESIS + 32].copy_from_slice(&genesis);
        self.svm.set_account(*seat, a).unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn post(
        &mut self,
        s: &Source,
        label: [u8; 32],
        timestamp: i64,
        value: &[u8],
        leaf: u32,
        genesis: [u8; 32],
        seats: &[Address],
    ) -> Result<u64, String> {
        let ix = self.post_ix(s, label, timestamp, value, leaf, genesis, seats);
        self.send_v1(&[ix])
    }

    /// The `PostSigned` of [`World::post`], unsent.
    #[allow(clippy::too_many_arguments)]
    fn post_ix(
        &self,
        s: &Source,
        label: [u8; 32],
        timestamp: i64,
        value: &[u8],
        leaf: u32,
        genesis: [u8; 32],
        seats: &[Address],
    ) -> soltx::Instruction {
        let msg = k::message(&Keccak256, &genesis, &FEEDS, &s.key_topic, &label, timestamp, value);
        let sig: [u8; k::SIG_LEN] = source_key().sign(leaf, &msg, &[leaf as u8; 20]).expect("a signature").try_into().unwrap();
        self.f.post_signed(
            self.payer.pubkey(),
            s.key_topic,
            &s.root,
            &label,
            timestamp,
            value,
            s.index,
            &source_key().public_key(),
            &s.path,
            &sig,
            seats,
        )
    }
}

#[test]
fn feeds_a_source_signs_its_own_values_under_keys_the_seats_notarized() {
    let mut w = World::new();
    let s = w.source(3, 5, &[SPKI]);
    let label = [0x11; 32];
    let (_, now) = w.now();
    let cu = w.post(&s, label, now - 2, b"0.0421", 0, GENESIS, &s.seats[..1]).unwrap();
    eprintln!("PostSigned, one Latest: {cu} CU");
    let signed = w.f.signed(&s.key_topic, &label);
    let d = w.data(&signed);
    assert_eq!(d.len(), sg::LEN);
    assert_eq!(&d[sg::VALUE..sg::VALUE + 6], b"0.0421");
    assert_eq!((d[sg::N_SEATS], d[sg::KEY_INDEX]), (1, 5));
    assert_eq!(d[sg::ROOT..sg::ROOT + 32], s.root);
    assert_eq!(w.u32_at(&s.key_topic, tp::REF_COUNT), 1);
    let skey = w.f.source_key(&s.key_topic, &s.root);
    assert_eq!(w.data(&skey).len(), sk::LEN);
    // Three Latests from distinct seats: all three recorded.
    let cu = w.post(&s, label, now - 1, b"0.0422", 1, GENESIS, &s.seats).unwrap();
    eprintln!("PostSigned, three Latests: {cu} CU");
    let d = w.data(&signed);
    assert_eq!(d[sg::N_SEATS], 3);
    let seats: Vec<[u8; 32]> = (0..3).map(|i| d[sg::SEATS + 32 * i..sg::SEATS + 32 * i + 32].try_into().unwrap()).collect();
    for (i, l) in s.latests.iter().enumerate() {
        assert_eq!(w.data(l)[la::SEAT..la::SEAT + 32], seats[i]);
    }
    // The reader's recipe accepts it under its pins.
    {
        use pqtlsn_feeds_read::{signed as read_signed, Account, Pins};
        let accts: Vec<(Address, Vec<u8>)> = s.latests.iter().map(|l| (*l, w.data(l))).collect();
        let latests: Vec<Account> = accts.iter().map(|(a, d)| Account { owner: FEEDS, address: *a, data: d }).collect();
        let sd = w.data(&signed);
        let pinned: Vec<[u8; 32]> = seats.clone();
        let keys = [(s.key_topic, SPKI)];
        let topics = [s.key_topic];
        let pins = Pins {
            feeds_program: FEEDS,
            topics: &topics,
            accept: pqtlsn_sol_wire::accept::Accept {
                seats: pinned.as_flattened(),
                images: &[],
                platforms: &[],
                floors: Floors::default(),
                provers: &[],
            },
            keys: &keys,
            name_only: false,
            min_key_age_s: 0,
            refuse_concurrent_keys: false,
            k: 2,
            max_age_s: 600,
            distinct_seats: false,
        };
        let v = read_signed(
            &pqtlsn_sol_client::feeds::HostPda,
            &pins,
            &s.key_topic,
            &latests,
            &Account { owner: FEEDS, address: signed, data: &sd },
            w.now().1,
            60,
        )
        .unwrap();
        assert_eq!((v.value, v.root), (&b"0.0422"[..], s.root));
    }
    // Refusals: a reused leaf; an older or equal timestamp; one more than FUTURE_S ahead; a
    // signature made for another genesis.
    assert_eq!(custom(&w.post(&s, [0x12; 32], now, b"1", 1, GENESIS, &s.seats).unwrap_err()), Some(err::LEAF_USED));
    assert_eq!(custom(&w.post(&s, label, now - 1, b"1", 2, GENESIS, &s.seats).unwrap_err()), Some(err::NOT_NEWER));
    assert_eq!(custom(&w.post(&s, label, now + 61, b"1", 3, GENESIS, &s.seats).unwrap_err()), Some(err::TOO_EARLY));
    assert_eq!(custom(&w.post(&s, label, now, b"1", 4, [8; 32], &s.seats).unwrap_err()), Some(err::SIGNATURE));
    // Another key position (another root) than the Latests carry.
    let mut other = Source { root: s.root, path: s.path, index: s.index, key_topic: s.key_topic, seats: s.seats.clone(), latests: s.latests.clone() };
    other.index = 6;
    assert_eq!(custom(&w.post(&other, label, now, b"1", 5, GENESIS, &s.seats).unwrap_err()), Some(err::KEY));
}

#[test]
fn feeds_post_signed_refuses_latests_that_do_not_vouch_alike_and_non_key_topics() {
    let mut w = World::new();
    let label = [0x21; 32];
    // Two server keys among the vouching Latests.
    let s = w.source(2, 0, &[SPKI, [0x66; 32]]);
    let (_, now) = w.now();
    assert_eq!(custom(&w.post(&s, label, now, b"1", 10, GENESIS, &s.seats).unwrap_err()), Some(err::KEY));
    w.post(&s, label, now, b"1", 11, GENESIS, &s.seats[..1]).unwrap();
    // A Latest carrying another key (another root).
    let s2 = w.source(1, 0, &[SPKI]);
    let wrong = s2.latests[0];
    let mut acct = w.svm.get_account(&wrong).unwrap();
    acct.data[la::VALUE] = if acct.data[la::VALUE] == b'0' { b'1' } else { b'0' };
    w.svm.set_account(wrong, acct).unwrap();
    assert_eq!(custom(&w.post(&s2, label, now, b"1", 12, GENESIS, &s2.seats).unwrap_err()), Some(err::KEY));
    // Two Latests of seats on one platform (seat identities of one TDX host): one vouch, not two.
    let s4 = w.source(2, 0, &[SPKI]);
    let host = Appraisal { image: MEASURED, platform: ON_PLATFORM, tcb_eval: 17, ppid_hash: [0x99; 32], ..Appraisal::default() };
    for l in &s4.latests {
        let mut acct = w.svm.get_account(l).unwrap();
        acct.data[la::APPRAISAL..la::APPRAISAL + Appraisal::KEPT_LEN].copy_from_slice(&Appraisal::keep(Some(&host)));
        w.svm.set_account(*l, acct).unwrap();
    }
    assert_eq!(custom(&w.post(&s4, label, now, b"1", 16, GENESIS, &s4.seats).unwrap_err()), Some(err::KEY));
    // The same Latest twice.
    let s3 = w.source(1, 0, &[SPKI]);
    let twice = [s3.seats[0], s3.seats[0]];
    assert_eq!(custom(&w.post(&s3, label, now, b"1", 13, GENESIS, &twice).unwrap_err()), Some(err::KEY));
    // A topic whose template is not at /.well-known/pqtlsn-key.
    let price = w.create_topic(&price_topic());
    let seat = w.seat();
    let mut r = w.req(seat, unique(), now - 5, &hex(&s3.root).into_bytes());
    r.kind = TYPE_STRING;
    w.record(price, &r, unique(), &[]).unwrap();
    let not_key = Source { key_topic: price, seats: vec![seat], latests: vec![w.f.latest(&price, &seat)], root: s3.root, path: s3.path, index: 0 };
    assert_eq!(custom(&w.post(&not_key, label, now, b"1", 14, GENESIS, &not_key.seats).unwrap_err()), Some(err::KEY));
    // A stale Latest.
    w.wait(i64::from(SKEW) + 1);
    let (_, now) = w.now();
    assert_eq!(custom(&w.post(&s3, label, now, b"1", 15, GENESIS, &s3.seats).unwrap_err()), Some(err::KEY));
}

/// The cluster a signed value is bound to is the genesis the seats behind its Latests declared at
/// `CreateSeat`: no build of the program fixes one. A signature for another genesis is refused,
/// seats that declared different ones are refused together, and each Latest must come with its own
/// seat, live.
#[test]
fn feeds_post_signed_binds_the_genesis_the_seats_declared() {
    let mut w = World::new();
    let label = [0x31; 32];
    // Seats that declared another cluster: the message is the one for theirs, not [`GENESIS`].
    let s = w.source(2, 0, &[SPKI]);
    let (_, now) = w.now();
    for seat in &s.seats {
        w.declare(seat, [8; 32]);
    }
    assert_eq!(custom(&w.post(&s, label, now, b"1", 20, GENESIS, &s.seats).unwrap_err()), Some(err::SIGNATURE));
    w.post(&s, label, now, b"1", 21, [8; 32], &s.seats).unwrap();
    // Two seats behind one key that declared different clusters.
    let s2 = w.source(2, 0, &[SPKI]);
    w.declare(&s2.seats[1], [8; 32]);
    assert_eq!(custom(&w.post(&s2, label, now, b"1", 22, GENESIS, &s2.seats).unwrap_err()), Some(err::GENESIS));
    assert_eq!(custom(&w.post(&s2, label, now, b"1", 23, [8; 32], &s2.seats).unwrap_err()), Some(err::GENESIS));
    w.post(&s2, [0x32; 32], now, b"1", 24, GENESIS, &s2.seats[..1]).unwrap();
    // A Latest followed by another seat than its own, though a live one of the same genesis.
    let s3 = w.source(1, 0, &[SPKI]);
    let mut ix = w.post_ix(&s3, label, now, b"1", 25, GENESIS, &s3.seats);
    ix.accounts[6].address = s2.seats[0];
    assert_eq!(custom(&w.send_v1(&[ix]).unwrap_err()), Some(err::BAD_ADDRESS));
    // A seat closed since it vouched: no account declares its cluster.
    w.close_seat(&s3.seats[0]);
    assert_eq!(custom(&w.post(&s3, label, now, b"1", 26, GENESIS, &s3.seats).unwrap_err()), Some(err::GENESIS));
}

// ---------------------------------------------------------------------------------------------
// Attested seats, provers, and seats closed since (the acceptance rule, `pqtlsn_sol_wire::accept`).

/// The Latest of `topic` by `seat`, as a reader is handed it.
fn latest_of(w: &World, topic: &Address, seat: &Address) -> (Address, Vec<u8>) {
    let l = w.f.latest(topic, seat);
    (l, w.data(&l))
}

/// Two attested seats nobody listed record their readings; a reader that takes the measurement
/// reads k = 2 across them, each counted as itself (a third, under another measurement, is not).
/// One of the two is then closed: its Latest still counts for the reader, and a reading it gave
/// before the close is still recorded (rule R7 is gone: retiring a seat does not un-accept its
/// answers). Its payer closes a Latest at any time; anyone else waits for the retention.
#[test]
fn feeds_attested_seats_nobody_listed_read_k2_and_a_closed_seats_readings_still_count() {
    let mut w = World::new();
    let topic = w.create_topic(&price_topic());
    let (a, b, other) = (w.attested_seat(MEASURED, 17), w.attested_seat(MEASURED, 20), w.attested_seat([0x6e; 32], 30));
    let keeper = unique();
    let now = w.now().1;
    for s in [a, b, other] {
        w.record(topic, &w.req(s, keeper, now - 10, b"7"), unique(), &[]).unwrap();
    }
    let (_, la_a) = latest_of(&w, &topic, &a);
    assert_eq!(Appraisal::kept(&la_a[la::APPRAISAL..]).map(|x| (x.image, x.tcb_eval)), Some((MEASURED, 17)), "the appraisal kept");
    let lists = measured(&[]);
    let flat = lists.flat();
    let topics = [topic];
    let keys = [(topic, SPKI)];
    let pins = pqtlsn_feeds_read::Pins {
        feeds_program: FEEDS,
        topics: &topics,
        accept: flat.accept(),
        keys: &keys,
        name_only: false,
        min_key_age_s: 0,
        refuse_concurrent_keys: false,
        k: 2,
        max_age_s: 600,
        distinct_seats: true,
    };
    let latests: Vec<(Address, Vec<u8>)> = [a, b, other].iter().map(|s| latest_of(&w, &topic, s)).collect();
    let read = |latests: &[(Address, Vec<u8>)], now: i64| {
        let accounts: Vec<pqtlsn_feeds_read::Account<'_>> =
            latests.iter().map(|(addr, d)| pqtlsn_feeds_read::Account { owner: FEEDS, address: *addr, data: d }).collect();
        pqtlsn_feeds_read::agree(&HostPda, &pins, &accounts, now).map(|g| (g.value.to_vec(), g.count))
    };
    assert_eq!(read(&latests, now), Ok((b"7".to_vec(), 2)), "two attested seats nobody listed, each counted once");

    // Seat `a` retires: its seat account is gone.
    w.close_seat(&a);
    w.wait(5);
    let now = w.now().1;
    let latests: Vec<(Address, Vec<u8>)> = [a, b, other].iter().map(|s| latest_of(&w, &topic, s)).collect();
    assert_eq!(read(&latests, now), Ok((b"7".to_vec(), 2)), "its Latest still counts");
    // A reading it released before the close is recorded now, and attests to a tally.
    w.record(topic, &w.req(a, keeper, now - 2, b"7"), unique(), &[]).unwrap();
    assert_eq!(w.u64_at(&w.f.latest(&topic, &a), la::DATE), (now - 2) as u64);

    // Its payer closes the Latest at once; the topic counts one fewer.
    let (l, _) = latest_of(&w, &topic, &a);
    let before = w.u32_at(&topic, tp::LATEST_COUNT);
    let payer = w.payer.pubkey();
    w.send(&[w.f.close_latest(payer, payer, l, topic)], &[]).unwrap();
    assert!(w.data(&l).is_empty());
    assert_eq!(w.u32_at(&topic, tp::LATEST_COUNT), before - 1);
}

/// A sponsorship that lists a measurement and a prover pays the refresh of any attested seat
/// running it, from the measurement's slot (one accrual), proved by the listed prover; a reading by
/// another prover, or of a seat under another measurement, is refused while the sponsorship is
/// passed, and recorded without it.
#[test]
fn feeds_a_sponsorship_pays_attested_seats_from_their_measurements_slot_through_a_listed_prover() {
    let mut w = World::new();
    let topic = w.create_topic(&price_topic());
    let funder = Keypair::new();
    w.svm.airdrop(&funder.pubkey(), 10_000_000_000).unwrap();
    let ft = w.token(&funder.pubkey(), 10_000_000);
    let prover = unique();
    let lists = Lists { provers: vec![prover], ..measured(&[]) };
    let ix = w.f.sponsor(funder.pubkey(), topic, ft, 1, 10, 1_000, 1, &[], &lists, 1_000_000).unwrap();
    w.send(&[ix], &[&funder]).unwrap();
    let s = w.f.sponsorship(&topic, &funder.pubkey(), 1);
    let d = w.data(&s);
    let a = sp::accept(&d).unwrap();
    assert_eq!((a.seats.len() / 32, a.images.len() / 32, a.provers.len() / 32, sp::n_slots(&d)), (0, 1, 1, 1));
    assert_eq!(d.len(), sp::slot_at(1) + 4 + 32 + 32 + 13 + 32, "the lists end the sponsorship, sized to what they list");
    let (a, b) = (w.attested_seat(MEASURED, 17), w.attested_seat(MEASURED, 17));
    let keeper = unique();
    let kt = w.token(&keeper, 0);
    w.wait(1_000);
    let mut r = w.req(a, keeper, w.now().1, b"1");
    r.submitter = prover;
    w.record(topic, &r, kt, &[s]).unwrap();
    assert_eq!(w.balance(&kt), 1_000, "a seat nobody listed, paid from the measurement's slot");
    // Another attested seat running it: the same slot, accrued since that refresh.
    w.wait(30);
    let mut r = w.req(b, keeper, w.now().1, b"1");
    r.submitter = prover;
    w.record(topic, &r, kt, &[s]).unwrap();
    assert_eq!(w.balance(&kt), 1_000 + 300, "one accrual for the slot: 30 s at 10 a second");
    // Another prover: refused with the sponsorship, recorded without it.
    w.wait(30);
    let r = w.req(a, keeper, w.now().1, b"1");
    assert_eq!(w.record(topic, &r, kt, &[s]).map_err(|e| custom(&e)), Err(Some(err::PROVER)));
    w.record(topic, &r, kt, &[]).unwrap();
    // A seat under another measurement, by the listed prover: refused with the sponsorship.
    let c = w.attested_seat([0x6e; 32], 17);
    let mut r = w.req(c, keeper, w.now().1, b"1");
    r.submitter = prover;
    assert_eq!(w.record(topic, &r, kt, &[s]).map_err(|e| custom(&e)), Err(Some(err::IMAGE)));
}

/// A tally that takes seats by measurement counts each attested seat once, by its address, at
/// most `slots` of them, and refuses another measurement and a seat closed since nothing: a closed
/// seat's reading still attests.
#[test]
fn feeds_a_tally_counts_attested_seats_each_once_up_to_its_slots() {
    let mut w = World::new();
    let topic = w.create_topic(&price_topic());
    let creator = Keypair::new();
    w.svm.airdrop(&creator.pubkey(), 10_000_000_000).unwrap();
    let (slot, now) = w.now();
    let window = pqtlsn_feeds_read::MIN_WINDOW_SLOTS;
    let lists = measured(&[]);
    // 2q must exceed the slots: q 2 of 4 slots is refused.
    let bad = FeedsIx::tally_terms(now - 3_600, window, slot + window + 20_000, 0, 4, 1, 2, &lists, Some(&[SPKI])).unwrap();
    assert_eq!(w.refused(&[w.f.create_tally(creator.pubkey(), topic, &bad)], &[&creator]), err::BAD_DATA);
    let terms = FeedsIx::tally_terms(now - 3_600, window, slot + window + 20_000, 0, 3, 2, 2, &lists, Some(&[SPKI])).unwrap();
    w.send(&[w.f.create_tally(creator.pubkey(), topic, &terms)], &[&creator]).unwrap();
    let tally = w.f.tally(&creator.pubkey(), &topic, &terms);
    let attest = |w: &mut World, seat: Address, value: &[u8]| -> Result<u64, String> {
        let r = w.req(seat, unique(), w.now().1 - 5, value);
        let req = w.put(&r);
        let ix = w.f.attest(w.payer.pubkey(), tally, topic, req);
        w.send(&[ix], &[])
    };
    let (a, b, c) = (w.attested_seat(MEASURED, 17), w.attested_seat(MEASURED, 17), w.attested_seat(MEASURED, 17));
    attest(&mut w, a, b"1").unwrap();
    assert_eq!(attest(&mut w, a, b"1").map_err(|e| custom(&e)), Err(Some(err::NOT_NEWER)), "a seat counts once");
    let a2 = w.attested_on(MEASURED, 17, w.machine(&a));
    assert_eq!(
        attest(&mut w, a2, b"1").map_err(|e| custom(&e)),
        Err(Some(err::NOT_NEWER)),
        "another seat identity of a's machine: a counted already"
    );
    let other = w.attested_seat([0x6e; 32], 17);
    assert_eq!(attest(&mut w, other, b"1").map_err(|e| custom(&e)), Err(Some(err::IMAGE)));
    // Seat b retired since: its reading still attests.
    w.close_seat(&b);
    attest(&mut w, b, b"2").unwrap();
    attest(&mut w, c, b"2").unwrap();
    let d = w.data(&tally);
    assert_eq!((d[ta::STATE], ta::final_value(&d)), (ta::FINAL, Some((TYPE_NUMBER, &b"2"[..]))));
    assert_eq!(ta::counted(&d), &[w.machine(&a), w.machine(&b), w.machine(&c)].concat()[..], "each attested seat by its machine");
    let late = w.attested_seat(MEASURED, 17);
    assert_eq!(attest(&mut w, late, b"2").map_err(|e| custom(&e)), Err(Some(err::FULL)), "all three slots used");
}

// ---------------------------------------------------------------------------------------------
// Floating slots.

/// A sponsorship of the price topic paying attested seats running [`MEASURED`] (and the seats
/// `pinned`, listed and each pinned to a slot) with `n` slots at `rate` and `cap`.
struct Slotted {
    topic: Address,
    sponsorship: Address,
    keeper_token: Address,
    keeper: Address,
}

fn slotted(w: &mut World, n: u8, pinned: &[Address], rate: u64, cap: u64) -> Slotted {
    let topic = w.create_topic(&price_topic());
    let funder = Keypair::new();
    w.svm.airdrop(&funder.pubkey(), 10_000_000_000).unwrap();
    let ft = w.token(&funder.pubkey(), 100_000_000);
    let id = w.nonce;
    w.nonce += 1;
    let ix = w.f.sponsor(funder.pubkey(), topic, ft, id, rate, cap, n, pinned, &measured(pinned), 100_000_000).unwrap();
    w.send(&[ix], &[&funder]).unwrap();
    let keeper = unique();
    let keeper_token = w.token(&keeper, 0);
    Slotted { topic, sponsorship: w.f.sponsorship(&topic, &funder.pubkey(), id), keeper_token, keeper }
}

impl World {
    /// Record a reading of `seat` dated `back` seconds ago with `s`; what its keeper was paid.
    fn refresh_slot(&mut self, s: &Slotted, seat: Address, back: i64) -> u64 {
        let before = self.balance(&s.keeper_token);
        let r = self.req(seat, s.keeper, self.now().1 - back, b"7");
        self.record(s.topic, &r, s.keeper_token, &[s.sponsorship]).unwrap();
        self.balance(&s.keeper_token) - before
    }
    /// Each slot's holding machine (zero: none).
    fn holders(&self, s: &Slotted) -> Vec<[u8; 32]> {
        let d = self.data(&s.sponsorship);
        (0..sp::n_slots(&d)).map(|i| sp::slot(&d, i).unwrap().machine).collect()
    }
}

/// Two attested seats nobody listed each take a slot of a two-slot sponsorship, and each of their
/// refreshes is paid its own slot's accrual.
#[test]
fn feeds_two_attested_seats_nobody_listed_each_hold_a_slot_and_each_refresh_is_paid() {
    let mut w = World::new();
    let s = slotted(&mut w, 2, &[], 1, 1_000);
    assert_eq!(w.data(&s.sponsorship).len(), sp::slot_at(2) + 4 + 32 + 32 + 13, "152 + 2 x 88 + the lists (an image, a platform)");
    let (a, b) = (w.attested_seat(MEASURED, 17), w.attested_seat(MEASURED, 17));
    w.wait(100);
    assert_eq!(w.refresh_slot(&s, a, 0), 100);
    assert_eq!(w.refresh_slot(&s, b, 0), 100, "the other slot, accrued since the sponsorship began");
    assert_eq!(w.holders(&s), [w.machine(&a), w.machine(&b)]);
    w.wait(50);
    assert_eq!((w.refresh_slot(&s, a, 0), w.refresh_slot(&s, b, 0)), (50, 50), "each its own slot");
    assert_eq!(w.holders(&s), [w.machine(&a), w.machine(&b)]);
}

/// No slot is held against newcomers: a third machine's refresh takes over the slot paid longest
/// ago and is paid its accrual since; the seat it displaced, refreshing a moment later, takes the
/// other slot and is paid only the accrual since that slot's last paid refresh. A reading no newer
/// than any slot's last paid one pays nothing and is still recorded.
#[test]
fn feeds_a_newcomer_takes_the_slot_paid_longest_ago_and_a_lost_race_pays_little() {
    let mut w = World::new();
    let s = slotted(&mut w, 2, &[], 1, 1_000);
    let (a, b, c) = (w.attested_seat(MEASURED, 17), w.attested_seat(MEASURED, 17), w.attested_seat(MEASURED, 17));
    w.wait(100);
    w.refresh_slot(&s, a, 0);
    w.refresh_slot(&s, b, 0);
    w.wait(30);
    assert_eq!(w.refresh_slot(&s, a, 0), 30);
    w.wait(10);
    // b's slot was paid longest ago (40 s): c takes it, though b refreshed within the topic's skew.
    assert_eq!(w.refresh_slot(&s, c, 0), 40);
    assert_eq!(w.holders(&s), [w.machine(&a), w.machine(&c)]);
    // b loses that race: its reading of the same second takes a's slot, paid 10 s.
    assert_eq!(w.refresh_slot(&s, b, 0), 10);
    assert_eq!(w.holders(&s), [w.machine(&b), w.machine(&c)]);
    // a, displaced, with a reading older than both slots' last paid ones: paid nothing, recorded.
    let count = w.u32_at(&w.f.latest(&s.topic, &a), la::COUNT);
    w.wait(5);
    let before = w.data(&s.sponsorship);
    assert_eq!(w.refresh_slot(&s, a, 6), 0);
    assert_eq!(w.data(&s.sponsorship), before, "no slot changed");
    assert_eq!(w.u32_at(&w.f.latest(&s.topic, &a), la::COUNT), count + 1);
}

/// A machine holds one slot whatever number of seat identities it registers: its own refreshes,
/// and another identity's, pay its slot, never the second slot, which waits (banking up to the cap)
/// for another machine.
#[test]
fn feeds_one_machine_holds_one_slot_however_many_seat_identities_it_runs() {
    let mut w = World::new();
    let s = slotted(&mut w, 2, &[], 1, 1_000);
    let host = unique();
    let (a, a2) = (w.attested_on(MEASURED, 17, host), w.attested_on(MEASURED, 17, host));
    let b = w.attested_seat(MEASURED, 17);
    w.wait(100);
    assert_eq!(w.refresh_slot(&s, a, 0), 100);
    w.wait(10);
    assert_eq!(w.refresh_slot(&s, a, 0), 10, "its own slot again, not the empty one");
    w.wait(10);
    assert_eq!(w.refresh_slot(&s, a2, 0), 10, "a second identity of the host: the host's slot");
    assert_eq!(w.holders(&s), [host, [0; 32]]);
    let d = w.data(&s.sponsorship);
    assert_eq!(sp::slot(&d, 0).unwrap().seat, a2, "the slot names the identity that refreshed it last");
    w.wait(2_000);
    assert_eq!(w.refresh_slot(&s, b, 0), 1_000, "another machine takes the empty slot, its accrual capped");
    assert_eq!(w.holders(&s), [host, w.machine(&b)]);
}

/// A pinned slot is refreshed by its seat only: attested seats take the unpinned slot from each
/// other and never the pinned one, whose accrual waits for its seat.
#[test]
fn feeds_a_pinned_slot_is_refreshed_only_by_its_seat() {
    let mut w = World::new();
    let p = w.seat();
    let s = slotted(&mut w, 2, &[p], 1, 1_000);
    let d = w.data(&s.sponsorship);
    assert!(sp::slot(&d, 0).is_some_and(|x| x.pinned && x.seat == p));
    let (x, y) = (w.attested_seat(MEASURED, 17), w.attested_seat(MEASURED, 17));
    w.wait(300);
    assert_eq!(w.refresh_slot(&s, x, 0), 300);
    w.wait(20);
    assert_eq!(w.refresh_slot(&s, y, 0), 20, "the unpinned slot taken over, the pinned one left");
    assert_eq!(w.holders(&s), [p, w.machine(&y)]);
    assert_eq!(w.refresh_slot(&s, p, 0), 320, "the pinned seat: its slot's whole accrual");
    assert_eq!(w.holders(&s), [p, w.machine(&y)]);
    assert_eq!(sp::slot(&w.data(&s.sponsorship), 0).unwrap().seat, p);
}

/// Over a long run of refreshes by five machines (two identities on one host) racing for three
/// slots, with random ages, every payment is what the library's slot rule and bounty say, and the
/// total never exceeds the sponsorship's slots' worth, `n x (rate x T + cap)`.
#[test]
fn feeds_a_sponsorships_payout_never_exceeds_its_slots_worth() {
    let mut w = World::new();
    let (rate, cap, n) = (3u64, 900u64, 3u8);
    let s = slotted(&mut w, n, &[], rate, cap);
    let host = unique();
    let mut seats: Vec<Address> = (0..4).map(|_| w.attested_seat(MEASURED, 17)).collect();
    seats.extend([w.attested_on(MEASURED, 17, host), w.attested_on(MEASURED, 17, host)]);
    let t0 = w.now().1;
    let vault = w.f.vault(&s.sponsorship);
    let mut last_date = std::collections::HashMap::new();
    let (mut total, mut x) = (0u64, 0x2545_f491_4f6c_dd1du64);
    let mut next = |m: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % m
    };
    for _ in 0..60 {
        w.wait(next(200) as i64);
        let seat = seats[next(seats.len() as u64) as usize];
        let now = w.now().1;
        // A Latest takes only a newer reading of its seat.
        let floor = last_date.get(&seat).copied().unwrap_or(0);
        let date = (now - next(i64::from(SKEW) as u64) as i64).max(floor + 1);
        if date > now {
            continue;
        }
        last_date.insert(seat, date);
        let d = w.data(&s.sponsorship);
        let want = sp::choose(&d, &seat, &w.machine(&seat), date as u64, now).map_or(0, |i| {
            let x = sp::slot(&d, i).unwrap();
            bounty::refresh(bounty::Slot { last_paid: x.last_paid, banked: x.banked }, rate, cap, now, date as u64, SKEW, w.balance(&vault)).1
        });
        let got = w.refresh_slot(&s, seat, now - date);
        assert_eq!(got, want, "at {now}");
        total += got;
        assert!(u128::from(total) <= u128::from(n) * (u128::from(rate) * (now - t0) as u128 + u128::from(cap)), "total {total} at {now}");
        let held: Vec<[u8; 32]> = w.holders(&s).into_iter().filter(|m| *m != [0; 32]).collect();
        assert!(held.iter().enumerate().all(|(i, m)| !held[..i].contains(m)), "one machine, one slot");
    }
    assert!(total > 0);
}
