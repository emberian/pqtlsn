//! sol-pqtlsn end to end in LiteSVM: the program built for SBF v3 (`cargo-build-sbf --arch v3` in
//! `sol/program`, or `SOL_PQTLSN_SO`), a DREGG-shaped Token-2022 mint, three seats with real Jorts
//! Everyday80 keys (threshold 2), and canned sessions sealed with real ChaCha20-Poly1305.
//! Measures compute units and transaction bytes per instruction and per response size, and
//! refutes the program on the plan's attacks.

use litesvm::LiteSVM;
use pqtlsn_crypto::{jorts::JortsKey, keccak::Keccak256};
use pqtlsn_sol_client::{canned, dregg_mint, program_data, token, token_2022, writes, Ix, OPEN_BUDGET, V1_MAX, WRITE_BYTES, WRITE_BYTES_V1};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::digest;
use pqtlsn_sol_wire::release::SeatRelease;
use pqtlsn_sol_wire::statement::{Statement, ENGINE_ASYMMETRIC_SHARED};
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::path::PathBuf;
use std::sync::OnceLock;

const GENESIS: [u8; 32] = [7; 32];
const SERVER_NAME: &[u8] = b"api.example.com";
const SPKI: [u8; 32] = [0x5a; 32];
/// The request a pool prover reads from the account: `pqtlsn_tls::request::encode_template` of a
/// GET with no private bytes (big-endian length, the text, no private ranges).
fn template_bytes() -> Vec<u8> {
    let text = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";
    [&(text.len() as u32).to_be_bytes()[..], text, &0u32.to_be_bytes()].concat()
}

/// Its digest, which the statement carries and the program recomputes.
fn template() -> [u8; 32] {
    digest::template_digest(&Keccak256, &template_bytes())
}

const PROVER_FEE: u64 = 1_000_000;
const SEAT_FEE: u64 = 100_000;
/// The seat fees of the whole set (three seats), as the design's default bond.
const BOND: u64 = 3 * SEAT_FEE;
/// What a pool request escrows at creation: the prover fee and a seat fee per seat.
const ESCROWED: u64 = PROVER_FEE + 3 * SEAT_FEE;
const DEADLINE_IN: u64 = 2_000;
const START_UNIX: i64 = 1_796_800_000;
const CLAIM_WINDOW: u64 = 300;
const SEAT_EXPIRY: u64 = 1_000_000;

/// Lamports a transaction of `signatures` signatures costs its fee payer.
const fn tx_fee(signatures: u64) -> u64 {
    5_000 * signatures
}

/// The three seats of [`World::new`]'s set, threshold 2.
fn default_seats(owners: &[Keypair; 3]) -> Vec<(Address, [u8; 40], u64)> {
    (0..3).map(|k| (owners[k].pubkey(), seat_keys()[k].public_key(), SEAT_EXPIRY)).collect()
}

fn seat_keys() -> &'static [JortsKey; 3] {
    static K: OnceLock<[JortsKey; 3]> = OnceLock::new();
    K.get_or_init(|| core::array::from_fn(|i| JortsKey::generate([i as u8 + 1; 32], [0x40 + i as u8; 20])))
}

#[derive(Default, Debug, Clone)]
struct Meter {
    rows: Vec<(String, u64, usize)>,
}

impl Meter {
    fn total(&self, prefix: &str) -> (usize, u64, usize) {
        let r: Vec<_> = self.rows.iter().filter(|r| r.0.starts_with(prefix)).collect();
        (r.len(), r.iter().map(|r| r.1).sum(), r.iter().map(|r| r.2).max().unwrap_or(0))
    }
}

struct World {
    svm: LiteSVM,
    program: Address,
    ix: Ix,
    payer: Keypair,
    requester: Keypair,
    prover: Keypair,
    seat_owners: [Keypair; 3],
    set: Address,
    server_id: [u8; 32],
    requester_token: Address,
    prover_token: Address,
    opener_token: Address,
    meter: Meter,
    last_logs: Vec<String>,
    /// Send v1 transactions (SIMD-0385, up to 4,096 B) instead of legacy ones.
    v1: bool,
}

fn so_path() -> PathBuf {
    std::env::var_os("SOL_PQTLSN_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_program.so"))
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
    /// The program loaded, accounts funded, no seat set yet.
    fn bare() -> Self {
        let mut svm = LiteSVM::new();
        let program = Address::new_from_array([0x9d; 32]);
        svm.add_program_from_file(program, so_path()).expect("load the SBF program");
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = START_UNIX;
        svm.set_sysvar(&clock);
        let mint = dregg_mint();
        svm.set_account(
            mint,
            Account { lamports: 10_000_000, data: token::mint(&mint, 10_000_000_000), owner: token_2022(), executable: false, rent_epoch: 0 },
        )
        .unwrap();
        let payer = Keypair::new();
        let requester = Keypair::new();
        let prover = Keypair::new();
        let seat_owners = [Keypair::new(), Keypair::new(), Keypair::new()];
        for k in [&payer, &requester, &prover, &seat_owners[0], &seat_owners[1], &seat_owners[2]] {
            svm.airdrop(&k.pubkey(), 10_000_000_000).unwrap();
        }
        let requester_token = token_acct(&mut svm, &requester.pubkey(), 100_000_000);
        let prover_token = token_acct(&mut svm, &prover.pubkey(), 100_000_000);
        let opener_token = token_acct(&mut svm, &payer.pubkey(), 100_000_000);
        let ix = Ix::new(program);
        let server_id = digest::server_id(&Keccak256, SERVER_NAME, &SPKI).unwrap();
        let set = ix.pdas.seat_set(&payer.pubkey(), &GENESIS, 2, &default_seats(&seat_owners));
        World {
            svm,
            program,
            ix,
            payer,
            requester,
            prover,
            seat_owners,
            set,
            server_id,
            requester_token,
            prover_token,
            opener_token,
            meter: Meter::default(),
            last_logs: Vec::new(),
            v1: false,
        }
    }

    fn new() -> Self {
        let mut w = Self::bare();
        let p = w.payer.pubkey();
        let seats = default_seats(&w.seat_owners);
        w.send("create_seat_set", &[w.ix.create_seat_set(p, &GENESIS, 2, &seats)], &[]).unwrap();
        w
    }

    fn send(&mut self, label: &str, ixs: &[Instruction], extra: &[&Keypair]) -> Result<u64, String> {
        let payer = self.payer.insecure_clone();
        self.send_paid(label, ixs, &payer, extra)
    }

    /// [`World::send`] with `payer` paying the fee.
    fn send_paid(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<u64, String> {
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
        let bytes = wincode::serialize(&tx).unwrap().len();
        let most = if self.v1 { V1_MAX } else { 1232 };
        assert!(bytes <= most, "{label}: {bytes} B exceeds {most} B");
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                self.meter.rows.push((label.to_string(), m.compute_units_consumed, bytes));
                self.last_logs = m.logs.clone();
                Ok(m.compute_units_consumed)
            }
            Err(e) => Err(format!("{label}: {:?} {}", e.err, e.meta.logs.join("\n"))),
        }
    }

    /// The same, as a v0 transaction whose non-signer accounts (other than the invoked programs)
    /// come from an address lookup table active from slot zero.
    fn send_v0(&mut self, label: &str, ixs: &[Instruction]) -> Result<u64, String> {
        use solana_address_lookup_table_interface::{
            program as alt_program,
            state::{AddressLookupTable, LookupTableMeta},
        };
        use solana_message::{v0, AddressLookupTableAccount, VersionedMessage};
        use solana_transaction::versioned::VersionedTransaction;
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000)];
        all.extend_from_slice(ixs);
        let mut addresses: Vec<Address> = Vec::new();
        for ix in &all {
            for m in &ix.accounts {
                if !m.is_signer && !addresses.contains(&m.pubkey) {
                    addresses.push(m.pubkey);
                }
            }
        }
        let table = Address::new_unique();
        let t = AddressLookupTable {
            meta: LookupTableMeta { last_extended_slot_start_index: addresses.len() as u8, ..LookupTableMeta::default() },
            addresses: std::borrow::Cow::Owned(addresses.clone()),
        };
        self.svm
            .set_account(
                table,
                Account { lamports: 1, data: t.serialize_for_tests().unwrap(), owner: alt_program::id(), executable: false, rent_epoch: 0 },
            )
            .unwrap();
        self.svm.expire_blockhash();
        let msg =
            v0::Message::try_compile(&self.payer.pubkey(), &all, &[AddressLookupTableAccount { key: table, addresses }], self.svm.latest_blockhash())
                .unwrap();
        let tx = VersionedTransaction::try_new(VersionedMessage::V0(msg), &[&self.payer]).unwrap();
        let bytes = wincode::serialize(&tx).unwrap().len();
        assert!(bytes <= 1232, "{label}: {bytes} B exceeds 1,232 B");
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                self.meter.rows.push((label.to_string(), m.compute_units_consumed, bytes));
                Ok(m.compute_units_consumed)
            }
            Err(e) => Err(format!("{label}: {:?} {}", e.err, e.meta.logs.join("\n"))),
        }
    }

    /// [`World::send_v0`] with `payer` paying and signing instead of the world's payer.
    fn send_signed_v0(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair) -> Result<u64, String> {
        let saved = std::mem::replace(&mut self.payer, payer.insecure_clone());
        let r = self.send_v0(label, ixs);
        self.payer = saved;
        r
    }

    fn now(&self) -> (u64, i64) {
        let c: solana_clock::Clock = self.svm.get_sysvar();
        (c.slot, c.unix_timestamp)
    }

    /// The terms of a pool request (mode B) by the world's requester, its deadline `deadline_in`
    /// slots from now.
    fn pool_terms<'a>(
        &self,
        nonce: u64,
        query: &'a [u8],
        tpl: &'a [u8],
        deadline_in: u64,
        claim_window: u64,
    ) -> pqtlsn_sol_wire::ix::CreateRequest<'a> {
        pqtlsn_sol_wire::ix::CreateRequest {
            nonce,
            prover_fee: PROVER_FEE,
            seat_fee: SEAT_FEE,
            bond: BOND,
            deadline_slot: self.now().0 + deadline_in,
            claim_window,
            mode: rq::MODE_POOL,
            shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
            disclosure: pqtlsn_sol_wire::account::request::DISCLOSE_FULL,
            fact_policy: [0; pqtlsn_sol_wire::account::request::FACT_POLICY_LEN],
            spki_sha256: SPKI,
            server_name: SERVER_NAME,
            template: template(),
            template_bytes: tpl,
            url: b"https://api.example.com/v1/price?symbol=DREGG",
            query,
        }
    }

    /// Create a request with `terms`, signed by the world's requester.
    fn create(&mut self, terms: &pqtlsn_sol_wire::ix::CreateRequest) -> Result<Address, String> {
        let r = self.requester.insecure_clone();
        let ix = self.ix.create_request(self.payer.pubkey(), r.pubkey(), self.requester_token, self.set, terms);
        self.send("create_request", &[ix], &[&r])?;
        Ok(self.ix.pdas.request(&r.pubkey(), terms.nonce))
    }

    /// A pool request claimed by the world's prover.
    fn create_request(&mut self, nonce: u64, query: &Query) -> Address {
        self.create_request_with(nonce, query, DEADLINE_IN, CLAIM_WINDOW)
    }

    /// A pool request claimed by the world's prover, with its deadline `deadline_in` slots from now
    /// and the given claim window.
    fn create_request_with(&mut self, nonce: u64, query: &Query, deadline_in: u64, claim_window: u64) -> Address {
        let (q, tpl) = (query.encode(), template_bytes());
        let req = self.create(&self.pool_terms(nonce, &q, &tpl, deadline_in, claim_window)).unwrap();
        let p = self.prover.insecure_clone();
        self.send("claim", &[self.ix.claim(p.pubkey(), req, self.prover_token)], &[&p]).unwrap();
        req
    }

    /// A request whose requester is its own prover (mode A): no prover fee, bond or claim window,
    /// and here no template bytes, only the digest.
    fn create_self(&mut self, nonce: u64, query: &Query) -> Result<Address, String> {
        let q = query.encode();
        let terms = pqtlsn_sol_wire::ix::CreateRequest {
            prover_fee: 0,
            bond: 0,
            claim_window: 0,
            mode: rq::MODE_SELF,
            shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
            disclosure: pqtlsn_sol_wire::account::request::DISCLOSE_FULL,
            fact_policy: [0; pqtlsn_sol_wire::account::request::FACT_POLICY_LEN],
            template_bytes: &[],
            ..self.pool_terms(nonce, &q, &[], DEADLINE_IN, 0)
        };
        self.create(&terms)
    }

    fn context(&self, req: Address) -> canned::Context {
        canned::Context {
            program_id: self.program.to_bytes(),
            genesis: GENESIS,
            request_account: req.to_bytes(),
            submitter: self.prover.pubkey().to_bytes(),
            server_id: self.server_id,
            template: template(),
            seats: 3,
            threshold: 2,
            time_unix: self.now().1 as u64,
        }
    }

    /// [`World::context`] for a set of `seats` seats with threshold `t`.
    fn context_with(&self, req: Address, seats: u8, t: u8) -> canned::Context {
        canned::Context { seats, threshold: t, ..self.context(req) }
    }

    fn commit(&mut self, req: Address, s: &canned::Session) -> Result<u64, String> {
        let p = self.prover.insecure_clone();
        self.commit_by(req, s, &p)
    }

    /// Commit (the statement, the pad, a buffer of the response's length), upload the response
    /// into the buffer and seal it (design D11).
    fn commit_by(&mut self, req: Address, s: &canned::Session, p: &Keypair) -> Result<u64, String> {
        let buf = s.buffer();
        let ix = self.ix.commit(p.pubkey(), req, self.set, &s.statement.to_bytes(), buf.len() as u32, &s.pad, &s.salt);
        let create = self.create_buffer(req, buf.len(), p);
        let cu = self.send("commit", &[create, ix], &[p])?;
        self.upload(req, &buf, p)?;
        self.seal(req, p)?;
        Ok(cu)
    }

    /// `CreateAccountWithSeed` of `req`'s buffer for `len` response bytes, funded by `p`.
    fn create_buffer(&self, req: Address, len: usize, p: &Keypair) -> Instruction {
        let rent = self.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + len);
        self.ix.create_buffer(p.pubkey(), req, len as u32, rent)
    }

    /// The buffer `req` recorded at `Commit`.
    fn buffer_of(&self, req: Address) -> Address {
        Address::new_from_array(self.data(&req)[rq::BUFFER..rq::BUFFER + 32].try_into().unwrap())
    }

    /// Write `buf` into `req`'s buffer as `p`, which pays, one write a transaction; how many.
    fn upload(&mut self, req: Address, buf: &[u8], p: &Keypair) -> Result<usize, String> {
        let ws = writes(buf, if self.v1 { WRITE_BYTES_V1 } else { WRITE_BYTES });
        let n = ws.len();
        for (offset, bytes) in ws {
            let ix = self.ix.write(p.pubkey(), req, offset, bytes);
            self.send_paid("write", &[ix], p, &[])?;
        }
        Ok(n)
    }

    fn seal(&mut self, req: Address, p: &Keypair) -> Result<u64, String> {
        let ix = self.ix.seal(p.pubkey(), req);
        self.send("seal", &[ix], &[p])
    }

    /// What seat `seat` signs to release its share of `s` for `req`, over the commitment `s`
    /// posts.
    fn seat_release(&self, req: Address, s: &canned::Session, seat: usize) -> SeatRelease {
        let shares = s.shares(usize::from(s.statement.seats), usize::from(s.statement.threshold));
        SeatRelease {
            program_id: self.program.to_bytes(),
            request: req.to_bytes(),
            statement_digest: s.statement.digest(&Keccak256),
            resp_commit: s.resp_commit,
            n_records: s.records.len() as u32,
            seat: seat as u8,
            share: shares[seat],
        }
    }

    /// Post `rel` signed by seat `rel.seat`'s key `key` with `leaf`.
    fn release_signed(&mut self, req: Address, key: &JortsKey, rel: &SeatRelease, leaf: u32) -> Result<u64, String> {
        let sig = key.sign(leaf, &rel.digest(&Keccak256), &[leaf as u8 ^ rel.seat; 20]).unwrap();
        let ix = self.ix.release(self.payer.pubkey(), req, self.set, rel.seat, &rel.share, &sig);
        self.send("release", &[ix], &[])
    }

    /// Seat `seat` releases its share of `s`, honestly, with `leaf`.
    fn release(&mut self, req: Address, s: &canned::Session, seat: usize, leaf: u32) -> Result<u64, String> {
        let rel = self.seat_release(req, s, seat);
        self.release_signed(req, &seat_keys()[seat], &rel, leaf)
    }

    /// Anyone (the world's payer) opens `req` from its sealed buffer to its conclusion; how many
    /// transactions.
    fn open(&mut self, req: Address) -> Result<usize, String> {
        let mut n = 0;
        while self.state(&req) == rq::RELEASED {
            let ix = self.ix.open(
                self.payer.pubkey(),
                req,
                self.buffer_of(req),
                pqtlsn_sol_client::open_budget(usize::from(self.data(&req)[rq::N_QUERIES])),
            );
            self.send("open", &[ix], &[])?;
            n += 1;
            if n > 64 {
                return Err("open did not conclude".into());
            }
        }
        Ok(n)
    }

    fn settle(&mut self, req: Address) -> Result<u64, String> {
        let ix = self.ix.settle(req, self.set, self.prover_token, self.requester_token);
        self.send("settle", &[ix], &[])
    }

    /// The slot after which no release lands for `req`, so a concluded request settles.
    fn release_end(&self, req: &Address) -> u64 {
        let d = self.data(req);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        rq::release_end(at(rq::DEADLINE_SLOT), at(rq::COMMIT_SLOT))
    }

    /// Settle `req` once its release window is over.
    fn settle_late(&mut self, req: Address) -> Result<u64, String> {
        let end = self.release_end(&req);
        if self.now().0 <= end {
            self.svm.warp_to_slot(end + 1);
        }
        self.settle(req)
    }

    /// Seat `k`'s earned fees in the world's seat set.
    fn earned(&self, k: usize) -> u64 {
        let at = pqtlsn_sol_wire::account::seats::seat(k) + pqtlsn_sol_wire::account::seats::EARNED;
        u64::from_le_bytes(self.data(&self.set)[at..at + 8].try_into().unwrap())
    }

    fn data(&self, a: &Address) -> Vec<u8> {
        self.svm.get_account(a).map(|a| a.data).unwrap_or_default()
    }

    fn state(&self, req: &Address) -> u8 {
        self.data(req)[rq::STATE]
    }

    fn balance(&self, a: &Address) -> u64 {
        token::amount(&self.data(a))
    }

    fn lamports(&self, a: &Address) -> u64 {
        self.svm.get_account(a).map_or(0, |a| a.lamports)
    }

    fn u32_at(&self, a: &Address, at: usize) -> u32 {
        u32::from_le_bytes(self.data(a)[at..at + 4].try_into().unwrap())
    }
}

fn price_query() -> Query {
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, true).unwrap()
}

fn http(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A JSON body of about `n` bytes with `data.price` in it.
fn body_of(n: usize) -> String {
    let mut s = String::from("{\"meta\":{\"note\":\"");
    while s.len() + 60 < n {
        s.push_str("filler ");
    }
    s.push_str("\"},\"data\":{\"symbol\":\"DREGG\",\"price\":0.0421}}");
    s
}

fn happy(w: &mut World, nonce: u64, spec: &canned::Spec) -> Address {
    let q = price_query();
    let req = w.create_request(nonce, &q);
    let sats = [nonce as u8 ^ 0x5c; 32];
    let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, nonce as u32 * 2).unwrap();
    w.release(req, &s, 2, nonce as u32 * 2).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    w.open(req).unwrap();
    req
}

#[test]
fn end_to_end_fulfils_settles_and_measures() {
    let mut w = World::new();
    let mut report = Vec::new();
    for (i, size) in [200usize, 1024, 16 * 1024].into_iter().enumerate() {
        let nonce = 10 + i as u64;
        w.meter = Meter::default();
        let body = body_of(size);
        let resp = http(&body);
        let mut spec = canned::Spec::new(&resp);
        spec.tickets = 2;
        spec.close_notify = true;
        let req = happy(&mut w, nonce, &spec);
        let d = w.data(&req);
        assert_eq!(
            d[rq::STATE],
            rq::FULFILLED,
            "size {size}: code {:x}",
            u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap())
        );
        if i == 0 {
            println!("request account {} B", d.len());
        }
        let a = pqtlsn_sol_wire::account::answer(&d).unwrap();
        assert_eq!(a.value, b"0.0421");
        assert_eq!(a.server_id, w.server_id);
        assert_eq!(a.date_unix, 1_796_799_600);
        let (n, cu, _) = w.meter.total("open");
        let (n_w, cu_w, b_w) = w.meter.total("write");
        let (_, cu_s, _) = w.meter.total("seal");
        let (_, cu_rel, b_rel) = w.meter.total("release");
        let (_, cu_c, b_c) = w.meter.total("commit");
        report.push(format!(
            "response {:>6} B (body {:>5}, {} records): commit {} CU {} B | write {} tx {} CU (max {} B/tx) | seal {} CU | release x2 {} CU (max {} B/tx; the second reconstructs) | open {} tx {} CU, {:.1} CU/B",
            resp.len(), body.len(), spec_records(&spec), cu_c, b_c, n_w, cu_w, b_w, cu_s, cu_rel, b_rel, n, cu, cu as f64 / resp.len() as f64
        ));
        // Design row 3: settlement pays exactly the prover fee (and the bond back) to the prover, a
        // seat fee to each of the two seats that released, and the third seat's fee back to the
        // requester; nothing else moves.
        let vault = w.ix.pdas.vault(&w.set);
        let (bp, br, bv) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.balance(&vault));
        w.settle_late(req).unwrap();
        assert_eq!(w.balance(&w.prover_token) - bp, PROVER_FEE + BOND);
        assert_eq!(w.balance(&w.requester_token) - br, SEAT_FEE);
        assert_eq!(w.balance(&vault) - bv, 2 * SEAT_FEE);
        assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), 0);
        let r = w.requester.insecure_clone();
        // sol-review F8d: a token sent to the escrow after settlement does not strand the request.
        let escrow = w.ix.pdas.escrow(&req);
        let mut e = w.svm.get_account(&escrow).unwrap();
        let dust = u64::from_le_bytes(e.data[64..72].try_into().unwrap()) + 7;
        e.data[64..72].copy_from_slice(&dust.to_le_bytes());
        w.svm.set_account(escrow, e).unwrap();
        let before_r = w.balance(&w.requester_token);
        let rent = w.lamports(&req) + w.lamports(&escrow);
        // The buffer's rent back to the prover first (design D11), then the request.
        let buffer_rent = w.lamports(&w.buffer_of(req));
        let before_prover = w.lamports(&w.prover.pubkey());
        w.send("close_buffer", &[w.ix.close_buffer(req, w.prover.pubkey())], &[]).unwrap();
        assert_eq!(w.lamports(&w.prover.pubkey()), before_prover + buffer_rent, "the buffer's rent to the prover");
        let (before_payer, before_requester) = (w.lamports(&w.payer.pubkey()), w.lamports(&r.pubkey()));
        w.send("close", &[w.ix.close_request(r.pubkey(), req, w.requester_token, w.payer.pubkey())], &[&r]).unwrap();
        assert_eq!(w.balance(&w.requester_token) - before_r, dust, "the escrow's residue swept to the requester");
        assert!(w.svm.get_account(&req).is_none_or(|a| a.lamports == 0));
        assert_eq!(w.lamports(&w.payer.pubkey()) + tx_fee(2), before_payer + rent, "the rent back to whoever paid it");
        assert_eq!(w.lamports(&r.pubkey()), before_requester);
    }
    // Seats 0 and 2 released for each of the three requests: a seat fee each, each time.
    assert_eq!((w.earned(0), w.earned(1), w.earned(2)), (3 * SEAT_FEE, 0, 3 * SEAT_FEE));
    for r in &report {
        println!("{r}");
    }
    for (label, cu, b) in w.meter.rows.iter().take(0) {
        println!("{label} {cu} {b}");
    }
}

/// Design D11, measured: the three fixtures (330 B, 1.2 kB, 16.5 kB responses), legacy and v1
/// transactions. Per response: the writes that upload it (in any order: they could go in
/// parallel), the seal, the opens (anyone, after the secret is out), and the rent the prover fronts
/// for the buffer until `CloseBuffer` returns it. The 16.5 kB response opens in at most 2
/// transactions, whichever transaction format.
#[test]
fn the_upload_is_the_commitment_measured_for_the_three_fixtures() {
    let mut report = Vec::new();
    for v1 in [false, true] {
        let mut w = World::new();
        w.v1 = v1;
        for (i, size) in [200usize, 1024, 16 * 1024].into_iter().enumerate() {
            w.meter = Meter::default();
            let resp = http(&body_of(size));
            let mut spec = canned::Spec::new(&resp);
            spec.tickets = 2;
            spec.close_notify = true;
            let req = happy(&mut w, 20 + i as u64, &spec);
            assert_eq!(w.state(&req), rq::FULFILLED, "v1 {v1}, size {size}");
            let buffer = w.buffer_of(req);
            let (buf_len, rent) = (w.data(&buffer).len(), w.lamports(&buffer));
            let (n_o, cu_o, _) = w.meter.total("open");
            let (n_w, cu_w, b_w) = w.meter.total("write");
            let (_, cu_s, _) = w.meter.total("seal");
            let (_, cu_c, b_c) = w.meter.total("commit");
            let max_o = w.meter.rows.iter().filter(|r| r.0.starts_with("open")).map(|r| r.1).max().unwrap_or(0);
            report.push(format!(
                "{} response {:>6} B (buffer {buf_len} B, rent {rent} lamports): commit {cu_c} CU {b_c} B | write {n_w} tx {cu_w} CU (max {b_w} B/tx) | seal {cu_s} CU | open {n_o} tx {cu_o} CU (max {max_o} CU/tx) | {} tx before the release",
                if v1 { "v1    " } else { "legacy" },
                resp.len(),
                1 + n_w + 1
            ));
            if size == 16 * 1024 {
                assert!(n_o <= 2, "the 16.5 kB fixture took {n_o} open transactions");
            }
        }
    }
    for r in &report {
        println!("{r}");
    }
}

fn spec_records(spec: &canned::Spec) -> usize {
    canned::records(spec, &[0; 32]).len()
}

#[test]
fn small_records_key_update_and_padding_fulfil() {
    let mut w = World::new();
    let resp = http(&body_of(700));
    let mut spec = canned::Spec::new(&resp);
    spec.record_size = 97;
    spec.tickets = 1;
    spec.key_update_after = Some(3);
    spec.padding = 70;
    let req = happy(&mut w, 1, &spec);
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// Fragmentation is the server's choice: a response split into records anywhere fulfils with the
/// same value. Record boundaries inside a header name, inside the blank line that ends the
/// header section, inside the queried key, inside the number token, and one byte per record; in
/// legacy transactions and in v1 ones, which carry several records each.
#[test]
fn a_response_split_anywhere_across_records_fulfils() {
    let resp = http(&body_of(200));
    let at = |needle: &[u8], into: usize| resp.windows(needle.len()).position(|x| x == needle).unwrap() + into;
    let cuts = [
        ("mid header name", at(b"Content-Type", 5)),
        ("mid CRLFCRLF", at(b"\r\n\r\n", 2)),
        ("mid key", at(b"\"price\"", 3)),
        ("mid number", at(b"0.0421", 3)),
        ("one byte per record", 1),
    ];
    for v1 in [false, true] {
        let mut w = World::new();
        w.v1 = v1;
        for (i, (what, size)) in cuts.into_iter().enumerate() {
            w.meter = Meter::default();
            let mut spec = canned::Spec::new(&resp);
            spec.record_size = size;
            let req = happy(&mut w, 40 + i as u64, &spec);
            let d = w.data(&req);
            assert_eq!(d[rq::STATE], rq::FULFILLED, "v1 {v1}, {what} (records of {size} B)");
            assert_eq!(pqtlsn_sol_wire::account::answer(&d).unwrap().value, b"0.0421", "v1 {v1}, {what}");
            let (n, cu, _) = w.meter.total("open");
            let max_cu = w.meter.rows.iter().filter(|r| r.0.starts_with("open")).map(|r| r.1).max().unwrap_or(0);
            println!("v1 {v1:<5} {what:<20} open {n} tx {cu} CU (max {max_cu} CU/tx)");
        }
    }
}

/// A full session up to (and including) the release; returns the request and the session.
fn up_to_release(w: &mut World, nonce: u64, spec: &canned::Spec) -> (Address, canned::Session) {
    let req = w.create_request(nonce, &price_query());
    let sats = [0x33 ^ nonce as u8; 32];
    let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 100 + nonce as u32).unwrap();
    w.release(req, &s, 1, 100 + nonce as u32).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    (req, s)
}

/// Design row 10 (D11): the upload is the commitment. After `Commit` the request is not yet
/// committed; a buffer whose second record header is `17 03 01` cannot be sealed; no seat's
/// release lands before the seal; only the submitter writes, and nothing after the seal; the seal
/// fixes `R = Keccak-256(buffer)`; nothing opens before the secret is out; then a third party opens
/// it (no lock, nothing it sends can change what opens), and once the request settled the buffer's
/// rent goes back to the prover, before which the request does not close.
#[test]
fn the_upload_is_the_commitment_sealed_once_whole_and_opened_by_anyone() {
    let mut w = World::new();
    let mut spec = canned::Spec::new(&http(&body_of(400)));
    spec.record_size = 200;
    let req = w.create_request(2, &price_query());
    let sats = [0x52; 32];
    let s = canned::session(&w.context(req), sats, [2; 32], canned::records(&spec, &sats));
    assert!(s.records.len() >= 2);
    let p = w.prover.insecure_clone();
    let buf = s.buffer();
    let ix = w.ix.commit(p.pubkey(), req, w.set, &s.statement.to_bytes(), buf.len() as u32, &s.pad, &s.salt);
    let create = w.create_buffer(req, buf.len(), &p);
    w.send("commit", &[create, ix], &[&p]).unwrap();
    assert_eq!(w.state(&req), rq::CLAIMED, "committed to a statement, not yet sealed");
    let mut bad = buf.clone();
    bad[s.records[0].len() + 2] = 0x01;
    w.upload(req, &bad, &p).unwrap();
    assert!(w.seal(req, &p).is_err(), "a second record header 17 03 01");
    assert!(w.release(req, &s, 0, 3).is_err(), "a release before the seal");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("write", &[w.ix.write(stranger.pubkey(), req, 0, &buf[..10])], &[&stranger]).is_err(), "not the submitter");
    assert!(w.send("write", &[w.ix.write(p.pubkey(), req, buf.len() as u32 - 4, &buf[..10])], &[&p]).is_err(), "past the buffer's end");
    w.upload(req, &buf, &p).unwrap();
    w.seal(req, &p).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    let d = w.data(&req);
    assert_eq!(
        d[rq::RESP_COMMIT..rq::RESP_COMMIT + 32],
        pqtlsn_sol_wire::records::buffer_commitment(&Keccak256, &[&buf]),
        "R is the buffer's Keccak"
    );
    assert_eq!(u32::from_le_bytes(d[rq::N_RECORDS..rq::N_RECORDS + 4].try_into().unwrap()) as usize, s.records.len());
    assert!(w.send("write", &[w.ix.write(p.pubkey(), req, 0, &bad[..10])], &[&p]).is_err(), "a write after the seal");
    assert!(w.seal(req, &p).is_err(), "sealed once");
    assert!(w.send("open", &[w.ix.open(w.payer.pubkey(), req, w.buffer_of(req), OPEN_BUDGET)], &[]).is_err(), "nothing opens before the secret");
    w.release(req, &s, 0, 3).unwrap();
    w.release(req, &s, 2, 3).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // A stranger opens it, paying its own transactions, a little at a time.
    let mut opens = 0;
    while w.state(&req) == rq::RELEASED {
        w.send("open", &[w.ix.open(stranger.pubkey(), req, w.buffer_of(req), 64)], &[&stranger]).unwrap();
        opens += 1;
    }
    assert!(opens > 2);
    assert_eq!(w.state(&req), rq::FULFILLED);
    assert!(w.send("open", &[w.ix.open(stranger.pubkey(), req, w.buffer_of(req), OPEN_BUDGET)], &[&stranger]).is_err(), "concluded");
    // The buffer's rent to the prover once the request settled; the request closes after it.
    let buffer = w.buffer_of(req);
    let rent = w.lamports(&buffer);
    assert!(rent > 0);
    assert!(w.send("close_buffer", &[w.ix.close_buffer(req, p.pubkey())], &[]).is_err(), "before settlement");
    let (bp, bs) = (w.balance(&w.prover_token), w.balance(&w.opener_token));
    w.settle_late(req).unwrap();
    assert_eq!(w.balance(&w.prover_token) - bp, PROVER_FEE + BOND, "the fee is the prover's");
    assert_eq!(w.balance(&w.opener_token), bs, "the stranger's transactions earn nothing");
    let r = w.requester.insecure_clone();
    let close = |w: &mut World| w.send("close_request", &[w.ix.close_request(r.pubkey(), req, w.requester_token, w.payer.pubkey())], &[&r]);
    assert!(close(&mut w).is_err(), "the buffer first");
    assert!(w.send("close_buffer", &[w.ix.close_buffer(req, stranger.pubkey())], &[]).is_err(), "the rent is the submitter's");
    let before = w.lamports(&p.pubkey());
    w.send("close_buffer", &[w.ix.close_buffer(req, p.pubkey())], &[]).unwrap();
    assert_eq!(w.lamports(&p.pubkey()), before + rent);
    assert_eq!(w.lamports(&buffer), 0);
    close(&mut w).unwrap();
}

/// Design row 4 (§2.4 NO_ANSWER): committed records that carry no HTTP response (a record with a
/// flipped tag bit, a fatal alert, a body that stops short) cannot be told on-chain from an
/// on-path party's doing, so they are nobody's fault: the bond goes back to the prover, the prover
/// fee back to the requester, and each seat that released correctly is paid its fee.
#[test]
fn records_with_no_http_response_settle_as_no_answer_with_the_bond_returned() {
    let mut w = World::new();
    let mut spec = canned::Spec::new(&http(&body_of(600)));
    spec.record_size = 200;
    let cases: [(&str, u32); 3] = [("flipped tag bit", 0x100 | 1), ("fatal alert", 0x200 | 2 << 8 | 40), ("truncated body", 0x100 | 7)];
    for (i, (what, code)) in cases.into_iter().enumerate() {
        let nonce = 3 + i as u64 * 100;
        let req = w.create_request(nonce, &price_query());
        let sats = [0x44 ^ i as u8; 32];
        let mut records = canned::records(&spec, &sats);
        match i {
            0 => {
                let n = records[1].len();
                records[1][n - 1] ^= 0x80; // the tag, committed that way
            }
            // handshake_failure, fatal, as the server's first record.
            1 => records = vec![canned::seal(&sats, 0, &[2, 40], 21, 0)],
            _ => {
                records.pop();
            }
        }
        let s = canned::session(&w.context(req), sats, [nonce as u8; 32], records);
        w.commit(req, &s).unwrap();
        w.release(req, &s, 0, 7 + i as u32).unwrap();
        w.release(req, &s, 1, 7 + i as u32).unwrap();
        assert_eq!(w.state(&req), rq::RELEASED);
        w.open(req).unwrap();
        let d = w.data(&req);
        assert_eq!(d[rq::STATE], rq::NO_ANSWER, "{what}");
        assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), code, "{what}");
        let (bp, br, e0) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.earned(0));
        w.settle_late(req).unwrap();
        assert_eq!(w.balance(&w.prover_token) - bp, BOND, "{what}: the bond back, no prover fee");
        assert_eq!(w.balance(&w.requester_token) - br, PROVER_FEE + SEAT_FEE, "{what}: the prover fee and the silent seat's fee back");
        assert_eq!(w.earned(0) - e0, SEAT_FEE, "{what}: a seat that released is paid");
    }
}

/// Every way a whole HTTP response can fail the query (the server answered the question as the
/// requester posed it) pays the prover and returns its bond.
#[test]
fn every_server_outcome_pays_the_prover() {
    let mut w = World::new();
    let cases: [(&str, Vec<u8>, u32); 4] = [
        ("404", b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".to_vec(), 5),
        ("too long", http(&body_of(3_000)), 27),
        ("no match", http("{\"data\":{\"cost\":1}}"), 48),
        ("wrong type", http("{\"data\":{\"price\":\"1\"}}"), 46),
    ];
    let small = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 2_000, true).unwrap();
    for (i, (name, resp, code)) in cases.into_iter().enumerate() {
        let nonce = 50 + i as u64;
        let req = w.create_request(nonce, &small);
        let sats = [0x46 ^ i as u8; 32];
        let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(&resp), &sats));
        w.commit(req, &s).unwrap();
        w.release(req, &s, 0, 9 + i as u32).unwrap();
        w.release(req, &s, 1, 9 + i as u32).unwrap();
        assert_eq!(w.state(&req), rq::RELEASED);
        w.open(req).unwrap();
        let d = w.data(&req);
        assert_eq!(d[rq::STATE], rq::UNANSWERED, "{name}");
        assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), code, "{name}");
        let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
        w.settle_late(req).unwrap();
        assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (PROVER_FEE + BOND, SEAT_FEE), "{name}");
    }
}

/// Design row 4 (§2.3 step 8): a claim that lapses with no commitment reopens the request before
/// its deadline, the bond back to the prover, and a second prover fulfils it. Past the deadline an
/// uncommitted request expires and every amount goes back to whoever posted it.
#[test]
fn a_lapsed_claim_reopens_the_request_and_a_second_prover_fulfils_it() {
    let mut w = World::new();
    let req = w.create_request(60, &price_query());
    let sats = [0x60; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats);
    let s = canned::session(&w.context(req), sats, [60; 32], records.clone());
    assert!(w.settle(req).is_err(), "inside the window, before the deadline");
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.commit(req, &s).is_err(), "commit after the window");
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle(req).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED]), (rq::OPEN, 0), "reopened, not settled");
    assert_eq!(d[rq::SUBMITTER..rq::SUBMITTER + 32], [0; 32]);
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (BOND, 0), "the bond back, nothing else moved");
    assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), ESCROWED);
    // A second prover claims and fulfils.
    let second = Keypair::new();
    w.svm.airdrop(&second.pubkey(), 1_000_000_000).unwrap();
    let second_token = token_acct(&mut w.svm, &second.pubkey(), 10 * BOND);
    w.send("claim", &[w.ix.claim(second.pubkey(), req, second_token)], &[&second]).unwrap();
    w.svm.warp_to_slot(w.now().0 + 1);
    let mut ctx = w.context(req);
    ctx.submitter = second.pubkey().to_bytes();
    let s2 = canned::session(&ctx, sats, [61; 32], records);
    assert!(w.commit(req, &s2).is_err(), "the first prover no longer commits");
    w.commit_by(req, &s2, &second).unwrap();
    w.release(req, &s2, 0, 61).unwrap();
    w.release(req, &s2, 1, 61).unwrap();
    w.release(req, &s2, 2, 61).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let b2 = w.balance(&second_token);
    let ix = w.ix.settle(req, w.set, second_token, w.requester_token);
    w.send("settle", &[ix], &[]).unwrap();
    assert_eq!(w.balance(&second_token) - b2, PROVER_FEE + BOND, "every seat released: settled at once");

    // Claimed and lapsed past the deadline: expired, every amount back to whoever posted it.
    let req = w.create_request_with(62, &price_query(), 50, 10);
    w.svm.warp_to_slot(w.now().0 + 51);
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle(req).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::EXPIRED);
    assert_eq!(d[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_UNCOMMITTED.to_le_bytes());
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (BOND, ESCROWED));
}

/// Design row 3 (D1, D2): fees are the amounts the request names, escrowed at creation, and the
/// program pins the server from its name and key. No account the requester, the prover or a seat
/// does not name takes part: there is no treasury, configuration or server account.
#[test]
fn fees_are_the_requests_amounts_and_the_server_id_is_computed() {
    let mut w = World::new();
    let br = w.balance(&w.requester_token);
    let req = w.create_request(15, &price_query());
    let escrow = w.ix.pdas.escrow(&req);
    assert_eq!(br - w.balance(&w.requester_token), ESCROWED, "the prover fee and a seat fee per seat");
    assert_eq!(w.balance(&escrow), ESCROWED + BOND, "and the bond once claimed");
    let d = w.data(&req);
    assert_eq!(d[rq::SERVER_ID..rq::SERVER_ID + 32], digest::server_id(&Keccak256, SERVER_NAME, &SPKI).unwrap());
    assert_eq!(d[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32], SPKI);
    let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    assert_eq!((at(rq::PROVER_FEE), at(rq::SEAT_FEE), at(rq::BOND)), (PROVER_FEE, SEAT_FEE, BOND));
    // A statement naming the server under another key (Keccak of the name and another SPKI) is
    // refused at commit.
    let sats = [0x15; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":3}}")), &sats);
    let mut ctx = w.context(req);
    ctx.server_id = digest::server_id(&Keccak256, SERVER_NAME, &[0x5b; 32]).unwrap();
    let e = w.commit(req, &canned::session(&ctx, sats, [15; 32], records.clone())).unwrap_err();
    assert!(e.contains("Custom(3)"), "another server key: {e}");
    let s = canned::session(&w.context(req), sats, [15; 32], records);
    // Every account of every instruction of the request's life is one of its parties', a PDA of
    // the request or the set, the mint, a program or a sysvar.
    let ixs = [
        w.ix.commit(w.prover.pubkey(), req, w.set, &s.statement.to_bytes(), s.buffer().len() as u32, &s.pad, &s.salt),
        w.ix.write(w.prover.pubkey(), req, 0, &[0; 8]),
        w.ix.seal(w.prover.pubkey(), req),
        w.ix.open(w.payer.pubkey(), req, w.ix.pdas.buffer(&w.prover.pubkey(), &req), 64),
        w.ix.close_buffer(req, w.prover.pubkey()),
        w.ix.settle(req, w.set, w.prover_token, w.requester_token),
        w.ix.claim(w.prover.pubkey(), req, w.prover_token),
        w.ix.release(w.payer.pubkey(), req, w.set, 0, &[0; 32], &[0; 868]),
        w.ix.create_request(w.payer.pubkey(), w.requester.pubkey(), w.requester_token, w.set, &w.pool_terms(15, &[], &[], 1, 1)),
    ];
    let known = [
        w.payer.pubkey(),
        w.requester.pubkey(),
        w.prover.pubkey(),
        w.requester_token,
        w.prover_token,
        req,
        escrow,
        w.set,
        w.ix.pdas.vault(&w.set),
        w.ix.pdas.buffer(&w.prover.pubkey(), &req),
        dregg_mint(),
        token_2022(),
        pqtlsn_sol_client::SYSTEM,
    ];
    for ix in &ixs {
        for m in &ix.accounts {
            assert!(known.contains(&m.pubkey), "an account no party names: {}", m.pubkey);
        }
    }
    w.commit(req, &s).unwrap();
    for k in 0..3 {
        w.release(req, &s, k, 150).unwrap();
    }
    w.open(req).unwrap();
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle(req).unwrap();
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (PROVER_FEE + BOND, 0));
    assert_eq!((w.earned(0), w.earned(1), w.earned(2)), (SEAT_FEE, SEAT_FEE, SEAT_FEE));
}

#[test]
fn commit_refusals() {
    let mut w = World::new();
    let req = w.create_request(6, &price_query());
    let sats = [0x47; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats);
    let good = canned::session(&w.context(req), sats, [6; 32], records.clone());
    let try_with = |w: &mut World, f: &dyn Fn(&mut Statement)| {
        let mut s = good.clone();
        f(&mut s.statement);
        w.commit(req, &s)
    };
    assert!(try_with(&mut w, &|s| s.program_id = [1; 32]).is_err(), "another program_id");
    assert!(try_with(&mut w, &|s| s.genesis = [1; 32]).is_err(), "another cluster");
    assert!(try_with(&mut w, &|s| s.request_account = [1; 32]).is_err(), "another request");
    assert!(try_with(&mut w, &|s| s.server_id = [1; 32]).is_err(), "another server");
    assert!(try_with(&mut w, &|s| s.template = [1; 32]).is_err(), "another template");
    assert!(try_with(&mut w, &|s| s.engine = 5).is_err(), "resumption");
    assert!(try_with(&mut w, &|s| s.engine = 3).is_err(), "split hybrid");
    assert!(try_with(&mut w, &|s| s.binding = 1).is_err(), "seat-bound request");
    assert!(try_with(&mut w, &|s| s.split = 1).is_err(), "key-update split");
    assert!(try_with(&mut w, &|s| s.release = pqtlsn_sol_wire::statement::Release::Relayed).is_err(), "relayed release");
    assert!(try_with(&mut w, &|s| s.suite = 0x1301).is_err(), "AES suite");
    assert!(try_with(&mut w, &|s| s.time_unix -= 1_000).is_err(), "stale statement");
    // Junk commitment from a key other than the submitter.
    let other = Keypair::new();
    w.svm.airdrop(&other.pubkey(), 1_000_000_000).unwrap();
    let ix = w.ix.commit(other.pubkey(), req, w.set, &good.statement.to_bytes(), good.buffer().len() as u32, &good.pad, &good.salt);
    assert!(w.send("commit", &[ix], &[&other]).is_err(), "non-submitter");
    // sol-review-3 H1: the pad and salt must open the statement's pad commitment.
    for (what, pad, salt) in [("another pad", [1; 32], good.salt), ("another salt", good.pad, [2; 32])] {
        let s = canned::Session { pad, salt, ..good.clone() };
        let e = w.commit(req, &s).unwrap_err();
        assert!(e.contains("Custom(21)"), "{what}: {e}");
    }
    w.commit(req, &good).unwrap();
    assert!(w.commit(req, &good).is_err(), "a second commitment under the authenticated engine is a reroll");
    // Releases: one seat counts once; a wrong share among the lowest t leaves the request
    // committed until Reconstruct names a right t.
    w.release(req, &good, 1, 11).unwrap();
    assert!(w.release(req, &good, 1, 12).is_err(), "one seat counts once");
    assert!(w.send("reconstruct", &[w.ix.reconstruct(w.payer.pubkey(), req, 0b010)], &[]).is_err(), "fewer than t");
    let mut wrong = w.seat_release(req, &good, 0);
    wrong.share[3] ^= 0x40;
    w.release_signed(req, &seat_keys()[0], &wrong, 11).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED, "a wrong share does not reconstruct");
    assert!(w.send("reconstruct", &[w.ix.reconstruct(w.payer.pubkey(), req, 0b011)], &[]).is_err(), "the wrong share again");
    assert!(w.send("reconstruct", &[w.ix.reconstruct(w.payer.pubkey(), req, 0b110)], &[]).is_err(), "seat 2 has not released");
    w.release(req, &good, 2, 11).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED, "the lowest two are still seats 0 and 1");
    // sol-review-3 M3: the client finds the two that open the committed secret.
    let seats = pqtlsn_sol_client::reconstructing_subset(&w.data(&req)).expect("seats 1 and 2 reconstruct");
    assert_eq!(seats, 0b110);
    w.send("reconstruct", &[w.ix.reconstruct(w.payer.pubkey(), req, seats)], &[]).unwrap();
    assert_eq!(pqtlsn_sol_client::reconstructing_subset(&w.data(&req)), None, "released: nothing left to name");
    assert_eq!(w.state(&req), rq::RELEASED);
    let d = w.data(&req);
    assert_eq!(d[rq::RELEASED_SEATS..rq::RELEASED_SEATS + 4], 0b111u32.to_le_bytes());
    // sol-review-3 H3: seat 0's share is off the polynomial of the secret: marked, and not paid.
    assert_eq!(d[rq::WRONG..rq::WRONG + 4], 0b001u32.to_le_bytes());
    w.open(req).unwrap();
    // Every seat released: nothing can change the outcome, so it settles at once.
    let br = w.balance(&w.requester_token);
    w.settle(req).unwrap();
    assert_eq!((w.earned(0), w.earned(1), w.earned(2)), (0, SEAT_FEE, SEAT_FEE), "the wrong share is not paid");
    assert_eq!(w.balance(&w.requester_token) - br, SEAT_FEE, "its fee goes back to the requester");
    let _ = sats;
}

/// sol-review-3 H1: a seat that hands what it holds to a party on the prover's network path
/// (two-party: its one share) lets that party seal records only under `SATS_0 xor pad`, never under
/// `SATS_0`: records it injects in the server's place, committed by an honest prover, do not
/// fulfil. The control: the server's records under `SATS_0` do.
#[test]
fn records_sealed_under_what_a_seat_holds_do_not_fulfil() {
    let mut w = World::new();
    let p = w.payer.pubkey();
    let one = [(w.seat_owners[0].pubkey(), seat_keys()[0].public_key(), SEAT_EXPIRY)];
    w.send("create_seat_set", &[w.ix.create_seat_set(p, &GENESIS, 1, &one)], &[]).unwrap();
    w.set = w.ix.pdas.seat_set(&p, &GENESIS, 1, &one);
    let sats = [0x4a; 32];
    let honest = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":2}}")), &sats);
    let session = |w: &World, req: Address, records: Vec<Vec<u8>>| {
        let mut ctx = w.context(req);
        ctx.seats = 1;
        ctx.threshold = 1;
        let mut s = canned::session(&ctx, sats, [8; 32], records);
        s.statement.engine = ENGINE_ASYMMETRIC_SHARED;
        s
    };
    let req = w.create_request(80, &price_query());
    // What the seat holds: its share, SATS_0 xor pad.
    let held = session(&w, req, honest.clone()).shares(1, 1)[0];
    assert_ne!(held, sats);
    let injected = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &held);
    let s = session(&w, req, injected);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 800).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED, "the program recovers SATS_0 from the share and the posted pad");
    assert!(w.open(req).is_err() || w.state(&req) != rq::FULFILLED, "injected records do not fulfil");
    assert_ne!(w.state(&req), rq::FULFILLED);
    // The control: the server's records, sealed under SATS_0.
    let req = w.create_request(81, &price_query());
    let s = session(&w, req, honest);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 801).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// Design row 4 (U6, §5.1): a seat slower than the first `t` is paid as they are, its release taken
/// until the release window ends, after the secret is out, and checked against the polynomial of
/// the secret; a wrong one is marked and unpaid. What the design accepts with it: once the secret
/// is out every share follows from the posted ones, so a seat that never ran the session can sign
/// its interpolated share and is paid the same.
#[test]
fn a_release_after_the_secret_is_out_is_paid_and_a_wrong_one_is_marked() {
    let mut w = World::new();
    let (req, s) = up_to_release(&mut w, 31, &canned::Spec::new(&http("{\"data\":{\"price\":3}}")));
    let posted = w.data(&req);
    let at = |k: usize| pqtlsn_sol_program::tail::shares(1) + k * 32;
    let pts = [(0u8, posted[at(0)..at(0) + 32].try_into().unwrap()), (1u8, posted[at(1)..at(1) + 32].try_into().unwrap())];
    let interpolated = pqtlsn_sol_wire::release::interpolate_at(&pts, 3).unwrap();
    assert_eq!(interpolated, s.shares(3, 2)[2], "the polynomial is public once released");
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    // After the answer, inside the release window: taken and paid.
    w.release(req, &s, 2, 131).unwrap();
    assert_eq!(w.u32_at(&req, rq::WRONG), 0);
    w.settle(req).unwrap();
    assert_eq!((w.earned(0), w.earned(1), w.earned(2)), (SEAT_FEE, SEAT_FEE, SEAT_FEE));
    // A wrong share after the secret is out: taken (its leaf spent), marked, unpaid.
    let (req, s) = up_to_release(&mut w, 34, &canned::Spec::new(&http("{\"data\":{\"price\":3}}")));
    let mut wrong = w.seat_release(req, &s, 2);
    wrong.share[0] ^= 1;
    w.release_signed(req, &seat_keys()[2], &wrong, 134).unwrap();
    assert_eq!(w.u32_at(&req, rq::WRONG), 0b100);
    assert!(w.settle(req).is_err(), "inside the release window");
    w.open(req).unwrap();
    let br = w.balance(&w.requester_token);
    w.settle_late(req).unwrap();
    assert_eq!((w.earned(0), w.earned(1), w.earned(2)), (2 * SEAT_FEE, 2 * SEAT_FEE, SEAT_FEE));
    assert_eq!(w.balance(&w.requester_token) - br, SEAT_FEE);
    // Past the release window nothing is taken.
    let (req, s) = up_to_release(&mut w, 35, &canned::Spec::new(&http("{\"data\":{\"price\":3}}")));
    w.svm.warp_to_slot(w.release_end(&req) + 1);
    assert!(w.release(req, &s, 2, 135).is_err(), "past the release window");
}

/// sol-review-3 M1: a commitment just before the deadline leaves the seats the release window
/// after it (a seat releases only on the finalized commitment); the seats are silent only after it.
#[test]
fn a_commitment_at_the_deadline_leaves_the_seats_their_release_window() {
    let mut w = World::new();
    let req = w.create_request_with(32, &price_query(), 400, 400);
    let sats = [0x32; 32];
    let s = canned::session(&w.context(req), sats, [32; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline - 5);
    w.commit(req, &s).unwrap();
    w.svm.warp_to_slot(deadline + 1);
    assert!(w.settle(req).is_err(), "the seats' release window is still open");
    w.release(req, &s, 0, 132).unwrap();
    w.svm.warp_to_slot(deadline - 5 + rq::RELEASE_WINDOW_SLOTS);
    w.release(req, &s, 2, 132).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // Released after the deadline: anyone opens it whenever.
    w.svm.warp_to_slot(deadline + 1_000);
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    // The control: past the window a release is refused and the silent seats are the seats'.
    let req2 = w.create_request_with(33, &price_query(), 400, 400);
    let s2 = canned::session(&w.context(req2), sats, [33; 32], s.records.clone());
    let deadline2 = u64::from_le_bytes(w.data(&req2)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline2 - 5);
    w.commit(req2, &s2).unwrap();
    w.svm.warp_to_slot(deadline2 - 5 + rq::RELEASE_WINDOW_SLOTS + 1);
    assert!(w.release(req2, &s2, 0, 133).is_err(), "past the release window");
    w.settle(req2).unwrap();
    assert_eq!(w.data(&req2)[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_SEATS_SILENT.to_le_bytes());
}

/// sol-review F1 (coordinator #9752): a seat's signature names the commitment it read. A release
/// signed over another response commitment, another record count, another statement, another
/// request or another program, or posted with another share than it signed, is refused.
#[test]
fn a_release_signed_for_another_commitment_is_refused() {
    let mut w = World::new();
    let req = w.create_request(12, &price_query());
    let sats = [0x12; 32];
    let s = canned::session(&w.context(req), sats, [12; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats));
    w.commit(req, &s).unwrap();
    let good = w.seat_release(req, &s, 0);
    let forged_records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &sats);
    let r2 = pqtlsn_sol_wire::records::buffer_commitment(&Keccak256, &forged_records.iter().map(Vec::as_slice).collect::<Vec<_>>());
    for (what, rel, sent) in [
        ("another response commitment", SeatRelease { resp_commit: r2, ..good }, good.share),
        ("another record count", SeatRelease { n_records: good.n_records + 1, ..good }, good.share),
        ("another statement", SeatRelease { statement_digest: [1; 32], ..good }, good.share),
        ("another request", SeatRelease { request: [1; 32], ..good }, good.share),
        ("another program", SeatRelease { program_id: [1; 32], ..good }, good.share),
        ("another share than the one signed", good, [0x5e; 32]),
    ] {
        let sig = seat_keys()[0].sign(40, &rel.digest(&Keccak256), &[1; 20]).unwrap();
        let ix = w.ix.release(w.payer.pubkey(), req, w.set, 0, &sent, &sig);
        assert!(w.send("release", &[ix], &[]).is_err(), "{what}");
    }
    w.release(req, &s, 0, 41).unwrap();
}

/// Design D5: either engine on any request (no engine floor; peeking is no longer a concern and
/// forges nothing).
#[test]
fn the_asymmetric_engine_is_accepted_and_forges_nothing() {
    let mut w = World::new();
    // The asymmetric engine is a prover and one notary: a one-seat set, threshold 1.
    let p = w.payer.pubkey();
    let one = [(w.seat_owners[0].pubkey(), seat_keys()[0].public_key(), SEAT_EXPIRY)];
    w.send("create_seat_set", &[w.ix.create_seat_set(p, &GENESIS, 1, &one)], &[]).unwrap();
    w.set = w.ix.pdas.seat_set(&p, &GENESIS, 1, &one);
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":2}}"));
    let sats = [0x49; 32];
    let session = |w: &World, req: Address| {
        let mut ctx = w.context(req);
        ctx.seats = 1;
        ctx.threshold = 1;
        let mut s = canned::session(&ctx, sats, [7; 32], canned::records(&spec, &sats));
        s.statement.engine = ENGINE_ASYMMETRIC_SHARED;
        s
    };
    // Attested by the one notary, opened and fulfilled.
    let req = w.create_request(7, &price_query());
    let s = session(&w, req);
    w.commit(req, &s).unwrap();
    // sol-review F1: once the notary has signed and released, the prover holds the keys and could
    // encrypt records of its own; a second commitment of them under the same statement (which the
    // signature covers, and which names no response) is refused, as is the same one again.
    let forged = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &sats);
    let mut s2 = s.clone();
    s2.resp_commit = pqtlsn_sol_wire::records::buffer_commitment(&Keccak256, &forged.iter().map(Vec::as_slice).collect::<Vec<_>>());
    s2.records = forged;
    assert!(w.commit(req, &s2).is_err(), "a second commitment with records the prover made");
    assert!(w.commit(req, &s).is_err(), "any second commitment");
    // And a release the notary signed for another commitment does not carry over: the program
    // checks it against the commitment it stores.
    let mut rel = w.seat_release(req, &s, 0);
    rel.resp_commit = s2.resp_commit;
    assert!(w.release_signed(req, &seat_keys()[0], &rel, 699).is_err(), "signed over the forged commitment");
    w.release(req, &s, 0, 700).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // The sealed records open and fulfil.
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// Design D9: no stake and no slashing. A leaf is safe because the seat's journal never signs
/// twice with it and the seat set's bitmap refuses a second release under it; the instructions that
/// staked, slashed and logged rotated-out keys (tags 5, 14, 15, 18, 20, 22) are refused as unknown.
#[test]
fn a_reused_leaf_is_refused_and_stake_and_slashing_are_gone() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":3}}"));
    let (_, _s1) = up_to_release(&mut w, 8, &spec);
    // Seat 0 used leaf 108 for request 8; using it again for request 9 is refused on-chain.
    let req2 = w.create_request(9, &price_query());
    let sats = [0x50; 32];
    let s2 = canned::session(&w.context(req2), sats, [9; 32], canned::records(&spec, &sats));
    w.commit(req2, &s2).unwrap();
    assert!(w.release(req2, &s2, 0, 108).is_err(), "leaf reuse");
    w.release(req2, &s2, 0, 109).unwrap();
    // The retired tags, with the accounts and data they took, are unknown instructions now.
    let p = w.payer.pubkey();
    let tok = token_acct(&mut w.svm, &p, 1_000_000);
    let vault = w.ix.pdas.vault(&w.set);
    let accounts = vec![
        AccountMeta::new(p, true),
        AccountMeta::new(w.set, false),
        AccountMeta::new(tok, false),
        AccountMeta::new(vault, false),
        AccountMeta::new_readonly(dregg_mint(), false),
        AccountMeta::new_readonly(token_2022(), false),
    ];
    for tag in [5u8, 14, 15, 18, 20, 22] {
        let mut data = vec![tag, 0];
        data.extend(1_000u64.to_le_bytes());
        let ix = Instruction { program_id: w.program, accounts: accounts.clone(), data };
        let e = w.send("retired", &[ix], &[]).unwrap_err();
        assert!(e.contains("InvalidInstructionData"), "tag {tag}: {e}");
    }
    assert_eq!(w.balance(&tok), 1_000_000, "nothing moved into the vault");
}

#[test]
fn rotation_replaces_a_seats_root_and_logs_it() {
    let mut w = World::new();
    let new = JortsKey::generate([0x77; 32], [0x78; 20]);
    let new_pk = new.public_key();
    let exp = SEAT_EXPIRY + 5;
    let d = pqtlsn_sol_wire::ix::Rotation {
        program_id: w.program.to_bytes(),
        seat_set: w.set.to_bytes(),
        seat: 1,
        epoch: 0,
        new_pk_seed: new_pk[..20].try_into().unwrap(),
        new_pk_root: new_pk[20..].try_into().unwrap(),
        new_expiry: exp,
    }
    .digest(&Keccak256);
    // sol-review F8c: a leaf that signed a release cannot sign the rotation as well.
    let req = w.create_request(79, &price_query());
    let sats = [0x79; 32];
    let s = canned::session(&w.context(req), sats, [79; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 1, 4).unwrap();
    let reused = seat_keys()[1].sign(4, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.set, 1, &new_pk, exp, &reused)], &[]).is_err(), "a leaf spent on a release");
    let bad = seat_keys()[0].sign(5, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.set, 1, &new_pk, exp, &bad)], &[]).is_err(), "signed by another seat");
    let sig = seat_keys()[1].sign(5, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.set, 1, &new_pk, exp + 1, &sig)], &[]).is_err(), "expiry not the signed one");
    // One account, the seat set: the rotation writes no other (no key log).
    let rot = w.ix.rotate_seat_root(w.set, 1, &new_pk, exp, &sig);
    assert_eq!(rot.accounts.len(), 1);
    w.send("rotate", &[rot], &[]).unwrap();
    assert!(w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "rotation event logged: {:?}", w.last_logs);
    // The replayed rotation is refused (the epoch moved).
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.set, 1, &new_pk, exp, &sig)], &[]).is_err());
    // The rotated-out key no longer counts; the new one does.
    let req = w.create_request(80, &price_query());
    let sats = [0x80; 32];
    let s = canned::session(&w.context(req), sats, [80; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    w.commit(req, &s).unwrap();
    assert!(w.release(req, &s, 1, 30).is_err(), "rotated-out root");
    let rel = w.seat_release(req, &s, 1);
    w.release_signed(req, &new, &rel, 30).unwrap();
}

#[test]
fn an_expired_seat_cannot_release_and_the_count_is_exact() {
    let mut w = World::new();
    let owner = w.seat_owners[2].insecure_clone();
    w.send("expire_seat", &[w.ix.expire_seat(owner.pubkey(), w.set, 2)], &[&owner]).unwrap();
    assert!(w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "expiry event logged");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("expire_seat", &[w.ix.expire_seat(stranger.pubkey(), w.set, 1)], &[&stranger]).is_err(), "not the owner");
    // sol-review F8e: the set's creator cannot silence another's seat either.
    assert!(w.send("expire_seat", &[w.ix.expire_seat(w.payer.pubkey(), w.set, 1)], &[]).is_err(), "the creator");
    let (slot, _) = w.now();
    w.svm.warp_to_slot(slot + 1);
    let req = w.create_request(81, &price_query());
    let sats = [0x81; 32];
    let s = canned::session(&w.context(req), sats, [81; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats));
    w.commit(req, &s).unwrap();
    assert!(w.send("reconstruct", &[w.ix.reconstruct(w.payer.pubkey(), req, 0)], &[]).is_err(), "no release at all");
    assert!(w.release(req, &s, 2, 31).is_err(), "expired seat");
    w.release(req, &s, 0, 31).unwrap();
    assert!(w.release(req, &s, 0, 32).is_err(), "the same seat twice");
    assert_eq!(w.state(&req), rq::COMMITTED, "one of two");
    w.release(req, &s, 1, 31).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
}

#[test]
fn committed_but_never_released_is_the_seats_fault_at_the_deadline() {
    let mut w = World::new();
    let req = w.create_request(10, &price_query());
    let sats = [0x10; 32];
    let s = canned::session(&w.context(req), sats, [10; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats));
    w.commit(req, &s).unwrap();
    // One seat of the two needed released; seats 0 and 2 stayed silent.
    w.release(req, &s, 1, 50).unwrap();
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.settle(req).is_err(), "before the deadline");
    w.svm.warp_to_slot(w.now().0 + 3_000);
    assert!(w.release(req, &s, 0, 51).is_err(), "a release after the deadline");
    let (br, bp) = (w.balance(&w.requester_token), w.balance(&w.prover_token));
    w.settle(req).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::EXPIRED);
    assert_eq!(d[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_SEATS_SILENT.to_le_bytes());
    assert_eq!(d[rq::SILENT..rq::SILENT + 4], 0b101u32.to_le_bytes());
    assert!(w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "the silent seats are logged");
    // Committed in time, not released: the requester gets every fee back (the one seat that
    // released is not paid: the shortfall cannot be attributed), the prover its bond.
    assert_eq!((w.balance(&w.requester_token) - br, w.balance(&w.prover_token) - bp), (ESCROWED, BOND));
}

/// sol-review F2 under design D11: a prover that has read the released answer and dislikes it
/// cannot withhold it. The seats posted their releases themselves and the response is in the
/// sealed buffer, so anyone opens it, at any time; settlement waits for that, and nothing is
/// forfeited (there is no unopened outcome).
#[test]
fn a_released_answer_cannot_be_withheld_anyone_opens_it() {
    let mut w = World::new();
    let req = w.create_request(13, &price_query());
    let sats = [0x13; 32];
    let s = canned::session(&w.context(req), sats, [13; 32], canned::records(&canned::Spec::new(&http(&body_of(1_500))), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 60).unwrap();
    w.release(req, &s, 2, 60).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // The prover opens nothing; long after the deadline the request is still released, not lost.
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline + 100_000);
    assert!(w.settle(req).is_err(), "released and not opened: nothing to settle yet");
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let (br, bp) = (w.balance(&w.requester_token), w.balance(&w.prover_token));
    w.settle(req).unwrap();
    assert_eq!((w.balance(&w.requester_token) - br, w.balance(&w.prover_token) - bp), (SEAT_FEE, PROVER_FEE + BOND));
    assert_eq!((w.earned(0), w.earned(1), w.earned(2)), (SEAT_FEE, 0, SEAT_FEE));
}

/// A release that lands at the deadline: the response opens after it, and the prover is paid as
/// usual.
#[test]
fn a_late_release_opens_after_the_deadline_and_pays() {
    let mut w = World::new();
    let req = w.create_request(14, &price_query());
    let sats = [0x14; 32];
    let s = canned::session(&w.context(req), sats, [14; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":7}}")), &sats));
    w.commit(req, &s).unwrap();
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline);
    w.release(req, &s, 0, 70).unwrap();
    w.release(req, &s, 1, 70).unwrap();
    w.svm.warp_to_slot(deadline + 10);
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let bp = w.balance(&w.prover_token);
    w.settle_late(req).unwrap();
    assert_eq!(w.balance(&w.prover_token) - bp, PROVER_FEE + BOND);
}

/// The example consumer (sol-review F4): configured once by its upgrade authority, asked only by
/// its admin with its own terms, and it takes an answer only to its own query.
#[test]
fn consumer_program_asks_by_cpi_and_reads_the_answer_without_cpi() {
    use pqtlsn_sol_consumer::layout as L;
    use solana_instruction::AccountMeta;
    let mut w = World::new();
    let consumer_prog = Address::new_from_array([0xc0; 32]);
    let so = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_consumer.so");
    w.svm.add_program_from_file(consumer_prog, so).unwrap();
    let consumer = Address::find_program_address(&[L::SEED], &consumer_prog).0;
    let p = w.payer.pubkey();
    // Name the payer the consumer's upgrade authority.
    let pd = program_data(&consumer_prog);
    let mut a = w.svm.get_account(&pd).unwrap();
    a.data[12] = 1;
    a.data[13..45].copy_from_slice(&p.to_bytes());
    w.svm.set_account(pd, a).unwrap();
    let url = b"https://api.example.com/v1/price?symbol=DREGG";
    let (sol_program, pdas, set) = (w.program, w.ix.pdas, w.set);
    let init_data = |q: &Query| {
        let mut d = vec![0u8];
        d.extend(sol_program.as_ref());
        d.extend(600u32.to_le_bytes());
        d.push(2);
        d.extend(p.to_bytes());
        for v in [PROVER_FEE, SEAT_FEE, BOND, 2_000, CLAIM_WINDOW] {
            d.extend(v.to_le_bytes());
        }
        d.extend(set.to_bytes());
        d.extend(SPKI);
        d.push(SERVER_NAME.len() as u8);
        d.extend(SERVER_NAME);
        let tpl = template_bytes();
        d.extend((tpl.len() as u16).to_le_bytes());
        d.extend(&tpl);
        d.extend((url.len() as u16).to_le_bytes());
        d.extend(url);
        d.extend(q.encode());
        d
    };
    let init = |who: Address, d: Vec<u8>| Instruction {
        program_id: consumer_prog,
        accounts: vec![
            AccountMeta::new(who, true),
            AccountMeta::new(consumer, false),
            AccountMeta::new_readonly(pqtlsn_sol_client::SYSTEM, false),
            AccountMeta::new_readonly(pd, false),
        ],
        data: d,
    };
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    assert!(w.send("consumer_init", &[init(stranger.pubkey(), init_data(&price_query()))], &[&stranger]).is_err(), "not the upgrade authority");
    // Lamports sent to the consumer's address beforehand do not block its creation (F5).
    w.svm.airdrop(&consumer, 1_000_000).unwrap();
    w.send("consumer_init", &[init(p, init_data(&price_query()))], &[]).unwrap();
    let consumer_token = token_acct(&mut w.svm, &consumer, 10 * ESCROWED);

    let m = |a: Address, wr: bool| if wr { AccountMeta::new(a, false) } else { AccountMeta::new_readonly(a, false) };
    let ask = |w: &World, asker: Address, nonce: u64| {
        let req = w.ix.pdas.request(&consumer, nonce);
        Instruction {
            program_id: consumer_prog,
            accounts: vec![
                AccountMeta::new(asker, true),
                m(consumer, false),
                m(req, true),
                m(w.ix.pdas.escrow(&req), true),
                m(w.set, true),
                m(consumer_token, true),
                m(dregg_mint(), false),
                m(token_2022(), false),
                m(pqtlsn_sol_client::SYSTEM, false),
                m(w.program, false),
            ],
            data: [vec![1u8], nonce.to_le_bytes().to_vec()].concat(),
        }
    };
    assert!(w.send_signed_v0("consumer_ask", &[ask(&w, stranger.pubkey(), 76)], &stranger).is_err(), "only the admin asks");
    assert_eq!(w.balance(&consumer_token), 10 * ESCROWED);
    let nonce = 77u64;
    let req = w.ix.pdas.request(&consumer, nonce);
    w.send_v0("consumer_ask", &[ask(&w, p, nonce)]).unwrap();
    assert_eq!(w.balance(&consumer_token), 9 * ESCROWED);
    let d = w.data(&req);
    assert_eq!(d[rq::SERVER_ID..rq::SERVER_ID + 32], w.server_id, "the server the consumer pinned by name and key");
    assert_eq!(d[rq::TEMPLATE..rq::TEMPLATE + 32], template());
    assert_eq!(rq::template_bytes(&d), Some(&template_bytes()[..]), "a pool prover reads the request from the account");
    assert_eq!(d[rq::QUERY..rq::QUERY + L::QUERY_LEN], price_query().encode()[..], "the consumer's own query");

    let use_ix = |nonce: u64| Instruction {
        program_id: consumer_prog,
        accounts: vec![m(consumer, true), m(pdas.request(&consumer, nonce), false)],
        data: [vec![2u8], nonce.to_le_bytes().to_vec()].concat(),
    };
    assert!(w.send("consumer_use", &[use_ix(nonce)], &[]).is_err(), "not fulfilled yet");

    let pr = w.prover.insecure_clone();
    w.send("claim", &[w.ix.claim(pr.pubkey(), req, w.prover_token)], &[&pr]).unwrap();
    w.svm.warp_to_slot(w.now().0 + 1);
    let sats = [0x61; 32];
    let mut spec = canned::Spec::new(&http(&body_of(500)));
    spec.tickets = 1;
    let s = canned::session(&w.context(req), sats, [0x77; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 900).unwrap();
    w.release(req, &s, 1, 900).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let cu = w.send("consumer_use", &[use_ix(nonce)], &[]).unwrap();
    let c = w.data(&consumer);
    assert_eq!(u64::from_le_bytes(c[L::PRICE_MICRO..L::PRICE_MICRO + 8].try_into().unwrap()), 42_100);
    println!("consumer Use (read path, no CPI): {cu} CU");

    // An answer to another query (another numeric field of the same server) at an address the
    // consumer would read is refused; the same account with the consumer's own query is taken.
    let other = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"volume")], TYPE_NUMBER, 1 << 20, true).unwrap();
    // sol-review-3 L3: the same answer again is refused (never older than the price held).
    assert!(w.send("consumer_use", &[use_ix(nonce)], &[]).is_err(), "not newer than the price held");
    // A newer answer, one second later by the server's Date.
    let mut forged = w.svm.get_account(&req).unwrap();
    let date = u64::from_le_bytes(forged.data[rq::RESULT_DATE..rq::RESULT_DATE + 8].try_into().unwrap());
    forged.data[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(date + 1).to_le_bytes());
    forged.data[rq::QUERY..rq::QUERY + L::QUERY_LEN].copy_from_slice(&other.encode());
    w.svm.set_account(w.ix.pdas.request(&consumer, 78), forged.clone()).unwrap();
    assert!(w.send("consumer_use", &[use_ix(78)], &[]).is_err(), "an answer to another query");
    forged.data[rq::QUERY..rq::QUERY + L::QUERY_LEN].copy_from_slice(&price_query().encode());
    // Coordinator Q11: another seat set, a lower threshold, another requester. (Either engine:
    // design D5.)
    let refused_with = |w: &mut World, f: &dyn Fn(&mut Vec<u8>)| {
        let mut a = forged.clone();
        f(&mut a.data);
        w.svm.set_account(w.ix.pdas.request(&consumer, 78), a).unwrap();
        w.send("consumer_use", &[use_ix(78)], &[]).is_err()
    };
    assert!(refused_with(&mut w, &|d| d[rq::SEAT_SET..rq::SEAT_SET + 32].copy_from_slice(&[9; 32])), "another seat set");
    assert!(refused_with(&mut w, &|d| d[rq::THRESHOLD] = 1), "a threshold below the consumer's");
    assert!(refused_with(&mut w, &|d| d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&[9; 32])), "another requester");
    w.svm.set_account(w.ix.pdas.request(&consumer, 78), forged.clone()).unwrap();
    w.send("consumer_use", &[use_ix(78)], &[]).unwrap();
    assert!(w.send("consumer_use", &[use_ix(nonce)], &[]).is_err(), "the older answer cannot roll the price back");

    // Close: by the admin only, once the request settled; the residue to the consumer's token
    // account, the rent to the admin who paid it when asking (not stranded in the consumer).
    let close_ix = |caller: Address, payer: Address| Instruction {
        program_id: consumer_prog,
        accounts: vec![
            AccountMeta::new_readonly(caller, true),
            m(consumer, false),
            m(req, true),
            m(pdas.escrow(&req), true),
            m(consumer_token, true),
            m(dregg_mint(), false),
            m(token_2022(), false),
            m(payer, true),
            m(sol_program, false),
        ],
        data: vec![3u8],
    };
    assert!(w.send("consumer_close", &[close_ix(p, p)], &[]).is_err(), "not settled yet");
    w.svm.warp_to_slot(w.release_end(&req) + 1);
    w.send("settle", &[w.ix.settle(req, set, w.prover_token, consumer_token)], &[]).unwrap();
    w.send("close_buffer", &[w.ix.close_buffer(req, w.prover.pubkey())], &[]).unwrap();
    assert!(w.send_signed_v0("consumer_close", &[close_ix(stranger.pubkey(), p)], &stranger).is_err(), "only the admin closes");
    assert!(w.send("consumer_close", &[close_ix(p, stranger.pubkey())], &[]).is_err(), "the rent goes to whoever paid it");
    let rent = w.lamports(&req) + w.lamports(&pdas.escrow(&req));
    let before = w.lamports(&p);
    w.send("consumer_close", &[close_ix(p, p)], &[]).unwrap();
    assert_eq!(w.lamports(&req), 0);
    assert_eq!(w.lamports(&p) + tx_fee(1), before + rent, "the admin's rent is back");
}

/// A request is closed by its requester only, after settlement, and its rent goes to the account
/// that paid it at creation, not to the requester (who may be a program that cannot spend it).
#[test]
fn a_request_closes_after_settlement_and_its_rent_goes_to_its_payer() {
    let mut w = World::new();
    let req = w.create_request(90, &price_query());
    let r = w.requester.insecure_clone();
    let (payer, rt) = (w.payer.pubkey(), w.requester_token);
    let close = |w: &mut World, to: Address| w.send("close", &[w.ix.close_request(r.pubkey(), req, rt, to)], &[&r]);
    assert!(close(&mut w, payer).is_err(), "not settled");
    // Expire it uncommitted (past the deadline) and settle.
    w.svm.warp_to_slot(w.now().0 + DEADLINE_IN + 1);
    w.settle(req).unwrap();
    assert!(close(&mut w, r.pubkey()).is_err(), "the rent is not the requester's");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("close", &[w.ix.close_request(stranger.pubkey(), req, rt, payer)], &[&stranger]).is_err(), "only the requester closes");
    let rent = w.lamports(&req) + w.lamports(&w.ix.pdas.escrow(&req));
    let before = w.lamports(&payer);
    close(&mut w, payer).unwrap();
    assert_eq!(w.lamports(&payer) + tx_fee(2), before + rent);
}

/// A seat set is closed by its creator once nothing refers to it: no unsettled request and no fees
/// owed to a seat in its vault (no stake, key logs or challenges exist). Every rent goes back.
#[test]
fn seat_sets_close_when_unused_and_return_their_rent() {
    use pqtlsn_sol_wire::account::seats as st;
    let mut w = World::new();
    let creator = w.payer.pubkey();
    let creator_token = token_acct(&mut w.svm, &creator, 0);
    let close_set = |w: &mut World| w.send("close_seat_set", &[w.ix.close_seat_set(creator, w.set, creator_token)], &[]);
    // A request names the set until it settles.
    let req = happy(&mut w, 91, &canned::Spec::new(&http("{\"data\":{\"price\":9}}")));
    assert_eq!(w.u32_at(&w.set, st::OPEN_REQUESTS), 1);
    assert!(close_set(&mut w).is_err(), "an unsettled request");
    w.settle_late(req).unwrap();
    assert_eq!(w.u32_at(&w.set, st::OPEN_REQUESTS), 0);
    // Seats 0 and 2 released and were paid into the vault; until they withdraw, the set stays.
    assert!(w.earned(0) > 0 && w.earned(2) > 0 && w.earned(1) == 0);
    assert!(close_set(&mut w).is_err(), "fees owed to seats");
    for k in [0usize, 2] {
        let o = w.seat_owners[k].insecure_clone();
        let t = token_acct(&mut w.svm, &o.pubkey(), 0);
        let fee = w.earned(k);
        w.send("withdraw_earned", &[w.ix.withdraw_earned(o.pubkey(), w.set, t, k as u8, fee)], &[&o]).unwrap();
        assert_eq!(w.balance(&t), fee);
    }

    // Unused now: closed, and tokens anyone sent the vault go to the creator.
    let vault = w.ix.pdas.vault(&w.set);
    let mut v = w.svm.get_account(&vault).unwrap();
    v.data[64..72].copy_from_slice(&5u64.to_le_bytes());
    w.svm.set_account(vault, v).unwrap();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let st_tok = token_acct(&mut w.svm, &stranger.pubkey(), 0);
    assert!(w.send("close_seat_set", &[w.ix.close_seat_set(stranger.pubkey(), w.set, st_tok)], &[&stranger]).is_err(), "only the creator");
    let rent = w.lamports(&w.set) + w.lamports(&vault);
    let before = w.lamports(&creator);
    close_set(&mut w).unwrap();
    assert_eq!(w.balance(&creator_token), 5);
    // The set leaves a tombstone (its address is never a set again); the rest comes back.
    let tomb = w.lamports(&w.set);
    assert_eq!(w.data(&w.set), pqtlsn_sol_wire::account::seats::CLOSED_MAGIC);
    assert_eq!(w.lamports(&vault), 0);
    assert_eq!(w.lamports(&creator) + tx_fee(1), before + rent - tomb);
}

/// Design row 5 (mode A, D4): a requester that is its own prover creates its request claimed by
/// itself, with no prover fee, bond or claim window. Nobody claims it, only it commits, and
/// settlement pays the seats and nothing else.
#[test]
fn a_self_proving_request_commits_without_a_claim_and_pays_only_seats() {
    let mut w = World::new();
    let q = price_query().encode();
    // Terms that do not fit the mode are refused.
    for (what, f) in [
        ("a prover fee", &(|t: &mut pqtlsn_sol_wire::ix::CreateRequest| t.prover_fee = 1) as &dyn Fn(&mut pqtlsn_sol_wire::ix::CreateRequest)),
        ("a bond", &|t| t.bond = 1),
        ("a claim window", &|t| t.claim_window = 1),
    ] {
        let mut t = pqtlsn_sol_wire::ix::CreateRequest {
            prover_fee: 0,
            bond: 0,
            claim_window: 0,
            mode: rq::MODE_SELF,
            shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
            disclosure: pqtlsn_sol_wire::account::request::DISCLOSE_FULL,
            fact_policy: [0; pqtlsn_sol_wire::account::request::FACT_POLICY_LEN],
            ..w.pool_terms(1, &q, &[], DEADLINE_IN, 0)
        };
        f(&mut t);
        let e = w.create(&t).unwrap_err();
        assert!(e.contains("Custom(24)"), "{what}: {e}");
    }
    let br = w.balance(&w.requester_token);
    let req = w.create_self(100, &price_query()).unwrap();
    assert_eq!(br - w.balance(&w.requester_token), 3 * SEAT_FEE, "the seat fees only");
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::MODE]), (rq::CLAIMED, rq::MODE_SELF));
    assert_eq!(d[rq::SUBMITTER..rq::SUBMITTER + 32], w.requester.pubkey().to_bytes());
    assert_eq!(rq::template_bytes(&d), Some(&[][..]), "mode A may keep its template to itself");
    let p = w.prover.insecure_clone();
    assert!(w.send("claim", &[w.ix.claim(p.pubkey(), req, w.prover_token)], &[&p]).is_err(), "a claim on it");
    let sats = [0x64; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats);
    // Another key's session and commitment: refused.
    let s = canned::session(&w.context(req), sats, [100; 32], records.clone());
    assert!(w.commit(req, &s).is_err(), "a commit by any other key");
    let mut ctx = w.context(req);
    ctx.submitter = w.requester.pubkey().to_bytes();
    let s = canned::session(&ctx, sats, [100; 32], records);
    let r = w.requester.insecure_clone();
    w.commit_by(req, &s, &r).unwrap();
    w.release(req, &s, 0, 300).unwrap();
    w.release(req, &s, 2, 300).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle_late(req).unwrap();
    assert_eq!(w.balance(&w.prover_token), bp, "no prover fee: the requester is the prover");
    assert_eq!(w.balance(&w.requester_token) - br, SEAT_FEE, "the silent seat's fee back");
    assert_eq!((w.earned(0), w.earned(1), w.earned(2)), (SEAT_FEE, 0, SEAT_FEE));
    // Uncommitted by the deadline: no reopening (nobody else may prove it), every fee back.
    let req = w.create_self(101, &price_query()).unwrap();
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.settle(req).is_err(), "no claim window to lapse: only the deadline ends it");
    w.svm.warp_to_slot(w.now().0 + DEADLINE_IN);
    let br = w.balance(&w.requester_token);
    w.settle(req).unwrap();
    assert_eq!(w.data(&req)[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_UNCOMMITTED.to_le_bytes());
    assert_eq!(w.balance(&w.requester_token) - br, 3 * SEAT_FEE);
}

/// Design row 6: a pool request stores the template's bytes, and the program recomputes the digest
/// the statement must carry from them: bytes that do not hash to it are refused at creation, and a
/// pool request without them is refused (a pool prover could not learn the request).
#[test]
fn template_bytes_are_stored_under_the_digest_the_program_recomputes() {
    let mut w = World::new();
    let q = price_query().encode();
    let mut tpl = template_bytes();
    let n = tpl.len();
    tpl[n - 10] ^= 1;
    let e = w.create(&w.pool_terms(110, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)).unwrap_err();
    assert!(e.contains("Custom(23)"), "one byte off the digest: {e}");
    let e = w.create(&w.pool_terms(110, &q, &[], DEADLINE_IN, CLAIM_WINDOW)).unwrap_err();
    assert!(e.contains("Custom(24)"), "a pool request with no template bytes: {e}");
    let tpl = template_bytes();
    let req = w.create(&w.pool_terms(110, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)).unwrap();
    let d = w.data(&req);
    assert_eq!(rq::template_bytes(&d), Some(&tpl[..]));
    assert_eq!(d[rq::TEMPLATE..rq::TEMPLATE + 32], digest::template_digest(&Keccak256, &tpl));
    assert_eq!(d.len(), pqtlsn_sol_program::tail::len(1) + tpl.len(), "the account carries the bytes at its end");
}

/// A seat set's address names its contents (public-data incentives study, 4.4): a creator that
/// closes an idle set cannot put other keys behind the address a consumer pinned, nor bring the
/// same contents back (which would undo its seats' rotations).
#[test]
fn a_closed_seat_set_cannot_come_back_at_its_address_with_other_keys() {
    use pqtlsn_sol_wire::account::seats as st;
    let mut w = World::new();
    let creator = w.payer.pubkey();
    let creator_token = token_acct(&mut w.svm, &creator, 0);
    let pinned = w.set;
    let seats = default_seats(&w.seat_owners);
    let vault = w.ix.pdas.vault(&pinned);
    let rent = w.lamports(&pinned) + w.lamports(&vault);
    let before = w.lamports(&creator);
    w.send("close_seat_set", &[w.ix.close_seat_set(creator, pinned, creator_token)], &[]).unwrap();
    // A tombstone stays: the magic alone, its rent kept, the rest back to the creator.
    assert_eq!(w.data(&pinned), st::CLOSED_MAGIC);
    let tomb = w.lamports(&pinned);
    assert!(tomb > 0 && w.lamports(&vault) == 0);
    assert_eq!(w.lamports(&creator) + tx_fee(1), before + rent - tomb);
    // The creator's own key, one seat, threshold 1: another address, never the pinned one.
    let own = JortsKey::generate([0xee; 32], [0xef; 20]);
    let one = [(creator, own.public_key(), SEAT_EXPIRY)];
    assert_ne!(w.ix.pdas.seat_set(&creator, &GENESIS, 1, &one), pinned);
    w.send("create_seat_set", &[w.ix.create_seat_set(creator, &GENESIS, 1, &one)], &[]).unwrap();
    // The creator's key under the pinned address, through the new tag or the retired one: refused.
    let mut forged = w.ix.create_seat_set(creator, &GENESIS, 1, &one);
    forged.accounts[1].pubkey = pinned;
    forged.accounts[2].pubkey = vault;
    assert!(w.send("forged_address", &[forged.clone()], &[]).is_err());
    let mut old = forged;
    old.data = [&[3u8][..], &1u64.to_le_bytes(), &old.data[1..]].concat();
    assert!(w.send("retired_tag", &[old], &[]).is_err());
    // The same contents again: the address is taken by the tombstone.
    assert!(w.send("same_contents", &[w.ix.create_seat_set(creator, &GENESIS, 2, &seats)], &[]).is_err());
    assert_eq!(w.data(&pinned), st::CLOSED_MAGIC);
    // A request naming the closed set is refused.
    assert!(w.create_self(92, &price_query()).is_err());
}

/// A buffer is claimed only by a request it was made for: `Commit` takes only the account at
/// `create_with_seed(submitter, buffer_seed(request), program)`, so a buffer its prover created in
/// a transaction of its own cannot be claimed by another request's commitment (whose submitter
/// would then get its rent at `CloseBuffer`).
#[test]
fn a_buffer_made_for_one_request_cannot_be_claimed_by_another() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":7}}"));
    // The victim: a pool request the prover claimed, its buffer created on its own.
    let victim = w.create_request(301, &price_query());
    let sats = [0x31; 32];
    let s = canned::session(&w.context(victim), sats, [0x31; 32], canned::records(&spec, &sats));
    let buf = s.buffer();
    let p = w.prover.insecure_clone();
    let create = w.create_buffer(victim, buf.len(), &p);
    w.send("create_buffer", &[create], &[&p]).unwrap();
    let victims_buffer = w.ix.pdas.buffer(&p.pubkey(), &victim);
    // The attacker: its own self-proving request, committed with the victim's buffer.
    let attacker = w.requester.insecure_clone();
    let theirs = w.create_self(302, &price_query()).unwrap();
    let ctx = canned::Context { submitter: attacker.pubkey().to_bytes(), ..w.context(theirs) };
    let sa = canned::session(&ctx, [0x32; 32], [0x32; 32], canned::records(&spec, &[0x32; 32]));
    let mut ix = w.ix.commit(attacker.pubkey(), theirs, w.set, &sa.statement.to_bytes(), buf.len() as u32, &sa.pad, &sa.salt);
    ix.accounts[3].pubkey = victims_buffer;
    assert!(w.send("commit_foreign_buffer", &[ix], &[&attacker]).is_err(), "another request's buffer");
    assert_eq!(w.data(&victims_buffer)[..32], [0u8; 32]);
    // The victim commits with it, uploads and seals.
    let ix = w.ix.commit(p.pubkey(), victim, w.set, &s.statement.to_bytes(), buf.len() as u32, &s.pad, &s.salt);
    w.send("commit", &[ix], &[&p]).unwrap();
    w.upload(victim, &buf, &p).unwrap();
    w.seal(victim, &p).unwrap();
    assert_eq!(w.buffer_of(victim), victims_buffer);
}

/// The outcome table's "pool claim lapsed, nothing sealed": a prover that commits and starts an
/// upload but does not seal within its claim window reopens the request like one that never
/// committed (the bond back, the request OPEN again with no buffer), its partial buffer's rent
/// goes back to it (anyone closes the orphan), and a second prover fulfils the request.
#[test]
fn a_claim_that_lapses_unsealed_reopens_and_its_buffer_goes_back() {
    let mut w = World::new();
    let req = w.create_request(70, &price_query());
    let sats = [0x70; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":3}}")), &sats);
    let s = canned::session(&w.context(req), sats, [70; 32], records.clone());
    let p = w.prover.insecure_clone();
    let buf = s.buffer();
    let ix = w.ix.commit(p.pubkey(), req, w.set, &s.statement.to_bytes(), buf.len() as u32, &s.pad, &s.salt);
    let create = w.create_buffer(req, buf.len(), &p);
    w.send("commit", &[create, ix], &[&p]).unwrap();
    w.send_paid("write", &[w.ix.write(p.pubkey(), req, 0, &buf[..22])], &p, &[]).unwrap();
    let orphan = w.buffer_of(req);
    assert!(w.settle(req).is_err(), "inside the window");
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.seal(req, &p).is_err(), "seal after the window");
    let bp = w.balance(&w.prover_token);
    w.settle(req).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED]), (rq::OPEN, 0), "reopened");
    assert_eq!(d[rq::SUBMITTER..rq::SUBMITTER + 32], [0; 32]);
    assert_eq!(d[rq::BUFFER..rq::BUFFER + 32], [0; 32]);
    assert_eq!(w.u32_at(&req, rq::BUFFER_LEN), 0);
    assert_eq!(d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32], [0; 32]);
    assert_eq!(w.balance(&w.prover_token) - bp, BOND, "the bond back");
    // The orphaned buffer: to its creator only, closed by anyone, at once.
    let stranger = Keypair::new();
    assert!(w.send("close_orphan_to_stranger", &[w.ix.close_buffer_to(req, orphan, stranger.pubkey())], &[]).is_err());
    let (rent, before) = (w.lamports(&orphan), w.lamports(&p.pubkey()));
    w.send("close_orphan", &[w.ix.close_buffer_to(req, orphan, p.pubkey())], &[]).unwrap();
    assert_eq!(w.lamports(&orphan), 0);
    assert_eq!(w.lamports(&p.pubkey()), before + rent);
    // The same prover claims again and fulfils, its buffer at the same address made anew.
    w.send("claim", &[w.ix.claim(p.pubkey(), req, w.prover_token)], &[&p]).unwrap();
    w.svm.warp_to_slot(w.now().0 + 1);
    let s2 = canned::session(&w.context(req), sats, [71; 32], records);
    w.commit(req, &s2).unwrap();
    w.release(req, &s2, 0, 71).unwrap();
    w.release(req, &s2, 1, 71).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// A pool request asking `queries` of one response, claimed by the world's prover.
fn create_multi(w: &mut World, nonce: u64, queries: &[Query]) -> Result<Address, String> {
    let qs: Vec<u8> = queries.iter().flat_map(|q| q.encode()).collect();
    let tpl = template_bytes();
    let req = w.create(&w.pool_terms(nonce, &qs, &tpl, DEADLINE_IN, CLAIM_WINDOW))?;
    let p = w.prover.insecure_clone();
    w.send("claim", &[w.ix.claim(p.pubkey(), req, w.prover_token)], &[&p]).unwrap();
    Ok(req)
}

/// Study §6.4 I5 and I3: a request asks up to eight queries of one response. Every query's result
/// is set (query 0's in the head, the others' in rows); the request is FULFILLED only when every
/// query matched, else UNANSWERED naming the first that did not. Either way the server's `Date` is
/// recorded, so an UNANSWERED request is evidence that, as of that date, the server returned no
/// such value. Nine queries, none, or a cut query are refused at creation.
#[test]
fn up_to_eight_queries_and_the_date_of_an_unanswered_one() {
    use pqtlsn_sol_wire::account::{answer, result};
    let mut w = World::new();
    // Eight queries are 1,568 bytes of instruction data: a v1 transaction (4,096 B) carries them.
    w.v1 = true;
    let price = price_query();
    let symbol =
        Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"symbol")], pqtlsn_sol_extract::TYPE_STRING, 1 << 20, false).unwrap();
    let missing = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"nope")], TYPE_NUMBER, 1 << 20, false).unwrap();
    let date = pqtlsn_sol_extract::parse_imf_fixdate(b"Wed, 09 Dec 2026 07:00:00 GMT").unwrap();
    let run = |w: &mut World, nonce: u64, queries: &[Query]| -> Address {
        let req = create_multi(w, nonce, queries).unwrap();
        let sats = [nonce as u8; 32];
        let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(&http(&body_of(400))), &sats));
        w.commit(req, &s).unwrap();
        w.release(req, &s, 0, 200 + nonce as u32).unwrap();
        w.release(req, &s, 1, 200 + nonce as u32).unwrap();
        w.open(req).unwrap();
        req
    };

    // Three queries, the third without a match: UNANSWERED at query 2, the Date recorded, the
    // first two values set.
    let req = run(&mut w, 120, &[price, symbol, missing]);
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::UNANSWERED);
    assert_eq!(d[rq::N_QUERIES], 3);
    assert_eq!(d[rq::RESULT_QUERY], 2);
    assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), 48, "target not found");
    assert_eq!(u64::from_le_bytes(d[rq::RESULT_DATE..rq::RESULT_DATE + 8].try_into().unwrap()), date, "the Date of an unanswered request");
    assert!(answer(&d).is_none(), "not every query matched");
    let r0 = result(&d, 0).unwrap();
    assert_eq!((r0.code, r0.kind, r0.value), (0, TYPE_NUMBER, &b"0.0421"[..]));
    let r1 = result(&d, 1).unwrap();
    assert_eq!((r1.code, r1.kind, r1.value), (0, pqtlsn_sol_extract::TYPE_STRING, &b"DREGG"[..]));
    let r2 = result(&d, 2).unwrap();
    assert_eq!((r2.code, r2.value), (48, &b""[..]));
    assert!(result(&d, 3).is_none());

    // Eight that all match: FULFILLED, every value set, `answer` reads query 0.
    let eight = [price, symbol, price, symbol, price, symbol, price, symbol];
    let req = run(&mut w, 121, &eight);
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::FULFILLED);
    let a = answer(&d).unwrap();
    assert_eq!((a.n_queries, a.value, a.date_unix), (8, &b"0.0421"[..], date));
    for k in 0..8 {
        let r = result(&d, k).unwrap();
        assert_eq!((r.code, r.value), (0, if k % 2 == 0 { &b"0.0421"[..] } else { &b"DREGG"[..] }), "query {k}");
    }
    w.settle_late(req).unwrap();

    // One query: the layout of a single-query request, its value where it always was.
    let req = run(&mut w, 122, &[price]);
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::N_QUERIES]), (rq::FULFILLED, 1));
    assert_eq!(d.len(), pqtlsn_sol_program::tail::len(1) + template_bytes().len());

    // Refused at creation: none, nine, a cut query, an invalid one among valid ones.
    let nine = [price; 9];
    assert!(create_multi(&mut w, 123, &nine).is_err(), "nine queries");
    let tpl = template_bytes();
    let none = w.pool_terms(124, &[], &tpl, DEADLINE_IN, CLAIM_WINDOW);
    assert!(w.create(&none).is_err(), "no query");
    let cut: Vec<u8> = [price.encode().to_vec(), price.encode()[..100].to_vec()].concat();
    let cut = w.pool_terms(125, &cut, &tpl, DEADLINE_IN, CLAIM_WINDOW);
    assert!(w.create(&cut).is_err(), "a cut query");
    let mut bad = symbol.encode();
    bad[36] = 7; // require_date must be 0 or 1
    let bad: Vec<u8> = [price.encode().to_vec(), bad.to_vec()].concat();
    let bad = w.pool_terms(126, &bad, &tpl, DEADLINE_IN, CLAIM_WINDOW);
    assert!(w.create(&bad).is_err(), "an invalid second query");
}

/// What eight queries cost to open against one: the 16.5 kB fixture opened under the client's
/// per-query budget ([`pqtlsn_sol_client::open_budget`]); every transaction stays under the
/// compute limit.
#[test]
fn opening_eight_queries_fits_each_transaction_and_is_measured() {
    let symbol =
        Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"symbol")], pqtlsn_sol_extract::TYPE_STRING, 1 << 20, false).unwrap();
    let mut rows = Vec::new();
    for n in [1usize, 2, 4, 8] {
        let mut w = World::new();
        w.v1 = true;
        let queries: Vec<Query> = (0..n).map(|k| if k % 2 == 0 { price_query() } else { symbol }).collect();
        let req = create_multi(&mut w, 130, &queries).unwrap();
        let sats = [0x13; 32];
        let s = canned::session(&w.context(req), sats, [0x13; 32], canned::records(&canned::Spec::new(&http(&body_of(16_500))), &sats));
        w.commit(req, &s).unwrap();
        w.release(req, &s, 0, 300).unwrap();
        w.release(req, &s, 1, 300).unwrap();
        let (mut txs, mut total, mut most) = (0, 0u64, 0u64);
        while w.state(&req) == rq::RELEASED {
            let ix = w.ix.open(w.payer.pubkey(), req, w.buffer_of(req), pqtlsn_sol_client::open_budget(n));
            let cu = w.send("open", &[ix], &[]).unwrap();
            (txs, total, most) = (txs + 1, total + cu, most.max(cu));
            assert!(txs < 64);
        }
        assert_eq!(w.state(&req), rq::FULFILLED);
        let rent = w.lamports(&req);
        rows.push(format!("{n} queries: {txs} open tx, {total} CU, max {most} CU/tx, request account {} B, rent {rent}", w.data(&req).len()));
        assert!(most <= 1_400_000);
    }
    eprintln!("{}", rows.join("\n"));
}

/// A pool request with the given policy, claimed by the world's prover.
fn create_with_policy(w: &mut World, nonce: u64, shape: u8, disclosure: u8, fact_policy: [u8; 34]) -> Result<Address, String> {
    let (q, tpl) = (price_query().encode(), template_bytes());
    let terms = pqtlsn_sol_wire::ix::CreateRequest { shape, disclosure, fact_policy, ..w.pool_terms(nonce, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) };
    let req = w.create(&terms)?;
    let p = w.prover.insecure_clone();
    w.send("claim", &[w.ix.claim(p.pubkey(), req, w.prover_token)], &[&p]).unwrap();
    Ok(req)
}

/// Item 3: the request's policy (how it is sent, what is disclosed) is fixed at creation, read
/// back by `account::answer`, and checked at `Commit` against the statement: its split must be
/// one the shape allows and the combination must be implemented (`request::policy_allows`). A
/// request that discloses only a fact never has a share released. Under a tail shape a 408 is
/// NO_ANSWER (the prover sends the last records itself and could provoke it); under the joint
/// shape it stays UNANSWERED.
#[test]
fn the_request_policy_is_fixed_at_creation_and_checked_at_commit() {
    use pqtlsn_sol_wire::fact::{FactPolicy, AT_LEAST};
    use pqtlsn_sol_wire::statement::{SPLIT_PROVED_TAIL, SPLIT_PROVER_TAIL};
    let mut w = World::new();
    let fact = FactPolicy::new(AT_LEAST, b"1").unwrap().to_bytes();
    // Refused at creation: an unknown shape or disclosure, fact bytes on a full request, a
    // malformed fact.
    assert!(create_with_policy(&mut w, 140, 3, rq::DISCLOSE_FULL, [0; 34]).is_err(), "unknown shape");
    assert!(create_with_policy(&mut w, 141, rq::SHAPE_JOINT, 2, [0; 34]).is_err(), "unknown disclosure");
    assert!(create_with_policy(&mut w, 142, rq::SHAPE_JOINT, rq::DISCLOSE_FULL, fact).is_err(), "fact bytes on a full request");
    assert!(create_with_policy(&mut w, 143, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, [9; 34]).is_err(), "a malformed fact");

    let resp_408 = b"HTTP/1.1 408 Request Timeout\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Length: 0\r\n\r\n".to_vec();
    let run = |w: &mut World, nonce: u64, shape: u8, split: u8, resp: &[u8]| -> Result<Address, String> {
        let req = create_with_policy(w, nonce, shape, rq::DISCLOSE_FULL, [0; 34])?;
        let sats = [nonce as u8; 32];
        let mut s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(resp), &sats));
        s.statement.split = split;
        w.commit(req, &s)?;
        w.release(req, &s, 0, 400 + nonce as u32).unwrap();
        w.release(req, &s, 1, 400 + nonce as u32).unwrap();
        w.open(req).unwrap();
        Ok(req)
    };
    // A prover-held tail on the 2-of-3 set, authenticated engine: the statement must say so.
    assert!(run(&mut w, 150, rq::SHAPE_PROVER_TAIL, 0, &resp_408).is_err(), "a joint statement for a tail request");
    let req = run(&mut w, 151, rq::SHAPE_PROVER_TAIL, SPLIT_PROVER_TAIL, &resp_408).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::NO_ANSWER, "a 408 under a tail");
    assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), 0x300 | 408);
    let req = run(&mut w, 152, rq::SHAPE_JOINT, 0, &resp_408).unwrap();
    assert_eq!(w.state(&req), rq::UNANSWERED, "a 408 to a joint request is the server's answer");
    assert!(run(&mut w, 153, rq::SHAPE_JOINT, SPLIT_PROVER_TAIL, &http("{}")).is_err(), "a tail statement for a joint request");
    // A proved tail runs in two parties under the asymmetric engine only.
    assert!(run(&mut w, 154, rq::SHAPE_PROVED_TAIL, SPLIT_PROVED_TAIL, &http("{}")).is_err(), "a proved tail on three seats");
    // The policy reads back with the answer.
    let req = run(&mut w, 155, rq::SHAPE_PROVER_TAIL, SPLIT_PROVER_TAIL, &http("{\"data\":{\"price\":5}}")).unwrap();
    let d = w.data(&req);
    let a = pqtlsn_sol_wire::account::answer(&d).unwrap();
    assert_eq!((a.shape, a.disclosure, a.fact_policy), (rq::SHAPE_PROVER_TAIL, rq::DISCLOSE_FULL, [0; 34]));

    // A fact: two parties, asymmetric. On the 2-of-3 set it does not commit; on a one-seat set
    // it does, and no share of its secret is ever taken.
    let req = create_with_policy(&mut w, 160, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, fact).unwrap();
    assert_eq!(w.data(&req)[rq::FACT_POLICY..rq::FACT_POLICY + 34], fact);
    let sats = [0x60; 32];
    let mut s = canned::session(&w.context(req), sats, [0x60; 32], canned::records(&canned::Spec::new(&http("{}")), &sats));
    s.statement.engine = ENGINE_ASYMMETRIC_SHARED;
    assert!(w.commit(req, &s).is_err(), "a fact on three seats");
    let p = w.payer.pubkey();
    let one = [(w.seat_owners[0].pubkey(), seat_keys()[0].public_key(), SEAT_EXPIRY)];
    w.send("create_seat_set", &[w.ix.create_seat_set(p, &GENESIS, 1, &one)], &[]).unwrap();
    w.set = w.ix.pdas.seat_set(&p, &GENESIS, 1, &one);
    let req = create_with_policy(&mut w, 161, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, fact).unwrap();
    let mut ctx = w.context(req);
    (ctx.seats, ctx.threshold) = (1, 1);
    let mut s = canned::session(&ctx, sats, [0x61; 32], canned::records(&canned::Spec::new(&http("{}")), &sats));
    s.statement.engine = ENGINE_ASYMMETRIC_SHARED;
    // Under a fact no pad is posted (it would give the seat the secret).
    assert!(w.commit(req, &s).is_err(), "a pad posted for a fact");
    (s.pad, s.salt) = ([0; 32], [0; 32]);
    let req = create_with_policy(&mut w, 162, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, fact).unwrap();
    let s = canned::session(&w.context_with(req, 1, 1), sats, [0x62; 32], canned::records(&canned::Spec::new(&http("{}")), &sats));
    let s = canned::Session { pad: [0; 32], salt: [0; 32], statement: Statement { engine: ENGINE_ASYMMETRIC_SHARED, ..s.statement }, ..s };
    w.commit(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    let err = w.release(req, &s, 0, 470).unwrap_err();
    assert!(err.contains("Custom(26)"), "a share for a fact request: {err}");
    assert_eq!(w.state(&req), rq::COMMITTED);
    // The submitter never posted its fact: at the window's end the request expires with every
    // amount back, and the seat, which had nothing to sign, is not recorded silent.
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle_late(req).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::EXPIRED);
    assert_eq!(d[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_SEATS_SILENT.to_le_bytes());
    assert_eq!(d[rq::SILENT..rq::SILENT + 4], [0; 4], "no seat silent without a posted fact");
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (BOND, PROVER_FEE + SEAT_FEE));
}

/// A FACT request concludes only on the value its submitter posted (selective-disclosure study
/// §B.2): a seat's fact release before the post is refused (so `t` seats cannot conclude alone); only
/// the submitter posts, once; a release signed for another output, another response commitment,
/// another statement or another request is refused; the release over the posted fact concludes the
/// request with the fact as its answer, and the share path stays shut.
#[test]
fn a_fact_concludes_only_on_the_value_the_submitter_posted() {
    use pqtlsn_sol_wire::fact::{FactBody, FactPolicy, FactRelease, AT_LEAST, KIND_FACT};
    let mut w = World::new();
    let p = w.payer.pubkey();
    let one = [(w.seat_owners[0].pubkey(), seat_keys()[0].public_key(), SEAT_EXPIRY)];
    w.send("create_seat_set", &[w.ix.create_seat_set(p, &GENESIS, 1, &one)], &[]).unwrap();
    w.set = w.ix.pdas.seat_set(&p, &GENESIS, 1, &one);
    let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap();
    let req = create_with_policy(&mut w, 170, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, policy.to_bytes()).unwrap();
    let sats = [0x70; 32];
    let s = canned::session(&w.context_with(req, 1, 1), sats, [0x70; 32], canned::records(&canned::Spec::new(&http("{\"balance\":1500}")), &sats));
    let s = canned::Session { pad: [0; 32], salt: [0; 32], statement: Statement { engine: ENGINE_ASYMMETRIC_SHARED, ..s.statement }, ..s };
    w.commit(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    let d = w.data(&req);
    let program = w.program.to_bytes();
    let rel = |output: u8| FactRelease {
        program_id: program,
        request: req.to_bytes(),
        statement_digest: d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32].try_into().unwrap(),
        resp_commit: d[rq::RESP_COMMIT..rq::RESP_COMMIT + 32].try_into().unwrap(),
        n_records: u32::from_le_bytes(d[rq::N_RECORDS..rq::N_RECORDS + 4].try_into().unwrap()),
        seat: 0,
        fact: FactBody::new(policy, output).unwrap().digest(&Keccak256),
    };
    let sign = |r: &FactRelease, leaf: u32| seat_keys()[0].sign(leaf, &r.digest(&Keccak256), &[3; 20]).unwrap();
    let release = |w: &mut World, r: &FactRelease, leaf: u32| {
        let ix = w.ix.fact_release(w.payer.pubkey(), req, w.set, 0, &sign(r, leaf));
        w.send("fact_release", &[ix], &[])
    };
    // Seat signatures alone, before the submitter posted anything: refused.
    assert!(release(&mut w, &rel(1), 500).is_err(), "a fact release before the post");
    // Only the submitter posts.
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let ix = w.ix.post_fact(stranger.pubkey(), req, 1);
    assert!(w.send("post_fact", &[ix], &[&stranger]).is_err(), "a post by another key");
    let prover = w.prover.insecure_clone();
    let ix = w.ix.post_fact(prover.pubkey(), req, 2);
    assert!(w.send("post_fact", &[ix], &[&prover]).is_err(), "an output that is not a bit");
    let ix = w.ix.post_fact(prover.pubkey(), req, 1);
    w.send("post_fact", &[ix], &[&prover]).unwrap();
    let ix = w.ix.post_fact(prover.pubkey(), req, 0);
    assert!(w.send("post_fact", &[ix], &[&prover]).is_err(), "a second post");
    assert_eq!(w.state(&req), rq::COMMITTED);
    // Releases for anything but the posted fact under the stored commitment: refused.
    let good = rel(1);
    let r2 = pqtlsn_sol_wire::records::buffer_commitment(
        &Keccak256,
        &canned::records(&canned::Spec::new(&http("{\"balance\":10}")), &sats).iter().map(Vec::as_slice).collect::<Vec<_>>(),
    );
    for (what, r) in [
        ("the other output", rel(0)),
        ("another response commitment", FactRelease { resp_commit: r2, ..good }),
        ("another statement", FactRelease { statement_digest: [1; 32], ..good }),
        ("another request", FactRelease { request: [1; 32], ..good }),
        ("another record count", FactRelease { n_records: good.n_records + 1, ..good }),
    ] {
        assert!(release(&mut w, &r, 510).is_err(), "{what}");
    }
    assert_eq!(w.state(&req), rq::COMMITTED);
    let cu = release(&mut w, &good, 520).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::FULFILLED);
    assert_eq!((d[rq::RESULT_KIND], d[rq::RESULT_LEN], d[rq::RESULT_VALUE]), (KIND_FACT, 1, 1));
    let a = pqtlsn_sol_wire::account::answer(&d).unwrap();
    assert_eq!((a.disclosure, a.fact_policy), (rq::DISCLOSE_FACT, policy.to_bytes()));
    assert!(release(&mut w, &good, 521).is_err(), "a second release by the seat");
    assert!(w.release(req, &s, 0, 530).is_err(), "the share path stays shut");
    println!("fact release: {cu} CU");
}

/// A proved tail through the program (`pqtlsn_mpc::tailproof`): a request created with the
/// proved-tail shape, a one-seat set, the asymmetric engine, the statement's split byte 4 (the
/// notary sealed the request after a client `KeyUpdate` and proved it to the prover). It commits,
/// the seat's release opens it, and the answer carries the shape. The same request refuses a
/// statement that says the request was joint, and a proved-tail request on the authenticated
/// engine does not commit.
#[test]
fn a_proved_tail_request_commits_and_fulfils_on_one_asymmetric_seat() {
    use pqtlsn_sol_wire::statement::{ENGINE_AUTHENTICATED_SHARED, SPLIT_PROVED_TAIL_ASK};
    let mut w = World::new();
    let p = w.payer.pubkey();
    let one = [(w.seat_owners[0].pubkey(), seat_keys()[0].public_key(), SEAT_EXPIRY)];
    w.send("create_seat_set", &[w.ix.create_seat_set(p, &GENESIS, 1, &one)], &[]).unwrap();
    w.set = w.ix.pdas.seat_set(&p, &GENESIS, 1, &one);
    let sats = [0x70; 32];
    let session = |w: &World, req: Address, engine: u8, split: u8, salt: u8| {
        let s = canned::session(
            &w.context_with(req, 1, 1),
            sats,
            [salt; 32],
            canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats),
        );
        canned::Session { statement: Statement { engine, split, ..s.statement }, ..s }
    };
    let req = create_with_policy(&mut w, 170, rq::SHAPE_PROVED_TAIL, rq::DISCLOSE_FULL, [0; 34]).unwrap();
    assert!(w.commit(req, &session(&w, req, ENGINE_ASYMMETRIC_SHARED, 0, 0x71)).is_err(), "a joint statement for a proved-tail request");
    assert!(
        w.commit(req, &session(&w, req, ENGINE_AUTHENTICATED_SHARED, SPLIT_PROVED_TAIL_ASK, 0x72)).is_err(),
        "a proved tail on the authenticated engine"
    );
    let s = session(&w, req, ENGINE_ASYMMETRIC_SHARED, SPLIT_PROVED_TAIL_ASK, 0x73);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 480).unwrap();
    w.open(req).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::FULFILLED);
    assert_eq!(pqtlsn_sol_wire::account::answer(&d).unwrap().shape, rq::SHAPE_PROVED_TAIL, "the answer names the policy");
}
